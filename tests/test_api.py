"""Comprehensive automated tests for personal single-user 365Vault 2027 + Web Push."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import http.client
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from xml.etree import ElementTree as ET
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from db import TARGET_TOTAL, TOTAL_DAYS, VaultDB, resolve_challenge_tz
from notifications import (
    NotificationService,
    b64url_decode,
    b64url_encode,
    decrypt_web_push_payload,
    encrypt_web_push_payload,
)
from server import create_server

IST = resolve_challenge_tz("Asia/Kolkata")


def _make_subscriber_keys() -> tuple[ec.EllipticCurvePrivateKey, str, str]:
    """Generate a valid P-256 subscriber key pair and 16-byte auth secret."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    auth_bytes = os.urandom(16)
    return priv, b64url_encode(pub_bytes), b64url_encode(auth_bytes)


class _RecordingTransport:
    """In-memory mock push transport recording encrypted Web Push requests."""

    def __init__(self, status_code: int = 201, error_text: str = "") -> None:
        self.status_code = status_code
        self.error_text = error_text
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def __call__(self, endpoint: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        with self._lock:
            self.calls.append({"endpoint": endpoint, "headers": dict(headers), "body": body})
            return self.status_code, self.error_text


class _VaultTestBase(unittest.TestCase):
    """Spins up an isolated personal single-user 365Vault server with controllable IST clock."""

    initial_now: datetime = datetime(2027, 1, 20, 10, 0, 0, tzinfo=IST)

    def setUp(self) -> None:
        self._old_quiet = os.environ.get("QUIET_LOGS")
        self._old_now_override = os.environ.pop("NOW_OVERRIDE", None)
        os.environ["QUIET_LOGS"] = "1"
        self.temp_dir = tempfile.TemporaryDirectory(prefix="365vault_test_")
        self.db_path = Path(self.temp_dir.name) / "test_vault.db"
        self.current_now = self.initial_now
        self.transport = _RecordingTransport(status_code=201)
        self.server = None
        self.thread = None
        self._start_server()

    def tearDown(self) -> None:
        self._stop_server()
        self.temp_dir.cleanup()
        if self._old_quiet is None:
            os.environ.pop("QUIET_LOGS", None)
        else:
            os.environ["QUIET_LOGS"] = self._old_quiet
        if self._old_now_override is not None:
            os.environ["NOW_OVERRIDE"] = self._old_now_override

    def _now_fn(self) -> datetime:
        return self.current_now

    def _start_server(self) -> None:
        vault_db = VaultDB(db_path=self.db_path, now_provider=self._now_fn)
        notif_service = NotificationService(vault_db=vault_db, transport=self.transport)
        self.notif = notif_service
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            now_provider=self._now_fn,
            notification_service=notif_service,
        )
        self.vault_db = self.server.vault_db
        self.notif.vault_db = self.server.vault_db
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None

    def _restart_server(self) -> None:
        self._stop_server()
        self._start_server()

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        req_headers: dict[str, str] = {}
        payload: bytes | None = None
        if isinstance(body, dict):
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        elif isinstance(body, bytes):
            payload = body
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        try:
            conn.request(method, path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    def _json(
        self,
        method: str,
        path: str,
        body: bytes | dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        s, h, raw = self._request(method, path, body=body, headers=headers)
        return s, h, json.loads(raw.decode("utf-8"))


class VaultChallengeProfileAndRemovedRoutesTests(_VaultTestBase):
    initial_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=IST)

    def test_removed_auth_google_firebase_routes_return_404(self) -> None:
        removed = [
            ("POST", "/api/auth/login"),
            ("POST", "/api/auth/register"),
            ("GET", "/api/auth/me"),
            ("POST", "/api/auth/firebase"),
            ("GET", "/api/firebase/config"),
            ("GET", "/api/google/status"),
            ("GET", "/api/google/integrations"),
        ]
        for method, path in removed:
            s, _, data = self._json(method, path, {} if method == "POST" else None)
            self.assertEqual(s, 404, f"Expected 404 for {method} {path}, got {s}: {data}")
            self.assertEqual(data["code"], "NOT_FOUND")

    def test_profile_name_api_validation_and_persistence(self) -> None:
        s, _, prof = self._json("GET", "/api/profile")
        self.assertEqual(s, 200)
        self.assertTrue(prof["ok"])
        self.assertEqual(prof["user"]["username"], "vault_owner")

        for bad in (
            {},
            {"display_name": ""},
            {"display_name": "   "},
            {"display_name": "A" * 65},
            {"display_name": 12345},
            {"display_name": None},
        ):
            s, _, _ = self._json("PUT", "/api/profile/name", bad)
            self.assertEqual(s, 400, f"Expected 400 for {bad!r}")

        s, _, updated = self._json("PUT", "/api/profile/name", {"display_name": "  Aarav Sharma  "})
        self.assertEqual(s, 200)
        self.assertEqual(updated["user"]["display_name"], "Aarav Sharma")

        s, _, updated2 = self._json("POST", "/api/profile/name", {"display_name": "Aarav S."})
        self.assertEqual(s, 200)
        self.assertEqual(updated2["user"]["display_name"], "Aarav S.")

        # Persists across server restart and appears in PDF, XLSX, and backup JSON
        self._restart_server()
        _, _, prof_after = self._json("GET", "/api/profile")
        self.assertEqual(prof_after["user"]["display_name"], "Aarav S.")

        s, _, pdf = self._request("GET", "/api/reports/export/pdf")
        self.assertEqual(s, 200)
        self.assertIn(b"Aarav S.", pdf)

        s, _, xlsx = self._request("GET", "/api/reports/export/xlsx")
        self.assertEqual(s, 200)
        with zipfile.ZipFile(io.BytesIO(xlsx), "r") as zf:
            self.assertIn("Aarav S.", zf.read("xl/worksheets/sheet1.xml").decode("utf-8"))

        s, _, backup = self._json("GET", "/api/backup")
        self.assertEqual(s, 200)
        self.assertEqual(backup["user"]["display_name"], "Aarav S.")

    def test_challenge_metadata_phases_and_pre_2027_lock(self) -> None:
        s, hdr, info = self._json("GET", "/api/challenge")
        self.assertEqual(s, 200)
        self.assertEqual(hdr.get("cache-control"), "no-store")
        self.assertEqual(info["start_date"], "2027-01-01")
        self.assertEqual(info["end_date"], "2027-12-31")
        self.assertEqual(info["total_days"], 365)
        self.assertEqual(info["target_total"], 66795)
        self.assertEqual(info["tagline"], "One Day. One Saving. One Big Goal.")
        self.assertEqual(info["phase"], "pre_challenge")
        self.assertGreater(info["seconds_until_start"], 0)

        # Pre-2027 saves are blocked
        s, _, body = self._json("POST", "/api/days/1/normal-save", {})
        self.assertEqual(s, 403)
        self.assertEqual(body["code"], "CHALLENGE_NOT_STARTED")
        s, _, body = self._json("POST", "/api/days/1/strike-out", {"amount": 200})
        self.assertEqual(s, 403)
        self.assertEqual(body["code"], "CHALLENGE_NOT_STARTED")

        # Active (Jan 20, 2027)
        self.current_now = datetime(2027, 1, 20, 9, 0, 0, tzinfo=IST)
        _, _, info = self._json("GET", "/api/challenge")
        self.assertEqual(info["phase"], "active")
        self.assertEqual(info["active_day_number"], 20)

        # Completed (Jan 2, 2028)
        self.current_now = datetime(2028, 1, 2, 9, 0, 0, tzinfo=IST)
        _, _, info = self._json("GET", "/api/challenge")
        self.assertEqual(info["phase"], "completed")
        self.assertIsNone(info["active_day_number"])


class VaultSavingsConstraintsAndConcurrencyTests(_VaultTestBase):
    initial_now = datetime(2027, 1, 20, 10, 0, 0, tzinfo=IST)

    def test_date_locks_normal_save_strike_out_and_duplicates(self) -> None:
        s, _, state = self._json("GET", "/api/state")
        self.assertEqual(s, 200)
        self.assertEqual(len(state["days"]), 365)
        self.assertEqual(state["dashboard"]["target_total"], 66795)
        self.assertEqual(state["dashboard"]["strike_out_status"], "Available")
        self.assertEqual(state["dashboard"]["missed_days"], 19)
        self.assertTrue(state["days"][9]["is_missed"])
        self.assertTrue(state["days"][19]["is_today"])
        self.assertTrue(state["days"][20]["is_future"])

        # Future day locked
        s, _, err = self._json("POST", "/api/days/21/normal-save", {})
        self.assertEqual(s, 403)
        self.assertEqual(err["code"], "FUTURE_DAY_LOCKED")
        s, _, err = self._json("POST", "/api/days/21/strike-out", {"amount": 50})
        self.assertEqual(s, 403)
        self.assertEqual(err["code"], "FUTURE_DAY_LOCKED")

        # Missed day 10 normal save
        s, _, r1 = self._json("POST", "/api/days/10/normal-save", {"idempotency_key": "ns-10"})
        self.assertEqual(s, 200)
        self.assertEqual(r1["dashboard"]["total_savings"], 10.0)

        # Duplicates
        s, _, err = self._json("POST", "/api/days/10/normal-save", {"idempotency_key": "ns-10-b"})
        self.assertEqual(s, 409)
        self.assertEqual(err["code"], "ALREADY_COMPLETED")
        s, _, err = self._json("POST", "/api/days/11/normal-save", {"idempotency_key": "ns-10"})
        self.assertEqual(s, 409)
        self.assertEqual(err["code"], "DUPLICATE_TRANSACTION")

        # Strike Out on Day 20 with custom amount ₹200
        s, _, r2 = self._json("POST", "/api/days/20/strike-out", {"amount": 200, "idempotency_key": "so-20"})
        self.assertEqual(s, 200)
        self.assertEqual(r2["dashboard"]["total_savings"], 210.0)
        self.assertEqual(r2["dashboard"]["strike_out_status"], "Used")
        self.assertEqual(r2["dashboard"]["strike_out_amount"], 200.0)
        self.assertEqual(r2["dashboard"]["strike_out_day"], 20)

        # Second Strike Out globally blocked
        s, _, err = self._json("POST", "/api/days/19/strike-out", {"amount": 50})
        self.assertEqual(s, 409)
        self.assertEqual(err["code"], "STRIKE_OUT_ALREADY_USED")

        # Normal Save keeps working after Strike Out
        s, _, r3 = self._json("POST", "/api/days/19/normal-save", {})
        self.assertEqual(s, 200)
        self.assertEqual(r3["dashboard"]["total_savings"], 229.0)

    def test_validation_errors_and_sqlite_constraints(self) -> None:
        for bad_day in ("0", "366", "-1", "abc", "12.5"):
            self.assertEqual(self._json("POST", f"/api/days/{bad_day}/normal-save", {})[0], 400)

        for payload in (
            {},
            {"amount": None},
            {"amount": 0},
            {"amount": -10},
            {"amount": "50"},
            {"amount": True},
            {"amount": False},
            b'{"amount": NaN}',
            b'{"amount": Infinity}',
            b"{bad-json",
        ):
            self.assertEqual(self._json("POST", "/api/days/5/strike-out", payload)[0], 400)

        big_body = b'{"amount": 10, "pad": "' + (b"x" * (70 * 1024)) + b'"}'
        self.assertEqual(self._json("POST", "/api/days/5/strike-out", big_body)[0], 413)

        self.assertEqual(self._json("POST", "/api/days/2/strike-out", {"amount": 99, "idempotency_key": "k-so"})[0], 200)
        uid = self.vault_db.get_or_create_personal_user()["id"]

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE user_days SET status='completed', save_type='strike_out', saved_amount=10, completed_at='2027-01-20T00:00:00Z' WHERE user_id=? AND day_number=3;",
                    (uid,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO user_strike_out_usage (user_id, day_number, amount, used_at) VALUES (?, 3, 10, '2027-01-20T00:00:00Z');",
                    (uid,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO user_transactions (user_id, day_number, save_type, amount, idempotency_key, created_at) VALUES (?, 2, 'normal', 2, 'dup', '2027-01-20T00:00:00Z');",
                    (uid,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO user_transactions (user_id, day_number, save_type, amount, idempotency_key, created_at) VALUES (?, 4, 'normal', 4, 'k-so', '2027-01-20T00:00:00Z');",
                    (uid,),
                )
            conn.execute(
                "INSERT INTO notification_logs (user_id, event_key, category, title, body, url, status, created_at) VALUES (?, 'evt:1', 'test', 'T', 'B', '/', 'logged', '2027-01-20T00:00:00Z');",
                (uid,),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO notification_logs (user_id, event_key, category, title, body, url, status, created_at) VALUES (?, 'evt:1', 'test', 'T2', 'B2', '/', 'logged', '2027-01-20T00:00:00Z');",
                    (uid,),
                )
        finally:
            conn.close()

    def test_concurrency_and_restart_persistence(self) -> None:
        barrier_so = threading.Barrier(10)

        def race_so(day: int) -> int:
            barrier_so.wait(timeout=5)
            return self._json("POST", f"/api/days/{day}/strike-out", {"amount": 150, "idempotency_key": f"so-{day}"})[0]

        with ThreadPoolExecutor(max_workers=10) as pool:
            so_res = list(pool.map(race_so, range(1, 11)))
        self.assertEqual(so_res.count(200), 1)
        self.assertEqual(so_res.count(409), 9)

        barrier_ns = threading.Barrier(8)

        def race_ns(idx: int) -> int:
            barrier_ns.wait(timeout=5)
            return self._json("POST", "/api/days/20/normal-save", {"idempotency_key": f"ns-{idx}"})[0]

        with ThreadPoolExecutor(max_workers=8) as pool:
            ns_res = list(pool.map(race_ns, range(8)))
        self.assertEqual(ns_res.count(200), 1)
        self.assertEqual(ns_res.count(409), 7)

        self._restart_server()
        _, _, state = self._json("GET", "/api/state")
        self.assertEqual(state["dashboard"]["completed_days"], 2)
        self.assertEqual(state["dashboard"]["total_savings"], 170.0)
        self.assertEqual(state["dashboard"]["strike_out_status"], "Used")


class VaultReportsBadgesExportsAndBackupTests(_VaultTestBase):
    initial_now = datetime(2028, 1, 5, 10, 0, 0, tzinfo=IST)

    def test_reports_badges_pdf_and_xlsx_exports(self) -> None:
        self.assertEqual(self._json("POST", "/api/days/1/normal-save", {})[0], 200)
        self.assertEqual(self._json("POST", "/api/days/20/strike-out", {"amount": 200})[0], 200)

        _, _, state = self._json("GET", "/api/state")
        self.assertEqual(len(state["monthly_reports"]), 12)
        self.assertEqual(sum(m["days_count"] for m in state["monthly_reports"]), TOTAL_DAYS)
        self.assertEqual(sum(m["target_total"] for m in state["monthly_reports"]), TARGET_TOTAL)

        badges = {b["id"]: b for b in state["badges"]}
        for bid in ("streak_7", "streak_30", "days_100", "days_200", "goal_complete"):
            self.assertIn(bid, badges)

        s, hdr, pdf_bytes = self._request("GET", "/api/reports/export/pdf")
        self.assertEqual(s, 200)
        self.assertIn("application/pdf", hdr.get("content-type", ""))
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf_bytes.rstrip().endswith(b"%%EOF"))

        s, hdr, xlsx_bytes = self._request("GET", "/api/reports/export/xlsx")
        self.assertEqual(s, 200)
        self.assertIn("spreadsheetml.sheet", hdr.get("content-type", ""))
        with zipfile.ZipFile(io.BytesIO(xlsx_bytes), "r") as zf:
            wb = ET.fromstring(zf.read("xl/workbook.xml"))
            ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            self.assertEqual(
                [el.attrib["name"] for el in wb.findall(".//m:sheet", ns)],
                ["Summary", "Monthly Report", "Transactions", "All 365 Days"],
            )
            for idx in range(1, 5):
                ET.fromstring(zf.read(f"xl/worksheets/sheet{idx}.xml"))

        # Seed up to 200 days to verify 7/30/100/200 unlock
        uid = self.vault_db.get_or_create_personal_user()["id"]
        conn = sqlite3.connect(str(self.db_path))
        try:
            for d in range(2, 201):
                if d == 20:
                    continue
                conn.execute(
                    "UPDATE user_days SET status='completed', save_type='normal', saved_amount=?, completed_at='2027-12-01T00:00:00Z' WHERE user_id=? AND day_number=?;",
                    (float(d), uid, d),
                )
            conn.commit()
        finally:
            conn.close()

        _, _, st2 = self._json("GET", "/api/state")
        b2 = {b["id"]: b for b in st2["badges"]}
        self.assertTrue(b2["streak_7"]["unlocked"])
        self.assertTrue(b2["streak_30"]["unlocked"])
        self.assertTrue(b2["days_100"]["unlocked"])
        self.assertTrue(b2["days_200"]["unlocked"])
        self.assertFalse(b2["goal_complete"]["unlocked"])

    def test_backup_and_restore_security(self) -> None:
        self.current_now = datetime(2027, 1, 20, 10, 0, 0, tzinfo=IST)
        self.assertEqual(self._json("POST", "/api/days/1/normal-save", {})[0], 200)
        self.assertEqual(self._json("POST", "/api/days/20/strike-out", {"amount": 200})[0], 200)
        s, _, backup = self._json("GET", "/api/backup")
        self.assertEqual(s, 200)
        self.assertIn("checksum", backup)

        # Idempotent re-restore
        s, _, r = self._json("POST", "/api/restore", backup)
        self.assertEqual(s, 200)
        self.assertEqual(r["restored_days"], 0)
        self.assertEqual(r["skipped_days"], 2)

        # Tampered checksum rejected
        bad = json.loads(json.dumps(backup))
        bad["completed_days"][0]["saved_amount"] = 999
        s, _, err = self._json("POST", "/api/restore", bad)
        self.assertEqual(s, 400)
        self.assertEqual(err["code"], "INVALID_BACKUP")

        # Strike Out overwrite rejected on a fresh DB with different Strike Out
        other_db = Path(self.temp_dir.name) / "other.db"
        other_vault = VaultDB(db_path=other_db, now_provider=lambda: datetime(2027, 1, 20, 10, 0, tzinfo=IST))
        other_uid = other_vault.get_or_create_personal_user()["id"]
        other_vault.strike_out(other_uid, 5, 80)
        with self.assertRaises(Exception) as ctx:
            other_vault.restore_backup(other_uid, backup)
        self.assertEqual(getattr(ctx.exception, "code", None), "STRIKE_OUT_ALREADY_USED")

        # Future-day lock on restore
        early_vault = VaultDB(db_path=Path(self.temp_dir.name) / "early.db", now_provider=lambda: datetime(2027, 1, 10, 10, 0, tzinfo=IST))
        early_uid = early_vault.get_or_create_personal_user()["id"]
        with self.assertRaises(Exception) as ctx:
            early_vault.restore_backup(early_uid, backup)
        self.assertEqual(getattr(ctx.exception, "code", None), "FUTURE_DAY_LOCKED")


class VaultNotificationsAndStaticTests(_VaultTestBase):
    initial_now = datetime(2027, 1, 20, 7, 55, 0, tzinfo=IST)

    def test_web_push_crypto_preferences_410_and_scheduler(self) -> None:
        # VAPID key persistent & valid 65-byte uncompressed P-256 point
        _, _, vk = self._json("GET", "/api/notifications/vapid-public-key")
        pub_key_b64 = vk["public_key"]
        pub_bytes = b64url_decode(pub_key_b64)
        self.assertEqual(len(pub_bytes), 65)
        self.assertEqual(pub_bytes[0], 0x04)

        self._restart_server()
        _, _, vk2 = self._json("GET", "/api/notifications/vapid-public-key")
        self.assertEqual(vk2["public_key"], pub_key_b64)

        # RFC 8291 round-trip & ES256 VAPID signature
        ua_priv, ua_p256dh, ua_auth = _make_subscriber_keys()
        original = json.dumps({"title": "365Vault", "body": "Saved ₹200!"}).encode("utf-8")
        enc = encrypt_web_push_payload(original, ua_p256dh, ua_auth)
        self.assertEqual(decrypt_web_push_payload(enc, ua_priv, ua_auth), original)

        auth_hdr = self.notif.build_vapid_authorization("https://push.example.com/sub/1", now_ts=1_800_000_000)
        jwt_tok = auth_hdr.split("vapid t=", 1)[1].split(", k=", 1)[0]
        h_b64, c_b64, s_b64 = jwt_tok.split(".")
        raw_sig = b64url_decode(s_b64)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_bytes).verify(
            encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")),
            f"{h_b64}.{c_b64}".encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )

        # Preferences enforce PERMISSION_REQUIRED
        s, _, err = self._json("PUT", "/api/notifications/preferences", {"enabled": True})
        self.assertEqual(s, 400)
        self.assertEqual(err["code"], "PERMISSION_REQUIRED")

        # Subscribe & enable
        s, _, sub = self._json(
            "POST",
            "/api/notifications/subscribe",
            {"endpoint": "https://push.example.com/dev1", "keys": {"p256dh": ua_p256dh, "auth": ua_auth}},
        )
        self.assertEqual(s, 200)
        self.assertFalse(sub["preferences"]["effectively_enabled"])
        _, _, prefs = self._json("PUT", "/api/notifications/preferences", {"enabled": True, "browser_permission": "granted"})
        self.assertTrue(prefs["preferences"]["effectively_enabled"])

        # Immediate notifications on Normal Save & Strike Out
        self.transport.calls.clear()
        self.assertEqual(self._json("POST", "/api/days/20/normal-save", {})[0], 200)
        msg = json.loads(decrypt_web_push_payload(self.transport.calls[0]["body"], ua_priv, ua_auth))
        self.assertEqual(msg["body"], "Great job! You saved ₹20 today. Keep growing your 365Vault savings!")

        self.transport.calls.clear()
        self.assertEqual(self._json("POST", "/api/days/19/strike-out", {"amount": 200})[0], 200)
        cats = {json.loads(decrypt_web_push_payload(c["body"], ua_priv, ua_auth))["category"] for c in self.transport.calls}
        self.assertEqual(cats, {"save_success", "strike_out"})

        # Milestone dedup 7/30/100/200/365
        uid = self.vault_db.get_or_create_personal_user()["id"]
        for m in (7, 7, 30, 100, 200, 365):
            self.notif.on_normal_save(uid, m, m, m)
        _, _, hist = self._json("GET", "/api/notifications/history?limit=100")
        ach = {n["event_key"] for n in hist["notifications"] if n["category"] == "achievement"}
        self.assertEqual(ach, {"achievement:7", "achievement:30", "achievement:100", "achievement:200", "achievement:365"})

        # Scheduler tick: Jan 21 daily reminder + missed reminder, no duplicate on repeat
        self.transport.calls.clear()
        self.notif.run_scheduler_tick(datetime(2027, 1, 21, 8, 5, tzinfo=IST))
        sent_cats = {json.loads(decrypt_web_push_payload(c["body"], ua_priv, ua_auth))["category"] for c in self.transport.calls}
        self.assertIn("daily_reminder", sent_cats)
        self.assertIn("missed_reminder", sent_cats)

        self.transport.calls.clear()
        self.notif.run_scheduler_tick(datetime(2027, 1, 21, 8, 10, tzinfo=IST))
        self.assertEqual(len(self.transport.calls), 0)

        # 410 Gone auto-deactivates subscription
        self.transport.status_code = 410
        self.transport.error_text = "Gone"
        s, _, tr = self._json("POST", "/api/notifications/test", {})
        self.assertEqual(s, 200)
        self.assertEqual(tr["result"]["status"], "failed")
        _, _, subs_after = self._json("GET", "/api/notifications/subscriptions")
        self.assertEqual(len(subs_after["subscriptions"]), 0)

    def test_static_service_worker_and_traversal_protection(self) -> None:
        s, hdr, body = self._request("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn("text/html", hdr.get("content-type", ""))
        self.assertIn(b"365Vault", body)

        s, hdr, _ = self._request("GET", "/styles.css")
        self.assertEqual(s, 200)
        self.assertIn("text/css", hdr.get("content-type", ""))

        s, hdr, _ = self._request("GET", "/app.js")
        self.assertEqual(s, 200)
        self.assertIn("javascript", hdr.get("content-type", ""))

        s, hdr, _ = self._request("GET", "/sw.js")
        self.assertEqual(s, 200)
        self.assertIn("javascript", hdr.get("content-type", ""))
        self.assertEqual(hdr.get("service-worker-allowed"), "/")

        for bad_path in ("/../db.py", "/%2e%2e/db.py", "/%252e%252e/server.py", "/..\\db.py"):
            s, _, _ = self._request("GET", bad_path)
            self.assertIn(s, (403, 404))

        # Inline SVG vault favicon eliminates /favicon.ico 404 noise
        s, hdr, icon = self._request("GET", "/favicon.ico")
        self.assertEqual(s, 200)
        self.assertIn("image/svg+xml", hdr.get("content-type", ""))
        self.assertIn(b"<svg", icon)

    def test_session_endpoint_and_x_vault_user_header(self) -> None:
        s, _, sess = self._json("GET", "/api/session")
        self.assertEqual(s, 200)
        self.assertTrue(sess["ok"])
        self.assertEqual(sess["mode"], "personal_name_only")
        self.assertEqual(sess["user"]["username"], "vault_owner")

        # Valid percent-encoded UTF-8 name passes
        s, _, _ = self._json("GET", "/api/state", headers={"X-Vault-User": "Aarav%20%F0%9F%9A%80"})
        self.assertEqual(s, 200)

        # Invalid X-Vault-User headers rejected with 400 INVALID_PROFILE_HEADER
        for bad_hdr in ("", "   ", "bad%00name", "bad%0Aname", "A" * 65):
            s, _, err = self._json("GET", "/api/state", headers={"X-Vault-User": bad_hdr})
            self.assertEqual(s, 400, f"Expected 400 for X-Vault-User={bad_hdr!r}, got {s}: {err}")
            self.assertEqual(err["code"], "INVALID_PROFILE_HEADER")

    def test_legacy_v1_idempotent_migration(self) -> None:
        legacy_db_path = Path(self.temp_dir.name) / "legacy_v1.db"
        conn = sqlite3.connect(str(legacy_db_path))
        try:
            conn.execute(
                """
                CREATE TABLE days (
                    day_number INTEGER PRIMARY KEY CHECK (day_number BETWEEN 1 AND 365),
                    target_amount INTEGER NOT NULL CHECK (target_amount = day_number),
                    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed')),
                    save_type TEXT CHECK (save_type IN ('normal', 'strike_out') OR save_type IS NULL),
                    saved_amount REAL,
                    completed_at TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE strike_out_usage (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    day_number INTEGER NOT NULL UNIQUE,
                    amount REAL NOT NULL CHECK (amount > 0),
                    used_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    day_number INTEGER NOT NULL UNIQUE,
                    save_type TEXT NOT NULL CHECK (save_type IN ('normal', 'strike_out')),
                    amount REAL NOT NULL CHECK (amount > 0),
                    idempotency_key TEXT UNIQUE,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.executemany(
                "INSERT INTO days (day_number, target_amount) VALUES (?, ?);",
                [(d, d) for d in range(1, 366)],
            )
            conn.execute(
                """
                UPDATE days
                SET status='completed', save_type='strike_out', saved_amount=3.0, completed_at='2026-12-29T04:32:10Z'
                WHERE day_number=3;
                """
            )
            conn.execute(
                """
                INSERT INTO strike_out_usage (id, day_number, amount, used_at)
                VALUES (1, 3, 3.0, '2026-12-29T04:32:10Z');
                """
            )
            conn.execute(
                """
                INSERT INTO transactions (day_number, save_type, amount, idempotency_key, created_at)
                VALUES (3, 'strike_out', 3.0, '64f38758-4b1d-4604-96db-ab5991d0db05', '2026-12-29T04:32:10Z');
                """
            )
            conn.commit()
        finally:
            conn.close()

        migrated_db = VaultDB(db_path=legacy_db_path, now_provider=lambda: datetime(2027, 1, 20, 10, 0, tzinfo=IST))
        user1 = migrated_db.get_or_create_personal_user()
        state = migrated_db.get_state(user1["id"])
        self.assertEqual(state["dashboard"]["completed_days"], 1)
        self.assertEqual(state["dashboard"]["total_savings"], 3.0)
        self.assertTrue(state["dashboard"]["strike_out_used"])
        self.assertEqual(state["dashboard"]["strike_out_day"], 3)
        self.assertEqual(state["dashboard"]["strike_out_amount"], 3.0)
        self.assertEqual(len(state["transactions"]), 1)

        # Calling get_or_create_personal_user() again is idempotent & preserves legacy tables
        user2 = migrated_db.get_or_create_personal_user()
        self.assertEqual(user2["id"], user1["id"])
        state2 = migrated_db.get_state(user2["id"])
        self.assertEqual(state2["dashboard"]["completed_days"], 1)
        self.assertEqual(state2["dashboard"]["total_savings"], 3.0)
        self.assertEqual(len(state2["transactions"]), 1)

        conn = sqlite3.connect(str(legacy_db_path))
        try:
            legacy_done = conn.execute("SELECT COUNT(*) FROM days WHERE status='completed'").fetchone()[0]
            legacy_so = conn.execute("SELECT COUNT(*) FROM strike_out_usage").fetchone()[0]
            legacy_tx = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
            self.assertEqual((legacy_done, legacy_so, legacy_tx), (1, 1, 1))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
