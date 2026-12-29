"""Standards-compliant Web Push (RFC 8291 + RFC 8292) and notification scheduler for 365Vault."""

from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import date, datetime, timedelta
import json
import os
import struct
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from db import (
    CHALLENGE_END_DATE,
    CHALLENGE_START_DATE,
    VaultDB,
    resolve_challenge_tz,
)

PUSH_RECORD_SIZE = 4096
PUSH_TTL_SECONDS = 86_400
VAPID_TTL_SECONDS = 12 * 3600
SCHEDULER_INTERVAL_SECONDS = 30.0
MILESTONE_DAYS = (7, 30, 100, 200, 365)

MILESTONE_MESSAGES: dict[int, tuple[str, str]] = {
    7: (
        "365Vault — 7-Day Milestone!",
        "You've completed 7 days of your 365Vault challenge. Momentum is building!",
    ),
    30: (
        "365Vault — 30-Day Milestone!",
        "30 challenge days completed! Your saving habit is officially locked in.",
    ),
    100: (
        "365Vault — 100-Day Club!",
        "Incredible! You've completed 100 days of the 365Vault savings challenge.",
    ),
    200: (
        "365Vault — 200-Day Legend!",
        "200 days completed — you're well past the halfway mark toward ₹66,795!",
    ),
    365: (
        "365Vault — Challenge Complete!",
        "Congratulations! You completed all 365 days of the 2027 365Vault challenge!",
    ),
}

TransportFn = Callable[[str, dict[str, str], bytes], tuple[int, str]]


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode padded or unpadded URL-safe base64 into bytes."""
    cleaned = value.strip()
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def _fmt_inr(amount: int | float) -> str:
    value = float(amount)
    if abs(value - round(value)) < 1e-9:
        return f"{int(round(value)):,}"
    return f"{value:,.2f}"


def generate_vapid_keypair() -> tuple[str, str]:
    """Generate a P-256 VAPID key pair returning (private_pem, public_key_b64)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return private_pem, b64url_encode(public_bytes)


def encrypt_web_push_payload(
    plaintext: bytes,
    p256dh_b64: str,
    auth_b64: str,
    *,
    salt: bytes | None = None,
    as_private_key: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    """Encrypt a Web Push payload using RFC 8291 (aes128gcm content-coding)."""
    ua_public_bytes = b64url_decode(p256dh_b64)
    if len(ua_public_bytes) != 65 or ua_public_bytes[0] != 0x04:
        raise ValueError("Subscriber p256dh key must be a 65-byte uncompressed P-256 point.")
    auth_secret = b64url_decode(auth_b64)
    if len(auth_secret) != 16:
        raise ValueError("Subscriber auth secret must be 16 bytes.")

    ua_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        ua_public_bytes,
    )
    ephemeral_priv = as_private_key or ec.generate_private_key(ec.SECP256R1())
    as_public_bytes = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    ecdh_secret = ephemeral_priv.exchange(ec.ECDH(), ua_public_key)

    content_salt = salt if salt is not None else os.urandom(16)
    if len(content_salt) != 16:
        raise ValueError("Salt must be 16 bytes.")

    key_info = b"WebPush: info\x00" + ua_public_bytes + as_public_bytes
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)

    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=content_salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)
    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=content_salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)

    padded_plaintext = plaintext + b"\x02"
    ciphertext = AESGCM(cek).encrypt(nonce, padded_plaintext, associated_data=None)
    header = content_salt + struct.pack("!IB", PUSH_RECORD_SIZE, len(as_public_bytes)) + as_public_bytes
    return header + ciphertext


def decrypt_web_push_payload(
    body: bytes,
    ua_private_key: ec.EllipticCurvePrivateKey,
    auth_b64: str,
) -> bytes:
    """Decrypt an RFC 8291 (aes128gcm) Web Push body (helper for testing/verification)."""
    if len(body) < 21:
        raise ValueError("Encrypted Web Push body is too short.")
    salt = body[:16]
    _rs, idlen = struct.unpack("!IB", body[16:21])
    header_end = 21 + idlen
    if idlen != 65 or len(body) <= header_end:
        raise ValueError("Invalid aes128gcm header.")
    as_public_bytes = body[21:header_end]
    ciphertext = body[header_end:]

    ua_public_bytes = ua_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    as_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        as_public_bytes,
    )
    ecdh_secret = ua_private_key.exchange(ec.ECDH(), as_public_key)
    auth_secret = b64url_decode(auth_b64)

    key_info = b"WebPush: info\x00" + ua_public_bytes + as_public_bytes
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)
    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)
    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)

    padded = AESGCM(cek).decrypt(nonce, ciphertext, associated_data=None)
    # Strip trailing zero padding and the final 0x02 record delimiter.
    trimmed = padded.rstrip(b"\x00")
    if not trimmed or trimmed[-1] != 0x02:
        raise ValueError("Missing RFC 8188 final record delimiter (0x02).")
    return trimmed[:-1]


def _default_transport(endpoint: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    req = Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=10) as resp:
            return int(resp.status), ""
    except HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(512).decode("utf-8", errors="replace")
        except Exception:
            err_body = str(exc.reason)
        return int(exc.code), err_body or str(exc.reason)
    except URLError as exc:
        return 0, str(exc.reason)
    except Exception as exc:
        return 0, str(exc)


class NotificationService:
    """Manages VAPID keys, Web Push delivery, deduplicated history, and scheduled reminders."""

    def __init__(
        self,
        vault_db: VaultDB,
        transport: TransportFn | None = None,
        vapid_subject: str | None = None,
    ) -> None:
        self.vault_db = vault_db
        self._transport: TransportFn = transport or _default_transport
        subject = vapid_subject or os.environ.get("VAPID_SUBJECT") or "mailto:admin@365vault.local"

        gen_priv_pem, gen_pub_b64 = generate_vapid_keypair()
        keys = self.vault_db.get_or_create_vapid_keys(gen_priv_pem, gen_pub_b64, subject)
        self._private_key: ec.EllipticCurvePrivateKey = serialization.load_pem_private_key(
            keys["private_pem"].encode("ascii"),
            password=None,
        )
        self.public_key: str = keys["public_key_b64"]
        self.vapid_subject: str = keys["subject"]

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def build_vapid_authorization(self, endpoint: str, *, now_ts: int | None = None) -> str:
        """Build an RFC 8292 Authorization header (`vapid t=<jwt>, k=<pub_b64>`)."""
        parsed = urlsplit(endpoint)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("Push endpoint must contain a valid scheme and host.")
        audience = f"{parsed.scheme}://{parsed.netloc}"
        issued_at = int(time.time()) if now_ts is None else int(now_ts)

        header = {"typ": "JWT", "alg": "ES256"}
        claims = {
            "aud": audience,
            "exp": issued_at + VAPID_TTL_SECONDS,
            "sub": self.vapid_subject,
        }
        header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        claims_b64 = b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

        der_sig = self._private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        token = f"{header_b64}.{claims_b64}.{b64url_encode(raw_sig)}"
        return f"vapid t={token}, k={self.public_key}"

    def send_web_push(
        self,
        subscription: dict[str, Any],
        payload_dict: dict[str, Any],
    ) -> tuple[bool, int, str | None]:
        """Encrypt and transmit a single Web Push notification."""
        endpoint = str(subscription["endpoint"])
        sub_id = subscription.get("id")
        try:
            plaintext = json.dumps(payload_dict, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            encrypted = encrypt_web_push_payload(
                plaintext,
                str(subscription["p256dh"]),
                str(subscription["auth"]),
            )
            auth_header = self.build_vapid_authorization(endpoint)
        except Exception as exc:
            err = f"Encryption/signing error: {exc}"
            if isinstance(sub_id, int):
                self.vault_db.mark_push_subscription_error(sub_id, err)
            return False, 0, err

        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Encoding": "aes128gcm",
            "Content-Length": str(len(encrypted)),
            "TTL": str(PUSH_TTL_SECONDS),
            "Urgency": "normal",
            "Authorization": auth_header,
        }
        status_code, err_text = self._transport(endpoint, headers, encrypted)
        if 200 <= status_code < 300:
            if isinstance(sub_id, int):
                self.vault_db.mark_push_subscription_success(sub_id)
            return True, status_code, None

        error_msg = f"Push service returned {status_code}: {err_text}".strip() if status_code else (err_text or "Network error")
        if status_code in (404, 410) and isinstance(sub_id, int):
            self.vault_db.deactivate_push_subscription(sub_id, error_msg)
        elif isinstance(sub_id, int):
            self.vault_db.mark_push_subscription_error(sub_id, error_msg)
        return False, status_code, error_msg

    def dispatch_event(
        self,
        user_id: int,
        event_key: str,
        category: str,
        title: str,
        body: str,
        url: str = "/",
        *,
        respect_enabled: bool = True,
    ) -> dict[str, Any]:
        """Claim an event_key atomically, log it, and send push to active subscriptions."""
        claimed = self.vault_db.record_notification_log(
            user_id=user_id,
            event_key=event_key,
            category=category,
            title=title,
            body=body,
            url=url,
            status="logged",
            delivered_count=0,
            failed_count=0,
        )
        if not claimed:
            return {
                "sent": False,
                "duplicate": True,
                "event_key": event_key,
                "status": "duplicate",
                "delivered_count": 0,
                "failed_count": 0,
            }

        prefs = self.vault_db.get_notification_preferences(user_id)
        if respect_enabled and (not prefs["enabled"] or prefs["browser_permission"] != "granted"):
            return {
                "sent": False,
                "duplicate": False,
                "event_key": event_key,
                "status": "logged",
                "delivered_count": 0,
                "failed_count": 0,
            }

        subscriptions = self.vault_db.list_push_subscriptions(user_id, include_secrets=True)
        if not subscriptions:
            self.vault_db.update_notification_log(user_id, event_key, "no_subscription", 0, 0)
            return {
                "sent": False,
                "duplicate": False,
                "event_key": event_key,
                "status": "no_subscription",
                "delivered_count": 0,
                "failed_count": 0,
            }

        payload = {
            "title": title,
            "body": body,
            "url": url,
            "tag": event_key,
            "category": category,
        }
        delivered = 0
        failed = 0
        for sub in subscriptions:
            ok, _, _ = self.send_web_push(sub, payload)
            if ok:
                delivered += 1
            else:
                failed += 1

        if delivered > 0 and failed == 0:
            status = "sent"
        elif delivered > 0 and failed > 0:
            status = "partial"
        else:
            status = "failed"

        self.vault_db.update_notification_log(user_id, event_key, status, delivered, failed)
        return {
            "sent": delivered > 0,
            "duplicate": False,
            "event_key": event_key,
            "status": status,
            "delivered_count": delivered,
            "failed_count": failed,
        }

    def send_test_notification(self, user_id: int) -> dict[str, Any]:
        """Send an immediate test notification bypassing master enable flag."""
        event_key = f"test:{uuid.uuid4()}"
        return self.dispatch_event(
            user_id=user_id,
            event_key=event_key,
            category="test",
            title="365Vault — Test Notification",
            body="Push notifications are configured and working! One Day. One Saving. One Big Goal.",
            url="/#notifications",
            respect_enabled=False,
        )

    def _dispatch_milestones(self, user_id: int, completed_days: int) -> None:
        prefs = self.vault_db.get_notification_preferences(user_id)
        if not prefs["achievement_enabled"]:
            return
        for milestone in MILESTONE_DAYS:
            if completed_days >= milestone:
                title, body = MILESTONE_MESSAGES[milestone]
                self.dispatch_event(
                    user_id=user_id,
                    event_key=f"achievement:{milestone}",
                    category="achievement",
                    title=title,
                    body=body,
                    url="/#badges",
                )

    def on_normal_save(
        self,
        user_id: int,
        day_number: int,
        amount: float,
        completed_days: int,
    ) -> None:
        """Dispatch saving confirmation and milestone notifications after a normal save."""
        fmt_amount = _fmt_inr(amount)
        self.dispatch_event(
            user_id=user_id,
            event_key=f"save_success:{day_number}",
            category="save_success",
            title="365Vault — Saving Recorded",
            body=f"Great job! You saved ₹{fmt_amount} today. Keep growing your 365Vault savings!",
            url="/",
        )
        self._dispatch_milestones(user_id, completed_days)

    def on_strike_out(
        self,
        user_id: int,
        day_number: int,
        amount: float,
        target_amount: int,
        completed_days: int,
    ) -> None:
        """Dispatch saving confirmation, Strike Out alert, and milestone notifications."""
        fmt_amount = _fmt_inr(amount)
        fmt_target = _fmt_inr(target_amount)
        self.dispatch_event(
            user_id=user_id,
            event_key=f"save_success:{day_number}",
            category="save_success",
            title="365Vault — Saving Recorded",
            body=f"Great job! You saved ₹{fmt_amount} today. Keep growing your 365Vault savings!",
            url="/",
        )
        self.dispatch_event(
            user_id=user_id,
            event_key=f"strike_out:{day_number}",
            category="strike_out",
            title="365Vault — Strike Out Used",
            body=(
                f"Strike Out used on Day {day_number}! Target ₹{fmt_target} replaced with "
                f"₹{fmt_amount}. Strike Out is now permanently used."
            ),
            url="/",
        )
        self._dispatch_milestones(user_id, completed_days)

    def run_scheduler_tick(self, now_dt: datetime | None = None) -> int:
        """Evaluate scheduled notifications for all users; returns count of newly sent/logged events."""
        default_tz = resolve_challenge_tz("Asia/Kolkata")
        if now_dt is not None:
            base_now = now_dt.astimezone(default_tz) if now_dt.tzinfo else now_dt.replace(tzinfo=default_tz)
        else:
            base_now = self.vault_db._current_datetime().astimezone(default_tz)

        dispatched = 0
        for user_id in self.vault_db.list_all_users_for_scheduler():
            try:
                prefs = self.vault_db.get_notification_preferences(user_id)
                if not prefs["enabled"] or prefs["browser_permission"] != "granted":
                    continue

                user_tz = resolve_challenge_tz(prefs["timezone"])
                user_now = base_now.astimezone(user_tz)
                user_today = user_now.date()
                user_today_iso = user_today.isoformat()
                user_hhmm = user_now.strftime("%H:%M")

                # Challenge start notification on Jan 1, 2027 (once ever).
                if user_today == CHALLENGE_START_DATE:
                    res = self.dispatch_event(
                        user_id=user_id,
                        event_key="challenge_start:2027-01-01",
                        category="challenge_start",
                        title="365Vault — Challenge Starts Today!",
                        body="Welcome to Day 1 of the 2027 365Vault Challenge! Today's target is ₹1. One Day. One Saving. One Big Goal.",
                        url="/",
                    )
                    if not res["duplicate"]:
                        dispatched += 1

                if user_hhmm < prefs["reminder_time"]:
                    continue

                in_challenge = CHALLENGE_START_DATE <= user_today <= CHALLENGE_END_DATE
                in_weekly_window = CHALLENGE_START_DATE <= user_today <= (CHALLENGE_END_DATE + timedelta(days=2))
                in_monthly_window = date(2027, 2, 1) <= user_today <= date(2028, 1, 1)
                if not (in_challenge or in_weekly_window or in_monthly_window):
                    continue

                state = self.vault_db.get_state(user_id)
                days = state["days"]

                if in_challenge:
                    today_day_num = (user_today - CHALLENGE_START_DATE).days + 1
                    today_row = days[today_day_num - 1]

                    if prefs["daily_reminder_enabled"] and today_row["status"] == "pending":
                        res = self.dispatch_event(
                            user_id=user_id,
                            event_key=f"daily_reminder:{user_today_iso}",
                            category="daily_reminder",
                            title="365Vault — Daily Reminder",
                            body=f"365Vault: Today is Day {today_day_num}. Your savings target is ₹{today_day_num}. Don't forget to save!",
                            url="/",
                        )
                        if not res["duplicate"]:
                            dispatched += 1

                    if prefs["missed_reminder_enabled"]:
                        missed_count = sum(
                            1
                            for d in days
                            if d["day_number"] < today_day_num and d["status"] == "pending"
                        )
                        if missed_count > 0:
                            label = "day" if missed_count == 1 else "days"
                            res = self.dispatch_event(
                                user_id=user_id,
                                event_key=f"missed_reminder:{user_today_iso}",
                                category="missed_reminder",
                                title="365Vault — Missed Savings Reminder",
                                body=f"You have {missed_count} missed savings {label} in your 365Vault calendar. Catch up whenever you're ready!",
                                url="/",
                            )
                            if not res["duplicate"]:
                                dispatched += 1

                if prefs["weekly_summary_enabled"] and in_weekly_window and user_today.weekday() == 6:
                    iso_year, iso_week, _ = user_today.isocalendar()
                    week_start = user_today - timedelta(days=6)
                    week_days = [
                        d
                        for d in days
                        if week_start.isoformat() <= d["scheduled_date"] <= user_today_iso
                    ]
                    week_completed = sum(1 for d in week_days if d["status"] == "completed")
                    week_saved = round(
                        sum(float(d["saved_amount"] or 0.0) for d in week_days if d["status"] == "completed"),
                        2,
                    )
                    total_saved = state["dashboard"]["total_savings"]
                    res = self.dispatch_event(
                        user_id=user_id,
                        event_key=f"weekly_summary:{iso_year}-W{iso_week:02d}",
                        category="weekly_summary",
                        title="365Vault — Weekly Savings Summary",
                        body=(
                            f"Week {iso_week} recap: {week_completed}/{len(week_days)} days completed "
                            f"(₹{_fmt_inr(week_saved)} saved this week). Total saved: ₹{_fmt_inr(total_saved)}."
                        ),
                        url="/#reports",
                    )
                    if not res["duplicate"]:
                        dispatched += 1

                if prefs["monthly_report_enabled"] and in_monthly_window and user_today.day == 1:
                    prev_last = user_today - timedelta(days=1)
                    report = state["monthly_reports"][prev_last.month - 1]
                    res = self.dispatch_event(
                        user_id=user_id,
                        event_key=f"monthly_report:{prev_last.year}-{prev_last.month:02d}",
                        category="monthly_report",
                        title=f"365Vault — {report['label']} Report",
                        body=(
                            f"{report['label']}: {report['completed_days']}/{report['days_count']} days completed, "
                            f"₹{_fmt_inr(report['saved_total'])} saved ({report['progress_percent']:.1f}% of target)."
                        ),
                        url="/#reports",
                    )
                    if not res["duplicate"]:
                        dispatched += 1
            except Exception as exc:
                sys.stderr.write(f"[365Vault] Scheduler error for user {user_id}: {exc!r}\n")

        return dispatched

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_scheduler_tick()
            except Exception as exc:
                sys.stderr.write(f"[365Vault] Scheduler tick error: {exc!r}\n")
            self._stop_event.wait(SCHEDULER_INTERVAL_SECONDS)

    def start(self) -> None:
        """Start the background reminder scheduler daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="365vault-notification-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop the background reminder scheduler cleanly."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
