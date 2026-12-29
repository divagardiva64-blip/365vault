"""Zero-dependency HTTP server for the personal single-user 365Vault app."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from db import BASE_DIR, VaultDB, VaultError
from exports import generate_pdf_report, generate_xlsx_report
from notifications import NotificationService

PUBLIC_DIR = (BASE_DIR / "public").resolve()
MAX_BODY_BYTES = 64 * 1024  # 64 KB
MAX_RESTORE_BODY_BYTES = 1024 * 1024  # 1 MB

DAY_ACTION_RE = re.compile(r"^/api/days/([^/]+)/(normal-save|strike-out)$")
INT_RE = re.compile(r"^-?\d+$")

FAVICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    b'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    b'<stop offset="0%" stop-color="#059669"/><stop offset="100%" stop-color="#047857"/>'
    b'</linearGradient></defs>'
    b'<rect width="64" height="64" rx="14" fill="url(#g)"/>'
    b'<circle cx="32" cy="32" r="18" fill="none" stroke="#ffffff" stroke-width="4"/>'
    b'<circle cx="32" cy="32" r="5" fill="#ffffff"/>'
    b'<path d="M32 18v9M32 37v9M18 32h9M37 32h9" stroke="#ffffff" stroke-width="3.5" stroke-linecap="round"/>'
    b'</svg>'
)

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def _guess_content_type(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext in CONTENT_TYPES:
        return CONTENT_TYPES[ext]
    guessed, _ = mimetypes.guess_type(str(file_path))
    if not guessed:
        return "application/octet-stream"
    if guessed.startswith("text/") and "charset=" not in guessed:
        return f"{guessed}; charset=utf-8"
    return guessed


class VaultHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server holding references to VaultDB and NotificationService."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        vault_db: VaultDB,
        notification_service: NotificationService,
    ) -> None:
        self.vault_db = vault_db
        self.notification_service = notification_service
        super().__init__(server_address, handler_class)


class VaultRequestHandler(BaseHTTPRequestHandler):
    """Handles 365Vault JSON API requests, exports, Web Push endpoints, and static assets."""

    server: VaultHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("QUIET_LOGS") == "1":
            return
        sys.stderr.write(f"[365Vault] {self.address_string()} - {format % args}\n")

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")

    def _send_bytes(
        self,
        status_code: int,
        body: bytes,
        content_type: str,
        *,
        cache_control: str = "no-store",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        if extra_headers:
            for header_name, header_val in extra_headers.items():
                self.send_header(header_name, header_val)
        if self.close_connection:
            self.send_header("Connection", "close")
        self._send_security_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status_code: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        self._send_bytes(
            status_code,
            body,
            "application/json; charset=utf-8",
            cache_control="no-store",
            extra_headers=extra_headers,
        )

    def _send_error_json(self, status_code: int, code: str, message: str) -> None:
        self._send_json(
            status_code,
            {"ok": False, "error": message, "code": code},
        )

    def _personal_user(self) -> dict[str, Any]:
        return self.server.vault_db.get_or_create_personal_user()

    def _validate_vault_user_header(self) -> str | None:
        raw_header = self.headers.get("X-Vault-User")
        if raw_header is None:
            return None
        try:
            decoded = unquote(raw_header)
        except Exception as exc:
            self.close_connection = True
            raise VaultError(
                "INVALID_PROFILE_HEADER",
                "Invalid X-Vault-User header encoding.",
                status_code=HTTPStatus.BAD_REQUEST,
            ) from exc
        cleaned = decoded.strip()
        if not cleaned or len(cleaned) > 64 or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            self.close_connection = True
            raise VaultError(
                "INVALID_PROFILE_HEADER",
                "X-Vault-User header must be a printable name between 1 and 64 characters.",
                status_code=HTTPStatus.BAD_REQUEST,
            )
        return cleaned

    def _read_json_body(
        self,
        *,
        allow_empty: bool,
        max_bytes: int = MAX_BODY_BYTES,
    ) -> dict[str, Any]:
        transfer_encoding = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in transfer_encoding:
            self.close_connection = True
            raise VaultError(
                "UNSUPPORTED_ENCODING",
                "Chunked request bodies are not supported.",
                status_code=HTTPStatus.BAD_REQUEST,
            )

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            if allow_empty:
                return {}
            raise VaultError(
                "INVALID_JSON",
                "Request body must be valid JSON.",
                status_code=HTTPStatus.BAD_REQUEST,
            )

        try:
            content_length = int(content_length_raw.strip())
        except ValueError as exc:
            self.close_connection = True
            raise VaultError(
                "INVALID_CONTENT_LENGTH",
                "Invalid Content-Length header.",
                status_code=HTTPStatus.BAD_REQUEST,
            ) from exc

        if content_length < 0:
            self.close_connection = True
            raise VaultError(
                "INVALID_CONTENT_LENGTH",
                "Content-Length cannot be negative.",
                status_code=HTTPStatus.BAD_REQUEST,
            )
        if content_length > max_bytes:
            self.close_connection = True
            raise VaultError(
                "PAYLOAD_TOO_LARGE",
                f"Request body exceeds maximum size of {max_bytes} bytes.",
                status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )

        raw = self.rfile.read(content_length) if content_length > 0 else b""
        if not raw.strip():
            if allow_empty:
                return {}
            raise VaultError(
                "INVALID_JSON",
                "Request body must be a JSON object.",
                status_code=HTTPStatus.BAD_REQUEST,
            )

        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError) as exc:
            raise VaultError(
                "INVALID_JSON",
                "Request body contains invalid JSON.",
                status_code=HTTPStatus.BAD_REQUEST,
            ) from exc

        if not isinstance(parsed, dict):
            raise VaultError(
                "INVALID_JSON",
                "Request body must be a JSON object.",
                status_code=HTTPStatus.BAD_REQUEST,
            )
        return parsed

    def _split_url(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urlsplit(self.path)
        return parsed.path, parse_qs(parsed.query)

    def _serve_static(self, raw_path: str) -> None:
        if "\x00" in raw_path:
            self._send_error_json(HTTPStatus.FORBIDDEN, "FORBIDDEN", "Access denied.")
            return

        # Decode iteratively to catch double-encoded traversal like %252e%252e.
        decoded = raw_path
        for _ in range(3):
            next_decoded = unquote(decoded)
            if next_decoded == decoded:
                break
            decoded = next_decoded

        if "\x00" in decoded or "\\" in decoded:
            self._send_error_json(HTTPStatus.FORBIDDEN, "FORBIDDEN", "Access denied.")
            return

        parts = [part for part in decoded.split("/") if part not in ("", ".")]
        if any(part == ".." for part in parts):
            self._send_error_json(HTTPStatus.FORBIDDEN, "FORBIDDEN", "Access denied.")
            return

        relative = Path(*parts) if parts else Path("index.html")
        candidate = (PUBLIC_DIR / relative).resolve()

        if not candidate.is_relative_to(PUBLIC_DIR):
            self._send_error_json(HTTPStatus.FORBIDDEN, "FORBIDDEN", "Access denied.")
            return
        if candidate.is_dir():
            candidate = (candidate / "index.html").resolve()
            if not candidate.is_relative_to(PUBLIC_DIR):
                self._send_error_json(HTTPStatus.FORBIDDEN, "FORBIDDEN", "Access denied.")
                return
        if not candidate.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "NOT_FOUND", "Resource not found.")
            return

        data = candidate.read_bytes()
        content_type = _guess_content_type(candidate)
        extra_headers: dict[str, str] = {}
        if relative.as_posix() == "sw.js":
            extra_headers["Service-Worker-Allowed"] = "/"
            content_type = "application/javascript; charset=utf-8"

        self._send_bytes(
            HTTPStatus.OK,
            data,
            content_type,
            cache_control="no-cache",
            extra_headers=extra_headers or None,
        )

    def _safe_notify_normal_save(self, user_id: int, result: dict[str, Any]) -> None:
        try:
            day = result["day"]
            dashboard = result["dashboard"]
            self.server.notification_service.on_normal_save(
                user_id=user_id,
                day_number=int(day["day_number"]),
                amount=float(day["saved_amount"]),
                completed_days=int(dashboard["completed_days"]),
            )
        except Exception as exc:
            sys.stderr.write(f"[365Vault] Normal-save notification error: {exc!r}\n")

    def _safe_notify_strike_out(self, user_id: int, result: dict[str, Any]) -> None:
        try:
            day = result["day"]
            dashboard = result["dashboard"]
            self.server.notification_service.on_strike_out(
                user_id=user_id,
                day_number=int(day["day_number"]),
                amount=float(day["saved_amount"]),
                target_amount=int(day["target_amount"]),
                completed_days=int(dashboard["completed_days"]),
            )
        except Exception as exc:
            sys.stderr.write(f"[365Vault] Strike-out notification error: {exc!r}\n")

    def _handle_update_preferences(self) -> None:
        user = self._personal_user()
        payload = self._read_json_body(allow_empty=False)
        prefs = self.server.vault_db.update_notification_preferences(user["id"], payload)
        self._send_json(HTTPStatus.OK, {"ok": True, "preferences": prefs})

    def _handle_update_profile_name(self) -> None:
        payload = self._read_json_body(allow_empty=False)
        user = self.server.vault_db.update_personal_display_name(payload.get("display_name"))
        self._send_json(HTTPStatus.OK, {"ok": True, "user": user})

    def do_GET(self) -> None:  # noqa: N802
        path, query = self._split_url()
        try:
            if path == "/favicon.ico":
                self._send_bytes(
                    HTTPStatus.OK,
                    FAVICON_SVG,
                    "image/svg+xml",
                    cache_control="public, max-age=86400",
                )
                return
            if path.startswith("/api/"):
                self._validate_vault_user_header()
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if path == "/api/session":
                user = self._personal_user()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "mode": "personal_name_only", "user": user},
                )
                return
            if path == "/api/challenge":
                self._send_json(HTTPStatus.OK, self.server.vault_db.get_challenge_info())
                return
            if path == "/api/profile":
                user = self._personal_user()
                self._send_json(HTTPStatus.OK, {"ok": True, "user": user})
                return
            if path == "/api/notifications/vapid-public-key":
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "public_key": self.server.notification_service.public_key},
                )
                return

            if path == "/api/state":
                user = self._personal_user()
                state = self.server.vault_db.get_state(user["id"])
                self._send_json(HTTPStatus.OK, state)
                return
            if path == "/api/reports/monthly":
                user = self._personal_user()
                state = self.server.vault_db.get_state(user["id"])
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "challenge": state["challenge"],
                        "dashboard": state["dashboard"],
                        "monthly_reports": state["monthly_reports"],
                    },
                )
                return
            if path == "/api/reports/export/pdf":
                user = self._personal_user()
                state = self.server.vault_db.get_state(user["id"])
                pdf_bytes = generate_pdf_report(state)
                self._send_bytes(
                    HTTPStatus.OK,
                    pdf_bytes,
                    "application/pdf",
                    cache_control="no-store",
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="365vault-report.pdf"',
                    },
                )
                return
            if path == "/api/reports/export/xlsx":
                user = self._personal_user()
                state = self.server.vault_db.get_state(user["id"])
                xlsx_bytes = generate_xlsx_report(state)
                self._send_bytes(
                    HTTPStatus.OK,
                    xlsx_bytes,
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    cache_control="no-store",
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="365vault-report.xlsx"',
                    },
                )
                return
            if path == "/api/backup":
                user = self._personal_user()
                backup_payload = self.server.vault_db.export_backup(user["id"])
                body = json.dumps(backup_payload, indent=2, ensure_ascii=False).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    body,
                    "application/json; charset=utf-8",
                    cache_control="no-store",
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="365vault-backup.json"',
                    },
                )
                return

            if path == "/api/notifications/preferences":
                user = self._personal_user()
                prefs = self.server.vault_db.get_notification_preferences(user["id"])
                self._send_json(HTTPStatus.OK, {"ok": True, "preferences": prefs})
                return
            if path == "/api/notifications/subscriptions":
                user = self._personal_user()
                subs = self.server.vault_db.list_push_subscriptions(user["id"], include_secrets=False)
                self._send_json(HTTPStatus.OK, {"ok": True, "subscriptions": subs})
                return
            if path == "/api/notifications/history":
                user = self._personal_user()
                raw_limit = query.get("limit", ["50"])[0]
                try:
                    limit = int(raw_limit)
                except ValueError:
                    limit = 50
                logs = self.server.vault_db.get_notification_history(user["id"], limit=limit)
                self._send_json(HTTPStatus.OK, {"ok": True, "notifications": logs})
                return

            if (
                path in (
                    "/api/profile/name",
                    "/api/restore",
                    "/api/notifications/subscribe",
                    "/api/notifications/unsubscribe",
                    "/api/notifications/test",
                )
                or DAY_ACTION_RE.match(path)
            ):
                self._send_error_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "METHOD_NOT_ALLOWED",
                    "Method not allowed for this endpoint.",
                )
                return

            if path.startswith("/api/"):
                self._send_error_json(
                    HTTPStatus.NOT_FOUND,
                    "NOT_FOUND",
                    "API endpoint not found.",
                )
                return

            self._serve_static(path)
        except VaultError as exc:
            self._send_error_json(exc.status_code, exc.code, exc.message)
        except Exception as exc:  # pragma: no cover - defensive fallback
            sys.stderr.write(f"[365Vault] Unhandled GET error: {exc!r}\n")
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An unexpected server error occurred.",
            )

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_PUT(self) -> None:  # noqa: N802
        path, _ = self._split_url()
        try:
            if path.startswith("/api/"):
                self._validate_vault_user_header()
            if path == "/api/profile/name":
                self._handle_update_profile_name()
                return
            if path == "/api/notifications/preferences":
                self._handle_update_preferences()
                return
            self.close_connection = True
            if path.startswith("/api/"):
                self._send_error_json(
                    HTTPStatus.NOT_FOUND,
                    "NOT_FOUND",
                    "API endpoint not found.",
                )
                return
            self._send_error_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                "METHOD_NOT_ALLOWED",
                "Method not allowed.",
            )
        except VaultError as exc:
            self._send_error_json(exc.status_code, exc.code, exc.message)
        except Exception as exc:  # pragma: no cover - defensive fallback
            sys.stderr.write(f"[365Vault] Unhandled PUT error: {exc!r}\n")
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An unexpected server error occurred.",
            )

    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._split_url()
        try:
            if path.startswith("/api/"):
                self._validate_vault_user_header()
            if path == "/api/profile/name":
                self._handle_update_profile_name()
                return

            if path == "/api/restore":
                user = self._personal_user()
                payload = self._read_json_body(allow_empty=False, max_bytes=MAX_RESTORE_BODY_BYTES)
                result = self.server.vault_db.restore_backup(user["id"], payload)
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/notifications/preferences":
                self._handle_update_preferences()
                return

            if path == "/api/notifications/subscribe":
                user = self._personal_user()
                payload = self._read_json_body(allow_empty=False)
                keys = payload.get("keys") if isinstance(payload.get("keys"), dict) else {}
                p256dh = keys.get("p256dh") if "p256dh" in keys else payload.get("p256dh")
                auth = keys.get("auth") if "auth" in keys else payload.get("auth")
                user_agent = payload.get("user_agent") or self.headers.get("User-Agent")
                sub = self.server.vault_db.save_push_subscription(
                    user_id=user["id"],
                    endpoint=payload.get("endpoint"),
                    p256dh=p256dh,
                    auth=auth,
                    user_agent=user_agent,
                )
                prefs = self.server.vault_db.get_notification_preferences(user["id"])
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "subscription": sub, "preferences": prefs},
                )
                return

            if path == "/api/notifications/unsubscribe":
                user = self._personal_user()
                payload = self._read_json_body(allow_empty=False)
                removed = self.server.vault_db.delete_push_subscription(
                    user_id=user["id"],
                    endpoint=payload.get("endpoint"),
                )
                prefs = self.server.vault_db.get_notification_preferences(user["id"])
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "removed": removed, "preferences": prefs},
                )
                return

            if path == "/api/notifications/test":
                user = self._personal_user()
                self._read_json_body(allow_empty=True)
                result = self.server.notification_service.send_test_notification(user["id"])
                self._send_json(HTTPStatus.OK, {"ok": True, "result": result})
                return

            if path in (
                "/api/health",
                "/api/session",
                "/api/challenge",
                "/api/profile",
                "/api/state",
                "/api/reports/monthly",
                "/api/reports/export/pdf",
                "/api/reports/export/xlsx",
                "/api/backup",
                "/api/notifications/vapid-public-key",
                "/api/notifications/subscriptions",
                "/api/notifications/history",
            ):
                self.close_connection = True
                self._send_error_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "METHOD_NOT_ALLOWED",
                    "Use GET for this endpoint.",
                )
                return

            match = DAY_ACTION_RE.match(path)
            if not match:
                self.close_connection = True
                if path.startswith("/api/"):
                    self._send_error_json(
                        HTTPStatus.NOT_FOUND,
                        "NOT_FOUND",
                        "API endpoint not found.",
                    )
                    return
                self._send_error_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "METHOD_NOT_ALLOWED",
                    "Method not allowed.",
                )
                return

            day_segment, action = match.groups()
            if not INT_RE.match(day_segment):
                self.close_connection = True
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_DAY_NUMBER",
                    "Day number must be an integer between 1 and 365.",
                )
                return

            user = self._personal_user()
            day_number = int(day_segment)

            if action == "normal-save":
                payload = self._read_json_body(allow_empty=True)
                result = self.server.vault_db.normal_save(
                    user_id=user["id"],
                    day_number=day_number,
                    idempotency_key=payload.get("idempotency_key"),
                )
                self._safe_notify_normal_save(user["id"], result)
                self._send_json(HTTPStatus.OK, result)
                return

            payload = self._read_json_body(allow_empty=False)
            if "amount" not in payload:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_AMOUNT",
                    "Strike Out amount is required.",
                )
                return
            result = self.server.vault_db.strike_out(
                user_id=user["id"],
                day_number=day_number,
                amount=payload.get("amount"),
                idempotency_key=payload.get("idempotency_key"),
            )
            self._safe_notify_strike_out(user["id"], result)
            self._send_json(HTTPStatus.OK, result)
        except VaultError as exc:
            self._send_error_json(exc.status_code, exc.code, exc.message)
        except Exception as exc:  # pragma: no cover - defensive fallback
            sys.stderr.write(f"[365Vault] Unhandled POST error: {exc!r}\n")
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An unexpected server error occurred.",
            )


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    db_path: str | os.PathLike[str] | None = None,
    now_provider: Callable[[], datetime] | None = None,
    notification_service: NotificationService | None = None,
) -> VaultHTTPServer:
    """Create and return a configured 365Vault HTTP server instance."""
    vault_db = VaultDB(db_path=db_path, now_provider=now_provider)
    vault_db.get_or_create_personal_user()
    notif_service = notification_service or NotificationService(vault_db=vault_db)
    return VaultHTTPServer(
        (host, port),
        VaultRequestHandler,
        vault_db=vault_db,
        notification_service=notif_service,
    )


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    db_path = os.environ.get("DB_PATH")
    server = create_server(host=host, port=port, db_path=db_path)

    if os.environ.get("DISABLE_SCHEDULER") != "1":
        server.notification_service.start()

    print(
        f"365Vault 🚀 running at http://{host}:{server.server_port} "
        f"(DB: {server.vault_db.db_path})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down 365Vault...")
    finally:
        server.notification_service.stop()
        server.server_close()


if __name__ == "__main__":
    main()
