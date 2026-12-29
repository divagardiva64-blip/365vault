"""SQLite storage, authentication, date validation, and analytics for 365Vault."""

from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CHALLENGE_NAME = "365Vault"
CHALLENGE_SUBTITLE = "365 Days Money Saving Challenge"
CHALLENGE_TAGLINE = "One Day. One Saving. One Big Goal."
CHALLENGE_START_DATE = date(2027, 1, 1)
CHALLENGE_END_DATE = date(2027, 12, 31)
TOTAL_DAYS = (CHALLENGE_END_DATE - CHALLENGE_START_DATE).days + 1  # 365
TARGET_TOTAL = TOTAL_DAYS * (TOTAL_DAYS + 1) // 2  # 66,795

MAX_STRIKE_OUT_AMOUNT = 10_000_000.0
MAX_IDEMPOTENCY_KEY_LENGTH = 128
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 days
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
BACKUP_SCHEMA_VERSION = 2

BUSY_TIMEOUT_MS = 10_000
DEFAULT_RELATIVE_DB_PATH = Path("data") / "365vault.db"
BASE_DIR = Path(__file__).resolve().parent

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PERSONAL_USERNAME = "vault_owner"
REMINDER_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
VALID_BROWSER_PERMISSIONS = ("default", "granted", "denied", "unsupported")
LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_ENDPOINT_LENGTH = 2048
MONTH_NAMES = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


class VaultError(Exception):
    """Base application error carrying an HTTP status code and machine code."""

    status_code: int = 400

    def __init__(self, code: str, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class ValidationError(VaultError):
    """Raised when client input fails validation (HTTP 400)."""

    status_code = 400


class UnauthorizedError(VaultError):
    """Raised when authentication is required or invalid (HTTP 401)."""

    status_code = 401


class ForbiddenError(VaultError):
    """Raised when an action is forbidden by challenge rules (HTTP 403)."""

    status_code = 403


class ConflictError(VaultError):
    """Raised when an operation violates current vault state (HTTP 409)."""

    status_code = 409


def resolve_db_path(db_path: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the database path from explicit argument, DB_PATH env var, or default."""
    raw = db_path if db_path is not None else os.environ.get("DB_PATH")
    if raw:
        return Path(raw).expanduser().resolve()
    return (BASE_DIR / DEFAULT_RELATIVE_DB_PATH).resolve()


def resolve_challenge_tz(tz_name: str | None = None) -> timezone | ZoneInfo:
    """Resolve the timezone used for challenge day unlocking."""
    name = tz_name or os.environ.get("CHALLENGE_TZ") or "Asia/Kolkata"
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if name == "Asia/Kolkata":
            return timezone(timedelta(hours=5, minutes=30), name="IST")
        return timezone.utc


def day_scheduled_date(day_number: int) -> date:
    """Return the calendar date for a given challenge day (1..365)."""
    return CHALLENGE_START_DATE + timedelta(days=day_number - 1)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _format_human_date(d: date) -> str:
    return f"{d.strftime('%B')} {d.day}, {d.year}"


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, n_s, r_s, p_s, salt_hex, hash_hex = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _validate_day_number(day_number: Any) -> int:
    if isinstance(day_number, bool) or not isinstance(day_number, int):
        raise ValidationError("INVALID_DAY_NUMBER", "Day number must be an integer between 1 and 365.")
    if not (1 <= day_number <= TOTAL_DAYS):
        raise ValidationError("INVALID_DAY_NUMBER", f"Day number must be between 1 and {TOTAL_DAYS}.")
    return day_number


def _validate_strike_out_amount(amount: Any) -> float:
    if isinstance(amount, bool) or not isinstance(amount, (int, float)):
        raise ValidationError("INVALID_AMOUNT", "Strike Out amount must be a positive number.")
    value = float(amount)
    if not math.isfinite(value):
        raise ValidationError("INVALID_AMOUNT", "Strike Out amount must be a finite number.")
    if value <= 0:
        raise ValidationError("INVALID_AMOUNT", "Strike Out amount must be greater than 0.")
    if value > MAX_STRIKE_OUT_AMOUNT:
        raise ValidationError(
            "INVALID_AMOUNT",
            f"Strike Out amount cannot exceed {int(MAX_STRIKE_OUT_AMOUNT):,}.",
        )
    rounded = round(value, 2)
    if rounded <= 0:
        raise ValidationError("INVALID_AMOUNT", "Strike Out amount must be at least 0.01.")
    return rounded


def _validate_idempotency_key(idempotency_key: Any) -> str | None:
    if idempotency_key is None:
        return None
    if not isinstance(idempotency_key, str):
        raise ValidationError("INVALID_IDEMPOTENCY_KEY", "Idempotency key must be a string.")
    cleaned = idempotency_key.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_IDEMPOTENCY_KEY_LENGTH:
        raise ValidationError(
            "INVALID_IDEMPOTENCY_KEY",
            f"Idempotency key must be at most {MAX_IDEMPOTENCY_KEY_LENGTH} characters.",
        )
    return cleaned


def _validate_username(username: Any) -> str:
    if not isinstance(username, str):
        raise ValidationError("INVALID_USERNAME", "Username must be a string.")
    cleaned = username.strip()
    if not USERNAME_RE.match(cleaned):
        raise ValidationError(
            "INVALID_USERNAME",
            "Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.",
        )
    return cleaned.lower()


def _validate_email(email: Any) -> str | None:
    if email is None:
        return None
    if not isinstance(email, str):
        raise ValidationError("INVALID_EMAIL", "Email must be a string.")
    cleaned = email.strip().lower()
    if not cleaned:
        return None
    if len(cleaned) > 120 or not EMAIL_RE.match(cleaned):
        raise ValidationError("INVALID_EMAIL", "Please enter a valid email address.")
    return cleaned


def _validate_display_name(display_name: Any, fallback_username: str) -> str:
    if display_name is None:
        return fallback_username
    if not isinstance(display_name, str):
        raise ValidationError("INVALID_DISPLAY_NAME", "Display name must be a string.")
    cleaned = display_name.strip()
    if not cleaned:
        return fallback_username
    if len(cleaned) > 64:
        raise ValidationError("INVALID_DISPLAY_NAME", "Display name must be at most 64 characters.")
    return cleaned


def _validate_password(password: Any) -> str:
    if not isinstance(password, str):
        raise ValidationError("INVALID_PASSWORD", "Password must be a string.")
    if len(password) < 8:
        raise ValidationError("INVALID_PASSWORD", "Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("INVALID_PASSWORD", "Password must be at most 128 characters long.")
    return password


def _b64url_decode(value: str) -> bytes:
    cleaned = value.strip()
    if not cleaned or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", cleaned):
        raise ValueError("Invalid base64url string.")
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def _validate_reminder_time(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("INVALID_REMINDER_TIME", "Reminder time must be in HH:MM (24-hour) format.")
    cleaned = value.strip()
    if not REMINDER_TIME_RE.match(cleaned):
        raise ValidationError("INVALID_REMINDER_TIME", "Reminder time must be in HH:MM (24-hour) format.")
    return cleaned


def _validate_timezone(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("INVALID_TIMEZONE", "Timezone must be a non-empty string.")
    cleaned = value.strip()
    if len(cleaned) > 64:
        raise ValidationError("INVALID_TIMEZONE", "Timezone identifier is too long.")
    if cleaned in ("Asia/Kolkata", "IST", "UTC"):
        return "Asia/Kolkata" if cleaned == "IST" else cleaned
    try:
        ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise ValidationError("INVALID_TIMEZONE", f"Unknown timezone: {cleaned}.") from exc
    return cleaned


def _validate_browser_permission(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in VALID_BROWSER_PERMISSIONS:
        raise ValidationError(
            "INVALID_PERMISSION",
            "Browser permission must be one of: default, granted, denied, unsupported.",
        )
    return value.strip()


def _validate_bool_field(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError("INVALID_PREFERENCE", f"{field_name} must be a boolean.")
    return value


def _validate_push_endpoint(endpoint: Any) -> str:
    if not isinstance(endpoint, str):
        raise ValidationError("INVALID_SUBSCRIPTION", "Push endpoint must be a URL string.")
    cleaned = endpoint.strip()
    if not cleaned or len(cleaned) > MAX_ENDPOINT_LENGTH or any(ch.isspace() for ch in cleaned):
        raise ValidationError("INVALID_SUBSCRIPTION", "Push endpoint URL is invalid.")
    parsed = urlsplit(cleaned)
    if not parsed.hostname:
        raise ValidationError("INVALID_SUBSCRIPTION", "Push endpoint must include a hostname.")
    if parsed.scheme == "https":
        return cleaned
    if parsed.scheme == "http" and parsed.hostname.lower() in LOCALHOST_HOSTS:
        return cleaned
    raise ValidationError(
        "INVALID_SUBSCRIPTION",
        "Push endpoint must use HTTPS (or HTTP only on localhost).",
    )


def _validate_p256dh(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("INVALID_SUBSCRIPTION", "Subscription p256dh key is required.")
    cleaned = value.strip()
    try:
        raw = _b64url_decode(cleaned)
    except ValueError as exc:
        raise ValidationError("INVALID_SUBSCRIPTION", "Subscription p256dh key is not valid base64url.") from exc
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValidationError(
            "INVALID_SUBSCRIPTION",
            "Subscription p256dh key must be a 65-byte uncompressed P-256 public key.",
        )
    return cleaned.rstrip("=")


def _validate_auth_secret(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("INVALID_SUBSCRIPTION", "Subscription auth secret is required.")
    cleaned = value.strip()
    try:
        raw = _b64url_decode(cleaned)
    except ValueError as exc:
        raise ValidationError("INVALID_SUBSCRIPTION", "Subscription auth secret is not valid base64url.") from exc
    if len(raw) != 16:
        raise ValidationError(
            "INVALID_SUBSCRIPTION",
            "Subscription auth secret must be 16 bytes.",
        )
    return cleaned.rstrip("=")


def _compute_backup_checksum(data: dict[str, Any]) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _row_to_user(row: sqlite3.Row) -> dict[str, Any]:
    keys = set(row.keys())
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "display_name": str(row["display_name"]),
        "email": row["email"],
        "firebase_uid": row["firebase_uid"] if "firebase_uid" in keys else None,
        "picture_url": row["picture_url"] if "picture_url" in keys else None,
        "created_at": str(row["created_at"]),
    }


def _row_to_day(row: sqlite3.Row, today: date) -> dict[str, Any]:
    day_num = int(row["day_number"])
    sched = day_scheduled_date(day_num)
    status = str(row["status"])
    is_completed = status == "completed"
    is_future = sched > today
    is_today = sched == today
    is_missed = status == "pending" and sched < today
    is_locked = is_completed or is_future
    can_save = status == "pending" and not is_future
    return {
        "day_number": day_num,
        "scheduled_date": sched.isoformat(),
        "month": sched.month,
        "target_amount": int(row["target_amount"]),
        "status": status,
        "save_type": row["save_type"],
        "saved_amount": round(float(row["saved_amount"]), 2) if row["saved_amount"] is not None else None,
        "completed_at": row["completed_at"],
        "is_completed": is_completed,
        "is_future": is_future,
        "is_today": is_today,
        "is_missed": is_missed,
        "is_locked": is_locked,
        "can_save": can_save,
    }


def _row_to_transaction(row: sqlite3.Row) -> dict[str, Any]:
    day_num = int(row["day_number"])
    return {
        "id": int(row["id"]),
        "day_number": day_num,
        "scheduled_date": day_scheduled_date(day_num).isoformat(),
        "save_type": str(row["save_type"]),
        "amount": round(float(row["amount"]), 2),
        "created_at": str(row["created_at"]),
    }


def _compute_longest_streak(completed_days: set[int]) -> int:
    if not completed_days:
        return 0
    longest = 0
    current = 0
    for day in range(1, TOTAL_DAYS + 1):
        if day in completed_days:
            current += 1
            if current > longest:
                longest = current
        else:
            current = 0
    return longest


def _build_monthly_reports(days: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[int, dict[str, Any]] = {}
    for m in range(1, 13):
        buckets[m] = {
            "month": m,
            "label": f"{MONTH_NAMES[m - 1]} 2027",
            "days_count": 0,
            "target_total": 0,
            "saved_total": 0.0,
            "completed_days": 0,
            "normal_days": 0,
            "strike_out_days": 0,
            "remaining_days": 0,
            "missed_days": 0,
            "locked_days": 0,
            "progress_percent": 0.0,
        }

    for day in days:
        b = buckets[day["month"]]
        b["days_count"] += 1
        b["target_total"] += day["target_amount"]
        if day["status"] == "completed":
            b["completed_days"] += 1
            b["saved_total"] += float(day["saved_amount"] or 0.0)
            if day["save_type"] == "strike_out":
                b["strike_out_days"] += 1
            else:
                b["normal_days"] += 1
        else:
            b["remaining_days"] += 1
            if day["is_missed"]:
                b["missed_days"] += 1
            if day["is_locked"]:
                b["locked_days"] += 1

    reports: list[dict[str, Any]] = []
    for m in range(1, 13):
        b = buckets[m]
        b["saved_total"] = round(b["saved_total"], 2)
        if b["target_total"] > 0:
            b["progress_percent"] = round(min((b["saved_total"] / b["target_total"]) * 100.0, 100.0), 2)
        reports.append(b)
    return reports


def _build_badges(
    dashboard: dict[str, Any],
    days: list[dict[str, Any]],
    monthly_reports: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    completed_set = {d["day_number"] for d in days if d["status"] == "completed"}
    completed_count = len(completed_set)
    longest_streak = _compute_longest_streak(completed_set)
    total_savings = float(dashboard["total_savings"])
    progress = float(dashboard["progress_percent"])
    has_perfect_month = any(
        m["days_count"] > 0 and m["completed_days"] == m["days_count"] for m in monthly_reports
    )
    strike_used = bool(dashboard["strike_out_used"])

    return [
        {
            "id": "first_save",
            "title": "First Step",
            "description": "Complete your first savings day.",
            "icon": "spark",
            "unlocked": completed_count >= 1,
            "current": min(completed_count, 1),
            "target": 1,
        },
        {
            "id": "streak_7",
            "title": "7-Day Streak",
            "description": "Save 7 consecutive challenge days.",
            "icon": "flame",
            "unlocked": longest_streak >= 7,
            "current": min(longest_streak, 7),
            "target": 7,
        },
        {
            "id": "streak_30",
            "title": "30-Day Discipline",
            "description": "Save 30 consecutive challenge days.",
            "icon": "shield",
            "unlocked": longest_streak >= 30,
            "current": min(longest_streak, 30),
            "target": 30,
        },
        {
            "id": "days_100",
            "title": "100-Day Club",
            "description": "Complete 100 days of your 365Vault challenge.",
            "icon": "medal",
            "unlocked": completed_count >= 100,
            "current": min(completed_count, 100),
            "target": 100,
        },
        {
            "id": "days_200",
            "title": "200-Day Legend",
            "description": "Complete 200 days of your 365Vault challenge.",
            "icon": "crown",
            "unlocked": completed_count >= 200,
            "current": min(completed_count, 200),
            "target": 200,
        },
        {
            "id": "milestone_25",
            "title": "Quarter Vault",
            "description": "Reach 25% of the ₹66,795 target.",
            "icon": "coin",
            "unlocked": progress >= 25.0,
            "current": round(min(total_savings, TARGET_TOTAL * 0.25), 2),
            "target": round(TARGET_TOTAL * 0.25, 2),
        },
        {
            "id": "milestone_50",
            "title": "Halfway Hero",
            "description": "Reach 50% of the ₹66,795 target.",
            "icon": "star",
            "unlocked": progress >= 50.0,
            "current": round(min(total_savings, TARGET_TOTAL * 0.50), 2),
            "target": round(TARGET_TOTAL * 0.50, 2),
        },
        {
            "id": "milestone_75",
            "title": "Final Stretch",
            "description": "Reach 75% of the ₹66,795 target.",
            "icon": "rocket",
            "unlocked": progress >= 75.0,
            "current": round(min(total_savings, TARGET_TOTAL * 0.75), 2),
            "target": round(TARGET_TOTAL * 0.75, 2),
        },
        {
            "id": "strike_out_used",
            "title": "Power Play",
            "description": "Use your one-time Strike Out strategically.",
            "icon": "bolt",
            "unlocked": strike_used,
            "current": 1 if strike_used else 0,
            "target": 1,
        },
        {
            "id": "month_complete",
            "title": "Perfect Month",
            "description": "Complete every day of any month in 2027.",
            "icon": "calendar",
            "unlocked": has_perfect_month,
            "current": 1 if has_perfect_month else 0,
            "target": 1,
        },
        {
            "id": "goal_complete",
            "title": "365Vault Champion",
            "description": "Complete all 365 days of the 2027 challenge.",
            "icon": "trophy",
            "unlocked": completed_count >= TOTAL_DAYS,
            "current": completed_count,
            "target": TOTAL_DAYS,
        },
    ]


class VaultDB:
    """Thread-safe SQLite repository enforcing auth, date locks, and 365Vault invariants."""

    def __init__(
        self,
        db_path: str | os.PathLike[str] | None = None,
        *,
        now_provider: Callable[[], datetime] | None = None,
        tz_name: str | None = None,
    ) -> None:
        self.db_path = resolve_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.challenge_tz = resolve_challenge_tz(tz_name)
        self._now_provider = now_provider
        self._init_db()

    def _current_datetime(self) -> datetime:
        if self._now_provider is not None:
            dt = self._now_provider()
            return dt.astimezone(self.challenge_tz) if dt.tzinfo else dt.replace(tzinfo=self.challenge_tz)
        override = os.environ.get("NOW_OVERRIDE")
        if override:
            parsed = datetime.fromisoformat(override.replace("Z", "+00:00"))
            return parsed.astimezone(self.challenge_tz) if parsed.tzinfo else parsed.replace(tzinfo=self.challenge_tz)
        return datetime.now(self.challenge_tz)

    def _today(self) -> date:
        return self._current_datetime().date()

    def get_challenge_info(self) -> dict[str, Any]:
        """Return official challenge schedule and live phase metadata."""
        now_dt = self._current_datetime()
        today = now_dt.date()
        start_dt = datetime(
            CHALLENGE_START_DATE.year,
            CHALLENGE_START_DATE.month,
            CHALLENGE_START_DATE.day,
            0,
            0,
            0,
            tzinfo=self.challenge_tz,
        )
        end_dt = datetime(
            CHALLENGE_END_DATE.year,
            CHALLENGE_END_DATE.month,
            CHALLENGE_END_DATE.day,
            23,
            59,
            59,
            tzinfo=self.challenge_tz,
        )

        if today < CHALLENGE_START_DATE:
            phase = "pre_challenge"
            active_day_number = None
            seconds_until_start = max(0, int((start_dt - now_dt).total_seconds()))
        elif today <= CHALLENGE_END_DATE:
            phase = "active"
            active_day_number = (today - CHALLENGE_START_DATE).days + 1
            seconds_until_start = 0
        else:
            phase = "completed"
            active_day_number = None
            seconds_until_start = 0

        tz_key = getattr(self.challenge_tz, "key", None) or self.challenge_tz.tzname(now_dt) or "IST"
        return {
            "name": CHALLENGE_NAME,
            "subtitle": CHALLENGE_SUBTITLE,
            "tagline": CHALLENGE_TAGLINE,
            "start_date": CHALLENGE_START_DATE.isoformat(),
            "end_date": CHALLENGE_END_DATE.isoformat(),
            "start_label": _format_human_date(CHALLENGE_START_DATE),
            "end_label": _format_human_date(CHALLENGE_END_DATE),
            "start_iso": start_dt.isoformat(),
            "end_iso": end_dt.isoformat(),
            "timezone": tz_key,
            "server_now": now_dt.isoformat(),
            "today_date": today.isoformat(),
            "phase": phase,
            "active_day_number": active_day_number,
            "seconds_until_start": seconds_until_start,
            "total_days": TOTAL_DAYS,
            "target_total": TARGET_TOTAL,
        }

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    display_name TEXT NOT NULL,
                    email TEXT UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_days (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    day_number INTEGER NOT NULL CHECK (day_number BETWEEN 1 AND 365),
                    target_amount INTEGER NOT NULL CHECK (target_amount = day_number),
                    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed')),
                    save_type TEXT CHECK (save_type IN ('normal', 'strike_out') OR save_type IS NULL),
                    saved_amount REAL,
                    completed_at TEXT,
                    PRIMARY KEY (user_id, day_number),
                    CHECK (
                        (status = 'pending' AND save_type IS NULL AND saved_amount IS NULL AND completed_at IS NULL)
                        OR
                        (status = 'completed' AND save_type IS NOT NULL AND saved_amount IS NOT NULL AND saved_amount > 0 AND completed_at IS NOT NULL)
                    )
                );
                """
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_user_single_strike_out
                ON user_days(user_id, save_type)
                WHERE save_type = 'strike_out';
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_strike_out_usage (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    day_number INTEGER NOT NULL,
                    amount REAL NOT NULL CHECK (amount > 0),
                    used_at TEXT NOT NULL,
                    UNIQUE (user_id, day_number),
                    FOREIGN KEY (user_id, day_number) REFERENCES user_days(user_id, day_number)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    day_number INTEGER NOT NULL,
                    save_type TEXT NOT NULL CHECK (save_type IN ('normal', 'strike_out')),
                    amount REAL NOT NULL CHECK (amount > 0),
                    idempotency_key TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (user_id, day_number),
                    UNIQUE (user_id, idempotency_key),
                    FOREIGN KEY (user_id, day_number) REFERENCES user_days(user_id, day_number)
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_user_transactions_user_id
                ON user_transactions(user_id, id DESC);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vapid_keys (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    private_pem TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_preferences (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
                    reminder_time TEXT NOT NULL DEFAULT '08:00',
                    timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
                    daily_reminder_enabled INTEGER NOT NULL DEFAULT 1 CHECK (daily_reminder_enabled IN (0, 1)),
                    missed_reminder_enabled INTEGER NOT NULL DEFAULT 1 CHECK (missed_reminder_enabled IN (0, 1)),
                    weekly_summary_enabled INTEGER NOT NULL DEFAULT 1 CHECK (weekly_summary_enabled IN (0, 1)),
                    monthly_report_enabled INTEGER NOT NULL DEFAULT 1 CHECK (monthly_report_enabled IN (0, 1)),
                    achievement_enabled INTEGER NOT NULL DEFAULT 1 CHECK (achievement_enabled IN (0, 1)),
                    browser_permission TEXT NOT NULL DEFAULT 'default' CHECK (browser_permission IN ('default', 'granted', 'denied', 'unsupported')),
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS push_subscriptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    endpoint TEXT NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    user_agent TEXT,
                    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
                    created_at TEXT NOT NULL,
                    last_success_at TEXT,
                    last_error TEXT,
                    UNIQUE (user_id, endpoint)
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user_active
                ON push_subscriptions(user_id, active);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    event_key TEXT NOT NULL,
                    category TEXT NOT NULL CHECK (category IN (
                        'challenge_start',
                        'daily_reminder',
                        'missed_reminder',
                        'weekly_summary',
                        'monthly_report',
                        'save_success',
                        'strike_out',
                        'achievement',
                        'test'
                    )),
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    url TEXT,
                    status TEXT NOT NULL CHECK (status IN ('logged', 'sent', 'partial', 'failed', 'no_subscription')),
                    delivered_count INTEGER NOT NULL DEFAULT 0,
                    failed_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE (user_id, event_key)
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_notification_logs_user_id
                ON notification_logs(user_id, id DESC);
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_oauth_states (
                    state TEXT PRIMARY KEY,
                    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'connect')),
                    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                    requested_services TEXT NOT NULL DEFAULT '[]',
                    code_verifier TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_accounts (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    google_sub TEXT NOT NULL UNIQUE,
                    email TEXT,
                    display_name TEXT,
                    picture_url TEXT,
                    encrypted_access_token TEXT,
                    encrypted_refresh_token TEXT,
                    token_expires_at TEXT,
                    granted_scopes TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'connected' CHECK (status IN ('connected', 'needs_reconnect', 'disconnected')),
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_integrations (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    sheets_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sheets_enabled IN (0, 1)),
                    sheets_spreadsheet_id TEXT,
                    sheets_spreadsheet_url TEXT,
                    sheets_last_sync_at TEXT,
                    sheets_status TEXT NOT NULL DEFAULT 'disconnected' CHECK (sheets_status IN ('disconnected', 'connected', 'needs_reconnect', 'error')),
                    sheets_error TEXT,
                    calendar_enabled INTEGER NOT NULL DEFAULT 0 CHECK (calendar_enabled IN (0, 1)),
                    calendar_id TEXT DEFAULT 'primary',
                    calendar_last_sync_at TEXT,
                    calendar_status TEXT NOT NULL DEFAULT 'disconnected' CHECK (calendar_status IN ('disconnected', 'connected', 'needs_reconnect', 'error')),
                    calendar_error TEXT,
                    drive_enabled INTEGER NOT NULL DEFAULT 0 CHECK (drive_enabled IN (0, 1)),
                    drive_folder_id TEXT,
                    drive_auto_backup INTEGER NOT NULL DEFAULT 0 CHECK (drive_auto_backup IN (0, 1)),
                    drive_last_backup_at TEXT,
                    drive_status TEXT NOT NULL DEFAULT 'disconnected' CHECK (drive_status IN ('disconnected', 'connected', 'needs_reconnect', 'error')),
                    drive_error TEXT,
                    gmail_enabled INTEGER NOT NULL DEFAULT 0 CHECK (gmail_enabled IN (0, 1)),
                    gmail_daily_enabled INTEGER NOT NULL DEFAULT 1 CHECK (gmail_daily_enabled IN (0, 1)),
                    gmail_missed_enabled INTEGER NOT NULL DEFAULT 1 CHECK (gmail_missed_enabled IN (0, 1)),
                    gmail_weekly_enabled INTEGER NOT NULL DEFAULT 1 CHECK (gmail_weekly_enabled IN (0, 1)),
                    gmail_monthly_enabled INTEGER NOT NULL DEFAULT 1 CHECK (gmail_monthly_enabled IN (0, 1)),
                    gmail_achievement_enabled INTEGER NOT NULL DEFAULT 1 CHECK (gmail_achievement_enabled IN (0, 1)),
                    gmail_status TEXT NOT NULL DEFAULT 'disconnected' CHECK (gmail_status IN ('disconnected', 'connected', 'needs_reconnect', 'error')),
                    gmail_error TEXT,
                    gmail_last_sent_at TEXT,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_sheet_synced_days (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    day_number INTEGER NOT NULL CHECK (day_number BETWEEN 1 AND 365),
                    row_index INTEGER,
                    synced_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, day_number)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_calendar_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    event_key TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    event_date TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (user_id, event_key)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS google_drive_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    file_id TEXT NOT NULL UNIQUE,
                    file_name TEXT NOT NULL,
                    file_type TEXT NOT NULL CHECK (file_type IN ('monthly_pdf', 'yearly_pdf', 'yearly_xlsx', 'backup_json')),
                    mime_type TEXT NOT NULL,
                    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('manual', 'auto')),
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    web_view_link TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_google_drive_files_user_id
                ON google_drive_files(user_id, id DESC);
                """
            )
            # Safe idempotent migration for Firebase Authentication columns on existing DBs
            user_cols = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(users);").fetchall()
            }
            if "firebase_uid" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN firebase_uid TEXT;")
            if "picture_url" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN picture_url TEXT;")
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_users_firebase_uid
                ON users(firebase_uid)
                WHERE firebase_uid IS NOT NULL;
                """
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _create_session_in_tx(self, conn: sqlite3.Connection, user_id: int) -> str:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires = now + timedelta(seconds=SESSION_TTL_SECONDS)
        raw_token = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?);
            """,
            (
                _hash_token(raw_token),
                user_id,
                now.isoformat().replace("+00:00", "Z"),
                expires.isoformat().replace("+00:00", "Z"),
            ),
        )
        return raw_token

    def register_user(
        self,
        username: Any,
        password: Any,
        display_name: Any = None,
        email: Any = None,
    ) -> tuple[dict[str, Any], str]:
        """Create a new user, seed 365 days in user_days, and start a session."""
        clean_username = _validate_username(username)
        clean_password = _validate_password(password)
        clean_email = _validate_email(email)
        clean_display = _validate_display_name(display_name, clean_username)
        pw_hash = _hash_password(clean_password)
        now = _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?;",
                (clean_username,),
            ).fetchone()
            if existing is not None:
                raise ConflictError("USERNAME_TAKEN", "That username is already registered.")

            if clean_email is not None:
                existing_email = conn.execute(
                    "SELECT id FROM users WHERE email = ?;",
                    (clean_email,),
                ).fetchone()
                if existing_email is not None:
                    raise ConflictError("EMAIL_TAKEN", "That email address is already registered.")

            cursor = conn.execute(
                """
                INSERT INTO users (username, display_name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (clean_username, clean_display, clean_email, pw_hash, now),
            )
            user_id = int(cursor.lastrowid)
            conn.executemany(
                "INSERT INTO user_days (user_id, day_number, target_amount) VALUES (?, ?, ?);",
                [(user_id, day, day) for day in range(1, TOTAL_DAYS + 1)],
            )
            raw_token = self._create_session_in_tx(conn, user_id)
            row = conn.execute(
                "SELECT id, username, display_name, email, firebase_uid, picture_url, created_at FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return _row_to_user(row), raw_token
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            msg = str(exc).lower()
            if "email" in msg:
                raise ConflictError("EMAIL_TAKEN", "That email address is already registered.") from exc
            raise ConflictError("USERNAME_TAKEN", "That username is already registered.") from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def login_user(self, identifier: Any, password: Any) -> tuple[dict[str, Any], str]:
        """Authenticate by username or email and return a fresh session token."""
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValidationError("INVALID_CREDENTIALS", "Username or email is required.")
        if not isinstance(password, str) or not password:
            raise ValidationError("INVALID_CREDENTIALS", "Password is required.")

        lookup = identifier.strip().lower()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT id, username, display_name, email, password_hash, firebase_uid, picture_url, created_at
                FROM users
                WHERE username = ? OR email = ?;
                """,
                (lookup, lookup),
            ).fetchone()
            if row is None or not _verify_password(password, str(row["password_hash"])):
                raise UnauthorizedError("INVALID_CREDENTIALS", "Invalid username/email or password.")

            # Opportunistically remove expired sessions for this user.
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?;",
                (int(row["id"]), _utc_now_iso()),
            )
            raw_token = self._create_session_in_tx(conn, int(row["id"]))
            conn.execute("COMMIT;")
            return _row_to_user(row), raw_token
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def authenticate_session(self, raw_token: str | None) -> dict[str, Any] | None:
        """Validate a session token and return the associated user dict if active."""
        if not raw_token or not isinstance(raw_token, str):
            return None
        token_hash = _hash_token(raw_token)
        now = _utc_now_iso()
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT u.id, u.username, u.display_name, u.email, u.firebase_uid, u.picture_url, u.created_at, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?;
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if str(row["expires_at"]) <= now:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?;", (token_hash,))
                return None
            return _row_to_user(row)
        finally:
            conn.close()

    def logout_session(self, raw_token: str | None) -> None:
        """Revoke an active session token."""
        if not raw_token or not isinstance(raw_token, str):
            return
        conn = self._connect()
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?;", (_hash_token(raw_token),))
        finally:
            conn.close()

    def _assert_day_unlocked(self, day_number: int) -> date:
        today = self._today()
        sched = day_scheduled_date(day_number)
        if today < CHALLENGE_START_DATE:
            raise ForbiddenError(
                "CHALLENGE_NOT_STARTED",
                f"Challenge has not started yet. Official start date is {_format_human_date(CHALLENGE_START_DATE)} (Asia/Kolkata).",
            )
        if sched > today:
            raise ForbiddenError(
                "FUTURE_DAY_LOCKED",
                f"Day {day_number} is scheduled for {_format_human_date(sched)} (Asia/Kolkata). Future days cannot be saved early.",
            )
        return today

    def _build_dashboard(self, conn: sqlite3.Connection, user_id: int, today: date) -> dict[str, Any]:
        stats = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status = 'completed' THEN saved_amount ELSE 0 END), 0.0) AS total_savings,
                COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0) AS completed_days,
                COALESCE(SUM(CASE WHEN status = 'completed' AND save_type = 'normal' THEN 1 ELSE 0 END), 0) AS normal_days,
                COALESCE(SUM(CASE WHEN status = 'completed' AND save_type = 'strike_out' THEN 1 ELSE 0 END), 0) AS strike_out_days
            FROM user_days
            WHERE user_id = ?;
            """,
            (user_id,),
        ).fetchone()
        strike_row = conn.execute(
            "SELECT day_number, amount, used_at FROM user_strike_out_usage WHERE user_id = ?;",
            (user_id,),
        ).fetchone()

        total_savings = round(float(stats["total_savings"]), 2)
        completed_days = int(stats["completed_days"])
        normal_days = int(stats["normal_days"])
        strike_out_days = int(stats["strike_out_days"])
        remaining_days = TOTAL_DAYS - completed_days
        progress_percent = round(min((total_savings / TARGET_TOTAL) * 100.0, 100.0), 2)

        # Future-date lock is disabled: pending days are always available to save.
        locked_days = 0
        if today < CHALLENGE_START_DATE:
            missed_days = 0
        elif today > CHALLENGE_END_DATE:
            missed_days = remaining_days
        else:
            active_day = (today - CHALLENGE_START_DATE).days + 1
            missed_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM user_days
                WHERE user_id = ? AND status = 'pending' AND day_number < ?;
                """,
                (user_id, active_day),
            ).fetchone()
            missed_days = int(missed_row["cnt"])

        strike_out_used = strike_row is not None
        return {
            "total_savings": total_savings,
            "target_total": TARGET_TOTAL,
            "completed_days": completed_days,
            "normal_days": normal_days,
            "strike_out_days": strike_out_days,
            "remaining_days": remaining_days,
            "missed_days": missed_days,
            "locked_days": locked_days,
            "progress_percent": progress_percent,
            "strike_out_status": "Used" if strike_out_used else "Available",
            "strike_out_used": strike_out_used,
            "strike_out_amount": round(float(strike_row["amount"]), 2) if strike_row else None,
            "strike_out_day": int(strike_row["day_number"]) if strike_row else None,
            "strike_out_at": str(strike_row["used_at"]) if strike_row else None,
            "challenge_start_date": CHALLENGE_START_DATE.isoformat(),
            "challenge_end_date": CHALLENGE_END_DATE.isoformat(),
        }

    def get_state(self, user_id: int) -> dict[str, Any]:
        """Return full authenticated user state including reports, badges, and challenge info."""
        challenge = self.get_challenge_info()
        today = date.fromisoformat(challenge["today_date"])
        conn = self._connect()
        try:
            conn.execute("BEGIN;")
            user_row = conn.execute(
                "SELECT id, username, display_name, email, firebase_uid, picture_url, created_at FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            if user_row is None:
                raise ValidationError("USER_NOT_FOUND", "Personal vault owner record is missing.")

            dashboard = self._build_dashboard(conn, user_id, today)
            day_rows = conn.execute(
                """
                SELECT day_number, target_amount, status, save_type, saved_amount, completed_at
                FROM user_days
                WHERE user_id = ?
                ORDER BY day_number ASC;
                """,
                (user_id,),
            ).fetchall()
            tx_rows = conn.execute(
                """
                SELECT id, day_number, save_type, amount, created_at
                FROM user_transactions
                WHERE user_id = ?
                ORDER BY id DESC;
                """,
                (user_id,),
            ).fetchall()
            conn.execute("COMMIT;")

            days = [_row_to_day(row, today) for row in day_rows]
            transactions = [_row_to_transaction(row) for row in tx_rows]
            monthly_reports = _build_monthly_reports(days)
            badges = _build_badges(dashboard, days, monthly_reports)
            dashboard["longest_streak"] = _compute_longest_streak(
                {d["day_number"] for d in days if d["status"] == "completed"}
            )
            return {
                "challenge": challenge,
                "user": _row_to_user(user_row),
                "dashboard": dashboard,
                "days": days,
                "transactions": transactions,
                "monthly_reports": monthly_reports,
                "badges": badges,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def normal_save(self, user_id: int, day_number: Any, idempotency_key: Any = None) -> dict[str, Any]:
        """Atomically complete an unlocked pending day with its exact target amount."""
        day = _validate_day_number(day_number)
        key = _validate_idempotency_key(idempotency_key)
        today = self._assert_day_unlocked(day)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")

            if key is not None:
                existing_tx = conn.execute(
                    "SELECT id FROM user_transactions WHERE user_id = ? AND idempotency_key = ?;",
                    (user_id, key),
                ).fetchone()
                if existing_tx is not None:
                    raise ConflictError(
                        "DUPLICATE_TRANSACTION",
                        "This transaction request has already been processed.",
                    )

            day_row = conn.execute(
                "SELECT day_number, status FROM user_days WHERE user_id = ? AND day_number = ?;",
                (user_id, day),
            ).fetchone()
            if day_row is None:
                raise ValidationError("INVALID_DAY_NUMBER", f"Day {day} does not exist.")
            if day_row["status"] != "pending":
                raise ConflictError(
                    "ALREADY_COMPLETED",
                    f"Day {day} has already been completed.",
                )

            now = _utc_now_iso()
            saved_amount = float(day)

            cursor = conn.execute(
                """
                UPDATE user_days
                SET status = 'completed',
                    save_type = 'normal',
                    saved_amount = ?,
                    completed_at = ?
                WHERE user_id = ? AND day_number = ? AND status = 'pending';
                """,
                (saved_amount, now, user_id, day),
            )
            if cursor.rowcount != 1:
                raise ConflictError(
                    "ALREADY_COMPLETED",
                    f"Day {day} has already been completed.",
                )

            tx_cursor = conn.execute(
                """
                INSERT INTO user_transactions (user_id, day_number, save_type, amount, idempotency_key, created_at)
                VALUES (?, ?, 'normal', ?, ?, ?);
                """,
                (user_id, day, saved_amount, key, now),
            )
            tx_id = int(tx_cursor.lastrowid)

            updated_day = conn.execute(
                """
                SELECT day_number, target_amount, status, save_type, saved_amount, completed_at
                FROM user_days
                WHERE user_id = ? AND day_number = ?;
                """,
                (user_id, day),
            ).fetchone()
            tx_row = conn.execute(
                "SELECT id, day_number, save_type, amount, created_at FROM user_transactions WHERE id = ?;",
                (tx_id,),
            ).fetchone()
            dashboard = self._build_dashboard(conn, user_id, today)

            conn.execute("COMMIT;")
            return {
                "ok": True,
                "day": _row_to_day(updated_day, today),
                "dashboard": dashboard,
                "transaction": _row_to_transaction(tx_row),
            }
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            msg = str(exc).lower()
            if "idempotency_key" in msg:
                raise ConflictError(
                    "DUPLICATE_TRANSACTION",
                    "This transaction request has already been processed.",
                ) from exc
            raise ConflictError(
                "ALREADY_COMPLETED",
                f"Day {day} has already been completed.",
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def strike_out(
        self,
        user_id: int,
        day_number: Any,
        amount: Any,
        idempotency_key: Any = None,
    ) -> dict[str, Any]:
        """Atomically consume the user's one-time Strike Out on an unlocked pending day."""
        day = _validate_day_number(day_number)
        saved_amount = _validate_strike_out_amount(amount)
        key = _validate_idempotency_key(idempotency_key)
        today = self._assert_day_unlocked(day)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")

            if key is not None:
                existing_tx = conn.execute(
                    "SELECT id FROM user_transactions WHERE user_id = ? AND idempotency_key = ?;",
                    (user_id, key),
                ).fetchone()
                if existing_tx is not None:
                    raise ConflictError(
                        "DUPLICATE_TRANSACTION",
                        "This transaction request has already been processed.",
                    )

            existing_strike = conn.execute(
                "SELECT day_number FROM user_strike_out_usage WHERE user_id = ?;",
                (user_id,),
            ).fetchone()
            if existing_strike is not None:
                used_day = int(existing_strike["day_number"])
                raise ConflictError(
                    "STRIKE_OUT_ALREADY_USED",
                    f"Strike Out has already been used on Day {used_day} and cannot be used again.",
                )

            day_row = conn.execute(
                "SELECT day_number, status FROM user_days WHERE user_id = ? AND day_number = ?;",
                (user_id, day),
            ).fetchone()
            if day_row is None:
                raise ValidationError("INVALID_DAY_NUMBER", f"Day {day} does not exist.")
            if day_row["status"] != "pending":
                raise ConflictError(
                    "ALREADY_COMPLETED",
                    f"Day {day} has already been completed.",
                )

            now = _utc_now_iso()

            cursor = conn.execute(
                """
                UPDATE user_days
                SET status = 'completed',
                    save_type = 'strike_out',
                    saved_amount = ?,
                    completed_at = ?
                WHERE user_id = ? AND day_number = ? AND status = 'pending';
                """,
                (saved_amount, now, user_id, day),
            )
            if cursor.rowcount != 1:
                raise ConflictError(
                    "ALREADY_COMPLETED",
                    f"Day {day} has already been completed.",
                )

            conn.execute(
                """
                INSERT INTO user_strike_out_usage (user_id, day_number, amount, used_at)
                VALUES (?, ?, ?, ?);
                """,
                (user_id, day, saved_amount, now),
            )
            tx_cursor = conn.execute(
                """
                INSERT INTO user_transactions (user_id, day_number, save_type, amount, idempotency_key, created_at)
                VALUES (?, ?, 'strike_out', ?, ?, ?);
                """,
                (user_id, day, saved_amount, key, now),
            )
            tx_id = int(tx_cursor.lastrowid)

            updated_day = conn.execute(
                """
                SELECT day_number, target_amount, status, save_type, saved_amount, completed_at
                FROM user_days
                WHERE user_id = ? AND day_number = ?;
                """,
                (user_id, day),
            ).fetchone()
            tx_row = conn.execute(
                "SELECT id, day_number, save_type, amount, created_at FROM user_transactions WHERE id = ?;",
                (tx_id,),
            ).fetchone()
            dashboard = self._build_dashboard(conn, user_id, today)

            conn.execute("COMMIT;")
            return {
                "ok": True,
                "day": _row_to_day(updated_day, today),
                "dashboard": dashboard,
                "transaction": _row_to_transaction(tx_row),
            }
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            msg = str(exc).lower()
            if "idempotency_key" in msg:
                raise ConflictError(
                    "DUPLICATE_TRANSACTION",
                    "This transaction request has already been processed.",
                ) from exc
            if "strike_out" in msg:
                raise ConflictError(
                    "STRIKE_OUT_ALREADY_USED",
                    "Strike Out has already been used and cannot be used again.",
                ) from exc
            raise ConflictError(
                "ALREADY_COMPLETED",
                f"Day {day} has already been completed.",
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def export_backup(self, user_id: int) -> dict[str, Any]:
        """Export an integrity-checksummed JSON backup of the authenticated user's data."""
        state = self.get_state(user_id)
        completed_days = [
            {
                "day_number": d["day_number"],
                "target_amount": d["target_amount"],
                "save_type": d["save_type"],
                "saved_amount": d["saved_amount"],
                "completed_at": d["completed_at"],
            }
            for d in state["days"]
            if d["status"] == "completed"
        ]
        strike_usage = None
        if state["dashboard"]["strike_out_used"]:
            strike_usage = {
                "day_number": state["dashboard"]["strike_out_day"],
                "amount": state["dashboard"]["strike_out_amount"],
                "used_at": state["dashboard"]["strike_out_at"],
            }

        payload: dict[str, Any] = {
            "app": CHALLENGE_NAME,
            "schema_version": BACKUP_SCHEMA_VERSION,
            "exported_at": _utc_now_iso(),
            "user": {
                "username": state["user"]["username"],
                "display_name": state["user"]["display_name"],
            },
            "challenge": {
                "start_date": CHALLENGE_START_DATE.isoformat(),
                "end_date": CHALLENGE_END_DATE.isoformat(),
                "target_total": TARGET_TOTAL,
            },
            "completed_days": completed_days,
            "strike_out_usage": strike_usage,
            "transactions": [
                {
                    "day_number": tx["day_number"],
                    "save_type": tx["save_type"],
                    "amount": tx["amount"],
                    "created_at": tx["created_at"],
                }
                for tx in sorted(state["transactions"], key=lambda item: item["day_number"])
            ],
        }
        payload["checksum"] = _compute_backup_checksum(payload)
        return payload

    def restore_backup(self, user_id: int, backup: Any) -> dict[str, Any]:
        """Safely and idempotently restore missing completed days from a verified backup."""
        if not isinstance(backup, dict):
            raise ValidationError("INVALID_BACKUP", "Backup file must be a valid JSON object.")
        if backup.get("app") != CHALLENGE_NAME or backup.get("schema_version") != BACKUP_SCHEMA_VERSION:
            raise ValidationError("INVALID_BACKUP", "Unsupported backup format or schema version.")

        checksum = backup.get("checksum")
        if not isinstance(checksum, str) or not checksum:
            raise ValidationError("INVALID_BACKUP", "Backup integrity checksum is missing.")

        without_checksum = {k: v for k, v in backup.items() if k != "checksum"}
        expected_checksum = _compute_backup_checksum(without_checksum)
        if not hmac.compare_digest(checksum, expected_checksum):
            raise ValidationError("INVALID_BACKUP", "Backup checksum mismatch. The file may be corrupted or modified.")

        completed_days = backup.get("completed_days")
        if not isinstance(completed_days, list):
            raise ValidationError("INVALID_BACKUP", "Backup completed_days must be a list.")

        today = self._today()
        seen_days: set[int] = set()
        validated_entries: list[dict[str, Any]] = []
        strike_entries: list[dict[str, Any]] = []

        for entry in completed_days:
            if not isinstance(entry, dict):
                raise ValidationError("INVALID_BACKUP", "Each entry in completed_days must be an object.")
            day_num = _validate_day_number(entry.get("day_number"))
            if day_num in seen_days:
                raise ValidationError("INVALID_BACKUP", f"Duplicate Day {day_num} found in backup.")
            seen_days.add(day_num)

            # Enforce challenge date rules on restore as well.
            sched = day_scheduled_date(day_num)
            if today < CHALLENGE_START_DATE or sched > today:
                raise ForbiddenError(
                    "FUTURE_DAY_LOCKED",
                    f"Cannot restore Day {day_num} before its scheduled date ({_format_human_date(sched)}).",
                )

            save_type = entry.get("save_type")
            if save_type not in ("normal", "strike_out"):
                raise ValidationError("INVALID_BACKUP", f"Invalid save_type for Day {day_num}.")

            if save_type == "normal":
                raw_amt = entry.get("saved_amount")
                if isinstance(raw_amt, bool) or not isinstance(raw_amt, (int, float)) or float(raw_amt) != float(day_num):
                    raise ValidationError(
                        "INVALID_BACKUP",
                        f"Normal Save amount for Day {day_num} must equal ₹{day_num}.",
                    )
                saved_amount = float(day_num)
            else:
                saved_amount = _validate_strike_out_amount(entry.get("saved_amount"))

            completed_at = entry.get("completed_at")
            if not isinstance(completed_at, str) or not completed_at.strip():
                completed_at = _utc_now_iso()
            else:
                completed_at = completed_at.strip()[:64]

            normalized = {
                "day_number": day_num,
                "save_type": save_type,
                "saved_amount": saved_amount,
                "completed_at": completed_at,
            }
            validated_entries.append(normalized)
            if save_type == "strike_out":
                strike_entries.append(normalized)

        if len(strike_entries) > 1:
            raise ValidationError("INVALID_BACKUP", "Backup contains more than one Strike Out entry.")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            existing_strike = conn.execute(
                "SELECT day_number, amount FROM user_strike_out_usage WHERE user_id = ?;",
                (user_id,),
            ).fetchone()

            if strike_entries and existing_strike is not None:
                entry = strike_entries[0]
                if int(existing_strike["day_number"]) != entry["day_number"] or round(
                    float(existing_strike["amount"]), 2
                ) != round(entry["saved_amount"], 2):
                    raise ConflictError(
                        "STRIKE_OUT_ALREADY_USED",
                        f"Strike Out is already permanently used on Day {existing_strike['day_number']} and cannot be overwritten by a backup.",
                    )

            restored_days = 0
            skipped_days = 0
            for entry in sorted(validated_entries, key=lambda item: item["day_number"]):
                day_num = entry["day_number"]
                row = conn.execute(
                    "SELECT status FROM user_days WHERE user_id = ? AND day_number = ?;",
                    (user_id, day_num),
                ).fetchone()
                if row is None:
                    raise ValidationError("INVALID_BACKUP", f"Day {day_num} is missing in database.")
                if row["status"] == "completed":
                    skipped_days += 1
                    continue

                conn.execute(
                    """
                    UPDATE user_days
                    SET status = 'completed',
                        save_type = ?,
                        saved_amount = ?,
                        completed_at = ?
                    WHERE user_id = ? AND day_number = ? AND status = 'pending';
                    """,
                    (entry["save_type"], entry["saved_amount"], entry["completed_at"], user_id, day_num),
                )
                if entry["save_type"] == "strike_out":
                    conn.execute(
                        """
                        INSERT INTO user_strike_out_usage (user_id, day_number, amount, used_at)
                        VALUES (?, ?, ?, ?);
                        """,
                        (user_id, day_num, entry["saved_amount"], entry["completed_at"]),
                    )
                conn.execute(
                    """
                    INSERT INTO user_transactions (user_id, day_number, save_type, amount, idempotency_key, created_at)
                    VALUES (?, ?, ?, ?, NULL, ?);
                    """,
                    (user_id, day_num, entry["save_type"], entry["saved_amount"], entry["completed_at"]),
                )
                restored_days += 1

            dashboard = self._build_dashboard(conn, user_id, today)
            conn.execute("COMMIT;")
            return {
                "ok": True,
                "restored_days": restored_days,
                "skipped_days": skipped_days,
                "dashboard": dashboard,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # VAPID keys, notification preferences, push subscriptions & logs
    # ------------------------------------------------------------------

    def get_or_create_vapid_keys(
        self,
        private_pem: str,
        public_key_b64: str,
        subject: str,
    ) -> dict[str, str]:
        """Atomically persist or load the server's singleton VAPID key pair."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT OR IGNORE INTO vapid_keys (id, private_pem, public_key_b64, subject, created_at)
                VALUES (1, ?, ?, ?, ?);
                """,
                (private_pem, public_key_b64, subject, now),
            )
            row = conn.execute(
                "SELECT private_pem, public_key_b64, subject, created_at FROM vapid_keys WHERE id = 1;"
            ).fetchone()
            conn.execute("COMMIT;")
            return {
                "private_pem": str(row["private_pem"]),
                "public_key_b64": str(row["public_key_b64"]),
                "subject": str(row["subject"]),
                "created_at": str(row["created_at"]),
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _prefs_row_to_dict(self, row: sqlite3.Row | None, active_subs: int) -> dict[str, Any]:
        if row is None:
            enabled = False
            browser_permission = "default"
            return {
                "enabled": enabled,
                "effectively_enabled": False,
                "reminder_time": "08:00",
                "timezone": "Asia/Kolkata",
                "daily_reminder_enabled": True,
                "missed_reminder_enabled": True,
                "weekly_summary_enabled": True,
                "monthly_report_enabled": True,
                "achievement_enabled": True,
                "browser_permission": browser_permission,
                "active_subscriptions": active_subs,
                "updated_at": None,
            }

        enabled = bool(row["enabled"])
        browser_permission = str(row["browser_permission"])
        effectively_enabled = enabled and browser_permission == "granted" and active_subs > 0
        return {
            "enabled": enabled,
            "effectively_enabled": effectively_enabled,
            "reminder_time": str(row["reminder_time"]),
            "timezone": str(row["timezone"]),
            "daily_reminder_enabled": bool(row["daily_reminder_enabled"]),
            "missed_reminder_enabled": bool(row["missed_reminder_enabled"]),
            "weekly_summary_enabled": bool(row["weekly_summary_enabled"]),
            "monthly_report_enabled": bool(row["monthly_report_enabled"]),
            "achievement_enabled": bool(row["achievement_enabled"]),
            "browser_permission": browser_permission,
            "active_subscriptions": active_subs,
            "updated_at": str(row["updated_at"]),
        }

    def get_notification_preferences(self, user_id: int) -> dict[str, Any]:
        """Return notification preferences plus active subscription count."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT enabled, reminder_time, timezone,
                       daily_reminder_enabled, missed_reminder_enabled,
                       weekly_summary_enabled, monthly_report_enabled,
                       achievement_enabled, browser_permission, updated_at
                FROM notification_preferences
                WHERE user_id = ?;
                """,
                (user_id,),
            ).fetchone()
            sub_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM push_subscriptions WHERE user_id = ? AND active = 1;",
                (user_id,),
            ).fetchone()
            return self._prefs_row_to_dict(row, int(sub_row["cnt"]))
        finally:
            conn.close()

    def update_notification_preferences(self, user_id: int, payload: Any) -> dict[str, Any]:
        """Validate and persist user notification preferences."""
        if not isinstance(payload, dict):
            raise ValidationError("INVALID_PREFERENCE", "Preferences payload must be a JSON object.")

        current = self.get_notification_preferences(user_id)
        enabled = (
            _validate_bool_field(payload["enabled"], "enabled")
            if "enabled" in payload
            else current["enabled"]
        )
        reminder_time = (
            _validate_reminder_time(payload["reminder_time"])
            if "reminder_time" in payload
            else current["reminder_time"]
        )
        tz_name = (
            _validate_timezone(payload["timezone"])
            if "timezone" in payload
            else current["timezone"]
        )
        daily_enabled = (
            _validate_bool_field(payload["daily_reminder_enabled"], "daily_reminder_enabled")
            if "daily_reminder_enabled" in payload
            else current["daily_reminder_enabled"]
        )
        missed_enabled = (
            _validate_bool_field(payload["missed_reminder_enabled"], "missed_reminder_enabled")
            if "missed_reminder_enabled" in payload
            else current["missed_reminder_enabled"]
        )
        weekly_enabled = (
            _validate_bool_field(payload["weekly_summary_enabled"], "weekly_summary_enabled")
            if "weekly_summary_enabled" in payload
            else current["weekly_summary_enabled"]
        )
        monthly_enabled = (
            _validate_bool_field(payload["monthly_report_enabled"], "monthly_report_enabled")
            if "monthly_report_enabled" in payload
            else current["monthly_report_enabled"]
        )
        achievement_enabled = (
            _validate_bool_field(payload["achievement_enabled"], "achievement_enabled")
            if "achievement_enabled" in payload
            else current["achievement_enabled"]
        )
        browser_permission = (
            _validate_browser_permission(payload["browser_permission"])
            if "browser_permission" in payload
            else current["browser_permission"]
        )

        # Never allow enabling notifications without explicit granted browser permission.
        if browser_permission != "granted":
            if payload.get("enabled") is True:
                raise ValidationError(
                    "PERMISSION_REQUIRED",
                    "Browser notification permission must be granted before enabling notifications.",
                )
            enabled = False

        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO notification_preferences (
                    user_id, enabled, reminder_time, timezone,
                    daily_reminder_enabled, missed_reminder_enabled,
                    weekly_summary_enabled, monthly_report_enabled,
                    achievement_enabled, browser_permission, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    reminder_time = excluded.reminder_time,
                    timezone = excluded.timezone,
                    daily_reminder_enabled = excluded.daily_reminder_enabled,
                    missed_reminder_enabled = excluded.missed_reminder_enabled,
                    weekly_summary_enabled = excluded.weekly_summary_enabled,
                    monthly_report_enabled = excluded.monthly_report_enabled,
                    achievement_enabled = excluded.achievement_enabled,
                    browser_permission = excluded.browser_permission,
                    updated_at = excluded.updated_at;
                """,
                (
                    user_id,
                    1 if enabled else 0,
                    reminder_time,
                    tz_name,
                    1 if daily_enabled else 0,
                    1 if missed_enabled else 0,
                    1 if weekly_enabled else 0,
                    1 if monthly_enabled else 0,
                    1 if achievement_enabled else 0,
                    browser_permission,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT enabled, reminder_time, timezone,
                       daily_reminder_enabled, missed_reminder_enabled,
                       weekly_summary_enabled, monthly_report_enabled,
                       achievement_enabled, browser_permission, updated_at
                FROM notification_preferences
                WHERE user_id = ?;
                """,
                (user_id,),
            ).fetchone()
            sub_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM push_subscriptions WHERE user_id = ? AND active = 1;",
                (user_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return self._prefs_row_to_dict(row, int(sub_row["cnt"]))
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def save_push_subscription(
        self,
        user_id: int,
        endpoint: Any,
        p256dh: Any,
        auth: Any,
        user_agent: Any = None,
    ) -> dict[str, Any]:
        """Validate and upsert a Web Push subscription for a user."""
        clean_endpoint = _validate_push_endpoint(endpoint)
        clean_p256dh = _validate_p256dh(p256dh)
        clean_auth = _validate_auth_secret(auth)
        clean_ua = str(user_agent).strip()[:256] if isinstance(user_agent, str) and user_agent.strip() else None
        now = _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO push_subscriptions (
                    user_id, endpoint, p256dh, auth, user_agent, active, created_at, last_error
                )
                VALUES (?, ?, ?, ?, ?, 1, ?, NULL)
                ON CONFLICT(user_id, endpoint) DO UPDATE SET
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    user_agent = COALESCE(excluded.user_agent, push_subscriptions.user_agent),
                    active = 1,
                    last_error = NULL;
                """,
                (user_id, clean_endpoint, clean_p256dh, clean_auth, clean_ua, now),
            )
            row = conn.execute(
                """
                SELECT id, endpoint, user_agent, active, created_at, last_success_at, last_error
                FROM push_subscriptions
                WHERE user_id = ? AND endpoint = ?;
                """,
                (user_id, clean_endpoint),
            ).fetchone()
            conn.execute("COMMIT;")
            return {
                "id": int(row["id"]),
                "endpoint": str(row["endpoint"]),
                "user_agent": row["user_agent"],
                "active": bool(row["active"]),
                "created_at": str(row["created_at"]),
                "last_success_at": row["last_success_at"],
                "last_error": row["last_error"],
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def delete_push_subscription(self, user_id: int, endpoint: Any) -> bool:
        """Delete a user's push subscription by endpoint URL."""
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValidationError("INVALID_SUBSCRIPTION", "Push endpoint is required.")
        conn = self._connect()
        try:
            cursor = conn.execute(
                "DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?;",
                (user_id, endpoint.strip()),
            )
            return cursor.rowcount > 0
        finally:
            conn.close()

    def list_push_subscriptions(
        self,
        user_id: int,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        """List active push subscriptions for a user (omitting keys unless requested)."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, endpoint, p256dh, auth, user_agent, active, created_at, last_success_at, last_error
                FROM push_subscriptions
                WHERE user_id = ? AND active = 1
                ORDER BY id DESC;
                """,
                (user_id,),
            ).fetchall()
            items: list[dict[str, Any]] = []
            for row in rows:
                item: dict[str, Any] = {
                    "id": int(row["id"]),
                    "endpoint": str(row["endpoint"]),
                    "user_agent": row["user_agent"],
                    "active": bool(row["active"]),
                    "created_at": str(row["created_at"]),
                    "last_success_at": row["last_success_at"],
                    "last_error": row["last_error"],
                }
                if include_secrets:
                    item["p256dh"] = str(row["p256dh"])
                    item["auth"] = str(row["auth"])
                items.append(item)
            return items
        finally:
            conn.close()

    def deactivate_push_subscription(self, subscription_id: int, error_text: str | None) -> None:
        """Mark an expired or invalid push subscription inactive."""
        clean_err = error_text[:500] if error_text else None
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE push_subscriptions SET active = 0, last_error = ? WHERE id = ?;",
                (clean_err, subscription_id),
            )
        finally:
            conn.close()

    def mark_push_subscription_success(self, subscription_id: int) -> None:
        """Record a successful Web Push delivery timestamp."""
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE push_subscriptions SET last_success_at = ?, last_error = NULL WHERE id = ?;",
                (_utc_now_iso(), subscription_id),
            )
        finally:
            conn.close()

    def mark_push_subscription_error(self, subscription_id: int, error_text: str | None) -> None:
        """Record a transient delivery error without deactivating the subscription."""
        clean_err = error_text[:500] if error_text else None
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE push_subscriptions SET last_error = ? WHERE id = ?;",
                (clean_err, subscription_id),
            )
        finally:
            conn.close()

    def record_notification_log(
        self,
        user_id: int,
        event_key: str,
        category: str,
        title: str,
        body: str,
        url: str | None = "/",
        status: str = "logged",
        delivered_count: int = 0,
        failed_count: int = 0,
    ) -> bool:
        """Atomically claim a notification event_key; returns False if already recorded."""
        conn = self._connect()
        try:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO notification_logs (
                    user_id, event_key, category, title, body, url, status,
                    delivered_count, failed_count, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    user_id,
                    event_key,
                    category,
                    title,
                    body,
                    url,
                    status,
                    int(delivered_count),
                    int(failed_count),
                    _utc_now_iso(),
                ),
            )
            return cursor.rowcount == 1
        finally:
            conn.close()

    def update_notification_log(
        self,
        user_id: int,
        event_key: str,
        status: str,
        delivered_count: int,
        failed_count: int,
    ) -> None:
        """Update delivery outcome for an existing notification log entry."""
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE notification_logs
                SET status = ?, delivered_count = ?, failed_count = ?
                WHERE user_id = ? AND event_key = ?;
                """,
                (status, int(delivered_count), int(failed_count), user_id, event_key),
            )
        finally:
            conn.close()

    def get_notification_history(self, user_id: int, limit: int = 50) -> list[dict[str, Any]]:
        """Return newest-first notification history entries for a user."""
        safe_limit = max(1, min(int(limit), 200))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, event_key, category, title, body, url, status,
                       delivered_count, failed_count, created_at
                FROM notification_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?;
                """,
                (user_id, safe_limit),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "event_key": str(row["event_key"]),
                    "category": str(row["category"]),
                    "title": str(row["title"]),
                    "body": str(row["body"]),
                    "url": row["url"],
                    "status": str(row["status"]),
                    "delivered_count": int(row["delivered_count"]),
                    "failed_count": int(row["failed_count"]),
                    "created_at": str(row["created_at"]),
                }
                for row in rows
            ]
        finally:
            conn.close()

    def list_all_users_for_scheduler(self) -> list[int]:
        """Return all user IDs for notification scheduler evaluation."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT id FROM users ORDER BY id ASC;").fetchall()
            return [int(row["id"]) for row in rows]
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Google OAuth 2.0, Sheets, Calendar, Drive & Gmail persistence
    # ------------------------------------------------------------------

    _GOOGLE_INTEGRATION_FIELDS = {
        "sheets_enabled",
        "sheets_spreadsheet_id",
        "sheets_spreadsheet_url",
        "sheets_last_sync_at",
        "sheets_status",
        "sheets_error",
        "calendar_enabled",
        "calendar_id",
        "calendar_last_sync_at",
        "calendar_status",
        "calendar_error",
        "drive_enabled",
        "drive_folder_id",
        "drive_auto_backup",
        "drive_last_backup_at",
        "drive_status",
        "drive_error",
        "gmail_enabled",
        "gmail_daily_enabled",
        "gmail_missed_enabled",
        "gmail_weekly_enabled",
        "gmail_monthly_enabled",
        "gmail_achievement_enabled",
        "gmail_status",
        "gmail_error",
        "gmail_last_sent_at",
    }

    def _derive_unique_username(self, conn: sqlite3.Connection, email: str | None, display_name: str | None) -> str:
        base_source = ""
        if email and "@" in email:
            base_source = email.split("@", 1)[0]
        elif display_name:
            base_source = display_name
        cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "", base_source).strip("._-").lower()
        if len(cleaned) < 3:
            cleaned = f"vault{secrets.token_hex(3)}"
        cleaned = cleaned[:24]

        candidate = cleaned
        for _ in range(10):
            exists = conn.execute("SELECT 1 FROM users WHERE username = ?;", (candidate,)).fetchone()
            if exists is None:
                return candidate
            candidate = f"{cleaned[:20]}_{secrets.token_hex(2)}"
        return f"g_{secrets.token_hex(6)}"

    def create_or_link_google_user(
        self,
        google_sub: str,
        email: str | None,
        display_name: str | None,
    ) -> tuple[dict[str, Any], str]:
        """Resolve an existing user by google_sub/email or create a new private user, returning (user, token)."""
        clean_email = email.strip().lower() if isinstance(email, str) and email.strip() else None
        clean_display = (display_name or "").strip()[:64] or (clean_email.split("@", 1)[0] if clean_email else "Google User")
        now = _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            acc = conn.execute(
                "SELECT user_id FROM google_accounts WHERE google_sub = ?;",
                (google_sub,),
            ).fetchone()
            user_id: int | None = int(acc["user_id"]) if acc is not None else None

            if user_id is None and clean_email is not None:
                existing_user = conn.execute(
                    "SELECT id FROM users WHERE email = ?;",
                    (clean_email,),
                ).fetchone()
                if existing_user is not None:
                    user_id = int(existing_user["id"])

            if user_id is None:
                username = self._derive_unique_username(conn, clean_email, clean_display)
                unusable_pw_hash = _hash_password(secrets.token_urlsafe(48))
                cur = conn.execute(
                    """
                    INSERT INTO users (username, display_name, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    (username, clean_display, clean_email, unusable_pw_hash, now),
                )
                user_id = int(cur.lastrowid)
                conn.executemany(
                    "INSERT INTO user_days (user_id, day_number, target_amount) VALUES (?, ?, ?);",
                    [(user_id, day, day) for day in range(1, TOTAL_DAYS + 1)],
                )

            token = self._create_session_in_tx(conn, user_id)
            row = conn.execute(
                "SELECT id, username, display_name, email, firebase_uid, picture_url, created_at FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return _row_to_user(row), token
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def create_session(self, user_id: int) -> str:
        """Create and persist a new hashed session token for a user."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            token = self._create_session_in_tx(conn, user_id)
            conn.execute("COMMIT;")
            return token
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def create_or_link_firebase_user(
        self,
        firebase_uid: str,
        email: str | None = None,
        display_name: str | None = None,
        picture_url: str | None = None,
    ) -> dict[str, Any]:
        """Resolve an existing user by firebase_uid/email or create a new private user."""
        if not isinstance(firebase_uid, str) or not firebase_uid.strip() or len(firebase_uid.strip()) > 128:
            raise ValidationError("INVALID_FIREBASE_UID", "Firebase UID is invalid.")
        clean_uid = firebase_uid.strip()
        clean_email = email.strip().lower() if isinstance(email, str) and email.strip() else None
        clean_display = (display_name or "").strip()[:64] or (
            clean_email.split("@", 1)[0] if clean_email else "Google User"
        )
        clean_picture = picture_url.strip()[:1024] if isinstance(picture_url, str) and picture_url.strip() else None
        now = _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE firebase_uid = ?;
                """,
                (clean_uid,),
            ).fetchone()

            if row is not None:
                user_id = int(row["id"])
                email_to_set = row["email"]
                if clean_email and clean_email != row["email"]:
                    clash = conn.execute(
                        "SELECT id FROM users WHERE email = ? AND id != ?;",
                        (clean_email, user_id),
                    ).fetchone()
                    if clash is None:
                        email_to_set = clean_email
                conn.execute(
                    """
                    UPDATE users
                    SET display_name = ?,
                        picture_url = COALESCE(?, picture_url),
                        email = ?
                    WHERE id = ?;
                    """,
                    (clean_display, clean_picture, email_to_set, user_id),
                )
            else:
                existing_by_email = None
                if clean_email is not None:
                    existing_by_email = conn.execute(
                        """
                        SELECT id, firebase_uid
                        FROM users
                        WHERE email = ?;
                        """,
                        (clean_email,),
                    ).fetchone()

                if existing_by_email is not None and not existing_by_email["firebase_uid"]:
                    user_id = int(existing_by_email["id"])
                    conn.execute(
                        """
                        UPDATE users
                        SET firebase_uid = ?,
                            display_name = ?,
                            picture_url = COALESCE(?, picture_url)
                        WHERE id = ?;
                        """,
                        (clean_uid, clean_display, clean_picture, user_id),
                    )
                else:
                    if clean_email:
                        username = self._derive_unique_username(conn, clean_email, clean_display)
                    else:
                        username = self._derive_unique_username(conn, None, f"g_{clean_uid[:10]}")
                    # If email already belonged to another firebase_uid, avoid UNIQUE violation
                    email_for_new = clean_email if existing_by_email is None else None
                    unusable_pw_hash = _hash_password(secrets.token_urlsafe(48))
                    cur = conn.execute(
                        """
                        INSERT INTO users (
                            username, display_name, email, password_hash,
                            firebase_uid, picture_url, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (username, clean_display, email_for_new, unusable_pw_hash, clean_uid, clean_picture, now),
                    )
                    user_id = int(cur.lastrowid)
                    conn.executemany(
                        "INSERT INTO user_days (user_id, day_number, target_amount) VALUES (?, ?, ?);",
                        [(user_id, day, day) for day in range(1, TOTAL_DAYS + 1)],
                    )

            updated = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE id = ?;
                """,
                (user_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return _row_to_user(updated)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, username, display_name, email, firebase_uid, picture_url, created_at FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            return _row_to_user(row) if row is not None else None
        finally:
            conn.close()

    def _migrate_legacy_v1_into_user(self, conn: sqlite3.Connection, user_id: int) -> None:
        """Idempotently and non-destructively copy legacy v1 rows into per-user tables."""
        existing_tables = {
            str(row["name"])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table';").fetchall()
        }

        if "days" in existing_tables:
            has_strike_out = (
                conn.execute(
                    "SELECT 1 FROM user_days WHERE user_id = ? AND save_type = 'strike_out' LIMIT 1;",
                    (user_id,),
                ).fetchone()
                is not None
            )
            legacy_days = conn.execute(
                """
                SELECT day_number, save_type, saved_amount, completed_at
                FROM days
                WHERE status = 'completed'
                ORDER BY day_number ASC;
                """
            ).fetchall()
            for row in legacy_days:
                save_type = row["save_type"]
                if save_type == "strike_out" and has_strike_out:
                    continue
                cur = conn.execute(
                    """
                    UPDATE user_days
                    SET status = 'completed',
                        save_type = ?,
                        saved_amount = ?,
                        completed_at = ?
                    WHERE user_id = ? AND day_number = ? AND status = 'pending';
                    """,
                    (
                        save_type,
                        row["saved_amount"],
                        row["completed_at"],
                        user_id,
                        int(row["day_number"]),
                    ),
                )
                if cur.rowcount == 1 and save_type == "strike_out":
                    has_strike_out = True

        if "strike_out_usage" in existing_tables:
            strike_row = conn.execute(
                "SELECT day_number, amount, used_at FROM strike_out_usage WHERE id = 1;"
            ).fetchone()
            if strike_row is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO user_strike_out_usage (user_id, day_number, amount, used_at)
                    VALUES (?, ?, ?, ?);
                    """,
                    (
                        user_id,
                        int(strike_row["day_number"]),
                        float(strike_row["amount"]),
                        str(strike_row["used_at"]),
                    ),
                )

        if "transactions" in existing_tables:
            legacy_txs = conn.execute(
                """
                SELECT day_number, save_type, amount, idempotency_key, created_at
                FROM transactions
                ORDER BY id ASC;
                """
            ).fetchall()
            for tx in legacy_txs:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO user_transactions (
                        user_id, day_number, save_type, amount, idempotency_key, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (
                        user_id,
                        int(tx["day_number"]),
                        str(tx["save_type"]),
                        float(tx["amount"]),
                        tx["idempotency_key"],
                        str(tx["created_at"]),
                    ),
                )

    def _legacy_v1_needs_migration(self, conn: sqlite3.Connection, user_id: int) -> bool:
        """Fast read-only check avoiding write locks on steady-state reads."""
        existing_tables = {
            str(row["name"])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table';").fetchall()
        }
        if "days" in existing_tables:
            has_strike = (
                conn.execute(
                    "SELECT 1 FROM user_days WHERE user_id = ? AND save_type = 'strike_out' LIMIT 1;",
                    (user_id,),
                ).fetchone()
                is not None
            )
            pending_legacy = conn.execute(
                """
                SELECT 1
                FROM days d
                JOIN user_days ud ON ud.user_id = ? AND ud.day_number = d.day_number
                WHERE d.status = 'completed'
                  AND ud.status = 'pending'
                  AND (? = 0 OR d.save_type != 'strike_out')
                LIMIT 1;
                """,
                (user_id, 1 if has_strike else 0),
            ).fetchone()
            if pending_legacy is not None:
                return True
        if "strike_out_usage" in existing_tables:
            missing_strike = conn.execute(
                """
                SELECT 1
                FROM strike_out_usage s
                WHERE s.id = 1
                  AND NOT EXISTS (SELECT 1 FROM user_strike_out_usage us WHERE us.user_id = ?)
                LIMIT 1;
                """,
                (user_id,),
            ).fetchone()
            if missing_strike is not None:
                return True
        if "transactions" in existing_tables:
            missing_tx = conn.execute(
                """
                SELECT 1
                FROM transactions t
                WHERE NOT EXISTS (
                    SELECT 1 FROM user_transactions ut
                    WHERE ut.user_id = ? AND ut.day_number = t.day_number
                )
                  AND NOT EXISTS (
                    SELECT 1 FROM user_transactions ut
                    WHERE ut.user_id = ? AND t.idempotency_key IS NOT NULL AND ut.idempotency_key = t.idempotency_key
                )
                LIMIT 1;
                """,
                (user_id, user_id),
            ).fetchone()
            if missing_tx is not None:
                return True
        return False

    def get_or_create_personal_user(self) -> dict[str, Any]:
        """Return the single personal vault owner, creating/seeding and migrating legacy v1 rows idempotently."""
        now = _utc_now_iso()
        conn = self._connect()
        try:
            # Fast read-only path when personal owner already exists and legacy data is already migrated.
            row = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE username = ?;
                """,
                (PERSONAL_USERNAME,),
            ).fetchone()
            if row is not None and not self._legacy_v1_needs_migration(conn, int(row["id"])):
                return _row_to_user(row)

            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE username = ?;
                """,
                (PERSONAL_USERNAME,),
            ).fetchone()
            if row is None:
                unusable_pw_hash = _hash_password(secrets.token_urlsafe(48))
                cur = conn.execute(
                    """
                    INSERT INTO users (username, display_name, email, password_hash, created_at)
                    VALUES (?, 'Vault Owner', NULL, ?, ?);
                    """,
                    (PERSONAL_USERNAME, unusable_pw_hash, now),
                )
                user_id = int(cur.lastrowid)
                conn.executemany(
                    "INSERT INTO user_days (user_id, day_number, target_amount) VALUES (?, ?, ?);",
                    [(user_id, day, day) for day in range(1, TOTAL_DAYS + 1)],
                )
            else:
                user_id = int(row["id"])

            self._migrate_legacy_v1_into_user(conn, user_id)

            row = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE id = ?;
                """,
                (user_id,),
            ).fetchone()
            conn.execute("COMMIT;")
            return _row_to_user(row)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def update_personal_display_name(self, display_name: Any) -> dict[str, Any]:
        """Validate and update the personal vault owner's display name (1-64 chars)."""
        if not isinstance(display_name, str):
            raise ValidationError("INVALID_DISPLAY_NAME", "Display name must be a string.")
        cleaned = display_name.strip()
        if not cleaned:
            raise ValidationError("INVALID_DISPLAY_NAME", "Display name cannot be empty.")
        if len(cleaned) > 64:
            raise ValidationError("INVALID_DISPLAY_NAME", "Display name must be at most 64 characters.")

        owner = self.get_or_create_personal_user()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "UPDATE users SET display_name = ? WHERE id = ?;",
                (cleaned, owner["id"]),
            )
            row = conn.execute(
                """
                SELECT id, username, display_name, email, firebase_uid, picture_url, created_at
                FROM users
                WHERE id = ?;
                """,
                (owner["id"],),
            ).fetchone()
            conn.execute("COMMIT;")
            return _row_to_user(row)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def save_google_oauth_state(
        self,
        state: str,
        purpose: str,
        user_id: int | None,
        requested_services: list[str],
        code_verifier: str,
        redirect_uri: str,
        ttl_seconds: int = 600,
    ) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires = now + timedelta(seconds=ttl_seconds)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "DELETE FROM google_oauth_states WHERE expires_at <= ?;",
                (now.isoformat().replace("+00:00", "Z"),),
            )
            conn.execute(
                """
                INSERT INTO google_oauth_states (
                    state, purpose, user_id, requested_services, code_verifier,
                    redirect_uri, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    state,
                    purpose,
                    user_id,
                    json.dumps(requested_services),
                    code_verifier,
                    redirect_uri,
                    now.isoformat().replace("+00:00", "Z"),
                    expires.isoformat().replace("+00:00", "Z"),
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def consume_google_oauth_state(self, state: str) -> dict[str, Any] | None:
        if not state or not isinstance(state, str):
            return None
        now_iso = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT state, purpose, user_id, requested_services, code_verifier,
                       redirect_uri, created_at, expires_at
                FROM google_oauth_states
                WHERE state = ?;
                """,
                (state,),
            ).fetchone()
            conn.execute("DELETE FROM google_oauth_states WHERE state = ? OR expires_at <= ?;", (state, now_iso))
            conn.execute("COMMIT;")
            if row is None or str(row["expires_at"]) <= now_iso:
                return None
            return {
                "state": str(row["state"]),
                "purpose": str(row["purpose"]),
                "user_id": int(row["user_id"]) if row["user_id"] is not None else None,
                "requested_services": json.loads(row["requested_services"] or "[]"),
                "code_verifier": str(row["code_verifier"]),
                "redirect_uri": str(row["redirect_uri"]),
                "created_at": str(row["created_at"]),
                "expires_at": str(row["expires_at"]),
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def save_google_account(
        self,
        user_id: int,
        google_sub: str,
        email: str | None,
        display_name: str | None,
        picture_url: str | None,
        encrypted_access_token: str | None,
        encrypted_refresh_token: str | None,
        token_expires_at: str | None,
        granted_scopes: list[str],
        status: str = "connected",
        last_error: str | None = None,
    ) -> None:
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            other = conn.execute(
                "SELECT user_id FROM google_accounts WHERE google_sub = ? AND user_id != ?;",
                (google_sub, user_id),
            ).fetchone()
            if other is not None:
                raise ConflictError(
                    "GOOGLE_ACCOUNT_IN_USE",
                    "This Google account is already linked to a different 365Vault user.",
                )

            existing = conn.execute(
                "SELECT encrypted_refresh_token, granted_scopes FROM google_accounts WHERE user_id = ?;",
                (user_id,),
            ).fetchone()
            merged_refresh = encrypted_refresh_token
            merged_scopes = list(dict.fromkeys(granted_scopes))
            if existing is not None:
                if not merged_refresh:
                    merged_refresh = existing["encrypted_refresh_token"]
                prev_scopes = json.loads(existing["granted_scopes"] or "[]")
                merged_scopes = list(dict.fromkeys(prev_scopes + merged_scopes))

            conn.execute(
                """
                INSERT INTO google_accounts (
                    user_id, google_sub, email, display_name, picture_url,
                    encrypted_access_token, encrypted_refresh_token, token_expires_at,
                    granted_scopes, status, last_error, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    google_sub = excluded.google_sub,
                    email = COALESCE(excluded.email, google_accounts.email),
                    display_name = COALESCE(excluded.display_name, google_accounts.display_name),
                    picture_url = COALESCE(excluded.picture_url, google_accounts.picture_url),
                    encrypted_access_token = excluded.encrypted_access_token,
                    encrypted_refresh_token = ?,
                    token_expires_at = excluded.token_expires_at,
                    granted_scopes = ?,
                    status = excluded.status,
                    last_error = excluded.last_error,
                    updated_at = excluded.updated_at;
                """,
                (
                    user_id,
                    google_sub,
                    email,
                    display_name,
                    picture_url,
                    encrypted_access_token,
                    merged_refresh,
                    token_expires_at,
                    json.dumps(merged_scopes),
                    status,
                    last_error,
                    now,
                    now,
                    merged_refresh,
                    json.dumps(merged_scopes),
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_google_account(self, user_id: int, include_tokens: bool = False) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT user_id, google_sub, email, display_name, picture_url,
                       encrypted_access_token, encrypted_refresh_token, token_expires_at,
                       granted_scopes, status, last_error, created_at, updated_at
                FROM google_accounts
                WHERE user_id = ?;
                """,
                (user_id,),
            ).fetchone()
            if row is None:
                return None
            item: dict[str, Any] = {
                "user_id": int(row["user_id"]),
                "google_sub": str(row["google_sub"]),
                "email": row["email"],
                "display_name": row["display_name"],
                "picture_url": row["picture_url"],
                "granted_scopes": json.loads(row["granted_scopes"] or "[]"),
                "status": str(row["status"]),
                "last_error": row["last_error"],
                "token_expires_at": row["token_expires_at"],
                "created_at": str(row["created_at"]),
                "updated_at": str(row["updated_at"]),
            }
            if include_tokens:
                item["encrypted_access_token"] = row["encrypted_access_token"]
                item["encrypted_refresh_token"] = row["encrypted_refresh_token"]
            return item
        finally:
            conn.close()

    def update_google_account_tokens(
        self,
        user_id: int,
        encrypted_access_token: str,
        token_expires_at: str | None,
        encrypted_refresh_token: str | None = None,
        granted_scopes: list[str] | None = None,
    ) -> None:
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT encrypted_refresh_token, granted_scopes FROM google_accounts WHERE user_id = ?;",
                (user_id,),
            ).fetchone()
            if row is None:
                conn.execute("COMMIT;")
                return
            refresh = encrypted_refresh_token or row["encrypted_refresh_token"]
            scopes = (
                list(dict.fromkeys(json.loads(row["granted_scopes"] or "[]") + granted_scopes))
                if granted_scopes
                else json.loads(row["granted_scopes"] or "[]")
            )
            conn.execute(
                """
                UPDATE google_accounts
                SET encrypted_access_token = ?,
                    encrypted_refresh_token = ?,
                    token_expires_at = ?,
                    granted_scopes = ?,
                    status = 'connected',
                    last_error = NULL,
                    updated_at = ?
                WHERE user_id = ?;
                """,
                (encrypted_access_token, refresh, token_expires_at, json.dumps(scopes), now, user_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def update_google_account_status(self, user_id: int, status: str, last_error: str | None = None) -> None:
        clean_err = last_error[:500] if last_error else None
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE google_accounts SET status = ?, last_error = ?, updated_at = ? WHERE user_id = ?;",
                (status, clean_err, _utc_now_iso(), user_id),
            )
        finally:
            conn.close()

    def clear_google_account(self, user_id: int) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("DELETE FROM google_accounts WHERE user_id = ?;", (user_id,))
            conn.execute("DELETE FROM google_integrations WHERE user_id = ?;", (user_id,))
            conn.execute("DELETE FROM google_sheet_synced_days WHERE user_id = ?;", (user_id,))
            conn.execute("DELETE FROM google_calendar_events WHERE user_id = ?;", (user_id,))
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get_google_integrations(self, user_id: int) -> dict[str, Any]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM google_integrations WHERE user_id = ?;",
                (user_id,),
            ).fetchone()
            if row is None:
                return {
                    "sheets_enabled": False,
                    "sheets_spreadsheet_id": None,
                    "sheets_spreadsheet_url": None,
                    "sheets_last_sync_at": None,
                    "sheets_status": "disconnected",
                    "sheets_error": None,
                    "calendar_enabled": False,
                    "calendar_id": "primary",
                    "calendar_last_sync_at": None,
                    "calendar_status": "disconnected",
                    "calendar_error": None,
                    "drive_enabled": False,
                    "drive_folder_id": None,
                    "drive_auto_backup": False,
                    "drive_last_backup_at": None,
                    "drive_status": "disconnected",
                    "drive_error": None,
                    "gmail_enabled": False,
                    "gmail_daily_enabled": True,
                    "gmail_missed_enabled": True,
                    "gmail_weekly_enabled": True,
                    "gmail_monthly_enabled": True,
                    "gmail_achievement_enabled": True,
                    "gmail_status": "disconnected",
                    "gmail_error": None,
                    "gmail_last_sent_at": None,
                    "updated_at": None,
                }
            return {
                "sheets_enabled": bool(row["sheets_enabled"]),
                "sheets_spreadsheet_id": row["sheets_spreadsheet_id"],
                "sheets_spreadsheet_url": row["sheets_spreadsheet_url"],
                "sheets_last_sync_at": row["sheets_last_sync_at"],
                "sheets_status": str(row["sheets_status"]),
                "sheets_error": row["sheets_error"],
                "calendar_enabled": bool(row["calendar_enabled"]),
                "calendar_id": row["calendar_id"] or "primary",
                "calendar_last_sync_at": row["calendar_last_sync_at"],
                "calendar_status": str(row["calendar_status"]),
                "calendar_error": row["calendar_error"],
                "drive_enabled": bool(row["drive_enabled"]),
                "drive_folder_id": row["drive_folder_id"],
                "drive_auto_backup": bool(row["drive_auto_backup"]),
                "drive_last_backup_at": row["drive_last_backup_at"],
                "drive_status": str(row["drive_status"]),
                "drive_error": row["drive_error"],
                "gmail_enabled": bool(row["gmail_enabled"]),
                "gmail_daily_enabled": bool(row["gmail_daily_enabled"]),
                "gmail_missed_enabled": bool(row["gmail_missed_enabled"]),
                "gmail_weekly_enabled": bool(row["gmail_weekly_enabled"]),
                "gmail_monthly_enabled": bool(row["gmail_monthly_enabled"]),
                "gmail_achievement_enabled": bool(row["gmail_achievement_enabled"]),
                "gmail_status": str(row["gmail_status"]),
                "gmail_error": row["gmail_error"],
                "gmail_last_sent_at": row["gmail_last_sent_at"],
                "updated_at": row["updated_at"],
            }
        finally:
            conn.close()

    def update_google_integrations(self, user_id: int, **fields: Any) -> dict[str, Any]:
        filtered = {k: v for k, v in fields.items() if k in self._GOOGLE_INTEGRATION_FIELDS}
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "INSERT OR IGNORE INTO google_integrations (user_id, updated_at) VALUES (?, ?);",
                (user_id, now),
            )
            if filtered:
                assignments: list[str] = []
                params: list[Any] = []
                for key, val in filtered.items():
                    if isinstance(val, bool):
                        val = 1 if val else 0
                    assignments.append(f"{key} = ?")
                    params.append(val)
                assignments.append("updated_at = ?")
                params.append(now)
                params.append(user_id)
                conn.execute(
                    f"UPDATE google_integrations SET {', '.join(assignments)} WHERE user_id = ?;",
                    params,
                )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
        return self.get_google_integrations(user_id)

    def get_google_sheet_synced_days(self, user_id: int) -> dict[int, int | None]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT day_number, row_index FROM google_sheet_synced_days WHERE user_id = ?;",
                (user_id,),
            ).fetchall()
            return {int(row["day_number"]): (int(row["row_index"]) if row["row_index"] is not None else None) for row in rows}
        finally:
            conn.close()

    def record_google_sheet_synced_days(self, user_id: int, entries: list[tuple[int, int | None]]) -> None:
        if not entries:
            return
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.executemany(
                """
                INSERT INTO google_sheet_synced_days (user_id, day_number, row_index, synced_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, day_number) DO UPDATE SET
                    row_index = COALESCE(excluded.row_index, google_sheet_synced_days.row_index),
                    synced_at = excluded.synced_at;
                """,
                [(user_id, int(day), row_idx, now) for day, row_idx in entries],
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def clear_google_sheet_synced_days(self, user_id: int) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM google_sheet_synced_days WHERE user_id = ?;", (user_id,))
        finally:
            conn.close()

    def get_google_calendar_events(self, user_id: int) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, event_key, event_id, summary, event_date, created_at
                FROM google_calendar_events
                WHERE user_id = ?
                ORDER BY event_date ASC, id ASC;
                """,
                (user_id,),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "event_key": str(row["event_key"]),
                    "event_id": str(row["event_id"]),
                    "summary": str(row["summary"]),
                    "event_date": str(row["event_date"]),
                    "created_at": str(row["created_at"]),
                }
                for row in rows
            ]
        finally:
            conn.close()

    def record_google_calendar_event(
        self,
        user_id: int,
        event_key: str,
        event_id: str,
        summary: str,
        event_date: str,
    ) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO google_calendar_events (
                    user_id, event_key, event_id, summary, event_date, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (user_id, event_key, event_id, summary, event_date, _utc_now_iso()),
            )
            return cur.rowcount == 1
        finally:
            conn.close()

    def clear_google_calendar_events(self, user_id: int) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM google_calendar_events WHERE user_id = ?;", (user_id,))
        finally:
            conn.close()

    def record_google_drive_file(
        self,
        user_id: int,
        file_id: str,
        file_name: str,
        file_type: str,
        mime_type: str,
        trigger_type: str,
        size_bytes: int,
        web_view_link: str | None = None,
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO google_drive_files (
                    user_id, file_id, file_name, file_type, mime_type,
                    trigger_type, size_bytes, web_view_link, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    file_name = excluded.file_name,
                    size_bytes = excluded.size_bytes,
                    web_view_link = excluded.web_view_link;
                """,
                (user_id, file_id, file_name, file_type, mime_type, trigger_type, int(size_bytes), web_view_link, now),
            )
            row = conn.execute(
                """
                SELECT id, file_id, file_name, file_type, mime_type, trigger_type,
                       size_bytes, web_view_link, created_at
                FROM google_drive_files
                WHERE user_id = ? AND file_id = ?;
                """,
                (user_id, file_id),
            ).fetchone()
            conn.execute("COMMIT;")
            return {
                "id": int(row["id"]),
                "file_id": str(row["file_id"]),
                "file_name": str(row["file_name"]),
                "file_type": str(row["file_type"]),
                "mime_type": str(row["mime_type"]),
                "trigger_type": str(row["trigger_type"]),
                "size_bytes": int(row["size_bytes"]),
                "web_view_link": row["web_view_link"],
                "created_at": str(row["created_at"]),
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def list_google_drive_files(self, user_id: int, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 200))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, file_id, file_name, file_type, mime_type, trigger_type,
                       size_bytes, web_view_link, created_at
                FROM google_drive_files
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?;
                """,
                (user_id, safe_limit),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "file_id": str(row["file_id"]),
                    "file_name": str(row["file_name"]),
                    "file_type": str(row["file_type"]),
                    "mime_type": str(row["mime_type"]),
                    "trigger_type": str(row["trigger_type"]),
                    "size_bytes": int(row["size_bytes"]),
                    "web_view_link": row["web_view_link"],
                    "created_at": str(row["created_at"]),
                }
                for row in rows
            ]
        finally:
            conn.close()

    def get_google_drive_file(self, user_id: int, file_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT id, file_id, file_name, file_type, mime_type, trigger_type,
                       size_bytes, web_view_link, created_at
                FROM google_drive_files
                WHERE user_id = ? AND file_id = ?;
                """,
                (user_id, file_id),
            ).fetchone()
            if row is None:
                return None
            return {
                "id": int(row["id"]),
                "file_id": str(row["file_id"]),
                "file_name": str(row["file_name"]),
                "file_type": str(row["file_type"]),
                "mime_type": str(row["mime_type"]),
                "trigger_type": str(row["trigger_type"]),
                "size_bytes": int(row["size_bytes"]),
                "web_view_link": row["web_view_link"],
                "created_at": str(row["created_at"]),
            }
        finally:
            conn.close()
