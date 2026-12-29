"""Vercel Serverless Function entrypoint for 365Vault."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from db import VaultDB  # noqa: E402
from notifications import NotificationService  # noqa: E402
from server import VaultRequestHandler  # noqa: E402

VERCEL_DB_PATH = Path(os.environ.get("DB_PATH") or "/tmp/365vault.db")
BLOB_API_BASE = "https://blob.vercel-storage.com"
BLOB_OBJECT_PATH = "365vault.db"
BLOB_API_VERSION = "7"

_CACHED_SHIM: _ServerShim | None = None
_BLOB_HYDRATED = False


class _ServerShim:
    """Minimal server-like object exposing vault_db and notification_service."""

    def __init__(self, vault_db: VaultDB, notification_service: NotificationService) -> None:
        self.vault_db = vault_db
        self.notification_service = notification_service


def _blob_token() -> str:
    return (os.environ.get("BLOB_READ_WRITE_TOKEN") or "").strip()


def _download_db_from_blob(dest_path: Path) -> bool:
    token = _blob_token()
    if not token:
        return False
    try:
        list_req = Request(
            f"{BLOB_API_BASE}/?prefix={BLOB_OBJECT_PATH}&limit=5",
            headers={
                "Authorization": f"Bearer {token}",
                "x-api-version": BLOB_API_VERSION,
            },
            method="GET",
        )
        with urlopen(list_req, timeout=8) as resp:
            listing = json.loads(resp.read().decode("utf-8"))
        blobs = listing.get("blobs") or []
        target = next((b for b in blobs if b.get("pathname") == BLOB_OBJECT_PATH), None)
        if not target:
            return False
        dl_url = target.get("downloadUrl") or target.get("url")
        if not dl_url:
            return False

        dl_req = Request(
            dl_url,
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        with urlopen(dl_req, timeout=12) as resp:
            data = resp.read()
        if not data.startswith(b"SQLite format 3\x00"):
            return False
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest_path.with_suffix(".dl.tmp")
        tmp_path.write_bytes(data)
        tmp_path.replace(dest_path)
        return True
    except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
        sys.stderr.write(f"[365Vault Vercel] Blob download skipped: {exc}\n")
        return False


def _upload_db_to_blob(src_path: Path) -> bool:
    token = _blob_token()
    if not token or not src_path.exists():
        return False
    snap_fd, snap_name = tempfile.mkstemp(prefix="365vault_snap_", suffix=".db", dir=str(src_path.parent))
    os.close(snap_fd)
    snap_path = Path(snap_name)
    try:
        src_conn = sqlite3.connect(str(src_path), timeout=10.0)
        dst_conn = sqlite3.connect(str(snap_path), timeout=10.0)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        payload = snap_path.read_bytes()
        req = Request(
            f"{BLOB_API_BASE}/{BLOB_OBJECT_PATH}",
            data=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "x-api-version": BLOB_API_VERSION,
                "x-add-random-suffix": "0",
                "x-allow-overwrite": "1",
                "x-content-type": "application/x-sqlite3",
                "Content-Type": "application/x-sqlite3",
            },
            method="PUT",
        )
        with urlopen(req, timeout=12) as resp:
            return 200 <= int(resp.status) < 300
    except (HTTPError, URLError, TimeoutError, OSError, sqlite3.Error) as exc:
        sys.stderr.write(f"[365Vault Vercel] Blob upload warning: {exc}\n")
        return False
    finally:
        snap_path.unlink(missing_ok=True)


def _get_server_shim() -> _ServerShim:
    global _CACHED_SHIM, _BLOB_HYDRATED
    if _CACHED_SHIM is None:
        if not _BLOB_HYDRATED:
            _download_db_from_blob(VERCEL_DB_PATH)
            _BLOB_HYDRATED = True
        vault_db = VaultDB(db_path=VERCEL_DB_PATH)
        notification_service = NotificationService(vault_db=vault_db)
        _CACHED_SHIM = _ServerShim(vault_db=vault_db, notification_service=notification_service)
    return _CACHED_SHIM


class handler(VaultRequestHandler):
    """Vercel Python BaseHTTPRequestHandler entrypoint."""

    def setup(self) -> None:
        self.server = _get_server_shim()  # type: ignore[assignment]
        super().setup()

    def do_POST(self) -> None:  # noqa: N802
        super().do_POST()
        _upload_db_to_blob(self.server.vault_db.db_path)

    def do_PUT(self) -> None:  # noqa: N802
        super().do_PUT()
        _upload_db_to_blob(self.server.vault_db.db_path)
