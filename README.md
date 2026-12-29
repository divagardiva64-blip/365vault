# 365Vault 🚀

**365 Days Money Saving Challenge** — *One Day. One Saving. One Big Goal.*

365Vault is a personal, single-user, offline-friendly savings tracker built with Python 3.14 (`http.server` + `sqlite3` + installed `cryptography` for Web Push) and vanilla HTML/CSS/JS with a Service Worker.

Official challenge schedule: **January 1, 2027 – December 31, 2027** (365 days, target total **₹66,795**). Future days are locked on the backend until their scheduled calendar date in `Asia/Kolkata` (IST).

> **Note:** 365Vault uses a simple **Name-Only entry screen** for personal convenience in a single-user local vault. It is **not** password-based or account-secured authentication.

## Run

```bash
python3 server.py
```

By default the server listens on `http://127.0.0.1:8000` and persists data to `data/365vault.db`.

### Environment Variables

- `HOST` — Bind address (default `127.0.0.1`).
- `PORT` — Bind port (default `8000`).
- `DB_PATH` — Path to the SQLite database file (default `data/365vault.db`).
- `CHALLENGE_TZ` — Timezone used for unlocking challenge days (default `Asia/Kolkata`).
- `NOW_OVERRIDE` — Optional ISO-8601 timestamp overriding current time (useful for testing dates before/during/after 2027).
- `DISABLE_SCHEDULER` — Set to `1` to disable the background notification scheduler thread.
- `VAPID_SUBJECT` — Contact URI for RFC 8292 VAPID JWT `sub` claim (default `mailto:admin@365vault.local`).
- `QUIET_LOGS` — Set to `1` to silence per-request access logs.

## Test

```bash
python3 -m unittest discover -s tests -v
```

## Features

- **Personal Name-Only Entry**: Enter your display name once (saved in `localStorage` and synced to `PUT /api/profile/name` so PDF/Excel reports reflect it). Change it anytime from the dashboard header.
- **2027 Schedule & Future-Date Lock**: Every day maps sequentially from Jan 1, 2027 (Day 1, ₹1) to Dec 31, 2027 (Day 365, ₹365). Early saves are rejected server-side (`403 CHALLENGE_NOT_STARTED` / `403 FUTURE_DAY_LOCKED`).
- **One-Time Strike Out**: Replace exactly one unlocked pending day's target amount with a custom positive amount. Enforced permanently in SQLite via `user_strike_out_usage` and a partial unique index (`idx_user_single_strike_out`).
- **Reports, Badges & Exports**: Monthly 2027 analytics, inline SVG charts, achievement badges (including 7, 30, 100, 200, and 365 day milestones), zero-dependency PDF 1.4 and multi-sheet OpenXML `.xlsx` report generators.
- **Checksummed Backup & Restore**: Exports SHA-256 checksummed JSON backups and restores missing completed days idempotently while enforcing date locks and permanent Strike Out rules.
- **Real Web Push Notifications**: Standards-compliant RFC 8291 (`aes128gcm`) payload encryption and RFC 8292 VAPID ES256 JWT signing (`notifications.py`) with persistent VAPID keys in SQLite, custom reminder time (`HH:MM`), per-category toggles, duplicate-prevention `notification_logs` inbox, and Service Worker (`/sw.js`) delivery.

## API Endpoints

All `/api/*` responses include `Cache-Control: no-store`.

- `GET /api/health` — Returns `{"ok": true}`.
- `GET /api/challenge` — Returns challenge schedule, live phase, server time, and countdown seconds.
- `GET /api/profile` — Returns the personal vault owner profile.
- `PUT /api/profile/name` (also accepts `POST`) — Body `{"display_name": "..."}`. Updates the owner's display name (`1–64` chars).
- `GET /api/state` — Returns `{ challenge, user, dashboard, days, transactions, monthly_reports, badges }`.
- `POST /api/days/<day>/normal-save` — Completes an unlocked pending day with its exact target amount (`₹<day>`).
- `POST /api/days/<day>/strike-out` — Permanently consumes the single Strike Out with custom positive `amount`.
- `GET /api/reports/monthly` — Returns monthly 2027 savings analytics.
- `GET /api/reports/export/pdf` — Downloads formatted PDF report (`application/pdf`).
- `GET /api/reports/export/xlsx` — Downloads multi-sheet Excel report (`.xlsx`).
- `GET /api/backup` — Downloads checksummed JSON backup.
- `POST /api/restore` — Verifies checksum and restores missing completed days (max body 1 MB).
- `GET /api/notifications/vapid-public-key` — Returns the server's URL-safe base64 VAPID public key.
- `GET /api/notifications/preferences` — Returns notification settings, active subscription count, and `effectively_enabled`.
- `PUT /api/notifications/preferences` (also accepts `POST`) — Validates and updates preferences (`400 PERMISSION_REQUIRED` if enabling without `browser_permission: "granted"`).
- `POST /api/notifications/subscribe` — Saves/updates a browser push subscription (`https://` or localhost `http://`).
- `POST /api/notifications/unsubscribe` — Removes a push subscription by endpoint.
- `GET /api/notifications/subscriptions` — Lists active push devices (omitting secret keys).
- `GET /api/notifications/history` — Returns newest-first notification history log.
- `POST /api/notifications/test` — Dispatches an immediate test push notification.
