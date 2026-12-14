#!/usr/bin/env python3
"""Import encrypted accounts from the previous local Robux Terminal into this Mini App.

Run after setting FERNET_KEY and DATA_DIR. Cookie values are never printed.
"""

import argparse
import json
import os
import uuid
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

os.environ.setdefault("RUN_SCHEDULER", "0")

import app as miniapp


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate old Robux Terminal data into the Telegram Mini App database.")
    parser.add_argument("--legacy-dir", required=True, help="Folder containing accounts.enc and secret.key from the old app")
    parser.add_argument("--telegram-user-id", required=True, type=int, help="Telegram numeric user ID that will own the imported accounts")
    args = parser.parse_args()

    legacy_dir = Path(args.legacy_dir).expanduser().resolve()
    data_file = legacy_dir / "accounts.enc"
    key_file = legacy_dir / "secret.key"
    settings_file = legacy_dir / "settings.json"
    if not data_file.is_file() or not key_file.is_file():
        parser.error("The legacy folder must contain both accounts.enc and secret.key.")
    if args.telegram_user_id <= 0:
        parser.error("Telegram user ID must be a positive integer.")

    try:
        old_fernet = Fernet(key_file.read_bytes())
        old_accounts = json.loads(old_fernet.decrypt(data_file.read_bytes()).decode("utf-8"))
    except (InvalidToken, ValueError, OSError) as exc:
        parser.error(f"Could not decrypt/read legacy account data: {exc}")

    if not isinstance(old_accounts, list):
        parser.error("Legacy accounts.enc does not contain an account list.")

    imported = skipped = 0
    with miniapp.db_connect() as db:
        for account in old_accounts:
            if not isinstance(account, dict) or not account.get("cookie") or not account.get("user_id"):
                skipped += 1
                continue
            existing = db.execute(
                "SELECT id FROM accounts WHERE telegram_user_id=? AND roblox_user_id=?",
                (args.telegram_user_id, int(account["user_id"])),
            ).fetchone()
            if existing:
                skipped += 1
                continue
            db.execute(
                """INSERT INTO accounts (id, telegram_user_id, cookie_enc, username, roblox_user_id,
                   avatar_url, balance, pending, status, added_at, last_checked, total_spent, total_spent_updated)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(account.get("id") or uuid.uuid4()),
                    args.telegram_user_id,
                    miniapp.encrypt_cookie(str(account["cookie"])),
                    str(account.get("username") or "unknown")[:100],
                    int(account["user_id"]),
                    account.get("avatar_url"),
                    account.get("balance"),
                    int(account.get("pending") or 0),
                    str(account.get("status") or "ok"),
                    account.get("added_at") or miniapp.now_iso(),
                    account.get("last_checked"),
                    account.get("total_spent"),
                    account.get("total_spent_updated"),
                ),
            )
            imported += 1

        if settings_file.is_file():
            try:
                old_settings = json.loads(settings_file.read_text(encoding="utf-8"))
                topic = str(old_settings.get("ntfy_topic", "")).strip()
                if topic and len(topic) <= 128 and all(c.isalnum() or c in "-_" for c in topic):
                    db.execute(
                        """INSERT INTO settings (telegram_user_id, ntfy_topic, notifications_enabled)
                           VALUES (?, ?, 1)
                           ON CONFLICT(telegram_user_id) DO UPDATE SET ntfy_topic=excluded.ntfy_topic""",
                        (args.telegram_user_id, topic),
                    )
            except (OSError, ValueError, TypeError, AttributeError):
                pass

    print(f"Migration complete. Imported: {imported}. Skipped: {skipped}.")
    print("Cookie values were not printed. Keep both encryption keys private.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
