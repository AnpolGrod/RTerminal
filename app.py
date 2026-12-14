#!/usr/bin/env python3
"""Robux Terminal — Telegram Mini App backend.

Each Telegram user has an isolated account collection. Roblox cookies are
Fernet-encrypted at rest and are never returned by the API.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from urllib.parse import parse_qsl

import requests
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, g, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "instance"))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "robux_terminal.sqlite3"
KEY_PATH = DATA_DIR / "encryption.key"

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
DEV_AUTH = os.getenv("DEV_AUTH", "0") == "1"
DEV_USER_ID = os.getenv("DEV_USER_ID", "1000001").strip()
CHECK_INTERVAL_SECONDS = 30 * 60
MAX_BULK_IMPORT = 100
MAX_COOKIE_LENGTH = 12000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
app.config["JSON_AS_ASCII"] = False


def load_fernet() -> Fernet:
    env_key = os.getenv("FERNET_KEY", "").strip()
    if env_key:
        try:
            return Fernet(env_key.encode("ascii"))
        except Exception as exc:
            raise RuntimeError("FERNET_KEY must be a valid Fernet key.") from exc

    # Local development convenience. Production must use a stable environment key.
    if not DEV_AUTH:
        raise RuntimeError(
            "Set FERNET_KEY in the environment. Generate one with: "
            "python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
        )
    if KEY_PATH.exists():
        return Fernet(KEY_PATH.read_bytes())
    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    try:
        KEY_PATH.chmod(0o600)
    except OSError:
        pass
    return Fernet(key)


FERNET = load_fernet()


@contextmanager
def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                cookie_enc TEXT NOT NULL,
                username TEXT,
                roblox_user_id INTEGER,
                avatar_url TEXT,
                balance INTEGER,
                pending INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'ok',
                added_at TEXT NOT NULL,
                last_checked TEXT,
                total_spent INTEGER,
                total_spent_updated TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_accounts_owner
                ON accounts(telegram_user_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_owner_roblox
                ON accounts(telegram_user_id, roblox_user_id);
            CREATE TABLE IF NOT EXISTS settings (
                telegram_user_id INTEGER PRIMARY KEY,
                ntfy_topic TEXT NOT NULL,
                notifications_enabled INTEGER NOT NULL DEFAULT 1
            );
            """
        )


init_db()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def encrypt_cookie(cookie: str) -> str:
    return FERNET.encrypt(cookie.encode("utf-8")).decode("ascii")


def decrypt_cookie(value: str) -> str:
    return FERNET.decrypt(value.encode("ascii")).decode("utf-8")


def verify_telegram_init_data(init_data: str) -> dict:
    """Verify Telegram WebApp initData and return the authenticated user."""
    if not BOT_TOKEN:
        raise ValueError("Telegram bot token is not configured on the server.")

    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True, strict_parsing=False))
        received_hash = pairs.pop("hash", None)
        if not received_hash:
            raise ValueError("Missing Telegram signature.")

        data_check_string = "\n".join(f"{key}={value}" for key, value in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256).digest()
        calculated_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated_hash, received_hash):
            raise ValueError("Invalid Telegram signature.")

        auth_date = int(pairs.get("auth_date", "0"))
        now = int(time.time())
        if auth_date <= 0 or auth_date > now + 30 or now - auth_date > 24 * 60 * 60:
            raise ValueError("Telegram session expired. Close and reopen the Mini App.")

        user = json.loads(pairs.get("user", "{}"))
        user_id = int(user.get("id", 0))
        if user_id <= 0:
            raise ValueError("Telegram user is missing.")
        return {
            "id": user_id,
            "first_name": str(user.get("first_name", ""))[:80],
            "username": str(user.get("username", ""))[:80],
        }
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError(str(exc) or "Could not verify Telegram session.") from exc


@app.before_request
def authenticate_api_request():
    if not request.path.startswith("/api/"):
        return None

    init_data = request.headers.get("X-Telegram-Init-Data", "")
    request_host = (request.host or "").split(":", 1)[0].strip("[]").lower()
    is_loopback_request = (
        request.remote_addr in {"127.0.0.1", "::1"}
        and request_host in {"127.0.0.1", "localhost", "::1"}
    )
    if DEV_AUTH and init_data.startswith("dev:") and is_loopback_request:
        raw_id = init_data.partition(":")[2]
        if not raw_id.isdigit() or int(raw_id) <= 0:
            return jsonify({"ok": False, "error": "Invalid development user ID."}), 401
        g.telegram_user = {"id": int(raw_id), "first_name": "Developer", "username": "local"}
        return None

    if not BOT_TOKEN:
        return jsonify({"ok": False, "error": "Telegram authentication is not configured. Set BOT_TOKEN."}), 503
    if not init_data:
        return jsonify({"ok": False, "error": "Open this app from Telegram to continue."}), 401

    try:
        g.telegram_user = verify_telegram_init_data(init_data)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 401
    return None


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/") or request.path == "/":
        response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def current_user_id() -> int:
    return int(g.telegram_user["id"])


def get_settings(user_id: int) -> dict:
    with db_connect() as db:
        row = db.execute(
            "SELECT ntfy_topic, notifications_enabled FROM settings WHERE telegram_user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            topic = "robux-" + secrets.token_hex(7)
            db.execute(
                "INSERT INTO settings (telegram_user_id, ntfy_topic, notifications_enabled) VALUES (?, ?, 1)",
                (user_id, topic),
            )
            return {"ntfy_topic": topic, "notifications_enabled": True}
        return {
            "ntfy_topic": row["ntfy_topic"],
            "notifications_enabled": bool(row["notifications_enabled"]),
        }


def set_settings(user_id: int, topic: str, enabled: bool) -> dict:
    with db_connect() as db:
        db.execute(
            """INSERT INTO settings (telegram_user_id, ntfy_topic, notifications_enabled)
               VALUES (?, ?, ?)
               ON CONFLICT(telegram_user_id) DO UPDATE SET
                 ntfy_topic=excluded.ntfy_topic,
                 notifications_enabled=excluded.notifications_enabled""",
            (user_id, topic, int(enabled)),
        )
    return {"ntfy_topic": topic, "notifications_enabled": bool(enabled)}


def send_notification(user_id: int, title: str, message: str, priority: str = "default", force: bool = False) -> None:
    settings = get_settings(user_id)
    if not settings["notifications_enabled"] and not force:
        return
    topic = settings["ntfy_topic"]
    try:
        requests.post(
            f"https://ntfy.sh/{topic}",
            data=message.encode("utf-8"),
            headers={"Title": title.encode("utf-8"), "Priority": priority, "Tags": "moneybag"},
            timeout=10,
        )
    except requests.RequestException:
        app.logger.warning("Could not send ntfy notification for Telegram user %s", user_id)


# ------------------------------ Roblox API ------------------------------

def roblox_session(cookie: str) -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; RobuxTerminal/3.0)"})
    session.cookies.set(".ROBLOSECURITY", cookie, domain=".roblox.com")
    return session


def fetch_pending_robux(session: requests.Session, user_id: int) -> int:
    try:
        response = session.get(
            f"https://economy.roblox.com/v2/users/{user_id}/transaction-totals",
            params={"transactionType": "summary", "timeFrame": "Year"},
            timeout=15,
        )
        if response.ok:
            return int(response.json().get("pendingRobuxTotal", 0) or 0)
    except (requests.RequestException, ValueError, TypeError):
        pass
    return 0


def fetch_account_info(cookie: str) -> dict:
    session = roblox_session(cookie)
    try:
        response = session.get("https://users.roblox.com/v1/users/authenticated", timeout=15)
    except requests.RequestException:
        return {"ok": False, "error": "network"}

    if response.status_code == 401:
        return {"ok": False, "error": "expired"}
    if not response.ok:
        return {"ok": False, "error": "http_error"}

    try:
        user = response.json()
        user_id = int(user["id"])
        username = str(user.get("name", "unknown"))[:100]
    except (ValueError, TypeError, KeyError):
        return {"ok": False, "error": "http_error"}

    try:
        balance_response = session.get(
            f"https://economy.roblox.com/v1/users/{user_id}/currency", timeout=15
        )
    except requests.RequestException:
        return {"ok": False, "error": "network"}
    if not balance_response.ok:
        return {"ok": False, "error": "http_error"}

    try:
        balance = int(balance_response.json().get("robux", 0) or 0)
    except (ValueError, TypeError):
        return {"ok": False, "error": "http_error"}

    pending = fetch_pending_robux(session, user_id)
    avatar_url = None
    try:
        avatar_response = requests.get(
            "https://thumbnails.roblox.com/v1/users/avatar-headshot",
            params={"userIds": user_id, "size": "150x150", "format": "Png", "isCircular": "true"},
            timeout=10,
        )
        if avatar_response.ok:
            items = avatar_response.json().get("data", [])
            if items:
                avatar_url = items[0].get("imageUrl")
    except (requests.RequestException, ValueError, TypeError):
        pass

    return {
        "ok": True,
        "username": username,
        "user_id": user_id,
        "avatar_url": avatar_url,
        "balance": balance,
        "pending": pending,
    }


def sum_all_time_spent(cookie: str, user_id: int, max_pages: int = 300) -> dict:
    session = roblox_session(cookie)
    total_spent = 0
    cursor = ""
    pages = 0
    capped = False
    rate_retries = 0

    while pages < max_pages:
        params = {"limit": 100, "transactionType": "Purchase"}
        if cursor:
            params["cursor"] = cursor
        try:
            response = session.get(
                f"https://economy.roblox.com/v2/users/{user_id}/transactions",
                params=params,
                timeout=20,
            )
        except requests.RequestException:
            break
        if response.status_code == 429:
            rate_retries += 1
            if rate_retries > 3:
                break
            time.sleep(2 * rate_retries)
            continue
        rate_retries = 0
        if not response.ok:
            break
        try:
            data = response.json()
        except ValueError:
            break
        for tx in data.get("data", []):
            try:
                total_spent += abs(int(tx.get("currency", {}).get("amount", 0) or 0))
            except (TypeError, ValueError):
                continue
        pages += 1
        cursor = data.get("nextPageCursor") or ""
        if not cursor:
            break
        time.sleep(0.15)
    else:
        capped = True

    return {"total_spent": total_spent, "pages": pages, "capped": capped}


def public_account(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "user_id": row["roblox_user_id"],
        "avatar_url": row["avatar_url"],
        "balance": row["balance"],
        "pending": row["pending"],
        "status": row["status"],
        "last_checked": row["last_checked"],
        "added_at": row["added_at"],
        "total_spent": row["total_spent"],
        "total_spent_updated": row["total_spent_updated"],
    }


def get_account(user_id: int, account_id: str):
    with db_connect() as db:
        return db.execute(
            "SELECT * FROM accounts WHERE id = ? AND telegram_user_id = ?",
            (account_id, user_id),
        ).fetchone()


def update_account_from_info(user_id: int, account_id: str, info: dict, cookie: str | None = None):
    with db_connect() as db:
        if cookie is None:
            db.execute(
                """UPDATE accounts SET username=?, roblox_user_id=?, avatar_url=?, balance=?, pending=?,
                   status='ok', last_checked=? WHERE id=? AND telegram_user_id=?""",
                (info["username"], info["user_id"], info["avatar_url"], info["balance"],
                 info["pending"], now_iso(), account_id, user_id),
            )
        else:
            db.execute(
                """UPDATE accounts SET cookie_enc=?, username=?, roblox_user_id=?, avatar_url=?, balance=?,
                   pending=?, status='ok', last_checked=? WHERE id=? AND telegram_user_id=?""",
                (encrypt_cookie(cookie), info["username"], info["user_id"], info["avatar_url"],
                 info["balance"], info["pending"], now_iso(), account_id, user_id),
            )


def check_account_for_user(user_id: int, account_id: str) -> dict:
    row = get_account(user_id, account_id)
    if row is None:
        return {"ok": False, "error": "Аккаунт не найден."}
    old_balance = row["balance"]
    try:
        cookie = decrypt_cookie(row["cookie_enc"])
    except InvalidToken:
        return {"ok": False, "error": "Не удалось расшифровать cookie. Проверь FERNET_KEY."}

    info = fetch_account_info(cookie)
    if not info["ok"]:
        with db_connect() as db:
            if info["error"] == "expired":
                db.execute(
                    "UPDATE accounts SET status='expired', last_checked=? WHERE id=? AND telegram_user_id=?",
                    (now_iso(), account_id, user_id),
                )
            else:
                db.execute(
                    "UPDATE accounts SET last_checked=? WHERE id=? AND telegram_user_id=?",
                    (now_iso(), account_id, user_id),
                )
        message = "Cookie устарел или отозван." if info["error"] == "expired" else "Roblox временно недоступен. Попробуй позже."
        return {"ok": False, "error": message}

    update_account_from_info(user_id, account_id, info)
    if old_balance is not None and int(old_balance) != int(info["balance"]):
        diff = int(info["balance"]) - int(old_balance)
        sign = "+" if diff > 0 else ""
        send_notification(
            user_id,
            f"Robux: {info['username']}",
            f"Баланс изменился: {old_balance} → {info['balance']} ({sign}{diff})",
        )
    return {"ok": True}


def check_all_accounts_background() -> None:
    with db_connect() as db:
        rows = db.execute("SELECT telegram_user_id, id FROM accounts").fetchall()
    for row in rows:
        try:
            check_account_for_user(int(row["telegram_user_id"]), row["id"])
        except Exception:
            app.logger.exception("Background balance check failed")


def background_worker() -> None:
    while True:
        time.sleep(CHECK_INTERVAL_SECONDS)
        try:
            check_all_accounts_background()
        except Exception:
            app.logger.exception("Scheduled check failed")


if os.getenv("RUN_SCHEDULER", "1") == "1":
    threading.Thread(target=background_worker, name="robux-checker", daemon=True).start()


# -------------------------------- Web UI ---------------------------------

@app.get("/")
def index():
    if not BOT_TOKEN and not DEV_AUTH:
        return (
            "<h2>Robux Terminal is not configured</h2><p>Set BOT_TOKEN and FERNET_KEY. "
            "See README_RU.md.</p>",
            503,
        )
    return render_template("index.html", dev_auth_enabled=DEV_AUTH, dev_user_id=DEV_USER_ID)


@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "robux-terminal-miniapp"})


@app.get("/api/bootstrap")
def bootstrap():
    user_id = current_user_id()
    settings = get_settings(user_id)
    with db_connect() as db:
        rows = db.execute(
            "SELECT * FROM accounts WHERE telegram_user_id=? ORDER BY added_at DESC", (user_id,)
        ).fetchall()
    accounts = [public_account(row) for row in rows]
    balance_sum = sum(int(a["balance"] or 0) for a in accounts)
    pending_sum = sum(int(a["pending"] or 0) for a in accounts)
    return jsonify({
        "ok": True,
        "user": g.telegram_user,
        "accounts": accounts,
        "settings": settings,
        "summary": {
            "accounts": len(accounts),
            "balance": balance_sum,
            "pending": pending_sum,
            "active": sum(1 for a in accounts if a["status"] == "ok"),
            "expired": sum(1 for a in accounts if a["status"] == "expired"),
        },
    })


@app.get("/api/accounts")
def list_accounts():
    user_id = current_user_id()
    with db_connect() as db:
        rows = db.execute(
            "SELECT * FROM accounts WHERE telegram_user_id=? ORDER BY added_at DESC", (user_id,)
        ).fetchall()
    return jsonify({"ok": True, "accounts": [public_account(row) for row in rows]})


@app.post("/api/accounts")
def add_account():
    data = request.get_json(silent=True) or {}
    cookie = str(data.get("cookie", "")).strip()
    if not cookie:
        return jsonify({"ok": False, "error": "Вставь .ROBLOSECURITY cookie."}), 400
    if len(cookie) > MAX_COOKIE_LENGTH:
        return jsonify({"ok": False, "error": "Cookie слишком длинный."}), 400

    info = fetch_account_info(cookie)
    if not info["ok"]:
        msg = "Cookie недействителен или устарел." if info["error"] == "expired" else "Не удалось связаться с Roblox."
        return jsonify({"ok": False, "error": msg}), 400

    user_id = current_user_id()
    account_id = str(uuid.uuid4())
    try:
        with db_connect() as db:
            db.execute(
                """INSERT INTO accounts (id, telegram_user_id, cookie_enc, username, roblox_user_id,
                   avatar_url, balance, pending, status, added_at, last_checked)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?)""",
                (account_id, user_id, encrypt_cookie(cookie), info["username"], info["user_id"],
                 info["avatar_url"], info["balance"], info["pending"], now_iso(), now_iso()),
            )
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "error": f"Аккаунт {info['username']} уже добавлен."}), 400

    row = get_account(user_id, account_id)
    return jsonify({"ok": True, "account": public_account(row)})


@app.delete("/api/accounts/<account_id>")
def delete_account(account_id: str):
    with db_connect() as db:
        cursor = db.execute(
            "DELETE FROM accounts WHERE id=? AND telegram_user_id=?", (account_id, current_user_id())
        )
    return jsonify({"ok": cursor.rowcount > 0})


@app.post("/api/accounts/<account_id>/refresh")
def refresh_account(account_id: str):
    result = check_account_for_user(current_user_id(), account_id)
    if not result["ok"]:
        return jsonify(result), 400 if result.get("error") == "Аккаунт не найден." else 502
    row = get_account(current_user_id(), account_id)
    return jsonify({"ok": True, "account": public_account(row)})


@app.put("/api/accounts/<account_id>/cookie")
def update_cookie(account_id: str):
    data = request.get_json(silent=True) or {}
    new_cookie = str(data.get("cookie", "")).strip()
    if not new_cookie:
        return jsonify({"ok": False, "error": "Новое поле cookie пустое."}), 400
    if len(new_cookie) > MAX_COOKIE_LENGTH:
        return jsonify({"ok": False, "error": "Cookie слишком длинный."}), 400

    user_id = current_user_id()
    existing = get_account(user_id, account_id)
    if existing is None:
        return jsonify({"ok": False, "error": "Аккаунт не найден."}), 404
    info = fetch_account_info(new_cookie)
    if not info["ok"]:
        return jsonify({"ok": False, "error": "Новый cookie недействителен или не удалось связаться с Roblox."}), 400
    if int(info["user_id"]) != int(existing["roblox_user_id"]):
        return jsonify({"ok": False, "error": "Этот cookie принадлежит другому Roblox-аккаунту."}), 400

    update_account_from_info(user_id, account_id, info, cookie=new_cookie)
    row = get_account(user_id, account_id)
    return jsonify({"ok": True, "account": public_account(row)})


@app.post("/api/accounts/<account_id>/spent")
def account_spent(account_id: str):
    user_id = current_user_id()
    row = get_account(user_id, account_id)
    if row is None:
        return jsonify({"ok": False, "error": "Аккаунт не найден."}), 404
    try:
        cookie = decrypt_cookie(row["cookie_enc"])
    except InvalidToken:
        return jsonify({"ok": False, "error": "Не удалось расшифровать cookie. Проверь FERNET_KEY."}), 500

    result = sum_all_time_spent(cookie, int(row["roblox_user_id"]))
    with db_connect() as db:
        db.execute(
            "UPDATE accounts SET total_spent=?, total_spent_updated=? WHERE id=? AND telegram_user_id=?",
            (result["total_spent"], now_iso(), account_id, user_id),
        )
    return jsonify({"ok": True, **result})


@app.get("/api/leaderboard")
def leaderboard():
    user_id = current_user_id()
    with db_connect() as db:
        rows = db.execute("SELECT * FROM accounts WHERE telegram_user_id=?", (user_id,)).fetchall()
    accounts = [public_account(row) for row in rows]
    by_balance = sorted([a for a in accounts if a["balance"] is not None], key=lambda x: x["balance"], reverse=True)
    by_spent = sorted([a for a in accounts if a["total_spent"] is not None], key=lambda x: x["total_spent"], reverse=True)
    missing_spent = [a for a in accounts if a["total_spent"] is None]
    return jsonify({"ok": True, "by_balance": by_balance, "by_spent": by_spent, "missing_spent": missing_spent})


@app.post("/api/leaderboard/compute-spent")
def compute_all_spent():
    user_id = current_user_id()
    with db_connect() as db:
        rows = db.execute(
            "SELECT * FROM accounts WHERE telegram_user_id=? AND total_spent IS NULL", (user_id,)
        ).fetchall()
    done = 0
    for row in rows:
        try:
            cookie = decrypt_cookie(row["cookie_enc"])
            result = sum_all_time_spent(cookie, int(row["roblox_user_id"]))
            with db_connect() as db:
                db.execute(
                    "UPDATE accounts SET total_spent=?, total_spent_updated=? WHERE id=? AND telegram_user_id=?",
                    (result["total_spent"], now_iso(), row["id"], user_id),
                )
            done += 1
        except (InvalidToken, TypeError, ValueError):
            app.logger.warning("Could not calculate spend for account %s", row["id"])
    return jsonify({"ok": True, "processed": done})


def parse_cookie_lines(text: str) -> list[str]:
    result = []
    for raw in text.splitlines():
        line = raw.strip().strip('"').strip("'")
        if line and not line.startswith("#"):
            result.append(line)
    return result


@app.post("/api/accounts/bulk-import")
def bulk_import():
    data = request.get_json(silent=True) or {}
    lines = parse_cookie_lines(str(data.get("text", "")))
    compute_spent = bool(data.get("compute_spent", False))
    if not lines:
        return jsonify({"ok": False, "error": "Не нашёл ни одного cookie в тексте."}), 400
    if len(lines) > MAX_BULK_IMPORT:
        return jsonify({"ok": False, "error": f"За один раз можно импортировать не более {MAX_BULK_IMPORT} строк."}), 400

    user_id = current_user_id()
    seen: set[str] = set()
    results = []
    added = duplicates = invalid = 0
    total_balance = total_pending = total_spent = spent_known_count = 0

    for cookie in lines:
        if cookie in seen:
            continue
        seen.add(cookie)
        if len(cookie) > MAX_COOKIE_LENGTH:
            invalid += 1
            results.append({"status": "invalid", "reason": "слишком длинная строка"})
            continue
        info = fetch_account_info(cookie)
        if not info["ok"]:
            invalid += 1
            reason = "cookie недействителен или устарел" if info["error"] == "expired" else "ошибка сети/API Roblox"
            results.append({"status": "invalid", "reason": reason})
            continue

        total_balance += info["balance"]
        total_pending += info["pending"]
        spent_value = None
        if compute_spent:
            spent_result = sum_all_time_spent(cookie, info["user_id"])
            spent_value = spent_result["total_spent"]
            total_spent += spent_value
            spent_known_count += 1

        with db_connect() as db:
            existing = db.execute(
                "SELECT * FROM accounts WHERE telegram_user_id=? AND roblox_user_id=?",
                (user_id, info["user_id"]),
            ).fetchone()
            if existing:
                duplicates += 1
                status = "duplicate"
                if spent_value is None:
                    db.execute(
                        "UPDATE accounts SET balance=?, pending=?, last_checked=?, status='ok' WHERE id=?",
                        (info["balance"], info["pending"], now_iso(), existing["id"]),
                    )
                else:
                    db.execute(
                        "UPDATE accounts SET balance=?, pending=?, last_checked=?, status='ok', total_spent=?, total_spent_updated=? WHERE id=?",
                        (info["balance"], info["pending"], now_iso(), spent_value, now_iso(), existing["id"]),
                    )
            else:
                added += 1
                status = "added"
                db.execute(
                    """INSERT INTO accounts (id, telegram_user_id, cookie_enc, username, roblox_user_id,
                       avatar_url, balance, pending, status, added_at, last_checked, total_spent, total_spent_updated)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?, ?, ?)""",
                    (str(uuid.uuid4()), user_id, encrypt_cookie(cookie), info["username"], info["user_id"],
                     info["avatar_url"], info["balance"], info["pending"], now_iso(), now_iso(),
                     spent_value, now_iso() if spent_value is not None else None),
                )
        results.append({
            "status": status,
            "username": info["username"],
            "user_id": info["user_id"],
            "balance": info["balance"],
            "pending": info["pending"],
            "spent": spent_value,
        })

    report = {
        "generated_at": now_iso(),
        "total_lines": len(lines),
        "processed": len(seen),
        "added": added,
        "duplicates": duplicates,
        "invalid": invalid,
        "total_balance": total_balance,
        "total_pending": total_pending,
        "total_spent": total_spent,
        "spent_computed": compute_spent,
        "spent_known_count": spent_known_count,
        "results": results,
    }
    return jsonify({"ok": True, "report": report})


@app.post("/api/check-now")
def check_now():
    user_id = current_user_id()
    with db_connect() as db:
        rows = db.execute("SELECT id FROM accounts WHERE telegram_user_id=?", (user_id,)).fetchall()
    failures = 0
    for row in rows:
        result = check_account_for_user(user_id, row["id"])
        if not result.get("ok"):
            failures += 1
    return jsonify({"ok": True, "checked": len(rows), "failures": failures})


@app.post("/api/settings")
def update_settings():
    data = request.get_json(silent=True) or {}
    topic = str(data.get("ntfy_topic", "")).strip()
    enabled = bool(data.get("notifications_enabled", True))
    if not topic or len(topic) > 128 or not all(c.isalnum() or c in "-_" for c in topic):
        return jsonify({"ok": False, "error": "Топик должен содержать 1–128 символов: латиницу, цифры, дефис или подчёркивание."}), 400
    settings = set_settings(current_user_id(), topic, enabled)
    return jsonify({"ok": True, "settings": settings})


@app.post("/api/settings/test")
def test_notification():
    send_notification(current_user_id(), "Robux Terminal", "Тестовое уведомление. Всё настроено верно.", force=True)
    return jsonify({"ok": True})


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5057"))
    print("\n=== ROBUX TERMINAL · TELEGRAM MINI APP ===")
    if DEV_AUTH:
        print(f"DEV AUTH ENABLED — local test user ID: {DEV_USER_ID}")
        print("Disable DEV_AUTH before any public deployment.")
    print(f"Open locally: http://{host}:{port}\n")
    app.run(host=host, port=port, debug=False, threaded=True)
