#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
二手教材漂流站（单文件版 · 带账号）
====================================================
一个文件包含：数据库、账号系统、接口服务、前端页面。零第三方依赖。

启动：
    python app.py                      # 本机 http://127.0.0.1:8000
    python app.py --host 0.0.0.0       # 局域网（同一 WiFi 的手机/同学可访问）
    python app.py --port 8080

第一次进入先点「注册」，昵称 + 密码（≥6 位）就能用，不用邀请码。
数据库：同目录 textbook.db。
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import sys
import threading
import webbrowser
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "textbook.db")

DB_LOCK = threading.Lock()
DB_PATH = DEFAULT_DB

COOKIE_NAME = "drift_sid"
SESSION_DAYS = 30
PBKDF2_ROUNDS = 120_000

CONDITION_CHOICES = ["全新", "九五新", "九成新", "八成新", "七成新", "有笔记"]
BOOK_STATUS = {"available": "待接手", "reserved": "已预约", "sold": "已成交"}


# ==========================================================================
# 一、数据层
# ==========================================================================
def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect(db_path: str = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname    TEXT    NOT NULL UNIQUE,
    pwd         TEXT    NOT NULL,
    contact     TEXT    NOT NULL DEFAULT '',
    is_admin    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT    PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT    NOT NULL,
    expires_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT    PRIMARY KEY,
    value       TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS books (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT    NOT NULL,
    course      TEXT    NOT NULL DEFAULT '',
    isbn        TEXT    NOT NULL DEFAULT '',
    condition   TEXT    NOT NULL DEFAULT '八成新',
    price       REAL    NOT NULL DEFAULT 0,
    contact     TEXT    NOT NULL,
    owner       TEXT    NOT NULL DEFAULT '',
    owner_id    INTEGER,
    note        TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'available',
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    sold_at     TEXT
);

CREATE TABLE IF NOT EXISTS reservations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    book_id     INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
    buyer       TEXT    NOT NULL,
    buyer_id    INTEGER,
    contact     TEXT    NOT NULL,
    message     TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'pending',
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_books_status ON books(status);
CREATE INDEX IF NOT EXISTS idx_res_book ON reservations(book_id, status);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
"""


def init_db(db_path: str = None) -> None:
    with connect(db_path) as conn:
        conn.executescript(SCHEMA)
        book_cols = {r["name"] for r in conn.execute("PRAGMA table_info(books)")}
        if "owner_id" not in book_cols:
            conn.execute("ALTER TABLE books ADD COLUMN owner_id INTEGER")
        res_cols = {r["name"] for r in conn.execute("PRAGMA table_info(reservations)")}
        if "buyer_id" not in res_cols:
            conn.execute("ALTER TABLE reservations ADD COLUMN buyer_id INTEGER")
        # 注册邀请码（已停用，保留兼容老数据）
        conn.commit()


def get_setting(conn, key: str, default: str = "") -> str:
    """预留的配置读取（老库里有 invite_code，已不再使用）。"""
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


# ==========================================================================
# 二、账号与会话
# ==========================================================================
def hash_password(pwd: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt}${dk.hex()}"


def verify_password(pwd: str, stored: str) -> bool:
    try:
        algo, rounds, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False


def create_session(conn, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    ts = now_str()
    expires = (datetime.now() + timedelta(days=SESSION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO sessions(token, user_id, created_at, expires_at) VALUES(?,?,?,?)",
        (token, user_id, ts, expires),
    )
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (ts,))
    conn.commit()
    return token


def user_from_token(conn, token: str):
    if not token:
        return None
    row = conn.execute(
        """SELECT u.id, u.nickname, u.contact, u.is_admin, s.expires_at
             FROM sessions s JOIN users u ON u.id = s.user_id
            WHERE s.token = ?""",
        (token,),
    ).fetchone()
    if not row:
        return None
    if row["expires_at"] < now_str():
        conn.execute("DELETE FROM sessions WHERE token=?", (token,))
        conn.commit()
        return None
    return {
        "id": row["id"],
        "nickname": row["nickname"],
        "contact": row["contact"],
        "is_admin": bool(row["is_admin"]),
    }


def claim_legacy(conn, user) -> None:
    """老数据没有 owner_id/buyer_id，登录时按昵称认领一次。"""
    conn.execute(
        "UPDATE books SET owner_id=? WHERE owner_id IS NULL AND owner=?",
        (user["id"], user["nickname"]),
    )
    conn.execute(
        "UPDATE reservations SET buyer_id=? WHERE buyer_id IS NULL AND buyer=?",
        (user["id"], user["nickname"]),
    )
    conn.commit()


def register_user(conn, data: dict):
    nickname = clean_text(data.get("nickname"), 20)
    password = str(data.get("password") or "")
    if len(nickname) < 1:
        raise ApiError("昵称不能为空")
    if len(password) < 6:
        raise ApiError("密码至少 6 位")
    if conn.execute("SELECT 1 FROM users WHERE nickname=?", (nickname,)).fetchone():
        raise ApiError("这个昵称已经被用了，换一个", 409)

    is_admin = 1 if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() else 0
    cur = conn.execute(
        "INSERT INTO users(nickname, pwd, contact, is_admin, created_at) VALUES(?,?,?,?,?)",
        (nickname, hash_password(password), clean_text(data.get("contact"), 60), is_admin, now_str()),
    )
    conn.commit()
    user = {"id": cur.lastrowid, "nickname": nickname, "contact": clean_text(data.get("contact"), 60),
            "is_admin": bool(is_admin)}
    claim_legacy(conn, user)
    token = create_session(conn, user["id"])
    return {"user": user, "token": token}


def login_user(conn, data: dict):
    nickname = clean_text(data.get("nickname"), 20)
    password = str(data.get("password") or "")
    row = conn.execute(
        "SELECT id, nickname, pwd, contact, is_admin FROM users WHERE nickname=?", (nickname,)
    ).fetchone()
    if not row or not verify_password(password, row["pwd"]):
        raise ApiError("昵称或密码不对", 401)
    user = {"id": row["id"], "nickname": row["nickname"], "contact": row["contact"],
            "is_admin": bool(row["is_admin"])}
    claim_legacy(conn, user)
    token = create_session(conn, user["id"])
    return {"user": user, "token": token}


# ==========================================================================
# 三、业务逻辑
# ==========================================================================
class ApiError(Exception):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code


def norm_isbn(raw) -> str:
    return re.sub(r"[^0-9Xx]", "", str(raw or "")).upper()


def clean_text(raw, limit: int = 200) -> str:
    return str(raw or "").strip()[:limit]


def active_reservations(conn, book_id: int):
    return conn.execute(
        "SELECT * FROM reservations WHERE book_id=? AND status IN ('pending','accepted')",
        (book_id,),
    ).fetchall()


def refresh_book_status(conn, book_id: int) -> None:
    row = conn.execute("SELECT status FROM books WHERE id=?", (book_id,)).fetchone()
    if not row or row["status"] == "sold":
        return
    target = "reserved" if active_reservations(conn, book_id) else "available"
    if row["status"] != target:
        conn.execute(
            "UPDATE books SET status=?, updated_at=? WHERE id=?", (target, now_str(), book_id)
        )


def list_books(conn, user, q: str = "", status: str = "", mine: bool = False):
    sql = [
        """SELECT b.*,
                  (SELECT COUNT(*) FROM reservations r
                    WHERE r.book_id=b.id AND r.status='pending') AS reserve_count
             FROM books b WHERE 1=1"""
    ]
    args = []
    if q:
        like = f"%{q}%"
        sql.append("AND (b.title LIKE ? OR b.course LIKE ? OR b.isbn LIKE ? OR b.owner LIKE ?)")
        args += [like, like, like, like]
    if status in BOOK_STATUS:
        sql.append("AND b.status = ?")
        args.append(status)
    if mine:
        sql.append("AND b.owner_id = ?")
        args.append(user["id"])
    sql.append(
        "ORDER BY CASE b.status WHEN 'available' THEN 0 WHEN 'reserved' THEN 1 ELSE 2 END,"
        " b.created_at DESC, b.id DESC"
    )
    rows = conn.execute(" ".join(sql), args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["is_mine"] = d["owner_id"] == user["id"]
        out.append(d)
    return out


def decorate(book: dict, user) -> dict:
    book["is_mine"] = book.get("owner_id") == user["id"]
    for r in book.get("reservations", []):
        is_buyer = r.get("buyer_id") == user["id"]
        r["is_mine"] = is_buyer
        r["can_accept"] = bool(book["is_mine"] and r["status"] == "pending")
        r["can_cancel"] = bool(is_buyer and r["status"] in ("pending", "accepted"))
        r["can_decline"] = bool(
            book["is_mine"] and not is_buyer and r["status"] in ("pending", "accepted")
        )
    return book


def get_book(conn, book_id: int, user):
    row = conn.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if not row:
        return None
    book = dict(row)
    book["reservations"] = [
        dict(r)
        for r in conn.execute(
            """SELECT * FROM reservations WHERE book_id=?
               ORDER BY CASE status WHEN 'accepted' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, id""",
            (book_id,),
        )
    ]
    return decorate(book, user)


def require_book(conn, book_id: int):
    book = conn.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if not book:
        raise ApiError("这本教材不存在或已被删除", 404)
    return book


def require_owner(book, user):
    if book["owner_id"] != user["id"] and not user["is_admin"]:
        raise ApiError("只有挂这本书的人才能操作", 403)


def create_book(conn, user, data: dict) -> dict:
    title = clean_text(data.get("title"), 80)
    contact = clean_text(data.get("contact"), 60) or user["contact"]
    if not title:
        raise ApiError("书名不能为空")
    if not contact:
        raise ApiError("请留一个联系方式，方便同学联系你")
    try:
        price = float(data.get("price") or 0)
    except (TypeError, ValueError):
        raise ApiError("期望价格要填数字，比如 15 或 15.5")
    if price < 0:
        raise ApiError("期望价格不能是负数")

    condition = clean_text(data.get("condition"), 12)
    if condition not in CONDITION_CHOICES:
        condition = "八成新"

    ts = now_str()
    cur = conn.execute(
        """INSERT INTO books (title, course, isbn, condition, price, contact, owner, owner_id,
                              note, status, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?, 'available', ?, ?)""",
        (
            title,
            clean_text(data.get("course"), 60),
            norm_isbn(data.get("isbn")),
            condition,
            round(price, 2),
            contact,
            user["nickname"],
            user["id"],
            clean_text(data.get("note"), 300),
            ts,
            ts,
        ),
    )
    conn.execute("UPDATE users SET contact=? WHERE id=? AND contact=''", (contact, user["id"]))
    conn.commit()
    return get_book(conn, cur.lastrowid, user)


def update_book(conn, user, book_id: int, data: dict) -> dict:
    book = require_book(conn, book_id)
    require_owner(book, user)
    title = clean_text(data.get("title"), 80)
    contact = clean_text(data.get("contact"), 60) or book["contact"]
    if not title:
        raise ApiError("书名不能为空")
    if not contact:
        raise ApiError("联系方式不能为空")
    try:
        price = float(data.get("price") or 0)
    except (TypeError, ValueError):
        raise ApiError("期望价格要填数字")
    if price < 0:
        raise ApiError("期望价格不能是负数")

    condition = clean_text(data.get("condition"), 12)
    if condition not in CONDITION_CHOICES:
        condition = "八成新"

    conn.execute(
        """UPDATE books SET title=?, course=?, isbn=?, condition=?, price=?, contact=?,
                            note=?, updated_at=? WHERE id=?""",
        (
            title,
            clean_text(data.get("course"), 60),
            norm_isbn(data.get("isbn")),
            condition,
            round(price, 2),
            contact,
            clean_text(data.get("note"), 300),
            now_str(),
            book_id,
        ),
    )
    conn.commit()
    return get_book(conn, book_id, user)


def reserve_book(conn, user, book_id: int, data: dict) -> dict:
    book = require_book(conn, book_id)
    if book["owner_id"] == user["id"]:
        raise ApiError("这是你自己挂的书", 409)
    if book["status"] == "sold":
        raise ApiError("这本教材已经成交下架了，看看别的吧", 409)

    contact = clean_text(data.get("contact"), 60) or user["contact"]
    if not contact:
        raise ApiError("请填写联系方式，卖家要能找到你")

    dup = conn.execute(
        """SELECT 1 FROM reservations WHERE book_id=? AND buyer_id=?
           AND status IN ('pending','accepted')""",
        (book_id, user["id"]),
    ).fetchone()
    if dup:
        raise ApiError("你已经预约过这本书了，等卖家回复就行", 409)

    ts = now_str()
    cur = conn.execute(
        """INSERT INTO reservations (book_id, buyer, buyer_id, contact, message, status,
                                     created_at, updated_at)
           VALUES (?,?,?,?,?, 'pending', ?, ?)""",
        (book_id, user["nickname"], user["id"], contact,
         clean_text(data.get("message"), 200), ts, ts),
    )
    conn.execute("UPDATE users SET contact=? WHERE id=? AND contact=''", (contact, user["id"]))
    refresh_book_status(conn, book_id)
    conn.commit()
    return {"reservation_id": cur.lastrowid, "book": get_book(conn, book_id, user)}


def accept_reservation(conn, user, res_id: int) -> dict:
    row = conn.execute("SELECT * FROM reservations WHERE id=?", (res_id,)).fetchone()
    if not row:
        raise ApiError("预约记录不存在", 404)
    book = require_book(conn, row["book_id"])
    require_owner(book, user)
    if row["status"] != "pending":
        raise ApiError("这条预约已经处理过了", 409)

    ts = now_str()
    conn.execute("UPDATE reservations SET status='accepted', updated_at=? WHERE id=?", (ts, res_id))
    conn.execute(
        """UPDATE reservations SET status='closed', updated_at=?
           WHERE book_id=? AND id<>? AND status='pending'""",
        (ts, row["book_id"], res_id),
    )
    conn.execute("UPDATE books SET status='reserved', updated_at=? WHERE id=?", (ts, row["book_id"]))
    conn.commit()
    return get_book(conn, row["book_id"], user)


def cancel_reservation(conn, user, res_id: int) -> dict:
    row = conn.execute("SELECT * FROM reservations WHERE id=?", (res_id,)).fetchone()
    if not row:
        raise ApiError("预约记录不存在", 404)
    book = require_book(conn, row["book_id"])
    is_buyer = row["buyer_id"] == user["id"]
    if not is_buyer:
        require_owner(book, user)
    if row["status"] not in ("pending", "accepted"):
        raise ApiError("这条预约已经结束了", 409)

    conn.execute(
        "UPDATE reservations SET status='canceled', updated_at=? WHERE id=?", (now_str(), res_id)
    )
    refresh_book_status(conn, row["book_id"])
    conn.commit()
    return get_book(conn, row["book_id"], user)


def mark_sold(conn, user, book_id: int) -> dict:
    book = require_book(conn, book_id)
    require_owner(book, user)
    ts = now_str()
    conn.execute(
        "UPDATE books SET status='sold', sold_at=?, updated_at=? WHERE id=?", (ts, ts, book_id)
    )
    conn.execute(
        "UPDATE reservations SET status='closed', updated_at=? WHERE book_id=? AND status='pending'",
        (ts, book_id),
    )
    conn.commit()
    return get_book(conn, book_id, user)


def relist_book(conn, user, book_id: int) -> dict:
    book = require_book(conn, book_id)
    require_owner(book, user)
    ts = now_str()
    conn.execute(
        "UPDATE books SET status='available', sold_at=NULL, updated_at=? WHERE id=?", (ts, book_id)
    )
    conn.execute(
        """UPDATE reservations SET status='closed', updated_at=?
           WHERE book_id=? AND status IN ('pending','accepted')""",
        (ts, book_id),
    )
    conn.commit()
    return get_book(conn, book_id, user)


def delete_book(conn, user, book_id: int) -> dict:
    book = require_book(conn, book_id)
    require_owner(book, user)
    conn.execute("DELETE FROM books WHERE id=?", (book_id,))
    conn.commit()
    return {"deleted": book_id}


def stats(conn, user) -> dict:
    rows = conn.execute("SELECT status, COUNT(*) c FROM books GROUP BY status").fetchall()
    by_status = {r["status"]: r["c"] for r in rows}
    return {
        "available": by_status.get("available", 0),
        "reserved": by_status.get("reserved", 0),
        "sold": by_status.get("sold", 0),
        "total": sum(by_status.values()),
        "reservations": conn.execute(
            "SELECT COUNT(*) c FROM reservations WHERE status='pending'"
        ).fetchone()["c"],
        "mine": conn.execute(
            "SELECT COUNT(*) c FROM books WHERE owner_id=?", (user["id"],)
        ).fetchone()["c"],
    }


# ==========================================================================
# 四、HTTP 服务
# ==========================================================================
class Handler(BaseHTTPRequestHandler):
    server_version = "TextbookDrift/3.0"
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: bytes, content_type: str, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data, code: int = 200, headers=None):
        self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", headers)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > 200_000:
            raise ApiError("请求内容太大了", 413)
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError("请求内容不是合法的 JSON")
        if not isinstance(data, dict):
            raise ApiError("请求内容应该是 JSON 对象")
        return data

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self._route("GET")

    def do_HEAD(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie") or ""
        try:
            jar = SimpleCookie(raw)
        except Exception:
            return ""
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel else ""

    def _route(self, method: str):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path.startswith("/api/"):
                payload = self._api(method, path, parse_qs(parsed.query))
                if payload is not None:
                    data, headers = payload if isinstance(payload, tuple) else (payload, None)
                    self._json(data, 200, headers)
            elif path in ("/", "/index.html"):
                self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            else:
                self._send(404, b"404 Not Found", "text/plain; charset=utf-8")
        except ApiError as e:
            self._json({"error": e.message}, e.code)
        except BrokenPipeError:
            pass
        except Exception as e:
            print(f"[error] {method} {path}: {e}", file=sys.stderr)
            self._json({"error": f"服务器内部错误：{e}"}, 500)

    def _api(self, method: str, path: str, query: dict):
        def q1(name: str) -> str:
            return (query.get(name) or [""])[0].strip()

        with DB_LOCK, connect() as conn:
            token = self._cookie_token()
            user = user_from_token(conn, token)

            # ---------- 公开接口 ----------
            if path == "/api/me" and method == "GET":
                return {"user": user}

            if path == "/api/login" and method == "POST":
                result = login_user(conn, self._read_json())
                return result["user"], self._cookie_header(result["token"])

            if path == "/api/register" and method == "POST":
                result = register_user(conn, self._read_json())
                return result["user"], self._cookie_header(result["token"])

            if path == "/api/logout" and method == "POST":
                if token:
                    conn.execute("DELETE FROM sessions WHERE token=?", (token,))
                    conn.commit()
                return {"ok": True}

            # ---------- 以下都要登录 ----------
            if not user:
                raise ApiError("请先登录", 401)

            if path == "/api/password" and method == "POST":
                data = self._read_json()
                old = str(data.get("old") or "")
                new = str(data.get("new") or "")
                row = conn.execute("SELECT pwd FROM users WHERE id=?", (user["id"],)).fetchone()
                if not row or not verify_password(old, row["pwd"]):
                    raise ApiError("原密码不对", 403)
                if len(new) < 6:
                    raise ApiError("新密码至少 6 位")
                conn.execute("UPDATE users SET pwd=? WHERE id=?", (hash_password(new), user["id"]))
                conn.execute(
                    "DELETE FROM sessions WHERE user_id=? AND token<>?", (user["id"], token)
                )
                conn.commit()
                return {"ok": True}

            if path == "/api/books" and method == "GET":
                return {
                    "books": list_books(conn, user, q1("q"), q1("status"), q1("mine") == "1"),
                    "stats": stats(conn, user),
                }

            if path == "/api/books" and method == "POST":
                return create_book(conn, user, self._read_json())

            if path == "/api/stats" and method == "GET":
                return stats(conn, user)

            m = re.fullmatch(r"/api/books/(\d+)", path)
            if m:
                book_id = int(m.group(1))
                if method == "GET":
                    book = get_book(conn, book_id, user)
                    if not book:
                        raise ApiError("这本教材不存在或已被删除", 404)
                    return book
                if method == "PUT":
                    return update_book(conn, user, book_id, self._read_json())
                if method == "DELETE":
                    return delete_book(conn, user, book_id)

            m = re.fullmatch(r"/api/books/(\d+)/reserve", path)
            if m and method == "POST":
                return reserve_book(conn, user, int(m.group(1)), self._read_json())

            m = re.fullmatch(r"/api/books/(\d+)/sold", path)
            if m and method == "POST":
                return mark_sold(conn, user, int(m.group(1)))

            m = re.fullmatch(r"/api/books/(\d+)/relist", path)
            if m and method == "POST":
                return relist_book(conn, user, int(m.group(1)))

            m = re.fullmatch(r"/api/reservations/(\d+)/accept", path)
            if m and method == "POST":
                return accept_reservation(conn, user, int(m.group(1)))

            m = re.fullmatch(r"/api/reservations/(\d+)/cancel", path)
            if m and method == "POST":
                return cancel_reservation(conn, user, int(m.group(1)))

            raise ApiError(f"接口不存在：{method} {path}", 404)

    @staticmethod
    def _cookie_header(token: str):
        max_age = SESSION_DAYS * 24 * 3600
        return [
            ("Set-Cookie",
             f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}")
        ]


def lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips)


def pick_port(host: str, port: int, tries: int = 12) -> int:
    for offset in range(tries):
        candidate = port + offset
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0" if host == "0.0.0.0" else "127.0.0.1", candidate))
                return candidate
            except OSError:
                continue
    raise SystemExit(f"端口从 {port} 起连续 {tries} 个都被占用了，用 --port 换一个吧")




def main():
    global DB_PATH
    parser = argparse.ArgumentParser(description="二手教材漂流站")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认仅本机；0.0.0.0 让同一 WiFi 的其他设备访问")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")),
                        help="端口，默认 8000；云端会用环境变量 PORT 覆盖")
    parser.add_argument("--db", default=DEFAULT_DB, help="数据库文件路径")
    parser.add_argument("--reset-password", nargs=2, metavar=("昵称", "新密码"),
                        help="重置某个账号的密码后退出，用于忘记密码")
    parser.add_argument("--no-browser", action="store_true", help="启动后不要自动开浏览器")
    args = parser.parse_args()

    DB_PATH = os.path.abspath(args.db)
    _parent = os.path.dirname(DB_PATH)
    if _parent and not os.path.isdir(_parent):
        try:
            os.makedirs(_parent, exist_ok=True)
            print(f"已创建数据目录：{_parent}")
        except OSError as e:
            print(f"警告：无法创建数据目录 {_parent}：{e}")
    init_db(DB_PATH)

    with connect() as conn:
        if args.reset_password:
            nick, newpwd = args.reset_password
            row = conn.execute("SELECT id FROM users WHERE nickname=?", (nick,)).fetchone()
            if not row:
                print(f"没有找到昵称是「{nick}」的账号")
                return
            if len(newpwd) < 6:
                print("新密码至少 6 位")
                return
            conn.execute("UPDATE users SET pwd=? WHERE id=?", (hash_password(newpwd), row["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
            conn.commit()
            print(f"已重置「{nick}」的密码，之前登录过的设备都要重新登录。")
            return
        has_user = bool(conn.execute("SELECT 1 FROM users LIMIT 1").fetchone())

    port = pick_port(args.host, args.port)
    httpd = ThreadingHTTPServer((args.host, port), Handler)
    httpd.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"

    # 记下自己的 PID，方便「停止.bat」精准关掉本程序
    pid_path = os.path.join(BASE_DIR, "app.pid")
    try:
        with open(pid_path, "w", encoding="utf-8") as f:
            f.write(f"{os.getpid()} {port}")
    except OSError:
        pid_path = None

    print("=" * 60)
    print("  二手教材漂流站 已启动")
    print(f"  本机打开： {url}")
    if args.host == "0.0.0.0":
        ips = lan_ips()
        if ips:
            print("  同一 WiFi 的其他设备：")
            for ip in ips:
                print(f"     http://{ip}:{port}/")
    print(f"  已有账号：{'有，直接登录' if has_user else '还没有，先点「注册」建一个'}")
    print(f"  数据： {DB_PATH}")

    print("  按 Ctrl+C 停止")
    print("=" * 60, flush=True)

    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        httpd.server_close()
        if pid_path:
            try:
                with open(pid_path, encoding="utf-8") as f:
                    if f.read().split()[0] == str(os.getpid()):
                        os.remove(pid_path)
            except (OSError, IndexError):
                pass
        print("已停止，数据都留在 textbook.db 里了。")


# ==========================================================================
# 六、前端页面
# ==========================================================================
PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>教材漂流站</title>
<style>
  :root{
    --fs: 24px;
    --bg:#f6f3ec; --card:#fffdf9; --ink:#2f2a24; --ink-2:#6b6257; --ink-3:#94897c;
    --line:#e6dfd3; --green:#2f6b4f; --green-soft:#e8f1ea; --amber:#a9711c;
    --amber-soft:#fbf0dc; --red:#b4443a; --red-soft:#fbeae7;
    --shadow:0 1px 2px rgba(60,48,32,.06);
    --shadow-hover:0 6px 14px -8px rgba(60,48,32,.28);
  }
  html{font-size:var(--fs)}
  *{box-sizing:border-box}
  html,body{margin:0;padding:0}
  body{background:var(--bg);color:var(--ink);font-size:.875rem;line-height:1.6;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
    -webkit-font-smoothing:antialiased;text-size-adjust:100%}
  .wrap{max-width:67rem;margin:0 auto;padding:1.5rem 1.25rem 4rem}
  [hidden]{display:none !important}

  header{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-bottom:1.25rem}
  .brand{display:flex;align-items:center;gap:.75rem}
  .logo{width:2.75rem;height:2.75rem;border-radius:.8rem;background:var(--green);color:#fff;
    display:grid;place-items:center;font-size:1.3rem;line-height:1;flex:none}
  h1{font-size:1.375rem;margin:0;font-weight:700;letter-spacing:.5px}
  .sub{margin:.15rem 0 0;color:var(--ink-3);font-size:.78rem}
  .me{display:flex;align-items:center;gap:.45rem;background:var(--card);border:1px solid var(--line);
    border-radius:99rem;padding:.3rem .45rem .3rem .8rem;font-size:.78rem;color:var(--ink-2)}
  .me b{color:var(--ink)}
  .me .dot{width:.35rem;height:.35rem;border-radius:50%;background:var(--green)}
  .me button{border:0;background:var(--green-soft);color:var(--green);border-radius:99rem;
    padding:.18rem .55rem;font-size:.7rem;cursor:pointer;font-family:inherit}

  .stats{display:grid;grid-template-columns:repeat(3,1fr);gap:.75rem;margin-bottom:1.1rem}
  .stat{background:var(--card);border:1px solid var(--line);border-radius:.875rem;padding:.8rem .9rem}
  .stat .n{font-size:1.5rem;font-weight:700;line-height:1.1;font-variant-numeric:tabular-nums}
  .stat .l{font-size:.72rem;color:var(--ink-3);margin-top:.2rem}
  .stat.a .n{color:var(--green)} .stat.b .n{color:var(--amber)} .stat.c .n{color:var(--ink-2)}

  .toolbar{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center;margin-bottom:1rem}
  .search{position:relative;flex:1 1 16rem;min-width:10rem}
  .search input{width:100%;padding:.65rem .8rem .65rem 2.2rem;border:1px solid var(--line);
    border-radius:.75rem;background:var(--card);font-size:.85rem;color:var(--ink);outline:none}
  .search input:focus{border-color:#bcd3c3}
  .search svg{position:absolute;left:.7rem;top:50%;transform:translateY(-50%);width:.85rem;height:.85rem;opacity:.45}
  .chips{display:flex;gap:.25rem;background:#efeade;border-radius:.7rem;padding:.25rem}
  .chip{border:0;background:transparent;padding:.4rem .75rem;border-radius:.5rem;font-size:.78rem;
    color:var(--ink-2);cursor:pointer;white-space:nowrap}
  .chip.on{background:var(--card);color:var(--ink);font-weight:600;box-shadow:var(--shadow)}
  .toggle{display:flex;align-items:center;gap:.4rem;font-size:.78rem;color:var(--ink-2);cursor:pointer}
  .btn{border:0;border-radius:.7rem;padding:.6rem 1rem;font-size:.85rem;font-weight:600;cursor:pointer;
    background:var(--green);color:#fff;white-space:nowrap;font-family:inherit}
  .btn:disabled{opacity:.55;cursor:not-allowed}
  #btnNew{margin-left:auto}
  .btn.ghost{background:var(--card);color:var(--ink-2);border:1px solid var(--line)}
  .btn.sm{padding:.35rem .7rem;font-size:.75rem;border-radius:.55rem;font-weight:500}
  .btn.danger{background:var(--red-soft);color:var(--red)}

  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(15rem,1fr));gap:.85rem}
  .card{background:var(--card);border:1px solid var(--line);border-radius:.9rem;padding:.9rem .9rem .7rem;
    box-shadow:var(--shadow);display:flex;flex-direction:column;gap:.55rem;cursor:pointer}
  .card:hover{border-color:#d5cbb9;box-shadow:var(--shadow-hover)}
  .card.sold{opacity:.7}
  .card-top{display:flex;justify-content:space-between;gap:.5rem;align-items:flex-start}
  .title{font-size:.95rem;font-weight:650;line-height:1.35;margin:0}
  .badge{font-size:.7rem;padding:.15rem .45rem;border-radius:.35rem;white-space:nowrap;font-weight:600;flex:none}
  .badge.available{background:var(--green-soft);color:var(--green)}
  .badge.reserved{background:var(--amber-soft);color:var(--amber)}
  .badge.sold{background:#eee9df;color:var(--ink-3)}
  .meta{display:flex;flex-wrap:wrap;gap:.3rem;align-items:center}
  .tag{font-size:.72rem;color:var(--ink-2);background:#f2eee5;border-radius:.35rem;padding:.15rem .45rem}
  .tag.course{background:#eaf0f7;color:#3c5c85}
  .price{font-size:1.15rem;font-weight:700;color:var(--green);font-variant-numeric:tabular-nums}
  .price small{font-size:.7rem;font-weight:500;color:var(--ink-3);margin-left:.15rem}
  .price.free{color:var(--amber)}
  .card-bottom{display:flex;justify-content:space-between;align-items:center;gap:.4rem;
    border-top:1px dashed var(--line);padding-top:.55rem;margin-top:auto;font-size:.72rem;color:var(--ink-3)}
  .who{display:flex;align-items:center;gap:.35rem;min-width:0}
  .avatar{width:1.1rem;height:1.1rem;border-radius:50%;background:#e2ddd1;color:#6b6257;
    display:grid;place-items:center;font-size:.62rem;flex:none}
  .who span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .rc{color:var(--amber);font-weight:600}

  .empty{grid-column:1/-1;text-align:center;padding:3rem 1rem;color:var(--ink-3);
    background:var(--card);border:1px dashed var(--line);border-radius:1rem}
  .empty p{margin:.3rem 0}
  .empty .big{font-size:.95rem;color:var(--ink-2);font-weight:600}

  .mask{position:fixed;inset:0;background:rgba(40,32,22,.5);display:none;
    align-items:flex-start;justify-content:center;padding:2rem 1rem;z-index:50;overflow:auto}
  .mask.on{display:flex}
  .modal{background:var(--card);border-radius:1.1rem;width:100%;max-width:33rem;padding:1.4rem;
    box-shadow:0 18px 40px -18px rgba(40,32,22,.45)}
  .modal h2{font-size:1.1rem;margin:0 0 .2rem}
  .modal .hint{font-size:.75rem;color:var(--ink-3);margin:0 0 1rem}
  .field{margin-bottom:.75rem}
  .field label{display:block;font-size:.75rem;color:var(--ink-2);margin-bottom:.3rem;font-weight:600}
  .field label i{color:var(--red);font-style:normal;margin-left:.1rem}
  .field input,.field select,.field textarea{width:100%;padding:.55rem .7rem;border:1px solid var(--line);
    border-radius:.6rem;background:#fffdf9;font-size:.85rem;font-family:inherit;color:var(--ink);outline:none}
  .field input:focus,.field select:focus,.field textarea:focus{border-color:#bcd3c3}
  .field textarea{resize:vertical;min-height:3.4rem}
  .row2{display:grid;grid-template-columns:1fr 1fr;gap:.7rem}
  .row3{display:grid;grid-template-columns:1.4fr 1fr 1fr;gap:.6rem}
  .actions{display:flex;justify-content:flex-end;gap:.5rem;margin-top:1.1rem}
  .err{background:var(--red-soft);color:var(--red);font-size:.78rem;padding:.5rem .7rem;
    border-radius:.55rem;margin-bottom:.7rem;display:none}
  .err.on{display:block}

  .d-head{display:flex;justify-content:space-between;gap:.7rem;align-items:flex-start;margin-bottom:.8rem}
  .d-head h2{margin:0 0 .35rem}
  .kv{display:grid;grid-template-columns:4.5rem 1fr;gap:.35rem .6rem;font-size:.8rem;margin:0}
  .kv dt{color:var(--ink-3)} .kv dd{margin:0;color:var(--ink)}
  .sec{margin-top:1rem;padding-top:.9rem;border-top:1px solid var(--line)}
  .sec h3{font-size:.78rem;margin:0 0 .6rem;color:var(--ink-2);letter-spacing:.5px}
  .contact-box{background:#f7f4ec;border:1px solid var(--line);border-radius:.7rem;padding:.6rem .8rem;
    font-size:.85rem;display:flex;justify-content:space-between;align-items:center;gap:.5rem}
  .contact-box b{font-variant-numeric:tabular-nums}
  .res{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.5rem}
  .res li{border:1px solid var(--line);border-radius:.7rem;padding:.55rem .7rem;background:#fff;font-size:.78rem}
  .res .r-top{display:flex;justify-content:space-between;gap:.5rem;align-items:center;margin-bottom:.15rem}
  .res .r-name{font-weight:600}
  .res .r-meta{color:var(--ink-3);font-size:.72rem}
  .res .r-msg{margin:.3rem 0 0;color:var(--ink-2)}
  .res .r-act{display:flex;gap:.4rem;margin-top:.5rem;flex-wrap:wrap}
  .st{font-size:.68rem;padding:.1rem .4rem;border-radius:.3rem;font-weight:600}
  .st.pending{background:var(--amber-soft);color:var(--amber)}
  .st.accepted{background:var(--green-soft);color:var(--green)}
  .st.canceled,.st.closed{background:#f0ece3;color:var(--ink-3)}
  .empty-sm{font-size:.78rem;color:var(--ink-3);padding:.4rem 0;margin:0}
  .seller-ops{display:flex;gap:.45rem;flex-wrap:wrap}
  .note{font-size:.75rem;color:var(--ink-2);background:#f7f4ec;border-radius:.55rem;padding:.5rem .7rem;
    margin:.6rem 0 0;line-height:1.5}

  /* 登录 */
  .gate{min-height:100vh;display:grid;place-items:center;padding:2rem 1rem}
  .gate .box{width:100%;max-width:22rem;background:var(--card);border:1px solid var(--line);
    border-radius:1.1rem;padding:1.6rem;box-shadow:var(--shadow-hover)}
  .gate .logo{margin-bottom:.9rem}
  .gate h1{font-size:1.2rem;margin:0 0 .2rem}
  .gate .sub{margin:0 0 1.2rem}
  .tabs{display:flex;gap:.25rem;background:#efeade;border-radius:.7rem;padding:.25rem;margin-bottom:1rem}
  .tabs button{flex:1;border:0;background:transparent;padding:.45rem;border-radius:.5rem;
    font-size:.8rem;color:var(--ink-2);cursor:pointer;font-family:inherit}
  .tabs button.on{background:var(--card);color:var(--ink);font-weight:600;box-shadow:var(--shadow)}

  #toast{position:fixed;left:50%;bottom:2rem;transform:translate(-50%,1rem);background:#2f2a24;color:#fff;
    padding:.55rem 1rem;border-radius:.6rem;font-size:.8rem;opacity:0;pointer-events:none;
    transition:opacity .18s ease,transform .18s ease;z-index:99;max-width:80vw;text-align:center}
  #toast.on{opacity:1;transform:translate(-50%,0)}
  #toast.bad{background:var(--red)}

  @media (max-width:37.5em){
    .wrap{padding:1.1rem .9rem 3rem}
    header{flex-direction:column;align-items:flex-start}
    .stat{padding:.65rem .7rem} .stat .n{font-size:1.3rem}
    .chips{width:100%;justify-content:space-between}
    .row3{grid-template-columns:1fr 1fr}
    .row2{grid-template-columns:1fr}
    .modal{padding:1.1rem;border-radius:.9rem}
  }
</style>
</head>
<body>

<!-- 登录 -->
<div class="gate" id="gate" hidden>
  <div class="box">
    <div class="logo">📚</div>
    <h1>教材漂流站</h1>
    <p class="sub">先登录，再挂书 / 预约</p>
    <div class="tabs">
      <button class="on" data-tab="login">登录</button>
      <button data-tab="register">注册</button>
    </div>
    <div class="err" id="gateErr"></div>
    <div class="field"><label>昵称</label><input id="g_name" placeholder="同班同学怎么称呼你" autocomplete="username"></div>
    <div class="field"><label>密码</label><input id="g_pwd" type="password" placeholder="至少 6 位" autocomplete="current-password"></div>
    <div class="field" id="g_contactWrap" hidden><label>联系方式</label><input id="g_contact" placeholder="微信/QQ/手机号"></div>
    <button class="btn" id="g_submit" style="width:100%">登录</button>
    <p class="hint" style="margin:.9rem 0 0;line-height:1.5">第一次用点上面「注册」，填个昵称和密码就行。</p>
  </div>
</div>

<!-- 主界面 -->
<div class="wrap" id="app" hidden>
  <header>
    <div class="brand">
      <div class="logo">📚</div>
      <div>
        <h1>教材漂流站</h1>
        <p class="sub">上完这门课，就让书漂给下一位同学</p>
      </div>
    </div>
    <div class="me">
      <span class="dot"></span><b id="meName">…</b>
      <button id="btnPwd">改密码</button>
      <button id="btnLogout">退出</button>
    </div>
  </header>

  <div class="stats">
    <div class="stat a"><div class="n" id="sAvail">0</div><div class="l">待接手</div></div>
    <div class="stat b"><div class="n" id="sRes">0</div><div class="l">已预约</div></div>
    <div class="stat c"><div class="n" id="sSold">0</div><div class="l">已成交</div></div>
  </div>

  <div class="toolbar">
    <div class="search">
      <svg viewBox="0 0 24 24" fill="none" stroke="#6b6257" stroke-width="2.2" stroke-linecap="round">
        <circle cx="11" cy="11" r="7"></circle><path d="M20 20l-3.5-3.5"></path>
      </svg>
      <input id="q" placeholder="搜书名、课程名、ISBN…" autocomplete="off">
    </div>
    <div class="chips" id="chips">
      <button class="chip on" data-s="">全部</button>
      <button class="chip" data-s="available">待接手</button>
      <button class="chip" data-s="reserved">已预约</button>
      <button class="chip" data-s="sold">已成交</button>
    </div>
    <label class="toggle"><input type="checkbox" id="mineOnly"> 只看我的</label>
    <button class="btn" id="btnNew">+ 挂一本</button>
  </div>

  <div class="grid" id="grid"></div>
</div>

<!-- 发布 / 编辑 -->
<div class="mask" id="maskForm">
  <div class="modal">
    <h2 id="formTitle">挂一本教材</h2>
    <p class="hint">信息写清楚一点，同班同学更容易接手。</p>
    <div class="err" id="formErr"></div>
    <div class="field"><label>书名 <i>*</i></label><input id="f_title" placeholder="如：高等数学（第七版）上册"></div>
    <div class="row2">
      <div class="field"><label>课程名</label><input id="f_course" placeholder="如：高等数学 A1"></div>
      <div class="field"><label>ISBN</label><input id="f_isbn" placeholder="978-7-04-039663-4"></div>
    </div>
    <div class="row3">
      <div class="field"><label>新旧程度</label>
        <select id="f_cond">
          <option>全新</option><option>九五新</option><option selected>九成新</option>
          <option>八成新</option><option>七成新</option><option>有笔记</option>
        </select>
      </div>
      <div class="field"><label>价格（元）</label><input id="f_price" type="number" min="0" step="0.5" placeholder="0 = 面议"></div>
      <div class="field"><label>联系方式 <i>*</i></label><input id="f_contact" placeholder="微信/QQ/手机号"></div>
    </div>
    <div class="field"><label>备注</label><textarea id="f_note" placeholder="有无划线、是否含答案册、约在哪个教学楼交接…"></textarea></div>
    <div class="actions">
      <button class="btn ghost" data-close="maskForm">取消</button>
      <button class="btn" id="btnSave">发布</button>
    </div>
  </div>
</div>

<div class="mask" id="maskDetail"><div class="modal" id="detailBody"></div></div>

<div class="mask" id="maskPwd">
  <div class="modal" style="max-width:24rem">
    <h2>改密码</h2>
    <p class="hint">改完其他设备上的登录会失效，需要重新登录。</p>
    <div class="err" id="pwdErr"></div>
    <div class="field"><label>原密码</label><input id="p_old" type="password"></div>
    <div class="field"><label>新密码</label><input id="p_new" type="password" placeholder="至少 6 位"></div>
    <div class="actions">
      <button class="btn ghost" data-close="maskPwd">取消</button>
      <button class="btn" id="btnPwdSave">保存</button>
    </div>
  </div>
</div>

<div class="mask" id="maskConfirm">
  <div class="modal" style="max-width:22rem">
    <h2 id="cfTitle">确认操作</h2>
    <p class="hint" id="cfMsg" style="margin-bottom:1.2rem"></p>
    <div class="actions" style="margin-top:0">
      <button class="btn ghost" id="cfNo">取消</button>
      <button class="btn" id="cfYes">确定</button>
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
const S = { me:null, q:"", status:"", mine:false, books:[], stats:{}, editing:null, detail:null, ctrl:null, mode:"login" };

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const STATUS_TEXT = { available:"待接手", reserved:"已预约", sold:"已成交" };
const RES_TEXT = { pending:"待确认", accepted:"已确认", canceled:"已取消", closed:"已结束" };

function toast(msg, bad){
  const t = $("toast");
  t.textContent = msg;
  t.className = "on" + (bad ? " bad" : "");
  clearTimeout(t._tm);
  t._tm = setTimeout(() => { t.className = ""; }, 2200);
}
function openMask(id){ $(id).classList.add("on"); }
function closeMask(id){ $(id).classList.remove("on"); }
document.querySelectorAll("[data-close]").forEach(b => { b.onclick = () => closeMask(b.dataset.close); });
document.querySelectorAll(".mask").forEach(m => m.addEventListener("mousedown", e => {
  if (e.target === m) m.classList.remove("on");
}));
document.addEventListener("keydown", e => {
  if (e.key === "Escape") document.querySelectorAll(".mask.on").forEach(m => m.classList.remove("on"));
});

async function api(path, opts = {}){
  const res = await fetch("/api" + path, { headers:{"Content-Type":"application/json"}, ...opts });
  let data = null;
  try { data = await res.json(); } catch (_) {}
  if (res.status === 401 && S.me) { showGate(); throw new Error("登录已失效，请重新登录"); }
  if (!res.ok) throw new Error((data && data.error) || ("请求失败 " + res.status));
  return data;
}

/* ---------- 登录 / 注册 ---------- */
function showGate(){
  S.me = null;
  $("gate").hidden = false;
  $("app").hidden = true;
  document.querySelectorAll(".mask.on").forEach(m => m.classList.remove("on"));
}
function showApp(){
  $("gate").hidden = true;
  $("app").hidden = false;
  $("meName").textContent = S.me.nickname;
  const c = localStorage.getItem("drift_contact") || (S.me && S.me.contact) || "";
  if (c) $("f_contact").value = c;
}
function setGateMode(mode){
  S.mode = mode;
  document.querySelectorAll(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === mode));
  $("g_contactWrap").hidden = mode !== "register";
  $("g_submit").textContent = mode === "register" ? "注册并进入" : "登录";
  $("g_pwd").autocomplete = mode === "register" ? "new-password" : "current-password";
  $("gateErr").className = "err";
}
document.querySelectorAll(".tabs button").forEach(b => { b.onclick = () => setGateMode(b.dataset.tab); });

async function submitGate(){
  const nickname = $("g_name").value.trim();
  const password = $("g_pwd").value;
  const err = $("gateErr");
  const bad = m => { err.textContent = m; err.className = "err on"; };
  if (!nickname) return bad("昵称不能为空");
  if (!password) return bad("密码不能为空");
  const body = { nickname, password };
  if (S.mode === "register") {
    body.contact = $("g_contact").value.trim();
  }
  $("g_submit").disabled = true;
  try {
    S.me = await api(S.mode === "register" ? "/register" : "/login", { method:"POST", body: JSON.stringify(body) });
    showApp();
    await load();
    toast(S.mode === "register" ? "注册成功，欢迎" : "欢迎回来");
  } catch (e) {
    bad(e.message);
  } finally {
    $("g_submit").disabled = false;
  }
}
$("g_submit").onclick = submitGate;
["g_name","g_pwd","g_contact"].forEach(id => {
  $(id).addEventListener("keydown", e => { if (e.key === "Enter") submitGate(); });
});

$("btnLogout").onclick = async () => {
  try { await api("/logout", { method:"POST" }); } catch (_) {}
  localStorage.removeItem("drift_me");
  showGate();
  toast("已退出");
};
$("btnPwd").onclick = () => { $("p_old").value = ""; $("p_new").value = ""; $("pwdErr").className = "err"; openMask("maskPwd"); };
$("btnPwdSave").onclick = async () => {
  const err = $("pwdErr");
  const bad = m => { err.textContent = m; err.className = "err on"; };
  if (!$("p_old").value || !$("p_new").value) return bad("两项都要填");
  try {
    await api("/password", { method:"POST", body: JSON.stringify({ old: $("p_old").value, new: $("p_new").value }) });
    closeMask("maskPwd");
    toast("密码已修改");
  } catch (e) { bad(e.message); }
};

/* ---------- 列表 ---------- */
function fmtTime(s){
  if (!s) return "";
  const m = String(s).match(/^\d{4}-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/);
  return m ? `${+m[1]}/${+m[2]} ${m[3]}:${m[4]}` : s;
}
function priceHtml(p){
  const n = Number(p) || 0;
  return n > 0
    ? `<div class="price">¥${n % 1 === 0 ? n : n.toFixed(2)}<small>期望</small></div>`
    : `<div class="price free">面议<small>可议 / 赠送</small></div>`;
}

async function load(){
  if (S.ctrl) S.ctrl.abort();
  S.ctrl = new AbortController();
  const params = new URLSearchParams();
  if (S.q) params.set("q", S.q);
  if (S.status) params.set("status", S.status);
  if (S.mine) params.set("mine", "1");
  try {
    const data = await api("/books?" + params.toString(), { signal: S.ctrl.signal });
    S.books = data.books;
    S.stats = data.stats;
    render();
  } catch (e) {
    if (e.name !== "AbortError") toast("加载失败：" + e.message, true);
  }
}

function render(){
  const st = S.stats;
  if ($("sAvail").textContent != st.available) $("sAvail").textContent = st.available ?? 0;
  if ($("sRes").textContent != st.reserved) $("sRes").textContent = st.reserved ?? 0;
  if ($("sSold").textContent != st.sold) $("sSold").textContent = st.sold ?? 0;

  const g = $("grid");
  if (!S.books.length){
    g.innerHTML = `<div class="empty">
      <p class="big">这里还空着</p>
      <p>${S.q || S.status || S.mine ? "换个关键词，或者清掉筛选看看" : "把上完课用不到的教材挂出来，让它漂到下一位同学手里"}</p>
      <p style="margin-top:.9rem"><button class="btn" onclick="openForm()">挂第一本</button></p>
    </div>`;
    return;
  }
  g.innerHTML = S.books.map(b => `<div class="card ${b.status}" onclick="openDetail(${b.id})">
      <div class="card-top">
        <p class="title">${esc(b.title)}</p>
        <span class="badge ${b.status}">${STATUS_TEXT[b.status] || b.status}</span>
      </div>
      <div class="meta">
        ${b.course ? `<span class="tag course">${esc(b.course)}</span>` : ""}
        <span class="tag">${esc(b.condition)}</span>
        ${b.isbn ? `<span class="tag">ISBN ${esc(b.isbn)}</span>` : ""}
      </div>
      ${priceHtml(b.price)}
      <div class="card-bottom">
        <div class="who"><span class="avatar">${esc((b.owner || "?").slice(0,1))}</span>
          <span>${esc(b.owner || "匿名同学")}${b.is_mine ? "（我）" : ""}</span></div>
        ${b.status === "sold"
          ? `<span>${fmtTime(b.sold_at)} 成交</span>`
          : (b.reserve_count > 0 ? `<span class="rc">${b.reserve_count} 人预约</span>` : `<span>${fmtTime(b.created_at)}</span>`)}
      </div>
    </div>`).join("");
}

let timer = null;
$("q").oninput = e => {
  S.q = e.target.value.trim();
  clearTimeout(timer);
  timer = setTimeout(load, 260);
};
$("chips").onclick = e => {
  const b = e.target.closest(".chip"); if (!b) return;
  document.querySelectorAll(".chip").forEach(c => c.classList.toggle("on", c === b));
  S.status = b.dataset.s;
  load();
};
$("mineOnly").onchange = e => { S.mine = e.target.checked; load(); };

/* ---------- 发布 / 编辑 ---------- */
function fillForm(b){
  $("f_title").value = b?.title || "";
  $("f_course").value = b?.course || "";
  $("f_isbn").value = b?.isbn || "";
  const c = b?.condition || "九成新";
  $("f_cond").value = [...$("f_cond").options].some(o => o.value === c) ? c : "九成新";
  $("f_price").value = b ? b.price : "";
  $("f_contact").value = b?.contact || localStorage.getItem("drift_contact") || "";
  $("f_note").value = b?.note || "";
  $("formErr").className = "err";
  $("formTitle").textContent = b ? "编辑这本教材" : "挂一本教材";
  $("btnSave").textContent = b ? "保存修改" : "发布";
  S.editing = b ? b.id : null;
}
function openForm(b){ fillForm(b); openMask("maskForm"); setTimeout(() => $("f_title").focus(), 50); }
$("btnNew").onclick = () => openForm(null);

$("btnSave").onclick = async () => {
  const payload = {
    title: $("f_title").value.trim(),
    course: $("f_course").value.trim(),
    isbn: $("f_isbn").value.trim(),
    condition: $("f_cond").value,
    price: $("f_price").value || 0,
    contact: $("f_contact").value.trim(),
    note: $("f_note").value.trim()
  };
  const err = $("formErr");
  const bad = msg => { err.textContent = msg; err.className = "err on"; };
  if (!payload.title) return bad("书名不能为空");
  if (!payload.contact) return bad("留个联系方式，同学才能找到你");
  try {
    if (S.editing) await api("/books/" + S.editing, { method:"PUT", body: JSON.stringify(payload) });
    else await api("/books", { method:"POST", body: JSON.stringify(payload) });
    localStorage.setItem("drift_contact", payload.contact);
    closeMask("maskForm");
    toast(S.editing ? "已保存修改" : "已挂上，等同学来接手");
    await load();
    if (S.detail) openDetail(S.detail);
  } catch (e) { bad(e.message); }
};

/* ---------- 详情 ---------- */
async function openDetail(id){
  try {
    const b = await api("/books/" + id);
    S.detail = id;
    renderDetail(b);
    openMask("maskDetail");
  } catch (e) { toast(e.message, true); }
}

function renderDetail(b){
  const mine = !!b.is_mine;
  const active = (b.reservations || []).filter(r => r.status === "pending" || r.status === "accepted");
  const pend = active.filter(r => r.status === "pending").length;
  const acc = active.filter(r => r.status === "accepted").length;
  const resTitle = pend ? `${pend} 人等待确认` : (acc ? `${acc} 人已确认` : "暂无");
  const myRes = (b.reservations || []).find(r => r.is_mine && (r.status === "pending" || r.status === "accepted"));

  const resHtml = (b.reservations || []).length
    ? `<ul class="res">${b.reservations.map(r => `
        <li>
          <div class="r-top">
            <span class="r-name">${esc(r.buyer)} <span class="r-meta">${r.is_mine ? "（我）" : ""}</span></span>
            <span class="st ${r.status}">${RES_TEXT[r.status] || r.status}</span>
          </div>
          <div class="r-meta">${esc(r.contact)} · ${fmtTime(r.created_at)}</div>
          ${r.message ? `<p class="r-msg">“${esc(r.message)}”</p>` : ""}
          ${b.status !== "sold" && (r.can_accept || r.can_cancel || r.can_decline) ? `
          <div class="r-act">
            ${r.can_accept ? `<button class="btn sm" onclick="act('reservations/${r.id}/accept', '确认由这位同学接手？其他还在等待的预约会自动结束')">确认给他</button>` : ""}
            ${r.can_cancel ? `<button class="btn sm ghost" onclick="act('reservations/${r.id}/cancel')">取消我的预约</button>` : ""}
            ${r.can_decline ? `<button class="btn sm ghost" onclick="act('reservations/${r.id}/cancel')">婉拒这条</button>` : ""}
          </div>` : ""}
        </li>`).join("")}</ul>`
    : `<p class="empty-sm">还没有人预约。${b.status === "available" ? "把地址发到班群里试试。" : ""}</p>`;

  const sellerOps = mine ? `
    <div class="sec">
      <h3>卖家操作</h3>
      <div class="seller-ops">
        ${b.status !== "sold"
          ? `<button class="btn sm" onclick="act('books/${b.id}/sold', '确认已成交并下架？')">标记已成交并下架</button>`
          : `<button class="btn sm ghost" onclick="act('books/${b.id}/relist')">重新上架</button>`}
        <button class="btn sm ghost" onclick="editFromDetail()">编辑信息</button>
        <button class="btn sm danger" onclick="act('books/${b.id}', '', 'DELETE', '确定删除这条挂单？预约记录也会一起删掉')">删除挂单</button>
      </div>
    </div>` : "";

  $("detailBody").innerHTML = `
    <div class="d-head">
      <div>
        <h2>${esc(b.title)}</h2>
        <div class="meta">
          ${b.course ? `<span class="tag course">${esc(b.course)}</span>` : ""}
          <span class="tag">${esc(b.condition)}</span>
          <span class="badge ${b.status}" style="margin-left:.1rem">${STATUS_TEXT[b.status]}</span>
        </div>
      </div>
      <button class="btn sm ghost" data-close="maskDetail">关闭</button>
    </div>
    ${priceHtml(b.price)}
    <dl class="kv" style="margin-top:.7rem">
      <dt>卖家</dt><dd>${esc(b.owner || "匿名同学")}${mine ? "（我）" : ""}</dd>
      <dt>ISBN</dt><dd>${b.isbn ? esc(b.isbn) : "—"}</dd>
      <dt>挂出时间</dt><dd>${fmtTime(b.created_at)}</dd>
      ${b.sold_at ? `<dt>成交时间</dt><dd>${fmtTime(b.sold_at)}</dd>` : ""}
      ${b.note ? `<dt>备注</dt><dd>${esc(b.note)}</dd>` : ""}
    </dl>
    <div class="sec">
      <h3>卖家联系方式（约好再去拿书）</h3>
      <div class="contact-box"><b>${esc(b.contact)}</b><span style="font-size:.7rem;color:var(--ink-3)">${esc(b.owner || "")}</span></div>
    </div>
    <div class="sec">
      <h3>预约记录 · ${resTitle}</h3>
      ${resHtml}
      ${b.status !== "sold" && !myRes && !mine ? `<div style="margin-top:.6rem"><button class="btn" style="width:100%" onclick="showReserveForm(${b.id})">我要预约这本书</button></div>` : ""}
      ${mine && b.status !== "sold" ? `<p class="note">这是你自己挂的书。同学预约后点「确认给他」，交接完再点下方「标记已成交并下架」。</p>` : ""}
      ${b.status === "sold" ? `<p class="note">这本书已经成交下架，不再接受新预约。</p>` : ""}
    </div>
    <div id="resFormSlot"></div>
    ${sellerOps}
  `;
  $("detailBody").querySelector("[data-close]").onclick = () => closeMask("maskDetail");
}

function showReserveForm(bookId){
  const slot = $("resFormSlot");
  if (slot.innerHTML) { slot.innerHTML = ""; return; }
  slot.innerHTML = `
    <div class="sec">
      <h3>预约信息（卖家和你都能看到）</h3>
      <div class="field"><label>联系方式 <i>*</i></label><input id="r_contact" value="${esc(localStorage.getItem("drift_contact") || "")}" placeholder="微信/QQ/手机号"></div>
      <div class="field"><label>给卖家留句话</label><textarea id="r_msg" placeholder="想约哪个时间、在哪个教学楼拿，都可以写这儿"></textarea></div>
      <div class="err" id="rErr"></div>
      <div class="actions" style="margin-top:.7rem">
        <button class="btn ghost" onclick="document.getElementById('resFormSlot').innerHTML=''">算了</button>
        <button class="btn" onclick="submitReserve(${bookId})">提交预约</button>
      </div>
    </div>`;
  setTimeout(() => $("r_contact").focus(), 50);
}

async function submitReserve(bookId){
  const contact = $("r_contact").value.trim();
  const err = $("rErr");
  if (!contact){
    err.textContent = "留个联系方式，卖家才好找你";
    err.className = "err on";
    return;
  }
  try {
    await api(`/books/${bookId}/reserve`, { method:"POST", body: JSON.stringify({
      contact, message: $("r_msg").value.trim()
    })});
    localStorage.setItem("drift_contact", contact);
    toast("预约已提交，等卖家确认");
    await load();
    openDetail(bookId);
  } catch (e) { err.textContent = e.message; err.className = "err on"; }
}

function editFromDetail(){
  const b = S.books.find(x => x.id === S.detail);
  closeMask("maskDetail");
  if (b) openForm(b);
}

function confirmBox(msg, okText){
  return new Promise(resolve => {
    $("cfMsg").textContent = msg;
    $("cfYes").textContent = okText || "确定";
    openMask("maskConfirm");
    const done = v => {
      closeMask("maskConfirm");
      $("cfYes").onclick = null;
      $("cfNo").onclick = null;
      resolve(v);
    };
    $("cfYes").onclick = () => done(true);
    $("cfNo").onclick = () => done(false);
  });
}

async function act(path, confirmMsg, method = "POST", delMsg){
  const msg = delMsg || confirmMsg;
  if (msg && !(await confirmBox(msg))) return;
  try {
    await api("/" + path, { method });
    toast("已更新");
    await load();
    if (method === "DELETE") { closeMask("maskDetail"); S.detail = null; }
    else if (S.detail) openDetail(S.detail);
  } catch (e) { toast(e.message, true); }
}

/* ---------- 启动 ---------- */
(async function boot(){
  setGateMode("login");
  try {
    const d = await api("/me");
    S.me = d && d.user ? d.user : null;
  } catch (_) {
    S.me = null;
  }
  if (S.me) { showApp(); await load(); }
  else showGate();
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    main()
