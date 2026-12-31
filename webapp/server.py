#!/usr/bin/env python3
"""Local Web App server for SLOTH Crypto Trader Control Center (Port 8793)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import smtplib
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from email.message import EmailMessage
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

import numpy as np

BKK_TZ = ZoneInfo("Asia/Bangkok")
NY_TZ = ZoneInfo("America/New_York")
LON_TZ = ZoneInfo("Europe/London")

HOST = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", 8793))

WEBAPP_DIR = Path(__file__).resolve().parent
WORKSPACE = WEBAPP_DIR.parent
GOLD_DIR = WORKSPACE / "crypto"

SYMBOL_RE = re.compile(r"^[A-Za-z0-9.\-^=]{1,24}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ACTIVE_DATA_DIR: contextvars.ContextVar[Path] = contextvars.ContextVar("ACTIVE_DATA_DIR", default=GOLD_DIR)


def data_dir() -> Path:
    d = ACTIVE_DATA_DIR.get()
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_session_secret() -> bytes:
    env_sec = os.environ.get("SESSION_SECRET")
    if env_sec:
        return env_sec.encode("utf-8")
    raw_pg = _pg_get_raw("secret.key")
    if raw_pg:
        return raw_pg.strip().encode("utf-8")
    sec_path = GOLD_DIR / "secret.key"
    if sec_path.exists():
        val = sec_path.read_text(encoding="utf-8").strip()
        _pg_set_raw("secret.key", val)
        return val.encode("utf-8")
    GOLD_DIR.mkdir(parents=True, exist_ok=True)
    _pg_hydrate_all()
    new_sec = secrets.token_hex(32)
    sec_path.write_text(new_sec, encoding="utf-8")
    _pg_set_raw("secret.key", new_sec)
    return new_sec.encode("utf-8")


def sign_session(username: str, ttl_sec: int = 86400 * 7) -> str:
    exp = int(time.time()) + ttl_sec
    payload = f"{username}|{exp}"
    sig = hmac.new(get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def verify_session(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    try:
        c = SimpleCookie()
        c.load(cookie_header)
        morsel = c.get("sloth_session")
        if not morsel:
            return None
        parts = morsel.value.split("|")
        if len(parts) != 3:
            return None
        username, exp_s, sig = parts
        if int(exp_s) < int(time.time()):
            return None
        expected = hmac.new(get_session_secret(), f"{username}|{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if USERNAME_RE.match(username) and username.lower() != "guest":
            return username
    except Exception:
        return None
    return None


def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
    return dk.hex()


def _sha256(val: str) -> str:
    return hashlib.sha256(val.strip().encode("utf-8")).hexdigest()


def _find_user_key(users: dict, identifier: str) -> str | None:
    ident = (identifier or "").strip().lower()
    if not ident:
        return None
    if ident in users:
        return ident
    for k, rec in users.items():
        if (rec.get("email") or "").strip().lower() == ident:
            return k
    return None


def send_reset_email(to_email: str, username: str, otp: str) -> dict:
    subject = "SLOTH Crypto Trader — รหัส OTP รีเซ็ตรหัสผ่าน"
    body = (
        f"สวัสดีคุณ {username},\n\n"
        f"รหัส OTP สำหรับรีเซ็ตรหัสผ่าน SLOTH Crypto Trader ของคุณคือ: {otp}\n"
        f"(รหัสนี้มีอายุ 15 นาที)\n\n"
        f"หากคุณไม่ได้เป็นผู้ขอรีเซ็ตรหัสผ่าน สามารถเพิกเฉยอีเมลนี้ได้ทันที"
    )
    resend_key = (os.environ.get("RESEND_API_KEY") or "").strip()
    if resend_key:
        try:
            payload = json.dumps({
                "from": os.environ.get("RESEND_FROM", "SLOTH Crypto Trader <onboarding@resend.dev>"),
                "to": [to_email],
                "subject": subject,
                "text": body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=payload,
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return {"sent": r.status in (200, 201), "provider": "resend"}
        except Exception as exc:
            return {"sent": False, "reason": str(exc)}

    smtp_user = (os.environ.get("SMTP_USER") or "").strip()
    smtp_pass = (os.environ.get("SMTP_PASS") or "").strip()
    if smtp_user and smtp_pass:
        try:
            host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
            port = int(os.environ.get("SMTP_PORT", "465"))
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_user
            msg["To"] = to_email
            msg.set_content(body)
            with smtplib.SMTP_SSL(host, port, timeout=12) as srv:
                srv.login(smtp_user, smtp_pass)
                srv.send_message(msg)
            return {"sent": True, "provider": "smtp"}
        except Exception as exc:
            return {"sent": False, "reason": str(exc)}

    return {"sent": False, "reason": "no_email_config"}


def register_user(username: str, email: str, password: str) -> dict:
    username = (username or "").strip()
    email = (email or "").strip().lower()
    if not USERNAME_RE.match(username) or username.lower() == "guest":
        return {"ok": False, "error": "ชื่อผู้ใช้ต้องมี 3-24 ตัวอักษร (a-z, 0-9, _ หรือ -) และห้ามใช้คำว่า guest"}
    if not EMAIL_RE.match(email):
        return {"ok": False, "error": "กรุณากรอกอีเมลให้ถูกต้อง (เช่น name@example.com)"}
    if len(password or "") < 6:
        return {"ok": False, "error": "รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร"}
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = username.lower()
    if key in users:
        return {"ok": False, "error": "ชื่อผู้ใช้นี้มีคนใช้แล้ว กรุณาเลือกชื่ออื่น"}
    if any((u.get("email") or "").lower() == email for u in users.values()):
        return {"ok": False, "error": "อีเมลนี้ถูกใช้สมัครสมาชิกแล้ว"}
    salt = secrets.token_hex(16)
    rec_code = f"SLOTH-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    users[key] = {
        "username": username,
        "email": email,
        "salt": salt,
        "password_hash": _hash_password(password, salt),
        "recovery_hash": _sha256(rec_code),
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(users_path, users)
    return {"ok": True, "user": username, "email": email, "recovery_code": rec_code}


def request_password_reset(identifier: str) -> dict:
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = _find_user_key(users, identifier)
    if not key:
        return {"ok": False, "error": "ไม่พบบัญชีผู้ใช้หรืออีเมลนี้ในระบบ"}
    rec = users[key]
    to_email = rec.get("email") or ""
    if not to_email:
        return {"ok": False, "error": "บัญชีนี้ยังไม่ได้ผูกอีเมล กรุณาใช้ Recovery Code แทน"}
    otp = f"{secrets.randbelow(900000) + 100000}"
    rec["reset_otp_hash"] = _sha256(otp)
    rec["reset_otp_exp"] = int(time.time()) + 900
    write_json(users_path, users)
    mail_res = send_reset_email(to_email, rec["username"], otp)
    masked = to_email[:2] + "***@" + to_email.split("@")[-1]
    if mail_res.get("sent"):
        return {"ok": True, "email_sent": True, "message": f"ส่งรหัส OTP 6 หลักไปยัง {masked} แล้ว (อายุ 15 นาที)"}
    return {
        "ok": True,
        "email_sent": False,
        "message": f"ยังไม่ได้ตั้งค่า SMTP/Resend บนเซิร์ฟเวอร์ จึงส่งเมลถึง {masked} ไม่ได้ — สามารถใช้ Recovery Code กู้คืนได้ทันที",
    }


def reset_password_with_code(identifier: str, method: str, code: str, new_password: str) -> dict:
    if len(new_password or "") < 6:
        return {"ok": False, "error": "รหัสผ่านใหม่ต้องมีอย่างน้อย 6 ตัวอักษร"}
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = _find_user_key(users, identifier)
    if not key:
        return {"ok": False, "error": "ไม่พบบัญชีผู้ใช้หรืออีเมลนี้"}
    rec = users[key]
    code_clean = (code or "").strip().upper() if method == "recovery" else (code or "").strip()
    if method == "recovery":
        expected = rec.get("recovery_hash") or ""
        if not expected or not hmac.compare_digest(_sha256(code_clean), expected):
            return {"ok": False, "error": "Recovery Code ไม่ถูกต้อง"}
    else:
        expected = rec.get("reset_otp_hash") or ""
        exp = int(rec.get("reset_otp_exp") or 0)
        if not expected or time.time() > exp:
            return {"ok": False, "error": "รหัส OTP หมดอายุหรือยังไม่ได้ขอรหัส"}
        if not hmac.compare_digest(_sha256(code_clean), expected):
            return {"ok": False, "error": "รหัส OTP ไม่ถูกต้อง"}

    salt = secrets.token_hex(16)
    rec["salt"] = salt
    rec["password_hash"] = _hash_password(new_password, salt)
    rec.pop("reset_otp_hash", None)
    rec.pop("reset_otp_exp", None)
    write_json(users_path, users)
    return {"ok": True, "user": rec["username"], "message": "เปลี่ยนรหัสผ่านสำเร็จ! กรุณาเข้าสู่ระบบด้วยรหัสใหม่"}


def authenticate_user(username: str, password: str) -> dict:
    username = (username or "").strip()
    users = read_json_safe(GOLD_DIR / "users.json", {})
    if not isinstance(users, dict):
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    rec = users.get(username.lower())
    if not rec:
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    cand = _hash_password(password or "", rec["salt"])
    if not hmac.compare_digest(cand, rec["password_hash"]):
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    return {"ok": True, "user": rec["username"]}

DEFAULT_CONFIG = {
    "symbol": "BTC-USD",
    "mode": "crypto_futures",
    "leverage": 5,
    "risk_profile": "balanced",
    "risk_pct_per_trade": 1.0,
    "daily_loss_pct": 3.0,
    "budget_usd": 5000,
    "cash_buffer_pct": 10,
    "max_position_pct": 75,
    "max_order_usd": 4000,
    "max_loss_per_trade_usd": 50,
    "max_daily_loss_usd": 150,
    "max_trades_per_day": 3,
    "min_reward_risk": 1.5,
    "require_stop": True,
    "contract_size_oz": 100,
    "min_lot": 0.01,
    "max_lot": 5.0,
    "flat_by_bkk": "23:55",
    "blocked": [],
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "discord_webhook_url": "",
    "line_channel_token": "",
    "line_user_id": "",
    "gemini_api_key": "",
    "display_name": "",
    "preferred_style": "daytrade",
    "news_alert_minutes": 30,
    "smart_alerts_enabled": True,
    "sound_enabled": True,
}


_PG_URL = (os.environ.get("DATABASE_URL") or "").strip()
_PG_ENABLED = False
_PG_LOCK = threading.Lock()
_PG_CACHE: dict[str, str] = {}
_PG_CONN = None


def _pg_connect():
    global _PG_CONN, _PG_ENABLED
    if not _PG_URL:
        return None
    try:
        import psycopg2
        if _PG_CONN is None or _PG_CONN.closed:
            _PG_CONN = psycopg2.connect(_PG_URL, connect_timeout=8)
            _PG_CONN.autocommit = True
            with _PG_CONN.cursor() as cur:
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS sloth_kv (key TEXT PRIMARY KEY, val TEXT NOT NULL, updated_at TIMESTAMPTZ DEFAULT NOW())"
                )
        _PG_ENABLED = True
        return _PG_CONN
    except Exception:
        _PG_CONN = None
        return None


def _pg_key(path: Path) -> str:
    try:
        return path.resolve().relative_to(GOLD_DIR.resolve()).as_posix()
    except Exception:
        return path.name


def _pg_get_raw(key: str) -> str | None:
    if key in _PG_CACHE:
        return _PG_CACHE[key]
    if not _PG_URL:
        return None
    with _PG_LOCK:
        conn = _pg_connect()
        if not conn:
            return None
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT val FROM sloth_kv WHERE key = %s", (key,))
                row = cur.fetchone()
            if row:
                _PG_CACHE[key] = row[0]
                return row[0]
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
    return None


def _pg_set_raw(key: str, raw: str) -> None:
    if not _PG_URL:
        return
    _PG_CACHE[key] = raw
    with _PG_LOCK:
        conn = _pg_connect()
        if not conn:
            return
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO sloth_kv (key, val, updated_at) VALUES (%s, %s, NOW()) "
                    "ON CONFLICT (key) DO UPDATE SET val = EXCLUDED.val, updated_at = NOW()",
                    (key, raw),
                )
        except Exception:
            try:
                conn.close()
            except Exception:
                pass


def _pg_hydrate_all() -> None:
    if not _PG_URL:
        return
    with _PG_LOCK:
        conn = _pg_connect()
        if not conn:
            return
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT key, val FROM sloth_kv")
                rows = cur.fetchall()
            for k, v in rows:
                _PG_CACHE[k] = v
                if k == "secret.key" or k.endswith(".json"):
                    target = GOLD_DIR / k
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(v, encoding="utf-8")
        except Exception:
            pass


def read_json_safe(path: Path, default=None):
    key = _pg_key(path)
    raw = _pg_get_raw(key)
    if raw is not None:
        try:
            return json.loads(raw)
        except Exception:
            pass
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json(path: Path, data) -> None:
    raw = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw, encoding="utf-8")
    _pg_set_raw(_pg_key(path), raw)


def _px_decimals(px: float | None) -> int:
    if px is None:
        return 2
    apx = abs(float(px))
    if apx == 0:
        return 2
    if apx < 0.0001:
        return 8
    if apx < 0.01:
        return 6
    if apx < 1.0:
        return 4
    if apx < 20.0:
        return 3
    return 2


def _round_px(px: float | None) -> float:
    if px is None:
        return 0.0
    return round(float(px), _px_decimals(px))


CRYPTO_ALIAS_MAP = {
    "BTC": "BTC-USD", "BTCUSDT": "BTC-USD", "BTCUSD": "BTC-USD",
    "ETH": "ETH-USD", "ETHUSDT": "ETH-USD", "ETHUSD": "ETH-USD",
    "SOL": "SOL-USD", "SOLUSDT": "SOL-USD", "SOLUSD": "SOL-USD",
    "BNB": "BNB-USD", "BNBUSDT": "BNB-USD", "BNBUSD": "BNB-USD",
    "XRP": "XRP-USD", "XRPUSDT": "XRP-USD", "XRPUSD": "XRP-USD",
    "ADA": "ADA-USD", "ADAUSDT": "ADA-USD",
    "AVAX": "AVAX-USD", "AVAXUSDT": "AVAX-USD",
    "TRX": "TRX-USD", "TRXUSDT": "TRX-USD",
    "TON": "TON11419-USD", "TONUSDT": "TON11419-USD", "TON-USD": "TON11419-USD",
    "SUI": "SUI20947-USD", "SUIUSDT": "SUI20947-USD", "SUI-USD": "SUI20947-USD",
    "NEAR": "NEAR-USD", "NEARUSDT": "NEAR-USD",
    "APT": "APT21794-USD", "APTUSDT": "APT21794-USD", "APT-USD": "APT21794-USD",
    "DOT": "DOT-USD", "DOTUSDT": "DOT-USD",
    "ATOM": "ATOM-USD", "ATOMUSDT": "ATOM-USD",
    "LTC": "LTC-USD", "LTCUSDT": "LTC-USD",
    "BCH": "BCH-USD", "BCHUSDT": "BCH-USD",
    "XLM": "XLM-USD", "XLMUSDT": "XLM-USD",
    "LINK": "LINK-USD", "LINKUSDT": "LINK-USD",
    "UNI": "UNI7083-USD", "UNIUSDT": "UNI7083-USD", "UNI-USD": "UNI7083-USD",
    "AAVE": "AAVE-USD", "AAVEUSDT": "AAVE-USD",
    "ARB": "ARB11841-USD", "ARBUSDT": "ARB11841-USD", "ARB-USD": "ARB11841-USD",
    "TAO": "TAO22974-USD", "TAOUSDT": "TAO22974-USD", "TAO-USD": "TAO22974-USD",
    "DOGE": "DOGE-USD", "DOGEUSDT": "DOGE-USD", "DOGEUSD": "DOGE-USD",
    "SHIB": "SHIB-USD", "SHIBUSDT": "SHIB-USD",
    "PEPE": "PEPE24478-USD", "PEPEUSDT": "PEPE24478-USD", "PEPE-USD": "PEPE24478-USD",
}


def clean_symbol(raw: str, default: str = "BTC-USD") -> str:
    s = (raw or "").strip().upper()
    if s in CRYPTO_ALIAS_MAP:
        return CRYPTO_ALIAS_MAP[s]
    if s.endswith("USDT") and len(s) > 4:
        s = s[:-4] + "-USD"
    if SYMBOL_RE.match(s):
        return s
    return default


def fetch_yahoo_chart(symbol: str, interval: str = "5m", range_str: str = "2d") -> dict | None:
    for host in ("query2.finance.yahoo.com", "query1.finance.yahoo.com"):
        url = (
            f"https://{host}/v8/finance/chart/{urllib.parse.quote(symbol)}"
            f"?interval={urllib.parse.quote(interval)}&range={urllib.parse.quote(range_str)}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            res = (data.get("chart") or {}).get("result") or []
            if res:
                return res[0]
        except Exception:
            continue
    return None


def parse_bars(res: dict) -> list[dict]:
    ts_list = res.get("timestamp") or []
    quote = ((res.get("indicators") or {}).get("quote") or [{}])[0]
    opens = quote.get("open") or []
    highs = quote.get("high") or []
    lows = quote.get("low") or []
    closes = quote.get("close") or []
    vols = quote.get("volume") or []

    bars = []
    for i, ts in enumerate(ts_list):
        if i >= len(closes) or closes[i] is None or opens[i] is None or highs[i] is None or lows[i] is None:
            continue
        dt_bkk = datetime.fromtimestamp(ts, tz=BKK_TZ)
        bars.append({
            "ts": int(ts),
            "time_bkk": dt_bkk.strftime("%H:%M"),
            "date_bkk": dt_bkk.strftime("%Y-%m-%d"),
            "dt_bkk": dt_bkk.strftime("%Y-%m-%d %H:%M"),
            "open": _round_px(float(opens[i])),
            "high": _round_px(float(highs[i])),
            "low": _round_px(float(lows[i])),
            "close": _round_px(float(closes[i])),
            "volume": int(vols[i] or 0) if i < len(vols) else 0,
        })
    return bars


def compute_atr(bars: list[dict], period: int = 14) -> float | None:
    if len(bars) < 2:
        return None
    trs = []
    for i in range(1, len(bars)):
        h = bars[i]["high"]
        l = bars[i]["low"]
        pc = bars[i - 1]["close"]
        tr = max(h - l, abs(h - pc), abs(l - pc))
        trs.append(tr)
    if not trs:
        return None
    recent = trs[-period:] if len(trs) >= period else trs
    val = sum(recent) / len(recent)
    return round(val, _px_decimals(val))


def get_gold_session_clock() -> dict:
    now_bkk = datetime.now(BKK_TZ)
    now_ny = now_bkk.astimezone(NY_TZ)
    now_lon = now_bkk.astimezone(LON_TZ)
    hhmm = now_bkk.strftime("%H:%M")

    if "07:00" <= hhmm < "14:00":
        session = "Asia Liquidity (โตเกียว / สิงคโปร์ / เกาหลี)"
        session_code = "ASIA"
        desc = "ตลาดคริปโตเปิด 24/7 — ช่วงเอเชียสร้างกรอบสะสมแรง (Asia Range) วอลุ่มฝั่ง Altcoin/BTC เริ่มขยับ"
        liquidity = "ปานกลาง"
    elif "14:00" <= hhmm < "19:30":
        session = "London Liquidity (ยุโรป / ลอนดอน)"
        session_code = "LONDON"
        desc = "ตลาดคริปโตเปิด 24/7 — กองทุนยุโรปเริ่มเปิดโต๊ะ มักเกิดการเบรกกรอบเอเชีย (London Sweep/Breakout)"
        liquidity = "สูง"
    elif "19:30" <= hhmm <= "23:59" or "00:00" <= hhmm < "03:00":
        session = "US Liquidity Peak (19:30-03:00 น. วอลุ่มพีคสุด!)"
        session_code = "OVERLAP"
        desc = "ช่วง Wall Street / Spot Bitcoin ETF / ข่าว Fed & CPI — สภาพคล่องและวอลุ่มคริปโตพีคที่สุดของวัน"
        liquidity = "สูงสุด (Peak)"
    else:
        session = "Late US / Pre-Asia 24/7 (03:00-07:00 น.)"
        session_code = "LATE_US"
        desc = "ตลาดคริปโตยังเทรดได้ 24/7 — วอลุ่มชะลอตัวหลังตลาดหุ้นสหรัฐฯ ปิด ระวังการแกว่งแคบหรือไส้เทียนหลอก"
        liquidity = "ปานกลาง-ต่ำ"

    return {
        "bkk_time": now_bkk.strftime("%H:%M:%S"),
        "bkk_date": now_bkk.strftime("%Y-%m-%d"),
        "ny_time": now_ny.strftime("%H:%M:%S"),
        "lon_time": now_lon.strftime("%H:%M:%S"),
        "session": session,
        "session_code": session_code,
        "desc": desc,
        "liquidity": liquidity,
        "market_24_7": True,
        "sessions_schedule": [
            {"name": "Asia Liquidity", "bkk": "07:00 - 14:00", "code": "ASIA", "active": session_code == "ASIA"},
            {"name": "London Liquidity", "bkk": "14:00 - 19:30", "code": "LONDON", "active": session_code == "LONDON"},
            {"name": "US Liquidity Peak", "bkk": "19:30 - 03:00", "code": "OVERLAP", "active": session_code == "OVERLAP"},
            {"name": "Late US / Pre-Asia (24/7)", "bkk": "03:00 - 07:00", "code": "LATE_US", "active": session_code == "LATE_US"},
        ],
    }


def fetch_quote_summary(symbol: str) -> dict:
    res = fetch_yahoo_chart(symbol, interval="5m", range_str="1d")
    if not res:
        return {"symbol": symbol, "ok": False, "error": "ไม่สามารถดึงข้อมูลได้"}
    meta = res.get("meta") or {}
    bars = parse_bars(res)
    price = meta.get("regularMarketPrice")
    if price is None and bars:
        price = bars[-1]["close"]
    prev = meta.get("chartPreviousClose") or meta.get("previousClose")
    dec = 3 if symbol in ("^TNX", "DX-Y.NYB") else _px_decimals(price)
    if price is not None:
        price = round(float(price), dec)
    if prev is not None:
        prev = round(float(prev), dec)
    chg = round(price - prev, dec) if (price is not None and prev is not None) else 0.0
    chg_pct = round((chg / prev) * 100, 2) if (prev and prev != 0) else 0.0
    day_high = round(max((b["high"] for b in bars), default=price or 0), dec)
    day_low = round(min((b["low"] for b in bars), default=price or 0), dec)
    return {
        "symbol": symbol,
        "ok": True,
        "price": price,
        "prev_close": prev,
        "change": chg,
        "change_pct": chg_pct,
        "day_high": day_high,
        "day_low": day_low,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }



_SENTIMENT_CACHE: dict = {"ts": 0.0, "data": {}}


def get_crypto_sentiment(symbol: str = "BTC-USD") -> dict:
    now_ts = time.time()
    cache_key = clean_symbol(symbol)
    cached = _SENTIMENT_CACHE["data"].get(cache_key)
    if cached and (now_ts - cached.get("ts", 0)) < 45:
        return cached["val"]

    # 1. Crypto Fear & Greed Index
    fng_val, fng_cls, fng_th = None, "Neutral", "กลาง (Neutral)"
    try:
        req = urllib.request.Request("https://api.alternative.me/fng/?limit=1", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            d = json.loads(r.read().decode("utf-8"))
        item = (d.get("data") or [{}])[0]
        fng_val = int(item.get("value"))
        fng_cls = str(item.get("value_classification") or "Neutral")
        cls_map = {
            "Extreme Fear": "กลัวสุดขีด (Extreme Fear — โซนเก็บของ)",
            "Fear": "กลัว (Fear — ตลาดระวังตัว)",
            "Neutral": "กลาง (Neutral)",
            "Greed": "โลภ (Greed — แรงซื้อสูง)",
            "Extreme Greed": "โลภสุดขีด (Extreme Greed — ระวังย่อแรง)",
        }
        fng_th = cls_map.get(fng_cls, fng_cls)
    except Exception:
        pass

    # 2. Binance Futures Funding Rate, Open Interest & Long/Short Ratio
    base = re.sub(r"\d+$", "", cache_key.split("-")[0])
    pair = f"{base}USDT"
    funding_pct = None
    mark_px = None
    next_funding_min = None
    funding_note = "ไม่มีข้อมูล Futures"
    open_interest = None
    long_pct = None
    short_pct = None
    ls_ratio = None

    try:
        url = f"https://fapi.binance.com/fapi/v1/premiumIndex?symbol={urllib.parse.quote(pair)}"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            fd = json.loads(r.read().decode("utf-8"))
        if fd.get("lastFundingRate") is not None:
            funding_pct = round(float(fd["lastFundingRate"]) * 100.0, 4)
            mark_px = _round_px(float(fd.get("markPrice") or 0))
            nft = int(fd.get("nextFundingTime") or 0) / 1000.0
            if nft > now_ts:
                next_funding_min = int((nft - now_ts) // 60)
            if funding_pct >= 0.03:
                funding_note = f"Long หนาแน่น (+{funding_pct:.4f}%) — ระวัง Long Squeeze"
            elif funding_pct <= -0.01:
                funding_note = f"Short หนาแน่น ({funding_pct:.4f}%) — ลุ้น Short Squeeze"
            else:
                funding_note = f"สมดุล ({funding_pct:+.4f}% / 8 ชม.)"
    except Exception:
        pass

    try:
        url_oi = f"https://fapi.binance.com/fapi/v1/openInterest?symbol={urllib.parse.quote(pair)}"
        req_oi = urllib.request.Request(url_oi, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_oi, timeout=5) as r:
            oid = json.loads(r.read().decode("utf-8"))
        if oid.get("openInterest") is not None:
            open_interest = round(float(oid["openInterest"]), 2)
    except Exception:
        pass

    try:
        url_ls = f"https://fapi.binance.com/futures/data/globalLongShortAccountRatio?symbol={urllib.parse.quote(pair)}&period=15m&limit=1"
        req_ls = urllib.request.Request(url_ls, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_ls, timeout=5) as r:
            lsd = json.loads(r.read().decode("utf-8"))
        if isinstance(lsd, list) and lsd:
            long_pct = round(float(lsd[0]["longAccount"]) * 100.0, 1)
            short_pct = round(float(lsd[0]["shortAccount"]) * 100.0, 1)
            ls_ratio = round(float(lsd[0]["longShortRatio"]), 2)
    except Exception:
        pass

    # 3. BTC Dominance (CoinGecko Global)
    btc_dom = None
    eth_dom = None
    try:
        req_cg = urllib.request.Request("https://api.coingecko.com/api/v3/global", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_cg, timeout=5) as r:
            cg = json.loads(r.read().decode("utf-8"))
        mcp = ((cg.get("data") or {}).get("market_cap_percentage") or {})
        if mcp.get("btc") is not None:
            btc_dom = round(float(mcp["btc"]), 2)
        if mcp.get("eth") is not None:
            eth_dom = round(float(mcp["eth"]), 2)
    except Exception:
        pass

    res = {
        "ok": True,
        "symbol": cache_key,
        "pair": pair,
        "fear_greed": {"value": fng_val, "label": fng_cls, "label_th": fng_th},
        "funding": {
            "rate_pct": funding_pct,
            "mark_price": mark_px,
            "next_minutes": next_funding_min,
            "note": funding_note,
        },
        "derivatives": {
            "open_interest": open_interest,
            "long_pct": long_pct,
            "short_pct": short_pct,
            "ls_ratio": ls_ratio,
        },
        "dominance": {
            "btc_pct": btc_dom,
            "eth_pct": eth_dom,
        },
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }
    _SENTIMENT_CACHE["data"][cache_key] = {"ts": now_ts, "val": res}
    return res


_SCREENER_CACHE: dict = {"ts": 0.0, "val": None}
SCREENER_COINS = [
    ("BTC-USD", "Bitcoin", "Majors"),
    ("ETH-USD", "Ethereum", "Majors"),
    ("SOL-USD", "Solana", "Majors"),
    ("BNB-USD", "BNB", "Majors"),
    ("XRP-USD", "XRP", "Majors"),
    ("ADA-USD", "Cardano", "Majors"),
    ("AVAX-USD", "Avalanche", "Majors"),
    ("TRX-USD", "TRON", "Majors"),
    ("TON11419-USD", "Toncoin", "Majors"),
    ("SUI20947-USD", "Sui", "Majors"),
    ("NEAR-USD", "NEAR", "Majors"),
    ("APT21794-USD", "Aptos", "Majors"),
    ("DOT-USD", "Polkadot", "Majors"),
    ("ATOM-USD", "Cosmos", "Majors"),
    ("LTC-USD", "Litecoin", "Majors"),
    ("BCH-USD", "Bitcoin Cash", "Majors"),
    ("XLM-USD", "Stellar", "Majors"),
    ("LINK-USD", "Chainlink", "DeFi/AI"),
    ("UNI7083-USD", "Uniswap", "DeFi/AI"),
    ("AAVE-USD", "Aave", "DeFi/AI"),
    ("ARB11841-USD", "Arbitrum", "DeFi/AI"),
    ("TAO22974-USD", "Bittensor AI", "DeFi/AI"),
    ("DOGE-USD", "Dogecoin", "Meme"),
    ("SHIB-USD", "Shiba Inu", "Meme"),
    ("PEPE24478-USD", "Pepe", "Meme"),
]


def get_crypto_screener() -> dict:
    now_ts = time.time()
    if _SCREENER_CACHE["val"] and (now_ts - _SCREENER_CACHE["ts"]) < 45:
        return _SCREENER_CACHE["val"]

    # 0. Bulk Binance Futures 24h Tickers (1 request for all coins)
    ticker_map = {}
    try:
        req_t = urllib.request.Request("https://fapi.binance.com/fapi/v1/ticker/24hr", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_t, timeout=5) as r:
            for it in json.loads(r.read().decode("utf-8")):
                ticker_map[it.get("symbol", "")] = it
    except Exception:
        pass

    # 1. Bulk Binance Futures Funding Rates (1 request for all coins)
    funding_map = {}
    try:
        req_f = urllib.request.Request("https://fapi.binance.com/fapi/v1/premiumIndex", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_f, timeout=5) as r:
            arr = json.loads(r.read().decode("utf-8"))
        if isinstance(arr, list):
            for it in arr:
                funding_map[it.get("symbol", "")] = round(float(it.get("lastFundingRate") or 0) * 100.0, 4)
    except Exception:
        pass

    def _scan_one(item):
        sym, name, cat = item
        base = re.sub(r"\d+$", "", sym.split("-")[0])
        pair = f"{base}USDT"
        f_pair = f"1000{pair}" if base in ("SHIB", "PEPE") else pair
        f_rate = funding_map.get(f_pair) if f_pair in funding_map else funding_map.get(pair)

        closes = []
        open_24h = None
        scale = 1000.0 if f_pair.startswith("1000") and f_pair in funding_map else 1.0
        try:
            kurl = f"https://fapi.binance.com/fapi/v1/klines?symbol={urllib.parse.quote(f_pair)}&interval=15m&limit=96"
            req_k = urllib.request.Request(kurl, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req_k, timeout=3) as r:
                kl = json.loads(r.read().decode("utf-8"))
            if isinstance(kl, list) and kl:
                open_24h = float(kl[0][1]) / scale
                closes = [float(x[4]) / scale for x in kl if len(x) >= 5]
        except Exception:
            pass

        tk = ticker_map.get(f_pair) or ticker_map.get(pair) or {}
        if not closes:
            y_res = fetch_yahoo_chart(sym, interval="15m", range_str="2d")
            y_bars = parse_bars(y_res) if y_res else []
            if y_bars:
                open_24h = float(y_bars[0]["open"])
                closes = [float(b["close"]) for b in y_bars]
        if not closes and not tk:
            return {"symbol": sym, "name": name, "category": cat, "ok": False}

        px = _round_px(float(tk["lastPrice"]) / scale) if tk.get("lastPrice") else _round_px(closes[-1])
        if tk.get("priceChangePercent") is not None:
            chg_pct = round(float(tk["priceChangePercent"]), 2)
        else:
            chg_pct = round(((closes[-1] - open_24h) / open_24h) * 100.0, 2) if (open_24h and open_24h > 0) else 0.0

        rsi14 = 50.0
        trend = "ทรงตัว"
        sig, tone = "WAIT", "warn"
        if len(closes) >= 20:
            deltas = [closes[i] - closes[i - 1] for i in range(1, len(closes))]
            gains = [max(0.0, d) for d in deltas[-14:]]
            losses = [max(0.0, -d) for d in deltas[-14:]]
            ag = sum(gains) / 14.0
            al = sum(losses) / 14.0
            rsi14 = round(100.0 - (100.0 / (1.0 + ag / max(1e-12, al))), 1)

            def _ema_last(vals, p):
                k = 2.0 / (p + 1)
                e = vals[0]
                for v in vals[1:]:
                    e = v * k + e * (1 - k)
                return e

            ema20 = _ema_last(closes, 20)
            ema50 = _ema_last(closes, min(50, len(closes)))
            trend = "ขาขึ้น (Bull)" if ema20 >= ema50 else "ขาลง (Bear)"
            if closes[-1] > ema20 > ema50 and rsi14 >= 52:
                sig, tone = "LONG", "ok"
            elif closes[-1] < ema20 < ema50 and rsi14 <= 48:
                sig, tone = "SHORT", "err"

        return {
            "symbol": sym,
            "name": name,
            "category": cat,
            "ok": True,
            "price": px,
            "chg_pct": chg_pct,
            "rsi14": rsi14,
            "trend": trend,
            "signal": sig,
            "tone": tone,
            "funding_pct": f_rate,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        sent_fut = ex.submit(get_crypto_sentiment, "BTC-USD")
        rows = list(ex.map(_scan_one, SCREENER_COINS))
        sent = sent_fut.result()

    valid = [r for r in rows if r.get("ok")]
    top_gainer = max(valid, key=lambda x: x["chg_pct"], default=None)
    top_loser = min(valid, key=lambda x: x["chg_pct"], default=None)
    bull_cnt = sum(1 for r in valid if r["signal"] == "LONG")
    bear_cnt = sum(1 for r in valid if r["signal"] == "SHORT")
    out = {
        "ok": True,
        "rows": rows,
        "summary": {
            "total": len(valid),
            "bull_count": bull_cnt,
            "bear_count": bear_cnt,
            "top_gainer": top_gainer,
            "top_loser": top_loser,
            "btc_dominance": (sent.get("dominance") or {}).get("btc_pct"),
            "eth_dominance": (sent.get("dominance") or {}).get("eth_pct"),
            "fear_greed": sent.get("fear_greed"),
        },
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }
    _SCREENER_CACHE["ts"] = now_ts
    _SCREENER_CACHE["val"] = out
    return out



def get_crypto_orderbook(symbol: str = "BTC-USD") -> dict:
    sym = clean_symbol(symbol)
    base = re.sub(r"\d+$", "", sym.split("-")[0])
    pair = f"1000{base}USDT" if base in ("SHIB", "PEPE") else f"{base}USDT"
    scale = 1000.0 if pair.startswith("1000") else 1.0

    bids, asks = [], []
    bid_wall, ask_wall = None, None
    imb_pct = 0.0
    spread_pct = None
    bias_lbl, bias_tone = "สมดุล (Neutral)", "warn"

    try:
        url = f"https://fapi.binance.com/fapi/v1/depth?symbol={urllib.parse.quote(pair)}&limit=20"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode("utf-8"))
        raw_bids = [(float(p) / scale, float(q) * scale) for p, q in (d.get("bids") or [])]
        raw_asks = [(float(p) / scale, float(q) * scale) for p, q in (d.get("asks") or [])]
        if raw_bids and raw_asks:
            best_bid = raw_bids[0][0]
            best_ask = raw_asks[0][0]
            spread_pct = round(((best_ask - best_bid) / max(1e-12, best_bid)) * 100.0, 4)
            bid_usd = sum(p * q for p, q in raw_bids)
            ask_usd = sum(p * q for p, q in raw_asks)
            tot_usd = bid_usd + ask_usd
            if tot_usd > 0:
                imb_pct = round(((bid_usd - ask_usd) / tot_usd) * 100.0, 1)
            top_b = max(raw_bids, key=lambda x: x[0] * x[1])
            top_a = max(raw_asks, key=lambda x: x[0] * x[1])
            bid_wall = {"price": _round_px(top_b[0]), "notional_usd": round(top_b[0] * top_b[1], 0)}
            ask_wall = {"price": _round_px(top_a[0]), "notional_usd": round(top_a[0] * top_a[1], 0)}
            if imb_pct >= 15:
                bias_lbl, bias_tone = f"🟢 แรงซื้อ Bid หนาแน่น (+{imb_pct}%)", "ok"
            elif imb_pct <= -15:
                bias_lbl, bias_tone = f"🔴 แรงขาย Ask กดดัน ({imb_pct}%)", "err"
            else:
                bias_lbl, bias_tone = f"🟡 Orderbook สมดุล ({imb_pct:+.1f}%)", "warn"
            bids = [{"price": _round_px(p), "usd": round(p * q, 0)} for p, q in raw_bids[:5]]
            asks = [{"price": _round_px(p), "usd": round(p * q, 0)} for p, q in raw_asks[:5]]
    except Exception:
        pass

    # Spot/Index vs Futures Mark Price Basis
    basis_pct = None
    ann_basis_pct = None
    basis_note = "ไม่มีข้อมูล Futures Basis"
    mark_px = None
    index_px = None
    try:
        url_p = f"https://fapi.binance.com/fapi/v1/premiumIndex?symbol={urllib.parse.quote(pair)}"
        req_p = urllib.request.Request(url_p, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_p, timeout=5) as r:
            pd = json.loads(r.read().decode("utf-8"))
        mark_px = _round_px(float(pd.get("markPrice") or 0) / scale)
        index_px = _round_px(float(pd.get("indexPrice") or 0) / scale)
        fr = float(pd.get("lastFundingRate") or 0)
        if index_px > 0 and mark_px > 0:
            basis_pct = round(((mark_px - index_px) / index_px) * 100.0, 4)
            ann_basis_pct = round(fr * 3.0 * 365.0 * 100.0, 2)
            if ann_basis_pct >= 18:
                basis_note = f"🔥 ร้อนแรง ({ann_basis_pct:+.2f}%/ปี) — Futures แพงกว่า Spot สูง เหมาะทำ Cash-and-Carry / ระวังย่อ"
            elif ann_basis_pct <= -5:
                basis_note = f"❄️ Discount ({ann_basis_pct:+.2f}%/ปี) — คน Short เยอะกว่า Spot"
            else:
                basis_note = f"⚖️ ปกติ ({ann_basis_pct:+.2f}%/ปี • Basis {basis_pct:+.4f}%)"
    except Exception:
        pass

    return {
        "ok": True,
        "symbol": sym,
        "pair": pair,
        "imbalance_pct": imb_pct,
        "spread_pct": spread_pct,
        "bias": bias_lbl,
        "tone": bias_tone,
        "bid_wall": bid_wall,
        "ask_wall": ask_wall,
        "bids": bids,
        "asks": asks,
        "mark_price": mark_px,
        "index_price": index_px,
        "basis_pct": basis_pct,
        "ann_basis_pct": ann_basis_pct,
        "basis_note": basis_note,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_crypto_quant(win_rate: float | None = None, rr: float | None = None, risk_pct: float | None = None, symbol: str = "BTC-USD") -> dict:
    journal = read_json_safe(data_dir() / "journal.json", []) or []
    j_stats = compute_journal_stats(journal if isinstance(journal, list) else [])

    wr = float(win_rate if win_rate is not None else (j_stats.get("win_rate") or 50.0))
    wr = max(5.0, min(95.0, wr))
    p = wr / 100.0
    q = 1.0 - p

    r_ratio = float(rr if rr is not None else max(0.5, j_stats.get("avg_r") or 2.0))
    if r_ratio <= 0:
        r_ratio = 2.0
    r_pct = float(risk_pct if risk_pct is not None else 1.0)
    r_pct = max(0.1, min(20.0, r_pct))

    # Kelly Criterion: f* = p - (q / R)
    kelly_full = round(max(0.0, (p - (q / r_ratio)) * 100.0), 2)
    kelly_half = round(kelly_full * 0.5, 2)
    kelly_quarter = round(kelly_full * 0.25, 2)
    ev_r = round((p * r_ratio) - (q * 1.0), 3)

    # Analytical Risk of Ruin (50% Drawdown) via quick Monte Carlo (2,000 runs x 100 trades)
    rng = np.random.default_rng(7)
    outcomes = rng.random((2000, 100)) < p
    step_mult = np.where(outcomes, 1.0 + (r_pct / 100.0) * r_ratio, 1.0 - (r_pct / 100.0))
    eq_paths = np.cumprod(step_mult, axis=1)
    ruin_50_pct = round(float((eq_paths.min(axis=1) <= 0.5).mean() * 100.0), 2)
    med_final_mult = round(float(np.median(eq_paths[:, -1])), 2)

    # Coin Beta vs BTC-USD (30d daily returns)
    sym = clean_symbol(symbol)
    beta_btc = 1.0
    if sym != "BTC-USD":
        try:
            r_btc = fetch_yahoo_chart("BTC-USD", "1d", "2mo")
            r_sym = fetch_yahoo_chart(sym, "1d", "2mo")
            b_btc = parse_bars(r_btc) if r_btc else []
            b_sym = parse_bars(r_sym) if r_sym else []
            m_btc = {b["date_bkk"]: b["close"] for b in b_btc}
            m_sym = {b["date_bkk"]: b["close"] for b in b_sym}
            dates = sorted(d for d in m_btc if d in m_sym)
            if len(dates) >= 15:
                rb = np.array([(m_btc[dates[i]] - m_btc[dates[i - 1]]) / m_btc[dates[i - 1]] for i in range(1, len(dates))])
                rs = np.array([(m_sym[dates[i]] - m_sym[dates[i - 1]]) / m_sym[dates[i - 1]] for i in range(1, len(dates))])
                var_b = float(np.var(rb))
                if var_b > 0:
                    beta_btc = round(float(np.cov(rs, rb)[0, 1] / var_b), 2)
        except Exception:
            pass

    return {
        "ok": True,
        "symbol": sym,
        "inputs": {"win_rate": wr, "rr": r_ratio, "risk_pct": r_pct},
        "kelly": {
            "full_pct": kelly_full,
            "half_pct": kelly_half,
            "quarter_pct": kelly_quarter,
            "ev_r": ev_r,
        },
        "ruin_50_pct": ruin_50_pct,
        "median_100t_mult": med_final_mult,
        "beta_vs_btc": beta_btc,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }



_TOP10_CACHE: dict = {"ts": 0.0, "iv": "", "val": None}
TOP10_COINS = [
    ("BTC-USD", "Bitcoin"),
    ("ETH-USD", "Ethereum"),
    ("SOL-USD", "Solana"),
    ("BNB-USD", "BNB"),
    ("XRP-USD", "XRP"),
    ("ADA-USD", "Cardano"),
    ("AVAX-USD", "Avalanche"),
    ("LINK-USD", "Chainlink"),
    ("SUI20947-USD", "Sui"),
    ("DOGE-USD", "Dogecoin"),
]


def get_top10_crypto_signals(interval: str = "15m") -> dict:
    iv = interval if interval in ("5m", "15m", "1h", "4h") else "15m"
    now_ts = time.time()
    if _TOP10_CACHE["val"] and _TOP10_CACHE["iv"] == iv and (now_ts - _TOP10_CACHE["ts"]) < 30:
        return _TOP10_CACHE["val"]

    funding_map = {}
    try:
        req_f = urllib.request.Request("https://fapi.binance.com/fapi/v1/premiumIndex", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_f, timeout=4) as r:
            for it in json.loads(r.read().decode("utf-8")):
                funding_map[it.get("symbol", "")] = round(float(it.get("lastFundingRate") or 0) * 100.0, 4)
    except Exception:
        pass

    def _eval_coin(item):
        sym, name = item
        base = re.sub(r"\d+$", "", sym.split("-")[0])
        pair = f"{base}USDT"
        f_rate = funding_map.get(pair)

        bars = []
        try:
            kurl = f"https://fapi.binance.com/fapi/v1/klines?symbol={urllib.parse.quote(pair)}&interval={iv}&limit=100"
            req_k = urllib.request.Request(kurl, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req_k, timeout=4) as r:
                kl = json.loads(r.read().decode("utf-8"))
            if isinstance(kl, list):
                for x in kl:
                    bars.append({"open": float(x[1]), "high": float(x[2]), "low": float(x[3]), "close": float(x[4])})
        except Exception:
            pass

        if len(bars) < 30:
            y_res = fetch_yahoo_chart(sym, interval=iv, range_str="5d")
            y_bars = parse_bars(y_res) if y_res else []
            if y_bars:
                bars = y_bars[-100:]

        if len(bars) < 25:
            return {"symbol": sym, "name": name, "ok": False}

        closes = [b["close"] for b in bars]
        highs = [b["high"] for b in bars]
        lows = [b["low"] for b in bars]
        px = closes[-1]
        ref_px = closes[max(0, len(closes) - 24)]
        chg_pct = round(((px - ref_px) / ref_px) * 100.0, 2) if ref_px > 0 else 0.0

        def _ema_arr(vals, p):
            k = 2.0 / (p + 1)
            out = [vals[0]]
            for v in vals[1:]:
                out.append(v * k + out[-1] * (1 - k))
            return out

        ema20 = _ema_arr(closes, 20)[-1]
        ema50 = _ema_arr(closes, 50)[-1]
        ema200 = _ema_arr(closes, min(200, len(closes)))[-1]

        # ATR(14)
        trs = [max(highs[i] - lows[i], abs(highs[i] - closes[i - 1]), abs(lows[i] - closes[i - 1])) for i in range(1, len(bars))]
        atr = sum(trs[-14:]) / max(1, min(14, len(trs)))
        atr = max(atr, px * 0.002)

        # RSI(14)
        deltas = [closes[i] - closes[i - 1] for i in range(1, len(closes))]
        ag = sum(max(0.0, d) for d in deltas[-14:]) / 14.0
        al = sum(max(0.0, -d) for d in deltas[-14:]) / 14.0
        rsi14 = round(100.0 - (100.0 / (1.0 + ag / max(1e-12, al))), 1)

        # MACD(12,26,9)
        ema12 = _ema_arr(closes, 12)
        ema26 = _ema_arr(closes, 26)
        macd_line = [a - b for a, b in zip(ema12, ema26)]
        sig_line = _ema_arr(macd_line, 9)
        macd_hist = macd_line[-1] - sig_line[-1]

        score = 0
        reasons = []
        if px > ema20 > ema50:
            score += 2
            reasons.append("EMA20 เหนือ EMA50 ขาขึ้น")
        elif px < ema20 < ema50:
            score -= 2
            reasons.append("EMA20 ต่ำกว่า EMA50 ขาลง")
        elif ema20 > ema50:
            score += 1
            reasons.append("เทรนด์เอียงขึ้น")
        else:
            score -= 1
            reasons.append("เทรนด์เอียงลง")

        if px > ema200:
            score += 1
        else:
            score -= 1

        if 52 <= rsi14 <= 72:
            score += 1
            reasons.append(f"RSI {rsi14} แรงซื้อดี")
        elif rsi14 > 75:
            score -= 1
            reasons.append(f"RSI {rsi14} Overbought")
        elif 28 <= rsi14 <= 48:
            score -= 1
            reasons.append(f"RSI {rsi14} แรงขายคุม")
        elif rsi14 < 25:
            score += 1
            reasons.append(f"RSI {rsi14} Oversold ลุ้นเด้ง")

        if macd_hist > 0:
            score += 1
            reasons.append("MACD บวก")
        else:
            score -= 1
            reasons.append("MACD ลบ")

        if f_rate is not None and f_rate >= 0.04 and score > 0:
            score -= 1
            reasons.append("Funding สูงระวัง Squeeze")

        if score >= 2:
            action = "BUY"
            action_th = "🟢 น่าเข้าซื้อ (BUY)"
            tone = "ok"
            side = "buy"
        elif score <= -2:
            action = "SELL"
            action_th = "🔴 น่าเข้าขาย (SELL)"
            tone = "err"
            side = "sell"
        else:
            action = "WAIT"
            action_th = "🟡 รอจังหวะ (WAIT)"
            tone = "warn"
            side = "buy" if score >= 0 else "sell"

        confidence = min(95, max(40, 50 + abs(score) * 9))
        risk_dist = atr * 1.5
        if side == "buy":
            entry_px = _round_px(px)
            sl_px = _round_px(entry_px - risk_dist)
            tp1_px = _round_px(entry_px + risk_dist * 1.5)
            tp2_px = _round_px(entry_px + risk_dist * 2.0)
            tp3_px = _round_px(entry_px + risk_dist * 3.0)
        else:
            entry_px = _round_px(px)
            sl_px = _round_px(entry_px + risk_dist)
            tp1_px = _round_px(entry_px - risk_dist * 1.5)
            tp2_px = _round_px(entry_px - risk_dist * 2.0)
            tp3_px = _round_px(entry_px - risk_dist * 3.0)

        return {
            "symbol": sym,
            "name": name,
            "ok": True,
            "price": _round_px(px),
            "chg_pct": chg_pct,
            "rsi14": rsi14,
            "atr14": _round_px(atr),
            "score": score,
            "confidence": confidence,
            "action": action,
            "action_th": action_th,
            "tone": tone,
            "side": side,
            "entry": entry_px,
            "sl": sl_px,
            "tp1": tp1_px,
            "tp2": tp2_px,
            "tp3": tp3_px,
            "rr": 2.0,
            "funding_pct": f_rate,
            "reason": " • ".join(reasons[:3]),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        rows = list(ex.map(_eval_coin, TOP10_COINS))

    buys = sorted([r for r in rows if r.get("action") == "BUY"], key=lambda x: x.get("confidence", 0), reverse=True)
    sells = sorted([r for r in rows if r.get("action") == "SELL"], key=lambda x: x.get("confidence", 0), reverse=True)
    waits = [r for r in rows if r.get("action") == "WAIT"]

    out = {
        "ok": True,
        "interval": iv,
        "rows": rows,
        "counts": {"buy": len(buys), "sell": len(sells), "wait": len(waits)},
        "buys": buys,
        "sells": sells,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }
    _TOP10_CACHE["ts"] = now_ts
    _TOP10_CACHE["iv"] = iv
    _TOP10_CACHE["val"] = out
    return out


def get_macro_overview() -> dict:
    syms = ["BTC-USD", "DX-Y.NYB", "^TNX", "QQQ", "GC=F", "USDTHB=X"]
    quotes = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_quote_summary, sym): sym for sym in syms}
        for fut in concurrent.futures.as_completed(futs):
            sym = futs[fut]
            try:
                quotes[sym] = fut.result()
            except Exception:
                quotes[sym] = {"symbol": sym, "ok": False}

    btc = quotes.get("BTC-USD") or {}
    dxy = quotes.get("DX-Y.NYB") or {}
    tnx = quotes.get("^TNX") or {}
    qqq = quotes.get("QQQ") or {}
    thb = quotes.get("USDTHB=X") or {}

    btc_thb = None
    if btc.get("ok") and thb.get("ok") and btc.get("price") and thb.get("price"):
        btc_thb = {
            "est_price_thb": int(round(float(btc["price"]) * float(thb["price"]), 0)),
            "btc_price": btc["price"],
            "gc_price": btc["price"],
            "usdk_thb": thb["price"],
        }

    dxy_pct = float(dxy.get("change_pct") or 0) if dxy.get("ok") else 0.0
    tnx_pct = float(tnx.get("change_pct") or 0) if tnx.get("ok") else 0.0
    qqq_pct = float(qqq.get("change_pct") or 0) if qqq.get("ok") else 0.0
    btc_pct = float(btc.get("change_pct") or 0) if btc.get("ok") else 0.0

    if (dxy_pct < -0.1 and tnx_pct <= 0.2) or qqq_pct >= 0.5:
        macro_bias = "หนุนคริปโต (Risk-On / Macro Bullish)"
        macro_tone = "ok"
        macro_reason = "ดอลลาร์อ่อนค่าหรือหุ้นเทค (QQQ) ปรับขึ้น เป็นแรงหนุนเม็ดเงินไหลเข้าสินทรัพย์เสี่ยงและ BTC"
    elif dxy_pct > 0.15 and tnx_pct > 0.2 and qqq_pct < 0:
        macro_bias = "กดดันคริปโต (Risk-Off / Macro Bearish)"
        macro_tone = "err"
        macro_reason = "ดอลลาร์แข็งค่าพร้อมบอนด์ยีลด์ดีดตัวและ QQQ อ่อนแรง กดดันตลาดคริปโตระยะสั้น"
    elif dxy_pct < 0 or tnx_pct < 0 or qqq_pct > 0:
        macro_bias = "เอียงบวกเล็กน้อย (Mild Risk-On)"
        macro_tone = "ok"
        macro_reason = "แรงกดดันจากดอลลาร์/ยีลด์ชะลอตัว ตลาดคริปโตมีโอกาสแกว่งขึ้น"
    else:
        macro_bias = "ผสม / ไซด์เวย์ (Mixed)"
        macro_tone = "warn"
        macro_reason = "DXY, US10Y และ QQQ เคลื่อนไหวผสมผสาน ตลาดคริปโตเทรดตาม Technical & ETF Flow"

    return {
        "ok": True,
        "quotes": quotes,
        "thai_gold": btc_thb,
        "btc_thb": btc_thb,
        "macro_bias": macro_bias,
        "macro_headline": macro_bias,
        "macro_tone": macro_tone,
        "macro_reason": macro_reason,
        "gc_change_pct": btc_pct,
        "btc_change_pct": btc_pct,
        "clock": get_gold_session_clock(),
        "sentiment": get_crypto_sentiment("BTC-USD"),
    }


def _get_shared_tg_token() -> str:
    env_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    bot_cfg = read_json_safe(GOLD_DIR / "telegram_bot.json", {})
    if isinstance(bot_cfg, dict):
        return str(bot_cfg.get("bot_token") or "").strip()
    return ""


def _tg_reply(chat_id: str, text: str) -> None:
    tok = _get_shared_tg_token()
    if not tok or not chat_id:
        return
    try:
        url = f"https://api.telegram.org/bot{tok}/sendMessage"
        payload = json.dumps({"chat_id": chat_id, "text": text[:4000]}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=8).close()
    except Exception:
        pass


def handle_telegram_webhook(body: dict) -> dict:
    msg = body.get("message") or body.get("edited_message") or {}
    chat_id = str((msg.get("chat") or {}).get("id") or "")
    txt = (msg.get("text") or "").strip()
    if not chat_id or not txt:
        return {"ok": True}
    low = txt.lower().lstrip("/")
    if low == "start":
        _tg_reply(
            chat_id,
            "สวัสดีครับ! 🦥 ยินดีต้อนรับสู่ SLOTH Crypto Trader (Telegram)\n"
            "• พิมพ์: /bind ชื่อผู้ใช้ (เพื่อผูกแจ้งเตือนเข้าบัญชีของคุณ)\n"
            "• พิมพ์: /myid (เพื่อดู Chat ID ของคุณ)",
        )
        return {"ok": True}
    if low == "myid":
        _tg_reply(chat_id, f"🆔 Telegram Chat ID ของคุณคือ:\n{chat_id}")
        return {"ok": True}
    if low.startswith("bind "):
        uname = txt.lstrip("/")[5:].strip()
        users = read_json_safe(GOLD_DIR / "users.json", {}) or {}
        if uname.lower() == "guest":
            gdir = GOLD_DIR / "users" / "guest"
            cfg = read_json_safe(gdir / "config.json") or dict(DEFAULT_CONFIG)
            cfg["telegram_chat_id"] = chat_id
            cfg["smart_alerts_enabled"] = True
            write_json(gdir / "config.json", cfg)
            _tg_reply(chat_id, "✅ ผูก Telegram กับโหมดผู้มาเยือน (Guest) เรียบร้อยแล้ว!")
            return {"ok": True}
        rec = users.get(uname.lower())
        if not rec:
            _tg_reply(chat_id, f"❌ ไม่พบชื่อผู้ใช้ '{uname}' กรุณาสมัครสมาชิกบนหน้าเว็บก่อนนะครับ")
            return {"ok": True}
        real_user = rec["username"]
        udir = GOLD_DIR / "users" / real_user
        cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
        cfg["telegram_chat_id"] = chat_id
        cfg["smart_alerts_enabled"] = True
        write_json(udir / "config.json", cfg)
        _tg_reply(chat_id, f"✅ ผูก Telegram กับบัญชี '{real_user}' เรียบร้อยแล้ว!\nระบบจะส่งสัญญาณแจ้งเตือนคริปโต 24/7 ให้ฟรีไม่จำกัดข้อความครับ 🦥✨")
    return {"ok": True}


def _get_shared_line_token() -> str:
    env_tok = (os.environ.get("LINE_CHANNEL_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    bot_cfg = read_json_safe(GOLD_DIR / "line_bot.json", {})
    if isinstance(bot_cfg, dict):
        return str(bot_cfg.get("channel_token") or "").strip()
    return ""


def _line_reply(reply_token: str, text: str) -> None:
    tok = _get_shared_line_token()
    if not tok or not reply_token:
        return
    try:
        payload = json.dumps({
            "replyToken": reply_token,
            "messages": [{"type": "text", "text": text[:4500]}],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.line.me/v2/bot/message/reply",
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
        )
        urllib.request.urlopen(req, timeout=8).close()
    except Exception:
        pass


def handle_line_webhook(body: dict) -> dict:
    events = body.get("events") or []
    users = read_json_safe(GOLD_DIR / "users.json", {})
    if not isinstance(users, dict):
        users = {}

    for ev in events:
        etype = ev.get("type")
        reply_tok = ev.get("replyToken") or ""
        src = ev.get("source") or {}
        target_id = src.get("groupId") or src.get("roomId") or src.get("userId") or ""

        if etype == "follow":
            _line_reply(
                reply_tok,
                "สวัสดีครับ! 🦥 ยินดีต้อนรับสู่ SLOTH Crypto Trader\n"
                "• พิมพ์: bind ชื่อผู้ใช้ (เพื่อผูกแจ้งเตือนเข้าบัญชีของคุณ)\n"
                "• พิมพ์: myid (เพื่อดู LINE ID ของคุณ)",
            )
            continue

        if etype == "message":
            msg = ev.get("message") or {}
            if msg.get("type") != "text":
                continue
            txt = (msg.get("text") or "").strip()
            low = txt.lower()

            if low == "myid":
                _line_reply(reply_tok, f"🆔 LINE ID ของคุณคือ:\n{target_id}")
                continue

            if low.startswith("bind "):
                uname = txt[5:].strip()
                if uname.lower() == "guest":
                    gdir = GOLD_DIR / "users" / "guest"
                    cfg = read_json_safe(gdir / "config.json") or dict(DEFAULT_CONFIG)
                    cfg["line_user_id"] = target_id
                    cfg["smart_alerts_enabled"] = True
                    write_json(gdir / "config.json", cfg)
                    _line_reply(reply_tok, "✅ ผูก LINE กับโหมดผู้มาเยือน (Guest) เรียบร้อยแล้ว!")
                    continue

                rec = users.get(uname.lower())
                if not rec:
                    _line_reply(reply_tok, f"❌ ไม่พบชื่อผู้ใช้ '{uname}' กรุณาสมัครสมาชิกบนหน้าเว็บก่อนนะครับ")
                    continue
                real_user = rec["username"]
                udir = GOLD_DIR / "users" / real_user
                cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
                cfg["line_user_id"] = target_id
                cfg["smart_alerts_enabled"] = True
                write_json(udir / "config.json", cfg)
                _line_reply(reply_tok, f"✅ ผูก LINE กับบัญชี '{real_user}' เรียบร้อยแล้ว!\nระบบจะส่งสัญญาณแจ้งเตือนคริปโต 24/7 ให้อัตโนมัติครับ 🦥✨")

    return {"ok": True, "processed": len(events)}


def send_external_notifications(message: str) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    results = {"line": "skipped", "telegram": "skipped", "discord": "skipped"}

    line_tok = str(cfg.get("line_channel_token") or "").strip() or _get_shared_line_token()
    line_uid = str(cfg.get("line_user_id") or "").strip()
    if line_tok and line_uid:
        try:
            url = "https://api.line.me/v2/bot/message/push"
            payload = json.dumps({
                "to": line_uid,
                "messages": [{"type": "text", "text": message[:4500]}],
            }).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {line_tok}"},
            )
            with urllib.request.urlopen(req, timeout=8) as r:
                results["line"] = "sent" if r.status == 200 else f"http_{r.status}"
        except Exception as exc:
            results["line"] = f"error: {exc}"

    tg_token = str(cfg.get("telegram_bot_token") or "").strip() or _get_shared_tg_token()
    tg_chat = str(cfg.get("telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        try:
            url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            payload = json.dumps({"chat_id": tg_chat, "text": message}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                results["telegram"] = "sent" if r.status == 200 else f"http_{r.status}"
        except Exception as exc:
            results["telegram"] = f"error: {exc}"

    dc_url = str(cfg.get("discord_webhook_url") or "").strip()
    if dc_url:
        try:
            payload = json.dumps({"content": message}).encode("utf-8")
            req = urllib.request.Request(dc_url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "GoldTraderBot/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                results["discord"] = "sent" if r.status in (200, 204) else f"http_{r.status}"
        except Exception as exc:
            results["discord"] = f"error: {exc}"

    return results


def _parse_num_val(s: str) -> float | None:
    if not s or s == "-":
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", str(s).replace(",", ""))
    return float(m.group(0)) if m else None


def _analyze_cal_event(title: str, country: str, actual: str, forecast: str) -> tuple[str, str, str]:
    t = title.lower()
    inverted = False  # True when higher number = weaker USD = Bullish Crypto
    th_note = "ตัวเลขเศรษฐกิจสำคัญ"

    if any(k in t for k in ("unemployment claims", "jobless claims", "unemployment rate")):
        th_note = "ตัวเลขว่างงาน (ยิ่งสูง = ดอลลาร์อ่อน/หนุนคริปโต)"
        inverted = True
    elif any(k in t for k in ("non-farm", "nonfarm", "adp", "payroll")):
        th_note = "การจ้างงานสหรัฐฯ (สูงกว่าคาด = กดดันคริปโต)"
    elif any(k in t for k in ("cpi", "pce", "ppi", "inflation")):
        th_note = "เงินเฟ้อ (สูงกว่าคาด = เฟดคงดอกเบี้ยสูง/กดดันคริปโต)"
    elif any(k in t for k in ("fomc", "federal funds", "interest rate", "powell", "fed ")):
        th_note = "ดอกเบี้ย/นโยบายเฟด (คริปโตสวิงแรง)"
    elif any(k in t for k in ("gdp", "retail sales", "pmi", "ism")):
        th_note = "ความแข็งแกร่งเศรษฐกิจ (สูงกว่าคาด = ดอลลาร์แข็ง/กดดันคริปโต)"
    elif country == "CNY":
        th_note = "เศรษฐกิจจีน (สะท้อนสภาพคล่อง Risk-On เอเชีย)"
        inverted = True
    elif "holiday" in t:
        th_note = "วันหยุดตลาด (วอลุ่มอาจเบาบาง)"

    a_num = _parse_num_val(actual)
    f_num = _parse_num_val(forecast)
    if a_num is None or f_num is None:
        return th_note, "-", "warn"
    if abs(a_num - f_num) < 1e-6:
        return th_note, "ตามคาด (Neutral)", "warn"
    higher = a_num > f_num
    bull_gold = (higher and inverted) or (not higher and not inverted)
    if country != "USD" and country != "CNY":
        return th_note, "ออกแล้ว", "warn"
    if bull_gold:
        return th_note, "หนุนคริปโต (Bullish 📈)", "ok"
    return th_note, "กดดันคริปโต (Bearish 📉)", "err"


def _fetch_ff_calendar_cached() -> list[dict]:
    cache_path = GOLD_DIR / "calendar_cache.json"
    cached = read_json_safe(cache_path, {})
    now_ts = time.time()
    if isinstance(cached, dict) and (now_ts - float(cached.get("ts") or 0)) < 900 and isinstance(cached.get("data"), list):
        return cached["data"]
    try:
        req = urllib.request.Request(
            "https://nfs.faireconomy.media/ff_calendar_thisweek.json",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        if isinstance(raw, list):
            write_json(cache_path, {"ts": now_ts, "data": raw})
            return raw
    except Exception:
        pass
    if isinstance(cached, dict) and isinstance(cached.get("data"), list):
        return cached["data"]
    return []


def get_economic_calendar(countries_str: str = "USD,EUR", alert_minutes: int = 30) -> dict:
    now_bkk = datetime.now(BKK_TZ)
    allowed_c = {c.strip().upper() for c in (countries_str or "USD,CNY,EUR").split(",") if c.strip()}
    events = []
    seen = set()
    source = "ForexFactory (Cached 15m)"
    raw = _fetch_ff_calendar_cached()
    for item in raw:
        ctry = (item.get("country") or "").upper()
        if ctry not in allowed_c:
            continue
        impact = (item.get("impact") or "").strip()
        if impact not in ("High", "Medium", "Low", "Holiday"):
            continue
        date_str = item.get("date") or ""
        try:
            dt = datetime.fromisoformat(date_str).astimezone(BKK_TZ)
        except Exception:
            continue
        diff_min = int((dt - now_bkk).total_seconds() // 60)
        if diff_min < -720:
            continue
        title = item.get("title", "")
        key = f"{ctry}|{title}|{date_str}"
        if key in seen:
            continue
        seen.add(key)

        if diff_min < 0:
            cd_text = f"ออกแล้ว {-diff_min // 60} ชม. {-diff_min % 60} น." if diff_min <= -60 else f"ออกแล้ว {-diff_min} นาที"
        elif diff_min < 60:
            cd_text = f"อีก {diff_min} นาที"
        elif diff_min < 1440:
            cd_text = f"อีก {diff_min // 60} ชม. {diff_min % 60} น."
        else:
            cd_text = f"อีก {diff_min // 1440} วัน {(diff_min % 1440) // 60} ชม."

        actual = item.get("actual") or "-"
        forecast = item.get("forecast") or "-"
        previous = item.get("previous") or "-"
        th_note, gold_impact, impact_tone = _analyze_cal_event(title, ctry, actual, forecast)

        events.append({
            "title": title,
            "country": ctry,
            "impact": impact,
            "time_bkk": dt.strftime("%d/%m %H:%M น."),
            "actual": actual,
            "forecast": forecast,
            "previous": previous,
            "th_note": th_note,
            "gold_impact": gold_impact,
            "impact_tone": impact_tone,
            "diff_min": diff_min,
            "countdown": cd_text,
            "danger_30m": 0 <= diff_min <= int(alert_minutes),
        })

    if not events:
        source = "ForexFactory (No events)"
    events.sort(key=lambda x: x["diff_min"])
    has_danger = any(e["danger_30m"] and e["impact"] == "High" for e in events)
    return {
        "ok": True,
        "source": source,
        "alert_minutes": int(alert_minutes),
        "has_danger_30m": has_danger,
        "events": events[:25],
        "updated_bkk": now_bkk.strftime("%H:%M:%S"),
    }


def build_broker_ticket() -> dict:
    plan = read_json_safe(data_dir() / "plan.json")
    order = read_json_safe(data_dir() / "orders.json")
    if not isinstance(plan, dict) or not isinstance(order, dict):
        return {"ok": False, "error": "กรุณาวางแผน Exit Plan และคำนวณ Lot / Share Size ก่อนสร้าง Order Ticket"}

    side = plan.get("side", "buy").lower()
    sym = plan.get("symbol", "GC=F")
    entry = plan.get("entry")
    stop = plan.get("stop")
    target = plan.get("target")

    mt_sym = sym.replace("-USD", "USDT") if sym.endswith("-USD") else sym
    lot = order.get("lot_size")
    shares = order.get("shares")

    if lot:
        mt_text = (
            f"Symbol: {mt_sym}\n"
            f"Action: {side.upper()} (Market / Breakout)\n"
            f"Volume: {lot} Lot ({order.get('ounces')} oz)\n"
            f"Entry: {entry}\n"
            f"Stop Loss: {stop}\n"
            f"Take Profit: {target}\n"
            f"Max Risk: ${order.get('risk_usd')} | R:R = {plan.get('rr')}R"
        )
    else:
        mt_text = (
            f"Symbol: {mt_sym}\n"
            f"Action: {side.upper()}\n"
            f"Shares: {shares}\n"
            f"Entry: {entry} | SL: {stop} | TP: {target}"
        )

    alpaca_json = {
        "symbol": sym,
        "qty": str(shares or max(1, int(round((order.get("ounces") or 1))))),
        "side": side,
        "type": "market",
        "time_in_force": "day",
        "order_class": "bracket",
        "take_profit": {"limit_price": str(target)},
        "stop_loss": {"stop_price": str(stop)},
    }
    ticket = {
        "ok": True,
        "mt_text": mt_text,
        "alpaca_paper_json": alpaca_json,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "paper_ticket.json", ticket)
    return ticket


def get_mtf_confluence(symbol: str = "BTC-USD") -> dict:
    tfs = [("5m", "5 นาที (สั้น)"), ("15m", "15 นาที (Session)"), ("1h", "1 ชั่วโมง (กลาง)"), ("4h", "4 ชั่วโมง (เทรนด์)"), ("1d", "1 วัน (ภาพใหญ่)")]
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = {ex.submit(get_chart_data, symbol, tf): tf for tf, _ in tfs}
        for fut in concurrent.futures.as_completed(futs):
            tf = futs[fut]
            try:
                results[tf] = fut.result()
            except Exception:
                results[tf] = {"ok": False}

    rows = []
    bull_cnt = 0
    bear_cnt = 0
    neut_cnt = 0
    dirs = {}

    for tf, label in tfs:
        c = results.get(tf) or {}
        if not c.get("ok"):
            rows.append({"tf": tf, "label": label, "ok": False})
            dirs[tf] = 0
            continue
        ind = c.get("indicators") or {}
        sc = int(ind.get("score") or 0)
        if sc >= 1:
            d = 1
            bull_cnt += 1
        elif sc <= -1:
            d = -1
            bear_cnt += 1
        else:
            d = 0
            neut_cnt += 1
        dirs[tf] = d

        items = {it["name"]: it for it in (ind.get("items") or [])}
        ema_it = items.get("EMA 20 / 50 / 200", {})
        rsi_it = items.get("RSI (14) & Divergence", {})
        macd_it = items.get("MACD (12,26,9)", {})
        adx_it = items.get("ADX (14) ความแรงเทรนด์", {})

        rows.append({
            "tf": tf,
            "label": label,
            "ok": True,
            "price": c.get("latest_price"),
            "atr14": c.get("atr14"),
            "overall": ind.get("overall", "-"),
            "overall_tone": ind.get("overall_tone", "warn"),
            "score": sc,
            "ema_status": ema_it.get("status", "-"),
            "ema_tone": ema_it.get("tone", "warn"),
            "rsi_level": rsi_it.get("level", "-"),
            "rsi_tone": rsi_it.get("tone", "warn"),
            "macd_status": macd_it.get("status", "-"),
            "macd_tone": macd_it.get("tone", "warn"),
            "adx_status": adx_it.get("status", "-"),
            "adx_tone": adx_it.get("tone", "warn"),
        })

    total_valid = max(1, bull_cnt + bear_cnt + neut_cnt)
    align_pct = round((max(bull_cnt, bear_cnt) / total_valid) * 100)
    htf_sum = dirs.get("1h", 0) + dirs.get("4h", 0) + dirs.get("1d", 0)
    ltf_sum = dirs.get("5m", 0) + dirs.get("15m", 0)

    if bull_cnt >= 4:
        headline = "🟢 ขาขึ้นสอดคล้องทั้งกระดาน (Strong Bullish Alignment)"
        tone = "ok"
        advice = "ทุกไทม์เฟรมชี้ขึ้นตรงกัน เหมาะกับการ Follow Trend ฝั่ง Buy (รอแท่งย่อหรือ Breakout)"
    elif bear_cnt >= 4:
        headline = "🔴 ขาลงสอดคล้องทั้งกระดาน (Strong Bearish Alignment)"
        tone = "err"
        advice = "ทุกไทม์เฟรมชี้ลงตรงกัน เหมาะกับการ Follow Trend ฝั่ง Sell (ห้ามสวนเทรนด์)"
    elif htf_sum >= 2 and ltf_sum <= 0:
        headline = "🎯 จังหวะย่อซื้อตามเทรนด์ใหญ่ (Buy on Dip Setup)"
        tone = "ok"
        advice = "ภาพใหญ่ (1h/4h/1d) เป็นขาขึ้น แต่กราฟสั้น (5m/15m) กำลังย่อพักตัว — รอ 5m กลับตัวขึ้นเพื่อเข้า Buy จะได้เปรียบมาก!"
    elif htf_sum <= -2 and ltf_sum >= 0:
        headline = "🎯 จังหวะเด้งขายตามเทรนด์ใหญ่ (Sell on Rally Setup)"
        tone = "err"
        advice = "ภาพใหญ่ (1h/4h/1d) เป็นขาลง แต่กราฟสั้น (5m/15m) กำลังเด้งขึ้น — รอ 5m หมดแรงเพื่อเข้า Sell ตามเทรนด์ใหญ่!"
    else:
        headline = "🟡 ไทม์เฟรมขัดแย้งกัน (Mixed / Wait for Alignment)"
        tone = "warn"
        advice = f"ความสอดคล้องเพียง {align_pct}% (ขึ้น {bull_cnt} / ลง {bear_cnt} / กลาง {neut_cnt}) — ตลาดกำลังเลือกทาง ควรลดขนาดไม้หรือรอให้ 1h + 15m ชี้ทางเดียวกันก่อน"

    return {
        "ok": True,
        "symbol": symbol,
        "bull_count": bull_cnt,
        "bear_count": bear_cnt,
        "neutral_count": neut_cnt,
        "alignment_pct": align_pct,
        "headline": headline,
        "tone": tone,
        "advice": advice,
        "rows": rows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def _classify_bkk_session(hour: int) -> str:
    if 7 <= hour <= 13:
        return "🌏 Asia Liquidity"
    if 14 <= hour <= 18:
        return "🇬🇧 London Liquidity"
    if hour >= 19 or hour <= 2:
        return "🔥 US Liquidity Peak"
    return "🌙 Late US (24/7)"


def get_gold_edge_heatmap(symbol: str = "BTC-USD") -> dict:
    res = fetch_yahoo_chart(symbol, interval="1h", range_str="3mo")
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลสถิติรายชั่วโมงของ {symbol} ได้"}
    bars = parse_bars(res)
    if not bars or len(bars) < 20:
        return {"ok": False, "error": f"ข้อมูลไม่เพียงพอสำหรับ {symbol}"}

    hour_buckets = {h: [] for h in range(24)}
    day_names = ["จันทร์", "อังคาร", "พุธ", "พฤหัสบดี", "ศุกร์", "เสาร์", "อาทิตย์"]
    day_buckets = {d: [] for d in range(7)}

    for b in bars:
        op = b.get("open") or 0
        hi = b.get("high") or 0
        lo = b.get("low") or 0
        cl = b.get("close") or 0
        if op <= 0:
            continue
        dt = datetime.fromtimestamp(b["ts"], tz=BKK_TZ)
        rng = hi - lo
        rng_pct = (rng / op) * 100.0
        ret_pct = ((cl - op) / op) * 100.0
        is_bull = 1 if cl > op else 0
        rec = (rng, rng_pct, ret_pct, is_bull)
        hour_buckets[dt.hour].append(rec)
        day_buckets[dt.weekday()].append(rec)

    hours = []
    for h in range(24):
        items = hour_buckets[h]
        n = len(items)
        if n == 0:
            hours.append({
                "hour": h,
                "label": f"{h:02d}:00",
                "session": _classify_bkk_session(h),
                "samples": 0,
                "avg_range": 0.0,
                "avg_range_pct": 0.0,
                "avg_ret_pct": 0.0,
                "bull_rate": 0.0,
                "bias": "ไม่มีข้อมูล",
            })
            continue
        avg_rng = sum(x[0] for x in items) / n
        avg_rng_pct = sum(x[1] for x in items) / n
        avg_ret_pct = sum(x[2] for x in items) / n
        bull_rate = (sum(x[3] for x in items) / n) * 100.0
        if bull_rate >= 55 and avg_ret_pct > 0:
            bias = "🟢 เด่นฝั่งขึ้น"
        elif bull_rate <= 45 and avg_ret_pct < 0:
            bias = "🔴 เด่นฝั่งลง"
        else:
            bias = "🟡 สองทาง"
        hours.append({
            "hour": h,
            "label": f"{h:02d}:00",
            "session": _classify_bkk_session(h),
            "samples": n,
            "avg_range": _round_px(avg_rng),
            "avg_range_pct": round(avg_rng_pct, 3),
            "avg_ret_pct": round(avg_ret_pct, 4),
            "bull_rate": round(bull_rate, 1),
            "bias": bias,
        })

    days = []
    for d in range(7):
        items = day_buckets[d]
        n = len(items)
        if n == 0:
            days.append({"day": d, "name": day_names[d], "samples": 0, "avg_range": 0.0, "avg_range_pct": 0.0, "avg_ret_pct": 0.0, "bull_rate": 0.0})
            continue
        avg_rng = sum(x[0] for x in items) / n
        avg_rng_pct = sum(x[1] for x in items) / n
        avg_ret_pct = sum(x[2] for x in items) / n
        bull_rate = (sum(x[3] for x in items) / n) * 100.0
        days.append({
            "day": d,
            "name": day_names[d],
            "samples": n,
            "avg_range": _round_px(avg_rng),
            "avg_range_pct": round(avg_rng_pct, 3),
            "avg_ret_pct": round(avg_ret_pct, 4),
            "bull_rate": round(bull_rate, 1),
        })

    valid_hours = [x for x in hours if x["samples"] >= 10]
    best_vol_hour = max(valid_hours, key=lambda x: x["avg_range_pct"], default=None)
    quiet_hour = min(valid_hours, key=lambda x: x["avg_range_pct"], default=None)
    best_bull_hour = max(valid_hours, key=lambda x: (x["bull_rate"], x["avg_ret_pct"]), default=None)
    best_bear_hour = min(valid_hours, key=lambda x: (x["bull_rate"], x["avg_ret_pct"]), default=None)

    valid_days = [x for x in days if x["samples"] > 0]
    best_vol_day = max(valid_days, key=lambda x: x["avg_range_pct"], default=None)
    best_bull_day = max(valid_days, key=lambda x: x["bull_rate"], default=None)

    now_bkk = datetime.now(BKK_TZ)
    cur_h = now_bkk.hour
    cur_info = hours[cur_h]
    max_avg_rng = max((x["avg_range"] for x in valid_hours), default=1.0) or 1.0

    if cur_info["samples"] >= 5 and cur_info["avg_range"] >= max_avg_rng * 0.70:
        now_advice = f"⚡ ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) เป็นช่วงคริปโตวิ่งแรงระดับ Top (แกว่งเฉลี่ย {cur_info['avg_range_pct']}% / ชม.) เหมาะกับการเทรด Breakout และ Futures"
        now_tone = "ok"
    elif cur_info["samples"] >= 5 and cur_info["avg_range"] <= max_avg_rng * 0.40:
        now_advice = f"😴 ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) ตลาดค่อนข้างเงียบ (แกว่งเฉลี่ย {cur_info['avg_range_pct']}% / ชม.) ระวังโดนหลอกในกรอบแคบ ช่วงพีคคือ 19:30-03:00 น."
        now_tone = "warn"
    else:
        now_advice = f"⚖️ ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) ความผันผวนปานกลาง (แกว่งเฉลี่ย {cur_info['avg_range_pct']}% / ชม. • โอกาสปิดเขียว {cur_info['bull_rate']}%) เทรดตามแผนหลักและคุม Leverage ได้ปกติ"
        now_tone = "ok"

    return {
        "ok": True,
        "symbol": symbol,
        "total_bars": len(bars),
        "range_label": "ย้อนหลัง 3 เดือน (24/7 แท่ง 1 ชั่วโมง • จันทร์-อาทิตย์ เวลาไทย BKK)",
        "current_hour": cur_h,
        "now_advice": now_advice,
        "now_tone": now_tone,
        "max_avg_range": _round_px(max_avg_rng),
        "hours": hours,
        "days": days,
        "insights": {
            "best_vol_hour": best_vol_hour,
            "quiet_hour": quiet_hour,
            "best_bull_hour": best_bull_hour,
            "best_bear_hour": best_bear_hour,
            "best_vol_day": best_vol_day,
            "best_bull_day": best_bull_day,
        },
        "updated_bkk": now_bkk.strftime("%H:%M:%S"),
    }


def _pearson_corr(xs: list[float], ys: list[float]) -> float | None:
    n = min(len(xs), len(ys))
    if n < 8:
        return None
    xs = xs[-n:]
    ys = ys[-n:]
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0 or dy == 0:
        return 0.0
    return round(num / (dx * dy), 3)


def get_gold_correlation_matrix(symbol: str = "BTC-USD") -> dict:
    benchmarks = [
        ("BTC-USD", "₿ Bitcoin (BTC-USD)", "แกนหลักตลาดคริปโต (Altcoin มักวิ่งตาม r สูง)"),
        ("ETH-USD", "💎 Ethereum (ETH-USD)", "ผู้นำ Altcoin และ Smart Contract"),
        ("DX-Y.NYB", "💵 ดอลลาร์สหรัฐฯ (DXY)", "ปกติสวนทางคริปโต (r ลบ)"),
        ("^TNX", "🏛️ บอนด์ยีลด์ 10 ปี (US10Y)", "ยีลด์พุ่งมักกดดันสินทรัพย์เสี่ยง"),
        ("QQQ", "🤖 หุ้นเทค Nasdaq 100 (QQQ)", "มักวิ่งตาม Risk-On/Off ใกล้ชิดกับ BTC"),
        ("GC=F", "🪙 ทองคำ (GC=F)", "เทียบสินทรัพย์ป้องกันเงินเฟ้อ / Digital Gold"),
    ]
    all_syms = list(dict.fromkeys([symbol] + [b[0] for b in benchmarks]))
    series_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(all_syms)) as ex:
        futs = {ex.submit(fetch_yahoo_chart, s, "1d", "6mo"): s for s in all_syms}
        for fut in concurrent.futures.as_completed(futs):
            sym_k = futs[fut]
            try:
                res = fut.result()
                bars = parse_bars(res) if res else []
                by_date = {}
                for b in bars:
                    d_str = (b.get("dt_bkk") or "")[:10]
                    if d_str and (b.get("close") or 0) > 0:
                        by_date[d_str] = float(b["close"])
                series_map[sym_k] = by_date
            except Exception:
                series_map[sym_k] = {}

    base_dates = sorted(series_map.get(symbol, {}).keys())
    if len(base_dates) < 20:
        return {"ok": False, "error": f"ข้อมูลรายวันของ {symbol} ไม่เพียงพอสำหรับคำนวณ Correlation"}

    base_prices = series_map[symbol]
    base_rets = {}
    for i in range(1, len(base_dates)):
        d0, d1 = base_dates[i - 1], base_dates[i]
        base_rets[d1] = (base_prices[d1] - base_prices[d0]) / base_prices[d0]

    rows = []
    corr_map = {}
    for b_sym, b_name, b_note in benchmarks:
        b_prices = series_map.get(b_sym, {})
        b_dates = sorted(b_prices.keys())
        b_rets = {}
        for i in range(1, len(b_dates)):
            d0, d1 = b_dates[i - 1], b_dates[i]
            b_rets[d1] = (b_prices[d1] - b_prices[d0]) / b_prices[d0]

        common = sorted(d for d in base_rets if d in b_rets)
        xs = [base_rets[d] for d in common]
        ys = [b_rets[d] for d in common]
        r30 = _pearson_corr(xs[-30:], ys[-30:]) if len(common) >= 15 else None
        r90 = _pearson_corr(xs[-90:], ys[-90:]) if len(common) >= 30 else _pearson_corr(xs, ys)
        corr_map[b_sym] = r30

        latest_p = _round_px(b_prices[b_dates[-1]]) if b_dates else None
        chg_30d = None
        if len(b_dates) >= 22:
            p_old = b_prices[b_dates[-22]]
            chg_30d = round(((b_prices[b_dates[-1]] - p_old) / p_old) * 100.0, 2)

        if r30 is None:
            rel_label, rel_tone = "ข้อมูลไม่พอ", "warn"
        elif r30 >= 0.6:
            rel_label, rel_tone = "🟢 วิ่งตามกันแรง (+)", "ok"
        elif r30 >= 0.25:
            rel_label, rel_tone = "🟢 วิ่งตามกันปานกลาง", "ok"
        elif r30 <= -0.6:
            rel_label, rel_tone = "🔴 สวนทางกันแรง (-)", "err"
        elif r30 <= -0.25:
            rel_label, rel_tone = "🔴 สวนทางกันปานกลาง", "err"
        else:
            rel_label, rel_tone = "🟡 ไร้ทิศทาง / Decoupled", "warn"

        rows.append({
            "symbol": b_sym,
            "name": b_name,
            "normal_note": b_note,
            "latest_price": latest_p,
            "chg_30d": chg_30d,
            "r30": r30,
            "r90": r90,
            "samples": len(common),
            "rel_label": rel_label,
            "rel_tone": rel_tone,
        })

    r_btc = corr_map.get("BTC-USD")
    r_dxy = corr_map.get("DX-Y.NYB")
    r_qqq = corr_map.get("QQQ")
    r_gc = corr_map.get("GC=F")

    insights = []
    if r_btc is not None and symbol != "BTC-USD":
        insights.append(f"₿ ความสัมพันธ์กับ BTC-USD (r = {r_btc}): {'วิ่งตาม BTC ชัดเจน' if r_btc >= 0.6 else 'เริ่มแยกตัวจาก BTC (Altcoin Alpha)'}")
    if r_qqq is not None:
        insights.append(f"🤖 ความสัมพันธ์กับ Nasdaq QQQ (r = {r_qqq}): {'คริปโตวิ่งตามหุ้นเทค Risk-On ชัดเจน' if r_qqq >= 0.4 else 'เริ่มเคลื่อนไหวอิสระจากตลาดหุ้นสหรัฐฯ'}")
    if r_dxy is not None:
        if r_dxy <= -0.35:
            insights.append(f"💵 คริปโตยังสวนทาง DXY (r = {r_dxy}): ถ้าดอลลาร์อ่อน คริปโตมีแรงส่งขึ้นต่อ")
        else:
            insights.append(f"⚖️ ความสัมพันธ์กับ DXY อ่อนลง (r = {r_dxy}) ตลาดคริปโตกำลังเทรดตาม ETF Flow และข่าวเฉพาะตัว")
    if r_gc is not None:
        insights.append(f"🪙 เทียบทองคำ GC=F (r = {r_gc}): {'วิ่งสอดคล้องธีม Digital Gold' if r_gc >= 0.35 else 'แยกทิศทางกับทองคำ'}")

    if r_qqq is not None and r_qqq >= 0.45:
        headline = "🤖 โหมด Risk-On Tech (คริปโตวิ่งสอดคล้อง Nasdaq QQQ + สภาพคล่องสหรัฐฯ)"
        tone = "ok"
    elif r_dxy is not None and r_dxy <= -0.4:
        headline = "💵 โหมด Macro Liquidity (คริปโตเคลื่อนไหวสวนทาง DXY ชัดเจน)"
        tone = "ok"
    else:
        headline = "⚡ โหมด Crypto Native (ขับเคลื่อนด้วย BTC Dominance / ETF Flow)"
        tone = "warn"

    return {
        "ok": True,
        "symbol": symbol,
        "headline": headline,
        "tone": tone,
        "insights": insights,
        "rows": rows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def simulate_compound_and_streaks(body: dict) -> dict:
    capital = max(10.0, float(body.get("capital") or 1000.0))
    win_rate = min(95.0, max(5.0, float(body.get("win_rate") or 45.0)))
    rr = min(15.0, max(0.2, float(body.get("rr") or 2.0)))
    risk_pct = min(50.0, max(0.1, float(body.get("risk_pct") or 1.0)))
    trades = min(1000, max(20, int(float(body.get("trades") or 200))))
    ruin_dd_pct = min(95.0, max(5.0, float(body.get("ruin_dd_pct") or 30.0)))
    sims = min(2000, max(200, int(float(body.get("simulations") or 1000))))

    p_win = win_rate / 100.0
    p_loss = 1.0 - p_win
    r_frac = risk_pct / 100.0
    expectancy_r = (p_win * rr) - p_loss
    kelly_pct = (((p_win * (rr + 1.0)) - 1.0) / rr) * 100.0
    safe_kelly_pct = max(0.25, kelly_pct * 0.25) if kelly_pct > 0 else 0.0

    # Sample checkpoints for Fan Chart (~25 steps)
    step = max(1, trades // 24)
    checkpoints = list(range(0, trades + 1, step))
    if checkpoints[-1] != trades:
        checkpoints.append(trades)

    rng = random.Random()
    cp_values = {cp: [] for cp in checkpoints}
    end_equities = []
    max_dds = []
    max_streaks = []
    ruin_hits = 0

    for _ in range(sims):
        eq = capital
        peak = capital
        max_dd = 0.0
        cur_streak = 0
        worst_streak = 0
        hit_ruin = False
        cp_set_idx = 0
        if checkpoints[0] == 0:
            cp_values[0].append(eq)
            cp_set_idx = 1

        for t in range(1, trades + 1):
            if rng.random() < p_win:
                eq = eq * (1.0 + r_frac * rr)
                cur_streak = 0
            else:
                eq = eq * (1.0 - r_frac)
                cur_streak += 1
                if cur_streak > worst_streak:
                    worst_streak = cur_streak
            if eq > peak:
                peak = eq
            dd = ((peak - eq) / peak) * 100.0 if peak > 0 else 100.0
            if dd > max_dd:
                max_dd = dd
            if dd >= ruin_dd_pct:
                hit_ruin = True
            if cp_set_idx < len(checkpoints) and t == checkpoints[cp_set_idx]:
                cp_values[t].append(eq)
                cp_set_idx += 1

        end_equities.append(eq)
        max_dds.append(max_dd)
        max_streaks.append(worst_streak)
        if hit_ruin:
            ruin_hits += 1

    def _pct(vals: list[float], q: float) -> float:
        s = sorted(vals)
        idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
        return s[idx]

    fan_chart = []
    for cp in checkpoints:
        vals = cp_values[cp]
        fan_chart.append({
            "trade": cp,
            "p10": round(_pct(vals, 0.10), 2),
            "p50": round(_pct(vals, 0.50), 2),
            "p90": round(_pct(vals, 0.90), 2),
        })

    med_eq = round(_pct(end_equities, 0.50), 2)
    p10_eq = round(_pct(end_equities, 0.10), 2)
    p90_eq = round(_pct(end_equities, 0.90), 2)
    med_dd = round(_pct(max_dds, 0.50), 1)
    p95_dd = round(_pct(max_dds, 0.95), 1)
    med_streak = int(_pct(max_streaks, 0.50))
    p95_streak = int(_pct(max_streaks, 0.95))
    ruin_prob = round((ruin_hits / sims) * 100.0, 1)

    streak_table = []
    for k in [3, 5, 8, 10, 12]:
        eq_left = capital * ((1.0 - r_frac) ** k)
        dd_k = (1.0 - ((1.0 - r_frac) ** k)) * 100.0
        # Approximate probability of seeing at least one streak of length k in `trades` trials
        prob_at_least_one = (1.0 - (1.0 - (p_loss ** k)) ** max(1, trades - k + 1)) * 100.0
        streak_table.append({
            "losses": k,
            "prob_pct": round(min(99.9, prob_at_least_one), 1),
            "dd_pct": round(dd_k, 1),
            "eq_left": round(eq_left, 2),
        })

    if expectancy_r <= 0:
        headline = f"🔴 ระบบขาดทุนเชิงคณิตศาสตร์ (Expectancy {expectancy_r:+.2f}R/ไม้)"
        tone = "err"
        advice = "Win Rate และ R:R ชุดนี้มีค่าคาดหวังติดลบ — ยิ่งเทรดนานพอร์ตยิ่งลด ควรเพิ่ม R:R หรือคัดจุดเข้าให้ Win Rate สูงขึ้นก่อนลงเงินจริง"
    elif ruin_prob >= 25.0 or p95_dd >= 50.0:
        headline = f"⚠️ เสี่ยงล้างพอร์ต/DD หนักสูงมาก ({ruin_prob}% ของรอบจำลองชน DD ≥ {ruin_dd_pct:.0f}%)"
        tone = "err"
        advice = f"แม้ระบบจะกำไรในระยะยาว แต่ Risk {risk_pct:.1f}% ต่อไม้สูงเกินไปสำหรับ Losing Streak {p95_streak} ไม้ติด! แนะนำลด Risk เหลือ ~{min(risk_pct, max(0.5, safe_kelly_pct)):.2f}% ต่อไม้"
    elif ruin_prob >= 8.0:
        headline = f"🟡 พอร์ตโตได้แต่ยังแกว่งแรง (โอกาสโดน DD ≥ {ruin_dd_pct:.0f}% อยู่ที่ {ruin_prob}%)"
        tone = "warn"
        advice = f"พอร์ตกลางคาดว่าจะโตเป็น ${med_eq:,.2f} แต่มีโอกาสเจอแพ้ติดกัน {p95_streak} ไม้ — หากลด Risk ลงเล็กน้อยเหลือ ~{max(0.5, safe_kelly_pct):.2f}% จะนุ่มนวลขึ้นมาก"
    else:
        headline = f"🟢 พอร์ตเติบโตยั่งยืนระดับกองทุน (โอกาสโดน DD หนักเพียง {ruin_prob}%)"
        tone = "ok"
        advice = f"Expectancy {expectancy_r:+.2f}R/ไม้ + Risk {risk_pct:.1f}% คุม Drawdown ได้ดีเยี่ยม! พอร์ตกลางคาดว่าจะโตจาก ${capital:,.0f} → ${med_eq:,.2f} ใน {trades} ไม้"

    return {
        "ok": True,
        "params": {
            "capital": capital,
            "win_rate": win_rate,
            "rr": rr,
            "risk_pct": risk_pct,
            "trades": trades,
            "ruin_dd_pct": ruin_dd_pct,
            "simulations": sims,
        },
        "expectancy_r": round(expectancy_r, 3),
        "kelly_pct": round(kelly_pct, 2),
        "safe_kelly_pct": round(safe_kelly_pct, 2),
        "median_equity": med_eq,
        "p10_equity": p10_eq,
        "p90_equity": p90_eq,
        "median_dd_pct": med_dd,
        "p95_dd_pct": p95_dd,
        "median_streak": med_streak,
        "p95_streak": p95_streak,
        "ruin_prob_pct": ruin_prob,
        "headline": headline,
        "tone": tone,
        "advice": advice,
        "fan_chart": fan_chart,
        "streak_table": streak_table,
    }


def get_executive_dashboard(symbol: str = "BTC-USD", interval: str = "5m") -> dict:
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = {
            ex.submit(get_action_signal, symbol, interval): "signal",
            ex.submit(get_mtf_confluence, symbol): "mtf",
            ex.submit(get_gold_edge_heatmap, symbol): "edge",
            ex.submit(get_macro_overview): "macro",
            ex.submit(get_gold_news, True, True): "news",
            ex.submit(get_crypto_sentiment, symbol): "sentiment",
            ex.submit(get_economic_calendar): "calendar",
        }
        for fut in concurrent.futures.as_completed(futs):
            k = futs[fut]
            try:
                results[k] = fut.result()
            except Exception as exc:
                results[k] = {"ok": False, "error": str(exc)}

    sig = results.get("signal") or {}
    mtf = results.get("mtf") or {}
    edge = results.get("edge") or {}
    macro = results.get("macro") or {}
    news = results.get("news") or {}

    plan = read_json_safe(data_dir() / "plan.json")
    orders = read_json_safe(data_dir() / "orders.json")
    risk = read_json_safe(data_dir() / "risk.json")
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []

    j_wins = sum(1 for t in journal if float(t.get("r_multiple") or 0) > 0)
    j_total = len(journal)
    j_wr = round((j_wins / j_total) * 100.0, 1) if j_total > 0 else 0.0
    j_net_r = round(sum(float(t.get("r_multiple") or 0) for t in journal), 2)

    cur_h = edge.get("current_hour")
    cur_h_info = None
    if isinstance(cur_h, int) and isinstance(edge.get("hours"), list) and 0 <= cur_h < len(edge["hours"]):
        cur_h_info = edge["hours"][cur_h]

    # Pre-Flight 5-point checklist
    mtf_align = int(mtf.get("alignment_pct") or 0)
    macro_tone = macro.get("macro_tone", "warn")
    edge_tone = edge.get("now_tone", "warn")
    danger_min = sig.get("danger_minutes")
    has_plan = isinstance(plan, dict) and bool(plan.get("entry")) and bool(plan.get("stop"))
    risk_verdict = (risk or {}).get("verdict") if isinstance(risk, dict) else None

    checklist = [
        {
            "title": "1. ทิศทาง Multi-Timeframe (MTF)",
            "ok": mtf_align >= 60,
            "tone": "ok" if mtf_align >= 80 else ("warn" if mtf_align >= 60 else "err"),
            "detail": f"สอดคล้อง {mtf_align}% — {mtf.get('headline', '-')}",
        },
        {
            "title": "2. ปัจจัย Macro (DXY / US10Y)",
            "ok": macro_tone == "ok",
            "tone": macro_tone,
            "detail": macro.get("macro_headline", "ทรงตัว / รอปัจจัยใหม่"),
        },
        {
            "title": "3. จังหวะเวลา & ความแรงชั่วโมงนี้",
            "ok": edge_tone == "ok",
            "tone": edge_tone,
            "detail": (f"{cur_h_info.get('label')} น. ({cur_h_info.get('session')}) แกว่งเฉลี่ย {cur_h_info.get('avg_range')}" if cur_h_info else edge.get("now_advice", "-")),
        },
        {
            "title": "4. ความปลอดภัยจากข่าวแดงสหรัฐฯ",
            "ok": danger_min is None or int(danger_min) > 30,
            "tone": "err" if (danger_min is not None and int(danger_min) <= 30) else "ok",
            "detail": (f"⚠️ มีข่าวแรงในอีก {danger_min} นาที! ระวังสวิง" if (danger_min is not None and int(danger_min) <= 30) else "ไม่มีข่าวแรงระยะประชิด 30 นาที"),
        },
        {
            "title": "5. แผน SL/TP & ตรวจความเสี่ยง (Risk)",
            "ok": has_plan and risk_verdict == "PASS",
            "tone": "ok" if (has_plan and risk_verdict == "PASS") else ("err" if risk_verdict == "BLOCK" else "warn"),
            "detail": (f"PASS • Plan {plan.get('side','BUY')} @ {plan.get('entry')} | SL {plan.get('stop')} | TP {plan.get('target')}" if (has_plan and risk_verdict == "PASS") else "ยังไม่มีแผน/หรือยังไม่ผ่าน Risk Check"),
        },
    ]

    news_items = ((news.get("th_items") or [])[:2] + (news.get("en_items") or [])[:2]) if isinstance(news, dict) else []

    # Market Regime from 1h or signal indicators
    regime_lbl = "⚖️ Transition (เลือกทาง)"
    regime_advice = "รอการยืนยันทะลุกรอบก่อนเพิ่มขนาดไม้"
    try:
        ch_reg = get_chart_data(symbol, interval)
        adx_item = next((it for it in ((ch_reg.get("indicators") or {}).get("items") or []) if "ADX" in it.get("name", "")), None)
        adx_val = float(re.search(r"([0-9]+(?:\.[0-9]+)?)", str((adx_item or {}).get("level") or "20")).group(1))
        if adx_val >= 25:
            regime_lbl = f"🔥 Trending Market (ADX {adx_val:.0f})"
            regime_advice = "ตลาดมีเทรนด์ชัดเจน — เหมาะกับ Breakout / Follow Trend และปล่อยรันกำไร"
        elif adx_val < 20:
            regime_lbl = f"〰️ Sideway / Choppy (ADX {adx_val:.0f})"
            regime_advice = "ตลาดแกว่งออกข้าง — ระวัง Breakout หลอก เหมาะกับดักย่อ-เด้งในกรอบหรือลดขนาดไม้"
        else:
            regime_lbl = f"⚖️ Transitional (ADX {adx_val:.0f})"
            regime_advice = "ตลาดกำลังสะสมแรง — รอแท่งเทียนปิดยืนยันทิศทางชัดเจน"
    except Exception:
        pass

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "market_regime": {"label": regime_lbl, "advice": regime_advice},
        "signal": sig,
        "mtf": mtf,
        "macro": macro,
        "sentiment": results.get("sentiment") or macro.get("sentiment") or {},
        "next_event": ((results.get("calendar") or {}).get("events") or [None])[0],
        "danger_30m": (results.get("calendar") or {}).get("has_danger_30m", False),
        "cur_hour": cur_h_info,
        "edge_now_advice": edge.get("now_advice", ""),
        "edge_now_tone": edge_tone,
        "news_sentiment": news.get("summary", {}) if isinstance(news, dict) else {},
        "news_items": news_items,
        "plan": plan if isinstance(plan, dict) else None,
        "orders": orders if isinstance(orders, dict) else None,
        "risk": risk if isinstance(risk, dict) else None,
        "config": {
            "budget": cfg.get("budget", 1000),
            "risk_pct": cfg.get("risk_pct", 1.0),
            "style": cfg.get("style_name", "Balanced"),
        },
        "journal_stats": {"total": j_total, "win_rate": j_wr, "net_r": j_net_r},
        "checklist": checklist,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def _default_demo_portfolio() -> dict:
    return {
        "cash_usd": 10000.0,
        "cash_thb": 350000.0,
        "start_usd": 10000.0,
        "start_thb": 350000.0,
        "positions": [],
        "history": [],
    }


def _load_demo_portfolio() -> dict:
    d = read_json_safe(data_dir() / "demo_portfolio.json")
    if not isinstance(d, dict) or "cash_usd" not in d:
        d = _default_demo_portfolio()
        write_json(data_dir() / "demo_portfolio.json", d)
    d.setdefault("positions", [])
    d.setdefault("history", [])
    d.setdefault("start_usd", 10000.0)
    d.setdefault("start_thb", 350000.0)
    return d


def _get_demo_live_prices(extra_syms: list[str] | None = None) -> dict:
    syms = ["BTC-USD", "ETH-USD", "SOL-USD", "BNB-USD", "XRP-USD", "DOGE-USD", "SUI20947-USD", "USDTHB=X"]
    if extra_syms:
        for es in extra_syms:
            if es and es not in syms:
                syms.append(es)
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(syms))) as ex:
        futs = {ex.submit(fetch_quote_summary, sym): sym for sym in syms}
        for fut in concurrent.futures.as_completed(futs):
            sym = futs[fut]
            try:
                out[sym] = fut.result() or {}
            except Exception:
                out[sym] = {}
    prices = {k: float((v or {}).get("price") or 0.0) for k, v in out.items()}
    thb_fx = prices.get("USDTHB=X") or 34.5
    return {
        "btc": prices.get("BTC-USD") or 95000.0,
        "eth": prices.get("ETH-USD") or 3300.0,
        "sol": prices.get("SOL-USD") or 185.0,
        "usdthb": round(thb_fx, 2),
        "coins": prices,
    }


def _calc_pos_pnl(pos: dict, prices: dict) -> tuple[float, float, str]:
    itype = pos.get("instrument_type", "futures")
    coin = pos.get("symbol") or "BTC-USD"
    side = (pos.get("side") or "BUY").upper()
    qty = float(pos.get("qty") or 0)
    entry = float(pos.get("entry_price") or 0)
    sgn = 1.0 if side == "BUY" else -1.0

    coins_map = prices.get("coins") or {}
    cur = float(coins_map.get(coin) or entry)
    if cur <= 0:
        cur = entry

    if itype == "spot":
        pnl = (cur - entry) * qty
        return _round_px(cur), round(pnl, 2), "USD"
    # Crypto Futures (Long/Short + Leverage): PnL = (cur - entry) * coin_qty * sgn
    pnl = (cur - entry) * qty * sgn
    return _round_px(cur), round(pnl, 2), "USD"


def _check_demo_auto_close(p: dict, prices: dict) -> list[str]:
    closed_msgs = []
    remaining = []
    for pos in p["positions"]:
        cur_px, pnl, ccy = _calc_pos_pnl(pos, prices)
        side = (pos.get("side") or "BUY").upper()
        sl = pos.get("sl")
        tp = pos.get("tp")
        liq = pos.get("liq_price")
        reason = None
        if liq is not None:
            if (side == "BUY" and cur_px <= float(liq)) or (side == "SELL" and cur_px >= float(liq)):
                reason = "Liquidation"
                pnl = -float(pos.get("margin_used") or 0)
        if not reason and sl is not None:
            if (side == "BUY" and cur_px <= float(sl)) or (side == "SELL" and cur_px >= float(sl)):
                reason = "SL Hit"
        if not reason and tp is not None:
            if (side == "BUY" and cur_px >= float(tp)) or (side == "SELL" and cur_px <= float(tp)):
                reason = "TP Hit"
        if reason:
            returned = max(0.0, float(pos.get("margin_used") or 0) + pnl)
            p["cash_usd"] = round(float(p["cash_usd"]) + returned, 2)
            p["history"].append({
                "label": f"{pos.get('label')} ({reason})",
                "symbol": pos.get("symbol"),
                "side": side,
                "leverage": pos.get("leverage", 1),
                "qty": pos.get("qty"),
                "entry_price": pos.get("entry_price"),
                "close_price": cur_px,
                "pnl": round(pnl, 2),
                "currency": ccy,
                "closed_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M"),
            })
            closed_msgs.append(f"{pos.get('symbol')} {reason} @ {cur_px} ({pnl:+.2f} USDT)")
        else:
            remaining.append(pos)
    if closed_msgs:
        p["positions"] = remaining
        write_json(data_dir() / "demo_portfolio.json", p)
    return closed_msgs


def get_demo_portfolio() -> dict:
    p = _load_demo_portfolio()
    pos_syms = [x.get("symbol") for x in p["positions"] if x.get("symbol")]
    prices = _get_demo_live_prices(pos_syms)
    auto_closed = _check_demo_auto_close(p, prices)
    eval_pos = []
    unreal_usd = 0.0
    locked_usd = 0.0
    long_cnt = 0
    short_cnt = 0

    for pos in p["positions"]:
        cur_px, pnl, ccy = _calc_pos_pnl(pos, prices)
        m_used = float(pos.get("margin_used") or 0)
        unreal_usd += pnl
        locked_usd += m_used
        if (pos.get("side") or "BUY").upper() == "BUY":
            long_cnt += 1
        else:
            short_cnt += 1
        roe_pct = round((pnl / m_used) * 100.0, 2) if m_used > 0 else 0.0
        eval_pos.append({**pos, "current_price": cur_px, "unrealized_pnl": pnl, "roe_pct": roe_pct, "currency": ccy})

    exposure_warning = None
    if long_cnt >= 2:
        exposure_warning = f"⚠️ Correlated Exposure: คุณเปิดสถานะ LONG พร้อมกัน {long_cnt} เหรียญ (คริปโตมักวิ่งตาม BTC — ระวังโดนลากลงพร้อมกัน)"
    elif short_cnt >= 2:
        exposure_warning = f"⚠️ Correlated Exposure: คุณเปิดสถานะ SHORT พร้อมกัน {short_cnt} เหรียญ (ระวังโดน Short Squeeze พร้อมกัน)"

    eq_usd = round(float(p["cash_usd"]) + locked_usd + unreal_usd, 2)
    thb_fx = float(prices.get("usdthb") or 34.5)
    eq_thb = round(eq_usd * thb_fx, 0)
    return {
        "ok": True,
        "prices": prices,
        "cash_usd": round(float(p["cash_usd"]), 2),
        "cash_thb": round(float(p["cash_usd"]) * thb_fx, 0),
        "locked_usd": round(locked_usd, 2),
        "locked_thb": round(locked_usd * thb_fx, 0),
        "unrealized_usd": round(unreal_usd, 2),
        "unrealized_thb": round(unreal_usd * thb_fx, 0),
        "equity_usd": eq_usd,
        "equity_thb": eq_thb,
        "start_usd": p["start_usd"],
        "start_thb": round(float(p["start_usd"]) * thb_fx, 0),
        "exposure_warning": exposure_warning,
        "auto_closed": auto_closed,
        "positions": eval_pos,
        "history": list(reversed(p["history"][-25:])),
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def demo_portfolio_trade(body: dict) -> dict:
    itype = str(body.get("instrument_type") or "futures").strip().lower()
    if itype not in ("spot", "futures"):
        itype = "futures"
    coin = clean_symbol(body.get("symbol") or "BTC-USD")
    side = str(body.get("side") or "BUY").strip().upper()
    if itype == "spot":
        side = "BUY"
    elif side not in ("BUY", "SELL"):
        side = "BUY"

    amount_usdt = float(body.get("amount_usdt") or 0)
    qty = float(body.get("qty") or 0)
    leverage = max(1, min(50, int(float(body.get("leverage") or 5)))) if itype == "futures" else 1
    sl_val = body.get("sl")
    tp_val = body.get("tp")
    sl = _round_px(float(sl_val)) if sl_val not in (None, "", 0, "0") else None
    tp = _round_px(float(tp_val)) if tp_val not in (None, "", 0, "0") else None

    p = _load_demo_portfolio()
    prices = _get_demo_live_prices([coin])
    entry = float((prices.get("coins") or {}).get(coin) or 0)
    if entry <= 0:
        q_res = fetch_quote_summary(coin)
        entry = float(q_res.get("price") or 0)
    if entry <= 0:
        return {"ok": False, "error": f"ไม่สามารถดึงราคาตลาดสดของ {coin} ได้"}

    if amount_usdt > 0:
        cost = round(amount_usdt, 2)
        notional = cost * leverage
        coin_qty = notional / entry
    elif qty > 0:
        coin_qty = qty
        notional = coin_qty * entry
        cost = round(notional / leverage, 2)
    else:
        return {"ok": False, "error": "กรุณาระบุจำนวน USDT หรือจำนวนเหรียญมากกว่า 0"}

    if cost > float(p["cash_usd"]):
        return {"ok": False, "error": f"USDT คงเหลือไม่พอ (ต้องใช้ {cost:,.2f} USDT แต่มี {p['cash_usd']:,.2f} USDT)"}

    liq_price = None
    if itype == "futures" and leverage > 1:
        mmr = 0.005
        liq_price = _round_px(entry * (1.0 - (1.0 / leverage) + mmr) if side == "BUY" else entry * (1.0 + (1.0 / leverage) - mmr))

    p["cash_usd"] = round(float(p["cash_usd"]) - cost, 2)
    base_coin = re.sub(r"\d+$", "", coin.split("-")[0])
    lbl = f"🪙 Spot {base_coin}" if itype == "spot" else f"⚡ Futures {base_coin} {leverage}x"

    pos = {
        "id": f"dm-{int(time.time()*1000)}",
        "instrument_type": itype,
        "symbol": coin,
        "label": lbl,
        "side": side,
        "leverage": leverage,
        "qty": round(coin_qty, 6),
        "units": round(coin_qty, 6),
        "entry_price": _round_px(entry),
        "sl": sl,
        "tp": tp,
        "liq_price": liq_price,
        "notional_usd": round(notional, 2),
        "margin_used": cost,
        "currency": "USD",
        "opened_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M"),
    }
    p["positions"].append(pos)
    write_json(data_dir() / "demo_portfolio.json", p)
    return get_demo_portfolio()


def demo_portfolio_close(body: dict) -> dict:
    pid = str(body.get("id") or "")
    p = _load_demo_portfolio()
    pos_syms = [x.get("symbol") for x in p["positions"] if x.get("symbol")]
    prices = _get_demo_live_prices(pos_syms)
    idx = next((i for i, x in enumerate(p["positions"]) if x.get("id") == pid), None)
    if idx is None:
        return {"ok": False, "error": "ไม่พบออเดอร์ที่ต้องการปิด"}
    pos = p["positions"].pop(idx)
    cur_px, pnl, ccy = _calc_pos_pnl(pos, prices)
    returned = max(0.0, float(pos.get("margin_used") or 0) + pnl)
    p["cash_usd"] = round(float(p["cash_usd"]) + returned, 2)

    p["history"].append({
        "label": pos.get("label"),
        "symbol": pos.get("symbol"),
        "side": pos.get("side"),
        "leverage": pos.get("leverage", 1),
        "qty": pos.get("qty"),
        "entry_price": pos.get("entry_price"),
        "close_price": cur_px,
        "pnl": pnl,
        "currency": ccy,
        "closed_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M"),
    })
    write_json(data_dir() / "demo_portfolio.json", p)
    return get_demo_portfolio()


def demo_portfolio_reset(body: dict) -> dict:
    d = _default_demo_portfolio()
    write_json(data_dir() / "demo_portfolio.json", d)
    return get_demo_portfolio()


def run_tv_strategy_backtest(body: dict) -> dict:
    symbol = clean_symbol(body.get("symbol") or "BTC-USD")
    interval = str(body.get("interval") or "15m")
    fee_pct = max(0.0, min(0.5, float(body.get("fee_pct") if body.get("fee_pct") is not None else 0.05)))
    iv_map = {"5m": ("5m", "1mo"), "15m": ("15m", "1mo"), "1h": ("1h", "3mo"), "1d": ("1d", "1y")}
    fetch_iv, rng = iv_map.get(interval, ("15m", "1mo"))
    res = fetch_yahoo_chart(symbol, interval=fetch_iv, range_str=rng)
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลย้อนหลัง {symbol} ({interval}) ได้"}
    bars = parse_bars(res)
    if not bars or len(bars) < 60:
        return {"ok": False, "error": f"ข้อมูลแท่งเทียนไม่เพียงพอ ({len(bars) if bars else 0} แท่ง)"}

    closes = [float(b["close"]) for b in bars]
    highs = [float(b["high"]) for b in bars]
    lows = [float(b["low"]) for b in bars]
    vols = [float(b.get("volume") or 1.0) for b in bars]
    n = len(bars)

    def _ema(vals, period):
        out = [vals[0]]
        k = 2.0 / (period + 1)
        for v in vals[1:]:
            out.append(v * k + out[-1] * (1 - k))
        return out

    ema20 = _ema(closes, 20)
    ema50 = _ema(closes, 50)
    ema200 = _ema(closes, min(200, max(50, n // 3)))

    # ATR(14)
    trs = [highs[0] - lows[0]]
    for i in range(1, n):
        trs.append(max(highs[i] - lows[i], abs(highs[i] - closes[i - 1]), abs(lows[i] - closes[i - 1])))
    atr = _ema(trs, 14)

    # RSI(14)
    rsi = [50.0] * n
    gains, losses = [0.0], [0.0]
    for i in range(1, n):
        d = closes[i] - closes[i - 1]
        gains.append(max(0.0, d))
        losses.append(max(0.0, -d))
    ag = _ema(gains, 14)
    al = _ema(losses, 14)
    for i in range(14, n):
        rs = ag[i] / max(1e-9, al[i])
        rsi[i] = 100.0 - (100.0 / (1.0 + rs))

    # Rolling VWAP(20) & Bollinger(20, 2)
    vwap20 = list(closes)
    bb_up = list(closes)
    bb_lo = list(closes)
    bb_w = [0.0] * n
    for i in range(19, n):
        sl_c = closes[i - 19 : i + 1]
        sl_v = vols[i - 19 : i + 1]
        sv = sum(sl_v) or 1.0
        vwap20[i] = sum(c * v for c, v in zip(sl_c, sl_v)) / sv
        mean = sum(sl_c) / 20.0
        std = math.sqrt(sum((x - mean) ** 2 for x in sl_c) / 20.0)
        bb_up[i] = mean + 2.0 * std
        bb_lo[i] = mean - 2.0 * std
        bb_w[i] = (bb_up[i] - bb_lo[i]) / max(1e-6, mean)

    def _sim(signal_fn):
        eq = 100.0
        peak = 100.0
        max_dd = 0.0
        wins, losses_cnt = 0, 0
        gross_win, gross_loss = 0.0, 0.0
        i = 30
        while i < n - 2:
            sig = signal_fn(i)
            if sig == 0:
                i += 1
                continue
            entry = closes[i]
            a = max(1e-6, atr[i])
            sl_dist = a * 1.5
            tp_dist = a * 2.5
            sl = entry - sig * sl_dist
            tp = entry + sig * tp_dist
            res_r = 0.0
            exit_j = i + 1
            for j in range(i + 1, min(n, i + 40)):
                exit_j = j
                if sig == 1:
                    if lows[j] <= sl:
                        res_r = -1.0
                        break
                    if highs[j] >= tp:
                        res_r = tp_dist / sl_dist
                        break
                else:
                    if highs[j] >= sl:
                        res_r = -1.0
                        break
                    if lows[j] <= tp:
                        res_r = tp_dist / sl_dist
                        break
            else:
                res_r = ((closes[exit_j] - entry) * sig) / sl_dist

            # Deduct round-trip trading fee (2 * fee_pct%) scaled to risk distance
            fee_r = ((2.0 * fee_pct / 100.0) * entry) / max(1e-9, sl_dist)
            net_r = res_r - fee_r
            ret_pct = net_r * 1.0  # 1% risk per trade
            eq *= (1.0 + ret_pct / 100.0)
            if eq > peak:
                peak = eq
            dd = ((peak - eq) / peak) * 100.0
            if dd > max_dd:
                max_dd = dd
            if net_r > 0:
                wins += 1
                gross_win += net_r
            else:
                losses_cnt += 1
                gross_loss += abs(net_r)
            i = exit_j + 1

        total = wins + losses_cnt
        wr = round((wins / total) * 100.0, 1) if total > 0 else 0.0
        pf = round(gross_win / max(0.01, gross_loss), 2) if total > 0 else 0.0
        net_pct = round(eq - 100.0, 2)
        return {
            "trades": total,
            "wins": wins,
            "losses": losses_cnt,
            "win_rate": wr,
            "profit_factor": pf,
            "net_return_pct": net_pct,
            "max_dd_pct": round(max_dd, 1),
        }

    # Strategy 1: Trend Following (EMA20/50 + EMA200)
    def sig_supertrend_ema(i):
        if closes[i] > ema200[i] and ema20[i] > ema50[i] and closes[i - 1] <= ema20[i - 1] and closes[i] > ema20[i]:
            return 1
        if closes[i] < ema200[i] and ema20[i] < ema50[i] and closes[i - 1] >= ema20[i - 1] and closes[i] < ema20[i]:
            return -1
        return 0

    # Strategy 2: VWAP + RSI Pullback
    def sig_vwap_rsi(i):
        if closes[i] > vwap20[i] and rsi[i - 1] < 42 and rsi[i] >= 42:
            return 1
        if closes[i] < vwap20[i] and rsi[i - 1] > 58 and rsi[i] <= 58:
            return -1
        return 0

    # Strategy 3: Bollinger Squeeze Breakout
    def sig_bb_squeeze(i):
        avg_w = sum(bb_w[max(19, i - 10) : i]) / max(1, min(10, i - 19))
        if bb_w[i - 1] <= avg_w * 0.92:
            if closes[i] > bb_up[i] and closes[i - 1] <= bb_up[i - 1]:
                return 1
            if closes[i] < bb_lo[i] and closes[i - 1] >= bb_lo[i - 1]:
                return -1
        return 0

    strategies = [
        {"id": "supertrend_ema", "name": "🔥 Trend EMA 20/50 + EMA 200", "desc": "เทรดตามเทรนด์ใหญ่เมื่อราคาเหนือ EMA200 และตัด EMA20", **_sim(sig_supertrend_ema)},
        {"id": "vwap_rsi", "name": "⚖️ VWAP + RSI Pullback", "desc": "ดักย่อซื้อ/เด้งขายตามแนว VWAP เมื่อ RSI กลับตัว", **_sim(sig_vwap_rsi)},
        {"id": "bb_squeeze", "name": "💥 Bollinger Squeeze Breakout", "desc": "จับจังหวะกรอบบีบตัวแคบแล้วระเบิดทะลุ Bollinger Band", **_sim(sig_bb_squeeze)},
    ]
    best = max(strategies, key=lambda x: (x["net_return_pct"], x["profit_factor"]))
    # Market Regime from 1h or signal indicators
    regime_lbl = "⚖️ Transition (เลือกทาง)"
    regime_advice = "รอการยืนยันทะลุกรอบก่อนเพิ่มขนาดไม้"
    try:
        ch_reg = get_chart_data(symbol, interval)
        adx_item = next((it for it in ((ch_reg.get("indicators") or {}).get("items") or []) if "ADX" in it.get("name", "")), None)
        adx_val = float(re.search(r"([0-9]+(?:\.[0-9]+)?)", str((adx_item or {}).get("level") or "20")).group(1))
        if adx_val >= 25:
            regime_lbl = f"🔥 Trending Market (ADX {adx_val:.0f})"
            regime_advice = "ตลาดมีเทรนด์ชัดเจน — เหมาะกับ Breakout / Follow Trend และปล่อยรันกำไร"
        elif adx_val < 20:
            regime_lbl = f"〰️ Sideway / Choppy (ADX {adx_val:.0f})"
            regime_advice = "ตลาดแกว่งออกข้าง — ระวัง Breakout หลอก เหมาะกับดักย่อ-เด้งในกรอบหรือลดขนาดไม้"
        else:
            regime_lbl = f"⚖️ Transitional (ADX {adx_val:.0f})"
            regime_advice = "ตลาดกำลังสะสมแรง — รอแท่งเทียนปิดยืนยันทิศทางชัดเจน"
    except Exception:
        pass

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "market_regime": {"label": regime_lbl, "advice": regime_advice},
        "bars_tested": n,
        "fee_pct": fee_pct,
        "best_strategy": best["name"],
        "strategies": strategies,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_tv_webhooks() -> dict:
    logs = read_json_safe(data_dir() / "tv_webhooks.json")
    if not isinstance(logs, list):
        logs = []
    cfg = read_json_safe(data_dir() / "config.json") or {}
    tok = cfg.get("tv_webhook_token")
    if not tok:
        tok = secrets.token_hex(8)
        cfg["tv_webhook_token"] = tok
        write_json(data_dir() / "config.json", cfg)
    return {
        "ok": True,
        "token": tok,
        "logs": list(reversed(logs[-20:])),
    }


def receive_tv_webhook(body: dict, query_token: str = "") -> dict:
    logs = read_json_safe(data_dir() / "tv_webhooks.json")
    if not isinstance(logs, list):
        logs = []
    sym = str(body.get("symbol") or body.get("ticker") or "BTCUSDT")
    act = str(body.get("action") or body.get("side") or "ALERT").upper()
    px = body.get("price") or body.get("close") or "-"
    note = str(body.get("msg") or body.get("message") or "สัญญาณแจ้งเตือนจาก TradingView")
    entry = {
        "time_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M:%S"),
        "symbol": sym,
        "action": act,
        "price": px,
        "msg": note,
    }
    logs.append(entry)
    write_json(data_dir() / "tv_webhooks.json", logs[-50:])
    txt = (
        f"📺 TradingView Alert → SLOTH Crypto Trader\n"
        f"🪙 สินทรัพย์: {sym}\n"
        f"📣 สัญญาณ: {act} @ {px}\n"
        f"📝 รายละเอียด: {note}\n"
        f"⏰ เวลา: {entry['time_bkk']} น."
    )
    notify_res = send_external_notifications(txt)
    return {"ok": True, "saved": entry, "notified": notify_res}


def get_briefing_config() -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or {}
    return {
        "ok": True,
        "morning_enabled": bool(cfg.get("briefing_morning_enabled", False)),
        "morning_time": str(cfg.get("briefing_morning_time") or "08:30"),
        "ny_enabled": bool(cfg.get("briefing_ny_enabled", False)),
        "ny_time": str(cfg.get("briefing_ny_time") or "19:00"),
    }


def save_briefing_config(body: dict) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    cfg["briefing_morning_enabled"] = bool(body.get("morning_enabled", False))
    cfg["briefing_morning_time"] = str(body.get("morning_time") or "08:30")
    cfg["briefing_ny_enabled"] = bool(body.get("ny_enabled", False))
    cfg["briefing_ny_time"] = str(body.get("ny_time") or "19:00")
    write_json(data_dir() / "config.json", cfg)
    return get_briefing_config()


def build_gold_briefing_text(slot: str = "สรุปตลาดคริปโต") -> str:
    macro = get_macro_overview()
    sig = get_action_signal("BTC-USD", "15m")
    quotes = macro.get("quotes") or {}
    btc = quotes.get("BTC-USD") or {}
    dxy = quotes.get("DX-Y.NYB") or {}
    qqq = quotes.get("QQQ") or {}
    now_str = datetime.now(BKK_TZ).strftime("%d/%m/%Y %H:%M น.")
    sug = (sig.get("suggested") or {}) if sig.get("ok") else {}
    return (
        f"🦥 SLOTH Crypto Briefing ({slot})\n"
        f"⏰ {now_str} (24/7)\n"
        f"₿ Bitcoin (BTC-USD): ${btc.get('price', '--')} ({btc.get('change_pct', 0):+}%)\n"
        f"💵 DXY: {dxy.get('price', '--')} | 🤖 QQQ: ${qqq.get('price', '--')}\n"
        f"📊 Macro: {macro.get('macro_headline', '-')}\n"
        f"🎯 สัญญาณ 15m: {sig.get('action_th', sig.get('action', 'WAIT'))}\n"
        f"📍 แผนอ้างอิง: Entry {sug.get('entry', '-')} | SL {sug.get('stop', '-')} | TP {sug.get('target', '-')}"
    )


def send_briefing_now(slot: str = "สรุปตลาดคริปโต") -> dict:
    txt = build_gold_briefing_text(slot)
    res = send_external_notifications(txt)
    return {"ok": True, "message": txt, "results": res}


def get_journal_review() -> dict:
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []
    n = len(journal)
    if n == 0:
        return {
            "ok": True,
            "total": 0,
            "headline": "ยังไม่มีบันทึกเทรดใน Journal",
            "tips": ["เริ่มบันทึกผลการเทรดในตารางด้านล่างอย่างน้อย 5–10 ไม้ เพื่อให้ AI วิเคราะห์จุดแข็ง-จุดอ่อนของคุณได้แม่นยำ"],
            "equity_curve": [],
            "max_drawdown_r": 0.0,
            "by_setup": [],
        }
    wins = [t for t in journal if float(t.get("r_multiple") or 0) > 0]
    losses = [t for t in journal if float(t.get("r_multiple") or 0) <= 0]
    wr = round((len(wins) / n) * 100.0, 1)
    net_r = round(sum(float(t.get("r_multiple") or 0) for t in journal), 2)
    gw = sum(float(t.get("r_multiple") or 0) for t in wins)
    gl = abs(sum(float(t.get("r_multiple") or 0) for t in losses))
    pf = round(gw / max(0.01, gl), 2) if gl > 0 else round(gw, 2)

    by_side = {"BUY": [], "SELL": []}
    by_setup_map: dict[str, list[float]] = {}
    by_session_map: dict[str, list[float]] = {}
    by_tag_map: dict[str, list[float]] = {}
    cum_r = 0.0
    cum_pnl = 0.0
    peak_r = 0.0
    max_dd_r = 0.0
    equity_curve = []

    for idx_t, t in enumerate(journal, 1):
        r_val = float(t.get("r_multiple") or 0)
        pnl_val = float(t.get("pnl_usd") or t.get("pnl") or 0)
        cum_r = round(cum_r + r_val, 2)
        cum_pnl = round(cum_pnl + pnl_val, 2)
        if cum_r > peak_r:
            peak_r = cum_r
        dd = round(peak_r - cum_r, 2)
        if dd > max_dd_r:
            max_dd_r = dd
        equity_curve.append({
            "idx": idx_t,
            "date": t.get("date", ""),
            "symbol": t.get("symbol", ""),
            "r": r_val,
            "cum_r": cum_r,
            "cum_pnl": cum_pnl,
        })
        sd = str(t.get("side") or "BUY").upper()
        if sd in by_side:
            by_side[sd].append(r_val)
        st = str(t.get("setup") or "General").strip() or "General"
        by_setup_map.setdefault(st, []).append(r_val)
        sess_n = str(t.get("session") or "").strip()
        if not sess_n:
            dt_s = str(t.get("date") or t.get("created_bkk") or "")
            hm = re.search(r"(\d{2}):\d{2}", dt_s)
            sess_n = _classify_bkk_session(int(hm.group(1))) if hm else "24/7"
        by_session_map.setdefault(sess_n, []).append(r_val)
        tg_n = str(t.get("tag") or "ตามแผน").strip() or "ตามแผน"
        by_tag_map.setdefault(tg_n, []).append(r_val)

    by_setup = []
    for st_name, vals in by_setup_map.items():
        sw = sum(1 for v in vals if v > 0)
        by_setup.append({
            "setup": st_name,
            "trades": len(vals),
            "win_rate": round((sw / len(vals)) * 100.0, 1),
            "net_r": round(sum(vals), 2),
        })
    by_setup.sort(key=lambda x: x["net_r"], reverse=True)
    by_session = [{"session": k, "trades": len(v), "win_rate": round(sum(1 for x in v if x > 0) / len(v) * 100, 1), "net_r": round(sum(v), 2)} for k, v in by_session_map.items()]
    by_tag = [{"tag": k, "trades": len(v), "win_rate": round(sum(1 for x in v if x > 0) / len(v) * 100, 1), "net_r": round(sum(v), 2)} for k, v in by_tag_map.items()]

    tips = []
    if wr < 40 and pf < 1.0:
        tips.append("⚠️ Win Rate และ Profit Factor ยังต่ำกว่าเกณฑ์ — แนะนำใช้หน้า 🧭 MTF เช็คให้ 1h/4h/1d ตรงกันก่อนเข้าทุกครั้ง")
    elif pf >= 1.5:
        tips.append(f"🏆 ระบบของคุณมี Profit Factor {pf} (ยอดเยี่ยม!) — รักษาวินัยคุม Risk ต่อไม้ให้คงที่")
    else:
        tips.append(f"⚖️ Profit Factor {pf} (พอใช้ได้) — ลองขยับเป้าหมายจาก 1.5R เป็น 2.0R เพื่อเพิ่มค่าเฉลี่ยกำไร")

    for sd, vals in by_side.items():
        if len(vals) >= 3:
            swr = round((sum(1 for v in vals if v > 0) / len(vals)) * 100.0, 1)
            tips.append(f"📊 ฝั่ง {sd}: เทรด {len(vals)} ไม้ • ชนะ {swr}% • รวม {sum(vals):+.2f}R")

    return {
        "ok": True,
        "total": n,
        "win_rate": wr,
        "net_r": net_r,
        "profit_factor": pf,
        "max_drawdown_r": max_dd_r,
        "headline": f"วิเคราะห์จาก {n} ไม้: Win Rate {wr}% • Net {net_r:+.2f}R • PF {pf} • Max DD -{max_dd_r:.2f}R",
        "tips": tips,
        "equity_curve": equity_curve,
        "by_setup": by_setup,
        "by_session": by_session,
        "by_tag": by_tag,
    }


def export_journal_csv_bytes() -> bytes:
    import csv, io
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Date", "Symbol", "Side", "Setup", "Entry", "Stop", "Target", "Exit", "R_Multiple", "PnL_USD", "Note"])
    for t in journal:
        w.writerow([
            t.get("date", ""),
            t.get("symbol", ""),
            t.get("side", ""),
            t.get("setup", ""),
            t.get("entry", ""),
            t.get("stop", ""),
            t.get("target", ""),
            t.get("exit_price", ""),
            t.get("r_multiple", ""),
            t.get("pnl_usd", ""),
            t.get("note", ""),
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def get_gold_intelligence(symbol: str = "BTC-USD") -> dict:
    btc = fetch_quote_summary("BTC-USD")
    eth = fetch_quote_summary("ETH-USD")
    sol = fetch_quote_summary("SOL-USD")
    ibit = fetch_quote_summary("IBIT")

    eth_btc = None
    eb_note = "ไม่สามารถคำนวณได้"
    if btc.get("ok") and eth.get("ok") and btc.get("price") and eth.get("price"):
        eth_btc = round(float(eth["price"]) / float(btc["price"]), 5)
        if eth_btc >= 0.055:
            eb_note = f"แข็งแกร่ง ({eth_btc}) — Altcoin Season กำลังมา (ETH นำ BTC)"
        elif eth_btc <= 0.032:
            eb_note = f"ต่ำ ({eth_btc}) — BTC Dominance ครองตลาด เงินไหลเข้า BTC เป็นหลัก"
        else:
            eb_note = f"สมดุล ({eth_btc}) — ตลาดเคลื่อนไหวสอดคล้องกันระหว่าง BTC และ Altcoin"

    res_1d = fetch_yahoo_chart(symbol, interval="1d", range_str="1mo")
    bars_1d = parse_bars(res_1d) if res_1d else []
    levels = []
    cur_px = None
    if len(bars_1d) >= 2:
        cur_px = bars_1d[-1]["close"]
        prev = bars_1d[-2]
        pdh, pdl, pdc = _round_px(prev["high"]), _round_px(prev["low"]), _round_px(prev["close"])
        pp = _round_px((pdh + pdl + pdc) / 3.0)
        r1 = _round_px(2 * pp - pdl)
        s1 = _round_px(2 * pp - pdh)
        r2 = _round_px(pp + (pdh - pdl))
        s2 = _round_px(pp - (pdh - pdl))

        week_bars = bars_1d[-8:-1] if len(bars_1d) >= 8 else bars_1d[:-1]
        pwh = _round_px(max(b["high"] for b in week_bars))
        pwl = _round_px(min(b["low"] for b in week_bars))
        wo = _round_px(week_bars[0]["open"]) if week_bars else pdc
        mo = _round_px(bars_1d[0]["open"]) if bars_1d else pdc

        raw_lvls = [
            ("WO (เปิดสัปดาห์)", wo),
            ("MO (เปิดเดือน)", mo),
            ("R2 (Pivot ต้าน 2)", r2),
            ("PWH (High 7 วันก่อน)", pwh),
            ("R1 (Pivot ต้าน 1)", r1),
            ("PDH (High เมื่อวาน)", pdh),
            ("PP (Pivot กลาง)", pp),
            ("PDC (Close เมื่อวาน)", pdc),
            ("PDL (Low เมื่อวาน)", pdl),
            ("S1 (Pivot รับ 1)", s1),
            ("PWL (Low 7 วันก่อน)", pwl),
            ("S2 (Pivot รับ 2)", s2),
        ]

        # Psychological round numbers scaled to coin price
        if cur_px >= 20000:
            step = 1000.0
        elif cur_px >= 1000:
            step = 100.0
        elif cur_px >= 100:
            step = 10.0
        elif cur_px >= 10:
            step = 1.0
        elif cur_px >= 1:
            step = 0.25
        else:
            step = 0.05
        base_round = math.floor(cur_px / step) * step
        for mul in (-1, 0, 1, 2):
            rnd = _round_px(base_round + mul * step)
            raw_lvls.append((f"แนวเลขกลม (${rnd})", rnd))

        for name, px in raw_lvls:
            diff = _round_px(px - cur_px)
            levels.append({
                "name": name,
                "price": px,
                "diff": diff,
                "diff_pct": round((diff / cur_px) * 100, 2) if cur_px else 0.0,
                "role": "แนวต้าน" if diff > 0 else ("แนวรับ" if diff < 0 else "ราคาปัจจุบัน"),
            })
        levels.sort(key=lambda x: abs(x["diff"]))

    etf_flows = []
    for etf in ("IBIT", "FBTC", "COIN", "MSTR"):
        r_etf = fetch_yahoo_chart(etf, interval="1d", range_str="1mo")
        b_etf = parse_bars(r_etf) if r_etf else []
        if len(b_etf) >= 6:
            vols = [b["volume"] for b in b_etf[:-1] if b["volume"] > 0]
            avg_v = sum(vols) / len(vols) if vols else 1
            last_v = b_etf[-1]["volume"]
            v_ratio = round(last_v / avg_v, 2) if avg_v > 0 else 1.0
            chg_5d = round(((b_etf[-1]["close"] - b_etf[-6]["close"]) / b_etf[-6]["close"]) * 100, 2)
            if chg_5d > 0.5 and v_ratio >= 0.9:
                flow_lbl = "เงินไหลเข้า / สะสมซื้อ (Inflow)"
                tone = "ok"
            elif chg_5d < -0.5 and v_ratio >= 0.9:
                flow_lbl = "เงินไหลออก / ขายทำกำไร (Outflow)"
                tone = "err"
            else:
                flow_lbl = "ทรงตัว (Neutral)"
                tone = "warn"
            etf_flows.append({
                "symbol": etf,
                "price": b_etf[-1]["close"],
                "chg_5d_pct": chg_5d,
                "vol_ratio": v_ratio,
                "flow": flow_lbl,
                "tone": tone,
            })

    return {
        "ok": True,
        "symbol": symbol,
        "current_price": cur_px,
        "ratios": {
            "btc": btc, "eth": eth, "sol": sol, "ibit": ibit,
            "eth_btc_ratio": eth_btc,
            "eb_note": eb_note,
            "eth_btc_ratio": eth_btc,
            "gs_note": eb_note,
        },
        "key_levels": levels[:14],
        "etf_flows": etf_flows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_action_signal(symbol: str = "BTC-USD", interval: str = "5m") -> dict:
    macro = get_macro_overview()
    chart = get_chart_data(symbol, interval)
    cal = get_economic_calendar()
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)

    if not chart.get("ok"):
        return {"ok": False, "error": chart.get("error", "ไม่สามารถโหลดกราฟได้")}

    clock = macro.get("clock") or {}
    px = float(chart.get("latest_price") or 0)
    atr = float(chart.get("atr14") or max(0.001, px * 0.005))
    ind = chart.get("indicators") or {}
    tech_score = int(ind.get("score") or 0)
    asia = (chart.get("sessions") or {}).get("asia") or {}
    asia_hi = asia.get("high")
    asia_lo = asia.get("low")

    macro_score = 1 if macro.get("macro_tone") == "ok" else (-1 if macro.get("macro_tone") == "err" else 0)
    total_score = tech_score + macro_score

    bo_note = "ยังแกว่งในกรอบ Asia Range"
    if asia_hi and px > float(asia_hi):
        total_score += 1
        bo_note = f"ราคาทะลุกรอบบน Asia High ({asia_hi}) แล้ว"
    elif asia_lo and px < float(asia_lo):
        total_score -= 1
        bo_note = f"ราคาหลุดกรอบล่าง Asia Low ({asia_lo}) แล้ว"

    danger_news = cal.get("has_danger_30m", False)

    if danger_news:
        action = "WAIT"
        action_th = "🟡 ทับมือรอ (มีข่าวสหรัฐฯ/FOMC ใน 30 นาที)"
        tone = "warn"
        timing_note = "ใกล้เวลาประกาศตัวเลขเศรษฐกิจสหรัฐฯ ตลาดคริปโตมักสวิงกวาด Leverage ทั้งสองฝั่ง"
    elif total_score >= 2:
        action = "BUY"
        action_th = "🟢 น่าเข้า Long / Buy"
        tone = "ok"
        timing_note = f"{clock.get('session')} — สภาพคล่อง{clock.get('liquidity')} เหมาะกับการ Follow Trend"
    elif total_score <= -2:
        action = "SELL"
        action_th = "🔴 น่าเข้า Short / Sell"
        tone = "err"
        timing_note = f"{clock.get('session')} — สภาพคล่อง{clock.get('liquidity')} เหมาะกับการ Follow Short"
    else:
        action = "WAIT"
        action_th = "🟡 รอจังหวะชัดกว่านี้ (WAIT)"
        tone = "warn"
        timing_note = f"{clock.get('session')} — ปัจจัยยังไม่สอดคล้อง 100% รอแท่งเทียนปิดทะลุแนวสำคัญ"

    rec_side = "sell" if action == "SELL" else "buy"
    risk_dist = max(1e-6, atr * 1.5)
    entry_px = _round_px(px)
    if rec_side == "buy":
        sl_px = _round_px(entry_px - risk_dist)
        tp_px = _round_px(entry_px + risk_dist * 2.0)
        trigger_hint = f"ยืนเหนือ {asia_hi}" if (asia_hi and px <= float(asia_hi)) else f"ราคาปัจจุบัน {entry_px}"
    else:
        sl_px = _round_px(entry_px + risk_dist)
        tp_px = _round_px(entry_px - risk_dist * 2.0)
        trigger_hint = f"หลุดต่ำกว่า {asia_lo}" if (asia_lo and px >= float(asia_lo)) else f"ราคาปัจจุบัน {entry_px}"

    max_loss = float(cfg.get("max_loss_per_trade_usd", 50))
    coin_qty = max_loss / risk_dist
    base_coin = re.sub(r"\d+$", "", symbol.split("-")[0])
    qty_fmt = f"{coin_qty:.4f}" if coin_qty < 10 else f"{coin_qty:.2f}"
    size_text = f"{qty_fmt} {base_coin} (~${round(coin_qty * entry_px, 0):,.0f} USDT)"

    # Market Regime from 1h or signal indicators
    regime_lbl = "⚖️ Transition (เลือกทาง)"
    regime_advice = "รอการยืนยันทะลุกรอบก่อนเพิ่มขนาดไม้"
    try:
        ch_reg = get_chart_data(symbol, interval)
        adx_item = next((it for it in ((ch_reg.get("indicators") or {}).get("items") or []) if "ADX" in it.get("name", "")), None)
        adx_val = float(re.search(r"([0-9]+(?:\.[0-9]+)?)", str((adx_item or {}).get("level") or "20")).group(1))
        if adx_val >= 25:
            regime_lbl = f"🔥 Trending Market (ADX {adx_val:.0f})"
            regime_advice = "ตลาดมีเทรนด์ชัดเจน — เหมาะกับ Breakout / Follow Trend และปล่อยรันกำไร"
        elif adx_val < 20:
            regime_lbl = f"〰️ Sideway / Choppy (ADX {adx_val:.0f})"
            regime_advice = "ตลาดแกว่งออกข้าง — ระวัง Breakout หลอก เหมาะกับดักย่อ-เด้งในกรอบหรือลดขนาดไม้"
        else:
            regime_lbl = f"⚖️ Transitional (ADX {adx_val:.0f})"
            regime_advice = "ตลาดกำลังสะสมแรง — รอแท่งเทียนปิดยืนยันทิศทางชัดเจน"
    except Exception:
        pass

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "market_regime": {"label": regime_lbl, "advice": regime_advice},
        "action": action,
        "action_th": action_th,
        "tone": tone,
        "score": total_score,
        "price": entry_px,
        "rec_side": rec_side,
        "suggested": {
            "entry": entry_px,
            "stop": sl_px,
            "target": tp_px,
            "rr": 2.0,
            "size_text": size_text,
            "trigger_hint": trigger_hint,
        },
        "reasons": {
            "timing": timing_note,
            "macro": f"{macro.get('macro_bias')} — {macro.get('macro_reason')}",
            "technical": f"{ind.get('overall', '-')} (คะแนนเทคนิค {tech_score:+d})",
            "breakout": bo_note,
        },
        "best_windows_bkk": "14:00-19:30 น. (London Liquidity) และ 19:30-03:00 น. (US Liquidity Peak วอลุ่มพีคสุด 24/7)",
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def extract_session_ranges(bars: list[dict]) -> dict:
    if not bars:
        return {}
    # Find latest trading cycle date in BKK (sessions start at 07:00 BKK)
    last_dt = datetime.fromtimestamp(bars[-1]["ts"], tz=BKK_TZ)
    cycle_date = (last_dt - timedelta(hours=7)).strftime("%Y-%m-%d")

    asia_bars = []
    london_bars = []
    ny_bars = []

    for b in bars:
        dt = datetime.fromtimestamp(b["ts"], tz=BKK_TZ)
        b_cycle = (dt - timedelta(hours=7)).strftime("%Y-%m-%d")
        if b_cycle != cycle_date:
            continue
        hhmm = dt.strftime("%H:%M")
        if "07:00" <= hhmm < "14:00":
            asia_bars.append(b)
        elif "14:00" <= hhmm < "19:30":
            london_bars.append(b)
        elif hhmm >= "19:30" or hhmm < "04:00":
            ny_bars.append(b)

    def summarize(arr):
        if not arr:
            return {"high": None, "low": None, "mid": None, "count": 0}
        hi = _round_px(max(x["high"] for x in arr))
        lo = _round_px(min(x["low"] for x in arr))
        return {"high": hi, "low": lo, "mid": _round_px((hi + lo) / 2), "count": len(arr)}

    return {
        "cycle_date_bkk": cycle_date,
        "asia": summarize(asia_bars),
        "london": summarize(london_bars),
        "ny": summarize(ny_bars),
    }


def _ema_series(arr: np.ndarray, period: int) -> np.ndarray:
    out = np.full_like(arr, np.nan, dtype=np.float64)
    if len(arr) == 0:
        return out
    alpha = 2.0 / (period + 1.0)
    out[0] = arr[0]
    for i in range(1, len(arr)):
        out[i] = alpha * arr[i] + (1.0 - alpha) * out[i - 1]
    return out


def compute_gold_indicators(bars: list[dict]) -> tuple[list[dict], dict]:
    if len(bars) < 5:
        return bars, {}
    closes = np.array([b["close"] for b in bars], dtype=np.float64)
    highs = np.array([b["high"] for b in bars], dtype=np.float64)
    lows = np.array([b["low"] for b in bars], dtype=np.float64)
    vols = np.array([max(1.0, float(b["volume"])) for b in bars], dtype=np.float64)

    ema20 = _ema_series(closes, 20)
    ema50 = _ema_series(closes, 50)
    ema200 = _ema_series(closes, 200)

    # Bollinger Bands (20, 2)
    n = len(closes)
    bb_mid = np.full(n, np.nan)
    bb_up = np.full(n, np.nan)
    bb_lo = np.full(n, np.nan)
    for i in range(19, n):
        win = closes[i - 19:i + 1]
        m = np.mean(win)
        s = np.std(win)
        bb_mid[i] = m
        bb_up[i] = m + 2.0 * s
        bb_lo[i] = m - 2.0 * s

    # Intraday VWAP (resets per cycle_date_bkk or cumulative if daily)
    vwap = np.full(n, np.nan)
    cum_pv = 0.0
    cum_v = 0.0
    prev_day = None
    for i in range(n):
        day = bars[i]["date_bkk"]
        if day != prev_day:
            cum_pv = 0.0
            cum_v = 0.0
            prev_day = day
        tp = (highs[i] + lows[i] + closes[i]) / 3.0
        cum_pv += tp * vols[i]
        cum_v += vols[i]
        vwap[i] = cum_pv / cum_v if cum_v > 0 else closes[i]

    # RSI (14)
    rsi = np.full(n, 50.0)
    if n > 14:
        deltas = np.diff(closes)
        gains = np.where(deltas > 0, deltas, 0.0)
        losses = np.where(deltas < 0, -deltas, 0.0)
        avg_g = np.mean(gains[:14])
        avg_l = np.mean(losses[:14])
        for i in range(14, n - 1):
            avg_g = (avg_g * 13.0 + gains[i]) / 14.0
            avg_l = (avg_l * 13.0 + losses[i]) / 14.0
            rs = avg_g / avg_l if avg_l > 1e-12 else 100.0
            rsi[i + 1] = 100.0 - (100.0 / (1.0 + rs))
        rs0 = np.mean(gains[:14]) / max(1e-12, np.mean(losses[:14]))
        rsi[14] = 100.0 - (100.0 / (1.0 + rs0))

    # MACD (12, 26, 9)
    macd_line = _ema_series(closes, 12) - _ema_series(closes, 26)
    macd_sig = _ema_series(macd_line, 9)
    macd_hist = macd_line - macd_sig

    # ADX (14)
    adx_val = 20.0
    if n > 28:
        tr = np.maximum(highs[1:] - lows[1:], np.maximum(np.abs(highs[1:] - closes[:-1]), np.abs(lows[1:] - closes[:-1])))
        up_move = highs[1:] - highs[:-1]
        dn_move = lows[:-1] - lows[1:]
        pdm = np.where((up_move > dn_move) & (up_move > 0), up_move, 0.0)
        ndm = np.where((dn_move > up_move) & (dn_move > 0), dn_move, 0.0)
        atr_s = _ema_series(tr, 14)
        pdi = 100.0 * _ema_series(pdm, 14) / np.maximum(atr_s, 1e-9)
        ndi = 100.0 * _ema_series(ndm, 14) / np.maximum(atr_s, 1e-9)
        dx = 100.0 * np.abs(pdi - ndi) / np.maximum(pdi + ndi, 1e-9)
        adx_s = _ema_series(dx, 14)
        adx_val = float(adx_s[-1])

    enriched = []
    for i, b in enumerate(bars):
        nb = dict(b)
        nb["ema20"] = round(float(ema20[i]), 2) if np.isfinite(ema20[i]) else None
        nb["ema50"] = round(float(ema50[i]), 2) if np.isfinite(ema50[i]) else None
        nb["ema200"] = round(float(ema200[i]), 2) if np.isfinite(ema200[i]) else None
        nb["bb_up"] = round(float(bb_up[i]), 2) if np.isfinite(bb_up[i]) else None
        nb["bb_mid"] = round(float(bb_mid[i]), 2) if np.isfinite(bb_mid[i]) else None
        nb["bb_lo"] = round(float(bb_lo[i]), 2) if np.isfinite(bb_lo[i]) else None
        nb["vwap"] = round(float(vwap[i]), 2) if np.isfinite(vwap[i]) else None
        nb["rsi14"] = round(float(rsi[i]), 1)
        nb["macd"] = round(float(macd_line[i]), 2) if np.isfinite(macd_line[i]) else 0.0
        nb["macd_sig"] = round(float(macd_sig[i]), 2) if np.isfinite(macd_sig[i]) else 0.0
        nb["macd_hist"] = round(float(macd_hist[i]), 2) if np.isfinite(macd_hist[i]) else 0.0
        enriched.append(nb)

    px = float(closes[-1])
    e20, e50, e200 = float(ema20[-1]), float(ema50[-1]), float(ema200[-1])
    r_now = float(rsi[-1])
    m_now, ms_now, mh_now = float(macd_line[-1]), float(macd_sig[-1]), float(macd_hist[-1])
    bbu = float(bb_up[-1]) if np.isfinite(bb_up[-1]) else px
    bbl = float(bb_lo[-1]) if np.isfinite(bb_lo[-1]) else px
    bbm = float(bb_mid[-1]) if np.isfinite(bb_mid[-1]) else px
    bw_pct = round(((bbu - bbl) / bbm) * 100, 2) if bbm > 0 else 0.0
    vw_now = float(vwap[-1])
    atr_now = compute_atr(bars, 14) or 0.0

    # Interpretations
    score = 0
    if px > e20 > e50:
        ema_st = "ขาขึ้นเรียงตัวสวย (Bullish Alignment)"
        ema_tone = "ok"
        ema_desc = f"ราคา ({px:.2f}) ยืนเหนือ EMA20 ({e20:.2f}) และ EMA50 ({e50:.2f}) แรงซื้อคุมตลาด"
        score += 1
    elif px < e20 < e50:
        ema_st = "ขาลงเรียงตัว (Bearish Alignment)"
        ema_tone = "err"
        ema_desc = f"ราคา ({px:.2f}) ต่ำกว่า EMA20 ({e20:.2f}) และ EMA50 ({e50:.2f}) แรงขายคุมตลาด"
        score -= 1
    else:
        ema_st = "แกว่งตัว / ตัดกัน (Mixed)"
        ema_tone = "warn"
        ema_desc = f"ราคากำลังทดสอบเส้นค่าเฉลี่ย EMA20 ({e20:.2f}) / EMA50 ({e50:.2f})"

    if r_now >= 70:
        rsi_st = f"Overbought ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "ซื้อมากเกินไป (>70) — โมเมนตัมแรงแต่อาจย่อพักฐาน ระวังไล่ซื้อบนยอด"
    elif r_now >= 55:
        rsi_st = f"Bullish Momentum ({r_now:.1f})"
        rsi_tone = "ok"
        rsi_desc = "แรงซื้อแข็งแกร่ง (55-70) — เหมาะกับการถือฝั่ง Buy / Follow Trend"
        score += 1
    elif r_now <= 30:
        rsi_st = f"Oversold ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "ขายมากเกินไป (<30) — อาจเกิดแรงดีดกลับ (Bounce) ระยะสั้น"
    elif r_now <= 45:
        rsi_st = f"Bearish Momentum ({r_now:.1f})"
        rsi_tone = "err"
        rsi_desc = "แรงขายคุมเกม (30-45) — โมเมนตัมเอียงลง"
        score -= 1
    else:
        rsi_st = f"Neutral ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "อยู่โซนกลาง (45-55) — ตลาดยังไร้ทิศทางชัดเจน"

    if m_now > ms_now and mh_now > 0:
        macd_st = "Bullish (MACD > Signal)"
        macd_tone = "ok"
        macd_desc = f"MACD ({m_now:.2f}) อยู่เหนือ Signal ({ms_now:.2f}) โมเมนตัมฝั่งขึ้นได้เปรียบ"
        score += 1
    else:
        macd_st = "Bearish (MACD < Signal)"
        macd_tone = "err"
        macd_desc = f"MACD ({m_now:.2f}) ต่ำกว่า Signal ({ms_now:.2f}) โมเมนตัมฝั่งลงได้เปรียบ"
        score -= 1

    if adx_val < 20:
        adx_st = f"Sideways ({adx_val:.1f})"
        adx_tone = "warn"
        adx_desc = "ADX < 20: ตลาดไม่มีเทรนด์ (ไซด์เวย์) ระวังสัญญาณหลอก Breakout"
    elif adx_val < 25:
        adx_st = f"กำลังเริ่มเทรนด์ ({adx_val:.1f})"
        adx_tone = "warn"
        adx_desc = "ADX 20-25: เทรนด์เริ่มก่อตัว เตรียมพร้อมจับจังหวะเข้า"
    else:
        adx_st = f"เทรนด์แข็งแกร่ง ({adx_val:.1f})"
        adx_tone = "ok"
        adx_desc = "ADX > 25: มีเทรนด์ชัดเจน เหมาะกับกลยุทธ์ Follow Trend"

    if bw_pct < 0.35:
        bb_st = f"Squeeze บีบตัว ({bw_pct}%)"
        bb_tone = "warn"
        bb_desc = f"Bollinger Bands บีบแคบ ({bbl:.2f} - {bbu:.2f}) มักตามมาด้วยการระเบิดราคาแรง"
    elif px >= bbu:
        bb_st = "ชนขอบบน (Upper Band)"
        bb_tone = "ok"
        bb_desc = f"ราคาแตะขอบบน ({bbu:.2f}) แรงซื้อดันกรอบบน"
    elif px <= bbl:
        bb_st = "ชนขอบล่าง (Lower Band)"
        bb_tone = "err"
        bb_desc = f"ราคาแตะขอบล่าง ({bbl:.2f}) แรงขายกดกรอบล่าง"
    else:
        bb_st = f"แกว่งในกรอบ ({bw_pct}%)"
        bb_tone = "warn"
        bb_desc = f"ราคาเคลื่อนไหวระหว่างขอบล่าง {bbl:.2f} และขอบบน {bbu:.2f}"

    vwap_st = "เหนือ VWAP (แรงซื้อคุม)" if px >= vw_now else "ต่ำกว่า VWAP (แรงขายคุม)"
    vwap_tone = "ok" if px >= vw_now else "err"
    if px >= vw_now:
        score += 1
    else:
        score -= 1

    # Fibonacci Retracement (38.2%, 50.0%, 61.8%) from recent swing window (last 80 bars)
    win_bars = bars[-80:] if len(bars) >= 20 else bars
    sw_hi = max(b["high"] for b in win_bars)
    sw_lo = min(b["low"] for b in win_bars)
    sw_hi_idx = max(i for i, b in enumerate(win_bars) if b["high"] == sw_hi)
    sw_lo_idx = max(i for i, b in enumerate(win_bars) if b["low"] == sw_lo)
    fibo_trend = "up" if sw_hi_idx > sw_lo_idx else "down"
    diff_sw = max(0.01, sw_hi - sw_lo)
    if fibo_trend == "up":
        fib_382 = round(sw_hi - 0.382 * diff_sw, 2)
        fib_500 = round(sw_hi - 0.500 * diff_sw, 2)
        fib_618 = round(sw_hi - 0.618 * diff_sw, 2)
    else:
        fib_382 = round(sw_lo + 0.382 * diff_sw, 2)
        fib_500 = round(sw_lo + 0.500 * diff_sw, 2)
        fib_618 = round(sw_lo + 0.618 * diff_sw, 2)

    near_fib = min(
        [("38.2%", fib_382), ("50.0%", fib_500), ("61.8%", fib_618)],
        key=lambda x: abs(px - x[1]),
    )
    fibo_st = f"Swing {'ขึ้น' if fibo_trend == 'up' else 'ลง'} (ใกล้ {near_fib[0]})"
    fibo_desc = (
        f"กรอบ Swing {sw_lo:.2f}–{sw_hi:.2f} | แนวพักตัวสำคัญ: 38.2% ({fib_382}) • 50% ({fib_500}) • 61.8% ({fib_618}) — "
        f"ราคาอยู่ใกล้โซน {near_fib[0]} ({near_fib[1]})"
    )

    # RSI Divergence Detection (compare 1st half vs 2nd half of last 30 bars)
    div_st = "ยังไม่พบ Divergence"
    div_tone = "warn"
    div_desc = "ราคาและ RSI(14) เคลื่อนไหวสอดคล้องกัน ยังไม่เกิดสัญญาณขัดแย้ง"
    if n >= 30:
        p1 = closes[-30:-15]
        p2 = closes[-15:]
        r1 = rsi[-30:-15]
        r2 = rsi[-15:]
        if float(np.min(p2)) < float(np.min(p1)) and float(np.min(r2)) > float(np.min(r1)) + 2.0:
            div_st = "Bullish Divergence (กลับตัวขึ้น)"
            div_tone = "ok"
            div_desc = "ราคาทำจุดต่ำใหม่ต่ำลง แต่ RSI ยกตัวสูงขึ้น — สัญญาณแรงขายเริ่มอ่อน อาจดีดตัวขึ้น"
            score += 1
        elif float(np.max(p2)) > float(np.max(p1)) and float(np.max(r2)) < float(np.max(r1)) - 2.0:
            div_st = "Bearish Divergence (กลับตัวลง)"
            div_tone = "err"
            div_desc = "ราคาทำจุดสูงใหม่สูงขึ้น แต่ RSI อ่อนแรงลง — ระวังแรงเทขายหรือย่อตัว"
            score -= 1

    if score >= 3:
        overall = "ขาขึ้นแข็งแกร่ง (Strong Bullish)"
        overall_tone = "ok"
    elif score >= 1:
        overall = "เอียงขึ้น (Mild Bullish)"
        overall_tone = "ok"
    elif score <= -3:
        overall = "ขาลงแข็งแกร่ง (Strong Bearish)"
        overall_tone = "err"
    elif score <= -1:
        overall = "เอียงลง (Mild Bearish)"
        overall_tone = "err"
    else:
        overall = "ไซด์เวย์ / รอเลือกทาง (Neutral)"
        overall_tone = "warn"

    analysis = {
        "overall": overall,
        "overall_tone": overall_tone,
        "score": score,
        "fibo": {
            "trend": fibo_trend,
            "swing_high": round(sw_hi, 2),
            "swing_low": round(sw_lo, 2),
            "f382": fib_382,
            "f500": fib_500,
            "f618": fib_618,
        },
        "items": [
            {"name": "EMA 20 / 50 / 200", "level": f"{e20:.2f} / {e50:.2f} / {e200:.2f}", "status": ema_st, "tone": ema_tone, "meaning": ema_desc},
            {"name": "RSI (14) & Divergence", "level": f"RSI {r_now:.1f} | {div_st}", "status": rsi_st, "tone": div_tone if "Divergence" in div_st else rsi_tone, "meaning": f"{rsi_desc} • {div_desc}"},
            {"name": "MACD (12,26,9)", "level": f"{m_now:.2f} (Hist {mh_now:+.2f})", "status": macd_st, "tone": macd_tone, "meaning": macd_desc},
            {"name": "Fibonacci (38.2 / 50 / 61.8%)", "level": f"{fib_382} / {fib_500} / {fib_618}", "status": fibo_st, "tone": "ok" if fibo_trend == "up" else "err", "meaning": fibo_desc},
            {"name": "ADX (14) ความแรงเทรนด์", "level": f"{adx_val:.1f}", "status": adx_st, "tone": adx_tone, "meaning": adx_desc},
            {"name": "Bollinger Bands (20,2)", "level": f"{bbl:.2f} – {bbu:.2f}", "status": bb_st, "tone": bb_tone, "meaning": bb_desc},
            {"name": "VWAP & ATR (14)", "level": f"VWAP {vw_now:.2f} | ATR {atr_now:.2f}", "status": vwap_st, "tone": vwap_tone, "meaning": f"ระยะ Stop แนะนำ 1.5x ATR = ${round(atr_now * 1.5, 2)}"},
        ],
    }
    return enriched, analysis


def _resample_4h(bars: list[dict]) -> list[dict]:
    if not bars:
        return []
    out = []
    for i in range(0, len(bars), 4):
        grp = bars[i:i + 4]
        out.append({
            "ts": grp[0]["ts"],
            "time_bkk": grp[0]["time_bkk"],
            "date_bkk": grp[0]["date_bkk"],
            "dt_bkk": grp[0]["dt_bkk"],
            "open": grp[0]["open"],
            "high": max(x["high"] for x in grp),
            "low": min(x["low"] for x in grp),
            "close": grp[-1]["close"],
            "volume": sum(x["volume"] for x in grp),
        })
    return out


def get_chart_data(symbol: str, interval: str = "5m") -> dict:
    iv_map = {
        "1m": ("1m", "1d"),
        "5m": ("5m", "5d"),
        "15m": ("15m", "5d"),
        "30m": ("30m", "1mo"),
        "1h": ("1h", "1mo"),
        "4h": ("1h", "3mo"),
        "1d": ("1d", "1y"),
    }
    iv = interval if interval in iv_map else "5m"
    fetch_iv, rng = iv_map[iv]
    res = fetch_yahoo_chart(symbol, interval=fetch_iv, range_str=rng)
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงกราฟ {symbol} ({iv}) ได้"}
    bars = parse_bars(res)
    if iv == "4h":
        bars = _resample_4h(bars)
    if not bars:
        return {"ok": False, "error": f"ไม่มีข้อมูลแท่งเทียนสำหรับ {symbol}"}

    sessions = extract_session_ranges(bars)
    atr14 = compute_atr(bars, 14)
    enriched, indicators_analysis = compute_gold_indicators(bars)
    display_bars = enriched[-110:]

    plan = read_json_safe(data_dir() / "plan.json")
    return {
        "ok": True,
        "symbol": symbol,
        "interval": iv,
        "bars": display_bars,
        "latest_price": bars[-1]["close"],
        "latest_time_bkk": bars[-1]["dt_bkk"],
        "atr14": atr14,
        "sessions": sessions,
        "indicators": indicators_analysis,
        "plan": plan if isinstance(plan, dict) and plan.get("symbol") == symbol else None,
    }


def check_entry_signal(symbol: str, setup: str = "asia_breakout", interval: str = "5m", level: float | None = None, side: str = "auto") -> dict:
    chart = get_chart_data(symbol, interval)
    if not chart.get("ok"):
        return chart

    bars = chart["bars"]
    sessions = chart["sessions"]
    latest = bars[-1]
    prev_bar = bars[-2] if len(bars) >= 2 else latest
    vols = [b["volume"] for b in bars[-20:] if b["volume"] > 0]
    avg_vol = (sum(vols) / len(vols)) if vols else 0
    vol_ok = True if avg_vol == 0 else (latest["volume"] >= avg_vol * 0.8)

    hi_level = None
    lo_level = None
    setup_label = setup

    if setup == "asia_breakout":
        asia = sessions.get("asia") or {}
        hi_level = asia.get("high")
        lo_level = asia.get("low")
        setup_label = "Asia Range Breakout"
    elif setup == "london_breakout":
        lon = sessions.get("london") or {}
        hi_level = lon.get("high")
        lo_level = lon.get("low")
        setup_label = "London Range Breakout"
    elif setup == "ny_breakout":
        ny = sessions.get("ny") or {}
        hi_level = ny.get("high")
        lo_level = ny.get("low")
        setup_label = "NY Range Breakout"
    elif setup == "level" and level is not None:
        hi_level = float(level)
        lo_level = float(level)
        setup_label = f"Level {hi_level:.2f}"

    if hi_level is None and lo_level is None:
        return {
            "ok": True,
            "symbol": symbol,
            "status": "NO_RANGE",
            "message": f"ยังไม่มีกรอบราคาของ {setup_label} ในรอบวันนี้ (ลองสลับกรอบ หรือใช้ Level กำหนดเอง)",
            "latest_price": latest["close"],
            "time_bkk": latest["dt_bkk"],
        }

    px = latest["close"]
    status = "WAITING"
    triggered_side = None
    trigger_price = None
    dist_info = ""

    if side in ("auto", "buy") and hi_level is not None and px > hi_level:
        status = "TRIGGERED"
        triggered_side = "buy"
        trigger_price = px
        dist_info = f"แท่งปิดเหนือแนวต้าน {hi_level:.2f} (+{px - hi_level:.2f})"
    elif side in ("auto", "sell") and lo_level is not None and px < lo_level and setup != "level":
        status = "TRIGGERED"
        triggered_side = "sell"
        trigger_price = px
        dist_info = f"แท่งปิดหลุดแนวรับ {lo_level:.2f} (-{lo_level - px:.2f})"
    elif side == "sell" and lo_level is not None and px < lo_level:
        status = "TRIGGERED"
        triggered_side = "sell"
        trigger_price = px
        dist_info = f"แท่งปิดต่ำกว่าแนว {lo_level:.2f} (-{lo_level - px:.2f})"
    else:
        parts = []
        if hi_level is not None:
            parts.append(f"ห่างแนวบน ({hi_level:.2f}) อีก {hi_level - px:+.2f}")
        if lo_level is not None and lo_level != hi_level:
            parts.append(f"ห่างแนวล่าง ({lo_level:.2f}) อีก {px - lo_level:+.2f}")
        dist_info = " | ".join(parts)

    entry_doc = {
        "symbol": symbol,
        "interval": interval,
        "setup": setup,
        "setup_label": setup_label,
        "status": status,
        "side": triggered_side or ("buy" if side == "auto" else side),
        "entry": round(trigger_price or px, 2),
        "latest_price": px,
        "prev_close": prev_bar["close"],
        "hi_level": hi_level,
        "lo_level": lo_level,
        "atr14": chart.get("atr14"),
        "vol_ok": vol_ok,
        "time_bkk": latest["dt_bkk"],
        "message": dist_info,
        "sessions": sessions,
    }
    write_json(data_dir() / "entry.json", entry_doc)
    return {"ok": True, **entry_doc}


def build_exit_plan(params: dict) -> dict:
    entry_doc = read_json_safe(data_dir() / "entry.json") or {}
    symbol = clean_symbol(params.get("symbol") or entry_doc.get("symbol") or "GC=F")
    side = (params.get("side") or entry_doc.get("side") or "buy").lower()
    if side not in ("buy", "sell"):
        side = "buy"

    chart = get_chart_data(symbol, params.get("interval") or "5m")
    atr = chart.get("atr14") or (12.0 if symbol == "GC=F" else 1.5)
    sessions = chart.get("sessions") or {}
    asia = sessions.get("asia") or {}

    entry_px = params.get("entry")
    if entry_px in (None, ""):
        entry_px = entry_doc.get("entry") or chart.get("latest_price")
    entry_px = round(float(entry_px), 2)

    stop_rule = str(params.get("stop_rule") or "atr").strip()
    stop_val = params.get("stop_val")

    if stop_rule == "session_mid" and asia.get("mid"):
        stop_px = float(asia["mid"])
        stop_desc = "Asia Mid"
    elif stop_rule == "session_edge":
        if side == "buy" and asia.get("low"):
            stop_px = float(asia["low"])
            stop_desc = "Asia Low"
        elif side == "sell" and asia.get("high"):
            stop_px = float(asia["high"])
            stop_desc = "Asia High"
        else:
            stop_px = entry_px - atr * 1.5 if side == "buy" else entry_px + atr * 1.5
            stop_desc = "ATR 1.5x (Fallback)"
    elif stop_rule == "pct":
        pct = float(stop_val or 0.5) / 100.0
        stop_px = entry_px * (1 - pct) if side == "buy" else entry_px * (1 + pct)
        stop_desc = f"{float(stop_val or 0.5):.2f}%"
    elif stop_rule == "price" and stop_val not in (None, ""):
        stop_px = float(stop_val)
        stop_desc = "กำหนดราคาเอง"
    else:
        mult = float(stop_val or 1.5)
        stop_px = entry_px - atr * mult if side == "buy" else entry_px + atr * mult
        stop_desc = f"ATR(14) x {mult}"

    stop_px = _round_px(stop_px)
    risk = abs(entry_px - stop_px)
    if risk <= 1e-6:
        return {"ok": False, "error": "ระยะ Stop Loss แคบเกินไปหรือเท่ากับราคาเข้า กรุณาปรับ Stop ใหม่"}
    if side == "buy" and stop_px >= entry_px:
        return {"ok": False, "error": f"ฝั่ง Buy: Stop Loss ({stop_px}) ต้องต่ำกว่าราคาเข้า ({entry_px})"}
    if side == "sell" and stop_px <= entry_px:
        return {"ok": False, "error": f"ฝั่ง Sell: Stop Loss ({stop_px}) ต้องสูงกว่าราคาเข้า ({entry_px})"}

    target_rule = str(params.get("target_rule") or "2R").strip().upper()
    if target_rule == "PRICE" and params.get("target_val") not in (None, ""):
        target_px = round(float(params["target_val"]), 2)
        rr = round(abs(target_px - entry_px) / risk, 2)
    else:
        rr = float(target_rule.replace("R", "") or 2.0)
        target_px = round(entry_px + risk * rr if side == "buy" else entry_px - risk * rr, 2)

    if side == "buy" and target_px <= entry_px:
        return {"ok": False, "error": "ฝั่ง Buy: Target ต้องสูงกว่าราคาเข้า"}
    if side == "sell" and target_px >= entry_px:
        return {"ok": False, "error": "ฝั่ง Sell: Target ต้องต่ำกว่าราคาเข้า"}

    tp1_px = _round_px(entry_px + risk * 1.5 if side == "buy" else entry_px - risk * 1.5)
    plan = {
        "symbol": symbol,
        "side": side,
        "entry": entry_px,
        "stop": stop_px,
        "target": target_px,
        "tp1": tp1_px,
        "scale_out_note": f"แบ่งปิด 50% ที่ {tp1_px} (1.5R) แล้วเลื่อน SL มาที่ทุน {entry_px} (Breakeven) — ปล่อย 50% รันถึง {target_px}",
        "risk_distance": round(risk, 2),
        "reward_distance": round(abs(target_px - entry_px), 2),
        "rr": rr,
        "atr14": atr,
        "stop_rule": stop_rule,
        "stop_desc": stop_desc,
        "target_rule": target_rule,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "plan.json", plan)
    return {"ok": True, "plan": plan}


def translate_en_to_th(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    lines = text.splitlines()
    chunks = []
    cur = []
    cur_len = 0
    for ln in lines:
        if cur_len + len(ln) + 1 > 1400 and cur:
            chunks.append("\n".join(cur))
            cur = [ln]
            cur_len = len(ln)
        else:
            cur.append(ln)
            cur_len += len(ln) + 1
    if cur:
        chunks.append("\n".join(cur))

    out = []
    for ch in chunks:
        url = (
            "https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl=th&dt=t&q="
            + urllib.parse.quote(ch)
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            out.append("".join(p[0] for p in (data[0] or []) if p and p[0]))
        except Exception:
            out.append(ch)
    return "\n".join(out)


def fetch_rss_news(query: str, hl: str = "en-US", gl: str = "US", ceid: str = "US:en", limit: int = 8) -> list[dict]:
    url = (
        "https://news.google.com/rss/search?q="
        + urllib.parse.quote(query)
        + f"&hl={hl}&gl={gl}&ceid={ceid}"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    items = []
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            root = ET.fromstring(resp.read())
        for el in root.findall("./channel/item")[:limit]:
            title = (el.findtext("title") or "").strip().splitlines()[0]
            link = (el.findtext("link") or "").strip()
            pub = (el.findtext("pubDate") or "").strip()
            src = (el.findtext("source") or "").strip()
            if title:
                items.append({"title": title, "link": link, "pubDate": pub, "source": src})
    except Exception:
        pass
    return items


def get_gold_news(include_summary: bool = True, auto_translate: bool = True) -> dict:
    en_items = fetch_rss_news(
        "Bitcoin OR Ethereum OR crypto market OR SEC crypto OR Bitcoin ETF OR Federal Reserve",
        hl="en-US", gl="US", ceid="US:en", limit=8,
    )
    th_items = fetch_rss_news(
        "บิทคอยน์ OR คริปโต OR ราคา Bitcoin OR ก.ล.ต. คริปโต",
        hl="th", gl="TH", ceid="TH:th", limit=8,
    )

    if auto_translate and en_items:
        joined = "\n".join(it["title"] for it in en_items)
        translated = translate_en_to_th(joined).splitlines()
        for i, it in enumerate(en_items):
            it["title_th"] = translated[i].strip() if i < len(translated) else it["title"]

    bull_kw = (
        "surge", "rally", "record", "ath", "rise", "jump", "inflow", "etf approve", "rate cut", "dovish",
        "adoption", "institutional", "halving", "พุ่ง", "ทำสถิติ", "นิวไฮ", "เงินไหลเข้า", "อนุมัติ", "ลดดอกเบี้ย", "หนุนคริปโต",
    )
    bear_kw = (
        "drop", "fall", "plunge", "slide", "outflow", "sec sue", "lawsuit", "hack", "liquidation", "hawkish",
        "rate hike", "selloff", "crash", "ร่วง", "ดิ่ง", "ปรับลด", "โดนแฮ็ก", "ล้างพอร์ต", "กดดันคริปโต", "ก.ล.ต. ฟ้อง",
    )

    all_titles = [x["title"] for x in en_items] + [x["title"] for x in th_items]
    bull_cnt = sum(1 for t in all_titles if any(k in t.lower() for k in bull_kw))
    bear_cnt = sum(1 for t in all_titles if any(k in t.lower() for k in bear_kw))

    if bull_cnt > bear_cnt + 1:
        sentiment = "เชิงบวกต่อคริปโต (Bullish)"
        tone = "ok"
    elif bear_cnt > bull_cnt + 1:
        sentiment = "เชิงลบกดดันคริปโต (Bearish)"
        tone = "err"
    elif bull_cnt > 0 and bear_cnt > 0:
        sentiment = "ผสม / สองฝั่ง (Mixed)"
        tone = "warn"
    else:
        sentiment = "กลาง / รอปัจจัยใหม่ (Neutral)"
        tone = "warn"

    summary = None
    if include_summary:
        bullets = []
        for it in en_items[:3]:
            bullets.append(f"[ข่าวโลก] {it.get('title_th') or it['title']}")
        for it in th_items[:3]:
            bullets.append(f"[สื่อไทย] {it['title']}")
        caution = (
            "ช่วงมีข่าว SEC / Spot Bitcoin ETF / FOMC ราคาคริปโตมักสวิงแรงและกวาด Leverage ควรตั้ง Stop Loss เสมอ"
            if any(k in " ".join(all_titles).lower() for k in ("sec", "etf", "fed", "fomc", "cpi", "ก.ล.ต."))
            else "ติดตามเม็ดเงิน Spot Bitcoin ETF (IBIT/FBTC) และดัชนี DXY / QQQ ควบคู่กับกราฟ 24/7"
        )
        summary = {
            "sentiment": sentiment,
            "tone": tone,
            "bull_cnt": bull_cnt,
            "bear_cnt": bear_cnt,
            "bullets": bullets,
            "caution": caution,
        }

    return {
        "ok": True,
        "en_items": en_items,
        "th_items": th_items,
        "summary": summary,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def run_gold_timemachine(params: dict) -> dict:
    plan = read_json_safe(data_dir() / "plan.json") or {}
    symbol = clean_symbol(params.get("symbol") or plan.get("symbol") or "BTC-USD")
    interval = params.get("interval") or "5m"
    if interval not in ("5m", "15m"):
        interval = "5m"

    side = (params.get("side") or plan.get("side") or "buy").lower()
    entry = float(params.get("entry") or plan.get("entry") or 0)
    stop = float(params.get("stop") or plan.get("stop") or 0)
    target = float(params.get("target") or plan.get("target") or 0)

    res = fetch_yahoo_chart(symbol, interval=interval, range_str="60d")
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลย้อนหลัง 60 วันของ {symbol} ได้"}
    bars = parse_bars(res)
    if len(bars) < 100:
        return {"ok": False, "error": "ข้อมูลย้อนหลังไม่เพียงพอสำหรับการจำลอง"}

    if entry <= 0 or stop <= 0 or target <= 0:
        atr = compute_atr(bars, 14) or 10.0
        entry = bars[-1]["close"]
        stop = _round_px(entry - 1.5 * atr) if side == "buy" else _round_px(entry + 1.5 * atr)
        target = _round_px(entry + 3.0 * atr) if side == "buy" else _round_px(entry - 3.0 * atr)

    risk_dist = abs(entry - stop)
    reward_dist = abs(target - entry)
    if risk_dist <= 0:
        return {"ok": False, "error": "ระยะ Stop ต้องมากกว่า 0"}

    closes = np.array([b["close"] for b in bars], dtype=np.float64)
    rets = np.diff(closes) / closes[:-1]
    rets = rets[np.isfinite(rets)]

    n_sims = 10000
    horizon = 48 if interval == "5m" else 24  # 4h on 5m, 6h on 15m
    rng = np.random.default_rng(42)
    sampled_rets = rng.choice(rets, size=(n_sims, horizon), replace=True)
    paths = entry * np.cumprod(1.0 + sampled_rets, axis=1)
    paths = np.hstack([np.full((n_sims, 1), entry), paths])

    # Determine first hit
    if side == "buy":
        hit_t = paths >= target
        hit_s = paths <= stop
    else:
        hit_t = paths <= target
        hit_s = paths >= stop

    t_any = hit_t.any(axis=1)
    s_any = hit_s.any(axis=1)
    t_idx = np.where(t_any, np.argmax(hit_t, axis=1), horizon + 1)
    s_idx = np.where(s_any, np.argmax(hit_s, axis=1), horizon + 1)

    win_mask = (t_idx < s_idx) & t_any
    loss_mask = (s_idx < t_idx) & s_any
    timeout_mask = ~(win_mask | loss_mask)

    wins = int(win_mask.sum())
    losses = int(loss_mask.sum())
    timeouts = int(timeout_mask.sum())

    rr = reward_dist / risk_dist
    end_prices = paths[:, -1]
    timeout_r = ((end_prices - entry) / risk_dist) if side == "buy" else ((entry - end_prices) / risk_dist)

    r_outcomes = np.zeros(n_sims)
    r_outcomes[win_mask] = rr
    r_outcomes[loss_mask] = -1.0
    r_outcomes[timeout_mask] = timeout_r[timeout_mask]

    avg_r = float(np.mean(r_outcomes))
    win_pct = round(wins / n_sims * 100, 1)
    loss_pct = round(losses / n_sims * 100, 1)
    timeout_pct = round(timeouts / n_sims * 100, 1)

    # Fan chart percentiles
    p10 = np.percentile(paths, 10, axis=0).round(2).tolist()
    p25 = np.percentile(paths, 25, axis=0).round(2).tolist()
    p50 = np.percentile(paths, 50, axis=0).round(2).tolist()
    p75 = np.percentile(paths, 75, axis=0).round(2).tolist()
    p90 = np.percentile(paths, 90, axis=0).round(2).tolist()

    # Historical 60d replay (every non-overlapping horizon window)
    hist_wins = 0
    hist_losses = 0
    hist_total = 0
    step = max(12, horizon // 2)
    for start in range(0, len(bars) - horizon, step):
        e0 = bars[start]["close"]
        if side == "buy":
            tp = e0 * (1 + reward_dist / entry)
            sp = e0 * (1 - risk_dist / entry)
        else:
            tp = e0 * (1 - reward_dist / entry)
            sp = e0 * (1 + risk_dist / entry)
        outcome = None
        for k in range(start + 1, start + horizon + 1):
            hi = bars[k]["high"]
            lo = bars[k]["low"]
            if side == "buy":
                if lo <= sp:
                    outcome = "loss"
                    break
                if hi >= tp:
                    outcome = "win"
                    break
            else:
                if hi >= sp:
                    outcome = "loss"
                    break
                if lo <= tp:
                    outcome = "win"
                    break
        hist_total += 1
        if outcome == "win":
            hist_wins += 1
        elif outcome == "loss":
            hist_losses += 1

    if avg_r >= 0.25:
        verdict = "ได้เปรียบทางสถิติ (Positive Expectancy)"
        verdict_tone = "ok"
    elif avg_r >= 0.0:
        verdict = "ก้ำกึ่ง / พอเทรดได้ (Marginal)"
        verdict_tone = "warn"
    else:
        verdict = "เสียเปรียบทางสถิติ (Negative Expectancy — ควรปรับ R:R หรือ Stop)"
        verdict_tone = "err"

    tm_doc = {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "side": side,
        "entry": round(entry, 2),
        "stop": round(stop, 2),
        "target": round(target, 2),
        "rr": round(rr, 2),
        "n_sims": n_sims,
        "horizon_bars": horizon,
        "bars_used": len(bars),
        "win_pct": win_pct,
        "loss_pct": loss_pct,
        "timeout_pct": timeout_pct,
        "avg_r": round(avg_r, 3),
        "verdict": verdict,
        "verdict_tone": verdict_tone,
        "historical": {
            "sessions": hist_total,
            "wins": hist_wins,
            "losses": hist_losses,
            "win_pct": round((hist_wins / hist_total) * 100, 1) if hist_total else 0.0,
        },
        "fan": {"p10": p10, "p25": p25, "p50": p50, "p75": p75, "p90": p90},
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "timemachine.json", tm_doc)
    return tm_doc


def calculate_gold_sizing(params: dict) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    plan = read_json_safe(data_dir() / "plan.json") or {}

    mode = str(params.get("mode") or cfg.get("mode") or "crypto_futures").strip()
    symbol = clean_symbol(params.get("symbol") or plan.get("symbol") or cfg.get("symbol") or "BTC-USD")
    entry = float(params.get("entry") or plan.get("entry") or 0)
    stop = float(params.get("stop") or plan.get("stop") or 0)
    target = float(params.get("target") or plan.get("target") or 0)
    leverage = max(1, min(50, int(float(params.get("leverage") or cfg.get("leverage") or 5))))

    if entry <= 0 or stop <= 0:
        return {"ok": False, "error": "กรุณาวางแผน Exit Plan (Entry/Stop) ก่อนคำนวณขนาดไม้"}

    risk_dist = abs(entry - stop)
    reward_dist = abs(target - entry) if target > 0 else risk_dist * 2.0
    if risk_dist <= 0:
        return {"ok": False, "error": "ระยะ Stop Loss ต้องมากกว่า 0"}

    budget = float(cfg.get("budget_usd", 5000))
    buffer_pct = float(cfg.get("cash_buffer_pct", 10))
    usable_cash = budget * (1 - buffer_pct / 100.0)
    max_loss = float(cfg.get("max_loss_per_trade_usd", 50))
    max_pos_usd = budget * (float(cfg.get("max_position_pct", 75)) / 100.0)
    max_order_usd = float(cfg.get("max_order_usd", 4000))

    base_coin = re.sub(r"\d+$", "", symbol.split("-")[0])
    is_spot = mode == "crypto_spot"
    eff_lev = 1 if is_spot else leverage

    qty_by_loss = max_loss / risk_dist
    max_notional_allowed = min(usable_cash * eff_lev, max_pos_usd * eff_lev, max_order_usd * eff_lev)
    qty_by_cap = max_notional_allowed / entry

    coin_qty = min(qty_by_loss, qty_by_cap)
    if coin_qty <= 0:
        return {"ok": False, "error": "งบประมาณหรือ Max Loss ไม่เพียงพอสำหรับการเปิดสถานะ"}

    if qty_by_loss <= qty_by_cap:
        lim = f"Max Loss/ไม้ (${max_loss:.0f} USDT)"
    elif usable_cash <= min(max_pos_usd, max_order_usd):
        lim = f"USDT หลังกัน Buffer ({buffer_pct:.0f}%)"
    elif max_pos_usd <= max_order_usd:
        lim = f"Position Cap ({cfg.get('max_position_pct', 75)}%)"
    else:
        lim = f"Max Order (${max_order_usd:.0f} USDT)"

    notional_usd = round(coin_qty * entry, 2)
    margin_usd = round(notional_usd / eff_lev, 2)
    actual_risk_usd = round(coin_qty * risk_dist, 2)
    est_profit_usd = round(coin_qty * reward_dist, 2)

    order = {
        "ok": True,
        "mode": "crypto_spot" if is_spot else "crypto_futures",
        "mode_label": f"Spot ถือเหรียญ ({base_coin}/USDT)" if is_spot else f"Crypto Futures {eff_lev}x ({base_coin}/USDT)",
        "symbol": symbol,
        "coin": base_coin,
        "side": plan.get("side", "buy"),
        "entry": _round_px(entry),
        "stop": _round_px(stop),
        "target": _round_px(target),
        "leverage": eff_lev,
        "coin_qty": round(coin_qty, 6),
        "notional_usd": notional_usd,
        "margin_usd": margin_usd,
        "risk_usd": actual_risk_usd,
        "est_profit_usd": est_profit_usd,
        "limiting_factor": lim,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "orders.json", order)
    return order


def run_risk_check() -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    plan = read_json_safe(data_dir() / "plan.json")
    order = read_json_safe(data_dir() / "orders.json")
    journal = read_json_safe(data_dir() / "journal.json") or []
    clock = get_gold_session_clock()

    if not isinstance(plan, dict) or not isinstance(order, dict):
        return {"ok": False, "verdict": "BLOCK", "error": "ยังไม่มี Exit Plan หรือ Sizing Order — กรุณาคำนวณขนาดไม้ก่อน"}

    today_bkk = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
    today_trades = [t for t in journal if t.get("date") == today_bkk]
    today_loss = sum(abs(float(t.get("pnl", 0))) for t in today_trades if float(t.get("pnl", 0)) < 0)

    checks = []
    passed = True

    # 1. Stop required
    has_stop = bool(plan.get("stop"))
    checks.append({
        "rule": "ต้องมี Stop Loss เสมอ",
        "ok": has_stop or not cfg.get("require_stop", True),
        "detail": f"Stop @ {plan.get('stop')}" if has_stop else "ไม่พบ Stop Loss",
    })
    if cfg.get("require_stop", True) and not has_stop:
        passed = False

    # 2. Max loss per trade
    risk_usd = float(order.get("risk_usd", 0))
    max_loss_lim = float(cfg.get("max_loss_per_trade_usd", 50))
    ok_loss = risk_usd <= max_loss_lim + 0.01
    checks.append({
        "rule": f"ขาดทุนต่อไม้ <= ${max_loss_lim:.2f}",
        "ok": ok_loss,
        "detail": f"ความเสี่ยงไม้นี้ ${risk_usd:.2f}",
    })
    if not ok_loss:
        passed = False

    # 3. Min R:R
    rr = float(plan.get("rr", 0))
    min_rr = float(cfg.get("min_reward_risk", 1.5))
    ok_rr = rr >= min_rr
    checks.append({
        "rule": f"Reward:Risk >= {min_rr:.1f}R",
        "ok": ok_rr,
        "detail": f"แผนนี้ {rr:.2f}R",
    })
    if not ok_rr:
        passed = False

    # 4. Daily loss limit
    max_daily = float(cfg.get("max_daily_loss_usd", 150))
    ok_daily = (today_loss + risk_usd) <= max_daily + 0.01
    checks.append({
        "rule": f"ขาดทุนสะสมวันนี้ + ไม้นี้ <= ${max_daily:.2f}",
        "ok": ok_daily,
        "detail": f"เสียแล้ว ${today_loss:.2f} + ไม้นี้ ${risk_usd:.2f} = ${today_loss + risk_usd:.2f}",
    })
    if not ok_daily:
        passed = False

    # 5. Max trades per day
    max_trades = int(cfg.get("max_trades_per_day", 3))
    ok_cnt = len(today_trades) < max_trades
    checks.append({
        "rule": f"จำนวนไม้ต่อวัน < {max_trades} ไม้",
        "ok": ok_cnt,
        "detail": f"วันนี้เทรดไปแล้ว {len(today_trades)} ไม้",
    })
    if not ok_cnt:
        passed = False

    # 5b. Loss Streak / Revenge-Trade Guard
    consec_losses = 0
    for t in reversed(today_trades):
        if float(t.get("pnl", t.get("pnl_usd", 0)) or 0) < 0 or float(t.get("r_multiple", 0) or 0) < 0:
            consec_losses += 1
        else:
            break
    ok_streak = consec_losses < 2
    checks.append({
        "rule": "ไม่แพ้ติดกัน >= 2 ไม้ในวันนี้ (กันเทรดล้างแค้น)",
        "ok": ok_streak,
        "detail": f"แพ้ติดกัน {consec_losses} ไม้" + (" — ควรพัก 2 ชม.!" if not ok_streak else " (ปกติ)"),
    })
    if not ok_streak:
        passed = False

    # 6. 24/7 Crypto Liquidity check
    checks.append({
        "rule": "ตลาดคริปโตเปิด 24/7 (สภาพคล่องพร้อมเทรด)",
        "ok": True,
        "detail": clock.get("session", "24/7"),
    })

    verdict = "PASS" if passed else "BLOCK"
    doc = {
        "ok": True,
        "verdict": verdict,
        "symbol": plan.get("symbol"),
        "checks": checks,
        "checked_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "risk.json", doc)
    return doc


def compute_journal_stats(entries: list[dict]) -> dict:
    if not entries:
        return {
            "total_trades": 0, "wins": 0, "losses": 0, "win_rate": 0.0,
            "avg_r": 0.0, "profit_factor": 0.0, "total_pnl": 0.0,
            "equity_curve": [0.0], "by_session": [], "by_setup": [],
        }
    wins = [e for e in entries if float(e.get("pnl", 0)) > 0]
    losses = [e for e in entries if float(e.get("pnl", 0)) < 0]
    gross_win = sum(float(e.get("pnl", 0)) for e in wins)
    gross_loss = abs(sum(float(e.get("pnl", 0)) for e in losses))
    pf = round(gross_win / gross_loss, 2) if gross_loss > 0 else (99.9 if gross_win > 0 else 0.0)
    avg_r = round(sum(float(e.get("r_multiple", 0)) for e in entries) / len(entries), 2)
    total_pnl = round(sum(float(e.get("pnl", 0)) for e in entries), 2)
    eq = [0.0]
    cur = 0.0
    sess_map = {}
    setup_map = {}
    for e in entries:
        pnl = float(e.get("pnl", 0))
        cur += pnl
        eq.append(round(cur, 2))
        sk = str(e.get("session") or "Other")
        st = str(e.get("setup") or "Other")
        for mp, k in ((sess_map, sk), (setup_map, st)):
            if k not in mp:
                mp[k] = {"name": k, "trades": 0, "wins": 0, "pnl": 0.0}
            mp[k]["trades"] += 1
            if pnl > 0:
                mp[k]["wins"] += 1
            mp[k]["pnl"] = round(mp[k]["pnl"] + pnl, 2)

    def _finalize(mp):
        out = []
        for v in mp.values():
            v["win_rate"] = round((v["wins"] / v["trades"]) * 100, 1) if v["trades"] else 0.0
            out.append(v)
        out.sort(key=lambda x: x["pnl"], reverse=True)
        return out

    return {
        "total_trades": len(entries),
        "wins": len(wins),
        "losses": len(losses),
        "win_rate": round((len(wins) / len(entries)) * 100, 1),
        "avg_r": avg_r,
        "profit_factor": pf,
        "total_pnl": total_pnl,
        "equity_curve": eq,
        "by_session": _finalize(sess_map),
        "by_setup": _finalize(setup_map),
    }


def run_scorecard(symbol: str, interval: str = "5m") -> dict:
    macro = get_macro_overview()
    news = get_gold_news(include_summary=True, auto_translate=True)
    entry = check_entry_signal(symbol, setup="asia_breakout", interval=interval)
    cal = get_economic_calendar()
    intel = get_gold_intelligence(symbol)
    sentiment = get_crypto_sentiment(symbol)
    signal = get_action_signal(symbol, interval=interval)
    chart = get_chart_data(symbol, interval=interval)

    plan = read_json_safe(data_dir() / "plan.json")
    if isinstance(plan, dict) and plan.get("symbol") == symbol:
        tm = run_gold_timemachine({"symbol": symbol, "interval": interval})
    else:
        tm = run_gold_timemachine({"symbol": symbol, "interval": interval, "side": signal.get("rec_side", "buy")})

    score = 50
    checklist = []

    clock = macro.get("clock") or {}
    sess_ok = clock.get("session_code") != "DEAD"
    if sess_ok:
        score += 5
        checklist.append({"label": "เวลาตลาดเอื้ออำนวย", "ok": True})
    else:
        score -= 20
        checklist.append({"label": "ตลาดคริปโตเปิด 24/7", "ok": True})

    danger_30m = cal.get("has_danger_30m", False)
    if not danger_30m:
        score += 5
        checklist.append({"label": "ไม่มีข่าวแรงใน 30 นาที", "ok": True})
    else:
        score -= 15
        checklist.append({"label": "มีข่าว USD แรงใน 30 นาที!", "ok": False})

    if macro.get("macro_tone") == "ok":
        score += 12
        checklist.append({"label": "Macro (QQQ/DXY/US10Y) หนุนคริปโต", "ok": True})
    elif macro.get("macro_tone") == "err":
        score -= 10
        checklist.append({"label": "Macro (QQQ/DXY/US10Y) กดดันคริปโต", "ok": False})

    ind = chart.get("indicators") or {}
    tech_score = int(ind.get("score") or 0)
    score += max(-15, min(15, tech_score * 4))
    checklist.append({"label": f"เทคนิค: {ind.get('overall', '-')}", "ok": tech_score > 0})

    news_sum = news.get("summary") or {}
    if news_sum.get("tone") == "ok":
        score += 8
    elif news_sum.get("tone") == "err":
        score -= 8

    if entry.get("status") == "TRIGGERED":
        score += 12
        checklist.append({"label": "Entry Breakout ยืนยันแล้ว", "ok": True})
    else:
        checklist.append({"label": "Entry ยังรอทะลุกรอบ", "ok": False})

    fn_rate = (sentiment.get("funding") or {}).get("rate_pct")
    fg_val = (sentiment.get("fear_greed") or {}).get("value")
    rec_s = signal.get("rec_side", "buy")
    if fn_rate is not None and rec_s == "buy" and fn_rate >= 0.03:
        score -= 8
        checklist.append({"label": f"Funding สูง (+{fn_rate:.4f}%) ระวัง Long Squeeze", "ok": False})
    elif fn_rate is not None and rec_s == "sell" and fn_rate <= -0.02:
        score -= 8
        checklist.append({"label": f"Funding ติดลบ ({fn_rate:.4f}%) ระวัง Short Squeeze", "ok": False})
    else:
        checklist.append({"label": f"Derivatives Funding สมดุล ({fn_rate if fn_rate is not None else '-'}%)", "ok": True})
    if fg_val is not None:
        checklist.append({"label": f"Fear & Greed Index: {fg_val}/100", "ok": True})

    if tm.get("ok") and float(tm.get("avg_r", 0)) > 0.10:
        score += 8
        checklist.append({"label": f"Time Machine บวก ({tm.get('avg_r')}R)", "ok": True})
    elif tm.get("ok") and float(tm.get("avg_r", 0)) < 0:
        score -= 8
        checklist.append({"label": f"Time Machine ลบ ({tm.get('avg_r')}R)", "ok": False})

    score = max(0, min(100, score))
    if score >= 75:
        verdict = "พร้อมเทรดสูง (High Conviction)"
        tone = "ok"
    elif score >= 55:
        verdict = "พอเทรดได้ / รอจังหวะคมๆ (Moderate)"
        tone = "warn"
    else:
        verdict = "ยังไม่ชัด / ควรทับมือรอ (Wait)"
        tone = "err"

    # Nearest Resistance & Support from key_levels
    lvls = intel.get("key_levels") or []
    nearest_res = next((l for l in lvls if l.get("diff", 0) > 0), None)
    nearest_sup = next((l for l in lvls if l.get("diff", 0) < 0), None)

    # Market Regime from 1h or signal indicators
    regime_lbl = "⚖️ Transition (เลือกทาง)"
    regime_advice = "รอการยืนยันทะลุกรอบก่อนเพิ่มขนาดไม้"
    try:
        ch_reg = get_chart_data(symbol, interval)
        adx_item = next((it for it in ((ch_reg.get("indicators") or {}).get("items") or []) if "ADX" in it.get("name", "")), None)
        adx_val = float(re.search(r"([0-9]+(?:\.[0-9]+)?)", str((adx_item or {}).get("level") or "20")).group(1))
        if adx_val >= 25:
            regime_lbl = f"🔥 Trending Market (ADX {adx_val:.0f})"
            regime_advice = "ตลาดมีเทรนด์ชัดเจน — เหมาะกับ Breakout / Follow Trend และปล่อยรันกำไร"
        elif adx_val < 20:
            regime_lbl = f"〰️ Sideway / Choppy (ADX {adx_val:.0f})"
            regime_advice = "ตลาดแกว่งออกข้าง — ระวัง Breakout หลอก เหมาะกับดักย่อ-เด้งในกรอบหรือลดขนาดไม้"
        else:
            regime_lbl = f"⚖️ Transitional (ADX {adx_val:.0f})"
            regime_advice = "ตลาดกำลังสะสมแรง — รอแท่งเทียนปิดยืนยันทิศทางชัดเจน"
    except Exception:
        pass

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "market_regime": {"label": regime_lbl, "advice": regime_advice},
        "score": score,
        "verdict": verdict,
        "tone": tone,
        "checklist": checklist,
        "signal": signal,
        "macro": macro,
        "calendar": {"has_danger_30m": danger_30m, "next_event": (cal.get("events") or [None])[0]},
        "indicators": ind,
        "intel": {
            "eth_btc_ratio": (intel.get("ratios") or {}).get("eth_btc_ratio"),
            "gs_note": (intel.get("ratios") or {}).get("gs_note"),
            "nearest_res": nearest_res,
            "nearest_sup": nearest_sup,
            "etf_flows": intel.get("etf_flows") or [],
        },
        "news_summary": news_sum,
        "entry": entry,
        "timemachine": tm,
        "checked_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_gold_vault() -> dict:
    items = read_json_safe(data_dir() / "vault.json", [])
    if not isinstance(items, list):
        items = []
    btc = fetch_quote_summary("BTC-USD")
    eth = fetch_quote_summary("ETH-USD")
    sol = fetch_quote_summary("SOL-USD")
    thb = fetch_quote_summary("USDTHB=X")

    gc_px = float(btc.get("price") or 95000.0)
    eth_px = float(eth.get("price") or 3300.0)
    sol_px = float(sol.get("price") or 185.0)
    thb_px = float(thb.get("price") or 34.0)

    baht_965_thb = round(gc_px * thb_px, 0)
    baht_9999_thb = round(eth_px * thb_px, 0)
    oz_thb = round(sol_px * thb_px, 0)
    gld_px = eth_px

    total_cost_thb = 0.0
    total_val_thb = 0.0
    enriched = []
    for it in items:
        utype = it.get("unit_type", "thai_965")
        qty = float(it.get("qty") or 0)
        avg = float(it.get("avg_cost") or 0)
        if utype == "thai_965":
            cur_unit_thb = baht_965_thb
            cost_thb = qty * avg
        elif utype == "thai_9999":
            cur_unit_thb = baht_9999_thb
            cost_thb = qty * avg
        elif utype == "ounce":
            cur_unit_thb = oz_thb
            cost_thb = qty * avg * thb_px
        else:
            cur_unit_thb = round(gld_px * thb_px, 2)
            cost_thb = qty * avg * thb_px
        val_thb = round(qty * cur_unit_thb, 0)
        pnl_thb = round(val_thb - cost_thb, 0)
        pnl_pct = round((pnl_thb / cost_thb) * 100, 2) if cost_thb > 0 else 0.0
        total_cost_thb += cost_thb
        total_val_thb += val_thb
        enriched.append({
            **it,
            "cur_unit_thb": cur_unit_thb,
            "val_thb": val_thb,
            "cost_thb": round(cost_thb, 0),
            "pnl_thb": pnl_thb,
            "pnl_pct": pnl_pct,
        })

    tot_pnl = round(total_val_thb - total_cost_thb, 0)
    tot_pct = round((tot_pnl / total_cost_thb) * 100, 2) if total_cost_thb > 0 else 0.0
    return {
        "ok": True,
        "rates": {
            "gc_usd": gc_px,
            "gld_usd": gld_px,
            "usdk_thb": thb_px,
            "baht_965_thb": int(baht_965_thb),
            "baht_9999_thb": int(baht_9999_thb),
        },
        "items": enriched,
        "summary": {
            "total_cost_thb": int(round(total_cost_thb, 0)),
            "total_val_thb": int(round(total_val_thb, 0)),
            "total_pnl_thb": int(tot_pnl),
            "total_pnl_pct": tot_pct,
        },
    }


def simulate_gold_dca(monthly_thb: float = 5000.0, months: int = 24) -> dict:
    months = max(3, min(int(months), 60))
    monthly_thb = max(500.0, float(monthly_thb))
    res_gc = fetch_yahoo_chart("BTC-USD", interval="1mo", range_str="5y")
    res_thb = fetch_yahoo_chart("USDTHB=X", interval="1mo", range_str="5y")
    b_gc = parse_bars(res_gc) if res_gc else []
    b_thb = parse_bars(res_thb) if res_thb else []
    if len(b_gc) < 4:
        return {"ok": False, "error": "ไม่สามารถดึงข้อมูลรายเดือนย้อนหลังได้"}

    thb_map = {b["date_bkk"][:7]: b["close"] for b in b_thb}
    fallback_thb = b_thb[-1]["close"] if b_thb else 34.0
    slice_gc = b_gc[-months:]

    tot_inv = 0.0
    tot_baht = 0.0
    curve = []
    for b in slice_gc:
        ym = b["date_bkk"][:7]
        fx = thb_map.get(ym, fallback_thb)
        px_baht = b["close"] * fx
        tot_inv += monthly_thb
        tot_baht += monthly_thb / max(1.0, px_baht)
        cur_val = tot_baht * px_baht
        curve.append({
            "ym": ym,
            "invested": round(tot_inv, 0),
            "value": round(cur_val, 0),
            "px_baht": round(px_baht, 0),
        })

    final_px = curve[-1]["px_baht"]
    final_val = round(tot_baht * final_px, 0)
    profit = round(final_val - tot_inv, 0)
    ret_pct = round((profit / tot_inv) * 100, 2) if tot_inv > 0 else 0.0
    return {
        "ok": True,
        "months_simulated": len(slice_gc),
        "monthly_thb": monthly_thb,
        "total_invested_thb": int(tot_inv),
        "total_baht_weight": round(tot_baht, 3),
        "avg_cost_per_baht": int(round(tot_inv / tot_baht, 0)) if tot_baht > 0 else 0,
        "current_value_thb": int(final_val),
        "profit_thb": int(profit),
        "return_pct": ret_pct,
        "curve": curve,
    }


def search_gold_knowledge(query: str = "วิเคราะห์คริปโต Bitcoin") -> dict:
    q = (query or "วิเคราะห์คริปโต Bitcoin").strip()
    articles = fetch_rss_news(f"{q} คริปโต", hl="th", gl="TH", ceid="TH:th", limit=8)
    yt_url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote(f"{q} คริปโต")
    gg_url = "https://www.google.com/search?q=" + urllib.parse.quote(f"{q} คริปโต")
    return {
        "ok": True,
        "query": q,
        "articles": articles,
        "youtube_search_url": yt_url,
        "google_search_url": gg_url,
    }


def run_ai_gold_analyst(question: str, symbol: str = "BTC-USD", interval: str = "5m", history: list | None = None) -> dict:
    q = (question or "วิเคราะห์คริปโตตอนนี้ควร Long หรือ Short?").strip()
    sig = get_action_signal(symbol, interval)
    macro = get_macro_overview()
    chart_cur = get_chart_data(symbol, interval)
    chart_1h = get_chart_data(symbol, "1h") if interval != "1h" else chart_cur
    chart_1d = get_chart_data(symbol, "1d") if interval != "1d" else chart_cur
    cal = get_economic_calendar()
    intel = get_gold_intelligence(symbol)
    news = get_gold_news(include_summary=True, auto_translate=False)
    sentiment = get_crypto_sentiment(symbol)
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json", []) or []
    j_stats = compute_journal_stats(journal if isinstance(journal, list) else [])
    tm = read_json_safe(data_dir() / "timemachine.json") or {}

    ind = chart_cur.get("indicators") or {}
    ind_1h = chart_1h.get("indicators") or {}
    ind_1d = chart_1d.get("indicators") or {}
    sug = sig.get("suggested") or {}
    quotes = macro.get("quotes") or {}
    th_gold = (macro.get("thai_gold") or {}).get("est_price_thb")
    lvls = intel.get("key_levels") or []
    nearest_res = next((l for l in lvls if l.get("diff", 0) > 0), None)
    nearest_sup = next((l for l in lvls if l.get("diff", 0) < 0), None)
    news_sum = news.get("summary") or {}

    context_summary = {
        "time_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M น."),
        "symbol": symbol,
        "interval": interval,
        "price": sig.get("price"),
        "thai_gold_965_thb": th_gold,
        "session": (macro.get("clock") or {}).get("session"),
        "dxy": (quotes.get("DX-Y.NYB") or {}).get("price"),
        "us10y": (quotes.get("^TNX") or {}).get("price"),
        "macro_bias": macro.get("macro_bias"),
        "action_signal": sig.get("action_th"),
        "suggested_plan": sug,
        "multi_timeframe": {
            interval: ind.get("overall"),
            "1h": ind_1h.get("overall"),
            "1d": ind_1d.get("overall"),
        },
        "indicators": [{k: it[k] for k in ("name", "level", "status")} for it in (ind.get("items") or [])],
        "key_levels": {"nearest_res": nearest_res, "nearest_sup": nearest_sup, "eth_btc_ratio": (intel.get("ratios") or {}).get("eth_btc_ratio")},
        "crypto_sentiment": sentiment,
        "news_sentiment": news_sum.get("sentiment"),
        "news_bullets": news_sum.get("bullets", [])[:4],
        "danger_news_30m": cal.get("has_danger_30m"),
        "next_event": (cal.get("events") or [None])[0],
        "timemachine": {"win_pct": tm.get("win_pct"), "avg_r": tm.get("avg_r")} if tm.get("ok") else None,
        "user_risk_profile": cfg.get("risk_profile", "balanced"),
        "user_budget_usd": cfg.get("budget_usd", 5000),
        "user_max_loss_usd": cfg.get("max_loss_per_trade_usd", 50),
        "journal_stats": {k: j_stats[k] for k in ("total_trades", "win_rate", "avg_r", "profit_factor", "total_pnl")},
    }

    gemini_key = str(cfg.get("gemini_api_key") or os.environ.get("GEMINI_API_KEY") or "").strip()
    if gemini_key:
        try:
            hist_txt = ""
            if history:
                hist_txt = "\nประวัติสนทนาล่าสุด:\n" + "\n".join(f"- {h.get('role')}: {h.get('text')}" for h in history[-4:])
            prompt = (
                "คุณคือ SLOTH Crypto Analyst AI ผู้เชี่ยวชาญการเทรดคริปโต 24/7 ระดับสถาบัน ตอบเป็นภาษาไทยที่เป็นระบบ ชัดเจน ใช้ข้อมูลจริงด้านล่างนี้เท่านั้น ห้ามแต่งตัวเลขเอง:\n"
                f"ข้อมูลตลาดสด Multi-Timeframe: {json.dumps(context_summary, ensure_ascii=False)}\n"
                f"{hist_txt}\n\n"
                f"คำถามล่าสุดจากผู้ใช้: {q}"
            )
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={urllib.parse.quote(gemini_key)}"
            payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                resp = json.loads(r.read().decode("utf-8"))
            txt = resp["candidates"][0]["content"]["parts"][0]["text"]
            return {"ok": True, "mode": "gemini", "answer": txt.strip(), "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S")}
        except Exception:
            pass

    # Built-in Multi-TF Smart Analysis fallback
    res_txt = f"{nearest_res['name']} ({nearest_res['price']})" if nearest_res else "-"
    sup_txt = f"{nearest_sup['name']} ({nearest_sup['price']})" if nearest_sup else "-"
    lines = [
        f"🦥 บทวิเคราะห์ Multi-Timeframe ({symbol}) เวลา {context_summary['time_bkk']}",
        f"1) 🎯 สรุปสัญญาณตอนนี้: {sig.get('action_th')} (ราคา {sig.get('price')})",
        f"2) 🧭 ภาพรวม 3 ไทม์เฟรม: [{interval}: {ind.get('overall')}] | [1h: {ind_1h.get('overall')}] | [1d: {ind_1d.get('overall')}]",
        f"3) 🌐 Macro & ราคาไทย: {macro.get('macro_bias')} | DXY {context_summary['dxy']} | US10Y {context_summary['us10y']}" + (f" | ราคาไทย ~฿{int(th_gold):,}" if th_gold else ""),
        f"4) 📐 แนวรับ-ต้านสำคัญ: ต้านใกล้สุด {res_txt} | รับใกล้สุด {sup_txt} | ETH/BTC Ratio {context_summary['key_levels']['eth_btc_ratio']}",
        f"4b) 📊 Derivatives: Fear & Greed {(sentiment.get('fear_greed') or {}).get('value', '--')}/100 | BTC.D {(sentiment.get('dominance') or {}).get('btc_pct', '--')}% | Funding {(sentiment.get('funding') or {}).get('note', '-')} | L/S {(sentiment.get('derivatives') or {}).get('ls_ratio', '--')}",
        f"5) 📰 ข่าว & ปฏิทิน: {news_sum.get('sentiment', '-')} | " + ("⚠️ มีข่าว USD แรงใน 30 นาที!" if cal.get("has_danger_30m") else "ไม่มีข่าวแรงใน 30 นาที"),
        f"6) 🛡️ แผนเทรดตามความเสี่ยง ({cfg.get('risk_profile', 'balanced')}, Max Loss ${cfg.get('max_loss_per_trade_usd', 50)}): Entry/Trigger {sug.get('trigger_hint')} | SL {sug.get('stop')} | TP {sug.get('target')} ({sug.get('rr')}R) | ขนาดไม้ {sug.get('size_text')}",
    ]
    if tm.get("ok"):
        lines.append(f"7) ⏳ Time Machine ล่าสุด: โอกาสถึง TP {tm.get('win_pct')}% | ค่าคาดหวัง {tm.get('avg_r')}R")
    if "journal" in q.lower() or "ผลงาน" in q or "พลาด" in q or "โค้ช" in q:
        lines.append(
            f"8) 📒 โค้ชรีวิว Trade Journal: เทรดแล้ว {j_stats['total_trades']} ไม้ | Win Rate {j_stats['win_rate']}% | Avg {j_stats['avg_r']}R | Profit Factor {j_stats['profit_factor']} | PnL ${j_stats['total_pnl']}"
        )
    lines.append("💡 หมายเหตุ: ใส่ Gemini API Key ในหน้า '👤 โปรไฟล์สมาชิก' เพื่อปลดล็อกการถาม-ตอบเชิงลึกแบบจำบทสนทนาด้วย Gemini AI")
    return {"ok": True, "mode": "builtin", "answer": "\n".join(lines), "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S")}


def get_member_profile(user: str | None) -> dict:
    if not user:
        return {"ok": False, "error": "กรุณาเข้าสู่ระบบสมาชิกก่อนเพื่อดูโปรไฟล์ส่วนตัว"}
    users = read_json_safe(GOLD_DIR / "users.json", {}) or {}
    rec = users.get(user.lower()) or {}
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json", []) or []
    vault = read_json_safe(data_dir() / "vault.json", []) or []
    return {
        "ok": True,
        "username": rec.get("username", user),
        "email": rec.get("email", "-"),
        "created_bkk": rec.get("created_bkk", "-"),
        "display_name": cfg.get("display_name") or rec.get("username", user),
        "preferred_style": cfg.get("preferred_style", "daytrade"),
        "risk_profile": cfg.get("risk_profile", "balanced"),
        "line_bound": bool(cfg.get("line_user_id")),
        "tg_bound": bool(cfg.get("telegram_chat_id")),
        "has_gemini_key": bool(cfg.get("gemini_api_key")),
        "journal_count": len(journal) if isinstance(journal, list) else 0,
        "vault_count": len(vault) if isinstance(vault, list) else 0,
    }


def run_strategy_backtest(strategy: str = "ema_cross", symbol: str = "BTC-USD", interval: str = "15m", rr: float = 2.0) -> dict:
    iv = interval if interval in ("15m", "1h") else "15m"
    res = fetch_yahoo_chart(symbol, interval=iv, range_str="60d")
    if not res:
        return {"ok": False, "error": "ไม่สามารถดึงข้อมูลย้อนหลัง 60 วันได้"}
    bars = parse_bars(res)
    if len(bars) < 60:
        return {"ok": False, "error": "ข้อมูลไม่เพียงพอสำหรับการทดสอบย้อนหลัง"}

    enriched, _ = compute_gold_indicators(bars)
    closes = np.array([b["close"] for b in enriched], dtype=np.float64)
    trs = np.maximum(
        np.array([b["high"] for b in enriched[1:]]) - np.array([b["low"] for b in enriched[1:]]),
        np.maximum(
            np.abs(np.array([b["high"] for b in enriched[1:]]) - closes[:-1]),
            np.abs(np.array([b["low"] for b in enriched[1:]]) - closes[:-1]),
        ),
    )

    trades = []
    i = 55
    while i < len(enriched) - 2:
        b = enriched[i]
        pb = enriched[i - 1]
        atr = float(np.mean(trs[max(0, i - 14):i])) if i >= 14 else 5.0
        atr = max(0.5, atr)
        signal_side = None

        if strategy == "ema_cross":
            if pb.get("ema20") and pb.get("ema50") and b.get("ema20") and b.get("ema50"):
                if pb["ema20"] <= pb["ema50"] and b["ema20"] > b["ema50"]:
                    signal_side = "buy"
                elif pb["ema20"] >= pb["ema50"] and b["ema20"] < b["ema50"]:
                    signal_side = "sell"
        elif strategy == "rsi_bounce":
            if pb.get("rsi14", 50) <= 32 and b.get("rsi14", 50) > 32:
                signal_side = "buy"
            elif pb.get("rsi14", 50) >= 68 and b.get("rsi14", 50) < 68:
                signal_side = "sell"
        else:  # asia_breakout / momentum breakout
            hi20 = max(x["high"] for x in enriched[i - 20:i])
            lo20 = min(x["low"] for x in enriched[i - 20:i])
            if b["close"] > hi20:
                signal_side = "buy"
            elif b["close"] < lo20:
                signal_side = "sell"

        if not signal_side:
            i += 1
            continue

        entry_px = b["close"]
        risk_d = atr * 1.5
        sl = entry_px - risk_d if signal_side == "buy" else entry_px + risk_d
        tp = entry_px + risk_d * rr if signal_side == "buy" else entry_px - risk_d * rr

        outcome_r = 0.0
        exit_idx = min(len(enriched) - 1, i + 32)
        for k in range(i + 1, min(len(enriched), i + 33)):
            hk, lk = enriched[k]["high"], enriched[k]["low"]
            if signal_side == "buy":
                if lk <= sl:
                    outcome_r = -1.0
                    exit_idx = k
                    break
                if hk >= tp:
                    outcome_r = rr
                    exit_idx = k
                    break
            else:
                if hk >= sl:
                    outcome_r = -1.0
                    exit_idx = k
                    break
                if lk <= tp:
                    outcome_r = rr
                    exit_idx = k
                    break
        if outcome_r == 0.0:
            ex_c = enriched[exit_idx]["close"]
            outcome_r = round(((ex_c - entry_px) / risk_d) if signal_side == "buy" else ((entry_px - ex_c) / risk_d), 2)

        trades.append(round(outcome_r, 2))
        i = exit_idx + 1

    if not trades:
        return {"ok": True, "strategy": strategy, "symbol": symbol, "interval": iv, "trades": 0, "win_rate": 0, "profit_factor": 0, "total_r": 0, "max_drawdown_r": 0, "equity_r": [0]}

    wins = sum(1 for r in trades if r > 0)
    gw = sum(r for r in trades if r > 0)
    gl = abs(sum(r for r in trades if r < 0))
    pf = round(gw / gl, 2) if gl > 0 else 99.9
    eq = [0.0]
    cur = 0.0
    peak = 0.0
    max_dd = 0.0
    for r in trades:
        cur = round(cur + r, 2)
        eq.append(cur)
        if cur > peak:
            peak = cur
        dd = round(peak - cur, 2)
        if dd > max_dd:
            max_dd = dd

    return {
        "ok": True,
        "strategy": strategy,
        "symbol": symbol,
        "interval": iv,
        "rr": rr,
        "trades": len(trades),
        "wins": wins,
        "losses": len(trades) - wins,
        "win_rate": round((wins / len(trades)) * 100, 1),
        "profit_factor": pf,
        "total_r": round(sum(trades), 2),
        "max_drawdown_r": max_dd,
        "equity_r": eq,
    }


def export_user_backup() -> dict:
    return {
        "app": "SLOTH Crypto Trader",
        "exported_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "config": read_json_safe(data_dir() / "config.json"),
        "journal": read_json_safe(data_dir() / "journal.json", []),
        "vault": read_json_safe(data_dir() / "vault.json", []),
        "alerts": read_json_safe(data_dir() / "alerts.json", []),
        "plan": read_json_safe(data_dir() / "plan.json"),
    }


def restore_user_backup(data: dict) -> dict:
    if not isinstance(data, dict) or data.get("app") != "SLOTH Crypto Trader":
        return {"ok": False, "error": "ไฟล์ Backup ไม่ถูกต้อง (ต้องเป็นไฟล์จาก SLOTH Crypto Trader)"}
    restored = []
    for key, fname in [("config", "config.json"), ("journal", "journal.json"), ("vault", "vault.json"), ("alerts", "alerts.json"), ("plan", "plan.json")]:
        if data.get(key) is not None:
            write_json(data_dir() / fname, data[key])
            restored.append(key)
    return {"ok": True, "restored": restored}


def export_csv_bytes(kind: str) -> tuple[str, bytes]:
    import csv
    import io
    buf = io.StringIO()
    writer = csv.writer(buf)
    if kind == "vault":
        items = read_json_safe(data_dir() / "vault.json", []) or []
        writer.writerow(["ID", "Label", "UnitType", "Qty", "AvgCost", "Note"])
        for it in items:
            writer.writerow([it.get("id"), it.get("label"), it.get("unit_type"), it.get("qty"), it.get("avg_cost"), it.get("note", "")])
        fname = "sloth_gold_vault.csv"
    else:
        items = read_json_safe(data_dir() / "journal.json", []) or []
        writer.writerow(["Date", "Symbol", "Side", "Session", "Setup", "Qty", "Entry", "Exit", "R", "PnL", "Note"])
        for it in items:
            writer.writerow([it.get("date"), it.get("symbol"), it.get("side"), it.get("session"), it.get("setup"), it.get("qty"), it.get("entry"), it.get("exit"), it.get("r_multiple"), it.get("pnl"), it.get("note", "")])
        fname = "sloth_trade_journal.csv"
    return fname, ("\ufeff" + buf.getvalue()).encode("utf-8")


def get_global_comparison() -> dict:
    assets = [
        ("BTC-USD", "₿ Bitcoin (BTC-USD)"),
        ("ETH-USD", "💎 Ethereum (ETH-USD)"),
        ("SOL-USD", "⚡ Solana (SOL-USD)"),
        ("QQQ", "🤖 หุ้นเทค (Nasdaq 100)"),
        ("GC=F", "🪙 คริปโต (GC=F)"),
    ]
    rows = []
    series = {}
    qqq_px = None
    btc_px = None

    for sym, label in assets:
        r = fetch_yahoo_chart(sym, interval="1d", range_str="1y")
        bars = parse_bars(r) if r else []
        if len(bars) < 22:
            continue
        cur = bars[-1]["close"]
        if sym == "BTC-USD":
            btc_px = cur
        if sym == "QQQ":
            qqq_px = cur

        def pct_ago(idx_back):
            ref = bars[-min(len(bars), idx_back)]["close"]
            return round(((cur - ref) / ref) * 100, 2) if ref else 0.0

        rows.append({
            "symbol": sym,
            "label": label,
            "price": _round_px(cur),
            "r1m": pct_ago(22),
            "r3m": pct_ago(64),
            "r6m": pct_ago(126),
            "r1y": pct_ago(len(bars)),
        })
        step = max(1, len(bars) // 60)
        sampled = bars[::step]
        base = sampled[0]["close"] or 1.0
        series[sym] = [round((b["close"] / base) * 100, 2) for b in sampled]

    btc_qqq = round(btc_px / qqq_px, 2) if (btc_px and qqq_px) else None
    return {
        "ok": True,
        "rows": rows,
        "series": series,
        "gold_spy_ratio": btc_qqq,
        "btc_qqq_ratio": btc_qqq,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def send_json(self, payload: dict, status: int = 200, set_cookie: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _bind_user_context(self) -> tuple[str | None, str]:
        user = verify_session(self.headers.get("Cookie"))
        if user:
            ACTIVE_DATA_DIR.set(GOLD_DIR / "users" / user)
            return user, "member"
        ACTIVE_DATA_DIR.set(GOLD_DIR / "users" / "guest")
        return None, "guest"

    def read_body_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_GET(self) -> None:
        user, mode = self._bind_user_context()
        parsed = urlparse(self.path)
        if parsed.path in ("/game", "/game/"):
            html = (WEBAPP_DIR / "game.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path in ("/", "/index.html"):
            html = (WEBAPP_DIR / "index.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path in ("/sloth-crypto-bg.jpg", "/sloth-crypto-bg.png"):
            jpg_p = WEBAPP_DIR / "sloth-crypto-bg.jpg"
            png_p = WEBAPP_DIR / "sloth-crypto-bg.png"
            img_p = png_p if (parsed.path.endswith(".png") and png_p.exists()) else jpg_p
            if img_p.exists():
                b = img_p.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/png" if img_p.suffix == ".png" else "image/jpeg")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return

        if parsed.path in ("/sloth-crypto-bg.svg", "/sloth-crypto-bg.svg"):
            svg_bytes = (WEBAPP_DIR / "sloth-crypto-bg.svg").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(svg_bytes)))
            self.end_headers()
            self.wfile.write(svg_bytes)
            return

        if parsed.path == "/manifest.json":
            manifest = {
                "name": "SLOTH Crypto Trader",
                "short_name": "SLOTH Crypto",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#050814",
                "theme_color": "#06b6d4",
                "icons": [{"src": "/sloth-crypto-bg.svg", "sizes": "any", "type": "image/svg+xml"}],
            }
            self.send_json(manifest)
            return

        if parsed.path == "/api/health":
            self.send_json({"ok": True, "status": "alive", "storage": "postgres" if _PG_ENABLED else "local_json"})
            return

        if parsed.path == "/api/auth/me":
            self.send_json({"ok": True, "user": user, "mode": mode})
            return

        if parsed.path == "/api/state":
            journal = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(journal, list):
                journal = []
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            self.send_json({
                "ok": True,
                "auth": {"user": user, "mode": mode},
                "workspace": str(WORKSPACE),
                "storage": "postgres" if _PG_ENABLED else "local_json",
                "clock": get_gold_session_clock(),
                "config": cfg,
                "entry": read_json_safe(data_dir() / "entry.json"),
                "plan": read_json_safe(data_dir() / "plan.json"),
                "timemachine": read_json_safe(data_dir() / "timemachine.json"),
                "orders": read_json_safe(data_dir() / "orders.json"),
                "risk": read_json_safe(data_dir() / "risk.json"),
                "alerts": read_json_safe(data_dir() / "alerts.json", []),
                "journal": journal,
                "journal_stats": compute_journal_stats(journal),
            })
            return

        if parsed.path == "/api/crypto/orderbook":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_crypto_orderbook(sym))
            return

        if parsed.path == "/api/crypto/quant":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            wr = float(qs["win_rate"][0]) if qs.get("win_rate") else None
            rr_v = float(qs["rr"][0]) if qs.get("rr") else None
            rk = float(qs["risk_pct"][0]) if qs.get("risk_pct") else None
            self.send_json(get_crypto_quant(wr, rr_v, rk, sym))
            return

        if parsed.path == "/api/crypto/top10-signals":
            qs = parse_qs(parsed.query)
            iv = (qs.get("interval") or ["15m"])[0]
            self.send_json(get_top10_crypto_signals(iv))
            return

        if parsed.path == "/api/crypto/screener":
            self.send_json(get_crypto_screener())
            return

        if parsed.path == "/api/crypto/sentiment":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_crypto_sentiment(sym))
            return

        if parsed.path == "/api/macro":
            self.send_json(get_macro_overview())
            return

        if parsed.path == "/api/chart":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_chart_data(sym, iv))
            return

        if parsed.path == "/api/news":
            qs = parse_qs(parsed.query)
            auto_tr = (qs.get("translate") or ["1"])[0] != "0"
            self.send_json(get_gold_news(include_summary=True, auto_translate=auto_tr))
            return

        if parsed.path == "/api/calendar":
            qs = parse_qs(parsed.query)
            countries = (qs.get("countries") or ["USD,EUR"])[0]
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            mins = int((qs.get("minutes") or [cfg.get("news_alert_minutes", 30)])[0])
            self.send_json(get_economic_calendar(countries, mins))
            return

        if parsed.path == "/api/broker/ticket":
            self.send_json(build_broker_ticket())
            return

        if parsed.path == "/api/gold/intelligence":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_gold_intelligence(sym))
            return

        if parsed.path == "/api/mtf":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_mtf_confluence(sym))
            return

        if parsed.path == "/api/edge-heatmap":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_gold_edge_heatmap(sym))
            return

        if parsed.path == "/api/correlation":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            self.send_json(get_gold_correlation_matrix(sym))
            return

        if parsed.path == "/api/dashboard":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_executive_dashboard(sym, iv))
            return

        if parsed.path == "/api/demo-portfolio":
            self.send_json(get_demo_portfolio())
            return

        if parsed.path == "/manifest.json":
            manifest = {
                "name": "SLOTH Crypto Trader",
                "short_name": "SLOTH Crypto",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#050814",
                "theme_color": "#06b6d4",
                "icons": [
                    {"src": "/sloth-bg.png", "sizes": "512x512", "type": "image/png"}
                ],
            }
            self.send_json(manifest)
            return

        if parsed.path == "/api/tv-webhooks":
            self.send_json(get_tv_webhooks())
            return

        if parsed.path == "/api/briefing/config":
            self.send_json(get_briefing_config())
            return

        if parsed.path == "/api/journal/review":
            self.send_json(get_journal_review())
            return

        if parsed.path == "/api/journal/export.csv":
            data = export_journal_csv_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="sloth_crypto_journal.csv"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/signal":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["BTC-USD"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_action_signal(sym, iv))
            return

        if parsed.path == "/api/vault":
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/compare":
            self.send_json(get_global_comparison())
            return

        if parsed.path == "/api/knowledge/search":
            qs = parse_qs(parsed.query)
            q = (qs.get("q") or ["วิเคราะห์คริปโต Bitcoin"])[0]
            self.send_json(search_gold_knowledge(q))
            return

        if parsed.path == "/api/member/profile":
            self.send_json(get_member_profile(user), status=200 if user else 401)
            return

        if parsed.path == "/api/export/csv":
            qs = parse_qs(parsed.query)
            kind = (qs.get("kind") or ["journal"])[0]
            fname, csv_bytes = export_csv_bytes(kind)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if parsed.path == "/api/member/backup":
            bdata = json.dumps(export_user_backup(), indent=2, ensure_ascii=False).encode("utf-8")
            fname = f"sloth_backup_{user or 'guest'}.json"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(bdata)))
            self.end_headers()
            self.wfile.write(bdata)
            return

        self.send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        user, mode = self._bind_user_context()
        parsed = urlparse(self.path)
        try:
            body = self.read_body_json()
        except Exception as exc:
            self.send_json({"ok": False, "error": f"Invalid JSON: {exc}"}, status=400)
            return

        if parsed.path == "/api/line/webhook":
            self.send_json(handle_line_webhook(body))
            return

        if parsed.path == "/api/telegram/webhook":
            self.send_json(handle_telegram_webhook(body))
            return

        if parsed.path == "/api/auth/register":
            res = register_user(body.get("username", ""), body.get("email", ""), body.get("password", ""))
            if not res.get("ok"):
                self.send_json(res, status=400)
                return
            tok = sign_session(res["user"])
            cookie = f"sloth_session={tok}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax"
            self.send_json(
                {"ok": True, "user": res["user"], "email": res["email"], "recovery_code": res["recovery_code"], "mode": "member"},
                set_cookie=cookie,
            )
            return

        if parsed.path == "/api/auth/forgot":
            res = request_password_reset(body.get("identifier", ""))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/auth/reset":
            res = reset_password_with_code(
                body.get("identifier", ""),
                body.get("method", "otp"),
                body.get("code", ""),
                body.get("new_password", ""),
            )
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/auth/login":
            res = authenticate_user(body.get("username", ""), body.get("password", ""))
            if not res.get("ok"):
                self.send_json(res, status=401)
                return
            tok = sign_session(res["user"])
            cookie = f"sloth_session={tok}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax"
            self.send_json({"ok": True, "user": res["user"], "mode": "member"}, set_cookie=cookie)
            return

        if parsed.path == "/api/auth/logout":
            cookie = "sloth_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            self.send_json({"ok": True, "user": None, "mode": "guest"}, set_cookie=cookie)
            return

        if parsed.path == "/api/config":
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            allowed = set(DEFAULT_CONFIG.keys())
            for k, v in body.items():
                if k in allowed:
                    cfg[k] = v
            write_json(data_dir() / "config.json", cfg)
            self.send_json({"ok": True, "config": cfg})
            return

        if parsed.path == "/api/entry/check":
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            setup = str(body.get("setup") or "asia_breakout")
            iv = str(body.get("interval") or "5m")
            side = str(body.get("side") or "auto")
            lvl = float(body["level"]) if body.get("level") not in (None, "") else None
            res = check_entry_signal(sym, setup=setup, interval=iv, level=lvl, side=side)
            if res.get("status") == "TRIGGERED" and body.get("notify"):
                send_external_notifications(f"🚨 Crypto Entry TRIGGERED ({res['symbol']}): {res['side'].upper()} @ {res['entry']} | {res['message']}")
            self.send_json(res)
            return

        if parsed.path == "/api/exit/plan":
            self.send_json(build_exit_plan(body))
            return

        if parsed.path == "/api/alerts/add":
            alerts = read_json_safe(data_dir() / "alerts.json", [])
            if not isinstance(alerts, list):
                alerts = []
            mode = body.get("mode", "custom")
            if mode == "from_plan":
                plan = read_json_safe(data_dir() / "plan.json")
                if not isinstance(plan, dict):
                    self.send_json({"ok": False, "error": "ยังไม่มี Exit Plan สำหรับสร้าง Alert"}, status=400)
                    return
                sym = plan["symbol"]
                now_id = int(time.time() * 1000)
                alerts.append({"id": now_id, "symbol": sym, "type": "target", "value": plan["target"], "triggered": False, "note": f"Target {plan['target']}"})
                alerts.append({"id": now_id + 1, "symbol": sym, "type": "stop", "value": plan["stop"], "triggered": False, "note": f"Stop {plan['stop']}"})
                write_json(data_dir() / "alerts.json", alerts)
                self.send_json({"ok": True, "alerts": alerts})
                return

            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            rtype = body.get("rule_type", "above")
            val = float(body.get("value") or 0)
            alerts.append({
                "id": int(time.time() * 1000),
                "symbol": sym,
                "type": rtype,
                "value": val,
                "triggered": False,
                "note": f"{sym} {rtype} {val}",
            })
            write_json(data_dir() / "alerts.json", alerts)
            self.send_json({"ok": True, "alerts": alerts})
            return

        if parsed.path == "/api/alerts/check":
            alerts = read_json_safe(data_dir() / "alerts.json", [])
            if not isinstance(alerts, list):
                alerts = []
            syms = sorted({a["symbol"] for a in alerts if not a.get("triggered")})
            quotes = {s: fetch_quote_summary(s) for s in syms}
            newly_triggered = []
            for a in alerts:
                if a.get("triggered"):
                    continue
                q = quotes.get(a["symbol"]) or {}
                px = q.get("price")
                if px is None:
                    continue
                hit = False
                if a["type"] in ("above", "target") and px >= float(a["value"]):
                    hit = True
                elif a["type"] in ("below", "stop") and px <= float(a["value"]):
                    hit = True
                if hit:
                    a["triggered"] = True
                    a["hit_price"] = px
                    a["hit_bkk"] = datetime.now(BKK_TZ).strftime("%H:%M:%S")
                    newly_triggered.append(a)
            write_json(data_dir() / "alerts.json", alerts)
            if newly_triggered:
                msg = "🔔 Crypto Price Alert:\n" + "\n".join(f"- {a['note']} (ราคา {a['hit_price']})" for a in newly_triggered)
                send_external_notifications(msg)
            self.send_json({"ok": True, "alerts": alerts, "newly_triggered": newly_triggered, "quotes": quotes})
            return

        if parsed.path == "/api/notify/test":
            res = send_external_notifications("✅ ทดสอบการแจ้งเตือนจาก SLOTH Crypto Trader (LINE / Telegram / Discord)")
            self.send_json({"ok": True, "results": res})
            return

        if parsed.path == "/api/notify/signal":
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            iv = str(body.get("interval") or "5m")
            sig = get_action_signal(sym, iv)
            if not sig.get("ok"):
                self.send_json(sig, status=400)
                return
            sug = sig["suggested"]
            msg = (
                f"🦥 SLOTH Crypto Trader ({sig['symbol']} • {sig['interval']})\n"
                f"สัญญาณ: {sig['action_th']}\n"
                f"ราคา: {sig['price']} | Trigger: {sug['trigger_hint']}\n"
                f"SL: {sug['stop']} | TP ({sug['rr']}R): {sug['target']}\n"
                f"ขนาดไม้แนะนำ: {sug['size_text']}\n"
                f"เวลา: {sig['updated_bkk']} น."
            )
            res = send_external_notifications(msg)
            self.send_json({"ok": True, "results": res, "message": msg})
            return

        if parsed.path == "/api/alerts/reset":
            write_json(data_dir() / "alerts.json", [])
            self.send_json({"ok": True, "alerts": []})
            return

        if parsed.path == "/api/timemachine/run":
            self.send_json(run_gold_timemachine(body))
            return

        if parsed.path == "/api/compound-sim":
            self.send_json(simulate_compound_and_streaks(body))
            return

        if parsed.path == "/api/demo-portfolio/trade":
            self.send_json(demo_portfolio_trade(body))
            return

        if parsed.path == "/api/demo-portfolio/close":
            self.send_json(demo_portfolio_close(body))
            return

        if parsed.path == "/api/demo-portfolio/reset":
            self.send_json(demo_portfolio_reset(body))
            return

        if parsed.path == "/api/tv-backtest":
            self.send_json(run_tv_strategy_backtest(body))
            return

        if parsed.path == "/api/webhook/tradingview":
            qs = parse_qs(parsed.query)
            qtok = (qs.get("token") or [""])[0]
            self.send_json(receive_tv_webhook(body, qtok))
            return

        if parsed.path == "/api/briefing/config":
            self.send_json(save_briefing_config(body))
            return

        if parsed.path == "/api/briefing/send-now":
            slot = str(body.get("slot") or "สรุปตลาดคริปโตทันที")
            self.send_json(send_briefing_now(slot))
            return

        if parsed.path == "/api/budget/size":
            self.send_json(calculate_gold_sizing(body))
            return

        if parsed.path == "/api/risk/check":
            self.send_json(run_risk_check())
            return

        if parsed.path == "/api/scorecard":
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            iv = str(body.get("interval") or "5m")
            self.send_json(run_scorecard(sym, interval=iv))
            return

        if parsed.path == "/api/journal/add":
            entries = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(entries, list):
                entries = []
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            entry_px = float(body.get("entry") or 0)
            exit_px = float(body.get("exit") or 0)
            qty = float(body.get("qty") or 0.01)
            side = (body.get("side") or "buy").lower()
            pnl = body.get("pnl")
            if pnl in (None, ""):
                mult = 100.0 if sym == "GC=F" else 1.0
                pnl = ((exit_px - entry_px) * qty * mult) if side == "buy" else ((entry_px - exit_px) * qty * mult)
            else:
                pnl = float(pnl)
            item = {
                "id": int(time.time() * 1000),
                "date": body.get("date") or datetime.now(BKK_TZ).strftime("%Y-%m-%d"),
                "symbol": sym,
                "side": side,
                "session": str(body.get("session") or "London/NY"),
                "setup": str(body.get("setup") or "Asia Breakout")[:40],
                "qty": qty,
                "entry": _round_px(entry_px),
                "exit": round(exit_px, 2),
                "r_multiple": round(float(body.get("r_multiple") or 0), 2),
                "pnl": round(float(pnl), 2),
                "note": str(body.get("note") or "")[:300],
            }
            entries.append(item)
            write_json(data_dir() / "journal.json", entries)
            self.send_json({"ok": True, "item": item, "stats": compute_journal_stats(entries)})
            return

        if parsed.path == "/api/journal/delete":
            entries = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(entries, list):
                entries = []
            del_id = body.get("id")
            entries = [e for e in entries if e.get("id") != del_id]
            write_json(data_dir() / "journal.json", entries)
            self.send_json({"ok": True, "stats": compute_journal_stats(entries)})
            return

        if parsed.path == "/api/vault/add":
            items = read_json_safe(data_dir() / "vault.json", [])
            if not isinstance(items, list):
                items = []
            items.append({
                "id": int(time.time() * 1000),
                "label": str(body.get("label") or "Bitcoin (BTC) Spot")[:50],
                "unit_type": str(body.get("unit_type") or "thai_965"),
                "qty": float(body.get("qty") or 0),
                "avg_cost": float(body.get("avg_cost") or 0),
                "note": str(body.get("note") or "")[:120],
            })
            write_json(data_dir() / "vault.json", items)
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/vault/delete":
            items = read_json_safe(data_dir() / "vault.json", [])
            if not isinstance(items, list):
                items = []
            del_id = body.get("id")
            items = [e for e in items if e.get("id") != del_id]
            write_json(data_dir() / "vault.json", items)
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/dca/simulate":
            m_thb = float(body.get("monthly_thb") or 5000)
            mos = int(body.get("months") or 24)
            self.send_json(simulate_gold_dca(m_thb, mos))
            return

        if parsed.path == "/api/ai/analyze":
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            iv = str(body.get("interval") or "5m")
            q = str(body.get("question") or "")
            hist = body.get("history") if isinstance(body.get("history"), list) else None
            self.send_json(run_ai_gold_analyst(q, sym, iv, hist))
            return

        if parsed.path == "/api/member/profile":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            if "display_name" in body:
                cfg["display_name"] = str(body["display_name"])[:40]
            if "preferred_style" in body:
                cfg["preferred_style"] = str(body["preferred_style"])[:20]
            if body.get("gemini_api_key"):
                cfg["gemini_api_key"] = str(body["gemini_api_key"]).strip()
            write_json(data_dir() / "config.json", cfg)
            self.send_json(get_member_profile(user))
            return

        if parsed.path == "/api/member/change-password":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            auth_chk = authenticate_user(user, body.get("old_password", ""))
            if not auth_chk.get("ok"):
                self.send_json({"ok": False, "error": "รหัสผ่านเดิมไม่ถูกต้อง"}, status=400)
                return
            new_pw = str(body.get("new_password") or "")
            if len(new_pw) < 6:
                self.send_json({"ok": False, "error": "รหัสผ่านใหม่ต้องมีอย่างน้อย 6 ตัวอักษร"}, status=400)
                return
            users_path = GOLD_DIR / "users.json"
            users = read_json_safe(users_path, {}) or {}
            rec = users.get(user.lower())
            if rec:
                salt = secrets.token_hex(16)
                rec["salt"] = salt
                rec["password_hash"] = _hash_password(new_pw, salt)
                write_json(users_path, users)
            self.send_json({"ok": True, "message": "เปลี่ยนรหัสผ่านเรียบร้อยแล้ว"})
            return

        if parsed.path == "/api/member/recovery-regen":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            users_path = GOLD_DIR / "users.json"
            users = read_json_safe(users_path, {}) or {}
            rec = users.get(user.lower())
            if not rec:
                self.send_json({"ok": False, "error": "ไม่พบบัญชี"}, status=404)
                return
            new_code = f"SLOTH-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
            rec["recovery_hash"] = _sha256(new_code)
            write_json(users_path, users)
            self.send_json({"ok": True, "recovery_code": new_code})
            return

        if parsed.path == "/api/backtest":
            strat = str(body.get("strategy") or "ema_cross")
            sym = clean_symbol(body.get("symbol") or "BTC-USD")
            iv = str(body.get("interval") or "15m")
            rr = float(body.get("rr") or 2.0)
            self.send_json(run_strategy_backtest(strat, sym, iv, rr))
            return

        if parsed.path == "/api/member/restore":
            res = restore_user_backup(body)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        self.send_json({"error": "Not found"}, status=404)


def _run_smart_watcher_tick() -> None:
    users_root = GOLD_DIR / "users"
    if not users_root.exists():
        return
    # Collect user dirs that have at least one notification target & smart_alerts_enabled
    targets = []
    for udir in users_root.iterdir():
        if not udir.is_dir():
            continue
        cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
        if not cfg.get("smart_alerts_enabled", True):
            continue
        has_chan = bool(
            ((cfg.get("line_channel_token") or _get_shared_line_token()) and cfg.get("line_user_id"))
            or ((cfg.get("telegram_bot_token") or _get_shared_tg_token()) and cfg.get("telegram_chat_id"))
            or cfg.get("discord_webhook_url")
        )
        if has_chan:
            targets.append((udir, cfg))
    if not targets:
        return

    # Fetch shared market data once per tick
    clock = get_gold_session_clock()
    if clock.get("session_code") == "DEAD":
        pass  # Crypto trades 24/7

    cal = get_economic_calendar()
    sig_gc = get_action_signal("BTC-USD", "5m")
    quotes_cache = {}

    for udir, cfg in targets:
        token = ACTIVE_DATA_DIR.set(udir)
        try:
            state_path = udir / "notify_state.json"
            nstate = read_json_safe(state_path, {})
            if not isinstance(nstate, dict):
                nstate = {}
            now_ts = int(time.time())
            changed = False

            # 0. Demo Portfolio Auto SL/TP/Liq check
            dp_path = udir / "demo_portfolio.json"
            if dp_path.exists():
                dp_raw = read_json_safe(dp_path) or {}
                if isinstance(dp_raw, dict) and dp_raw.get("positions"):
                    dp_res = get_demo_portfolio()
                    for msg in (dp_res.get("auto_closed") or []):
                        send_external_notifications(f"⚡ Demo Portfolio Auto-Close: {msg}")

            # 1. Price Alerts (once per alert)
            alerts = read_json_safe(udir / "alerts.json", [])
            if isinstance(alerts, list) and alerts:
                newly_hit = []
                for a in alerts:
                    if a.get("triggered"):
                        continue
                    s = a.get("symbol", "BTC-USD")
                    if s not in quotes_cache:
                        quotes_cache[s] = fetch_quote_summary(s)
                    px = (quotes_cache[s] or {}).get("price")
                    if px is None:
                        continue
                    hit = (a["type"] in ("above", "target") and px >= float(a["value"])) or (
                        a["type"] in ("below", "stop") and px <= float(a["value"])
                    )
                    if hit:
                        a["triggered"] = True
                        a["hit_price"] = px
                        a["hit_bkk"] = datetime.now(BKK_TZ).strftime("%H:%M:%S")
                        newly_hit.append(a)
                if newly_hit:
                    write_json(udir / "alerts.json", alerts)
                    msg = "🎯 SLOTH Price Alert:\n" + "\n".join(f"- {a['note']} (ราคา {a['hit_price']})" for a in newly_hit)
                    send_external_notifications(msg)

            # 2. High-impact USD News warning (configurable 15/30/60 mins, once per event)
            alert_mins = int(cfg.get("news_alert_minutes") or 30)
            alerted_ev = set(nstate.get("alerted_events") or [])
            for ev in cal.get("events") or []:
                if ev.get("country") == "USD" and ev.get("impact") == "High" and 0 <= int(ev.get("diff_min", 999)) <= alert_mins:
                    ekey = f"{ev.get('title')}|{ev.get('time_bkk')}"
                    if ekey not in alerted_ev:
                        alerted_ev.add(ekey)
                        changed = True
                        send_external_notifications(
                            f"🚨 เตือนข่าวแรงใน {ev.get('diff_min')} นาที!\n{ev.get('title')} ({ev.get('time_bkk')})\nคาดการณ์: {ev.get('forecast')} | เดิม: {ev.get('previous')}"
                        )
            if changed:
                nstate["alerted_events"] = list(alerted_ev)[-30:]

            # 3. Session Breakout (London/NY only, once per cycle+direction)
            if clock.get("session_code") in ("LONDON", "OVERLAP", "NY"):
                entry = check_entry_signal("GC=F", setup="asia_breakout", interval="5m")
                if entry.get("status") == "TRIGGERED":
                    cycle = (entry.get("sessions") or {}).get("cycle_date_bkk", datetime.now(BKK_TZ).strftime("%Y-%m-%d"))
                    bkey = f"{cycle}_{entry.get('side')}"
                    if bkey != nstate.get("last_breakout_key"):
                        nstate["last_breakout_key"] = bkey
                        changed = True
                        send_external_notifications(
                            f"🚀 SLOTH Session Breakout (GC=F)\nฝั่ง: {entry.get('side', '').upper()} @ {entry.get('entry')}\n{entry.get('message')}"
                        )

            # 4. High-Conviction Signal / Direction Flip with 60-min Cooldown
            if sig_gc.get("ok") and sig_gc.get("action") in ("BUY", "SELL"):
                act = sig_gc["action"]
                last_act = nstate.get("last_signal_action")
                last_ts = int(nstate.get("last_signal_ts") or 0)
                if act != last_act or (now_ts - last_ts >= 3600):
                    nstate["last_signal_action"] = act
                    nstate["last_signal_ts"] = now_ts
                    changed = True
                    sug = sig_gc["suggested"]
                    send_external_notifications(
                        f"⚡ SLOTH สัญญาณฟันธง: {sig_gc['action_th']}\nราคา: {sig_gc['price']} | SL: {sug['stop']} | TP: {sug['target']}\nขนาดไม้แนะนำ: {sug['size_text']}"
                    )

            if changed:
                write_json(state_path, nstate)
        except Exception:
            pass
        finally:
            ACTIVE_DATA_DIR.reset(token)


_BRIEFING_SENT_DATES: set[str] = set()


def _check_daily_briefing_tick() -> None:
    now = datetime.now(BKK_TZ)
    hhmm = now.strftime("%H:%M")
    today = now.strftime("%Y-%m-%d")
    cfg = read_json_safe(GOLD_DIR / "config.json") or {}
    slots = []
    if cfg.get("briefing_morning_enabled"):
        slots.append(("Morning 08:30", str(cfg.get("briefing_morning_time") or "08:30")))
    if cfg.get("briefing_ny_enabled"):
        slots.append(("NY Open 19:00", str(cfg.get("briefing_ny_time") or "19:00")))
    for name, target_hm in slots:
        key = f"{today}:{name}"
        if hhmm == target_hm and key not in _BRIEFING_SENT_DATES:
            _BRIEFING_SENT_DATES.add(key)
            send_briefing_now(name)


def start_smart_watcher_thread() -> None:
    def _loop():
        time.sleep(15)
        while True:
            try:
                _run_smart_watcher_tick()
                _check_daily_briefing_tick()
            except Exception:
                pass
            time.sleep(60)

    t = threading.Thread(target=_loop, daemon=True, name="sloth-smart-watcher")
    t.start()


if __name__ == "__main__":
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    GOLD_DIR.mkdir(parents=True, exist_ok=True)
    start_smart_watcher_thread()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SLOTH Crypto Trader running at http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
