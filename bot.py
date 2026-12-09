import asyncio
import base64
import hashlib
import html
import io
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import string
import time
import urllib.parse
from collections import Counter
from datetime import datetime, timezone

import aiohttp
import dns.resolver
from aiogram import Bot, Dispatcher, F, BaseMiddleware
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from fpdf import FPDF

TOKEN = os.getenv("BOT_TOKEN", "").strip()
DB_PATH = os.getenv("DB_PATH", "cyber_suite.db").strip()
ADMIN_IDS = {int(x) for x in os.getenv("ADMIN_IDS", "").split(",") if x.strip().isdigit()}
ALLOWED_SCAN_TARGETS = {
    x.strip().lower()
    for x in os.getenv("ALLOWED_SCAN_TARGETS", "").split(",")
    if x.strip()
}
DB_RATE_LIMIT = os.getenv("DB_RATE_LIMIT", "1").strip() == "1"
ARABIC_FONT_PATH = os.getenv("ARABIC_FONT_PATH", "").strip()
REDIS_URL = os.getenv("REDIS_URL", "").strip()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("cyber_suite")


def _build_dispatcher() -> Dispatcher:
    if REDIS_URL:
        try:
            from aiogram.fsm.storage.redis import RedisStorage
            logger.info("Using Redis FSM storage")
            return Dispatcher(storage=RedisStorage.from_url(REDIS_URL))
        except Exception as e:
            logger.warning("Redis FSM unavailable (%s) — falling back to MemoryStorage", e)
    return Dispatcher()


dp = _build_dispatcher()
_last_action_time: dict[int, float] = {}


class UserAccessMiddleware(BaseMiddleware):
    async def __call__(self, handler, event, data):
        user = data.get("event_from_user") or getattr(event, "from_user", None)
        if user is not None:
            allowed = await asyncio.to_thread(_touch_user_sync, user.id)
            if not allowed:
                if isinstance(event, CallbackQuery):
                    await event.answer("⛔ تم تقييد وصولك إلى البوت.", show_alert=True)
                elif isinstance(event, Message):
                    await event.answer("⛔ تم تقييد وصولك إلى البوت.")
                return None
        return await handler(event, data)


dp.message.middleware(UserAccessMiddleware())
dp.callback_query.middleware(UserAccessMiddleware())

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 8080, 8443]
PORT_NAMES = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS",
    587: "Submission", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 5432: "PostgreSQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

PLATFORMS = {
    "Telegram": "https://t.me/{}",
    "GitHub": "https://github.com/{}",
    "Reddit": "https://www.reddit.com/user/{}/about.json",
    "Instagram": "https://www.instagram.com/{}/",
    "TikTok": "https://www.tiktok.com/@{}",
}

SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Frame-Options", "X-Content-Type-Options",
    "Referrer-Policy", "Permissions-Policy",
]

COMMON_WEAK_TOKENS = {
    "password", "passwd", "123456", "12345678", "123456789", "qwerty",
    "abc123", "admin", "letmein", "welcome", "iloveyou", "monkey", "dragon",
}

ACADEMY_LESSONS = [
    {
        "id": "lesson_hsts_301",
        "title": "1️⃣ الترويسة الأمنية HSTS",
        "body": (
            "تُجبر ترويسة <code>Strict-Transport-Security</code> المتصفح على الاتصال بالموقع عبر HTTPS فقط، "
            "مما يقلل مخاطر خفض البروتوكول (SSL Stripping) على الشبكات غير الموثوقة."
        ),
        "challenge": "تحدٍ سريع: ما الرمز المكون من 3 أرقام الذي يمثل إعادة التوجيه الدائمة؟ (أجب بـ /solve 301)",
        "answer": "301",
    },
    {
        "id": "lesson_b64_cybersec",
        "title": "2️⃣ فك الترميز والتحليل (Base64)",
        "body": (
            "يُستخدم Base64 لتمثيل البيانات الثنائية كنص ASCII ولا يُعد تشفيرًا سريًا. "
            "كثيرًا ما تُخفى السلاسل النصية أو الحمولات داخله."
        ),
        "challenge": "تحدٍ سريع: فك ترميز النص التالي <code>Q3liZXJTZWM=</code> وأرسل الناتج عبر: /solve الكلمة",
        "answer": "CyberSec",
    },
    {
        "id": "lesson_dmarc_reject",
        "title": "3️⃣ حماية البريد الإلكتروني (DMARC)",
        "body": (
            "يربط سجل DMARC بين SPF وDKIM ويحدد كيفية تعامل الخوادم المستقبلة مع الرسائل المزيفة "
            "(المراقبة p=none، الحجر p=quarantine، أو الرفض p=reject)."
        ),
        "challenge": "تحدٍ سريع: ما السياسة الأقوى لمنع انتحال البريد في DMARC؟ (أجب بـ /solve reject)",
        "answer": "reject",
    },
]


class ToolStates(StatesGroup):
    waiting_ip = State()
    waiting_threat = State()
    waiting_cve = State()
    waiting_websec = State()
    waiting_ddos_test = State()
    waiting_subnet = State()
    waiting_url = State()
    waiting_username = State()
    waiting_ports = State()
    waiting_dns = State()
    waiting_mail = State()
    waiting_pass = State()
    waiting_hash = State()
    waiting_codec = State()
    waiting_admin_ban = State()
    waiting_admin_broadcast = State()


# ============================================================
# PinnedResolver: يمنع DNS Rebinding عبر تثبيت IP لكل اسم نطاق
# ============================================================
class PinnedResolver(aiohttp.abc.AbstractResolver):
    def __init__(self, mapping: dict[str, list[str]]):
        self._mapping = mapping

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_UNSPEC) -> list[dict]:
        ips = self._mapping.get(host)
        if not ips:
            raise OSError(f"Host {host!r} was not resolved and pinned before connection")
        results: list[dict] = []
        for ip in ips:
            ip_obj = ipaddress.ip_address(ip)
            if not ip_obj.is_global:
                raise OSError("Resolver refused a non-public address")
            ip_family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
            if family not in (socket.AF_UNSPEC, ip_family):
                continue
            results.append({
                "hostname": host, "host": str(ip_obj), "port": port,
                "family": ip_family, "proto": 0, "flags": 0,
            })
        if not results:
            raise OSError("No pinned address matches the requested address family")
        return results

    async def close(self) -> None:
        pass


# ============================================================
# قاعدة البيانات
# ============================================================
def _init_db_sync() -> None:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, is_banned INTEGER DEFAULT 0, points INTEGER DEFAULT 0)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            tool TEXT NOT NULL, target TEXT NOT NULL, summary TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS solved_challenges (
            user_id INTEGER NOT NULL, challenge_id TEXT NOT NULL,
            solved_at TEXT NOT NULL, PRIMARY KEY (user_id, challenge_id))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS rate_limits (
            user_id INTEGER PRIMARY KEY, last_ts REAL NOT NULL)""")


def _touch_user_sync(user_id: int) -> bool:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        row = conn.execute("SELECT is_banned FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if row and row[0] == 1 and user_id not in ADMIN_IDS:
            return False
        conn.execute(
            """INSERT INTO users (user_id, first_seen, last_seen, is_banned, points)
               VALUES (?, ?, ?, 0, 0)
               ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen""",
            (user_id, now, now),
        )
    return True


def _record_action_sync(user_id: int, tool: str, target: str, summary: str) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            "INSERT INTO logs (user_id, tool, target, summary, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, tool[:40], target[:80], summary[:300], now),
        )
        conn.execute(
            """DELETE FROM logs WHERE user_id = ?
               AND id NOT IN (SELECT id FROM logs WHERE user_id = ? ORDER BY id DESC LIMIT 100)""",
            (user_id, user_id),
        )


def _get_user_logs_sync(user_id: int, limit: int = 10) -> list[tuple[str, str, str, str]]:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        return conn.execute(
            "SELECT tool, target, summary, created_at FROM logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()


def _get_user_points_sync(user_id: int) -> int:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        row = conn.execute("SELECT points FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return int(row[0]) if row else 0


def _solve_challenge_sync(user_id: int, answer: str) -> tuple[str, int]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    matched = next((l for l in ACADEMY_LESSONS if answer.lower() == l["answer"].lower()), None)
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """INSERT INTO users (user_id, first_seen, last_seen, is_banned, points)
               VALUES (?, ?, ?, 0, 0)
               ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen""",
            (user_id, now, now),
        )
        if not matched:
            pts = conn.execute("SELECT points FROM users WHERE user_id = ?", (user_id,)).fetchone()[0]
            return "wrong", int(pts)
        already = conn.execute(
            "SELECT 1 FROM solved_challenges WHERE user_id = ? AND challenge_id = ?",
            (user_id, matched["id"]),
        ).fetchone()
        if already:
            pts = conn.execute("SELECT points FROM users WHERE user_id = ?", (user_id,)).fetchone()[0]
            return "already_solved", int(pts)
        conn.execute(
            "INSERT INTO solved_challenges (user_id, challenge_id, solved_at) VALUES (?, ?, ?)",
            (user_id, matched["id"], now),
        )
        conn.execute("UPDATE users SET points = points + 10 WHERE user_id = ?", (user_id,))
        pts = conn.execute("SELECT points FROM users WHERE user_id = ?", (user_id,)).fetchone()[0]
        return "awarded", int(pts)


def _admin_stats_sync() -> tuple[int, int, int, int]:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        u_total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        u_banned = conn.execute("SELECT COUNT(*) FROM users WHERE is_banned = 1").fetchone()[0]
        l_total = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        challenges = conn.execute("SELECT COUNT(*) FROM solved_challenges").fetchone()[0]
    return int(u_total), int(u_banned), int(l_total), int(challenges)


def _toggle_ban_sync(uid: int) -> str:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        row = conn.execute("SELECT is_banned FROM users WHERE user_id = ?", (uid,)).fetchone()
        if not row:
            return "not_found"
        new_state = 0 if row[0] == 1 else 1
        conn.execute("UPDATE users SET is_banned = ? WHERE user_id = ?", (new_state, uid))
        return "banned" if new_state == 1 else "unbanned"


def _active_users_sync() -> list[int]:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        return [int(r[0]) for r in conn.execute(
            "SELECT user_id FROM users WHERE is_banned = 0").fetchall()]


def _db_rate_ok_sync(user_id: int, cooldown: float) -> bool:
    now = time.time()
    with sqlite3.connect(DB_PATH, timeout=10, isolation_level=None) as conn:
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT last_ts FROM rate_limits WHERE user_id = ?", (user_id,)
            ).fetchone()
            if row and (now - float(row[0])) < cooldown:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                """INSERT INTO rate_limits (user_id, last_ts) VALUES (?, ?)
                   ON CONFLICT(user_id) DO UPDATE SET last_ts = excluded.last_ts""",
                (user_id, now),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            conn.execute("ROLLBACK")
            raise


def _db_healthcheck_sync() -> tuple[bool, float]:
    t0 = time.monotonic()
    try:
        with sqlite3.connect(DB_PATH, timeout=5) as conn:
            conn.execute("SELECT 1").fetchone()
        return True, round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return False, 0.0


async def allow_request(user_id: int, cooldown: float = 1.5) -> bool:
    if DB_RATE_LIMIT:
        return await asyncio.to_thread(_db_rate_ok_sync, user_id, cooldown)

    now = time.monotonic()
    stale = [k for k, v in _last_action_time.items() if now - v > 300.0]
    for key in stale:
        del _last_action_time[key]
    previous = _last_action_time.get(user_id, 0.0)
    if now - previous < cooldown:
        return False
    _last_action_time[user_id] = now
    return True


def esc(val: object) -> str:
    return html.escape(str(val), quote=True)


# ============================================================
# Retry helper
# ============================================================
async def _fetch_json_with_retry(
    session: aiohttp.ClientSession, url: str, *, params: dict | None = None,
    retries: int = 2, backoff: float = 0.5,
) -> dict:
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            async with session.get(url, params=params) as resp:
                if resp.status >= 500:
                    raise aiohttp.ClientResponseError(
                        resp.request_info, resp.history, status=resp.status, message=f"HTTP {resp.status}"
                    )
                if resp.status >= 400:
                    resp.raise_for_status()
                body = await resp.content.read(1_000_001)
                if len(body) > 1_000_000:
                    raise ValueError("استجابة الخدمة أكبر من الحد المسموح.")
                return json.loads(body.decode("utf-8", errors="strict"))
        except Exception as e:
            last_err = e
            if attempt < retries:
                await asyncio.sleep(backoff * (2 ** attempt))
    raise last_err if last_err else RuntimeError("فشل الاتصال بعدة محاولات")


def main_menu(user_id: int = 0) -> InlineKeyboardMarkup:
    rows = [
        [InlineKeyboardButton(text="🛡️ Threat Intel", callback_data="act_threat"),
         InlineKeyboardButton(text="🧬 CVE Center", callback_data="act_cve")],
        [InlineKeyboardButton(text="🌐 Web Security", callback_data="act_websec"),
         InlineKeyboardButton(text="⚡ اختبار تحمّل محدود", callback_data="act_ddos")],
        [InlineKeyboardButton(text="🌍 فحص IP", callback_data="act_ip"),
         InlineKeyboardButton(text="🔌 فحص منافذ TCP", callback_data="act_ports")],
        [InlineKeyboardButton(text="🔎 سجلات DNS", callback_data="act_dns"),
         InlineKeyboardButton(text="📧 SPF / DMARC", callback_data="act_mail")],
        [InlineKeyboardButton(text="🔗 تتبع رابط", callback_data="act_url"),
         InlineKeyboardButton(text="📐 حاسبة CIDR", callback_data="act_subnet")],
        [InlineKeyboardButton(text="👤 فحص توفر يوزر", callback_data="act_user"),
         InlineKeyboardButton(text="🧩 ترميز / JWT", callback_data="act_codec")],
        [InlineKeyboardButton(text="🔑 توليد كلمة مرور", callback_data="act_genpass"),
         InlineKeyboardButton(text="📏 قوة كلمة المرور", callback_data="act_pass")],
        [InlineKeyboardButton(text="#️⃣ Hash وتحليل", callback_data="act_hash"),
         InlineKeyboardButton(text="🎓 Cyber Academy", callback_data="act_academy")],
        [InlineKeyboardButton(text="📄 Reports (PDF/JSON)", callback_data="act_reports"),
         InlineKeyboardButton(text="🖥️ Server Monitor", callback_data="act_monitor")],
    ]
    if user_id in ADMIN_IDS:
        rows.append([InlineKeyboardButton(text="👑 Admin Center", callback_data="act_admin")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def require_allowed_scan_target(host: str) -> str:
    if not ALLOWED_SCAN_TARGETS:
        raise ValueError("الفحص النشط معطّل: يجب ضبط ALLOWED_SCAN_TARGETS.")
    canonical = clean_host(host)
    allowed = set()
    for item in ALLOWED_SCAN_TARGETS:
        try:
            allowed.add(clean_host(item))
        except ValueError:
            logger.warning("Ignoring invalid ALLOWED_SCAN_TARGETS entry: %r", item)
    if canonical not in allowed:
        raise ValueError("الهدف غير موجود في قائمة ALLOWED_SCAN_TARGETS.")
    return canonical


def clean_host(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        parsed = urllib.parse.urlsplit(val)
        val = parsed.hostname or ""
    else:
        if val.startswith("[") and "]" in val:
            val = val[1:val.index("]")]
        else:
            try:
                ipaddress.ip_address(val)
            except ValueError:
                if val.count(":") == 1:
                    val = val.split(":", 1)[0]

    val = val.rstrip(".")
    if not val or len(val) > 253:
        raise ValueError("صيغة النطاق أو العنوان غير صحيحة.")

    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        if re.fullmatch(r"[\d.]+", val):
            raise ValueError("عنوان IPv4 غير صالح.")

    if not re.fullmatch(r"[a-z0-9.-]+", val) or ".." in val or val.startswith(".") or val.endswith("."):
        raise ValueError("صيغة النطاق غير صحيحة.")
    return val


async def resolve_validated_ips(host: str) -> list[str]:
    try:
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise ValueError("تم رفض عنوان خاص أو داخلي أو غير عام.")
        return [str(ip_obj)]
    except ValueError as err:
        if "تم رفض" in str(err):
            raise

    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    validated: list[str] = []
    for item in infos:
        addr_str = item[4][0]
        ip_obj = ipaddress.ip_address(addr_str)
        if not ip_obj.is_global:
            raise ValueError("تم رفض نطاق يشير إلى عنوان داخلي أو غير عام.")
        if addr_str not in validated:
            validated.append(addr_str)
    if not validated:
        raise ValueError("تعذّر حل اسم النطاق إلى عنوان عام.")
    return validated


async def ensure_public_ip(host: str) -> str:
    ips = await resolve_validated_ips(host)
    return ips[0]


@dp.message(CommandStart())
async def cmd_start(message: Message, state: FSMContext) -> None:
    allowed = await asyncio.to_thread(_touch_user_sync, message.from_user.id)
    if not allowed:
        await message.answer("⛔ تم تقييد وصولك إلى البوت.")
        return
    await state.clear()
    await message.answer(
        "🛡️ <b>CyberSec & Defense Suite</b>\n\n"
        "منظومة متكاملة للاستخبارات الأمنية، فحص الثغرات، حماية المواقع، ومراقبة الخوادم.\n"
        "اختر قسمًا من القائمة أو أرسل /cancel لإلغاء الوضع الحالي.\n\n"
        "<i>تنويه: جميع الفحوصات النشطة واختبارات التحمّل المحدودة مخصصة للأنظمة المصرح بها فقط.</i>",
        reply_markup=main_menu(message.from_user.id), parse_mode="HTML",
    )


@dp.message(Command("cancel"))
async def cmd_cancel(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer("✅ تم إلغاء العملية الحالية.", reply_markup=main_menu(message.from_user.id))


@dp.callback_query(F.data == "act_threat")
async def cb_threat(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_threat)
    await callback.message.answer("🛡️ <b>Threat Intelligence</b>\nأرسل IP أو نطاقًا:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_cve")
async def cb_cve(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_cve)
    await callback.message.answer("🧬 أرسل معرّف CVE (مثال: <code>CVE-2024-3094</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_websec")
async def cb_websec(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_websec)
    await callback.message.answer("🌐 أرسل اسم النطاق لفحص TLS والترويسات:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_ddos")
async def cb_ddos(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ddos_test)
    await callback.message.answer(
        "⚡ <b>اختبار تحمّل محدود</b>\nأرسل رابط موقعك المصرح به (15 طلبًا كحد أقصى):",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_ip")
async def cb_ip(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ip)
    await callback.message.answer("🌍 أرسل عنوان IP:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_ports")
async def cb_ports(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ports)
    note = ""
    if ALLOWED_SCAN_TARGETS:
        note = f"\nالأهداف المسموحة: <code>{esc(', '.join(sorted(ALLOWED_SCAN_TARGETS)))}</code>"
    await callback.message.answer(f"🔌 أرسل نطاقًا/IP عامًا لفحص المنافذ:{note}", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_dns")
async def cb_dns(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_dns)
    await callback.message.answer("🔎 أرسل اسم النطاق:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_mail")
async def cb_mail(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_mail)
    await callback.message.answer("📧 أرسل اسم النطاق لفحص SPF/DMARC/MX:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_url")
async def cb_url(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_url)
    await callback.message.answer("🔗 أرسل رابطًا لتتبع التحويلات:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_subnet")
async def cb_subnet(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_subnet)
    await callback.message.answer("📐 أرسل شبكة CIDR (مثال: <code>192.168.1.0/24</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_user")
async def cb_user(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_username)
    await callback.message.answer("👤 أرسل اليوزر:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_codec")
async def cb_codec(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_codec)
    await callback.message.answer("🧩 أرسل نصًا أو Base64 أو Hex أو JWT:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_genpass")
async def cb_genpass(callback: CallbackQuery) -> None:
    if not await asyncio.to_thread(_touch_user_sync, callback.from_user.id):
        await callback.answer("⛔ تم تقييد وصولك.", show_alert=True)
        return
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+="
    pwd = "".join(secrets.choice(alphabet) for _ in range(20))
    await asyncio.to_thread(_record_action_sync, callback.from_user.id, "Password Gen", "20 chars", "Generated password")
    await callback.message.answer(
        f"🔑 <b>كلمة مرور قوية:</b>\n<code>{pwd}</code>",
        parse_mode="HTML", reply_markup=main_menu(callback.from_user.id),
    )
    await callback.answer()


@dp.callback_query(F.data == "act_pass")
async def cb_pass(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_pass)
    await callback.message.answer("📏 أرسل كلمة مرور <b>تجريبية</b> فقط:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_hash")
async def cb_hash(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_hash)
    await callback.message.answer("#️⃣ أرسل نصًا أو Hash:", parse_mode="HTML")
    await callback.answer()


async def run_threat_intel(raw_target: str) -> str:
    target = raw_target.strip()
    domain: str | None = None
    try:
        ip_obj = ipaddress.ip_address(target)
        ip_str = str(ip_obj)
    except ValueError:
        domain = clean_host(target)
        ip_str = await ensure_public_ip(domain)
        ip_obj = ipaddress.ip_address(ip_str)

    if not ip_obj.is_global:
        return f"🏠 <b>عنوان خاص/محلي:</b> <code>{esc(ip_str)}</code> (غير متداول عامًا)."

    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        data = await _fetch_json_with_retry(session, f"https://ipwho.is/{ip_str}")

    conn = data.get("connection") or {}
    sec = data.get("security") or {}
    risk_signals: list[str] = []
    if sec.get("tor"):
        risk_signals.append("Tor Exit Node 🔴")
    if sec.get("proxy"):
        risk_signals.append("Public Proxy 🟠")
    if sec.get("vpn"):
        risk_signals.append("VPN Node 🟡")
    if sec.get("hosting"):
        risk_signals.append("Hosting/Cloud ASN 🔵")

    dnsbl_status = "تعذّر الفحص ⚠️"
    if ip_obj.version == 4:
        rev_ip = ".".join(reversed(ip_str.split(".")))
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.5
        resolver.lifetime = 2.5
        try:
            await asyncio.to_thread(resolver.resolve, f"{rev_ip}.zen.spamhaus.org", "A")
            dnsbl_status = "مدرج في Spamhaus 🔴"
            risk_signals.append("DNSBL Listed 🔴")
        except dns.resolver.NXDOMAIN:
            dnsbl_status = "نظيف (غير مدرج) ✅"
        except Exception:
            dnsbl_status = "تعذّر الفحص (غير مؤكد) ⚠️"
    else:
        dnsbl_status = "غير مدعوم لـ IPv6 ℹ️"

    if any("Listed" in s or "Tor" in s for s in risk_signals):
        verdict = "مرتفع الانتباه 🔴"
    elif risk_signals:
        verdict = "متوسط / يتطلب مراجعة 🟠"
    elif "تعذّر الفحص" in dnsbl_status:
        verdict = "غير مكتمل ⚠️"
    else:
        verdict = "نظيف مبدئيًا 🟢"

    header = f"<code>{esc(domain)}</code> → <code>{esc(ip_str)}</code>" if domain else f"<code>{esc(ip_str)}</code>"
    return (
        f"🛡️ <b>Threat Intelligence Report</b>\n"
        f"• <b>الهدف:</b> {header}\n"
        f"• <b>الدولة / المزود:</b> {esc(data.get('country') or '—')} | {esc(conn.get('isp') or '—')}\n"
        f"• <b>ASN:</b> <code>{esc(conn.get('asn') or '—')}</code>\n"
        f"• <b>DNSBL:</b> {dnsbl_status}\n"
        f"• <b>مؤشرات:</b> {', '.join(risk_signals) if risk_signals else 'لا توجد'}\n"
        f"• <b>التقييم:</b> <b>{verdict}</b>"
    )


async def lookup_cve_details(raw_cve: str) -> str:
    cve_id = raw_cve.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        raise ValueError("صيغة CVE غير صحيحة. مثال: CVE-2024-3094")

    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        try:
            data = await _fetch_json_with_retry(
                session, "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve_id},
            )
        except Exception:
            return "⚠️ تعذّر الاتصال بقاعدة NVD حاليًا. حاول لاحقًا."

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return f"❌ لم يتم العثور على <code>{esc(cve_id)}</code>."

    cve_obj = vulns[0]["cve"]
    published = (cve_obj.get("published") or "")[:10]
    desc = next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "لا يوجد وصف.")

    metrics = cve_obj.get("metrics", {})
    cvss_text, vector_text = "غير مقيم", ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            cv = metrics[key][0].get("cvssData", {})
            cvss_text = f"<code>{cv.get('baseScore', '?')}</code> ({esc(cv.get('baseSeverity', ''))})"
            vector_text = cv.get("vectorString", "")
            break

    refs = [r.get("url") for r in cve_obj.get("references", [])[:2] if r.get("url")]
    ref_lines = "\n".join(f"  • <code>{esc(u[:100])}</code>" for u in refs) if refs else "  • لا توجد مراجع"

    return (
        f"🧬 <b>CVE: {esc(cve_id)}</b>\n"
        f"• <b>النشر:</b> <code>{esc(published)}</code>\n"
        f"• <b>CVSS:</b> {cvss_text}\n"
        + (f"• <b>Vector:</b> <code>{esc(vector_text)}</code>\n" if vector_text else "")
        + f"\n<b>الوصف:</b>\n{esc(desc[:1400])}\n\n<b>مراجع:</b>\n{ref_lines}"
    )


async def _fetch_pinned_url(
    url: str, max_redirects: int = 5, timeout_total: float = 8.0,
) -> tuple[int, dict[str, str], str, str]:
    mapping: dict[str, list[str]] = {}
    current = url
    timeout = aiohttp.ClientTimeout(total=timeout_total)
    connector = aiohttp.TCPConnector(resolver=PinnedResolver(mapping), use_dns_cache=False)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        for _ in range(max_redirects + 1):
            parts = urllib.parse.urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("الرابط يجب أن يستخدم HTTP أو HTTPS.")
            if parts.username or parts.password:
                raise ValueError("الروابط التي تحتوي على بيانات دخول مرفوضة.")

            host = parts.hostname
            ips = await resolve_validated_ips(host)
            mapping[host] = ips

            async with session.get(
                current,
                headers={"User-Agent": "CyberSecSuite/1.2"},
                allow_redirects=False,
            ) as resp:
                status = resp.status
                hdrs = dict(resp.headers)
                location = resp.headers.get("Location")

            if status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue
            return status, hdrs, current, ips[0]

    raise ValueError("تجاوز الحد الأقصى لعدد التحويلات الآمنة.")


def inspect_tls_sync(connect_host: str, server_name: str) -> str:
    ctx = ssl.create_default_context()
    with socket.create_connection((connect_host, 443), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
            cert = ssock.getpeercert()
            proto = ssock.version()
    exp_dt = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (exp_dt - datetime.now(timezone.utc)).days
    issuer_map = dict(x[0] for x in cert.get("issuer", []))
    issuer = issuer_map.get("organizationName") or issuer_map.get("commonName") or "غير محدد"
    return (
        f"• <b>TLS:</b> <code>{esc(proto)}</code>\n"
        f"• <b>الإصدار:</b> {esc(issuer)}\n"
        f"• <b>الانتهاء:</b> <code>{exp_dt.date()}</code> (متبقي {days_left} يوم)"
    )


async def run_web_security_audit(raw_domain: str) -> str:
    domain = clean_host(raw_domain)
    ips = await resolve_validated_ips(domain)
    pinned_ip = ips[0]

    lines = [f"🌐 <b>Web Security Audit:</b> <code>{esc(domain)}</code> (<code>{esc(pinned_ip)}</code>)\n"]
    try:
        lines.append(await asyncio.to_thread(inspect_tls_sync, pinned_ip, domain))
    except Exception:
        lines.append("• <b>SSL:</b> تعذّر الفحص على المنفذ 443 ❌")

    try:
        status, hdrs, _, _ = await _fetch_pinned_url(f"https://{domain}")
        lines.append(f"• <b>الاستجابة:</b> <code>{status}</code>")
        normalized_headers = {str(k).lower(): str(v) for k, v in hdrs.items()}
        server_header = normalized_headers.get("server", "غير معلن")
        lines.append(f"• <b>Server:</b> <code>{esc(server_header[:60])}</code>")
        lines.append("\\n<b>ترويسات الحماية:</b>")
        present = sum(1 for h in SECURITY_HEADERS if h.lower() in normalized_headers)
        for h in SECURITY_HEADERS:
            lines.append(f"  {'✅' if h.lower() in normalized_headers else '❌'} <code>{h}</code>")
        lines.append(f"• <b>نسبة الاكتمال:</b> <code>{round(present / len(SECURITY_HEADERS) * 100)}%</code>")
    except Exception as e:
        logger.debug("Headers fetch failed: %s", e)
        lines.append("\n⚠️ تعذّر قراءة الترويسات عبر HTTPS.")

    robots_ok = sec_txt_ok = "❌"
    try:
        st1, _, _, _ = await _fetch_pinned_url(f"https://{domain}/robots.txt", max_redirects=3)
        if st1 == 200:
            robots_ok = "✅"
    except Exception:
        pass
    try:
        st2, _, _, _ = await _fetch_pinned_url(f"https://{domain}/.well-known/security.txt", max_redirects=3)
        if st2 == 200:
            sec_txt_ok = "✅"
    except Exception:
        pass

    lines.append(
        f"\n<b>ملفات المعيار:</b>\n  {robots_ok} <code>/robots.txt</code> | {sec_txt_ok} <code>/.well-known/security.txt</code>"
    )
    return "\n".join(lines)


async def run_ddos_defense_check(raw_url: str) -> str:
    target = raw_url.strip()
    if not re.match(r"^https?://", target, flags=re.I):
        target = "https://" + target

    parts = urllib.parse.urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("أدخل رابط HTTP أو HTTPS صحيحًا.")
    if parts.username or parts.password:
        raise ValueError("الروابط التي تحتوي على بيانات دخول مرفوضة.")

    host = require_allowed_scan_target(parts.hostname)
    if parts.port not in (None, 80, 443):
        raise ValueError("اختبار التحمل يسمح فقط بالمنافذ القياسية 80 و443.")
    ips = await resolve_validated_ips(host)
    pinned_ip = ips[0]

    latencies: list[float] = []
    status_counts: Counter[int] = Counter()
    auto_stopped_reason = ""
    waf_detected = "غير ظاهر"

    timeout = aiohttp.ClientTimeout(total=5)
    mapping = {host: ips}
    connector = aiohttp.TCPConnector(resolver=PinnedResolver(mapping), use_dns_cache=False)

    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        for _batch in range(3):
            if auto_stopped_reason:
                break

            async def single_probe() -> tuple[int, float, dict]:
                t0 = asyncio.get_running_loop().time()
                try:
                    async with session.get(
                        target,
                        headers={"User-Agent": "LimitedResilienceCheck/1.0"},
                        allow_redirects=False,
                    ) as r:
                        ms = (asyncio.get_running_loop().time() - t0) * 1000
                        return r.status, round(ms, 1), dict(r.headers)
                except Exception:
                    return 0, 0.0, {}

            batch_res = await asyncio.gather(*(single_probe() for _ in range(5)))
            for code, ms, hdrs in batch_res:
                status_counts[code] += 1
                if ms > 0:
                    latencies.append(ms)
                low = {k.lower(): v for k, v in hdrs.items()}
                if "cf-ray" in low or "cloudflare" in low.get("server", "").lower():
                    waf_detected = "Cloudflare WAF / Rate-Limiter"
                elif "x-amz-cf-id" in low:
                    waf_detected = "AWS CloudFront"
                elif "akamai" in low.get("server", "").lower():
                    waf_detected = "Akamai Edge"

            if status_counts[429] > 0 or status_counts[403] >= 2:
                auto_stopped_reason = "إيقاف تلقائي: رصد 429/403 🛡️"
            elif status_counts[503] >= 2 or status_counts[0] >= 3:
                auto_stopped_reason = "إيقاف تلقائي: ارتفاع الكمون/عدم استجابة ⚠️"
            elif latencies and (sum(latencies) / len(latencies)) > 2500:
                auto_stopped_reason = "إيقاف تلقائي: تجاوز متوسط الاستجابة 2500ms ⏱️"

            await asyncio.sleep(0.5)

    total_sent = sum(status_counts.values())
    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    max_ms = max(latencies) if latencies else 0.0
    codes_str = ", ".join(f"{k if k else 'Timeout'}: {v}" for k, v in status_counts.items())

    return (
        f"⚡ <b>تقرير اختبار تحمّل محدود</b>\n"
        f"• <b>الهدف:</b> <code>{esc(target[:100])}</code>\n"
        f"• <b>IP المثبّت:</b> <code>{esc(pinned_ip)}</code>\n"
        f"• <b>الطلبات:</b> {total_sent} / 15\n"
        f"• <b>الحماية المكتشفة:</b> {esc(waf_detected)}\n"
        f"• <b>توزيع الاستجابات:</b> <code>{esc(codes_str)}</code>\n"
        f"• <b>متوسط / أقصى استجابة:</b> <code>{avg_ms} ms</code> / <code>{max_ms} ms</code>\n"
        f"• <b>الإيقاف التلقائي:</b> {auto_stopped_reason or 'اكتمل بنجاح ✅'}"
    )


async def get_server_metrics() -> str:
    disk = shutil.disk_usage("/")
    disk_used_gb = disk.used / (1024**3)
    disk_total_gb = disk.total / (1024**3)
    disk_pct = round((disk.used / disk.total) * 100, 1)

    try:
        load1, load5, load15 = os.getloadavg()
        cpu_text = f"Load: <code>{load1:.2f}/{load5:.2f}/{load15:.2f}</code> ({os.cpu_count() or 1} Cores)"
    except Exception:
        cpu_text = "غير متاح"

    ram_text = "غير متاح"
    if os.path.exists("/proc/meminfo"):
        try:
            mem: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split(":")
                    if len(parts) == 2:
                        mem[parts[0]] = int(parts[1].strip().split()[0])
            total_mb = mem.get("MemTotal", 0) / 1024
            avail_mb = mem.get("MemAvailable", 0) / 1024
            used_mb = max(total_mb - avail_mb, 0)
            pct = round((used_mb / total_mb) * 100, 1) if total_mb else 0
            ram_text = f"<code>{used_mb:.0f} MB / {total_mb:.0f} MB</code> ({pct}%)"
        except Exception:
            pass

    uptime_text = "غير متاح"
    if os.path.exists("/proc/uptime"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as f:
                secs = int(float(f.read().split()[0]))
            hrs, rem = divmod(secs, 3600)
            mins, _ = divmod(rem, 60)
            uptime_text = f"{hrs} ساعة و {mins} دقيقة"
        except Exception:
            pass

    db_ok, db_ms = await asyncio.to_thread(_db_healthcheck_sync)
    db_status = f"سليم ✅ ({db_ms} ms)" if db_ok else "خطأ ❌"

    net_status = "تعذّر الوصول ⚠️"
    try:
        t = time.monotonic()
        timeout = aiohttp.ClientTimeout(total=5)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            async with s.head("https://api.telegram.org", allow_redirects=False) as r:
                net_status = f"متصل ✅ (HTTP {r.status} — {round((time.monotonic() - t) * 1000, 1)} ms)"
    except Exception:
        pass

    return (
        f"🖥️ <b>Server Health Monitor</b>\n\n"
        f"• <b>قاعدة البيانات:</b> {db_status}\n"
        f"• <b>الشبكة الخارجية:</b> {net_status}\n"
        f"• <b>CPU:</b> {cpu_text}\n"
        f"• <b>RAM:</b> {ram_text}\n"
        f"• <b>Disk /:</b> <code>{disk_used_gb:.2f}/{disk_total_gb:.2f} GB</code> ({disk_pct}%)\n"
        f"• <b>Uptime:</b> {uptime_text}"
    )


@dp.callback_query(F.data == "act_monitor")
async def cb_monitor(callback: CallbackQuery) -> None:
    metrics = await get_server_metrics()
    await callback.message.answer(metrics, parse_mode="HTML", reply_markup=main_menu(callback.from_user.id))
    await callback.answer()


@dp.callback_query(F.data == "act_reports")
async def cb_reports(callback: CallbackQuery) -> None:
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="📑 PDF", callback_data="rep_pdf"),
         InlineKeyboardButton(text="🗂️ JSON", callback_data="rep_json")],
        [InlineKeyboardButton(text="📜 السجل النصي", callback_data="rep_text")],
    ])
    await callback.message.answer("📄 <b>مركز التقارير</b>", parse_mode="HTML", reply_markup=kb)
    await callback.answer()


@dp.callback_query(F.data == "rep_text")
async def cb_rep_text(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 10)
    body = "📜 لا توجد عمليات." if not rows else (
        "📜 <b>آخر 10 عمليات:</b>\n\n" + "\n".join(
            f"• <b>{esc(tool)}</b> (<code>{esc(t)}</code>) — <i>{esc(ts)}</i>"
            for tool, t, _, ts in rows
        )
    )
    await callback.message.answer(body, parse_mode="HTML", reply_markup=main_menu(callback.from_user.id))
    await callback.answer()


@dp.callback_query(F.data == "rep_json")
async def cb_rep_json(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 100)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "user_id": callback.from_user.id,
        "total_records": len(rows),
        "records": [{"tool": t, "target": tg, "summary": s, "timestamp_utc": ts}
                    for t, tg, s, ts in rows],
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    doc = BufferedInputFile(raw, filename=f"security_report_{callback.from_user.id}.json")
    await callback.message.answer_document(doc, caption="🗂️ تقرير JSON.")
    await callback.answer()


def _find_arabic_font() -> str | None:
    for path in [
        ARABIC_FONT_PATH,
        "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]:
        if path and os.path.exists(path):
            return path
    return None


def _pdf_text(value: str) -> str:
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        return get_display(arabic_reshaper.reshape(value))
    except ImportError:
        return value


def build_pdf_bytes(user_id: int, rows: list[tuple[str, str, str, str]]) -> bytes:
    pdf = FPDF()
    pdf.add_page()
    font_path = _find_arabic_font()
    if font_path:
        pdf.add_font("CustomFont", "", font_path)
        pdf.set_font("CustomFont", "", 14)
    else:
        pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 10, _pdf_text("CyberSec & Defense Suite - Audit Report"))
    pdf.ln(12)

    if font_path:
        pdf.set_font("CustomFont", "", 10)
    else:
        pdf.set_font("Helvetica", "", 10)

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    pdf.cell(0, 8, _pdf_text(f"User ID: {user_id} | UTC: {stamp}"))
    pdf.ln(12)

    if not rows:
        pdf.cell(0, 10, "No recorded operations found.")
        pdf.ln(10)
    else:
        for idx, (tool, target, summary, ts) in enumerate(rows, start=1):
            clean = re.sub(r"<[^>]+>", "", summary).replace("\n", " ")[:160]
            if font_path:
                l1, l2 = f"{idx}. [{ts}] {tool} -> {target}", f"   {clean}"
            else:
                l1 = f"{idx}. [{ts}] {tool} -> {target}".encode("latin-1", "replace").decode("latin-1")
                l2 = f"   {clean}".encode("latin-1", "replace").decode("latin-1")
            pdf.multi_cell(0, 6, _pdf_text(l1))
            pdf.multi_cell(0, 6, _pdf_text(l2))
            pdf.ln(2)

    buf = io.BytesIO()
    pdf.output(buf)
    return buf.getvalue()


@dp.callback_query(F.data == "rep_pdf")
async def cb_rep_pdf(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 50)
    pdf_bytes = await asyncio.to_thread(build_pdf_bytes, callback.from_user.id, rows)
    doc = BufferedInputFile(pdf_bytes, filename=f"security_report_{callback.from_user.id}.pdf")
    await callback.message.answer_document(doc, caption="📑 تقرير PDF.")
    await callback.answer()


@dp.callback_query(F.data == "act_academy")
async def cb_academy(callback: CallbackQuery) -> None:
    if not await allow_request(callback.from_user.id, cooldown=1.0):
        await callback.answer("⏳ تمهل قليلًا.", show_alert=True)
        return
    pts = await asyncio.to_thread(_get_user_points_sync, callback.from_user.id)
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="📘 الدرس 1: HSTS", callback_data="acad_0")],
        [InlineKeyboardButton(text="📘 الدرس 2: Base64", callback_data="acad_1")],
        [InlineKeyboardButton(text="📘 الدرس 3: DMARC", callback_data="acad_2")],
    ])
    await callback.message.answer(
        f"🎓 <b>Cyber Academy</b>\nنقاطك: <code>{pts}</code> ⭐\n\nاختر درسًا:",
        parse_mode="HTML", reply_markup=kb,
    )
    await callback.answer()


@dp.callback_query(F.data.startswith("acad_"))
async def cb_academy_lesson(callback: CallbackQuery) -> None:
    if not await allow_request(callback.from_user.id, cooldown=1.0):
        await callback.answer("⏳ تمهل قليلًا.", show_alert=True)
        return
    try:
        lesson = ACADEMY_LESSONS[int(callback.data.split("_", 1)[1])]
    except Exception:
        await callback.answer("الدرس غير متاح.", show_alert=True)
        return
    await callback.message.answer(
        f"🎓 <b>{lesson['title']}</b>\n\n{lesson['body']}\n\n🧩 <b>{lesson['challenge']}</b>",
        parse_mode="HTML", reply_markup=main_menu(callback.from_user.id),
    )
    await callback.answer()


@dp.message(Command("solve"))
async def cmd_solve(message: Message) -> None:
    if not await allow_request(message.from_user.id, cooldown=1.0):
        await message.answer("⏳ تمهل قليلًا قبل الإرسال التالي.")
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("الصيغة: <code>/solve الإجابة</code>", parse_mode="HTML")
        return
    status, pts = await asyncio.to_thread(_solve_challenge_sync, message.from_user.id, parts[1].strip())
    if status == "awarded":
        await message.answer(
            f"🎉 صحيح! +10 نقاط. مجموعك: <code>{pts}</code> ⭐",
            parse_mode="HTML", reply_markup=main_menu(message.from_user.id),
        )
    elif status == "already_solved":
        await message.answer(
            f"ℹ️ حصلت على نقاط هذا التحدي مسبقًا. مجموعك: <code>{pts}</code> ⭐",
            parse_mode="HTML", reply_markup=main_menu(message.from_user.id),
        )
    else:
        await message.answer("❌ إجابة غير صحيحة.")


@dp.callback_query(F.data == "act_admin")
async def cb_admin(callback: CallbackQuery) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        await callback.answer("⛔ غير مصرح.", show_alert=True)
        return
    u_total, u_banned, l_total, challenges = await asyncio.to_thread(_admin_stats_sync)
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="🚫 حظر / فك حظر ID", callback_data="adm_ban"),
        InlineKeyboardButton(text="📢 إرسال إذاعة", callback_data="adm_bcast"),
    ]])
    await callback.message.answer(
        f"👑 <b>Admin Center</b>\n\n"
        f"• <b>المستخدمون:</b> <code>{u_total}</code>\n"
        f"• <b>المحظورون:</b> <code>{u_banned}</code>\n"
        f"• <b>السجلات:</b> <code>{l_total}</code>\n"
        f"• <b>التحديات المحلولة:</b> <code>{challenges}</code>",
        parse_mode="HTML", reply_markup=kb,
    )
    await callback.answer()


@dp.callback_query(F.data == "adm_ban")
async def cb_adm_ban(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        return
    await state.set_state(ToolStates.waiting_admin_ban)
    await callback.message.answer("أرسل <b>User ID</b> للتبديل (حظر/فك):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "adm_bcast")
async def cb_adm_bcast(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        return
    await state.set_state(ToolStates.waiting_admin_broadcast)
    await callback.message.answer("أرسل نص الإذاعة:")
    await callback.answer()


@dp.message(ToolStates.waiting_admin_ban, F.text)
async def on_admin_ban(message: Message, state: FSMContext) -> None:
    if message.from_user.id not in ADMIN_IDS:
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit():
        await message.answer("❌ أرسل رقم ID صحيحًا (أرقام فقط)، أو أرسل /cancel للإلغاء.")
        return
    uid = int(raw)
    res = await asyncio.to_thread(_toggle_ban_sync, uid)
    if res == "not_found":
        await message.answer("⚠️ المستخدم غير موجود في قاعدة البيانات.")
    elif res == "banned":
        await message.answer(f"🚫 تم حظر: <code>{uid}</code>", parse_mode="HTML")
    else:
        await message.answer(f"✅ تم فك الحظر: <code>{uid}</code>", parse_mode="HTML")
    await state.clear()


@dp.message(ToolStates.waiting_admin_broadcast, F.text)
async def on_admin_bcast(message: Message, state: FSMContext, bot: Bot) -> None:
    if message.from_user.id not in ADMIN_IDS:
        await state.clear()
        return
    text = message.text or ""
    users = await asyncio.to_thread(_active_users_sync)
    sent = 0
    for uid in users:
        try:
            await bot.send_message(uid, f"📢 <b>إشعار الإدارة:</b>\n\n{esc(text)}", parse_mode="HTML")
            sent += 1
            await asyncio.sleep(0.05)
        except Exception:
            pass
    await state.clear()
    await message.answer(f"✅ أُرسلت لـ <code>{sent}</code> مستخدم.", parse_mode="HTML")


async def fetch_ip_info(ip_raw: str) -> str:
    addr = ipaddress.ip_address(ip_raw.strip())
    if addr.is_private:
        return f"🏠 <code>{addr}</code> — عنوان محلي/خاص."
    if not addr.is_global:
        return f"ℹ️ <code>{addr}</code> — عنوان غير عام."
    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        data = await _fetch_json_with_retry(session, f"https://ipwho.is/{addr}")
    if not data.get("success", True):
        return "❌ تعذّر تحليل العنوان."
    conn = data.get("connection") or {}
    return (
        f"🌍 <b>IP:</b> <code>{addr}</code>\n"
        f"• <b>الموقع:</b> {esc(data.get('country') or '—')} / {esc(data.get('city') or '—')}\n"
        f"• <b>ISP:</b> {esc(conn.get('isp') or '—')}\n"
        f"• <b>ASN:</b> <code>{esc(conn.get('asn') or '—')}</code>"
    )


def eval_subnet(cidr_raw: str) -> str:
    net = ipaddress.ip_network(cidr_raw.strip(), strict=False)
    lines = [
        f"📐 <b>CIDR:</b> <code>{net.with_prefixlen}</code>",
        f"• <b>Network:</b> <code>{net.network_address}</code> | <b>Prefix:</b> /{net.prefixlen}",
        f"• <b>إجمالي العناوين:</b> {net.num_addresses}",
    ]
    if net.version == 4:
        usable = max(net.num_addresses - 2, 0) if net.prefixlen < 31 else net.num_addresses
        lines.append(f"• <b>Netmask:</b> <code>{net.netmask}</code> | <b>Broadcast:</b> <code>{net.broadcast_address}</code>")
        lines.append(f"• <b>الاستخدام المتاح:</b> {usable}")
    return "\n".join(lines)


async def trace_url(url_raw: str) -> str:
    target = url_raw.strip()
    if not re.match(r"^https?://", target, flags=re.I):
        target = "https://" + target

    hops: list[tuple[int, str, str]] = []
    current = target
    mapping: dict[str, list[str]] = {}
    timeout = aiohttp.ClientTimeout(total=7, connect=3)
    connector = aiohttp.TCPConnector(resolver=PinnedResolver(mapping), use_dns_cache=False)

    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        for _ in range(7):
            parts = urllib.parse.urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("الرابط يجب أن يكون HTTP أو HTTPS.")
            if parts.username or parts.password:
                raise ValueError("الروابط ببيانات دخول مرفوضة.")

            host = parts.hostname
            ips = await resolve_validated_ips(host)
            mapping[host] = ips
            pinned_ip = ips[0]

            async with session.get(
                current,
                headers={"User-Agent": "CyberSecSuite/1.2"},
                allow_redirects=False,
            ) as resp:
                code = resp.status
                loc = resp.headers.get("Location")

            hops.append((code, current, pinned_ip))
            if code in (301, 302, 303, 307, 308) and loc:
                current = urllib.parse.urljoin(current, loc)
            else:
                break

    lines = ["🔗 <b>تتبع الرابط:</b>"]
    for i, (code, u, pip) in enumerate(hops, 1):
        lines.append(f"{i}. [<code>{code}</code>] <code>{esc(u[:115])}</code> (<code>{esc(pip)}</code>)")
    return "\n".join(lines)


async def check_single_platform(session: aiohttp.ClientSession, name: str, url: str) -> str:
    try:
        async with session.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=6, allow_redirects=True) as resp:
            status = resp.status
            body = await resp.text()
            if name == "Telegram":
                has_profile = 'class="tgme_page_title"' in body
                return f"• <b>{name}:</b> {'مستخدم غالبًا ❌' if has_profile else 'غير ظاهر ⚠️'}"
            if status == 404:
                return f"• <b>{name}:</b> غير مستخدم غالبًا ⚠️"
            if status == 200:
                return f"• <b>{name}:</b> مستخدم غالبًا ❌"
            return f"• <b>{name}:</b> غير مؤكد (HTTP {status}) ⚠️"
    except Exception:
        return f"• <b>{name}:</b> تعذّر التحقق ⚠️"


async def check_username_availability(username: str) -> str:
    clean = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,32}", clean):
        raise ValueError("صيغة اليوزر غير صالحة.")
    async with aiohttp.ClientSession() as session:
        res = await asyncio.gather(*(check_single_platform(session, n, t.format(clean)) for n, t in PLATFORMS.items()))
    return (
        f"👤 <b>فحص اليوزر (تقديري):</b> <code>@{esc(clean)}</code>\n\n"
        + "\n".join(res)
        + "\n\n<i>تنويه: النتائج تقديرية وغير قاطعة.</i>"
    )


async def probe_port(ip: str, port: int, sem: asyncio.Semaphore) -> tuple[int, bool, float]:
    async with sem:
        t0 = asyncio.get_running_loop().time()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=1.3)
            ms = round((asyncio.get_running_loop().time() - t0) * 1000, 1)
            writer.close()
            await writer.wait_closed()
            return port, True, ms
        except Exception:
            return port, False, 0.0


async def scan_ports(raw_target: str) -> str:
    host = require_allowed_scan_target(raw_target.strip())
    ip = await ensure_public_ip(host)
    sem = asyncio.Semaphore(5)
    results = await asyncio.gather(*(probe_port(ip, p, sem) for p in COMMON_PORTS))
    opened = [(p, ms) for p, ok, ms in results if ok]
    if not opened:
        return f"🔌 <code>{esc(host)}</code> — لا توجد منافذ مفتوحة."
    return f"🔌 <b>منافذ مفتوحة:</b> <code>{esc(host)}</code>\\n" + "\\n".join(
        f"  🟢 <code>{p}</code> ({PORT_NAMES.get(p, 'TCP')}) — {ms} ms" for p, ms in opened
    )


def _txt_value(rr) -> str:
    try:
        if hasattr(rr, "strings"):
            return b"".join(rr.strings).decode("utf-8", errors="replace")
    except Exception:
        pass
    return str(rr).strip('"')


def query_dns(domain: str) -> str:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    lines = [f"🔎 <b>DNS:</b> <code>{esc(domain)}</code>"]
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
            if rtype == "TXT":
                vals = [_txt_value(r)[:200] for r in resolver.resolve(domain, rtype)][:4]
            else:
                vals = [str(r).strip('"').rstrip(".") for r in resolver.resolve(domain, rtype)][:4]
            lines.append(f"• <b>{rtype}:</b> <code>{esc(' | '.join(vals))}</code>")
        except Exception:
            lines.append(f"• <b>{rtype}:</b> غير متوفر")
    return "\n".join(lines)


def query_mail_security(domain: str) -> str:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    mx_list, spf, dmarc = [], "غير موجود ❌", "غير موجود ❌"
    try:
        mx_list = [str(r.exchange).rstrip(".") for r in resolver.resolve(domain, "MX")][:4]
    except Exception:
        pass
    try:
        for r in resolver.resolve(domain, "TXT"):
            t = _txt_value(r)
            if t.lower().startswith("v=spf1"):
                spf = f"موجود ✅ <code>{esc(t[:120])}</code>"
                break
    except Exception:
        pass
    try:
        for r in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            t = _txt_value(r)
            if t.lower().startswith("v=dmarc1"):
                dmarc = f"موجود ✅ <code>{esc(t[:120])}</code>"
                break
    except Exception:
        pass
    return (
        f"📧 <b>Mail Security:</b> <code>{esc(domain)}</code>\n"
        f"• <b>MX:</b> <code>{esc(', '.join(mx_list) or 'لا يوجد')}</code>\n"
        f"• <b>SPF:</b> {spf}\n"
        f"• <b>DMARC:</b> {dmarc}"
    )


def eval_password(pwd: str) -> str:
    if not pwd:
        raise ValueError("أرسل نصًا غير فارغ.")
    length = len(pwd)
    counts = Counter(pwd)
    shannon = -sum((c / length) * math.log2(c / length) for c in counts.values())
    pool = (
        (26 if re.search(r"[a-z]", pwd) else 0)
        + (26 if re.search(r"[A-Z]", pwd) else 0)
        + (10 if re.search(r"\d", pwd) else 0)
        + (32 if re.search(r"[^A-Za-z0-9]", pwd) else 0)
    )
    bits = round(length * math.log2(pool), 1) if pool else 0.0
    low = pwd.lower()
    patterns: list[str] = []
    if any(t in low for t in COMMON_WEAK_TOKENS):
        patterns.append("كلمة شائعة")
    if re.search(r"(.)\1{2,}", pwd):
        patterns.append("تكرار أحرف")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", low):
        patterns.append("تسلسل نمطي")
    if patterns or length < 10 or bits < 50:
        verdict = "ضعيفة 🔴"
    elif bits < 75:
        verdict = "متوسطة 🟡"
    else:
        verdict = "قوية 🟢"
    pat = ", ".join(patterns) if patterns else "لا أنماط شائعة"
    return (
        f"📏 <b>تقييم كلمة المرور:</b>\n"
        f"• <b>الطول:</b> {length} | <b>تنوع الأحرف:</b> {round(shannon, 2)} | <b>حد نظري تقريبي:</b> {bits} bits\n"
        f"• <b>الأنماط:</b> {esc(pat)}\n"
        f"• <b>التقييم:</b> <b>{verdict}</b>"
    )


def eval_hash(raw: str) -> str:
    clean = raw.strip()
    types: list[str] = []
    for ln, label in ((32, "MD5/NTLM"), (40, "SHA-1"), (64, "SHA-256"), (128, "SHA-512")):
        if re.fullmatch(rf"[0-9a-fA-F]{{{ln}}}", clean):
            types.append(label)
    data = raw.encode("utf-8")
    prefix = f"🔍 <b>أنواع محتملة:</b> {', '.join(types)}\n\n" if types else ""
    return (
        f"{prefix}#️⃣ <b>بصمات:</b>\n"
        f"• <b>SHA-256:</b> <code>{hashlib.sha256(data).hexdigest()}</code>\n"
        f"• <b>SHA-512:</b> <code>{hashlib.sha512(data).hexdigest()[:64]}...</code>"
    )


def eval_codec(raw: str) -> str:
    text = raw.strip()
    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", text):
        parts = text.split(".")
        try:
            def dec(p: str) -> str:
                return base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode("utf-8", errors="replace")
            hdr = json.dumps(json.loads(dec(parts[0])), ensure_ascii=False, indent=2)
            pay = json.dumps(json.loads(dec(parts[1])), ensure_ascii=False, indent=2)
            return f"🧩 <b>JWT Decode:</b>\n<pre>{esc(hdr[:500])}</pre>\n<pre>{esc(pay[:900])}</pre>"
        except Exception:
            pass
    if len(text) % 2 == 0 and len(text) >= 4 and re.fullmatch(r"[0-9a-fA-F]+", text):
        try:
            return f"🧩 <b>Hex:</b>\n<code>{esc(bytes.fromhex(text).decode('utf-8', 'replace')[:1000])}</code>"
        except Exception:
            pass
    try:
        dec_b64 = base64.b64decode(text.encode("ascii"), validate=True).decode("utf-8")
        if dec_b64 and all(c.isprintable() or c in "\r\n\t" for c in dec_b64):
            return f"🧩 <b>Base64:</b>\n<code>{esc(dec_b64[:1000])}</code>"
    except Exception:
        pass
    return (
        f"🧩 <b>Encode:</b>\n"
        f"• <b>Base64:</b> <code>{base64.b64encode(raw.encode()).decode()[:700]}</code>\n"
        f"• <b>Hex:</b> <code>{raw.encode().hex()[:700]}</code>"
    )


async def execute_tool(message: Message, state: FSMContext, func, tool_name: str, threaded: bool = False) -> None:
    allowed = await asyncio.to_thread(_touch_user_sync, message.from_user.id)
    if not allowed:
        await message.answer("⛔ تم تقييد وصولك.")
        return
    if not await allow_request(message.from_user.id):
        await message.answer("⏳ تمهل قليلًا.")
        return
    raw = (message.text or "").strip()
    wait_msg = await message.answer("⏳ جاري التنفيذ...")
    try:
        output = await asyncio.to_thread(func, raw) if threaded else await func(raw)
        await asyncio.to_thread(_record_action_sync, message.from_user.id, tool_name, raw[:60], str(output)[:250])
        await wait_msg.edit_text(str(output)[:3900], parse_mode="HTML", reply_markup=main_menu(message.from_user.id))
    except (ValueError, ipaddress.AddressValueError) as err:
        await wait_msg.edit_text(f"❌ {esc(err)}", parse_mode="HTML", reply_markup=main_menu(message.from_user.id))
    except Exception:
        logger.exception("Tool error in %s", tool_name)
        await wait_msg.edit_text(
            "⚠️ تعذّر إتمام الطلب. تحقق من المدخلات.",
            reply_markup=main_menu(message.from_user.id),
        )
    finally:
        await state.clear()


@dp.message(ToolStates.waiting_threat, F.text)
async def h_threat(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, run_threat_intel, "Threat Intelligence")


@dp.message(ToolStates.waiting_cve, F.text)
async def h_cve(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, lookup_cve_details, "CVE Center")


@dp.message(ToolStates.waiting_websec, F.text)
async def h_websec(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, run_web_security_audit, "Web Security")


@dp.message(ToolStates.waiting_ddos_test, F.text)
async def h_ddos(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, run_ddos_defense_check, "Limited Load Test")


@dp.message(ToolStates.waiting_ip, F.text)
async def h_ip(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, fetch_ip_info, "IP Lookup")


@dp.message(ToolStates.waiting_ports, F.text)
async def h_ports(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, scan_ports, "TCP Ports")


@dp.message(ToolStates.waiting_dns, F.text)
async def h_dns(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, lambda x: query_dns(clean_host(x)), "DNS Lookup", threaded=True)


@dp.message(ToolStates.waiting_mail, F.text)
async def h_mail(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, lambda x: query_mail_security(clean_host(x)), "Mail Security", threaded=True)


@dp.message(ToolStates.waiting_url, F.text)
async def h_url(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, trace_url, "URL Trace")


@dp.message(ToolStates.waiting_subnet, F.text)
async def h_subnet(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, eval_subnet, "CIDR Calculator", threaded=True)


@dp.message(ToolStates.waiting_username, F.text)
async def h_user(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, check_username_availability, "Username Check")


@dp.message(ToolStates.waiting_pass, F.text)
async def h_pass(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, eval_password, "Password Audit", threaded=True)


@dp.message(ToolStates.waiting_hash, F.text)
async def h_hash(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, eval_hash, "Hash Lab", threaded=True)


@dp.message(ToolStates.waiting_codec, F.text)
async def h_codec(m: Message, s: FSMContext) -> None:
    await execute_tool(m, s, eval_codec, "Codec / JWT", threaded=True)


@dp.message(F.text)
async def on_fallback(message: Message) -> None:
    allowed = await asyncio.to_thread(_touch_user_sync, message.from_user.id)
    if not allowed:
        return
    await message.answer("اختر أداة من القائمة بالأسفل:", reply_markup=main_menu(message.from_user.id))


async def main() -> None:
    if not TOKEN:
        raise RuntimeError("لم يتم العثور على BOT_TOKEN في متغيرات البيئة.")
    await asyncio.to_thread(_init_db_sync)
    bot = Bot(token=TOKEN)
    await bot.delete_webhook(drop_pending_updates=True)
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
