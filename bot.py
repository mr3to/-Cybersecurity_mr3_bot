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
from aiogram import Bot, Dispatcher, F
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

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("cyber_suite")

dp = Dispatcher()
_last_action_time: dict[int, float] = {}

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
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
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


# --- طبقة قاعدة البيانات المتزامنة في Thread ---
def _init_db_sync() -> None:
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                is_banned INTEGER DEFAULT 0,
                points INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS solved_challenges (
                user_id INTEGER NOT NULL,
                challenge_id TEXT NOT NULL,
                solved_at TEXT NOT NULL,
                PRIMARY KEY (user_id, challenge_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_limits (
                user_id INTEGER PRIMARY KEY,
                last_ts REAL NOT NULL
            )
            """
        )


def _touch_user_sync(user_id: int) -> bool:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        row = conn.execute("SELECT is_banned FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if row and row[0] == 1 and user_id not in ADMIN_IDS:
            return False
        conn.execute(
            """
            INSERT INTO users (user_id, first_seen, last_seen, is_banned, points)
            VALUES (?, ?, ?, 0, 0)
            ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen
            """,
            (user_id, now, now),
        )
    return True


def _record_action_sync(user_id: int, tool: str, target: str, summary: str) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            INSERT INTO users (user_id, first_seen, last_seen, is_banned, points)
            VALUES (?, ?, ?, 0, 0)
            ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen
            """,
            (user_id, now, now),
        )
        conn.execute(
            "INSERT INTO logs (user_id, tool, target, summary, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, tool[:40], target[:80], summary[:300], now),
        )
        conn.execute(
            """
            DELETE FROM logs
            WHERE user_id = ?
              AND id NOT IN (SELECT id FROM logs WHERE user_id = ? ORDER BY id DESC LIMIT 20)
            """,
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
            """
            INSERT INTO users (user_id, first_seen, last_seen, is_banned, points)
            VALUES (?, ?, ?, 0, 0)
            ON CONFLICT(user_id) DO UPDATE SET last_seen = excluded.last_seen
            """,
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
        s_total = conn.execute("SELECT COUNT(*) FROM solved_challenges").fetchone()[0]
    return int(u_total), int(u_banned), int(l_total), int(s_total)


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
        return [int(r[0]) for r in conn.execute("SELECT user_id FROM users WHERE is_banned = 0").fetchall()]


def _db_rate_ok_sync(user_id: int, cooldown: float) -> bool:
    now = time.time()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        row = conn.execute("SELECT last_ts FROM rate_limits WHERE user_id = ?", (user_id,)).fetchone()
        if row and (now - float(row[0])) < cooldown:
            return False
        conn.execute(
            """
            INSERT INTO rate_limits (user_id, last_ts) VALUES (?, ?)
            ON CONFLICT(user_id) DO UPDATE SET last_ts = excluded.last_ts
            """,
            (user_id, now),
        )
    return True


def _db_healthcheck_sync() -> tuple[bool, float]:
    t0 = time.monotonic()
    try:
        with sqlite3.connect(DB_PATH, timeout=5) as conn:
            conn.execute("SELECT 1").fetchone()
        return True, round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return False, 0.0


async def allow_request(user_id: int, cooldown: float = 1.5) -> bool:
    now = time.monotonic()
    # تنظيف الإدخالات القديمة لتجنب نمو الذاكرة
    stale_keys = [k for k, v in _last_action_time.items() if now - v > 300.0]
    for k in stale_keys:
        del _last_action_time[k]

    prev = _last_action_time.get(user_id, 0.0)
    if now - prev < cooldown:
        return False
    _last_action_time[user_id] = now

    if DB_RATE_LIMIT:
        return await asyncio.to_thread(_db_rate_ok_sync, user_id, cooldown)
    return True


def esc(val: object) -> str:
    return html.escape(str(val), quote=True)


# --- القوائم ---
def main_menu(user_id: int = 0) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(text="🛡️ Threat Intel", callback_data="act_threat"),
            InlineKeyboardButton(text="🧬 CVE Center", callback_data="act_cve"),
        ],
        [
            InlineKeyboardButton(text="🌐 Web Security", callback_data="act_websec"),
            InlineKeyboardButton(text="⚡ اختبار تحمّل محدود", callback_data="act_ddos"),
        ],
        [
            InlineKeyboardButton(text="🌍 فحص IP", callback_data="act_ip"),
            InlineKeyboardButton(text="🔌 فحص منافذ TCP", callback_data="act_ports"),
        ],
        [
            InlineKeyboardButton(text="🔎 سجلات DNS", callback_data="act_dns"),
            InlineKeyboardButton(text="📧 SPF / DMARC", callback_data="act_mail"),
        ],
        [
            InlineKeyboardButton(text="🔗 تتبع رابط", callback_data="act_url"),
            InlineKeyboardButton(text="📐 حاسبة CIDR", callback_data="act_subnet"),
        ],
        [
            InlineKeyboardButton(text="👤 فحص توفر يوزر", callback_data="act_user"),
            InlineKeyboardButton(text="🧩 ترميز / JWT", callback_data="act_codec"),
        ],
        [
            InlineKeyboardButton(text="🔑 توليد كلمة مرور", callback_data="act_genpass"),
            InlineKeyboardButton(text="📏 قوة كلمة المرور", callback_data="act_pass"),
        ],
        [
            InlineKeyboardButton(text="#️⃣ Hash وتحليل", callback_data="act_hash"),
            InlineKeyboardButton(text="🎓 Cyber Academy", callback_data="act_academy"),
        ],
        [
            InlineKeyboardButton(text="📄 Reports (PDF/JSON)", callback_data="act_reports"),
            InlineKeyboardButton(text="🖥️ Server Monitor", callback_data="act_monitor"),
        ],
    ]
    if user_id in ADMIN_IDS:
        rows.append([InlineKeyboardButton(text="👑 Admin Center", callback_data="act_admin")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# --- التحقق من النطاقات وحماية SSRF / DNS Rebinding / IPv6 ---
def clean_host(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        parsed = urllib.parse.urlsplit(val)
        val = parsed.hostname or ""
    else:
        # دعم IPv6 محصور بأقواس [::1]
        if val.startswith("[") and "]" in val:
            val = val[1 : val.index("]")]
        else:
            # إذا لم يكن عنوان IPv6 صالحًا، أزل المنفذ بعد : فقط إذا كان هناك : واحدة
            try:
                ipaddress.ip_address(val)
            except ValueError:
                if val.count(":") == 1:
                    val = val.split(":", 1)[0]

    val = val.rstrip(".")
    if not val or len(val) > 253:
        raise ValueError("صيغة النطاق أو العنوان غير صحيحة.")

    try:
        ip_obj = ipaddress.ip_address(val)
        return str(ip_obj)
    except ValueError:
        pass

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


# --- الأوامر الأساسية ---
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
        reply_markup=main_menu(message.from_user.id),
        parse_mode="HTML",
    )


@dp.message(Command("cancel"))
async def cmd_cancel(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer("✅ تم إلغاء العملية الحالية.", reply_markup=main_menu(message.from_user.id))


# --- معالجات الأزرار ---
@dp.callback_query(F.data == "act_threat")
async def cb_threat(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_threat)
    await callback.message.answer(
        "🛡️ <b>Threat Intelligence</b>\nأرسل عنوان <b>IP</b> أو <b>نطاقًا</b> لتحليل السمعة ومؤشرات التهديد:",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_cve")
async def cb_cve(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_cve)
    await callback.message.answer(
        "🧬 <b>CVE Center</b>\nأرسل معرّف الثغرة (مثال: <code>CVE-2024-3094</code>):",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_websec")
async def cb_websec(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_websec)
    await callback.message.answer(
        "🌐 <b>Web Security Audit</b>\nأرسل اسم النطاق (مثال: <code>example.com</code>) لفحص TLS والترويسات وملفات الأمان:",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_ddos")
async def cb_ddos(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ddos_test)
    await callback.message.answer(
        "⚡ <b>اختبار تحمّل محدود (Limited Resilience Check)</b>\n"
        "أرسل رابط موقعك المصرح به (مثال: <code>https://example.com</code>) لإجراء اختبار تحمّل محدود "
        "(15 طلبًا كحد أقصى في 3 دفعات) مع إيقاف تلقائي عند رصد الحظر أو البطء:",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_ip")
async def cb_ip(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ip)
    await callback.message.answer("🌍 أرسل عنوان <b>IPv4</b> أو <b>IPv6</b> (مثال: <code>1.1.1.1</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_ports")
async def cb_ports(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_ports)
    note = ""
    if ALLOWED_SCAN_TARGETS:
        note = f"\nالنطاقات/الأهداف المسموحة حاليًا: <code>{esc(', '.join(sorted(ALLOWED_SCAN_TARGETS)))}</code>"
    await callback.message.answer(
        f"🔌 أرسل نطاقًا أو IP عامًا مصرحًا به لفحص المنافذ الشائعة:{note}",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_dns")
async def cb_dns(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_dns)
    await callback.message.answer("🔎 أرسل اسم النطاق (مثال: <code>example.com</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_mail")
async def cb_mail(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_mail)
    await callback.message.answer("📧 أرسل اسم النطاق لفحص سجلات <b>SPF</b> و<b>DMARC</b> و<b>MX</b>:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_url")
async def cb_url(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_url)
    await callback.message.answer("🔗 أرسل رابطًا لتتبع مسار التحويلات بأمان:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_subnet")
async def cb_subnet(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_subnet)
    await callback.message.answer("📐 أرسل شبكة <b>CIDR</b> (مثال: <code>192.168.1.0/24</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_user")
async def cb_user(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_username)
    await callback.message.answer("👤 أرسل اليوزر المراد فحص توفره التقديري (مثال: <code>alex_99</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_codec")
async def cb_codec(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_codec)
    await callback.message.answer("🧩 أرسل نصًا أو <b>Base64</b> أو <b>Hex</b> أو <b>JWT Token</b>:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_genpass")
async def cb_genpass(callback: CallbackQuery) -> None:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+="
    pwd = "".join(secrets.choice(alphabet) for _ in range(20))
    await asyncio.to_thread(_record_action_sync, callback.from_user.id, "Password Gen", "20 chars", "Generated password")
    await callback.message.answer(
        f"🔑 <b>كلمة مرور قوية (20 حرفًا):</b>\n<code>{pwd}</code>",
        parse_mode="HTML",
        reply_markup=main_menu(callback.from_user.id),
    )
    await callback.answer()


@dp.callback_query(F.data == "act_pass")
async def cb_pass(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_pass)
    await callback.message.answer("📏 أرسل كلمة مرور <b>تجريبية</b> (لا تستخدم كلمة مرور حقيقية):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_hash")
async def cb_hash(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ToolStates.waiting_hash)
    await callback.message.answer("#️⃣ أرسل نصًا لتوليد بصمات التجزئة أو أرسل Hash لعرض الأنواع المحتملة:", parse_mode="HTML")
    await callback.answer()


# --- 1. Threat Intelligence ---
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
        return f"🏠 <b>Threat Intel:</b> <code>{esc(ip_str)}</code> عنوان شبكة محلية/خاصة (غير متداول عامًا)."

    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"https://ipwho.is/{ip_str}") as resp:
            data = await resp.json(content_type=None)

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

    # تفريق صريح بين: نظيف، مدرج، وتعذر الفحص
    dnsbl_status = "تعذّر الفحص (انتهاء مهلة أو خطأ DNS) ⚠️"
    if ip_obj.version == 4:
        rev_ip = ".".join(reversed(ip_str.split(".")))
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.5
        resolver.lifetime = 2.5
        try:
            await asyncio.to_thread(resolver.resolve, f"{rev_ip}.zen.spamhaus.org", "A")
            dnsbl_status = "مدرج في قائمة حظر Spamhaus 🔴"
            risk_signals.append("DNSBL Listed 🔴")
        except dns.resolver.NXDOMAIN:
            dnsbl_status = "نظيف (غير مدرج في Spamhaus) ✅"
        except Exception:
            dnsbl_status = "تعذّر الفحص (غير مؤكد) ⚠️"
    else:
        dnsbl_status = "غير مدعوم لـ IPv6 في هذا الفحص ℹ️"

    if any("Listed" in s or "Tor" in s for s in risk_signals):
        verdict = "مرتفع الانتباه 🔴"
    elif risk_signals:
        verdict = "متوسط / يتطلب مراجعة 🟠"
    elif "تعذّر الفحص" in dnsbl_status:
        verdict = "غير مكتمل (تحقق من DNS) ⚠️"
    else:
        verdict = "نظيف مبدئيًا 🟢"

    header = f"<code>{esc(domain)}</code> → <code>{esc(ip_str)}</code>" if domain else f"<code>{esc(ip_str)}</code>"
    return (
        f"🛡️ <b>Threat Intelligence Report</b>\n"
        f"• <b>الهدف:</b> {header}\n"
        f"• <b>الدولة / المزود:</b> {esc(data.get('country') or '—')} | {esc(conn.get('isp') or '—')}\n"
        f"• <b>ASN:</b> <code>{esc(conn.get('asn') or '—')}</code>\n"
        f"• <b>حالة DNSBL:</b> {dnsbl_status}\n"
        f"• <b>مؤشرات إضافية:</b> {', '.join(risk_signals) if risk_signals else 'لا توجد'}\n"
        f"• <b>التقييم:</b> <b>{verdict}</b>"
    )


# --- 2. CVE Center ---
async def lookup_cve_details(raw_cve: str) -> str:
    cve_id = raw_cve.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        raise ValueError("صيغة CVE غير صحيحة. مثال: CVE-2024-3094")

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(url, params={"cveId": cve_id}) as resp:
            if resp.status != 200:
                return "⚠️ تعذّر الاتصال بقاعدة بيانات NVD حاليًا."
            data = await resp.json(content_type=None)

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return f"❌ لم يتم العثور على سجل للثغرة <code>{esc(cve_id)}</code>."

    cve_obj = vulns[0]["cve"]
    published = (cve_obj.get("published") or "")[:10]
    desc = next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "لا يوجد وصف متاح.")

    metrics = cve_obj.get("metrics", {})
    cvss_text = "غير مقيم"
    vector_text = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            cv_data = metrics[key][0].get("cvssData", {})
            score = cv_data.get("baseScore", "?")
            sev = cv_data.get("baseSeverity", "")
            cvss_text = f"<code>{score}</code> ({esc(sev)})"
            vector_text = cv_data.get("vectorString", "")
            break

    refs = [r.get("url") for r in cve_obj.get("references", [])[:2] if r.get("url")]
    ref_lines = "\n".join(f"  • <code>{esc(u[:100])}</code>" for u in refs) if refs else "  • لا توجد مراجع"

    return (
        f"🧬 <b>CVE Center: {esc(cve_id)}</b>\n"
        f"• <b>تاريخ النشر:</b> <code>{esc(published)}</code>\n"
        f"• <b>CVSS:</b> {cvss_text}\n"
        + (f"• <b>Vector:</b> <code>{esc(vector_text)}</code>\n" if vector_text else "")
        + f"\n<b>الوصف:</b>\n{esc(desc[:1400])}\n\n"
        f"<b>مراجع:</b>\n{ref_lines}"
    )


# --- 3. Web Security Audit (محمي ضد SSRF وDNS Rebinding) ---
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
        f"• <b>بروتوكول TLS:</b> <code>{esc(proto)}</code>\n"
        f"• <b>جهة الإصدار:</b> {esc(issuer)}\n"
        f"• <b>انتهاء الشهادة:</b> <code>{exp_dt.date()}</code> (متبقي {days_left} يوم)"
    )


async def _fetch_pinned_url(
    session: aiohttp.ClientSession,
    url: str,
    max_redirects: int = 5,
) -> tuple[int, dict[str, str], str, str]:
    """يتحقق من كل عنوان IP وكل تحويل (Redirect) ويتصل بعنوان IP المعتمد مباشرة."""
    current = url
    for _ in range(max_redirects + 1):
        parts = urllib.parse.urlsplit(current)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("الرابط يجب أن يستخدم HTTP أو HTTPS.")
        if parts.username or parts.password:
            raise ValueError("الروابط التي تحتوي على بيانات دخول مرفوضة.")

        host = parts.hostname
        ips = await resolve_validated_ips(host)
        pinned_ip = ips[0]

        port = parts.port or (443 if parts.scheme == "https" else 80)
        host_header = host if not parts.port else f"{host}:{parts.port}"
        if ":" in host and not host.startswith("["):
            host_header = f"[{host}]" + (f":{parts.port}" if parts.port else "")

        path_qs = parts.path or "/"
        if parts.query:
            path_qs += f"?{parts.query}"

        ip_connect_str = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        pinned_url = f"{parts.scheme}://{ip_connect_str}:{port}{path_qs}"
        req_headers = {
            "Host": host_header,
            "User-Agent": "CyberSecSuite/1.1",
        }
        ssl_arg: object = host if parts.scheme == "https" else None

        async with session.get(
            pinned_url,
            headers=req_headers,
            allow_redirects=False,
            server_hostname=ssl_arg,
        ) as resp:
            status = resp.status
            hdrs = dict(resp.headers)
            location = resp.headers.get("Location")

        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.parse.urljoin(current, location)
            continue

        return status, hdrs, current, pinned_ip

    raise ValueError("تجاوز الحد الأقصى لعدد التحويلات الآمنة.")


async def run_web_security_audit(raw_domain: str) -> str:
    domain = clean_host(raw_domain)
    ips = await resolve_validated_ips(domain)
    pinned_ip = ips[0]

    lines = [f"🌐 <b>Web Security Audit:</b> <code>{esc(domain)}</code> (<code>{esc(pinned_ip)}</code>)\n"]
    try:
        lines.append(await asyncio.to_thread(inspect_tls_sync, pinned_ip, domain))
    except Exception:
        lines.append("• <b>شهادة SSL:</b> تعذّر الفحص على المنفذ 443 ❌")

    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        try:
            status, hdrs, _, _ = await _fetch_pinned_url(session, f"https://{domain}", max_redirects=5)
            lines.append(f"• <b>حالة الاستجابة:</b> <code>{status}</code>")
            lines.append(f"• <b>Server:</b> <code>{esc(hdrs.get('Server', 'غير معلن')[:60])}</code>")
            lines.append("\n<b>ترويسات الحماية (Security Headers):</b>")
            present_count = 0
            for h in SECURITY_HEADERS:
                ok = h in hdrs
                if ok:
                    present_count += 1
                lines.append(f"  {'✅' if ok else '❌'} <code>{h}</code>")
            score_pct = round((present_count / len(SECURITY_HEADERS)) * 100)
            lines.append(f"• <b>نسبة اكتمال الترويسات:</b> <code>{score_pct}%</code>")
        except Exception:
            lines.append("\n⚠️ تعذّر قراءة الترويسات عبر HTTPS.")

        robots_ok = "❌"
        sec_txt_ok = "❌"
        try:
            st1, _, _, _ = await _fetch_pinned_url(session, f"https://{domain}/robots.txt", max_redirects=3)
            if st1 == 200:
                robots_ok = "✅"
        except Exception:
            pass
        try:
            st2, _, _, _ = await _fetch_pinned_url(session, f"https://{domain}/.well-known/security.txt", max_redirects=3)
            if st2 == 200:
                sec_txt_ok = "✅"
        except Exception:
            pass

        lines.append(
            f"\n<b>ملفات المعيار الأمني:</b>\n  {robots_ok} <code>/robots.txt</code> | {sec_txt_ok} <code>/.well-known/security.txt</code>"
        )

    return "\n".join(lines)


# --- 4. اختبار تحمّل محدود (Limited Resilience Check) ---
async def run_ddos_defense_check(raw_url: str) -> str:
    target = raw_url.strip()
    if not re.match(r"^https?://", target, flags=re.I):
        target = "https://" + target

    parts = urllib.parse.urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("أدخل رابط HTTP أو HTTPS صحيحًا.")
    if parts.username or parts.password:
        raise ValueError("الروابط التي تحتوي على بيانات دخول مرفوضة.")

    host = parts.hostname
    pinned_ip = await ensure_public_ip(host)

    latencies: list[float] = []
    status_counts: Counter[int] = Counter()
    auto_stopped_reason = ""
    waf_detected = "غير ظاهر"

    timeout = aiohttp.ClientTimeout(total=5)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path_qs = parts.path or "/"
    if parts.query:
        path_qs += f"?{parts.query}"
    ip_connect_str = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_url = f"{parts.scheme}://{ip_connect_str}:{port}{path_qs}"
    host_header = host if not parts.port else f"{host}:{parts.port}"
    ssl_arg: object = host if parts.scheme == "https" else None

    async with aiohttp.ClientSession(timeout=timeout) as session:
        for _batch in range(3):
            if auto_stopped_reason:
                break

            async def single_probe() -> tuple[int, float, dict]:
                t0 = asyncio.get_running_loop().time()
                try:
                    async with session.get(
                        pinned_url,
                        headers={"Host": host_header, "User-Agent": "LimitedResilienceCheck/1.0"},
                        allow_redirects=False,
                        server_hostname=ssl_arg,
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
                low_hdrs = {k.lower(): v for k, v in hdrs.items()}
                if "cf-ray" in low_hdrs or "cloudflare" in low_hdrs.get("server", "").lower():
                    waf_detected = "Cloudflare WAF / Rate-Limiter"
                elif "x-amz-cf-id" in low_hdrs:
                    waf_detected = "AWS CloudFront"
                elif "akamai" in low_hdrs.get("server", "").lower():
                    waf_detected = "Akamai Edge"

            if status_counts[429] > 0 or status_counts[403] >= 2:
                auto_stopped_reason = "إيقاف تلقائي: رصد استجابة تقييد/حظر (429/403) 🛡️"
            elif status_counts[503] >= 2 or status_counts[0] >= 3:
                auto_stopped_reason = "إيقاف تلقائي: ارتفاع الكمون أو عدم استجابة الخادم ⚠️"
            elif latencies and (sum(latencies) / len(latencies)) > 2500:
                auto_stopped_reason = "إيقاف تلقائي: تجاوز متوسط زمن الاستجابة 2500ms ⏱️"

            await asyncio.sleep(0.5)

    total_sent = sum(status_counts.values())
    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    max_ms = max(latencies) if latencies else 0.0
    codes_str = ", ".join(f"{k if k else 'Timeout'}: {v}" for k, v in status_counts.items())

    return (
        f"⚡ <b>تقرير اختبار تحمّل محدود (15 طلبًا كحد أقصى)</b>\n"
        f"• <b>الهدف:</b> <code>{esc(target[:100])}</code>\n"
        f"• <b>الطلبات المنفذة:</b> {total_sent} / 15\n"
        f"• <b>طبقة الحماية المكتشفة:</b> {esc(waf_detected)}\n"
        f"• <b>توزيع الاستجابات:</b> <code>{esc(codes_str)}</code>\n"
        f"• <b>متوسط / أقصى زمن استجابة:</b> <code>{avg_ms} ms</code> / <code>{max_ms} ms</code>\n"
        f"• <b>حالة الإيقاف التلقائي:</b> {auto_stopped_reason or 'اكتمل الاختبار المحدود بنجاح ✅'}"
    )


# --- 5. Server Monitor ---
async def get_server_metrics() -> str:
    disk = shutil.disk_usage("/")
    disk_used_gb = disk.used / (1024**3)
    disk_total_gb = disk.total / (1024**3)
    disk_pct = round((disk.used / disk.total) * 100, 1)

    try:
        load1, load5, load15 = os.getloadavg()
        cpu_count = os.cpu_count() or 1
        cpu_text = f"Load: <code>{load1:.2f} / {load5:.2f} / {load15:.2f}</code> ({cpu_count} Cores)"
    except Exception:
        cpu_text = "غير متاح على هذا النظام"

    ram_text = "غير متاح"
    if os.path.exists("/proc/meminfo"):
        try:
            mem_data: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split(":")
                    if len(parts) == 2:
                        mem_data[parts[0]] = int(parts[1].strip().split()[0])
            total_mb = mem_data.get("MemTotal", 0) / 1024
            avail_mb = mem_data.get("MemAvailable", 0) / 1024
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
    db_status = f"سليم ✅ ({db_ms} ms)" if db_ok else "خطأ في الاتصال ❌"

    net_status = "متصل ✅"
    try:
        t_net = time.monotonic()
        timeout = aiohttp.ClientTimeout(total=5)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.head("https://api.telegram.org", allow_redirects=False) as resp:
                net_ms = round((time.monotonic() - t_net) * 1000, 1)
                net_status = f"متصل ✅ (HTTP {resp.status} — {net_ms} ms)"
    except Exception:
        net_status = "تعذّر الوصول الخارجي ⚠️"

    return (
        f"🖥️ <b>Server & Service Health Monitor</b>\n\n"
        f"• <b>قاعدة البيانات (SQLite):</b> {db_status}\n"
        f"• <b>الاتصال الشبكي الخارجي:</b> {net_status}\n"
        f"• <b>المعالج (CPU):</b> {cpu_text}\n"
        f"• <b>الذاكرة (RAM):</b> {ram_text}\n"
        f"• <b>القرص (Disk /):</b> <code>{disk_used_gb:.2f} GB / {disk_total_gb:.2f} GB</code> ({disk_pct}%)\n"
        f"• <b>مدة التشغيل (Uptime):</b> {uptime_text}"
    )


@dp.callback_query(F.data == "act_monitor")
async def cb_monitor(callback: CallbackQuery) -> None:
    metrics = await get_server_metrics()
    await callback.message.answer(metrics, parse_mode="HTML", reply_markup=main_menu(callback.from_user.id))
    await callback.answer()


# --- 6. Reports (PDF & JSON Export) ---
@dp.callback_query(F.data == "act_reports")
async def cb_reports(callback: CallbackQuery) -> None:
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📑 تصدير تقرير PDF", callback_data="rep_pdf"),
                InlineKeyboardButton(text="🗂️ تصدير ملف JSON", callback_data="rep_json"),
            ],
            [InlineKeyboardButton(text="📜 عرض السجل النصي", callback_data="rep_text")],
        ]
    )
    await callback.message.answer(
        "📄 <b>مركز التقارير (Reports Center)</b>\nاختر صيغة تصدير سجل فحوصاتك الأخيرة:",
        parse_mode="HTML",
        reply_markup=kb,
    )
    await callback.answer()


@dp.callback_query(F.data == "rep_text")
async def cb_rep_text(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 10)
    if not rows:
        body = "📜 لا توجد عمليات مسجلة بعد."
    else:
        body = "📜 <b>آخر 10 عمليات مسجلة:</b>\n\n" + "\n".join(
            f"• <b>{esc(tool)}</b> (<code>{esc(target)}</code>) — <i>{esc(ts)}</i>"
            for tool, target, _, ts in rows
        )
    await callback.message.answer(body, parse_mode="HTML", reply_markup=main_menu(callback.from_user.id))
    await callback.answer()


@dp.callback_query(F.data == "rep_json")
async def cb_rep_json(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 20)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "user_id": callback.from_user.id,
        "total_records": len(rows),
        "records": [
            {"tool": t, "target": tgt, "summary": summ, "timestamp_utc": ts}
            for t, tgt, summ, ts in rows
        ],
    }
    raw_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    doc = BufferedInputFile(raw_bytes, filename=f"security_report_{callback.from_user.id}.json")
    await callback.message.answer_document(doc, caption="🗂️ تقرير الفحوصات بصيغة JSON.")
    await callback.answer()


def _find_arabic_font() -> str | None:
    candidates = [
        ARABIC_FONT_PATH,
        "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def build_pdf_bytes(user_id: int, rows: list[tuple[str, str, str, str]]) -> bytes:
    pdf = FPDF()
    pdf.add_page()
    font_path = _find_arabic_font()
    if font_path:
        pdf.add_font("CustomFont", "", font_path)
        pdf.set_font("CustomFont", "", 14)
        pdf.cell(0, 10, "CyberSec & Defense Suite - Audit Report", ln=True)
        pdf.set_font("CustomFont", "", 10)
    else:
        pdf.set_font("Helvetica", "B", 15)
        pdf.cell(0, 10, "CyberSec & Defense Suite - Audit Report", ln=True)
        pdf.set_font("Helvetica", "", 10)

    pdf.cell(0, 8, f"User ID: {user_id} | UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}", ln=True)
    pdf.ln(4)

    if not rows:
        pdf.cell(0, 10, "No recorded operations found.", ln=True)
    else:
        for idx, (tool, target, summary, ts) in enumerate(rows, start=1):
            clean_summ = re.sub(r"<[^>]+>", "", summary).replace("\n", " ")[:160]
            if font_path:
                line1 = f"{idx}. [{ts}] {tool} -> {target}"
                line2 = f"   {clean_summ}"
            else:
                line1 = f"{idx}. [{ts}] {tool} -> {target}".encode("latin-1", errors="replace").decode("latin-1")
                line2 = f"   {clean_summ}".encode("latin-1", errors="replace").decode("latin-1")
            pdf.multi_cell(0, 6, line1)
            pdf.multi_cell(0, 6, line2)
            pdf.ln(2)

    buf = io.BytesIO()
    pdf.output(buf)
    return buf.getvalue()


@dp.callback_query(F.data == "rep_pdf")
async def cb_rep_pdf(callback: CallbackQuery) -> None:
    rows = await asyncio.to_thread(_get_user_logs_sync, callback.from_user.id, 15)
    pdf_bytes = await asyncio.to_thread(build_pdf_bytes, callback.from_user.id, rows)
    doc = BufferedInputFile(pdf_bytes, filename=f"security_report_{callback.from_user.id}.pdf")
    await callback.message.answer_document(doc, caption="📑 تقرير الفحوصات بصيغة PDF.")
    await callback.answer()


# --- 7. Cyber Academy (محمي من تكرار النقاط) ---
@dp.callback_query(F.data == "act_academy")
async def cb_academy(callback: CallbackQuery) -> None:
    pts = await asyncio.to_thread(_get_user_points_sync, callback.from_user.id)
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📘 الدرس 1: HSTS", callback_data="acad_0")],
            [InlineKeyboardButton(text="📘 الدرس 2: Base64", callback_data="acad_1")],
            [InlineKeyboardButton(text="📘 الدرس 3: DMARC", callback_data="acad_2")],
        ]
    )
    await callback.message.answer(
        f"🎓 <b>Cyber Academy</b>\n"
        f"نقاطك التدريبية الحالية: <code>{pts}</code> نقطة ⭐\n\n"
        "اختر درسًا لقراءته وحل التحدي الآمن المرفق به (10 نقاط لكل تحدٍ مرة واحدة):",
        parse_mode="HTML",
        reply_markup=kb,
    )
    await callback.answer()


@dp.callback_query(F.data.startswith("acad_"))
async def cb_academy_lesson(callback: CallbackQuery) -> None:
    try:
        idx = int(callback.data.split("_", 1)[1])
        lesson = ACADEMY_LESSONS[idx]
    except Exception:
        await callback.answer("الدرس غير متاح.", show_alert=True)
        return

    await callback.message.answer(
        f"🎓 <b>{lesson['title']}</b>\n\n{lesson['body']}\n\n🧩 <b>{lesson['challenge']}</b>",
        parse_mode="HTML",
        reply_markup=main_menu(callback.from_user.id),
    )
    await callback.answer()


@dp.message(Command("solve"))
async def cmd_solve(message: Message) -> None:
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("استخدم الصيغة: <code>/solve الإجابة</code>", parse_mode="HTML")
        return

    ans = parts[1].strip()
    status, pts = await asyncio.to_thread(_solve_challenge_sync, message.from_user.id, ans)
    if status == "awarded":
        await message.answer(
            f"🎉 إجابة صحيحة! أُضيفت <b>10 نقاط</b> لرصيدك.\nمجموع نقاطك الآن: <code>{pts}</code> ⭐",
            parse_mode="HTML",
            reply_markup=main_menu(message.from_user.id),
        )
    elif status == "already_solved":
        await message.answer(
            f"ℹ️ لقد حصلت مسبقًا على نقاط هذا التحدي. مجموع نقاطك: <code>{pts}</code> ⭐",
            parse_mode="HTML",
            reply_markup=main_menu(message.from_user.id),
        )
    else:
        await message.answer("❌ إجابة غير صحيحة، راجع الدرس وحاول مرة أخرى.")


# --- 8. Admin Center ---
@dp.callback_query(F.data == "act_admin")
async def cb_admin(callback: CallbackQuery) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        await callback.answer("⛔ غير مصرح.", show_alert=True)
        return
    u_total, u_banned, l_total, s_total = await asyncio.to_thread(_admin_stats_sync)
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🚫 حظر / فك حظر ID", callback_data="adm_ban"),
                InlineKeyboardButton(text="📢 إرسال إذاعة", callback_data="adm_bcast"),
            ]
        ]
    )
    await callback.message.answer(
        f"👑 <b>Admin Center</b>\n\n"
        f"• <b>إجمالي المستخدمين:</b> <code>{u_total}</code>\n"
        f"• <b>المحظورون:</b> <code>{u_banned}</code>\n"
        f"• <b>إجمالي السجلات:</b> <code>{l_total}</code>\n"
        f"• <b>التحديات المحلولة:</b> <code>{s_total}</code>",
        parse_mode="HTML",
        reply_markup=kb,
    )
    await callback.answer()


@dp.callback_query(F.data == "adm_ban")
async def cb_adm_ban(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        return
    await state.set_state(ToolStates.waiting_admin_ban)
    await callback.message.answer("أرسل <b>User ID</b> لتبديل حالة الحظر (حظر / فك حظر):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "adm_bcast")
async def cb_adm_bcast(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.from_user.id not in ADMIN_IDS:
        return
    await state.set_state(ToolStates.waiting_admin_broadcast)
    await callback.message.answer("أرسل نص الرسالة لإرسالها لجميع المستخدمين المسجلين:")
    await callback.answer()


@dp.message(ToolStates.waiting_admin_ban, F.text)
async def on_admin_ban(message: Message, state: FSMContext) -> None:
    if message.from_user.id not in ADMIN_IDS:
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit():
        await message.answer("❌ أرسل رقم ID صحيحًا.")
        return
    uid = int(raw)
    res = await asyncio.to_thread(_toggle_ban_sync, uid)
    if res == "not_found":
        await message.answer("⚠️ المستخدم غير موجود في قاعدة البيانات.")
    elif res == "banned":
        await message.answer(f"تم حظر المستخدم 🚫 (<code>{uid}</code>)", parse_mode="HTML")
    else:
        await message.answer(f"تم فك الحظر عن المستخدم ✅ (<code>{uid}</code>)", parse_mode="HTML")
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
            await bot.send_message(uid, f"📢 <b>إشعار من الإدارة:</b>\n\n{esc(text)}", parse_mode="HTML")
            sent += 1
            await asyncio.sleep(0.05)
        except Exception:
            pass
    await state.clear()
    await message.answer(f"✅ تم إرسال الإذاعة إلى <code>{sent}</code> مستخدم.", parse_mode="HTML")


# --- بقية الأدوات الأساسية ---
async def fetch_ip_info(ip_raw: str) -> str:
    addr = ipaddress.ip_address(ip_raw.strip())
    if addr.is_private:
        return f"🏠 <b>العنوان:</b> <code>{addr}</code> — عنوان شبكة محلية خاصة (Private IP)."
    if not addr.is_global:
        return f"ℹ️ <b>العنوان:</b> <code>{addr}</code> — عنوان غير عام."
    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"https://ipwho.is/{addr}") as resp:
            data = await resp.json(content_type=None)
    if not data.get("success", True):
        return "❌ تعذّر تحليل العنوان حاليًا."
    conn = data.get("connection") or {}
    return (
        f"🌍 <b>تحليل عنوان IP:</b> <code>{addr}</code>\n"
        f"• <b>الموقع:</b> {esc(data.get('country') or '—')} / {esc(data.get('region') or '—')} / {esc(data.get('city') or '—')}\n"
        f"• <b>المزوّد (ISP):</b> {esc(conn.get('isp') or '—')}\n"
        f"• <b>الشبكة (ASN):</b> <code>{esc(conn.get('asn') or '—')}</code>"
    )


def eval_subnet(cidr_raw: str) -> str:
    net = ipaddress.ip_network(cidr_raw.strip(), strict=False)
    lines = [
        f"📐 <b>CIDR:</b> <code>{net.with_prefixlen}</code>",
        f"• <b>الشبكة:</b> <code>{net.network_address}</code> | <b>Prefix:</b> /{net.prefixlen}",
        f"• <b>إجمالي العناوين:</b> {net.num_addresses}",
    ]
    if net.version == 4:
        usable = max(net.num_addresses - 2, 0) if net.prefixlen < 31 else net.num_addresses
        lines.append(f"• <b>Netmask:</b> <code>{net.netmask}</code> | <b>Broadcast:</b> <code>{net.broadcast_address}</code>")
        lines.append(f"• <b>الأجهزة المتاحة:</b> {usable}")
    return "\n".join(lines)


async def trace_url(url_raw: str) -> str:
    target = url_raw.strip()
    if not re.match(r"^https?://", target, flags=re.I):
        target = "https://" + target

    hops: list[tuple[int, str, str]] = []
    current = target
    timeout = aiohttp.ClientTimeout(total=7, connect=3)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        for _ in range(7):
            parts = urllib.parse.urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("الرابط يجب أن يكون HTTP أو HTTPS.")
            if parts.username or parts.password:
                raise ValueError("الروابط التي تحتوي على بيانات دخول مرفوضة.")

            host = parts.hostname
            pinned_ip = await ensure_public_ip(host)
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path_qs = parts.path or "/"
            if parts.query:
                path_qs += f"?{parts.query}"
            ip_connect_str = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
            pinned_url = f"{parts.scheme}://{ip_connect_str}:{port}{path_qs}"
            host_header = host if not parts.port else f"{host}:{parts.port}"
            ssl_arg: object = host if parts.scheme == "https" else None

            async with session.get(
                pinned_url,
                headers={"Host": host_header, "User-Agent": "CyberSecSuite/1.1"},
                allow_redirects=False,
                server_hostname=ssl_arg,
            ) as resp:
                code = resp.status
                loc = resp.headers.get("Location")

            hops.append((code, current, pinned_ip))
            if code in (301, 302, 303, 307, 308) and loc:
                current = urllib.parse.urljoin(current, loc)
            else:
                break

    lines = ["🔗 <b>تتبع مسار الرابط الآمن:</b>"]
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
                return (
                    f"• <b>{name}:</b> {'مستخدم غالبًا ❌' if has_profile else 'غير ظاهر حاليًا (تقديري) ⚠️'}"
                )
            if status == 404:
                return f"• <b>{name}:</b> غير مستخدم غالبًا (تقديري) ⚠️"
            if status == 200:
                return f"• <b>{name}:</b> مستخدم غالبًا ❌"
            return f"• <b>{name}:</b> غير مؤكد (HTTP {status}) ⚠️"
    except Exception:
        return f"• <b>{name}:</b> تعذّر التحقق (غير مؤكد) ⚠️"


async def check_username_availability(username: str) -> str:
    clean = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,32}", clean):
        raise ValueError("صيغة اليوزر غير صالحة.")
    async with aiohttp.ClientSession() as session:
        res = await asyncio.gather(*(check_single_platform(session, n, t.format(clean)) for n, t in PLATFORMS.items()))
    return (
        f"👤 <b>فحص توفر اليوزر (نتائج تقديرية):</b> <code>@{esc(clean)}</code>\n\n"
        + "\n".join(res)
        + "\n\n<i>تنويه: فحص الويب تقديري وغير قاطع؛ قد تكون الأسماء محجوزة أو معروضة في مزادات.</i>"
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
    target = raw_target.strip().lower()
    if ALLOWED_SCAN_TARGETS and target not in ALLOWED_SCAN_TARGETS:
        cleaned_check = clean_host(target)
        if cleaned_check not in ALLOWED_SCAN_TARGETS:
            raise ValueError("الهدف غير موجود في قائمة الأهداف المسموحة (ALLOWED_SCAN_TARGETS).")

    try:
        ip_obj = ipaddress.ip_address(target)
        if not ip_obj.is_global:
            raise ValueError("يُسمح بفحص العناوين العامة المصرح بها فقط.")
        host = str(ip_obj)
        ip = host
    except ValueError as err:
        if "العناوين العامة" in str(err) or "ALLOWED_SCAN_TARGETS" in str(err):
            raise
        host = clean_host(target)
        ip = await ensure_public_ip(host)

    sem = asyncio.Semaphore(5)
    results = await asyncio.gather(*(probe_port(ip, p, sem) for p in COMMON_PORTS))
    opened = [(p, ms) for p, ok, ms in results if ok]
    if not opened:
        return f"🔌 <b>المنافذ الشائعة:</b> <code>{esc(host)}</code> — لا توجد منافذ مستجيبة."
    return f"🔌 <b>المنافذ المفتوحة:</b> <code>{esc(host)}</code> (<code>{esc(ip)}</code>)\n" + "\n".join(
        f"  🟢 <code>{p}</code> ({PORT_NAMES.get(p, 'TCP')}) — {ms} ms" for p, ms in opened
    )


def query_dns(domain: str) -> str:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    lines = [f"🔎 <b>سجلات DNS:</b> <code>{esc(domain)}</code>"]
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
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
            t = str(r).strip('"')
            if t.lower().startswith("v=spf1"):
                spf = f"موجود ✅ <code>{esc(t[:120])}</code>"
                break
    except Exception:
        pass
    try:
        for r in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            t = str(r).strip('"')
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

    low_pwd = pwd.lower()
    patterns: list[str] = []
    if any(tok in low_pwd for tok in COMMON_WEAK_TOKENS):
        patterns.append("كلمة شائعة")
    if re.search(r"(.)\1{2,}", pwd):
        patterns.append("تكرار أحرف متتالية")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", low_pwd):
        patterns.append("تسلسل نمطي")

    if patterns or length < 10 or bits < 50:
        verdict = "ضعيفة / تحتاج تحسين 🔴"
    elif bits < 75:
        verdict = "متوسطة 🟡"
    else:
        verdict = "قوية 🟢"

    pat_text = ", ".join(patterns) if patterns else "لا توجد أنماط شائعة واضحة"
    return (
        f"📏 <b>تقييم كلمة المرور التجريبية:</b>\n"
        f"• <b>الطول:</b> {length} | <b>فضاء البحث:</b> {bits} بت | <b>الإنتروبيا:</b> {round(shannon, 2)}\n"
        f"• <b>فحص الأنماط:</b> {esc(pat_text)}\n"
        f"• <b>التقييم:</b> <b>{verdict}</b>"
    )


def eval_hash(raw: str) -> str:
    clean = raw.strip()
    possible_types: list[str] = []
    for length, label in (
        (32, "MD5 / NTLM (محتمل)"),
        (40, "SHA-1 (محتمل)"),
        (64, "SHA-256 (محتمل)"),
        (128, "SHA-512 (محتمل)"),
    ):
        if re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", clean):
            possible_types.append(label)

    data = raw.encode("utf-8")
    prefix = (
        f"🔍 <b>الأنواع المحتملة حسب الطول والنمط:</b> {', '.join(possible_types)}\n\n"
        if possible_types
        else ""
    )
    return (
        f"{prefix}#️⃣ <b>بصمات التجزئة للنص المدخل:</b>\n"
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
            return f"🧩 <b>JWT Decode (بدون تحقق توقيع):</b>\n<pre>{esc(hdr[:500])}</pre>\n<pre>{esc(pay[:900])}</pre>"
        except Exception:
            pass
    if len(text) % 2 == 0 and len(text) >= 4 and re.fullmatch(r"[0-9a-fA-F]+", text):
        try:
            return f"🧩 <b>Hex Decode:</b>\n<code>{esc(bytes.fromhex(text).decode('utf-8', errors='replace')[:1000])}</code>"
        except Exception:
            pass
    try:
        dec_b64 = base64.b64decode(text.encode("ascii"), validate=True).decode("utf-8")
        if dec_b64 and all(ch.isprintable() or ch in "\r\n\t" for ch in dec_b64):
            return f"🧩 <b>Base64 Decode:</b>\n<code>{esc(dec_b64[:1000])}</code>"
    except Exception:
        pass
    return (
        f"🧩 <b>Encode:</b>\n"
        f"• <b>Base64:</b> <code>{base64.b64encode(raw.encode()).decode()[:700]}</code>\n"
        f"• <b>Hex:</b> <code>{raw.encode().hex()[:700]}</code>"
    )


# --- مشغل المعالجات الموحد ---
async def execute_tool(message: Message, state: FSMContext, func, tool_name: str, threaded: bool = False) -> None:
    allowed = await asyncio.to_thread(_touch_user_sync, message.from_user.id)
    if not allowed:
        await message.answer("⛔ تم تقييد وصولك.")
        return
    if not await allow_request(message.from_user.id):
        await message.answer("⏳ تمهل قليلًا قبل إرسال طلب جديد.")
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
        await wait_msg.edit_text("⚠️ تعذّر إتمام الطلب. تحقق من المدخلات وحاول مرة أخرى.", reply_markup=main_menu(message.from_user.id))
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
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
