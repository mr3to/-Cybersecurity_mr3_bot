import asyncio
import base64
import hashlib
import json
import math
import os
import re
import secrets
import socket
import ssl
import string
import urllib.parse
from collections import Counter
from datetime import datetime, timezone

import aiohttp
import dns.resolver
from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

TOKEN = os.getenv("BOT_TOKEN", "")
dp = Dispatcher()

# سجل آخر 8 عمليات لكل مستخدم
user_history: dict[int, list[str]] = {}

# منافذ شائعة للفحص السريع الآمن (غير التدميري)
COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 8080, 8443]
PORT_NAMES = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "Submission",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


class BotStates(StatesGroup):
    waiting_ip = State()
    waiting_dns = State()
    waiting_ssl = State()
    waiting_mail = State()
    waiting_ports = State()
    waiting_pass = State()
    waiting_hash = State()
    waiting_codec = State()


def log_action(user_id: int, label: str) -> None:
    items = user_history.setdefault(user_id, [])
    now = datetime.now().strftime("%H:%M")
    items.insert(0, f"[{now}] {label}")
    del items[8:]


def main_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🌐 فحص IP", callback_data="act_ip"),
                InlineKeyboardButton(text="🔌 فحص منافذ TCP", callback_data="act_ports"),
            ],
            [
                InlineKeyboardButton(text="🔎 سجلات DNS", callback_data="act_dns"),
                InlineKeyboardButton(text="📧 SPF / DMARC", callback_data="act_mail"),
            ],
            [
                InlineKeyboardButton(text="🔒 SSL وترويسات", callback_data="act_ssl"),
                InlineKeyboardButton(text="🧩 ترميز / JWT", callback_data="act_codec"),
            ],
            [
                InlineKeyboardButton(text="🔑 توليد كلمة مرور", callback_data="act_genpass"),
                InlineKeyboardButton(text="📏 قوة كلمة المرور", callback_data="act_pass"),
            ],
            [
                InlineKeyboardButton(text="#️⃣ Hash وتحليل", callback_data="act_hash"),
                InlineKeyboardButton(text="📜 سجل العمليات", callback_data="act_history"),
            ],
        ]
    )


def clean_target(raw: str) -> str:
    val = raw.strip().lower()
    val = re.sub(r"^https?://", "", val)
    return val.split("/")[0].split(":")[0]


# --- الأوامر الأساسية ---
@dp.message(CommandStart())
async def cmd_start(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer(
        "🛡️ <b>CyberSec Toolkit Bot</b>\n\n"
        "منظومة أدوات أمن سيبراني وشبكات متكاملة.\n"
        "اختر أداة من القائمة أو أرسل /cancel لإلغاء أي وضع إدخال.\n\n"
        "<i>تنويه: استخدم الفحوصات الشبكية على الأهداف المصرح بها ولأغراض التعلّم فقط.</i>",
        reply_markup=main_menu(),
        parse_mode="HTML",
    )


@dp.message(Command("cancel"))
async def cmd_cancel(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer("✅ تم إلغاء الوضع الحالي.", reply_markup=main_menu())


# --- تفعيل الحالات عبر الأزرار ---
@dp.callback_query(F.data == "act_ip")
async def cb_ip(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_ip)
    await callback.message.answer("🌐 أرسل عنوان <b>IPv4</b> أو <b>IPv6</b> (مثال: <code>1.1.1.1</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_ports")
async def cb_ports(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_ports)
    await callback.message.answer(
        "🔌 أرسل نطاقًا أو IP مصرحًا به لفحص المنافذ الشائعة (مثال: <code>scanme.nmap.org</code>):",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_dns")
async def cb_dns(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_dns)
    await callback.message.answer("🔎 أرسل اسم النطاق (مثال: <code>example.com</code>):", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_mail")
async def cb_mail(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_mail)
    await callback.message.answer("📧 أرسل اسم النطاق لفحص سجلات <b>SPF</b> و<b>DMARC</b> و<b>MX</b>:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_ssl")
async def cb_ssl(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_ssl)
    await callback.message.answer("🔒 أرسل اسم النطاق لفحص شهادة <b>SSL/TLS</b> وترويسات الأمان:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_codec")
async def cb_codec(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_codec)
    await callback.message.answer(
        "🧩 أرسل نصًا أو <b>Base64</b> أو <b>Hex</b> أو <b>JWT Token</b> لتحويله أو قراءته:",
        parse_mode="HTML",
    )
    await callback.answer()


@dp.callback_query(F.data == "act_genpass")
async def cb_genpass(callback: CallbackQuery) -> None:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+="
    pwd = "".join(secrets.choice(alphabet) for _ in range(20))
    log_action(callback.from_user.id, "توليد كلمة مرور (20 حرفًا)")
    await callback.message.answer(
        f"🔑 <b>كلمة مرور قوية (20 حرفًا):</b>\n<code>{pwd}</code>",
        parse_mode="HTML",
        reply_markup=main_menu(),
    )
    await callback.answer()


@dp.callback_query(F.data == "act_pass")
async def cb_pass(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_pass)
    await callback.message.answer("📏 أرسل كلمة مرور <b>تجريبية</b> لحساب الإنتروبيا وقوة التحمل:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_hash")
async def cb_hash(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(BotStates.waiting_hash)
    await callback.message.answer("#️⃣ أرسل نصًا لتوليد <b>MD5 / SHA1 / SHA256 / SHA512</b> أو أرسل Hash للتعرّف عليه:", parse_mode="HTML")
    await callback.answer()


@dp.callback_query(F.data == "act_history")
async def cb_history(callback: CallbackQuery) -> None:
    items = user_history.get(callback.from_user.id, [])
    text = "📜 سجل عملياتك فارغ حاليًا." if not items else "📜 <b>آخر العمليات:</b>\n\n" + "\n".join(f"• {x}" for x in items)
    await callback.message.answer(text, parse_mode="HTML", reply_markup=main_menu())
    await callback.answer()


# --- محركات الفحص ---
async def fetch_ip_info(ip: str) -> str:
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,mobile,proxy,hosting,query"
    async with aiohttp.ClientSession() as session:
        async with session.get(url, timeout=8) as resp:
            data = await resp.json()
    if data.get("status") != "success":
        return "❌ تعذّر تحليل العنوان. تأكد من كتابة عنوان IP صحيح."
    flags = []
    if data.get("proxy"):
        flags.append("Proxy/VPN")
    if data.get("hosting"):
        flags.append("Hosting/Datacenter")
    if data.get("mobile"):
        flags.append("Mobile")
    flag_str = ", ".join(flags) if flags else "قياسي"
    return (
        f"🌐 <b>تحليل عنوان IP:</b> <code>{data.get('query')}</code>\n"
        f"• <b>الموقع:</b> {data.get('country')} — {data.get('regionName')} — {data.get('city')}\n"
        f"• <b>المزوّد (ISP):</b> {data.get('isp')}\n"
        f"• <b>المنظمة:</b> {data.get('org')}\n"
        f"• <b>الشبكة (ASN):</b> <code>{data.get('as')}</code>\n"
        f"• <b>تصنيف العنوان:</b> {flag_str}"
    )


async def probe_single_port(host: str, port: int, timeout: float = 1.5) -> tuple[int, bool, float]:
    start = asyncio.get_running_loop().time()
    try:
        conn = asyncio.open_connection(host, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout)
        elapsed = (asyncio.get_running_loop().time() - start) * 1000
        writer.close()
        await writer.wait_closed()
        return port, True, round(elapsed, 1)
    except Exception:
        return port, False, 0.0


async def scan_common_ports(target: str) -> str:
    try:
        ip = await asyncio.to_thread(socket.gethostbyname, target)
    except Exception:
        return f"❌ تعذّر الوصول إلى الهدف <code>{target}</code>."

    tasks = [probe_single_port(ip, p) for p in COMMON_PORTS]
    results = await asyncio.gather(*tasks)
    open_ports = [(p, ms) for p, is_open, ms in results if is_open]

    lines = [
        f"🔌 <b>فحص المنافذ الشائعة للهدف:</b> <code>{target}</code> (<code>{ip}</code>)\n",
    ]
    if open_ports:
        lines.append("<b>المنافذ المفتوحة المستجيبة:</b>")
        for p, ms in open_ports:
            svc = PORT_NAMES.get(p, "TCP")
            lines.append(f"  🟢 <code>{p}</code> ({svc}) — {ms} ms")
    else:
        lines.append("لم تستجب أي من المنافذ الشائعة ضمن مهلة الفحص السريع.")
    return "\n".join(lines)


def query_dns(domain: str) -> str:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 4
    out = [f"🔎 <b>سجلات DNS:</b> <code>{domain}</code>\n"]
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            ans = resolver.resolve(domain, rtype)
            vals = [str(r).strip('"').rstrip(".") for r in ans][:3]
            out.append(f"• <b>{rtype}:</b> <code>{' | '.join(vals)}</code>")
        except Exception:
            out.append(f"• <b>{rtype}:</b> غير متوفر")
    return "\n".join(out)


def query_mail_auth(domain: str) -> str:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 4
    spf = "غير موجود ❌"
    dmarc = "غير موجود ❌"
    mx_list = []

    try:
        for r in resolver.resolve(domain, "MX"):
            mx_list.append(str(r.exchange).rstrip("."))
    except Exception:
        pass

    try:
        for r in resolver.resolve(domain, "TXT"):
            txt = str(r).strip('"')
            if txt.lower().startswith("v=spf1"):
                spf = f"موجود ✅\n  <code>{txt[:140]}</code>"
                break
    except Exception:
        pass

    try:
        for r in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            txt = str(r).strip('"')
            if txt.lower().startswith("v=dmarc1"):
                dmarc = f"موجود ✅\n  <code>{txt[:140]}</code>"
                break
    except Exception:
        pass

    mx_text = ", ".join(mx_list[:3]) if mx_list else "لا يوجد"
    return (
        f"📧 <b>فحص أمان البريد للنطاق:</b> <code>{domain}</code>\n\n"
        f"• <b>خوادم البريد (MX):</b> <code>{mx_text}</code>\n"
        f"• <b>سجل SPF:</b> {spf}\n"
        f"• <b>سجل DMARC:</b> {dmarc}"
    )


def inspect_ssl_cert(domain: str) -> str:
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            proto = ssock.version()
    exp_dt = datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (exp_dt - datetime.now(timezone.utc)).days
    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
    issuer_name = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "غير محدد"
    return (
        f"• <b>الجهة المصدرة:</b> {issuer_name}\n"
        f"• <b>بروتوكول TLS:</b> {proto}\n"
        f"• <b>الصلاحية المتبقية:</b> {days_left} يوم ({exp_dt.strftime('%Y-%m-%d')})"
    )


async def inspect_ssl_and_headers(domain: str) -> str:
    lines = [f"🔒 <b>فحص SSL وترويسات HTTP:</b> <code>{domain}</code>\n"]
    try:
        lines.append(await asyncio.to_thread(inspect_ssl_cert, domain))
    except Exception:
        lines.append("• <b>شهادة SSL:</b> تعذّر التحقق من المنفذ 443 ❌")

    headers_to_check = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"https://{domain}", timeout=7, allow_redirects=True) as resp:
                lines.append(f"• <b>حالة HTTP:</b> {resp.status}\n\n<b>ترويسات الحماية:</b>")
                for h in headers_to_check:
                    mark = "✅" if h in resp.headers else "❌"
                    lines.append(f"  {mark} <code>{h}</code>")
    except Exception:
        lines.append("\n⚠️ تعذّر قراءة ترويسات الموقع عبر HTTPS.")
    return "\n".join(lines)


def eval_password(pwd: str) -> str:
    length = len(pwd)
    counts = Counter(pwd)
    shannon = -sum((c / length) * math.log2(c / length) for c in counts.values()) if length else 0.0

    pool = (
        (26 if re.search(r"[a-z]", pwd) else 0)
        + (26 if re.search(r"[A-Z]", pwd) else 0)
        + (10 if re.search(r"\d", pwd) else 0)
        + (32 if re.search(r"[^A-Za-z0-9]", pwd) else 0)
    )
    space_bits = round(length * math.log2(pool), 1) if pool else 0.0

    if length < 8 or space_bits < 40:
        verdict = "ضعيفة 🔴"
    elif space_bits < 65:
        verdict = "متوسطة 🟡"
    elif space_bits < 90:
        verdict = "قوية 🟢"
    else:
        verdict = "عالية جدًا 🛡️"

    return (
        f"📏 <b>تقييم كلمة المرور:</b>\n"
        f"• <b>الطول:</b> {length} أحرف\n"
        f"• <b>سعة فضاء الأحرف:</b> {space_bits} بت\n"
        f"• <b>إنتروبيا شانون:</b> {round(shannon, 2)}\n"
        f"• <b>التقييم العام:</b> {verdict}"
    )


def eval_hash(text: str) -> str:
    clean = text.strip()
    matches = []
    if re.fullmatch(r"[a-fA-F0-9]{32}", clean):
        matches.append("MD5")
    if re.fullmatch(r"[a-fA-F0-9]{40}", clean):
        matches.append("SHA-1")
    if re.fullmatch(r"[a-fA-F0-9]{64}", clean):
        matches.append("SHA-256")
    if re.fullmatch(r"[a-fA-F0-9]{128}", clean):
        matches.append("SHA-512")

    raw = clean.encode("utf-8")
    header = f"🔍 <b>صيغة Hash محتملة:</b> {', '.join(matches)}\n\n" if matches else ""
    return (
        f"{header}#️⃣ <b>توليد بصمات التجزئة للنص:</b>\n"
        f"• <b>MD5:</b> <code>{hashlib.md5(raw).hexdigest()}</code>\n"
        f"• <b>SHA-1:</b> <code>{hashlib.sha1(raw).hexdigest()}</code>\n"
        f"• <b>SHA-256:</b> <code>{hashlib.sha256(raw).hexdigest()}</code>\n"
        f"• <b>SHA-512:</b> <code>{hashlib.sha512(raw).hexdigest()[:64]}...</code>"
    )


def b64url_decode(part: str) -> str:
    padded = part + "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="replace")


def eval_codec(text: str) -> str:
    raw = text.strip()
    # فحص JWT Token (ثلاثة أجزاء مفصولة بنقطة)
    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", raw):
        parts = raw.split(".")
        try:
            hdr = json.dumps(json.loads(b64url_decode(parts[0])), ensure_ascii=False, indent=2)
            pay = json.dumps(json.loads(b64url_decode(parts[1])), ensure_ascii=False, indent=2)
            return (
                f"🧩 <b>تحليل JWT Token (بدون تحقق من التوقيع):</b>\n\n"
                f"<b>Header:</b>\n<pre>{hdr[:600]}</pre>\n"
                f"<b>Payload:</b>\n<pre>{pay[:1000]}</pre>"
            )
        except Exception:
            pass

    # فحص Hex
    if len(raw) % 2 == 0 and len(raw) >= 4 and re.fullmatch(r"[0-9a-fA-F]+", raw):
        try:
            decoded_hex = bytes.fromhex(raw).decode("utf-8", errors="replace")
            return f"🧩 <b>فك ترميز Hex:</b>\n<code>{decoded_hex[:1200]}</code>"
        except Exception:
            pass

    # محاولة فك Base64 ثم توليد Base64 وHex وURL Encode
    b64_encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    hex_encoded = raw.encode("utf-8").hex()
    url_encoded = urllib.parse.quote(raw)

    decoded_b64_line = ""
    if len(raw) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=]+", raw) and len(raw) % 4 == 0:
        try:
            dec = base64.b64decode(raw.encode("ascii")).decode("utf-8", errors="replace")
            decoded_b64_line = f"• <b>فك Base64:</b> <code>{dec[:800]}</code>\n"
        except Exception:
            pass

    return (
        f"🧩 <b>أدوات الترميز والتحويل:</b>\n"
        f"{decoded_b64_line}"
        f"• <b>Base64:</b> <code>{b64_encoded[:800]}</code>\n"
        f"• <b>Hex:</b> <code>{hex_encoded[:800]}</code>\n"
        f"• <b>URL Encode:</b> <code>{url_encoded[:800]}</code>"
    )


# --- معالجة الرسائل النصية حسب الحالة ---
@dp.message(BotStates.waiting_ip, F.text)
async def handle_ip(message: Message, state: FSMContext) -> None:
    target = (message.text or "").strip()
    wait = await message.answer("⏳ جاري تحليل IP...")
    res = await fetch_ip_info(target)
    log_action(message.from_user.id, f"فحص IP: {target}")
    await state.clear()
    await wait.edit_text(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_ports, F.text)
async def handle_ports(message: Message, state: FSMContext) -> None:
    target = clean_target(message.text or "")
    wait = await message.answer("⏳ جاري فحص المنافذ الشائعة...")
    res = await scan_common_ports(target)
    log_action(message.from_user.id, f"فحص منافذ: {target}")
    await state.clear()
    await wait.edit_text(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_dns, F.text)
async def handle_dns(message: Message, state: FSMContext) -> None:
    domain = clean_target(message.text or "")
    wait = await message.answer("⏳ جاري جلب سجلات DNS...")
    res = await asyncio.to_thread(query_dns, domain)
    log_action(message.from_user.id, f"فحص DNS: {domain}")
    await state.clear()
    await wait.edit_text(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_mail, F.text)
async def handle_mail(message: Message, state: FSMContext) -> None:
    domain = clean_target(message.text or "")
    wait = await message.answer("⏳ جاري فحص سجلات البريد...")
    res = await asyncio.to_thread(query_mail_auth, domain)
    log_action(message.from_user.id, f"فحص بريد: {domain}")
    await state.clear()
    await wait.edit_text(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_ssl, F.text)
async def handle_ssl(message: Message, state: FSMContext) -> None:
    domain = clean_target(message.text or "")
    wait = await message.answer("⏳ جاري فحص SSL والترويسات...")
    res = await inspect_ssl_and_headers(domain)
    log_action(message.from_user.id, f"فحص SSL: {domain}")
    await state.clear()
    await wait.edit_text(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_pass, F.text)
async def handle_pass(message: Message, state: FSMContext) -> None:
    pwd = message.text or ""
    res = eval_password(pwd)
    log_action(message.from_user.id, "فحص قوة كلمة مرور")
    await state.clear()
    await message.answer(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_hash, F.text)
async def handle_hash(message: Message, state: FSMContext) -> None:
    txt = message.text or ""
    res = eval_hash(txt)
    log_action(message.from_user.id, "تحليل/توليد Hash")
    await state.clear()
    await message.answer(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(BotStates.waiting_codec, F.text)
async def handle_codec(message: Message, state: FSMContext) -> None:
    txt = message.text or ""
    res = eval_codec(txt)
    log_action(message.from_user.id, "تحليل/ترميز نص")
    await state.clear()
    await message.answer(res, parse_mode="HTML", reply_markup=main_menu())


@dp.message(F.text)
async def fallback_text(message: Message) -> None:
    await message.answer("اختر أداة من القائمة بالأسفل:", reply_markup=main_menu())


async def main() -> None:
    if not TOKEN:
        raise RuntimeError("لم يتم العثور على BOT_TOKEN في متغيرات البيئة")
    bot = Bot(token=TOKEN)
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
