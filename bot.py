"""Telegram Bot & Monday 07:00 WIB scheduler for domain gambling/malware monitoring."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, time as dt_time
from pathlib import Path

import pytz
from dotenv import load_dotenv
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

from scanner import ScanReport, normalize_url, scan_domain

load_dotenv()

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
REPORT_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
ALLOWED_CHAT_IDS = {
    cid.strip() for cid in os.getenv("ALLOWED_CHAT_IDS", REPORT_CHAT_ID).split(",") if cid.strip()
}
TIMEZONE = pytz.timezone(os.getenv("TIMEZONE", "Asia/Jakarta"))
DOMAINS_FILE = Path(__file__).parent / "domains.json"


def _load_domains() -> list[str]:
    if not DOMAINS_FILE.exists():
        return []
    data = json.loads(DOMAINS_FILE.read_text(encoding="utf-8"))
    return data.get("domains", [])


def _save_domains(domains: list[str]) -> None:
    DOMAINS_FILE.write_text(
        json.dumps({"domains": sorted(set(domains))}, indent=2),
        encoding="utf-8",
    )


def _is_authorized(update: Update) -> bool:
    if not ALLOWED_CHAT_IDS:
        return True
    chat_id = str(update.effective_chat.id) if update.effective_chat else ""
    return chat_id in ALLOWED_CHAT_IDS


def _format_report(reports: list[ScanReport]) -> str:
    now_str = datetime.now(TIMEZONE).strftime("%d %b %Y %H:%M WIB")
    icons = {"AMAN": "✅", "WASPADA": "⚠️", "TERINFEKSI": "🚨", "ERROR": "❌"}
    lines = [f"🛡️ *Laporan Monitoring Keamanan Website*\n🕒 {now_str}\n"]

    for rep in reports:
        icon = icons.get(rep.status, "❔")
        lines.append(f"{icon} *{rep.status}* — `{rep.url}`")
        if rep.findings:
            for item in rep.findings[:5]:
                lines.append(f"   • {item}")
        else:
            lines.append("   • Bersih (6 lapis pengecekan eksternal lolos)")
        lines.append("")

    return "\n".join(lines).strip()


async def _run_full_scan(domains: list[str]) -> str:
    loop = asyncio.get_running_loop()
    tasks = [loop.run_in_executor(None, scan_domain, d) for d in domains]
    reports = await asyncio.gather(*tasks)
    return _format_report(list(reports))


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    await update.message.reply_text(
        "Halo! Saya bot monitoring penyusupan judi online & malware.\n\n"
        "Perintah tersedia:\n"
        "• /add <domain> — Tambah domain ke daftar pantau\n"
        "• /remove <domain> — Hapus domain\n"
        "• /list — Lihat daftar domain\n"
        "• /scan [domain] — Cek sekarang (semua atau 1 domain)\n\n"
        "Laporan otomatis dikirim setiap *Senin pukul 07:00 WIB*.",
        parse_mode="Markdown",
    )


async def cmd_add(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if not context.args:
        await update.message.reply_text("Contoh: `/add https://ilkom.unej.ac.id`", parse_mode="Markdown")
        return

    url = normalize_url(context.args[0])
    domains = _load_domains()
    if url in domains:
        await update.message.reply_text(f"Domain `{url}` sudah ada di daftar.", parse_mode="Markdown")
        return

    domains.append(url)
    _save_domains(domains)
    await update.message.reply_text(f"✅ Berhasil menambahkan `{url}` ke monitoring.", parse_mode="Markdown")


async def cmd_remove(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    if not context.args:
        await update.message.reply_text("Contoh: `/remove https://ilkom.unej.ac.id`", parse_mode="Markdown")
        return

    url = normalize_url(context.args[0])
    domains = _load_domains()
    if url not in domains:
        await update.message.reply_text(f"Domain `{url}` tidak ditemukan di daftar.", parse_mode="Markdown")
        return

    domains = [d for d in domains if d != url]
    _save_domains(domains)
    await update.message.reply_text(f"🗑️ Domain `{url}` dihapus dari monitoring.", parse_mode="Markdown")


async def cmd_list(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    domains = _load_domains()
    if not domains:
        await update.message.reply_text("Belum ada domain yang dipantau. Gunakan `/add <domain>`.", parse_mode="Markdown")
        return

    body = "\n".join(f"{i}. `{d}`" for i, d in enumerate(domains, 1))
    await update.message.reply_text(f"📋 *Daftar Domain Terpantau ({len(domains)}):*\n{body}", parse_mode="Markdown")


async def cmd_scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_authorized(update):
        return
    targets = [normalize_url(context.args[0])] if context.args else _load_domains()
    if not targets:
        await update.message.reply_text("Daftar domain kosong. Gunakan `/add <domain>`.", parse_mode="Markdown")
        return

    await update.message.reply_text(f"🔍 Memindai {len(targets)} domain (6 lapis pemeriksaan)...")
    report_text = await _run_full_scan(targets)
    await update.message.reply_text(report_text, parse_mode="Markdown", disable_web_page_preview=True)


async def scheduled_monday_scan(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Automatic weekly scan every Monday at 07:00 WIB."""
    if not REPORT_CHAT_ID:
        return
    domains = _load_domains()
    if not domains:
        return
    report_text = await _run_full_scan(domains)
    await context.bot.send_message(
        chat_id=REPORT_CHAT_ID,
        text=report_text,
        parse_mode="Markdown",
        disable_web_page_preview=True,
    )


def main() -> None:
    if not BOT_TOKEN:
        raise RuntimeError("TELEGRAM_BOT_TOKEN belum diatur di file .env")

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler(["start", "help"], cmd_start))
    app.add_handler(CommandHandler("add", cmd_add))
    app.add_handler(CommandHandler("remove", cmd_remove))
    app.add_handler(CommandHandler("list", cmd_list))
    app.add_handler(CommandHandler("scan", cmd_scan))

    # In python-telegram-bot v20+, days=(1,) = Monday (Sunday=0, Monday=1, ..., Saturday=6)
    app.job_queue.run_daily(
        scheduled_monday_scan,
        time=dt_time(hour=7, minute=0, tzinfo=TIMEZONE),
        days=(1,),
        name="monday_0700_wib_scan",
    )

    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
