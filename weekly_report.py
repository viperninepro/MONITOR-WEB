"""One-shot weekly security report runner for GitHub Actions / cron."""

from __future__ import annotations

import html
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import pytz
import requests

from scanner import ScanReport, scan_domain

TIMEZONE = pytz.timezone(os.getenv("TIMEZONE", "Asia/Jakarta"))
DOMAINS_FILE = Path(__file__).parent / "domains.json"


def _load_domains() -> list[str]:
    if not DOMAINS_FILE.exists():
        return []
    return json.loads(DOMAINS_FILE.read_text(encoding="utf-8")).get("domains", [])


def _format_report(reports: list[ScanReport]) -> str:
    now_str = datetime.now(TIMEZONE).strftime("%d %b %Y %H:%M WIB")
    icons = {"AMAN": "✅", "WASPADA": "⚠️", "TERINFEKSI": "🚨", "ERROR": "❌"}
    lines = [f"🛡️ <b>Laporan Keamanan Website (30 Lapis Maximum Forensics)</b>\n🕒 {html.escape(now_str)}\n"]

    for rep in reports:
        icon = icons.get(rep.status, "❔")
        lines.append(f"{icon} <b>{html.escape(rep.status)}</b> — <code>{html.escape(rep.url)}</code>")
        if rep.findings:
            for item in rep.findings[:8]:
                lines.append(f"   🚨 {html.escape(item)}")
        else:
            lines.append("   • Bersih (tidak ditemukan indikasi judi online)")
        for detail in rep.details:
            lines.append(f"   • {html.escape(detail)}")
        if rep.status in ("TERINFEKSI", "WASPADA"):
            preview_url = f"https://monweb.boyblade.my.id/preview?url={quote(rep.url, safe='')}"
            lines.append(f'   🔎 <a href="{html.escape(preview_url)}">Lihat Bukti Tampilan Bot (Preview)</a>')
        lines.append("")

    return "\n".join(lines).strip()


def _send_telegram(token: str, chat_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    chunks = [text[i : i + 3800] for i in range(0, len(text), 3800)]
    for chunk in chunks:
        resp = requests.post(
            url,
            json={
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=15,
        )
        resp.raise_for_status()


def main() -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("REPLY_CHAT_ID", "").strip() or os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        raise RuntimeError("TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID wajib diisi.")

    target_domain = os.getenv("TARGET_DOMAIN", "").strip()
    domains = [target_domain] if target_domain else _load_domains()
    if not domains:
        raise RuntimeError("Daftar domain di domains.json kosong.")

    with ThreadPoolExecutor(max_workers=8) as pool:
        reports = list(pool.map(scan_domain, domains))

    message = _format_report(reports)
    _send_telegram(token, chat_id, message)
    print(message)


if __name__ == "__main__":
    main()
