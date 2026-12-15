# MONITOR-WEB

Sistem pemantauan keamanan website 6 lapis untuk mendeteksi penyusupan judi online (*cloaking*, *hidden link injection*, kata kunci spam, skrip eksternal mencurigakan, sitemap, dan WP REST API) dengan laporan otomatis setiap **Senin pukul 07:00 WIB** ke Telegram (`@monitorwebunej_bot`).

## Daftar File
- `scanner.py` — Mesin pemindai 6 lapis
- `weekly_report.py` — Skrip laporan mingguan untuk GitHub Actions
- `bot.py` — Bot Telegram interaktif (`/add`, `/remove`, `/list`, `/scan`) jika dijalankan di VPS/server 24/7
- `domains.json` — Daftar domain yang dipantau
- `.github/workflows/weekly_scan.yml` — Jadwal otomatis GitHub Actions setiap Senin 07:00 WIB

## Cara Setup di GitHub (`viperninepro/MONITOR-WEB`)
1. Push folder ini ke repository `https://github.com/viperninepro/MONITOR-WEB.git`.
2. Buka **Settings → Secrets and variables → Actions** di GitHub, lalu tambahkan 2 *Repository Secrets*:
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID` (`559533762`)
3. Pastikan Anda sudah mengirim `/start` ke `@monitorwebunej_bot` di Telegram.
4. Buka tab **Actions → Weekly Website Security Scan → Run workflow** untuk uji coba pertama.
