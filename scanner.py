"""6-layer external scanner for detecting gambling malware, cloaking, and hidden link injections."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

REQUEST_TIMEOUT = 12

GAMBLING_PATTERN = re.compile(
    r"\b("
    r"slot\s*(?:gacor|online|88|777|138|303|5000|10000|demo|terpercaya|resmi|thailand|kamboja|server\s*thailand|qris|dana|ovo|gopay|deposit|nexus)|"
    r"gacor|judol|maxwin|auto\s*maxwin|jp\s*paus|jackpot\s*paus|anti\s*rungkad|rungkad|"
    r"pola\s*gacor|jam\s*gacor|bocoran\s*rtp|rtp\s*live|rtp\s*slot|info\s*rtp|"
    r"scatter\s*(?:hitam|slot|gratis)|perkalian\s*x500|buy\s*spin|"
    r"mahjong\s*ways(?:\s*2)?|starlight\s*princess|sweet\s*bonanza|sugar\s*rush|"
    r"wild\s*west\s*gold|aztec\s*gems|koi\s*gate|spaceman\s*slot|kakek\s*zeus|"
    r"gates\s*of\s*olympus|gates\s*of\s*gatot\s*kaca|"
    r"pragmatic\s*play|pg\s*soft|pgsoft|habanero\s*slot|joker123|joker\s*gaming|"
    r"spadegaming|idn\s*play|idnplay|idn\s*poker|idnpoker|pkv\s*games|nexus\s*engine|"
    r"infini88|mpo\s*slot|mpoplay|slot88|"
    r"judi\s*(?:online|bola|slot|togel|casino)|situs\s*(?:judi|gacor|slot|togel)|"
    r"agen\s*(?:judi|bola)|daftar\s*judi|bandar\s*(?:togel|judi|slot|bola)|"
    r"taruhan\s*bola|live\s*casino|casino\s*online|baccarat\s*online|roulette\s*online|"
    r"sicbo\s*online|sabung\s*ayam|sv388|s128|dominoqq|bandarqq|aduqq|ceme\s*online|"
    r"capsa\s*susun|poker\s*online|tembak\s*ikan|"
    r"togel\s*(?:online|hari\s*ini|hongkong|singapore|sidney|sdy|hk|sgp|macau|4d)|"
    r"4d\s*togel|toto\s*macau|toto\s*togel|bo\s*togel|bo\s*terpercaya|bo\s*resmi|"
    r"keluaran\s*(?:hk|sgp|sdy|macau)|data\s*(?:hk|sgp|sdy)|paito\s*warna|"
    r"prediksi\s*togel|syair\s*togel|"
    r"sbobet|ibcbet|maxbet|nova88|cmd368|saba\s*sports|mix\s*parlay|score808|"
    r"link\s*(?:gacor|slot)|link\s*alternatif\s*(?:slot|judi|togel|sbobet)|"
    r"deposit\s*pulsa|deposit\s*qris|depo\s*(?:5k|10k|5000|10000)|"
    r"garansi\s*kekalahan|bonus\s*new\s*member\s*100|rollingan\s*mingguan|cashback\s*kekalahan"
    r")\b",
    re.I,
)

SUSPICIOUS_JS_PATTERN = re.compile(
    r"(linkdukkan|createElement\(['\"]a['\"]\)|rel\s*=\s*['\"]sponsored['\"]|"
    r"eval\s*\(\s*atob|fromCharCode|document\.write\s*\(\s*unescape)",
    re.I,
)

HIDDEN_CSS_PATTERN = re.compile(
    r"(\.[a-z0-9_-]*(?:link|seo|sponsor|backlink|dukkan)[a-z0-9_-]*\s*\{[^}]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|left\s*:\s*-\d{3,}px)[^}]*\})",
    re.I,
)

INLINE_HIDDEN_STYLE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|"
    r"font-size\s*:\s*0|left\s*:\s*-\d{3,}px|top\s*:\s*-\d{3,}px)",
    re.I,
)

OBFUSCATED_INLINE_JS = re.compile(
    r"(eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|"
    r"eval\s*\(\s*atob\s*\(|String\.fromCharCode\s*\([^)]{20,}\)|"
    r"document\.write\s*\(\s*unescape\s*\()",
    re.I,
)

TRUSTED_SCRIPT_DOMAINS = (
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "ajax.googleapis.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "s.w.org",
    "stats.wp.com",
    "youtube.com",
    "www.youtube.com",
    "static.cloudflareinsights.com",
)

PERSONAS = [
    ("Normal", {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}),
    ("SearchBot", {"User-Agent": "Googlebot/2.1 (+http://www.google.com/bot.html)"}),
    ("BingBot", {"User-Agent": "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"}),
    (
        "MobileReferer",
        {
            "User-Agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36",
            "Referer": "https://www.google.com/",
        },
    ),
]


@dataclass
class ScanReport:
    """Structured security scan result for a single domain."""

    url: str
    status: str = "AMAN"  # AMAN | WASPADA | TERINFEKSI | ERROR
    findings: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    title: str = "-"


def normalize_url(domain: str) -> str:
    """Ensure a domain string has an https:// scheme and no trailing slash."""
    cleaned = domain.strip().rstrip("/")
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    return cleaned


def _extract_title(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    if soup.title and soup.title.string:
        return " ".join(soup.title.string.split())
    return "-"


def _fetch(url: str, headers: dict[str, str] | None = None) -> requests.Response | None:
    try:
        return requests.get(
            url,
            headers=headers or PERSONAS[0][1],
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
    except requests.RequestException:
        return None


def _check_cloaking_and_keywords(url: str, report: ScanReport) -> str | None:
    """Compare responses across normal and bot personas to catch cloaking."""
    baseline_html: str | None = None
    baseline_len = 0
    baseline_title = "-"

    for label, headers in PERSONAS:
        resp = _fetch(url, headers)
        if resp is None:
            if label == "Normal":
                report.status = "ERROR"
                report.findings.append("Gagal terhubung ke server (timeout/SSL/DNS).")
                return None
            continue

        html = resp.text
        title = _extract_title(html)
        matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(html)))

        if label == "Normal":
            baseline_html = html
            baseline_len = len(html)
            baseline_title = title
            report.title = title
            if resp.url and urlparse(resp.url).netloc != urlparse(url).netloc:
                report.status = "WASPADA"
                report.findings.append(f"Redirect ke domain lain: {resp.url}")
        else:
            size_diff = abs(len(html) - baseline_len)
            if title != baseline_title or (baseline_len > 0 and size_diff > max(5000, baseline_len * 0.25)):
                report.status = "TERINFEKSI" if matches else "WASPADA"
                report.findings.append(
                    f"Indikasi Cloaking pada {label}: title='{title[:80]}', "
                    f"selisih ukuran={size_diff} byte"
                )

        if matches:
            report.status = "TERINFEKSI"
            report.findings.append(f"Kata kunci judi pada {label}: {', '.join(matches[:8])}")

    report.details.append(f"Cloaking & Title: {baseline_len:,} byte | {baseline_title[:70]}")
    return baseline_html


def _check_external_scripts_and_css(url: str, html: str, report: ScanReport) -> None:
    """Inspect external scripts for dormant link injection and hidden CSS blocks."""
    base_host = urlparse(url).netloc
    soup = BeautifulSoup(html, "html.parser")

    for style_tag in soup.find_all("style"):
        css_text = style_tag.string or ""
        css_match = HIDDEN_CSS_PATTERN.search(css_text)
        if css_match:
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append(f"CSS menyembunyikan elemen link mencurigakan: {css_match.group(1)[:100]}")

    for script in soup.find_all("script", src=True):
        src = script["src"].strip()
        if not src.startswith(("http://", "https://")):
            continue
        script_host = urlparse(src).netloc.lower()
        if script_host == base_host or any(script_host.endswith(d) for d in TRUSTED_SCRIPT_DOMAINS):
            continue

        js_resp = _fetch(src)
        if js_resp and js_resp.status_code == 200:
            if SUSPICIOUS_JS_PATTERN.search(js_resp.text) or GAMBLING_PATTERN.search(js_resp.text):
                report.status = "TERINFEKSI"
                report.findings.append(f"Skrip eksternal berbahaya terdeteksi: {src}")
            else:
                if report.status == "AMAN":
                    report.status = "WASPADA"
                report.findings.append(f"Skrip eksternal di luar whitelist: {src}")
        else:
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append(f"Skrip eksternal tidak dikenal (gagal diakses): {src}")

    for iframe in soup.find_all("iframe", src=True):
        src = iframe["src"].strip()
        if not src.startswith(("http://", "https://")):
            continue
        if src.startswith("https://www.google.com/maps/embed"):
            continue
        iframe_host = urlparse(src).netloc.lower()
        if iframe_host != base_host and not any(iframe_host.endswith(d) for d in TRUSTED_SCRIPT_DOMAINS):
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append(f"Iframe eksternal di luar whitelist: {src}")

    ext_count = sum(
        1
        for s in soup.find_all("script", src=True)
        if s["src"].strip().startswith(("http://", "https://"))
        and urlparse(s["src"].strip()).netloc.lower() != base_host
    )
    report.details.append(f"Skrip Eksternal: {ext_count} ditemukan")


def _check_inline_threats(url: str, html: str, report: ScanReport) -> None:
    """Inspect inline scripts, hidden external anchors, and meta-refresh redirects."""
    base_host = urlparse(url).netloc.lower()
    soup = BeautifulSoup(html, "html.parser")

    for script in soup.find_all("script", src=False):
        code = script.string or ""
        if OBFUSCATED_INLINE_JS.search(code):
            report.status = "TERINFEKSI"
            report.findings.append("Inline script obfuscation terdeteksi (eval/atob/fromCharCode).")
            break

    hidden_ext_links: list[str] = []
    for tag in soup.find_all(style=True):
        if not INLINE_HIDDEN_STYLE.search(tag.get("style", "")):
            continue
        anchors = [tag] if tag.name == "a" else tag.find_all("a", href=True)
        for a in anchors:
            href = (a.get("href") or "").strip()
            if href.startswith(("http://", "https://")) and urlparse(href).netloc.lower() != base_host:
                hidden_ext_links.append(href)
    if hidden_ext_links:
        report.status = "TERINFEKSI"
        report.findings.append(
            f"Tautan eksternal tersembunyi (inline style): {', '.join(hidden_ext_links[:3])}"
        )

    for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}):
        content = meta.get("content", "")
        m = re.search(r"url\s*=\s*['\"]?(https?://[^'\"\s>]+)", content, re.I)
        if m and urlparse(m.group(1)).netloc.lower() != base_host:
            report.status = "TERINFEKSI"
            report.findings.append(f"Meta-refresh redirect ke luar domain: {m.group(1)}")

    report.details.append(
        f"Inline Threat Check: {'bersih' if not hidden_ext_links else f'{len(hidden_ext_links)} hidden link'}"
    )


def _check_outbound_and_noscript(url: str, html: str, report: ScanReport) -> None:
    """Audit outbound external anchors, rel=sponsored links, and noscript spam."""
    base_host = urlparse(url).netloc.lower()
    soup = BeautifulSoup(html, "html.parser")

    suspicious_anchors: list[str] = []
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href.startswith(("http://", "https://")):
            continue
        host = urlparse(href).netloc.lower()
        if host == base_host or host.endswith(".unej.ac.id"):
            continue
        rel = " ".join(a.get("rel") or []).lower()
        text = " ".join(a.get_text(" ").split())
        if "sponsored" in rel or GAMBLING_PATTERN.search(text) or GAMBLING_PATTERN.search(href):
            suspicious_anchors.append(f"{href} ({text[:30]})")

    if suspicious_anchors:
        report.status = "TERINFEKSI"
        report.findings.append(f"Outbound anchor mencurigakan: {', '.join(suspicious_anchors[:3])}")

    noscript_hits: list[str] = []
    for ns in soup.find_all("noscript"):
        ns_text = ns.get_text(" ")
        matches = GAMBLING_PATTERN.findall(ns_text)
        if matches:
            noscript_hits.extend(m.lower() for m in matches)
    if noscript_hits:
        report.status = "TERINFEKSI"
        report.findings.append(f"Spam tersembunyi di <noscript>: {', '.join(sorted(set(noscript_hits))[:5])}")


def _check_feeds_and_headers(url: str, report: ScanReport) -> None:
    """Inspect RSS/comment feeds and HTTP response headers for anomalies."""
    normal_resp = _fetch(url, PERSONAS[0][1])
    if normal_resp:
        missing_sec = [
            h for h in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options")
            if h not in normal_resp.headers
        ]
        x_redir = normal_resp.headers.get("X-Redirect-By", "")
        if x_redir:
            report.details.append(f"Header X-Redirect-By: {x_redir}")
        report.details.append(
            "Header Keamanan: lengkap"
            if not missing_sec
            else f"Header Keamanan belum ada: {', '.join(missing_sec)}"
        )

    feed_hits: list[str] = []
    for feed_path in ("/feed/", "/comments/feed/"):
        resp = _fetch(f"{url}{feed_path}")
        if resp and resp.status_code == 200:
            matches = GAMBLING_PATTERN.findall(resp.text)
            if matches:
                report.status = "TERINFEKSI"
                feed_hits.append(f"{feed_path}: {', '.join(sorted(set(m.lower() for m in matches))[:4])}")
    if feed_hits:
        report.findings.append(f"Spam di RSS Feed: {' | '.join(feed_hits)}")


def _check_sitemaps_and_wp_api(url: str, report: ScanReport) -> None:
    """Scan robots.txt, sitemaps, and public WordPress REST API for spam."""
    checked_paths: list[str] = []
    sub_sitemaps: list[str] = []
    for path in ("/robots.txt", "/wp-sitemap.xml", "/sitemap.xml"):
        resp = _fetch(f"{url}{path}")
        if resp and resp.status_code == 200:
            checked_paths.append(path)
            text_to_scan = resp.text
            if path == "/robots.txt":
                # Ignore # comment lines written by admins (e.g. documentation notes)
                text_to_scan = "\n".join(
                    line for line in resp.text.splitlines() if not line.lstrip().startswith("#")
                )
            matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(text_to_scan)))
            if matches:
                report.status = "TERINFEKSI"
                report.findings.append(f"Spam terdeteksi di {path}: {', '.join(matches[:6])}")
            if path.endswith(".xml"):
                locs = re.findall(r"<loc>\s*(https?://[^<\s]+\.xml)\s*</loc>", resp.text, re.I)
                sub_sitemaps.extend(locs[:2])

    sub_sitemaps = list(dict.fromkeys(sub_sitemaps))
    for sm_url in sub_sitemaps[:5]:
        sm_resp = _fetch(sm_url)
        if sm_resp and sm_resp.status_code == 200:
            sm_matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(sm_resp.text)))
            if sm_matches:
                report.status = "TERINFEKSI"
                report.findings.append(f"Spam di sub-sitemap ({sm_url}): {', '.join(sm_matches[:5])}")

    wp_api_ok: list[str] = []
    for ep in ("/wp-json/wp/v2/posts?per_page=15", "/wp-json/wp/v2/pages?per_page=15"):
        resp = _fetch(f"{url}{ep}")
        if resp and resp.status_code == 200:
            try:
                items = resp.json()
            except ValueError:
                continue
            if not isinstance(items, list):
                continue
            wp_api_ok.append(ep.split("?")[0].split("/")[-1])
            for item in items:
                content = (
                    item.get("title", {}).get("rendered", "")
                    + " "
                    + item.get("content", {}).get("rendered", "")
                )
                matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(content)))
                if matches:
                    report.status = "TERINFEKSI"
                    report.findings.append(
                        f"Konten WP API mencurigakan ({item.get('link', ep)}): {', '.join(matches[:5])}"
                    )

    report.details.append(
        f"Sitemap/Robots: {', '.join(checked_paths) if checked_paths else 'tidak tersedia'} | "
        f"WP API: {', '.join(wp_api_ok) if wp_api_ok else 'non-WP/tertutup'}"
    )


def _check_subpages_and_backdoor_paths(url: str, html: str, report: ScanReport) -> None:
    """Crawl top internal subpages for hidden spam and probe common doorway/listing paths."""
    base_host = urlparse(url).netloc.lower()
    soup = BeautifulSoup(html, "html.parser")

    internal_links: list[str] = []
    seen = {url, f"{url}/"}
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith("/"):
            href = f"{url}{href}"
        if not href.startswith(("http://", "https://")):
            continue
        parsed = urlparse(href)
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
        if parsed.netloc.lower() == base_host and clean not in seen and not parsed.path.lower().endswith(
            (".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip", ".webp", ".svg")
        ):
            seen.add(clean)
            internal_links.append(clean)
        if len(internal_links) >= 15:
            break

    def _scan_subpage(link: str) -> tuple[bool, list[str]]:
        local_findings: list[str] = []
        bot_resp = _fetch(link, PERSONAS[1][1])
        if not bot_resp or bot_resp.status_code != 200:
            return False, local_findings
        matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(bot_resp.text)))
        if matches:
            local_findings.append(f"Spam di sub-halaman ({link}): {', '.join(matches[:5])}")
        return True, local_findings

    subpages_checked = 0
    with ThreadPoolExecutor(max_workers=5) as pool:
        for ok, sub_findings in pool.map(_scan_subpage, internal_links):
            if ok:
                subpages_checked += 1
            if sub_findings:
                report.status = "TERINFEKSI"
                report.findings.extend(sub_findings)

    # Compare Normal vs SearchBot on top 3 subpages to catch subpage-only cloaking
    for link in internal_links[:3]:
        norm_r = _fetch(link, PERSONAS[0][1])
        bot_r = _fetch(link, PERSONAS[1][1])
        if norm_r and bot_r and norm_r.status_code == 200 and bot_r.status_code == 200:
            if _extract_title(norm_r.text) != _extract_title(bot_r.text):
                report.status = "TERINFEKSI"
                report.findings.append(f"Cloaking sub-halaman terdeteksi: {link}")

    doorway_hits: list[str] = []
    probe_paths = (
        "/slot/",
        "/gacor/",
        "/slot-gacor/",
        "/togel/",
        "/judi/",
        "/casino/",
        "/amp/",
        "/wp-content/uploads/",
        "/wp-content/plugins/",
    )
    for path in probe_paths:
        resp = _fetch(f"{url}{path}", PERSONAS[1][1])
        if resp and resp.status_code == 200:
            if path in ("/wp-content/uploads/", "/wp-content/plugins/") and "Index of /" in resp.text:
                if report.status == "AMAN":
                    report.status = "WASPADA"
                report.findings.append(f"Directory listing terbuka pada {path}")
            elif path not in ("/wp-content/uploads/", "/wp-content/plugins/"):
                matches = GAMBLING_PATTERN.findall(resp.text)
                if matches:
                    report.status = "TERINFEKSI"
                    doorway_hits.append(path)
    if doorway_hits:
        report.findings.append(f"Halaman doorway judi aktif: {', '.join(doorway_hits)}")

    report.details.append(
        f"Deep Crawl: {subpages_checked} sub-halaman + {len(probe_paths)} path doorway diperiksa"
    )


def scan_domain(domain: str) -> ScanReport:
    """Run all 6 inspection layers on a single domain."""
    url = normalize_url(domain)
    report = ScanReport(url=url)

    html = _check_cloaking_and_keywords(url, report)
    if html is None:
        return report

    _check_external_scripts_and_css(url, html, report)
    _check_inline_threats(url, html, report)
    _check_outbound_and_noscript(url, html, report)
    _check_feeds_and_headers(url, report)
    _check_sitemaps_and_wp_api(url, report)
    _check_subpages_and_backdoor_paths(url, html, report)
    return report
