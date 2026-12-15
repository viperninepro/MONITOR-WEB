"""24-layer ultra-deep parallel external scanner for gambling malware, cloaking, and orphan doorway pages."""

from __future__ import annotations

import base64
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import quote_plus, urlparse

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter

REQUEST_TIMEOUT = 9

GAMBLING_PATTERN = re.compile(
    r"\b("
    r"slot\s*(?:gacor|online|88|777|138|303|5000|10000|demo|terpercaya|resmi|thailand|kamboja|server\s*thailand|qris|dana|ovo|gopay|deposit|nexus)|"
    r"(?:situs|link|pola|jam|server|info|apk|bo|game)\s+gacor|gacor\s+(?:maxwin|slot|jp|jackpot|scatter|pragmatic|x500)|"
    r"judol|maxwin|auto\s*maxwin|jp\s*paus|jackpot\s*paus|slot\s+anti\s+rungkad|"
    r"bocoran\s*rtp|rtp\s*live|rtp\s*slot|info\s*rtp|"
    r"scatter\s*(?:hitam|slot|gratis)|perkalian\s*x500|buy\s*spin|"
    r"mahjong\s*ways(?:\s*2)?|starlight\s*princess|sweet\s*bonanza|sugar\s*rush|"
    r"wild\s*west\s*gold|aztec\s*gems|koi\s*gate|spaceman\s*slot|kakek\s*zeus|"
    r"gates\s*of\s*olympus|gates\s*of\s*gatot\s*kaca|"
    r"pragmatic\s*play|pg\s*soft|pgsoft|habanero\s*slot|joker123|joker\s*gaming|"
    r"spadegaming|idn\s*play|idnplay|idn\s*poker|idnpoker|pkv\s*games|nexus\s*engine|"
    r"infini88|mpo\s*slot|mpoplay|slot88|lidewapoker|dewipoker|"
    r"judi\s*(?:online|bola|slot|togel|casino)|situs\s*(?:judi|gacor|slot|togel)|"
    r"agen\s*(?:judi|bola)|daftar\s*judi|bandar\s*(?:togel|judi|slot|bola)|"
    r"taruhan\s*bola|live\s*casino|casino\s*online|baccarat\s*online|roulette\s*online|"
    r"sicbo\s*online|sabung\s*ayam|sv388|s128|dominoqq|bandarqq|aduqq|ceme\s*online|"
    r"capsa\s*susun|poker\s*(?:online|deposit)|tembak\s*ikan|"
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

JS_REDIRECT_PATTERN = re.compile(
    r"(?:window\.location|location\.href|location\.replace)\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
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

_THREAD_LOCAL = threading.local()


def _get_session() -> requests.Session:
    """Return a thread-local Session with HTTP connection pooling for TLS reuse."""
    sess = getattr(_THREAD_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=30, pool_maxsize=30)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _THREAD_LOCAL.session = sess
    return sess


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


def _extract_snippet(text: str) -> str:
    m = GAMBLING_PATTERN.search(text)
    if not m:
        return ""
    clean = " ".join(text[max(0, m.start() - 40) : min(len(text), m.end() + 40)].split())
    return clean[:90]


def _classify_keyword_hit(matches: list[str], report: ScanReport, source: str, text: str) -> None:
    if not matches:
        return
    snippet = _extract_snippet(text)
    snippet_info = f' | "{snippet}"' if snippet else ""
    if len(matches) >= 2:
        report.status = "TERINFEKSI"
        report.findings.append(f"Spam judi di {source}: {', '.join(matches[:6])}{snippet_info}")
    else:
        if report.status == "AMAN":
            report.status = "WASPADA"
        report.findings.append(f"1 kata kunci di {source} ({matches[0]}){snippet_info}")


def _fetch(url: str, headers: dict[str, str] | None = None) -> requests.Response | None:
    try:
        return _get_session().get(
            url,
            headers=headers or PERSONAS[0][1],
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
    except requests.RequestException:
        return None


def _check_cloaking_and_keywords(url: str, report: ScanReport) -> tuple[str | None, requests.Response | None]:
    """Fetch all personas in parallel and compare responses to catch cloaking."""
    with ThreadPoolExecutor(max_workers=len(PERSONAS)) as pool:
        results = list(pool.map(lambda p: (p[0], _fetch(url, p[1])), PERSONAS))

    normal_resp = results[0][1]
    if normal_resp is None:
        report.status = "ERROR"
        report.findings.append("Gagal terhubung ke server (timeout/SSL/DNS).")
        return None, None

    baseline_html = normal_resp.text
    baseline_len = len(baseline_html)
    baseline_title = _extract_title(baseline_html)
    report.title = baseline_title

    if normal_resp.url and urlparse(normal_resp.url).netloc != urlparse(url).netloc:
        report.status = "WASPADA"
        report.findings.append(f"Redirect ke domain lain: {normal_resp.url}")

    for label, resp in results:
        if resp is None:
            continue
        html = resp.text
        title = _extract_title(html)
        matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(html)))

        if label != "Normal":
            size_diff = abs(len(html) - baseline_len)
            if title != baseline_title or (baseline_len > 0 and size_diff > max(5000, baseline_len * 0.25)):
                report.status = "TERINFEKSI" if matches else "WASPADA"
                report.findings.append(
                    f"Indikasi Cloaking pada {label}: title='{title[:80]}', selisih={size_diff} byte"
                )

        if matches:
            _classify_keyword_hit(matches, report, f"Halaman ({label})", html)

    report.details.append(f"Cloaking & Title: {baseline_len:,} byte | {baseline_title[:65]}")
    return baseline_html, normal_resp


def _check_external_scripts_and_css(url: str, soup: BeautifulSoup, report: ScanReport) -> None:
    """Inspect external scripts in parallel for link injection and hidden CSS blocks."""
    base_host = urlparse(url).netloc.lower()

    for style_tag in soup.find_all("style"):
        css_match = HIDDEN_CSS_PATTERN.search(style_tag.string or "")
        if css_match:
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append(f"CSS menyembunyikan elemen link mencurigakan: {css_match.group(1)[:100]}")

    ext_scripts: list[str] = []
    untrusted_scripts: list[str] = []
    for script in soup.find_all("script", src=True):
        src = script["src"].strip()
        if not src.startswith(("http://", "https://")):
            continue
        script_host = urlparse(src).netloc.lower()
        if script_host == base_host:
            continue
        ext_scripts.append(src)
        if not any(script_host.endswith(d) for d in TRUSTED_SCRIPT_DOMAINS):
            untrusted_scripts.append(src)

    if untrusted_scripts:
        with ThreadPoolExecutor(max_workers=4) as pool:
            js_resps = list(pool.map(_fetch, untrusted_scripts))
        for src, js_resp in zip(untrusted_scripts, js_resps):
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

    report.details.append(f"Skrip Eksternal: {len(ext_scripts)} ditemukan")


def _check_inline_and_outbound(url: str, soup: BeautifulSoup, report: ScanReport) -> None:
    """Inspect inline scripts, JS redirects, hidden anchors, meta-refresh, outbound links, and noscript."""
    base_host = urlparse(url).netloc.lower()

    for script in soup.find_all("script", src=False):
        code = script.string or ""
        if OBFUSCATED_INLINE_JS.search(code):
            report.status = "TERINFEKSI"
            report.findings.append("Inline script obfuscation terdeteksi (eval/atob/fromCharCode).")
        redir_m = JS_REDIRECT_PATTERN.search(code)
        if redir_m:
            dest_host = urlparse(redir_m.group(1)).netloc.lower()
            if dest_host and dest_host != base_host and not dest_host.endswith(".unej.ac.id"):
                report.status = "TERINFEKSI"
                report.findings.append(f"JS redirect ke luar domain: {redir_m.group(1)}")

        # Lapis 27: Decode inline base64 payloads & hex escapes before scanning
        for b64_m in re.findall(r"(?:atob\(['\"]|base64,)([A-Za-z0-9+/=]{24,})", code):
            try:
                decoded = base64.b64decode(b64_m).decode("utf-8", errors="ignore")
                if GAMBLING_PATTERN.search(decoded) or SUSPICIOUS_JS_PATTERN.search(decoded):
                    report.status = "TERINFEKSI"
                    report.findings.append("Payload Base64 tersembunyi berisi skrip/konten judi!")
            except Exception:
                pass
        if "\\x" in code:
            try:
                unescaped = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), code)
                if GAMBLING_PATTERN.search(unescaped) or SUSPICIOUS_JS_PATTERN.search(unescaped):
                    report.status = "TERINFEKSI"
                    report.findings.append("Payload Hex-encoded berisi skrip/konten judi!")
            except Exception:
                pass

    # Lapis 29: Check canonical, og:url, og:description, and meta description hijack
    for tag in soup.find_all("link", rel=lambda v: v and "canonical" in [x.lower() for x in v]):
        chref = (tag.get("href") or "").strip()
        if chref.startswith(("http://", "https://")):
            chost = urlparse(chref).netloc.lower()
            if chost != base_host and not chost.endswith(".unej.ac.id"):
                report.status = "TERINFEKSI"
                report.findings.append(f"Canonical URL dibajak ke domain asing: {chref}")
    for mtag in soup.find_all("meta"):
        mcontent = mtag.get("content") or ""
        mmatches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(mcontent)))
        if len(mmatches) >= 2:
            report.status = "TERINFEKSI"
            report.findings.append(f"Meta tag SEO dibajak ({mtag.get('name') or mtag.get('property')}): {', '.join(mmatches[:4])}")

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
        report.findings.append(f"Tautan eksternal tersembunyi (inline style): {', '.join(hidden_ext_links[:3])}")

    for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}):
        m = re.search(r"url\s*=\s*['\"]?(https?://[^'\"\s>]+)", meta.get("content", ""), re.I)
        if m and urlparse(m.group(1)).netloc.lower() != base_host:
            report.status = "TERINFEKSI"
            report.findings.append(f"Meta-refresh redirect ke luar domain: {m.group(1)}")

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

    noscript_hits = [
        m.lower() for ns in soup.find_all("noscript") for m in GAMBLING_PATTERN.findall(ns.get_text(" "))
    ]
    if noscript_hits:
        report.status = "TERINFEKSI"
        report.findings.append(f"Spam tersembunyi di <noscript>: {', '.join(sorted(set(noscript_hits))[:5])}")

    report.details.append(
        f"Inline Threat Check: {'bersih' if not hidden_ext_links else f'{len(hidden_ext_links)} hidden link'}"
    )


def _check_feeds_sitemaps_and_api(url: str, normal_resp: requests.Response, report: ScanReport) -> None:
    """Check security headers, RSS feeds, robots.txt, 10 sub-sitemaps, WP REST API, and leaks."""
    missing_sec = [
        h for h in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options")
        if h not in normal_resp.headers
    ]
    if normal_resp.headers.get("X-Redirect-By"):
        report.details.append(f"Header X-Redirect-By: {normal_resp.headers['X-Redirect-By']}")
    report.details.append(
        "Header Keamanan: lengkap" if not missing_sec else f"Header Keamanan belum ada: {', '.join(missing_sec)}"
    )

    paths = (
        "/feed/",
        "/comments/feed/",
        "/robots.txt",
        "/wp-sitemap.xml",
        "/sitemap.xml",
        "/sitemaps.xml",
        "/sitemap_index.xml",
        "/wp-json/wp/v2/posts?per_page=15",
        "/wp-json/wp/v2/pages?per_page=15",
        "/wp-json/wp/v2/comments?per_page=20",
        "/wp-json/wp/v2/users?per_page=20",
        "/.git/HEAD",
        "/.env",
        "/wp-config.php.bak",
        "/wp-config.php~",
        "/wp-content/debug.log",
    )
    with ThreadPoolExecutor(max_workers=len(paths)) as pool:
        responses = list(pool.map(lambda p: (p, _fetch(f"{url}{p}")), paths))

    checked_paths: list[str] = []
    wp_api_ok: list[str] = []
    sub_sitemaps: list[str] = []

    for path, resp in responses:
        if not resp or resp.status_code != 200:
            continue

        if path == "/.git/HEAD" and "ref: refs/" in resp.text:
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append("File /.git/HEAD terekspos ke publik!")
        elif path == "/.env" and ("DB_PASSWORD=" in resp.text or "APP_KEY=" in resp.text):
            report.status = "TERINFEKSI"
            report.findings.append("File /.env terekspos ke publik!")
        elif path in ("/wp-config.php.bak", "/wp-config.php~") and "DB_PASSWORD" in resp.text:
            report.status = "TERINFEKSI"
            report.findings.append(f"Backup konfigurasi terekspos ({path})!")
        elif path == "/wp-content/debug.log" and ("PHP " in resp.text or "Stack trace:" in resp.text):
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append("File /wp-content/debug.log terekspos ke publik!")
        elif path in ("/feed/", "/comments/feed/"):
            matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(resp.text)))
            _classify_keyword_hit(matches, report, f"RSS Feed ({path})", resp.text)
        elif path in ("/robots.txt", "/wp-sitemap.xml", "/sitemap.xml", "/sitemaps.xml", "/sitemap_index.xml"):
            checked_paths.append(path)
            text_to_scan = resp.text
            if path == "/robots.txt":
                text_to_scan = "\n".join(
                    line for line in resp.text.splitlines() if not line.lstrip().startswith("#")
                )
            matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(text_to_scan)))
            _classify_keyword_hit(matches, report, path, text_to_scan)
            if path.endswith(".xml"):
                sub_sitemaps.extend(re.findall(r"<loc>\s*(https?://[^<\s]+\.xml)\s*</loc>", resp.text, re.I)[:5])
        elif path.startswith("/wp-json/"):
            try:
                items = resp.json()
            except ValueError:
                continue
            if not isinstance(items, list):
                continue
            wp_api_ok.append(path.split("?")[0].split("/")[-1])
            for item in items:
                if "users" in path:
                    uname = str(item.get("name", "")) + " " + str(item.get("slug", ""))
                    if GAMBLING_PATTERN.search(uname):
                        report.status = "TERINFEKSI"
                        report.findings.append(f"Username WP mencurigakan: {uname.strip()}")
                    continue
                content = (
                    item.get("title", {}).get("rendered", "")
                    + " "
                    + item.get("content", {}).get("rendered", "")
                )
                plain = BeautifulSoup(content, "html.parser").get_text(" ")
                matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(plain)))
                _classify_keyword_hit(matches, report, f"WP API ({item.get('link', path)})", plain)

    unique_sitemaps = list(dict.fromkeys(sub_sitemaps))[:10]
    if unique_sitemaps:
        with ThreadPoolExecutor(max_workers=6) as pool:
            sm_resps = list(pool.map(_fetch, unique_sitemaps))
        for sm_url, sm_resp in zip(unique_sitemaps, sm_resps):
            if sm_resp and sm_resp.status_code == 200:
                sm_matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(sm_resp.text)))
                _classify_keyword_hit(sm_matches, report, f"sub-sitemap ({sm_url})", sm_resp.text)

    report.details.append(
        f"Sitemap/Robots: {', '.join(checked_paths) if checked_paths else 'tidak tersedia'} | "
        f"WP API: {', '.join(wp_api_ok) if wp_api_ok else 'non-WP/tertutup'}"
    )


def _extract_internal_links(base_url: str, html: str, seen: set[str], limit: int) -> list[str]:
    base_host = urlparse(base_url).netloc.lower()
    soup = BeautifulSoup(html, "html.parser")
    found: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith("/"):
            href = f"{base_url}{href}"
        if not href.startswith(("http://", "https://")):
            continue
        parsed = urlparse(href)
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
        if parsed.netloc.lower() == base_host and clean not in seen and not parsed.path.lower().endswith(
            (".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip", ".webp", ".svg", ".css", ".js")
        ):
            seen.add(clean)
            found.append(clean)
        if len(found) >= limit:
            break
    return found


def _check_2hop_and_doorways(url: str, html: str, report: ScanReport) -> None:
    """3-hop BFS crawler (up to 100 internal pages) + doorway/query-cloaking + http/www consistency."""
    seen = {url, f"{url}/"}
    hop1_links = _extract_internal_links(url, html, seen, limit=25)

    all_links = list(hop1_links)
    hop2_frontier: list[str] = []
    if hop1_links:
        with ThreadPoolExecutor(max_workers=10) as pool:
            hop1_resps = list(pool.map(lambda l: _fetch(l, PERSONAS[1][1]), hop1_links[:15]))
        for resp in hop1_resps:
            if resp and resp.status_code == 200:
                more = _extract_internal_links(url, resp.text, seen, limit=100 - len(all_links))
                all_links.extend(more)
                hop2_frontier.extend(more)
                if len(all_links) >= 100:
                    break
    if len(all_links) < 100 and hop2_frontier:
        with ThreadPoolExecutor(max_workers=10) as pool:
            hop2_resps = list(pool.map(lambda l: _fetch(l, PERSONAS[1][1]), hop2_frontier[:15]))
        for resp in hop2_resps:
            if resp and resp.status_code == 200:
                more = _extract_internal_links(url, resp.text, seen, limit=100 - len(all_links))
                all_links.extend(more)
                if len(all_links) >= 100:
                    break

    probe_paths = (
        "/?s=slot",
        "/?id=slot",
        "/?page=slot",
        "/slot/",
        "/gacor/",
        "/slot-gacor/",
        "/togel/",
        "/judi/",
        "/casino/",
        "/poker/",
        "/idn-poker/",
        "/amp/",
        "/promo/",
        "/wp-content/uploads/",
        "/wp-content/plugins/",
        "/wp-content/cache/",
    )

    def _scan_subpage(idx_link: tuple[int, str]) -> tuple[bool, list[str], str]:
        idx, link = idx_link
        bot_resp = _fetch(link, PERSONAS[1][1])
        if not bot_resp or bot_resp.status_code != 200:
            return False, [], ""
        local_findings: list[str] = []
        forced = ""
        matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(bot_resp.text)))
        if matches:
            _classify_keyword_hit(matches, report, f"sub-halaman ({link})", bot_resp.text)
        if idx < 15:
            base_host = urlparse(url).netloc.lower()
            for s_src in re.findall(r"<script[^>]+src=['\"](https?://[^'\">]+)", bot_resp.text, re.I):
                s_host = urlparse(s_src).netloc.lower()
                if s_host != base_host and not any(s_host.endswith(d) for d in TRUSTED_SCRIPT_DOMAINS):
                    js_r = _fetch(s_src)
                    if js_r and js_r.status_code == 200 and (
                        SUSPICIOUS_JS_PATTERN.search(js_r.text) or GAMBLING_PATTERN.search(js_r.text)
                    ):
                        forced = "TERINFEKSI"
                        local_findings.append(f"Skrip berbahaya di sub-halaman ({link}): {s_src}")
        if idx < 5:
            norm_resp = _fetch(link, PERSONAS[0][1])
            if norm_resp and norm_resp.status_code == 200:
                if _extract_title(norm_resp.text) != _extract_title(bot_resp.text):
                    forced = "TERINFEKSI"
                    local_findings.append(f"Cloaking sub-halaman terdeteksi: {link}")
        return True, local_findings, forced

    def _probe_path(path: str) -> tuple[str, requests.Response | None]:
        return path, _fetch(f"{url}{path}", PERSONAS[1][1])

    with ThreadPoolExecutor(max_workers=15) as pool:
        sub_results = list(pool.map(_scan_subpage, enumerate(all_links[:100])))
        probe_results = list(pool.map(_probe_path, probe_paths))

    subpages_checked = 0
    for ok, sub_findings, forced_status in sub_results:
        if ok:
            subpages_checked += 1
        if forced_status:
            report.status = forced_status
        report.findings.extend(sub_findings)

    doorway_hits: list[str] = []
    for path, resp in probe_results:
        if not resp or resp.status_code != 200:
            continue
        if path.startswith("/wp-content/") and "Index of /" in resp.text:
            if report.status == "AMAN":
                report.status = "WASPADA"
            report.findings.append(f"Directory listing terbuka pada {path}")
        elif not path.startswith("/wp-content/"):
            matches = sorted(set(m.lower() for m in GAMBLING_PATTERN.findall(resp.text)))
            if len(matches) >= 2:
                report.status = "TERINFEKSI"
                doorway_hits.append(path)
    if doorway_hits:
        report.findings.append(f"Halaman doorway/query judi aktif: {', '.join(doorway_hits)}")

    report.details.append(
        f"Deep Crawl (3-Hop): {subpages_checked} sub-halaman + {len(probe_paths)} path doorway diperiksa"
    )

    # Lapis 30: Check HTTP (non-HTTPS) variant for hidden redirect hijacking
    http_url = url.replace("https://", "http://", 1)
    http_resp = _fetch(http_url, PERSONAS[1][1])
    if http_resp and http_resp.url:
        http_host = urlparse(http_resp.url).netloc.lower()
        base_host = urlparse(url).netloc.lower()
        if http_host != base_host and not http_host.endswith(".unej.ac.id"):
            report.status = "TERINFEKSI"
            report.findings.append(f"Versi HTTP me-redirect ke luar domain: {http_resp.url}")


def _check_search_index_and_archive(url: str, report: ScanReport) -> None:
    """Lapis 19: Check search index (via optional SERPER_API_KEY) and Wayback CDX for orphan spam URLs."""
    host = urlparse(url).netloc.lower()
    serper_key = os.getenv("SERPER_API_KEY", "").strip()
    if serper_key:
        serper_batches = [
            (
                f'site:{host} ("slot gacor" OR "slot online" OR slot88 OR slot777 OR slot138 OR slot303 OR '
                f'maxwin OR "rtp live" OR "rtp slot" OR "bocoran rtp" OR "pola gacor" OR "jam gacor" OR '
                f'"scatter hitam" OR "kakek zeus" OR "gates of olympus" OR "mahjong ways" OR '
                f'"starlight princess" OR "sweet bonanza" OR "sugar rush" OR "koi gate" OR '
                f'"aztec gems" OR "pragmatic play" OR pgsoft OR "pg soft" OR "slot thailand")'
            ),
            (
                f'site:{host} (poker OR "idn poker" OR idnpoker OR lidewapoker OR dewipoker OR '
                f'"poker deposit" OR "poker online" OR dominoqq OR bandarqq OR aduqq OR "pkv games" OR '
                f'"ceme online" OR "capsa susun" OR "live casino" OR "casino online" OR baccarat OR '
                f'roulette OR sicbo OR "dragon tiger" OR "tembak ikan" OR joker123 OR spadegaming OR '
                f'habanero OR "mpo slot" OR infini88)'
            ),
            (
                f'site:{host} (togel OR "togel online" OR "togel hari ini" OR "togel hongkong" OR '
                f'"togel singapore" OR "togel sidney" OR "togel macau" OR "toto macau" OR "toto togel" OR '
                f'"bandar togel" OR "bo togel" OR "situs togel" OR "keluaran hk" OR "keluaran sgp" OR '
                f'"keluaran sdy" OR "keluaran macau" OR "data hk" OR "data sgp" OR "data sdy" OR '
                f'"paito warna" OR "prediksi togel" OR "syair togel" OR "4d togel" OR "togel 4d" OR "bo terpercaya")'
            ),
            (
                f'site:{host} (sbobet OR ibcbet OR maxbet OR nova88 OR cmd368 OR "saba sports" OR '
                f'"mix parlay" OR score808 OR "judi bola" OR "agen bola" OR "bandar bola" OR '
                f'"taruhan bola" OR "sabung ayam" OR sv388 OR s128 OR judol OR "judi online" OR '
                f'"situs judi" OR "daftar judi" OR "link alternatif" OR "deposit pulsa" OR '
                f'"depo 5k" OR "depo 10k" OR "garansi kekalahan" OR "bonus new member 100")'
            ),
        ]

        def _query_serper(q: str) -> list[dict]:
            try:
                r = _get_session().post(
                    "https://google.serper.dev/search",
                    headers={"X-API-KEY": serper_key, "Content-Type": "application/json"},
                    json={"q": q, "num": 5},
                    timeout=8,
                )
                if r.status_code == 200:
                    return r.json().get("organic", [])
            except requests.RequestException:
                pass
            return []

        with ThreadPoolExecutor(max_workers=4) as pool:
            batch_results = list(pool.map(_query_serper, serper_batches))

        seen_links: set[str] = set()
        organic_hits: list[dict] = []
        for items in batch_results:
            for item in items:
                link = item.get("link", "")
                combined = f"{item.get('title', '')} {item.get('snippet', '')} {link}"
                if link and link not in seen_links and GAMBLING_PATTERN.search(combined):
                    seen_links.add(link)
                    organic_hits.append(item)

        if organic_hits:
            def _verify_live(item: dict) -> tuple[dict, int | None]:
                r = _fetch(item.get("link", ""), PERSONAS[1][1])
                return item, (r.status_code if r else None)

            with ThreadPoolExecutor(max_workers=5) as pool:
                verified = list(pool.map(_verify_live, organic_hits[:5]))

            for item, code in verified:
                link = item.get("link", "")
                title = (item.get("title") or "")[:50]
                if code == 200:
                    report.status = "TERINFEKSI"
                    report.findings.append(f"Terindeks & AKTIF (HTTP 200): {link} ({title})")
                else:
                    if report.status == "AMAN":
                        report.status = "WASPADA"
                    report.findings.append(f"Terindeks Cache Lama (HTTP {code or 'ERR'}): {link} ({title})")
        report.details.append(f"Index Check (100 Kata Kunci): {len(organic_hits)} hasil terverifikasi")

    # Free historical/orphan URL discovery via Wayback CDX (live-verified)
    try:
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx?url={quote_plus(host)}/*"
            "&output=json&fl=original&filter=statuscode:200&collapse=urlkey&limit=300"
        )
        cdx_resp = _get_session().get(cdx_url, timeout=6)
        if cdx_resp.status_code == 200:
            rows = cdx_resp.json()[1:]
            suspect_urls = [
                row[0] for row in rows if row and GAMBLING_PATTERN.search(row[0].replace("-", " ").replace("/", " "))
            ][:5]
            live_hits: list[str] = []
            for su in suspect_urls:
                live = _fetch(su, PERSONAS[1][1])
                if live and live.status_code == 200 and GAMBLING_PATTERN.search(live.text):
                    report.status = "TERINFEKSI"
                    live_hits.append(su)
            if live_hits:
                report.findings.append(f"Orphan URL judi masih aktif: {', '.join(live_hits[:3])}")
    except Exception:
        pass


def scan_domain(domain: str) -> ScanReport:
    """Run all 24 parallel ultra-deep inspection layers on a single domain."""
    url = normalize_url(domain)
    report = ScanReport(url=url)

    html, normal_resp = _check_cloaking_and_keywords(url, report)
    if html is None or normal_resp is None:
        return report

    soup = BeautifulSoup(html, "html.parser")
    _check_external_scripts_and_css(url, soup, report)
    _check_inline_and_outbound(url, soup, report)
    _check_feeds_sitemaps_and_api(url, normal_resp, report)
    _check_2hop_and_doorways(url, html, report)
    _check_search_index_and_archive(url, report)

    report.findings = list(dict.fromkeys(report.findings))
    return report
