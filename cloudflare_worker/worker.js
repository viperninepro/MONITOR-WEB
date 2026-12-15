/**
 * Cloudflare Worker: Instant Telegram Webhook for MONITOR-WEB
 *
 * Environment Variables / Secrets required in Cloudflare Worker:
 * - TELEGRAM_BOT_TOKEN : Token bot Telegram (@monitorwebunej_bot)
 * - ALLOWED_CHAT_ID    : Chat ID yang diizinkan (559533762)
 * - GITHUB_TOKEN       : GitHub Personal Access Token (scope: repo, workflow)
 * - GITHUB_REPO        : "viperninepro/MONITOR-WEB"
 * - WEBHOOK_SECRET     : (Opsional) Secret token untuk validasi header Telegram
 */

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    if (request.method === "GET" && reqUrl.pathname === "/preview") {
      return handlePreview(reqUrl, env);
    }

    if (request.method !== "POST") {
      return new Response("MONITOR-WEB Telegram Webhook is running.", { status: 200 });
    }

    if (env.WEBHOOK_SECRET) {
      const sig = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
      if (sig !== env.WEBHOOK_SECRET) {
        return new Response("Unauthorized", { status: 401 });
      }
    }

    let update;
    try {
      update = await request.json();
    } catch {
      return new Response("Bad Request", { status: 400 });
    }

    const msg = update.message;
    if (!msg || !msg.text) {
      return new Response("OK", { status: 200 });
    }

    const chatId = String(msg.chat.id);
    if (env.ALLOWED_CHAT_ID && chatId !== String(env.ALLOWED_CHAT_ID).trim()) {
      return new Response("OK", { status: 200 });
    }

    const parts = msg.text.trim().split(/\s+/);
    const cmd = parts[0].split("@")[0].toLowerCase();
    const arg = parts[1] || "";

    try {
      if (cmd === "/start" || cmd === "/help") {
        await sendTelegram(
          env,
          chatId,
          "🛡️ *MONITOR-WEB Bot (Cloudflare + GitHub)*\n\n" +
            "Perintah tersedia:\n" +
            "• `/list` — Lihat daftar domain\n" +
            "• `/add <domain>` — Tambah domain ke `domains.json`\n" +
            "• `/remove <domain>` — Hapus domain dari `domains.json`\n" +
            "• `/scan` — Pindai semua domain sekarang\n" +
            "• `/scan <domain>` — Pindai 1 domain sekarang\n\n" +
            "Laporan rutin otomatis tetap berjalan setiap *Senin pukul 07:00 WIB*."
        );
      } else if (cmd === "/list") {
        const { domains } = await getDomainsJson(env);
        const text = domains.length
          ? `📋 *Daftar Domain Terpantau (${domains.length}):*\n` +
            domains.map((d, i) => `${i + 1}. \`${d}\``).join("\n")
          : "Daftar domain kosong. Gunakan `/add <domain>`.";
        await sendTelegram(env, chatId, text);
      } else if (cmd === "/add") {
        if (!arg) {
          await sendTelegram(env, chatId, "Contoh: `/add https://ilkom.unej.ac.id`");
          return new Response("OK", { status: 200 });
        }
        const url = normalizeUrl(arg);
        const { domains, sha } = await getDomainsJson(env);
        if (domains.includes(url)) {
          await sendTelegram(env, chatId, `Domain \`${url}\` sudah ada di daftar.`);
          return new Response("OK", { status: 200 });
        }
        domains.push(url);
        domains.sort();
        await saveDomainsJson(env, domains, sha, `chore: add ${url} via Telegram`);
        await sendTelegram(env, chatId, `✅ Berhasil menambahkan \`${url}\` ke monitoring.`);
      } else if (cmd === "/remove") {
        if (!arg) {
          await sendTelegram(env, chatId, "Contoh: `/remove https://ilkom.unej.ac.id`");
          return new Response("OK", { status: 200 });
        }
        const url = normalizeUrl(arg);
        const { domains, sha } = await getDomainsJson(env);
        if (!domains.includes(url)) {
          await sendTelegram(env, chatId, `Domain \`${url}\` tidak ditemukan di daftar.`);
          return new Response("OK", { status: 200 });
        }
        const updated = domains.filter((d) => d !== url);
        await saveDomainsJson(env, updated, sha, `chore: remove ${url} via Telegram`);
        await sendTelegram(env, chatId, `🗑️ Berhasil menghapus \`${url}\` dari monitoring.`);
      } else if (cmd === "/scan") {
        const target = arg ? normalizeUrl(arg) : "";
        await triggerWorkflow(env, target);
        const note = target
          ? `🔍 Memicu pemindaian untuk \`${target}\`... Hasil akan dikirim ke sini dalam ~30 detik.`
          : "🔍 Memicu pemindaian semua domain... Hasil akan dikirim ke sini dalam ~30 detik.";
        await sendTelegram(env, chatId, note);
      }
    } catch (err) {
      await sendTelegram(env, chatId, `❌ Terjadi error: \`${err.message}\``);
    }

    return new Response("OK", { status: 200 });
  },
};

function normalizeUrl(input) {
  let u = input.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(u)) {
    u = "https://" + u;
  }
  return u;
}

function githubHeaders(env) {
  return {
    Authorization: `Bearer ${env.GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "MONITOR-WEB-Worker",
    "Content-Type": "application/json",
  };
}

async function getDomainsJson(env) {
  const apiUrl = `https://api.github.com/repos/${env.GITHUB_REPO}/contents/domains.json`;
  const res = await fetch(apiUrl, { headers: githubHeaders(env) });
  if (!res.ok) {
    throw new Error(`GitHub GET failed (${res.status})`);
  }
  const data = await res.json();
  const decoded = atob(data.content.replace(/\n/g, ""));
  const parsed = JSON.parse(decoded);
  return { domains: parsed.domains || [], sha: data.sha };
}

async function saveDomainsJson(env, domains, sha, message) {
  const apiUrl = `https://api.github.com/repos/${env.GITHUB_REPO}/contents/domains.json`;
  const content = btoa(JSON.stringify({ domains }, null, 2) + "\n");
  const res = await fetch(apiUrl, {
    method: "PUT",
    headers: githubHeaders(env),
    body: JSON.stringify({ message, content, sha, branch: "main" }),
  });
  if (!res.ok) {
    throw new Error(`GitHub PUT failed (${res.status})`);
  }
}

async function triggerWorkflow(env, targetDomain) {
  const apiUrl = `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/weekly_scan.yml/dispatches`;
  const payload = { ref: "main" };
  if (targetDomain) {
    payload.inputs = { target_domain: targetDomain };
  }
  const res = await fetch(apiUrl, {
    method: "POST",
    headers: githubHeaders(env),
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(`GitHub Dispatch failed (${res.status})`);
  }
}

async function handlePreview(reqUrl, env) {
  const raw = reqUrl.searchParams.get("url") || "";
  if (!raw) {
    return new Response("Missing ?url= parameter", { status: 400 });
  }

  const target = normalizeUrl(raw);
  let targetHost = "";
  try {
    targetHost = new URL(target).hostname.toLowerCase();
  } catch {
    return new Response("Invalid URL", { status: 400 });
  }

  let allowed = targetHost.endsWith(".unej.ac.id") || targetHost === "unej.ac.id";
  if (!allowed && env.GITHUB_TOKEN && env.GITHUB_REPO) {
    try {
      const { domains } = await getDomainsJson(env);
      allowed = domains.some((d) => {
        try {
          return new URL(d).hostname.toLowerCase() === targetHost;
        } catch {
          return false;
        }
      });
    } catch {
      allowed = false;
    }
  }

  if (!allowed) {
    return new Response("Forbidden: domain is not in monitoring list.", { status: 403 });
  }

  const res = await fetch(target, {
    headers: {
      "User-Agent": "Googlebot/2.1 (+http://www.google.com/bot.html)",
      Accept: "text/html,application/xhtml+xml",
    },
    redirect: "follow",
  });

  const html = await res.text();
  const banner = `<div style="position:sticky;top:0;z-index:999999;background:#b91c1c;color:#fff;padding:10px 14px;font:600 13px/1.4 system-ui,sans-serif;text-align:center;box-shadow:0 2px 8px rgba(0,0,0,.3)">⚠️ PREVIEW BOT (SearchBot) — Tampilan yang dilihat crawler mesin pencari untuk: ${target}</div>`;
  const patched = html.replace(/<head([^>]*)>/i, `<head$1><base href="${target}/">`).replace(/<body([^>]*)>/i, `<body$1>${banner}`);

  return new Response(patched, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

async function sendTelegram(env, chatId, text) {
  const url = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`;
  await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: "Markdown",
      disable_web_page_preview: true,
    }),
  });
}
