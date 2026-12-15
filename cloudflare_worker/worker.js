/**
 * Cloudflare Worker: Interactive Telegram Webhook for MONITOR-WEB
 *
 * Environment Variables / Secrets required in Cloudflare Worker:
 * - TELEGRAM_BOT_TOKEN : Token bot Telegram (@monitorwebunej_bot)
 * - ALLOWED_CHAT_ID    : Chat ID yang diizinkan (559533762)
 * - GITHUB_TOKEN       : GitHub Personal Access Token (scope: repo, workflow)
 * - GITHUB_REPO        : "viperninepro/MONITOR-WEB"
 * - WEBHOOK_SECRET     : (Opsional) Secret token untuk validasi header Telegram
 */

const MENU_KEYBOARD = {
  inline_keyboard: [
    [{ text: "🔍 Scan Semua Domain", callback_data: "scan_all" }],
    [
      { text: "📋 Daftar & Pilih Domain", callback_data: "list_domains" },
      { text: "➕ Tambah Domain", callback_data: "prompt_add" },
    ],
  ],
};

const REPLY_KEYBOARD = {
  keyboard: [
    [{ text: "🔍 Scan Semua" }, { text: "📋 Daftar Domain" }],
    [{ text: "➕ Tambah Domain" }, { text: "🏠 Menu" }],
  ],
  resize_keyboard: true,
};

function isChatAllowed(chatId, env) {
  const raw = (env.ALLOWED_CHAT_ID || "").trim();
  if (!raw) return true;
  const allowed = raw.split(",").map((s) => s.trim()).filter(Boolean);
  return allowed.includes(String(chatId));
}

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

    if (update.callback_query) {
      await handleCallback(update.callback_query, env);
      return new Response("OK", { status: 200 });
    }

    const msg = update.message;
    if (!msg || !msg.text) {
      return new Response("OK", { status: 200 });
    }

    const chatId = String(msg.chat.id);
    if (!isChatAllowed(chatId, env)) {
      return new Response("OK", { status: 200 });
    }

    await handleMessage(msg, chatId, env);
    return new Response("OK", { status: 200 });
  },
};

async function handleMessage(msg, chatId, env) {
  const rawText = msg.text.trim();

  // Handle reply to ForceReply "Tambah Domain"
  if (
    msg.reply_to_message &&
    msg.reply_to_message.text &&
    msg.reply_to_message.text.includes("Ketik domain yang ingin ditambahkan") &&
    !rawText.startsWith("/")
  ) {
    await addDomainFlow(env, chatId, rawText.split(/\s+/)[0]);
    return;
  }

  // Map Reply Keyboard button texts
  if (rawText === "🔍 Scan Semua") {
    await triggerScanFlow(env, chatId, "");
    return;
  }
  if (rawText === "📋 Daftar Domain") {
    await sendDomainList(env, chatId);
    return;
  }
  if (rawText === "➕ Tambah Domain") {
    await sendTelegram(
      env,
      chatId,
      "➕ Ketik domain yang ingin ditambahkan (contoh: `fkip.unej.ac.id`):",
      { force_reply: true, selective: true }
    );
    return;
  }
  if (rawText === "🏠 Menu") {
    await sendMainMenu(env, chatId);
    return;
  }

  const parts = rawText.split(/\s+/);
  const cmd = parts[0].split("@")[0].toLowerCase();
  const arg = parts[1] || "";

  try {
    if (cmd === "/start" || cmd === "/help" || cmd === "/menu") {
      await sendMainMenu(env, chatId);
    } else if (cmd === "/list") {
      await sendDomainList(env, chatId);
    } else if (cmd === "/add") {
      if (!arg) {
        await sendTelegram(
          env,
          chatId,
          "➕ Ketik domain yang ingin ditambahkan (contoh: `fkip.unej.ac.id`):",
          { force_reply: true, selective: true }
        );
        return;
      }
      await addDomainFlow(env, chatId, arg);
    } else if (cmd === "/remove") {
      if (!arg) {
        await sendDomainList(env, chatId);
        return;
      }
      await removeDomainFlow(env, chatId, arg);
    } else if (cmd === "/scan") {
      await triggerScanFlow(env, chatId, arg);
    }
  } catch (err) {
    await sendTelegram(env, chatId, `❌ Terjadi error: \`${err.message}\``);
  }
}

async function handleCallback(cb, env) {
  const chatId = String(cb.message?.chat?.id || "");
  if (!isChatAllowed(chatId, env)) {
    await answerCallback(env, cb.id, "Tidak diizinkan");
    return;
  }

  const data = cb.data || "";
  await answerCallback(env, cb.id);

  try {
    if (data === "menu") {
      await sendMainMenu(env, chatId);
    } else if (data === "scan_all") {
      await triggerScanFlow(env, chatId, "");
    } else if (data === "list_domains") {
      await sendDomainList(env, chatId);
    } else if (data === "prompt_add") {
      await sendTelegram(
        env,
        chatId,
        "➕ Ketik domain yang ingin ditambahkan (contoh: `fkip.unej.ac.id`):",
        { force_reply: true, selective: true }
      );
    } else if (data.startsWith("s:")) {
      await triggerScanFlow(env, chatId, data.slice(2));
    } else if (data.startsWith("d:")) {
      await removeDomainFlow(env, chatId, data.slice(2));
    }
  } catch (err) {
    await sendTelegram(env, chatId, `❌ Terjadi error: \`${err.message}\``);
  }
}

async function sendMainMenu(env, chatId) {
  await sendTelegram(
    env,
    chatId,
    "🛡️ *MONITOR-WEB UNEJ (18 Lapis Super Deep)*\n\n" +
      "Pilih aksi lewat tombol di bawah ini.\n" +
      "Laporan rutin otomatis berjalan setiap *Senin pukul 07:00 WIB*.",
    MENU_KEYBOARD
  );
  // Ensure bottom reply keyboard is active
  await sendTelegram(env, chatId, "⌨️ Tombol cepat aktif di bawah layar.", REPLY_KEYBOARD);
}

async function sendDomainList(env, chatId) {
  const { domains } = await getDomainsJson(env);
  if (!domains.length) {
    await sendTelegram(env, chatId, "Daftar domain masih kosong.", MENU_KEYBOARD);
    return;
  }

  const rows = domains.map((d) => {
    const host = new URL(d).hostname;
    return [
      { text: `🔍 ${host}`, callback_data: `s:${host}`.slice(0, 64) },
      { text: "🗑️ Hapus", callback_data: `d:${host}`.slice(0, 64) },
    ];
  });
  rows.push([
    { text: "🔄 Refresh", callback_data: "list_domains" },
    { text: "🏠 Menu", callback_data: "menu" },
  ]);

  await sendTelegram(
    env,
    chatId,
    `📋 *Daftar Domain Terpantau (${domains.length}):*\nTap nama domain untuk langsung *Scan*, atau *Hapus* untuk menghapus.`,
    { inline_keyboard: rows }
  );
}

async function addDomainFlow(env, chatId, rawDomain) {
  const url = normalizeUrl(rawDomain);
  const host = new URL(url).hostname;
  const { domains, sha } = await getDomainsJson(env);
  const afterAddKeyboard = {
    inline_keyboard: [
      [{ text: `🔍 Scan ${host} Sekarang`, callback_data: `s:${host}`.slice(0, 64) }],
      [
        { text: "📋 Daftar Domain", callback_data: "list_domains" },
        { text: "🏠 Menu", callback_data: "menu" },
      ],
    ],
  };

  if (domains.includes(url)) {
    await sendTelegram(
      env,
      chatId,
      `Domain \`${url}\` sudah ada di daftar. Mau langsung di-scan sekarang?`,
      afterAddKeyboard
    );
    return;
  }
  domains.push(url);
  domains.sort();
  await saveDomainsJson(env, domains, sha, `chore: add ${url} via Telegram`);
  await sendTelegram(
    env,
    chatId,
    `✅ Berhasil menambahkan \`${url}\` ke monitoring.\n\nMau langsung melakukan pengecekan scan sekarang?`,
    afterAddKeyboard
  );
}

async function removeDomainFlow(env, chatId, rawDomain) {
  const url = normalizeUrl(rawDomain);
  const { domains, sha } = await getDomainsJson(env);
  if (!domains.includes(url)) {
    await sendTelegram(env, chatId, `Domain \`${url}\` tidak ditemukan di daftar.`);
    return;
  }
  const updated = domains.filter((d) => d !== url);
  await saveDomainsJson(env, updated, sha, `chore: remove ${url} via Telegram`);
  await sendTelegram(env, chatId, `🗑️ Berhasil menghapus \`${url}\` dari monitoring.`);
}

async function triggerScanFlow(env, chatId, rawDomain) {
  const target = rawDomain ? normalizeUrl(rawDomain) : "";
  await triggerWorkflow(env, target, chatId);
  const note = target
    ? `🔍 Memicu pemindaian 30 lapis untuk \`${target}\`...\nHasil akan dikirim ke sini dalam ~30 detik.`
    : "🔍 Memicu pemindaian 30 lapis untuk *semua domain*...\nHasil akan dikirim ke sini dalam ~30–60 detik.";
  await sendTelegram(env, chatId, note);
}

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

async function triggerWorkflow(env, targetDomain, replyChatId = "") {
  const apiUrl = `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/weekly_scan.yml/dispatches`;
  const inputs = {};
  if (targetDomain) inputs.target_domain = targetDomain;
  if (replyChatId) inputs.reply_chat_id = String(replyChatId);
  const payload = { ref: "main", inputs };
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

async function answerCallback(env, callbackQueryId, text = "") {
  const url = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/answerCallbackQuery`;
  await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ callback_query_id: callbackQueryId, text }),
  });
}

async function sendTelegram(env, chatId, text, replyMarkup = null) {
  const url = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`;
  const body = {
    chat_id: chatId,
    text,
    parse_mode: "Markdown",
    disable_web_page_preview: true,
  };
  if (replyMarkup) {
    body.reply_markup = replyMarkup;
  }
  await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
