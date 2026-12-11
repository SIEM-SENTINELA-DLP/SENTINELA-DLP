/*
 * Sentinela DLP — content script.
 * Em sites protegidos (IAs generativas, pastebins, file sharing...) intercepta, na fase de
 * captura e ANTES do site: colar, arrastar/soltar, seleção de arquivo para upload, Enter no
 * campo de prompt, clique em "Enviar" e submit de formulários. Se houver dado sensível acima
 * do limiar da política, a ação é cancelada, o usuário é avisado e o evento vai ao servidoor.
 */
(() => {
  "use strict";
  const D = globalThis.SentinelaDetectors;
  if (!D || window.__sentinelaLoaded) return;
  window.__sentinelaLoaded = true;

  // Padrões até a configuração gerenciada chegar (a decisão de bloqueio é síncrona).
  let CFG = {
    mode: "enforce",
    protected_domains: [
      "claude.ai", "gemini.google.com", "aistudio.google.com", "copilot.microsoft.com",
      "perplexity.ai", "chat.deepseek.com", "poe.com", "chat.mistral.ai", "grok.com", "meta.ai", "huggingface.co",
      "pastebin.com", "paste.ee", "hastebin.com", "rentry.co", "justpaste.it", "controlc.com", "transfer.sh", "file.io",
      "gofile.io", "wetransfer.com", "mega.nz", "gist.github.com", "codepen.io", "jsfiddle.net", "replit.com",
      "webhook.site", "web.telegram.org", "web.whatsapp.com", "discord.com",
    ],
    block_severity: "medium",
    block_source_code: true,
    blocked_upload_extensions: [".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".sql", ".bak", ".dump", ".pem", ".key", ".pfx", ".p12", ".kdbx"],
    max_file_scan_bytes: 5 * 1024 * 1024,
    custom_markers: [],
    bulk_pii_threshold: 5,
  };
  const TEXT_EXT = /\.(txt|csv|tsv|json|ya?ml|env|ini|conf|cfg|properties|toml|xml|md|log|sql|py|js|mjs|ts|tsx|jsx|java|kt|go|rb|php|cs|cpp|c|h|hpp|rs|swift|scala|sh|bash|zsh|ps1|bat|tf|hcl|pem|key|crt|ipynb|html?|css|vue|svelte)$/i;
  const SEND_RX = /send|enviar|submit|prompt|mandar|ask|perguntar/i;
  let lastEditable = null;

  const hostMatches = (host, list) => list.some((d) => host === d || host.endsWith("." + d));
  const isProtected = () => hostMatches(location.hostname.toLowerCase(), CFG.protected_domains || []);

  try {
    chrome.runtime.sendMessage({ type: "getConfig" }, (c) => {
      if (chrome.runtime.lastError || !c) return;
      CFG = { ...CFG, ...c };
      if (c.extra_protected_domains) CFG.protected_domains = [...CFG.protected_domains, ...c.extra_protected_domains];
    });
  } catch (_) { /* contexto da extensão invalidado (atualização) */ }

  function scanOpts() {
    return { customMarkers: CFG.custom_markers, bulkPiiThreshold: CFG.bulk_pii_threshold, detectSourceCode: CFG.block_source_code !== false };
  }

  function verdict(result) {
    const threshold = D.SEV[CFG.block_severity] ?? 2;
    const relevant = result.findings.filter((f) => D.SEV[f.severity] >= threshold && (f.kind !== "source_code" || CFG.block_source_code));
    return { block: relevant.length > 0, relevant };
  }

  const enforce = () => CFG.mode !== "monitor";

  function report(type, result, extra = {}) {
    const findings = result ? result.findings : [];
    try {
      chrome.runtime.sendMessage({
        type: "event",
        event: {
          type,
          severity: result ? result.severity : "high",
          action: enforce() ? "blocked" : "alerted",
          details: { site: location.hostname, path: location.pathname.slice(0, 200), ...extra },
          summary: result ? result.summary : {},
        },
        raw: findings.slice(0, 20).map((f) => ({ kind: f.kind, label: f.label, severity: f.severity, category: f.category, preview: f.preview, raw: f.raw })),
      });
    } catch (_) { /* extensão recarregada */ }
  }

  // ------------------------------------------------------------------ UI
  function toast(title, lines) {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
    const sh = host.attachShadow({ mode: "closed" });
    const box = document.createElement("div");
    box.style.cssText = "font:14px/1.4 system-ui,sans-serif;background:#1d1f24;color:#fff;border-left:4px solid #ff4d5e;" +
      "padding:12px 16px;border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.35);max-width:420px;";
    const h = document.createElement("div");
    h.style.cssText = "font-weight:700;margin-bottom:4px;";
    h.textContent = `🛡️ ${title}`;
    box.appendChild(h);
    for (const l of lines) {
      const p = document.createElement("div");
      p.style.cssText = "opacity:.9;font-size:13px;";
      p.textContent = l;
      box.appendChild(p);
    }
    sh.appendChild(box);
    (document.body || document.documentElement).appendChild(host);
    setTimeout(() => host.remove(), 7000);
  }

  function describe(relevant) {
    const kinds = [...new Set(relevant.map((f) => f.label))].slice(0, 5);
    return [`Conteúdo sensível detectado: ${kinds.join(", ")}.`,
      enforce() ? "A ação foi bloqueada pela política de proteção de dados da empresa." : "Ação registrada (modo monitor).",
      "Dúvidas ou exceções: fale com a equipe de Segurança."];
  }

  function stop(e) {
    if (!enforce()) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    e.stopPropagation();
  }

  // ------------------------------------------------------------------ texto
  function checkText(text, e, type, extra) {
    if (!text) return false;
    const res = D.scan(text, scanOpts());
    const v = verdict(res);
    if (!v.block) return false;
    stop(e);
    toast(enforce() ? "Envio bloqueado" : "Atenção", describe(v.relevant));
    report(type, res, { chars: text.length, ...extra });
    return true;
  }

  function editableText(el) {
    if (!el) return "";
    if (el.value !== undefined && (el.tagName === "TEXTAREA" || el.tagName === "INPUT")) return el.value;
    const ce = el.closest && el.closest("[contenteditable=''],[contenteditable='true'],[contenteditable='plaintext-only']");
    return ce ? ce.innerText : "";
  }

  // ------------------------------------------------------------------ arquivos
  async function scanFiles(files) {
    const all = { findings: [], severity: "info", summary: {} };
    const names = [];
    for (const f of files) {
      names.push(f.name);
      const lower = f.name.toLowerCase();
      const sens = D.sensitivePath(f.name);
      if (sens) all.findings.push({ kind: "sensitive_file", label: `Arquivo sensível: ${f.name}`, severity: sens, category: "secret", preview: f.name, raw: f.name });
      if ((CFG.blocked_upload_extensions || []).some((ext) => lower.endsWith(ext))) {
        all.findings.push({ kind: "blocked_extension", label: `Tipo de arquivo bloqueado: ${f.name}`, severity: "high", category: "code", preview: f.name, raw: f.name });
      }
      if ((f.type.startsWith("text/") || TEXT_EXT.test(lower) || f.type === "application/json") && f.size <= CFG.max_file_scan_bytes) {
        try {
          const r = D.scan(await f.text(), scanOpts());
          all.findings.push(...r.findings.map((x) => ({ ...x, label: `${x.label} (${f.name})` })));
        } catch (_) { /* ilegível */ }
      }
    }
    all.severity = all.findings.length ? D.maxSeverity(all.findings.map((f) => f.severity)) : "info";
    for (const f of all.findings) all.summary[f.kind] = (all.summary[f.kind] || 0) + 1;
    return { res: all, names };
  }

  const REPLAY = new WeakSet();

  // ------------------------------------------------------------------ listeners
  window.addEventListener("paste", (e) => {
    if (!isProtected() || REPLAY.has(e)) return;
    const dt = e.clipboardData;
    if (!dt) return;
    if (checkText(dt.getData("text/plain") || dt.getData("text"), e, "paste_blocked")) return;
    if (dt.files && dt.files.length) {
      const copy = new DataTransfer();
      for (const f of dt.files) copy.items.add(f);
      const target = e.target;
      stop(e);
      scanFiles(copy.files).then(({ res, names }) => {
        const v = verdict(res);
        if (v.block) {
          toast(enforce() ? "Upload bloqueado" : "Atenção", describe(v.relevant));
          report("upload_blocked", res, { files: names, via: "paste" });
          if (enforce()) return;
        }
        if (enforce()) {
          const ev = new ClipboardEvent("paste", { clipboardData: copy, bubbles: true, cancelable: true });
          REPLAY.add(ev);
          target.dispatchEvent(ev);
        }
      });
    }
  }, true);

  window.addEventListener("drop", (e) => {
    if (!isProtected() || REPLAY.has(e)) return;
    const dt = e.dataTransfer;
    if (!dt) return;
    if (checkText(dt.getData("text/plain"), e, "paste_blocked", { via: "drop" })) return;
    if (!dt.files || !dt.files.length) return;
    const copy = new DataTransfer();
    for (const f of dt.files) copy.items.add(f);
    const { target, clientX, clientY } = e;
    stop(e);
    scanFiles(copy.files).then(({ res, names }) => {
      const v = verdict(res);
      if (v.block) {
        toast(enforce() ? "Upload bloqueado" : "Atenção", describe(v.relevant));
        report("upload_blocked", res, { files: names, via: "drop" });
        if (enforce()) return;
      }
      if (enforce()) {
        const ev = new DragEvent("drop", { dataTransfer: copy, bubbles: true, cancelable: true, clientX, clientY });
        REPLAY.add(ev);
        target.dispatchEvent(ev);
      }
    });
  }, true);

  window.addEventListener("change", (e) => {
    const input = e.target;
    if (!isProtected() || REPLAY.has(e) || !(input instanceof HTMLInputElement) || input.type !== "file" || !input.files?.length) return;
    stop(e);
    scanFiles(input.files).then(({ res, names }) => {
      const v = verdict(res);
      if (v.block) {
        toast(enforce() ? "Upload bloqueado" : "Atenção", describe(v.relevant));
        report("upload_blocked", res, { files: names, via: "file_input" });
        if (enforce()) { input.value = ""; return; }
      }
      if (enforce()) {
        const ev = new Event("change", { bubbles: true });
        REPLAY.add(ev);
        input.dispatchEvent(ev);
        const ev2 = new Event("input", { bubbles: true });
        REPLAY.add(ev2);
        input.dispatchEvent(ev2);
      }
    });
  }, true);

  window.addEventListener("input", (e) => {
    const t = e.target;
    if (t && (t.tagName === "TEXTAREA" || t.tagName === "INPUT" || t.isContentEditable)) lastEditable = t;
  }, true);

  window.addEventListener("keydown", (e) => {
    if (!isProtected() || e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    const t = e.target;
    if (!(t && (t.tagName === "TEXTAREA" || t.isContentEditable || t.tagName === "INPUT"))) return;
    checkText(editableText(t), e, "submit_blocked", { via: "enter" });
  }, true);

  window.addEventListener("click", (e) => {
    if (!isProtected()) return;
    const btn = e.target && e.target.closest && e.target.closest("button,[role=button],input[type=submit]");
    if (!btn || !lastEditable) return;
    const label = `${btn.getAttribute("aria-label") || ""} ${btn.getAttribute("data-testid") || ""} ${btn.title || ""} ${btn.type || ""} ${btn.id || ""}`;
    if (!SEND_RX.test(label)) return;
    checkText(editableText(lastEditable), e, "submit_blocked", { via: "send_button" });
  }, true);

  window.addEventListener("submit", (e) => {
    if (!isProtected()) return;
    const text = [...e.target.querySelectorAll("textarea,input[type=text],input:not([type])")].map((el) => el.value).join("\n");
    checkText(text, e, "submit_blocked", { via: "form" });
  }, true);
})();
