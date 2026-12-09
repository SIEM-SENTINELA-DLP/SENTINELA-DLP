/*
 * Sentinela DLP — service worker.
 * Recebe eventos do content script, calcula fingerprints (o valor bruto não sai da extensão),
 * enfileira e envia ao servidor. Configuração via política gerenciada (GPO/Intune/Google Admin)
 * em chrome.storage.managed, complementada pela política central baixada do servidor.
 */
importScripts("detectors.js");
const D = globalThis.SentinelaDetectors;

const QUEUE_MAX = 500;

// Política gerenciada (GPO/Intune/MDM) tem prioridade. Sem ela (teste local, extensão
// carregada sem empacotar), vale o que foi salvo na página de opções.
async function managed() {
  let m = {};
  try { m = (await chrome.storage.managed.get(null)) || {}; } catch (_) { m = {}; }
  if (Object.keys(m).length) return m;
  const { devConfig = {} } = await chrome.storage.local.get("devConfig");
  return devConfig;
}

async function getConfig() {
  const m = await managed();
  const { remotePolicy = {} } = await chrome.storage.local.get("remotePolicy");
  const rb = remotePolicy.browser || {};
  const rd = remotePolicy.detectors || {};
  const cfg = {
    mode: m.mode || remotePolicy.mode || "enforce",
    block_severity: m.block_severity || rb.block_severity || "medium",
    block_source_code: m.block_source_code ?? rb.block_source_code ?? true,
    custom_markers: [...(rd.custom_markers || []), ...(m.custom_markers || [])],
    bulk_pii_threshold: rd.bulk_pii_threshold || 5,
    max_file_scan_bytes: rb.max_file_scan_bytes || 5 * 1024 * 1024,
  };
  const domains = m.protected_domains || rb.protected_domains;
  if (domains && domains.length) cfg.protected_domains = domains;          // substitui a lista padrão
  if (m.extra_protected_domains) cfg.extra_protected_domains = m.extra_protected_domains;  // soma à lista
  if (m.blocked_upload_extensions) cfg.blocked_upload_extensions = m.blocked_upload_extensions;
  return JSON.parse(JSON.stringify(cfg));
}

async function identity() {
  try {
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: "ANY" });
    return info.email || "";
  } catch (_) { return ""; }
}

async function browserId() {
  let { browserId } = await chrome.storage.local.get("browserId");
  if (!browserId) {
    browserId = crypto.randomUUID();
    await chrome.storage.local.set({ browserId });
  }
  return browserId;
}

async function handleEvent(msg) {
  const m = await managed();
  const { remotePolicy = {} } = await chrome.storage.local.get("remotePolicy");
  const key = m.fingerprint_key || remotePolicy.fingerprint_key || "troque-esta-chave-no-config";
  const findings = [];
  for (const f of msg.raw || []) {
    findings.push({ kind: f.kind, label: f.label, severity: f.severity, category: f.category, preview: f.preview,
      fingerprint: await D.fingerprint(f.kind, f.raw || "", key) });
  }
  const user = await identity();
  const event = {
    id: crypto.randomUUID(),
    ts: Date.now() / 1000,
    product: "sentinela-dlp",
    host: m.host_label ? `${m.host_label}` : "",
    user,
    source: "browser",
    type: msg.event.type,
    severity: msg.event.severity,
    action: msg.event.action,
    details: { ...msg.event.details, browser_id: await browserId(), user_agent: navigator.userAgent },
    findings: { severity: msg.event.severity, summary: msg.event.summary, findings },
  };
  const { queue = [] } = await chrome.storage.local.get("queue");
  queue.push(event);
  await chrome.storage.local.set({ queue: queue.slice(-QUEUE_MAX) });
  await flush();
}

async function flush() {
  const m = await managed();
  if (!m.server_url || !m.ingest_token) return;
  const { queue = [] } = await chrome.storage.local.get("queue");
  if (!queue.length) return;
  try {
    const r = await fetch(`${m.server_url.replace(/\/$/, "")}/api/v1/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${m.ingest_token}` },
      body: JSON.stringify({ events: queue.slice(0, 200) }),
    });
    await chrome.storage.local.set({ lastFlush: { ts: Date.now(), status: r.status } });
    if (r.ok || r.status === 400 || r.status === 422) {
      const { queue: current = [] } = await chrome.storage.local.get("queue");
      await chrome.storage.local.set({ queue: current.slice(Math.min(200, queue.length)) });
    }
  } catch (e) {
    await chrome.storage.local.set({ lastFlush: { ts: Date.now(), status: 0, error: String(e) } });  // offline: tenta no próximo alarme
  }
}

async function refreshPolicy() {
  const m = await managed();
  if (!m.server_url || !m.ingest_token) return;
  try {
    const r = await fetch(`${m.server_url.replace(/\/$/, "")}/api/v1/policy/browser`, { headers: { Authorization: `Bearer ${m.ingest_token}` } });
    if (r.ok) await chrome.storage.local.set({ remotePolicy: await r.json() });
  } catch (_) { /* mantém a última política */ }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "getConfig") { getConfig().then(sendResponse); return true; }
  if (msg.type === "event") { handleEvent(msg).then(() => sendResponse({ ok: true })); return true; }
  if (msg.type === "status") { status().then(sendResponse); return true; }
  return false;
});

chrome.runtime.onInstalled.addListener(async (details) => {
  chrome.alarms.create("flush", { periodInMinutes: 1 });
  chrome.alarms.create("policy", { periodInMinutes: 30 });
  refreshPolicy();
  // Sem política da empresa e sem configuração salva: abre a página de opções (teste local)
  const m = await managed();
  if (details.reason === "install" && !m.server_url) chrome.runtime.openOptionsPage();
});
chrome.runtime.onStartup.addListener(() => { refreshPolicy(); flush(); });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "flush") flush(); if (a.name === "policy") refreshPolicy(); });
chrome.storage.onChanged.addListener((changes, area) => { if (area === "local" && changes.devConfig) { refreshPolicy(); flush(); } });

// Estado para a página de opções: origem da configuração, fila e último envio.
async function status() {
  let isManaged = false;
  try { isManaged = Object.keys((await chrome.storage.managed.get(null)) || {}).length > 0; } catch (_) { /* sem schema */ }
  const { queue = [], lastFlush = null, remotePolicy = null } = await chrome.storage.local.get(["queue", "lastFlush", "remotePolicy"]);
  return { managed: isManaged, queued: queue.length, lastFlush, hasRemotePolicy: !!remotePolicy };
}
