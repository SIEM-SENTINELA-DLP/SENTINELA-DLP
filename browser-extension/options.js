"use strict";
const $ = (id) => document.getElementById(id);
const FIELDS = ["server_url", "ingest_token", "mode", "block_severity"];

function show(text, ok) { $("msg").textContent = text; $("msg").className = ok ? "ok" : "bad"; }

async function refreshStatus() {
  const st = await chrome.runtime.sendMessage({ type: "status" });
  $("managedNote").hidden = !st.managed;
  $("queued").textContent = String(st.queued);
  $("last").textContent = st.lastFlush
    ? `${new Date(st.lastFlush.ts).toLocaleString("pt-BR")} · ${st.lastFlush.status ? "HTTP " + st.lastFlush.status : "falhou: " + (st.lastFlush.error || "")}`
    : "nenhum";
  $("pol").textContent = st.hasRemotePolicy ? "recebida" : "ainda não recebida";
}

async function load() {
  const { devConfig = {} } = await chrome.storage.local.get("devConfig");
  $("server_url").value = devConfig.server_url || "http://localhost:8443";
  $("ingest_token").value = devConfig.ingest_token || "";
  $("mode").value = devConfig.mode || "enforce";
  $("block_severity").value = devConfig.block_severity || "medium";
  refreshStatus();
}

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cfg = {};
  for (const f of FIELDS) cfg[f] = $(f).value.trim();
  cfg.server_url = cfg.server_url.replace(/\/$/, "");
  await chrome.storage.local.set({ devConfig: cfg });
  show("Salvo. Recarregue as abas abertas dos sites de IA.", true);
  setTimeout(refreshStatus, 1500);
});

$("test").addEventListener("click", async () => {
  const url = $("server_url").value.trim().replace(/\/$/, "");
  const token = $("ingest_token").value.trim();
  try {
    const r = await fetch(`${url}/api/v1/policy/browser`, { headers: { Authorization: `Bearer ${token}` } });
    if (r.ok) show("Conectado ao servidor.", true);
    else if (r.status === 401 || r.status === 403) show("Servidor respondeu, mas o token foi recusado.", false);
    else show(`Servidor respondeu HTTP ${r.status}.`, false);
  } catch (err) {
    show("Não foi possível alcançar o servidor. Confira a URL e se ele está rodando.", false);
  }
});

load();
