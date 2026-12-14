/**
 * Browser UI Controller for PulseOps Open Agentic Web Hub.
 * Uses safe DOM creation (textContent only, never innerHTML) to avoid XSS.
 */

import { WwawBrowserRuntime } from "./runtime/wwaw-runtime.js";

let runtime = null;
let lastReport = null;

const el = (id) => document.getElementById(id);

async function fetchJson(url) {
  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`Failed to fetch ${url} (HTTP ${resp.status})`);
  return resp.json();
}

function requestModalConsent(request) {
  return new Promise((resolve) => {
    const dialog = el("consent-dialog");
    el("consent-title").textContent =
      request.kind === "cross_network_call"
        ? "Cross-Network Peer Consent Required"
        : "Sensitive WebMCP Action Consent Required";
    el("consent-body").textContent = `Target: ${request.label} (${request.target})`;
    el("consent-payload").textContent = request.payloadSummary || "(no payload)";

    const approveBtn = el("consent-approve");
    const denyBtn = el("consent-deny");
    let settled = false;

    const cleanup = (decision) => {
      if (settled) return;
      settled = true;
      approveBtn.removeEventListener("click", onApprove);
      denyBtn.removeEventListener("click", onDeny);
      dialog.removeEventListener("cancel", onCancel);
      if (dialog.open) {
        dialog.close();
      }
      resolve(decision);
    };
    const onApprove = () => cleanup(true);
    const onDeny = () => cleanup(false);
    const onCancel = (ev) => {
      ev.preventDefault();
      cleanup(false);
    };

    approveBtn.addEventListener("click", onApprove);
    denyBtn.addEventListener("click", onDeny);
    dialog.addEventListener("cancel", onCancel);
    dialog.showModal();
  });
}

function renderCruseCards(cards) {
  const container = el("cruse-output");
  container.replaceChildren();

  for (const card of cards) {
    const box = document.createElement("div");
    box.className = "card";

    const h3 = document.createElement("h3");
    h3.textContent = card.title;
    box.appendChild(h3);

    if (card.type === "status_card") {
      const badge = document.createElement("span");
      badge.className = `badge badge-${card.badge}`;
      badge.textContent = card.badge;
      box.appendChild(badge);

      const dl = document.createElement("dl");
      for (const f of card.fields) {
        const dt = document.createElement("dt");
        dt.textContent = f.label;
        const dd = document.createElement("dd");
        dd.textContent = f.value;
        dl.append(dt, dd);
      }
      box.appendChild(dl);
    } else if (card.type === "checklist_table") {
      const list = document.createElement("ul");
      for (const row of card.rows) {
        const li = document.createElement("li");
        const tag = document.createElement("span");
        tag.className = `badge badge-${row.severity}`;
        tag.textContent = row.severity;
        li.append(tag, document.createTextNode(` ${row.item}`));
        list.appendChild(li);
      }
      box.appendChild(list);
    }
    container.appendChild(box);
  }
}

function renderConsentAudit(entries) {
  const consentList = el("consent-list");
  consentList.replaceChildren();
  for (const audit of entries) {
    const li = document.createElement("li");
    li.textContent = `${audit.approved ? "APPROVED" : "DENIED"} (${audit.type}) ${audit.target} — ${audit.reason}`;
    consentList.appendChild(li);
  }
}

function renderTraces(result) {
  const traceList = el("trace-list");
  traceList.replaceChildren();
  for (const entry of result.trace) {
    const li = document.createElement("li");
    li.textContent = `[${entry.agent}] ${entry.action} — ${entry.detail}`;
    traceList.appendChild(li);
  }

  renderConsentAudit(result.consentAudit);
}

async function bootstrap() {
  try {
    let manifestUrl = new URL("./.well-known/agent-manifest.json", window.location.href);
    let manifest;
    try {
      manifest = await fetchJson(manifestUrl.href);
    } catch {
      manifestUrl = new URL("./agent-manifest.json", window.location.href);
      manifest = await fetchJson(manifestUrl.href);
    }
    const fetchManifestRelativeJson = (target) =>
      fetchJson(new URL(target, manifestUrl).href);
    const network = await fetchManifestRelativeJson(manifest.network);
    runtime = new WwawBrowserRuntime({
      manifest,
      network,
      fetchJson: fetchManifestRelativeJson,
      onConsentRequest: requestModalConsent,
    });

    const sampleWrap = el("sample-buttons");
    manifest.sample_queries.forEach((q, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sample-chip";
      btn.textContent = `Sample ${idx + 1}`;
      btn.addEventListener("click", () => {
        el("query-input").value = q;
      });
      sampleWrap.appendChild(btn);
    });
    el("query-input").value = manifest.sample_queries[0] || "";

    const agentList = el("agent-list");
    for (const agent of network.agents) {
      const li = document.createElement("li");
      li.textContent = `${agent.name} (${agent.role}): ${agent.description}`;
      agentList.appendChild(li);
    }
    el("status-line").textContent = `Manifest '${manifest.name}' loaded (${network.agents.length} local agents + ${manifest.allowed_peers.length} allowed peer network).`;
  } catch (err) {
    el("status-line").textContent = `Initialization error: ${err.message}`;
  }
}

el("provider-mode").addEventListener("change", (ev) => {
  el("byok-fields").classList.toggle("hidden", ev.target.value !== "openai_compatible_byok");
});

el("run-btn").addEventListener("click", async () => {
  if (!runtime) return;
  runtime.setByokConfig({
    mode: el("provider-mode").value,
    endpoint: el("byok-endpoint").value,
    model: el("byok-model").value,
    apiKey: el("byok-key").value,
  });

  el("status-line").textContent = "Executing browser-native agent network...";
  try {
    lastReport = await runtime.runQuery(el("query-input").value, {
      requestPeerReview: el("peer-toggle").checked,
    });
    renderCruseCards(lastReport.cruseCards);
    renderTraces(lastReport);
    el("export-btn").disabled = false;
    el("status-line").textContent = `Completed (${lastReport.decision}) in ${lastReport.trace.length} bounded steps.`;
  } catch (err) {
    el("status-line").textContent = `Run failed: ${err.message}`;
  }
});

el("export-btn").addEventListener("click", async () => {
  if (!runtime || !lastReport) return;
  const out = await runtime.mcpBridge.invoke("export_readiness_report", { report: lastReport });
  renderConsentAudit(runtime.consentGuard.auditLog);
  if (out.blocked) {
    el("status-line").textContent = `Export canceled: ${out.reason}`;
    return;
  }
  const blob = new Blob([out.result.content], { type: "application/json" });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = out.result.filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  el("status-line").textContent = `Exported ${out.result.filename} via WebMCP.`;
});

bootstrap();
