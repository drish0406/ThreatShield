/**
 * Unified Defense SecOps Dashboard - Front-End Controller
 * Connects to FastAPI Backend via REST APIs and Real-Time WebSocket Telemetry
 */

const API_BASE = "http://127.0.0.1:8000/api/v1";
const WS_URL = "ws://127.0.0.1:8000/ws/telemetry";

let metricsChart = null;

document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initWebSocket();
  loadProvenance();
  loadQuarantine();
  loadSignatures();
  loadAnalytics();
  initScanner();
  initSignatureForm();

  document.getElementById("refreshProvenanceBtn").addEventListener("click", loadProvenance);
  document.getElementById("refreshQuarantineBtn").addEventListener("click", loadQuarantine);
});

// ==========================================
// 1. Navigation Tab Controller
// ==========================================
function initTabs() {
  const tabs = document.querySelectorAll(".nav-item");
  const panes = document.querySelectorAll(".tab-pane");
  const pageTitle = document.getElementById("pageTitle");

  const titles = {
    provenance: "Threat Provenance & Cross-Layer Correlation",
    quarantine: "Quarantine Isolation Vault Management",
    signatures: "Antivirus Signature Database & Update Hub",
    analytics: "Machine Learning Evaluation Benchmarks",
    scanner: "Interactive Real-Time Threat Scanner",
  };

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      panes.forEach((p) => p.classList.remove("active"));

      tab.classList.add("active");
      const target = tab.getAttribute("data-tab");
      document.getElementById(`pane-${target}`).classList.add("active");
      pageTitle.textContent = titles[target] || "Unified Defense Hub";

      if (target === "analytics" && metricsChart) {
        metricsChart.update();
      }
    });
  });
}

// ==========================================
// 2. WebSocket Telemetry Stream
// ==========================================
function initWebSocket() {
  const dot = document.getElementById("liveDot");
  const text = document.getElementById("connectionText");
  const stream = document.getElementById("eventStream");

  let ws = null;
  function connect() {
    try {
      ws = new WebSocket(WS_URL);
    } catch (e) {
      setTimeout(connect, 3000);
      return;
    }

    ws.onopen = () => {
      dot.className = "pulse-indicator";
      text.textContent = "Live Telemetry: Connected";
      logStreamLine("system", "[WEBSOCKET] Real-time defense feed established with backend.");
    };

    ws.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        handleLiveEvent(payload);
      } catch (err) {
        console.error("WS Parse error", err);
      }
    };

    ws.onclose = () => {
      dot.className = "pulse-indicator disconnected";
      text.textContent = "Live Telemetry: Disconnected (Retrying...)";
      setTimeout(connect, 2500);
    };

    ws.onerror = () => {
      ws.close();
    };
  }

  connect();
}

function logStreamLine(type, message) {
  const stream = document.getElementById("eventStream");
  const line = document.createElement("div");
  line.className = `stream-line ${type}`;
  const time = new Date().toLocaleTimeString();
  line.textContent = `[${time}] ${message}`;
  stream.appendChild(line);
  stream.scrollTop = stream.scrollHeight;
}

function handleLiveEvent(payload) {
  const type = payload.type;
  const data = payload.data;

  if (type === "WEB_THREAT_DETECTED") {
    logStreamLine("threat", `MALGUARD BLOCKED: [${data.threat_type.toUpperCase()}] ${data.url} (${(data.confidence * 100).toFixed(1)}% conf)`);
  } else if (type === "HOST_EVENT") {
    if (data.action === "QUARANTINED") {
      logStreamLine("quarantine", `mArUnGuard ISOLATED: File ${data.file_name} -> Threat: ${data.threat_name}`);
      loadQuarantine();
    } else {
      logStreamLine("success", `mArUnGuard SCANNED: Clean file ${data.file_name}`);
    }
  } else if (type === "THREAT_PROVENANCE_LINKED") {
    logStreamLine("threat", `ATTACK CORRELATED: Origin URL "${data.web_url}" dropped payload "${data.downloaded_filename}"`);
    prependProvenanceCard(data);
  } else if (type === "QUARANTINE_RESTORED" || type === "QUARANTINE_DELETED") {
    loadQuarantine();
  }
}

// ==========================================
// 3. Provenance History Loader
// ==========================================
async function loadProvenance() {
  const container = document.getElementById("provenanceList");
  try {
    const res = await fetch(`${API_BASE}/telemetry/provenance`);
    if (!res.ok) throw new Error();
    const list = await res.json();

    if (!list || list.length === 0) {
      container.innerHTML = `<div class="empty-state">No cross-layer attacks correlated yet. Run the live scanner or drop a test payload.</div>`;
      return;
    }

    container.innerHTML = "";
    list.forEach((item) => prependProvenanceCard(item, false));
  } catch (err) {
    container.innerHTML = `<div class="empty-state">Backend service offline or unreachable at ${API_BASE}</div>`;
  }
}

function prependProvenanceCard(record, prepend = true) {
  const container = document.getElementById("provenanceList");
  const empty = container.querySelector(".empty-state");
  if (empty) empty.remove();

  const card = document.createElement("div");
  card.className = "attack-chain-card";
  card.innerHTML = `
    <div class="chain-header">
      <span class="chain-id">${record.provenance_id || "PROV_ATTACK"}</span>
      <span class="chain-time">${record.matched_at} (Latency: &Delta;t ${record.time_delta_seconds || 0}s)</span>
    </div>
    <div class="chain-flow">
      <div class="flow-node">
        <div class="node-tag">Originating Web Vector</div>
        <div class="node-val" style="color: #c084fc;">${escapeHtml(record.web_url)}</div>
        <div style="font-size: 11px; color: #f87171; margin-top: 4px; font-weight: 600;">ML Verdict: ${record.web_threat_verdict?.toUpperCase() || "MALWARE"} (${Math.round((record.web_confidence || 0.95) * 100)}%)</div>
      </div>
      <div class="flow-arrow">&rarr;</div>
      <div class="flow-node">
        <div class="node-tag">Dropped File Payload</div>
        <div class="node-val">${escapeHtml(record.downloaded_filename)}</div>
        <div style="font-size: 11px; color: #94a3b8; font-family: monospace; margin-top: 4px;">SHA: ${(record.file_sha256 || "").substring(0, 16)}...</div>
      </div>
      <div class="flow-arrow">&rarr;</div>
      <div class="flow-node">
        <div class="node-tag">Host Defense Action</div>
        <div class="node-val" style="color: #ef4444; font-weight: 700;">${record.host_action || "QUARANTINED"}</div>
        <div style="font-size: 11px; color: #cbd5e1; margin-top: 4px;">Threat: ${escapeHtml(record.threat_signature || "Signature-Match")}</div>
      </div>
    </div>
    ${record.human_narrative ? `
    <div style="margin-top: 14px; padding-top: 10px; border-top: 1px solid rgba(255,255,255,0.06); font-size: 11.5px; color: #cbd5e1; line-height: 1.5;">
      <strong style="color: #c084fc;">Forensic Attribution Narrative:</strong> ${escapeHtml(record.human_narrative)}
    </div>` : ""}
  `;

  if (prepend && container.firstChild) {
    container.insertBefore(card, container.firstChild);
  } else {
    container.appendChild(card);
  }
}

// ==========================================
// 4. Quarantine Vault Management
// ==========================================
async function loadQuarantine() {
  const tbody = document.getElementById("quarantineTableBody");
  const countBadge = document.getElementById("quarantineCount");

  try {
    const res = await fetch(`${API_BASE}/quarantine`);
    if (!res.ok) throw new Error();
    const items = await res.json();

    countBadge.textContent = items.length;

    if (!items || items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="loading-td">Quarantine vault is empty. All clean.</td></tr>`;
      return;
    }

    tbody.innerHTML = "";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td style="font-family: monospace; color: #c084fc;">${item.quarantine_id}</td>
        <td><strong>${escapeHtml(item.original_filename)}</strong></td>
        <td><span style="color: #f87171;">${escapeHtml(item.threat_name)}</span></td>
        <td><span class="stat-badge" style="padding: 2px 6px; font-size: 11px;">${item.severity}</span></td>
        <td style="font-family: monospace; font-size: 11px;">${(item.sha256 || "").substring(0, 16)}...</td>
        <td style="font-size: 12px; color: #94a3b8;">${item.timestamp}</td>
        <td>
          <button class="btn-restore" data-id="${item.quarantine_id}">Restore</button>
          <button class="btn-delete" data-id="${item.quarantine_id}">Purge</button>
        </td>
      `;
      tbody.appendChild(tr);
    });

    tbody.querySelectorAll(".btn-restore").forEach((b) => {
      b.addEventListener("click", () => restoreItem(b.getAttribute("data-id")));
    });
    tbody.querySelectorAll(".btn-delete").forEach((b) => {
      b.addEventListener("click", () => deleteItem(b.getAttribute("data-id")));
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="loading-td">Failed to communicate with Quarantine API</td></tr>`;
  }
}

async function restoreItem(id) {
  if (!confirm(`Restore quarantined file ${id} back to original directory?`)) return;
  try {
    const res = await fetch(`${API_BASE}/quarantine/restore`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ quarantine_id: id }),
    });
    if (res.ok) {
      alert("File restored successfully.");
      loadQuarantine();
    } else {
      const err = await res.json();
      alert(`Restoration failed: ${err.detail || "Error"}`);
    }
  } catch (e) {
    alert("API call failed");
  }
}

async function deleteItem(id) {
  if (!confirm(`Permanently destroy and purge file ${id} from vault?`)) return;
  try {
    const res = await fetch(`${API_BASE}/quarantine/${id}`, { method: "DELETE" });
    if (res.ok) {
      alert("Quarantined payload purged permanently.");
      loadQuarantine();
    }
  } catch (e) {
    alert("Delete failed");
  }
}

// ==========================================
// 5. Signature Database Loader
// ==========================================
async function loadSignatures() {
  const tbody = document.getElementById("signaturesTableBody");
  const countBadge = document.getElementById("activeSigCount");

  try {
    const res = await fetch(`${API_BASE}/signatures`);
    if (!res.ok) throw new Error();
    const sigs = await res.json();

    countBadge.textContent = `${sigs.length} Loaded`;
    tbody.innerHTML = "";

    sigs.forEach((sig) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(sig.threat_name)}</strong></td>
        <td>${sig.threat_type}</td>
        <td><span style="color: ${sig.severity === "Critical" ? "#ef4444" : "#f59e0b"}; font-weight: 600;">${sig.severity}</span></td>
        <td style="font-family: monospace; font-size: 11px; color: #94a3b8;">${sig.sha256}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="4" class="loading-td">Failed to load signatures</td></tr>`;
  }
}

function initSignatureForm() {
  const form = document.getElementById("addSigForm");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      threat_name: document.getElementById("sigName").value.trim(),
      threat_type: document.getElementById("sigType").value,
      severity: document.getElementById("sigSeverity").value,
      sha256: document.getElementById("sigSha256").value.trim().toLowerCase(),
    };

    try {
      const res = await fetch(`${API_BASE}/signatures`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        alert("Signature deployed successfully to central database.");
        form.reset();
        loadSignatures();
      } else {
        alert("Failed to add signature");
      }
    } catch (err) {
      alert("Signature API error");
    }
  });
}

// ==========================================
// 6. ML Analytics & Benchmarks
// ==========================================
async function loadAnalytics() {
  try {
    const res = await fetch(`${API_BASE}/analytics/model`);
    if (!res.ok) throw new Error();
    const data = await res.json();

    document.getElementById("modelAcc").textContent = `${(data.accuracy * 100).toFixed(2)}%`;

    // Render Bar Chart
    const classes = data.classes || ["benign", "defacement", "malware", "phishing"];
    const precisions = [];
    const recalls = [];
    const f1s = [];

    classes.forEach((c) => {
      const row = data.classification_report?.[c] || {};
      precisions.push((row.precision || 0.9) * 100);
      recalls.push((row.recall || 0.9) * 100);
      f1s.push((row["f1-score"] || 0.9) * 100);
    });

    const ctx = document.getElementById("classMetricsChart").getContext("2d");
    if (metricsChart) metricsChart.destroy();

    metricsChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels: classes.map((c) => c.toUpperCase()),
        datasets: [
          { label: "Precision (%)", data: precisions, backgroundColor: "#a855f7", borderRadius: 4 },
          { label: "Recall (%)", data: recalls, backgroundColor: "#c084fc", borderRadius: 4 },
          { label: "F1-Score (%)", data: f1s, backgroundColor: "#ef4444", borderRadius: 4 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#94a3b8" } },
        },
        scales: {
          y: { min: 60, max: 100, ticks: { color: "#64748b" }, grid: { color: "rgba(255,255,255,0.05)" } },
          x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
        },
      },
    });

    // Render Confusion Matrix
    renderConfusionMatrix(data.confusion_matrix, classes);
  } catch (err) {
    console.error("Analytics load error", err);
  }
}

function renderConfusionMatrix(matrix, classes) {
  const wrap = document.getElementById("confusionMatrixWrap");
  if (!matrix || matrix.length === 0) return;

  let html = `<table class="cm-table"><thead><tr><th>Actual \\ Pred</th>`;
  classes.forEach((c) => { html += `<th>${c.toUpperCase()}</th>`; });
  html += `</tr></thead><tbody>`;

  matrix.forEach((row, i) => {
    html += `<tr><th style="color: #c084fc;">${classes[i].toUpperCase()}</th>`;
    row.forEach((val, j) => {
      const isDiag = i === j;
      html += `<td class="${isDiag ? "cm-cell-high" : ""}">${val}</td>`;
    });
    html += `</tr>`;
  });
  html += `</tbody></table>`;
  wrap.innerHTML = html;
}

// ==========================================
// 7. Interactive Threat Scanner
// ==========================================
function initScanner() {
  const input = document.getElementById("scanUrlInput");
  const btn = document.getElementById("btnRunScan");

  btn.addEventListener("click", () => {
    const url = input.value.trim();
    if (url) runScan(url);
  });

  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const url = input.value.trim();
      if (url) runScan(url);
    }
  });

  document.querySelectorAll(".btn-sample").forEach((b) => {
    b.addEventListener("click", () => {
      const sample = b.getAttribute("data-sample");
      input.value = sample;
      runScan(sample);
    });
  });
}

async function runScan(url) {
  const container = document.getElementById("scanResultsContainer");
  const btn = document.getElementById("btnRunScan");
  btn.textContent = "Analyzing...";
  btn.disabled = true;

  try {
    const res = await fetch(`${API_BASE}/classify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!res.ok) throw new Error();
    const data = await res.json();

    container.classList.remove("hidden");

    const threatEl = document.getElementById("resThreatType");
    threatEl.textContent = data.threat_type.toUpperCase();
    threatEl.className = `res-threat-type ${data.threat_type}`;

    const confPct = Math.round(data.confidence * 100);
    const fill = document.getElementById("resConfFill");
    fill.style.width = `${confPct}%`;
    fill.className = `conf-fill ${data.threat_type}`;

    document.getElementById("resConfText").textContent = `Confidence: ${confPct}% ${data.whitelist_bypassed ? "(Trusted Domain Whitelist)" : ""}`;
    document.getElementById("resLatency").textContent = `Inference Latency: ${data.inference_time_ms} ms`;

    // Render XAI Explanation & MITRE ATT&CK
    const xaiCard = document.getElementById("xaiExplanationCard");
    if (xaiCard && data.explanation) {
      xaiCard.classList.remove("hidden");
      document.getElementById("xaiRiskLevel").textContent = `RISK: ${(data.risk_level || "MEDIUM").toUpperCase()}`;
      document.getElementById("xaiSummary").textContent = data.explanation.human_summary || "Analysis complete.";
      
      const mitreWrap = document.getElementById("xaiMitreContainer");
      mitreWrap.innerHTML = "";
      (data.explanation.mitre_attack_techniques || []).forEach((t) => {
        const tag = document.createElement("span");
        tag.className = "chain-id";
        tag.style.background = "rgba(168, 85, 247, 0.15)";
        tag.style.border = "1px solid var(--purple-accent)";
        tag.style.color = "#c084fc";
        tag.style.fontSize = "11px";
        tag.textContent = `[${t.id}] ${t.name}`;
        mitreWrap.appendChild(tag);
      });
    }

    // Probability Bars
    const probContainer = document.getElementById("probBars");
    probContainer.innerHTML = "";
    Object.entries(data.class_probabilities || {}).forEach(([cls, prob]) => {
      const pct = Math.round(prob * 100);
      const row = document.createElement("div");
      row.className = "prob-row";
      row.innerHTML = `
        <span style="width: 80px; text-transform: uppercase;">${cls}</span>
        <div class="prob-bar-wrap">
          <div class="prob-bar-val" style="width: ${pct}%;"></div>
        </div>
        <span style="width: 40px; text-align: right; color: #94a3b8;">${pct}%</span>
      `;
      probContainer.appendChild(row);
    });

    // Lexical Signals
    const sigGrid = document.getElementById("signalsGrid");
    sigGrid.innerHTML = "";
    Object.entries(data.lexical_features || {}).forEach(([sig, val]) => {
      const cell = document.createElement("div");
      cell.className = "signal-cell";
      const displayVal = typeof val === "number" ? (val % 1 !== 0 ? val.toFixed(3) : val) : val;
      cell.innerHTML = `
        <span class="sig-name">${sig.replace(/_/g, " ")}</span>
        <span class="sig-val">${displayVal}</span>
      `;
      sigGrid.appendChild(cell);
    });
  } catch (err) {
    alert("Failed to analyze URL. Ensure backend server is running.");
  } finally {
    btn.textContent = "Analyze Threat";
    btn.disabled = false;
  }
}

function escapeHtml(text) {
  if (!text) return "";
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
