// SentinelWall Dashboard Frontend
const API_BASE = "";
let token = localStorage.getItem("sw_token") || null;
let ws = null;
let demoInterval = null;
let demoStepIndex = 0;
let demoBlockCount = 0;

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

async function apiFetch(path, opts = {}) {
  opts.headers = { ...(opts.headers || {}), Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const res = await fetch(API_BASE + path, opts);
  if (res.status === 401) { logout(); throw new Error("Unauthorized"); }
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

// ---------- Auth ----------
$("#login-btn").addEventListener("click", async () => {
  const username = $("#login-username").value;
  const password = $("#login-password").value;
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) throw new Error("Invalid credentials");
    const data = await res.json();
    token = data.access_token;
    localStorage.setItem("sw_token", token);
    showApp();
  } catch (e) {
    $("#login-error").textContent = e.message;
  }
});

$("#logout-btn").addEventListener("click", logout);

function logout() {
  token = null;
  localStorage.removeItem("sw_token");
  if (ws) ws.close();
  $("#app").classList.add("hidden");
  $("#login-screen").classList.remove("hidden");
}

function showApp() {
  $("#login-screen").classList.add("hidden");
  $("#app").classList.remove("hidden");
  $("#login-password").value = "admin";
  loadOverview();
  loadRules();
  connectLiveFeed();
  try { openTab('overview'); } catch (e) { /* ignore */ }
}

// Helper: open a specific tab by name
function openTab(tabName) {
  $$(".sidebar li").forEach((l) => l.classList.toggle("active", l.dataset.tab === tabName));
  $$(".tab").forEach((t) => t.classList.add("hidden"));
  const el = $(`#tab-${tabName}`);
  if (el) el.classList.remove("hidden");
}

// ---------- Tabs ----------
$$(".sidebar li").forEach((li) => {
  li.addEventListener("click", () => {
    $$(".sidebar li").forEach((l) => l.classList.remove("active"));
    li.classList.add("active");
    $$(".tab").forEach((t) => t.classList.add("hidden"));
    const target = $(`#tab-${li.dataset.tab}`);
    if (target) target.classList.remove("hidden");
    if (li.dataset.tab === "events") loadEvents();
    if (li.dataset.tab === "blocked") loadBlocked();
  });
});

document.querySelectorAll(".primary-btn, .ghost-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.targetTab;
    if (!target) return;
    $$(".sidebar li").forEach((li) => {
      li.classList.toggle("active", li.dataset.tab === target);
    });
    $$(".tab").forEach((t) => t.classList.add("hidden"));
    const el = $(`#tab-${target}`);
    if (el) el.classList.remove("hidden");
    if (target === "events") loadEvents();
    if (target === "blocked") loadBlocked();
  });
});

// ---------- Overview ----------
async function loadOverview() {
  try {
    const s = await apiFetch("/api/stats/summary");
    $("#stat-total").textContent = s.total_packets;
    $("#stat-allowed").textContent = s.allowed;
    $("#stat-denied").textContent = s.denied;
    $("#stat-events").textContent = s.security_events;
    $("#stat-blocked").textContent = s.active_blocks;
    $("#top-talkers").innerHTML = s.top_talkers.map(t => `<li><span>${t.ip}</span><span>${t.count}</span></li>`).join("");
    $("#top-blocked").innerHTML = s.top_blocked.map(t => `<li><span>${t.ip}</span><span>${t.count}</span></li>`).join("");
  } catch (e) { console.error(e); }
}

// ---------- Rules ----------
async function loadRules() {
  try {
    const rules = await apiFetch("/api/rules");
    $("#rules-table tbody").innerHTML = rules.map(r => `
      <tr>
        <td>${r.id}</td><td>${r.name}</td><td>${r.proto}</td>
        <td class="action-${r.action}">${r.action}</td>
        <td>${r.enabled ? "✅" : "⛔"}</td>
        <td><button onclick="toggleRule(${r.id})">Toggle</button></td>
      </tr>`).join("");
  } catch (e) { console.error(e); }
}

async function toggleRule(id) {
  await apiFetch(`/api/rules/${id}/toggle`, { method: "POST" });
  loadRules();
}

// ---------- Events ----------
async function loadEvents() {
  const events = await apiFetch("/api/logs/events?limit=100");
  $("#events-table tbody").innerHTML = events.map(e => `
    <tr><td>${new Date(e.timestamp).toLocaleString()}</td><td>${e.event_type}</td>
    <td>${e.src_ip}</td><td>${e.severity}</td><td>${e.description}</td></tr>`).join("");
}

// ---------- Blocked IPs ----------
async function loadBlocked() {
  const rows = await apiFetch("/api/blocked-ips");
  $("#blocked-table tbody").innerHTML = rows.map(b => `
    <tr><td>${b.ip_address}</td><td>${b.reason}</td>
    <td>${new Date(b.blocked_at).toLocaleString()}</td>
    <td>${b.expires_at ? new Date(b.expires_at).toLocaleString() : "Permanent"}</td>
    <td><button onclick="unblockIP('${b.ip_address}')">Unblock</button></td></tr>`).join("");
}

$("#block-ip-btn").addEventListener("click", async () => {
  const ip_address = $("#block-ip-input").value.trim();
  const reason = $("#block-reason-input").value.trim() || "Manually blocked";
  if (!ip_address) return;
  await apiFetch("/api/blocked-ips", { method: "POST", body: JSON.stringify({ ip_address, reason }) });
  $("#block-ip-input").value = ""; $("#block-reason-input").value = "";
  loadBlocked();
});

async function unblockIP(ip) {
  await apiFetch(`/api/blocked-ips/${ip}`, { method: "DELETE" });
  loadBlocked();
}

// ---------- Live traffic feed (WebSocket) ----------

function addTimelineEvent(label, kind, detail) {
  const list = $("#demo-timeline");
  if (!list) return;
  const item = document.createElement("li");
  item.innerHTML = `
    <span class="timeline-badge ${kind}">${label}</span>
    <span class="timeline-text">${detail}</span>
    <span class="timeline-time">${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
  `;
  list.prepend(item);
  while (list.children.length > 12) list.removeChild(list.lastChild);
}

function setDemoStatus(mode, flow) {
  const status = $("#demo-status-text");
  const active = $("#active-flow-text");
  if (status) status.textContent = mode;
  if (active) active.textContent = flow;
}

function animateWorkflowStep(stepIndex) {
  const steps = document.querySelectorAll(".workflow-step");
  steps.forEach((step, idx) => {
    step.classList.toggle("active", idx === stepIndex);
    step.classList.toggle("done", idx < stepIndex);
  });
}

function simulatePacketEvent() {
  const actions = [
    { label: "scan", kind: "scan", mode: "Inspecting", flow: "WAN → LAN scan", detail: "Packet inspection started on WAN → LAN route" },
    { label: "allow", kind: "allow", mode: "Allowed", flow: "Trusted DNS lookup", detail: "Allowed internal DNS request to 10.0.0.30 on port 53" },
    { label: "deny", kind: "deny", mode: "Blocked", flow: "Port scan detected", detail: "Denied external probe from 203.0.113.8 targeting port 445" },
    { label: "scan", kind: "scan", mode: "Learning", flow: "Rate limit check", detail: "Analyzing burst pattern from 198.51.100.22 across multiple ports" },
    { label: "deny", kind: "deny", mode: "Blocked", flow: "SYN flood defense", detail: "Auto-blocked SYN flood pattern from 203.0.113.77" },
    { label: "allow", kind: "allow", mode: "Allowed", flow: "Web admin access", detail: "Allowed verified admin session from 10.0.0.12 to 192.168.1.8:443" },
    { label: "deny", kind: "deny", mode: "Blocked", flow: "Brute-force attempt", detail: "Blocked repeated login attempts from 198.51.100.44" }
  ];

  const next = actions[demoStepIndex % actions.length];
  demoStepIndex += 1;

  const stepMap = {
    scan: 1,
    allow: 2,
    deny: 3,
  };

  animateWorkflowStep((demoStepIndex - 1) % document.querySelectorAll(".workflow-step").length);
  setDemoStatus(next.mode, next.flow);
  addTimelineEvent(next.label, next.kind, next.detail);

  if (next.kind === "deny" || next.label === "scan") {
    demoBlockCount += 1;
    const countEl = $("#demo-block-count");
    if (countEl) countEl.textContent = String(demoBlockCount);
  }

  const trafficRow = {
    type: "traffic",
    timestamp: new Date().toISOString(),
    src_ip: next.kind === "deny" ? "203.0.113.8" : "10.0.0.12",
    dst_ip: next.kind === "deny" ? "192.168.1.7" : "192.168.1.8",
    dst_port: next.kind === "deny" ? 445 : 443,
    protocol: next.label === "scan" ? "TCP" : "UDP",
    action: next.kind === "deny" ? "deny" : "allow",
    rule_name: next.kind === "deny" ? "Deny-External-Scan" : "Allow-Internal-Admin"
  };

  const tbody = $("#traffic-table tbody");
  if (tbody) {
    const row = document.createElement("tr");
    row.innerHTML = `<td>${new Date(trafficRow.timestamp).toLocaleTimeString()}</td><td>${trafficRow.src_ip}</td><td>${trafficRow.dst_ip}</td><td>${trafficRow.dst_port}</td><td>${trafficRow.protocol}</td><td class="action-${trafficRow.action}">${trafficRow.action}</td><td>${trafficRow.rule_name}</td>`;
    tbody.prepend(row);
    while (tbody.children.length > 12) tbody.removeChild(tbody.lastChild);
  }
}

function startAutoDemo() {
  if (demoInterval) return;
  setDemoStatus("Running", "Inbound traffic scan");
  addTimelineEvent("scan", "scan", "Traffic inspection started on WAN → LAN path");
  animateWorkflowStep(0);
  demoInterval = setInterval(simulatePacketEvent, 2600);
}

function stopAutoDemo() {
  if (demoInterval) {
    clearInterval(demoInterval);
    demoInterval = null;
  }
  setDemoStatus("Paused", "Manual review");
  addTimelineEvent("pause", "allow", "Demo mode paused for manual walkthrough");
}

function triggerAttackDemo() {
  setDemoStatus("Attack", "SYN flood detection");
  demoBlockCount += 1;
  const countEl = $("#demo-block-count");
  if (countEl) countEl.textContent = String(demoBlockCount);
  addTimelineEvent("deny", "deny", "Attack alert: rapid SYN flood from 203.0.113.91 was auto-blocked");
  animateWorkflowStep(3);
}

function manualBlockDemo() {
  setDemoStatus("Blocked", "Manual rule enforcement");
  demoBlockCount += 1;
  const countEl = $("#demo-block-count");
  if (countEl) countEl.textContent = String(demoBlockCount);
  addTimelineEvent("deny", "deny", "Operator manually blocked 198.51.100.44 for brute-force activity");
  animateWorkflowStep(4);
}

function manualAllowDemo() {
  setDemoStatus("Allowed", "Trusted traffic");
  addTimelineEvent("allow", "allow", "Operator approved internal admin session from 10.0.0.12");
  animateWorkflowStep(5);
}

$("#start-demo-btn")?.addEventListener("click", startAutoDemo);
$("#pause-demo-btn")?.addEventListener("click", stopAutoDemo);
$("#trigger-attack-btn")?.addEventListener("click", triggerAttackDemo);
$("#manual-block-btn")?.addEventListener("click", manualBlockDemo);
$("#manual-allow-btn")?.addEventListener("click", manualAllowDemo);

function connectLiveFeed() {
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  ws = new WebSocket(`${protocol}//${location.host}/ws/live`);
  ws.onmessage = (event) => {
    const d = JSON.parse(event.data);
    if (d.type !== "traffic") return;
    const tbody = $("#traffic-table tbody");
    const row = document.createElement("tr");
    row.innerHTML = `<td>${new Date(d.timestamp).toLocaleTimeString()}</td><td>${d.src_ip}</td>
      <td>${d.dst_ip}</td><td>${d.dst_port ?? "-"}</td><td>${d.protocol}</td>
      <td class="action-${d.action}">${d.action}</td><td>${d.rule_name ?? "-"}</td>`;
    tbody.prepend(row);
    while (tbody.children.length > 100) tbody.removeChild(tbody.lastChild);
  };
  ws.onclose = () => setTimeout(connectLiveFeed, 3000);
}

// Auto-login if token exists
if (token) showApp();
