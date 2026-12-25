// WireGuard Portable Desktop UI Controller (Vanilla ES Module)

const urlParams = new URLSearchParams(window.location.search);
const API_TOKEN = urlParams.get("token") || "";

const state = {
  system: null,
  settings: null,
  profiles: [],
  selectedId: null,
  status: { state: "disconnected", history: [] },
  logs: [],
  view: "profile", // "profile" | "logs" | "settings"
  tab: "overview", // "overview" | "raw"
  lastProbe: null,
  parseTimer: null,
};

const $ = (id) => document.getElementById(id);

// --- Authenticated Fetch Helper ---
async function api(path, options = {}) {
  const headers = {
    "X-WG-Token": API_TOKEN,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

// --- Toast Notifications ---
function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("toast-container").appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.2s ease";
    setTimeout(() => el.remove(), 220);
  }, 3200);
}

// --- Formatting Helpers ---
function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

function formatRate(bps) {
  if (!bps || bps <= 0) return "0 B/s";
  const bitsPerSec = bps * 8;
  if (bitsPerSec >= 1_000_000) {
    return `${(bitsPerSec / 1_000_000).toFixed(1)} Mbps`;
  }
  if (bps >= 1024) {
    return `${(bps / 1024).toFixed(1)} KB/s`;
  }
  return `${Math.round(bps)} B/s`;
}

function formatDuration(sec) {
  sec = Math.max(0, Math.floor(sec || 0));
  const h = String(Math.floor(sec / 3600)).padStart(2, "0");
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function formatHandshake(epochSec) {
  if (!epochSec || epochSec <= 0) return "Waiting…";
  const ago = Math.max(0, Math.floor(Date.now() / 1000) - epochSec);
  if (ago < 5) return "Just now";
  if (ago < 60) return `${ago}s ago`;
  if (ago < 3600) return `${Math.floor(ago / 60)}m ${ago % 60}s ago`;
  return `${Math.floor(ago / 3600)}h ago`;
}

function selectedProfile() {
  return state.profiles.find((p) => p.id === state.selectedId) || null;
}

function isSelectedConnected() {
  return (
    state.selectedId &&
    state.status.profileId === state.selectedId &&
    (state.status.state === "connected" || state.status.state === "connecting")
  );
}

// --- Bootstrap & SSE ---
async function init() {
  try {
    const boot = await api("/api/bootstrap");
    state.system = boot.system;
    state.settings = boot.settings;
    state.profiles = boot.profiles || [];
    state.status = boot.status || { state: "disconnected" };
    state.logs = boot.logs || [];

    if (state.status.profileId && state.profiles.some((p) => p.id === state.status.profileId)) {
      state.selectedId = state.status.profileId;
    } else if (state.profiles.length > 0) {
      state.selectedId = state.profiles[0].id;
    }

    renderAll();
    connectSSE();
  } catch (err) {
    toast(`Failed to initialize: ${err.message}`, "err");
  }
}

function connectSSE() {
  const es = new EventSource(`/api/events?token=${encodeURIComponent(API_TOKEN)}`);
  es.addEventListener("status", (ev) => {
    try {
      state.status = JSON.parse(ev.data);
      renderSidebar();
      renderSystemHeader();
      if (state.view === "profile") {
        renderConnectionHeader();
        renderMoonlightPanel();
        renderTelemetry();
      }
    } catch {
      // ignore malformed frame
    }
  });
  es.addEventListener("log", (ev) => {
    try {
      const entry = JSON.parse(ev.data);
      state.logs.push(entry);
      if (state.logs.length > 500) state.logs.shift();
      if (state.view === "logs") appendLogLine(entry);
    } catch {
      // ignore
    }
  });
  es.onerror = () => {
    // EventSource auto-reconnects seamlessly
  };
}

// --- Rendering ---
function renderAll() {
  renderSystemHeader();
  renderSidebar();
  renderViewVisibility();
  if (state.view === "profile") renderProfileDetail();
  if (state.view === "logs") renderLogs();
  if (state.view === "settings") renderSettings();
}

function renderSystemHeader() {
  const mark = $("brand-status-mark");
  mark.dataset.state = state.status.state || "disconnected";

  if (!state.system) return;
  const parts = [];
  parts.push(state.system.isPortable ? "Portable" : "Local");
  parts.push(state.system.isElevated ? "Admin" : "Standard User");
  $("system-priv-label").textContent = parts.join(" · ");
}

function renderSidebar() {
  const list = $("profile-list");
  $("profile-count").textContent = String(state.profiles.length);
  list.innerHTML = "";

  for (const p of state.profiles) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "profile-item" + (state.view === "profile" && p.id === state.selectedId ? " selected" : "");
    if (state.status.profileId === p.id) {
      btn.dataset.active = state.status.state;
    }

    const endpoint = p.parsed?.peers?.[0]?.endpoint || "No endpoint";
    const modeLabel = p.mode === "relay" ? "Relay" : "Wintun";

    btn.innerHTML = `
      <span class="profile-dot"></span>
      <div class="profile-item-body">
        <div class="profile-item-top">
          <span class="profile-item-name"></span>
          <span class="mode-mini">${modeLabel}</span>
        </div>
        <div class="profile-item-sub mono"></div>
      </div>
    `;
    btn.querySelector(".profile-item-name").textContent = p.name;
    btn.querySelector(".profile-item-sub").textContent = endpoint;
    btn.addEventListener("click", () => {
      state.selectedId = p.id;
      state.view = "profile";
      state.lastProbe = null;
      renderAll();
    });
    list.appendChild(btn);
  }

  $("nav-logs").classList.toggle("active", state.view === "logs");
  $("nav-settings").classList.toggle("active", state.view === "settings");
}

function renderViewVisibility() {
  const hasProfile = Boolean(selectedProfile());
  $("view-empty").classList.toggle("hidden", !(state.view === "profile" && !hasProfile));
  $("view-profile").classList.toggle("hidden", !(state.view === "profile" && hasProfile));
  $("view-logs").classList.toggle("hidden", state.view !== "logs");
  $("view-settings").classList.toggle("hidden", state.view !== "settings");
}

function renderProfileDetail() {
  const p = selectedProfile();
  if (!p) return;

  renderConnectionHeader();
  renderMoonlightPanel();
  renderTelemetry();

  // Populate form options
  $("opt-name").value = p.name || "";
  $("opt-ml-host").value = p.moonlightHost || "";
  $("opt-ml-bind").value = p.moonlightBindIP || "127.0.0.1";
  $("opt-ml-offset").value = p.moonlightPortOffset ?? 0;
  $("opt-ml-enabled").checked = Boolean(p.moonlightEnabled);
  $("opt-socks-enabled").checked = Boolean(p.enableSocks5);
  $("opt-socks-addr").value = p.socks5Addr || "127.0.0.1:1080";
  $("opt-pubkey").textContent = p.parsed?.interface?.publicKey || "—";

  const summary = $("parsed-summary");
  if (p.parsed) {
    const ips = (p.parsed.interface.addresses || []).join(", ") || "—";
    const dns = (p.parsed.interface.dns || []).join(", ") || "None";
    const mtu = p.parsed.interface.mtu || 1420;
    const allowed = (p.parsed.peers?.[0]?.allowedIPs || []).join(", ") || "—";
    summary.innerHTML = `
      <span>Address: <strong>${escapeHTML(ips)}</strong></span>
      <span>MTU: <strong>${mtu}</strong></span>
      <span>DNS: <strong>${escapeHTML(dns)}</strong></span>
      <span>AllowedIPs: <strong>${escapeHTML(allowed)}</strong></span>
    `;
  } else {
    summary.textContent = "Config could not be parsed — inspect the WireGuard .conf tab.";
  }

  $("raw-conf-editor").value = p.rawConfig || "";
  $("raw-validation").textContent = "Valid WireGuard config";
  $("raw-validation").className = "validation-tag valid";

  renderTabs();
}

function renderConnectionHeader() {
  const p = selectedProfile();
  if (!p) return;

  const activeForThis = state.status.profileId === p.id;
  const effectiveState = activeForThis ? state.status.state : "disconnected";
  const activeMode = activeForThis && state.status.mode ? state.status.mode : p.mode;

  $("profile-title").textContent = p.name;
  const endpoint = (activeForThis && state.status.endpoint) || p.parsed?.peers?.[0]?.endpoint || "No endpoint";
  const iface = activeForThis && state.status.interfaceName ? ` · ${state.status.interfaceName}` : "";
  $("profile-subtitle").textContent = `${endpoint}${iface}`;

  const badge = $("connection-badge");
  badge.dataset.state = effectiveState;
  badge.textContent = capitalize(effectiveState);

  $("mode-btn-wintun").classList.toggle("active", activeMode === "wintun");
  $("mode-btn-relay").classList.toggle("active", activeMode === "relay");

  const connectBtn = $("btn-connect-toggle");
  if (effectiveState === "connected") {
    connectBtn.textContent = "Disconnect";
    connectBtn.classList.add("connected");
    connectBtn.disabled = false;
  } else if (effectiveState === "connecting" || effectiveState === "disconnecting") {
    connectBtn.textContent = capitalize(effectiveState) + "…";
    connectBtn.classList.remove("connected");
    connectBtn.disabled = true;
  } else {
    connectBtn.textContent = "Connect";
    connectBtn.classList.remove("connected");
    connectBtn.disabled = false;
  }

  renderActionBanner(p, activeForThis);
}

function renderActionBanner(p, activeForThis) {
  const banner = $("action-banner");
  const title = $("banner-title");
  const msg = $("banner-msg");
  const actions = $("banner-actions");
  actions.innerHTML = "";

  // Case 1: Explicit error from last connect attempt
  if (activeForThis && state.status.state === "error" && state.status.error) {
    banner.className = "banner error";
    title.textContent = state.status.needsElevation
      ? "Administrator Privileges Required for Wintun"
      : state.status.needsWintunDll
      ? "Wintun Driver Missing"
      : "Connection Error";
    msg.textContent = state.status.error;

    if (state.status.needsElevation) {
      actions.appendChild(makeBtn("Relaunch as Admin (UAC)", "btn btn-primary btn-sm", () => triggerElevate(p.id)));
      actions.appendChild(makeBtn("Connect via No-Admin Relay", "btn btn-secondary btn-sm", () => connectProfile(p.id, "relay")));
    } else if (state.status.needsWintunDll) {
      actions.appendChild(makeBtn("Download Official Wintun", "btn btn-primary btn-sm", () => downloadWintun(true)));
      actions.appendChild(makeBtn("Use No-Admin Relay", "btn btn-secondary btn-sm", () => connectProfile(p.id, "relay")));
    }
    return;
  }

  // Case 2: Proactive guidance when Wintun selected without Admin on Windows
  if (p.mode === "wintun" && state.system && state.system.os === "windows") {
    if (!state.system.isElevated) {
      banner.className = "banner";
      title.textContent = "Standard User Session Detected";
      msg.textContent = "Wintun full-tunnel VPN requires UAC elevation, or switch to Moonlight Relay mode to stream with zero admin rights.";
      actions.appendChild(makeBtn("Relaunch as Admin", "btn btn-primary btn-sm", () => triggerElevate(p.id)));
      actions.appendChild(makeBtn("Switch to Moonlight Relay", "btn btn-secondary btn-sm", () => switchProfileMode("relay")));
      return;
    }
    if (!state.system.hasWintunDll) {
      banner.className = "banner";
      title.textContent = "Wintun Driver Ready to Download";
      msg.textContent = "Place wintun.dll next to the executable or download & SHA-256 verify the official signed driver from wintun.net.";
      actions.appendChild(makeBtn("Download Official Wintun", "btn btn-primary btn-sm", () => downloadWintun(false)));
      return;
    }
  }

  banner.className = "banner hidden";
}

function renderMoonlightPanel() {
  const p = selectedProfile();
  if (!p) return;

  const activeForThis = state.status.profileId === p.id && state.status.state === "connected";
  const mode = activeForThis ? state.status.mode : p.mode;
  const target = p.moonlightHost || "Set Gaming PC IP below";
  const bindIP = p.moonlightBindIP || "127.0.0.1";
  const offset = Number(p.moonlightPortOffset || 0);

  let connectAddr = target;
  if (mode === "relay") {
    if (activeForThis && state.status.moonlightAddress) {
      connectAddr = state.status.moonlightAddress;
    } else {
      connectAddr = p.moonlightEnabled ? bindIP : "Relay disabled";
    }
    $("moonlight-mode-desc").textContent = "Userspace Relay (No Admin Required)";
  } else {
    $("moonlight-mode-desc").textContent = "Direct L3 Routing via Wintun";
  }

  $("ml-connect-addr").textContent = connectAddr;
  $("ml-target-addr").textContent = target;
  $("ml-port-summary").textContent = offset === 0
    ? "TCP 47984/47989/48010 · UDP 47998–48010"
    : `Offset ${offset >= 0 ? "+" : ""}${offset} (HTTP ${47989 + offset}, Video ${47998 + offset})`;

  const probePill = $("ml-probe-pill");
  if (state.lastProbe) {
    probePill.classList.remove("hidden", "ok", "fail");
    if (state.lastProbe.reachable) {
      probePill.classList.add("ok");
      const name = state.lastProbe.hostName ? ` · ${state.lastProbe.hostName}` : "";
      probePill.textContent = `${state.lastProbe.latencyMs} ms${name}`;
    } else {
      probePill.classList.add("fail");
      probePill.textContent = "Unreachable";
    }
  } else {
    probePill.classList.add("hidden");
  }

  const fwdDetails = $("forwards-details");
  const forwards = activeForThis && state.status.activeForwards ? state.status.activeForwards : [];
  if (forwards.length > 0 || (activeForThis && state.status.socks5Addr)) {
    fwdDetails.classList.remove("hidden");
    const extra = state.status.socks5Addr ? ` + SOCKS5 (${state.status.socks5Addr})` : "";
    $("forwards-summary").textContent = `Active Relay Port Forwards (${forwards.length})${extra}`;
    $("forwards-table").innerHTML = forwards
      .map(
        (f) => `<div class="fwd-row">
          <span><span class="fwd-proto">${escapeHTML(f.protocol)}</span> ${escapeHTML(f.localAddr)}</span>
          <span class="muted-meta">→ ${escapeHTML(f.remoteAddr)}</span>
        </div>`
      )
      .join("");
  } else {
    fwdDetails.classList.add("hidden");
  }
}

function renderTelemetry() {
  const p = selectedProfile();
  const active = p && state.status.profileId === p.id && state.status.state === "connected";

  $("stat-rx-rate").textContent = active ? formatRate(state.status.rxRateBps) : "0 B/s";
  $("stat-tx-rate").textContent = active ? formatRate(state.status.txRateBps) : "0 B/s";
  $("stat-totals").textContent = active
    ? `${formatBytes(state.status.rxBytes)} / ${formatBytes(state.status.txBytes)}`
    : "0 B / 0 B";
  $("stat-handshake").textContent = active ? formatHandshake(state.status.lastHandshakeSec) : "—";
  $("stat-uptime").textContent = active ? formatDuration(state.status.uptimeSec) : "00:00:00";

  drawThroughputChart(active ? state.status.history || [] : []);
}

function drawThroughputChart(history) {
  const canvas = $("throughput-chart");
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return;

  if (canvas.width !== Math.round(rect.width * dpr) || canvas.height !== Math.round(rect.height * dpr)) {
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
  }

  const ctx = canvas.getContext("2d");
  ctx.save();
  ctx.scale(dpr, dpr);
  const w = rect.width;
  const h = rect.height;
  ctx.clearRect(0, 0, w, h);

  // Subtle horizontal reference lines
  ctx.strokeStyle = "rgba(255, 255, 255, 0.05)";
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = Math.round((h / 4) * i) + 0.5;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  const maxSlots = 60;
  let maxVal = 16 * 1024; // minimum 16 KB/s floor so idle stays calm
  for (const s of history) {
    if (s.rxBps > maxVal) maxVal = s.rxBps;
    if (s.txBps > maxVal) maxVal = s.txBps;
  }
  maxVal *= 1.15;
  $("chart-scale").textContent = `Peak scale: ${formatRate(maxVal)}`;

  if (history.length < 2) {
    ctx.fillStyle = "rgba(154, 167, 184, 0.45)";
    ctx.font = '12px "Segoe UI", system-ui, sans-serif';
    ctx.fillText(
      state.status.state === "connected" ? "Collecting live throughput samples…" : "Connect tunnel to view live Rx / Tx throughput",
      12,
      h / 2 + 4
    );
    ctx.restore();
    return;
  }

  const plotSeries = (getter, strokeColor, fillColor) => {
    const startIdx = maxSlots - history.length;
    ctx.beginPath();
    history.forEach((pt, idx) => {
      const x = ((startIdx + idx) / (maxSlots - 1)) * w;
      const y = h - 4 - (Math.max(0, getter(pt)) / maxVal) * (h - 12);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.stroke();

    // Area fill
    const lastX = w;
    const firstX = (startIdx / (maxSlots - 1)) * w;
    ctx.lineTo(lastX, h);
    ctx.lineTo(firstX, h);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
  };

  plotSeries((s) => s.rxBps, "#10b981", "rgba(16, 185, 129, 0.12)");
  plotSeries((s) => s.txBps, "#38bdf8", "rgba(56, 189, 248, 0.10)");
  ctx.restore();
}

function renderTabs() {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === state.tab);
  });
  $("tab-overview").classList.toggle("hidden", state.tab !== "overview");
  $("tab-raw").classList.toggle("hidden", state.tab !== "raw");
}

function renderLogs() {
  const consoleEl = $("log-console");
  const filter = $("log-filter").value;
  consoleEl.innerHTML = "";
  for (const entry of state.logs) {
    if (shouldShowLog(entry.level, filter)) {
      consoleEl.appendChild(buildLogNode(entry));
    }
  }
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

function appendLogLine(entry) {
  const filter = $("log-filter").value;
  if (!shouldShowLog(entry.level, filter)) return;
  const consoleEl = $("log-console");
  consoleEl.appendChild(buildLogNode(entry));
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

function shouldShowLog(level, filter) {
  if (filter === "all") return true;
  if (filter === "info") return level !== "debug";
  if (filter === "warn") return level === "warn" || level === "error";
  if (filter === "error") return level === "error";
  return true;
}

function buildLogNode(entry) {
  const row = document.createElement("div");
  row.className = "log-line";
  row.innerHTML = `
    <span class="log-ts">${escapeHTML(entry.timestamp)}</span>
    <span class="log-lvl-${escapeHTML(entry.level)}">${escapeHTML(entry.level.toUpperCase())}</span>
    <span class="log-msg"></span>
  `;
  row.querySelector(".log-msg").textContent = entry.message;
  return row;
}

function renderSettings() {
  if (state.system) {
    $("sys-priv-detail").textContent = state.system.isElevated
      ? "Running as Administrator — Wintun full-tunnel VPN is enabled."
      : "Running as Standard User — Moonlight Relay works immediately; elevate for Wintun.";
    $("btn-settings-elevate").classList.toggle("hidden", state.system.isElevated || state.system.os !== "windows");

    $("sys-wintun-detail").textContent = state.system.hasWintunDll
      ? "Official signed wintun.dll detected and ready."
      : "Not found yet. Click Download to fetch and SHA-256 verify Wintun 0.14.1.";
    $("btn-settings-wintun").textContent = state.system.hasWintunDll ? "Re-verify / Update Wintun" : "Download Official Wintun";

    $("sys-datadir-detail").textContent = `${state.system.dataDir} (${state.system.isPortable ? "Portable mode" : "Fallback AppData"})`;
    $("settings-version").textContent = `WireGuard Portable v${state.system.version} (${state.system.os}/${state.system.arch})`;
  }

  if (state.settings) {
    $("set-minimize-tray").checked = Boolean(state.settings.minimizeToTray);
    $("set-default-mode").value = state.settings.defaultMode || "wintun";

    const sel = $("set-autoconnect");
    sel.innerHTML = `<option value="">None (Manual connect)</option>`;
    for (const p of state.profiles) {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.name;
      sel.appendChild(opt);
    }
    sel.value = state.settings.autoConnectProfileId || "";
  }
}

// --- Actions ---
async function connectProfile(id, mode) {
  try {
    state.lastProbe = null;
    await api("/api/tunnel/connect", {
      method: "POST",
      body: JSON.stringify({ profileId: id, mode }),
    });
    toast("WireGuard tunnel connected", "ok");
  } catch (err) {
    if (err.data?.status) {
      state.status = err.data.status;
      renderAll();
    }
    toast(err.message, "err");
  }
}

async function disconnectTunnel() {
  try {
    await api("/api/tunnel/disconnect", { method: "POST" });
    state.lastProbe = null;
    toast("Tunnel disconnected", "info");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function switchProfileMode(newMode) {
  const p = selectedProfile();
  if (!p || p.mode === newMode) return;
  const wasConnected = isSelectedConnected();
  try {
    const updated = await api(`/api/profiles/${encodeURIComponent(p.id)}`, {
      method: "PUT",
      body: JSON.stringify({ ...p, mode: newMode }),
    });
    replaceProfileInState(updated);
    renderAll();
    if (wasConnected) {
      await connectProfile(p.id, newMode);
    }
  } catch (err) {
    toast(err.message, "err");
  }
}

async function saveProfileOptions(ev) {
  ev.preventDefault();
  const p = selectedProfile();
  if (!p) return;
  const payload = {
    ...p,
    name: $("opt-name").value.trim(),
    moonlightHost: $("opt-ml-host").value.trim(),
    moonlightBindIP: $("opt-ml-bind").value.trim() || "127.0.0.1",
    moonlightPortOffset: parseInt($("opt-ml-offset").value, 10) || 0,
    moonlightEnabled: $("opt-ml-enabled").checked,
    enableSocks5: $("opt-socks-enabled").checked,
    socks5Addr: $("opt-socks-addr").value.trim() || "127.0.0.1:1080",
  };
  try {
    const saved = await api(`/api/profiles/${encodeURIComponent(p.id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    replaceProfileInState(saved);
    renderAll();
    toast("Profile saved", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function saveRawConf() {
  const p = selectedProfile();
  if (!p) return;
  const rawConfig = $("raw-conf-editor").value;
  try {
    const saved = await api(`/api/profiles/${encodeURIComponent(p.id)}`, {
      method: "PUT",
      body: JSON.stringify({ ...p, rawConfig }),
    });
    replaceProfileInState(saved);
    renderAll();
    toast("WireGuard configuration saved", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function deleteSelectedProfile() {
  const p = selectedProfile();
  if (!p) return;
  if (!confirm(`Delete profile "${p.name}"? This removes its .conf file from portable storage.`)) return;
  try {
    await api(`/api/profiles/${encodeURIComponent(p.id)}`, { method: "DELETE" });
    state.profiles = state.profiles.filter((x) => x.id !== p.id);
    state.selectedId = state.profiles[0]?.id || null;
    renderAll();
    toast(`Deleted "${p.name}"`, "info");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function probeMoonlight() {
  const p = selectedProfile();
  if (!p) return;
  const btn = $("btn-probe-moonlight");
  btn.disabled = true;
  btn.textContent = "Testing…";
  try {
    const res = await api("/api/moonlight/probe", {
      method: "POST",
      body: JSON.stringify({
        host: $("opt-ml-host").value.trim() || p.moonlightHost,
        portOffset: parseInt($("opt-ml-offset").value, 10) || 0,
      }),
    });
    state.lastProbe = res;
    renderMoonlightPanel();
    if (res.reachable) {
      toast(res.statusMsg || `Reachable in ${res.latencyMs} ms`, "ok");
    } else {
      toast(res.error || "Gaming PC unreachable over tunnel", "err");
    }
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Test Latency";
  }
}

async function downloadWintun(autoConnect) {
  toast("Downloading & verifying official Wintun 0.14.1…", "info");
  try {
    const res = await api("/api/wintun/download", { method: "POST" });
    state.system = res.system;
    renderAll();
    toast("Wintun driver verified and ready!", "ok");
    if (autoConnect && state.selectedId) {
      await connectProfile(state.selectedId, "wintun");
    }
  } catch (err) {
    toast(`Wintun download failed: ${err.message}`, "err");
  }
}

async function triggerElevate(autoConnectId = "") {
  try {
    await api("/api/system/elevate", {
      method: "POST",
      body: JSON.stringify({ autoConnectId }),
    });
    toast("Relaunching as Administrator…", "info");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function importRawConfig(rawConfig, filename = "", name = "", moonlightHost = "") {
  const saved = await api("/api/profiles/import", {
    method: "POST",
    body: JSON.stringify({ name, filename, rawConfig, moonlightHost }),
  });
  state.profiles.push(saved);
  state.profiles.sort((a, b) => a.name.localeCompare(b.name));
  state.selectedId = saved.id;
  state.view = "profile";
  renderAll();
  toast(`Imported "${saved.name}"`, "ok");
  return saved;
}

// --- Modal Handling ---
function openImportModal(prefillTemplate = false) {
  $("imp-name").value = "";
  $("imp-ml-host").value = "";
  $("imp-raw").value = "";
  $("imp-file-label").textContent = "Or paste configuration below";
  $("imp-error").classList.add("hidden");
  $("import-modal").classList.remove("hidden");

  if (prefillTemplate) {
    $("import-modal-title").textContent = "Create New WireGuard Profile";
    fillBlankTemplate();
  } else {
    $("import-modal-title").textContent = "Import WireGuard Configuration";
  }
}

function closeImportModal() {
  $("import-modal").classList.add("hidden");
}

async function fillBlankTemplate() {
  try {
    const keys = await api("/api/keys/generate", { method: "POST" });
    const peerDemo = await api("/api/keys/generate", { method: "POST" });
    $("imp-name").value = $("imp-name").value || "Home Gaming PC";
    $("imp-ml-host").value = $("imp-ml-host").value || "10.0.0.1";
    $("imp-raw").value = `[Interface]
PrivateKey = ${keys.privateKey}
Address = 10.0.0.2/24
DNS = 1.1.1.1
MTU = 1420

[Peer]
# Replace PublicKey and Endpoint with your home WireGuard server details
PublicKey = ${peerDemo.publicKey}
Endpoint = your-home-host.example.com:51820
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 25
`;
    toast(`Generated Curve25519 keypair (Public: ${keys.publicKey.slice(0, 12)}…)`, "info");
  } catch (err) {
    toast(err.message, "err");
  }
}

// --- Helpers ---
function replaceProfileInState(updated) {
  const idx = state.profiles.findIndex((x) => x.id === updated.id);
  if (idx >= 0) state.profiles[idx] = updated;
  else state.profiles.push(updated);
}

function makeBtn(label, className, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = className;
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}

async function copyText(text, label = "Copied") {
  if (!text || text === "—" || text === "Not configured") return;
  try {
    await navigator.clipboard.writeText(text);
    toast(`${label}: ${text}`, "ok");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast(`${label}: ${text}`, "ok");
  }
}

function capitalize(s) {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
}

function escapeHTML(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// --- Event Listeners ---
$("btn-import-open").addEventListener("click", () => openImportModal(false));
$("btn-empty-import").addEventListener("click", () => openImportModal(false));
$("btn-new-profile").addEventListener("click", () => openImportModal(true));
$("btn-empty-new").addEventListener("click", () => openImportModal(true));
$("btn-close-modal").addEventListener("click", closeImportModal);
$("btn-cancel-modal").addEventListener("click", closeImportModal);
$("btn-fill-template").addEventListener("click", fillBlankTemplate);

$("btn-pick-file").addEventListener("click", () => $("imp-file").click());
$("imp-file").addEventListener("change", async (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  $("imp-file-label").textContent = file.name;
  if (!$("imp-name").value.trim()) {
    $("imp-name").value = file.name.replace(/\.[^.]+$/, "");
  }
  $("imp-raw").value = await file.text();
  ev.target.value = "";
});

$("btn-confirm-import").addEventListener("click", async () => {
  const raw = $("imp-raw").value.trim();
  const errEl = $("imp-error");
  if (!raw) {
    errEl.textContent = "Please choose a .conf file or paste your WireGuard configuration.";
    errEl.classList.remove("hidden");
    return;
  }
  try {
    await importRawConfig(raw, "", $("imp-name").value.trim(), $("imp-ml-host").value.trim());
    closeImportModal();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

$("nav-logs").addEventListener("click", () => {
  state.view = "logs";
  renderAll();
});
$("nav-settings").addEventListener("click", () => {
  state.view = "settings";
  renderAll();
});

$("mode-btn-wintun").addEventListener("click", () => switchProfileMode("wintun"));
$("mode-btn-relay").addEventListener("click", () => switchProfileMode("relay"));

async function syncPendingProfileOptions(p) {
  const name = $("opt-name").value.trim() || p.name;
  const moonlightHost = $("opt-ml-host").value.trim();
  const moonlightBindIP = $("opt-ml-bind").value.trim() || "127.0.0.1";
  const moonlightPortOffset = parseInt($("opt-ml-offset").value, 10) || 0;
  const moonlightEnabled = $("opt-ml-enabled").checked;
  const enableSocks5 = $("opt-socks-enabled").checked;
  const socks5Addr = $("opt-socks-addr").value.trim() || "127.0.0.1:1080";

  const dirty =
    name !== (p.name || "") ||
    moonlightHost !== (p.moonlightHost || "") ||
    moonlightBindIP !== (p.moonlightBindIP || "127.0.0.1") ||
    moonlightPortOffset !== (p.moonlightPortOffset ?? 0) ||
    moonlightEnabled !== Boolean(p.moonlightEnabled) ||
    enableSocks5 !== Boolean(p.enableSocks5) ||
    socks5Addr !== (p.socks5Addr || "127.0.0.1:1080");

  if (!dirty) return p;

  const saved = await api(`/api/profiles/${encodeURIComponent(p.id)}`, {
    method: "PUT",
    body: JSON.stringify({
      ...p,
      name,
      moonlightHost,
      moonlightBindIP,
      moonlightPortOffset,
      moonlightEnabled,
      enableSocks5,
      socks5Addr,
    }),
  });
  replaceProfileInState(saved);
  return saved;
}

$("btn-connect-toggle").addEventListener("click", async () => {
  const p = selectedProfile();
  if (!p) return;
  if (isSelectedConnected()) {
    disconnectTunnel();
  } else {
    try {
      const fresh = await syncPendingProfileOptions(p);
      await connectProfile(fresh.id, fresh.mode);
    } catch (err) {
      toast(err.message, "err");
    }
  }
});

$("btn-probe-moonlight").addEventListener("click", probeMoonlight);
$("btn-copy-moonlight").addEventListener("click", () => copyText($("ml-connect-addr").textContent, "Moonlight host copied"));
$("btn-copy-pubkey").addEventListener("click", () => copyText($("opt-pubkey").textContent, "Public key copied"));

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.tab = btn.dataset.tab;
    renderTabs();
  });
});

$("profile-options-form").addEventListener("submit", saveProfileOptions);
$("btn-save-raw").addEventListener("click", saveRawConf);
$("btn-delete-profile").addEventListener("click", deleteSelectedProfile);

$("btn-export-conf").addEventListener("click", () => {
  const p = selectedProfile();
  if (!p) return;
  const blob = new Blob([p.rawConfig], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${p.name.replace(/[^a-z0-9-_]+/gi, "_")}.conf`;
  a.click();
  URL.revokeObjectURL(a.href);
});

$("btn-gen-keys").addEventListener("click", async () => {
  try {
    const keys = await api("/api/keys/generate", { method: "POST" });
    const editor = $("raw-conf-editor");
    if (/^\s*PrivateKey\s*=/m.test(editor.value)) {
      editor.value = editor.value.replace(/^\s*PrivateKey\s*=.*$/m, `PrivateKey = ${keys.privateKey}`);
    } else {
      editor.value = `[Interface]\nPrivateKey = ${keys.privateKey}\n` + editor.value;
    }
    editor.dispatchEvent(new Event("input"));
    toast(`Replaced PrivateKey (Public: ${keys.publicKey.slice(0, 14)}…)`, "info");
  } catch (err) {
    toast(err.message, "err");
  }
});

$("raw-conf-editor").addEventListener("input", () => {
  clearTimeout(state.parseTimer);
  state.parseTimer = setTimeout(async () => {
    try {
      const res = await api("/api/profiles/parse", {
        method: "POST",
        body: JSON.stringify({ rawConfig: $("raw-conf-editor").value }),
      });
      const tag = $("raw-validation");
      if (res.valid) {
        tag.textContent = "Valid WireGuard config";
        tag.className = "validation-tag valid";
      } else {
        tag.textContent = res.error;
        tag.className = "validation-tag invalid";
      }
    } catch {
      // ignore transient error
    }
  }, 220);
});

// Logs controls
$("log-filter").addEventListener("change", renderLogs);
$("btn-copy-logs").addEventListener("click", () => {
  const text = state.logs.map((l) => `${l.timestamp} [${l.level.toUpperCase()}] ${l.message}`).join("\n");
  copyText(text, "Copied tunnel logs");
});
$("btn-clear-logs").addEventListener("click", async () => {
  await api("/api/logs/clear", { method: "POST" });
  state.logs = [];
  renderLogs();
});

// Settings controls
$("btn-settings-elevate").addEventListener("click", () => triggerElevate(""));
$("btn-settings-wintun").addEventListener("click", () => downloadWintun(false));
$("btn-open-datadir").addEventListener("click", async () => {
  try {
    await api("/api/system/open-data-dir", { method: "POST" });
  } catch (err) {
    toast(err.message, "err");
  }
});

$("settings-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    state.settings = await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify({
        minimizeToTray: $("set-minimize-tray").checked,
        defaultMode: $("set-default-mode").value,
        autoConnectProfileId: $("set-autoconnect").value,
      }),
    });
    toast("Portable settings saved", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
});

// Window Drag-and-Drop .conf Import
let dragDepth = 0;
window.addEventListener("dragenter", (ev) => {
  ev.preventDefault();
  dragDepth++;
  $("drop-overlay").classList.remove("hidden");
});
window.addEventListener("dragover", (ev) => ev.preventDefault());
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) $("drop-overlay").classList.add("hidden");
});
window.addEventListener("drop", async (ev) => {
  ev.preventDefault();
  dragDepth = 0;
  $("drop-overlay").classList.add("hidden");
  const files = Array.from(ev.dataTransfer?.files || []).filter((f) => /\.(conf|txt)$/i.test(f.name));
  if (files.length === 0) {
    toast("Drop a WireGuard .conf file to import", "info");
    return;
  }
  for (const f of files) {
    try {
      const content = await f.text();
      await importRawConfig(content, f.name);
    } catch (err) {
      toast(`${f.name}: ${err.message}`, "err");
    }
  }
});

window.addEventListener("resize", () => {
  if (state.view === "profile") renderTelemetry();
});

init();
