/* =========================================================================
   KeyLens front-end. Vanilla JS, no external libraries, no network calls
   beyond this local same-origin server.
   ========================================================================= */
"use strict";

const TOKEN = document.querySelector('meta[name="keylens-token"]')?.content || "";
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const byId = (id) => document.getElementById(id);

const ICONS = {
  grid: '<path d="M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z"/>',
  star: '<path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2L12 17.3l-5.6 2.9 1.1-6.2L3 9.6l6.2-.9z"/>',
  tag: '<path d="M20 12.5 12.5 20 4 11.5V4h7.5z"/><circle cx="8.2" cy="8.2" r="1.2"/>',
  rename: '<path d="M4 17h6M14 7h6M9 7l-5 5 5 5M15 7l5 5-5 5"/>',
  alert: '<path d="M12 3 2.5 20h19zM12 9v5M12 17h.01"/>',
  book: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v17H6.5A2.5 2.5 0 0 0 4 22z"/><path d="M4 5.5V19M8 7h8M8 11h6"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3M9 9h6v6H9z"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.7 2.7 0 0 1 5.3.8c0 2-2.8 2.4-2.8 4.2M12 17.5h.01"/>',
  power: '<path d="M12 3v9"/><path d="M6.5 6.5a8 8 0 1 0 11 0"/>',
  moon: '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4"/>',
  spark: '<path d="m12 3 1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7z"/><path d="M19 16v3M17.5 17.5h3"/>',
  sliders: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2.4"/><circle cx="8" cy="17" r="2.4"/>',
  upload: '<path d="M12 16V4M7 9l5-5 5 5M5 20h14"/>',
  clipboard: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2.5h6V4M9 9h6M9 13h6M9 17h4"/>',
  play: '<path d="m8 5 11 7-11 7z"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  hourglass: '<path d="M7 3h10M7 21h10M8 3c0 6 8 6 8 9s-8 3-8 9M16 3c0 6-8 6-8 9s8 3 8 9"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  download: '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5M6.5 8a7 7 0 0 1 11.8-1.7L20 12M4 12l1.7 4.7A7 7 0 0 0 17.5 16"/>',
  expand: '<path d="M8 3H3v5M16 3h5v5M8 21H3v-5M21 16v5h-5"/>',
  table: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/>',
  code: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
  shield: '<path d="M12 3 5 6v5c0 4.7 3 8.4 7 10 4-1.6 7-5.3 7-10V6z"/><path d="m9 12 2 2 4-5"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5zM3 13l9 5 9-5M3 18l9 5 9-5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l2 2M14 9l2 2"/>',
  flask: '<path d="M9 3h6M10 3v5L4 20h16L14 8V3M7 15h10"/>',
  table2: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 4v16"/>',
  pulse: '<path d="M2 12h4l2-6 4 12 2-6h8"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.6 4 5.6 4 9s-1.4 6.4-4 9c-2.6-2.6-4-5.6-4-9s1.4-6.4 4-9z"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/>',
  x: '<path d="m6 6 12 12M18 6 6 18"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  copy: '<rect x="8" y="8" width="11" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h2"/>',
  folder: '<path d="M3 7h6l2 2h10v10H3z"/><path d="M3 7V5h6l2 2"/>',
  minus: '<path d="M5 12h14"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
};

const STATUS_ICONS = {
  valid: "check", invalid: "x", expired: "hourglass", not_started: "clock",
  format_error: "alert", unknown: "help", revoked: "alert",
};
const STATUS_LABELS = {
  valid: "有效", invalid: "无效", expired: "已过期", not_started: "未生效",
  format_error: "格式异常", unknown: "未知/需人工确认", revoked: "已吊销",
};
const VENDOR_HUES = {
  google: 205, oneplus: 4, xiaomi: 30, other: 262, unknown: 210,
};
const ROLE_CLASS = {
  "主密钥建议": "role-pill--main",
  "备用密钥建议": "role-pill--backup",
  "候选/需人工确认": "role-pill",
  "候选/不参与主备": "role-pill",
  "不建议": "role-pill",
  "重复项（不参与主备排序）": "role-pill",
};

const state = {
  settings: loadSettings(),
  session: null,
  mode: null,
  modeLabel: null,
  remotePreview: null,
  profile: null,
  reference: null,
  job: null,
  results: [],
  groups: [],
  counts: {},
  categories: {},
  referenceWarnings: [],
  files: [],
  paths: [],
  filters: { search: "", status: "", vbs: "", vendor: "", role: "", group: "none", quick: null, revocation: "" },
  sort: { key: "index", dir: 1 },
  page: 1,
  pageSize: 50,
  view: "overview",
  selectedId: null,
  detail: null,
  detailPages: {},
  exportTarget: null,
  renameMapping: null,
  renamePreview: null,
  renameTask: null,
  renamePollTimer: null,
  renameSelected: new Set(),
  renameShowAll: false,
  renameAssignments: {},
  modelInfo: null,
  modelPick: null,
  modelTargetIds: [],
  modelSearchTimer: null,
  pollTimer: null,
  lastJobId: null,
  benchmarking: false,
  autoClearTimer: null,
  autoClearSeconds: 8,
  autoClearPaused: false,
  autoClearSkippedId: null,
};

/* ------------------------------------------------------------------ helpers */
function esc(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function attr(value) { return esc(value); }
function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n)); }
function formatNum(n) { return new Intl.NumberFormat("zh-CN").format(Number(n) || 0); }
function formatSeconds(sec) {
  if (sec == null || !isFinite(sec)) return "—";
  sec = Math.max(0, Number(sec));
  if (sec < 1) return "<1 秒";
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} 秒`;
  const m = Math.floor(sec / 60), s = Math.round(sec % 60);
  return `${m} 分 ${s} 秒`;
}
function formatDate(iso) {
  if (!iso) return "未知";
  const m = String(iso).match(/^(\d{4}-\d{2}-\d{2})/);
  return m ? m[1] : String(iso);
}
function statusTone(s) { return s?.tone || "unknown"; }
function statusIcon(s) { return STATUS_ICONS[s?.key] || "help"; }
function roleClass(role) { return ROLE_CLASS[role] || "role-pill"; }
function dateValue(r) {
  const d = r?.date_info?.adopted_expiry?.iso_date || r?.expiry?.expiry_date;
  return d && /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : null;
}
function daysValue(r) {
  const e = r?.expiry || {};
  if (e.phase === "expired") return -(e.expired_days ?? 0);
  if (e.phase === "valid") return e.remaining_days ?? 0;
  if (e.phase === "not_started") return -(e.remaining_days ?? 0);
  return 9999;
}
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename || "download";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
async function downloadFromApi(url, name) {
  const res = await fetch(url, { headers: { "X-KeyLens-Token": TOKEN } });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `下载失败（${res.status}）`);
  downloadBlob(await res.blob(), name);
}
function toast(message, type = "info", ttl = 4200) {
  const stack = byId("toastStack");
  const el = document.createElement("div");
  el.className = `toast toast--${type}`;
  el.innerHTML = `<span data-icon="${type === "error" ? "alert" : type === "success" ? "check" : "info"}"></span><div>${esc(message)}</div>`;
  stack.appendChild(el); renderIcons(el);
  setTimeout(() => { el.style.opacity = "0"; el.style.transform = "translateY(8px)"; setTimeout(() => el.remove(), 250); }, ttl);
}
function setNotice(messages, type = "warn") {
  const box = byId("globalNotice");
  if (!messages || !messages.length) { box.classList.add("hidden"); box.innerHTML = ""; return; }
  box.className = `notice${type === "error" ? " error" : ""}`;
  box.innerHTML = `<strong>参考库提示</strong><ul>${messages.slice(0, 6).map(m => `<li>${esc(m)}</li>`).join("")}</ul>`;
}
function renderIcons(root = document) {
  $$("[data-icon]", root).forEach(el => {
    if (el.dataset.iconRendered === "1") return;
    const name = el.dataset.icon;
    if (ICONS[name]) {
      el.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;
      el.dataset.iconRendered = "1";
    }
  });
}
function setAccent(hue) {
  if (!Number.isFinite(hue)) return;
  document.documentElement.style.setProperty("--accent-h", hue);
}
function animateNumber(el, to, suffix = "") {
  if (!el) return;
  const from = Number(String(el.textContent).replace(/[^\d.-]/g, "")) || 0;
  const target = Number(to) || 0;
  if (state.settings.motion === "off" || matchMedia("(prefers-reduced-motion: reduce)").matches) {
    el.textContent = formatNum(target) + suffix; return;
  }
  const start = performance.now(), dur = 520;
  function tick(now) {
    const t = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = formatNum(Math.round(from + (target - from) * eased)) + suffix;
    if (t < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}
function fileSize(n) {
  n = Number(n) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}
function icon(name) { return `<span data-icon="${name}"></span>`; }
function statusPill(status) {
  return `<span class="status-pill status-pill--${esc(statusTone(status))}">${icon(statusIcon(status))}${esc(status?.label || "未知")}</span>`;
}
function rolePill(role) {
  return `<span class="role-pill ${roleClass(role)}">${esc(role || "未排序")}</span>`;
}
function revocationPill(rev) {
  if (!rev) return `<span class="revocation-pill revocation-pill--unknown">?</span>`;
  const state = rev.state;
  const label = rev.label || "未知";
  const cls = state === "revoked" ? "bad" : state === "not_revoked" ? "good" : state === "query_failed" ? "bad" : state === "cache" || state === "local_no_cache" ? "warn" : "unknown";
  const iconName = state === "revoked" ? "alert" : state === "not_revoked" ? "check" : state === "cache" ? "hourglass" : "help";
  return `<span class="revocation-pill revocation-pill--${cls}" title="${attr(rev.summary || "")}">${icon(iconName)}${esc(label)}</span>`;
}
function integrityPill(r) {
  const complete = r?.integrity?.complete;
  const label = r?.integrity?.label || "未知";
  return `<span class="integrity-pill ${complete ? "integrity-pill--ok" : "integrity-pill--warn"}">${complete ? "✓" : "!"} ${esc(label)}</span>`;
}
function vbsPill(info) {
  const b = info || {};
  const state = b.state || "未提供";
  const verdict = b.verdict || "unknown";
  const tone = verdict === "pass" ? "good" : verdict === "fail" ? "bad" : "unknown";
  const iconName = verdict === "pass" ? "check" : verdict === "fail" ? "x" : "help";
  return `<span class="status-pill status-pill--${tone} vbs-pill" title="${attr(b.reason || b.meaning || "")}">${icon(iconName)}${esc(state)} · ${esc(b.label || "未知")}</span>`;
}
function vbsBucket(info) {
  const state = info?.state;
  if (state === "green") return "green";
  if (state === "orange") return "orange";
  if (!state) return "missing";
  return "other";
}

/* ------------------------------------------------------------------ settings */
function defaultSettings() {
  return { theme: "dark", font: 1, motion: "full", perf: "auto", mode: "summary", workers: "", batch: "", timeout: "", retries: "", autoClear: false };
}
function loadSettings() {
  try {
    return { ...defaultSettings(), ...JSON.parse(localStorage.getItem("keylens.settings") || "{}") };
  } catch { return defaultSettings(); }
}
function saveSettings() {
  localStorage.setItem("keylens.settings", JSON.stringify(state.settings));
}
function resolvedPerf() {
  if (state.settings.perf !== "auto") return state.settings.perf;
  const cores = navigator.hardwareConcurrency || 4;
  const mem = navigator.deviceMemory || 4;
  if (cores <= 4 || mem <= 2) return "performance";
  if (cores <= 6 || mem <= 4) return "balanced";
  return "beauty";
}
function applySettings() {
  const s = state.settings;
  const mql = matchMedia("(prefers-color-scheme: light)");
  const theme = s.theme === "auto" ? (mql.matches ? "light" : "dark") : s.theme;
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.motion = s.motion;
  document.documentElement.dataset.perf = resolvedPerf();
  document.documentElement.style.setProperty("--font-scale", s.font || 1);
  byId("themeBtn").innerHTML = `<span data-icon="${theme === "light" ? "sun" : "moon"}"></span>`;
  byId("themeBtn").dataset.iconRendered = "";
  byId("motionBtn").title = `动效：${s.motion === "full" ? "完整" : s.motion === "reduced" ? "减弱" : "关闭"}`;
  byId("setTheme").value = s.theme;
  byId("setFont").value = String(s.font);
  byId("setMotion").value = s.motion;
  byId("setPerf").value = s.perf;
  byId("reducedMotionState").textContent = matchMedia("(prefers-reduced-motion: reduce)").matches ? "已检测到：减少" : "未检测到";
  byId("cfgWorkers").value = s.workers || "";
  byId("cfgBatch").value = s.batch || "";
  byId("cfgTimeout").value = s.timeout || "";
  byId("cfgRetries").value = s.retries || "";
  byId("cfgMode").value = s.mode || "summary";
  byId("deepToggle").checked = s.mode === "deep";
  const auto = !!s.autoClear;
  byId("autoClearToggle").checked = auto;
  byId("setAutoClear").checked = auto;
  byId("setAutoClearLabel").textContent = auto ? "开启" : "关闭";
  renderIcons(byId("themeBtn"));
  applyPlanText();
}
function setAutoClear(value) {
  state.settings.autoClear = !!value;
  if (state.settings.autoClear) state.autoClearSkippedId = null;
  saveSettings();
  applySettings();
  if (!state.settings.autoClear) cancelAutoClear();
  else if (state.job?.status === "done" && state.results.length) scheduleAutoClear();
  renderRecordPanel();
}

function recordStatusText() {
  const job = state.job;
  if (!job) return "暂无本次检查记录。每次检测完成后，可在这里手动清空，或打开自动清空。";
  if (job.status === "running" || job.status === "queued") {
    return `正在检查 ${job.id}… 当前阶段：${job.stage_label || job.stage || "处理中"}`;
  }
  if (job.status === "done") {
    return `本次检查 ${job.id} 已完成：${job.total_keys || 0} 个密钥，${job.finished_at || ""}`;
  }
  if (job.status === "error") return `本次检查 ${job.id} 失败；可清空后重新导入。`;
  if (job.status === "cancelled") return `本次检查 ${job.id} 已取消；可清空记录。`;
  return `本次检查 ${job.id}：${job.status || "未知"}`;
}

function renderRemotePanel() {
  const panel = byId("remotePanel");
  if (!panel) return;
  if (!state.mode) { panel.classList.add("hidden"); return; }
  panel.classList.remove("hidden");
  const online = state.mode === "online";
  const remote = state.remotePreview || state.job?.remote || {};
  const s = remote || {};
  const source = s.source || (online ? "pending" : "none");
  const sourceLabel = s.source_label || (online ? "等待本次查询" : "无本地缓存");
  byId("remoteSourcePill").textContent = `${online ? "联网版" : "本地版"} · ${sourceLabel}`;
  byId("remoteSourcePill").className = `pill ${source === "online" ? "pill--good" : source === "local_cache" || source === "cache" ? "pill--warn" : ""}`;
  const metrics = [];
  metrics.push(["模式", online ? "联网版" : "本地版"]);
  metrics.push(["数据来源", sourceLabel]);
  metrics.push(["获取时间", s.fetched_at || "—"]);
  metrics.push(["查询耗时", s.elapsed_ms != null ? `${s.elapsed_ms} ms` : "—"]);
  metrics.push(["缓存年龄", s.cache_age_text || (s.cache_stale ? "已过期/未知" : "—")]);
  metrics.push(["缓存是否过期", s.cache_stale == null ? "—" : (s.cache_stale ? "是/可能过期" : "否")]);
  metrics.push(["吊销条目", s.entries_count != null ? formatNum(s.entries_count) : "—"]);
  metrics.push(["本次状态", s.attempted ? (s.success ? "在线成功" : "失败/回退") : "未发起远程请求"]);
  byId("remoteMetrics").innerHTML = metrics.map(([k, v]) => `<div class="remote-metric"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");
  if (!online) {
    byId("remoteSummary").textContent = "本地版严格零远程请求。仅可读取上次联网版留下的本地缓存；缓存不代表当前状态。";
    byId("remoteNote").innerHTML = `缓存路径：<code>${esc(s.cache_path || "缓存/status.json")}</code><br>${esc(s.notes?.join(" ") || "未发起远程请求；吊销状态以缓存/未知显示。")}`;
  } else {
    byId("remoteSummary").textContent = "联网版执行本地版全部检查后，查询 Google 官方吊销列表；只发送状态列表 GET，不发送 keybox 内容。";
    const err = s.error ? `<br><strong>错误：</strong>${esc(s.error)}` : "";
    byId("remoteNote").innerHTML = `端点：<code>https://android.googleapis.com/attestation/status</code>${err}<br>${esc(s.notes?.join(" ") || "吊销未命中 ≠ Play Integrity 必然通过。")}`;
  }
  byId("revocationRefreshBtn").classList.toggle("hidden", !online);
  renderIcons(panel);
}

async function refreshRevocation() {
  if (state.mode !== "online") { toast("本地版严格禁止远程请求", "error"); return; }
  const btn = byId("revocationRefreshBtn");
  btn.disabled = true;
  const oldText = btn.textContent;
  btn.textContent = "正在刷新…";
  try {
    const res = await api("/api/revocation/refresh", { method: "POST", body: {} });
    state.remotePreview = res.remote;
    renderRemotePanel();
    if (res.ok) toast("吊销列表已刷新；请重新解析本批以应用新状态", "success", 6500);
    else toast(`刷新失败：${res.error || res.remote?.error || "联网状态未知"}`, "error", 6500);
  } catch (err) {
    toast(`刷新失败：${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = oldText;
  }
}

function renderRecordPanel() {
  const status = byId("recordStatus");
  if (!status) return;
  const job = state.job;
  const done = job && ["done", "error", "cancelled"].includes(job.status);
  const successDone = job && job.status === "done";
  status.textContent = recordStatusText();
  byId("autoClearToggle").checked = !!state.settings.autoClear;
  byId("setAutoClear").checked = !!state.settings.autoClear;
  byId("setAutoClearLabel").textContent = state.settings.autoClear ? "开启" : "关闭";
  const meta = byId("recordMeta");
  if (!job) {
    meta.innerHTML = "";
  } else {
    const c = state.counts || {};
    meta.innerHTML = [
      `<span class="pill">${icon("key")} ${job.total_keys || 0} 个密钥</span>`,
      `<span class="pill pill--good">${icon("check")} 有效 ${c.valid || 0}</span>`,
      `<span class="pill" style="color:var(--warn)">${icon("hourglass")} 过期 ${c.expired || 0}</span>`,
      `<span class="pill">${icon("star")} 主备 ${c.main || 0}/${c.backup || 0}</span>`,
      job.output_dir ? `<span class="pill record-path" title="${attr(job.output_dir)}">${icon("folder")} ${esc(job.id)}</span>` : "",
    ].join("");
    renderIcons(meta);
  }
  byId("clearRecordsBtn").disabled = !done;
  const counting = !!state.autoClearTimer;
  const skipped = state.autoClearSkippedId && state.job && state.autoClearSkippedId === state.job.id;
  byId("cancelAutoClearBtn").hidden = !counting;
  const countdown = byId("clearCountdown");
  countdown.classList.toggle("hidden", !counting);
  if (counting) {
    countdown.textContent = state.autoClearPaused
      ? `详情/弹窗打开中，自动清空已暂停；关闭后继续（剩余约 ${state.autoClearSeconds} 秒）。`
      : `已开启自动清空：将在 ${state.autoClearSeconds} 秒后清空本次界面检查记录。`;
  } else if (skipped && successDone) {
    countdown.classList.remove("hidden");
    countdown.textContent = "本次自动清空已取消；下次检测完成后仍会执行。可关闭上方开关彻底停用。";
  } else if (state.settings.autoClear && successDone) {
    countdown.classList.remove("hidden");
    countdown.textContent = "自动清空已开启；等待结果加载或倒计时启动。";
  } else {
    countdown.textContent = "";
  }
}

function cancelAutoClear(skipCurrent = false) {
  if (state.autoClearTimer) {
    clearInterval(state.autoClearTimer);
    state.autoClearTimer = null;
  }
  state.autoClearPaused = false;
  state.autoClearSeconds = 8;
  if (skipCurrent) state.autoClearSkippedId = state.job?.id || null;
  renderRecordPanel();
}

function scheduleAutoClear() {
  if (state.autoClearTimer) {
    clearInterval(state.autoClearTimer);
    state.autoClearTimer = null;
  }
  if (!state.settings.autoClear || !state.job || state.job.status !== "done" || !state.results.length) {
    renderRecordPanel();
    return;
  }
  if (state.autoClearSkippedId === state.job.id) {
    renderRecordPanel();
    return;
  }
  state.autoClearSeconds = 8;
  state.autoClearPaused = false;
  renderRecordPanel();
  state.autoClearTimer = setInterval(() => {
    const modalOpen = !!document.querySelector(".modal-root.is-open");
    if (modalOpen) {
      state.autoClearPaused = true;
      renderRecordPanel();
      return;
    }
    state.autoClearPaused = false;
    state.autoClearSeconds -= 1;
    if (state.autoClearSeconds <= 0) {
      clearInterval(state.autoClearTimer);
      state.autoClearTimer = null;
      clearCurrentRecords(true);
      return;
    }
    renderRecordPanel();
  }, 1000);
}

async function clearCurrentRecords(auto = false) {
  const job = state.job;
  if (!job) {
    toast("当前没有可清空的检查记录", "info");
    return;
  }
  if (job.status === "running" || job.status === "queued") {
    toast("任务仍在运行，请先完成或取消", "error");
    return;
  }
  if (!auto && !window.confirm("只清空本次界面/内存中的检查记录，不删除原始密钥、参考文件、日志或已导出的报告。继续？")) {
    return;
  }
  cancelAutoClear();
  const oldId = job.id;
  try {
    await api(`/api/jobs/${encodeURIComponent(oldId)}/forget`, { method: "POST", body: {} });
  } catch (err) {
    // The local view can still be cleared even if the server already forgot it.
    console.warn("forget job failed", err);
  }
  state.job = null;
  state.results = [];
  state.groups = [];
  state.counts = {};
  state.categories = {};
  state.renameMapping = null;
  state.renamePreview = null;
  state.renameTask = null;
  state.renameSelected = new Set();
  state.renameShowAll = false;
  state.renameAssignments = {};
  state.modelPick = null;
  state.modelTargetIds = [];
  if (state.modelSearchTimer) { clearTimeout(state.modelSearchTimer); state.modelSearchTimer = null; }
  if (state.renamePollTimer) { clearTimeout(state.renamePollTimer); state.renamePollTimer = null; }
  state.selectedId = null;
  state.lastJobId = null;
  state.filters = { search: "", status: "", vbs: "", vendor: "", role: "", group: "none", quick: null, revocation: "" };
  state.page = 1;
  state.sort = { key: "index", dir: 1 };
  state.detail = null;
  state.detailPages = {};
  byId("progressPanel").classList.add("hidden");
  byId("searchInput").value = "";
  byId("statusFilter").value = "";
  byId("vbsFilter").value = "";
  byId("vendorFilter").value = "";
  byId("roleFilter").value = "";
  byId("groupBy").value = "none";
  byId("revocationFilter").value = "";
  byId("adviceBadge").textContent = "0";
  byId("statTotal").textContent = "0";
  byId("statValid").textContent = "0";
  byId("statExpired").textContent = "0";
  byId("statRevoked").textContent = "0";
  byId("statUnknown").textContent = "0";
  byId("statMainBackup").textContent = "0 / 0";
  byId("recordMeta").innerHTML = "";
  const planBox = byId("planBox");
  if (planBox) planBox.remove();
  closeModal("detailRoot");
  closeModal("renameRoot");
  renderAll();
  switchView("overview");
  toast("检查记录已清空；原始文件、参考库和已导出文件均保留。", "success", 6000);
}

function applyPlanText() {
  const p = state.profile;
  const text = byId("autoPlan");
  if (!p) { text.textContent = "正在读取电脑配置，自动分配线程与批大小…"; return; }
  const core = p.logical_cores || "?";
  const mem = p.available_memory_mb ? `${Math.round(p.available_memory_mb)} MB 可用` : "内存未知";
  const workers = state.settings.workers ? `手动 ${state.settings.workers}` : "自动";
  text.innerHTML = `本机检测：${icon("cpu")} ${core} 逻辑核心 · ${esc(mem)} · 负载 ${esc(p.cpu_load_percent ?? "?")}% · 解析线程 ${esc(workers)}。默认保守分配，低配不会因并发过高卡死。`;
  renderIcons(text);
}

async function quitApp() {
  if (!window.confirm("退出 KeyLens？本地服务会停止，当前页面将无法继续操作。\n原始密钥、参考文件和已导出文件不会被删除。")) return;
  try {
    await api("/api/shutdown", { method: "POST", body: {} });
    document.body.classList.add("app-exited");
    const gateError = byId("modeGateError");
    if (gateError) { gateError.textContent = "KeyLens 已退出；可以关闭此标签页。"; gateError.classList.remove("hidden"); }
    toast("KeyLens 已退出；可以关闭此标签页。", "success", 10000);
  } catch (err) {
    toast(`退出失败：${err.message}`, "error", 6000);
  }
}

/* ------------------------------------------------------------------ API */
async function api(path, options = {}) {
  const opts = { method: options.method || "GET", headers: { "X-KeyLens-Token": TOKEN } };
  if (options.body != null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { data = {}; }
  if (!res.ok) {
    const err = new Error(data?.error || `请求失败（${res.status}）`);
    err.detail = data?.detail;
    throw err;
  }
  return data;
}

/* ------------------------------------------------------------------ init */
document.addEventListener("DOMContentLoaded", init);

async function init() {
  renderIcons();
  applySettings();
  bindUI();
  startClock();
  buildLayerGlossary();
  bindModeGate();
  try {
    const session = await api("/api/session");
    if (session.session.needs_selection) {
      showModeGate();
    } else {
      await enterMode(session.session);
    }
  } catch (err) {
    console.error(err);
    showModeGate();
    byId("modeGateError").textContent = `无法读取会话模式：${err.message}；工具不会自动进入任何模式。`;
    byId("modeGateError").classList.remove("hidden");
  }
}

function bindModeGate() {
  $$("[data-mode]").forEach(btn => btn.addEventListener("click", () => chooseMode(btn.dataset.mode)));
}

function showModeGate() {
  document.body.classList.add("boot-locked");
  document.body.classList.remove("mode-ready");
  byId("modeGate").classList.remove("hidden");
  byId("modeBadge").classList.add("hidden");
  const app = byId("main");
  if (app) app.setAttribute("inert", "");
  const gateError = byId("modeGateError");
  gateError.classList.add("hidden");
  setTimeout(() => document.querySelector(".mode-gate__card")?.focus(), 80);
}

async function chooseMode(mode) {
  if (!["local", "online"].includes(mode)) return;
  const btns = $$("[data-mode]");
  btns.forEach(b => b.disabled = true);
  const errBox = byId("modeGateError");
  errBox.classList.add("hidden");
  try {
    const res = await api("/api/session/mode", { method: "POST", body: { mode } });
    await enterMode(res.session);
  } catch (err) {
    btns.forEach(b => b.disabled = false);
    errBox.textContent = `模式选择失败：${err.message}`;
    errBox.classList.remove("hidden");
  }
}

async function enterMode(session) {
  state.session = session;
  state.mode = session.mode;
  state.modeLabel = session.mode_label;
  document.body.dataset.mode = session.mode;
  document.body.classList.remove("boot-locked");
  document.body.classList.add("mode-ready");
  const app = byId("main");
  if (app) app.removeAttribute("inert");
  byId("modeGate").classList.add("hidden");
  const badge = byId("modeBadge");
  badge.classList.remove("hidden");
  badge.classList.toggle("mode-badge--online", session.mode === "online");
  byId("modeBadgeText").textContent = session.mode === "online" ? "联网版" : "本地版";
  const online = session.mode === "online";
  byId("heroKicker").innerHTML = `<span class="eyebrow__line"></span>${online ? "LOCAL FORENSICS · ONLINE REVOCATION" : "LOCAL FORENSICS · 100% OFFLINE"}`;
  byId("netBadge").innerHTML = online
    ? `${icon("globe")} 仅查官方吊销列表 · 不上传 keybox`
    : `${icon("shield")} 零上传 · 零联网`;
  byId("brandSub").textContent = online ? "密钥解剖台 · 本地校验 + 联网吊销" : "密钥解剖台 · 本地鉴定工作台";
  byId("remoteTitle").textContent = online ? "远程数据 · 吊销状态" : "本地吊销缓存 · 只读";
  byId("remoteKicker").textContent = online ? "02C / REMOTE REVOCATION" : "02C / LOCAL CACHE (READ-ONLY)";
  byId("tableLegendStatus").innerHTML = online
    ? "<strong>状态</strong>：本地校验 + 联网吊销；吊销未命中不等于设备实测可用"
    : "<strong>状态</strong>：本地静态结论；吊销未知/缓存，不等于线上可用";
  byId("footerNote").innerHTML = online
    ? "<strong>KeyLens</strong> · 本地校验 + Google 官方吊销查询。不发送 keybox；不提供密钥生成、签名或绕过功能。"
    : "<strong>KeyLens</strong> · 本地静态鉴定。不提供密钥生成、签名、联网验证或绕过功能。";
  byId("heroLead").textContent = online
    ? "面向 Android keybox 的本地深度鉴定 + Google 官方吊销查询：先完成链、私钥、根类型、逐证书有效期等严格校验，再读取官方吊销列表与联网深度字段；不发送 keybox 内容。"
    : "面向 Android keybox 的本地深度鉴定：识别 Google、OnePlus、小米与其他品牌，读取本机日期，逐层拆到字符、字节、证书链与参考样本。小白看一句话，进阶看完整证据链。";
  document.title = online ? "KeyLens · 密钥解剖台 · 联网版" : "KeyLens · 密钥解剖台 · 本地版";
  renderIcons(byId("netBadge"));
  badge.title = session.mode === "online" ? "联网版：本地校验 + Google 官方吊销查询" : "本地版：严格校验，零远程请求";
  byId("revocationFilterWrap").classList.toggle("hidden", session.mode !== "online");
  byId("revocationRefreshBtn").classList.toggle("hidden", session.mode !== "online");
  try {
    const [health, profile, reference] = await Promise.all([
      fetch("/api/health").then(r => r.json()),
      api("/api/profile"),
      api("/api/reference"),
    ]);
    state.profile = profile.profile;
    state.reference = reference.reference;
    state.referenceWarnings = state.reference.warnings || [];
    renderReference();
    renderReferenceWarnings();
    renderPerformance();
    applyPlanText();
    renderRemotePanel();
    byId("heroValidRef").textContent = state.reference.valid_count ?? "—";
    byId("heroInvalidRef").textContent = state.reference.invalid_count ?? "—";
    byId("footerVersion").textContent = health.version || "v1.0";
    if ((state.reference.errors || []).length || (state.reference.warnings || []).some(w => w.level === "error")) {
      setNotice((state.reference.warnings || []).filter(w => w.level === "error").map(w => w.message).concat(
        (state.reference.errors || []).map(e => `${e.file}：${e.error}`)), "error");
    }
    const last = await api("/api/last");
    if (last.job_id) {
      state.lastJobId = last.job_id;
      await loadJob(last.job_id, true);
    }
  } catch (err) {
    console.error(err);
    toast(`初始化失败：${err.message}`, "error", 7000);
  }
}

function startClock() {
  const update = () => {
    const d = new Date();
    const pad = n => String(n).padStart(2, "0");
    const local = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    byId("localClock").textContent = local;
    byId("heroDate").textContent = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  };
  update(); setInterval(update, 1000);
}

/* ------------------------------------------------------------------ UI bindings */
function bindUI() {
  // nav
  $$(".nav-item").forEach(btn => btn.addEventListener("click", () => switchView(btn.dataset.view)));
  const nav = $(".workspace-nav");
  const moveIndicator = () => {
    const active = $(".nav-item.is-active", nav);
    const ind = byId("navIndicator");
    if (!active || !ind) return;
    const r = active.getBoundingClientRect(), p = nav.getBoundingClientRect();
    ind.style.width = `${r.width}px`;
    ind.style.transform = `translateX(${r.left - p.left - 5}px)`;
  };
  window.addEventListener("resize", moveIndicator);
  setTimeout(moveIndicator, 80);

  // import
  byId("pickFilesBtn").addEventListener("click", e => { e.stopPropagation(); byId("fileInput").click(); });
  byId("pickFolderBtn").addEventListener("click", e => { e.stopPropagation(); byId("folderInput").click(); });
  byId("fileInput").addEventListener("change", e => addFiles(e.target.files, ""));
  byId("folderInput").addEventListener("change", e => {
    for (const f of e.target.files) addFiles([f], f.webkitRelativePath || f.name);
  });
  const dz = byId("dropzone");
  dz.addEventListener("click", () => byId("fileInput").click());
  dz.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); byId("fileInput").click(); } });
  ["dragenter", "dragover"].forEach(t => dz.addEventListener(t, e => { e.preventDefault(); dz.classList.add("is-drag"); }));
  ["dragleave", "drop"].forEach(t => dz.addEventListener(t, e => { e.preventDefault(); if (t === "dragleave" && dz.contains(e.relatedTarget)) return; dz.classList.remove("is-drag"); }));
  dz.addEventListener("drop", e => handleDrop(e.dataTransfer));
  byId("pasteArea").addEventListener("input", () => {
    const n = byId("pasteArea").value.length;
    byId("pasteCount").textContent = `${formatNum(n)} 字符`;
  });
  byId("usePathBtn").addEventListener("click", addLocalPath);
  byId("localPath").addEventListener("keydown", e => { if (e.key === "Enter") addLocalPath(); });
  byId("deepToggle").addEventListener("change", e => { state.settings.mode = e.target.checked ? "deep" : "summary"; saveSettings(); });
  byId("startBtn").addEventListener("click", startJob);
  byId("emptyDemoBtn").addEventListener("click", loadDemo);
  byId("demoBtn").addEventListener("click", loadDemo);
  byId("importHelpBtn").addEventListener("click", () => openModal("helpRoot"));
  byId("cancelBtn").addEventListener("click", cancelJob);
  byId("refreshBtn").addEventListener("click", () => { if (state.job) loadResults(state.job.id, true); else toast("还没有任务可刷新", "info"); });
  byId("exportBtn").addEventListener("click", () => openExport(null));
  byId("renameBtn").addEventListener("click", generateRenamePreview);
  byId("renameCloseBtn").addEventListener("click", closeRenameDialog);
  byId("renameBackdrop").addEventListener("click", closeRenameDialog);
  byId("renameCancelBtn").addEventListener("click", closeRenameDialog);
  byId("renameRoot").addEventListener("click", e => { if (e.target === byId("renameRoot")) closeRenameDialog(); });
  byId("renameSearch").addEventListener("input", renderRenameDialog);
  byId("renameVbsFilter").addEventListener("change", renderRenameDialog);
  byId("renameShowAllBtn").addEventListener("click", () => { state.renameShowAll = !state.renameShowAll; renderRenameDialog(); });
  byId("renameSelectAll").addEventListener("change", e => {
    const rows = renameDialogVisibleRows().filter(r => r.status !== "blocked");
    rows.forEach(r => e.target.checked ? state.renameSelected.add(r.id) : state.renameSelected.delete(r.id));
    renderRenameDialog();
  });
  byId("renameDialogRows").addEventListener("change", e => {
    const cb = e.target.closest("input[data-rename-id]");
    if (!cb) return;
    if (cb.checked) state.renameSelected.add(cb.dataset.renameId); else state.renameSelected.delete(cb.dataset.renameId);
    renderRenameDialog();
  });
  document.querySelectorAll('input[name="renameMode"]').forEach(radio => radio.addEventListener("change", e => {
    const mode = e.target.value;
    byId("renameCopyDirWrap").classList.toggle("hidden", mode !== "copy");
    byId("renameExecuteBtn").disabled = state.renameSelected.size === 0;
    refreshRenameMode(mode);
  }));
  byId("renameExecuteBtn").addEventListener("click", executeRename);
  byId("modelCloseBtn").addEventListener("click", closeModelPicker);
  byId("modelCancelBtn").addEventListener("click", closeModelPicker);
  byId("modelBackdrop").addEventListener("click", closeModelPicker);
  byId("modelRoot").addEventListener("click", e => { if (e.target === byId("modelRoot")) closeModelPicker(); });
  byId("modelSearchInput").addEventListener("input", () => {
    if (state.modelSearchTimer) clearTimeout(state.modelSearchTimer);
    state.modelSearchTimer = setTimeout(searchModels, 240);
  });
  byId("modelRegionFilter").addEventListener("change", searchModels);
  byId("modelTypeFilter").addEventListener("change", searchModels);
  byId("modelResults").addEventListener("click", e => {
    const row = e.target.closest("[data-model-pick]");
    if (!row) return;
    const box = byId("modelResults");
    const pickedId = row.dataset.modelPick;
    const item = box.__modelItems?.find(x => x.id === pickedId);
    if (item) state.modelPick = item;
    renderModelResults({ items: box.__modelItems || [], total: box.__modelTotal || (box.__modelItems || []).length });
  });
  byId("modelResults").addEventListener("keydown", e => {
    if ((e.key === "Enter" || e.key === " ") && e.target.closest("[data-model-pick]")) {
      e.preventDefault();
      e.target.closest("[data-model-pick]").click();
    }
  });
  byId("modelApplyBtn").addEventListener("click", () => applyModelPick(false));
  byId("modelUnknownBtn").addEventListener("click", () => applyModelPick(true));
  byId("renameModeHint").addEventListener("click", e => {
    if (e.target.closest("#renameUsePathBtn")) {
      closeModal("renameRoot");
      switchView("import");
      setTimeout(() => { byId("localPath")?.focus(); byId("localPath")?.scrollIntoView({ block: "center", behavior: "smooth" }); }, 80);
    }
  });
  byId("benchmarkBtn").addEventListener("click", runBenchmark);
  byId("applyConfigBtn").addEventListener("click", applyAdvancedConfig);
  byId("resourceChip").addEventListener("click", () => switchView("performance"));

  // table
  byId("searchInput").addEventListener("input", e => { state.filters.search = e.target.value.trim().toLowerCase(); state.page = 1; renderTable(); });
  byId("statusFilter").addEventListener("change", e => { state.filters.status = e.target.value; state.page = 1; renderTable(); });
  byId("vbsFilter").addEventListener("change", e => { state.filters.vbs = e.target.value; state.page = 1; renderTable(); });
  byId("vendorFilter").addEventListener("change", e => { state.filters.vendor = e.target.value; state.page = 1; renderTable(); });
  byId("roleFilter").addEventListener("change", e => { state.filters.role = e.target.value; state.page = 1; renderTable(); });
  byId("revocationFilter").addEventListener("change", e => { state.filters.revocation = e.target.value; state.page = 1; renderTable(); });
  byId("quitBtn").addEventListener("click", quitApp);
  byId("gateQuit").addEventListener("click", quitApp);
  byId("revocationRefreshBtn").addEventListener("click", refreshRevocation);
  byId("groupBy").addEventListener("change", e => { state.filters.group = e.target.value; state.page = 1; renderTable(); });
  byId("pageSize").addEventListener("change", e => { state.pageSize = Number(e.target.value) || 50; state.page = 1; renderTable(); });
  byId("prevPage").addEventListener("click", () => { state.page = Math.max(1, state.page - 1); renderTable(); });
  byId("nextPage").addEventListener("click", () => { state.page += 1; renderTable(); });
  $$("th[data-sort]").forEach(th => th.addEventListener("click", () => {
    const key = th.dataset.sort;
    if (state.sort.key === key) state.sort.dir *= -1; else { state.sort.key = key; state.sort.dir = 1; }
    $$("th[data-sort]").forEach(x => x.classList.remove("is-sorted"));
    th.classList.add("is-sorted");
    state.page = 1; renderTable();
  }));
  byId("overviewBody").addEventListener("click", e => {
    const row = e.target.closest("tr[data-key]");
    if (row) openDetail(row.dataset.key);
  });
  byId("overviewBody").addEventListener("keydown", e => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("tr[data-key]");
    if (row) { e.preventDefault(); openDetail(row.dataset.key); }
  });
  document.addEventListener("keydown", e => {
    if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement.tagName)) {
      e.preventDefault(); byId("searchInput").focus();
    }
    if (e.key === "Tab") {
      const open = $(".modal-root.is-open");
      if (open) {
        const f = $$("button, input, select, textarea, a[href], [tabindex]:not([tabindex='-1'])", open).filter(x => !x.disabled && x.getClientRects().length > 0);
        if (f.length) {
          const first = f[0], last = f[f.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
      }
    }
    if (e.key === "Escape") {
      if (byId("detailRoot").classList.contains("is-open")) closeDetail();
      else if (byId("exportRoot").classList.contains("is-open")) closeModal("exportRoot");
      else if (byId("settingsRoot").classList.contains("is-open")) closeModal("settingsRoot");
      else if (byId("helpRoot").classList.contains("is-open")) closeModal("helpRoot");
    }
  });

  // settings / help / modals
  byId("settingsBtn").addEventListener("click", () => openModal("settingsRoot"));
  byId("helpBtn").addEventListener("click", () => openModal("helpRoot"));
  byId("themeBtn").addEventListener("click", () => {
    const isLight = document.documentElement.dataset.theme === "light";
    state.settings.theme = isLight ? "dark" : "light";
    saveSettings(); applySettings();
  });
  byId("motionBtn").addEventListener("click", () => {
    const order = ["full", "reduced", "off"];
    state.settings.motion = order[(order.indexOf(state.settings.motion) + 1) % order.length];
    saveSettings(); applySettings();
    toast(`动效已切换为：${state.settings.motion === "full" ? "完整" : state.settings.motion === "reduced" ? "减弱" : "关闭"}`, "info", 2200);
  });
  $$("[data-close]").forEach(el => el.addEventListener("click", () => closeModal(el.dataset.close === "detail" ? "detailRoot" : el.dataset.close === "settings" ? "settingsRoot" : el.dataset.close === "help" ? "helpRoot" : "exportRoot")));
  byId("detailCloseBtn").addEventListener("click", closeDetail);
  byId("detailExpandBtn").addEventListener("click", toggleAllLayers);
  byId("detailExportBtn").addEventListener("click", () => openExport(state.selectedId));
  byId("detailRoot").addEventListener("click", e => { if (e.target === byId("detailRoot")) closeDetail(); });
  byId("settingsRoot").addEventListener("click", e => { if (e.target === byId("settingsRoot")) closeModal("settingsRoot"); });
  byId("helpRoot").addEventListener("click", e => { if (e.target === byId("helpRoot")) closeModal("helpRoot"); });
  byId("exportRoot").addEventListener("click", e => { if (e.target === byId("exportRoot")) closeModal("exportRoot"); });
  byId("setTheme").addEventListener("change", e => { state.settings.theme = e.target.value; saveSettings(); applySettings(); });
  byId("setFont").addEventListener("change", e => { state.settings.font = Number(e.target.value); saveSettings(); applySettings(); });
  byId("setMotion").addEventListener("change", e => { state.settings.motion = e.target.value; saveSettings(); applySettings(); });
  byId("setPerf").addEventListener("change", e => { state.settings.perf = e.target.value; saveSettings(); applySettings(); });
  byId("autoClearToggle").addEventListener("change", e => setAutoClear(e.target.checked));
  byId("setAutoClear").addEventListener("change", e => setAutoClear(e.target.checked));
  byId("clearRecordsBtn").addEventListener("click", () => clearCurrentRecords(false));
  byId("cancelAutoClearBtn").addEventListener("click", () => { cancelAutoClear(true); toast("本次自动清空已取消；检查记录保留", "info"); });
  byId("settingsReset").addEventListener("click", () => { state.settings = defaultSettings(); state.autoClearSkippedId = null; cancelAutoClear(); saveSettings(); applySettings(); renderRecordPanel(); toast("已恢复默认设置", "success"); });
  byId("exportOptions").addEventListener("click", e => {
    const btn = e.target.closest("[data-format]");
    if (btn) doExport(btn.dataset.format);
  });

  // vision / effects
  window.addEventListener("pointermove", e => {
    if (state.settings.motion === "off" || document.documentElement.dataset.perf === "performance") return;
    const glow = byId("cursorGlow");
    glow.style.opacity = "1";
    glow.style.left = `${e.clientX}px`; glow.style.top = `${e.clientY}px`;
    const orb = byId("liquidOrb");
    if (orb) {
      const r = orb.getBoundingClientRect();
      const x = (e.clientX - (r.left + r.width / 2)) / r.width;
      const y = (e.clientY - (r.top + r.height / 2)) / r.height;
      orb.style.transform = `translate(${x * 12}px, ${y * 10}px) rotate(${x * 2}deg)`;
    }
  }, { passive: true });
  document.addEventListener("pointerleave", () => { const g = byId("cursorGlow"); if (g) g.style.opacity = "0"; });
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if (state.settings.theme === "auto") applySettings(); });

  // detail / table delegated deep pagination
  byId("layerStack").addEventListener("click", handleDetailClick);
  renderIcons();
}

/* ------------------------------------------------------------------ navigation */
function switchView(view) {
  if (!view) return;
  state.view = view;
  $$(".nav-item").forEach(b => b.classList.toggle("is-active", b.dataset.view === view));
  $$(".view").forEach(v => v.classList.toggle("is-active", v.dataset.viewPanel === view));
  const nav = $(".workspace-nav");
  const active = $(".nav-item.is-active", nav);
  if (active) {
    const r = active.getBoundingClientRect(), p = nav.getBoundingClientRect();
    const ind = byId("navIndicator");
    ind.style.width = `${r.width}px`; ind.style.transform = `translateX(${r.left - p.left - 5}px)`;
    active.scrollIntoView({ behavior: state.settings.motion === "off" ? "auto" : "smooth", inline: "center", block: "nearest" });
  }
  if (view === "performance") renderPerformance();
  if (view === "reference") renderReference();
  if (view === "issues") renderIssues();
  if (view === "advice") renderAdvice();
  if (view === "categories") renderCategories();
  const target = view === "overview" ? byId("summaryGrid") : document.querySelector(`[data-view-panel="${view}"]`);
  if (target) {
    const top = target.getBoundingClientRect().top + window.scrollY - 170;
    window.scrollTo({ top, behavior: state.settings.motion === "off" ? "auto" : "smooth" });
  }
}

/* ------------------------------------------------------------------ file import */
function addFiles(fileList, relativePrefix = "") {
  for (const f of fileList) {
    const rel = relativePrefix && relativePrefix.includes("/") ? relativePrefix : (f.webkitRelativePath || f.name);
    const path = rel || f.name;
    if (state.files.some(x => x.file.name === f.name && x.file.size === f.size && x.file.lastModified === f.lastModified && x.path === path)) continue;
    state.files.push({ file: f, path });
  }
  renderSelectedFiles();
}
async function handleDrop(dt) {
  if (!dt) return;
  const items = Array.from(dt.items || []);
  const entries = items.map(i => i.webkitGetAsEntry ? i.webkitGetAsEntry() : null).filter(Boolean);
  if (entries.length) {
    for (const entry of entries) await traverseEntry(entry, "");
  } else {
    addFiles(dt.files || []);
  }
}
async function traverseEntry(entry, prefix) {
  if (entry.isFile) {
    const file = await new Promise((res, rej) => entry.file(res, rej));
    addFiles([file], prefix ? `${prefix}/${file.name}` : file.name);
  } else if (entry.isDirectory) {
    const reader = entry.createReader();
    let batch;
    do {
      batch = await new Promise((res, rej) => reader.readEntries(res, rej));
      for (const child of batch) await traverseEntry(child, prefix ? `${prefix}/${entry.name}` : entry.name);
    } while (batch.length);
  }
}
function renderSelectedFiles() {
  const box = byId("selectedFiles");
  if (!state.files.length) { box.innerHTML = "尚未选择文件"; return; }
  const total = state.files.reduce((a, x) => a + x.file.size, 0);
  box.innerHTML = `<strong>${state.files.length}</strong> 个文件 · ${fileSize(total)} <button class="btn btn--small btn--ghost" id="clearFilesBtn" type="button">清空</button>`;
  byId("clearFilesBtn")?.addEventListener("click", (e) => { e.stopPropagation(); state.files = []; renderSelectedFiles(); });
}
function addLocalPath() {
  const value = byId("localPath").value.trim();
  if (!value) return;
  if (!state.paths.includes(value)) state.paths.push(value);
  byId("localPath").value = "";
  renderPathChips();
}
function renderPathChips() {
  const box = byId("pathChips");
  box.innerHTML = state.paths.map((p, i) => `<span class="path-chip"><span title="${attr(p)}">${esc(p)}</span><button type="button" data-path-index="${i}" aria-label="移除路径">×</button></span>`).join("");
  $$("button[data-path-index]", box).forEach(b => b.addEventListener("click", () => { state.paths.splice(Number(b.dataset.pathIndex), 1); renderPathChips(); }));
}
async function fileToBase64(file) {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/* ------------------------------------------------------------------ job launch */
async function startJob() {
  const btn = byId("startBtn");
  btn.disabled = true;
  cancelAutoClear();
  try {
    const uploads = [];
    for (const item of state.files) {
      uploads.push({ name: item.file.name, relative_path: item.path, data_base64: await fileToBase64(item.file) });
    }
    const paste = byId("pasteArea").value;
    const body = {
      uploads,
      paste_texts: paste.trim() ? [paste] : [],
      local_paths: state.paths,
      config: {
        mode: state.settings.mode,
        workers: state.settings.workers || null,
        batch_size: state.settings.batch || null,
        timeout_seconds: state.settings.timeout || null,
        retries: state.settings.retries === "" ? null : Number(state.settings.retries),
      },
    };
    if (!uploads.length && !paste.trim() && !state.paths.length) {
      toast("请先粘贴、选择文件或添加本机路径", "error"); return;
    }
    const res = await api("/api/jobs", { method: "POST", body });
    state.job = res.job;
    state.lastJobId = res.job.id;
    state.results = []; state.groups = []; state.counts = {};
    state.autoClearSkippedId = null;
    cancelAutoClear();
    byId("progressPanel").classList.remove("hidden");
    byId("jobIdLabel").textContent = res.job.id;
    byId("progressTitle").textContent = "正在解析";
    byId("cancelBtn").disabled = false;
    updateProgress(res.job);
    switchView("overview");
    byId("progressPanel").scrollIntoView({ behavior: "smooth", block: "center" });
    pollJob(res.job.id);
    setAccent(state.reference?.valid_count ? 192 : 4);
    toast("任务已启动：解析线程与界面渲染线程分离", "success");
  } catch (err) {
    console.error(err);
    toast(`启动失败：${err.message}${err.detail ? " · " + err.detail : ""}`, "error", 7000);
  } finally {
    btn.disabled = false;
  }
}
async function loadDemo() {
  const btn = byId("demoBtn");
  if (btn) btn.disabled = true;
  cancelAutoClear();
  try {
    const body = { local_paths: ["有效密钥参考", "无效密钥参考"], config: { mode: "summary" } };
    const res = await api("/api/jobs", { method: "POST", body });
    state.job = res.job; state.lastJobId = res.job.id;
    state.autoClearSkippedId = null;
    cancelAutoClear();
    byId("progressPanel").classList.remove("hidden");
    byId("jobIdLabel").textContent = res.job.id;
    updateProgress(res.job);
    switchView("overview");
    pollJob(res.job.id);
    cancelAutoClear();
    toast("已载入参考样本，仅用于本地验收展示", "success");
  } catch (err) {
    toast(`载入失败：${err.message}`, "error");
  } finally { if (btn) btn.disabled = false; }
}
async function cancelJob() {
  if (!state.job) return;
  try {
    await api(`/api/jobs/${encodeURIComponent(state.job.id)}/cancel`, { method: "POST", body: {} });
    byId("cancelBtn").disabled = true;
    toast("已请求取消；当前分片完成后停止", "info");
  } catch (err) { toast(`取消失败：${err.message}`, "error"); }
}

/* ------------------------------------------------------------------ polling */
function pollJob(jobId) {
  if (state.pollTimer) clearTimeout(state.pollTimer);
  const tick = async () => {
    try {
      const res = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
      state.job = res.job;
      updateProgress(res.job);
      const terminal = ["done", "error", "cancelled"].includes(res.job.status);
      if (terminal) {
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.pollTimer = null;
        byId("cancelBtn").disabled = true;
        if (res.job.status === "done") await loadResults(jobId, false);
        else if (res.job.status === "error") toast(`任务失败：${res.job.errors?.[0]?.message || "未知错误"}`, "error", 8000);
        else toast("任务已取消", "info");
        return;
      }
      state.pollTimer = setTimeout(tick, 650);
    } catch (err) {
      console.error(err);
      state.pollTimer = setTimeout(tick, 1500);
    }
  };
  tick();
}
function updateProgress(job) {
  if (!job) return;
  const p = clamp(Number(job.progress) || 0, 0, 100);
  byId("liquidProgress").style.setProperty("--progress", p);
  byId("progressPercent").textContent = `${p.toFixed(0)}%`;
  byId("progressStage").textContent = job.stage_label || job.stage || "处理中";
  byId("progressHint").textContent = `${job.total_keys || 0} 个密钥 · ${job.processed_sources || 0}/${job.total_sources || 0} 个输入`;
  byId("metricThreads").textContent = job.plan?.workers ?? "—";
  byId("metricBatch").textContent = job.plan?.batch_size ?? "—";
  byId("metricKeys").textContent = `${job.processed_keys || 0} / ${job.total_keys || 0}`;
  byId("metricSuccess").textContent = job.success_keys || 0;
  byId("metricFail").textContent = (job.failed_keys || 0) + (job.failed_inputs || 0);
  byId("metricRate").textContent = job.throughput_keys_per_second ? `${job.throughput_keys_per_second} /s` : "—";
  byId("metricEta").textContent = job.eta_seconds != null ? formatSeconds(job.eta_seconds) : "—";
  byId("metricElapsed").textContent = formatSeconds(job.elapsed_seconds);
  byId("jobIdLabel").textContent = job.id || "";
  byId("resourceText").textContent = job.plan ? `${job.plan.workers} 线程 · 批 ${job.plan.batch_size}` : (state.profile ? `${state.profile.logical_cores} 核 · ${Math.round(state.profile.available_memory_mb)} MB` : "检测中…");
  if (job.logs) renderLogs(job.logs);
  if (job.plan) renderPlan(job.plan, job.profile || state.profile);
  byId("cancelBtn").disabled = ["done", "error", "cancelled"].includes(job.status);
  if (job.status === "done") {
    byId("progressTitle").textContent = "解析完成";
    byId("progressStage").textContent = "结果已按厂商、日期、主备与异常分类";
    byId("progressHint").textContent = `总耗时 ${formatSeconds(job.elapsed_seconds)} · 吞吐 ${job.throughput_keys_per_second || 0} keys/s`;
  } else if (job.status === "error") {
    byId("progressTitle").textContent = "任务失败";
  }
  renderRecordPanel();
  renderRemotePanel();
}
async function loadResults(jobId, preserve) {
  try {
    let all = [];
    let first = null;
    let offset = 0;
    const limit = 500;
    do {
      const res = await api(`/api/jobs/${encodeURIComponent(jobId)}/results?offset=${offset}&limit=${limit}`);
      first = first || res;
      all = all.concat(res.items || []);
      offset += limit;
      if (offset > 5000) break;
    } while (all.length < (first.total || 0));
    state.job = first.job;
    state.results = all;
    state.groups = first.groups || [];
    state.counts = first.summary_counts || {};
    state.categories = first.category_counts || {};
    if (first.reference) { state.reference = first.reference; state.referenceWarnings = first.reference.warnings || []; }
    renderAll();
    if (state.job?.logs) renderLogs(state.job.logs);
    scheduleAutoClear();
    const params = new URLSearchParams(location.search);
    const view = params.get("view");
    if (view) switchView(view);
    const deepKey = params.get("detail");
    if (deepKey && all.some(r => r.id === deepKey)) setTimeout(() => openDetail(deepKey), 320);
    if (!preserve) {
      byId("summaryGrid").scrollIntoView({ behavior: "smooth", block: "start" });
      toast(`解析完成：${all.length} 个密钥，${state.counts.main || 0} 个主密钥建议`, "success", 5200);
      celebrate();
    }
  } catch (err) {
    console.error(err);
    toast(`加载结果失败：${err.message}`, "error");
  }
}
async function loadJob(jobId, silent = false) {
  if (state.job?.id !== jobId) state.remotePreview = null;
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
    state.job = res.job;
    state.lastJobId = jobId;
    if (res.job.status === "running" || res.job.status === "queued") {
      byId("progressPanel").classList.remove("hidden");
      byId("jobIdLabel").textContent = jobId;
      pollJob(jobId);
    } else if (res.job.status === "done") {
      byId("progressPanel").classList.remove("hidden");
      updateProgress(res.job);
      await loadResults(jobId, true);
    }
    if (!silent) toast("已载入最近任务", "success");
  } catch (err) { if (!silent) toast(`载入任务失败：${err.message}`, "error"); }
}

/* ------------------------------------------------------------------ render all */
function renderAll() {
  renderStats();
  renderTable();
  renderAdvice();
  renderCategories();
  renderIssues();
  renderReferenceWarnings();
  renderReference();
  renderRename();
  renderLogs(state.job?.logs || []);
  byId("adviceBadge").textContent = String((state.counts.main || 0) + (state.counts.backup || 0));
  updateProgress(state.job);
  if (state.results.length) {
    byId("tableEmpty").classList.add("hidden");
    byId("overviewTable").classList.remove("hidden");
  } else {
    byId("tableEmpty").classList.remove("hidden");
    byId("overviewTable").classList.add("hidden");
  }
  renderPerformance();
  renderRecordPanel();
  renderRemotePanel();
}
function renderStats() {
  const c = state.counts || {};
  animateNumber(byId("statTotal"), c.total || 0);
  animateNumber(byId("statValid"), c.valid || 0);
  animateNumber(byId("statExpired"), c.expired || 0);
  animateNumber(byId("statRevoked"), c.revoked || 0);
  animateNumber(byId("statUnknown"), (c.unknown || 0) + (c.format_error || 0));
  byId("statMainBackup").textContent = `${c.main || 0} / ${c.backup || 0}`;
  const ring = $(".stat-card--hero .stat-ring");
  if (ring) ring.style.setProperty("--ring", c.total ? Math.round(((c.valid || 0) / c.total) * 100) : 0);
  byId("issueCount").textContent = `${(state.results || []).reduce((a, r) => a + (r.anomalies || []).length, 0)} 个需关注项`;
}

/* ------------------------------------------------------------------ table */
function getFiltered() {
  let rows = state.results.slice();
  const f = state.filters;
  if (f.status) rows = rows.filter(r => r.status?.key === f.status);
  if (f.vbs) rows = rows.filter(r => vbsBucket(r.verified_boot_state) === f.vbs);
  if (f.vendor === "google-oneplus") rows = rows.filter(r => ["google", "oneplus"].includes(r.vendor?.category));
  else if (f.vendor) rows = rows.filter(r => r.vendor?.category === f.vendor);
  if (f.revocation) rows = rows.filter(r => {
    const rev = r.revocation || {};
    if (f.revocation === "query_failed") return rev.state === "query_failed" || (!!rev.query_error && rev.source === "cache");
    return (rev.state || "") === f.revocation;
  });
  if (f.role) {
    if (f.role === "候选/需人工确认") rows = rows.filter(r => (r.recommendation?.role || "").startsWith("候选"));
    else if (f.role === "重复项") rows = rows.filter(r => r.duplicate);
    else rows = rows.filter(r => r.recommendation?.role === f.role);
  }
  if (f.search) {
    const q = f.search;
    rows = rows.filter(r => [r.id, r.vendor?.display, r.status?.label, r.one_line, r.device_id, r.device_type,
      r.verified_boot_state?.state, r.verified_boot_state?.label, r.provisioning_summary?.system_patch_level,
      (r.anomalies || []).join(" "), (r.unknowns || []).join(" "), (r.recommendation?.role || "")]
      .join(" ").toLowerCase().includes(q));
  }
  if (f.quick) {
    if (f.quick.type === "device") rows = rows.filter(r => (r.device_type || "未知") === f.quick.value);
    if (f.quick.type === "anomaly") rows = rows.filter(r => f.quick.value === "有异常" ? (r.anomalies || []).length > 0 : !(r.anomalies || []).length);
    if (f.quick.type === "vendorLabel") rows = rows.filter(r => (r.vendor?.display || "未知") === f.quick.value);
    if (f.quick.type === "market") rows = rows.filter(r => (r.vendor?.market_group || "未知") === f.quick.value);
    if (f.quick.type === "anomalyType") rows = rows.filter(r => anomalyTypeFor(r) === f.quick.value);
    if (f.quick.type === "duplicate") rows = rows.filter(r => (r.duplicate ? "重复" : "非重复") === f.quick.value);
  }
  const key = state.sort.key, dir = state.sort.dir;
  const val = (r) => {
    switch (key) {
      case "id": return r.id;
      case "vendor": return r.vendor?.display || "";
      case "status": return ["valid", "unknown", "not_started", "expired", "invalid", "format_error"].indexOf(r.status?.key);
      case "vbs": return ["green", "yellow", "red", "orange"].includes(r.verified_boot_state?.state) ? ["green", "yellow", "red", "orange"].indexOf(r.verified_boot_state.state) : 9;
      case "expiry": return dateValue(r) || "9999-99-99";
      case "days": return daysValue(r);
      case "integrity": return r.integrity?.complete ? 1 : 0;
      case "revocation": return ["revoked", "query_failed", "cache", "local_no_cache", "not_revoked", "unknown"].indexOf(r.revocation?.state);
      case "role": return ["主密钥建议", "备用密钥建议", "候选/需人工确认", "候选/不参与主备", "不建议", "重复项（不参与主备排序）"].indexOf(r.recommendation?.role);
      case "confidence": return r.status?.confidence || 0;
      default: return r.index || 0;
    }
  };
  rows.sort((a, b) => {
    const va = val(a), vb = val(b);
    if (typeof va === "string" || typeof vb === "string") return String(va).localeCompare(String(vb), "zh-CN") * dir;
    return (Number(va) - Number(vb)) * dir;
  });
  return rows;
}
function renderTable() {
  const rows = getFiltered();
  const total = rows.length;
  const pages = Math.max(1, Math.ceil(total / state.pageSize));
  state.page = clamp(state.page, 1, pages);
  const start = (state.page - 1) * state.pageSize;
  const pageRows = rows.slice(start, start + state.pageSize);
  const tbody = byId("overviewBody");
  if (!pageRows.length) {
    tbody.innerHTML = "";
    byId("tableEmpty").classList.remove("hidden");
    byId("overviewTable").classList.add("hidden");
  } else {
    byId("tableEmpty").classList.add("hidden");
    byId("overviewTable").classList.remove("hidden");
    let html = "";
    let lastGroup = null;
    pageRows.forEach((r, i) => {
      if (state.filters.group !== "none") {
        const g = groupValue(r, state.filters.group);
        if (g !== lastGroup) {
          html += `<tr class="group-row"><td colspan="12">${esc(g)}</td></tr>`;
          lastGroup = g;
        }
      }
      html += tableRow(r, i);
    });
    tbody.innerHTML = html;
    tbody.querySelectorAll("tr[data-key]").forEach((tr, i) => {
      tr.style.animationDelay = `${Math.min(i * 18, 240)}ms`;
    });
  }
  byId("tableCount").textContent = `${formatNum(total)} 条${state.filters.quick ? ` · 快速筛选：${state.filters.quick.value}` : ""}`;
  byId("pageLabel").textContent = `${state.page} / ${pages}`;
  byId("prevPage").disabled = state.page <= 1;
  byId("nextPage").disabled = state.page >= pages;
  $$("th[data-sort]").forEach(th => {
    th.classList.toggle("is-sorted", th.dataset.sort === state.sort.key);
    const mark = $(".sort-mark", th);
    if (mark) mark.textContent = th.dataset.sort === state.sort.key ? (state.sort.dir > 0 ? "↑" : "↓") : "";
  });
  renderIcons(tbody);
}
function anomalyTypeFor(r) {
  const text = (r.anomalies || []).join(" ");
  if (!text) return "无异常";
  const rules = [["供应状态", "供应状态"], ["参考标签冲突", "参考冲突"], ["参考", "参考冲突"],
    ["DeviceID", "设备标识不一致"], ["私钥", "私钥/证书"], ["重复", "重复密钥"],
    ["过期", "日期/过期"], ["日期未知", "日期未知"], ["格式", "格式异常"], ["NOT_APPROVED", "供应状态"]];
  for (const [needle, label] of rules) if (text.includes(needle)) return label;
  return "其他异常";
}
function groupValue(r, type) {
  if (type === "vendor") return r.vendor?.display || "未知";
  if (type === "status") return r.status?.label || "未知";
  if (type === "role") return r.recommendation?.role || "未排序";
  if (type === "device") return r.device_type || "设备类型未知";
  return "";
}
function tableRow(r, index) {
  const v = r.vendor || {};
  const tone = statusTone(r.status);
  const date = dateValue(r);
  const expire = r.expiry?.display || "未知";
  const anomaly = (r.anomalies || []).slice(0, 2).join("；") || "—";
  const conf = Math.round((r.status?.confidence || 0) * 100);
  const hue = VENDOR_HUES[v.category] ?? 210;
  return `<tr data-key="${attr(r.id)}" tabindex="0" style="--vendor-color:hsl(${hue} 85% 66%)">
    <td><span class="key-id">${esc(r.id)}</span><div class="vendor-sub">${r.duplicate ? "重复" : "K" + String(r.index || 0).padStart(4, "0")}</div></td>
    <td><div class="vendor-cell"><span class="vendor-dot"></span><div><div class="vendor-name">${esc(v.display || "未知")}</div><div class="vendor-sub">${esc(v.market_group || "")}</div></div></div></td>
    <td>${statusPill(r.status)}</td>
    <td>${vbsPill(r.verified_boot_state)}</td>
    <td class="date-cell">${esc(date || "未知")}<small>${esc(r.expiry?.phase === "valid" ? "本机日期判定" : expire)}</small></td>
    <td class="date-cell">${esc(expire)}<small>${esc(date ? "YYYY-MM-DD" : "")}</small></td>
    <td>${integrityPill(r)}</td>
    <td>${revocationPill(r.revocation)}</td>
    <td>${rolePill(r.recommendation?.role)}</td>
    <td><div class="confidence-cell"><div class="confidence-value">${conf}%</div><div class="confidence-bar"><span style="--v:${conf}%"></span></div></div></td>
    <td><div class="anomaly-text" title="${attr(anomaly)}">${esc(anomaly)}</div></td>
    <td><div class="oneline-text" title="${attr(r.one_line)}">${esc(r.one_line)}</div></td>
  </tr>`;
}

/* ------------------------------------------------------------------ stats / advice / categories */
function renderAdvice() {
  const box = byId("adviceList");
  if (!state.groups.length) {
    box.innerHTML = `<div class="table-empty"><div class="empty-orb">${icon("star")}</div><h3>还没有主备建议</h3><p>完成一次批量解析后，这里会按厂商与设备类型给出主密钥、备用密钥和排序理由。</p></div>`;
    renderIcons(box); return;
  }
  box.innerHTML = state.groups.map(g => {
    const main = g.main, backup = g.backup;
    return `<article class="advice-card">
      <div class="advice-head">
        <div><div class="advice-title">${icon("layers")} ${esc(g.label)} <span class="status-pill status-pill--info">${esc(g.count)} 个</span></div>
        <div class="advice-sub">${g.no_main ? "无可用主密钥，只保留候选/需人工确认" : "按本地有效性、日期、完整性、参考匹配与设备类型排序"}</div></div>
        <span class="rule-chip">${esc(g.vendor_category === "google" || g.vendor_category === "oneplus" ? "Google / OnePlus 合并组" : g.vendor_category === "xiaomi" ? "小米组" : "其他/未知组")}</span>
      </div>
      <div class="advice-grid">
        ${main ? pickCard(main, "主密钥建议", "pick-card--main") : `<div class="pick-empty">${icon("alert")}<br><strong>无可用主密钥</strong><br><span class="muted">没有同时满足本地有效性、供应状态、完整性与手机场景的密钥。</span></div>`}
        ${backup ? pickCard(backup, "备用密钥建议", "") : `<div class="pick-empty">${icon("key")}<br><span class="muted">无可用备用密钥</span></div>`}
      </div>
      ${main ? "" : `<div class="no-main">${esc(g.no_main_text || "无可用主密钥")}。下方候选仅作排序参考，不代表可用。</div>`}
      ${(g.candidates || []).length ? `<div class="candidate-strip"><span class="candidate-strip__label">候选排序</span>${(g.candidates || []).slice(0, 6).map(c => `<button type="button" class="candidate-chip" data-key="${attr(c.id)}"><strong>${esc(c.id)}</strong><span>${esc(c.role)}</span><small>${esc(c.remaining || c.expiry_date || "")}</small></button>`).join("")}</div>` : ""}
      <div class="advice-caveat">${esc(g.caveat)}</div>
    </article>`;
  }).join("");
  renderIcons(box);
  $$(".candidate-chip[data-key], .pick-card[data-key]", box).forEach(el => el.addEventListener("click", () => openDetail(el.dataset.key)));
  $$(".pick-card[data-key]", box).forEach(el => el.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDetail(el.dataset.key); } }));
}
function pickCard(item, label, cls) {
  const r = state.results.find(x => x.id === item.id) || {};
  return `<div class="pick-card ${cls}" data-key="${attr(item.id)}" tabindex="0" role="button" aria-label="${attr(label + " " + item.id)}">
    <div class="pick-label">${icon(label === "主密钥建议" ? "star" : "key")} ${esc(label)}</div>
    <div class="pick-id">${esc(item.id)} · ${esc(item.vendor)}</div>
    <div class="pick-line">${esc(item.one_line)}</div>
    <div class="pick-meta">${statusPill({ key: item.status === "有效" ? "valid" : item.status === "已过期" ? "expired" : "unknown", label: item.status, tone: item.status === "有效" ? "good" : item.status === "已过期" ? "warn" : "unknown" })}<span class="role-pill">${esc(item.expiry_date || "日期未知")}</span><span class="role-pill">${esc(item.remaining || "")}</span></div>
    <div class="pick-reason">${esc(item.reason)}</div>
  </div>`;
}
function renderCategories() {
  const board = byId("categoryBoard");
  const cats = state.categories || {};
  if (!Object.keys(cats).length) {
    board.innerHTML = `<div class="table-empty" style="grid-column:1/-1"><div class="empty-orb">${icon("tag")}</div><h3>暂无分类结果</h3><p>解析完成后，会自动按厂商、状态、设备、主备与异常分类。</p></div>`;
    renderIcons(board); return;
  }
  const cards = [
    ["厂商分布", "vendor", cats.vendor || {}],
    ["状态分布", "status", cats.status || {}],
    ["Verified Boot State", "vbs", cats.vbs || {}],
    ["设备类型", "device", cats.device || {}],
    ["主备建议", "role", cats.role || {}],
    ["异常标记", "anomaly", cats.anomaly || {}],
    ["异常类型", "anomalyType", cats.anomaly_type || {}],
    ["重复密钥", "duplicate", cats.duplicate || {}],
    ["合并视图", "market", cats.market_group || {}],
  ];
  board.innerHTML = cards.map(([title, type, data]) => {
    const total = Object.values(data).reduce((a, b) => a + b, 0) || 1;
    const bars = Object.entries(data).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => `
      <div class="cat-bar" data-cat-type="${type}" data-cat-value="${attr(k)}" role="button" tabindex="0">
        <span>${esc(k)}</span><span class="cat-bar__track"><span class="cat-bar__fill" style="--w:${Math.round(v / total * 100)}%"></span></span><span class="cat-bar__count">${v}</span>
      </div>`).join("");
    return `<div class="category-card"><div class="category-label"><span>${title}</span><span>${icon(type === "vendor" ? "tag" : type === "status" ? "shield" : type === "role" ? "star" : "layers")}</span></div><div class="category-total">${total}</div><div class="category-bars">${bars}</div></div>`;
  }).join("");
  renderIcons(board);
  $$(".cat-bar", board).forEach(el => {
    const go = () => applyCategoryFilter(el.dataset.catType, el.dataset.catValue);
    el.addEventListener("click", go);
    el.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
  });
}
function applyCategoryFilter(type, value) {
  state.filters.quick = null;
  if (type === "vendor") {
    const found = state.results.find(r => (r.vendor?.display || "未知") === value);
    const cat = found?.vendor?.category || "unknown";
    byId("vendorFilter").value = cat;
    state.filters.vendor = cat;
  } else if (type === "status") {
    const found = state.results.find(r => (r.status?.label || "未知") === value);
    byId("statusFilter").value = found?.status?.key || "";
    state.filters.status = found?.status?.key || "";
  } else if (type === "vbs") {
    const found = state.results.find(r => ((r.verified_boot_state?.state) || "未提供") === value);
    const stateKey = found?.verified_boot_state?.state;
    const bucket = stateKey === "green" ? "green" : stateKey === "orange" ? "orange" : stateKey ? "other" : "missing";
    byId("vbsFilter").value = bucket;
    state.filters.vbs = bucket;
  } else if (type === "role") {
    byId("roleFilter").value = value;
    state.filters.role = value;
  } else if (type === "device") {
    state.filters.quick = { type: "device", value };
  } else if (type === "anomaly") {
    state.filters.quick = { type: "anomaly", value };
  } else if (type === "anomalyType") {
    state.filters.quick = { type: "anomalyType", value };
  } else if (type === "duplicate") {
    state.filters.quick = { type: "duplicate", value };
  } else if (type === "market") {
    const found = state.results.find(r => (r.vendor?.market_group || "未知") === value);
    if (value.includes("Google")) { byId("vendorFilter").value = "google-oneplus"; state.filters.vendor = "google-oneplus"; }
    else if (found) { byId("vendorFilter").value = found.vendor.category; state.filters.vendor = found.vendor.category; }
    else state.filters.quick = { type: "market", value };
  }
  state.page = 1;
  switchView("overview");
  renderTable();
  toast(`筛选：${value}`, "info", 2200);
}

/* ------------------------------------------------------------------ issues / logs */
function renderIssues() {
  const list = byId("issueList");
  const items = [];
  for (const r of state.results) {
    for (const a of (r.anomalies || [])) items.push({ key: r.id, msg: a, level: /失败|无效|异常|冲突/.test(a) ? "bad" : "warn" });
  }
  const inputErrors = (state.job?.errors || []).filter(e => e.stage && e.stage !== "analyzing").map(e => ({ key: e.name || "输入", msg: `${e.message}${e.detail ? "：" + e.detail : ""}`, level: "bad" }));
  const allItems = inputErrors.concat(items);
  list.innerHTML = allItems.length ? allItems.slice(0, 120).map(x => `<div class="issue-item issue-item--${x.level}" data-key="${attr(x.key)}">${x.key && x.key.startsWith("K") ? `<strong>${esc(x.key)}</strong> · ` : `<strong>${esc(x.key || "输入")}</strong> · `}${esc(x.msg)}${x.key && x.key.startsWith("K") ? `<div class="issue-meta">点击查看该密钥的完整证据链</div>` : `<div class="issue-meta">输入/解析异常已隔离，批次继续</div>`}</div>`).join("") : `<div class="issue-item">没有异常记录。</div>`;
  $$(".issue-item[data-key]", list).forEach(el => {
    if (el.dataset.key && el.dataset.key.startsWith("K")) el.addEventListener("click", () => openDetail(el.dataset.key));
  });
  renderReferenceWarnings();
  renderLogs(state.job?.logs || []);
}
function renderReferenceWarnings() {
  const box = byId("referenceWarnings");
  if (!box) return;
  const warnings = state.referenceWarnings || [];
  box.innerHTML = warnings.length ? warnings.slice(0, 20).map(w => `<div class="issue-item issue-item--${w.level === "error" ? "bad" : "warn"}">${esc(w.message)}<div class="issue-meta">${esc((w.evidence || []).join("；"))}</div></div>`).join("") : `<div class="issue-item">参考库没有告警。</div>`;
}
function renderLogs(logs) {
  const term = byId("logTerminal");
  const live = byId("liveLog");
  if (!logs || !logs.length) {
    term.innerHTML = `<span class="muted">等待任务…</span>`;
    live.innerHTML = "";
    return;
  }
  const line = l => `<span class="log-line"><span class="log-time">${esc(l.ts || "")}</span><span class="log-stage">[${esc(l.stage || "")}]</span> <span class="log-${esc(l.level || "info")}">${esc(l.message || "")}</span>${l.detail ? ` <span class="muted">${esc(l.detail)}</span>` : ""}</span>`;
  term.innerHTML = logs.slice(-180).map(line).join("");
  term.scrollTop = term.scrollHeight;
  live.innerHTML = logs.slice(-3).map(l => `<div>${esc(l.message || "")}</div>`).join("");
}

/* ------------------------------------------------------------------ rename */
function renameStatusPill(status) {
  const cls = (status === "成功" || status === "无需改名") ? "good" : status === "失败" ? "bad" : status === "未定" ? "unknown" : "warn";
  return `<span class="status-pill status-pill--${cls}">${esc(status || "未执行")}</span>`;
}

function renderRenameStats(preview) {
  const st = preview?.stats || {};
  const el = byId("renameStats");
  if (!el) return;
  el.innerHTML = [
    ["总数", st.total || 0], ["可原地", st.inplace_eligible || 0], ["仅副本", st.inplace_blocked || 0],
    ["重名", st.collisions || 0], ["VBS green · 通过", st.vbs_green || 0],
    ["VBS 不通过", (st.vbs_orange || 0) + (st.vbs_other || 0)], ["VBS 未知", st.vbs_unknown || 0],
    ["日期未知", st.unknown_date || 0], ["厂商未知", st.unknown_vendor || 0],
  ].map(([k, v]) => `<span class="rename-stat">${esc(k)}<b>${esc(v)}</b></span>`).join("");
}

function renderRenameMapping() {
  const box = byId("renameMapping");
  if (!state.renameMapping) { box.innerHTML = ""; return; }
  const m = state.renameMapping;
  const rows = (m.rows || []).map(r => `<tr>
    <td>${esc(r.id)}</td>
    <td><span class="mapping-old">${esc(r.original || r.source_name || "—")}</span>${r.source_path ? `<div class="mapping-path">${esc(r.source_path)}</div>` : ""}</td>
    <td><span>${esc(r.date || "日期未知")}</span><div class="mapping-path">${esc(r.date_basis || "")}</div></td>
    <td>${vbsPill({ state: r.verified_boot_state, label: r.verified_boot_label, tone: r.verified_boot_tone, verdict: r.verified_boot_verdict })}</td>
    <td><span class="mapping-new">${esc(r.new_name || "—")}</span><div class="mapping-path">${esc(r.new_path || "")}</div></td>
    <td>${renameStatusPill(r.status)}</td>
    <td>${esc(r.reason || "")}</td>
  </tr>`).join("");
  const taskId = state.renameTask?.id;
  box.innerHTML = `<div class="mapping-head"><div><strong>重命名完成 · ${esc(m.mode_label || "")}</strong>
      <div class="muted small">输出目录：${esc(m.output_dir)}</div>
      <div class="rename-note">${esc(m.rule)}</div>
      ${m.backup_manifest ? `<div class="rename-note">原地备份清单：${esc(m.backup_manifest)}</div>` : ""}</div>
    <div class="table-actions">
      <button class="btn btn--small btn--ghost" data-mapfmt="csv" type="button">${icon("download")} CSV</button>
      <button class="btn btn--small btn--ghost" data-mapfmt="json" type="button">${icon("download")} JSON</button>
      <button class="btn btn--small btn--ghost" data-mapfmt="md" type="button">${icon("download")} Markdown</button>
    </div></div>
    <div class="rename-stats">${["total","success","failed","blocked"].map(k => `<span class="rename-stat">${esc({total:"总数",success:"成功",failed:"失败",blocked:"未定"}[k])}<b>${esc(m.stats?.[k] ?? 0)}</b></span>`).join("")}</div>
    <div class="mapping-table-wrap"><table class="mapping-table"><thead><tr><th>编号</th><th>原路径</th><th>日期</th><th>Verified Boot State</th><th>新路径</th><th>状态</th><th>原因</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  renderIcons(box);
  box.querySelectorAll("[data-mapfmt]").forEach(btn => btn.addEventListener("click", async () => {
    if (!taskId) return;
    const fmt = btn.dataset.mapfmt;
    try { await downloadFromApi(`/api/rename/${encodeURIComponent(taskId)}/download?format=${fmt}`, `_重命名映射.${fmt}`); }
    catch (err) { toast(err.message, "error"); }
  }));
}

function renderRename() {
  const btn = byId("renameBtn");
  const hasJob = state.job?.status === "done" && state.results.length > 0;
  btn.disabled = !hasJob || !!state.renameTask && state.renameTask.status === "running";
  renderRenameStats(state.renamePreview);
  renderRenameMapping();
}

async function generateRenamePreview() {
  if (!state.job || state.job.status !== "done") { toast("请先完成整批深度分析", "error"); return; }
  const btn = byId("renameBtn");
  btn.disabled = true;
  btn.textContent = "正在生成预览…";
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(state.job.id)}/rename/preview`, {
      method: "POST", body: { mode: "copy", ids: state.results.map(r => r.id) },
    });
    state.renamePreview = res.preview;
    state.renameSelected = new Set((res.preview.rows || []).filter(r => r.status !== "blocked").map(r => r.id));
    state.renameAssignments = {};
    state.renameShowAll = false;
    state.renameTask = null;
    state.renameMapping = null;
    renderRename();
    openRenameDialog();
    toast("预览已生成；尚未改动任何文件", "success", 4500);
  } catch (err) {
    toast(`生成预览失败：${err.message}`, "error");
  } finally {
    btn.textContent = "生成重命名预览";
    renderRename();
  }
}

function renameDialogRowsAll() {
  return state.renamePreview?.rows || [];
}

function renameDialogVisibleRows() {
  const q = (byId("renameSearch")?.value || "").trim().toLowerCase();
  const vbs = byId("renameVbsFilter")?.value || "";
  let rows = renameDialogRowsAll();
  if (vbs) rows = rows.filter(r => vbsBucket({ state: r.verified_boot_state }) === vbs);
  if (q) rows = rows.filter(r => [r.id, r.source_name, r.date, r.date_basis, r.new_name, r.vendor,
    r.verified_boot_state, r.verified_boot_label, r.problem].join(" ").toLowerCase().includes(q));
  return rows;
}

function renderRenameDialog() {
  if (!state.renamePreview) return;
  const p = state.renamePreview;
  const st = p.stats || {};
  byId("renameDialogStats").innerHTML = [
    ["总数", st.total || 0], ["已选", state.renameSelected.size], ["可原地", st.inplace_eligible || 0],
    ["仅副本", st.inplace_blocked || 0], ["重名", st.collisions || 0],
    ["VBS 通过", st.vbs_green || 0], ["VBS 不通过", (st.vbs_orange || 0) + (st.vbs_other || 0)],
    ["VBS 未知", st.vbs_unknown || 0], ["日期未知", st.unknown_date || 0],
    ["厂商未知", st.unknown_vendor || 0], ["未定", st.blocked || 0],
  ].map(([k, v]) => `<span class="rename-stat">${esc(k)}<b>${esc(v)}</b></span>`).join("");
  byId("renameCopyDir").value = p.copy_dir || "";
  const inplaceInput = document.querySelector('input[name="renameMode"][value="inplace"]');
  const inplaceAvailable = !!p.inplace_available;
  inplaceInput.disabled = !inplaceAvailable;
  byId("renameModeInplaceCard").classList.toggle("is-disabled", !inplaceAvailable);
  if (!inplaceAvailable && inplaceInput.checked) inplaceInput.checked = false;
  const hint = byId("renameModeHint");
  if (p.inplace_note) {
    hint.innerHTML = `<strong>原地模式不可用：</strong>${esc(p.inplace_note)} <button class="btn btn--small btn--ghost" id="renameUsePathBtn" type="button">去用本机路径导入</button>`;
    hint.classList.add("is-visible");
  } else if ((st.inplace_blocked || 0) > 0) {
    hint.innerHTML = `<strong>部分文件只能副本：</strong>可原地 ${esc(st.inplace_eligible)} / 共 ${esc(st.total)}；其余是上传/粘贴输入或单文件多 keybox，勾选行会显示原因。需要全部原地时，请通过“本机目录或文件路径”导入单 keybox 文件。 <button class="btn btn--small btn--ghost" id="renameUsePathBtn" type="button">去用本机路径导入</button>`;
    hint.classList.add("is-visible");
  } else {
    hint.textContent = "";
    hint.classList.remove("is-visible");
  }
  const mode = document.querySelector('input[name="renameMode"]:checked')?.value || "";
  byId("renameCopyDirWrap").classList.toggle("hidden", mode !== "copy");
  const modelInfo = state.modelInfo;
  byId("renameModelInfo").textContent = `文件名只使用 厂商-日期-Verified Boot State。System Patch Level 来自 map[7]，缺失时回退叶证书到期日期；VBS 来自 map[8]：green 通过，orange 不通过。${modelInfo ? `离线机型库（${modelInfo.count} 条 / ${modelInfo.brand_count} 个品牌）仅用于详情参考，不参与命名。` : ""}`;
  const rows = renameDialogVisibleRows();
  const shown = state.renameShowAll ? rows : rows.slice(0, 20);
  byId("renameDialogRows").innerHTML = shown.map(r => {
    const blocked = r.status === "blocked";
    const checked = state.renameSelected.has(r.id);
    return `<tr class="${blocked ? "is-blocked" : ""}">
      <td><input type="checkbox" data-rename-id="${attr(r.id)}" ${checked ? "checked" : ""} ${blocked ? "disabled" : ""} aria-label="选择 ${attr(r.id)}"></td>
      <td><span>${esc(r.source_name || "—")}</span><span class="rename-path">${esc(r.source_path || "无本地原文件")}</span></td>
      <td><span>${esc(r.date || "日期未知")}</span><span class="rename-path">${esc(r.date_basis || "")}</span></td>
      <td>${vbsPill({ state: r.verified_boot_state, label: r.verified_boot_label, tone: r.verified_boot_tone, verdict: r.verified_boot_verdict })}</td>
      <td><span>${esc(r.new_name || "—")}</span><span class="rename-path">${esc(r.new_path || "")}</span></td>
      <td>${blocked ? renameStatusPill("未定") : (r.status === "same" ? renameStatusPill("无需改名") : renameStatusPill("待执行"))}${r.problem ? `<div class="rename-path">${esc(r.problem)}</div>` : ""}</td>
    </tr>`;
  }).join("");
  byId("renamePreviewFoot").textContent = `显示 ${shown.length} / ${rows.length} 条；已选 ${state.renameSelected.size} 条。` + (rows.length > 20 && !state.renameShowAll ? " 点击“查看全部”展开。" : "");
  byId("renameShowAllBtn").textContent = state.renameShowAll ? "只看前 20 条" : "查看全部";
  const allVisibleSelected = rows.filter(r => r.status !== "blocked").every(r => state.renameSelected.has(r.id));
  byId("renameSelectAll").checked = allVisibleSelected;
  byId("renameExecuteBtn").disabled = !mode || state.renameSelected.size === 0 || state.renameTask?.status === "running";
  renderIcons(byId("renameRoot"));
}

function openRenameDialog() {
  if (!state.renamePreview) return;
  loadModelInfo();
  byId("renameSearch").value = "";
  byId("renameVbsFilter").value = "";
  document.querySelectorAll('input[name="renameMode"]').forEach(r => { r.checked = false; });
  byId("renameProgress").classList.add("hidden");
  byId("renameExecuteBtn").disabled = true;
  renderRenameDialog();
  openModal("renameRoot");
}

async function loadModelInfo() {
  if (state.modelInfo) return;
  try {
    const res = await api("/api/models/info");
    state.modelInfo = res.models || {};
    const text = `离线机型库：${state.modelInfo.count || 0} 条 / ${state.modelInfo.brand_count || 0} 个品牌。`;
    byId("modelCatalogInfo").textContent = text + " 支持品牌、机型、代号搜索；自动匹配不到时手动选择。";
    renderRenameDialog();
  } catch (err) {
    byId("modelCatalogInfo").textContent = "离线机型库加载失败；仍可手动输入/选择已有结果。";
  }
}

function openModelPicker(ids) {
  const targets = [...new Set((ids || []).map(String).filter(Boolean))];
  if (!targets.length) { toast("请先勾选要设置机型的密钥", "warn"); return; }
  state.modelTargetIds = targets;
  state.modelPick = null;
  state.modelSearchTimer = null;
  byId("modelSearchInput").value = "";
  byId("modelRegionFilter").value = "";
  byId("modelTypeFilter").value = "";
  byId("modelApplyBtn").disabled = true;
  byId("modelTargetLabel").textContent = targets.length === 1
    ? `将设置 1 条密钥的机型（${targets[0]}）；可选择搜索到的机型，或设为机型未知。`
    : `将批量设置已选 ${targets.length} 条密钥的机型；选择后应用到全部选中项。`;
  byId("modelResults").innerHTML = '<div class="model-empty">输入品牌、机型或代号搜索</div>';
  openModal("modelRoot");
  loadModelInfo();
  setTimeout(() => byId("modelSearchInput")?.focus(), 60);
  searchModels();
}

function closeModelPicker() {
  if (state.modelSearchTimer) { clearTimeout(state.modelSearchTimer); state.modelSearchTimer = null; }
  state.modelPick = null;
  closeModal("modelRoot");
  renderRenameDialog();
}

function renderModelResults(data) {
  const box = byId("modelResults");
  const items = data.items || [];
  box.__modelItems = items;
  box.__modelTotal = data.total || items.length;
  if (!items.length) {
    box.innerHTML = '<div class="model-empty">没有匹配的机型。可以换关键词，或使用“设为机型未知”；也可在导出前手动确认。</div>';
  } else {
    box.innerHTML = items.map(m => {
      const picked = state.modelPick?.id === m.id;
      return `<div class="model-row ${picked ? "is-picked" : ""}" data-model-pick="${attr(m.id)}" role="button" tabindex="0">
        <div><strong>${esc(m.brand)} · ${esc(m.model)}</strong>
          <small>${esc(m.full_name || "")}${m.aliases?.length ? ` · 别名/代号：${esc(m.aliases.join("、"))}` : ""}</small></div>
        <div class="model-row__meta">${esc((m.regions || []).join(" / ")) || "地区未知"}<br>${m.type === "tablet" ? "平板" : "手机"}</div>
      </div>`;
    }).join("") + `<div class="model-count">匹配 ${esc(data.total || items.length)} 条，显示前 ${items.length} 条；继续输入可缩小范围。</div>`;
  }
  byId("modelApplyBtn").disabled = !state.modelPick;
}

async function searchModels() {
  const q = byId("modelSearchInput").value.trim();
  const region = byId("modelRegionFilter").value;
  const type = byId("modelTypeFilter").value;
  const box = byId("modelResults");
  box.innerHTML = '<div class="model-empty">正在搜索离线机型库…</div>';
  try {
    const params = new URLSearchParams({ q, limit: "80" });
    if (region) params.set("region", region);
    if (type) params.set("type", type);
    const res = await api(`/api/models?${params.toString()}`);
    renderModelResults(res);
  } catch (err) {
    box.innerHTML = '<div class="model-empty">机型库查询失败；请检查本地服务是否正常。</div>';
  }
}

async function refreshRenameWithModels() {
  if (!state.job || !state.renamePreview) return;
  const selected = [...state.renameSelected];
  const mode = document.querySelector('input[name="renameMode"]:checked')?.value || "copy";
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(state.job.id)}/rename/preview`, {
      method: "POST",
      body: { mode, ids: state.results.map(r => r.id),
              copy_dir: byId("renameCopyDir").value.trim() || null,
              models: state.renameAssignments },
    });
    state.renamePreview = res.preview;
    state.renameSelected = new Set(selected.filter(id => (res.preview.rows || []).some(r => r.id === id && r.status !== "blocked")));
    renderRenameDialog();
    toast("机型已更新；预览中的文件名已重新计算", "success", 3500);
  } catch (err) {
    toast(`更新机型失败：${err.message}`, "error");
  }
}

function applyModelPick(unknown = false) {
  if (!state.modelTargetIds.length) return;
  if (!unknown && !state.modelPick) return;
  for (const id of state.modelTargetIds) {
    state.renameAssignments[id] = unknown ? "" : state.modelPick.id;
  }
  closeModelPicker();
  refreshRenameWithModels();
}

function closeRenameDialog() {
  closeModal("renameRoot");
  if (state.renameTask?.status === "running") {
    toast("重命名仍在执行；关闭对话框不会中断已开始的文件操作。", "warn", 6000);
  }
}

async function refreshRenameMode(mode) {
  if (!state.job || !state.renamePreview) return;
  const selected = [...state.renameSelected];
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(state.job.id)}/rename/preview`, {
      method: "POST", body: { mode, ids: state.results.map(r => r.id), copy_dir: byId("renameCopyDir").value.trim() || null,
                              models: state.renameAssignments },
    });
    state.renamePreview = res.preview;
    // Keep only still-valid selections; selected rows remain checked.
    state.renameSelected = new Set(selected.filter(id => (res.preview.rows || []).some(r => r.id === id && r.status !== "blocked")));
    renderRenameDialog();
  } catch (err) {
    toast(`切换方式失败：${err.message}`, "error");
  }
}

async function executeRename() {
  const mode = document.querySelector('input[name="renameMode"]:checked')?.value || "";
  if (!mode) { toast("请先选择“复制副本”或“直接更改原文件”", "error"); return; }
  if (!state.renameSelected.size) { toast("未选择任何密钥", "error"); return; }
  if (mode === "inplace") {
    const ok = window.confirm("将修改原始文件名称，不改变文件内容。\n\n建议先备份。工具会在输出目录生成轻量备份清单（原路径 → 新路径）。\n\n确认继续原地重命名？");
    if (!ok) return;
  }
  const btn = byId("renameExecuteBtn");
  btn.disabled = true;
  byId("renameProgress").classList.remove("hidden");
  byId("renameProgressText").textContent = "正在执行…";
  byId("renameProgressPct").textContent = "0%";
  byId("renameProgressBar").style.width = "0%";
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(state.job.id)}/rename/execute`, {
      method: "POST",
      body: { mode, ids: [...state.renameSelected], copy_dir: mode === "copy" ? byId("renameCopyDir").value.trim() || null : null,
              confirm_inplace: mode === "inplace", models: state.renameAssignments },
    });
    state.renameTask = res.task;
    pollRenameTask(res.task.id);
  } catch (err) {
    toast(`执行失败：${err.message}`, "error");
    btn.disabled = false;
    byId("renameProgress").classList.add("hidden");
  }
}

async function pollRenameTask(taskId) {
  if (state.renamePollTimer) clearTimeout(state.renamePollTimer);
  try {
    const res = await api(`/api/rename/${encodeURIComponent(taskId)}`);
    const task = res.task;
    state.renameTask = task;
    byId("renameProgress").classList.remove("hidden");
    byId("renameProgressText").textContent = `${task.status === "done" ? "完成" : "执行中"} · 成功 ${task.success} / 失败 ${task.failed}`;
    byId("renameProgressPct").textContent = `${task.progress || 0}%`;
    byId("renameProgressBar").style.width = `${task.progress || 0}%`;
    if (task.status === "done") {
      state.renameMapping = task.mapping;
      state.renamePreview = null;
      renderRename();
      renderRenameMapping();
      byId("renameExecuteBtn").disabled = true;
      byId("renameProgressText").textContent = `完成 · 成功 ${task.success} / 失败 ${task.failed}`;
      toast(`重命名完成：成功 ${task.success}，失败 ${task.failed}`, task.failed ? "warn" : "success", 7000);
      const mappingBox = byId("renameMapping");
      mappingBox.classList.add("is-new");
      setTimeout(() => {
        closeModal("renameRoot");
        switchView("rename");
        mappingBox.scrollIntoView({ block: "start", behavior: "smooth" });
        setTimeout(() => mappingBox.classList.remove("is-new"), 1800);
      }, 700);
      return;
    }
    if (task.status === "error") {
      byId("renameProgressText").textContent = `失败：${task.error}`;
      byId("renameExecuteBtn").disabled = false;
      toast(`重命名失败：${task.error}`, "error", 8000);
      return;
    }
    state.renamePollTimer = setTimeout(() => pollRenameTask(taskId), 450);
  } catch (err) {
    toast(`读取重命名进度失败：${err.message}`, "error");
  }
}

/* ------------------------------------------------------------------ reference / performance */
function renderReference() {
  if (!state.reference) return;
  const ref = state.reference;
  const vp = ref.valid_profile || {}, ip = ref.invalid_profile || {};
  byId("referenceHash").textContent = ref.index_hash ? `索引 ${ref.index_hash.slice(0, 12)}…` : "索引不可用";
  byId("heroValidRef").textContent = ref.valid_count ?? "—";
  byId("heroInvalidRef").textContent = ref.invalid_count ?? "—";
  byId("referenceOverview").innerHTML = `
    <div class="ref-card ref-card--valid"><h3>${icon("check")} 有效参考 <span class="status-pill status-pill--good">${ref.valid_count ?? 0} 个</span></h3>
      <div class="ref-count">${ref.valid_count ?? 0}</div>
      <div class="muted small">标签来自参考目录；作为本地证据，不覆盖硬校验。</div>
      <div class="ref-stats">
        <div class="ref-stat"><span>厂商</span><strong>${esc(fmtCounts(vp.vendors))}</strong></div>
        <div class="ref-stat"><span>供应状态</span><strong>${esc(fmtCounts(vp.approvals))}</strong></div>
        <div class="ref-stat"><span>当前有效</span><strong>${vp.currently_valid ?? 0} / ${vp.count ?? 0}</strong></div>
        <div class="ref-stat"><span>链验签通过</span><strong>${vp.chain_signatures_ok ?? 0} / ${vp.count ?? 0}</strong></div>
        <div class="ref-stat"><span>到期范围</span><strong>${esc(vp.expiry_min || "?")} → ${esc(vp.expiry_max || "?")}</strong></div>
        <div class="ref-stat"><span>根指纹</span><strong>${esc((vp.root_fingerprints || []).join(", ") || "未知")}</strong></div>
      </div></div>
    <div class="ref-card ref-card--invalid"><h3>${icon("alert")} 无效参考 <span class="status-pill status-pill--bad">${ref.invalid_count ?? 0} 个</span></h3>
      <div class="ref-count">${ref.invalid_count ?? 0}</div>
      <div class="muted small">标签可能来自采集时快照；与日期/供应状态冲突会显式告警。</div>
      <div class="ref-stats">
        <div class="ref-stat"><span>厂商</span><strong>${esc(fmtCounts(ip.vendors))}</strong></div>
        <div class="ref-stat"><span>供应状态</span><strong>${esc(fmtCounts(ip.approvals))}</strong></div>
        <div class="ref-stat"><span>当前已过期</span><strong>${ip.currently_expired ?? 0} / ${ip.count ?? 0}</strong></div>
        <div class="ref-stat"><span>链验签通过</span><strong>${ip.chain_signatures_ok ?? 0} / ${ip.count ?? 0}</strong></div>
        <div class="ref-stat"><span>到期范围</span><strong>${esc(ip.expiry_min || "?")} → ${esc(ip.expiry_max || "?")}</strong></div>
        <div class="ref-stat"><span>根指纹</span><strong>${esc((ip.root_fingerprints || []).join(", ") || "未知")}</strong></div>
      </div></div>`;
  const compareRows = [
    ["文件形态", "参考组文件", "Android keybox XML", "Android keybox XML"],
    ["证书数量", "每样本证书链", fmtCounts(vp.cert_counts), fmtCounts(ip.cert_counts)],
    ["叶证书曲线", "P-256", fmtCounts(vp.curves), fmtCounts(ip.curves)],
    ["链验签通过", "本地 ECDSA", `${vp.chain_signatures_ok ?? 0}/${vp.count ?? 0}`, `${ip.chain_signatures_ok ?? 0}/${ip.count ?? 0}`],
    ["可选字段组合", "Provisioning 扩展", fmtCounts(vp.optional_shapes), fmtCounts(ip.optional_shapes)],
    ["供应状态观察", "APPROVED/NOT_APPROVED", fmtCounts(vp.approvals), fmtCounts(ip.approvals)],
    ["到期范围（本地日期）", "notAfter 换算", `${vp.expiry_min || "?"} → ${vp.expiry_max || "?"}`, `${ip.expiry_min || "?"} → ${ip.expiry_max || "?"}`],
    ["当前已过期", "本机时钟", String(vp.currently_expired ?? 0), String(ip.currently_expired ?? 0)],
  ];
  const compareCard = `<div class="ref-card ref-compare" style="grid-column:1/-1"><h3>${icon("layers")} 参考库共同特征与关键差异</h3>
    <p class="muted small">两组都使用 Google 签发的证书链、4 张证书和 P-256 叶证书；主要差异在厂商分布、供应状态、可选字段和采集时的有效期。标签是证据，不是绝对真值。</p>
    <div class="layer-table-wrap" style="margin-top:10px"><table class="layer-table"><thead><tr><th>特征</th><th>解释</th><th>有效组</th><th>无效组</th></tr></thead><tbody>${compareRows.map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td>${esc(r[2])}</td><td>${esc(r[3])}</td></tr>`).join("")}</tbody></table></div>
    <div class="ref-warning-list">${(ref.warnings || []).slice(0, 5).map(w => `<div class="ref-warning">${esc(w.message)}</div>`).join("") || `<div class="ref-warning">无告警。</div>`}</div></div>`;
  byId("referenceOverview").insertAdjacentHTML("beforeend", compareCard);
  const samples = ref.samples || [];
  byId("referenceSamples").innerHTML = `<table class="ref-table"><thead><tr><th>标签</th><th>样本</th><th>厂商</th><th>供应状态</th><th>设备</th><th>到期</th><th>当前</th><th>链验签</th><th>私钥匹配</th><th>文件</th></tr></thead><tbody>
    ${samples.map(s => `<tr><td><span class="ref-sample-label">${s.label === "valid" ? `<span class="status-pill status-pill--good">有效</span>` : `<span class="status-pill status-pill--bad">无效</span>`}</span></td>
      <td>${esc(s.sample_id)}</td><td>${esc(s.vendor || "未知")}</td><td>${esc(s.approval || "未知")}</td><td>${esc(s.device_type || "未知")}</td><td>${esc(s.expiry_date || "未知")}</td><td>${s.phase === "expired" ? `<span class="status-pill status-pill--warn">已过期</span>` : s.phase === "valid" ? `<span class="status-pill status-pill--good">有效期内</span>` : esc(s.phase || "未知")}</td><td>${s.chain_ok === true ? "✓" : s.chain_ok === false ? "✗" : "?"}</td><td>${s.key_match === true ? "✓" : s.key_match === false ? "✗" : "?"}</td><td class="ref-file">${esc(s.file)}</td></tr>`).join("")}
  </tbody></table>`;
  renderIcons(byId("referenceOverview")); renderIcons(byId("referenceSamples"));
  renderReferenceWarnings();
}
function fmtCounts(obj) {
  if (!obj) return "—";
  return Object.entries(obj).map(([k, v]) => `${k} ${v}`).join(" · ") || "—";
}
function renderPerformance() {
  const p = state.profile;
  if (!p) return;
  byId("performanceProfile").innerHTML = `
    <div class="hw-card"><span>逻辑核心</span><strong>${p.logical_cores ?? "?"}</strong></div>
    <div class="hw-card"><span>物理核心</span><strong>${p.physical_cores ?? "?"}</strong></div>
    <div class="hw-card"><span>可用内存</span><strong>${p.available_memory_mb ? Math.round(p.available_memory_mb) + " MB" : "未知"}</strong></div>
    <div class="hw-card"><span>当前 CPU 负载</span><strong>${p.cpu_load_percent ?? 0}%</strong></div>
    <div class="hw-card"><span>磁盘类型</span><strong>${esc(p.disk?.media_type || "未知/未获取")}</strong></div>
    <div class="hw-card"><span>磁盘可用</span><strong>${p.disk?.free_gb ? p.disk.free_gb + " GB" : "未知"}</strong></div>
    <div class="hw-card"><span>参考库</span><strong>${state.reference ? state.reference.valid_count + " 有效 / " + state.reference.invalid_count + " 无效" : "读取中"}</strong></div>
    <div class="hw-card"><span>任务 / 平均长度</span><strong>${state.job?.total_sources ?? "—"} 个 / ${state.job?.avg_key_length ? fileSize(state.job.avg_key_length) : "—"}</strong></div>
    <div class="hw-card"><span>输入总量</span><strong>${state.job?.input_bytes ? fileSize(state.job.input_bytes) : "—"}</strong></div>
    <div class="hw-card"><span>系统</span><strong title="${attr(p.os)}">${esc((p.os || "").slice(0, 32))}</strong></div>`;
  renderPlan(state.job?.plan, state.job?.profile || p);
  byId("resourceText").textContent = state.job?.plan ? `${state.job.plan.workers} 线程 · 批 ${state.job.plan.batch_size}` : `${p.logical_cores} 核 · ${Math.round(p.available_memory_mb || 0)} MB`;
}
function renderPlan(plan, profile) {
  if (!plan) return;
  const box = byId("performanceProfile");
  let existing = byId("planBox");
  if (!existing) {
    existing = document.createElement("div"); existing.id = "planBox"; existing.className = "plan-box";
    box.insertAdjacentElement("afterend", existing);
  }
  existing.innerHTML = `<h3>${icon("cpu")} 当前任务的自适应计划</h3><ul class="plan-list">${(plan.reasons || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    <div class="ref-stats" style="margin-top:12px"><div class="ref-stat"><span>解析线程</span><strong>${plan.workers}</strong></div><div class="ref-stat"><span>I/O 线程</span><strong>${plan.io_workers}</strong></div><div class="ref-stat"><span>批大小</span><strong>${plan.batch_size}</strong></div><div class="ref-stat"><span>模式</span><strong>${esc(plan.mode)}</strong></div></div>`;
  renderIcons(existing);
}
async function runBenchmark() {
  if (state.benchmarking) return;
  state.benchmarking = true;
  const btn = byId("benchmarkBtn");
  btn.disabled = true; btn.textContent = "基准测试中…";
  try {
    const res = await api("/api/benchmark", { method: "POST", body: { job_id: state.job?.id || null, sample_limit: 4 } });
    if (!res.ok) { toast(res.message || "基准测试未完成", "error"); return; }
    const rec = res.recommended || {};
    byId("benchmarkResult").innerHTML = `
      <div class="bench-box"><h3>推荐配置</h3>
        <div class="bench-metric"><span>解析线程</span><strong>${rec.workers ?? "?"}</strong></div>
        <div class="bench-metric"><span>I/O 线程</span><strong>${rec.io_workers ?? "?"}</strong></div>
        <div class="bench-metric"><span>批大小</span><strong>${rec.batch_size ?? "?"}</strong></div>
        <div class="bench-metric"><span>实测耗时</span><strong>${res.elapsed_seconds ?? "?"} s</strong></div>
        <div class="bench-metric"><span>样本数</span><strong>${res.sample_count ?? "?"}</strong></div>
        <p class="muted small">${esc((rec.reasons || []).join(" "))}</p></div>
      <div class="bench-box"><h3>线程实测</h3>
        ${(res.measurements || []).map(m => `<div class="bench-metric"><span>${m.workers} 线程 / 批 ${m.batch_size}</span><strong>${m.keys_per_second} keys/s</strong></div>`).join("")}
        <h3 style="margin-top:10px">批大小实测</h3>
        ${(res.batch_measurements || []).map(m => `<div class="bench-metric"><span>批 ${m.batch_size}</span><strong>${m.keys_per_second} keys/s</strong></div>`).join("")}
      </div>`;
    toast(`基准完成：推荐 ${rec.workers} 线程 / 批 ${rec.batch_size}`, "success", 6000);
  } catch (err) {
    toast(`基准失败：${err.message}`, "error");
  } finally {
    state.benchmarking = false; btn.disabled = false; btn.innerHTML = `${icon("pulse")}运行性能基准`; renderIcons(btn);
  }
}
function applyAdvancedConfig() {
  state.settings.workers = byId("cfgWorkers").value.trim();
  state.settings.batch = byId("cfgBatch").value.trim();
  state.settings.timeout = byId("cfgTimeout").value.trim();
  state.settings.retries = byId("cfgRetries").value.trim();
  state.settings.mode = byId("cfgMode").value;
  saveSettings(); applySettings();
  toast("高级配置已保存到本地", "success");
}

/* ------------------------------------------------------------------ detail */
async function openDetail(keyId) {
  if (!state.job || !keyId) return;
  state.selectedId = keyId;
  openModal("detailRoot");
  byId("detailTitle").textContent = "正在加载…";
  byId("detailEyebrow").textContent = "KEY DETAIL";
  byId("detailMeta").innerHTML = "";
  byId("detailOneLine").textContent = "";
  byId("layerRail").innerHTML = "";
  byId("layerStack").innerHTML = `<div class="detail-skeleton"><div></div><div></div><div></div></div>`;
  try {
    const res = await api(`/api/jobs/${encodeURIComponent(state.job.id)}/detail?key=${encodeURIComponent(keyId)}&deep=1`);
    state.detail = res.detail;
    state.detailPages = {};
    state.detailOpenIds = null;
    renderDetail();
    const params = new URLSearchParams(location.search);
    if (params.get("expand") === "1") setTimeout(toggleAllLayers, 350);
    if (params.get("layer")) setTimeout(() => {
      const el = byId(`layer-${params.get("layer")}`);
      if (el) { el.open = true; el.scrollIntoView({ block: "start" }); $$("#layerRail button").forEach(b => b.classList.toggle("is-active", b.dataset.layer === params.get("layer"))); }
    }, 400);
  } catch (err) {
    byId("layerStack").innerHTML = `<div class="layer-empty">加载详情失败：${esc(err.message)}</div>`;
    toast(`详情加载失败：${err.message}`, "error");
  }
}
function renderDetail() {
  const d = state.detail;
  if (!d) return;
  const v = d.vendor || {}, status = d.status || {};
  const date = dateValue(d) || "未知";
  byId("detailEyebrow").textContent = `${v.display || "未知"} · ${d.format_display || d.format || ""} · ${d.id}`;
  byId("detailTitle").innerHTML = `${esc(d.id)} <span class="status-pill status-pill--${esc(status.tone || "unknown")}">${icon(statusIcon(status))}${esc(status.label || "未知")}</span>`;
  byId("detailMeta").innerHTML = `
    <span class="role-pill">${icon("tag")}${esc(v.display || "未知")}</span>
    <span class="role-pill">${icon("cpu")}${esc(d.device_type || "设备类型未知")}</span>
    <span class="role-pill">${icon("clock")}${esc(date)} · ${esc(d.expiry?.display || "日期未知")}</span>
    <span class="role-pill">${icon("shield")}${esc(d.integrity?.label || "完整性未知")}</span>
    ${vbsPill(d.verified_boot_state)}
    <span class="role-pill">${icon(d.mode === "online" ? "globe" : "lock")}${esc(d.mode_label || "本地版")}</span>
    ${revocationPill(d.revocation)}
    ${rolePill(d.recommendation?.role)}`;
  byId("detailOneLine").textContent = d.one_line || "";
  renderIcons(byId("detailMeta"));
  const layers = d.layers || [];
  byId("layerRail").innerHTML = layers.map((l, i) => `<button type="button" data-layer="${esc(l.id)}" class="${i === layers.length - 1 ? "is-active" : ""}"><span class="rail-id">${esc(l.id)}</span>${esc(l.title)}</button>`).join("");
  $$("#layerRail button").forEach(btn => btn.addEventListener("click", () => {
    const el = byId(`layer-${btn.dataset.layer}`);
    if (!el) return;
    $$("#layerRail button").forEach(b => b.classList.toggle("is-active", b === btn));
    el.open = true;
    el.scrollIntoView({ behavior: state.settings.motion === "off" ? "auto" : "smooth", block: "start" });
  }));
  const defaultOpen = [layers[layers.length - 1]?.id, "L0", "L4", "L8"];
  if (d.mode === "local") defaultOpen.unshift("L5");
  const openIds = state.detailOpenIds
    ? new Set(state.detailOpenIds)
    : new Set(defaultOpen.filter(Boolean));
  const deepHtml = d.mode === "online" ? onlineDeepCard(d) : "";
  byId("layerStack").innerHTML = deviceDetailCard(d) + provisioningDetailCard(d) + deepHtml + layers.map(l => layerCard(l, openIds.has(l.id))).join("");
  renderIcons(byId("layerStack"));
  $$("#layerStack details").forEach(det => det.addEventListener("toggle", () => {
    det.closest(".layer-card")?.classList.toggle("is-open", det.open);
  }));
  byId("layerStack").scrollTop = 0;
}
function deviceDetailCard(d) {
  const mm = d.model_match || {};
  const modelText = mm.model ? `${mm.brand || ""} ${mm.model}`.trim() : "未自动匹配";
  const prov = (d.provisioning_fields || []).map(f => `<tr><td>${esc(f.key ?? "")}</td><td>${esc(f.meaning || "")}</td><td>${esc(typeof f.value === "object" ? JSON.stringify(f.value) : f.value)}</td></tr>`).join("");
  const source = d.source || {};
  return `<details class="device-detail-card" open>
    <summary><strong>设备、机型与来源</strong><span class="muted small">自动可解析字段；缺失项不编造</span></summary>
    <div class="device-detail-grid">
      <div><span>厂商归属</span><b>${esc(d.vendor?.display || "未知")}</b></div>
      <div><span>机型候选（离线库）</span><b>${esc(modelText)}</b><small>${esc(mm.source || "未自动匹配")}：不是设备实测结论；仅详情参考，不参与重命名</small></div>
      <div><span>设备类型</span><b>${esc(d.device_type || "未知")}</b></div>
      <div><span>DeviceID（可能含设备标识）</span><b class="mono">${esc(d.device_id || "缺失")}</b></div>
      <div><span>Verified Boot Hash（5.2）</span><b class="mono">${esc(d.device_hash || "缺失")}</b></div>
      <div><span>安全级别</span><b>${esc(d.security_level || "未知")}</b></div>
      <div><span>供应状态观察</span><b>${esc(typeof d.approval === "string" ? d.approval : "未知")}</b></div>
      <div><span>Keybox 索引 / 总数</span><b>${esc((d.keybox_index ?? "?") + " / " + (d.keybox_total ?? "?"))}</b></div>
      <div><span>来源文件</span><b>${esc(source.display_name || source.name || "—")}</b><small>${esc(source.kind || "")}</small></div>
      <div><span>格式</span><b>${esc(d.format_display || d.format || "未知")}</b></div>
      <div><span>证书数量</span><b>${esc((d.certificates || []).length)}</b></div>
      <div><span>运行模式</span><b>${esc(d.mode_label || d.mode || "")}</b></div>
    </div>
    <div class="deep-block"><h4>Provisioning 字段（只读）</h4>${prov ? `<div class="layer-table-wrap"><table class="layer-table"><thead><tr><th>字段</th><th>含义</th><th>值</th></tr></thead><tbody>${prov}</tbody></table></div>` : '<p class="muted small">没有 Provisioning 扩展，或扩展解析失败。</p>'}</div>
  </details>`;
}

function provisioningDetailCard(d) {
  const p = d.provisioning_summary || {};
  const b = d.verified_boot_state || p.verified_boot_state || {};
  const state = b.state || "未提供";
  const tone = b.verdict === "pass" ? "good" : b.verdict === "fail" ? "bad" : "unknown";
  const raw = p.present ? JSON.stringify(p.raw_cbor_map || {}, null, 2) : "";
  const issued = p.certs_issued_30d;
  const cell = (label, value, extra = "") =>
    `<div class="rkp-cell${extra ? " " + extra : ""}"><span>${esc(label)}</span><b>${esc(value == null || value === "" ? "未提供" : value)}</b></div>`;
  return `<details class="device-detail-card vbs-detail-card" open>
    <summary><strong>RKP Provisioning 信息</strong><span class="muted small">Manufacturer · Certs Issued · System Patch Level · Verified Boot State · Form Factor · Verified Boot Hash · Raw CBOR Map</span></summary>
    <div class="vbs-banner vbs-banner--${tone}">
      <div><span>Verified Boot State</span><strong>${esc(state)}</strong></div>
      <div class="vbs-verdict"><span class="status-pill status-pill--${tone}">${icon(b.verdict === "pass" ? "check" : b.verdict === "fail" ? "x" : "help")}${esc(b.label || "未知")}</span><small>${esc(b.meaning || "字段缺失或不可解析")} 当前检测要求 green；green=通过，orange=不通过。</small></div>
    </div>
    <div class="device-detail-grid rkp-grid">
      ${cell("Manufacturer", p.manufacturer)}
      ${cell("Certs Issued (30d)", issued == null ? "未提供" : String(issued))}
      ${cell("System Patch Level", p.system_patch_level)}
      ${cell("Verified Boot State", `${state} · ${b.label || "未知"}`)}
      ${cell("Form Factor", p.form_factor)}
      ${cell("Verified Boot Hash", p.verified_boot_hash || "未提供")}
    </div>
    <div class="deep-block"><h4>Raw CBOR Map</h4>${raw ? `<pre class="vbs-raw">${esc(raw)}</pre>` : '<p class="muted small">没有 Provisioning 扩展，或 CBOR 解析失败。</p>'}</div>
  </details>`;
}

function onlineDeepCard(d) {
  const deep = d.online_deep || {};
  const src = deep.keybox_source || {};
  const rating = deep.rating || {};
  const chain = deep.chain_layout || [];
  const att = deep.attestation || {};
  const rkp = deep.rkp_metadata;
  const rev = deep.revocation || d.revocation || {};
  const chainRows = chain.map(c => `<tr><td>${esc(c.index)}</td><td>${esc(c.role)}</td><td>${esc(c.subject)}</td><td>${esc(c.issuer)}</td><td>${esc(c.serial)}</td><td>${esc(c.signature_alg)}</td><td>${esc(c.not_after)}</td><td>${esc(c.current)}</td><td>${esc((c.sha256 || "").slice(0, 24))}…</td></tr>`).join("");
  const ratingRows = (rating.items || []).map(x => `<div class="rating-item rating-item--${esc(x.state)}">${icon(x.state === "pass" ? "check" : x.state === "fail" ? "x" : "help")}<div><strong>${esc(x.label)}</strong><small>${esc(x.detail)}</small></div></div>`).join("");
  const attText = att && att.present ? JSON.stringify(att.fields, null, 2) : (att?.error || "不可获取");
  const rkpText = rkp ? JSON.stringify(rkp, null, 2) : "不可获取";
  return `<div class="online-deep-card glass"><details>
    <summary class="online-deep-summary"><span class="layer-id">ON</span><span class="layer-title-wrap"><span class="layer-title">联网版深度信息 <span class="conf-pill conf-pill--mid">默认折叠</span></span><span class="layer-subtitle">来源识别 · 安全级别 · 链布局 · Attestation · RKP · 多维评级</span><span class="layer-summary-text">${esc(rating.level || "等待评级")}。展开查看完整字段；只读解析，不执行证书内数据。</span></span><span class="layer-chevron">${icon("chevron")}</span></summary>
    <div class="online-deep-body">
      <div class="deep-grid">
        <div class="deep-block"><h4>Keybox 来源识别</h4><div class="deep-big">${esc(src.primary || "Unknown")}</div><div class="muted small">置信度 ${Math.round((src.confidence || 0) * 100)}%</div><ul>${(src.evidence || []).map(e => `<li>${esc(e)}</li>`).join("")}</ul>${(src.candidates || []).map(c => `<div class="deep-candidate">候选：${esc(c.source)}（${Math.round((c.confidence || 0) * 100)}%）<br><small>${esc(c.evidence)}</small></div>`).join("")}</div>
        <div class="deep-block"><h4>安全级别</h4><div class="deep-big">${esc(deep.security_level || "未知")}</div><p class="muted small">来自 attestationSecurityLevel 或叶证书 Subject O=；无法读取时标未知。</p></div>
        <div class="deep-block"><h4>吊销来源</h4><div class="deep-big">${esc(rev.label || "未知")}</div><p class="muted small">${esc(rev.summary || "")}<br>${esc(rev.source_label || rev.source || "")} · ${esc(rev.fetched_at || "未知时间")}</p></div>
        <div class="deep-block"><h4>私钥信息（不显示私钥）</h4><div class="deep-big">${esc(deep.private_key?.format || "不可用")}</div><p class="muted small">${esc(deep.private_key?.algorithm || "")} ${esc(deep.private_key?.curve || "")} · ${esc(deep.private_key?.key_bits || "")} bit<br>公钥指纹 ${esc((deep.private_key?.derived_public_fingerprint_sha256 || "").slice(0,32))}…</p></div>
      </div>
      <div class="deep-block"><h4>多维评级（每一项单独可见）</h4><div class="rating-grid">${ratingRows}</div><p class="deep-warn">${esc(rating.note || "")}</p></div>
      <div class="deep-block"><h4>证书链布局</h4><div class="layer-table-wrap"><table class="layer-table"><thead><tr><th>#</th><th>角色</th><th>Subject</th><th>Issuer</th><th>序列号</th><th>签名算法</th><th>有效期至（本地）</th><th>当前</th><th>SHA-256</th></tr></thead><tbody>${chainRows || `<tr><td colspan="9">不可获取</td></tr>`}</tbody></table></div></div>
      <div class="deep-block"><h4>Attestation 扩展（只读）</h4><pre class="deep-pre">${esc(attText)}</pre></div>
      <div class="deep-block"><h4>RKP / Provisioning 元数据（只读）</h4><pre class="deep-pre">${esc(rkpText)}</pre></div>
    </div></details></div>`;
}
function layerCard(layer, open) {
  const deep = layer.deep || null;
  let content = `<div class="layer-explain">${esc(layer.explain || "")}</div>`;
  if (layer.facts?.length) content += `<div class="layer-facts">${layer.facts.map(f => `<div class="layer-fact ${f.tone === "warn" ? "layer-fact--warn" : f.tone === "good" ? "layer-fact--good" : ""}"><span>${esc(f.label)}</span><strong>${esc(f.value)}</strong>${f.note ? `<small>${esc(f.note)}</small>` : ""}</div>`).join("")}</div>`;
  if (layer.id === "L0" && deep?.raw_masked) {
    content += `<div class="layer-table-block"><h4>脱敏原文 ${deep.raw_truncated ? "（已截断展示）" : ""}</h4><div class="raw-view">${esc(deep.raw_masked)}</div></div>`;
  }
  if (layer.id === "L1" && deep?.characters) {
    content += renderCharTable(deep);
  }
  if (layer.id === "L2" && deep?.byte_rows) {
    content += renderByteTable(deep);
  }
  if (layer.id === "L6" && layer.tables?.length) {
    // bit rows already in tables and small; no pagination.
  }
  for (const t of (layer.tables || [])) {
    if (!t.rows?.length && !t.note) continue;
    const rows = t.rows || [];
    const limit = 80;
    const shown = rows.slice(0, limit);
    content += `<div class="layer-table-block"><h4>${esc(t.title || "数据")}</h4>${t.note ? `<div class="layer-table-note">${esc(t.note)}</div>` : ""}
      <div class="layer-table-wrap"><table class="layer-table"><thead><tr>${(t.columns || []).map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${shown.map(row => `<tr>${(row || []).map(c => `<td>${esc(c == null ? "—" : c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>
      ${rows.length > limit ? `<div class="deep-note">仅显示前 ${limit} 行，共 ${rows.length} 行；完整数据请使用导出或最深模式。</div>` : ""}</div>`;
  }
  if (layer.unknowns?.length) content += `<div class="layer-unknown"><strong>未知/需人工确认</strong><ul>${layer.unknowns.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`;
  return `<div class="layer-card ${open ? "is-open" : ""}" id="layer-${esc(layer.id)}">
    <details ${open ? "open" : ""}><summary class="layer-summary">
      <span class="layer-id">${esc(layer.id)}</span>
      <span class="layer-title-wrap"><span class="layer-title">${esc(layer.title)}<span class="conf-pill conf-pill--${layer.confidence >= .85 ? "high" : layer.confidence >= .6 ? "mid" : "low"}">置信度 ${esc(layer.confidence_label || "")}</span></span><span class="layer-subtitle">${esc(layer.subtitle || "")}</span><span class="layer-summary-text">${esc(layer.summary || "")}</span></span>
      <span class="layer-score"><span class="layer-chevron">${icon("chevron")}</span></span>
    </summary><div class="layer-content">${content}</div></details></div>`;
}
function renderCharTable(deep) {
  const all = deep.characters || [];
  const per = 200;
  const maxPage = Math.max(1, Math.ceil(all.length / per));
  const page = clamp(state.detailPages?.chars || 1, 1, maxPage);
  const rows = all.slice((page - 1) * per, page * per);
  return `<div class="layer-table-block"><h4>逐字符/码点</h4>
    <div class="char-controls"><span>共 ${formatNum(deep.total_chars || all.length)} 字符${deep.truncated ? `，此处展示上限 ${formatNum(deep.char_limit)}` : ""}</span><button type="button" data-detail-page="chars" data-dir="-1" ${page <= 1 ? "disabled" : ""}>上一页</button><span>${page} / ${maxPage}</span><button type="button" data-detail-page="chars" data-dir="1" ${page >= maxPage ? "disabled" : ""}>下一页</button></div>
    <div class="layer-table-wrap"><table class="layer-table char-table"><thead><tr><th>位置</th><th>字符</th><th>Unicode</th><th>可见</th><th>分隔符</th><th>异常/备注</th></tr></thead><tbody>${rows.map(r => `<tr${r.masked ? ' title="私钥正文已脱敏"' : ""}><td>${esc(r.pos)}</td><td>${esc(r.char)}</td><td>${esc(r.codepoint)}</td><td>${esc(r.visible)}</td><td>${esc(r.separator)}</td><td>${esc(r.anomaly)}</td></tr>`).join("")}</tbody></table></div></div>`;
}
function renderByteTable(deep) {
  const all = deep.byte_rows || [];
  const per = 256;
  const maxPage = Math.max(1, Math.ceil(all.length / per));
  const page = clamp(state.detailPages?.bytes || 1, 1, maxPage);
  const rows = all.slice((page - 1) * per, page * per);
  return `<div class="layer-table-block"><h4>UTF-8 十六进制转储</h4>
    <div class="byte-controls"><span>共 ${formatNum(deep.total_bytes || 0)} 字节${deep.truncated ? `，此处展示上限 ${formatNum(deep.byte_limit)}` : ""}</span><button type="button" data-detail-page="bytes" data-dir="-1" ${page <= 1 ? "disabled" : ""}>上一页</button><span>${page} / ${maxPage}</span><button type="button" data-detail-page="bytes" data-dir="1" ${page >= maxPage ? "disabled" : ""}>下一页</button></div>
    <div class="layer-table-wrap"><table class="layer-table byte-table"><thead><tr><th>偏移</th><th>十六进制</th><th>ASCII</th></tr></thead><tbody>${rows.map(r => `<tr><td>${esc(r.offset)}</td><td>${esc(r.hex)}</td><td>${esc(r.ascii)}</td></tr>`).join("")}</tbody></table></div></div>`;
}
function handleDetailClick(e) {
  const pg = e.target.closest("button[data-detail-page]");
  if (pg) {
    const kind = pg.dataset.detailPage;
    const dir = Number(pg.dataset.dir) || 0;
    state.detailOpenIds = Array.from(document.querySelectorAll("#layerStack details[open]")).map(d => (d.closest(".layer-card")?.id || "").replace("layer-", "")).filter(Boolean);
    state.detailPages[kind] = Math.max(1, (state.detailPages[kind] || 1) + dir);
    const scroll = byId("layerStack").scrollTop;
    renderDetail();
    byId("layerStack").scrollTop = scroll;
    return;
  }
  // Keep the clicked card open; details toggles handle themselves.
}
function toggleAllLayers() {
  const dets = $$("#layerStack details");
  const anyClosed = dets.some(d => !d.open);
  dets.forEach(d => { d.open = anyClosed; });
  byId("detailExpandBtn").title = anyClosed ? "收起全部" : "展开全部";
}
function closeDetail() {
  closeModal("detailRoot");
  state.selectedId = null;
  state.detail = null;
  renderRecordPanel();
}

/* ------------------------------------------------------------------ export */
function openExport(keyId) {
  if (!state.job || !state.results.length) { toast("请先完成一次解析", "error"); return; }
  state.exportTarget = keyId || null;
  byId("exportHint").textContent = keyId
    ? `导出 ${keyId} 的单密钥详细报告；默认不包含私钥标量。`
    : "导出整批总览与分类；默认不包含私钥标量。";
  byId("exportResult").innerHTML = "";
  openModal("exportRoot");
}
async function doExport(format) {
  if (!state.job) return;
  const box = byId("exportResult");
  box.innerHTML = `<div class="muted small">正在生成报告…</div>`;
  try {
    const url = state.exportTarget
      ? `/api/jobs/${encodeURIComponent(state.job.id)}/export-key`
      : `/api/jobs/${encodeURIComponent(state.job.id)}/export`;
    const body = state.exportTarget ? { format, key_id: state.exportTarget } : { format };
    const res = await api(url, { method: "POST", body });
    box.innerHTML = `<div class="export-file"><span>${esc(res.name)} · ${fileSize(res.size)}</span><button class="btn btn--small" type="button" id="doDownloadBtn">${icon("download")} 下载</button></div><div class="rename-note">${esc(res.path)}</div>`;
    renderIcons(box);
    byId("doDownloadBtn").addEventListener("click", async () => {
      try { await downloadFromApi(res.download_url, res.name); }
      catch (err) { toast(err.message, "error"); }
    });
    toast("报告已生成", "success");
  } catch (err) {
    box.innerHTML = `<div class="issue-item issue-item--bad">${esc(err.message)}</div>`;
  }
}

/* ------------------------------------------------------------------ modals */
let _modalReturnFocus = null;
function openModal(id) {
  const root = byId(id);
  if (!root) return;
  _modalReturnFocus = document.activeElement;
  root.classList.add("is-open");
  root.setAttribute("aria-hidden", "false");
  document.body.classList.add("is-locked");
  const focusable = root.querySelector("button, input, select, [tabindex]");
  setTimeout(() => focusable?.focus(), 50);
}
function closeModal(id) {
  const root = byId(id);
  if (!root) return;
  root.classList.remove("is-open");
  root.setAttribute("aria-hidden", "true");
  if (!$$(".modal-root.is-open").length) {
    document.body.classList.remove("is-locked");
    if (_modalReturnFocus && typeof _modalReturnFocus.focus === "function") _modalReturnFocus.focus();
  }
}
function buildLayerGlossary() {
  const data = [
    ["L0 原始层", "整体长度、格式、前后缀、分隔符、哈希。"],
    ["L1 字符层", "逐字符、Unicode 码点、不可见/双向控制字符。"],
    ["L2 字节层", "UTF-8 字节、十六进制、不可打印字节。"],
    ["L3 编码层", "Base64/Hex/URL/CBOR 等解码尝试与失败原因。"],
    ["L4 字段层", "XML、证书链、私钥、Provisioning 字段。"],
    ["L5 校验层", "私钥↔证书、逐环验签、根证书、完整性。"],
    ["L6 位级/模式层", "熵、位串、重复与周期；只是观察。"],
    ["L7 厂商指纹", "Google / OnePlus / 小米 / 其他；不把 CA 当品牌。"],
    ["L8 日期候选", "只采用叶证书 notAfter 作到期；补丁日期不是到期。"],
    ["L9 参考比对", "与有效/无效参考的结构相似度与差异。"],
    ["L10 结论", "状态、证据链、主备建议、未知项。"],
  ];
  byId("layerGlossary").innerHTML = data.map(([a, b]) => `<div class="term-entry"><strong>${esc(a)}</strong>${esc(b)}</div>`).join("");
}

/* ------------------------------------------------------------------ effects */
function celebrate() {
  if (state.settings.motion === "off" || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  if (document.documentElement.dataset.perf === "performance") return;
  const layer = byId("confettiLayer");
  const colors = ["#8ee8ff", "#b69cff", "#ff9bd5", "#61e7ae", "#ffc768"];
  for (let i = 0; i < 28; i++) {
    const c = document.createElement("span");
    c.className = "confetti";
    c.style.left = `${50 + (Math.random() - .5) * 22}%`;
    c.style.top = "48%";
    c.style.background = colors[i % colors.length];
    c.style.setProperty("--dx", `${(Math.random() - .5) * 60}vw`);
    c.style.animationDelay = `${Math.random() * .3}s`;
    c.style.animationDuration = `${1.4 + Math.random() * .9}s`;
    layer.appendChild(c);
    setTimeout(() => c.remove(), 2800);
  }
}
