/* Sentinel 前端逻辑 —— hash 路由 + SSE 实时流 */
"use strict";

const state = {
  view: "dashboard",
  stats: null,
  scan: { running: false, findings: [], logs: [], progress: 0, stage: "", result: null },
  arena: { running: false, rounds: [], result: null },
  train: { running: false, result: null },
};

const $ = (s) => document.querySelector(s);
const view = () => $("#view");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

const TITLES = {
  dashboard: "仪表盘", scan: "目标扫描", findings: "发现",
  arena: "攻防对抗", train: "模型训练", reports: "报告中心", settings: "设置",
};

/* ---------------- 路由 ---------------- */
function route() {
  const v = (location.hash.replace("#/", "") || "dashboard");
  state.view = TITLES[v] ? v : "dashboard";
  $("#page-title").textContent = TITLES[state.view];
  document.querySelectorAll(".nav-item").forEach(a =>
    a.classList.toggle("active", a.dataset.view === state.view));
  render();
}

/* ---------------- 渲染分发 ---------------- */
function render() {
  const fn = {
    dashboard: renderDashboard, scan: renderScan, findings: renderFindings,
    arena: renderArena, train: renderTrain, reports: renderReports,
    settings: renderSettings,
  }[state.view];
  const html = fn();
  view().innerHTML = `<div class="fade-in">${html}</div>`;
  view().scrollTop = 0;
  bind();
  if (state.view === "dashboard" && !state.stats) loadStats();
  if (state.view === "reports") loadReports();
}

/* ---------------- 仪表盘 ---------------- */
function ring(score, color) {
  const r = 56, c = 2 * Math.PI * r, off = c * (1 - score / 100);
  return `<div class="ring">
    <svg width="132" height="132" viewBox="0 0 132 132">
      <circle cx="66" cy="66" r="${r}" fill="none" stroke="#1d2a42" stroke-width="9"/>
      <circle cx="66" cy="66" r="${r}" fill="none" stroke="${color}" stroke-width="9"
        stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${off}"
        style="transition:stroke-dashoffset .8s ease"/>
    </svg>
    <div class="ring-num"><b style="color:${color}">${score}</b><span>防御力</span></div>
  </div>`;
}

function renderDashboard() {
  const s = state.stats;
  const m = s?.model;
  const last = state.scan.result;
  const score = last?.score ?? 0;
  const color = score >= 85 ? "#34d399" : score >= 70 ? "#fbbf24" : score > 0 ? "#f87171" : "#3d4a63";
  const recent = s?.recent_reports || [];

  return `
  <div class="grid g4">
    <div class="card">
      <div class="card-label">判别器 AUC</div>
      <div class="card-value accent-cyan">${m?.auc ?? "—"}</div>
    </div>
    <div class="card">
      <div class="card-label">特征维度</div>
      <div class="card-value accent-purple">${m?.feature_count ?? "—"}</div>
    </div>
    <div class="card">
      <div class="card-label">历史报告</div>
      <div class="card-value accent-green">${s?.report_count ?? "—"}</div>
    </div>
    <div class="card">
      <div class="card-label">系统版本</div>
      <div class="card-value sm accent-amber">${s?.version ?? "—"}</div>
    </div>
  </div>

  <div class="section-title">安全态势</div>
  <div class="card">
    <div class="ring-wrap">
      ${ring(score, color)}
      <div style="flex:1">
        <div style="font-size:15px;font-weight:600;margin-bottom:6px">
          ${last ? (last.grade ?? "") : "尚未执行体检"}
        </div>
        <div style="font-size:12.5px;color:var(--muted);line-height:1.8">
          ${last ? `目标 ${esc(last.target)}<br>耗时 ${last.duration_s}s · 消耗 ${last.requests_used} 请求`
                 : "前往「目标扫描」对任意授权目标执行一次体检，<br>系统将从 L1 传输层到 L4 数据层逐层探测。"}
        </div>
      </div>
    </div>
  </div>

  <div class="section-title">最近报告</div>
  ${recent.length ? `<div class="card" style="padding:0;overflow:hidden">
    <table class="data">
      <thead><tr><th>报告文件</th><th>大小</th><th>时间</th></tr></thead>
      <tbody>${recent.map(r => `<tr>
        <td style="color:var(--cyan)">${esc(r.name)}</td>
        <td style="color:var(--muted)">${r.size_kb} KB</td>
        <td style="color:var(--muted)">${esc(r.mtime)}</td></tr>`).join("")}
      </tbody>
    </table></div>` : emptyState("暂无报告，执行一次体检后自动生成")}`;
}

/* ---------------- 扫描 ---------------- */
function renderScan() {
  const st = state.scan;
  return `
  <div class="card">
    <div class="grid g4" style="align-items:end">
      <div class="field" style="grid-column:span 2">
        <label>目标地址</label>
        <input id="scan-target" value="http://127.0.0.1:8300" placeholder="https://example.com">
      </div>
      <div class="field">
        <label>接口路径</label>
        <input id="scan-api" value="/api/products">
      </div>
      <div class="field">
        <label>请求预算</label>
        <input id="scan-budget" type="number" value="120" min="30" max="300">
      </div>
    </div>
    <div style="margin-top:16px;display:flex;gap:12px;align-items:center">
      <button class="btn btn-primary" id="scan-go" ${st.running ? "disabled" : ""}>
        ${st.running ? "扫描中…" : "开始体检"}
      </button>
      <div style="flex:1">
        <div class="progress-track"><div class="progress-fill" id="scan-progress"
          style="width:${st.progress}%"></div></div>
      </div>
      <span style="font-size:12px;color:var(--muted);font-family:var(--mono)" id="scan-stage">
        ${esc(st.stage)}</span>
    </div>
  </div>

  <div class="section-title">实时日志</div>
  <div class="terminal" id="scan-log">${st.logs.map(logLine).join("") ||
    `<span class="log-dim">等待开始…</span>`}</div>
  ${st.result ? `<div style="margin-top:16px">
    <button class="btn btn-ghost" onclick="openReport('${esc(st.result.report_name)}')">
      打开 HTML 报告 · 评分 ${st.result.score}/100</button></div>` : ""}`;
}

function logLine(l) {
  const t = new Date().toLocaleTimeString("zh-CN", { hour12: false });
  return `<div class="log-line"><span class="log-time">${t}</span>
    <span class="log-${l.tag || "info"}">${esc(l.msg)}</span></div>`;
}

/* ---------------- 发现 ---------------- */
function renderFindings() {
  const fs = state.scan.findings;
  if (!fs.length) return emptyState("尚无发现，先执行一次目标扫描");
  const order = { HIGH: 0, MED: 1, LOW: 2, PASS: 3, INFO: 4 };
  const sorted = [...fs].sort((a, b) => (order[a.risk] ?? 9) - (order[b.risk] ?? 9));
  return `<div class="section-title">共 ${fs.length} 项发现</div>` +
    sorted.map(f => `
    <div class="finding ${f.risk}">
      <div class="finding-head">
        <span class="badge ${f.risk}">${f.risk}</span>
        <span class="badge layer">${esc(f.layer)}</span>
        <span class="finding-title">${esc(f.title)}</span>
      </div>
      ${f.advice ? `<div class="finding-advice">→ ${esc(f.advice)}</div>` : ""}
    </div>`).join("");
}

/* ---------------- 对抗 ---------------- */
function renderArena() {
  const st = state.arena;
  const last = st.rounds[st.rounds.length - 1];
  return `
  <div class="card">
    <div class="grid g3" style="align-items:end">
      <div class="field">
        <label>回合数</label>
        <input id="arena-rounds" type="number" value="6" min="2" max="20">
      </div>
      <div class="field">
        <label>策略来源</label>
        <select id="arena-llm">
          <option value="0">启发式（无需 API Key）</option>
          <option value="1">LLM 策略大脑</option>
        </select>
      </div>
      <div class="field">
        <button class="btn btn-primary" id="arena-go" ${st.running ? "disabled" : ""}>
          ${st.running ? "对抗中…" : "开始互搏"}</button>
      </div>
    </div>
  </div>

  ${st.rounds.length ? `
  <div class="section-title">回合演进</div>
  <div class="card" style="padding:0;overflow:hidden">
    <table class="data">
      <thead><tr><th>回合</th><th>策略</th><th>绕过率</th><th>完整度</th>
        <th>投毒率</th><th>水印</th><th>ML 分</th></tr></thead>
      <tbody>${st.rounds.map(r => `<tr>
        <td>R${r.no}</td>
        <td style="color:var(--cyan)">${esc(r.strategy)}</td>
        <td style="color:${r.bypass > 0.5 ? "#f87171" : "#34d399"}">${pct(r.bypass)}</td>
        <td>${pct(r.complete)}</td>
        <td style="color:${r.poison > 0.1 ? "#34d399" : "#7d8aa3"}">${pct(r.poison)}</td>
        <td>${pct(r.watermark)}</td>
        <td>${(r.ml ?? 0).toFixed(2)}</td></tr>`).join("")}
      </tbody>
    </table>
  </div>

  ${last ? `<div class="section-title">终局四维验收</div>
  <div class="card">
    ${bar("拼不全", last.complete < 0.8 ? 100 : 20, "#22d3ee")}
    ${bar("不敢用", last.poison >= 0.15 ? 100 : 20, "#34d399")}
    ${bar("时效不足", last.stale >= 0.15 ? 100 : 20, "#8b5cf6")}
    ${bar("可溯源", (last.watermark >= 0.15 || last.poison >= 0.15) ? 100 : 20, "#fbbf24")}
  </div>` : ""}` : emptyState("启动一次攻防互搏，观察策略阶梯与防守四维")}`;
}

/* ---------------- 训练 ---------------- */
function renderTrain() {
  const st = state.train;
  const r = st.result;
  return `
  <div class="card">
    <div class="grid g3" style="align-items:end">
      <div class="field" style="grid-column:span 2">
        <label>训练数据</label>
        <input value="6 档策略 · 145 会话 · 离线生成" disabled>
      </div>
      <div class="field">
        <button class="btn btn-primary" id="train-go" ${st.running ? "disabled" : ""}>
          ${st.running ? "训练中…" : "开始训练"}</button>
      </div>
    </div>
    <div style="margin-top:14px;font-size:12px;color:var(--muted)">
      训练完成后模型自动落盘，防守内核下次启动生效。</div>
  </div>

  ${r ? `
  <div class="grid g4" style="margin-top:16px">
    <div class="card"><div class="card-label">AUC</div>
      <div class="card-value ${r.gate_passed ? "accent-green" : "accent-red"}">${r.auc}</div></div>
    <div class="card"><div class="card-label">门禁</div>
      <div class="card-value sm ${r.gate_passed ? "accent-green" : "accent-red"}">
        ${r.gate_passed ? "通过" : "未通过"}</div></div>
    <div class="card"><div class="card-label">Bot 召回</div>
      <div class="card-value sm accent-cyan">${pct(r.recall)}</div></div>
    <div class="card"><div class="card-label">误杀率</div>
      <div class="card-value sm ${r.false_block < 0.05 ? "accent-green" : "accent-amber"}">
        ${pct(r.false_block)}</div></div>
  </div>

  <div class="section-title">逐策略识别率</div>
  <div class="card">
    ${Object.entries(r.per_strategy).map(([k, v]) =>
      bar(k, v.recall * 100, k === "human" ? "#f87171" : "#22d3ee", pct(v.recall))).join("")}
  </div>

  <div class="section-title">Top 特征重要性</div>
  <div class="card">
    ${r.top_features.map(f =>
      bar(f.feature, Math.min(100, f.importance * 200), "#8b5cf6",
          (f.importance * 100).toFixed(1) + "%")).join("")}
  </div>` : ""}`;
}

/* ---------------- 报告 ---------------- */
function renderReports() {
  const list = state.reports || [];
  if (!list.length) return emptyState("暂无报告");
  return `<div class="section-title">共 ${list.length} 份报告</div>
  <div class="card" style="padding:0;overflow:hidden">
    <table class="data">
      <thead><tr><th>报告</th><th>大小</th><th>时间</th><th>操作</th></tr></thead>
      <tbody>${list.map(r => `<tr>
        <td>${esc(r.name)}</td>
        <td style="color:var(--muted)">${r.size_kb} KB</td>
        <td style="color:var(--muted)">${esc(r.mtime)}</td>
        <td><a href="#" onclick="openReport('${esc(r.name)}');return false"
          style="color:var(--cyan);text-decoration:none">打开</a></td>
      </tr>`).join("")}</tbody>
    </table>
  </div>`;
}

function renderSettings() {
  const m = state.stats?.model;
  return `
  <div class="section-title">LLM 策略大脑</div>
  <div class="card">
    <div style="font-size:12.5px;color:var(--muted);margin-bottom:16px;line-height:1.7">
      配置后启用攻防对抗页面的「LLM 策略大脑」。留空则全系统运行启发式模式，
      不影响体检功能。支持 OpenAI 兼容接口（DeepSeek / 通义 / Kimi / GLM 等）。
    </div>
    <div class="grid g2">
      <div class="field">
        <label>API 地址（base_url）</label>
        <input id="llm-base" placeholder="https://api.deepseek.com/v1">
      </div>
      <div class="field">
        <label>API Key</label>
        <input id="llm-key" type="password" placeholder="sk-...">
      </div>
    </div>
    <div class="grid g3" style="margin-top:14px">
      <div class="field">
        <label>模型</label>
        <select id="llm-model">
          <option value="deepseek-chat">DeepSeek · deepseek-chat</option>
          <option value="qwen-plus">通义 · qwen-plus</option>
          <option value="moonshot-v1-8k">Kimi · moonshot-v1-8k</option>
          <option value="glm-4">GLM · glm-4</option>
        </select>
      </div>
      <div class="field">
        <label>Temperature</label>
        <input id="llm-temp" type="number" value="0.2" step="0.1" min="0" max="2">
      </div>
      <div class="field">
        <label>超时（秒）</label>
        <input id="llm-timeout" type="number" value="60" min="5" max="300">
      </div>
    </div>
    <div style="margin-top:16px;display:flex;gap:12px;align-items:center">
      <button class="btn btn-primary" id="llm-save">保存配置</button>
      <button class="btn btn-ghost" id="llm-test">测试连接</button>
      <span id="llm-status" style="font-size:12px;font-family:var(--mono)"></span>
    </div>
    <div id="llm-path" style="margin-top:12px;font-size:11px;color:var(--muted);font-family:var(--mono)"></div>
  </div>

  <div class="section-title">防守内核</div>
  <div class="card">
    <table class="data">
      <tbody>
        <tr><td style="color:var(--muted)">判别器 AUC</td><td>${m?.auc ?? "—"}</td></tr>
        <tr><td style="color:var(--muted)">特征维度</td><td>${m?.feature_count ?? "—"}</td></tr>
        <tr><td style="color:var(--muted)">处置档位</td><td>BLOCK / CHALLENGE / POISON / PASS</td></tr>
        <tr><td style="color:var(--muted)">冷启动规则</td><td>顺序翻页 + 间隔变异系数 + 单一接口</td></tr>
        <tr><td style="color:var(--muted)">集体指纹</td><td>30s 内 ≥3 身份 &amp; ≥6 详情请求</td></tr>
      </tbody>
    </table>
  </div>
  <div class="section-title">关于</div>
  <div class="card" style="font-size:12.5px;color:var(--muted);line-height:1.9">
    Sentinel 是面向防守方的反爬风控体检与对抗验证平台。<br>
    包含 L1~L4 四层防守栈、XGBoost 行为判别器、毒数据引擎与攻防自博弈编排。<br>
    <span style="color:var(--amber)">仅限授权范围内的安全评估使用。</span>
  </div>`;
}

/* ---------------- 组件 ---------------- */
function bar(name, pctVal, color, text) {
  return `<div class="bar-row">
    <div class="bar-name">${esc(name)}</div>
    <div class="bar-track"><div class="bar-fill"
      style="width:${Math.max(2, pctVal)}%;background:${color}"></div></div>
    <div class="bar-val">${text ?? Math.round(pctVal) + "%"}</div>
  </div>`;
}

function emptyState(msg) {
  return `<div class="empty">
    <svg viewBox="0 0 24 24"><path fill="currentColor"
      d="M12 2 1 21h22L12 2zm1 15h-2v2h2v-2zm0-8h-2v6h2V9z"/></svg>
    <div>${esc(msg)}</div></div>`;
}

const pct = (v) => Math.round((v ?? 0) * 100) + "%";

/* ---------------- 事件绑定 ---------------- */
function bind() {
  const go = $("#scan-go");
  if (go) go.onclick = startScan;
  const ag = $("#arena-go");
  if (ag) ag.onclick = startArena;
  const tg = $("#train-go");
  if (tg) tg.onclick = startTrain;
  const ls = $("#llm-save");
  if (ls) ls.onclick = saveLlm;
  const lt = $("#llm-test");
  if (lt) lt.onclick = testLlm;
  if (state.view === "settings") loadLlmConfig();
}

/* ---------------- 数据加载 ---------------- */
async function loadStats() {
  try {
    const r = await fetch("/api/stats");
    state.stats = await r.json();
    $("#model-pill").textContent = state.stats.model
      ? `模型 AUC ${state.stats.model.auc}` : "模型未加载";
    if (state.view === "dashboard") render();
  } catch (e) { /* 忽略 */ }
}

async function loadReports() {
  try {
    const r = await fetch("/api/reports");
    state.reports = (await r.json()).reports || [];
    if (state.view === "reports") render();
  } catch (e) { /* 忽略 */ }
}

/* ---------------- LLM 配置 ---------------- */
async function loadLlmConfig() {
  try {
    const r = await fetch("/api/llm/config");
    const c = await r.json();
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
    set("llm-base", c.base_url || "");
    set("llm-key", c.api_key || "");
    set("llm-model", c.model || "deepseek-chat");
    set("llm-temp", c.temperature ?? 0.2);
    set("llm-timeout", c.timeout_seconds ?? 60);
    const st = document.getElementById("llm-status");
    if (st) st.innerHTML = c.has_key
      ? `<span style="color:var(--green)">● 已配置 API Key</span>`
      : `<span style="color:var(--muted)">○ 未配置，运行启发式模式</span>`;
    const p = document.getElementById("llm-path");
    if (p) p.textContent = "配置文件: " + (c.config_path || "");
  } catch (e) { /* 忽略 */ }
}

async function saveLlm() {
  const body = {
    base_url: document.getElementById("llm-base").value.trim(),
    api_key: document.getElementById("llm-key").value.trim(),
    model: document.getElementById("llm-model").value.trim(),
    temperature: parseFloat(document.getElementById("llm-temp").value) || 0.2,
    timeout_seconds: parseInt(document.getElementById("llm-timeout").value) || 60,
  };
  const st = document.getElementById("llm-status");
  if (st) st.innerHTML = `<span style="color:var(--amber)">保存中…</span>`;
  try {
    const r = await fetch("/api/llm/config", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const d = await r.json();
    if (d.ok) {
      if (st) st.innerHTML = `<span style="color:var(--green)">✓ 已保存（重启后端后生效）</span>`;
    } else {
      if (st) st.innerHTML = `<span style="color:var(--red)">✗ ${esc(d.error)}</span>`;
    }
  } catch (e) {
    if (st) st.innerHTML = `<span style="color:var(--red)">✗ ${esc(e.message)}</span>`;
  }
}

async function testLlm() {
  const body = {
    base_url: document.getElementById("llm-base").value.trim(),
    api_key: document.getElementById("llm-key").value.trim(),
    model: document.getElementById("llm-model").value.trim(),
  };
  const st = document.getElementById("llm-status");
  if (st) st.innerHTML = `<span style="color:var(--amber)">测试中…</span>`;
  try {
    const r = await fetch("/api/llm/test", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const d = await r.json();
    if (d.ok) {
      if (st) st.innerHTML = `<span style="color:var(--green)">✓ 连接成功（${d.status}）</span>`;
    } else {
      if (st) st.innerHTML = `<span style="color:var(--red)">✗ ${esc(d.error || d.status)}</span>`;
    }
  } catch (e) {
    if (st) st.innerHTML = `<span style="color:var(--red)">✗ ${esc(e.message)}</span>`;
  }
}

/* ---------------- 任务订阅 ---------------- */
function subscribe(taskId, handlers) {
  const es = new EventSource(`/api/task/${taskId}/stream`);
  for (const [ev, fn] of Object.entries(handlers)) {
    es.addEventListener(ev, (e) => {
      let data = {};
      try { data = JSON.parse(e.data); } catch (_) {}
      fn(data);
      if (ev === "done" || ev === "task_error") es.close();
    });
  }
  es.onerror = () => { es.close(); };
  return es;
}

/* ---------------- 扫描 ---------------- */
async function startScan() {
  const target = $("#scan-target").value.trim();
  const api_path = $("#scan-api").value.trim() || "/api/products";
  const budget = parseInt($("#scan-budget").value) || 120;
  if (!target) { alert("请填写目标地址"); return; }

  const st = state.scan;
  Object.assign(st, { running: true, findings: [], logs: [], progress: 0,
                      stage: "初始化…", result: null });
  render();

  const resp = await fetch("/api/scan/start", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, api_path, budget }),
  }).then(r => r.json());

  subscribe(resp.task_id, {
    log: (d) => { st.logs.push(d); appendLog(d); },
    step: (d) => {
      st.progress = Math.round(((d.index - 1) / d.total) * 100);
      st.stage = `[${d.index}/${d.total}] ${d.label}`;
      updateProgress();
    },
    finding: (d) => { st.findings.push(d); },
    done: (d) => {
      st.running = false; st.progress = 100; st.stage = "完成";
      st.result = d;
      state.scan.result = d;
      render();
      state.stats = null; loadStats();
    },
    task_error: (d) => { st.running = false; st.stage = "失败"; st.logs.push({ tag: "err", msg: d.message }); render(); },
  });
}

function appendLog(d) {
  const el = $("#scan-log");
  if (!el) return;
  if (!state.scan.logs.length || el.querySelector(".log-dim")) el.innerHTML = "";
  el.insertAdjacentHTML("beforeend", logLine(d));
  el.scrollTop = el.scrollHeight;
}

function updateProgress() {
  const p = $("#scan-progress");
  if (p) p.style.width = state.scan.progress + "%";
  const s = $("#scan-stage");
  if (s) s.textContent = state.scan.stage;
}

/* ---------------- 对抗 ---------------- */
async function startArena() {
  const rounds = parseInt($("#arena-rounds").value) || 6;
  const use_llm = $("#arena-llm").value === "1";
  const st = state.arena;
  Object.assign(st, { running: true, rounds: [], result: null });
  render();

  const resp = await fetch("/api/adversary/start", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rounds, use_llm }),
  }).then(r => r.json());

  subscribe(resp.task_id, {
    round: (d) => { st.rounds.push(d); render(); },
    done: (d) => { st.running = false; st.result = d; render(); },
    task_error: (d) => { st.running = false; alert("对抗失败: " + d.message); render(); },
  });
}

/* ---------------- 训练 ---------------- */
async function startTrain() {
  const st = state.train;
  Object.assign(st, { running: true, result: null });
  render();

  const resp = await fetch("/api/train/start", { method: "POST" }).then(r => r.json());
  subscribe(resp.task_id, {
    done: (d) => { st.running = false; st.result = d; render(); },
    task_error: (d) => { st.running = false; alert("训练失败: " + d.message); render(); },
  });
}

/* ---------------- 其它 ---------------- */
function openReport(name) { window.open(`/api/report/${encodeURIComponent(name)}`, "_blank"); }
window.openReport = openReport;

async function ping() {
  try {
    await fetch("/api/health");
    $("#conn-dot").classList.add("online");
    $("#conn-text").textContent = "服务在线";
  } catch (e) {
    $("#conn-dot").classList.remove("online");
    $("#conn-text").textContent = "连接断开";
  }
}

/* ---------------- 启动 ---------------- */
window.addEventListener("hashchange", route);
window.addEventListener("DOMContentLoaded", () => {
  ping(); setInterval(ping, 5000);
  loadStats();
  route();
});
