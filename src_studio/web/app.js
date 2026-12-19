/* SRC Studio · 猎迹工作台 前端（原生 JS，无外部依赖） */
(() => {
  'use strict';

  const S = {
    token: null,
    boot: null,
    kb: null,
    cases: [],
    caseId: null,
    caseData: null,
    view: 'overview',
    selectedNode: null,
    railTab: 'trail',
    graphPositions: {},
    playbookTab: 'techniques',
    playbookQuery: '',
    playbookCategory: '',
    selectedTechnique: null,
    selectedBottleneck: null,
    workflowId: null,
    workflowContent: null,
    vulnId: null,
    vulnData: null,
    vulnTab: 'form',
    reportDraft: null,
    reportDirty: false,
    reportPreview: false,
    verifyResult: null,
    scopeCheckResult: null,
    scanDraft: null,
    jobSignature: '',
    pollTimer: null,
    galleryUrls: [],
    shotMeta: null,
    providers: [],
    aiProviderId: null,
    aiMessages: [],
    aiChatLoadedFor: null,
    aiSending: false,
    aiUseContext: true,
    aiDraft: '',
    mode: 'vuln',
    opsKb: null,
    opsData: null,
    opsSelectedIssueId: null,
    opsRiskFilter: { q: '', status: '', priority: '' },
    opsAssetFilter: { q: '', criticality: '', exposure: '' },
    opsPlaybookQuery: '',
    opsPlaybookSelected: null,
  };

  const NODE_TYPES = [
    ['note', '记录'], ['asset', '资产'], ['endpoint', '入口'], ['hypothesis', '假设'],
    ['test', '验证'], ['evidence', '证据'], ['finding', '发现/线索'], ['blocker', '瓶颈'],
  ];
  const NODE_TYPE_LABEL = Object.fromEntries(NODE_TYPES);
  const NODE_STATUSES = [
    ['todo', '待验证'], ['testing', '验证中'], ['confirmed', '已确认'], ['rejected', '已证伪'],
    ['parked', '搁置'], ['info', '信息'],
  ];
  const NODE_STATUS_LABEL = Object.fromEntries(NODE_STATUSES);
  const SEVERITIES = [['', '未定级'], ['critical', '严重'], ['high', '高危'], ['medium', '中危'], ['low', '低危'], ['info', '信息']];
  const SEV_LABEL = Object.fromEntries(SEVERITIES);
  const VULN_STATUSES = ['线索', '验证中', '可提交', '已提交', '放弃'];
  const TEMPLATES = [['standard', '标准七段'], ['edusrc', 'EDUSRC / 补天'], ['osrc', 'OSRC 六章']];
  const TEMPLATE_LABEL = Object.fromEntries(TEMPLATES);
  const PLATFORMS = ['EDUSRC', '补天', 'OSRC', '企业SRC', '其他'];
  const STAGES = [['recon', '子域收集'], ['probe', '存活探测'], ['crawl', '页面爬取'], ['dirmap', '目录扫描'], ['checks', '风险检测'], ['report', '报告']];
  const JOB_STATUS = {
    running: '运行中', cancelling: '取消中', importing: '导入中', done: '完成', failed: '失败', cancelled: '已取消',
    interrupted: '已中断', import_failed: '导入失败',
  };
  const OPS_CHECK_STATUSES = [['todo', '未检查'], ['ok', '正常'], ['issue', '异常'], ['na', '不适用']];
  const OPS_CHECK_LABEL = Object.fromEntries(OPS_CHECK_STATUSES);
  const OPS_ISSUE_STATUSES = ['待评估', '待修复', '修复中', '待验证', '已完成', '已接受风险', '已搁置'];
  const OPS_CLOSED_STATUSES = ['已完成', '已接受风险'];
  const OPS_PRIORITIES = ['P0', 'P1', 'P2', 'P3'];
  const OPS_GATES = [
    ['g1', '范围与资产确认', '受影响资产、环境与边界已确认。'],
    ['g2', '根因与影响明确', '现象、影响范围与根因有事实与证据支撑。'],
    ['g3', '修复目标与验收标准', '目标状态、验收口径与完成定义清晰。'],
    ['g4', '变更步骤完整', '实施步骤可执行，包含前置检查、备份与顺序。'],
    ['g5', '变更影响、窗口与审批', '影响评估、变更窗口、通知与审批已确认。'],
    ['g6', '回滚方案', '失败判定、回滚步骤、回滚验证与责任人明确。'],
    ['g7', '验证/复测结果', '按验证方案复测并记录结果，风险已消除或受控。'],
    ['g8', '长期加固与复盘', '监控、基线与流程固化，复盘行动项有责任人与期限。'],
  ];
  const OPS_ENVS = ['', '生产', '预发', '测试', '开发', '办公', '未知'];
  const OPS_CRITICALITIES = ['', '核心', '重要', '一般', '未分级'];
  const OPS_EXPOSURES = ['', '公网', '内网', '仅登录', '未知'];
  const OPS_BACKUP_STATES = ['', '已启用', '部分', '未启用', '未知'];
  const OPS_MONITOR_STATES = ['', '已启用', '部分', '未启用', '未知'];
  const QA_DEFS = [
    ['q1', '范围', '目标在 scope、授权资产清单与测试时间窗内，依据可追溯。'],
    ['q2', '复现', '能用独立路径复现两次（换会话/浏览器/工具链）。'],
    ['q3', '威胁模型', '说得清谁、什么前置条件、越过哪条信任边界，不是设计如此。'],
    ['q4', '影响', '能用一句话落到具体对象/数据/操作，不夸大。'],
    ['q5', '证据', '最小充分证据完整：请求、响应、步骤、时间、账号、附件。'],
    ['q6', '数据与权限边界', '未触碰真实用户数据、未写入、未提权、未横向（证明即停）。'],
    ['q7', '修复建议', '给出具体可执行的代码/配置修复与回归验证方法。'],
    ['q8', '定级', '等级与影响一致，跨级有理由，没有为了通过率抬高等级。'],
    ['q9', '平台视角', '已核对公告/历史记录；不是已知、重复、无实质影响或平台忽略项。'],
  ];

  // ------------------------------------------------------------------ utilities
  const qs = (sel, root = document) => root.querySelector(sel);
  const qsa = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (value) => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const trunc = (value, n) => { const t = String(value ?? ''); return t.length > n ? t.slice(0, n) + '…' : t; };
  const fmtTime = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  };
  const nowLocal = () => {
    const d = new Date(); const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  const fmtBytes = (n) => {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / 1024 / 1024).toFixed(2)} MB`;
  };
  const baseSevClass = (sev) => `sev sev-${sev || 'none'}`;
  const sevBadge = (sev) => `<span class="${baseSevClass(sev)}">${esc(SEV_LABEL[sev] || sev || '未定级')}</span>`;
  const statusChip = (status) => `<span class="status-chip">${esc(status || '—')}</span>`;
  const jobStatus = (status) => `<span class="status-chip s-${esc(status)}">${esc(JOB_STATUS[status] || status)}</span>`;
  const copyText = async (text) => {
    try { await navigator.clipboard.writeText(String(text)); toast('已复制到剪贴板'); }
    catch (_) {
      const ta = document.createElement('textarea'); ta.value = String(text); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); toast('已复制到剪贴板'); } catch (e) { toast('复制失败，请手动选择文本', 'err'); }
      ta.remove();
    }
  };
  const bytesToB64 = (bytes) => {
    let binary = ''; const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    return btoa(binary);
  };
  const strToB64 = (str) => bytesToB64(new TextEncoder().encode(String(str)));
  const fileToB64 = async (file) => bytesToB64(new Uint8Array(await file.arrayBuffer()));

  const ICONS = {
    overview: '<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
    research: '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M7 6h10M6 7.8l5 8.4M18 7.8l-5 8.4"/>',
    assets: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 2.8 3 15.2 0 18M12 3c-3 2.8-3 15.2 0 18"/>',
    playbook: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21.5z"/><path d="M4 5.5v16M8 7h8M8 11h6"/>',
    workflows: '<path d="M5 4h6v5H5zM13 15h6v5h-6zM13 4h3a3 3 0 0 1 3 3v8M8 9v3a3 3 0 0 0 3 3h2"/>',
    vault: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M8 13h8M8 16h5"/>',
    settings: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v2.4M12 18.8v2.4M2.8 12h2.4M18.8 12h2.4M5.5 5.5l1.7 1.7M16.8 16.8l1.7 1.7M18.5 5.5l-1.7 1.7M7.2 16.8l-1.7 1.7"/>',
    ai: '<path d="M11 3l1.8 5.2L18 10l-5.2 1.8L11 17l-1.8-5.2L4 10l5.2-1.8z"/><path d="M18.5 14.5l.9 2.4 2.4.9-2.4.9-.9 2.4-.9-2.4-2.4-.9 2.4-.9z"/>',
    ops: '<path d="M4 15a8 8 0 1 1 16 0"/><path d="M12 15l4.2-4.2"/><circle cx="12" cy="15" r="1.5"/><path d="M5 19h14"/>',
    wrench: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-2.5z"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.9-4M4 4v5h5M4 13a8 8 0 0 0 14.9 4M20 20v-5h-5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
  };
  const icon = (name, size = 18) => `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;

  // ------------------------------------------------------------------ transport
  async function api(path, options = {}) {
    const init = { method: options.method || 'GET', headers: { 'X-Studio-Token': S.token || '' } };
    if (options.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    let res;
    try { res = await fetch(path, init); } catch (e) { throw new Error('无法连接本地服务，请确认启动终端仍在运行'); }
    if (!res.ok) {
      let msg = `请求失败（${res.status}）`;
      try { const data = await res.json(); if (data && data.error) msg = data.error; } catch (_) { /* ignore */ }
      throw new Error(msg);
    }
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) return res.json();
    return res.text();
  }
  async function fetchBlob(path, options = {}) {
    const init = { method: options.method || 'GET', headers: { 'X-Studio-Token': S.token || '' } };
    if (options.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(options.body); }
    let res;
    try { res = await fetch(path, init); } catch (e) { throw new Error('无法连接本地服务'); }
    if (!res.ok) {
      let msg = `请求失败（${res.status}）`;
      try { const data = await res.json(); if (data && data.error) msg = data.error; } catch (_) { /* ignore */ }
      throw new Error(msg);
    }
    return res;
  }
  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = filename || 'download.bin';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }

  // ------------------------------------------------------------------ feedback
  function toast(message, type = 'ok') {
    const root = qs('#toast-root'); if (!root) return;
    const el = document.createElement('div'); el.className = `toast ${type}`; el.textContent = message;
    root.appendChild(el);
    setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 220); }, 3800);
  }
  const showError = (e) => toast(e && e.message ? e.message : String(e), 'err');

  let modalCloseTimer = null;
  function openModal({ title, body = '', foot = '', wide = false, onMount = null }) {
    const root = qs('#modal-root');
    root.innerHTML = `<div class="modal-backdrop" id="modal-backdrop"><div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head"><h2>${esc(title)}</h2><button class="modal-close" type="button" id="modal-close" aria-label="关闭">×</button></div>
      <div class="modal-body">${body}</div>${foot ? `<div class="modal-foot">${foot}</div>` : ''}</div></div>`;
    const close = () => { clearTimeout(modalCloseTimer); root.innerHTML = ''; document.removeEventListener('keydown', onKey); };
    const onKey = (ev) => { if (ev.key === 'Escape') close(); };
    document.addEventListener('keydown', onKey);
    qs('#modal-close', root).addEventListener('click', close);
    qs('#modal-backdrop', root).addEventListener('mousedown', (ev) => { if (ev.target.id === 'modal-backdrop') close(); });
    if (onMount) onMount(root, close);
    return { root, close };
  }
  function closeModal() { qs('#modal-root').innerHTML = ''; }

  // ------------------------------------------------------------------ markdown
  function inlineMd(text) {
    const codes = [];
    let t = text.replace(/`([^`]+)`/g, (m, c) => { codes.push(`<code>${c}</code>`); return `\u0000${codes.length - 1}\u0000`; });
    t = t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    t = t.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (m, label, href) => {
      const raw = href.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
      if (/^https?:\/\//i.test(raw) || raw.startsWith('#')) return `<a href="${href}" target="_blank" rel="noopener noreferrer">${label}</a>`;
      return `<span class="md-ref">${label}</span>`;
    });
    return t.replace(/\u0000(\d+)\u0000/g, (m, i) => codes[Number(i)] || '');
  }
  function mdToHtml(src) {
    const lines = String(src || '').replace(/\r\n/g, '\n').split('\n');
    const out = []; let i = 0; let para = [];
    const flush = () => { if (para.length) { out.push(`<p>${para.map((l) => inlineMd(esc(l))).join('<br>')}</p>`); para = []; } };
    while (i < lines.length) {
      const line = lines[i];
      if (/^```/.test(line)) {
        flush(); i++; const code = [];
        while (i < lines.length && !/^```/.test(lines[i])) { code.push(lines[i]); i++; }
        i++; out.push(`<pre><code>${esc(code.join('\n'))}</code></pre>`); continue;
      }
      if (!line.trim()) { flush(); i++; continue; }
      let m = line.match(/^(#{1,6})\s+(.*)$/);
      if (m) { flush(); const lvl = m[1].length; out.push(`<h${lvl}>${inlineMd(esc(m[2]))}</h${lvl}>`); i++; continue; }
      if (/^\s*---+\s*$/.test(line)) { flush(); out.push('<hr>'); i++; continue; }
      if (/^>\s?/.test(line)) {
        flush(); const q = [];
        while (i < lines.length && /^>\s?/.test(lines[i])) { q.push(lines[i].replace(/^>\s?/, '')); i++; }
        out.push(`<blockquote>${mdToHtml(q.join('\n'))}</blockquote>`); continue;
      }
      if (line.includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
        flush();
        const parseRow = (l) => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((x) => x.trim());
        const headers = parseRow(line); i += 2; const rows = [];
        while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') { rows.push(parseRow(lines[i])); i++; }
        out.push(`<table><thead><tr>${headers.map((h) => `<th>${inlineMd(esc(h))}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${inlineMd(esc(c))}</td>`).join('')}</tr>`).join('')}</tbody></table>`); continue;
      }
      const ul = line.match(/^\s*[-*+]\s+(.*)$/); const ol = line.match(/^\s*\d+\.\s+(.*)$/);
      if (ul || ol) {
        flush(); const tag = ul ? 'ul' : 'ol'; out.push(`<${tag}>`);
        while (i < lines.length) {
          const u = lines[i].match(/^\s*[-*+]\s+(.*)$/); const o = lines[i].match(/^\s*\d+\.\s+(.*)$/);
          const txt = ul ? (u ? u[1] : null) : (o ? o[1] : null);
          if (txt === null || txt === undefined) break;
          const t = txt.replace(/^\[ \]\s+/, '☐ ').replace(/^\[[xX]\]\s+/, '☑ ');
          out.push(`<li>${inlineMd(esc(t))}</li>`); i++;
        }
        out.push(`</${tag}>`); continue;
      }
      para.push(line); i++;
    }
    flush();
    return out.join('\n');
  }

  // ------------------------------------------------------------------ data loading
  async function loadCase(cid, options = {}) {
    if (!cid) return;
    const [data, ops] = await Promise.all([
      api(`/api/cases/${encodeURIComponent(cid)}`),
      api(`/api/cases/${encodeURIComponent(cid)}/ops`),
    ]);
    S.caseId = cid; S.caseData = data; S.opsData = ops;
    sessionStorage.setItem('studio-case', cid);
    if (S.selectedNode && !data.graph.nodes.some((n) => n.id === S.selectedNode)) S.selectedNode = null;
    if (S.opsSelectedIssueId && !(ops.issues || []).some((i) => i.id === S.opsSelectedIssueId)) S.opsSelectedIssueId = null;
    if (!options.keepUi) { S.scopeCheckResult = null; S.verifyResult = null; S.scanDraft = null; }
    syncCaseList();
  }
  function rerenderPreserveScroll() {
    const viewEl = qs('#view'); const top = viewEl ? viewEl.scrollTop : 0;
    renderShell(); renderView();
    const after = qs('#view'); if (after) after.scrollTop = top;
  }
  function syncCaseList() {
    if (!S.caseData) return;
    const c = S.caseData.case; const st = S.caseData.stats || {};
    const idx = S.cases.findIndex((x) => x.id === c.id);
    const summary = { ...(idx >= 0 ? S.cases[idx] : {}), id: c.id, name: c.name, platform: c.platform, status: c.status, mode: c.mode || 'vuln', scope_file: c.scope_file, window: c.window, qps: c.qps, created_at: c.created_at, updated_at: c.updated_at, stats: { nodes: st.nodes || 0, edges: st.edges || 0, trail: st.trail || 0, vulns: st.vulns || 0, assets: st.assets || 0, runs: st.runs || 0 } };
    if (idx >= 0) S.cases[idx] = summary; else S.cases.unshift(summary);
  }
  async function refreshCase(keepUi = true) {
    if (!S.caseId) return;
    await loadCase(S.caseId, { keepUi });
  }
  async function refreshCaseList() {
    try { const res = await api('/api/cases'); S.cases = res.cases || []; } catch (_) { /* ignore */ }
  }
  async function switchCase(cid) {
    if (!cid || cid === S.caseId) return;
    try {
      S.selectedNode = null; S.vulnId = null; S.vulnData = null; S.reportDraft = null; S.reportDirty = false; S.reportPreview = false;
      S.scanDraft = null; S.scopeCheckResult = null; S.verifyResult = null; S.railTab = 'trail';
      S.aiMessages = []; S.aiChatLoadedFor = null; S.aiSending = false; S.aiDraft = '';
      S.opsSelectedIssueId = null; S.opsRiskFilter = { q: '', status: '', priority: '' }; S.opsAssetFilter = { q: '', criticality: '', exposure: '' }; S.opsPlaybookSelected = null;
      revokeGalleryUrls();
      await loadCase(cid);
      S.mode = (S.caseData && S.caseData.case.mode) || S.mode || 'vuln';
      sessionStorage.setItem('studio-mode', S.mode);
      S.view = normalizeViewForMode(S.view, S.mode);
      if (S.view === 'vault') { S.vulnTab = 'form'; }
      if (S.view === 'ai') await loadAiChat(cid);
      renderShell(); renderView();
      if (S.view === 'assets') ensurePolling();
    } catch (e) { showError(e); }
  }
  async function refreshAll() {
    try {
      await refreshCaseList();
      const boot = await api('/api/bootstrap'); S.boot = boot; S.workflows = boot.workflows || S.workflows;
      if (Array.isArray(boot.ai_providers)) { S.providers = boot.ai_providers; ensureAiProviderSelection(); }
      try { S.opsKb = await api('/api/ops/knowledge'); } catch (_) { /* keep previous */ }
      if (S.caseId) await loadCase(S.caseId, { keepUi: true });
      if (S.view === 'workflows' && !S.workflowId && S.workflows.length) await loadWorkflow(S.workflows[0].id, true);
      renderShell(); renderView();
      ensurePolling();
    } catch (e) { showError(e); }
  }

  // ------------------------------------------------------------------ init
  async function init() {
    try {
      const params = new URLSearchParams(location.search);
      const qToken = params.get('token');
      if (qToken) { S.token = qToken; sessionStorage.setItem('studio-token', qToken); history.replaceState(null, '', location.pathname); }
      else S.token = sessionStorage.getItem('studio-token');
      if (!S.token) throw new Error('缺少会话 token：请从启动终端打印的地址打开工作台。');
      S.boot = await api('/api/bootstrap');
      S.cases = S.boot.cases || []; S.workflows = S.boot.workflows || [];
      S.providers = S.boot.ai_providers || [];
      const storedProvider = sessionStorage.getItem('studio-ai-provider');
      S.aiProviderId = storedProvider && S.providers.some((p) => p.id === storedProvider) ? storedProvider : (S.providers[0] ? S.providers[0].id : null);
      S.kb = await api('/api/knowledge');
      try { S.opsKb = await api('/api/ops/knowledge'); } catch (_) { S.opsKb = { domains: [] }; }
      let cid = sessionStorage.getItem('studio-case');
      if (!S.cases.some((c) => c.id === cid)) cid = S.cases.length ? S.cases[0].id : null;
      if (cid) await loadCase(cid);
      S.mode = (S.caseData && S.caseData.case && S.caseData.case.mode) || sessionStorage.getItem('studio-mode') || 'vuln';
      if (!['vuln', 'ops'].includes(S.mode)) S.mode = 'vuln';
      sessionStorage.setItem('studio-mode', S.mode);
      let desired = sessionStorage.getItem('studio-view') || (S.mode === 'ops' ? 'ops' : 'overview');
      const ALL_VIEWS = ['overview', 'research', 'ai', 'assets', 'playbook', 'workflows', 'vault', 'settings', 'ops', 'ops_assets', 'ops_risks', 'ops_playbook'];
      if (!ALL_VIEWS.includes(desired)) desired = S.mode === 'ops' ? 'ops' : 'overview';
      S.view = normalizeViewForMode(desired, S.mode);
      if (S.view === 'ai' && S.caseId) await loadAiChat(S.caseId);
      if (S.view === 'research') {
        const sn = sessionStorage.getItem('studio-node');
        S.selectedNode = sn && S.caseData && S.caseData.graph.nodes.some((n) => n.id === sn) ? sn : null;
        S.railTab = S.selectedNode ? 'node' : 'trail';
      }
      if (S.view === 'playbook') {
        const tab = sessionStorage.getItem('studio-pb-tab'); if (['techniques', 'bottlenecks', 'queries'].includes(tab)) S.playbookTab = tab;
      }
      if (S.view === 'workflows') {
        const wid = sessionStorage.getItem('studio-workflow');
        S.workflowId = S.workflows.some((w) => w.id === wid) ? wid : (S.workflows[0] ? S.workflows[0].id : null);
        if (S.workflowId) await loadWorkflow(S.workflowId, true);
      }
      qs('#boot-screen').classList.add('hidden'); qs('#shell').classList.remove('hidden');
      renderShell(); renderView();
      if (S.view === 'assets') ensurePolling();
    } catch (e) { showBootError(e); }
  }
  function showBootError(e) {
    qs('#boot-text').textContent = e && e.message ? e.message : String(e);
    qs('#boot-screen').classList.add('error');
  }

  // ------------------------------------------------------------------ shell / nav
  const NAV_VULN = [
    ['overview', '总览', 'overview', ''],
    ['research', '研究台', 'research', 'nodes'],
    ['ai', 'AI 助手', 'ai', ''],
    ['assets', '资产与侦察', 'assets', 'assets'],
    ['playbook', '手法库', 'playbook', 'kb'],
    ['workflows', '工作流', 'workflows', 'workflows'],
    ['vault', '漏洞仓', 'vault', 'vulns'],
    ['settings', '设置', 'settings', ''],
  ];
  const NAV_OPS = [
    ['ops', '运维总览', 'ops', ''],
    ['ops_assets', '资产与巡检', 'assets', 'ops_assets'],
    ['ops_risks', '风险与修复', 'wrench', 'ops_risks'],
    ['research', '研究台', 'research', 'nodes'],
    ['ai', 'AI 助手', 'ai', ''],
    ['ops_playbook', '运维知识库', 'playbook', 'ops_playbook'],
    ['workflows', '工作流', 'workflows', 'workflows'],
    ['settings', '设置', 'settings', ''],
  ];
  const MODE_LABEL = { vuln: '漏洞版', ops: '运维版' };
  const ALL_VIEWS = ['overview', 'research', 'ai', 'assets', 'playbook', 'workflows', 'vault', 'settings', 'ops', 'ops_assets', 'ops_risks', 'ops_playbook'];
  const VIEW_ROLE = { overview: 'overview', ops: 'overview', assets: 'assets', ops_assets: 'assets', vault: 'vault', ops_risks: 'risks', playbook: 'playbook', ops_playbook: 'playbook' };
  const ROLE_VIEW = { vuln: { overview: 'overview', assets: 'assets', risks: 'vault', playbook: 'playbook' }, ops: { overview: 'ops', assets: 'ops_assets', risks: 'ops_risks', playbook: 'ops_playbook' } };
  function navItems() { return S.mode === 'ops' ? NAV_OPS : NAV_VULN; }
  function normalizeViewForMode(view, mode) {
    if (!ALL_VIEWS.includes(view)) return mode === 'ops' ? 'ops' : 'overview';
    const role = VIEW_ROLE[view];
    if (!role) return view;
    return (ROLE_VIEW[mode] && ROLE_VIEW[mode][role]) || view;
  }
  function viewMeta() {
    const c = S.caseData && S.caseData.case;
    const map = {
      overview: ['总览', c ? `${c.name} · ${c.platform || '未填平台'} · 研究过程、证据与交付一屏掌握` : '从定界开始，把每一次判断变成可复用的证据与图谱'],
      research: ['研究台', '边做边记，按“资产 → 入口 → 假设 → 验证 → 证据 → 发现”画出你的思考链路'],
      ai: ['AI 助手', S.mode === 'ops' ? '运维版上下文：资产覆盖、巡检缺口、整改闭环与修复完整性；回复可一键记入研究台' : '使用你配置的 OpenAI 兼容模型做研究副驾：带项目上下文，结论可一键记入研究台'],
      assets: ['资产与侦察', '范围校验、AutoSRC 流水线、运行导入与资产台账'],
      ops: ['运维总览', '全面覆盖 × 深度检查 × 整改闭环：资产台账、36 项基线巡检与整改完整度一屏掌握'],
      ops_assets: ['资产与巡检', '资产台账 + 运维字段（负责人/关键度/环境/备份/监控）+ 12 域 36 项基线巡检'],
      ops_risks: ['风险与修复', '整改项台账：问题与证据、完整修复方案、8 个闭环门、验证与回滚，导出整改单 Markdown'],
      ops_playbook: ['运维知识库', S.opsKb ? `${(S.opsKb.domains || []).length} 个运维域 · ${(S.opsKb.domains || []).reduce((n, d) => n + (d.checks || []).length, 0)} 项基线检查 · 深查与完整修复` : '12 个运维域：深度检查、证据与完整修复方案'],
      playbook: ['手法库', `${S.kb ? (S.kb.techniques || []).length : 0} 张手法卡 · ${S.kb ? (S.kb.bottlenecks || []).length : 0} 张瓶颈卡 · ${S.kb ? (S.kb.queries || []).length : 0} 条搜索语法`],
      workflows: ['工作流', '从授权定界到报告交付的完整 Markdown 作战手册，随工作台离线可读'],
      vault: ['漏洞仓', S.vulnId ? '结构化字段 → 报告正文 → txt 附件 → 原始截图 → 9 问门 → zip' : '每个漏洞固定为：一份报告 + txt 附件 + 原始图片文件夹'],
      settings: ['设置', '本地数据目录、OpenAI 兼容大模型接入与安全边界'],
    };
    return map[S.view] || ['SRC Studio', ''];
  }
  function navBadge(key) {
    if (!S.caseData) return '';
    const st = S.caseData.stats || {};
    if (key === 'nodes') return st.nodes ? String(st.nodes) : '';
    if (key === 'assets') return st.assets ? String(st.assets) : '';
    if (key === 'vulns') return st.vulns ? String(st.vulns) : '';
    if (key === 'runs') return st.runs ? String(st.runs) : '';
    if (key === 'kb') return S.kb ? String((S.kb.techniques || []).length) : '';
    if (key === 'workflows') return S.workflows ? String(S.workflows.length) : '';
    if (key === 'ops_assets') return S.caseData ? String((S.caseData.assets || []).length || '') : '';
    if (key === 'ops_risks') return S.opsData && S.opsData.summary && S.opsData.summary.open_issues ? String(S.opsData.summary.open_issues) : '';
    if (key === 'ops_playbook') return S.opsKb && S.opsKb.domains ? String(S.opsKb.domains.length) : '';
    return '';
  }
  function renderShell() {
    const nav = qs('#nav');
    nav.innerHTML = navItems().map(([view, label, ico, badgeKey]) => `<button class="nav-item ${S.view === view ? 'active' : ''}" type="button" data-nav="${view}">${icon(ico)}<span class="nav-label">${esc(label)}</span>${badgeKey && navBadge(badgeKey) ? `<span class="nav-badge">${esc(navBadge(badgeKey))}</span>` : ''}</button>`).join('');
    qsa('[data-nav]', nav).forEach((btn) => btn.addEventListener('click', () => navigate(btn.dataset.nav)));
    const ms = qs('#mode-switch');
    if (ms) {
      ms.innerHTML = [['vuln', '漏洞版'], ['ops', '运维版']].map(([m, l]) => `<button type="button" role="tab" class="mode-btn ${S.mode === m ? 'active' : ''}" data-mode="${m}" aria-selected="${S.mode === m}" title="${m === 'ops' ? '运维版：全面覆盖、深度检查、整改闭环' : '漏洞版：证据、最小证明与危害定级'}">${l}</button>`).join('');
      qsa('[data-mode]', ms).forEach((btn) => btn.addEventListener('click', () => setMode(btn.dataset.mode)));
    }
    const mh = qs('#mode-hint'); if (mh) mh.textContent = S.mode === 'ops' ? '全面覆盖 · 深度检查 · 整改闭环' : '证据 · 危害 · 最小证明';
    const sw = qs('#case-switcher');
    sw.innerHTML = S.cases.length
      ? S.cases.map((c) => `<option value="${esc(c.id)}" ${c.id === S.caseId ? 'selected' : ''}>${esc(trunc(c.name, 20))}</option>`).join('')
      : '<option value="">尚无项目</option>';
    sw.disabled = S.cases.length === 0;
    sw.onchange = () => switchCase(sw.value);
    qs('#btn-new-case').onclick = openNewCaseModal;
    qs('#version-line').textContent = `v${S.boot.version} · ${S.kb ? (S.kb.techniques || []).length : 0} 张手法卡 · 本地数据`;
    const [title, sub] = viewMeta();
    qs('#page-title').textContent = title; qs('#page-sub').textContent = sub;
    const actions = qs('#top-actions');
    let extra = '';
    if (S.view === 'vault' && S.caseId && !S.vulnId) extra = `<button class="btn btn-primary btn-sm" type="button" id="top-new-vuln">＋ 新建漏洞</button>`;
    if (S.view === 'overview' && !S.caseId) extra = `<button class="btn btn-primary btn-sm" type="button" id="top-new-case">＋ 新建项目</button>`;
    actions.innerHTML = `${extra}<button class="btn btn-ghost btn-icon" type="button" id="top-refresh" title="刷新数据" aria-label="刷新数据">${icon('refresh', 17)}</button>`;
    qs('#top-refresh').onclick = refreshAll;
    const nb = qs('#top-new-vuln'); if (nb) nb.onclick = openNewVulnModal;
    const nc = qs('#top-new-case'); if (nc) nc.onclick = openNewCaseModal;
  }

  async function setMode(mode) {
    if (!['vuln', 'ops'].includes(mode) || mode === S.mode) return;
    try {
      if (S.caseId) {
        await api(`/api/cases/${encodeURIComponent(S.caseId)}`, { method: 'PATCH', body: { mode } });
        if (S.caseData && S.caseData.case) S.caseData.case.mode = mode;
        syncCaseList();
      }
      S.mode = mode; sessionStorage.setItem('studio-mode', mode);
      S.view = normalizeViewForMode(S.view, mode); sessionStorage.setItem('studio-view', S.view);
      renderShell(); renderView();
      const el = qs('#view'); if (el) el.scrollTop = 0;
      toast(`已切换到${MODE_LABEL[mode]}`);
    } catch (e) { showError(e); }
  }

  async function navigate(view) {
    if (!ALL_VIEWS.includes(view)) return;
    if (S.view === 'vault' && view !== 'vault') { revokeGalleryUrls(); }
    if (view === 'vault' && S.view !== 'vault') { /* 进入漏洞仓默认看列表 */ }
    if (view === 'vault' && S.view === 'vault') { S.vulnId = null; S.vulnData = null; }
    if (view !== 'vault') { S.vulnId = null; S.vulnData = null; S.reportDraft = null; S.reportDirty = false; S.reportPreview = false; }
    if (view !== 'research') { /* keep selected node id for back navigation but state rail resets later */ }
    S.view = view; sessionStorage.setItem('studio-view', view);
    try {
      if (S.caseId && ['overview', 'research', 'ai', 'assets', 'vault', 'ops', 'ops_assets', 'ops_risks', 'ops_playbook'].includes(view)) {
        await loadCase(S.caseId, { keepUi: true });
        if (view === 'research') {
          if (S.selectedNode && !S.caseData.graph.nodes.some((n) => n.id === S.selectedNode)) S.selectedNode = null;
          S.railTab = S.selectedNode ? 'node' : 'trail';
        }
        if (view === 'ai' && S.aiChatLoadedFor !== S.caseId) await loadAiChat(S.caseId);
      }
      if (view === 'ai' || view === 'settings') await loadProviders(true);
      if (view === 'workflows') {
        if (S.workflows.length) {
          if (!S.workflowId || !S.workflows.some((w) => w.id === S.workflowId)) S.workflowId = S.workflows[0].id;
          if (S.workflowContent === null) await loadWorkflow(S.workflowId, true);
        }
      }
    } catch (e) { showError(e); }
    renderShell(); renderView();
    const viewEl = qs('#view'); if (viewEl) viewEl.scrollTop = 0;
    if (view === 'assets') ensurePolling();
  }

  function renderView() {
    const el = qs('#view');
    const renderers = {
      overview: renderOverview, research: renderResearch, ai: renderAi, assets: renderAssets, playbook: renderPlaybook,
      workflows: renderWorkflows, vault: renderVault, settings: renderSettings,
      ops: renderOpsOverview, ops_assets: renderOpsAssets, ops_risks: renderOpsRisks, ops_playbook: renderOpsPlaybook,
    };
    el.innerHTML = (renderers[S.view] || renderOverview)();
    bindViewEvents();
  }

  // ------------------------------------------------------------------ common html bits
  function trailItemHtml(entry, full = false) {
    const kindLabels = { 'note': '记录', 'node.created': '节点', 'node.updated': '更新', 'edge.created': '连线', 'scan.started': '扫描', 'run.imported': '导入', 'vuln.created': '漏洞', 'vuln.updated': '漏洞', 'report.updated': '报告', 'report.generated': '报告', 'screenshot.added': '原图', 'attachment.added': '附件', 'asset.added': '资产', 'case.created': '项目', 'case.updated': '项目' };
    const detail = full ? (entry.detail || '') : (entry.detail || '');
    return `<div class="trail-item" data-kind="${esc(entry.kind || '')}"><span class="trail-dot"></span><div class="trail-body">
      <div class="trail-title">${esc(entry.title || '')}</div>
      <div class="trail-meta"><span>${esc(fmtTime(entry.ts))}</span><span>${esc(kindLabels[entry.kind] || entry.kind || '记录')}</span></div>
      ${detail ? `<div class="trail-detail" ${full ? 'style="display:block;-webkit-line-clamp:unset"' : ''}>${esc(detail)}</div>` : ''}
    </div></div>`;
  }
  function emptyState(title, desc, buttonHtml = '') {
    return `<div class="empty-state"><div class="e-icon">${icon('research', 36)}</div><h3>${esc(title)}</h3><p>${esc(desc)}</p>${buttonHtml}</div>`;
  }
  function noCaseState(title, desc) {
    return `<div class="card">${emptyState(title, desc, `<button class="btn btn-primary" type="button" data-action="new-case">＋ 新建项目</button>`)}</div>`;
  }

  // ------------------------------------------------------------------ overview
  function renderOverview() {
    if (!S.caseData) return renderWelcome();
    const c = S.caseData.case, st = S.caseData.stats || {}, scope = S.caseData.scope || {};
    const trail = (S.caseData.trail || []).slice().reverse();
    const vulns = S.caseData.vulns || [];
    const nodes = S.caseData.graph.nodes || [];
    const hyps = nodes.filter((n) => n.type === 'hypothesis');
    const leads = nodes.filter((n) => n.type === 'finding' && n.status === 'todo' && !n.vuln_id);
    const pendingVulns = vulns.filter((v) => !v.qa_passed || !v.image_count || !v.attachment_count);
    const steps = [];
    if (!scope.exists || !scope.count) steps.push(['先定界', '范围文件缺失或为空：在工作区 config/scope.yaml 写入已授权资产与排除项，再回到“资产与侦察”做 Scope Check。']);
    if (!st.runs && !st.assets) steps.push(['先测绘', '在“资产与侦察”干跑校验目标，再运行 AutoSRC 的侦察、探测与爬取；或先手工登记一个已确认归属的资产。']);
    if (!hyps.length) steps.push(['写第一个假设', '打开“手法库”，搜索指纹或方向，点“加入研究台”，形成可证伪的 hypothesis 节点。']);
    if (leads.length) steps.push(['逐条人工验证', `有 ${leads.length} 条 AutoSRC 规则线索仍是待验证状态；规则命中不是结论，按最小证明验证并记录 F/I/H。`]);
    if (!vulns.length && st.nodes > 1) steps.push(['建第一个漏洞包', '把验证成立的一条结论建成漏洞包，填写结构化信息，上传 txt 附件与原始截图，再过 9 问门。']);
    if (pendingVulns.length) steps.push(['完善漏洞包', `有 ${pendingVulns.length} 个漏洞包缺少附件/原图或未通过 9 问自检；打开漏洞仓继续补证据或把结论降级为线索。`]);
    steps.push(['随时留痕', '每次阶段切换或 15 分钟没有新事实，就在右侧“快速记录”写一条；卡住时写 blocker 节点并查“瓶颈手册”。']);
    const top = steps.slice(0, 4);
    const scopeChips = [
      scope.exists ? `<span class="chip accent">${scope.count} 条允许规则</span>` : '<span class="chip red">范围文件不可用</span>',
      `<span class="chip">QPS ${esc(c.qps)}</span>`,
      c.window ? `<span class="chip">时间窗 ${esc(trunc(c.window, 30))}</span>` : '<span class="chip amber">未填时间窗</span>',
    ].join('');
    const scopeDomains = (scope.domains || []).slice(0, 18);
    return `
      <div class="hero">
        <div class="hero-kicker">ENGAGEMENT · ${esc(c.platform || 'SRC')}</div>
        <div class="hero-meta">${statusChip(c.status === 'active' ? '进行中' : c.status === 'done' ? '已完成' : '已暂停')}<span class="chip">更新于 ${esc(fmtTime(c.updated_at))}</span>${(c.tags || []).map((t) => `<span class="chip blue">${esc(t)}</span>`).join('')}</div>
        <h2>${esc(c.name)}</h2>
        <p>${esc(c.scope_note || '先定界，再建模；先假设，再最小验证；先固化事实，再写报告。所有判断和证据都留在本机。')}</p>
        <div class="hero-actions">
          <button class="btn btn-primary" type="button" data-go="research">打开研究台</button>
          <button class="btn" type="button" data-go="assets">资产与侦察</button>
          <button class="btn btn-ghost" type="button" data-go="ai">问 AI 助手</button>
          <button class="btn btn-ghost" type="button" data-go="playbook">查手法卡</button>
        </div>
      </div>
      <div class="stat-grid">
        <div class="stat-card"><div class="num accent">${st.nodes || 0}</div><div class="label">研究节点</div></div>
        <div class="stat-card"><div class="num">${st.assets || 0}</div><div class="label">资产</div></div>
        <div class="stat-card"><div class="num">${st.runs || 0}</div><div class="label">流水线运行</div></div>
        <div class="stat-card"><div class="num">${st.vulns || 0}</div><div class="label">漏洞包</div></div>
        <div class="stat-card"><div class="num">${st.trail || 0}</div><div class="label">轨迹记录</div></div>
      </div>
      <div class="overview-grid">
        <div class="stack">
          <div class="card">
            <div class="card-title">授权与边界 <span class="subtle">工作台只读范围文件，不会自动扩域</span></div>
            <dl class="kv">
              <dt>范围文件</dt><dd><code class="mono">${esc(scope.file || c.scope_file || '—')}</code></dd>
              <dt>测试时间窗</dt><dd>${c.window ? esc(c.window) : '<span class="warn-text">未填写：不能确认时间窗就不要动目标</span>'}</dd>
              <dt>账号与前置</dt><dd>${c.accounts ? esc(c.accounts) : '<span class="faint">未填写（越权类需准备两个自控账号）</span>'}</dd>
              <dt>范围摘要</dt><dd>${scope.exists ? `${scope.count} 条允许规则（域名 ${scope.domains.length} / IP ${scope.ips.length} / CIDR ${scope.cidrs.length}），排除 ${scope.exclude.length} 项` : `<span class="danger-text">${esc(scope.error || '范围文件不可用')}</span>`}</dd>
            </dl>
            <div class="scope-pills">${scopeChips}</div>
            ${scopeDomains.length ? `<div class="scope-domains">${scopeDomains.map((d) => `<span class="chip">${esc(d)}</span>`).join('')}${scope.domains.length > 18 ? `<span class="chip">+${scope.domains.length - 18}</span>` : ''}</div>` : ''}
          </div>
          <div class="card">
            <div class="card-title">下一步建议 <span class="subtle">按当前进度动态生成</span></div>
            <div class="next-list">${top.map(([title, desc], i) => `<div class="next-item"><span class="next-num">${i + 1}</span><div><strong>${esc(title)}</strong><p>${esc(desc)}</p></div></div>`).join('')}</div>
          </div>
          <div class="card">
            <div class="card-title">最近漏洞包 <span class="subtle">${vulns.length} 个</span></div>
            ${vulns.length ? `<div class="next-list">${vulns.slice(0, 4).map((v) => `<div class="next-item" style="cursor:pointer" data-open-vuln="${esc(v.id)}"><span class="next-num">${v.qa_passed ? '✓' : '…'}</span><div><strong>${esc(v.title)}</strong><p>${esc(SEV_LABEL[v.severity] || '未定级')} · ${esc(v.status)} · 附件 ${v.attachment_count} · 原图 ${v.image_count}</p></div></div>`).join('')}</div>` : `<p class="muted small" style="margin:0">还没有漏洞包。验证成立后再建；规则线索不会自动变成漏洞结论。</p>`}
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-title">快速记录 <span class="subtle">写入轨迹并生成节点</span></div>
            <div class="quick-note">
              <input class="input" id="ov-note-title" placeholder="一句观察 / 假设 / 下一步…" autocomplete="off">
              <div class="flex">
                <select class="input input-sm" id="ov-note-type" style="width:150px">${NODE_TYPES.filter(([t]) => t !== 'asset').map(([t, l]) => `<option value="${t}">${esc(l)}</option>`).join('')}</select>
                <span class="faint small">Enter 快速提交</span>
              </div>
              <textarea class="input" id="ov-note-detail" rows="3" placeholder="可选：写下事实、证伪条件或停止原因…"></textarea>
              <button class="btn btn-primary" type="button" id="ov-note-save">记录并上图</button>
            </div>
          </div>
          <div class="card">
            <div class="card-title">最近轨迹 <span class="subtle">本机追加，不可变</span></div>
            ${trail.length ? `<div class="trail-list">${trail.slice(0, 8).map((e) => trailItemHtml(e)).join('')}</div>` : '<p class="muted small" style="margin:0">还没有轨迹记录。</p>'}
            <div class="mt-12"><button class="btn btn-ghost btn-sm" type="button" data-go="research">在研究中查看全部</button></div>
          </div>
        </div>
      </div>`;
  }
  function renderWelcome() {
    const kb = S.kb || {};
    return `
      <div class="hero">
        <div class="hero-kicker">SRC STUDIO · 猎迹</div>
        <h2>把每一次判断，变成可复用的证据与图谱。</h2>
        <p>本地优先的 SRC 研究工作台：随时记录观察、画出攻击面与验证链路，把手法卡、瓶颈手册、AutoSRC 结果、txt 附件和原始截图收拢到同一个项目里。</p>
        <div class="hero-actions">
          <button class="btn btn-primary btn-lg" type="button" data-action="new-case">＋ 新建第一个项目</button>
          <button class="btn btn-lg" type="button" data-go="workflows">先读总流程</button>
          <button class="btn btn-ghost btn-lg" type="button" data-go="playbook">浏览手法库</button>
        </div>
      </div>
      <div class="overview-grid">
        <div class="stack">
          <div class="card">
            <div class="card-title">三步建立你的作战地图</div>
            <div class="help-steps">
              <div class="help-step"><div><strong>新建项目并定界</strong><p>填写平台、授权范围文件、时间窗、QPS 与账号前置。范围文件继续由你手工维护，工作台只读校验。</p></div></div>
              <div class="help-step"><div><strong>收集资产、记录假设</strong><p>运行 AutoSRC 侦察并把存活/线索导入图谱；在手法库检索 ${kb.techniques ? kb.techniques.length : 0} 张手法卡，一键生成待验证假设。</p></div></div>
              <div class="help-step"><div><strong>最小验证、固化证据</strong><p>每个漏洞固定为一份报告 + attachments/*.txt + images/*。截图只接受原始 PNG/JPEG，按字节入库并校验 SHA-256。</p></div></div>
            </div>
          </div>
          <div class="card">
            <div class="card-title">产品边界 <span class="subtle">与工作区规则一致</span></div>
            <div class="policy-box">工作台不内置自动利用、爆破、撞库、WAF 绕过或拖库能力；AutoSRC 的扫描仍走 <code>scope.yaml</code> 硬闸门与限速。自动化结果只作为线索节点，确认与定级由你完成。</div>
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-title">已内置的方法资产</div>
            <dl class="kv">
              <dt>手法卡</dt><dd>${kb.techniques ? kb.techniques.length : 0} 张（常见位置 / 最小证明 / 停止条件 / 瓶颈搜索）</dd>
              <dt>瓶颈卡</dt><dd>${kb.bottlenecks ? kb.bottlenecks.length : 0} 张（按症状给出搜索与下一步）</dd>
              <dt>搜索语法</dt><dd>${kb.queries ? kb.queries.length : 0} 条（crt.sh / 测绘 / 搜索 / 代码托管）</dd>
              <dt>工作流</dt><dd>${(S.workflows || []).length} 篇 Markdown 作战手册</dd>
              <dt>来源</dt><dd>${(kb.sources || []).slice(0, 4).map((s) => `<span class="chip">${esc(s.id)}</span>`).join(' ')}</dd>
            </dl>
          </div>
          <div class="card">
            <div class="card-title">证据规则</div>
            <div class="next-list">
              <div class="next-item"><span class="next-num">F</span><div><strong>只记录实际发生的事实</strong><p>请求、响应、时间、账号；工具输出不等于证据。</p></div></div>
              <div class="next-item"><span class="next-num">I</span><div><strong>推断必须有 F 支撑</strong><p>缺什么就保留 【待补充…】，生成器不编造。</p></div></div>
              <div class="next-item"><span class="next-num">H</span><div><strong>假设只放在下一步计划</strong><p>不要用完成态动词把猜测写成结论。</p></div></div>
            </div>
          </div>
        </div>
      </div>`;
  }

  function openNewCaseModal() {
    const scopeDatalist = (S.boot.scope_files || []).map((f) => `<option value="${esc(f)}"></option>`).join('');
    const body = `<form id="new-case-form" autocomplete="off">
      <div class="form-grid">
        <div class="field span-2"><label>项目名称 *</label><input class="input" id="nc-name" placeholder="例如：某单位 SRC 授权研究" maxlength="120"></div>
        <div class="field"><label>平台</label><select class="input" id="nc-platform">${PLATFORMS.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join('')}</select></div>
        <div class="field"><label>功能模式</label><select class="input" id="nc-mode"><option value="vuln" ${S.mode === 'vuln' ? 'selected' : ''}>漏洞版（证据 · 危害 · 最小证明）</option><option value="ops" ${S.mode === 'ops' ? 'selected' : ''}>运维版（全面 · 深度 · 整改闭环）</option></select></div>
        <div class="field"><label>范围文件（工作区相对路径）</label><input class="input" id="nc-scope" list="nc-scope-list" value="config/scope.yaml" placeholder="config/scope.yaml"><datalist id="nc-scope-list">${scopeDatalist}</datalist></div>
        <div class="field"><label>测试时间窗</label><input class="input" id="nc-window" placeholder="例如：2026-12-19 10:00 ~ 2026-12-25 18:00"></div>
        <div class="field"><label>默认 QPS（1–50）</label><input class="input" id="nc-qps" type="number" min="1" max="50" step="1" value="5"></div>
        <div class="field span-2"><label>授权依据 / 归属说明</label><textarea class="input" id="nc-scope-note" rows="3" placeholder="授权来源、资产归属证据、已知排除项、需要报备的测试…"></textarea></div>
        <div class="field span-2"><label>账号与前置条件</label><input class="input" id="nc-accounts" placeholder="例如：两个自控账号 A/B；无账号，仅匿名面"></div>
        <div class="field span-2"><label>标签</label><input class="input" id="nc-tags" placeholder="以空格或逗号分隔，例如 EDUSRC 2026Q4"></div>
      </div>
    </form>`;
    const foot = `<button class="btn btn-ghost" type="button" id="nc-cancel">取消</button><button class="btn btn-primary" type="button" id="nc-create">创建项目</button>`;
    openModal({ title: '新建项目', body, foot, onMount: (root, close) => {
      qs('#nc-cancel', root).onclick = close;
      qs('#nc-create', root).onclick = async () => {
        const name = qs('#nc-name', root).value.trim();
        if (!name) { toast('请填写项目名称', 'err'); return; }
        const btn = qs('#nc-create', root); btn.disabled = true; btn.textContent = '创建中…';
        try {
          const payload = {
            name, platform: qs('#nc-platform', root).value, mode: qs('#nc-mode', root).value || 'vuln',
            scope_file: qs('#nc-scope', root).value.trim() || 'config/scope.yaml',
            window: qs('#nc-window', root).value.trim(), qps: Number(qs('#nc-qps', root).value || 5),
            scope_note: qs('#nc-scope-note', root).value.trim(), accounts: qs('#nc-accounts', root).value.trim(), tags: qs('#nc-tags', root).value.trim(),
          };
          const created = await api('/api/cases', { method: 'POST', body: payload });
          close();
          S.boot = await api('/api/bootstrap'); S.cases = S.boot.cases || [];
          await loadCase(created.id);
          S.mode = created.mode || 'vuln'; sessionStorage.setItem('studio-mode', S.mode);
          S.view = S.mode === 'ops' ? 'ops' : 'overview'; sessionStorage.setItem('studio-view', S.view);
          S.selectedNode = null; S.vulnId = null; S.vulnData = null; S.scanDraft = null;
          renderShell(); renderView(); toast('项目已创建，先核对范围与时间窗');
        } catch (e) { btn.disabled = false; btn.textContent = '创建项目'; showError(e); }
      };
    } });
  }

  // ------------------------------------------------------------------ research graph
  function positionsFromGraph() {
    const pos = {};
    (S.caseData.graph.nodes || []).forEach((n) => { pos[n.id] = { x: Number(n.x || 0), y: Number(n.y || 0) }; });
    S.graphPositions = pos;
    return pos;
  }
  function edgePathData(a, b) {
    const x1 = a.x + 98, y1 = a.y + 30, x2 = b.x + 98, y2 = b.y + 30;
    const dx = Math.max(50, Math.abs(x2 - x1) * 0.45);
    const c1x = x2 >= x1 ? x1 + dx : x1 - dx;
    const c2x = x2 >= x1 ? x2 - dx : x2 + dx;
    return { d: `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`, lx: (x1 + x2) / 2, ly: (y1 + y2) / 2 - 7 };
  }
  function graphEdgesSvg(edges, pos) {
    const defs = `<defs><marker id="arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(126,160,190,.72)"></path></marker></defs>`;
    const items = edges.map((e) => {
      const a = pos[e.from], b = pos[e.to]; if (!a || !b) return '';
      const p = edgePathData(a, b);
      return `<g data-edge-group="${esc(e.id)}"><path d="${p.d}" marker-end="url(#arrow)"></path><text x="${p.lx}" y="${p.ly}">${esc(trunc(e.label || '', 22))}</text></g>`;
    }).join('');
    return defs + items;
  }
  function updateEdgePaths() {
    const svg = qs('#graph-edges'); if (!svg || !S.caseData) return;
    (S.caseData.graph.edges || []).forEach((e) => {
      const g = svg.querySelector(`[data-edge-group="${(window.CSS && CSS.escape) ? CSS.escape(e.id) : e.id}"]`);
      const a = S.graphPositions[e.from], b = S.graphPositions[e.to]; if (!g || !a || !b) return;
      const p = edgePathData(a, b); const path = g.querySelector('path'); const text = g.querySelector('text');
      if (path) path.setAttribute('d', p.d); if (text) { text.setAttribute('x', p.lx); text.setAttribute('y', p.ly); }
    });
  }
  function renderResearch() {
    if (!S.caseId) return noCaseState('还没有项目', '先新建项目并填写授权范围，再开始记录研究节点。');
    const g = S.caseData.graph; const nodes = g.nodes || []; const edges = g.edges || [];
    const pos = positionsFromGraph();
    const maxX = Math.max(1800, ...nodes.map((n) => Number(n.x || 0) + 420));
    const maxY = Math.max(1000, ...nodes.map((n) => Number(n.y || 0) + 320));
    const nodesHtml = nodes.map((n) => {
      const p = pos[n.id] || { x: 0, y: 0 };
      const type = n.type || 'note'; const status = n.status || 'todo';
      return `<button type="button" class="gnode type-${esc(type)} ${S.selectedNode === n.id ? 'selected' : ''}" data-node-id="${esc(n.id)}" style="left:${p.x}px;top:${p.y}px" title="${esc(n.title || '')}">
        <span class="gnode-status s-${esc(status)}"></span>
        <span class="gnode-top"><span class="gnode-kind">${esc(NODE_TYPE_LABEL[type] || type)}</span></span>
        <span class="gnode-title">${esc(n.title || '未命名节点')}</span>
      </button>`;
    }).join('');
    const legend = [['asset', '资产'], ['endpoint', '入口'], ['hypothesis', '假设'], ['test', '验证'], ['evidence', '证据'], ['finding', '线索/发现'], ['blocker', '瓶颈']].map(([t, l]) => `<span class="legend-item"><span class="legend-dot" style="background:${({ asset: 'var(--accent)', endpoint: 'var(--blue)', hypothesis: 'var(--amber)', test: 'var(--violet)', evidence: 'var(--green)', finding: '#ff9d9d', blocker: '#ff9e6b' })[t]}"></span>${l}</span>`).join('');
    return `
      <div class="research-toolbar">
        <div class="quick-capture">
          <input id="quick-title" placeholder="随时记下一句观察、假设或下一步…" autocomplete="off" aria-label="快速记录内容">
          <select id="quick-type" aria-label="节点类型">${NODE_TYPES.map(([t, l]) => `<option value="${t}" ${t === 'note' ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
          <button class="btn btn-primary" type="button" id="quick-save">记录并上图</button>
        </div>
        <button class="btn btn-ghost btn-sm" type="button" id="research-fit">回到起点</button>
      </div>
      <div class="research-layout">
        <div class="graph-panel">
          <div class="graph-toolbar"><div class="legend">${legend}</div><span class="small muted">${nodes.length} 节点 · ${edges.length} 连线</span></div>
          <div class="graph-viewport" id="graph-viewport">
            <div class="graph-stage" id="graph-stage" style="width:${maxX}px;height:${maxY}px">
              <svg class="graph-edges" id="graph-edges" viewBox="0 0 ${maxX} ${maxY}" preserveAspectRatio="none">${graphEdgesSvg(edges, pos)}</svg>
              <div class="graph-nodes" id="graph-nodes">${nodesHtml}</div>
              ${nodes.length ? '' : `<div class="graph-empty"><div class="graph-empty-inner"><h3>从一个节点开始</h3><p>用上方输入框记下观察，或去“手法库”挑一张卡点“加入研究台”。</p></div></div>`}
            </div>
          </div>
        </div>
        <aside class="research-rail" id="research-rail">${researchRailHtml()}</aside>
      </div>`;
  }
  function researchRailHtml() {
    const trail = (S.caseData.trail || []).slice().reverse();
    const tabs = `<div class="rail-tabs"><button class="rail-tab ${S.railTab !== 'trail' ? 'active' : ''}" type="button" data-rail="node">检查器</button><button class="rail-tab ${S.railTab === 'trail' ? 'active' : ''}" type="button" data-rail="trail">轨迹 · ${trail.length}</button></div>`;
    let body = '';
    if (S.railTab === 'trail') {
      body = trail.length ? `<div class="trail-feed">${trail.map((e) => trailItemHtml(e, true)).join('')}</div>` : '<p class="muted small" style="margin:0">还没有轨迹。上方“记录并上图”会同时写入轨迹并创建节点。</p>';
    } else {
      const node = (S.caseData.graph.nodes || []).find((n) => n.id === S.selectedNode);
      if (!node) {
        const list = (S.caseData.graph.nodes || []).slice(-12).reverse();
        body = `<p class="muted small">点击画布中的节点查看/编辑；也可以从下面快速选中：</p><div class="edge-list">${list.map((n) => `<button class="edge-row" type="button" data-pick-node="${esc(n.id)}" style="width:100%;text-align:left"><span class="chip">${esc(NODE_TYPE_LABEL[n.type] || n.type)}</span><span class="grow">${esc(n.title)}</span></button>`).join('') || '<span class="faint small">暂无节点</span>'}</div>`;
      } else {
        const g = S.caseData.graph;
        const edges = (g.edges || []).filter((e) => e.from === node.id || e.to === node.id);
        const others = (g.nodes || []).filter((n) => n.id !== node.id);
        const titleOf = (id) => { const n = (g.nodes || []).find((x) => x.id === id); return n ? n.title : id; };
        body = `<div class="inspector">
          <div class="flex-between mb-8"><span class="node-id">${esc(node.id)}</span>${node.vuln_id ? `<button class="btn btn-ghost btn-sm" type="button" data-open-vuln="${esc(node.vuln_id)}">打开关联漏洞</button>` : ''}</div>
          <div class="field"><label>标题</label><input class="input" id="node-title" value="${esc(node.title || '')}" maxlength="300"></div>
          <div class="form-grid">
            <div class="field"><label>类型</label><select class="input" id="node-type">${NODE_TYPES.map(([t, l]) => `<option value="${t}" ${node.type === t ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
            <div class="field"><label>状态</label><select class="input" id="node-status">${NODE_STATUSES.map(([v, l]) => `<option value="${v}" ${node.status === v ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
          </div>
          <div class="field"><label>URL（可选）</label><input class="input" id="node-url" value="${esc(node.url || '')}" placeholder="https://…"></div>
          <div class="field"><label>摘要 / 事实 / 下一步</label><textarea class="input" id="node-summary" rows="6" placeholder="写下可证伪条件、实际观测、停止原因…">${esc(node.summary || '')}</textarea></div>
          <div class="form-actions"><button class="btn btn-primary btn-sm" type="button" id="node-save">保存节点</button><button class="btn btn-danger btn-sm" type="button" id="node-delete">删除</button></div>
          <div class="link-form">
            <div class="field-label">连接到其他节点</div>
            <select class="input input-sm" id="edge-target">${others.map((n) => `<option value="${esc(n.id)}">${esc(trunc((NODE_TYPE_LABEL[n.type] || n.type) + ' · ' + n.title, 40))}</option>`).join('')}</select>
            <div class="inline-form"><input class="input input-sm" id="edge-label" value="推进" placeholder="关系标签" maxlength="120"><button class="btn btn-sm" type="button" id="edge-add" ${others.length ? '' : 'disabled'}>连线</button></div>
            ${edges.length ? `<div class="edge-list">${edges.map((e) => `<div class="edge-row"><span class="grow">${e.from === node.id ? '→' : '←'} ${esc(e.from === node.id ? titleOf(e.to) : titleOf(e.from))} <span class="faint">· ${esc(e.label || '')}</span></span><button class="btn btn-ghost btn-sm" type="button" data-edge-del="${esc(e.id)}">删</button></div>`).join('')}</div>` : '<span class="faint small">还没有连线。</span>'}
          </div>
        </div>`;
      }
    }
    return `${tabs}<div class="rail-body">${body}</div>`;
  }
  function renderResearchRail() {
    const rail = qs('#research-rail'); if (!rail) return;
    rail.innerHTML = researchRailHtml();
    bindResearchRail();
  }
  function selectNode(id) {
    S.selectedNode = id; sessionStorage.setItem('studio-node', id || '');
    qsa('.gnode').forEach((el) => el.classList.toggle('selected', el.dataset.nodeId === id));
    S.railTab = 'node'; renderResearchRail();
  }
  function bindResearchRail() {
    qsa('[data-rail]').forEach((btn) => btn.addEventListener('click', () => { S.railTab = btn.dataset.rail; renderResearchRail(); }));
    qsa('[data-pick-node]').forEach((btn) => btn.addEventListener('click', () => selectNode(btn.dataset.pickNode)));
    qsa('[data-edge-del]').forEach((btn) => btn.addEventListener('click', async () => {
      if (!confirm('删除这条连线？')) return;
      try { await api(`/api/cases/${S.caseId}/edges/${encodeURIComponent(btn.dataset.edgeDel)}`, { method: 'DELETE' }); await refreshCase(); renderShell(); renderView(); toast('连线已删除'); } catch (e) { showError(e); }
    }));
    const save = qs('#node-save');
    if (save) save.onclick = async () => {
      const title = qs('#node-title').value.trim(); if (!title) { toast('标题不能为空', 'err'); return; }
      try {
        await api(`/api/cases/${S.caseId}/nodes/${encodeURIComponent(S.selectedNode)}`, { method: 'PATCH', body: { title, node_type: qs('#node-type').value, status: qs('#node-status').value, url: qs('#node-url').value.trim(), summary: qs('#node-summary').value } });
        await refreshCase(); renderShell(); renderView(); toast('节点已保存');
      } catch (e) { showError(e); }
    };
    const del = qs('#node-delete');
    if (del) del.onclick = async () => {
      if (!confirm('删除节点及其相连的连线？轨迹记录会保留。')) return;
      try { await api(`/api/cases/${S.caseId}/nodes/${encodeURIComponent(S.selectedNode)}`, { method: 'DELETE' }); S.selectedNode = null; sessionStorage.removeItem('studio-node'); S.railTab = 'trail'; await refreshCase(); renderShell(); renderView(); toast('节点已删除'); } catch (e) { showError(e); }
    };
    const addEdge = qs('#edge-add');
    if (addEdge) addEdge.onclick = async () => {
      const target = qs('#edge-target'); if (!target || !target.value) { toast('没有可连接的其他节点', 'err'); return; }
      try {
        await api(`/api/cases/${S.caseId}/edges`, { method: 'POST', body: { from: S.selectedNode, to: target.value, label: qs('#edge-label').value.trim() || '关联' } });
        await refreshCase(); renderShell(); renderView(); toast('已连线');
      } catch (e) { showError(e); }
    };
  }
  function bindGraphInteractions() {
    qsa('.gnode').forEach((el) => {
      el.addEventListener('pointerdown', (ev) => {
        if (ev.button !== undefined && ev.button !== 0) return;
        const id = el.dataset.nodeId; const start = S.graphPositions[id]; if (!start) return;
        const startX = ev.clientX, startY = ev.clientY; let moved = false; let lastX = start.x, lastY = start.y;
        el.setPointerCapture(ev.pointerId);
        const onMove = (e) => {
          const dx = e.clientX - startX, dy = e.clientY - startY;
          if (!moved && Math.hypot(dx, dy) < 4) return;
          moved = true; el.classList.add('dragging');
          lastX = Math.max(0, start.x + dx); lastY = Math.max(0, start.y + dy);
          el.style.left = `${lastX}px`; el.style.top = `${lastY}px`; S.graphPositions[id] = { x: lastX, y: lastY };
          updateEdgePaths();
        };
        const onUp = async (e) => {
          el.removeEventListener('pointermove', onMove); el.removeEventListener('pointerup', onUp); el.removeEventListener('pointercancel', onUp);
          el.classList.remove('dragging');
          try { el.releasePointerCapture(e.pointerId); } catch (_) { /* ignore */ }
          if (!moved) { selectNode(id); return; }
          try {
            el.dataset.suppressClick = '1';
            await api(`/api/cases/${S.caseId}/nodes/${encodeURIComponent(id)}`, { method: 'PATCH', body: { x: Math.round(lastX), y: Math.round(lastY) } });
            const node = S.caseData.graph.nodes.find((n) => n.id === id); if (node) { node.x = Math.round(lastX); node.y = Math.round(lastY); }
            setTimeout(() => { delete el.dataset.suppressClick; }, 60);
          } catch (err) { showError(err); }
        };
        el.addEventListener('pointermove', onMove); el.addEventListener('pointerup', onUp); el.addEventListener('pointercancel', onUp);
      });
    });
  }

  // ------------------------------------------------------------------ assets
  function ensureScanDraft() {
    const c = S.caseData && S.caseData.case; if (!c) return null;
    if (!S.scanDraft) S.scanDraft = { targets: '', qps: String(c.qps || 5), scope_file: c.scope_file || ((S.boot.scope_files || [])[0] || 'config/scope.yaml'), config_file: c.settings_file || ((S.boot.settings_files || [])[0] || 'config/settings.yaml'), stages: STAGES.map(([s]) => s), confirmed: false };
    if (!S.scanDraft.scope_file) S.scanDraft.scope_file = c.scope_file || ((S.boot.scope_files || [])[0] || 'config/scope.yaml');
    if (!S.scanDraft.config_file) S.scanDraft.config_file = c.settings_file || ((S.boot.settings_files || [])[0] || 'config/settings.yaml');
    if (!S.scanDraft.stages || !S.scanDraft.stages.length) S.scanDraft.stages = STAGES.map(([s]) => s);
    return S.scanDraft;
  }
  function assetsTableHtml() {
    const assets = S.caseData.assets || [];
    if (!assets.length) return '<div class="table-empty">还没有资产。运行 AutoSRC 后导入，或在上方手工登记。</div>';
    return `<div class="table-wrap"><table class="data"><thead><tr><th>资产</th><th>URL / 主机</th><th>类型</th><th>状态</th><th>来源</th><th>备注</th></tr></thead><tbody>${assets.map((a) => `<tr><td><strong>${esc(a.label || '')}</strong></td><td class="mono" style="font-size:11.5px">${esc(a.url || '')}</td><td><span class="chip">${esc(a.kind || '')}</span></td><td>${esc(a.status || '')}</td><td class="small muted">${esc(a.source || '')}</td><td class="small muted">${esc(a.note || '')}</td></tr>`).join('')}</tbody></table></div>`;
  }
  function jobsPanelHtml() {
    const jobs = S.caseData.jobs || [];
    if (!jobs.length) return '<div class="table-empty">还没有任务。干跑只校验目标和范围，不会发起请求。</div>';
    return `<div class="jobs-grid">${jobs.map((j) => {
      const running = j.status === 'running' || j.status === 'cancelling';
      const log = (j.log_tail || '').trim();
      return `<div class="job-card">
        <div class="job-head"><span class="job-id">${esc(j.id)}</span>${jobStatus(j.status)}</div>
        <div class="job-meta">
          <span class="chip ${j.dry_run ? 'amber' : 'blue'}">${j.dry_run ? '干跑校验' : '正式扫描'}</span>
          <span class="chip">QPS ${esc(j.qps)}</span><span class="chip">目标 ${esc(j.targets_count)}</span>
          <span class="chip">${esc((j.stages || []).join(' · '))}</span>
          <span class="chip">${fmtTime(j.created_at)}</span>
          ${j.finished_at ? `<span class="chip">结束 ${fmtTime(j.finished_at)}</span>` : ''}
          ${j.returncode !== null && j.returncode !== undefined ? `<span class="chip">exit ${esc(j.returncode)}</span>` : ''}
        </div>
        ${j.error ? `<div class="small danger-text mb-8">${esc(j.error)}</div>` : ''}
        ${j.import_summary ? `<div class="small muted mb-8">已导入：存活 ${esc(j.import_summary.lives)} · 规则线索 ${esc(j.import_summary.findings)}（线索需人工验证）</div>` : ''}
        <div class="flex-between"><span class="file-note">scope: ${esc(j.scope_file || '')}</span>${running ? `<button class="btn btn-danger btn-sm" type="button" data-job-cancel="${esc(j.id)}">取消任务</button>` : ''}</div>
        ${log ? `<pre class="log-box">${esc(log)}</pre>` : '<div class="file-note mt-8">暂无日志输出</div>'}
      </div>`;
    }).join('')}</div>`;
  }
  function runsPanelHtml() {
    const runs = S.caseData.runs || [];
    if (!runs.length) return '<div class="table-empty">还没有导入运行结果。AutoSRC 完成后会自动导入；也可以手动填写已有运行目录。</div>';
    return `<div class="table-wrap"><table class="data"><thead><tr><th>运行</th><th>导入时间</th><th>目标 / 存活 / 线索</th><th>等级分布</th><th>操作</th></tr></thead><tbody>${runs.map((r) => {
      const st = r.stats || {};
      const dist = ['critical', 'high', 'medium', 'low', 'info'].filter((k) => st[k]).map((k) => `${SEV_LABEL[k]} ${st[k]}`).join(' · ') || '—';
      return `<tr><td><strong class="mono" style="font-size:11.5px">${esc(r.run_id)}</strong><div class="small muted">${esc(r.started_at || '')}</div></td><td>${fmtTime(r.imported_at)}</td><td>${esc(r.targets_count)} / ${esc(r.live_count)} / ${esc(r.finding_count)}</td><td class="small">${esc(dist)}</td><td><button class="btn btn-ghost btn-sm" type="button" data-open-run-report="${esc(r.run_id)}">打开扫描报告</button></td></tr>`;
    }).join('')}</tbody></table></div>`;
  }
  function renderAssets() {
    if (!S.caseId) return noCaseState('还没有项目', '先创建项目并设置范围文件，再使用 AutoSRC 侦察与资产台账。');
    const c = S.caseData.case, scope = S.caseData.scope || {}, d = ensureScanDraft();
    const scopeOptions = (S.boot.scope_files || []).map((f) => `<option value="${esc(f)}"></option>`).join('');
    const settingsOptions = (S.boot.settings_files || []).map((f) => `<option value="${esc(f)}"></option>`).join('');
    const sc = S.scopeCheckResult;
    const allowedChips = scope.exists ? [
      scope.domains.length ? `<span class="chip accent">域名 ${scope.domains.length}</span>` : '',
      scope.ips.length ? `<span class="chip">IP ${scope.ips.length}</span>` : '',
      scope.cidrs.length ? `<span class="chip">CIDR ${scope.cidrs.length}</span>` : '',
      `<span class="chip amber">排除 ${scope.exclude.length}</span>`,
      scope.allow_private ? '<span class="chip red">允许私网/回环</span>' : '<span class="chip">私网默认拒绝</span>',
    ].filter(Boolean).join('') : '';
    return `
      <div class="assets-top">
        <div class="card">
          <div class="card-title">授权范围 <span class="subtle">${esc(c.scope_file || '')}</span></div>
          ${scope.exists ? `<div class="scope-pills">${allowedChips}</div>
            <div class="scope-domains">${(scope.domains || []).slice(0, 40).map((x) => `<span class="chip">${esc(x)}</span>`).join('')}${scope.exclude.length ? scope.exclude.slice(0, 12).map((x) => `<span class="chip red">排除 ${esc(x)}</span>`).join('') : ''}</div>`
            : `<div class="scope-check-result no">${esc(scope.error || '范围文件不存在')}</div>`}
          <hr class="hr">
          <div class="field"><label>Scope Check（只读校验，不发请求）</label>
            <div class="inline-form"><input class="input" id="scope-check-input" placeholder="host / URL / IP / CIDR"><button class="btn" type="button" id="scope-check-btn">校验</button></div>
          </div>
          <div id="scope-check-result" class="scope-check-result ${sc ? (sc.allowed ? 'ok' : 'no') : 'hidden'}">${sc ? `${sc.allowed ? '✓ 在授权范围内' : '× 不在授权范围内'} · ${esc(sc.value)} · ${esc(sc.scope_file || '')}` : ''}</div>
          <div class="policy-box mt-12">范围文件由你手工维护；工作台与 AutoSRC 都不会为了让扫描跑通而自动追加域名。每次新目标先过 Scope Check 与干跑。</div>
        </div>
        <div class="card">
          <div class="card-title">手工登记资产 <span class="subtle">自动进入研究图谱</span></div>
          <div class="form-grid">
            <div class="field span-2"><label>URL / 主机 *</label><input class="input" id="asset-url" placeholder="https://app.example.edu.cn 或 sub.example.edu.cn"></div>
            <div class="field"><label>名称</label><input class="input" id="asset-label" placeholder="例如：统一支付平台"></div>
            <div class="field"><label>类型</label><select class="input" id="asset-kind">${[['web', 'Web'], ['api', 'API'], ['domain', '域名'], ['ip', 'IP'], ['app', 'App'], ['miniprogram', '小程序'], ['service', '服务'], ['other', '其他']].map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></div>
            <div class="field span-2"><label>备注</label><input class="input" id="asset-note" placeholder="归属依据 / 业务说明 / 为什么先看它"></div>
          </div>
          <div class="form-actions"><button class="btn btn-primary" type="button" id="asset-add">登记并上图</button></div>
          <p class="file-note mt-8">只登记你确认归属且在授权范围内的资产；不确定的候选不要发起请求。</p>
        </div>
      </div>
      <div class="card pipeline-card">
        <div class="card-title">AutoSRC 流水线 <span class="subtle">复用现有 scope 硬闸门与限速；结果只作为线索</span></div>
        <div class="pipeline-grid">
          <div class="field"><label>目标列表（每行一个域名或完整 URL；不会写入 scope）</label>
            <textarea class="input mono" id="scan-targets" rows="7" placeholder="https://app.example.edu.cn&#10;example.edu.cn">${esc(d.targets)}</textarea>
            <span class="hint">建议先填 1 个已确认授权且归属清晰的目标做干跑。</span>
          </div>
          <div>
            <div class="field"><label>目标阶段</label><div class="stage-checks" id="scan-stages">${STAGES.map(([s, l]) => `<label class="stage-check"><input type="checkbox" class="scan-stage" value="${s}" ${d.stages.includes(s) ? 'checked' : ''}>${l}</label>`).join('')}</div></div>
            <div class="form-grid mt-12">
              <div class="field"><label>范围文件</label><input class="input input-sm" id="scan-scope" list="scan-scope-list" value="${esc(d.scope_file)}"><datalist id="scan-scope-list">${scopeOptions}</datalist></div>
              <div class="field"><label>配置文件</label><input class="input input-sm" id="scan-config" list="scan-config-list" value="${esc(d.config_file)}"><datalist id="scan-config-list">${settingsOptions}</datalist></div>
              <div class="field"><label>QPS（1–50）</label><input class="input input-sm" id="scan-qps" type="number" min="1" max="50" step="1" value="${esc(d.qps)}"></div>
              <div class="field"><label>说明</label><span class="file-note" style="padding-top:7px">默认 5；真实目标保持低速率</span></div>
            </div>
            <label class="checkbox-row mt-12"><input type="checkbox" id="scan-confirmed" ${d.confirmed ? 'checked' : ''}><span>我已核对：目标在 <code>scope.yaml</code> 与厂商授权清单内，当前处于测试时间窗，理解只做非破坏/只读的最小测试。</span></label>
            <div class="pipeline-actions">
              <button class="btn" type="button" id="scan-dry">干跑校验（不发请求）</button>
              <button class="btn btn-primary" type="button" id="scan-start">开始运行 AutoSRC</button>
              <span class="file-note">任务会写入本案例的 jobs/ 与 runs/ 目录</span>
            </div>
          </div>
        </div>
      </div>
      <div class="section-head"><h2>任务</h2><p>每 2 秒自动刷新运行中的任务；取消通过终止子进程实现</p></div>
      <div id="jobs-panel">${jobsPanelHtml()}</div>
      <div class="section-head"><h2>运行结果</h2><p>导入只解析 run.json / report.json，不执行运行目录里的脚本</p></div>
      <div id="runs-panel">${runsPanelHtml()}</div>
      <div class="card compact mt-12">
        <div class="card-title" style="margin-bottom:8px">导入已有运行 <span class="subtle">相对工作区或绝对路径，指向包含 run.json 的目录</span></div>
        <div class="inline-form"><input class="input" id="import-run-dir" placeholder="data/runs/20261219-120000_项目名"><button class="btn" type="button" id="import-run-btn">导入结果</button></div>
      </div>
      <div class="section-head"><h2>资产台账</h2><p>手工登记 + AutoSRC 导入，按规范化 URL/主机去重</p></div>
      <div id="assets-panel">${assetsTableHtml()}</div>`;
  }
  function collectScanDraft() {
    const d = ensureScanDraft(); if (!d) return null;
    d.targets = qs('#scan-targets') ? qs('#scan-targets').value : d.targets;
    d.qps = qs('#scan-qps') ? qs('#scan-qps').value : d.qps;
    d.scope_file = qs('#scan-scope') ? qs('#scan-scope').value.trim() : d.scope_file;
    d.config_file = qs('#scan-config') ? qs('#scan-config').value.trim() : d.config_file;
    d.confirmed = qs('#scan-confirmed') ? qs('#scan-confirmed').checked : d.confirmed;
    const stages = qsa('.scan-stage').filter((el) => el.checked).map((el) => el.value);
    if (stages.length) d.stages = stages;
    return d;
  }
  function updateAssetsPanels() {
    const j = qs('#jobs-panel'); if (j) j.innerHTML = jobsPanelHtml();
    const r = qs('#runs-panel'); if (r) r.innerHTML = runsPanelHtml();
    const a = qs('#assets-panel'); if (a) a.innerHTML = assetsTableHtml();
    bindAssetsPanels();
  }
  function bindAssetsPanels() {
    qsa('[data-job-cancel]').forEach((btn) => btn.addEventListener('click', async () => {
      try { await api(`/api/cases/${S.caseId}/jobs/${encodeURIComponent(btn.dataset.jobCancel)}/cancel`, { method: 'POST' }); btn.disabled = true; toast('已请求取消任务'); ensurePolling(); } catch (e) { showError(e); }
    }));
    qsa('[data-open-run-report]').forEach((btn) => btn.addEventListener('click', async () => {
      const runId = btn.dataset.openRunReport;
      const win = window.open('about:blank', '_blank');
      try {
        const res = await fetchBlob(`/api/cases/${S.caseId}/runs/${encodeURIComponent(runId)}/file?path=${encodeURIComponent('report.html')}`);
        const blob = await res.blob(); const url = URL.createObjectURL(blob);
        if (win) win.location.href = url; else triggerDownload(blob, 'report.html');
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      } catch (e) { if (win) win.close(); showError(e); }
    }));
  }
  function ensurePolling() {
    if (S.pollTimer) return;
    S.pollTimer = setInterval(pollJobs, 2000);
  }
  async function pollJobs() {
    if (!S.caseId || S.view !== 'assets' || !S.caseData) { clearInterval(S.pollTimer); S.pollTimer = null; return; }
    const active = (S.caseData.jobs || []).some((j) => ['running', 'cancelling', 'importing'].includes(j.status));
    if (!active) { clearInterval(S.pollTimer); S.pollTimer = null; return; }
    try {
      const data = await api(`/api/cases/${encodeURIComponent(S.caseId)}`);
      const sig = JSON.stringify((data.jobs || []).map((j) => [j.id, j.status, j.log_tail, j.returncode, j.import_summary, j.error]));
      S.caseData.jobs = data.jobs || []; S.caseData.runs = data.runs || []; S.caseData.assets = data.assets || []; S.caseData.graph = data.graph || S.caseData.graph; S.caseData.stats = data.stats || S.caseData.stats;
      if (sig !== S.jobSignature) { S.jobSignature = sig; updateAssetsPanels(); }
      if (!(S.caseData.jobs || []).some((j) => ['running', 'cancelling', 'importing'].includes(j.status))) { clearInterval(S.pollTimer); S.pollTimer = null; }
    } catch (_) { /* 服务暂时不可达时继续下个周期 */ }
  }

  // ------------------------------------------------------------------ playbook
  function flatText(v) {
    if (v === null || v === undefined) return '';
    if (Array.isArray(v)) return v.map(flatText).join(' ');
    if (typeof v === 'object') return Object.values(v).map(flatText).join(' ');
    return String(v);
  }
  function playbookFilter(items, fields) {
    const tokens = S.playbookQuery.toLowerCase().split(/\s+/).filter(Boolean);
    return (items || []).filter((item) => {
      if (tokens.length && !tokens.every((t) => flatText(fields.map((f) => item[f])).toLowerCase().includes(t))) return false;
      return true;
    });
  }
  function playbookToolbarHtml() {
    const cats = ['', ...((S.kb && S.kb.categories) || [])];
    return `<div class="playbook-top">
      <div class="seg" id="pb-tabs">
        <button type="button" data-pb-tab="techniques" class="${S.playbookTab === 'techniques' ? 'active' : ''}">手法卡</button>
        <button type="button" data-pb-tab="bottlenecks" class="${S.playbookTab === 'bottlenecks' ? 'active' : ''}">瓶颈手册</button>
        <button type="button" data-pb-tab="queries" class="${S.playbookTab === 'queries' ? 'active' : ''}">搜索语法</button>
      </div>
      <div class="grow" style="min-width:220px"><input class="input" id="pb-search" value="${esc(S.playbookQuery)}" placeholder="搜索：actuator / 越权 / CDN / JS 混淆 / SSRF…" autocomplete="off"></div>
      <span class="file-note" id="pb-count"></span>
    </div>
    <div class="category-chips" id="pb-cats" ${S.playbookTab === 'techniques' ? '' : 'style="display:none"'}>${cats.map((c) => `<button type="button" class="cat-chip ${S.playbookCategory === c ? 'active' : ''}" data-pb-cat="${esc(c)}">${esc(c || '全部')}</button>`).join('')}</div>
    <div id="playbook-body"></div>`;
  }
  function listHtml(items, render) { return `<ul>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`; }
  function techDetailHtml(t) {
    const skills = (t.skills || []).map((s) => `<span class="chip">${esc(s)}</span>`).join('');
    const bn = (t.bottlenecks || []).map((b) => `<div class="bottleneck-box"><h4>${esc(b.when || '卡点时')}</h4><p class="sub">搜索：</p>${listHtml(b.search || [], (x) => `<code>${x}</code>`)}<p class="sub" style="margin-top:6px">下一步：</p>${listHtml(b.next || [])}</div>`).join('');
    return `<div class="tech-detail">
      <div class="flex-between" style="align-items:flex-start;gap:12px"><div><h2>${esc(t.name)}</h2><div class="flex flex-wrap"><span class="chip accent">${esc(t.category)}</span><span class="chip">${esc(t.phase || '验证')}</span></div></div><button class="btn btn-primary btn-sm" type="button" data-pb-add-tech="${esc(t.id)}">＋ 加入研究台</button></div>
      <p class="summary">${esc(t.summary || '')}</p>
      <div class="detail-block"><h3>在哪里找</h3>${listHtml(t.where || [])}</div>
      <div class="detail-block"><h3>入口信号</h3>${listHtml(t.signals || [])}</div>
      <div class="detail-block"><h3>最小证明</h3>${listHtml(t.minimal_proof || [])}</div>
      <div class="detail-block"><h3>证据清单</h3>${listHtml(t.evidence || [])}</div>
      <div class="detail-block"><h3>停止条件</h3>${listHtml(t.stop || [])}</div>
      ${bn ? `<div class="detail-block"><h3>瓶颈与搜索</h3>${bn}</div>` : ''}
      ${skills ? `<div class="detail-block"><h3>来源与关联技能</h3><div class="skill-row">${skills}</div></div>` : ''}
    </div>`;
  }
  function bottleneckDetailHtml(b) {
    const techNames = (b.techniques || []).map((id) => { const t = (S.kb.techniques || []).find((x) => x.id === id); return `<span class="chip">${esc(t ? t.name : id)}</span>`; }).join('');
    return `<div class="tech-detail">
      <div class="flex-between" style="align-items:flex-start;gap:12px"><div><h2>${esc(b.title)}</h2><div class="chip amber">瓶颈</div></div><button class="btn btn-primary btn-sm" type="button" data-pb-add-bn="${esc(b.id)}">＋ 记录为瓶颈节点</button></div>
      <p class="summary">${esc(b.symptoms || '')}</p>
      <div class="detail-block"><h3>先分清什么</h3>${listHtml(b.first_split || [])}</div>
      <div class="detail-block"><h3>搜什么</h3>${listHtml(b.search || [], (x) => `<code>${x}</code>`)}</div>
      <div class="detail-block"><h3>下一组最小动作</h3>${listHtml(b.next || [])}</div>
      <div class="detail-block"><h3>何时停</h3><ul><li>${esc(b.stop || '')}</li></ul></div>
      ${techNames ? `<div class="detail-block"><h3>相关手法卡</h3><div class="skill-row">${techNames}</div></div>` : ''}
    </div>`;
  }
  function renderPlaybookBody() {
    const el = qs('#playbook-body'); if (!el) return;
    const cnt = qs('#pb-count');
    if (!S.kb) { el.innerHTML = '<div class="card"><p class="muted">知识库尚未加载。</p></div>'; return; }
    if (S.playbookTab === 'techniques') {
      const items = playbookFilter(S.kb.techniques || [], ['name', 'category', 'aliases', 'summary', 'where', 'signals', 'minimal_proof', 'evidence', 'stop', 'bottlenecks', 'skills']).filter((t) => !S.playbookCategory || t.category === S.playbookCategory);
      if (!items.length) { el.innerHTML = `<div class="card">${emptyState('没有匹配的手法卡', '换个关键词，或切到“瓶颈手册”按症状搜索。')}</div>`; if (cnt) cnt.textContent = '0 张'; return; }
      if (!S.selectedTechnique || !items.some((t) => t.id === S.selectedTechnique)) S.selectedTechnique = items[0].id;
      const selected = items.find((t) => t.id === S.selectedTechnique) || items[0];
      el.innerHTML = `<div class="playbook-layout"><div class="card-list">${items.map((t) => `<button type="button" class="technique-card ${t.id === selected.id ? 'active' : ''}" data-pb-tech="${esc(t.id)}"><div class="tc-top"><span class="tc-name">${esc(t.name)}</span><span class="chip">${esc(t.category)}</span></div><p>${esc(t.summary)}</p></button>`).join('')}</div>${techDetailHtml(selected)}</div>`;
      if (cnt) cnt.textContent = `${items.length} 张手法卡`;
    } else if (S.playbookTab === 'bottlenecks') {
      const items = playbookFilter(S.kb.bottlenecks || [], ['title', 'symptoms', 'first_split', 'search', 'next', 'stop', 'techniques']);
      if (!items.length) { el.innerHTML = `<div class="card">${emptyState('没有匹配的瓶颈卡', '试试“资产少 / 401 / 静态 / 混淆 / 退回”。')}</div>`; if (cnt) cnt.textContent = '0 张'; return; }
      if (!S.selectedBottleneck || !items.some((b) => b.id === S.selectedBottleneck)) S.selectedBottleneck = items[0].id;
      const selected = items.find((b) => b.id === S.selectedBottleneck) || items[0];
      el.innerHTML = `<div class="playbook-layout"><div class="card-list">${items.map((b) => `<button type="button" class="technique-card ${b.id === selected.id ? 'active' : ''}" data-pb-bn="${esc(b.id)}"><div class="tc-top"><span class="tc-name">${esc(b.title)}</span><span class="chip amber">瓶颈</span></div><p>${esc(b.symptoms)}</p></button>`).join('')}</div>${bottleneckDetailHtml(selected)}</div>`;
      if (cnt) cnt.textContent = `${items.length} 张瓶颈卡`;
    } else {
      const items = playbookFilter(S.kb.queries || [], ['source', 'syntax', 'usage']);
      if (!items.length) { el.innerHTML = `<div class="card">${emptyState('没有匹配的搜索语法', '换个来源或关键词试试。')}</div>`; if (cnt) cnt.textContent = '0 条'; return; }
      el.innerHTML = `<div class="query-grid">${items.map((q) => `<div class="query-card"><div class="flex-between"><span class="q-source">${esc(q.source)}</span><button class="btn btn-ghost btn-sm" type="button" data-copy-query="${esc(q.syntax)}">复制</button></div><code class="q-syntax">${esc(q.syntax)}</code><div class="q-usage">${esc(q.usage)}</div></div>`).join('')}</div>
        <div class="policy-box mt-12">以上语法只用于<strong>公开信息与授权范围内资产</strong>。第三方测绘平台可能需要账号与额度；工作台不内置 key，也不会用查询结果自动扩域。</div>`;
      if (cnt) cnt.textContent = `${items.length} 条搜索语法`;
    }
    bindPlaybookBody();
  }
  function bindPlaybookBody() {
    qsa('[data-pb-tech]').forEach((btn) => btn.addEventListener('click', () => { S.selectedTechnique = btn.dataset.pbTech; renderPlaybookBody(); }));
    qsa('[data-pb-bn]').forEach((btn) => btn.addEventListener('click', () => { S.selectedBottleneck = btn.dataset.pbBn; renderPlaybookBody(); }));
    qsa('[data-copy-query]').forEach((btn) => btn.addEventListener('click', () => copyText(btn.dataset.copyQuery)));
    qsa('[data-pb-add-tech]').forEach((btn) => btn.addEventListener('click', () => addPlaybookNode('technique', btn.dataset.pbAddTech)));
    qsa('[data-pb-add-bn]').forEach((btn) => btn.addEventListener('click', () => addPlaybookNode('bottleneck', btn.dataset.pbAddBn)));
  }
  async function addPlaybookNode(kind, id) {
    if (!S.caseId) { toast('请先新建项目，再加入研究台', 'err'); return; }
    try {
      let title, detail, nodeType;
      if (kind === 'technique') {
        const t = (S.kb.techniques || []).find((x) => x.id === id); if (!t) return;
        title = `待验证：${t.name}`;
        detail = `${t.summary}\n\n先看位置：\n- ${(t.where || []).join('\n- ')}\n\n最小证明：\n- ${(t.minimal_proof || []).join('\n- ')}\n\n来源：${(t.skills || []).join('、')}`;
        nodeType = 'hypothesis';
      } else {
        const b = (S.kb.bottlenecks || []).find((x) => x.id === id); if (!b) return;
        title = `瓶颈：${b.title}`;
        detail = `${b.symptoms}\n\n先分清：\n- ${(b.first_split || []).join('\n- ')}\n\n搜索：\n- ${(b.search || []).join('\n- ')}\n\n下一组动作：\n- ${(b.next || []).join('\n- ')}\n\n止损：${b.stop || ''}`;
        nodeType = 'blocker';
      }
      const res = await api(`/api/cases/${S.caseId}/trail`, { method: 'POST', body: { title, detail, node_type: nodeType, status: nodeType === 'hypothesis' ? 'todo' : 'info' } });
      await refreshCase();
      S.selectedNode = res.node ? res.node.id : null; if (S.selectedNode) sessionStorage.setItem('studio-node', S.selectedNode);
      S.railTab = 'node'; S.view = 'research'; sessionStorage.setItem('studio-view', 'research');
      renderShell(); renderView(); toast('已加入研究台');
    } catch (e) { showError(e); }
  }
  function renderPlaybook() {
    return playbookToolbarHtml();
  }

  // ------------------------------------------------------------------ workflows
  async function loadWorkflow(id, silent = false) {
    S.workflowId = id; sessionStorage.setItem('studio-workflow', id || '');
    try {
      const data = await api(`/api/workflows/${encodeURIComponent(id)}`);
      S.workflowContent = data.content || '';
    } catch (e) { S.workflowContent = ''; if (!silent) showError(e); }
    if (!silent) { renderShell(); renderView(); qs('#view').scrollTop = 0; }
  }
  function renderWorkflows() {
    if (!S.workflows || !S.workflows.length) return `<div class="card">${emptyState('还没有工作流', '请确认 workflows/ 目录存在并包含 index.json。')}</div>`;
    if (!S.workflowId) S.workflowId = S.workflows[0].id;
    const current = S.workflows.find((w) => w.id === S.workflowId) || S.workflows[0];
    return `<div class="workflow-layout">
      <div class="workflow-list">${S.workflows.map((w) => `<button type="button" class="workflow-item ${w.id === current.id ? 'active' : ''}" data-workflow="${esc(w.id)}"><strong>${esc(w.title)}</strong><span>${esc(w.description || '')}</span><div class="wf-meta"><span class="chip">${esc(w.phase || '')}</span><span>约 ${esc(w.minutes || '?')} 分钟</span></div></button>`).join('')}</div>
      <div class="workflow-panel">
        <div class="workflow-panel-head"><span class="wf-name">${esc(current.file || current.id)}</span><button class="btn btn-ghost btn-sm" type="button" id="wf-copy">复制 Markdown</button></div>
        <div class="markdown">${S.workflowContent === null ? '<p class="muted">正在加载…</p>' : mdToHtml(S.workflowContent)}</div>
      </div>
    </div>`;
  }
  function updateWorkflowSelection() {
    qsa('[data-workflow]').forEach((btn) => btn.classList.toggle('active', btn.dataset.workflow === S.workflowId));
  }

  // ------------------------------------------------------------------ vault
  async function openVuln(vid) {
    try {
      const data = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(vid)}`);
      S.vulnId = vid; S.vulnData = data; S.vulnTab = 'form'; S.reportDraft = data.report; S.reportDirty = false; S.reportPreview = false; S.verifyResult = null;
      S.shotMeta = { source_url: data.meta.asset_url || '', captured_at: nowLocal(), note: '' };
      S.view = 'vault'; sessionStorage.setItem('studio-view', 'vault');
      renderShell(); renderView(); qs('#view').scrollTop = 0;
    } catch (e) { showError(e); }
  }
  function openNewVulnModal() {
    if (!S.caseId) { toast('请先新建项目', 'err'); return; }
    const c = S.caseData.case;
    const body = `<form id="new-vuln-form" autocomplete="off"><div class="form-grid">
      <div class="field span-2"><label>漏洞标题 *</label><input class="input" id="nv-title" placeholder="资产简称 + 漏洞类型（等级）" maxlength="240"></div>
      <div class="field"><label>漏洞类型</label><input class="input" id="nv-type" placeholder="例如：未授权访问 / 越权 / 信息泄露"></div>
      <div class="field"><label>平台</label><input class="input" id="nv-platform" value="${esc(c.platform || '')}" maxlength="80"></div>
      <div class="field"><label>严重等级（初始）</label><select class="input" id="nv-severity">${SEVERITIES.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></div>
      <div class="field"><label>状态</label><select class="input" id="nv-status">${VULN_STATUSES.map((v) => `<option value="${v}">${v}</option>`).join('')}</select></div>
      <div class="field"><label>报告模板</label><select class="input" id="nv-template">${TEMPLATES.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></div>
      <div class="field"><label>受影响资产名称</label><input class="input" id="nv-asset" placeholder="例如：智慧缴费平台"></div>
      <div class="field span-2"><label>资产 URL / 端点</label><input class="input" id="nv-asset-url" placeholder="https://…"></div>
    </div></form>`;
    const foot = `<button class="btn btn-ghost" type="button" id="nv-cancel">取消</button><button class="btn btn-primary" type="button" id="nv-create">创建漏洞包</button>`;
    openModal({ title: '新建漏洞包', body, foot, onMount: (root, close) => {
      qs('#nv-cancel', root).onclick = close;
      qs('#nv-create', root).onclick = async () => {
        const title = qs('#nv-title', root).value.trim(); if (!title) { toast('请填写漏洞标题', 'err'); return; }
        const btn = qs('#nv-create', root); btn.disabled = true; btn.textContent = '创建中…';
        try {
          const data = await api(`/api/cases/${S.caseId}/vulns`, { method: 'POST', body: { title, vuln_type: qs('#nv-type', root).value.trim(), platform: qs('#nv-platform', root).value.trim(), severity: qs('#nv-severity', root).value, status: qs('#nv-status', root).value, template: qs('#nv-template', root).value, asset: qs('#nv-asset', root).value.trim(), asset_url: qs('#nv-asset-url', root).value.trim() } });
          close(); await refreshCase();
          S.vulnId = data.meta.id; S.vulnData = data; S.vulnTab = 'form'; S.reportDraft = data.report; S.reportDirty = false; S.reportPreview = false; S.verifyResult = null;
          S.shotMeta = { source_url: data.meta.asset_url || '', captured_at: nowLocal(), note: '' };
          renderShell(); renderView(); toast('漏洞包已创建，先补结构化信息与证据');
        } catch (e) { btn.disabled = false; btn.textContent = '创建漏洞包'; showError(e); }
      };
    } });
  }
  function renderVault() {
    if (!S.caseId) return noCaseState('还没有项目', '先创建项目，再把验证成立的结论建成漏洞包。');
    if (S.vulnId) {
      if (!S.vulnData || S.vulnData.meta.id !== S.vulnId) { openVuln(S.vulnId); return `<div class="card"><p class="muted">正在加载漏洞包…</p></div>`; }
      return renderVulnDetail();
    }
    const vulns = S.caseData.vulns || [];
    if (!vulns.length) return `<div class="card">${emptyState('还没有漏洞包', '验证成立后再建；每个漏洞固定保存：report.md + attachments/*.txt + images/*（原始样本）。', `<button class="btn btn-primary" type="button" data-action="new-vuln">＋ 新建漏洞包</button>`)}</div>`;
    return `<div class="vault-head"><div><strong style="font-size:15px">${vulns.length} 个漏洞包</strong><p class="muted small" style="margin:2px 0 0">先补事实与附件，再生成正文、过 9 问门、校验并导出</p></div><button class="btn btn-primary" type="button" data-action="new-vuln">＋ 新建漏洞包</button></div>
      <div class="vault-grid">${vulns.map((v) => `<div class="vuln-card" data-open-vuln="${esc(v.id)}" tabindex="0" role="button">
        <div class="vc-badges">${sevBadge(v.severity)}<span class="chip ${v.status === '可提交' || v.status === '已提交' ? 'green' : v.status === '放弃' ? 'red' : 'amber'}">${esc(v.status)}</span><span class="chip">${esc(TEMPLATE_LABEL[v.template] || v.template)}</span>${v.qa_passed ? '<span class="chip green">9/9</span>' : '<span class="chip">9问未过</span>'}</div>
        <h3>${esc(v.title)}</h3><div class="vc-asset">${esc(v.vuln_type || '未填类型')}${v.asset_url ? ' · ' + esc(v.asset_url) : (v.asset ? ' · ' + esc(v.asset) : '')}</div>
        <div class="vc-foot"><span>${esc(fmtTime(v.updated_at))}</span><span>txt ${v.attachment_count} · 原图 ${v.image_count}</span></div></div>`).join('')}</div>`;
  }
  function vulnTabsHtml() {
    const tabs = [['form', '结构化信息'], ['report', '报告正文'], ['evidence', '附件与截图'], ['qa', '9 问自检']];
    return `<div class="tabs">${tabs.map(([id, label]) => `<button type="button" class="tab ${S.vulnTab === id ? 'active' : ''}" data-vtab="${id}">${label}</button>`).join('')}</div>`;
  }
  function renderVulnDetail() {
    const d = S.vulnData, m = d.meta;
    const body = S.vulnTab === 'form' ? vulnFormHtml(m) : S.vulnTab === 'report' ? vulnReportHtml(d) : S.vulnTab === 'evidence' ? vulnEvidenceHtml(d) : vulnQaHtml(m);
    return `<div class="vuln-detail-head">
        <div class="vuln-detail-title">
          <button class="btn btn-ghost btn-sm" type="button" id="vuln-back">← 漏洞仓</button>
          <div class="vc-badges mt-8">${sevBadge(m.severity)}<span class="chip ${m.status === '可提交' || m.status === '已提交' ? 'green' : m.status === '放弃' ? 'red' : 'amber'}">${esc(m.status)}</span><span class="chip">${esc(TEMPLATE_LABEL[m.template] || m.template)}</span><span class="chip blue">${esc(m.platform || '平台未填')}</span>${d.qa_passed ? '<span class="chip green">9 问全过</span>' : '<span class="chip">9 问未过</span>'}</div>
          <h2>${esc(m.title)}</h2>
          <div class="sub">${esc(m.vuln_type || '未填类型')} · ${esc(m.asset_url || m.asset || '未填资产')} · 更新于 ${esc(fmtTime(m.updated_at))}</div>
        </div>
        <div class="vuln-detail-actions">
          <button class="btn" type="button" id="vuln-generate">从字段生成正文</button>
          <button class="btn" type="button" id="vuln-verify">校验完整性</button>
          <button class="btn btn-primary" type="button" id="vuln-export">导出 zip</button>
        </div>
      </div>
      ${vulnTabsHtml()}
      <div id="vuln-tab-body">${body}</div>`;
  }
  function fieldText(label, name, value, opts = {}) {
    const span = opts.span ? ` span-${opts.span}` : '';
    const ph = opts.placeholder ? ` placeholder="${esc(opts.placeholder)}"` : '';
    const hint = opts.hint ? `<span class="hint">${esc(opts.hint)}</span>` : '';
    return `<div class="field${span}"><label for="vf-${name}">${esc(label)}</label><input class="input" id="vf-${name}" name="${esc(name)}" value="${esc(value || '')}"${ph}>${hint}</div>`;
  }
  function fieldArea(label, name, value, opts = {}) {
    const span = opts.span ? ` span-${opts.span}` : '';
    const rows = opts.rows || 3;
    const ph = opts.placeholder ? ` placeholder="${esc(opts.placeholder)}"` : '';
    const hint = opts.hint ? `<span class="hint">${esc(opts.hint)}</span>` : '';
    return `<div class="field${span}"><label for="vf-${name}">${esc(label)}</label><textarea class="input" id="vf-${name}" name="${esc(name)}" rows="${rows}"${ph}>${esc(value || '')}</textarea>${hint}</div>`;
  }
  function fieldSelect(label, name, value, options, opts = {}) {
    const span = opts.span ? ` span-${opts.span}` : '';
    return `<div class="field${span}"><label for="vf-${name}">${esc(label)}</label><select class="input" id="vf-${name}" name="${esc(name)}">${options.map(([v, l]) => `<option value="${esc(v)}" ${String(v) === String(value) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select></div>`;
  }
  function vulnFormHtml(m) {
    const lines = (arr) => (arr || []).join('\n');
    return `<form id="vuln-form" autocomplete="off">
      <div class="card form-section"><h3>基本信息与结论定位</h3><div class="form-grid">
        ${fieldText('标题（建议：资产 + 类型 + 等级）', 'title', m.title, { span: 2 })}
        ${fieldText('漏洞类型', 'vuln_type', m.vuln_type, { placeholder: '未授权访问 / 越权 / 信息泄露…' })}
        ${fieldSelect('危害等级', 'severity', m.severity, SEVERITIES)}
        ${fieldSelect('状态', 'status', m.status, VULN_STATUSES.map((v) => [v, v]))}
        ${fieldSelect('报告模板', 'template', m.template, TEMPLATES)}
        ${fieldText('平台', 'platform', m.platform)}
        ${fieldText('资产名称', 'asset', m.asset)}
        ${fieldText('资产 URL / 端点', 'asset_url', m.asset_url, { span: 2, placeholder: 'https://…' })}
        ${fieldText('请求方法', 'method', m.method, { placeholder: 'GET / POST' })}
        ${fieldText('入口 / 路径', 'endpoint', m.endpoint, { placeholder: '/api/…' })}
        ${fieldText('关键参数 / 字段', 'param', m.param, { span: 2 })}
        ${fieldText('模块 / 版本 / 包名', 'modules', m.modules, { span: 2, placeholder: '仅填实际观测到的版本；未知不要猜' })}
      </div></div>
      <div class="card form-section"><h3>影响、前置与范围</h3><div class="form-grid">
        ${fieldArea('一句话影响 *（谁 → 能做什么 → 影响什么）', 'impact', m.impact, { span: 2, rows: 3, placeholder: '任意已登录普通用户可通过修改 order_id 只读访问他人订单详情（含手机号与地址）' })}
        ${fieldText('影响对象 / 范围', 'affected_scope', m.affected_scope, { placeholder: '普通注册用户 / 范围待确认' })}
        ${fieldText('前置条件', 'precondition', m.precondition, { placeholder: '匿名 / 普通账号 / 特定业务状态' })}
      </div></div>
      <div class="card form-section"><h3>复现步骤</h3><div class="form-grid">
        ${fieldText('复现环境', 'environment', m.environment, { span: 2, placeholder: 'Windows 11 + Chrome 124 + curl 8.x；前提…' })}
        ${fieldArea('复现步骤（每行一步）', 'repro_steps', lines(m.repro_steps), { span: 2, rows: 6, placeholder: '准备两个自控账号 A/B\n用 A 的会话请求 B 的对象\n观察响应字段与对照差异' })}
        ${fieldArea('预期结果', 'expected', m.expected, { rows: 2, placeholder: '按正常鉴权/业务规则应…' })}
        ${fieldArea('实际结果', 'actual', m.actual, { rows: 2, placeholder: '实际观察到的状态码/字段/差异（对应 F）' })}
        ${fieldText('测试账号说明', 'accounts', m.accounts, { span: 2, placeholder: '自控账号 A/B（不写真实凭据）' })}
      </div></div>
      <div class="card form-section"><h3>根因与修复</h3><div class="form-grid">
        ${fieldArea('根因分析', 'root_cause', m.root_cause, { span: 2, rows: 3, placeholder: '具体到鉴权、归属校验、参数处理或配置行为；不猜未看到的源码行号' })}
        ${fieldArea('修复建议', 'remediation', m.remediation, { span: 2, rows: 4, placeholder: '具体代码/配置/中间件修复与回归验证方法' })}
      </div></div>
      <div class="card form-section"><h3>证据叙述（F / I / H）</h3><div class="form-grid">
        ${fieldArea('事实 F（每行一条，只写实际请求/响应/观察）', 'facts', lines(m.facts), { span: 2, rows: 4 })}
        ${fieldArea('推断 I（每行一条，必须由 F 支撑）', 'inferences', lines(m.inferences), { span: 2, rows: 3 })}
        ${fieldArea('假设 H / 下一步（只用于验证计划，不作为结论）', 'hypotheses', lines(m.hypotheses), { span: 2, rows: 3 })}
      </div></div>
      <div class="card form-section"><h3>时间线与人工复现声明</h3><div class="form-grid">
        ${fieldText('发现时间', 'discovered_at', m.discovered_at, { placeholder: '2026-12-19' })}
        ${fieldText('声明（可选，覆盖模板默认）', 'declaration', m.declaration)}
        ${fieldArea('人工复现声明（环境、时间、结论、未越界说明）', 'manual_repro', m.manual_repro, { span: 2, rows: 3 })}
        ${fieldArea('AI / 自动化参与说明', 'ai_usage', m.ai_usage, { span: 2, rows: 2, placeholder: '如实写明辅助范围；不替代人工复现' })}
        ${fieldArea('测试边界与时间线备注', 'timeline_note', m.timeline_note, { span: 2, rows: 2, placeholder: '最小验证范围、未批量/未写入/未留存、停止点…' })}
      </div></div>
      <div class="form-actions"><button class="btn btn-primary" type="button" id="vuln-save">保存结构化信息</button><span class="file-note">保存不会覆盖报告正文；去“报告正文”点“从字段生成正文”才会重排。</span></div>
    </form>`;
  }
  function vulnIssuesHtml(d) {
    const m = d.meta; const phs = d.placeholders || [];
    const issues = [];
    if (!(m.impact || '').trim()) issues.push(['bad', '一句话影响未填写']);
    if (!(m.facts || []).length) issues.push(['bad', '事实 F 未填写']);
    if (!(m.attachments || []).length) issues.push(['bad', '没有 txt 附件（请求/响应）']);
    if (!(m.images || []).length) issues.push(['bad', '没有原始截图']);
    if (!(m.root_cause || '').trim()) issues.push(['warn', '根因分析未填写']);
    if (!(m.remediation || '').trim()) issues.push(['warn', '修复建议未填写']);
    if (!d.qa_passed) issues.push(['warn', `9 问自检未全部通过（${QA_DEFS.filter(([k]) => !!(m.qa || {})[k]).length}/9）`]);
    if (phs.length) issues.push(['warn', `正文还有 ${phs.length} 处【待补充】`]); else issues.push(['ok', '正文没有待补充占位']);
    if (issues.every(([cls]) => cls === 'ok')) issues.unshift(['ok', '基础检查全过：提交前仍请人工复核脱敏与平台字段']);
    return `<div class="card"><div class="card-title">提交前检查 <span class="subtle">自动检查，不代替人工</span></div>
      <div class="issues-list">${issues.map(([cls, text]) => `<div class="issue ${cls}">${esc(text)}</div>`).join('')}</div>
      ${phs.length ? `<ul class="placeholder-list">${phs.slice(0, 12).map((p) => `<li>${esc(p)}</li>`).join('')}</ul>` : ''}
      <div class="policy-box mt-12">F / I 才能进结论；H 只放在“后续验证计划”。AI/自动化辅助的结论须由你按步骤独立复现并保留真实原图。</div>
      <div class="file-note mt-8">报告 SHA-256：<span class="mono">${esc((d.report_sha256 || '').slice(0, 16))}…</span></div></div>`;
  }
  function vulnReportHtml(d) {
    const draft = S.reportDraft !== null ? S.reportDraft : d.report;
    return `<div class="report-layout">
      <div>
        <textarea id="report-editor" class="report-editor" spellcheck="false">${esc(draft)}</textarea>
        <div class="form-actions">
          <button class="btn btn-primary" type="button" id="report-save">保存报告</button>
          <button class="btn" type="button" id="report-preview-toggle">${S.reportPreview ? '隐藏预览' : '预览 Markdown'}</button>
          <span class="file-note" id="report-dirty-label">${S.reportDirty ? '<span class="warn-text">有未保存修改</span>' : '已与本地文件同步'}</span>
        </div>
        ${S.reportPreview ? `<div class="report-preview"><div class="markdown" id="report-preview">${mdToHtml(draft)}</div></div>` : ''}
      </div>
      ${vulnIssuesHtml(d)}
    </div>`;
  }
  function vulnEvidenceHtml(d) {
    const m = d.meta; const vr = S.verifyResult;
    const at = m.attachments || []; const ims = m.images || [];
    const attachmentsHtml = at.length ? at.map((a) => `<div class="evidence-row"><div class="grow"><div class="er-name">${esc(a.name)}</div><div class="er-meta">${fmtBytes(a.size)} · sha256 ${esc(String(a.sha256 || '').slice(0, 16))}… · ${esc(fmtTime(a.imported_at))}</div></div><div class="flex"><button class="btn btn-ghost btn-sm" type="button" data-view-attachment="${esc(a.name)}">查看</button><button class="btn btn-ghost btn-sm" type="button" data-download-attachment="${esc(a.name)}">下载</button></div></div>`).join('') : '<div class="table-empty" style="padding:14px">还没有 txt 附件。</div>';
    const imagesHtml = ims.length ? ims.map((im) => `<div class="shot-card"><img class="shot-thumb" data-shot-name="${esc(im.name)}" alt="${esc(im.name)} 原始截图预览" loading="lazy"><div class="shot-info"><div class="si-name">${esc(im.name)}</div><div class="shot-meta">${esc(im.width)}×${esc(im.height)} · ${esc(String(im.format || '').toUpperCase())} · ${fmtBytes(im.size)}<br>sha256 ${esc(String(im.sha256 || '').slice(0, 20))}…<br>来源：${esc(im.source_url || '未填')}<br>采集：${esc(im.captured_at || '未填')} · 入库 ${esc(fmtTime(im.imported_at))}</div>${im.note ? `<div class="si-note">${esc(im.note)}</div>` : ''}</div></div>`).join('') : '<div class="table-empty" style="padding:14px">还没有原始截图。只上传真实目标的原样本 PNG/JPEG。</div>';
    const sm = S.shotMeta || { source_url: '', captured_at: nowLocal(), note: '' };
    return `<div class="policy-box mb-12"><strong>原始样本规则：</strong>截图只接受真实 PNG/JPEG 原文件（≤8MB），服务端按字节原样保存并记录 SHA-256，<strong>不缩放、不转码、不裁剪、不标注、不合成</strong>；入库后不支持编辑或覆盖。缺失截图时报告保留“待补充”。</div>
      ${vr ? `<div class="verify-banner ${vr.ok ? 'ok' : 'bad'}">${vr.ok ? `✓ 完整性校验通过（检查 ${vr.checked} 个文件）` : `× 完整性校验失败：${vr.failures.map((f) => `${f.item} — ${f.reason}`).join('；')}`}</div>` : ''}
      <div class="evidence-grid">
        <div class="upload-card">
          <h3>TXT 附件</h3><p class="u-sub">只接受 <code>.txt</code>（≤2MB），按字节原样保存。建议命名：request-1.txt / response-1.txt / notes.txt。禁止上传 HTML/SVG/脚本。</p>
          <label class="dropzone" id="txt-drop"><input type="file" id="txt-file" accept=".txt,text/plain" multiple><strong>选择或拖入 .txt 文件</strong><span>原始字节入库 · 同 SHA-256 自动去重</span></label>
          <div class="inline-form mt-12"><input class="input input-sm" id="txt-name" value="notes.txt" placeholder="文件名.txt"><button class="btn btn-sm" type="button" id="txt-paste-save">粘贴文本为附件</button></div>
          <textarea class="input mt-8" id="txt-content" rows="3" placeholder="也可以直接粘贴脱敏后的请求/响应文本…"></textarea>
          <div class="evidence-list" id="txt-list">${attachmentsHtml}</div>
        </div>
        <div class="upload-card">
          <h3>原始截图</h3><p class="u-sub">只接受真实 PNG/JPEG 原样本（≤8MB）；支持拖放/多选。每张图记录来源 URL、采集时间与 SHA-256。</p>
          <label class="dropzone" id="shot-drop"><input type="file" id="shot-file" accept="image/png,image/jpeg" multiple><strong>选择或拖入原始 PNG/JPEG</strong><span>不裁剪 · 不压缩 · 不转码 · 不生成</span></label>
          <div class="form-grid mt-12">
            <div class="field span-2"><label>来源 URL</label><input class="input input-sm" id="shot-source" value="${esc(sm.source_url || '')}" placeholder="这张截图对应的真实页面/请求 URL"></div>
            <div class="field"><label>采集时间</label><input class="input input-sm" id="shot-time" value="${esc(sm.captured_at || '')}" placeholder="YYYY-MM-DD HH:mm:ss"></div>
            <div class="field"><label>备注</label><input class="input input-sm" id="shot-note" value="${esc(sm.note || '')}" placeholder="例如：匿名访问响应字段"></div>
          </div>
        </div>
      </div>
      <div class="section-head"><h2>截图画廊</h2><p>原图只读 · 点击缩略图查看原图</p></div>
      <div class="gallery" id="shot-gallery">${imagesHtml}</div>`;
  }
  function vulnQaHtml(m) {
    const qa = m.qa || {};
    const done = QA_DEFS.filter(([k]) => !!qa[k]).length;
    return `<div class="card mb-12"><div class="flex-between"><div><strong>9 问验证门</strong><p class="muted small" style="margin:2px 0 0">逐条确认并保存；全过只表示自检通过，仍需人工复核。Q6 是一票否决。</p></div><span class="chip ${done === 9 ? 'green' : 'amber'}">${done}/9 已确认</span></div></div>
      <div class="card"><div class="checks-grid">${QA_DEFS.map(([k, title, desc]) => `<label class="check-item"><input type="checkbox" data-qa="${k}" ${qa[k] ? 'checked' : ''}><span><span class="ci-title">${esc(title)}</span><span class="ci-desc" style="display:block">${esc(desc)}</span></span></label>`).join('')}</div>
        <div class="field mt-16"><label for="qa-note">备注 / 缺失项</label><textarea class="input" id="qa-note" rows="3" placeholder="例如：Q2 还缺独立会话复现；Q9 待查重…">${esc(qa.note || '')}</textarea></div>
        <div class="form-actions"><button class="btn btn-primary" type="button" id="qa-save">保存 9 问自检</button><span class="file-note">不会自动把状态改成“可提交”，由你人工决定。</span></div>
      </div>`;
  }
  async function saveVulnForm() {
    const form = qs('#vuln-form'); if (!form) return;
    const fd = {};
    const listFields = ['repro_steps', 'facts', 'inferences', 'hypotheses'];
    for (const el of Array.from(form.elements)) {
      if (!el.name) continue;
      let val = el.value;
      if (listFields.includes(el.name)) val = val.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
      else val = typeof val === 'string' ? val.trim() : val;
      fd[el.name] = val;
    }
    try {
      const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}`, { method: 'PATCH', body: fd });
      S.vulnData = res; await refreshCase(); renderShell(); renderView(); toast('结构化信息已保存');
    } catch (e) { showError(e); }
  }
  async function generateVulnReport() {
    if (!S.vulnData) return;
    if (S.vulnData.report.trim() && !confirm('从结构化字段重新生成正文会覆盖当前 report.md，继续？')) return;
    try {
      const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/render`, { method: 'POST', body: { template: S.vulnData.meta.template } });
      S.vulnData = res; S.vulnTab = 'report'; S.reportDraft = res.report; S.reportDirty = false; S.reportPreview = false; await refreshCase(); renderShell(); renderView(); toast('正文已按模板生成；未填写项保留占位');
    } catch (e) { showError(e); }
  }
  async function saveVulnReport() {
    try {
      const content = qs('#report-editor') ? qs('#report-editor').value : (S.reportDraft ?? S.vulnData.report);
      const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/report`, { method: 'PUT', body: { content } });
      S.vulnData = res; S.reportDraft = res.report; S.reportDirty = false; await refreshCase(); renderShell(); renderView(); toast('report.md 已保存');
    } catch (e) { showError(e); }
  }
  async function verifyVuln() {
    if (!S.vulnId) return;
    try {
      const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/verify`, { method: 'POST', body: {} });
      S.verifyResult = res; S.vulnTab = 'evidence'; renderShell(); renderView(); toast(res.ok ? '完整性校验通过' : '完整性校验失败，请查看详情', res.ok ? 'ok' : 'err');
    } catch (e) { showError(e); }
  }
  async function exportVuln() {
    try {
      const res = await fetchBlob(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/export`, { method: 'POST', body: {} });
      const blob = await res.blob();
      const cd = res.headers.get('content-disposition') || '';
      let filename = `${(S.vulnData.meta.title || '漏洞报告').replace(/[\\/:*?"<>|]/g, '_')}.zip`;
      const star = /filename\*=UTF-8''([^;]+)/i.exec(cd); if (star) { try { filename = decodeURIComponent(star[1]); } catch (_) { /* ignore */ } }
      triggerDownload(blob, filename); toast('漏洞包已导出，提交前请最后人工复核');
    } catch (e) { showError(e); }
  }
  async function downloadEvidence(name, kind, view = false) {
    try {
      const res = await fetchBlob(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/file?kind=${encodeURIComponent(kind)}&name=${encodeURIComponent(name)}`);
      const blob = await res.blob();
      if (view) {
        if (kind === 'attachment') {
          const text = await blob.text();
          openModal({ title: name, body: `<pre class="log-box" style="max-height:65vh">${esc(text)}</pre>`, wide: true });
        } else {
          const url = URL.createObjectURL(blob);
          openModal({ title: name, body: `<img class="preview-img" src="${url}" alt="${esc(name)}">`, wide: true, onMount: (root, close) => { root.addEventListener('click', (e) => { if (e.target.id === 'modal-close' || e.target.id === 'modal-backdrop') URL.revokeObjectURL(url); }); } });
          setTimeout(() => URL.revokeObjectURL(url), 10 * 60 * 1000);
        }
      } else triggerDownload(blob, name);
    } catch (e) { showError(e); }
  }
  async function uploadTxtFiles(files) {
    const list = Array.from(files || []); if (!list.length) return;
    let last = null;
    for (const file of list) {
      try {
        if (!file.name.toLowerCase().endsWith('.txt')) { toast(`${file.name}：txt 附件仅接受 .txt`, 'err'); continue; }
        if (file.size > 2 * 1024 * 1024) { toast(`${file.name}：超过 2MB 上限`, 'err'); continue; }
        const content_b64 = await fileToB64(file);
        last = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/attachments`, { method: 'POST', body: { filename: file.name, content_b64 } });
        toast(`${file.name}：已入库${last.deduped ? '（同内容已存在）' : ''}`);
      } catch (e) { showError(e); }
    }
    if (last) { S.vulnData = last; await refreshCase(); renderShell(); renderView(); }
  }
  async function uploadShotFiles(files) {
    const list = Array.from(files || []); if (!list.length) return;
    const sm = S.shotMeta || { source_url: '', captured_at: nowLocal(), note: '' };
    if (qs('#shot-source')) sm.source_url = qs('#shot-source').value.trim();
    if (qs('#shot-time')) sm.captured_at = qs('#shot-time').value.trim();
    if (qs('#shot-note')) sm.note = qs('#shot-note').value.trim();
    S.shotMeta = sm;
    let last = null;
    for (const file of list) {
      try {
        if (!/\.(png|jpe?g)$/i.test(file.name)) { toast(`${file.name}：只接受原始 PNG/JPEG`, 'err'); continue; }
        if (file.size > 8 * 1024 * 1024) { toast(`${file.name}：超过 8MB 上限`, 'err'); continue; }
        const content_b64 = await fileToB64(file);
        last = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/screenshots`, { method: 'POST', body: { filename: file.name, content_b64, source_url: sm.source_url, captured_at: sm.captured_at, note: sm.note } });
        toast(`${file.name}：原图已入库${last.deduped ? '（同内容已存在）' : ''}`);
      } catch (e) { showError(e); }
    }
    if (last) { S.vulnData = last; await refreshCase(); renderShell(); renderView(); }
  }
  function revokeGalleryUrls() {
    S.galleryUrls.forEach((u) => { try { URL.revokeObjectURL(u); } catch (_) { /* ignore */ } });
    S.galleryUrls = [];
  }
  async function loadGalleryImages() {
    const imgs = qsa('[data-shot-name]'); if (!imgs.length) return;
    revokeGalleryUrls();
    for (const img of imgs) {
      const name = img.dataset.shotName;
      try {
        const res = await fetchBlob(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/file?kind=image&name=${encodeURIComponent(name)}`);
        const blob = await res.blob(); const url = URL.createObjectURL(blob); S.galleryUrls.push(url);
        img.src = url + `#${Date.now()}`;
        img.addEventListener('click', () => {
          openModal({ title: name, body: `<img class="preview-img" src="${url}" alt="${esc(name)}">`, wide: true });
        }, { once: true });
      } catch (e) { img.alt = '原图加载失败：' + e.message; }
    }
  }

  // ------------------------------------------------------------------ OPS mode
  function selectOptions(values, current, emptyLabel = '未填') {
    return values.map((v) => {
      const value = Array.isArray(v) ? v[0] : v;
      const label = Array.isArray(v) ? v[1] : (value === '' ? emptyLabel : value);
      return `<option value="${esc(value)}" ${String(value) === String(current ?? '') ? 'selected' : ''}>${esc(label)}</option>`;
    }).join('');
  }
  function progressHtml(pct, cls = '') {
    const value = Math.max(0, Math.min(100, Number(pct || 0)));
    return `<div class="progress ${cls}"><span style="width:${value}%"></span></div>`;
  }
  function opsAssetLabel(asset) { return asset.label || asset.url || asset.id; }
  function renderOpsOverview() {
    if (!S.caseId) return noCaseState('还没有项目', '新建项目并选择“运维版”，从资产台账与 12 域基线巡检开始；已有漏洞版项目也可直接切换模式，数据共用。');
    if (!S.opsData) return '<div class="card"><p class="muted">正在加载运维数据…</p></div>';
    const c = S.caseData.case, o = S.opsData, s = o.summary || {};
    const assets = S.caseData.assets || [], issues = o.issues || [];
    const coreCount = assets.filter((a) => a.criticality === '核心').length;
    const openIssues = issues.filter((i) => !OPS_CLOSED_STATUSES.includes(i.status));
    const actions = [];
    if (!assets.length) {
      actions.push(['先建资产台账', '在“资产与巡检”登记资产或导入 AutoSRC 运行结果，补齐负责人、关键度、环境、备份与监控字段。']);
    } else {
      if ((s.assets_owned || 0) < (s.assets_total || 0)) actions.push(['补齐资产负责人', `${s.assets_total - s.assets_owned} 个资产缺少负责人；核心/重要资产必须明确到人。`]);
      if ((s.assets_classified || 0) < (s.assets_total || 0)) actions.push(['完成关键度分级', `${s.assets_total - s.assets_classified} 个资产未分级；没有关键度就无法排修复优先级。`]);
      if ((s.assets_backup || 0) < (s.assets_total || 0) || (s.assets_monitoring || 0) < (s.assets_total || 0)) actions.push(['核对备份与监控覆盖', `备份已启用 ${s.assets_backup || 0}/${s.assets_total}，监控已启用 ${s.assets_monitoring || 0}/${s.assets_total}。`]);
    }
    if (s.checks_todo > 0) actions.push(['完成基线巡检', `12 域 36 项巡检还剩 ${s.checks_todo} 项未检查；未检查不能当作正常。`]);
    if (s.checks_issue > 0) actions.push(['异常巡检项转整改', `有 ${s.checks_issue} 项巡检为异常；确认证据后转为整改项并指定责任人、期限。`]);
    const lowComp = openIssues.filter((i) => (i.completeness_pct || 0) < 100);
    if (lowComp.length) actions.push(['完善整改闭环', `${lowComp.length} 个未关闭整改项未过全部 8 门；最低完整度 ${Math.min(...lowComp.map((i) => i.completeness_pct || 0))}%。`]);
    if (s.overdue > 0) actions.push(['处理逾期整改', `${s.overdue} 个未关闭整改项已超过计划完成时间；按升级路径处理。`]);
    if (s.high_open > 0) actions.push(['优先处理 P0/P1', `仍有 ${s.high_open} 个 P0/P1 未关闭，优先处理公网核心资产与备份/账号风险。`]);
    if (!actions.length) actions.push(['保持并复盘', '资产、巡检与整改闭环均完整；导出整改单，安排下一轮复核与演练。']);
    const top = actions.slice(0, 5);
    const openSorted = openIssues.slice().sort((a, b) => (OPS_PRIORITIES.indexOf(a.priority) + 1 || 9) - (OPS_PRIORITIES.indexOf(b.priority) + 1 || 9) || (a.completeness_pct || 0) - (b.completeness_pct || 0));
    const statusRows = OPS_ISSUE_STATUSES.map((st) => ({ status: st, count: (s.by_status || {})[st] || 0 })).filter((x) => x.count > 0);
    const metrics = [
      ['负责人覆盖', s.assets_owned || 0, s.assets_total || 0, 'accent'],
      ['关键度分级', s.assets_classified || 0, s.assets_total || 0, 'accent'],
      ['环境已确认', s.assets_env_known || 0, s.assets_total || 0, 'blue'],
      ['备份已启用', s.assets_backup || 0, s.assets_total || 0, 'amber'],
      ['监控已启用', s.assets_monitoring || 0, s.assets_total || 0, 'amber'],
      ['最近检查已登记', s.assets_checked || 0, s.assets_total || 0, 'blue'],
    ];
    return `
      <div class="hero">
        <div class="hero-kicker">OPS MODE · 运维版</div>
        <div class="hero-meta"><span class="chip amber">全面 · 深度 · 整改闭环</span><span class="chip">更新于 ${esc(fmtTime(c.updated_at))}</span><span class="chip">资产 ${s.assets_total || 0} · 巡检 ${s.checks_done || 0}/${s.checks_total || 0} · 未关闭整改 ${s.open_issues || 0}</span></div>
        <h2>${esc(c.name)} · 运维总览</h2>
        <p>从资产台账到 12 域基线巡检，再到带完整修复、回滚与验证的整改闭环。衡量标准是覆盖与修复完整性，不是请求数量。</p>
        <div class="hero-actions">
          <button class="btn btn-primary" type="button" data-go="ops_assets">资产与巡检</button>
          <button class="btn" type="button" data-go="ops_risks">风险与修复</button>
          <button class="btn btn-ghost" type="button" data-go="ops_playbook">运维知识库</button>
          <button class="btn btn-ghost" type="button" data-go="ai">问 AI 助手</button>
        </div>
      </div>
      <div class="stat-grid ops">
        <div class="stat-card"><div class="num accent">${s.assets_total || 0}</div><div class="label">资产（核心 ${coreCount}）</div></div>
        <div class="stat-card"><div class="num">${s.coverage_pct || 0}%</div><div class="label">巡检覆盖 · ${s.checks_done || 0}/${s.checks_total || 0}</div></div>
        <div class="stat-card"><div class="num ${s.checks_issue ? 'warn-text' : ''}">${s.checks_issue || 0}</div><div class="label">巡检异常项</div></div>
        <div class="stat-card"><div class="num">${s.open_issues || 0}</div><div class="label">未关闭整改 · P0/P1 ${s.high_open || 0}</div></div>
        <div class="stat-card"><div class="num ${(s.avg_completeness || 0) < 100 ? 'warn-text' : ''}">${s.avg_completeness || 0}%</div><div class="label">未关闭项平均闭环</div></div>
        <div class="stat-card"><div class="num ${s.overdue ? 'danger-text' : ''}">${s.overdue || 0}</div><div class="label">逾期整改</div></div>
      </div>
      <div class="ops-overview-grid">
        <div class="stack">
          <div class="card">
            <div class="card-title">下一步建议 <span class="subtle">按当前运维指标动态生成</span></div>
            <div class="next-list">${top.map(([title, desc], idx) => `<div class="next-item"><span class="next-num">${idx + 1}</span><div><strong>${esc(title)}</strong><p>${esc(desc)}</p></div></div>`).join('')}</div>
          </div>
          <div class="card">
            <div class="card-title">未关闭整改项 <span class="subtle">${openIssues.length} 个；按优先级与完整度排序</span></div>
            ${openSorted.length ? `<div class="next-list">${openSorted.slice(0, 6).map((i) => `<div class="next-item" style="cursor:pointer" data-ops-open-issue="${esc(i.id)}"><span class="next-num">${i.completeness_pct || 0}</span><div class="grow"><div class="flex flex-wrap" style="gap:6px">${prioBadge(i.priority)}<span class="chip">${esc(i.status)}</span><span class="chip">${esc(i.category || '其他')}</span></div><strong style="display:block;margin-top:4px">${esc(i.title)}</strong><p>${esc(i.asset || '未关联资产')} · 负责人 ${esc(i.owner || '未填')} · 到期 ${esc(i.due_date || '未填')} · 闭环 ${i.gates_done || 0}/8</p>${progressHtml(i.completeness_pct || 0, (i.completeness_pct || 0) < 100 ? 'amber' : 'green')}</div></div>`).join('')}</div>` : '<p class="muted small" style="margin:0">没有未关闭整改项。可在“风险与修复”新建，或把巡检异常项转为整改项。</p>'}
            <div class="form-actions"><button class="btn btn-primary btn-sm" type="button" id="ops-overview-new-issue">＋ 新建整改项</button><button class="btn btn-ghost btn-sm" type="button" data-go="ops_risks">打开整改台账</button></div>
          </div>
          <div class="card">
            <div class="card-title">整改状态分布 <span class="subtle">共 ${s.issues_total || 0} 个整改项</span></div>
            ${statusRows.length ? `<div class="metric-row">${statusRows.map((r) => `<div class="metric-line"><span>${esc(r.status)}</span><strong>${r.count}</strong></div>${progressHtml(s.issues_total ? Math.round(r.count / s.issues_total * 100) : 0, r.status === '已完成' ? 'green' : (r.status === '待评估' || r.status === '已搁置') ? 'amber' : 'blue')}`).join('')}</div>` : '<p class="muted small" style="margin:0">尚无整改项。</p>'}
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-title">资产台账完整度 <span class="subtle">运维覆盖率基础</span></div>
            <div class="metric-row">${metrics.map(([label, count, total, cls]) => { const pct = total ? Math.round(count / total * 100) : 0; return `<div class="metric-line"><span>${esc(label)}</span><strong>${count}/${total} · ${pct}%</strong></div>${progressHtml(pct, pct < 50 ? 'red' : pct < 100 ? 'amber' : 'green')}`; }).join('')}</div>
          </div>
          <div class="card">
            <div class="card-title">基线巡检覆盖 <span class="subtle">异常 ${s.checks_issue || 0} · 不适用 ${s.checks_na || 0}</span></div>
            <div>${(s.domains || []).map((d) => `<div class="domain-row"><span class="d-name">${esc(d.name)}</span>${progressHtml(d.coverage_pct || 0, d.issue > 0 ? 'red' : (d.coverage_pct === 100 ? 'green' : 'amber'))}<span class="d-num">${d.done}/${d.total}${d.issue ? ` · 异常${d.issue}` : ''}</span></div>`).join('')}</div>
            <div class="form-actions"><button class="btn btn-ghost btn-sm" type="button" data-go="ops_assets">去完成巡检</button></div>
          </div>
        </div>
      </div>`;
  }

  function opsFilteredAssets() {
    const f = S.opsAssetFilter || {};
    const q = (f.q || '').trim().toLowerCase();
    return (S.caseData.assets || []).filter((a) => {
      if (q) {
        const hay = [a.label, a.url, a.owner, a.stack, a.version, a.ip, a.note, a.ops_note].join(' ').toLowerCase();
        if (!q.split(/\s+/).every((t) => hay.includes(t))) return false;
      }
      if (f.criticality && (a.criticality || '') !== f.criticality) return false;
      if (f.exposure && (a.exposure || '') !== f.exposure) return false;
      return true;
    });
  }
  function opsAssetsTableHtml() {
    const assets = opsFilteredAssets();
    if (!assets.length) return `<div class="table-empty">${(S.caseData.assets || []).length ? '没有符合筛选条件的资产。' : '还没有资产。先登记资产或导入 AutoSRC 运行结果，再补齐运维字段。'}</div>`;
    const critClass = (v) => v === '核心' ? 'red' : v === '重要' ? 'amber' : v === '一般' ? 'blue' : '';
    return `<div class="table-wrap"><table class="data"><thead><tr><th>资产</th><th>关键度 / 环境</th><th>负责人</th><th>暴露面</th><th>技术栈 / 版本</th><th>备份 / 监控</th><th>最近检查</th><th>操作</th></tr></thead><tbody>${assets.map((a) => `<tr>
      <td><strong>${esc(a.label || '')}</strong><div class="small muted mono">${esc(a.url || '')}</div></td>
      <td><span class="chip ${critClass(a.criticality)}">${esc(a.criticality || '未分级')}</span><div class="small muted" style="margin-top:3px">${esc(a.environment || '环境未填')}</div></td>
      <td>${a.owner ? esc(a.owner) : '<span class="warn-text">未填</span>'}</td>
      <td>${esc(a.exposure || '未知')}</td>
      <td>${esc(trunc(a.stack || '未填', 40))}<div class="small muted">${esc(a.version || '版本未填')}</div></td>
      <td><span class="chip ${a.backup === '已启用' ? 'green' : a.backup === '未启用' ? 'red' : ''}">备份 ${esc(a.backup || '未知')}</span><div class="small muted" style="margin-top:3px">监控 ${esc(a.monitoring || '未知')}</div></td>
      <td>${esc(a.last_checked || '未登记')}</td>
      <td><button class="btn btn-ghost btn-sm" type="button" data-ops-asset-edit="${esc(a.id)}">编辑</button></td>
    </tr>`).join('')}</tbody></table></div>`;
  }
  function opsAssetModal(assetId = null) {
    const existing = assetId ? (S.caseData.assets || []).find((a) => a.id === assetId) : null;
    const editing = !!existing;
    const a = existing || {};
    const body = `<form id="ops-asset-form" autocomplete="off"><div class="form-grid cols-3">
      ${editing ? `<div class="field span-3"><label>URL / 主机（登记后只读）</label><div class="dir-box">${esc(a.url || '')}</div></div>` : `<div class="field span-3"><label>URL / 主机 *</label><input class="input" id="oa-url" placeholder="https://… 或 host"></div>`}
      <div class="field span-2"><label>资产名称 *</label><input class="input" id="oa-label" value="${esc(a.label || '')}" maxlength="300"></div>
      <div class="field"><label>类型</label><select class="input" id="oa-kind">${selectOptions([['web', 'Web'], ['api', 'API'], ['domain', '域名'], ['ip', 'IP'], ['app', 'App'], ['miniprogram', '小程序'], ['service', '服务'], ['other', '其他']], a.kind || 'web')}</select></div>
      <div class="field"><label>负责人</label><input class="input" id="oa-owner" value="${esc(a.owner || '')}" placeholder="技术/业务责任人"></div>
      <div class="field"><label>环境</label><select class="input" id="oa-environment">${selectOptions(OPS_ENVS, a.environment || '', '未填')}</select></div>
      <div class="field"><label>关键度</label><select class="input" id="oa-criticality">${selectOptions(OPS_CRITICALITIES, a.criticality || '', '未分级')}</select></div>
      <div class="field"><label>暴露面</label><select class="input" id="oa-exposure">${selectOptions(OPS_EXPOSURES, a.exposure || '', '未知')}</select></div>
      <div class="field"><label>备份状态</label><select class="input" id="oa-backup">${selectOptions(OPS_BACKUP_STATES, a.backup || '', '未知')}</select></div>
      <div class="field"><label>监控状态</label><select class="input" id="oa-monitoring">${selectOptions(OPS_MONITOR_STATES, a.monitoring || '', '未知')}</select></div>
      <div class="field"><label>技术栈</label><input class="input" id="oa-stack" value="${esc(a.stack || '')}" placeholder="Nginx + Spring Boot"></div>
      <div class="field"><label>版本</label><input class="input" id="oa-version" value="${esc(a.version || '')}" placeholder="仅填写核实过的版本"></div>
      <div class="field"><label>操作系统</label><input class="input" id="oa-os" value="${esc(a.os || '')}" placeholder="Linux / Windows Server 2019"></div>
      <div class="field"><label>IP</label><input class="input" id="oa-ip" value="${esc(a.ip || '')}" placeholder="IPv4 / IPv6"></div>
      <div class="field"><label>端口</label><input class="input" id="oa-ports" value="${esc(a.ports || '')}" placeholder="443, 80"></div>
      <div class="field"><label>证书 / TLS 概况</label><input class="input" id="oa-tls" value="${esc(a.tls || '')}" placeholder="到期日 / 续期方式 / 配置"></div>
      <div class="field"><label>最近检查</label><input class="input" id="oa-last-checked" value="${esc(a.last_checked || '')}" placeholder="YYYY-MM-DD"></div>
      <div class="field"><label>台账状态</label><input class="input" id="oa-status" value="${esc(a.status || '待确认')}" placeholder="正常 / 待确认 / 已下线"></div>
      <div class="field span-3"><label>运维备注</label><textarea class="input" id="oa-ops-note" rows="2" placeholder="归属依据、依赖关系、已知例外与期限、责任人备注…">${esc(a.ops_note || '')}</textarea></div>
    </div></form>`;
    const foot = `<button class="btn btn-ghost" type="button" id="oa-cancel">取消</button><button class="btn btn-primary" type="button" id="oa-save">${editing ? '保存资产' : '登记资产'}</button>`;
    openModal({ title: editing ? '编辑资产（运维字段）' : '登记资产', body, foot, wide: true, onMount: (root, close) => {
      qs('#oa-cancel', root).onclick = close;
      qs('#oa-save', root).onclick = async () => {
        const label = qs('#oa-label', root).value.trim(); if (!label) { toast('请填写资产名称', 'err'); return; }
        const payload = {
          label, kind: qs('#oa-kind', root).value, owner: qs('#oa-owner', root).value.trim(), environment: qs('#oa-environment', root).value,
          criticality: qs('#oa-criticality', root).value, exposure: qs('#oa-exposure', root).value, backup: qs('#oa-backup', root).value,
          monitoring: qs('#oa-monitoring', root).value, stack: qs('#oa-stack', root).value.trim(), version: qs('#oa-version', root).value.trim(),
          os: qs('#oa-os', root).value.trim(), ip: qs('#oa-ip', root).value.trim(), ports: qs('#oa-ports', root).value.trim(),
          tls: qs('#oa-tls', root).value.trim(), last_checked: qs('#oa-last-checked', root).value.trim(), status: qs('#oa-status', root).value.trim() || '待确认',
          ops_note: qs('#oa-ops-note', root).value.trim(),
        };
        const btn = qs('#oa-save', root); btn.disabled = true; btn.textContent = '保存中…';
        try {
          if (editing) {
            await api(`/api/cases/${S.caseId}/assets/${encodeURIComponent(existing.id)}`, { method: 'PATCH', body: payload });
          } else {
            payload.url = qs('#oa-url', root).value.trim(); if (!payload.url) { btn.disabled = false; btn.textContent = '登记资产'; toast('请填写资产 URL/主机', 'err'); return; }
            await api(`/api/cases/${S.caseId}/assets`, { method: 'POST', body: payload });
          }
          close(); await refreshCase(true); rerenderPreserveScroll(); toast(editing ? '资产运维信息已保存' : '资产已登记');
        } catch (e) { btn.disabled = false; btn.textContent = editing ? '保存资产' : '登记资产'; showError(e); }
      };
    } });
  }
  function opsChecksHtml() {
    const checks = (S.opsData && S.opsData.checks) || [];
    const byId = Object.fromEntries(checks.map((c) => [c.id, c]));
    const domains = (S.opsKb && S.opsKb.domains) || [];
    if (!domains.length) return '<div class="table-empty">运维知识库未加载。</div>';
    const assetOptions = (S.caseData.assets || []).map((a) => `<option value="${esc(opsAssetLabel(a))}"></option>`).join('');
    return domains.map((d) => {
      const items = (d.checks || []).map((c) => byId[`${d.id}:${c.id}`]).filter(Boolean);
      if (!items.length) return '';
      const done = items.filter((c) => c.status !== 'todo').length, issues = items.filter((c) => c.status === 'issue').length;
      return `<div class="ops-check-domain">
        <div class="ops-check-domain-head"><strong>${esc(d.name)}</strong><span class="flex flex-wrap"><span class="chip ${issues ? 'red' : done === items.length ? 'green' : ''}">${done}/${items.length} 已检查</span>${issues ? `<span class="chip red">异常 ${issues}</span>` : ''}</span></div>
        ${items.map((c) => `<div class="ops-check-row status-${esc(c.status)}" data-ops-check-row="${esc(c.id)}">
          <div><div class="ops-check-title">${esc(c.title)}</div><div class="ops-check-detail">${esc(c.detail || '')}</div></div>
          <div class="ops-check-controls">
            <select class="input input-sm" data-ops-check-status>${selectOptions(OPS_CHECK_STATUSES, c.status, '未检查')}</select>
            <input class="input input-sm" data-ops-check-asset list="ops-check-asset-list" value="${esc(c.asset || '')}" placeholder="关联资产（可选）">
          </div>
          <div class="ops-check-note">
            <input class="input input-sm" data-ops-check-note value="${esc(c.note || '')}" placeholder="证据 / 说明 / 不适用理由">
            <div class="ops-check-actions"><button class="btn btn-ghost btn-sm" type="button" data-ops-check-save="${esc(c.id)}">保存</button>${c.status === 'issue' ? `<button class="btn btn-sm" type="button" data-ops-check-to-issue="${esc(c.id)}">转为整改项</button>` : ''}</div>
          </div>
        </div>`).join('')}
      </div>`;
    }).join('') + `<datalist id="ops-check-asset-list">${assetOptions}</datalist>`;
  }
  function opsAssetsBodyHtml() {
    const checks = (S.opsData && S.opsData.checks) || [];
    const done = checks.filter((c) => c.status !== 'todo').length, issues = checks.filter((c) => c.status === 'issue').length;
    return `<div class="section-head"><h2>资产台账</h2><p>${opsFilteredAssets().length}/${(S.caseData.assets || []).length} 项 · 运维字段是后续分级与整改责任的基础</p></div>
      ${opsAssetsTableHtml()}
      <div class="section-head"><h2>基线巡检</h2><p>12 域 36 项 · 已检查 ${done}/${checks.length} · 异常 ${issues} · “未检查”不等于正常</p></div>
      <div id="ops-checks-container">${opsChecksHtml()}</div>`;
  }
  function renderOpsAssets() {
    if (!S.caseId) return noCaseState('还没有项目', '新建项目并选择“运维版”，登记资产、补全运维字段并完成基线巡检。');
    if (!S.opsData) return '<div class="card"><p class="muted">正在加载运维数据…</p></div>';
    const s = S.opsData.summary || {};
    const f = S.opsAssetFilter || {};
    return `<div class="ops-assets-head">
        <div class="ops-summary-row" style="margin-bottom:0">
          <span class="chip accent">资产 ${s.assets_total || 0}</span><span class="chip">负责人 ${s.assets_owned || 0}/${s.assets_total || 0}</span><span class="chip">已分级 ${s.assets_classified || 0}/${s.assets_total || 0}</span><span class="chip">备份已启用 ${s.assets_backup || 0}</span><span class="chip">监控已启用 ${s.assets_monitoring || 0}</span><span class="chip amber">巡检覆盖 ${s.coverage_pct || 0}%</span><span class="chip ${s.checks_issue ? 'red' : ''}">巡检异常 ${s.checks_issue || 0}</span>
        </div>
        <div class="flex flex-wrap"><button class="btn btn-primary btn-sm" type="button" id="ops-asset-add">＋ 登记资产</button><button class="btn btn-ghost btn-sm" type="button" data-go="ops_risks">风险与修复</button></div>
      </div>
      <div class="card compact mb-12">
        <div class="flex flex-between flex-wrap"><div class="flex flex-wrap">
          <input class="input input-sm" id="ops-asset-q" value="${esc(f.q || '')}" placeholder="搜索资产 / 负责人 / 版本 / IP" style="min-width:220px">
          <select class="input input-sm" id="ops-asset-crit" style="width:130px">${selectOptions([['', '全部关键度'], ...OPS_CRITICALITIES.filter((x) => x).map((x) => [x, x])], f.criticality || '')}</select>
          <select class="input input-sm" id="ops-asset-exp" style="width:130px">${selectOptions([['', '全部暴露面'], ...OPS_EXPOSURES.filter((x) => x).map((x) => [x, x])], f.exposure || '')}</select>
        </div><div class="inline-form" style="flex:1;justify-content:flex-end"><input class="input input-sm" id="ops-import-run" placeholder="导入 AutoSRC 运行：data/runs/… 或绝对路径" style="max-width:340px"><button class="btn btn-sm" type="button" id="ops-import-run-btn">导入</button></div></div>
      </div>
      <div id="ops-assets-body">${opsAssetsBodyHtml()}</div>`;
  }
  function renderOpsAssetsBody() {
    const box = qs('#ops-assets-body'); if (!box) return;
    box.innerHTML = opsAssetsBodyHtml();
    bindOpsAssetsBody();
  }
  function bindOpsAssetsBody() {
    qsa('[data-ops-asset-edit]').forEach((btn) => btn.addEventListener('click', () => opsAssetModal(btn.dataset.opsAssetEdit)));
    qsa('[data-ops-check-save]').forEach((btn) => btn.addEventListener('click', async () => {
      const row = btn.closest('[data-ops-check-row]'); if (!row) return;
      const payload = { status: qs('[data-ops-check-status]', row).value, asset: qs('[data-ops-check-asset]', row).value.trim(), note: qs('[data-ops-check-note]', row).value.trim() };
      btn.disabled = true; btn.textContent = '保存中…';
      try {
        await api(`/api/cases/${S.caseId}/ops/checks/${encodeURIComponent(btn.dataset.opsCheckSave)}`, { method: 'PATCH', body: payload });
        await refreshCase(true); rerenderPreserveScroll(); toast('巡检项已保存');
      } catch (e) { btn.disabled = false; btn.textContent = '保存'; showError(e); }
    }));
    qsa('[data-ops-check-to-issue]').forEach((btn) => btn.addEventListener('click', () => {
      const check = ((S.opsData && S.opsData.checks) || []).find((c) => c.id === btn.dataset.opsCheckToIssue); if (!check) return;
      const linkedAsset = (S.caseData.assets || []).find((a) => opsAssetLabel(a) === check.asset);
      openOpsIssueModal({ title: `整改：${check.title}`, category: check.domain, priority: 'P2', status: '待评估', asset: check.asset || '', asset_url: linkedAsset ? linkedAsset.url : '', problem: check.note || check.detail || '', evidence: `基线巡检：${check.domain} / ${check.title}${check.note ? '；' + check.note : ''}`, source: 'checklist' });
    }));
    const addEmpty = qs('#ops-checks-container .btn[data-empty-add]'); if (addEmpty) addEmpty.onclick = () => opsAssetModal(null);
  }
  function opsOpenIssueById(id) {
    S.opsSelectedIssueId = id;
    S.view = 'ops_risks'; sessionStorage.setItem('studio-view', 'ops_risks');
    renderShell(); renderView();
    const el = qs('#view'); if (el) el.scrollTop = 0;
  }

  function prioBadge(p) { const value = OPS_PRIORITIES.includes(p) ? p : 'P2'; return `<span class="prio prio-${value}">${value}</span>`; }
  function opsIssueFiltered() {
    const f = S.opsRiskFilter || {}; const q = (f.q || '').trim().toLowerCase();
    return ((S.opsData && S.opsData.issues) || []).filter((i) => {
      if (f.status && i.status !== f.status) return false;
      if (f.priority && i.priority !== f.priority) return false;
      if (q) {
        const hay = [i.title, i.category, i.asset, i.owner, i.problem, i.root_cause, i.sustainment].join(' ').toLowerCase();
        if (!q.split(/\s+/).every((t) => hay.includes(t))) return false;
      }
      return true;
    });
  }
  function renderOpsRisks() {
    if (!S.caseId) return noCaseState('还没有项目', '新建项目并选择“运维版”，在“风险与修复”里建立整改项，完整跟踪到验证与长期加固。');
    if (!S.opsData) return '<div class="card"><p class="muted">正在加载运维数据…</p></div>';
    const f = S.opsRiskFilter || {};
    const s = S.opsData.summary || {};
    return `<div class="ops-summary-row">
        <span class="chip accent">整改项 ${s.issues_total || 0}</span><span class="chip amber">未关闭 ${s.open_issues || 0}</span><span class="chip red">P0/P1 未关闭 ${s.high_open || 0}</span><span class="chip">平均闭环 ${s.avg_completeness || 0}%</span><span class="chip ${s.overdue ? 'red' : ''}">逾期 ${s.overdue || 0}</span><span class="chip green">已完成/接受 ${s.closed_issues || 0}</span>
      </div>
      <div class="ops-toolbar">
        <input class="input input-sm" id="ops-risk-q" value="${esc(f.q || '')}" placeholder="搜索标题 / 分类 / 资产 / 负责人" style="max-width:280px">
        <select class="input input-sm" id="ops-risk-status" style="width:150px">${selectOptions([['', '全部状态'], ...OPS_ISSUE_STATUSES.map((st) => [st, st])], f.status || '')}</select>
        <select class="input input-sm" id="ops-risk-priority" style="width:130px">${selectOptions([['', '全部优先级'], ...OPS_PRIORITIES.map((p) => [p, p])], f.priority || '')}</select>
        <span class="grow"></span>
        <button class="btn btn-primary btn-sm" type="button" id="ops-issue-add">＋ 新建整改项</button>
      </div>
      <div id="ops-risk-body">${opsRiskBodyHtml()}</div>`;
  }
  function opsRiskCardHtml(i) {
    const pct = i.completeness_pct || 0;
    return `<button type="button" class="ops-issue-card ${i.id === S.opsSelectedIssueId ? 'active' : ''}" data-ops-issue-id="${esc(i.id)}">
      <div class="ops-issue-top">${prioBadge(i.priority)}${sevBadge(i.severity)}<span class="chip">${esc(i.status)}</span></div>
      <div class="ops-issue-title">${esc(i.title || '未命名整改项')}</div>
      <div class="ops-issue-meta">${esc(i.category || '其他')} · ${esc(i.asset || '未关联资产')}<br>负责人 ${esc(i.owner || '未填')} · 到期 ${esc(i.due_date || '未填')}</div>
      <div class="ops-issue-progress">${progressHtml(pct, pct >= 100 ? 'green' : pct >= 50 ? 'amber' : 'red')}<div class="metric-line" style="margin-top:4px"><span>闭环 ${i.gates_done || 0}/8</span><strong>${pct}%</strong></div></div>
    </button>`;
  }
  function opsRiskBodyHtml() {
    const all = (S.opsData && S.opsData.issues) || [];
    const filtered = opsIssueFiltered();
    const selected = filtered.find((i) => i.id === S.opsSelectedIssueId) || filtered[0] || null;
    S.opsSelectedIssueId = selected ? selected.id : null;
    return `<div class="ops-risk-layout">
      <div class="ops-risk-list">${filtered.length ? filtered.map((i) => opsRiskCardHtml(i)).join('') : `<div class="table-empty">${all.length ? '没有符合筛选条件的整改项。' : '还没有整改项。点击“新建整改项”，或在“资产与巡检”中把异常项转为整改项。'}</div>`}</div>
      <div id="ops-issue-detail">${selected ? opsIssueDetailHtml(selected) : `<div class="card">${emptyState('选择或新建整改项', '每个整改项都有 8 个闭环门：范围、根因、目标、步骤、窗口/审批、回滚、复测、长期加固。')}</div>`}</div>
    </div>`;
  }
  function renderOpsRiskBody() {
    const box = qs('#ops-risk-body'); if (!box) return;
    box.innerHTML = opsRiskBodyHtml(); bindOpsRiskBody();
  }
  function opsIssueDetailHtml(i) {
    const gates = i.gates || {};
    const pct = i.completeness_pct || 0;
    const categories = ((S.opsKb && S.opsKb.domains) || []).map((d) => d.name);
    const vulns = (S.caseData.vulns) || [];
    const assets = (S.caseData.assets) || [];
    const sources = [['manual', '手工录入'], ['autosrc', 'AutoSRC 线索'], ['checklist', '基线巡检']];
    if (i.source && !sources.some(([v]) => v === i.source)) sources.push([i.source, i.source]);
    const linked = i.linked_vuln_id || '';
    const fld = (label, name, value, opts = {}) => `<div class="field${opts.span ? ' span-' + opts.span : ''}"><label>${esc(label)}</label>${opts.area ? `<textarea class="input" name="${esc(name)}" rows="${opts.rows || 3}" placeholder="${esc(opts.placeholder || '')}">${esc(value || '')}</textarea>` : `<input class="input" name="${esc(name)}" value="${esc(value || '')}" placeholder="${esc(opts.placeholder || '')}">`}${opts.hint ? `<span class="hint">${esc(opts.hint)}</span>` : ''}</div>`;
    const fsel = (label, name, value, options) => `<div class="field"><label>${esc(label)}</label><select class="input" name="${esc(name)}">${selectOptions(options, value ?? '')}</select></div>`;
    return `<div class="ops-issue-detail">
      <div class="ops-detail-head">
        <div><div class="flex flex-wrap" style="gap:6px">${prioBadge(i.priority)}${sevBadge(i.severity)}<span class="chip ${OPS_CLOSED_STATUSES.includes(i.status) ? 'green' : 'amber'}">${esc(i.status)}</span><span class="chip">闭环 ${i.gates_done || 0}/8 · ${pct}%</span></div><h2>${esc(i.title || '未命名整改项')}</h2></div>
        <div class="ops-detail-actions"><button class="btn btn-primary btn-sm" type="button" id="ops-issue-save">保存整改单</button><button class="btn btn-sm" type="button" id="ops-issue-preview">预览报告</button><button class="btn btn-ghost btn-sm" type="button" id="ops-issue-download">下载 .md</button><button class="btn btn-danger btn-sm" type="button" id="ops-issue-delete">删除</button></div>
      </div>
      ${progressHtml(pct, pct >= 100 ? 'green' : pct >= 50 ? 'amber' : 'red')}
      <form id="ops-issue-form" autocomplete="off" class="mt-16">
        <div class="card form-section"><h3>范围与责任人</h3><div class="form-grid cols-3">
          ${fld('标题 *', 'title', i.title, { span: 2, placeholder: '问题 + 对象 + 目标状态' })}
          <div class="field"><label>分类（可输入或选择）</label><input class="input" name="category" list="ops-cat-list" value="${esc(i.category || '')}" placeholder="运维域 / 其他"><datalist id="ops-cat-list">${categories.map((n) => `<option value="${esc(n)}"></option>`).join('')}</datalist></div>
          ${fsel('优先级', 'priority', i.priority, OPS_PRIORITIES.map((p) => [p, p]))}
          ${fsel('严重等级', 'severity', i.severity || '', SEVERITIES)}
          ${fsel('状态', 'status', i.status, OPS_ISSUE_STATUSES.map((st) => [st, st]))}
          <div class="field"><label>关联资产（可选）</label><input class="input" name="asset" list="ops-issue-asset-list" value="${esc(i.asset || '')}" placeholder="资产名称"><datalist id="ops-issue-asset-list">${assets.map((a) => `<option value="${esc(opsAssetLabel(a))}"></option>`).join('')}</datalist></div>
          ${fld('资产 URL / 位置', 'asset_url', i.asset_url, { placeholder: 'https://… 或配置路径' })}
          ${fld('整改责任人', 'owner', i.owner, { placeholder: '技术负责人 / 复核人' })}
          ${fld('计划完成', 'due_date', i.due_date, { placeholder: 'YYYY-MM-DD' })}
          <div class="field"><label>关联漏洞包（可选）</label><select class="input" name="linked_vuln_id"><option value="">不关联</option>${vulns.map((v) => `<option value="${esc(v.id)}" ${v.id === linked ? 'selected' : ''}>${esc(trunc(v.title, 40))}</option>`).join('')}</select></div>
          ${fsel('来源', 'source', i.source || 'manual', sources)}
        </div></div>
        <div class="card form-section"><h3>问题、影响与根因</h3><div class="form-grid">
          ${fld('现象描述', 'problem', i.problem, { area: true, rows: 3, span: 2, placeholder: '实际观察到的配置、版本、运行状态或流程缺口' })}
          ${fld('证据', 'evidence', i.evidence, { area: true, rows: 3, span: 2, placeholder: '脱敏后的配置片段、只读检查记录、日志/监控/备份记录…' })}
          ${fld('影响评估', 'impact', i.impact, { area: true, rows: 2, placeholder: '对可用性、完整性、保密性或合规的具体影响' })}
          ${fld('根因分析', 'root_cause', i.root_cause, { area: true, rows: 2, placeholder: '配置 / 流程 / 权限 / 版本原因，不猜未看到的内容' })}
        </div></div>
        <div class="card form-section"><h3>完整修复方案</h3><div class="form-grid">
          ${fld('整改目标与验收标准', 'remediation_goal', i.remediation_goal, { area: true, rows: 2, span: 2, placeholder: '目标状态、可量化验收口径、回归范围' })}
          ${fld('整改步骤（每行一步）', 'remediation_steps', (i.remediation_steps || []).join('\n'), { area: true, rows: 5, span: 2, placeholder: '前置检查 / 备份\n实施步骤\n验证与收尾' })}
          ${fld('变更影响、窗口与审批', 'change_impact', i.change_impact, { area: true, rows: 2, placeholder: '影响范围、低峰窗口、通知对象、审批人、紧急联系人' })}
          ${fld('回滚方案', 'rollback_plan', i.rollback_plan, { area: true, rows: 2, placeholder: '失败判定、回滚步骤、回滚验证、责任人' })}
          ${fld('验证方案', 'validation_plan', i.validation_plan, { area: true, rows: 2, placeholder: '复测命令/检查点、预期结果与判定标准' })}
          ${fld('验证 / 复测结果', 'verification_result', i.verification_result, { area: true, rows: 2, placeholder: '只写实际复测结果、时间、执行人' })}
          ${fld('长期加固与复盘', 'sustainment', i.sustainment, { area: true, rows: 2, span: 2, placeholder: '监控告警、基线固化、责任归属、复盘与复发预防' })}
        </div></div>
        <div class="card form-section"><h3>整改闭环自检 <span class="subtle" style="font-weight:400;color:var(--muted)">${i.gates_done || 0}/8 · ${pct}%</span></h3>
          <div class="ops-gates-grid">${OPS_GATES.map(([key, title, desc]) => `<label class="ops-gate"><input type="checkbox" data-ops-gate="${key}" ${gates[key] ? 'checked' : ''}><span><span class="g-title">${esc(title)}</span><span class="g-desc" style="display:block">${esc(desc)}</span></span></label>`).join('')}</div>
          <div class="field mt-12"><label>闭环备注 / 缺失项</label><textarea class="input" id="ops-gate-note" rows="2" placeholder="例如：回滚步骤待确认；验证结果待补测…">${esc(gates.note || '')}</textarea></div>
          <div class="form-actions"><button class="btn btn-primary" type="button" id="ops-issue-save-bottom">保存整改单</button><span class="file-note">标记“已完成”前需 8 门全部确认，并补齐现象、影响、根因、证据、目标、步骤、窗口/审批、回滚、验证方案与结果、长期加固和责任人。</span></div>
        </div>
      </form>
    </div>`;
  }
  async function opsIssuePayloadFromForm() {
    const form = qs('#ops-issue-form'); if (!form) return null;
    const payload = {};
    for (const el of Array.from(form.elements)) {
      if (!el.name) continue;
      payload[el.name] = el.name === 'remediation_steps' ? el.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean) : el.value;
    }
    const gates = { note: qs('#ops-gate-note') ? qs('#ops-gate-note').value : '' };
    OPS_GATES.forEach(([key]) => { const cb = qs(`[data-ops-gate="${key}"]`); gates[key] = !!(cb && cb.checked); });
    payload.gates = gates;
    return payload;
  }
  async function saveOpsIssueForm(options = {}) {
    if (!S.opsSelectedIssueId) return null;
    const payload = await opsIssuePayloadFromForm(); if (!payload) return null;
    if (!String(payload.title || '').trim()) { toast('请填写整改项标题', 'err'); return null; }
    const btn = qs('#ops-issue-save-bottom') || qs('#ops-issue-save'); const old = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
    try {
      const res = await api(`/api/cases/${S.caseId}/ops/issues/${encodeURIComponent(S.opsSelectedIssueId)}`, { method: 'PATCH', body: payload });
      S.opsSelectedIssueId = res.issue.id;
      await refreshCase(true);
      rerenderPreserveScroll();
      toast('整改单已保存并生成报告');
      if (options.preview) openOpsReportModal(res.issue);
      return res.issue;
    } catch (e) {
      showError(e);
      if (btn) { btn.disabled = false; btn.textContent = old; }
      return null;
    }
  }
  function openOpsReportModal(issue) {
    openModal({ title: `${issue.title || '整改项'} · 整改单预览`, wide: true, body: `<div class="markdown">${mdToHtml(issue.report || '')}</div>`, foot: `<button class="btn btn-ghost" type="button" id="ops-report-close">关闭</button><button class="btn btn-primary" type="button" id="ops-report-download">下载 .md</button>`, onMount: (root, close) => {
      qs('#ops-report-close', root).onclick = close;
      qs('#ops-report-download', root).onclick = () => downloadOpsReport(issue.id, issue.title);
    } });
  }
  async function downloadOpsReport(issueId, title) {
    try {
      const res = await fetchBlob(`/api/cases/${S.caseId}/ops/issues/${encodeURIComponent(issueId)}/report`);
      const blob = await res.blob();
      let filename = `${(title || '整改项').replace(/[\\/:*?"<>|]/g, '_')}-整改单.md`;
      const cd = res.headers.get('content-disposition') || '';
      const star = /filename\*=UTF-8''([^;]+)/i.exec(cd); if (star) { try { filename = decodeURIComponent(star[1]); } catch (_) { /* ignore */ } }
      triggerDownload(blob, filename); toast('整改单已下载');
    } catch (e) { showError(e); }
  }
  function openOpsIssueModal(prefill = {}) {
    if (!S.caseId) { toast('请先新建项目', 'err'); return; }
    const categories = ((S.opsKb && S.opsKb.domains) || []).map((d) => d.name);
    const assets = (S.caseData.assets) || [];
    const p = prefill || {};
    const body = `<form id="ops-new-issue-form" autocomplete="off"><div class="form-grid">
      <div class="field span-2"><label>整改项标题 *</label><input class="input" id="oi-title" value="${esc(p.title || '')}" placeholder="问题 + 对象 + 目标状态" maxlength="240"></div>
      <div class="field"><label>分类</label><input class="input" id="oi-category" list="oi-cat-list" value="${esc(p.category || '')}" placeholder="选择运维域或输入"><datalist id="oi-cat-list">${categories.map((n) => `<option value="${esc(n)}"></option>`).join('')}</datalist></div>
      <div class="field"><label>优先级</label><select class="input" id="oi-priority">${selectOptions(OPS_PRIORITIES.map((x) => [x, x]), p.priority || 'P2')}</select></div>
      <div class="field"><label>严重等级</label><select class="input" id="oi-severity">${selectOptions(SEVERITIES, p.severity || '')}</select></div>
      <div class="field"><label>状态</label><select class="input" id="oi-status">${selectOptions(OPS_ISSUE_STATUSES.map((x) => [x, x]), p.status || '待评估')}</select></div>
      <div class="field"><label>关联资产</label><input class="input" id="oi-asset" list="oi-asset-list" value="${esc(p.asset || '')}" placeholder="资产名称"><datalist id="oi-asset-list">${assets.map((a) => `<option value="${esc(opsAssetLabel(a))}"></option>`).join('')}</datalist></div>
      <div class="field"><label>负责人</label><input class="input" id="oi-owner" value="${esc(p.owner || '')}" placeholder="整改责任人"></div>
      <div class="field"><label>计划完成</label><input class="input" id="oi-due" value="${esc(p.due_date || '')}" placeholder="YYYY-MM-DD"></div>
      <div class="field"><label>资产 URL / 位置</label><input class="input" id="oi-asset-url" value="${esc(p.asset_url || '')}" placeholder="https://… 或配置路径"></div>
      <div class="field span-2"><label>现象 / 问题</label><textarea class="input" id="oi-problem" rows="3" placeholder="实际观察到的配置、版本、运行状态或流程缺口">${esc(p.problem || '')}</textarea></div>
      <div class="field span-2"><label>证据（可选，后续可补）</label><textarea class="input" id="oi-evidence" rows="2" placeholder="脱敏证据、记录位置或原图路径">${esc(p.evidence || '')}</textarea></div>
    </div></form>`;
    const foot = `<button class="btn btn-ghost" type="button" id="oi-cancel">取消</button><button class="btn btn-primary" type="button" id="oi-create">创建整改项</button>`;
    openModal({ title: '新建运维整改项', body, foot, onMount: (root, close) => {
      qs('#oi-cancel', root).onclick = close;
      qs('#oi-create', root).onclick = async () => {
        const title = qs('#oi-title', root).value.trim(); if (!title) { toast('请填写整改项标题', 'err'); return; }
        const btn = qs('#oi-create', root); btn.disabled = true; btn.textContent = '创建中…';
        try {
          const res = await api(`/api/cases/${S.caseId}/ops/issues`, { method: 'POST', body: {
            title, category: qs('#oi-category', root).value.trim() || '其他', priority: qs('#oi-priority', root).value, severity: qs('#oi-severity', root).value,
            status: qs('#oi-status', root).value, asset: qs('#oi-asset', root).value.trim(), asset_url: qs('#oi-asset-url', root).value.trim(),
            owner: qs('#oi-owner', root).value.trim(), due_date: qs('#oi-due', root).value.trim(), problem: qs('#oi-problem', root).value.trim(),
            evidence: qs('#oi-evidence', root).value.trim(), source: p.source || 'manual',
          } });
          close(); await refreshCase(true);
          S.opsSelectedIssueId = res.issue.id; S.view = 'ops_risks'; sessionStorage.setItem('studio-view', 'ops_risks');
          renderShell(); renderView(); const el = qs('#view'); if (el) el.scrollTop = 0;
          toast('整改项已创建，继续完善修复方案与 8 个闭环门');
        } catch (e) { btn.disabled = false; btn.textContent = '创建整改项'; showError(e); }
      };
    } });
  }
  function bindOpsRiskBody() {
    qsa('[data-ops-issue-id]').forEach((btn) => btn.addEventListener('click', () => { S.opsSelectedIssueId = btn.dataset.opsIssueId; renderOpsRiskBody(); }));
    const save = qs('#ops-issue-save'); if (save) save.onclick = () => saveOpsIssueForm();
    const saveBottom = qs('#ops-issue-save-bottom'); if (saveBottom) saveBottom.onclick = () => saveOpsIssueForm();
    const preview = qs('#ops-issue-preview'); if (preview) preview.onclick = () => saveOpsIssueForm({ preview: true });
    const download = qs('#ops-issue-download'); if (download) download.onclick = () => { const issue = ((S.opsData && S.opsData.issues) || []).find((i) => i.id === S.opsSelectedIssueId); if (issue) downloadOpsReport(issue.id, issue.title); };
    const del = qs('#ops-issue-delete'); if (del) del.onclick = async () => {
      if (!confirm('删除这个整改项及其整改单文件？')) return;
      try {
        await api(`/api/cases/${S.caseId}/ops/issues/${encodeURIComponent(S.opsSelectedIssueId)}`, { method: 'DELETE' });
        S.opsSelectedIssueId = null; await refreshCase(true); rerenderPreserveScroll(); toast('整改项已删除');
      } catch (e) { showError(e); }
    };
  }
  function opsKbFiltered() {
    const q = (S.opsPlaybookQuery || '').trim().toLowerCase();
    const domains = (S.opsKb && S.opsKb.domains) || [];
    if (!q) return domains;
    return domains.filter((d) => {
      const hay = JSON.stringify(d).toLowerCase();
      return q.split(/\s+/).every((t) => hay.includes(t));
    });
  }
  function renderOpsPlaybook() {
    const total = (S.opsKb && S.opsKb.domains) || [];
    const count = opsKbFiltered().length;
    return `<div class="ops-toolbar">
        <div class="grow" style="min-width:240px"><input class="input" id="ops-kb-search" value="${esc(S.opsPlaybookQuery || '')}" placeholder="搜索运维域 / 深查对象 / 修复步骤，例如：MFA、备份恢复、证书、容器…" autocomplete="off"></div>
        <span class="chip amber">${count}/${total.length} 个运维域</span>
        <button class="btn btn-ghost btn-sm" type="button" data-go="workflows">运维版工作流</button>
      </div>
      <div id="ops-kb-body">${opsKbBodyHtml()}</div>`;
  }
  function renderOpsKbBody() {
    const box = qs('#ops-kb-body'); if (!box) return;
    box.innerHTML = opsKbBodyHtml(); bindOpsKbBody();
  }
  function opsKbBodyHtml() {
    const items = opsKbFiltered();
    if (!items.length) return `<div class="card">${emptyState('没有匹配的运维域', '换个关键词，例如 MFA、备份、证书、日志、容器、第三方。')}</div>`;
    if (!S.opsPlaybookSelected || !items.some((d) => d.id === S.opsPlaybookSelected)) S.opsPlaybookSelected = items[0].id;
    const selected = items.find((d) => d.id === S.opsPlaybookSelected) || items[0];
    const ul = (arr) => `<ul>${(arr || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
    const rem = selected.remediation || {};
    return `<div class="playbook-layout">
      <div class="card-list">${items.map((d) => `<button type="button" class="domain-card ${d.id === selected.id ? 'active' : ''}" data-ops-domain="${esc(d.id)}"><strong>${esc(d.name)}</strong><span>${esc(d.summary)}</span></button>`).join('')}</div>
      <div class="tech-detail">
        <div class="flex-between" style="align-items:flex-start;gap:12px"><div><h2>${esc(selected.name)}</h2><div class="chip amber">运维域 · ${(selected.checks || []).length} 项基线检查</div></div><button class="btn btn-primary btn-sm" type="button" data-ops-kb-issue="${esc(selected.id)}">＋ 新建整改项</button></div>
        <p class="summary">${esc(selected.summary || '')}</p>
        <div class="detail-block"><h3>在哪里查</h3>${ul(selected.where)}</div>
        <div class="detail-block"><h3>深度检查（再加一层）</h3>${ul(selected.deep_checks)}</div>
        <div class="detail-block"><h3>证据清单</h3>${ul(selected.evidence)}</div>
        <div class="detail-block"><h3>基线巡检项（运维版巡检清单）</h3>${ul((selected.checks || []).map((c) => `${c.title}：${c.detail}`))}</div>
        <div class="detail-block"><h3>完整修复方案</h3>
          <div class="bottleneck-box"><h4>整改目标</h4><p class="sub" style="margin:0">${esc(rem.goal || '')}</p></div>
          <div class="bottleneck-box"><h4>实施步骤</h4><ol>${(rem.steps || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
          <div class="bottleneck-box"><h4>验证与验收</h4>${ul(rem.validation)}</div>
          <div class="bottleneck-box"><h4>回滚与风险控制</h4>${ul(rem.rollback)}</div>
          <div class="bottleneck-box"><h4>长期加固</h4>${ul(rem.sustainment)}</div>
        </div>
      </div>
    </div>`;
  }
  function bindOpsKbBody() {
    qsa('[data-ops-domain]').forEach((btn) => btn.addEventListener('click', () => { S.opsPlaybookSelected = btn.dataset.opsDomain; renderOpsKbBody(); }));
    qsa('[data-ops-kb-issue]').forEach((btn) => btn.addEventListener('click', () => {
      const d = ((S.opsKb && S.opsKb.domains) || []).find((x) => x.id === btn.dataset.opsKbIssue); if (!d) return;
      openOpsIssueModal({ title: `整改：${d.name} 基线缺口`, category: d.name, priority: 'P2', status: '待评估', problem: d.summary || '', source: 'manual' });
    }));
  }

  // ------------------------------------------------------------------ OpenAI-compatible models
  function ensureAiProviderSelection() {
    if (!Array.isArray(S.providers)) S.providers = [];
    if (S.aiProviderId && S.providers.some((p) => p.id === S.aiProviderId)) { sessionStorage.setItem('studio-ai-provider', S.aiProviderId); return S.aiProviderId; }
    const stored = sessionStorage.getItem('studio-ai-provider');
    S.aiProviderId = stored && S.providers.some((p) => p.id === stored) ? stored : (S.providers[0] ? S.providers[0].id : null);
    if (S.aiProviderId) sessionStorage.setItem('studio-ai-provider', S.aiProviderId); else sessionStorage.removeItem('studio-ai-provider');
    return S.aiProviderId;
  }
  async function loadProviders(silent = false) {
    try {
      const res = await api('/api/ai/providers');
      S.providers = res.providers || [];
      ensureAiProviderSelection();
      return true;
    } catch (e) { if (!silent) showError(e); return false; }
  }
  async function loadAiChat(cid) {
    try {
      const res = await api(`/api/cases/${encodeURIComponent(cid)}/ai`);
      if (S.caseId === cid) {
        S.aiMessages = Array.isArray(res.messages) ? res.messages : [];
        S.aiChatLoadedFor = cid;
        S.aiDraft = '';
      }
    } catch (e) {
      if (S.caseId === cid) { S.aiMessages = []; S.aiChatLoadedFor = cid; }
      showError(e);
    }
  }
  async function saveAiChat() {
    if (!S.caseId) return;
    try {
      await api(`/api/cases/${encodeURIComponent(S.caseId)}/ai`, { method: 'PUT', body: { messages: S.aiMessages.map((m) => ({ role: m.role, content: m.content, ts: m.ts || '' })) } });
    } catch (e) { toast('AI 对话保存失败：' + (e.message || e), 'err'); }
  }
  function providerStatusHtml(p) {
    if (p.last_test_ok === true) return `<span class="provider-status ok">连接成功 · ${p.last_test_models || 0} 个模型 · ${esc(fmtTime(p.last_test_at))}</span>`;
    if (p.last_test_ok === false) return `<span class="provider-status bad">上次测试失败：${esc(trunc(p.last_test_error || '', 140))}</span>`;
    return '<span class="provider-status">尚未测试连接</span>';
  }
  function aiSettingsHtml() {
    const list = S.providers || [];
    const rows = list.map((p) => `<div class="provider-row">
      <div class="grow">
        <div class="provider-name">${esc(p.name)} <span class="chip ${p.has_key ? 'green' : 'amber'}">${p.has_key ? `Key •••• ${esc(p.key_hint)}` : '未保存 Key'}</span></div>
        <div class="provider-sub"><span class="mono">${esc(p.model)}</span> · <span class="mono">${esc(p.base_url)}</span></div>
        <div class="provider-sub">${providerStatusHtml(p)}</div>
      </div>
      <div class="provider-actions">
        <button class="btn btn-ghost btn-sm" type="button" data-ai-test="${esc(p.id)}">测试连接</button>
        <button class="btn btn-ghost btn-sm" type="button" data-ai-edit="${esc(p.id)}">编辑</button>
        <button class="btn btn-danger btn-sm" type="button" data-ai-delete="${esc(p.id)}">删除</button>
      </div>
    </div>`).join('');
    return `<div class="section-head" style="margin-top:26px"><h2>大模型接入</h2><p>仅支持 OpenAI 兼容格式 · 已配置 ${list.length} 个模型</p></div>
      <div class="card">
        <div class="policy-box mb-12"><strong>OpenAI 兼容接入：</strong>填写 <code>Base URL</code>（如 <code>https://api.openai.com/v1</code>，也可填完整 <code>/chat/completions</code> 地址）、<code>API Key</code> 与模型 ID。工作台只调用 <code>GET /models</code> 与 <code>POST /chat/completions</code>。API Key 只保存在本机（Windows 下用当前用户 DPAPI 加密），页面与日志只显示尾号，<strong>不回显完整 Key</strong>；无鉴权的本地端点可留空 Key。</div>
        ${rows ? `<div class="provider-list">${rows}</div>` : '<div class="table-empty">还没有模型配置。添加一个 OpenAI 兼容端点后，即可在“AI 助手”里带项目上下文对话。</div>'}
        <div class="form-actions"><button class="btn btn-primary" type="button" id="ai-add-provider">＋ 添加模型</button><button class="btn btn-ghost" type="button" id="ai-refresh-providers">刷新列表</button></div>
      </div>`;
  }
  function openProviderModal(providerId) {
    const existing = providerId ? (S.providers || []).find((p) => p.id === providerId) : null;
    const editing = !!existing;
    const body = `<form id="provider-form" autocomplete="off"><div class="form-grid">
      <div class="field"><label for="pv-name">显示名称 *</label><input class="input" id="pv-name" value="${esc(existing ? existing.name : '')}" placeholder="例如：GPT-4o / DeepSeek / 本地模型" maxlength="80"></div>
      <div class="field"><label for="pv-model">模型 ID *</label><div class="inline-form"><input class="input" id="pv-model" list="pv-model-list" value="${esc(existing ? existing.model : '')}" placeholder="gpt-4o-mini / deepseek-chat" autocomplete="off"><datalist id="pv-model-list"></datalist><button class="btn" type="button" id="pv-fetch-models">获取模型</button></div></div>
      <div class="field span-2"><label for="pv-base">Base URL（OpenAI 兼容）*</label><input class="input mono" id="pv-base" value="${esc(existing ? existing.base_url : '')}" placeholder="https://api.openai.com/v1" autocomplete="off"></div>
      <div class="field span-2"><label for="pv-key">API Key ${editing && existing && existing.has_key ? '（留空保留已保存的 Key）' : '（本地无鉴权端点可留空）'}</label><input class="input" id="pv-key" type="password" value="" autocomplete="new-password" placeholder="${editing && existing && existing.has_key ? `已保存 Key · 尾号 ${esc(existing.key_hint)}；留空不变` : 'sk-…'}"></div>
      ${editing && existing && existing.has_key ? '<label class="checkbox-row span-2"><input type="checkbox" id="pv-clear-key"><span>清除已保存的 API Key</span></label>' : ''}
      <div class="span-2 small muted" id="pv-status">示例：https://api.openai.com/v1 · https://api.deepseek.com/v1 · http://127.0.0.1:11434/v1（仅 OpenAI 格式）</div>
    </div></form>`;
    const foot = '<button class="btn btn-ghost" type="button" id="pv-cancel">取消</button><button class="btn btn-primary" type="button" id="pv-save">保存</button>';
    openModal({ title: editing ? '编辑模型配置' : '添加模型配置', body, foot, onMount: (root, close) => {
      const status = qs('#pv-status', root);
      const setStatus = (text, cls = '') => { status.className = `span-2 small ${cls}`; status.textContent = text; };
      qs('#pv-cancel', root).onclick = close;
      qs('#pv-fetch-models', root).onclick = async () => {
        const base = qs('#pv-base', root).value.trim(); const key = qs('#pv-key', root).value.trim();
        if (!base) { setStatus('请先填写 Base URL', 'danger-text'); return; }
        const btn = qs('#pv-fetch-models', root); const old = btn.textContent; btn.disabled = true; btn.textContent = '获取中…';
        try {
          const payload = { base_url: base, api_key: key };
          if (editing && existing && !key) payload.provider_id = existing.id;
          const res = await api('/api/ai/models', { method: 'POST', body: payload });
          const models = res.models || [];
          qs('#pv-model-list', root).innerHTML = models.map((m) => `<option value="${esc(m)}"></option>`).join('');
          if (!qs('#pv-model', root).value.trim() && models.length) qs('#pv-model', root).value = models[0];
          if (!qs('#pv-name', root).value.trim() && models.length) qs('#pv-name', root).value = models[0];
          setStatus(`连接成功：获取到 ${models.length} 个模型，可在“模型 ID”中输入或从下拉选择。`, 'ok-text');
        } catch (e) { setStatus(e.message || String(e), 'danger-text'); }
        finally { btn.disabled = false; btn.textContent = old; }
      };
      qs('#pv-save', root).onclick = async () => {
        const name = qs('#pv-name', root).value.trim(); const base = qs('#pv-base', root).value.trim(); const model = qs('#pv-model', root).value.trim();
        const key = qs('#pv-key', root).value.trim(); const clear = qs('#pv-clear-key', root);
        if (!name) { toast('请填写显示名称', 'err'); return; }
        if (!base) { toast('请填写 Base URL', 'err'); return; }
        if (!model) { toast('请填写模型 ID，或点“获取模型”后选择', 'err'); return; }
        const payload = { name, base_url: base, model };
        if (key) payload.api_key = key;
        if (clear && clear.checked) payload.clear_api_key = true;
        const btn = qs('#pv-save', root); const old = btn.textContent; btn.disabled = true; btn.textContent = '保存中…';
        try {
          const res = await api(editing ? `/api/ai/providers/${encodeURIComponent(existing.id)}` : '/api/ai/providers', { method: editing ? 'PATCH' : 'POST', body: payload });
          if (res.provider && res.provider.id) { S.aiProviderId = res.provider.id; sessionStorage.setItem('studio-ai-provider', res.provider.id); }
          await loadProviders();
          close(); renderShell(); renderView(); toast(editing ? '模型配置已更新' : '模型已添加');
        } catch (e) { btn.disabled = false; btn.textContent = old; setStatus(e.message || String(e), 'danger-text'); showError(e); }
      };
    } });
  }
  function renderAi() {
    if (!S.caseId) {
      return `<div class="card">${emptyState('AI 助手需要项目上下文', '先新建项目，再到“设置”里填入 OpenAI 兼容的 Base URL、API Key 与模型 ID，即可在 AI 助手中带研究图谱、轨迹与手法卡对话。', '<button class="btn btn-primary" type="button" data-action="new-case">＋ 新建项目</button> <button class="btn" type="button" data-go="settings">模型设置</button>')}</div>`;
    }
    if (S.aiChatLoadedFor !== S.caseId) {
      const cid = S.caseId; S.aiChatLoadedFor = cid;
      loadAiChat(cid).then(() => { if (S.view === 'ai' && S.caseId === cid) { renderShell(); renderView(); } });
      return '<div class="card"><p class="muted">正在加载项目对话…</p></div>';
    }
    if (!S.providers || !S.providers.length) {
      return `<div class="hero ai-hero">
          <div class="hero-kicker">OPENAI COMPATIBLE · LOCAL KEY STORAGE</div>
          <h2>接入你的大模型，开始带上下文的研究对话</h2>
          <p>在“设置 → 大模型接入”里填写 Base URL、API Key 与模型 ID。支持任何 OpenAI Chat Completions 格式的端点；Key 只保存在本机并加密，页面只显示尾号。</p>
          <div class="hero-actions"><button class="btn btn-primary btn-lg" type="button" data-go="settings">去设置添加模型</button></div>
        </div>
        <div class="settings-grid">
          <div class="card"><div class="card-title">1 · 填 URL 与 Key</div><div class="policy-box">Base URL 示例：<code>https://api.openai.com/v1</code>、<code>https://api.deepseek.com/v1</code>、<code>http://127.0.0.1:11434/v1</code>。只调用 <code>/models</code> 与 <code>/chat/completions</code>。</div></div>
          <div class="card"><div class="card-title">2 · 带入项目上下文</div><p class="muted small" style="margin:0">对话可附带当前项目范围摘要、研究图谱、最近轨迹、漏洞包摘要与相关手法卡，让建议直接落到当前研究。API Key 不会进入浏览器页面或对话内容。</p></div>
          <div class="card"><div class="card-title">3 · 一键记入研究台</div><p class="muted small" style="margin:0">每条 AI 回复都可“记入研究台”，生成研究节点与轨迹；AI 建议只作辅助，F/I/H 与证据仍要人工确认。</p></div>
          <div class="card"><div class="card-title">边界</div><div class="policy-box">模型生成的内容不是漏洞结论；不能替代实际请求/响应、原始截图与人工复现。缺失证据请保留占位。</div></div>
        </div>`;
    }
    ensureAiProviderSelection();
    const provider = S.providers.find((p) => p.id === S.aiProviderId) || S.providers[0];
    const options = S.providers.map((p) => `<option value="${esc(p.id)}" ${p.id === provider.id ? 'selected' : ''}>${esc(p.name)} · ${esc(p.model)}</option>`).join('');
    const prompts = [
      '按 9 问门审视当前线索，指出还缺哪些证据',
      '我卡住了：根据当前状态从瓶颈手册给我下一组最小动作与止损条件',
      '总结当前研究图谱，推荐下一主攻假设和证伪条件',
      '检查我的漏洞包还缺哪些字段、附件或原图',
    ];
    return `<div class="ai-layout">
      <div class="ai-main">
        <div class="card ai-topbar">
          <div class="flex grow flex-wrap"><span class="small muted">模型</span><select class="input input-sm" id="ai-provider" style="max-width:340px">${options}</select></div>
          <label class="checkbox-row" style="font-size:12px"><input type="checkbox" id="ai-use-context" ${S.aiUseContext ? 'checked' : ''}><span>带入当前项目上下文</span></label>
          <button class="btn btn-ghost btn-sm" type="button" id="ai-clear">清空对话</button>
        </div>
        <div class="ai-messages" id="ai-messages"><div id="ai-conversation">${aiMessagesHtml()}</div></div>
        <div class="ai-composer">
          <textarea class="input" id="ai-input" rows="3" placeholder="问：这个入口下一步最小验证是什么？/ 我卡在只有 401，给我下一步搜索与止损…" ${S.aiSending ? 'disabled' : ''}>${esc(S.aiDraft)}</textarea>
          <div class="flex-between mt-8"><span class="file-note">Enter 发送 · Shift+Enter 换行 · 请求由本机服务转发到你配置的 OpenAI 兼容端点</span><button class="btn btn-primary" id="ai-send" type="button" ${S.aiSending ? 'disabled' : ''}>${S.aiSending ? '思考中…' : '发送'}</button></div>
        </div>
      </div>
      <aside class="stack">
        <div class="card">
          <div class="card-title">当前模型</div>
          <div class="provider-name">${esc(provider.name)}</div>
          <div class="provider-sub mono">${esc(provider.model)}</div>
          <div class="provider-sub mono wrap-any">${esc(provider.base_url)}</div>
          <div class="flex flex-wrap mt-8"><span class="chip ${provider.has_key ? 'green' : 'amber'}">${provider.has_key ? `Key 尾号 ${esc(provider.key_hint)}` : '未保存 Key'}</span><span class="chip">${esc(provider.last_test_ok === true ? '连接已验证' : provider.last_test_ok === false ? '上次测试失败' : '未测试')}</span></div>
          <div class="form-actions"><button class="btn btn-ghost btn-sm" type="button" data-go="settings">模型设置</button></div>
        </div>
        <div class="card">
          <div class="card-title">快捷提问</div>
          <div class="quick-prompts">${prompts.map((p) => `<button type="button" class="quick-prompt" data-ai-prompt="${esc(p)}">${esc(p)}</button>`).join('')}</div>
        </div>
        <div class="card">
          <div class="card-title">上下文与隐私</div>
          <p class="file-note" style="margin:0">开启“带入当前项目上下文”时，请求会附带：项目范围摘要、研究图谱节点、最近轨迹、漏洞包摘要与相关手法卡。这些摘要会发送给你配置的模型服务；API Key 只留在本机服务端，不进入页面与对话。</p>
        </div>
      </aside>
    </div>`;
  }
  function aiMessagesHtml() {
    const parts = [];
    if (!S.aiMessages.length) {
      parts.push(`<div class="ai-msg assistant"><div class="ai-avatar"><img src="/logo.png" alt=""></div><div class="ai-bubble"><div class="ai-meta">AI 助手 · 就绪</div><div class="ai-content"><p>我会带入当前项目的范围摘要、研究图谱、最近轨迹、漏洞包与本地手法卡。你可以直接问：</p><ul><li>这个入口下一步最小验证是什么？</li><li>只有 401 / 只有 CDN 首页，接下来搜什么、何时止损？</li><li>按 9 问门检查当前漏洞包还缺哪些证据？</li></ul><p class="muted small">AI 建议只作辅助；任何结论都要由你用实际请求/响应、原始截图与人工复现确认。</p></div></div></div>`);
    }
    S.aiMessages.forEach((m, i) => {
      const assistant = m.role === 'assistant';
      parts.push(`<div class="ai-msg ${assistant ? 'assistant' : 'user'}">
        <div class="ai-avatar">${assistant ? '<img src="/logo.png" alt="">' : '你'}</div>
        <div class="ai-bubble">
          <div class="ai-meta">${assistant ? 'AI 助手' : '你'}${m.ts ? ` · ${esc(fmtTime(m.ts))}` : ''}</div>
          <div class="ai-content ${assistant ? 'markdown' : ''}">${assistant ? mdToHtml(m.content) : esc(m.content).replace(/\n/g, '<br>')}</div>
          ${assistant ? `<div class="ai-msg-actions"><button class="btn btn-ghost btn-sm" type="button" data-ai-save-msg="${i}">记入研究台</button><button class="btn btn-ghost btn-sm" type="button" data-ai-copy-msg="${i}">复制</button></div>` : ''}
        </div>
      </div>`);
    });
    if (S.aiSending) {
      parts.push(`<div class="ai-msg assistant"><div class="ai-avatar"><img src="/logo.png" alt=""></div><div class="ai-bubble"><div class="ai-meta">AI 助手</div><div class="ai-content muted"><span class="spin"></span> 正在请求模型服务…</div></div></div>`);
    }
    return parts.join('');
  }
  function renderAiConversation() {
    const box = qs('#ai-conversation'); if (!box) return;
    box.innerHTML = aiMessagesHtml();
    bindAiMessageActions();
    const wrap = qs('#ai-messages'); if (wrap) wrap.scrollTop = wrap.scrollHeight;
  }
  function updateAiComposerState() {
    const btn = qs('#ai-send'); const input = qs('#ai-input');
    if (btn) { btn.disabled = !!S.aiSending; btn.textContent = S.aiSending ? '思考中…' : '发送'; }
    if (input) input.disabled = !!S.aiSending;
  }
  function bindAiMessageActions() {
    qsa('[data-ai-save-msg]').forEach((btn) => btn.addEventListener('click', () => aiSaveMessage(Number(btn.dataset.aiSaveMsg))));
    qsa('[data-ai-copy-msg]').forEach((btn) => btn.addEventListener('click', () => { const m = S.aiMessages[Number(btn.dataset.aiCopyMsg)]; if (m) copyText(m.content); }));
  }
  async function aiSaveMessage(index) {
    const m = S.aiMessages[index]; if (!m || m.role !== 'assistant') return;
    if (!S.caseId) { toast('请先新建项目', 'err'); return; }
    try {
      const firstLine = (m.content.split('\n').find((x) => x.trim()) || 'AI 建议').trim();
      await api(`/api/cases/${S.caseId}/trail`, { method: 'POST', body: { title: 'AI 建议：' + trunc(firstLine.replace(/^#+\s*/, ''), 80), detail: m.content, node_type: 'note', status: 'info' } });
      await refreshCase();
      toast('已记入研究台轨迹与节点');
    } catch (e) { showError(e); }
  }
  async function sendAiMessage() {
    if (S.aiSending) return;
    const input = qs('#ai-input'); const text = (input ? input.value : S.aiDraft || '').trim();
    if (!text) { toast('请输入问题', 'err'); return; }
    if (!S.caseId) { toast('请先新建项目', 'err'); return; }
    const provider = (S.providers || []).find((p) => p.id === S.aiProviderId) || (S.providers || [])[0];
    if (!provider) { toast('请先在设置中添加模型配置', 'err'); return; }
    const userMsg = { role: 'user', content: text, ts: new Date().toISOString() };
    S.aiMessages.push(userMsg); S.aiDraft = ''; S.aiSending = true;
    if (input) input.value = '';
    renderAiConversation(); updateAiComposerState();
    try {
      const res = await api('/api/ai/chat', { method: 'POST', body: {
        provider_id: provider.id, case_id: S.caseId, use_context: !!S.aiUseContext,
        temperature: 0.3, max_tokens: 1400,
        messages: S.aiMessages.map((m) => ({ role: m.role, content: m.content })),
      } });
      S.aiMessages.push({ role: 'assistant', content: res.content, ts: new Date().toISOString() });
      S.aiSending = false;
      if (S.view === 'ai') { renderAiConversation(); updateAiComposerState(); }
      await saveAiChat();
    } catch (e) {
      S.aiMessages.pop(); S.aiSending = false; S.aiDraft = text;
      if (S.view === 'ai') { const inp = qs('#ai-input'); if (inp) inp.value = text; renderAiConversation(); updateAiComposerState(); }
      showError(e);
    }
  }
  function bindAiSettingsEvents() {
    const add = qs('#ai-add-provider'); if (add) add.onclick = () => openProviderModal(null);
    const refresh = qs('#ai-refresh-providers'); if (refresh) refresh.onclick = async () => { if (await loadProviders()) { renderShell(); renderView(); toast('模型列表已刷新'); } };
    qsa('[data-ai-edit]').forEach((btn) => btn.addEventListener('click', () => openProviderModal(btn.dataset.aiEdit)));
    qsa('[data-ai-delete]').forEach((btn) => btn.addEventListener('click', async () => {
      if (!confirm('删除这个模型配置？只删除本机保存的 URL/Key/模型信息，不影响对话记录。')) return;
      try { await api(`/api/ai/providers/${encodeURIComponent(btn.dataset.aiDelete)}`, { method: 'DELETE' }); await loadProviders(); renderShell(); renderView(); toast('模型配置已删除'); }
      catch (e) { showError(e); }
    }));
    qsa('[data-ai-test]').forEach((btn) => btn.addEventListener('click', async () => {
      const id = btn.dataset.aiTest; const old = btn.textContent; btn.disabled = true; btn.textContent = '测试中…';
      try {
        const res = await api(`/api/ai/providers/${encodeURIComponent(id)}/test`, { method: 'POST', body: {} });
        await loadProviders(true); renderShell(); renderView(); toast(`连接成功：获取到 ${res.models_count} 个模型（${res.latency_ms}ms）`);
      } catch (e) { await loadProviders(true); renderShell(); renderView(); showError(e); }
    }));
  }
  function bindAiViewEvents() {
    bindAiMessageActions();
    const conv = qs('#ai-messages'); if (conv) conv.scrollTop = conv.scrollHeight;
    const sel = qs('#ai-provider'); if (sel) sel.onchange = () => { S.aiProviderId = sel.value; sessionStorage.setItem('studio-ai-provider', sel.value); };
    const ctx = qs('#ai-use-context'); if (ctx) ctx.onchange = () => { S.aiUseContext = ctx.checked; };
    const clear = qs('#ai-clear'); if (clear) clear.onclick = async () => {
      if (S.aiSending) { toast('请等待当前回复完成', 'err'); return; }
      if (!confirm('清空当前项目的 AI 对话？已记入研究台的记录不受影响。')) return;
      S.aiMessages = []; S.aiDraft = ''; await saveAiChat(); renderShell(); renderView(); toast('对话已清空');
    };
    qsa('[data-ai-prompt]').forEach((btn) => btn.addEventListener('click', () => {
      const input = qs('#ai-input'); if (!input) return; input.value = btn.dataset.aiPrompt; S.aiDraft = input.value; input.focus();
    }));
    const input = qs('#ai-input');
    if (input) {
      input.addEventListener('input', () => { S.aiDraft = input.value; });
      input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); sendAiMessage(); } });
    }
    const send = qs('#ai-send'); if (send) send.onclick = sendAiMessage;
  }

  // ------------------------------------------------------------------ settings
  function renderSettings() {
    const b = S.boot || {};
    return `<div class="settings-grid">
      <div class="stack">
        <div class="card"><div class="card-title">本地运行信息</div>
          <dl class="kv">
            <dt>版本</dt><dd>SRC Studio v${esc(b.version || '')}</dd>
            <dt>数据目录</dt><dd><div class="dir-box">${esc(b.home || '')}</div></dd>
            <dt>项目根目录</dt><dd><div class="dir-box">${esc(b.project_root || '')}</div></dd>
            <dt>AutoSRC</dt><dd>${b.has_autosrc ? '<span class="chip green">已就绪</span>' : '<span class="chip amber">未找到 autosrc/，扫描任务需要源码工作区</span>'}</dd>
            <dt>知识库</dt><dd>${b.knowledge_meta ? `${b.knowledge_meta.techniques} 手法 · ${b.knowledge_meta.bottlenecks} 瓶颈 · ${b.knowledge_meta.queries} 语法（${esc(b.knowledge_meta.updated || '')}）` : '—'}</dd>
          </dl>
        </div>
        <div class="card"><div class="card-title">安全边界</div>
          <div class="next-list">
            <div class="next-item"><span class="next-num">1</span><div><strong>只监听 127.0.0.1</strong><p>服务只在本机回环地址监听；所有 /api 请求都需要本次会话的 X-Studio-Token。</p></div></div>
            <div class="next-item"><span class="next-num">2</span><div><strong>不自动扩域</strong><p>Scope Check 与 AutoSRC 扫描只读你维护的范围文件；工作台不会写入范围。</p></div></div>
            <div class="next-item"><span class="next-num">3</span><div><strong>原始证据不可变</strong><p>图片按原字节保存并记录 SHA-256；不提供裁剪/压缩/转码/合成。</p></div></div>
            <div class="next-item"><span class="next-num">4</span><div><strong>自动化只是线索</strong><p>AutoSRC 命中进入研究台时标为待验证线索，不自动生成漏洞报告。</p></div></div>
          </div>
        </div>
      </div>
      <div class="stack">
        <div class="card"><div class="card-title">漏洞包目录约定</div><pre class="log-box" style="max-height:none">vulnerabilities/&lt;vuln-id&gt;/
├── report.md          # 一份报告
├── attachments/       # *.txt（原始字节）
├── images/            # 原始 PNG/JPEG（不可编辑）
├── meta.json          # 结构化字段 / 9 问
└── manifest.json      # SHA-256 清单</pre><p class="file-note">导出 zip 只包含：报告 + attachments/*.txt + images/* + images/sha256.txt。</p></div>
        <div class="card"><div class="card-title">DSH 插件</div><p class="muted small" style="margin-top:0">在工作区 <code>dsh-plugins/src-studio/</code> 提供 Host-only 插件；在 DSH 的 Plugins → Add plugin 选择该目录，确认 projectRoot 后启用。插件通过 <code>python -m src_studio bridge</code> 与本工作台共享数据。</p><div class="dir-box">src_studio_* 工具：overview / record / link / vuln / playbook / workflow / import_run</div></div>
        <div class="card"><div class="card-title">数据位置</div><p class="muted small" style="margin-top:0">整个 <code>cases/</code> 目录可以打包备份或迁移；不要在服务运行时手工改写内部 JSON。原始报告、证据与轨迹都在你的本机。</p></div>
      </div>
    </div>
    ${aiSettingsHtml()}`;
  }

  // ------------------------------------------------------------------ event binding
  function bindViewEvents() {
    qsa('[data-go]').forEach((btn) => btn.addEventListener('click', () => navigate(btn.dataset.go)));
    qsa('[data-action="new-case"]').forEach((btn) => btn.addEventListener('click', openNewCaseModal));
    qsa('[data-action="new-vuln"]').forEach((btn) => btn.addEventListener('click', openNewVulnModal));
    qsa('[data-open-vuln]').forEach((el) => el.addEventListener('click', (ev) => { ev.stopPropagation(); openVuln(el.dataset.openVuln); }));

    if (S.view === 'overview' && S.caseData) {
      const saveNote = async () => {
        const title = qs('#ov-note-title').value.trim(); if (!title) { toast('请输入记录内容', 'err'); return; }
        try {
          await api(`/api/cases/${S.caseId}/trail`, { method: 'POST', body: { title, detail: qs('#ov-note-detail').value.trim(), node_type: qs('#ov-note-type').value, status: qs('#ov-note-type').value === 'note' ? 'info' : 'todo' } });
          await refreshCase(); renderShell(); renderView(); toast('已记录并生成节点');
        } catch (e) { showError(e); }
      };
      const btn = qs('#ov-note-save'); if (btn) btn.onclick = saveNote;
      const titleInput = qs('#ov-note-title'); if (titleInput) titleInput.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); saveNote(); } });
    }

    if (S.view === 'research') {
      const quickSave = async () => {
        const title = qs('#quick-title').value.trim(); if (!title) { toast('请输入记录内容', 'err'); return; }
        try {
          const type = qs('#quick-type').value;
          const res = await api(`/api/cases/${S.caseId}/trail`, { method: 'POST', body: { title, node_type: type, status: type === 'note' ? 'info' : 'todo' } });
          S.selectedNode = res.node ? res.node.id : null; if (S.selectedNode) sessionStorage.setItem('studio-node', S.selectedNode);
          S.railTab = 'node';
          await refreshCase(); renderShell(); renderView(); toast('已记录并上图');
        } catch (e) { showError(e); }
      };
      const qsBtn = qs('#quick-save'); if (qsBtn) qsBtn.onclick = quickSave;
      const qi = qs('#quick-title'); if (qi) qi.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); quickSave(); } });
      const fit = qs('#research-fit'); if (fit) fit.onclick = () => { const vp = qs('#graph-viewport'); if (vp) { vp.scrollTo({ left: 0, top: 0, behavior: 'smooth' }); } };
      bindResearchRail(); bindGraphInteractions();
    }

    if (S.view === 'assets' && S.caseData) {
      const scopeBtn = qs('#scope-check-btn'); if (scopeBtn) scopeBtn.onclick = async () => {
        const value = qs('#scope-check-input').value.trim(); if (!value) { toast('请输入 host / URL / IP / CIDR', 'err'); return; }
        try {
          const res = await api(`/api/cases/${S.caseId}/scope-check`, { method: 'POST', body: { value } });
          S.scopeCheckResult = res; const el = qs('#scope-check-result');
          el.className = `scope-check-result ${res.allowed ? 'ok' : 'no'}`; el.textContent = `${res.allowed ? '✓ 在授权范围内' : '× 不在授权范围内'} · ${res.value} · ${res.scope_file}`;
        } catch (e) { showError(e); }
      };
      const assetAdd = qs('#asset-add'); if (assetAdd) assetAdd.onclick = async () => {
        const url = qs('#asset-url').value.trim(); if (!url) { toast('请填写资产 URL/主机', 'err'); return; }
        try {
          const res = await api(`/api/cases/${S.caseId}/assets`, { method: 'POST', body: { url, label: qs('#asset-label').value.trim(), kind: qs('#asset-kind').value, note: qs('#asset-note').value.trim() } });
          await refreshCase(); renderShell(); renderView(); toast(res.deduped ? '该资产已存在，未重复登记' : '资产已登记并进入研究图谱');
        } catch (e) { showError(e); }
      };
      ['scan-targets', 'scan-qps', 'scan-scope', 'scan-config', 'scan-confirmed'].forEach((id) => { const el = qs('#' + id); if (el) { el.addEventListener('input', collectScanDraft); el.addEventListener('change', collectScanDraft); } });
      qsa('.scan-stage').forEach((el) => el.addEventListener('change', collectScanDraft));
      const doScan = async (dry) => {
        const d = collectScanDraft();
        if (!d) return;
        if (!dry && !d.confirmed) { toast('正式运行前请勾选“已核对授权范围与时间窗”', 'err'); return; }
        const btn = dry ? qs('#scan-dry') : qs('#scan-start'); btn.disabled = true; const old = btn.textContent; btn.textContent = dry ? '校验中…' : '启动中…';
        try {
          const job = await api(`/api/cases/${S.caseId}/scan`, { method: 'POST', body: { targets: d.targets, stages: d.stages, qps: Number(d.qps || 5), scope_file: d.scope_file, config_file: d.config_file, dry_run: dry, confirmed: !!d.confirmed } });
          S.caseData.jobs = [job, ...(S.caseData.jobs || [])]; S.jobSignature = '';
          updateAssetsPanels(); ensurePolling(); toast(dry ? '干跑任务已启动' : 'AutoSRC 任务已启动');
        } catch (e) { showError(e); }
        finally { btn.disabled = false; btn.textContent = old; }
      };
      const dryBtn = qs('#scan-dry'); if (dryBtn) dryBtn.onclick = () => doScan(true);
      const startBtn = qs('#scan-start'); if (startBtn) startBtn.onclick = () => doScan(false);
      const importBtn = qs('#import-run-btn'); if (importBtn) importBtn.onclick = async () => {
        const run_dir = qs('#import-run-dir').value.trim(); if (!run_dir) { toast('请填写 run 目录', 'err'); return; }
        importBtn.disabled = true; importBtn.textContent = '导入中…';
        try {
          const res = await api(`/api/cases/${S.caseId}/runs/import`, { method: 'POST', body: { run_dir } });
          await refreshCase(); renderShell(); renderView(); toast(`已导入：存活 ${res.lives}，规则线索 ${res.findings}（待人工验证）`);
        } catch (e) { importBtn.disabled = false; importBtn.textContent = '导入结果'; showError(e); }
      };
      bindAssetsPanels();
    }

    if (S.view === 'playbook') {
      const tabs = qs('#pb-tabs');
      qsa('[data-pb-tab]').forEach((btn) => btn.addEventListener('click', () => {
        S.playbookTab = btn.dataset.pbTab; sessionStorage.setItem('studio-pb-tab', S.playbookTab);
        qsa('[data-pb-tab]').forEach((b) => b.classList.toggle('active', b.dataset.pbTab === S.playbookTab));
        const cats = qs('#pb-cats'); if (cats) cats.style.display = S.playbookTab === 'techniques' ? '' : 'none';
        renderPlaybookBody();
      }));
      qsa('[data-pb-cat]').forEach((btn) => btn.addEventListener('click', () => {
        S.playbookCategory = btn.dataset.pbCat; qsa('[data-pb-cat]').forEach((b) => b.classList.toggle('active', b.dataset.pbCat === S.playbookCategory)); renderPlaybookBody();
      }));
      const search = qs('#pb-search'); if (search) search.addEventListener('input', () => { S.playbookQuery = search.value; renderPlaybookBody(); });
      renderPlaybookBody();
    }

    if (S.view === 'workflows') {
      qsa('[data-workflow]').forEach((btn) => btn.addEventListener('click', async () => { if (btn.dataset.workflow !== S.workflowId) await loadWorkflow(btn.dataset.workflow, false); }));
      const copy = qs('#wf-copy'); if (copy) copy.onclick = () => copyText(S.workflowContent || '');
      if (S.workflowContent === null && S.workflowId) loadWorkflow(S.workflowId, true).then(() => { if (S.view === 'workflows') renderView(); });
    }

    if (S.view === 'vault' && S.vulnId && S.vulnData) {
      const back = qs('#vuln-back'); if (back) back.onclick = () => { S.vulnId = null; S.vulnData = null; S.reportDraft = null; S.reportDirty = false; S.verifyResult = null; revokeGalleryUrls(); renderShell(); renderView(); };
      qsa('[data-vtab]').forEach((btn) => btn.addEventListener('click', () => {
        if (S.vulnTab === 'report' && qs('#report-editor')) S.reportDraft = qs('#report-editor').value;
        S.vulnTab = btn.dataset.vtab; renderShell(); renderView();
      }));
      const gen = qs('#vuln-generate'); if (gen) gen.onclick = generateVulnReport;
      const ver = qs('#vuln-verify'); if (ver) ver.onclick = verifyVuln;
      const exp = qs('#vuln-export'); if (exp) exp.onclick = exportVuln;

      if (S.vulnTab === 'form') {
        const save = qs('#vuln-save'); if (save) save.onclick = saveVulnForm;
      }
      if (S.vulnTab === 'report') {
        const editor = qs('#report-editor');
        if (editor) {
          editor.addEventListener('input', () => {
            S.reportDraft = editor.value; S.reportDirty = editor.value !== S.vulnData.report;
            const label = qs('#report-dirty-label'); if (label) label.innerHTML = S.reportDirty ? '<span class="warn-text">有未保存修改</span>' : '已与本地文件同步';
          });
        }
        const save = qs('#report-save'); if (save) save.onclick = saveVulnReport;
        const toggle = qs('#report-preview-toggle'); if (toggle) toggle.onclick = () => {
          if (qs('#report-editor')) S.reportDraft = qs('#report-editor').value;
          S.reportPreview = !S.reportPreview; renderShell(); renderView();
        };
      }
      if (S.vulnTab === 'evidence') {
        const txtInput = qs('#txt-file'); if (txtInput) txtInput.addEventListener('change', async () => { const files = Array.from(txtInput.files || []); txtInput.value = ''; await uploadTxtFiles(files); });
        const txtDrop = qs('#txt-drop');
        if (txtDrop) {
          ['dragenter', 'dragover'].forEach((ev) => txtDrop.addEventListener(ev, (e) => { e.preventDefault(); txtDrop.classList.add('dragover'); }));
          ['dragleave', 'drop'].forEach((ev) => txtDrop.addEventListener(ev, (e) => { e.preventDefault(); txtDrop.classList.remove('dragover'); }));
          txtDrop.addEventListener('drop', async (e) => { await uploadTxtFiles(e.dataTransfer.files); });
        }
        const shotInput = qs('#shot-file'); if (shotInput) shotInput.addEventListener('change', async () => { const files = Array.from(shotInput.files || []); shotInput.value = ''; await uploadShotFiles(files); });
        const shotDrop = qs('#shot-drop');
        if (shotDrop) {
          ['dragenter', 'dragover'].forEach((ev) => shotDrop.addEventListener(ev, (e) => { e.preventDefault(); shotDrop.classList.add('dragover'); }));
          ['dragleave', 'drop'].forEach((ev) => shotDrop.addEventListener(ev, (e) => { e.preventDefault(); shotDrop.classList.remove('dragover'); }));
          shotDrop.addEventListener('drop', async (e) => { await uploadShotFiles(e.dataTransfer.files); });
        }
        ['shot-source', 'shot-time', 'shot-note'].forEach((id) => { const el = qs('#' + id); if (el) el.addEventListener('input', () => { S.shotMeta = { source_url: qs('#shot-source') ? qs('#shot-source').value.trim() : '', captured_at: qs('#shot-time') ? qs('#shot-time').value.trim() : '', note: qs('#shot-note') ? qs('#shot-note').value.trim() : '' }; }); });
        const pasteSave = qs('#txt-paste-save'); if (pasteSave) pasteSave.onclick = async () => {
          const filename = (qs('#txt-name').value || '').trim() || 'notes.txt'; const text = qs('#txt-content').value;
          if (!text) { toast('请先粘贴文本内容', 'err'); return; }
          if (!filename.toLowerCase().endsWith('.txt')) { toast('文件名必须以 .txt 结尾', 'err'); return; }
          try {
            const content_b64 = strToB64(text);
            const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}/attachments`, { method: 'POST', body: { filename, content_b64 } });
            S.vulnData = res; await refreshCase(); renderShell(); renderView(); toast(`txt 附件已入库${res.deduped ? '（同内容已存在）' : ''}`);
          } catch (e) { showError(e); }
        };
        qsa('[data-download-attachment]').forEach((btn) => btn.addEventListener('click', () => downloadEvidence(btn.dataset.downloadAttachment, 'attachment', false)));
        qsa('[data-view-attachment]').forEach((btn) => btn.addEventListener('click', () => downloadEvidence(btn.dataset.viewAttachment, 'attachment', true)));
        loadGalleryImages();
      }
      if (S.vulnTab === 'qa') {
        const save = qs('#qa-save'); if (save) save.onclick = async () => {
          const qa = { note: qs('#qa-note').value };
          qsa('[data-qa]').forEach((el) => { qa[el.dataset.qa] = el.checked; });
          try {
            const res = await api(`/api/cases/${S.caseId}/vulns/${encodeURIComponent(S.vulnId)}`, { method: 'PATCH', body: { qa } });
            S.vulnData = res; await refreshCase(); renderShell(); renderView(); toast('9 问自检已保存');
          } catch (e) { showError(e); }
        };
      }
    }
    if (S.view === 'settings') bindAiSettingsEvents();
    if (S.view === 'ai') bindAiViewEvents();
    if (S.view === 'ops') {
      const add = qs('#ops-overview-new-issue'); if (add) add.onclick = () => openOpsIssueModal({});
      qsa('[data-ops-open-issue]').forEach((el) => el.addEventListener('click', () => opsOpenIssueById(el.dataset.opsOpenIssue)));
    }
    if (S.view === 'ops_assets') {
      bindOpsAssetsBody();
      const add = qs('#ops-asset-add'); if (add) add.onclick = () => opsAssetModal(null);
      const q = qs('#ops-asset-q'); if (q) q.addEventListener('input', () => { S.opsAssetFilter.q = q.value; renderOpsAssetsBody(); });
      const crit = qs('#ops-asset-crit'); if (crit) crit.onchange = () => { S.opsAssetFilter.criticality = crit.value; renderOpsAssetsBody(); };
      const exp = qs('#ops-asset-exp'); if (exp) exp.onchange = () => { S.opsAssetFilter.exposure = exp.value; renderOpsAssetsBody(); };
      const imp = qs('#ops-import-run-btn'); if (imp) imp.onclick = async () => {
        const runDirEl = qs('#ops-import-run'); const run_dir = runDirEl ? runDirEl.value.trim() : '';
        if (!run_dir) { toast('请填写 AutoSRC 运行目录', 'err'); return; }
        imp.disabled = true; imp.textContent = '导入中…';
        try { const res = await api(`/api/cases/${S.caseId}/runs/import`, { method: 'POST', body: { run_dir } }); await refreshCase(true); rerenderPreserveScroll(); toast(`已导入：存活 ${res.lives}，规则线索 ${res.findings}（线索待人工处理）`); }
        catch (e) { imp.disabled = false; imp.textContent = '导入'; showError(e); }
      };
    }
    if (S.view === 'ops_risks') {
      bindOpsRiskBody();
      const q = qs('#ops-risk-q'); if (q) q.addEventListener('input', () => { S.opsRiskFilter.q = q.value; renderOpsRiskBody(); });
      const st = qs('#ops-risk-status'); if (st) st.onchange = () => { S.opsRiskFilter.status = st.value; renderOpsRiskBody(); };
      const pr = qs('#ops-risk-priority'); if (pr) pr.onchange = () => { S.opsRiskFilter.priority = pr.value; renderOpsRiskBody(); };
      const add = qs('#ops-issue-add'); if (add) add.onclick = () => openOpsIssueModal({});
    }
    if (S.view === 'ops_playbook') {
      renderOpsKbBody();
      const q = qs('#ops-kb-search'); if (q) q.addEventListener('input', () => { S.opsPlaybookQuery = q.value; renderOpsKbBody(); });
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
