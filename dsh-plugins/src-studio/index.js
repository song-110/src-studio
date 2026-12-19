/**
 * SRC Studio（猎迹工作台）DSH Host-only companion.
 *
 * Registers src_studio_* tools. Every tool calls the local bridge
 * (`SRC-Studio.exe bridge` in an unpacked release, `python -m src_studio bridge`
 * in a source checkout) using the same data directory as the desktop workbench.
 * The plugin never sends requests to targets; scan execution stays with AutoSRC
 * and its scope gate.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const name = 'src-studio';
export const inject = ['tools'];

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));

function looksLikeWorkspace(dir) {
  if (!dir) return false;
  try {
    if (!fs.statSync(path.join(dir, 'config')).isDirectory()) return false;
    // 用 existsSync 逐个判断：发行版没有 src_studio/ 源码，statSync 会抛错。
    return (
      fs.existsSync(path.join(dir, 'src_studio', '__init__.py')) ||
      fs.existsSync(path.join(dir, 'SRC-Studio.exe')) ||
      fs.existsSync(path.join(dir, 'workflows'))
    );
  } catch {
    return false;
  }
}

function resolveProjectRoot(configured) {
  const candidates = [
    process.env.SRC_STUDIO_PROJECT_ROOT,
    configured,
    path.resolve(PLUGIN_DIR, '..', '..'),
    process.cwd(),
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (looksLikeWorkspace(candidate)) return path.resolve(candidate);
  }
  return path.resolve(configured || process.env.SRC_STUDIO_PROJECT_ROOT || path.resolve(PLUGIN_DIR, '..', '..'));
}

const NODE_TYPES = ['note', 'asset', 'endpoint', 'hypothesis', 'test', 'evidence', 'finding', 'blocker'];
const NODE_STATUSES = ['todo', 'testing', 'confirmed', 'rejected', 'parked', 'info'];
const VULN_FIELD_HINT =
  '可用字段：title, vuln_type, severity(critical/high/medium/low/info/空), status(线索/验证中/可提交/已提交/放弃), ' +
  'platform, template(standard/edusrc/osrc), asset, asset_url, method, endpoint, param, precondition, affected_scope, ' +
  'impact, root_cause, remediation, expected, actual, modules, environment, accounts, discovered_at, manual_repro, ' +
  'ai_usage, timeline_note, repro_steps(数组), facts(数组), inferences(数组), hypotheses(数组), qa(对象：q1..q9 布尔 + note)。';

function textOutput() {
  return {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: { text: { type: 'string' } },
    },
    render: (_args, value) => [{ type: 'text', text: String(value?.text ?? '') }],
  };
}

export function apply(ctx, config = {}) {
  const projectRoot = resolveProjectRoot(String(config.projectRoot || '').trim());
  const python = String(config.python || process.env.SRC_STUDIO_PYTHON || 'python');
  const explicitExe = String(config.executable || process.env.SRC_STUDIO_EXE || '').trim();
  const home = String(config.home || process.env.SRC_STUDIO_HOME || '').trim();
  const timeoutMs = Number.isFinite(Number(config.timeoutMs)) ? Math.max(2000, Number(config.timeoutMs)) : 30000;
  // 发行包自带 SRC-Studio.exe 时直接走内嵌 bridge，不要求系统另有 Python；源码工作区走 python -m。
  const candidateExe = explicitExe || path.join(projectRoot, 'SRC-Studio.exe');
  const useExe = fs.existsSync(candidateExe);
  const exePath = explicitExe && fs.existsSync(explicitExe) ? explicitExe : candidateExe;

  function callBridge(request, signal) {
    return new Promise((resolve, reject) => {
      const args = useExe
        ? ['bridge', '--project-root', projectRoot, ...(home ? ['--home', home] : [])]
        : ['-m', 'src_studio', 'bridge', '--project-root', projectRoot, ...(home ? ['--home', home] : [])];
      const command = useExe ? exePath : python;
      const env = { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };
      let child;
      try {
        child = spawn(command, args, {
          cwd: projectRoot,
          env,
          windowsHide: true,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err) {
        reject(new Error(`无法启动 ${useExe ? 'SRC-Studio.exe' : 'Python'}：${err?.message || err}`));
        return;
      }
      let stdout = '';
      let stderr = '';
      let settled = false;
      let timer = null;
      let onAbort = null;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        if (onAbort && signal) {
          try { signal.removeEventListener('abort', onAbort); } catch { /* ignore */ }
        }
      };
      const fail = (message) => {
        if (settled) return;
        settled = true;
        cleanup();
        try { child.kill(); } catch { /* ignore */ }
        reject(new Error(message));
      };
      timer = setTimeout(() => fail(`src_studio bridge 超时（${timeoutMs}ms）`), timeoutMs);
      if (signal) {
        onAbort = () => fail('调用已取消');
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
      }
      child.on('error', (err) => fail(`无法运行 ${command}：${err?.message || err}。请确认插件配置中的 projectRoot、executable/python 是否正确。`));
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk) => { stdout += chunk; if (stdout.length > 6 * 1024 * 1024) fail('bridge 输出过大'); });
      child.stderr.on('data', (chunk) => { stderr += chunk; if (stderr.length > 1024 * 1024) stderr = stderr.slice(-1024 * 1024); });
      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        cleanup();
        const text = stdout.trim();
        if (!text) {
          reject(new Error(`src_studio bridge 无输出（exit=${code}）${stderr ? '：' + stderr.trim().slice(-800) : ''}`));
          return;
        }
        try {
          const parsed = JSON.parse(text);
          resolve(parsed);
        } catch {
          reject(new Error(`src_studio bridge 返回了非 JSON 输出（exit=${code}）：${text.slice(0, 500)}`));
        }
      });
      try {
        child.stdin.write(JSON.stringify(request));
        child.stdin.end();
      } catch (err) {
        fail(`写入 bridge 失败：${err?.message || err}`);
      }
    });
  }

  async function run(request, exec) {
    try {
      const response = await callBridge(request, exec?.signal);
      return { text: JSON.stringify(response, null, 2) };
    } catch (err) {
      return { text: JSON.stringify({ ok: false, error: String(err?.message || err) }, null, 2) };
    }
  }

  const register = (definition) => ctx.tools.register(definition);

  register({
    name: 'src_studio_overview',
    description: '查看 SRC Studio（猎迹工作台）本地数据目录、案例列表与知识库统计，并返回正在运行的工作台地址。只读取本地数据。',
    parameters: { type: 'object', additionalProperties: false, properties: {} },
    output: textOutput(),
    async execute(_args, exec) { return run({ action: 'overview' }, exec); },
  });

  register({
    name: 'src_studio_record',
    description: '向 SRC Studio 案例追加一条不可变轨迹，并可同时创建一个研究图谱节点。用于随时记录假设、验证结果、证据、瓶颈或普通笔记；不发起任何目标请求。省略 case_id 时写入最近更新的案例。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        case_id: { type: 'string', description: '案例 ID；省略时取最近更新的案例' },
        title: { type: 'string', description: '一句话标题（必填）' },
        detail: { type: 'string', description: '详细内容：实际观测 F、证伪条件、停止原因或下一步' },
        node_type: { type: 'string', enum: NODE_TYPES, description: '要创建的节点类型；省略时创建 note（记录）节点' },
        status: { type: 'string', enum: NODE_STATUSES, description: '节点状态；省略时 note 为 info，其余为 todo' },
        asset_url: { type: 'string', description: '可选：关联 URL' },
        tags: { type: 'array', items: { type: 'string' }, description: '可选标签' },
      },
      required: ['title'],
    },
    output: textOutput(),
    async execute(args, exec) {
      return run({ action: 'record', ...args, node_type: args.node_type || 'note' }, exec);
    },
  });

  register({
    name: 'src_studio_link',
    description: '在研究图谱中给两个节点连线（例如 资产 → 入口 → 假设 → 验证 → 证据 → 发现）。需要先用 src_studio_record 或 overview 获取节点 ID。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        case_id: { type: 'string' },
        from_node: { type: 'string', description: '起点节点 ID' },
        to_node: { type: 'string', description: '终点节点 ID' },
        label: { type: 'string', description: '关系标签，默认“关联”' },
      },
      required: ['from_node', 'to_node'],
    },
    output: textOutput(),
    async execute(args, exec) { return run({ action: 'link', ...args }, exec); },
  });

  register({
    name: 'src_studio_vuln',
    description:
      '在 SRC Studio 中新建/更新漏洞草稿、按模板生成 report.md，或读取完整漏洞包。' +
      'action=create 需要 fields.title；action=update/generate/get 需要 vuln_id。' + VULN_FIELD_HINT +
      ' 生成器只写已填内容，缺失字段保留【待补充…】；不要用它编造证据、影响或复现结果。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['create', 'update', 'generate', 'get'] },
        case_id: { type: 'string' },
        vuln_id: { type: 'string' },
        template: { type: 'string', enum: ['standard', 'edusrc', 'osrc'], description: 'generate 时可选，省略则用漏洞当前模板' },
        fields: { type: 'object', additionalProperties: true, description: VULN_FIELD_HINT },
      },
      required: ['action'],
    },
    output: textOutput(),
    async execute(args, exec) {
      const action = ['create', 'update', 'generate', 'get'].includes(args.action) ? args.action : null;
      if (!action) return { text: JSON.stringify({ ok: false, error: 'action 必须是 create/update/generate/get' }) };
      const request = { action: `vuln.${action}`, case_id: args.case_id, vuln_id: args.vuln_id, fields: args.fields || {} };
      if (action === 'generate') request.template = args.template || '';
      return run(request, exec);
    },
  });

  register({
    name: 'src_studio_playbook',
    description:
      '检索 SRC Studio 本地手法库：常见位置、小证明路径、证据清单、停止条件、瓶颈搜索语法。' +
      '可用 query 搜索关键词（如 actuator、越权、401、CDN、JS 混淆），kind 选择 techniques/bottlenecks/queries。只返回本地知识库内容。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        query: { type: 'string', description: '关键词；留空返回前几项' },
        kind: { type: 'string', enum: ['all', 'techniques', 'bottlenecks', 'queries'] },
        category: { type: 'string', description: '手法卡分类过滤（可选）' },
        limit: { type: 'integer', description: '每类返回上限，默认 5，最大 20' },
      },
    },
    output: textOutput(),
    async execute(args, exec) {
      const limit = Math.max(1, Math.min(20, Number(args.limit) || 5));
      const res = await callBridge({ action: 'playbook.search', query: args.query || '', kind: args.kind || 'all', category: args.category || '', limit }, exec?.signal)
        .catch((err) => ({ ok: false, error: String(err?.message || err) }));
      if (!res.ok) return { text: JSON.stringify(res, null, 2) };
      // 限制返回体量，保留关键字段与瓶颈分支。
      const compact = {
        ok: true,
        query: res.query,
        total: res.total,
        techniques: res.techniques.map((t) => ({
          id: t.id, name: t.name, category: t.category, summary: t.summary, where: t.where, signals: t.signals,
          minimal_proof: t.minimal_proof, evidence: t.evidence, stop: t.stop, bottlenecks: t.bottlenecks, skills: t.skills,
        })),
        bottlenecks: res.bottlenecks,
        queries: res.queries,
      };
      return { text: JSON.stringify(compact, null, 2) };
    },
  });

  register({
    name: 'src_studio_workflow',
    description: '列出或读取 SRC Studio 的全套工作流 Markdown（总流程、资产全景收集、瓶颈搜索、常见手法与位置、取证与原始截图、报告规范、DSH 装配）。action=read 时填写 name。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['list', 'read'] },
        name: { type: 'string', description: '工作流 id、标题或文件名，例如“00-总流程与决策闸门”' },
      },
      required: ['action'],
    },
    output: textOutput(),
    async execute(args, exec) {
      if (args.action === 'list') return run({ action: 'workflow.list' }, exec);
      if (args.action === 'read') {
        if (!args.name) return { text: JSON.stringify({ ok: false, error: 'read 需要 name' }) };
        return run({ action: 'workflow.read', name: args.name }, exec);
      }
      return { text: JSON.stringify({ ok: false, error: 'action 必须是 list/read' }) };
    },
  });

  register({
    name: 'src_studio_import_run',
    description: '把已有的 AutoSRC 运行目录（包含 run.json 或 report.json）导入案例，自动生成资产/待验证线索节点与轨迹。只解析结果文件，不执行目录里的脚本；规则命中只作为线索，不自动创建漏洞包。',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        case_id: { type: 'string', description: '省略时导入最近更新的案例' },
        run_dir: { type: 'string', description: '运行目录：相对工作区（data/runs/...）或绝对路径' },
      },
      required: ['run_dir'],
    },
    output: textOutput(),
    async execute(args, exec) { return run({ action: 'run.import', ...args }, exec); },
  });
}
