# SRC Studio（猎迹工作台）产品设计

> 版本：v0.1.0 · 设计日期：2026-12-19
> 定位：把散落在会话、脚本、报告里的 SRC 经验，收拢成一个 **Windows 本地可运行、可装配 DSH 的安全研究工作台**。
> 产品名：**SRC Studio（猎迹）**。一句话：**让每一次判断都留痕，让每一份证据都能交付。**

---

## 1. 为什么做这个产品

现有工作区已经具备三个可复用底座：

| 底座 | 现状 | 缺口 |
| --- | --- | --- |
| **自动化流水线** `autosrc` | 范围硬闸门、限速 HTTP、六阶段扫描、线索报告 | 没有研究过程沉淀；每次任务的结果彼此孤立 |
| **方法论资产** `.dsh/skills/src-*`、`docs/`、`prompts/` | 交战规则、侦察、最小证明、9 问门、报告规范 | 经验散落在多个 Markdown；遇到瓶颈时靠人记忆找方法 |
| **实战交付物** `reports/`、`data/runs/` | 大量真实报告、请求/响应附件、原图与复盘 | 未强制“一漏洞一目录”；报告、txt 附件、图片分散；证据完整性靠人工 |

SRC Studio 不重写扫描器，也不把经验做成“点一下就出洞”的黑盒。它做三件事：

1. **过程可回溯**：随时记录观察、假设、测试、证据、判断；自动生成研究图谱和时间线（参考 Artex 式“边做边记边画图”的体验）。
2. **方法可复用**：把现有技能和复盘沉淀成“手法卡 + 瓶颈手册 + 全套工作流 Markdown”，支持搜索、筛选、一键加入研究台。
3. **交付可校验**：每个漏洞固定为 **一份报告 + txt 附件 + 原始图片文件夹**；报告有占位检查，图片按原始字节入库并校验 SHA-256，一键导出 zip。

---

## 2. 产品目标与非目标

### 2.1 目标

- **单人可用**：Windows 10/11 双击启动，浏览器打开本地工作台；无需云端账号、数据库或 Docker。
- **与现有资产无缝衔接**：复用 `config/scope.yaml`、`config/settings.yaml`、`autosrc` 与现有 `.dsh/skills/src-*`，不重复造轮子。
- **可装配 DSH**：提供 Host-only 插件和技能封装，让 DSH 会话能直接往案例里记笔记、建节点、建漏洞草稿、读工作流、导入手工/流水线结果。
- **证据优先**：所有结论区分 F（事实）/ I（推断）/ H（假设）；缺项只生成 `【待补充：…】`，不编造请求响应、影响或复现结果。
- **原始样本**：截图只做 **原样字节拷贝**，不裁剪、不压缩、不转码、不合成；入库即计算 SHA-256，导出前后可校验。
- **可移植**：数据目录可整体拷贝；单个漏洞可独立打包；Windows 发行物带启动脚本，并附 PyInstaller 打包脚本。

### 2.2 非目标（产品边界）

- 不做漏洞利用平台：不内置任何自动利用、爆破、撞库、WAF 绕过、拖库、权限维持能力。
- 不替代人工验证：自动化扫描只产出“线索节点”，不会自动升格为“可提交漏洞”。
- 不自动改授权范围：工作台只读 `scope.yaml` 做校验，所有扩域都必须由用户在文件里显式维护。
- 不生成伪造图像或“示意截图”：界面不提供标注、拼接、AI 生图、重编码能力。
- 不做多人协作/云同步（v0.1）：所有数据落在本机数据目录。

---

## 3. 用户与典型场景

**用户**：在授权 SRC/EDUSRC/补天/OSRC 项目里做 Web 安全研究的白帽子；习惯用 DSH、AutoSRC 和 Markdown。

### 场景 A：接到一个新项目，从 0 建立作战地图

1. 在工作台“新建项目”，填写平台、授权范围文件、时间窗、QPS、账号前置条件。
2. 先在“资产与侦察”里做 `scope check`，再干跑校验目标；通过后运行 `autosrc` 的阶段任务。
3. 导入结果：存活资产、线索、目标自动进入研究图谱；每条边自动生成轨迹。
4. 在“手法库”按指纹搜卡（如 `actuator`、`Swagger`），点“加入研究台”生成待验证假设节点。
5. 每验证一步，点“记一笔”或在节点上编辑状态；证据附件和原图挂在漏洞草稿里。
6. 9 问门全过，生成报告，导出 zip。

### 场景 B：扫完没洞，卡在“资产少/全 401/静态站/JS 混淆”

1. 打开“瓶颈手册”，按症状选择卡（如“只有 CDN 首页，没有业务入口”）。
2. 卡上给出：**先分清什么**、**可用的搜索语法**、**下一组最小动作**、**何时停**。
3. 把瓶颈节点写入研究台，记录“已尝试/失败原因/15 分钟止损点”，避免重复劳动。
4. 打开“工作流 → 资产全景收集”，按来源矩阵补盲区（证书 SAN、ICP、招标、GitHub、App/小程序、供应链等）。

### 场景 C：在 DSH 里和 AI 一起研究，同时把过程写回工作台

DSH 调用 `src_studio_*` 工具：创建案例、记录节点、把判断写进图谱、查询手法卡/工作流、生成漏洞草稿。工作台界面与 DSH 共享同一数据目录，刷新即可看到。

---

## 4. 信息架构

```text
SRC Studio
├── 功能模式切换        漏洞版（证据·危害·最小证明）/ 运维版（全面·深度·整改闭环），保存到项目
├── 总览 Overview        项目卡片、研究进度、下一步建议、快速记录
├── 研究台 Research      研究图谱（节点+连线）+ 节点检查器 + 轨迹时间线
├── 运维总览 OPS         资产/巡检覆盖、整改状态、闭环完整度、逾期与动态下一步
├── 资产与巡检 OPS Assets 资产运维字段台账 + 12 域 36 项基线巡检 + 异常转整改
├── 风险与修复 OPS Risks  整改项台账、完整修复方案、8 个闭环门、整改单 Markdown
├── 运维知识库 OPS KB    12 个运维域：深查对象、证据、修复步骤/验证/回滚/长期加固
├── AI 助手 AI           用户配置的 OpenAI 兼容模型；带项目上下文对话，可一键记入研究台
├── 资产与侦察 Assets    范围校验、目标输入、autosrc 干跑/扫描任务、运行结果导入、资产表
├── 手法库 Playbook      手法卡检索 / 瓶颈手册 / 搜索语法
├── 工作流 Workflows     全套作战流程 Markdown 阅读与复制
├── 漏洞仓 Vault         漏洞列表、结构化字段、报告正文、txt 附件、原图、9 问门、导出
└── 设置 Settings        数据目录、项目根目录、版本、诊断；OpenAI 兼容大模型接入（Base URL + API Key + 模型 ID）
```

主导航固定在左侧；案例切换器在左上；所有视图共享同一个案例上下文。

---

## 5. 核心领域模型

### 5.1 Case（项目）

```json
{
  "id": "case-20261219-abcdef",
  "name": "某项目 SRC 研究",
  "platform": "EDUSRC",
  "status": "active",
  "scope_file": "config/scope.yaml",
  "settings_file": "config/settings.yaml",
  "scope_note": "授权依据、资产归属说明、测试时间窗",
  "window": "2026-12-19 10:00 ~ 2026-12-25 18:00",
  "qps": 5,
  "accounts": "两个自控账号 A/B（如涉及越权）",
  "tags": ["EDUSRC"],
  "created_at": "...",
  "updated_at": "..."
}
```

### 5.2 Research Graph（研究图谱）

- **节点**：`asset`（资产）、`endpoint`（入口）、`hypothesis`（待验证假设）、`test`（验证动作/结果）、`evidence`（证据）、`finding`（确认发现/线索）、`blocker`（瓶颈/停止原因）、`note`（随手记录）。
- **节点字段**：`id, type, title, summary, status, url, vuln_id, tags, x, y, created_at, updated_at`。
  - `status`：`todo / testing / confirmed / rejected / parked / info`。
- **连线**：`id, from, to, label, created_at`，用于表达“资产 → 入口 → 假设 → 验证 → 证据 → 发现”的推进关系。
- **轨迹（Trail）**：`trail.jsonl` 只追加不改写。字段：`id, ts, kind, title, detail, node_id, refs`。每次新建节点、连线、导入运行、建漏洞、加证据、改报告都会追加一条；快速记录直接写一条 `note` 并生成 `note` 节点。

### 5.3 Asset / Run

- `assets.json`：手工登记 + 流水线导入的资产，按规范化 URL/host 去重。字段：`id, label, url, kind, status, source, note, tags, created_at`。
- `runs.json`：导入记录：`run_id, path, imported_at, started_at, live_count, finding_count, stats`，并保存 `run.json` 的摘要。
- 自动入图规则：
  - 每个 target/根域 → `asset` 节点；
  - 每个 live URL → `asset` 节点，与同 host 根域连线（若存在）；
  - 每条 finding → `finding` 节点（标题前缀 `[线索]`，状态 `todo`），与 URL 对应资产连线；
  - 轨迹记录导入摘要。**finding 只作为线索，不自动创建漏洞报告。**

### 5.4 Vulnerability（漏洞包）

目录结构（落盘即交付结构）：

```text
<case>/vulnerabilities/<vuln_id>/
├── report.md                  # 唯一报告正文（可编辑）
├── attachments/               # 仅 .txt 附件（原始字节，不解释内容）
│   ├── request-1.txt
│   └── response-1.txt
├── images/                    # 仅原始样本图（PNG/JPEG 原字节）
│   ├── 001-original.png
│   └── 002-original.jpg
├── meta.json                  # 结构化字段、F/I/H、9 问、附件/图片索引
└── manifest.json              # 完整性清单（sha256、尺寸、策略）
```

- **报告**：支持 `standard`（七段式，来自 `src-report`）、`edusrc`（人工复现声明强化）、`osrc`（六章 + 提交前待替换清单）。生成器只填用户写下的字段，其余给出 `【待补充：…】`。
- **txt 附件**：只接受 `.txt`；按上传字节存储；重复 SHA-256 不重复存储；保存原始文件名（净化路径穿越与非法字符）。
- **图片**：只接受 PNG/JPEG（按魔数校验并解析尺寸），最大 8 MB；原字节存储，记录 SHA-256、宽高、原始文件名、来源 URL、采集时间、备注；不做任何转换；提交前可一键校验全部哈希。
- **9 问门**：Q1–Q9 布尔值与备注保存于 `meta.json.qa`；全部勾选只表示“自检通过”，人工仍需复核。
- **导出**：zip 内固定为 `<标题>/report.md`、`<标题>/attachments/*.txt`、`<标题>/images/*`、`<标题>/images/sha256.txt`。

### 5.4.0 运维版数据模型（OPS mode）

- `case.mode`：`vuln`（默认）或 `ops`，随案例保存；页面左侧模式切换调用 `PATCH /api/cases/<id>`。两个模式共用资产、研究图谱、轨迹、漏洞包、AI 对话等数据。
- `assets.json` 扩展运维字段：`owner, environment, criticality, exposure, stack, version, os, ip, ports, backup, monitoring, tls, last_checked, ops_note`；`PATCH /api/cases/<id>/assets/<aid>` 校验枚举并同步图谱节点。
- `knowledge/ops.json`：12 个运维域（资产/账号/补丁/备份/日志/网络/证书/中间件云容器/数据/主机终端/变更应急/供应链），每域含在哪里查、深度检查、证据、基线巡检项（共 36 项）、完整修复（目标/步骤/验证/回滚/长期加固）。
- `ops_checks.json`：按知识库初始化的 36 项巡检，状态 `todo/ok/issue/na`，可关联资产、备注与时间；知识库新增检查项自动合并。
- `ops_issues.json`：整改项字段含优先级 `P0–P3`、严重等级、状态（待评估/待修复/修复中/待验证/已完成/已接受风险/已搁置）、责任人、到期、关联漏洞包、现象/证据/影响/根因、整改目标、步骤、变更影响/窗口/审批、回滚方案、验证方案与结果、长期加固、8 个闭环门（`g1..g8` + note）与来源。
- **完整性约束**：状态设为 `已完成` 时，服务端要求 8 个闭环门全部确认且关键字段（现象/影响/根因/证据/目标/步骤/窗口审批/回滚/验证方案与结果/长期加固/责任人）非空；否则拒绝保存。整改单文件：`ops_reports/<issue-id>.md`。
- Ops 摘要：资产覆盖率（负责人/分级/环境/备份/监控/最近检查）、巡检覆盖率与分域统计、未关闭/逾期/P0P1/平均闭环完整度/状态分布，用于运维总览与 AI 上下文。

### 5.4.1 大模型配置与 AI 对话

- `ai/providers.json`：模型配置列表。字段：`id, name, base_url, model, key_mode, key_blob, key_hint, created_at, updated_at, last_test_*`。
  - 仅支持 OpenAI 兼容格式：`GET {base_url}/models`、`POST {base_url}/chat/completions`（Bearer 鉴权）；Base URL 可为根路径或完整 `/chat/completions`，服务端归一化。
  - API Key 在 Windows 上用当前用户 DPAPI（CryptProtectData）加密后保存；API 只返回 `has_key` 与尾号；上游错误信息脱敏。无鉴权的本地端点可留空 Key。
  - 设置页负责添加/编辑/删除/测试连接/获取模型列表；每次测试结果记录 `last_test_ok/at/error/models`。
- `cases/<id>/ai_chat.json`：当前项目的 AI 对话记录（`role: user/assistant, content, ts`），最多保留 200 条；不含 API Key。
- `/api/ai/chat`：本地服务用保存的 Key 向上游发起非流式请求；`system` 提示词由服务端注入（研究纪律 + 可选项目上下文）。上下文只在客户端 `use_context=true` 时附带：范围摘要、节点前 50、最近轨迹 18 条、漏洞包摘要、与问题相关的手法/瓶颈卡（总长度受限）。浏览器不直接接触 API Key，避免 CORS。
- AI 回复可一键 `POST /api/cases/<id>/trail` 写成 `note` 节点与轨迹；AI 结果只是建议，不自动生成漏洞结论。

### 5.5 报告结构

标准七段：

1. 一句话影响
2. 影响范围
3. 复现步骤
4. 证据（F/I/H、附件、原始截图）
5. 根因分析
6. 修复建议
7. 时间线与声明

规则：

- 正文只允许 F 和由 F 支撑的 I；H 只出现在“后续验证计划”小节。
- 缺少的字段一律 `【待补充：<缺什么>｜取证：<怎么补>】`，禁止编造具体数据。
- 报告中的敏感信息由作者按平台规范脱敏；工具不自动“美化”或生成数据。
- 报告正文可手动编辑；`生成正文` 会覆盖当前 `report.md`，界面会先确认。

---

## 6. 关键流程

### 6.1 资产与流水线

```text
选范围文件（只读） → 输入目标（每行一个） → 干跑校验（不发请求）
    → 正式运行 autosrc（子进程，固定用现有 scope 闸门）
    → 生成 run_dir → 自动导入研究图谱 → 线索表
```

- 工作台不直接改写 `scope.yaml`；范围校验失败时只显示原因。
- 扫描进程默认 QPS 5，范围 1–50；`--stages` 白名单为 `recon,probe,crawl,dirmap,checks,report`。
- 每个任务日志保存在 `<case>/jobs/<job_id>.log`，结果保存在 `<case>/runs/<job_id>/`；页面可取消（terminate）。
- 真实目标操作前，界面要求勾选“已核对授权范围、资产归属与测试时间窗”。
- 运行中的任务状态可通过 `/api/cases/<id>/jobs/<job_id>` 轮询；服务重启后遗留的运行中任务标为 `interrupted`。

### 6.2 研究台闭环

```text
资产/入口 → 写假设（可证伪） → 最小验证 → 记下实际观测（F）
    → 绑定证据（txt/原图） → 形成发现（I）→ 9 问门 → 报告 → 导出
```

节点状态与 15 分钟/3 次规则：

- 同一端点 **15 分钟** 无新事实 → 状态改 `parked`，记录“什么条件下值得回来”。
- 同一假设连续 **3 次** 最小验证失败 → 状态改 `rejected`，写明失败原因与排除的误报。
- 触发权限/真实数据/WAF/异常 → 建 `blocker` 节点并写停止原因。

### 6.3 证据入库

- txt：`.txt`，UTF-8/原字节；建议命名 `request-1.txt`、`response-1.txt`、`notes.txt`。
- 图片：`.png/.jpg/.jpeg`；由用户从真实目标页面/工具界面直接获取；入库即只读，不支持编辑或覆盖。
- 入库后 `manifest.json` 更新；导出前调用 `verify`，任一哈希不符则明确告警。

---

## 7. 知识库设计

`knowledge/techniques.json` 是结构化“手法卡”数据源，由工作台加载并检索：

- **技法卡（techniques）**：21 类常见 Web/SRC 方向。每张卡含：别名、适用阶段、在哪找、入口信号、最小证明、证据清单、停止条件、瓶颈分支、引用技能。
- **瓶颈卡（bottlenecks）**：按“症状”检索的破局手册，例如资产少、只有 CDN、全部 401、WAF 拦截、JS 混淆、无参数、静态站、只出低危、报告被退回、时间耗尽。
- **搜索语法（queries）**：crt.sh、FOFA/Quake/Hunter/ZoomEye/Shodan/Censys、Google/Bing、GitHub/Gitee、Common Crawl/Wayback 的安全查询模板；仅用于**授权资产与公开信息**。

内容来源标注到现有技能：`src-hunter-core`、`src-recon`、`src-vuln-playbook`、`src-validate`、`src-report`、`src-toolbox`、`owasp-web-audit`、`osrc-vuln-formatter` 以及 `docs/` 内复盘。引用仅表示“方法出处”，不声称任何外部工具已安装。

`workflows/` 存放完整可读 Markdown（总流程、资产全景、瓶颈、手法与位置、取证、报告、DSH 装配、本地实战复盘）。界面直接读取；打包时一并进入发行物。

---

## 8. DSH 集成

### 8.1 插件

位置：`dsh-plugins/src-studio/`（Host-only bundle）。

- 工具（`ctx.tools.register` + 原始 JSON Schema，避免额外依赖）：
  - `src_studio_overview`：列出案例、统计、数据目录、服务地址。
  - `src_studio_record`：向当前/指定案例追加 trail；可同时创建节点。
  - `src_studio_link`：给两个节点连线。
  - `src_studio_vuln`：创建/更新漏洞草稿，按模板生成报告。
  - `src_studio_playbook`：检索手法卡、瓶颈卡、搜索语法。
  - `src_studio_workflow`：列出或读取工作流 Markdown。
  - `src_studio_import_run`：把已有 `autosrc` 运行目录导入案例。
- 通过 `python -m src_studio bridge` 的 JSON stdin/stdout 协议调用工作台服务，不直接改文件；工作台服务负责路径安全与数据校验。
- 插件配置：`projectRoot`（留空自动识别工作区/发行包根目录）、`python`（源码模式，默认 `python`）、`executable`（可选；发行包自动使用根目录 `SRC-Studio.exe bridge`，无需系统 Python）、`home`（可选）、`timeoutMs`。
- 安装：DSH → Plugins → Add plugin → 选择该目录 → 启用；详情页有完整说明。

### 8.2 技能封装

`.dsh/skills/src-studio/SKILL.md`：把“加载工作流 → 建案例 → 记节点 → 查手法 → 写漏洞包 → 导出”的调用顺序封装成 DSH 技能，引用原有 `src-*` 技能而不是替换它们。

---

## 9. 技术架构

```text
┌────────────────────┐   HTTP/JSON（127.0.0.1 + 随机 token）   ┌────────────────────┐
│  浏览器 SPA（原生 JS） │ ────────────────────────────────────▶ │ Python 标准库服务     │
│  图谱 / 表单 / 预览   │ ◀──────────────────────────────────── │ ThreadingHTTPServer  │
└────────────────────┘                                      └─────────┬──────────┘
                                                                     │
                        ┌────────────────────────────────────────────┤
                        ▼                                            ▼
                StudioService（JSON 文件）                     autosrc 子进程 / 导入
                cases / graph / trail / vuln                 scope.yaml 硬闸门
```

- **零额外运行时依赖**：服务端只用 Python 标准库 + PyYAML（读取 scope）/ markdown 可选；不引入数据库、不启动外部服务。
- **本地安全**：只绑定 `127.0.0.1`；除首页静态资源外所有 `/api/*` 需要 `X-Studio-Token`；校验 `Host`/`Origin` 防 DNS rebinding；限制请求体大小；静态资源白名单；文件名净化与目录逃逸校验。
- **原子写**：JSON 文件写临时文件后 `os.replace`；轨迹追加写；案例级锁。
- **前端**：原生 HTML/CSS/JS，无 CDN、无外链字体、无构建链；CSP 限制脚本源为 `'self'`；所有用户文本经 `textContent`/转义。
- **启动**：`python -m src_studio` 启动服务并打开默认浏览器；Windows 脚本 `SRC-Studio.cmd` / `run-studio.cmd`。打包用 PyInstaller，数据目录默认在 exe 同级 `SRC-Studio-Data`，源码运行时默认 `data/studio`。
- **可测试**：核心逻辑与 HTTP 分层；`tests/test_studio.py` 覆盖存储、证据、报告、API 与安全；可选 Playwright 冒烟测试。

---

## 10. HTTP API 摘要

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/bootstrap` | 版本、目录、案例列表、知识库与工作流索引 |
| GET | `/api/cases/<id>` | 案例完整包（case/graph/trail/assets/runs/vulns/jobs） |
| POST | `/api/cases` | 新建案例 |
| PATCH | `/api/cases/<id>` | 更新案例元信息 |
| POST | `/api/cases/<id>/nodes` · PATCH/DELETE `.../nodes/<nid>` | 节点增改删 |
| POST | `/api/cases/<id>/edges` · DELETE `.../edges/<eid>` | 连线 |
| POST | `/api/cases/<id>/trail` | 追加 trajectory 记录（可带节点创建） |
| POST | `/api/cases/<id>/assets` | 手工登记资产（自动入图） |
| POST | `/api/cases/<id>/scope-check` | 用案例范围文件校验主机/URL/IP/CIDR |
| POST | `/api/cases/<id>/scan` | 启动 autosrc 任务（干跑或正式） |
| GET | `/api/cases/<id>/jobs/<jid>` | 任务状态 + 日志尾部 |
| POST | `/api/cases/<id>/jobs/<jid>/cancel` | 取消任务 |
| POST | `/api/cases/<id>/runs/import` | 导入已有 run 目录 |
| GET | `/api/cases/<id>/runs/<run_id>/file` | 读取已导入运行目录内的安全相对文件 |
| POST | `/api/cases/<id>/vulns` | 新建漏洞包 |
| GET/PATCH | `/api/cases/<id>/vulns/<vid>` | 查看/更新漏洞元信息（可重新生成报告） |
| PUT | `/api/cases/<id>/vulns/<vid>/report` | 保存报告正文 |
| POST | `.../attachments` | 上传 txt（原始字节） |
| POST | `.../screenshots` | 上传原图（原始字节） |
| GET | `.../file` | 获取附件/图片字节（带 token） |
| POST | `.../verify` | 校验清单哈希 |
| POST | `.../export` | 生成并返回 zip（字节流） |
| GET/PUT | `/api/cases/<id>/ai` | 读取/保存当前项目的 AI 对话记录（不含 Key） |
| GET | `/api/ops/knowledge` | 运维知识库（12 域、36 项检查、完整修复方案） |
| GET | `/api/cases/<id>/ops` | 运维数据包：巡检、整改项（含报告）、汇总指标 |
| PATCH | `/api/cases/<id>/assets/<aid>` | 更新资产运维字段并同步研究图谱 |
| PATCH | `/api/cases/<id>/ops/checks/<check-id>` | 更新基线巡检状态/关联资产/说明 |
| POST/PATCH/DELETE | `/api/cases/<id>/ops/issues[/<iid>]` | 新建/更新/删除整改项（更新时重建整改单） |
| GET | `/api/cases/<id>/ops/issues/<iid>/report` | 下载整改单 Markdown |
| GET/POST | `/api/ai/providers` | 列出（脱敏）/新增 OpenAI 兼容模型配置 |
| PATCH/DELETE | `/api/ai/providers/<pid>` | 更新/删除模型配置；Key 留空保留，可显式清除 |
| POST | `/api/ai/providers/<pid>/test` | 用 `/models` 测试连接并记录状态 |
| POST | `/api/ai/models` | 获取模型列表（Base URL/Key 或已保存配置） |
| POST | `/api/ai/chat` | 经本机服务代理 Chat Completions（注入系统提示/可选项目上下文） |
| GET | `/api/knowledge` | 手法卡/瓶颈卡/搜索语法 |
| GET | `/api/workflows/<name>` | 工作流正文 |

---

## 11. 里程碑与验收

### v0.1（本次交付）

- [x] 案例管理、研究图谱、轨迹记录
- [x] 手法卡 21 类 + 瓶颈手册 + 搜索语法
- [x] 全套工作流 Markdown（9 篇，含本地实战复盘与经验卡、运维版巡检与整改闭环）
- [x] AutoSRC 范围校验、干跑/扫描任务、结果导入
- [x] 漏洞仓：结构化字段、三种报告模板、txt 附件、原始截图、哈希校验、zip 导出
- [x] DSH 插件 + 技能封装
- [x] 用户提供 logo 的应用/Web/插件图标与品牌展示
- [x] 用户自填 Base URL + API Key 的 OpenAI 兼容模型接入（DPAPI 加密、脱敏、/models 测试、chat 代理）与 AI 助手视图（项目上下文、一键记入研究台）
- [x] 漏洞版 / 运维版双模式：模式切换持久化、运维总览、资产运维字段、12 域 36 项基线巡检、整改项 8 门闭环、整改单 Markdown、运维知识库、运维版 AI 上下文与工作流
- [x] 自动化测试、浏览器冒烟、Windows 脚本与打包

### 验收标准

- 从空目录启动：5 分钟内可以建案例、导入一次示例子运行、记录一条假设、生成一个包含占位符的报告并导出 zip。
- 证据：修改任意图片一个字节后校验必然失败；上传 `.html/.svg/.exe` 等被拒绝。
- 安全：无 token 的 API 请求返回 401；带 `../` 的文件名/路径不能读出数据目录之外文件。
- 兼容：原有 23 个 AutoSRC 测试继续全绿；新增 Studio 测试全绿。

---

## 12. 后续路线（v0.2+）

- 本地浏览器扩展或 CDP 原始截图一键入库（仍保留原字节 + 来源 URL + 时间戳）。
- 案例级导出（所有漏洞包 + 研究图谱 SVG + 工作流附录）。
- 知识库导入器：从本地 `.dsh/skills/*/SKILL.md` 生成卡片摘要并保留出处。
- 证据脱敏辅助（只生成脱敏副本，原件不变，双文件哈希对照）。
- 更多平台模板（补天/HackerOne/Bugcrowd）与平台字段映射表单。
- 插件 Client 面板：在 DSH 会话内展示当前案例与最近轨迹。
