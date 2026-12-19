---
name: src-studio
description: SRC Studio（猎迹工作台）总封装技能。把 SRC 研究过程落到本地案例、研究图谱、手法库/工作流、漏洞包（report.md + txt 附件 + 原始截图）与 DSH 插件工具中。
whenToUse: 当用户要求使用 SRC Studio/猎迹工作台、记录研究过程/画攻击面图、整理手法卡与工作流、生成或导出漏洞包、或在 DSH 中把观察/假设/漏洞草稿写回工作台时加载。
---

# SRC Studio · 猎迹总封装

> 本技能不替换规则。开始任何测试动作前，仍按顺序加载：`src-hunter-core` → `src-engagement-gate`（如存在）→ `src-recon` → `src-vuln-playbook` → `src-validate` → `src-report`；横切 `src-toolbox`、`owasp-web-audit`，OSRC 项目再加载 `osrc-vuln-formatter`。
> 规则冲突时回到 `AGENTS.md` 与平台规范原文，取更严格者。

## 1. 产品定位

SRC Studio 是一个**本地优先的 SRC 研究工作台**（Windows 浏览器界面 + DSH Host-only 插件 + JSON 桥接）：

- 过程可回溯：每条记录写入 append-only `trail.jsonl`，可在研究台生成节点与连线。
- 方法可复用：21 张手法卡、13 张瓶颈卡、18 条搜索语法与 9 篇工作流 Markdown（含运维版 12 域巡检与整改闭环），离线可读。
- 两个功能模式：漏洞版（证据、最小证明、危害定级）与运维版（全面覆盖、深度检查、资产台账、36 项基线巡检、整改 8 门闭环、整改单），可在页面左侧切换并共用项目数据。
- 证据可校验：每个漏洞固定为 `report.md` + `attachments/*.txt` + `images/*`（原始 PNG/JPEG 字节）+ SHA-256 清单。
- 自动化是线索：AutoSRC 命中只进研究台标为待验证线索，不自动创建漏洞报告。

## 2. 数据与路径

- 工作区根：`<workspace>`（可配置）；数据目录默认 `data/studio/`（或 `SRC_STUDIO_HOME`）。
- 案例：`cases/<case_id>/`，包含 `case.json`、`trail.jsonl`、`graph.json`、`assets.json`、`runs.json`、`jobs.json`、`vulnerabilities/<vuln_id>/`。
- 工作流：`workflows/`；知识库：`knowledge/techniques.json`（由 `knowledge/build_knowledge.py` 生成）。
- 本地服务只监听 `127.0.0.1`，API 需会话 token；数据不上传第三方。

## 3. 工具调用顺序

### 3.1 检查工作台

1. 调 `src_studio_overview`：确认工作台数据目录、现有案例与插件可用。若工具不可见，提示用户在 DSH 的 Plugins → Add plugin 选择 `dsh-plugins/src-studio/` 并确认 `projectRoot`/`python`。
2. 没有案例时，让用户在工作台界面创建（或在工作台首页点“新建项目”）；写清平台、范围文件、时间窗、QPS、账号。不要擅自改 `scope.yaml`。

### 3.2 载入方法与建图

1. `src_studio_workflow(action=read, name=00-总流程与决策闸门)` 与资产/瓶颈工作流。
2. 用 `src_studio_record` 记录 `asset` / `endpoint` / `hypothesis` / `blocker` 节点；`hypothesis` 必须写可证伪条件与预期观测。
3. 用 `src_studio_playbook` 查指纹/症状；把匹配卡的“最小证明”和“停止条件”写进节点，不要整段照搬成结论。
4. 用 `src_studio_link` 把 `资产 → 入口 → 假设 → 验证 → 证据 → 发现` 串起来。

### 3.3 验证与证据

- 实际观测才能写成 F；I 必须由 F 支撑；H 只放在后续计划。
- 每完成一次最小验证，用 `src_studio_record(node_type=test/evidence/finding)` 记下状态与证伪结果；失败也要写。
- **只能由用户上传原始 .txt 附件与原始 PNG/JPEG 截图**（工作台界面）。不要用文本生成图片，不要改图；需要脱敏时请用户提供脱敏副本并保留原样本说明。
- 卡住时用 `src_studio_playbook(kind=bottlenecks)` 查对应症状，记录 `blocker` 节点（症状/已试/下一步/止损）。

### 3.4 漏洞草稿与报告

1. `src_studio_vuln(action=create, fields={title, vuln_type, severity, template, asset, asset_url, ...})`。
2. 只填已经确认的字段；`impact` 没证据时留空，由生成器写 `【待补充：…】`。
3. 需要模板正文时 `src_studio_vuln(action=generate, vuln_id=..., template=standard|edusrc|osrc)`。标准七段、EDUSRC 人工复现强化、OSRC 六章；OSRC 末尾会列出待替换清单。
4. 9 问门与导出在浏览器工作台完成（`qa` 可通过 `update` 写入，但请逐条以用户确认为准）；导出前校验哈希。
5. 状态不要擅自改为“可提交”；由用户做最终判断。

### 3.5 导入运行

- `src_studio_import_run(case_id?, run_dir)` 只解析 `run.json`/`report.json`，不执行目录内脚本。
- 导入后提醒：finding 是待验证线索；不要把规则命中写成漏洞结论。

## 4. 工具缺失时的等价命令

```powershell
# 启动工作台（本地浏览器界面）
python -m src_studio

# 读取工作流（也可直接读文件）
python -m src_studio bridge   # stdin 传 {"action":"workflow.read","name":"00-总流程与决策闸门"}
```

AutoSRC 仍用原命令，先干跑：

```powershell
python -m autosrc --config config/settings.yaml --scope config/scope.yaml scan -t data\targets\xxx.txt --dry-run
```

## 5. 边界与自检

- [ ] 没有为了跑通去改 scope；所有目标先过 Scope Check 与干跑。
- [ ] 没有编造请求/响应/截图/影响/复现结果；缺失字段保留占位。
- [ ] 没有把 H 写成完成态结论；9 问 Q6 一票否决。
- [ ] 没有写入/扩大利用/批量/爆破；拿到权限、真实数据、WAF、异常即停并记录。
- [ ] 图片均为真实原样本；报告、txt 附件、图片都在同一漏洞包；导出前校验通过。
- [ ] 提交前由用户本人独立复现并确认环境/时间/声明。

## 6. 输出风格

结论先行；报告字段具体；F/I/H 标注清楚；引用文件用相对路径或工作台路径；不要输出无证据的“发现 N 个漏洞”。