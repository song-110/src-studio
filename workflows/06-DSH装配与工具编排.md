# 06 · DSH 装配与工具编排

> 目标：让 DSH 会话、工作台界面和 `autosrc` 共用同一个案例数据目录，做到“边研究边记录、边验证边成包”。

---

## 1. 三种使用方式

### 1.1 只用本地工作台

```powershell
cd <你的工作区目录>
.\run-studio.cmd
# 或
python -m src_studio
```

- 默认启动 `http://127.0.0.1:<随机端口>` 并打开浏览器。
- 终端会打印带一次性 token 的地址；不要把这个地址发给别人。
- 数据默认在 `data/studio/`；可用环境变量 `SRC_STUDIO_HOME` 改位置。
- 关闭终端或按 Ctrl+C 即停止服务；数据不会上传。

### 1.2 在 DSH 里装配插件

1. 打开 DSH → **Plugins → Add plugin** → 选择本地目录 `dsh-plugins/src-studio/`。
2. 在插件配置中确认 `projectRoot` 留空即可自动识别工作区/发行包目录（单独安装到别处时再填实际路径）；`python` 指向可执行的 Python 3.12+（发行包会自动使用 `SRC-Studio.exe bridge`）。
3. 启用后，新会话里应出现 `src_studio_*` 工具（或由工具目录刷新后可见）。
4. 用 `src_studio_overview` 检查是否能读到案例与数据目录。
5. 插件详情页包含工具说明与数据流；如果目录移动，先改 `projectRoot`。

> 插件只读写工作台数据目录，不发任何对目标的网络请求。扫描仍由 `autosrc` 在范围闸门内执行。

### 1.3 工作台 + DSH 同时开

- 两者共享 `data/studio/`；界面刷新（`F5` 或点“刷新”）即可看到 DSH 写入的节点/轨迹/漏洞草稿。
- 写操作由 Python 服务层加锁并原子写；冲突时后写者覆盖元数据字段，轨迹始终追加保留。

---

## 2. DSH 工具清单

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `src_studio_overview` | 读案例列表、统计、数据目录与服务地址 | 无 |
| `src_studio_record` | 追加轨迹；可同时创建研究节点 | `case_id?`, `title`, `detail?`, `node_type?`, `status?`, `asset_url?` |
| `src_studio_link` | 给两个节点连线 | `case_id?`, `from_node`, `to_node`, `label?` |
| `src_studio_vuln` | 新建/更新漏洞草稿、生成报告 | `action`, `case_id?`, `vuln_id?`, 字段对象 |
| `src_studio_playbook` | 查手法卡/瓶颈卡/搜索语法 | `query?`, `category?`, `kind?`, `limit?` |
| `src_studio_workflow` | 列出/读取工作流 | `action`, `name?` |
| `src_studio_import_run` | 导入已有 `autosrc` 运行目录 | `case_id?`, `run_dir` |

`case_id` 省略时取最近更新的案例（没有案例会返回提示，需要先在工作台新建）。

工具返回 JSON 字符串或摘要，错误以清晰文本返回；不会因普通校验失败终止会话。

---

## 3. 推荐协作顺序（DSH + 工作台）

```text
1. src_studio_overview              # 看有没有现成案例
2. src_studio_workflow(资产全景)      # 载入方法
3. src_studio_workflow(瓶颈)          # 遇到卡点时查
4. src_studio_record(asset/hypothesis)# 开始留痕
5. 用 autosrc 做干跑/阶段扫描          # 范围闸门在 CLI 内
6. src_studio_import_run             # 线索自动入图
7. src_studio_playbook(query=指纹)    # 选手法卡
8. 最小验证 → src_studio_record(test/evidence) → 上传附件/原图（界面）
9. src_studio_vuln(action=create)    # 建漏洞包
10. src_studio_vuln(action=update/generate)
11. 工作台导出 zip → 人工复核 → 提交
```

---

## 4. 与现有技能的关系

加载顺序建议：

```text
src-hunter-core
  → src-engagement-gate（若可用）
  → src-recon
  → src-vuln-playbook
  → src-validate
  → src-report（OSRC 时再叠加 osrc-vuln-formatter）
横切：src-toolbox、owasp-web-audit
总封装：src-studio（本产品新增）
```

`src-studio` 不复制规则，只负责“把规则与流程落到案例、节点、漏洞包与工作流”。遇到规则冲突，回到 `AGENTS.md` 与平台规则原文。

---

## 5. AutoSRC 命令与工作台映射

```powershell
# 干跑校验（不发请求）
python -m autosrc --config config/settings.yaml --scope config/scope.yaml scan -t data/targets/xxx.txt --dry-run

# 只跑侦察/探测/爬取
python -m autosrc --config config/settings.yaml --scope config/scope.yaml scan -t data/targets/xxx.txt --stages recon,probe,crawl

# 全流程（默认 QPS 5）
python -m autosrc --config config/settings.yaml --scope config/scope.yaml scan -t data/targets/xxx.txt -n 项目名 --qps 5
```

工作台发起任务时：

- 把目标写入 `<case>/scan-input/targets-<时间>.txt`，不修改 `config/scope.yaml`；
- 使用 `sys.executable -m autosrc ...` 启动子进程；
- `--run-dir` 指向 `<case>/runs/<job_id>`；
- 结束后自动调用 `ingest_run`：资产与线索入图，不自动建漏洞包；
- 失败时保留完整日志；范围校验失败属于退出码 2，界面原样显示错误。

外部工具（nuclei/ffuf/nmap/sqlmap 等）当前不在本会话注册，工作台也不默认调用。需要时按 `src-toolbox` 的分级与限制单独编排，手工把结果导入研究工作台。

---

## 6. 目录与数据约定

```text
data/studio/
├── cases/
│   └── <case_id>/
│       ├── case.json
│       ├── trail.jsonl
│       ├── graph.json
│       ├── assets.json
│       ├── runs.json
│       ├── jobs.json
│       ├── scan-input/
│       ├── jobs/<job_id>.log
│       ├── runs/<job_id>/...
│       └── vulnerabilities/<vuln_id>/
│           ├── report.md
│           ├── attachments/*.txt
│           ├── images/*
│           ├── meta.json
│           └── manifest.json
```
- 所有路径都由服务层解析并检查逃逸；API 不返回数据目录外的文件。
- 导入 run 目录时默认只读 `run.json` 与少量产物文件，不执行其中的任何脚本。
- 导出 zip 不带 `meta.json`、`manifest.json` 和运行日志，只含报告、txt 附件、原图与 sha256 清单。

---

## 7. 命令行桥接（DSH 插件使用）

```powershell
# 从 stdin 读取 JSON，结果 JSON 写到 stdout
@'
{"action":"overview","home":"D:\\SRC-Studio\\data\\studio"}
'@ | python -m src_studio bridge
```

主要 action：

- `overview`、`cases.list`、`cases.create`
- `record`、`link`
- `vuln.create`、`vuln.update`、`vuln.generate`、`vuln.get`
- `playbook.search`、`workflow.list`、`workflow.read`
- `run.import`

`home` 可由请求传入（插件从配置或环境变量 `SRC_STUDIO_HOME` 取默认值）；`project_root` 默认由模块位置推断，并可通过 `--project-root` 指定。

---

## 8. 工作台安全检查清单（每次启动）

- [ ] 服务只绑定 `127.0.0.1`，不是 `0.0.0.0`
- [ ] 浏览器地址带 token；未把地址/日志发给不可信的人
- [ ] API 无 token 返回 401；静态目录无目录穿越
- [ ] `scope.yaml` 仍是你维护的授权范围；工作台没有自动扩域
- [ ] 截图只上传真实目标原样本（PNG/JPEG），不编辑、不合成
- [ ] 导出前校验通过；敏感字段已按平台要求脱敏
- [ ] 关闭工作台服务后，数据仍只在本地 `data/studio/`

---

## 9. Windows 打包与分发

源码运行即可使用；需要单文件/文件夹发行物时：

```powershell
pip install -r requirements.txt
pip install pyinstaller
.\packaging\build.ps1
```

- 输出：`dist/SRC-Studio/SRC-Studio.exe`（onedir）与 `dist/SRC-Studio-Windows.zip`。
- 发行物包含：工作台程序、`web/` 资源、`workflows/`、`knowledge/`、DSH 插件目录、使用说明。
- 数据默认在 exe 同级的 `SRC-Studio-Data/`；首次启动会自动创建。
- 源码仓库中的 `data/`、真实报告、日志不进入发行包。

---

## 10. 排障

| 现象 | 处理 |
| --- | --- |
| 浏览器打开空白 | 看终端日志；确认端口未被占用；刷新页面 |
| API 401 | token 已失效/标签页被复制到别的会话；重新从启动终端打开带 token 的地址 |
| `scope check` 拒绝 | 用案例指定的范围文件核对 host；不要在界面“强行放行” |
| 扫描启动失败 | 看任务日志；确认已安装 `requirements.txt` 依赖 |
| 图片被拒 | 只接受真实 PNG/JPEG 且 ≤8MB；按照库返回的原因处理 |
| 导出哈希不符 | 说明图片文件在入库后被改动；恢复原样本或重新建漏洞包 |
| DSH 工具不可见 | 确认插件已启用且 `python` 路径可用；新开一个会话重试 |
