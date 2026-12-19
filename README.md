<p align="center">
  <img src="src_studio/web/logo.png" width="96" alt="SRC Studio logo">
</p>

<h1 align="center">SRC Studio · 猎迹工作台</h1>

<p align="center">本地优先的 SRC 研究工作台：研究图谱、手法库、作战手册、OpenAI 兼容 AI 助手、AutoSRC 扫描接入、漏洞证据包，以及运维版全面巡检与整改闭环。</p>

<p align="center">
  <a href="https://github.com/song-110/src-studio/releases/latest"><b>下载 Windows 发行包</b></a>
  · <a href="docs/产品/SRC-Studio-使用说明.md">使用说明</a>
  · <a href="docs/产品/SRC-Studio-产品设计.md">产品设计</a>
  · <a href="docs/产品/SRC-Studio-功能检查报告.md">功能检查报告</a>
</p>

---

## 它解决什么问题

做 SRC 时，信息通常散落在浏览器、终端、笔记和报告模板里。SRC Studio 把一次研究过程收进同一个本地案例：

- **漏洞版**专注“怎么证明一个缺陷，以及它的危害”：最小证明、原始证据、截图、报告模板、9 问自检、漏洞包导出。
- **运维版**专注“覆盖全不全、查得深不深、修得完不完整”：资产台账、12 个运维域 36 项基线巡检、整改项、8 个闭环门、完整整改单与复测记录。
- 两个模式在页面左侧一键切换，**共用同一项目数据**；模式会保存到当前项目。

内置内容：

| 模块 | 内容 |
| --- | --- |
| 研究图谱 | 8 类节点（资产/入口/假设/验证/证据/发现/瓶颈/笔记）、连线、检查器、不可变轨迹 |
| 手法与瓶颈库 | 21 张手法卡、13 张瓶颈卡、18 条搜索语法 |
| 作战手册 | 9 篇 Markdown 工作流，含本地实战复盘与运维版 |
| AI 助手 | 只支持 OpenAI 兼容协议（`/models` 与 `/chat/completions`）；Base URL + API Key + 模型自行配置 |
| AutoSRC | 范围闸门、干跑/正式扫描、任务日志、运行导入；自动发现只作线索，不自动算漏洞 |
| 漏洞包 | 结构化字段、标准/EDUSRC/OSRC 报告模板、txt 附件、原始 PNG/JPEG 截图（原字节 + SHA-256）、zip 导出 |
| 运维版 | 资产运维字段、36 项基线巡检、整改项 8 门闭环、整改单 Markdown、运维知识库 |
| DSH 插件 | 7 个原生工具，可在 DSH 中读写同一工作区数据 |
| Windows 发行版 | PyInstaller onedir exe + 启动脚本 + 使用说明 + 插件，zip 解压即用 |

---

## 界面

| 漏洞版总览 | 运维版总览 |
| --- | --- |
| ![漏洞版总览](docs/images/10-overview.png) | ![运维版总览](docs/images/14-ops-overview.png) |
| **AI 助手（带项目上下文）** | **运维版资产与 36 项基线巡检** |
| ![AI 助手](docs/images/12-ai-chat.png) | ![资产与巡检](docs/images/17-ops-assets.png) |
| **整改项与 8 个闭环门** | **整改单 Markdown 预览** |
| ![整改项](docs/images/15-ops-risk.png) | ![整改单](docs/images/16-ops-report.png) |
| **研究台** | **运维知识库** |
| ![研究台](docs/images/03-research.png) | ![运维知识库](docs/images/18-ops-playbook.png) |

> 以上截图均来自本地自动化冒烟：目标、模型与证据都是本地测试夹具，不包含真实项目、真实密钥或真实报告。

---

## 快速开始（Windows 发行包）

1. 打开 [Releases](https://github.com/song-110/src-studio/releases/latest) 下载 `SRC-Studio-Windows-x64.zip`。
2. 解压后得到 `SRC-Studio/` 目录，双击 `Start-SRC-Studio.cmd`（或直接运行 `SRC-Studio.exe`）。
3. 启动成功后浏览器会打开带一次性 token 的本地地址；数据默认写入 exe 同级的 `SRC-Studio-Data/`。
4. 首次进入在“新建项目”选择 **漏洞版** 或 **运维版**，并在“设置 → AI 模型”填写你的 OpenAI 兼容服务地址、API Key 与模型 ID。
5. 真实扫描前先编辑 `config/scope.yaml`，只填入你**已获授权**的资产与测试时间窗。默认范围为空，所有目标都会被拒绝。

发行包内包含 `使用说明.md`、空白范围模板、示例范围、工作流与知识库。

### 范围与数据

- `config/scope.yaml` 默认是**空范围**（拒绝一切目标）；`scope.example.yaml` 是示例；`scope.lab.yaml` 仅用于本机 127.0.0.1 联调。
- 没有真实数据被放进仓库或发行包：你本地创建的项目、报告、证据、日志都在数据目录里，不会上传。
- Windows 下模型 API Key 使用当前用户的 DPAPI 加密保存；接口只返回 `has_key` 与尾号。

---

## 从源码运行

要求：Python 3.12+（仅 Windows 发行包需要构建时使用 PowerShell / PyInstaller）。

```powershell
python -m pip install -r requirements.txt
python -m src_studio
```

也可以用 `.\SRC-Studio.cmd` 或 `.\run-studio.cmd` 启动。源码模式的数据目录默认是 `data/studio/`（可用环境变量 `SRC_STUDIO_HOME` 改路径）。服务只监听 `127.0.0.1`，每次启动生成随机的 `X-Studio-Token`。

### 环境变量

| 变量 | 用途 |
| --- | --- |
| `SRC_STUDIO_HOME` | 可写数据目录 |
| `SRC_STUDIO_PROJECT_ROOT` | 覆盖工作区根（AutoSRC 配置/字典所在位置） |
| `SRC_STUDIO_PORT` | 启动端口（默认随机） |

---

## 两种功能模式

### 漏洞版

- **9 问门**与 F/I/H 纪律：F=实际请求与响应，I=由 F 推出，H=待验证假设；不编造证据。
- 漏洞包结构：`report.md`、`attachments/*.txt`（仅 txt、≤2 MB、按字节保存、同 SHA-256 去重）、`images/*.png|jpg`（仅真实 PNG/JPEG 魔数、原字节保存、记录来源/时间/哈希）、`meta.json`、`manifest.json`。
- 导出 zip 只包含报告、附件、原图与 `images/sha256.txt`，不包含内部元数据。
- 报告模板：`standard`（7 部分）、`edusrc`、`osrc`（6 章 + 待替换清单）；缺失信息保留【待补充：…】。
- 截图必须来自真实样本；没有编辑、转码、合成截图的入口。

### 运维版

- **运维总览**：资产/巡检覆盖、异常项、未关闭整改、P0/P1、逾期、平均闭环完整度与动态下一步。
- **资产与巡检**：负责人、环境、关键度、暴露面、技术栈/版本、OS/IP/端口、备份、监控、TLS、最近检查；12 域 36 项基线巡检；异常项可一键转整改。
- **风险与修复**：现象/证据/影响/根因、整改目标、步骤、变更影响/窗口/审批、回滚、验证方案与复测结果、长期加固。
- **8 个闭环门**：范围与资产确认、根因与影响、修复目标与验收、变更步骤、变更影响/窗口/审批、回滚、验证/复测、长期加固。标记“已完成”前要求 8 门全过且关键字段齐全。
- **整改单**：每项生成 `ops_reports/<id>.md`，包含十章，可预览与下载；缺失字段保留占位。
- **运维知识库**：12 个运维域、深查项、证据清单与完整修复方案。

工作台左侧的“功能模式”可随时切换；模式保存到案例，资产、图谱、轨迹、漏洞包与 AI 对话共用。

---

## AI 助手（OpenAI 兼容）

1. 打开 **设置 → AI 模型 → 添加模型**。
2. 填写显示名称、Base URL、API Key（本地无鉴权端点可留空）、模型 ID。
3. 点击“获取模型”可调用 `GET {base}/models` 填入模型；点击“测试连接”验证。
4. 进入 AI 助手对话；可选择是否带入当前项目上下文。

实现约束：

- 只支持 OpenAI 兼容格式：`Authorization: Bearer <key>`、`GET /models`、`POST /chat/completions`；
- Base URL 会自动去掉末尾的 `/chat/completions` 或 `/models`；拒绝非 `http/https`、带 query/fragment 的地址；
- API Key 不以明文返回、不进入轨迹或对话记录；上游错误中的 Key 会被脱敏；
- 运维版上下文自动加入资产覆盖、巡检薄弱域、未关闭整改项与运维知识卡；漏洞版加入范围、图谱、轨迹、漏洞包与手法卡。

---

## AutoSRC 扫描

```powershell
python -m autosrc scope check https://a.example.com
python -m autosrc scan -t data/targets/example.txt -n demo
python -m autosrc scan --stages checks,report --resume --run-dir <run-dir>
```

在工作台中：

1. **资产与侦察 → Scope Check** 先核对目标是否在范围文件内；
2. **AutoSRC 流水线** 先干跑（只检查 scope 与命令，不发请求），再勾选授权确认后正式扫描；
3. 任务完成后自动导入运行结果：存活资产进入资产台账，规则命中只作为研究线索节点，**不会自动生成漏洞**；
4. 默认 QPS 5；只读、非破坏性检测；范围文件与授权确认由用户负责。

---

## DSH 插件

插件位于 [`dsh-plugins/src-studio/`](dsh-plugins/src-studio/)，提供 7 个工具：

`src_studio_overview` · `src_studio_record` · `src_studio_link` · `src_studio_vuln` · `src_studio_playbook` · `src_studio_workflow` · `src_studio_import_run`

在 DSH 中通过 **Plugins → Add plugin** 选择该目录即可。插件会自动识别工作区：

- 源码工作区：使用 `python -m src_studio bridge`；
- 发行包目录：使用同级的 `SRC-Studio.exe bridge`；
- 配置项 `projectRoot` 默认留空即可自动识别；单独安装到其他位置时再填实际路径。

插件只通过 JSON stdin/stdout 调用本地 bridge，不额外发起网络请求。详见 [插件文档](dsh-plugins/src-studio/docs/DETAIL.md)。

---

## 项目结构

```text
src_studio/              工作台后端（HTTP、存储、报告、AI、运维版）
  web/                   零构建前端（HTML/CSS/JS）
autosrc/                 AutoSRC 侦察/检测/报告流水线
workflows/               9 篇作战手册
knowledge/               手法、瓶颈、搜索语法与运维知识库
tests/                   单元/接口/桥接与 AI/运维测试
tools/verify_studio_ui.py  Playwright 全流程冒烟
packaging/               PyInstaller 构建、模板与图标脚本
dsh-plugins/src-studio/  DSH 插件
docs/产品/               产品设计、使用说明、功能检查报告
config/                  空白/示例 scope 与设置模板、指纹规则
data/wordlists/          字典
branding/                用户提供的 logo 原始文件
```

数据目录（运行后生成）：`data/studio/` 或发行版 `SRC-Studio-Data/`，每个案例是 `cases/<case_id>/` 下的一组 JSON/JSONL、漏洞包与运维整改文件。

---

## 构建 Windows 发行包

```powershell
python -m pip install -r requirements.txt
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\build.ps1
```

脚本会：准备图标、调用 PyInstaller（onedir）构建 exe、复制工作流/知识库/插件/配置模板，并生成 `dist/SRC-Studio-Windows-x64.zip`。需要首次构建时可自动安装 PyInstaller。`packaging\build.ps1` 与 `run-studio.ps1` 使用 UTF-8 BOM 保存。

---

## 测试与验证

```powershell
python -m unittest discover -s tests -t . -v
```

当前版本：**44 项测试通过**（案例/图谱/漏洞包/证据策略/AI/运维模式/HTTP/桥接）。

浏览器全流程冒烟（需要 Playwright Chromium）：

```powershell
python -m pip install playwright
python -m playwright install chromium
python tools/verify_studio_ui.py docs/images
```

冒烟覆盖：漏洞版全流程、AI 模型配置与对话、原始证据上传与导出、运维版资产/巡检/整改闭环、整改单预览与下载、刷新后的模式持久化。详见 [功能检查报告](docs/产品/SRC-Studio-功能检查报告.md)。

---

## 使用边界

- 仅用于你已获得授权的资产、测试时间窗与平台规则内；工作台只辅助研究和记录，不改变授权范围。
- 正式扫描需要范围校验与手动授权确认；默认干跑不会发出扫描请求。
- 自动发现、AI 输出与导入线索都需要人工复现；没有实际证据不要生成提交报告。
- 本项目不附带任何真实漏洞、平台账号、受害者数据或密钥。

---

## 文档

- [使用说明](docs/产品/SRC-Studio-使用说明.md)
- [产品设计](docs/产品/SRC-Studio-产品设计.md)
- [功能检查报告](docs/产品/SRC-Studio-功能检查报告.md)
- [9 篇作战手册](workflows/index.json)（含 [08 · 运维版](workflows/08-运维版-全面巡检与整改闭环.md)）
- [DSH 插件详情](dsh-plugins/src-studio/docs/DETAIL.md)
