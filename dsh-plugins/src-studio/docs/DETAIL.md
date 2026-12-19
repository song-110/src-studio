# SRC Studio 猎迹工作台（DSH 插件）

把 DSH 会话里的研究过程写回 **SRC Studio 本地工作台**：随手记录轨迹与图谱节点、建漏洞草稿、按模板生成报告、检索手法卡/瓶颈手册、读取全套 Markdown 工作流，以及导入手工或 AutoSRC 运行结果。

## 它做什么

- 注册 7 个 `src_studio_*` 工具，全部通过本地桥接（源码模式 `python -m src_studio bridge`；发行包自动使用 `SRC-Studio.exe bridge`）读写本机数据目录；不连接目标、不执行利用、不绕过范围。
- 与浏览器工作台共享 `data/studio/`（或配置的 `home`）：DSH 写入后刷新页面即可看到；工作台中的漏洞报告、txt 附件与原始截图也会被插件读到。
- 自动入图：`src_studio_import_run` 只把 AutoSRC 的存活资产与规则命中作为“待人工验证线索”节点，不会自动把它们升格为漏洞结论。

## 工具

| 工具 | 用途 |
| --- | --- |
| `src_studio_overview` | 案例、统计、数据目录、正在运行的工作台地址 |
| `src_studio_record` | 追加轨迹，可同时创建一个研究节点（note/asset/endpoint/hypothesis/test/evidence/finding/blocker） |
| `src_studio_link` | 给两个节点连线 |
| `src_studio_vuln` | 创建/更新漏洞草稿、生成 report.md、读取漏洞包 |
| `src_studio_playbook` | 检索手法卡、瓶颈手册、搜索语法 |
| `src_studio_workflow` | 列出/读取工作流 Markdown |
| `src_studio_import_run` | 导入包含 run.json 或 report.json 的运行目录 |

## 安装与配置

1. 在 DSH 打开 **Plugins → Add plugin**，选择本地目录 `dsh-plugins/src-studio/`，启用插件。
2. 在插件配置中确认：
   - `projectRoot`：留空即可；插件会相对自身位置自动识别工作区/发行包根目录。只有插件被单独安装到工作区之外时才需要填写；
   - `python`：源码模式使用的 Python 3.12+（默认 `python`，不可用时填绝对路径）；
   - `executable`（可选）：指定 `SRC-Studio.exe`；发行包中只要根目录存在 `SRC-Studio.exe`，插件会自动使用 `SRC-Studio.exe bridge`，无需系统 Python；
   - `timeoutMs`：单次 bridge 调用超时，默认 30000；
   - `home`（可选）：工作台数据目录，留空使用工作区默认 `data/studio`（发行包为 exe 同级 `SRC-Studio-Data`）或环境变量 `SRC_STUDIO_HOME`。
3. 新开一个会话，让工具目录刷新后即可看到 `src_studio_*`。第一次使用 `src_studio_overview` 检查数据目录与案例列表。

## 使用方式

推荐顺序：`src_studio_overview` → `src_studio_workflow`（读总流程）→ `src_studio_record`（记录假设/验证）→ `src_studio_playbook`（查手法与瓶颈）→ `src_studio_vuln`（草稿与模板）→ 在浏览器工作台补 txt 附件与原始截图 → 9 问门 → 导出。

记录时保持认知纪律：

- **F**：实际请求/响应/观察；
- **I**：由 F 支撑的推断；
- **H**：待验证假设，只放在后续计划。

生成器只写已经填写的内容，缺失项一律保留 `【待补充：…】`；不会编造请求响应、影响或复现结果。

## 工作台本体

在项目工作区运行 `python -m src_studio` 或双击 `run-studio.cmd`，浏览器打开 `127.0.0.1` 的本地工作台。工作台提供研究图谱、手法库、全套工作流、AutoSRC 调用与结果导入、漏洞仓（report.md + attachments/*.txt + images/* 原始样本 + SHA-256 校验 + zip 导出）。

## 边界

- Host-only 插件，不含 Web UI 面板。
- 只读写本机数据目录；不发目标请求。扫描由 AutoSRC 在 `scope.yaml` 硬闸门下执行，且需要用户核对授权、归属与时间窗。
- 截图只接受原始 PNG/JPEG 字节，由工作台入库并校验；插件工具不提供图像编辑/生成。
- 源码模式需要可用的 Python 与工作区；如果 `python` 命令不可用，请在配置中填写绝对路径。发行包模式直接调用打包的 `SRC-Studio.exe bridge`。

## 本地文件

- 工具实现：`index.js`
- 配置层：`cordis.patch.yml`
- 工作台源码：`src_studio/`（位于工作区根目录）
- 数据目录约定与完整工作流：见工作台“设置”页与 `workflows/`。
