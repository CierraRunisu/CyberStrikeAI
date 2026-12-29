<div align="center">
  <img src="images/logo.png" alt="CyberStrikeAI" width="144">
  <h1>CyberStrikeAI</h1>
  <p><strong>开源 AI 渗透测试与安全智能体工作台 — 统一承载对话研判、目标驱动深度测评、ASM 攻击面测绘与三环数据飞轮。</strong></p>
  <p><strong>中文</strong> · <a href="README.md">English</a></p>
  <p>
    <a href="https://github.com/Sycun/CyberStrikeAI/releases/latest"><img src="https://img.shields.io/github/v/release/Sycun/CyberStrikeAI?label=Release&color=blue" alt="Latest Release"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-green.svg" alt="License"></a>
    <a href="https://github.com/Sycun/CyberStrikeAI/actions/workflows/ci-quality.yml"><img src="https://github.com/Sycun/CyberStrikeAI/actions/workflows/ci-quality.yml/badge.svg?branch=main" alt="CI Quality"></a>
    <a href="https://github.com/Sycun/CyberStrikeAI/actions/workflows/pi-runtime.yml"><img src="https://github.com/Sycun/CyberStrikeAI/actions/workflows/pi-runtime.yml/badge.svg?branch=main" alt="Pi runtime CI"></a>
    <a href="https://github.com/Sycun/CyberStrikeAI/actions/workflows/deep-assessments.yml"><img src="https://github.com/Sycun/CyberStrikeAI/actions/workflows/deep-assessments.yml/badge.svg?branch=main" alt="Deep assessments CI"></a>
    <a href="https://github.com/Sycun/CyberStrikeAI/actions/workflows/frontend-build.yml"><img src="https://github.com/Sycun/CyberStrikeAI/actions/workflows/frontend-build.yml/badge.svg?branch=main" alt="Frontend build CI"></a>
    <a href="https://github.com/Sycun/CyberStrikeAI/actions/workflows/docker-publish.yml"><img src="https://github.com/Sycun/CyberStrikeAI/actions/workflows/docker-publish.yml/badge.svg?branch=main" alt="Docker publish"></a>
  </p>
</div>

CyberStrikeAI 是基于 **Go 1.26 + Pi 1.10.0** 构建的开源网络安全智能体工作台（Go 后端 + React 19 / Semi Design 前端），将交互式安全对话、目标驱动的**深度测评**、清单驱动的**批量任务**、**外部攻击面测绘（ASM）**、**插件化能力平台（Plugin Hub）**与**三环数据飞轮（Data Flywheel）**融为一体，让安全智能体在严格授权与证据治理边界下持续演进。

> 本仓库（[Sycun/CyberStrikeAI](https://github.com/Sycun/CyberStrikeAI)）Fork 自原开源仓库 [AIPentest/CyberStrikeAI](https://github.com/AIPentest/CyberStrikeAI)，完整保留原始提交历史、版权声明与 [Apache-2.0 许可证](LICENSE)。在原官方项目转向闭源后，本仓库由原官方核心维护者 **[Sycun](https://github.com/Sycun)** 作为独立开源分支继续维护与演进。

[核心特性](#highlights) · [界面预览](#screenshots) · [快速上手](#quick-start) · [任务与测评模式](#delegation) · [主要能力](#capabilities) · [架构](#architecture) · [文档](#documentation) · [反馈与贡献](#contributing)

<a id="highlights"></a>

## 核心特性

- **三环数据飞轮（Data Flywheel）自进化闭环**：基于真实工具回执与五维对抗复核结果驱动三环联动——**Loop A** 将正/负向实战经验经 6 层脱敏门禁沉淀为增量向量知识卡与带版本回滚/贝叶斯效用评分的 `SKILL.md`；**Loop C** 通过零 PII 目标技术栈/WAF 指纹与工具实测遥测实现跨入口战术路由；**Loop B** 归并优胜分支轨迹，支持 OpenAI / ShareGPT SFT 与三源 DPO JSONL 导出及零联网 Mock 离线回归评测。
- **Pi 1.10.0 多编排运行时与全链路模型容灾**：支持原生会话持久化、热进程池复用、自动上下文压缩、执行中「中断并继续（Steering）」与多套自定义 `Orchestrator Profiles`（含子代理白名单）；内置覆盖额度/余额耗尽、鉴权异常与安全拒答的黏性备用模型故障切换、多 Key 通道、SSE 断线自动重连以及自定义渠道 Header。
- **目标驱动「深度测评」与外部攻击面测绘（ASM）融合**：深度测评围绕目标与验收门禁长周期推进，配备共享**攻击面图**、支持冷热归档与 SVG/PNG 导出的**探索图谱**、覆盖率账本、死锁重绑（`rebind`）与活跃看门狗；ASM 模块统一纳管 **ARL（灯塔）、LunaFox（月狐）、XingRin（星环）与 ScopeSentry**，结果自动本地化并汇入统一资产库与漏洞库，一键发起深度测评或漏洞复测。
- **零信任安全治理与加密证据闭环**：内置随机 Nonce `CSAI_DATA` 非受信数据隔离、全入口统一目标范围门禁（`TargetScopeGuard`）与 `NoiseGovernor` 扫描噪声限速；提供 AES-256-GCM 静态加密的统一 HTTP/LLM 证据库与重发器、项目级加密凭据库、外部 MCP 工具描述 SHA-256 信任基线、`Argon2id` 加密实例备份恢复与可选只读非 root Docker 任务容器。
- **项目知识联动、交互式终端与多语言生态**：支持共享知识库目录/置顶文档绑定项目并注入 AI 上下文（服务端分页适配 150k+ 文件）、对话归档与 AI 项目台账提取、完整对话过程一键导出（Markdown / JSON）；内置 **Plugin Hub**（一键部署 ARTEX / 全链哨兵并复用宿主模型网关）、全局联网研究（`web_search` / `web_fetch`）、交互式 `xterm.js`（C2 / WebShell）与设置页多标签 WebSocket PTY 终端、四语种全站国际化（中/英/俄/阿），以及 **Stable / Beta 双通道一键更新与版本回滚**。

<a id="screenshots"></a>

## 界面预览

| 系统仪表盘（风险分布与运行态概览） | 深度测评工作台（深色主题 · 目标与进度） |
| :---: | :---: |
| ![系统仪表盘](images/dashboard.png) | ![深度测评深色主题](images/dark.png) |

| 深度测评 · 探索图谱（意图、事实、漏洞与冷归档） | 对话控制台（项目分组、工具回执与完整过程导出） |
| :---: | :---: |
| ![探索图谱](images/deep-assessment-graph.png) | ![对话控制台](images/web-console.png) |

| 三环数据飞轮（准确率趋势、贝叶斯效用与候选演化） | ASM 扫描（ARL / LunaFox / XingRin / ScopeSentry 统一纳管） |
| :---: | :---: |
| ![数据飞轮](images/data-flywheel.png) | ![ASM 扫描](images/asm-scan.png) |

| 漏洞管理（按域名/主机树状聚合、五维复核与一键复测） | 插件化能力平台（ARTEX / 全链哨兵一键安装与模型网关复用） |
| :---: | :---: |
| ![漏洞管理](images/vulnerability-management.png) | ![插件化能力平台](images/plugin-hub.png) |

| C2 会话管理（会话元信息卡片与交互式 xterm.js 终端） | MCP 与工具管理（外部 MCP 信任基线与内置工具治理） |
| :---: | :---: |
| ![C2 交互式终端](images/c2-xterm.png) | ![MCP 管理](images/mcp-management.png) |

<a id="quick-start"></a>

## 快速上手

### 1. 准备环境

| 依赖 | 要求 | 用途 |
| --- | --- | --- |
| Go | 1.26.12+（[go.mod](go.mod)） | 编译后端服务与运行时构建器 |
| Node.js 与 npm | Node.js 22.19+ | 构建与运行 Pi Worker（及可选前端二次构建） |
| Python | 3.10+，支持 `venv` | 启动脚本及 Python 工具依赖 |
| Git | 已加入 `PATH` | 克隆源码与 Web 端一键更新 |

运行前还需准备支持工具调用（Tool Calling）的模型渠道，以及任务实际所需的本地安全工具或外部 MCP 服务。仓库内置工具配方，但**不会自动安装所有第三方安全工具**。`run.sh` 默认使用国内临时镜像加速 Go 与 pip 依赖下载，也可通过环境变量 `GOPROXY`、`PIP_INDEX_URL` 自定义。

### 2. 获取源码并启动

以下命令适用于 macOS / Linux 的 Bash 环境：

```bash
git clone --branch main https://github.com/Sycun/CyberStrikeAI.git
cd CyberStrikeAI
cp config.example.yaml config.yaml
```

本机试用建议先将 `config.yaml` 中的 `server.host` 改为 `127.0.0.1`，然后启动服务：

```bash
bash run.sh --http
```

脚本会自动构建 Pi Worker、创建 Python 虚拟环境、安装依赖并编译启动服务（前端静态产物已预构建在 `web/static/app/` 中，开箱即用）。默认监听 [http://127.0.0.1:8080/](http://127.0.0.1:8080/)，实际端口以配置和终端输出为准。

不带 `--http` 时，`run.sh` 默认启用 HTTPS + HTTP/2（未配置证书时自动生成并复用本地自签证书）。团队共享部署的监听地址、TLS 证书与访问控制请参考[部署指南](docs/zh-CN/deployment.md)。

<details>
<summary><strong>使用 Docker / Docker Compose 部署（支持 slim 标准版与 kali 工具增强版）</strong></summary>

仓库内置多阶段 `Dockerfile` 与 `docker-compose.yml`，无需在本机安装 Go、Node.js 或 Python：

```bash
git clone --branch main https://github.com/Sycun/CyberStrikeAI.git
cd CyberStrikeAI
cp .env.example .env

# 方式 A：直接拉取 GHCR 预构建镜像启动（默认 slim 标准版；全量工具版可设 CSAI_IMAGE=ghcr.io/sycun/cyberstrikeai:kali）
docker compose up -d

# 方式 B：本地构建镜像启动（默认 slim；如需预装 Kali 安全工具链可加 CSAI_DOCKER_TARGET=kali）
docker compose up -d --build

# 查看首次启动输出的初始 admin 密码
docker compose logs -f cyberstrike-ai
```

默认监听 `https://localhost:8080/`（若前置反向代理或仅需明文 HTTP，可在 `.env` 中设置 `CYBERSTRIKE_HTTP=true`）。配置、SQLite 数据库、Pi 会话、上传附件与日志均持久化在 `./docker-data/` 下；容器升级直接执行 `docker compose pull && docker compose up -d` 即可。完整说明见[部署指南 · Docker 部署](docs/zh-CN/deployment.md#docker-部署)。

</details>

### 3. 完成首次配置

1. 使用终端 `ADMIN SETUP REQUIRED` 输出的初始 `admin` 密码登录，并按提示修改密码。
2. 在 **系统设置 → 模型与工具 → 模型通道与连接测试** 中点击 **新建通道**，填写提供商、Base URL、API Key、模型及可选自定义请求头，点击 **保存通道** 后再点击 **设为默认**（可继续编排备用容灾链与视觉通道复用）。示例配置中的凭据仅为占位符。
3. 按需安装本地安全工具、配置 ASM 测绘平台或接入外部 MCP 服务（支持自签 HTTPS 与工具描述信任基线审批），确认可用后再分配给对应角色或编排配置。
4. 多人协作时，可在 **平台权限 → 添加成员** 中为团队成员分配独立账号、角色（含 `flywheel` / `terminal` / `plugins` 等细粒度权限）与项目数据范围。

完整配置项以 [config.example.yaml](config.example.yaml) 为准；模型通道、本地模型与上下文策略详见[配置参考](docs/zh-CN/configuration.md)与[配置画像](docs/zh-CN/configuration-profiles.md)。

<details>
<summary><strong>手动构建与前端二次开发</strong></summary>

完成 `config.yaml` 配置后，可分步构建 Pi Worker 与 Go 服务：

```bash
bash scripts/build-pi-runtime.sh
go build -o cyberstrike-ai ./cmd/server
./cyberstrike-ai -config config.yaml --http
```

若修改了 `web/frontend/` 下的前端源码，重新构建静态产物后再启动服务即可：

```bash
cd web/frontend && npm ci && npm run build
```

部署时需同时保留运行时目录、`web/static/` 与匹配的 Pi Worker 构建产物（或在目标机器重新执行构建），仅复制单个 Go 二进制无法运行智能体；Python 工具依赖需另行准备。详见 [Pi 运行时说明](docs/zh-CN/pi-runtime.md)。

</details>

<a id="delegation"></a>

## 任务与测评模式

平台提供多种互补的执行入口，共享同一套项目资产库、授权范围门禁、加密凭据库与漏洞记录：

- **对话（Chat）**：面向交互式研判与即时操作，支持单智能体、Deep、Plan-Execute、Supervisor 与自定义编排配置（`Orchestrator Profiles`），支持按项目分组/归档会话、SSE 断线续传、执行中「中断并继续」以及一键导出完整对话过程（Markdown / JSON）。
- **深度测评（Deep Assessments）**：面向目标驱动的持续安全测评。基于 Pi 原生会话维护攻击面图、探索图（支持 SVG/PNG 导出）、优先级意图队列、覆盖率账本、串行死锁重绑、AI 案件归并与原始执行回执，支持长周期暂停、恢复、任务内追问与多语言报告输出。详见[深度测评说明](docs/zh-CN/deep-assessments.md)。
- **任务管理（Batch Tasks）**：面向清单驱动的批量队列执行。在 **任务管理 → 新建任务** 中每行填写一项任务，配置项目、角色、编排模式、工具审批、并发数与可选 Cron 定时规则，在队列详情中查看子任务结果与执行会话，并按状态暂停、继续或编辑子任务。详见[批量任务管理](docs/zh-CN/task-management.md)。
- **ASM 测绘与 Plugin Hub 联动**：可在 ASM 工作台直接下发或由 Agent 通过内置 `asm_*` MCP 工具调度测绘任务，完成后自动汇入资产/漏洞库并触发续跑；也可在 Plugin Hub 一键启停第三方开源安全平台（如 ARTEX、全链哨兵）并统一复用宿主模型通道。

<a id="capabilities"></a>

## 主要能力

| 能力 | 功能概述 | 参考文档 |
| --- | --- | --- |
| Pi 智能体编排与容灾 | 单智能体/Deep/Plan-Execute/Supervisor、多套编排配置与子代理白名单、备用模型故障切换、中途引导与推理控制 | [Pi 运行时](docs/zh-CN/pi-runtime.md) · [智能体与角色](docs/zh-CN/agent-and-role-guide.md) |
| 深度测评 | 目标拆解、共享攻击面图、探索图冷热归档与图谱导出、覆盖率账本、防死锁 `rebind` 与验收门禁 | [深度测评](docs/zh-CN/deep-assessments.md) |
| 三环数据飞轮 | 6 层脱敏知识/Skill 演化与版本回滚、贝叶斯效用重排、零 PII 战术路由、SFT/DPO 轨迹导出与离线回放评测 | [架构总览](docs/zh-CN/architecture.md) · [更新日志](CHANGELOG.md) |
| 外部攻击面测绘（ASM） | 统一纳管 ARL、LunaFox、XingRin、ScopeSentry，自动本地化站点/服务/漏洞/截图并双向联动资产与深度测评 | [ASM 能力基线](docs/zh-CN/asm-platform-capability-baseline.md) · [资产管理](docs/zh-CN/asset-management.md) |
| 批量任务与可视化工作流 | 清单并发队列、Cron 定时调度与子任务追溯；可视化编排智能体、工具、条件分支与人工审批节点 | [批量任务管理](docs/zh-CN/task-management.md) · [工作流](docs/zh-CN/workflow-graph.md) |
| 知识库、加密证据与报告 | 150k+ 文件分页知识库、项目知识目录/置顶文档注入、AI 项目台账、AES-256-GCM HTTP/LLM 证据库、完整对话导出与 Word/MD 报告 | [知识库](docs/zh-CN/knowledge-base.md) · [全局作业与证据](docs/zh-CN/global-operations.md) · [报告导出](docs/zh-CN/word-reports.md) |
| 工具、联网研究与代理池 | YAML 工具配方、外部 MCP 联邦（含自签 HTTPS 与信任基线）、全局 `web_search` / `web_fetch`、独立 HTTP 出站代理池 | [工具](tools/README.md) · [联网搜索](docs/zh-CN/web-search.md) · [代理池](docs/zh-CN/http-proxy-pool.md) · [MCP](docs/zh-CN/mcp-federation.md) |
| 安全治理、备份与沙箱 | RBAC 细粒度权限、HITL 审批与脚本快照、范围门禁与噪声限速、项目加密凭据库、`Argon2id` 加密备份、可选只读 Docker 任务容器 | [安全模型](docs/zh-CN/security-model.md) · [RBAC](docs/zh-CN/rbac.md) · [HITL](docs/zh-CN/hitl-best-practices.md) · [审计监控](docs/zh-CN/audit-and-monitoring.md) |
| 插件生态与终端交互 | Plugin Hub（ARTEX / 全链哨兵）、Burp Suite 与浏览器扩展、IM 机器人、C2 / WebShell 交互式 `xterm.js` 与设置页 PTY 终端 | [插件开发](docs/zh-CN/plugin-development.md) · [C2](docs/zh-CN/c2.md) · [WebShell](docs/zh-CN/webshell.md) · [机器人](docs/zh-CN/robot.md) |

请按授权任务范围启用所需模块；仓库包含工具配方不代表对应二进制已在本地安装或完成环境校验。

<a id="architecture"></a>

## 架构概览

```mermaid
flowchart LR
  UI["Web 工作台 (React 19 · Semi Design · 4 语种 · xterm.js)"] --> API["Go 服务与模块化管理层 (Gin · SSE · RBAC)"]
  EXT["Burp / 浏览器扩展 · IM 机器人 · Plugin Hub"] --> API

  API --> ORCH["调度与安全治理层 (深度测评 · 批量队列 · 范围门禁 · HITL · 噪声限速)"]
  ORCH --> PI["Pi 1.10.0 热进程池 (多编排 · 容灾切换 · Steering · 压缩)"]
  ORCH --> GW["工具与集成网关 (本地工具 · MCP 联邦 · ASM 适配器 · 联网研究 · 代理池)"]

  PI --> STORE["持久化存储 (SQLite 业务/图谱/加密证据 · Pi 会话 · 增量向量知识库)"]
  GW --> STORE

  STORE --> FW["三环数据飞轮 (Loop A 知识/Skill 演化 · Loop C 战术路由 · Loop B 轨迹蒸馏/评测)"]
  FW -. "脱敏知识/Skill 与战术提示反哺" .-> PI
```

| 组件 | 核心职责 |
| --- | --- |
| **Go 服务与调度引擎** | 承载 HTTP/SSE 接口、模块化数据访问、深度测评与批量队列调度、范围门禁、加密备份、存储清理与证据落盘 |
| **Pi 1.10.0 运行时** | 热进程池管理模型交互、多编排配置、备用模型容灾切换、原生会话持久化、上下文压缩与中途引导（Steering） |
| **工具与集成网关** | 统一分发本地工具、外部 MCP（含信任基线）、ASM 测绘平台、联网搜索与出站代理池，执行角色边界、HITL 审批与噪声限速 |
| **持久化与加密证据层** | SQLite 保存业务状态、图谱节点、项目凭据与 AES-256-GCM 原始证据；Pi 会话记录轨迹；知识库维护增量向量索引 |
| **三环数据飞轮** | 聚合已裁决漏洞与工具实测遥测，驱动脱敏知识/Skill 演化、零 PII 战术路由及 SFT/DPO 轨迹蒸馏与离线回放评测 |
| **Web 工作台** | React 19 + Semi Design + Cytoscape + xterm.js 前端，支持四语种动态切换，统一呈现对话、图谱、飞轮、ASM、插件与终端 |

<a id="integrations"></a>

## 浏览器与抓包插件

| 集成组件 | 用途 | 文档与构建包 |
| --- | --- | --- |
| Burp Suite 插件 | 将选中的 HTTP 请求一键发送至 CyberStrikeAI 进行分析并直入统一加密证据库 | [安装说明](plugins/burp-suite/cyberstrikeai-burp-extension/README.zh-CN.md) · [JAR](plugins/burp-suite/cyberstrikeai-burp-extension/dist/cyberstrikeai-burp-extension.jar) |
| Chrome / Edge 扩展 | 在浏览器 DevTools 的 CyberStrikeAI 面板捕获并提交请求至分析或证据账本 | [安装说明](plugins/browser-extension/cyberstrikeai-browser-extension/README.zh-CN.md) · [ZIP](plugins/browser-extension/cyberstrikeai-browser-extension/dist/cyberstrikeai-browser-extension.zip) |

## 更新与版本迁移

新安装的 [config.example.yaml](config.example.yaml) 默认将更新源指向本仓库：

```yaml
update:
  repo: https://github.com/Sycun/CyberStrikeAI
```

Web 端 **系统设置 → 一键更新** 支持 **Stable（语义化版本 Tag）** 与 **Beta（分支）** 双通道切换、独立更新代理（`update.proxy`）及**一键版本回滚**；更新时自动拉取源码、重建匹配的 Pi Worker 与 Go 服务，并保留自签 TLS 证书、用户数据与登录会话。若从旧版安装迁移而来，请确认 `update.repo` 已设为 `https://github.com/Sycun/CyberStrikeAI`；详细说明见[部署指南](docs/zh-CN/deployment.md)。

<details>
<summary>从早期 Eino 版本升级注意事项</summary>

升级前请先通过内置加密备份或文件拷贝备份运行配置与数据库，并结束或导出旧工作流任务：**旧版 Eino 二进制工作流检查点无法在当前版本直接续跑**。历史数据记录、常用配置键与兼容路由仍保持可读，不提供旧引擎切换开关。详见 [Pi 运行时与迁移说明](docs/zh-CN/pi-runtime.md)。

</details>

## 验证与质量边界

持续集成覆盖 Go 后端测试与 `govulncheck`、Pi 运行时协议校验、前端构建与四语种词条对齐、进程隔离、代理池以及深度测评与批量队列回归检查，最新状态见 [GitHub Actions](https://github.com/Sycun/CyberStrikeAI/actions)。自动化回归不替代真实环境验收；具体模型渠道的兼容性、Token 成本与真实目标测试效果需结合实际环境评估。

<a id="documentation"></a>

## 文档导航

| 使用场景 | 推荐入口 |
| --- | --- |
| 部署服务与配置模型 | [部署指南](docs/zh-CN/deployment.md) · [配置参考](docs/zh-CN/configuration.md) · [配置画像](docs/zh-CN/configuration-profiles.md) · [故障排查](docs/zh-CN/troubleshooting.md) |
| 运行深度测评、ASM 与批量任务 | [深度测评](docs/zh-CN/deep-assessments.md) · [ASM 能力基线](docs/zh-CN/asm-platform-capability-baseline.md) · [批量任务管理](docs/zh-CN/task-management.md) |
| 定制智能体、知识库与工具链 | [Pi 运行时](docs/zh-CN/pi-runtime.md) · [智能体与角色](docs/zh-CN/agent-and-role-guide.md) · [知识库](docs/zh-CN/knowledge-base.md) · [联网搜索](docs/zh-CN/web-search.md) · [HTTP 代理池](docs/zh-CN/http-proxy-pool.md) |
| 全局作业、证据与安全治理 | [全局作业与证据](docs/zh-CN/global-operations.md) · [RBAC 权限](docs/zh-CN/rbac.md) · [安全加固](docs/zh-CN/security-hardening.md) · [工具执行治理](docs/zh-CN/tool-execution-governance.md) · [审计监控](docs/zh-CN/audit-and-monitoring.md) |
| 对接外部系统与插件开发 | [API 参考](docs/zh-CN/api-reference.md) · [API 示例](docs/zh-CN/api-recipes.md) · [MCP 联邦](docs/zh-CN/mcp-federation.md) · [插件开发](docs/zh-CN/plugin-development.md) |
| 架构与参与开发 | [架构总览](docs/zh-CN/architecture.md) · [管理端模块架构](docs/zh-CN/management-architecture.md) · [开发者指南](docs/zh-CN/developer-guide.md) · [测试说明](docs/zh-CN/testing.md) · [仓库说明](docs/REPOSITORY_GUIDE.md) |

完整目录请浏览[中文文档索引](docs/zh-CN/README.md)、[中英双语索引](docs/README.md)或[版本更新日志](CHANGELOG.md)。

<a id="contributing"></a>

## 反馈与贡献

本仓库作为独立开源分支持续演进，欢迎在 [Issues](https://github.com/Sycun/CyberStrikeAI/issues) 提交问题反馈与功能建议，也欢迎围绕工具配方适配、ASM/插件扩展、交互体验优化与回归测试提交 Pull Request。反馈问题时请附上 Commit/Tag 版本、操作系统、模型协议类型、复现步骤与脱敏日志，切勿上传真实 API Key、登录凭据或敏感目标数据。

感谢早期开源阶段 [AIPentest/CyberStrikeAI](https://github.com/AIPentest/CyberStrikeAI) 的原作者与历任贡献者，以及 Pi、MCP 等开源社区项目与每一位提交 PR 的社区贡献者。

## 许可证与使用声明

本项目遵循 [Apache License 2.0](LICENSE) 开源许可证，完整保留原始提交历史与版权声明；第三方组件遵循其各自许可证与声明。本项目仅限用于自有系统或已获得明确书面授权的安全测试与研究，使用者须严格遵守授权范围及所在地法律法规。安全漏洞报告方式请参阅 [SECURITY.md](SECURITY.md)。
