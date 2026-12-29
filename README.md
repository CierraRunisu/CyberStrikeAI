<div align="center">
  <img src="images/logo.png" alt="CyberStrikeAI" width="144">
  <h1>CyberStrikeAI</h1>
  <p><strong>Open-source AI penetration testing and security agent workbench — uniting interactive chat, goal-driven Deep Assessments, ASM orchestration, and a three-loop Data Flywheel.</strong></p>
  <p><a href="README_CN.md">中文</a> · <strong>English</strong></p>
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

CyberStrikeAI is an open-source cybersecurity agent workbench built with **Go 1.26 + Pi 1.10.0** (Go backend + React 19 / Semi Design frontend). It unifies interactive security chat, goal-driven **Deep Assessments**, list-driven **Batch Tasks**, **Attack Surface Management (ASM)** integration, a **Plugin Hub**, and a **Three-Loop Data Flywheel**, enabling security agents to orchestrate tools and evolve continuously under strict authorization and verifiable evidence governance.

> This repository ([Sycun/CyberStrikeAI](https://github.com/Sycun/CyberStrikeAI)) is forked from the original open-source [AIPentest/CyberStrikeAI](https://github.com/AIPentest/CyberStrikeAI) repository with its full commit history, copyright notices, and [Apache-2.0 License](LICENSE) preserved. Following the upstream project's transition to closed source, this repository is independently maintained and developed as an open-source branch by **[Sycun](https://github.com/Sycun)**, former core maintainer of the official project.

[Key highlights](#highlights) · [Preview](#screenshots) · [Quick start](#quick-start) · [Execution modes](#delegation) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Documentation](#documentation) · [Feedback](#contributing)

<a id="highlights"></a>

## Key highlights

- **Three-Loop Data Flywheel for continuous evolution**: Turns receipt-backed execution and adversarial finding reviews into compounding capability — **Loop A** distills positive/negative experience through a 6-layer sanitization gate into incrementally indexed Knowledge cards and version-rollbackable `SKILL.md` packages ranked with Bayesian utility scoring; **Loop C** performs zero-PII stack/WAF fingerprinting and empirical tool telemetry for cross-entry tactical routing; **Loop B** merges winning session branches into OpenAI / ShareGPT SFT & 3-source DPO JSONL datasets with a zero-network offline replay benchmark.
- **Native Pi 1.10.0 multi-profile runtime & model failover**: Features native session persistence, warm pooled workers, automatic context compaction, live mid-run steering (**Interrupt & continue**), and customizable `Orchestrator Profiles` with subagent allowlists; includes sticky backup-model failover across quota/balance exhaustion, auth errors, and safety refusals, multi-key channels, SSE auto-reconnect, and custom per-channel headers.
- **Goal-driven Deep Assessments fused with multi-platform ASM**: Long-running autonomous assessments backed by a shared **Attack-Surface Graph**, hot/cold **Exploration Graph** with SVG/PNG export, coverage ledgers, deadlock `rebind`, and activity watchdogs; unified ASM integration spans **ARL, LunaFox, XingRin, and ScopeSentry**, automatically ingesting assets, vulnerabilities, and screenshots into unified project tables with one-click assessment/retest handoffs.
- **Zero-trust governance & encrypted evidence vault**: Combines randomized-nonce `CSAI_DATA` untrusted-data isolation, cross-entry `TargetScopeGuard` enforcement, and per-host `NoiseGovernor` pacing; ships an AES-256-GCM encrypted HTTP/LLM evidence vault with replay, encrypted project credential vaults, SHA-256 external MCP tool trust baselines, `Argon2id` encrypted instance backups, and optional non-root read-only Docker task containers.
- **Project-linked knowledge, interactive terminals & global UX**: Links shared knowledge folders and pinned documents directly into project AI context (server-side pagination scaling to 150k+ files), supports conversation archiving, AI project ledger extraction, and one-click full conversation export (Markdown / JSON); includes **Plugin Hub** (one-click ARTEX & Full-Chain-Sentinel with shared host LLM gateway), global web research (`web_search` / `web_fetch`), interactive `xterm.js` shells (C2 & WebShell) plus multi-tab Settings PTY terminals, full 4-locale i18n (`zh-CN` / `en-US` / `ru-RU` / `ar-SA`), and **Stable/Beta dual-channel one-click updates with version rollback**.

<a id="screenshots"></a>

## Workbench preview

| Dashboard (Risk distribution & live metrics) | Deep Assessments (Dark theme · Goals & progress) |
| :---: | :---: |
| ![Dashboard](images/dashboard.png) | ![Deep Assessments Dark Theme](images/dark.png) |

| Deep Assessments · Exploration Graph (Intents, facts, findings & archive) | Chat Console (Project groups, tool receipts & full export) |
| :---: | :---: |
| ![Exploration Graph](images/deep-assessment-graph.png) | ![Chat Console](images/web-console.png) |

| Three-Loop Data Flywheel (Precision trends, Bayesian utility & evolution) | ASM Scan (Unified ARL, LunaFox, XingRin & ScopeSentry) |
| :---: | :---: |
| ![Data Flywheel](images/data-flywheel.png) | ![ASM Scan](images/asm-scan.png) |

| Vulnerability Management (Domain/host tree, review & one-click retest) | Plugin Hub (One-click ARTEX / Sentinel with shared LLM gateway) |
| :---: | :---: |
| ![Vulnerability Management](images/vulnerability-management.png) | ![Plugin Hub](images/plugin-hub.png) |

| C2 Sessions (Session hero metadata & interactive xterm.js console) | MCP & Tool Management (External MCP trust baselines & built-in tools) |
| :---: | :---: |
| ![C2 Interactive Console](images/c2-xterm.png) | ![MCP Management](images/mcp-management.png) |

<a id="quick-start"></a>

## Quick start

### 1. Prepare the environment

| Dependency | Requirement | Purpose |
| --- | --- | --- |
| Go | 1.26.12+ ([go.mod](go.mod)) | Build the backend server and runtime builder |
| Node.js and npm | Node.js 22.19+ | Build and run the Pi worker (and optional frontend rebuilds) |
| Python | 3.10+, with `venv` support | Launcher and Python tool dependencies |
| Git | Available on `PATH` | Clone source and run Web one-click updates |

You also need a model channel that supports tool calling, plus the local security tools or external MCP servers required by your tasks. The repository includes tool recipes, **not preinstalled third-party security binaries**. By default, `run.sh` configures temporary Go and PyPI mirrors for faster setup; set `GOPROXY` and `PIP_INDEX_URL` in your environment to override them.

### 2. Clone and start

Run the following commands in Bash on macOS or Linux:

```bash
git clone --branch main https://github.com/Sycun/CyberStrikeAI.git
cd CyberStrikeAI
cp config.example.yaml config.yaml
```

For local trials, set `server.host` in `config.yaml` to `127.0.0.1`, then start the server:

```bash
bash run.sh --http
```

The script builds the Pi worker, creates a Python virtual environment, installs dependencies, and compiles the Go server (prebuilt frontend assets are already included under `web/static/app/`). Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) by default, or check your terminal output for the active port.

Without `--http`, `run.sh` starts with HTTPS + HTTP/2 and generates a reusable local self-signed certificate when none is configured. For shared team deployments, see the [deployment guide](docs/en-US/deployment.md) for bind addresses, TLS certificates, and access controls.

<details>
<summary><strong>Deploy with Docker / Docker Compose (<code>slim</code> standard &amp; <code>kali</code> full-tooling flavors)</strong></summary>

CyberStrikeAI ships a multi-stage `Dockerfile` and `docker-compose.yml` so you can deploy without installing Go, Node.js, or Python on the host:

```bash
git clone --branch main https://github.com/Sycun/CyberStrikeAI.git
cd CyberStrikeAI
cp .env.example .env

# Option A: Pull prebuilt multi-arch image from GHCR (set CSAI_IMAGE=ghcr.io/sycun/cyberstrikeai:kali for preinstalled Kali tools)
docker compose up -d

# Option B: Build locally (defaults to slim; set CSAI_DOCKER_TARGET=kali for the full security-tools image)
docker compose up -d --build

# View the initial admin password printed on first boot
docker compose logs -f cyberstrike-ai
```

By default the container serves `https://localhost:8080/` (set `CYBERSTRIKE_HTTP=true` in `.env` for plain HTTP behind a reverse proxy). Configuration, SQLite databases, Pi sessions, uploads, and logs persist under `./docker-data/`. Upgrade anytime via `docker compose pull && docker compose up -d`. See [Deployment Guide · Docker Deployment](docs/en-US/deployment.md#docker-deployment) for details.

</details>

### 3. Complete the initial setup

1. Sign in with the initial `admin` password printed under `ADMIN SETUP REQUIRED` in the terminal, then change it.
2. In System Settings, open **Model Channels and Connection Tests** and click **New channel**. Enter your provider, base URL, API key, model, and optional custom headers. Click **Save Channel**, then **Set default** (you can also arrange backup failover chains and vision channel reuse). The credentials in `config.example.yaml` are placeholders.
3. Install the local tools needed for your engagement, connect ASM platforms, or register external MCP servers (supporting self-signed HTTPS and SHA-256 trust baselines), and verify each tool before assigning it to an agent role or orchestrator profile.
4. For multi-user deployments, create separate member accounts, roles (including granular `flywheel`, `terminal`, and `plugins` permissions), and project scopes under **Platform Access → Add Member**.

Use [config.example.yaml](config.example.yaml) as the full reference. See [configuration](docs/en-US/configuration.md) and [configuration profiles](docs/en-US/configuration-profiles.md) for model channels, local models, and context sizing.

<details>
<summary><strong>Manual build and frontend customization</strong></summary>

After preparing `config.yaml`, you can build the Pi worker and Go server step by step:

```bash
bash scripts/build-pi-runtime.sh
go build -o cyberstrike-ai ./cmd/server
./cyberstrike-ai -config config.yaml --http
```

If you modify frontend source files under `web/frontend/`, rebuild the static bundle before starting the server:

```bash
cd web/frontend && npm ci && npm run build
```

Deployments require the runtime directory, `web/static/`, and a matching Pi worker bundle (or a fresh build on the target host); copying the Go binary alone is not sufficient to run agents. Prepare Python tool dependencies separately. See the [Pi runtime guide](docs/en-US/pi-runtime.md).

</details>

<a id="delegation"></a>

## Execution modes

CyberStrikeAI provides complementary ways to run security work over a shared project asset library, scope guard, encrypted credential vault, and vulnerability records:

- **Chat**: Interactive investigation and ad-hoc tool execution across single-agent, Deep, Plan-Execute, Supervisor, and custom `Orchestrator Profiles`, with project-grouped/archived conversations, SSE auto-reconnect, live mid-run steering (**Interrupt & continue**), and one-click full conversation export (Markdown / JSON).
- **Deep Assessments**: Goal-driven persistent assessment workbench powered by native Pi sessions. Maintains attack-surface graphs, exploration graphs (with SVG/PNG export), prioritized intent queues, coverage ledgers, deadlock rebinding, AI case consolidation, in-task operator Q&A, and multilingual reports across pause/resume cycles. See the [deep assessments guide (zh-CN)](docs/zh-CN/deep-assessments.md).
- **Tasks (Task Management)**: Queue-based batch execution for explicit task lists. Open **Tasks → New task** (`Task Management`), enter one task per line, and configure project scope, role, orchestrator profile, tool approval, concurrency, and optional Cron schedules. Inspect per-subtask results and conversations, or pause, resume, and edit subtasks from the queue detail view. See [batch task management (zh-CN)](docs/zh-CN/task-management.md).
- **ASM & Plugin Hub workflows**: Launch ASM scans directly from the workbench or via built-in `asm_*` MCP tools with automatic asset/vulnerability ingestion and agent turn continuations; install and launch third-party open-source security apps (such as ARTEX and Full-Chain-Sentinel) inside Plugin Hub sharing the host's managed LLM gateway.

<a id="capabilities"></a>

## Capabilities

| Capability | What it provides | Details |
| --- | --- | --- |
| Pi orchestration & failover | Single-agent, Deep, Plan-Execute, Supervisor, custom orchestrator profiles, subagent allowlists, sticky failover, steering, and reasoning controls | [Pi runtime](docs/en-US/pi-runtime.md) · [Agents and roles](docs/en-US/agent-and-role-guide.md) |
| Deep assessments | Goal decomposition, shared attack-surface graph, hot/cold exploration graph & SVG/PNG export, coverage ledgers, deadlock `rebind`, and acceptance gates | [Deep assessments (zh-CN)](docs/zh-CN/deep-assessments.md) |
| Three-loop Data Flywheel | 6-layer sanitized knowledge/skill evolution with rollback, Bayesian utility reranking, zero-PII tactical routing, SFT/DPO export, and offline replay eval | [Architecture](docs/en-US/architecture.md) · [Changelog](CHANGELOG.md) |
| Attack Surface Management (ASM) | Unified ARL, LunaFox, XingRin, and ScopeSentry integration with auto-ingestion of assets, vulnerabilities, and screenshots into unified workflows | [ASM capability baseline](docs/en-US/asm-platform-capability-baseline.md) · [Asset management](docs/en-US/asset-management.md) |
| Batch queues & visual workflows | Concurrent task lists, Cron schedules, and subtask traces; visual composition of agent, tool, conditional, and approval nodes | [Task management (zh-CN)](docs/zh-CN/task-management.md) · [Workflows](docs/en-US/workflow-graph.md) |
| Knowledge, encrypted evidence & reports | 150k+ paginated knowledge base, project-linked folders/pinned docs, AI ledger extraction, AES-256-GCM HTTP/LLM evidence vault, full chat export, and Word/MD reports | [Knowledge base](docs/en-US/knowledge-base.md) · [Global ops (zh-CN)](docs/zh-CN/global-operations.md) · [Reports](docs/en-US/word-reports.md) |
| Tools, web research & proxy pool | YAML tool recipes, MCP federation (self-signed HTTPS & trust baselines), global `web_search` / `web_fetch`, and isolated HTTP egress proxy pool | [Tools](tools/README_EN.md) · [Web search (zh-CN)](docs/zh-CN/web-search.md) · [Proxy pool](docs/en-US/http-proxy-pool.md) · [MCP](docs/en-US/mcp-federation.md) |
| Security governance, backups & sandbox | Granular RBAC, HITL approvals & script snapshots, scope guard & noise governor, encrypted project credentials, `Argon2id` backups, optional read-only Docker task sandbox | [Security model](docs/en-US/security-model.md) · [RBAC](docs/en-US/rbac.md) · [HITL](docs/en-US/hitl-best-practices.md) · [Audit & monitoring](docs/en-US/audit-and-monitoring.md) |
| Plugin ecosystem & interactive shells | Plugin Hub (ARTEX / Full-Chain-Sentinel), Burp Suite & browser extensions, chat bots, interactive `xterm.js` (C2 / WebShell), and Settings WebSocket PTY | [Plugin development](docs/en-US/plugin-development.md) · [C2](docs/en-US/c2.md) · [WebShell](docs/en-US/webshell.md) · [Bots](docs/en-US/robot.md) |

Enable only the capabilities required for your authorized scope; a bundled tool recipe does not imply the underlying binary is installed or validated in your environment.

<a id="architecture"></a>

## Architecture

```mermaid
flowchart LR
  UI["Web Workbench (React 19 · Semi Design · 4 Locales · xterm.js)"] --> API["Go Server & Modular Access Layer (Gin · SSE · RBAC)"]
  EXT["Burp / Browser Extensions · Bots · Plugin Hub"] --> API

  API --> ORCH["Scheduling & Governance (Deep Assessments · Queues · Scope Guard · HITL · Noise Governor)"]
  ORCH --> PI["Pi 1.10.0 Warm Pool (Multi-Profile · Failover · Steering · Compaction)"]
  ORCH --> GW["Tool & Integration Gateway (Local Tools · MCP Federation · ASM · Web Research · Proxy Pool)"]

  PI --> STORE["Persistence Layer (SQLite State/Graphs/Encrypted Evidence · Pi Sessions · Vector KB)"]
  GW --> STORE

  STORE --> FW["Three-Loop Data Flywheel (Loop A Knowledge/Skill · Loop C Tactical Routing · Loop B Trajectory/Eval)"]
  FW -. "Sanitized Knowledge/Skills & Tactical Hints" .-> PI
```

| Component | Responsibility |
| --- | --- |
| **Go server and schedulers** | HTTP/SSE APIs, modular data access, deep-assessment and batch-queue scheduling, scope governance, encrypted backups, storage cleanup, and evidence persistence |
| **Pi 1.10.0 runtime** | Warm worker pool managing model calls, orchestrator profiles, sticky failover, native session persistence, compaction, and mid-run steering |
| **Tool & integration gateway** | Dispatches local tools, external MCP (with trust baselines), ASM platforms, web research, and egress proxies under role boundaries, HITL approvals, and noise limits |
| **Persistence & encrypted vault** | Business state, graphs, project credentials, and AES-256-GCM raw evidence in SQLite; model transcripts in Pi sessions; incremental vector index for Knowledge |
| **Three-loop Data Flywheel** | Aggregates adjudicated findings and tool telemetry to drive sanitized knowledge/skill evolution, zero-PII tactical routing, SFT/DPO distillation, and offline replay benchmarks |
| **Web workbench** | React 19 + Semi Design + Cytoscape + xterm.js interface with 4-locale i18n unifying chat, assessment graphs, Data Flywheel, ASM, Plugin Hub, and interactive terminals |

<a id="integrations"></a>

## Browser and proxy plugins

| Integration | Usage | Documentation and package |
| --- | --- | --- |
| Burp Suite | Send selected HTTP requests to CyberStrikeAI for analysis and direct encrypted evidence ingestion | [Setup](plugins/burp-suite/cyberstrikeai-burp-extension/README.md) · [JAR](plugins/burp-suite/cyberstrikeai-burp-extension/dist/cyberstrikeai-burp-extension.jar) |
| Chrome / Edge | Capture and forward requests from the CyberStrikeAI DevTools panel to analysis or the evidence ledger | [Setup](plugins/browser-extension/cyberstrikeai-browser-extension/README.md) · [ZIP](plugins/browser-extension/cyberstrikeai-browser-extension/dist/cyberstrikeai-browser-extension.zip) |

## Updates and version migration

Fresh installations using [config.example.yaml](config.example.yaml) point updates to this repository by default:

```yaml
update:
  repo: https://github.com/Sycun/CyberStrikeAI
```

**System settings → One-Click Update** supports **Stable (semver tags)** and **Beta (branch)** channels, a dedicated `update.proxy`, and **one-click version rollback**. Updates pull the latest source, rebuild a matching Pi worker and server binary, and preserve self-signed TLS certificates, user data, and active sessions. When migrating an older installation, ensure `update.repo` is set to `https://github.com/Sycun/CyberStrikeAI`; see [deployment](docs/en-US/deployment.md) for details.

<details>
<summary>Upgrading from older Eino-based releases</summary>

Back up your configuration and database and finish or export active workflow runs before upgrading: **legacy Eino binary workflow checkpoints cannot be resumed in this version**. Historical records, configuration keys, and compatibility routes remain readable, with no legacy-engine fallback switch. See the [Pi runtime and migration guide](docs/en-US/pi-runtime.md).

</details>

## Validation and scope

Continuous integration covers Go backend tests and `govulncheck`, Pi runtime protocol checks, frontend builds and 4-locale catalog parity, process isolation, HTTP proxy pool tests, and isolated regressions for deep assessments and batch queues; check [GitHub Actions](https://github.com/Sycun/CyberStrikeAI/actions) for current status. Automated checks do not replace live evaluation—model compatibility, token cost, and effectiveness on real targets depend on your configured model channel and environment.

<a id="documentation"></a>

## Documentation

| What you want to do | Start here |
| --- | --- |
| Deploy and configure models | [Deployment](docs/en-US/deployment.md) · [Configuration](docs/en-US/configuration.md) · [Config profiles](docs/en-US/configuration-profiles.md) · [Troubleshooting](docs/en-US/troubleshooting.md) |
| Run assessments, ASM, and batch queues | [Deep assessments (zh-CN)](docs/zh-CN/deep-assessments.md) · [ASM baseline](docs/en-US/asm-platform-capability-baseline.md) · [Task management (zh-CN)](docs/zh-CN/task-management.md) |
| Customize agents, knowledge, and tools | [Pi runtime](docs/en-US/pi-runtime.md) · [Agents and roles](docs/en-US/agent-and-role-guide.md) · [Knowledge base](docs/en-US/knowledge-base.md) · [Web search (zh-CN)](docs/zh-CN/web-search.md) · [HTTP proxy pool](docs/en-US/http-proxy-pool.md) |
| Operate securely with evidence & governance | [Global ops (zh-CN)](docs/zh-CN/global-operations.md) · [RBAC](docs/en-US/rbac.md) · [Security hardening](docs/en-US/security-hardening.md) · [Tool governance](docs/en-US/tool-execution-governance.md) · [Audit & monitoring](docs/en-US/audit-and-monitoring.md) |
| Integrate external systems & plugins | [API reference](docs/en-US/api-reference.md) · [API examples](docs/en-US/api-recipes.md) · [MCP federation](docs/en-US/mcp-federation.md) · [Plugin development](docs/en-US/plugin-development.md) |
| Explore architecture & contribute | [Architecture](docs/en-US/architecture.md) · [Management architecture](docs/en-US/management-architecture.md) · [Developer guide](docs/en-US/developer-guide.md) · [Testing](docs/en-US/testing.md) · [Repository guide](docs/REPOSITORY_GUIDE.md) |

Browse all topics in the [English documentation](docs/en-US/README.md), the [bilingual index](docs/README.md), or the [Changelog](CHANGELOG.md).

<a id="contributing"></a>

## Feedback and contributions

As an independently maintained open-source branch, community bug reports, feature requests, and pull requests (including tool recipes, ASM/plugin integrations, UX refinements, and regression tests) are welcome in [Issues](https://github.com/Sycun/CyberStrikeAI/issues) and Pull Requests. When reporting issues, please include the commit/tag version, OS, model protocol/channel type, reproduction steps, and redacted logs—never upload live API keys, credentials, or sensitive engagement data.

Thanks to the original authors and past contributors of the earlier open-source [AIPentest/CyberStrikeAI](https://github.com/AIPentest/CyberStrikeAI) project, the Pi and MCP communities, and everyone who has contributed pull requests.

## License and intended use

Licensed under the [Apache License 2.0](LICENSE) with the original commit history and copyright notices preserved; third-party components retain their respective licenses and notices. Use this software only on systems you own or have explicit written authorization to test, in compliance with your agreed scope and applicable law. See [SECURITY.md](SECURITY.md) for vulnerability reporting.
