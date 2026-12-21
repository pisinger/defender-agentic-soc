# Defender Agentic SOC

Microsoft Foundry agents investigate Defender XDR incidents through a shared MCP server on Azure Functions. An orchestrator investigates the incident itself, delegates domain alerts to specialist agents over A2A, and merges all findings into an incident assessment. Standalone agents cover threat hunting, tenant inventory, exploitable CVEs, administration auditing, and run health.

PostgreSQL stores investigation checkpoints, reusable evidence, tenant context, and run history. Agents return readable reports and structured JSON. Investigation tools are read-only; separate guarded tools support limited operational writes.

> [!IMPORTANT]
> **Development/lab sample.** This deployment uses public endpoints and a shared Functions key for MCP access. It does not configure private networking or Entra Easy Auth for the MCP endpoint. Review permissions, model capacity, and write settings before deploying into a tenant.

## Architecture

![Defender Agentic SOC principles](docs/defender-agentic-soc-principles.svg)

![Foundry agents, Azure Functions MCP, PostgreSQL, and optional Logic Apps](docs/architecture.svg)

| Component | Responsibility |
|---|---|
| Foundry agents | Incident orchestration, specialist investigations, and standalone analysis |
| MCP Function App | Defender evidence, named hunting queries, memory access, argument validation, and write gates |
| Jobs Function App | Tenant discovery, scheduled agent runs, incident dispatch, and delayed hunt follow-ups |
| PostgreSQL | Checkpoints, entity history, tenant inventory, shared caches, and coordination |
| Azure Storage | Job queues, dispatcher state, and private Markdown archives of agent reports |
| Optional Logic Apps | Manual or Sentinel-triggered agent runs and validated incident write-back |

The MCP and Jobs apps share packaged Python code but use separate managed identities. Defender access uses Microsoft Graph; PostgreSQL uses Entra authentication. Agents access data and memory through MCP tools rather than connecting directly to the database.

Each agent, including A2A specialists, archives its complete final report as Markdown in the private `agent-runs` Blob container; the orchestrator archives its merged report separately. Root folders use `YYYY/MM/DD/HH-MM-SS_<agent-prefix>_<traceId>/`, with A2A child reports nested under `subAgents/` when the run root is available. PostgreSQL remains the source of truth for run state and memory. See [agent run artifacts](docs/tools-and-agents.md#agent-run-artifacts) for the prefix map, fallback behavior, and limits.

Hunting uses Microsoft Graph Advanced Hunting first. If Graph returns `429`, `run_hunting_query` can fall back to the Sentinel workspace Logs Query API only for a single Sentinel-only table with fresh cached schema; it does not reroute joins, mixed or unknown tables. This is controlled by `SENTINEL_HUNT_FALLBACK_ENABLED` (off by default) and requires Microsoft Sentinel Reader on the MCP Function identity. The tool reports the backend used. The existing workspace `Usage` inventory remains a separate Jobs Function path.

See [architecture and trust boundaries](docs/architecture.md) and the [tool and agent reference](docs/tools-and-agents.md).

## Capabilities and boundaries

- **Incident investigation:** email, identity, OAuth app, endpoint, AI-agent, and container specialists; the orchestrator investigates the other alerts and the incident-wide picture (timeline, IoC spread) itself, and cloud posture adds resource context. A server-side [entity work list](docs/tools-and-agents.md#entity-work-list) makes specialists assess every attached user, device, app or agent in depth, across A2A turns and follow-up runs. An on-demand Copilot-harness orchestrator variant is available for lab comparison.
- **Threat hunting:** every six hours the hunting orchestrator selects up to two A2A hunters: user/identity, apps, email, threat intel, secret access, container, and AI-agent. `ps-hunter-general` is standalone: no orchestrator calls it. It runs nightly at 02:00 UTC, on demand, and for its own queued follow-ups. The container hunter first requires identifiable `CloudProcessEvents` cluster activity in the prior 24 hours. Specialists use bounded tenant-aware queries and may create guarded alerts, leaving Defender to correlate related signals where supported.
- **Exploitable CVE context:** the finder refreshes separate top-100 Server and Workstation cohorts daily at 05:45 and 06:45 UTC. Hunters and the exposure prioritizer can read the relevant PostgreSQL snapshot through MCP to seed hypotheses; the snapshot is context and findings still require fresh Defender evidence. See [CVE snapshot storage and retrieval](docs/tools-and-agents.md#exploitable-cve-device-snapshots).
- **Temporary campaigns:** `ps-hunter-campaign` runs topic-specific proactive hunts from recurring Foundry cron routines. Query history persists in PostgreSQL across runs, and the agent can research public sources, Microsoft Learn, and Microsoft Graph Threat Intelligence articles and their structured IOC lists before hunting. MCP access requires an active campaign and the assigned agent, while schedule timestamps control managed routine creation and cleanup. See [temporary hunt campaigns](docs/hunt-campaigns.md).
- **Shared state:** checkpoints and cached results reduce repeated retrieval across runs. Recovery starts a new invocation; it does not restore a failed model conversation.
- **Guarded writes:** incident comments, add-only tags, escalation-only incident updates, recommendation tasks when enabled (including grouped device-hardening tasks, see [device hardening recommendations](docs/tools-and-agents.md#device-hardening-recommendations)), a full run report attached to the incident case after a comment, and deduplicated hunt alerts.
- **Server-side controls:** scenario policies, argument validation, write switches, run limits, and an emergency block apply independently of agent instructions.

The MCP does not execute containment actions such as device isolation or account disablement. Sensitive response actions require a separate approval workflow. The optional checked-in Logic App reports `approvalNeeded` for disallowed updates; it does not implement a complete human-approval interaction.

## Deploy

Requires PowerShell 7, Azure CLI with Bicep, Azure Functions Core Tools v4, Python 3.12 (`python3` available to the deployment scripts), Foundry model access and quota, and the applicable Defender licensing and telemetry. Review [operator permissions](PERMISSIONS.md) before starting; Graph role grants require an authorized Entra administrator.

Run from the repository root:

```powershell
Copy-Item deployment.env.example deployment.env
# Edit deployment.env for the target environment.
./scripts/deploy.ps1 -ValidateOnly -Yes
./scripts/deploy.ps1 -Yes
./scripts/permissions.ps1
```

The preview validates infrastructure and shows planned changes. Deployment creates infrastructure, uploads Function code, and publishes agents. Graph app-role grants are a separate step. Keep `deployment.env` local and git-ignored; never publish credentials or tenant-specific deployment state.

| Task | Command |
|---|---|
| Update code and runtime settings without Bicep | `./scripts/deploy.ps1 -CodeOnly -Yes` |
| Publish changed agents | `./scripts/deploy.ps1 -AgentOnly` |
| Publish one agent | `./scripts/deploy.ps1 -AgentOnly -Agent user-investigation` |
| Publish the Copilot incident orchestrator | `./scripts/deploy.ps1 -AgentOnly -Agent orchestrator-copilot` |
| Deploy optional Logic Apps | `./scripts/deploy-logicapp.ps1` |
| Preview reporting-mailbox access | `./scripts/reporting-mailbox-access.ps1` |

Deployment skips unchanged inputs where supported. MCP tool-schema changes republish agents because Foundry caches tools per agent version. Database migrations run during deployment with both Function Apps stopped; runtime startup checks the schema version without applying DDL.

See the [deployment and operations guide](docs/deployment.md) for deployment steps, permissions, optional features, and safety switches. `AGENT_HARNESS` selects the default runtime; an agent manifest may override it. Foundry harness selection is immutable for an existing agent. The deployment script recreates the agent set when changing existing harness assignments, resetting their versions and sessions.

## Autonomous runs and operator controls

Most autonomous work starts through the Jobs Function App: **incident investigation** is event-driven, and scheduled hunting uses the hunting orchestrator, nightly general hunter, and due follow-ups. Temporary campaigns use recurring Foundry routines managed separately from Jobs schedules. Their MCP tools check configured campaign status and agent assignment, not start/end timestamps; a Jobs timer removes managed routines after the configured end. See [how work starts](docs/architecture.md#how-work-starts) and [campaign operations](docs/hunt-campaigns.md).

![Autonomous runs: event-driven incident investigation, schedule-driven threat hunting and daily CVE snapshots, all started by Jobs; campaigns run from Foundry routines](docs/autonomous-runs.svg)

Incident dispatch defaults to `DISPATCHER_MODE=dryrun`: it evaluates candidates without starting agents. After reviewing dry-run behavior and testing on a lab incident, set `DISPATCHER_MODE=on` in `deployment.env` and apply it with `-CodeOnly -Yes` to enable queued investigations. The initial lookback defaults to three days. Dispatch waits for the tenant-discovery baseline and enforces settle windows, deduplication, and run limits. A completed orchestrator result with `scope_complete=false` can trigger up to two fresh retries for the unchanged incident state: the first no earlier than 15 minutes after the initial run completes, and the second no earlier than 30 minutes after that initial completion (the five-minute dispatcher queues each when due). Retries stop when scope is complete, the two-run cap is reached, or the incident changes; they use the same discovery, queue, concurrency and daily-run gates.

The general hunter runs nightly at 02:00 UTC and shares the hunter lease and cooldown with scheduled hunts and follow-ups, so it skips a night when another hunter run is active or recent. Daily tenant inventory, Defender admin audit, agent-health, and exposure prioritizer runs are timer triggers in the Jobs Function at 05:00, 06:00, 07:00, and 07:30 UTC (the prioritizer runs after both CVE snapshots); the detection engineering review runs weekly on Mondays at 06:30 UTC. The Jobs Function identity starts each agent through the Responses API and needs Foundry User on the project. These schedules are independent of `DISPATCHER_MODE`; `AGENT_FULL_BLOCK` pauses their automatic starts. Change a schedule or its prompt in `functions/defender_jobs/dispatcher_jobs.py`, then deploy the Function code with `-CodeOnly -Yes`.

| Control | Effect |
|---|---|
| `DISPATCHER_MODE=off\|dryrun\|on` | Controls automatic incident dispatch; scheduled hunts and daily agent runs have separate schedules |
| `INCIDENT_WRITE_ENABLED` | Gates incident comments, tags, and escalation |
| `CASE_TASK_WRITE_ENABLED` | Gates recommendation-task creation; defaults to `false` |
| `HUNT_ALERTS_ENABLED` | Gates hunt-alert creation; review both Function Apps' settings |
| `HUNT_FOLLOWUPS_ENABLED` | Controls Jobs dispatch of delayed hunt follow-ups |
| `AGENT_FULL_BLOCK` | Rejects MCP calls and blocks automatic Jobs starts and resumes |

Use the operator script to apply the emergency block to both Function Apps:

```powershell
./scripts/set-agent-full-block.ps1 -Mode block
# Resume after review:
./scripts/set-agent-full-block.ps1 -Mode unblock
```

The block does not cancel already running Foundry responses, prevent manual Foundry launches, or disable tools outside this MCP. The block script also pauses automatic campaign routines; after unblocking, explicitly sync the campaign manifest to resume future runs. See [dispatch and gate details](docs/deployment.md#autonomous-runs-and-safety) and the [Function settings reference](FUNCTION_SETTINGS.md).

## Extend and validate

Agent definitions live in `agents/<purpose>/agent.json` and `instructions.md`; shared instructions live in `agents/_shared/`. To add a specialist, start from `agents/_template/` and reuse relevant investigation procedures from [SCStelz/security-investigator](https://github.com/SCStelz/security-investigator/tree/main/.github/skills). Preserve shared guardrails, explicit tool policies, coverage-gap reporting, and the structured output contract. See [building a new agent](docs/tools-and-agents.md#building-a-new-agent).

The incident-scoped OAuth app specialist adapts the app registration abuse-chain procedure from [SCStelz/security-investigator](https://github.com/SCStelz/security-investigator/tree/main/.github/skills/app-registration-posture) to bounded Defender queries and the incident handoff contract.

Named hunting queries belong in `queries/<category>/*.yaml`. Rebuild the packaged catalog after changes:

```bash
python3 tools/build_query_catalog.py --output mcp/defender/queries/catalog.yaml
python3 tools/validate-queries.py --print
```

Rendering is an offline check; validate query changes against the live schema or test data before deployment. CI checks Python, JSON, PowerShell, Bicep, and query rendering; security workflows run separately. See [AGENTS.md](AGENTS.md) for local checks and contribution conventions.

## Source map

| Path | Contents |
|---|---|
| `agents/` | Agent manifests, procedures, and shared contracts |
| `mcp/defender/` | MCP tools, policies, query loader, and PostgreSQL state |
| `functions/defender_jobs/` | Scheduled and queued agent dispatch |
| `queries/` | Named hunting-query sources |
| `infra/` | Bicep modules, database setup, and Logic Apps |
| `scripts/` | Deployment, permissions, mailbox access, and teardown |
| `tools/` | Catalog generation, validation, and packaging |
| `docs/` | Architecture, tool reference, deployment, and settings |

## Open design: Microsoft Perception for deeper investigations

Not built yet. The idea is to let the incident orchestrator escalate to [Microsoft Perception](https://learn.microsoft.com/security/agentic-security/agentic-security-get-started) when an incident needs a deeper attack investigation. Perception does the deep investigation with Microsoft-managed agents; the orchestrator only decides when it is worth the cost. A gated request and the Jobs Function own the long-running session, so no Foundry agent waits for it. When the session completes, Jobs starts a small Perception incident update agent (`ps-perception-incident-update`) that summarizes the Perception result as one gated comment. See the [open design](docs/architecture.md#open-design-deeper-investigation-with-microsoft-perception).

## Limitations

This sample requires tenant-specific validation of model availability, quota, permissions, and hunting schemas. Some integrations use preview features or Graph beta APIs. Model output and stored findings require evidence checks; a schema-valid JSON result is not authorization to act.

The shared MCP exposes a broad tool surface under one Function identity. Production use requires an authentication and network design appropriate to the environment, with narrower service and identity boundaries where needed. See [production authentication](docs/tools-and-agents.md#production-entra-id-authentication).

## License

[MIT](LICENSE).
