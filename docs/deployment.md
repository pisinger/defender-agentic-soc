# Deployment and operations

Start with the [README](../README.md), review [operator permissions](../PERMISSIONS.md), and run commands from the repository root in PowerShell 7. Local settings belong in ignored `deployment.env`.

## Deploy

Requirements: Azure CLI, Bicep, Azure Functions Core Tools v4, Python 3.12, Foundry model access, and the required Azure and Entra permissions.

```powershell
Copy-Item deployment.env.example deployment.env
# Edit deployment.env for the target environment.
./scripts/deploy.ps1 -ValidateOnly -Yes
./scripts/deploy.ps1 -Yes
./scripts/permissions.ps1
```

The first command validates and previews changes. Full deployment applies infrastructure, deploys both Function Apps and publishes agents. Graph role grants are a separate Entra admin step.

| Task | Command |
|---|---|
| Code and settings only | `./scripts/deploy.ps1 -CodeOnly -Yes` |
| Publish agents only | `./scripts/deploy.ps1 -AgentOnly` |
| Publish one agent | `./scripts/deploy.ps1 -AgentOnly -Agent user-investigation` |
| Publish the Copilot incident orchestrator | `./scripts/deploy.ps1 -AgentOnly -Agent orchestrator-copilot` |
| Optional Logic Apps | `./scripts/deploy-logicapp.ps1 -ValidateOnly` then `./scripts/deploy-logicapp.ps1` |
| Preview mailbox permissions | `./scripts/reporting-mailbox-access.ps1` |
| Apply mailbox permissions | `./scripts/reporting-mailbox-access.ps1 -Apply` |

Full deployment skips unchanged infrastructure unless `-ForceInfra` is supplied. Tool-list changes require agent republishing. Database migrations run during deployment while both Function Apps are stopped; runtime startup does not apply schema changes. `infra/deploy-shared-state.ps1 -Recreate` deletes and recreates PostgreSQL and loses its data.

## Agent model selection

Each `agents/<purpose>/agent.json` may set `model` to a Foundry project model deployment name. Leave it `null` to inherit `FOUNDRY_DEFAULT_AGENT_MODEL`; when that setting is blank, the deployment-selected default is used. Before publishing, the deploy script reads the selected project's [deployed models](https://learn.microsoft.com/en-us/rest/api/aifoundry/project/deployments) and verifies that every selected agent's model exists and advertises `chat_completion` support. A missing deployment or failed lookup stops publishing before agent changes.

Run the read-only preflight before publishing a model change:

```powershell
./scripts/deploy.ps1 -AgentOnly -ValidateAgentModels
./scripts/deploy.ps1 -AgentOnly -Agent orchestrator
```

Use `-Agent <folder-or-agent-name>` with `-ValidateAgentModels` to check only agents you plan to publish. The project deployment name (not a catalog model ID) is the value Foundry expects for a prompt agent's model.

Keep `deployment.env` local. Never commit secrets, keys, tenant identifiers or generated deployment state.

## Copilot-harness incident orchestrator

`ps-incident-orchestrator-copilot` is a separate, on-demand copy of the incident orchestrator. Publish it with the command above, then select that agent in the Foundry project playground and start a new conversation with an incident ID. It uses the same specialist A2A connections, MCP tool policy, and guarded write tools as the standard orchestrator. It is not the dispatcher or Logic App default.

The manifest-level `harness` setting overrides `AGENT_HARNESS` for that agent only. Agents without an override and the shared Jobs dispatcher keep the global setting. Microsoft currently documents the Copilot harness as a preview; check the project's region and model support before publishing. See [Microsoft's Copilot harness prerequisites](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/use-tools-skills-copilot-harness#prerequisites).

## Permissions and optional features

- Run `scripts/permissions.ps1` as an Entra administrator to grant the Graph app roles. See [PERMISSIONS.md](../PERMISSIONS.md) for the role list.
- Reporting-mailbox access is optional and uses Exchange Application RBAC scoped to one mailbox. Do not grant broad Graph mail permissions.
- The optional Logic App separates agent execution (`-run`) from incident write-back (`-apply`). Use `-ProposeOnly` to validate proposals without writing. Its write identity needs `SecurityIncident.ReadWrite.All`.

## Autonomous runs and safety

Incident dispatch defaults to `DISPATCHER_MODE=dryrun`. Review dry-run behavior before setting it to `on`. Dispatch requires a ready tenant-discovery baseline and applies settle, deduplication, queue and daily-run limits. A completed orchestrator result with `scope_complete=false` can trigger up to two fresh retries for the unchanged incident state: the first no earlier than 15 minutes after the initial run completes, and the second no earlier than 30 minutes after that initial completion (the five-minute dispatcher queues each when due). Retries stop when scope is complete, the two-run cap is reached, or the incident changes; they use the same discovery, queue, concurrency and daily-run gates. Scheduled hunts and hunt follow-ups have separate controls.

The general hunter (`ps-hunter-general`) runs nightly at 02:00 UTC. It uses the same lease, cooldown and discovery gate as the six-hourly scheduled hunt and hunt follow-ups, and skips the night when another hunter run is active or started within the last hour. Daily tenant inventory, Server CVE finder, Defender admin audit, Workstation CVE finder, agent-health and exposure prioritizer runs are timer triggers in `functions/defender_jobs/dispatcher_jobs.py` at 05:00, 05:45, 06:00, 06:45, 07:00 and 07:30 UTC; the prioritizer runs last so it reads both fresh CVE snapshots; the detection engineering review runs weekly on Mondays at 06:30 UTC. The Server CVE snapshot runs at 05:45 UTC and the Workstation snapshot at 06:45 UTC, each with a top-100 cap. Only a complete successful default query replaces that device-type cohort; the previous cohort remains on failed or truncated runs and is deleted after seven days without refresh. These Jobs schedules use the Jobs Function managed identity to start agents through the Responses API. Temporary campaign hunters use recurring Foundry cron routines from `campaigns/*.json`; see [campaign operations](hunt-campaigns.md). MCP checks campaign status and agent assignment, not manifest start/end times. The full-block script pauses campaign routines as well as blocking MCP calls and Jobs starts. Routine management requires Foundry User access to the project. Campaign routines are independent of `DISPATCHER_MODE`.

| Setting | Effect |
|---|---|
| `DISPATCHER_MODE=off\|dryrun\|on` | Stops dispatch, evaluates without queueing, or queues eligible incidents |
| `INCIDENT_WRITE_ENABLED` | Gates incident comments, add-only tags and escalation |
| `CASE_TASK_WRITE_ENABLED` | Gates analyst task creation and the full-report attachment on the incident case (turn off only the attachment with `INCIDENT_REPORT_ATTACHMENT=false`); defaults to `false` |
| `HUNT_ALERTS_ENABLED` | Gates hunt-alert creation |
| `HUNT_FOLLOWUPS_ENABLED` | Gates delayed hunt follow-ups |
| `AGENT_FULL_BLOCK` | Blocks MCP calls and automatic Jobs starts/resumes, and pauses campaign routines; does not cancel running Foundry responses |

Use the block script for an emergency stop:

```powershell
./scripts/set-agent-full-block.ps1 -Mode block
./scripts/set-agent-full-block.ps1 -Mode unblock
```

See [Function settings](../FUNCTION_SETTINGS.md) for the complete settings reference and [README](../README.md) for normal deployment commands. Production networking and Easy Auth are not provisioned by this sample; see [production access](tools-and-agents.md#production-entra-id-authentication).
