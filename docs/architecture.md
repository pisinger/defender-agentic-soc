# Architecture

This sample uses Microsoft Foundry agents, Azure Functions, Microsoft Graph, Azure Storage and PostgreSQL to investigate Defender XDR incidents. See the [architecture diagram](architecture.svg), the [agent mesh](agent-mesh.svg) and the [Logic App flow](logicapp-design.svg).

![Foundry agents, two Function Apps, PostgreSQL and Storage](architecture.svg)

## Components

| Component | Purpose |
|---|---|
| Foundry agents | Orchestrate incidents and run specialist investigations, hunting, inventory and health checks |
| MCP Function App | Retrieve Defender evidence, run bounded queries, store shared state and enforce write policies |
| Jobs Function App | Refresh tenant data and start scheduled or queued agent work with its managed identity |
| PostgreSQL | Store investigation checkpoints, tenant context and job state using Entra authentication |
| Azure Storage | Hold queues, dispatcher state and private agent-report archives |
| Optional Logic Apps | In the sample: a Sentinel incident trigger or manual call starts an agent, and a separate workflow applies validated incident proposals. Not wired yet: Logic Apps Standard workflows exposed as [MCP tools (preview)](https://learn.microsoft.com/azure/logic-apps/create-model-context-protocol-server-standard) that an agent calls for human-in-the-loop approval |

The incident orchestrator investigates the incident itself and delegates domain alerts to seven specialists over A2A; the hunting orchestrator delegates to seven hunters. Eight agents run standalone, including the temporary campaign hunter. Agents access Defender data only through the MCP server. The Jobs app uses a separate identity and handles background work.

## How work starts

Most automatic starts come from the Jobs Function App, which calls the Foundry Responses API with its managed identity. Temporary hunt campaigns are the exception: one recurring Foundry cron routine per campaign invokes the campaign hunter directly. MCP checks configured active status and agent assignment and holds a per-campaign lease, so two runs of one campaign never overlap; campaigns do not wait for, or block, the scheduled hunters. MCP does not enforce the manifest's start or end timestamps. A Jobs timer removes managed campaign routines after their configured end time.

![Autonomous runs: event-driven incident investigation, schedule-driven threat hunting and daily CVE snapshots, all started by Jobs; campaigns run from Foundry routines](autonomous-runs.svg)

| Trigger | Agent | State |
|---|---|---|
| Incident dispatcher, every 5 minutes | `ps-incident-orchestrator` | Reads changed incidents through Graph. Storage queue `incident-dispatch` delivers work; the Table holds the watermark and daily counters. PostgreSQL holds the dispatch ledger: claim, response ID for resume, and final status. |
| Scheduled hunt, every 6 hours | `ps-hunting-orchestrator` | A PostgreSQL lease and slot prevent overlapping hunts. |
| Nightly general hunt, 02:00 UTC | `ps-hunter-general` | Same lease and cooldown; a blocked night is skipped. |
| Hunt follow-ups, checked every 5 minutes | The hunter that queued it, started directly (never the hunting orchestrator) | Follow-ups live in PostgreSQL; the `hunt-followups` queue delivers them. |
| Daily and weekly timers | Inventory, exposure, admin audit, agent health, detection engineering | None beyond the run itself. |
| Daily CVE finder, 05:45 UTC | `ps-exploitable-cve-finder` | A successful, complete default query atomically replaces the top-100 Server cohort in PostgreSQL; failed or truncated runs leave the previous snapshot intact. |
| Daily client CVE finder, 06:45 UTC | `ps-exploitable-cve-finder` | Runs the same query for Defender `Workstation` devices and replaces only that top-100 cohort. |
| Temporary hunt campaign routines | `ps-hunter-campaign` | A manifest generates one recurring cron routine per campaign. PostgreSQL stores generated-query history across runs. MCP checks configured campaign status and agent assignment, but not schedule timestamps; the full-block script pauses campaign routines. A Jobs timer cleans up managed routines after `ends_at`. |

`ps-exploitable-cve-finder` also remains available on demand. `DISPATCHER_MODE` (default `dryrun`) only controls incident dispatch; `AGENT_FULL_BLOCK` pauses every automatic start.

Hunting agents and the exposure prioritizer can read either device cohort through `get_exploitable_cve_devices`. The lookup reports snapshot age and staleness; devices are prioritization context, not evidence of malicious activity. Each cohort expires after seven days without a successful refresh. See the [tool and agent reference](tools-and-agents.md#exploitable-cve-device-snapshots) for the read contract.

The [incident flow](incident-flow.svg) follows one incident from dispatch to the gated comment, including resume and retry branches.

![One incident, end to end](incident-flow.svg)

Each agent archives its own complete final report as Markdown in the private `agent-runs` blob container; A2A specialists archive their findings, gaps and proposal (their handoff goes to the orchestrator as the reply), and the orchestrator archives its merged report. PostgreSQL remains authoritative for run state and memory. See [agent run artifacts](tools-and-agents.md#agent-run-artifacts) for naming, retention and failure behavior.

## Controls and limits

The [write gates](write-gates.svg) diagram lists every path that can change Defender XDR and the server-side checks in front of it.

![Every write path and its server-side gates](write-gates.svg)

Investigation tools are read-only. Guarded MCP tools allow incident comments, add-only tags, escalation, optional analyst tasks, a run-report attachment on the incident case and bounded hunt alerts. They do not execute containment actions. The optional Logic App has a separate approval gate for write-back.

The sample uses public endpoints and a shared Functions key for MCP access. It does not configure private networking or Entra Easy Auth. PostgreSQL authentication is Entra-only, and its firewall admits only Azure services (which include other customers' Azure addresses); deployment steps that connect from the operator's machine open a temporary rule for its address and remove it afterwards. Production deployments need an environment-appropriate network and identity design. See [production authentication](tools-and-agents.md#production-entra-id-authentication).

## Open design: deeper investigation with Microsoft Perception

> Proposal only. No tool, setting, or Jobs handler for this exists in the sample yet.

The goal is better together, not a replacement. [Microsoft Perception](https://learn.microsoft.com/security/agentic-security/agentic-security-get-started) runs Microsoft-managed agents and playbooks, including a deep attack investigation that takes a Defender incident ID as input. The aim is to make it easy to bring your own agents into the same picture and let them work autonomously next to the native agents. The incident orchestrator decides when a deeper investigation is worth the cost. No Foundry agent waits for Perception.

![Open design: the incident orchestrator escalates to Microsoft Perception through a gated request; the Jobs Function runs the session and starts the Perception incident update agent for the result](perception-escalation.svg)

1. The orchestrator finishes its normal investigation. It escalates only when the incident needs more depth, for example a high-severity incident with incomplete scope or low confidence, a multi-stage attack across several entity types, or an analyst tag that asks for it.
2. A gated MCP tool records one request per incident in PostgreSQL, subject to a feature switch and a daily session budget. Perception sessions consume Security Compute Units, so budget and deduplication belong in code.
3. The orchestrator comments that it escalated, keeps its own verdict, and names the open gaps. It does not wait inside its run.
4. Jobs picks up the request, reuses a Perception session that already exists for the incident, or starts one through the [Perception MCP](https://learn.microsoft.com/security/agentic-security/agentic-security-mcp) or the [Microsoft Graph beta agentic security API](https://learn.microsoft.com/graph/api/resources/agenticsecurity-apioverview?view=graph-rest-beta). It polls with a bounded wait and handles completed sessions and sessions completed with failures.
5. When the session completes, Jobs starts a small Perception incident update agent (`ps-perception-incident-update`) with the incident ID and the session ID. The agent reads the Perception result and the orchestrator's saved assessment, summarizes what Perception found and where it differs, and writes one gated comment that links the session. It runs no new hunts, labels the findings as Perception's, and leaves the full session and outputs in Perception.

Open questions: the identity that starts sessions and its required Perception run access, Graph beta permissions, how to detect an analyst-started session for the same incident, the escalation thresholds, and the write policy for `ps-perception-incident-update`. Today only the orchestrator may write incident comments, so that agent needs its own reviewed, comment-only scenario.

## Source locations

Agent behavior is in `agents/`; MCP tools and policies are in `mcp/defender/`; background jobs are in `functions/defender_jobs/`; infrastructure is in `infra/`; reusable hunting queries are in `queries/`.
