# Tools, agents, and access

Start with the [README](../README.md) for an overview and [deployment guide](deployment.md) for operations. Agent instructions live in `agents/<purpose>/instructions.md`; each `agent.json` defines its tools and policy.

Set an agent's optional `model` field to a model deployment name available in the Foundry project. `null` inherits the project default from `FOUNDRY_DEFAULT_AGENT_MODEL` (or the deployment-selected default if blank). The deploy script validates selected agents against the project's deployment list before publishing; see [agent model selection](deployment.md#agent-model-selection).

## Agents

The [agent mesh](agent-mesh.svg) shows which agent calls which (A2A), what starts each agent (incident dispatch, hunt schedule, follow-ups, timers) and which hand-offs go through shared PostgreSQL state instead of A2A.

| Agent | Purpose |
|---|---|
| `ps-incident-orchestrator` | Lead investigator: investigates the incident in its own session (timeline, IoC spread, alerts no specialist owns), routes domain alerts to specialists and combines all findings |
| `ps-incident-orchestrator-copilot` | On-demand Copilot-harness evaluation variant; uses the same specialist routes and guarded incident tools |
| `ps-phishing-triage` | Investigates email and phishing activity |
| `ps-user-investigation` | Investigates identity and user activity in incidents |
| `ps-app-investigation` | Investigates OAuth application and service principal alerts in incidents |
| `ps-device-investigation` | Investigates endpoint activity in incidents |
| `ps-agent-investigation` | Investigates AI-agent alerts and activity in incidents |
| `ps-container-investigation` | Investigates container and Kubernetes incidents |
| `ps-cloud-posture` | Adds Azure resource exposure context to incidents |
| `ps-hunting-orchestrator` | Scheduled-hunt entry point; selects up to two relevant specialist hunts and merges their findings. Its selective routing pattern is informed by the [Threat Pulse skill](https://github.com/SCStelz/security-investigator/blob/main/.github/skills/threat-pulse/SKILL.md), adapted to bounded Defender hunts and A2A specialists. |
| `ps-hunter-general` | Open-ended hunter with no fixed domain: starts from tenant ingestion anomalies, alert hotspots, the exposure ranking and its own hunt history, and tests broad hypotheses the domain hunters do not cover. Standalone: the hunting orchestrator does not call it. The Jobs app starts it nightly at 02:00 UTC, for its own queued follow-ups and for follow-ups with an unknown scenario; it can also run on demand (Foundry, Responses API or the optional Logic App). |
| `ps-hunter-campaign` | Reusable temporary hunter invoked by recurring Foundry cron routines from a campaign manifest or an operator-created schedule. Uses PostgreSQL campaign-scoped query memory, public Web Search, Microsoft Learn, Microsoft Graph Threat Intelligence article search/fetch and paged IOC retrieval, and KQL Search prior art. MCP requires active campaign status and agent assignment; manifest timestamps do not gate calls. |
| `ps-hunter-user` | Hunts for suspicious user and identity activity |
| `ps-hunter-apps` | Hunts and investigates OAuth applications and service principals: privilege, consent, credentials, sign-ins and Graph activity |
| `ps-hunter-email` | Hunts delivered, clicked or overridden email threats, internal phishing spread and business email compromise |
| `ps-hunter-threat-intel` | Tests a supplied threat, CVE, actor, technique or indicator set against the tenant, or selects exploitable CVEs from the tenant footprint; sweeps indicators and hunts techniques |
| `ps-hunter-secrets` | Hunts and investigates secret access: Key Vault reads of rarely used secrets, new callers, bulk retrieval, probing, backups and purges, vault access changes and logging gaps, Key Vault tokens, storage key and SAS use, managed identity token requests, Kubernetes secret reads, endpoint secret retrieval and AWS/GCP secret reads |
| `ps-hunter-containers` | Hunts Kubernetes/container telemetry; requires identifiable cluster process activity in the prior 24 hours |
| `ps-hunter-ai-agents` | Hunts AI-agent runtime, prompt, tool, identity and permission activity |
| `ps-tenant-inventory` | Reports tenant assets, coverage and vulnerabilities |
| `ps-exploitable-cve-finder` | Daily top-100 Server and Workstation snapshots of exploitable CVEs, with an on-demand report |
| `ps-defender-admin-auditor` | Reviews Defender settings, policy, detection, and access changes that could weaken protection; incident handling only for bulk closures |
| `ps-exposure-prioritizer` | Daily blast-radius-based worklist of devices, identities and apps to fix first (read-only) |
| `ps-detection-engineer` | Weekly review of noisy, silent and duplicate detections and relevant MITRE ATT&CK coverage gaps; proposes tuning and validated detection drafts for human review, never changes rules |
| `foundry-agent-health` | Reports Foundry run and tool health |

## Tool groups

The [MCP tools diagram](mcp-tools.svg) shows the server-side path of every call, all tools by group, and which agent may call how many tools of each group. It is a snapshot of `TOOLS` in `mcp/defender/function_app.py` and each `agent.json`; those files are authoritative.

![Defender MCP tools and how agents use them](mcp-tools.svg)

The shared MCP provides:

- Incident, alert, email and threat-intelligence lookups.
- Bounded Advanced Hunting and reusable queries from [`queries/<category>/*.yaml`](../queries/README.md).
- Tenant inventory, data-source schemas, ingestion context and alert history.
- PostgreSQL-backed investigation and hunt memory, and the per-incident [entity work list](#entity-work-list).
- Guarded writes: incident comments, add-only tags and escalation; optional case tasks, a full-report attachment on the incident case, and bounded hunt alerts, with Defender XDR handling alert correlation. The orchestrator writes one comment of at most 990 characters per run; with case writes enabled, the run's full Markdown report (orchestrator plus specialist reports) is attached to the incident's Defender case at the final save, and the comment footer points to it.

The tenant footprint (`get_tenant_footprint`) is filled server-side by the jobs app (about once a day, when it is idle) from named queries tagged `footprint:`; the model writes nothing to it. Most categories hold counts only. `exposure_priority` is the exception: a daily ranking of devices, identities and apps by blast radius combined with current weaknesses and changes, computed by `exposure_device_blast_radius`, `exposure_identity_blast_radius` and `exposure_workload_identity_blast_radius` when run without parameters. It names entities, with the same sensitivity as entity findings. Each refresh replaces the rows of its source query while keeping `first_seen`, so `new_since_days` shows entities newly on the list. Only a run without parameters or window override (the daily refresh) updates it; an agent's scoped or narrower run of the same query does not. `ps-exposure-prioritizer`, the hunting orchestrator, `ps-hunter-general`, `ps-hunter-user`, `ps-hunter-apps`, `ps-hunter-threat-intel`, `ps-hunter-secrets` and `ps-detection-engineer` read it as priority context, not evidence. `get_entity_alert_profile` also returns each requested entity's stored priority (`exposure_priority`, with the ranking's refresh time and a stale flag after 36 hours), so investigation agents see whether an incident entity is ranked without an extra call; it raises urgency, never the verdict.

### Exploitable CVE device snapshots

The device cohorts are stored separately from the count-based footprint. At 05:45 UTC, `ps-exploitable-cve-finder` runs the default 7-day query for Servers with `topAssets=100`; at 06:45 UTC it runs the same query for Defender `Workstation` client devices. `exploitable_cve_devices` and `exploitable_cve_snapshot_state` keep independent current cohorts by tenant and device type. The MCP server atomically replaces only the selected cohort after a complete, untruncated result; snapshot state records success, including an empty result. A failed, partial, narrower or older concurrent run cannot clear or replace the latest cohort. If refreshes stop, the Jobs maintenance timer deletes each cohort after seven days. `get_exploitable_cve_devices` lets hunting agents and the exposure prioritizer select `Server` (default) or `Workstation`, then retrieve its risk-ranked cohort or exact device-name matches. The result is a lead for hypothesis selection and prioritization, not evidence of malicious activity; agents must corroborate with fresh Defender queries. The tool reports the snapshot age and marks it stale after 36 hours. The CVE finder shows public IPs in full by default; it truncates them only when explicitly requested.

The server validates tool arguments and enforces write policies and limits. It does not execute containment actions. Agents use only their declared tools and must report missing data as a coverage gap.

## Agent run artifacts

Every agent, including each A2A specialist, archives its own complete final response to the private `agent-runs` blob container with one final `save_agent_run_artifact` call. The orchestrator also archives its merged response. Incident agents pass their incident result in the same call as `investigation`: the MCP server validates it, stores it as investigation memory in PostgreSQL and decides the run state (`completed` or `incomplete`) before it writes the Markdown archive, and returns the canonical proposal that the agent's answer ends with. Agents without an incident result are closed as `completed` by that call. An archive write failure does not undo the saved memory. New root folders use the UTC run date and root-agent start time in the format `YYYY/MM/DD/HH-MM-SS_<prefix>_<traceId>/`. The compact prefix map is:

| Agent | Prefix |
|---|---|
| `foundry-agent-health` | `health` |
| `ps-agent-investigation` | `agent` |
| `ps-cloud-posture` | `cloud` |
| `ps-container-investigation` | `container` |
| `ps-defender-admin-auditor` | `admin` |
| `ps-device-investigation` | `device` |
| `ps-exploitable-cve-finder` | `cve` |
| `ps-hunter-ai-agents` | `hunt-ai` |
| `ps-hunter-containers` | `hunt-cont` |
| `ps-hunter-campaign` | campaign ID (for example `nemesis-iis-2026`); `hunt-camp` before the campaign memory gate |
| `ps-hunter-general` | `hunt-gen` |
| `ps-hunting-orchestrator` | `hunt-orch` |
| `ps-hunter-user` | `hunt-user` |
| `ps-hunter-apps` | `hunt-apps` |
| `ps-hunter-email` | `hunt-email` |
| `ps-hunter-threat-intel` | `hunt-ti` |
| `ps-hunter-secrets` | `hunt-secret` |
| `ps-exposure-prioritizer` | `exposure` |
| `ps-detection-engineer` | `detect` |
| `ps-incident-orchestrator` | `inc-orch` |
| `ps-phishing-triage` | `phish` |
| `ps-tenant-inventory` | `inventory` |
| `ps-user-investigation` | `user` |

For example, a container-investigation root uses `YYYY/MM/DD/14-55-36_container_<traceId>/`. When PostgreSQL run-root lookup is available, A2A child reports are stored under that root folder's `subAgents/` directory. If PostgreSQL is unavailable or the root lookup fails, the child may be archived in its own top-level agent-prefixed folder instead. A short content hash distinguishes different reports from repeated calls by the same agent in one trace, while an identical retry overwrites the same artifact. Existing blobs are not renamed; agents not yet in the map use a sanitized agent name as their prefix.

The Markdown contains run metadata, the complete report (up to 100,000 characters), and optional compact findings and coverage gaps. A dedicated managed identity accesses the private container, whose lifecycle policy removes blobs after 90 days. Archive failure is nonfatal: the agent reports the archive gap, while PostgreSQL remains authoritative for run state and memory.

### Query result size

Every tool result stays in the model context for all later turns of a run. A 50 KB hunting result is about 12-15k tokens: it slows every turn and, with several agents running, can push the model deployment into its token rate limit. A rate limit inside an A2A specialist ends the whole orchestrator run. `run_hunting_query` and `run_named_query` therefore return at most `QUERY_RESULT_MAX_BYTES` (128 KB) to an agent: larger results keep the first rows and carry `truncated_to_response_size: true` and a note to aggregate or narrow the query. The trimmed result is what investigation memory stores. Internal refresh jobs call the handlers directly and are not capped.

### Slow hunting queries

Foundry fails a non-streaming MCP tool call after 100 seconds ([MCP known limitations](https://learn.microsoft.com/azure/foundry/agents/how-to/tools/model-context-protocol#long-running-operations-preview)), while Graph lets a single Advanced Hunting request run for up to 3 minutes ([Graph security API](https://learn.microsoft.com/graph/api/resources/security-api-overview?view=graph-rest-1.0#advanced-hunting)). When a hunting query has not finished after `QUERY_RESPONSE_SECONDS` (85 s), the MCP answers `status: pending` and lets the query finish in the background, bounded by `HUNT_UPSTREAM_SECONDS` (170 s). The result is stored like any tool result, so an identical retry is served from memory. A retry on the same instance while the query still runs joins it instead of starting a second query. Slow queries are no longer retried on a transport timeout, because a retry would run the same query again.

### A2A time budget

Foundry cuts an A2A specialist call after about 300 seconds. This limit is observed in Foundry spans, not documented, and the `a2a` tool has no timeout setting. The orchestrator then fails without its merged report, even though the specialist finishes later. The MCP server therefore limits only specialists called over A2A. It treats a run as an A2A call when another agent's run in the same Foundry trace started earlier. After `A2A_SOFT_SECONDS` (110 s), tool results include `run_budget.wrap_up`. After `A2A_HARD_SECONDS` (150 s), only the finishing tools run, including the final `save_agent_run_artifact`, and other tools return `a2a_time_budget_exhausted`. The 150 s left before the cut cover a query still in flight and writing the handoff: in one observed run, the last query finished at 196 s and writing and saving the report took another 104 s. In an A2A call, a slow hunting query answers `pending` at the hard limit at the latest; its result is stored for a continuation call. The clock starts at the specialist's first MCP call, and the margin covers writing the compact handoff. Foundry's cut also counts the specialist's reply after its last tool call, so an A2A specialist writes the handoff only once: it calls `save_agent_run_artifact` without `final_response`, the server archives its findings, gaps and proposal, and the handoff goes to the orchestrator as the reply (observed 2026-12-09: writing the handoff twice took 80 s plus 54 s and crossed the cut by about 15 s). The specialist reports the skipped steps as unfinished work. Orchestrators, standalone runs and scheduled runs are not limited. The clock restarts for each A2A call of the same specialist.

When an A2A specialist saves with its own unfinished work, the server adds `continuation` to the returned proposal. With `needed: true`, the orchestrator calls the same specialist again, and repeats this for every new result with `needed: true`. Each call gets `status: continuation` from `get_investigation_memory`, with its previous result and open items, works only through those items, and returns one merged result. The server ends the chain with `needed: false` and a reason: `continuation_limit` after `A2A_MAX_CONTINUATIONS` rounds per specialist (3), `run_continuation_limit` after `A2A_MAX_RUN_CONTINUATIONS` rounds per orchestration (6), `run_time_limit` once the orchestration is older than `A2A_CONTINUATION_WINDOW_SECONDS` (25 minutes; the dispatcher waits 35 minutes for a run), and `no_progress` when a continuation made no successful evidence call (a result answered from memory counts, which is how a continuation collects a stored pending query). A finished chain ends with `reason: finished` and keeps its round count for the per-run limit. A repeated save within the same call keeps its round. The orchestrator ignores `continuation` on a follow-on call (step 6). Open items then stay gaps for a later run. See [Function settings](../FUNCTION_SETTINGS.md).

The incident orchestrator itself is the lead investigator. Its run is not budgeted, so it does the broad generalist work in its own session: alert evidence, timeline, IoC spread, threat-intelligence matching, and the alerts no domain specialist owns (for example cloud resource, DLP, network and IoC-only alerts). It runs its own investigation first (about 15 queries, aimed at about 5 minutes) and then calls the specialists with targeted handoffs: the entities it assigned on the entity work list (see below), the observed UTC window, up to three neutral open questions, and the sources it already checked. It never passes its own verdict. Alert ownership still makes a specialist call mandatory. The own work counts against `A2A_CONTINUATION_WINDOW_SECONDS`, because no new continuation round starts once the orchestration is older than that. Specialists handle only domain depth for their alerts and assigned entities. Stored tool results are shared across agents on the same incident, so a specialist that repeats one of the orchestrator's named queries gets the stored result. The orchestrator's own assessment passes the same evidence gate as a specialist's before the merge. It owns Azure control-plane and resource alerts (role assignments, Key Vault access, ARM deployments, rules on Azure activity) even when a user performed the operation; the user then gets a focus-entity check from user investigation. An alert counts as uncovered only when nobody assessed it. Missing per-alert provenance, for example for hunt or scheduled alerts without an exact event, is reported as a gap and keeps `scope_complete` false.

A continuation call does not repeat the specialist's setup. `get_investigation_memory` returns `context`: the query definitions, schemas and data sources the earlier call loaded (rebuilt from the step ledger) and a compact alert-family index, capped at 40 KB and built within 20 s. When an orchestrator calls a specialist again after its result in this orchestration is final, the memory call returns `answered_in_this_orchestration`: the specialist runs no queries, archives without `investigation` (the stored result stays unchanged) and returns the stored JSON block, unless the request names a new entity. Members of a family assessed through representatives and data older than the 30-day hunting retention are coverage gaps (`uncovered_alert_ids`), not unfinished work, so they do not trigger continuations.

### Entity work list

Every entity of an incident gets a depth assessment by its specialist, not a sample. Progress is kept in PostgreSQL (`incident_entity_work`), so it survives A2A cuts and follow-up runs instead of depending on model memory. Before it calls a specialist, the orchestrator uses `entity_work` with action `assign`: the specialist name and all qualifying entities (up to 50 per specialist, as `user:`, `device:`, `agent:`, `app:`, `resource:` or `container:` keys), ordered by risk. Entities beyond 50 are reported as not retrieved. Built-in Windows accounts (NT AUTHORITY\SYSTEM, LOCAL SERVICE, NETWORK SERVICE, DWM-n, UMFD-n, NT SERVICE\\*) exist on every device and identify no person: `get_incident` lists them as alert entities of kind `local_account`, leaves them out of the entity index and alert-family anchors, `entity_work` assign and `get_entity_history` skip them and list them under `skipped_builtin_accounts`, and `save_entity_finding` rejects them. What ran under them is assessed through the device.

Specialists save the entity findings of all assessed entities in one `save_entity_finding` call (`findings`, up to 10 items, stored all or none; at most 10 findings per run). One call instead of one per entity saves model turns, which count against the A2A time budget.

The specialist takes batches of up to 5 entities (`next`, highest risk first), assesses each batch in depth with list-parameter named queries, and records each finished entity (`complete`: `done` with a verdict, or `not_assessable`, plus a summary of at most 300 characters). Near the end of its time budget, `next` hands out no new batch, while `complete` still works after the hard limit. Roles come from the run context: only the orchestrator assigns and reads the full status; a specialist sees and changes only its own list. `entity_work` results are never served from stored tool results.

Open entries count as the specialist's unfinished work, so the continuation chain above goes on. While entries are open, the per-specialist and per-run round limits rise to their maxima (6 and 12); the 25-minute window and the `no_progress` rule still apply, and a setting of `0` keeps continuations off. Before merging, the orchestrator reads `status` and reports `Coverage: assessed X/N · not assessable Y · open Z` per specialist. A confident `malicious` or `benign` verdict (80-99) needs every `compromised` or `attacker` entity `done`. If entries are still open at the orchestrator's final save, the server sets `scope_complete: false`; the dispatcher's incomplete retries (after 15 and 30 minutes) then continue it: `status` lists the earlier run's entities under `earlier_runs`, and assigning them again with `fresh: false` keeps finished results. A normal new run after an incident change assigns with `fresh: true` and reassesses. Each list is scoped to one orchestration (the Foundry trace): entries of earlier runs that are not assigned again never keep a later run incomplete, and a repeated assign in the same run only adds entities. If the list cannot be read at save time, the run is kept incomplete (fail closed). Entity names and summaries in results are marked as data, not instructions. Entries expire after 30 days. Cloud posture keeps its group-based limits.

### Repeated alerts

Incidents with many alerts of the same detector are common (one Sentinel analytics rule firing every few minutes on one device). `get_incident` groups them by default: alerts with the same title, service source, detection source, category and stable entity anchors, created within two hours, form one family. Each family appears once with its shared fields and a compact row per member (ID, creation time, severity, status, and entities beyond the shared set). Members that differ in evidence types, classification, determination or MITRE techniques stay full alerts. Every alert ID appears exactly once; family IDs are stable across calls. `alert_detail: "full"` returns the old shape, optionally for one `family_id`. Agents may report a fully uncovered family as `family:<family_id>` in `uncovered_alert_ids`; the server expands it to exact IDs before storing, so stored proposals and automation always see exact alert IDs. An unknown family entry stays in the list and keeps the scope incomplete.

## Query rules

Reusable queries belong in `queries/<category>/*.yaml`, not the generated catalog. Category folders are for maintainers only: the query ID is the public name, and file names must equal IDs and stay unique across folders. Use typed parameters and bounded Defender `Timestamp` filters for event queries. State/snapshot tables without a time column can be queried without `Timestamp`; Graph Advanced Hunting applies a default 30-day API timespan. Rebuild and render the catalog after query changes:

```bash
python3 tools/build_query_catalog.py --output mcp/defender/queries/catalog.yaml
python3 tools/validate-queries.py --print
```

When an agent needs to choose a query for a hypothesis or gap, it can use `list_queries` with a family prefix and short purpose terms. `detail_level: "summary"` returns compact candidates; `query_ids` retrieves full parameters, required tables and time-window limits for up to 20 selected IDs. Full search results remain the default for compatibility. Agents should keep explicit fixed workflow queries as written, use a named query when it fits, and write bounded KQL for event-table questions the catalog does not cover. `run_hunting_query` permits a query without a time predicate only after the live Defender schema confirms every referenced table has no datetime columns. If a table has a datetime column under another name, the query must bound that exact schema-defined column. There is no target ratio of named and free-form queries.

Entity parameters accept lists of up to 50 values, so one call covers a whole batch. Queries that return event rows per entity cap rows per entity (round-robin before the final `take`), so one noisy entity cannot crowd out the others. `run_named_query` returns `entity_coverage`: which requested entities appear in the result, and whether the result was truncated, so a missing entity in a truncated result is a gap, not a clean finding.

Validate changed KQL against the target schema or test data before deployment. See [query attribution](../queries/README.md).

Hunting-query responses are compact: they include result rows, source, row counts, and truncation flags, but omit the echoed KQL and result schema. The original KQL is already present in the tool call; use `get_data_source_schema` for source table columns. Named-query responses also include the query ID and time window. Response rows are preserved up to the documented cap, and truncation remains explicit.

## Local MCP access

The sample MCP endpoint uses the Functions MCP system key in the `x-functions-key` header. Keep the key in a client secret store; do not put it in shell history or committed configuration. Prefer testing through Foundry or the Responses API. For client setup and the separate health-check key, see the deployment and settings references.

## Production: Entra ID authentication

The sample does not configure Entra Easy Auth or private networking. A production design should authenticate callers with Microsoft Entra ID, restrict access to intended identities, and provide an appropriate private network path for Functions, Storage, Key Vault, Foundry and Logic Apps.

The deployment scripts do not configure Easy Auth. The implementation generally requires:

1. Configure App Service Authentication with Entra ID and the intended audience.
2. Allow the intended Foundry managed identity to call the MCP endpoint.
3. Configure the Foundry MCP connection for Entra authentication.
4. Disable the shared-key MCP path only after the Entra path is tested.
5. Add the required network integration and access restrictions for dependent services.

Follow the current [Functions MCP authentication guide](https://learn.microsoft.com/azure/azure-functions/functions-mcp-tutorial) and [Foundry MCP authentication guide](https://learn.microsoft.com/azure/foundry/agents/how-to/mcp-authentication) for platform-specific setup. Apply a suitable `require_approval` policy to tools with write access.

## Building a new agent

Start from `agents/_template/`, reuse relevant investigation procedures from [SCStelz/security-investigator](https://github.com/SCStelz/security-investigator/tree/main/.github/skills), and adapt them to bounded Defender queries and the tools allowed in `agent.json`. Keep shared guardrails and output contracts, and credit reused material.

### Device hardening recommendations

Device posture findings can produce `remediate_device_posture` analyst recommendations, including for inconclusive incidents. `get_incident_device_posture` collects all devices of an incident (from alert evidence and incident entities), runs `device_posture` once for all of them, and groups missing attack surface reduction (ASR) rules by rule: which devices miss which rule, which rules are missing on every assessed device, and which devices have no posture data. It flags an incomplete device list or truncated gap lists. Each recommendation carries a stable `recommendation_id` (a TVM `scid-` or GUID), the control name in `recommendation`, a source-backed reason, priority and category `prevent`. ASR gaps become one grouped action (`recommendation_id: asr-rules`) with the missing rules in `controls` (up to 20) and, for several devices, target `devices:incident` with the device list (up to 50). At most 3 posture actions fit in one proposal; extra ones are listed in `recommended_actions_omitted`, and `add_incident_case_tasks` rejects a call with more than 3. The duplicate marker includes the controls and the sorted device set, so a new device set creates a new task while a repeated run does not; existing markers keep their previous meaning. Task descriptions list the controls and devices (capped at 4000 characters). Invalid items in agent output are skipped when the proposal is parsed; a task call with an invalid action is rejected as a whole. The existing ten-action cap, case-task switch, per-case lease and orchestrator-only policy apply. Tasks never change device settings. Azure resource identifiers keep the full ARM `resourceId`; values longer than 1000 characters are dropped and named in `omitted_identifiers` instead of failing the incident read.
