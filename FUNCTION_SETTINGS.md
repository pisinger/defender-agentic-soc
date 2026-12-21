# Function environment settings

Source-based reference for the MCP and Jobs Function Apps. These are supported application settings read by this repository or emitted by its Function deployment modules, not an exhaustive Azure platform setting catalog. Where the active deployment intentionally overrides safe fresh-install defaults, the current deployed value is called out below without publishing tenant-specific identifiers.

**Code default** applies when a setting is absent. **Deployment default** is the checked-in Bicep/deployment value; local configuration can override it. “Same” means the code default; “not set” means deployment leaves the runtime fallback in effect. “Derived” means generated from the target environment, never a value to copy from another tenant. Empty and absent values are not interchangeable for every setting.

Set app settings on the app that uses them. `deployment.env` is ignored operator input, not a complete list of runtime settings; deployment only synchronizes supported inputs. Keep resource identifiers, mailbox addresses, keys, and connection strings out of public examples. Changes to app settings restart the app.

## Shared runtime and connections

| Setting | App | Code default | Deployment default / purpose |
|---|---|---|---|
| `APP_ROLE` | Both | `mcp` | MCP: `mcp`; Jobs: `jobs`. Selects registered tools/timers. |
| `AGENT_FULL_BLOCK` | Both | `false` | Same. Blocks MCP calls and automatic Jobs starts/resumes; does not cancel running Foundry responses. |
| `MCP_TENANT_SCOPE` | Both | Empty | Derived tenant partition key; required for tenant state and discovery gates. |
| `GRAPH_API_BASE` | Both | No default | `https://graph.microsoft.com/beta`; used by configured Graph routes. Some routes explicitly use v1.0. |
| `AzureWebJobsStorage__accountName` | Both | Required for Storage bindings | Derived Storage account name. |
| `AzureWebJobsStorage__credential` | Both | Platform-controlled | `managedidentity`; host Storage authentication. |
| `AzureWebJobsStorage__clientId` | Both | Unset | Derived user-assigned Storage identity client ID. |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Both | Platform-controlled | Derived connection string; do not publish. |
| `APPLICATIONINSIGHTS_APP_ID` | MCP | Empty | Derived app ID; optional bounded health diagnostics. |
| `REFRESH_QUEUE` | Both | `refresh-requests` | Same; on-demand tenant refresh queue. |
| `MCP_BUILD_ID` | MCP | `unknown` | Source fingerprint; empty in module unless supplied, populated by deployment. |
| `MCP_SERVICE_AUTHOR` | MCP | `defender-mcp-agent` | `defender-agentic-soc`; fallback write attribution. |
| `MCP_DEBUG_HEADERS` | MCP | Empty (off) | Not set. `true` enables sanitized header/request diagnostics; enable only for troubleshooting. |
| `MCP_SCENARIO_POLICIES` | MCP | Empty; built-in policies | Generated JSON from agent manifests and behavior revisions. Do not hand-copy tenant policies into docs. |
| `TRIAGE_COMMENT_AUTHORS` | MCP | Empty list | Not set. Comma-separated additional recognized triage authors for change detection. |

## PostgreSQL and evidence reuse

| Setting | App | Code default | Deployment default / purpose |
|---|---|---|---|
| `POSTGRES_HOST` | Both | Unset | Derived hostname. State is enabled only with host and user. |
| `POSTGRES_USER` | Both | Unset | Each app's managed-identity database role; Entra token authentication. |
| `POSTGRES_SET_ROLE` | Jobs (optional elsewhere) | Unset | MCP schema-owner role on Jobs; absent on MCP. |
| `POSTGRES_DATABASE` | Both | `defender_mcp` | Same. |
| `POSTGRES_SCHEMA` | Both | `mcp` | Same. |
| `POSTGRES_POOL_MAX` | Both | `1` | Same; runtime rejects values other than 1. |
| `POSTGRES_POOL_TIMEOUT_SECONDS` | Both | `10` seconds | Same; connection checkout wait, validated range 1–30 seconds. |
| `ENTITY_REUSE_SECONDS` | MCP | `300` seconds | Not set. Short reuse window for runs without an incident. |
| `TI_CACHE_TTL_SECONDS` | MCP | `3600` seconds | Same; `0` disables TI caching. |
| `CLOSED_INCIDENT_RETENTION_DAYS` | Both/shared state | `365` days | Not set. Analyst-outcome retention. |
| `FOOTPRINT_RETENTION_DAYS` | Both/shared state | `90` days | Not set. Inventory retention for unseen items. |

Other retention windows, query admission limits, and cache rules are constants in `shared_state.py`, not environment switches. PostgreSQL uses port 5432, TLS, and managed-identity tokens; this sample defines no database-password setting.

## Investigation and write gates

| Setting | App | Code default | Deployment default / purpose |
|---|---|---|---|
| `REPORTING_MAILBOX_UPN` | MCP | Empty (disabled) | Empty unless configured. Requires separately scoped Exchange access. |
| `TI_SKIP_DOMAINS` | MCP | `microsoft.com,microsoftonline.com,office365.com,outlook.com,aka.ms` | Not set. Replaces reputation-skip list; comma-separated. |
| `TI_SKIP_DOMAINS_EXTRA` | MCP | Empty list | Not set. Adds to reputation-skip list. Always-check exceptions remain enforced. |
| `QUERY_RESULT_MAX_BYTES` | MCP | `128000` bytes | Not set. Agent-facing size cap for `run_hunting_query` and `run_named_query` results (compact JSON). Larger results keep the first rows and carry `truncated_to_response_size` and a note to aggregate or narrow. Internal refresh jobs are not capped. Range 8000–200000. Every truncated query result (row or size cap) logs one `Query result truncated` warning, and every untruncated result above 64 KB one `Query result large` warning, with the query ID, row counts, size and agent, never query text or rows (Application Insights `traces`, subject to sampling); use them to tune caps. |
| `QUERY_RESPONSE_SECONDS` | MCP | `85` seconds | Not set. Foundry fails a non-streaming MCP tool call after 100 s. A hunting query (`run_hunting_query`, `run_named_query`) still running after this answers `status: pending`, keeps running in the background and stores its result for an identical retry. Range 30–95. |
| `HUNT_UPSTREAM_SECONDS` | Both | `170` seconds | Not set. Wall-clock bound for one Graph Advanced Hunting request, including the read timeout; Graph itself stops a request after 3 minutes. The admission lease is this value plus 20 s. Range 60–175. |
| `A2A_MAX_CONTINUATIONS` | MCP | `3` | Not set. Continuation rounds per A2A specialist in one orchestration; range 0–6, `0` disables continuations. While the specialist still has open [entity work list](docs/tools-and-agents.md#entity-work-list) entries, the limit is 6 (unless set to `0`). |
| `A2A_MAX_RUN_CONTINUATIONS` | MCP | `6` | Not set. Continuation rounds across all specialists in one orchestration; range 0–12. With open entity work list entries, the limit is 12 (unless set to `0`). |
| `A2A_CONTINUATION_WINDOW_SECONDS` | MCP | `1500` seconds | Not set. No new continuation round once the orchestration is older than this; the dispatcher waits 35 minutes for an orchestrator run. Range 300–1800. |
| `A2A_TIME_BUDGET_ENABLED` | MCP | `true` | Not set. Time budget for specialists called by an orchestrator over A2A (Foundry cuts the call after about 300 s). Detected from a shared Foundry trace; standalone, scheduled and orchestrator runs are never limited. `false` disables it. |
| `A2A_SOFT_SECONDS` | MCP | `110` seconds | Not set. After this, tool results carry `run_budget.wrap_up`; validated range 30–290. |
| `A2A_HARD_SECONDS` | MCP | `150` seconds | Not set. After this, only finishing tools (`save_agent_run_artifact`, `save_entity_finding`, `save_long_term_memory`, `save_hunt_summary`, `queue_hunt_followup`) run; others return `a2a_time_budget_exhausted`. Range 60–290, at least the soft value. |
| `A2A_SEGMENT_GAP_SECONDS` | MCP | `150` seconds | Not set. Idle gap after which a new A2A call of the same specialist in one trace restarts the clock; a saved artifact also restarts it. Range 30–600. |
| `A2A_SEGMENT_MAX_SECONDS` | MCP | `300` seconds | Not set. A clock older than this belongs to a call Foundry already cut, so the next call (an orchestrator retry) restarts it. Range: hard value + 30 to 900. |
| `HUNT_CONCURRENCY` | Both/shared runtime | `2` | Not set. Per-process hunting semaphore; shared admission limits also apply. |
| `INCIDENT_WRITE_ENABLED` | MCP | `false` | `true`; scenario policies and server limits still apply. |
| `CASE_TASK_WRITE_ENABLED` | MCP | `false` | `true` in the current deployment's ignored `deployment.env`; fresh deployments default to false. Orchestrator policy and Graph case permission also required. Also enables the full-report attachment on the incident case (see `INCIDENT_REPORT_ATTACHMENT`). |
| `HUNT_ALERTS_ENABLED` | Both | `false` | `true`; MCP hunt-alert gate and Jobs ingestion-alert gate. |
| `HUNT_ALERTS_MAX_PER_RUN` | MCP | `3` | Same; Bicep accepts 1–10. |
| `INCIDENT_MAX_AI_COMMENTS` | Both | `5` | Set from `deployment.env` (validated 1-20) on both apps, full and code-only deploys. Daily AI-comment cap per incident; Jobs recognizes cap when verifying completion. |
| `INCIDENT_REPORT_ATTACHMENT` | MCP | `true` | Set from `deployment.env` (`true`/`false`) on full and code-only deploys. With `CASE_TASK_WRITE_ENABLED=true`, an orchestrator run that wrote an incident comment attaches its full Markdown report (orchestrator report plus the specialist reports from the run archive, up to 1 MB) to the incident's Defender case through Graph beta case attachments at its final `save_agent_run_artifact` call; the comment footer points to it. Analysts download it from the case's Attachments tab. `false` turns only the attachment off. A failed attachment never blocks the comment. |
| `INCIDENT_COMMENT_MAX_PARTS` | MCP | `1` | Set from `deployment.env` (`INCIDENT_COMMENT_MAX_PARTS`, validated 1-5) on full and code-only deploys. `1`: one AI comment per run within the 1,000-character Defender limit, points filled by priority and left-out points counted in the footer. `2`-`5`: legacy rendering split by category into up to that many parts. |
| `INCIDENT_WRITES_PER_HOUR` | MCP | `20` | Not set. Successful comment, tag and escalation calls per agent per rolling hour, across all runs and incidents. |
| `INCIDENT_COMMENT_FORMAT` | MCP | `html` | Not set. `text` selects plain text. |
| `INCIDENT_TAG_ORCHESTRATED` | MCP | `ps-ai-orchestrator` | Same; empty falls back to default. |
| `SENTINEL_HUNT_FALLBACK_ENABLED` | MCP | `false` | `true` in the current deployment. Opt-in fallback after Graph 429 for a narrowly validated single Sentinel-only table query. Requires a configured workspace and workspace query access. |
| `SENTINEL_WORKSPACE_ID` | Both | Empty | Resolved workspace customer ID or empty on both apps. Jobs uses Usage for inventory/history; MCP uses it only for eligible opt-in fallback. |

Enabling a write flag does not grant Graph permissions or override scenario policies. See [runtime grants](PERMISSIONS.md#runtime-identities-and-grants).

## Jobs discovery and refresh

| Setting | App | Code default | Deployment default / purpose |
|---|---|---|---|
| `TABLE_DISCOVERY_ENABLED` | Jobs | `true` | Not set. Enables schema/data-source discovery work. |
| `TABLE_GONE_DAYS` | Jobs | `3` days | Not set. Inactive data-source removal threshold. |
| `TABLE_DISCOVERY_HOURS` | Jobs | `24` hours | Not set. Minimum interval for the daily data-source discovery; values of 24 or less keep it daily, values above 24 hours space runs further apart. Not the timer interval. |
| `TABLE_DISCOVERY_HOUR_UTC` | Jobs | `2` | Not set. UTC hour (0-23) from which the daily data-source discovery is due. The two-hourly idle timer runs it at that slot, or at the next idle slot when incidents are queued or agents run. |
| `TABLE_DISCOVERY_BUDGET_SECONDS` | Jobs | `480` seconds | Not set. Per-pass discovery work budget. |
| `DISCOVERY_STALE_AFTER_DAYS` | Both/readiness | `30` days | Not set; minimum 1. Baseline staleness threshold. |
| `DISCOVERY_MIN_SCHEMA_COUNT` | Jobs | `5` | Not set; minimum 1. Minimum warm-up schema baseline. |
| `DISCOVERY_BOOTSTRAP_SCHEMA_BATCH` | Jobs | `15` | Not set; clamped 1–15. Bootstrap schema batch size. |
| `FOOTPRINT_TIMER_ENABLED` | Jobs | `true` | Not set. Enables scheduled footprint refreshes. |
| `CLOSED_INCIDENTS_TIMER_ENABLED` | Jobs | `true` | Not set. Enables scheduled closed-incident synchronization. |
| `CLOSED_INCIDENTS_LOOKBACK_DAYS` | Jobs | `30` days | Same; initial closed-incident window. |
| `INGESTION_ALERTS_ENABLED` | Jobs | `false` | Same. Optional ingestion alerts also require `HUNT_ALERTS_ENABLED` and Graph permission. |

## Jobs dispatch and agent starts

| Setting | App | Code default | Deployment default / purpose |
|---|---|---|---|
| `STORAGE_ACCOUNT_NAME` | Jobs | Required | Derived account for queue/table clients. |
| `STORAGE_IDENTITY_CLIENT_ID` | Jobs | Unset | Derived Storage identity client ID. |
| `STATE_TABLE` | Jobs | `dispatcherstate` | Same; watermarks, hashes, daily counters. |
| `DISPATCH_QUEUE` | Jobs | `incident-dispatch` | Same; producer queue name. Trigger is hardcoded to `incident-dispatch`; changing this setting alone does not move the worker. |
| `FOUNDRY_PROJECT_ENDPOINT` | Jobs | Required for invocation | Derived project URL. |
| `AGENT_HARNESS` | Jobs | `agentframework` | Same; `copilot` selects alternate invocation. `default`/`framework` are legacy aliases. Must match published agents. |
| `ORCHESTRATOR_AGENT` | Jobs | `ps-incident-orchestrator` | Same; incident investigator to invoke. |
| `THREAT_HUNTER_AGENT` | Jobs | `ps-hunting-orchestrator` | Not set. Scheduled hunter agent. |
| `HUNT_FOLLOWUP_AGENT` | Jobs | Hunter that queued the follow-up; `ps-hunter-general` for unknown scenarios | Not set. Overrides the follow-up target for every follow-up. |
| `DISPATCHER_MODE` | Jobs | `dryrun` | `on` in the current deployment; fresh installs retain `dryrun`. Values: `off`, `dryrun`, `on`. Only incident dispatch. |
| `DISPATCHER_INITIAL_LOOKBACK_DAYS` | Jobs | `3` days | Same; Bicep range 1–30. Initial scan/eligibility rescan window. |
| `DISPATCHER_MIN_SEVERITY` | Jobs | `low` | Same; informational handled separately. |
| `DISPATCHER_INCLUDE_INFORMATIONAL` | Jobs | `false` | Same. Includes informational incidents. |
| `DISPATCHER_SKIP_ASSIGNED` | Jobs | `false` | Same. When true, skips assigned incidents. |
| `DISPATCHER_SETTLE_MINUTES` | Jobs | `5` minutes | Same; Bicep range 1–50. Quiet window for new incidents. |
| `DISPATCHER_DEBOUNCE_MINUTES` | Jobs | `15` minutes | Same. Quiet window for reruns. |
| `DISPATCHER_MAX_DEFER_MINUTES` | Jobs | `60` minutes | Not set. Upper defer window for continually changing incidents. |
| `DISPATCHER_DISCOVERY_RETRY_SECONDS` | Jobs | `900` seconds | Not set; minimum 60. Delay while baseline is unready. |
| `DISPATCHER_MAX_PER_CYCLE` | Jobs | `10` | Same. Maximum queue additions per scan. |
| `DISPATCHER_MAX_QUEUED` | Jobs | `20` | Not set. Queue-depth back-pressure target. |
| `DISPATCHER_MAX_RUNS_PER_DAY` | Jobs | `99` | `150` in the current deployment. Positive integer or `unlimited`; reached cap defers messages for one hour. |
| `HUNT_FOLLOWUPS_ENABLED` | Jobs | `false` | `true`; enables delayed follow-up dispatch/execution independently of incident mode. |
| `HUNT_FOLLOWUPS_MAX_RUNS_PER_DAY` | Jobs | `4` | Same. New follow-up start budget. |

Daily tenant-inventory, Defender-admin-audit and agent-health schedules are defined by timer decorators in `functions/defender_jobs/dispatcher_jobs.py` and use the Jobs Function identity. Their times and prompts are code configuration, not app settings; changing them requires a Function code deployment. `AGENT_FULL_BLOCK` pauses their starts.

`DISPATCHER_PARALLEL_RUNS` is a **deployment input**, not a Python runtime environment read. Its default is `3` (Bicep range 1–3) and it configures Jobs maximum instances. MCP maximum instances is currently 30, with one concurrent tool call per instance. These limits and memory size live in Bicep, not application-specific environment switches.

## Host settings and maintenance

The checked-in [host.json](mcp/defender/host.json) sets a 45-minute Function timeout, queue batch size 1, three maximum deliveries, two-minute visibility timeout, and telemetry sampling. Schedules are defined by Function decorators. Azure platform host overrides are separate from the application settings listed here; see [Functions app settings](https://learn.microsoft.com/azure/azure-functions/functions-app-settings).

Sources: [MCP runtime](mcp/defender/function_app.py), [state](mcp/defender/shared_state.py), [scenario policies](mcp/defender/scenarios.py), [Jobs runtime](functions/defender_jobs/dispatcher_jobs.py), [MCP Bicep](infra/function-mcp/function-app.bicep), [Jobs Bicep](infra/function-dispatcher/dispatcher-app.bicep), and [deployment script](scripts/deploy.ps1). Update this reference whenever a setting is added or its fallback changes; verify root-module and script overrides as well as child-module defaults.
