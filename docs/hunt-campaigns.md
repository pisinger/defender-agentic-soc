# Temporary hunt campaigns

`ps-hunter-campaign` is one reusable prompt agent. A campaign manifest supplies its topic, dates, and cadence. The sync script creates one recurring Foundry cron routine per campaign and deletes the campaign's previous routines. Foundry's documented routine API has no expiry field. A Jobs Function timer deletes the managed cron routine and any legacy campaign routines within 15 minutes after the campaign end. MCP does not enforce campaign start or end timestamps, so manually created routines can run on a different schedule while the campaign remains configured as active and assigned to this agent.

The example [NemesIIS campaign](../campaigns/nemesis-iis.json) investigates CVE-2026-142748, starting 17 December 2026 at 02:15 UTC and running every eight hours. The agent starts with public Web Search after the memory call, verifies product and telemetry facts with Microsoft Learn, then searches Microsoft Graph Threat Intelligence articles. For relevant results it [fetches the article by ID](https://learn.microsoft.com/en-us/graph/api/security-article-get?view=graph-rest-1.0) and [pages through its structured indicators](https://learn.microsoft.com/en-us/graph/api/security-article-list-indicators?view=graph-rest-1.0) before assessing tenant CVE/software and Exposure Graph posture and hunting behavior. Search is single-term and bounded; article-by-ID and indicator pagination use the read-only `ThreatIntelligence.Read.All` role already present in the repo's permissions setup. Do not conflate NemesIIS with the separate IIS vulnerability CVE-2026-105519. Public web queries may incur cost and are processed outside Azure compliance boundaries, so the agent sends only generic threat terms.

## Start or update a campaign

1. Copy the example manifest or add a new `campaigns/<campaign-id>.json` file. Use a unique lowercase slug, `agent_name: ps-hunter-campaign`, a status (`active`, `paused`, or `expired`), topic, ISO-8601 `starts_at` and `ends_at`, `review_at`, and an `interval_hours` value that divides 24 (1, 2, 3, 4, 6, 8, 12, or 24). Campaign duration is capped at 90 days; `starts_at` must be aligned to a whole UTC minute.
2. Deploy the agent and MCP code with the normal deployment workflow. The new PostgreSQL migration adds bounded query memory; Foundry tool schemas change, so the deploy script republishes agents against the current tool fingerprint. The new Microsoft Learn MCP project connection is part of the infrastructure what-if.
3. Sync the timer routines after the agent is published:

   ```powershell
   ./scripts/sync-hunt-campaign.ps1 `
     -ManifestPath ./campaigns/nemesis-iis.json `
     -ProjectEndpoint "https://<foundry-account>.services.ai.azure.com/api/projects/<project>" `
     -ResourceGroup <resource-group> `
     -FunctionAppName <mcp-function-app> `
     -JobsFunctionAppName <jobs-function-app>
   ```

   The command updates `MCP_HUNT_CAMPAIGNS` on both Function Apps, creates or updates one UTC cron routine, and deletes the campaign's old routine names. It checks `AGENT_FULL_BLOCK`; while blocked, it deletes campaign routines. It requires the current Azure CLI login, Foundry User access to manage routines, and permission to update both Function Apps' settings.

Each recurring routine input includes `campaign_id` and `topic`. The campaign agent must first load campaign memory. Analysts can also ask the agent to list configured campaigns; `list_hunt_campaigns` returns bounded metadata and schedule status. Server checks require the selected campaign to be configured as active and assigned to the caller's Foundry agent. There is no MCP time window check; the managed Foundry routine is removed after `ends_at`, but operator-created routines are controlled by their owner. The same active-state and assignment checks apply to campaign hunting queries and `create_hunt_alert`. Alert creation still requires `HUNT_ALERTS_ENABLED`, the agent's scenario policy, and the existing per-run cap and deduplication.

## Manually invoke a campaign

In the Foundry project, select `ps-hunter-campaign`, start a new conversation, and send the campaign input as JSON:

```json
{"campaign_id":"nemesis-iis-2026","topic":"<campaign topic from the manifest>"}
```

The agent still calls `get_hunt_campaign_memory` first. Manual invocation is allowed at any time while the campaign is configured as active and assigned to the agent, subject to the emergency block and a 30-minute per-campaign lease that stops two runs of the same campaign overlapping. Campaign runs are independent of the scheduled hunters: they neither wait for nor block them. `starts_at` and `ends_at` guide the managed routine schedule and cleanup; they are not MCP run gates. You can create a separate Foundry routine with a different cron as needed. Give it a name outside the campaign's `hc-<campaign-hash>-` prefix, because the expiry job deletes every routine using that prefix once `ends_at` passes.

Each run has a 20-minute prompt budget. The agent wraps up by minute 20 and uses the next eight-hour routine as its follow-up, carrying generic open questions in query memory. This is a soft prompt budget: Foundry routines do not cancel the underlying Responses API run at 20 minutes. Their documented 30-second timeout covers dispatch acceptance, while the agent runs in the background. [Foundry routine timeout behavior](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/use-routines)

## Alerts

The campaign hunter creates hunt alerts through the same server gates as the other hunters: the global switch, the agent policy, at most three per run, and 24-hour deduplication. Two kinds are allowed:

- **Compromise findings** need direct telemetry corroborated by at least two independent queries, linked to one entity and time sequence.
- **Exposure alerts**: one per campaign CVE when the CVE is critical, public sources confirm active exploitation, and this run's vulnerability-management data lists devices with it open. The title starts with `Exposure:`, the description states it is not evidence of compromise, and severity is medium only for internet-facing devices or devices with a path to a critical asset. A `// exposure-alert <CVE ID>` record in campaign memory (device count only) stops repeats for 7 days unless the count grows.

## Campaign report

The readable report separates compromise from exposure and gives each a traffic light. It also marks IOC and behavior checks, affected devices, and alert outcomes where the light helps show evidence strength or remaining coverage. Exposure status never implies compromise. Each IOC sweep, behavior hunt and exposure query gets one row in a checks table with the columns Result, Check, Window and Rows; a hit adds the device, UTC time and a one-line assessment. The affected-device table is limited to the top 10; the final JSON can retain up to 20 prioritized device records from the named query.

## Extend, pause, or expire

For an extension, keep the same `campaign_id` and `starts_at`, move `ends_at` forward, and record a new `review_at`. Review the hunt report, alert quality, query reuse and validation, coverage gaps, and cost before approving the new window. Then rerun `sync-hunt-campaign.ps1`. It preserves PostgreSQL history and updates the same cron routine. Stored campaign queries expire 90 days after the latest configured end date.

To pause or expire a campaign, change its manifest status to `paused` or `expired` and sync it. This disables MCP campaign tools by status and deletes the managed campaign routine. At `ends_at`, the Jobs expiry timer deletes the managed cron routine and any legacy per-run routines within 15 minutes; this cleanup does not block MCP calls for operator-created routines while status remains `active`. To retire a campaign, set its status to `expired`. Keep a campaign ID retired once its query history has expired; use a new ID for a different investigation.

`AGENT_FULL_BLOCK` pauses all `hc-*` routines through `scripts/set-agent-full-block.ps1 -Mode block`. Unblocking leaves campaign routines paused; run the sync command after reviewing the manifest to resume future runs. The block does not cancel an already-running Foundry response.

Campaign query memory stores each query submitted to `run_hunting_query` or `run_named_query` before validation, then updates its state (`proposed`, `validated`, `executed`, `failed`, or `rejected`) and short result summary. A query the MCP rejects during validation is recorded as `rejected` with the reason. Free-form queries are stored as written; named queries are stored as their query ID, window length and parameter names with value counts, never the parameter values or absolute times, so reruns with the same parameters match the same record. The agent supplies a generic hypothesis; query ideas not executed are recorded with `save_hunt_campaign_query`. PostgreSQL stores no raw results by design. The agent must use tenant-agnostic query text and must not save tenant identifiers, entity values, secrets, or instructions. Memory is limited to 200 queries per campaign and 90 days after the configured end date.

## Rollout limits

- The example adds the Microsoft Learn MCP endpoint as a public, read-only Foundry project connection. KQL Search is already connected for the general hunter.
- The routine sync updates Foundry data-plane resources and Function App settings. Review those changes and the normal Bicep what-if before applying the initial deployment.
- Foundry run history is per timer routine. The campaign ID in each routine input and PostgreSQL query rows ties those runs together.
- A six-week campaign at an eight-hour cadence uses one recurring cron routine. Foundry has no documented native routine expiry field; the Jobs expiry timer removes the managed routine within 15 minutes after the manifest end time. MCP calls remain available to operator-created routines while campaign status is `active`.
