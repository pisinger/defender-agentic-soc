# Operator permissions

Scripts use the current `az login`; mailbox setup also requires an Exchange Online session. Activate administrative roles through PIM for the operation. Review broad deployment grants before use; they are not runtime permissions.

## Roles by operation

| Script / operation | Azure RBAC and scope | Entra / Exchange |
|---|---|---|
| `scripts/deploy.ps1` | Contributor + Role Based Access Control Administrator on the resource group; Owner is a broader alternative | Default directory lookup rights; operator becomes PostgreSQL Entra administrator |
| `scripts/deploy.ps1 -AgentOnly` | Foundry User on project; Website Contributor on Function Apps whose settings change; Key Vault Secrets User on vault; Reader on configured run workflow | No administrative Entra role |
| `scripts/set-agent-full-block.ps1` | Website Contributor on both Function Apps | None |
| `infra/deploy-shared-state.ps1` | Same resource-group deployment rights; also invokes agent publishing | PostgreSQL Entra administrator for database setup |
| `scripts/deploy-logicapp.ps1` | Logic App Contributor on resource group; role-assignment rights on resource group, Foundry project, and Sentinel workspace | Directory lookup rights |
| `scripts/permissions.ps1` | Only for RBAC repair: role-assignment rights on project and optional Sentinel workspace | Privileged Role Administrator for Graph app-role grants |
| `scripts/reporting-mailbox-access.ps1` | None | Exchange Administrator or Exchange Organization Management |
| `scripts/teardown.ps1` | Resource-group delete rights; subscription-scoped purge rights; role-removal rights on external workspace | Agent ID Administrator + Cloud Application Administrator; Exchange administration for `-IncludeExchange` |

“Role-assignment rights” means Role Based Access Control Administrator or User Access Administrator at the named scope; Owner also includes them. Contributor alone cannot grant roles. Prefer narrowly scoped, conditioned role-assignment grants over Owner. If agent-only deployment also recreates Logic Apps after project/agent changes, the Logic App deployment rights apply too.

## Deployment prerequisites

- **Subscription:** resource-group creation needs `Microsoft.Resources/subscriptions/resourceGroups/write`. Pre-create the group to avoid subscription-wide Contributor. Registering resource providers also requires subscription rights.
- **Providers:** `Microsoft.Web`, `Microsoft.CognitiveServices`, `Microsoft.KeyVault`, `Microsoft.Storage`, `Microsoft.Insights`, `Microsoft.OperationalInsights`, `Microsoft.ManagedIdentity`, `Microsoft.DBforPostgreSQL`.
- **Data plane:** publishing requires Foundry User; reading the MCP key requires Key Vault Secrets User. Full deployment assigns these to the signed-in user; service-principal operators need separate grants. RBAC propagation can delay access.
- **Database:** the operator's PostgreSQL Entra administrator access creates the Function database roles and schema. Local `python3` and network access to the server are required.
- **Capacity:** model quota and PostgreSQL region/SKU availability are prerequisites, not roles. Review checked-in model settings and local deployment configuration.

Deployment assigns storage roles (Storage Blob Data Owner, Storage Queue Data Contributor, Storage Table Data Contributor), Foundry User, Key Vault Secrets User, and agent-scoped Foundry Agent Consumer where required. Restrict any RBAC assignment condition to the actual roles and scopes used by the selected deployment; do not assume one fixed role count covers every optional feature.

## Runtime identities and grants

`scripts/permissions.ps1` reconciles Graph application roles separately from infrastructure deployment. The current default includes tenant-wide write roles; server-side gates narrow tool behavior but do not narrow those underlying grants. Review before running.

| Identity | Permission | Purpose |
|---|---|---|
| MCP Function | `ThreatHunting.Read.All`, `SecurityIncident.Read.All` | Hunting and incident evidence |
| MCP Function | `ThreatIntelligence.Read.All`, `SecurityAnalyzedMessage.Read.All`, `ThreatSubmission.Read.All` | Reputation, analyzed mail, submissions |
| MCP Function | `SecurityIncident.ReadWrite.All` | Guarded comments, tags, escalation |
| MCP Function | `SecurityAlert.Create.All` | Guarded hunt alerts |
| MCP Function | Microsoft Sentinel Reader on workspace, only when `SENTINEL_HUNT_FALLBACK_ENABLED=true` | Eligible Logs Query fallback after Graph throttling |
| MCP Function | `CaseManagement.ReadWrite.All` | Beta case lookup, recommendation-task creation and full-report attachments; assigned by default |
| Jobs Function | `SecurityIncident.Read.All`, `ThreatHunting.Read.All` | Dispatch reads and scheduled telemetry refreshes |
| Jobs Function | `SecurityAlert.Create.All` only when `INGESTION_ALERTS_ENABLED=true` | Ingestion-silence alerts |
| Jobs Function | Foundry User on project | Scheduled and queued agent invocation |
| Jobs Function | Microsoft Sentinel Reader on workspace, when `SENTINEL_WORKSPACE_RESOURCE_ID` is set | Sentinel table inventory (`Usage`), schema cache (Logs `/metadata`), and daily ingestion anomaly history in PostgreSQL |
| Logic App `-run` | Foundry User on project | Invoke agents |
| Logic App `-apply` | `SecurityIncident.ReadWrite.All` | Validated incident write-back |
| Logic App `-sentinel` | Microsoft Sentinel Reader on workspace | Incident trigger; no workspace write actions |
| Orchestrator agent | Foundry Agent Consumer on each target agent | A2A specialist calls |

MCP and Jobs use separate managed identities for Entra-only PostgreSQL. Host Storage uses a separate user-assigned identity. `CASE_TASK_WRITE_ENABLED=true` and orchestrator scenario policy are still required for case-task writes; tasks never execute response actions. The dispatcher does not write Defender incidents. When the fallback gate is enabled, `scripts/permissions.ps1` also assigns Microsoft Sentinel Reader to the MCP identity; the role is read-only and scoped to the configured workspace.

The workspace is optional for deployment, but configure it and the Jobs Sentinel Reader grant whenever a Sentinel workspace exists. Defender tables are discovered through Graph Advanced Hunting without it. Without workspace access, Jobs cannot refresh Sentinel-only table inventory (for example `SigninLogs`, `AuditLogs`, custom `_CL` tables), Sentinel schemas, or Sentinel ingestion anomaly history; previously cached data may remain visible. A missing grant logs an HTTP 403 warning and the jobs continue. See [Microsoft Sentinel roles and permissions](https://learn.microsoft.com/azure/sentinel/roles).

Privileged Role Administrator is the least-privileged supported built-in directory role for granting Microsoft Graph app roles; Application Administrator and Cloud Application Administrator are insufficient for those grants. See [Graph app-role assignment permissions](https://learn.microsoft.com/graph/api/serviceprincipal-post-approleassignedto#permissions). CLI token consent and directory lookup access depend on tenant policy; verify authorization rather than assuming a login grants every required scope.

## Optional Logic Apps and mailbox

Logic App deployment creates four Consumption workflows and, unless `-NoSentinel`, a Sentinel connection and playbook assignments. The Azure Security Insights service principal receives Microsoft Sentinel Automation Contributor on the resource group. The `-manual` workflow has no identity; `-run` invokes agents and `-apply` writes through its own identity. Use `-ProposeOnly` until write permissions and behavior are verified. The checked-in apply workflow flags approval-required changes; it does not wait for human approval.

Analysts need Microsoft Sentinel Responder on the workspace and Microsoft Sentinel Playbook Operator on the `-sentinel` workflow to run the playbook manually. Keep Playbook Operator narrowly scoped: it includes callback-URL access. See [playbook permissions](https://learn.microsoft.com/azure/sentinel/automation/automate-responses-with-playbooks#prerequisites).

Workspace assignments may cross subscriptions within the same tenant; grant the operator assignment/removal rights at that workspace scope. Missing grants can leave deployed workflows unusable, so verify role assignments separately from deployment success.

Mailbox setup grants Exchange `Application Mail.Read` scoped to the reporting mailbox. Do not add tenant-wide Graph `Mail.Read` or `Mail.ReadBasic.All`, which defeats that boundary. The operator needs Exchange delegation rights for application roles; see [Exchange application RBAC requirements](https://learn.microsoft.com/exchange/permissions-exo/application-rbac#requirements). Setup supports interactive and device-code sign-in.

## Teardown

Teardown is destructive and requires human confirmation.

| Operation | Required scope / permission |
|---|---|
| Delete resource group | Contributor or Owner on resource group |
| Remove external workspace assignment | Role-assignment removal rights on workspace |
| Purge Key Vault | `Microsoft.KeyVault/locations/deletedVaults/purge/action` at subscription scope; e.g. Key Vault Contributor |
| Purge Foundry account | `Microsoft.CognitiveServices/locations/resourceGroups/deletedAccounts/delete` at subscription scope; e.g. Cognitive Services Contributor |
| Delete agent identities / blueprint principals | Agent ID Administrator |
| Delete blueprint applications | Cloud Application Administrator or Application Administrator |
| `-PurgeEntra` | Same directory roles; permanent deletion |
| `-IncludeExchange` | Exchange Administrator / Organization Management |

Resource-group rights do not cover subscription-scoped purge operations. Failed purges leave soft-deleted resources subject to service retention and name-reuse restrictions. See [agent identity deletion](https://learn.microsoft.com/entra/agent-id/howto-delete-agent-identity) and [Key Vault soft delete](https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview).

Deployment options and commands: [deployment guide](docs/deployment.md). Defender licensing and telemetry requirements: [tools and agents](docs/tools-and-agents.md).
