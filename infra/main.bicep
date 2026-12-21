targetScope = 'resourceGroup'

@description('Azure region for Foundry and the MCP Function App.')
param location string = 'swedencentral'
@description('Globally unique, lowercase 3-24 character Foundry resource name.')
param foundryName string
@description('Globally unique Function App name (lowercase, 2-60 characters).')
param functionAppName string
@description('Name of the Foundry project.')
param projectName string = 'defender-agentic-soc'
@description('Hash of the deployed MCP/jobs source files, recorded with failure diagnostics.')
param mcpBuildId string = ''
@description('Name for the Foundry Application Insights project connection; scripts/deploy.ps1 reuses an existing AppInsights connection name when present.')
param appInsightsConnectionName string = 'application-insights'
@description('Skip the Foundry project metrics publisher role assignment when it already exists for the project identity.')
param appInsightsRoleAlreadyAssigned bool = false
@description('GlobalStandard capacity units for gpt-5.6-luna (1000 = 1M TPM).')
@minValue(1)
param modelCapacity int = 900
@description('GlobalStandard capacity units for gpt-6-luna (1000 = 1M TPM).')
@minValue(1)
param gpt6LunaCapacity int = 1250
@description('Version used by gpt-6-luna.')
param gpt6LunaVersion string = '2026-09-22'
@description('Deploy gpt-6-luna when existing or available GlobalStandard quota supports it.')
param deployGpt6Luna bool = false
@description('GlobalStandard capacity units for gpt-5.6-terra, matching the current Foundry deployment.')
@minValue(1)
param terraModelCapacity int = 635
@description('GlobalStandard capacity units for text-embedding-3-small, matching the current Foundry deployment.')
@minValue(1)
param embeddingModelCapacity int = 2000
@description('GlobalStandard capacity units and model version for gpt-6.1-sol.')
@minValue(1)
param gpt61SolCapacity int = 2007
param gpt61SolVersion string = '2026-09-29'
@description('GlobalStandard capacity units and model version for gpt-6.1-terra.')
@minValue(1)
param gpt61TerraCapacity int = 2007
param gpt61TerraVersion string = '2026-10-26'
@description('Version used by the current gpt-5.6 deployments.')
param modelVersion string = '2026-07-09'
@description('Deploy the configured Foundry models. Set false to provision the rest of the stack and select a supported model manually later.')
param deployModels bool = true
@description('MCP key: stored in Key Vault (operator copy) and the Foundry connection; scripts/deploy.ps1 sets it as the Function mcp_extension system key. Supply securely; never commit it.')
@minLength(43)
@maxLength(256)
@secure()
param mcpApiKey string
@description('PostgreSQL server name. Empty = pg-defender-<suffix>. scripts/deploy.ps1 passes POSTGRES_SERVER_NAME from deployment.env.')
param postgresServerName string = ''
@description('PostgreSQL region. Can differ from location: Burstable had no capacity in swedencentral on 2026-11-26 (infra/deploy-shared-state.ps1 tries fallback regions).')
param postgresLocation string = location
@description('PostgreSQL Burstable SKU.')
param postgresSkuName string = 'Standard_B2s'
@description('Object ID of the PostgreSQL Microsoft Entra administrator (the operator). Auth is Entra ID only.')
param postgresEntraAdminObjectId string
@description('Login name (UPN or group name) of the PostgreSQL Entra administrator.')
param postgresEntraAdminName string
@allowed(['User', 'Group', 'ServicePrincipal'])
param postgresEntraAdminType string = 'User'
@description('Optional dedicated Defender user-reported-message mailbox UPN. Leave blank to keep reporting-mailbox retrieval disabled.')
param reportingMailboxUpn string = ''
@description('Allow add_incident_comment / add_incident_tags (non-disruptive incident write-back; agents also need incident_write).')
param incidentWriteEnabled bool = true
@description('Global switch for orchestrator-created Defender incident case tasks. Requires Graph CaseManagement.ReadWrite.All and case_task_write policy.')
param caseTaskWriteEnabled bool = false
@description('Incident comments per orchestrator run: 1 = one comment within the Defender limit; 2-5 = split into up to that many parts.')
@minValue(1)
@maxValue(5)
param incidentCommentMaxParts int = 1
@description('AI comments per incident per 24 hours across all agents; MCP and Jobs both enforce it.')
@minValue(1)
@maxValue(20)
param incidentMaxAiComments int = 5
@description('With case writes enabled, attach the run report to the incident case.')
param incidentReportAttachment bool = true
@description('Extra base tag when the orchestrator writes.')
param incidentTagOrchestrated string = 'ps-ai-orchestrator'
@description('Optional Sentinel (Log Analytics) workspace customer ID: the daily footprint refresh reads its Usage table (tables with data, custom _CL tables). Empty = skipped.')
param sentinelWorkspaceId string = ''
@description('Allow run_hunting_query to fall back to the Sentinel workspace after a Graph Advanced Hunting 429, only for a safe single Sentinel-only query.')
param sentinelHuntFallbackEnabled bool = false
@description('Optional: the jobs app raises HUNT - Ingestion silent alerts for silent security tables.')
param ingestionAlertsEnabled bool = false
@description('Allow the create_hunt_alert MCP tool (only agents whose scenario policy sets create_alerts).')
param huntAlertsEnabled bool = true
@description('Extra MCP servers from agent.json extra_mcp: [{ name, target }] (scripts/deploy.ps1 builds the list).')
param extraMcpConnections array = []
@description('A2A connections from the orchestrators\' a2a_agents: [{ name, target }] (scripts/deploy.ps1 builds the list).')
param a2aConnections array = []
@description('Optional AI gateway URL for the Defender MCP (deployment.env GATEWAY_MCP_URL).')
param gatewayMcpTarget string = ''
@description('Gateway api-key (Key Vault secret mcp-gateway-api-key). Supply securely; never commit it.')
@secure()
param gatewayMcpApiKey string = ''
@description('Incident dispatcher mode: off, dryrun (fetch, hash, log only) or on (queue and run the orchestrator).')
@allowed(['off', 'dryrun', 'on'])
param dispatcherMode string = 'dryrun'
@allowed(['agentframework', 'copilot'])
@description('Agent runtime used by the dispatcher for starts, polling and follow-ups.')
param agentHarness string = 'agentframework'
@description('Emergency switch: blocks all MCP tool calls and all automatic agent starts/resumes from the Jobs Function.')
param agentFullBlock bool = false
@description('Incident dispatcher: initial lookback in days for the first fetch (default 3; larger backlogs are opt-in).')
@minValue(1)
@maxValue(30)
param dispatcherInitialLookbackDays int = 3
@description('Daily incident orchestrator start limit. Use a positive integer or unlimited.')
param dispatcherMaxRunsPerDay string = '150'
@description('Active temporary hunter campaign metadata consumed by the Jobs routine-expiry timer.')
param huntCampaignsJson string = '{}'
@description('Parallel orchestrator runs of the incident dispatcher (maximum instances).')
@minValue(1)
@maxValue(3)
param dispatcherParallelRuns int = 3
@description('Skip incidents assigned to a person. False lets the orchestrator investigate assigned incidents too.')
param dispatcherSkipAssigned bool = false
@description('Include informational-severity incidents in the dispatcher queue. Off by default.')
param dispatcherIncludeInformational bool = false
@description('Name of the project connection that holds the MCP API key.')
param mcpConnectionName string = 'defender-api-mcp'

var suffix = uniqueString(subscription().id, resourceGroup().id, foundryName)
var storageName = take('stdefender${suffix}', 24)
var vaultName = take('kv-defender-${suffix}', 24)
var appInsightsName = 'appi-defender-${suffix}'
var planName = 'plan-flex-defender-${suffix}'
var dispatcherPlanName = 'plan-flex-defender-disp-${suffix}'
var dispatcherAppName = 'func-defender-dispatch-${uniqueString(subscription().id, resourceGroup().id, foundryName)}'

// Composition only: every resource lives in a module under infra/<area>/. Module order:
// foundry account -> model deployments -> standalone RAI policy -> project + MCP connection;
// storage, monitoring, plan, postgres -> function -> key vault (role for the Function identity).

module foundry 'foundry/foundry-account.bicep' = {
  name: 'foundry-account'
  params: {
    foundryName: foundryName
    location: location
    defaultProjectName: projectName
  }
}

module modelDeployments 'foundry-models/model-deployments.bicep' = if (deployModels) {
  name: 'foundry-model-deployments'
  params: {
    foundryName: foundry.outputs.foundryName
    modelVersion: modelVersion
    lunaCapacity: modelCapacity
    gpt6LunaCapacity: gpt6LunaCapacity
    gpt6LunaVersion: gpt6LunaVersion
    deployGpt6Luna: deployGpt6Luna
    terraCapacity: terraModelCapacity
    embeddingCapacity: embeddingModelCapacity
    gpt61SolCapacity: gpt61SolCapacity
    gpt61SolVersion: gpt61SolVersion
    gpt61TerraCapacity: gpt61TerraCapacity
    gpt61TerraVersion: gpt61TerraVersion
  }
}

module foundryRaiPolicy 'foundry-rai/rai-policy.bicep' = {
  name: 'foundry-rai-policy'
  params: {
    foundryName: foundry.outputs.foundryName
  }
  // Keep account-level policy writes serialized after model deployment writes.
  dependsOn: deployModels ? [ modelDeployments ] : []
}

module storage 'storage/storage.bicep' = {
  name: 'function-storage'
  params: {
    location: location
    storageName: storageName
    storageIdentityName: 'id-defender-storage-${suffix}'
    archiveStorageIdentityName: 'id-defender-agent-archive-${suffix}'
  }
}

module monitoring 'monitoring/app-insights.bicep' = {
  name: 'monitoring'
  params: {
    location: location
    appInsightsName: appInsightsName
  }
}

module functionMcpPlan 'function-mcp/plan.bicep' = {
  name: 'function-plan'
  params: {
    location: location
    planName: planName
  }
}

module postgres 'postgres/postgres.bicep' = {
  name: 'postgres-shared-state'
  params: {
    location: postgresLocation
    serverName: empty(postgresServerName) ? take('pg-defender-${suffix}', 63) : postgresServerName
    skuName: postgresSkuName
    skuTier: 'Burstable'
    entraAdminObjectId: postgresEntraAdminObjectId
    entraAdminPrincipalName: postgresEntraAdminName
    entraAdminPrincipalType: postgresEntraAdminType
  }
}

// Storage outputs make this wait for the whole storage module (role assignments + deployment container).
module functionMcp 'function-mcp/function-app.bicep' = {
  name: 'defender-mcp-function-app'
  params: {
    location: location
    functionAppName: functionAppName
    planResourceId: functionMcpPlan.outputs.planId
    storageAccountName: storage.outputs.storageAccountName
    storageBlobEndpoint: storage.outputs.blobEndpoint
    storageIdentityResourceId: storage.outputs.storageIdentityResourceId
    storageIdentityClientId: storage.outputs.storageIdentityClientId
    archiveStorageIdentityResourceId: storage.outputs.archiveStorageIdentityResourceId
    archiveStorageIdentityClientId: storage.outputs.archiveStorageIdentityClientId
    appInsightsConnectionString: monitoring.outputs.connectionString
    appInsightsAppId: monitoring.outputs.appId
    appInsightsResourceId: monitoring.outputs.resourceId
    mcpBuildId: mcpBuildId
    reportingMailboxUpn: reportingMailboxUpn
    tenantScope: tenant().tenantId
    postgresHost: postgres.outputs.fqdn
    postgresDatabase: postgres.outputs.databaseName
    huntAlertsEnabled: huntAlertsEnabled
    incidentWriteEnabled: incidentWriteEnabled
    caseTaskWriteEnabled: caseTaskWriteEnabled
    incidentCommentMaxParts: incidentCommentMaxParts
    incidentMaxAiComments: incidentMaxAiComments
    incidentReportAttachment: incidentReportAttachment
    sentinelWorkspaceId: sentinelWorkspaceId
    sentinelHuntFallbackEnabled: sentinelHuntFallbackEnabled
    agentFullBlock: agentFullBlock
    incidentTagOrchestrated: incidentTagOrchestrated
  }
}

module appInsightsHealthReader 'monitoring/app-insights-reader.bicep' = {
  name: 'agent-health-app-insights-reader'
  params: {
    appInsightsName: monitoring.outputs.appInsightsName
    principalId: functionMcp.outputs.principalId
  }
}


// Azure Functions MCP extension endpoint (Streamable HTTP); auth = mcp_extension system key.
var mcpEndpoint = 'https://${functionMcp.outputs.defaultHostName}/runtime/webhooks/mcp'

module keyVault 'keyvault/keyvault.bicep' = {
  name: 'key-vault'
  params: {
    location: location
    vaultName: vaultName
    mcpApiKey: mcpApiKey
    readerPrincipalId: functionMcp.outputs.principalId
    readerRoleSeed: functionAppName
  }
}

// Foundry project + MCP connection. Runs after the model deployments: the account accepts one change at a time.
module foundryProject 'foundry-project/foundry-project.bicep' = {
  name: 'foundry-project'
  params: {
    foundryName: foundry.outputs.foundryName
    location: location
    projectName: projectName
    mcpConnectionName: mcpConnectionName
    mcpEndpoint: mcpEndpoint
    mcpApiKey: mcpApiKey
    extraMcpConnections: extraMcpConnections
    a2aConnections: a2aConnections
    gatewayMcpTarget: gatewayMcpTarget
    gatewayMcpApiKey: gatewayMcpApiKey
    appInsightsConnectionString: monitoring.outputs.connectionString
    appInsightsResourceId: monitoring.outputs.resourceId
    appInsightsConnectionName: appInsightsConnectionName
    appInsightsRoleAlreadyAssigned: appInsightsRoleAlreadyAssigned
  }
  dependsOn: deployModels ? [ modelDeployments ] : []
}

// Incident dispatcher: own Flex plan (one app per Flex plan), own system identity, same storage (UAI) and App Insights.
module functionDispatcherPlan 'function-mcp/plan.bicep' = {
  name: 'dispatcher-plan'
  params: {
    location: location
    planName: dispatcherPlanName
  }
}

module functionDispatcher 'function-dispatcher/dispatcher-app.bicep' = {
  name: 'incident-dispatcher'
  params: {
    location: location
    appName: take(dispatcherAppName, 60)
    planResourceId: functionDispatcherPlan.outputs.planId
    storageAccountName: storage.outputs.storageAccountName
    storageBlobEndpoint: storage.outputs.blobEndpoint
    storageIdentityResourceId: storage.outputs.storageIdentityResourceId
    storageIdentityClientId: storage.outputs.storageIdentityClientId
    appInsightsConnectionString: monitoring.outputs.connectionString
    appInsightsResourceId: monitoring.outputs.resourceId
    foundryName: foundry.outputs.foundryName
    projectName: foundryProject.outputs.projectName
    projectEndpoint: foundryProject.outputs.projectEndpoint
    dispatcherMode: dispatcherMode
    agentHarness: agentHarness
    agentFullBlock: agentFullBlock
    incidentMaxAiComments: incidentMaxAiComments
    initialLookbackDays: dispatcherInitialLookbackDays
    maxRunsPerDay: dispatcherMaxRunsPerDay
    huntCampaignsJson: huntCampaignsJson
    parallelRuns: dispatcherParallelRuns
    skipAssigned: dispatcherSkipAssigned
    includeInformational: dispatcherIncludeInformational
    postgresHost: postgres.outputs.fqdn
    postgresDatabase: postgres.outputs.databaseName
    mcpRoleName: functionAppName
    tenantScope: tenant().tenantId
    sentinelWorkspaceId: sentinelWorkspaceId
    huntAlertsEnabled: huntAlertsEnabled
    ingestionAlertsEnabled: ingestionAlertsEnabled
  }
}

output foundryEndpoint string = foundry.outputs.endpoint
output foundryProjectResourceId string = foundryProject.outputs.projectResourceId
output modelDeployment string = deployModels ? (deployGpt6Luna ? 'gpt-6-luna' : 'gpt-5.6-luna') : ''
output mcpEndpoint string = mcpEndpoint
output projectEndpoint string = foundryProject.outputs.projectEndpoint
output mcpConnectionName string = foundryProject.outputs.mcpConnectionName
output functionPrincipalId string = functionMcp.outputs.principalId
output keyVaultName string = keyVault.outputs.vaultName
output location string = location
output postgresServerName string = postgres.outputs.serverName
output postgresFqdn string = postgres.outputs.fqdn
output foundryName string = foundry.outputs.foundryName
output projectName string = foundryProject.outputs.projectName
output functionAppName string = functionMcp.outputs.functionAppName
output storageAccountName string = storage.outputs.storageAccountName
output storageIdentityName string = storage.outputs.storageIdentityName
output appInsightsName string = monitoring.outputs.appInsightsName
output planName string = functionMcpPlan.outputs.planName
output dispatcherAppName string = functionDispatcher.outputs.appName
output dispatcherPrincipalId string = functionDispatcher.outputs.principalId
output dispatcherPlanName string = functionDispatcherPlan.outputs.planName
