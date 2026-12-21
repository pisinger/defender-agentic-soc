targetScope = 'resourceGroup'

// Incident dispatcher: a separate Function App (own system identity) that fetches Defender incidents on a timer,
// queues new or changed ones, and runs the incident orchestrator for each. It never serves MCP tools; the MCP app
// never invokes agents. One codebase per role, one identity per role.
param location string
param appName string
param planResourceId string
param storageAccountName string
param storageBlobEndpoint string
param storageIdentityResourceId string
param storageIdentityClientId string
param appInsightsConnectionString string
param appInsightsResourceId string
param foundryName string
param projectName string
param projectEndpoint string
@allowed(['agentframework', 'copilot'])
param agentHarness string = 'agentframework'
param orchestratorAgentName string = 'ps-incident-orchestrator'
param queueName string = 'incident-dispatch'
param stateTableName string = 'dispatcherstate'
@allowed(['off', 'dryrun', 'on'])
@description('off = nothing; dryrun = fetch, hash and log what would be queued; on = queue and run the orchestrator.')
param dispatcherMode string = 'dryrun'
@description('Emergency switch: stop automatic agent starts and resumes in this Jobs Function.')
param agentFullBlock bool = false
@description('AI comments per incident per 24 hours; must match the MCP setting.')
@minValue(1)
@maxValue(20)
param incidentMaxAiComments int = 5
@description('First run only: how far back to fetch incidents (days). Larger backlogs are a deliberate choice.')
@minValue(1)
@maxValue(30)
param initialLookbackDays int = 3
@allowed(['informational', 'low', 'medium', 'high'])
param minSeverity string = 'low'
@minValue(1)
@maxValue(50)
@description('Minutes an incident (or one of its alerts) must be unchanged before it is queued, so Defender correlation and the Defender triage agent finish first.')
param settleMinutes int = 5
@description('Re-runs of an already investigated incident wait until it has not changed for this many minutes (alert bursts become one run and one delta comment).')
param debounceMinutes int = 15

param maxPerCycle int = 10
@description('Maximum incident orchestrator starts per UTC day. Use a positive integer or unlimited.')
@minLength(1)
param maxRunsPerDay string = '99'
param huntCampaignsJson string = '{}'
@description('Parallel orchestrator runs = maximum instances (one queue message per instance). Supported cap is 3 to keep model and hunting throughput bounded.')
@minValue(1)
@maxValue(3)
param parallelRuns int = 3
@description('Jobs role: PostgreSQL (shared memory) and the MCP role it acts as (SET ROLE), so both apps use one schema owner.')
param postgresHost string
param postgresDatabase string
param mcpRoleName string
param tenantScope string
param graphApiBase string = 'https://graph.microsoft.com/beta'
@description('Optional Sentinel workspace customer ID: the daily footprint job reads its Usage table.')
param sentinelWorkspaceId string = ''
param huntAlertsEnabled bool = true
@description('Optional: the footprint job raises HUNT - Ingestion silent alerts (needs SecurityAlert.Create.All on this identity).')
param ingestionAlertsEnabled bool = false
param closedIncidentsLookbackDays int = 30
param skipAssigned bool = false
@description('Include informational-severity incidents in the dispatcher queue. Off by default.')
param includeInformational bool = false

resource dispatcher 'Microsoft.Web/sites@2024-04-01' = {
  name: appName
  location: location
  tags: { 'hidden-link: /app-insights-resource-id': appInsightsResourceId }
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned, UserAssigned'
    userAssignedIdentities: { '${storageIdentityResourceId}': {} }
  }
  properties: {
    serverFarmId: planResourceId
    httpsOnly: true
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storageBlobEndpoint}app-package-dispatcher'
          authentication: { type: 'UserAssignedIdentity', userAssignedIdentityResourceId: storageIdentityResourceId }
        }
      }
      // One queue message per instance; this app is capped at three instances to preserve PostgreSQL connection headroom.
      scaleAndConcurrency: {
        maximumInstanceCount: parallelRuns
        instanceMemoryMB: 2048
      }
      runtime: { name: 'python', version: '3.12' }
    }
    siteConfig: {
      http20Enabled: false
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storageAccountName }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'AzureWebJobsStorage__clientId', value: storageIdentityClientId }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsightsConnectionString }
        { name: 'STORAGE_ACCOUNT_NAME', value: storageAccountName }
        { name: 'STORAGE_IDENTITY_CLIENT_ID', value: storageIdentityClientId }
        { name: 'DISPATCH_QUEUE', value: queueName }
        { name: 'STATE_TABLE', value: stateTableName }
        { name: 'FOUNDRY_PROJECT_ENDPOINT', value: projectEndpoint }
        { name: 'AGENT_HARNESS', value: agentHarness }
        { name: 'ORCHESTRATOR_AGENT', value: orchestratorAgentName }
        { name: 'DISPATCHER_MODE', value: dispatcherMode }
        { name: 'AGENT_FULL_BLOCK', value: string(agentFullBlock) }
        { name: 'INCIDENT_MAX_AI_COMMENTS', value: string(incidentMaxAiComments) }
        { name: 'DISPATCHER_INITIAL_LOOKBACK_DAYS', value: string(initialLookbackDays) }
        { name: 'DISPATCHER_MIN_SEVERITY', value: minSeverity }
        { name: 'DISPATCHER_INCLUDE_INFORMATIONAL', value: string(includeInformational) }
        { name: 'DISPATCHER_SETTLE_MINUTES', value: string(settleMinutes) }
        { name: 'DISPATCHER_DEBOUNCE_MINUTES', value: string(debounceMinutes) }
        { name: 'DISPATCHER_MAX_PER_CYCLE', value: string(maxPerCycle) }
        { name: 'DISPATCHER_MAX_RUNS_PER_DAY', value: maxRunsPerDay }
        { name: 'MCP_HUNT_CAMPAIGNS', value: huntCampaignsJson }
        { name: 'DISPATCHER_SKIP_ASSIGNED', value: string(skipAssigned) }
        { name: 'APP_ROLE', value: 'jobs' }
        { name: 'REFRESH_QUEUE', value: 'refresh-requests' }
        { name: 'GRAPH_API_BASE', value: graphApiBase }
        { name: 'MCP_TENANT_SCOPE', value: tenantScope }
        { name: 'POSTGRES_HOST', value: postgresHost }
        { name: 'POSTGRES_USER', value: appName }
        { name: 'POSTGRES_SET_ROLE', value: mcpRoleName }
        { name: 'POSTGRES_DATABASE', value: postgresDatabase }
        { name: 'POSTGRES_SCHEMA', value: 'mcp' }
        { name: 'POSTGRES_POOL_MAX', value: '1' }
        { name: 'POSTGRES_POOL_TIMEOUT_SECONDS', value: '10' }
        { name: 'SENTINEL_WORKSPACE_ID', value: sentinelWorkspaceId }
        { name: 'HUNT_ALERTS_ENABLED', value: string(huntAlertsEnabled) }
        { name: 'HUNT_FOLLOWUPS_ENABLED', value: 'true' }
        { name: 'HUNT_FOLLOWUPS_MAX_RUNS_PER_DAY', value: '4' }
        { name: 'INGESTION_ALERTS_ENABLED', value: string(ingestionAlertsEnabled) }
        { name: 'CLOSED_INCIDENTS_LOOKBACK_DAYS', value: string(closedIncidentsLookbackDays) }
      ]
    }
  }
}

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: foundryName
  resource project 'projects' existing = {
    name: projectName
  }
}

// Foundry User on the project: start the orchestrator through the Responses API.
resource foundryUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(foundry::project.id, appName, 'dispatcher-foundry-user')
  scope: foundry::project
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '53ca6127-db72-4b80-b1b0-d745d6d5456d')
    principalId: dispatcher.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

output appName string = dispatcher.name
output principalId string = dispatcher.identity.principalId
