targetScope = 'resourceGroup'

param location string
param functionAppName string
param planResourceId string
param storageAccountName string
param storageBlobEndpoint string
param storageIdentityResourceId string
param storageIdentityClientId string
@description('Dedicated user-assigned identity for writing Markdown run archives.')
param archiveStorageIdentityResourceId string
param archiveStorageIdentityClientId string
param appInsightsConnectionString string
param appInsightsAppId string = ''
param appInsightsResourceId string
@description('Hash of deployed MCP/jobs source files for failure-ledger correlation.')
param mcpBuildId string = ''
param graphApiBase string = 'https://graph.microsoft.com/beta'
param reportingMailboxUpn string = ''
param tenantScope string
@description('Optional Log Analytics workspace customer ID for Sentinel-only query fallback.')
param sentinelWorkspaceId string = ''
@description('Enable Log Analytics fallback after a Graph hunting 429 for a safe, single Sentinel-only query.')
param sentinelHuntFallbackEnabled bool = false
@description('PostgreSQL FQDN. The Function signs in with its managed identity (Entra token); role = Function App name.')
param postgresHost string
param postgresDatabase string = 'defender_mcp'
@description('Global switch for the create_hunt_alert tool (Graph createAlert). Agents also need create_alerts in their scenario policy.')
param huntAlertsEnabled bool = true
@description('Maximum alerts create_hunt_alert creates per agent run.')
@minValue(1)
@maxValue(10)
param huntAlertsMaxPerRun int = 3
@description('Global switch for add_incident_comment / add_incident_tags. Agents also need incident_write in their scenario policy.')
param incidentWriteEnabled bool = true
@description('Global switch for orchestrator-created Defender incident case tasks. Requires CaseManagement.ReadWrite.All and case_task_write policy.')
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
@description('Emergency switch: deny every MCP tool invocation.')
param agentFullBlock bool = false
@description('Base tag the server adds when the orchestrator writes (customer-specific).')
param incidentTagOrchestrated string = 'ps-ai-orchestrator'

resource function 'Microsoft.Web/sites@2024-04-01' = {
  name: functionAppName
  location: location
  tags: { 'hidden-link: /app-insights-resource-id': appInsightsResourceId }
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned, UserAssigned'
    userAssignedIdentities: {
      '${storageIdentityResourceId}': {}
      '${archiveStorageIdentityResourceId}': {}
    }
  }
  properties: {
    serverFarmId: planResourceId
    httpsOnly: true
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storageBlobEndpoint}app-package'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: storageIdentityResourceId
          }
        }
      }
      // One tool call per instance (Python default, set explicitly): an instance crash affects at most one call
      // and therefore one agent run. 30 instances x POSTGRES_POOL_MAX 1 plus 3 dispatcher instances
      // uses at most 33 of the 414 user connections on PostgreSQL Burstable B2s, leaving ample headroom.
      // Raise these limits only together with the database size.
      scaleAndConcurrency: {
        maximumInstanceCount: 30
        instanceMemoryMB: 2048
        triggers: { http: { perInstanceConcurrency: 1 } }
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
        { name: 'STORAGE_ACCOUNT_NAME', value: storageAccountName }
        { name: 'STORAGE_IDENTITY_CLIENT_ID', value: storageIdentityClientId }
        { name: 'AGENT_ARCHIVE_IDENTITY_CLIENT_ID', value: archiveStorageIdentityClientId }
        { name: 'AGENT_RUNS_CONTAINER', value: 'agent-runs' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsightsConnectionString }
        { name: 'APPLICATIONINSIGHTS_APP_ID', value: appInsightsAppId }
        { name: 'GRAPH_API_BASE', value: graphApiBase }
        { name: 'SENTINEL_WORKSPACE_ID', value: sentinelWorkspaceId }
        { name: 'SENTINEL_HUNT_FALLBACK_ENABLED', value: string(sentinelHuntFallbackEnabled) }
        { name: 'REPORTING_MAILBOX_UPN', value: reportingMailboxUpn }
        { name: 'MCP_TENANT_SCOPE', value: tenantScope }
        { name: 'MCP_BUILD_ID', value: mcpBuildId }
        { name: 'MCP_SERVICE_AUTHOR', value: 'defender-agentic-soc' }
        { name: 'POSTGRES_HOST', value: postgresHost }
        { name: 'POSTGRES_USER', value: functionAppName }
        { name: 'POSTGRES_DATABASE', value: postgresDatabase }
        { name: 'POSTGRES_SCHEMA', value: 'mcp' }
        { name: 'TI_CACHE_TTL_SECONDS', value: '3600' }
        { name: 'POSTGRES_POOL_TIMEOUT_SECONDS', value: '10' }
        { name: 'HUNT_ALERTS_ENABLED', value: string(huntAlertsEnabled) }
        { name: 'HUNT_ALERTS_MAX_PER_RUN', value: string(huntAlertsMaxPerRun) }
        { name: 'INCIDENT_WRITE_ENABLED', value: string(incidentWriteEnabled) }
        { name: 'CASE_TASK_WRITE_ENABLED', value: string(caseTaskWriteEnabled) }
        { name: 'INCIDENT_COMMENT_MAX_PARTS', value: string(incidentCommentMaxParts) }
        { name: 'INCIDENT_MAX_AI_COMMENTS', value: string(incidentMaxAiComments) }
        { name: 'INCIDENT_REPORT_ATTACHMENT', value: string(incidentReportAttachment) }
        { name: 'AGENT_FULL_BLOCK', value: string(agentFullBlock) }
        { name: 'INCIDENT_TAG_ORCHESTRATED', value: incidentTagOrchestrated }
        { name: 'APP_ROLE', value: 'mcp' }
        { name: 'REFRESH_QUEUE', value: 'refresh-requests' }
        { name: 'POSTGRES_POOL_MAX', value: '1' }   // one database connection per Function instance
      ]
    }
  }
}

output principalId string = function.identity.principalId
output defaultHostName string = function.properties.defaultHostName
output functionAppName string = function.name
