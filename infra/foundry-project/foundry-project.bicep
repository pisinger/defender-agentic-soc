targetScope = 'resourceGroup'

@description('Existing Foundry (AIServices) account that hosts the project.')
param foundryName string
param location string
param projectName string = 'defender-agentic-soc'
param projectDisplayName string = 'Defender Agents'
param projectDescription string = 'Agents for Defender investigations (phishing triage and more).'
@description('Name of the project connection that holds the MCP API key.')
param mcpConnectionName string = 'defender-api-mcp'
@description('Azure Functions MCP extension endpoint (Streamable HTTP).')
param mcpEndpoint string
@description('MCP key sent as x-functions-key. Supply securely; never commit it.')
@secure()
param mcpApiKey string
@description('Extra MCP servers from agent.json extra_mcp (public, read-only): [{ name, target }]. RemoteTool connections without auth.')
param extraMcpConnections array = []
@description('A2A connections from the orchestrators\' a2a_agents: [{ name, target }]. RemoteA2A with the calling agent\'s own identity (AgenticIdentityToken, audience https://ai.azure.com). Target = <project endpoint>/agents/<agent>/endpoint/protocols/a2a, so they can exist before the agents.')
param a2aConnections array = []
@description('Optional: Defender MCP through the AI gateway. Empty target or key = no gateway connection.')
param gatewayMcpConnectionName string = 'defender-api-mcp-gw'
param gatewayMcpTarget string = ''
@description('Gateway api-key (from Key Vault secret mcp-gateway-api-key). Supply securely; never commit it.')
@secure()
param gatewayMcpApiKey string = ''
@description('Application Insights connection string used for Foundry agent traces.')
param appInsightsConnectionString string
@description('Application Insights resource ID that stores Foundry agent traces.')
param appInsightsResourceId string
@description('Application Insights project connection name. Reuses an existing AppInsights connection when supplied.')
param appInsightsConnectionName string = 'application-insights'
param appInsightsRoleAlreadyAssigned bool = false

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: foundryName
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' existing = {
  name: split(appInsightsResourceId, '/')[8]
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundry
  name: projectName
  location: location
  // The live Foundry project exposes this property although the current Bicep type omits it.
  #disable-next-line BCP187
  kind: 'AIServices'
  identity: { type: 'SystemAssigned' }
  properties: {
    displayName: projectDisplayName
    description: projectDescription
  }
}

// Connect Foundry server-side agent tracing to the shared Application Insights resource.
// The project managed identity authenticates ingestion; no instrumentation key is exposed as a credential.
resource appInsightsConnection 'Microsoft.CognitiveServices/accounts/projects/connections@2025-06-01' = {
  parent: project
  name: appInsightsConnectionName
  properties: {
    category: 'AppInsights'
    #disable-next-line BCP036
    authType: 'ProjectManagedIdentity'
    target: appInsightsResourceId
    isSharedToAll: false
    peRequirement: 'NotRequired'
    peStatus: 'NotApplicable'
    useWorkspaceManagedIdentity: false
    metadata: {
      ApiType: 'Azure'
      ApplicationInsightsConnectionString: appInsightsConnectionString
      ResourceId: appInsightsResourceId
      purpose: 'foundry-agent-tracing'
    }
  }
}

resource appInsightsMetricsPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!appInsightsRoleAlreadyAssigned) {
  name: guid(appInsightsResourceId, project.id, 'monitoring-metrics-publisher')
  scope: appInsights
  properties: {
    principalId: project.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}

// MCP tool connection (category RemoteTool, so the Foundry portal lists it under Tools) with custom-keys auth:
// Foundry sends the key as x-functions-key (the MCP extension's system key, set to the same value by
// scripts/deploy.ps1). The key never leaves secure parameters.
// DEMO ONLY. Production: Entra ID instead of a key - Function built-in auth (Entra app registration,
// Application ID URI as audience), webhookAuthorizationLevel=Anonymous, only the project MI allowed, and an
// MCP connection with project managed identity auth (audience = Application ID URI). See README.
resource mcpConnection 'Microsoft.CognitiveServices/accounts/projects/connections@2025-06-01' = {
  parent: project
  name: mcpConnectionName
  properties: {
    category: 'RemoteTool'
    authType: 'CustomKeys'
    target: mcpEndpoint
    isSharedToAll: false
    peRequirement: 'NotRequired'
    peStatus: 'NotApplicable'
    useWorkspaceManagedIdentity: false
    credentials: { keys: { 'x-functions-key': mcpApiKey } }
    metadata: { purpose: 'defender-api-mcp' }
  }
}

// Extra MCP servers (anonymous). Only for public, read-only servers; anything with auth gets its own connection type.
resource extraMcpConnection 'Microsoft.CognitiveServices/accounts/projects/connections@2025-06-01' = [for c in extraMcpConnections: {
  parent: project
  name: c.name
  properties: {
    category: 'RemoteTool'
    authType: 'None'
    target: c.target
    isSharedToAll: false
    peRequirement: 'NotRequired'
    peStatus: 'NotApplicable'
    useWorkspaceManagedIdentity: false
    metadata: { purpose: 'extra-mcp' }
  }
}]

// Orchestrator -> specialist. Agent card, A2A protocol and the Foundry Agent Consumer role need the agents, so
// scripts/deploy.ps1 sets those after publishing; the connections themselves only need the target URL.
// API version as in the Foundry A2A docs (connections REST, 2025-04-01-preview). Bicep's type library does not know
// authType AgenticIdentityToken yet (BCP036 on every version); ARM accepts it, the live connections use it.
resource a2aConnection 'Microsoft.CognitiveServices/accounts/projects/connections@2025-04-01-preview' = [for c in a2aConnections: {
  parent: project
  name: c.name
  properties: {
    category: 'RemoteA2A'
    #disable-next-line BCP036
    authType: 'AgenticIdentityToken'
    target: c.target
    audience: 'https://ai.azure.com'
    isSharedToAll: false
    group: 'AzureAI'
    isDefault: false
    peRequirement: 'NotRequired'
    peStatus: 'NotApplicable'
    useWorkspaceManagedIdentity: false
    metadata: { purpose: 'a2a-orchestration' }
  }
}]

// The same Defender MCP through the AI gateway (gateway tool server), key in the api-key header.
resource gatewayMcpConnection 'Microsoft.CognitiveServices/accounts/projects/connections@2025-06-01' = if (!empty(gatewayMcpTarget) && !empty(gatewayMcpApiKey)) {
  parent: project
  name: gatewayMcpConnectionName
  properties: {
    category: 'RemoteTool'
    authType: 'CustomKeys'
    target: gatewayMcpTarget
    isSharedToAll: false
    credentials: { keys: { 'api-key': gatewayMcpApiKey } }
    metadata: { purpose: 'defender-api-mcp via AI gateway' }
  }
}

output projectResourceId string = project.id
output projectName string = project.name
output projectPrincipalId string = project.identity.principalId
output projectEndpoint string = 'https://${foundryName}.services.ai.azure.com/api/projects/${project.name}'
output mcpConnectionName string = mcpConnection.name
