targetScope = 'resourceGroup'

@description('Globally unique, lowercase 3-24 character Foundry resource name (also the custom subdomain).')
param foundryName string
param location string
param defaultProjectName string = 'defender-agentic-soc'

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: foundryName
  location: location
  identity: { type: 'SystemAssigned' }
  kind: 'AIServices'
  sku: { name: 'S0' }
  properties: {
    customSubDomainName: foundryName
    disableLocalAuth: true
    allowProjectManagement: true
    defaultProject: defaultProjectName
    publicNetworkAccess: 'Enabled'
  }
}

output foundryName string = foundry.name
output foundryId string = foundry.id
output endpoint string = foundry.properties.endpoint
