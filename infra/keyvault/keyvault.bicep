targetScope = 'resourceGroup'

param location string
param vaultName string
@description('MCP key, stored as secret mcp-api-key (operator copy). Supply securely; never commit it.')
@secure()
param mcpApiKey string
@description('Principal that gets Key Vault Secrets User on the vault (the Function managed identity).')
param readerPrincipalId string
@description('Seed for the role assignment name; keep it the Function App name so existing assignments are reused.')
param readerRoleSeed string

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    publicNetworkAccess: 'Enabled'
  }
}

resource apiKeySecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'mcp-api-key'
  properties: { value: mcpApiKey }
}

resource secretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, readerRoleSeed, 'function-keyvault-secrets-user')
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: readerPrincipalId
    principalType: 'ServicePrincipal'
  }
}

output vaultName string = vault.name
output vaultId string = vault.id
