targetScope = 'resourceGroup'

// Microsoft Entra ID authentication only: no password login, no secrets in Key Vault.
// The Entra admin below is a person (or group) for operations and role setup; the Function's managed
// identity is created as a non-admin database role by deploy-shared-state.ps1 (needs an Entra SQL session).

@description('Azure region for PostgreSQL Flexible Server.')
param location string
@description('PostgreSQL server resource name.')
param serverName string
@description('Availability zone for the server (empty = let Azure choose). Pinning helps when a region reports RegionalAllocationFailed.')
param availabilityZone string = ''
@description('Compute SKU. Burstable capacity can vary by region; deployment scripts try configured fallback regions.')
param skuName string = 'Standard_B2s'
@allowed(['Burstable', 'GeneralPurpose', 'MemoryOptimized'])
param skuTier string = 'Burstable'
@description('Object ID of the Microsoft Entra principal that becomes PostgreSQL Entra administrator (the operator).')
param entraAdminObjectId string
@description('Display name / UPN of the Entra administrator; this is the PostgreSQL login name.')
param entraAdminPrincipalName string
@allowed(['User', 'Group', 'ServicePrincipal'])
param entraAdminPrincipalType string = 'User'

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: serverName
  location: location
  sku: { name: skuName, tier: skuTier }
  properties: {
    version: '18'
    availabilityZone: empty(availabilityZone) ? null : availabilityZone
    authConfig: {
      activeDirectoryAuth: 'Enabled'
      passwordAuth: 'Disabled'
      tenantId: tenant().tenantId
    }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: { publicNetworkAccess: 'Enabled' }
    storage: { storageSizeGB: 32, autoGrow: 'Enabled', iops: 120, tier: 'P4', type: 'Premium_LRS' }
    dataEncryption: { type: 'SystemManaged' }
  }
}

resource entraAdmin 'Microsoft.DBforPostgreSQL/flexibleServers/administrators@2024-08-01' = {
  parent: postgres
  name: entraAdminObjectId
  properties: {
    principalType: entraAdminPrincipalType
    principalName: entraAdminPrincipalName
    tenantId: tenant().tenantId
  }
}

// Public endpoint limited to Azure services (the Function apps); Entra-only auth is the gate. No operator address stays
// on the server: deploy steps that connect from the operator's machine open a temporary rule (PostgresFirewall.ps1).
// 'Azure services' includes other customers' Azure addresses. Production: private endpoint + publicNetworkAccess 'Disabled'.
resource allowAzureServices 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2024-08-01' = {
  parent: postgres
  name: 'AllowAllAzureServicesAndResourcesWithinAzureIps'
  properties: { startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0' }
  dependsOn: [ entraAdmin ]
}

resource database 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: postgres
  name: 'defender_mcp'
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
  dependsOn: [ entraAdmin ]
}

output serverName string = postgres.name
output fqdn string = postgres.properties.fullyQualifiedDomainName
output databaseName string = database.name
