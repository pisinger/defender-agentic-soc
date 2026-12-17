targetScope = 'resourceGroup'

@description('Existing Storage account that hosts the Function packages and shared queues.')
param storageName string
@description('Existing shared Function host identity. Its account role is conditioned to exclude the archive.')
param storageIdentityName string
@description('Dedicated identity attached only to the MCP Function for Markdown archive writes.')
param archiveStorageIdentityName string
param location string

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: storageName
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}

resource sharedStorageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: storageIdentityName
}

resource archiveStorageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: archiveStorageIdentityName
  location: location
}

resource agentRunsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'agent-runs'
  properties: { publicAccess: 'None' }
}

// Restrict the existing shared account-level role without changing its principal, scope, or role.
// The dedicated archive identity below is the only identity granted access to agent-runs.
resource sharedStorageBlobAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, sharedStorageIdentity.id, 'storage-blob-data-owner')
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
    principalId: sharedStorageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Shared Function host storage access, excluding the agent-runs archive container.'
    conditionVersion: '2.0'
    condition: '(!(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action\'})) AND ((!(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/read\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/write\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/delete\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/move/action\'})) OR (@Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringNotEquals \'agent-runs\'))'
  }
}

resource agentRunsBlobWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(agentRunsContainer.id, archiveStorageIdentity.id, 'agent-runs-blob-contributor')
  scope: agentRunsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
    principalId: archiveStorageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource agentRunsRetention 'Microsoft.Storage/storageAccounts/managementPolicies@2023-01-01' = {
  parent: storage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          enabled: true
          name: 'delete-agent-runs-after-90-days'
          type: 'Lifecycle'
          definition: {
            actions: {
              baseBlob: { delete: { daysAfterModificationGreaterThan: 90 } }
            }
            filters: {
              blobTypes: [ 'blockBlob' ]
              prefixMatch: [ 'agent-runs/' ]
            }
          }
        }
      ]
    }
  }
}

output archiveStorageIdentityResourceId string = archiveStorageIdentity.id
output archiveStorageIdentityClientId string = archiveStorageIdentity.properties.clientId
output agentRunsContainerId string = agentRunsContainer.id
