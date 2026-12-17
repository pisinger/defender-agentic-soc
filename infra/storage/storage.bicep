targetScope = 'resourceGroup'

param location string
@description('Storage account name (3-24 lowercase letters and digits).')
param storageName string
@description('User-assigned identity the Function host uses for Storage data-plane access.')
param storageIdentityName string
@description('Dedicated identity for writing Markdown run archives; attach only to the MCP Function App.')
param archiveStorageIdentityName string
param deploymentContainerName string = 'app-package'

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    publicNetworkAccess: 'Enabled'
  }
  resource blobServices 'blobServices' = {
    name: 'default'
    properties: { deleteRetentionPolicy: { allowPermanentDelete: false, enabled: false } }
    resource deploymentContainer 'containers' = {
      name: deploymentContainerName
      properties: { publicAccess: 'None', defaultEncryptionScope: '$account-encryption-key', denyEncryptionScopeOverride: false }
    }
    resource dispatcherContainer 'containers' = {
      name: 'app-package-dispatcher'
      properties: { publicAccess: 'None', defaultEncryptionScope: '$account-encryption-key', denyEncryptionScopeOverride: false }
    }
    resource agentRunsContainer 'containers' = {
      name: 'agent-runs'
      properties: { publicAccess: 'None', defaultEncryptionScope: '$account-encryption-key', denyEncryptionScopeOverride: false }
    }
  }
  resource tableServices 'tableServices' = {
    name: 'default'
    resource dispatcherState 'tables' = {
      name: 'dispatcherstate'
    }
  }
}

// The queue service is created with every StorageV2 account. Treat it as existing and manage only
// its queues: updating queue-service properties can fail with InvalidXmlDocument when Azure returns
// the legacy Storage Analytics logging object, even when the template omits logging properties.
resource queueServices 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}

// Incident dispatcher: work queue (the runtime adds incident-dispatch-poison) and its state table
// (watermark, per-incident hashes, daily counters).
resource dispatchQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueServices
  name: 'incident-dispatch'
}

// Jobs app: refresh requests from MCP tools (footprint, ingestion, entity alerts)
resource refreshQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueServices
  name: 'refresh-requests'
}

resource huntFollowupsQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueServices
  name: 'hunt-followups'
}

// Archive data is sensitive investigation output; expire it automatically after 90 days.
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

// Keep host storage authentication on a dedicated user-assigned identity so the
// Function app never receives the storage account key in its settings.
resource storageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: storageIdentityName
  location: location
}

resource archiveStorageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: archiveStorageIdentityName
  location: location
}

// Existing shared host identity retains its account-level Storage Blob Data Contributor grant
// for Function package and host storage. Keep the stable assignment name across redeploys.
resource storageBlobOwner 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, storageIdentity.id, 'storage-blob-data-owner')
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
    principalId: storageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Shared Function host storage access, excluding the agent-runs archive container.'
    conditionVersion: '2.0'
    condition: '(!(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action\'})) AND ((!(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/read\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/write\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/delete\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete\'}) AND !(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/move/action\'})) OR (@Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringNotEquals \'agent-runs\'))'
  }
}

// Explicit container-scoped writer assignment documents the archive boundary. The existing
// account-level role above is retained for Function host/package storage compatibility.
resource agentRunsBlobWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage::blobServices::agentRunsContainer.id, archiveStorageIdentity.id, 'agent-runs-blob-contributor')
  scope: storage::blobServices::agentRunsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
    principalId: archiveStorageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource storageQueueContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, storageIdentity.id, 'storage-queue-data-contributor')
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
    principalId: storageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource storageTableContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, storageIdentity.id, 'storage-table-data-contributor')
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')
    principalId: storageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output storageAccountName string = storage.name
output blobEndpoint string = storage.properties.primaryEndpoints.blob
output storageIdentityResourceId string = storageIdentity.id
output storageIdentityName string = storageIdentity.name
output storageIdentityClientId string = storageIdentity.properties.clientId
output archiveStorageIdentityResourceId string = archiveStorageIdentity.id
output archiveStorageIdentityClientId string = archiveStorageIdentity.properties.clientId
// Module outputs complete only after the role assignments and container exist, so consumers wait for them.
output deploymentContainerName string = storage::blobServices::deploymentContainer.name
output agentRunsContainerName string = storage::blobServices::agentRunsContainer.name
output dispatcherContainerName string = storage::blobServices::dispatcherContainer.name
output dispatchQueueName string = dispatchQueue.name
output refreshQueueName string = refreshQueue.name
output huntFollowupsQueueName string = huntFollowupsQueue.name
output dispatcherTableName string = storage::tableServices::dispatcherState.name
