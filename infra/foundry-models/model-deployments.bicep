targetScope = 'resourceGroup'

param foundryName string
param modelVersion string = '2026-07-09'
param lunaCapacity int = 900
param gpt6LunaCapacity int = 1250
param gpt6LunaVersion string = '2026-09-22'
param deployGpt6Luna bool = false
param terraCapacity int = 635
param embeddingCapacity int = 2000
param gpt61SolCapacity int = 2000
param gpt61SolVersion string = '2026-09-29'
param gpt61TerraCapacity int = 2000
param gpt61TerraVersion string = '2026-10-26'

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: foundryName
}

resource luna 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-5.6-luna'
  sku: { name: 'GlobalStandard', capacity: lunaCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-5.6-luna', version: modelVersion }
    raiPolicyName: 'ps-custom-guardrails'
    versionUpgradeOption: 'NoAutoUpgrade'
  }
}

resource gpt6Luna 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = if (deployGpt6Luna) {
  parent: foundry
  name: 'gpt-6-luna'
  sku: { name: 'GlobalStandard', capacity: gpt6LunaCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-6-luna', version: gpt6LunaVersion }
    raiPolicyName: 'ps-custom-guardrails'
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
  dependsOn: [ luna ]
}

resource terra 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-5.6-terra'
  sku: { name: 'GlobalStandard', capacity: terraCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-5.6-terra', version: modelVersion }
    raiPolicyName: 'ps-custom-guardrails'
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
  dependsOn: deployGpt6Luna ? [ gpt6Luna ] : [ luna ]
}

resource embedding 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'text-embedding-3-small'
  sku: { name: 'GlobalStandard', capacity: embeddingCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'text-embedding-3-small', version: '1' }
    raiPolicyName: 'ps-custom-guardrails'
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
  dependsOn: [ terra ]
}

resource gpt61Sol 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-6.1-sol'
  sku: { name: 'GlobalStandard', capacity: gpt61SolCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-6.1-sol', version: gpt61SolVersion }
    raiPolicyName: 'ps-custom-guardrails'
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
  dependsOn: [ embedding ]
}

resource gpt61Terra 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-6.1-terra'
  sku: { name: 'GlobalStandard', capacity: gpt61TerraCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-6.1-terra', version: gpt61TerraVersion }
    raiPolicyName: 'Microsoft.DefaultV2'
    versionUpgradeOption: 'OnceNewDefaultVersionAvailable'
  }
  dependsOn: [ gpt61Sol ]
}

output lunaDeploymentName string = deployGpt6Luna ? gpt6Luna.name : luna.name
