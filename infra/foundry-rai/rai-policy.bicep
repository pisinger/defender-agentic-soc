targetScope = 'resourceGroup'

@description('Name of the Foundry account that owns the account-level RAI policy.')
param foundryName string

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: foundryName
}

// Account-level guardrail policy. Agents reference this policy directly in rai_config;
// it is separate from model deployments because Copilot harness egress is enforced at agent scope.
resource customGuardrails 'Microsoft.CognitiveServices/accounts/raiPolicies@2026-07-15-preview' = {
  parent: foundry
  name: 'ps-custom-guardrails'
  properties: {
    basePolicyName: 'Microsoft.DefaultV2'
    format: 'ContentFilters'
    mode: 'Default'
    contentFilters: [
      { name: 'Hate', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'Hate', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Sexual', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'Sexual', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Selfharm', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'Selfharm', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Violence', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'Violence', severityThreshold: 'Medium', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Jailbreak', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'Protected Material Text', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Protected Material Code', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'Indirect Attack', enabled: true, blocking: false, source: 'Prompt', action: 'NONE' }
      { name: 'Indirect Attack', enabled: true, blocking: false, source: 'PostToolCall', action: 'NONE' }
      { name: 'Indirect Attack Spotlighting', enabled: false, blocking: false, source: 'Prompt', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'Prompt', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'Completion', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'PostRun', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'PostToolCall', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'PreRun', action: 'NONE' }
      { name: 'DefenderForAI', enabled: true, blocking: true, source: 'PreToolCall', action: 'NONE' }
    ]
    egressPolicy: {
      defaultAction: 'Deny'
      mode: 'Enforced'
      rules: [
        {
          name: 'pisinger-tngx-voice-com-1'
          ruleType: 'Fqdn'
          match: { host: 'pisinger.tngx-voice.com' }
          action: { actionType: 'Allow' }
        }
      ]
    }
  }
}

output raiPolicyId string = customGuardrails.id
