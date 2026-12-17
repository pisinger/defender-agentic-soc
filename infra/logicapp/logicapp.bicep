// Consumption Logic Apps that run one triage agent for one incident and write the validated proposal back to the
// Defender XDR incident. Four workflows, called with the built-in nested-workflow action ("type": "Workflow"):
//   <name>-manual    HTTP Request trigger (incidentId, numeric Defender ID)          -> run, then apply
//   <name>-sentinel  Microsoft Sentinel incident trigger, run manually as a playbook -> run, then apply
//   <name>-run       nested only: start the agent, poll, retry once, extract and parse the JSON proposal
//   <name>-apply     nested only: HITL gate and Graph $batch write-back (applyIncidentUpdates)
// Identities: run gets Foundry User on the project (here); apply gets Graph SecurityIncident.ReadWrite.All
// (scripts/permissions.ps1, via LOGIC_APP_NAME = the apply workflow); sentinel gets Microsoft Sentinel Reader on
// the workspace (scripts/deploy-logicapp.ps1). The manual workflow has no identity: it only calls the other two.
// https://learn.microsoft.com/azure/logic-apps/logic-apps-http-endpoint#call-other-workflows
targetScope = 'resourceGroup'

param location string = resourceGroup().location
@description('Base name; the workflows are <name>-manual, -sentinel, -run and -apply.')
param logicAppName string
param foundryName string
param projectName string = 'defender-agentic-soc'
@description('Default agent the run workflow starts; a manual run can pick another deployed agent with the optional agent input.')
param agentName string = 'ps-incident-orchestrator'
@description('Agents a caller may select (every deployed agent; filled by scripts/deploy-logicapp.ps1 from agents/*/agent.json).')
param allowedAgents array = [agentName]
@description('Also post the proposal comment from the apply workflow. Off by default: with MCP incident write-back on, the agent writes its own (delta) comment.')
param writeProposalComment bool = false
@description('Write the validated proposal to the incident (false = propose only).')
param applyIncidentUpdates bool = true
@description('Deploy the Microsoft Sentinel playbook workflow and its azuresentinel API connection.')
param deploySentinelPlaybook bool = true

var azureAiUserRoleId = '53ca6127-db72-4b80-b1b0-d745d6d5456d'
var manualName = '${logicAppName}-manual'
var sentinelName = '${logicAppName}-sentinel'
var runName = '${logicAppName}-run'
var applyName = '${logicAppName}-apply'
var sentinelConnectionName = 'azuresentinel-${sentinelName}'
var sentinelApiId = subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')

// Parts 3 and 4 still have a Request trigger, and Consumption still issues a SAS callback URL for it. An empty
// allowedCallerIpAddresses list is the "Only other Logic Apps" setting: only parent workflows that use the built-in
// nested-workflow action can call the trigger; a direct call with the SAS URL (or an HTTP action) gets 401.
// Callers with Azure RBAC rights can still use the ARM "Workflow Triggers - Run" operation (audited).
// https://learn.microsoft.com/azure/logic-apps/set-up-security-permissions#access-for-inbound-calls-to-request-based-triggers
var nestedOnlyAccessControl = {
  triggers: {
    allowedCallerIpAddresses: []
  }
}

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: foundryName
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' existing = {
  parent: foundry
  name: projectName
}

// Part 3: calls Foundry with its managed identity (audience https://ai.azure.com).
resource runWorkflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: runName
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    state: 'Enabled'
    accessControl: nestedOnlyAccessControl
    definition: loadJsonContent('workflow-run.json')
    parameters: {
      projectEndpoint: { value: 'https://${foundryName}.services.ai.azure.com/api/projects/${projectName}' }
      agentName: { value: agentName }
      allowedAgents: { value: union(allowedAgents, [agentName]) }
    }
  }
}

// Part 4: writes to Graph with its managed identity (audience https://graph.microsoft.com).
resource applyWorkflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: applyName
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    state: 'Enabled'
    accessControl: nestedOnlyAccessControl
    definition: loadJsonContent('workflow-apply.json')
    parameters: {
      applyUpdates: { value: applyIncidentUpdates }
      writeComment: { value: writeProposalComment }
    }
  }
}

// The nested-workflow action needs the child's literal resource ID; Logic Apps checks the trigger when it saves
// the parent, so the children are deployed first (implicit dependency through .id).
var entryDefinitionText = replace(replace(loadTextContent('workflow-manual.json'), '__RUN_WORKFLOW_ID__', runWorkflow.id), '__APPLY_WORKFLOW_ID__', applyWorkflow.id)
var sentinelDefinitionText = replace(replace(loadTextContent('workflow-sentinel.json'), '__RUN_WORKFLOW_ID__', runWorkflow.id), '__APPLY_WORKFLOW_ID__', applyWorkflow.id)

// Part 1: same input contract as the former single workflow (header, query or body incidentId).
resource manualWorkflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: manualName
  location: location
  properties: {
    state: 'Enabled'
    definition: json(entryDefinitionText)
  }
}

// API connection for the Sentinel incident trigger, authenticated with the workflow's managed identity
// (parameterValueType Alternative, no stored credential).
// https://learn.microsoft.com/azure/sentinel/automation/authenticate-playbooks-to-sentinel#authenticate-with-a-managed-identity
resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = if (deploySentinelPlaybook) {
  name: sentinelConnectionName
  location: location
  #disable-next-line BCP187
  kind: 'V1'
  properties: {
    displayName: sentinelConnectionName
    #disable-next-line BCP037
    parameterValueType: 'Alternative'
    customParameterValues: {}
    api: {
      id: sentinelApiId
    }
  }
}

// Part 2: playbook with the Microsoft Sentinel incident trigger. An analyst runs it manually on an incident;
// there is no automation rule. Needs Microsoft Sentinel Reader on the workspace (trigger only, no Sentinel
// actions) and Microsoft Sentinel Automation Contributor for Azure Security Insights on this resource group,
// both assigned by scripts/deploy-logicapp.ps1.
resource sentinelWorkflow 'Microsoft.Logic/workflows@2019-05-01' = if (deploySentinelPlaybook) {
  name: sentinelName
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    state: 'Enabled'
    definition: json(sentinelDefinitionText)
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: sentinelConnection.id
            connectionName: sentinelConnectionName
            id: sentinelApiId
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
        }
      }
    }
  }
}

resource agentInvoker 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, runWorkflow.id, azureAiUserRoleId)
  scope: project
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', azureAiUserRoleId)
    principalId: runWorkflow.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// logicAppName = the apply workflow: scripts/permissions.ps1 assigns the Graph write role to LOGIC_APP_NAME.
output logicAppName string = applyWorkflow.name
output applyWorkflowName string = applyWorkflow.name
output applyPrincipalId string = applyWorkflow.identity.principalId
output runWorkflowName string = runWorkflow.name
output runPrincipalId string = runWorkflow.identity.principalId
output manualWorkflowName string = manualWorkflow.name
output sentinelWorkflowName string = deploySentinelPlaybook ? sentinelWorkflow.name : ''
output sentinelPrincipalId string = deploySentinelPlaybook ? sentinelWorkflow!.identity.principalId : ''
