# Deploys the Consumption Logic Apps that run the triage agent for one incident and write the proposal back.
# Four workflows (infra/logicapp/), parts 1 and 2 call 3 and 4 with the built-in nested-workflow action:
#   ps-logic-defender-<suffix>-manual    HTTP Request trigger (incidentId)
#   ps-logic-defender-<suffix>-sentinel  Microsoft Sentinel incident trigger, run manually as a playbook
#   ps-logic-defender-<suffix>-run       nested only: agent run, poll, retry, parse proposal
#   ps-logic-defender-<suffix>-apply     nested only: HITL gate and Graph write-back
#   ./scripts/deploy-logicapp.ps1          names from deployment.env (run ./scripts/deploy.ps1 first)
#   ./scripts/deploy-logicapp.ps1 -Yes     skip the confirmation prompt
#   ./scripts/deploy-logicapp.ps1 -AgentName <name>   default agent of the run workflow (default: AGENT_NAME in deployment.env, else ps-incident-orchestrator)
#   ./scripts/deploy-logicapp.ps1 -WriteComment  also post the proposal comment from the apply workflow (off: with MCP write-back the agent comments itself)
#   ./scripts/deploy-logicapp.ps1 -ProposeOnly   parse and gate the proposal, but do not write to the incident
#   ./scripts/deploy-logicapp.ps1 -NoSentinel    skip the Sentinel playbook workflow, its connection and its roles
#   ./scripts/deploy-logicapp.ps1 -ValidateOnly  validate + what-if only, no changes, no role assignments
# scripts/deploy.ps1 calls this automatically when the agent or project name changes and LOGIC_APP_RUN_NAME is set.
# New agent versions need no redeploy: the run workflow calls the agent's current version.
# Test: Logic App <name>-manual > Overview > Run with payload > Headers: incidentId = 12345 (or Queries, or body
# {"incidentId": "12345"}); read the 'Result' action output. Optional agent selection: header/query/body 'agent' =
# any deployed agent (for example ps-phishing-triage); unknown names are refused. Sentinel: Incidents > incident > Run playbook.
# Write-back (default): one Graph $batch call updates the Defender XDR incident (status per gate, classification,
# determination, severity, tags, resolvingComment); with -WriteComment it also adds the proposal comment with the agent footer. Needs Graph
# SecurityIncident.ReadWrite.All on the apply workflow identity (LOGIC_APP_NAME): ./scripts/permissions.ps1.
# Sentinel playbook roles (Azure RBAC, assigned here, need Owner / User Access Administrator / RBAC Administrator):
#   Microsoft Sentinel Automation Contributor -> Azure Security Insights on this resource group (Sentinel runs the playbook)
#   Microsoft Sentinel Reader                 -> sentinel workflow identity on SENTINEL_WORKSPACE_RESOURCE_ID
param(
    [switch]$Yes,
    [string]$AgentName,
    [string]$ProjectName,
    # Only propose: do not write status, classification, tags or comments to the incident.
    [switch]$ProposeOnly,
    # Do not deploy the Sentinel playbook workflow (part 2), its API connection or its role assignments.
    [switch]$NoSentinel,
    # Validate and preview (what-if) the template only; no changes and no role assignments.
    [switch]$ValidateOnly,
    # Also post the proposal comment from the apply workflow (default off: the agent writes its own comment through the MCP).
    [switch]$WriteComment
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

$envFile = Join-Path $repoRoot 'deployment.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw 'deployment.env not found - run ./scripts/deploy.ps1 first.' }
$cfg = @{}
foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -match '^\s*([A-Z_]+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}

$subscriptionId = $cfg['AZURE_SUBSCRIPTION_ID']
$resourceGroup  = $cfg['AZURE_RESOURCE_GROUP']
$foundryName    = $cfg['FOUNDRY_NAME']
$projectName    = if ($ProjectName) { $ProjectName } elseif ($cfg['FOUNDRY_PROJECT_NAME']) { $cfg['FOUNDRY_PROJECT_NAME'] } else { 'defender-agentic-soc' }
$agentName      = if ($AgentName) { $AgentName } elseif ($cfg['AGENT_NAME']) { $cfg['AGENT_NAME'] } else { 'ps-incident-orchestrator' }
$workspaceId    = [string]$cfg['SENTINEL_WORKSPACE_RESOURCE_ID']
# Same suffix as the Foundry account (fdydefender<suffix>), so names stay paired. The workflows add -manual,
# -sentinel, -run and -apply; the base name alone was the former single workflow.
$baseName       = "ps-logic-defender-$($foundryName -replace '^fdydefender', '')"
$applyUpdates   = if ($ProposeOnly) { 'false' } else { 'true' }
$deploySentinel = if ($NoSentinel) { 'false' } else { 'true' }
$rgScope        = "/subscriptions/$subscriptionId/resourceGroups/$resourceGroup"
$commentValue   = if ($WriteComment) { 'true' } else { 'false' }
# Agents a manual run may select: every deployable agent folder (agents/<purpose>/agent.json, not _shared/_template).
$allowedAgents  = @(Get-ChildItem -Directory (Join-Path $repoRoot 'agents') | Where-Object { $_.Name -notlike '_*' -and (Test-Path (Join-Path $_.FullName 'agent.json')) } |
    ForEach-Object { (Get-Content -Raw (Join-Path $_.FullName 'agent.json') | ConvertFrom-Json).name } | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' })
if ($allowedAgents -notcontains $agentName) { $allowedAgents += $agentName }

# Built-in role IDs (https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/security)
$automationContributorRoleId = 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'   # Microsoft Sentinel Automation Contributor
$sentinelReaderRoleId        = '8d289c81-5878-46d4-8554-54e1e3d8b5cb'   # Microsoft Sentinel Reader
# First-party app "Azure Security Insights": the service account Microsoft Sentinel uses to run playbooks.
$securityInsightsAppId       = '98785600-1bb7-4fb9-b9fa-19afe2c8a360'

if ($workspaceId -and $workspaceId -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') {
    throw 'SENTINEL_WORKSPACE_RESOURCE_ID must be a Log Analytics workspace resource ID.'
}

az account set --subscription $subscriptionId --only-show-errors
if ($LASTEXITCODE -ne 0) { throw "az account set failed for subscription $subscriptionId." }

Write-Host 'Logic App deployment' -ForegroundColor Magenta
Write-Host "  Subscription    $subscriptionId"
Write-Host "  Resource group  $resourceGroup"
Write-Host "  Workflows       $baseName-manual (HTTP trigger), $baseName-run, $baseName-apply (nested only)$(if (-not $NoSentinel) { ", $baseName-sentinel (Sentinel playbook)" })"
Write-Host "  Invokes agent   $agentName (default)  in  $foundryName/$projectName; manual runs may pick: $($allowedAgents -join ', ')"
Write-Host "  Roles           Foundry User on the project for the run workflow identity (Bicep)"
if (-not $NoSentinel) {
    Write-Host "                  Microsoft Sentinel Automation Contributor on the resource group for Azure Security Insights"
    Write-Host "                  Microsoft Sentinel Reader on $(if ($workspaceId) { $workspaceId.Split('/')[-1] } else { '<SENTINEL_WORKSPACE_RESOURCE_ID not set: skipped>' }) for the sentinel workflow identity"
}
Write-Host "  Incident write  $(if ($ProposeOnly) { 'off (-ProposeOnly): proposal only' } else { 'on via Graph $batch (apply workflow; needs SecurityIncident.ReadWrite.All: ./scripts/permissions.ps1)' })"
if ($ValidateOnly) { Write-Host '  Mode            validate + what-if only (no changes)' -ForegroundColor Yellow }
if (-not $Yes) {
    $answer = Read-Host 'Continue? [y/N]'
    if ($answer -notmatch '^(y|yes)$') { Write-Host 'Cancelled.'; return }
}

$templateFile = Join-Path $repoRoot 'infra/logicapp/logicapp.bicep'
$parameters = @(
    "logicAppName=$baseName", "foundryName=$foundryName", "projectName=$projectName", "agentName=$agentName",
    "applyIncidentUpdates=$applyUpdates", "deploySentinelPlaybook=$deploySentinel", "writeProposalComment=$commentValue",
    "allowedAgents=$(ConvertTo-Json -Compress -InputObject @($allowedAgents))"
)

if ($ValidateOnly) {
    az deployment group validate --resource-group $resourceGroup --template-file $templateFile --parameters @parameters --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Logic App template validation failed.' }
    az deployment group what-if --resource-group $resourceGroup --template-file $templateFile --parameters @parameters --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Logic App what-if failed.' }
    Write-Host 'Validation and what-if done; nothing was changed.' -ForegroundColor Green
    return
}

$outputsJson = az deployment group create `
    --resource-group $resourceGroup `
    --name "logicapp-$(Get-Date -Format yyyyMMddHHmmss)" `
    --template-file $templateFile `
    --parameters @parameters `
    --query properties.outputs --output json --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Logic App deployment failed.' }
$outputs = ($outputsJson -join "`n") | ConvertFrom-Json

# Idempotent Azure RBAC assignment; a missing right is a warning, not a failed deployment.
function Grant-Role([string]$PrincipalId, [string]$RoleId, [string]$Scope, [string]$Label) {
    $existing = az role assignment list --assignee $PrincipalId --role $RoleId --scope $Scope --query '[0].id' --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and $existing) { Write-Host "  [=] $Label  already assigned" -ForegroundColor DarkGray; return }
    az role assignment create --assignee-object-id $PrincipalId --assignee-principal-type ServicePrincipal `
        --role $RoleId --scope $Scope --output none --only-show-errors
    if ($LASTEXITCODE -eq 0) { Write-Host "  [+] $Label  assigned" -ForegroundColor Green }
    else { Write-Warning "$Label not assigned: needs Owner, User Access Administrator or Role Based Access Control Administrator on $Scope." }
}

if (-not $NoSentinel) {
    Write-Host ''
    Write-Host 'Sentinel playbook permissions' -ForegroundColor Magenta
    # Microsoft Sentinel runs incident-trigger playbooks (manually or from automation rules) with its own service
    # account, which needs this role on the playbook's resource group. The role is used for nothing else.
    # https://learn.microsoft.com/azure/sentinel/automation/automate-responses-with-playbooks#prerequisites
    $asiObjectId = az ad sp show --id $securityInsightsAppId --query id --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and $asiObjectId) {
        Grant-Role $asiObjectId $automationContributorRoleId $rgScope "Microsoft Sentinel Automation Contributor (Azure Security Insights) on $resourceGroup"
    } else {
        Write-Warning "Azure Security Insights service principal not found (appId $securityInsightsAppId). Grant it from Sentinel > Settings > Playbook permissions for resource group $resourceGroup."
    }
    # Least privilege: the playbook only receives the incident through its trigger and calls no Sentinel actions
    # (the agent reads the incident through the MCP, the apply workflow writes through Graph). Microsoft Sentinel
    # Reader covers triggers and read actions; Responder would add incident write rights that are not needed.
    # https://learn.microsoft.com/azure/sentinel/automation/authenticate-playbooks-to-sentinel#permissions-required
    if ($workspaceId -and $outputs.sentinelPrincipalId.value) {
        Grant-Role $outputs.sentinelPrincipalId.value $sentinelReaderRoleId $workspaceId "Microsoft Sentinel Reader ($($outputs.sentinelWorkflowName.value)) on $($workspaceId.Split('/')[-1])"
    } else {
        Write-Warning 'SENTINEL_WORKSPACE_RESOURCE_ID is not set: assign Microsoft Sentinel Reader on the Sentinel workspace to the sentinel workflow identity yourself.'
    }
}

# The former single workflow (base name) is not removed automatically: it keeps its identity and Graph role
# until it is deleted.
$legacy = az resource show --resource-group $resourceGroup --name $baseName --resource-type Microsoft.Logic/workflows --query id --output tsv --only-show-errors 2>$null
if ($LASTEXITCODE -eq 0 -and $legacy) {
    Write-Warning "The former single workflow '$baseName' still exists and keeps its Graph write role. After testing the new workflows, delete it: az resource delete --ids $legacy"
}

$keep = '^(LOGIC_APP_NAME|LOGIC_APP_RUN_NAME|LOGIC_APP_MANUAL_NAME|LOGIC_APP_SENTINEL_NAME|SENTINEL_WORKSPACE_ID)='
$lines = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -notmatch $keep }) +
    "LOGIC_APP_NAME=$($outputs.applyWorkflowName.value)" +
    "LOGIC_APP_RUN_NAME=$($outputs.runWorkflowName.value)" +
    "LOGIC_APP_MANUAL_NAME=$($outputs.manualWorkflowName.value)"
if ($outputs.sentinelWorkflowName.value) { $lines += "LOGIC_APP_SENTINEL_NAME=$($outputs.sentinelWorkflowName.value)" }
Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8

Write-Host ''
Write-Host "Logic App workflows deployed (base name '$baseName')." -ForegroundColor Green
Write-Host "Test: Azure portal > Logic App $($outputs.manualWorkflowName.value) > Overview > Run with payload > Headers: incidentId = 12345" -ForegroundColor Yellow
if (-not $NoSentinel) { Write-Host "Sentinel: open an incident > Run playbook > $($outputs.sentinelWorkflowName.value). Analysts need Microsoft Sentinel Playbook Operator on that workflow (see PERMISSIONS.md)." -ForegroundColor Yellow }
Write-Host 'Role assignments can take a few minutes to apply; a 401/403 on Start_agent_run right after deploy is expected.' -ForegroundColor Yellow
if (-not $ProposeOnly) { Write-Host "Incident write-back needs Graph SecurityIncident.ReadWrite.All on the apply workflow identity ($($outputs.applyWorkflowName.value)): run ./scripts/permissions.ps1 as Privileged Role Administrator." -ForegroundColor Yellow }
