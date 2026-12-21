# Deploys (or re-deploys) the whole stack; safe to re-run.
#   ./scripts/deploy.ps1              infra (Bicep) -> Function code -> mcp_extension key -> Foundry User role -> new agent version
#   ./scripts/deploy.ps1 -AgentOnly   only publish agent versions from agents/<purpose>/ (no infra/code, key unchanged)
#   ./scripts/deploy.ps1              runs Bicep only when infra/ or a Bicep input changed (else code-only automatically; -ForceInfra to force)
#   ./scripts/deploy.ps1 -CodeOnly    changed code + runtime app settings + agent versions if the tool list changed; no Bicep (minutes instead of ~15)
#   ./scripts/deploy.ps1 -ForceAgents publish a new version for every agent even if its configuration is unchanged
#   ./scripts/deploy.ps1 -AgentOnly -ValidateAgentModels   read-only check of selected agents' effective model deployments
#   ./scripts/deploy.ps1 -Agent phishing-triage[,other]   limit agent publishing to these agents (folder or agent name; default: all)
#   ./scripts/deploy.ps1 -Yes         skip the confirmation prompt (automation)
#   ./scripts/deploy.ps1 -ValidateOnly -Yes   validate + preview Bicep without applying changes
#   ./scripts/deploy.ps1 -RotateKey   new MCP key (default: reuse the key in Key Vault)  |  -ForceCode: redeploy unchanged code
# Re-runs are idempotent: deterministic names (suffix from subscription + resource group), key reused,
# code only redeployed when MCP/jobs source changed (hash in deployment.env), agent version only on definition changes.
#   ./scripts/deploy.ps1 -ReportingMailbox reports@contoso.com   set the Defender reporting mailbox (asked when not set)
# Names (all optional): AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, FOUNDRY_NAME, FUNCTION_APP_NAME, LOCATION.
#   Order: environment variable > deployment.env (written by every full deploy; no secrets) > current az context
#   (subscription) > generated defaults. The script shows the resolved values and asks before changing anything.
# Optional env: FOUNDRY_DEFAULT_AGENT_MODEL (default: deployment-selected model; per-agent agent.json 'model' overrides it),
#   FOUNDRY_MODEL_VERSION (default 2026-07-09), FOUNDRY_GPT6_LUNA_VERSION / FOUNDRY_GPT6_LUNA_CAPACITY
#   (defaults 2026-09-22 / 1250; selected when the deployment exists or Global Standard quota is sufficient), MCP_API_KEY (default: reuse the key in Key Vault,
#   generated on first deploy; -RotateKey creates a new one), REPORTING_MAILBOX_UPN (unset = keep the app's current value; set to '-' to disable), AGENT_NAME (the Logic App's default agent; default ps-incident-orchestrator)
# Not part of this script: scripts/permissions.ps1 (Graph/Defender app roles) and scripts/reporting-mailbox-access.ps1 (Exchange RBAC).
#
# DEMO AUTH: Foundry calls the MCP endpoint with a shared key (x-functions-key = mcp_extension system key).
# For PRODUCTION use Microsoft Entra ID instead: Function built-in auth (Entra app, Application ID URI as
# audience), key access off (webhookAuthorizationLevel=Anonymous), only the Foundry project MI allowed, and a
# Foundry connection with project-managed-identity auth. See README 'Production: use Entra ID authentication'.
param(
    [switch]$AgentOnly,
    # Deploy only changed code (MCP Function, dispatcher), sync runtime app settings, and publish agent versions that changed;
    # no Bicep or key/role changes (scenario policies are synced as with -AgentOnly). Needs a previous full deployment.
    [switch]$CodeOnly,
    # Run Bicep even when no infrastructure input changed since the last full deploy (default: skip it automatically).
    [switch]$ForceInfra,
    [switch]$Yes,
    # Defender reporting mailbox for list_reported_emails / get_reported_email. Asked interactively when not set.
    [string]$ReportingMailbox,
    # Agents to publish: folder names under agents/ (purpose) or agent names from agent.json. Default: all.
    # Each agents/<purpose>/ holds agent.json + instructions.md; folders starting with '_' are never deployed.
    [string[]]$Agent,
    # Foundry project name; overrides PROJECT_NAME. Existing deployment.env projects stay selected; fresh installs default to defender-agentic-soc.
    [string]$ProjectName,
    # Generate a new MCP key (Key Vault, connection, Function). Default: reuse the existing key.
    [switch]$RotateKey,
    # Redeploy the Function code even if MCP/jobs source is unchanged since the last deployment.
    [switch]$ForceCode,
    # Run Azure template validation and what-if, then exit without applying changes.
    [switch]$ValidateOnly,
    # Publish a new version for every selected agent even if its configuration is unchanged.
    [switch]$ForceAgents,
    # Harness is immutable per Foundry agent: use the manifest override for isolated variants; AGENT_HARNESS remains the shared default.
    # This resets agent version history and sessions; must publish all agents (do not combine with -Agent).
    [switch]$RecreateAgentsForHarnessChange,
    # Read-only Foundry project deployment check; requires -AgentOnly and exits before changing any resource or agent.
    [switch]$ValidateAgentModels
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if ($AgentOnly -and $CodeOnly) { throw 'Use either -AgentOnly or -CodeOnly.' }
if ($CodeOnly -and $ValidateOnly) { throw '-ValidateOnly previews Bicep; -CodeOnly does not run Bicep.' }
if ($ValidateAgentModels -and -not $AgentOnly) { throw '-ValidateAgentModels requires -AgentOnly so it can run as a read-only project check.' }
if ($ValidateAgentModels -and $ValidateOnly) { throw 'Use -ValidateAgentModels or -ValidateOnly, not both.' }

# --- Resolve names: env var > deployment.env > az context > generated default ---------------------------
$envFile = Join-Path $repoRoot 'deployment.env'
$fromFile = @{}
if (Test-Path -LiteralPath $envFile) {
    foreach ($line in Get-Content -LiteralPath $envFile) {
        if ($line -match '^\s*([A-Z_]+)=(.*)$') { $fromFile[$Matches[1]] = $Matches[2].Trim() }
    }
}
$source = @{}
function Resolve-Setting([string]$Name, [scriptblock]$Default, [string]$DefaultSource, [switch]$NotFromFile) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($value)) { $script:source[$Name] = 'environment'; return $value }
    # Infrastructure names are pinned by deployment.env; project and agent names follow the defaults.
    if (-not $NotFromFile -and $fromFile[$Name]) { $script:source[$Name] = 'deployment.env'; return $fromFile[$Name] }
    $script:source[$Name] = $DefaultSource
    return (& $Default)
}

$current = az account show --query "{id:id, name:name, tenant:tenantId, user:user.name}" --output json --only-show-errors | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $current) { throw 'Not logged in to Azure CLI. Run az login first.' }
$subscriptionId = Resolve-Setting 'AZURE_SUBSCRIPTION_ID' { $current.id } 'current az context'
if ($subscriptionId -ne $current.id) {
    az account set --subscription $subscriptionId --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "az account set failed for subscription $subscriptionId." }
}
$sub = az account show --query "{id:id, name:name, tenant:tenantId, user:user.name}" --output json --only-show-errors | ConvertFrom-Json

$resourceGroup   = Resolve-Setting 'AZURE_RESOURCE_GROUP' { 'rg-defender-agentic-soc' } 'default'
# Deterministic suffix for generated names (like Bicep uniqueString): same subscription + resource group
# -> same names, even without deployment.env. Foundry names: lowercase alphanumeric, 3-24 chars.
$hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$subscriptionId/$($resourceGroup.ToLower())"))
$suffix = ([BitConverter]::ToString($hash) -replace '-', '').Substring(0, 6).ToLower()
$location        = Resolve-Setting 'LOCATION' { 'swedencentral' } 'default'
$foundryName     = Resolve-Setting 'FOUNDRY_NAME' { "fdydefender$suffix" } 'generated (deterministic)'
$raiPolicyId     = Resolve-Setting 'RAI_POLICY_ID' { "/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.CognitiveServices/accounts/$foundryName/raiPolicies/ps-custom-guardrails" } 'ps-custom-guardrails'
if ($raiPolicyId -and $raiPolicyId -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.CognitiveServices/accounts/[^/]+/raiPolicies/[^/]+$') {
    throw 'RAI_POLICY_ID must be the full ARM resource ID of a Foundry RAI policy.'
}
$agentFullBlockRaw = Resolve-Setting 'AGENT_FULL_BLOCK' { 'false' } 'default'
if ($agentFullBlockRaw.ToLowerInvariant() -notin 'true', 'false') { throw 'AGENT_FULL_BLOCK must be true or false.' }
$agentFullBlock = $agentFullBlockRaw.ToLowerInvariant() -eq 'true'
$agentHarness = Resolve-Setting 'AGENT_HARNESS' { 'agentframework' } 'agentframework (Foundry prompt-agent runtime)'
$agentHarness = $agentHarness.Trim().ToLowerInvariant()
if ($agentHarness -in @('default', 'framework')) { $agentHarness = 'agentframework' }
if ($agentHarness -notin @('agentframework', 'copilot')) { throw 'AGENT_HARNESS must be agentframework (aliases: default, framework) or copilot.' }
$functionAppName = Resolve-Setting 'FUNCTION_APP_NAME' { "func-defender-mcp-$suffix" } 'generated (deterministic)'
$primaryAgent    = if ($env:AGENT_NAME) { $env:AGENT_NAME } elseif ($fromFile['AGENT_NAME']) { $fromFile['AGENT_NAME'] } else { 'ps-incident-orchestrator' }   # default agent the Logic App calls
$projectName     = if ($ProjectName) { $source['PROJECT_NAME'] = 'parameter'; $ProjectName } `
                   elseif ($env:PROJECT_NAME) { $source['PROJECT_NAME'] = 'environment'; $env:PROJECT_NAME } `
                   elseif ($env:FOUNDRY_PROJECT_NAME) { $source['PROJECT_NAME'] = 'environment'; $env:FOUNDRY_PROJECT_NAME } `
                   elseif ($fromFile['FOUNDRY_PROJECT_NAME']) { $source['PROJECT_NAME'] = 'deployment.env'; $fromFile['FOUNDRY_PROJECT_NAME'] } `
                   elseif ($fromFile['PROJECT_NAME']) { $source['PROJECT_NAME'] = 'deployment.env'; $fromFile['PROJECT_NAME'] } `
                   else { $source['PROJECT_NAME'] = 'default'; 'defender-agentic-soc' }
$modelVersion = if ($env:FOUNDRY_MODEL_VERSION) { $env:FOUNDRY_MODEL_VERSION } elseif ($fromFile['FOUNDRY_MODEL_VERSION']) { $fromFile['FOUNDRY_MODEL_VERSION'] } elseif ($fromFile['MODEL_VERSION']) { $fromFile['MODEL_VERSION'] } else { '2026-07-09' }
$modelCapacity = if ($env:FOUNDRY_LUNA_CAPACITY) { [int]$env:FOUNDRY_LUNA_CAPACITY } elseif ($fromFile['FOUNDRY_LUNA_CAPACITY']) { [int]$fromFile['FOUNDRY_LUNA_CAPACITY'] } else { 900 }
$gpt6LunaCapacity = if ($env:FOUNDRY_GPT6_LUNA_CAPACITY) { [int]$env:FOUNDRY_GPT6_LUNA_CAPACITY } elseif ($fromFile['FOUNDRY_GPT6_LUNA_CAPACITY']) { [int]$fromFile['FOUNDRY_GPT6_LUNA_CAPACITY'] } else { 1250 }
$gpt6LunaVersion = if ($env:FOUNDRY_GPT6_LUNA_VERSION) { $env:FOUNDRY_GPT6_LUNA_VERSION } elseif ($fromFile['FOUNDRY_GPT6_LUNA_VERSION']) { $fromFile['FOUNDRY_GPT6_LUNA_VERSION'] } else { '2026-09-22' }
$deployGpt6Luna = $false
$terraModelCapacity = if ($env:FOUNDRY_TERRA_CAPACITY) { [int]$env:FOUNDRY_TERRA_CAPACITY } elseif ($fromFile['FOUNDRY_TERRA_CAPACITY']) { [int]$fromFile['FOUNDRY_TERRA_CAPACITY'] } else { 635 }
$embeddingModelCapacity = if ($env:FOUNDRY_EMBEDDING_CAPACITY) { [int]$env:FOUNDRY_EMBEDDING_CAPACITY } elseif ($fromFile['FOUNDRY_EMBEDDING_CAPACITY']) { [int]$fromFile['FOUNDRY_EMBEDDING_CAPACITY'] } else { 2000 }
$gpt61SolCapacity = if ($env:FOUNDRY_GPT61_SOL_CAPACITY) { [int]$env:FOUNDRY_GPT61_SOL_CAPACITY } elseif ($fromFile['FOUNDRY_GPT61_SOL_CAPACITY']) { [int]$fromFile['FOUNDRY_GPT61_SOL_CAPACITY'] } else { 2007 }
$gpt61SolVersion = if ($env:FOUNDRY_GPT61_SOL_VERSION) { $env:FOUNDRY_GPT61_SOL_VERSION } elseif ($fromFile['FOUNDRY_GPT61_SOL_VERSION']) { $fromFile['FOUNDRY_GPT61_SOL_VERSION'] } else { '2026-09-29' }
$gpt61TerraCapacity = if ($env:FOUNDRY_GPT61_TERRA_CAPACITY) { [int]$env:FOUNDRY_GPT61_TERRA_CAPACITY } elseif ($fromFile['FOUNDRY_GPT61_TERRA_CAPACITY']) { [int]$fromFile['FOUNDRY_GPT61_TERRA_CAPACITY'] } else { 2007 }
$gpt61TerraVersion = if ($env:FOUNDRY_GPT61_TERRA_VERSION) { $env:FOUNDRY_GPT61_TERRA_VERSION } elseif ($fromFile['FOUNDRY_GPT61_TERRA_VERSION']) { $fromFile['FOUNDRY_GPT61_TERRA_VERSION'] } else { '2026-10-26' }
foreach ($capacity in @{ FOUNDRY_LUNA_CAPACITY = $modelCapacity; FOUNDRY_GPT6_LUNA_CAPACITY = $gpt6LunaCapacity; FOUNDRY_TERRA_CAPACITY = $terraModelCapacity; FOUNDRY_EMBEDDING_CAPACITY = $embeddingModelCapacity; FOUNDRY_GPT61_SOL_CAPACITY = $gpt61SolCapacity; FOUNDRY_GPT61_TERRA_CAPACITY = $gpt61TerraCapacity }.GetEnumerator()) {
    if ($capacity.Value -lt 1) { throw "$($capacity.Key) must be a positive integer." }
}
$modelDeploymentName = 'gpt-5.6-luna'
$modelsSkipped = $false
$projectEndpoint = "https://$foundryName.services.ai.azure.com/api/projects/$projectName"
$mcpEndpoint = "https://$functionAppName.azurewebsites.net/runtime/webhooks/mcp"
$connectionName = 'defender-api-mcp'

# Agents: one folder per purpose under agents/, each with agent.json (+ instructions.md). '_' folders are skipped.
$agentsRoot = Join-Path $repoRoot 'agents'
$allAgents = @(Get-ChildItem -Path $agentsRoot -Directory | Where-Object { $_.Name -notlike '_*' -and (Test-Path (Join-Path $_.FullName 'agent.json')) } | ForEach-Object {
    $spec = Get-Content -LiteralPath (Join-Path $_.FullName 'agent.json') -Raw | ConvertFrom-Json
    if (-not $spec.name) { throw "agents/$($_.Name)/agent.json has no 'name'." }
    [pscustomobject]@{ Folder = $_.Name; Path = $_.FullName; Spec = $spec; Name = [string]$spec.name }
})
if ($allAgents.Count -eq 0) { throw "No agents found under $agentsRoot." }
function Read-CampaignManifest([string]$Path) {
    $json = Get-Content -LiteralPath $Path -Raw
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
        return ConvertFrom-Json -InputObject $json -DateKind String
    }
    $manifest = ConvertFrom-Json -InputObject $json
    foreach ($field in @('starts_at','ends_at','review_at')) {
        if ($manifest.$field -is [DateTime]) { $manifest.$field = $manifest.$field.ToUniversalTime().ToString('o') }
    }
    foreach ($extension in @($manifest.extensions)) {
        foreach ($field in @('approved_at','old_ends_at','new_ends_at')) {
            if ($extension.$field -is [DateTime]) { $extension.$field = $extension.$field.ToUniversalTime().ToString('o') }
        }
    }
    return $manifest
}
$campaigns = [ordered]@{}
$campaignRoot = Join-Path $repoRoot 'campaigns'
if (Test-Path -LiteralPath $campaignRoot) {
    foreach ($campaignFile in (Get-ChildItem -LiteralPath $campaignRoot -Filter '*.json' -File -Recurse | Sort-Object FullName)) {
        $campaign = Read-CampaignManifest $campaignFile.FullName
        if ([string]$campaign.campaign_id -notmatch '^[a-z0-9][a-z0-9-]{2,63}$') { throw "Campaign file '$($campaignFile.Name)' needs a lowercase campaign_id slug." }
        if ($campaigns.Contains($campaign.campaign_id)) { throw "Duplicate campaign_id '$($campaign.campaign_id)'." }
        if ($campaign.status -notin @('active','paused','expired')) { throw "Campaign '$($campaign.campaign_id)' status must be active, paused, or expired." }
        if (-not ($allAgents.Name -contains [string]$campaign.agent_name)) { throw "Campaign '$($campaign.campaign_id)' references unknown agent '$($campaign.agent_name)'." }
        try { $campaignStart = [DateTimeOffset]::Parse([string]$campaign.starts_at); $campaignEnd = [DateTimeOffset]::Parse([string]$campaign.ends_at) }
        catch { throw "Campaign '$($campaign.campaign_id)' needs ISO-8601 starts_at and ends_at values with an offset." }
        if ($campaignEnd -le $campaignStart) { throw "Campaign '$($campaign.campaign_id)' ends_at must be after starts_at." }
        if (($campaign.interval_hours -isnot [int] -and $campaign.interval_hours -isnot [long]) -or $campaign.interval_hours -notin @(1,2,3,4,6,8,12,24)) { throw "Campaign '$($campaign.campaign_id)' interval_hours must divide 24: use 1, 2, 3, 4, 6, 8, 12, or 24." }
        if ($campaignStart.Second -ne 0) { throw "Campaign '$($campaign.campaign_id)' starts_at must align to a whole UTC minute for its cron schedule." }
        $campaigns[$campaign.campaign_id] = [ordered]@{ agent_name = [string]$campaign.agent_name; status = [string]$campaign.status
            starts_at = $campaignStart.ToUniversalTime().ToString('o'); ends_at = $campaignEnd.ToUniversalTime().ToString('o'); topic = [string]$campaign.topic }
    }
}
$huntCampaignsJson = $campaigns | ConvertTo-Json -Depth 6 -Compress
function Get-EffectiveAgentHarness($AgentInfo) {
    $configured = [string]$AgentInfo.Spec.harness
    if ([string]::IsNullOrWhiteSpace($configured)) { return $agentHarness }
    $configured = $configured.Trim().ToLowerInvariant()
    if ($configured -in @('default', 'framework')) { $configured = 'agentframework' }
    if ($configured -notin @('agentframework', 'copilot')) {
        throw "agents/$($AgentInfo.Folder)/agent.json: 'harness' must be agentframework or copilot."
    }
    return $configured
}
foreach ($a in $allAgents) { [void](Get-EffectiveAgentHarness $a) }
# Migrate a persisted pre-harness default to its replacement identity while preserving explicit agent selection.
if (-not ($allAgents.Name -contains $primaryAgent)) {
    $replacement = $allAgents | Where-Object { $_.Spec.scenario -eq $primaryAgent } | Select-Object -First 1
    if ($replacement) { $primaryAgent = $replacement.Name }
}
# Connection names and targets derived from agent.json; Bicep creates them, the agent step references them.
function Get-ExtraMcpConnectionName($Entry) { "mcp-$(($Entry.server_label -replace '[^A-Za-z0-9-]', '-').ToLower())" }
function Get-A2AConnectionName($Target) { "a2a-$($Target.Folder)" }
function Get-ConnectionPlan {
    $extra = [ordered]@{}; $a2a = [ordered]@{}
    foreach ($a in $allAgents) {
        foreach ($x in @($a.Spec.extra_mcp | Where-Object { $_ -and -not $_.project_connection_id })) {
            if ($x.server_url -notmatch '^https://') { throw "agents/$($a.Folder)/agent.json: extra_mcp '$($x.server_label)' must use https." }
            $extra[(Get-ExtraMcpConnectionName $x)] = [string]$x.server_url
        }
        foreach ($ref in @($a.Spec.a2a_agents | Where-Object { $_ })) {
            $t = $allAgents | Where-Object { $_.Folder -eq $ref -or $_.Name -eq $ref } | Select-Object -First 1
            if ($t) { $a2a[(Get-A2AConnectionName $t)] = "$projectEndpoint/agents/$($t.Name)/endpoint/protocols/a2a" }
        }
    }
    [pscustomobject]@{
        ExtraMcp = @($extra.Keys | ForEach-Object { [ordered]@{ name = $_; target = $extra[$_] } })
        A2A      = @($a2a.Keys | ForEach-Object { [ordered]@{ name = $_; target = $a2a[$_] } })
    }
}

$selectedAgents = if ($Agent) {
    $requested = @($Agent | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($r in $requested) { if (-not ($allAgents | Where-Object { $_.Folder -eq $r -or $_.Name -eq $r })) { throw "Agent '$r' not found under agents/ (folders: $(($allAgents.Folder) -join ', '))." } }
    @($allAgents | Where-Object { $_.Folder -in $requested -or $_.Name -in $requested })
} else { $allAgents }

function Assert-PublishedAgentRuntime([switch]$AllowRecreation) {
    $runtimeToken = az account get-access-token --scope 'https://ai.azure.com/.default' --query accessToken --output tsv --only-show-errors
    if ($LASTEXITCODE -ne 0 -or -not $runtimeToken) { throw 'Could not verify published agent runtimes.' }
    foreach ($candidate in $allAgents) {
        try {
            $currentAgent = Invoke-RestMethod -Method Get -Uri "$projectEndpoint/agents/$($candidate.Name)?api-version=v1" `
                -Headers @{ Authorization = "Bearer $runtimeToken"; 'Foundry-Features' = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview' }
        } catch {
            if ([int]$_.Exception.Response.StatusCode -eq 404) { continue }
            throw "Could not verify the published runtime of '$($candidate.Name)'; runtime synchronization stopped."
        }
        if (-not $currentAgent.versions.latest.definition) { throw "Published agent '$($candidate.Name)' has no readable runtime definition." }
        $actualRuntime = if ($currentAgent.versions.latest.definition.harness.type -eq 'microsoft_copilot_preview') { 'copilot' } else { 'agentframework' }
        $expectedRuntime = Get-EffectiveAgentHarness $candidate
        if ($actualRuntime -ne $expectedRuntime -and -not ($AllowRecreation -and $RecreateAgentsForHarnessChange -and $selectedAgents.Count -eq $allAgents.Count)) {
            throw "Agent '$($candidate.Name)' uses '$actualRuntime', requested '$expectedRuntime'. Runtime changes require all agents and -RecreateAgentsForHarnessChange. Jobs runtime was not changed."
        }
    }
}

# What already exists (update) vs. what will be created.
$jobsHarnessForInfra = $agentHarness
$rgExists = (az group exists --name $resourceGroup --only-show-errors) -eq 'true'
$foundryExists = $false; $functionExists = $false
if ($rgExists) {
    az cognitiveservices account show --resource-group $resourceGroup --name $foundryName --only-show-errors --output none 2>$null
    $foundryExists = $LASTEXITCODE -eq 0
    az functionapp show --resource-group $resourceGroup --name $functionAppName --only-show-errors --output none 2>$null
    $functionExists = $LASTEXITCODE -eq 0
}
if ($foundryExists) {
    # Check every agent before Bicep or any other resource mutation, including partial agent deploys.
    Assert-PublishedAgentRuntime -AllowRecreation
    if ($fromFile['DISPATCHER_APP_NAME']) {
        $existingJobsHarness = az functionapp config appsettings list --resource-group $resourceGroup --name $fromFile['DISPATCHER_APP_NAME'] `
            --query "[?name=='AGENT_HARNESS'].value | [0]" --output tsv --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Could not read the Jobs runtime before deployment.' }
        if ($existingJobsHarness) {
            $jobsHarnessForInfra = $existingJobsHarness.Trim().ToLowerInvariant()
            if ($jobsHarnessForInfra -in @('default', 'framework')) { $jobsHarnessForInfra = 'agentframework' }
            if ($jobsHarnessForInfra -notin @('agentframework', 'copilot')) { throw 'Jobs AGENT_HARNESS is invalid; correct it before deployment.' }
        }
    }
    $modelCapacitySettings = @(
        @{ Name = 'gpt-5.6-luna'; CapacityKey = 'FOUNDRY_LUNA_CAPACITY'; Capacity = 'modelCapacity' }
        @{ Name = 'gpt-5.6-terra'; CapacityKey = 'FOUNDRY_TERRA_CAPACITY'; Capacity = 'terraModelCapacity' }
        @{ Name = 'text-embedding-3-small'; CapacityKey = 'FOUNDRY_EMBEDDING_CAPACITY'; Capacity = 'embeddingModelCapacity' }
        @{ Name = 'gpt-6.1-sol'; CapacityKey = 'FOUNDRY_GPT61_SOL_CAPACITY'; Capacity = 'gpt61SolCapacity' }
        @{ Name = 'gpt-6.1-terra'; CapacityKey = 'FOUNDRY_GPT61_TERRA_CAPACITY'; Capacity = 'gpt61TerraCapacity' }
    )
    $existingModelVersions = @()
    foreach ($modelSetting in $modelCapacitySettings) {
        $existingModelJson = az cognitiveservices account deployment show --resource-group $resourceGroup --name $foundryName `
            --deployment-name $modelSetting.Name --query '{model:properties.model.name,version:properties.model.version,capacity:sku.capacity,sku:sku.name}' --output json --only-show-errors 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $existingModelJson) { continue }
        $existingModel = $existingModelJson | ConvertFrom-Json
        if ($existingModel.model -ne $modelSetting.Name -or $existingModel.sku -ne 'GlobalStandard') { continue }
        if (-not [Environment]::GetEnvironmentVariable($modelSetting.CapacityKey) -and -not $fromFile[$modelSetting.CapacityKey] -and $existingModel.capacity) {
            Set-Variable -Name $modelSetting.Capacity -Value ([int]$existingModel.capacity) -Scope Script
        }
        if ($modelSetting.Name -in 'gpt-5.6-luna', 'gpt-5.6-terra' -and $existingModel.version) {
            $existingModelVersions += [string]$existingModel.version
        }
        if ($modelSetting.Name -eq 'gpt-6.1-sol' -and $existingModel.version -and -not $env:FOUNDRY_GPT61_SOL_VERSION -and -not $fromFile['FOUNDRY_GPT61_SOL_VERSION']) { $gpt61SolVersion = [string]$existingModel.version }
        if ($modelSetting.Name -eq 'gpt-6.1-terra' -and $existingModel.version -and -not $env:FOUNDRY_GPT61_TERRA_VERSION -and -not $fromFile['FOUNDRY_GPT61_TERRA_VERSION']) { $gpt61TerraVersion = [string]$existingModel.version }
    }
    if (-not $env:FOUNDRY_MODEL_VERSION -and -not $fromFile['FOUNDRY_MODEL_VERSION'] -and -not $fromFile['MODEL_VERSION']) {
        $commonVersions = @($existingModelVersions | Sort-Object -Unique)
        if ($commonVersions.Count -eq 1) { $modelVersion = $commonVersions[0] }
    }
    $existingGpt6Json = az cognitiveservices account deployment show --resource-group $resourceGroup --name $foundryName `
        --deployment-name 'gpt-6-luna' --query '{model:properties.model.name,version:properties.model.version,capacity:sku.capacity,sku:sku.name}' --output json --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and $existingGpt6Json) {
        $existingGpt6 = $existingGpt6Json | ConvertFrom-Json
        if ($existingGpt6.model -eq 'gpt-6-luna' -and $existingGpt6.sku -eq 'GlobalStandard') {
            $deployGpt6Luna = $true
            if (-not $env:FOUNDRY_GPT6_LUNA_CAPACITY -and -not $fromFile['FOUNDRY_GPT6_LUNA_CAPACITY'] -and $existingGpt6.capacity) { $gpt6LunaCapacity = [int]$existingGpt6.capacity }
            if (-not $env:FOUNDRY_GPT6_LUNA_VERSION -and -not $fromFile['FOUNDRY_GPT6_LUNA_VERSION'] -and $existingGpt6.version) { $gpt6LunaVersion = [string]$existingGpt6.version }
        }
    }
}
if (-not $deployGpt6Luna) {
    $usageJson = az cognitiveservices usage list --location $location --output json --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and $usageJson) {
        $gpt6Quota = @($usageJson | ConvertFrom-Json | Where-Object { $_.name.value -eq 'OpenAI.GlobalStandard.gpt-6-luna' } | Select-Object -First 1)
        if ($gpt6Quota.Count -gt 0) {
            $availableGpt6Capacity = [int][Math]::Floor([double]$gpt6Quota[0].limit - [double]$gpt6Quota[0].currentValue)
            if ($availableGpt6Capacity -gt 0) {
                $gpt6LunaCapacity = [Math]::Min($gpt6LunaCapacity, $availableGpt6Capacity)
                $deployGpt6Luna = $true
            }
        }
    }
}
if ($deployGpt6Luna) { $modelDeploymentName = 'gpt-6-luna' }
$configuredAgentDefaultModel = if (-not [string]::IsNullOrWhiteSpace($env:FOUNDRY_DEFAULT_AGENT_MODEL)) {
    $env:FOUNDRY_DEFAULT_AGENT_MODEL.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace([string]$fromFile['FOUNDRY_DEFAULT_AGENT_MODEL'])) {
    [string]$fromFile['FOUNDRY_DEFAULT_AGENT_MODEL'].Trim()
} else { $null }
$defaultAgentModel = if ($configuredAgentDefaultModel) { $configuredAgentDefaultModel } else { $modelDeploymentName }
function Get-EffectiveAgentModel($AgentInfo) {
    if (-not [string]::IsNullOrWhiteSpace([string]$AgentInfo.Spec.model)) { return ([string]$AgentInfo.Spec.model).Trim() }
    return $defaultAgentModel
}
foreach ($a in $allAgents) {
    $modelProperty = $a.Spec.PSObject.Properties['model']
    if ($modelProperty -and $null -ne $modelProperty.Value -and $modelProperty.Value -isnot [string]) {
        throw "agents/$($a.Folder)/agent.json: 'model' must be null or a Foundry project deployment name string."
    }
}

if (-not $AgentOnly) {
  if (-not $CodeOnly) {
    # Reporting mailbox: parameter > REPORTING_MAILBOX_UPN > current app setting > ask.
    $reportingMailboxUpn = ''; $mailboxNote = ''
    if ($ReportingMailbox -eq '-' -or $env:REPORTING_MAILBOX_UPN -eq '-' -or $fromFile['REPORTING_MAILBOX_UPN'] -eq '-') {
        $mailboxNote = 'disabled explicitly'
    } elseif ($ReportingMailbox) {
        $reportingMailboxUpn = $ReportingMailbox; $mailboxNote = 'parameter'
    } elseif (-not [string]::IsNullOrWhiteSpace($env:REPORTING_MAILBOX_UPN)) {
        $reportingMailboxUpn = $env:REPORTING_MAILBOX_UPN; $mailboxNote = 'environment'
    } elseif (-not [string]::IsNullOrWhiteSpace([string]$fromFile['REPORTING_MAILBOX_UPN'])) {
        $reportingMailboxUpn = [string]$fromFile['REPORTING_MAILBOX_UPN']; $mailboxNote = 'deployment.env'
    } else {
        if ($functionExists) {
            $reportingMailboxUpn = az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
                --query "[?name=='REPORTING_MAILBOX_UPN'].value | [0]" --output tsv --only-show-errors 2>$null
            if ($LASTEXITCODE -ne 0 -or $null -eq $reportingMailboxUpn) { $reportingMailboxUpn = '' }
            if ($reportingMailboxUpn) { $mailboxNote = 'kept from current app setting' }
        }
        if (-not $reportingMailboxUpn -and -not $Yes) {
            Write-Host ''
            Write-Host 'Defender reporting mailbox (where users'' "Report" submissions land). Needed for list_reported_emails /' -ForegroundColor DarkGray
            Write-Host 'get_reported_email; check Defender > Settings > Email & collaboration > User reported settings.' -ForegroundColor DarkGray
            while ($true) {
                $answer = (Read-Host 'Reporting mailbox UPN (Enter or n to skip)').Trim()
                if (-not $answer -or $answer -match '^(n|no)$') { break }
                if ($answer -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { $reportingMailboxUpn = $answer; $mailboxNote = 'entered now'; break }
                Write-Host "  '$answer' doesn't look like a UPN / email address - try again or press Enter to skip." -ForegroundColor Yellow
            }
        }
        if (-not $reportingMailboxUpn) { $mailboxNote = 'not set - mailbox tools disabled'; $mailboxSkipped = $true }
    }
    if ($reportingMailboxUpn -and $reportingMailboxUpn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        throw "Reporting mailbox '$reportingMailboxUpn' doesn't look like a UPN / email address."
    }
    # MCP key: MCP_API_KEY > existing Key Vault secret (reuse) > new key. -RotateKey forces a new one.
    $apiKey = $env:MCP_API_KEY; $keyNote = 'from MCP_API_KEY'
    if ([string]::IsNullOrWhiteSpace($apiKey) -and -not $RotateKey -and $rgExists) {
        $vaultName = if ($fromFile['KEY_VAULT_NAME']) { $fromFile['KEY_VAULT_NAME'] } else {
            az keyvault list --resource-group $resourceGroup --query "[0].name" --output tsv --only-show-errors 2>$null }
        if ($vaultName) {
            $apiKey = az keyvault secret show --vault-name $vaultName --name mcp-api-key --query value --output tsv --only-show-errors 2>$null
            if ($LASTEXITCODE -eq 0 -and $apiKey) { $keyNote = "reused from Key Vault $vaultName - unchanged" }
            else { $apiKey = ''; $keyNote = "could not read Key Vault $vaultName (no Key Vault Secrets User yet?) - new key, rotated everywhere" }
        }
    }
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        # 48 random bytes, URL-safe base64 (64 chars). Never printed.
        $bytes = [byte[]]::new(48); [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        $apiKey = [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
        if (-not $keyNote -or $keyNote -eq 'from MCP_API_KEY') { $keyNote = if ($RotateKey) { 'new key (-RotateKey) - rotated in Key Vault, connection and Function' } else { 'new key - set in Key Vault, connection and Function' } }
    }
    if ($apiKey.Length -lt 43) { throw 'MCP_API_KEY must be at least 43 characters (use a cryptographically random value).' }
  }
    # The per-query YAML files are the source of truth. Generate the package catalog before hashing and zipping.
    $catalogBuilder = Join-Path $repoRoot 'tools/build_query_catalog.py'
    $catalogOutput = Join-Path $repoRoot 'mcp/defender/queries/catalog.yaml'
    $pythonCommand = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $pythonCommand) { $pythonCommand = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $pythonCommand) { throw 'Python 3 is required to build the named-query catalog.' }
    & $pythonCommand.Source $catalogBuilder --output $catalogOutput
    if ($LASTEXITCODE -ne 0) { throw 'Could not build mcp/defender/queries/catalog.yaml from queries/**/*.yaml.' }
    # Code: skip the zip deploy when MCP/jobs source is unchanged since the last deployment.
    $codeFiles = @(
        Get-ChildItem -Path (Join-Path $repoRoot 'mcp/defender') -Recurse -File
        Get-ChildItem -Path (Join-Path $repoRoot 'functions/defender_jobs') -Recurse -File
    ) | Where-Object { $_.FullName -notmatch '__pycache__' } | Sort-Object FullName
    $codeBytes = foreach ($f in $codeFiles) { [Text.Encoding]::UTF8.GetBytes($f.FullName.Substring($repoRoot.Length)); [IO.File]::ReadAllBytes($f.FullName) }
    $codeHash = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([byte[]]($codeBytes | ForEach-Object { $_ })))) -replace '-', ''
    $deployCode = $ForceCode -or -not $functionExists -or $fromFile['FUNCTION_CODE_SHA256'] -ne $codeHash
    $codeNote = if ($ForceCode) { 'redeploy (-ForceCode)' } elseif (-not $functionExists) { 'deploy (new Function App)' } elseif ($deployCode) { 'redeploy (MCP/jobs source changed)' } else { 'unchanged - skipped (-ForceCode to redeploy)' }
    # Jobs app (incident dispatcher, footprint / ingestion / entity-alert / closed-incident jobs): the same code as the
    # MCP (MCP/jobs package), started with APP_ROLE=jobs. Redeployed when MCP/jobs source changed since its last deployment.
    $dispatcherCodeHash = $codeHash
    $deployDispatcher = $ForceCode -or -not $fromFile['DISPATCHER_APP_NAME'] -or $fromFile['DISPATCHER_CODE_SHA256'] -ne $dispatcherCodeHash
    # Dispatcher mode, initial lookback and assigned-incident policy persist in deployment.env.
    $dispatcherMode = if ($env:DISPATCHER_MODE) { $env:DISPATCHER_MODE } elseif ($fromFile['DISPATCHER_MODE']) { $fromFile['DISPATCHER_MODE'] } else { 'dryrun' }
    $dispatcherLookback = if ($env:DISPATCHER_INITIAL_LOOKBACK_DAYS) { [int]$env:DISPATCHER_INITIAL_LOOKBACK_DAYS } elseif ($fromFile['DISPATCHER_INITIAL_LOOKBACK_DAYS']) { [int]$fromFile['DISPATCHER_INITIAL_LOOKBACK_DAYS'] } else { 3 }
    $dispatcherMaxRunsPerDay = if ($env:DISPATCHER_MAX_RUNS_PER_DAY) { $env:DISPATCHER_MAX_RUNS_PER_DAY } elseif ($fromFile['DISPATCHER_MAX_RUNS_PER_DAY']) { $fromFile['DISPATCHER_MAX_RUNS_PER_DAY'] } else { '150' }
    $dispatcherMaxRunsPerDay = $dispatcherMaxRunsPerDay.Trim().ToLowerInvariant()
    if ($dispatcherMaxRunsPerDay -notmatch '^(unlimited|[1-9][0-9]*)$') { throw 'DISPATCHER_MAX_RUNS_PER_DAY must be a positive integer or unlimited.' }
    $dispatcherParallel = if ($env:DISPATCHER_PARALLEL_RUNS) { [int]$env:DISPATCHER_PARALLEL_RUNS } elseif ($fromFile['DISPATCHER_PARALLEL_RUNS']) { [int]$fromFile['DISPATCHER_PARALLEL_RUNS'] } else { 3 }
    $dispatcherSkipAssigned = if ($env:DISPATCHER_SKIP_ASSIGNED) { $env:DISPATCHER_SKIP_ASSIGNED.ToLower() } elseif ($fromFile['DISPATCHER_SKIP_ASSIGNED']) { $fromFile['DISPATCHER_SKIP_ASSIGNED'].ToLower() } else { 'false' }
    if ($dispatcherSkipAssigned -notin 'true', 'false') { throw "DISPATCHER_SKIP_ASSIGNED must be true or false (got '$dispatcherSkipAssigned')." }
    $dispatcherIncludeInformational = if ($env:DISPATCHER_INCLUDE_INFORMATIONAL) { $env:DISPATCHER_INCLUDE_INFORMATIONAL.ToLower() } elseif ($fromFile['DISPATCHER_INCLUDE_INFORMATIONAL']) { $fromFile['DISPATCHER_INCLUDE_INFORMATIONAL'].ToLower() } else { 'false' }
    if ($dispatcherIncludeInformational -notin 'true', 'false') { throw "DISPATCHER_INCLUDE_INFORMATIONAL must be true or false (got '$dispatcherIncludeInformational')." }
    if ($dispatcherParallel -lt 1 -or $dispatcherParallel -gt 3) { throw 'DISPATCHER_PARALLEL_RUNS must be 1 to 3 (the supported dispatcher parallelism cap).' }
    $ingestionAlerts = (($(if ($env:INGESTION_ALERTS_ENABLED) { $env:INGESTION_ALERTS_ENABLED } else { [string]$fromFile['INGESTION_ALERTS_ENABLED'] })) -eq 'true')
    if ($dispatcherMode -notin 'off', 'dryrun', 'on') { throw "DISPATCHER_MODE must be off, dryrun or on (got '$dispatcherMode')." }
}
# Orchestrator incident tag (customer-specific). env > deployment.env > default.
$incidentTagOrchestrated = if ($env:INCIDENT_TAG_ORCHESTRATED) { $env:INCIDENT_TAG_ORCHESTRATED } elseif ($fromFile['INCIDENT_TAG_ORCHESTRATED']) { $fromFile['INCIDENT_TAG_ORCHESTRATED'] } else { 'ps-ai-orchestrator' }
$caseTaskWriteRaw = Resolve-Setting 'CASE_TASK_WRITE_ENABLED' { 'false' } 'default'
if ($caseTaskWriteRaw.ToLowerInvariant() -notin 'true', 'false') { throw 'CASE_TASK_WRITE_ENABLED must be true or false.' }
$caseTaskWriteEnabled = $caseTaskWriteRaw.ToLowerInvariant() -eq 'true'
$incidentCommentMaxPartsRaw = Resolve-Setting 'INCIDENT_COMMENT_MAX_PARTS' { '1' } 'default'
if ($incidentCommentMaxPartsRaw -notmatch '^[1-5]$') { throw 'INCIDENT_COMMENT_MAX_PARTS must be a whole number from 1 to 5.' }
$incidentCommentMaxParts = [int]$incidentCommentMaxPartsRaw
$incidentMaxAiCommentsRaw = Resolve-Setting 'INCIDENT_MAX_AI_COMMENTS' { '5' } 'default'
if ($incidentMaxAiCommentsRaw -notmatch '^\d{1,2}$' -or [int]$incidentMaxAiCommentsRaw -lt 1 -or [int]$incidentMaxAiCommentsRaw -gt 20) { throw 'INCIDENT_MAX_AI_COMMENTS must be a whole number from 1 to 20.' }
$incidentMaxAiComments = [int]$incidentMaxAiCommentsRaw
$incidentReportAttachmentRaw = Resolve-Setting 'INCIDENT_REPORT_ATTACHMENT' { 'true' } 'default'
if ($incidentReportAttachmentRaw.ToLowerInvariant() -notin 'true', 'false') { throw 'INCIDENT_REPORT_ATTACHMENT must be true or false.' }
$incidentReportAttachment = $incidentReportAttachmentRaw.ToLowerInvariant() -eq 'true'
# Optional Sentinel workspace (resource ID) for the footprint data sources: the Function reads its Usage table.
# Ask on interactive deployments when omitted; unattended runs keep Sentinel disabled and report that choice.
$sentinelWorkspaceResourceId = if ($env:SENTINEL_WORKSPACE_RESOURCE_ID) { $env:SENTINEL_WORKSPACE_RESOURCE_ID } else { [string]$fromFile['SENTINEL_WORKSPACE_RESOURCE_ID'] }
if (-not $sentinelWorkspaceResourceId -and -not $ValidateOnly -and -not $Yes -and -not $AgentOnly) {
    $sentinelWorkspaceResourceId = (Read-Host 'Optional: Sentinel workspace ARM resource ID (Enter to skip)').Trim()
}
if (-not $sentinelWorkspaceResourceId -and $Yes -and -not $AgentOnly -and -not $CodeOnly) {
    Write-Warning 'SENTINEL_WORKSPACE_RESOURCE_ID was not specified; Sentinel Usage collection will remain disabled. Set it in deployment.env to enable it.'
}
$sentinelWorkspaceId = ''
if ($sentinelWorkspaceResourceId -and -not $ValidateOnly) {
    if ($sentinelWorkspaceResourceId -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$') { throw "SENTINEL_WORKSPACE_RESOURCE_ID must be a Log Analytics workspace resource ID." }
    $sentinelWorkspaceId = az resource show --ids $sentinelWorkspaceResourceId --query properties.customerId --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $sentinelWorkspaceId) { throw "Sentinel workspace '$sentinelWorkspaceResourceId' could not be resolved. Check that the workspace exists and the signed-in identity can read it, including across subscriptions." }
}
$sentinelHuntFallbackRaw = if ($env:SENTINEL_HUNT_FALLBACK_ENABLED) { $env:SENTINEL_HUNT_FALLBACK_ENABLED } else { [string]$fromFile['SENTINEL_HUNT_FALLBACK_ENABLED'] }
if ([string]::IsNullOrWhiteSpace($sentinelHuntFallbackRaw)) { $sentinelHuntFallbackRaw = 'false' }
if ($sentinelHuntFallbackRaw.ToLowerInvariant() -notin 'true', 'false') { throw 'SENTINEL_HUNT_FALLBACK_ENABLED must be true or false.' }
$sentinelHuntFallbackEnabled = $sentinelHuntFallbackRaw.ToLowerInvariant() -eq 'true'
if ($sentinelHuntFallbackEnabled -and -not $sentinelWorkspaceResourceId) { throw 'SENTINEL_HUNT_FALLBACK_ENABLED requires SENTINEL_WORKSPACE_RESOURCE_ID.' }
if ($incidentTagOrchestrated -notmatch '^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$') { throw "Incident tag '$incidentTagOrchestrated': 1-40 characters, letters, digits, space, '_', '.', '-'." }

# --- Skip Bicep when nothing it depends on changed --------------------------------------------------------------
# Hash over infra/ (Bicep, without the Logic App template and the local venv) and every value that becomes a Bicep
# parameter or connection. Unchanged since the last full deploy -> code-only path (minutes instead of ~10). Secrets
# are not hashed: a key rotation uses -RotateKey (always runs Bicep); a changed gateway key needs -ForceInfra.
function Get-InfraHash {
    $files = Get-ChildItem -Path (Join-Path $repoRoot 'infra') -Recurse -File -Include *.bicep, *.json |
        Where-Object { $_.FullName -notmatch '[\\/](\.venv|__pycache__|logicapp)[\\/]' } | Sort-Object FullName
    $sb = [Text.StringBuilder]::new()
    foreach ($f in $files) { [void]$sb.Append($f.FullName.Substring($repoRoot.Length)).Append('|').Append((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash).Append(';') }
    $inputs = [ordered]@{
        location = $location; foundry = $foundryName; function = $functionAppName; project = $projectName; model = $modelVersion
        lunaCapacity = $modelCapacity; gpt6LunaCapacity = $gpt6LunaCapacity; gpt6LunaVersion = $gpt6LunaVersion; deployGpt6Luna = $deployGpt6Luna
        terraCapacity = $terraModelCapacity; embeddingCapacity = $embeddingModelCapacity
        gpt61SolCapacity = $gpt61SolCapacity; gpt61SolVersion = $gpt61SolVersion
        gpt61TerraCapacity = $gpt61TerraCapacity; gpt61TerraVersion = $gpt61TerraVersion
        mailbox = $reportingMailboxUpn; pgServer = [string]$fromFile['POSTGRES_SERVER_NAME']; pgLocation = [string]$fromFile['POSTGRES_LOCATION']
        pgSku = [string]$fromFile['POSTGRES_SKU']; pgLocations = $(if ($env:POSTGRES_LOCATIONS) { $env:POSTGRES_LOCATIONS } else { "$location,norwayeast,germanywestcentral,northeurope,westeurope" }); pgAdmin = $(if ($env:POSTGRES_ENTRA_ADMIN_OBJECT_ID) { $env:POSTGRES_ENTRA_ADMIN_OBJECT_ID } else { [string]$fromFile['POSTGRES_ENTRA_ADMIN'] })
        dispatcherMode = $dispatcherMode; agentHarness = $agentHarness; lookback = $dispatcherLookback; parallel = $dispatcherParallel; skipAssigned = $dispatcherSkipAssigned; ingestionAlerts = $ingestionAlerts
        orchestratedTag = $incidentTagOrchestrated; caseTaskWriteEnabled = $caseTaskWriteEnabled; incidentCommentMaxParts = $incidentCommentMaxParts; incidentMaxAiComments = $incidentMaxAiComments; incidentReportAttachment = $incidentReportAttachment; sentinel = $sentinelWorkspaceId
        sentinelHuntFallbackEnabled = $sentinelHuntFallbackEnabled
        gateway = $(if ($env:GATEWAY_MCP_URL) { $env:GATEWAY_MCP_URL } else { [string]$fromFile['GATEWAY_MCP_URL'] })
        connections = (Get-ConnectionPlan | ConvertTo-Json -Depth 8 -Compress)
    }
    [void]$sb.Append(($inputs | ConvertTo-Json -Compress))
    ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-', '').Substring(0, 16)
}
$infraHash = $null; $autoCodeOnly = $false
if (-not $AgentOnly -and -not $CodeOnly) {
    $infraHash = Get-InfraHash
    if (-not $ForceInfra -and -not $RotateKey -and -not $ValidateOnly -and $functionExists -and $fromFile['DISPATCHER_APP_NAME'] -and
        $fromFile['INFRA_SHA256'] -eq $infraHash) {
        $CodeOnly = $true; $autoCodeOnly = $true
    }
}

# --- Summary + confirmation ----------------------------------------------------------------------------------
function Show-Row([string]$Label, [string]$Value, [string]$Note) {
    Write-Host ("  {0,-20}" -f $Label) -NoNewline
    Write-Host $Value -ForegroundColor Cyan -NoNewline
    if ($Note) { Write-Host "  ($Note)" -ForegroundColor DarkGray } else { Write-Host '' }
}
function State([bool]$Exists) { if ($Exists) { 'exists - will be updated' } else { 'new' } }
Write-Host ''
Write-Host $(if ($AgentOnly) { 'Agent-only deployment' } elseif ($autoCodeOnly) { 'Code-only deployment (infrastructure inputs unchanged since the last full deploy; -ForceInfra to run Bicep)' } elseif ($CodeOnly) { 'Code-only deployment (no Bicep)' } else { 'Deployment plan' }) -ForegroundColor Magenta
Show-Row 'Subscription' "$($sub.name) ($($sub.id))" $source['AZURE_SUBSCRIPTION_ID']
Show-Row 'Tenant' $sub.tenant
Show-Row 'Signed in as' $sub.user
if ($fromFile['AZURE_SUBSCRIPTION_ID'] -and $fromFile['AZURE_SUBSCRIPTION_ID'] -ne $current.id) {
    Write-Host "  [!] deployment.env subscription differs from the current az context ($($current.name))" -ForegroundColor Yellow
}
Show-Row 'Resource group' $resourceGroup "$($source['AZURE_RESOURCE_GROUP']), $(State $rgExists)"
Show-Row 'Location' $location $source['LOCATION']
Show-Row 'Foundry account' $foundryName "$($source['FOUNDRY_NAME']), $(State $foundryExists)"
Show-Row 'Foundry project' $projectName $source['PROJECT_NAME']
Show-Row 'Agent harness' $agentHarness $(if ($agentHarness -eq 'copilot') { 'Microsoft Copilot harness preview' } else { 'Foundry Agent Framework prompt-agent runtime' })
if ($RecreateAgentsForHarnessChange) { Write-Host '  [!] Harness-change recreation enabled: existing agents will be deleted and recreated; versions and sessions reset.' -ForegroundColor Yellow }
Show-Row 'Full agent block' ([string]$agentFullBlock) 'MCP tool calls + automatic Jobs runs'
if ($fromFile['FOUNDRY_PROJECT_NAME'] -and $projectName -ne $fromFile['FOUNDRY_PROJECT_NAME']) {
    Write-Host "  [!] Project differs from deployment.env ($($fromFile['FOUNDRY_PROJECT_NAME'])): a new project + MCP connection is created in the same Foundry account; the old one stays until removed." -ForegroundColor Yellow
}
Show-Row 'Models' "$(if ($deployGpt6Luna) { 'gpt-6-luna, ' } else { '' })gpt-5.6-luna, gpt-5.6-terra, text-embedding-3-small, gpt-6.1-sol, gpt-6.1-terra" "GlobalStandard; capacities GPT-6 $gpt6LunaCapacity, GPT-5.6 $modelCapacity/$terraModelCapacity/$embeddingModelCapacity, GPT-6.1 $gpt61SolCapacity/$gpt61TerraCapacity; GPT-6 selected: $deployGpt6Luna"
Show-Row 'Default agent model' $defaultAgentModel "FOUNDRY_DEFAULT_AGENT_MODEL override or deployment-selected default; agent.json model may override per agent"
Show-Row 'Function App' $functionAppName "$($source['FUNCTION_APP_NAME']), $(State $functionExists)"
Show-Row 'Agents' (($selectedAgents | ForEach-Object { "$($_.Name) ($($_.Folder))" }) -join ', ') "$(if ($Agent) { 'parameter' } else { 'all under agents/' }), $(if ($ForceAgents) { 'new versions (-ForceAgents)' } else { 'new version only if changed' })"
Show-Row 'Logic App agent' $primaryAgent $(if ($env:AGENT_NAME) { 'environment' } elseif ($fromFile['AGENT_NAME']) { 'deployment.env' } else { 'default' })
if ($CodeOnly) {
    Show-Row 'Function code' $codeHash.Substring(0, 12) $codeNote
    Show-Row 'Jobs app code' $dispatcherCodeHash.Substring(0, 12) $(if ($deployDispatcher) { 'redeploy (MCP/jobs source changed, APP_ROLE=jobs)' } else { 'unchanged - skipped' })
} elseif (-not $AgentOnly) {
    Show-Row 'Reporting mailbox' $(if ($reportingMailboxUpn) { $reportingMailboxUpn } else { '-' }) $mailboxNote
    Show-Row 'MCP key' '********' $keyNote
    # Fingerprint of mcp/defender/ (first 12 hex chars of SHA-256) + whether this run uploads the code (README: 'Reading the deployment plan').
    Show-Row 'Function code' $codeHash.Substring(0, 12) $codeNote
}
if (($AgentOnly -or $CodeOnly) -and -not $foundryExists) { throw "Foundry account '$foundryName' not found in '$resourceGroup' - run a full deployment first." }
if ($CodeOnly -and (-not $functionExists -or -not $fromFile['DISPATCHER_APP_NAME'])) { throw 'Function App or dispatcher not deployed yet (deployment.env) - run a full deployment first.' }
if (-not $Yes -and -not $ValidateAgentModels) {
    Write-Host ''
    $answer = Read-Host 'Continue with these settings? [y/N]'
    if ($answer -notmatch '^(y|yes)$') { Write-Host 'Aborted; nothing was changed.' -ForegroundColor Yellow; return }
}

if (-not $AgentOnly -and -not $CodeOnly) {
# PostgreSQL: Microsoft Entra ID auth only. Signed-in operator = Entra admin (or POSTGRES_ENTRA_ADMIN_OBJECT_ID/_NAME).
# Server name, region and SKU are pinned by deployment.env (infra/deploy-shared-state.ps1 picks them with a
# capacity fallback; a fresh full deploy uses pg-defender-<suffix>, the Foundry region and Standard_B2s).
if ($env:POSTGRES_ENTRA_ADMIN_OBJECT_ID) {
    $pgAdminId = $env:POSTGRES_ENTRA_ADMIN_OBJECT_ID; $pgAdminName = $env:POSTGRES_ENTRA_ADMIN_NAME
    $pgAdminType = if ($env:POSTGRES_ENTRA_ADMIN_TYPE) { $env:POSTGRES_ENTRA_ADMIN_TYPE } else { 'User' }
    if (-not $pgAdminName) { throw 'POSTGRES_ENTRA_ADMIN_NAME is required with POSTGRES_ENTRA_ADMIN_OBJECT_ID.' }
} else {
    $pgAdmin = az ad signed-in-user show --query '{id:id,upn:userPrincipalName}' --output json --only-show-errors | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $pgAdmin) { throw 'Could not read the signed-in user for the PostgreSQL Entra admin; set POSTGRES_ENTRA_ADMIN_OBJECT_ID / _NAME.' }
    $pgAdminId = $pgAdmin.id; $pgAdminName = $pgAdmin.upn; $pgAdminType = 'User'
}
$pgLocation = if ($fromFile['POSTGRES_LOCATION']) { $fromFile['POSTGRES_LOCATION'] } else { $location }
$pgSku = if ($fromFile['POSTGRES_SKU']) { $fromFile['POSTGRES_SKU'] } else { 'Standard_B2s' }
$pgServerName = if ($fromFile['POSTGRES_SERVER_NAME']) { $fromFile['POSTGRES_SERVER_NAME'] } else { '' }
$pgLocations = if ($env:POSTGRES_LOCATIONS) { @($env:POSTGRES_LOCATIONS -split '[,\s]+' | Where-Object { $_ }) } else { @($pgLocation, 'norwayeast', 'germanywestcentral', 'northeurope', 'westeurope') }
$pgLocations = @($pgLocations | Select-Object -Unique)
az group create --name $resourceGroup --location $location --output none
if ($LASTEXITCODE -ne 0) { throw 'Resource group creation failed.' }
if ($pgServerName) {
    az postgres flexible-server show --resource-group $resourceGroup --name $pgServerName --output none --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0) { $pgLocations = @($pgLocation) } # Existing servers cannot move regions.
}
$deploymentName = 'defender-agentic-soc-' + (Get-Date -Format 'yyyyMMddHHmmss')
$connectionPlan = Get-ConnectionPlan
$appInsightsConnectionName = 'application-insights'
$projectConnectionsUrl = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.CognitiveServices/accounts/$foundryName/projects/$projectName/connections?api-version=2025-06-01"
$existingAppInsightsConnection = az rest --method get --url $projectConnectionsUrl --query "value[?properties.category=='AppInsights'].name | [0]" --output tsv --only-show-errors 2>$null
if ($LASTEXITCODE -eq 0 -and $existingAppInsightsConnection -and $existingAppInsightsConnection -ne 'None') {
    $appInsightsConnectionName = $existingAppInsightsConnection
    Write-Host "  Reusing Foundry App Insights connection: $appInsightsConnectionName" -ForegroundColor DarkGray
}
$appInsightsRoleAlreadyAssigned = $false
$appInsightsName = if ($fromFile['APP_INSIGHTS_NAME']) { $fromFile['APP_INSIGHTS_NAME'] } else { "appi-defender-$suffix" }
$appInsightsResourceId = "/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.Insights/components/$appInsightsName"
$publisherRoleAssignmentsJson = az role assignment list --scope $appInsightsResourceId --output json --only-show-errors 2>$null
$appInsightsRoleAlreadyAssigned = [bool]($publisherRoleAssignmentsJson -match 'Monitoring Metrics Publisher')
# Optional AI gateway path for the Defender MCP: URL in deployment.env (GATEWAY_MCP_URL), key in Key Vault
# (secret mcp-gateway-api-key). Without both, Bicep creates no gateway connection.
$gatewayMcpUrl = if ($env:GATEWAY_MCP_URL) { $env:GATEWAY_MCP_URL } else { $fromFile['GATEWAY_MCP_URL'] }
$gatewayMcpKey = $null
if ($gatewayMcpUrl -and $fromFile['KEY_VAULT_NAME']) {
    $gatewayMcpKey = az keyvault secret show --vault-name $fromFile['KEY_VAULT_NAME'] --name mcp-gateway-api-key --query value --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $gatewayMcpKey) { Write-Warning 'GATEWAY_MCP_URL is set but Key Vault secret mcp-gateway-api-key is not readable; skipping the gateway connection.'; $gatewayMcpKey = $null }
}
$baseParams = @{
  '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
  contentVersion = '1.0.0.0'
  parameters = @{
    location = @{ value = $location }
    foundryName = @{ value = $foundryName }
    functionAppName = @{ value = $functionAppName }
    projectName = @{ value = $projectName }
    mcpBuildId = @{ value = $codeHash }
    appInsightsConnectionName = @{ value = $appInsightsConnectionName }
    appInsightsRoleAlreadyAssigned = @{ value = $appInsightsRoleAlreadyAssigned }
    modelVersion = @{ value = $modelVersion }
    modelCapacity = @{ value = $modelCapacity }
    gpt6LunaCapacity = @{ value = $gpt6LunaCapacity }
    gpt6LunaVersion = @{ value = $gpt6LunaVersion }
    deployGpt6Luna = @{ value = $deployGpt6Luna }
    terraModelCapacity = @{ value = $terraModelCapacity }
    embeddingModelCapacity = @{ value = $embeddingModelCapacity }
    gpt61SolCapacity = @{ value = $gpt61SolCapacity }
    gpt61SolVersion = @{ value = $gpt61SolVersion }
    gpt61TerraCapacity = @{ value = $gpt61TerraCapacity }
    gpt61TerraVersion = @{ value = $gpt61TerraVersion }
    deployModels = @{ value = $true }
    mcpApiKey = @{ value = $apiKey }
    postgresServerName = @{ value = $pgServerName }
    postgresLocation = @{ value = $pgLocation }
    postgresSkuName = @{ value = $pgSku }
    postgresEntraAdminObjectId = @{ value = $pgAdminId }
    postgresEntraAdminName = @{ value = $pgAdminName }
    postgresEntraAdminType = @{ value = $pgAdminType }
    reportingMailboxUpn = @{ value = $reportingMailboxUpn }
    extraMcpConnections = @{ value = @($connectionPlan.ExtraMcp) }
    a2aConnections = @{ value = @($connectionPlan.A2A) }
    gatewayMcpTarget = @{ value = $(if ($gatewayMcpKey) { $gatewayMcpUrl } else { '' }) }
    gatewayMcpApiKey = @{ value = [string]$gatewayMcpKey }
    dispatcherMode = @{ value = $dispatcherMode }
    agentHarness = @{ value = $jobsHarnessForInfra }
    dispatcherMaxRunsPerDay = @{ value = $dispatcherMaxRunsPerDay }
    huntCampaignsJson = @{ value = $huntCampaignsJson }
    agentFullBlock = @{ value = $agentFullBlock }
    caseTaskWriteEnabled = @{ value = $caseTaskWriteEnabled }
    incidentCommentMaxParts = @{ value = $incidentCommentMaxParts }
    incidentMaxAiComments = @{ value = $incidentMaxAiComments }
    incidentReportAttachment = @{ value = $incidentReportAttachment }
    dispatcherInitialLookbackDays = @{ value = $dispatcherLookback }
    dispatcherParallelRuns = @{ value = $dispatcherParallel }
    dispatcherSkipAssigned = @{ value = ($dispatcherSkipAssigned -eq 'true') }
    dispatcherIncludeInformational = @{ value = ($dispatcherIncludeInformational -eq 'true') }
    incidentTagOrchestrated = @{ value = $incidentTagOrchestrated }
    sentinelWorkspaceId = @{ value = $sentinelWorkspaceId }
    sentinelHuntFallbackEnabled = @{ value = $sentinelHuntFallbackEnabled }
    ingestionAlertsEnabled = @{ value = $ingestionAlerts }
  }
}
try {
    $paramsPath = Join-Path ([IO.Path]::GetTempPath()) ('defender-params-' + [guid]::NewGuid().ToString('N') + '.json')
    $baseParams | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $paramsPath -Encoding utf8
    if ($PSVersionTable.Platform -eq 'Unix') {
        [System.IO.File]::SetUnixFileMode($paramsPath, [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
    }
    if ($ValidateOnly) {
        az deployment group validate --name $deploymentName --resource-group $resourceGroup `
            --template-file (Join-Path $repoRoot 'infra/main.bicep') --parameters "@$paramsPath" --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Azure template validation failed.' }
        az deployment group what-if --name $deploymentName --resource-group $resourceGroup `
            --template-file (Join-Path $repoRoot 'infra/main.bicep') --parameters "@$paramsPath" --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Azure what-if preview failed.' }
        Write-Host 'Validation passed; no Azure resources were changed.' -ForegroundColor Green
        return
    }
    $outputsJson = $null
    $quotaFallbackUsed = $false
    $modelsSkipped = $false
    $pgAttemptServerNames = [Collections.Generic.List[string]]::new()
    for ($pgAttempt = 0; $pgAttempt -lt $pgLocations.Count; $pgAttempt++) {
        $attemptLocation = $pgLocations[$pgAttempt]
        $attemptServer = $pgServerName
        if ($pgAttempt -gt 0) {
            $baseName = if ($pgServerName) { $pgServerName } else { "pg-defender-$suffix" }
            $attemptServer = ("$baseName-$($attemptLocation -replace '[^a-zA-Z0-9-]', '')").ToLower()
            if ($attemptServer.Length -gt 63) { $attemptServer = $attemptServer.Substring(0, 63).TrimEnd('-') }
        }
        if ($attemptServer -and -not $pgAttemptServerNames.Contains($attemptServer)) { $pgAttemptServerNames.Add($attemptServer) }
        $params = $baseParams.Clone()
        $params.parameters.postgresLocation.value = $attemptLocation
        $params.parameters.postgresServerName.value = $attemptServer
        $params.parameters.modelCapacity.value = $modelCapacity
        $params.parameters.gpt6LunaCapacity.value = $gpt6LunaCapacity
        $params.parameters.gpt6LunaVersion.value = $gpt6LunaVersion
        $params.parameters.deployGpt6Luna.value = $deployGpt6Luna
        $params.parameters.terraModelCapacity.value = $terraModelCapacity
        $params.parameters.embeddingModelCapacity.value = $embeddingModelCapacity
        $params.parameters.gpt61SolCapacity.value = $gpt61SolCapacity
        $params.parameters.gpt61SolVersion.value = $gpt61SolVersion
        $params.parameters.gpt61TerraCapacity.value = $gpt61TerraCapacity
        $params.parameters.gpt61TerraVersion.value = $gpt61TerraVersion
        $params.parameters.deployModels.value = $true
        $attemptParamsPath = Join-Path ([IO.Path]::GetTempPath()) ('defender-params-' + [guid]::NewGuid().ToString('N') + '.json')
        $params | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $attemptParamsPath -Encoding utf8
        if ($PSVersionTable.Platform -eq 'Unix') {
            [System.IO.File]::SetUnixFileMode($attemptParamsPath, [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
        }
        try {
            $deploymentName = 'defender-agentic-soc-' + (Get-Date -Format 'yyyyMMddHHmmss') + "-$pgAttempt-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
            Write-Host "Deploying infrastructure with PostgreSQL in $attemptLocation" -ForegroundColor Cyan
            $attemptOutput = az deployment group create --name $deploymentName --resource-group $resourceGroup `
                --template-file (Join-Path $repoRoot 'infra/main.bicep') --parameters "@$attemptParamsPath" --query properties.outputs --output json 2>&1
            $attemptExit = $LASTEXITCODE
        } finally {
            if (Test-Path $attemptParamsPath) { Remove-Item -LiteralPath $attemptParamsPath -Force }
        }
        if ($attemptExit -eq 0) {
            $outputsJson = az deployment group show --name $deploymentName --resource-group $resourceGroup `
                --query properties.outputs --output json --only-show-errors
            if ($LASTEXITCODE -ne 0 -or -not $outputsJson) { throw "Deployment '$deploymentName' succeeded but its outputs could not be read." }
            $pgLocation = $attemptLocation
            $pgServerName = $attemptServer
            break
        }
        $failureText = $attemptOutput | Out-String
        if ($failureText -match 'InsufficientQuota') {
            if ($quotaFallbackUsed) {
                Write-Warning 'Foundry model quota remains unavailable after retrying at the reported capacity. Continuing the infrastructure deployment without model deployments; manually check available models and deploy a supported model before publishing agents.'
                $params = $baseParams.Clone()
                $params.parameters.postgresLocation.value = $attemptLocation
                $params.parameters.postgresServerName.value = $attemptServer
                $params.parameters.modelCapacity.value = $modelCapacity
                $params.parameters.gpt6LunaCapacity.value = $gpt6LunaCapacity
                $params.parameters.gpt6LunaVersion.value = $gpt6LunaVersion
                $params.parameters.deployGpt6Luna.value = $false
                $params.parameters.terraModelCapacity.value = $terraModelCapacity
                $params.parameters.embeddingModelCapacity.value = $embeddingModelCapacity
                $params.parameters.gpt61SolCapacity.value = $gpt61SolCapacity
                $params.parameters.gpt61SolVersion.value = $gpt61SolVersion
                $params.parameters.gpt61TerraCapacity.value = $gpt61TerraCapacity
                $params.parameters.gpt61TerraVersion.value = $gpt61TerraVersion
                $params.parameters.deployModels.value = $false
                $skipParamsPath = Join-Path ([IO.Path]::GetTempPath()) ('defender-params-' + [guid]::NewGuid().ToString('N') + '.json')
                $params | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $skipParamsPath -Encoding utf8
                if ($PSVersionTable.Platform -eq 'Unix') {
                    [System.IO.File]::SetUnixFileMode($skipParamsPath, [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
                }
                try {
                    $deploymentName = 'defender-agentic-soc-' + (Get-Date -Format 'yyyyMMddHHmmss') + "-$pgAttempt-skipmodels-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
                    $skipOutput = az deployment group create --name $deploymentName --resource-group $resourceGroup `
                        --template-file (Join-Path $repoRoot 'infra/main.bicep') --parameters "@$skipParamsPath" --output json --only-show-errors 2>&1
                    $skipExit = $LASTEXITCODE
                } finally {
                    if (Test-Path $skipParamsPath) { Remove-Item -LiteralPath $skipParamsPath -Force }
                }
                if ($skipExit -ne 0) { throw "Bicep deployment failed even after skipping model deployments: $($skipOutput | Out-String)" }
                $outputsJson = az deployment group show --name $deploymentName --resource-group $resourceGroup `
                    --query properties.outputs --output json --only-show-errors
                if ($LASTEXITCODE -ne 0 -or -not $outputsJson) { throw "Deployment '$deploymentName' succeeded without model deployments, but its outputs could not be read." }
                $pgLocation = $attemptLocation
                $pgServerName = $attemptServer
                $modelsSkipped = $true
                break
            }
            $quotaMatches = [regex]::Matches($failureText, '(?is)requires\s+\d+\s+quota units,\s+but only\s+(\d+)\s+quota units are available in .*?-\s*(gpt-6\.1-sol|gpt-6\.1-terra|gpt-6-luna|gpt-5\.6-luna|gpt-5\.6-terra|text-embedding-3-small)\s+-')
            if ($quotaMatches.Count -eq 0) {
                Write-Warning 'Could not parse the model quota response; retrying once, then the final attempt will skip model deployments if quota still fails.'
                $quotaFallbackUsed = $true
                $pgAttempt--
                continue
            }
            foreach ($match in $quotaMatches) {
                $available = [int]$match.Groups[1].Value
                $model = $match.Groups[2].Value
                $currentCapacity = [int](az cognitiveservices account deployment show --resource-group $resourceGroup --name $foundryName `
                    --deployment-name $model --query sku.capacity --output tsv --only-show-errors 2>$null)
                if ($LASTEXITCODE -ne 0 -or $currentCapacity -lt 0) { $currentCapacity = 0 }
                $availableCapacity = $currentCapacity + $available
                if ($availableCapacity -lt 1) { Write-Warning "No quota is available for $model; the final retry will skip model deployments if this persists." }
                switch ($model) {
                    'gpt-5.6-luna' { if ($availableCapacity -gt 0) { $modelCapacity = [Math]::Min($modelCapacity, $availableCapacity) } }
                    'gpt-6-luna' {
                        if ($availableCapacity -gt 0) { $gpt6LunaCapacity = [Math]::Min($gpt6LunaCapacity, $availableCapacity) }
                        else { $deployGpt6Luna = $false; $modelDeploymentName = 'gpt-5.6-luna' }
                    }
                    'gpt-5.6-terra' { if ($availableCapacity -gt 0) { $terraModelCapacity = [Math]::Min($terraModelCapacity, $availableCapacity) } }
                    'text-embedding-3-small' { if ($availableCapacity -gt 0) { $embeddingModelCapacity = [Math]::Min($embeddingModelCapacity, $availableCapacity) } }
                    'gpt-6.1-sol' { if ($availableCapacity -gt 0) { $gpt61SolCapacity = [Math]::Min($gpt61SolCapacity, $availableCapacity) } }
                    'gpt-6.1-terra' { if ($availableCapacity -gt 0) { $gpt61TerraCapacity = [Math]::Min($gpt61TerraCapacity, $availableCapacity) } }
                }
            }
            $quotaFallbackUsed = $true
            Write-Warning "Model quota is below requested capacity; retrying with GPT-6 enabled=$deployGpt6Luna and capacities GPT-6=$gpt6LunaCapacity, GPT-5.6=$modelCapacity/$terraModelCapacity/$embeddingModelCapacity, GPT-6.1=$gpt61SolCapacity/$gpt61TerraCapacity."
            $pgAttempt--
            continue
        }
        if ($failureText -notmatch 'RegionalAllocationFailed|SkuNotAvailable|LocationIsOfferRestricted' -or
            $failureText -notmatch 'postgres-shared-state|Microsoft\.DBforPostgreSQL') {
            throw "Bicep deployment failed: $failureText"
        }
        if (-not $fromFile['POSTGRES_SERVER_NAME'] -and $attemptServer) {
            $failedPgState = az postgres flexible-server show --resource-group $resourceGroup --name $attemptServer `
                --query state --output tsv --only-show-errors 2>$null
            if ($LASTEXITCODE -eq 0 -and $failedPgState -and $failedPgState -notin 'Ready', 'Updating', 'Provisioning') {
                Write-Host "Removing failed PostgreSQL attempt $attemptServer before trying another region." -ForegroundColor DarkYellow
                az postgres flexible-server delete --resource-group $resourceGroup --name $attemptServer --yes --output none --only-show-errors
                if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove failed PostgreSQL attempt '$attemptServer'; it may need manual cleanup." }
            }
        }
        if ($pgAttempt -ge ($pgLocations.Count - 1)) { throw "PostgreSQL capacity exhausted in all configured regions ($($pgLocations -join ', ')): $failureText" }
        Write-Warning "PostgreSQL capacity unavailable in $attemptLocation; retrying in $($pgLocations[$pgAttempt + 1])."
    }
    if (-not $outputsJson) { throw 'Bicep deployment failed without outputs.' }
} finally {
    if (Test-Path $paramsPath) { Remove-Item -LiteralPath $paramsPath -Force }
}
$outputs = ($outputsJson -join "`n") | ConvertFrom-Json
$projectEndpoint = $outputs.projectEndpoint.value
$mcpEndpoint = $outputs.mcpEndpoint.value
$connectionName = $outputs.mcpConnectionName.value

# PostgreSQL: firewall allows only Azure services (Bicep). Create the Function's Entra role + schema 'mcp' through temporary access.
$postgresServerName = $outputs.postgresServerName.value
if (-not $fromFile['POSTGRES_SERVER_NAME']) {
    # A first-time install can inherit orphaned servers from an interrupted earlier region retry.
    # The apps now point to the successful server; remove only generated Defender PostgreSQL names.
    $otherPgServers = az postgres flexible-server list --resource-group $resourceGroup --query "[].name" --output tsv --only-show-errors
    if ($LASTEXITCODE -eq 0) {
        foreach ($otherPg in @($otherPgServers -split '[\r\n]+' | Where-Object { $_ -and $_ -ne $postgresServerName -and $_ -match '^pg-(defender|phish)-' })) {
            Write-Host "Removing unselected PostgreSQL server $otherPg; deployment uses $postgresServerName." -ForegroundColor DarkYellow
            az postgres flexible-server delete --resource-group $resourceGroup --name $otherPg --yes --output none --only-show-errors
            if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove unselected PostgreSQL server '$otherPg'; check it manually." }
        }
    } else { Write-Warning 'Could not check for extra PostgreSQL servers after deployment.' }
}
. (Join-Path $repoRoot 'infra/postgres/PostgresFirewall.ps1')
Remove-RetiredPostgresFirewallRule -ResourceGroup $resourceGroup -ServerName $postgresServerName
. (Join-Path $repoRoot 'infra/postgres/Invoke-EntraRoleSetup.ps1')
$pgDeployRule = Open-PostgresDeployAccess -ResourceGroup $resourceGroup -ServerName $postgresServerName
try {
    Invoke-EntraRoleSetup -Fqdn $outputs.postgresFqdn.value -AdminName $pgAdminName -FunctionRole $outputs.functionAppName.value `
        -FunctionObjectId $outputs.functionPrincipalId.value
    # Jobs app: own Entra login, member of the MCP role (SET ROLE), so both apps share one schema owner.
    Invoke-EntraRoleSetup -Fqdn $outputs.postgresFqdn.value -AdminName $pgAdminName -FunctionRole $outputs.dispatcherAppName.value `
        -FunctionObjectId $outputs.dispatcherPrincipalId.value -MemberOf $outputs.functionAppName.value
} finally {
    Close-PostgresDeployAccess -ResourceGroup $resourceGroup -ServerName $postgresServerName -RuleName $pgDeployRule
}

# The executing user needs Azure AI User on the project to create the agent.
$projectId = $outputs.foundryProjectResourceId.value
$deployerPrincipalId = az ad signed-in-user show --query id --output tsv 2>$null
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($deployerPrincipalId)) {
    Write-Warning 'Could not resolve the signed-in user (service principal login?). Skipping the Azure AI User assignment; the caller needs it on the project to create the agent.'
} else {
    az role assignment create --assignee-object-id $deployerPrincipalId --assignee-principal-type User --role '53ca6127-db72-4b80-b1b0-d745d6d5456d' --scope $projectId --output none  # Foundry User (formerly Azure AI User)
    if ($LASTEXITCODE -ne 0) { throw 'Azure AI User role assignment on the project failed.' }
    # Key Vault Secrets User on the vault, so later runs can reuse the MCP key instead of rotating it.
    $vaultId = az keyvault show --name $outputs.keyVaultName.value --query id --output tsv --only-show-errors
    az role assignment create --assignee-object-id $deployerPrincipalId --assignee-principal-type User --role '4633458b-17de-408a-b874-0445c86b69e6' --scope $vaultId --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Key Vault Secrets User assignment failed; the next run will rotate the MCP key.' }
}
$dispatcherAppName = $outputs.dispatcherAppName.value
}

if (-not $AgentOnly) {
if ($CodeOnly) { $dispatcherAppName = $fromFile['DISPATCHER_APP_NAME'] }
# Flex Consumption: zip deploy with remote build (Oryx installs requirements.txt) - only when the code changed.
# One package (MCP/jobs package) for both apps; the two zip deploys run in parallel (each one waits for its remote build).
$targets = @()
if ($deployCode) { $targets += [pscustomobject]@{ App = $functionAppName; Label = 'MCP Function code' } } else { Write-Host 'Function code unchanged - skipped the zip deploy.' -ForegroundColor DarkGray }
if ($deployDispatcher) { $targets += [pscustomobject]@{ App = $dispatcherAppName; Label = "Jobs app code (dispatcher mode $dispatcherMode, initial lookback $dispatcherLookback d)" } } else { Write-Host 'Jobs app code unchanged - skipped the zip deploy.' -ForegroundColor DarkGray }
if ($targets) {
    # Migrate once before either app starts the new code. The -CodeOnly path authenticates as the current
    # Entra user, which must be the configured PostgreSQL admin/member of the MCP schema-owner role.
    if (-not $pgAdminName) {
        if ($env:POSTGRES_ENTRA_ADMIN_NAME) {
            $pgAdminName = $env:POSTGRES_ENTRA_ADMIN_NAME
        } elseif ($fromFile['POSTGRES_ENTRA_ADMIN']) {
            $pgAdminName = $fromFile['POSTGRES_ENTRA_ADMIN']
        } else {
            $pgAdminName = az ad signed-in-user show --query userPrincipalName --output tsv --only-show-errors
            if ($LASTEXITCODE -ne 0 -or -not $pgAdminName) { throw 'Could not resolve the PostgreSQL Entra admin login for schema migrations. Set POSTGRES_ENTRA_ADMIN_NAME when using a service principal.' }
        }
    }
    $postgresFqdn = if ($CodeOnly) { $fromFile['POSTGRES_FQDN'] } else { $outputs.postgresFqdn.value }
    if (-not $postgresFqdn) { throw 'PostgreSQL FQDN is missing; schema migration cannot run.' }
    # Both apps share this schema. Stop both before migration so workers running the old
    # startup-DDL code cannot overlap a DDL migration. Always try to resume apps on failure.
    $appsToResume = @()
    try {
        foreach ($app in @($functionAppName, $dispatcherAppName) | Select-Object -Unique) {
            az functionapp stop --resource-group $resourceGroup --name $app --output none --only-show-errors
            if ($LASTEXITCODE -ne 0) { throw "Could not stop Function App '$app' before PostgreSQL schema migration." }
            $appsToResume += $app
        }
        if ($CodeOnly) {
            # Apply the connection budget while both apps are stopped, before the new code can start.
            $currentMax = az functionapp show --resource-group $resourceGroup --name $dispatcherAppName `
                --query 'properties.functionAppConfig.scaleAndConcurrency.maximumInstanceCount' --output tsv --only-show-errors 2>$null
            if ($LASTEXITCODE -ne 0 -or -not $currentMax) { throw 'Could not verify the dispatcher maximum instance count.' }
            if ([int]$currentMax -ne $dispatcherParallel) {
                az functionapp scale config set --resource-group $resourceGroup --name $dispatcherAppName `
                    --maximum-instance-count $dispatcherParallel --output none --only-show-errors
                if ($LASTEXITCODE -ne 0) { throw 'Could not set the dispatcher maximum instance count.' }
                $currentMax = az functionapp show --resource-group $resourceGroup --name $dispatcherAppName `
                    --query 'properties.functionAppConfig.scaleAndConcurrency.maximumInstanceCount' --output tsv --only-show-errors 2>$null
                if ($LASTEXITCODE -ne 0 -or [int]$currentMax -ne $dispatcherParallel) {
                    throw 'Dispatcher maximum instance count did not settle to the configured connection-budget cap.'
                }
                Write-Host "Dispatcher parallel runs: $dispatcherParallel" -ForegroundColor DarkGray
            }
            foreach ($app in @($functionAppName, $dispatcherAppName) | Select-Object -Unique) {
                $poolNow = @{}
                $poolSettings = az functionapp config appsettings list --resource-group $resourceGroup --name $app `
                    --query "[?name=='POSTGRES_POOL_MAX' || name=='POSTGRES_POOL_TIMEOUT_SECONDS'].{n:name,v:value}" --output json --only-show-errors 2>$null | ConvertFrom-Json
                if ($LASTEXITCODE -ne 0) { throw "Could not read PostgreSQL pool settings from Function App '$app'." }
                foreach ($x in @($poolSettings)) { if ($x) { $poolNow[$x.n] = [string]$x.v } }
                if ($poolNow['POSTGRES_POOL_MAX'] -ne '1' -or $poolNow['POSTGRES_POOL_TIMEOUT_SECONDS'] -ne '10') {
                    az functionapp config appsettings set --resource-group $resourceGroup --name $app `
                        --settings 'POSTGRES_POOL_MAX=1' 'POSTGRES_POOL_TIMEOUT_SECONDS=10' --output none --only-show-errors
                    if ($LASTEXITCODE -ne 0) { throw "Could not synchronize PostgreSQL pool settings on Function App '$app'." }
                    Write-Host "PostgreSQL pool settings synchronized on $app (max 1, checkout timeout 10s)." -ForegroundColor DarkGray
                }
            }
        }
        . (Join-Path $repoRoot 'infra/postgres/Invoke-EntraRoleSetup.ps1')
        . (Join-Path $repoRoot 'infra/postgres/PostgresFirewall.ps1')
        $pgServerForMigration = if ($CodeOnly) { $fromFile['POSTGRES_SERVER_NAME'] } else { $postgresServerName }
        if (-not $pgServerForMigration) { throw 'POSTGRES_SERVER_NAME is missing; schema migration cannot open temporary PostgreSQL access.' }
        if ($CodeOnly) { Remove-RetiredPostgresFirewallRule -ResourceGroup $resourceGroup -ServerName $pgServerForMigration }
        $pgDeployRule = Open-PostgresDeployAccess -ResourceGroup $resourceGroup -ServerName $pgServerForMigration
        try {
            Invoke-PostgresSchemaMigrations -Fqdn $postgresFqdn -AdminName $pgAdminName `
                -SchemaOwner $functionAppName -Database 'defender_mcp' -Schema 'mcp'
        } finally {
            Close-PostgresDeployAccess -ResourceGroup $resourceGroup -ServerName $pgServerForMigration -RuleName $pgDeployRule
        }

        $zip = Join-Path ([IO.Path]::GetTempPath()) ('defender-func-' + [guid]::NewGuid().ToString('N') + '.zip')
        try {
            $package = Join-Path ([IO.Path]::GetTempPath()) ('defender-package-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $package | Out-Null
            Copy-Item -Path (Join-Path $repoRoot 'mcp/defender/*') -Destination $package -Recurse -Force
            New-Item -ItemType Directory -Path (Join-Path $package 'defender_jobs') | Out-Null
            Copy-Item -Path (Join-Path $repoRoot 'functions/defender_jobs/*') -Destination (Join-Path $package 'defender_jobs') -Recurse -Force
            Compress-Archive -Path (Join-Path $package '*') -DestinationPath $zip
            $jobs = foreach ($t in $targets) {
                Start-ThreadJob -Name $t.App -ArgumentList $resourceGroup, $t.App, $zip -ScriptBlock {
                    param($rg, $app, $src)
                    $out = az functionapp deployment source config-zip --resource-group $rg --name $app --src $src --build-remote true --timeout 600 --output none 2>&1
                    $exitCode = $LASTEXITCODE
                    $outputText = $out | Out-String
                    $deferredTriggerSync = $exitCode -ne 0 -and
                        $outputText -match 'Deployment endpoint responded with status code 202' -and
                        $outputText -match 'Waiting for sync triggers'
                    [pscustomobject]@{
                        App = $app
                        Exit = $(if ($deferredTriggerSync) { 0 } else { $exitCode })
                        Output = $outputText
                        DeferredTriggerSync = $deferredTriggerSync
                    }
                }
            }
            $results = $jobs | Wait-Job | Receive-Job
            $jobs | Remove-Job
            foreach ($t in $targets) {
                $r = $results | Where-Object { $_.App -eq $t.App } | Select-Object -First 1
                if (-not $r -or $r.Exit -ne 0) { throw "$($t.Label) deployment to $($t.App) failed: $(([string]$r.Output).Trim() | Select-Object -Last 1)" }
                Write-Host "$($t.Label) deployed to $($t.App)" -ForegroundColor Green
                if ($r.DeferredTriggerSync) { Write-Host "  Trigger sync will run after $($t.App) restarts." -ForegroundColor DarkYellow }
            }
        } finally {
            if ($zip -and (Test-Path $zip)) { Remove-Item -LiteralPath $zip -Force }
            if ($package -and (Test-Path $package)) { Remove-Item -LiteralPath $package -Recurse -Force }
        }
    } finally {
        $resumeFailures = @()
        foreach ($app in $appsToResume) {
            az functionapp start --resource-group $resourceGroup --name $app --output none --only-show-errors
            if ($LASTEXITCODE -ne 0) {
                $resumeFailures += $app
                Write-Warning "Could not restart Function App '$app'; start it manually before resuming service."
            }
        }
        if ($appsToResume.Count -gt 0) {
            $subscriptionId = az account show --query id --output tsv --only-show-errors
            if ($LASTEXITCODE -ne 0 -or -not $subscriptionId) { throw 'Could not resolve the Azure subscription for Function trigger synchronization.' }
            foreach ($app in $appsToResume) {
                $ready = $false
                for ($attempt = 1; $attempt -le 12; $attempt++) {
                    $state = az functionapp list --resource-group $resourceGroup --query "[?name=='$app'].state | [0]" --output tsv --only-show-errors 2>$null
                    if ($LASTEXITCODE -eq 0 -and $state -eq 'Running') { $ready = $true; break }
                    if ($attempt -lt 12) { Start-Sleep -Seconds 5 }
                }
                if (-not $ready) { $resumeFailures += "$app did not reach Running state"; continue }
                $syncUrl = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.Web/sites/$app/syncfunctiontriggers?api-version=2022-03-01"
                $synced = $false
                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    az rest --method post --url $syncUrl --output none --only-show-errors 2>$null
                    if ($LASTEXITCODE -eq 0) { $synced = $true; break }
                    if ($attempt -lt 3) { Start-Sleep -Seconds 5 }
                }
                if (-not $synced) { $resumeFailures += "$app trigger sync" }
                if ($synced) {
                    $hostReady = $false
                    for ($attempt = 1; $attempt -le 12; $attempt++) {
                        $functionCount = az functionapp function list --resource-group $resourceGroup --name $app --query 'length(@)' --output tsv --only-show-errors 2>$null
                        $functionsReady = $LASTEXITCODE -eq 0 -and $functionCount -match '^\d+$' -and [int]$functionCount -gt 0
                        $hostStatus = 0
                        try {
                            $probe = Invoke-WebRequest -Uri "https://$app.azurewebsites.net/admin/host/status" `
                                -Method Get -TimeoutSec 10 -SkipHttpErrorCheck
                            $hostStatus = [int]$probe.StatusCode
                        } catch { $hostStatus = 0 }
                        if ($functionsReady -and $hostStatus -in 200, 401) {
                            $hostReady = $true
                            break
                        }
                        if ($attempt -lt 12) { Start-Sleep -Seconds 5 }
                    }
                    if (-not $hostReady) { $resumeFailures += "$app Functions did not become ready after trigger sync" }
                }
            }
        }
        if ($resumeFailures.Count -gt 0) {
            throw "Function deployment recovery did not complete for: $($resumeFailures -join ', ')."
        }
    }
}

if ($CodeOnly) {
    # Only the code hashes change; everything else in deployment.env stays as the last full deploy wrote it.
    $content = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -notmatch '^INCIDENT_TAG_TRIAGE=' })
    $content = $content -replace '^FUNCTION_CODE_SHA256=.*$', "FUNCTION_CODE_SHA256=$codeHash" -replace '^DISPATCHER_CODE_SHA256=.*$', "DISPATCHER_CODE_SHA256=$dispatcherCodeHash"
    if (-not ($content -match '^DISPATCHER_PARALLEL_RUNS=')) { $content += "DISPATCHER_PARALLEL_RUNS=$dispatcherParallel" }
    Set-Content -LiteralPath $envFile -Value $content -Encoding utf8
}
}

if (-not $AgentOnly -and -not $CodeOnly) {

# The MCP extension authenticates with the mcp_extension system key (x-functions-key header).
# Set it to the same value as the Key Vault secret and the Foundry connection.
$keyAttempt = 0
while ($true) {
    $keyAttempt++
    az functionapp keys set --resource-group $resourceGroup --name $functionAppName --key-type systemKeys --key-name mcp_extension --key-value $apiKey --output none --only-show-errors
    if ($LASTEXITCODE -eq 0) { break }
    if ($keyAttempt -ge 6) { throw 'Could not set the mcp_extension system key.' }
    Write-Host 'Function host not ready for key update, retrying in 20s...'
    Start-Sleep -Seconds 20
}
Write-Host "Function principal ID: $($outputs.functionPrincipalId.value) (recorded in deployment.env; scripts/permissions.ps1 picks it up)"

# Document what was deployed (names/IDs only; the MCP key stays in Key Vault). Read by scripts/teardown.ps1 and re-runs.
$functionAppId = az ad sp show --id $outputs.functionPrincipalId.value --query appId --output tsv --only-show-errors 2>$null
$tenantId = az account show --query tenantId --output tsv --only-show-errors
$envLines = [ordered]@{
    DEPLOYED_AT_UTC               = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    AZURE_TENANT_ID               = $tenantId
    AZURE_SUBSCRIPTION_ID         = $subscriptionId
    AZURE_RESOURCE_GROUP          = $resourceGroup
    LOCATION                      = $outputs.location.value
    FOUNDRY_NAME                  = $outputs.foundryName.value
    FOUNDRY_PROJECT_NAME          = $outputs.projectName.value
    FOUNDRY_PROJECT_ENDPOINT      = $projectEndpoint
    FOUNDRY_PROJECT_RESOURCE_ID   = $outputs.foundryProjectResourceId.value
    MODEL_DEPLOYMENT              = $(if ($modelsSkipped) { 'manual-required' } else { $outputs.modelDeployment.value })
    FOUNDRY_DEFAULT_AGENT_MODEL   = $defaultAgentModel
    MODEL_VERSION                 = $modelVersion
    FOUNDRY_LUNA_CAPACITY         = $modelCapacity
    FOUNDRY_GPT6_LUNA_CAPACITY    = $gpt6LunaCapacity
    FOUNDRY_GPT6_LUNA_VERSION     = $gpt6LunaVersion
    FOUNDRY_TERRA_CAPACITY        = $terraModelCapacity
    FOUNDRY_EMBEDDING_CAPACITY    = $embeddingModelCapacity
    FOUNDRY_GPT61_SOL_CAPACITY    = $gpt61SolCapacity
    FOUNDRY_GPT61_SOL_VERSION     = $gpt61SolVersion
    FOUNDRY_GPT61_TERRA_CAPACITY  = $gpt61TerraCapacity
    FOUNDRY_GPT61_TERRA_VERSION   = $gpt61TerraVersion
    MCP_CONNECTION_NAME           = $connectionName
    GATEWAY_MCP_URL               = $gatewayMcpUrl
    AGENT_NAME                    = $primaryAgent
    AGENT_HARNESS                 = $agentHarness
    CASE_TASK_WRITE_ENABLED       = $(if ($caseTaskWriteEnabled) { 'true' } else { 'false' })
    FUNCTION_APP_NAME             = $outputs.functionAppName.value
    FUNCTION_PLAN_NAME            = $outputs.planName.value
    MCP_ENDPOINT                  = $mcpEndpoint
    FUNCTION_PRINCIPAL_ID         = $outputs.functionPrincipalId.value
    FUNCTION_APP_ID               = $functionAppId
    KEY_VAULT_NAME                = $outputs.keyVaultName.value
    FUNCTION_CODE_SHA256          = $codeHash
    DISPATCHER_APP_NAME           = $dispatcherAppName
    DISPATCHER_PRINCIPAL_ID       = $outputs.dispatcherPrincipalId.value
    DISPATCHER_CODE_SHA256        = $dispatcherCodeHash
    DISPATCHER_MODE               = $dispatcherMode
    DISPATCHER_INITIAL_LOOKBACK_DAYS = $dispatcherLookback
    DISPATCHER_MAX_RUNS_PER_DAY   = $dispatcherMaxRunsPerDay
    DISPATCHER_PARALLEL_RUNS      = $dispatcherParallel
    DISPATCHER_SKIP_ASSIGNED      = $dispatcherSkipAssigned
    DISPATCHER_INCLUDE_INFORMATIONAL = $dispatcherIncludeInformational
    INGESTION_ALERTS_ENABLED      = $(if ($ingestionAlerts) { 'true' } else { 'false' })
    AGENT_FULL_BLOCK              = $(if ($agentFullBlock) { 'true' } else { 'false' })
    INFRA_SHA256                  = $infraHash
    INCIDENT_TAG_ORCHESTRATED     = $incidentTagOrchestrated
    SENTINEL_WORKSPACE_RESOURCE_ID = $sentinelWorkspaceResourceId
    SENTINEL_HUNT_FALLBACK_ENABLED = $(if ($sentinelHuntFallbackEnabled) { 'true' } else { 'false' })
    POSTGRES_SERVER_NAME          = $postgresServerName
    POSTGRES_LOCATION             = $pgLocation
    POSTGRES_SKU                  = $pgSku
    POSTGRES_FQDN                 = $outputs.postgresFqdn.value
    POSTGRES_ENTRA_ADMIN          = $pgAdminName
    STORAGE_ACCOUNT_NAME          = $outputs.storageAccountName.value
    STORAGE_IDENTITY_NAME         = $outputs.storageIdentityName.value
    APP_INSIGHTS_NAME             = $outputs.appInsightsName.value
    REPORTING_MAILBOX_UPN         = $reportingMailboxUpn
    EXCHANGE_SCOPE_NAME           = 'DefenderAgenticSOC-ReportingMailbox'
    EXCHANGE_ROLE_ASSIGNMENT_NAME = 'DefenderAgenticSOC-ReportingMailbox-MailRead'
}
# Written by scripts/deploy-logicapp.ps1; keep them across full re-deploys.
foreach ($k in 'LOGIC_APP_NAME', 'LOGIC_APP_RUN_NAME', 'LOGIC_APP_MANUAL_NAME', 'LOGIC_APP_SENTINEL_NAME') { if ($fromFile[$k]) { $envLines[$k] = $fromFile[$k] } }
$content = @('# Written by scripts/deploy.ps1 - resource names of this deployment (no secrets). Used by scripts/teardown.ps1 and re-runs.')
$content += $envLines.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
Set-Content -LiteralPath $envFile -Value $content -Encoding utf8
Write-Host "Wrote $envFile" -ForegroundColor DarkGray
}

# The MCP-only healthz HTTP route uses Function authorization. Keep a separate named Function key for it;
# the MCP extension's system key is not valid for ordinary HTTP triggers.
if (-not $AgentOnly) {
    $healthKeys = az functionapp keys list --resource-group $resourceGroup --name $functionAppName --output json --only-show-errors 2>$null | ConvertFrom-Json
    $healthKeyExists = $LASTEXITCODE -eq 0 -and $healthKeys.functionKeys.'mcp-healthz'
    if (-not $healthKeyExists -or -not $fromFile['HEALTHZ_FUNCTION_KEY_NAME']) {
        az functionapp keys set --resource-group $resourceGroup --name $functionAppName --key-type functionKeys `
            --key-name mcp-healthz --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Could not configure the protected healthz Function key.' }
        Write-Host 'Created protected /api/healthz Function key mcp-healthz.' -ForegroundColor DarkGray
    }
    $healthKeyLine = 'HEALTHZ_FUNCTION_KEY_NAME=mcp-healthz'
    $content = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -notmatch '^HEALTHZ_FUNCTION_KEY_NAME=' }) + $healthKeyLine
    Set-Content -LiteralPath $envFile -Value $content -Encoding utf8
}

# Foundry caches the MCP tool list per agent version. A new agent version is needed only when what the agent
# sees changes: its definition (instructions, model, MCP tool config), its description, or the MCP tool
# definitions (the TOOLS list in function_app.py: names, descriptions, schemas). Pure handler-code changes do
# not change the tool list, so they keep the existing agent versions.
function Get-ShortHash([string]$Text) { ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').Substring(0, 16).ToLower() }
$functionSource = Get-Content -LiteralPath (Join-Path $repoRoot 'mcp/defender/function_app.py') -Raw
$toolsBlock = [regex]::Match($functionSource, '(?ms)^TOOLS = \[.*?^\]$')
if (-not $toolsBlock.Success) { throw 'Could not find the TOOLS list in mcp/defender/function_app.py (needed for the agent tool fingerprint).' }
$campaignToolSchemas = [regex]::Match($functionSource, '(?ms)^CAMPAIGN_ID_TOOL_PROPERTIES = \{.*?^\}\s*CAMPAIGN_QUERY_TOOL_PROPERTIES = \{.*?^\}\s*TOOL_SCHEMA_EXTENSIONS = \[.*?^\]$')
if (-not $campaignToolSchemas.Success) { throw 'Could not find campaign MCP tool schema extensions (needed for the agent tool fingerprint).' }
$mcpToolsHash = Get-ShortHash (($toolsBlock.Value + "`n" + $campaignToolSchemas.Value) -replace '\r\n', "`n")

# Latest published version of an agent with its metadata, or $null if the agent does not exist or cannot be read.
# One Foundry token for the agent step (az account get-access-token costs 2-3 s per call); refreshed after 30 minutes
# or on request (-Force, used after a 401/403 retry).
$script:foundryToken = $null; $script:foundryTokenAt = [datetime]::MinValue
function Get-CachedFoundryToken([switch]$Force) {
    if ($Force -or -not $script:foundryToken -or ((Get-Date) - $script:foundryTokenAt).TotalMinutes -gt 30) {
        $t = az account get-access-token --scope 'https://ai.azure.com/.default' --query accessToken --output tsv
        if ($LASTEXITCODE -ne 0 -or -not $t) { return $null }
        $script:foundryToken = $t; $script:foundryTokenAt = Get-Date
    }
    return $script:foundryToken
}

function Get-ProjectModelDeployments {
    $token = Get-CachedFoundryToken
    if (-not $token) { throw 'Could not get a Foundry access token for model deployment preflight; no agent changes were made.' }
    $projectUri = [uri]$projectEndpoint
    $url = "$projectEndpoint/deployments?api-version=v1&deploymentType=ModelDeployment"
    $deployments = @{}
    $seen = @{}
    for ($pageNumber = 0; $url; $pageNumber++) {
        if ($pageNumber -ge 100) { throw 'Foundry project deployment listing exceeded 100 pages; no agent changes were made.' }
        $uri = [uri]$url
        if ($uri.Scheme -ne 'https' -or $uri.Host -ne $projectUri.Host -or
            -not $uri.AbsolutePath.StartsWith($projectUri.AbsolutePath.TrimEnd('/') + '/', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Foundry project returned an invalid deployment pagination link; no agent changes were made.'
        }
        if ($seen.ContainsKey($uri.AbsoluteUri)) { throw 'Foundry project deployment listing repeated a pagination link; no agent changes were made.' }
        $seen[$uri.AbsoluteUri] = $true
        try {
            $page = Invoke-RestMethod -Method Get -Uri $uri.AbsoluteUri -Headers @{ Authorization = "Bearer $token"; Accept = 'application/json' }
        } catch {
            $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 'unknown' }
            throw "Could not read model deployments from the selected Foundry project (HTTP $status); no agent changes were made."
        }
        if (-not $page -or -not ($page.PSObject.Properties.Name -contains 'value') -or $null -eq $page.value) {
            throw 'Foundry project returned an invalid model deployment list; no agent changes were made.'
        }
        foreach ($deployment in @($page.value)) {
            if ($deployment.type -ne 'ModelDeployment' -or [string]::IsNullOrWhiteSpace([string]$deployment.name)) { continue }
            $deployments[[string]$deployment.name] = $deployment
        }
        $url = [string]$page.nextLink
    }
    return $deployments
}

function Assert-SelectedAgentModels {
    if (-not $selectedAgents -or $selectedAgents.Count -eq 0) { return }
    $deployments = Get-ProjectModelDeployments
    $errors = @()
    foreach ($a in $selectedAgents) {
        $modelName = Get-EffectiveAgentModel $a
        if (-not $deployments.ContainsKey($modelName)) {
            $errors += "$($a.Name) -> '$modelName' is not deployed in the selected Foundry project"
            continue
        }
        $chatCapability = [string]$deployments[$modelName].capabilities.chat_completion
        if ($chatCapability -notmatch '^(?i:true|1)$') {
            $errors += "$($a.Name) -> '$modelName' is deployed but does not advertise chat_completion support"
        }
    }
    if ($errors.Count -gt 0) {
        throw "Agent model preflight failed:`n - $($errors -join "`n - ")`nNo agent changes were made. Deploy a compatible model in this Foundry project or correct the selected agent configuration."
    }
    Write-Host 'Agent model preflight passed:' -ForegroundColor Green
    foreach ($a in $selectedAgents) { Write-Host "  $($a.Name) -> $(Get-EffectiveAgentModel $a)" -ForegroundColor DarkGray }
}

if (-not $modelsSkipped) { Assert-SelectedAgentModels }
if ($ValidateAgentModels) {
    Write-Host 'Model validation passed; no Azure resources or Foundry agents were changed.' -ForegroundColor Green
    return
}

function Get-LatestAgentVersion([string]$Name) {
    try {
        $token = Get-CachedFoundryToken
        if (-not $token) { return $null }
        $agent = Invoke-RestMethod -Method Get -Uri "$projectEndpoint/agents/$($Name)?api-version=v1" -Headers @{ Authorization = "Bearer $token"; 'Foundry-Features' = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview' }
        return $agent.versions.latest
    } catch { return $null }
}

# Instructions: agents/<purpose>/<instructions>; '<!-- include: <file> -->' markers resolve from the agent folder,
# then agents/_shared (e.g. memory-protocol.md), so every agent gets the same memory protocol.
function Get-AgentInstructions($AgentInfo) {
    $file = if ($AgentInfo.Spec.instructions) { $AgentInfo.Spec.instructions } else { 'instructions.md' }
    $path = Join-Path $AgentInfo.Path $file
    if (-not (Test-Path -LiteralPath $path)) { throw "agents/$($AgentInfo.Folder)/$file not found." }
    $text = Get-Content -LiteralPath $path -Raw
    $text = [regex]::Replace($text, '(?m)^<!-- include: ([A-Za-z0-9._-]+\.md) -->\r?$', {
        param($m)
        foreach ($dir in @($AgentInfo.Path, (Join-Path $agentsRoot '_shared'))) {
            $candidate = Join-Path $dir $m.Groups[1].Value
            if (Test-Path -LiteralPath $candidate) { return (Get-Content -LiteralPath $candidate -Raw).TrimEnd() }
        }
        throw "Included instruction file '$($m.Groups[1].Value)' not found for agent $($AgentInfo.Name)."
    })
    if ($text -match '<!-- include:') { throw "Unresolved include marker in agents/$($AgentInfo.Folder)/$file." }
    return $text
}

# Scenario policies from every agent.json (not only the selected ones, so publishing one agent never drops
# another agent's policy) go into the Function setting MCP_SCENARIO_POLICIES, keyed like scenarios.py names them.
function ConvertTo-ScenarioName([string]$Name) { ($Name.Trim().ToLower() -replace '[^a-z0-9._-]+', '-').Trim('-') }
$policies = [ordered]@{}
# revision = hash of everything that shapes the agent's behavior (assembled instructions incl. shared includes,
# model, MCP tool config). A changed revision makes completed investigations of that agent rerun; a pure code
# deploy keeps it, so it does not.
foreach ($a in ($allAgents | Sort-Object Name)) {
    $behavior = [ordered]@{ instructions = (Get-AgentInstructions $a); model = (Get-EffectiveAgentModel $a); mcp = $a.Spec.mcp }
    if ($a.Spec.extra_mcp) { $behavior['extra_mcp'] = $a.Spec.extra_mcp }   # only when set, so other agents keep their revision
    if ($a.Spec.a2a_agents) { $behavior['a2a_agents'] = @($a.Spec.a2a_agents) }
    $effectiveHarness = Get-EffectiveAgentHarness $a
    $behavior['harness'] = $effectiveHarness
    if ($effectiveHarness -eq 'copilot') { $behavior['harness_tools'] = @($a.Spec.harness_tools | Where-Object { $_ }) }
    $behavior = $behavior | ConvertTo-Json -Depth 8 -Compress
    $revision = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($behavior))) -replace '-', '').Substring(0, 16).ToLower()
    $policy = [ordered]@{}
    if ($a.Spec.scenario_policy) { foreach ($prop in $a.Spec.scenario_policy.PSObject.Properties) { $policy[$prop.Name] = $prop.Value } }
    $policy['revision'] = $revision
    $scenarioName = if ($a.Spec.scenario) { [string]$a.Spec.scenario } else { ConvertTo-ScenarioName $a.Name }
    $policies[$scenarioName] = $policy
}
$policyJson = if ($policies.Count) { $policies | ConvertTo-Json -Depth 6 -Compress } else { '' }
$currentPolicy = az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
    --query "[?name=='MCP_SCENARIO_POLICIES'].value | [0]" --output tsv --only-show-errors 2>$null
$settingsChanged = $false
if ($CodeOnly) {
    $currentAppSettings = @(az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
        --output json --only-show-errors 2>$null | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the Function App settings.' }
    $runtimeSettings = [ordered]@{ MCP_SERVICE_AUTHOR = 'defender-agentic-soc'; MCP_BUILD_ID = $codeHash
                                   AGENT_FULL_BLOCK = $(if ($agentFullBlock) { 'true' } else { 'false' })
                                   CASE_TASK_WRITE_ENABLED = $(if ($caseTaskWriteEnabled) { 'true' } else { 'false' })
                                   INCIDENT_COMMENT_MAX_PARTS = [string]$incidentCommentMaxParts
                                   INCIDENT_MAX_AI_COMMENTS = [string]$incidentMaxAiComments
                                   INCIDENT_REPORT_ATTACHMENT = $(if ($incidentReportAttachment) { 'true' } else { 'false' })
                                   SENTINEL_WORKSPACE_ID = $sentinelWorkspaceId
                                   SENTINEL_HUNT_FALLBACK_ENABLED = $(if ($sentinelHuntFallbackEnabled) { 'true' } else { 'false' }) }
    $reportingMailboxTarget = $null
    if ($ReportingMailbox -eq '-' -or $env:REPORTING_MAILBOX_UPN -eq '-' -or $fromFile['REPORTING_MAILBOX_UPN'] -eq '-') {
        $reportingMailboxTarget = ''
    } elseif ($ReportingMailbox) {
        $reportingMailboxTarget = $ReportingMailbox
    } elseif (-not [string]::IsNullOrWhiteSpace($env:REPORTING_MAILBOX_UPN)) {
        $reportingMailboxTarget = $env:REPORTING_MAILBOX_UPN
    } elseif (-not [string]::IsNullOrWhiteSpace([string]$fromFile['REPORTING_MAILBOX_UPN'])) {
        $reportingMailboxTarget = [string]$fromFile['REPORTING_MAILBOX_UPN']
    }
    if ($null -ne $reportingMailboxTarget) {
        if ($reportingMailboxTarget -and $reportingMailboxTarget -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
            throw "Reporting mailbox '$reportingMailboxTarget' doesn't look like a UPN / email address."
        }
        $runtimeSettings['REPORTING_MAILBOX_UPN'] = $reportingMailboxTarget
    }
    $settingsToSet = @()
    foreach ($settingName in $runtimeSettings.Keys) {
        $current = $currentAppSettings | Where-Object name -eq $settingName | Select-Object -First 1
        if ([string]$current.value -ne [string]$runtimeSettings[$settingName]) {
            $settingsToSet += "${settingName}=$($runtimeSettings[$settingName])"
        }
    }
    if ($settingsToSet.Count -gt 0) {
        az functionapp config appsettings set --resource-group $resourceGroup --name $functionAppName `
            --settings $settingsToSet --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Could not synchronize runtime app settings on the Function App.' }
        Write-Host 'Runtime app settings synchronized.' -ForegroundColor DarkGray
        $settingsChanged = $true
    }
}
$currentTagsJson = az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
    --query "[?name=='INCIDENT_TAG_TRIAGE' || name=='INCIDENT_TAG_ORCHESTRATED'].{n:name,v:value}" --output json --only-show-errors 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Could not read incident tag settings; refusing to deploy without verifying the retired setting.' }
$currentTags = @($currentTagsJson | ConvertFrom-Json)
$tagNow = @{}; foreach ($x in @($currentTags)) { if ($x) { $tagNow[$x.n] = $x.v } }
if ($tagNow['INCIDENT_TAG_ORCHESTRATED'] -ne $incidentTagOrchestrated) {
    az functionapp config appsettings set --resource-group $resourceGroup --name $functionAppName `
        --settings "INCIDENT_TAG_ORCHESTRATED=$incidentTagOrchestrated" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the orchestrator incident tag on the Function App.' }
    Write-Host "Orchestrator incident tag: $incidentTagOrchestrated" -ForegroundColor DarkGray
    $settingsChanged = $true
}
if ($tagNow.ContainsKey('INCIDENT_TAG_TRIAGE')) {
    az functionapp config appsettings delete --resource-group $resourceGroup --name $functionAppName `
        --setting-names INCIDENT_TAG_TRIAGE --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove the retired INCIDENT_TAG_TRIAGE setting from the Function App.' }
    $remainingRetiredTag = az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
        --query "[?name=='INCIDENT_TAG_TRIAGE'].name | [0]" --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0 -or $remainingRetiredTag) { throw 'The retired INCIDENT_TAG_TRIAGE setting is still present or could not be verified after deletion.' }
    Write-Host 'Removed retired INCIDENT_TAG_TRIAGE setting from the Function App.' -ForegroundColor DarkGray
    $settingsChanged = $true
}
# Jobs app settings that change without Bicep (-CodeOnly): Sentinel workspace, ingestion alerts, full block, daily dispatcher limit, scheduled hunter route, AI-comment cap.
$jobsApp = if ($fromFile['DISPATCHER_APP_NAME']) { $fromFile['DISPATCHER_APP_NAME'] } else { $null }
if ($jobsApp -and $CodeOnly) {   # a full deploy sets them through Bicep
    $jobsNow = @{}
    foreach ($x in @(az functionapp config appsettings list --resource-group $resourceGroup --name $jobsApp `
            --query "[?name=='SENTINEL_WORKSPACE_ID' || name=='INGESTION_ALERTS_ENABLED' || name=='AGENT_FULL_BLOCK' || name=='DISPATCHER_MAX_RUNS_PER_DAY' || name=='THREAT_HUNTER_AGENT' || name=='MCP_HUNT_CAMPAIGNS' || name=='INCIDENT_MAX_AI_COMMENTS'].{n:name,v:value}" --output json --only-show-errors 2>$null | ConvertFrom-Json)) { if ($x) { $jobsNow[$x.n] = [string]$x.v } }
    $alertsValue = $(if ($ingestionAlerts) { 'True' } else { 'False' })
    $agentFullBlockValue = $(if ($agentFullBlock) { 'True' } else { 'False' })
    if ([string]$jobsNow['SENTINEL_WORKSPACE_ID'] -ne $sentinelWorkspaceId -or [string]$jobsNow['INGESTION_ALERTS_ENABLED'] -ne $alertsValue -or [string]$jobsNow['AGENT_FULL_BLOCK'] -ne $agentFullBlockValue -or [string]$jobsNow['DISPATCHER_MAX_RUNS_PER_DAY'] -ne $dispatcherMaxRunsPerDay -or [string]$jobsNow['THREAT_HUNTER_AGENT'] -ne 'ps-hunting-orchestrator' -or [string]$jobsNow['MCP_HUNT_CAMPAIGNS'] -ne $huntCampaignsJson -or [string]$jobsNow['INCIDENT_MAX_AI_COMMENTS'] -ne [string]$incidentMaxAiComments) {
        az functionapp config appsettings set --resource-group $resourceGroup --name $jobsApp `
            --settings "SENTINEL_WORKSPACE_ID=$sentinelWorkspaceId" "INGESTION_ALERTS_ENABLED=$alertsValue" "AGENT_FULL_BLOCK=$agentFullBlockValue" "DISPATCHER_MAX_RUNS_PER_DAY=$dispatcherMaxRunsPerDay" "THREAT_HUNTER_AGENT=ps-hunting-orchestrator" "MCP_HUNT_CAMPAIGNS=$huntCampaignsJson" "INCIDENT_MAX_AI_COMMENTS=$incidentMaxAiComments" --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Could not set the jobs app settings.' }
        else { Write-Host "Jobs app: Sentinel workspace $(if ($sentinelWorkspaceId) { $sentinelWorkspaceId } else { 'not configured' }), ingestion alerts $alertsValue" -ForegroundColor DarkGray }
    }
}
if ($policyJson -and $policyJson -ne $currentPolicy) {
    az functionapp config appsettings set --resource-group $resourceGroup --name $functionAppName `
        --settings "MCP_SCENARIO_POLICIES=$policyJson" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not set MCP_SCENARIO_POLICIES on the Function App.' }
    Write-Host "Scenario policies updated for: $(($policies.Keys) -join ', ')" -ForegroundColor DarkGray
    $settingsChanged = $true
}
$currentCampaigns = az functionapp config appsettings list --resource-group $resourceGroup --name $functionAppName `
    --query "[?name=='MCP_HUNT_CAMPAIGNS'].value | [0]" --output tsv --only-show-errors 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Could not read MCP_HUNT_CAMPAIGNS from the Function App.' }
if ($currentCampaigns) {
    try { $previousCampaigns = $currentCampaigns | ConvertFrom-Json -AsHashtable }
    catch { throw 'Existing MCP_HUNT_CAMPAIGNS is invalid JSON; refusing to replace the campaign gate.' }
    foreach ($campaignFile in (Get-ChildItem -LiteralPath $campaignRoot -Filter '*.json' -File -Recurse)) {
        $manifest = Read-CampaignManifest $campaignFile.FullName
        $campaignId = [string]$manifest.campaign_id
        if (-not $previousCampaigns.ContainsKey($campaignId)) { continue }
        $previous = $previousCampaigns[$campaignId]
        $oldEnd = [DateTimeOffset]::Parse([string]$previous.ends_at).ToUniversalTime()
        $newEnd = [DateTimeOffset]::Parse([string]$manifest.ends_at).ToUniversalTime()
        $reactivated = [string]$previous.status -eq 'expired' -and [string]$manifest.status -eq 'active'
        if ($newEnd -gt $oldEnd -or $reactivated) {
            $approvedExtension = @($manifest.extensions | Where-Object {
                try { [DateTimeOffset]::Parse([string]$_.approved_at).ToUniversalTime() -le [DateTimeOffset]::UtcNow -and
                      [DateTimeOffset]::Parse([string]$_.old_ends_at).ToUniversalTime() -eq $oldEnd -and
                      [DateTimeOffset]::Parse([string]$_.new_ends_at).ToUniversalTime() -eq $newEnd } catch { $false }
            })
            if ($approvedExtension.Count -eq 0 -or -not $approvedExtension[0].approved_by -or
                -not $approvedExtension[0].reason -or ([string]$approvedExtension[0].reason).Length -lt 10) {
                throw "Extending or reactivating campaign '$campaignId' requires a dated extension record naming an approver and reason."
            }
        }
    }
}
if ([string]$currentCampaigns -ne [string]$huntCampaignsJson) {
    az functionapp config appsettings set --resource-group $resourceGroup --name $functionAppName `
        --settings "MCP_HUNT_CAMPAIGNS=$huntCampaignsJson" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not synchronize temporary hunt campaign definitions.' }
    Write-Host "Temporary hunt campaign definitions synchronized ($($campaigns.Count) campaigns)." -ForegroundColor DarkGray
    $settingsChanged = $true
}
if ($agentFullBlock) {
    $routineToken = Get-CachedFoundryToken
    if (-not $routineToken) { throw 'AGENT_FULL_BLOCK is enabled, but campaign routines could not be paused because a Foundry token was unavailable.' }
    $routineHeaders = @{ Authorization = "Bearer $routineToken" }
    $routinePage = "$projectEndpoint/routines?api-version=v1&limit=100"
    while ($routinePage) {
        if (-not $routinePage.StartsWith("$projectEndpoint/routines?", [StringComparison]::OrdinalIgnoreCase)) { throw 'Foundry returned an unexpected routine-list continuation URL; campaign routines may still be active.' }
        $routineListing = Invoke-RestMethod -Method Get -Uri $routinePage -Headers $routineHeaders
        foreach ($routine in @($routineListing.data)) {
            if ([string]$routine.name -like 'hc-*' -and $routine.enabled) {
                $paused = Invoke-RestMethod -Method Post -Uri "$projectEndpoint/routines/$($routine.name):disable`?api-version=v1" -Headers $routineHeaders
                if ($paused.enabled) { throw "AGENT_FULL_BLOCK is enabled, but Foundry routine '$($routine.name)' remains enabled." }
            }
        }
        $routinePage = [string]$routineListing.next_link
    }
}

# After a code deploy or a settings change, wait until every Function instance serves the same tool list:
# Foundry caches the tool list per agent version, so publishing during a rollout can freeze an outdated schema.
# The agents' tool fingerprint comes from the tool list the deployed Function serves (live), not from the local
# source: code edited during a deploy, or a deploy from another checkout, must still force new agent versions.
. (Join-Path $repoRoot 'infra/Wait-McpRollout.ps1')
$waitKey = if ($apiKey) { $apiKey } else {
    $vault = if ($fromFile['KEY_VAULT_NAME']) { $fromFile['KEY_VAULT_NAME'] } else { az keyvault list --resource-group $resourceGroup --query "[0].name" --output tsv --only-show-errors }
    az keyvault secret show --vault-name $vault --name mcp-api-key --query value --output tsv --only-show-errors 2>$null }
$liveToolsHash = $null
if ($waitKey) {
    if ((-not $AgentOnly -and $deployCode) -or $settingsChanged) {
        $liveToolsHash = Wait-McpRollout -McpEndpoint $mcpEndpoint -ApiKey $waitKey
    } else {
        try { $liveToolsHash = Get-McpToolsHash -McpEndpoint $mcpEndpoint -ApiKey $waitKey } catch { $liveToolsHash = $null }
    }
} else { Write-Warning 'MCP key not readable; publishing without waiting for the rollout.' }
$waitKey = $null
if ($liveToolsHash) {
    $mcpToolsHash = "live-$liveToolsHash"
} else {
    Write-Warning "Could not read the deployed MCP tool list; using the local TOOLS fingerprint ($mcpToolsHash). If the deployed code differs, re-run with -ForceAgents."
}

# --- A2A: specialists expose an agent card, orchestrators call them through RemoteA2A connections -----------
# agent.json 'a2a_card'   -> incoming A2A enabled on that agent with this card (description, skills).
# agent.json 'a2a_agents' -> one RemoteA2A project connection + 'a2a' tool per target (folder or agent name).
#                            The connection uses the orchestrator's own agent identity (AgenticIdentityToken), which
#                            gets 'Foundry Agent Consumer' on each target agent only, not on the whole project.
$projectArmId = "/subscriptions/$subscriptionId/resourceGroups/$resourceGroup/providers/Microsoft.CognitiveServices/accounts/$foundryName/projects/$projectName"
$foundryAgentConsumerRole = 'eed3b665-ab3a-47b6-8f48-c9382fb1dad6'

function Get-FoundryToken { $t = Get-CachedFoundryToken; if (-not $t) { throw 'Could not get a Foundry access token.' }; $t }

function Resolve-A2ATarget($Ref, $Caller) {
    $target = $allAgents | Where-Object { $_.Folder -eq $Ref -or $_.Name -eq $Ref } | Select-Object -First 1
    if (-not $target) { throw "agents/$($Caller.Folder)/agent.json: a2a_agents entry '$Ref' not found under agents/." }
    if (-not $target.Spec.a2a_card) { throw "agents/$($target.Folder)/agent.json needs an 'a2a_card' to be called by $($Caller.Name)." }
    $target
}

$a2aEnabled = @{}   # agents whose card was set in this run (a target can be touched by several orchestrators)
function Enable-IncomingA2A($AgentInfo) {
    if ($a2aEnabled[$AgentInfo.Name]) { return }
    $card = $AgentInfo.Spec.a2a_card
    $body = [ordered]@{
        agent_card = [ordered]@{ description = [string]$card.description; version = '1.0'; skills = @($card.skills) }
        agent_endpoint = @{ protocol_configuration = @{ responses = @{}; a2a = @{} } }
    } | ConvertTo-Json -Depth 8
    try {
        Invoke-RestMethod -Method Patch -Uri "$projectEndpoint/agents/$($AgentInfo.Name)?api-version=v1" -Headers @{ Authorization = "Bearer $(Get-FoundryToken)"; 'Foundry-Features' = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview' } -ContentType 'application/json' -Body $body | Out-Null
    } catch { throw "Enabling incoming A2A on $($AgentInfo.Name) failed ($([int]$_.Exception.Response.StatusCode)): $($_.ErrorDetails.Message)" }
    $a2aEnabled[$AgentInfo.Name] = $true
    Write-Host "  A2A endpoint + agent card set on $($AgentInfo.Name)" -ForegroundColor DarkGray
}

# Connections are created by Bicep (infra/foundry-project): scripts/deploy.ps1 passes the lists built from agent.json
# (Get-ConnectionPlan). Here they are only referenced; with -AgentOnly (no Bicep run) a missing one stops the run.
$checkedConnections = @{}
function Assert-Connection([string]$Name) {
    if ($checkedConnections[$Name]) { return $Name }
    $null = az rest --method get --url "https://management.azure.com$projectArmId/connections/$($Name)?api-version=2025-04-01-preview" --output none --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Project connection '$Name' does not exist. Run a full ./scripts/deploy.ps1 so Bicep creates it (agent.json changes to extra_mcp or a2a_agents need the Bicep step)." }
    $checkedConnections[$Name] = $true
    $Name
}
function Set-A2AConnection($Target) { Assert-Connection (Get-A2AConnectionName $Target) }
function Set-McpConnection($Entry) { Assert-Connection (Get-ExtraMcpConnectionName $Entry) }

# Principal (object) ID of an agent's own identity (instance_identity); $null if the service does not return it.
function Get-AgentPrincipalId([string]$Name) {
    $agent = Invoke-RestMethod -Method Get -Uri "$projectEndpoint/agents/$($Name)?api-version=v1" -Headers @{ Authorization = "Bearer $(Get-FoundryToken)"; 'Foundry-Features' = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview' }
    foreach ($id in @($agent.instance_identity, $agent.versions.latest.instance_identity, $agent.agent_identity)) {
        if (-not $id) { continue }
        foreach ($field in 'principal_id', 'principalId', 'object_id', 'objectId') { if ($id.$field) { return [string]$id.$field } }
    }
    $null
}

function Grant-A2AConsumer($Caller, $Targets) {
    $principalId = Get-AgentPrincipalId $Caller.Name
    foreach ($t in $Targets) {
        $scope = "$projectArmId/agents/$($t.Name)"
        if (-not $principalId) {
            Write-Warning "No instance_identity returned for $($Caller.Name). Assign manually: az role assignment create --assignee-object-id <agent-identity-object-id> --assignee-principal-type ServicePrincipal --role $foundryAgentConsumerRole --scope $scope"
            continue
        }
        $exists = az role assignment list --assignee $principalId --role $foundryAgentConsumerRole --scope $scope --query '[0].id' --output tsv --only-show-errors 2>$null
        if ($exists) { Write-Host "  [=] Foundry Agent Consumer: $($Caller.Name) -> $($t.Name)" -ForegroundColor DarkGray; continue }
        az role assignment create --assignee-object-id $principalId --assignee-principal-type ServicePrincipal --role $foundryAgentConsumerRole --scope $scope --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { Write-Warning "Foundry Agent Consumer assignment $($Caller.Name) -> $($t.Name) failed; A2A calls will return 403." }
        else { Write-Host "  [+] Foundry Agent Consumer: $($Caller.Name) -> $($t.Name) (agent scope)" -ForegroundColor Green }
    }
}

# Specialists first, orchestrators last: an orchestrator's targets must exist and accept A2A before it is wired up.
if ($modelsSkipped) {
    Write-Warning 'Skipping Foundry agent publishing because no model deployment could be created. Manually check model availability and deploy a supported model, then rerun ./scripts/deploy.ps1 -AgentOnly.'
    $selectedAgents = @()
} else {
    $raiPolicy = az resource show --ids $raiPolicyId --query id --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raiPolicy) {
        throw "RAI policy '$raiPolicyId' was not found. Agent publishing is stopped so a Copilot-harness agent is not created without its configured guardrail."
    }
    $selectedAgents = @($selectedAgents | Sort-Object @{ Expression = { if ($_.Spec.a2a_agents) { 1 } else { 0 } } }, Name)
}

$published = [ordered]@{}
foreach ($a in $selectedAgents) {
    $mcp = $a.Spec.mcp
    $tool = [ordered]@{
        type = 'mcp'
        server_label = if ($mcp.server_label) { $mcp.server_label } else { 'defender' }
        server_url = $mcpEndpoint
        project_connection_id = $connectionName
        require_approval = if ($mcp.require_approval) { $mcp.require_approval } else { 'never' }   # evidence tools are read-only
    }
    if ($mcp.allowed_tools) { $tool['allowed_tools'] = @($mcp.allowed_tools) }
    $tools = @($tool)
    # Optional extra MCP servers per agent (agent.json 'extra_mcp'), e.g. a public read-only threat feed.
    # Each gets a RemoteTool project connection (anonymous unless the entry names its own project_connection_id).
    foreach ($x in @($a.Spec.extra_mcp | Where-Object { $_ })) {
        if (-not $x.server_label -or -not $x.server_url) { throw "agents/$($a.Folder)/agent.json: every extra_mcp entry needs server_label and server_url." }
        if ($x.server_url -notmatch '^https://') { throw "agents/$($a.Folder)/agent.json: extra_mcp '$($x.server_label)' must use https." }
        $extra = [ordered]@{
            type = 'mcp'
            server_label = $x.server_label
            server_url = $x.server_url
            require_approval = if ($x.require_approval) { $x.require_approval } else { 'always' }
        }
        $extra['project_connection_id'] = if ($x.project_connection_id) { $x.project_connection_id } else { Set-McpConnection $x }
        if ($x.allowed_tools) { $extra['allowed_tools'] = @($x.allowed_tools) }
        $tools += $extra
    }
    $a2aTargets = @(foreach ($ref in @($a.Spec.a2a_agents | Where-Object { $_ })) { Resolve-A2ATarget $ref $a })
    foreach ($t in $a2aTargets) {
        Enable-IncomingA2A $t          # idempotent; also covers targets not selected in this run
        $tools += [ordered]@{ type = 'a2a'; a2a_version = '1.0'; project_connection_id = (Set-A2AConnection $t) }
    }
    foreach ($nativeTool in @($a.Spec.native_tools | Where-Object { $_ })) {
        if ([string]$nativeTool -ne 'web_search') { throw "agents/$($a.Folder)/agent.json: unsupported native tool '$nativeTool'; only 'web_search' is currently allowed." }
        $tools += [ordered]@{ type = 'web_search' }
    }
    $definition = [ordered]@{
        kind = 'prompt'
        model = Get-EffectiveAgentModel $a
        instructions = Get-AgentInstructions $a
        tools = $tools
    }
    $effectiveHarness = Get-EffectiveAgentHarness $a
    if ($effectiveHarness -eq 'copilot') { $definition['harness'] = [ordered]@{ type = 'microsoft_copilot_preview' } }
    if ($raiPolicyId) { $definition['rai_config'] = [ordered]@{ rai_policy_name = $raiPolicyId } }
    if ($effectiveHarness -eq 'copilot') {
        $harnessTools = @($a.Spec.harness_tools | Where-Object { $_ })
        if (-not $harnessTools) { $harnessTools = @('filesystem_read') }
        $definition.tools += [ordered]@{
            type = 'microsoft_copilot_toolset_preview'
            default_config = @{ enabled = $false }
            configs = @($harnessTools | ForEach-Object { [ordered]@{ name = [string]$_; enabled = $true } })
        }
    }
    # Ordered structures only: the hash must not depend on hashtable enumeration order.
    $configHash = Get-ShortHash (([ordered]@{ description = [string]$a.Spec.description; definition = $definition; mcp_tools = $mcpToolsHash } | ConvertTo-Json -Depth 10 -Compress))
    $latest = Get-LatestAgentVersion $a.Name
    if ($latest -and $latest.definition) {
        $existingHarness = if ($latest.definition.harness.type -eq 'microsoft_copilot_preview') { 'copilot' } else { 'agentframework' }
        if ($existingHarness -ne $effectiveHarness) {
            if (-not $RecreateAgentsForHarnessChange) {
                throw "Agent '$($a.Name)' is already using the '$existingHarness' harness. Foundry harness selection is immutable; rerun with -RecreateAgentsForHarnessChange to delete and recreate all agents for their configured harnesses. No agent was changed."
            }
            if ($selectedAgents.Count -ne $allAgents.Count) {
                throw 'Harness changes recreate the whole agent set; remove -Agent and rerun so A2A links are rebuilt consistently.'
            }
            $token = Get-CachedFoundryToken
            if (-not $token) { throw 'Could not get a Foundry access token to recreate agents for the harness change.' }
            Invoke-RestMethod -Method Delete -Uri "$projectEndpoint/agents/$($a.Name)?api-version=v1&force=true" `
                -Headers @{ Authorization = "Bearer $token"; 'Foundry-Features' = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview' } | Out-Null
            Write-Warning "Deleted Foundry agent '$($a.Name)' to switch its immutable harness from '$existingHarness' to '$effectiveHarness'; all its versions and sessions were removed."
            $latest = $null
        }
    }
    if (-not $ForceAgents) {
        $unchanged = $latest -and $latest.metadata -and $latest.metadata.config_hash -eq $configHash
        if ($latest -and -not $latest.metadata.config_hash -and $latest.definition) {
            # Version published before config_hash existed: compare the published definition directly (its tool
            # list was current when it was published). Any difference, or fields the service adds, publish anew.
            $toolKey = { param($t) @($t | ForEach-Object { "$($_.type)|$($_.server_label)|$($_.server_url)|$($_.project_connection_id)|$($_.require_approval)|$((@($_.allowed_tools) | Where-Object { $_ }) -join ',')" }) -join ';' }
            $unchanged = [string]$latest.description -eq [string]$a.Spec.description -and
                [string]$latest.definition.model -eq [string]$definition.model -and
                ([string]$latest.definition.instructions -replace '\r\n', "`n") -eq ([string]$definition.instructions -replace '\r\n', "`n") -and
                (($latest.definition.rai_config | ConvertTo-Json -Compress) -eq ($definition.rai_config | ConvertTo-Json -Compress)) -and
                (& $toolKey $latest.definition.tools) -eq (& $toolKey $definition.tools)
        }
        if ($unchanged) {
            $published[$a.Name] = [string]$latest.version
            Write-Host "Agent '$($a.Name)' unchanged - keeping version $($latest.version) (agents/$($a.Folder); -ForceAgents to publish anyway)" -ForegroundColor DarkGray
            if ($a.Spec.a2a_card) { Enable-IncomingA2A $a }
            if ($a2aTargets) { Grant-A2AConsumer $a $a2aTargets }
            continue
        }
    }
    $body = @{ description = [string]$a.Spec.description; metadata = @{ config_hash = $configHash; mcp_tools = $mcpToolsHash; agent_folder = $a.Folder }; definition = $definition } | ConvertTo-Json -Depth 10

    $attempt = 0
    while ($true) {
        $attempt++
        $token = Get-CachedFoundryToken -Force:($attempt -gt 1)
        if (-not $token) { throw 'Could not get a Foundry access token.' }
        $headers = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
        try {
            $headers['Foundry-Features'] = 'A2AAgents=V1Preview,MicrosoftCopilot=V1Preview'
            $created = Invoke-RestMethod -Method Post -Uri "$projectEndpoint/agents/$($a.Name)/versions?api-version=v1" -Headers $headers -Body $body
            break
        } catch {
            $status = [int]$_.Exception.Response.StatusCode
            # New role assignments can take a few minutes to apply.
            if ($status -in 401, 403 -and $attempt -lt 12) {
                Write-Host "Agent creation returned $status (role assignment still propagating?), retrying in 30s..."
                Start-Sleep -Seconds 30
                continue
            }
            throw "Agent creation failed for $($a.Name) ($status): $($_.ErrorDetails.Message)"
        }
    }
    $published[$a.Name] = [string]$created.version
    Write-Host "Agent '$($created.name)' version $($created.version) created (configuration changed) in $projectEndpoint (agents/$($a.Folder))" -ForegroundColor Green
    if ($a.Spec.a2a_card) { Enable-IncomingA2A $a }
    if ($a2aTargets) { Grant-A2AConsumer $a $a2aTargets }
}

if (Test-Path -LiteralPath $envFile) {
    # AGENTS = every published agent with its latest version; AGENT_NAME/AGENT_VERSION = the Logic App's agent.
    $known = [ordered]@{}
    foreach ($pair in (($fromFile['AGENTS'] -split ';') | Where-Object { $_ -match '^[^:]+:.+$' })) { $known[$pair.Split(':')[0]] = $pair.Split(':', 2)[1] }
    foreach ($k in $published.Keys) { $known[$k] = $published[$k] }
    $primaryVersion = if ($known[$primaryAgent]) { $known[$primaryAgent] } else { $fromFile['AGENT_VERSION'] }
    $lines = @(Get-Content -LiteralPath $envFile | Where-Object { $_ -notmatch '^AGENT_(NAME|VERSION)=|^AGENTS=' }) +
        "AGENT_NAME=$primaryAgent" + "AGENT_VERSION=$primaryVersion" + ("AGENTS=" + (($known.GetEnumerator() | ForEach-Object { "$($_.Key):$($_.Value)" }) -join ';'))
    Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8
}

# Synchronize after publishing, including -AgentOnly and -CodeOnly. AGENT_HARNESS selects the shared Jobs runtime;
# per-agent harness overrides do not change the dispatcher endpoint or request body.
if (-not $modelsSkipped) {
    # Re-read all agents; a partial publish must never switch the shared dispatcher to a different runtime.
    Assert-PublishedAgentRuntime
    $runtimeJobsApp = if ($AgentOnly) { $fromFile['DISPATCHER_APP_NAME'] } else { $dispatcherAppName }
    if ($runtimeJobsApp) {
        $currentHarness = az functionapp config appsettings list --resource-group $resourceGroup --name $runtimeJobsApp `
            --query "[?name=='AGENT_HARNESS'].value | [0]" --output tsv --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Could not read the Jobs Function agent runtime.' }
        if ($currentHarness -ne $agentHarness) {
            az functionapp config appsettings set --resource-group $resourceGroup --name $runtimeJobsApp `
                --settings "AGENT_HARNESS=$agentHarness" --output none --only-show-errors
            if ($LASTEXITCODE -ne 0) { throw 'Could not synchronize the Jobs Function agent runtime.' }
        }
        Write-Host "Jobs app invocation runtime: $agentHarness" -ForegroundColor DarkGray
    }
}

# Keep the triage Logic App (if deployed) pointed at its agent. The run workflow (LOGIC_APP_RUN_NAME) holds the
# agent name; LOGIC_APP_NAME alone is the former single workflow. It always calls the agent's current version, so
# only a different agent or project name needs a Logic App redeploy.
$logicAppName = if ($fromFile['LOGIC_APP_RUN_NAME']) { $fromFile['LOGIC_APP_RUN_NAME'] } else { $fromFile['LOGIC_APP_NAME'] }
if ($logicAppName -and $published.Contains($primaryAgent)) {
    $laParams = az resource show --resource-group $resourceGroup --name $logicAppName --resource-type Microsoft.Logic/workflows --query properties.parameters --output json --only-show-errors 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $laParams) {
        Write-Warning "Logic App '$logicAppName' from deployment.env not found - run ./scripts/deploy-logicapp.ps1 to deploy it."
    } else {
        $laAgent = $laParams.agentName.value
        $laEndpoint = $laParams.projectEndpoint.value
        if ($laAgent -ne $primaryAgent -or $laEndpoint -ne $projectEndpoint) {
            Write-Host "Logic App '$logicAppName' calls '$laAgent' ($laEndpoint) - updating it to '$primaryAgent'." -ForegroundColor Yellow
            & (Join-Path $PSScriptRoot 'deploy-logicapp.ps1') -Yes -AgentName $primaryAgent -ProjectName $projectName
        } else {
            Write-Host "Logic App '$logicAppName' already calls '$primaryAgent' (current version) - no update needed." -ForegroundColor DarkGray
        }
    }
}
Write-Host "MCP endpoint: $mcpEndpoint"
if ($modelsSkipped) { Write-Warning 'Infrastructure and MCP Functions deployed; model deployment and Foundry agents need manual model availability review.' }
if (-not $AgentOnly -and -not $CodeOnly) {
    Write-Host 'First deployment? Run ./scripts/permissions.ps1 (and optionally ./scripts/reporting-mailbox-access.ps1 -Apply) next - no IDs needed.' -ForegroundColor Yellow
    if ($mailboxSkipped) {
        Write-Host ''
        Write-Host 'Reminder: no reporting mailbox configured - list_reported_emails / get_reported_email return "not configured".' -ForegroundColor Yellow
        Write-Host '  Add it later without touching the Function settings by hand:' -ForegroundColor Yellow
        Write-Host '    ./scripts/deploy.ps1 -ReportingMailbox <reporting-mailbox-upn>' -ForegroundColor Yellow
        Write-Host '    ./scripts/reporting-mailbox-access.ps1 -Apply' -ForegroundColor Yellow
    } elseif ($reportingMailboxUpn -and $mailboxNote -ne 'kept from current app setting') {
        Write-Host "Reporting mailbox set to $reportingMailboxUpn - grant access with scripts/reporting-mailbox-access.ps1 -Apply (Exchange RBAC, 30 min-2 h to apply)." -ForegroundColor Yellow
    }
    Write-Host 'Note: MCP access uses a shared key (demo). For production switch to Entra ID auth - see README.' -ForegroundColor Yellow
}
