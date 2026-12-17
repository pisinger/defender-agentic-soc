<#
.SYNOPSIS
Syncs a campaign manifest to the MCP expiry gate and finite Foundry timer routines.
.DESCRIPTION
Each campaign occurrence is a one-shot timer, so no routine can fire after ends_at. Re-run after
editing an extension, pause, or expiry in the manifest. PostgreSQL query history is keyed by campaign_id.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ManifestPath,
    [Parameter(Mandatory)][string]$ProjectEndpoint,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$FunctionAppName,
    [Parameter(Mandatory)][string]$JobsFunctionAppName
)
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
function Read-CampaignManifest([string]$Path) {
    $json = Get-Content -LiteralPath $Path -Raw
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
        return ConvertFrom-Json -InputObject $json -DateKind String
    }
    $campaign = ConvertFrom-Json -InputObject $json
    foreach ($field in @('starts_at','ends_at','review_at')) {
        if ($campaign.$field -is [DateTime]) { $campaign.$field = $campaign.$field.ToUniversalTime().ToString('o') }
    }
    foreach ($extension in @($campaign.extensions)) {
        foreach ($field in @('approved_at','old_ends_at','new_ends_at')) {
            if ($extension.$field -is [DateTime]) { $extension.$field = $extension.$field.ToUniversalTime().ToString('o') }
        }
    }
    return $campaign
}
$manifest = Read-CampaignManifest $ManifestPath
if ([string]$manifest.campaign_id -notmatch '^[a-z0-9][a-z0-9-]{2,63}$') { throw 'campaign_id must be a lowercase slug.' }
if ([string]$manifest.agent_name -ne 'ps-hunter-campaign') { throw 'Campaigns must target ps-hunter-campaign.' }
if ($manifest.status -notin @('active','paused','expired')) { throw 'status must be active, paused, or expired.' }
try { $startsAt = [DateTimeOffset]::Parse([string]$manifest.starts_at); $endsAt = [DateTimeOffset]::Parse([string]$manifest.ends_at) }
catch { throw 'starts_at and ends_at must be ISO-8601 timestamps with an explicit UTC offset.' }
if ($endsAt -le $startsAt -or ($endsAt - $startsAt).TotalDays -gt 90) { throw 'Campaign duration must be positive and no longer than 90 days.' }
if (($manifest.interval_hours -isnot [int] -and $manifest.interval_hours -isnot [long]) -or $manifest.interval_hours -notin @(1,2,3,4,6,8,12,24)) { throw 'interval_hours must divide 24: use 1, 2, 3, 4, 6, 8, 12, or 24.' }
if ($startsAt.Second -ne 0) { throw 'starts_at must be aligned to a whole UTC minute for the recurring cron schedule.' }
if (-not $manifest.topic -or ([string]$manifest.topic).Length -gt 1200) { throw 'topic is required and must be at most 1200 characters.' }
foreach ($extension in @($manifest.extensions)) {
    try { $approvedAt = [DateTimeOffset]::Parse([string]$extension.approved_at); $oldEnd = [DateTimeOffset]::Parse([string]$extension.old_ends_at); $newEnd = [DateTimeOffset]::Parse([string]$extension.new_ends_at) }
    catch { throw 'Each extension needs ISO-8601 approved_at, old_ends_at, and new_ends_at timestamps.' }
    if ($approvedAt.ToUniversalTime() -gt [DateTimeOffset]::UtcNow -or
        -not $extension.approved_by -or [string]$extension.approved_by -notmatch '^[A-Za-z0-9 ._-]{2,100}$' -or
        -not $extension.reason -or ([string]$extension.reason).Length -lt 10 -or ([string]$extension.reason).Length -gt 500 -or $newEnd -le $oldEnd) {
        throw 'Each extension needs a past or current approval time, approver, a 10-500 character reason, and a later end date.'
    }
}
if (@($manifest.extensions).Count -gt 0 -and [DateTimeOffset]::Parse([string]$manifest.extensions[-1].new_ends_at).ToUniversalTime() -ne $endsAt.ToUniversalTime()) {
    throw 'The latest extension record new_ends_at must match the campaign ends_at.'
}
try { $projectUri = [Uri]$ProjectEndpoint } catch { throw 'ProjectEndpoint must be an absolute HTTPS Foundry project endpoint.' }
if ($projectUri.Scheme -ne 'https' -or $ProjectEndpoint -notmatch '^https://[^/]+/api/projects/[^/]+$') { throw 'ProjectEndpoint must be the HTTPS Foundry project endpoint.' }

$campaignFiles = Get-ChildItem -LiteralPath (Join-Path $repoRoot 'campaigns') -Filter '*.json' -File -Recurse
$campaignConfig = [ordered]@{}
foreach ($file in $campaignFiles) {
    $item = Read-CampaignManifest $file.FullName
    if ([string]$item.campaign_id -notmatch '^[a-z0-9][a-z0-9-]{2,63}$' -or $campaignConfig.Contains($item.campaign_id)) { throw "Invalid or duplicate campaign ID in '$($file.Name)'." }
    $campaignConfig[$item.campaign_id] = [ordered]@{ agent_name = [string]$item.agent_name; status = [string]$item.status
        starts_at = ([DateTimeOffset]::Parse([string]$item.starts_at)).ToUniversalTime().ToString('o')
        ends_at = ([DateTimeOffset]::Parse([string]$item.ends_at)).ToUniversalTime().ToString('o'); topic = [string]$item.topic }
}
$campaignJson = $campaignConfig | ConvertTo-Json -Depth 6 -Compress

$token = az account get-access-token --scope 'https://ai.azure.com/.default' --query accessToken --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0 -or -not $token) { throw 'Could not get a Foundry access token. Run az login first.' }
$headers = @{ Authorization = "Bearer $token" }
$settingsNow = az functionapp config appsettings list --resource-group $ResourceGroup --name $FunctionAppName --query "[?name=='MCP_HUNT_CAMPAIGNS'].value | [0]" --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not read MCP_HUNT_CAMPAIGNS from the MCP Function App.' }
$oldCampaigns = @{}
if ($settingsNow) { try { $oldCampaigns = $settingsNow | ConvertFrom-Json -AsHashtable } catch { throw 'Existing MCP_HUNT_CAMPAIGNS is invalid JSON; no campaign update was made.' } }
if ($oldCampaigns -and $oldCampaigns.ContainsKey([string]$manifest.campaign_id)) {
    $previous = $oldCampaigns[[string]$manifest.campaign_id]
    $oldEnd = [DateTimeOffset]::Parse([string]$previous.ends_at).ToUniversalTime()
    $newEnd = $endsAt.ToUniversalTime()
    $reactivated = [string]$previous.status -eq 'expired' -and [string]$manifest.status -eq 'active'
    if ($newEnd -gt $oldEnd -or $reactivated) {
        $audit = @($manifest.extensions | Where-Object {
            [DateTimeOffset]::Parse([string]$_.old_ends_at).ToUniversalTime() -eq $oldEnd -and
            [DateTimeOffset]::Parse([string]$_.new_ends_at).ToUniversalTime() -eq $newEnd -and
            $_.approved_by -and $_.reason -and $_.approved_at
        })
        if ($audit.Count -eq 0) { throw 'Extending or reactivating a campaign requires an extension record with dates, approver, approval time, and reason.' }
    }
}
if ([string]$settingsNow -ne [string]$campaignJson) {
    az functionapp config appsettings set --resource-group $ResourceGroup --name $FunctionAppName --settings "MCP_HUNT_CAMPAIGNS=$campaignJson" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not update the MCP campaign expiry gate.' }
}
$blockNow = az functionapp config appsettings list --resource-group $ResourceGroup --name $FunctionAppName --query "[?name=='AGENT_FULL_BLOCK'].value | [0]" --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not verify AGENT_FULL_BLOCK on the MCP Function App.' }
$globalBlocked = [string]$blockNow -eq 'true'

$idHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes([string]$manifest.campaign_id))).ToLowerInvariant().Substring(0, 10)
$routinePrefix = "hc-$idHash-"
$routineName = $routinePrefix + 'campaign'
$desired = @{}
$now = [DateTimeOffset]::UtcNow
if ($manifest.status -eq 'active' -and -not $globalBlocked) {
    $hours = @()
    for ($hour = $startsAt.Hour; $hour -lt 24; $hour += [int]$manifest.interval_hours) { $hours += $hour }
    $cron = "$($startsAt.Minute) $($hours -join ',') * * *"
    $inputText = [ordered]@{ campaign_id = [string]$manifest.campaign_id; topic = [string]$manifest.topic } | ConvertTo-Json -Compress
    $body = [ordered]@{
        description = "Temporary hunter campaign $($manifest.campaign_id); expires $($endsAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
        enabled = $true
        triggers = @{ default = @{ type = 'schedule'; cron_expression = $cron; time_zone = 'UTC' } }
        action = @{ type = 'invoke_agent_responses_api'; agent_name = [string]$manifest.agent_name; input = $inputText }
    } | ConvertTo-Json -Depth 8 -Compress
    $uri = "$($ProjectEndpoint.TrimEnd('/'))/routines/$routineName`?api-version=v1"
    $existingRoutine = $null
    try { $existingRoutine = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers }
    catch {
        if (-not ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404)) { throw }
    }
    if ($existingRoutine) {
        $existingTrigger = $existingRoutine.triggers.default
        $sameTrigger = [string]$existingTrigger.type -eq 'schedule' -and
            [string]$existingTrigger.cron_expression -eq $cron -and
            [string]$existingTrigger.time_zone -eq 'UTC'
        if (-not $sameTrigger) {
            Invoke-RestMethod -Method Delete -Uri $uri -Headers $headers | Out-Null
        }
    }
    Invoke-RestMethod -Method Put -Uri $uri -Headers $headers -ContentType 'application/json' -Body $body | Out-Null
    $desired[$routineName] = $true
}

$routines = @()
$page = "$($ProjectEndpoint.TrimEnd('/'))/routines?api-version=v1&limit=100"
while ($page) {
    if (-not $page.StartsWith("$($ProjectEndpoint.TrimEnd('/'))/routines?", [StringComparison]::OrdinalIgnoreCase)) { throw 'Foundry returned an unexpected routine-list continuation URL.' }
    $listing = Invoke-RestMethod -Method Get -Uri $page -Headers $headers
    $routines += @($listing.data)
    $page = [string]$listing.next_link
}
$deleted = 0
foreach ($routine in $routines) {
    if (-not ([string]$routine.name).StartsWith($routinePrefix, [StringComparison]::Ordinal)) { continue }
    if ($desired.ContainsKey([string]$routine.name)) { continue }
    $deleteUri = "$($ProjectEndpoint.TrimEnd('/'))/routines/$($routine.name)`?api-version=v1"
    try { Invoke-RestMethod -Method Delete -Uri $deleteUri -Headers $headers | Out-Null; $deleted++ }
    catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { continue }
        throw
    }
}
$jobsSettingsNow = az functionapp config appsettings list --resource-group $ResourceGroup --name $JobsFunctionAppName --query "[?name=='MCP_HUNT_CAMPAIGNS'].value | [0]" --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not read MCP_HUNT_CAMPAIGNS from the Jobs Function App.' }
if ([string]$jobsSettingsNow -ne [string]$campaignJson) {
    az functionapp config appsettings set --resource-group $ResourceGroup --name $JobsFunctionAppName --settings "MCP_HUNT_CAMPAIGNS=$campaignJson" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not synchronize campaign expiry metadata to the Jobs Function App.' }
}
Write-Host "Campaign $($manifest.campaign_id): synced $($desired.Count) recurring cron routine(s), deleted $deleted obsolete routines; status=$($manifest.status), full_block=$globalBlocked, cron=$(if ($desired.Count) { $cron } else { 'none' }), end=$($endsAt.ToUniversalTime().ToString('o'))."
