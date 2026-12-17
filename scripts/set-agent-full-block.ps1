param(
  [Parameter(Mandatory)]
  [ValidateSet('block', 'unblock')]
  [string]$Mode
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $repoRoot 'deployment.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw 'deployment.env is required; run scripts/deploy.ps1 first.' }

$lines = @(Get-Content -LiteralPath $envFile)
$config = @{}
foreach ($line in $lines) {
  if ($line -match '^\s*([A-Z_]+)=(.*)$') { $config[$Matches[1]] = $Matches[2].Trim() }
}
$required = @('AZURE_RESOURCE_GROUP', 'FUNCTION_APP_NAME', 'DISPATCHER_APP_NAME')
foreach ($key in $required) {
  if (-not $config[$key]) { throw "deployment.env is missing $key; run scripts/deploy.ps1 first." }
}
if ($config['AZURE_SUBSCRIPTION_ID']) {
  az account set --subscription $config['AZURE_SUBSCRIPTION_ID'] --only-show-errors
  if ($LASTEXITCODE -ne 0) { throw 'Could not select the subscription recorded in deployment.env.' }
}

$value = if ($Mode -eq 'block') { 'true' } else { 'false' }
function Set-LocalBlockValue([string]$Value) {
  $found = $false
  $updated = foreach ($line in $lines) {
    if ($line -match '^\s*AGENT_FULL_BLOCK=') { $found = $true; "AGENT_FULL_BLOCK=$Value" }
    else { $line }
  }
  if (-not $found) { $updated += "AGENT_FULL_BLOCK=$Value" }
  Set-Content -LiteralPath $envFile -Value $updated -Encoding utf8
}

# Keep the deploy file fail-closed while blocking. When unblocking, retain the current true value
# until both apps have accepted the update, so a failed half-update cannot be normalized by a deploy.
if ($Mode -eq 'block') { Set-LocalBlockValue 'true' }
$apps = if ($Mode -eq 'block') {
  @($config['DISPATCHER_APP_NAME'], $config['FUNCTION_APP_NAME'])
} else {
  @($config['FUNCTION_APP_NAME'], $config['DISPATCHER_APP_NAME'])
}
$failed = @()
foreach ($appName in $apps) {
  az functionapp config appsettings set --resource-group $config['AZURE_RESOURCE_GROUP'] --name $appName `
    --settings "AGENT_FULL_BLOCK=$value" --output none --only-show-errors
  if ($LASTEXITCODE -ne 0) { $failed += $appName }
  else { Write-Host "AGENT_FULL_BLOCK=$value set on $appName (Function App restarted)." -ForegroundColor $(if ($value -eq 'true') { 'Yellow' } else { 'Green' }) }
}

if ($failed.Count -gt 0) {
  if ($Mode -eq 'unblock') {
    foreach ($appName in @($config['DISPATCHER_APP_NAME'], $config['FUNCTION_APP_NAME'])) {
      az functionapp config appsettings set --resource-group $config['AZURE_RESOURCE_GROUP'] --name $appName `
        --settings 'AGENT_FULL_BLOCK=true' --output none --only-show-errors
      if ($LASTEXITCODE -ne 0) { Write-Warning "Could not restore the full block on $appName." }
    }
    Set-LocalBlockValue 'true'
  }
  throw "Could not update AGENT_FULL_BLOCK on: $($failed -join ', '). Check each Function App setting before relying on the block state."
}
if ($Mode -eq 'unblock') { Set-LocalBlockValue 'false' }
if ($Mode -eq 'block') {
  if (-not $config['FOUNDRY_NAME']) { throw 'MCP and Jobs apps are blocked, but FOUNDRY_NAME is missing so campaign routines could not be paused.' }
  $projectName = if ($config['FOUNDRY_PROJECT_NAME']) { $config['FOUNDRY_PROJECT_NAME'] } elseif ($config['PROJECT_NAME']) { $config['PROJECT_NAME'] } else { 'defender-agentic-soc' }
  $projectEndpoint = "https://$($config['FOUNDRY_NAME']).services.ai.azure.com/api/projects/$projectName"
  $token = az account get-access-token --scope 'https://ai.azure.com/.default' --query accessToken --output tsv --only-show-errors
  if ($LASTEXITCODE -ne 0 -or -not $token) { throw 'MCP and Jobs apps are blocked, but a Foundry token was unavailable to pause campaign routines.' }
  $headers = @{ Authorization = "Bearer $token" }
  $page = "$projectEndpoint/routines?api-version=v1&limit=100"
  while ($page) {
    if (-not $page.StartsWith("$projectEndpoint/routines?", [StringComparison]::OrdinalIgnoreCase)) { throw 'Foundry returned an unexpected routine-list continuation URL; campaign routines may still be active.' }
    $listing = Invoke-RestMethod -Method Get -Uri $page -Headers $headers
    foreach ($routine in @($listing.data)) {
      if ([string]$routine.name -like 'hc-*' -and $routine.enabled) {
        $disabledRoutine = Invoke-RestMethod -Method Post -Uri "$projectEndpoint/routines/$($routine.name):disable`?api-version=v1" -Headers $headers
        if ($disabledRoutine.enabled) { throw "MCP and Jobs apps are blocked, but Foundry routine '$($routine.name)' is still enabled." }
        Write-Host "Paused Foundry campaign routine $($routine.name)." -ForegroundColor Yellow
      }
    }
    $page = [string]$listing.next_link
  }
}
Write-Host "Agent full block is $value for MCP tool calls and automatic Jobs runs.$(if ($Mode -eq 'block') { ' Campaign routines were paused; run sync-hunt-campaign.ps1 after unblocking to resume them.' })" -ForegroundColor $(if ($value -eq 'true') { 'Yellow' } else { 'Green' })
