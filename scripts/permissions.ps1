param(
  # Object ID of the Function managed identity. Default: FUNCTION_PRINCIPAL_ID from deployment.env.
  [string]$FunctionPrincipalId,
  [guid]$CaseTaskAppId,
  [switch]$IncludeEmailSecurityReads
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
# Without -FunctionPrincipalId, take the Function managed identity from deployment.env (written by scripts/deploy.ps1).
$caseTaskOnly = $PSBoundParameters.ContainsKey('CaseTaskAppId')
if ($IncludeEmailSecurityReads -and -not $caseTaskOnly) { throw 'IncludeEmailSecurityReads requires CaseTaskAppId.' }
if ($caseTaskOnly -and $FunctionPrincipalId) { throw "Specify only one target." }
if (-not $FunctionPrincipalId -and -not $caseTaskOnly) {
  $envFile = Join-Path $repoRoot 'deployment.env'
  if (Test-Path -LiteralPath $envFile) {
    $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^\s*FUNCTION_PRINCIPAL_ID=(.+)$' } | Select-Object -First 1
    if ($line -match '^\s*FUNCTION_PRINCIPAL_ID=(.+)$') { $FunctionPrincipalId = $Matches[1].Trim() }
  }
  if (-not $FunctionPrincipalId) { throw 'No -FunctionPrincipalId given and no FUNCTION_PRINCIPAL_ID in deployment.env - run scripts/deploy.ps1 first or pass the object ID.' }
  Write-Host "Function managed identity from deployment.env: $FunctionPrincipalId" -ForegroundColor DarkGray
}
# Grants the Function managed identity its Defender XDR and Graph application roles.
# Uses the Azure CLI login (az rest) instead of the Microsoft.Graph PowerShell modules.
# Run as an Entra administrator who may assign app roles (e.g. Privileged Role Administrator).
# These roles cover the Function -> Graph leg. The Foundry -> Function leg uses a shared key in this demo;
# for production use Entra ID there too (see README 'Production: use Entra ID authentication').
# This intentionally does not grant Graph Mail.Read. Use scripts/reporting-mailbox-access.ps1
# for a separately approved Exchange Application RBAC scope limited to one mailbox.

$graph = 'https://graph.microsoft.com/v1.0'
function Invoke-Graph([string]$Method, [string]$Url, $Body) {
  $azArgs = @('rest', '--method', $Method, '--url', $Url, '--output', 'json', '--only-show-errors')
  $tmp = $null
  if ($Body) {
    # Pass the body via file to avoid shell quoting issues.
    $tmp = New-TemporaryFile
    $Body | ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $tmp -Encoding utf8
    $azArgs += @('--headers', 'Content-Type=application/json', '--body', "@$tmp")
  }
  try {
    $out = az @azArgs
    if ($LASTEXITCODE -ne 0) { throw "Graph $Method $Url failed." }
    if ($out) { ($out -join "`n") | ConvertFrom-Json } else { $null }
  } finally {
    if ($tmp) { Remove-Item -LiteralPath $tmp -Force }
  }
}

if ($caseTaskOnly) {
  $targetApp = Invoke-Graph GET "$graph/servicePrincipals(appId='$CaseTaskAppId')"
  if ($targetApp.servicePrincipalType -ne 'Application') { throw 'Expected an application service principal.' }
  $api = Invoke-Graph GET "$graph/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')"
  # Graph beta case lookup and task creation.
  $roleNames = @('CaseManagement.ReadWrite.All')
  if ($IncludeEmailSecurityReads) {
    $roleNames += 'SecurityAnalyzedMessage.Read.All' # Read analyzedEmails.
    $roleNames += 'ThreatSubmission.Read.All' # Read emailThreats submissions.
  }
  $url = "$graph/servicePrincipals/$($targetApp.id)/appRoleAssignments"
  foreach ($roleName in $roleNames) {
    $role = $api.appRoles | Where-Object { $_.value -eq $roleName -and $_.isEnabled -and $_.allowedMemberTypes -contains 'Application' }
    if (-not $role) { throw "Microsoft Graph application role unavailable: $roleName." }
    $matchesRole = { $_.resourceId -eq $api.id -and $_.appRoleId -eq $role.id }
    if (-not ((Invoke-Graph GET $url).value | Where-Object $matchesRole)) {
      $null = Invoke-Graph POST $url @{ principalId = $targetApp.id; resourceId = $api.id; appRoleId = $role.id }
    }
    if (-not ((Invoke-Graph GET $url).value | Where-Object $matchesRole)) { throw "Assignment could not be verified: $roleName." }
    Write-Host "Verified $roleName on $($targetApp.displayName)."
  }
  return
}

$tenantId = az account show --query tenantId --output tsv --only-show-errors
$account = az account show --query user.name --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Not logged in to Azure CLI. Run az login first.' }
Write-Host "Using Azure CLI login " -NoNewline; Write-Host $account -ForegroundColor Cyan -NoNewline
Write-Host " (tenant " -NoNewline; Write-Host $tenantId -ForegroundColor Cyan -NoNewline; Write-Host ")"
$assigned = 0; $skipped = 0

# Defender XDR data is read only through Microsoft Graph security APIs (runHuntingQuery, incidents).
# The legacy Microsoft Threat Protection API (api.security.microsoft.com, appId 8ee8fdad-...) is not used;
# any app roles on it are removed below to keep the identity least-privileged.
$targets = @(
  @{ AppId = '00000003-0000-0000-c000-000000000000'; Roles = @(
      'ThreatHunting.Read.All',            # POST /security/runHuntingQuery
      'SecurityIncident.Read.All',         # GET  /security/incidents/{id}?$expand=alerts
      'ThreatIntelligence.Read.All',       # TI host reputation
      'SecurityAnalyzedMessage.Read.All',  # analyzedEmails
      'ThreatSubmission.Read.All',         # emailThreats
      'SecurityAlert.Create.All',          # POST beta /security/alerts_v2/createAlert (create_hunt_alert; least privileged)
      'SecurityIncident.ReadWrite.All',    # add_incident_comment / add_incident_tags. No comment-only role exists: the MCP code allows only comments and add-only tags
      'CaseManagement.ReadWrite.All') }    # Graph beta case lookup, task creation and report attachments; tenant-wide app role
)
$legacyApiAppIds = @('8ee8fdad-f234-4243-8f3b-15c294843740', 'fc780465-2017-40d4-a0c5-307022471b92')
$mi = Invoke-Graph GET "$graph/servicePrincipals/$FunctionPrincipalId`?`$select=id,displayName"
if (-not $mi) { throw "Managed identity service principal not found: $FunctionPrincipalId" }
$existing = @((Invoke-Graph GET "$graph/servicePrincipals/$FunctionPrincipalId/appRoleAssignments").value)
Write-Host "Target identity: " -NoNewline; Write-Host "$($mi.displayName) ($FunctionPrincipalId)" -ForegroundColor Cyan

foreach ($target in $targets) {
  $filter = [uri]::EscapeDataString("appId eq '$($target.AppId)'")
  $api = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=$filter&`$select=id,appId,displayName,appRoles").value) | Select-Object -First 1
  if (-not $api) { throw "API service principal not found for appId $($target.AppId)" }
  Write-Host ""
  Write-Host "$($api.displayName)" -ForegroundColor Magenta
  foreach ($roleName in $target.Roles) {
    $role = $api.appRoles | Where-Object { $_.value -eq $roleName -and $_.allowedMemberTypes -contains 'Application' } | Select-Object -First 1
    if (-not $role) { throw "App role '$roleName' unavailable on '$($api.displayName)' in this tenant; verify current Microsoft API permissions and adjust before proceeding." }
    if ($existing | Where-Object { $_.resourceId -eq $api.id -and $_.appRoleId -eq $role.id }) {
      Write-Host "  [=] " -ForegroundColor DarkGray -NoNewline; Write-Host "$roleName" -NoNewline; Write-Host "  already assigned" -ForegroundColor DarkGray
      $skipped++
      continue
    }
    $null = Invoke-Graph POST "$graph/servicePrincipals/$FunctionPrincipalId/appRoleAssignments" @{ principalId = $FunctionPrincipalId; resourceId = $api.id; appRoleId = $role.id }
    Write-Host "  [+] " -ForegroundColor Green -NoNewline; Write-Host "$roleName" -NoNewline; Write-Host "  assigned" -ForegroundColor Green
    $assigned++
  }
}
# Remove app roles on legacy Defender APIs (Microsoft Threat Protection / WindowsDefenderATP).
$removed = 0
foreach ($legacyAppId in $legacyApiAppIds) {
  $filter = [uri]::EscapeDataString("appId eq '$legacyAppId'")
  $legacyApi = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=$filter&`$select=id,displayName,appRoles").value) | Select-Object -First 1
  if (-not $legacyApi) { continue }
  foreach ($assignment in @($existing | Where-Object { $_.resourceId -eq $legacyApi.id })) {
    $roleName = ($legacyApi.appRoles | Where-Object { $_.id -eq $assignment.appRoleId } | Select-Object -First 1).value
    $null = Invoke-Graph DELETE "$graph/servicePrincipals/$FunctionPrincipalId/appRoleAssignments/$($assignment.id)"
    Write-Host ''
    Write-Host "  [-] " -ForegroundColor Yellow -NoNewline; Write-Host "$roleName" -NoNewline; Write-Host "  removed from $($legacyApi.displayName) (legacy API, not used)" -ForegroundColor Yellow
    $removed++
  }
}

# Logic App write-back: the identity of the Logic App's -apply workflow (LOGIC_APP_NAME; not the Function) gets the only write role, so
# reading (Function) and writing (Logic App) stay separate. Skipped when no Logic App is deployed.
$envFile = Join-Path $repoRoot 'deployment.env'
$envCfg = @{}
if (Test-Path -LiteralPath $envFile) { foreach ($l in Get-Content -LiteralPath $envFile) { if ($l -match '^\s*([A-Z_]+)=(.*)$') { $envCfg[$Matches[1]] = $Matches[2].Trim() } } }
if ($envCfg['LOGIC_APP_NAME'] -and $envCfg['AZURE_RESOURCE_GROUP']) {
  $laPrincipal = az resource show --resource-group $envCfg['AZURE_RESOURCE_GROUP'] --name $envCfg['LOGIC_APP_NAME'] --resource-type Microsoft.Logic/workflows --query identity.principalId --output tsv --only-show-errors 2>$null
  if ($LASTEXITCODE -eq 0 -and $laPrincipal) {
    $graphApi = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=$([uri]::EscapeDataString("appId eq '00000003-0000-0000-c000-000000000000'"))&`$select=id,appRoles").value) | Select-Object -First 1
    $writeRole = $graphApi.appRoles | Where-Object { $_.value -eq 'SecurityIncident.ReadWrite.All' -and $_.allowedMemberTypes -contains 'Application' } | Select-Object -First 1
    $laExisting = @((Invoke-Graph GET "$graph/servicePrincipals/$laPrincipal/appRoleAssignments").value)
    Write-Host ''
    Write-Host "Logic App identity: " -NoNewline; Write-Host "$($envCfg['LOGIC_APP_NAME']) ($laPrincipal)" -ForegroundColor Cyan
    if ($laExisting | Where-Object { $_.resourceId -eq $graphApi.id -and $_.appRoleId -eq $writeRole.id }) {
      Write-Host "  [=] SecurityIncident.ReadWrite.All  already assigned" -ForegroundColor DarkGray; $skipped++
    } else {
      $null = Invoke-Graph POST "$graph/servicePrincipals/$laPrincipal/appRoleAssignments" @{ principalId = $laPrincipal; resourceId = $graphApi.id; appRoleId = $writeRole.id }
      Write-Host "  [+] SecurityIncident.ReadWrite.All  assigned (incident update + comment via Graph `$batch)" -ForegroundColor Green; $assigned++
    }
  } else { Write-Warning "Logic App '$($envCfg['LOGIC_APP_NAME'])' not found; its write role was not assigned." }
}

# Sentinel workspace (optional): Microsoft Sentinel Reader for Jobs (Usage inventory) and, only when
# SENTINEL_HUNT_FALLBACK_ENABLED=true, MCP (Logs Query fallback after a Graph hunting 429).
# Azure RBAC: needs Owner or User Access Administrator on the workspace; skipped without workspace configuration.
$jobsPrincipal = $envCfg['DISPATCHER_PRINCIPAL_ID']
if ($envCfg['SENTINEL_WORKSPACE_RESOURCE_ID'] -and $jobsPrincipal) {
  $wsId = $envCfg['SENTINEL_WORKSPACE_RESOURCE_ID']
  $sentinelReader = '8d289c81-5878-46d4-8554-54e1e3d8b5cb'   # Microsoft Sentinel Reader
  Write-Host ''
  Write-Host "Sentinel workspace: " -NoNewline; Write-Host ($wsId -split '/')[-1] -ForegroundColor Cyan
  $has = az role assignment list --assignee $jobsPrincipal --scope $wsId --role $sentinelReader --query "length(@)" --output tsv --only-show-errors 2>$null
  if ($LASTEXITCODE -eq 0 -and [int]$has -gt 0) {
    Write-Host "  [=] Microsoft Sentinel Reader  already assigned (jobs app identity, workspace Usage)" -ForegroundColor DarkGray; $skipped++
  } else {
    $null = az role assignment create --assignee-object-id $jobsPrincipal --assignee-principal-type ServicePrincipal --role $sentinelReader --scope $wsId --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Host "  [+] Microsoft Sentinel Reader  assigned (jobs app identity, workspace Usage)" -ForegroundColor Green; $assigned++ }
    else { Write-Warning "Microsoft Sentinel Reader on the workspace could not be assigned (needs Owner or User Access Administrator on it)." }
  }
}
if ($envCfg['SENTINEL_WORKSPACE_RESOURCE_ID'] -and $FunctionPrincipalId -and
    ([string]$envCfg['SENTINEL_HUNT_FALLBACK_ENABLED']).ToLowerInvariant() -eq 'true') {
  $wsId = $envCfg['SENTINEL_WORKSPACE_RESOURCE_ID']
  $sentinelReader = '8d289c81-5878-46d4-8554-54e1e3d8b5cb'   # Microsoft Sentinel Reader
  Write-Host ''
  Write-Host 'Sentinel workspace query fallback: ' -NoNewline; Write-Host 'MCP identity' -ForegroundColor Cyan
  $has = az role assignment list --assignee $FunctionPrincipalId --scope $wsId --role $sentinelReader --query "length(@)" --output tsv --only-show-errors 2>$null
  if ($LASTEXITCODE -eq 0 -and [int]$has -gt 0) {
    Write-Host '  [=] Microsoft Sentinel Reader  already assigned (MCP Logs Query fallback)' -ForegroundColor DarkGray; $skipped++
  } else {
    $null = az role assignment create --assignee-object-id $FunctionPrincipalId --assignee-principal-type ServicePrincipal --role $sentinelReader --scope $wsId --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Host '  [+] Microsoft Sentinel Reader  assigned (MCP Logs Query fallback)' -ForegroundColor Green; $assigned++ }
    else { Write-Warning 'Microsoft Sentinel Reader for MCP on the workspace could not be assigned (needs Owner or User Access Administrator on it).' }
  }
}

# Jobs app (incident dispatcher plus the scheduled footprint, ingestion, entity-alert and closed-incident jobs): reads
# incidents and Advanced Hunting and writes only to PostgreSQL; the orchestrator it starts writes through the MCP guardrails.
if ($envCfg['DISPATCHER_PRINCIPAL_ID']) {
  $dpPrincipal = $envCfg['DISPATCHER_PRINCIPAL_ID']
  $graphApi = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=$([uri]::EscapeDataString("appId eq '00000003-0000-0000-c000-000000000000'"))&`$select=id,appRoles").value) | Select-Object -First 1
  $dpExisting = @((Invoke-Graph GET "$graph/servicePrincipals/$dpPrincipal/appRoleAssignments").value)
  Write-Host ''
  Write-Host "Jobs app identity (dispatcher): " -NoNewline; Write-Host "$($envCfg['DISPATCHER_APP_NAME']) ($dpPrincipal)" -ForegroundColor Cyan
  # Graph app roles of the jobs app: incidents (dispatcher, closed incidents), Advanced Hunting (footprint, ingestion and
  # entity-alert history); SecurityAlert.Create.All only when the optional silence alerts are switched on.
  $jobRoles = [ordered]@{ 'SecurityIncident.Read.All' = 'incidents: dispatcher fetch and closed-incident history'
                          'ThreatHunting.Read.All'    = 'Advanced Hunting: footprint, ingestion and entity-alert history' }
  if ($envCfg['INGESTION_ALERTS_ENABLED'] -eq 'true') { $jobRoles['SecurityAlert.Create.All'] = 'createAlert: HUNT - Ingestion silent alerts (INGESTION_ALERTS_ENABLED)' }
  foreach ($roleName in $jobRoles.Keys) {
    $role = $graphApi.appRoles | Where-Object { $_.value -eq $roleName -and $_.allowedMemberTypes -contains 'Application' } | Select-Object -First 1
    if ($dpExisting | Where-Object { $_.resourceId -eq $graphApi.id -and $_.appRoleId -eq $role.id }) {
      Write-Host "  [=] $roleName  already assigned" -ForegroundColor DarkGray; $skipped++
    } else {
      $null = Invoke-Graph POST "$graph/servicePrincipals/$dpPrincipal/appRoleAssignments" @{ principalId = $dpPrincipal; resourceId = $graphApi.id; appRoleId = $role.id }
      Write-Host "  [+] $roleName  assigned ($($jobRoles[$roleName]))" -ForegroundColor Green; $assigned++
    }
  }
  # Azure RBAC: Foundry User on the project lets the dispatcher start orchestrator runs (Responses API). Bicep assigns
  # it; this re-checks and repairs it (needs Owner / User Access Administrator on the project, otherwise a warning).
  $projectId = $envCfg['FOUNDRY_PROJECT_RESOURCE_ID']
  $foundryUserRoleId = '53ca6127-db72-4b80-b1b0-d745d6d5456d'
  if ($projectId) {
    $hasRole = az role assignment list --assignee $dpPrincipal --scope $projectId --role $foundryUserRoleId --query "length(@)" --output tsv --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and [int]$hasRole -gt 0) {
      Write-Host "  [=] Foundry User (project)     already assigned (start orchestrator runs)" -ForegroundColor DarkGray; $skipped++
    } else {
      $null = az role assignment create --assignee-object-id $dpPrincipal --assignee-principal-type ServicePrincipal --role $foundryUserRoleId --scope $projectId --only-show-errors 2>$null
      if ($LASTEXITCODE -eq 0) { Write-Host "  [+] Foundry User (project)     assigned (start orchestrator runs)" -ForegroundColor Green; $assigned++ }
      else { Write-Warning "Foundry User on the project is missing for the dispatcher and could not be assigned (needs Owner or User Access Administrator); run ./scripts/deploy.ps1, which assigns it in Bicep." }
    }
  }
}

Write-Host ''
Write-Host "Done: " -NoNewline; Write-Host "$assigned assigned" -ForegroundColor Green -NoNewline; Write-Host ', ' -NoNewline; Write-Host "$skipped already present" -ForegroundColor DarkGray -NoNewline; Write-Host ", $removed legacy removed" -ForegroundColor Yellow
Write-Host 'Allow several minutes for permissions to propagate, then validate tokens and API calls.' -ForegroundColor Yellow
