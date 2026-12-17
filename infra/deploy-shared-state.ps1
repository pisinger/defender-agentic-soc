# Deploy only the shared-state component (PostgreSQL) and the Function/agent changes.
# This intentionally avoids reapplying unrelated Foundry, Storage, and App Insights resources.
#
# PostgreSQL auth is Microsoft Entra ID only:
#   - the signed-in operator (or POSTGRES_ENTRA_ADMIN_*) becomes the server's Entra administrator
#   - the Function's managed identity gets a non-admin role that owns schema 'mcp' in defender_mcp
#   - the operator is a member of that role, so it can query the Function's tables
# Network (DEMO): public endpoint, firewall allows all IPv4 (like the Function). Production: private endpoint.
#
# Capacity fallback for a NEW server: regions POSTGRES_LOCATIONS (default swedencentral, norwayeast,
# germanywestcentral, northeurope, westeurope) x SKUs POSTGRES_SKUS (default Standard_B2s, Standard_B1ms), next candidate on
# RegionalAllocationFailed. An EXISTING server keeps its region (cannot move); the script tries the Burstable
# Existing servers keep their current SKU unless POSTGRES_SKUS is explicitly set; when set, the current SKU remains
# the last fallback candidate. This prevents a default change from resizing an existing database.
#
# Optional env: POSTGRES_LOCATIONS, POSTGRES_SKUS, POSTGRES_ZONE,
#   POSTGRES_ENTRA_ADMIN_OBJECT_ID + POSTGRES_ENTRA_ADMIN_NAME (+ POSTGRES_ENTRA_ADMIN_TYPE: User|Group|ServicePrincipal)
# Local requirement: python3 (a venv with psycopg is created in infra/postgres/.venv for the role setup).
#   -Recreate   delete an existing server first (its data is lost) so it can be created as Burstable,
#               possibly in a fallback region. Only for a demo server with disposable cache/notes data.
[CmdletBinding()]
param(
    [switch]$Yes,
    [switch]$ValidateOnly,
    [switch]$Recreate
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root 'deployment.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw 'deployment.env not found; deploy the base stack first.' }
$cfg = [ordered]@{}
foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -match '^\s*([A-Z_]+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}
foreach ($required in @('AZURE_SUBSCRIPTION_ID','AZURE_RESOURCE_GROUP','LOCATION','FOUNDRY_NAME','FUNCTION_APP_NAME','FUNCTION_PRINCIPAL_ID','KEY_VAULT_NAME','STORAGE_ACCOUNT_NAME')) {
    if (-not $cfg[$required]) { throw "deployment.env is missing $required." }
}

$account = az account show --query "{id:id,name:name,tenantId:tenantId}" --output json --only-show-errors | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $account) { throw 'Not logged in to Azure CLI.' }
if ($account.id -ne $cfg['AZURE_SUBSCRIPTION_ID']) {
    az account set --subscription $cfg['AZURE_SUBSCRIPTION_ID'] --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not select the subscription recorded in deployment.env.' }
}
if ((az group exists --name $cfg['AZURE_RESOURCE_GROUP'] --only-show-errors) -ne 'true') {
    throw "Existing resource group '$($cfg['AZURE_RESOURCE_GROUP'])' was not found."
}

$resourceGroup = $cfg['AZURE_RESOURCE_GROUP']
$keyVaultName = $cfg['KEY_VAULT_NAME']
$functionAppName = $cfg['FUNCTION_APP_NAME']
$functionPrincipalId = $cfg['FUNCTION_PRINCIPAL_ID']
# Match infra/main.bicep's generated PostgreSQL name. Preserve the legacy prefix for older deployment.env files.
$storageName = [string]$cfg['STORAGE_ACCOUNT_NAME']
$storageSuffix = $storageName -replace '^(stdefender|stphish)', ''
$postgresPrefix = if ($storageName.StartsWith('stphish')) { 'pg-phish-' } else { 'pg-defender-' }
$canonicalServerName = $postgresPrefix + $storageSuffix
$postgresServerName = if ($cfg['POSTGRES_SERVER_NAME']) { $cfg['POSTGRES_SERVER_NAME'] } else { $canonicalServerName }
$databaseName = 'defender_mcp'
$schemaName = 'mcp'

# Entra administrator: explicit env > signed-in user.
if ($env:POSTGRES_ENTRA_ADMIN_OBJECT_ID) {
    $adminObjectId = $env:POSTGRES_ENTRA_ADMIN_OBJECT_ID
    $adminName = $env:POSTGRES_ENTRA_ADMIN_NAME
    $adminType = if ($env:POSTGRES_ENTRA_ADMIN_TYPE) { $env:POSTGRES_ENTRA_ADMIN_TYPE } else { 'User' }
    if (-not $adminName) { throw 'POSTGRES_ENTRA_ADMIN_NAME is required with POSTGRES_ENTRA_ADMIN_OBJECT_ID.' }
} else {
    $me = az ad signed-in-user show --query '{id:id,upn:userPrincipalName}' --output json --only-show-errors | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $me) { throw 'Could not read the signed-in user; set POSTGRES_ENTRA_ADMIN_OBJECT_ID / _NAME.' }
    $adminObjectId = $me.id; $adminName = $me.upn; $adminType = 'User'
}

# Candidates (location, SKU) in order of preference.
$burstableSkus = @(if ($env:POSTGRES_SKUS) { $env:POSTGRES_SKUS -split '[,\s]+' | Where-Object { $_ } } else { 'Standard_B2s', 'Standard_B1ms' })
$existing = az postgres flexible-server show --resource-group $resourceGroup --name $postgresServerName `
    --query '{location:location,sku:sku.name,tier:sku.tier,state:state,zone:availabilityZone}' --output json --only-show-errors 2>$null | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { $existing = $null }
$toDelete = $null
if ($existing -and $Recreate) {
    $toDelete = $existing | Add-Member -NotePropertyName name -NotePropertyValue $postgresServerName -PassThru
    $existing = $null
    $postgresServerName = $canonicalServerName
}
$candidates = [Collections.Generic.List[object]]::new()
if ($existing) {
    $existingLocation = ($existing.location -replace '\s', '').ToLower()
    if ($env:POSTGRES_SKUS) {
        foreach ($sku in $burstableSkus) { $candidates.Add([pscustomobject]@{ Location = $existingLocation; Sku = $sku; Tier = 'Burstable' }) }
    }
    if ($existing.sku -notin $burstableSkus -or -not $env:POSTGRES_SKUS) {
        $candidates.Add([pscustomobject]@{ Location = $existingLocation; Sku = $existing.sku; Tier = $existing.tier })
    }
    # Keep the existing zone: a server can't be moved between zones by a template update.
    $zone = if ($existing.zone) { $existing.zone } else { '' }
} else {
    $locations = @(if ($env:POSTGRES_LOCATIONS) { $env:POSTGRES_LOCATIONS -split '[,\s]+' | Where-Object { $_ } } else { 'swedencentral', 'norwayeast', 'germanywestcentral', 'northeurope', 'westeurope' })
    foreach ($loc in $locations) { foreach ($sku in $burstableSkus) { $candidates.Add([pscustomobject]@{ Location = $loc; Sku = $sku; Tier = 'Burstable' }) } }
    $zone = if ($env:POSTGRES_ZONE) { $env:POSTGRES_ZONE } else { '' }
}

# Preflight: drop candidates the region doesn't offer to this subscription (restricted regions return no
# versions/SKUs and fail with ParameterOutOfRange). Remaining capacity errors are handled at deploy time.
$capabilityCache = @{}
$offered = [Collections.Generic.List[object]]::new()
foreach ($candidate in $candidates) {
    if (-not $capabilityCache.ContainsKey($candidate.Location)) {
        $capJson = az rest --method get --only-show-errors `
            --url "https://management.azure.com/subscriptions/$($cfg['AZURE_SUBSCRIPTION_ID'])/providers/Microsoft.DBforPostgreSQL/locations/$($candidate.Location)/capabilities?api-version=2024-08-01" 2>$null
        $capabilityCache[$candidate.Location] = if ($LASTEXITCODE -eq 0) { ($capJson -join "`n" | ConvertFrom-Json).value | Select-Object -First 1 } else { $null }
    }
    $cap = $capabilityCache[$candidate.Location]
    $skuOffered = $cap -and $cap.restricted -ne 'Enabled' -and ($cap.supportedServerVersions.name -contains '18') -and
        (@($cap.supportedServerEditions | Where-Object name -eq $candidate.Tier | ForEach-Object { $_.supportedServerSkus.name }) -contains $candidate.Sku)
    if ($skuOffered) { $offered.Add($candidate) }
    else { Write-Host "  skip $($candidate.Location)/$($candidate.Sku): $(if ($cap.reason) { $cap.reason } else { 'not offered to this subscription' })" -ForegroundColor DarkYellow }
}
if ($offered.Count -eq 0) { throw 'No candidate region/SKU is offered to this subscription; set POSTGRES_LOCATIONS / POSTGRES_SKUS.' }
$candidates = $offered

Write-Host "Shared-state deployment plan: $postgresServerName in $resourceGroup" -ForegroundColor Magenta
if ($existing) { Write-Host "  existing server: $($existing.location) / $($existing.sku) (zone $($existing.zone)) - region is kept" -ForegroundColor DarkGray }
if ($toDelete) { Write-Host "  -Recreate: existing server $($toDelete.name) ($($toDelete.location) / $($toDelete.sku)) is DELETED first, its data is lost" -ForegroundColor Yellow }
Write-Host "  candidates: $(($candidates | ForEach-Object { "$($_.Location)/$($_.Sku)" }) -join ', ')" -ForegroundColor DarkGray
Write-Host "  auth: Microsoft Entra ID only; admin $adminName ($adminType); Function role $functionAppName" -ForegroundColor DarkGray
Write-Host '  network: public, firewall allow-all (demo)' -ForegroundColor DarkGray
if (-not $Yes) {
    $answer = Read-Host 'Continue with this scoped deployment? [y/N]'
    if ($answer -notmatch '^(y|yes)$') { Write-Host 'Aborted; nothing was changed.' -ForegroundColor Yellow; return }
}

function New-ParamsFile([hashtable]$Values) {
    $path = Join-Path ([IO.Path]::GetTempPath()) ('params-' + [guid]::NewGuid().ToString('N') + '.json')
    $body = @{ '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'; contentVersion = '1.0.0.0'; parameters = @{} }
    foreach ($key in $Values.Keys) { $body.parameters[$key] = @{ value = $Values[$key] } }
    $body | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8
    return $path
}
# Fallback regions get their own server name: after a failed create, ARM keeps the base name bound to
# the first region for a while (InvalidResourceLocation). deployment.env pins whichever name is created.
function Get-ServerName($Candidate) {
    if ($existing -or $cfg['POSTGRES_SERVER_NAME'] -eq $postgresServerName -or $Candidate.Location -eq $cfg['LOCATION']) { return $postgresServerName }
    return "$postgresServerName-$($Candidate.Location)"
}
function Get-PostgresParams($Candidate) {
    @{
        location = $Candidate.Location; serverName = (Get-ServerName $Candidate); availabilityZone = $zone
        skuName = $Candidate.Sku; skuTier = $Candidate.Tier
        entraAdminObjectId = $adminObjectId; entraAdminPrincipalName = $adminName; entraAdminPrincipalType = $adminType
    }
}

$deploymentName = 'shared-state-' + (Get-Date -Format 'yyyyMMddHHmmss')
$templatePath = Join-Path $PSScriptRoot 'postgres/postgres.bicep'
$modelsTemplatePath = Join-Path $PSScriptRoot 'foundry-models/model-deployments.bicep'
$gpt6Capacity = 1250; $gpt6Version = '2026-09-22'; $deployGpt6 = $false
$gpt6Deployment = az cognitiveservices account deployment show --resource-group $resourceGroup --name $cfg['FOUNDRY_NAME'] `
    --deployment-name 'gpt-6-luna' --query '{model:properties.model.name,version:properties.model.version,capacity:sku.capacity,sku:sku.name}' --output json --only-show-errors 2>$null
if ($LASTEXITCODE -eq 0 -and $gpt6Deployment) {
    $existingGpt6 = $gpt6Deployment | ConvertFrom-Json
    if ($existingGpt6.model -eq 'gpt-6-luna' -and $existingGpt6.sku -eq 'GlobalStandard') {
        $deployGpt6 = $true; $gpt6Capacity = [int]$existingGpt6.capacity; $gpt6Version = [string]$existingGpt6.version
    }
} else {
    $usage = az cognitiveservices usage list --location $cfg['LOCATION'] --output json --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0 -and $usage) {
        $quota = @($usage | ConvertFrom-Json | Where-Object { $_.name.value -eq 'OpenAI.GlobalStandard.gpt-6-luna' } | Select-Object -First 1)
        if ($quota.Count -gt 0) {
            $available = [int][Math]::Floor([double]$quota[0].limit - [double]$quota[0].currentValue)
            if ($available -gt 0) { $gpt6Capacity = [Math]::Min($gpt6Capacity, $available); $deployGpt6 = $true }
        }
    }
}
$modelParamsPath = New-ParamsFile @{
    foundryName = $cfg['FOUNDRY_NAME']; modelVersion = $cfg['MODEL_VERSION']
    gpt6LunaCapacity = $gpt6Capacity; gpt6LunaVersion = $gpt6Version; deployGpt6Luna = $deployGpt6
    lunaCapacity = 1000; terraCapacity = 1865; embeddingCapacity = 2000
}
$chosen = $null
try {
    $firstParams = New-ParamsFile (Get-PostgresParams $candidates[0])
    try {
        az deployment group validate --name $deploymentName --resource-group $resourceGroup `
            --template-file $templatePath --parameters "@$firstParams" --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL template validation failed.' }
        az deployment group validate --name "$deploymentName-models" --resource-group $resourceGroup `
            --template-file $modelsTemplatePath --parameters "@$modelParamsPath" --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Foundry model template validation failed.' }
        az deployment group what-if --name $deploymentName --resource-group $resourceGroup `
            --template-file $templatePath --parameters "@$firstParams" --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL what-if preview failed.' }
        az deployment group what-if --name "$deploymentName-models" --resource-group $resourceGroup `
            --template-file $modelsTemplatePath --parameters "@$modelParamsPath" --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Foundry model what-if preview failed.' }
    } finally { Remove-Item -LiteralPath $firstParams -Force -ErrorAction SilentlyContinue }
    if ($ValidateOnly) {
        Write-Host 'Validation passed; no Azure resources were changed.' -ForegroundColor Green
        return
    }

    if ($toDelete) {
        Write-Host "Deleting PostgreSQL server $($toDelete.name) (-Recreate)" -ForegroundColor Yellow
        az postgres flexible-server delete --resource-group $resourceGroup --name $toDelete.name --yes --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw "Could not delete PostgreSQL server '$($toDelete.name)'." }
    }

    $attempt = 0
    foreach ($candidate in $candidates) {
        $attempt++
        Write-Host "PostgreSQL: trying $($candidate.Location) / $($candidate.Sku)" -ForegroundColor Cyan
        $paramsPath = New-ParamsFile (Get-PostgresParams $candidate)
        try {
            # After a failed create in another region, ARM keeps the name bound to that region for a few minutes
            # (InvalidResourceLocation); wait and retry the same candidate.
            for ($nameTry = 1; $nameTry -le 6; $nameTry++) {
                $output = az deployment group create --name "$deploymentName-pg$attempt-$nameTry" --resource-group $resourceGroup `
                    --template-file $templatePath --parameters "@$paramsPath" --query properties.outputs --output json --only-show-errors 2>&1
                $exit = $LASTEXITCODE
                if ($exit -eq 0 -or ($output | Out-String) -notmatch 'InvalidResourceLocation') { break }
                Write-Host "  server name still reserved in the previous region, waiting 60 s ($nameTry/6)" -ForegroundColor Yellow
                Start-Sleep -Seconds 60
            }
        } finally { Remove-Item -LiteralPath $paramsPath -Force -ErrorAction SilentlyContinue }
        if ($exit -eq 0) { $chosen = $candidate; break }
        $text = ($output | Out-String)
        if ($text -notmatch 'RegionalAllocationFailed|SkuNotAvailable|LocationIsOfferRestricted') {
            Write-Host $text -ForegroundColor Red
            throw 'PostgreSQL deployment failed (not a capacity error).'
        }
        Write-Host "  no capacity for $($candidate.Location) / $($candidate.Sku), next candidate" -ForegroundColor Yellow
        # A failed create can leave a server in 'Failed' state that blocks the same name in another region.
        if (-not $existing) {
            $failed = az postgres flexible-server show --resource-group $resourceGroup --name (Get-ServerName $candidate) --query state --output tsv --only-show-errors 2>$null
            if ($LASTEXITCODE -eq 0 -and $failed) {
                az postgres flexible-server delete --resource-group $resourceGroup --name (Get-ServerName $candidate) --yes --output none --only-show-errors
            }
        }
    }
    if ($chosen) { $postgresServerName = Get-ServerName $chosen }
    if (-not $chosen) { throw "No PostgreSQL capacity in any candidate: $(($candidates | ForEach-Object { "$($_.Location)/$($_.Sku)" }) -join ', ')." }
    if (-not $existing) {
        # Remove generated leftovers from earlier interrupted first-time fallback runs.
        $otherPgServers = az postgres flexible-server list --resource-group $resourceGroup --query "[].name" --output tsv --only-show-errors
        if ($LASTEXITCODE -eq 0) {
            foreach ($otherPg in @($otherPgServers -split '[\r\n]+' | Where-Object { $_ -and $_ -ne $postgresServerName -and $_.StartsWith($canonicalServerName) })) {
                Write-Host "Removing unselected PostgreSQL server $otherPg; shared state uses $postgresServerName." -ForegroundColor DarkYellow
                az postgres flexible-server delete --resource-group $resourceGroup --name $otherPg --yes --output none --only-show-errors
                if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove unselected PostgreSQL server '$otherPg'; check it manually." }
            }
        } else { Write-Warning 'Could not check for extra PostgreSQL servers after fallback deployment.' }
    }
    Write-Host "PostgreSQL deployed: $($chosen.Location) / $($chosen.Sku)" -ForegroundColor Green

    az deployment group create --name "$deploymentName-models" --resource-group $resourceGroup `
        --template-file $modelsTemplatePath --parameters "@$modelParamsPath" --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Foundry model deployment failed.' }
} finally {
    Remove-Item -LiteralPath $modelParamsPath -Force -ErrorAction SilentlyContinue
}
if ($ValidateOnly) { return }

# Firewall: allow-all rule comes from Bicep. Migration from earlier versions: remove their per-IP rules.
$oldRules = az postgres flexible-server firewall-rule list --resource-group $resourceGroup --server-name $postgresServerName `
    --query "[?starts_with(name, 'function-egress-')].name" --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not list PostgreSQL firewall rules.' }
foreach ($oldRule in @($oldRules -split '[\r\n]+' | Where-Object { $_ })) {
    az postgres flexible-server firewall-rule delete --resource-group $resourceGroup --server-name $postgresServerName `
        --name $oldRule --yes --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "Could not remove firewall rule '$oldRule'." }
}

# Database role for the Function's managed identity + schema it owns (needs an Entra SQL session).
$fqdn = az postgres flexible-server show --resource-group $resourceGroup --name $postgresServerName --query fullyQualifiedDomainName --output tsv --only-show-errors
if ($LASTEXITCODE -ne 0 -or -not $fqdn) { throw 'Could not read the PostgreSQL FQDN.' }
. (Join-Path $PSScriptRoot 'postgres/Invoke-EntraRoleSetup.ps1')
Invoke-EntraRoleSetup -Fqdn $fqdn -AdminName $adminName -FunctionRole $functionAppName `
    -FunctionObjectId $functionPrincipalId -Database $databaseName -Schema $schemaName

# Function settings: host/user only, no secret. Migration from the password era: remove the old
# Key Vault connection string reference (no-op on a fresh deployment).
az functionapp config appsettings set --resource-group $resourceGroup --name $functionAppName `
    --settings "POSTGRES_HOST=$fqdn" "POSTGRES_USER=$functionAppName" "POSTGRES_DATABASE=$databaseName" "POSTGRES_SCHEMA=$schemaName" `
        "MCP_TENANT_SCOPE=$($account.tenantId)" 'MCP_SERVICE_AUTHOR=defender-agentic-soc' 'TI_CACHE_TTL_SECONDS=3600' 'POSTGRES_POOL_MAX=1' 'POSTGRES_POOL_TIMEOUT_SECONDS=10' `
    --output none --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not configure PostgreSQL settings on the Function App.' }
az functionapp config appsettings delete --resource-group $resourceGroup --name $functionAppName `
    --setting-names POSTGRES_CONNECTION_STRING --output none --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Could not remove POSTGRES_CONNECTION_STRING from the Function App.' }

# Migration from the password era: delete the unused secrets if they still exist (no-op on a fresh deployment;
# soft-delete keeps them recoverable for the vault's retention period).
foreach ($secret in 'postgres-connection-string', 'postgres-admin-password') {
    az keyvault secret show --vault-name $keyVaultName --name $secret --query id --output none --only-show-errors 2>$null
    if ($LASTEXITCODE -eq 0) {
        az keyvault secret delete --vault-name $keyVaultName --name $secret --output none --only-show-errors 2>$null
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not delete unused Key Vault secret '$secret' (needs Key Vault Secrets Officer); delete it manually." }
        else { Write-Host "  deleted Key Vault secret $secret" -ForegroundColor DarkGray }
    }
}

$functionDir = Join-Path $root 'function'
$codeFiles = Get-ChildItem -Path $functionDir -Recurse -File | Where-Object { $_.FullName -notmatch '__pycache__' } | Sort-Object FullName
$codeBytes = foreach ($file in $codeFiles) { [Text.Encoding]::UTF8.GetBytes($file.Name); [IO.File]::ReadAllBytes($file.FullName) }
$codeHash = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([byte[]]($codeBytes | ForEach-Object { $_ })))) -replace '-', ''
$zipPath = Join-Path ([IO.Path]::GetTempPath()) ('phishing-mcp-' + [guid]::NewGuid().ToString('N') + '.zip')
try {
    Compress-Archive -Path (Join-Path $functionDir '*') -DestinationPath $zipPath
    az functionapp deployment source config-zip --resource-group $resourceGroup --name $functionAppName `
        --src $zipPath --build-remote true --timeout 600 --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Function code deployment failed.' }
} finally {
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
}

$cfg['POSTGRES_SERVER_NAME'] = $postgresServerName
$cfg['POSTGRES_LOCATION'] = $chosen.Location
$cfg['POSTGRES_SKU'] = $chosen.Sku
$cfg['POSTGRES_FQDN'] = $fqdn
$cfg['POSTGRES_ENTRA_ADMIN'] = $adminName
$cfg['FUNCTION_CODE_SHA256'] = $codeHash
foreach ($stale in 'POSTGRES_TIER', 'POSTGRES_ZONE') { $cfg.Remove($stale) }
$newEnv = @('# Written by scripts/deploy.ps1 - resource names of this deployment (no secrets). Used by scripts/teardown.ps1 and re-runs.')
$newEnv += $cfg.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
Set-Content -LiteralPath $envFile -Value $newEnv -Encoding utf8

# Publish the agent only after the code rollout has settled (Foundry caches the tool list per agent version).
$mcpKey = az keyvault secret show --vault-name $keyVaultName --name mcp-api-key --query value --output tsv --only-show-errors
if ($LASTEXITCODE -eq 0 -and $mcpKey) {
    . (Join-Path $PSScriptRoot 'Wait-McpRollout.ps1')
    $null = Wait-McpRollout -McpEndpoint "https://$functionAppName.azurewebsites.net/runtime/webhooks/mcp" -ApiKey $mcpKey
} else { Write-Warning 'Could not read the MCP key; publishing the agent without waiting for the rollout.' }
$mcpKey = $null
& (Join-Path $root 'scripts/deploy.ps1') -AgentOnly -Yes
if ($LASTEXITCODE -ne 0) { throw 'Function deployment completed, but the Foundry agent update failed.' }
Write-Host "Shared-state deployment complete: $postgresServerName ($($chosen.Location) / $($chosen.Sku)) in $resourceGroup" -ForegroundColor Green
Write-Host "Query as yourself: psql ""host=$fqdn dbname=$databaseName user=$adminName sslmode=require"" with PGPASSWORD from 'az account get-access-token --resource-type oss-rdbms'" -ForegroundColor DarkGray
