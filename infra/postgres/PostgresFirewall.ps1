# PostgreSQL firewall helpers. Bicep (postgres.bicep) allows only Azure services (rule
# AllowAllAzureServicesAndResourcesWithinAzureIps, 0.0.0.0), which admits the Function apps; no operator address
# stays on the server. Deployment steps that connect from the operator's machine (role setup, schema migrations)
# open a temporary rule for this machine's public IPv4 address and remove it right afterwards.
#
# Dot-source infra/postgres/PostgresFirewall.ps1, then:
#   Remove-RetiredPostgresFirewallRule -ResourceGroup ... -ServerName ...
#   $rule = Open-PostgresDeployAccess -ResourceGroup ... -ServerName ...
#   try { <connect> } finally { Close-PostgresDeployAccess -ResourceGroup ... -ServerName ... -RuleName $rule }
#
# 'Azure services' includes other customers' Azure addresses; Entra-only authentication stays the gate.
# Production: private endpoint and publicNetworkAccess 'Disabled'.

$script:PostgresDeployRuleName = 'deploy-operator-temporary'

function Remove-RetiredPostgresFirewallRule {
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$ServerName)
    $rules = @(az postgres flexible-server firewall-rule list --resource-group $ResourceGroup --server-name $ServerName `
        --output json --only-show-errors | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) { throw 'Could not list PostgreSQL firewall rules.' }
    if (-not ($rules | Where-Object name -eq 'AllowAllAzureServicesAndResourcesWithinAzureIps')) {
        az postgres flexible-server firewall-rule create --resource-group $ResourceGroup --server-name $ServerName `
            --name 'AllowAllAzureServicesAndResourcesWithinAzureIps' --start-ip-address 0.0.0.0 --end-ip-address 0.0.0.0 `
            --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw 'Could not add the PostgreSQL rule for Azure services.' }
    }
    # The earlier allow-all demo rule, per-IP Function egress rules, and a temporary rule left by an interrupted run.
    foreach ($old in @($rules | Where-Object { $_.name -in 'allow-all-demo', $script:PostgresDeployRuleName -or $_.name -like 'function-egress-*' })) {
        az postgres flexible-server firewall-rule delete --resource-group $ResourceGroup --server-name $ServerName `
            --name $old.name --yes --output none --only-show-errors
        if ($LASTEXITCODE -ne 0) { throw "Could not remove PostgreSQL firewall rule '$($old.name)'." }
        Write-Host "PostgreSQL firewall: removed rule $($old.name)." -ForegroundColor DarkGray
    }
}

function Open-PostgresDeployAccess {
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$ServerName)
    # This machine's public IPv4 address (POSTGRES_DEPLOY_IP overrides the lookup, for example behind a proxy).
    $ip = $env:POSTGRES_DEPLOY_IP
    if (-not $ip) {
        try { $ip = (Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 10).ToString().Trim() } catch { $ip = $null }
    }
    $parsed = $null
    if (-not $ip -or -not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork') {
        Write-Warning 'Could not determine this machine''s public IPv4 address; PostgreSQL steps from here may be refused. Set POSTGRES_DEPLOY_IP.'
        return $null
    }
    az postgres flexible-server firewall-rule create --resource-group $ResourceGroup --server-name $ServerName `
        --name $script:PostgresDeployRuleName --start-ip-address $ip --end-ip-address $ip --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Could not open temporary PostgreSQL access for this machine.' }
    Write-Host "PostgreSQL firewall: temporary access for $ip during deployment." -ForegroundColor DarkGray
    return $script:PostgresDeployRuleName
}

function Close-PostgresDeployAccess {
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$ServerName, [string]$RuleName)
    if (-not $RuleName) { return }
    az postgres flexible-server firewall-rule delete --resource-group $ResourceGroup --server-name $ServerName `
        --name $RuleName --yes --output none --only-show-errors
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Could not remove the temporary PostgreSQL rule '$RuleName'; the next deployment removes it, or delete it in the portal."
    } else {
        Write-Host 'PostgreSQL firewall: temporary access removed.' -ForegroundColor DarkGray
    }
}
