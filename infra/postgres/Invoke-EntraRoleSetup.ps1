# Creates the Function's Entra database role and schema on PostgreSQL (idempotent).
# Dot-source and call: Invoke-EntraRoleSetup -Fqdn ... -AdminName ... -FunctionRole ... -FunctionObjectId ...
# Runs setup_entra_roles.py as the signed-in Entra admin; installs psycopg into infra/postgres/.venv on first use.
function Invoke-EntraRoleSetup {
    param(
        [Parameter(Mandatory)][string]$Fqdn,
        [Parameter(Mandatory)][string]$AdminName,
        [Parameter(Mandatory)][string]$FunctionRole,
        [Parameter(Mandatory)][string]$FunctionObjectId,
        [string]$Database = 'defender_mcp',
        [string]$Schema = 'mcp',
        # Optional: member of this existing role (jobs app acting as the MCP role); no schema is created.
        [string]$MemberOf = ''
    )
    $venv = Join-Path $PSScriptRoot '.venv'
    $findPython = { foreach ($p in 'bin/python', 'Scripts/python.exe') { $c = Join-Path $venv $p; if (Test-Path -LiteralPath $c) { return $c } } }
    $python = & $findPython
    if (-not $python) {
        $bootstrap = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
        & $bootstrap -m venv $venv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python venv for the PostgreSQL role setup.' }
        $python = & $findPython
        & $python -m pip install --quiet --disable-pip-version-check 'psycopg[binary]>=3.2,<4'
        if ($LASTEXITCODE -ne 0) { throw 'Could not install psycopg into the setup venv.' }
    }
    # New Entra admins can take a few minutes until the server accepts their token; retry.
    $env:PGPASSWORD = az account get-access-token --resource-type oss-rdbms --query accessToken --output tsv --only-show-errors
    if ($LASTEXITCODE -ne 0 -or -not $env:PGPASSWORD) { throw 'Could not get an Entra access token for PostgreSQL.' }
    try {
        for ($try = 1; $try -le 6; $try++) {
            $roleArgs = @('--host', $Fqdn, '--admin-user', $AdminName, '--function-role', $FunctionRole, '--function-object-id', $FunctionObjectId,
                '--database', $Database, '--schema', $Schema)
            if ($MemberOf) { $roleArgs += @('--member-of', $MemberOf) }
            & $python -I (Join-Path $PSScriptRoot 'setup_entra_roles.py') @roleArgs
            if ($LASTEXITCODE -eq 0) { return }
            if ($try -lt 6) { Write-Host "  role setup attempt $try failed, retrying in 30 s" -ForegroundColor Yellow; Start-Sleep -Seconds 30 }
        }
        throw 'PostgreSQL Entra role setup failed.'
    } finally { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
}

# Apply app schema migrations once before either Function package is uploaded. The operator is a member of the
# MCP schema-owner role (created above), so SET ROLE keeps database ownership aligned with both Function Apps.
function Invoke-PostgresSchemaMigrations {
    param(
        [Parameter(Mandatory)][string]$Fqdn,
        [Parameter(Mandatory)][string]$AdminName,
        [Parameter(Mandatory)][string]$SchemaOwner,
        [string]$Database = 'defender_mcp',
        [string]$Schema = 'mcp'
    )
    $venv = Join-Path $PSScriptRoot '.venv'
    $python = foreach ($p in 'bin/python', 'Scripts/python.exe') {
        $candidate = Join-Path $venv $p
        if (Test-Path -LiteralPath $candidate) { $candidate; break }
    }
    if (-not $python) {
        $bootstrap = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
        & $bootstrap -m venv $venv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python venv for PostgreSQL migrations.' }
        $python = foreach ($p in 'bin/python', 'Scripts/python.exe') {
            $candidate = Join-Path $venv $p
            if (Test-Path -LiteralPath $candidate) { $candidate; break }
        }
        & $python -m pip install --quiet --disable-pip-version-check 'psycopg[binary]>=3.2,<4'
        if ($LASTEXITCODE -ne 0) { throw 'Could not install psycopg into the migration venv.' }
    }
    $env:PGPASSWORD = az account get-access-token --resource-type oss-rdbms --query accessToken --output tsv --only-show-errors
    if ($LASTEXITCODE -ne 0 -or -not $env:PGPASSWORD) { throw 'Could not get an Entra access token for PostgreSQL migrations.' }
    try {
        & $python -I (Join-Path $PSScriptRoot 'migrate_schema.py') --host $Fqdn --admin-user $AdminName `
            --schema-owner $SchemaOwner --database $Database --schema $Schema
        if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL schema migration failed; Function code was not deployed.' }
    } finally { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
}
