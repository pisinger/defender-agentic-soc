# Waits until a Function code rollout has settled before a new agent version is published.
# Foundry caches the MCP tool list per agent version. For a few minutes after a zip deploy, old and new
# Function instances answer side by side; an agent version published in that window can cache the old tool
# schema, and a tool call that violates it aborts the whole agent run (tool_user_error).
# Settled = the tools/list answer is identical several times in a row.
# Dot-source and call: Wait-McpRollout -McpEndpoint https://<app>.azurewebsites.net/runtime/webhooks/mcp -ApiKey <key>
# Hash of the tool list the deployed Function serves (names, descriptions, schemas), 16 hex characters.
# scripts/deploy.ps1 uses it as the agents' tool fingerprint: an agent version must be republished whenever the served
# tool list changes, and the local source can differ from what is deployed (for example code edited mid-deploy).
function Get-McpToolsHash {
    param([Parameter(Mandatory)][string]$McpEndpoint, [Parameter(Mandatory)][string]$ApiKey)
    $headers = @{ 'x-functions-key' = $ApiKey; Accept = 'application/json, text/event-stream' }
    $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"deploy-rollout-check","version":"1"}}}'
    $response = Invoke-WebRequest -Method Post -Uri $McpEndpoint -Headers $headers -ContentType 'application/json' -Body $init -TimeoutSec 60
    $session = @($response.Headers['Mcp-Session-Id'])[0]
    $sessionHeaders = $headers.Clone(); if ($session) { $sessionHeaders['Mcp-Session-Id'] = $session }
    $null = Invoke-WebRequest -Method Post -Uri $McpEndpoint -Headers $sessionHeaders -ContentType 'application/json' -Body '{"jsonrpc":"2.0","method":"notifications/initialized"}' -TimeoutSec 60
    $list = Invoke-WebRequest -Method Post -Uri $McpEndpoint -Headers $sessionHeaders -ContentType 'application/json' -Body '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' -TimeoutSec 60
    $text = [string]$list.Content
    $data = ($text -split "`n" | Where-Object { $_ -like 'data:*' } | Select-Object -Last 1)
    $json = if ($data) { $data.Substring(5).Trim() } else { $text }
    $tools = ($json | ConvertFrom-Json).result.tools
    if (-not $tools) { throw 'MCP tools/list returned no tools.' }
    $canonical = $tools | Sort-Object name | ConvertTo-Json -Depth 20 -Compress
    return ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))) -replace '-', '').Substring(0, 16).ToLower()
}

# Returns the settled tool-list hash, or $null when the list did not settle in time.
function Wait-McpRollout {
    param(
        [Parameter(Mandatory)][string]$McpEndpoint,
        [Parameter(Mandatory)][string]$ApiKey,
        [int]$StableCount = 6,
        [int]$IntervalSeconds = 10,
        [int]$TimeoutSeconds = 600
    )
    Write-Host 'Waiting for the Function rollout to settle (identical MCP tool list from all instances)...' -ForegroundColor DarkGray
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $last = $null; $same = 0
    while ((Get-Date) -lt $deadline) {
        try { $hash = Get-McpToolsHash -McpEndpoint $McpEndpoint -ApiKey $ApiKey } catch { $hash = $null }
        if ($hash -and $hash -eq $last) { $same++ } else { $same = if ($hash) { 1 } else { 0 } }
        $last = $hash
        if ($same -ge $StableCount) { Write-Host '  rollout settled' -ForegroundColor DarkGray; return $hash }
        Start-Sleep -Seconds $IntervalSeconds
    }
    Write-Warning "MCP tool list did not settle within $TimeoutSeconds s; the agent version may cache an outdated tool schema. Re-run scripts/deploy.ps1 -AgentOnly once the rollout is done."
    return $null
}
