# Offline checks for the deployment runtime guard. Never execute deploy.ps1 or contact Azure.
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../scripts/deploy.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Deployment script does not parse.' }
$harnessResolver = $tree.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-EffectiveAgentHarness' }, $true)
$guard = $tree.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-PublishedAgentRuntime' }, $true)
if (-not $harnessResolver -or -not $guard) { throw 'Deployment runtime guard or harness resolver was not found.' }
Invoke-Expression $harnessResolver.Extent.Text
Invoke-Expression $guard.Extent.Text
function az { $global:LASTEXITCODE = 0; return 'offline-token' }
function Invoke-RestMethod {
    param($Method, $Uri, $Headers)
    $name = ($Uri -split '/agents/')[1].Split('?')[0]
    $kind = $script:publishedRuntimes[$name]
    return @{ versions = @{ latest = @{ definition = @{ kind = 'prompt'; harness = @{ type = $kind } } } } }
}
function Assert-Rejected([scriptblock]$Action) {
    $rejected = $false
    try { & $Action } catch { $rejected = $true }
    if (-not $rejected) { throw 'Expected runtime guard to reject deployment.' }
}
$projectEndpoint = 'https://example.test/project'
$allAgents = @(@{ Name = 'orchestrator' }, @{ Name = 'hunter' }, @{ Name = 'specialist' })
$selectedAgents = $allAgents
$script:publishedRuntimes = @{ orchestrator = ''; hunter = ''; specialist = '' }
$agentHarness = 'agentframework'
$RecreateAgentsForHarnessChange = $false
Assert-PublishedAgentRuntime
$agentHarness = 'copilot'
Assert-Rejected { Assert-PublishedAgentRuntime -AllowRecreation }
$RecreateAgentsForHarnessChange = $true
Assert-PublishedAgentRuntime -AllowRecreation
$selectedAgents = @($allAgents[2])
$script:publishedRuntimes.specialist = 'microsoft_copilot_preview'
Assert-Rejected { Assert-PublishedAgentRuntime -AllowRecreation }
$selectedAgents = $allAgents
Assert-Rejected { Assert-PublishedAgentRuntime }
$script:publishedRuntimes.orchestrator = 'microsoft_copilot_preview'
$script:publishedRuntimes.hunter = 'microsoft_copilot_preview'
Assert-PublishedAgentRuntime
'Passed 6 offline deployment runtime guard cases.'
