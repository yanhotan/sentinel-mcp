# Run from a checkout with Node.js 22.15+ installed.
param([switch]$Save)
$ErrorActionPreference = 'Stop'
$server = [Diagnostics.Process]::new()
$start = $server.StartInfo
$start.FileName = (Get-Command node -CommandType Application | Select-Object -First 1).Source
$start.Arguments = 'server.js'
$start.WorkingDirectory = Split-Path $PSScriptRoot
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.EnvironmentVariables['SENTINEL_ROOT'] = $start.WorkingDirectory
$start.EnvironmentVariables['SENTINEL_DB'] = ':memory:'
$script:sequence = 0
$trace = [Collections.Generic.List[string]]::new()
function Invoke-Request($method, $parameters) {
    $script:sequence++
    $message = @{ jsonrpc='2.0'; id=$script:sequence; method=$method; params=$parameters }
    $server.StandardInput.WriteLine(($message | ConvertTo-Json -Compress -Depth 10))
    $line = $server.StandardOutput.ReadLineAsync()
    if (!$line.Wait(10000)) { throw 'MCP timeout' }
    $reply = $line.Result | ConvertFrom-Json
    if ($reply.id -ne $script:sequence -or $reply.error -or $reply.result.isError) {
        throw "MCP failed at $method $($parameters.name)"
    }
    return $reply.result
}
function Invoke-McpTool($name, $arguments) {
    $reply = Invoke-Request 'tools/call' @{name=$name; arguments=$arguments}
    return ($reply.content[0].text | ConvertFrom-Json)
}
function Wait-JobResult($method, $key) {
    for ($i=0; $i -lt 100; $i++) {
        $state = (Invoke-McpTool $method $key).state
        if ($state -eq 'complete') { return }
        if ($state -notin 'queued','running') { throw "Unexpected state $state" }
    }
    throw 'Job did not finish'
}
function Invoke-Scenario([bool]$record) {
    $repo = Invoke-McpTool register_workspace @{}
    $job = Invoke-McpTool start_scan @{repo_id=$repo.repo_id}
    Wait-JobResult get_scan_status @{scan_id=$job.scan_id}
    $report = Invoke-McpTool export_report @{scan_id=$job.scan_id; format='json'}
    if ($report.findings.Count -ne 2) { throw 'Unexpected findings' }
    $patch = Invoke-McpTool propose_patch @{scan_id=$job.scan_id; finding_id='requireApproval'}
    if ($patch.diff -notmatch '\+requireApproval=true') { throw 'Unexpected diff' }
    if ($record) {
        $trace.Add('> register_workspace')
        $trace.Add('> start_scan   agent.policy')
        $trace.Add("  get_scan_status   $($report.state)")
        $trace.Add("> export_report   $($report.findings.Count) findings")
        foreach ($row in $report.findings) {
            $trace.Add("  $($row.path):$($row.line)   $($row.evidence)")
        }
        $trace.Add('> propose_patch   requireApproval')
        foreach ($line in ($patch.diff.Trim() -split '\n' | Select-Object -Last 2)) { $trace.Add($line) }
        $script:sample = $report
    }
}
function Save-Example($name,$value) {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot $name),($value | ConvertTo-Json -Depth 20) + [Environment]::NewLine)
}
try {
    [void]$server.Start()
    $hello = Invoke-Request initialize @{protocolVersion='2025-06-18'; capabilities=@{}; clientInfo=@{name='powershell-replay';version='1.0'}}
    $server.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
    $list = Invoke-Request 'tools/list' @{}
    $trace.Add("> initialize   MCP $($hello.protocolVersion)")
    $trace.Add("  tools/list   $($list.tools.Count) tools available")
    Invoke-Scenario $true
    $trace | Write-Host
    1..5 | ForEach-Object { Invoke-Scenario $false }
    $times = foreach ($i in 1..50) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Invoke-Scenario $false
        [Math]::Round($clock.Elapsed.TotalMilliseconds,3)
    }
    $rank = @($times | Sort-Object)
    $result = [ordered]@{
        project=$hello.serverInfo.name; version=$hello.serverInfo.version
        node=(& $start.FileName --version); powershell=$PSVersionTable.PSVersion.ToString()
        platform=[Environment]::OSVersion.VersionString
        samples=$times.Count; warmups=5; median_ms=($rank[24]+$rank[25])/2; p95_ms=$rank[47]; times_ms=$times
    }
    Write-Host "Median $($result.median_ms) ms  p95 $($result.p95_ms) ms"
    if ($Save) {
        Save-Example 'report.json' $sample
        Save-Example 'benchmark.json' $result
        Save-Example 'session.json' $trace.ToArray()
    }
} finally {
    if ($server.StartInfo -and !$server.HasExited) {
        $server.StandardInput.Close()
        if (!$server.WaitForExit(3000)) { $server.Kill() }
    }
    $server.Dispose()
}
