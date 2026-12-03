param(
    [ValidateRange(1,30)][int] $Minutes = 30,
    [string] $AgentExe,
    [string] $GatewayExe,
    [switch] $Collect,
    [string] $RunDirectory,
    [int] $OwnerPid,
    [int] $GatewayPort
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (!$AgentExe) { $AgentExe = Join-Path $root 'agent/build/Release/outbound-agent.exe' }
if (!$GatewayExe) { $GatewayExe = Join-Path $root '.demo/gateway.exe' }
if ($Collect) {
    $queue=Join-Path $RunDirectory queue
    $child=Start-Process $AgentExe -ArgumentList @('--capture-mode','full','--host-id','etw-acceptance','--gateway-port',$GatewayPort,'--queue',('"'+$queue+'"'),'--launcher-pid',$OwnerPid) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $RunDirectory agent.log) -RedirectStandardError (Join-Path $RunDirectory agent.err)
    while (!$child.WaitForExit(5000)) {
        $child.Refresh()
        [pscustomobject]@{cpu=$child.TotalProcessorTime.TotalSeconds;peak=$child.PeakWorkingSet64;at=[datetime]::UtcNow.ToString('o')} |
            ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $RunDirectory resources.jsonl)
    }
    exit $child.ExitCode
}
$tag = [guid]::NewGuid().ToString('N').Substring(0,12)
$RunDirectory = (New-Item -ItemType Directory -Path (Join-Path $root ".demo/etw-$tag")).FullName
$db = "tcp_test_$tag"
$compose = Join-Path $root 'deploy/compose.yaml'
$previous = $env:DEMO_DATABASE_URL
$stop = [Threading.EventWaitHandle]::new($false,'ManualReset',"Local\OutboundDemo.Stop.$PID")
$dbCreated=$false
function Start-Gateway {
    Start-Process $GatewayExe -ArgumentList @('serve','-listen',"127.0.0.1:$GatewayPort") -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $RunDirectory "gateway-$([guid]::NewGuid()).err")
}
function Query-Db([string]$sql) {
    $value = & docker.exe compose -f $compose exec -T postgres psql -U demo -d $db -At -v ON_ERROR_STOP=1 -c $sql
    if ($LASTEXITCODE) { throw 'Acceptance database query failed' }
    return $value
}
function Make-Connection([Net.IPAddress]$ip,[int]$hold) {
    $listener=[Net.Sockets.TcpListener]::new($ip,0)
    $client=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
    try {
        $listener.Start()
        $rp=$listener.LocalEndpoint.Port
        $client.Connect($ip,$rp)
        $accepted=$listener.AcceptTcpClient()
        $lp=$client.Client.LocalEndPoint.Port
        Start-Sleep -Milliseconds $hold
        return [pscustomobject]@{client=$lp;server=$rp;hold_ms=$hold}
    } finally { $client.Dispose(); if ($accepted) { $accepted.Dispose() }; $listener.Stop() }
}
function Verify-Connection($pair) {
    $predicate="host_id='etw-acceptance' AND pid=$PID AND ((source_port=$($pair.client) AND destination_port=$($pair.server)) OR (source_port=$($pair.server) AND destination_port=$($pair.client)))"
    $value=Query-Db "SELECT count(*),count(*) FILTER(WHERE source_port=$($pair.client) AND payload#>>'{tcp,open_kind}'='connect'),count(*) FILTER(WHERE source_port=$($pair.server) AND payload#>>'{tcp,open_kind}'='accept'),count(*) FILTER(WHERE payload#>>'{tcp,closed_at}' IS NOT NULL),count(*) FILTER(WHERE payload#>>'{tcp,snapshot}'='true') FROM events WHERE $predicate"
    if ($value -notmatch '^2\|1\|1\|2\|(\d+)$') { throw "Unexpected rows/directions/closes/snapshots: $value for $($pair.client)/$($pair.server)" }
    if ($pair.hold_ms -gt 2000 -and [int]$Matches[1] -ne 2) { throw "Long connection snapshot did not merge: $value" }
    Write-Host "PASS $($pair.hold_ms)ms socket, client outbound + server inbound, both closed, stats=$value"
}
try {
    & docker.exe compose -f $compose exec -T postgres createdb -U demo $db
    if ($LASTEXITCODE) {throw 'Cannot create isolated database'}
    $dbCreated=$true
    $env:DEMO_DATABASE_URL="postgres://demo:demo-local-only@127.0.0.1:55432/${db}?sslmode=disable"
    $portProbe=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $portProbe.Start(); $GatewayPort=$portProbe.LocalEndpoint.Port; $portProbe.Stop()
    $gateway=Start-Gateway
    $argsList=@('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',('"' + $PSCommandPath + '"'),'-Collect',
        '-AgentExe',('"'+$AgentExe+'"'),'-RunDirectory',('"'+$RunDirectory+'"'),'-OwnerPid',$PID,'-GatewayPort',$GatewayPort)
    $collector=Start-Process powershell.exe -Verb RunAs -ArgumentList $argsList -WindowStyle Hidden -PassThru
    $deadline=[datetime]::UtcNow.AddSeconds(45)
    do {
        if ($collector.HasExited -or [datetime]::UtcNow -gt $deadline) {throw 'Timed out waiting for ETW session'}
        Start-Sleep -Milliseconds 250
    } until (Select-String -LiteralPath (Join-Path $RunDirectory agent.log) -Pattern 'kernel_network_status=0$' -Quiet -ErrorAction SilentlyContinue)
    $started=[datetime]::UtcNow
    $short=Make-Connection ([Net.IPAddress]::Loopback) 30
    $long=Make-Connection ([Net.IPAddress]::Loopback) 4500
    try { $v6=Make-Connection ([Net.IPAddress]::IPv6Loopback) 50 } catch [Net.Sockets.SocketException] { Write-Host "IPv6 unavailable: $($_.Exception.ErrorCode)" }
    Start-Sleep -Seconds 5
    Verify-Connection $short
    Verify-Connection $long
    if ($v6) {Verify-Connection $v6}
    $gateway.Kill(); $gateway.WaitForExit()
    $offline=Make-Connection ([Net.IPAddress]::Loopback) 30
    Start-Sleep -Seconds 4
    $pending=@(Get-ChildItem -LiteralPath (Join-Path $RunDirectory queue) -Filter '*.json' | ForEach-Object {
        (Get-Content -Raw -Encoding UTF8 -LiteralPath $_.FullName | ConvertFrom-Json).events | Where-Object { $_.pid -eq $PID -and $_.src_port -eq $offline.client }
    })
    if (!$pending) {throw 'No matching event spooled during gateway outage'}
    $gateway=Start-Gateway
    Start-Sleep -Seconds 10
    Verify-Connection $offline
    $id=$pending[0].event_id
    if ($id -notmatch '^[A-Z0-9]{26}$' -or (Query-Db "SELECT count(*) FROM events WHERE event_id='$id'") -ne '1') {throw 'Recovered event ID mismatch'}
    Write-Host "PASS offline spool and original event ID. Measuring $Minutes minutes: $RunDirectory"
    $resources=Join-Path $RunDirectory resources.jsonl
    $initial=Get-Content -LiteralPath $resources -Tail 1 | ConvertFrom-Json
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $peakMemory=0
    do {
        if ($collector.HasExited) {throw 'Agent exited during measurement'}
        Start-Sleep -Seconds 5
    } until ($watch.Elapsed.TotalMinutes -ge $Minutes)
    $final=Get-Content -LiteralPath $resources -Tail 1 | ConvertFrom-Json
    $seconds=([datetimeoffset]$final.at-[datetimeoffset]$initial.at).TotalSeconds
    $peakMemory=$final.peak
    $log=Select-String -LiteralPath (Join-Path $RunDirectory agent.log) -Pattern 'sample_ms=(\d+).*queue_bytes=(\d+) etw_status=(\d+) etw_lost=(\d+)'
    $durations=@($log | ForEach-Object {[int]$_.Matches[0].Groups[1].Value} | Sort-Object)
    if ($durations.Count -lt 25*$Minutes) {throw 'Sampling stalled'}
    $result=[ordered]@{duration_seconds=$watch.Elapsed.TotalSeconds;samples=$durations.Count;
        sample_p95_ms=$durations[[math]::Ceiling(.95*$durations.Count)-1];cpu_machine_percent=100*($final.cpu-$initial.cpu)/($seconds*[Environment]::ProcessorCount);
        peak_working_set_mib=$peakMemory/1MB;queue_peak_bytes=($log | ForEach-Object {[long]$_.Matches[0].Groups[2].Value} | Measure-Object -Maximum).Maximum;
        etw_status=$log[-1].Matches[0].Groups[3].Value;etw_lost=$log[-1].Matches[0].Groups[4].Value;ipv6_real=[bool]$v6}
    $result | ConvertTo-Json | Tee-Object -FilePath (Join-Path $RunDirectory summary.json)
} finally {
    [void]$stop.Set()
    if ($collector) { [void]$collector.WaitForExit(15000) }
    if ($gateway -and !$gateway.HasExited) { $gateway.Kill(); $gateway.WaitForExit() }
    $stop.Dispose()
    $env:DEMO_DATABASE_URL=$previous
    if ($dbCreated) { & docker.exe compose -f $compose exec -T postgres dropdb -U demo $db }
}
