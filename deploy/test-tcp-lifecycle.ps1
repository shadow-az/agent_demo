param(
    [ValidateRange(1,30)][int] $Minutes = 30,
    [string] $AgentExe,
    [string] $GatewayExe,
    [switch] $IncludeContext,
    [string] $OsqueryPath = $env:DEMO_OSQUERY_PATH,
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
    $agentArgs = @('--capture-mode','full','--host-id','etw-acceptance','--gateway-port',$GatewayPort,'--queue',('"'+$queue+'"'),'--launcher-pid',$OwnerPid)
    if ($IncludeContext) { $agentArgs += @('--context','on') }
    $child=Start-Process $AgentExe -ArgumentList $agentArgs -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $RunDirectory agent.log) -RedirectStandardError (Join-Path $RunDirectory agent.err)
    while (!$child.WaitForExit(5000)) {
        $child.Refresh()
        [pscustomobject]@{cpu=$child.TotalProcessorTime.TotalSeconds;peak=$child.PeakWorkingSet64;at=[datetime]::UtcNow.ToString('o')} |
            ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $RunDirectory resources.jsonl)
    }
    exit $child.ExitCode
}
if ($IncludeContext) {
    if (!$OsqueryPath) {
        $OsqueryPath = Join-Path $root '.dev-tools/osquery-5.24.1/osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryi.exe'
    }
    $OsqueryPath = (Resolve-Path -LiteralPath $OsqueryPath).Path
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
function Start-ContextChecks {
    $socket = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    try {
        $name = 'www.example.org'
        $answers = @(Resolve-DnsName -Name $name -Type A -DnsOnly -NoHostsFile -QuickTimeout | Where-Object IPAddress | Select-Object -ExpandProperty IPAddress)
        if (!$answers.Count) { throw 'Windows DNS lookup returned no test answer' }
        $port = $socket.Client.LocalEndPoint.Port
        $deadline = [datetime]::UtcNow.AddSeconds(75)
        do {
            $udp = Query-Db "SELECT count(*) FROM context_observations WHERE kind='udp_endpoint' AND pid=$PID AND payload#>>'{udp,ip}'='127.0.0.1' AND payload#>>'{udp,port}'='$port'"
            $dns = @(Query-Db "SELECT jsonb_array_elements_text(payload#>'{dns,answers}') FROM context_observations WHERE kind='dns' AND pid=$PID AND lower(rtrim(payload#>>'{dns,name}','.'))='$name' AND payload#>>'{dns,status}'='0'")
            $categories = @(Query-Db "SELECT DISTINCT payload#>>'{asset,category}' FROM context_observations WHERE kind='asset' ORDER BY 1")
            if ([int]$udp -gt 0 -and ($dns | Where-Object { $_ -in $answers }) -and 'process' -in $categories -and 'software' -in $categories) {
                Write-Host "PASS DNS answer and PID, UDP local endpoint and PID, and osquery categories: $categories"
                return
            }
            if ($collector.HasExited -or [datetime]::UtcNow -ge $deadline) {
                throw "Context verification failed. UDP rows=$udp, DNS answers=$($dns.Count), osquery categories=$categories. See $RunDirectory"
            }
            Start-Sleep -Seconds 2
        } while ($true)
    } finally { $socket.Dispose() }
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
    if ($IncludeContext) { $argsList += '-IncludeContext' }
    $collector=Start-Process powershell.exe -Verb RunAs -ArgumentList $argsList -WindowStyle Hidden -PassThru
    $deadline=[datetime]::UtcNow.AddSeconds(45)
    do {
        if ($collector.HasExited -or [datetime]::UtcNow -gt $deadline) {throw 'Timed out waiting for ETW session'}
        Start-Sleep -Milliseconds 250
    } until (Select-String -LiteralPath (Join-Path $RunDirectory agent.log) -Pattern 'kernel_network_status=0$' -Quiet -ErrorAction SilentlyContinue)
    $ipv6Error = $null
    $short=Make-Connection ([Net.IPAddress]::Loopback) 30
    $long=Make-Connection ([Net.IPAddress]::Loopback) 4500
    try { $v6=Make-Connection ([Net.IPAddress]::IPv6Loopback) 50 } catch [Net.Sockets.SocketException] {
        $ipv6Error = $_.Exception.ErrorCode
        Write-Host "IPv6 unavailable: $ipv6Error"
    }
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
    if ($IncludeContext) {
        $inbox = Join-Path $RunDirectory 'queue/asset-inbox'
        $inventoryArgs = @('inventory','-host-id','etw-acceptance','-inbox',('"' + $inbox + '"'),'-osquery',('"' + $OsqueryPath + '"'))
        $inventory = Start-Process $GatewayExe -ArgumentList $inventoryArgs -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $RunDirectory inventory.err)
        Start-ContextChecks
    }
    Write-Host "PASS offline spool and original event ID. Measuring $Minutes minutes: $RunDirectory"
    $resources=Join-Path $RunDirectory resources.jsonl
    $initial=Get-Content -LiteralPath $resources -Tail 1 | ConvertFrom-Json
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $logPath = Join-Path $RunDirectory agent.log
    $firstLine = @(Get-Content -LiteralPath $logPath).Count
    $pattern = 'sample_ms=(\d+).*queue_full=(\d+) queue_bytes=(\d+) etw_status=(\d+) etw_lost=(\d+)'
    $baseline = Select-String -LiteralPath $logPath -Pattern $pattern | Select-Object -Last 1
    do {
        if ($collector.HasExited -or ($inventory -and $inventory.HasExited)) {throw 'A collector exited during measurement'}
        Start-Sleep -Seconds 5
    } until ($watch.Elapsed.TotalMinutes -ge $Minutes)
    $final=Get-Content -LiteralPath $resources -Tail 1 | ConvertFrom-Json
    $seconds=([datetimeoffset]$final.at-[datetimeoffset]$initial.at).TotalSeconds
    $window = @(Get-Content -LiteralPath $logPath | Select-Object -Skip $firstLine)
    $log = @($window | Select-String -Pattern $pattern)
    $durations=@($log | ForEach-Object {[int]$_.Matches[0].Groups[1].Value} | Sort-Object)
    if ($durations.Count -lt 25*$Minutes) {throw 'Sampling stalled'}
    $contextLimits = @($window | Select-String -Pattern '^context_written=(\d+) context_queue_full=(\d+)')
    $result=[ordered]@{profile=$(if ($IncludeContext) {'tcp_dns_udp_asset'} else {'tcp'});
        duration_seconds=$watch.Elapsed.TotalSeconds;samples=$durations.Count;
        sample_p95_ms=$durations[[math]::Ceiling(.95*$durations.Count)-1];cpu_machine_percent=100*($final.cpu-$initial.cpu)/($seconds*[Environment]::ProcessorCount);
        peak_working_set_mib=$final.peak/1MB;queue_peak_bytes=($log | ForEach-Object {[long]$_.Matches[0].Groups[3].Value} | Measure-Object -Maximum).Maximum;
        tcp_queue_full=[long]($log | ForEach-Object {[long]$_.Matches[0].Groups[2].Value} | Measure-Object -Sum).Sum;
        context_queue_full=[long]($contextLimits | ForEach-Object {[long]$_.Matches[0].Groups[2].Value} | Measure-Object -Sum).Sum;
        etw_status=[int]$log[-1].Matches[0].Groups[4].Value;
        etw_lost_delta=[long]$log[-1].Matches[0].Groups[5].Value-[long]$baseline.Matches[0].Groups[5].Value;
        ipv6_real=[bool]$v6;ipv6_error=$ipv6Error}
    if ($IncludeContext) {
        $result.context_counts = @(Query-Db "SELECT kind || '=' || count(*) FROM context_observations GROUP BY kind ORDER BY kind")
    }
    $result | ConvertTo-Json | Tee-Object -FilePath (Join-Path $RunDirectory summary.json)
} finally {
    [void]$stop.Set()
    if ($collector) { [void]$collector.WaitForExit(15000) }
    if ($inventory -and !$inventory.HasExited) { $inventory.Kill(); $inventory.WaitForExit() }
    if ($gateway -and !$gateway.HasExited) { $gateway.Kill(); $gateway.WaitForExit() }
    $stop.Dispose()
    $env:DEMO_DATABASE_URL=$previous
    if ($dbCreated) { & docker.exe compose -f $compose exec -T postgres dropdb -U demo $db }
}
