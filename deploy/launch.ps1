param(
    [ValidateRange(1, 65535)][int] $Port = 8080,
    [ValidateSet('targeted', 'full')][string] $CaptureMode = 'targeted',
    [switch] $NoBrowser,
    [switch] $EnableEtw,
    [switch] $NoEtw,
    [switch] $CollectContext,
    [string] $OsqueryPath = $env:DEMO_OSQUERY_PATH,
    [string] $QueuePath
)

$ErrorActionPreference = 'Stop'
$collectTelemetry = $CollectContext -or $CaptureMode -eq 'full'
$requestEtw = !$NoEtw -and ($EnableEtw -or $CaptureMode -eq 'full')
if ($requestEtw -and !$collectTelemetry) { throw '-EnableEtw requires full TCP mode or -CollectContext.' }
$root = Split-Path -Parent $PSScriptRoot
$state = Join-Path $root '.demo'
$gateway = Join-Path $state 'gateway.exe'
$agent = Join-Path $root 'agent/build/Release/outbound-agent.exe'
$index = Join-Path $root 'console/dist/index.html'
$url = "http://127.0.0.1:$Port"
$consoleUrl = if ($CaptureMode -eq 'full') { "$url/?capture_mode=full" } else { $url }
$lockPath = Join-Path $state 'launcher.lock'
$sessionName = "$CaptureMode $Port"
if ($collectTelemetry) { $sessionName += ' context' }
if ($requestEtw) { $sessionName += ' etw' }
if ($QueuePath) {
    $QueuePath = [IO.Path]::GetFullPath($QueuePath)
    $sessionName += " queue=$QueuePath"
}
$lock = $null
$gatewayProcess = $null
$agentProcess = $null
$inventoryProcess = $null
$agentStop = $null

function Test-DemoReady {
    try {
        $health = Invoke-RestMethod -Uri "$url/healthz" -TimeoutSec 2
        if ($health.status -ne 'ok') { return $false }
        $page = Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 2
        return $page.Content.Trim() -ceq [IO.File]::ReadAllText($index).Trim()
    } catch {
        return $false
    }
}

function Start-DemoProcess($Executable, $Arguments, $Name) {
    Start-Process -FilePath $Executable -ArgumentList $Arguments -WorkingDirectory $root -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $state "$Name.log") -RedirectStandardError (Join-Path $state "$Name.err")
}

function Open-DemoConsole {
    Write-Host "Console: $consoleUrl"
    if (!$NoBrowser) { Start-Process $consoleUrl }
}

function Read-LauncherMode {
    try {
        $stream = [IO.File]::Open($lockPath, 'Open', 'Read', 'ReadWrite')
        try {
            $reader = [IO.StreamReader]::new($stream)
            return $reader.ReadToEnd()
        } finally { $stream.Dispose() }
    } catch [IO.IOException] {
        # Older launchers hold an exclusive lock and only support targeted mode.
        return "targeted 8080"
    }
}

function Get-MatchingAgent {
    $running = @(Get-Process -Name 'outbound-agent' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $agent })
    if (!$running.Count) { return }
    if ($running.Count -ne 1) { throw 'Stop the existing Demo Agent processes before switching modes.' }
    $existingAgent = Get-CimInstance Win32_Process -Filter "ProcessId=$($running[0].Id)"
    if ($running[0].HasExited) { return }
    $command = $existingAgent.CommandLine
    if (!$command) { throw 'Cannot verify the existing Agent. Stop it before switching modes.' }
    # Reclaim only instances with a launcher-generated command line.
    if ($command -match '^(?:"[^"]+"|\S+)\s+--gateway-port\s+"?\d+"?(?:\s+--capture-mode\s+"?(?:full|targeted)"?)?(?:\s+--context\s+"?on"?)?(?:\s+--host-id\s+"?[A-Za-z0-9._-]+"?)?(?:\s+--queue\s+(?:"[^"]+"|\S+))?(?:\s+--launcher-pid\s+"?(\d+)"?)?\s*$') {
        $ownerId = if ($Matches[1]) { [uint32]$Matches[1] } else { $existingAgent.ParentProcessId }
        $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerId"
        if (!$owner -or ($owner.CreationDate -and $existingAgent.CreationDate -and $owner.CreationDate -gt $existingAgent.CreationDate)) {
            if (!$running[0].HasExited) {
                Write-Host "Stopping Agent $($running[0].Id) left by a closed launch window."
                $running[0].Kill()
                if (!$running[0].WaitForExit(10000)) { throw 'The orphaned Agent could not be stopped.' }
            }
            return
        }
    }
    $mode = 'targeted'
    $gatewayPort = 8080
    if ($command -match '\s--capture-mode\s+"?(full|targeted)"?(?=\s|$)') { $mode = $Matches[1] }
    if ($command -match '\s--gateway-port\s+"?(\d+)"?(?=\s|$)') { $gatewayPort = [int]$Matches[1] }
    if ($mode -ne $CaptureMode -or $gatewayPort -ne $Port) {
        throw "An Agent is running in $mode mode on port $gatewayPort. Stop its launch window before switching."
    }
    if ($collectTelemetry -or $requestEtw -or $QueuePath -or $command -match '\s--(?:context|queue)\s') {
        throw 'Close the existing Agent before changing context collection or ETW privileges.'
    }
    return $running[0]
}

function Initialize-TargetedDemo {
    Write-Host 'Loading rule samples...'
    & $gateway replay -gateway $url
    if ($LASTEXITCODE -ne 0) { throw 'The rule samples could not be loaded.' }

    $now = [DateTime]::UtcNow
    $month = 1 + 3 * [Math]::Floor(($now.Month - 1) / 3)
    $from = [DateTime]::new($now.Year, $month, 1, 0, 0, 0, [DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $liveHost = & $agent --print-host-id
    if ($LASTEXITCODE -ne 0 -or !$liveHost) { throw 'Cannot resolve the local Agent host ID. Rebuild the Agent or set DEMO_HOST_ID.' }
    if ($runningAgent) {
        $existing = Get-CimInstance Win32_Process -Filter "ProcessId=$($runningAgent.Id)"
        if ($existing.CommandLine -match '\s--host-id\s+"?([A-Za-z0-9._-]+)"?(?=\s|$)') { $liveHost = $Matches[1] }
    }
    $liveUrl = "$url/v1/events?source=live&host_id=$liveHost&from=$from"
    if (!(Invoke-RestMethod -Uri $liveUrl -TimeoutSec 5).events) {
        Write-Host 'Capturing a real TCP connection...'
        & (Join-Path $PSScriptRoot 'run-live.ps1')
        $deadline = [DateTime]::UtcNow.AddSeconds(8)
        while (!(Invoke-RestMethod -Uri $liveUrl -TimeoutSec 5).events) {
            if ([DateTime]::UtcNow -ge $deadline) {
                throw 'The live event did not arrive. Check the running Agent or .demo/launcher-agent.err.'
            }
            Start-Sleep -Milliseconds 350
        }
    }
}

New-Item -ItemType Directory -Force -Path $state | Out-Null
try {
    try {
        $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'Read')
    } catch [IO.IOException] {
        if (($_.Exception.GetBaseException().HResult -band 0xFFFF) -notin @(32, 33)) { throw }
        $existing = Read-LauncherMode
        if ($existing -and $existing -ne $sessionName) {
            throw "The launcher is running in $existing. Press Enter in that window before switching."
        }
        if ($existing -and (Test-DemoReady)) { Open-DemoConsole }
        else { Write-Host 'The Demo is already starting. Check the first launcher window.' }
        return
    }
    $session = [Text.Encoding]::UTF8.GetBytes($sessionName)
    $lock.SetLength(0)
    $lock.Write($session, 0, $session.Length)
    $lock.Flush()

    if (!(Test-Path -LiteralPath $gateway) -or !(Test-Path -LiteralPath $agent) -or !(Test-Path -LiteralPath $index)) {
        Write-Host 'Building the Demo for the first launch...'
        & (Join-Path $PSScriptRoot 'build.ps1')
    }
    $runningAgent = Get-MatchingAgent
    $agentHelp = & $agent --help
    if ($CaptureMode -eq 'full' -and !($agentHelp -match '--capture-mode')) {
        throw 'This Agent build predates full TCP. Build the project before starting full mode.'
    }

    if (!(Test-DemoReady)) {
        & (Join-Path $PSScriptRoot 'start-database.ps1')
        Write-Host 'Starting the gateway...'
        $gatewayProcess = Start-DemoProcess $gateway @('serve', '-listen', "127.0.0.1:$Port") 'launcher-gateway'
        $deadline = [DateTime]::UtcNow.AddSeconds(70)
        while (!(Test-DemoReady)) {
            if ($gatewayProcess.HasExited -or [DateTime]::UtcNow -ge $deadline) {
                throw "The gateway did not become ready on $url. See .demo/launcher-gateway.err."
            }
            Start-Sleep -Milliseconds 350
        }
    } else {
        Write-Host 'Reusing the running gateway.'
    }

    $features = Invoke-RestMethod -Uri "$url/healthz" -TimeoutSec 3
    if ($collectTelemetry -and $features.context_schema -ne 3) {
        throw 'Context collection requires the current gateway. Restart it with the current build.'
    }
    if (!$features.event_cursor) {
        throw 'The running gateway predates cursor pagination. Restart the project gateway with the current build.'
    }
    if ($CaptureMode -eq 'full' -and !$features.tcp_lifecycle) {
        throw 'The running gateway predates TCP lifecycle records. Restart it using the current build.'
    }
    if (!$runningAgent) {
        Write-Host "Starting the Windows Agent ($CaptureMode)..."
        $arguments = @('--gateway-port', $Port)
        if ($CaptureMode -eq 'full') { $arguments += @('--capture-mode', 'full') }
        if ($collectTelemetry) { $arguments += @('--context', 'on') }
        $launcherHost = & $agent --print-host-id
        if ($LASTEXITCODE -or !$launcherHost) { throw 'Cannot resolve the Agent host ID.' }
        $arguments += @('--host-id', $launcherHost)
        if ($QueuePath) { $arguments += @('--queue', ('"' + $QueuePath + '"')) }
        if ($agentHelp -match '--launcher-pid') {
            $agentStop = [Threading.EventWaitHandle]::new($false,'ManualReset',"Local\OutboundDemo.Stop.$PID")
            $arguments += @('--launcher-pid', $PID)
        }
        if ($requestEtw) {
            Write-Host 'Confirm Windows UAC to enable short TCP connections and DNS events.'
            $agentStart = [Diagnostics.ProcessStartInfo]::new($agent, ($arguments -join ' '))
            $agentStart.WorkingDirectory = $root
            $agentStart.UseShellExecute = $true
            $agentStart.Verb = 'runas'
            $agentStart.WindowStyle = 'Hidden'
            try {
                $agentProcess = [Diagnostics.Process]::Start($agentStart)
            } catch {
                $failure = $_.Exception.GetBaseException()
                if ($failure -isnot [ComponentModel.Win32Exception] -or $failure.NativeErrorCode -ne 1223) { throw }
                Write-Host 'UAC was cancelled. Continuing without elevation.'
            }
        }
        $ordinaryAgent = !$agentProcess
        if ($ordinaryAgent) {
            $agentProcess = Start-DemoProcess $agent $arguments 'launcher-agent'
        }
        Start-Sleep -Milliseconds 450
        if ($agentProcess.HasExited) { throw 'The Agent exited during startup. See .demo/launcher-agent.err.' }
        if ($ordinaryAgent -and (Select-String -LiteralPath (Join-Path $state 'launcher-agent.log') -Pattern '^(kernel_network_status|dns_etw_status)=5$' -Quiet -ErrorAction SilentlyContinue)) {
            Write-Host 'ETW requires permission on this Windows session. TCP and UDP snapshots are active. Confirm UAC at the next full-mode launch to enable ETW.'
        }
    }

    if ($collectTelemetry -and !$runningAgent) {
        if (!$OsqueryPath) {
            $OsqueryPath = Join-Path $root '.dev-tools/osquery-5.24.1/osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryi.exe'
        }
        if (Test-Path -LiteralPath $OsqueryPath -PathType Leaf) {
            $queueName = if ($CaptureMode -eq 'full') { 'agent-queue-full' } else { 'agent-queue' }
            $inventoryQueue = if ($QueuePath) { $QueuePath } else { Join-Path $state $queueName }
            $inbox = Join-Path $inventoryQueue 'asset-inbox'
            $inventoryProcess = Start-DemoProcess $gateway @('inventory','-host-id',$launcherHost,'-inbox',('"' + $inbox + '"'),'-osquery',('"' + $OsqueryPath + '"')) 'launcher-inventory'
        } else { Write-Host 'Asset inventory unavailable: set DEMO_OSQUERY_PATH to osqueryi.exe 5.24.x.' }
    }

    if ($CaptureMode -eq 'targeted') { Initialize-TargetedDemo }

    Open-DemoConsole
    Write-Host 'Demo ready. Press Enter to stop the services started by this window.'
    [void][Console]::ReadLine()
} catch {
    Write-Host ("Startup failed: " + $_.Exception.Message) -ForegroundColor Red
    exit 1
} finally {
    if ($agentStop) {
        [void]$agentStop.Set()
        if ($agentProcess -and !$agentProcess.HasExited) { [void]$agentProcess.WaitForExit(10000) }
        $agentStop.Dispose()
    }
    foreach ($process in @($inventoryProcess, $agentProcess, $gatewayProcess)) {
        if ($process -and !$process.HasExited) {
            $process.Kill()
            $process.WaitForExit()
        }
    }
    if ($lock) { $lock.Dispose() }
}
