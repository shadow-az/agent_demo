$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Split-Path -Parent $PSScriptRoot
$tag = [guid]::NewGuid().ToString('N').Substring(0, 12)
$db = "demo_acceptance_$tag"
$testRun = (New-Item -ItemType Directory -Force -Path (Join-Path $root ".demo/acceptance-$tag")).FullName
$compose = Join-Path $PSScriptRoot 'compose.yaml'
$gateway = Join-Path $root '.demo/gateway.exe'
$previousDB = $env:DEMO_DATABASE_URL
$previousHost = $env:DEMO_HOST_ID
$hostID = "demo-acceptance-$tag"
$created = $false

function Start-Launcher([string] $entry, [string] $queue) {
    $info = [Diagnostics.ProcessStartInfo]::new($env:ComSpec, ('/d /c {0} -NoBrowser -NoEtw -Port {1} -QueuePath "{2}"' -f $entry,$port,$queue))
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($info)
    [pscustomobject]@{ Child=$child; Output=$child.StandardOutput.ReadToEndAsync(); Errors=$child.StandardError.ReadToEndAsync() }
}

function Stop-Launcher($launcher) {
    if (!$launcher.Child.HasExited) {
        $launcher.Child.StandardInput.WriteLine()
        if (!$launcher.Child.WaitForExit(20000)) {
            $launcher.Child.Kill()
            $launcher.Child.WaitForExit()
        }
    }
    $log = $launcher.Output.GetAwaiter().GetResult()
    Write-Host $log
    Write-Host $launcher.Errors.GetAwaiter().GetResult()
    if ($launcher.Child.ExitCode -ne 0 -or $log -notlike '*Demo ready*') {
        throw 'The one-click launcher did not become ready or exit cleanly.'
    }
}

function Wait-ForEvents($launcher, [string] $mode, [int] $localPort = 0) {
    $deadline = [datetime]::UtcNow.AddSeconds(100)
    do {
        if ($launcher.Child.HasExited -or [datetime]::UtcNow -ge $deadline) { throw "No live records in $mode mode." }
        try {
            $events = (Invoke-RestMethod "$base/v1/events?source=live&capture_mode=$mode&host_id=$hostID" -TimeoutSec 3).events
            if ($localPort) {
                $events = @($events | Where-Object { $_.src_port -eq $localPort -and $_.pid -eq $PID })
            }
            if ($events) { return $events }
        } catch {
            # The gateway can still be applying migrations during startup.
        }
        Start-Sleep -Milliseconds 350
    } while ($true)
}

function Post-Demo([string] $route, $body) {
    Invoke-RestMethod -Uri ($base + $route) -Method Post -ContentType 'application/json' -Body (ConvertTo-Json -InputObject $body -Compress) -TimeoutSec 20
}

function Save-VerifiedArtifact($artifact, [string] $filename) {
    $path = Join-Path $testRun $filename
    Invoke-WebRequest -Uri ($base + $artifact.download_url) -UseBasicParsing -OutFile $path -TimeoutSec 20
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $artifact.sha256) {
        throw "SHA-256 mismatch for $filename"
    }
    return $path
}

function Assert-Counts($counts) {
    if ([int]$counts.normal -ne 4 -or [int]$counts.review -ne 0 -or [int]$counts.alert -ne 0) {
        throw "Sample totals differ from 4 normal events: $(ConvertTo-Json $counts -Compress)"
    }
}

try {
    $env:DEMO_DATABASE_URL = $null
    & (Join-Path $PSScriptRoot 'start-database.ps1')
    & docker.exe compose -f $compose exec -T postgres createdb -U demo $db
    if ($LASTEXITCODE) { throw 'Failed to create the isolated acceptance database.' }
    $created = $true
    $env:DEMO_DATABASE_URL = "postgres://demo:demo-local-only@127.0.0.1:55432/${db}?sslmode=disable"
    $env:DEMO_HOST_ID = $hostID
    $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = $probe.LocalEndpoint.Port
    $probe.Stop()
    $base = "http://127.0.0.1:$port"

    $targeted = Start-Launcher 'Start-Demo.cmd' (Join-Path $testRun 'targeted')
    try {
        $live = @(Wait-ForEvents $targeted 'targeted')
        if ($live[0].dst_ip -ne '127.0.0.1' -or $live[0].dst_port -ne 18081) { throw 'Unexpected targeted endpoint.' }
        if ($live[0].rule_version -ne 'field-evidence-2' -or $live[0].score -ne 15) {
            throw 'Targeted events must use the field rule set and keep novelty signals at 15 points.'
        }
        Invoke-WebRequest $base -UseBasicParsing -TimeoutSec 5 | Out-Null
        Write-Host 'PASS empty database migrations, one-click targeted startup, console and controlled connection'

        $replay = & $gateway replay -gateway $base
        if ($LASTEXITCODE -or ($replay | ConvertFrom-Json).duplicates -ne 4) { throw 'Expected four duplicate replay events.' }
        $summaryPath = '/v1/events/summary?source=replay&environment=demo'
        Assert-Counts (Invoke-RestMethod ($base + $summaryPath))

        $now = [datetime]::UtcNow
        $quarterIndex = [math]::Floor(($now.Month - 1) / 3)
        $first = [datetime]::new($now.Year, [int](1 + 3 * $quarterIndex), 1)
        $last = $first.AddMonths(3).AddDays(-1)
        $report = Post-Demo '/v1/reports' @{ quarter="$($now.Year)-Q$(1 + $quarterIndex)"; source='replay'; environment='demo' }
        $csv = Post-Demo '/v1/products/outbound-risk-daily/exports' @{ from_date=$first.ToString('yyyy-MM-dd'); to_date=$last.ToString('yyyy-MM-dd'); source='replay'; environment='demo' }
        if ($report.event_count -ne 4 -or $csv.event_count -ne 4) { throw 'Export counts differ from the console.' }
        Save-VerifiedArtifact $report 'quarter.xlsx' | Out-Null
        $csvPath = Save-VerifiedArtifact $csv 'daily.csv'
        $totals = @{}
        Import-Csv -LiteralPath $csvPath | ForEach-Object { $totals[$_.status] += [int]$_.event_count }
        Assert-Counts $totals
        $reproduced = Post-Demo "/v1/exports/$($report.export_id)/reproduce" @{}
        if ($reproduced.event_count -ne 4 -or $reproduced.reproduced_from -ne $report.export_id) {
            throw 'Reproduced report does not reference the original export.'
        }
        Save-VerifiedArtifact $reproduced 'quarter-reproduced.xlsx' | Out-Null

        $sample = (Invoke-RestMethod "$base/v1/events?source=replay&status=normal").events[0]
        $evidence = Post-Demo "/v1/events/$($sample.event_id)/evidence" @{}
        $zip = Save-VerifiedArtifact $evidence 'evidence.zip'
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $reader = [IO.StreamReader]::new($archive.GetEntry('event.json').Open())
            try { $event = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($event.event_id -ne $sample.event_id) { throw 'ZIP event ID differs from the selected event.' }
        } finally { $archive.Dispose() }
        Write-Host 'PASS replay counts, CSV and XLSX download, report reproduction, evidence ID and digests'
    } finally { Stop-Launcher $targeted }

    $full = Start-Launcher 'Start-Full-TCP.cmd' (Join-Path $testRun 'full')
    try {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $listener.Start()
            $client.Connect([Net.IPAddress]::Loopback,$listener.LocalEndpoint.Port)
            $peer = $listener.AcceptTcpClient()
            $fullEvents = @(Wait-ForEvents $full 'full' $client.Client.LocalEndPoint.Port)
            Assert-Counts (Invoke-RestMethod ($base + $summaryPath))
        } finally { $client.Dispose(); if ($peer) {$peer.Dispose()}; $listener.Stop() }
        if ($fullEvents.Count -ne 1) { throw 'Expected one full observation for the test client socket.' }
        Write-Host 'PASS one-click full startup, matching local PID and endpoint, and unchanged fixed-target totals'
    } finally { Stop-Launcher $full }
    $targeted = Start-Launcher 'Start-Demo.cmd' (Join-Path $testRun 'targeted')
    try {
        Wait-ForEvents $targeted 'targeted' | Out-Null
        Assert-Counts (Invoke-RestMethod ($base + $summaryPath))
        Write-Host 'PASS switching from full mode back to targeted mode'
    } finally { Stop-Launcher $targeted }
    Write-Host "PASS fresh database demo. Verified artifacts: $testRun"
} finally {
    $env:DEMO_DATABASE_URL = $previousDB
    $env:DEMO_HOST_ID = $previousHost
    if ($created) { & docker.exe compose -f $compose exec -T postgres dropdb -U demo $db }
}
