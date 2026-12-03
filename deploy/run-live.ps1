param(
    [string] $TargetIP = '127.0.0.1',
    [ValidateRange(1, 65535)][int] $TargetPort = 18081,
    [ValidateRange(10, 120)][int] $HoldSeconds = 12,
    [switch] $ExternalListener
)

$ErrorActionPreference = 'Stop'
$target = [System.Net.IPAddress]::Parse($TargetIP)
$listener = $null
$accepted = $null
$client = [System.Net.Sockets.TcpClient]::new($target.AddressFamily)
try {
    if (!$ExternalListener) {
        if (![System.Net.IPAddress]::IsLoopback($target)) {
            throw 'For a non-loopback target, provide an authorized test listener and use -ExternalListener.'
        }
        $listener = [System.Net.Sockets.TcpListener]::new($target, $TargetPort)
        $listener.Start()
    }
    $connect = $client.ConnectAsync($target, $TargetPort)
    if (!$connect.Wait(5000)) { throw 'TCP connection timed out.' }
    if ($listener) { $accepted = $listener.AcceptTcpClient() }
    Write-Host "PID $PID opened $($client.Client.LocalEndPoint) -> $($client.Client.RemoteEndPoint) for $HoldSeconds seconds."
    Start-Sleep -Seconds $HoldSeconds
} finally {
    if ($accepted) { $accepted.Dispose() }
    $client.Dispose()
    if ($listener) { $listener.Stop() }
}
