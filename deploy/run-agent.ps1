param(
    [string] $HostId,
    [string] $TargetIP = '127.0.0.1',
    [ValidateRange(1, 65535)][int] $TargetPort = 18081,
    [ValidateRange(1, 65535)][int] $GatewayPort = 8080,
    [ValidateSet('targeted', 'full')][string] $CaptureMode = 'targeted',
    [string] $Queue
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$agent = Join-Path $root 'agent/build/Release/outbound-agent.exe'
if (!(Test-Path -LiteralPath $agent)) { throw 'Run deploy/build.ps1 first.' }
if (!$Queue) {
    $queueName = if ($CaptureMode -eq 'full') { 'agent-queue-full' } else { 'agent-queue' }
    $Queue = Join-Path $root ".demo/$queueName"
}
$arguments = @('--gateway-port', $GatewayPort, '--queue', $Queue)
if ($HostId) { $arguments += @('--host-id', $HostId) }
if ($CaptureMode -eq 'full') { $arguments += @('--capture-mode', 'full') }
else { $arguments += @('--target-ip', $TargetIP, '--target-port', $TargetPort) }
& $agent @arguments
exit $LASTEXITCODE
