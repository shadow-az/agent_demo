param(
    [ValidatePattern('^[0-9]{4}-Q[1-4]$')][string] $Quarter,
    [ValidateRange(1, 65535)][int] $GatewayPort = 8080
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$gateway = Join-Path $root '.demo/gateway.exe'
if (!(Test-Path -LiteralPath $gateway)) { throw 'Run deploy/build.ps1 first.' }
$arguments = @('replay', '-gateway', "http://127.0.0.1:$GatewayPort")
if ($Quarter) { $arguments += @('-quarter', $Quarter) }
& $gateway @arguments
exit $LASTEXITCODE
