param([ValidateRange(1, 65535)][int] $Port = 8080)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$gateway = Join-Path $root '.demo/gateway.exe'
if (!(Test-Path -LiteralPath $gateway)) { throw 'Run deploy/build.ps1 first.' }
if (!(Test-Path -LiteralPath (Join-Path $root 'console/dist/index.html'))) { throw 'Build the console first.' }

& (Join-Path $PSScriptRoot 'start-database.ps1')
& $gateway serve -listen "127.0.0.1:$Port" -rules (Join-Path $root 'rules/field.yaml') -console (Join-Path $root 'console/dist')
exit $LASTEXITCODE
