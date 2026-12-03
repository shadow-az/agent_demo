param(
    [Parameter(Mandatory)][string] $Zip,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string] $ExpectedSha256
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$gateway = Join-Path $root '.demo/gateway.exe'
if (!(Test-Path -LiteralPath $gateway)) { throw 'Run deploy/build.ps1 first.' }
$file = Get-Item -LiteralPath $Zip
& $gateway verify-evidence -expected-sha256 $ExpectedSha256 $file.FullName
exit $LASTEXITCODE
