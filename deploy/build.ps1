$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$goExe = Join-Path $root '.dev-tools/go/bin/go.exe'
if (!(Test-Path -LiteralPath $goExe)) {
    $go = Get-Command go.exe -ErrorAction SilentlyContinue
    if (!$go) { throw 'Install Go 1.27.4 or newer before building.' }
    $goExe = $go.Source
}

$cmake = Get-Command cmake.exe -ErrorAction SilentlyContinue
$cmakeExe = if ($cmake) { $cmake.Source }
if (!$cmakeExe) {
    $finder = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path -LiteralPath $finder) {
        $cmakeExe = & $finder -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe' | Select-Object -First 1
    }
}
if (!$cmakeExe) { throw 'Install CMake 3.24+ and Visual Studio 2022 C++ Build Tools.' }

New-Item -ItemType Directory -Force -Path (Join-Path $root '.demo') | Out-Null
$env:GOCACHE = Join-Path $root '.dev-tools/go-build'
$env:GOMODCACHE = Join-Path $root '.dev-tools/go-mod'
$env:npm_config_cache = Join-Path $root '.dev-tools/npm-cache'

Push-Location (Join-Path $root 'server')
try {
    & $goExe build -mod=readonly -o (Join-Path $root '.demo/gateway.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'Go gateway build failed.' }
} finally {
    Pop-Location
}

Push-Location (Join-Path $root 'console')
try {
    & npm.cmd ci --no-fund --no-audit
    if ($LASTEXITCODE -ne 0) { throw 'Console dependency installation failed.' }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw 'Console build failed.' }
} finally {
    Pop-Location
}

$agentSource = Join-Path $root 'agent'
$agentBuild = Join-Path $agentSource 'build'
& $cmakeExe -S $agentSource -B $agentBuild -G 'Visual Studio 17 2022' -A x64
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
& $cmakeExe --build $agentBuild --config Release
if ($LASTEXITCODE -ne 0) { throw 'C++ Agent build failed.' }
