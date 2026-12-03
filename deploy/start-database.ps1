$ErrorActionPreference = 'Stop'

if ($env:DEMO_DATABASE_URL) { return }

$docker = Get-Command docker.exe -ErrorAction SilentlyContinue
if (!$docker) { throw 'Docker CLI was not found. Install Docker Desktop and reopen the launcher.' }

function Test-DockerReady {
    $ErrorActionPreference = 'Continue'
    & $docker.Source info --format '{{.ServerVersion}}' 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

if (!(Test-DockerReady)) {
    Write-Host 'Starting Docker Desktop...'
    & $docker.Source desktop start --detach
    if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop could not start. Check its status and try again.' }

    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    while (!(Test-DockerReady)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Docker Desktop is not ready yet. Check its status and try again.' }
        Start-Sleep -Seconds 2
    }
}

Write-Host 'Starting PostgreSQL 16...'
& $docker.Source compose -f (Join-Path $PSScriptRoot 'compose.yaml') up -d --wait --wait-timeout 90
if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL did not start. Check Docker Compose output above.' }
