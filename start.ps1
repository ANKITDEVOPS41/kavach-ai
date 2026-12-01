param([switch]$Demo, [switch]$Install)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$python = Join-Path $PSScriptRoot '.venv-isolated\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe' }
if (-not (Test-Path -LiteralPath $python)) {
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    python -m venv (Join-Path $PSScriptRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python virtual environment.' }
    $Install = $true
}
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) { throw 'Node.js and npm are required.' }
if ($Install) {
    & $python -m pip install -r (Join-Path $PSScriptRoot 'backend\requirements.txt') -r (Join-Path $PSScriptRoot 'backend\requirements-dev.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
    Push-Location (Join-Path $PSScriptRoot 'frontend')
    try { npm.cmd ci; if ($LASTEXITCODE -ne 0) { throw 'Frontend dependency installation failed.' } } finally { Pop-Location }
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'frontend\node_modules'))) { throw 'Frontend dependencies are missing. Run .\start.ps1 -Install -Demo.' }
& $python -c 'import fastapi,uvicorn,pydantic_settings,httpx,cryptography,jwt,regex,yaml'
if ($LASTEXITCODE -ne 0) { throw 'Python dependencies are missing. Run .\start.ps1 -Install -Demo.' }

$envFile = Join-Path $PSScriptRoot '.env'
if (-not (Test-Path -LiteralPath $envFile)) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $jwtSecret = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    $example = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '.env.example')
    $example = $example.Replace('JWT_SECRET=', "JWT_SECRET=$jwtSecret")
    [System.IO.File]::WriteAllText($envFile, $example, [System.Text.UTF8Encoding]::new($false))
    $jwtSecret = $null
}
foreach ($port in 8000,5173) {
    $probe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
    try { $probe.Start() } catch { throw "Port $port is already in use; stop the existing service before launching." } finally { $probe.Stop() }
}

$backend = Join-Path $PSScriptRoot 'backend'
$frontend = Join-Path $PSScriptRoot 'frontend'
$backendJob = $null
$frontendJob = $null
try {
    $backendJob = Start-Job -ArgumentList $backend,$python,[bool]$Demo -ScriptBlock {
        param($directory,$interpreter,$demo)
        Set-Location -LiteralPath $directory
        $env:PYTHONPATH = $directory
        $env:PYTHONUNBUFFERED = '1'
        if ($demo) { $env:KAVACH_DEMO_MODE='true'; $env:KAVACH_ENABLE_TAMPER_DEMO='true' }
        & $interpreter -u -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 --no-proxy-headers --no-access-log 2>&1 | ForEach-Object { "$_" }
    }
    $frontendJob = Start-Job -ArgumentList $frontend -ScriptBlock {
        param($directory)
        Set-Location -LiteralPath $directory
        & npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort 2>&1 | ForEach-Object { "$_" }
    }
    $healthy = $false
    for ($i=0; $i -lt 40; $i++) {
        Receive-Job -Job $backendJob -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        Receive-Job -Job $frontendJob -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        if ($backendJob.State -ne 'Running' -or $frontendJob.State -ne 'Running') { throw 'A service exited during startup.' }
        try {
            $backendReady = (Invoke-RestMethod -Uri 'http://127.0.0.1:8000/healthz' -TimeoutSec 2).status -eq 'ok'
            $frontendReady = (Invoke-WebRequest -Uri 'http://127.0.0.1:5173/' -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200
            if ($backendReady -and $frontendReady) { $healthy=$true; break }
        } catch { }
        Start-Sleep -Milliseconds 500
    }
    if (-not $healthy) { throw 'Backend health check failed. Check the service output above.' }
    Write-Host 'Console: http://127.0.0.1:5173'
    Write-Host 'API documentation: http://127.0.0.1:8000/docs'
    Write-Host 'New demo account passwords are printed once when created; the demo token is printed at each startup. Press Ctrl+C to stop.'
    while ($backendJob.State -eq 'Running' -and $frontendJob.State -eq 'Running') {
        Receive-Job -Job $backendJob -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        Receive-Job -Job $frontendJob -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        Start-Sleep -Milliseconds 500
    }
    throw 'A service stopped; shutting down the launcher.'
} finally {
    foreach ($job in @($backendJob,$frontendJob)) {
        if ($null -ne $job) { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}
