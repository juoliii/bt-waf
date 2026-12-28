$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RootDir "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "==> [1/3] Building Vue 3 + TypeScript frontend (Vite -> server/webdist)..." -ForegroundColor Cyan
Push-Location (Join-Path $RootDir "web")
try {
    if (-not (Test-Path "node_modules")) {
        npm install --offline --no-audit --no-fund
    }
    npm run build
} finally {
    Pop-Location
}

Push-Location (Join-Path $RootDir "server")
try {
    Write-Host "==> [2/3] Building Windows single-binary control plane (dist/bt-waf-server.exe)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $DistDir "bt-waf-server.exe") .

    Write-Host "==> [3/3] Cross-compiling static Linux binary (dist/bt-waf-server-linux-amd64)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $DistDir "bt-waf-server-linux-amd64") .
} finally {
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}

Write-Host "==> Build completed successfully! Artifacts in: $DistDir" -ForegroundColor Green
Get-ChildItem $DistDir | Select-Object Name, Length, LastWriteTime
