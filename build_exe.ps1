$ErrorActionPreference = 'Stop'

Write-Host "Cleaning previous build artifacts..."
Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue

Write-Host "Building standalone VaultSwitch.exe..."
python -m PyInstaller --clean --noconfirm VaultSwitch.spec
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build failed with exit code $LASTEXITCODE"
}

$exe = Join-Path $PSScriptRoot "dist\VaultSwitch.exe"
if (-not (Test-Path $exe)) {
    throw "Expected executable not found at $exe"
}

$sizeMB = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "Build succeeded: $exe ($sizeMB MB)"
