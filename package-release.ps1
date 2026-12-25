param(
    [string]$Version = "0.1.0",
    [ValidateSet("devnet", "mainnet")]
    [string]$Network = "devnet"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ReleaseDir = Join-Path $Root "target\release"
$CliExe = Join-Path $ReleaseDir "quantacore.exe"
$GuiExe = Join-Path $ReleaseDir "quantacore-gui.exe"

if (-not (Test-Path $CliExe) -or -not (Test-Path $GuiExe)) {
    Write-Host "Release binaries not found; running cargo build --release --locked..." -ForegroundColor Yellow
    Push-Location $Root
    try {
        cargo build --release --locked
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --locked failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$PkgName = "quantacore-v$Version-win64"
$DistRoot = Join-Path $Root "dist"
$StageDir = Join-Path $DistRoot $PkgName
$ZipPath = Join-Path $DistRoot "$PkgName.zip"

if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

# Copy executables and documentation
Copy-Item $CliExe $StageDir
Copy-Item $GuiExe $StageDir
foreach ($doc in @("README.md", "SPEC.md", "SECURITY_AUDIT.md", "TESTNET_GUIDE.md")) {
    $docPath = Join-Path $Root $doc
    if (Test-Path $docPath) {
        Copy-Item $docPath $StageDir
    }
}

# Generate fresh SHA-256 manifest inside the package
$SumFile = Join-Path $StageDir "SHA256SUMS.txt"
Get-FileHash (Join-Path $StageDir "quantacore.exe"), (Join-Path $StageDir "quantacore-gui.exe") -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash)  $([System.IO.Path]::GetFileName($_.Path))" } |
    Out-File $SumFile -Encoding utf8

# Helper batch scripts for easy one-click launch on Windows
@"
@echo off
title QuantaCore ($Network) Seed Node
cd /d "%~dp0"
if not exist "testnet-data\chain.redb" (
    echo Initializing QuantaCore ($Network) genesis block...
    quantacore.exe chain init --data-dir .\testnet-data --network $Network
)
echo Starting QuantaCore P2P Seed Node on 0.0.0.0:9333 (X25519 + ML-KEM-768)...
quantacore.exe node --data-dir .\testnet-data --bind 0.0.0.0:9333
pause
"@ | Out-File (Join-Path $StageDir "start-seed.bat") -Encoding ascii

@"
@echo off
title QuantaCore ($Network) Join Node
cd /d "%~dp0"
set /p SEED_ADDR=Enter Seed Node address (e.g. 192.168.1.50:9333): 
if "%SEED_ADDR%"=="" (
    echo No seed address entered. Exiting.
    pause
    exit /b 1
)
if not exist "testnet-data\chain.redb" (
    echo Initializing QuantaCore ($Network) genesis block...
    quantacore.exe chain init --data-dir .\testnet-data --network $Network
)
echo Joining QuantaCore network via %SEED_ADDR%...
quantacore.exe node --data-dir .\testnet-data --bind 0.0.0.0:9333 --peer %SEED_ADDR%
pause
"@ | Out-File (Join-Path $StageDir "join-testnet.bat") -Encoding ascii

@"
@echo off
cd /d "%~dp0"
start "" "quantacore-gui.exe"
"@ | Out-File (Join-Path $StageDir "start-gui.bat") -Encoding ascii

# Create distributable zip archive
Compress-Archive -Path $StageDir -DestinationPath $ZipPath -CompressionLevel Optimal

$ZipItem = Get-Item $ZipPath
$ZipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
$SizeMB = [math]::Round($ZipItem.Length / 1MB, 2)

Write-Host ""
Write-Host "=== QuantaCore Release Package Ready ===" -ForegroundColor Cyan
Write-Host "Archive : $ZipPath"
Write-Host "Size    : $SizeMB MB"
Write-Host "SHA-256 : $ZipHash"
Write-Host "Network : $Network"
Write-Host ""
Write-Host "Contents:"
Get-ChildItem $StageDir | ForEach-Object { Write-Host "  - $($_.Name)" }
