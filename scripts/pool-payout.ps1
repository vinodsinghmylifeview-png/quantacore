param(
    [string]$PoolUrl = "https://pool.quantacore.live",
    [string]$Wallet = ".\wallet.json",
    [string]$DataDir = ".\data",
    [string]$Peer = "157.20.183.142:9333",
    [decimal]$MinPayoutQcr = 100,
    [string]$FeeQcr = "0.01",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Exe = Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\quantacore.exe"
if (-not (Test-Path $Exe)) {
    throw "quantacore.exe not found at $Exe. Build it first with: cargo build --release --locked --bin quantacore"
}

Write-Host "Fetching full owed balances from $PoolUrl/api/pool/owed ..." -ForegroundColor Cyan
$status = Invoke-RestMethod -Uri "$PoolUrl/api/pool/owed" -TimeoutSec 10
$poolAddr = $status.pool_address

$toPay = @()
$totalQcr = [decimal]0
foreach ($m in $status.miners) {
    $owed = [decimal]$m.owed_qcr
    if ($m.address -eq $poolAddr) {
        continue # Operator fee stays in the pool wallet automatically
    }
    if ($owed -ge $MinPayoutQcr) {
        $toPay += [PSCustomObject]@{
            to         = $m.address
            amount_qcr = $m.owed_qcr
        }
        $totalQcr += $owed
    }
}

if ($toPay.Count -eq 0) {
    Write-Host "No miners have owed balance >= $MinPayoutQcr QCR." -ForegroundColor Yellow
    exit 0
}

Write-Host ""
Write-Host "=== Pending Pool Batch Payout Preview ===" -ForegroundColor Cyan
$toPay | Format-Table -AutoSize
Write-Host "Recipients : $($toPay.Count)"
Write-Host "Total QCR  : $totalQcr"
Write-Host "Network Fee: $FeeQcr QCR (single multi-output tx!)"
Write-Host ""

if ($DryRun) {
    Write-Host "[DryRun] Exiting without sending any coins." -ForegroundColor Yellow
    exit 0
}

$confirm = Read-Host "Proceed with signing & broadcasting this batch payout? (yes/no)"
if ($confirm -ne "yes") {
    Write-Host "Cancelled." -ForegroundColor Yellow
    exit 0
}

$tmpFile = Join-Path $env:TEMP ("qcr-batch-payout-" + [guid]::NewGuid().ToString("N") + ".json")
try {
    # ConvertTo-Json wraps single object without array unless forced with @()
    $json = ConvertTo-Json -InputObject @($toPay) -Depth 3
    # Write UTF-8 WITHOUT BOM (PowerShell 5.1 Out-File -Encoding utf8 adds a BOM that breaks serde_json)
    [System.IO.File]::WriteAllText($tmpFile, $json, (New-Object System.Text.UTF8Encoding($false)))

    # Run quantacore tx send-batch (prompts wallet password securely inside CLI)
    $output = & $Exe tx send-batch --wallet $Wallet --data-dir $DataDir --file $tmpFile --fee $FeeQcr --peer $Peer
    if ($LASTEXITCODE -ne 0) {
        throw "quantacore tx send-batch failed!"
    }
    $output | ForEach-Object { Write-Host $_ }

    $txLine = $output | Where-Object { $_ -match "^TxID\s*:\s*([0-9a-fA-F]{64})" } | Select-Object -First 1
    if (-not $txLine) {
        throw "Could not parse TxID from output."
    }
    $txid = $Matches[1]
    Write-Host ""
    Write-Host "Marking $($toPay.Count) miner(s) as PAID on $PoolUrl ..." -ForegroundColor Cyan

    $secToken = Read-Host "Enter pool --admin-token" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secToken)
    try {
        $adminToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }

    foreach ($p in $toPay) {
        $body = @{
            admin_token = $adminToken
            address     = $p.to
            amount_qcr  = $p.amount_qcr
            txid        = $txid
        } | ConvertTo-Json

        $res = Invoke-RestMethod -Method Post -Uri "$PoolUrl/api/pool/mark-paid" -ContentType "application/json" -Body $body -TimeoutSec 10
        Write-Host "  [OK] $($p.to) -> paid $($res.paid_now_qcr) QCR (remaining: $($res.remaining_owed_qcr))" -ForegroundColor Green
    }
    Write-Host ""
    Write-Host "=== Batch Payout Complete! TxID: $txid ===" -ForegroundColor Green
} finally {
    if (Test-Path $tmpFile) { Remove-Item $tmpFile -Force }
}
