# Starts or stops the model's local services: the seller (8402, with a shielded pay-to), the mock swap
# venue (8404) and the host (8401). The Zebra node is started separately by localnet/start.ps1.
#   ./localnet/services.ps1 start [-Faults] [-Reset] [-Network testnet]
#   ./localnet/services.ps1 stop
#   ./localnet/services.ps1 status
# -Faults starts the host and the venue with --allow-faults (scenarios only).
# -Network testnet: the host and the seller on the public testnet (the node from
# localnet/testnet.ps1), with their data in localnet/data/testnet; the seller without a shielded
# pay-to (Custody Z is not served on the testnet).
param(
    [Parameter(Position = 0)][ValidateSet('start', 'stop', 'status')][string]$Action = 'start',
    [switch]$Faults,
    [switch]$Reset,
    [ValidateSet('regtest', 'testnet')][string]$Network = 'regtest'
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$data = Join-Path $root 'localnet/data'
if ($Network -eq 'testnet') { $data = Join-Path $data 'testnet' }
$logs = Join-Path $data 'logs'
$bin = Join-Path $root 'target/debug'
$health = 'http://127.0.0.1:8402/health', 'http://127.0.0.1:8404/health', 'http://127.0.0.1:8401/health'

function Stop-Services {
    foreach ($name in 'azc-host', 'azc-seller', 'azc-venue') {
        Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

if ($Action -eq 'stop') { Stop-Services; Write-Output 'stopped'; return }
if ($Action -eq 'status') {
    foreach ($u in $health) {
        try { Write-Output "$u $((Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $u).Content)" } catch { Write-Output "$u down" }
    }
    return
}

Stop-Services
New-Item -ItemType Directory -Force $logs | Out-Null
if ($Reset) {
    Remove-Item -Recurse -Force (Join-Path $data 'host'), (Join-Path $data 'seller'), (Join-Path $data 'venue') -ErrorAction SilentlyContinue
}
Push-Location $root
try {
    cargo build -q -p allowit-zcash-host -p allowit-zcash-seller -p allowit-zcash-venue -p allowit-zcash-cli 2>&1 | Out-Null
    $sellerArgs = @('--data-dir', (Join-Path $data 'seller'))
    if ($Network -eq 'testnet') { $sellerArgs += '--network', 'testnet' } else { $sellerArgs += '--shielded' }
    $seller = Start-Process -PassThru -WindowStyle Hidden -FilePath (Join-Path $bin 'azc-seller.exe') `
        -ArgumentList $sellerArgs `
        -RedirectStandardOutput (Join-Path $logs 'seller.out.log') -RedirectStandardError (Join-Path $logs 'seller.log')
    $venueArgs = @('--data-dir', (Join-Path $data 'venue'))
    if ($Faults) { $venueArgs += '--allow-faults' }
    $venue = Start-Process -PassThru -WindowStyle Hidden -FilePath (Join-Path $bin 'azc-venue.exe') `
        -ArgumentList $venueArgs `
        -RedirectStandardOutput (Join-Path $logs 'venue.out.log') -RedirectStandardError (Join-Path $logs 'venue.log')
    $hostArgs = @('--data-dir', (Join-Path $data 'host'))
    if ($Network -eq 'testnet') { $hostArgs += '--network', 'testnet' }
    if ($Faults) { $hostArgs += '--allow-faults' }
    $hostProc = Start-Process -PassThru -WindowStyle Hidden -FilePath (Join-Path $bin 'azc-host.exe') `
        -ArgumentList $hostArgs `
        -RedirectStandardOutput (Join-Path $logs 'host.out.log') -RedirectStandardError (Join-Path $logs 'host.log')
    foreach ($u in $health) {
        $ok = $false
        foreach ($i in 1..40) {
            try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 $u | Out-Null; $ok = $true; break } catch { Start-Sleep -Milliseconds 500 }
        }
        if (-not $ok) { throw "$u did not answer; see $logs" }
    }
    Write-Output "seller pid $($seller.Id), venue pid $($venue.Id), host pid $($hostProc.Id); logs in $logs"
}
finally { Pop-Location }
