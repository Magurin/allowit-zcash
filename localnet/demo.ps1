# The hackathon demo in one command: "Allowit on Zcash", policy-controlled wallets for AI agents.
#
#   ./localnet/demo.ps1                          the whole demo, as fast as it runs
#   ./localnet/demo.ps1 -Pace 3                  3 s between acts
#   ./localnet/demo.ps1 -Step                    wait for Enter between acts (live walk-through)
#   ./localnet/demo.ps1 -Act 5                   one act (acts 2, 3, 4 and 7 set up act 1 briefly)
#   ./localnet/demo.ps1 -NoColor -Record <file>  plain output, also written to <file> (UTF-8)
#   ./localnet/demo.ps1 -KeepRunning             leave the services up (for the owner console)
# Any other arguments go to azc-demo as they are (see `target/debug/azc-demo --help`).
# Written for Windows PowerShell 5.1 and PowerShell 7 (pwsh); run on Windows only so far (Linux and macOS untested).
#
# It checks Docker and the Regtest node (starts it with start.ps1 when it is not running; refuses
# while the testnet node runs), stops the services, builds, starts them with fresh state
# (services.ps1 start -Faults -Reset), runs azc-demo and stops the services at the end.
param(
    [double]$Pace = 0,
    [switch]$Step,
    [ValidateRange(1, 7)][int]$Act = 0,
    [switch]$NoColor,
    [string]$Record,
    [switch]$KeepRunning,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$node = 'allowit-zcash-zebra'
$testnet = 'allowit-zcash-zebra-testnet'
# One build job at a time on this machine; services.ps1 builds too (a no-op after the build below).
$env:CARGO_BUILD_JOBS = '2'
# $IsWindows does not exist in Windows PowerShell 5.1; this test works in both.
$onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$exe = if ($onWindows) { '.exe' } else { '' }
# The PowerShell that runs this script (powershell.exe or pwsh), for the child scripts.
$shell = (Get-Process -Id $PID).Path

function Fail([string]$message) {
    Write-Host "demo: $message" -ForegroundColor Red
    exit 1
}

# Docker and the node.
docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) { Fail 'Docker does not answer: start Docker Desktop, then run this again.' }
if (docker ps --filter "name=^$testnet$" --filter 'status=running' --format '{{.Names}}') {
    Fail "the testnet node $testnet is running: the demo needs the Regtest node on the same port. Stop it first (localnet/testnet.ps1 -Stop)."
}
if (-not (docker ps --filter "name=^$node$" --filter 'status=running' --format '{{.Names}}')) {
    Write-Output "The Regtest node $node is not running: starting it (localnet/start.ps1)."
    & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'start.ps1')
    if ($LASTEXITCODE -ne 0) { Fail 'the Regtest node did not start; see the lines above.' }
}
$body = '{"jsonrpc":"1.0","id":"demo","method":"getblockcount","params":[]}'
try {
    $tip = (Invoke-RestMethod -Uri 'http://127.0.0.1:18232' -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 10).result
    Write-Output "Regtest node: tip $tip"
} catch { Fail "the Regtest node does not answer on 127.0.0.1:18232: $_" }

Push-Location $root
try {
    # Stop the services before the build replaces their binaries.
    & (Join-Path $PSScriptRoot 'services.ps1') stop | Out-Null
    Write-Output 'Building (cargo build -j 2)...'
    cargo build -j 2 -q -p allowit-zcash-host -p allowit-zcash-seller -p allowit-zcash-venue -p allowit-zcash-cli
    if ($LASTEXITCODE -ne 0) { Fail 'the build failed; see the lines above.' }
    & (Join-Path $PSScriptRoot 'services.ps1') start -Faults -Reset
    if (-not $?) { Fail 'the services did not start; see localnet/data/logs.' }

    $demoArgs = @()
    if ($Pace -gt 0) { $demoArgs += '--pace', "$Pace" }
    if ($Step) { $demoArgs += '--step' }
    if ($Act -gt 0) { $demoArgs += '--act', "$Act" }
    if ($NoColor) { $demoArgs += '--no-color' }
    if ($Record) { $demoArgs += '--record', $Record }
    if ($Rest) { $demoArgs += $Rest }
    $started = Get-Date
    & (Join-Path $root "target/debug/azc-demo$exe") @demoArgs
    $code = $LASTEXITCODE
    $seconds = [int]((Get-Date) - $started).TotalSeconds

    Write-Output ''
    Write-Output "azc-demo exited with $code after $seconds s."
    Write-Output 'Owner console (the demo''s owner key is localnet/data/demo/keys/owner.key):'
    $azc = [IO.Path]::Combine('target', 'debug', "azc$exe")
    $demoKeys = [IO.Path]::Combine('localnet', 'data', 'demo', 'keys')
    Write-Output "  $azc --keys $demoKeys console --owner owner   # then open http://127.0.0.1:8403"
    if ($KeepRunning) {
        Write-Output 'The services keep running (stop them with: ./localnet/services.ps1 stop).'
    } else {
        Write-Output '  (the console needs the services: run the demo with -KeepRunning)'
        & (Join-Path $PSScriptRoot 'services.ps1') stop | Out-Null
        Write-Output 'Services stopped.'
    }
} finally { Pop-Location }
exit $code
