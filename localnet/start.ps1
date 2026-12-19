# Starts the local Zcash network: one Zebra node on Regtest in Docker, RPC on 127.0.0.1:18232.
#
#   ./localnet/start.ps1            start (or keep) the node
#   ./localnet/start.ps1 -Reset     delete the chain and start again
#
# Block rewards go to the faucet key in localnet/data/faucet.key (created on first start).
#
# One node at a time (16 GB), and both nodes publish their RPC on 127.0.0.1:18232: it refuses to
# start while the testnet node allowit-zcash-zebra-testnet of localnet/testnet.ps1 runs. Stop
# that one first (./localnet/testnet.ps1 -Stop).
#
# Written for Windows PowerShell 5.1 and PowerShell 7 (pwsh); run on Windows only so far (Linux and macOS untested).

param([switch]$Reset)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$data = Join-Path $root 'localnet/data'
$name = 'allowit-zcash-zebra'
$testnet = 'allowit-zcash-zebra-testnet'
$image = 'zfnd/zebra:8.0.1'

if (docker ps --filter "name=^$testnet$" --filter 'status=running' --format '{{.Names}}') {
    throw "the testnet node $testnet is running: one node at a time. Stop it first (./localnet/testnet.ps1 -Stop), then run this again."
}
New-Item -ItemType Directory -Force $data | Out-Null

# Cargo writes progress to stderr; in Windows PowerShell 5.1 that is an error record under 'Stop'.
Push-Location $root
$ErrorActionPreference = 'Continue'
try {
    $out = & cargo run -q -p allowit-zcash --example spike_s1 -- localnet/data/faucet.key 2>&1
    $faucet = ($out | Where-Object { $_ -is [string] -and $_ -match '^tm' } | Select-Object -Last 1)
} finally { Pop-Location; $ErrorActionPreference = 'Stop' }
if ($faucet -notmatch '^tm') { throw "could not derive the faucet address: $faucet" }

$config = (Get-Content -Raw (Join-Path $PSScriptRoot 'zebrad.toml')).Replace('MINER_ADDRESS', $faucet)
$configPath = Join-Path $data 'zebrad.toml'
[IO.File]::WriteAllText($configPath, $config)

$exists = docker ps -a --filter "name=^$name$" --format '{{.Names}}'
if ($Reset -and $exists) {
    docker rm -f $name | Out-Null
    docker volume rm "$name-state" 2>$null | Out-Null
    $exists = $null
}
if (-not $exists) {
    docker run -d --name $name -p 127.0.0.1:18232:18232 `
        -v "${configPath}:/etc/zebrad/zebrad.toml:ro" `
        -v "${name}-state:/home/zebra/.cache/zebra" `
        --memory 2g $image zebrad -c /etc/zebrad/zebrad.toml start | Out-Null
} else {
    docker start $name | Out-Null
}

$body = '{"jsonrpc":"1.0","id":"s","method":"getblockcount","params":[]}'
for ($i = 0; $i -lt 60; $i++) {
    try {
        $r = Invoke-RestMethod -Uri 'http://127.0.0.1:18232' -Method Post -Body $body -ContentType 'application/json'
        Write-Output "Zebra Regtest ready: tip $($r.result), faucet $faucet"
        exit 0
    } catch { Start-Sleep -Seconds 1 }
}
docker logs --tail 40 $name
throw 'Zebra did not answer on 127.0.0.1:18232'
