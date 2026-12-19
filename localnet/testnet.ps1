# Starts Zebra on the public Zcash testnet in Docker, RPC on 127.0.0.1:18232, state in the volume
# allowit-zcash-zebra-testnet-state (kept across restarts), and shows the sync progress.
#
#   ./localnet/testnet.ps1            start (or keep) the node, print the progress once
#   ./localnet/testnet.ps1 -Wait      start, then print the progress every 60 s until synced
#   ./localnet/testnet.ps1 -Status    print the progress only
#   ./localnet/testnet.ps1 -Stop      stop the node (the volume stays)
#
# One node at a time (16 GB): it refuses to start while the Regtest node allowit-zcash-zebra runs.
# Stop that one first (docker stop allowit-zcash-zebra) and start it again later with
# localnet/start.ps1. A first sync takes hours and tens of GB of disk.
#
# Written for Windows PowerShell 5.1 and PowerShell 7 (pwsh); run on Windows only so far (Linux and macOS untested).

param([switch]$Wait, [switch]$Status, [switch]$Stop)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$data = Join-Path $root 'localnet/data/testnet'
$name = 'allowit-zcash-zebra-testnet'
$regtest = 'allowit-zcash-zebra'
$image = 'zfnd/zebra:8.0.1'
$rpc = 'http://127.0.0.1:18232'
# The testnet's genesis block hash: zebrad 8.0.1's testnet checkpoint at height 0. Its first 32
# hex digits are the CAIP-2 id bip122:05a60a92d99d85997cce3b87616c089f of the rail's TESTNET.
$genesis = '05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38'
# Branch ids under which the rail signs version 5 transactions (crates/rail/src/network.rs).
$known = @{
    'c2d6d0b4' = 'NU5'; 'c8e71055' = 'NU6'; '4dec4df0' = 'NU6.1'; '5437f330' = 'NU6.2'
    '37a5165b' = 'NU6.3'; '77190ad9' = 'NU7'; '42e13092' = 'NU8'
}

function Invoke-Rpc([string]$method, $params = @()) {
    $body = @{ jsonrpc = '1.0'; id = 'testnet'; method = $method; params = @($params) } | ConvertTo-Json -Compress
    (Invoke-RestMethod -Uri $rpc -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 10).result
}

function Test-Running([string]$container) {
    [bool](docker ps --filter "name=^$container$" --filter 'status=running' --format '{{.Names}}')
}

# Prints one line of progress (to the host, so that the only output is the answer); returns $true
# once the tip block is less than ten minutes old.
function Show-Progress {
    try {
        $info = Invoke-Rpc 'getblockchaininfo'
    } catch {
        Write-Host "the node does not answer on $rpc yet"
        return $false
    }
    $hash0 = Invoke-Rpc 'getblockhash' @(0)
    if ($hash0 -ne $genesis) { throw "the node on $rpc is not the testnet: block 0 is $hash0" }
    $tip = [int64]$info.blocks
    $block = Invoke-Rpc 'getblock' @($info.bestblockhash, 1)
    $age = [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [int64]$block.time)
    $next = $info.consensus.nextblock
    $branch = if ($known.ContainsKey($next)) { $known[$next] } else { "unknown to the rail" }
    $pct = [math]::Round([double]$info.verificationprogress * 100, 2)
    $synced = $age -lt 600
    Write-Host ("{0:u} tip {1} of about {2} ({3}%), tip block {4} s old, next block branch {5} ({6}){7}" -f `
        (Get-Date).ToUniversalTime(), $tip, $info.estimatedheight, $pct, $age, $next, $branch, `
        $(if ($synced) { ': synced' } else { '' }))
    return $synced
}

if ($Stop) {
    docker stop $name | Out-Null
    Write-Output "stopped $name (the volume $name-state stays)"
    return
}
if ($Status) { Show-Progress | Out-Null; return }

if (-not (Test-Running $name)) {
    if (Test-Running $regtest) {
        throw "the Regtest node $regtest is running: one node at a time. Stop it first (docker stop $regtest), then run this again."
    }
    New-Item -ItemType Directory -Force $data | Out-Null
    $configPath = Join-Path $data 'zebrad.toml'
    [IO.File]::WriteAllText($configPath, (Get-Content -Raw (Join-Path $PSScriptRoot 'zebrad-testnet.toml')))
    $exists = docker ps -a --filter "name=^$name$" --format '{{.Names}}'
    if (-not $exists) {
        docker run -d --name $name -p 127.0.0.1:18232:18232 `
            -v "${configPath}:/etc/zebrad/zebrad.toml:ro" `
            -v "${name}-state:/home/zebra/.cache/zebra" `
            --memory 4g $image zebrad -c /etc/zebrad/zebrad.toml start | Out-Null
    } else {
        docker start $name | Out-Null
    }
    Write-Output "started $name ($image, testnet); state in the volume $name-state"
}

for ($i = 0; $i -lt 60; $i++) {
    try { Invoke-Rpc 'getblockcount' | Out-Null; break } catch { Start-Sleep -Seconds 2 }
}
$synced = Show-Progress
while ($Wait -and -not $synced) {
    Start-Sleep -Seconds 60
    $synced = Show-Progress
}
if (-not $synced) {
    Write-Output 'not synced yet: run localnet/testnet.ps1 -Wait (or -Status) until the tip is current'
}
