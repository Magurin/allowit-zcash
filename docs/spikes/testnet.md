# Testnet run: what it needs (report of 2026-12-17, readiness of 2026-12-18, run of 2026-12-20)

**Run on 2026-12-20.** The faucet key received 0.125 TAZ from the Valar testnet faucet (txid
`1921a86c211af8729a7b6ea708603509413254d1d3cddb7533bc4bfa128784d7`, block 4,763,459). Zebra 8.0.1 synced the testnet
from genesis on a second machine (about ten hours; container capped at 5 CPUs and 5 GB), and its RPC was reached
through an SSH tunnel on 127.0.0.1:18232, so the scripts below ran unchanged. Scenarios 1–6 and 9 passed on Custody T
at commit `402477c`, in eleven minutes of network blocks: [record with explorer links](../scenarios/2026-12-20-testnet.md).
The text below is the report as written before the run.

The plan's last step for Z10 is the same scenarios on the public testnet (D4), "or a report on the faucet". The
run is not made yet: no testnet node is synced on this machine and no test coins (TAZ) exist here. Everything the
run needs on our side is now built and tested; what is left is the owner's: the coins, the node's sync and the run.
Nothing here was sent anywhere.

## Ready (2026-12-18)

| Piece | What is built |
| --- | --- |
| `TESTNET` network (`crates/rail/src/network.rs`) | CAIP-2 `bip122:05a60a92d99d85997cce3b87616c089f`; P2PKH `tm…` and P2SH `t2…` prefixes, the testnet's, which Regtest shares; ZIP 317 fee as on Regtest; payments final after 2 confirmations |
| Branch from the node | On networks other than Regtest the branch id is not a constant: `Network::resolve` reads `getblockchaininfo` → `consensus.nextblock` and accepts only NU5, NU6, NU6.1, NU6.2, NU6.3, NU7 and NU8 (`unknown_branch` otherwise, with the id: an unsynced node reports an old one). The host's preparation and check, the agent's check, the owner's withdrawal, the funding and `azc forge` use it; the agent and the host each read their own node. Regtest keeps its fixed NU6 branch and asks nothing |
| Node synced | Before the branch, `Network::resolve` reads the best block's header time (`getbestblockhash`, `getblockheader` → `time`) and refuses a node whose tip is more than 10 minutes old (`node_not_synced`, with the tip's height and age): a syncing node can report a past branch that is still known (NU6 while the testnet is on NU8) and a tip that would misplace every expiry. The host checks it at its start and at every resolution; the agent at each of its own. Regtest is not checked |
| Swap lead | The seconds a swap deposit needs before the quote's deadline are counted at the resolved network's spacing (`swap::lead_seconds`), by the host and the agent alike: under NU6 the static entry's 25 s would give a third of the 75 s blocks |
| Expiry in seconds | The testnet's payment expiry (1,500 s), owner expiry (3,000 s), lapse margin (150 s) and request window (3,600 s) are turned into blocks at the branch's spacing: 75 s before NU7, 25 s from NU7 (ZIP 218). Under NU8: 60, 120, 6 and 144 blocks (120 is ZIP 218's own default expiry delta). The host's request window is `request_window × block_seconds`: one hour on both networks. Regtest keeps its block counts (20, 40, 2, 48 × 75 s) |
| Custody Z refused | From NU6.3 the testnet's Orchard pool is exit-only: orchard 0.17's `BundleVersion::orchard_v3` mandates the cross-address restriction (every action pays the address it spends from), so no new note reaches a wallet; new value goes to Ironwood, which this model does not build. Every shielded path refuses a testnet profile or address with `custody_not_served` and says why; the testnet host serves Custody T only (`custodies: ["t"]`); the seller has no shielded pay-to there |
| Host and CLI | `azc-host --network testnet` checks that the node's block 0 is the testnet's, that the node is synced and that its branch is known, then starts (on Regtest it checks block 0 too, so a Regtest host refuses a testnet node). `azc --network testnet` keeps its keys in `localnet/data/testnet/keys`; `keys fund` pays from the `faucet` key there, mines nothing and refuses a node of another chain; `mine` is refused |
| Node script | `localnet/testnet.ps1` starts `zfnd/zebra:8.0.1` on the testnet (`localnet/zebrad-testnet.toml`, RPC on 127.0.0.1:18232, state in the volume `allowit-zcash-zebra-testnet-state`), refuses while the Regtest node runs, and prints the sync progress (`-Wait`, `-Status`, `-Stop`). Not run. `localnet/start.ps1` refuses in turn while the testnet node runs |
| Services | `localnet/services.ps1 start -Network testnet` starts the host with `--network testnet` and the seller with `--network testnet` (no `--shielded`), data in `localnet/data/testnet` |
| Scenario runner | `azc-scenarios --network testnet` (implies `--no-mine`): waits for the network's blocks instead of mining, checks the node's chain, the host's network and the faucet's confirmed balance first, funds the reports wallet with 0.01 and the invoices wallet with 0.045 TAZ from `localnet/data/testnet/keys/faucet.key` (or `--faucet <file>`), waiting for each funding's block, and runs scenarios 1 to 6 and 9. Scenarios 7, 8 and 10 need host faults (and 7 about 66 blocks), 11 the mock venue's faults and Regtest refunds: each is printed as skipped with its reason |

Tests: a v5 transaction under the NU8 branch id parses with `zcash_primitives` 0.32.1 as `BranchId::Nu8` with
the rail's txid, and its txid and every signature digest differ from those under NU6
(`tx::tests::a_v5_transaction_under_nu8_matches_zcash_primitives`); the known branch ids and spacings equal
`zcash_protocol` 0.12.1's; the testnet's activation heights give NU7 and NU8 there; a testnet payment commits to
the branch the node reports and is refused under another; a testnet Custody Z profile is refused with
`custody_not_served`; a node whose tip is more than 10 minutes old is refused with `node_not_synced`, known branch
or not, and Regtest is not checked (`network::tests::resolve_refuses_a_node_whose_tip_is_old`).

## Facts and where they were read

| Fact | Value | Source |
| --- | --- | --- |
| Testnet genesis hash | `05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38` | The testnet checkpoint list compiled into `zebrad` 8.0.1 (`zfnd/zebra:8.0.1`): its entry for height 0; not in the Rust crates of the registry |
| Branch ids | NU5 `0xc2d6d0b4`, NU6 `0xc8e71055`, NU6.1 `0x4dec4df0`, NU6.2 `0x5437f330`, NU6.3 `0x37a5165b`, NU7 `0x77190ad9`, NU8 `0x42e13092` | `zcash_protocol` 0.12.1 `consensus.rs` (`BranchId`) |
| Testnet heights | NU5 1,842,420; NU6 2,976,000; NU6.1 3,536,500; NU6.2 4,052,000; NU6.3 4,134,000; NU7 4,465,026; NU8 4,726,000 | `zcash_protocol` 0.12.1 `consensus.rs` (`TEST_NETWORK`) |
| Block spacing | 75 s from Blossom, 25 s from NU7 | `zcash_protocol` 0.12.1 `POST_BLOSSOM_POW_TARGET_SPACING`, `POST_NU7_POW_TARGET_SPACING` (ZIP 208, ZIP 218) |
| v5 after NU7 and NU8 | Valid | ZIP 280; `zcash_primitives` 0.32.1 `TxVersion::V5.valid_in_branch` is true for NU5 to NU8 (v4 is not, from NU7) |
| Address prefixes | P2PKH `[0x1d, 0x25]`, P2SH `[0x1c, 0xba]` on both | `zcash_address` 0.15.1 `constants::{testnet, regtest}` |
| Branch report | `getblockchaininfo` → `"consensus": {"chaintip": "…", "nextblock": "…"}` (hex) | Zebra 8.0.1 on this Regtest node: `"nextblock":"c8e71055"` |

## What the owner does

PowerShell, from the repository root. Steps 1 and 2 need no node.

```powershell
# 1. Build, with the Regtest services stopped.
./localnet/services.ps1 stop
cargo build -p allowit-zcash-host -p allowit-zcash-seller -p allowit-zcash-venue -p allowit-zcash-cli

# 2. The faucet key: prints its tm… address (the key goes to localnet/data/testnet/keys/faucet.key).
target\debug\azc.exe keys new faucet --network testnet
#    Send at least 0.06 TAZ to that address from a testnet faucet (the owner's choice of faucet).

# 3. One node at a time: stop the Regtest node, start and sync the testnet node (hours, tens of GB).
docker stop allowit-zcash-zebra
powershell -File localnet/testnet.ps1 -Wait          # until a line ends with "synced"

# 4. The services on the testnet, and the faucet's confirmed balance.
./localnet/services.ps1 start -Network testnet -Reset
target\debug\azc.exe keys show faucet --network testnet
Invoke-RestMethod http://127.0.0.1:18232 -Method Post -ContentType application/json `
  -Body '{"jsonrpc":"1.0","id":"b","method":"getaddressbalance","params":[{"addresses":["<the tm… address>"]}]}'

# 5. The run (about 30 to 60 minutes of 25-second blocks), recorded as Markdown.
cmd /c "target\debug\azc-scenarios.exe --network testnet > docs\scenarios\<date>-testnet.md"

# 6. Back to Regtest.
./localnet/services.ps1 stop
powershell -File localnet/testnet.ps1 -Stop
powershell -File localnet/start.ps1
```

The run leaves about 0.03 TAZ in its two wallets; their owner key is in the run's key store
(`%TEMP%\azc-scenarios-<id>`), so `azc wallet close <wallet> --owner %TEMP%\azc-scenarios-<id>\owner.key
--keys %TEMP%\azc-scenarios-<id> --network testnet` returns it.

## What stays local

The paid-call seller and the mock venue run on this machine: only the wallets, the payments and the node are on
the testnet. Swaps (scenario 11) stay on Regtest: the mock venue pays its refunds there.

## Coins (TAZ)

No official faucet was found. Community faucets exist: a web faucet capped at 0.125 TAZ per IP per day (Valar
Group), one that sends shielded drips behind a browser proof of work (jinolabs), and an `npx` command that mines a
proof of work locally (anukulpandey). None was confirmed live. The run needs 0.055 TAZ and two fees, so one
drip of 0.125 is enough, and it must reach the transparent `tm…` address: a shielded drip does not fund it. Using
a third-party site or running third-party code is the owner's step; this repository does not do it on its own.

## Sources

- [ZIP 280: Deployment of the NU8 Network Upgrade](https://zips.z.cash/zip-0280) (v5 remains valid; v7 is new)
- [ZIP 218](https://zips.z.cash/zip-0218) (25-second blocks from NU7, expiry delta 120)
- [ZIP 248: Extensible Transaction Format](https://zips.z.cash/zip-0248) (Draft)
- Faucets: [valar-testnet-faucet](https://github.com/valargroup/valar-testnet-faucet),
  [jinolabs zcash-faucet](https://github.com/jinolabs-xyz/zcash-faucet),
  [anukulpandey zcash-faucet](https://github.com/anukulpandey/zcash-faucet)
- `zcash_protocol` 0.12.1 `consensus.rs`, `zcash_primitives` 0.32.1 `transaction/mod.rs`, `zcash_address`
  0.15.1 `constants.rs`, orchard 0.17.0 `bundle.rs` and `circuit.rs`, read locally; `zebrad` 8.0.1 in
  `zfnd/zebra:8.0.1`
