# Allowit on Zcash

A standalone working model of the [Allowit](https://allowit.xyz) flow on Zcash: an owner's policy, a wallet for one
agent that pays only with the agent's and the server's approval, and an owner who alone can stop, withdraw and close.

This repository is separate from the `allowit-hq` organization. Nothing here is pushed there.

State: the model works end to end on a local Zebra Regtest node. All nine scenarios of the plan pass, a tenth
shows that a host that stops between retaining and sending resumes the same transaction, and an eleventh runs swaps
against a mock of the NEAR Intents 1Click API ([record of 2026-12-17](docs/scenarios/2026-12-17-regtest.md)). A
wallet can also be Custody Z: a shielded Orchard wallet whose spend key is split between the agent and the server
with FROST; scenarios 1, 2, 3 and 8 pass on it, and a ninth pays a report to the seller's shielded address with the
binding in the encrypted memo ([record of 2026-12-18](docs/scenarios/2026-12-18-regtest-custody-z.md)).
Test keys only.

The public testnet is ready on our side but not run: a `TESTNET` network whose consensus branch is read from the
node (NU8 there), expiry in seconds at its 25-second blocks, `--network testnet` on the host, the CLI, the services
and the scenario runner (which then waits for blocks instead of mining them), and `localnet/testnet.ps1` for the
node. Custody Z is refused there: the testnet's Orchard pool is exit-only after NU6.3. The owner's steps (test coins,
the node's sync, the run) are in [the testnet report](docs/spikes/testnet.md#what-the-owner-does).

- [Plan](docs/plan/README.md): what is built, the wallet construction, tasks, open decisions and risks.
- [Architecture](docs/architecture.md): the parts, one payment step by step, the owner's controls.
- [Spikes S0 and S1](docs/spikes/S0-S1.md): the node, the two-branch wallet on the ledger, and the ZIP 244 finding.
- [Seller](crates/seller/README.md): the HTTP 402 test seller.

## Demo

A narrated seven-act demo for the Payments & Commerce track: the owner's rules, a paid report over HTTP 402,
guardrails and holds, hard limits, a shielded payment, a swap checked against a price floor, and the owner's pause,
sweep and close. One command on Windows PowerShell, with Docker running:

```powershell
./localnet/demo.ps1          # -Step waits for Enter between acts; -Pace <s>, -Act <n>, -NoColor, -KeepRunning
```

The script for the video and the live walk-through, the pitch, honest limits and the setup of a fresh machine are in
[docs/demo](docs/demo/README.md); the reference output is [the run of 2026-12-18](docs/demo/run-2026-12-18.md).

## Run it

Needs Docker, and Rust 1.98 (pinned in `rust-toolchain.toml`). Windows PowerShell:

```powershell
powershell -File localnet/start.ps1                 # Zebra 8.0.1 on Regtest, block rewards to the local faucet
powershell -File localnet/services.ps1 start -Faults   # the seller (8402, --shielded), the mock swap venue (8404), the host (8401)
cargo run -q -p allowit-zcash-cli --bin azc-scenarios  # the eleven scenarios, printed as Markdown
```

By hand:

```powershell
$azc = 'target/debug/azc.exe'
& $azc mine 101                                    # mature the faucet's first block rewards (first start only)
& $azc keys new owner; & $azc keys new agent
$seller = (Invoke-RestMethod http://127.0.0.1:8402/catalog)[0].pay_to
& $azc wallet create --owner owner --agent agent --policy reports --set "evidence_sellers=[$seller]"
& $azc keys fund <wallet> 0.05
& $azc call http://127.0.0.1:8402/reports/vault-risk-q4 --agent agent --wallet <wallet> --max-price 0.002 --mine
& $azc call http://127.0.0.1:8402/reports/issuer-audit --agent agent --wallet <wallet> --max-price 0.003
& $azc held; & $azc answer <request id> --owner owner --allow
& $azc wallet create --owner owner --agent agent --policy swaps --set "assets_out=[nep141:usdc-sol]" --set "recipients=[<solana address>]"
& $azc swap --agent agent --wallet <swaps wallet> --amount 0.01 --asset-out nep141:usdc-sol --min-out 390000 --recipient <solana address> --mine
& $azc wallet pause <wallet> --owner owner
& $azc wallet close <wallet> --owner owner --mine
& $azc console --owner owner                       # the owner console on http://127.0.0.1:8403
```

`azc --help` lists every command. Keys live in `localnet/data/keys` (git-ignored).

### Testnet

Not run yet; [the testnet report](docs/spikes/testnet.md#what-the-owner-does) has every step. In short:

```powershell
target\debug\azc.exe keys new faucet --network testnet   # its tm… address gets 0.06 TAZ from a faucet (owner)
docker stop allowit-zcash-zebra                          # one node at a time
powershell -File localnet/testnet.ps1 -Wait              # Zebra 8.0.1 on the testnet; waits for the sync
./localnet/services.ps1 start -Network testnet -Reset     # host and seller on the testnet (Custody T only)
cmd /c "target\debug\azc-scenarios.exe --network testnet > docs\scenarios\<date>-testnet.md"   # 1–6 and 9; 7, 8, 10, 11 skipped
```

### Custody Z

```powershell
cargo run -q -p allowit-zcash-cli --bin azc-scenarios -- --custody z   # scenarios 1, 2, 3, 8 and Z9 on shielded wallets
$sellerZ = (Invoke-RestMethod http://127.0.0.1:8402/catalog)[0].pay_to_shielded
& $azc wallet create --owner owner --agent agent --policy reports --set "evidence_sellers=[$seller,$sellerZ]" --custody z
& $azc keys fund <uregtest1… address> 0.05          # faucet → fresh transparent key → shielded into one note
& $azc call http://127.0.0.1:8402/reports/vault-risk-q4 --agent agent --wallet <uregtest1… address> --max-price 0.002 --mine
#   pays the seller's shielded address (memo binding); --transparent-recipient pays its tm… address (OP_RETURN binding)
& $azc wallet withdraw <uregtest1… address> --owner owner --amount 0.01 --mine   # the owner alone, whole key, node only
& $azc wallet close <uregtest1… address> --owner owner --mine
```

The wallet's id is its Orchard-only unified address. The owner derives the whole key from the root key and keeps
no share; the agent's share goes to `<keys>/shares/<address>.share` (or, with `--agent-share-out <file>`, to a file
the agent takes in with `azc keys import-share <file> --profile <the owner's wallets/<address>.json>`); the server's
share travels sealed to the host. A Custody Z payment is proved by the host and signed by the agent's and the host's
shares together (5–20 s on this machine, by its load). A Custody Z wallet pays transparent recipients and Orchard-only
unified addresses; paid to a shielded address, nothing of the payment is public: not the recipient, the amount or the
binding, which rides in the encrypted memo. It does not swap. The owner console
withdraws and closes Custody Z wallets as well. See [the architecture](docs/architecture.md#custody-z).

## Layout

| Path | What |
| --- | --- |
| `crates/rail` | Keys, the wallet script, v5 transactions (ZIP 244), fees (ZIP 317), payments, owner withdrawals, the node client |
| `crates/shielded` | Custody Z: the Orchard key and its FROST split, the note scanner, PCZT payments, signing sessions, the owner's withdrawal |
| `crates/policy` | The nine canonical rules, `post_flight`, server functions, the shipped policy sources |
| `crates/host` | `azc-host`: the policy server |
| `crates/cli` | `azc` for the owner and the agent, the owner console, `azc-scenarios`, `azc-demo` |
| `crates/seller` | `azc-seller`: the 402 test seller |
| `crates/venue` | `azc-venue`: a mock of the 1Click swap API on Regtest (prices and the output chain are pretend; see the architecture) |
| `localnet` | Node configuration and start scripts: `start.ps1` (Regtest), `testnet.ps1` (the public testnet), `services.ps1`, `demo.ps1` |

## License

The code is licensed under the [Apache License 2.0](LICENSE). The fonts in `crates/cli/console/fonts/` (Manrope,
IBM Plex Mono, Instrument Serif) are under the SIL Open Font License 1.1; their licence files are beside them.
