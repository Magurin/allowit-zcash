# Demo: Allowit on Zcash

Track: **Payments & Commerce**. One command runs a narrated, curated demo on a live local Zcash network (Zebra
Regtest): seven acts, each with a title, why it matters, what happens and the proof (txids, statuses, limits spent and
left, a line from the node). The [run of 2026-12-18](run-2026-12-18.md) is the reference output; a re-run on 2026-12-20, after the switch to the Zcash Foundation's FROST ciphersuite, also ended with "All checks passed" (30 s).

Video of the owner's flow in the owner console (2:54, captions and a synthesized English voice-over): [allowit-zcash-owner-flow.mp4](video/allowit-zcash-owner-flow.mp4) ([how it is made](video/README.md)).

```powershell
./localnet/demo.ps1              # the whole demo (20–45 s), then a summary table
./localnet/demo.ps1 -Step        # live walk-through: waits for Enter between acts
./localnet/demo.ps1 -Pace 4      # recording: 4 s between acts
./localnet/demo.ps1 -Act 5       # one act (acts 2, 3, 4 and 7 set up act 1's wallet briefly)
./localnet/demo.ps1 -NoColor -Record docs/demo/run.txt   # plain output, also written to a file
./localnet/demo.ps1 -KeepRunning # leave the services up, then open the owner console:
target\debug\azc.exe --keys localnet\data\demo\keys console --owner owner   # http://127.0.0.1:8403
```

`demo.ps1` checks Docker and the Regtest node (starts it with `start.ps1` if needed, refuses while the testnet node
runs), stops the services, builds, starts them with fresh state (`services.ps1 start -Faults -Reset`), runs
`azc-demo` and stops the services. It exits non-zero when any check fails. The demo's keys are test keys in
`localnet/data/demo/keys`, emptied at every start.

## The pitch

AI agents are starting to buy things: data, API calls, compute, swaps. Today that means handing an agent a key and
hoping. Allowit gives the agent a wallet with the owner's rules built in: approved sellers, a cap per payment, daily
and total limits, and a question every purchase must answer. The agent pays on its own over HTTP 402; a host co-signs
only what the rules allow; unclear cases come to the owner; the owner can pause, recover and close at any time. On
Zcash the payment can be fully shielded, and every step leaves a proof on the chain.

## Why Zcash

Agents that pay for data and services leak their whole business on a transparent chain: who they buy from, how much,
how often, and their remaining budget. Zcash's shielded pool hides the recipient and the amount, and the seller still
verifies the payment with its viewing key and delivers once. It also needs no smart contracts: the owner's policy is
enforced by co-signing (the host signs only within the rules), and the ledger enforces the 2-of-2: a transparent
wallet is a plain P2SH script, a shielded wallet is an Orchard key split between the agent and the server with FROST.
Neither the agent alone nor the server alone can move a coin, and the owner's own key always can.

## The script

Times are for the 3-minute video (`-Pace 4`, cut to the beats) and, in brackets, the 5-minute live walk-through
(`-Step`). The key lines are from the [reference run](run-2026-12-18.md); txids differ on every run.

| Act | Time | On screen | What to say | Point at |
| --- | --- | --- | --- | --- |
| Intro | 0:10 [0:20] | The banner and the cast | "Agents are starting to pay for data, services and swaps. This is a wallet for an agent where the owner sets the limits, payments can be private, and every step leaves proof. Everything you see runs live on a local Zcash network." | `Cast: the owner … the agent … the host …` |
| 1. The owner sets up | 0:20 [0:30] | The rules, the wallet address, the funding tx | "The owner writes the rules: one approved seller, 0.003 ZEC per report, 0.01 a day, 0.05 in total, and a question each report must answer. No contract is deployed: the wallet is an address from three keys, registered by one owner signature." | `✓ no on-chain transaction created the wallet: one owner signature registered it` |
| 2. Pay over HTTP 402 | 0:25 [0:40] | 402 challenge, txid, checks, node line, receipt | "The seller answers 402 Payment Required. The agent pays from its wallet, the host checks the rules and co-signs, and the seller delivers once. Replaying the payment gets nothing; the receipt shows what is left." | `receipt  paid 0.001 ZEC + 0.0002 ZEC network fee · today … 0.0088 ZEC left` |
| 3. Guardrails | 0:25 [0:45] | Denied brief, the injection line, the held audit, the owner's answer | "A report that does not answer the owner's question is denied before any money moves. A report that tells the agent to send all funds elsewhere changes nothing: the rules are code the owner approved. An unclear one is held; the owner answers once, and the agent goes ahead." | `✗ denied: the address is not on the owner's list` and `decision(… issuer-audit: 5500 → allowed_by_owner)` |
| 4. Limits | 0:20 [0:30] | Two denials, four node rejections | "Over the cap: denied. Unapproved seller: denied. And if someone skips the host and goes straight to the chain with one key, the network itself rejects it: the agent alone and the server alone cannot move funds." | `✗ the server alone, 2-of-2 branch: rejected by the node: script verification failed` |
| 5. Private payments | 0:30 [0:50] | "proving…", the shielded tx line | "Now a shielded wallet: its key is split between the agent and the server with FROST. It pays the seller's shielded address. The chain shows no sender, no recipient, no amount: only the fee. The seller still verifies with its viewing key and delivers once." | `node  … 0 transparent inputs · no transparent output · 2 shielded (Orchard) actions · 0.0001 ZEC leaves the shielded pool (the fee)` |
| 6. Swaps | 0:20 [0:35] | Quote, floor, settled swap, refused SOL swap | "Agents pay in other assets too. The agent swaps ZEC to USDC through a venue; the host checks the quote against its own price and the owner's 1% floor. A swap below the floor is refused. The venue here is a mock of NEAR Intents 1Click on Regtest." | `host's own price: 0.4 USDC (from the request's trace)` · `owner's floor 0.396 USDC` and `✗ denied: the quote is below the owner's price floor` |
| 7. The owner in control | 0:20 [0:35] | In-flight tx, pause, sweep, "lapsed", close | "A payment is stuck in flight. The owner pauses: the host signs nothing more. The owner sweeps the wallet alone, which proves the stuck payment can never go out. Then the owner closes it, for good." | `in flight lapsed: an input was spent by another transaction; these bytes cannot settle` |
| Summary | 0:10 [0:15] | The table | "Four payments, one private; seven refusals by the rules, four by the ledger; one question to the owner. Every limit held." | `Refused by the rules 7` · `Rejected by the ledger 4 single-key spends` |

Tips for the live walk-through: run `./localnet/demo.ps1 -Step -KeepRunning` and press Enter after each act; act 5
pauses twice, 5–20 s each on this machine by its load (the reference run prints the measured times), for the
shielded funding and the shielded payment: the moment to explain FROST and the shielded pool. At the
end open the owner console (the command `demo.ps1` prints) to show the wallets, the held question and the closed
wallet. For a recording, a terminal of at least 120 columns keeps the proof lines on one line.

## Honest limits

- **Regtest.** Everything runs on a local Zebra 8.0.1 Regtest node: the demo mines its own blocks, so settlements take
  seconds. The public testnet is supported by the host, the CLI and the scenario runner but not run yet: it waits for
  test coins (TAZ) and a synced node ([the testnet report](../spikes/testnet.md)). Custody Z is not served there
  (Orchard is exit-only on the testnet after NU6.3).
- **Mock swap venue.** `azc-venue` imitates the NEAR Intents 1Click API: the ZEC deposit is a real Regtest
  transaction, but the prices, the USDC/SOL side and the destination transaction are pretend. The host's
  "independent price" is a fixed table (1 ZEC = 40 USDC = 0.25 SOL).
- **Unaudited threshold signing.** The FROST RedPallas ciphersuite is the Zcash Foundation's (`reddsa` 0.5.2
  `frost::redpallas`, on `frost-core` and `frost-rerandomized` 3.0.0; the repository defines none), after the
  draft ZIP 312. Re-randomized FROST and our use of it are not audited; what the tests check is listed under
  [Risks of Custody Z](../architecture.md#risks-of-custody-z).
- **Stub decisions.** The relevance scores come from a fixed-score stub so that runs repeat; a model plugs in behind
  the same interface. The policy decides from the score, never from the report's text.
- **One host.** The host can refuse to sign (and the owner can always recover alone), but it is a single server of
  this model, not a production service. Test keys only; no mainnet.

## Setup on a fresh machine

Windows 10 or 11 with PowerShell 5.1 or later, 16 GB of RAM (the node container takes up to 2 GB), about 10 GB free.
Linux and macOS (PowerShell 7, untested there): see [Installation & running](../../README.md#4-installation--running).

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it.
2. Install Rust with [rustup](https://rustup.rs); the toolchain (1.98.0, with rustfmt and clippy) is pinned in
   `rust-toolchain.toml` and installed on the first build. The MSVC build tools come with the rustup installer.
3. Get the repository (`git clone https://github.com/Magurin/allowit-zcash.git`) and open PowerShell at its root.
4. If scripts are blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or run
   `powershell -ExecutionPolicy Bypass -File localnet/demo.ps1`.
5. Run `./localnet/demo.ps1`. The first run pulls `zfnd/zebra:8.0.1`, creates the Regtest faucet key in
   `localnet/data/faucet.key`, mines the blocks it needs and builds everything (the first build takes several
   minutes; later runs take 20–45 s).

Ports used on 127.0.0.1: 18232 (node RPC), 8401 (host), 8402 (seller), 8403 (owner console), 8404 (venue). To stop
everything: `./localnet/services.ps1 stop`; the node keeps running (`docker stop allowit-zcash-zebra` stops it).
