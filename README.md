# Allowit on Zcash

Wallets for AI agents that pay within the owner's rules. An agent pays sellers and swaps on its own; a server
co-signs only what the owner's policy allows; the owner alone can always pause, withdraw and close. On Zcash the
wallet can be shielded: a FROST-split Orchard key whose payments to shielded addresses show only the fee and the number
of Orchard actions on the chain.

Everything below runs on a local Zcash Regtest network (Zebra 8.0.1) with test keys only; the Custody T scenarios
without faults also ran on the public testnet ([record](docs/scenarios/2026-12-20-testnet.md)).

| | |
| --- | --- |
| Category | Payments, Finance & Commerce |
| Network | Zcash Regtest (Zebra 8.0.1) for the full suites; the public testnet for scenarios 1–6 and 9 on Custody T ([run of 2026-12-20](docs/scenarios/2026-12-20-testnet.md)) |
| Licence | Apache-2.0 (fonts in `crates/cli/console/fonts/`: SIL OFL 1.1) |
| Demo video | [Console on the public testnet, 2:18](https://magurin.github.io/allowit-zcash/demo.html) · [earlier Regtest walk-through](docs/demo/video/allowit-zcash-owner-flow.mp4) |
| Landing | [magurin.github.io/allowit-zcash](https://magurin.github.io/allowit-zcash/): a static landing page and the demo video only. **The Allowit server is not deployed**; the console runs locally against a Zcash node (see [Installation & running](#4-installation--running) below) |
| Security model | [docs/security.md](docs/security.md) |

Contents: [Project & team](#1-project--team) · [Problem & solution](#2-problem--solution) ·
[Zcash integration](#3-zcash-integration) · [Installation & running](#4-installation--running) ·
[Testing](#5-testing) · [Limitations](#6-limitations) · [Existing work & AI assistance](#7-existing-work--ai-assistance)
· [Submitted version & demo](#8-submitted-version--demo) · [Documents](#documents) · [Layout](#layout)

## 1. Project & team

- **Project:** Allowit on Zcash, a standalone working model of the [Allowit](https://allowit.xyz) agent-wallet flow
  on Zcash.
- **Primary challenge:** Payments, Finance & Commerce.
- **Team:** Magurin (GitHub [@Magurin](https://github.com/Magurin)), sole developer.
- **Licence:** [Apache License 2.0](LICENSE). The fonts in `crates/cli/console/fonts/` (Manrope, IBM Plex Mono,
  Instrument Serif) are under the SIL Open Font License 1.1; their licence files are beside them.

## 2. Problem & solution

**Audience.** People and businesses that let software agents spend money for them: buying data and reports, paying
APIs and services, swapping into other assets.

**Problem.** Today an agent that pays either holds a key with the whole balance, or asks a person for every payment.
On a transparent chain it also publishes its suppliers, prices, frequency and remaining budget.

**Solution.** The owner writes a policy (approved sellers or destinations, a cap per payment, daily and lifetime
limits, a question every purchase must answer) and funds a wallet for one agent. A payment needs both the agent's
and the server's signature, and the server (the Allowit host) signs only what the policy allows; unclear cases are
held for the owner. The owner's own key can always take the funds back without the server. Two wallet kinds:

- **Custody T:** a transparent P2SH script: 2-of-2 of agent and server, or the owner alone.
- **Custody Z:** a shielded Orchard wallet whose spend-authorization key is split 2-of-2 with FROST between the
  agent and the server; the owner can derive the whole key.

**What works now** (all on Regtest, recorded):

- Eleven Custody T scenarios pass: a paid report over HTTP 402, a transfer, denied requests, a held request answered
  by the owner, pause and resume, a parameter update that keeps the usage, a lost payment with a proven lapse and a
  replacement, a stop while a payment is in flight then close, single-key spends refused by the node, a host restart
  between retaining and sending, and swaps against the mock venue ([record of 2026-12-20](docs/scenarios/2026-12-20-regtest.md)).
- Custody Z: scenarios 1, 2, 3 and 8 pass on shielded wallets, and Z9 pays a report to the seller's shielded address
  with the binding in the encrypted memo; the chain shows no transparent input or output
  ([record of 2026-12-20](docs/scenarios/2026-12-20-regtest-custody-z.md)).
- A seven-act narrated demo (`localnet/demo.ps1`) ends with "All checks passed"
  ([run of 2026-12-18](docs/demo/run-2026-12-18.md)), and an owner console in the browser (`azc console`).
- The owner's whole path runs in the console, laid out like the Allowit app: sign in with your own wallet (a signed message, no seed import) on the
  chosen network (Zcash Testnet, or Regtest locally), then write what the agent may do in plain words ("buy research
  reports about vault risk, at most 0.002 ZEC each and 0.006 a day, only from tm…"). The console turns the text into a
  draft policy with its limits and approved addresses and answers in plain words; the owner refines it in the same
  conversation, reviews and signs. Funding is a mandate: the owner scans the ZIP-321 QR code once from their Zcash
  wallet to put in an allowance, and the agent then pays within the limits without a scan per payment. A later
  change ("change the topic to audits") is shown as old → new and signed again. Pause, withdraw and close stay one
  click. The agent connects to the draft with the setup line the console shows (`azc agent setup --pair
  http://127.0.0.1:8403/pair/<code>`): it makes its own key and sends the public key to the owner's policy, so no key
  is typed in the chat. It reads its steps with `azc agent help <wallet>` ([plan Z14](docs/plan/Z14.md)).

**Main use case.** An agent buys a research report from a seller that answers HTTP 402 Payment Required. The agent
pays from its wallet; the host checks the seller against the owner's list, the price against the caps, and the
report's relevance against the owner's thresholds, then co-signs; the seller verifies the payment on the chain and
delivers once. From a Custody Z wallet the same purchase is fully shielded.

## 3. Zcash integration

**Why Zcash.** Agents that pay leak their business on a transparent chain. Zcash's Orchard pool hides the recipient,
the amount and the memo, and the seller still verifies its payment with its viewing key. Zcash also needs no smart
contract for the custody part: consensus checks the 2-of-2 (Custody T: a P2SH script; Custody Z: one RedPallas
signature, which only both FROST shares together can produce, a property of the unaudited FROST split).

**Tools, libraries and services.**

| What | Version | Used for |
| --- | --- | --- |
| Zebra (`zfnd/zebra` Docker image) | 8.0.1 | The local node: Regtest with NU5 and NU6 at height 1; JSON-RPC on 127.0.0.1:18232 |
| `orchard` | 0.17.0 | Orchard notes, keys, bundles, proofs |
| `pczt` | 0.11.0 | Partially created Zcash transactions: build, prove, inspect, sign, extract |
| `zcash_primitives`, `zcash_protocol`, `zcash_transparent`, `zcash_address`, `zcash_note_encryption`, `zip32` | 0.32.1, 0.12.1, 0.13.1, 0.15.1, 0.5.1, 0.3.0 | Transaction building, consensus parameters, unified addresses, memo decryption |
| `reddsa` (feature `frost`), `frost-core`, `frost-rerandomized` | 0.5.2, 3.0.0, 3.0.0 | FROST 2-of-2 signing with the Zcash Foundation's RedPallas ciphersuite (unaudited, see [Limitations](#6-limitations)) |
| Own code in `crates/rail` | — | v5 transparent transactions with ZIP 244 digests, the P2SH script, ZIP 317 fees, the node client |
| NEAR Intents 1Click API | read only, 2026-12-17 | Its field names shaped the mock venue ([spike S5](docs/spikes/S5-swap-quotes.md)); no call is made in the model |

ZIPs followed: 203 (expiry), 244 (digests), 302 (memo), 316 (unified addresses), 317 (fees), 374 (PCZT, draft), 312
(FROST, draft).

**Network.** Zcash **Regtest** on a local Zebra 8.0.1 node for the full suites: no peers, blocks mined on demand.
The **public testnet** ran scenarios 1–6 and 9 on Custody T on 2026-12-20 (Zebra 8.0.1 synced to the tip, test coins
from a faucet): a paid report over HTTP 402, a vendor transfer, denied requests, a held request answered by the
owner, pause and resume, a parameter update, four single-key spends refused by the testnet's consensus, and the
owner closing both wallets alone through the owner branch
([record with explorer links](docs/scenarios/2026-12-20-testnet.md); for example
[the paid report](https://testnet.zcashexplorer.app/transactions/08b440c595cf65b2d5a8b1587d4932d9a2777a53bbc7d6ce52d30396b6a26e6d)).
Custody Z is refused on the testnet (Orchard is exit-only there after NU6.3) and runs on Regtest only. No mainnet.

**Guarantees: what comes from Zcash and what does not.** Full table in [the security model](docs/security.md#4-what-zcash-consensus-guarantees-and-what-only-the-host-enforces).

- From Zcash consensus: the agent alone and the server alone cannot spend (the node refuses them; for Custody Z this
  also rests on the unaudited FROST split); the owner alone can
  always spend; no coin or note is spent twice; a payment cannot be mined after its expiry height; the balance bounds
  every loss; a shielded payment hides its recipient, amount and memo.
- From the app (the host) only: the spending policy, the limits, the decisions, pause, resume and close. Zcash does
  not natively enforce spending policies: the host enforces them by refusing to co-sign. **A compromised agent and a
  compromised host together can spend the whole wallet balance**; the owner's funding is the hard cap.
- From third parties: the seller delivers what it sells; a swap venue delivers the output leg (here a local mock).

**What stays private, and who can see it.**

| | Public on the chain | Who else sees it |
| --- | --- | --- |
| Custody T | Everything: wallet address, balance, inputs, recipient, amount, change, fee, the `AZC1` request binding | The host also sees the policy, the requests and their traces |
| Custody Z, to a transparent recipient | The recipient, the amount, the binding, the fee, the number of Orchard actions; not which wallet paid | Owner, agent and host (they hold the full viewing key): the whole wallet |
| Custody Z, to a shielded recipient | Only that an Orchard transaction happened, its fee and action count | The recipient reads its own output and memo; owner, agent and host see the whole wallet |

## 4. Installation & running

### Prerequisites

| | Needed |
| --- | --- |
| Rust | 1.98.0, pinned in `rust-toolchain.toml` (installed by rustup on the first build), with a C toolchain for the crates that compile C (MSVC build tools on Windows, `build-essential` on Debian/Ubuntu, Xcode command line tools on macOS) |
| Docker | Docker Desktop (Windows, macOS) or Docker Engine (Linux), running; the node container takes up to 2 GB of memory |
| PowerShell | Windows PowerShell 5.1 or PowerShell 7 (`pwsh`) on Windows; PowerShell 7 on Linux and macOS |
| Git | To clone the repository |
| Machine | 16 GB of RAM was used; about 10 GB of free disk for the build and the node. The testnet node needs tens of GB more and 4 GB of memory |
| Ports on 127.0.0.1 | 18232 (node RPC), 8401 (host), 8402 (seller), 8403 (owner console), 8404 (venue) |

Every recorded run was on Windows 11. The scripts and the Rust code were made portable to Linux and macOS (no `.exe`
suffixes or Windows-only cmdlets in the scripts; the only platform-specific Rust is console-colour and handle code
behind `cfg(windows)`, each with a non-Windows branch, and share-file modes behind `cfg(unix)`), **but they have not
been built or run on Linux or macOS for this submission.** On Apple Silicon, `zfnd/zebra:8.0.1` may run under emulation if the image has no arm64 build
(untested).

### Install

Windows (PowerShell):

```powershell
winget install --id Rustlang.Rustup        # or the installer from https://rustup.rs
winget install --id Docker.DockerDesktop   # then start Docker Desktop
winget install --id Microsoft.PowerShell   # optional: PowerShell 7; Windows PowerShell 5.1 also works
```

Debian/Ubuntu:

```sh
sudo apt-get install -y build-essential git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Docker Engine: https://docs.docker.com/engine/install/  (add your user to the docker group)
# PowerShell 7:  https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux
```

macOS:

```sh
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
brew install --cask powershell
# Docker Desktop: https://www.docker.com/products/docker-desktop/  (then start it)
```

Then:

```sh
git clone https://github.com/Magurin/allowit-zcash.git
cd allowit-zcash
```

### Configuration

None is needed, and no secret is asked for. Every key is a test key generated locally on first use and kept under
`localnet/data/` (git-ignored): the Regtest faucet key (`localnet/data/faucet.key`), the owner's and the agent's keys
(`localnet/data/keys/`), the host's server key (`localnet/data/host/server.key`), the seller's and the venue's keys.
No API key is used: no call goes to the real 1Click, and decision scores come from a fixed stub.

Optional overrides (defaults shown):

| Variable | Binary | Default |
| --- | --- | --- |
| `AZC_RPC` | `azc`, `azc-host`, `azc-venue` | `http://127.0.0.1:18232` |
| `AZC_HOST` | `azc` | `http://127.0.0.1:8401` |
| `AZC_KEYS` | `azc` | `localnet/data/keys` (`localnet/data/testnet/keys` on the testnet) |
| `AZC_NETWORK` | `azc`, `azc-host`, `azc-venue` | `regtest` |
| `AZC_HOST_LISTEN`, `AZC_HOST_DATA` | `azc-host` | `127.0.0.1:8401`, `localnet/data/host` |
| `AZC_SELLER_LISTEN`, `AZC_SELLER_RPC`, `AZC_SELLER_DATA_DIR` | `azc-seller` | `127.0.0.1:8402`, `http://127.0.0.1:18232`, `localnet/data/seller` |
| `AZC_VENUE_LISTEN`, `AZC_VENUE_DATA` | `azc-venue` | `127.0.0.1:8404`, `localnet/data/venue` |

### Run the demo (one command)

From the repository root, with Docker running:

```powershell
pwsh ./localnet/demo.ps1                                  # PowerShell 7, any OS
powershell -ExecutionPolicy Bypass -File localnet/demo.ps1   # Windows PowerShell 5.1
```

The script checks Docker, starts the Regtest node if needed (`localnet/start.ps1`: pulls `zfnd/zebra:8.0.1`, creates
the faucet key, mines to it), builds (`cargo build -j 2`; the first build takes several minutes), starts the services
with fresh state, runs the seven acts and stops the services. Options: `-Step` (wait for Enter between acts), `-Pace
<s>`, `-Act <n>`, `-NoColor`, `-Record <file>`, `-KeepRunning` (then open the owner console with the command the
script prints, at http://127.0.0.1:8403). The script for the video and the live walk-through is in
[docs/demo](docs/demo/README.md).

### Run the parts yourself

In PowerShell (5.1 or 7), from the repository root:

```powershell
./localnet/start.ps1                      # Zebra 8.0.1 on Regtest, block rewards to the local faucet
./localnet/services.ps1 start -Faults     # seller (8402, with a shielded pay-to), mock venue (8404), host (8401)
cargo run -q -p allowit-zcash-cli --bin azc-scenarios                   # the eleven Custody T scenarios, as Markdown
cargo run -q -p allowit-zcash-cli --bin azc-scenarios -- --custody z    # scenarios 1, 2, 3, 8 and Z9 on Custody Z
./localnet/services.ps1 stop              # the node keeps running; docker stop allowit-zcash-zebra stops it
```

By hand with `azc` (`azc --help` lists every command):

```powershell
$x = if ($env:OS -eq 'Windows_NT') { '.exe' } else { '' }
$azc = "./target/debug/azc$x"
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
& $azc console --owner owner                       # landing on http://127.0.0.1:8403, the console at /app
```

The same path in the browser: start the services, make an owner key (`& $azc keys new owner`) and open the console.
Sign in by signing the console's message with your own wallet (Zingo, YWallet or `zcash-cli signmessage` on a
transparent address; `& $azc sign-message --key owner "<message>"` signs like one); no seed import.
"New policy" takes the owner's words; the agent side is one command on the agent's machine:

```powershell
& $azc agent setup                                 # the agent's key; prints the public key to give the owner
& $azc agent help <wallet>                         # the server key to compare, the policy, the commands to pay
```

Custody Z by hand:

```powershell
$sellerZ = (Invoke-RestMethod http://127.0.0.1:8402/catalog)[0].pay_to_shielded
& $azc wallet create --owner owner --agent agent --policy reports --set "evidence_sellers=[$seller,$sellerZ]" --custody z
& $azc keys fund <uregtest1… address> 0.05          # faucet → fresh transparent key → shielded into one note
& $azc call http://127.0.0.1:8402/reports/vault-risk-q4 --agent agent --wallet <uregtest1… address> --max-price 0.002 --mine
& $azc wallet withdraw <uregtest1… address> --owner owner --amount 0.01 --mine   # the owner alone, whole key, node only
& $azc wallet close <uregtest1… address> --owner owner --mine
```

The wallet's id is its Orchard-only unified address. The agent's share goes to `<keys>/shares/<address>.share`; the
server's share travels sealed to the host. Details: [architecture, Custody Z](docs/architecture.md#custody-z).

### Testnet (run on 2026-12-20)

The owner's whole path in the console also ran on the testnet: create, fund by the faucet key, the agent's paid
report, a denied payment, pause, resume, withdraw and close, each transaction on a public explorer
([record](docs/demo/testnet-console-2026-12-20.md)). The Allowit-style console then ran the same path from plain
words on the testnet: a draft from one sentence, signed, funded with 0.01 TAZ, its topic changed in the conversation
and signed again, and the agent's paid report (txid `85ff0146831b80bbeda6b4bc273bfda5138d71788e4b8f9bb6b813721bf7b9e4`).
A second run gave the agent's key and the allowance in the same sentence ("…agent key 027b…, fund 0.005"): Sign and
fund, the QR code, the deposit, Agent access, and the paid report
(txid `f6361f0241baa0152c843cd4a85c903a31b06b352b36ca889474da3f36e8b1c2`).

The owner's steps (test coins, the node's sync, the run) are in [the testnet report](docs/spikes/testnet.md#what-the-owner-does).
In short:

```powershell
& $azc keys new faucet --network testnet          # its tm… address needs 0.06 TAZ from a testnet faucet
docker stop allowit-zcash-zebra                   # one node at a time
./localnet/testnet.ps1 -Wait                      # Zebra 8.0.1 on the testnet; waits for the sync (hours)
./localnet/services.ps1 start -Network testnet -Reset
cargo run -q -p allowit-zcash-cli --bin azc-scenarios -- --network testnet   # 1–6 and 9; 7, 8, 10, 11 skipped
```

## 5. Testing

| Command | Needs | Expected result |
| --- | --- | --- |
| `cargo test --workspace -j 2` | Rust only | All tests pass. Tests that need a node print `skipped: ALLOWIT_ZCASH_RPC is not set` |
| `cargo run -q -p allowit-zcash-cli --bin azc-scenarios` | The node and `services.ps1 start -Faults` | Every scenario ends with **PASS** and the output ends with "All scenarios passed." Compare with [the Custody T record](docs/scenarios/2026-12-20-regtest.md); txids and heights differ on every run |
| `cargo run -q -p allowit-zcash-cli --bin azc-scenarios -- --custody z` | The same | The same, for scenarios 1, 2, 3, 8 and 9; compare with [the Custody Z record](docs/scenarios/2026-12-20-regtest-custody-z.md) |
| `./localnet/demo.ps1` | Docker | Exit code 0 and "All checks passed." at the end of the summary |

**Reproduce the core demo.** Run `./localnet/demo.ps1` (or `-Step` to go act by act) and compare with
[the reference run](docs/demo/run-2026-12-18.md). Its summary reads: 4 payments made, 1 of them private; 7 refused
by the rules; 4 single-key spends rejected by the ledger; 1 held for the owner, answered, then paid. The two shielded
steps of act 5 take 5–20 s each, by the machine's load (6.4 s and 6.8 s in the reference run).

The ledger tests of `crates/shielded` run against a live node when `ALLOWIT_ZCASH_RPC=http://127.0.0.1:18232` is
set ([spike S2](docs/spikes/S2-custody-z.md)).

## 6. Limitations

**Mocked or simulated, not real:**

- **Swap venue.** `azc-venue` is a local mock of the NEAR Intents 1Click API. The ZEC deposit and the refund are
  real Regtest transactions; the prices, the solver and the output leg (a `mock:` hash) are pretend. The host's
  "independent price" is a fixed table (1 ZEC = 40 USDC = 0.25 SOL). No call goes to the real 1Click.
- **Decision and relevance scores** come from a fixed-score stub (`StubScores::scenario`) so that runs repeat. No
  model judges a report; the thresholds and holds around the score are real.
- **The 402 seller** is a test seller (`azc-seller`) with three fixed reports.
- **The network** is a local Regtest node for most runs: blocks are mined on demand, so settlement takes seconds.
  The testnet run waits for the network's blocks (25 s; final after 2 confirmations).

**Incomplete:**

- On the public testnet only Custody T ran (scenarios 1–6 and 9); Custody Z is refused there. Scenarios 7, 8, 10
  and 11 need host faults or Regtest refunds and ran on Regtest only.
- Orchard stands in for Ironwood: on mainnet and the testnet after NU6.3 new shielded value goes to Ironwood, which
  is not built. The custody part (keys, split, FROST, signer checks) carries over; the builder and tree do not.
- No real decision model, marketplace search or swap venue; Custody Z does not swap.
- Shielded recipients other than Orchard-only unified addresses are not supported.
- The host keeps one JSON state file; it is not a production service.
- The owner's keys are online; [cold signing](docs/cold-signing.md) is a proposal only.

**Known issues:**

- Proving a Custody Z payment takes 5–20 s with the host's lock held: other calls wait.
- The Custody Z scanner reads full blocks from height 1; a real chain needs compact blocks and an incremental tree.

**Security and privacy assumptions** ([security model](docs/security.md)):

- Zcash does not natively enforce spending policies: the host does, by refusing to co-sign. A compromised agent and
  host together can spend the whole wallet balance; funding is the hard cap.
- Threshold signing uses the Zcash Foundation's FROST(Pallas, BLAKE2b-512) ciphersuite (`reddsa` 0.5.2), but it and
  our use of it are **experimental and unaudited**: for test networks only, and every run here is on Regtest. It
  uses a function deprecated in `frost-core` 3.0.0, and ZIP 312 is a draft. Details and status:
  [security model, W1](docs/security.md#w1-threshold-signing-the-zcash-foundations-ciphersuite-unaudited).
- The agent and the host hold the full viewing key of a Custody Z wallet and see its whole history.
- The console runs on the owner's machine with the owner key in a local file; a hosted console with keys in the
  browser or a wallet is not built. For Custody Z the agent's share is handed over as a file (see
  [security model](docs/security.md#handing-the-agent-its-key-share-custody-z)).
- With `GEMINI_API_KEY` set, the console asks Gemini (`GEMINI_MODEL`) to draft the policy from the owner's words;
  the owner's text then goes to Google. Every address in the draft must come from the owner's words (or the current
  draft), amounts and the lifetime are range-checked, and every value is shown before signing. Without a key, or
  when Gemini fails or its answer is refused, a fixed rule-based reader drafts it (amounts, limits, addresses,
  topic, end date); text it cannot read gets a request to rephrase.
- Every key is a plain hex file under `localnet/data/`. Test keys only; never use a mainnet key.

## 7. Existing work & AI assistance

**Pre-event work.** Most of the project was built on 17–18 December 2026, before the event opened on 19 December;
the event allows prior work. Done during the event (19–20 December): the switch to the Zcash Foundation's FROST
ciphersuite, the console's on-chain privacy panel, the owner's setup path in the console (new wallet, ZIP-321
funding QR, agent hand-over), the Allowit-style console with policies drafted from plain words, the threat model, this README, the narrated video and the re-recorded scenario runs. The repository's history starts with a single import commit dated 20 December 2026
(00:07, UTC+5), so it does not show the earlier steps; the plan, the spike reports and the scenario records under
`docs/` carry the dates of the work itself.

**Contributions.** Magurin designed, directed and reviewed all of it. The flow follows the Allowit white paper and
the rule names of Allowit Core; no Allowit code is copied or used as a dependency (decision D1 in
[the plan](docs/plan/README.md); [alignment note](docs/alignment.md)).

**Reused libraries** (Rust crates from crates.io, unmodified, through `Cargo.toml`):

| Crates | Licence |
| --- | --- |
| `orchard`, `pczt`, `zcash_primitives`, `zcash_protocol`, `zcash_transparent`, `zcash_address`, `zcash_note_encryption`, `zip32`, `halo2_proofs`, `pasta_curves`, `reddsa`, `incrementalmerkletree` | MIT OR Apache-2.0 |
| `frost-core`, `frost-rerandomized` | MIT OR Apache-2.0 |
| `secp256k1` | CC0-1.0 |
| `chacha20poly1305` | Apache-2.0 OR MIT |
| `axum`, `tokio`, `blake2b_simd` | MIT |
| `ureq`, `reqwest`, `clap`, `serde_json`, `qrcode` | MIT OR Apache-2.0 |

The full list is in `Cargo.lock`. The node is the `zfnd/zebra:8.0.1` Docker image (Zebra, MIT OR Apache-2.0),
pulled at run time, not linked. The console fonts (Manrope, IBM Plex Mono, Instrument Serif) are under OFL 1.1. The
video tooling (`docs/demo/video/`) uses Node, Python with Pillow, ffmpeg and Chrome at recording time only.

**AI assistance.** The code and the documents were written with substantial help from AI coding assistants (Claude
Code), directed and reviewed by the developer. Independent AI review rounds, by a second model, were run on the
larger changes before they were kept.

## 8. Submitted version & demo

- **Repository:** https://github.com/Magurin/allowit-zcash
- **Version:** the commit hash given in the submission form.
- **Demo video:** [docs/demo/video/allowit-zcash-owner-flow.mp4](docs/demo/video/allowit-zcash-owner-flow.mp4)
  (2:54, captions and a synthesized English voice-over; [script](docs/demo/video/narration.md), [how it is made](docs/demo/video/README.md)) · [TODO: Telegram video post link]
- **App URL:** Not applicable: the project runs locally against a local Regtest node; there is no hosted deployment.

## Documents

- [Security model](docs/security.md): actors, keys, what each party can do alone, consensus versus host guarantees.
- [Cold signing](docs/cold-signing.md): how the owner key could stay offline (a proposal).
- [Architecture](docs/architecture.md): the parts, one payment step by step, the owner, Custody Z, swaps.
- [Plan](docs/plan/README.md) and [Z11 plan](docs/plan/Z11.md): what was built and why, decisions and risks.
- [Demo](docs/demo/README.md): the script, the pitch and the reference run.
- Spikes: [S0/S1](docs/spikes/S0-S1.md) (node and wallet), [S2](docs/spikes/S2-custody-z.md) (Custody Z),
  [S5](docs/spikes/S5-swap-quotes.md) (1Click quotes), [testnet](docs/spikes/testnet.md).
- [Alignment note](docs/alignment.md): what registering this rail in Allowit Core would take.
- [Seller](crates/seller/README.md): the HTTP 402 test seller.

## Layout

| Path | What |
| --- | --- |
| `crates/rail` | Keys, the wallet script, v5 transactions (ZIP 244), fees (ZIP 317), payments, owner withdrawals, the node client |
| `crates/shielded` | Custody Z: the Orchard key and its FROST split, the note scanner, PCZT payments, signing sessions, the owner's withdrawal |
| `crates/policy` | The nine canonical rules, `post_flight`, server functions, the shipped policy sources |
| `crates/host` | `azc-host`: the policy server |
| `crates/cli` | `azc` for the owner and the agent, the owner console, `azc-scenarios`, `azc-demo` |
| `crates/seller` | `azc-seller`: the 402 test seller |
| `crates/venue` | `azc-venue`: a mock of the 1Click swap API on Regtest |
| `localnet` | Node configuration and scripts: `start.ps1` (Regtest), `testnet.ps1`, `services.ps1`, `demo.ps1` |
