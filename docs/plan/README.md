# Allowit on Zcash: plan for a working standalone model

Draft for the owner, written 2026-12-17. This repository is separate from the `allowit-hq` organization: nothing
here is pushed there, no task is logged there, and no organization repository is changed.

**Status on 2026-12-18.** The first version works on Custody T and on Custody Z, on Regtest:

- Done: S0, S1 (transparent recipient), S3 (as unit tests), S4, Z1, Z3, Z4 (without sign-in), Z5, Z6, Z7, Z8,
  Z9, and Z10 on Regtest: nine scenarios plus a host restart, [recorded](../scenarios/2026-12-17-regtest.md).
  See [the architecture](../architecture.md) and [the S0/S1 report](../spikes/S0-S1.md).
- Changed from this plan: D1 went to no dependency on `allowit-core` (the owner's rule: nothing tied to the
  organization), so Z2's looped Core tests do not apply; the model has its own policy crate with the same rule
  names. A payment carries an `OP_RETURN` binding (`"AZC1" ‖ SHA-256(request id)`) in place of a memo.
- Later the same day: S2 ([report](../spikes/S2-custody-z.md): FROST 2-of-2 shielded payment and owner sweep
  settled), S5 ([report](../spikes/S5-swap-quotes.md)), Z4 sign-in, Z12 (swaps against a mock 1Click venue; scenario
  11), Z13 ([alignment note](../alignment.md)), and a [testnet report](../spikes/testnet.md) naming its blockers.
- 2026-12-18: Z11 done ([plan](Z11.md), steps Z11.1–Z11.8): Custody Z wallets (Orchard, spend key split 2-of-2
  with FROST between agent and server, the owner alone with the whole key) in the shielded crate, the host, `azc`
  and the console. Scenarios 1, 2, 3 and 8 pass on Custody Z wallets
  ([record](../scenarios/2026-12-18-regtest-custody-z.md)); the eleven Custody T scenarios still pass
  ([record](../scenarios/2026-12-17-regtest.md), rerun the same day). See the Custody Z section of
  [the architecture](../architecture.md).
- 2026-12-18, later: Z11.9 done: a Custody Z wallet pays an Orchard-only unified address, with the request binding
  in the encrypted memo; the signers read the payment from the note plaintext the PCZT discloses; the host and `azc`
  compare destinations in canonical form; the seller (`--shielded`) offers a shielded pay-to and redeems by
  decrypting the transaction. Scenario Z9 pays a report to the seller's shielded address: nothing transparent on the
  chain ([record](../scenarios/2026-12-18-regtest-custody-z.md)).
- 2026-12-20: Z14 done ([plan](Z14.md)): the owner's whole path in the console, after the Allowit app's setup
  guide (create with a reviewed policy, fund by a ZIP-321 QR, hand the agent its prompt; `azc agent setup|help`).
- 2026-12-20: the testnet run: scenarios 1–6 and 9 on Custody T on the public testnet ([record](../scenarios/2026-12-20-testnet.md)).
- Not done: a shielded recipient in S1.

The sections below are the plan as written before the code.

The model must show the whole Allowit flow of the white paper (`allowit-whitepaper.md`) on Zcash, in
the likeness of the Stellar and Solana rails: an owner writes and approves a policy, funds a wallet for one agent,
the agent proposes operations, a server evaluates the policy and co-signs, the ledger settles, the result is
reconciled, and the owner alone can stop, withdraw and close at any time.

How the facts below were established:

- Allowit facts were read from the local checkouts on 2026-12-17 (white paper, Core plugin contract, the Stellar and
  Solana rail crates, the Solana alignment plan). They are stated with the names used in the code.
- Zcash facts come from one web research pass on 2026-12-17 over primary sources ([Sources](#sources)). **None was
  verified by running code.** Several are newer than any tool we have used. Spike S0 verifies them before any design
  is fixed. Items the research could not confirm are marked *unconfirmed*.

## 1. Summary

- Zcash has no smart contracts, and none is scheduled. ZSA (other assets), TZE and covenants are drafts. So the
  ledger cannot run a policy. Of the four wallet kinds only **Native** can exist: the server evaluates the whole
  policy before it co-signs, and the ledger checks signatures only. The rail advertises Native and nothing else, as
  the white paper allows ("each rail advertises the kinds it serves").
- The asset is ZEC only (zatoshi, 8 decimals). No stablecoin exists on Zcash.
- Two constructions give "agent and server pay only together, the owner alone does everything":
  - **Custody T (transparent):** a P2SH script with two branches: 2-of-2 of agent and server, or the owner alone.
    Buildable today with consensus features that have not changed for years. Balances and amounts are public.
  - **Custody Z (shielded):** a shielded account whose spend authorization key is split 2-of-2 with FROST between
    agent and server, while the owner, as dealer, keeps the whole key. Private. Depends on a draft ZIP, unaudited
    re-randomized FROST and unstable library features.
- Recommendation: build the whole flow on Custody T first, behind a custody interface, then add Custody Z as a
  second profile when spike S2 passes. A payment from a Custody T wallet can still go to a shielded recipient with
  an encrypted memo.
- The only bound the ledger enforces is the wallet's balance. The owner keeps the treasury in a wallet of their own
  and tops up the agent wallet, so funding is the hard limit. This is the white paper's rule for Native wallets.
- Operations: `transfer` first. `swap` later, behind a spike (the Zcash leg of a swap is a plain transfer to a
  quoted deposit address, and the output arrives on another chain). `deposit` and `redeem` are not served: Zcash has
  no vaults.
- Paid services: no x402 scheme for Zcash exists upstream. The model uses the white paper's third arrangement
  (Allowit settles first, the seller verifies the settled transaction), with a ZIP 321 payment request as the
  challenge and the request id in the memo.
- A wallet needs no creation transaction. Its address is a function of the three public keys. The owner's two
  actions are the policy approval (a message signature) and the funding payment.

## 2. Zcash today (research of 2026-12-17, to be verified in S0)

| Fact | Value | Consequence |
| --- | --- | --- |
| Latest upgrades | NU7 on mainnet 2026-11-05 (25-second blocks, v4 retired). NU8 height 3,685,000 passed on 2026-12-17 (v7 transactions, explicit fees, post-quantum transparent outputs); no official announcement seen | Libraries and nodes changed this week. Pin versions in S0 and re-test on each bump |
| Shielded pools | Orchard is exit-only since NU6.3 (2026-07-28). New shielded value goes to the Ironwood pool. Sapling is closed to new value by NU8 | "Shielded" in this plan means Ironwood |
| Programmability | None. ZSA (ZIP 226/227), TZE (ZIP 222) and memo bundles (ZIP 231) are drafts in no scheduled upgrade | Native kind only. ZEC only |
| Transparent script | P2SH, `OP_CHECKMULTISIG`, `OP_IF` and `OP_CHECKLOCKTIMEVERIFY` work. `OP_CHECKSEQUENCEVERIFY` does not (ZIP 112 undeployed) | The two-branch script is expressible. No relative timelock |
| Relay of the script | Zebra accepts a non-standard P2SH redeem script with at most 15 sigops and a push-only scriptSig. Read from code, not tested | S1 must relay it through a mempool, not only mine it |
| Expiry | `nExpiryHeight` (ZIP 203). Default delta 120 blocks, about 50 minutes | A complete lapse proof exists, as the blockhash lapse on Solana |
| Fees | ZIP 317: marginal fee × max(2, logical actions). Marginal fee 1,000 zatoshi. A multisig input costs more | The fee is known before signing. The wallet pays it in ZEC |
| FROST | ZIP 312 is a draft. `frost-core` and `frost-rerandomized` 3.0.0, `reddsa` 0.6.1. Re-randomized FROST has no audit. `frost-tools` is demo-only and pins older crates | Custody Z is a spike, not a base |
| PCZT | `pczt` 0.11.0 (ZIP 374, draft). A signer can read recipient, value and note randomness of each shielded output, and the crate checks them against the note commitment. It has no memo rule and does not check proofs | The server and the agent can verify what they sign. They must check the memo themselves |
| Node | Zebra 8.0.1, image `zfnd/zebra`. Regtest with configurable activation heights and block generation. zcashd halted 2026-07-18 | One Zebra container is the local network |
| Wallet software | Zallet 0.1.0-beta.5 (JSON-RPC, PCZT, regtest, Linux only). `zcash-devtool` is unreleased | Use as a faucet and as "the owner's ordinary wallet" in tests. Do not build on them |
| Rust crates | `zcash_primitives` 0.32.1, `zcash_transparent` 0.13.1, `zcash_keys` 0.18.1, `zcash_client_backend` 0.26.0, MSRV 1.91 | Our toolchain (Rust 1.98) is enough. Windows is not a supported platform of Zebra: the node runs in Docker |
| Viewing keys | A full viewing key sees incoming and outgoing payments, balances and memos. It cannot spend | Custody Z: owner, agent and server all read the wallet |
| Existing projects | Several 2025–2026 projects build FROST co-signers with spending limits (cosigner, Ironclad, Konclave). Grant requests for them were declined | Read their PCZT verification before S2 and S3. None is a dependency |

## 3. Wallet kinds

Core keeps four kinds: Native is (`Custody::Owner`, no tier), the other three are contract custody. The Zcash rail
returns one profile and `wallet_kinds` returns `native`.

| Kind | Stellar | Solana | Zcash |
| --- | --- | --- | --- |
| Native | Classic account, signer weights owner 3, agent 1, server 1 | Owner's token account, delegate is a 2-of-2 multisig of agent and server | Custody T: P2SH two-branch script. Custody Z: FROST 2-of-2 over the owner's shielded key |
| Simple | Soroban contract | Vault program | Not served: no contract custody exists |
| Standard | Soroban contract with the nine rules | Vault program with the nine rules | Not served |
| Custom | Compiled policy contract | Shared vault program with rules as data | Not served |

What a Native wallet means on Zcash, in the white paper's words: the agent and the server that collude can spend the
wallet's balance, and the owner bounds that exposure through funding. A later option is a third, independent signer
that runs only the nine standard rules (section 12, D6). It is not a ledger check and is not called Standard.

### Custody T

```
OP_IF
    2 <agent> <server> 2 OP_CHECKMULTISIG
OP_ELSE
    <owner_wallet_key> OP_CHECKSIG
OP_ENDIF
```

- Keys are secp256k1. The agent holds one key and no funds of its own. The server holds one key per deployment.
- `owner_wallet_key` is a hardened child of the owner's key at the wallet index, so one owner, agent and server can
  have several wallets and each address is different.
- The wallet address is the P2SH address of this script. Anyone who knows the three keys derives it. The public
  wallet profile carries the keys, the index, the network and the address, and no secret.
- Privacy: the balance, the inputs and the change are public. A payment to a shielded recipient hides the
  recipient and carries an encrypted memo, but its amount can be read from inputs minus change minus fee.

### Custody Z (after S2)

- The owner derives a shielded account from the owner's seed and the wallet index, splits the spend authorization
  key into two FROST shares for the agent and the server, and keeps the seed. The owner spends alone with the whole
  key. Agent and server spend only together.
- The full viewing key is not split. The party that builds the proof needs it. Agent, server and owner hold it.
- Open points for S2: the Ironwood requirement that funds stay recoverable (ZIP 2005), which unstable features are
  needed, and whether signatures are valid after NU8.

### The owner's steps

Each step is the owner's alone and needs neither the agent nor the server.

| Action | Custody T | Note |
| --- | --- | --- |
| Create | No transaction. The owner's client derives the address and the profile | Stellar and Solana need one setup transaction |
| Approve the policy | A message signature over source hash, parameters, network, wallet address and configuration version | The server stores the approval. It runs nothing without it |
| Fund, refill | A plain payment to the wallet address from any wallet, shown as a ZIP 321 request | The balance is the hard limit |
| Pause, resume | The owner signs the next configuration version with `paused`. The server refuses to co-sign | A server-side pause. It does not bind a server that colludes |
| Stop | One transaction through the owner branch that sends the whole balance to the owner | The ledger-level stop. Resume is a new funding payment |
| Withdraw | The same branch with an amount and change back to the wallet | |
| Update parameters | An owner-signed packet with the next configuration version. Usage and journal stay | As a Native wallet on Stellar: the server keeps the values |
| Close | Stop, then the server marks the wallet closed | No deposit exists, so nothing is returned |

## 4. One operation, step by step

1. The agent sends a request (operation, recipient, amount, arguments, request id) with a request proof: a
   signature of its key under the domain `allowit-zcash-request-v1`.
2. The server imports the wallet (network, keys, not closed, not paused), evaluates the whole policy source with
   Core's `evaluate` against the owner's parameters and the kept state, and runs the evidence functions and the
   decision when the source calls them. A score between the owner's thresholds holds the request for the owner.
3. The server prepares the transaction: inputs from the wallet's unspent outputs, one payment output, change to the
   wallet's own script only, the ZIP 317 fee, an expiry height, and the request id in the memo when the recipient is
   shielded. It reserves the inputs in the journal.
4. The agent checks the prepared transaction against its own request: every input belongs to the wallet, exactly one
   output pays the named recipient the exact amount, change returns to the wallet, the fee equals the computed fee,
   the expiry is inside the deadline, the memo is the request id. Then it signs each input.
5. The server repeats the same checks on the bytes the agent signed, re-reads the ledger (inputs unspent, height
   below the expiry), signs, and retains the signed bytes and the transaction id before it sends them.
6. Status and reconciliation: the server looks up the original transaction id. It resends identical bytes while the
   expiry is ahead. It prepares a replacement only after a proven lapse: the tip is past the expiry height by the
   reorg margin and the transaction is absent, or one of its inputs is spent by another confirmed transaction.
7. On success Core's `post_flight` updates the kept figures, and the receipt is read from the ledger: outputs
   created, fee paid, each limit with spent and remaining amounts.

The fee is paid by the wallet and counts against the limits, as on a Stellar Native wallet. No fee payer, gas
repayment or carry exists. Spent inputs give replay protection: two transactions that spend the same input cannot
both settle. The first version allows one payment in flight per wallet, as the Solana rail does.

## 5. What is built, and from what

| Part | Path | Stands in for | Content |
| --- | --- | --- | --- |
| Rail crate | `crates/allowit-zcash` | `allowit-stellar`, `allowit-solana` | Networks, units, address formats, keys, request proof, custody, transaction preparation and checks, signing, broadcast, status, lapse proof, receipts, owner steps, sign-in |
| Host | `crates/host` | SDK engine and the server | Policy evaluation, journal and retained packets, reservations, store, held requests and owner answers, credits meter, HTTP API |
| CLI | `crates/cli` (`azc`) | `allowit` CLI | The same verbs: `policy kinds, generate, deploy, activate, update, verify, pause, resume, withdraw, close`, `wallet import`, `exec`, `call --max-price`, `keys fund`, `status` |
| Seller | `seller/` | The project's test sellers | An HTTP 402 service with a ZIP 321 challenge that returns a report after it sees the payment |
| Owner console | `web/` | The app | One local page: wallets, review and sign, held requests, history. Signing stays in a local signer process |
| Local network | `localnet/` | Devnet | Docker Compose: Zebra in regtest, a funding wallet, a script that mines |
| Scenarios | `scenarios/` | The project's E2E harness | Scripted journeys with recorded output |
| Documents | `docs/` | The rail's `docs/` | Architecture, custody, the plan, the alignment note of section 10 |

The rail crate implements Core's real plugin contract (`RailPlugin`, `RuntimeProvider`, `OwnerRuntime`,
`OwnerProvider`, `ServerHooks`, `ExecutionProvider`, `KeyProvider`, `TestSupport`), so the nine canonical rules,
`post_flight`, the source gate and the error codes are Core's own. This needs decision D1: Core as a pinned,
read-only dependency. Core is public and MIT. The dependency goes one way and changes nothing in the organization.
The host, the CLI and the console are our own, small and replaceable: the engine is private and the SDK registry is
a fixed list that we do not change.

## 6. Policy, evidence and decisions

- One policy source in the admitted Rust subset, evaluated whole by the host. The sample policy of the model: pay
  for reports only to approved sellers, bound each payment, the daily and lifetime expense and the expiry, check
  before paying that the report answers the owner's question, ask the owner when unsure.
- The server functions of the white paper in the model: `marketplace_search` over a local catalog of the test
  sellers, `fetch` with a signed response over the request and a nonce, `decision` with a provider interface,
  `price` from a fixture, `new_decision_context`.
- `decision` has two providers: a stub that returns fixed scores per question for repeatable scenarios, and one real
  decision model behind an environment key (D5). Scores compare with `deny_below` and `allow_above`. An owner answer
  is stored against the question and request and is given to later assessments of the same question.
- Limits are in zatoshi. A limit in another currency needs `price`, and is out of the first version.

## 7. Paid services and swaps

- Purchase: the seller answers 402 with a ZIP 321 request (address, amount, memo that carries the challenge nonce).
  The agent submits it as an ordinary `transfer`, so the policy's destination and amount checks apply. The seller
  sees the payment with its incoming viewing key (shielded) or by transaction id (transparent), then serves the
  report once. One challenge is paid once.
- Third-party x402 packages for Zcash exist (`@cipherpay/x402`, `zcash-402`), with vendor claims only. They are read
  in S4 and not used unless the spike shows a reason.
- Swap: NEAR Intents' 1Click API returns a deposit address, `minAmountOut` and a deadline. The Zcash leg is a
  transfer to that address. The venue cannot be a fixed destination list, the output arrives on another chain, and
  whether the minimum is guaranteed is *unconfirmed*. S5 reads quotes without funds. `swap` enters only after it.

## 8. Tests and acceptance

- Unit tests in the crate: script, address, fee, checks of prepared transactions with tampered cases, lapse logic,
  packets.
- Ledger tests against the regtest container, skipped without `ALLOWIT_ZCASH_RPC`: fund, pay, deny, stop, withdraw,
  lapse and replacement, the single-signer refusals.
- Core's looped tests through `TestSupport`, with a declared skip and reason for each feature that Zcash lacks
  (contract kinds, deposit, redeem, code upload).
- Scenarios on regtest, each with a recorded run: (1) a paid report within limits, (2) a transfer, (3) a transfer
  the policy denies, (4) an uncertain request held, answered by the owner, then repeated without a hold, (5) pause
  and resume, (6) parameter update with usage kept, (7) a lapsed transaction and its replacement, (8) stop while a
  request is in flight, then close, (9) an agent and a server key each alone cannot move funds.
- After regtest: the same scenarios on the public testnet (D4). A testnet faucet is *unconfirmed*.

## 9. Tasks

Spikes come first and run in parallel. Each leaves a short report under `docs/spikes/` with the commands, the
transaction ids and the versions used.

| # | Task | Needs | Acceptance | Size |
| --- | --- | --- | --- | --- |
| S0 | Stack: Zebra regtest in Docker with current upgrades active, block generation, address reads. The Zcash crates build on Windows. Genesis hashes for network ids. How mined coins become spendable (coinbase rules). Memory use | — | Code in this repository sends one plain payment that is mined on regtest. Versions pinned | S |
| S1 | Custody T script: fund the address, pay through the 2-of-2 branch to a transparent and to a shielded recipient with a memo, sweep through the owner branch, relay through the mempool | S0 | Three settled transactions. Agent alone and server alone are refused by the node. Size and fee measured | M |
| S2 | Custody Z: owner-dealer split, a shielded payment signed with two shares through PCZT, an owner sweep with the whole key | S0 | Both transactions settle on regtest, or a report names the exact blocker | M |
| S3 | Verification of a prepared transaction: extract recipient, amount, memo, change, fee and expiry and show they bind to the signed hash | S1 | Each tampered case (amount, recipient, memo, extra output, higher fee, later expiry) is refused | M |
| S4 | Paid call: a 402 seller with a ZIP 321 challenge, payment detection, one delivery per challenge | S1 | A second use of the same proof is refused. The third-party x402 packages are read and judged | S |
| S5 | Swap quotes from the 1Click API, read only | — | A report: fields, guarantees, how a policy can bind venue and minimum output | S |
| Z1 | Repository skeleton: workspace, toolchain pin, format, lint and test scripts, `localnet/`, `AGENTS.md` | D1 | One command starts the local network and runs the tests | S |
| Z2 | Rail crate skeleton: networks, units, formats, explorer links, deadlines, keys and keystore, request proof, `TestSupport` with skips | S0, Z1 | Core's looped tests run with declared skips | M |
| Z3 | Native wallet, Custody T: profile, unspent-output reads, prepare, check, sign, finalize, broadcast, status, lapse, receipt, expense | S1, S3, Z2 | Ledger tests: pay, refuse a tampered preparation, lapse and replace | L |
| Z4 | Owner steps: setup, approval, funding request and its observation, pause, resume, withdraw, stop, close, parameter update, sign-in | Z3 | Each row of the owner table runs with the owner's key alone, with the server stopped where the table says so | M |
| Z5 | Host: evaluation, journal, reservations, store, credits meter, HTTP API, server key | Z2 | A restart in the middle of a payment resumes the same operation and sends no second transaction | L |
| Z6 | CLI `azc` for owner and agent | Z4, Z5 | Scenarios 2, 3, 5, 6, 8 run from the CLI | M |
| Z7 | Evidence and decision: catalog, `fetch`, decision providers, thresholds, holds, owner answers | Z5 | Scenario 4. Instruction-like text in a fetched report does not change the decision in the stub's attack case | M |
| Z8 | Paid service through the seller, with delivery recorded | S4, Z6, Z7 | Scenario 1 with a receipt that names the report | M |
| Z9 | Owner console | Z6 | The owner approves, funds, answers a held request and stops a wallet in the browser | M |
| Z10 | Scenario runner, recorded runs on regtest, then the testnet | Z6–Z9 | Nine scenarios recorded. Testnet run, or a report on the faucet | M |
| Z11 | Custody Z as a second profile | S2, Z3 | Scenarios 1 to 3 and 8 on a shielded wallet | L |
| Z12 | `swap` | S5, Z3 | Set after S5 | L |
| Z13 | Alignment note: what the organization would need to register this rail | Z10 | A document, section 10. Nothing is sent | S |

Order: S0, then S1 with S5, then S2, S3 and S4 together. Z1 and Z2 can start after S0. Z3 and Z5 run side by side.
Z11 and Z12 do not block the working model: Z10 on Custody T is the finish line of the first version.

## 10. Later: the way into the organization (not part of this work)

Written as Z13 and kept here. From the Core contract read on 2026-12-17: one registration line in the SDK's
`registered.rs` and `registered.js` and two manifest lines; an npm package `@allowit/zcash` with the plugin and the
elements (`owner-sign`, `wallet-sign-in`, `address`, `amount`, `receipt`); a task in the organization's register.
Expected gaps in shared code, to confirm while building: a secp256k1 signer for the agent and the server, a wallet
with no creation transaction, an owner with no browser wallet standard, a paid-service protocol other than x402
`exact`, and a rail on which the wallet pays its own fee.

## 11. Rules of this repository

- Private, on the owner's personal account. No remote of `allowit-hq`, no submodule, no pull request there.
- Commits carry the owner's identity only.
- Test keys only. No mainnet key and no mainnet funds in the model. Mainnet is out of scope.
- Every Zcash fact that a design depends on is re-read from its primary source or shown on regtest before the code
  relies on it.

## 12. Open decisions

| # | Decision | Recommendation | Reason |
| --- | --- | --- | --- |
| D1 | Core as a dependency | Pin public `allowit-core` at one revision, read-only | The rail then implements the real contract and uses Core's rules and `post_flight`. Without it we copy the interfaces by hand and they drift. If "separate" must also mean "no dependency", the model defines the same traits locally: about one more M task, and Z13 grows |
| D2 | First custody | Custody T first, Custody Z as the second profile after S2 | T stands on stable consensus features and one container. Z stands on a draft and unaudited code |
| D3 | Kinds | Native only | The ledger runs no policy. Naming a server-side check Simple or Standard would misstate what the ledger enforces |
| D4 | Networks | Regtest for all work, the public testnet for the final run, no mainnet | Regtest needs no faucet and is repeatable |
| D5 | Decision model | Stub for scenarios, one real provider behind a key for the demonstration | Repeatable tests, and a real judgment to show |
| D6 | Third signer for the standard rules | Not in the first version | It is an operator, not a ledger. Worth a design only if owners ask for a bound beyond funding |
| D7 | Owner's key | A key in the local keystore of the CLI, used by a local signer for the console | No browser wallet standard exists for Zcash. A hardware wallet through PCZT is a later step |
| D8 | Operations | `transfer` now, `swap` after S5, no `deposit` or `redeem` | Follows what the chain has |

## 13. Risks and unknowns

| Risk or unknown | How to settle |
| --- | --- |
| The research is one pass over a stack that changed this week (NU8). Any row of section 2 can be wrong | S0 pins versions and shows each fact on regtest |
| The crates may not yet build v7 transactions, or regtest may not activate NU8 | S0. Fall back to the last version that the pinned crates and Zebra agree on |
| A non-standard script may be mined but not relayed | S1 sends through the mempool. A plain k-of-n multisig cannot replace the script: it gives the owner no branch of their own. If the script is refused, the fallbacks are Custody Z, or a 2-of-2 address with an owner sweep that agent and server sign in advance at each funding |
| Coinbase spending rules may complicate regtest funding | S0. Use the funding wallet to shield and pay |
| A prepared transaction to a shielded recipient cannot be rebuilt byte for byte by the agent (note randomness) | S3: check through the disclosed note data instead of a rebuild |
| The memo is not covered by a library rule | S3: our own check, with a tampered-memo test |
| Custody T shows balances and amounts to everyone | Stated to the owner in the wallet text. Custody Z is the answer |
| FROST tooling lags the current crates | S2 uses the libraries directly and reports the gap |
| Docker memory on this machine (16 GB) | One Zebra regtest container. Measure in S0. No second heavy build beside it |
| Public testnet faucet | Regtest is the base. The testnet run is last and may be reported as blocked |

Not established: an official NU8 activation notice; whether `frost-tools` signs valid transactions after NU7; the
state of `zcash-devtool`'s shielded external-signature path; a live testnet faucet; the guarantee behind
`minAmountOut`; CAIP-2 ids for Zcash networks (expected `bip122:` plus the first 32 hex digits of the genesis hash,
read from the node in S0).

## Sources

Allowit, local checkouts read 2026-12-17: the white paper (`allowit-whitepaper.md`), Core `vendor/plugin.rs`,
`vendor/provider.rs`, `vendor/kinds.rs`, `portable/core.rs`, the Stellar and Solana rail READMEs and crates, and the
Solana alignment plan of 2026-11-18.

Zcash, read by a research agent on 2026-12-17: ZIPs [48](https://zips.z.cash/zip-0048),
[112](https://zips.z.cash/zip-0112), [203](https://zips.z.cash/zip-0203), [248](https://zips.z.cash/zip-0248),
[258](https://zips.z.cash/zip-0258), [259](https://zips.z.cash/zip-0259), [273](https://zips.z.cash/zip-0273),
[280](https://zips.z.cash/zip-0280), [312](https://zips.z.cash/zip-0312), [316](https://zips.z.cash/zip-0316),
[317](https://zips.z.cash/zip-0317), [321](https://zips.z.cash/zip-0321), [374](https://zips.z.cash/zip-0374),
[2005](https://zips.z.cash/zip-2005); [Zebra releases](https://github.com/ZcashFoundation/zebra/releases),
[regtest](https://zebra.zfnd.org/user/regtest.html) and
[transaction checks](https://github.com/ZcashFoundation/zebra/blob/main/zebra-consensus/src/transaction/check.rs);
the [FROST book](https://frost.zfnd.org/) and [frost-tools](https://github.com/ZcashFoundation/frost-tools);
[`pczt` signer](https://docs.rs/pczt/latest/pczt/roles/signer/struct.Signer.html);
[Zallet releases](https://github.com/zcash/zallet/releases); [zcash-devtool](https://github.com/zcash/zcash-devtool);
the [zcashd end-of-life page](https://zcash.github.io/zcash/user/end-of-life.html); the
[1Click API](https://docs.near-intents.org/near-intents/1click-api); the forum threads on
[FROST custody](https://forum.zcashcommunity.com/t/threshold-frost-custody-for-shielded-zec-design-check-before-a-zcg-application/56660)
and the [automated co-signer](https://forum.zcashcommunity.com/t/grant-application-automated-frost-co-signer-spending-limits-an-agent-cannot-get-around/58869).
