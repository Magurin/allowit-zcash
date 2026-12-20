# Security model

What protects an Allowit on Zcash wallet, against whom, and where the protection ends. Written 2026-12-20 for the
submitted version. Every claim below names the code, the scenario record or the spike report that shows it. The
model runs on Zcash Regtest with test keys only (Custody T also on the public testnet, scenarios 1–6 and 9); nothing
here is audited.

Records cited:

- **T-n**: scenario n of the [Custody T record of 2026-12-20](scenarios/2026-12-20-regtest.md).
- **Z-n**: scenario n of the [Custody Z record of 2026-12-20](scenarios/2026-12-20-regtest-custody-z.md).
- **S2**: the [Custody Z spike](spikes/S2-custody-z.md); **S0/S1**: the [node and wallet spike](spikes/S0-S1.md).
- **Demo**: the [demo run of 2026-12-18](demo/run-2026-12-18.md).

## 1. Actors

| Actor | What it is in this model | Runs where |
| --- | --- | --- |
| Owner | The person who funds a wallet, approves its policy and can always take the funds back | `azc` and the owner console (`azc console`) on the owner's machine |
| Agent | The software that pays. It holds a key (and, for Custody Z, one key share) but no funds of its own | `azc` with the agent's key store |
| Host (server) | `azc-host`, the Allowit server: evaluates the owner's policy and co-signs only what it allows | 127.0.0.1:8401 |
| Seller | `azc-seller`, a test seller of reports behind HTTP 402 | 127.0.0.1:8402 |
| Venue | `azc-venue`, a local mock of the NEAR Intents 1Click swap API | 127.0.0.1:8404 |
| Node | Zebra 8.0.1 on Regtest in Docker; every party reads the chain and sends transactions through it | 127.0.0.1:18232 |

## 2. Keys: who holds what

All keys are secp256k1 unless named otherwise. In this model every key lives in a plain file on the local disk (see
[W7](#w7-keys-in-plain-files)).

| Key | Holder | Where it is kept | What it can do |
| --- | --- | --- | --- |
| Owner root key | Owner | `localnet/data/keys/<name>.key` | Signs approvals (`allowit-zcash-approval-v1`), answers to held questions (`allowit-zcash-answer-v1`) and sign-in challenges (`allowit-zcash-sign-in-v1`); every per-wallet owner key below is derived from it |
| Owner wallet key (Custody T) | Owner | Derived from the root key over (network, agent key, server key, index), not stored | Spends the wallet alone through the owner branch of the script |
| Whole Orchard key (Custody Z) | Owner | Derived from the root key (BLAKE2b under `AZC_CustodyZ_ask` and `AZC_CustodyZ_sk_`), not stored | Spends the Orchard wallet alone with a plain RedPallas signature |
| Agent key | Agent | `<keys>/<name>.key` | Signs payment requests (`allowit-zcash-request-v1`) and read proofs (`allowit-zcash-read-v1`); one of the two keys of the 2-of-2 branch (Custody T) |
| Agent share (Custody Z) | Agent | `<keys>/shares/<address>.share` | FROST signer 1 of 2 over the Orchard spend-authorization key |
| Server key | Host | `<data_dir>/server.key` (`localnet/data/host/server.key`) | The other key of the 2-of-2 branch (Custody T); opens the sealed server share |
| Server share (Custody Z) | Host | `<data_dir>/shares/<address>.share`, never in `host-state.json`, a view or a log | FROST signer 2 of 2 |
| Full viewing key (Custody Z) | Owner, agent and host | In the wallet profile | Reads every note, the balance and the history of the wallet; cannot spend |
| Seller keys | Seller | `localnet/data/seller/seller-state.json` | A payment key (its `tm…` address), a delivery-signing key, and with `--shielded` an Orchard key |
| Venue keys | Venue | `localnet/data/venue/` | A fresh deposit key per quote and a quote-signing key |

### Custody T: a P2SH script

```
OP_IF 2 <agent> <server> 2 OP_CHECKMULTISIG OP_ELSE <owner wallet key> OP_CHECKSIG OP_ENDIF
```

The agent and the server spend together, or the owner spends alone. The address follows from the three public keys;
no transaction creates the wallet ([architecture](architecture.md#the-wallet), S0/S1).

### Custody Z: FROST 2-of-2 over the Orchard spend-authorization key

The owner derives the wallet's whole Orchard key from the root key and deals a FROST 2-of-2 split of `ask` as a
trusted dealer (group key = `ak`). The agent gets share 1, the host share 2. The owner keeps no share and no new
secret: it derives the whole key again when it withdraws ([architecture](architecture.md#keys)). The chain sees an
ordinary RedPallas signature either way.

## 3. What each party can and cannot do alone

| Party, alone | Can | Cannot | Shown by |
| --- | --- | --- | --- |
| Agent | Ask the host for payments; within the owner's policy they are paid | Move funds: the node refuses the agent's key alone in both branches of the script; one FROST share gives no valid signature, locally or at the node. Change the policy: every configuration is an owner-signed approval | T-9; S2 step 6; Demo act 4. Out-of-policy requests are denied: T-3, Z-3 |
| Host | Refuse to co-sign (stop the agent); delay; see what it is shown (section 6) | Move funds: the node refuses the server's key alone in both branches; one share alone gives no signature. Make the agent sign another payment than the one it asked for: the agent checks the prepared transaction or PCZT byte for byte against its own request before it signs (`payment::check_prepared`) | T-9; S2 step 6; [architecture](architecture.md#one-payment) step 5 |
| Owner | Withdraw, sweep and close without the host or the agent (node only); pause and resume (the host enforces them); answer held questions | Recall bytes the host has already signed and sent; it can only make them unspendable by spending the same coins or notes first | T-8, Z-8; Demo act 7 |
| Seller | Read the payment to its own address and, for a shielded payment, its memo; read a request's status and txid if it knows the request id (the challenge id) | Redeem one payment twice, or one payment for two challenges (`409 already_redeemed`); read the wallet, the trace, the limits, the change or the fee through the host | Z-9; T-1 and Z-1 (status read) |
| Venue (mock) | Quote, take the deposit, refund it, or deliver short | Make the host count a short fill as settled: the host checks `amountOut ≥ minAmountOut` and suspends the wallet on a breach; a refund counts only once its transaction is seen on the ledger. Receive a deposit at an address it used before (`deposit_address_reused`) | T-11 |
| Node | Censor (not relay) or delay; give stale or false reads | Forge a signature or a transaction | — (see section 5) |

**Agent and host together.** This is the limit of the design. Zcash consensus checks signatures, not policies, so a
compromised agent and a compromised host together can spend **everything in the wallet**, whatever the policy says.
The owner bounds that exposure by funding: keep the treasury elsewhere and top the agent's wallet up. Funding is
the hard cap; the policy limits hold only while at least one of the two co-signers is honest. This is the "Native"
wallet kind of the Allowit white paper; Zcash has no contracts that could hold a policy on the ledger
([plan](plan/README.md#3-wallet-kinds)).

**A compromised agent with an honest host** can spend only what the policy allows: approved destinations, the cap
per payment, the daily and lifetime limits, the decision thresholds (T-3, T-6, Z-3). A report that tells the agent
to send its funds elsewhere changes nothing: the policy decides from a score and from the owner's lists, never from
the report's text (T-3 and Z-3 run a report with an injection line; Demo act 3).

## 4. What Zcash consensus guarantees and what only the host enforces

| Property | Enforced by | Notes |
| --- | --- | --- |
| Agent alone or server alone cannot spend | Custody T: **Zcash consensus** (the script). Custody Z: consensus checks one RedPallas signature; that one share cannot make it rests on the FROST split, which is unaudited (W1) | T-9, S2 |
| The owner alone can always spend | **Zcash consensus** | T-8, Z-8; needs only the node |
| A spent coin or note cannot be spent again | **Zcash consensus** | The basis of the proven lapse (section 7) |
| A payment cannot be mined after its expiry height | **Zcash consensus** (ZIP 203 `nExpiryHeight`) | Expiry: tip + 20 blocks on Regtest |
| The wallet's balance bounds every loss | **Zcash consensus** | The only bound the ledger knows |
| Recipient, amount and memo of a shielded payment are hidden | **Zcash consensus** (Orchard) | Z-9 |
| Spending policy: destinations, caps, daily and lifetime limits, report limit, decisions, swap floors | **The host only**, by refusing to co-sign | A host that colludes with the agent ignores them |
| Pause, resume, parameter update, close | **The host only** (owner-signed messages, not transactions) | The ledger-level stop is the owner's sweep |
| One payment in flight per wallet; credits per evaluation | The host | `payment_in_flight` |
| Swap minimum output and refunds | The host checks after the fact; nothing guarantees them | Venue is a mock (section 9) |
| A report is delivered once per payment | The seller | `409 already_redeemed` |

## 5. Trust in the node

Each party reads the chain through a node it chooses: the host for balances, notes, expiry and lapses; the agent
for the tip it checks a preparation against; the seller for the payment it delivers against; the owner for its
withdrawal and sweep. A node cannot forge a signature or a transaction, but a lying node can show a wrong tip, hide a
transaction or not relay one. In this model all parties share one local Regtest node with JSON-RPC on 127.0.0.1
and no authentication. On the testnet path the host and the CLI refuse a node whose block 0 is not their network's,
whose best block is more than 10 minutes old (`node_not_synced`) or whose branch is unknown (`unknown_branch`)
([testnet report](spikes/testnet.md)).

## 6. What the host sees

| | Custody T | Custody Z |
| --- | --- | --- |
| Keys | The public keys; its own server key | The public keys, its own share, **the full viewing key** |
| The wallet | Balance and coins (public on the chain anyway) | Every note, the balance, the change and the whole history (through the viewing key) |
| Each request | Recipient, amount, arguments, the quote for a swap, the policy trace, the usage | The same |
| The owner | Approvals, parameters, answers, the owner's sign-in key | The same |
| Never | The owner's root key, the owner wallet key, the agent's key | The owner's root key, the whole Orchard key, the agent's share |

Signers must read the PCZT they sign, so Custody Z gives the viewing key to the agent and the host
([architecture](architecture.md#keys), S2 "What was awkward"). The host's views leave it out; its public view of a
Custody Z wallet leaves out the balance and the number of notes.

## 7. What the chain shows

From the [architecture](architecture.md#what-is-private-and-what-is-public), as checked with `getrawtransaction` in
the records.

| | Everyone sees | Hidden |
| --- | --- | --- |
| Custody T payment | The wallet address, its balance, every input, the recipient, the amount, the change, the fee, the `AZC1` binding output (`"AZC1" ‖ SHA-256(request id)`) | Nothing of the payment; the policy and the request stay off the chain |
| Custody Z payment to a transparent recipient | The recipient, the amount, the binding output, the fee, the number of Orchard actions, the expiry | Which wallet paid (no transparent input), its balance and change (Z-1) |
| Custody Z payment to a shielded recipient | That an Orchard transaction happened, its fee, the number of actions, the expiry | The recipient, the amount and the binding (in the encrypted memo); readable only by the recipient and the wallet's key holders (Z-9; Demo act 5) |
| Custody Z funding | A transparent coin entering the Orchard pool, and its amount | — |
| Owner withdrawal to a transparent address | The amount and the destination | For Custody Z, which notes were spent |

Nullifiers are public but cannot be linked to notes without the key.

## 8. Mechanisms

### Request binding and replay protection

- Every payment carries the request it pays: `"AZC1" ‖ SHA-256(request id)` in an `OP_RETURN` output, or, for a
  shielded recipient, in the memo as ZIP 302 arbitrary data `0xFF ‖ "AZC1" ‖ SHA-256(request id)`. For a paid call
  the request id is the seller's challenge id.
- The seller redeems one transaction for one challenge: the same payment again, or for a new challenge, gets
  `409 already_redeemed` (Z-9; Demo acts 2 and 5).
- The host refuses any change to a request under the same id, except a new deadline on a repeat.
- For Custody Z, `azc` records the txid it signed for a request id in its key store (`signed/<SHA-256 of the
  request id>.json`) and never signs another txid for that id.
- A swap deposit carries no binding (1Click knows none); the venue identifies it by a single-use deposit address,
  and the host refuses an address it has seen before.

### Retain before send; the proven-lapse rule

The host stores the signed bytes before the first send. If it stops between the two, it sends the same bytes after
the restart and never signs a second transaction (T-10). A request id may be prepared again, with new bytes, only
after a **proven lapse**: the tip has passed the expiry height plus a margin of 2 blocks with the transaction
absent (T-7), or an input of the transaction was spent on the chain by another transaction (T-8). For Custody Z
the conflicting nullifier must have 2 confirmations; one is not enough, and a spend seen only in the mempool
proves nothing (Z-8). So the owner stops a payment the host has already signed by sweeping: the sweep proves the
lapse.

### Sealed server share (ECIES)

The owner seals the host's FROST share to the server key inside the activation (`crates/shielded/src/seal.rs`): an
ephemeral secp256k1 key, ECDH with the server key, the key `SHA-256("allowit-zcash-share-v1" ‖ shared secret ‖
ephemeral key ‖ server key)`, ChaCha20-Poly1305 with the wallet address as associated data. Only the server key
opens it, and only for that wallet. The host then checks the identifier, the group key, the verifying share, 2-of-2
and that the two verifying shares interpolate to `ak` before it stores the share.

### Owner sign-in and sessions

The owner's reads (held questions, wallet list, the full wallet view, the full request, a request's chain view) need
a session. The owner
signs a one-use challenge that names the host's server key and the owner's root key; a challenge is valid for 300 s
and the host keeps at most 1,000 open ones. The session is a bearer token kept in the host's memory for one hour
(`crates/host/src/engine.rs`: `CHALLENGE_SECONDS`, `SESSION_SECONDS`). `azc` and the console check the challenge's
server key against a key pinned in the local key store, not against the host's own `/info`, so a different host
cannot take the owner's signature (T-4). A token that names no live session is refused with 401. Without a session
the host gives the public view only (T-4).

The agent's reads and its signing calls (`/requests/{id}/sign`, `/frost`) carry an `X-Agent-Proof` header: the
agent's signature over the request id and a time within ±300 s of the host's clock.

### Owner console guard

`azc console` (`crates/cli/src/console.rs`) holds the owner's key and signs for the owner, so it is guarded against
other web pages on the same machine:

- It listens on a loopback address only.
- It refuses a request whose `Host` header is not its own address (`bad_host`): a page on another name that
  resolves to 127.0.0.1 (DNS rebinding) gets nothing.
- An owner request (any method other than GET or HEAD) must be `Content-Type: application/json` (`json_only`) and, if
  it has an `Origin`, come from the console's own origin (`cross_origin`). A cross-site page cannot send JSON without
  a preflight, which the console never grants.
- Every page carries a Content Security Policy: `default-src 'none'`, scripts and styles inline only, fonts and
  connections to itself only, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`.
- It passes only read endpoints of the host through (`/info`, `/health`, `/held`, `/wallets`, `/wallets/{address}`,
  `/requests/{id}`, `/requests/{id}/chain-view`).
- Creating a wallet (`POST /owner/wallets`) signs only the policy source the owner reviewed: the page sends the
  source's SHA-256 it showed (and checks it against the source text first), and the console refuses with
  `policy_changed` when the host now reports another hash. The body refuses unknown fields. The agent's key is a
  checked curve point and may not be the owner's or the server's key.
- No answer carries a secret key or a share's content: only public keys, addresses and file paths. Key names are
  `[a-z0-9-]{1,32}`; addresses and names cannot leave the key store's folders.
- A destination for withdraw or close is checked against the wallet's network and custody (a unified address for
  Custody Z only) before anything is paused or signed.
- The faucet endpoint pays only a wallet this owner owns, from the store's faucet key (on Regtest, the local
  faucet).

### Handing the agent its key share (Custody Z)

The agent makes its own key on its own machine and gives the owner the public key only. For a Custody Z wallet the
owner's dealer split produces the agent's FROST share on the owner's machine; when the agent's key is not in the
owner's key store, the console writes it to `<keys>/handover/<address>.share` (a new file, mode 0600 on Unix) and
tells the owner to move it to the agent over a private channel and delete it afterwards. Until it is deleted, whoever
copies that file and holds the agent's key can sign the agent's half (still not spend alone: the host's share is
needed). The wallet profile the console offers for download carries the wallet's full viewing key for Custody Z: it
shows every payment of the wallet and travels with the share, privately. Sealing the share to the agent's public
key is future work ([plan Z14](plan/Z14.md), step Z14.5b).

### Policy sources

The owner approves the SHA-256 of the exact policy source file. A host that no longer ships an approved source
refuses the wallet's requests (`source_unavailable`) and never runs another source in its place; a test pins the
hashes ([architecture](architecture.md#policy-sources)).

## 9. Known weaknesses

### W1. Threshold signing: the Zcash Foundation's ciphersuite, unaudited

<!-- Status block: update this subsection when the ciphersuite changes. -->

**Status in the submitted version:** Custody Z signs with the Zcash Foundation's FROST(Pallas, BLAKE2b-512)
ciphersuite, `reddsa` 0.5.2 `frost::redpallas::PallasBlake2b512`, on `frost-core` and `frost-rerandomized` 3.0.0,
all pinned with `=`. The repository defines no ciphersuite of its own any more (until 2026-12-20 it did;
`crates/shielded/src/frost_pallas.rs` now holds only conversions between the two curve-crate versions). Orchard
fixes each spend's randomizer in the PCZT, so signing uses `frost_rerandomized::sign` with an external randomizer,
deprecated in 3.0.0. ZIP 312 (FROST for Zcash spend authorization) is a draft. We know of no audit of this
ciphersuite in this version, and our use of it (key derivation, the dealer split, the signing session, share
sealing) is our own unaudited code. Test networks only.

**What the tests check:** the generator is the Orchard SpendAuth basepoint; a 2-of-2 signature with `alpha` verifies
under `rk` with `orchard`'s verifier and with `reddsa`'s `orchard::SpendAuth` verifier, and not under another sighash
or under `ak`; the split's group key is `ak`; shares written before the switch load and sign unchanged
([architecture, risks of Custody Z](architecture.md#risks-of-custody-z)).

**What limits the damage:** the aggregate is an ordinary RedPallas signature that the node verifies; signers check
`ak + [alpha] G = rk` and verify the aggregate before use; one share alone gives no valid signature (S2 step 6). A
mismatch with a future standard changes the signers' side, not what the chain accepts.

### W2. Proving under the host's lock

A Custody Z payment is proved by the host while it holds the engine's lock: about 5 s on the development machine,
5–20 s by its load (Demo: 6.4 s and 6.8 s; 10.3 s and 17.7 s in an earlier run). Every other call to the host waits
that long. Denied and held requests cost no proof.

### W3. Mostly Regtest

The full suites run on a local Zebra 8.0.1 Regtest node: no peers, blocks mined on demand. On the public testnet,
scenarios 1–6 and 9 ran on Custody T on 2026-12-20 ([record](scenarios/2026-12-20-testnet.md)); the fault scenarios
and Custody Z did not. Custody Z is refused on the testnet: its Orchard pool is
exit-only after NU6.3, and Ironwood, which takes new shielded value there, is not built.

### W4. Mock swap venue

`azc-venue` imitates NEAR Intents 1Click. The ZEC deposit and the refund are real Regtest transactions; the prices,
the solver and the output leg (a `mock:` hash) are pretend. The host's "independent price" is a fixed table. The host
keeps the quote's signature but does not verify it. No call goes to the real 1Click.

### W5. Stub decision scores

`decision` reads relevance scores from a fixed table by subject (`StubScores::scenario`) so that runs repeat. No
model judges a report. The thresholds and the hold logic are real; the scores are not.

### W6. Test seller

`azc-seller` is a test seller with three fixed reports and its keys in a plain state file.

### W7. Keys in plain files

Every key (owner root key, agent key and share, server key and share, seller and venue keys) is a hex file under
`localnet/data/` (git-ignored). Share files are created with mode 0600 on Unix; on Windows they inherit the
directory's ACL, and `server.key` and the other key files use the default file mode. Test keys only. See
[cold signing](cold-signing.md) for how the owner key could stay offline.

### W8. Other limits of the design

- **Trusted dealer.** The owner sees the whole Custody Z key, by design (the owner's override).
- **2-of-2 liveness.** If the agent's or the host's share is lost, only the owner can move the funds.
- **Viewing key.** The agent and the host see the whole Custody Z wallet.
- **One host.** One process with one JSON state file; a crash between writes is covered for retained payments
  (T-10), not for every record.
- **Scanner.** The Custody Z scanner reads full blocks from height 1 and keeps one JSON file; a real chain needs
  compact blocks and an incremental tree store.
- **Pause is server-side.** A pause binds an honest host only; against a colluding host the owner sweeps.
