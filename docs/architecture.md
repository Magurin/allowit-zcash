# Architecture of the model

The model has seven parts. Each runs on the local machine; the node runs in Docker. A wallet is Custody T (a
transparent P2SH script, below) or Custody Z (a shielded Orchard wallet, [its own section](#custody-z)).

| Part | Crate | Holds | Role |
| --- | --- | --- | --- |
| Rail | `crates/rail` (`allowit-zcash`) | nothing | Keys, addresses, the wallet script, v5 transactions with ZIP 244 digests, ZIP 317 fees, payments, owner withdrawals, the node client |
| Shielded | `crates/shielded` | nothing | Custody Z: the profile, the owner's key and its FROST split, the sealed server share, the note scanner, payments as PCZTs, the two-party signing session, the owner's withdrawal, funding on Regtest |
| Policy | `crates/policy` | nothing | The context, the nine canonical rules, `post_flight`, the server functions and the shipped policy sources |
| Host | `crates/host` (`azc-host`) | the server key | Owner-approved configurations, evaluation, co-signing, the journal, reconciliation, holds, credits |
| CLI and console | `crates/cli` (`azc`, `azc-scenarios`) | the owner's and the agent's keys | Wallet creation, approvals, pause, resume, withdraw, close, answers, agent payments and 402 calls |
| Seller | `crates/seller` (`azc-seller`) | the seller's keys | A test seller of reports behind HTTP 402 |
| Venue | `crates/venue` (`azc-venue`) | the venue key and deposit keys | A mock of the NEAR Intents 1Click swap API on Regtest |

```
 owner (azc / console) ──signed approvals, answers──▶ host ◀──signed requests, signatures── agent (azc)
        │                                              │                                       │
        └──owner branch (withdraw, close)──▶ Zebra Regtest ◀──agent+server branch──────────────┘
                                                       ▲
                                    seller ──reads payments, binding────┘
```

## The wallet

A P2SH address. The redeem script has an agent-and-server branch (2-of-2 multisig) and an owner branch (one
signature). See [spike S0/S1](spikes/S0-S1.md). The host never holds the agent's or the owner's key; the agent's
signature alone and the server's signature alone move nothing.

## Networks

| | Regtest | Testnet |
| --- | --- | --- |
| CAIP-2 id | `bip122:029f11d80ef9765602235e1bc9727e3e` | `bip122:05a60a92d99d85997cce3b87616c089f` |
| Consensus branch | NU6, fixed | Read from the node (`getblockchaininfo` → `consensus.nextblock`) for every preparation and check, accepted only from NU5 to NU8 (`unknown_branch` otherwise); v5 stays valid under all of them (ZIP 280) |
| Node synced | Not checked (the model mines blocks without real times) | The node's best block must be at most 10 minutes old (`getblockheader` → `time`), at the host's start and at every resolution of the branch, on the host's and the agent's side (`node_not_synced` otherwise, with the tip's height and age): an unsynced node can report a known but past branch |
| Payment expiry, owner expiry, lapse margin, request window | 20, 40, 2 and 48 blocks (the model mines them; at 75 s they are 25 min, 50 min, 150 s and one hour) | The same durations in seconds, in blocks at the branch's spacing: 75 s before NU7, 25 s from NU7 (60, 120, 6 and 144 blocks under NU8) |
| Final after | 1 confirmation | 2 confirmations |
| Custody | T and Z | T only: Orchard is exit-only after NU6.3 (`custody_not_served`) |
| Node | `localnet/start.ps1` | `localnet/testnet.ps1` (one node at a time: each script refuses while the other's node runs) |

Transparent addresses look the same on both (`tm…`, `t2…`): a wallet's profile names its network, and the host
(on Regtest too), the CLI and the runner refuse a node whose block 0 is not their network's.

Swap deadlines are counted in seconds at the spacing of the network resolved at the node's branch, by the host and
the agent alike (`swap::lead_seconds`): the static testnet entry's 25 s would undercount blocks of 75 s.

## One payment

1. The agent signs a request (`allowit-zcash-request-v1`): request id, wallet, operation, recipient, amount, expiry
   and arguments.
2. The host checks the agent's signature, the wallet's state (not paused, not closed), and that no other payment of
   the wallet is in flight. It charges one credit for the evaluation.
3. The host prepares the transaction from the wallet's outputs: recipient, change, and the data output
   `"AZC1" ‖ SHA-256(request id)`. The expiry height is the tip plus 20 blocks on Regtest; on the testnet the tip
   plus 25 minutes of blocks at the branch's spacing (60 blocks of 25 s under NU8), and the transaction commits to
   the branch the node reports (see [Networks](#networks)).
4. The host runs the whole policy source over the facts of that transaction: amount, fee, recipient, asset, the
   agent's arguments, and the usage with every payment in flight counted. Server functions record an ordered trace.
5. Allowed: the host returns the preparation. The agent checks it byte for byte against its own request
   (`payment::check_prepared`) and against the tip it reads from the node itself, signs every input and returns
   the signatures.
6. The host checks again (inputs unspent, expiry, the agent's signatures), co-signs, **retains the signed bytes
   before the first send**, and sends them.
7. Reconciliation (every 2 seconds in the background and on `POST /reconcile`; reads and new requests reconcile
   with the ledger only, never with the venue): mined with the final confirmations → settled, and
   `post_flight` adds the operation to the usage; not found before the expiry height → the identical bytes are sent
   again; not found and an input spent on the chain by another transaction (a spend only in the mempool proves
   nothing), or past the expiry height plus a margin of 2 blocks (150 s of blocks on the testnet) → **lapsed**. Only a proven lapse lets the same
   request id be prepared again, as a new attempt with new bytes. A repeat of a request may carry a new deadline;
   any other change under the same id is refused. An operation whose reconciliation fails (the node errs, say) is
   logged and keeps the error in its message; the other operations go on, and the next pass tries it again.

The txid of a v5 transaction does not cover the signatures, so it is known from the preparation. If the node knows
the txid of an operation the journal still holds as prepared (signed and sent by a run whose record never reached
the disk), the host adopts that transaction and never signs again. An unsigned preparation lapses when its
request expires, so an agent that never signs does not block the wallet.

Held: a `decision` whose score lies between `deny_below` and `allow_above` returns the question to the owner. The
owner's signed answer (`allowit-zcash-answer-v1`) is kept and decides the same question about the same subject
later, so the agent repeats the request and is not held again.

## The owner

Every configuration is a signed approval (`allowit-zcash-approval-v1`) of the network, the wallet, the server key,
the policy id, the SHA-256 of the whole source, the parameters, a consecutive version, `paused` and `closed`.
Activation is version 1 and its parameters must have the keys and JSON types the source declares. An update keeps
the source, the keys and the types, and keeps the usage. Pause stops co-signing at once and cancels unsigned
preparations; signed bytes cannot be recalled, so the owner stops those on the ledger by spending the wallet's
outputs through the owner branch, which proves their lapse. Close is final.

The owner's withdrawal and sweep need only the node: they work if the host is gone.

### The owner's reads

The owner signs in with a one-use challenge (`allowit-zcash-sign-in-v1`) that names the host's server key and the
owner's root key; the session (a bearer token, one hour, kept in memory) opens the owner's reads:

- `GET /held` and `GET /wallets`: only with a session, only the owner's own wallets.
- `GET /wallets/{address}`: with a session of the wallet's owner, the whole view (parameters, approval, usage,
  operations, held questions, credits, suspension). Without one, or with another owner's session, the public view:
  the profile, `paused`, `closed`, `version`, `policy_id` and `source_hash` of the configuration and, for Custody T,
  the balance and the number of coins, which is what the agent needs to pay and what the chain shows anyway. A
  Custody Z wallet's balance and note count are left out (the chain hides them): the owner's view shows them, and so
  does the public view read with the agent's proof (`AgentWalletRead { wallet, at }`, below). A token that names no
  live session is refused (401), so an owner whose session ended learns it.
- `GET /requests/{id}`: a request id is no secret (for a paid call it is the seller's challenge id). Without a
  credential the host answers `{request_id, status, txid}` only. The whole operation (request, quote, trace, limits,
  preparation) needs the owner's session (the owner of the wallet) or the agent's proof: the header `X-Agent-Proof`
  carries the agent's `Signed<AgentRead { request_id, at }>` under `allowit-zcash-read-v1`, `at` within ±300 s of
  the host's clock, verified against the wallet's agent key. A proof that does not hold is refused (401/403), not
  read as anonymous. `azc` sends it on the agent's reads (`HostClient::as_agent`; `azc status --agent|--owner`), the
  console reads with the owner's session. The read reconciles the operation with the ledger only.
- `GET /requests/{id}/chain-view`: what the chain shows of the request's transaction, read from the node
  (`getrawtransaction` verbose 1) and reduced by `crates/host/src/chainview.rs` to rows marked public or hidden
  (paying wallet, recipient, amount, change, fee, request binding, shielded part). Only the wallet owner's session
  opens it: no session or the agent's proof alone is 401, another owner's session 403. The host checks the session
  under its lock and reads the node after releasing it. The console shows it as "On chain".
- `POST /requests/{id}/sign` and `/frost` need the same agent proof (`401 agent_proof_required`), on top of the
  signatures, which a stranger could not make anyway.

The owner console (`azc console`, 127.0.0.1:8403) adds the owner's setup on top of these reads, signed with the
owner's local key ([plan Z14](plan/Z14.md) §1 lists the shapes): `GET /owner/setup` (network, custodies on offer,
local agent keys, the agent's setup line), `POST /owner/agents` (a local agent key), `POST /owner/wallets` (create
and activate with the reviewed policy hash), `GET /owner/wallets/{addr}/funding` (a ZIP-321 URI and its QR matrix),
`POST /owner/wallets/{addr}/faucet`, `GET /owner/wallets/{addr}/agent` (the agent's prompt line, the server key, the
Custody Z share hand-over) and `GET /owner/wallets/{addr}/profile`. Policy drafts turn the owner's own words into a
policy's parameters with a deterministic parser and are kept in `drafts.json` in the key store: `GET /owner/drafts`,
`POST /owner/drafts` (`{"text"}`; text it reads nothing from makes no draft: 422 `not_understood`),
`GET /owner/drafts/{id}`, `POST /owner/drafts/{id}/messages` (a follow-up that refines the draft; on a signed draft it
starts from the wallet's current parameters and proposes a change the owner signs with
`POST /owner/wallets/{addr}/params`), `POST /owner/drafts/{id}/wallet` (links the signed wallet after checking with
the host that this owner holds it under the draft's policy; the same wallet again marks the signed revision) and
`POST /owner/drafts/{id}/delete` (unsigned drafts only; at most 200 unsigned drafts are kept). An unreadable
`drafts.json` is moved aside and the console starts with no drafts. On the agent's side, `azc agent setup` makes the
key and `azc agent help <wallet>` prints the server key the host reports, the wallet's state and the commands to pay.

`azc` and the console check the challenge's server key against a key pinned in the local key store, never against
the host's own `/info`: for a wallet, the server key of its stored profile; for a read across wallets (`azc held`,
`azc wallet list`, the console), the server key of any stored profile of this owner on the host's network. Only when
the store holds no profile of this owner on that network does `azc` take the key the host announces in `/info`.
Changing a configuration reads the current one, so `azc wallet update|pause|resume|close` sign the owner in.

## Policy sources

`crates/policy/src/policies/*.rs` are ordinary Rust files compiled into the host. The owner approves the SHA-256 of
the exact file. The repository keeps them with LF line ends (`.gitattributes`), rustfmt skips them, and a test pins
their hashes. A host that no longer ships an approved source refuses the wallet's requests with
`source_unavailable`; it never runs another source in its place. Three ship:

- `invoices`: `payment_limit`, `lifetime_spending_limit`, `destinations`.
- `reports`: the white paper's transfer branch — operations, tokens, expiry, lifetime, daily spending and daily
  volume limits, approved sellers, a report limit, the offer found by `marketplace_search` at its price, and
  `decision` with the owner's thresholds.
- `swaps`: the same operation, token, expiry and spending rules for the `swap` operation, the owner's lists of
  output assets and recipients, the quote's `minAmountOut` against the agent's `min_out` and against a floor from an
  independent `price` less `max_slippage_bps`, a cap on the venue's refund fee and a minimum swap window.

The decision provider is a fixed table of scores by subject (`StubScores::scenario`), so runs repeat. A model
provider plugs in behind `evidence::DecisionModel`.

## The seller

`azc-seller` answers an unpaid request with HTTP 402 and a challenge: a stable payment address, the price, and the
binding `op_return:AZC1||sha256(request_id)` with `request_id = challenge_id`. The paid request carries
`X-Payment: {challenge_id, txid}`; the seller reads the transaction from the node, checks the payment to its address
and the binding, and returns the report signed with its key. One transaction pays one challenge.

With `--shielded` (as `localnet/services.ps1` starts it) the seller also holds an Orchard spending key (a test key in
`localnet/data/seller/seller-state.json`) and offers its Orchard-only unified address as `pay_to_shielded` in the
catalog, `/seller-key` and every challenge, with `binding_shielded: memo:0xFF||AZC1||sha256(request_id)`. A challenge
may be paid either way. For a transaction with no transparent output to the seller, the seller takes the raw bytes
from the node's `getrawtransaction <txid> 1` (`hex`), checks that they are the named txid, trial-decrypts every
Orchard output with its incoming viewing key (`shielded::scan::decrypt_tx`) and counts the outputs to it whose memo
is the challenge's binding: none to it is `payment_not_found`, none bound `payment_not_bound`, less than the price
`underpaid`. The same txid redeems one challenge only.

## Swaps

A swap sells ZEC from the wallet for an asset on another chain through a venue shaped like NEAR Intents 1Click
(field names from [spike S5](spikes/S5-swap-quotes.md)). The agent signs a request with operation `swap`, an empty
recipient and exactly three arguments: `asset_out`, `min_out` (base units) and `recipient` (on the output chain). An
agent-supplied deposit address is refused (`agent_supplied_address`).

1. Only for a wallet whose approved parameters list the `swap` operation, the host asks the venue (`--venue`,
   default `http://127.0.0.1:8404`) for an `EXACT_INPUT` quote with fields it fixes itself: `refundTo` is the wallet,
   slippage is the owner's `max_slippage_bps`, the deadline is now plus `swap_window_seconds`.
2. It checks the answer: the `quoteRequest` echo equals what it sent, `amountIn` is the amount, no memo, the
   deposit address decodes on the network, is not the wallet and was never seen before (`deposit_address_reused`),
   `minAmountOut ≤ amountOut`, and the deadline leaves room for the deposit to be mined by its expiry height plus the
   lapse margin, plus 3 venue confirmations of 75 s and 10 minutes (`deadline_too_close`). Any failure is
   `quote_mismatch` or `quote_unavailable`.
3. It journals the whole quote, then prepares exactly `amountIn` to the deposit address with change to the wallet,
   and runs the policy with the quote's `minAmountOut`, `amountOut`, `refundFee` and deadline added to the arguments.
   A swap deposit carries **no** `AZC1` data output: the venue identifies a deposit by its single-use address, and
   1Click knows no such binding. The fee is that of a plain payment (15,000 zatoshi for one input).
4. Allowed: the preparation goes to the agent with the quote. The agent (`azc swap`) checks the quote against its own
   request, the deposit against the quote (amount, address, change, fee, expiry), and the deadline against the
   expiry, then signs. At signing the host checks the deadline again; a lapsed deposit needs a new quote.
5. After the first send the host posts the txid to `/v0/deposit/submit` (best effort). Once the deposit is final the
   operation is **deposited**: its amount counts in the usage and the wallet's one slot stays taken until the venue
   is done. Reconciliation then reads `/v0/status`:
   - `SUCCESS` with `amountOut ≥ minAmountOut` → **swap_settled**; the record names the destination tx hashes.
   - `REFUNDED` → **refunded**, only once a refund transaction is mined with the final confirmations that spends the
     deposit's output (the deposit txid's payment to the deposit address), is not the deposit itself, and pays
     `refundedAmount` to the wallet. The host takes candidates from `refundTxHashes` and `originChainTxHashes`, only
     as 64 hex characters; a candidate the node errs on or cannot parse counts as not seen. A refund txid counts for
     one operation only (the host records them). The refund is not credited back to the limits. A refund without an
     amount or not yet seen this way waits like a running swap.
   - `INCOMPLETE_DEPOSIT`, `FAILED`, or, after the deadline plus 10 minutes, no answer, a running status, a refund not
     seen on the ledger (`refund_unseen`) or a status the host does not know → **stuck**, held for the owner
     (`swap_stuck`, subject the deposit address).
   - `SUCCESS` below `minAmountOut`, or a refund short of `refundedAmount` → **breached**: the host suspends the
     wallet (`wallet_paused` for every request) until the owner's next signed approval, such as a resume.

Venue calls and the lock: one mutex guards the engine. The status and the deposit submit run under it, so they have
a 3 s timeout and each operation calls the venue at most once per `venue_poll_seconds` (2 s); only the background
loop and `POST /reconcile` read the status (and `POST /requests/{id}/sign` makes the first submit). The quote of
`POST /requests` is fetched outside the lock (10 s timeout): the host plans the quote request under the lock, asks
the venue without it, then takes the lock again and checks everything anew; it uses the fetched quote only if its
request is the one it would send now (the same fixed fields, a deadline at most 30 s old), else it asks again under
the lock. A slow venue can therefore still hold the lock for up to 3 s per call of a pass.

`azc-venue` is a mock. Real: the deposit address (a fresh P2PKH per quote, its test key kept under
`localnet/data/venue/`), reading the deposit from the node (`PENDING_DEPOSIT` → `KNOWN_DEPOSIT_TX` in the mempool →
`PROCESSING` → final after `--confirmations`, default 2), and the refund, a Regtest transaction of the deposit less
`refundFee` to `refundTo`. Pretend: the prices (a fixed table, deliberately apart from the host's independent prices:
USDC 41 per ZEC against the host's 40, SOL 0.2 against 0.25), the solver, and the output, whose "transaction" is a
`mock:` hash. The quote's signature is secp256k1 ECDSA over a domain-separated hash of the quote, published at
`/v0/venue-key`; the host keeps it in the journal but does not verify it (real 1Click signs with an undocumented
ed25519 key). With `--allow-faults`, `POST /v0/test/next {"outcome": "refund" | "fail" | "short" | "success"}` sets
the end of the next quote. No call ever goes to the real 1Click.

## Custody Z

A Custody Z wallet keeps its funds in the Orchard pool. Its id is the Orchard-only unified address
(`uregtest1…`) of its full viewing key. Plan: [Z11](plan/Z11.md); spike: [S2](spikes/S2-custody-z.md); record:
[2026-12-20](scenarios/2026-12-20-regtest-custody-z.md).

### Keys

- **Owner.** `azc wallet create --custody z` derives the wallet's whole Orchard key from the owner's root key: the
  rail's wallet key of (network, agent, server, index), then `ask` and the spending-key bytes with BLAKE2b under
  `AZC_CustodyZ_ask` and `AZC_CustodyZ_sk_`. The owner deals a FROST 2-of-2 split of `ask` (trusted dealer; group
  key = `ak`), keeps no share and no new secret, and derives the whole key again when it withdraws.
- **Agent** (FROST identifier 1): its share in its key store, `<keys>/shares/<address>.share` (git-ignored). For an
  agent on another machine the owner writes it to a file (`--agent-share-out`), and the agent takes it in with the
  profile (`azc keys import-share`).
- **Host** (identifier 2): its share travels sealed to the server key inside the activation (ECDH on secp256k1,
  SHA-256 key derivation, ChaCha20-Poly1305 with the wallet address as associated data). The host opens it, checks
  identifier, group key, verifying share, 2-of-2 and that the two verifying shares interpolate to `ak`
  (2·VS1 − VS2), and keeps it in `<data_dir>/shares/<address>.share`, never in `host-state.json`, a view or a log.
- **Viewing key.** The profile carries the full viewing key; owner, agent and host hold it, because each signer
  must read the PCZT it signs. The host's views leave it out; `azc` uses its own copy of the profile.
- FROST nonces are drawn per spend per session, kept in memory only (the host's `HostRound1` cannot be serialized,
  cloned or printed) and consumed by one signing.

### What is private and what is public

| On the chain, for everyone | Only for the holders of the viewing key (owner, agent, host) |
| --- | --- |
| A payment to a transparent recipient: its amount and recipient, the `AZC1` binding output, the fee, the number of Orchard actions, the expiry | Which wallet paid: the transaction has no transparent input |
| A payment to a shielded recipient (Z11.9): only that an Orchard transaction happened, its fee (the Orchard value balance), the number of actions and the expiry | The recipient, the amount and the memo with the binding: only the recipient (its incoming viewing key) and the paying wallet's key holders read them |
| The funding: a transparent coin entering the Orchard pool, and its amount | The wallet's notes, balance, change and history |
| An owner withdrawal to a transparent address: amount and destination | Which notes a payment spends (nullifiers are public, but unlinkable without the key) |

A transparent recipient (the seller's `pay_to`) reads the transparent output and the binding, as for Custody T. A
shielded recipient (the seller's `pay_to_shielded`) reads its output with its own key. The host's public view
of a Custody Z wallet leaves out its balance and number of notes; the owner's session or the agent's proof shows
them. A request's status and txid are open to whoever knows its id (the seller knows it): the txid is on the chain
anyway, and the amount it pays is the seller's own.

### Shielded recipients (Z11.9)

- **Recipient.** A request's `to` may be an Orchard-only unified address of the network (`uregtest1…`); any other
  unified address is refused (`invalid_address`, or `wrong_network`). The payment is one Orchard output to it with
  value = amount and memo = ZIP 302 arbitrary data `0xFF` followed by `"AZC1" ‖ SHA-256(request id)` (the bytes of
  the transparent binding's data), zero-padded to 512 bytes; the change to the wallet's internal address; no
  transparent output. Fee per ZIP 317: 10,000 zatoshi for one note (the payment and the change are two actions).
- **The signers' check.** `check_prepared` refuses unless there is no transparent output, exactly one Orchard output
  pays the recipient the exact amount and every other output is the change. The payment is read as its recipient
  will read it, from what the PCZT discloses for the signer: the note made from the output's `recipient`, `value`
  and `rseed` must give the action's `cmx` (`verify_note_commitment`); its `esk` and the recipient's `pk_d` must
  decrypt the note ciphertext to that same note; and the memo so decrypted must be the binding of the signer's own
  request id. The wallet's outgoing viewing key must also recover the payment (the owner's outgoing record), and
  both readings must agree; the change must be recoverable with the wallet's internal outgoing viewing key
  (`OutputView::ovk_recovered`). Tested in unproved mode: wrong memo, missing memo, wrong recipient or amount, a
  second payment, an extra valued output, the change elsewhere, a transparent output, a higher fee, padding, the
  payment or the change added without the wallet's outgoing viewing key.
- **Destinations.** The policy compares strings, and Bech32m reads a unified address in upper case as the same
  address. The host therefore gives the policy the canonical form of the destination (decoded and encoded again;
  `profile::canonical_destination`), and `azc` writes the canonical form of every unified address in the parameters
  the owner approves (`--set` and every configuration change). The host compares the owner's `destinations` and
  `evidence_sellers` in canonical form as well, whichever client wrote them (`engine::evaluated_params`: a unified
  address trimmed and encoded again, a transparent address trimmed), at evaluation time: the signed approval is
  stored and shown as signed, so its signature still verifies. The payment goes to the address the agent signed;
  both decode to the same one. The policy sources are unchanged.
- **Marketplace.** The reports policy requires the offer's `pay_to` to be the payment's destination. The host's
  marketplace shows an offer as payable to the destination when the offer's seller lists it as its
  `pay_to_shielded` (`Marketplace::offers_to`); the owner's `evidence_sellers` must still list that address.
- **The agent.** `azc call` on a Custody Z wallet pays the seller's shielded address whenever the seller offers one
  (`--shielded-recipient` requires it, `--transparent-recipient` refuses it); a Custody T wallet pays the
  transparent one. `azc pay --to uregtest1…` pays any Orchard-only unified address.

### One payment

1. The agent signs a request, as for Custody T. The host runs every check before evaluation.
2. The host syncs its note scanner and **plans**: notes largest first (one confirmation), the ZIP 317 fee from the
   builder without a proof (25,000 zatoshi for a transparent payment with its binding, 10,000 for a shielded one),
   expiry tip + 20. The bundle has
   max(2, spends, Orchard outputs) actions, no more.
3. The policy runs on the plan's figures; `crates/policy` is the same. A denied or held request costs no proof.
4. Allowed: the host builds and **proves** the PCZT (about 5 s), journals it with its txid (final from here on: a v5
   txid does not cover signatures), opens the signing session and answers `prepared_z` with its round-1
   commitments.
5. The agent (`azc pay`, `azc call`) checks the PCZT against its own profile, its own request and the tip it reads
   from the node (`payment::check_prepared`: wallet spends, the exact payment, binding (an `OP_RETURN` output, or
   the memo of a shielded payment), change to the wallet's internal address, expiry window, no transparent input, and the action count and fee it computes itself: actions
   = max(2, wallet spends, Orchard outputs), fee = ZIP 317 of those actions and the transparent outputs, so a host
   cannot burn the wallet's value through extra padding), runs both FROST rounds and posts its commitments and
   signature shares to `/requests/{id}/frost` with its proof. Before the shares leave, `azc` records the txid in its
   key store (`signed/<SHA-256 of the request id>.json`) and never signs another txid for that request id, in this
   run or a later one: a repeat must bring the same PCZT.
6. The host checks that the body names the live session and its txid (`400 preparation_mismatch` otherwise; the
   session stays), syncs the scanner, checks again and lapses an unsigned preparation whose note is spent elsewhere;
   only then does it take its nonces out of memory (`409 signing_session_lost` if it restarted: `azc` then repeats
   the request once and gets a new session over the same PCZT), signs its half, aggregates, extracts (the extractor
   verifies the proof and every signature), **retains the bytes** and sends them.
7. Reconciliation: the scanner's nullifier index shows the payment mined → settled. Otherwise as Custody T: resend
   the identical bytes before the expiry, lapse after it.

### The conflict proof

The host's scanner reads every block whose Orchard root changed and indexes every mined Orchard nullifier with its
transaction and height. Each block must name the previous one it read as its parent; a block that does not is a
reorganization, and the scanner rolls back and reads again (up to 3 times per sync). After a batch it compares its
tree's root with the root of the last block it read. A retained payment whose nullifier was mined by **another**
transaction can never settle: once that transaction has the lapse margin (2) of confirmations, the payment is
lapsed, the message naming that transaction and height. One confirmation is not enough (a block can be reorganized
away, and the retained bytes would then settle); a spend seen only in the mempool proves nothing. Scenario 8 shows
it: the host retains a payment it cannot send, the owner pauses and sweeps every note with the whole key, the
payment stays submitted at one confirmation of the sweep and is lapsed by the sweep's txid at two; the balance is 0
and the owner closes the wallet.

### The owner

Pause, resume, update and close are the same signed approvals. Withdraw and sweep (`azc wallet withdraw|close`, the
console's withdraw and close) are built and signed by the owner alone: the whole key derived from the root key, a
scan from height 1 with the viewing key, every spend signed with a plain RedPallas signature. They need only the
node; no share and no host take part. Funding (`azc keys fund <unified address>`) runs the two steps of S2: the
faucet pays a fresh transparent key, and that coin is shielded into one note (fee 15,000 zatoshi). A swap from a
Custody Z wallet is refused (`operation_not_supported`).

### Risks of Custody Z

- **The FROST ciphersuite is the Zcash Foundation's, and unaudited.** Custody Z uses `reddsa` 0.5.2's
  `frost::redpallas::PallasBlake2b512` (FROST(Pallas, BLAKE2b-512), the ZF's ciphersuite after the draft ZIP 312)
  on `frost-core` and `frost-rerandomized` 3.0.0, all pinned with `=`; the repository defines no ciphersuite.
  `reddsa` 0.5.2 is built on `pasta_curves` 0.5 while `orchard` 0.17.0 uses 0.6.4: scalars and points cross between
  the two only as canonical 32-byte encodings (`frost_pallas::frost_scalar`, the serialized group key and `rk`).
  What the tests check: the ciphersuite's generator is `GroupHash("z.cash:Orchard", "G")`; `[s] G` and scalar
  encodings agree across the two curve crates; `orchard`'s own `VerificationKey::randomize(alpha)` of `ak` equals
  the FROST randomized group key; a 2-of-2 signature with `alpha` verifies under `rk` with `orchard`'s verifier and
  with `reddsa` 0.5.2's `orchard::SpendAuth` verifier, and not under another sighash or under `ak`; a split has group
  key `ak` (ỹ = 0) and `2·VS1 − VS2 = ak`; key packages written by the repository's earlier ciphersuite (same id,
  same hashes, same encodings) load, re-encode to the same bytes and sign (no share migration). What remains
  unaudited: we know of no audit covering `reddsa` 0.5.2's RedPallas ciphersuite with re-randomized FROST in this
  version, ZIP 312 is a draft, and our use of them (key derivation, the dealer split, the signing session, the
  share sealing) is our own code. The chain sees an ordinary RedPallas signature, so a mismatch with a
  future standard changes only the signers' side.
- **Deprecated randomized signing.** Orchard fixes each spend's randomizer `alpha` in the PCZT, so the signers use
  `frost_rerandomized::sign` (the ZF's function: it randomizes the key package and calls `frost_core::round2::sign`)
  with an external randomizer, deprecated in 3.0.0 in favour of a randomizer hashed from the round-1 commitments.
  `alpha` is fixed and proved in the PCZT before any commitment exists, and the signers check
  `ak + [alpha] G = rk`.
- **Orchard stands in for Ironwood.** This Regtest node has NU5 and NU6 only. On mainnet and on the testnet after
  NU6.3 Orchard is exit-only and new shielded value goes to Ironwood; the custody (keys, split, FROST, owner
  signature, signer checks) carries over, the builder, the tree and the transaction version change. Until then the
  shielded paths refuse a testnet profile or address with `custody_not_served`.
- The trusted dealer: the owner sees the whole key, by design (the owner's override, as the owner branch of Custody
  T). A lost share leaves only the owner able to move funds.
- The viewing key shows the whole wallet to the agent and the host.
- Proving takes about 5 s with the engine's lock held, so one payment delays every other call for that long. A
  panic inside Custody Z code (it runs on a 256 MB thread for the unoptimized PCZT code) is caught: the call fails
  with `500 internal_panic` (a request is denied with it), the scanner is reloaded from disk, and the engine's lock
  is not poisoned.
- Scanning starts at height 1 and reads full blocks, which needs compact blocks or a light-client backend on a real
  chain. The scanner state is one JSON file rewritten after each sync, and a witness is computed from all leaves
  (O(n)); a real chain needs an incremental tree store (`shardtree`).
- Share files are written new (never replaced by a wallet creation or an import) with mode 0600 on Unix; on Windows
  they inherit the directory's ACL, so `localnet/data/` and the key store must not be shared.

## What the model leaves out

- Shielded recipients other than Orchard-only unified addresses (Sapling, unified addresses with several
  receivers). ZSA and covenants are not live.
- Simple, Standard and Custom wallet kinds: Zcash runs no contracts.
- A real decision model, real marketplace search, and a real swap venue (swaps run against the mock).
- Durable multi-user storage: the host keeps one JSON file.
