# Cold signing for the owner: what exists and what is a proposal

The owner's root key is the strongest key of the model: it signs every policy approval and every answer, and every
per-wallet owner key is derived from it. Today it is a hex file on the owner's machine
(`localnet/data/keys/<name>.key`), used online by `azc` and the console. This page describes how it could stay
offline. **Nothing on this page beyond the "Exists today" table is implemented.**

## Exists today

| Owner action | How it is signed now | Online? |
| --- | --- | --- |
| Approval: activation, update, pause, resume, close (`allowit-zcash-approval-v1`) | ECDSA (DER) with the root key over `SHA-256(domain ‖ 0 ‖ JSON payload)` (`crates/rail/src/proof.rs`, `digest`), by `azc` or the console | Yes |
| Answer to a held question (`allowit-zcash-answer-v1`) | The same | Yes |
| Sign-in (`allowit-zcash-sign-in-v1`) | The same, over a one-use challenge from the host | Yes |
| Custody T withdrawal or sweep | `allowit_zcash::owner::withdraw` builds the v5 transaction from the node's coins, signs every input through the owner branch with the owner wallet key derived from the root key, and `azc` sends it, in one call | Yes |
| Custody Z withdrawal or sweep | `allowit_zcash_shielded::owner::withdraw` scans with the viewing key, builds and proves the PCZT, signs every spend with the whole Orchard key and sends it, in one call | Yes |

What already helps: every owner signature is over a self-contained digest (no session state), and every owner
transaction needs only the node, not the host. Neither path has an export/import split today.

## Proposal

The split is the same for every action: an **online** machine with the public wallet profile and a node prepares an
unsigned object; an **offline** machine with the root key shows what it will sign, checks it, signs, and returns only
signatures; the online machine combines and sends.

### Policy signing (approvals and answers)

1. Online: `azc` builds the payload it would sign today (network, wallet, server key, policy id, source hash,
   parameters, version, `paused`, `closed`; or the answer) and writes it to a file.
2. Offline: the signer prints every field, recomputes the digest under the right domain, signs with the root key and
   writes `Signed { payload, signer, signature }`.
3. Online: `azc` posts it to the host unchanged. The host verifies it as it does now; no host change is needed.

Sign-in signs a challenge that expires in 300 s, so sign-in would stay online. That needs a separate owner read key
for sessions, which the host does not support today.

### Custody T withdrawal: a raw v5 transaction

1. Online: build the unsigned v5 transaction exactly as `owner::withdraw` does now, and export it with the spent
   coins (value and `scriptPubKey` of each input), the wallet profile and the index.
2. Offline: derive the owner wallet key from the root key; check that the key matches the profile's owner key, that
   every input is the wallet's script, and that the outputs are the destination amount, the change to the wallet and
   the ZIP 317 fee; compute the ZIP 244 digest of each input and sign it. ZIP 244 commits to the amounts and
   `scriptPubKey`s of all inputs, so an online machine that lies about a coin's value makes the signature invalid; it
   cannot make the owner sign a larger fee unknowingly.
3. Online: put each signature into the owner-branch scriptSig (`script::owner_script_sig`: signature, `OP_0`, redeem
   script) and send.

PCZT also carries transparent inputs; whether its signer role handles this non-standard redeem script was not tried.
A raw transaction with its coins is the smaller step.

### Custody Z withdrawal: a PCZT

1. Online: scan with the full viewing key (the profile carries it), build the PCZT and prove it (Creator, IO
   finalizer, Prover: proving needs no spend key), and export the PCZT.
2. Offline: derive the whole Orchard key from the root key; run the same checks the agent and the host run before
   they sign (each spend is a wallet note, each output matches its note commitment, the payment and the change are
   recovered with the wallet's outgoing viewing keys, the fee is the ZIP 317 fee, `ak + [alpha] G = rk`); sign each
   spend's ZIP 244 shielded sighash with a RedPallas key randomized by its `alpha`; return the PCZT with the
   signatures.
3. Online: apply the signatures, run the Spend finalizer and the Transaction extractor, and send.

The pieces exist (`crates/shielded`: `build`, `inspect`, the owner's RedPallas signing in `owner`); they run in one
function today. A hardware wallet signing through PCZT is the plan's later step for the owner's key (decision D7 in
[the plan](plan/README.md#12-open-decisions)).

## What stays online by design

The agent's key and share and the host's server key and share sign every payment, so they stay online. Cold signing
protects the owner's override, not the payment path; the funding cap still bounds what a compromised agent and host
can spend together ([security model](security.md#3-what-each-party-can-and-cannot-do-alone)).

Trade-off: with the root key offline, a pause and an emergency sweep take as long as reaching the offline signer.
