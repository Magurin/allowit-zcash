# Spike S2: Custody Z on Regtest

Status: **done, both transactions settled.** An Orchard wallet whose spend authorizing key is
split 2-of-2 between agent and server paid a shielded payment signed with both shares
(re-randomized FROST), and the owner swept the change alone with the whole key. One share alone
produced no valid signature, locally or at the node.

Run of 2026-12-17 against the Zebra 8.0.1 Regtest node of `localnet/` (NU5 and NU6 at height 1):

| Transaction | Txid | Height | Size | Fee |
| --- | --- | --- | --- | --- |
| Funding: transparent coin to the wallet's Orchard address | `ec3759a54815d597e632fe7c89e10535ce64676e2982a2777385b3080bc466a6` | 218 | 9,313 B | 15,000 zat |
| Payment signed by agent and server shares | `23b528be6ae1425f0b89c19446ea5e5e498383a4133b9e00fcf8a56c53688095` | 219 | 9,165 B | 10,000 zat |
| Owner sweep, whole key | `177806e0944b5090432c05526c13be3fa0f57ff9dc008d8df7c7de837e9e9587` | 220 | 9,165 B | 10,000 zat |

Two earlier full runs settled as well (payments `3c1e1656…0511b0ab` at 215, sweep `f1b9e33e…275ee683`
at 216). Keys are generated in memory on each run and dropped at exit; only the faucet key is read
from `localnet/data/faucet.key` (git-ignored).

## How to run

```text
docker compose -f localnet/docker-compose.yml up -d        # the node, if it is not running
cargo run -p allowit-zcash-shielded --bin s2-spike -- --out <file.md>
#   options: --rpc http://127.0.0.1:18232   --faucet localnet/data/faucet.key
cargo test -p allowit-zcash-shielded
```

A run takes about 20 s with the dev profile (the workspace `Cargo.toml` builds halo2, orchard,
pasta_curves, reddsa, sinsemilla, ff, group, blake2b_simd and frost-core at `opt-level = 3`).
Building the proving and verifying keys takes 1.7 s; each PCZT with a proof about 5 s. The binary
runs on a thread with a 256 MB stack: unoptimized PCZT and Orchard code overflows Windows' 1 MB
main-thread stack.

## Code

`crates/shielded` (package `allowit-zcash-shielded`): a library and the `s2-spike` binary.

| Module | What it does |
| --- | --- |
| `frost_pallas` | FROST(Pallas, BLAKE2b-512) ciphersuite for `frost-core` and `frost-rerandomized`: the RedPallas SpendAuth group (generator `GroupHash("z.cash:Orchard", "G")`), challenge `H2 = BLAKE2b-512("Zcash_RedPallasH", ·)` as in RedPallas, other hashes with `FROST_RedPallas*` personalizations |
| `keys` | the owner as dealer: random `ask`, negated so that ỹ(ak) = 0; FVK = ak ‖ nk ‖ rivk; `frost_core::keys::split` 2-of-2 (trusted dealer), with a check that the group key equals ak; wallet view (addresses, ivks, ovks); the owner's whole-key RedPallas signature |
| `scan` | reads every block whose `finalorchardroot` changed, parses its transactions (`getrawtransaction` verbose 0), appends all Orchard cmx, trial-decrypts with the wallet's ivks, tracks nullifiers, and checks the computed root against the node after each block; auth path for a position |
| `build` | PCZTs with the `pczt` roles: Creator (from the `zcash_primitives` builder), IO finalizer, Prover, Signer, Spend finalizer, Transaction extractor; the funding transaction; a wallet spend; applying a spend authorization signature |
| `inspect` | what a signer reads from the PCZT before signing (below) |
| `sign` | FROST rounds 1 and 2 with the randomizer, aggregation, RedPallas verification under rk |

Memo binding: ZIP 302 arbitrary data, `0xFF ‖ "AZC1" ‖ SHA-256(request id)` (37 bytes, the rest zero),
the same binding the transparent rail puts in OP_RETURN.

### Versions and features

All pinned with `=`; the ZF and ECC crates are used directly, no third-party FROST wrapper.

| Crate | Version | Features |
| --- | --- | --- |
| `orchard` | 0.17.0 | default (`circuit`, `multicore`) |
| `pczt` | 0.11.0 | `orchard`, `transparent`, `zcp-builder`, `io-finalizer`, `spend-finalizer`, `prover`, `signer`, `tx-extractor` |
| `zcash_primitives` | 0.32.1 | `transparent-inputs` |
| `zcash_protocol` | 0.12.1 | `local-consensus` (Regtest activation heights) |
| `zcash_transparent` | 0.13.1 | `transparent-inputs` |
| `frost-core` | 3.0.0 | default |
| `frost-rerandomized` | 3.0.0 | default |
| `pasta_curves` | 0.6.4 | default |
| `incrementalmerkletree` | 0.9.2 | default |
| `zip32` | 0.3.0 | default |
| `ff`, `group` | 0.14.0 | default |
| `rand` | 0.10.5 | default (orchard 0.17 takes rand 0.10 RNGs); `rand_core` 0.6 with `getrandom` for frost-core |

Resolved transitively: halo2_proofs 0.4.2, halo2_gadgets 0.6.0, reddsa 0.6.1, zcash_note_encryption
0.5.1, sapling-crypto 0.10.0. The funding pre-step uses the transparent rail (`allowit-zcash`).

## The steps

1. **Owner as dealer.** `ask` random, negated if ak's encoding has the sign bit set; `nk`, `rivk`
   taken from a random Orchard spending key; `FullViewingKey::from_bytes(ak ‖ nk ‖ rivk)`. The split
   (`frost_core::keys::split`, `min_signers = 2`, identifiers 1 and 2) has group key equal to ak.
   The agent and server get a `KeyPackage` each; all three parties hold the FVK. The wallet address
   is the FVK's external address at index 0; change goes to its internal address.
2. **Funding.** The faucet's coins are coinbase; to get one plain coin the rail pays 1 ZEC from the
   faucet to a fresh in-memory transparent key (mined), then a v5 transaction built through the
   PCZT roles spends exactly that coin to the wallet's Orchard address: 1 transparent input, 2
   Orchard actions (one is padding), fee 15,000 zat = 5,000 × 3 logical actions, no transparent
   change.
3. **Note and witness.** The scan finds the note (99,985,000 zat at tree position 6). The root
   computed from all Orchard leaves equals `getblock` `finalorchardroot` and `z_gettreestate`
   `orchard.commitments.finalRoot` at the tip; the auth path from the leaves reaches it and is the
   spend's anchor.
4. **Two-share payment.** The server prepares the PCZT (Creator, IO finalizer, Prover; 11,932 bytes
   serialized): one spend, 12,345,670 zat to a second Orchard address with the binding memo, change
   87,629,330 zat to the wallet's internal address, fee 10,000 zat (2 actions). Agent and server each
   parse the bytes, inspect them (below), compute the ZIP 244 shielded sighash (identical), read alpha
   from the spend and check ak + [alpha] G = rk. Round 1: two commitments. Round 2: each checks
   that the signing package's message is its sighash and that alpha gives rk, then signs
   (`frost_rerandomized::sign` with the randomizer). The aggregate verifies under rk;
   `Signer::apply_orchard_signature` accepts it; the Spend finalizer and Transaction extractor
   (with the binding signature) give the transaction; the node accepted and mined it. The recipient's
   own scan finds 12,345,670 zat and a memo that binds the request id.
5. **Owner sweep.** The owner rescans, finds the change note (internal scope), prepares a PCZT that
   sends it to an address of a separate account, and signs alone: `SigningKey<SpendAuth>` from ask,
   randomized by alpha, signs the sighash. No share is involved. Settled; the owner's account holds
   87,619,330 zat.
6. **One share alone** (from the run record):

   | Attempt | Result |
   | --- | --- |
   | Agent alone runs both rounds and aggregates | refused by frost-core: `Incorrect number of commitments.` |
   | Agent's share used as a whole RedPallas key (with alpha) | does not verify under rk |
   | Server's share used the same way | does not verify under rk |
   | `apply_orchard_signature` with the agent's signature | `OrchardSign(InvalidExternalSignature)` |
   | Node, sent the payment with the agent's signature in place of the aggregate | refused, code −25 |
   | The same tampered bytes checked with `orchard` | proof valid, spend authorization signature invalid |

   The node's message says `Orchard or Ironwood Halo2 proof verification failed` although only the
   signature was changed (the v5 txid does not commit to signatures, so the tampered transaction has
   the same txid and a valid proof). Zebra reports the batch failure under the proof error; the
   local check shows which part failed. The good transaction was accepted after the refusal: the
   rejection did not poison the txid.

## What a signer can check before signing

From the PCZT bytes and the FVK (the agent and the server both hold it), with the `pczt` crate's
Verifier role and orchard's PCZT checks:

| Check | How |
| --- | --- |
| Each spend is a wallet note, of this value | `Spend::verify_nullifier(fvk)`, `Spend::verify_rk(fvk)`, the note's value from the PCZT |
| Value commitments match the values | `Action::verify_cv_net()` per action |
| Each output's note matches its commitment | `Output::verify_note_commitment(spend)`: recipient, value, rseed and rho against cmx |
| Recipient, value, memo of each payment | `Action::recover_output_with_ovk(external ovk)`: the wallet's ovk decrypts its own payments |
| Change goes back to the wallet | `Action::decrypt_output_with_ivk(internal ivk)` and the recipient equals the wallet's change address |
| Padding | outputs of value 0 that no wallet key decrypts, dummy spends with value 0 |
| Fee | spent − created (Orchard value balance; no transparent parts in a spend) compared with ZIP 317 |
| Expiry, branch | `Global::expiry_height()`, `consensus_branch_id()` |
| What is signed | the ZIP 244 shielded sighash computed by the Signer role from the PCZT, compared with the FROST package's message |
| The key is randomized as declared | ak + [alpha] G = rk, alpha from the PCZT |

The spike's signers refuse unless: one wallet spend, exactly one payment, recipient and amount
equal their own copy of the request, the memo binds the request id, every change output goes to the
wallet's change address, fee equals the ZIP 317 fee, and expiry is within the deadline.

## Fees (ZIP 317)

Fee = marginal fee × max(2, logical actions); for Orchard-only transactions the logical actions are
the bundle's actions (padding included). `zcash_primitives` 0.32.1 deprecates the constant
`zip317::MARGINAL_FEE` (5,000) in favour of `zip317::marginal_fee(params, height)`: 5,000 zat before
ZIP 2009 Revision 2 and `REVISION_2_MARGINAL_FEE` = 1,000 zat after (on Regtest from NU7 activation,
which this node does not have; `GRACE_ACTIONS` = 2). The spike reads the marginal fee from that
function (5,000 on this node) and the builder's fee rule agrees: funding 15,000 (3 logical
actions), payment and sweep 10,000 (2 actions each).

## What was awkward

- **No ZF FROST crate for RedPallas.** reddsa 0.6.1 dropped its `frost` feature (0.5.1 had it, on
  frost-rerandomized 0.6 and pasta_curves 0.5, incompatible with orchard 0.17), and there is no
  `frost-redpallas` on crates.io. The spike implements the ciphersuite on `frost-core` 3.0.0 itself
  (`frost_pallas.rs`, about 200 lines). Its hash personalizations follow the old reddsa
  `frost-redpallas` naming, not a published standard. *Later (2026-12-20):* this missed `reddsa` 0.5.2,
  whose `frost` feature is on `frost-rerandomized` 3.0.0 (with `pasta_curves` 0.5); Custody Z now uses its
  ciphersuite and `frost_pallas.rs` holds only the conversions (see the architecture's risks of Custody Z).
- **The randomizer is fixed by the PCZT.** Orchard's IO finalizer picks alpha before anyone signs, so
  `frost_rerandomized::sign` with an externally supplied randomizer is the only path; that function
  is deprecated in 3.0.0 (the preferred API derives the randomizer from the commitments, which
  Orchard cannot use). Used under `#[allow(deprecated)]`.
- **No `SpendAuthorizingKey` from a scalar.** orchard derives ask only from a spending key, so the
  owner's whole-key signature uses `orchard::primitives::redpallas::SigningKey<SpendAuth>` built
  from ask's bytes, randomized by alpha, and applied as an external signature.
- `orchard::tree::MERKLE_DEPTH_ORCHARD` is private (the spike defines 32); there is no light-client
  scanner in these crates, so note discovery and the witness are hand-built from full blocks (fine
  on Regtest, needs `lightwalletd`/compact blocks or `zcash_client_backend` for real chains).
- PCZT has no field for "the request this pays": the memo is the binding, and a signer needs the
  ovk to read a payment's memo (the PCZT carries the plaintext fields, but the memo is only checked
  through decryption). Signers therefore hold the full viewing key, so they see the whole wallet.
- The builder's `orchard_meta` gives the action index of each requested output; actions are
  shuffled, so the change and the payment swap places between runs.
- Two RNG worlds: orchard 0.17 and zcash_primitives want rand 0.10 RNGs, frost-core 3.0.0 wants
  rand_core 0.6. `orchard`'s `unstable-frost` feature is not needed.

## Ironwood

On mainnet the new shielded value goes to Ironwood after NU6.3 and NU7; this Regtest node only has
NU5 and NU6, so Orchard stands in (bundle version `orchard_insecure_v1`, circuit `InsecurePreNu6_2`,
v5 transaction). With NU6.3 active the crates used here change as follows:

- The Orchard pool becomes `orchard_v3` and mandates the cross-address restriction: every output
  goes back to its spend's own receiver, so Orchard notes can only be moved out, not paid to a third
  party. The payment and change would be Ironwood outputs (`add_ironwood_output`), and later spends
  Ironwood spends (`add_ironwood_spend`, note version V3 only), in a v6 transaction built for PCZT by
  the `DeferredPcztBuilder` path.
- The circuit is `PostNu6_3` (one proving key for both pools); note plaintexts are V3; v6 flags carry
  `enableCrossAddress`.
- **The custody part does not change:** Ironwood uses the same `orchard::keys::FullViewingKey`, the
  same ak, the same RedPallas SpendAuth signature over a randomized key and the same alpha in the
  PCZT. The split, the FROST rounds, the owner signature and the signer checks carry over; the
  scanning, tree (Ironwood has its own tree and anchor) and builder calls change.
- The fee's marginal rate drops to 1,000 zat after ZIP 2009 Revision 2.

## Risks

- **Re-randomized FROST is unaudited** here: the ciphersuite is our own code on `frost-core`, the
  randomized signing function is deprecated upstream, and ZIP 312 (FROST for Zcash spend
  authorization) is a draft. A mismatch with a future standard changes only the FROST side (hash
  personalizations), not what the chain sees: the aggregate is an ordinary RedPallas signature.
- **Trusted dealer:** the owner sees ask; the owner's whole key is by design an override. A DKG
  would remove the dealer but also the owner sweep in this form.
- **2-of-2 liveness:** if either share is lost, only the owner can move funds.
- The FROST signing package's message is the sighash; a signer that skips the PCZT inspection would
  sign anything the server prepares. The checks above are the defence, and they rely on holding the
  FVK.
- Each signer must refuse a second signing request with the same nonces; frost-core consumes
  `SigningNonces` by reference, so the caller must drop them after round 2.
- Orchard on mainnet after NU6.3 is exit-only (above): this spike does not show a production flow.

## Addendum: Z11.1–Z11.4, a shielded wallet pays a transparent seller (2026-12-17)

Steps Z11.1–Z11.4 of [the Z11 plan](../plan/Z11.md) turned the spike into the library the host will
call. Its gate ran against the same node (Zebra Regtest, NU5 and NU6 at height 1, tip 319 at the start):
a Custody Z wallet paid the test seller's 402 challenge from the Orchard pool to the seller's transparent
address, with the binding output, and the seller delivered.

| Transaction | Txid | Height | Size | Fee |
| --- | --- | --- | --- | --- |
| Faucet to a fresh transparent key (rail `pay_from_p2pkh`) | `65dcc8afba3a23e8630a80024e7f3c75d42a99f91eb57c07c364b19df160aa1e` | 320 | 240 B | rail's |
| That coin to the wallet's Orchard address (`fund_from_p2pkh`) | `18da87f8efa236fbaf283c59d7caa2e0a5eb017af8e84ef1e2cb21b827f22de4` | 321 | 9,312 B | 15,000 zat |
| Payment, Orchard → transparent, signed by the agent and server shares | `55eeda29f71d17a057a773b21b0b32ab7b28b0babc33fe59f8b59b4f6dbbbeed` | 322 | 9,246 B | 25,000 zat |
| Owner sweep of the change to a transparent address, whole key | `d45a00d5da5c282261f770092e548bc8320db9a95e219b28b9a1044f7e30273a` | 323 | 9,199 B | 15,000 zat |

The payment is a v5 transaction with no `vin`, two Orchard actions and two outputs:
`vout[0]` 100,000 zat to `tmUSbdGq3SoU9goLerRHkWe6tcoFbrrR8rQ` (the seller's `pay_to`) and `vout[1]`
0 zat with script `6a24415a4331 ‖ 75750f79…8e82efec` = `OP_RETURN "AZC1" ‖ SHA-256(challenge id)`.
Change 99,875,000 zat went to the wallet's internal address; expiry height 341 (tip + 20).

Seller: `azc-seller --listen 127.0.0.1:18402 --min-confirmations 1` with a data directory outside the
repository, unchanged code. `GET /reports/vault-risk-q4` gave challenge
`952b5c728319d85e94a678bacff38a3f` (100,000 zat); the same request with
`X-Payment: {"challenge_id": …, "txid": "55eeda29…"}` answered `200` with the signed report (log line
`report delivered … paid_zat=100000`); a second redeem answered `409 already_redeemed`. Wallet
`uregtest1m6v2xak60dtfhkt7mgp2nuafku0sjcxrq79elfd9ta2g65smfzh2wkmxkem0grmy85da4w4mkrprc3tkhgp9lnuv5m498cyclgxu2327`;
its keys and shares lived in a temporary directory and were removed after the run.

```text
ALLOWIT_ZCASH_RPC=http://127.0.0.1:18232 ALLOWIT_ZCASH_GATE_TO=<pay_to> ALLOWIT_ZCASH_GATE_AMOUNT=<zat> \
ALLOWIT_ZCASH_GATE_REQUEST=<challenge id> cargo test -p allowit-zcash-shielded --test flow live_gate -- --nocapture
```

Facts of the plan's table, now shown:

| Fact | Shown by |
| --- | --- |
| `add_transparent_output` and `add_transparent_null_data_output` beside Orchard spends | `build::Draft`; the payment above |
| Zebra mines an Orchard→transparent v5 transaction with the `OP_RETURN` output and the seller redeems it | the gate above |
| The null-data script equals `payment::request_data_script` | `payment::tests::an_unproved_payment_passes_the_check`, and `vout[1]` above |
| `zcash_address` 0.15.1 encodes a Regtest Orchard-only UA (Revision 0, `uregtest1…`) | `profile::tests::the_address_is_an_orchard_only_unified_address` |
| `frost-core` 3.0.0 serializes `KeyPackage`, `PublicKeyPackage`, commitments and shares of our ciphersuite | `keys::tests::frost_objects_round_trip_through_hex` |
| `getrawmempool` lists shielded transactions | `live_gate`: the payment's txid is listed and its nullifier is read from the mempool before mining |
| Fees at 5,000 zat: Z→T with binding 25,000, without 15,000, Z→Z 10,000 | `payment::tests::the_fee_table_holds` (the builder's figures) |
| `Pczt::txid()` is the extracted transaction's txid | `session::finalize` asserts it; both flow tests |

New modules of `crates/shielded`: `profile`, `seal`, `source`, `scanner`, `memchain`, `payment`, `session`,
`owner`, `fund`; `build::Draft` and `inspect::inspect_parts` carry the transparent outputs. New pinned
dependencies: `zcash_address` =0.15.1 and `chacha20poly1305` =0.11.0 (both were already in `Cargo.lock`
through `zcash_keys` and `zcash_note_encryption`), and `serde` 1.

Where the code differs from the plan:

- `BlockSource` has a fifth method, `send`: the rail's `Chain::send_raw` works for the node, but the
  in-memory chain of the tests needs a way in for shielded transactions (the rail's parser refuses them).
- `zcash_primitives`' fixed fee rule is behind the feature `non-standard-fees`; the tamper tests use a
  local `FeeRule` instead of enabling it.
- `fund_from_p2pkh` pays the funding fee on top, so the wallet's note is exactly the amount asked for; it
  mines the block of its first step itself (Regtest only).
- `owner::withdraw` also takes an Orchard-only unified address as destination.
- The sealing nonce is zero: the key comes from a fresh ephemeral key and encrypts one message.
- The scan file is a cache: an unreadable one is rebuilt from the chain, and the host registers its wallets
  again at start (`Scanner::add_wallet` is idempotent).
