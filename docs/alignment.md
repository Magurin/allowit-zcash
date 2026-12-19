# Alignment: what the organization would need to register this rail

Task Z13, written 2026-12-17. A document only: nothing here is sent, proposed or logged anywhere. It compares the
model with the organization's rail contract as read, read-only, from the local checkouts: Core `v0.23.0` (local
commit `23b930c`), the SDK (local commit `ab3c6fe`, which pins Core at another revision, `7a123ca`), the Stellar
rail and the Solana rail. Names are the names in that code. Nothing below was compiled against Core.

## 1. In one paragraph

The model already does what a Zcash rail must do: it prepares, checks, co-signs, sends and reconciles payments from a
Native wallet, and the owner acts alone through the ledger. What it does not have is the contract's shape. Since D1
went to "no dependency", every Core type is replaced by a local one: the policy context, the rules, `post_flight`,
the error codes, the request proof, the owner packets and the journal. Registration means writing an adapter crate
that implements Core's eight traits over `crates/rail`, retiring `crates/policy` in favour of Core's portable
evaluator, and retiring most of `crates/host` in favour of the SDK engine and server. Four points do not fit
Core as it stands and need a change there (section 5): 33-byte secp256k1 keys where Core expects 32 bytes,
owner steps that are signed messages and not ledger transactions, a lapse proved by a conflicting spend before
the expiry, and the fixed owner-facing texts of the Native kind.

## 2. Mapping: Core contract to this model

Status: **ready** (exists, needs only an adapter), **differs** (exists with other semantics), **missing**.

### `RailPlugin` (the rail family)

| Core method | In the model today | Gap |
| --- | --- | --- |
| `id`, `networks` (`RailInfo`: CAIP-2 id, label, aliases, family, testnet) | `rail/src/network.rs`: `Network.id`, `alias`, `label`, `testnet`, `NETWORKS` = Regtest only | Ready for Regtest. Testnet and Mainnet ids are not listed: the model builds v5 transactions under NU6 only |
| `capabilities` (curve, `address_is_key`, operations, `build_only`, verbs) | Implied: secp256k1, `transfer` only, CLI verbs in `cli/src/main.rs` | Missing as a value. Curve `secp256k1`, `address_is_key = false` (a t-address is a key hash) |
| `test_support` | None | Missing (section 2, last table) |
| `formats` (`Formats`: account, wallet, recipient, token checks, `account_key`, `signing_digest`, …) | `rail/src/address.rs` (`TAddress::decode`), `units.rs` | Differs: `account_key` returns 32 bytes; a t-address yields no key at all |
| `tokens`, `native_asset`, `asset_display` | `rail/src/units.rs`: ZEC, 8 decimals, `format_zec` | Ready: one native token, no issuer |
| `wallet_kinds`, `wallet_kind` | Native only, stated in `policy/src/context.rs` (`Env.wallet_kind`) | Ready once `server().profiles()` lists one Native profile |
| `explorer` | None | Missing. Regtest has no explorer; returns `None` |
| `deadlines` (`max_validity_secs`, `owner_step_ttl_secs`, `block_time_secs`) | `Network.payment_expiry_delta` 20, `owner_expiry_delta` 40 blocks, `block_seconds` 75 | Ready by conversion. Heights, not seconds; see risks |
| `keys` | `rail/src/keys.rs` `KeyPair`, `cli/src/lib.rs` keystore | Differs (see `KeyProvider`) |
| `fund_key` | `azc mine` and the funding wallet in `localnet/` | Ready on Regtest only. Testnet faucet unconfirmed |
| `decode_profile` | `rail/src/wallet.rs` `WalletProfile` + `verify()` | Differs: the profile is not Core's `Description` + `Configuration` document |
| `generate`, `draft_params` | None: policies are compiled files (`policy/src/policies`) | Missing. No generation backend in the model |
| `connect`, `runtime`, `sending_runtime` | `rail/src/chain.rs` `Chain` trait, `ZebraRpc` | Differs: Core's `Transport` is one JSON-RPC `call`; `ZebraRpc::call` is close. No sending accounts needed |
| `install`, `restore` | `host/src/store.rs` keeps records as JSON | Missing: no native `Packet` documents with `Kind` |
| `request_proof_protocol`, `signer_identity`, `request_id` | `rail/src/proof.rs` (`REQUEST_DOMAIN`, `Signed<T>`) | Differs (section 3). `signer_identity` takes 32 bytes |
| `server` | `host/src/engine.rs` | Differs (see `ServerHooks`) |
| `paid_service` | `crates/seller` (402 + `X-Payment`), `cli/src/lib.rs` `call` | Differs: the challenge is the model's own JSON, not parsed into Core's `Challenge`/`Proof` |
| `settlement_service`, `custom_wallet_build` | None | Not needed: the payer settles; no code exists |
| `message_signature` | `proof::SIGN_IN_DOMAIN` defined, unused | Missing |
| `policy_functions` | `policy/src/host.rs` (`marketplace_search`, `fetch`, `decision`, `price`) | Differs: these are Core and SDK functions there, not rail functions |

### `KeyProvider`, `ExecutionProvider`, `ServerHooks`

| Core method | In the model today | Gap |
| --- | --- | --- |
| `KeyProvider::entropy_bytes`, `derive`, `parse`, `validate_identity` | `KeyPair::from_secret_bytes`, `from_secret_hex`, `public` | Ready in substance; key type `secp256k1`, public key 33-byte hex, address P2PKH |
| `ExecutionProvider::check`, `build`, `execute`, `status` | `cli/src/lib.rs` `pay`, `wait_final`, `tx_status`; agent side of `payment::check_prepared` | Differs: the model's agent talks to its own host API, not through the SDK store and journal |
| `retained`, `recover` | Host journal (`host/src/store.rs`), `Engine::reconcile` | Differs: retention is on the host only; the agent keeps nothing |
| `limits` | `engine.rs` `limits_view` | Ready by conversion to `LimitReport` |
| `ServerHooks::configure` | `EngineConfig` | Differs: one Regtest config, no per-network block |
| `profiles` | None | Missing: one `ProfileInfo` with `Custody::Owner`, no tier |
| `verify_sign_in` | None | Missing: owner sign-in was not built |
| `charged_fee`, `price_fee` | `Prepared.fee`, `Receipt.fee` (ZIP 317) | Ready: the fee is in ZEC, the installed asset, so the price is the identity |

### `RuntimeProvider` (server runtime)

| Core methods | In the model today | Gap |
| --- | --- | --- |
| `current_height`, `observe_hash` | `Chain::tip_height`, `tx_status`, `get_tx` | Ready |
| `import`, `snapshot`, `discover_snapshot`, `resources` | `Engine::activate`, `wallet_view`, `effective_state` | Differs: `Snapshot` (accounting, params, state, paused) is kept by the host, as for a Stellar Native wallet |
| `request`, `read_request`, `action` | `messages.rs` `PayRequest`, `payment::PaymentIntent` | Differs: request packets are signed JSON, not Core `RequestPacket` |
| `prepare`, `authorize_preparation`, `finish`, `revalidate` | `payment::prepare`, `Engine::pay` + `evaluate`, `check_prepared` | Differs: the model prepares, then evaluates over the prepared transaction; Core passes an `Evaluator` into the rail |
| `sign`, `authorize`, `validate_signed`, `finalize` | `payment::sign`, `verify_signatures`, `finalize` | Differs: one signature per input; Core's `Signature` has one byte string, so the rail must pack them |
| `broadcast`, `status`, `observe`, `observe_authorizations` | `Engine::broadcast`, `reconcile`, `adopt_if_known`; `Receipt::of` | Ready in substance. `observe_authorizations` not needed (payer settles) |
| `lapsed` | `Engine::reconcile` + `lapse` | Differs: the model also proves a lapse before the expiry, by a mined conflicting spend |
| `usage`, `settle_receipt`, `expense` | `policy/src/state.rs` `post_flight`, `Request::expense`, `volume` | Differs: Core takes a fee ceiling (`FeeCeiling`, `ExpenseBound`); the ZIP 317 fee is exact, so ceiling = fee |
| `configuration_change` | `Engine::update` (version + 1) | Differs: the change is an owner-signed message, not observed on the ledger |
| `prepare_owner` (`Create`, `Fund`, `Extend`, `SetPause`, `Recover`) | `Fund`: `cli` `fund` / `owner::pay_from_p2pkh`. `Recover`: `owner::withdraw`. `SetPause`: a signed `Approval`. `Create`, `Extend`: nothing | Differs: no creation transaction, no lifetime; pause is not a transaction |
| `prepare_params_update`, `read_owner_signed`, `validate_owner_signed`, `broadcast_owner`, `owner_status`, `observe_owner`, `owner_step_lapsed`, `run_owner_step` | `Engine::update` for params; the CLI sends owner withdrawals directly | Differs: only withdraw and sweep are ledger transactions |
| `prepare_close`, `wallet_closed` | Sweep (`Take::All`) + `closed` in the approval | Differs: a P2SH address never closes; `wallet_closed` answers `None` |
| `prepare_code_*`, `code_needed`, `redeemable` | None | Not needed: refuse (the defaults do) |

### `OwnerRuntime`, `OwnerProvider`

| Core method | In the model today | Gap |
| --- | --- | --- |
| `configuration`, `with_policy`, `with_params` | `Approval` (`messages.rs`) | Differs: fields below (section 3) |
| `envelope_hash`, `validate_signed`, `step` | `proof::digest` (domain ‖ 0 ‖ JSON), `Signed::verify` | Differs: Core's `OwnerStep` carries a ledger hash and an expiry |
| `wallet_address(network, owner, instance)` | `WalletProfile::for_owner(net, owner_root, agent, server, index)` | Differs: the address needs the agent and server keys and an index, which this signature does not carry |
| `code_hash`, `custody_encoding`, `tier_encoding`, `source_consent`, `fee_bounds` | Source hash in `policies/mod.rs`; fee in `fee.rs` | `code_hash` refuses; the rest by small adapters |
| `OwnerProvider::setup`, `activate`, `export`, `status` | `cli` `create_wallet`, `Engine::activate`, `save_profile`, `wallet_view` | Ready in substance |
| `fund` | `cli` `fund` (a payment from the owner's P2PKH key) | Ready |
| `wallet_step` (pause, resume, return, close without the server) | `cli` `withdraw` and close need only the node | Ready for return and close; pause and resume need the host by design |
| `deploy`, `edit_params`, `revise`, `verify`, `paired_export`, `native_wallet_asset` | None | `deploy` not needed; the others missing |

### `TestSupport`, Core rules and SDK registration

| Core item | In the model today | Gap |
| --- | --- | --- |
| `TestSupport { network, skips, fixtures }` | Unit tests per crate; `MemoryChain` in `chain.rs`; ledger tests behind `ALLOWIT_ZCASH_RPC` | Missing. `Fixtures.chain` must be a replay `Transport` answering JSON-RPC and the owner-step signing method; `MemoryChain` is close |
| Nine canonical rules, `evaluate`, `post_flight` (Core portable module) | `policy/src/rules.rs`, `state.rs` | Differs (section 3) |
| Error catalogue (stable codes with audience and help) | `rail/src/error.rs`, `policy/src/error.rs`, `HostError` codes | Differs: several codes have other names there (section 3) |
| SDK registration (one line in each registry file, two manifest lines) | None | Missing; also an npm package with the plugin object and its elements |

## 3. Semantics the model chose differently

- **Own policy crate (D1 = no dependency).** `crates/policy` keeps the nine rule names and meanings but not Core's
  types. Rules take a parameter key, not a typed value; parameters are `serde_json`, not `AllowitValue`. The state
  has five fields (`calls`, `day`, `spent_day`, `spent_total`, `volume_day`) where Core keeps seven keys, including
  the unpriced flags. Missing from the model: args and parameter bounds, overflow and invalid-state checks, policy
  state writes (`set_state`), the panic guard, `Unpriced`. Core's numeric rule errors (101 to 116) map to the
  model's named codes one to one, except `Unpriced`, `InvalidState`, `Overflow`, `Unsupported` and `Panicked`. The
  model adds `Held`, `Denied`, `AssertionFailed` and `Evidence`, which Core places in the server's evidence layer.
- **Server functions.** The model's `decision(ctx, question, subject)` reads the thresholds from the owner's params
  `deny_below` and `allow_above`. Core's `decision` takes a request that carries its own id, question and both
  thresholds, `new_decision_context` takes optional contents, and Core adds `internet_search` and
  `request_screening`. The shipped sources (`invoices.rs`, `reports.rs`) would be rewritten in Core's admitted
  source subset and pass its source gate; their approved hashes then change.
- **Request proof.** The model signs a JSON payload (request id, wallet, op, recipient, amount, expiry, args) under
  `allowit-zcash-request-v1` with a DER ECDSA signature. Core frames a proof as a bearer header over a digest of
  its domain, the issue time, the path and the body, with a fixed signature size and a 120-second clock window. The
  rail would sign 64-byte compact signatures and move the request fields into the body.
- **Approval packet.** The owner signs network, wallet, server key, policy id, source hash, params, a consecutive
  version, `paused` and `closed`. Core's configuration also names a policy instance, module digest, binding hash,
  asset metadata and a fee ceiling, and it has one `owner` identity where the model has two keys: the owner's root
  key (approvals, answers) and the derived owner key of the wallet (the owner branch).
- **Binding by `OP_RETURN`.** A payment carries `"AZC1" ‖ SHA-256(request id)` in a data output, since the wallet is
  transparent and has no memo. Core's request id is 32 bytes; the rail can use that hash directly as the id.
- **Lapse.** Proven either by the tip passing the expiry height plus a 2-block margin with the transaction absent,
  or by one of its inputs spent on chain by another transaction (a mempool spend proves nothing). Only a proven
  lapse frees the request id for new bytes.
- **One payment in flight per wallet** (`payment_in_flight`), as on Solana's Native wallet. Core and the SDK allow
  more; the rail would refuse a second preparation itself.
- **Credits.** One credit per evaluation, per owner, kept in the host (`EngineConfig`). In the organization credits
  belong to the server, not to a rail; the model's meter would go.
- **Pause, resume, update, close are signed messages.** Only the owner's withdraw and sweep are transactions. The
  ledger-level stop is the sweep; a server-side pause does not bind a colluding server.
- **Error code names.** Model to catalogue: `no_credits` to `credits_exhausted`, `bad_request_proof` to
  `request_proof_refused`, `chain_unavailable` to `network_unavailable`, `held_for_owner` to the owner-review
  codes, `evidence_unavailable` to `decision_unavailable`. `preparation_mismatch`, `payment_in_flight` and
  `source_unavailable` have no entry there.

## 4. Native wallet on each rail

| | Stellar | Solana | Zcash (this model) |
| --- | --- | --- | --- |
| Holds the funds | A classic account: owner weight 3, agent 1, server 1, thresholds that let agent and server pay and only the owner change signers | The owner's token account; its delegate is a 2-of-2 SPL multisig of agent and server, bounded by an allowance | A P2SH script: 2-of-2 of agent and server, or the owner alone |
| Created by | One setup transaction | One owner transaction | No transaction: the address is derived from the keys |
| Ledger bound | Balance | Allowance and balance | Balance |
| Network fee | Paid by the wallet | Paid by the facilitator or the server | Paid by the wallet (ZIP 317), counted in the limits |
| Owner stop | Signer change | Revoke | Sweep through the owner branch |
| Profile | `allowit-native-v1` (plus three contract profiles) | `allowit-native-v1` (plus vault profiles) | One profile, Native only |

## 5. What Core or the SDK would need for Zcash

1. **Key size.** `RailPlugin::signer_identity`, `Formats::account_key` and the SDK's `runtime::signer_identity`
   take 32-byte keys; the shared key test feeds the Ed25519 base point and expects an identity. A compressed
   secp256k1 key is 33 bytes. Either Core takes a byte slice and the test takes a fixture key, or the rail uses
   x-only keys (a different script and signature scheme; not recommended).
2. **Owner steps without a transaction.** Pause, resume, params update and close of a Zcash Native wallet are
   owner-signed messages to the server. Core's owner-step path assumes a ledger transaction with a send, a receipt
   and a lapse. Needed: a server-held step kind, or the rail declares those features skipped (Solana already skips
   `UpdateParams` for its Native wallet with the reason that the server keeps the params).
3. **Lapse before the time bound.** Core's `lapsed` requires the time bound to have passed. A mined conflicting
   spend is a final proof earlier. Core would accept it, or the rail would wait for the expiry (20 blocks).
4. **Native kind texts.** The Native kind's fixed owner-facing texts say it pays every x402 seller and costs no fee
   when a facilitator settles. On Zcash neither holds: no x402 scheme exists, and the wallet pays its fee. Needed:
   per-rail text for the kind, or rail-neutral wording.
5. **Wallet address inputs.** `OwnerRuntime::wallet_address(network, owner, instance)` cannot express an address
   derived from agent, server, owner wallet key and index. The instance could carry a hash, but the address still
   needs the other keys; a profile-based signature would fit better.
6. **Nothing else structural.** Native-only kind lists, no contract kinds, no deposit or redeem, no code, and ZEC as
   an 8-decimal native token are all expressible today through `profiles`, `tokens` and `TestSupport` skips.
   CAIP-2 ids are plain strings: `bip122:` and the first 32 hex digits of the genesis hash. The Regtest id is in
   `network.rs`; Testnet and Mainnet ids are not established (plan, section 13), and whether the CAIP registry
   prefers another namespace for Zcash is unconfirmed.

Skips the rail would declare, with reasons: `Swap` (no swap built; S5 and Z12 open), `Deposit` and `Redeem` (Zcash
has no vaults), `Deploy` and `CustomBuild` (Zcash runs no contracts), `ExplorerLinks` (Regtest has no explorer),
`Live` (no funded public-testnet key), `KeysFund` on Testnet (faucet unconfirmed), `EditParams`, `DraftDisplay`,
`PairedExport` and `Verify` (no generation backend or ledger read-back yet), and, until built, `PaidService`.
Served: `Transfer`, `OwnerSetup`, `Activate`, `Export`, `Fund`, `Recover`, `Limits`; `UpdateParams` only if item 2
is settled.

## 6. Steps of a future integration

Each step is small and leaves the model working. Decisions for the owner at that time are in the last column.

| # | Step | Owner decides |
| --- | --- | --- |
| 1 | Reverse D1: pin Core at one release, read-only, in this repository | Whether the model may depend on Core at all; which release |
| 2 | Raise the issues of section 5 with Core's maintainers, as questions, not code | Whether to approach the organization, and through which task |
| 3 | Adapter crate `allowit-zcash-plugin`: `RailPlugin`, `KeyProvider`, `ServerHooks`, `TestSupport` with skips and fixtures; replay `Transport` from `MemoryChain` | Rail id (`zcash`), profile id, curve name |
| 4 | Replace `crates/policy` with Core's `evaluate` and `post_flight`; port the two sources to the admitted subset | Whether the thresholds stay params or move into `decision` calls |
| 5 | `RuntimeProvider` over `payment.rs` and `chain.rs`: Core packets, packed per-input signatures, `lapsed`, `settle_receipt`, `expense` | Whether the early lapse stays (needs item 3 of section 5) |
| 6 | Request proof in Core's framing with compact signatures | — |
| 7 | `OwnerRuntime` and `OwnerProvider`: setup, activate, fund, `wallet_step` for return and close | How pause and update are carried (item 2) |
| 8 | Run the SDK's shared tests locally against a local copy of the SDK with the rail added, never pushed | — |
| 9 | Paid service: parse the seller's challenge into Core's `Challenge`, build the proof header | Keep the `OP_RETURN` binding or wait for shielded memos |
| 10 | Testnet and Mainnet networks: v7 transactions after NU8, genesis-derived ids | Whether Mainnet is ever in scope (today: no) |
| 11 | npm package with the plugin object and elements (`address`, `amount`, `receipt`, `owner-sign`, `wallet-sign-in`) | Owner signing without a browser wallet standard (D7) |
| 12 | Registration: a public rail repository, one line in each SDK registry file, two manifest lines, a task in the organization's register | Whether to publish the rail; who owns it; licence |

The last step cannot happen from this repository: the SDK's `main` builds from public sources only, and every
crate in its build must pin the same Core revision. A private rail cannot be registered there.

## 7. Risks

| Risk | Note |
| --- | --- |
| Core moves fast | Core is at `v0.23.0` and the SDK pins another Core revision; an adapter written today will need rework at each release |
| The 32-byte key assumption may be wider than found | Found in three places; others may exist in hosts and the web app |
| Owner steps as messages may be refused | If Core keeps owner steps transactional, Zcash loses pause and update, or must express them as transactions it does not have |
| Network upgrades | The model builds v5 under NU6 on Regtest; Testnet and Mainnet need v7 after NU8, and block time changed in NU7 (25 s against the model's 75 s), which changes every deadline in seconds |
| Transparent custody | Balances and amounts are public. The organization may not accept a rail whose wallet shows them; Custody Z is not built |
| Native kind meaning | On Zcash the ledger bounds nothing but the balance; agent and server together can spend all of it. Owner texts must say so |
| No x402 for Zcash | Sellers must accept a settled payment as proof; the paid-service reach is small |
| Policy source rewrite | Approved hashes change; owners re-approve every wallet |
| Separation rule | Steps 2 and 12 touch the organization. Under the current repository rules neither may happen without the owner's explicit decision |
