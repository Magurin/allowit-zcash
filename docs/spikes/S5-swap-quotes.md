# Spike S5: swap quotes from the 1Click API, read only

Run on 2026-12-17 from Windows 11 with `curl`. No funds, no API key, no account. Five calls in all: one token list,
three dry quotes and one status read. Sources: the OpenAPI file `https://1click.chaindefuser.com/docs/v0/openapi.yaml`
(`info.version` 0.1.10), the pages under `https://docs.near-intents.org/` (1Click quickstart, authentication, fee
config, fees, swap limits, withdrawals to exchanges) and the 1ClickSwap API Terms of Use (last updated 2026-10-07).

## What the API is

A REST service at `https://1click.chaindefuser.com`. The caller asks for a quote; a non-dry quote returns a fresh
deposit address on the origin chain; the caller sends the input there in a plain transfer; solvers fill the swap
through NEAR Intents and the output is withdrawn to the recipient on the destination chain. For ZEC the deposit is a
plain transparent payment. No testnet exists ("There is no testnet version of NEAR Intents").

| Endpoint | Use |
| --- | --- |
| `GET /v0/tokens` | Supported assets: `assetId`, `blockchain`, `symbol`, `decimals`, `price` (USD), `priceUpdatedAt` |
| `POST /v0/quote` | A quote; `dry: true` previews it with no deposit address |
| `GET /v0/status?depositAddress=…[&depositMemo=…]` | State of the swap behind a deposit address |
| `POST /v0/deposit/submit` | Optional: tells the service the deposit `txHash` to speed up detection |

Auth: optional. `X-API-Key` header (recommended) or `Authorization: Bearer <JWT>` (legacy), from the Partner
Dashboard. Without a key every quote pays an extra 25 bps platform fee; with a key 1Click takes 20 bps (1 bp on
stablecoin and same-asset routes). The unauthenticated rate limit is in the headers: `X-RateLimit-Limit-unauth: 1200`
per 60 s. Use of the API counts as acceptance of the Terms of Use (their preamble says so).

## Calls made

### 1. Tokens

```
curl https://1click.chaindefuser.com/v0/tokens        → 200, 235 tokens
```

```json
{"assetId":"nep141:zec.omft.near","decimals":8,"blockchain":"zec","symbol":"ZEC","price":672.6,
 "priceUpdatedAt":"2026-12-17T17:54:31.366Z","coingeckoId":"zcash"}
{"assetId":"nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near","decimals":6,"blockchain":"sol",
 "symbol":"USDC","price":0.999593,"contractAddress":"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"}
```

Native ZEC on Zcash is `nep141:zec.omft.near` with `blockchain: "zec"`. Wrapped ZEC also exists on Solana,
Starknet, Aptos and NEAR (`1cs_v1:…` ids); those are not the Zcash chain. USDC exists on near, eth, arb, base, sol
and others.

### 2. Dry quote, 0.01 ZEC → USDC on Solana

Placeholders only: the refund address is the mainnet P2PKH address of the all-zero key hash
(`t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs`, computed locally, no known key) and the recipient is Solana's incinerator.

```
curl -H "Content-Type: application/json" --data-binary @q1.json https://1click.chaindefuser.com/v0/quote
```

```json
{"dry":true,"swapType":"EXACT_INPUT","slippageTolerance":100,
 "originAsset":"nep141:zec.omft.near","depositType":"ORIGIN_CHAIN",
 "destinationAsset":"nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near",
 "amount":"1000000","refundTo":"t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs","refundType":"ORIGIN_CHAIN",
 "recipient":"1nc1nerator11111111111111111111111111111111","recipientType":"DESTINATION_CHAIN",
 "deadline":"2026-12-17T19:00:00Z"}
```

Response `201`:

```json
{"quote":{"amountIn":"1000000","amountInFormatted":"0.01","amountInUsd":"6.726000000000","minAmountIn":"1000000",
  "amountOut":"6704735","amountOutFormatted":"6.704735","amountOutUsd":"6.702006172855","minAmountOut":"6637687",
  "timeEstimate":454,"refundFee":"32000","withdrawFee":"10047"},
 "quoteRequest":{ …the request echoed, plus defaults "depositMode":"SIMPLE","confidentiality":"public",
  "quoteWaitingTimeMs":0,"insured":false,"appFees":[] },
 "signature":"ed25519:39SWdj4gLAU8cjgMorhnZKMfGxNMwf1UuvQV1mhefJ6hQYZuUhvDnh1bDu7NF2JTAPNpjBoQqaLaKyMHcWkYGyB3",
 "timestamp":"2026-12-17T17:55:48.077Z","correlationId":"5f9f1b15-dcf4-4ef6-8920-0b67422c63ed"}
```

Read from it: `minAmountOut` = `amountOut` × (1 − 1 %), rounded down. The output after all fees was 0.32 % below
the input at the API's own prices (25 bps unauthenticated fee plus the 0.01 USDC `withdrawFee`). A refund would cost
`refundFee` 32,000 zatoshi, 3.2 % of this small swap. As documented, a dry response has no `depositAddress`,
`deadline` or `timeWhenInactive`. `timeEstimate` is 454 s after the deposit is confirmed.

### 3. Dry quote with a refund address of the wrong chain → refused

Same request with `refundTo` set to the Solana incinerator: `400 {"message":"refundTo is not valid", …}`. The
service checks that the refund address belongs to the origin chain.

### 4. Dry quote with a P2SH refund address → accepted

Same request with `refundTo` = `t3JZcvsuaXE6ygokL4XUiZSTrQBUoPYFnXJ` (mainnet P2SH of the all-zero script hash):
`201`, a quote like call 2 (`minAmountOut` 6635959). A wallet's own P2SH address is accepted as the refund address
at quote time. Whether a refund is actually delivered to a P2SH address is **unverified**.

### 5. Status of an unknown deposit address

```
curl "https://1click.chaindefuser.com/v0/status?depositAddress=t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs"
→ 404 {"message":"Deposit address t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs not found","error":"Not Found","statusCode":404,…}
```

Status needs no key.

## Fields that matter

Request (all required except where noted): `dry`, `swapType` (`EXACT_INPUT`, `EXACT_OUTPUT`, `FLEX_INPUT`,
`ANY_INPUT` for partners), `slippageTolerance` (bps), `originAsset`, `destinationAsset`, `amount` (integer string,
base units), `depositType` (`ORIGIN_CHAIN`, `INTENTS`, `CONFIDENTIAL_INTENTS`), `refundTo`, `refundType`,
`recipient`, `recipientType`, `deadline` (ISO time: "when the user refund begins if the swap isn't completed by
then"; must leave time for the deposit to be mined). Optional and to be fixed by the host: `depositMode`
(`SIMPLE`; `MEMO` chains need a memo), `appFees`, `referral`, `confidentiality` (`public` default),
`customRecipientMsg` (experimental, "funds will be lost" if misused), `insured` (+2 bps), `quoteWaitingTimeMs`.

Response `quote`: `depositAddress`, `depositMemo`, `amountIn`, `minAmountIn`, `amountOut`, `minAmountOut`
("minimum output amount after slippage is applied"), `deadline` ("time when the deposit address becomes inactive
and funds may be lost"), `timeWhenInactive` (address "becomes cold", processing slower), `timeEstimate`,
`refundFee`, `withdrawFee` (already inside `amountOut`). Envelope: `quoteRequest` (echo), `signature` (ed25519;
"must be saved … in order to resolve any disputes"), `timestamp`, `correlationId`.

Status: `KNOWN_DEPOSIT_TX`, `PENDING_DEPOSIT`, `INCOMPLETE_DEPOSIT` (below the required amount), `PROCESSING`,
`SUCCESS` (delivered), `REFUNDED` (returned to `refundTo`), `FAILED`. `swapDetails` carries `amountIn`,
`amountOut`, `slippage`, `depositedAmount`, `refundedAmount`, `refundReason` (e.g. `PARTIAL_DEPOSIT`),
`originChainTxHashes`, `destinationChainTxHashes`, `intentHashes`, `nearTxHashes`.

## Guarantees and unknowns

| Point | What the sources say | Standing |
| --- | --- | --- |
| `minAmountOut` enforced | Spec: for `FLEX_INPUT` input is converted "as long as `minAmountOut` is met". Terms 12.6: the quote is "indicative only and non-binding", not locked "except as a reference point for any applicable slippage tolerance" | Documented intent, **not a contractual guarantee**. Enforced by 1Click and solvers off the Zcash ledger. Not seen in a funded swap |
| Fill better than quote | Terms 6.7: part of a better fill may be kept as "Capture Share"; worse fills within tolerance fall on the user | Expect fills near `minAmountOut`, not `amountOut` |
| Short deposit | `EXACT_INPUT`: less than `amountIn` is refunded by the deadline; excess is refunded after the swap | Documented |
| Past the deadline | Response `deadline`: the address becomes inactive "and funds may be lost". Request `deadline`: refund begins if not completed | **A deposit mined late may be lost.** The Zcash expiry must end well before it |
| Refund destination | `refundTo` on the origin chain (`ORIGIN_CHAIN`); validated against the chain (call 3); P2SH accepted (call 4) | Delivery to P2SH and refund timing **unverified** |
| Refund obligation | Terms 12.4: "no obligation to reverse, retry, refund, or recover any Transaction that fails"; recovery of user errors under USD 300 is not considered | `REFUNDED` is the service's practice, not a promise |
| Fees | 25 bps without key; withdraw fee inside `amountOut`; `refundFee` charged on refund; fees non-refundable (Terms 6.4) | Read from quotes |
| Deposit address | Fresh per non-dry quote. The bridge treats Zcash deposit addresses as single-use (withdrawals page) | A deposit address must never be paid twice |
| Quote signature | ed25519 over the quote; the verification key and the signed bytes are not documented | **Unknown**: cannot be checked by us today |
| ZEC confirmations, extra outputs | Not documented: how many confirmations the bridge waits for; whether a deposit transaction with an extra `OP_RETURN` output is accepted | **Unknown** |
| Minimum amount | Zcash has no USD minimum in the swap-limit table; a bridge may still answer "Amount is too low for bridge" | Documented |
| Testnet | None | Z12 cannot settle a real swap under this repository's no-mainnet rule |

## Design: `swap` in the model

The agent's request (signed as today, operation `swap`): `asset_in` = ZEC, `amount` (zatoshi), `asset_out`
(a 1Click `assetId`), `min_out` (base units of `asset_out`), `recipient` (address on the output chain), request id,
expiry. The agent never supplies a deposit address, a refund address or a quote.

1. **Quote by the host.** A new server function `swap_quote` (the white paper's `price`, specialised) calls
   `POST /v0/quote` itself, at a base URL fixed in the host configuration, with fixed fields: `dry: false`,
   `EXACT_INPUT`, `depositType` and `refundType` `ORIGIN_CHAIN`, `refundTo` = **the wallet's own P2SH address**
   (or the owner's address if the owner prefers; never an agent value), `recipientType` `DESTINATION_CHAIN`,
   `depositMode` `SIMPLE`, `confidentiality` `public`, no `appFees`, no `customRecipientMsg`, `slippageTolerance`
   from the owner's parameters, `deadline` = now + the owner's window (at least one hour). The result enters the
   trace.
2. **Checks on the quote** before the policy runs: the echoed `quoteRequest` equals what the host sent; `amountIn`
   = `amount`; no `depositMemo`; `depositAddress` parses as a transparent address of the wallet's network; the
   response `deadline` leaves room for the Zcash leg (step 5); `refundFee` and `withdrawFee` are below owner caps.
3. **Policy.** Facts given to the source: `asset_out`, `recipient`, `amount` plus fee (counted against the zatoshi
   limits as a transfer is), `quote.min_amount_out`, the agent's `min_out`, and an independent price from `price`
   (a fixture or a second source, not `/v0/tokens`: judging the venue by its own price is circular). Rules: the
   operation and `asset_out` are allowed; the recipient is on the owner's list for that chain; `minAmountOut` ≥
   `min_out` and ≥ the owner's floor `amount × price × (1 − max_slippage)`; usual payment and daily limits.
4. **Binding the venue.** A destination allow-list cannot cover the deposit address: it is fresh per quote. The
   venue is bound by **quote provenance**: the host fetched the quote over TLS from its configured URL, journals
   the whole response (with `signature` and `correlationId`) under the request id before preparing, and the
   prepared transaction pays exactly `amountIn` to exactly that `depositAddress`, with change to the wallet. The
   allow-list applies to the output side (`asset_out`, recipient chain and address).
5. **Expiry versus deadline.** Expiry height = tip + N, with N chosen so that the last block that can mine the
   deposit, plus the bridge's confirmations and a margin, falls before the quote `deadline`:
   `N × block_time + confirmations × block_time + margin < deadline − now`. With the host's 20 blocks and a
   one-hour deadline this holds even at 75 s blocks. A lapse (as today: past expiry plus margin, or an input spent
   elsewhere) means nothing was sent; a retry needs **a new quote** and a new address, never the old one.
6. **Send and report.** Agent check and co-signing as for a transfer (the agent checks the output against the quote
   the host shows it). After the send the host calls `POST /v0/deposit/submit` with the txid (optional, speeds up).
7. **Reconciliation** in two layers. Zcash leg as today (settled or lapsed). Swap layer by
   `GET /v0/status?depositAddress=…` after the deposit settles:

| Status | Model state |
| --- | --- |
| `PENDING_DEPOSIT`, `KNOWN_DEPOSIT_TX`, `PROCESSING` | in flight; past `deadline` + margin → held for the owner |
| `SUCCESS` with `swapDetails.amountOut` ≥ `minAmountOut` | **settled**; receipt names `destinationChainTxHashes` |
| `SUCCESS` with `amountOut` < `minAmountOut` | settled with a breach flag, wallet paused for the owner |
| `REFUNDED` | **refunded** once a Zcash output of `refundedAmount` to `refundTo` is seen on the ledger |
| `INCOMPLETE_DEPOSIT`, `FAILED` | **stuck**; held for the owner, never retried automatically |

   `post_flight` counts `amount` plus fee as spent when the deposit settles. A refund is not credited back to the
   limits automatically (conservative); the returned ZEC simply raises the balance. One swap in flight per wallet,
   as for payments. The output on the other chain is taken from 1Click's status; reading it from that chain's own
   node is a later option.

## Risks at decision level

- **Trust moves off the ledger.** After the deposit, the minimum, the delivery and the refund depend on 1Click,
  its solvers and the bridge, which disclaim all of them (Terms 12.4–12.6, 14.2). The owner's bound is the per-swap
  and daily limits; the policy should cap swaps lower than transfers.
- **No testnet.** Z12 can be built and tested only against a mock of the 1Click API on Regtest. A real swap needs
  mainnet ZEC, which this repository forbids. The owner decides whether a one-off mainnet check is ever allowed.
- **Late deposit loss.** A deposit mined after the deadline "may be lost". Expiry must be short and the deadline
  long; the bridge's confirmation count is unknown.
- **Refund to P2SH unproven**, and refunds have a fee and no obligation behind them.
- **Terms.** Using the API accepts them. They forbid offering the API "as a standalone service, proxy, wrapper, or
  gateway" (4.1(a)) and require end-user flow-down terms (4.2). Harmless for a private model; to be read again
  before anything beyond it. A key needs a Partner Dashboard account (the owner's step); without one, +25 bps.
- **Quote signature not verifiable** (key undocumented), so provenance rests on TLS and our own journal.
- **Privacy.** The Zcash leg is transparent and the quote links the wallet's address to the recipient at 1Click.

## Not verified

Delivery and timing of a refund to a P2SH address; enforcement of `minAmountOut` in a funded swap; the bridge's ZEC
confirmation count; acceptance of a deposit with an extra `OP_RETURN` output (so the `AZC1` binding is left off
swap deposits until shown); shielded deposits (not needed: the wallet is transparent); the quote signature's key;
behaviour of `/v0/status` and `/v0/deposit/submit` on a real address.
