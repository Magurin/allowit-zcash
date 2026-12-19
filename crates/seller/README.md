# azc-seller

Test seller for the Allowit Zcash model (package `allowit-zcash-seller`, binary `azc-seller`). It sells three
fixed reports for ZEC on a local Zcash regtest network through an HTTP 402 flow. The buyer pays first with an
ordinary transparent payment to the seller's one stable address, and binds the payment to the challenge with a
data output. The seller then reads the transaction from the node by id and delivers the report once per challenge.
With `--shielded` it also takes a shielded payment: one Orchard output to its unified address whose encrypted memo
carries the binding (see [Shielded payment](#shielded-payment)). Test keys only: the state file holds secret keys in
plain hex.

## Run

```
cargo run -p allowit-zcash-seller -- --listen 127.0.0.1:8402 --rpc http://127.0.0.1:18232
```

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--listen` | `AZC_SELLER_LISTEN` | `127.0.0.1:8402` | Listen address |
| `--rpc` | `AZC_SELLER_RPC` | `http://127.0.0.1:18232` | Zebra JSON-RPC URL (no auth) |
| `--data-dir` | `AZC_SELLER_DATA_DIR` | `localnet/data/seller` | Directory of `seller-state.json` |
| `--min-confirmations` | `AZC_SELLER_MIN_CONFIRMATIONS` | `0` | 0 accepts a mempool transaction |
| `--network` | `AZC_SELLER_NETWORK` | `regtest` | `regtest` or `testnet` (both use Testnet address encodings) |
| `--public-url` | `AZC_SELLER_PUBLIC_URL` | `http://<listen>` | Base of the report URLs in the catalog |
| `--shielded` | `AZC_SELLER_SHIELDED` | off | Also take shielded payments to an Orchard address (regtest only) |

The node does not need to be up at start. Log level comes from `RUST_LOG` (default `info`).

## Keys

Two long-lived secp256k1 keys are created on first start and kept in the state file:

- the **payment key**: its P2PKH address (`tm…`) is the seller's one `pay_to` for every challenge, so an owner can
  allow-list it;
- the **signing key**: it signs deliveries and controls no funds;
- with `--shielded`, the **Orchard key** (`orchard_secret_hex`, a 32-byte spending key, created on the first start
  with the flag): its Orchard-only unified address (`uregtest1…`) is the seller's one `pay_to_shielded`, and its
  incoming viewing key reads the payments to it.

## Endpoints

- `GET /health`: `{"ok":true}`.
- `GET /catalog`: `[{"id","title","description","price_zat","seller","pay_to","pay_to_shielded","url"}]`. `pay_to`
  is the stable payment address, `pay_to_shielded` (with `--shielded` only) the stable shielded one. `url` is the
  absolute URL of `/reports/{id}`.
- `GET /seller-key`: `{"seller","public_key","algorithm","pay_to","pay_to_shielded"}`. `public_key` is the compressed
  signing key (hex).
- `GET /reports/{id}`: without `X-Payment`, 402 and a new challenge. With `X-Payment`, the delivery.

### 402 body

```json
{
  "x402Version": 1,
  "scheme": "zcash-transparent-settled",
  "network": "zcash:regtest",
  "challenge_id": "<16 random bytes, hex>",
  "pay_to": "tm... (stable seller address)",
  "amount_zat": 100000,
  "expires_at": 1797527823,
  "zip321": "zcash:tm...?amount=0.001&label=Risk%20report%20on%20vault%20X%2C%20Q4",
  "nonce": "<32 random bytes, hex>",
  "request_id": "<same as challenge_id>",
  "binding": "op_return:AZC1||sha256(request_id)",
  "pay_to_shielded": "uregtest1... (with --shielded only)",
  "binding_shielded": "memo:0xFF||AZC1||sha256(request_id)"
}
```

`expires_at` is now + 600 s. The ZIP 321 URI names the transparent address and has no memo: a transparent recipient
cannot take one.

### Binding

The paying transaction must carry one output with value 0 and the script

```
6a 24 41 5a 43 31 <SHA-256 of request_id>
OP_RETURN, push 36 bytes, "AZC1", 32-byte digest
```

where the digest is over the UTF-8 bytes of `request_id` exactly as it appears in the 402 body (32 lowercase hex
characters). In hex: `6a24415a4331` followed by the digest. Zebra shows it in the verbose `vout` as
`scriptPubKey.type = "nulldata"` with `scriptPubKey.hex` as above.

### Payment and delivery

Request header: `X-Payment: {"challenge_id":"<hex>","txid":"<hex>"}`.

The seller checks, in order:

| Check | Answer |
| --- | --- |
| Report exists | 404 `unknown_report` |
| Header is the JSON above, ids are hex of the right length | 400 `malformed_payment` |
| Challenge exists | 404 `unknown_challenge` |
| Challenge is for this report | 400 `wrong_report` |
| Challenge not redeemed, and the txid has not redeemed any challenge | 409 `already_redeemed` |
| now <= `expires_at` + 3600 | 410 `expired` |
| `getrawtransaction [txid, 1]` knows the transaction, and it has an output to `pay_to` (or, with `--shielded`, an Orchard output the seller decrypts) | 402 `payment_not_found` |
| It has the binding output for this challenge (shielded: an output to the seller with the binding memo) | 402 `payment_not_bound` |
| Outputs to `pay_to` (shielded: the bound Orchard outputs to the seller) sum to at least the price | 402 `underpaid` |
| Confirmations >= `--min-confirmations` | 402 `unconfirmed` |
| Node reachable and its answer readable | 502 `node_error` |

Error bodies are `{"error": code, "message": text}`. One transaction pays for one challenge.

An output pays `pay_to` when its `scriptPubKey.hex` equals the P2PKH script of `pay_to`. If the node gives no
script hex, the address list must be exactly `[pay_to]`. The binding is matched on `scriptPubKey.hex` only. Amounts
come from `valueZat`, or from `value` (ZEC) when `valueZat` is missing. The challenge is marked redeemed and saved
before the answer is sent.

### Shielded payment

With `--shielded`, a transaction with no transparent output to `pay_to` is read as a shielded payment. The seller
takes its raw bytes from the same verbose answer (`hex`; none is 502 `node_error`), checks that they are the named
txid (502 `node_error` otherwise), parses the v5 transaction and trial-decrypts every Orchard output with its
incoming viewing key (`allowit_zcash_shielded::scan::decrypt_tx`). The outputs to the seller whose 512-byte memo is

```
ff 41 5a 43 31 <SHA-256 of request_id> 00 … 00
ZIP 302 arbitrary data, "AZC1", 32-byte digest, zero padding
```

count towards the price. None to the seller is `payment_not_found`, none with the memo `payment_not_bound`. Nothing of
such a payment is on the chain in the clear: no transparent output, no recipient, no amount. A transparent payment
still works at a shielded seller.

200 body:

```json
{
  "report_id": "vault-risk-q4",
  "title": "Risk report on vault X, Q4",
  "body": "...",
  "challenge_id": "<hex>",
  "txid": "<hex>",
  "delivered_at": 1797527300,
  "signature": "<64-byte compact ECDSA signature, hex>"
}
```

`signature` is an ECDSA secp256k1 signature (compact r||s, low-S) by the signing key over SHA-256 of the canonical
JSON `{"body":…,"challenge_id":…,"nonce":…,"report_id":…,"txid":…}`: keys sorted, no whitespace, serde_json string
escaping. `nonce` is the one from the 402 body. `allowit_zcash_seller::verify_delivery` does the check.

## State

One JSON file, `<data-dir>/seller-state.json`, written as a temporary file and renamed: the signing key, the
payment key, and every challenge with its redemption (txid, amount, time). The default directory is under
`localnet/data/`, which git ignores.

## Tests

`cargo test -p allowit-zcash-seller` runs offline with a fake node: address vector, the binding script, parsing of
a synthetic fixture and of a verbatim Zebra 8.0.1 regtest transaction that carries an AZC1 binding, and the full
flow through the router.
