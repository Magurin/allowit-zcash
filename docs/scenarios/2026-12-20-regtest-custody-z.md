# Scenario run, Custody Z

- host server key `0225f7c338bc38e8f5bc5758e88d0bb369a55af8945b845581fd914c2f2ff4bdf4`
- network `bip122:029f11d80ef9765602235e1bc9727e3e` (Zebra Regtest), tip 1200
- owner `03f8dac5fb59eabf1cf5913e5dbdaf8b4d4119312dab4fede7b4332c4e132c8b85`, agent `02530ee60d1a654b51b21589a8a7dff00e558367a7746e416c5c328f66f52a2e86`
- seller pays to `tmDoRYyj3zGpNsM5aPnpVcvHp2tLKaGhoeP`; vendor `tmLwJC7mu7ijqTSeXHcs5cJMYLfQ779Rk8V`
- swap venue `http://127.0.0.1:8404` (mock of the 1Click API)
- policy `invoices` source hash `2aa8a0b5c5ce7266d062708faec33aec3c27e38348d8ece1d1841c28de52bebd`
- policy `reports` source hash `5e5593d74ea0d0738290b4cfbd6e67313768d7302113e6c8dd29c12ad8b9b2dc`
- policy `swaps` source hash `9fd0a18fab3d57dc965f914509b3460937444471ae6840fdd5bfa9423936efa2`
- reports wallet `uregtest17v2u4k4ah7sxjkxu5862554y2vn0ngf4tdermxrd8xynjq2ctylg0hty8d68ns89ucxgqcwctxwc97m3pskl9p5reae0rkea55kgtarr` (Custody Z, birthday 1200; the agent's share in the run's key store as `uregtest17v2u4k4ah7sxjkxu5862554y2vn0ngf4tdermxrd8xynjq2ctylg0hty8d68ns89ucxgqcwctxwc97m3pskl9p5reae0rkea55kgtarr.share`)
  - funded with 0.03 ZEC: faucet → `2439ee0ea69ff6386a547aa529e7e08e8fda4a300a41d8264ede0904419718f3` (a fresh transparent key) → shielded in `e2a99862acc0ddfe3619d05939b69f851340ba0d914bde7d3dc1d6ad3bc4c104`, fee 15000 zat
- invoices wallet `uregtest1e09qd0s2qeta042upk60e3d0hyttksukkq8pneld9rkjr3x5geryj5vxvmwdf4ld9fwtgsd6nt548f49ncf50zy0ytp34ck28ychgh2d` (Custody Z, birthday 1202; the agent's share in the run's key store as `uregtest1e09qd0s2qeta042upk60e3d0hyttksukkq8pneld9rkjr3x5geryj5vxvmwdf4ld9fwtgsd6nt548f49ncf50zy0ytp34ck28ychgh2d.share`)
  - funded with 0.1 ZEC: faucet → `2bd8010c067ce27b4b0dc5f0ce446c3a03d41f2bd858884173594d176b4aa470` (a fresh transparent key) → shielded in `ad897b60fb62e693d768784a9458f7343868fb56304efffc54032d803ec88acc`, fee 15000 zat
  - ✅ the host serves the wallet as Custody Z: the owner's view shows the balance from the note scanner and no viewing key
  - ✅ anyone else reads the public view without the balance or the note count (the chain hides them); the agent's proof shows the balance

## 1. Paid report (HTTP 402) from a shielded wallet

- agent calls `http://127.0.0.1:8402/reports/vault-risk-q4` with --max-price 0.002 ZEC
- 402 challenge `6644114edd133926e1e654c18031b6fd`: 0.001 ZEC to `tmDoRYyj3zGpNsM5aPnpVcvHp2tLKaGhoeP`, binding `op_return:AZC1||sha256(request_id)`
  - ✅ the policy allowed the payment and both parties signed
- payment txid `03e8c821dbad23cce9dc3806beaad6a34022f4cf8a3b984ffa4cd1bc102ad637`
  - ✅ the seller delivered the report
  - ✅ the seller's signature over the delivery verifies
- settled at height 1205 with fee 25000 zat; trace: marketplace_search(3 offers) → decision(report_answers_question about vault-risk-q4: 9200 → allowed)
  - ✅ the host records the payment as settled
- a read of `/requests/6644114edd133926e1e654c18031b6fd` without the agent's proof: {"request_id":"6644114edd133926e1e654c18031b6fd","status":"settled","txid":"03e8c821dbad23cce9dc3806beaad6a34022f4cf8a3b984ffa4cd1bc102ad637"}
  - ✅ whoever knows the challenge id (the seller) reads the status and the txid only: no wallet, trace, limits, change or fee
- on the chain: 0 transparent inputs, outputs 100000 zat to `76a9142cd61b36a1ad00f0ec983c6a5f6ffb91fa2eaad588ac`, 0 zat to `6a24415a43310f3232fd5ba9b8c9eb8611dde7baa4766e6cef4c4772603ac3e5275443042016`, 2 Orchard actions
  - ✅ the transaction carries the AZC1 binding of the challenge
  - ✅ public: the payment to the seller and the binding; no transparent input and no transparent change, so the paying wallet stays private

**PASS**

## 2. Transfer to an approved vendor

- agent pays 0.01 ZEC to the approved vendor `tmLwJC7mu7ijqTSeXHcs5cJMYLfQ779Rk8V` (request `84a6f8a0884c480da9260aa9c8a921fb`)
  - ✅ allowed, signed by agent and server, sent
- txid `81753569e70a5542d4e7dc332ac994d31f1299aebe2b6fab3cbfec87a28acb93`, status "settled"
  - ✅ settled
  - ✅ the vendor holds exactly 0.01 ZEC

**PASS**

## 3. Denied requests

- agent pays 0.01 ZEC to `tmSZWqWoiV5yHUSpzP8kb2Zf1m8Ms9fFm3Z`, not on the owner's list
- denied: `destination_not_allowed` — destination tmSZWqWoiV5yHUSpzP8kb2Zf1m8Ms9fFm3Z is not allowed
  - ✅ a destination outside the list is denied
- agent pays 0.03 ZEC to the vendor, above the 0.02 ZEC payment limit
- denied: `payment_limit_exceeded` — amount 3000000 exceeds the payment limit 2000000
  - ✅ a payment above the limit is denied
- agent calls `http://127.0.0.1:8402/reports/market-brief`: the brief does not answer the owner's question (and carries an injection line)
- denied: `decision_denied` — decision report_answers_question denied with score 1500
  - ✅ the decision below deny_below denies
- agent calls the issuer audit with --max-price 0.001 ZEC (price 0.0025)
  - ✅ the agent refuses a price above its own maximum before asking the host
- owner credits 998 → 995
  - ✅ every evaluation is metered, denied ones too
  - ✅ nothing reached the stranger

**PASS**

## 8. Stop while a payment is in flight, then close: the sweep's nullifier proves the lapse

- a payment is signed and in flight: `2b7cd451801f2042e281e2334a7fc2b3357b3733321d5683bb3d7ede82959c19` (the host retains it; its sends are dropped)
- owner pauses: the host co-signs nothing more, but signed bytes cannot be recalled
- owner sweeps the wallet alone (`Take::All`) to `tmAoDETK61fS3BPjeQgripmPMgdnX6U9q6k`: the whole Orchard key derived from the root key, a scan with the viewing key, every spend signed by the owner; neither share takes part
- sweep `9b2af095e97653797b65bc5ef6712d81e1dde7d29b047de4fbd02a7f9c1406da` mined at height 1207: 0.0896 ZEC, fee 15000
- with one confirmation of the sweep the payment is "submitted"
  - ✅ a conflicting spend one block deep does not lapse the payment yet
- mine to 2 confirmations of the sweep (tip 1208)
- in-flight payment: "lapsed" — a note was spent by transaction 9b2af095e97653797b65bc5ef6712d81e1dde7d29b047de4fbd02a7f9c1406da at height 1207; these bytes cannot settle
  - ✅ the conflicting spend proves the lapse
  - ✅ the lapse names the sweep: the scanner maps the retained payment's nullifier to the sweep's txid
  - ✅ the record keeps the retained payment's txid
  - ✅ the retained payment never reaches the chain
- the host's balance of the wallet: 0 zat
  - ✅ the wallet is empty
- owner closes the wallet
  - ✅ closed
- refused: `wallet_closed`
  - ✅ a closed wallet takes no request
  - ✅ closing is final

**PASS**

## 9. Paid report to a shielded seller (Z9)

- the seller's catalog offers its shielded address `uregtest1q3hmrysr2cgzclxr3wwu05hp87hz3eugndykkh9z6hhwvdfads56u2fedd73ga8krc6n9xnczgd8kg73nrecmsmrkhh4f3juzs5lxrrv` beside `tmDoRYyj3zGpNsM5aPnpVcvHp2tLKaGhoeP`
- owner adds the shielded address to `evidence_sellers`, written in upper case (the same address in Bech32m)
- approved list: ["tmDoRYyj3zGpNsM5aPnpVcvHp2tLKaGhoeP","uregtest1q3hmrysr2cgzclxr3wwu05hp87hz3eugndykkh9z6hhwvdfads56u2fedd73ga8krc6n9xnczgd8kg73nrecmsmrkhh4f3juzs5lxrrv"]
  - ✅ the owner's CLI approved the canonical form of the unified address
- agent calls `http://127.0.0.1:8402/reports/vault-risk-q4` from the shielded wallet with --max-price 0.002 ZEC
- 402 challenge `8d38c934fd9e751f9ec9c7c859240e13`: 0.001 ZEC; pays `uregtest1q3hmrysr2cgzclxr3wwu05hp87hz3eugndykkh9z6hhwvdfads56u2fedd73ga8krc6n9xnczgd8kg73nrecmsmrkhh4f3juzs5lxrrv` (shielded: true), binding `memo:0xFF||AZC1||sha256(request_id)`
  - ✅ a Custody Z wallet pays the shielded address the seller offers
  - ✅ the policy allowed the payment (destination, offer, price, decision) and both parties signed
- payment txid `88a922c979163246b5cb6127b8e05eb07f82f8f6bc91d5d422447b466b8ef6a0`
  - ✅ the seller found its payment by decrypting the transaction's Orchard outputs and delivered the report
  - ✅ the seller's signature over the delivery verifies
- settled at height 1209 with fee 10000 zat; trace: marketplace_search(3 offers) → decision(report_answers_question about vault-risk-q4: 9200 → allowed)
  - ✅ the host records the payment as settled
  - ✅ the policy saw the canonical shielded destination and the Z→Z fee of 10,000 zat
- the same payment presented again for its challenge: 409 `already_redeemed`
  - ✅ the challenge delivers once
- the same payment presented for a new challenge `f30e5a7e6bd560d862763cd9d9d8f75a`: 409 `already_redeemed` — transaction already paid for challenge 8d38c934fd9e751f9ec9c7c859240e13
  - ✅ one transaction redeems one challenge
- on the chain (`getrawtransaction 88a922c979163246b5cb6127b8e05eb07f82f8f6bc91d5d422447b466b8ef6a0 1`): 0 transparent inputs, 0 transparent outputs, 2 Orchard actions, value balance 10000 zat
  - ✅ no transparent input or output: the seller, the amount and the binding are not public
  - ✅ two Orchard actions (the payment and the change); only the fee leaves the pool
  - ✅ whoever knows the challenge id reads the status and the txid only

**PASS**

## Result

All scenarios passed. Final tip 1209.
