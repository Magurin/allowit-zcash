# Scenario run, Custody Z

- host server key `022b310c2b31dc9081fe6849f5350971624663a7337d8be27282693b3709a28404`
- network `bip122:029f11d80ef9765602235e1bc9727e3e` (Zebra Regtest), tip 1094
- owner `03074de9460cf0ff848b6f9fa8245868c6cc5e80aa74f3807e7d851fd1ef154300`, agent `032b1bc8cd06b9e295c7408cae10fb85765410af9b9d4c8f37cb33815a2d4c16b8`
- seller pays to `tmKvaQ7szyDE6V7wHKD1moP7ZX5JnxvZzzg`; vendor `tmG1YmLFunxwrB3ZHbiK66EWF3UM3MhdQrH`
- swap venue `http://127.0.0.1:8404` (mock of the 1Click API)
- policy `invoices` source hash `2aa8a0b5c5ce7266d062708faec33aec3c27e38348d8ece1d1841c28de52bebd`
- policy `reports` source hash `5e5593d74ea0d0738290b4cfbd6e67313768d7302113e6c8dd29c12ad8b9b2dc`
- policy `swaps` source hash `9fd0a18fab3d57dc965f914509b3460937444471ae6840fdd5bfa9423936efa2`
- reports wallet `uregtest17pakfcdk84apukf5grws3u9rqau43ufrnk3vpfxz5uw7nxzx27g9dage2uxceyn829m0snee4qqywpekshgk8rx4dl4xwuylwu98ddch` (Custody Z, birthday 1094; the agent's share in the run's key store as `uregtest17pakfcdk84apukf5grws3u9rqau43ufrnk3vpfxz5uw7nxzx27g9dage2uxceyn829m0snee4qqywpekshgk8rx4dl4xwuylwu98ddch.share`)
  - funded with 0.03 ZEC: faucet → `d77f93fb7bd283d3887a486125b856b4782068d338a3f84eb8b4e98d0d451f15` (a fresh transparent key) → shielded in `19f60cb1f66f78b55f78ec478347a75fbcd4cb7effbf37f287ca741795882379`, fee 15000 zat
- invoices wallet `uregtest1jzxqypx8knnzz5fcmwauly76ygmlsgadmcjufqlg9tczw8t47jzlhg30xyafevyyxnu99hxav9zp4x7kdkek738lmdk47aflyg6fvzt3` (Custody Z, birthday 1096; the agent's share in the run's key store as `uregtest1jzxqypx8knnzz5fcmwauly76ygmlsgadmcjufqlg9tczw8t47jzlhg30xyafevyyxnu99hxav9zp4x7kdkek738lmdk47aflyg6fvzt3.share`)
  - funded with 0.1 ZEC: faucet → `61aa93ed5b12a315ae7b4ca65baadd29a7c0f01b2e8088506487e81f34586808` (a fresh transparent key) → shielded in `af810c4fd4f4bf2424cf3ee0370bd0b306f11e20d4099123b1e294e4300744ab`, fee 15000 zat
  - ✅ the host serves the wallet as Custody Z: the owner's view shows the balance from the note scanner and no viewing key
  - ✅ anyone else reads the public view without the balance or the note count (the chain hides them); the agent's proof shows the balance

## 1. Paid report (HTTP 402) from a shielded wallet

- agent calls `http://127.0.0.1:8402/reports/vault-risk-q4` with --max-price 0.002 ZEC
- 402 challenge `f6acde8b3709059fab9ab514e66e8121`: 0.001 ZEC to `tmKvaQ7szyDE6V7wHKD1moP7ZX5JnxvZzzg`, binding `op_return:AZC1||sha256(request_id)`
  - ✅ the policy allowed the payment and both parties signed
- payment txid `d4fe3d0216772349eb0732bb426438d0e8449014064cb616316c853c37987421`
  - ✅ the seller delivered the report
  - ✅ the seller's signature over the delivery verifies
- settled at height 1099 with fee 25000 zat; trace: marketplace_search(3 offers) → decision(report_answers_question about vault-risk-q4: 9200 → allowed)
  - ✅ the host records the payment as settled
- a read of `/requests/f6acde8b3709059fab9ab514e66e8121` without the agent's proof: {"request_id":"f6acde8b3709059fab9ab514e66e8121","status":"settled","txid":"d4fe3d0216772349eb0732bb426438d0e8449014064cb616316c853c37987421"}
  - ✅ whoever knows the challenge id (the seller) reads the status and the txid only: no wallet, trace, limits, change or fee
- on the chain: 0 transparent inputs, outputs 100000 zat to `76a914700128760bc71cad96b43ac5ce1743d7908f576e88ac`, 0 zat to `6a24415a4331fc8df26589aa27d1b30309adcee0eb8c1f3c54b12054e19f65ae24256264d00f`, 2 Orchard actions
  - ✅ the transaction carries the AZC1 binding of the challenge
  - ✅ public: the payment to the seller and the binding; no transparent input and no transparent change, so the paying wallet stays private

**PASS**

## 2. Transfer to an approved vendor

- agent pays 0.01 ZEC to the approved vendor `tmG1YmLFunxwrB3ZHbiK66EWF3UM3MhdQrH` (request `97dbd38a3527082f18c99550a8b0ebec`)
  - ✅ allowed, signed by agent and server, sent
- txid `c8f2d88ee6d27f0a5b85e03d47704fdb26f23647af2605b0c5d50186652d7cd1`, status "settled"
  - ✅ settled
  - ✅ the vendor holds exactly 0.01 ZEC

**PASS**

## 3. Denied requests

- agent pays 0.01 ZEC to `tmYaLQMYQ4Z2ztuoa6Fedc9E7nG9TkmFjQs`, not on the owner's list
- denied: `destination_not_allowed` — destination tmYaLQMYQ4Z2ztuoa6Fedc9E7nG9TkmFjQs is not allowed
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

- a payment is signed and in flight: `d2a58c53422e622d4ccea2554f75835d017323fc94d6d975553891e9e35738a4` (the host retains it; its sends are dropped)
- owner pauses: the host co-signs nothing more, but signed bytes cannot be recalled
- owner sweeps the wallet alone (`Take::All`) to `tmTFUE865DqzCK6WRviYhABvQYJDUibBfDv`: the whole Orchard key derived from the root key, a scan with the viewing key, every spend signed by the owner; neither share takes part
- sweep `ca29803cd1c6ffd9db51f1c569023fd3ec246c9ea4ecc2245705e1cb44a92e29` mined at height 1101: 0.0896 ZEC, fee 15000
- with one confirmation of the sweep the payment is "submitted"
  - ✅ a conflicting spend one block deep does not lapse the payment yet
- mine to 2 confirmations of the sweep (tip 1102)
- in-flight payment: "lapsed" — a note was spent by transaction ca29803cd1c6ffd9db51f1c569023fd3ec246c9ea4ecc2245705e1cb44a92e29 at height 1101; these bytes cannot settle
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

- the seller's catalog offers its shielded address `uregtest1t67rj5ghlzdruaz4yk4tvdwnu42yrmgps8s7qn6lsep63rxhglpqlzvhek6kq940080gx4wgw8ke4k2t8ka0qvy26tn8p5z6ryvjscm5` beside `tmKvaQ7szyDE6V7wHKD1moP7ZX5JnxvZzzg`
- owner adds the shielded address to `evidence_sellers`, written in upper case (the same address in Bech32m)
- approved list: ["tmKvaQ7szyDE6V7wHKD1moP7ZX5JnxvZzzg","uregtest1t67rj5ghlzdruaz4yk4tvdwnu42yrmgps8s7qn6lsep63rxhglpqlzvhek6kq940080gx4wgw8ke4k2t8ka0qvy26tn8p5z6ryvjscm5"]
  - ✅ the owner's CLI approved the canonical form of the unified address
- agent calls `http://127.0.0.1:8402/reports/vault-risk-q4` from the shielded wallet with --max-price 0.002 ZEC
- 402 challenge `bfeb957e66e48691638afc208009d30e`: 0.001 ZEC; pays `uregtest1t67rj5ghlzdruaz4yk4tvdwnu42yrmgps8s7qn6lsep63rxhglpqlzvhek6kq940080gx4wgw8ke4k2t8ka0qvy26tn8p5z6ryvjscm5` (shielded: true), binding `memo:0xFF||AZC1||sha256(request_id)`
  - ✅ a Custody Z wallet pays the shielded address the seller offers
  - ✅ the policy allowed the payment (destination, offer, price, decision) and both parties signed
- payment txid `046ab2cfd79a9cd3c8661c3b1089e9ba06def74ffa872c3ccc64676f412ac31d`
  - ✅ the seller found its payment by decrypting the transaction's Orchard outputs and delivered the report
  - ✅ the seller's signature over the delivery verifies
- settled at height 1103 with fee 10000 zat; trace: marketplace_search(3 offers) → decision(report_answers_question about vault-risk-q4: 9200 → allowed)
  - ✅ the host records the payment as settled
  - ✅ the policy saw the canonical shielded destination and the Z→Z fee of 10,000 zat
- the same payment presented again for its challenge: 409 `already_redeemed`
  - ✅ the challenge delivers once
- the same payment presented for a new challenge `af297828efd8bb0c830cbfd1f3edd0af`: 409 `already_redeemed` — transaction already paid for challenge bfeb957e66e48691638afc208009d30e
  - ✅ one transaction redeems one challenge
- on the chain (`getrawtransaction 046ab2cfd79a9cd3c8661c3b1089e9ba06def74ffa872c3ccc64676f412ac31d 1`): 0 transparent inputs, 0 transparent outputs, 2 Orchard actions, value balance 10000 zat
  - ✅ no transparent input or output: the seller, the amount and the binding are not public
  - ✅ two Orchard actions (the payment and the change); only the fee leaves the pool
  - ✅ whoever knows the challenge id reads the status and the txid only

**PASS**

## Result

All scenarios passed. Final tip 1103.
