# The owner's path in the console on the public testnet (2026-12-20)

A run by hand, in the browser, of the path a new owner takes: the console (`azc console`) against the host, the test
seller and the venue on the **public Zcash testnet**, with Zebra 8.0.1 synced to the tip (on a second machine, its RPC
reached through an SSH tunnel on 127.0.0.1:18232). Commit `e10e78f`. The agent's side ran from a separate key store,
as it would on the agent's own machine. Custody T only: the console marks Custody Z "Not available" on the testnet.

| Step | Where | What happened | Transaction |
| --- | --- | --- | --- |
| Agent's key | agent's store | `azc agent setup` made the key and printed its public key and the server key the host reports (`030f9249…ebbee0`) | |
| New wallet | console | Custody T, policy `reports` (SHA-256 `5e5593d7…`), the test seller's address in `evidence_sellers`, the pasted agent key, funding 0.02 TAZ; Review and sign, Sign and create: wallet `t2Nex5kLauwesr4mXXk8SMwo5YiHHqVu1zc`, version 1. Agent access shows the same server key | |
| Funding | console | Funding showed the ZIP-321 request and its QR code; "Pay from the faucet key" sent 0.02 TAZ; the page saw the deposit by itself ("Received 0.02 ZEC of 0.02 ZEC requested") | [`5392daff…d5c14b`](https://testnet.zcashexplorer.app/transactions/5392dafff6539e048f3d87ec66f16b201cc56a08025a072ae6447d382cd5c14b) |
| Agent's steps | agent's store | `azc agent help <wallet>` printed the server key, the policy, the balance and the command to pay | |
| Paid report | agent's store | `azc call …/reports/vault-risk-q4 --max-price 0.002`: HTTP 402, allowed, co-signed, 0.001 TAZ to the seller with the `OP_RETURN` binding; the seller delivered and its signature verifies | [`5dcd13f8…5f6a70`](https://testnet.zcashexplorer.app/transactions/5dcd13f85a131ede3bc99697fa99b998179a002e44fa44d0d45407d1d85f6a70) |
| One payment in flight | agent's store | a second request while the first waited for confirmations: `409 payment_in_flight` | |
| Denied | agent's store | `azc pay` of 0.005 TAZ to an address outside the list: `denied`, `destination_not_allowed`; nothing sent. History in the console shows both, with "On chain: public" for the paid one | |
| Pause | console | Pause, Sign: pause, version 2; the agent's next call: `409 wallet_paused` | |
| Resume and pay | console, agent's store | Resume, version 3; the agent bought the report again | [`1cb28c95…9bd8d0`](https://testnet.zcashexplorer.app/transactions/1cb28c9541988718ff09f6fad5350773506c13929f463b6877bd2d93fc9bd8d0) |
| Withdraw | console | 0.005 TAZ to the faucet address through the owner branch, signed by the owner's key alone (fee 0.0001) | [`76eb36e5…773384`](https://testnet.zcashexplorer.app/transactions/76eb36e5b4d5f57e5c004de8f397abb5c1529d0f356de5fcdad9c0adf8773384) |
| Close | console | Close wallet, return address the faucet's: paused, swept 0.0124 TAZ, version 5 "Closed"; the agent's next call: `409 wallet_closed` | [`6b1681cf…69effd`](https://testnet.zcashexplorer.app/transactions/6b1681cf7391d8b7da5ff1f8567ac6c8d49f97e0b5214524fdb983b9e669effd) |

Every transaction above is final on the testnet (blocks 4,765,252 to 4,765,267). Found on the way: after payments the
Funding line still said "Received" for the current balance; fixed in the next commit, which also cuts the console
down to a client's flow (checked on the testnet the same day: create, fund, close).

## The Allowit-style console, from plain words (same day, later)

| Step | Where | What happened | Transaction |
|---|---|---|---|
| Sign in | console | "Sign in with your wallet", network Zcash Testnet, the owner key `tmPx…KUBj7` | |
| New policy | console | One sentence: "Let my agent buy research reports about Zcash adoption, at most 0.002 ZEC each and 0.006 a day, only from tmYqq…, for 14 days". The draft: policy `reports`, 0.002 ZEC per report, 0.006 ZEC a day, 0.05 ZEC in total (said in a note), the seller's address, topic "Zcash adoption", end 2027-01-03 | |
| Review and sign | console | The agent's pasted key; the dialog lists every value; Sign and create: wallet `t2EDWPsJi1EJSSsPHENmTvbPWesXr1SGzrL`, version 1 | |
| Funding | console | Allowance 0.01, the ZIP-321 QR code, "Get test coins" sent 0.01 TAZ; the banner then showed 0.01 ZEC | |
| Change in words | console | "Only reports about vault risk": the reply and "Changes to sign" (topic Zcash adoption → vault risk); Sign and save, revision 2 | |
| Paid report | agent's store | `azc call …/reports/vault-risk-q4 --max-price 0.002`: allowed, 0.001 TAZ to the seller; History shows "Payment · Sent · 0.001 ZEC" with the explorer link; final in block 4,766,420, 1 input from the policy wallet, 0.001 TAZ to the seller | [`85ff0146…f7b9e4`](https://testnet.zcashexplorer.app/transactions/85ff0146831b80bbeda6b4bc273bfda5138d71788e4b8f9bb6b813721bf7b9e4) |
