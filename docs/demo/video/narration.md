# Narration: the owner's flow in the owner console

The voice-over of [`allowit-zcash-owner-flow.mp4`](allowit-zcash-owner-flow.mp4), in English, written for about
150 words a minute. Each segment starts at the time in its heading; the anchor after the time (a part of the
video, an optional caption of that part, an offset in seconds) is what `narrate.py` reads, so the narration
follows a new recording. `python docs/demo/video/narrate.py --work <dir> --check --update` rewrites the times.
Lines that start with `>` are notes for the reader and are not spoken.

## Intro

### 0:00.3 · intro +0.3
Allowit on Zcash: an AI agent's wallet, with the owner's rules built in.

## 1. The owner sets up a wallet

### 0:05.5 · scene1 +0.2
This runs live on a local Zcash Regtest node, with test keys only. The owner creates the agent's wallet
and funds it.

### 0:14.5 · scene1@cap3 +0.2
To spend, the agent needs the policy server's co-signature; only the owner can take funds back. The limits
cap each report, each day, and the total.

## 2. The agent buys a report over HTTP 402

### 0:27.2 · card2 +0.2
The agent buys a report: the seller answers HTTP 402, and the server co-signs within the rules.

### 0:35.2 · scene2@cap2 +0.2
The payment shows up live, with its trace. The report is delivered once; a replay is refused.

### 0:46.5 · scene2@cap4 +0.2
A transparent payment: the chain shows the wallet, the recipient, and the amount.

## 3. An unclear report: the owner decides

### 0:52.8 · card3 +0.2
An unclear report scores fifty-five percent, so the server holds it for the owner.

### 1:00.0 · scene3@cap2 +0.4
The owner allows it with one signed click, and the retry goes through. The relevance scores are stubs, not a
model.

## 4. Guardrails the agent cannot talk its way past

### 1:08.9 · card4 +0.2
Zcash itself does not enforce spending policies. The server enforces them, by refusing to co-sign.

### 1:16.7 · scene4@cap2 +0.2
An off-topic report, an injected order to send all funds away, a payment over the cap, an unknown seller: each
is refused with its reason, and nothing is signed.

### 1:28.5 · scene4@cap4 +0.3
The owner tightens the daily limit and signs a new version.

## 5. A private payment from a shielded wallet

### 1:36.6 · card5 +0.2
Custody Z is a shielded wallet. FROST splits its spend key between agent and server, on the Zcash Foundation's
reddsa 0.5.2 ciphersuite: experimental and unaudited.

### 1:49.6 · scene5@cap3 -0.4
The privacy panel shows what the chain hides: wallet, recipient, amount, change and binding.

### 1:57.1 · scene5@cap4 +0.3
Only the fee and the count of Orchard actions are public.

## 6. A swap to USDC, never below the owner's floor

### 2:03.2 · card6 +0.2
A swaps wallet. The venue is a local mock of the NEAR Intents 1Click API, so the USDC and SOL side is pretend.
The server checks each quote against its own price.

### 2:18.2 · scene6@cap3 +0.2
A quote below the owner's floor is refused before any ZEC moves.

## 7. The owner stays in control

### 2:22.7 · card7 +0.2
The owner stays in control. One signature pauses the wallet, and the agent's next purchase is refused.

### 2:30.8 · scene7@cap2 +0.3
The owner withdraws alone, without the server, then closes the wallet. The rest is swept back, for good.

### 2:41.7 · scene7@cap4 +0.2
Closed, with a balance of zero, and it cannot be reopened.

## Outro

### 2:47.2 · outro +0.3
Regtest only, with test keys, a mock swap venue, stub scores, and unaudited FROST.
