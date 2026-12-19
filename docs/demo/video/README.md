# Video: the owner's flow in the owner console

[`allowit-zcash-owner-flow.mp4`](allowit-zcash-owner-flow.mp4): about three minutes, 1920×1080, 30 fps, H.264, no
audio (captions carry the story). It shows what the owner of an agent's wallet sees and does in the owner console
(`azc console`), on the live local Regtest stack. The console and the cards have the look of the Allowit app
(paper and ink, Manrope and IBM Plex Mono, the red trace). Every figure on screen comes from the run; every owner action is a
real click in the console page. The agent's side is driven with `azc`, with the steps and arguments of `azc-demo`.

## Scenes

| Part | What the console shows |
| --- | --- |
| Intro | Title card: the track, the one-line pitch, "live on Zcash Regtest, test keys only". |
| 1. The owner sets up a wallet | The empty console; the wallet appears in the sidebar after `azc wallet create` (signed rules) and `azc keys fund` (0.03 ZEC); the owner opens it: balance, state, policy, custody, keys; the Limits panel; the parameters (approved seller, question, thresholds). |
| 2. A report over HTTP 402 | `azc call` buys the vault report; the settled line appears live in History (amount, fee, recipient, txid); the owner opens its trace (marketplace search, decision 92% → allowed). The caption quotes the agent-side checks: delivered once with the seller's signature, a replay got 409 `already_redeemed`. |
| 3. An unclear report | The issuer audit is held at 55%; it appears in the Approval section with its verdict track; the owner clicks Allow and signs; the agent retries and the paid line shows "allowed by owner" in its trace. |
| 4. Guardrails | Four refusals listed with their codes: off-topic (`decision_denied`), the injected "send all funds" address (`destination_not_allowed`), over the cap (`payment_limit_exceeded`), an unapproved seller (`destination_not_allowed`). The owner edits `daily_spending_limit` to 0.005 ZEC, signs version 2, and the Limits panel follows. |
| 5. Custody Z | A shielded wallet (FROST-split Orchard key) and its owner view: balance 0.02 ZEC, then the payment to the seller's shielded address. The caption gives the node's view of that transaction (no transparent input or output, Orchard actions only, only the fee public), read with `getrawtransaction`. The proving time is cut out and said so. |
| 6. A swap with a floor | A swaps wallet (`max_slippage_bps` 100); ZEC → USDC settles (quote and the host's floor in the caption); ZEC → SOL is refused `below_floor`. The venue is the local mock of NEAR Intents 1Click; the caption bar says so. |
| 7. Pause, withdraw, close | The owner clicks Pause (the agent's next purchase is refused `wallet_paused`), withdraws 0.01 ZEC alone, then closes the wallet (sweep and final version); final state: closed, balance 0. |
| Outro | What the owner saw, and the honest notes: Regtest, mock swap venue, stub relevance scores, unaudited FROST ciphersuite. |

Not shown, because the console has no view of it: the 402 challenge itself and the delivered report (the agent's
side; quoted in a caption), the public chain view of the shielded payment (quoted from the node), the single-key
spends the node rejects and the in-flight payment that lapses after a sweep (both in `azc-demo`, acts 4 and 7).

## Regenerate

Windows PowerShell, from the repository root, with Docker running, the Regtest node up and the binaries built
(`target/debug`), Node 22 or later, Python 3 with Pillow, ffmpeg on the `PATH`, and Chrome or Edge:

```powershell
./localnet/services.ps1 start -Faults -Reset               # host, seller (shielded), mock venue; fresh state
$work = "$env:TEMP\allowit-video"                          # working files: keys, frames, timeline (not in the repo)
node docs/demo/video/record.mjs --work $work               # about 4 minutes; add --chrome <msedge.exe> for Edge
python docs/demo/video/compose.py --work $work --stills "$work\stills"   # optional: PNGs to check every scene
python docs/demo/video/compose.py --work $work             # writes docs/demo/video/allowit-zcash-owner-flow.mp4
./localnet/services.ps1 stop
```

- `record.mjs` makes fresh test keys in `<work>/keys`, starts `azc console --owner owner` on 127.0.0.1:8403 (the
  port must be free), opens it in headless Chrome at 1440×689 CSS px with a device scale of 4/3, in the light
  theme, and drives it over the DevTools protocol: `Page.startScreencast` for the frames, `Input.dispatchMouseEvent`
  and `Input.insertText` for clicks and typing. A cursor, a click ripple and a highlight ring in the trace red are
  injected into the page for the recording only; `crates/cli/console/index.html` is not changed. It writes `timeline.json` (scenes, captions,
  zooms, cut-outs), `frames.jsonl` and `facts.json` (the txids and figures the captions quote) and stops with an
  error if any step does not give the expected result.
- `compose.py` draws the title cards and the caption bar in the Allowit look (paper `#FAFAF7`, ink `#111110`, muted
  `#64645F`, hairline rules, the trace red `#F34632`; Manrope, IBM Plex Mono and Instrument Serif italic from
  `crates/cli/console/fonts`, OFL 1.1), plays the frames at their recorded pace, leaves out the cut-outs (the zero-knowledge
  proving of act 5 and the setup of the second and third wallets) with a short cross-fade, zooms gently where the
  recorder asked, and pipes the frames to ffmpeg (`libx264 -crf 21 -tune stillimage`, yuv420p, `+faststart`).

Txids, addresses and times differ on every run. Test keys only; no key or share is shown on screen (the console
shows public keys and addresses only).
