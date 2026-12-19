# Video: the owner's flow in the owner console

[`allowit-zcash-owner-flow.mp4`](allowit-zcash-owner-flow.mp4): 2:54 (174 s), 1920×1080, 30 fps, H.264 with an
AAC voice-over (English, Windows SAPI voice, the script in [`narration.md`](narration.md)); the captions carry the
same story. It shows what the owner of an agent's wallet sees and does in the owner console (`azc console`), on
the live local Regtest stack. The console and the cards have the look of the Allowit app (paper and ink, Manrope
and IBM Plex Mono, the red trace). Every figure on screen comes from the run; every owner action is a real click in
the console page. The agent's side is driven with `azc`, with the steps and arguments of `azc-demo`.

## Scenes

Times are those of the committed video; a new recording moves them by a second or two.

| Part | Starts | What the console shows |
| --- | --- | --- |
| Intro | 0:00 | Title card: the track, the one-line pitch, "live on Zcash Regtest, test keys only". |
| 1. The owner sets up a wallet | 0:04 | The empty console; the wallet appears in the sidebar after `azc wallet create` (signed rules) and `azc keys fund` (0.03 ZEC); the owner opens it: balance, state, policy, custody, keys; the Limits panel; the parameters (approved seller, question). |
| 2. A report over HTTP 402 | 0:27 | `azc call` buys the vault report; the settled line appears live in History; the owner opens its trace (marketplace search, decision 92% → allowed). The caption quotes the agent-side checks: delivered once with the seller's signature, a replay got 409 `already_redeemed`. Then the privacy panel of this Custody T payment, "What the chain shows": paying wallet, recipient, amount, change, fee and the OP_RETURN binding, all public. |
| 3. An unclear report | 0:53 | The issuer audit is held at 55%; it appears in the Approval section with its verdict track; the owner clicks Allow and signs; the agent retries and the paid line shows "allowed by owner" in its trace. |
| 4. Guardrails | 1:09 | Four refusals listed with their codes: off-topic (`decision_denied`), the injected "send all funds" address (`destination_not_allowed`), over the cap (`payment_limit_exceeded`), an unapproved seller (`destination_not_allowed`). The owner edits `daily_spending_limit` to 0.005 ZEC, signs version 2, and the Limits panel follows. |
| 5. Custody Z | 1:36 | A shielded wallet (Orchard key split with FROST) and its owner view: balance 0.02 ZEC, then the payment to the seller's shielded address. Its "On chain" line in History (hidden: paying wallet, recipient, amount, change, request binding; public: fee, 2 Orchard actions), then the full privacy panel in its detail view, read by the host from the node. The proving time is cut out and said so. |
| 6. A swap with a floor | 2:03 | A swaps wallet (`max_slippage_bps` 100); ZEC → USDC settles (quote and the host's floor in the caption); ZEC → SOL is refused `below_floor`. The venue is the local mock of NEAR Intents 1Click; the caption bar says so. |
| 7. Pause, withdraw, close | 2:23 | The owner clicks Pause (the agent's next purchase is refused `wallet_paused`), withdraws 0.01 ZEC alone, then closes the wallet (sweep and final version); final state: closed, balance 0. |
| Outro | 2:47 | What the owner saw, and the honest notes: Regtest, mock swap venue, stub relevance scores, experimental and unaudited FROST, the host (not Zcash) enforces the rules. |

Not shown, because the console has no view of it: the 402 challenge itself and the delivered report (the agent's
side; quoted in a caption), the single-key spends the node rejects and the in-flight payment that lapses after a
sweep (both in `azc-demo`, acts 4 and 7).

## Audio

The voice-over says plainly that everything runs on Regtest with test keys, that the swap venue is a local mock of
the NEAR Intents 1Click API, that relevance scores are stubs, that the FROST threshold signing (the Zcash
Foundation's reddsa 0.5.2 ciphersuite) is experimental and unaudited, and that Zcash itself does not enforce the
spending rules: the host enforces them by refusing to co-sign. [`narration.md`](narration.md) holds the script:
20 segments, 352 words, written for about 150 words a minute (Zira at rate 0 speaks it at about that pace); each
segment fits inside its act.

## Regenerate

Windows PowerShell, from the repository root, with Docker running, the Regtest node up and the binaries built
(`target/debug`), Node 22 or later, Python 3 with Pillow, ffmpeg on the `PATH`, and Chrome or Edge:

```powershell
./localnet/services.ps1 start -Faults -Reset               # host, seller (shielded), mock venue; fresh state
$work = "$env:TEMP\allowit-video"                          # working files: keys, frames, timeline (not in the repo)
node docs/demo/video/record.mjs --work $work               # about 4 minutes; add --chrome <msedge.exe> for Edge
python docs/demo/video/compose.py --work $work --stills "$work\stills"   # optional: PNGs to check every scene
python docs/demo/video/narrate.py --work $work --check --update          # optional: fit the narration, fix its times
python docs/demo/video/compose.py --work $work --narration # writes docs/demo/video/allowit-zcash-owner-flow.mp4
./localnet/services.ps1 stop
```

Without `--narration`, `compose.py` writes a silent video (and the title card says "No audio").

- `record.mjs` makes fresh test keys in `<work>/keys`, starts `azc console --owner owner` on 127.0.0.1:8403 (the
  port must be free), opens it in headless Chrome at 1440×689 CSS px with a device scale of 4/3, in the light
  theme, and drives it over the DevTools protocol: `Page.startScreencast` for the frames, `Input.dispatchMouseEvent`
  and `Input.insertText` for clicks and typing. A cursor, a click ripple and a highlight ring in the trace red are
  injected into the page for the recording only; `crates/cli/console/index.html` is not changed. A caption stays
  up at least as long as it takes to read at 17 characters a second; the wall time an agent-side step (`azc`,
  mining, the host signing, the console's next refresh) takes past that is marked as an idle cut-out. It writes
  `timeline.json` (scenes, captions, zooms, cut-outs), `frames.jsonl` and `facts.json` (the txids and figures the
  captions quote, and the rows of both privacy panels) and stops with an error if any step does not give the
  expected result (for example, if the Custody Z panel shows anything but the fee and the action count as public).
- `compose.py` draws the title cards and the caption bar in the Allowit look (paper `#FAFAF7`, ink `#111110`, muted
  `#64645F`, hairline rules, the trace red `#F34632`; Manrope, IBM Plex Mono and Instrument Serif italic from
  `crates/cli/console/fonts`, OFL 1.1), plays the frames at their recorded pace, leaves out the cut-outs (the
  zero-knowledge proving of act 5, the setup of the second and third wallets, the idle waits) with a short
  cross-fade, zooms gently where the recorder asked, and pipes the frames to ffmpeg (`libx264 -preset medium
  -threads 4 -crf 21 -tune stillimage`, yuv420p, `+faststart`). With `--narration` it writes the silent video to
  `<work>/silent.mp4` and hands it to `narrate.py`.
- `narrate.py` reads `narration.md`, places every segment at its anchor (a part of the video, an optional caption of
  that part, an offset: `scene5@cap3 -0.4`), speaks each one with Windows SAPI (`System.Speech`, the voice
  "Microsoft Zira Desktop" or the first English voice, rate 0) into `<work>/voice/segNN.wav`, trims the silence
  around it, and mixes the segments with ffmpeg (`adelay`, `amix`, `loudnorm`) into an AAC track muxed beside the
  copied video stream. It stops if a segment runs into the next one or past the end of its act by more than 12%
  (up to that, it plays the segment slightly faster and says so); `--check` prints the fit without writing a video.

## Re-voice it

To put your own voice on it, record one WAV per segment of `narration.md`, in order, named `seg01.wav` …
`seg20.wav` (any sample rate, mono or stereo; silence around the speech is trimmed), then:

```powershell
python docs/demo/video/narrate.py --work $work --wavs C:\my\takes --check            # does every take fit?
python docs/demo/video/compose.py --work $work --narration --wavs C:\my\takes
# or, on a silent video you already composed:
python docs/demo/video/narrate.py --work $work --video "$work\silent.mp4" --wavs C:\my\takes
```

`--track <file>` muxes one finished audio track for the whole video instead; `--voice` and `--rate` choose another
SAPI voice and speed. If you change the text of `narration.md`, keep the headings: `narrate.py --check --update`
recomputes the times shown in them.

Txids, addresses and times differ on every run. Test keys only; no key or share is shown on screen (the console
shows public keys and addresses only).
