"""Voices narration.md over the composed owner-flow video and muxes it in as AAC.

    python docs/demo/video/narrate.py --work <dir> --video <silent.mp4> [--out docs/demo/video/allowit-zcash-owner-flow.mp4]
    python docs/demo/video/narrate.py --work <dir> --check          # times and fit only, no audio, no video
    python docs/demo/video/compose.py --work <dir> --narration      # compose, then this, in one go

Each segment of narration.md has a heading that names where it starts, relative to the recording, so the
narration follows a new recording without editing:

    ### 0:12.4 · scene2@cap3 +0.2
    The text to speak.

`scene2` is a part of the video as compose.py plans it (intro, card1 … card7, scene1 … scene7, outro);
`@cap3` (optional) is the moment the third caption of that live part appears; `+0.2` an offset in seconds.
The first field (0:12.4) is the resulting time in the video, for the reader; `--update` rewrites it.

Voices: by default every segment is spoken by Windows SAPI (System.Speech, an English voice) into
<work>/voice/segNN.wav. To use your own voice instead, record one WAV per segment (any rate, mono or stereo)
named seg01.wav, seg02.wav … in a directory and pass --wavs <dir>; or pass one finished track for the whole
video with --track <file>. Leading and trailing silence is trimmed from every segment; a segment that would
run into the next one or past the end of its act is played up to 12% faster (atempo), and a larger overrun
stops the build with the numbers, so the text or the recording can be shortened.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compose  # noqa: E402  (the same plan as the video: part names and durations)

HEAD = re.compile(r"^###\s+(\S+)\s+·\s+([a-z]+\d*)(?:@cap(\d+))?\s*([+-]\d+(?:\.\d+)?)?\s*$")
MAX_TEMPO = 1.12
GAP = 0.15  # at least this much silence between two segments
# How SAPI should say what the page writes (the text in narration.md stays as written).
SAY = [
    (r"\bZEC\b", "zec"),
    (r"\bUSDC\b", "U S D C"),
    (r"\bHTTP 402\b", "H T T P four oh two"),
    (r"\bAPI\b", "A P I"),
    (r"\bOP_RETURN\b", "op return"),
    (r"\breddsa\b", "red D S A"),
    (r"\b0\.5\.2\b", "zero point five point two"),
    (r"\b1Click\b", "one click"),
    (r"\bNEAR\b", "Near"),
    (r"\bAI\b", "A I"),
]


def fmt(t):
    t = round(t, 1)
    return f"{int(t // 60)}:{t % 60:04.1f}"


def parse(md):
    segs, cur = [], None
    with open(md, encoding="utf-8") as f:
        for line in f:
            m = HEAD.match(line.strip())
            if m:
                cur = {"part": m.group(2), "cap": int(m.group(3)) if m.group(3) else None,
                       "off": float(m.group(4) or 0), "lines": []}
                segs.append(cur)
            elif line.startswith("#"):
                cur = None
            elif cur is not None and not line.lstrip().startswith(">"):
                cur["lines"].append(line.strip())
    for i, s in enumerate(segs, 1):
        s["n"] = i
        s["text"] = " ".join(x for x in s["lines"] if x)
        if not s["text"]:
            sys.exit(f"narration segment {i} ({s['part']}) has no text")
    return segs


def local_time(part, t):
    """The time in a live part at which wall time t shows (the start of the next interval if t falls in a cut)."""
    acc = 0.0
    for a, b in part["intervals"]:
        if t <= b:
            return acc + max(0.0, t - a)
        acc += b - a
    return acc


def timing(work):
    tl, _frames, facts = compose.load(work)
    parts = compose.plan(tl, facts)
    t, out = 0.0, {}
    for p in parts:
        d = round(p["dur"] * compose.FPS) / compose.FPS
        out[p["name"]] = {"start": t, "end": t + d, "part": p}
        t += d
    return out, t


def act_of(name):
    if name in ("intro", "outro"):
        return name
    return "act" + re.sub(r"\D", "", name)


def act_end(times, name):
    a = act_of(name)
    if a == "intro":
        return times["card1"]["end"]
    if a == "outro":
        return times["outro"]["end"]
    return times["scene" + a[3:]]["end"]


def place(segs, times):
    for s in segs:
        if s["part"] not in times:
            sys.exit(f"segment {s['n']}: no part {s['part']} (parts: {', '.join(times)})")
        p = times[s["part"]]
        t = p["start"] + s["off"]
        if s["cap"] is not None:
            caps = p["part"].get("caps") or []
            if not 1 <= s["cap"] <= len(caps):
                sys.exit(f"segment {s['n']}: {s['part']} has {len(caps)} captions, not {s['cap']}")
            t = p["start"] + local_time(p["part"], caps[s["cap"] - 1][0]) + s["off"]
        s["start"] = round(t, 3)
    for a, b in zip(segs, segs[1:]):
        if b["start"] <= a["start"]:
            sys.exit(f"segment {b['n']} starts at {fmt(b['start'])}, not after segment {a['n']} ({fmt(a['start'])})")
    for i, s in enumerate(segs):
        nxt = segs[i + 1]["start"] - GAP if i + 1 < len(segs) else float("inf")
        s["limit"] = round(min(nxt, act_end(times, s["part"])), 3)


def sapi_text(text):
    for pat, rep in SAY:
        text = re.sub(pat, rep, text)
    return text


PS = r"""param([string]$Json, [string]$Voice, [int]$Rate)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Speech
$s = New-Object System.Speech.Synthesis.SpeechSynthesizer
$names = $s.GetInstalledVoices() | Where-Object { $_.Enabled } | ForEach-Object { $_.VoiceInfo }
$pick = $names | Where-Object { $_.Name -eq $Voice } | Select-Object -First 1
if (-not $pick) { $pick = $names | Where-Object { $_.Culture.Name -like 'en-*' } | Select-Object -First 1 }
if (-not $pick) { throw 'no English SAPI voice is installed' }
$s.SelectVoice($pick.Name)
$s.Rate = $Rate
$fmt = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(44100, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
foreach ($item in (Get-Content -Raw -Encoding UTF8 $Json | ConvertFrom-Json)) {
    $s.SetOutputToWaveFile($item.path, $fmt)
    $s.Speak($item.text)
    $s.SetOutputToNull()
}
Write-Output $pick.Name
"""


def synthesize(segs, outdir, voice, rate):
    os.makedirs(outdir, exist_ok=True)
    job = [{"path": os.path.join(outdir, f"raw{s['n']:02d}.wav"), "text": sapi_text(s["text"])} for s in segs]
    jpath, ppath = os.path.join(outdir, "job.json"), os.path.join(outdir, "say.ps1")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(job, f, ensure_ascii=False)
    with open(ppath, "w", encoding="utf-8-sig") as f:
        f.write(PS)
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ppath, "-Json", jpath,
                        "-Voice", voice, "-Rate", str(rate)], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"SAPI failed: {r.stderr or r.stdout}")
    print(f"SAPI voice: {r.stdout.strip()}, rate {rate}")
    return [j["path"] for j in job]


def ffmpeg(*args):
    r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *args], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"ffmpeg failed: {r.stderr}")


def trim(src, dst):
    """Mono 48 kHz, leading and trailing silence removed."""
    cut = "silenceremove=start_periods=1:start_threshold=-50dB:start_silence=0.05"
    ffmpeg("-i", src, "-af", f"{cut},areverse,{cut},areverse", "-ac", "1", "-ar", "48000", "-c:a", "pcm_s16le", dst)
    with wave.open(dst) as w:
        return w.getnframes() / w.getframerate()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", required=True, help="the recording's working directory (timeline.json and friends)")
    ap.add_argument("--video", help="the silent video compose.py wrote")
    ap.add_argument("--out", default=os.path.join(HERE, "allowit-zcash-owner-flow.mp4"))
    ap.add_argument("--md", default=os.path.join(HERE, "narration.md"))
    ap.add_argument("--voice", default="Microsoft Zira Desktop", help="SAPI voice name (else the first English voice)")
    ap.add_argument("--rate", type=int, default=0, help="SAPI rate, -10 … 10 (default 0: Zira at about 150 words a minute)")
    ap.add_argument("--wavs", help="your own recordings: seg01.wav, seg02.wav … one per segment")
    ap.add_argument("--track", help="one finished audio track for the whole video, muxed as it is")
    ap.add_argument("--check", action="store_true", help="print the segment times and how each fits; no audio, no video")
    ap.add_argument("--update", action="store_true", help="rewrite the times in the headings of narration.md")
    args = ap.parse_args(argv)

    times, total = timing(args.work)
    segs = parse(args.md)
    place(segs, times)
    words = sum(len(s["text"].split()) for s in segs)
    print(f"video {total:.2f} s ({fmt(total)}); {len(segs)} segments, {words} words")
    if args.update:
        with open(args.md, encoding="utf-8") as f:
            lines = f.readlines()
        k = 0
        for i, line in enumerate(lines):
            m = HEAD.match(line.strip())
            if m:
                lines[i] = line.replace(m.group(1), fmt(segs[k]["start"]), 1)
                k += 1
        with open(args.md, "w", encoding="utf-8", newline="\n") as f:
            f.writelines(lines)
        print(f"updated the times in {args.md}")

    if args.track:
        if args.check:
            return
        if not args.video:
            sys.exit("--video is needed")
        mux(args.video, args.out, total, ["-i", args.track], "[1:a]apad,atrim=0:%.3f[a]" % total)
        return

    vdir = os.path.join(args.work, "voice")
    os.makedirs(vdir, exist_ok=True)
    if args.wavs:
        raws = [os.path.join(args.wavs, f"seg{s['n']:02d}.wav") for s in segs]
        missing = [r for r in raws if not os.path.exists(r)]
        if missing:
            sys.exit(f"missing recordings: {', '.join(missing)}")
    else:
        raws = synthesize(segs, vdir, args.voice, args.rate)
    bad = []
    for s, raw in zip(segs, raws):
        s["wav"] = os.path.join(vdir, f"seg{s['n']:02d}.wav")
        s["dur"] = trim(raw, s["wav"])
        room = s["limit"] - s["start"]
        s["tempo"] = 1.0 if s["dur"] <= room else s["dur"] / room
        wpm = len(s["text"].split()) / s["dur"] * 60
        flag = "" if s["tempo"] == 1.0 else (f"  faster x{s['tempo']:.3f}" if s["tempo"] <= MAX_TEMPO else "  DOES NOT FIT")
        print(f"  {s['n']:2d} {fmt(s['start']):>7s} {s['part']:7s} {s['dur']:5.1f} s of {room:5.1f} s  {wpm:4.0f} wpm{flag}")
        if s["tempo"] > MAX_TEMPO:
            bad.append(s)
    if bad:
        sys.exit("segments " + ", ".join(str(s["n"]) for s in bad) + " do not fit: shorten their text (or the recording), or move them")
    if args.check:
        return
    if not args.video:
        sys.exit("--video is needed")
    inputs, chains = [], []
    for i, s in enumerate(segs, 1):
        inputs += ["-i", s["wav"]]
        tempo = f"atempo={s['tempo']:.4f}," if s["tempo"] > 1.0 else ""
        ms = round(s["start"] * 1000)
        chains.append(f"[{i}:a]{tempo}adelay={ms}:all=1[s{i}]")
    mix = "".join(f"[s{i}]" for i in range(1, len(segs) + 1))
    graph = ";".join(chains) + f";{mix}amix=inputs={len(segs)}:normalize=0:dropout_transition=0,apad,atrim=0:{total:.3f}," \
        "loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000[a]"
    mux(args.video, args.out, total, inputs, graph)


def mux(video, out, total, inputs, graph):
    ffmpeg("-i", video, *inputs, "-filter_complex", graph, "-map", "0:v", "-map", "[a]", "-c:v", "copy",
           "-c:a", "aac", "-b:a", "160k", "-ar", "48000", "-ac", "2", "-t", f"{total:.3f}", "-movflags", "+faststart", out)
    size = os.path.getsize(out)
    print(f"wrote {out}: {size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
