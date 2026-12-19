"""Composes the owner-flow video from what record.mjs captured.

    python docs/demo/video/compose.py --work <dir> [--out docs/demo/video/allowit-zcash-owner-flow.mp4] [--crf 21]
    python docs/demo/video/compose.py --work <dir> --narration [narrate.py options]   # the narrated version
    python docs/demo/video/compose.py --work <dir> --stills <dir>      # one PNG from the middle of every part

Reads <dir>/timeline.json, <dir>/frames.jsonl, <dir>/frames/*.jpg and <dir>/facts.json. Draws the title
cards and the caption bar with Pillow in the Allowit look (paper, ink, Manrope), plays the real frames at
their recorded pace (the cut-outs marked by record.mjs are left out, with a short cross-fade), zooms gently
where the recorder asked for it, fades between the parts and pipes 1920x1080 RGB at 30 fps into ffmpeg
(libx264 preset medium, 4 threads, yuv420p). Without --narration the video has no audio track; with it, the
silent video goes to <dir>/silent.mp4 and narrate.py voices narration.md over it into --out (AAC).
"""

import argparse
import bisect
import json
import os
import subprocess
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1920, 1080, 30
PAGE_H = 918                     # the console's frames: 1440 x 689 CSS px at 4/3
BAR_Y = PAGE_H
# The Allowit app's palette (app.allowit.xyz, DESIGN.md): paper, ink, muted, hairline rules, the trace red.
PAPER = (0xFA, 0xFA, 0xF7)
INK = (0x11, 0x11, 0x10)
MUTED = (0x64, 0x64, 0x5F)
RULE = (0xDA, 0xDA, 0xD6)         # rgba(17, 17, 16, .16) on paper
RULE_STRONG = (0xC9, 0xC9, 0xC5)  # rgba(17, 17, 16, .24) on paper
TRACE = (0xF3, 0x46, 0x32)
# The app's fonts, as the console serves them (OFL 1.1, licences beside them).
FONTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "crates", "cli", "console", "fonts")
INTRO_S, CARD_S, OUTRO_S, FADE_S, XFADE_S, ZOOM_S = 3.8, 1.5, 7.0, 0.3, 0.3, 0.8
THREADS = "4"                    # the machine is shared: x264 on at most four threads, no GPU


def font(name, size, weight=None):
    f = ImageFont.truetype(os.path.join(FONTS, name), size)
    if weight is not None:
        f.set_variation_by_axes([weight])
    return f


def manrope(size, weight=400):
    return font("manrope-latin-wght-normal.woff2", size, weight)


def serif(size):
    return font("instrument-serif-latin-400-italic.woff2", size)


def mono(size):
    return font("ibm-plex-mono-latin-400-normal.woff2", size)


F_CAP = manrope(34, 500)
F_NOTE = manrope(22, 400)
F_TAG = mono(24)
F_KICK = mono(26)
F_PILL = manrope(26, 500)
F_WORD = manrope(40, 700)
F_TITLE = manrope(68, 600)
F_BIG = manrope(112, 600)
F_BIG_SERIF = serif(132)
F_SUB = manrope(40, 500)
F_WHY = serif(52)
F_BODY = manrope(34, 400)
F_SMALL = manrope(26, 400)
F_HEAD = manrope(30, 600)


def wrap(draw, text, fnt, width):
    """Greedy word wrap by pixel width."""
    lines, cur = [], ""
    for word in text.split():
        trial = (cur + " " + word).strip()
        if draw.textlength(trial, font=fnt) <= width or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def spaced(draw, xy, text, fnt, fill, spacing=3):
    x, y = xy
    for ch in text:
        draw.text((x, y), ch, font=fnt, fill=fill)
        x += draw.textlength(ch, font=fnt) + spacing


def bezier(p0, p1, p2, p3, n=24):
    return [tuple((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t * t * c + t ** 3 * d for a, b, c, d in zip(p0, p1, p2, p3))
            for t in (k / n for k in range(n + 1))]


def mark(d, x, y, size):
    """The Allowit mark (public/brand/allowit-mark.svg, a 64-unit box): two ink lines and the red trace."""
    k = size / 64

    def line(points, width, fill):
        d.line([(x + px * k, y + py * k) for px, py in points], fill=fill, width=max(1, round(width * k)), joint="curve")

    for y0, y1 in ((23, 14), (42, 33)):
        line([(10, y0), (25, y0)] + bezier((25, y0), (33, y0), (31, y1), (39, y1)) + [(54, y1)], 5, INK)
    line([(10, 32), (26, 32)] + bezier((26, 32), (34, 32), (33, 23), (41, 23)) + [(54, 23)], 3, TRACE)


def wordmark(d, x, y):
    mark(d, x, y, 56)
    d.text((x + 66, y + 7), "Allowit", font=F_WORD, fill=INK)


def pill(d, x, y, text, fnt):
    """An outlined pill with the red trace, as the app marks the chosen network."""
    tw = d.textlength(text, font=fnt)
    d.rounded_rectangle([x, y, x + tw + 70, y + 54], radius=27, outline=RULE_STRONG, width=2, fill=PAPER)
    d.rectangle([x + 22, y + 16, x + 24, y + 38], fill=TRACE)
    d.text((x + 42, y + 12), text, font=fnt, fill=INK)


# ----- cards -----

def card_base():
    img = Image.new("RGB", (W, H), PAPER)
    d = ImageDraw.Draw(img)
    wordmark(d, 140, 96)
    return img, d


def footer(d, left, right):
    d.line([(140, H - 128), (W - 140, H - 128)], fill=RULE, width=2)
    d.text((140, H - 98), left, font=F_SMALL, fill=MUTED)
    tw = d.textlength(right, font=F_SMALL)
    d.text((W - 140 - tw, H - 98), right, font=F_SMALL, fill=MUTED)


def kicker(d, y, text):
    d.rectangle([140, y + 5, 142, y + 33], fill=TRACE)
    spaced(d, (160, y), text, F_KICK, MUTED, 4)


def intro_card(narrated=True):
    img, d = card_base()
    pill(d, 140, 300, "Payments & Commerce", F_PILL)
    x, y = 132, 386
    d.text((x, y), "Allowit", font=F_BIG, fill=INK)
    x += d.textlength("Allowit ", font=F_BIG)
    d.text((x, y - 8), "on", font=F_BIG_SERIF, fill=INK)
    x += d.textlength("on ", font=F_BIG_SERIF)
    d.text((x, y), "Zcash", font=F_BIG, fill=INK)
    d.text((140, 548), "A wallet for an AI agent, with the owner's rules built in.", font=F_SUB, fill=INK)
    d.text((140, 612), "The owner's flow, in the owner console: what the owner sees and does.", font=F_WHY, fill=MUTED)
    footer(d, "Everything shown runs live on a local Zcash Regtest node (Zebra 8.0.1). Test keys only.",
           "Narrated; the captions carry the same story" if narrated else "No audio: captions carry the story")
    return img


def act_card(n, title, why):
    img, d = card_base()
    kicker(d, 338, f"ACT {n} OF 7")
    y = 396
    for line in wrap(d, title, F_TITLE, W - 280):
        d.text((136, y), line, font=F_TITLE, fill=INK)
        y += 88
    y += 18
    for line in wrap(d, why, F_WHY, W - 280):
        d.text((140, y), line, font=F_WHY, fill=MUTED)
        y += 64
    footer(d, "Allowit on Zcash · the owner console", "Zcash Regtest · test keys only")
    return img


def outro_card(facts):
    img, d = card_base()
    kicker(d, 228, "WHAT THE OWNER SAW, LIVE")
    r1, r2, z = facts["report1"], facts["report2"], facts["z_payment"]
    zec = lambda zat: (f"{zat / 1e8:.8f}").rstrip("0").rstrip(".")
    items = [
        f"Every payment as it happened, and what the chain shows of it: reports for {zec(r1['amount'])}, {zec(r2['amount'])} "
        f"and {zec(z['amount'])} ZEC (one shielded), and a swap.",
        "One unclear purchase held, then allowed with one signed click.",
        "Every refusal with its reason, and a limit changed in the console.",
        "Pause, a withdrawal by the owner alone, and close.",
    ]
    y = 296
    for i, it in enumerate(items, 1):
        # The numbered step marker of the app's workflow panel.
        d.ellipse([140, y + 4, 176, y + 40], outline=RULE_STRONG, width=2, fill=PAPER)
        tw = d.textlength(str(i), font=F_TAG)
        d.text((158 - tw / 2, y + 6), str(i), font=F_TAG, fill=INK)
        for line in wrap(d, it, F_BODY, W - 360):
            d.text((200, y), line, font=F_BODY, fill=INK)
            y += 48
        y += 18
    y += 34
    d.text((140, y), "Honest notes", font=F_HEAD, fill=INK)
    y += 50
    notes = "Local Zebra 8.0.1 Regtest node, test keys only · the swap venue is a local mock of the NEAR Intents 1Click API · " \
            "relevance scores come from a fixed stub · FROST signing (Zcash Foundation reddsa 0.5.2 ciphersuite) is experimental " \
            "and unaudited · Zcash does not enforce the rules: the host enforces them by refusing to co-sign"
    for line in wrap(d, notes, F_SMALL, W - 320):
        d.text((140, y), line, font=F_SMALL, fill=MUTED)
        y += 40
    footer(d, "Allowit on Zcash · how it was made: docs/demo/video/README.md", "")
    return img


# ----- the caption bar -----

_bars = {}


def bar(tag, caption, note):
    key = (tag, caption, note)
    if key in _bars:
        return _bars[key]
    img = Image.new("RGB", (W, H - BAR_Y), PAPER)
    d = ImageDraw.Draw(img)
    d.line([(0, 0), (W, 0)], fill=RULE_STRONG, width=2)
    tw = d.textlength(tag, font=F_TAG)
    d.rounded_rectangle([40, 28, 40 + tw + 54, 74], radius=23, outline=RULE_STRONG, width=2, fill=PAPER)
    d.rectangle([58, 41, 60, 61], fill=TRACE)
    d.text((72, 35), tag, font=F_TAG, fill=INK)
    x0 = 40 + tw + 54 + 28
    if caption:
        lines = wrap(d, caption, F_CAP, W - x0 - 44)
        if len(lines) > 2:
            print(f"warning: caption takes {len(lines)} lines: {caption}", file=sys.stderr)
        y = 14 if len(lines) > 1 else 26
        for line in lines[:2]:
            d.text((x0, y), line, font=F_CAP, fill=INK)
            y += 46
    if note:
        d.text((x0, H - BAR_Y - 36), note, font=F_NOTE, fill=MUTED)
    _bars[key] = img
    return img


# ----- the plan -----

def load(work):
    with open(os.path.join(work, "timeline.json"), encoding="utf-8") as f:
        tl = json.load(f)
    frames = []
    with open(os.path.join(work, "frames.jsonl"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                frames.append(json.loads(line))
    frames.sort(key=lambda x: x["t"])
    with open(os.path.join(work, "facts.json"), encoding="utf-8") as f:
        facts = json.load(f)
    return tl, frames, facts


def plan(tl, facts, narrated=True):
    """The parts in order: cards and live scenes. A live scene keeps its on-air intervals of wall time."""
    parts = [{"kind": "card", "img": intro_card(narrated), "dur": INTRO_S, "name": "intro"}]
    ev = tl["events"]
    i = 0
    while i < len(ev):
        e = ev[i]
        if e["kind"] != "scene":
            i += 1
            continue
        j = i + 1
        while ev[j]["kind"] != "end":
            j += 1
        body = ev[i + 1:j]
        intervals, a = [], e["t"]
        for x in body:
            if x["kind"] == "cut-start":
                intervals.append((a, x["t"]))
            elif x["kind"] == "cut-end":
                a = x["t"]
        intervals.append((a, ev[j]["t"]))
        parts.append({"kind": "card", "img": act_card(e["n"], e["title"], e["why"]), "dur": CARD_S, "name": f"card{e['n']}"})
        parts.append({
            "kind": "live", "name": f"scene{e['n']}", "n": e["n"], "note": e.get("note", ""),
            "intervals": intervals, "dur": sum(b - a for a, b in intervals),
            "caps": [(x["t"], x["text"]) for x in body if x["kind"] == "cap"],
            "zooms": [(x["t"], x["rect"]) for x in body if x["kind"] == "zoom"],
        })
        i = j + 1
    parts.append({"kind": "card", "img": outro_card(facts), "dur": OUTRO_S, "name": "outro"})
    return parts


def source_time(part, u):
    """Wall time for local time u of a live part, and the start of the interval it falls in (local)."""
    acc = 0.0
    for k, (a, b) in enumerate(part["intervals"]):
        if u < acc + (b - a) or k == len(part["intervals"]) - 1:
            return a + (u - acc), acc, k
        acc += b - a
    raise AssertionError


def smooth(x):
    x = max(0.0, min(1.0, x))
    return x * x * (3 - 2 * x)


def crop_for(rect, view, fw, fh):
    if not rect:
        return (0.0, 0.0, float(fw), float(fh))
    vw, vh, dpr = view["width"], view["height"], view["dpr"]
    x, y, w, h = rect
    y2 = min(y + h, vh)
    y = max(y, 0)
    h = max(1, y2 - y)
    m = 28
    s_w = vw / (w + 2 * m)
    s_h = vh / (h + 2 * m)
    s = min(s_w, s_h) if s_h >= 1 else s_w
    s = max(1.0, min(1.32, s))
    cw, ch = fw / s, fh / s
    cx = (x + w / 2) * dpr
    top = (y - m) * dpr if s_h < s else (y + h / 2) * dpr - ch / 2
    left = cx - cw / 2
    left = max(0, min(fw - cw, left))
    top = max(0, min(fh - ch, top))
    return (left, top, cw, ch)


def zoom_at(part, s, view, fw, fh):
    cur = crop_for(None, view, fw, fh)
    prev = cur
    for t, r in part["zooms"]:
        if t > s:
            break
        target = crop_for(r, view, fw, fh)
        k = smooth((s - t) / ZOOM_S)
        prev = cur
        cur = tuple(p + (q - p) * k for p, q in zip(prev, target)) if k < 1 else target
    return tuple(round(v) for v in cur)


class Frames:
    def __init__(self, work, frames, fw, fh):
        self.work, self.frames, self.fw, self.fh = work, frames, fw, fh
        self.ts = [f["t"] for f in frames]
        self.cache = {}

    def at(self, s):
        i = max(0, bisect.bisect_right(self.ts, s) - 1)
        return self.frames[i]["file"]

    def page(self, file, crop):
        key = (file, crop)
        if key not in self.cache:
            if len(self.cache) > 64:
                self.cache.clear()
            img = Image.open(os.path.join(self.work, "frames", file)).convert("RGB")
            if img.size != (self.fw, self.fh):
                img = img.resize((self.fw, self.fh), Image.LANCZOS)
            fw, fh = self.fw, self.fh
            if crop != (0, 0, fw, fh):
                l, t, w, h = crop
                img = img.crop((l, t, l + w, t + h)).resize((W, PAGE_H), Image.LANCZOS)
            elif img.size != (W, PAGE_H):
                img = img.resize((W, PAGE_H), Image.LANCZOS)
            self.cache[key] = img
        return self.cache[key]


def live_frame(part, u, fr, view, fw, fh):
    s, start, k = source_time(part, u)
    crop = zoom_at(part, s, view, fw, fh)
    page = fr.page(fr.at(s), crop)
    # A short cross-fade where a cut-out was left out.
    if k > 0 and u - start < XFADE_S:
        before = part["intervals"][k - 1][1]
        old = fr.page(fr.at(before), zoom_at(part, before, view, fw, fh))
        page = Image.blend(old, page, smooth((u - start) / XFADE_S))
    caption = ""
    for t, text in part["caps"]:
        if t <= s:
            caption = text
    img = Image.new("RGB", (W, H), PAPER)
    img.paste(page, (0, 0))
    img.paste(bar(f"{part['n']} / 7", caption, part["note"]), (0, BAR_Y))
    return img, (fr.at(s), crop, caption, k, round((u - start) / XFADE_S, 2) if k > 0 and u - start < XFADE_S else None)


def faded(img, part, u):
    a = min(1.0, u / FADE_S, (part["dur"] - u) / FADE_S)
    if a >= 1:
        return img, 1.0
    a = round(max(0.0, a), 2)
    return Image.blend(Image.new("RGB", (W, H), PAPER), img, a), a


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "allowit-zcash-owner-flow.mp4"))
    ap.add_argument("--crf", default="21")
    ap.add_argument("--stills", help="write one PNG from the middle of every part into this directory, and no video")
    ap.add_argument("--narration", action="store_true",
                    help="render the silent video to <work>/silent.mp4, then voice narration.md over it into --out (see narrate.py)")
    args, rest = ap.parse_known_args()
    if rest and not args.narration:
        ap.error(f"unrecognized arguments: {' '.join(rest)}")
    tl, frames, facts = load(args.work)
    view = tl["view"]
    fw, fh = round(view["width"] * view["dpr"]), round(view["height"] * view["dpr"])
    fr = Frames(args.work, frames, fw, fh)
    parts = plan(tl, facts, narrated=args.narration or bool(args.stills))
    video_out = os.path.join(args.work, "silent.mp4") if args.narration else args.out
    total = sum(p["dur"] for p in parts)
    print(f"{len(parts)} parts, {total:.1f} s, {len(frames)} source frames")
    for p in parts:
        print(f"  {p['name']:8s} {p['dur']:6.1f} s")

    def render(p, u):
        if p["kind"] == "card":
            return faded(p["img"], p, u)
        img, key = live_frame(p, u, fr, view, fw, fh)
        out, a = faded(img, p, u)
        return out, (key, a)

    if args.stills:
        os.makedirs(args.stills, exist_ok=True)
        for p in parts:
            if p["kind"] == "live":
                # the middle of the scene, and a moment under each caption
                marks = [p["dur"] / 2]
                for t, _ in p["caps"]:
                    acc = 0.0
                    for a, b in p["intervals"]:
                        if a <= t + 1.5 <= b:
                            marks.append(acc + (t + 1.5 - a))
                        acc += b - a
                for m, u in enumerate(marks):
                    render(p, min(u, p["dur"] - 0.01))[0].save(os.path.join(args.stills, f"{p['name']}-{m:02d}.png"))
            else:
                render(p, p["dur"] / 2)[0].save(os.path.join(args.stills, f"{p['name']}.png"))
        print(f"stills in {args.stills}")
        return

    cmd = ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
           "-c:v", "libx264", "-preset", "medium", "-threads", THREADS, "-crf", args.crf, "-tune", "stillimage", "-pix_fmt", "yuv420p",
           "-r", str(FPS), "-movflags", "+faststart", "-an", video_out]
    ff = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    n = 0
    for p in parts:
        frames_here = round(p["dur"] * FPS)
        last_key, last_bytes = None, None
        for k in range(frames_here):
            u = k / FPS
            if p["kind"] == "card":
                a = round(max(0.0, min(1.0, u / FADE_S, (p["dur"] - u) / FADE_S)), 2)
                key = ("card", a)
            else:
                key = None
            if key is not None and key == last_key:
                ff.stdin.write(last_bytes)
            else:
                img, rkey = render(p, u)
                key = key if key is not None else rkey
                if key == last_key:
                    data = last_bytes
                else:
                    data = img.tobytes()
                ff.stdin.write(data)
                last_key, last_bytes = key, data
            n += 1
        print(f"  {p['name']} done ({n} frames)")
    ff.stdin.close()
    if ff.wait() != 0:
        sys.exit("ffmpeg failed")
    print(f"wrote {video_out}: {n} frames, {n / FPS:.1f} s")
    if args.narration:
        import narrate
        narrate.main(["--work", args.work, "--video", video_out, "--out", args.out] + rest)


if __name__ == "__main__":
    main()
