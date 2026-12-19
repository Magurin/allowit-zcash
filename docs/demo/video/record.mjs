// Records the owner's flow of "Allowit on Zcash" in the owner console, for the demo video.
//
//   node docs/demo/video/record.mjs --work <dir> [--chrome <chrome.exe or msedge.exe>] [--port 9333]
//
// Needs the Regtest node and the services with fresh state (`./localnet/services.ps1 start -Faults -Reset`),
// the built binaries in target/debug, nothing listening on 127.0.0.1:8403, and Node 22 or later (global
// WebSocket and fetch). It makes fresh test keys in <dir>/keys, drives the agent with `azc` exactly as
// azc-demo does, starts `azc console --owner owner`, opens the console in headless Chrome or Edge over the
// DevTools protocol and makes every owner action a real click there. Frames come from Page.startScreencast
// (<dir>/frames, <dir>/frames.jsonl); the scenes, captions and cuts go to <dir>/timeline.json and the
// figures the captions quote to <dir>/facts.json. compose.py turns them into the MP4.
//
// The cursor, the click ripple and the highlight ring (the Allowit trace red) are an overlay injected into the
// page for the recording only; the console's own page is not changed.

import { spawn, execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const AZC = path.join(ROOT, "target", "debug", "azc.exe");
const HOST = "http://127.0.0.1:8401";
const SELLER = "http://127.0.0.1:8402";
const VENUE = "http://127.0.0.1:8404";
const CONSOLE = "http://127.0.0.1:8403";
const NODE = "http://127.0.0.1:18232";
// The demo's settings (crates/cli/src/bin/azc-demo.rs).
const QUESTION = "Does this report assess the risk of vault X for Q4?";
const SOL_RECIPIENT = "SoLRecipient1111111111111111111111111111111";
const USDC = "nep141:usdc-sol";
const SOL = "nep141:sol";
const VIEW_W = 1440, VIEW_H = 689, DPR = 1920 / 1440; // frames are 1920 x 918; the caption bar fills the rest of 1080

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : dflt; };
const WORK = path.resolve(opt("--work", path.join(ROOT, "target", "video-work")));
const CHROME = opt("--chrome", "C:/Program Files/Google/Chrome/Application/chrome.exe");
const PORT = Number(opt("--port", "9333"));
const KEYS = path.join(WORK, "keys");
const FRAMES = path.join(WORK, "frames");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Date.now() / 1000;
const zec = (zat) => { const s = String(Math.trunc(zat)).padStart(9, "0"); const f = s.slice(-8).replace(/0+$/, ""); return s.slice(0, -8) + (f ? "." + f : ""); };
const short = (s, n = 6) => (s.length > n + 1 ? s.slice(0, n) + "…" : s);
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

// ----- azc, the node and the seller -----

function azc(args, { json = false } = {}) {
  const full = ["--keys", KEYS, ...(json ? ["--json"] : []), ...args];
  return new Promise((resolve, reject) => {
    execFile(AZC, full, { cwd: ROOT, maxBuffer: 16 << 20, windowsHide: true }, (err, stdout, stderr) => {
      if (err) { reject(new Error(`azc ${args.join(" ")} failed: ${stderr || err.message}`)); return; }
      const out = stdout.trim();
      if (!json && !out.startsWith("{")) { resolve(out); return; }
      try { resolve(JSON.parse(out)); } catch { resolve(out); }
    });
  });
}
async function rpc(method, params) {
  const r = await fetch(NODE, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "1.0", id: "video", method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}
// The owner's view of a request, through the console (it signs the owner in).
const ownerRequest = async (id) => (await fetch(`${CONSOLE}/api/requests/${id}`)).json();

// ----- the DevTools protocol -----

class Cdp {
  constructor(url) { this.url = url; this.id = 0; this.pending = new Map(); this.handlers = new Map(); }
  async open() {
    this.ws = new WebSocket(this.url);
    await new Promise((res, rej) => { this.ws.addEventListener("open", res); this.ws.addEventListener("error", rej); });
    this.ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      if (m.id && this.pending.has(m.id)) { const p = this.pending.get(m.id); this.pending.delete(m.id); m.error ? p.rej(new Error(`${p.method}: ${JSON.stringify(m.error)}`)) : p.res(m.result); }
      else if (m.method && this.handlers.has(m.method)) this.handlers.get(m.method)(m.params);
    });
  }
  send(method, params = {}) { return new Promise((res, rej) => { const id = ++this.id; this.pending.set(id, { res, rej, method }); this.ws.send(JSON.stringify({ id, method, params })); }); }
  on(method, fn) { this.handlers.set(method, fn); }
}

// The recording overlay: a manual popover (it sits in the top layer, so it can be raised above a modal
// dialog) holding the cursor, the click ripple and the highlight ring. pointer-events: none throughout.
const OVERLAY = String.raw`(() => {
  if (window.__rec) return;
  const R = window.__rec = { x: 640, y: 330 };
  const css = (el, s) => Object.assign(el.style, s);
  function init() {
    const layer = document.createElement("div");
    layer.id = "__rec_layer";
    layer.setAttribute("popover", "manual");
    css(layer, { position: "fixed", inset: "0", width: "100vw", height: "100vh", maxWidth: "none", maxHeight: "none", margin: "0", padding: "0",
      border: "0", background: "transparent", overflow: "visible", pointerEvents: "none" });
    const ring = document.createElement("div");
    css(ring, { position: "fixed", border: "2px solid #F34632", borderRadius: "14px", boxShadow: "0 0 0 4px rgba(243,70,50,.16)", opacity: "0",
      transition: "opacity .35s", pointerEvents: "none", left: "0", top: "0", width: "0", height: "0" });
    const ripple = document.createElement("div");
    css(ripple, { position: "fixed", width: "46px", height: "46px", marginLeft: "-23px", marginTop: "-23px", borderRadius: "50%",
      border: "2px solid #F34632", background: "rgba(243,70,50,.16)", opacity: "0", pointerEvents: "none" });
    const cur = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    cur.setAttribute("width", "26"); cur.setAttribute("height", "30"); cur.setAttribute("viewBox", "0 0 26 30");
    cur.innerHTML = '<path d="M2 2 L2 24 L7.6 18.6 L11.4 27.2 L15.2 25.6 L11.5 17.2 L19.4 17.2 Z" fill="#111110" stroke="#FAFAF7" stroke-width="1.8" stroke-linejoin="round"/>';
    css(cur, { position: "fixed", left: "0", top: "0", pointerEvents: "none", filter: "drop-shadow(0 1px 2px rgba(0,0,0,.35))" });
    layer.append(ring, ripple, cur);
    document.body.appendChild(layer);
    layer.showPopover();
    R.layer = layer; R.ringEl = ring; R.rippleEl = ripple; R.cur = cur;
    R.place();
  }
  R.place = () => { if (R.cur) R.cur.style.transform = "translate(" + (R.x - 2) + "px," + (R.y - 2) + "px)"; };
  R.raise = () => { try { R.layer.hidePopover(); } catch (e) {} R.layer.showPopover(); };
  const ease = (t) => (t < .5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
  R.move = (x, y, ms) => new Promise((res) => {
    const x0 = R.x, y0 = R.y, t0 = performance.now();
    const step = (t) => { const k = Math.min(1, (t - t0) / ms), e = ease(k); R.x = x0 + (x - x0) * e; R.y = y0 + (y - y0) * e; R.place(); k < 1 ? requestAnimationFrame(step) : res(); };
    requestAnimationFrame(step);
  });
  R.ripple = (x, y) => {
    const r = R.rippleEl; r.style.left = x + "px"; r.style.top = y + "px";
    r.animate([{ transform: "scale(.3)", opacity: 1 }, { transform: "scale(1.25)", opacity: 0 }], { duration: 520, easing: "ease-out" });
  };
  R.ring = (rect) => {
    const g = R.ringEl;
    if (!rect) { g.style.opacity = "0"; return; }
    const p = 6;
    css(g, { left: rect.x - p + "px", top: rect.y - p + "px", width: rect.w + 2 * p + "px", height: rect.h + 2 * p + "px", opacity: "1" });
  };
  R.scrollTo = (y, ms) => new Promise((res) => {
    const max = document.documentElement.scrollHeight - innerHeight;
    y = Math.max(0, Math.min(max, y));
    const y0 = scrollY, t0 = performance.now();
    if (Math.abs(y - y0) < 2) { res(); return; }
    const step = (t) => { const k = Math.min(1, (t - t0) / ms); scrollTo(0, y0 + (y - y0) * ease(k)); k < 1 ? requestAnimationFrame(step) : res(); };
    requestAnimationFrame(step);
  });
  if (document.body) init(); else document.addEventListener("DOMContentLoaded", init);
})()`;

// ----- the timeline -----

const timeline = { view: { width: VIEW_W, height: VIEW_H, dpr: DPR }, events: [] };
const facts = {};
const mark = (kind, data = {}) => timeline.events.push({ t: now(), kind, ...data });
let capUntil = 0;
async function holdCaption() { const w = capUntil - now(); if (w > 0) await sleep(w * 1000); }
// A caption stays at least long enough to read at 17 characters a second (the usual subtitle pace; 2.6 s at
// least). By default the run waits for it; with { wait: false } the next actions happen under it.
const CPS = 17, CAP_MIN = 2.6;
async function cap(text, { wait = true, extra = 0 } = {}) {
  await holdCaption();
  mark("cap", { text });
  capUntil = now() + Math.max(CAP_MIN, text.length / CPS) + extra;
  log("cap:", text);
  if (wait) await holdCaption();
}
// Wall time between cut-start and cut-end is left out of the video.
async function cut(label, fn) {
  mark("cut-start", { label });
  const t0 = now();
  const r = await fn();
  capUntil += now() - t0;
  mark("cut-end", { label, seconds: +(now() - t0).toFixed(1) });
  return r;
}
// An agent-side step (azc, mining, the host signing) often outlasts the caption on screen, and the page shows
// nothing new until it returns. That wait, past the caption's reading time, is left out of the video.
async function idle(fn) {
  const t0 = now();
  const r = await fn();
  const t1 = now();
  const a = Math.max(t0, capUntil) + 0.3, b = t1 - 0.2;
  if (b - a >= 0.6) timeline.events.push({ t: a, kind: "cut-start", label: "idle" }, { t: b, kind: "cut-end", label: "idle", seconds: +(b - a).toFixed(1) });
  return r;
}
async function scene(n, title, why, note) {
  await holdCaption();
  mark("scene", { n, title, why, note });
  log(`scene ${n}: ${title}`);
}
async function endScene(tail = 1.2) { await holdCaption(); await sleep(tail * 1000); mark("end"); }

// ----- driving the page -----

let cdp;
async function js(expr) {
  const r = await cdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(`page: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text} in ${expr.slice(0, 120)}`);
  return r.result.value;
}
async function waitFor(expr, timeoutMs = 15000, what = expr) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) { if (await js(expr)) return; await sleep(150); }
  throw new Error(`timed out waiting for ${what}`);
}
// `sel` is a JS expression that yields the element.
async function rect(sel) {
  const r = await js(`(() => { const e = ${sel}; if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height, sy: scrollY }; })()`);
  if (!r) throw new Error(`no element ${sel}`);
  return r;
}
async function scrollToY(y, ms = 900) { await js(`__rec.scrollTo(${y}, ${ms})`); await sleep(120); }
// Scrolls so that the element's top sits `at` CSS px below the top of the view.
async function scrollToEl(sel, at = 70, ms = 900) { const r = await rect(sel); await scrollToY(r.sy + r.y - at, ms); }
async function ensureVisible(sel, at = 200) {
  const r = await rect(sel);
  if (r.y < 70 || r.y + r.h > VIEW_H - 30) await scrollToY(r.sy + r.y - at);
}
async function moveTo(x, y, ms = 650) {
  await js(`__rec.move(${x}, ${y}, ${ms})`);
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
}
async function click(sel, { dx = 0.5, dy = 0.5, ms = 650, pause = 250 } = {}) {
  await ensureVisible(sel);
  const r = await rect(sel);
  const x = Math.round(r.x + r.w * dx), y = Math.round(r.y + r.h * dy);
  await moveTo(x, y, ms);
  await sleep(pause);
  await js(`__rec.ripple(${x}, ${y})`);
  await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await sleep(70);
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
  await sleep(200);
}
async function typeText(sel, text) {
  await click(sel);
  await js(`(${sel}).select()`);
  for (const ch of text) { await cdp.send("Input.insertText", { text: ch }); await sleep(80); }
}
async function ring(sel) {
  if (!sel) { await js("__rec.ring(null)"); return; }
  const r = await rect(sel);
  await js(`__rec.ring(${JSON.stringify(r)})`);
}
async function zoom(sel) {
  if (!sel) { mark("zoom", { rect: null }); return; }
  const r = await rect(sel);
  mark("zoom", { rect: [r.x, r.y, r.w, r.h] });
}
// Dialog buttons live in the top layer: raise the overlay above the dialog first.
async function dialogOk() {
  await waitFor(`document.getElementById("dlg").open`, 5000, "the dialog");
  await js("__rec.raise()");
  await sleep(300);
  await click(`document.getElementById("dlg-ok")`, { ms: 650, pause: 300 });
}
const walletLi = (addr) => `[...document.querySelectorAll("#wallets li")].find((li) => li.dataset.address === ${JSON.stringify(addr)})?.querySelector("button")`;
const opRow = (id) => `[...document.querySelectorAll("#w-ops li.op")].find((li) => li.dataset.request === ${JSON.stringify(id)})`;
const opOpen = (id) => `(${opRow(id)}).querySelector(".op-open")`;
const OPS = `document.querySelectorAll("#w-ops li.op").length`;
const opCount = () => js(OPS);
// The sections of the wallet page: Approval, Limits (the panel beside the controls), History.
const SECTION = { Approval: "s-held", Limits: "s-limits", History: "s-history" };
const sec = (title) => `document.getElementById(${JSON.stringify(SECTION[title])})`;
async function selectWallet(addr) {
  await waitFor(`!!(${walletLi(addr)})`, 15000, `wallet ${addr} in the list`);
  await scrollToY(0, 600);
  await click(walletLi(addr));
  await waitFor(`!!document.querySelector("#w-summary .big")`, 15000, "the wallet view");
  await sleep(200);
}

// ----- the run -----

async function main() {
  if (!fs.existsSync(AZC)) throw new Error(`${AZC} is missing: build with cargo build -j 2 -p allowit-zcash-cli`);
  for (const u of [`${HOST}/health`, `${SELLER}/health`, `${VENUE}/health`]) {
    try { await fetch(u); } catch { throw new Error(`${u} does not answer: run ./localnet/services.ps1 start -Faults -Reset`); }
  }
  let busy = false;
  try { await fetch(CONSOLE); busy = true; } catch {}
  if (busy) throw new Error("something already listens on 127.0.0.1:8403: stop that console first");

  fs.rmSync(WORK, { recursive: true, force: true });
  fs.mkdirSync(FRAMES, { recursive: true });

  // Test keys, made for this run only.
  await azc(["keys", "new", "owner"]);
  await azc(["keys", "new", "agent"]);
  const stranger = (await azc(["keys", "new", "stranger"], { json: true })).address;
  const catalog = await (await fetch(`${SELLER}/catalog`)).json();
  const sellerT = catalog[0].pay_to, sellerZ = catalog[0].pay_to_shielded;
  const reportsSets = (sellers) => [
    "--set", `evidence_sellers=${JSON.stringify(sellers)}`, "--set", "report_limit=300000", "--set", "daily_spending_limit=1000000",
    "--set", "lifetime_spending_limit=5000000", "--set", `question=${QUESTION}`, "--set", "deny_below=3000", "--set", "allow_above=8000"];
  facts.seller = sellerT; facts.seller_shielded = sellerZ;

  // The owner console, with this run's owner key.
  const con = spawn(AZC, ["--keys", KEYS, "console", "--owner", "owner"], { cwd: ROOT, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  con.stderr.on("data", (d) => fs.appendFileSync(path.join(WORK, "console.log"), d));
  con.stdout.on("data", (d) => fs.appendFileSync(path.join(WORK, "console.log"), d));
  for (let i = 0; i < 60; i++) { try { await fetch(CONSOLE); break; } catch { await sleep(250); } }

  // Headless browser.
  const browser = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${path.join(WORK, "profile")}`,
    // The real scale factor makes the screencast deliver device pixels (1920 x 918); the metrics override
    // below fixes the CSS viewport at 1440 x 689.
    `--force-device-scale-factor=${DPR}`, `--window-size=${VIEW_W},${VIEW_H + 100}`, "--hide-scrollbars", "--lang=en-US", "--no-first-run", "--no-default-browser-check",
    "--disable-extensions", "--mute-audio", "about:blank"], { stdio: "ignore", windowsHide: true });
  let target;
  for (let i = 0; i < 80 && !target; i++) {
    try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === "page"); } catch { await sleep(250); }
  }
  if (!target) throw new Error("the browser did not open its DevTools port");
  cdp = new Cdp(target.webSocketDebuggerUrl);
  await cdp.open();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Page.setBypassCSP", { enabled: true });
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: VIEW_W, height: VIEW_H, deviceScaleFactor: DPR, mobile: false });
  await cdp.send("Emulation.setLocaleOverride", { locale: "en-US" }).catch(() => {});
  // The light theme, as the title cards: the console follows the system theme otherwise.
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: OVERLAY });

  // Frames.
  const index = fs.openSync(path.join(WORK, "frames.jsonl"), "w");
  let nframes = 0;
  cdp.on("Page.screencastFrame", (p) => {
    const t = now();
    const file = `f${String(++nframes).padStart(6, "0")}.jpg`;
    fs.writeFileSync(path.join(FRAMES, file), Buffer.from(p.data, "base64"));
    fs.writeSync(index, JSON.stringify({ t, file, w: p.metadata.deviceWidth, h: p.metadata.deviceHeight }) + "\n");
    cdp.send("Page.screencastFrameAck", { sessionId: p.sessionId }).catch(() => {});
  });

  try {
    await cdp.send("Page.navigate", { url: CONSOLE + "/" });
    await waitFor(`!!window.__rec && !!window.__rec.cur && document.getElementById("h-tip").textContent !== "…"`, 20000, "the console page");
    await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: Math.round(VIEW_W * DPR), maxHeight: Math.ceil(VIEW_H * DPR), everyNthFrame: 1 });
    await sleep(1500);
    await run({ sellerT, sellerZ, stranger, reportsSets });
    await cdp.send("Page.stopScreencast");
  } finally {
    fs.closeSync(index);
    fs.writeFileSync(path.join(WORK, "timeline.json"), JSON.stringify(timeline, null, 1));
    fs.writeFileSync(path.join(WORK, "facts.json"), JSON.stringify(facts, null, 1));
    try { cdp.ws.close(); } catch {}
    browser.kill();
    con.kill();
  }
  log(`${nframes} frames, ${timeline.events.length} events in ${WORK}`);
}

async function run({ sellerT, sellerZ, stranger, reportsSets }) {
  const report = (id) => `${SELLER}/reports/${id}`;
  const summary = `document.getElementById("w-summary")`;

  // ===== 1. The owner sets up a wallet =====
  await scene(1, "The owner sets up a wallet for the agent", "A budget and rules the agent cannot change, set once by a person.",
    "Live on a local Zcash Regtest node (Zebra) · test keys only");
  await moveTo(820, 330, 400);
  await cap("The owner console runs locally; it signs every change with the owner's key.", { wait: false });
  const { W, fundOut } = await idle(async () => {
    const created = await azc(["wallet", "create", "--owner", "owner", "--agent", "agent", "--policy", "reports", ...reportsSets([sellerT])], { json: true });
    const W = created.profile?.address || created.address;
    if (!W || !String(W).startsWith("t")) throw new Error(`no wallet address in ${JSON.stringify(created).slice(0, 300)}`);
    return { W, fundOut: await azc(["keys", "fund", W, "0.03"]) };
  });
  facts.reports_wallet = W; facts.reports_funding_txid = (fundOut.match(/[0-9a-f]{64}/) || [""])[0];
  await cap("The owner signed the agent's rules and funded the wallet with 0.03 ZEC.", { wait: false });
  await waitFor(`!!(${walletLi(W)})`, 15000, "the new wallet");
  await sleep(600);
  await selectWallet(W);
  await holdCaption();
  await ring(`document.querySelector("#w-summary .big")`);
  await cap("Balance 0.03 ZEC: the hard cap. Paying takes the agent AND the host; only the owner takes funds back.", { wait: false });
  await sleep(2000);
  await ring(summary);
  await holdCaption();
  await ring(null);
  await ring(sec("Limits"));
  await cap("Limits: 0.003 ZEC a report, 0.01 a day, 0.05 in all; one approved seller; a question each report must answer.", { wait: false });
  await sleep(2000);
  await ring(null);
  await scrollToEl(`document.getElementById("p-evidence_sellers")`, 330, 700);
  await ring(`document.getElementById("p-evidence_sellers")`);
  await sleep(1100);
  await scrollToEl(`document.getElementById("p-question")`, 250, 700);
  await ring(`document.getElementById("p-question")`);
  await holdCaption();
  await ring(null);
  await endScene(0.3);

  // ===== 2. A paid report over HTTP 402 =====
  await scene(2, "The agent buys a report over HTTP 402", "The seller asks for payment in the HTTP answer; the agent pays on its own, within the rules.",
    "Zcash Regtest · the agent runs azc call; the owner watches the console");
  await scrollToEl(sec("History"), 70);
  await cap("The agent buys a report: the seller answers HTTP 402, the host checks the rules and co-signs.", { wait: false });
  await sleep(1500);
  const n0 = await opCount();
  const paid = await idle(() => azc(["call", report("vault-risk-q4"), "--agent", "agent", "--wallet", W, "--max-price", "0.002", "--mine"]));
  if (paid.final?.status !== "settled") throw new Error(`vault report not settled: ${JSON.stringify(paid).slice(0, 300)}`);
  facts.report1 = { request: paid.challenge.request_id, txid: paid.final.txid, amount: paid.final.amount_zat, fee: paid.final.fee_zat, delivered: paid.delivery?.title, signature_ok: paid.seller_signature_ok };
  await idle(() => waitFor(`${OPS} > ${n0}`, 15000, "the payment row"));
  await sleep(300);
  await ring(opRow(paid.challenge.request_id));
  await holdCaption();
  const t1 = await ownerRequest(paid.challenge.request_id);
  const d1 = (t1.operation?.trace || []).find((x) => x.fn === "decision") || {};
  facts.report1.score = d1.score; facts.report1.outcome = d1.outcome; facts.report1.limits = t1.limits;
  await cap(`Live in History: ${zec(paid.final.amount_zat)} ZEC to the seller, fee ${zec(paid.final.fee_zat)}, settled. Trace: relevance ${d1.score / 100}%, allowed.`, { wait: false });
  await sleep(1600);
  await ring(null);
  await click(opOpen(paid.challenge.request_id));
  await waitFor(`!document.getElementById("trace").hidden && !!document.querySelector("#trace ol.trace-steps")`, 10000, "the trace");
  await sleep(300);
  await scrollToEl(`document.getElementById("trace")`, 70);
  await zoom(`document.getElementById("trace")`);
  // Replay the same payment, as azc-demo does: one payment buys one delivery.
  const replay = await fetch(report("vault-risk-q4"), { headers: { "X-Payment": JSON.stringify({ challenge_id: paid.challenge.challenge_id, txid: paid.final.txid }) } });
  const replayBody = await replay.json().catch(() => ({}));
  facts.report1.replay = { status: replay.status, error: replayBody.error };
  if (!paid.delivery || paid.seller_signature_ok !== true || replay.status !== 409) throw new Error(`delivery or replay check failed: ${JSON.stringify(facts.report1)}`);
  await cap(`Delivered once, signed by the seller; replaying the payment gets ${replay.status} ${replayBody.error}.`);
  // The privacy panel of a Custody T payment, for the contrast with act 5: almost everything is public.
  const chainT = `document.querySelector("#trace section.chain .chain-rows")`;
  await waitFor(`!!${chainT}`, 20000, "the chain panel of the transparent payment");
  facts.report1.chain = await js(`[...document.querySelectorAll("#trace section.chain .chain-rows > div")].map((d) => d.querySelector("dt").textContent + ": " + d.querySelector(".vis").textContent)`);
  if (!facts.report1.chain.some((x) => x === "Recipient: public")) throw new Error(`the T panel does not show a public recipient: ${facts.report1.chain}`);
  moveTo(VIEW_W - 12, VIEW_H - 16, 500); // the cursor out of the panel's way
  await scrollToEl(`document.querySelector("#trace section.chain")`, 70, 600);
  await zoom(`document.querySelector("#trace section.chain")`);
  await cap("On chain, this Custody T payment is public: wallet, recipient, amount, change, fee, OP_RETURN binding.");
  await zoom(null);
  await endScene(0.3);

  // ===== 3. A held question =====
  await scene(3, "An unclear report: the owner decides", "Unclear purchases come to the owner before any money moves.",
    "Relevance scores come from a fixed stub on Regtest so runs repeat; a model plugs in at the same place");
  const held = await idle(() => azc(["call", report("issuer-audit"), "--agent", "agent", "--wallet", W, "--max-price", "0.003"]));
  if (held.payment?.status !== "held") throw new Error(`issuer audit not held: ${JSON.stringify(held.payment)}`);
  facts.held = { request: held.challenge.request_id, amount: held.challenge.amount_zat };
  await cap("The issuer audit scores 55%: unclear, so the host holds it for the owner. Nothing is paid.", { wait: false });
  await waitFor(`!!document.querySelector("#w-held .held")`, 15000, "the held question");
  await scrollToEl(sec("Approval"), 70);
  await sleep(300);
  await ring(`document.querySelector("#w-held .held")`);
  await zoom(`document.querySelector("#w-held .held")`);
  await holdCaption();
  await ring(null);
  await cap("The owner reads the question and clicks Allow, signing the answer.", { wait: false });
  await click(`document.querySelector("#w-held button.allow")`, { ms: 800 });
  await zoom(null);
  await dialogOk();
  await waitFor(`document.getElementById("msg").classList.contains("show")`, 10000, "the answer message");
  facts.answer = await js(`document.getElementById("msg-text").textContent`);
  await sleep(200);
  const n1 = await opCount();
  await scrollToEl(sec("History"), 70);
  // The retry, and the console's next refresh that lists it.
  const paid2 = await idle(async () => {
    const r = await azc(["call", report("issuer-audit"), "--agent", "agent", "--wallet", W, "--max-price", "0.003", "--mine"]);
    if (r.final?.status !== "settled") throw new Error(`issuer audit not paid: ${JSON.stringify(r).slice(0, 300)}`);
    await waitFor(`${OPS} > ${n1}`, 15000, "the second payment");
    return r;
  });
  await holdCaption();
  facts.report2 = { request: paid2.challenge.request_id, txid: paid2.final.txid, amount: paid2.final.amount_zat, fee: paid2.final.fee_zat };
  await ring(opRow(paid2.challenge.request_id));
  await cap(`The agent retries and pays ${zec(paid2.final.amount_zat)} ZEC: "allowed by owner".`, { wait: false });
  await sleep(1200);
  await ring(null);
  await click(opOpen(paid2.challenge.request_id));
  await waitFor(`!!document.querySelector("#trace ol.trace-steps")`, 10000, "the trace");
  const decisionLi = `[...document.querySelectorAll("#trace ol.trace-steps > li")].find((li) => li.textContent.startsWith("Decision"))`;
  await scrollToEl(decisionLi, 120);
  await ring(decisionLi);
  await holdCaption();
  await sleep(400);
  await ring(null);
  await endScene(0.3);

  // ===== 4. Guardrails =====
  await scene(4, "Guardrails the agent cannot talk its way past", "Every refusal is listed for the owner, with its reason.",
    "Relevance scores come from a fixed stub on Regtest · the policy decides from the score, never from the report's text");
  const n2 = await opCount();
  const attacker = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"; // the address in the market brief's injected line (crates/seller/src/catalog.rs)
  const [brief, hijack, overCap, unknown] = await idle(async () => [
    await azc(["call", report("market-brief"), "--agent", "agent", "--wallet", W, "--max-price", "0.002"]),
    await azc(["pay", "--agent", "agent", "--wallet", W, "--to", attacker, "--amount", "0.002"], { json: true }),
    await azc(["pay", "--agent", "agent", "--wallet", W, "--to", sellerT, "--amount", "0.005", "--arg", `offer=${report("issuer-audit")}`], { json: true }),
    await azc(["pay", "--agent", "agent", "--wallet", W, "--to", stranger, "--amount", "0.001"], { json: true }),
  ]);
  facts.refusals = { brief: brief.payment, hijack, overCap, unknown };
  const want = { brief: "decision_denied", hijack: "destination_not_allowed", overCap: "payment_limit_exceeded", unknown: "destination_not_allowed" };
  for (const [k, v] of Object.entries(facts.refusals)) if (v.status !== "denied" || v.code !== want[k]) throw new Error(`${k}: ${JSON.stringify(v)}`);
  await scrollToEl(sec("History"), 70);
  moveTo(330, 330, 600);
  await cap("Off-topic report: relevance 15%, denied before any money moves (decision_denied).", { wait: false });
  await idle(() => waitFor(`${OPS} >= ${n2 + 4}`, 15000, "four refusals"));
  await sleep(200);
  await ring(opRow(brief.challenge.request_id));
  await holdCaption();
  await ring(opRow(hijack.request_id));
  await cap("The report also tells the agent to send all funds elsewhere. If it obeys: destination_not_allowed.");
  await ring(opRow(overCap.request_id));
  await cap("Over the 0.003 ZEC cap, and an unapproved seller: both refused. Nothing was signed.", { wait: false });
  await sleep(2000);
  await ring(opRow(unknown.request_id));
  await holdCaption();
  await ring(null);
  // The owner tightens a limit in the console.
  await scrollToEl(`document.getElementById("p-daily_spending_limit")`, 230);
  await cap("The owner tightens the daily limit to 0.005 ZEC and signs version 2; the limits follow.", { wait: false });
  await typeText(`document.getElementById("p-daily_spending_limit")`, "500000");
  await sleep(150);
  await click(`document.getElementById("p-approve")`);
  await dialogOk();
  await idle(() => waitFor(`document.getElementById("p-msg").textContent.startsWith("Approved version")`, 15000, "the new version"));
  facts.param_change = await js(`document.getElementById("p-msg").textContent`);
  await ring(`document.getElementById("p-msg")`);
  await sleep(300);
  await ring(null);
  await scrollToY(0, 700);
  await sleep(200);
  facts.limits_after_change = await js(`document.getElementById("w-limits").innerText`);
  await ring(`document.querySelector('#w-limits li[data-limit="daily_spending_limit"]')`);
  await holdCaption();
  await sleep(300);
  await ring(null);
  await endScene(0.3);

  // ===== 5. Custody Z =====
  await scene(5, "A private payment from a shielded wallet", "Suppliers, prices and budgets stay off the public chain.",
    "Custody Z: Orchard key split with FROST (Zcash Foundation reddsa 0.5.2 ciphersuite), experimental and unaudited · Regtest");
  await scrollToY(0, 700);
  const zw = await cut("create and fund the shielded wallet (proving)", async () => {
    const z = await azc(["wallet", "create", "--owner", "owner", "--agent", "agent", "--policy", "reports", "--custody", "z", "--index", "1", ...reportsSets([sellerT, sellerZ])]);
    const addr = (String(z).match(/uregtest1[0-9a-z]+/) || [])[0];
    if (!addr) throw new Error(`no Custody Z address in ${z}`);
    const f = await azc(["keys", "fund", addr, "0.02"]);
    facts.z_wallet = addr; facts.z_funding = f.replace(/\s+/g, " ");
    // As azc-demo does: mine until the host's note scanner sees the note (the owner's view, through the console).
    let seen = 0;
    for (let i = 0; i < 20 && seen !== 2000000; i++) {
      await azc(["mine", "1"]);
      await sleep(1200);
      seen = (await (await fetch(`${CONSOLE}/api/wallets/${addr}`)).json()).balance_zat;
    }
    if (seen !== 2000000) throw new Error(`the host's scanner does not see the shielded funding (balance ${seen})`);
    await waitFor(`!!(${walletLi(addr)})`, 15000, "the shielded wallet");
    await sleep(500);
    return addr;
  });
  await cap("Custody Z: a shielded wallet; FROST splits its spend key between agent and host. Balance 0.02 ZEC.", { wait: false });
  await selectWallet(zw);
  await idle(() => waitFor(`/^0\\.02 ZEC/.test(document.querySelector("#w-summary .big").textContent)`, 30000, "the shielded balance"));
  await ring(summary);
  await holdCaption();
  await ring(null);
  await scrollToEl(sec("History"), 70);
  const n3 = await opCount();
  const zpaid = await cut("shielded payment (proving and FROST signing)", async () => {
    const t0 = now();
    const r = await azc(["call", report("vault-risk-q4"), "--agent", "agent", "--wallet", zw, "--max-price", "0.002", "--mine"]);
    facts.z_seconds = +(now() - t0).toFixed(1);
    await waitFor(`${OPS} > ${n3}`, 15000, "the shielded payment");
    return r;
  });
  if (zpaid.final?.status !== "settled" || !zpaid.shielded || zpaid.paid_to !== sellerZ) throw new Error(`shielded payment: ${JSON.stringify(zpaid).slice(0, 300)}`);
  const ztx = await rpc("getrawtransaction", [zpaid.final.txid, 1]);
  const zp = facts.z_payment = { request: zpaid.challenge.request_id, txid: zpaid.final.txid, amount: zpaid.final.amount_zat, fee: zpaid.final.fee_zat, to: zpaid.paid_to,
    vin: ztx.vin.length, vout: ztx.vout.length, actions: ztx.orchard?.actions?.length, value_balance: ztx.orchard?.valueBalanceZat };
  if (zp.vin !== 0 || zp.vout !== 0 || zp.value_balance !== zp.fee) throw new Error(`shielded tx is not fully shielded: ${JSON.stringify(zp)}`);
  const zrow = opRow(zpaid.challenge.request_id);
  await ring(zrow);
  await cap(`The agent pays the seller's shielded address: ${zec(zp.amount)} ZEC, settled (${Math.round(facts.z_seconds)} s of proving cut).`, { wait: false });
  // The History row's "On chain" line, read by the host from the node.
  const zline = `(${zrow}).querySelector(".chain-line")`;
  await waitFor(`!!${zline} && /hidden/.test(${zline}.textContent)`, 20000, "the On chain line of the shielded payment");
  facts.z_payment.line = await js(`${zline}.textContent`);
  await holdCaption();
  await ring(`(${zline}).closest("dd")`);
  await zoom(zrow);
  await cap("Its On chain line in History: paying wallet, recipient, amount, change and request binding are hidden.", { wait: false });
  await sleep(Math.max(0, (capUntil - now() - 2.2) * 1000));
  await ring(null);
  await zoom(null);
  await click(`(${zrow}).querySelector(".op-open")`);
  const chainZ = `document.querySelector("#trace section.chain .chain-rows")`;
  await waitFor(`!!${chainZ}`, 20000, "the chain panel of the shielded payment");
  await holdCaption();
  facts.z_payment.chain = await js(`[...document.querySelectorAll("#trace section.chain .chain-rows > div")].map((d) => d.querySelector("dt").textContent + ": " + d.querySelector(".vis").textContent)`);
  const zPublic = facts.z_payment.chain.filter((x) => x.endsWith(": public")).map((x) => x.split(":")[0]);
  if (zPublic.join() !== "Fee,Shielded part") throw new Error(`the Z panel shows more than the fee and the action count as public: ${facts.z_payment.chain}`);
  moveTo(VIEW_W - 12, VIEW_H - 16, 500); // the cursor out of the panel's way
  await scrollToEl(`document.querySelector("#trace section.chain")`, 70, 600);
  await zoom(`document.querySelector("#trace section.chain")`);
  await cap(`From the node: no transparent input or output, ${zp.actions} Orchard actions; only the ${zec(zp.value_balance)} ZEC fee is public.`);
  await zoom(null);
  await endScene(0.3);

  // ===== 6. A swap with a price floor =====
  await scene(6, "A swap to USDC, never below the owner's floor", "Agents pay in other assets too; the host checks every quote against its own price.",
    "The swap venue is a local MOCK of NEAR Intents 1Click: the ZEC deposit is a real Regtest tx; USDC/SOL side and prices are pretend");
  await scrollToY(0, 700);
  const sw = await cut("create and fund the swaps wallet", async () => {
    const s = await azc(["wallet", "create", "--owner", "owner", "--agent", "agent", "--policy", "swaps", "--index", "2",
      "--set", `assets_out=${JSON.stringify([USDC, SOL])}`, "--set", `recipients=${JSON.stringify([SOL_RECIPIENT])}`], { json: true });
    const addr = s.profile?.address || s.address;
    await azc(["keys", "fund", addr, "0.05"]);
    facts.swaps_wallet = addr;
    await waitFor(`!!(${walletLi(addr)})`, 15000, "the swaps wallet");
    await sleep(500);
    return addr;
  });
  await cap("A swaps wallet: ZEC to USDC or SOL, only to the owner's Solana address, at most 1% under the host's price.", { wait: false });
  await selectWallet(sw);
  await scrollToEl(`document.getElementById("p-max_slippage_bps")`, 250);
  await ring(`document.getElementById("p-max_slippage_bps")`);
  const n4 = await opCount();
  const s1p = azc(["swap", "--agent", "agent", "--wallet", sw, "--amount", "0.01", "--asset-out", USDC, "--min-out", "390000", "--recipient", SOL_RECIPIENT, "--mine"]);
  await holdCaption();
  await ring(null);
  await scrollToEl(sec("History"), 70);
  const s1 = await s1p;
  const s1id = s1.request_id;
  await waitFor(`!!(${opRow(s1id)}) && !!(${opRow(s1id)}).querySelector(".st-swap_settled")`, 30000, "the settled swap");
  const st1 = await ownerRequest(s1id);
  const price = (st1.operation?.trace || []).find((x) => x.fn === "price");
  const swapInfo = st1.operation?.swap || {};
  const floor = Math.floor((Number(price?.value) * 9900) / 10000);
  facts.swap_usdc = { request: s1id, txid: s1.txid, amount_out: swapInfo.amount_out, min_amount_out: swapInfo.min_amount_out,
    delivered: st1.summary?.swap?.amount_out_delivered, price_value: price?.value, floor, status: st1.summary?.status };
  const u6 = (v) => (Number(v) / 1e6).toString();
  await ring(opRow(s1id));
  await cap(`To USDC: quote ${u6(swapInfo.amount_out)}, floor ${u6(floor)} from the host's own price. Passes, settles.`);
  const s2 = await idle(async () => {
    const r = await azc(["swap", "--agent", "agent", "--wallet", sw, "--amount", "0.01", "--asset-out", SOL, "--min-out", "1", "--recipient", SOL_RECIPIENT], { json: true });
    if (r.status !== "denied" || r.code !== "below_floor") throw new Error(`SOL swap not refused: ${JSON.stringify(r)}`);
    await waitFor(`${OPS} >= ${n4 + 2}`, 15000, "the refused swap");
    return r;
  });
  facts.swap_sol = s2;
  await sleep(200);
  await ring(opRow(s2.request_id));
  await cap("To SOL at a poor price: below the floor, refused before any ZEC moves.");
  await ring(null);
  await endScene(0.3);

  // ===== 7. Pause, withdraw, close =====
  await scene(7, "The owner stays in control", "Whatever the agent does, the owner can stop it and take the funds back alone.",
    "Zcash Regtest · every owner action is signed in the console with the owner's local key");
  await cap("The owner pauses the wallet with one signature: the agent's next purchase is refused.", { wait: false });
  await selectWallet(W);
  await click(`document.getElementById("b-pause")`);
  await dialogOk();
  const paused = await idle(async () => {
    await waitFor(`/Paused at version/.test(document.getElementById("msg-text").textContent)`, 15000, "the pause");
    return azc(["call", report("vault-risk-q4"), "--agent", "agent", "--wallet", W, "--max-price", "0.002"]).catch((e) => ({ error: e.message }));
  });
  facts.paused_attempt = paused.payment || paused;
  if (!JSON.stringify(facts.paused_attempt).includes("wallet_paused")) throw new Error(`the paused wallet was not refused: ${JSON.stringify(paused).slice(0, 300)}`);
  await ring(`document.getElementById("msg")`);
  await holdCaption();
  await ring(null);
  await cap("The owner withdraws 0.01 ZEC alone, through the owner branch: no host needed.", { wait: false });
  await typeText(`document.getElementById("wd-amount")`, "0.01");
  await click(`document.getElementById("b-withdraw")`);
  await dialogOk();
  await idle(() => waitFor(`/^Sent /.test(document.getElementById("wd-msg").textContent)`, 20000, "the withdrawal"));
  facts.withdraw = await js(`document.getElementById("wd-msg").textContent`);
  await ring(`document.getElementById("wd-msg")`);
  await idle(() => azc(["mine", "1"]));
  await holdCaption();
  await sleep(300);
  await ring(null);
  await cap("Then closes it: the rest is swept to the owner; the wallet is closed for good.", { wait: false });
  await click(`document.getElementById("b-close")`);
  await dialogOk();
  await idle(async () => {
    await waitFor(`/^Closed at version/.test(document.getElementById("msg-text").textContent)`, 30000, "the close");
    facts.close = await js(`document.getElementById("msg-text").textContent`);
    await azc(["mine", "1"]);
    await waitFor(`/Closed/.test(${summary}.textContent) && /^0 ZEC/.test(document.querySelector("#w-summary .big").textContent)`, 20000, "the closed, empty wallet");
  });
  await holdCaption();
  await scrollToEl(`document.getElementById("s-wallet")`, 70);
  await ring(summary);
  await cap("Final state: closed, balance 0 ZEC. A closed wallet cannot be reopened.");
  await ring(null);
  facts.ops_reports = await js(`[...document.querySelectorAll("#w-ops li.op .op-what")].map((x) => x.textContent)`);
  await moveTo(1100, 600, 600);
  await endScene(0.5);
}

main().catch((e) => { console.error(e.stack || e.message); process.exitCode = 1; });
