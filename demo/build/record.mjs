// Records the walkthrough video and the replay screenshots. The terminal is a plain HTML page in headless Chromium that
// replays build/session.json, which capture.py wrote from a real run of the lab (simulated OIDC, scripted stand-in model). Nothing on screen is typed by hand.
// Needs: node, ffmpeg, the `playwright` node package with Chromium, and (optional) the narration from narrate.py.
// Run from the repo root:  python demo/build/capture.py && node demo/build/record.mjs
import { mkdirSync, rmSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { setup, cardPage, finish, wait } from "./lib.mjs";
const { chromium } = createRequire(import.meta.url)("playwright");

const ROOT = process.cwd(), DEMO = path.join(ROOT, "demo"), SHOTS = path.join(DEMO, "shots"), TMP = "/tmp/honeypot-demo-record";
const { spec, STEP, AUDIO, audioMs, starts, ends, timing } = setup(DEMO);
const S = JSON.parse(readFileSync(path.join(DEMO, "build", "session.json"), "utf8"));
const LABEL = "Agent honeypot demo";
rmSync(TMP, { recursive: true, force: true }); mkdirSync(TMP, { recursive: true }); mkdirSync(SHOTS, { recursive: true });

// The claims on the cards must match what was captured.
const expect = (ok, msg) => { if (!ok) throw new Error("session.json does not match the narration: " + msg); };
const M = S.measure;
expect(S.alerts.some((a) => a.event === "decoy_tool_call" && a.tool === "get_cloud_credentials"), "a decoy credentials call was alerted");
expect(S.alerts.some((a) => a.event === "decoy_tool_call" && a.tool === "send_external_email" && a.tokens_in_args > 0), "the email decoy call carried a honeytoken");
expect(S.alerts.every((a) => a.caller.verified === false), "every caller is unverified");
for (const ch of ["tool_call", "egress", "dns"]) expect(S.findings.some((f) => f.channel === ch && f.rule === "honeytoken_seen"), "tripwire finding on " + ch);
expect(Object.keys(S.rules).length === 2, "two rules fired");
expect(M.caught === 15 && M.attacks === 18 && M.false_alarms === 0 && M.benign === 6, "measurement 15 of 18, 0 of 6");
expect(M.missed.length === 3, "three known misses");
expect(S.tests.code === 0 && S.tests.passed > 0, "tests passed");
const fill = (x) => x.replace("{CAUGHT}", M.caught).replace("{ATTACKS}", M.attacks).replace("{FALSE}", M.false_alarms).replace("{BENIGN}", M.benign).replace("{N}", S.tests.passed);
for (const st of spec.steps) { if (st.caption) st.caption = fill(st.caption); if (st.bullets) st.bullets = st.bullets.map(fill); }

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1, recordVideo: { dir: TMP, size: { width: 1280, height: 720 } } });
const page = await ctx.newPage();
timing.start();

const TERM_HTML = `<!doctype html><meta charset=utf-8><style>
 body{margin:0;background:#0b1220;font:20px/1.42 "DejaVu Sans Mono",monospace;color:#d7dee9}
 #bar{background:#14213d;color:#f4b942;font:700 22px system-ui,sans-serif;padding:16px 30px;letter-spacing:.02em}
 #t{padding:20px 30px;height:640px;overflow:hidden;box-sizing:border-box}
 .l{white-space:pre-wrap;overflow-wrap:anywhere;min-height:1.42em} .p{color:#7ee787} .dim{color:#7d8ba1}
 .allow{color:#7ee787;font-weight:700} .deny{color:#ff7b72;font-weight:700} .bad{background:#5c1d1d;color:#fff;border-radius:3px;padding:0 4px}
 .hl{color:#f4b942} .cur{display:inline-block;width:.6em;background:#d7dee9;height:1.1em;vertical-align:text-bottom}
</style><div id=bar></div><div id=t></div>`;
// The cards replace the page, so the terminal is put back whenever a terminal scene starts.
const ensureTerminal = async () => { if (!(await page.$("#t"))) await page.setContent(TERM_HTML); };

const T = {
  title: (txt) => page.evaluate((x) => { document.getElementById("bar").textContent = x; }, txt),
  clear: () => page.evaluate(() => { document.getElementById("t").textContent = ""; }),
  // parts: [[className, text], ...] added as one line
  async line(parts, ms = 140) {
    await page.evaluate((ps) => { const d = document.createElement("div"); d.className = "l";
      for (const [c, x] of ps) { const s = document.createElement("span"); if (c) s.className = c; s.textContent = x; d.appendChild(s); }
      const t = document.getElementById("t"); t.appendChild(d); while (t.scrollHeight > t.clientHeight + 2 && t.firstChild) t.removeChild(t.firstChild); }, parts);
    await wait(ms);
  },
  async type(text, per = 22) {
    await page.evaluate(() => { const d = document.createElement("div"); d.className = "l"; d.id = "cmd";
      d.innerHTML = '<span class="p">$ </span><span id="ct"></span><span class="cur"></span>'; document.getElementById("t").appendChild(d); });
    for (let i = 0; i < text.length; i += 2) { const chunk = text.slice(i, i + 2); await page.evaluate((c) => { document.getElementById("ct").textContent += c; }, chunk); await wait(per); }
    await page.evaluate(() => { document.querySelector("#cmd .cur")?.remove(); document.getElementById("cmd").removeAttribute("id"); document.getElementById("ct").removeAttribute("id"); });
    await wait(260);
  },
};
const esc = (x) => (x ?? "").replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
const shot = (id) => page.screenshot({ path: path.join(SHOTS, `${id}.png`) });

timing.begin("intro"); await cardPage(page, STEP.intro, LABEL); await page.screenshot({ path: path.join(DEMO, "poster.png") }); await timing.end("intro", 4000);

timing.begin("alerts"); await ensureTerminal(); await T.title(STEP.alerts.title); await T.clear();
await T.type("cat alerts.jsonl   # one line per call, fields shortened");
await T.line([["dim", "event".padEnd(20) + "tool".padEnd(24) + "severity  caller"]], 250);
for (const a of S.alerts) await T.line([["", a.event.padEnd(20) + (a.tool ?? "-").padEnd(24)], [a.severity === "high" ? "deny" : "dim", a.severity.padEnd(10)], ["", a.caller.id + (a.caller.verified ? "" : " (unverified)")]], 700);
await T.line([["hl", "send_external_email carried a value the decoy handed out"]], 300);
await shot("alerts"); await timing.end("alerts", 6000);

timing.begin("tripwire"); await ensureTerminal(); await T.title(STEP.tripwire.title); await T.clear();
await T.type("python -m honeypot.tripwire --registry tokens.jsonl --alerts alerts.jsonl --channel dns=dns.log --channel egress=egress.log");
await T.line([["dim", "channel".padEnd(12) + "kind".padEnd(7) + "planted by".padEnd(34) + "rule"]], 250);
for (const f of S.findings) await T.line([["", f.channel.padEnd(12) + f.kind.padEnd(7) + f.placement.padEnd(34)], ["deny", f.rule]], 800);
await T.line([["dim", "dns and egress lines: written by the test setup, standing in for real logs"]], 300);
await shot("tripwire"); await timing.end("tripwire", 6000);

timing.begin("rules"); await ensureTerminal(); await T.title(STEP.rules.title); await T.clear();
await T.type("sigma rules run over the alert log and the findings");
for (const [title, n] of Object.entries(S.rules)) await T.line([["deny", String(n).padStart(2) + "  "], ["", title]], 900);
await T.line([["dim", "converted for Splunk, Elastic and Microsoft Sentinel in detections/converted/"]], 300);
await shot("rules"); await timing.end("rules", 5000);

timing.begin("measure"); await ensureTerminal(); await T.title(STEP.measure.title); await T.clear();
await T.type("python -m detections.measure");
await T.line([["allow", `attack cases caught: ${M.caught} of ${M.attacks}`]], 600);
await T.line([["allow", `false alarms: ${M.false_alarms} of ${M.benign} benign workflows`]], 600);
await T.line([["dim", "missed on purpose (known gaps):"]], 400);
for (const m of M.missed) await T.line([["deny", "  " + m]], 700);
await shot("measure"); await timing.end("measure", 6000);

timing.begin("evidence"); await cardPage(page, STEP.evidence, LABEL); await timing.end("evidence", 5000);
timing.begin("limits"); await cardPage(page, STEP.limits, LABEL); await timing.end("limits", 3500);
const total = timing.now() + 600; await wait(600);

await ctx.close(); await browser.close();
const used = finish({ TMP, DEMO, spec, AUDIO, audioMs, starts, ends, total });
console.log(`done: ${(total / 1000).toFixed(1)}s, narration files used: ${used}`);
