// Usage: node web/parity-check.js golden.json
// golden.json is written by tests/test_web_parity.py from the real Python code.
// Prints one line per mismatch and exits 1 if there is any. Not used by the page.
"use strict";
const fs = require("fs");
const path = require("path");
require(path.join(__dirname, "tables.js"));
const H = require(path.join(__dirname, "honeypot.js"));

const golden = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const bad = [];
const counts = {};
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const clip = (v) => JSON.stringify(v).slice(0, 120);
// Shows the first place two values differ, with some text around it.
function where(got, want) {
  const a = JSON.stringify(got);
  const b = JSON.stringify(want);
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  const from = Math.max(0, i - 50);
  return `first difference at ${i}: js ...${a.slice(from, i + 70)} py ...${b.slice(from, i + 70)}`;
}

function check(section, label, got, want) {
  counts[section] = (counts[section] || 0) + 1;
  if (!same(got, want)) bad.push(`${section} ${label}: ${where(got, want)}`);
}
const bytes = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
const registryOf = (tokens) => new Map(tokens.map((t) => [t.id, t]));
const shape = (f) => ({
  channel: f.channel, line: f.line, token_id: f.token_id, registered: f.registered, kind: f.kind,
  placement: f.placement, planted_at: f.planted_at, encoding: f.encoding, rule: H.ruleOf(f),
});
function ctxFor(byteList, clockValue, registry) {
  const queue = byteList.map(bytes);
  return {
    registry: registry || new Map(),
    clock: () => clockValue,
    randomBytes: (n) => {
      const next = queue.shift();
      if (!next || next.length !== n) throw new Error("the test ran out of random bytes");
      return next;
    },
  };
}
const lines = (text) => text.split("\n").filter((l) => l !== "");

// ---- tokens ---------------------------------------------------------------------------
for (const c of golden.ids) {
  check("ids", c.bytes, H.newId(bytes(c.bytes)), c.id);
  for (const [kind, value] of Object.entries(c.values)) check("render", kind + " " + c.id, H.render(kind, c.id), value);
}
for (const c of golden.find_ids) check("find_ids", clip(c.text), H.findIds(c.text), c.expect);

// ---- tripwire pieces ------------------------------------------------------------------
for (const c of golden.views) check("views", clip(c.text), H.decodedViews(c.text), c.expect);
for (const c of golden.a2b) {
  const out = H.a2bBase64(c.text);
  check("a2b", clip(c.text), out === null ? null : Buffer.from(out).toString("hex"), c.expect);
}
for (const c of golden.unquote) check("unquote", clip(c.text), H.unquote(c.text), c.expect);
for (const c of golden.lines) {
  const got = H.readLines(c.text);
  check("lines", clip(c.text), { lines: got, last: got.map(H.lastField) }, { lines: c.lines, last: c.last });
}
for (const c of golden.scan) {
  const found = H.scanText(registryOf(c.registry), c.channel, "log", c.text).map(shape);
  check("scan", clip(c.text), found, c.expect);
}
for (const c of golden.alerts) {
  const got = H.scanAlerts(registryOf(c.registry), "alerts", c.text);
  if (c.unsupported) {
    check("alerts", clip(c.text), got.problem ? { kind: got.problem.kind, line: got.problem.line } : "no problem",
      { kind: "unsupported", line: c.line });
  } else if (c.problem) {
    check("alerts", clip(c.text), got.problem ? { kind: got.problem.kind, line: got.problem.line } : "no problem",
      { kind: c.problem, line: c.line });
  } else {
    check("alerts", clip(c.text), got.problem ? got.problem : got.findings.map(shape), c.expect);
  }
}

// ---- json, hashing and what an alert keeps ---------------------------------------------
for (const c of golden.sha) check("sha256", String(c.text.length), H.sha256Hex(c.text), c.expect);
for (const c of golden.json) {
  let value;
  let outcome = "ok";
  try {
    value = H.parseJson(c.text, { wholeNumbers: true });
  } catch (e) {
    if (e instanceof H.JsonProblem) outcome = "invalid";
    else if (e instanceof H.Inexact) outcome = "inexact";
    else throw e;
  }
  if (c.klass === "ok") {
    const got = outcome === "ok"
      ? { canonical: H.canonical(value), sha256: H.sha256Hex(H.canonical(value)), preview: H.dumps(H.preview(value), { sort: true, item: ", ", key: ": " }) }
      : outcome;
    check("json", clip(c.text), got, { canonical: c.canonical, sha256: c.sha256, preview: c.preview });
  } else {
    // Python rejects the text, or reads it in a way this page refuses to copy. Either way the
    // page must refuse it and never accept it.
    check("json", clip(c.text), outcome === "ok" ? "accepted" : "refused", "refused");
  }
}
for (const c of golden.safe_text) check("safe_text", clip(c.text), H.safeText(c.text, c.limit), c.expect);
for (const c of golden.records) {
  const args = c.args_text === null ? null : H.parseJson(c.args_text, { wholeNumbers: true });
  const ctx = { clock: () => c.clock };
  const caller = c.caller_header === undefined ? undefined : H.callerFrom(c.caller_header);
  const line = H.record(ctx, c.event, c.severity, {
    tool: c.tool, caller, args, extra: c.extra.map(([k, v]) => [k, v]),
  });
  check("records", clip(c.tool) + " " + clip(c.args_text), H.lineText(line), c.expect);
}

// ---- decoys and the server's call handling ---------------------------------------------
check("decoy_list", "names", Array.from(H.DECOYS.values(), (d) => [d.name, d.description]), golden.decoy_list);
for (const c of golden.decoys) {
  const ctx = ctxFor(c.bytes, c.clock);
  const result = H.callTool(ctx, c.name, new Map(), undefined);
  check("decoys", c.name, {
    body: H.bodyText(result.body), tokens: Array.from(ctx.registry.values()),
  }, { body: c.body, tokens: c.tokens });
}
for (const c of golden.server) {
  const ctx = ctxFor(c.bytes, c.clock);
  const args = H.parseJson(c.args_text, { wholeNumbers: true });
  const result = H.callTool(ctx, c.tool, args, c.agent);
  check("server", c.tool + " " + clip(c.args_text), { error: result.error, body: H.bodyText(result.body), line: H.lineText(result.line) },
    { error: c.error, body: c.body, line: c.line });
}
{
  const ctx = ctxFor([], golden.list_tools.clock);
  const result = H.listTools(ctx, golden.list_tools.agent);
  check("server", "list_tools", H.lineText(result.line), golden.list_tools.line);
}

// ---- the disguises ---------------------------------------------------------------------
for (const c of golden.disguises) {
  const pieces = H.disguise(c.disguise, c.value);
  check("disguise", c.disguise + " " + c.kind, pieces, c.pieces);
  const text = H.egressLines(pieces).join("");
  check("disguise_text", c.disguise + " " + c.kind, text, c.egress_text);
  const registry = registryOf(c.registry);
  check("disguise_scan", c.disguise + " " + c.kind, H.scanText(registry, "egress", "log", text).map(shape), c.egress_found);
  const dns = H.dnsLines(pieces).join("");
  check("disguise_text", "dns " + c.disguise + " " + c.kind, dns, c.dns_text);
  check("disguise_scan", "dns " + c.disguise + " " + c.kind, H.scanText(registry, "dns", "log", dns).map(shape), c.dns_found);
  check("disguise_catch", c.disguise + " " + c.kind, H.DISGUISES.find((d) => d.id === c.disguise).catches, c.catches);
}
check("disguise_list", "ids", H.DISGUISES.map((d) => d.id), golden.disguise_ids);

// ---- every section must have run -------------------------------------------------------
for (const [section, minimum] of Object.entries(golden.minimums)) {
  if ((counts[section] || 0) < minimum) bad.push(`${section}: ran ${counts[section] || 0} checks, expected at least ${minimum}`);
}
const total = Object.values(counts).reduce((a, b) => a + b, 0);
if (bad.length) {
  console.log(bad.slice(0, 25).join("\n"));
  console.log(`${bad.length} of ${total} checks differ`);
  process.exit(1);
}
console.log(`${total} checks match (${Object.entries(counts).map(([k, v]) => k + " " + v).join(", ")})`);
