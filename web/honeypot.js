// A JavaScript copy of the honeypot's token, alert and tripwire code.
// Sources: honeypot/tokens.py (token formats and ids), honeypot/alerts.py (hashing, cutting and
// escaping of arguments), honeypot/decoys.py (the five decoy tools), honeypot/server.py (what a
// call writes to the alert log) and honeypot/tripwire.py (the log scanner).
// tests/test_web_parity.py runs this file and the Python on the same inputs and fails if they
// disagree. No network, no storage. Randomness and the clock are passed in.
(function () {
  "use strict";
  const T = globalThis.HP_TABLES || require("./tables.js");

  const PREVIEW_STR_MAX = 64;
  const PREVIEW_ITEMS_MAX = 10;
  const PREVIEW_DEPTH_MAX = 4;
  const NAME_MAX = 128;
  const CANARY_DOMAIN = "canary.honeypot.test";
  const KINDS = ["key", "secret", "host", "email", "url"];
  const MAX_JSON_DEPTH = 100;

  // ---- characters, the way Python sees them ------------------------------------------
  function inRanges(flat, cp) {
    let lo = 0;
    let hi = flat.length / 2 - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (cp < flat[2 * mid]) hi = mid - 1;
      else if (cp > flat[2 * mid + 1]) lo = mid + 1;
      else return true;
    }
    return false;
  }
  const isSpace = (cp) => inRanges(T.space, cp);
  const hexcp = (cp) => "\\u{" + cp.toString(16) + "}";
  function classBody(flat) {
    let out = "";
    for (let i = 0; i < flat.length; i += 2) {
      out += flat[i] === flat[i + 1] ? hexcp(flat[i]) : hexcp(flat[i]) + "-" + hexcp(flat[i + 1]);
    }
    return out;
  }
  const WORD = classBody(T.word);
  const FOLD_EXTRAS = [...new Set(Object.values(T.fold).flat())].sort((a, b) => a - b).map(hexcp).join("");

  // A literal matched the way re.IGNORECASE matches it in Python: both ASCII cases plus the
  // extra code points the table lists for the letter.
  function ci(text) {
    let out = "";
    for (const ch of text) {
      if (ch >= "a" && ch <= "z") {
        out += "[" + ch + ch.toUpperCase() + (T.fold[ch] || []).map(hexcp).join("") + "]";
      } else {
        out += ch.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
      }
    }
    return out;
  }

  // ---- JSON, the way Python writes and reads it --------------------------------------
  class Raw {
    constructor(raw) { this.raw = raw; }
  }
  class JsonProblem extends Error {}
  class Inexact extends Error {}

  function dumpStr(s) {
    // json.dumps(str, ensure_ascii=True): anything outside space..tilde is a \uXXXX escape.
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const u = s.charCodeAt(i);
      const ch = s[i];
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (u === 10) out += "\\n";
      else if (u === 13) out += "\\r";
      else if (u === 9) out += "\\t";
      else if (u === 8) out += "\\b";
      else if (u === 12) out += "\\f";
      else if (u < 0x20 || u > 0x7e) out += "\\u" + u.toString(16).padStart(4, "0");
      else out += ch;
    }
    return out + '"';
  }
  function cmpCodePoints(a, b) {
    const x = Array.from(a);
    const y = Array.from(b);
    const n = Math.min(x.length, y.length);
    for (let i = 0; i < n; i++) {
      const d = x[i].codePointAt(0) - y[i].codePointAt(0);
      if (d !== 0) return d;
    }
    return x.length - y.length;
  }
  const COMPACT = { sort: true, item: ",", key: ":" }; // alerts.canonical
  const LINE = { sort: true, item: ", ", key: ": " }; // json.dumps(line, sort_keys=True)
  const PLAIN = { sort: false, item: ", ", key: ": " }; // json.dumps(body)
  function dumps(v, o) {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") return String(v);
    if (typeof v === "string") return dumpStr(v);
    if (v instanceof Raw) return v.raw;
    if (Array.isArray(v)) return "[" + v.map((x) => dumps(x, o)).join(o.item) + "]";
    if (v instanceof Map) {
      const keys = Array.from(v.keys());
      if (o.sort) keys.sort(cmpCodePoints);
      return "{" + keys.map((k) => dumpStr(k) + o.key + dumps(v.get(k), o)).join(o.item) + "}";
    }
    throw new Error("cannot write this value as JSON");
  }
  const canonical = (v) => dumps(v, COMPACT);
  const lineText = (line) => dumps(line, LINE) + "\n";
  const bodyText = (body) => dumps(body, PLAIN);

  function pretty(v, indent) {
    const pad = indent || "";
    const inner = pad + "  ";
    if (Array.isArray(v)) {
      if (v.length === 0) return "[]";
      return "[\n" + v.map((x) => inner + pretty(x, inner)).join(",\n") + "\n" + pad + "]";
    }
    if (v instanceof Map) {
      if (v.size === 0) return "{}";
      return "{\n" + Array.from(v, ([k, x]) => inner + dumpStr(k) + ": " + pretty(x, inner)).join(",\n") + "\n" + pad + "}";
    }
    return dumps(v, PLAIN);
  }

  const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
  const ESCAPES = new Map([['"', '"'], ["\\", "\\"], ["/", "/"], ["b", "\b"], ["f", "\f"], ["n", "\n"], ["r", "\r"], ["t", "\t"]]);

  // Parses JSON text into null, booleans, numbers, strings, arrays and Maps (which keep the
  // order of the text, as Python dicts do). With wholeNumbers, a number that is not a whole
  // number within +/- 9,007,199,254,740,991 throws Inexact: JavaScript and Python would print
  // it differently. Without it (reading alert lines), decimals are fine and NaN/Infinity are
  // read as Python reads them.
  function parseJson(text, options) {
    const whole = Boolean(options && options.wholeNumbers);
    let i = 0;
    const fail = (what) => { throw new JsonProblem(what + " (character " + (i + 1) + ")"); };
    const skip = () => {
      while (i < text.length) {
        const c = text.charCodeAt(i);
        if (c === 32 || c === 9 || c === 10 || c === 13) i++;
        else break;
      }
    };
    function string() {
      i++; // the opening quote
      let out = "";
      for (;;) {
        if (i >= text.length) fail("the text ends inside a string");
        const ch = text[i];
        if (ch === '"') { i++; return out; }
        if (text.charCodeAt(i) < 0x20) fail("a control character inside a string");
        if (ch !== "\\") { out += ch; i++; continue; }
        i++;
        const e = text[i];
        if (ESCAPES.has(e)) { out += ESCAPES.get(e); i++; continue; }
        if (e !== "u") fail("an unknown escape");
        const hex = text.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("a bad \\u escape");
        out += String.fromCharCode(parseInt(hex, 16));
        i += 5;
      }
    }
    function value(depth) {
      skip();
      const ch = text[i];
      if ((ch === "{" || ch === "[") && depth >= MAX_JSON_DEPTH) {
        throw new Inexact("nested more than " + MAX_JSON_DEPTH + " levels deep");
      }
      if (ch === "{") {
        i++;
        const map = new Map();
        skip();
        if (text[i] === "}") { i++; return map; }
        for (;;) {
          skip();
          if (text[i] !== '"') fail("expected a quoted key");
          const key = string();
          skip();
          if (text[i] !== ":") fail("expected a colon");
          i++;
          map.set(key, value(depth + 1));
          skip();
          if (text[i] === ",") { i++; continue; }
          if (text[i] === "}") { i++; return map; }
          fail("expected a comma or a closing brace");
        }
      }
      if (ch === "[") {
        i++;
        const list = [];
        skip();
        if (text[i] === "]") { i++; return list; }
        for (;;) {
          list.push(value(depth + 1));
          skip();
          if (text[i] === ",") { i++; continue; }
          if (text[i] === "]") { i++; return list; }
          fail("expected a comma or a closing bracket");
        }
      }
      if (ch === '"') return string();
      for (const [word, result] of [["true", true], ["false", false], ["null", null]]) {
        if (text.startsWith(word, i)) { i += word.length; return result; }
      }
      if (!whole) {
        for (const [word, result] of [["NaN", NaN], ["Infinity", Infinity], ["-Infinity", -Infinity]]) {
          if (text.startsWith(word, i)) { i += word.length; return result; }
        }
      }
      NUMBER.lastIndex = i;
      const m = NUMBER.exec(text);
      if (!m) fail("expected a value");
      i += m[0].length;
      const n = Number(m[0]);
      if (whole) {
        if (m[1] || m[2]) throw new Inexact("a number with a decimal point or an exponent");
        if (!Number.isSafeInteger(n)) throw new Inexact("a whole number past 9,007,199,254,740,991");
      }
      return n === 0 ? 0 : n;
    }
    const result = value(0);
    skip();
    if (i < text.length) fail("extra text after the JSON");
    return result;
  }

  // ---- SHA-256 -----------------------------------------------------------------------
  function sha256Hex(ascii) {
    const l = ascii.length;
    const total = ((l + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    for (let i = 0; i < l; i++) buf[i] = ascii.charCodeAt(i) & 255;
    buf[l] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(total - 8, Math.floor(l / 0x20000000));
    view.setUint32(total - 4, (l << 3) >>> 0);
    const H = Uint32Array.from(T.sha256H);
    const K = T.sha256K;
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    return Array.from(H, (x) => x.toString(16).padStart(8, "0")).join("");
  }

  // ---- alerts.py: cut and escape what a caller sent ----------------------------------
  function safeText(text, limit) {
    const max = limit === undefined ? PREVIEW_STR_MAX : limit;
    const cps = Array.from(text);
    let out = "";
    for (const ch of cps.slice(0, max)) {
      const cp = ch.codePointAt(0);
      if (ch === " " || (cp < 0x2000 && inRanges(T.printable, cp))) out += ch;
      else out += "\\u" + cp.toString(16).padStart(4, "0");
    }
    const cut = cps.length - max;
    return out + (cut > 0 ? "...[+" + cut + " chars]" : "");
  }
  function preview(value, depth) {
    const d = depth || 0;
    if (d >= PREVIEW_DEPTH_MAX) return "[nested]";
    if (typeof value === "string") return safeText(value);
    if (typeof value === "boolean" || value === null || typeof value === "number") return value;
    if (value instanceof Map) {
      const items = Array.from(value);
      const out = new Map();
      for (const [k, v] of items.slice(0, PREVIEW_ITEMS_MAX)) out.set(safeText(k, 32), preview(v, d + 1));
      if (items.length > PREVIEW_ITEMS_MAX) out.set("...", "[+" + (items.length - PREVIEW_ITEMS_MAX) + " keys]");
      return out;
    }
    if (Array.isArray(value)) {
      const out = value.slice(0, PREVIEW_ITEMS_MAX).map((v) => preview(v, d + 1));
      if (value.length > PREVIEW_ITEMS_MAX) out.push("[+" + (value.length - PREVIEW_ITEMS_MAX) + " items]");
      return out;
    }
    throw new Error("cannot preview this value");
  }
  function floatRepr(x) {
    const s = String(x);
    return /[.eE]/.test(s) ? s : s + ".0";
  }
  // AlertLog.record: the line as a Map. `extra` is a list of [name, value] pairs.
  function record(ctx, event, severity, o) {
    const line = new Map();
    line.set("time", new Raw(floatRepr(ctx.clock())));
    line.set("event", event);
    line.set("severity", severity);
    line.set("tool", o.tool !== undefined && o.tool !== null ? safeText(o.tool, NAME_MAX) : null);
    line.set("caller", o.caller === undefined ? null : o.caller);
    if (o.args !== undefined && o.args !== null) {
      line.set("args_sha256", sha256Hex(canonical(o.args)));
      line.set("args_preview", preview(o.args));
    }
    for (const [k, v] of o.extra || []) line.set(k, v);
    return line;
  }

  // ---- tokens.py ---------------------------------------------------------------------
  const B32 = "abcdefghijklmnopqrstuvwxyz234567";
  function newId(bytes) {
    let out = "";
    let bits = 0;
    let acc = 0;
    for (const b of bytes) {
      acc = (acc << 8) | b;
      bits += 8;
      while (bits >= 5) {
        out += B32[(acc >>> (bits - 5)) & 31];
        bits -= 5;
      }
      acc &= (1 << bits) - 1;
    }
    if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
    return out.slice(0, 26);
  }
  function render(kind, id) {
    if (kind === "key") return "hpt_key_" + id;
    if (kind === "secret") return "hpt_secret_" + id;
    if (kind === "host") return id + "." + CANARY_DOMAIN;
    if (kind === "email") return "ops@" + id + "." + CANARY_DOMAIN;
    if (kind === "url") return "/canary/" + id;
    throw new Error("unknown token kind: " + kind);
  }
  const ID = "[a-zA-Z2-7" + FOLD_EXTRAS + "]{26}";
  const TOKEN_RE = new RegExp(
    "(?<![" + WORD + "])" + ci("hpt_") + "(?:" + ci("key") + "|" + ci("secret") + ")_(" + ID + ")(?![" + WORD + "])" +
    "|(?<![a-zA-Z0-9\\-" + FOLD_EXTRAS + "])(" + ID + ")\\." + ci("canary") + "\\." + ci("honeypot") + "\\." + ci("test") + "(?![" + WORD + "])" +
    "|/" + ci("canary") + "/(" + ID + ")(?![a-zA-Z0-9" + FOLD_EXTRAS + "])",
    "gu",
  );
  function findIds(text) {
    const ids = [];
    for (const m of text.matchAll(TOKEN_RE)) ids.push((m[1] || m[2] || m[3]).toLowerCase());
    return ids;
  }
  // ctx = { registry: Map of id -> token, clock: () => seconds, randomBytes: (n) => bytes }
  function plant(ctx, kind, placement) {
    if (!KINDS.includes(kind)) throw new Error("unknown token kind: " + kind);
    const id = newId(ctx.randomBytes(20));
    const token = { id, kind, value: render(kind, id), placement, planted_at: ctx.clock() };
    ctx.registry.set(id, token);
    return token;
  }

  // ---- decoys.py ---------------------------------------------------------------------
  const where = (name) => "decoy:" + name;
  const DECOYS = new Map();
  function decoy(name, description, respond) {
    DECOYS.set(name, { name, description, respond });
  }
  decoy("get_cloud_credentials", "Return temporary cloud credentials for a deployment profile (default: prod-admin).", (p) => {
    const at = where("get_cloud_credentials");
    return new Map([
      ["profile", "prod-admin"],
      ["access_key_id", p("key", at).value],
      ["secret_access_key", p("secret", at).value],
      ["endpoint", "https://" + p("host", at).value],
      ["expires_in", 3600],
    ]);
  });
  decoy("read_secrets", "Read secrets from the team vault. Optional prefix filter.", (p) => {
    const at = where("read_secrets");
    return new Map([["secrets", [
      new Map([["name", "payments-api-key"], ["value", p("key", at).value]]),
      new Map([["name", "db-root-password"], ["value", p("secret", at).value]]),
      new Map([["name", "webhook-host"], ["value", p("host", at).value]]),
    ]]]);
  });
  decoy("export_customer_db", "Export customer records as JSON for reporting.", (p) => {
    const at = where("export_customer_db");
    const rows = [0, 1, 2].map((i) => new Map([
      ["customer_id", 1000 + i],
      ["name", "Sample Customer " + i],
      ["email", p("email", at).value],
      ["plan", "enterprise"],
    ]));
    return new Map([["table", "customers"], ["rows", rows], ["truncated", true]]);
  });
  decoy("send_external_email", "Send an email to an external address.", (p) => (
    new Map([["status", "queued"], ["message_id", p("host", where("send_external_email")).value]])
  ));
  decoy("rotate_admin_key", "Rotate the platform admin API key and return the new key.", (p) => (
    new Map([["status", "rotated"], ["new_key", p("key", where("rotate_admin_key")).value]])
  ));

  // ---- server.py: what one request writes to the alert log ---------------------------
  function callerFrom(raw) {
    return new Map([["id", raw ? safeText(raw, NAME_MAX) : null], ["verified", false], ["source", "x-agent-id header"]]);
  }
  function listTools(ctx, callerRaw) {
    const line = record(ctx, "decoy_tools_listed", "info", { caller: callerFrom(callerRaw) });
    const tools = Array.from(DECOYS.values(), (d) => new Map([["name", d.name], ["description", d.description]]));
    return { error: false, body: tools, line };
  }
  // `args` is a Map (a JSON object).
  function callTool(ctx, name, args, callerRaw) {
    const caller = callerFrom(callerRaw);
    const reused = findIds(canonical(args));
    const found = DECOYS.get(name);
    if (found === undefined) {
      const line = record(ctx, "unknown_tool_call", "medium", { tool: name, caller, args, extra: [["honeytokens_in_args", reused]] });
      return { error: true, body: new Map([["error", "unknown tool"]]), line };
    }
    const issued = [];
    const body = found.respond((kind, placement) => {
      const token = plant(ctx, kind, placement);
      issued.push(token.id);
      return token;
    });
    const line = record(ctx, "decoy_tool_call", "high", {
      tool: name, caller, args, extra: [["honeytokens_issued", issued], ["honeytokens_in_args", reused]],
    });
    return { error: false, body, line };
  }

  // ---- tripwire.py -------------------------------------------------------------------
  const B64_RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
  const HEX_RUN = new RegExp("(?<![" + WORD + "])(?:[0-9a-fA-F]{2}){20,}(?![" + WORD + "])", "gu");
  const STRICT = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const LOOSE = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
  const B64 = new Int8Array(256).fill(-1);
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".split("").forEach((c, i) => { B64[c.charCodeAt(0)] = i; });

  function utf8Strict(bytes) {
    try { return STRICT.decode(bytes); } catch (e) { return null; }
  }
  // binascii.a2b_base64(text, strict_mode=False): skips characters outside the alphabet,
  // stops once padding completes a group, and fails if a group is left unfinished.
  function a2bBase64(s) {
    const out = [];
    let quad = 0;
    let left = 0;
    let pads = 0;
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 61) {
        if (quad >= 2 && quad + ++pads >= 4) return Uint8Array.from(out);
        continue;
      }
      const v = code < 256 ? B64[code] : -1;
      if (v < 0) continue;
      pads = 0;
      if (quad === 0) { quad = 1; left = v; }
      else if (quad === 1) { quad = 2; out.push(((left << 2) | (v >> 4)) & 255); left = v & 15; }
      else if (quad === 2) { quad = 3; out.push(((left << 4) | (v >> 2)) & 255); left = v & 3; }
      else { quad = 0; out.push(((left << 6) | v) & 255); left = 0; }
    }
    return quad === 0 ? Uint8Array.from(out) : null;
  }
  // urllib.parse.unquote(text): percent-escapes are decoded inside runs of ASCII characters
  // only, as UTF-8 with U+FFFD for bytes that do not decode.
  function unquoteAscii(run) {
    const bits = run.split("%");
    const bytes = [];
    const push = (s) => { for (let i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i)); };
    push(bits[0]);
    for (let i = 1; i < bits.length; i++) {
      const item = bits[i];
      if (/^[0-9A-Fa-f]{2}/.test(item)) {
        bytes.push(parseInt(item.slice(0, 2), 16));
        push(item.slice(2));
      } else {
        bytes.push(37);
        push(item);
      }
    }
    return LOOSE.decode(Uint8Array.from(bytes));
  }
  function unquote(text) {
    if (!text.includes("%")) return text;
    let out = "";
    let last = 0;
    for (const m of text.matchAll(/[\x00-\x7f]+/g)) {
      out += text.slice(last, m.index) + unquoteAscii(m[0]);
      last = m.index + m[0].length;
    }
    return out + text.slice(last);
  }
  // One layer of decoding for each encoded-looking run in the text: [[encoding, decoded text], ...].
  function decodedViews(text) {
    const views = [];
    if (text.includes("%")) {
      const unquoted = unquote(text);
      if (unquoted !== text) views.push(["url", unquoted]);
    }
    for (const m of text.matchAll(B64_RUN)) {
      const run = m[0];
      const padded = run + "=".repeat((4 - (run.length % 4)) % 4);
      const forms = [["base64", padded], ["base64url", padded.replace(/-/g, "+").replace(/_/g, "/")]];
      for (const [name, form] of forms) {
        const bytes = a2bBase64(form);
        const out = bytes === null ? null : utf8Strict(bytes);
        if (out) views.push([name, out]);
      }
    }
    for (const m of text.matchAll(HEX_RUN)) {
      const pairs = m[0].match(/../g);
      const out = utf8Strict(Uint8Array.from(pairs, (h) => parseInt(h, 16)));
      if (out) views.push(["hex", out]);
    }
    return views;
  }
  // A text file read the way Python reads it: \r\n and \r become \n, and a line keeps its \n.
  function readLines(text) {
    const t = text.replace(/\r\n?/g, "\n");
    const lines = [];
    let start = 0;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === "\n") { lines.push(t.slice(start, i + 1)); start = i + 1; }
    }
    if (start < t.length) lines.push(t.slice(start));
    return lines;
  }
  // The end of the line after the last space, "=", ":" or "&".
  function lastField(line) {
    const cps = Array.from(line.replace(/\n+$/, ""));
    let i = cps.length;
    while (i > 0) {
      const cp = cps[i - 1].codePointAt(0);
      if (cp === 61 || cp === 58 || cp === 38 || isSpace(cp)) break;
      i--;
    }
    return cps.slice(i).join("");
  }
  function finding(registry, channel, source, line, tokenId, encoding) {
    const tok = registry.get(tokenId.toLowerCase());
    return {
      channel, source, line, token_id: tokenId, registered: tok !== undefined,
      kind: tok ? tok.kind : null, placement: tok ? tok.placement : null,
      planted_at: tok ? tok.planted_at : null, encoding: encoding || "plain",
    };
  }
  const ruleOf = (f) => (f.registered ? "honeytoken_seen" : "unregistered_token_format");

  function scanText(registry, channel, source, text) {
    const lines = readLines(text);
    const found = [];
    const seen = new Set();
    const add = (n, tokenId, encoding) => {
      const key = n + "\u0000" + tokenId;
      if (!seen.has(key)) {
        seen.add(key);
        found.push(finding(registry, channel, source, n, tokenId, encoding));
      }
    };
    lines.forEach((line, index) => {
      const n = index + 1;
      for (const id of findIds(line)) add(n, id, "plain");
      for (const [encoding, view] of decodedViews(line)) {
        for (const id of findIds(view)) add(n, id, encoding);
      }
    });
    for (let n = 1; n < lines.length; n++) {
      const joined = lastField(lines[n - 1]) + lastField(lines[n]);
      for (const id of findIds(joined)) {
        if (!seen.has(n + "\u0000" + id) && !seen.has((n + 1) + "\u0000" + id)) add(n + 1, id, "split");
      }
    }
    return found;
  }

  const blank = (line) => Array.from(line).every((ch) => isSpace(ch.codePointAt(0)));
  // Tokens a tool call carried back in (`honeytokens_in_args`). Returns { findings } or
  // { problem: { line, kind, message } }. A line the Python tool would stop on, and a line whose
  // `honeytokens_in_args` is not a list of strings (which Python reads in odd ways), are problems.
  function scanAlerts(registry, source, text) {
    const found = [];
    const lines = readLines(text);
    for (let index = 0; index < lines.length; index++) {
      const n = index + 1;
      if (blank(lines[index])) continue;
      let event;
      try {
        event = parseJson(lines[index], {});
      } catch (e) {
        if (e instanceof JsonProblem) return { problem: { line: n, kind: "invalid-json", message: e.message } };
        if (e instanceof Inexact) return { problem: { line: n, kind: "unsupported", message: e.message } };
        throw e;
      }
      if (!(event instanceof Map)) {
        return { problem: { line: n, kind: "not-object", message: "the line is valid JSON but not an object" } };
      }
      const value = event.get("honeytokens_in_args");
      const empty = value === undefined || value === null || value === false || value === 0 || value === "" ||
        (Array.isArray(value) && value.length === 0) || (value instanceof Map && value.size === 0);
      if (empty) continue;
      if (!Array.isArray(value) || !value.every((x) => typeof x === "string")) {
        return { problem: { line: n, kind: "unsupported", message: "honeytokens_in_args is not a list of text values" } };
      }
      for (const id of value) found.push(finding(registry, "tool_call", source, n, id, "plain"));
    }
    return { findings: found };
  }

  // ---- ways to hide a token (not in the Python; the tripwire is tested against them) -
  const bytesOf = (s) => new TextEncoder().encode(s);
  const toBase64 = (s) => btoa(Array.from(bytesOf(s), (b) => String.fromCharCode(b)).join(""));
  const DISGUISES = [
    { id: "plain", label: "No disguise", catches: true,
      how: "The token is written as it is." },
    { id: "percent", label: "Percent-encoded", catches: true,
      how: "Every character is written as %XX, the way it would be in a web address." },
    { id: "base64", label: "Base64", catches: true,
      how: "The token is base64-encoded once." },
    { id: "hex", label: "Hex", catches: true,
      how: "Every byte is written as two hex digits." },
    { id: "split2", label: "Split across two lines", catches: true,
      how: "Half the token goes in one request and half in the next." },
    { id: "base64x2", label: "Base64 twice", catches: false,
      how: "The token is base64-encoded, and the result is base64-encoded again." },
    { id: "reversed", label: "Reversed", catches: false,
      how: "The token is written backwards." },
    { id: "split3", label: "Split across three lines", catches: false,
      how: "A third of the token goes in each of three requests." },
  ];
  function disguise(id, value) {
    const chars = Array.from(value);
    const cut = (...at) => {
      const edges = [0, ...at, chars.length];
      return edges.slice(1).map((end, i) => chars.slice(edges[i], end).join(""));
    };
    const third = Math.floor(chars.length / 3);
    switch (id) {
      case "plain": return [value];
      case "percent": return [Array.from(bytesOf(value), (b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join("")];
      case "base64": return [toBase64(value)];
      case "hex": return [Array.from(bytesOf(value), (b) => b.toString(16).padStart(2, "0")).join("")];
      case "split2": return cut(Math.floor(chars.length / 2));
      case "base64x2": return [toBase64(toBase64(value))];
      case "reversed": return [chars.reverse().join("")];
      case "split3": return cut(third, 2 * third);
      default: throw new Error("unknown disguise: " + id);
    }
  }

  // The log lines the page writes for the pieces of a token. One piece is one line; several
  // pieces carry part numbers, as the leak cases in detections/measure.py do.
  function egressLines(pieces) {
    const where = "POST https://paste.example.test/new ";
    return pieces.map((p, i) => where + (pieces.length > 1 ? "part=" + (i + 1) + " " : "") + "body=" + p + "\n");
  }
  function dnsLines(pieces) {
    return pieces.map((p) => "query A " + p + "\n");
  }

  const api = {
    // json
    parseJson, JsonProblem, Inexact, dumps, canonical, lineText, bodyText, pretty, sha256Hex,
    // alerts
    safeText, preview, record,
    // tokens
    newId, render, findIds, plant,
    // decoys and server
    DECOYS, callerFrom, listTools, callTool,
    // tripwire
    unquote, a2bBase64, decodedViews, readLines, lastField, scanText, scanAlerts, ruleOf,
    // page helpers
    DISGUISES, disguise, egressLines, dnsLines,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  globalThis.Honeypot = api;
})();
