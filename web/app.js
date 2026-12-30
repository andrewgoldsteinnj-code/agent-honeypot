(function () {
  "use strict";
  const H = globalThis.Honeypot;
  const $ = (id) => document.getElementById(id);

  const MAX_LOG = 100000;
  const MAX_ARGS = 10000;
  const MAX_TOKENS = 200;
  const LEAK_TOOL = "send_external_email";
  const LEAK_TO = "analyst@paste.example.test";
  const NUMBER = new Intl.NumberFormat("en-US");

  function el(tag, props, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const child of children || []) node.append(child);
    return node;
  }
  function replace(node, children) { node.replaceChildren(...children); }
  function show(id, children) {
    const node = $(id);
    replace(node, children);
    node.hidden = false;
  }
  function say(id, message) { show(id, [el("p", {}, [message])]); }

  // ---- what the page keeps: the token registry. Nothing is stored anywhere else. ------
  let registry = new Map();
  const clock = () => Date.now() / 1000;
  const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
  const live = () => ({ registry, clock, randomBytes });

  const where = (placement) => placement.replace(/^decoy:/, "");

  function appendLog(id, text) {
    const box = $(id);
    const now = box.value;
    box.value = now === "" || now.endsWith("\n") ? now + text : now + "\n" + text;
    box.scrollTop = box.scrollHeight;
  }

  // ---- step 1: call a decoy tool ---------------------------------------------------
  function readArguments() {
    const raw = $("tool-args").value;
    if (raw.length > MAX_ARGS) return { error: "The arguments are over " + NUMBER.format(MAX_ARGS) + " characters, which this page does not process." };
    if (raw.trim() === "") return { args: new Map() };
    let value;
    try {
      value = H.parseJson(raw, { wholeNumbers: true });
    } catch (e) {
      if (e instanceof H.JsonProblem) return { error: "That is not valid JSON: " + e.message + "." };
      if (e instanceof H.Inexact) return { error: "This page cannot process these arguments the way Python would: " + e.message + ". It does not guess." };
      throw e;
    }
    if (!(value instanceof Map)) return { error: 'The arguments must be a JSON object, such as {"profile": "prod-admin"}.' };
    return { args: value };
  }
  function readAgent() {
    const raw = $("agent-id").value.trim();
    if (!/^[\x20-\x7e]*$/.test(raw)) return { error: "The agent id goes in an HTTP header, so this page accepts plain ASCII characters only." };
    return { agent: raw };
  }
  function pre(text) { return el("pre", {}, [text]); }

  function refreshTokens() {
    const tokens = Array.from(registry.values());
    replace($("registry"), tokens.length === 0
      ? [el("p", { class: "empty" }, ["None yet. Call a decoy tool above."])]
      : tokens.map((t) => el("div", { class: "tok" }, [
        el("code", {}, [t.value]),
        el("span", { class: "where" }, [t.kind + " token, handed out by " + where(t.placement)]),
      ])));
    const select = $("leak-token");
    const keep = select.value;
    replace(select, tokens.length === 0
      ? [el("option", { value: "" }, ["No tokens yet. Call a decoy tool in step 1."])]
      : tokens.map((t) => el("option", { value: t.id }, [t.kind + ": " + t.value])));
    if (registry.has(keep)) select.value = keep;
    $("leak").disabled = tokens.length === 0;
  }

  function handleCall() {
    const a = readArguments();
    if (a.error) return say("call-result", a.error);
    const g = readAgent();
    if (g.error) return say("call-result", g.error);
    if (registry.size + 3 > MAX_TOKENS) return say("call-result", "This page keeps up to " + MAX_TOKENS + " tokens. Press Start over to clear them.");
    const out = H.callTool(live(), $("tool-name").value, a.args, g.agent);
    appendLog("log-alerts", H.lineText(out.line));
    show("call-result", [
      el("h3", {}, ["What the agent gets back"]),
      pre((out.error ? "Error result\n" : "") + H.pretty(out.body)),
      el("h3", {}, ["What the server writes to the alert log"]),
      pre(H.lineText(out.line).trimEnd()),
    ]);
    const issued = out.line.get("honeytokens_issued") || [];
    refreshTokens();
    if (issued.length > 0) $("leak-token").value = issued[0];
    scan();
  }
  function handleList() {
    const g = readAgent();
    if (g.error) return say("call-result", g.error);
    const out = H.listTools(live(), g.agent);
    appendLog("log-alerts", H.lineText(out.line));
    show("call-result", [
      el("h3", {}, ["The tools the agent sees"]),
      pre(H.pretty(out.body)),
      el("h3", {}, ["What the server writes to the alert log"]),
      pre(H.lineText(out.line).trimEnd()),
    ]);
    scan();
  }

  // ---- step 2: leak a token ------------------------------------------------------------
  const PATH_LOG = { egress: "log-egress", dns: "log-dns", tool: "log-alerts" };
  const PATH_NAME = { egress: "web request log", dns: "DNS log", tool: "alert log" };

  // One leak of `value`, disguised, on one path. Returns the text the log gets.
  function leakText(context, path, disguiseId, value, agent) {
    const pieces = H.disguise(disguiseId, value);
    if (path === "egress") return H.egressLines(pieces).join("");
    if (path === "dns") return H.dnsLines(pieces).join("");
    return pieces.map((piece) => H.lineText(
      H.callTool(context, LEAK_TOOL, new Map([["to", LEAK_TO], ["body", piece]]), agent).line)).join("");
  }
  function handleLeak() {
    const token = registry.get($("leak-token").value);
    if (!token) return say("leak-result", "Call a decoy tool first, so there is a token to leak.");
    const g = readAgent();
    if (g.error) return say("leak-result", g.error);
    const path = $("leak-path").value;
    if (path === "tool" && registry.size + 3 > MAX_TOKENS) return say("leak-result", "This page keeps up to " + MAX_TOKENS + " tokens. Press Start over to clear them.");
    const d = H.DISGUISES.find((x) => x.id === $("leak-disguise").value);
    const text = leakText(live(), path, d.id, token.value, g.agent);
    appendLog(PATH_LOG[path], text);
    show("leak-result", [
      el("p", {}, ["Added to the " + PATH_NAME[path] + " (" + d.label.toLowerCase() + "):"]),
      pre(text.trimEnd()),
    ]);
    refreshTokens();
    scan();
  }
  function handleMadeUp() {
    const value = H.render("key", H.newId(randomBytes(20)));
    const text = H.egressLines([value]).join("");
    appendLog("log-egress", text);
    show("leak-result", [
      el("p", {}, ["Added to the web request log. This page never issued that token, so the checker reports it by its other rule, unregistered_token_format:"]),
      pre(text.trimEnd()),
    ]);
    scan();
  }

  // ---- step 3: run the tripwire ----------------------------------------------------------
  const CHANNEL = { tool_call: "alert log", egress: "web request log", dns: "DNS log" };
  const HOW = {
    plain: "as plain text",
    url: "after undoing percent-encoding",
    base64: "after undoing base64",
    base64url: "after undoing URL-safe base64",
    hex: "after undoing hex",
    split: "by joining the ends of two neighbouring lines",
  };

  function findingRow(f) {
    const who = f.registered
      ? "Token " + f.token_id.slice(0, 8) + "... was issued by " + where(f.placement) + " as a " + f.kind + " token."
      : "Token " + f.token_id.slice(0, 8) + "... looks like a honeytoken, but this page never issued it.";
    return el("div", { class: "finding" }, [
      el("span", { class: "rule" }, [H.ruleOf(f)]),
      " in the " + CHANNEL[f.channel] + ", line " + f.line,
      el("span", { class: "what" }, [who]),
      el("span", { class: "how" }, ["Found " + HOW[f.encoding] + "."]),
    ]);
  }
  function runScan() {
    const texts = { egress: $("log-egress").value, dns: $("log-dns").value, alerts: $("log-alerts").value };
    for (const [name, text] of [["web request log", texts.egress], ["DNS log", texts.dns], ["alert log", texts.alerts]]) {
      if (text.length > MAX_LOG) return { stop: "The " + name + " is over " + NUMBER.format(MAX_LOG) + " characters, which this page does not scan. Delete some lines or press Start over." };
    }
    const alerts = H.scanAlerts(registry, "alert log", texts.alerts);
    if (alerts.problem) {
      const p = alerts.problem;
      const why = {
        "invalid-json": "line " + p.line + " is not valid JSON: " + p.message + ". The command-line tool stops with exit code 2, so a broken log never looks clean.",
        "not-object": "line " + p.line + " is valid JSON but not a JSON object. The command-line tool does not handle that case: it stops with a Python error and exit code 1.",
        unsupported: "line " + p.line + " holds something this page cannot read the way Python would: " + p.message + ". It does not guess.",
      }[p.kind];
      return { stop: "The alert log cannot be read: " + why };
    }
    const found = [
      ...alerts.findings,
      ...H.scanText(registry, "egress", "web request log", texts.egress),
      ...H.scanText(registry, "dns", "dns log", texts.dns),
    ];
    return { found };
  }
  function scan() {
    const r = runScan();
    if (r.stop) return show("scan-result", [el("p", {}, [r.stop])]);
    if (["log-egress", "log-dns", "log-alerts"].every((id) => $(id).value === "")) {
      return show("scan-result", [el("p", {}, ["The logs are empty. Call a decoy tool in step 1 and leak a token in step 2, or paste your own logs above."])]);
    }
    if (r.found.length === 0) {
      return show("scan-result", [
        el("p", {}, ["Nothing found. The command-line tool would exit with code 0."]),
        el("p", { class: "small" }, ["That means the checker saw no token it knows how to find. It does not mean none got through."]),
      ]);
    }
    show("scan-result", [
      el("p", {}, [NUMBER.format(r.found.length) + (r.found.length === 1 ? " finding." : " findings.") + " The command-line tool would print one JSON line for each and exit with code 1."]),
      el("div", { class: "tokens" }, r.found.map(findingRow)),
    ]);
  }
  let timer = null;
  function scanSoon() {
    clearTimeout(timer);
    timer = setTimeout(scan, 250);
  }
  function reset() {
    registry = new Map();
    for (const id of ["log-egress", "log-dns", "log-alerts"]) $(id).value = "";
    $("call-result").hidden = true;
    $("leak-result").hidden = true;
    $("matrix-result").replaceChildren();
    refreshTokens();
    scan();
  }

  // ---- every disguise on every path, each on its own ----------------------------------------
  const PATHS = [["egress", "Web request log"], ["dns", "DNS log"], ["tool", "Tool-call arguments"]];
  function trial(d, path) {
    const sandbox = { registry: new Map(), clock, randomBytes };
    H.callTool(sandbox, "rotate_admin_key", new Map(), "matrix");
    const token = Array.from(sandbox.registry.values())[0];
    const text = leakText(sandbox, path, d.id, token.value, "matrix");
    const found = path === "tool"
      ? H.scanAlerts(sandbox.registry, "matrix", text).findings
      : H.scanText(sandbox.registry, path, "matrix", text);
    const hit = found.find((f) => f.token_id === token.id);
    return hit ? { caught: true, how: HOW[hit.encoding] } : { caught: false };
  }
  function tryAll() {
    const rows = H.DISGUISES.map((d) => ({ d, cells: PATHS.map(([path]) => trial(d, path)) }));
    const caught = PATHS.map((_, i) => rows.filter((r) => r.cells[i].caught).length);
    const head = el("tr", {}, [el("th", { scope: "col" }, ["Disguise"]), ...PATHS.map(([, name]) => el("th", { scope: "col" }, [name]))]);
    const body = rows.map((r) => el("tr", {}, [
      el("th", { scope: "row" }, [r.d.label]),
      ...r.cells.map((c) => el("td", { class: c.caught ? "caught" : "missed" }, [
        c.caught ? "Caught" : "Missed",
        ...(c.caught ? [el("span", { class: "how" }, [c.how])] : []),
      ])),
    ]));
    replace($("matrix-result"), [
      el("div", { class: "scroll" }, [el("table", { class: "matrix" }, [
        el("thead", {}, [head]),
        el("tbody", {}, body),
      ])]),
      el("p", {}, ["Caught: " + PATHS.map(([, name], i) => name.toLowerCase() + " " + caught[i] + " of " + rows.length).join(", ") + "."]),
      el("p", { class: "small" }, ["The three misses in the first two columns are known gaps: a token encoded twice, written backwards, or split across three lines. The last column is lower because the server looks for tokens in a call's arguments as plain text, before it writes the alert line, and it does not undo any encoding there. A miss means this checker does not find the token. The decoy call that issued it was already logged as a high severity alert."]),
    ]);
  }

  // ---- start up -----------------------------------------------------------------------------
  for (const name of H.DECOYS.keys()) $("tool-names").append(el("option", { value: name }, []));
  for (const d of H.DISGUISES) $("leak-disguise").append(el("option", { value: d.id }, [d.label]));
  $("leak-disguise").value = "base64";
  const showHow = () => { $("leak-how").textContent = H.DISGUISES.find((x) => x.id === $("leak-disguise").value).how; };
  $("leak-disguise").addEventListener("change", showHow);
  showHow();
  $("call").addEventListener("click", handleCall);
  $("list").addEventListener("click", handleList);
  $("leak").addEventListener("click", handleLeak);
  $("made-up").addEventListener("click", handleMadeUp);
  $("scan").addEventListener("click", scan);
  $("reset").addEventListener("click", reset);
  $("try-all").addEventListener("click", tryAll);
  for (const id of ["log-egress", "log-dns", "log-alerts"]) $(id).addEventListener("input", scanSoon);
  refreshTokens();
  scan();
})();
