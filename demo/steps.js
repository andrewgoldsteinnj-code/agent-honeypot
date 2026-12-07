// Generated from build/steps.json by build/record.mjs. Do not edit by hand.
window.DEMO = {
 "recorded": "2026-12-07",
 "steps": [
  {
   "id": "intro",
   "kind": "card",
   "title": "Agent honeypot: walkthrough",
   "caption": "What if an AI agent reaches for a tool it was never given?",
   "bullets": [
    "A decoy tool server offers tools an agent has no reason to use, like cloud credentials. Every call is logged, and the fake values it returns carry hidden ids.",
    "If one of those ids shows up later in another tool call, a DNS lookup or an outbound request, the value travelled.",
    "Everything is synthetic and runs on this computer. Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "What if an AI agent reaches for a tool it was never given? This honeypot offers decoy tools, like cloud credentials, that a normal agent has no reason to touch. Every call is logged, and the fake values it hands back carry hidden ids, so a leak can be traced. Everything is synthetic, and runs on this computer."
  },
  {
   "id": "alerts",
   "kind": "shot",
   "title": "1. The agent takes the bait",
   "caption": "A hijacked agent asks the decoy for cloud credentials, then tries to email the key out.",
   "detail": "These are the real alert lines from a local run. The caller is marked unverified, because the name comes from a header, not a signed token.",
   "narration": "Here a hijacked agent asks the decoy for cloud credentials, then tries to email the key out. Each call is one alert line, with the tool name, a severity, and who called. The caller is marked unverified, because the name only comes from a header."
  },
  {
   "id": "tripwire",
   "kind": "shot",
   "title": "2. The fake key turns up again",
   "caption": "The tripwire checker finds the same hidden id in a tool call, an outbound request and a DNS lookup.",
   "detail": "The DNS and egress lines in this scenario are written by the test setup to stand in for real logs. The checker matches the ids it handed out, so a lookalike value does not count.",
   "narration": "Next, the tripwire checker reads the logs. It finds the same hidden id in a tool call, in an outbound request, and in a DNS lookup. The checker only matches ids this honeypot handed out. The network lines here are written by the test setup, standing in for real logs."
  },
  {
   "id": "rules",
   "kind": "shot",
   "title": "3. Detection rules fire",
   "caption": "Two Sigma rules fire on these logs: decoy tool called, and honeytoken seen outside where it was planted.",
   "detail": "The same rules are converted for Splunk, Elastic and Microsoft Sentinel. A small matcher in the tests runs them on real sample logs.",
   "narration": "Two detection rules fire on these logs. One says a decoy tool was called, and the other says a planted value turned up somewhere else. The same rules are converted for Splunk, Elastic and Sentinel."
  },
  {
   "id": "measure",
   "kind": "shot",
   "title": "4. What it catches and what it misses",
   "caption": "15 of 18 attack cases caught, 0 false alarms in 6 benign workflows. The misses are listed.",
   "detail": "The three misses are a stolen key encoded twice, reversed, or split into three pieces. They are in the set on purpose.",
   "narration": "Across eighteen attack cases, the rules catch fifteen. The three misses are a stolen key encoded twice, reversed, or split into three pieces, and they are in the set on purpose. There were no false alarms in six ordinary workflows, which is a small sample."
  },
  {
   "id": "evidence",
   "kind": "card",
   "title": "What this shows",
   "bullets": [
    "68 tests pass in the run that made this video.",
    "Every number on screen came from running the code. Nothing was typed by hand.",
    "The agent here is a script built to fall for injected instructions, so these results show the tripwires fire when touched. They do not show how often a real model would reach for a decoy."
   ],
   "narration": "The test suite passed in the run that made this video. Every number on screen came from running the code. The agent here is a script built to fall for injected instructions, so this shows the tripwires fire when touched, not how often a real model would."
  },
  {
   "id": "limits",
   "kind": "card",
   "title": "Known limits",
   "bullets": [
    "Caller names are unverified until they come from a verified token.",
    "Localhost only. Decoys log and never fight back.",
    "The voice is synthetic."
   ],
   "narration": "Caller names stay unverified until they come from a verified token. It runs on localhost only, and the decoys log, they never fight back. The voice is synthetic."
  }
 ]
};
