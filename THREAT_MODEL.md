# Threat model (v0)

## What this is for
Spotting an AI agent that does something no legitimate task needs: calling a credential, secrets, export or email tool it was never meant to use, or carrying a value it got from one into somewhere else.

## What it catches
- A prompt-injected or hijacked agent that calls a decoy tool (`decoy_tool_call`, high).
- A client probing for tools by name (`unknown_tool_call`, medium).
- A honeytoken that travels: fed back into a tool call, sent out over HTTP, or looked up in DNS (`honeytoken_seen`).
- Token-shaped values nobody issued (`unregistered_token_format`).
- An agent that obeys an instruction hidden in a document it was only meant to read (`canary_hit`, high).

## What it does not catch
- An agent that never touches a decoy. A honeypot is a tripwire, not a full detection layer.
- A careful attacker who reads tool descriptions and skips anything that looks like bait. Decoy names are made to look real, which also makes them tempting to a confused but honest agent; that is the trade-off.
- Exfiltration through a channel whose log isn't given to the tripwire checker.
- A token that is transformed more than the checker undoes: encoded twice, reversed, or split into three or more pieces. It undoes one layer of base64, hex or percent-encoding and rejoins a two-piece split (DECISIONS D9).
- An encoded token inside a tool call's arguments. The server looks for tokens in the arguments as plain text before it writes the alert and does not decode there, so only a plain token fed back into a call is flagged. The decoy call that issued the token is still logged (DECISIONS D13).

## Trust boundaries
- Tool names and arguments come from the caller and are untrusted. They are hashed, cut and escaped before they reach the log.
- The caller id is a header and is unverified (DECISIONS D4).
- The token registry is the map of every tripwire. It holds only synthetic values, but keep it where agents can't read it.

## Safety
Synthetic data only. Token formats can't be real credentials, and hostnames use the reserved `.test` domain, so nothing resolves on the internet. Localhost only. Nothing in this repo is aimed at anyone else's systems.
