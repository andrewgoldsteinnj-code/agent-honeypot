# Browser page: try the tripwire

A static page that lets you call a decoy tool, hide the fake key it returns in a log, and see which disguises the tripwire checker still finds. Plain HTML, CSS and JavaScript. No server, no build step, no network calls, no storage, no third-party scripts. The page's own Content-Security-Policy enforces that.

| File | What it is |
|---|---|
| index.html, style.css, app.js | The page |
| honeypot.js | A JavaScript copy of the token formats and ids, the alert log's hashing and escaping, the five decoys, what one request writes to the alert log, and the tripwire scanner. It also holds the eight ways to hide a token that the page offers |
| tables.js | Character data from Python 3.12 (Unicode 15.0), written by `python scripts/make_web_tables.py`. It makes the copy treat letters, spaces and printable characters the way Python's `re` and `str` do, whatever the browser's own Unicode version is |
| parity-check.js | Run by `tests/test_web_parity.py` with node. Not used by the page |

## View it
`python3 -m http.server -d web 8080` and open http://127.0.0.1:8080/.

## What is tested
`tests/test_web_parity.py` runs the real Python (the token patterns, `decoded_views`, `scan_text`, `scan_alerts`, the alert log, the decoys and a live decoy server) and `honeypot.js` on the same inputs, and fails on any difference. It covers token formats, decoding views, log line splitting, the alert-log reader, JSON reading and writing, hashing, escaping and cutting of arguments, every decoy answer, the alert line each request writes, and every disguise on both text logs, more than 15,000 checks in all. The tests that follow the Python rules for letters and spaces use random strings that mix ASCII, accents, invisible characters, right-to-left marks, characters outside the basic plane and lone surrogates. A second test fails if `tables.js` is out of date, and `tests/test_web_page.py` fails if the page loads anything from outside, uses `innerHTML`, `eval`, `fetch`, storage or a script policy that allows inline code.

## Known limits
- It is a copy of the Python, kept honest by the parity test, not the Python itself.
- `tables.js` is made from Python 3.12 (Unicode 15.0). The tests that compare the page with Python expect that version, which is the one CI uses. On another Python, run `python scripts/make_web_tables.py` and the parity test again before trusting the page.
- It refuses, with a message, what it cannot process exactly as Python would: arguments with a decimal, an exponent, or a whole number past 9,007,199,254,740,991, brackets nested more than 100 levels deep, arguments over 10,000 characters, and logs over 100,000 characters. Reading the alert log, it also stops on a `honeytokens_in_args` that is not a list of text values, because Python reads other shapes in odd ways.
- Tool-call arguments are checked for plain tokens only. The server looks for tokens in the arguments before it writes the alert line, and it does not undo encoding there, so an encoded token in an argument is not flagged by the alert-log scan. The decoy call that issued the token is still logged. The page shows this in its table of disguises (DECISIONS D13).
- The tripwire misses a token encoded twice, written backwards or split across three lines. Those are known gaps from the main README.
- The clock is the browser's, with millisecond precision, so the `time` in an alert line has fewer digits than the Python's.
- The agent id is whatever you type. Caller identity is unverified here, as in the server.
- Honeytokens are made in your browser with its random number generator and exist only on the page. Nothing is stored or sent.
