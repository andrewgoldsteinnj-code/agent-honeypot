"""The in-browser tripwire tester stays offline and safe (DECISIONS D13).

The page is static files. These checks read them as text and fail if one starts loading
something from outside, building HTML from text, storing anything, or running code the
security policy would not allow. They need no browser and no network.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
PAGE = (WEB / "index.html").read_text(encoding="utf-8")
APP = (WEB / "app.js").read_text(encoding="utf-8")
PAGE_FILES = [WEB / "index.html", WEB / "style.css", WEB / "app.js", WEB / "honeypot.js", WEB / "tables.js"]
SHIPPED_JS = [WEB / "app.js", WEB / "honeypot.js", WEB / "tables.js"]  # parity-check.js is run by node, not loaded


def test_the_security_policy_blocks_everything_the_page_does_not_need():
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', PAGE).group(1)
    directives = {d.split()[0]: d.split()[1:] for d in csp.split("; ")}
    assert directives["default-src"] == ["'none'"]
    assert directives["connect-src"] == ["'none'"]
    assert directives["script-src"] == ["'self'"]
    assert directives["style-src"] == ["'self'"]
    assert directives["base-uri"] == ["'none'"]
    assert directives["form-action"] == ["'none'"]
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp


def test_no_script_style_or_event_handler_is_written_inline():
    assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>\s*\S", PAGE), "an inline script body"
    assert "<style" not in PAGE and not re.search(r"\sstyle=", PAGE)
    assert not re.search(r"\son[a-z]+\s*=", PAGE), "an inline event handler"


def test_scripts_and_styles_come_from_this_folder_in_order():
    scripts = re.findall(r'<script src="([^"]+)"', PAGE)
    assert scripts == ["tables.js", "honeypot.js", "app.js"]
    sheets = re.findall(r'<link rel="stylesheet" href="([^"]+)"', PAGE)
    assert sheets == ["style.css"]
    for name in scripts + sheets:
        assert (WEB / name).is_file() and "/" not in name and ":" not in name, name


def test_the_page_uses_no_network_storage_or_ways_to_build_html_from_text():
    banned = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"",
              "fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "localStorage", "sessionStorage",
              "indexedDB", "document.cookie", "importScripts", "import(", "window.open", "location.", "postMessage")
    for path in SHIPPED_JS:
        text = path.read_text(encoding="utf-8")
        for word in banned:
            assert word not in text, f"{path.name} uses {word}"


def test_the_page_script_never_sets_a_link_a_source_a_style_or_a_handler():
    # Attributes go in with setAttribute through `el`. These are the ones that could load or run something.
    for key in ("href", "src", "style", "srcdoc", "formaction", "action"):
        assert not re.search(rf'\bel\("[a-z0-9]+", \{{[^}}]*\b{key}\b\s*:', APP), key
    assert not re.search(r'\bel\("[a-z0-9]+", \{[^}]*\bon[a-z]+\s*:', APP)
    assert not re.search(r'setAttribute\(\s*["\'](?:on|href|src|style)', APP)


def test_only_made_up_addresses_appear_in_the_scripts():
    allowed = {"https://", "https://paste.example.test/new"}
    for path in SHIPPED_JS:
        for found in re.findall(r"https?://[^\"'\s]*", path.read_text(encoding="utf-8")):
            assert found in allowed, f"{path.name} names {found}"
    # The page names one real address: the link to the code. Nothing else in the HTML may.
    outside = re.sub(r"<a [^>]*>", "", PAGE)
    assert not re.search(r"https?://", outside)
    assert "@import" not in (WEB / "style.css").read_text(encoding="utf-8")
    assert "url(" not in (WEB / "style.css").read_text(encoding="utf-8")


def test_every_id_the_script_uses_is_on_the_page_once():
    ids = re.findall(r'\sid="([^"]+)"', PAGE)
    assert len(ids) == len(set(ids)), "an id is used twice"
    used = set(re.findall(r'\$\("([a-z0-9-]+)"\)', APP)) | set(re.findall(r'\["(log-[a-z]+)"', APP)) | set(re.findall(r'"(log-[a-z]+)"', APP))
    assert used, "found no ids in app.js"
    assert used <= set(ids), sorted(used - set(ids))
    for target in re.findall(r'\sfor="([^"]+)"|aria-labelledby="([^"]+)"|\slist="([^"]+)"', PAGE):
        assert any(t in ids for t in target if t), target


def test_no_token_shaped_value_is_committed():
    """Tokens are made when the page runs. A stored one would look like a leaked key to a scanner."""
    shaped = re.compile(r"hpt_(?:key|secret)_[a-z2-7]{26}|\b[a-z2-7]{26}\.canary\.honeypot\.test|/canary/[a-z2-7]{26}", re.I)
    files = list(WEB.glob("*")) + list((ROOT / "tests").glob("test_web_*.py")) + [ROOT / "scripts" / "make_web_tables.py"]
    for path in files:
        if path.is_file():
            assert not shaped.search(path.read_text(encoding="utf-8")), path.name


def test_the_page_says_what_it_is_and_what_it_cannot_do():
    text = " ".join(PAGE.split())
    for line in ("runs a JavaScript copy of the honeypot's code in your browser", "No server runs, nothing leaves your browser",
                 "a copy of the Python code", "Python 3.12 (Unicode 15.0)", "plain text only", "The agent id is whatever you type",
                 "Built with Claude Code"):
        assert line in text, line


def test_plain_writing_in_the_page_files():
    for path in PAGE_FILES + [WEB / "README.md"]:
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text and "\u2013" not in text, f"{path.name} has a dash that is not a hyphen"
