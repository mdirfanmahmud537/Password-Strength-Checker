"""
Python/JavaScript parity test.

The web page (index.html) re-implements the scoring logic in JavaScript.
This test runs that JavaScript under Node (if available) on a corpus of
fake passwords and checks score, label, entropy, crack time, checks and
suggestions match the Python version exactly. It is skipped when Node
is not installed, so the Python tests still run anywhere.
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from password_checker import check_password  # noqa: E402

CASES = [
    "", "a", "aB1!", "aB1!xY9#", "Password1!", "P@ssw0rd", "Qwerty123!",
    "letmein2024", "password123", "123456", "a" * 20,
    "Abc123Abc123Abc123!", "পাসওয়ার্ড123!A", "éÉ1!abcd",
    "éÉ1!abcd", "١٢٣٤٥٦٧٨", "😀" * 8, "        ",
    "correct horse battery staple", "Gloves9!xQ", "Million9!xQ",
    "yz0A!bcdef", "Summer2024!", "Tr7$kQ9!mZ2#xW8p", "Kx9#mQ2$vL",
    "aaaBBB111!!!", "Abcdef123!xy", "abcdefghijkl", "Dhaka2026!x",
    "zxcvbnm123", "9876543210", "aB3$xY9!qW7&",
    "hello world this is long", "   aB1!xY9#   ",
    # 2026-12-31 audit: common variants, repeats, keyboard walks,
    # leet dictionary words, lookalikes and invisible characters.
    "123456!", "123456789!", "abc123!", "aa123456!", "2024!Password",
    "myPassword123!", "passwordpassword", "Xk9#mQ2$vLXk9#mQ2$vL",
    "!Abc123Abc123Abc123", "Qwertyuiop!123", "Asdfghjkl123!@#",
    "1qaz2wsx!QAZ", "!@#$%^&*()_+", "13579!aB", "place9!xQ2",
    "Summ3r2024!", "T1ger2024!", "ｐａｓｓｗｏｒｄ123!", "Pаssword123!",
    "a" + "\u200b" * 15, "\ufeff" * 8, "\x85" * 8, "\x1c" * 8,
    "a" + "\u0301" * 15, "\U0001f600\ufe0f" * 8, "½¼¾⅓⅔⅛1!aB",
    "welcomehome1", "𐐨summer2024!",
    # 2026-12-31 round-3: full dates, famous/passphrase entropy.
    "31/12/2024Aa!x", "01011990Aa!x", "2024-12-31Xk9#", "31122024!aB",
    "correcthorsebatterystaple", "alpha bravo charlie delta",
    "hello world this is a test",
]

NODE_RUNNER = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const js = html.match(/<script>([\\s\\S]*)<\\/script>/)[1];
const m = { exports: {} };
new Function("module", "exports", js)(m, m.exports);
let data = "";
process.stdin.on("data", d => data += d).on("end", () => {
  const cases = JSON.parse(data);
  console.log(JSON.stringify(cases.map(c => {
    const r = m.exports.checkPassword(c);
    return [r.score, r.label, r.entropyBits, r.crackTime,
            r.checks, r.suggestions];
  })));
});
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node not installed")
def test_javascript_matches_python():
    proc = subprocess.run(
        ["node", "-e", NODE_RUNNER, str(ROOT / "index.html")],
        input=json.dumps(CASES), capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    js_results = json.loads(proc.stdout)
    for case, js in zip(CASES, js_results):
        r = check_password(case)
        py = [r.score, r.label, r.entropy_bits, r.crack_time,
              r.checks, r.suggestions]
        assert py == js, f"parity mismatch for {case!r}:\npy={py}\njs={js}"


def test_no_network_calls_in_either_version():
    py = (ROOT / "password_checker.py").read_text()
    html = (ROOT / "index.html").read_text()
    for forbidden in ["urllib", "socket", "requests.", "http.client",
                      "ftplib", "smtplib", "subprocess", "os.system",
                      "logging", "open("]:
        assert forbidden not in py, forbidden
    for forbidden in ["fetch(", "XMLHttpRequest", "WebSocket",
                      "sendBeacon", "EventSource", "import(",
                      "localStorage", "sessionStorage", "indexedDB",
                      "document.cookie", "caches."]:
        assert forbidden not in html, forbidden
    # No external resources are fetched: the only URLs in the page are
    # the SVG namespace in the data-URI favicon, the og:url meta, and
    # footer anchor links (navigation only, never loaded by the page).
    urls = re.findall(r"https?://[^\s\"'<>%]+", html)
    assert urls == [
        "https://password-strength-checker-3m90.onrender.com/",
        "http://www.w3.org/2000/svg",
        "https://github.com/mdirfanmahmud537",
        "https://github.com/mdirfanmahmud537/Password-Strength-Checker",
    ], urls
    assert "<script src" not in html
    assert "@import" not in html
    assert "url(" not in html
    # Defence in depth: the CSP forbids connections and external
    # resources even if markup were ever injected into the page.
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "connect-src 'none'" in html
    assert 'name="referrer" content="no-referrer"' in html
    # Suggestions/checks must be rendered with textContent only —
    # no HTML-parsing sink may ever touch the typed password (XSS).
    assert "textContent" in html
    for sink in [".innerHTML", ".outerHTML", "insertAdjacentHTML",
                 "document.write", "eval(", "new Function",
                 "setAttribute(\"href\"", "setAttribute('href'"]:
        assert sink not in html, sink
    # The meter must not keep announcing the previous password's
    # label/score after the input is cleared.
    assert 'removeAttribute("aria-valuetext")' in html


def test_python_imports_are_stdlib_allowlist_only():
    # No third-party dependencies: the CLI imports only these stdlib
    # modules, none of which can make a network call as used here.
    import ast
    tree = ast.parse((ROOT / "password_checker.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "getpass", "math", "re", "sys",
                        "unicodedata", "dataclasses"}, imported
    # And no dependency manifests exist to pull anything in.
    for manifest in ["requirements.txt", "package.json", "Pipfile",
                     "pyproject.toml", "setup.py"]:
        assert not (ROOT / manifest).exists(), manifest


def test_no_secrets_committed_in_project_files():
    # Credential-shaped strings must never appear in the repo. The
    # patterns are built so this test file does not match itself.
    patterns = [
        r"ghp_" + r"[A-Za-z0-9]{20,}",
        r"github_pat_" + r"[A-Za-z0-9_]{20,}",
        r"sk-" + r"[A-Za-z0-9]{20,}",
        r"AKIA" + r"[A-Z0-9]{16}",
        r"BEGIN [A-Z ]*PRIVATE" + r" KEY",
        r"xox[baprs]-" + r"[A-Za-z0-9-]{10,}",
    ]
    for path in [ROOT / "password_checker.py", ROOT / "index.html",
                 ROOT / "README.md",
                 ROOT / "tests" / "test_password_checker.py",
                 ROOT / "tests" / "test_parity.py"]:
        text = path.read_text()
        for pattern in patterns:
            assert not re.search(pattern, text), (path.name, pattern)


def test_cli_report_never_prints_the_password():
    # print_report receives only the Result; even so, prove a marker
    # password cannot appear in anything the CLI prints.
    import contextlib
    import io

    from password_checker import check_password, print_report
    marker = "ZqxMarker987!<script>"
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        print_report(check_password(marker))
    output = buffer.getvalue()
    assert marker not in output
    assert "ZqxMarker987" not in output
    assert "<script>" not in output
