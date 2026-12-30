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
    for forbidden in ["urllib", "socket", "requests."]:
        assert forbidden not in py
    for forbidden in ["fetch(", "XMLHttpRequest", "WebSocket"]:
        assert forbidden not in html
    # Suggestions/checks must be rendered with textContent, not innerHTML.
    assert ".innerHTML" not in html
