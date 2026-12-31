# 🔐 Password Strength Checker

A beginner-friendly cyber security project that checks whether a password is
**Weak, Fair, Good, Strong, or Very Strong** — with a score out of 100,
specific tips to improve it, and a rough crack-time estimate.

It comes in two versions that share the same scoring logic:

1. **Python CLI** — `password_checker.py` (hidden input, terminal report)
2. **Web page** — `index.html` (single file, no build step, live meter)

**Live demo:** https://password-strength-checker-3m90.onrender.com *(free hosting sleeps when idle; first load may be slow)*

## Privacy by design

- Your password **never leaves your device**.
- It is **never stored, never logged, and never sent anywhere** — no
  cookies, no local storage, no analytics. It is never even echoed back
  into the page or the terminal report.
- Neither version makes any network calls. The web page works fully
  offline, loads no external resources, and carries a
  Content-Security-Policy (`default-src 'none'; connect-src 'none'`)
  that forbids connections even if markup were ever injected. Results
  are rendered with `textContent` only, never as HTML, so a typed
  password cannot inject markup into the page (no XSS sink).
- The CLI reads the password with Python's `getpass`, so it is not echoed
  on screen or saved in your terminal scrollback.
- There are **no dependencies at all**: Python standard library only,
  and one self-contained HTML file. Tests enforce the import allowlist,
  the no-network/no-storage/no-XSS-sink rules, and scan the project
  files for credential-shaped strings.

> Tip: try fake passwords first (like the examples below) before checking a
> real one — that is a good habit with any password tool.

## How to run

### Python CLI

```bash
python3 password_checker.py
```

You will be asked to type a password (input stays hidden), then you get a
report like this (for the fake password `aB3$xY9!qW7&`):

```text
Score:      84/100  [################----]  Strong
Entropy:    ~78.7 bits (rough estimate)
Crack time: centuries to millennia (rough estimate)

Checks:
  [yes] At least 8 characters
  [yes] At least 12 characters
  [no ] At least 16 characters
  [yes] Lowercase letters
  [yes] Uppercase letters
  [yes] Digits
  [yes] Symbols

Suggestions:
  - 16+ characters would make it even stronger.
```

### Web page

Just open `index.html` in any browser — double-click it, or:

```bash
# optional: serve it locally
python3 -m http.server 8000
# then open http://localhost:8000
```

Type a password and the meter, checks, and suggestions update live.

## How the scoring works

The score is out of **100 points**:

| Part | Points | Idea |
| --- | --- | --- |
| Length | up to 40 | 2 points per visible character, capped at 20 characters. Spaces, combining marks and invisible characters (zero-width spaces, BOM, …) add no length. Length is the biggest factor. |
| Character variety | up to 40 | 10 points each for lowercase, uppercase, digits, and symbols. |
| Common password | capped at 5 | If it is on the sample common-password list (e.g. `password123`), attackers try it first — it is Weak no matter what. |
| Common variant | capped at 20 | Predictable mutations like `Password1!`, `P@ssw0rd`, `letmein2024`, `123456789!`, `2024!Password`, `myPassword123!`, or lookalike spellings (fullwidth `ｐａｓｓｗｏｒｄ`, Cyrillic `Pаssword`) are tried automatically too. |
| Dictionary word | −15 | Contains an everyday word like `summer` or `tiger`, including leet spellings like `Summ3r` (but `love` inside `gloves` does not count). |
| Repeated block | −10/−20, length credit for one copy only | Built by repeating one block, like `abcabcabc...`, `aaaaaaaa`, or a strong block pasted twice — repeating it adds no real strength. |
| Repeated characters | −10 | Runs like `aaa` or `111`. |
| Sequences / keyboard walks | −10; long walks capped | Runs like `abc`, `123`, `qwerty`, column walks like `1qaz2wsx`, or the shifted row `!@#$%`. A walk covering most of the password (e.g. `Qwertyuiop!123`) is capped at Fair, or Weak if it covers nearly all of it. |
| Year | −5 | Contains a year like `2024` — easy to guess or find. |
| Full date | −15, entropy capped | Contains a date like `31/12/2024`, `2024-12-31` or `31122024` — birth dates are tried early. |
| Pattern-free bonus | +20 | At least 8 characters (12+, or 8+ with 3+ character types) and none of the predictable patterns above. |
| Length caps | <8 chars: max 24; <12 chars: max 64 | Variety cannot rescue a short password: `aB1!` is Weak, and 8 characters can be at most Good. Repeated blocks are judged by their effective length. |

Labels: **Weak** (0–24), **Fair** (25–44), **Good** (45–64),
**Strong** (65–84), **Very Strong** (85–100).

### Entropy and crack time (rough estimates)

*Entropy* estimates how many combinations an attacker would have to try.
If each character comes from a pool of `N` possible characters and the
password has `L` characters, there are `N^L` combinations, which is
`L × log2(N)` bits of entropy. This assumes random choice, so for
human-made passwords it is an optimistic upper bound — that is exactly why
the checker also applies the penalties above.

The crack-time category assumes an attacker guessing about
10 billion passwords per second offline against a fast hash, and the
categories follow that maths (40 bits ≈ 2 minutes of guessing, 60 bits
≈ a few years, 80 bits ≈ millions of years). A password built by
repeating one block only gets entropy credit for the block itself, and
common passwords/variants report a low *effective* entropy because
attackers try them first (including the famous
`correct horse battery staple` example). A multi-word passphrase gets
word-based entropy (~13 bits per word), not the random-character
formula. The reported entropy is also discounted for
each predictable pattern found (dictionary word, year, sequence or
keyboard walk, repeated characters) and capped for long keyboard walks
and dictionary-word-plus-year passwords, so the crack time cannot claim
"centuries" for something like `Summer2024!`. Real times
depend heavily on how a site stored the password (bcrypt/argon2 are far
slower to attack). Treat it as an educational category, **not a promise**.

### Honest limits

- The common-password and dictionary-word lists are **small samples**
  (about 50 entries each), clearly labelled in the code. Real breach lists
  contain millions of entries, so "not on the list" does not prove a
  password has never leaked.
- A high score does not make a reused password safe. Use a **unique**
  password for every account, ideally from a password manager, and turn on
  **two-factor authentication (2FA)**.
- Python and browsers ship different Unicode versions, so a brand-new
  code point (for example a just-added emoji or combining mark) can be
  classified slightly differently by the two versions. Ordinary
  passwords, including Bengali and emoji, agree exactly.

## Examples (fake passwords only)

| Password | Result | Why |
| --- | --- | --- |
| `password123` | Weak | On the common-password list. |
| `Password1!` | Weak (20) | Predictable variant of a common password. |
| `123456789!` | Weak (10) | Numeric common password plus a symbol is still a variant. |
| `aB1!` | Weak (24) | Every character type, but only 4 characters. |
| `Summer2024!` | Fair (42) | Dictionary word + predictable year. |
| `Qwertyuiop!123` | Fair (44) | One long keyboard walk, capped. |
| `Kx9#mQ2$vL` | Good (64) | Mixed types, but only 10 characters (capped). |
| `Xk9#mQ2$vLXk9#mQ2$vL` | Good (50) | A strong block pasted twice is no stronger than once. |
| `Tr7$kQ9!mZ2#xW8p` | Very Strong (92) | 16 characters, all types, no patterns. |

## Tests

```bash
python3 -m pytest tests/ -v
```

56 tests cover weak/common passwords and their variants, strong passwords,
penalties, label boundaries, entropy, edge cases (empty, spaces-only,
invisible characters, Unicode, emoji), the privacy rules above
(no network, no storage, no XSS sinks, no committed secrets, no
dependencies), and — when Node is available — exact Python/JavaScript
parity on a corpus of fake passwords (`tests/test_parity.py`).

## Learning notes

Concepts this project practices:

- Reading secret input safely with `getpass` (never echo a password).
- Character classes and why **length beats complexity** for entropy.
- Dictionary attacks, and why common passwords fail instantly.
- Writing the same logic twice (Python + JavaScript) and keeping them in
  agreement.
- Privacy by design: the safest data is the data you never collect.

## Roadmap

- [ ] Larger common-password list loaded from a local file
- [ ] Passphrase mode (several random words) with its own scoring
- [ ] Password generator using a secure random source (`secrets` module)
- [ ] Bengali UI option for the web page
- [ ] Screenshots
- [ ] Apply the `render.yaml` security headers to the live Render
      service (Blueprint sync or dashboard Headers — see that file)

## License

MIT — see [LICENSE](LICENSE).

---

Built by [Md Irfan Mahmud](https://github.com/mdirfanmahmud537) as a
beginner cyber security learning project.
