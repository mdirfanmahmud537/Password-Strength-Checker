# 🔐 Password Strength Checker

A beginner-friendly cyber security project that checks whether a password is
**Weak, Fair, Good, Strong, or Very Strong** — with a score out of 100,
specific tips to improve it, and a rough crack-time estimate.

It comes in two versions that share the same scoring logic:

1. **Python CLI** — `password_checker.py` (hidden input, terminal report)
2. **Web page** — `index.html` (single file, no build step, live meter)

## Privacy by design

- Your password **never leaves your device**.
- It is **never stored, never logged, and never sent anywhere**.
- Neither version makes any network calls. The web page works fully offline.
- The CLI reads the password with Python's `getpass`, so it is not echoed
  on screen or saved in your terminal scrollback.

> Tip: try fake passwords first (like the examples below) before checking a
> real one — that is a good habit with any password tool.

## How to run

### Python CLI

```bash
python3 password_checker.py
```

You will be asked to type a password (input stays hidden), then you get a
report like this (fake example):

```text
Score:      84/100  [################----]  Strong
Entropy:    ~78.7 bits (rough estimate)
Crack time: decades or more (rough estimate)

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
| Length | up to 40 | 2 points per character, capped at 20 characters. Length is the biggest factor. |
| Character variety | up to 40 | 10 points each for lowercase, uppercase, digits, and symbols. |
| Common password | capped at 5 | If it is on the sample common-password list (e.g. `password123`), attackers try it first — it is Weak no matter what. |
| Dictionary word | −15 | Contains an everyday word like `summer` or `tiger`. |
| Repeated characters | −10 | Runs like `aaa` or `111`. |
| Sequences | −10 | Runs like `abc`, `xyz`, or `123`. |
| Pattern-free bonus | +20 | At least 8 characters and none of the predictable patterns above. |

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
10 billion passwords per second offline against a fast hash. Real times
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

## Examples (fake passwords only)

| Password | Result | Why |
| --- | --- | --- |
| `password123` | Weak | On the common-password list. |
| `Summer2024!` | Good (47) | Dictionary word + predictable year. |
| `Kx9#mQ2$vL` | Strong (80) | Mixed types, but only 10 characters. |
| `Tr7$kQ9!mZ2#xW8p` | Very Strong | 16 characters, all types, no patterns. |

## Tests

```bash
python3 -m pytest tests/ -v
```

Tests cover weak/common passwords, strong passwords, penalties, label
boundaries, entropy, and edge cases (empty, spaces-only, Unicode).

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
- [ ] Screenshots and a live demo link

## License

MIT — see [LICENSE](LICENSE).

---

Built by [Md Irfan Mahmud](https://github.com/mdirfanmahmud537) as a
beginner cyber security learning project.
