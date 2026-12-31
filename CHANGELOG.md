# Changelog

## 2026-12-31 — round-3 audit (10/10 pass)

- Full dates (`31/12/2024`, `2024-12-31`, `31122024`) are penalised
  harder than a bare year and their entropy is capped: a birth date
  plus `Aa!x` no longer claims "centuries".
- The famous xkcd passphrase (`correct horse battery staple`, with or
  without spaces) is treated as a common-password variant — it is in
  every attacker's list. Multi-word passphrases get word-based entropy
  (~13 bits/word) instead of the random-character formula.
- A huge pasted input (100k characters) can no longer freeze the page
  or CLI: the repeated-block search is capped. The web input is capped
  at 1024 characters.
- Web page: Clear button; a shown password re-hides after 15 seconds
  and when the tab is hidden; Open Graph meta; author/source links;
  noscript note.
- CLI refuses a password passed as a command-line argument (it would
  land in shell history and the process list).
- Added `render.yaml` Blueprint with framing/security headers for the
  static site (see the note in that file: dashboard-created services
  need a Blueprint sync or the same headers set in the dashboard),
  A GitHub Actions workflow is prepared locally but the GitHub App
  cannot push workflow files — it needs to be added once via the
  GitHub web UI.
- Tests: 51 → 56.
