#!/usr/bin/env python3
"""
Password Strength Checker (beginner-friendly)

What this program does
----------------------
It looks at a password YOU type on YOUR computer and estimates how strong
it is: Weak / Fair / Good / Strong / Very Strong, with a score out of 100
and specific tips to improve it.

Privacy by design
-----------------
- The password never leaves your device.
- It is never stored, never logged, and never sent anywhere.
- There are no network calls in this file at all.
- The CLI reads the password with getpass, so it is not echoed on screen.

This is a learning project. The score is an educational estimate, not a
guarantee. A strong password should also be unique for every account and
paired with two-factor authentication (2FA) where possible.
"""

from __future__ import annotations

import getpass
import math
import re
import unicodedata
from dataclasses import dataclass, field

# A small SAMPLE list of very common passwords. Real breach lists contain
# millions of entries; this short list only catches the most obvious ones.
# It is labelled a sample on purpose — do not treat it as complete.
COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789", "12345678",
    "12345", "123123", "111111", "qwerty", "abc123", "football",
    "monkey", "dragon", "master", "sunshine", "princess", "welcome",
    "shadow", "superman", "michael", "ninja", "mustang", "charlie",
    "aa123456", "donald", "freedom", "whatever", "baseball", "login",
    "admin", "letmein", "iloveyou", "trustno1", "starwars", "computer",
    "michelle", "jessica", "pepper", "1234", "1234567", "654321",
    "7777777", "qwerty123", "zxcvbnm", "asdfgh", "killer", "george",
    "samsung", "asdf", "qazwsx", "liverpool", "cheese", "matrix",
}

# A small SAMPLE list of everyday dictionary-ish words. If a password is
# basically one of these words (plus maybe a number), attackers who try
# dictionary words first will find it quickly.
COMMON_WORDS = {
    "love", "happy", "summer", "winter", "spring", "autumn", "banana",
    "orange", "apple", "tiger", "lion", "eagle", "river", "mountain",
    "ocean", "forest", "garden", "window", "silver", "golden", "secret",
    "hello", "world", "magic", "power", "storm", "thunder", "rainbow",
    "butterfly", "elephant", "dolphin", "penguin", "rocket", "planet",
    "coffee", "chocolate", "music", "guitar", "dance", "smile", "dream",
    "friend", "family", "school", "college", "cricket", "football",
    "bangladesh", "dhaka", "germany", "berlin", "student", "teacher",
}

# Character sets used for the entropy estimate. "Pool size" means: how many
# different characters could appear at each position?
POOL_SIZES = {
    "lowercase": 26,   # a-z and other lowercase letters
    "uppercase": 26,   # A-Z and other uppercase letters
    "digits": 10,      # 0-9 and other decimal digits
    "symbols": 32,     # punctuation and friends (not spaces)
    "other_letters": 50,  # letters without case, e.g. Bengali letters
}


@dataclass
class Result:
    """Everything the checker found out about one password."""

    score: int                       # 0-100
    label: str                       # Weak / Fair / Good / Strong / Very Strong
    entropy_bits: float              # rough entropy estimate
    crack_time: str                  # rough-estimate category, e.g. "years"
    checks: dict[str, bool] = field(default_factory=dict)
    suggestions: list[str] = field(default_factory=list)


def _chars(password: str) -> list[str]:
    """Characters as Unicode code points (matches [...pw] in JavaScript)."""
    return list(unicodedata.normalize("NFC", password))


def _category(char: str) -> str:
    return unicodedata.category(char)


def _has_repeated_chars(password: str) -> bool:
    """True if the same character repeats 3+ times in a row, e.g. 'aaa'."""
    chars = _chars(password)
    return any(chars[i] == chars[i + 1] == chars[i + 2]
               for i in range(len(chars) - 2))


def _repeated_block(password: str) -> tuple[int, int] | None:
    """
    Detect a block repeated to build most of the password, e.g.
    'Abc123Abc123Abc123!' or 'aaaaaaaaaaaaaaaaaaaa'.
    Returns (block_length, repeat_count) or None.
    """
    chars = _chars(password)
    n = len(chars)
    for block_len in range(1, n // 3 + 1):
        block = chars[:block_len]
        repeats = 0
        pos = 0
        while chars[pos:pos + block_len] == block:
            repeats += 1
            pos += block_len
        # The repeated part must cover at least 3 blocks and most of
        # the password; a short accidental repeat is not a pattern.
        if repeats >= 3 and pos >= max(6, int(n * 0.75)):
            return block_len, repeats
    return None


def _has_sequence(password: str) -> bool:
    """
    True for runs like 'abc', 'xyz', '123', '321' or keyboard walks
    like 'qwerty' / 'asdf' (3+ long). Alphabet and digits are checked
    separately so 'yz0' is NOT falsely called a sequence.
    """
    lowered = unicodedata.normalize("NFC", password).lower()
    rows = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "1234567890",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ]
    chars = list(lowered)
    for i in range(len(chars) - 2):
        chunk = "".join(chars[i:i + 3])
        if any(chunk in row or chunk in row[::-1] for row in rows):
            return True
    return False


def _contains_common_word(password: str) -> bool:
    """
    True if a common dictionary-ish word appears as a recognisable part
    of the password. A word buried inside a longer word does not count:
    'love' inside 'gloves' and 'lion' inside 'million' are not flagged,
    but 'Summer2024!' is.
    """
    lowered = unicodedata.normalize("NFC", password).lower()
    for word in COMMON_WORDS:
        for match in re.finditer(re.escape(word), lowered):
            before = lowered[match.start() - 1] if match.start() else ""
            after = lowered[match.end()] if match.end() < len(lowered) else ""
            before_is_letter = before.isalpha()
            after_is_letter = after.isalpha()
            if len(word) <= 4:
                # Short words must stand alone (not touch other letters).
                if not before_is_letter and not after_is_letter:
                    return True
            elif not (before_is_letter and after_is_letter):
                return True
    return False


_LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "1": "i", "3": "e",
                       "5": "s", "7": "t", "$": "s", "!": "i"})


def _is_common_variant(password: str) -> bool:
    """
    True for predictable variants of common passwords, e.g.
    'Password1!', 'P@ssw0rd', 'qwerty123!' or 'letmein2024'.
    Attackers try these mutations automatically.
    """
    lowered = unicodedata.normalize("NFC", password).lower()
    if lowered in COMMON_PASSWORDS:
        return True
    # Undo simple leet substitutions, keep letters only, then drop a
    # trailing year/number the way 'password2024' is built.
    decoded = lowered.translate(_LEET)
    letters = re.sub(r"[^a-z]", "", decoded)
    # 'Password1!' -> strip trailing symbols/digits -> 'password'
    trimmed = re.sub(r"[^a-z]+$", "", lowered)
    trimmed = re.sub(r"\d+$", "", trimmed)
    candidates = {letters, trimmed, re.sub(r"[^a-z]", "", trimmed.translate(_LEET))}
    return bool(candidates & COMMON_PASSWORDS)


def _has_year(password: str) -> bool:
    """True if a year like 1999 or 2024 appears (often a birth year)."""
    return re.search(r"(?:19|20)\d\d", password) is not None


def estimate_entropy_bits(password: str, checks: dict[str, bool]) -> float:
    """
    Rough entropy estimate in bits.

    Idea: if each character is chosen from a pool of N possible characters,
    a password of length L has N^L combinations, which is L * log2(N) bits.
    This assumes random choice, so for human-made passwords it is an
    optimistic upper bound — that is why we also apply penalties.
    A password built by repeating one block ('abcabcabc...') does not
    get credit for every copy: only the block itself is unpredictable.
    """
    pool = sum(
        size for name, size in POOL_SIZES.items() if checks.get(f"has_{name}")
    )
    chars = _chars(password)
    if pool == 0 or not chars:
        return 0.0
    block = _repeated_block(password)
    if block:
        block_len, repeats = block
        rest = len(chars) - block_len * repeats
        bits = (block_len + max(rest, 0)) * math.log2(pool) + math.log2(repeats)
    else:
        bits = len(chars) * math.log2(pool)
    # Round half up, matching JavaScript Math.round (Python round() is
    # banker's rounding and could disagree by 0.1 bit).
    return math.floor(bits * 10 + 0.5) / 10


def estimate_crack_time(entropy_bits: float) -> str:
    """
    Very rough crack-time category.

    Assumes an attacker can try about 10 billion (10^10) guesses per second
    offline against a fast hash — a deliberately pessimistic, educational
    assumption. The categories follow from that maths: 40 bits is about
    2^40 / 10^10 = ~2 minutes of guessing, 60 bits about 3-4 years,
    80 bits millions of years. Real times depend heavily on how the
    password was hashed (bcrypt/argon2 are far slower to attack).
    Treat this as a category, not a promise.
    """
    if entropy_bits < 28:
        return "instantly to seconds (rough estimate)"
    if entropy_bits < 40:
        return "seconds to minutes (rough estimate)"
    if entropy_bits < 50:
        return "minutes to days (rough estimate)"
    if entropy_bits < 60:
        return "days to years (rough estimate)"
    if entropy_bits < 70:
        return "years to centuries (rough estimate)"
    if entropy_bits < 80:
        return "centuries to millennia (rough estimate)"
    return "millions of years or more (rough estimate)"


def label_for_score(score: int) -> str:
    """Turn a 0-100 score into a friendly label."""
    if score < 25:
        return "Weak"
    if score < 45:
        return "Fair"
    if score < 65:
        return "Good"
    if score < 85:
        return "Strong"
    return "Very Strong"


def check_password(password: str) -> Result:
    """
    Score a password from 0 to 100.

    Points come from length and character variety; points are taken away
    for common passwords (and their predictable variants), dictionary
    words, repeats, repeated blocks, sequences/keyboard walks and years.
    Short passwords are capped no matter how varied they are: a 4-character
    password is Weak even with every character type. The password itself
    is only inspected in memory — never stored.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    password = unicodedata.normalize("NFC", password)
    chars = list(password)
    length = len(chars)

    def is_symbol(char: str) -> bool:
        # Punctuation/emoji count; spaces and combining marks (like the
        # vowel signs in Bengali words) do not.
        return (
            not char.isspace()
            and _category(char)[0] not in "LNM"
        )

    checks = {
        "has_lowercase": any(_category(c) == "Ll" for c in chars),
        "has_uppercase": any(_category(c) == "Lu" for c in chars),
        "has_digits": any(_category(c) == "Nd" for c in chars),
        "has_symbols": any(is_symbol(c) for c in chars),
        "has_other_letters": any(
            _category(c).startswith("L") and _category(c) not in ("Ll", "Lu")
            for c in chars
        ),
        "length_at_least_8": length >= 8,
        "length_at_least_12": length >= 12,
        "length_at_least_16": length >= 16,
    }
    is_common = password.lower() in COMMON_PASSWORDS
    is_variant = _is_common_variant(password)
    has_repeat = _has_repeated_chars(password)
    has_block = _repeated_block(password) is not None
    has_sequence = _has_sequence(password)
    has_word = _contains_common_word(password)
    has_year = _has_year(password)
    whitespace_only = length > 0 and password.strip() == ""

    suggestions: list[str] = []
    score = 0

    # --- Length: the single biggest factor -------------------------------
    score += min(length, 20) * 2
    if length < 8:
        suggestions.append("Make it at least 8 characters long (12+ is better).")
    elif length < 12:
        suggestions.append("Aim for 12 or more characters — length helps a lot.")
    elif length < 16:
        suggestions.append("16+ characters would make it even stronger.")

    # --- Character variety: up to 40 points (10 per type) -----------------
    variety_tips = {
        "has_lowercase": "Add lowercase letters (a-z).",
        "has_uppercase": "Add uppercase letters (A-Z).",
        "has_digits": "Add digits (0-9).",
        "has_symbols": "Add symbols such as !, @, # or $.",
    }
    for key, tip in variety_tips.items():
        if checks[key]:
            score += 10
        else:
            suggestions.append(tip)

    # --- Penalties for predictable patterns --------------------------------
    if is_common:
        score = min(score, 5)
        suggestions.append(
            "This is a very common password — attackers try it first. "
            "Choose something unique."
        )
    elif is_variant:
        score = min(score, 20)
        suggestions.append(
            "This is a predictable variant of a common password "
            "(like 'Password1!') — attackers try these mutations "
            "automatically. Choose something unrelated."
        )
    if has_word:
        score -= 15
        suggestions.append(
            "It contains a common dictionary word. Combine several unrelated "
            "words or add random characters."
        )
    if has_block:
        score -= 20
        suggestions.append(
            "It is built by repeating the same block — repeating a short "
            "pattern does not make a password long. Use unrelated characters."
        )
    elif has_repeat:
        score -= 10
        suggestions.append("Avoid repeating the same character (like 'aaa').")
    if has_sequence:
        score -= 10
        suggestions.append(
            "Avoid sequences and keyboard walks like 'abc', '123' or 'qwerty'."
        )
    if has_year:
        score -= 5
        suggestions.append(
            "Avoid years and dates — they are easy to guess or find."
        )
    if whitespace_only:
        suggestions.append("Spaces alone are not a password — add real characters.")

    # Bonus: no predictable patterns at all (and not tiny) earns 20 points.
    variety_count = sum(checks[k] for k in variety_tips)
    if (
        length >= 8
        and (length >= 12 or variety_count >= 3)
        and not is_variant
        and not has_word
        and not has_repeat
        and not has_block
        and not has_sequence
        and not has_year
        and not whitespace_only
    ):
        score += 20

    # Length caps: variety cannot rescue a short password.
    if length < 8:
        score = min(score, 24)
    elif length < 12:
        score = min(score, 64)
    if whitespace_only:
        score = min(score, 5)
    if has_block:
        # Repeating one block is predictable however long it gets.
        score = min(score, 24)

    score = max(0, min(100, score))

    if not suggestions:
        suggestions.append(
            "Nice work. Keep it unique for this account and turn on 2FA."
        )

    entropy = estimate_entropy_bits(password, checks)
    if is_variant:
        # Formula entropy would mislead: attackers try common passwords
        # and their mutations first, so report a low effective entropy.
        entropy = min(entropy, 15.0)
    crack_time = (
        "instantly — attackers try it first (rough estimate)"
        if is_variant
        else estimate_crack_time(entropy)
    )
    return Result(
        score=score,
        label=label_for_score(score),
        entropy_bits=entropy,
        crack_time=crack_time,
        checks=checks,
        suggestions=suggestions,
    )


def print_report(result: Result) -> None:
    """Print a friendly report. Note: the password itself is never printed."""
    bar_filled = result.score // 5          # 20 blocks = 100 points
    bar = "#" * bar_filled + "-" * (20 - bar_filled)
    print()
    print(f"Score:      {result.score}/100  [{bar}]  {result.label}")
    print(f"Entropy:    ~{result.entropy_bits} bits (rough estimate)")
    print(f"Crack time: {result.crack_time}")
    print()
    print("Checks:")
    labels = {
        "length_at_least_8": "At least 8 characters",
        "length_at_least_12": "At least 12 characters",
        "length_at_least_16": "At least 16 characters",
        "has_lowercase": "Lowercase letters",
        "has_uppercase": "Uppercase letters",
        "has_digits": "Digits",
        "has_symbols": "Symbols",
    }
    for key, text in labels.items():
        mark = "yes" if result.checks.get(key) else "no "
        print(f"  [{mark}] {text}")
    print()
    print("Suggestions:")
    for tip in result.suggestions:
        print(f"  - {tip}")
    print()


def main() -> None:
    print("Password Strength Checker")
    print("Your password stays on this device: it is not stored,")
    print("not logged, and not sent anywhere. Input is hidden.")
    print()
    # getpass hides the typing, so nobody can read it over your shoulder
    # and it does not end up in your terminal scrollback.
    try:
        password = getpass.getpass("Enter a password to check: ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled. Nothing was checked or stored.")
        return
    if not password:
        print("No password entered. Nothing to check.")
        return
    print_report(check_password(password))


if __name__ == "__main__":
    main()
