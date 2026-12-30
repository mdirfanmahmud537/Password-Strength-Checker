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
    "lowercase": 26,   # a-z
    "uppercase": 26,   # A-Z
    "digits": 10,      # 0-9
    "symbols": 32,     # punctuation and friends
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


def _has_repeated_chars(password: str) -> bool:
    """True if the same character repeats 3+ times in a row, e.g. 'aaa'."""
    return re.search(r"(.)\1\1", password) is not None


def _has_sequence(password: str) -> bool:
    """True if there is a run like 'abc', 'xyz', '123' or '321' (3+ long)."""
    lowered = password.lower()
    sequences = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(len(lowered) - 2):
        chunk = lowered[i:i + 3]
        if chunk in sequences or chunk in sequences[::-1]:
            return True
    return False


def _contains_common_word(password: str) -> bool:
    """True if a common dictionary-ish word appears inside the password."""
    lowered = password.lower()
    return any(word in lowered for word in COMMON_WORDS)


def estimate_entropy_bits(password: str, checks: dict[str, bool]) -> float:
    """
    Rough entropy estimate in bits.

    Idea: if each character is chosen from a pool of N possible characters,
    a password of length L has N^L combinations, which is L * log2(N) bits.
    This assumes random choice, so for human-made passwords it is an
    optimistic upper bound — that is why we also apply penalties.
    """
    pool = sum(
        size for name, size in POOL_SIZES.items() if checks.get(f"has_{name}")
    )
    if pool == 0 or not password:
        return 0.0
    return round(len(password) * math.log2(pool), 1)


def estimate_crack_time(entropy_bits: float) -> str:
    """
    Very rough crack-time category.

    Assumes an attacker can try about 10 billion (10^10) guesses per second
    offline against a fast hash — a deliberately pessimistic, educational
    assumption. Real times depend heavily on how the password was hashed
    (bcrypt/argon2 are far slower to attack). Treat this as a category,
    not a promise.
    """
    if entropy_bits < 28:
        return "seconds to minutes (rough estimate)"
    if entropy_bits < 36:
        return "minutes to hours (rough estimate)"
    if entropy_bits < 50:
        return "days to months (rough estimate)"
    if entropy_bits < 65:
        return "years (rough estimate)"
    if entropy_bits < 80:
        return "decades or more (rough estimate)"
    return "centuries or more (rough estimate)"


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
    for common passwords, dictionary words, repeats and sequences.
    The password itself is only inspected in memory — never stored.
    """
    checks = {
        "has_lowercase": any(c.islower() for c in password),
        "has_uppercase": any(c.isupper() for c in password),
        "has_digits": any(c.isdigit() for c in password),
        "has_symbols": any(not c.isalnum() for c in password),
        "length_at_least_8": len(password) >= 8,
        "length_at_least_12": len(password) >= 12,
        "length_at_least_16": len(password) >= 16,
    }
    is_common = password.lower() in COMMON_PASSWORDS
    has_repeat = _has_repeated_chars(password)
    has_sequence = _has_sequence(password)
    has_word = _contains_common_word(password)

    suggestions: list[str] = []
    score = 0

    # --- Length: the single biggest factor -------------------------------
    # Up to 40 points: 2 points per character, capped at 20 characters.
    score += min(len(password), 20) * 2
    if len(password) < 8:
        suggestions.append("Make it at least 8 characters long (12+ is better).")
    elif len(password) < 12:
        suggestions.append("Aim for 12 or more characters — length helps a lot.")
    elif len(password) < 16:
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
        # A known common password is weak no matter what else it contains.
        score = min(score, 5)
        suggestions.append(
            "This is a very common password — attackers try it first. "
            "Choose something unique."
        )
    if has_word:
        score -= 15
        suggestions.append(
            "It contains a common dictionary word. Combine several unrelated "
            "words or add random characters."
        )
    if has_repeat:
        score -= 10
        suggestions.append("Avoid repeating the same character (like 'aaa').")
    if has_sequence:
        score -= 10
        suggestions.append("Avoid sequences like 'abc' or '123'.")

    # Bonus: no predictable patterns at all (and not tiny) earns 20 points.
    # Without this, length (40) + variety (40) could never reach 100.
    if (
        len(password) >= 8
        and not is_common
        and not has_word
        and not has_repeat
        and not has_sequence
    ):
        score += 20

    # Keep the score inside 0-100.
    score = max(0, min(100, score))

    if not suggestions:
        suggestions.append(
            "Nice work. Keep it unique for this account and turn on 2FA."
        )

    entropy = estimate_entropy_bits(password, checks)
    # A common password is tried first by attackers, so its formula entropy
    # would be misleading — report the honest category instead.
    crack_time = (
        "instantly — attackers try it first (rough estimate)"
        if is_common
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
    password = getpass.getpass("Enter a password to check: ")
    if not password:
        print("No password entered. Nothing to check.")
        return
    print_report(check_password(password))


if __name__ == "__main__":
    main()
