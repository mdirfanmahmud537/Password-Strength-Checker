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
import sys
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


def _category(char: str) -> str:
    return unicodedata.category(char)


def _chars(password: str) -> list[str]:
    """
    Countable ("visible base") characters as Unicode code points.

    Combining marks (category M, e.g. stacked accents or a variation
    selector), separators/spaces (Z) and control/format/private-use
    characters (Cc/Cf/Cs/Co, e.g. zero-width spaces or a BOM) do not
    count towards length or entropy: padding a password with
    invisible characters must not make it look long. Unassigned code
    points (Cn) DO count, as symbols: a brand-new emoji is Cn in an
    older Python but a symbol in a newer browser, and counting it in
    both keeps the two versions in agreement. Note Python's
    str.isspace()/strip() and JavaScript's \\s/trim() disagree about
    characters like U+FEFF and U+0085, so neither is used here.
    """
    return [
        char
        for char in unicodedata.normalize("NFC", password)
        if _category(char) not in ("Cc", "Cf", "Cs", "Co")
        and _category(char)[0] not in "MZ"
    ]


_LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "1": "i", "3": "e",
                       "5": "s", "7": "t", "$": "s", "!": "i"})

# Cyrillic/Greek letters that look like Latin ones. Used only to spot
# predictable variants such as 'Pаssword' (with a Cyrillic а).
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
})


def _normalize_for_detection(password: str) -> str:
    """
    Normalise a password for pattern detection only (never stored):
    NFKC folds fullwidth/circled/mathematical letters to plain ones
    ('ｐａｓｓｗｏｒｄ' -> 'password'), homoglyphs fold to Latin, and
    invisible control/format/combining characters are removed so they
    cannot break up a recognisable pattern. Spaces are kept, so word
    boundaries in a passphrase still work.
    """
    text = unicodedata.normalize("NFKC", password).lower()
    text = text.translate(_HOMOGLYPHS)
    return "".join(
        char for char in text
        if _category(char) not in ("Cc", "Cf", "Cs", "Co")
        and _category(char)[0] != "M"
    )


def _has_repeated_chars(password: str) -> bool:
    """True if the same character repeats 3+ times in a row, e.g. 'aaa'."""
    chars = _chars(password)
    return any(chars[i] == chars[i + 1] == chars[i + 2]
               for i in range(len(chars) - 2))


def _repeated_block(password: str) -> tuple[int, int, int] | None:
    """
    Detect a block repeated to build most of the password, e.g.
    'Abc123Abc123Abc123!', 'aaaaaaaaaaaaaaaaaaaa', a strong block
    pasted twice ('Xk9#mQ2$vLXk9#mQ2$vL' — repeating it adds no real
    strength), or a repeated block behind a short prefix
    ('!Abc123Abc123Abc123').
    Returns (block_length, repeat_count, covered_length) or None.
    The repeated part must cover at least 60% of the countable
    characters; a short accidental repeat is not a pattern. Two
    repeats are enough for blocks of 4+ characters, three for shorter
    blocks. The detailed offset search is limited to 512 characters
    (far beyond any real password); longer inputs still get the
    original start-anchored three-repeat check.
    """
    chars = _chars(password)
    n = len(chars)
    if n < 6:
        return None
    max_start = min(8, n // 4) if n <= 512 else 0
    # Cap the block search at 512 so a huge pasted input (100k chars)
    # cannot make this quadratic and freeze the page/terminal.
    max_block = n // 2 if n <= 512 else min(n // 3, 512)
    min_covered = max(6, math.ceil(n * 0.6))
    for block_len in range(1, max_block + 1):
        min_repeats = 2 if block_len >= 4 else 3
        for start in range(max_start + 1):
            if start + block_len * min_repeats > n:
                continue
            block = chars[start:start + block_len]
            repeats = 0
            pos = start
            while chars[pos:pos + block_len] == block:
                repeats += 1
                pos += block_len
            if repeats >= min_repeats and pos - start >= min_covered:
                return block_len, repeats, pos - start
    return None


# Keyboard rows, the shifted number row, keyboard columns
# ('1qaz', '2wsx', ... — the classic '1qaz2wsx' walk), and numpad
# columns. Alphabet and digits are separate rows so 'yz0' is NOT
# falsely called a sequence.
_SEQUENCE_ROWS = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "!@#$%^&*()_+",
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn",
    "7ujm", "8ik,", "9ol.", "0p;/",
    "!qaz", "@wsx", "#edc", "$rfv", "%tgb", "^yhn",
    "&ujm", "*ik,", "(ol.", ")p;/",
    "741", "852", "963",
]
# Every-other-character runs ('13579', 'acegikmo') only count at
# 5+ characters, so ordinary words containing 'ace' are not flagged.
_STEP_ROWS = [
    "02468", "13579",
    "acegikmoqsuwy", "bdfhjlnprtvxz",
]


def _grams(rows: list[str], size: int) -> set[str]:
    grams = set()
    for row in rows:
        for text in (row, row[::-1]):
            for i in range(len(text) - size + 1):
                grams.add(text[i:i + size])
    return grams


_SEQUENCE_GRAMS = _grams(_SEQUENCE_ROWS, 3)
_STEP_GRAMS = _grams(_STEP_ROWS, 5)


def _sequence_run_length(password: str) -> int:
    """
    Length of the longest run of characters that forms a sequence or
    keyboard walk ('abc', '321', 'qwerty', '1qaz', '!@#$', ...).
    A run of 3+ is a sequence; a long run covering most of the
    password ('Qwertyuiop!123') is far more predictable than a short
    incidental 'abc' inside an otherwise random password, so the
    caller penalises it more heavily.
    """
    chars = list(_normalize_for_detection(password))
    covered = [False] * len(chars)
    for i in range(len(chars) - 2):
        if "".join(chars[i:i + 3]) in _SEQUENCE_GRAMS:
            covered[i] = covered[i + 1] = covered[i + 2] = True
    for i in range(len(chars) - 4):
        if "".join(chars[i:i + 5]) in _STEP_GRAMS:
            for j in range(i, i + 5):
                covered[j] = True
    longest = current = 0
    for flag in covered:
        current = current + 1 if flag else 0
        longest = max(longest, current)
    return longest


def _has_sequence(password: str) -> bool:
    return _sequence_run_length(password) >= 3


def _contains_common_word(password: str) -> bool:
    """
    True if a common dictionary-ish word appears as a recognisable part
    of the password. A word buried inside a longer word does not count:
    'love' inside 'gloves' and 'lion' inside 'million' are not flagged,
    but 'Summer2024!' is.
    """
    # Alphabetic common passwords ('password', 'welcome', 'dragon')
    # count as dictionary words too, so burying one inside a longer
    # password ('welcomehome1') is still flagged. Leet spellings are
    # checked as well: 'Summ3r' and 'T1ger' are dictionary words.
    keyboard_walks = {"qwerty", "asdfgh", "zxcvbnm", "qazwsx", "asdf"}
    words = COMMON_WORDS | {
        word for word in COMMON_PASSWORDS
        if word.isalpha() and len(word) >= 5 and word not in keyboard_walks
    }
    lowered = _normalize_for_detection(password)
    for text in (lowered, lowered.translate(_LEET)):
        for word in words:
            for match in re.finditer(re.escape(word), text):
                before = text[match.start() - 1] if match.start() else ""
                after = text[match.end()] if match.end() < len(text) else ""
                before_is_letter = before.isalpha()
                after_is_letter = after.isalpha()
                if len(word) <= 4:
                    # Short words must stand alone (not touch other letters).
                    if not before_is_letter and not after_is_letter:
                        return True
                elif not (before_is_letter and after_is_letter):
                    return True
    return False


def _is_common_variant(password: str) -> bool:
    """
    True for predictable variants of common passwords, e.g.
    'Password1!', 'P@ssw0rd', 'qwerty123!', 'letmein2024',
    '123456789!' (a numeric common password plus a symbol),
    '2024!Password' or 'myPassword123!' (a common password with a
    short prefix/suffix). Attackers try these mutations automatically.
    """
    lowered = _normalize_for_detection(password)
    if lowered in COMMON_PASSWORDS:
        return True
    # The famous xkcd example passphrase is in every attacker's list,
    # with or without spaces.
    if re.sub(r"[^a-z]", "", lowered) == "correcthorsebatterystaple":
        return True
    # Undo simple leet substitutions, keep letters only, then drop a
    # trailing year/number the way 'password2024' is built.
    decoded = lowered.translate(_LEET)
    letters = re.sub(r"[^a-z]", "", decoded)
    # 'Password1!' -> strip trailing symbols/digits -> 'password'
    trimmed = re.sub(r"[^a-z]+$", "", lowered)
    trimmed = re.sub(r"\d+$", "", trimmed)
    candidates = {letters, trimmed, re.sub(r"[^a-z]", "", trimmed.translate(_LEET))}
    if candidates & COMMON_PASSWORDS:
        return True
    # A common password with only a few extra characters around it is
    # still a variant, whichever side the extras are on. Compare both
    # the alphanumeric form ('123456789!', 'a123456!') and the
    # leet-decoded letters-only form ('myPassword123!').
    alnum = re.sub(r"[^a-z0-9]", "", lowered)
    for candidate in (alnum, letters):
        for common in COMMON_PASSWORDS:
            allowed_extra = 4 if len(common) >= 5 else 2
            if (common in candidate
                    and len(candidate) - len(common) <= allowed_extra):
                return True
    return False


def _has_year(password: str) -> bool:
    """True if a year like 1999 or 2024 appears (often a birth year)."""
    text = _normalize_for_detection(password)
    return re.search(r"(?:19|20)\d\d", text) is not None


_DATE_RE = re.compile(
    r"(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2])[/.\-](?:19|20)\d\d"
    r"|(?:19|20)\d\d[/.\-](?:0?[1-9]|1[0-2])[/.\-](?:0?[1-9]|[12]\d|3[01])"
    r"|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d\d"
    r"|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19|20)\d\d"
    r"|(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")


def _has_date(password: str) -> bool:
    """True for a full date (31/12/2024, 2024-12-31, 31122024, ...).

    A birth/anniversary date is one of the first shapes attackers try,
    far more predictable than a bare year."""
    return _DATE_RE.search(_normalize_for_detection(password)) is not None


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
        block_len, repeats, _covered = block
        # Only one copy of the block (plus any non-repeated characters)
        # is unpredictable; the extra copies add almost nothing.
        effective = len(chars) - (repeats - 1) * block_len
        bits = effective * math.log2(pool) + math.log2(repeats)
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
    # Length counts visible base characters only (see _chars):
    # spaces, combining marks and invisible characters add no length.
    length = len(_chars(password))

    def is_symbol(char: str) -> bool:
        # Punctuation and symbols/emoji (categories P and S) count, as
        # do unassigned code points (Cn — a new emoji in an older
        # Python; see _chars). Spaces, combining marks and
        # control/format characters (zero-width spaces, BOM, ...) do
        # not — an invisible character is not a symbol.
        return _category(char)[0] in "PS" or _category(char) == "Cn"

    checks = {
        "has_lowercase": any(_category(c) == "Ll" for c in chars),
        "has_uppercase": any(_category(c) == "Lu" for c in chars),
        # Any number character: 0-9, Bengali/Arabic-Indic digits,
        # fractions, Roman numerals, ...
        "has_digits": any(_category(c).startswith("N") for c in chars),
        "has_symbols": any(is_symbol(c) for c in chars),
        "has_other_letters": any(
            _category(c).startswith("L") and _category(c) not in ("Ll", "Lu")
            for c in chars
        ),
        "length_at_least_8": length >= 8,
        "length_at_least_12": length >= 12,
        "length_at_least_16": length >= 16,
    }
    is_common = _normalize_for_detection(password) in COMMON_PASSWORDS
    is_variant = _is_common_variant(password)
    has_repeat = _has_repeated_chars(password)
    block = _repeated_block(password)
    has_block = block is not None
    sequence_run = _sequence_run_length(password)
    has_sequence = sequence_run >= 3
    has_word = _contains_common_word(password)
    has_year = _has_year(password)
    has_date = _has_date(password)
    # Nothing countable was typed: only spaces / invisible characters.
    invisible_only = len(chars) > 0 and length == 0
    # A password built by repeating a block only earns length credit
    # for one copy of the block (plus any non-repeated characters):
    # pasting a strong block twice does not make it twice as strong.
    if block:
        block_len, repeats, _covered = block
        scoring_length = length - (repeats - 1) * block_len
    else:
        scoring_length = length

    suggestions: list[str] = []
    score = 0

    # --- Length: the single biggest factor -------------------------------
    score += min(scoring_length, 20) * 2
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
    if has_word and not is_variant:
        # A variant is already capped and explained above; do not
        # double-penalise the same predictable word.
        score -= 15
        suggestions.append(
            "It contains a common dictionary word. Combine several unrelated "
            "words or add random characters."
        )
    if has_block:
        # Three or more copies are a stronger pattern signal than two.
        score -= 20 if block[1] >= 3 else 10
        suggestions.append(
            "It is built by repeating the same block — repeating a pattern "
            "does not make a password long. Use unrelated characters."
        )
    if has_repeat:
        score -= 10
        suggestions.append("Avoid repeating the same character (like 'aaa').")
    if has_sequence:
        score -= 10
        suggestions.append(
            "Avoid sequences and keyboard walks like 'abc', '123' or 'qwerty'."
        )
    if has_date:
        score -= 15
        suggestions.append(
            "It contains a full date (like a birth date) — attackers "
            "try dates early. Avoid dates."
        )
    elif has_year:
        score -= 5
        suggestions.append(
            "Avoid years and dates — they are easy to guess or find."
        )
    if invisible_only:
        suggestions.append(
            "Spaces or invisible characters alone are not a password — "
            "add real characters."
        )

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
        and not has_date
        and not invisible_only
    ):
        score += 20

    # Length caps: variety cannot rescue a short password. Repeated
    # blocks are judged by their effective (scoring) length.
    if scoring_length < 8:
        score = min(score, 24)
    elif scoring_length < 12:
        score = min(score, 64)
    if invisible_only:
        score = min(score, 5)
    # A long sequence/keyboard walk covering most of the password
    # ('Qwertyuiop!123', '!@#$%^&*()_+') is predictable however many
    # character types it touches.
    if sequence_run >= 8 and sequence_run * 4 >= length * 3:
        score = min(score, 24)
    elif sequence_run >= 6 and sequence_run * 2 >= length:
        score = min(score, 44)

    score = max(0, min(100, score))

    if not suggestions:
        suggestions.append(
            "Nice work. Keep it unique for this account and turn on 2FA."
        )

    entropy = estimate_entropy_bits(password, checks)
    # The pool formula assumes random characters, so it overstates
    # passwords built from predictable parts. Discount it for each
    # pattern found, so the crack-time category cannot claim
    # "centuries" for something like 'Summer2024!' or a keyboard walk.
    if has_word:
        entropy -= 20
    if has_date:
        entropy -= 20
    elif has_year:
        entropy -= 10
    if has_sequence:
        entropy -= 10
    if has_repeat:
        entropy -= 10
    entropy = max(0.0, entropy)
    if sequence_run >= 8 and sequence_run * 4 >= length * 3:
        entropy = min(entropy, 25.0)
    elif sequence_run >= 6 and sequence_run * 2 >= length:
        entropy = min(entropy, 35.0)
    if has_date and length <= 18:
        entropy = min(entropy, 40.0)
    # A multi-word passphrase is not random characters: each word is
    # roughly 13 bits (a large dictionary), not length x log2(pool).
    # Without this, four ordinary words claimed "millions of years".
    _norm = _normalize_for_detection(password)
    _words = re.findall(r"[a-z]+", _norm)
    if " " in _norm and len(_words) >= 3 and length \
            and sum(len(w) for w in _words) >= 0.8 * length:
        entropy = min(entropy, len(_words) * 13.0)
    if has_word and has_year and length <= 18:
        # Dictionary word + year is one of the first shapes attackers try.
        entropy = min(entropy, 38.0)
    if is_variant:
        # Formula entropy would mislead: attackers try common passwords
        # and their mutations first, so report a low effective entropy.
        entropy = min(entropy, 15.0)
    # Round half up to one decimal, matching JavaScript Math.round.
    entropy = math.floor(entropy * 10 + 0.5) / 10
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


def main(argv: list[str] | None = None) -> int:
    if argv:
        # Never accept the password as a command-line argument: it would
        # land in shell history and the process list.
        print("Usage: python3 password_checker.py  (no arguments; "
              "you will be prompted with hidden input)", file=sys.stderr)
        return 2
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
        return 0
    if not password:
        print("No password entered. Nothing to check.")
        return 0
    print_report(check_password(password))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
