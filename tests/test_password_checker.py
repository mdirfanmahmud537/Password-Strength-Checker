"""
Tests for password_checker.py.

Run with:  python3 -m pytest tests/ -v
(All passwords below are obviously fake examples, never real ones.)
"""

import sys
from pathlib import Path

# Make the project root importable no matter where pytest is run from.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from password_checker import (  # noqa: E402
    check_password,
    estimate_crack_time,
    estimate_entropy_bits,
    label_for_score,
)


# --- Weak / common passwords ----------------------------------------------

def test_common_password_is_weak():
    result = check_password("password123")
    assert result.label == "Weak"
    assert result.score <= 5


def test_numeric_only_common_password_is_weak():
    result = check_password("123456")
    assert result.label == "Weak"


def test_short_password_is_weak():
    result = check_password("abc")
    assert result.label == "Weak"
    assert result.score < 25


def test_empty_password_scores_zero():
    result = check_password("")
    assert result.score == 0
    assert result.label == "Weak"
    assert result.entropy_bits == 0.0


def test_dictionary_word_gets_penalty_and_tip():
    result = check_password("Summer2024!")
    assert any("dictionary word" in tip for tip in result.suggestions)


def test_repeated_characters_get_penalty_and_tip():
    result = check_password("aaaBBB111!!!")
    assert any("repeating" in tip for tip in result.suggestions)


def test_sequence_gets_penalty_and_tip():
    result = check_password("Abcdef123!xy")
    assert any("sequences" in tip for tip in result.suggestions)


# --- Strong passwords -------------------------------------------------------

def test_long_mixed_password_is_very_strong():
    result = check_password("Tr7$kQ9!mZ2#xW8p")
    assert result.label == "Very Strong"
    assert result.score >= 85


def test_good_password_scores_in_middle():
    result = check_password("Kx9#mQ2$vL")
    assert result.score >= 45
    assert result.label in {"Good", "Strong", "Very Strong"}


def test_all_variety_checks_pass_for_mixed_password():
    result = check_password("Abcdef1!ghij")
    assert result.checks["has_lowercase"]
    assert result.checks["has_uppercase"]
    assert result.checks["has_digits"]
    assert result.checks["has_symbols"]
    assert result.checks["length_at_least_12"]


def test_missing_variety_produces_specific_tips():
    result = check_password("abcdefghijkl")
    tips = " ".join(result.suggestions)
    assert "uppercase" in tips
    assert "digits" in tips.lower()
    assert "symbols" in tips.lower()


# --- Scoring helpers --------------------------------------------------------

def test_label_boundaries():
    assert label_for_score(0) == "Weak"
    assert label_for_score(24) == "Weak"
    assert label_for_score(25) == "Fair"
    assert label_for_score(44) == "Fair"
    assert label_for_score(45) == "Good"
    assert label_for_score(64) == "Good"
    assert label_for_score(65) == "Strong"
    assert label_for_score(84) == "Strong"
    assert label_for_score(85) == "Very Strong"
    assert label_for_score(100) == "Very Strong"


def test_score_is_always_within_0_and_100():
    for pw in ["", "a", "password123", "Tr7$kQ9!mZ2#xW8pL4&nR6"]:
        assert 0 <= check_password(pw).score <= 100


def test_longer_password_has_more_entropy():
    checks = {"has_lowercase": True}
    assert estimate_entropy_bits("abcdefgh", checks) < estimate_entropy_bits(
        "abcdefghijklmnop", checks
    )


def test_crack_time_categories_are_rough_estimates():
    for bits in [10, 30, 40, 55, 70, 90]:
        assert "rough estimate" in estimate_crack_time(bits)


def test_unicode_password_does_not_crash():
    result = check_password("পাসওয়ার্ড123!A")
    assert 0 <= result.score <= 100


def test_spaces_only_password_is_weak():
    result = check_password("        ")
    assert result.label == "Weak"


# --- Regression tests from the 2026-12-30 deep bug audit -------------------

def test_short_varied_password_is_still_weak():
    # 'aB1!' has every character type but only 4 characters: it used to
    # score 48/Good. Length caps must keep it Weak.
    result = check_password("aB1!")
    assert result.label == "Weak"
    assert result.score <= 24


def test_eight_characters_cannot_be_strong():
    result = check_password("aB1!xY9#")
    assert result.score <= 64
    assert result.label == "Good"


def test_common_password_variants_are_weak():
    for pw in ["Password1!", "P@ssw0rd", "Qwerty123!", "letmein2024"]:
        result = check_password(pw)
        assert result.label == "Weak", pw
        assert "instantly" in result.crack_time, pw
        assert result.entropy_bits <= 15.0, pw


def test_keyboard_walk_gets_sequence_penalty():
    result = check_password("Qwerty!x9Z")
    assert any("keyboard" in tip for tip in result.suggestions)


def test_yz0_is_not_a_false_sequence():
    # Alphabet and digits are separate rows: 'yz0' is not a run.
    result = check_password("yz0A!bcdef")
    # 'bcd'/'def' ARE sequences, so use a cleaner case for the tip check:
    clean = check_password("yz0A!qwX9#")
    assert not any("sequences" in tip for tip in clean.suggestions)
    assert result.score >= 0  # sanity


def test_repeated_block_is_weak_with_low_entropy():
    result = check_password("aaaaaaaaaaaaaaaaaaaa")
    assert result.label == "Weak"
    assert result.entropy_bits < 28  # not the old inflated 94 bits
    block = check_password("Abc123Abc123Abc123!")
    assert block.label == "Weak"
    assert any("repeating the same block" in t for t in block.suggestions)


def test_dictionary_word_inside_longer_word_not_flagged():
    # 'love' in 'gloves' and 'lion' in 'million' are false positives.
    for pw in ["Gloves9!xQ", "Million9!xQ"]:
        result = check_password(pw)
        assert not any("dictionary word" in t for t in result.suggestions), pw


def test_year_gets_penalty_and_tip():
    result = check_password("Summer2024!")
    assert any("years and dates" in t for t in result.suggestions)
    assert result.label == "Fair"


def test_emoji_counted_as_single_characters():
    result = check_password("😀" * 8)
    assert result.checks["length_at_least_8"]
    assert not result.checks["length_at_least_12"]
    assert result.label == "Weak"


def test_unicode_letters_and_digits_classified():
    bengali = check_password("পাসওয়ার্ড123!A")
    assert bengali.checks["has_other_letters"]
    assert bengali.checks["has_digits"]
    accented = check_password("éÉ1!abcd")
    assert accented.checks["has_lowercase"]
    assert accented.checks["has_uppercase"]
    arabic_digits = check_password("١٢٣٤٥٦٧٨")
    assert arabic_digits.checks["has_digits"]
    assert not arabic_digits.checks["has_symbols"]


def test_spaces_are_not_symbols():
    result = check_password("correct horse battery staple")
    assert not result.checks["has_symbols"]
    only_spaces = check_password("        ")
    assert only_spaces.score <= 5
    assert only_spaces.entropy_bits == 0.0


def test_crack_time_matches_stated_guess_rate():
    # At 10^10 guesses/second, 40 bits is ~2 minutes, not hours;
    # 80 bits is millions of years, not decades.
    assert "seconds to minutes" in estimate_crack_time(39)
    assert "millions of years" in estimate_crack_time(80)
    assert "instantly" in estimate_crack_time(10)


def test_non_string_input_rejected():
    try:
        check_password(None)  # type: ignore[arg-type]
    except TypeError:
        pass
    else:
        raise AssertionError("expected TypeError")


# --- Regression tests from the 2026-12-31 security/scoring audit ----------

def test_numeric_common_password_plus_symbol_is_weak():
    # These used to escape variant detection because the common
    # password itself ends in digits: '123456789!' scored Fair.
    for pw in ["123456!", "12345678!", "123456789!", "111111!",
               "abc123!", "aa123456!", "654321!", "123456a!",
               "a123456!", "abc1234"]:
        result = check_password(pw)
        assert result.label == "Weak", pw
        assert "instantly" in result.crack_time, pw
        assert result.entropy_bits <= 15.0, pw


def test_common_password_with_short_prefix_is_weak():
    # A year or 'my' in front of a common password used to score Good.
    for pw in ["2024password!", "2024!Password", "myPassword123!",
               "master2024!x"]:
        result = check_password(pw)
        assert result.label == "Weak", pw
        assert "instantly" in result.crack_time, pw


def test_lookalike_common_password_is_weak():
    # Fullwidth, mathematical, circled and Cyrillic-homoglyph spellings
    # of 'password' are the same predictable password to an attacker
    # who tries lookalike mutations.
    for pw in ["ｐａｓｓｗｏｒｄ123!", "𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡123!",
               "ⓟⓐⓢⓢⓦⓞⓡⓓ1!", "Pаssword123!"]:
        result = check_password(pw)
        assert result.label == "Weak", pw
        assert "instantly" in result.crack_time, pw


def test_doubled_strong_block_is_not_very_strong():
    # Pasting a strong block twice used to score 100 / ~131 bits.
    # Repeating it adds no real strength over using it once.
    result = check_password("Xk9#mQ2$vLXk9#mQ2$vL")
    assert result.score <= 64
    assert result.entropy_bits <= 70
    assert any("repeating the same block" in t for t in result.suggestions)


def test_doubled_common_password_is_weak():
    for pw in ["passwordpassword", "letmeinletmein",
               "password123password123", "footballfootball"]:
        assert check_password(pw).label == "Weak", pw


def test_repeated_block_behind_prefix_is_weak():
    result = check_password("!Abc123Abc123Abc123")
    assert result.label == "Weak"
    assert any("repeating the same block" in t for t in result.suggestions)


def test_keyboard_columns_and_shifted_row_are_walks():
    # Column walks and the shifted number row used to be missed:
    # '1qaz2wsx!QAZ' scored Strong, '!@#$%^&*()_+' scored Good.
    for pw in ["1qaz2wsx!QAZ", "!@#$%^&*()_+", "qazwsxedc", "741852963"]:
        result = check_password(pw)
        assert any("keyboard" in t for t in result.suggestions), pw
        assert result.score <= 24, pw


def test_long_keyboard_walk_is_capped():
    # A walk covering most of the password used to score Good with a
    # "millions of years" crack time.
    result = check_password("Qwertyuiop!123")
    assert result.score <= 44
    assert result.entropy_bits <= 35
    assert "millions" not in result.crack_time
    assert check_password("Asdfghjkl123!@#").score <= 24


def test_step_sequence_is_flagged_only_when_long():
    assert any("keyboard" in t
               for t in check_password("13579!aB").suggestions)
    # ...but an ordinary word containing 'ace' is not a sequence.
    assert not any("keyboard" in t
                   for t in check_password("place9!xQ2").suggestions)


def test_leet_dictionary_word_is_flagged():
    for pw in ["Summ3r2024!", "T1ger2024!"]:
        result = check_password(pw)
        assert any("dictionary word" in t for t in result.suggestions), pw
        assert result.label == "Fair", pw


def test_dictionary_word_plus_year_entropy_is_not_centuries():
    result = check_password("Summer2024!")
    assert result.entropy_bits <= 38
    assert "centuries" not in result.crack_time


def test_invisible_characters_do_not_add_length():
    # Zero-width padding used to turn 'a' into a 16-character Fair
    # password with ~94 bits of claimed entropy.
    result = check_password("a" + "\u200b" * 15)
    assert not result.checks["length_at_least_8"]
    assert not result.checks["has_symbols"]
    assert result.label == "Weak"
    assert result.entropy_bits < 10


def test_invisible_only_passwords_are_weak():
    # BOM, NEL and file-separator characters: Python and JavaScript
    # disagree about whether these are whitespace, so classification
    # must not depend on either definition.
    for pw in ["\ufeff" * 8, "\x85" * 8, "\x1c" * 8, "\x00\x01\x02\x03\x04\x05\x06\x07"]:
        result = check_password(pw)
        assert result.score <= 5, repr(pw)
        assert result.entropy_bits == 0.0, repr(pw)
        assert not result.checks["has_symbols"], repr(pw)


def test_combining_marks_do_not_add_length():
    result = check_password("a" + "\u0301" * 15)
    assert not result.checks["length_at_least_8"]
    assert result.label == "Weak"
    # A variation selector does not turn 8 emoji into 16 characters.
    emoji = check_password("\U0001f600\ufe0f" * 8)
    assert emoji.checks["length_at_least_8"]
    assert not emoji.checks["length_at_least_12"]


def test_other_number_characters_count_as_digits():
    result = check_password("½¼¾⅓⅔⅛1!aB")
    assert result.checks["has_digits"]


def test_suggestions_never_echo_the_password():
    marker = "ZqxMarker987"
    result = check_password(marker + "!<script>alert(1)</script>")
    assert all(marker not in tip for tip in result.suggestions)
    assert all("alert" not in tip for tip in result.suggestions)


# ------------------------------------------------ 2026-12-31 round-3
def test_full_date_penalised_more_than_bare_year():
    dated = check_password("31/12/2024Aa!x")
    assert any("full date" in tip for tip in dated.suggestions)
    assert dated.entropy_bits <= 40
    compact = check_password("01011990Aa!x")
    assert any("full date" in tip for tip in compact.suggestions)
    assert compact.entropy_bits <= 40


def test_famous_passphrase_is_a_common_variant():
    for pw in ("correct horse battery staple", "correcthorsebatterystaple"):
        result = check_password(pw)
        assert result.score <= 20 and result.label == "Weak"


def test_passphrase_entropy_not_random_character_claim():
    result = check_password("alpha bravo charlie delta")
    # 4 words x ~13 bits, not 21 chars x log2(26) = ~99 bits.
    assert result.entropy_bits <= 52


def test_huge_input_does_not_hang():
    import random
    import string
    rng = random.Random(7)
    pw = "".join(rng.choice(string.ascii_letters + string.digits + "!@#$")
                 for _ in range(20000))
    result = check_password(pw)  # must simply complete promptly
    assert 0 <= result.score <= 100


def test_cli_refuses_password_as_argument(capsys):
    from password_checker import main
    assert main(["hunter2"]) == 2
    assert "no arguments" in capsys.readouterr().err
