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
