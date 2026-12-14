"""Shared validation helpers for user-provided text."""

import unicodedata


def has_disallowed_control_characters(value, allow_whitespace_controls=False):
    allowed = ("\n", "\r", "\t") if allow_whitespace_controls else ()
    return any(
        unicodedata.category(character) == "Cc"
        and character not in allowed
        for character in value
    )


def normalize_full_name(value):
    return " ".join(value.split())
