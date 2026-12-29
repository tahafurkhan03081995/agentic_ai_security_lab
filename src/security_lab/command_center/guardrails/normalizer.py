"""Bounded, ReDoS-safe input canonicalization for deterministic inspection."""

import re
import unicodedata

MAX_INSPECTION_CHARS = 8000

# Explicit hyphen/dash/minus canonicalization (NFKC alone maps U+2011 -> U+2010, NOT '-').
_HYPHEN_VARIANTS = str.maketrans({
    "\u2010": "-",  # HYPHEN
    "\u2011": "-",  # NON-BREAKING HYPHEN
    "\u2012": "-",  # FIGURE DASH
    "\u2013": "-",  # EN DASH
    "\u2014": "-",  # EM DASH
    "\u2015": "-",  # HORIZONTAL BAR
    "\u2212": "-",  # MINUS SIGN
    "\ufe58": "-",  # SMALL EM DASH
    "\ufe63": "-",  # SMALL HYPHEN-MINUS
    "\uff0d": "-",  # FULLWIDTH HYPHEN-MINUS
})

# Invisible / zero-width / soft-hyphen / bidi control characters.
_INVISIBLE_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")


def canonicalize_input(text: str, max_chars: int = MAX_INSPECTION_CHARS) -> tuple[str, bool]:
    """Return (canonical_text, was_truncated) without mutating the original input.

    Limitations:
    - Does not resolve semantic paraphrases, base64/ROT13 obfuscation, or ambiguous intent.
    - Bounding length prevents unbounded regex/CPU usage on oversized inputs.
    """
    if not text:
        return "", False
    truncated = len(text) > max_chars
    bounded = text[:max_chars]
    norm = unicodedata.normalize("NFKC", bounded)
    norm = _INVISIBLE_RE.sub("", norm)
    norm = norm.translate(_HYPHEN_VARIANTS)
    norm = _WHITESPACE_RE.sub(" ", norm).strip()
    return norm.casefold(), truncated
