"""Candidate-passphrase generators: wordlist + mutations, combinator-lite,
and charset brute force. Everything is a lazy iterator so a 10 GB wordlist
never has to sit in RAM.
"""
from __future__ import annotations

import itertools
import string

# --- mutation presets (id -> function) --------------------------------------
# Mutations are applied per word, in the order requested, de-duplicated by
# the caller only within a small look-back (full dedupe of a huge list
# would need a huge set, so duplicates are allowed through like hashcat).

def _leet(w: str) -> str:
    table = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"})
    return w.translate(table)


RULES: dict[str, callable] = {
    "identity": lambda w: w,
    "lower": lambda w: w.lower(),
    "upper": lambda w: w.upper(),
    "capitalize": lambda w: w.capitalize(),
    "title": lambda w: w.title(),
    "reverse": lambda w: w[::-1],
    "append123": lambda w: w + "123",
    "append1": lambda w: w + "1",
    "append2024": lambda w: w + "2024",
    "append2025": lambda w: w + "2025",
    "append2026": lambda w: w + "2026",
    "append_bang": lambda w: w + "!",
    "append_bang123": lambda w: w + "!123",
    "append_at123": lambda w: w + "@123",
    "prepend123": lambda w: "123" + w,
    "leet": _leet,
}


def _append_digits(w: str):
    yield w
    for d in "0123456789":
        yield w + d
    for n in range(10, 100):
        yield w + str(n)


def _append_years(w: str):
    yield w
    for y in range(1990, 2031):
        yield w + str(y)


def _append_digits4(w: str):
    yield w
    for n in range(10000):
        yield w + f"{n:04d}"
    for y in range(1990, 2031):
        yield w + str(y)


# rules that expand one word into many (handled specially in expand_word)
EXPANDING_RULES = {
    "append_digits": _append_digits,          # + 0-9, 00-99
    "append_years": _append_years,            # + 1990..2030
    "append_digits4": _append_digits4,        # + 0000-9999
}

ALL_RULES = sorted(list(RULES) + list(EXPANDING_RULES))

DEFAULT_RULES = ["identity", "lower", "capitalize", "append123",
                 "append_digits", "append_bang", "append2026"]


def expand_word(word: str, rules: list[str]):
    """Yield mutated variants of one word for the requested rules."""
    seen_local: set[str] = set()
    for rule in rules:
        if rule in EXPANDING_RULES:
            for cand in EXPANDING_RULES[rule](word):
                if cand not in seen_local:
                    seen_local.add(cand)
                    yield cand
        elif rule in RULES:
            cand = RULES[rule](word)
            if cand not in seen_local:
                seen_local.add(cand)
                yield cand
        else:
            raise ValueError(f"unknown rule {rule!r}; known: {', '.join(ALL_RULES)}")


def candidates_from_words(words, rules: list[str] | None = None):
    rules = rules or ["identity"]
    for w in words:
        yield from expand_word(w, rules)


def read_wordlist_lines(fileobj) -> ...:
    """Yield stripped, non-empty wordlist entries (bytes decoded leniently)."""
    for raw in fileobj:
        if isinstance(raw, bytes):
            w = raw.decode("utf-8", errors="ignore").rstrip("\r\n")
        else:
            w = raw.rstrip("\r\n")
        if w:
            yield w


CHARSETS = {
    "digits": "0123456789",
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "lower_digits": string.ascii_lowercase + "0123456789",
    "alpha": string.ascii_lowercase + string.ascii_uppercase,
    "alnum": string.ascii_letters + "0123456789",
    "printable": string.ascii_letters + "0123456789" + string.punctuation,
}


def _nth_candidate(chars: str, length: int, idx: int) -> str:
    """Candidate at position `idx` within one length (product order)."""
    base = len(chars)
    out = [""] * length
    for pos in range(length - 1, -1, -1):
        out[pos] = chars[idx % base]
        idx //= base
    return "".join(out)


def brute_candidates(charset: str, min_len: int, max_len: int,
                     start: int = 0, limit: int | None = None):
    """Yield brute-force candidates in product order, optionally sliced.

    `start` is a global offset across all lengths (0 = very first candidate);
    jumping to it is O(length) via unranking, not O(start) regeneration.
    `limit` caps how many candidates this run yields (chunked runs).
    Ordering is identical to itertools.product (leftmost char slowest).
    """
    if charset not in CHARSETS:
        raise ValueError(f"unknown charset {charset!r}; known: {', '.join(CHARSETS)}")
    if start < 0:
        raise ValueError("start offset must be >= 0")
    if limit is not None and limit <= 0:
        raise ValueError("limit must be > 0 (or None for unlimited)")
    chars = CHARSETS[charset]
    remaining = limit
    skip = start
    for length in range(min_len, max_len + 1):
        if remaining is not None and remaining <= 0:
            return
        count = len(chars) ** length
        if skip >= count:
            skip -= count
            continue
        for offset in range(skip, count):
            yield _nth_candidate(chars, length, offset)
            if remaining is not None:
                remaining -= 1
                if remaining <= 0:
                    return
        skip = 0


def brute_count(charset: str, min_len: int, max_len: int) -> int:
    n = len(CHARSETS[charset])
    return sum(n ** ln for ln in range(min_len, max_len + 1))


def combinator(words_a, words_b):
    """wordA+wordB pairs (like hashcat -a 1), lazy."""
    words_a = list(words_a)
    for a in words_a:
        for b in words_b:
            yield f"{a}{b}"
