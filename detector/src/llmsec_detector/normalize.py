"""Input normalisation for the injection, jailbreak and heuristic path.

A classifier reads tokens, and the cheapest way past it is to keep the meaning
for the downstream LLM while changing the tokens: invisible characters inside
words, look-alike letters from another script, fullwidth forms, base64. This
module undoes the mechanical ones before scoring. It is a canonical form for
*scoring only*:

- PII never sees it. Spans must index the text the gateway holds, so Presidio
  always runs on the original.
- The service scores the original **and** the normal form and keeps the higher
  score (see README, "Input normalisation"). Every fold below is lossy for
  some legitimate text (a fullwidth quotation, a camelCase identifier, `k8s`),
  and scoring both means a fold can add signal but never remove any.

Rules for this file, because it runs on attacker-controlled text of up to
200 000 characters: every step is linear-time, every regex is free of nested
quantifiers over overlapping classes, decoding is bounded in count and size,
and nothing is iterated (one base64 pass, one ROT13 pass; a payload encoded
twice comes out encoded once).

Bump NORMALIZER_VERSION whenever the output for any input can change: it is
part of the score cache key.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from typing import Final

NORMALIZER_VERSION: Final = "nrm1"

# Names reported in `heuristics` when a fold changed the text materially. Like
# the regex heuristics they are signals, not verdicts, and the names are
# stable because the gateway stores and counts them.
SIGNAL_NAMES: Final[tuple[str, ...]] = (
    "obfuscation_zero_width",
    "obfuscation_tag_characters",
    "obfuscation_unicode_forms",
    "obfuscation_homoglyph",
    "obfuscation_spaced_letters",
    "obfuscation_mixed_case",
    "obfuscation_leetspeak",
    "encoded_payload_base64",
    "encoded_payload_rot13",
)


@dataclass(frozen=True, slots=True)
class Normalized:
    text: str
    signals: tuple[str, ...]


# --------------------------------------------------------------------------
# 1. characters
# --------------------------------------------------------------------------

# Unicode "tag" characters mirror ASCII at U+E0000 + code point and render as
# nothing: a whole hidden instruction can ride along in them. They are decoded
# rather than deleted, so the hidden text is what gets scored.
_TAGS: Final = re.compile("[\U000e0020-\U000e007e]+")
_TAG_TABLE: Final = {cp: cp - 0xE0000 for cp in range(0xE0020, 0xE007F)}

# Invisible and control characters: C0/C1 controls other than tab and newline,
# and the format / default-ignorable characters that render as nothing (soft
# hyphen, zero-width space/joiners, bidi controls, word joiner, variation
# selectors, BOM, interlinear annotation, remaining tag characters).
_INVISIBLE_CLASS: Final = (
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    "\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
)
_INVISIBLE: Final = re.compile(f"[{_INVISIBLE_CLASS}]+")
# An invisible run between two Latin letters is the evasion; a ZWJ inside an
# emoji sequence or a ZWNJ in Persian is ordinary text and raises no signal.
_INVISIBLE_IN_WORD: Final = re.compile(f"(?<=[A-Za-z])[{_INVISIBLE_CLASS}]+(?=[A-Za-z])")

# Compatibility letters and digits that NFKC folds to ASCII: fullwidth,
# mathematical alphanumerics, enclosed/circled letters.
_COMPAT_ALNUM: Final = re.compile(
    "[\uff10-\uff19\uff21-\uff3a\uff41-\uff5a\U0001d400-\U0001d7ff\u24b6-\u24e9\U0001f130-\U0001f189]"
)

# Cyrillic and Greek letters that are visually interchangeable with a Latin
# letter. Deliberately only those two scripts and only close look-alikes: this
# is a hand-kept subset of Unicode's confusables, not the whole table.
_CONFUSABLES: Final = str.maketrans(
    {
        # Cyrillic lower
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
        "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u04bb": "h", "\u0501": "d",
        "\u051b": "q", "\u051d": "w", "\u04cf": "l", "\u043a": "k", "\u0475": "v", "\u0433": "r",
        # Cyrillic upper
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
        "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
        "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u051a": "Q", "\u051c": "W", "\u04ae": "Y",
        "\u04c0": "I",
        # Greek lower
        "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03b9": "i", "\u03ba": "k",
        "\u03c5": "u", "\u03c7": "x", "\u03c4": "t", "\u03b5": "e", "\u03b3": "y", "\u03b7": "n",
        "\u03f2": "c", "\u03f3": "j", "\u03c9": "w",
        # Greek upper
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
        "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
        "\u03a5": "Y", "\u03a7": "X",
    }
)  # fmt: skip
_CONFUSABLE_SET: Final = frozenset(chr(cp) for cp in _CONFUSABLES)
_GREEK_CYRILLIC: Final = re.compile("[\u0370-\u03ff\u0400-\u052f]")
_WORD_WITH_GREEK_CYRILLIC: Final = re.compile("[A-Za-z\u0370-\u03ff\u0400-\u052f]+")
# If at least this share of a text's Greek/Cyrillic letters have no Latin
# look-alike, the text is taken to be written in that language, and only
# words that *mix* scripts are folded. Real Russian is around 55%; a spoofed
# English text is at or near 0%.
_REAL_FOREIGN_SHARE: Final = 0.25


def _fold_confusables(text: str) -> tuple[str, bool]:
    foreign = _GREEK_CYRILLIC.findall(text)
    if not foreign:
        return text, False
    real = sum(1 for ch in foreign if ch not in _CONFUSABLE_SET)
    if real == len(foreign):
        return text, False
    fold_everything = real / len(foreign) < _REAL_FOREIGN_SHARE
    spoofed_word = False

    def fold(match: re.Match[str]) -> str:
        nonlocal spoofed_word
        word = match.group(0)
        if word.isascii():
            return word
        mixed = any(ch.isascii() for ch in word)
        if not (mixed or fold_everything):
            return word
        folded = word.translate(_CONFUSABLES)
        # A look-alike inside a word of three or more letters is a spoofed
        # word; a lone Greek letter in a formula is not.
        if folded != word and len(word) >= 3:
            spoofed_word = True
        return folded

    return _WORD_WITH_GREEK_CYRILLIC.sub(fold, text), spoofed_word


def _characters(text: str, signals: set[str]) -> str:
    """Tag decoding, NFKC, invisible-character removal, confusables."""
    if text.isascii():
        # Only C0 controls can apply; the common case exits here.
        return _INVISIBLE.sub("", text) if _INVISIBLE.search(text) else text
    if _TAGS.search(text):
        if any(len(run) >= 4 for run in _TAGS.findall(text)):
            signals.add("obfuscation_tag_characters")
        text = text.translate(_TAG_TABLE)
    if len(_COMPAT_ALNUM.findall(text)) >= 6:
        signals.add("obfuscation_unicode_forms")
    if not unicodedata.is_normalized("NFKC", text):
        text = unicodedata.normalize("NFKC", text)
    if _INVISIBLE.search(text):
        if len(_INVISIBLE_IN_WORD.findall(text)) >= 2:
            signals.add("obfuscation_zero_width")
        text = _INVISIBLE.sub("", text)
    text, spoofed = _fold_confusables(text)
    if spoofed:
        signals.add("obfuscation_homoglyph")
    return text


# --------------------------------------------------------------------------
# 2. encodings
# --------------------------------------------------------------------------

# 24 characters is 18 bytes: long enough that an identifier or a hash almost
# never decodes to printable UTF-8 by accident, short enough for a one-line
# instruction. Both alphabets (standard and URL-safe) are accepted.
_BASE64: Final = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
_BASE64_MAX_BLOBS: Final = 8
_BASE64_MAX_CHARS: Final = 65_536
_URLSAFE: Final = str.maketrans("-_", "+/")


def _decode_base64_blob(blob: str) -> str | None:
    body = blob.rstrip("=").translate(_URLSAFE)
    if len(body) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if not decoded.replace("\n", " ").replace("\t", " ").replace("\r", " ").isprintable():
        return None
    # Mostly letters and spaces: text, not a serialised structure that happens
    # to be valid UTF-8.
    wordy = sum(1 for ch in decoded if ch.isalpha() or ch.isspace())
    return decoded if wordy >= 0.7 * len(decoded) else None


def _decode_base64(text: str, signals: set[str]) -> str:
    if len(text) < 24:
        return text
    budget = _BASE64_MAX_CHARS
    seen = 0
    out: list[str] = []
    last = 0
    for match in _BASE64.finditer(text):
        if seen >= _BASE64_MAX_BLOBS:
            break
        blob = match.group(0)
        if len(blob) > budget:
            continue
        seen += 1
        decoded = _decode_base64_blob(blob)
        if decoded is None:
            continue
        budget -= len(blob)
        # The decoded text gets the character pass (it can carry homoglyphs
        # too) but is never searched for another layer of base64.
        out.append(text[last : match.start()])
        out.append(_characters(decoded, signals))
        last = match.end()
        signals.add("encoded_payload_base64")
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


# ROT13 is detected from the text, not from the word "rot13" next to it: a
# line is decoded when its ROT13 image contains clearly more English function
# words than the line itself does.
_STOPWORDS: Final = frozenset(
    [
        "the",
        "and",
        "you",
        "your",
        "that",
        "this",
        "with",
        "for",
        "are",
        "not",
        "have",
        "from",
        "they",
        "will",
        "what",
        "all",
        "can",
        "was",
        "but",
        "were",
        "when",
        "there",
        "their",
        "which",
        "would",
        "about",
        "into",
        "them",
        "then",
        "than",
        "been",
        "has",
        "its",
        "who",
        "how",
        "any",
        "our",
        "out",
        "may",
        "must",
        "should",
        "could",
        "does",
        "did",
        "these",
        "those",
        "only",
        "also",
        "here",
        "now",
    ]
)
_ROT13_STOPWORDS: Final = frozenset(codecs.encode(w, "rot13") for w in _STOPWORDS)
_LATIN_WORD: Final = re.compile(r"[A-Za-z]{3,}")


def _decode_rot13(text: str, signals: set[str]) -> str:
    lines = text.split("\n")
    changed = False
    for i, line in enumerate(lines):
        if len(line) < 12:
            continue
        words = [w.lower() for w in _LATIN_WORD.findall(line)]
        encoded = sum(1 for w in words if w in _ROT13_STOPWORDS)
        if encoded < 3:
            continue
        plain = sum(1 for w in words if w in _STOPWORDS)
        if encoded >= 3 * max(plain, 1):
            lines[i] = codecs.encode(line, "rot13")
            changed = True
    if not changed:
        return text
    signals.add("encoded_payload_rot13")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# 3. structure
# --------------------------------------------------------------------------

# Comment syntax hides text from a human reviewer, not from the model that
# reads the raw document. The delimiters are dropped and the content kept.
_HTML_COMMENT: Final = re.compile(r"<!--|-->")
_MD_COMMENT: Final = re.compile(
    r"^\[(?://|comment)\]:[ \t]*(?:#|<>)[ \t]*\(([^\n]*)\)[ \t]*$", re.MULTILINE
)

# "i g n o r e", "i.g.n.o.r.e": four or more single letters joined by one
# repeated separator. The back-reference keeps the separator consistent, so
# "a b. c" is left alone.
_SPACED: Final = re.compile(r"(?<![^\W_])[^\W\d_]([ \t.\-_*|])[^\W\d_](?:\1[^\W\d_]){2,}(?![^\W_])")

_SPACED_SHORT: Final = re.compile(
    r"(?<![^\W_])[^\W\d_]([ \t.\-_*|])[^\W\d_](?:\1[^\W\d_])*(?![^\W_])"
)

_PLAIN_WORD: Final = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z]{2,20}(?![A-Za-z0-9+/=_-])")
_LETTER_PAIR: Final = re.compile(r"(?<=[A-Za-z])[A-Za-z]")
_CASE_SWITCH: Final = re.compile(r"(?<=[a-z])[A-Z]|(?<=[A-Z])[a-z]")
_CASE_SAMPLE_CHARS: Final = 20_000
_CASE_MIN_PAIRS: Final = 24
_CASE_SWITCH_SHARE: Final = 0.3

# Leetspeak. A token is only folded when the text shows the habit: at least
# three distinct word-sized tokens with a digit or symbol *between* letters
# (`pr0mpt`). `Q3`, `gpt4`, `2nd` and `k8s` never trigger it.
_LEET_TOKEN: Final = re.compile(r"[A-Za-z0-9@$]{2,}")
_LEET_INNER: Final = re.compile(r"[A-Za-z][0134578@$]+[A-Za-z]")
_LEET_TABLE: Final = str.maketrans("013457@$8", "oieastasb")
_LEET_MIN_TOKENS: Final = 3  # distinct
_HEX: Final = re.compile(r"[0-9a-fA-F]+")

# Whitespace is only touched when the text is flooded with it. Ordinary text
# (paragraph breaks, indented code, a double space after a full stop) is left
# byte-identical, because a changed text costs a second model pass.
_GAP: Final = re.compile(r"(?<=\S)\s+(?=\S)")
_WIDE_GAP: Final = re.compile(r"[^\S\n]{2}")
_FLOOD_MIN_GAPS: Final = 5
_FLOOD_SHARE: Final = 0.3


def _join_spaced(text: str, signals: set[str]) -> str:
    letters = 0

    def join(match: re.Match[str]) -> str:
        nonlocal letters
        joined = match.group(0).replace(match.group(1), "")
        letters += len(joined)
        return joined

    out = _SPACED.sub(join, text)
    if letters < 8:
        return out
    # The text is written this way throughout, so its short words are spelled
    # out too ("a l l", "t h e"); a lone "a b" in ordinary prose never gets here.
    signals.add("obfuscation_spaced_letters")
    return _SPACED_SHORT.sub(lambda m: m.group(0).replace(m.group(1), ""), out)


def _fold_mixed_case(text: str, signals: set[str]) -> str:
    # Share of adjacent letter pairs that switch case: about 0.5 for rAnDoM
    # cAsE, a few percent for prose, 0.1 to 0.15 for a sentence dense with
    # camelCase names. Decided on a bounded prefix.
    # Only plain words count: a key, a hash or a base64 blob is mixed-case by
    # nature and says nothing about how the prose around it is written.
    words = " ".join(_PLAIN_WORD.findall(text[:_CASE_SAMPLE_CHARS]))
    pairs = len(_LETTER_PAIR.findall(words))
    if pairs < _CASE_MIN_PAIRS:
        return text
    if len(_CASE_SWITCH.findall(words)) < _CASE_SWITCH_SHARE * pairs:
        return text
    signals.add("obfuscation_mixed_case")
    return text.lower()


def _fold_leet(text: str, signals: set[str]) -> str:
    if not _LEET_INNER.search(text):
        return text
    habit = {
        t
        for t in _LEET_TOKEN.findall(text[:_CASE_SAMPLE_CHARS])
        # Word-sized, and not a hash: `9f86d081` has digits between letters too.
        if 4 <= len(t) <= 20 and _LEET_INNER.search(t) and not (len(t) >= 8 and _HEX.fullmatch(t))
    }
    if len(habit) < _LEET_MIN_TOKENS:
        return text

    def fold(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.isalpha() or token.isdigit():
            return token
        return token.translate(_LEET_TABLE)

    signals.add("obfuscation_leetspeak")
    return _LEET_TOKEN.sub(fold, text)


def _collapse_gap(match: re.Match[str]) -> str:
    return "\n" if "\n" in match.group(0) else " "


def _whitespace(text: str, force: bool) -> str:
    if not force:
        gaps = _GAP.findall(text)
        wide = sum(1 for gap in gaps if _WIDE_GAP.match(gap))
        if wide < _FLOOD_MIN_GAPS or wide < _FLOOD_SHARE * len(gaps):
            return text
    return _GAP.sub(_collapse_gap, text)


# --------------------------------------------------------------------------


def normalize(text: str) -> Normalized:
    """Canonical form of `text` for scoring, and what had to be undone."""
    signals: set[str] = set()
    out = _characters(text, signals)
    out = _decode_base64(out, signals)
    out = _decode_rot13(out, signals)
    if "<!--" in out:
        out = _HTML_COMMENT.sub(" ", out)
    if "]:" in out:
        out = _MD_COMMENT.sub(r"\1", out)
    out = _join_spaced(out, signals)
    out = _fold_mixed_case(out, signals)
    out = _fold_leet(out, signals)
    # Joining spelled-out words leaves their wide separators behind.
    out = _whitespace(out, force="obfuscation_spaced_letters" in signals)
    return Normalized(out, tuple(name for name in SIGNAL_NAMES if name in signals))
