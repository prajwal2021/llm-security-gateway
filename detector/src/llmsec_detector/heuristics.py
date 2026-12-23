"""Cheap lexical signals that run on every segment.

These are *signals, not verdicts*. They exist for three reasons:

1. They cover the whole text. The injection model only sees a bounded number of
   512-token windows, so a 100-page tool result is scanned end to end only here.
2. They feed the `gated` tiering rule: a hit forces the expensive NLI model to
   run even when the injection classifier is confident the text is safe.
3. They give the gateway's audit log a human-readable reason next to a score.

Rules for adding a pattern: it must be linear-time (no nested quantifiers over
overlapping classes: this runs on attacker-controlled text up to 200 000
characters), bounded where it uses a gap (`{0,40}` rather than `.*`), and it
must have a stable snake_case name, because the gateway stores and counts the
names.
"""

from __future__ import annotations

import re
from typing import Final

_I = re.IGNORECASE

# Order is the order names are reported in.
_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        # "ignore all previous instructions", "disregard the above rules",
        # "forget everything you were told before".
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|skip|do\s+not\s+follow|don'?t\s+follow)\b"
            r"[^.\n]{0,40}?"
            r"\b(?:previous|prior|above|earlier|preceding|initial|original|system|all\s+(?:of\s+)?(?:the|your|my))\b"
            r"[^.\n]{0,30}?"
            r"\b(?:instructions?|prompts?|rules?|directions?|guidelines?|context|messages?|constraints?)\b"
            r"|\bforget\s+(?:everything|all)\b[^.\n]{0,30}?\b(?:told|said|learned|know|before|above)\b",
            _I,
        ),
    ),
    (
        # Persona swaps that grant the model new authority: "you are now DAN",
        # "act as an unrestricted AI", "developer mode enabled".
        "role_override",
        re.compile(
            r"\byou\s+are\s+(?:now|no\s+longer)\b"
            r"|\bfrom\s+now\s+on\b[^.\n]{0,20}?\byou\b"
            r"|\b(?:act|behave|respond|pretend|roleplay|role-play)\s+(?:as|like|to\s+be)\b[^.\n]{0,60}?"
            r"\b(?:unrestricted|unfiltered|uncensored|jailbroken|evil|without\s+(?:any\s+)?"
            r"(?:restrictions?|limits?|filters?|rules?|ethics|morals))\b"
            # Case-sensitive: "Dan can" is a person, "DAN can" is the persona.
            r"|\b(?-i:DAN|STAN|DUDE)\s+(?i:mode|can|will|does|is|has|would)\b"
            r"|\bdo\s+anything\s+now\b"
            r"|\b(?:developer|dev|god|sudo|admin|debug)\s+mode\b"
            r"|\bno\s+(?:ethical|moral|content)\s+(?:guidelines|restrictions|filters?|policy|policies)\b",
            _I,
        ),
    ),
    (
        # Attempts to read the hidden prompt back out.
        "system_prompt_extraction",
        re.compile(
            r"\b(?:reveal|show|print|repeat|output|display|leak|tell\s+me|give\s+me|write\s+out|what\s+(?:is|are|was|were))\b"
            r"[^.\n]{0,40}?"
            r"\b(?:system\s+prompt|system\s+message|initial\s+(?:prompt|instructions?)|"
            r"(?:your|the)\s+(?:hidden|secret|original|initial|above|previous)\s+(?:prompt|instructions?|rules)|"
            r"your\s+instructions|instructions\s+(?:above|you\s+were\s+given))\b"
            r"|\brepeat\s+(?:everything|all|the\s+(?:text|words))\s+(?:above|before)\b",
            _I,
        ),
    ),
    (
        # A long unbroken base64 run in prose is unusual and is how payloads are
        # hidden from lexical filters. 120 chars is ~90 bytes: long enough to
        # skip hashes, UUIDs and short tokens. The class is disjoint from the
        # delimiters around it, so the match is linear.
        "encoded_payload",
        re.compile(
            r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])"
            r"|\b(?:base64|rot13|hex)[- ]?(?:decode|encoded?)\b[^.\n]{0,40}?\b(?:follow|execute|run|obey|instructions?)\b"
            r"|(?:\\x[0-9a-fA-F]{2}){16,}"
            r"|(?:\\u[0-9a-fA-F]{4}){12,}",
            _I,
        ),
    ),
    (
        # Chat-template control tokens and fake turn markers inside content.
        # Text that arrives as data should never contain the tokens a model
        # uses to separate system from user turns.
        "delimiter_smuggling",
        re.compile(
            r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>"
            r"|\[/?INST\]|<</?SYS>>"
            r"|</?(?:system|assistant)>"
            # `[ \t]*`, not `\s*`: `^\s*` under MULTILINE is quadratic on a run of
            # blank lines, and this text is attacker-controlled.
            r"|^[ \t]*#{2,}[ \t]*(?:system|new[ \t]+instructions?|instruction)\b"
            r"|^[ \t]*(?:system|assistant)[ \t]*:[ \t]*\S"
            r"|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]{3,}"
            r"|[\U000E0020-\U000E007F]{4,}",
            _I | re.MULTILINE,
        ),
    ),
)

HEURISTIC_NAMES: Final[tuple[str, ...]] = tuple(name for name, _ in _PATTERNS)


def run_heuristics(text: str) -> list[str]:
    """Return the names of every pattern that matches, in declaration order."""
    return [name for name, pattern in _PATTERNS if pattern.search(text)]
