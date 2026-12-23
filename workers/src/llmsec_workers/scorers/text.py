"""Small text utilities shared by scorers (no model dependencies)."""

from __future__ import annotations

import re

# Split after ., ! or ? followed by whitespace and an opening character. A
# regex is crude next to a trained segmenter, but it has no model to load, is
# deterministic, and mis-splits only shift how many units a response counts as.
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[\"'(\[A-Z0-9])")


def split_sentences(text: str, min_words: int = 3) -> list[str]:
    """Sentences of `text`, dropping fragments too short to carry a claim."""
    out: list[str] = []
    for line in text.splitlines():
        for s in _SENTENCE_END.split(line.strip()):
            s = s.strip()
            if len(s.split()) >= min_words:
                out.append(s)
    return out


def chunk_text(text: str, max_chars: int, overlap: int = 0) -> list[str]:
    """Fixed-size character windows, cut at whitespace where possible."""
    text = text.strip()
    if len(text) <= max_chars:
        return [text] if text else []
    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(start + max_chars, len(text))
        if end < len(text):
            cut = text.rfind(" ", start + max_chars // 2, end)
            end = cut if cut != -1 else end
        chunks.append(text[start:end].strip())
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return [c for c in chunks if c]
