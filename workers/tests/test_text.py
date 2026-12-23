from __future__ import annotations

from llmsec_workers.scorers.text import chunk_text, split_sentences


def test_split_sentences_drops_fragments_and_handles_lines() -> None:
    text = "Paris is the capital of France. It has 2 million people! Ok.\n- The Seine runs through it."
    assert split_sentences(text) == [
        "Paris is the capital of France.",
        "It has 2 million people!",
        "- The Seine runs through it.",
    ]
    assert split_sentences("") == [] and split_sentences("Yes.") == []
    # No split inside a decimal or an abbreviation followed by lowercase.
    assert split_sentences("The rate is 3.5 percent e.g. for savings accounts.") == [
        "The rate is 3.5 percent e.g. for savings accounts."
    ]


def test_chunk_text_covers_everything_within_limits() -> None:
    words = [f"w{i}" for i in range(400)]
    text = " ".join(words)
    chunks = chunk_text(text, max_chars=200, overlap=40)
    assert all(0 < len(c) <= 200 for c in chunks) and len(chunks) > 5
    seen = {w for c in chunks for w in c.split()}
    assert seen == set(words)  # nothing lost at the cuts
    assert chunk_text("short", 200) == ["short"] and chunk_text("   ", 200) == []
    assert all(len(c) <= 50 for c in chunk_text("x" * 500, 50))  # no whitespace to cut at
