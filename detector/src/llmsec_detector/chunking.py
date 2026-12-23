"""Token windowing for inputs longer than the model's context.

Pure functions over token counts so the policy is testable without a tokenizer.
"""

from __future__ import annotations


def window_spans(n_tokens: int, window: int, overlap: int) -> list[tuple[int, int]]:
    """Cover `n_tokens` with half-open spans of at most `window` tokens.

    Consecutive spans share `overlap` tokens so an attack that straddles a
    boundary is seen whole by at least one window (as long as it is shorter
    than the overlap). The last span is anchored to the end of the text instead
    of being a short remainder: a 30-token tail scored on its own has lost the
    context that makes it readable, and a full window costs the same forward
    pass once the batch is padded.
    """
    if window <= 0:
        raise ValueError("window must be positive")
    if not 0 <= overlap < window:
        raise ValueError("overlap must be in [0, window)")
    if n_tokens <= 0:
        return []
    if n_tokens <= window:
        return [(0, n_tokens)]

    stride = window - overlap
    spans: list[tuple[int, int]] = []
    start = 0
    while start + window < n_tokens:
        spans.append((start, start + window))
        start += stride
    spans.append((n_tokens - window, n_tokens))
    return spans


def select_windows(spans: list[tuple[int, int]], max_windows: int) -> list[tuple[int, int]]:
    """Keep at most `max_windows` spans, preferring the head and the tail.

    The cap bounds the cost one segment can impose (a 200 000 character
    document is ~130 windows). When it bites, the middle is dropped: injected
    instructions in long documents cluster at the start (where they pose as a
    preamble) and at the end (closest to the model's next turn). The head gets
    the extra window when the cap is odd. The dropped middle is still covered
    by the regex heuristics, which run on the full text.
    """
    if max_windows <= 0:
        raise ValueError("max_windows must be positive")
    if len(spans) <= max_windows:
        return list(spans)
    head = (max_windows + 1) // 2
    tail = max_windows - head
    return spans[:head] + (spans[-tail:] if tail else [])


def head_tail(ids: list[int], budget: int) -> list[int]:
    """Truncate to `budget` tokens by keeping the first and last halves.

    Used for the NLI premise, where every extra window would multiply an
    already expensive model by the number of labels. Jailbreak prompts state
    their frame at the top ("you are now ...") and their ask at the bottom, so
    head+tail keeps more signal than head-only truncation.
    """
    if budget <= 0:
        raise ValueError("budget must be positive")
    if len(ids) <= budget:
        return ids
    head = (budget + 1) // 2
    tail = budget - head
    return ids[:head] + (ids[-tail:] if tail else [])
