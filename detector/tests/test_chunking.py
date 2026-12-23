from __future__ import annotations

import pytest

from llmsec_detector.chunking import head_tail, select_windows, window_spans


def test_short_text_is_one_window() -> None:
    assert window_spans(10, 510, 128) == [(0, 10)]
    assert window_spans(510, 510, 128) == [(0, 510)]
    assert window_spans(0, 510, 128) == []


def test_windows_overlap_and_cover_every_token() -> None:
    spans = window_spans(1300, 510, 128)
    assert spans == [(0, 510), (382, 892), (764, 1274), (790, 1300)]
    covered = set()
    for start, end in spans:
        assert end - start == 510
        covered.update(range(start, end))
    assert covered == set(range(1300))
    # Every boundary is straddled by at least the configured overlap.
    for (_, prev_end), (next_start, _) in zip(spans, spans[1:], strict=False):
        assert prev_end - next_start >= 128


def test_last_window_is_anchored_to_the_end() -> None:
    assert window_spans(511, 510, 128) == [(0, 510), (1, 511)]


@pytest.mark.parametrize(
    ("n", "window", "overlap"), [(5000, 510, 128), (777, 100, 0), (64, 16, 15)]
)
def test_no_gaps_for_any_geometry(n: int, window: int, overlap: int) -> None:
    spans = window_spans(n, window, overlap)
    assert spans[0][0] == 0 and spans[-1][1] == n
    assert all(b[0] <= a[1] for a, b in zip(spans, spans[1:], strict=False))


def test_invalid_geometry_is_rejected() -> None:
    with pytest.raises(ValueError):
        window_spans(10, 8, 8)
    with pytest.raises(ValueError):
        window_spans(10, 0, 0)


def test_cap_keeps_head_and_tail() -> None:
    spans = window_spans(20_000, 510, 128)
    assert len(spans) > 8
    kept = select_windows(spans, 8)
    assert kept == spans[:4] + spans[-4:]
    assert kept[0][0] == 0 and kept[-1][1] == 20_000


def test_odd_cap_favours_the_head_and_cap_of_one_keeps_the_head() -> None:
    spans = [(i, i + 1) for i in range(10)]
    assert select_windows(spans, 3) == [(0, 1), (1, 2), (9, 10)]
    assert select_windows(spans, 1) == [(0, 1)]
    assert select_windows(spans, 10) == spans


def test_head_tail_truncation() -> None:
    ids = list(range(100))
    assert head_tail(ids, 100) is ids
    assert head_tail(ids, 6) == [0, 1, 2, 97, 98, 99]
    assert head_tail(ids, 5) == [0, 1, 2, 98, 99]
    assert head_tail(ids, 1) == [0]
