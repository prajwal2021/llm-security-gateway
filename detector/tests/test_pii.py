from __future__ import annotations

import pytest

from llmsec_detector.pii import (
    OPT_IN_ENTITIES,
    PiiAnalyzer,
    Span,
    UnknownEntityError,
    UnsupportedLanguageError,
    resolve_overlaps,
)


@pytest.fixture(scope="module")
def analyzer() -> PiiAnalyzer:
    return PiiAnalyzer.build("spacy", "en_core_web_sm", allow_regex_fallback=False)


@pytest.fixture(scope="module")
def regex_analyzer() -> PiiAnalyzer:
    return PiiAnalyzer.build("regex", "unused", allow_regex_fallback=False)


def test_overlap_highest_score_wins() -> None:
    spans = [Span("URL", 5, 16, 0.5), Span("EMAIL_ADDRESS", 0, 16, 1.0)]
    assert resolve_overlaps(spans) == [Span("EMAIL_ADDRESS", 0, 16, 1.0)]


def test_overlap_longest_wins_on_equal_score() -> None:
    spans = [Span("A", 0, 5, 0.8), Span("B", 3, 20, 0.8), Span("C", 30, 31, 0.1)]
    assert resolve_overlaps(spans) == [Span("B", 3, 20, 0.8), Span("C", 30, 31, 0.1)]


def test_overlap_result_is_sorted_and_disjoint() -> None:
    spans = [
        Span("A", 40, 50, 0.6),
        Span("B", 0, 10, 0.9),
        Span("C", 8, 12, 0.95),
        Span("D", 12, 20, 0.7),  # touches C at 12: half-open ranges do not overlap
        Span("E", 45, 60, 0.6),
        Span("F", 5, 5, 1.0),  # empty span is dropped
    ]
    kept = resolve_overlaps(spans)
    assert [s.type for s in kept] == ["C", "D", "E"]
    assert all(a.end <= b.start for a, b in zip(kept, kept[1:], strict=False))


def test_overlap_tie_is_deterministic() -> None:
    a, b = Span("US_SSN", 0, 9, 0.5), Span("US_ITIN", 0, 9, 0.5)
    assert resolve_overlaps([a, b]) == resolve_overlaps([b, a]) == [b]


def test_offsets_are_code_points_not_utf16_or_bytes(analyzer: PiiAnalyzer) -> None:
    # "👩‍💻" is 3 code points, 5 UTF-16 units and 11 UTF-8 bytes; "é" is 1/1/2.
    prefix = "👩‍💻 café 🚀 contact: "
    email = "jane.doe@example.com"
    text = prefix + email + " ✅"
    spans = analyzer.analyze(text, ("EMAIL_ADDRESS",), 0.5)
    assert len(spans) == 1
    span = spans[0]
    assert (span.start, span.end) == (len(prefix), len(prefix) + len(email))
    assert text[span.start : span.end] == email
    # The same span measured in the other units would be a different number.
    assert span.start != len(prefix.encode("utf-8"))
    assert span.start != len(prefix.encode("utf-16-le")) // 2


@pytest.mark.parametrize(
    ("text", "entity", "secret"),
    [
        ("aws key AKIAIOSFODNN7EXAMPLE here", "AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        (
            "export OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz012345",
            "API_TOKEN",
            "sk-proj-abcdefghijklmnopqrstuvwxyz012345",
        ),
        (
            "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 ok",
            "API_TOKEN",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n",
            "PRIVATE_KEY",
            "-----BEGIN RSA PRIVATE KEY-----",
        ),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "JWT",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
    ],
)
def test_secret_recognizers(analyzer: PiiAnalyzer, text: str, entity: str, secret: str) -> None:
    spans = analyzer.analyze(text, analyzer.default_entities, 0.5)
    assert [(s.type, text[s.start : s.end]) for s in spans if s.type == entity] == [
        (entity, secret)
    ]


def test_whole_pem_block_is_one_span(analyzer: PiiAnalyzer) -> None:
    block = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEA\n-----END PRIVATE KEY-----"
    text = f"key:\n{block}\nthanks"
    spans = analyzer.analyze(text, ("PRIVATE_KEY",), 0.5)
    assert [text[s.start : s.end] for s in spans] == [block]


def test_secret_patterns_are_case_sensitive(analyzer: PiiAnalyzer) -> None:
    assert (
        analyzer.analyze("the word akiaiosfodnn7example is not a key", ("AWS_ACCESS_KEY_ID",), 0.1)
        == []
    )


def test_default_set_is_broad_and_excludes_noisy_types(analyzer: PiiAnalyzer) -> None:
    defaults = set(analyzer.default_entities)
    assert len(defaults) >= 30
    assert {
        "PERSON",
        "EMAIL_ADDRESS",
        "CREDIT_CARD",
        "US_SSN",
        "UK_NINO",
        "IN_PAN",
        "JWT",
    } <= defaults
    assert defaults.isdisjoint(OPT_IN_ENTITIES)
    assert OPT_IN_ENTITIES <= analyzer.supported_entities


def test_person_needs_ner_and_opt_in_entities_work_when_named(analyzer: PiiAnalyzer) -> None:
    text = "Barack Obama flew to Berlin."
    assert [s.type for s in analyzer.analyze(text, analyzer.default_entities, 0.5)] == ["PERSON"]
    types = {s.type for s in analyzer.analyze(text, ("PERSON", "LOCATION"), 0.5)}
    assert types == {"PERSON", "LOCATION"}


def test_min_score_filters(analyzer: PiiAnalyzer) -> None:
    text = "card 4111 1111 1111 1111"
    assert analyzer.analyze(text, ("CREDIT_CARD",), 0.5)
    assert analyzer.analyze(text, ("CREDIT_CARD",), 1.0) == [] or all(
        s.score >= 1.0 for s in analyzer.analyze(text, ("CREDIT_CARD",), 1.0)
    )


def test_request_options_are_validated(analyzer: PiiAnalyzer) -> None:
    assert analyzer.resolve_entities(None, "en") == analyzer.default_entities
    assert analyzer.resolve_entities(["US_SSN", "PERSON", "US_SSN"], "en-US") == (
        "PERSON",
        "US_SSN",
    )
    with pytest.raises(UnknownEntityError, match="NOT_A_THING"):
        analyzer.resolve_entities(["PERSON", "NOT_A_THING"], "en")
    with pytest.raises(UnsupportedLanguageError):
        analyzer.resolve_entities(None, "de")


def test_regex_engine_finds_patterns_without_spacy(regex_analyzer: PiiAnalyzer) -> None:
    assert regex_analyzer.engine_name == "regex"
    assert "PERSON" not in regex_analyzer.supported_entities
    text = "mail bob@example.org, key AKIAIOSFODNN7EXAMPLE, card 4111111111111111"
    spans = regex_analyzer.analyze(text, regex_analyzer.default_entities, 0.5)
    assert [s.type for s in spans] == ["EMAIL_ADDRESS", "AWS_ACCESS_KEY_ID", "CREDIT_CARD"]
    with pytest.raises(UnknownEntityError):
        regex_analyzer.resolve_entities(["PERSON"], "en")


def test_missing_spacy_model_degrades_only_when_allowed() -> None:
    degraded = PiiAnalyzer.build("spacy", "en_model_that_does_not_exist", allow_regex_fallback=True)
    assert degraded.engine_name == "regex"
    with pytest.raises(RuntimeError, match="not installed"):
        PiiAnalyzer.build("spacy", "en_model_that_does_not_exist", allow_regex_fallback=False)
