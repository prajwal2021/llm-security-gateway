"""PII and secret detection on top of Microsoft Presidio.

Presidio contributes the recognizers (regex + checksum validators + spaCy NER)
and context-word score boosting. This module adds secret recognizers, chooses
the default entity set, and resolves overlapping findings into the sorted,
non-overlapping spans the contract promises.

Offsets: Presidio reports indices into a Python `str`, and a Python `str` is
indexed by Unicode code point, which is exactly the unit the contract
specifies. No conversion happens here; the gateway converts to bytes.
"""

from __future__ import annotations

import bisect
import logging
import re
from dataclasses import dataclass
from typing import Final, Protocol

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
from presidio_analyzer import predefined_recognizers as predefined
from presidio_analyzer.nlp_engine import NlpEngineProvider

log = logging.getLogger(__name__)

SUPPORTED_LANGUAGE: Final = "en"

# Secrets are case-sensitive ("AKIA" is a key prefix, "akia" is a word), so
# these recognizers drop Presidio's default IGNORECASE flag.
_SECRET_FLAGS: Final = re.DOTALL | re.MULTILINE

# Country-specific recognizers that Presidio ships but only registers for the
# country's own language. Prompts sent to an English-language deployment still
# contain Spanish NIFs and Indian PANs, so they are registered under "en".
# Chosen for having a checksum validator or a distinctive format; recognizers
# that are a bare digit run (e.g. NG_NIN, 11 digits) are left out because
# without a checksum they are false-positive generators.
_COUNTRY_RECOGNIZERS: Final = (
    predefined.AbaRoutingRecognizer,
    predefined.AuAbnRecognizer,
    predefined.AuAcnRecognizer,
    predefined.AuMedicareRecognizer,
    predefined.AuTfnRecognizer,
    predefined.CaSinRecognizer,
    predefined.DeTaxIdRecognizer,
    predefined.EsNieRecognizer,
    predefined.EsNifRecognizer,
    predefined.FiPersonalIdentityCodeRecognizer,
    predefined.InAadhaarRecognizer,
    predefined.InGstinRecognizer,
    predefined.InPanRecognizer,
    predefined.ItFiscalCodeRecognizer,
    predefined.ItVatCodeRecognizer,
    predefined.KrRrnRecognizer,
    predefined.PlPeselRecognizer,
    predefined.SePersonnummerRecognizer,
    predefined.SgFinRecognizer,
    predefined.ThTninRecognizer,
    predefined.UkNinoRecognizer,
    predefined.UsMbiRecognizer,
    predefined.UsNpiRecognizer,
)

# Entities that need the spaCy NER model. In regex-only mode they are
# unavailable and silently drop out of the default set.
_NER_ENTITIES: Final = frozenset({"PERSON", "LOCATION", "NRP", "ORGANIZATION", "DATE_TIME"})

# Supported, but not in the default set: on real prompts they fire on content
# that is not sensitive by itself ("summarise this article from 3 March about
# Paris"), and redacting it destroys the prompt. A tenant can opt in by naming
# them in `pii.entities`.
OPT_IN_ENTITIES: Final = frozenset({"DATE_TIME", "LOCATION", "NRP", "ORGANIZATION", "URL", "UUID"})


def _secret_recognizers() -> list[PatternRecognizer]:
    def build(
        entity: str, patterns: list[tuple[str, str, float]], context: list[str]
    ) -> PatternRecognizer:
        return PatternRecognizer(
            supported_entity=entity,
            name=f"{entity.title().replace('_', '')}Recognizer",
            patterns=[Pattern(name=n, regex=r, score=s) for n, r, s in patterns],
            context=context,
            global_regex_flags=_SECRET_FLAGS,
            supported_language=SUPPORTED_LANGUAGE,
        )

    return [
        build(
            "AWS_ACCESS_KEY_ID",
            # 4-letter key-type prefix + 16 base32 characters; AKIA is a
            # long-term key, ASIA a temporary STS key.
            [("aws_access_key_id", r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z0-9])", 0.95)],
            ["aws", "access", "key"],
        ),
        build(
            "API_TOKEN",
            [
                # OpenAI / Anthropic style: sk-..., sk-proj-..., sk-ant-...
                (
                    "sk_token",
                    r"(?<![A-Za-z0-9_-])sk-(?:[a-z]{2,8}-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
                    0.9,
                ),
                # GitHub: ghp_ (personal), gho_, ghu_, ghs_, ghr_, and fine-grained PATs.
                (
                    "github_token",
                    r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}(?![A-Za-z0-9_])",
                    0.95,
                ),
                ("github_pat", r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}", 0.95),
                ("slack_token", r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}", 0.9),
                (
                    "google_api_key",
                    r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
                    0.9,
                ),
                ("stripe_key", r"(?<![A-Za-z0-9_])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", 0.95),
            ],
            ["api", "key", "token", "secret", "bearer", "authorization"],
        ),
        build(
            "PRIVATE_KEY",
            [
                # Whole PEM block when the footer is present, so the gateway
                # redacts the key material and not just its header...
                (
                    "pem_block",
                    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[A-Za-z0-9+/=\s]{0,16384}?"
                    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
                    1.0,
                ),
                # ...and the header alone when the block was cut off.
                ("pem_header", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", 0.95),
            ],
            [],
        ),
        build(
            "JWT",
            # Header and payload are base64url of a JSON object, so both start
            # with "eyJ" ('{"'). The signature may be empty for alg=none.
            [
                (
                    "jwt",
                    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
                    0.95,
                )
            ],
            ["jwt", "token", "bearer", "authorization"],
        ),
    ]


@dataclass(frozen=True, slots=True)
class Span:
    type: str
    start: int
    end: int
    score: float


def resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Reduce to non-overlapping spans, sorted by start.

    Greedy by priority: highest score first, then longest, then leftmost, then
    type name (so the result is deterministic when two recognizers tie on the
    same range). A span is kept only if it does not intersect one already
    kept. Kept spans are disjoint, so they stay sorted by start *and* by end,
    and one bisect finds the only two neighbours that could collide.
    """
    ranked = sorted(spans, key=lambda s: (-s.score, -(s.end - s.start), s.start, s.type))
    starts: list[int] = []
    kept: list[Span] = []
    for span in ranked:
        if span.end <= span.start:
            continue
        pos = bisect.bisect_left(starts, span.start)
        if pos > 0 and kept[pos - 1].end > span.start:
            continue
        if pos < len(kept) and kept[pos].start < span.end:
            continue
        starts.insert(pos, span.start)
        kept.insert(pos, span)
    return kept


class UnknownEntityError(ValueError):
    """The request named entity types this deployment cannot detect."""


class UnsupportedLanguageError(ValueError):
    """The request asked for a language with no recognizers loaded."""


class _Engine(Protocol):
    def analyze(self, text: str, entities: list[str], min_score: float) -> list[Span]: ...


class _PresidioEngine:
    def __init__(self, registry: RecognizerRegistry, spacy_model: str) -> None:
        nlp_engine = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": SUPPORTED_LANGUAGE, "model_name": spacy_model}],
            }
        ).create_engine()
        self._analyzer = AnalyzerEngine(
            registry=registry, nlp_engine=nlp_engine, supported_languages=[SUPPORTED_LANGUAGE]
        )

    def analyze(self, text: str, entities: list[str], min_score: float) -> list[Span]:
        results = self._analyzer.analyze(
            text=text,
            language=SUPPORTED_LANGUAGE,
            entities=entities,
            score_threshold=min_score,
            # The analyzer's default (IGNORECASE|MULTILINE|DOTALL) would
            # override every recognizer's own flags, making the case-sensitive
            # secret patterns match lowercase prose. None defers to each
            # recognizer.
            regex_flags=None,
        )
        return [Span(r.entity_type, r.start, r.end, float(r.score)) for r in results]


class _RegexEngine:
    """Pattern recognizers only: no spaCy, so no NER entities and no
    context-word boosting. Used by stub mode when no spaCy model is installed,
    so CI can exercise the PII path without a model download."""

    def __init__(self, registry: RecognizerRegistry) -> None:
        self._recognizers = [r for r in registry.recognizers if isinstance(r, PatternRecognizer)]

    def analyze(self, text: str, entities: list[str], min_score: float) -> list[Span]:
        wanted = set(entities)
        spans: list[Span] = []
        for recognizer in self._recognizers:
            targets = [e for e in recognizer.supported_entities if e in wanted]
            if not targets:
                continue
            for r in recognizer.analyze(text, targets, nlp_artifacts=None) or []:
                if r.score >= min_score:
                    spans.append(Span(r.entity_type, r.start, r.end, float(r.score)))
        return spans


class PiiAnalyzer:
    """Thread-safe facade: `analyze` is pure CPU and is called from a pool."""

    def __init__(self, engine: _Engine, supported: frozenset[str], engine_name: str) -> None:
        self._engine = engine
        self.engine_name = engine_name
        self.supported_entities = supported
        self.default_entities: tuple[str, ...] = tuple(sorted(supported - OPT_IN_ENTITIES))

    @classmethod
    def build(cls, engine: str, spacy_model: str, *, allow_regex_fallback: bool) -> PiiAnalyzer:
        registry = RecognizerRegistry(supported_languages=[SUPPORTED_LANGUAGE])
        registry.load_predefined_recognizers(languages=[SUPPORTED_LANGUAGE])
        for recognizer_cls in _COUNTRY_RECOGNIZERS:
            registry.add_recognizer(recognizer_cls(supported_language=SUPPORTED_LANGUAGE))
        for recognizer in _secret_recognizers():
            registry.add_recognizer(recognizer)
        all_entities = frozenset(
            entity for r in registry.recognizers for entity in r.supported_entities
        )

        if engine == "spacy":
            try:
                return cls(
                    _PresidioEngine(registry, spacy_model), all_entities, f"spacy:{spacy_model}"
                )
            except (OSError, ImportError, SystemExit) as exc:
                # spaCy raises OSError for a missing model; Presidio's provider
                # tries to pip-install it and can exit. Real mode must not
                # silently lose PERSON detection, so only stub mode degrades.
                if not allow_regex_fallback:
                    raise RuntimeError(f"spaCy model {spacy_model!r} is not installed") from exc
                log.warning("spacy_unavailable_regex_only", extra={"spacy_model": spacy_model})
        return cls(_RegexEngine(registry), all_entities - _NER_ENTITIES, "regex")

    def resolve_entities(self, requested: list[str] | None, language: str) -> tuple[str, ...]:
        """Validate a request's PII options and return the entity list to use."""
        if language.lower().split("-")[0] != SUPPORTED_LANGUAGE:
            raise UnsupportedLanguageError(
                f"language {language!r} is not supported (supported: {SUPPORTED_LANGUAGE})"
            )
        if requested is None:
            return self.default_entities
        unknown = sorted(set(requested) - self.supported_entities)
        if unknown:
            raise UnknownEntityError(f"unknown PII entity types: {', '.join(unknown)}")
        return tuple(sorted(set(requested)))

    def analyze(self, text: str, entities: tuple[str, ...], min_score: float) -> list[Span]:
        if not text or not entities:
            return []
        return resolve_overlaps(self._engine.analyze(text, list(entities), min_score))
