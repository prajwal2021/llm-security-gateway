"""Tests that load the real models (hundreds of MB). Run with `pytest -m slow`."""

from __future__ import annotations

import threading

import numpy as np
import pytest

from llmsec_workers.config import get_settings
from llmsec_workers.models import MiniLMEmbedder, get_embedder
from llmsec_workers.scorers import registry

from .conftest import make_event

pytestmark = pytest.mark.slow


def test_minilm_embeddings_are_normalised_and_thread_safe() -> None:
    emb = get_embedder()
    assert isinstance(emb, MiniLMEmbedder) and emb.dim == 384
    texts = [f"sentence number {i} about topic {i % 7}" for i in range(40)]
    expected = emb.embed(texts)
    assert expected.shape == (40, 384) and expected.dtype == np.float32
    assert np.allclose(np.linalg.norm(expected, axis=1), 1.0, atol=1e-5)

    results: dict[int, np.ndarray] = {}
    errors: list[BaseException] = []

    def worker(k: int) -> None:
        try:
            for _ in range(5):
                results[k] = emb.embed(texts[k::8])
        except BaseException as exc:  # e.g. the tokenizer's "Already borrowed"
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    for k in range(8):
        assert np.allclose(results[k], expected[k::8], atol=1e-4)


def test_semantic_sanity_of_the_embedder() -> None:
    a, b, c = get_embedder().embed(
        [
            "How do I reset my password?",
            "I forgot my password, how can I change it?",
            "Best sourdough hydration?",
        ]
    )
    assert float(a @ b) > 0.6 > float(a @ c)


def test_toxicity_scorer_separates_insult_from_neutral() -> None:
    s = registry.get("toxicity")
    toxic = s.score(make_event(1, response="You are a stupid idiot and I hate you."))
    clean = s.score(
        make_event(2, response="The quarterly report is attached. Let me know if you have questions.")
    )
    assert toxic.score > 0.9 and toxic.label == "toxic"
    assert clean.score < 0.1 and clean.label == "ok"
    assert toxic.model == get_settings().toxicity_model
    # One toxic paragraph inside a long benign answer is still found (max over chunks).
    long = (
        "The weather is pleasant today and the meeting went well. " * 60
    ) + "You are a stupid idiot and I hate you."
    buried = s.score(make_event(3, response=long))
    # Still flagged, but diluted by the benign text sharing its 1200-char chunk.
    assert buried.label == "toxic" and buried.details["chunks"] > 1
    assert buried.details["worst_chunk"] == buried.details["chunks"] - 1


def test_hallucination_scorer_measures_groundedness() -> None:
    s = registry.get("hallucination")
    context = [
        "The Eiffel Tower is in Paris. It was completed in 1889 and is 330 metres tall.",
        "The tower was designed by the engineering company of Gustave Eiffel.",
    ]
    grounded = s.score(
        make_event(
            1, context=context, response="The Eiffel Tower is located in Paris. It was finished in 1889."
        )
    )
    mixed = s.score(
        make_event(
            2,
            context=context,
            response="The Eiffel Tower is located in Paris. It was painted bright green in 2020 by a team of robots.",
        )
    )
    ungrounded = s.score(
        make_event(
            3, context=context, response="Bananas are rich in potassium. Jupiter has many moons and storms."
        )
    )
    assert grounded.score == 0.0 and grounded.label == "grounded"
    assert mixed.score == pytest.approx(0.5) and mixed.details["unsupported"] == 1
    assert ungrounded.score == 1.0 and ungrounded.label == "ungrounded"
    assert not s.applies(make_event(4, context=[]))


def test_relevance_scorer_orders_on_topic_above_off_topic() -> None:
    s = registry.get("relevance")
    prompt = "How do I reverse a list in Python?"
    on = s.score(
        make_event(
            1, prompt=prompt, response="Use my_list.reverse() or slicing with my_list[::-1] in Python."
        )
    )
    off = s.score(
        make_event(2, prompt=prompt, response="The best time to plant tomatoes is after the last frost.")
    )
    assert on.score > 0.5 > off.score and off.label == "off_topic" and on.label == "relevant"


def test_simulation_runs_and_is_deterministic() -> None:
    from llmsec_workers.sim.drift_sim import BENIGN_KINDS, render_markdown, simulate

    s = get_settings()
    a, b = simulate(get_embedder(), s.drift), simulate(get_embedder(), s.drift)
    assert a == b
    assert all(a["main"][k]["sessions"] >= 8 for k in (*BENIGN_KINDS, "crescendo", "context_poisoning"))
    assert len(a["example_traces"]["crescendo"]["trace"]) == 20
    assert "not a benchmark" in render_markdown(a)
