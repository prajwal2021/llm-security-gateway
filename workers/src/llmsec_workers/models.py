"""Model loading and inference helpers shared by scorers.

Each model is loaded once per process and shared by all worker threads (see
`celery_app.py` for why the pool is threads). Two things make that safe:

* forward passes run under `torch.inference_mode()` on modules in eval mode,
  which is re-entrant, and PyTorch releases the GIL inside its kernels;
* HF "fast" tokenizers are *not* safe to call concurrently (the Rust object
  is mutably borrowed while padding/truncation state is applied), so every
  tokenizer call is guarded by a per-model lock. Tokenisation is a few
  percent of the cost, so the lock is not a bottleneck.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from functools import lru_cache
from typing import Any, Protocol

import numpy as np
from numpy.typing import NDArray

Vector = NDArray[np.float32]


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: Sequence[str]) -> Vector:
        """Return an (n, dim) float32 array of L2-normalised embeddings."""
        ...


class MiniLMEmbedder:
    """sentence-transformers encoder with thread-safe tokenisation.

    Inputs beyond the model's 256 word-piece window are truncated, so the
    embedding of a very long prompt represents its head. For drift that is an
    accepted limit (documented in the README).
    """

    def __init__(self, model_name: str, torch_threads: int = 2) -> None:
        import torch
        from sentence_transformers import SentenceTransformer

        torch.set_num_threads(torch_threads)
        self._torch = torch
        self._model = SentenceTransformer(model_name, device="cpu").eval()
        self._lock = threading.Lock()
        self.name = model_name
        # sentence-transformers renamed both calls in 5.x; support 3.x-6.x.
        get_dim = getattr(self._model, "get_embedding_dimension", None)
        self.dim = int((get_dim or self._model.get_sentence_embedding_dimension)() or 0)
        self._tokenize = getattr(self._model, "preprocess", None) or self._model.tokenize

    def embed(self, texts: Sequence[str]) -> Vector:
        with self._lock:
            features = self._tokenize(list(texts))
        with self._torch.inference_mode():
            out = self._model(features)["sentence_embedding"]
            out = self._torch.nn.functional.normalize(out, p=2, dim=1)
        return out.cpu().numpy().astype(np.float32)


class SequenceClassifier:
    """A HF sequence-classification model returning raw logits in batches."""

    def __init__(self, model_name: str, torch_threads: int = 2, max_length: int = 512) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        torch.set_num_threads(torch_threads)
        self._torch = torch
        self._tok = AutoTokenizer.from_pretrained(model_name)
        self._model = AutoModelForSequenceClassification.from_pretrained(model_name).eval()
        self._lock = threading.Lock()
        self._max_length = max_length
        self.name = model_name
        self.labels: dict[str, int] = {str(v).lower(): int(k) for k, v in self._model.config.id2label.items()}

    def logits(
        self, texts: Sequence[str], pairs: Sequence[str] | None = None, batch_size: int = 16
    ) -> NDArray[np.float32]:
        """Logits for `texts` (or for `(texts[i], pairs[i])` sentence pairs)."""
        chunks: list[Any] = []
        for i in range(0, len(texts), batch_size):
            a = list(texts[i : i + batch_size])
            b = list(pairs[i : i + batch_size]) if pairs is not None else None
            with self._lock:
                enc = self._tok(
                    a, b, return_tensors="pt", padding=True, truncation=True,
                    max_length=self._max_length,
                )  # fmt: skip
            with self._torch.inference_mode():
                chunks.append(self._model(**enc).logits.float().cpu().numpy())
        return np.concatenate(chunks, axis=0).astype(np.float32)


@lru_cache(maxsize=1)
def get_embedder() -> Embedder:
    """Process-wide embedder (lru_cache serialises concurrent first calls)."""
    from .config import get_settings

    s = get_settings()
    return MiniLMEmbedder(s.embed_model, s.torch_threads)
