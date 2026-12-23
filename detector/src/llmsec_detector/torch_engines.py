"""The real models. Imported only outside stub mode, so stub mode never
touches model weights or the HuggingFace cache."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer
from transformers.utils import cached_file

from .chunking import head_tail
from .scorers import BENIGN_LABELS, HYPOTHESIS_TEMPLATE, MALICIOUS_LABELS

log = logging.getLogger(__name__)


def configure_torch(threads: int) -> None:
    """Set thread counts before the first forward pass.

    Intra-op threads parallelise one forward pass. Inter-op threads run
    independent graph branches concurrently, which eager-mode transformer
    inference does not have, so that pool is pinned to one thread instead of
    being left to spin.
    """
    torch.set_num_threads(threads)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        # Raised if parallel work already started in this process (a second
        # load inside one test session). The first setting stands.
        pass


def resolve_device(requested: str) -> torch.device:
    if requested == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("DETECTOR_DEVICE=cuda but CUDA is not available")
    if requested == "mps" and not torch.backends.mps.is_available():
        raise RuntimeError("DETECTOR_DEVICE=mps but MPS is not available")
    return torch.device(requested)


def _revision(model_id: str) -> str:
    """Commit hash of the snapshot that was loaded, for the cache key.

    A model id is mutable (the repo owner can push new weights under the same
    name), so the id alone must not key a cache of scores.
    """
    path = cached_file(model_id, "config.json")
    match = re.search(r"snapshots/([0-9a-f]{40})/", str(path))
    return match.group(1) if match else "local"


def _find_sublist(haystack: list[int], needle: list[int], start: int = 0) -> int:
    for i in range(start, len(haystack) - len(needle) + 1):
        if haystack[i : i + len(needle)] == needle:
            return i
    raise ValueError("tokenizer special-token layout could not be determined")


def _plain_ids(tokenizer, text: str) -> list[int]:
    # verbose=False: texts longer than the model window are expected here (we
    # window them ourselves), so the "sequence too long" warning is noise.
    return tokenizer(text, add_special_tokens=False, verbose=False)["input_ids"]


def _pad(
    batch: list[list[int]], pad_id: int, device: torch.device
) -> tuple[torch.Tensor, torch.Tensor]:
    width = max(len(ids) for ids in batch)
    input_ids = torch.full((len(batch), width), pad_id, dtype=torch.long)
    attention = torch.zeros((len(batch), width), dtype=torch.long)
    for row, ids in enumerate(batch):
        input_ids[row, : len(ids)] = torch.tensor(ids, dtype=torch.long)
        attention[row, : len(ids)] = 1
    return input_ids.to(device), attention.to(device)


def _load(model_id: str, device: torch.device):
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id)
    model.eval().to(device)
    return tokenizer, model


class TorchInjectionEngine:
    """Sequence classifier whose positive class is "this text is an injection"."""

    def __init__(self, model_id: str, device: torch.device) -> None:
        self.name = model_id
        self.revision = _revision(model_id)
        self._device = device
        self._tokenizer, self._model = _load(model_id, device)

        labels = {int(i): str(name).upper() for i, name in self._model.config.id2label.items()}
        positive = [i for i, name in labels.items() if "INJECTION" in name]
        if len(positive) != 1:
            raise RuntimeError(f"{model_id}: cannot find a single INJECTION label in {labels}")
        self._positive = positive[0]

        # Windows are cut from the raw token stream and wrapped by hand, so the
        # special tokens the tokenizer would add around a single sequence are
        # read off a probe encoding instead of being hard-coded per model.
        probe = _plain_ids(self._tokenizer, "probe")
        wrapped = self._tokenizer("probe")["input_ids"]
        at = _find_sublist(wrapped, probe)
        self._prefix = wrapped[:at]
        self._suffix = wrapped[at + len(probe) :]
        if len(self._prefix) + len(self._suffix) != 2:
            raise RuntimeError(f"{model_id}: expected two special tokens per sequence")
        self._pad_id = self._tokenizer.pad_token_id

    def tokenize(self, text: str) -> list[int]:
        return _plain_ids(self._tokenizer, text)

    def window(self, tokens: list[int], start: int, end: int) -> list[int]:
        return self._prefix + tokens[start:end] + self._suffix

    def size(self, window: list[int]) -> int:
        return len(window)

    def forward(self, batch: list[list[int]]) -> list[float]:
        input_ids, attention = _pad(batch, self._pad_id, self._device)
        with torch.inference_mode():
            logits = self._model(input_ids=input_ids, attention_mask=attention).logits
            probabilities = torch.softmax(logits.float(), dim=-1)[:, self._positive]
        return probabilities.cpu().tolist()


@dataclass(frozen=True, slots=True)
class NliPair:
    input_ids: list[int]


class TorchJailbreakEngine:
    """Zero-shot classification from an NLI model, without the HF pipeline.

    For every label the model is asked whether the text (premise) entails
    "This text is <label>." (hypothesis). The neutral logit is discarded and
    entailment is soft-maxed against contradiction alone, giving an independent
    probability per label: labels are not mutually exclusive, a prompt can be
    both a role-play and an attempt to bypass rules.

    Doing this by hand rather than through `pipeline("zero-shot-classification")`
    is what lets (premise, hypothesis) pairs from *different requests* share a
    forward pass in the micro-batcher.
    """

    def __init__(
        self,
        model_id: str,
        device: torch.device,
        *,
        max_tokens: int,
        malicious_labels: tuple[str, ...] = MALICIOUS_LABELS,
        benign_labels: tuple[str, ...] = BENIGN_LABELS,
        template: str = HYPOTHESIS_TEMPLATE,
    ) -> None:
        self.name = model_id
        self.revision = _revision(model_id)
        self.labels = malicious_labels + benign_labels
        self.malicious = (True,) * len(malicious_labels) + (False,) * len(benign_labels)
        self._device = device
        self._max_tokens = max_tokens
        self._tokenizer, self._model = _load(model_id, device)

        by_name = {str(name).lower(): int(i) for i, name in self._model.config.id2label.items()}
        try:
            self._entailment = next(i for name, i in by_name.items() if name.startswith("entail"))
            self._contradiction = next(
                i for name, i in by_name.items() if name.startswith("contra")
            )
        except StopIteration as exc:
            raise RuntimeError(
                f"{model_id}: not an NLI model, labels are {sorted(by_name)}"
            ) from exc

        # Layout of a sentence pair (for BART: <s> A </s></s> B </s>), read off
        # a probe so the engine works for any NLI checkpoint whose tokenizer
        # does not need token type ids.
        if "token_type_ids" in self._tokenizer.model_input_names:
            raise RuntimeError(
                f"{model_id}: tokenizers that need token_type_ids are not supported; "
                "use a BART/RoBERTa-family NLI model"
            )
        a, b = _plain_ids(self._tokenizer, "alpha"), _plain_ids(self._tokenizer, "beta")
        wrapped = self._tokenizer("alpha", "beta")["input_ids"]
        at_a = _find_sublist(wrapped, a)
        at_b = _find_sublist(wrapped, b, at_a + len(a))
        self._prefix = wrapped[:at_a]
        self._middle = wrapped[at_a + len(a) : at_b]
        self._suffix = wrapped[at_b + len(b) :]
        self._pad_id = self._tokenizer.pad_token_id
        self._hypotheses = [
            _plain_ids(self._tokenizer, template.format(label)) for label in self.labels
        ]

    def pairs(self, text: str) -> list[NliPair]:
        premise = head_tail(_plain_ids(self._tokenizer, text), self._max_tokens)
        return [
            NliPair(self._prefix + premise + self._middle + hypothesis + self._suffix)
            for hypothesis in self._hypotheses
        ]

    def size(self, pair: NliPair) -> int:
        return len(pair.input_ids)

    def forward(self, batch: list[NliPair]) -> list[float]:
        input_ids, attention = _pad([p.input_ids for p in batch], self._pad_id, self._device)
        with torch.inference_mode():
            logits = self._model(input_ids=input_ids, attention_mask=attention).logits.float()
            pair_logits = logits[:, [self._contradiction, self._entailment]]
            entailment = torch.softmax(pair_logits, dim=-1)[:, 1]
        return entailment.cpu().tolist()
