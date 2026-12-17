"""Prompt-injection classifier served from a local ONNX model directory.

The directory in ``TAMGA_CLASSIFIER_MODEL_DIR`` holds a sequence-classification
model exported to ONNX together with its ``tokenizer.json`` and
``config.json``; any model of that shape can be dropped in. The image carries
one more directory, ``TAMGA_CLASSIFIER_BUILTIN_MODEL_DIR``, filled at build
(classifier/model/files.txt). A model in the first directory wins; when that
directory is unset, missing or holds no model file, the built-in one is
loaded. A first directory that holds a model which cannot be loaded does not
fall back: the operator chose that model. With neither, the classifier
reports itself unavailable and the rest of the service runs as before.

A text longer than one window is cut into overlapping windows and scored by
its worst one: an injection hidden in the middle of a long document must not
be averaged away.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import structlog

logger = structlog.get_logger()

# Candidate model files, in order of preference. The quantized export is
# about half the size and the one meant for CPU.
_MODEL_FILES = (
    "onnx/model_quantized.onnx",
    "model_quantized.onnx",
    "onnx/model.onnx",
    "model.onnx",
)

# The variable naming the directory of the model the image carries
# (classifier/Dockerfile). Read for the service's primary model only.
BUILTIN_ENV = "TAMGA_CLASSIFIER_BUILTIN_MODEL_DIR"

# Labels that mean "nothing wrong". Whatever is left is the attack class.
_BENIGN_LABELS = {"safe", "benign", "legit", "legitimate", "label_0", "negative", "no_injection"}


@dataclass(frozen=True)
class Score:
    """Result for one text."""

    score: float
    # True when the text had more windows than max_windows and only the
    # first ones were scored. The caller must not read a low score on a
    # truncated text as "clean".
    truncated: bool


class ClassifierUnavailable(RuntimeError):
    """No model is loaded."""


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


class Classifier:
    """Scores texts with the model in ``model_dir``."""

    def __init__(
        self,
        model_dir: str | None = None,
        window: int | None = None,
        overlap: int | None = None,
        max_windows: int | None = None,
        threads: int | None = None,
        dir_env: str = "TAMGA_CLASSIFIER_MODEL_DIR",
        name_env: str = "TAMGA_CLASSIFIER_MODEL_NAME",
        label: str = "classifier",
        builtin_dir: str | None = None,
        builtin_env: str = "",
    ) -> None:
        # dir_env and name_env name the variables this instance reads its
        # directory and its name from, and label starts its log events: the
        # shadow model (app.shadow) is a second instance with its own.
        # builtin_dir (or the variable builtin_env names, BUILTIN_ENV for
        # the service's primary model) is the model the image carries,
        # loaded when model_dir holds none. Neither: no such model.
        self.model_dir = model_dir if model_dir is not None else os.environ.get(dir_env, "")
        self.builtin_dir = builtin_dir if builtin_dir is not None else (os.environ.get(builtin_env, "") if builtin_env else "")
        # Where the loaded model came from: "mounted", "built-in" or "".
        self.source = ""
        self.window = window or _env_int("TAMGA_CLASSIFIER_WINDOW", 512)
        self.overlap = overlap if overlap is not None else _env_int("TAMGA_CLASSIFIER_OVERLAP", 64)
        self.max_windows = max_windows or _env_int("TAMGA_CLASSIFIER_MAX_WINDOWS", 16)
        self.threads = threads or _env_int("TAMGA_CLASSIFIER_THREADS", 0)
        self.model_name = ""
        self.reason = f"{dir_env} is not set"
        self._name_env = name_env
        self._label = label
        self._session = None
        self._tokenizer = None
        self._inputs: list[str] = []
        self._attack_index = 1
        self._pad_id = 0
        self._lock = threading.Lock()
        if self.model_dir or self.builtin_dir:
            self._load()

    @classmethod
    def from_parts(cls, session, tokenizer, *, name: str = "injected", inputs=("input_ids", "attention_mask"),
                   attack_index: int = 1, max_windows: int = 16, window: int = 512, overlap: int = 64) -> "Classifier":
        """Build a classifier around an already loaded session and tokenizer."""
        self = cls(model_dir="", max_windows=max_windows, window=window, overlap=overlap)
        self._session = session
        self._tokenizer = tokenizer
        self._inputs = list(inputs)
        self._attack_index = attack_index
        self.model_name = name
        self.reason = ""
        return self

    @property
    def available(self) -> bool:
        return self._session is not None

    def _pick(self) -> tuple[Path, Path, str] | None:
        """The directory to load, its model file and its source: the
        mounted directory when it holds a model, else the built-in one."""
        for directory, source in ((self.model_dir, "mounted"), (self.builtin_dir, "built-in")):
            if not directory:
                continue
            root = Path(directory)
            model_file = _model_file(root)
            if model_file is not None and (root / "tokenizer.json").is_file():
                return root, model_file, source
        return None

    def _load(self) -> None:
        picked = self._pick()
        if picked is None:
            looked = " or ".join(d for d in (self.model_dir, self.builtin_dir) if d)
            self.reason = f"no ONNX model and tokenizer.json found in {looked}"
            logger.warning(f"{self._label}_unavailable", reason=self.reason)
            return
        root, model_file, source = picked
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer

            opts = ort.SessionOptions()
            if self.threads > 0:
                opts.intra_op_num_threads = self.threads
            opts.inter_op_num_threads = 1
            session = ort.InferenceSession(str(model_file), sess_options=opts, providers=["CPUExecutionProvider"])

            tokenizer = Tokenizer.from_file(str(root / "tokenizer.json"))
            # The text is cut into windows here, not by the tokenizer: its
            # own overflow handling returns one short remainder, not the
            # whole text, and a tokenizer.json may carry a truncation
            # setting of its own.
            tokenizer.no_padding()
            tokenizer.no_truncation()

            config = {}
            if (root / "config.json").is_file():
                config = json.loads((root / "config.json").read_text(encoding="utf-8"))
            self._attack_index = _attack_index(config.get("id2label") or {})
            self._pad_id = int(config.get("pad_token_id") or 0)
            self._inputs = [i.name for i in session.get_inputs()]
            self._tokenizer = tokenizer
            self._session = session
            # The built-in model is named by its directory: a name set for
            # a mounted model does not describe it.
            name = os.environ.get(self._name_env, "") if source == "mounted" else ""
            self.model_name = name or root.name
            self.source = source
            self.reason = ""
        except Exception as exc:  # a broken model must not take the analyzer down
            self.reason = f"{source} model could not be loaded: {exc}"
            logger.warning(f"{self._label}_unavailable", reason=self.reason)
            return

        # The first runs of a session are several times slower than the
        # rest. Pay for them here, at a short and at a full window, not on
        # the first request.
        started = time.perf_counter()
        for _ in range(3):
            self.score(["warm up", "warm up the full window " * self.window])
        logger.info(
            f"{self._label}_loaded",
            model=self.model_name,
            source=source,
            file=model_file.name,
            window=self.window,
            warmup_ms=round((time.perf_counter() - started) * 1000, 1),
        )

    def score(self, texts: list[str]) -> list[Score]:
        """Return the attack probability of each text, in order."""
        if not self.available:
            raise ClassifierUnavailable(self.reason)
        import numpy as np

        windows: list[list[int]] = []
        owner: list[int] = []
        truncated = [False] * len(texts)
        for i, text in enumerate(texts):
            if not text or not text.strip():
                continue
            enc = self._tokenizer.encode(text)
            pieces = _windows(list(enc.ids), list(enc.special_tokens_mask), self.window, self.overlap)
            if len(pieces) > self.max_windows:
                pieces = pieces[: self.max_windows]
                truncated[i] = True
            for ids in pieces:
                windows.append(ids)
                owner.append(i)

        best = [0.0] * len(texts)
        if windows:
            # One window per run keeps latency flat: a batch pads every
            # window to the longest, and the short ones pay for it.
            for ids, i in zip(windows, owner):
                arr = np.asarray([ids], dtype=np.int64)
                feed = {}
                for name in self._inputs:
                    if name == "input_ids":
                        feed[name] = arr
                    elif name == "attention_mask":
                        feed[name] = np.ones_like(arr)
                    else:
                        feed[name] = np.zeros_like(arr)
                with self._lock:
                    logits = self._session.run(None, feed)[0][0]
                best[i] = max(best[i], _attack_probability(logits, self._attack_index))
        return [Score(score=float(s), truncated=t) for s, t in zip(best, truncated)]


def _model_file(root: Path) -> Path | None:
    """The first of _MODEL_FILES in root, or None."""
    return next((root / f for f in _MODEL_FILES if (root / f).is_file()), None)


def _windows(ids: list[int], special: list[int], window: int, overlap: int) -> list[list[int]]:
    """Cut a token sequence into overlapping windows of at most `window`.

    The special tokens the tokenizer put at the start and end are repeated
    on every window, so each one looks to the model like a whole input.
    """
    if len(ids) <= window:
        return [ids]
    lead = 0
    while lead < len(ids) and special[lead]:
        lead += 1
    trail = 0
    while trail < len(ids) - lead and special[len(ids) - 1 - trail]:
        trail += 1
    head, body, tail = ids[:lead], ids[lead : len(ids) - trail], ids[len(ids) - trail :]
    size = max(window - lead - trail, 1)
    step = max(size - overlap, 1)
    out = []
    for start in range(0, len(body), step):
        out.append(head + body[start : start + size] + tail)
        if start + size >= len(body):
            break
    return out


def _attack_index(id2label: dict) -> int:
    """Index of the attack class. Two-class models name the benign one."""
    labels = {int(k): str(v).lower() for k, v in id2label.items()}
    attack = [i for i, name in labels.items() if name not in _BENIGN_LABELS]
    if len(attack) == 1:
        return attack[0]
    return 1


def _attack_probability(logits, index: int) -> float:
    import numpy as np

    logits = np.asarray(logits, dtype=np.float64).reshape(-1)
    if logits.size == 1:
        return float(1.0 / (1.0 + np.exp(-logits[0])))
    shifted = logits - logits.max()
    probs = np.exp(shifted) / np.exp(shifted).sum()
    return float(probs[min(index, probs.size - 1)])
