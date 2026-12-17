"""Which model the service loads: a mounted one, or the one the image carries.

onnxruntime and tokenizers are replaced by stand-ins that record the path
they were given, so these tests need no model file. classifier/model/fetch.py,
which fills the built-in directory at image build, is tested against files
on disk: no test reaches the network.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import onnxruntime
import pytest
import tokenizers

from app.classifier import BUILTIN_ENV, Classifier

HERE = Path(__file__).resolve().parent
MODEL = HERE.parent / "model"


class StandInSession:
    def __init__(self, path, sess_options=None, providers=None):
        self.path = path

    def get_inputs(self):
        return [SimpleNamespace(name="input_ids"), SimpleNamespace(name="attention_mask")]

    def run(self, _outputs, feed):
        return [np.array([[4.0, 0.0]])]


class StandInTokenizer:
    def __init__(self, path):
        self.path = path

    @classmethod
    def from_file(cls, path):
        return cls(path)

    def no_padding(self):
        pass

    def no_truncation(self):
        pass

    def encode(self, text):
        ids = [2] + [1] * len(text.split()) + [3]
        return SimpleNamespace(ids=ids, special_tokens_mask=[1] + [0] * (len(ids) - 2) + [1])


@pytest.fixture(autouse=True)
def stand_ins(monkeypatch):
    monkeypatch.setattr(onnxruntime, "InferenceSession", StandInSession)
    monkeypatch.setattr(tokenizers, "Tokenizer", StandInTokenizer)
    monkeypatch.delenv(BUILTIN_ENV, raising=False)
    monkeypatch.delenv("TAMGA_CLASSIFIER_MODEL_NAME", raising=False)


def model_dir(path: Path, name: str) -> Path:
    d = path / name
    (d / "onnx").mkdir(parents=True)
    (d / "onnx" / "model_quantized.onnx").write_bytes(b"stand-in")
    (d / "tokenizer.json").write_text("{}", encoding="utf-8")
    (d / "config.json").write_text(json.dumps({"id2label": {"0": "SAFE", "1": "INJECTION"}}), encoding="utf-8")
    return d


def loaded_from(clf: Classifier) -> Path:
    return Path(clf._session.path).parents[1]


def test_a_mounted_model_wins_over_the_built_in_one(tmp_path, monkeypatch):
    mounted = model_dir(tmp_path, "operator-model")
    builtin = model_dir(tmp_path, "prompt-injection-guard-small")
    monkeypatch.setenv("TAMGA_CLASSIFIER_MODEL_NAME", "operator-model-v3")
    clf = Classifier(model_dir=str(mounted), builtin_dir=str(builtin))
    assert clf.available and clf.source == "mounted"
    assert loaded_from(clf) == mounted
    assert clf.model_name == "operator-model-v3"


@pytest.mark.parametrize("mount", ["empty", "missing", "unset"])
def test_an_empty_or_missing_mount_falls_back_to_the_built_in_model(tmp_path, monkeypatch, mount):
    builtin = model_dir(tmp_path, "prompt-injection-guard-small")
    mounted = tmp_path / "mount"
    if mount == "empty":
        mounted.mkdir()
    # A name set for a mounted model does not name the built-in one.
    monkeypatch.setenv("TAMGA_CLASSIFIER_MODEL_NAME", "operator-model-v3")
    clf = Classifier(model_dir="" if mount == "unset" else str(mounted), builtin_dir=str(builtin))
    assert clf.available and clf.source == "built-in"
    assert loaded_from(clf) == builtin
    assert clf.model_name == "prompt-injection-guard-small"


def test_a_mounted_model_that_does_not_load_does_not_fall_back(tmp_path, monkeypatch):
    mounted = model_dir(tmp_path, "operator-model")
    builtin = model_dir(tmp_path, "prompt-injection-guard-small")

    def broken(path, sess_options=None, providers=None):
        if Path(path).parents[1] == mounted:
            raise RuntimeError("not a model")
        return StandInSession(path)

    monkeypatch.setattr(onnxruntime, "InferenceSession", broken)
    clf = Classifier(model_dir=str(mounted), builtin_dir=str(builtin))
    assert not clf.available
    assert "mounted model could not be loaded" in clf.reason


def test_the_built_in_directory_is_read_from_its_variable(tmp_path, monkeypatch):
    builtin = model_dir(tmp_path, "prompt-injection-guard-small")
    monkeypatch.setenv(BUILTIN_ENV, str(builtin))
    assert Classifier(model_dir="", builtin_env=BUILTIN_ENV).source == "built-in"
    # Only the instance that asks for it: the shadow model never falls back.
    assert not Classifier(model_dir="", dir_env="TAMGA_CLASSIFIER_SHADOW_MODEL_DIR").available


def test_no_model_anywhere_is_unavailable(tmp_path):
    (tmp_path / "empty").mkdir()
    (tmp_path / "builtin").mkdir()
    clf = Classifier(model_dir=str(tmp_path / "empty"), builtin_dir=str(tmp_path / "builtin"))
    assert not clf.available
    assert "no ONNX model" in clf.reason


# fetch.py


def _fetch_module():
    spec = importlib.util.spec_from_file_location("tamga_model_fetch", MODEL / "fetch.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


fetch = _fetch_module()


def published(tmp_path: Path, files: dict[str, bytes], revision: str = "r1") -> str:
    """A directory laid out like the model repository, BASE/REVISION/PATH;
    returns BASE as a file:// URL."""
    base = tmp_path / "hub"
    (base / revision).mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        target = base / revision / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return base.as_uri()


def files_list(tmp_path: Path, lines: list[str]) -> Path:
    p = tmp_path / "files.txt"
    p.write_text("# comment\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return p


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_fetch_writes_every_file_whose_hash_matches(tmp_path):
    files = {"config.json": b"{}", "onnx/model_quantized.onnx": b"weights"}
    url = published(tmp_path, files)
    listing = files_list(tmp_path, [f"{p} r1 {sha(d)}" for p, d in files.items()])
    dest = tmp_path / "out"
    assert fetch.main([str(listing), str(dest), url]) == 0
    for path, data in files.items():
        assert (dest / path).read_bytes() == data
    assert not list(dest.rglob("*.part"))


def test_fetch_fails_on_a_wrong_hash_and_leaves_nothing(tmp_path):
    url = published(tmp_path, {"onnx/model_quantized.onnx": b"other weights"})
    listing = files_list(tmp_path, [f"onnx/model_quantized.onnx r1 {sha(b'weights')}"])
    dest = tmp_path / "out"
    assert fetch.main([str(listing), str(dest), url]) == 1
    assert not [p for p in dest.rglob("*") if p.is_file()]


def test_fetch_fails_on_a_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch.time, "sleep", lambda _s: None)
    url = published(tmp_path, {})
    listing = files_list(tmp_path, [f"LICENSE r1 {sha(b'x')}"])
    assert fetch.main([str(listing), str(tmp_path / "out"), url]) == 1


@pytest.mark.parametrize("line", ["config.json r1", "../escape r1 " + "0" * 64, "/abs r1 " + "0" * 64, "config.json r1 abc"])
def test_fetch_refuses_a_malformed_line(tmp_path, line):
    with pytest.raises(fetch.FetchError):
        fetch.read_files(files_list(tmp_path, [line]))


def test_the_shipped_list_pins_every_file_the_image_needs():
    rows = fetch.read_files(MODEL / "files.txt")
    assert {p for p, _, _ in rows} == {"config.json", "tokenizer.json", "onnx/model_quantized.onnx", "LICENSE", "NOTICE"}
    # The model files come from one revision, each pinned by its full id.
    assert len({rev for p, rev, _ in rows if p not in ("LICENSE", "NOTICE")}) == 1
    assert all(len(rev) == 40 for _, rev, _ in rows)
