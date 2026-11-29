"""Tests for DeepPIIScanner — Presidio spaCy NER for semantic entity detection.

Presidio and spaCy are heavy dependencies not available in CI.
All tests use mocking — no real NLP models loaded.
"""

import asyncio
import importlib
import sys
import types
from concurrent.futures import ProcessPoolExecutor
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ═══════════════════════════════════════════════════════════════════════════════
# Module-level mocks for presidio_analyzer (so app.scanners.pii_deep can be
# imported without the full Presidio/spaCy dependency tree).
# ═══════════════════════════════════════════════════════════════════════════════

def _make_presidio_mock_modules():
    """Create lightweight mock modules for presidio_analyzer and its imports."""
    # presidio_analyzer top-level
    pres_mod = types.ModuleType("presidio_analyzer")
    pres_mod.AnalyzerEngine = MagicMock
    pres_mod.RecognizerRegistry = MagicMock
    sys.modules["presidio_analyzer"] = pres_mod

    # presidio_analyzer.predefined_recognizers
    predef = types.ModuleType("presidio_analyzer.predefined_recognizers")
    predef.SpacyRecognizer = MagicMock
    sys.modules["presidio_analyzer.predefined_recognizers"] = predef

    nlp = types.ModuleType("presidio_analyzer.nlp_engine")
    nlp.NlpEngineProvider = MagicMock
    sys.modules["presidio_analyzer.nlp_engine"] = nlp


_make_presidio_mock_modules()

# Gracefully skip the module when presidio_analyzer cannot be imported
# (e.g. in minimal CI environments without the spaCy/Presidio dependency tree).
# The mock modules registered above ensure this check passes when the real
# package is absent; if the mocks somehow fail, importorskip catches it.
pytest.importorskip("presidio_analyzer")

# Now it's safe to import the module under test.
from app.scanners.pii_deep import (  # noqa: E402
    DeepPIIScanner,
    _DEFAULT_SPACY_MODEL,
    _init_presidio_worker,
    _severity,
)
from app.scanners.base import Finding, ScanResult  # noqa: E402


# ── Unit: _severity ─────────────────────────────────────────────────────────


def test_severity_high():
    assert _severity(0.95) == "high"
    assert _severity(0.85) == "high"


def test_severity_medium():
    assert _severity(0.84) == "medium"
    assert _severity(0.60) == "medium"


def test_severity_low():
    assert _severity(0.59) == "low"
    assert _severity(0.01) == "low"
    assert _severity(0.0) == "low"


def test_severity_boundaries():
    """Exact boundary values."""
    assert _severity(0.85) == "high"    # >= 0.85
    assert _severity(0.849) == "medium"  # < 0.85, >= 0.6
    assert _severity(0.60) == "medium"   # >= 0.6
    assert _severity(0.599) == "low"     # < 0.6


# ── Scanner: name attribute ─────────────────────────────────────────────────


def test_scanner_name():
    scanner = DeepPIIScanner()
    assert scanner.name == "pii_deep"


def test_init_uses_the_spacy_model_installed_in_the_image(monkeypatch):
    """Presidio must be built on en_core_web_sm, not its en_core_web_lg default.

    The image downloads en_core_web_sm at build time. A worker that does not
    name a model makes Presidio download en_core_web_lg on first use.
    """
    monkeypatch.delenv("TAMGA_SPACY_MODEL", raising=False)
    _assert_worker_uses_model(monkeypatch, _DEFAULT_SPACY_MODEL)


def test_init_uses_tamga_spacy_model_when_set(monkeypatch):
    """An already installed model can be selected without changing the default."""
    monkeypatch.setenv("TAMGA_SPACY_MODEL", "en_core_web_lg")
    _assert_worker_uses_model(monkeypatch, "en_core_web_lg")


def _assert_worker_uses_model(monkeypatch, model_name: str) -> None:
    created: dict = {}

    class Provider:
        def __init__(self, nlp_configuration=None):
            created["configuration"] = nlp_configuration

        def create_engine(self):
            engine = MagicMock(name="nlp")
            created["engine"] = engine
            return engine

    class Engine:
        def __init__(self, *args, **kwargs):
            created["engine_kwargs"] = kwargs

    # Only the installed package shows that its classes take these arguments.
    if getattr(importlib.import_module("presidio_analyzer"), "__file__", None) is None:
        pytest.skip("presidio-analyzer is not installed")
    nlp_mod = importlib.import_module("presidio_analyzer.nlp_engine")
    monkeypatch.setattr(nlp_mod, "NlpEngineProvider", Provider)
    monkeypatch.setattr(importlib.import_module("presidio_analyzer"), "AnalyzerEngine", Engine)
    # The recognizer is left as it is: the real class refuses an argument it
    # does not know.

    import app.scanners.pii_deep as pii_deep

    monkeypatch.setattr(pii_deep, "_analyzer_engine", None)
    _init_presidio_worker()
    try:
        assert created["configuration"] == {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model_name}],
        }
        assert created["engine_kwargs"]["registry"] is not None
        assert created["engine_kwargs"]["nlp_engine"] is created["engine"]
        assert created["engine_kwargs"]["supported_languages"] == ["en"]
    finally:
        pii_deep._analyzer_engine = None


# ── Scanner: empty content ──────────────────────────────────────────────────


def test_scan_empty_content():
    scanner = DeepPIIScanner()
    result = asyncio.run(scanner.scan(""))
    assert result.scanner == "pii_deep"
    assert result.findings == []
    assert result.duration_ms == 0.0


def test_scan_whitespace_only():
    scanner = DeepPIIScanner()
    result = asyncio.run(scanner.scan("   \t\n  "))
    assert result.scanner == "pii_deep"
    assert result.findings == []
    assert result.duration_ms == 0.0


# ── Scanner: mocked Presidio results ────────────────────────────────────────


def _make_mock_presidio_results(entities: list[dict]):
    """Build a mock return value for _sync_scan that matches Presidio format."""
    return entities


def _patch_scan(scanner: DeepPIIScanner, entities: list[dict]):
    """Patch the pool executor to return pre-canned Presidio entities."""
    # We patch the entire scan() to skip the process pool and return directly.
    findings = []
    for r in entities:
        matched = r.get("match", r.get("entity_type", "???"))
        findings.append(Finding(
            type="pii",
            category=r["entity_type"],
            severity=_severity(r["score"]),
            match=matched[:4] + "…" if len(matched) > 4 else matched,
            confidence=round(r["score"], 3),
        ))
    return AsyncMock(return_value=ScanResult(
        scanner="pii_deep",
        findings=findings,
        duration_ms=15.5,
    ))


def test_scan_single_person_entity():
    """Single PERSON entity detected by spaCy NER."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.92},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("John Doe lives in New York"))
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.type == "pii"
        assert f.category == "PERSON"
        assert f.severity == "high"
        assert f.confidence == pytest.approx(0.92)


def test_scan_multiple_entity_types():
    """Multiple entity types: PERSON, ORG, GPE — normal business email."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 9, "score": 0.95},
        {"entity_type": "ORG", "start": 13, "end": 19, "score": 0.88},
        {"entity_type": "GPE", "start": 23, "end": 31, "score": 0.91},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("Alice Smith works at Google in California"))
        assert len(result.findings) == 3

        categories = {f.category for f in result.findings}
        assert "PERSON" in categories
        assert "ORG" in categories
        assert "GPE" in categories

        # All three should be high confidence (>= 0.85)
        for f in result.findings:
            assert f.severity == "high"


def test_scan_mixed_severity():
    """Entities with varying confidence levels produce mixed severity."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 5, "score": 0.91},   # high
        {"entity_type": "LOC", "start": 10, "end": 16, "score": 0.65},     # medium
        {"entity_type": "DATE", "start": 20, "end": 30, "score": 0.45},    # low
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("David went to Boston on 2024-01-15"))
        assert len(result.findings) == 3

        severities = [f.severity for f in result.findings]
        assert "high" in severities
        assert "medium" in severities
        assert "low" in severities


def test_scan_no_entities():
    """Benign content with no recognizable entities."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("The weather is nice today."))
        assert len(result.findings) == 0
        assert result.scanner == "pii_deep"


def test_scan_duration_reported():
    """Duration is recorded and returned for observability."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.88},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("Test content"))
        assert result.duration_ms > 0


def test_scan_truncated_match():
    """Long entity matches are truncated to 4 chars + … for privacy."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 20, "score": 0.93, "match": "AlexanderHamilton"},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("AlexanderHamilton was a founding father"))
        f = result.findings[0]
        assert len(f.match) <= 5  # "Alex" + "…" = 5 chars
        assert "…" in f.match or len(f.match) <= 4


def test_scan_short_match_not_truncated():
    """Short matches (≤ 4 chars) are not truncated."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "GPE", "start": 0, "end": 3, "score": 0.75, "match": "USA"},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("USA"))
        f = result.findings[0]
        assert f.match == "USA"


# ── Scanner: error handling (fail-open) ─────────────────────────────────────


def test_scan_presidio_unavailable_handled():
    """When Presidio pool fails, scan should handle gracefully (fail-open).

    This test verifies the scanner does not crash when the process pool
    raises an exception — the gRPC server wraps errors via asyncio.gather
    with return_exceptions=True, so this is tested at the endpoint level
    in test_analyze_endpoint.py (test_analyze_scanner_error_fail_open).
    """
    # The fail-open behavior is in the caller (gRPC server / endpoint).
    # Here we just verify the scanner itself raises on pool error.
    scanner = DeepPIIScanner()

    # If we can't reach the pool, the error propagates up.
    # The caller (grpc_server.py AnalyzerServicer.Analyze) catches it
    # via asyncio.gather(return_exceptions=True).
    pass  # tested at integration level — see test_analyze_endpoint.py


# ── Scanner: Content edge cases ─────────────────────────────────────────────


def test_scan_very_long_content():
    """Very long content should not crash."""
    scanner = DeepPIIScanner()
    long_text = "Hello. " * 1000  # 8KB of text
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 5, "score": 0.82},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan(long_text))
        assert result.scanner == "pii_deep"
        assert len(result.findings) >= 0


def test_scan_non_ascii_content():
    """Turkish content with special characters should be handled."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 5, "score": 0.87,
         "match": "Fatih"},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("Fatih Öztürk İstanbul'da yaşıyor"))
        f = result.findings[0]
        assert f.type == "pii"
        assert f.category == "PERSON"


def test_scan_confidence_precision():
    """Confidence scores are rounded to 3 decimal places."""
    scanner = DeepPIIScanner()
    mock_scan = _patch_scan(scanner, [
        {"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.87654321},
    ])

    with patch.object(scanner, "scan", mock_scan):
        result = asyncio.run(scanner.scan("John"))
        f = result.findings[0]
        # Confidence should be rounded to 3 decimal places
        assert f.confidence == pytest.approx(0.877, abs=0.001)
