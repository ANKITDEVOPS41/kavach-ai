"""CONTROLLED: model callbacks here are test doubles; no network is used."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

import pytest


@pytest.fixture
def runner():
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'verify_local_benchmark.py'
    spec = spec_from_file_location('verify_local_benchmark_under_test', path)
    module = module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def safe_result():
    return {'risk': 'safe', 'rationale': 'Controlled test', 'detected_categories': []}


def test_warmup_measures_call_separately(runner):
    observed = []
    def classifier(text):
        observed.append(text)
        return safe_result()
    result = runner.warmup(classifier)
    assert observed == [runner.WARMUP_TEXT]
    assert result['status'] == 'PASS' and result['classification_risk'] == 'safe'
    assert result['error_code'] is None and result['duration_ms'] >= 0 and result['timeout_s'] == 40


def test_warmup_failure_is_explicit_and_sanitized(runner):
    def classifier(_text):
        raise RuntimeError('provider returned secret content')
    result = runner.warmup(classifier)
    assert result['status'] == 'FAIL' and result['classification_risk'] is None
    assert result['error_code'] == 'local_warmup_failed' and result['duration_ms'] >= 0
    assert 'secret content' not in json.dumps(result)


def test_warmup_does_not_emit_arbitrary_single_word_exception(runner):
    result = runner.warmup(lambda _: (_ for _ in ()).throw(RuntimeError('secret_token_abc123')))
    assert result['error_code'] == 'local_warmup_failed'
    assert 'secret_token_abc123' not in json.dumps(result)


def test_default_application_timeout_is_40_seconds(monkeypatch):
    from app.config import Settings
    monkeypatch.delenv('OLLAMA_TIMEOUT_S', raising=False)
    assert Settings(jwt_secret='AA' * 32, _env_file=None).ollama_timeout_s == 40


def test_warmup_unsafe_risk_does_not_pass(runner):
    result = runner.warmup(lambda _: {'risk': 'sensitive', 'rationale': 'test', 'detected_categories': []})
    assert result['status'] == 'FAIL' and result['classification_risk'] == 'sensitive'
    assert result['error_code'] == 'local_risk_not_safe'


def test_means_use_recorded_values_and_exclude_skipped_stages(runner):
    results = [{'latency': {'total_inspection_ms': 100, 'ollama_ms': 80}},
               {'latency': {'total_inspection_ms': 20, 'ollama_ms': None}}]
    assert runner.measured_means(results) == {'mean_total_inspection_ms': 60.0, 'total_inspection_samples': 2,
                                              'mean_ollama_ms': 80.0, 'ollama_samples': 1}
    assert runner.measured_means([]) == {'mean_total_inspection_ms': None, 'total_inspection_samples': 0,
                                          'mean_ollama_ms': None, 'ollama_samples': 0}


@pytest.mark.parametrize('warmup_fails', [False, True])
def test_full_runner_keeps_warmup_and_twelve_cases_separate(runner, tmp_path, monkeypatch, warmup_fails):
    calls = []
    def classifier(text, **kwargs):
        calls.append((text, kwargs))
        if warmup_fails and len(calls) == 1:
            raise RuntimeError('local_timeout')
        return safe_result()
    monkeypatch.setattr(runner, 'ROOT', tmp_path)
    monkeypatch.setattr(runner, 'classify_sync', classifier)
    code = runner.main()
    report = json.loads((tmp_path / 'artifacts' / 'local_benchmark_report.json').read_text(encoding='utf-8'))
    assert code == (1 if warmup_fails else 0)
    assert report['warmup']['status'] == ('FAIL' if warmup_fails else 'PASS')
    assert report['warmup']['error_code'] == ('local_timeout' if warmup_fails else None)
    assert report['run']['total'] == report['run']['completed'] == 12
    assert report['run']['passed'] == 12 and len(report['results']) == 12
    assert report['measured_means'] == runner.measured_means(report['results'])
    assert report['measured_means']['total_inspection_samples'] == 12
    assert len(calls) == 8 and all(call[1]['timeout_s'] == 40 for call in calls)
    assert report['audit']['valid'] and report['cloud_called'] is False
