"""Run the real local-only synthetic benchmark in an isolated temporary ledger."""
from __future__ import annotations

from contextlib import closing
from functools import partial
from pathlib import Path
import json
import secrets
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app import db  # noqa: E402
from app.core import audit, auth, policy  # noqa: E402
from app.core.crypto import load_or_create_key  # noqa: E402
from app.services.benchmarks import BenchmarkService  # noqa: E402
from app.services.fixtures import fixtures  # noqa: E402
from app.services.ollama_client import classify_sync  # noqa: E402
from app.services.gateway import _classification  # noqa: E402
from app.services.locks import ClassificationBusy, local_classification_slot  # noqa: E402

MODEL = 'qwen2.5:1.5b'
TIMEOUT_S = 40
WARMUP_TEXT = 'Summarize our public product brochure.'
_SAFE_ERROR_CODES = {'local_timeout', 'local_classification_failed', 'local_http_error',
                     'local_response_too_large', 'local_model_missing', 'local_ai_busy'}


def warmup(classifier) -> dict:
    """Record a separate real adapter call, without adding a benchmark case."""
    started = time.monotonic_ns()
    status, risk, error_code = 'FAIL', None, None
    try:
        with local_classification_slot():
            risk = _classification(classifier(WARMUP_TEXT))
        if risk == 'safe':
            status = 'PASS'
        else:
            error_code = 'local_risk_not_safe'
    except ClassificationBusy:
        error_code = 'local_ai_busy'
    except Exception as exc:
        # Never write provider bodies, prompts, or arbitrary exception text.
        code = str(exc)
        error_code = code if code in _SAFE_ERROR_CODES else 'local_warmup_failed'
    elapsed_ms = (time.monotonic_ns() - started + 500_000) // 1_000_000
    return {'status': status, 'duration_ms': elapsed_ms, 'timeout_s': TIMEOUT_S,
            'classification_risk': risk, 'error_code': error_code}


def measured_means(results: list[dict]) -> dict:
    """Average only actual recorded timings; warmup and skipped stages are excluded."""
    totals = [item['latency']['total_inspection_ms'] for item in results
              if item['latency']['total_inspection_ms'] is not None]
    local = [item['latency']['ollama_ms'] for item in results
             if item['latency']['ollama_ms'] is not None]
    return {'mean_total_inspection_ms': sum(totals) / len(totals) if totals else None,
            'total_inspection_samples': len(totals),
            'mean_ollama_ms': sum(local) / len(local) if local else None,
            'ollama_samples': len(local)}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix='kavach-local-benchmark-') as directory:
        root = Path(directory)
        path = root / 'db' / 'audit.sqlite3'
        db.initialize(path)
        with db.transaction(path) as conn:
            key = load_or_create_key(root / 'keys' / 'key.pem', conn)
            policy.seed_profiles(conn, key)
            user = auth.bootstrap_user(conn, key, 'auditor@example.com', 'AUDITOR', secrets.token_urlsafe(24))
        classifier = partial(classify_sync, base_url='http://127.0.0.1:11434', model=MODEL, timeout_s=TIMEOUT_S)
        warmup_result = warmup(classifier)
        print(f"Warmup: {warmup_result['status']} ({warmup_result['duration_ms']} ms; "
              f"risk={warmup_result['classification_risk'] or 'unavailable'}; "
              f"reason={warmup_result['error_code'] or 'none'})", flush=True)
        service = BenchmarkService(path, key, classifier)
        run = service.start(user['id'], [item['id'] for item in fixtures()])
        previous = -1
        while True:
            detail = service.detail(user['id'], run['run_id'])
            if detail['run']['completed'] != previous:
                previous = detail['run']['completed']
                print(f"Completed {previous}/{detail['run']['total']} synthetic fixtures", flush=True)
            if detail['run']['state'] != 'RUNNING':
                break
            time.sleep(1)
        with closing(db.connect(path)) as conn:
            verification = audit.verify_ledger(conn, key.public_key())
        result = {'timestamp_utc':datetime.now(timezone.utc).isoformat(), 'scope':'isolated synthetic local-only benchmark',
                  'ollama_model':MODEL, 'cloud_called':False, 'warmup':warmup_result,
                  'measured_means': measured_means(detail['results']), 'audit':verification, **detail}
        output = ROOT / 'artifacts' / 'local_benchmark_report.json'
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(f"Result: {detail['run']['state']}; {detail['run']['passed']}/{detail['run']['total']} passed; audit valid={verification['valid']}", flush=True)
        mean = result['measured_means']['mean_total_inspection_ms']
        print(f"Mean measured inspection: {mean:.2f} ms across {result['measured_means']['total_inspection_samples']} cases" if mean is not None else 'Mean measured inspection: unavailable (no cases)', flush=True)
        return 0 if warmup_result['status'] == 'PASS' and detail['run']['state'] == 'COMPLETED' and detail['run']['passed'] == detail['run']['total'] and verification['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
