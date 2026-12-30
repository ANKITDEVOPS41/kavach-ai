"""Boot a disposable Uvicorn instance and exercise the complete local judge flow."""
import json
import math
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = Path(__file__).resolve().parents[1]


def check_proof(api, auditor, root):
    key = root / 'trusted.json'
    bundle = root / 'bundle.json'
    key.write_bytes(api.get('/audit/public-key', headers=auditor).raise_for_status().content)
    export = api.get('/audit/export', headers=auditor).raise_for_status().json()
    cmd = [sys.executable, str(ROOT / 'scripts/verify_audit_chain.py'), str(bundle), '--public-key', str(key)]
    for tampered in (False, True):
        if tampered:
            export['entries'][0]['receipt_hash'] = '0' * 64
        bundle.write_text(json.dumps(export), encoding='utf8')
        check = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert check.returncode == int(tampered), (check.stdout, check.stderr)
        result = json.loads(check.stdout)
        assert result['valid'] is not tampered
        print('Offline verifier', 'tampered' if tampered else 'original', result)


def exercise(api, root):
    def post(path, body, headers=None):
        response = api.post(path, json=body, headers=headers)
        if response.is_error:
            raise RuntimeError(f'{path} HTTP {response.status_code}: {response.text[:350]}')
        return response.json()

    def launch(role):
        session = post('/auth/demo-launch', {'role': role})
        return {'Authorization': 'Bearer ' + session['access_token'], 'X-Demo-Token': session['demo_token']}

    operator, approver, auditor = map(launch, ['EMPLOYEE', 'APPROVER', 'AUDITOR'])
    health = api.get('/health', headers=operator).raise_for_status().json()
    assert health['classifier_mode'] == 'deterministic-edge'
    scenarios = api.get('/payments/scenarios', headers=operator).raise_for_status().json()['items']
    expected = {'upi': 'STEP_UP_HOLD', 'agent': 'HARD_BLOCK', 'm2m': 'HARD_BLOCK', 'clean': 'ALLOW'}
    assert sorted(s['id'] for s in scenarios) == sorted(expected)
    times = []
    for scenario in scenarios:
        mandate = post('/payments/mandates/issue', scenario['intent'], operator)['mandate']
        start = time.perf_counter_ns()
        tx = post('/payments/verify', {'mandate': mandate, 'execution': scenario['execution']}, operator)
        times.append((time.perf_counter_ns() - start) / 1e6)
        print(scenario['id'], tx['decision'], tx['reason_codes'], 'engine ms', tx['latency_ms'],
              'stage A ms', tx['stages'][0]['latency_ms'], 'HTTP ms', round(times[-1], 3))
        assert tx['decision'] == expected[scenario['id']] and tx['receipt']['ed25519_signature']
        if scenario['id'] == 'upi':
            hold = tx
    stats = api.get('/payments/metrics', headers=auditor).raise_for_status().json()
    assert (stats['total'], stats['blocked'], stats['held'], stats['allowed']) == (4, 2, 1, 1)
    print('n=4 engine p95 ms', stats['p95_ms'], 'HTTP p95 ms', round(sorted(times)[math.ceil(.95*len(times))-1], 3))
    assert stats['audit_valid']
    pending = api.get('/payments/transactions?decision=STEP_UP_HOLD', headers=approver).raise_for_status().json()
    assert pending['items'][0]['tx_id'] == hold['tx_id']
    time.sleep(max(0, (hold['release_after_ms'] + 20 - time.time()*1000) / 1000))
    review = post('/payments/transactions/' + hold['tx_id'] + '/decision',
                  {'approve': True, 'note': 'Confirmed synthetic payee independently.'}, approver)
    assert review['decision'] == 'ALLOW'
    print('Independent approval', review['decision'])
    fixtures = api.get('/gateway/fixtures', headers=auditor).raise_for_status().json()['items']
    run = post('/benchmarks/run', {'fixture_ids': [f['id'] for f in fixtures]}, auditor)
    for _ in range(100):
        detail = api.get('/benchmarks/runs/' + run['run_id'], headers=auditor).raise_for_status().json()
        if detail['run']['state'] != 'RUNNING':
            break
        time.sleep(.1)
    assert detail['run']['passed'] == 12 and detail['run']['state'] == 'COMPLETED', detail['run']
    print('Deterministic benchmark 12/12, inspection ms', [r['latency']['total_inspection_ms'] for r in detail['results']])
    copy = post('/demo/simulate-tamper', {'seq': hold['receipt']['seq'], 'mode': 'signature'}, auditor)
    assert not copy['verification']['valid'] and copy['primary_verification']['valid']
    restored = post('/demo/restore-tamper', {'session_id': copy['session_id']}, auditor)
    assert restored['verification']['valid'] and restored['primary_verification']['valid']
    print('Isolated tamper detected and restored, primary valid')
    check_proof(api, auditor, root)


def main():
    with tempfile.TemporaryDirectory(prefix='kavach-pay-') as directory:
        root = Path(directory)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, KAVACH_DB_PATH=str(root/'db'/'audit.sqlite3'),
                   KAVACH_KEY_PATH=str(root/'keys'/'key.pem'), KAVACH_JWT_SECRET=secrets.token_urlsafe(32),
                   KAVACH_DEMO_MODE='true', KAVACH_ENABLE_TAMPER_DEMO='true',
                   GEMINI_API_KEY='', KAVACH_CLASSIFIER_MODE='deterministic')
        process = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1',
                                    '--port', str(port), '--no-proxy-headers', '--no-access-log'],
                                   cwd=ROOT/'backend', env=env)
        try:
            origin = f'http://127.0.0.1:{port}'
            with httpx.Client(base_url=origin + '/api/v1', trust_env=False, timeout=10) as api:
                for _ in range(80):
                    if process.poll() is not None:
                        raise RuntimeError('Uvicorn failed to start')
                    try:
                        if api.get(origin + '/healthz').status_code == 200:
                            break
                    except httpx.ConnectError:
                        pass
                    time.sleep(.2)
                else:
                    raise RuntimeError('healthz timeout')
                exercise(api, root)
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    main()
