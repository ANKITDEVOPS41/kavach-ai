"""Reproducible workload. Uses only disposable local SQLite ledgers, never deployment credentials."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import secrets
import sqlite3
import sys
import tempfile
from threading import Barrier
import time
from uuid import UUID

from fastapi.testclient import TestClient

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'backend'))
from app import db, enterprise, observability, payments
from app.config import Settings
from app.core import audit, crypto, payment_firewall as fw
from app.core.canonical import canonical_hash
from app.main import create_app

COUNT = 10_000
NOW = 1800000000000


@contextmanager
def sandbox(*, http=False):
    with tempfile.TemporaryDirectory() as root:
        config = Settings(_env_file=None, jwt_secret=secrets.token_urlsafe(32), database_url='',
                          kavach_db_path=Path(root)/'db'/'test.sqlite', kavach_key_path=Path(root)/'keys'/'key.pem')
        with TestClient(create_app(config)) as api:
            with db.transaction(config.database) as conn:
                if conn.execute('PRAGMA journal_mode').fetchone()[0] != 'wal':
                    raise RuntimeError('expected SQLite WAL')
                enterprise.create_tenant(conn, 'bench', environment='test')
                token = enterprise.create_key(conn, 'bench', {'mandates:issue', 'payments:verify'})
                user = enterprise.authenticate(conn, token, 'payments:verify')
                ledger = payments._ledger_id(conn)
            api.headers.update({'X-API-Key': token})
            if http:
                yield api, user, ledger
        # Stop the periodic hold sweeper before measuring isolated engine calls.
        if not http:
            yield api.app.state, user, ledger
        with closing(db.connect(config.database)) as conn:
            if not audit.verify_ledger(conn, api.app.state.key.public_key())['valid']:
                raise RuntimeError('post-run audit verification failed')


def workloads(key, user, ledger):
    cases = fw.scenarios()
    cases[-1]['intent'].update(protocol='OPENAI_ACP', actor_type='ai_agent')
    for i in range(COUNT):
        case = cases[i % len(cases)]
        intent = fw.Intent(**dict(case['intent'], actor_id=f'bench:{i}'))
        mandate = fw.issue_mandate(intent, user['issuer_id'], ledger, key, NOW, issued_by=user['id'])
        yield fw.Verification(mandate=mandate, execution=case['execution'])


def load():
    with sandbox() as (state, user, ledger), closing(db.connect(state.database)) as conn:
        key = state.key
        bodies = list(workloads(key, user, ledger))
        times, counts = [], defaultdict(Counter)

        def record(proof):
            return payments._record(conn, key, proof, user)

        def claim(nonce):
            return conn.execute('INSERT INTO nonces(tenant_id,nonce,tx_id) VALUES (?,?,?) '
                                'ON CONFLICT(tenant_id,nonce) DO NOTHING', ('bench', nonce, tx_id)).rowcount == 1

        begin = time.perf_counter_ns()
        for i, body in enumerate(bodies, 1):
            start = time.perf_counter_ns()
            tx_id = str(UUID(int=i, version=4))
            conn.execute('BEGIN IMMEDIATE')
            result = fw.verify_payment_intent(body, key, user['issuer_id'], ledger, [], NOW, 60_000,
                                              record, claim_nonce=claim, tx_id=tx_id, verified_by=user['id'])
            result['integrity_ms'] = None
            payments._save(conn, result)
            conn.commit()
            times.append(time.perf_counter_ns() - start)
            counts[body.mandate.protocol][result['decision']] += 1
            if 'risk_timeout' in result['reason_codes']:
                raise RuntimeError('scoring timeout')
        elapsed = (time.perf_counter_ns() - begin) / 1e9
        if (conn.execute('SELECT COUNT(*) FROM nonces').fetchone()[0] != COUNT
                or conn.execute('SELECT COUNT(*) FROM payment_events').fetchone()[0] != COUNT):
            raise RuntimeError('incomplete writes')
        times.sort()
        latency = {p: round(times[math.ceil(COUNT*q)-1]/1e6, 4)
                   for p, q in [('p50', .5), ('p95', .95), ('p99', .99), ('max', 1)]}
        return dict(requests=COUNT, elapsed_seconds=elapsed, latency_ms=latency,
                    requests_per_second=round(COUNT/elapsed, 2), decisions=counts)


def chaos():
    rows = {}
    with sandbox(http=True) as (api, user, ledger):
        key = api.app.state.key
        clean = fw.scenarios()[-1]

        def make(actor, amount=350, age=0):
            intent = fw.Intent(**dict(clean['intent'], actor_id=actor, max_amount=amount))
            mandate = fw.issue_mandate(intent, user['issuer_id'], ledger, key, payments._now()-age,
                                        issued_by=user['id'])
            return dict(mandate=mandate, execution=dict(clean['execution'], amount=amount))

        def send(body):
            return api.post('/api/v1/payments/verify', json=body).raise_for_status().json()

        def check(name, bodies, reason, allowed=0, concurrent=False):
            if concurrent:
                gate = Barrier(len(bodies), timeout=60)

                def attack(body):
                    gate.wait()
                    return send(body)
                with ThreadPoolExecutor(max_workers=len(bodies)) as pool:
                    results = list(pool.map(attack, bodies))
            else:
                results = list(map(send, bodies))
            accepted = sum(r['effective_action'] == 'ALLOW' for r in results)
            denied = sum(r['effective_action'] == 'HARD_BLOCK' and reason in r['reason_codes'] for r in results)
            if accepted < allowed or denied + accepted != len(results):
                raise RuntimeError(f'{name}: unexpected decision or missing {reason}')
            rows[name] = dict(submissions=len(results), permitted=allowed, attacks=len(results)-allowed,
                              bypasses=accepted-allowed, blocked=denied, reason=reason)

        same = make('bench:race')
        check('Fresh nonce race', [same]*100, 'nonce_replay', allowed=1, concurrent=True)
        check('Spent nonce replays', [same]*100, 'nonce_replay', concurrent=True)
        check('INR velocity burst', [make('bench:burst', 100000) for _ in range(16)],
              'velocity_circuit_breaker', allowed=2, concurrent=True)
        check('Expired TTL', [make(f'expired:{i}', age=300001+i*1000) for i in range(16)], 'mandate_expired')
        tampered, changed, swapped = [], [], []
        for i in range(16):
            item = make(f'tamper:{i}')
            item['mandate']['max_amount'] += i+1
            tampered.append(item)
            item = make(f'hash:{i}')
            mandate = item['mandate']
            mandate.pop('signature')
            mandate['payee_hash'] = canonical_hash(f'wrong:{i}')
            mandate['signature'] = crypto.sign_hash(key, fw.DOMAIN, canonical_hash(mandate))
            changed.append(item)
            item = make(f'swap:{i}')
            item['execution']['payee_id'] = f'other:{i}'
            swapped.append(item)
        check('Altered ceiling', tampered, 'mandate_signature_invalid')
        check('Signed incorrect payee hash', changed, 'payee_hash_mismatch')
        check('Execution payee swap', swapped, 'payee_hash_mismatch')
    return rows


def report(data):
    env, run = data['environment'], data['engine']
    ms = run['latency_ms']
    lines = [
        '# Enterprise benchmark', '',
        f"{env['utc']} · {env['os']} · {env['cpu']} · {env['logical_cpus']} logical CPUs · "
        f"Python {env['python']} · {env['database']}", '',
        '| Requests | p50 ms | p95 ms | p99 ms | Max ms | req/s |',
        '|---:|---:|---:|---:|---:|---:|',
        f"| {run['requests']} | {ms['p50']} | {ms['p95']} | {ms['p99']} | {ms['max']} | {run['requests_per_second']} |",
        '', 'Sequential engine calls, nearest-rank percentiles. Each timed request includes the writer lock, '
        'signature verification, nonce insert, live risk scorer, signed receipt, event persistence and FULL commit. '
        'One reused connection, unique actors, empty prior actor history, fixed clock and round-robin fixtures. '
        'Keys, IDs and nonces are fresh. Excludes mandate preparation, HTTP/auth, history loading and whole-chain '
        'verification (performed after each suite). These figures do not measure production API capacity.', '',
        '| Rail | ALLOW | STEP_UP_HOLD | HARD_BLOCK |', '|---|---:|---:|---:|']
    for rail, counts in run['decisions'].items():
        lines.append(f"| {rail} | {counts.get('ALLOW', 0)} | {counts.get('STEP_UP_HOLD', 0)} | {counts.get('HARD_BLOCK', 0)} |")
    lines.extend(['', '## Adversarial checks', '',
                  'Separate ENFORCE ledger via FastAPI TestClient. A barrier releases each concurrent group. '
                  'One initial spend and two INR 100,000 payments fit policy. Only excess submissions count as attacks. '
                  'Unexpected denials, errors and missing reason codes fail the run.', '',
                  '| Case | Sent | Allowed by design | Bypasses / attacks | Expected block reason |',
                  '|---|---:|---:|---:|---|'])
    for case, row in data['chaos'].items():
        lines.append(f"| {case} | {row['submissions']} | {row['permitted']} | {row['bypasses']}/{row['attacks']} | "
                     f"{row['reason']} |")
    lines.extend(['', 'Run from the repository root with backend and dev dependencies installed.', '',
                  '\x60python benchmarks/run_enterprise_benchmark.py\x60', ''])
    return '\n'.join(lines)


if __name__ == '__main__':
    observability.logger.disabled = True
    for var in tuple(os.environ):
        if var.startswith('KAVACH_') or var in ('DATABASE_URL', 'JWT_SECRET', 'GEMINI_API_KEY'):
            del os.environ[var]
    env = dict(utc=datetime.now(timezone.utc).isoformat(), os=platform.platform(),
               logical_cpus=os.cpu_count(), cpu=platform.processor() or platform.machine(),
               python=platform.python_version(), database=f'SQLite {sqlite3.sqlite_version} WAL')
    data = dict(environment=env, engine=load(), chaos=chaos())
    (HERE/'results.json').write_text(json.dumps(data, indent=2)+'\n', encoding='utf-8')
    (HERE/'BENCHMARK_REPORT.md').write_text(report(data), encoding='utf-8')
    print(report(data))
    if any(row['bypasses'] for row in data['chaos'].values()):
        raise SystemExit('security regression')
