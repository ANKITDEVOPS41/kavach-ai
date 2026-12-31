"""Correlated HTTP logs and tenant-local counters from committed decisions."""
from collections import Counter
import json
import logging
import time


logger = logging.getLogger('kavach.requests')
logger.setLevel(logging.INFO)
if not logger.hasHandlers():
    logger.addHandler(logging.StreamHandler())


class RequestLog:
    """Wrap RequestBoundary to include body limits and origin rejections."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        started = time.perf_counter()
        status = 500

        async def observe(message):
            nonlocal status
            if message['type'] == 'http.response.start':
                status = message['status']
            await send(message)

        try:
            await self.app(scope, receive, observe)
        finally:
            logger.info(json.dumps(dict(
                event='http_request', request_id=scope.get('state', {}).get('request_id'),
                method=scope['method'], route=getattr(scope.get('route'), 'path', 'unmatched'),
                status=status, duration_ms=round((time.perf_counter() - started) * 1000, 3))))


def metrics(conn, tenant_id: str) -> str:
    counts = Counter()
    buckets = dict.fromkeys((.001, .005, .01, .025, .05, .1, .25, .5, 1, 5), 0)
    holds = set()
    race_blocks = 0
    seconds = 0.
    now = time.time_ns() // 1_000_000
    for row in conn.execute("""
            SELECT a.event_type,p.proof,p.measurements
            FROM payment_events p JOIN audit_ledger a ON a.seq=p.seq
            WHERE COALESCE(json_extract(a.canonical_body,'$.tenant_id'),?)=?
            ORDER BY a.seq""", ('sandbox' if tenant_id == 'sandbox' else 'local', tenant_id)):
        proof = json.loads(row['proof'])
        action = proof.get('effective_action', proof['decision'])
        if action == 'STEP_UP_HOLD' and proof['expires_at_ms'] > now:
            holds.add(proof['tx_id'])
        else:
            holds.discard(proof['tx_id'])
        # A review changes the hold gauge, never the original engine sample.
        if row['event_type'] != 'PAYMENT_VERIFY':
            continue
        counts[proof['protocol'], proof['decision']] += 1
        if action == 'HARD_BLOCK' and {'nonce_replay', 'velocity_circuit_breaker'}.intersection(proof['reason_codes']):
            race_blocks += 1
        elapsed = json.loads(row['measurements'])['latency_ms'] / 1000
        seconds += elapsed
        for bound in buckets:
            buckets[bound] += elapsed <= bound

    total = sum(counts.values())
    lines = ['# TYPE kavach_requests_total counter']
    for (rail, decision), count in sorted(counts.items()):
        lines.append(f'kavach_requests_total{{rail={json.dumps(rail)},decision={json.dumps(decision)}}} {count}')
    lines.append('# TYPE kavach_engine_seconds histogram')
    for bound, count in buckets.items():
        lines.append(f'kavach_engine_seconds_bucket{{le="{bound}"}} {count}')
    lines.extend([f'kavach_engine_seconds_bucket{{le="+Inf"}} {total}',
                  f'kavach_engine_seconds_sum {seconds}', f'kavach_engine_seconds_count {total}',
                  '# TYPE kavach_race_blocks_total counter', f'kavach_race_blocks_total {race_blocks}',
                  '# TYPE kavach_active_holds gauge', f'kavach_active_holds {len(holds)}'])
    return '\n'.join(lines) + '\n'
