"""Tenant webhook outbox. Commit alongside the action, deliver at least once.

Only a trusted operator can configure a destination. The secret stays in the
worker environment. Receivers should deduplicate the signed event ID across
retries and acknowledge with a 2xx status.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
import re
import socket
from time import time
from uuid import uuid4

import httpx

from app import db
from app.core.canonical import canonical_json


EVENTS = {'payment.blocked', 'payment.held', 'approval.decided', 'audit.tamper_detected'}
MAX_ATTEMPTS = 10
logger = logging.getLogger(__name__)


def signature(secret: bytes, body: bytes, timestamp: int) -> str:
    digest = hmac.digest(secret, str(timestamp).encode('ascii') + b'.' + body, 'sha256')
    return f't={timestamp},v1={digest.hex()}'


def verify_signature(secret: bytes, body: bytes, header: str) -> bool:
    match = re.fullmatch(r't=([0-9]{1,12}),v1=[0-9a-f]{64}', header)
    if not match:
        return False
    timestamp = int(match[1])
    return abs(int(time()) - timestamp) <= 300 and hmac.compare_digest(
        signature(secret, body, timestamp), header)


def migrate(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS webhooks(
        tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
        url TEXT NOT NULL, secret_env TEXT NOT NULL UNIQUE
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS webhook_outbox(
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL REFERENCES webhooks(tenant_id) ON DELETE CASCADE,
        body TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, due_at BIGINT NOT NULL
    )""")
    conn.execute('CREATE INDEX IF NOT EXISTS idx_webhook_due ON webhook_outbox(due_at,id)')


def _destination(url: str) -> httpx.URL:
    try:
        endpoint = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise ValueError('Invalid webhook URL') from exc
    if (endpoint.scheme != 'https' or endpoint.port not in (443, None)
            or endpoint.userinfo or endpoint.fragment or not re.fullmatch(
                r'(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}', endpoint.host)):
        raise ValueError('Expected an HTTPS webhook on a public DNS name, port 443')
    return endpoint


def _secret(name: str) -> bytes:
    if not re.fullmatch(r'KAVACH_WEBHOOK_SECRET_[A-Z0-9_]+', name):
        raise ValueError('Expected a KAVACH_WEBHOOK_SECRET_* variable name')
    value = os.environ.get(name, '').encode()
    if len(value) < 32:
        raise ValueError('Provision a webhook secret of at least 32 bytes')
    return value


def disable(conn, tenant_id: str):
    """Disabling an endpoint also cancels its undelivered events."""
    conn.execute('DELETE FROM webhooks WHERE tenant_id=?', (tenant_id,))


def configure(conn, tenant_id: str, url: str, secret_env: str):
    """Replace a subscription without forwarding old events to a new URL."""
    endpoint = _destination(url)
    _secret(secret_env)
    conn.execute('DELETE FROM webhooks WHERE tenant_id=? AND url<>?', (tenant_id, str(endpoint)))
    conn.execute("""INSERT INTO webhooks(tenant_id,url,secret_env) VALUES (?,?,?)
                    ON CONFLICT(tenant_id) DO UPDATE SET secret_env=excluded.secret_env""",
                 (tenant_id, str(endpoint), secret_env))


def enqueue(conn, tenant_id: str, event: str, payload: dict):
    if event not in EVENTS:
        raise ValueError('Unknown webhook event')
    if not conn.execute('SELECT 1 FROM webhooks WHERE tenant_id=?', (tenant_id,)).fetchone():
        return
    event_id = str(uuid4())
    now = int(time())
    body = canonical_json(dict(id=event_id, type=event, tenant_id=tenant_id, created=now, data=payload))
    conn.execute('INSERT INTO webhook_outbox(id,tenant_id,body,due_at) VALUES (?,?,?,?)',
                 (event_id, tenant_id, body, now))


def _claim(path):
    with db.transaction(path) as conn:
        now = int(time())
        row = conn.execute("""SELECT o.id,o.body,o.attempts,w.url,w.secret_env
            FROM webhook_outbox o JOIN webhooks w ON w.tenant_id=o.tenant_id
            WHERE o.attempts<? AND o.due_at<=? ORDER BY o.due_at,o.id LIMIT 1""",
                           (MAX_ATTEMPTS, now)).fetchone()
        if row is None:
            return None
        # The transaction serializes claims. A crashed worker loses its lease
        # after 30s. No transaction remains open while waiting for the receiver.
        conn.execute('UPDATE webhook_outbox SET attempts=attempts+1,due_at=? WHERE id=?',
                     (now + 30, row['id']))
        return dict(row)


async def _send(job) -> bool:
    endpoint = _destination(job['url'])
    secret = _secret(job['secret_env'])
    answers = await asyncio.get_running_loop().getaddrinfo(endpoint.host, 443, type=socket.SOCK_STREAM)
    ips = [ipaddress.ip_address(item[4][0]) for item in answers]
    if not ips or any(not ip.is_global or ip.is_multicast or ip.is_reserved
                      or (ip.version == 6 and (ip.sixtofour or ip.ipv4_mapped)) for ip in ips):
        raise ValueError('Non-public webhook destination')
    # Pin the validated address and authenticate the original DNS name with
    # TLS. No proxy, shared IP connection pool, second DNS lookup or redirect.
    target = endpoint.copy_with(host=str(ips[0]))
    body = job['body'].encode()
    headers = {'Host': endpoint.host, 'Content-Type': 'application/json',
               'X-Kavach-Signature': signature(secret, body, int(time()))}
    async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as client:
        async with client.stream('POST', target, content=body, headers=headers,
                                 extensions={'sni_hostname': endpoint.host}) as response:
            return response.is_success


def _finish(path, job, delivered):
    attempt = job['attempts'] + 1
    with db.transaction(path) as conn:
        if delivered:
            conn.execute('DELETE FROM webhook_outbox WHERE id=? AND attempts=?', (job['id'], attempt))
        else:
            # Exhausted rows are retained for operator inspection.
            conn.execute('UPDATE webhook_outbox SET due_at=? WHERE id=? AND attempts=?',
                         (int(time()) + 2 ** (attempt - 1), job['id'], attempt))
            logger.warning(canonical_json(dict(event='webhook_delivery_failed', id=job['id'],
                                               attempt=attempt, exhausted=attempt >= MAX_ATTEMPTS)))


async def deliver_once(path) -> bool:
    """Return whether a job was claimed, including failed delivery attempts."""
    job = await asyncio.to_thread(_claim, path)
    if not job:
        return False
    try:
        delivered = await asyncio.wait_for(_send(job), timeout=10)
    except (httpx.HTTPError, OSError, ValueError, asyncio.TimeoutError):
        delivered = False
    await asyncio.to_thread(_finish, path, job, delivered)
    return True


async def worker(path):
    while True:
        try:
            if await deliver_once(path):
                continue
        except Exception as exc:
            # A DB outage must not terminate delivery. Avoid logging URLs or secrets.
            logger.error(canonical_json(dict(event='webhook_worker_error', error=type(exc).__name__)))
        await asyncio.sleep(1)
