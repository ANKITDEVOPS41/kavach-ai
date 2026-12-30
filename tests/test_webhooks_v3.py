"""Real outbox transactions with a controlled HTTPS transport and DNS answers."""
import asyncio
import hmac
import json
import socket

import httpx
import pytest

from app import db, webhooks


SECRET_ENV = 'KAVACH_WEBHOOK_SECRET_SHOP'
SECRET = b'H' * 32
URL = 'https://merchant.example/listen'


@pytest.fixture
def outbox(tmp_path, monkeypatch):
    path = tmp_path / 'db' / 'hooks.sqlite'
    monkeypatch.setenv(SECRET_ENV, SECRET.decode())
    with db.transaction(path) as conn:
        conn.execute('CREATE TABLE tenants(id TEXT PRIMARY KEY)')
        conn.execute("INSERT INTO tenants VALUES ('a'),('b')")
        webhooks.migrate(conn)
        webhooks.migrate(conn)
        webhooks.configure(conn, 'a', URL, SECRET_ENV)
    return path


@pytest.fixture
def receiver(monkeypatch):
    calls, replies, addresses = [], [], ['93.184.216.34']
    real = httpx.AsyncClient

    def handle(request):
        calls.append(request)
        result = replies.pop(0)
        if isinstance(result, Exception):
            raise result
        return httpx.Response(result, headers={'Location': 'https://other.example/'})

    def resolve(host, port, *args, **kwargs):
        assert host == 'merchant.example' and port == 443
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, port)) for ip in addresses]

    monkeypatch.setattr(socket, 'getaddrinfo', resolve)
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: real(transport=httpx.MockTransport(handle), **kw))
    return calls, replies, addresses


def test_signature_wire_format_and_freshness(monkeypatch):
    monkeypatch.setattr(webhooks, 'time', lambda: 1730000000)
    digest = hmac.digest(SECRET, b'1730000000.{}', 'sha256').hex()
    value = webhooks.signature(SECRET, b'{}', 1730000000)
    assert value == f't=1730000000,v1={digest}'
    assert webhooks.verify_signature(SECRET, b'{}', value)
    assert not webhooks.verify_signature(SECRET, b'{ }', value)
    assert not webhooks.verify_signature(SECRET, b'{}', value + ',v1=wrong')
    for ts in (1729999699, 1730000301):
        assert not webhooks.verify_signature(SECRET, b'{}', webhooks.signature(SECRET, b'{}', ts))


@pytest.mark.parametrize('url', [
    'http://merchant.example/', 'https://user:pass@merchant.example/', 'https://localhost/',
    'https://merchant.example:8080/', 'https://127.0.0.1/', 'https://[::1]/',
])
def test_untrusted_destinations_rejected(outbox, url):
    with db.transaction(outbox) as conn, pytest.raises(ValueError):
        webhooks.configure(conn, 'a', url, SECRET_ENV)


def test_only_committed_events_for_configured_tenant(outbox, receiver):
    calls, replies, _ = receiver
    with pytest.raises(RuntimeError), db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'a', 'payment.held', {})
        raise RuntimeError('rollback')
    events = {'payment.held', 'payment.blocked', 'approval.decided', 'audit.tamper_detected'}
    with db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'b', 'payment.blocked', {})
        for event in events:
            webhooks.enqueue(conn, 'a', event, {'tx_id': 'one'})
    replies.extend([204] * len(events))
    for _ in events:
        assert asyncio.run(webhooks.deliver_once(outbox))
    assert not asyncio.run(webhooks.deliver_once(outbox))
    assert {json.loads(r.content)['type'] for r in calls} == events
    for req in calls:
        assert str(req.url) == 'https://93.184.216.34/listen'
        assert req.headers['host'] == req.extensions['sni_hostname'] == 'merchant.example'
        assert webhooks.verify_signature(SECRET, req.content, req.headers['X-Kavach-Signature'])
        assert json.loads(req.content)['tenant_id'] == 'a'
        assert json.loads(req.content)['data'] == {'tx_id': 'one'}


def test_retry_after_failure_without_redirect_or_duplicate_claim(outbox, receiver, monkeypatch):
    calls, replies, _ = receiver
    now = [1730000000]
    monkeypatch.setattr(webhooks, 'time', lambda: now[0])
    with db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'a', 'payment.blocked', {})
    replies.extend([302, httpx.ConnectTimeout('unavailable'), 200])

    async def race():
        return await asyncio.gather(webhooks.deliver_once(outbox), webhooks.deliver_once(outbox))

    assert sum(asyncio.run(race())) == 1
    assert len(calls) == 1
    now[0] += 1
    assert asyncio.run(webhooks.deliver_once(outbox))
    now[0] += 1
    assert not asyncio.run(webhooks.deliver_once(outbox))
    now[0] += 1
    assert asyncio.run(webhooks.deliver_once(outbox))
    assert len(calls) == 3
    assert calls[0].content == calls[1].content == calls[2].content
    assert calls[0].headers['X-Kavach-Signature'] != calls[1].headers['X-Kavach-Signature']
    assert not asyncio.run(webhooks.deliver_once(outbox))


def test_private_dns_answer_and_disable_cancel_delivery(outbox, receiver):
    calls, _, addresses = receiver
    addresses.append('169.254.169.254')
    with db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'a', 'payment.held', {})
    assert asyncio.run(webhooks.deliver_once(outbox))
    assert calls == []
    with db.transaction(outbox) as conn:
        webhooks.disable(conn, 'a')
        assert not conn.execute('SELECT 1 FROM webhook_outbox').fetchone()


def test_destination_change_does_not_leak_old_payloads(outbox, receiver):
    calls, _, _ = receiver
    with db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'a', 'payment.blocked', {'private': 'original'})
        webhooks.configure(conn, 'a', 'https://new.example/listen', SECRET_ENV)
        assert conn.execute('SELECT secret_env FROM webhooks').fetchone()[0] == SECRET_ENV
    assert not asyncio.run(webhooks.deliver_once(outbox))
    assert not calls


def test_retry_limit_retains_exhausted_job(outbox, receiver, monkeypatch):
    calls, replies, _ = receiver
    replies.extend([503] * webhooks.MAX_ATTEMPTS)
    now = [1730000000]
    monkeypatch.setattr(webhooks, 'time', lambda: now[0])
    with db.transaction(outbox) as conn:
        webhooks.enqueue(conn, 'a', 'approval.decided', {})
    for attempt in range(webhooks.MAX_ATTEMPTS):
        assert asyncio.run(webhooks.deliver_once(outbox))
        now[0] += 2**attempt
    assert not asyncio.run(webhooks.deliver_once(outbox))
    assert len(calls) == webhooks.MAX_ATTEMPTS
    with db.transaction(outbox) as conn:
        assert conn.execute('SELECT attempts FROM webhook_outbox').fetchone()[0] == webhooks.MAX_ATTEMPTS
