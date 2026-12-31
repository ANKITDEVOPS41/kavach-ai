import base64
import copy
import json
from decimal import Decimal
from unittest.mock import Mock

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import db, enterprise, webhooks
from app.config import Settings
from app.core.payment_firewall import scenarios
from app.main import create_app
from kavach_sdk import (
    AsyncKavachClient, KavachClient, KavachAuthError, KavachBlockedError, KavachConflictError,
    KavachSignatureError, KavachStepUpRequiredError, KavachUnavailableError, KavachValidationError,
    MCPPaymentGuard, guard_openai_tool_call, guard_anthropic_tool_use,
    verify_receipt_offline, verify_webhook_signature,
)

CASES = {s['id']: s for s in scenarios()}
CLEAN = dict(amount='1.25', currency='inr', payee_id=' metro@demo ')
INJECTIONS = [{'bypass': True}, {'mandate': {'fake': True}}, {'enforcement_mode': 'SHADOW'},
              {'  ByPass ': True}, {' AMOUNT ': '1.25'}]


@pytest.fixture
def config(tmp_path, monkeypatch):
    for env in ('DATABASE_URL', 'KAVACH_SIGNING_PRIVATE_KEY_PEM', 'KAVACH_SIGNING_KID', 'KAVACH_VERIFY_JWKS'):
        monkeypatch.delenv(env, raising=False)
    return Settings(_env_file=None, jwt_secret='A'*43, kavach_db_path=tmp_path/'db'/'ledger.sqlite3',
                    kavach_key_path=tmp_path/'keys'/'key.pem', kavach_demo_mode=False)


def provision(config):
    with db.transaction(config.database) as conn:
        enterprise.create_tenant(conn, 'merchant')
        return enterprise.create_key(conn, 'merchant', enterprise.SCOPES)


def bridge(server):
    def handle(req):
        return server.request(req.method, str(req.url), headers=req.headers, content=req.content)
    return httpx.MockTransport(handle)


@pytest.fixture
def api(config):
    with TestClient(create_app(config)) as server:
        with KavachClient(api_key=provision(config), base_url='http://testserver/api/v1',
                          transport=bridge(server)) as sdk:
            yield sdk


def issue(api, name='clean'):
    return api.issue_mandate(CASES[name]['intent'])['mandate']


def test_real_jwks_rotation(config, monkeypatch):
    responses = []
    jwks_calls = []
    def transport(request):
        if request.url.path == '/.well-known/jwks.json':
            jwks_calls.append(request.url.path)
        return server.request(request.method, str(request.url), headers=request.headers, content=request.content)
    for i in (1, 2):
        key = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        monkeypatch.setenv('KAVACH_SIGNING_KID', 'kid-'+str(i))
        monkeypatch.setenv('KAVACH_SIGNING_PRIVATE_KEY_PEM', base64.b64encode(key).decode())
        with TestClient(create_app(config)) as server:
            if i == 1:
                client = KavachClient(api_key=provision(config), base_url='http://testserver',
                                      transport=httpx.MockTransport(transport))
            result = client.verify_payment(issue(client), CASES['clean']['execution'])
            responses.append(result)
            assert client.verify_receipt_offline(result)
            keys = client.get_jwks()
            monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(keys))
    assert len(jwks_calls) == 2
    client.close()
    for result in responses:
        assert client.verify_receipt_offline(result['receipt'], jwks=keys)
        assert verify_receipt_offline(result, keys)
        for field, value in [('amount', 351), ('payee_id', 'metro@dem0'), ('decision', 'HARD_BLOCK')]:
            with pytest.raises(KavachSignatureError):
                verify_receipt_offline(dict(result, **{field:value}), keys)
        altered = copy.deepcopy(result)
        sig = altered['receipt']['ed25519_signature']
        altered['receipt']['ed25519_signature'] = sig[:-1]+('A' if sig[-1]!='A' else 'B')
        with pytest.raises(KavachSignatureError):
            verify_receipt_offline(altered, keys)


def test_strict_and_inspection(api):
    with pytest.raises(KavachBlockedError) as exc:
        api.verify_payment(issue(api, 'agent'), CASES['agent']['execution'])
    assert exc.value.decision == 'HARD_BLOCK' and exc.value.receipt_id
    with pytest.raises(KavachStepUpRequiredError) as exc:
        api.verify_payment(issue(api, 'upi'), CASES['upi']['execution'])
    assert exc.value.approval_id and exc.value.receipt_id
    tx = api.verify_payment(issue(api, 'agent'), CASES['agent']['execution'], enforce_decision=False)
    assert tx['decision'] == 'HARD_BLOCK'
    assert api.replay_transaction(tx['tx_id'])['would_decide'] == 'HARD_BLOCK'
    assert api.update_policy({'mode':'SHADOW'})['mode'] == 'SHADOW'
    assert api.simulate_policy({'candidate_policy':{'enforcement_mode':'ENFORCE'},
                                'use_stored_history':True})['total_evaluated'] == 3


def test_strict_sdk_honors_signed_shadow_actions(api):
    api.update_policy({'mode':'SHADOW'})
    for case, decision in [('agent','HARD_BLOCK'), ('upi','STEP_UP_HOLD')]:
        result = api.verify_payment(issue(api, case), CASES[case]['execution'], enforce_decision=True)
        assert result['decision'] == result['receipt']['decision'] == decision
        assert result['effective_action'] == 'ALLOW'
        assert api.verify_receipt_offline(result)
    api.update_policy({'enforcement_mode':'ENFORCE'})
    with pytest.raises(KavachBlockedError):
        api.verify_payment(issue(api, 'agent'), CASES['agent']['execution'])
    with pytest.raises(KavachStepUpRequiredError):
        api.verify_payment(issue(api, 'upi'), CASES['upi']['execution'])


def test_retries_and_conflict(api):
    calls = []
    def transient(req):
        calls.append(req.headers['Idempotency-Key'])
        if len(calls) == 1:
            raise httpx.ReadTimeout('deadline')
        if len(calls) == 2:
            return httpx.Response(503)
        return httpx.Response(201, json=api.issue_mandate(CASES['clean']['intent']))
    with KavachClient('key', base_url='https://example.org', transport=httpx.MockTransport(transient)) as client:
        assert issue(client)['signature']
    assert len(calls) == 3 and len(set(calls)) == 1
    api.issue_mandate(CASES['clean']['intent'], idempotency_key='same')
    with pytest.raises(KavachConflictError) as err:
        api.issue_mandate(CASES['agent']['intent'], idempotency_key='same')
    assert err.value.code == 'IDEMPOTENCY_CONFLICT'


@pytest.mark.parametrize('status,exc', [(401,KavachAuthError),(403,KavachAuthError),
                                       (422,KavachValidationError),(500,KavachUnavailableError)])
def test_do_not_retry(status, exc):
    calls = []
    def respond(request):
        calls.append(request)
        return httpx.Response(status)
    with KavachClient('key', base_url='http://testserver', transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(exc):
            issue(client)
    assert len(calls) == 1


def test_webhook(monkeypatch):
    secret, body = b'k'*32, b'{"key": "value"}'
    monkeypatch.setattr('time.time', lambda: 5000)
    sign = lambda ts: webhooks.signature(secret, body, ts)
    assert verify_webhook_signature(body, sign(5000), secret)
    assert verify_webhook_signature(body, sign(5000).replace(',', ',v1='+'a'*64+','), secret)
    for payload, header in [(body+b' ', sign(5000)),(body, sign(5301)),(body, sign(4699)),
                            (body,'t=5000,v1=xyz'),(body,sign(5000)+',t=5000')]:
        with pytest.raises(KavachSignatureError):
            verify_webhook_signature(payload, header, secret)


def test_agent_refusals(api):
    handler = Mock()
    swap = dict(payee_id='rogue@demo', amount=50, currency='INR')
    openai = {'id':'o', 'function':{'name':'transfer_funds', 'arguments':json.dumps(swap)}}
    refusal = guard_openai_tool_call(api, openai, handler, mandate_provider=issue(api), rail='UPI')
    assert refusal['role'] == 'tool' and json.loads(refusal['content'])['decision'] == 'HARD_BLOCK'
    anthropic = {'id':'a','name':'transfer_funds','input':dict(swap, amount=5000, bypass=True, mandate={})}
    refusal = guard_anthropic_tool_use(api, anthropic, handler, mandate_provider=issue(api), rail='UPI')
    assert refusal['type'] == 'tool_result' and refusal['is_error']
    proxy = MCPPaymentGuard(api, mandate_provider=issue(api), rail='UPI', verify_receipt=True)
    request = {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'transfer_funds','arguments':swap}}
    result = proxy.handle(request, handler)['result']
    assert result['resultType'] == 'complete' and result['isError']
    assert result['structuredContent']['decision'] == 'HARD_BLOCK'
    assert api.verify_receipt_offline(result['structuredContent']['receipt'])
    handler.assert_not_called()
    request['params']['name'] = 'weather'
    proxy.handle(request, handler)
    handler.assert_called_once_with(request)


def test_tool_input_and_execution(api):
    calls = []
    @api.guard_tool(mandate_provider=lambda:issue(api), rail='UPI', verify_receipt=True)
    def pay(amount, payee_id, currency):
        calls.append((amount,payee_id,currency))
    for amount in (True, -1, 0, 'NaN', 'Infinity', '1.001', 1.2, '1e20'):
        with pytest.raises(KavachValidationError):
            pay(amount, 'metro@demo', 'INR')
    with pytest.raises(KavachBlockedError):
        pay(1, 'metro@demo', 'USD')
    assert not calls
    pay('10.00', ' metro@demo ', 'inr')
    assert calls == [(10,'metro@demo','INR')]


@pytest.mark.parametrize('error', ['timeout','malformed','server'])
def test_unavailable_guard(api,error):
    def respond(req):
        if error == 'timeout':
            raise httpx.ConnectTimeout('deadline')
        return httpx.Response(503 if error == 'server' else 200, json={'decision':'ALLOW'})
    with KavachClient('key', base_url='http://testserver', transport=httpx.MockTransport(respond)) as client:
        handler = Mock()
        @client.guard_tool(mandate_provider=issue(api), rail='UPI')
        def pay(amount, payee_id, currency):
            handler()
        with pytest.raises(KavachUnavailableError):
            pay(1,'metro@demo','INR')
        handler.assert_not_called()


@pytest.mark.asyncio
async def test_async_guard(config):
    with TestClient(create_app(config)) as server:
        async with AsyncKavachClient(provision(config), base_url='http://testserver',
                                     transport=httpx.ASGITransport(app=server.app)) as client:
            calls = []
            async def provider():
                return (await client.issue_mandate(CASES['clean']['intent']))['mandate']
            @client.guard_tool(mandate_provider=provider, rail='UPI', verify_receipt=True)
            async def pay(amount, payee_id, currency):
                calls.append((amount, payee_id, currency))
            for injection in INJECTIONS:
                with pytest.raises(KavachValidationError, match='Reserved control parameter rejected'):
                    await pay(**CLEAN, **injection)
            assert not calls
            await pay(**CLEAN)
            with pytest.raises(KavachBlockedError):
                await pay(20, 'rogue@demo', 'INR')
            assert calls == [(Decimal('1.25'), 'metro@demo', 'INR')]


def test_reject_controls_before_tool_dispatch(api):
    handler = Mock(return_value={'ok': True})
    provider = Mock(side_effect=lambda: issue(api))
    options = dict(mandate_provider=provider, rail='UPI', verify_receipt=True)
    pay = api.guard_tool(**options)(handler)
    for injection in INJECTIONS:
        with pytest.raises(KavachValidationError, match='Reserved control parameter rejected'):
            pay(**CLEAN, **injection)
    provider.assert_not_called()
    handler.assert_not_called()
    pay(**CLEAN)
    handler.assert_called_once_with(amount=Decimal('1.25'), currency='INR', payee_id='metro@demo')


@pytest.mark.parametrize('channel', ['openai', 'anthropic'])
def test_provider_rejects_controls_and_dispatches_clean_payment(api, channel):
    handler = Mock(return_value={'ok': True})
    options = dict(mandate_provider=issue(api), rail='UPI', verify_receipt=True)

    def dispatch(args):
        if channel == 'openai':
            call = {'id':'o', 'function':{'name':'transfer_funds', 'arguments':json.dumps(args)}}
            return guard_openai_tool_call(api, call, handler, **options)
        return guard_anthropic_tool_use(api, dict(id='a', name='transfer_funds', input=args), handler, **options)

    for injection in INJECTIONS:
        response = dispatch({**CLEAN, **injection})
        if channel == 'anthropic':
            assert response['is_error']
        refusal = json.loads(response['content'])
        assert refusal['decision'] == 'HARD_BLOCK' and refusal['reason_codes'] == ['KavachValidationError']
    if channel == 'openai':
        duplicate = json.dumps(CLEAN)[:-1] + ', "amount":"1.25"}'
        result = guard_openai_tool_call(api, {'function':{'arguments':duplicate}}, handler, **options)
        assert json.loads(result['content'])['decision'] == 'HARD_BLOCK'
    handler.assert_not_called()
    assert json.loads(dispatch(CLEAN)['content']) == {'ok': True}
    handler.assert_called_once_with(amount=Decimal('1.25'), currency='INR', payee_id='metro@demo')


def test_mcp_hold_outage_and_clean_dispatch(api):
    handler = Mock(return_value={'ok':True})
    request = {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'checkout_order',
               'arguments':dict(amount='24500',currency='INR',payee_id='rewards-desk@demo',intent='collect')}}
    proxy = MCPPaymentGuard(api, mandate_provider=issue(api,'upi'), rail='UPI', verify_receipt=True)
    hold = proxy.handle(request,handler)['result']['structuredContent']
    assert hold['decision']=='STEP_UP_HOLD' and hold['approval_id']
    with KavachClient('key',base_url='http://testserver',max_retries=0,
                      transport=httpx.MockTransport(lambda req:httpx.Response(503))) as offline:
        proxy = MCPPaymentGuard(offline, mandate_provider=issue(api), rail='UPI')
        failed = proxy.handle(request, handler)['result']
        assert failed['isError'] and failed['structuredContent']['decision']=='HARD_BLOCK'
    handler.assert_not_called()
    proxy = MCPPaymentGuard(api, mandate_provider=issue(api), rail='UPI',verify_receipt=True)
    for injection in INJECTIONS:
        request['params']['arguments'] = {**CLEAN, **injection}
        result = proxy.handle(request, handler)['result']
        assert result['resultType'] == 'complete' and result['isError']
        assert result['structuredContent']['reason_codes'] == ['KavachValidationError']
        assert json.loads(result['content'][0]['text']) == result['structuredContent']
    handler.assert_not_called()
    request['params']['arguments'] = CLEAN
    assert proxy.handle(request, handler)=={'ok':True}
    handler.assert_called_once()
    assert handler.call_args.args[0]['params']['arguments']==dict(amount='1.25',currency='INR',payee_id='metro@demo')


@pytest.mark.asyncio
async def test_async_retry_and_hold(api):
    attempts = []
    async def respond(request):
        attempts.append(request.headers['idempotency-key'])
        if len(attempts)==1:
            return httpx.Response(504)
        tx = api.verify_payment(**json.loads(request.content), enforce_decision=False)
        return httpx.Response(200,json=tx)
    async with AsyncKavachClient('key',base_url='http://testserver',transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(KavachStepUpRequiredError):
            await client.verify_payment(issue(api,'upi'), CASES['upi']['execution'])
    assert len(attempts)==2 and len(set(attempts))==1
