"""CONTROLLED HTTP transport doubles only; real adapters and schemas execute."""
import asyncio
import json

import httpx
import pytest

from app.services import gemini_client, ollama_client


@pytest.fixture
def transport(monkeypatch):
    real = httpx.AsyncClient
    captured = {'config': [], 'requests': [], 'handler': None}
    class ByteStream(httpx.AsyncByteStream):
        def __init__(self, data):
            self.data = data

        async def __aiter__(self):
            for offset in range(0, len(self.data), 4096):
                yield self.data[offset:offset + 4096]

    async def handle(request):
        captured['requests'].append(request)
        reply = captured['handler'](request)
        # Response(content=...) is pre-consumed by httpx. Return a real async
        # byte stream so response limits are exercised as they are on a socket.
        return httpx.Response(reply.status_code, headers=reply.headers, stream=ByteStream(reply.content))
    def factory(**kwargs):
        captured['config'].append(kwargs.copy())
        return real(transport=httpx.MockTransport(handle), **kwargs)
    monkeypatch.setattr(httpx, 'AsyncClient', factory)
    return captured


def _ollama(content):
    return httpx.Response(200, json={'message': {'content': content}})


def _gemini(proposal):
    return httpx.Response(200, json={'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': json.dumps(proposal)}]}}]})


def _safe():
    return {'risk': 'safe', 'rationale': 'safe sanitized request', 'detected_categories': []}


def _proposal():
    return {'summary': 'A draft for [EMAIL_1]', 'action': 'draft_only', 'preserved_tokens': ['[EMAIL_1]']}


def test_ollama_fixed_request_and_transport(transport):
    transport['handler'] = lambda _: _ollama(json.dumps(_safe()))
    assert ollama_client.classify_sync('Public text') == _safe()
    request = transport['requests'][0]
    assert str(request.url) == 'http://127.0.0.1:11434/api/chat'
    body = json.loads(request.content)
    assert body['model'] == 'qwen2.5:1.5b' and body['stream'] is False
    assert body['messages'][0]['content'] == ollama_client.SYSTEM
    assert body['messages'][1]['content'] == 'Public text'
    assert body['keep_alive'] == '10m'
    assert 'Example 1:' in body['messages'][0]['content'] and 'Example 2:' in body['messages'][0]['content'] and 'Example 3:' in body['messages'][0]['content']
    assert body['format']['properties']['risk']['enum'] == ['safe', 'sensitive', 'prohibited', 'uncertain']
    assert set(body['format']['properties']['detected_categories']['items']['enum']) == set(ollama_client.CATEGORIES)
    assert 'tools' not in body and body['options'] == {'temperature': 0, 'num_predict': 160}
    assert transport['config'][0]['trust_env'] is False and transport['config'][0]['follow_redirects'] is False
    assert request.headers['accept-encoding'] == 'identity'


@pytest.mark.parametrize('content', [
    '{"risk":"safe","risk":"safe","rationale":"x","detected_categories":[]}',
    '{broken',
    json.dumps({'risk': 'safe', 'rationale': 'x', 'detected_categories': [], 'extra': 1}),
    json.dumps({'risk': 'SAFE', 'rationale': 'x', 'detected_categories': []}),
    json.dumps({'risk': 'safe', 'rationale': 'x', 'detected_categories': ['EMAIL', 'unknown']}),
    json.dumps({'risk': 'safe', 'rationale': 'x', 'detected_categories': ['EMAIL', 123]}),
    json.dumps({'risk': 'safe', 'rationale': 'x', 'detected_categories': 'EMAIL'}),
    json.dumps({'risk': 'safe', 'rationale': None, 'detected_categories': []}),
])
def test_ollama_schema_rejects_invalid(transport, content):
    transport['handler'] = lambda _: _ollama(content)
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')


def test_ollama_normalizes_known_categories_and_repeated_rationale(transport):
    content = {'risk': 'safe', 'rationale': 'long explanation ' * 20,
               'detected_categories': ['email', 'EMAIL', 'Email', 'account', 'ACCOUNT', 'PAN']}
    transport['handler'] = lambda _: _ollama(json.dumps(content))
    value = ollama_client.classify_sync('Public text')
    assert value['risk'] == 'safe'
    assert value['detected_categories'] == ['EMAIL', 'ACCOUNT', 'PAN']
    assert value['rationale'] == content['rationale'][:200]


def test_ollama_does_not_hide_invalid_unicode_beyond_rationale_limit(transport):
    content = {'risk': 'safe', 'rationale': 'x' * 200 + '\ud800', 'detected_categories': []}
    transport['handler'] = lambda _: _ollama(json.dumps(content))
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')


def test_ollama_response_bound_and_redirect(transport):
    transport['handler'] = lambda _: httpx.Response(200, content=b'x' * (ollama_client.MAX_RESPONSE + 1))
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')
    transport['handler'] = lambda _: httpx.Response(302, headers={'location': 'http://127.0.0.1:1234/elsewhere'})
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')
    assert len(transport['requests']) == 2


def test_ollama_rejects_non_utf8_and_lone_surrogate(transport):
    transport['handler'] = lambda _: httpx.Response(200, content=json.dumps({'message': {'content': json.dumps(_safe())}}).encode('utf-16'))
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')
    transport['handler'] = lambda _: _ollama(json.dumps({'risk': 'safe', 'rationale': '\ud800', 'detected_categories': []}))
    with pytest.raises(ollama_client.LocalModelError):
        ollama_client.classify_sync('Public text')


def test_ollama_origin_rejects_public_and_unapproved_hosts(transport):
    for url, hosts in [('http://8.8.8.8:11434', ('8.8.8.8',)), ('http://example.com:11434', ()), ('http://127.0.0.1:11434/api', ()), ('http://user:password@127.0.0.1:11434', ())]:
        with pytest.raises(ValueError):
            ollama_client.classify_sync('Public text', base_url=url, allowed_hosts=hosts)
    assert not transport['requests']


def test_ollama_health_reflects_actual_response(transport):
    transport['handler'] = lambda _: httpx.Response(200, json={'models': [{'name': 'qwen2.5:1.5b'}]})
    assert asyncio.run(ollama_client.health()) == 'CONNECTED'
    transport['handler'] = lambda _: httpx.Response(200, json={'models': []})
    assert asyncio.run(ollama_client.health()) == 'MODEL_MISSING'
    transport['handler'] = lambda _: httpx.Response(503)
    assert asyncio.run(ollama_client.health()) == 'OFFLINE'


def test_gemini_fixed_request_no_secret_in_url(transport):
    transport['handler'] = lambda _: _gemini(_proposal())
    assert gemini_client.generate_sync('Public [EMAIL_1]', api_key='synthetic-test-only') == _proposal()
    request = transport['requests'][0]
    assert str(request.url) == 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent'
    assert request.headers['x-goog-api-key'] == 'synthetic-test-only'
    assert 'synthetic-test-only' not in str(request.url)
    body = json.loads(request.content)
    assert body['systemInstruction']['parts'][0]['text'] == gemini_client.SYSTEM
    assert body['contents'] == [{'role': 'user', 'parts': [{'text': 'Public [EMAIL_1]'}]}]
    assert body['generationConfig']['responseMimeType'] == 'application/json'
    assert body['generationConfig']['maxOutputTokens'] == 2048 and 'tools' not in body
    assert transport['config'][0]['trust_env'] is False and transport['config'][0]['follow_redirects'] is False
    assert request.headers['accept-encoding'] == 'identity'


def test_gemini_missing_key_does_not_call(transport):
    with pytest.raises(gemini_client.GeminiProviderError) as error:
        gemini_client.generate_sync('Public text', api_key='')
    assert error.value.code == 'provider_not_configured' and error.value.response_received is False
    assert not transport['requests']


@pytest.mark.parametrize('body', [
    {'candidates': []},
    {'promptFeedback': {'blockReason': 'SAFETY'}, 'candidates': []},
    {'candidates': [{'finishReason': 'MAX_TOKENS', 'content': {'parts': [{'text': '{}'}]}}]},
    {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'functionCall': {'name': 'execute'}}]}}]},
    {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': '{}'}, {'text': '{}'}]}}]},
    {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': '{"summary":"a","action":"draft_only","preserved_tokens":[],"extra":1}'}]}}]},
    {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': '{"summary":"a","summary":"b","action":"draft_only","preserved_tokens":[]}'}]}}]},
])
def test_gemini_output_schema_failures(transport, body):
    transport['handler'] = lambda _: httpx.Response(200, json=body)
    with pytest.raises(gemini_client.GeminiOutputError) as error:
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')
    assert error.value.response_received is True


def test_gemini_bound_redirect_and_provider_response_flag(transport):
    transport['handler'] = lambda _: httpx.Response(200, content=b'x' * (gemini_client.MAX_RESPONSE + 1))
    with pytest.raises(gemini_client.GeminiOutputError):
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')
    transport['handler'] = lambda _: httpx.Response(302, headers={'location': 'https://example.com'})
    with pytest.raises(gemini_client.GeminiProviderError) as error:
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')
    assert error.value.response_received is True
    assert len(transport['requests']) == 2


def test_gemini_rejects_non_utf8_and_lone_surrogate(transport):
    body = {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': json.dumps(_proposal())}]}}]}
    transport['handler'] = lambda _: httpx.Response(200, content=json.dumps(body).encode('utf-16'))
    with pytest.raises(gemini_client.GeminiOutputError):
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')
    transport['handler'] = lambda _: _gemini({'summary': '\ud800', 'action': 'draft_only', 'preserved_tokens': []})
    with pytest.raises(gemini_client.GeminiOutputError):
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')


def test_gemini_transport_failure_is_not_a_draft(transport):
    def fail(request):
        raise httpx.ConnectError('offline', request=request)
    transport['handler'] = fail
    with pytest.raises(gemini_client.GeminiProviderError) as error:
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only')
    assert error.value.response_received is False


def test_gemini_rejects_model_url_injection(transport):
    with pytest.raises(ValueError):
        gemini_client.generate_sync('Public text', api_key='synthetic-test-only', model='../../other?key=x')
    assert not transport['requests']
