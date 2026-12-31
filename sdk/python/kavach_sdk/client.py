"""Sync and async clients for the KAVACH payment API."""
import asyncio
import copy
import json
import math
import time
from typing import Any, Literal, TypedDict, cast
from uuid import UUID, uuid4

import httpx

from . import crypto
from .exceptions import (KavachAuthError, KavachBlockedError, KavachConflictError, KavachError,
                         KavachSignatureError, KavachStepUpRequiredError, KavachUnavailableError,
                         KavachValidationError)

Data = dict[str, Any]
_RETRY = {502, 503, 504}
_PAY = '/api/v1/payments/'
_JWKS = '/.well-known/jwks.json'


class PaymentResult(TypedDict):
    decision: Literal['ALLOW', 'HARD_BLOCK', 'STEP_UP_HOLD']
    effective_action: str
    enforcement_mode: str
    reason_codes: list[str]
    risk_score: int
    receipt: Data
    tx_id: str
    amount: float
    currency: str
    payee_id: str
    mandate: Data
    execution: Data


def _parse(response: httpx.Response) -> Data:
    status = response.status_code
    try:
        data = response.json()
    except (ValueError, RecursionError):
        data = None
    if not response.is_success:
        err = data.get('error') if isinstance(data, dict) else None
        err = err if isinstance(err, dict) else {}
        cls = {401:KavachAuthError,403:KavachAuthError,409:KavachConflictError,
               400:KavachValidationError,422:KavachValidationError}.get(status)
        if cls is None:
            cls = KavachUnavailableError if status >= 500 else KavachError
        raise cls(err.get('message') or f'HTTP {status}', status=status, code=err.get('code'),
                  request_id=err.get('request_id'), details=err.get('details'))
    if not isinstance(data, dict):
        raise KavachUnavailableError('Malformed response')
    return data


def _validate_mandate(mandate: Data) -> None:
    try:
        crypto.decode(mandate['signature'], 64)
        if not all(mandate.get(k) for k in ('mandate_id','ledger_id','issuer_id','nonce','cart_hash',
                                           'protocol','payee_id','max_amount','currency','intent')):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise KavachValidationError('Missing or invalid signed mandate') from exc


def _issued(data: Data) -> Data:
    try:
        _validate_mandate(data['mandate'])
        crypto.check_payload(data)
        if data['receipt']['event_type'] != 'PAYMENT_ISSUE':
            raise ValueError
    except (KeyError, ValueError, TypeError, KavachError) as exc:
        raise KavachUnavailableError('Invalid mandate response') from exc
    return data


def enforce(result: Data) -> None:
    action = result.get('effective_action', result.get('decision'))
    if action == 'ALLOW':
        return
    args = (result['reason_codes'], result['risk_score'], result['receipt']['receipt_hash'], result['receipt'])
    if action == 'STEP_UP_HOLD':
        raise KavachStepUpRequiredError(result['tx_id'], *args)
    raise KavachBlockedError(action, *args)


def _checked(data: Data, payload: Data, strict: bool) -> PaymentResult:
    try:
        receipt = data['receipt']
        decision = data['decision']
        mode = data['enforcement_mode']
        execution = dict(payload['execution'])
        execution.setdefault('intent', 'push')
        UUID(data['tx_id'])
        crypto.decode(receipt['ed25519_signature'], 64)
        if (decision not in ('ALLOW','HARD_BLOCK','STEP_UP_HOLD') or
                mode not in ('ENFORCE','SHADOW','FAIL_OPEN_ON_TIMEOUT') or
                data['effective_action'] != ('ALLOW' if mode == 'SHADOW' else decision) or
                data['mandate'] != payload['mandate'] or data['execution'] != execution or
                any(data[k] != execution[k] for k in ('amount','payee_id','currency')) or
                receipt['event_type'] != 'PAYMENT_VERIFY' or receipt['decision'] != decision or
                type(data['risk_score']) is not int or not 0 <= data['risk_score'] <= 100 or
                not isinstance(data['reason_codes'],list) or not all(isinstance(r,str) for r in data['reason_codes'])):
            raise ValueError
        crypto.check_payload(data)
        unsigned = {k:v for k,v in receipt.items() if k not in ('receipt_hash','ed25519_signature')}
        if crypto.digest(unsigned) != receipt['receipt_hash']:
            raise KavachSignatureError('Receipt digest mismatch')
    except (KeyError, ValueError, AttributeError, TypeError) as exc:
        raise KavachUnavailableError('Malformed or unrelated payment response') from exc
    if strict:
        enforce(data)
    return cast(PaymentResult, data)


def _replay_path(tx_id: str) -> str:
    try:
        return _PAY + 'transactions/' + str(UUID(tx_id)) + '/replay'
    except (ValueError, AttributeError, TypeError) as exc:
        raise KavachValidationError('Invalid transaction ID') from exc


class _Base:
    verify_webhook_signature = staticmethod(crypto.verify_webhook_signature)

    def __init__(self, api_key: str, *, base_url: str, timeout_seconds: float = 5.0,
                 max_retries: int = 2, fail_closed: bool = True, jwks_ttl_seconds: int = 300,
                 transport: Any = None):
        if not api_key or not api_key.strip():
            raise KavachAuthError('API key required')
        url = httpx.URL(base_url)
        if (url.scheme not in ('https','http') or not url.host or url.userinfo or url.query or url.fragment
                or url.path.rstrip('/') not in ('','/api/v1')):
            raise KavachValidationError('Expected server origin or /api/v1 base')
        if url.scheme == 'http' and transport is None and url.host not in ('localhost','127.0.0.1','::1'):
            raise KavachValidationError('Use HTTPS outside loopback')
        if (type(max_retries) is not int or max_retries < 0 or type(fail_closed) is not bool
                or not math.isfinite(timeout_seconds) or timeout_seconds <= 0
                or not math.isfinite(jwks_ttl_seconds) or jwks_ttl_seconds < 0):
            raise KavachValidationError('Invalid client options')
        self.fail_closed = fail_closed
        self.max_retries = max_retries
        self.ttl = jwks_ttl_seconds
        self._expires = 0.0
        self._keys: Data | None = None
        self._api_key = api_key
        self._options = dict(base_url=url.copy_with(path='/'), timeout=timeout_seconds, transport=transport,
                             follow_redirects=False, trust_env=False)

    def guard_tool(self, **options: Any) -> Any:
        from .interceptors import guard_tool
        return guard_tool(self, **options)

    def _request(self, path: str, body: Data | None, token: str | None) -> dict[str, Any]:
        if body is None:
            return dict(method='GET', url=path)
        try:
            raw = json.dumps(body, allow_nan=False).encode()
        except (TypeError, ValueError) as exc:
            raise KavachValidationError('Invalid JSON payload') from exc
        return dict(method='POST', url=path, content=raw,
                    headers={'X-API-Key':self._api_key, 'Content-Type':'application/json',
                             'Idempotency-Key':token or str(uuid4())})

    def _cache(self, data: Data) -> None:
        keys = data.get('keys')
        if not isinstance(keys,list) or not keys or not all(isinstance(j,dict) and j.get('kid') for j in keys):
            raise KavachSignatureError('Invalid JWKS')
        self._keys = data
        self._expires = time.monotonic() + self.ttl

    def _needs_refresh(self, result: Data) -> bool:
        kid = crypto.receipt_body(result)['kid']
        return not self._keys or all(k['kid'] != kid for k in self._keys['keys'])

    def _fallback(self, exc: KavachUnavailableError, payload: Data) -> PaymentResult:
        if self.fail_closed or (exc.status is None and not isinstance(exc.__cause__, httpx.TransportError)):
            raise exc
        return cast(PaymentResult, dict(**payload,decision='ALLOW',effective_action='ALLOW',
            enforcement_mode='FAIL_OPEN_ON_TIMEOUT',reason_codes=['backend_unavailable'],receipt=None))


class KavachClient(_Base):
    def __init__(self, api_key: str, **options: Any):
        super().__init__(api_key, **options)
        self._http = httpx.Client(**self._options)

    def __enter__(self) -> 'KavachClient':
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def _send(self, path: str, body: Data | None = None, token: str | None = None) -> Data:
        request = self._request(path, body, token)
        # The mode update route has no backend idempotency cache.
        retries = 0 if path == _PAY+'policy' else self.max_retries
        for attempt in range(retries+1):
            try:
                response = self._http.request(**request)
                if response.status_code not in _RETRY or attempt == retries:
                    return _parse(response)
            except httpx.TransportError as exc:
                if attempt == retries:
                    raise KavachUnavailableError('KAVACH transport failure') from exc
            time.sleep(0.05 * 2**min(attempt, 5))
        raise KavachUnavailableError('Retries exhausted')

    def issue_mandate(self, intent: Data, *, idempotency_key: str | None = None) -> Data:
        return _issued(self._send(_PAY+'mandates/issue', intent, idempotency_key))

    def verify_payment(self, mandate: Data, execution: Data, *, idempotency_key: str | None = None,
                       enforce_decision: bool = True) -> PaymentResult:
        _validate_mandate(mandate)
        payload = dict(mandate=mandate, execution=execution)
        try:
            data = self._send(_PAY+'verify', payload, idempotency_key)
        except KavachUnavailableError as exc:
            return self._fallback(exc, payload)
        return _checked(data, payload, enforce_decision)

    def get_jwks(self, force_refresh: bool = False) -> Data:
        if force_refresh or self._keys is None or time.monotonic() >= self._expires:
            self._cache(self._send(_JWKS))
        assert self._keys is not None
        return copy.deepcopy(self._keys)

    def verify_receipt_offline(self, receipt: Data, jwks: Data | None = None) -> bool:
        if jwks is None:
            jwks = self.get_jwks(force_refresh=self._needs_refresh(receipt))
        return crypto.verify_receipt_offline(receipt, jwks)

    def update_policy(self, policy: Data) -> Data:
        return self._send(_PAY+'policy', policy)

    def replay_transaction(self, tx_id: str, policy: Data | None = None, **overrides: Any) -> Data:
        return self._send(_replay_path(tx_id), {**(policy or {}), **overrides})

    def simulate_policy(self, batch: Data | None = None, **fields: Any) -> Data:
        return self._send('/api/v1/policies/simulate', {**(batch or {}), **fields})


class AsyncKavachClient(_Base):
    def __init__(self, api_key: str, **options: Any):
        super().__init__(api_key, **options)
        self._http = httpx.AsyncClient(**self._options)

    async def __aenter__(self) -> 'AsyncKavachClient':
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _send(self, path: str, body: Data | None = None, token: str | None = None) -> Data:
        request = self._request(path, body, token)
        # The mode update route has no backend idempotency cache.
        retries = 0 if path == _PAY+'policy' else self.max_retries
        for attempt in range(retries+1):
            try:
                response = await self._http.request(**request)
                if response.status_code not in _RETRY or attempt == retries:
                    return _parse(response)
            except httpx.TransportError as exc:
                if attempt == retries:
                    raise KavachUnavailableError('KAVACH transport failure') from exc
            await asyncio.sleep(0.05 * 2**min(attempt, 5))
        raise KavachUnavailableError('Retries exhausted')

    async def issue_mandate(self, intent: Data, *, idempotency_key: str | None = None) -> Data:
        return _issued(await self._send(_PAY+'mandates/issue', intent, idempotency_key))

    async def verify_payment(self, mandate: Data, execution: Data, *, idempotency_key: str | None = None,
                       enforce_decision: bool = True) -> PaymentResult:
        _validate_mandate(mandate)
        payload = dict(mandate=mandate, execution=execution)
        try:
            data = await self._send(_PAY+'verify', payload, idempotency_key)
        except KavachUnavailableError as exc:
            return self._fallback(exc, payload)
        return _checked(data, payload, enforce_decision)

    async def get_jwks(self, force_refresh: bool = False) -> Data:
        if force_refresh or self._keys is None or time.monotonic() >= self._expires:
            self._cache(await self._send(_JWKS))
        assert self._keys is not None
        return copy.deepcopy(self._keys)

    async def verify_receipt_offline(self, receipt: Data, jwks: Data | None = None) -> bool:
        if jwks is None:
            jwks = await self.get_jwks(force_refresh=self._needs_refresh(receipt))
        return crypto.verify_receipt_offline(receipt, jwks)

    async def update_policy(self, policy: Data) -> Data:
        return await self._send(_PAY+'policy', policy)

    async def replay_transaction(self, tx_id: str, policy: Data | None = None, **overrides: Any) -> Data:
        return await self._send(_replay_path(tx_id), {**(policy or {}), **overrides})

    async def simulate_policy(self, batch: Data | None = None, **fields: Any) -> Data:
        return await self._send('/api/v1/policies/simulate', {**(batch or {}), **fields})
