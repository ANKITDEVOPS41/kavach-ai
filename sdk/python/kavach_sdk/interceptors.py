"""Host-owned authorization for Python tools, provider calls and MCP tools/call."""
from __future__ import annotations

import inspect
import json
import re
from collections.abc import Iterable
from decimal import Decimal, InvalidOperation
from functools import wraps
from typing import Any, Callable

from .client import AsyncKavachClient, Data, KavachClient, enforce
from .exceptions import KavachError, KavachValidationError

_PROTECTED = frozenset({'transfer_funds','issue_refund','checkout_order','provision_compute'})
_RESERVED = {'mandate','mandate_provider','api_key','bypass','enforcement_mode','policy',
             'authorization','fail_closed','verify_receipt','enforce_decision','tenant_id','credentials'}
Client = KavachClient | AsyncKavachClient
Provider = Data | Callable[[], Any]


def _checked_pairs(pairs: Iterable[tuple[str, Any]]) -> Data:
    seen = set()
    result = {}
    for key, value in pairs:
        if not isinstance(key, str):
            raise KavachValidationError('Expected a tool argument object')
        name = key.strip().lower()
        if name in _RESERVED or name in seen:
            raise KavachValidationError('Reserved control parameter rejected')
        seen.add(name)
        result[key] = value
    return result


def _clean(args: Data) -> Data:
    if not isinstance(args, dict):
        raise KavachValidationError('Expected a tool argument object')
    return _checked_pairs(args.items())


def _normalize(args: Data, names: tuple[str,str,str,str]) -> Data:
    amount, payee, currency, direction = names
    if len(set(names)) != 4 or set(names) & _RESERVED:
        raise KavachValidationError('Invalid argument mapping')
    raw = args.get(amount)
    if type(raw) not in (int,str,Decimal) or not re.fullmatch(r'[0-9]{1,9}(\.[0-9]{1,2})?', str(raw)):
        raise KavachValidationError('Use a positive decimal string, integer or Decimal')
    try:
        value = Decimal(raw)
        if not value.is_finite() or not 0 < value <= 100_000_000:
            raise KavachValidationError('Amount out of range')
    except InvalidOperation as exc:
        raise KavachValidationError('Invalid amount') from exc
    recipient, unit = args.get(payee), args.get(currency)
    if not isinstance(recipient,str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9:@._-]{1,119}', recipient.strip()):
        raise KavachValidationError('Invalid payee')
    if not isinstance(unit,str) or unit.strip().upper() not in ('INR','USD'):
        raise KavachValidationError('Invalid currency')
    if direction in args and args[direction] not in ('push','collect'):
        raise KavachValidationError('Invalid direction')
    args.update({amount:value, payee:recipient.strip(), currency:unit.strip().upper()})
    return args


def _execution(args: Data, names: tuple[str,str,str,str], mandate: Data, rail: str) -> Data:
    if not isinstance(mandate,dict) or mandate.get('protocol') != rail or not mandate.get('cart_hash'):
        raise KavachValidationError('Host mandate missing or wrong rail')
    amount, payee, currency, direction = names
    value = args[amount]
    return dict(amount=int(value) if value == int(value) else float(value), payee_id=args[payee],
                currency=args[currency], cart_hash=mandate['cart_hash'], intent=args.get(direction,'push'))


def _release(result: Data, mandate: Data, execution: Data) -> None:
    enforce(result)
    # Local invariants also apply when the host explicitly enables fail-open.
    try:
        if (any(execution[k] != mandate[k] for k in ('currency','payee_id','intent','cart_hash'))
                or Decimal(str(execution['amount'])) > Decimal(str(mandate['max_amount']))):
            raise KavachValidationError('Execution outside mandate')
    except (InvalidOperation, KeyError) as exc:
        raise KavachValidationError('Malformed mandate') from exc


def guard_tool(client: Client, *, mandate_provider: Provider, rail: str,
               amount_arg: str = 'amount', payee_arg: str = 'payee_id',
               currency_arg: str = 'currency', intent_arg: str = 'intent',
               verify_receipt: bool = False) -> Callable[..., Any]:
    names = (amount_arg,payee_arg,currency_arg,intent_arg)

    def decorate(tool: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(tool)
        extra = next((p.name for p in signature.parameters.values() if p.kind == p.VAR_KEYWORD), None)

        def bind(args: tuple[Any,...], kwargs: Data) -> tuple[inspect.BoundArguments,Data]:
            try:
                bound = signature.bind(*args, **_clean(kwargs))
            except TypeError as exc:
                raise KavachValidationError('Invalid tool arguments') from exc
            bound.apply_defaults()
            fields = dict(bound.arguments)
            if extra:
                fields.update(fields.pop(extra))
            normalized = _normalize(_clean(fields), names)
            for name in names[:3]:
                if name in bound.arguments:
                    bound.arguments[name] = normalized[name]
                elif extra:
                    bound.arguments[extra][name] = normalized[name]
            return bound, normalized

        def resolve() -> Any:
            return mandate_provider() if callable(mandate_provider) else mandate_provider

        if inspect.iscoroutinefunction(tool):
            @wraps(tool)
            async def async_guard(*args: Any, **kwargs: Any) -> Any:
                bound, fields = bind(args, kwargs)
                mandate = resolve()
                if inspect.isawaitable(mandate):
                    mandate = await mandate
                execution = _execution(fields, names, mandate, rail)
                if isinstance(client, AsyncKavachClient):
                    result = await client.verify_payment(mandate, execution, enforce_decision=False)
                    if verify_receipt:
                        await client.verify_receipt_offline(dict(result))
                else:
                    import asyncio
                    result = await asyncio.to_thread(client.verify_payment, mandate, execution, enforce_decision=False)
                    if verify_receipt:
                        await asyncio.to_thread(client.verify_receipt_offline, dict(result))
                _release(dict(result), mandate, execution)
                return await tool(*bound.args, **bound.kwargs)
            return async_guard

        if isinstance(client, AsyncKavachClient):
            raise TypeError('Use an async function with AsyncKavachClient')

        @wraps(tool)
        def sync_guard(*args: Any, **kwargs: Any) -> Any:
            bound, fields = bind(args, kwargs)
            mandate = resolve()
            execution = _execution(fields, names, mandate, rail)
            result = client.verify_payment(mandate, execution, enforce_decision=False)
            if verify_receipt:
                client.verify_receipt_offline(dict(result))
            _release(dict(result), mandate, execution)
            return tool(*bound.args, **bound.kwargs)
        return sync_guard
    return decorate


def _refusal(exc: KavachError) -> Data:
    return dict(decision=getattr(exc,'decision','HARD_BLOCK'), reason_codes=getattr(exc,'reason_codes',[exc.code]),
                risk_score=getattr(exc,'risk_score',None), receipt_id=getattr(exc,'receipt_id',None),
                approval_id=getattr(exc,'approval_id',None), receipt=getattr(exc,'receipt',None))


def _field(block: Any, name: str) -> Any:
    return block.get(name) if isinstance(block,dict) else getattr(block, name, None)


def _tool_args(args: Any, options: Data) -> Data:
    if isinstance(args,str):
        try:
            # Reject duplicate JSON fields before a dict can discard them.
            args = json.loads(args, object_pairs_hook=_checked_pairs)
        except (ValueError,RecursionError) as exc:
            raise KavachValidationError('Invalid tool JSON') from exc
    fields = _clean(args)
    allowed = {options.get(k+'_arg', v) for k,v in (
        ('amount','amount'),('payee','payee_id'),('currency','currency'),('intent','intent'))}
    if fields.keys() - allowed:
        raise KavachValidationError('Unexpected argument in protected payment tool')
    return fields


def guard_openai_tool_call(client: KavachClient, tool_call: Any, handler: Callable[..., Any], **options: Any) -> Data:
    try:
        args = _tool_args(_field(_field(tool_call,'function'),'arguments'), options)
        content = guard_tool(client, **options)(handler)(**args)
    except KavachError as exc:
        content = _refusal(exc)
    return {'role':'tool', 'tool_call_id':_field(tool_call,'id'), 'content':json.dumps(content, default=str)}


def guard_anthropic_tool_use(client: KavachClient, tool_use: Any, handler: Callable[..., Any], **options: Any) -> Data:
    try:
        args = _tool_args(_field(tool_use,'input'), options)
        content = guard_tool(client, **options)(handler)(**args)
        error = False
    except KavachError as exc:
        content, error = _refusal(exc), True
    return {'type':'tool_result', 'tool_use_id':_field(tool_use,'id'), 'is_error':error,
            'content':json.dumps(content, default=str)}


class MCPPaymentGuard:
    """Stateless MCP 2026-07-28 tools/call interceptor."""
    def __init__(self, client: KavachClient, *, mandate_provider: Provider, rail: str,
                 protected_tools: frozenset[str] = _PROTECTED, **options: Any):
        self.client = client
        self.tools = frozenset(protected_tools)
        self.options = dict(options, mandate_provider=mandate_provider, rail=rail)

    def handle(self, request: Data, downstream: Callable[[Data],Any]) -> Any:
        if request.get('method') != 'tools/call':
            return downstream(request)
        params = request.get('params')
        try:
            if not isinstance(params,dict) or not isinstance(params.get('name'), str):
                raise KavachValidationError('Invalid tools/call parameters')
            if params['name'] not in self.tools:
                return downstream(request)
            fields = _tool_args(params.get('arguments'), self.options)

            @guard_tool(self.client, **self.options)
            def release(**args: Any) -> Any:
                # Decimal strings preserve cents across the JSON-RPC boundary.
                clean = {k:str(v) if isinstance(v,Decimal) else v for k,v in args.items()}
                return downstream({**request, 'params':{**params,'arguments':clean}})
            return release(**fields)
        except KavachError as exc:
            refusal = _refusal(exc)
            return {'jsonrpc':'2.0','id':request.get('id'), 'result':{
                'resultType':'complete','isError':True,'structuredContent':refusal,
                'content':[{'type':'text','text':json.dumps(refusal)}]}}
