"""KAVACH's local API. The only cloud path is the approved gateway."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, closing
import ipaddress
import json
import secrets
import sqlite3
import time
from functools import partial
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException

from app import db
from app.config import Settings
from app.core import audit, auth, policy
from app.core.crypto import b64url, key_id, load_or_create_key, public_bytes
from app.models.schemas import (AuthResponse, BenchmarkInput, Inspect, Login, PolicyImport,
                                RequestView, RestoreInput, Review, RoleSwitch, TamperInput, UserView)
from app.services.gateway import Gateway, WorkflowError


class APIError(Exception):
    def __init__(self, code: str, status: int, message: str = 'Request could not be completed', details=None):
        self.code, self.status, self.message, self.details = code, status, message, details or []


def _failure(code: str, status: int, request_id: str, message: str, details=None, headers=None):
    return JSONResponse(status_code=status, content={'error': {'code': code, 'message': message,
                        'request_id': request_id, 'details': details or []}}, headers=headers)


class RequestBoundary:
    """Bound bodies before JSON parsing and add security/correlation headers."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        request_id = str(uuid4())
        scope.setdefault('state', {})['request_id'] = request_id
        origin = next((value.decode('latin1') for key, value in scope.get('headers', []) if key.lower() == b'origin'), None)
        early_headers = {'X-Request-ID':request_id, 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
                         'X-Frame-Options':'DENY', 'Referrer-Policy':'no-referrer'}
        if origin and origin not in scope['app'].state.allowed_origins:
            response = _failure('FORBIDDEN', 403, request_id, 'Origin is not allowed', headers=early_headers)
            return await response(scope, receive, send)
        if origin:
            early_headers['Access-Control-Allow-Origin'] = origin
            early_headers['Vary'] = 'Origin'
        parts, total = [], 0
        while True:
            message = await receive()
            if message['type'] == 'http.disconnect':
                return
            chunk = message.get('body', b'')
            total += len(chunk)
            if total > 65536:
                response = _failure('BODY_TOO_LARGE', 413, request_id, 'Request body is too large', headers=early_headers)
                return await response(scope, receive, send)
            parts.append(chunk)
            if not message.get('more_body', False):
                break
        delivered = False
        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {'type': 'http.request', 'body': b''.join(parts), 'more_body': False}
        async def secured(message):
            if message['type'] == 'http.response.start':
                headers = list(message.get('headers', []))
                headers += [(b'x-request-id', request_id.encode()), (b'cache-control', b'no-store'),
                            (b'x-content-type-options', b'nosniff'), (b'x-frame-options', b'DENY'),
                            (b'referrer-policy', b'no-referrer')]
                message['headers'] = headers
            await send(message)
        return await self.app(scope, replay, secured)


def create_app(settings: Settings | None = None, *, classifier=None, cloud=None, cloud_ready=None) -> FastAPI:
    """Optional injected adapters exist for controlled tests, never HTTP selection."""
    settings = settings or Settings()
    limiter = auth.LoginLimiter()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from app.services import ollama_client, gemini_client
        from app.services.benchmarks import BenchmarkService
        from app.services.tamper import TamperLab

        db.initialize(settings.kavach_db_path)
        with db.transaction(settings.kavach_db_path) as conn:
            signing_key = load_or_create_key(settings.kavach_key_path, conn)
            existing = conn.execute('SELECT 1 FROM settings WHERE singleton=1').fetchone()
            integrity_ok = not existing or audit.verify_ledger(conn, signing_key.public_key())['valid']
            if existing and integrity_ok:
                try:
                    policy.get_active(conn, signing_key)
                except policy.PolicyError:
                    integrity_ok = False
            if integrity_ok:
                policy.seed_profiles(conn, signing_key)
                credentials = auth.seed_demo_users(conn, signing_key, enabled=settings.kavach_demo_mode)
            else:
                # Keep authentication and audit read/verify available for incident
                # investigation. All governance writes still verify the ledger.
                credentials = {}
        for email, password in credentials.items():
            print(f'Demo account {email}: {password}', flush=True)
        demo_token = secrets.token_urlsafe(32) if settings.kavach_demo_mode else ''
        if demo_token:
            print(f'Demo switch token: {demo_token}', flush=True)
        local_call = classifier if classifier is not None else partial(
            ollama_client.classify_sync, base_url=settings.ollama_base_url, model=settings.ollama_model,
            timeout_s=settings.ollama_timeout_s, allowed_hosts=tuple(settings.ollama_allowed_hosts.split(',')))
        cloud_call = cloud if cloud is not None else partial(
            gemini_client.generate_sync, api_key=settings.gemini_api_key.get_secret_value(),
            model=settings.gemini_model, timeout_s=settings.gemini_timeout_s)
        ready = cloud_ready if cloud_ready is not None else lambda: bool(settings.gemini_api_key.get_secret_value())
        gateway = Gateway(settings.kavach_db_path, signing_key, settings.jwt_secret_bytes,
                          classifier=local_call, cloud=cloud_call, cloud_ready=ready, ttl_seconds=settings.approval_ttl_s)
        if integrity_ok:
            gateway.recover()
        benchmarks = BenchmarkService(settings.kavach_db_path, signing_key, local_call)
        if integrity_ok:
            benchmarks.recover()
        tamper = TamperLab(settings.kavach_db_path, signing_key, settings.kavach_db_path.parent / 'tamper',
                           demo_enabled=settings.kavach_demo_mode, tamper_enabled=settings.kavach_enable_tamper_demo,
                           demo_token=demo_token)
        app.state.settings, app.state.key, app.state.gateway = settings, signing_key, gateway
        app.state.benchmarks, app.state.tamper, app.state.demo_token = benchmarks, tamper, demo_token

        async def sweep():
            while True:
                await asyncio.sleep(15)
                try:
                    await asyncio.to_thread(gateway.expire)
                    await asyncio.to_thread(tamper.sweep_expired)
                except (WorkflowError, sqlite3.Error):
                    # Mutations remain fail-closed; a later sweep can retry.
                    continue
        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            tamper.close()

    app = FastAPI(title='KAVACH AI', version='2.0', lifespan=lifespan)
    app.state.allowed_origins = set(settings.origin_list)
    app.add_middleware(CORSMiddleware, allow_origins=settings.origin_list, allow_credentials=False,
                       allow_methods=['GET','POST'], allow_headers=['Authorization','Content-Type','Idempotency-Key','X-Demo-Token'])
    app.add_middleware(RequestBoundary)

    @app.exception_handler(APIError)
    async def api_error(request: Request, exc: APIError):
        headers = {'WWW-Authenticate': 'Bearer'} if exc.status == 401 else None
        return _failure(exc.code, exc.status, request.state.request_id, exc.message, exc.details, headers)

    @app.exception_handler(WorkflowError)
    async def workflow_error(request: Request, exc: WorkflowError):
        return _failure(exc.code, exc.status, request.state.request_id, 'Request could not be completed')

    @app.exception_handler(auth.AuthError)
    async def auth_error(request: Request, exc: auth.AuthError):
        status = 429 if exc.code == 'RATE_LIMIT' else 403 if exc.code.startswith('DEMO_') else 401
        headers = {'Retry-After': str(exc.retry_after)} if status == 429 else {'WWW-Authenticate': 'Bearer'} if status == 401 else None
        return _failure(exc.code, status, request.state.request_id, 'Authentication failed', headers=headers)

    @app.exception_handler(policy.PolicyError)
    async def policy_error(request: Request, exc: policy.PolicyError):
        status = {'FORBIDDEN':403,'POLICY_NOT_FOUND':404,'POLICY_VERSION_EXISTS':409,
                  'UNSAFE_POLICY':422,'INVALID_YAML':400}.get(exc.code, 503)
        return _failure(exc.code, status, request.state.request_id, 'Policy request could not be completed')

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        errors = exc.errors()
        malformed = any(e.get('type') == 'json_invalid' for e in errors)
        details = [{'field': '.'.join(str(part) for part in e.get('loc', ()) if part != 'body'),
                    'issue': e.get('type', 'invalid')} for e in errors]
        return _failure('VALIDATION_ERROR', 400 if malformed else 422, request.state.request_id, 'Request validation failed', details)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        code = 'NOT_FOUND' if exc.status_code == 404 else 'METHOD_NOT_ALLOWED' if exc.status_code == 405 else 'REQUEST_ERROR'
        return _failure(code, exc.status_code, request.state.request_id, 'Request could not be completed')

    @app.exception_handler(Exception)
    async def unknown_error(request: Request, exc: Exception):
        return _failure('INTERNAL_ERROR', 503, request.state.request_id, 'Service unavailable')

    def current(request: Request, authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith('Bearer '):
            raise APIError('INVALID_TOKEN', 401, 'Authentication required')
        with closing(db.connect(settings.kavach_db_path)) as conn:
            return auth.authenticate_token(conn, settings.jwt_secret_bytes, authorization[7:])

    def roles(*allowed):
        def require(user=Depends(current)):
            if user['role'] not in allowed:
                raise APIError('FORBIDDEN', 403, 'Access denied')
            return user
        return require

    auditor = roles('AUDITOR')
    approver = roles('APPROVER')

    @app.get('/healthz')
    def healthz(request: Request):
        try:
            if not request.client or not ipaddress.ip_address(request.client.host).is_loopback:
                raise APIError('FORBIDDEN', 403, 'Access denied')
            with closing(db.connect(settings.kavach_db_path)) as conn:
                conn.execute('SELECT 1').fetchone()
            return {'status':'ok'}
        except ValueError as exc:
            raise APIError('FORBIDDEN', 403, 'Access denied') from exc

    @app.post('/api/v1/auth/login', response_model=AuthResponse)
    def login(body: Login, request: Request):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            return auth.login(conn, settings.jwt_secret_bytes, body.email, body.password,
                              request.client.host if request.client else '', limiter)

    @app.get('/api/v1/auth/me', response_model=UserView)
    def me(user=Depends(current)):
        return user

    @app.get('/api/v1/health')
    def health(user=Depends(current)):
        from app.services.ollama_client import health as ollama_health
        local_status = asyncio.run(ollama_health(base_url=settings.ollama_base_url, model=settings.ollama_model,
                                                allowed_hosts=tuple(settings.ollama_allowed_hosts.split(','))))
        with closing(db.connect(settings.kavach_db_path)) as conn:
            result = audit.verify_ledger(conn, app.state.key.public_key())
            try:
                active = policy.get_active(conn, app.state.key) if result['valid'] else None
            except policy.PolicyError:
                active = None
            last = conn.execute("SELECT state,updated_at_ms FROM requests WHERE cloud_attempted=1 AND state IN ('COMPLETED','BLOCKED_OUTPUT_GUARDRAIL','CLOUD_ERROR') ORDER BY updated_at_ms DESC,id DESC LIMIT 1").fetchone()
        return {'fastapi':'ONLINE' if active else 'DEGRADED', 'ollama':{'status':local_status,'model':settings.ollama_model},
                'gemini':{'configuration':'CONFIGURED' if settings.gemini_api_key.get_secret_value() else 'MISSING',
                          'last_attempt':('SUCCESS' if last['state'] == 'COMPLETED' else 'ERROR') if last else 'NOT_RUN',
                          'last_attempt_at_ms':last['updated_at_ms'] if last else None,'model':settings.gemini_model},
                'audit':{'status':'VERIFIED' if result['valid'] else 'TAMPERED','verified_entries':result['verified_entries']},
                'active_policy_id':active['id'] if active else None,'demo_mode':settings.kavach_demo_mode,
                'tamper_demo_enabled':settings.kavach_enable_tamper_demo,'server_time_ms':time.time_ns() // 1_000_000}

    @app.post('/api/v1/auth/demo-switch', response_model=AuthResponse)
    def switch(body: RoleSwitch, request: Request, user=Depends(current), x_demo_token: str = Header(default='')):
        with db.transaction(settings.kavach_db_path) as conn:
            return auth.demo_switch(conn, app.state.key, settings.jwt_secret_bytes, user['id'], body.role,
                                    demo_enabled=settings.kavach_demo_mode, demo_token=x_demo_token,
                                    expected_demo_token=app.state.demo_token,
                                    client_host=request.client.host if request.client else '')

    @app.post('/api/v1/gateway/inspect', response_model=RequestView)
    @app.post('/v1/gateway/inspect-and-route', response_model=RequestView)
    def inspect(body: Inspect, response: Response, user=Depends(current), idempotency_key: str = Header(alias='Idempotency-Key')):
        result, replayed = app.state.gateway.inspect(user['id'], body.text, idempotency_key)
        response.status_code = 200 if replayed else 201
        return result

    @app.get('/api/v1/gateway/requests')
    def requests_list(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(current)):
        app.state.gateway.expire()
        with closing(db.connect(settings.kavach_db_path)) as conn:
            where, args = (' WHERE submitter_id=?', (user['id'],)) if user['role'] == 'EMPLOYEE' else ('', ())
            total = conn.execute('SELECT COUNT(*) FROM requests' + where, args).fetchone()[0]
            rows = conn.execute('SELECT * FROM requests' + where + ' ORDER BY created_at_ms DESC,id LIMIT ? OFFSET ?', args + (limit,offset)).fetchall()
            return {'items':[app.state.gateway._view(conn, row) for row in rows], 'total':total, 'offset':offset, 'limit':limit}

    @app.get('/api/v1/gateway/requests/{request_id}', response_model=RequestView)
    def request_detail(request_id: str, user=Depends(current)):
        return app.state.gateway.get_request(user['id'], request_id)

    @app.get('/api/v1/approvals')
    def pending(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(approver)):
        return app.state.gateway.pending(user['id'], offset, limit)

    @app.post('/api/v1/approvals/{request_id}/decision', response_model=RequestView)
    def decide(request_id: str, body: Review, user=Depends(approver)):
        return app.state.gateway.decide(user['id'], request_id, body.approve, body.note)

    @app.get('/api/v1/policies/active')
    def active(user=Depends(current)):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            return policy.get_active(conn, app.state.key)

    @app.get('/api/v1/policies')
    def policies(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(auditor)):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            total = conn.execute('SELECT COUNT(*) FROM policies').fetchone()[0]
            rows = conn.execute('SELECT id FROM policies ORDER BY created_at_ms,id LIMIT ? OFFSET ?', (limit,offset)).fetchall()
            return {'items':[policy.get_policy(conn, app.state.key, row['id']) for row in rows], 'total':total,'offset':offset,'limit':limit}

    @app.post('/api/v1/policies', status_code=201)
    def create_policy(body: policy.PolicyDocument, user=Depends(auditor)):
        with db.transaction(settings.kavach_db_path) as conn:
            return policy.create_policy(conn, app.state.key, user['id'], body.model_dump(mode='json'))

    @app.post('/api/v1/policies/import', status_code=201)
    def import_policy(body: PolicyImport, user=Depends(auditor)):
        document = policy.import_yaml(body.yaml_text)
        with db.transaction(settings.kavach_db_path) as conn:
            return policy.create_policy(conn, app.state.key, user['id'], document)

    @app.post('/api/v1/policies/{policy_id}/activate')
    def activate(policy_id: str, body: dict, user=Depends(auditor)):
        if body:
            raise APIError('VALIDATION_ERROR', 422, 'Request validation failed')
        return policy.activate_policy(settings.kavach_db_path, app.state.key, user['id'], policy_id)

    @app.get('/api/v1/audit/public-key')
    def audit_key(user=Depends(auditor)):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            ledger_id = conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()['ledger_id']
        public = app.state.key.public_key()
        return {'algorithm':'Ed25519','key_id':key_id(public),'public_key_b64url':b64url(public_bytes(public)),'ledger_id':ledger_id}

    @app.get('/api/v1/audit/verify')
    def verify(user=Depends(auditor)):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            return audit.verify_ledger(conn, app.state.key.public_key())

    @app.get('/api/v1/audit/export')
    def export(user=Depends(auditor)):
        with closing(db.connect(settings.kavach_db_path)) as conn:
            ledger_id = conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()['ledger_id']
            try:
                bundle = audit.export_bundle(conn, app.state.key, ledger_id)
            except ValueError as exc:
                raise APIError('AUDIT_INTEGRITY_FAILURE', 409, 'Audit integrity verification failed') from exc
        return JSONResponse(bundle, headers={'Content-Disposition':'attachment; filename="kavach-audit.json"'})

    @app.get('/api/v1/audit')
    def audit_list(cursor: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100),
                   request_id: str | None = None, event_type: str | None = None, user=Depends(auditor)):
        filters, args = ['seq > ?'], [cursor]
        if request_id is not None:
            filters.append('request_id = ?'); args.append(request_id)
        if event_type is not None:
            filters.append('event_type = ?'); args.append(event_type)
        clause = ' AND '.join(filters)
        with closing(db.connect(settings.kavach_db_path)) as conn:
            total = conn.execute('SELECT COUNT(*) FROM audit_ledger WHERE ' + clause, args).fetchone()[0]
            rows = conn.execute('SELECT * FROM audit_ledger WHERE ' + clause + ' ORDER BY seq LIMIT ?', args + [limit+1]).fetchall()
        more, rows = len(rows) > limit, rows[:limit]
        return {'items':[{**json.loads(row['canonical_body']), 'receipt_hash':row['receipt_hash'], 'ed25519_signature':row['ed25519_signature']} for row in rows],
                'total':total, 'next_cursor':rows[-1]['seq'] if more and rows else None}

    @app.get('/api/v1/audit/{seq}')
    def audit_detail(seq: int, user=Depends(auditor)):
        if seq < 1:
            raise APIError('VALIDATION_ERROR', 422, 'Request validation failed')
        with closing(db.connect(settings.kavach_db_path)) as conn:
            row = conn.execute('SELECT * FROM audit_ledger WHERE seq=?', (seq,)).fetchone()
        if row is None:
            raise APIError('RECEIPT_NOT_FOUND', 404, 'Receipt not found')
        return {**json.loads(row['canonical_body']), 'receipt_hash':row['receipt_hash'], 'ed25519_signature':row['ed25519_signature']}

    @app.get('/api/v1/gateway/fixtures')
    def fixture_list(user=Depends(current)):
        from app.services.fixtures import fixtures
        return {'items':fixtures()}

    @app.post('/api/v1/benchmarks/run', status_code=201)
    def run_benchmark(body: BenchmarkInput, user=Depends(auditor)):
        return app.state.benchmarks.start(user['id'], body.fixture_ids)

    @app.get('/api/v1/benchmarks/runs')
    def benchmark_list(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(auditor)):
        return app.state.benchmarks.list(user['id'], offset, limit)

    @app.get('/api/v1/benchmarks/runs/{run_id}')
    def benchmark_detail(run_id: str, user=Depends(auditor)):
        return app.state.benchmarks.detail(user['id'], run_id)

    @app.get('/api/v1/telemetry/summary')
    def telemetry(user=Depends(auditor)):
        from app.services.telemetry import summary
        return summary(settings.kavach_db_path, user['id'])

    @app.post('/api/v1/demo/simulate-tamper', status_code=201)
    def tamper(body: TamperInput, request: Request, user=Depends(auditor), x_demo_token: str = Header(default='')):
        return app.state.tamper.simulate(user['id'], x_demo_token, request.client.host if request.client else '', body.seq, body.mode)

    @app.post('/api/v1/demo/restore-tamper')
    def restore(body: RestoreInput, request: Request, user=Depends(auditor), x_demo_token: str = Header(default='')):
        return app.state.tamper.restore(user['id'], x_demo_token, request.client.host if request.client else '', body.session_id)

    return app


_default_app: FastAPI | None = None


async def app(scope, receive, send):
    """Lazy ASGI entry point: configuration is read when the server starts."""
    global _default_app
    if _default_app is None:
        _default_app = create_app()
    await _default_app(scope, receive, send)


