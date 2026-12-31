"""KAVACH's local API. The only cloud path is the approved gateway."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, closing
import ipaddress
import json
import os
import re
import secrets
import threading
import sqlite3
import time
from functools import partial
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from app import db, enterprise, observability, webhooks
from app.config import REPO_ROOT, Settings
from app.core import audit, auth, crypto, merkle, policy
from app.core.crypto import b64url, key_id, load_or_create_key, public_bytes
from app.models.schemas import (AuthResponse, BenchmarkInput, Inspect, Login, PolicyImport,
                                RequestView, RestoreInput, Review, RoleSwitch, TamperInput, UserView)
from app.services.gateway import Gateway, WorkflowError


def _cached_probe(probe):
    """Share one successful probe per five seconds across worker threads."""
    lock = threading.Lock()
    expires = 0.0
    result = None

    def read():
        nonlocal expires, result
        with lock:
            if time.monotonic() >= expires:
                result = probe()
                expires = time.monotonic() + 5
            return result
    return read


def _loopback(request: Request) -> bool:
    try:
        return bool(request.client and ipaddress.ip_address(request.client.host).is_loopback)
    except ValueError:
        return False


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
        state = scope['app'].state
        if (origin and origin not in state.allowed_origins
                and not (state.origin_pattern and state.origin_pattern.fullmatch(origin))):
            response = _failure('FORBIDDEN', 403, request_id, 'Origin is not allowed', headers=early_headers)
            return await response(scope, receive, send)
        if origin:
            early_headers['Access-Control-Allow-Origin'] = origin
            early_headers['Vary'] = 'Origin'
        parts, total = [], 0
        limit = 2 * 1024 * 1024 if scope['path'] == '/api/v1/policies/simulate' else 65536
        while True:
            message = await receive()
            if message['type'] == 'http.disconnect':
                return
            chunk = message.get('body', b'')
            total += len(chunk)
            if total > limit:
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
    database = settings.database
    from app.payments import expire_holds, init_payments, register_payments
    limiter = auth.LoginLimiter()
    # Anonymous judge roles must never spend an operator's cloud credentials.
    cloud_secret = '' if settings.kavach_demo_mode else settings.gemini_api_key.get_secret_value().strip()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from app.adapters.classifier import build_classifier
        from app.services import gemini_client
        from app.services.benchmarks import BenchmarkService
        from app.services.tamper import TamperLab

        db.initialize(database)
        with db.transaction(database) as conn:
            signing_key = load_or_create_key(settings.kavach_key_path, conn)
            existing = conn.execute('SELECT 1 FROM settings WHERE singleton=1').fetchone()
            integrity_ok = not existing or audit.verify_ledger(conn, signing_key.public_key())['valid']
            if existing and integrity_ok:
                try:
                    policy.get_active(conn, signing_key)
                except policy.PolicyError:
                    integrity_ok = False
            if integrity_ok:
                db.extend_audit_events(conn)
                init_payments(conn)
                policy.seed_profiles(conn, signing_key)
                auth.seed_demo_users(conn, signing_key, enabled=settings.kavach_demo_mode)
        demo_token = secrets.token_urlsafe(32) if settings.kavach_demo_mode else ''
        local_call = classifier if classifier is not None else build_classifier(settings)
        cloud_call = cloud if cloud is not None else partial(
            gemini_client.generate_sync, api_key=cloud_secret,
            model=settings.gemini_model, timeout_s=settings.gemini_timeout_s)
        ready = cloud_ready if cloud_ready is not None else lambda: bool(cloud_secret)
        gateway = Gateway(database, signing_key, settings.jwt_secret_bytes,
                          classifier=local_call, cloud=cloud_call, cloud_ready=ready, ttl_seconds=settings.approval_ttl_s)
        if integrity_ok:
            gateway.recover()
        benchmarks = BenchmarkService(database, signing_key, local_call)
        if integrity_ok:
            benchmarks.recover()
        tamper_path = database if settings.kavach_enable_tamper_demo else settings.kavach_db_path
        tamper = TamperLab(tamper_path, signing_key, tamper_path.parent / 'tamper',
                           demo_enabled=settings.kavach_demo_mode, tamper_enabled=settings.kavach_enable_tamper_demo,
                           demo_token=demo_token)
        app.state.database = database
        app.state.settings, app.state.key, app.state.gateway = settings, signing_key, gateway
        app.state.benchmarks, app.state.tamper, app.state.demo_token = benchmarks, tamper, demo_token
        if not integrity_ok and not settings.kavach_demo_mode:
            enterprise.alert_tamper(database, signing_key)

        async def sweep():
            while True:
                await asyncio.sleep(15)
                try:
                    await asyncio.to_thread(gateway.recover)
                    await asyncio.to_thread(benchmarks.recover)
                    await asyncio.to_thread(gateway.expire)
                    await asyncio.to_thread(expire_holds, database, signing_key)
                    await asyncio.to_thread(tamper.sweep_expired)
                except (WorkflowError, policy.PolicyError, sqlite3.Error, audit.AuditCapacityReached) as exc:
                    # Mutations remain fail-closed; a later sweep can retry.
                    if getattr(exc, 'code', None) == 'AUDIT_INTEGRITY_FAILURE' and not settings.kavach_demo_mode:
                        try:
                            await asyncio.to_thread(enterprise.alert_tamper, database, signing_key)
                        except sqlite3.Error:
                            pass
                    continue
        tasks = [asyncio.create_task(sweep())]
        if not settings.kavach_demo_mode:
            tasks.append(asyncio.create_task(webhooks.worker(database)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            tamper.close()

    app = FastAPI(title='KAVACH AI', version='3.0', lifespan=lifespan)
    origins = settings.origin_list
    if settings.kavach_serve_frontend:
        render_origin = os.getenv('RENDER_EXTERNAL_URL', '').rstrip('/')
        if re.fullmatch(r'https://[a-zA-Z0-9-]+\.onrender\.com', render_origin):
            origins.append(render_origin)
        if not settings.kavach_allow_container_bind:
            origins.extend(f'http://{host}:{settings.kavach_port}' for host in ('localhost', '127.0.0.1'))
    app.state.allowed_origins = set(origins)
    previews = r'https://[a-zA-Z0-9-]+\.vercel\.app' if settings.kavach_allow_vercel_previews else None
    app.state.origin_pattern = re.compile(previews) if previews else None
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_origin_regex=previews, allow_credentials=False,
                       allow_methods=['GET','POST'], allow_headers=['Authorization','Content-Type','Idempotency-Key','X-Demo-Token','X-API-Key'],
                       expose_headers=['X-Request-ID'])
    app.add_middleware(RequestBoundary)
    app.add_middleware(observability.RequestLog)

    @app.exception_handler(audit.AuditCapacityReached)
    async def capacity_error(request: Request, exc: audit.AuditCapacityReached):
        return _failure('CAPACITY_REACHED', 503, request.state.request_id, 'Audit ledger capacity reached')

    @app.exception_handler(APIError)
    async def api_error(request: Request, exc: APIError):
        headers = {'WWW-Authenticate': 'Bearer'} if exc.status == 401 else None
        return _failure(exc.code, exc.status, request.state.request_id, exc.message, exc.details, headers)

    @app.exception_handler(WorkflowError)
    async def workflow_error(request: Request, exc: WorkflowError):
        if exc.code == 'AUDIT_INTEGRITY_FAILURE' and not settings.kavach_demo_mode:
            await asyncio.to_thread(enterprise.alert_tamper, database, app.state.key)
        return _failure(exc.code, exc.status, request.state.request_id, 'Request could not be completed')

    @app.exception_handler(auth.AuthError)
    async def auth_error(request: Request, exc: auth.AuthError):
        status = 429 if exc.code == 'RATE_LIMIT' else 403 if exc.code.startswith('DEMO_') else 401
        headers = {'Retry-After': str(exc.retry_after)} if status == 429 else {'WWW-Authenticate': 'Bearer'} if status == 401 else None
        return _failure(exc.code, status, request.state.request_id, 'Authentication failed', headers=headers)

    @app.exception_handler(policy.PolicyError)
    async def policy_error(request: Request, exc: policy.PolicyError):
        if exc.code == 'AUDIT_INTEGRITY_FAILURE' and not settings.kavach_demo_mode:
            await asyncio.to_thread(enterprise.alert_tamper, database, app.state.key)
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
        return _failure('INTERNAL_ERROR', 503, request.state.request_id, 'Service unavailable',
                        headers={'X-Request-ID':request.state.request_id, 'Cache-Control':'no-store'})

    def current(request: Request, authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith('Bearer '):
            raise APIError('INVALID_TOKEN', 401, 'Authentication required')
        with closing(db.connect(database)) as conn:
            user = auth.authenticate_token(conn, settings.jwt_secret_bytes, authorization[7:])
            if user['is_demo'] != settings.kavach_demo_mode or (user['is_demo'] and not demo_available(conn)):
                raise APIError('DEMO_DISABLED', 403, 'Demo access is disabled')
            return user

    def demo_available(conn):
        return settings.kavach_demo_mode and not conn.execute(
            'SELECT 1 FROM users WHERE is_demo=0 LIMIT 1').fetchone()

    def roles(*allowed):
        def require(user=Depends(current)):
            if user['role'] not in allowed:
                raise APIError('FORBIDDEN', 403, 'Access denied')
            return user
        return require

    auditor = roles('AUDITOR')
    approver = roles('APPROVER')

    def scoped(scope, *, jwt_role=None, api_only=False, sandbox_only=False):
        def require(request: Request, authorization: str | None = Header(None), x_api_key: str | None = Header(None)):
            if x_api_key is not None and authorization is not None:
                raise APIError('AMBIGUOUS_AUTH', 401)
            if x_api_key is not None or (authorization or '').startswith('Bearer kv_'):
                if settings.kavach_demo_mode:
                    raise APIError('DEMO_ISOLATED', 403)
                with closing(db.connect(database)) as conn:
                    return enterprise.authenticate(conn, x_api_key if x_api_key is not None else authorization[7:], scope)
            if api_only:
                raise APIError('API_KEY_REQUIRED', 401)
            user = current(request, authorization)
            if sandbox_only and not user['is_demo']:
                raise APIError('FORBIDDEN', 403)
            if jwt_role and user['role'] != jwt_role:
                raise APIError('FORBIDDEN', 403)
            return dict(user, tenant_id='sandbox' if user['is_demo'] else 'local',
                        issuer_id=user['id'], mode='ENFORCE')
        return require

    audit_reader = scoped('audit:read', jwt_role='AUDITOR')
    register_payments(app, scoped)

    def revision(response: Response):
        commit = os.getenv('RENDER_GIT_COMMIT', '')
        if re.fullmatch('[0-9a-f]{40}', commit):
            response.headers['X-Kavach-Revision'] = commit

    @app.get('/.well-known/jwks.json')
    def jwks(response: Response):
        revision(response)
        return crypto.jwks(app.state.key)

    @app.get('/metrics', response_class=Response)
    def prometheus(user=Depends(audit_reader)):
        with closing(db.connect(database)) as conn:
            return Response(observability.metrics(conn, user['tenant_id']), media_type='text/plain; version=0.0.4')

    @_cached_probe
    def database_probe():
        with closing(db.connect(database)) as conn:
            conn.execute('SELECT singleton FROM settings').fetchone()
        return {'status': 'ok'}

    @app.get('/healthz')
    def healthz(request: Request, response: Response):
        if not settings.kavach_allow_container_bind and not _loopback(request):
            raise APIError('FORBIDDEN', 403, 'Access denied')
        revision(response)
        return database_probe()

    @app.get('/api/v1/auth/demo-status')
    def demo_status(request: Request):
        with closing(db.connect(database)) as conn:
            enabled = demo_available(conn)
        return {'enabled': enabled, 'tamper_enabled': enabled and settings.kavach_enable_tamper_demo and _loopback(request)}

    @app.post('/api/v1/auth/demo-launch')
    def demo_launch(body: RoleSwitch, request: Request):
        if not settings.kavach_demo_mode:
            raise APIError('DEMO_DISABLED', 403, 'Demo access is disabled')
        with db.transaction(database) as conn:
            # Never offer anonymous role selection on a mixed real/demo ledger.
            if not demo_available(conn):
                raise APIError('DEMO_DISABLED', 403, 'Use a dedicated demo database')
            row = conn.execute('SELECT id,email,role,is_demo FROM users WHERE role=? AND email=? AND enabled=1 AND is_demo=1',
                               (body.role, auth.DEMO_IDENTITIES[body.role])).fetchone()
            if not row:
                raise APIError('DEMO_DISABLED', 403, 'Demo identity unavailable')
            policy.require_valid_audit(conn, app.state.key)
            audit.append_receipt(conn, app.state.key, event_type='DEMO_ROLE_SWITCH',
                                 actor_id=row['id'], actor_role=body.role, reason_codes=['demo_launch'])
            user = dict(row)
            user['is_demo'] = True
            return {'user': user, 'access_token': auth.issue_token(settings.jwt_secret_bytes, user),
                    'token_type': 'bearer', 'expires_in': 900,
                    'demo_token': app.state.demo_token if _loopback(request) else ''}

    @app.post('/api/v1/auth/login', response_model=AuthResponse)
    def login(body: Login, request: Request):
        with closing(db.connect(database)) as conn:
            session = auth.login(conn, settings.jwt_secret_bytes, body.email, body.password,
                                 request.client.host if request.client else '', limiter)
            if session['user']['is_demo'] != settings.kavach_demo_mode or (session['user']['is_demo'] and not demo_available(conn)):
                raise APIError('DEMO_DISABLED', 403, 'Demo access is disabled')
            return session

    @app.get('/api/v1/auth/me', response_model=UserView)
    def me(user=Depends(current)):
        return user

    @_cached_probe
    def service_probe():
        from app.services.ollama_client import health as ollama_health
        local_status = 'DISABLED'
        if settings.kavach_classifier_mode != 'deterministic' or classifier is not None:
            local_status = asyncio.run(ollama_health(base_url=settings.ollama_base_url, model=settings.ollama_model,
                                                    allowed_hosts=tuple(settings.ollama_allowed_hosts.split(','))))
        with closing(db.connect(database)) as conn:
            result = audit.verify_ledger(conn, app.state.key.public_key())
            try:
                active = policy.get_active(conn, app.state.key) if result['valid'] else None
            except policy.PolicyError:
                active = None
            last = conn.execute("SELECT state,updated_at_ms FROM requests WHERE cloud_attempted=1 AND state IN ('COMPLETED','BLOCKED_OUTPUT_GUARDRAIL','CLOUD_ERROR') ORDER BY updated_at_ms DESC,id DESC LIMIT 1").fetchone()
        return {'fastapi':'ONLINE' if active else 'DEGRADED', 'ollama':{'status':local_status,'model':settings.ollama_model},
                'gemini':{'configuration':'CONFIGURED' if cloud_secret else 'MISSING',
                          'last_attempt':('SUCCESS' if last['state'] == 'COMPLETED' else 'ERROR') if last else 'NOT_RUN',
                          'last_attempt_at_ms':last['updated_at_ms'] if last else None,'model':settings.gemini_model},
                'audit':{'status':'VERIFIED' if result['valid'] else 'TAMPERED','verified_entries':result['verified_entries']},
                'active_policy_id':active['id'] if active else None,'demo_mode':settings.kavach_demo_mode,
                'classifier_mode': ('deterministic-edge' if settings.kavach_classifier_mode == 'deterministic'
                                    else settings.kavach_classifier_mode)}

    @app.get('/api/v1/health')
    def health(request: Request, user=Depends(current)):
        return {**service_probe(), 'tamper_demo_enabled': settings.kavach_enable_tamper_demo and _loopback(request),
                'server_time_ms': time.time_ns() // 1_000_000}

    @app.post('/api/v1/auth/demo-switch', response_model=AuthResponse)
    def switch(body: RoleSwitch, request: Request, user=Depends(current), x_demo_token: str = Header(default='')):
        with db.transaction(database) as conn:
            return auth.demo_switch(conn, app.state.key, settings.jwt_secret_bytes, user['id'], body.role,
                                    demo_enabled=settings.kavach_demo_mode, demo_token=x_demo_token,
                                    expected_demo_token=app.state.demo_token,
                                    client_host=request.client.host if request.client else '')

    @app.post('/api/v1/gateway/inspect', response_model=RequestView, response_model_exclude_unset=True)
    @app.post('/v1/gateway/inspect-and-route', response_model=RequestView, response_model_exclude_unset=True)
    def inspect(body: Inspect, response: Response, user=Depends(current), idempotency_key: str = Header(alias='Idempotency-Key')):
        result, replayed = app.state.gateway.inspect(user['id'], body.text, idempotency_key)
        response.status_code = 200 if replayed else 201
        return result

    @app.get('/api/v1/gateway/requests')
    def requests_list(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(current)):
        app.state.gateway.expire()
        with closing(db.connect(database)) as conn:
            where, args = (' WHERE submitter_id=?', (user['id'],)) if user['role'] == 'EMPLOYEE' else ('', ())
            total = conn.execute('SELECT COUNT(*) FROM requests' + where, args).fetchone()[0]
            rows = conn.execute('SELECT * FROM requests' + where + ' ORDER BY created_at_ms DESC,id LIMIT ? OFFSET ?', args + (limit,offset)).fetchall()
            return {'items':[app.state.gateway._view(conn, row) for row in rows], 'total':total, 'offset':offset, 'limit':limit}

    @app.get('/api/v1/gateway/requests/{request_id}', response_model=RequestView, response_model_exclude_unset=True)
    def request_detail(request_id: str, user=Depends(current)):
        return app.state.gateway.get_request(user['id'], request_id)

    @app.get('/api/v1/approvals')
    def pending(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(approver)):
        return app.state.gateway.pending(user['id'], offset, limit)

    @app.post('/api/v1/approvals/{request_id}/decision', response_model=RequestView, response_model_exclude_unset=True)
    def decide(request_id: str, body: Review, user=Depends(approver)):
        return app.state.gateway.decide(user['id'], request_id, body.approve, body.note)

    @app.get('/api/v1/policies/active')
    def active(user=Depends(current)):
        with closing(db.connect(database)) as conn:
            return policy.get_active(conn, app.state.key)

    @app.get('/api/v1/policies')
    def policies(offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100), user=Depends(auditor)):
        with closing(db.connect(database)) as conn:
            total = conn.execute('SELECT COUNT(*) FROM policies').fetchone()[0]
            rows = conn.execute('SELECT id FROM policies ORDER BY created_at_ms,id LIMIT ? OFFSET ?', (limit,offset)).fetchall()
            return {'items':[policy.get_policy(conn, app.state.key, row['id']) for row in rows], 'total':total,'offset':offset,'limit':limit}

    @app.post('/api/v1/policies', status_code=201)
    def create_policy(body: policy.PolicyDocument, user=Depends(auditor)):
        with db.transaction(database) as conn:
            return policy.create_policy(conn, app.state.key, user['id'], body.model_dump(mode='json'))

    @app.post('/api/v1/policies/import', status_code=201)
    def import_policy(body: PolicyImport, user=Depends(auditor)):
        document = policy.import_yaml(body.yaml_text)
        with db.transaction(database) as conn:
            return policy.create_policy(conn, app.state.key, user['id'], document)

    @app.post('/api/v1/policies/{policy_id}/activate')
    def activate(policy_id: str, body: dict, user=Depends(auditor)):
        if body:
            raise APIError('VALIDATION_ERROR', 422, 'Request validation failed')
        return policy.activate_policy(database, app.state.key, user['id'], policy_id)

    @app.get('/api/v1/audit/public-key')
    def audit_key(user=Depends(audit_reader)):
        with closing(db.connect(database)) as conn:
            ledger_id = conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()['ledger_id']
        public = app.state.key.public_key()
        return {'algorithm':'Ed25519','key_id':key_id(public),'public_key_b64url':b64url(public_bytes(public)),'ledger_id':ledger_id}

    @app.get('/api/v1/audit/verify')
    def verify(user=Depends(audit_reader)):
        with closing(db.connect(database)) as conn:
            verification = audit.verify_ledger(conn, app.state.key.public_key())
        if not verification['valid'] and not settings.kavach_demo_mode:
            enterprise.alert_tamper(database, app.state.key)
        # The chain is shared. Do not expose other tenants' counts, head or
        # broken sequence numbers to scoped credentials.
        return {'valid': verification['valid']} if 'scope' in user else verification

    # Untagged v2 entries belong to the original local installation. A demo
    # installation may only be used while there are no non-demo identities.
    tenant_clause = "COALESCE(json_extract(canonical_body,'$.tenant_id'),?)=?"
    def audit_scope(user):
        return ('sandbox' if settings.kavach_demo_mode else 'local', user['tenant_id'])

    @app.get('/api/v1/audit/export')
    def export(user=Depends(audit_reader)):
        if 'scope' in user:
            raise APIError('JWT_REQUIRED', 401)
        with closing(db.connect(database)) as conn:
            conn.execute('BEGIN')
            if conn.execute('SELECT 1 FROM audit_ledger WHERE NOT (' + tenant_clause + ') LIMIT 1',
                            audit_scope(user)).fetchone():
                raise APIError('MIXED_TENANT_LEDGER', 403, 'Use scoped audit pagination')
            ledger_id = conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()['ledger_id']
            try:
                bundle = audit.export_bundle(conn, app.state.key, ledger_id)
            except ValueError as exc:
                raise APIError('AUDIT_INTEGRITY_FAILURE', 409, 'Audit integrity verification failed') from exc
        return JSONResponse(bundle, headers={'Content-Disposition':'attachment; filename="kavach-audit.json"'})

    @app.get('/api/v1/audit')
    def audit_list(cursor: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100),
                   request_id: str | None = None, event_type: str | None = None, user=Depends(audit_reader)):
        filters, args = ['seq > ?', tenant_clause], [cursor, *audit_scope(user)]
        if request_id is not None:
            filters.append('request_id = ?'); args.append(request_id)
        if event_type is not None:
            filters.append('event_type = ?'); args.append(event_type)
        clause = ' AND '.join(filters)
        with closing(db.connect(database)) as conn:
            total = conn.execute('SELECT COUNT(*) FROM audit_ledger WHERE ' + clause, args).fetchone()[0]
            rows = conn.execute('SELECT * FROM audit_ledger WHERE ' + clause + ' ORDER BY seq LIMIT ?', args + [limit+1]).fetchall()
        more, rows = len(rows) > limit, rows[:limit]
        return {'items':[{**json.loads(row['canonical_body']), 'receipt_hash':row['receipt_hash'], 'ed25519_signature':row['ed25519_signature']} for row in rows],
                'total':total, 'next_cursor':rows[-1]['seq'] if more and rows else None}

    def audit_snapshot(user, seq=None):
        with closing(db.connect(database)) as conn:
            conn.execute('BEGIN')
            enterprise.refresh(conn, user)
            try:
                result = merkle.snapshot(conn, app.state.key, *audit_scope(user), seq)
            except ValueError as exc:
                raise APIError('AUDIT_INTEGRITY_FAILURE', 409, 'Audit integrity verification failed') from exc
        if result is None:
            raise APIError('RECEIPT_NOT_FOUND', 404, 'Receipt not found')
        return result

    @app.get('/api/v1/audit/checkpoints')
    def audit_checkpoints(user=Depends(audit_reader)):
        return audit_snapshot(user)

    @app.get('/api/v1/audit/{seq}/proof')
    def audit_proof(seq: int, user=Depends(audit_reader)):
        return audit_snapshot(user, seq)

    @app.get('/api/v1/audit/{seq}')
    def audit_detail(seq: int, user=Depends(audit_reader)):
        if seq < 1:
            raise APIError('VALIDATION_ERROR', 422, 'Request validation failed')
        with closing(db.connect(database)) as conn:
            row = conn.execute('SELECT * FROM audit_ledger WHERE seq=? AND '+tenant_clause, (seq, *audit_scope(user))).fetchone()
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
        return summary(database, user['id'])

    @app.post('/api/v1/demo/simulate-tamper', status_code=201)
    def tamper(body: TamperInput, request: Request, user=Depends(auditor), x_demo_token: str = Header(default='')):
        return app.state.tamper.simulate(user['id'], x_demo_token, request.client.host if request.client else '', body.seq, body.mode)

    @app.post('/api/v1/demo/restore-tamper')
    def restore(body: RestoreInput, request: Request, user=Depends(auditor), x_demo_token: str = Header(default='')):
        return app.state.tamper.restore(user['id'], x_demo_token, request.client.host if request.client else '', body.session_id)

    if settings.kavach_serve_frontend:
        dist = REPO_ROOT / 'frontend' / 'dist'
        if (dist / 'index.html').is_file():
            assets = StaticFiles(directory=dist)

            @app.get('/{path:path}', include_in_schema=False)
            async def console(path: str, request: Request):
                if path.split('/', 1)[0] in {'api', 'v1', 'healthz'} or '..' in path.split('/'):
                    raise HTTPException(404)
                try:
                    return await assets.get_response(path or 'index.html', request.scope)
                except HTTPException as exc:
                    if exc.status_code != 404 or '.' in path.rsplit('/', 1)[-1] or path.startswith('assets/'):
                        raise
                    return await assets.get_response('index.html', request.scope)

    return app


_default_app: FastAPI | None = None


async def app(scope, receive, send):
    """Lazy ASGI entry point: configuration is read when the server starts."""
    global _default_app
    if _default_app is None:
        _default_app = create_app()
    await _default_app(scope, receive, send)


