"""Isolated dual-key FastAPI fixture. No production configuration or stored credentials."""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
import uvicorn

for name in tuple(os.environ):
    if name.startswith('KAVACH_') or name in ('DATABASE_URL', 'GEMINI_API_KEY', 'JWT_SECRET'):
        del os.environ[name]
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'backend'))
from app import db, enterprise
from app.config import Settings
from app.main import create_app

with tempfile.TemporaryDirectory() as root:
    cfg = Settings(_env_file=None, jwt_secret=secrets.token_urlsafe(32),
                   kavach_db_path=Path(root)/'db'/'test.sqlite', kavach_key_path=Path(root)/'keys'/'test.pem')
    receipts = []
    rings = []
    for number in [1, 2]:
        pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        os.environ.update(KAVACH_SIGNING_KID=f'kid-{number}',
                          KAVACH_SIGNING_PRIVATE_KEY_PEM=base64.b64encode(pem).decode())
        with TestClient(create_app(cfg)) as api:
            if number == 1:
                with db.transaction(cfg.database) as conn:
                    enterprise.create_tenant(conn, 'sdk-test')
                    key = enterprise.create_key(conn, 'sdk-test', enterprise.SCOPES)
            base = '/api/v1/payments/'
            headers = {'X-API-Key': key}
            cases = {c['id']: c for c in api.get(base+'scenarios', headers=headers).json()['items']}
            clean = cases['clean']
            issued = api.post(base+'mandates/issue', headers=headers, json=clean['intent']).raise_for_status().json()
            tx = api.post(base+'verify', headers=headers, json=dict(mandate=issued['mandate'],
                          execution=clean['execution'])).raise_for_status().json()
            receipts.append(tx)
            rings.append(api.get('/.well-known/jwks.json').json())
            os.environ['KAVACH_VERIFY_JWKS'] = json.dumps(rings[-1])
    # Keep the second key active for live Node HTTP tests.
    os.environ['KAVACH_VERIFY_JWKS'] = json.dumps(rings[0])
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        server = uvicorn.Server(uvicorn.Config(create_app(cfg), log_level='error', access_log=False))
        def ready():
            import time
            while not server.started:
                time.sleep(.01)
            print(json.dumps(dict(port=listener.getsockname()[1], key=key, receipts=receipts,
                                  rings=rings, cases=cases, issued=issued)), flush=True)
            sys.stdin.readline()
            server.should_exit = True
        threading.Thread(target=ready, daemon=True).start()
        server.run(sockets=[listener])
