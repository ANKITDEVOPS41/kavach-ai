"""Launch an isolated real local API briefly and check authenticated health."""
from __future__ import annotations

import base64
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app import db  # noqa: E402
from app.core import auth, policy  # noqa: E402
from app.core.crypto import load_or_create_key  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory(prefix='kavach-smoke-') as tmp:
        root = Path(tmp)
        database = root / 'db' / 'ledger.sqlite3'
        keyfile = root / 'keys' / 'signing.pem'
        secret = secrets.token_bytes(32)
        db.initialize(database)
        with db.transaction(database) as conn:
            key = load_or_create_key(keyfile, conn)
            policy.seed_profiles(conn, key)
            user = auth.bootstrap_user(conn, key, 'smoke@example.com', 'AUDITOR', secrets.token_urlsafe(24))
        token = auth.issue_token(secret, user)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = os.environ.copy()
        env.update({'PYTHONPATH':str(ROOT / 'backend'), 'KAVACH_DB_PATH':str(database),
                    'KAVACH_KEY_PATH':str(keyfile), 'JWT_SECRET':base64.urlsafe_b64encode(secret).decode().rstrip('='),
                    'KAVACH_DEMO_MODE':'false', 'KAVACH_ENABLE_TAMPER_DEMO':'false',
                    'GEMINI_API_KEY':'', 'KAVACH_HOST':'127.0.0.1'})
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        process = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1',
                                    '--port', str(port), '--workers', '1', '--no-proxy-headers', '--no-access-log'],
                                   cwd=str(ROOT / 'backend'), env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, creationflags=flags)
        try:
            with httpx.Client(trust_env=False, timeout=4) as client:
                for _ in range(80):
                    if process.poll() is not None:
                        raise RuntimeError('Local API exited before becoming ready')
                    try:
                        if client.get(f'http://127.0.0.1:{port}/healthz').status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(.25)
                else:
                    raise RuntimeError('Local API did not become ready')
                result = client.get(f'http://127.0.0.1:{port}/api/v1/health', headers={'Authorization':f'Bearer {token}'})
                if result.status_code != 200:
                    raise RuntimeError(f'Authenticated health returned HTTP {result.status_code}')
                body = result.json()
                print(f"GET /api/v1/health: HTTP {result.status_code}; Ollama={body['ollama']['status']}; Gemini={body['gemini']['configuration']}; audit={body['audit']['status']}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
