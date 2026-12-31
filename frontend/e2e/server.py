"""One disposable loopback API per smoke test. Pass the test key over stdout only."""
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time

import uvicorn

for var in tuple(os.environ):
    if var.startswith('KAVACH_') or var in ('DATABASE_URL', 'JWT_SECRET', 'GEMINI_API_KEY'):
        del os.environ[var]

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'backend'))
from app import db, enterprise
from app.config import Settings
from app.main import create_app


def ready():
    while not server.started:
        time.sleep(.02)
    key = 'demo'
    if not config.kavach_demo_mode:
        with db.transaction(config.database) as conn:
            enterprise.create_tenant(conn, 'smoke', environment='test')
            key = enterprise.create_key(conn, 'smoke', {'audit:read', 'policies:write'})
    print(key, flush=True)
    sys.stdin.readline()
    server.should_exit = True


with tempfile.TemporaryDirectory() as root:
    config = Settings(_env_file=None, jwt_secret=secrets.token_urlsafe(32),
                      kavach_demo_mode=sys.argv[1] == 'demo', ui_origins='http://127.0.0.1:5198',
                      kavach_db_path=Path(root)/'db'/'smoke.sqlite', kavach_key_path=Path(root)/'keys'/'key.pem')
    server = uvicorn.Server(uvicorn.Config(create_app(config), host='127.0.0.1', port=8138,
                                           log_level='error', access_log=False))
    threading.Thread(target=ready, daemon=True).start()
    server.run()
