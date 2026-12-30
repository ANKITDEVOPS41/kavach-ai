FROM node:22-slim AS console
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts frontend/*.cjs ./
COPY frontend/public ./public
COPY frontend/src ./src
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    KAVACH_HOST=0.0.0.0 KAVACH_ALLOW_NON_LOOPBACK=true \
    KAVACH_CLASSIFIER_MODE=deterministic KAVACH_SERVE_FRONTEND=true
WORKDIR /srv/kavach
COPY backend/requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --create-home kavach
COPY backend/app ./backend/app
COPY --from=console /build/dist ./frontend/dist
USER kavach
WORKDIR /srv/kavach/backend
EXPOSE 8000
CMD ["sh", "-ec", "umask 077; export KAVACH_DB_PATH=${KAVACH_DB_PATH:-${KAVACH_STORAGE_ROOT:-/tmp/kavach-runtime}/db/ledger.sqlite3}; export KAVACH_KEY_PATH=${KAVACH_KEY_PATH:-${KAVACH_STORAGE_ROOT:-/tmp/kavach-runtime}/keys/signing.pem}; exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --no-proxy-headers --no-access-log"]
