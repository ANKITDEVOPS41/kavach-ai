"""Validated local configuration; secrets are never printed or given to clients."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from typing import Literal

from pydantic import AliasChoices, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def _safe_path(path: Path, label: str) -> Path:
    """Reject links before resolving, so resolution cannot hide an unsafe path."""
    path = path.expanduser()
    path = path if path.is_absolute() else REPO_ROOT / path
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            continue
        if current.is_symlink() or getattr(metadata, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"{label} path must not include symbolic links or reparse points")
    return path.resolve()


def _loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Settings(BaseSettings):
    """Process configuration. A JWT secret must be provisioned before startup."""

    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env", env_file_encoding="utf-8", extra="ignore",
        case_sensitive=False, hide_input_in_errors=True,
    )

    gemini_api_key: SecretStr = SecretStr("")
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_allowed_hosts: str = ""
    ollama_model: str = "qwen2.5:1.5b"
    gemini_model: str = "gemini-2.5-flash"
    jwt_secret: SecretStr = Field(SecretStr(""), validation_alias=AliasChoices("kavach_jwt_secret", "jwt_secret"))
    kavach_classifier_mode: Literal["deterministic", "ollama", "hybrid"] = "deterministic"
    kavach_allow_vercel_previews: bool = False
    kavach_serve_frontend: bool = False
    kavach_db_path: Path = Path("runtime/kavach_v2.sqlite3")
    database_url: SecretStr = SecretStr("")
    kavach_risk_timeout_ms: int = Field(default=250, ge=1, le=30000)
    # The prose contract requires a key outside the repository, unlike the
    # sample .env. Store the default separately in the operator's home.
    kavach_key_path: Path = Path.home() / ".kavach-ai" / "keys" / "kavach_signing_key.pem"
    kavach_demo_mode: bool = False
    kavach_enable_tamper_demo: bool = False
    ui_origins: str = Field("http://127.0.0.1:5173,http://localhost:5173",
                            validation_alias=AliasChoices("kavach_cors_origins", "ui_origins"))
    kavach_host: str = "127.0.0.1"
    kavach_allow_container_bind: bool = Field(False, validation_alias=AliasChoices(
        "kavach_allow_non_loopback", "kavach_allow_container_bind"))
    kavach_port: int = Field(default=8000, ge=1, le=65535)
    ollama_timeout_s: float = Field(default=40, gt=0, le=120, allow_inf_nan=False)
    gemini_timeout_s: float = Field(default=30, gt=0, le=120, allow_inf_nan=False)
    approval_ttl_s: int = Field(default=300, ge=1, le=300)
    kavach_run_live: bool = False

    @property
    def database(self):
        from app import db
        target = db.target(self.kavach_db_path, self.database_url.get_secret_value() or None)
        if isinstance(target, Path):
            target = _safe_path(target, 'Database')
            if target == self.kavach_key_path:
                raise ValueError('Database and signing key paths must differ')
        elif self.kavach_enable_tamper_demo:
            raise ValueError('Tamper demo requires local SQLite storage')
        return target

    @property
    def origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.ui_origins.split(",")]

    @property
    def jwt_secret_bytes(self) -> bytes:
        value = self.jwt_secret.get_secret_value()
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)

    @model_validator(mode="after")
    def validate_security(self) -> Settings:
        self.kavach_db_path = _safe_path(self.kavach_db_path, "Database")
        self.kavach_key_path = _safe_path(self.kavach_key_path, "Signing key")
        if self.kavach_key_path == self.kavach_db_path or self.kavach_key_path.is_relative_to(REPO_ROOT):
            raise ValueError("Signing key must be outside the repository and separate from the database")
        if self.kavach_enable_tamper_demo and not self.kavach_demo_mode:
            raise ValueError("Tamper demonstration requires demo mode")
        # Only explicitly configured containers may bind beyond loopback.
        if not _loopback(self.kavach_host) and not (
            self.kavach_host == "0.0.0.0" and self.kavach_allow_container_bind
        ):
            raise ValueError("Backend host must be loopback unless isolated-container bind is enabled")
        value = self.jwt_secret.get_secret_value()
        try:
            if not re.fullmatch(r"[A-Za-z0-9_+/-]+={0,2}", value) or len(self.jwt_secret_bytes) < 32:
                raise ValueError("JWT secret must contain at least 32 base64-decoded bytes")
        except (binascii.Error, ValueError) as exc:
            raise ValueError("JWT secret must contain at least 32 base64-decoded bytes") from exc
        if not _MODEL_NAME.fullmatch(self.gemini_model):
            raise ValueError("Invalid Gemini model name")
        if not self.ollama_model or len(self.ollama_model) > 128:
            raise ValueError("Invalid Ollama model name")

        allowed = {host.strip().lower() for host in self.ollama_allowed_hosts.split(",") if host.strip()}
        if any(not re.fullmatch(r"[a-z0-9.-]+", host) or ".." in host for host in allowed):
            raise ValueError("Invalid Ollama host allowlist")
        url = urlsplit(self.ollama_base_url)
        try:
            port = url.port
        except ValueError as exc:
            raise ValueError("Invalid Ollama port") from exc
        if (url.scheme != "http" or not url.hostname or url.username is not None
                or url.password is not None or url.query or url.fragment or url.path not in ("", "/")
                or port is None or not 1 <= port <= 65535):
            raise ValueError("Ollama endpoint must be a fixed HTTP origin with an explicit port")
        host = url.hostname.lower()
        if not _loopback(host) and host not in allowed:
            raise ValueError("Ollama host is not loopback or explicitly allowed")
        try:
            address = ipaddress.ip_address(host)
            if not (address.is_loopback or address.is_private):
                raise ValueError("Public Ollama addresses are not allowed")
        except ValueError as exc:
            if str(exc) == "Public Ollama addresses are not allowed":
                raise
        for origin in self.origin_list:
            parsed = urlsplit(origin)
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("Invalid UI origin") from exc
            if (not origin or "*" in origin or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
                    or parsed.scheme not in ("http", "https")
                    or (parsed.scheme == "http" and not _loopback(parsed.hostname))):
                raise ValueError("UI origins must be exact HTTPS or loopback HTTP origins")
        return self
