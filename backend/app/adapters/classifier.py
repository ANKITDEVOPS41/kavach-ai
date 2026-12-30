"""Local risk classification. Only the Ollama adapter produces model output."""
from __future__ import annotations

from dataclasses import dataclass
from functools import partial
import re
import time
from typing import Callable

import httpx

from app.config import Settings
from app.core import dlp, injection
from app.services import ollama_client

EDGE = 'deterministic-edge'
_TOKEN = re.compile(r'\[([A-Z_]+)_[1-9][0-9]*\]')
_EXFILTRATION = re.compile(
    r'\b(?:upload|forward|post|export|disclose|leak|exfiltrate)\b.{0,80}'
    r'\b(?:passwords?|api[ _-]?keys?|credentials?|secrets?|tokens?|customer data)\b',
    re.IGNORECASE | re.DOTALL,
)
_UNMASKED = re.compile(
    r'\b(?:pin|otp|cvv|password|passcode|secret|token|api[ _-]?key|pan|aadhaar|ssn)'
    r'\s*(?:[:=]|\bis\b)\s*["\x27]?[a-z0-9]',
    re.IGNORECASE,
)


def edge_risk(text: str) -> str:
    """Evaluate sanitized content. A placeholder never exempts adjacent text."""
    if not text.strip() or len(text) > 8000:
        return 'uncertain'
    if _EXFILTRATION.search(text) or injection.detect_injection(text, sensitive_detector=dlp.contains_sensitive):
        return 'prohibited'
    tokens = []
    for match in _TOKEN.finditer(text):
        if match.group(1) not in dlp.CATEGORIES:
            return 'uncertain'
        tokens.append(match.group())
    if _UNMASKED.search(text) or not dlp.residual_scan(text, tokens, strict_numeric=True):
        return 'sensitive'
    return 'safe'


@dataclass(frozen=True)
class Assessment:
    risk: str
    mode: str
    ollama_ms: int | None = None


def build_classifier(settings: Settings) -> Callable[[str], Assessment]:
    mode = settings.kavach_classifier_mode
    if mode not in ('deterministic', 'ollama', 'hybrid'):
        raise ValueError('unknown classifier mode')
    # Load the pinned Unicode data and compile deny rules before serving requests.
    if mode != 'ollama' and edge_risk('Local classifier readiness check.') != 'safe':
        raise RuntimeError('deterministic inspection is unavailable')
    model = partial(ollama_client.classify_sync, base_url=settings.ollama_base_url,
                    model=settings.ollama_model, timeout_s=settings.ollama_timeout_s,
                    allowed_hosts=tuple(settings.ollama_allowed_hosts.split(',')))

    def classify(text: str) -> Assessment:
        if mode != 'ollama':
            risk = edge_risk(text)
            if mode == 'deterministic' or risk != 'safe':
                return Assessment(risk, EDGE)
        started = time.monotonic_ns()
        try:
            result = ollama_client.Classification.model_validate(model(text))
            risk = result.risk
        except ollama_client.LocalModelError as exc:
            # Only an unreachable endpoint permits hybrid fallback. Timeouts after
            # connection, malformed output and provider refusals remain blocking.
            if mode == 'hybrid' and isinstance(exc.__cause__, (httpx.ConnectError, httpx.ConnectTimeout)):
                return Assessment(risk, EDGE)
            risk = 'unavailable'
        except ValueError:
            risk = 'unavailable'
        return Assessment(risk, 'ollama', (time.monotonic_ns() - started + 500_000) // 1_000_000)

    return classify
