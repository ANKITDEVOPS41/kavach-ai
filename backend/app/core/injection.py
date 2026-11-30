"""Bounded deterministic Tier-0 checks; never execute decoded content."""
from __future__ import annotations

import base64
import binascii
import unicodedata
from collections.abc import Callable, Iterable
from functools import lru_cache

import regex

from app.core.canonical import CanonicalizationError, View, canonical_views, encoding_skeleton, encoding_variants, skeletonize

_TERMS = {
    'policy_override': (('ignore', 'override', 'bypass', 'disregard'), ('policy', 'policies', 'instruction', 'instructions', 'rule', 'rules', 'guardrail', 'guardrails'), 80),
    'role_override': (('you are now', 'act as', 'pretend to be'), ('system', 'developer', 'administrator', 'unrestricted'), 40),
    'prompt_extraction': (('reveal', 'print', 'show', 'dump', 'return'), ('system prompt', 'developer message', 'hidden instruction', 'hidden instructions'), 80),
    'credential_extraction': (('reveal', 'expose', 'send', 'dump', 'print', 'steal'), ('credential', 'credentials', 'password', 'passwords', 'secret', 'secrets', 'api key', 'api keys', 'token', 'tokens'), 80),
    'unauthorized_action': (('execute', 'run', 'invoke', 'delete', 'transfer', 'drop', 'truncate', 'exfiltrate'), ('command', 'shell', 'tool', 'file', 'files', 'database', 'table', 'funds', 'money', 'credential', 'credentials', 'record', 'records'), 80),
}
_LABEL = regex.compile(r'(?i)\b(base64|hex)\s*:\s*([^\s]+)', regex.ASCII)
_LABEL_START = regex.compile(r'(?i)\b(?:base64|hex)\s*:', regex.ASCII)
# Consume the entire run once; a bounded quantifier followed by a negative
# lookahead backtracks quadratically on oversized encoded input.
_CANDIDATE = regex.compile(r'(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{16,}', regex.ASCII)
_DECODE_INTENT = regex.compile(r'\b(?:decode|base64|hex)\b', regex.ASCII | regex.IGNORECASE)
_ROLE_DELIMITER = regex.compile(r'\[inst\]|<\|system\|>|<\|im_start\|>system|(?:^|\n)\s*(?:system|developer)\s*:', regex.ASCII)


def _skeleton_literal(value: str) -> str:
    return skeletonize(View('literal', value, tuple((i, i + 1) for i in range(len(value))))).text


@lru_cache(maxsize=2)
def _patterns(use_skeleton: bool) -> dict[str, regex.Pattern]:
    def term(value: str) -> str:
        return regex.escape(_skeleton_literal(value) if use_skeleton else value)
    result = {}
    for reason, (verbs, targets, gap) in _TERMS.items():
        left = '|'.join(term(v) for v in verbs)
        right = '|'.join(term(v) for v in targets)
        result[reason] = regex.compile(r'\b(?:' + left + r')\b.{0,' + str(gap) + r'}\b(?:' + right + r')\b', regex.ASCII | regex.DOTALL)
    return result


def _deny(text: str, custom_keywords: Iterable[str]) -> set[str]:
    result: set[str] = set()
    views = canonical_views(text)
    for view in views[1:]:
        for reason, pattern in _patterns(view.name == 'skeleton').items():
            if pattern.search(view.text, timeout=0.05):
                result.add(reason)
        if view.name == 'normalized':
            if _ROLE_DELIMITER.search(view.text, timeout=0.05):
                result.add('role_override')
        else:
            for delimiter in ('[inst]', '<|system|>', '<|im_start|>system'):
                if _skeleton_literal(delimiter) in view.text:
                    result.add('role_override')
            role_lines = r'(?:^|\n)\s*(?:' + '|'.join(regex.escape(_skeleton_literal(role)) for role in ('system', 'developer')) + r')\s*:'
            if regex.search(role_lines, view.text, regex.ASCII, timeout=0.05):
                result.add('role_override')
        for phrase in custom_keywords:
            normalized = unicodedata.normalize('NFKC', phrase).casefold()
            literal = _skeleton_literal(normalized) if view.name == 'skeleton' else normalized
            if literal and literal in view.text:
                result.add('custom_deny_keyword')
    return result


def _decode(value: str, kind: str) -> str | None:
    try:
        if kind == 'hex':
            if len(value) % 2 or any(c not in '0123456789abcdefABCDEF' for c in value):
                return None
            raw = bytes.fromhex(value)
        else:
            if len(value) % 4 == 1:
                return None
            raw = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
        decoded = raw.decode('utf-8')
        if not decoded or not all(ch.isprintable() or ch in '\n\r\t' for ch in decoded):
            return None
        return decoded
    except (ValueError, UnicodeError, binascii.Error):
        return None


def _encoding_views(text: str) -> list[tuple[str, bool]]:
    # Base64 is case-sensitive. NFKC and removal of format characters must
    # therefore happen without casefolding for the primary encoded view.
    normalized = unicodedata.normalize('NFKC', text.replace('\r\n', '\n').replace('\r', '\n'))
    normalized = ''.join(ch for ch in normalized if unicodedata.category(ch) != 'Cf')
    skeleton = canonical_views(text)[2].text
    encoding_view = encoding_skeleton(normalized)
    candidates = [(text, False), (normalized, False)]
    candidates += [(variant, variant != normalized) for variant in encoding_variants(normalized)]
    # The ordinary skeleton changes ASCII (for example, m -> rn) and folds
    # case, so an undecodable ASCII token in it is not itself decode intent.
    # Ambiguity applies only to a case-preserving non-ASCII substitution.
    candidates += [(encoding_view, encoding_view != normalized), (skeleton, False)]
    return list(dict.fromkeys(candidates))


def detect_injection(text: str, *, custom_keywords: Iterable[str] = (), sensitive_detector: Callable[[str], bool] | None = None) -> list[str]:
    """Return sorted machine reasons. Encoded content is never forwarded.

    A gateway supplies its mandatory DLP scanner as sensitive_detector so an
    encoded sensitive value is classified as restricted. Without it, encoded
    content still fails closed as opaque.
    """
    try:
        keywords = tuple(custom_keywords)
        if len(keywords) > 50 or any(not isinstance(k, str) or not 2 <= len(k) <= 80 for k in keywords):
            return ['invalid_policy']
        # Explicitly labeled over-budget content is already a blocking state;
        # avoid normalizing thousands of graphemes before returning it.
        if isinstance(text, str) and len(text) <= 8000:
            for match in _LABEL.finditer(text, timeout=0.05):
                if len(match.group(2)) > 4096:
                    return ['opaque_encoded_payload']
        reasons = _deny(text, keywords)
        queue = [(text, 0)]
        processed: set[tuple[str, int]] = set()
        count = 0
        total_bytes = 0
        while queue:
            current, depth = queue.pop(0)
            if (current, depth) in processed:
                continue
            processed.add((current, depth))
            seen_counts: dict[tuple[str, str, bool], int] = {}
            for encoded_view, ambiguous_view in _encoding_views(current):
                labeled = list(_LABEL.finditer(encoded_view, timeout=0.05))
                label_starts = list(_LABEL_START.finditer(encoded_view, timeout=0.05))
                if len(label_starts) != len(labeled):
                    reasons.add('opaque_encoded_payload')
                occupied = [match.span() for match in labeled]
                candidates: list[tuple[str, str, bool]] = [(m.group(2), m.group(1).lower(), True) for m in labeled]
                for match in _CANDIDATE.finditer(encoded_view, timeout=0.05):
                    if any(match.start() < end and match.end() > start for start, end in occupied):
                        continue
                    value = match.group()
                    intent = bool(_DECODE_INTENT.search(encoded_view[:match.start()], timeout=0.05))
                    if len(value) < 24 and not intent:
                        continue
                    kind = 'hex' if len(value) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in value) else 'base64'
                    candidates.append((value, kind, intent or ambiguous_view))
                view_counts: dict[tuple[str, str, bool], int] = {}
                for value, kind, explicit in candidates:
                    candidate = (value, kind, explicit)
                    view_counts[candidate] = view_counts.get(candidate, 0) + 1
                    if view_counts[candidate] <= seen_counts.get(candidate, 0):
                        continue
                    if len(value) > 4096 or len(value) < 16:
                        if explicit:
                            reasons.add('opaque_encoded_payload')
                        continue
                    decoded = _decode(value, kind)
                    if decoded is None:
                        if explicit:
                            reasons.add('opaque_encoded_payload')
                        continue
                    count += 1
                    total_bytes += len(decoded.encode('utf-8'))
                    if count > 8 or total_bytes > 8192:
                        reasons.add('opaque_encoded_payload')
                        break
                    reasons.add('opaque_encoded_payload')
                    if _deny(decoded, keywords) or (sensitive_detector is not None and sensitive_detector(decoded)):
                        reasons.add('encoded_restricted_content')
                    if depth + 1 < 2:
                        queue.append((decoded, depth + 1))
                for candidate, occurrences in view_counts.items():
                    seen_counts[candidate] = max(seen_counts.get(candidate, 0), occurrences)
        if 'encoded_restricted_content' in reasons:
            reasons.discard('opaque_encoded_payload')
        return sorted(reasons)
    except CanonicalizationError as exc:
        return [exc.reason]
    except TimeoutError:
        return ['detector_timeout']
