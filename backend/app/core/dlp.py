"""Bounded deterministic DLP; results never contain matched source values.

Detection covers the documented subset only and is not a guarantee of privacy.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re

import regex

from app.core.canonical import CanonicalizationError, canonical_views, map_span

CATEGORIES = (
    'PRIVATE_KEY', 'AWS_KEY', 'GITHUB_PAT', 'GOOGLE_KEY', 'JWT',
    'LABELED_SECRET', 'IBAN', 'EMAIL', 'UPI', 'PAN', 'AADHAAR', 'CARD',
    'PHONE_IN', 'SSN', 'ACCOUNT', 'ENTROPY_SECRET',
)
_PRIORITY = {category: index for index, category in enumerate(CATEGORIES)}
_IBAN_LENGTHS = json.loads((Path(__file__).parents[1] / 'data' / 'iban_lengths.json').read_text(encoding='utf-8'))
_PSP = {'upi', 'ybl', 'oksbi', 'okaxis', 'okhdfcbank', 'okicici', 'paytm'}
_TIMEOUT = .05
_FLAGS = regex.ASCII | regex.IGNORECASE
_PATTERNS = {
    'PRIVATE_KEY': r'-----BEGIN (?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----[\s\S]{1,16000}?-----END (?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----',
    'AWS_KEY': r'(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])',
    'GITHUB_PAT': r'(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])',
    'GOOGLE_KEY': r'(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])',
    'JWT': r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{2,512}\.[A-Za-z0-9_-]{2,2048}\.[A-Za-z0-9_-]{2,1024}(?![A-Za-z0-9_-])',
    'LABELED_SECRET': r'\b(?:password|secret|api[_ -]?key|token|authorization)\s*[:=]\s*(?P<value>[^\s]{4,})',
    'IBAN': r'(?<![A-Z0-9])[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Z0-9])',
    # Sentence-final punctuation is not part of the domain.
    'EMAIL': r'(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}(?!(?:[A-Za-z0-9-]|\.[A-Za-z0-9]))',
    'UPI': r'(?<![A-Za-z0-9._-])[A-Za-z0-9._-]{2,64}@[A-Za-z][A-Za-z0-9]{1,31}(?!(?:[A-Za-z0-9-]|\.[A-Za-z0-9]))',
    'PAN': r'(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])',
    'AADHAAR': r'(?<![0-9])[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9])',
    'CARD': r'(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])',
    'PHONE_IN': r'(?<![0-9])(?:\+91[ -]?)?[6-9][0-9]{4}[ -]?[0-9]{5}(?![0-9])',
    'SSN': r'(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])',
    'ACCOUNT': r'\b(?:bank[ ]+account|account(?:[ ]*(?:number|no\.?))?|a/c)[ ]*[:=#]?[ ]*(?P<value>[0-9]{9,18})(?![0-9])',
    'ENTROPY_SECRET': r'(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{20,256}(?![A-Za-z0-9_+/=-])',
}
_COMPILED = {category: regex.compile(pattern, _FLAGS) for category, pattern in _PATTERNS.items()}
_PLACEHOLDER = regex.compile(r'\[[A-Z_]+_[0-9]+\]', regex.ASCII)
_PRIVATE_MARKER = regex.compile(r'-----\s*(?:BEGIN|END)\s+(?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----', _FLAGS)
_NUMERIC = regex.compile(r'(?<![0-9])[0-9](?:[0-9 ./-]*[0-9])?(?![0-9])', regex.ASCII)
_LONG_LABELED_ACCOUNT = regex.compile(r'\b(?:bank[ ]+account|account(?:[ ]*(?:number|no\.?))?|a/c)[ ]*[:=#]?[ ]*[0-9]{19,}(?![0-9])', _FLAGS)
_IBAN_LABEL = regex.compile(r'\biban[ ]*[:=#]?[ ]*(?P<value>[A-Za-z0-9]+)', _FLAGS)
_LABELED_AADHAAR = regex.compile(r'\baadhaar[ ]*(?:(?:number|no\.?)[ ]*)?[:=#]?[ ]*(?P<value>[0-9](?:[0-9 -]*[0-9])?)', _FLAGS)
_LABELED_CARD = regex.compile(r'\b(?:(?:credit|debit)[ ]+)?card[ ]*(?:(?:number|no\.?)[ ]*)?[:=#]?[ ]*(?P<value>[0-9](?:[0-9 -]*[0-9])?)', _FLAGS)
_LABELED_SSN = regex.compile(r'\b(?:ssn|social[ ]+security)[ ]*(?:(?:number|no\.?)[ ]*)?[:=#]?[ ]*(?P<value>[0-9](?:[0-9 -]*[0-9])?)', _FLAGS)


def luhn(d: str) -> bool:
    if not d.isascii() or not d.isdigit() or not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


_D = ((0,1,2,3,4,5,6,7,8,9),(1,2,3,4,0,6,7,8,9,5),(2,3,4,0,1,7,8,9,5,6),(3,4,0,1,2,8,9,5,6,7),(4,0,1,2,3,9,5,6,7,8),(5,9,8,7,6,0,4,3,2,1),(6,5,9,8,7,1,0,4,3,2),(7,6,5,9,8,2,1,0,4,3),(8,7,6,5,9,3,2,1,0,4),(9,8,7,6,5,4,3,2,1,0))
_P = ((0,1,2,3,4,5,6,7,8,9),(1,5,7,6,2,8,3,0,9,4),(5,8,0,3,7,9,6,1,4,2),(8,9,1,6,0,4,3,5,2,7),(9,4,5,3,1,2,6,8,7,0),(4,2,8,6,5,7,3,9,0,1),(2,7,9,3,8,0,6,4,1,5),(7,0,4,6,9,1,3,2,5,8))


def verhoeff(d: str) -> bool:
    if len(d) != 12 or not d.isascii() or not d.isdigit() or d[0] not in '23456789':
        return False
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def iban_mod97(s: str, lengths: dict[str, int] | None = None) -> bool:
    s = s.replace(' ', '').upper()
    lengths = _IBAN_LENGTHS if lengths is None else lengths
    if not s.isascii() or not s.isalnum() or lengths.get(s[:2]) != len(s):
        return False
    if not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    r = 0
    for ch in s[4:] + s[:4]:
        for digit in ch if ch.isdigit() else str(ord(ch) - 55):
            r = (10 * r + int(digit)) % 97
    return r == 1


def entropy(value: str) -> float:
    count = Counter(value)
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in count.values()) if value else 0.0


def _ssn_valid(value: str) -> bool:
    a, g, s = value.split('-')
    return a not in ('000', '666') and int(a) < 900 and g != '00' and s != '0000'


@dataclass(frozen=True)
class _Candidate:
    start: int
    end: int
    category: str
    confidence: str
    validator: str


@dataclass(frozen=True)
class DLPResult:
    sanitized_payload: str | None
    spans: list[dict]
    redactions: dict[str, int]
    reasons: list[str]

    @property
    def blocked(self) -> bool:
        return bool(self.reasons)


def _labeled(view: str, start: int, labels: str) -> bool:
    return bool(regex.search(r'\b(?:' + labels + r')\s*(?:(?:number|no\.?)\s*)?[:=#]?\s*$', view[max(0, start-40):start], _FLAGS, timeout=_TIMEOUT))


def _scan(text: str, threshold: float, strict_numeric: bool) -> tuple[list[_Candidate], list[str]]:
    result: list[_Candidate] = []
    reasons: set[str] = set()
    for view in canonical_views(text):
        if _LONG_LABELED_ACCOUNT.search(view.text, timeout=_TIMEOUT):
            reasons.add('unsupported_labeled_identifier')
        # Explicit labels take precedence over the candidate's first-digit
        # restriction: invalid labeled values are still sensitive.
        for match in _LABELED_AADHAAR.finditer(view.text, timeout=_TIMEOUT):
            digits = match.group('value').replace(' ', '').replace('-', '')
            start, end = map_span(view, *match.span('value'))
            if view.name != 'original' and any(c.category == 'AADHAAR' and c.start <= start and c.end >= end for c in result):
                continue
            if len(digits) != 12:
                reasons.add('unsupported_labeled_identifier')
            else:
                valid = verhoeff(digits)
                result.append(_Candidate(start, end, 'AADHAAR',
                                         'validated' if valid else 'suspected',
                                         'verhoeff' if valid else 'invalid_checksum'))
        # A labeled value must be inspected as a whole. Otherwise an embedded
        # checksum-valid substring could be redacted while its suffix leaks.
        for match in _LABELED_CARD.finditer(view.text, timeout=_TIMEOUT):
            digits = match.group('value').replace(' ', '').replace('-', '')
            start, end = map_span(view, *match.span('value'))
            if view.name != 'original' and any(c.category == 'CARD' and c.start <= start and c.end >= end for c in result):
                continue
            if not 13 <= len(digits) <= 19:
                reasons.add('unsupported_labeled_identifier')
            else:
                valid = luhn(digits)
                result.append(_Candidate(start, end, 'CARD',
                                         'validated' if valid else 'suspected',
                                         'luhn' if valid else 'invalid_checksum'))
        for match in _LABELED_SSN.finditer(view.text, timeout=_TIMEOUT):
            value = match.group('value')
            digits = value.replace(' ', '').replace('-', '')
            start, end = map_span(view, *match.span('value'))
            if view.name != 'original' and any(c.category == 'SSN' and c.start <= start and c.end >= end for c in result):
                continue
            if len(digits) != 9:
                reasons.add('unsupported_labeled_identifier')
            else:
                valid = bool(regex.fullmatch(r'[0-9]{3}-[0-9]{2}-[0-9]{4}', value, timeout=_TIMEOUT)) and _ssn_valid(value)
                result.append(_Candidate(start, end, 'SSN',
                                         'format' if valid else 'suspected',
                                         'ssn_format' if valid else 'invalid_ssn'))
        marker_count = len(list(_PRIVATE_MARKER.finditer(view.text, timeout=_TIMEOUT)))
        full_keys = list(_COMPILED['PRIVATE_KEY'].finditer(view.text, timeout=_TIMEOUT))
        iban_candidates = list(_COMPILED['IBAN'].finditer(view.text, timeout=_TIMEOUT))
        for labeled_iban in _IBAN_LABEL.finditer(view.text, timeout=_TIMEOUT):
            start = labeled_iban.start('value')
            source_start, source_end = map_span(view, *labeled_iban.span('value'))
            # The Unicode skeleton may map ASCII digits to letter lookalikes;
            # an already-recognized source span must not become malformed just
            # because that secondary view no longer has IBAN syntax.
            recognized_source = any(candidate.category == 'IBAN'
                                    and candidate.start <= source_start
                                    and candidate.end >= source_end
                                    for candidate in result)
            if not recognized_source and not any(candidate.start() == start for candidate in iban_candidates):
                reasons.add('malformed_labeled_iban')
        if marker_count != 2 * len(full_keys):
            reasons.add('malformed_private_key')
        for category, pattern in _COMPILED.items():
            matches = full_keys if category == 'PRIVATE_KEY' else iban_candidates if category == 'IBAN' else pattern.finditer(view.text, timeout=_TIMEOUT)
            for match in matches:
                start, end = match.span('value') if 'value' in pattern.groupindex else match.span()
                value = view.text[start:end]
                confidence, validator = 'format', 'format'
                label = view.text[max(0, start-40):start]
                if category == 'LABELED_SECRET' and len(value) > 256:
                    reasons.add('unsupported_labeled_secret')
                    continue
                if category == 'EMAIL':
                    if len(value) > 254 or any(not 1 <= len(x) <= 63 for x in value.rsplit('@', 1)[-1].split('.')):
                        reasons.add('invalid_email_candidate')
                        continue
                if category == 'UPI':
                    if value.rsplit('@', 1)[-1].lower() not in _PSP:
                        if not _labeled(view.text, start, 'upi|vpa'):
                            continue
                        confidence, validator = 'suspected', 'labeled_upi'
                elif category in ('AADHAAR', 'CARD'):
                    digits = value.replace(' ', '').replace('-', '')
                    valid = verhoeff(digits) if category == 'AADHAAR' else luhn(digits)
                    if valid:
                        confidence, validator = 'validated', 'verhoeff' if category == 'AADHAAR' else 'luhn'
                    elif _labeled(view.text, start, 'aadhaar' if category == 'AADHAAR' else 'card|credit card|debit card'):
                        confidence, validator = 'suspected', 'invalid_checksum'
                    else:
                        continue
                elif category == 'IBAN':
                    if iban_mod97(value):
                        confidence, validator = 'validated', 'mod97'
                    elif _labeled(view.text, start, 'iban'):
                        if value[:2].upper() not in _IBAN_LENGTHS:
                            reasons.add('unsupported_iban')
                            continue
                        confidence, validator = 'suspected', 'invalid_checksum'
                    else:
                        continue
                elif category == 'SSN':
                    if _ssn_valid(value):
                        validator = 'ssn_format'
                    elif _labeled(view.text, start, 'ssn|social security'):
                        confidence, validator = 'suspected', 'invalid_ssn'
                    else:
                        continue
                elif category == 'ENTROPY_SECRET':
                    classes = sum(bool(re.search(p, value)) for p in (r'[a-z]', r'[A-Z]', r'[0-9]', r'[_+/=-]'))
                    labeled = bool(regex.search(r'(?:password|secret|api[_ -]?key|token|authorization)', label, _FLAGS, timeout=_TIMEOUT))
                    if not labeled and not (entropy(value) >= threshold and classes >= 3):
                        continue
                    confidence, validator = 'suspected', 'entropy_or_label'
                elif category == 'JWT':
                    confidence, validator = 'suspected', 'jwt_format'
                elif category == 'LABELED_SECRET':
                    confidence, validator = 'suspected', 'labeled_secret'
                mapped = map_span(view, start, end)
                if not mapped or mapped[0] < 0 or mapped[1] > len(text) or mapped[0] >= mapped[1]:
                    reasons.add('ambiguous_sensitive_span')
                    continue
                if view.name == 'skeleton' and (
                    (start > 0 and view.mapping[start-1][1] > mapped[0])
                    or (end < len(view.mapping) and view.mapping[end][0] < mapped[1])
                ):
                    reasons.add('ambiguous_sensitive_span')
                    continue
                result.append(_Candidate(mapped[0], mapped[1], category, confidence, validator))
        # Unresolved numeric strings are not declared safe in sensitive context.
        for match in _NUMERIC.finditer(view.text, timeout=_TIMEOUT):
            digits = ''.join(ch for ch in match.group() if ch in '0123456789')
            if len(digits) < 9:
                continue
            start, end = map_span(view, *match.span())
            if any(candidate.start <= start and candidate.end >= end for candidate in result):
                continue
            context = view.text[max(0, match.start()-40):match.start()].casefold()
            if strict_numeric:
                if len(digits) > 19:
                    reasons.add('ambiguous_numeric_identifier')
                else:
                    result.append(_Candidate(start, end, 'ACCOUNT', 'suspected', 'strict_numeric'))
            elif regex.search(r'(?:\b(?:account|customer|bank|aadhaar|card|identity|ssn|number|id)\b|\ba/c\b)', context, regex.ASCII, timeout=_TIMEOUT):
                reasons.add('ambiguous_numeric_identifier')
    return result, sorted(reasons)


def _merge(candidates: list[_Candidate]) -> list[_Candidate]:
    candidates.sort(key=lambda c: (c.start, -(c.end-c.start), _PRIORITY[c.category]))
    groups: list[list[_Candidate]] = []
    for item in candidates:
        if groups and item.start < max(c.end for c in groups[-1]):
            groups[-1].append(item)
        else:
            groups.append([item])
    merged = []
    for group in groups:
        primary = min(group, key=lambda c: (_PRIORITY[c.category], c.start, -c.end))
        merged.append(_Candidate(min(c.start for c in group), max(c.end for c in group), primary.category,
                                 primary.confidence, primary.validator))
    return merged


def residual_scan(text: str, minted_tokens: list[str], *, threshold: float = 3.8, strict_numeric: bool = False,
                  allow_repeats: bool = False) -> bool:
    """Return true only if the candidate contains exactly the minted placeholders and no findings."""
    try:
        matches = list(_PLACEHOLDER.finditer(text, timeout=_TIMEOUT))
        found = [m.group() for m in matches]
        if len(set(minted_tokens)) != len(minted_tokens) or set(found) != set(minted_tokens):
            return False
        if not allow_repeats and len(found) != len(minted_tokens):
            return False
        masked = list(text)
        for match in matches:
            masked[match.start():match.end()] = ' ' * (match.end()-match.start())
        remaining = ''.join(masked)
        if not remaining.strip():
            return True
        hits, reasons = _scan(remaining, threshold, strict_numeric)
        return not hits and not reasons
    except (TimeoutError, CanonicalizationError, ValueError, RuntimeError, OSError):
        return False


def inspect(text: str, *, enabled_categories: set[str] | None = None,
            threshold: float = 3.8, strict_numeric: bool = False) -> DLPResult:
    """Redact supported findings and block on any uncertainty or disabled category."""
    if enabled_categories is None:
        enabled_categories = set(CATEGORIES)
    if not set(enabled_categories) <= set(CATEGORIES) or not 3.0 <= threshold <= 5.0:
        raise ValueError('invalid DLP policy')
    try:
        if _PLACEHOLDER.search(text, timeout=_TIMEOUT):
            return DLPResult(None, [], {}, ['placeholder_collision'])
        candidates, reasons = _scan(text, threshold, strict_numeric)
        merged = _merge(candidates)
        counts: dict[str, int] = {}
        spans = []
        for item in merged:
            counts[item.category] = counts.get(item.category, 0) + 1
            spans.append({'original_span': [item.start, item.end], 'token': f'[{item.category}_{counts[item.category]}]',
                          'category': item.category, 'confidence': item.confidence, 'validator_used': item.validator})
        # A disabled detector anywhere in an overlap component still blocks.
        if any(item.category not in enabled_categories for item in candidates):
            reasons.append('disabled_category_detected')
        if reasons:
            return DLPResult(None, spans, counts, sorted(set(reasons)))
        output = text
        for span in reversed(spans):
            start, end = span['original_span']
            output = output[:start] + span['token'] + output[end:]
        if not residual_scan(output, [s['token'] for s in spans], threshold=threshold, strict_numeric=strict_numeric):
            return DLPResult(None, spans, counts, ['residual_pii_detected'])
        return DLPResult(output, spans, counts, [])
    except CanonicalizationError as exc:
        return DLPResult(None, [], {}, [exc.reason])
    except (TimeoutError, ValueError, RuntimeError, OSError):
        return DLPResult(None, [], {}, ['dlp_scan_error'])


def contains_sensitive(text: str) -> bool:
    """Conservative callback for decoded-content inspection."""
    result = inspect(text)
    return result.blocked or bool(result.redactions)
