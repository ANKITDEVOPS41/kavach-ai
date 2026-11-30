"""Project-specific canonical JSON used by policies and audit receipts.

This is intentionally not advertised as RFC 8785 canonicalization.
"""
import hashlib
import itertools
import json
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import regex

CONFUSABLES_SHA256 = '95bd0aad6dced5ebc63436f459c06ab21a8d107cd842fb57f5c3a1e91bca8611'


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def canonical_hash(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def canonical_receipt(value: object) -> str:
    """Receipt values exclude floats, even finite ones."""
    def check(item: object) -> None:
        if item is None or type(item) in (str, int, bool):
            return
        if isinstance(item, list):
            for element in item:
                check(element)
            return
        if isinstance(item, dict) and all(isinstance(k, str) for k in item):
            for element in item.values():
                check(element)
            return
        raise ValueError('receipt contains unsupported value')
    check(value)
    return canonical_json(value)


class CanonicalizationError(ValueError):
    """A detector view cannot safely be mapped back to the input."""
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class View:
    name: str
    text: str
    mapping: tuple[tuple[int, int], ...]


def map_span(view: View, start: int, end: int) -> tuple[int, int]:
    if not (0 <= start < end <= len(view.mapping)):
        raise ValueError('invalid detector span')
    ranges = view.mapping[start:end]
    return min(s for s, _ in ranges), max(e for _, e in ranges)


def _normalized(text: str) -> str:
    text = unicodedata.normalize('NFKC', text.replace('\r\n', '\n').replace('\r', '\n')).casefold()
    return ''.join(ch for ch in text if unicodedata.category(ch) != 'Cf' and ch not in '\u200b\u200c\u200d\u2060\ufeff')


@lru_cache(maxsize=1)
def _source_confusables() -> tuple[tuple[str, str], ...]:
    path = Path(__file__).resolve().parent.parent / 'data' / 'confusables.txt'
    manifest = path.with_suffix('.sha256')
    data = path.read_bytes()
    expected = manifest.read_text(encoding='ascii').strip()
    if expected != CONFUSABLES_SHA256 or hashlib.sha256(data).hexdigest() != CONFUSABLES_SHA256:
        raise RuntimeError('Unicode confusables dataset integrity failure')
    mappings = []
    for line in data.decode('utf-8').splitlines():
        line = line.partition('#')[0].strip()
        if not line:
            continue
        fields = [field.strip() for field in line.split(';')]
        if len(fields) < 3:
            raise RuntimeError('invalid Unicode confusables data')
        source = ''.join(chr(int(cp, 16)) for cp in fields[0].split())
        target = ''.join(chr(int(cp, 16)) for cp in fields[1].split())
        mappings.append((source, target))
    if not mappings:
        raise RuntimeError('empty Unicode confusables dataset')
    return tuple(mappings)


@lru_cache(maxsize=1)
def _confusables() -> tuple[dict[str, str], int]:
    mapping: dict[str, str] = {}
    for source, target in _source_confusables():
        # Input is already normalized: sources altered by NFKC/casefold cannot
        # occur in this view and must not override a distinct official source.
        if source and source == _normalized(source):
            target = _normalized(target)
            mapping.setdefault(source, target)
    if not mapping:
        raise RuntimeError('empty Unicode confusables dataset')
    return mapping, max(map(len, mapping))


@lru_cache(maxsize=1)
def _encoding_confusables() -> tuple[dict[str, str], int]:
    """Preserve ASCII and case when examining case-sensitive encoded data."""
    mapping = {source: target for source, target in _source_confusables()
               if any(ord(ch) > 127 for ch in source)}
    return mapping, max(map(len, mapping))


def encoding_skeleton(text: str) -> str:
    mapping, max_length = _encoding_confusables()
    result: list[str] = []
    index = 0
    while index < len(text):
        size = min(max_length, len(text) - index)
        while size and text[index:index + size] not in mapping:
            size -= 1
        if size:
            result.append(mapping[text[index:index + size]])
        else:
            size = 1
            result.append(text[index])
        index += size
    return ''.join(result)


@lru_cache(maxsize=1)
def _encoding_alternates() -> dict[str, tuple[str, ...]]:
    """Find ASCII alternatives sharing an official confusable target."""
    mappings = _source_confusables()
    ascii_sources: dict[str, set[str]] = {}
    for source, target in mappings:
        if len(source) == 1 and source.isascii() and source.isalnum():
            ascii_sources.setdefault(target, set()).add(source)
    alternatives = {}
    for source, target in mappings:
        if len(source) != 1 or source.isascii():
            continue
        values = set(ascii_sources.get(target, ()))
        if len(target) == 1 and target.isascii() and target.isalnum():
            values.add(target)
        if values:
            alternatives[source] = tuple(sorted(values))
    return alternatives


def encoding_variants(text: str, limit: int = 8) -> list[str]:
    """Bound alternative readings; callers must fail closed on ambiguity."""
    lookup = _encoding_alternates()
    if not any(ch in lookup for ch in text):
        return [text]
    options = [lookup.get(ch, (ch,)) for ch in text]
    return [''.join(choice) for choice in itertools.islice(itertools.product(*options), limit)]


def skeletonize(view: View) -> View:
    mapping, max_length = _confusables()
    chars: list[str] = []
    ranges: list[tuple[int, int]] = []
    index = 0
    while index < len(view.text):
        size = min(max_length, len(view.text) - index)
        while size and view.text[index:index + size] not in mapping:
            size -= 1
        if size:
            replacement = mapping[view.text[index:index + size]]
            source = map_span(view, index, index + size)
        else:
            size = 1
            replacement = view.text[index]
            source = view.mapping[index]
        chars.append(replacement)
        ranges.extend([source] * len(replacement))
        index += size
    return View('skeleton', ''.join(chars), tuple(ranges))


def canonical_views(text: str) -> list[View]:
    if not isinstance(text, str) or not text or not text.strip():
        raise CanonicalizationError('invalid_input')
    try:
        encoded = text.encode('utf-8')
    except UnicodeEncodeError as exc:
        raise CanonicalizationError('invalid_input') from exc
    if len(text) > 8000 or len(encoded) > 32000 or '\0' in text:
        raise CanonicalizationError('invalid_input')
    if any('\u202a' <= ch <= '\u202e' or '\u2066' <= ch <= '\u2069' for ch in text):
        raise CanonicalizationError('obfuscation_control')
    original = View('original', text, tuple((i, i + 1) for i in range(len(text))))
    parts: list[str] = []
    spans: list[tuple[int, int]] = []
    try:
        clusters = regex.finditer(r'\X', text, timeout=0.05)
        for match in clusters:
            value = _normalized(match.group())
            parts.append(value)
            spans.extend([match.span()] * len(value))
    except TimeoutError as exc:
        raise CanonicalizationError('detector_timeout') from exc
    normalized = ''.join(parts)
    if normalized != _normalized(text):
        raise CanonicalizationError('ambiguous_normalization')
    mapped = View('normalized', normalized, tuple(spans))
    return [original, mapped, skeletonize(mapped)]
