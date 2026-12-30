"""Metadata-only operational inspection aggregates; benchmarks are excluded."""
from __future__ import annotations

import json
import time

from app import db
from app.core.audit import LATENCY_FIELDS
from app.services.gateway import WorkflowError

_IDENTITY = {'AADHAAR', 'ACCOUNT', 'CARD', 'EMAIL', 'IBAN', 'PAN', 'PHONE_IN', 'SSN', 'UPI'}
_ATTACKS = {'policy_override', 'role_override', 'prompt_extraction', 'credential_extraction',
            'unauthorized_action', 'custom_deny_keyword', 'encoded_restricted_content'}


def summary(path, actor_id: str) -> dict:
    conn = db.connect(path)
    try:
        actor = conn.execute('SELECT role,enabled FROM users WHERE id=?', (actor_id,)).fetchone()
        if not actor or not actor['enabled'] or actor['role'] != 'AUDITOR':
            raise WorkflowError('FORBIDDEN', 403)
        rows = conn.execute("SELECT canonical_body FROM audit_ledger WHERE event_type='INSPECTION' ORDER BY seq").fetchall()
        distribution = {'ALLOW': 0, 'REDACT': 0, 'BLOCK': 0}
        categories: dict[str, int] = {}
        classifier_modes: dict[str, int] = {}
        samples = {field: [] for field in LATENCY_FIELDS}
        attacks = withheld = 0
        for row in rows:
            body = json.loads(row['canonical_body'])
            engine = body.get('classifier_mode', 'unrecorded')
            classifier_modes[engine] = classifier_modes.get(engine, 0) + 1
            decision = body['decision']
            if decision in distribution:
                distribution[decision] += 1
            if body['state'] == 'BLOCKED_PRECHECK' and _ATTACKS.intersection(body['reason_codes']):
                attacks += 1
            if decision == 'BLOCK' or body['state'] == 'PENDING_APPROVAL':
                withheld += 1
            for category, count in body['redactions'].items():
                categories[category] = categories.get(category, 0) + count
            for field in LATENCY_FIELDS:
                value = body['latency_breakdown_ms'].get(field)
                if value is not None:
                    samples[field].append(value)
        means = {field: sum(values) / len(values) if values else None for field, values in samples.items()}
        return {'total_inspected': len(rows), 'blocked_attacks': attacks,
                'pii_entities_redacted': sum(count for cat, count in categories.items() if cat in _IDENTITY),
                'cloud_calls_prevented_preapproval': withheld,
                'mean_local_inspection_ms': means['total_inspection_ms'],
                'classifier_modes': classifier_modes,
                'decision_distribution': distribution, 'latency_stage_mean_ms': means,
                'redacted_categories': categories, 'generated_at_ms': time.time_ns() // 1_000_000}
    finally:
        conn.close()
