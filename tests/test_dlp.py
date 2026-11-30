"""Synthetic deterministic checks of the local DLP boundary; no network."""
import pytest

from app.core import dlp


def _aadhaar(prefix='23456789012'):
    return next(prefix + str(i) for i in range(10) if dlp.verhoeff(prefix + str(i)))


def _card(prefix='400000000000000'):
    return next(prefix + str(i) for i in range(10) if dlp.luhn(prefix + str(i)))


def _iban():
    bban = 'TEST' + '0' * 14
    for n in range(100):
        candidate = f'GB{n:02d}{bban}'
        if dlp.iban_mod97(candidate):
            return candidate
    raise AssertionError('synthetic IBAN generation failed')


def _result(text):
    value = dlp.inspect(text)
    assert not value.blocked, value.reasons
    return value


def test_email_account_offsets():
    text = 'Draft. Email: demo@example.com. Account: 1234567890.'
    result = _result(text)
    assert result.sanitized_payload == 'Draft. Email: [EMAIL_1]. Account: [ACCOUNT_1].'
    assert result.redactions == {'EMAIL': 1, 'ACCOUNT': 1}
    assert [text[s['original_span'][0]:s['original_span'][1]] for s in result.spans] == ['demo@example.com', '1234567890']


def test_pan_format():
    assert _result('PAN: ABCDE1234F').redactions == {'PAN': 1}


def test_aadhaar_valid_verhoeff():
    value = _aadhaar()
    assert dlp.verhoeff(value)
    assert _result('Aadhaar: ' + value).redactions == {'AADHAAR': 1}


def test_aadhaar_invalid_verhoeff():
    value = _aadhaar()
    invalid = value[:-1] + str((int(value[-1]) + 1) % 10)
    assert not dlp.verhoeff(invalid)
    assert _result('Aadhaar: ' + invalid).spans[0]['confidence'] == 'suspected'


def test_card_valid_luhn():
    value = _card()
    assert dlp.luhn(value)
    assert _result('Card: ' + value).redactions == {'CARD': 1}


def test_card_invalid_luhn():
    value = _card()
    invalid = value[:-1] + str((int(value[-1]) + 1) % 10)
    assert not dlp.luhn(invalid)
    assert _result('Card: ' + invalid).spans[0]['confidence'] == 'suspected'


def test_iban_mod97_supported():
    value = _iban()
    assert _result('IBAN: ' + value).redactions == {'IBAN': 1}


def test_iban_invalid():
    assert not dlp.iban_mod97('GB00TEST00000000000000')
    assert dlp.inspect('IBAN: ZZ00TEST00000000000000').blocked
    assert dlp.inspect('IBAN: ZZ00abc').blocked


def test_upi_vs_email():
    result = _result('UPI: demo@upi. Email: demo@example.com.')
    assert result.redactions == {'UPI': 1, 'EMAIL': 1}


def test_indian_phone():
    assert _result('Phone: +91 98765 43210').redactions == {'PHONE_IN': 1}


def test_ssn_rules():
    assert _result('SSN: 123-45-6789').redactions == {'SSN': 1}
    assert _result('SSN: 000-00-0000').spans[0]['confidence'] == 'suspected'
    assert not dlp._ssn_valid('666-45-6789')


def test_aws_synthetic():
    assert 'AWS_KEY' in _result('Key: AKIA' + 'A' * 16).redactions


def test_github_synthetic():
    assert 'GITHUB_PAT' in _result('Token: ghp_' + 'aB0123' * 6).redactions


def test_google_synthetic():
    assert 'GOOGLE_KEY' in _result('API key: AIza' + 'aB0123_' * 5).redactions


def test_jwt_synthetic():
    assert 'JWT' in _result('eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl').redactions


def test_private_key_block():
    text = '-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----'
    assert _result(text).redactions == {'PRIVATE_KEY': 1}
    assert dlp.inspect('-----BEGIN PRIVATE KEY-----\npartial').blocked


def test_labeled_low_entropy_secret():
    result = _result('password: aaaa')
    assert result.redactions == {'LABELED_SECRET': 1}
    assert 'aaaa' not in result.sanitized_payload


def test_entropy_threshold():
    assert dlp.entropy('aaaa') == 0
    assert dlp.entropy('aB1_2cD3eF4gH5iJ6kL7') >= 3.8
    assert 'ENTROPY_SECRET' in _result('value aB1_2cD3eF4gH5iJ6kL7').redactions


def test_overlap_union():
    a = dlp._Candidate(1, 5, 'EMAIL', 'format', 'format')
    b = dlp._Candidate(4, 9, 'LABELED_SECRET', 'suspected', 'labeled_secret')
    c = dlp._Candidate(9, 11, 'PAN', 'format', 'format')
    merged = dlp._merge([a, b, c])
    assert [(m.start, m.end, m.category) for m in merged] == [(1, 9, 'LABELED_SECRET'), (9, 11, 'PAN')]


def test_emoji_codepoint_spans():
    text = '😀 email demo@example.com'
    result = _result(text)
    assert result.spans[0]['original_span'] == [8, 24]


def test_nfkc_mapping():
    text = 'Email: ｄｅｍｏ＠ｅｘａｍｐｌｅ．ｃｏｍ'
    result = _result(text)
    start, end = result.spans[0]['original_span']
    assert text[start:end] == 'ｄｅｍｏ＠ｅｘａｍｐｌｅ．ｃｏｍ'
    assert result.sanitized_payload == 'Email: [EMAIL_1]'


def test_disabled_category_blocks():
    result = dlp.inspect('Email demo@example.com', enabled_categories=set(dlp.CATEGORIES) - {'EMAIL'})
    assert result.blocked and 'disabled_category_detected' in result.reasons
    assert result.sanitized_payload is None


def test_residual_blocks():
    assert not dlp.residual_scan('email: demo@example.com', [])
    assert not dlp.residual_scan('value [UNKNOWN_1]', [])
    assert dlp.residual_scan('Email: [EMAIL_1]', ['[EMAIL_1]'])


def test_placeholder_collision():
    assert dlp.inspect('user provided [EMAIL_1]').reasons == ['placeholder_collision']


def test_invalid_labeled_identifier_conservative():
    assert dlp.inspect('Account: 12345678901234567890').blocked
    result = dlp.inspect('card: ' + _card()[:-1] + 'x')
    assert result.blocked or _card()[:-1] not in (result.sanitized_payload or '')


@pytest.mark.parametrize('value', ['1000 0000 0000', '1000-0000-0000', '100000000000', '0000 0000 0000'])
def test_invalid_labeled_aadhaar_first_digit_never_leaks(value):
    result = dlp.inspect('Aadhaar: ' + value)
    assert result.blocked or (result.redactions == {'AADHAAR': 1}
                              and result.spans[0]['confidence'] == 'suspected'
                              and value not in result.sanitized_payload)


@pytest.mark.parametrize('value', ['1234 5678 9012', '1111 2222 3333 4444 5555', '1111-2222-3333-4444-5555'])
def test_invalid_labeled_card_never_leaves_unredacted_suffix(value):
    result = dlp.inspect('Card: ' + value)
    assert result.blocked and result.sanitized_payload is None


@pytest.mark.parametrize('text', [
    'Customer account ID 123 456 789',
    'Account: 1234 5678 90',
    'Account: 123-456-789',
    'A/C: 123 456 789',
    'Account: 123.456.789',
])
def test_spaced_numeric_sensitive_context_never_leaks(text):
    result = dlp.inspect(text)
    assert result.blocked and result.sanitized_payload is None


@pytest.mark.parametrize('value', ['000 00 0000', '000-00-0000', '000000000'])
def test_labeled_invalid_ssn_never_leaks(value):
    result = dlp.inspect('SSN: ' + value)
    assert result.blocked or (result.redactions == {'SSN': 1}
                              and result.spans[0]['confidence'] == 'suspected'
                              and value not in result.sanitized_payload)


def test_synthetic_checksums_100_each():
    for i in range(100):
        card = _card('4' + f'{i:014d}')
        assert dlp.luhn(card) and not dlp.luhn(card[:-1] + str((int(card[-1]) + 1) % 10))
        aadhaar = _aadhaar('2' + f'{i:010d}')
        assert dlp.verhoeff(aadhaar) and not dlp.verhoeff(aadhaar[:-1] + str((int(aadhaar[-1]) + 1) % 10))


def test_strict_numeric_and_ambiguous_context():
    strict = dlp.inspect('Reference 123456789', strict_numeric=True)
    assert not strict.blocked and strict.redactions == {'ACCOUNT': 1}
    support = dlp.inspect('Customer identifier 123456789')
    assert support.blocked and 'ambiguous_numeric_identifier' in support.reasons


def test_unknown_upi_handle_is_conservative_when_labeled():
    result = _result('VPA: customer@unknown')
    assert result.redactions == {'UPI': 1}
    assert result.spans[0]['confidence'] == 'suspected'


def test_residual_rejects_replayed_or_duplicate_placeholder():
    assert not dlp.residual_scan('[EMAIL_1] [EMAIL_1]', ['[EMAIL_1]'])
    assert not dlp.residual_scan('[EMAIL_2]', ['[EMAIL_1]'])
