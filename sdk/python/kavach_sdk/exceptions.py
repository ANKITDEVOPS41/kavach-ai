"""Public exceptions. HTTP errors expose safe server codes, never credentials."""
from typing import Any


class KavachError(Exception):
    def __init__(self, message: str, *, code: str | None = None, status: int | None = None,
                 request_id: str | None = None, details: list[Any] | None = None):
        super().__init__(message)
        self.code = code or type(self).__name__
        self.status = status
        self.request_id = request_id
        self.details = details or []


class KavachBlockedError(KavachError):
    def __init__(self, decision: str, reason_codes: list[str], risk_score: int,
                 receipt_id: str, receipt: dict[str, Any]):
        super().__init__(decision, code=decision)
        self.decision = decision
        self.reason_codes = reason_codes
        self.risk_score = risk_score
        self.receipt_id = receipt_id
        self.receipt = receipt


class KavachStepUpRequiredError(KavachBlockedError):
    def __init__(self, approval_id: str, reason_codes: list[str], risk_score: int,
                 receipt_id: str, receipt: dict[str, Any]):
        super().__init__('STEP_UP_HOLD', reason_codes, risk_score, receipt_id, receipt)
        self.approval_id = approval_id


class KavachAuthError(KavachError):
    pass


class KavachConflictError(KavachError):
    pass


class KavachValidationError(KavachError):
    pass


class KavachUnavailableError(KavachError):
    pass


class KavachSignatureError(KavachError):
    pass

