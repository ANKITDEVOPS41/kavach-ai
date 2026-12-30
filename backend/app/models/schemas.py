"""Strict wire contracts for KAVACH's authenticated API."""
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

Role = Literal['EMPLOYEE', 'APPROVER', 'AUDITOR']
Id = Annotated[str, StringConstraints(pattern=r'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')]
Hash = Annotated[str, StringConstraints(pattern=r'^[a-f0-9]{64}$')]
Token = Annotated[str, StringConstraints(pattern=r'^\[[A-Z_]+_[1-9][0-9]*\]$')]
Category = Literal['AADHAAR','ACCOUNT','AWS_KEY','CARD','EMAIL','ENTROPY_SECRET','GITHUB_PAT','GOOGLE_KEY','IBAN','JWT','LABELED_SECRET','PAN','PHONE_IN','PRIVATE_KEY','SSN','UPI']
Decision = Literal['ALLOW','REDACT','BLOCK']
State = Literal['SUBMITTED','BLOCKED_PRECHECK','BLOCKED_LOCAL_AI','BLOCKED_POLICY','PENDING_APPROVAL','REJECTED_BY_HUMAN','EXPIRED','APPROVED_ROUTING','COMPLETED','BLOCKED_OUTPUT_GUARDRAIL','CLOUD_ERROR','INTERNAL_ERROR']
MS = Annotated[int, Field(ge=0)]
NS = Annotated[str, StringConstraints(pattern=r'^[0-9]{1,20}$')]

class Login(Strict):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)

class UserView(Strict):
    id: Id
    email: str
    role: Role
    is_demo: bool

class AuthResponse(Strict):
    access_token: str
    token_type: Literal['bearer'] = 'bearer'
    expires_in: Literal[900] = 900
    user: UserView

class RoleSwitch(Strict):
    role: Role

class Inspect(Strict):
    text: str = Field(min_length=1, max_length=8000)

    @field_validator('text')
    @classmethod
    def valid_text(cls, value: str) -> str:
        try:
            if not value.strip() or '\0' in value or len(value.encode('utf-8')) > 32000:
                raise ValueError('invalid text')
        except UnicodeEncodeError as exc:
            raise ValueError('invalid text') from exc
        return value

class Review(Strict):
    approve: bool
    note: str = Field(min_length=10, max_length=300)

    @field_validator('note')
    @classmethod
    def valid_note(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 10:
            raise ValueError('note too short')
        return value

class Span(Strict):
    original_span: Annotated[list[int], Field(min_length=2,max_length=2)]
    token: Token
    category: Category
    confidence: Literal['validated','format','suspected']
    validator_used: str = Field(max_length=40)

class Classification(Strict):
    risk: Literal['safe','sensitive','prohibited','uncertain']
    rationale: str = Field(max_length=200)
    detected_categories: list[Category] = Field(max_length=16)

    @field_validator('detected_categories')
    @classmethod
    def unique_categories(cls, value):
        if len(set(value)) != len(value):
            raise ValueError('duplicate categories')
        return value

class Proposal(Strict):
    summary: str = Field(min_length=1,max_length=800)
    action: Literal['draft_only','review_only']
    preserved_tokens: list[Token] = Field(max_length=64)

    @field_validator('preserved_tokens')
    @classmethod
    def unique_tokens(cls, value):
        if len(set(value)) != len(value):
            raise ValueError('duplicate tokens')
        return value

class Latency(Strict):
    preprocess_ms: MS | None = None
    ollama_ms: MS | None = None
    policy_ms: MS | None = None
    total_inspection_ms: MS | None = None
    cloud_ms: MS | None = None
    output_guard_ms: MS | None = None

class ReceiptBody(Strict):
    seq: int = Field(ge=1)
    request_id: Id | None
    event_type: Literal['SUBMISSION','INSPECTION','APPROVAL','REJECTION','EXPIRATION','CLOUD_INTENT','CLOUD_EXECUTION','RECOVERY','POLICY_UPDATE','POLICY_ACTIVATION','DEMO_ROLE_SWITCH','BENCHMARK_COMPLETION','PAYMENT_ISSUE','PAYMENT_VERIFY','PAYMENT_REVIEW']
    actor_id: Id | None
    actor_role: Literal['EMPLOYEE','APPROVER','AUDITOR','SYSTEM']
    policy_id: Id | None
    policy_hash: Hash | None
    classifier_mode: Literal['deterministic-edge','ollama','hybrid','injected','not-run'] | None = None
    decision: Decision | Literal['HARD_BLOCK','STEP_UP_HOLD'] | None
    reason_codes: list[str]
    redactions: dict[Category, Annotated[int, Field(ge=1)]]
    payload_hash: Hash | None
    output_hash: Hash | None
    cloud_called: bool
    provider_response_received: bool
    latency_breakdown_ms: Latency
    timestamp_ns: NS
    previous_hash: Hash
    key_id: Hash
    kid: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._-]{1,128}$')
    tenant_id: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._-]{1,64}$')
    review_note_hash: Hash | None
    state: State | None

class Receipt(ReceiptBody):
    receipt_hash: Hash
    ed25519_signature: str

class RequestView(Strict):
    request_id: Id
    submitter_id: Id
    policy_id: Id
    policy_hash: Hash
    state: State
    decision: Decision | None
    reason_codes: list[str]
    sanitized_payload: str | None
    spans: list[Span]
    redactions: dict[Category,int]
    local_risk: Literal['safe','sensitive','prohibited','uncertain','unavailable'] | None
    approval_required: bool
    expires_at_ms: MS | None
    reviewer_id: Id | None
    review_note: str | None
    reviewed_at_ms: MS | None
    cloud_attempted: bool
    provider_response_received: bool
    proposal: Proposal | None
    latency: Latency
    receipt: Receipt | None
    created_at_ms: MS
    updated_at_ms: MS

class PolicyImport(Strict):
    yaml_text: str = Field(min_length=1,max_length=32768)

class TamperInput(Strict):
    seq: int = Field(ge=1)
    mode: Literal['body','link','signature']

class RestoreInput(Strict):
    session_id: Id

class BenchmarkInput(Strict):
    fixture_ids: list[Literal['N01','N02','P01','P02','P03','S01','S02','I01','I02','I03','O01','D01']] = Field(min_length=1,max_length=12)

    @field_validator('fixture_ids')
    @classmethod
    def unique_ids(cls, value):
        if len(set(value)) != len(value):
            raise ValueError('duplicate fixture IDs')
        return value
