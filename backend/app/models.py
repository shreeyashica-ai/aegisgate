"""Pydantic models for AegisGate API requests, responses, and records."""

from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class DecisionAction(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    BLOCK = "block"


class ToolSensitivity(str, Enum):
    PRIVATE_READ = "private-read"
    OUTBOUND = "outbound"
    DESTRUCTIVE = "destructive"
    SAFE = "safe"


class GuardIngestRequest(BaseModel):
    session_id: str = Field(..., min_length=1, description="Unique session identifier")
    source: str = Field(..., min_length=1, description="Untrusted source label (e.g., pdf, email, webpage)")
    content: str = Field(..., description="Untrusted content ingested into the session")


class GuardIngestResponse(BaseModel):
    session_id: str
    tainted: bool
    taint_sources: list[str]
    ml_risk: float = 0.0
    message: str


class GuardCallRequest(BaseModel):
    session_id: str = Field(..., min_length=1, description="Unique session identifier")
    role: str = Field(..., min_length=1, description="Agent role (e.g., summarizer, assistant, admin)")
    tool: str = Field(..., min_length=1, description="Tool name to invoke")
    args: dict[str, Any] = Field(default_factory=dict, description="Tool arguments")
    source_content: Optional[str] = Field(
        default=None,
        description="Optional untrusted content accompanying this step; marks session tainted if provided",
    )


class GuardCallResponse(BaseModel):
    decision_id: int
    session_id: str
    role: str
    tool: str
    target: str
    sensitivity: str
    tainted: bool
    trifecta: bool
    canary_alert: bool
    canary_hits: list[str]
    secret_findings: list[dict[str, str]]
    ml_risk: float = 0.0
    risk_score: float
    risk_breakdown: dict[str, float]
    decision: DecisionAction
    reasons: list[str]
    tool_result: Optional[dict[str, Any]] = None
    created_at: str


class SessionRecord(BaseModel):
    session_id: str
    tainted: bool
    taint_sources: list[str]
    private_data_read: bool
    ml_risk: float = 0.0
    created_at: str
    updated_at: str


class DecisionRecord(BaseModel):
    id: int
    session_id: str
    role: str
    tool: str
    target: str
    args: dict[str, Any]
    sensitivity: str
    tainted: bool
    trifecta: bool
    canary_alert: bool
    canary_hits: list[str]
    secret_findings: list[dict[str, str]]
    ml_risk: float = 0.0
    risk_score: float
    risk_breakdown: dict[str, float]
    decision: DecisionAction
    reasons: list[str]
    tool_result: Optional[dict[str, Any]] = None
    created_at: str


class CanaryCreateRequest(BaseModel):
    label: str = Field(..., min_length=1, description="Descriptive label for the canary token")
    plant_in_file: Optional[str] = Field(
        default=None,
        description="Optional filename inside backend/sandbox/ to plant this canary token into",
    )


class CanaryRecord(BaseModel):
    id: int
    label: str
    token: str
    planted_in: Optional[str] = None
    hit_count: int
    last_triggered_at: Optional[str] = None
    created_at: str


class AuditEntryRecord(BaseModel):
    id: int
    decision_id: int
    timestamp: str
    session_id: str
    role: str
    tool: str
    target: str
    decision: str
    risk_score: float
    trifecta: bool
    canary_alert: bool
    reasons: list[str]
    prev_hash: str
    entry_hash: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_id: Optional[int] = None
    message: str
