"""
SentinelX — Next-Gen AI SIEM
Author : Nikesh Mandal
LinkedIn: https://www.linkedin.com/in/nikesh-mandal-6a208a216/
GitHub  : https://github.com/Nikesh9987
License : MIT (c) Nikesh Mandal

Pydantic v2 request/response schemas for the SentinelX REST API.
"""

from datetime import datetime
from typing import Any, Dict, Generic, List, Literal, Optional, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from app.models import AlertStatus, Severity, Verdict

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Generic pagination
# ---------------------------------------------------------------------------
class Page(BaseModel, Generic[T]):
    items: List[T]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Events / ingestion
# ---------------------------------------------------------------------------
class EventOut(ORMModel):
    id: int
    event_uid: str
    timestamp: datetime
    ingested_at: datetime
    source: str
    host: Optional[str] = None
    channel: Optional[str] = None
    provider: Optional[str] = None
    event_id: Optional[int] = None
    category: str
    action: Optional[str] = None
    outcome: str
    level: Optional[str] = None
    username: Optional[str] = None
    target_user: Optional[str] = None
    domain: Optional[str] = None
    logon_type: Optional[int] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    process_name: Optional[str] = None
    process_path: Optional[str] = None
    command_line: Optional[str] = None
    parent_process: Optional[str] = None
    file_hash: Optional[str] = None
    message: Optional[str] = None
    raw: Optional[Dict[str, Any]] = None
    extra: Dict[str, Any] = Field(default_factory=dict)


class IngestRequest(BaseModel):
    """Batch of raw log records sent by agent.py / simulate_attacks.py / curl."""

    source: str = Field(default="agent", max_length=32, description="agent | simulator | syslog | file | api")
    host: Optional[str] = Field(default=None, max_length=255, description="Default host if a record has none")
    format: Literal["auto", "windows_event", "syslog", "auth_log", "json"] = "auto"
    events: List[Dict[str, Any]] = Field(min_length=1, max_length=5000)


class IngestResponse(BaseModel):
    received: int
    ingested: int
    duplicates: int
    rejected: int
    alerts_created: int
    alerts_updated: int = 0
    errors: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# AI triage & enrichment
# ---------------------------------------------------------------------------
class AITriageResult(BaseModel):
    verdict: Verdict
    true_positive_likelihood: int = Field(ge=0, le=100)
    risk_score: int = Field(ge=0, le=100)
    summary: str
    next_steps: List[str] = Field(default_factory=list)
    provider: str = "mock"


class IOCResult(BaseModel):
    indicator: str
    indicator_type: Literal["ip", "hash", "domain"]
    provider: str
    reputation_score: int = Field(ge=0, le=100)
    is_malicious: bool
    is_mock: bool = False
    details: Dict[str, Any] = Field(default_factory=dict)
    checked_at: Optional[datetime] = None


class EnrichmentOut(BaseModel):
    iocs: List[IOCResult] = Field(default_factory=list)
    max_reputation: int = 0
    combined_severity_score: int = 0
    enriched_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
class AlertOut(ORMModel):
    id: int
    alert_uid: str
    rule_id: str
    rule_name: str
    title: str
    description: Optional[str] = None
    severity: Severity
    status: AlertStatus
    mitre_tactic_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    host: Optional[str] = None
    username: Optional[str] = None
    src_ip: Optional[str] = None
    event_count: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None
    mttd_seconds: Optional[float] = None
    severity_score: int = 0
    risk_score: int = 0
    ai_verdict: Optional[Verdict] = None
    assignee: Optional[str] = None


class AlertDetail(AlertOut):
    matched_fields: Dict[str, Any] = Field(default_factory=dict)
    indicators: Dict[str, Any] = Field(default_factory=dict)
    enrichment: Dict[str, Any] = Field(default_factory=dict)
    enriched_at: Optional[datetime] = None
    ai_summary: Optional[str] = None
    ai_next_steps: List[str] = Field(default_factory=list)
    ai_provider: Optional[str] = None
    ai_triaged_at: Optional[datetime] = None
    notes: Optional[str] = None
    events: List[EventOut] = Field(default_factory=list)


class AlertUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    assignee: Optional[str] = Field(default=None, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=10000)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
class RuleOut(BaseModel):
    id: str
    name: str
    description: str = ""
    severity: Severity
    enabled: bool = True
    rule_type: str = "match"  # match | threshold
    tags: List[str] = Field(default_factory=list)
    mitre_tactic_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    trigger_count: int = 0
    last_triggered_at: Optional[datetime] = None
    definition: Dict[str, Any] = Field(default_factory=dict)


class RuleToggle(BaseModel):
    enabled: bool


# ---------------------------------------------------------------------------
# Dashboard statistics
# ---------------------------------------------------------------------------
class KpiStats(BaseModel):
    total_events: int
    events_last_24h: int
    active_alerts: int
    critical_threats: int
    high_alerts: int
    mttd_seconds: Optional[float] = None
    alerts_by_severity: Dict[str, int] = Field(default_factory=dict)
    alerts_by_status: Dict[str, int] = Field(default_factory=dict)


class TimelinePoint(BaseModel):
    bucket: datetime
    events: int
    alerts: int = 0


class MitreBreakdownItem(BaseModel):
    tactic_id: Optional[str] = None
    tactic: str
    count: int
    techniques: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
class HealthOut(BaseModel):
    status: Literal["ok", "degraded"]
    app: str
    version: str
    author: str
    environment: str
    database: str
    database_ok: bool
    rules_loaded: int = 0
    integrations: Dict[str, Any] = Field(default_factory=dict)