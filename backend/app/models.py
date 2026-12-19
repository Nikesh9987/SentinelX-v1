"""
SentinelX — Next-Gen AI SIEM
Author : Nikesh Mandal
LinkedIn: https://www.linkedin.com/in/nikesh-mandal-6a208a216/
GitHub  : https://github.com/Nikesh9987
License : MIT (c) Nikesh Mandal

ORM models: normalized Event, Alert (with AI triage + enrichment), RuleState,
IOCEnrichment cache and the alert<->event association table.
"""

import enum
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, UTCDateTime, utcnow


# ---------------------------------------------------------------------------
# Enumerations (stored as plain strings for portability)
# ---------------------------------------------------------------------------
class Severity(enum.StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(enum.StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class EventCategory(enum.StrEnum):
    AUTHENTICATION = "authentication"
    PROCESS = "process"
    ACCOUNT = "account"
    LOG_TAMPERING = "log_tampering"
    NETWORK = "network"
    SYSTEM = "system"
    OTHER = "other"


class EventOutcome(enum.StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Verdict(enum.StrEnum):
    TRUE_POSITIVE = "true_positive"
    LIKELY_TRUE_POSITIVE = "likely_true_positive"
    UNCERTAIN = "uncertain"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    FALSE_POSITIVE = "false_positive"


SEVERITY_WEIGHT: Dict[str, int] = {
    Severity.LOW.value: 25,
    Severity.MEDIUM.value: 50,
    Severity.HIGH.value: 75,
    Severity.CRITICAL.value: 95,
}

# ---------------------------------------------------------------------------
# Association: alert <-> events
# ---------------------------------------------------------------------------
alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", Integer, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", Integer, ForeignKey("events.id", ondelete="CASCADE"), primary_key=True),
)


# ---------------------------------------------------------------------------
# Event (unified normalized schema)
# ---------------------------------------------------------------------------
class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # sha256 dedupe key

    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True, default=utcnow)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    source: Mapped[str] = mapped_column(String(32), index=True, default="unknown")
    host: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    channel: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    provider: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    event_id: Mapped[Optional[int]] = mapped_column(Integer, index=True, nullable=True)

    category: Mapped[str] = mapped_column(String(32), index=True, default=EventCategory.OTHER.value)
    action: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16), default=EventOutcome.UNKNOWN.value)
    level: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    username: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    target_user: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    logon_type: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    src_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True, nullable=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True, nullable=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, index=True, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    process_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    process_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    command_line: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    parent_process: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    extra: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    __table_args__ = (
        Index("ix_events_event_id_ts", "event_id", "timestamp"),
        Index("ix_events_src_ip_ts", "src_ip", "timestamp"),
        Index("ix_events_host_ts", "host", "timestamp"),
        Index("ix_events_category_ts", "category", "timestamp"),
    )

    def __repr__(self) -> str:
        return f"<Event id={self.id} event_id={self.event_id} host={self.host} ts={self.timestamp}>"


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------
class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(32), unique=True, index=True)  # e.g. ALT-20260101-AB12CD
    dedupe_key: Mapped[str] = mapped_column(String(255), index=True)

    rule_id: Mapped[str] = mapped_column(String(128), index=True)
    rule_name: Mapped[str] = mapped_column(String(255))
    title: Mapped[str] = mapped_column(String(512))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    severity: Mapped[str] = mapped_column(String(16), index=True, default=Severity.MEDIUM.value)
    status: Mapped[str] = mapped_column(String(20), index=True, default=AlertStatus.OPEN.value)

    mitre_tactic_id: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    host: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    event_count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    mttd_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)  # first_seen -> created_at

    matched_fields: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    indicators: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)  # {"ips": [], "hashes": []}

    # --- SOAR-Lite enrichment ---
    enrichment: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    severity_score: Mapped[int] = mapped_column(Integer, default=0)  # combined 0-100
    enriched_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)

    # --- AI triage ---
    risk_score: Mapped[int] = mapped_column(Integer, default=0)  # 0-100
    ai_verdict: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_next_steps: Mapped[List[str]] = mapped_column(JSON, default=list)
    ai_provider: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    ai_triaged_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)

    # --- Analyst workflow ---
    assignee: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    events: Mapped[List[Event]] = relationship("Event", secondary=alert_events, lazy="select")

    __table_args__ = (
        Index("ix_alerts_status_sev", "status", "severity"),
        Index("ix_alerts_rule_dedupe", "rule_id", "dedupe_key"),
    )

    def __repr__(self) -> str:
        return f"<Alert {self.alert_uid} rule={self.rule_id} sev={self.severity} status={self.status}>"


# ---------------------------------------------------------------------------
# Rule runtime state (rule definitions live in YAML; enable/disable + stats here)
# ---------------------------------------------------------------------------
class RuleState(Base):
    __tablename__ = "rule_states"

    rule_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    trigger_count: Mapped[int] = mapped_column(Integer, default=0)
    last_triggered_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------------------
# Threat-intel enrichment cache (avoids burning free-tier API quotas)
# ---------------------------------------------------------------------------
class IOCEnrichment(Base):
    __tablename__ = "ioc_enrichments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(255), index=True)
    indicator_type: Mapped[str] = mapped_column(String(16))  # ip | hash | domain
    provider: Mapped[str] = mapped_column(String(32))  # abuseipdb | virustotal
    reputation_score: Mapped[int] = mapped_column(Integer, default=0)  # 0 clean .. 100 malicious
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=False)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    checked_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    __table_args__ = (UniqueConstraint("indicator", "provider", name="uq_ioc_indicator_provider"),)