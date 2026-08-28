"""
DB models — SQLAlchemy ORM.
Dev: SQLite. Prod: PostgreSQL (1-line swap in DATABASE_URL).
Tables: events, incidents, reports.
"""
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean, Column, DateTime, Float, Integer,
    JSON, String, Text, ForeignKey, Index,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class EventRecord(Base):
    __tablename__ = "events"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    event_id    = Column(String(64), unique=True, default=lambda: str(uuid.uuid4()))
    incident_id = Column(String(36), ForeignKey("incidents.incident_id"), nullable=True, index=True)
    timestamp   = Column(DateTime(timezone=True), nullable=False, index=True)
    source_ip   = Column(String(45), nullable=True, index=True)
    dest_ip     = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    dest_port   = Column(Integer, nullable=True)
    user        = Column(String(255), nullable=True)
    host        = Column(String(255), nullable=True, index=True)
    event_type  = Column(String(100), nullable=True, index=True)
    severity    = Column(String(20), nullable=True)
    raw_message = Column(Text, nullable=True)
    source_format = Column(String(30), nullable=True)
    dedup_count = Column(Integer, default=1)
    extra       = Column(JSON, nullable=True)
    created_at  = Column(DateTime(timezone=True), default=lambda: datetime.now(tz=timezone.utc))

    incident = relationship("IncidentRecord", back_populates="events")

    __table_args__ = (
        Index("ix_events_ts_src", "timestamp", "source_ip"),
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id":     self.event_id,
            "incident_id":  self.incident_id,
            "timestamp":    self.timestamp.isoformat() if self.timestamp else None,
            "source_ip":    self.source_ip,
            "dest_ip":      self.dest_ip,
            "source_port":  self.source_port,
            "dest_port":    self.dest_port,
            "user":         self.user,
            "host":         self.host,
            "event_type":   self.event_type,
            "severity":     self.severity,
            "raw_message":  self.raw_message,
            "source_format": self.source_format,
            "dedup_count":  self.dedup_count,
            "extra":        self.extra,
        }


class IncidentRecord(Base):
    __tablename__ = "incidents"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(36), unique=True, default=lambda: str(uuid.uuid4()), index=True)
    first_seen  = Column(DateTime(timezone=True), nullable=True)
    last_seen   = Column(DateTime(timezone=True), nullable=True)
    event_count = Column(Integer, default=0)
    source_ips  = Column(JSON, nullable=True)   # list[str]
    hosts       = Column(JSON, nullable=True)   # list[str]
    event_types = Column(JSON, nullable=True)   # list[str]
    priority    = Column(String(2), nullable=True)  # P0-P3
    status      = Column(String(20), default="open")
    created_at  = Column(DateTime(timezone=True), default=lambda: datetime.now(tz=timezone.utc))

    events  = relationship("EventRecord", back_populates="incident")
    reports = relationship("ReportRecord", back_populates="incident")


class ReportRecord(Base):
    __tablename__ = "reports"

    id                = Column(Integer, primary_key=True, autoincrement=True)
    case_id           = Column(String(36), unique=True, default=lambda: str(uuid.uuid4()), index=True)
    incident_id       = Column(String(36), ForeignKey("incidents.incident_id"), nullable=True)
    priority          = Column(String(2), nullable=True)
    generated_at      = Column(DateTime(timezone=True), default=lambda: datetime.now(tz=timezone.utc))
    pdf_path          = Column(String(512), nullable=True)
    ttps              = Column(JSON, nullable=True)   # list[dict]
    iocs              = Column(JSON, nullable=True)   # list[dict]
    analyst_reviewed  = Column(Boolean, default=False)
    requires_human_review = Column(Boolean, default=False)
    analysis_json     = Column(JSON, nullable=True)  # full agent output

    incident = relationship("IncidentRecord", back_populates="reports")

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id":            self.case_id,
            "incident_id":        self.incident_id,
            "priority":           self.priority,
            "generated_at":       self.generated_at.isoformat() if self.generated_at else None,
            "pdf_path":           self.pdf_path,
            "ttps":               self.ttps,
            "iocs":               self.iocs,
            "analyst_reviewed":   self.analyst_reviewed,
            "requires_human_review": self.requires_human_review,
        }
