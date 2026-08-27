from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class EventInput(BaseModel):
    event_id: str | None = None
    timestamp: datetime | None = None
    source: str = Field(min_length=2, max_length=50)
    event_type: str = Field(min_length=2, max_length=80)
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    severity: int = Field(default=3, ge=1, le=10)
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source", "event_type")
    @classmethod
    def normalize_names(cls, value: str) -> str:
        return value.strip().lower().replace(" ", "_")


class IncidentUpdate(BaseModel):
    status: Literal["new", "assigned", "investigating", "contained", "escalated", "resolved", "closed"] | None = None
    assigned_to: str | None = Field(default=None, max_length=80)
    classification: Literal["informational", "suspicious", "malicious", "critical", "false_positive"] | None = None
    actor: str = Field(default="L1 Analyst", max_length=80)
    note: str | None = Field(default=None, max_length=500)


class ActionRequest(BaseModel):
    action: Literal[
        "block_ip", "quarantine_host", "disable_user", "escalate_l2", "escalate_manager",
        "confirm_block", "release_as_safe", "mark_false_positive", "release",
    ]
    actor: str = Field(default="L1 Analyst", max_length=80)
    role: Literal["L1", "L2", "Manager"] | None = None
    reason: str = Field(default="Analyst-approved response", max_length=500)


class PlaybookRun(BaseModel):
    incident_id: int
    actor: str = Field(default="L2 Analyst", max_length=80)
    role: Literal["L1", "L2", "Manager"] | None = None
    approved: bool = False


class ConnectorInput(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    source: str = Field(min_length=2, max_length=50)
    url: str = Field(min_length=8, max_length=500)
    enabled: bool = True


class CommentInput(BaseModel):
    actor: str = Field(default="SOC Analyst", max_length=80)
    comment: str = Field(min_length=1, max_length=1000)
