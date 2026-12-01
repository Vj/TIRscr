from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ValidationStatus(str, Enum):
    POTENTIAL = "Potential"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"


class RemediationStatus(str, Enum):
    OPEN = "Open"
    FIXED = "Fixed"
    ACCEPTED_RISK = "Accepted Risk"
    RETESTED = "Retested"


class StatusChangeEntry(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    actor: str
    field: str
    old_value: str
    new_value: str
    comment: Optional[str] = None


class Finding(BaseModel):
    finding_id: str
    vulnerability_name: str
    severity: Severity
    cwe: str
    owasp_mapping: str
    affected_file: str
    line_start: int
    line_end: int
    code_snippet: str
    description: str
    impact: str
    attack_scenario: str
    recommendation: str
    confidence: Confidence = Confidence.MEDIUM
    validation_status: ValidationStatus = ValidationStatus.POTENTIAL
    remediation_status: RemediationStatus = RemediationStatus.OPEN
    source_engine: str = "TIRscr"
    rule_id: Optional[str] = None
    is_secret: bool = False
    manual_notes: Optional[str] = None
    poc_template: Optional[str] = None
    compliance: Dict[str, List[str]] = Field(default_factory=dict)
    status_history: List[StatusChangeEntry] = Field(default_factory=list)