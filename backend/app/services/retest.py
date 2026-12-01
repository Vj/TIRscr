from __future__ import annotations

import hashlib
from typing import Iterable, List

from app.models.entities import FindingRecord


def compute_finding_fingerprint(
    *,
    rule_id: str | None,
    vulnerability_name: str,
    affected_file: str,
    code_snippet: str,
) -> str:
    """Stable hash linking the same vulnerability across baseline and retest assessments."""
    normalized_snippet = " ".join(code_snippet.strip().split())
    material = f"{rule_id or ''}|{vulnerability_name.strip().lower()}|{affected_file.replace('\\', '/')}|{normalized_snippet}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _serialize_brief(f: FindingRecord) -> dict:
    return {
        "id": f.id,
        "finding_ref": f.finding_ref,
        "fingerprint": f.fingerprint,
        "vulnerability_name": f.vulnerability_name,
        "severity": f.severity,
        "affected_file": f.affected_file,
        "line_start": f.line_start,
        "validation_status": f.validation_status,
        "remediation_status": f.remediation_status,
    }


def compare_assessments(
    base_findings: Iterable[FindingRecord],
    retest_findings: Iterable[FindingRecord],
) -> dict:
    base_map = {f.fingerprint: f for f in base_findings}
    retest_map = {f.fingerprint: f for f in retest_findings}

    fixed: List[dict] = []
    outstanding: List[dict] = []
    newly_introduced: List[dict] = []

    for fp, bf in base_map.items():
        if fp in retest_map:
            outstanding.append(_serialize_brief(retest_map[fp]))
        else:
            fixed.append(_serialize_brief(bf))

    for fp, rf in retest_map.items():
        if fp not in base_map:
            newly_introduced.append(_serialize_brief(rf))

    return {
        "summary": {
            "fixed_count": len(fixed),
            "outstanding_count": len(outstanding),
            "new_count": len(newly_introduced),
        },
        "fixed": fixed,
        "outstanding": outstanding,
        "new": newly_introduced,
    }
