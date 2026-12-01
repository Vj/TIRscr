from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import urlparse

import httpx

ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class LocalLlmPolicyError(ValueError):
    """Raised when LLM triage violates local-only or opt-in policy."""


def validate_loopback_endpoint(base_url: str) -> str:
    """Strictly enforce loopback-only Ollama endpoints so zero client code leaves the host."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise LocalLlmPolicyError(f"Unsupported URL scheme '{parsed.scheme}'.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise LocalLlmPolicyError(
            f"Blocked non-local LLM endpoint '{host}'. TIRscr permits localhost/127.0.0.1 Ollama only."
        )
    return base_url.rstrip("/")


def run_local_ollama_triage(
    *,
    finding_payload: Dict[str, Any],
    base_url: str,
    model: str,
    timeout_seconds: float = 45.0,
) -> Dict[str, Any]:
    """
    Invoke a local Ollama model to suggest True/False Positive triage and remediation guidance.
    Never modifies the finding directly; returns structured consultant advice.
    """
    safe_url = validate_loopback_endpoint(base_url)

    prompt = (
        "You are an application security code reviewer assisting a human consultant. "
        "Analyze the finding below and respond ONLY with a valid JSON object containing keys: "
        '"suggested_validation" ("Confirmed" | "False Positive" | "Potential"), '
        '"confidence" ("High" | "Medium" | "Low"), '
        '"rationale" (concise technical reasoning), '
        '"remediation_patch" (short secure code recommendation), '
        '"safe_poc_guidance" (safe non-destructive verification steps).\n\n'
        f"Vulnerability: {finding_payload.get('vulnerability_name')}\n"
        f"Severity: {finding_payload.get('severity')} | CWE: {finding_payload.get('cwe')}\n"
        f"File: {finding_payload.get('affected_file')}:{finding_payload.get('line_start')}\n"
        f"Code Snippet:\n{finding_payload.get('code_snippet')}\n"
        f"Description: {finding_payload.get('description')}\n"
    )

    resp = httpx.post(
        f"{safe_url}/api/generate",
        json={
            "model": model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
        },
        timeout=timeout_seconds,
    )
    resp.raise_for_status()
    body = resp.json()
    raw_text = str(body.get("response", "")).strip()

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        parsed = {
            "suggested_validation": "Potential",
            "confidence": "Low",
            "rationale": raw_text or "Model returned non-JSON response.",
            "remediation_patch": finding_payload.get("recommendation", ""),
            "safe_poc_guidance": "Verify input reachability manually.",
        }

    return {
        "ai_assisted": True,
        "local_only": True,
        "model": model,
        "endpoint": safe_url,
        "suggested_validation": parsed.get("suggested_validation", "Potential"),
        "confidence": parsed.get("confidence", "Low"),
        "rationale": parsed.get("rationale", ""),
        "remediation_patch": parsed.get("remediation_patch", ""),
        "safe_poc_guidance": parsed.get("safe_poc_guidance", ""),
    }