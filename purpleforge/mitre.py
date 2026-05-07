"""MITRE ATT&CK mapping for GrooveGuard findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MITRE_MAP: dict[str, dict[str, Any]] = {
    "hardcoded_secret": {
        "technique_id": "T1552.001",
        "technique_name": "Credentials In Files",
        "tactic": "Credential Access",
        "data_sources": ["File monitoring", "Code repository scans"],
    },
    "shell_execution": {
        "technique_id": "T1059.004",
        "technique_name": "Command Shell",
        "tactic": "Execution",
        "data_sources": ["Process monitoring (4688)", "Command-line logging"],
    },
    "ssrf": {
        "technique_id": "T1021.001",
        "technique_name": "Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "data_sources": ["Network connection logs", "Proxy logs"],
    },
    "eval_exec": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "data_sources": ["Process monitoring", "Application logs"],
    },
    "weak_permissions": {
        "technique_id": "T1222",
        "technique_name": "File and Directory Permissions Modification",
        "tactic": "Defense Evasion",
        "data_sources": ["File integrity monitoring", "Audit logs"],
    },
    "no_input_validation": {
        "technique_id": "T1203",
        "technique_name": "Exploitation for Client Execution",
        "tactic": "Execution",
        "data_sources": ["Application logs", "WAF logs"],
    },
    "dependency_cve": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "data_sources": ["WAF logs", "IDS/IPS logs", "Application logs"],
    },
    "missing_auth": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "data_sources": ["Authentication logs", "API gateway logs"],
    },
    "insecure_deserialization": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "data_sources": ["Application logs", "Process monitoring"],
    },
    "path_traversal": {
        "technique_id": "T1083",
        "technique_name": "File and Directory Discovery",
        "tactic": "Discovery",
        "data_sources": ["File access logs", "Application logs"],
    },
}


def normalize_finding_type(finding_type: str) -> str:
    """Normalize a finding type string for lookup."""
    return finding_type.lower().replace(" ", "_").replace("-", "_")


def map_finding(finding_type: str) -> dict[str, Any]:
    """Map a finding type to MITRE ATT&CK.

    Args:
        finding_type: The GrooveGuard rule ID or finding type.

    Returns:
        dict with technique_id, technique_name, tactic, and data_sources.
    """
    normalized = normalize_finding_type(finding_type)
    for key, mapping in MITRE_MAP.items():
        if key in normalized or normalized in key:
            return mapping
    return {
        "technique_id": "T1595",
        "technique_name": "Unknown / Manual Mapping Required",
        "tactic": "Unknown",
        "data_sources": ["Manual analysis required"],
    }


def map_report(report_path: str | Path) -> list[dict[str, Any]]:
    """Map all findings in a GrooveGuard JSON report.

    Args:
        report_path: Path to the GrooveGuard JSON report.

    Returns:
        List of dicts with "finding" and "mitre" keys.
    """
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    findings = data.get("findings", data.get("results", []))

    mapped: list[dict[str, Any]] = []
    for finding in findings:
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        mapping = map_finding(ftype)
        mapped.append({"finding": finding, "mitre": mapping})
    return mapped
