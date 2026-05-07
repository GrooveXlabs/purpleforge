"""Sigma rule generation from GrooveGuard findings."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SIGMA_TEMPLATES: dict[str, dict[str, Any]] = {
    "shell_execution": {
        "title": "MCP Server Spawning Suspicious Child Process",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection_parent": {
                "EventID": 4688,
                "ParentProcessName|endswith": ["node.exe", "python.exe", "uv.exe", "npm.exe"],
            },
            "selection_child": {
                "NewProcessName|endswith": ["cmd.exe", "powershell.exe", "bash.exe", "sh.exe", "wscript.exe", "cscript.exe"],
            },
            "filter_legitimate": {
                "CommandLine|contains": ["npm run", "pytest", "black", "ruff", "pip install", "npm install"],
            },
            "condition": "selection_parent and selection_child and not filter_legitimate",
        },
        "level": "high",
        "tags": ["attack.execution", "attack.t1059.004", "attack.t1059.001"],
    },
    "ssrf": {
        "title": "MCP Server Making Internal Network Connection",
        "logsource": {"product": "windows"},
        "detection": {
            "selection": {
                "Initiated": "true",
                "DestinationIp|startswith": [
                    "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
                    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
                    "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.",
                    "127.", "169.254.",
                ],
            },
            "filter": {
                "Image|endswith": ["svchost.exe", "lsass.exe", "services.exe"],
            },
            "condition": "selection and not filter",
        },
        "level": "medium",
        "tags": ["attack.lateral_movement", "attack.t1021.001"],
    },
    "hardcoded_secret": {
        "title": "Process Accessing Sensitive File Pattern",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "EventID": 4663,
                "ObjectName|contains": [".env", "config.json", "secrets", "credentials", "api_keys", ".htpasswd"],
            },
            "filter_system": {
                "SubjectUserName|contains": ["SYSTEM", "NETWORK SERVICE", "LOCAL SERVICE"],
            },
            "condition": "selection and not filter_system",
        },
        "level": "medium",
        "tags": ["attack.credential_access", "attack.t1552.001"],
    },
    "eval_exec": {
        "title": "Suspicious Script Execution by MCP Runtime",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "EventID": 4688,
                "ParentProcessName|endswith": ["node.exe", "python.exe"],
                "CommandLine|contains": ["eval(", "exec(", "Function(", "compile(", "__import__"],
            },
            "condition": "selection",
        },
        "level": "high",
        "tags": ["attack.execution", "attack.t1059"],
    },
    "no_input_validation": {
        "title": "Application Error Indicating Potential Injection",
        "logsource": {"product": "windows", "service": "application"},
        "detection": {
            "selection": {
                "EventID": [1000, 1001],
                "Message|contains": ["SyntaxError", "TypeError", "SQLSyntaxErrorException", "OSError", "FileNotFoundError"],
            },
            "condition": "selection",
        },
        "level": "low",
        "tags": ["attack.execution", "attack.t1203"],
    },
    "dependency_cve": {
        "title": "Suspicious Outbound Connection from Application Process",
        "logsource": {"product": "windows"},
        "detection": {
            "selection": {
                "Initiated": "true",
                "Image|endswith": ["node.exe", "python.exe", "java.exe"],
                "DestinationPort": [4444, 5555, 6666, 1337, 8080, 443],
            },
            "condition": "selection",
        },
        "level": "medium",
        "tags": ["attack.initial_access", "attack.t1190"],
    },
}


def _dict_to_yaml(d: dict[str, Any], indent: int = 0) -> list[str]:
    """Convert a nested dict to indented YAML lines."""
    prefix = "  " * indent
    lines: list[str] = []
    for k, v in d.items():
        if isinstance(v, dict):
            lines.append(f"{prefix}{k}:")
            lines.extend(_dict_to_yaml(v, indent + 1))
        elif isinstance(v, list):
            lines.append(f"{prefix}{k}:")
            for item in v:
                lines.append(f"{prefix}  - {item}")
        else:
            lines.append(f"{prefix}{k}: {v}")
    return lines


def generate_rule(template_name: str, platform: str = "windows") -> str:
    """Generate a Sigma rule YAML string from a template.

    Args:
        template_name: Key from SIGMA_TEMPLATES.
        platform: Target platform (windows, linux, macos).

    Returns:
        Sigma rule as YAML string.
    """
    template = SIGMA_TEMPLATES.get(template_name, SIGMA_TEMPLATES["shell_execution"])

    lines = [
        f"title: {template['title']}",
        f"id: {uuid.uuid4()}",
        "status: experimental",
        f"description: Auto-generated from GrooveGuard finding: {template_name}",
        "author: PurpleForge",
        f"date: {datetime.now(timezone.utc).strftime('%Y/%m/%d')}",
        "logsource:",
    ]
    for k, v in template["logsource"].items():
        lines.append(f"  {k}: {v}")

    lines.append("detection:")
    lines.extend(_dict_to_yaml(template["detection"], indent=2))
    lines.extend([
        "falsepositives:",
        "  - Legitimate application behavior",
        f"level: {template['level']}",
        "tags:",
    ])
    for tag in template.get("tags", []):
        lines.append(f"  - {tag}")

    return "\n".join(lines) + "\n"


def classify_finding(finding_type: str) -> str:
    """Classify a GrooveGuard finding into a Sigma template key."""
    normalized = finding_type.lower().replace(" ", "_").replace("-", "_")
    for key in SIGMA_TEMPLATES:
        if key in normalized or normalized in key:
            return key
    return "shell_execution"
