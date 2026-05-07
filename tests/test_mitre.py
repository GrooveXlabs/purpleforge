"""Tests for purpleforge.mitre."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purpleforge.mitre import map_finding, map_report


def test_map_finding_hardcoded_secret() -> None:
    result = map_finding("hardcoded_secret")
    assert result["technique_id"] == "T1552.001"
    assert result["tactic"] == "Credential Access"


def test_map_finding_shell_execution() -> None:
    result = map_finding("shell_execution")
    assert result["technique_id"] == "T1059.004"
    assert result["tactic"] == "Execution"


def test_map_finding_unknown() -> None:
    result = map_finding("totally_unknown_finding")
    assert result["technique_id"] == "T1595"
    assert result["tactic"] == "Unknown"


def test_map_finding_normalization() -> None:
    # Should match via normalization
    result = map_finding("Hardcoded-Secret")
    assert result["technique_id"] == "T1552.001"


def test_map_report(tmp_path: Path) -> None:
    report = {
        "findings": [
            {"rule_id": "hardcoded_secret", "severity": "HIGH"},
            {"rule_id": "shell_execution", "severity": "CRITICAL"},
        ]
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))

    mapped = map_report(path)
    assert len(mapped) == 2
    assert mapped[0]["mitre"]["technique_id"] == "T1552.001"
    assert mapped[1]["mitre"]["technique_id"] == "T1059.004"
