"""Tests for purpleforge.gap."""

from __future__ import annotations

from pathlib import Path

import pytest

from purpleforge.gap import (
    check_atomic_coverage,
    check_sigma_coverage,
    classify_finding,
    generate_report,
)


def test_classify_finding() -> None:
    assert classify_finding("shell_execution") == "shell_execution"
    assert classify_finding("unknown_thing") == "unknown"


def test_check_sigma_coverage_no_dir() -> None:
    findings = [{"rule_id": "shell_execution"}]
    cov = check_sigma_coverage(findings, Path("/nonexistent"))
    assert cov["shell_execution"] is False


def test_check_sigma_coverage_with_dir(tmp_path: Path) -> None:
    findings = [{"rule_id": "shell_execution"}]
    sigma_dir = tmp_path / "sigma"
    sigma_dir.mkdir()
    (sigma_dir / "grooveguard_001_shell_execution.yml").write_text("dummy")
    cov = check_sigma_coverage(findings, sigma_dir)
    assert cov["shell_execution"] is True


def test_generate_report() -> None:
    findings = [
        {"rule_id": "shell_execution", "severity": "CRITICAL"},
        {"rule_id": "ssrf", "severity": "HIGH"},
    ]
    sigma_cov = {"shell_execution": True, "ssrf": False}
    atomic_cov = {"shell_execution": True, "ssrf": False}
    report = generate_report(findings, sigma_cov, atomic_cov)
    assert "Purple Team Gap Analysis Report" in report
    assert "High Coverage" in report
    assert "Coverage Rate" in report
