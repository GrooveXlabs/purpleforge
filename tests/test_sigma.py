"""Tests for purpleforge.sigma."""

from __future__ import annotations

import pytest

from purpleforge.sigma import classify_finding, generate_rule


def test_classify_finding_shell() -> None:
    assert classify_finding("shell_execution") == "shell_execution"
    assert classify_finding("dangerous shell exec") == "shell_execution"


def test_classify_finding_ssrf() -> None:
    assert classify_finding("ssrf_vulnerability") == "ssrf"


def test_classify_finding_default() -> None:
    assert classify_finding("something_random") == "shell_execution"


def test_generate_rule_structure() -> None:
    rule = generate_rule("shell_execution")
    assert "title:" in rule
    assert "id:" in rule
    assert "logsource:" in rule
    assert "detection:" in rule
    assert "level: high" in rule
    assert "attack.execution" in rule


def test_generate_rule_unknown_template() -> None:
    # Falls back to shell_execution default
    rule = generate_rule("nonexistent")
    assert "title:" in rule
