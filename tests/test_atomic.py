"""Tests for purpleforge.atomic."""

from __future__ import annotations

import pytest

from purpleforge.atomic import classify_finding, generate_test, generate_runner


def test_classify_finding_secret() -> None:
    assert classify_finding("hardcoded_secret") == "hardcoded_secret"
    assert classify_finding("hardcoded_secret_in_source") == "hardcoded_secret"


def test_generate_test_contains_guid() -> None:
    content = generate_test("shell_execution")
    assert "purpleforge" in content
    assert "T1059" in content


def test_generate_runner() -> None:
    tests = [("test1.ps1", "Shell Exec"), ("test2.ps1", "SSRF")]
    runner = generate_runner(tests)
    assert "test1.ps1" in runner
    assert "test2.ps1" in runner
    assert "Running test1.ps1" in runner
