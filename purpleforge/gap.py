"""Gap analysis: compare findings against Sigma rules and atomic tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CLASSIFICATION_KEYS = [
    "shell_execution", "ssrf", "hardcoded_secret", "eval_exec",
    "weak_permissions", "no_input_validation", "dependency_cve",
    "missing_auth", "insecure_deserialization", "path_traversal",
]


def classify_finding(finding_type: str) -> str:
    """Normalize finding type to a classification key."""
    normalized = finding_type.lower().replace(" ", "_").replace("-", "_")
    for key in CLASSIFICATION_KEYS:
        if key in normalized or normalized in key:
            return key
    return "unknown"


def load_grooveguard_report(path: str | Path) -> list[dict[str, Any]]:
    """Load findings from a GrooveGuard JSON report."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data.get("findings", data.get("results", []))


def check_sigma_coverage(
    findings: list[dict[str, Any]], sigma_dir: Path
) -> dict[str, bool]:
    """Check which finding types have Sigma rules."""
    if not sigma_dir.exists():
        return {
            classify_finding(f.get("rule_id", f.get("type", "unknown"))): False
            for f in findings
        }

    covered: set[str] = set()
    for f in sigma_dir.glob("*.yml"):
        name = f.stem.lower()
        for key in CLASSIFICATION_KEYS:
            if key in name:
                covered.add(key)

    return {
        classify_finding(f.get("rule_id", f.get("type", "unknown"))): classify_finding(f.get("rule_id", f.get("type", "unknown"))) in covered
        for f in findings
    }


def check_atomic_coverage(
    findings: list[dict[str, Any]], atomic_dir: Path
) -> dict[str, bool]:
    """Check which finding types have atomic tests."""
    if not atomic_dir.exists():
        return {
            classify_finding(f.get("rule_id", f.get("type", "unknown"))): False
            for f in findings
        }

    covered: set[str] = set()
    for f in atomic_dir.glob("*.ps1"):
        name = f.stem.lower()
        for key in CLASSIFICATION_KEYS:
            if key in name:
                covered.add(key)

    return {
        classify_finding(f.get("rule_id", f.get("type", "unknown"))): classify_finding(f.get("rule_id", f.get("type", "unknown"))) in covered
        for f in findings
    }


def severity_score(finding: dict[str, Any]) -> str:
    """Extract severity from finding."""
    return finding.get("severity", finding.get("level", "MEDIUM")).upper()


def generate_report(
    findings: list[dict[str, Any]],
    sigma_coverage: dict[str, bool],
    atomic_coverage: dict[str, bool],
) -> str:
    """Generate a Markdown gap analysis report.

    Args:
        findings: List of GrooveGuard findings.
        sigma_coverage: Mapping of finding key -> has Sigma rule.
        atomic_coverage: Mapping of finding key -> has atomic test.

    Returns:
        Markdown report string.
    """
    rows: list[dict[str, str]] = []
    recommendations: list[str] = []

    for finding in findings:
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        key = classify_finding(ftype)
        has_sigma = sigma_coverage.get(key, False)
        has_atomic = atomic_coverage.get(key, False)

        if has_sigma and has_atomic:
            coverage = "High"
        elif has_sigma or has_atomic:
            coverage = "Medium"
        else:
            coverage = "None"

        rows.append({
            "finding": ftype,
            "severity": severity_score(finding),
            "sigma": "Yes" if has_sigma else "No",
            "atomic": "Yes" if has_atomic else "No",
            "coverage": coverage,
        })

        if coverage == "None":
            recommendations.append(f"Build both Sigma rule and atomic test for **{ftype}**")
        elif not has_sigma:
            recommendations.append(f"Build Sigma rule for **{ftype}**")
        elif not has_atomic:
            recommendations.append(f"Build atomic test for **{ftype}**")

    md = "# Purple Team Gap Analysis Report\n\n"
    md += f"**Total Findings**: {len(findings)}\n\n"
    md += "| Finding | Severity | Sigma Rule | Atomic Test | Coverage |\n"
    md += "|---------|----------|------------|-------------|----------|\n"

    for row in rows:
        md += f"| {row['finding']} | {row['severity']} | {row['sigma']} | {row['atomic']} | {row['coverage']} |\n"

    md += "\n## Recommendations\n\n"
    for i, rec in enumerate(recommendations, 1):
        md += f"{i}. {rec}\n"

    high = sum(1 for r in rows if r["coverage"] == "High")
    medium = sum(1 for r in rows if r["coverage"] == "Medium")
    none = sum(1 for r in rows if r["coverage"] == "None")
    rate = ((high + medium * 0.5) / len(rows) * 100) if rows else 0

    md += f"\n## Summary\n\n"
    md += f"- **High Coverage**: {high}/{len(rows)}\n"
    md += f"- **Medium Coverage**: {medium}/{len(rows)}\n"
    md += f"- **No Coverage**: {none}/{len(rows)}\n"
    md += f"- **Coverage Rate**: {rate:.0f}%\n"

    return md
