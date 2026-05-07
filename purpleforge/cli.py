"""PurpleForge CLI."""

from __future__ import annotations

import json
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from purpleforge.atomic import classify_finding as atomic_classify, generate_test, generate_runner
from purpleforge.gap import (
    check_atomic_coverage,
    check_sigma_coverage,
    generate_report,
    load_grooveguard_report,
)
from purpleforge.mitre import map_report
from purpleforge.sigma import classify_finding as sigma_classify, generate_rule

console = Console()


@click.group()
@click.version_option(version="0.1.0", prog_name="purpleforge")
def main() -> None:
    """PurpleForge — Bridge offensive findings to defensive controls."""
    pass


@main.command()
@click.argument("report", type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), help="Output JSON file")
def mitre(report: Path, output: Path | None) -> None:
    """Map GrooveGuard findings to MITRE ATT&CK."""
    mapped = map_report(report)
    console.print(f"[green]Mapped {len(mapped)} findings to MITRE ATT&CK[/green]")

    table = Table(title="MITRE Mapping")
    table.add_column("Finding", style="cyan")
    table.add_column("Technique", style="magenta")
    table.add_column("Tactic", style="green")

    for item in mapped:
        finding = item["finding"]
        mitre = item["mitre"]
        ftype = finding.get("rule_id", finding.get("type", "unknown"))
        table.add_row(ftype, mitre["technique_id"], mitre["tactic"])

    console.print(table)

    if output:
        output.write_text(json.dumps(mapped, indent=2), encoding="utf-8")
        console.print(f"[green]Saved to {output}[/green]")


@main.command()
@click.argument("report", type=click.Path(exists=True, path_type=Path))
@click.option("--platform", default="windows", type=click.Choice(["windows", "linux", "macos"]))
@click.option("-o", "--output", default="sigma_rules", type=click.Path(path_type=Path))
def sigma(report: Path, platform: str, output: Path) -> None:
    """Generate Sigma rules from GrooveGuard findings."""
    findings = load_grooveguard_report(report)
    output.mkdir(parents=True, exist_ok=True)

    generated = []
    for i, finding in enumerate(findings, 1):
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        template = sigma_classify(ftype)
        rule = generate_rule(template, platform)
        filename = f"grooveguard_{i:03d}_{template}.yml"
        (output / filename).write_text(rule, encoding="utf-8")
        generated.append(filename)

    console.print(f"[green]Generated {len(generated)} Sigma rules in {output}/[/green]")
    for g in generated:
        console.print(f"  - {g}")


@main.command()
@click.argument("report", type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--output", default="atomic_tests", type=click.Path(path_type=Path))
def atomic(report: Path, output: Path) -> None:
    """Generate Atomic Red Team tests from GrooveGuard findings."""
    findings = load_grooveguard_report(report)
    output.mkdir(parents=True, exist_ok=True)

    tests = []
    for i, finding in enumerate(findings, 1):
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        template = atomic_classify(ftype)
        content = generate_test(ftype)
        filename = f"grooveguard_{i:03d}_{template}.ps1"
        (output / filename).write_text(content, encoding="utf-8")
        tests.append((filename, ftype))

    runner = generate_runner(tests)
    (output / "run_all.ps1").write_text(runner, encoding="utf-8")

    console.print(f"[green]Generated {len(tests)} atomic tests in {output}/[/green]")
    for filename, ftype in tests:
        console.print(f"  - {filename} ({ftype})")
    console.print(f"  - run_all.ps1 (runner)")


@main.command()
@click.argument("report", type=click.Path(exists=True, path_type=Path))
@click.option("--sigma-rules", default="sigma_rules", type=click.Path(path_type=Path))
@click.option("--atomic-tests", default="atomic_tests", type=click.Path(path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path), help="Output markdown file")
def gap(report: Path, sigma_rules: Path, atomic_tests: Path, output: Path | None) -> None:
    """Run gap analysis on findings, Sigma rules, and atomic tests."""
    findings = load_grooveguard_report(report)
    sigma_cov = check_sigma_coverage(findings, sigma_rules)
    atomic_cov = check_atomic_coverage(findings, atomic_tests)
    md = generate_report(findings, sigma_cov, atomic_cov)

    if output:
        output.write_text(md, encoding="utf-8")
        console.print(f"[green]Gap report written to {output}[/green]")
    else:
        console.print(Panel(md, title="Gap Analysis"))


@main.command()
@click.argument("report", type=click.Path(exists=True, path_type=Path))
@click.option("--platform", default="windows", type=click.Choice(["windows", "linux", "macos"]))
@click.option("-o", "--output", default="purpleforge_output", type=click.Path(path_type=Path))
def pipeline(report: Path, platform: str, output: Path) -> None:
    """Run the full PurpleForge pipeline: MITRE → Sigma → Atomic → Gap."""
    output.mkdir(parents=True, exist_ok=True)

    # MITRE
    mitre_out = output / "mitre_mapping.json"
    mapped = map_report(report)
    mitre_out.write_text(json.dumps(mapped, indent=2), encoding="utf-8")
    console.print(f"[green]MITRE mapping → {mitre_out}[/green]")

    # Sigma
    sigma_dir = output / "sigma_rules"
    sigma_dir.mkdir(exist_ok=True)
    findings = load_grooveguard_report(report)
    for i, finding in enumerate(findings, 1):
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        template = sigma_classify(ftype)
        rule = generate_rule(template, platform)
        (sigma_dir / f"grooveguard_{i:03d}_{template}.yml").write_text(rule, encoding="utf-8")
    console.print(f"[green]Sigma rules → {sigma_dir}/[/green]")

    # Atomic
    atomic_dir = output / "atomic_tests"
    atomic_dir.mkdir(exist_ok=True)
    tests = []
    for i, finding in enumerate(findings, 1):
        ftype = finding.get("rule_id", finding.get("type", finding.get("title", "unknown")))
        template = atomic_classify(ftype)
        content = generate_test(ftype)
        filename = f"grooveguard_{i:03d}_{template}.ps1"
        (atomic_dir / filename).write_text(content, encoding="utf-8")
        tests.append((filename, ftype))
    (atomic_dir / "run_all.ps1").write_text(generate_runner(tests), encoding="utf-8")
    console.print(f"[green]Atomic tests → {atomic_dir}/[/green]")

    # Gap
    gap_out = output / "gap_report.md"
    sigma_cov = check_sigma_coverage(findings, sigma_dir)
    atomic_cov = check_atomic_coverage(findings, atomic_dir)
    gap_out.write_text(generate_report(findings, sigma_cov, atomic_cov), encoding="utf-8")
    console.print(f"[green]Gap report → {gap_out}[/green]")

    console.print(f"\n[bold cyan]Pipeline complete. Output: {output}/[/bold cyan]")


if __name__ == "__main__":
    main()
