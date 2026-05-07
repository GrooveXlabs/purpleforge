# PurpleForge

> Bridge offensive findings to defensive controls. MITRE ATT&CK mapping, Sigma rules, Atomic Red Team tests, and gap analysis — all from GrooveGuard scan results.

[![Tests](https://github.com/GrooveXlabs/purpleforge/actions/workflows/test.yml/badge.svg)](https://github.com/GrooveXlabs/purpleforge/actions/workflows/test.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## What It Does

PurpleForge closes the loop between vulnerability discovery and defense:

1. **MITRE Mapping** — Map GrooveGuard findings to ATT&CK techniques
2. **Sigma Rules** — Generate SIEM detection rules for each finding
3. **Atomic Tests** — Create safe PowerShell tests to validate detections
4. **Gap Analysis** — Find what's detectable vs what slips through

## Install

```bash
pip install purpleforge
```

Or from source:

```bash
git clone https://github.com/GrooveXlabs/purpleforge.git
cd purpleforge
pip install -e ".[dev]"
```

## Quick Start

```bash
# Full pipeline: MITRE → Sigma → Atomic → Gap
purpleforge pipeline scan_results.json

# Individual steps
purpleforge mitre scan_results.json
purpleforge sigma scan_results.json --platform windows
purpleforge atomic scan_results.json
purpleforge gap scan_results.json --sigma-rules sigma_rules/ --atomic-tests atomic_tests/
```

## Ecosystem

PurpleForge is part of the **GrooveXlabs** security toolchain:

- **[GrooveGuard](https://github.com/GrooveXlabs/grooveguard)** — Static security scanner
- **[GrooveStrike](https://github.com/GrooveXlabs/groovestrike)** — Autonomous pentest framework
- **[ThreatHound](https://github.com/GrooveXlabs/threathound)** — Blue Team SOC automation
- **[RedTrack](https://github.com/GrooveXlabs/redtrack)** — Red Team recon & attack paths

## License

MIT — see [LICENSE](LICENSE)
