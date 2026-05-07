"""Atomic Red Team test generation from GrooveGuard findings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ATOMIC_TEMPLATES: dict[str, str] = {
    "shell_execution": '''# Atomic Test: T1059.004 — Command Shell via MCP Server
# GrooveGuard Finding: Dangerous shell execution capability
# Safe simulation — only runs benign commands

param([string]$TestGuid = "purpleforge-001")

Write-Host "[$TestGuid] Starting atomic test: Command Shell Execution" -ForegroundColor Cyan

$benignCommands = @(
    @{ Command = "whoami"; Expected = "\\" },
    @{ Command = "hostname"; Expected = "" },
    @{ Command = "ipconfig /all 2>$null"; Expected = "" }
)

foreach ($cmd in $benignCommands) {
    Write-Host "[$TestGuid] Executing: $($cmd.Command)"
    try {
        $output = Invoke-Expression $cmd.Command 2>$null
        Write-Host "[$TestGuid] Output: $output" -ForegroundColor Gray
    } catch {
        Write-Host "[$TestGuid] Error: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host "[$TestGuid] Test complete. Check SIEM for Event ID 4688 with parent = node/python." -ForegroundColor Green
''',
    "ssrf": '''# Atomic Test: T1021.001 — SSRF via HTTP Request
# GrooveGuard Finding: SSRF vulnerability in HTTP tool
# Safe simulation — only probes localhost/loopback

param([string]$TestGuid = "purpleforge-002")

Write-Host "[$TestGuid] Starting atomic test: SSRF Simulation" -ForegroundColor Cyan

$internalEndpoints = @(
    "http://localhost:8080/",
    "http://127.0.0.1:3000/",
    "http://[::1]:80/"
)

foreach ($url in $internalEndpoints) {
    try {
        $response = Invoke-WebRequest -Uri $url -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
        Write-Host "[$TestGuid] SSRF HIT: $url (Status: $($response.StatusCode))" -ForegroundColor Red
    } catch {
        Write-Host "[$TestGuid] SSRF MISS: $url" -ForegroundColor Gray
    }
}

Write-Host "[$TestGuid] Test complete. Check proxy/network logs for internal requests from app process." -ForegroundColor Green
''',
    "hardcoded_secret": '''# Atomic Test: T1552.001 — Credential Access via File Read
# GrooveGuard Finding: Hardcoded secret in source
# Safe simulation — creates a dummy secret file and reads it

param([string]$TestGuid = "purpleforge-003")

Write-Host "[$TestGuid] Starting atomic test: Credential File Access" -ForegroundColor Cyan

$tempFile = "$env:TEMP\test_credentials_$(Get-Random).tmp"
@"
API_KEY=pk_test_dummy_key_$(Get-Random)
SECRET=sk_test_dummy_secret_$(Get-Random)
"@ | Out-File -FilePath $tempFile -Encoding utf8

Write-Host "[$TestGuid] Created dummy credential file: $tempFile"
$content = Get-Content $tempFile -Raw
Write-Host "[$TestGuid] Read content (first 50 chars): $($content.Substring(0,[Math]::Min(50,$content.Length)))"

Remove-Item $tempFile -ErrorAction SilentlyContinue
Write-Host "[$TestGuid] Test complete. Check for file access events on .env/config files." -ForegroundColor Green
''',
    "eval_exec": '''# Atomic Test: T1059 — Code Injection via Eval
# GrooveGuard Finding: Unsafe eval/exec usage
# Safe simulation — uses benign arithmetic only

param([string]$TestGuid = "purpleforge-004")

Write-Host "[$TestGuid] Starting atomic test: Eval/Exec Simulation" -ForegroundColor Cyan

# Simulate what an attacker would do — but with benign math
$expressions = @("2+2", "[Math]::Sqrt(16)", "Get-Date")
foreach ($expr in $expressions) {
    Write-Host "[$TestGuid] Evaluating: $expr"
    $result = Invoke-Expression $expr
    Write-Host "[$TestGuid] Result: $result" -ForegroundColor Gray
}

Write-Host "[$TestGuid] Test complete. Check application logs for suspicious eval/exec calls." -ForegroundColor Green
''',
    "no_input_validation": '''# Atomic Test: T1203 — Exploitation for Client Execution
# GrooveGuard Finding: No input validation
# Safe simulation — sends fuzzed but benign inputs

param([string]$TestGuid = "purpleforge-005")

Write-Host "[$TestGuid] Starting atomic test: Input Validation Bypass" -ForegroundColor Cyan

$testInputs = @(
    "A" * 1000,      # Large input
    "'; SELECT 1; --",  # SQL-like pattern (benign string)
    "../../etc/passwd", # Path traversal pattern
    "<script>alert(1)</script>"  # XSS pattern
)

foreach ($input in $testInputs) {
    Write-Host "[$TestGuid] Testing input length $($input.Length): $($input.Substring(0,[Math]::Min(50,$input.Length)))..."
}

Write-Host "[$TestGuid] Test complete. Check application error logs for unexpected exceptions." -ForegroundColor Green
''',
    "dependency_cve": '''# Atomic Test: T1190 — Exploit Public-Facing Application
# GrooveGuard Finding: Dependency with known CVE
# Safe simulation — checks for outdated package only

param([string]$TestGuid = "purpleforge-006")

Write-Host "[$TestGuid] Starting atomic test: Vulnerable Dependency Check" -ForegroundColor Cyan

# Check Python packages
if (Get-Command pip -ErrorAction SilentlyContinue) {
    Write-Host "[$TestGuid] Checking pip packages..."
    pip list --format=json 2>$null | ConvertFrom-Json | Where-Object { $_.version -match "^0\\." -or $_.version -match "^1\\.0\\." } | Select-Object -First 5
}

# Check Node packages
if (Test-Path "package.json") {
    Write-Host "[$TestGuid] Checking Node packages..."
    Get-Content package.json -Raw | ConvertFrom-Json | Select-Object -ExpandProperty dependencies -ErrorAction SilentlyContinue
}

Write-Host "[$TestGuid] Test complete. Review package versions against CVE databases." -ForegroundColor Green
''',
}


def classify_finding(finding_type: str) -> str:
    """Classify a GrooveGuard finding into an atomic template key."""
    normalized = finding_type.lower().replace(" ", "_").replace("-", "_")
    for key in ATOMIC_TEMPLATES:
        if key in normalized or normalized in key:
            return key
    return "shell_execution"


def generate_test(finding_type: str) -> str:
    """Generate a PowerShell atomic test for a finding type.

    Args:
        finding_type: The GrooveGuard rule ID or finding type.

    Returns:
        PowerShell script content.
    """
    template_key = classify_finding(finding_type)
    return ATOMIC_TEMPLATES.get(template_key, ATOMIC_TEMPLATES["shell_execution"])


def generate_runner(tests: list[tuple[str, str]]) -> str:
    """Generate a runner script that executes all atomic tests.

    Args:
        tests: List of (filename, description) tuples.

    Returns:
        PowerShell runner script content.
    """
    lines = ["# Auto-generated atomic test runner\n"]
    for filename, _desc in tests:
        lines.append(f"Write-Host 'Running {filename}...' -ForegroundColor Cyan")
        lines.append(f".\\{filename}")
        lines.append("")
    return "\n".join(lines)
