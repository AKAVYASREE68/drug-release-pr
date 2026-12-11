# Security Assessment & DevSecOps Scanner

Framework-agnostic backend security discovery, SAST, non-destructive DAST, dependency auditing, and automated Markdown + Excel report generator.

## Contents

- `security_scanner/discover.py` — Detects backend language/framework (`Flask`, `FastAPI`, `Django`, `Express`, `NestJS`, `Spring Boot`, `Go`, `Rails`, `Laravel`, `ASP.NET`) and inventories API endpoints.
- `security_scanner/sast_dast.py` — Runs static SAST checks, non-destructive detection-only DAST probes (live URL or Flask `test_client()`), and dependency inspection.
- `security_scanner/xlsx_writer.py` — Pure-Python `.xlsx` generator creating 4-sheet workbooks (`Security Findings`, `Endpoint Inventory`, `Dependency Vulnerabilities`, `Risk Summary`).
- `security_scanner/generate_reports.py` — Generates all reports inside `Vulnerability Test Results/` and optionally exits with code `1` only when Critical vulnerabilities exist (`--fail-on-critical`).
- `.github/workflows/security-review.yml` — Automated GitHub Actions workflow running Semgrep, Gitleaks, Trivy, `pip-audit`/`npm audit`, Dependency Review, non-destructive DAST, artifact upload, and Job Summary publishing.

## Local Usage

```bash
# Run full assessment using in-process Flask test client (when Flask app exists)
python security_scanner/generate_reports.py --root .

# Run against a live staging URL (detection-only, non-destructive)
python security_scanner/generate_reports.py --root . --target-url http://127.0.0.1:5000

# Enforce Critical-only CI gate (exits 1 only on Critical findings)
python security_scanner/generate_reports.py --root . --fail-on-critical
```

## Generated Output Files

All reports are written to `Vulnerability Test Results/`:
- `security-review.md`
- `executive-summary.md`
- `dependency-report.md`
- `endpoint-inventory.xlsx`
- `findings.xlsx`
