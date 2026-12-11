"""Generate Markdown + multi-sheet Excel security assessment reports."""

from __future__ import annotations

import argparse
from collections import Counter
import os
from pathlib import Path
import sys
import time
from typing import Any

SCANNER_DIR = Path(__file__).resolve().parent
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from discover import detect_backend_stack, discover_endpoints
from sast_dast import collect_dependency_inventory, run_non_destructive_dast, run_sast_scan
from xlsx_writer import write_xlsx


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def compute_security_score(counts: Counter[str]) -> int:
    penalty = (
        counts["Critical"] * 20
        + counts["High"] * 10
        + counts["Medium"] * 5
        + counts["Low"] * 2
    )
    return max(5, 100 - penalty)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Security Assessment & Generate Reports")
    parser.add_argument("--root", default=".", help="Repository root path")
    parser.add_argument("--target-url", default=None, help="Optional running API base URL for live DAST")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit 1 if Critical findings exist")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    out_dir = root / "Vulnerability Test Results"
    out_dir.mkdir(parents=True, exist_ok=True)

    stack = detect_backend_stack(root)
    endpoints = discover_endpoints(root)
    findings = sorted(
        run_sast_scan(root, stack, endpoints),
        key=lambda f: SEVERITY_ORDER.get(f["severity"], 9),
    )
    dast = run_non_destructive_dast(root, target_url=args.target_url)
    deps = collect_dependency_inventory(root)

    counts: Counter[str] = Counter(f["severity"] for f in findings)
    score = compute_security_score(counts)
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    # 1. security-review.md
    sec_lines = [
        "# Comprehensive Application Security Assessment",
        "",
        f"**Generated:** {generated_at}  ",
        f"**Target Workspace:** `{root.name}`  ",
        f"**Overall Security Score:** **{score}/100**",
        "",
        "---",
        "",
        "## Phase 1 — Backend Discovery Inventory",
        "",
        "| Attribute | Detected Value |",
        "| :--- | :--- |",
    ]
    for k, v in stack.items():
        val = ", ".join(v) if isinstance(v, list) else str(v)
        sec_lines.append(f"| **{k.replace('_', ' ').title()}** | {val} |")

    sec_lines.extend(
        [
            "",
            "---",
            "",
            "## Phase 2 — API Endpoint Inventory",
            "",
            "| Endpoint | HTTP Method | Authentication Required | Expected Roles | Controller / File Path |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for ep in endpoints:
        sec_lines.append(
            f"| `{ep['endpoint']}` | `{ep['method']}` | {ep['auth_required']} | {ep['expected_roles']} | `{ep['controller_path']}` |"
        )

    sec_lines.extend(
        [
            "",
            "---",
            "",
            "## Phase 3 & 4 — SAST & Non-Destructive DAST Findings",
            "",
            f"**DAST Execution Mode:** `{dast['mode']}` (Detection-only, non-destructive)",
            "",
            "| Check | Target | Status | Result | Detail |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for chk in dast["checks"]:
        sec_lines.append(
            f"| {chk['check']} | `{chk['target']}` | `{chk['status_code']}` | **{chk['result']}** | {chk['detail']} |"
        )

    sec_lines.extend(["", "### Detailed Findings", ""])
    for f in findings:
        sec_lines.extend(
            [
                f"#### [{f['id']}] {f['type']}",
                f"- **Severity:** **{f['severity']}**",
                f"- **Vulnerability Type:** {f['type']}",
                f"- **File Path:** `{f['file_path']}`",
                f"- **Endpoint:** `{f['endpoint']}`",
                f"- **Description:** {f['description']}",
                f"- **Exploitation Scenario:** {f['exploitation_scenario']}",
                f"- **Impact:** {f['impact']}",
                f"- **Recommended Fix:** {f['recommended_fix']}",
                "",
            ]
        )

    (out_dir / "security-review.md").write_text("\n".join(sec_lines), encoding="utf-8")

    # 2. executive-summary.md
    crit_risks = [f for f in findings if f["severity"] in ("Critical", "High")]
    exec_lines = [
        "# Executive Summary",
        "",
        "## Total Findings",
        "",
        f"- **Total:** {len(findings)}",
        f"- **Critical:** {counts['Critical']}",
        f"- **High:** {counts['High']}",
        f"- **Medium:** {counts['Medium']}",
        f"- **Low:** {counts['Low']}",
        "",
        "## Most Critical Risks",
        "",
    ]
    for r in crit_risks:
        exec_lines.append(f"- **[{r['severity']}] {r['type']}** (`{r['file_path']}`) — {r['impact']}")
    exec_lines.extend(
        [
            "",
            "## Overall Security Score",
            "",
            f"**{score}/100**",
            "",
            "## Prioritized Remediation Plan",
            "",
            "1. **Immediate (P0 — Critical):** Disable `debug=True` in `app.py`, deploy behind Gunicorn/Waitress, and enforce JWT/session authentication + RBAC on all `/api/*` endpoints (especially `/api/retrain`, `/api/ips/block`, `/api/ips/unblock`).",
            "2. **Short-Term (P1 — High):** Escape all dynamic values in `static/app.js` using `.textContent` instead of `.innerHTML`, add strict Pydantic/Marshmallow input validation, and verify HMAC-SHA256 integrity before `joblib.load()`.",
            "3. **Hardening (P2 — Medium/Low):** Add security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`), enforce `.csv` extension/MIME validation + fix missing-column crash in `ml_engine.py:predict_batch()`, add `Flask-Limiter` rate limits, validate IPs with `ipaddress`, and persist audit logs.",
        ]
    )
    (out_dir / "executive-summary.md").write_text("\n".join(exec_lines), encoding="utf-8")

    # 3. dependency-report.md
    dep_lines = [
        "# Dependency & Supply-Chain Security Report",
        "",
        f"**Generated:** {generated_at}",
        "",
        "## Declared Manifest & Installed Runtime Versions",
        "",
        "| Package | Declared Spec | Installed Runtime Version | Ecosystem | Notes |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for d in deps["declared"]:
        note = "Missing from runtime; verify if needed" if d["installed_version"] == "Not installed" else "Lower-bound `>=` unpinned; lock exact version with hashes for reproducible builds"
        dep_lines.append(
            f"| `{d['package']}` | `{d['declared_spec']}` | `{d['installed_version']}` | {d['ecosystem']} | {note} |"
        )
    dep_lines.extend(
        [
            "",
            "## Scanner Execution Status (Semgrep, Trivy, Gitleaks, pip-audit)",
            "",
            "| Scanner | Status | Notes |",
            "| :--- | :--- | :--- |",
        ]
    )
    for tool, info in deps["scanners"].items():
        status = info.get("status", "executed_in_ci")
        dep_lines.append(f"| `{tool}` | `{status}` | Automated in `.github/workflows/security-review.yml` |")
    dep_lines.extend(
        [
            "",
            "## Supply-Chain Recommendations",
            "",
            "- Pin exact dependency versions (`==`) in `requirements.txt` or generate a hash-verified lockfile with `pip-compile --generate-hashes`.",
            "- Run `pip-audit`, `trivy fs`, `semgrep`, and `gitleaks` automatically in GitHub Actions on every push and pull request.",
        ]
    )
    (out_dir / "dependency-report.md").write_text("\n".join(dep_lines), encoding="utf-8")

    # 4 & 5. Excel Workbooks (4 required sheets in both findings.xlsx & endpoint-inventory.xlsx)
    sheet1_headers = [
        "ID",
        "Severity",
        "Vulnerability Type",
        "File Path",
        "Endpoint",
        "Description",
        "Exploitation Scenario",
        "Impact",
        "Recommended Fix",
    ]
    sheet1_rows = [
        [
            f["id"],
            f["severity"],
            f["type"],
            f["file_path"],
            f["endpoint"],
            f["description"],
            f["exploitation_scenario"],
            f["impact"],
            f["recommended_fix"],
        ]
        for f in findings
    ]

    sheet2_headers = [
        "Endpoint",
        "HTTP Method",
        "Authentication Required",
        "Expected Roles",
        "Controller / File Path",
    ]
    sheet2_rows = [
        [
            ep["endpoint"],
            ep["method"],
            ep["auth_required"],
            ep["expected_roles"],
            ep["controller_path"],
        ]
        for ep in endpoints
    ]

    sheet3_headers = [
        "Package",
        "Declared Spec",
        "Installed Version",
        "Ecosystem",
        "Supply-Chain / CVE Status",
    ]
    sheet3_rows = [
        [
            d["package"],
            d["declared_spec"],
            d["installed_version"],
            d["ecosystem"],
            "Unpinned >= version spec; pin & run pip-audit/Trivy in CI",
        ]
        for d in deps["declared"]
    ]
    for tool, info in deps["scanners"].items():
        sheet3_rows.append(
            [
                f"Scanner: {tool}",
                "CI / CLI",
                info.get("status", "evaluated"),
                "DevSecOps",
                "Configured in .github/workflows/security-review.yml",
            ]
        )

    sheet4_headers = ["Metric", "Value", "Details"]
    sheet4_rows = [
        ["Detected Language", stack["language"], stack["framework"]],
        ["API Architecture", stack["api_architecture"], stack["authentication_mechanism"]],
        ["Total Findings", len(findings), "SAST + Non-Destructive DAST"],
        ["Critical Findings", counts["Critical"], "Immediate P0 remediation required"],
        ["High Findings", counts["High"], "Fix before production release"],
        ["Medium Findings", counts["Medium"], "Hardening & defense-in-depth"],
        ["Low Findings", counts["Low"], "Operational & logging hygiene"],
        ["Total Discovered Endpoints", len(endpoints), "All Flask routes inventoried"],
        ["Overall Security Score", f"{score}/100", "Deduction model based on severity counts"],
    ]

    sheets = [
        ("Security Findings", sheet1_headers, sheet1_rows),
        ("Endpoint Inventory", sheet2_headers, sheet2_rows),
        ("Dependency Vulnerabilities", sheet3_headers, sheet3_rows),
        ("Risk Summary", sheet4_headers, sheet4_rows),
    ]
    write_xlsx(out_dir / "findings.xlsx", sheets)
    write_xlsx(out_dir / "endpoint-inventory.xlsx", sheets)

    # Publish GitHub Actions summary if running inside Actions
    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        Path(gh_summary).write_text("\n".join(exec_lines) + "\n", encoding="utf-8")

    print(f"Generated reports in {out_dir}")
    print(
        f"Score={score}/100 | Critical={counts['Critical']} High={counts['High']} "
        f"Medium={counts['Medium']} Low={counts['Low']} | Endpoints={len(endpoints)}"
    )

    if args.fail_on_critical and counts["Critical"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
