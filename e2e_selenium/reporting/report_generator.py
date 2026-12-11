"""Generate Excel, HTML, and Markdown reports for Live GitHub Pages E2E tests."""

from __future__ import annotations

from html import escape
import os
from pathlib import Path
import platform
import sys
import time
from typing import Sequence

from config import EXCEL_DIR, HTML_DIR, PROJECT_ROOT, SUMMARY_DIR

SCANNER_DIR = PROJECT_ROOT / "security_scanner"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from xlsx_writer import write_xlsx  # noqa: E402
from tests.test_live_pages_e2e import TestOutcome  # noqa: E402


def generate_all_reports(base_url: str, outcomes: Sequence[TestOutcome], headless: bool = True) -> dict[str, Path]:
    """Generate Automation_Test_Report.xlsx, execution-report.html, and summary.md."""
    EXCEL_DIR.mkdir(parents=True, exist_ok=True)
    HTML_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)

    total = len(outcomes)
    passed = sum(1 for o in outcomes if o.status == "PASSED")
    failed = sum(1 for o in outcomes if o.status == "FAILED")
    skipped = sum(1 for o in outcomes if o.status == "SKIPPED")
    pass_pct = round((passed / total) * 100, 2) if total else 0.0
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

    # 1. Excel Workbook
    excel_path = EXCEL_DIR / "Automation_Test_Report.xlsx"
    summary_rows = [
        ["Deployment URL", base_url],
        ["Executed At", timestamp],
        ["Total Tests", total],
        ["Passed", passed],
        ["Failed", failed],
        ["Skipped", skipped],
        ["Pass Percentage", f"{pass_pct}%"],
    ]
    tc_rows = [
        [o.name, o.status, o.duration_sec, o.screenshot_rel, o.failure_reason or "-"]
        for o in outcomes
    ]
    env_rows = [
        ["BASE_URL", base_url],
        ["Headless Chrome", str(headless)],
        ["Python Version", platform.python_version()],
        ["Operating System", f"{platform.system()} {platform.release()}"],
    ]
    fail_rows = [
        [o.name, o.failure_reason, o.screenshot_rel]
        for o in outcomes
        if o.status == "FAILED"
    ] or [["None", "All executed tests passed", "-"]]

    write_xlsx(
        excel_path,
        [
            ("Execution Summary", ["Metric", "Value"], summary_rows),
            ("Test Case Results", ["Test Name", "Status", "Duration (s)", "Screenshot", "Failure Reason"], tc_rows),
            ("Environment & Config", ["Setting", "Value"], env_rows),
            ("Failure Details", ["Test Name", "Failure Reason", "Screenshot"], fail_rows),
        ],
    )

    # 2. HTML Report
    html_path = HTML_DIR / "execution-report.html"
    rows_html = []
    for o in outcomes:
        badge = "badge-pass" if o.status == "PASSED" else ("badge-fail" if o.status == "FAILED" else "badge-skip")
        rows_html.append(
            f"<tr>"
            f"<td><code>{escape(o.name)}</code></td>"
            f"<td><span class='badge {badge}'>{escape(o.status)}</span></td>"
            f"<td>{o.duration_sec}s</td>"
            f"<td><a href='{escape(o.screenshot_rel)}'>View Screenshot</a></td>"
            f"<td>{escape(o.failure_reason or '-')}</td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Live GitHub Pages E2E Execution Report</title>
  <style>
    body {{ font-family: "Segoe UI", Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 28px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; color: #38bdf8; }}
    .meta {{ color: #94a3b8; margin-bottom: 20px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; margin-bottom: 24px; }}
    .card {{ background: #131f35; border: 1px solid #263859; border-radius: 10px; padding: 14px; }}
    .card small {{ color: #94a3b8; display: block; }}
    .card strong {{ font-size: 1.5rem; color: #f8fafc; }}
    table {{ width: 100%; border-collapse: collapse; background: #131f35; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid #263859; text-align: left; font-size: 0.9rem; }}
    th {{ background: #1a2944; color: #cbd5e1; }}
    a {{ color: #38bdf8; }}
    .badge {{ padding: 3px 9px; border-radius: 999px; font-weight: 700; font-size: 0.78rem; }}
    .badge-pass {{ background: rgba(34,197,94,0.2); color: #86efac; }}
    .badge-fail {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
    .badge-skip {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Live GitHub Pages E2E Test Report</h1>
    <div class="meta">Target: <a href="{escape(base_url)}">{escape(base_url)}</a> &bull; Executed: {escape(timestamp)}</div>
    <div class="cards">
      <div class="card"><small>Total Tests</small><strong>{total}</strong></div>
      <div class="card"><small>Passed</small><strong>{passed}</strong></div>
      <div class="card"><small>Failed</small><strong>{failed}</strong></div>
      <div class="card"><small>Skipped</small><strong>{skipped}</strong></div>
      <div class="card"><small>Pass Rate</small><strong>{pass_pct}%</strong></div>
    </div>
    <table>
      <thead>
        <tr><th>Test Case</th><th>Status</th><th>Duration</th><th>Screenshot</th><th>Failure Reason</th></tr>
      </thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
  </div>
</body>
</html>"""
    html_path.write_text(html_doc, encoding="utf-8")

    # 3. Markdown Summary & GitHub Actions Summary
    summary_path = SUMMARY_DIR / "summary.md"
    md_lines = [
        "# Live GitHub Pages E2E Test Summary",
        "",
        "Deployment URL:",
        base_url,
        "",
        f"Total Tests: {total}",
        f"Passed: {passed}",
        f"Failed: {failed}",
        f"Skipped: {skipped}",
        f"Pass Percentage: {pass_pct}%",
        "",
        "Failed Tests:",
    ]
    failed_items = [o for o in outcomes if o.status == "FAILED"]
    if failed_items:
        for o in failed_items:
            md_lines.append(f"- Test Name: `{o.name}`")
            md_lines.append(f"  Failure Reason: {o.failure_reason}")
    else:
        md_lines.append("- None (All tests passed)")

    md_text = "\n".join(md_lines) + "\n"
    summary_path.write_text(md_text, encoding="utf-8")

    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write("\n" + md_text)

    return {
        "excel": excel_path,
        "html": html_path,
        "summary": summary_path,
    }
