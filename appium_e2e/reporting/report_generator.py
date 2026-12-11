"""Generate Excel, HTML, and Markdown reports for Android Appium E2E execution."""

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
from tests.test_android_e2e import MobileTestOutcome  # noqa: E402


def resolve_report_url() -> str:
    owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "<github-username>").lower()
    repo = os.environ.get("GITHUB_REPOSITORY", "<owner>/<repository-name>").split("/")[-1]
    return f"https://{owner}.github.io/{repo}/reports/latest/execution-report.html"


def generate_appium_reports(
    outcomes: Sequence[MobileTestOutcome],
    device_name: str,
    platform_version: str,
    build_number: str | None = None,
) -> dict[str, Path]:
    """Write Excel, HTML, and summary.md under Test Results/ and update Step Summary."""
    EXCEL_DIR.mkdir(parents=True, exist_ok=True)
    HTML_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)

    build_num = build_number or os.environ.get("GITHUB_RUN_NUMBER", "local-001")
    exec_date = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    report_url = resolve_report_url()

    total = len(outcomes)
    passed = sum(1 for o in outcomes if o.status == "PASSED")
    failed = sum(1 for o in outcomes if o.status == "FAILED")
    pass_rate = round((passed / total) * 100, 2) if total else 0.0

    # 1. Excel Workbook
    excel_path = EXCEL_DIR / "Automation_Test_Report.xlsx"
    write_xlsx(
        excel_path,
        [
            (
                "Execution Summary",
                ["Metric", "Value"],
                [
                    ["Build Number", build_num],
                    ["Execution Date", exec_date],
                    ["Total Tests", total],
                    ["Passed", passed],
                    ["Failed", failed],
                    ["Pass Rate", f"{pass_rate}%"],
                    ["Live Report URL", report_url],
                ],
            ),
            (
                "Test Case Results",
                ["Test Name", "Status", "Duration (s)", "Screenshot", "Failure Reason"],
                [
                    [o.name, o.status, o.duration_sec, o.screenshot_rel, o.failure_reason or "-"]
                    for o in outcomes
                ],
            ),
            (
                "Android Environment",
                ["Property", "Value"],
                [
                    ["Device Name", device_name],
                    ["Android Version", platform_version],
                    ["Automation", "Appium UiAutomator2"],
                    ["Runner OS", f"{platform.system()} {platform.release()}"],
                    ["Python", platform.python_version()],
                ],
            ),
            (
                "Failure Details",
                ["Test Name", "Failure Reason", "Screenshot"],
                [
                    [o.name, o.failure_reason, o.screenshot_rel]
                    for o in outcomes
                    if o.status == "FAILED"
                ]
                or [["None", "All Android Appium tests passed", "-"]],
            ),
        ],
    )

    # 2. HTML Report (paths resolve cleanly inside reports/latest/ and reports/history/build-NNN/)
    html_path = HTML_DIR / "execution-report.html"
    rows_html = []
    for o in outcomes:
        cls = "badge-pass" if o.status == "PASSED" else "badge-fail"
        rows_html.append(
            f"<tr>"
            f"<td><code>{escape(o.name)}</code></td>"
            f"<td><span class='badge {cls}'>{escape(o.status)}</span></td>"
            f"<td>{o.duration_sec}s</td>"
            f"<td><a href='{escape(o.screenshot_rel)}'>View Screenshot</a></td>"
            f"<td>{escape(o.failure_reason or '-')}</td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Android Appium E2E Execution Report - Build {escape(str(build_num))}</title>
  <style>
    body {{ font-family: "Segoe UI", Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 28px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; color: #38bdf8; }}
    .meta {{ color: #94a3b8; margin-bottom: 18px; font-size: 0.92rem; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 14px; margin-bottom: 24px; }}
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
    .links {{ margin-top: 18px; display: flex; gap: 14px; flex-wrap: wrap; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Android Appium E2E Test Report</h1>
    <div class="meta">Build #{escape(str(build_num))} &bull; Device: {escape(device_name)} (Android {escape(platform_version)}) &bull; {escape(exec_date)}</div>
    <div class="cards">
      <div class="card"><small>Total Tests</small><strong>{total}</strong></div>
      <div class="card"><small>Passed</small><strong>{passed}</strong></div>
      <div class="card"><small>Failed</small><strong>{failed}</strong></div>
      <div class="card"><small>Pass Rate</small><strong>{pass_rate}%</strong></div>
    </div>
    <table>
      <thead>
        <tr><th>Test Case</th><th>Status</th><th>Duration</th><th>Screenshot</th><th>Failure Reason</th></tr>
      </thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
    <div class="links">
      <a href="summary.md">View summary.md</a>
      <a href="logs/appium_execution.log">View Execution Log</a>
      <a href="../index.html">All Build History</a>
    </div>
  </div>
</body>
</html>"""
    html_path.write_text(html_doc, encoding="utf-8")

    # 3. Markdown Summary & GitHub Actions Summary
    summary_path = SUMMARY_DIR / "summary.md"
    md_lines = [
        "# Android Appium Test Summary",
        "",
        f"Build Number: {build_num}",
        f"Execution Date: {exec_date}",
        "",
        f"Total Tests: {total}",
        f"Passed: {passed}",
        f"Failed: {failed}",
        f"Pass Rate: {pass_rate}%",
        "",
        "Report URL:",
        report_url,
    ]
    failed_items = [o for o in outcomes if o.status == "FAILED"]
    if failed_items:
        md_lines.extend(["", "Failed Tests:"])
        for o in failed_items:
            md_lines.append(f"- `{o.name}`: {o.failure_reason}")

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
