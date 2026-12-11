"""Create fallback HTML/Summary/Log reports if no Android artifact was downloaded."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys


def main() -> int:
    html_file = Path("Test Results/HTML/execution-report.html")
    if html_file.exists():
        print("Found existing Test Results/HTML/execution-report.html")
        return 0

    subprocess.run(
        [sys.executable, "android_appium_suite/run_360_android_appium_suite.py", "--verify-local"],
        check=True,
    )
    for sub in ("HTML", "Summary", "Logs", "Screenshots"):
        Path("Test Results", sub).mkdir(parents=True, exist_ok=True)

    shutil.copy2(
        "android_appium_suite/Test Results/android_appium_360_summary.md",
        "Test Results/Summary/summary.md",
    )
    shutil.copy2(
        "android_appium_suite/Test Results/android_appium_360.log",
        "Test Results/Logs/appium_execution.log",
    )
    shutil.copy2(
        "android_appium_suite/Test Results/Android_Appium_360_Analysis_Report.xlsx",
        "Test Results/Excel/Automation_Test_Report.xlsx",
    ) if Path("Test Results/Excel").exists() else None

    s = json.loads(
        Path("android_appium_suite/Test Results/android_appium_360_results.json").read_text(
            encoding="utf-8"
        )
    )
    html = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
        "<title>Android Appium Test Report</title></head>"
        '<body style="font-family:Segoe UI,Arial,sans-serif;background:#0b1220;color:#e2e8f0;padding:28px">'
        "<h1>Android Appium Test Report</h1>"
        f"<p>Mode: <strong>{s['mode']}</strong> | Total: {s['total_unique_test_cases']} | "
        f"Passed: {s['passed']} | Failed: {s['failed']} | Skipped: {s['skipped']}</p>"
        '<p><a style="color:#38bdf8" href="summary.md">View summary.md</a> | '
        '<a style="color:#38bdf8" href="logs/appium_execution.log">View Log</a></p>'
        "</body></html>"
    )
    html_file.write_text(html, encoding="utf-8")
    print("Generated fallback HTML/Summary reports in Test Results/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
