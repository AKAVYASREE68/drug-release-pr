"""Assemble GitHub Pages site with reports/latest/ and reports/history/build-NNN/."""

from __future__ import annotations

import argparse
from html import escape
import os
from pathlib import Path
import shutil


def copy_report_bundle(src_results: Path, dest_dir: Path) -> None:
    """Copy HTML, summary.md, screenshots/, and logs/ into a report bundle folder."""
    dest_dir.mkdir(parents=True, exist_ok=True)

    html_src = src_results / "HTML" / "execution-report.html"
    if html_src.exists():
        shutil.copy2(html_src, dest_dir / "execution-report.html")

    summary_src = src_results / "Summary" / "summary.md"
    if summary_src.exists():
        shutil.copy2(summary_src, dest_dir / "summary.md")

    shots_src = src_results / "Screenshots"
    if shots_src.exists():
        shutil.copytree(shots_src, dest_dir / "screenshots", dirs_exist_ok=True)

    logs_src = src_results / "Logs"
    if logs_src.exists():
        shutil.copytree(logs_src, dest_dir / "logs", dirs_exist_ok=True)


def build_reports_index(reports_root: Path) -> None:
    """Create reports/index.html linking latest/ and all archived history builds."""
    history_dir = reports_root / "history"
    builds = sorted(
        [p.name for p in history_dir.iterdir() if p.is_dir()],
        reverse=True,
    ) if history_dir.exists() else []

    items_html = "\n".join(
        f'<li><a href="history/{escape(b)}/execution-report.html">{escape(b)}</a> '
        f'(<a href="history/{escape(b)}/summary.md">summary.md</a>)</li>'
        for b in builds
    ) or "<li>No archived builds yet.</li>"

    index_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Automation Test Reports Archive</title>
  <style>
    body {{ font-family: "Segoe UI", Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 820px; margin: 0 auto; background: #131f35; border: 1px solid #263859; border-radius: 12px; padding: 24px; }}
    h1 {{ margin-top: 0; color: #38bdf8; }}
    a {{ color: #38bdf8; }}
    li {{ margin: 8px 0; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Android Appium E2E Reports</h1>
    <p><strong>Latest Report:</strong> <a href="latest/execution-report.html">reports/latest/execution-report.html</a> | <a href="latest/summary.md">summary.md</a></p>
    <h2>Build History</h2>
    <ul>{items_html}</ul>
  </div>
</body>
</html>"""
    (reports_root / "index.html").write_text(index_html, encoding="utf-8")


def assemble_pages_site(
    test_results_dir: Path,
    site_out_dir: Path,
    build_number: int,
    app_dist_dir: Path | None = None,
    existing_history_dir: Path | None = None,
) -> Path:
    """Build complete GitHub Pages directory containing optional app dist + reports/latest + reports/history."""
    staged_history: Path | None = None
    if existing_history_dir and existing_history_dir.exists():
        staged_history = site_out_dir.parent / f".tmp_history_{os.getpid()}"
        if staged_history.exists():
            shutil.rmtree(staged_history)
        shutil.copytree(existing_history_dir, staged_history, dirs_exist_ok=True)

    if site_out_dir.exists():
        shutil.rmtree(site_out_dir)
    site_out_dir.mkdir(parents=True, exist_ok=True)

    if app_dist_dir and app_dist_dir.exists():
        shutil.copytree(app_dist_dir, site_out_dir, dirs_exist_ok=True)

    (site_out_dir / ".nojekyll").write_text("", encoding="utf-8")

    reports_root = site_out_dir / "reports"
    latest_dir = reports_root / "latest"
    history_root = reports_root / "history"
    history_root.mkdir(parents=True, exist_ok=True)

    if staged_history and staged_history.exists():
        shutil.copytree(staged_history, history_root, dirs_exist_ok=True)
        shutil.rmtree(staged_history, ignore_errors=True)

    build_folder = f"build-{build_number:03d}"
    copy_report_bundle(test_results_dir, latest_dir)
    copy_report_bundle(test_results_dir, history_root / build_folder)
    build_reports_index(reports_root)
    return site_out_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish Test Results HTML/screenshots/logs into GitHub Pages site")
    parser.add_argument("--test-results", default="Test Results", help="Source Test Results directory")
    parser.add_argument("--app-dist", default="dist", help="Optional static web app dist directory")
    parser.add_argument("--history-dir", default="", help="Optional existing history directory to preserve")
    parser.add_argument("--output", default="gh_pages_site", help="Output GitHub Pages publish directory")
    parser.add_argument("--build-number", type=int, default=int(os.environ.get("GITHUB_RUN_NUMBER", "1")))
    args = parser.parse_args()

    out = assemble_pages_site(
        test_results_dir=Path(args.test_results),
        site_out_dir=Path(args.output),
        build_number=args.build_number,
        app_dist_dir=Path(args.app_dist) if args.app_dist else None,
        existing_history_dir=Path(args.history_dir) if args.history_dir else None,
    )
    print(f"Published GitHub Pages report structure at {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
