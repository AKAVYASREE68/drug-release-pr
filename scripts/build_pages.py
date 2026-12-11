"""Build static GitHub Pages bundle (dist/) from the Flask + ML application."""

from __future__ import annotations

from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import render_template  # noqa: E402
import app as flask_app  # noqa: E402
from ids_ips import TRAFFIC_PRESETS  # noqa: E402
from ml_engine import SAMPLE_CSV_PATH  # noqa: E402


def build_static_site(out_dir: Path | None = None) -> Path:
    """Render static HTML with real trained ML metrics and copy static/data assets."""
    dist = out_dir or (ROOT / "dist")
    if dist.exists():
        shutil.rmtree(dist)
    dist.mkdir(parents=True, exist_ok=True)

    with flask_app.app.test_request_context("/"):
        html = render_template(
            "index.html",
            metrics=flask_app._bundle["metrics"],
            presets=TRAFFIC_PRESETS,
            snapshot=flask_app.ips_manager.get_snapshot(),
        )

    # Enable client-side inference fallback on static GitHub Pages
    static_flag = '<script>window.__STATIC_PAGES_MODE__ = true;</script>\n  <script src="static/app.js"></script>'
    html = html.replace('<script src="static/app.js"></script>', static_flag)

    (dist / "index.html").write_text(html, encoding="utf-8")
    (dist / ".nojekyll").write_text("", encoding="utf-8")
    shutil.copytree(ROOT / "static", dist / "static")
    (dist / "data").mkdir(parents=True, exist_ok=True)
    if SAMPLE_CSV_PATH.exists():
        shutil.copy2(SAMPLE_CSV_PATH, dist / "data" / "sample_traffic.csv")

    print(f"Built static GitHub Pages artifact in {dist}")
    return dist


if __name__ == "__main__":
    build_static_site()
