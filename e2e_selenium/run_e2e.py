"""CLI runner: waits for live GitHub Pages URL, executes Selenium E2E tests, generates reports."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sys
import time
import requests

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from config import E2EConfig, LOGS_DIR  # noqa: E402
from reporting.report_generator import generate_all_reports  # noqa: E402
from tests.test_live_pages_e2e import execute_e2e_suite  # noqa: E402


def wait_for_deployment(url: str, timeout_sec: int, logger: logging.Logger) -> None:
    """Poll live GitHub Pages URL until HTTP 200 is returned."""
    deadline = time.time() + timeout_sec
    last_status = None
    while time.time() < deadline:
        try:
            resp = requests.get(url, timeout=10)
            last_status = resp.status_code
            if resp.status_code == 200:
                logger.info("Deployment verified live at %s (HTTP 200)", url)
                return
        except requests.RequestException as exc:
            last_status = str(exc)
        logger.info("Waiting for deployment %s (last status: %s)...", url, last_status)
        time.sleep(5)
    raise TimeoutError(f"Deployment at {url} did not return HTTP 200 within {timeout_sec}s (last={last_status})")


def setup_logger() -> logging.Logger:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOGS_DIR / "execution.log"
    logger = logging.getLogger("live_e2e")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    fh = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Selenium E2E tests against live GitHub Pages URL")
    parser.add_argument("--wait-seconds", type=int, default=90, help="Max seconds to wait for HTTP 200")
    args = parser.parse_args()

    logger = setup_logger()
    cfg = E2EConfig.from_env()
    logger.info("Configured BASE_URL=%s headless=%s", cfg.base_url, cfg.headless)

    wait_for_deployment(cfg.base_url, timeout_sec=args.wait_seconds, logger=logger)
    outcomes = execute_e2e_suite(cfg, logger)
    paths = generate_all_reports(cfg.base_url, outcomes, headless=cfg.headless)
    logger.info("Reports generated: %s", {k: str(v) for k, v in paths.items()})

    failed_count = sum(1 for o in outcomes if o.status == "FAILED")
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
