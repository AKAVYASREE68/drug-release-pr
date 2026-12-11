"""CLI entrypoint for Android Appium E2E test execution and reporting."""

from __future__ import annotations

import logging
from pathlib import Path
import sys

APPIUM_DIR = Path(__file__).resolve().parent
if str(APPIUM_DIR) not in sys.path:
    sys.path.insert(0, str(APPIUM_DIR))

from config import AppiumConfig, LOGS_DIR  # noqa: E402
from reporting.report_generator import generate_appium_reports  # noqa: E402
from tests.test_android_e2e import execute_mobile_suite  # noqa: E402


def setup_logger() -> logging.Logger:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / "appium_execution.log"
    logger = logging.getLogger("appium_e2e")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    fh = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


def main() -> int:
    logger = setup_logger()
    cfg = AppiumConfig.from_env()
    logger.info(
        "Starting Appium suite server=%s device=%s android=%s",
        cfg.appium_server_url,
        cfg.device_name,
        cfg.platform_version,
    )
    outcomes = execute_mobile_suite(cfg, logger)
    paths = generate_appium_reports(
        outcomes,
        device_name=cfg.device_name,
        platform_version=cfg.platform_version,
    )
    logger.info("Generated Appium reports: %s", {k: str(v) for k, v in paths.items()})
    failed = sum(1 for o in outcomes if o.status == "FAILED")
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
