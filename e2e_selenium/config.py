"""Environment-driven configuration for live GitHub Pages Selenium E2E tests."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_RESULTS_DIR = PROJECT_ROOT / "Test Results"
EXCEL_DIR = TEST_RESULTS_DIR / "Excel"
HTML_DIR = TEST_RESULTS_DIR / "HTML"
SCREENSHOTS_DIR = TEST_RESULTS_DIR / "Screenshots"
LOGS_DIR = TEST_RESULTS_DIR / "Logs"
SUMMARY_DIR = TEST_RESULTS_DIR / "Summary"

FORBIDDEN_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


def get_base_url() -> str:
    """Read BASE_URL from environment and enforce non-localhost live URL."""
    raw = os.environ.get("BASE_URL", "").strip()
    if not raw:
        raise ValueError(
            "BASE_URL environment variable is required (e.g. "
            "BASE_URL=https://<github-username>.github.io/<repository-name>/)."
        )
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid BASE_URL '{raw}'. Must be a full http(s) URL.")
    host = (parsed.hostname or "").lower()
    if host in FORBIDDEN_HOSTS or host.endswith(".local"):
        raise ValueError(
            f"Refusing to run against local host '{host}'. "
            "Selenium E2E tests must target the live deployed GitHub Pages URL."
        )
    return raw.rstrip("/") + "/"


@dataclass(frozen=True)
class E2EConfig:
    base_url: str
    headless: bool = True
    timeout_sec: int = 15
    chrome_binary: str | None = None
    chromedriver_path: str | None = None

    @classmethod
    def from_env(cls) -> "E2EConfig":
        return cls(
            base_url=get_base_url(),
            headless=os.environ.get("SELENIUM_HEADLESS", "true").lower() != "false",
            timeout_sec=int(os.environ.get("SELENIUM_TIMEOUT", "15")),
            chrome_binary=os.environ.get("CHROME_BIN") or None,
            chromedriver_path=os.environ.get("CHROMEDRIVER_PATH") or None,
        )
