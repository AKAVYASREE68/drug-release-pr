"""Pytest fixtures enabling `pytest e2e_selenium/tests` with BASE_URL env var."""

from __future__ import annotations

from pathlib import Path
import sys
import pytest

E2E_DIR = Path(__file__).resolve().parent.parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from config import E2EConfig  # noqa: E402
from driver_factory import create_driver  # noqa: E402
from pages.dashboard_page import DashboardPage  # noqa: E402


@pytest.fixture(scope="module")
def e2e_config() -> E2EConfig:
    return E2EConfig.from_env()


@pytest.fixture
def page(e2e_config: E2EConfig):
    driver = create_driver(e2e_config)
    try:
        yield DashboardPage(driver, e2e_config.base_url, timeout=e2e_config.timeout_sec)
    finally:
        driver.quit()
