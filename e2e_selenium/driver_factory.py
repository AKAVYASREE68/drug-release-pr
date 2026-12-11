"""Headless Chrome WebDriver factory for CI and local live-URL execution."""

from __future__ import annotations

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

from config import E2EConfig


def create_driver(cfg: E2EConfig) -> webdriver.Chrome:
    """Create a configured Chrome WebDriver instance (headless by default)."""
    options = Options()
    if cfg.headless:
        options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument("--window-size=1440,900")

    if cfg.chrome_binary:
        options.binary_location = cfg.chrome_binary

    service = Service(executable_path=cfg.chromedriver_path) if cfg.chromedriver_path else Service()
    driver = webdriver.Chrome(service=service, options=options)
    driver.set_page_load_timeout(max(cfg.timeout_sec * 2, 30))
    return driver
