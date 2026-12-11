"""Appium UiAutomator2 WebDriver factory for Android Emulator / device testing."""

from __future__ import annotations

from appium import webdriver
from appium.options.android import UiAutomator2Options

from config import AppiumConfig


def create_android_driver(cfg: AppiumConfig) -> webdriver.Remote:
    """Create a UiAutomator2 Appium driver session for native APK or Chrome/WebView."""
    options = UiAutomator2Options()
    options.platform_name = "Android"
    options.automation_name = "UiAutomator2"
    options.device_name = cfg.device_name
    options.platform_version = cfg.platform_version
    options.no_reset = True
    options.new_command_timeout = 120
    options.auto_grant_permissions = True

    if cfg.app_path:
        options.app = cfg.app_path
    else:
        options.app_package = cfg.app_package
        options.app_activity = cfg.app_activity

    driver = webdriver.Remote(cfg.appium_server_url, options=options)
    driver.implicitly_wait(5)
    return driver
