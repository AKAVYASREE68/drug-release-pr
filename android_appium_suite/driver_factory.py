"""UiAutomator2 Appium driver factory for Android APK and Chrome/WebView testing."""

from __future__ import annotations

from config import AndroidAppiumConfig


def create_android_driver(cfg: AndroidAppiumConfig):
    """Instantiate an Appium UiAutomator2 Android driver."""
    from appium import webdriver
    from appium.options.android import UiAutomator2Options

    options = UiAutomator2Options()
    options.platform_name = "Android"
    options.automation_name = "UiAutomator2"
    options.device_name = cfg.device_name
    options.platform_version = cfg.platform_version
    options.no_reset = True
    options.auto_grant_permissions = True
    options.new_command_timeout = 180

    if cfg.app_path:
        options.app = cfg.app_path
    else:
        options.browser_name = "Chrome"
        options.set_capability(
            "appium:chromeOptions",
            {"args": ["--no-first-run", "--disable-fre", "--disable-popup-blocking"]},
        )

    driver = webdriver.Remote(cfg.appium_server_url, options=options)
    driver.implicitly_wait(5)
    return driver
