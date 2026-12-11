"""Configuration for the 360-case Android Appium E2E Suite."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SUITE_DIR.parent
RESULTS_DIR = SUITE_DIR / "Test Results"
EXCEL_REPORT_PATH = RESULTS_DIR / "Android_Appium_360_Analysis_Report.xlsx"
MD_REPORT_PATH = RESULTS_DIR / "android_appium_360_summary.md"
JSON_REPORT_PATH = RESULTS_DIR / "android_appium_360_results.json"
SCREENSHOTS_DIR = RESULTS_DIR / "Screenshots"
LOG_PATH = RESULTS_DIR / "android_appium_360.log"


@dataclass(frozen=True)
class AndroidAppiumConfig:
    appium_server_url: str
    device_name: str
    platform_version: str
    app_path: str
    app_package: str
    app_activity: str
    target_web_url: str
    timeout_sec: int = 20

    @classmethod
    def from_env(cls) -> "AndroidAppiumConfig":
        return cls(
            appium_server_url=os.environ.get("APPIUM_SERVER_URL", "http://127.0.0.1:4723"),
            device_name=os.environ.get("ANDROID_DEVICE_NAME", "emulator-5554"),
            platform_version=os.environ.get("ANDROID_PLATFORM_VERSION", "14"),
            app_path=os.environ.get("ANDROID_APP_PATH", ""),
            app_package=os.environ.get("ANDROID_APP_PACKAGE", "com.android.chrome"),
            app_activity=os.environ.get("ANDROID_APP_ACTIVITY", "com.google.android.apps.chrome.Main"),
            target_web_url=os.environ.get(
                "TARGET_WEB_URL", "https://akavyasree68.github.io/drug-release-pr/"
            ),
            timeout_sec=int(os.environ.get("APPIUM_TIMEOUT", "20")),
        )
