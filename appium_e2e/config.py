"""Environment configuration for Android Appium E2E testing."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_RESULTS_DIR = PROJECT_ROOT / "Test Results"
EXCEL_DIR = TEST_RESULTS_DIR / "Excel"
HTML_DIR = TEST_RESULTS_DIR / "HTML"
SCREENSHOTS_DIR = TEST_RESULTS_DIR / "Screenshots"
LOGS_DIR = TEST_RESULTS_DIR / "Logs"
SUMMARY_DIR = TEST_RESULTS_DIR / "Summary"


@dataclass(frozen=True)
class AppiumConfig:
    appium_server_url: str
    device_name: str
    platform_version: str
    app_path: str
    app_package: str
    app_activity: str
    target_web_url: str
    timeout_sec: int = 20

    @classmethod
    def from_env(cls) -> "AppiumConfig":
        repo_owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "<github-username>").lower()
        repo_name = os.environ.get("GITHUB_REPOSITORY", "<owner>/<repository-name>").split("/")[-1]
        default_pages_url = f"https://{repo_owner}.github.io/{repo_name}/"
        return cls(
            appium_server_url=os.environ.get("APPIUM_SERVER_URL", "http://127.0.0.1:4723"),
            device_name=os.environ.get("ANDROID_DEVICE_NAME", "emulator-5554"),
            platform_version=os.environ.get("ANDROID_PLATFORM_VERSION", "14"),
            app_path=os.environ.get("ANDROID_APP_PATH", ""),
            app_package=os.environ.get("ANDROID_APP_PACKAGE", "com.android.chrome"),
            app_activity=os.environ.get("ANDROID_APP_ACTIVITY", "com.google.android.apps.chrome.Main"),
            target_web_url=os.environ.get("TARGET_WEB_URL", default_pages_url),
            timeout_sec=int(os.environ.get("APPIUM_TIMEOUT", "20")),
        )
