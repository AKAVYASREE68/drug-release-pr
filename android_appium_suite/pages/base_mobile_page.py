"""Base Page Object for Android Appium native and WebView E2E interactions."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


class BaseMobilePage:
    def __init__(self, driver: Any, timeout: int = 20) -> None:
        self.driver = driver
        self.wait = WebDriverWait(driver, timeout)

    def switch_to_webview_if_present(self) -> bool:
        for ctx in self.driver.contexts:
            if "WEBVIEW" in ctx.upper() or "CHROMIUM" in ctx.upper():
                self.driver.switch_to.context(ctx)
                return True
        return False

    def switch_to_native(self) -> None:
        self.driver.switch_to.context("NATIVE_APP")

    def wait_visible(self, locator: tuple[str, str]):
        return self.wait.until(EC.visibility_of_element_located(locator))

    def safe_click(self, locator: tuple[str, str]) -> None:
        el = self.wait.until(EC.element_to_be_clickable(locator))
        try:
            self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        except Exception:
            pass
        el.click()

    def fill(self, locator: tuple[str, str], value: str) -> None:
        el = self.wait_visible(locator)
        el.clear()
        el.send_keys(value)

    def text_of(self, locator: tuple[str, str]) -> str:
        return self.wait_visible(locator).text.strip()

    def swipe_down(self) -> None:
        size = self.driver.get_window_size()
        x = size["width"] // 2
        self.driver.swipe(x, int(size["height"] * 0.78), x, int(size["height"] * 0.24), 450)

    def swipe_up(self) -> None:
        size = self.driver.get_window_size()
        x = size["width"] // 2
        self.driver.swipe(x, int(size["height"] * 0.25), x, int(size["height"] * 0.78), 450)

    def hide_keyboard_safe(self) -> None:
        try:
            self.driver.hide_keyboard()
        except Exception:
            pass

    def capture_screenshot(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.driver.save_screenshot(str(path))
        return path
