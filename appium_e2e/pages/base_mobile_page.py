"""Base Page Object for Android Appium native and WebView interactions."""

from __future__ import annotations

from pathlib import Path
from appium.webdriver.webdriver import WebDriver
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


class BaseMobilePage:
    def __init__(self, driver: WebDriver, timeout: int = 20) -> None:
        self.driver = driver
        self.wait = WebDriverWait(driver, timeout)

    def switch_to_webview_if_present(self) -> bool:
        """Switch into a Chrome/WebView context when testing hybrid/web apps on Android."""
        for ctx in self.driver.contexts:
            if "WEBVIEW" in ctx.upper() or "CHROMIUM" in ctx.upper():
                self.driver.switch_to.context(ctx)
                return True
        return False

    def switch_to_native(self) -> None:
        self.driver.switch_to.context("NATIVE_APP")

    def wait_visible(self, locator: tuple[str, str]):
        return self.wait.until(EC.visibility_of_element_located(locator))

    def click(self, locator: tuple[str, str]) -> None:
        el = self.wait.until(EC.element_to_be_clickable(locator))
        try:
            self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        except Exception:
            pass
        el.click()

    def fill(self, locator: tuple[str, str], value: str) -> None:
        el = self.wait_visible(locator)
        try:
            self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        except Exception:
            pass
        el.clear()
        el.send_keys(value)

    def text_of(self, locator: tuple[str, str]) -> str:
        return self.wait_visible(locator).text.strip()

    def scroll_down(self) -> None:
        size = self.driver.get_window_size()
        x = size["width"] // 2
        start_y = int(size["height"] * 0.78)
        end_y = int(size["height"] * 0.25)
        self.driver.swipe(x, start_y, x, end_y, 500)

    def capture_screenshot(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.driver.save_screenshot(str(path))
        return path
