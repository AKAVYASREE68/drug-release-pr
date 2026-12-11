"""Reusable BasePage encapsulating Selenium WebDriverWait & screenshot helpers."""

from __future__ import annotations

from pathlib import Path
from selenium.webdriver.remote.webdriver import WebDriver
from selenium.webdriver.remote.webelement import WebElement
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


class BasePage:
    def __init__(self, driver: WebDriver, base_url: str, timeout: int = 15) -> None:
        self.driver = driver
        self.base_url = base_url.rstrip("/") + "/"
        self.wait = WebDriverWait(driver, timeout)

    def open(self, path: str = "") -> None:
        target = self.base_url + path.lstrip("/")
        self.driver.get(target)

    def wait_visible(self, locator: tuple[str, str]) -> WebElement:
        return self.wait.until(EC.visibility_of_element_located(locator))

    def wait_clickable(self, locator: tuple[str, str]) -> WebElement:
        return self.wait.until(EC.element_to_be_clickable(locator))

    def click(self, locator: tuple[str, str]) -> None:
        el = self.wait_clickable(locator)
        self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        el.click()

    def fill(self, locator: tuple[str, str], value: str, clear: bool = True) -> None:
        el = self.wait_visible(locator)
        if clear:
            el.clear()
        el.send_keys(value)

    def text_of(self, locator: tuple[str, str]) -> str:
        return self.wait_visible(locator).text.strip()

    def screenshot(self, file_path: Path) -> Path:
        file_path.parent.mkdir(parents=True, exist_ok=True)
        self.driver.save_screenshot(str(file_path))
        return file_path
