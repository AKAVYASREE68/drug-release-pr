"""Mobile Page Object Model for the AI Hybrid IDS/IPS Android UI / WebView."""

from __future__ import annotations

from appium.webdriver.common.appiumby import AppiumBy
from selenium.webdriver.common.by import By

from pages.base_mobile_page import BaseMobilePage


class IdsIpsMobilePage(BaseMobilePage):
    # WebView / Hybrid DOM locators
    HEADING = (By.CSS_SELECTOR, "header.topbar h1")
    KPI_ACCURACY = (By.ID, "kpi-accuracy")
    KPI_FLOWS = (By.ID, "kpi-flows")
    FLOW_SUBMIT = (By.CSS_SELECTOR, "#flow-form button[type='submit']")
    VERDICT_LABEL = (By.ID, "verdict-label")
    VERDICT_ACTION = (By.ID, "verdict-action")
    BTN_BURST = (By.ID, "btn-burst")
    MANUAL_IP_INPUT = (By.ID, "manual-ip-input")
    MANUAL_BLOCK_BTN = (By.CSS_SELECTOR, "#manual-block-form button[type='submit']")
    BLOCKLIST_BOX = (By.ID, "blocklist-container")

    # Native Android Chrome fallback locators (dismiss first-run if needed)
    CHROME_TERMS_BTN = (AppiumBy.ID, "com.android.chrome:id/terms_accept")
    CHROME_NEGATIVE_BTN = (AppiumBy.ID, "com.android.chrome:id/negative_button")

    def open_target(self, target_url: str) -> None:
        """Open target URL in Android Chrome or switch to WebView in native hybrid APK."""
        try:
            ctx = self.driver.current_context
        except Exception:
            ctx = "CHROMIUM"

        if ctx == "NATIVE_APP":
            for btn in (self.CHROME_TERMS_BTN, self.CHROME_NEGATIVE_BTN):
                try:
                    els = self.driver.find_elements(*btn)
                    if els:
                        els[0].click()
                except Exception:
                    pass
            self.switch_to_webview_if_present()

        if target_url and target_url.startswith("http"):
            self.driver.get(target_url)
        self.wait_visible(self.HEADING)

    def select_preset(self, preset_key: str) -> None:
        self.click((By.CSS_SELECTOR, f"[data-preset='{preset_key}']"))

    def analyze_flow(self) -> None:
        self.click(self.FLOW_SUBMIT)

    def simulate_burst(self) -> None:
        self.click(self.BTN_BURST)

    def block_ip(self, ip: str) -> None:
        self.fill(self.MANUAL_IP_INPUT, ip)
        self.click(self.MANUAL_BLOCK_BTN)
