"""Page Object Model for the AI Hybrid IDS/IPS Dashboard."""

from __future__ import annotations

from pathlib import Path
from selenium.webdriver.common.by import By

from pages.base_page import BasePage


class DashboardPage(BasePage):
    # Topbar & KPI locators
    HEADING = (By.CSS_SELECTOR, "header.topbar h1")
    STREAM_STATUS = (By.ID, "stream-status")
    BTN_BURST = (By.ID, "btn-burst")
    KPI_ACCURACY = (By.ID, "kpi-accuracy")
    KPI_PRF = (By.ID, "kpi-prf")
    KPI_LATENCY = (By.ID, "kpi-latency")
    KPI_FLOWS = (By.ID, "kpi-flows")
    KPI_BLOCKED = (By.ID, "kpi-blocked")

    # Flow Inspector & Verdict
    FLOW_SUBMIT = (By.CSS_SELECTOR, "#flow-form button[type='submit']")
    VERDICT_LABEL = (By.ID, "verdict-label")
    VERDICT_SCORE = (By.ID, "verdict-score")
    VERDICT_ACTION = (By.ID, "verdict-action")
    TLS_FINDINGS = (By.ID, "tls-findings-list")
    MODEL_VOTES = (By.ID, "model-votes-list")

    # Charts & Benchmark Table
    CHART_MODELS = (By.ID, "chart-models")
    CHART_FEATURES = (By.ID, "chart-features")
    MODEL_TABLE_ROWS = (By.CSS_SELECTOR, "#model-table-body tr")

    # Threat Feed & Blocklist
    EVENTS_ROWS = (By.CSS_SELECTOR, "#events-table-body tr")
    MANUAL_IP_INPUT = (By.ID, "manual-ip-input")
    MANUAL_BLOCK_BTN = (By.CSS_SELECTOR, "#manual-block-form button[type='submit']")
    BLOCKLIST_CONTAINER = (By.ID, "blocklist-container")

    # CSV Upload
    CSV_INPUT = (By.ID, "csv-file-input")
    CSV_SUBMIT = (By.CSS_SELECTOR, "#csv-upload-form button[type='submit']")
    CSV_SUMMARY = (By.ID, "csv-summary")
    CSV_TABLE_ROWS = (By.CSS_SELECTOR, "#csv-table-body tr")

    def load_dashboard(self) -> "DashboardPage":
        self.open("")
        self.wait_visible(self.HEADING)
        return self

    def select_preset(self, preset_key: str) -> None:
        self.click((By.CSS_SELECTOR, f"[data-preset='{preset_key}']"))

    def submit_flow_analysis(self) -> None:
        self.click(self.FLOW_SUBMIT)

    def trigger_burst_simulation(self) -> None:
        self.click(self.BTN_BURST)

    def block_ip(self, ip: str) -> None:
        self.fill(self.MANUAL_IP_INPUT, ip)
        self.click(self.MANUAL_BLOCK_BTN)

    def unblock_ip(self, ip: str) -> None:
        cards = self.driver.find_elements(By.CSS_SELECTOR, "#blocklist-container .block-card")
        for card in cards:
            if ip in card.text:
                btn = card.find_element(By.TAG_NAME, "button")
                self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", btn)
                btn.click()
                return
        raise AssertionError(f"Blocklist card for IP '{ip}' not found.")

    def upload_csv(self, csv_path: Path) -> None:
        inp = self.wait_visible(self.CSV_INPUT)
        inp.send_keys(str(csv_path.resolve()))
        self.click(self.CSV_SUBMIT)
        self.wait_visible(self.CSV_SUMMARY)

    def get_total_inspected_count(self) -> int:
        raw = self.text_of(self.KPI_FLOWS)
        return int(raw.split("/")[0].strip())

    def get_canvas_size(self, locator: tuple[str, str]) -> tuple[int, int]:
        el = self.wait_visible(locator)
        return int(el.size["width"]), int(el.size["height"])
