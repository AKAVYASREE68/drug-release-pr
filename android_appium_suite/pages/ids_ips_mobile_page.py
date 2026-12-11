"""Android Page Object Model for the AI Hybrid IDS/IPS Mobile Experience."""

from __future__ import annotations

from typing import Any
from selenium.webdriver.common.by import By

from pages.base_mobile_page import BaseMobilePage


class IdsIpsMobilePage(BaseMobilePage):
    HEADING = (By.CSS_SELECTOR, "header.topbar h1")
    SUBTITLE = (By.CSS_SELECTOR, ".subtitle")
    BRAND_BADGE = (By.CSS_SELECTOR, ".brand-badge")
    STREAM_STATUS = (By.ID, "stream-status")
    BTN_STREAM = (By.ID, "btn-stream")
    BTN_BURST = (By.ID, "btn-burst")
    BTN_RETRAIN = (By.ID, "btn-retrain")

    KPI_ACCURACY = (By.ID, "kpi-accuracy")
    KPI_PRF = (By.ID, "kpi-prf")
    KPI_LATENCY = (By.ID, "kpi-latency")
    KPI_FLOWS = (By.ID, "kpi-flows")

    FLOW_FORM = (By.ID, "flow-form")
    FLOW_SUBMIT = (By.CSS_SELECTOR, "#flow-form button[type='submit']")
    VERDICT_LABEL = (By.ID, "verdict-label")
    VERDICT_SCORE = (By.ID, "verdict-score")
    VERDICT_ACTION = (By.ID, "verdict-action")
    MODEL_VOTES = (By.ID, "model-votes-list")
    TLS_FINDINGS = (By.ID, "tls-findings-list")
    SIGNATURE_HITS = (By.ID, "signature-hits")

    CHART_MODELS = (By.ID, "chart-models")
    CHART_FEATURES = (By.ID, "chart-features")
    MODEL_TABLE_ROWS = (By.CSS_SELECTOR, "#model-table-body tr")
    EVENTS_ROWS = (By.CSS_SELECTOR, "#events-table-body tr")

    MANUAL_IP_INPUT = (By.ID, "manual-ip-input")
    MANUAL_BLOCK_BTN = (By.CSS_SELECTOR, "#manual-block-form button[type='submit']")
    BLOCKLIST_BOX = (By.ID, "blocklist-container")

    CSV_INPUT = (By.ID, "csv-file-input")
    CSV_SUBMIT = (By.CSS_SELECTOR, "#csv-upload-form button[type='submit']")
    CSV_SUMMARY = (By.ID, "csv-summary")
    BTN_EXPORT_CSV = (By.ID, "btn-export-csv")

    def open_mobile_app(self, target_web_url: str) -> None:
        # Dismiss Android Chrome first-run prompts if present
        for native_id in (
            "com.android.chrome:id/terms_accept",
            "com.android.chrome:id/negative_button",
        ):
            try:
                els = self.driver.find_elements(By.ID, native_id)
                if els:
                    els[0].click()
            except Exception:
                pass

        if target_web_url and target_web_url.startswith("http"):
            try:
                self.driver.get(target_web_url)
            except Exception:
                pass

        self.switch_to_webview_if_present()
        self.wait_visible(self.HEADING)

    def select_preset(self, preset_key: str) -> None:
        self.safe_click((By.CSS_SELECTOR, f"[data-preset='{preset_key}']"))

    def set_flow_payload(self, payload: dict[str, Any]) -> None:
        self.driver.execute_script(
            """
            const form = document.getElementById('flow-form');
            const defaults = {
              ja3_hash: '',
              sni_entropy: '0',
              upload_download_ratio: '0.35',
              iat_std_ms: '25',
              ack_flag_ratio: '0.85',
              cipher_strength_bits: '256',
            };
            const merged = Object.assign({}, defaults, arguments[0]);
            for (const [k, v] of Object.entries(merged)) {
              const el = form.elements[k];
              if (el) el.value = String(v);
            }
            """,
            payload,
        )

    def total_inspected(self) -> int:
        return int(self.text_of(self.KPI_FLOWS).split("/")[0].strip())

    def submit_flow(self) -> tuple[str, str]:
        prev = self.total_inspected()
        self.safe_click(self.FLOW_SUBMIT)
        self.wait.until(lambda _d: self.total_inspected() > prev)
        return self.text_of(self.VERDICT_LABEL), self.text_of(self.VERDICT_ACTION)

    def block_ip(self, ip: str) -> None:
        self.fill(self.MANUAL_IP_INPUT, ip)
        self.hide_keyboard_safe()
        self.safe_click(self.MANUAL_BLOCK_BTN)
        self.wait.until(lambda _d: ip in self.text_of(self.BLOCKLIST_BOX))

    def unblock_ip(self, ip: str) -> None:
        cards = self.driver.find_elements(By.CSS_SELECTOR, "#blocklist-container .block-card")
        target = next((c for c in cards if ip in c.text), None)
        assert target is not None, f"Block card for {ip} not found"
        btn = target.find_element(By.TAG_NAME, "button")
        self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", btn)
        btn.click()
        self.wait.until(lambda _d: ip not in self.text_of(self.BLOCKLIST_BOX))
