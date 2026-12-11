const BaseMobilePage = require("./BaseMobilePage");

class IdsIpsMobilePage extends BaseMobilePage {
  get heading() { return "header.topbar h1"; }
  get subtitle() { return ".subtitle"; }
  get streamStatus() { return "#stream-status"; }
  get kpiAccuracy() { return "#kpi-accuracy"; }
  get kpiPrf() { return "#kpi-prf"; }
  get kpiLatency() { return "#kpi-latency"; }
  get kpiFlows() { return "#kpi-flows"; }
  get btnBurst() { return "#btn-burst"; }
  get btnStream() { return "#btn-stream"; }
  get flowSubmit() { return "#flow-form button[type='submit']"; }
  get verdictLabel() { return "#verdict-label"; }
  get verdictAction() { return "#verdict-action"; }
  get modelVotesList() { return "#model-votes-list"; }
  get tlsFindingsList() { return "#tls-findings-list"; }
  get manualIpInput() { return "#manual-ip-input"; }
  get manualBlockBtn() { return "#manual-block-form button[type='submit']"; }
  get blocklistBox() { return "#blocklist-container"; }

  async openMobileApp(targetUrl) {
    for (const nativeBtn of [
      "id=com.android.chrome:id/terms_accept",
      "id=com.android.chrome:id/negative_button",
    ]) {
      const btn = await $(nativeBtn);
      if (await btn.isExisting()) {
        await btn.click();
      }
    }
    if (targetUrl) {
      await browser.url(targetUrl);
    }
    await this.switchToWebViewIfPresent();
    await this.waitVisible(this.heading);
  }

  async selectPreset(presetKey) {
    await this.clickElement(`[data-preset='${presetKey}']`);
  }

  async fillFlowFields(payload) {
    await browser.execute((data) => {
      const form = document.getElementById("flow-form");
      const defaults = {
        ja3_hash: "",
        sni_entropy: "0",
        upload_download_ratio: "0.35",
        iat_std_ms: "25",
        ack_flag_ratio: "0.85",
        cipher_strength_bits: "256",
      };
      const merged = Object.assign({}, defaults, data);
      for (const [k, v] of Object.entries(merged)) {
        const el = form.elements[k];
        if (el) el.value = String(v);
      }
    }, payload);
  }

  async submitFlow() {
    const before = await this.getTotalInspected();
    await this.clickElement(this.flowSubmit);
    await browser.waitUntil(
      async () => (await this.getTotalInspected()) > before,
      { timeout: 10000, timeoutMsg: "Expected inspected flow count to increment" }
    );
  }

  async getTotalInspected() {
    const raw = await this.getText(this.kpiFlows);
    return Number(raw.split("/")[0].trim());
  }
}

module.exports = new IdsIpsMobilePage();
