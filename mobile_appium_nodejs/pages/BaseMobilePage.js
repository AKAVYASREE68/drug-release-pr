class BaseMobilePage {
  async switchToWebViewIfPresent() {
    const contexts = await driver.getContexts();
    const webview = contexts.find(
      (ctx) => ctx.toUpperCase().includes("WEBVIEW") || ctx.toUpperCase().includes("CHROMIUM")
    );
    if (webview) {
      await driver.switchContext(webview);
      return true;
    }
    return false;
  }

  async waitVisible(selector) {
    const el = await $(selector);
    await el.waitForDisplayed({ timeout: 15000 });
    return el;
  }

  async clickElement(selector) {
    const el = await this.waitVisible(selector);
    await el.scrollIntoView();
    await el.click();
  }

  async setInputValue(selector, value) {
    const el = await this.waitVisible(selector);
    await el.setValue(String(value));
  }

  async getText(selector) {
    const el = await this.waitVisible(selector);
    return (await el.getText()).trim();
  }

  async swipeDownMobile() {
    const { width, height } = await driver.getWindowRect();
    await driver.performActions([
      {
        type: "pointer",
        id: "finger1",
        parameters: { pointerType: "touch" },
        actions: [
          { type: "pointerMove", duration: 0, x: Math.floor(width / 2), y: Math.floor(height * 0.78) },
          { type: "pointerDown", button: 0 },
          { type: "pause", duration: 100 },
          { type: "pointerMove", duration: 400, x: Math.floor(width / 2), y: Math.floor(height * 0.25) },
          { type: "pointerUp", button: 0 },
        ],
      },
    ]);
  }
}

module.exports = BaseMobilePage;
