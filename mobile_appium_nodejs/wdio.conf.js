const path = require("path");
const fs = require("fs");
const { generateMobileExcelReport } = require("./reporting/excelReporter");

const recordedResults = [];

exports.config = {
  runner: "local",
  port: Number(process.env.APPIUM_PORT || 4723),
  specs: ["./tests/**/*.e2e.js"],
  maxInstances: 1,
  capabilities: [
    {
      platformName: "Android",
      "appium:automationName": "UiAutomator2",
      "appium:deviceName": process.env.ANDROID_DEVICE_NAME || "emulator-5554",
      "appium:platformVersion": process.env.ANDROID_PLATFORM_VERSION || "14",
      ...(process.env.ANDROID_APP_PATH
        ? { "appium:app": process.env.ANDROID_APP_PATH }
        : {
            "appium:appPackage": process.env.ANDROID_APP_PACKAGE || "com.android.chrome",
            "appium:appActivity":
              process.env.ANDROID_APP_ACTIVITY || "com.google.android.apps.chrome.Main",
          }),
      "appium:autoGrantPermissions": true,
      "appium:noReset": true,
      "appium:newCommandTimeout": 180,
    },
  ],
  logLevel: "info",
  bail: 0,
  waitforTimeout: 15000,
  connectionRetryTimeout: 120000,
  connectionRetryCount: 2,
  services: [
    [
      "appium",
      {
        args: {
          relaxedSecurity: true,
        },
      },
    ],
  ],
  framework: "mocha",
  reporters: ["spec"],
  mochaOpts: {
    ui: "bdd",
    timeout: 60000,
  },

  afterTest: async function (test, context, { error, duration, passed }) {
    const shotsDir = path.join(__dirname, "reports", "screenshots");
    fs.mkdirSync(shotsDir, { recursive: true });
    const safeName = test.title.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 60);
    if (!passed) {
      await browser.saveScreenshot(path.join(shotsDir, `${safeName}.png`));
    }
    recordedResults.push({
      suite: test.parent,
      title: test.title,
      status: passed ? "PASSED" : "FAILED",
      durationMs: duration,
      error: error ? error.message : "-",
    });
  },

  onComplete: async function () {
    const outPath = path.join(__dirname, "reports", "Mobile_Appium_300_Report.xlsx");
    await generateMobileExcelReport(recordedResults, outPath);
    console.log(`Generated Node.js Appium Excel report at: ${outPath}`);
  },
};
