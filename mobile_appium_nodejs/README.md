# Node.js Appium Mobile E2E Suite (300 Test Cases)

Separate Node.js WebdriverIO + Appium mobile test suite for end-to-end testing of the AI Hybrid IDS/IPS mobile experience, generating an `ExcelJS` multi-sheet report.

## Structure

```text
mobile_appium_nodejs/
├── package.json                    # WebdriverIO + Appium + Mocha + Chai + ExcelJS
├── wdio.conf.js                    # Android UiAutomator2 capabilities & Excel hook
├── pages/
│   ├── BaseMobilePage.js           # WebView context switch, swipe, waits
│   └── IdsIpsMobilePage.js         # Page Object Model for AI Hybrid IDS/IPS
├── reporting/
│   └── excelReporter.js            # Generates Mobile_Appium_300_Report.xlsx
└── tests/
    └── ids_ips_mobile.e2e.js       # 300 mobile E2E test cases across 6 modules
```

## Setup & Run (Requires Node.js >= 18 + Android Emulator/Device)

```bash
cd mobile_appium_nodejs
npm install
npm run appium:install-driver

# Optional: set custom APK or live deployed URL
export ANDROID_DEVICE_NAME="emulator-5554"
export ANDROID_PLATFORM_VERSION="14"
export TARGET_WEB_URL="https://akavyasree68.github.io/drug-release-pr/"

npm run test:mobile
```

Generated Excel report: `mobile_appium_nodejs/reports/Mobile_Appium_300_Report.xlsx`
