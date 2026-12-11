# Android Appium E2E & GitHub Pages Report Hosting

## Folder Structure

```text
.github/workflows/
├── android-e2e.yml                  # Android Emulator + APK/Chrome + Appium E2E + Artifacts
└── deploy-reports.yml               # Publishes Test Results to GitHub Pages (latest + history)
appium_e2e/
├── config.py                        # Appium server, device, APK/package & target URL config
├── driver_factory.py                # UiAutomator2 Android WebDriver setup
├── requirements.txt                 # Appium-Python-Client, selenium, pytest, requests
├── run_appium_e2e.py                # Executes suite, captures logs/screenshots, generates reports
├── pages/
│   ├── base_mobile_page.py          # Mobile WebView/Native base page helpers
│   └── ids_ips_mobile_page.py       # Page Object Model for AI Hybrid IDS/IPS mobile UI
└── reporting/
    └── report_generator.py          # Excel, HTML, summary.md & GitHub Step Summary generator
scripts/
└── publish_pages_reports.py         # Builds reports/latest/ and reports/history/build-NNN/
```

## GitHub Pages Published Structure

```text
https://<github-username>.github.io/<repository-name>/
└── reports/
    ├── index.html                   # Archive browser linking latest + all builds
    ├── latest/
    │   ├── execution-report.html
    │   ├── summary.md
    │   ├── screenshots/
    │   └── logs/
    └── history/
        ├── build-001/
        ├── build-002/
        └── build-003/
```

## Setup Instructions

### 1. GitHub Repository Settings
1. Open **Settings → Pages → Build and deployment → Source** and select **GitHub Actions**.
2. Optional: If testing a compiled Android APK committed or built in CI, define repository variable `ANDROID_APP_PATH` (e.g., `mobile/app-debug.apk`) in **Settings → Secrets and variables → Actions → Variables**. If omitted, Appium launches Android Chrome/WebView against `TARGET_WEB_URL`.

### 2. Local Execution (Android Emulator + Appium)
```bash
# 1. Install Appium 2 and UiAutomator2 driver
npm install -g appium
appium driver install uiautomator2

# 2. Install Python E2E dependencies
pip install -r appium_e2e/requirements.txt

# 3. Start an Android Emulator (or connect device via adb) and start Appium
appium --relaxed-security --port 4723

# 4. Run Appium tests & generate Test Results/
export ANDROID_DEVICE_NAME="emulator-5554"
export ANDROID_PLATFORM_VERSION="14"
export TARGET_WEB_URL="https://<github-username>.github.io/<repository-name>/"
python appium_e2e/run_appium_e2e.py

# 5. Assemble local GitHub Pages preview structure
python scripts/publish_pages_reports.py --build-number 1
```
