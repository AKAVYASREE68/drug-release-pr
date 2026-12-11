# Android Appium 360-Case E2E QA Suite (Separate Folder)

Comprehensive **360-unique-test-case** Android Appium framework and 5-sheet Excel analyzer covering the complete AI Hybrid IDS/IPS Android mobile experience across:
- **Mobile Unit Testing** (70 unique cases)
- **Mobile Validation Testing** (70 unique cases)
- **Mobile Functional E2E Testing** (130 unique cases on Android via Appium UiAutomator2)
- **Mobile UI/UX & Touch Gesture Testing** (50 unique cases on Android via Appium)
- **Android Deployable Status Testing** (40 unique cases)

## Folder Structure

```text
android_appium_suite/
├── config.py                                  # Android device, APK/Chrome, Appium URL & paths
├── driver_factory.py                          # Appium UiAutomator2Options WebDriver factory
├── requirements.txt                           # Appium-Python-Client, selenium, pandas, requests
├── run_360_android_appium_suite.py            # 360-case runner + 5-sheet Excel analyzer
├── README.md
├── pages/
│   ├── base_mobile_page.py                    # WebView context switch, swipe gestures, waits
│   └── ids_ips_mobile_page.py                 # Android Page Object Model for AI Hybrid IDS/IPS
└── Test Results/
    ├── Android_Appium_360_Analysis_Report.xlsx
    ├── android_appium_360_summary.md
    ├── android_appium_360_results.json
    └── android_appium_360.log
```

## Running on a Real Android Emulator / Device

```bash
# 1. Install Appium 2 + UiAutomator2 driver & Python requirements
npm install -g appium
appium driver install uiautomator2
pip install -r android_appium_suite/requirements.txt

# 2. Start Android Emulator (adb devices) and Appium server
appium --relaxed-security --port 4723

# 3. Execute all 360 mobile cases on Android
export ANDROID_DEVICE_NAME="emulator-5554"
export ANDROID_PLATFORM_VERSION="14"
export TARGET_WEB_URL="https://akavyasree68.github.io/drug-release-pr/"
python android_appium_suite/run_360_android_appium_suite.py
```

## Local Offline Verification (Without Emulator)

```bash
python android_appium_suite/run_360_android_appium_suite.py --verify-local
```
