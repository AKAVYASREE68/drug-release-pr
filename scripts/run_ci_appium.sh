#!/usr/bin/env bash
set -euo pipefail

adb wait-for-device

if [ -n "${ANDROID_APP_PATH:-}" ] && [ -f "${ANDROID_APP_PATH:-}" ]; then
  echo "Installing APK: ${ANDROID_APP_PATH}"
  adb install -r "${ANDROID_APP_PATH}"
else
  echo "No custom APK configured; testing mobile Chrome against live/static web app."
fi

OWNER=$(echo "${GITHUB_REPOSITORY_OWNER:-akavyasree68}" | tr '[:upper:]' '[:lower:]')
REPO="${GITHUB_REPOSITORY##*/}"
REPO="${REPO:-drug-release-pr}"
PAGES_URL="https://${OWNER}.github.io/${REPO}/"

STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$PAGES_URL" || echo "000")
if [ "$STATUS" = "200" ]; then
  export TARGET_WEB_URL="$PAGES_URL"
  echo "Using live GitHub Pages URL: $TARGET_WEB_URL"
else
  echo "GitHub Pages not live yet (HTTP $STATUS); serving dist/ for emulator at http://10.0.2.2:8080/"
  nohup python -m http.server 8080 --directory dist > static_srv.log 2>&1 &
  for i in $(seq 1 10); do
    if curl -s http://127.0.0.1:8080/ | grep -q "AI-Based Hybrid IDS/IPS"; then
      echo "Local dist server ready on port 8080."
      break
    fi
    sleep 1
  done
  export TARGET_WEB_URL="http://10.0.2.2:8080/"
fi

nohup appium --relaxed-security --allow-insecure chromedriver_autodownload --port 4723 > appium_server.log 2>&1 &
READY=0
for i in $(seq 1 25); do
  if curl -s http://127.0.0.1:4723/status | grep -q "ready"; then
    echo "Appium server is ready."
    READY=1
    break
  fi
  sleep 2
done

if [ "$READY" -ne 1 ]; then
  echo "Appium server failed to start; log:"
  cat appium_server.log || true
  exit 1
fi

export ANDROID_DEVICE_NAME="${ANDROID_DEVICE_NAME:-emulator-5554}"
export ANDROID_PLATFORM_VERSION="${ANDROID_PLATFORM_VERSION:-13}"
python appium_e2e/run_appium_e2e.py
