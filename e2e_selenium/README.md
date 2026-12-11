# Live GitHub Pages Deployment & Selenium E2E Framework

## Folder Structure

```text
.github/workflows/
└── deploy-and-test.yml                 # Build -> Deploy to GitHub Pages -> Wait HTTP 200 -> Selenium E2E -> Reports
scripts/
└── build_pages.py                      # Renders dist/ static site with trained ML metrics & client-side inference fallback
e2e_selenium/
├── config.py                           # Reads BASE_URL from env (strictly rejects localhost/127.0.0.1)
├── driver_factory.py                   # Headless Chrome WebDriver setup
├── requirements.txt                    # selenium, pytest, requests
├── run_e2e.py                          # CLI runner: waits for HTTP 200, runs suite, generates all reports
├── pages/
│   ├── base_page.py                    # WebDriverWait & screenshot helpers
│   └── dashboard_page.py               # Page Object Model for AI Hybrid IDS/IPS dashboard
├── reporting/
│   └── report_generator.py             # Generates Excel, HTML, Summary Markdown & GitHub Step Summary
└── tests/
    ├── conftest.py                     # Pytest fixtures using BASE_URL
    └── test_live_pages_e2e.py          # 8 live E2E test cases against GitHub Pages
Test Results/                           # Generated automatically after execution
├── Excel/Automation_Test_Report.xlsx
├── HTML/execution-report.html
├── Screenshots/*.png
├── Logs/execution.log
└── Summary/summary.md
```

## Required GitHub Repository Settings

1. Go to **GitHub Repository -> Settings -> Pages**.
2. Under **Build and deployment -> Source**, select **GitHub Actions** (NOT "Deploy from a branch").
3. Ensure **Settings -> Actions -> General -> Workflow permissions** allows **Read and write permissions** (or uses the workflow-level `pages: write`, `id-token: write`, `contents: read` permissions already declared in `deploy-and-test.yml`).

## Required Secrets

- **No custom user secrets are required.** GitHub Actions automatically provides `GITHUB_TOKEN` and OIDC `id-token` for `actions/deploy-pages@v4`.

## Local Execution Guide (Against Live GitHub Pages URL)

> Do **not** point `BASE_URL` at `localhost` or `127.0.0.1`; `e2e_selenium/config.py` blocks local hosts by design.

```bash
# 1. Install E2E dependencies
pip install -r e2e_selenium/requirements.txt

# 2. Set your deployed GitHub Pages URL
# Windows PowerShell:
$env:BASE_URL="https://<github-username>.github.io/<repository-name>/"
# Linux / macOS:
export BASE_URL="https://<github-username>.github.io/<repository-name>/"

# 3. Run the full E2E suite + report generator
python e2e_selenium/run_e2e.py

# Or run directly with pytest
pytest e2e_selenium/tests -v
```

## CI/CD Execution Guide

1. Push to `main` or `master` (or trigger **Actions -> Deploy to GitHub Pages and Run Live Selenium E2E Tests -> Run workflow**).
2. `build` installs Python ML dependencies and generates the static `dist/` bundle via `scripts/build_pages.py`.
3. `deploy` publishes `dist/` to GitHub Pages via `actions/deploy-pages@v4`.
4. `e2e-tests` verifies `BASE_URL` returns `HTTP 200`, installs Chrome, runs headless Selenium E2E tests against the live URL, publishes `# Live GitHub Pages E2E Test Summary` to the workflow summary, and uploads all `Test Results/` files as the `live-pages-e2e-reports` artifact even on failure.
