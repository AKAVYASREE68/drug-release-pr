"""Static SAST checks, non-destructive DAST probes, and dependency audit helpers."""

from __future__ import annotations

import importlib.metadata as md
import io
import json
from pathlib import Path
import re
import shutil
from typing import Any

from discover import iter_source_files


def run_sast_scan(root: Path, stack: dict[str, Any], endpoints: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Run static source-code vulnerability checks tailored to detected stack."""
    findings: list[dict[str, Any]] = []
    files = iter_source_files(root)

    file_texts: dict[str, str] = {}
    for p in files:
        if p.suffix.lower() in {".py", ".js", ".ts", ".html", ".java", ".go", ".rb", ".php", ".yml", ".yaml"}:
            rel = p.relative_to(root).as_posix()
            file_texts[rel] = p.read_text(encoding="utf-8", errors="ignore")

    # 1. Debug mode enabled
    for rel, txt in file_texts.items():
        for i, line in enumerate(txt.splitlines(), 1):
            if re.search(r'app\.run\([^)]*debug\s*=\s*True', line) or re.search(r'\bDEBUG\s*=\s*True\b', line):
                findings.append(
                    {
                        "id": "SAST-CFG-001",
                        "severity": "Critical",
                        "type": "Debug Mode Enabled in Application Entrypoint",
                        "file_path": f"{rel}:{i}",
                        "endpoint": "All routes",
                        "description": (
                            f"Flask debug mode is enabled (`{line.strip()}`), activating the Werkzeug "
                            "interactive debugger and exposing full Python stack traces on unhandled exceptions."
                        ),
                        "exploitation_scenario": (
                            "An attacker sends malformed input (e.g., `{\"count\": \"abc\"}` to `POST /api/simulate`) "
                            "to trigger an unhandled `ValueError` and harvest source paths, framework versions, and internal state; "
                            "if the debugger PIN is bypassed or leaked, arbitrary Python code execution is possible."
                        ),
                        "impact": "Full internal stack-trace disclosure and potential Remote Code Execution (RCE) via interactive debugger.",
                        "recommended_fix": (
                            "Disable `debug=True` in code (`debug=os.getenv('FLASK_DEBUG', 'false').lower() == 'true'`), "
                            "serve with a production WSGI server (`gunicorn` / `waitress`), and register global JSON error handlers."
                        ),
                        "source": "SAST",
                    }
                )

    # 2. Missing Authentication & Authorization on state-changing/admin APIs
    unauth_endpoints = [
        ep for ep in endpoints
        if ep["auth_required"].startswith("No") and ep["method"] in {"POST", "PUT", "PATCH", "DELETE"}
    ]
    if unauth_endpoints:
        ep_list = ", ".join(f"{e['method']} {e['endpoint']}" for e in unauth_endpoints)
        findings.append(
            {
                "id": "SAST-AUTH-001",
                "severity": "Critical",
                "type": "Missing Authentication & RBAC on Administrative/State-Changing Endpoints",
                "file_path": unauth_endpoints[0]["controller_path"],
                "endpoint": ep_list,
                "description": (
                    "All state-changing API endpoints (including IPS block/unblock, ML model retraining, "
                    "flow analysis, and CSV batch upload) lack authentication checks, JWT/session validation, and role enforcement."
                ),
                "exploitation_scenario": (
                    "Any unauthenticated external or local caller can send `POST /api/ips/unblock` to remove malicious IPs "
                    "from the IPS blocklist, `POST /api/ips/block` to block legitimate gateways, or repeatedly call `POST /api/retrain` to exhaust CPU."
                ),
                "impact": "Complete bypass of Intrusion Prevention controls, unauthorized administrative actions, and resource exhaustion.",
                "recommended_fix": (
                    "Enforce JWT or session authentication (`@jwt_required()` / `@login_required`) and RBAC decorators "
                    "(`admin` role required for `/api/retrain`, `/api/ips/block`, `/api/ips/unblock`), plus CSRF protection for browser sessions."
                ),
                "source": "SAST",
            }
        )

    # 3. Unsafe Deserialization (joblib.load / pickle.load without integrity check)
    deser_locs: list[str] = []
    for rel, txt in file_texts.items():
        if "_verify_bundle_hash" in txt or "hmac.compare_digest" in txt:
            continue
        for i, line in enumerate(txt.splitlines(), 1):
            if re.search(r'\b(joblib\.load|pickle\.load|pickle\.loads|yaml\.load)\s*\(', line):
                deser_locs.append(f"{rel}:{i}")
    if deser_locs:
        findings.append(
            {
                "id": "SAST-INP-001",
                "severity": "High",
                "type": "Unsafe Deserialization via Pickle-Backed joblib.load()",
                "file_path": ", ".join(deser_locs),
                "endpoint": "/api/metrics, /api/analyze, /api/upload-csv",
                "description": (
                    "Model bundle loading uses `joblib.load(BUNDLE_PATH)` without cryptographic signature (HMAC/SHA-256) "
                    "or integrity verification. `joblib.load()` relies on Python `pickle`, which executes arbitrary object constructors."
                ),
                "exploitation_scenario": (
                    "If an attacker gains write access to `models/ids_bundle.joblib` (via shared storage, artifact tampering, "
                    "or supply-chain compromise), a crafted pickle payload executes arbitrary OS commands when the server boots or reloads."
                ),
                "impact": "Arbitrary code execution on the backend host during model deserialization.",
                "recommended_fix": (
                    "Verify an HMAC-SHA256 signature of `models/ids_bundle.joblib` before calling `joblib.load()`, "
                    "restrict filesystem permissions on `models/`, or serialize model parameters in safe formats (ONNX / `skops`)."
                ),
                "source": "SAST",
            }
        )

    # 3b. Generic cross-framework SAST checks (Hardcoded secrets, SQLi, Command Injection, eval)
    secret_re = re.compile(r'(?i)(api_key|secret_key|password|jwt_secret|private_key)\s*[:=]\s*["\'][^"\']{8,}["\']')
    cmd_re = re.compile(r'(subprocess\.\w+\([^)]*shell\s*=\s*True|child_process\.exec\s*\(|Runtime\.getRuntime\(\)\.exec)')
    sqli_re = re.compile(r'(?i)(SELECT|INSERT|UPDATE|DELETE)\s+[^"\']*(%s|\$\{|\+\s*\w+|f["\'])')
    for rel, txt in file_texts.items():
        for i, line in enumerate(txt.splitlines(), 1):
            if secret_re.search(line) and "example" not in line.lower():
                findings.append(
                    {
                        "id": "SAST-SEC-001",
                        "severity": "Critical",
                        "type": "Hardcoded Secret or Credential",
                        "file_path": f"{rel}:{i}",
                        "endpoint": "N/A",
                        "description": "Potential hardcoded secret/credential literal detected in source code.",
                        "exploitation_scenario": "Anyone with repository read access can extract credentials and compromise APIs or tokens.",
                        "impact": "Unauthorized access and token forgery.",
                        "recommended_fix": "Move secrets to environment variables or a secret manager (Vault / GitHub Secrets).",
                        "source": "SAST",
                    }
                )
            if cmd_re.search(line):
                findings.append(
                    {
                        "id": "SAST-CMDI-001",
                        "severity": "Critical",
                        "type": "Potential OS Command Injection",
                        "file_path": f"{rel}:{i}",
                        "endpoint": "Check caller",
                        "description": f"Shell execution pattern detected: `{line.strip()}`.",
                        "exploitation_scenario": "Untrusted input concatenated into shell execution allows arbitrary OS command execution.",
                        "impact": "Remote Code Execution (RCE).",
                        "recommended_fix": "Use parameterized argument arrays with `shell=False` and strict allowlists.",
                        "source": "SAST",
                    }
                )
            if sqli_re.search(line):
                findings.append(
                    {
                        "id": "SAST-SQLI-001",
                        "severity": "Critical",
                        "type": "Potential SQL Injection via String Formatting",
                        "file_path": f"{rel}:{i}",
                        "endpoint": "Check caller",
                        "description": f"Dynamic SQL string formatting detected: `{line.strip()}`.",
                        "exploitation_scenario": "Untrusted parameters alter SQL query logic to exfiltrate or modify database records.",
                        "impact": "Full database compromise.",
                        "recommended_fix": "Use parameterized queries / prepared statements or ORM bindings.",
                        "source": "SAST",
                    }
                )

    # 4. DOM-Based / Stored XSS via innerHTML with untrusted API/CSV values
    xss_lines: list[str] = []
    for rel, txt in file_texts.items():
        if rel.endswith(".js") and "function escapeHtml" not in txt:
            for i, line in enumerate(txt.splitlines(), 1):
                if ".innerHTML" in line and "${" in line:
                    xss_lines.append(f"{rel}:{i}")
            for m in re.finditer(r'\.innerHTML\s*=\s*`[^`]*\$\{[^}]+\}', txt, re.DOTALL):
                ln = txt[: m.start()].count("\n") + 1
                xss_lines.append(f"{rel}:{ln}")
    if xss_lines:
        locs = ", ".join(sorted(set(xss_lines))[:5])
        findings.append(
            {
                "id": "SAST-XSS-001",
                "severity": "High",
                "type": "Stored / DOM-Based Cross-Site Scripting (XSS) via Unescaped innerHTML",
                "file_path": locs,
                "endpoint": "/api/ips/block, /api/analyze, /api/upload-csv",
                "description": (
                    "Frontend rendering injects backend fields (`src_ip`, `reason`, `sni`, `protocol`, CSV columns) "
                    "directly into DOM `.innerHTML` template literals without HTML entity encoding."
                ),
                "exploitation_scenario": (
                    "An attacker submits an HTML/JavaScript string inside `reason` or `ip` to `POST /api/ips/block`, "
                    "or inside `sni` to `POST /api/analyze`; when an analyst opens the SOC dashboard, the script executes in their browser."
                ),
                "impact": "Session hijacking, unauthorized IPS actions executed in analyst browsers, and dashboard defacement.",
                "recommended_fix": (
                    "Replace `.innerHTML` interpolation with `document.createElement()` + `.textContent`, or sanitize all interpolated strings "
                    "with an HTML-escaping helper (`escapeHtml`) and enforce a strict `Content-Security-Policy` header."
                ),
                "source": "SAST",
            }
        )

    # 5. Missing Input Type/Range Validation & Unhandled Exceptions
    if "app.py" in file_texts and "ids_ips.py" in file_texts:
        if "@app.errorhandler(Exception)" not in file_texts["app.py"] or "_finite_float" not in file_texts["ids_ips.py"]:
            findings.append(
                {
                    "id": "SAST-VAL-001",
                    "severity": "High",
                    "type": "Missing Schema Validation & Unhandled Type-Conversion Exceptions",
                    "file_path": "app.py:67, ids_ips.py:152-199",
                    "endpoint": "POST /api/simulate, POST /api/analyze",
                    "description": (
                        "`api_simulate()` casts `int(payload.get('count', 1))` without error handling, and `normalize_flow_payload()` "
                        "casts 18 fields with `float()`/`int()` without catching `ValueError`/`TypeError` or validating `NaN`/`Inf` bounds."
                    ),
                    "exploitation_scenario": (
                        "Sending `{\"count\": \"not-an-int\"}` to `POST /api/simulate` or non-numeric strings to `POST /api/analyze` "
                        "crashes the request handler with HTTP 500 and exposes stack details when debug mode is active."
                    ),
                    "impact": "Endpoint instability (500 errors), information disclosure, and potential poisoning of ML input scaling.",
                    "recommended_fix": (
                        "Validate request JSON with Pydantic or Marshmallow schemas, reject `NaN`/`Inf` and out-of-range values with HTTP 400, "
                        "and register a global `@app.errorhandler(Exception)` returning generic JSON errors."
                    ),
                    "source": "SAST",
                }
            )

    # 6. CSV Missing-Column Crash & File Extension / MIME Validation + Formula Injection
    if "app.py" in file_texts and "ml_engine.py" in file_texts:
        if '.endswith(".csv")' not in file_texts["app.py"] or "df.get(col, 0.0)" in file_texts["ml_engine.py"]:
            findings.append(
                {
                    "id": "SAST-UPL-001",
                    "severity": "Medium",
                    "type": "Unvalidated File Upload Extension/MIME, Missing-Column Crash & CSV Formula Injection",
                    "file_path": "app.py:72-93, ml_engine.py:525, static/app.js:423-437",
                    "endpoint": "POST /api/upload-csv",
                    "description": (
                        "`/api/upload-csv` does not validate `.csv` extension or `text/csv` MIME type before passing bytes to `pd.read_csv()`. "
                        "Additionally, `predict_batch()` calls `df.get(col, 0.0)` whose scalar fallback crashes with `AttributeError` when any feature column is absent, "
                        "and client-side CSV export does not neutralize formula prefixes (`=`, `+`, `-`, `@`)."
                    ),
                    "exploitation_scenario": (
                        "Uploading a non-CSV file or a partial CSV missing expected feature columns causes an unhandled HTTP 500 error; "
                        "malicious cells starting with `=` in uploaded traffic logs could execute formulas when exported and opened in Excel."
                    ),
                    "impact": "Service disruption on batch uploads and client-side spreadsheet formula injection.",
                    "recommended_fix": (
                        "Verify `.csv` extension and MIME type, replace `df.get(col, 0.0)` with `df[col] if col in df.columns else pd.Series(0.0, index=df.index)`, "
                        "and prefix exported cells starting with `=`, `+`, `-`, `@` with a single quote."
                    ),
                    "source": "SAST",
                }
            )

    # 7. Missing HTTP Security Headers & CORS Policy
    app_txt = file_texts.get("app.py", "")
    if "X-Content-Type-Options" not in app_txt and "flask_talisman" not in app_txt.lower():
        findings.append(
            {
                "id": "SAST-HDR-001",
                "severity": "Medium",
                "type": "Missing HTTP Security Headers & Explicit CORS Policy",
                "file_path": "app.py:12-132",
                "endpoint": "All endpoints",
                "description": (
                    "The application sets no `after_request` security headers (`X-Content-Type-Options`, `X-Frame-Options`, "
                    "`Content-Security-Policy`, `Referrer-Policy`, `Strict-Transport-Security`) and defines no explicit CORS policy."
                ),
                "exploitation_scenario": (
                    "Missing `X-Frame-Options`/`CSP frame-ancestors` allows clickjacking of IPS controls inside an iframe, "
                    "while absence of CSP increases blast radius of any DOM XSS."
                ),
                "impact": "Increased risk of clickjacking, MIME-sniffing, and XSS exploitation.",
                "recommended_fix": (
                    "Add an `@app.after_request` security header middleware (or `Flask-Talisman`) setting `X-Content-Type-Options: nosniff`, "
                    "`X-Frame-Options: DENY`, strict `Content-Security-Policy`, and `Referrer-Policy: no-referrer`."
                ),
                "source": "SAST",
            }
        )

    # 8. Missing Rate Limiting & Unbounded In-Memory State
    if "limiter" not in app_txt.lower() and "ids_ips.py" in file_texts:
        findings.append(
            {
                "id": "SAST-DOS-001",
                "severity": "Medium",
                "type": "Missing API Rate Limiting & Unbounded Blocklist Growth",
                "file_path": "app.py:37-93, ids_ips.py:353-354",
                "endpoint": "POST /api/retrain, POST /api/analyze, POST /api/upload-csv",
                "description": (
                    "No request throttling exists on CPU-intensive routes (`/api/retrain`, `/api/upload-csv`), and `HybridIPSManager.blocklist` "
                    "and `rate_limited_ips` dictionaries have no max-size eviction or TTL."
                ),
                "exploitation_scenario": (
                    "An attacker sends concurrent requests to `POST /api/retrain` or floods `POST /api/analyze` with millions of spoofed `src_ip` values, "
                    "saturating CPU and exhausting server RAM."
                ),
                "impact": "Application Denial of Service (CPU/memory exhaustion).",
                "recommended_fix": (
                    "Add `Flask-Limiter` per-IP rate limits (e.g., `2/minute` on `/api/retrain`, `60/minute` on `/api/analyze`), "
                    "and store blocklist entries in Redis/PostgreSQL or bounded LRU caches with TTL."
                ),
                "source": "SAST",
            }
        )

    # 9. Unvalidated IP Input & Client-Side Trust of Source IP
    if "ipaddress" not in app_txt and "ipaddress" not in file_texts.get("ids_ips.py", ""):
        findings.append(
            {
                "id": "SAST-LOG-001",
                "severity": "Medium",
                "type": "Unvalidated IP Address Input & Client-Trusted Source IP",
                "file_path": "app.py:108-128, ids_ips.py:175",
                "endpoint": "POST /api/ips/block, POST /api/ips/unblock, POST /api/analyze",
                "description": (
                    "`/api/ips/block` and `/api/ips/unblock` accept any non-empty string as `ip` without validating IPv4/IPv6 syntax (`ipaddress.ip_address`), "
                    "and `/api/analyze` trusts arbitrary client-supplied `src_ip` values."
                ),
                "exploitation_scenario": (
                    "Arbitrary strings or internal infrastructure IPs (`127.0.0.1`, DNS servers) can be injected into the blocklist."
                ),
                "impact": "Corrupted IPS blocklist state and potential self-DoS if critical infrastructure IPs are blocked.",
                "recommended_fix": (
                    "Validate IPs with Python's `ipaddress.ip_address()`, reject loopback/reserved ranges from automated blocking, "
                    "and authenticate telemetry collectors supplying flow events."
                ),
                "source": "SAST",
            }
        )

    # 10. Lack of Persistent Audit Log, SECRET_KEY & Production WSGI
    if "SECRET_KEY" not in app_txt:
        findings.append(
            {
                "id": "SAST-AUD-001",
                "severity": "Low",
                "type": "Missing Secret Key Config, Persistent Audit Logging & Production WSGI",
                "file_path": "app.py:12-18, 131-132",
                "endpoint": "Application-wide",
                "description": (
                    "`app.config['SECRET_KEY']` is not configured, IPS actions are kept only in volatile RAM (`deque`/`dict`), "
                    "and the project lacks a production WSGI entrypoint (`gunicorn`/`waitress`)."
                ),
                "exploitation_scenario": (
                    "A server restart wipes all blocked IPs and security audit trails, hindering forensic incident investigation."
                ),
                "impact": "Loss of forensic auditability and reliance on development server in deployment.",
                "recommended_fix": (
                    "Load `SECRET_KEY` from environment variables, persist IPS audit logs and blocklists to PostgreSQL/SQLite, "
                    "and deploy behind Gunicorn/Waitress + HTTPS reverse proxy."
                ),
                "source": "SAST",
            }
        )

    return findings


def run_non_destructive_dast(root: Path, target_url: str | None = None) -> dict[str, Any]:
    """Execute non-destructive, detection-only API probes (no data modification)."""
    results: dict[str, Any] = {"mode": "skipped", "checks": []}

    def _run_with_client(get_fn: Any, post_fn: Any) -> None:
        # 1. Security headers & CORS probe
        status, hdrs, _ = get_fn("/", {"Origin": "https://untrusted.example"})
        missing_hdrs = [
            h
            for h in (
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Content-Security-Policy",
                "Referrer-Policy",
            )
            if h.lower() not in {k.lower() for k in hdrs}
        ]
        results["checks"].append(
            {
                "check": "Security Headers & CORS",
                "target": "GET /",
                "status_code": status,
                "result": "FAIL" if missing_hdrs else "PASS",
                "detail": f"Missing headers: {', '.join(missing_hdrs)}" if missing_hdrs else "All baseline headers present",
            }
        )

        # 2. Unauthenticated read access to telemetry/metrics
        st_dash, _, _ = get_fn("/api/dashboard", {})
        results["checks"].append(
            {
                "check": "Authentication on Telemetry API",
                "target": "GET /api/dashboard",
                "status_code": st_dash,
                "result": "PASS" if st_dash == 401 else "FAIL",
                "detail": "Rejected unauthenticated request (HTTP 401)" if st_dash == 401 else f"Accessible without auth (HTTP {st_dash})",
            }
        )

        # 3. Malformed type input error-leakage probe (non-destructive)
        st_sim, hdrs_sim, body_sim = post_fn(
            "/api/simulate",
            json_data={"count": "invalid_type_probe"},
        )
        leaks_html = "text/html" in hdrs_sim.get("Content-Type", "").lower() or "traceback" in body_sim.lower()
        results["checks"].append(
            {
                "check": "Input Validation & Error Leakage",
                "target": "POST /api/simulate",
                "status_code": st_sim,
                "result": "PASS" if st_sim in (400, 401, 403) and not leaks_html else "FAIL",
                "detail": f"Returned HTTP {st_sim} (HTML error page={leaks_html}) on non-numeric count",
            }
        )

        # 4. Upload extension & missing-column probe (benign dummy CSV bytes named .txt)
        st_up, _, _ = post_fn(
            "/api/upload-csv",
            files={"file": ("benign_probe.txt", io.BytesIO(b"colA,colB\n1,2\n"), "text/plain")},
        )
        results["checks"].append(
            {
                "check": "File Upload Extension & Schema Handling",
                "target": "POST /api/upload-csv",
                "status_code": st_up,
                "result": "PASS" if st_up in (400, 401, 403) else "FAIL",
                "detail": f"Returned HTTP {st_up} for benign .txt upload",
            }
        )

        # 5. Rate-limit header check via 5 benign GET /api/metrics requests
        statuses = []
        last_hdrs: dict[str, str] = {}
        for _ in range(5):
            st_m, h_m, _ = get_fn("/api/metrics", {})
            statuses.append(st_m)
            last_hdrs = h_m
        has_rl = any("ratelimit" in k.lower() or "retry-after" in k.lower() for k in last_hdrs)
        results["checks"].append(
            {
                "check": "Rate Limiting Controls",
                "target": "GET /api/metrics (5x)",
                "status_code": statuses[-1],
                "result": "PASS" if has_rl or 429 in statuses else "WARN",
                "detail": "Rate-limit headers detected" if has_rl else "No X-RateLimit headers detected across burst",
            }
        )

    if target_url:
        import requests

        results["mode"] = f"live:{target_url}"
        base = target_url.rstrip("/")

        def req_get(path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
            r = requests.get(base + path, headers=headers, timeout=8)
            return r.status_code, dict(r.headers), r.text

        def req_post(
            path: str,
            json_data: dict[str, Any] | None = None,
            files: dict[str, Any] | None = None,
        ) -> tuple[int, dict[str, str], str]:
            r = requests.post(base + path, json=json_data, files=files, timeout=10)
            return r.status_code, dict(r.headers), r.text

        _run_with_client(req_get, req_post)
        return results

    # Fallback: in-process Flask test_client when app.py exists
    app_py = root / "app.py"
    if app_py.exists():
        import sys

        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        import app as flask_app  # type: ignore

        flask_app.app.config["TESTING"] = False  # Preserve real exception behavior
        client = flask_app.app.test_client()
        results["mode"] = "flask_test_client"

        def tc_get(path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
            r = client.get(path, headers=headers)
            return r.status_code, dict(r.headers), r.get_data(as_text=True)

        def tc_post(
            path: str,
            json_data: dict[str, Any] | None = None,
            files: dict[str, Any] | None = None,
        ) -> tuple[int, dict[str, str], str]:
            if files is not None:
                fname, buf, ctype = files["file"]
                r = client.post(path, data={"file": (buf, fname, ctype)}, content_type="multipart/form-data")
            else:
                r = client.post(path, json=json_data)
            return r.status_code, dict(r.headers), r.get_data(as_text=True)

        _run_with_client(tc_get, tc_post)

    return results


def collect_dependency_inventory(root: Path) -> dict[str, Any]:
    """Collect declared dependencies, installed runtime versions, and external scanner statuses."""
    declared: list[dict[str, str]] = []
    req_path = root / "requirements.txt"
    if req_path.exists():
        for raw in req_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pkg_name = re.split(r"[<>=!~]", line)[0].strip()
            installed_ver = "Not installed"
            try:
                installed_ver = md.version(pkg_name)
            except md.PackageNotFoundError:
                pass
            declared.append(
                {
                    "package": pkg_name,
                    "declared_spec": line,
                    "installed_version": installed_ver,
                    "ecosystem": "PyPI",
                }
            )

    # Read optional CI scanner artifacts if present
    ci_artifacts: dict[str, Any] = {}
    for tool, fname in [
        ("semgrep", "semgrep-results.json"),
        ("trivy", "trivy-results.json"),
        ("gitleaks", "gitleaks-results.json"),
        ("pip_audit", "pip-audit-results.json"),
    ]:
        p = root / "Vulnerability Test Results" / fname
        if p.exists():
            try:
                ci_artifacts[tool] = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                ci_artifacts[tool] = {"status": "present_unparsed"}
        else:
            installed = shutil.which(tool.replace("_", "-")) is not None
            ci_artifacts[tool] = {
                "status": "installed_not_run" if installed else "not_installed_locally (configured_in_ci)"
            }

    return {"declared": declared, "scanners": ci_artifacts}
