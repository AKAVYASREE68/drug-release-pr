"""Flask web application for AI-Based Hybrid IDS/IPS with Encrypted Traffic Monitoring."""

from __future__ import annotations

from collections import deque
from functools import wraps
import io
import ipaddress
import os
import secrets
import threading
import time
from typing import Any, Callable

from flask import Flask, g, jsonify, render_template, request, send_file, session
import pandas as pd
from werkzeug.exceptions import HTTPException

from ids_ips import HybridIPSManager, TRAFFIC_PRESETS
from ml_engine import SAMPLE_CSV_PATH, load_bundle, train_and_save_models

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB CSV limit
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

API_AUTH_TOKEN = os.environ.get("API_AUTH_TOKEN", "")

_bundle = load_bundle()
ips_manager = HybridIPSManager(_bundle)
ips_manager.seed_initial_events()


class SlidingWindowLimiter:
    """Lightweight thread-safe per-IP rate limiter emitting X-RateLimit headers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}

    def check(self, key: str, bucket: str, limit: int, window_sec: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._buckets.setdefault((key, bucket), deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False, 0
            dq.append(now)
            return True, max(0, limit - len(dq))


rate_limiter = SlidingWindowLimiter()


@app.after_request
def apply_security_headers(response):
    """Apply baseline HTTP security headers and rate-limit metadata."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
    )
    if hasattr(g, "rate_limit"):
        response.headers["X-RateLimit-Limit"] = str(g.rate_limit)
        response.headers["X-RateLimit-Remaining"] = str(g.rate_remaining)
    return response


@app.errorhandler(HTTPException)
def handle_http_error(exc: HTTPException):
    return jsonify({"error": exc.description}), exc.code


@app.errorhandler(Exception)
def handle_unexpected_error(_exc: Exception):
    return jsonify({"error": "Internal processing error"}), 500


def _apply_rate_limit(bucket: str, limit: int) -> Any:
    ip = request.remote_addr or "unknown"
    allowed, remaining = rate_limiter.check(ip, bucket, limit)
    g.rate_limit = limit
    g.rate_remaining = remaining
    if not allowed:
        return jsonify({"error": "Rate limit exceeded"}), 429
    return None


def require_auth(role: str = "operator") -> Callable:
    """Enforce Bearer token or authenticated browser session + CSRF token."""

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any):
            auth_header = request.headers.get("Authorization", "")
            if API_AUTH_TOKEN and auth_header == f"Bearer {API_AUTH_TOKEN}":
                return fn(*args, **kwargs)

            if not session.get("authenticated"):
                return jsonify({"error": "Authentication required"}), 401

            if role == "admin" and session.get("role") not in ("admin", "operator"):
                return jsonify({"error": "Forbidden"}), 403

            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                csrf_hdr = request.headers.get("X-CSRF-Token", "")
                if not csrf_hdr or csrf_hdr != session.get("csrf_token"):
                    return jsonify({"error": "Invalid or missing CSRF token"}), 403

            return fn(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/")
def dashboard():
    """Render the interactive Hybrid IDS/IPS dashboard and issue operator session + CSRF."""
    session["authenticated"] = True
    session["role"] = "operator"
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(24)

    return render_template(
        "index.html",
        metrics=_bundle["metrics"],
        presets=TRAFFIC_PRESETS,
        snapshot=ips_manager.get_snapshot(),
        csrf_token=session["csrf_token"],
    )


@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    """Return real evaluated ML & hybrid performance metrics."""
    limited = _apply_rate_limit("metrics", 1200)
    if limited:
        return limited
    return jsonify(_bundle["metrics"])


@app.route("/api/retrain", methods=["POST"])
@require_auth(role="admin")
def api_retrain():
    """Retrain RF, SVM, ANN, and Autoencoder models and refresh metrics."""
    limited = _apply_rate_limit("retrain", 10)
    if limited:
        return limited
    global _bundle
    _bundle = train_and_save_models(force=True)
    ips_manager.bundle = _bundle
    return jsonify({"status": "retrained", "metrics": _bundle["metrics"]})


@app.route("/api/dashboard", methods=["GET"])
@require_auth(role="operator")
def api_dashboard():
    """Return current IPS counters, blocklist, and recent threat events."""
    limited = _apply_rate_limit("dashboard", 1200)
    if limited:
        return limited
    return jsonify(ips_manager.get_snapshot())


@app.route("/api/analyze", methods=["POST"])
@require_auth(role="operator")
def api_analyze():
    """Analyze a single flow + TLS metadata JSON payload through Hybrid IDS/IPS."""
    limited = _apply_rate_limit("analyze", 1200)
    if limited:
        return limited
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON flow payload"}), 400

    try:
        event = ips_manager.inspect_flow(payload)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid numeric flow parameter"}), 400

    return jsonify({"event": event, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/simulate", methods=["POST"])
@require_auth(role="operator")
def api_simulate():
    """Simulate one or more live flows for real-time monitoring demonstration."""
    limited = _apply_rate_limit("simulate", 1200)
    if limited:
        return limited
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400
    try:
        raw_count = int(payload.get("count", 1))
    except (ValueError, TypeError):
        return jsonify({"error": "count must be an integer"}), 400

    count = min(max(raw_count, 1), 10)
    events = [ips_manager.generate_simulated_flow() for _ in range(count)]
    return jsonify({"events": events, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/upload-csv", methods=["POST"])
@require_auth(role="operator")
def api_upload_csv():
    """Run vectorized batch Hybrid IDS/IPS analysis on an uploaded CSV file."""
    limited = _apply_rate_limit("upload", 120)
    if limited:
        return limited
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "No CSV file uploaded"}), 400

    if not uploaded.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only .csv files are accepted"}), 400

    allowed_mimes = {
        "text/csv",
        "application/csv",
        "application/vnd.ms-excel",
        "text/plain",
        "application/octet-stream",
        "",
    }
    if (uploaded.mimetype or "").lower() not in allowed_mimes:
        return jsonify({"error": "Unsupported file MIME type"}), 400

    try:
        raw_bytes = uploaded.read()
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception:
        return jsonify({"error": "Failed to parse CSV payload"}), 400

    if df.empty:
        return jsonify({"error": "Uploaded CSV has no rows"}), 400

    if len(df) > 2000:
        df = df.iloc[:2000]

    result = ips_manager.inspect_dataframe(df)
    return jsonify(result)


@app.route("/api/sample-csv", methods=["GET"])
def api_sample_csv():
    """Download a sample labeled traffic CSV for batch testing."""
    if not SAMPLE_CSV_PATH.exists():
        load_bundle()
    return send_file(
        SAMPLE_CSV_PATH,
        mimetype="text/csv",
        as_attachment=True,
        download_name="sample_traffic.csv",
    )


@app.route("/api/ips/block", methods=["POST"])
@require_auth(role="admin")
def api_ips_block():
    """Manually add a validated IP address to the IPS blocklist."""
    payload = request.get_json(silent=True) or {}
    raw_ip = str(payload.get("ip", "")).strip()
    try:
        clean_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return jsonify({"error": "Valid IPv4/IPv6 address is required"}), 400
    reason = str(payload.get("reason", "Manual Security Policy Block")).strip()[:160]
    entry = ips_manager.block_ip_manual(clean_ip, reason=reason)
    return jsonify({"blocked": entry, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/ips/unblock", methods=["POST"])
@require_auth(role="admin")
def api_ips_unblock():
    """Remove a validated IP address from the IPS blocklist."""
    payload = request.get_json(silent=True) or {}
    raw_ip = str(payload.get("ip", "")).strip()
    try:
        clean_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return jsonify({"error": "Valid IPv4/IPv6 address is required"}), 400
    removed = ips_manager.unblock_ip(clean_ip)
    return jsonify({"unblocked": removed, "snapshot": ips_manager.get_snapshot()})


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
