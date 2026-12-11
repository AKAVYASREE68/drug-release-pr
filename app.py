"""Flask web application for AI-Based Hybrid IDS/IPS with Encrypted Traffic Monitoring."""

from __future__ import annotations

import io
from flask import Flask, jsonify, render_template, request, send_file
import pandas as pd

from ids_ips import HybridIPSManager, TRAFFIC_PRESETS
from ml_engine import SAMPLE_CSV_PATH, load_bundle, train_and_save_models

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB CSV limit

_bundle = load_bundle()
ips_manager = HybridIPSManager(_bundle)
ips_manager.seed_initial_events()


@app.route("/")
def dashboard():
    """Render the interactive Hybrid IDS/IPS dashboard."""
    return render_template(
        "index.html",
        metrics=_bundle["metrics"],
        presets=TRAFFIC_PRESETS,
        snapshot=ips_manager.get_snapshot(),
    )


@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    """Return real evaluated ML & hybrid performance metrics."""
    return jsonify(_bundle["metrics"])


@app.route("/api/retrain", methods=["POST"])
def api_retrain():
    """Retrain RF, SVM, ANN, and Autoencoder models and refresh metrics."""
    global _bundle
    _bundle = train_and_save_models(force=True)
    ips_manager.bundle = _bundle
    return jsonify({"status": "retrained", "metrics": _bundle["metrics"]})


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    """Return current IPS counters, blocklist, and recent threat events."""
    return jsonify(ips_manager.get_snapshot())


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze a single flow + TLS metadata JSON payload through Hybrid IDS/IPS."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON flow payload"}), 400

    event = ips_manager.inspect_flow(payload)
    return jsonify({"event": event, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Simulate one or more live flows for real-time monitoring demonstration."""
    payload = request.get_json(silent=True) or {}
    count = min(max(int(payload.get("count", 1)), 1), 10)
    events = [ips_manager.generate_simulated_flow() for _ in range(count)]
    return jsonify({"events": events, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/upload-csv", methods=["POST"])
def api_upload_csv():
    """Run vectorized batch Hybrid IDS/IPS analysis on an uploaded CSV file."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "No CSV file uploaded"}), 400

    try:
        raw_bytes = uploaded.read()
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as exc:
        return jsonify({"error": f"Failed to parse CSV: {exc}"}), 400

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
def api_ips_block():
    """Manually add an IP address to the IPS blocklist."""
    payload = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    if not ip:
        return jsonify({"error": "IP address is required"}), 400
    reason = str(payload.get("reason", "Manual Security Policy Block")).strip()
    entry = ips_manager.block_ip_manual(ip, reason=reason)
    return jsonify({"blocked": entry, "snapshot": ips_manager.get_snapshot()})


@app.route("/api/ips/unblock", methods=["POST"])
def api_ips_unblock():
    """Remove an IP address from the IPS blocklist."""
    payload = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    if not ip:
        return jsonify({"error": "IP address is required"}), 400
    removed = ips_manager.unblock_ip(ip)
    return jsonify({"unblocked": removed, "snapshot": ips_manager.get_snapshot()})


if __name__ == "__main__":
    app.run(debug=True)
