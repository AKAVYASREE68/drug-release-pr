"""Baseline / Load Testing runner & reporter (100 virtual users x 60 seconds).

Supports targeting an external URL (--target-url) or self-hosting the Flask app
on an ephemeral local port with threaded WSGI serving (--self-host).
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import random
import statistics
import sys
import threading
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SCANNER_DIR = ROOT / "security_scanner"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from xlsx_writer import write_xlsx  # noqa: E402

RESULTS_DIR = ROOT / "Test Results" / "Load Testing"

ANALYZE_PAYLOADS = [
    {
        "src_ip": "192.168.10.24",
        "dst_port": 443,
        "duration_ms": 1350,
        "packet_count": 26,
        "mean_packet_size": 680,
        "syn_flag_ratio": 0.08,
        "failed_auth_count": 0,
        "unique_dst_ports": 1,
        "tls_version_num": 1.3,
        "sni": "api.enterprise-portal.com",
        "ja3_risk_score": 0.05,
        "is_self_signed_cert": 0,
    },
    {
        "src_ip": "185.220.101.47",
        "dst_port": 443,
        "duration_ms": 310,
        "packet_count": 1240,
        "mean_packet_size": 80,
        "syn_flag_ratio": 0.94,
        "failed_auth_count": 0,
        "unique_dst_ports": 1,
        "tls_version_num": 1.2,
        "sni": "",
        "ja3_risk_score": 0.45,
        "is_self_signed_cert": 0,
    },
    {
        "src_ip": "192.168.10.88",
        "dst_port": 8443,
        "duration_ms": 3800,
        "packet_count": 58,
        "mean_packet_size": 510,
        "syn_flag_ratio": 0.12,
        "failed_auth_count": 1,
        "unique_dst_ports": 2,
        "tls_version_num": 1.1,
        "sni": "xk9q2m7p8z4v1n0a3c.cdn-sync.biz",
        "ja3_risk_score": 0.94,
        "is_self_signed_cert": 1,
    },
]


@dataclass
class RequestSample:
    endpoint: str
    method: str
    status_code: int
    latency_ms: float
    ok: bool
    error: str = ""


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def summarize_latencies(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"min_ms": 0.0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    s = sorted(vals)
    return {
        "min_ms": round(s[0], 2),
        "avg_ms": round(statistics.mean(s), 2),
        "p50_ms": round(percentile(s, 50), 2),
        "p95_ms": round(percentile(s, 95), 2),
        "p99_ms": round(percentile(s, 99), 2),
        "max_ms": round(s[-1], 2),
    }


def start_embedded_server() -> tuple[Any, str]:
    """Start Flask app in a background thread using Werkzeug threaded WSGI server."""
    import logging
    from werkzeug.serving import make_server
    import app as flask_app

    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    # Single-thread RF inference avoids joblib thread-pool thrashing under 100 HTTP threads
    if hasattr(flask_app._bundle.get("rf"), "n_jobs"):
        flask_app._bundle["rf"].n_jobs = 1

    server = make_server("127.0.0.1", 0, flask_app.app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def run_virtual_user(
    user_id: int,
    base_url: str,
    stop_at: float,
    think_time_sec: float,
) -> list[RequestSample]:
    """Execute weighted baseline traffic loop until stop_at."""
    rng = random.Random(1000 + user_id)
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    samples: list[RequestSample] = []
    try:
        import re as _re
        home_resp = session.get(base_url + "/", timeout=10)
        m = _re.search(r'<meta name="csrf-token" content="([^"]*)"', home_resp.text)
        if m:
            session.headers.update({"X-CSRF-Token": m.group(1)})
        while time.perf_counter() < stop_at:
            roll = rng.random()
            if roll < 0.25:
                method, path, body = "GET", "/", None
            elif roll < 0.55:
                method, path, body = "GET", "/api/metrics", None
            elif roll < 0.80:
                method, path, body = "GET", "/api/dashboard", None
            elif roll < 0.92:
                method, path, body = "POST", "/api/analyze", rng.choice(ANALYZE_PAYLOADS)
            else:
                method, path, body = "POST", "/api/simulate", {"count": 1}

            t0 = time.perf_counter()
            try:
                if method == "GET":
                    resp = session.get(base_url + path, timeout=10)
                else:
                    resp = session.post(base_url + path, json=body, timeout=10)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                samples.append(
                    RequestSample(
                        endpoint=f"{method} {path}",
                        method=method,
                        status_code=resp.status_code,
                        latency_ms=dt_ms,
                        ok=200 <= resp.status_code < 400,
                    )
                )
            except Exception as exc:
                dt_ms = (time.perf_counter() - t0) * 1000.0
                samples.append(
                    RequestSample(
                        endpoint=f"{method} {path}",
                        method=method,
                        status_code=0,
                        latency_ms=dt_ms,
                        ok=False,
                        error=str(exc),
                    )
                )

            if think_time_sec > 0:
                remaining = stop_at - time.perf_counter()
                if remaining <= 0:
                    break
                time.sleep(min(think_time_sec, remaining))
    finally:
        session.close()
    return samples


def build_report(
    samples: list[RequestSample],
    users: int,
    duration_sec: float,
    target_url: str,
) -> dict[str, Any]:
    total = len(samples)
    succeeded = sum(1 for s in samples if s.ok)
    failed = total - succeeded
    rps = round(total / max(duration_sec, 0.001), 2)
    err_rate = round((failed / total) * 100, 2) if total else 0.0
    overall_lat = summarize_latencies([s.latency_ms for s in samples])

    by_ep: dict[str, list[RequestSample]] = {}
    for s in samples:
        by_ep.setdefault(s.endpoint, []).append(s)

    endpoint_stats = []
    for ep, items in sorted(by_ep.items()):
        ep_ok = sum(1 for i in items if i.ok)
        ep_lat = summarize_latencies([i.latency_ms for i in items])
        endpoint_stats.append(
            {
                "endpoint": ep,
                "requests": len(items),
                "rps": round(len(items) / max(duration_sec, 0.001), 2),
                "errors": len(items) - ep_ok,
                **ep_lat,
            }
        )

    status_counts = dict(Counter(str(s.status_code) for s in samples))

    return {
        "config": {
            "virtual_users": users,
            "duration_sec": round(duration_sec, 2),
            "target_url": target_url,
            "executed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "summary": {
            "total_requests": total,
            "successful_requests": succeeded,
            "failed_requests": failed,
            "error_rate_pct": err_rate,
            "requests_per_sec": rps,
            **overall_lat,
        },
        "status_codes": status_counts,
        "endpoints": endpoint_stats,
    }


def save_reports(report: dict[str, Any]) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "baseline_load_results.json"
    md_path = RESULTS_DIR / "baseline_load_report.md"
    xlsx_path = RESULTS_DIR / "Baseline_Load_Test_Report.xlsx"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    cfg = report["config"]
    md_lines = [
        "# Baseline / Load Test Report",
        "",
        f"- **Executed At:** {cfg['executed_at']}",
        f"- **Target URL:** `{cfg['target_url']}`",
        f"- **Virtual Users:** {cfg['virtual_users']}",
        f"- **Duration:** {cfg['duration_sec']}s",
        "",
        "## Overall Throughput & Response Time",
        "",
        "| Metric | Measured Value |",
        "| :--- | :--- |",
        f"| **Total Requests** | {s['total_requests']:,} |",
        f"| **Requests Per Second (RPS)** | **{s['requests_per_sec']} req/sec** |",
        f"| **Average Response Time** | **{s['avg_ms']} ms** |",
        f"| **Min Response Time (Fastest)** | {s['min_ms']} ms |",
        f"| **Median (p50) Response Time** | {s['p50_ms']} ms |",
        f"| **p95 Response Time** | {s['p95_ms']} ms |",
        f"| **p99 Response Time** | {s['p99_ms']} ms |",
        f"| **Max Response Time (Slowest)** | {s['max_ms']} ms |",
        f"| **Error Rate** | {s['error_rate_pct']}% ({s['failed_requests']} failed) |",
        "",
        "## Per-Endpoint Breakdown",
        "",
        "| Endpoint | Requests | RPS | Errors | Min (ms) | Avg (ms) | p95 (ms) | Max (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for ep in report["endpoints"]:
        md_lines.append(
            f"| `{ep['endpoint']}` | {ep['requests']:,} | {ep['rps']} | {ep['errors']} | "
            f"{ep['min_ms']} | {ep['avg_ms']} | {ep['p95_ms']} | {ep['max_ms']} |"
        )
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    write_xlsx(
        xlsx_path,
        [
            (
                "Load Summary",
                ["Metric", "Value"],
                [
                    ["Virtual Users", cfg["virtual_users"]],
                    ["Duration (sec)", cfg["duration_sec"]],
                    ["Total Requests", s["total_requests"]],
                    ["Requests Per Second (RPS)", s["requests_per_sec"]],
                    ["Min Response Time (ms)", s["min_ms"]],
                    ["Average Response Time (ms)", s["avg_ms"]],
                    ["p95 Response Time (ms)", s["p95_ms"]],
                    ["Max Response Time (ms)", s["max_ms"]],
                    ["Error Rate (%)", s["error_rate_pct"]],
                ],
            ),
            (
                "Endpoint Breakdown",
                ["Endpoint", "Requests", "RPS", "Errors", "Min (ms)", "Avg (ms)", "p95 (ms)", "Max (ms)"],
                [
                    [
                        ep["endpoint"],
                        ep["requests"],
                        ep["rps"],
                        ep["errors"],
                        ep["min_ms"],
                        ep["avg_ms"],
                        ep["p95_ms"],
                        ep["max_ms"],
                    ]
                    for ep in report["endpoints"]
                ],
            ),
        ],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 100-user Baseline Load Test")
    parser.add_argument("--users", type=int, default=100, help="Concurrent virtual users")
    parser.add_argument("--duration", type=int, default=60, help="Test duration in seconds")
    parser.add_argument("--think-time", type=float, default=0.2, help="Pause per user between requests (s)")
    parser.add_argument("--target-url", default="", help="Existing server URL; omit to self-host")
    args = parser.parse_args()

    server = None
    target_url = args.target_url.strip().rstrip("/")
    if not target_url:
        server, target_url = start_embedded_server()

    try:
        # Warm up 1 request before timing
        requests.get(target_url + "/api/metrics", timeout=10)
        start = time.perf_counter()
        stop_at = start + args.duration

        all_samples: list[RequestSample] = []
        with ThreadPoolExecutor(max_workers=args.users) as pool:
            futures = [
                pool.submit(run_virtual_user, uid, target_url, stop_at, args.think_time)
                for uid in range(args.users)
            ]
            for fut in futures:
                all_samples.extend(fut.result())

        elapsed = time.perf_counter() - start
        report = build_report(all_samples, args.users, elapsed, target_url)
        save_reports(report)
        print(json.dumps(report, indent=2))
        return 0
    finally:
        if server is not None:
            server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
