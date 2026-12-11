# Baseline / Load Test Report

- **Executed At:** 2026-12-11 10:34:15
- **Target URL:** `http://127.0.0.1:61432`
- **Virtual Users:** 100
- **Duration:** 60.3s

## Overall Throughput & Response Time

| Metric | Measured Value |
| :--- | :--- |
| **Total Requests** | 9,249 |
| **Requests Per Second (RPS)** | **153.39 req/sec** |
| **Average Response Time** | **447.22 ms** |
| **Min Response Time (Fastest)** | 8.0 ms |
| **Median (p50) Response Time** | 438.17 ms |
| **p95 Response Time** | 612.37 ms |
| **p99 Response Time** | 687.8 ms |
| **Max Response Time (Slowest)** | 850.51 ms |
| **Error Rate** | 0.0% (0 failed) |

## Per-Endpoint Breakdown

| Endpoint | Requests | RPS | Errors | Min (ms) | Avg (ms) | p95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `GET /` | 2,383 | 39.52 | 0 | 50.41 | 431.61 | 561.39 | 692.44 |
| `GET /api/dashboard` | 2,288 | 37.94 | 0 | 8.0 | 426.4 | 545.67 | 674.22 |
| `GET /api/metrics` | 2,780 | 46.1 | 0 | 14.84 | 408.55 | 531.32 | 666.22 |
| `POST /api/analyze` | 1,069 | 17.73 | 0 | 98.45 | 554.43 | 690.5 | 832.3 |
| `POST /api/simulate` | 729 | 12.09 | 0 | 190.07 | 553.86 | 684.27 | 850.51 |



















