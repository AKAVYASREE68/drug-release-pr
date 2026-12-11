# Complete 360-Case QA Summary & Deployable Status Report

- **Executed At:** 2026-12-11 22:58:56
- **Browser / Engine:** Google Chrome Headless (Selenium 4.55.0)
- **Total Unique Test Cases:** **360**
- **Passed:** **360** | **Failed:** **0** | **Pass Rate:** **100.0%**
- **Deployable Status:** **DEPLOYABLE (360/360 QA Passed; Security Scan 100/100 with 0 Critical/High Findings)**

## Test Category Summary

| Category | Total | Passed | Failed | Pass Rate | Min (ms) | Avg (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Unit Testing | 70 | 70 | 0 | 100.0% | 0.0 | 12.59 | 180.62 |
| Validation Testing | 70 | 70 | 0 | 100.0% | 0.01 | 8.6 | 201.11 |
| Functional Testing | 130 | 130 | 0 | 100.0% | 9.48 | 480.85 | 1623.03 |
| UI/UX Testing | 50 | 50 | 0 | 100.0% | 4.45 | 292.38 | 724.32 |
| Deployable Status Testing | 40 | 40 | 0 | 100.0% | 0.0 | 3.55 | 51.94 |

## Complete Unique Test Cases Register (TC-001 to TC-360)

| ID | Category | Sub-Module | Test Name | Status | Observed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TC-001 | Unit Testing | ML Entropy | Unit: Shannon entropy for empty_string | **PASSED** | entropy=0.0 |
| TC-002 | Unit Testing | ML Entropy | Unit: Shannon entropy for single_char_repeat | **PASSED** | entropy=-0.0 |
| TC-003 | Unit Testing | ML Entropy | Unit: Shannon entropy for two_char_balanced | **PASSED** | entropy=1.0 |
| TC-004 | Unit Testing | ML Entropy | Unit: Shannon entropy for clean_domain_github | **PASSED** | entropy=3.522 |
| TC-005 | Unit Testing | ML Entropy | Unit: Shannon entropy for clean_domain_microsoft | **PASSED** | entropy=3.293 |
| TC-006 | Unit Testing | ML Entropy | Unit: Shannon entropy for clean_domain_okta | **PASSED** | entropy=3.085 |
| TC-007 | Unit Testing | ML Entropy | Unit: Shannon entropy for clean_domain_portal | **PASSED** | entropy=2.94 |
| TC-008 | Unit Testing | ML Entropy | Unit: Shannon entropy for dga_domain_1 | **PASSED** | entropy=4.518 |
| TC-009 | Unit Testing | ML Entropy | Unit: Shannon entropy for dga_domain_2 | **PASSED** | entropy=4.414 |
| TC-010 | Unit Testing | ML Entropy | Unit: Shannon entropy for dga_domain_3 | **PASSED** | entropy=4.414 |
| TC-011 | Unit Testing | ML Entropy | Unit: Shannon entropy for dga_domain_4 | **PASSED** | entropy=4.812 |
| TC-012 | Unit Testing | ML Entropy | Unit: Shannon entropy for dga_domain_5 | **PASSED** | entropy=4.625 |
| TC-013 | Unit Testing | Dataset Generator | Unit: Synthetic dataset row count matches requested 500 | **PASSED** | 500 |
| TC-014 | Unit Testing | Dataset Generator | Unit: Synthetic dataset contains all 18 feature columns + label | **PASSED** | columns ok |
| TC-015 | Unit Testing | Dataset Generator | Unit: Synthetic dataset contains zero NaN values | **PASSED** | 0 |
| TC-016 | Unit Testing | Dataset Generator | Unit: Synthetic dataset includes class Normal | **PASSED** | 200 > 0 |
| TC-017 | Unit Testing | Dataset Generator | Unit: Synthetic dataset includes class DDoS | **PASSED** | 80 > 0 |
| TC-018 | Unit Testing | Dataset Generator | Unit: Synthetic dataset includes class BruteForce | **PASSED** | 75 > 0 |
| TC-019 | Unit Testing | Dataset Generator | Unit: Synthetic dataset includes class PortScan | **PASSED** | 75 > 0 |
| TC-020 | Unit Testing | Dataset Generator | Unit: Synthetic dataset includes class EncryptedMalware | **PASSED** | 70 > 0 |
| TC-021 | Unit Testing | Dataset Generator | Unit: Deterministic seed produces identical datasets | **PASSED** | deterministic |
| TC-022 | Unit Testing | Dataset Generator | Unit: Different seeds produce distinct shuffled order | **PASSED** | distinct |
| TC-023 | Unit Testing | Signature Engine | Unit: SIG-DDOS-001 triggered on high pps+SYN | **PASSED** | matched SIG-DDOS-001 |
| TC-024 | Unit Testing | Signature Engine | Unit: SIG-DDOS-001 not triggered on low SYN | **PASSED** | no hits |
| TC-025 | Unit Testing | Signature Engine | Unit: SIG-SCAN-002 triggered on port sweep | **PASSED** | matched SIG-SCAN-002 |
| TC-026 | Unit Testing | Signature Engine | Unit: SIG-SCAN-002 not triggered on large packets | **PASSED** | no hits |
| TC-027 | Unit Testing | Signature Engine | Unit: SIG-BRUTE-003 triggered on port 22 | **PASSED** | matched SIG-BRUTE-003 |
| TC-028 | Unit Testing | Signature Engine | Unit: SIG-BRUTE-003 triggered on port 3389 | **PASSED** | matched SIG-BRUTE-003 |
| TC-029 | Unit Testing | Signature Engine | Unit: SIG-BRUTE-003 triggered on port 443 | **PASSED** | matched SIG-BRUTE-003 |
| TC-030 | Unit Testing | Signature Engine | Unit: SIG-TLS-004B triggered on high JA3 risk | **PASSED** | matched SIG-TLS-004B |
| TC-031 | Unit Testing | Signature Engine | Unit: SIG-TLS-005 triggered on TLS 1.0 | **PASSED** | matched SIG-TLS-005 |
| TC-032 | Unit Testing | Signature Engine | Unit: SIG-TLS-005 triggered on TLS 1.1 | **PASSED** | matched SIG-TLS-005 |
| TC-033 | Unit Testing | Signature Engine | Unit: SIG-TLS-005 not triggered on TLS 1.3 | **PASSED** | no hits |
| TC-034 | Unit Testing | Signature Engine | Unit: SIG-TLS-006 triggered on self-signed + high SNI entropy | **PASSED** | matched SIG-TLS-006 |
| TC-035 | Unit Testing | Signature Engine | Unit: Known malicious JA3 hash #1 match | **PASSED** | ja3_matched=e7d705a328 |
| TC-036 | Unit Testing | Signature Engine | Unit: Known malicious JA3 hash #2 match | **PASSED** | ja3_matched=6734f37431 |
| TC-037 | Unit Testing | TLS Analyzer | Unit: Plaintext port 80 | **PASSED** | proto=Plaintext / Non-TLS, risk=0.0 |
| TC-038 | Unit Testing | TLS Analyzer | Unit: Non-TLS on port 443 risk | **PASSED** | proto=Plaintext / Non-TLS, risk=25.0 |
| TC-039 | Unit Testing | TLS Analyzer | Unit: TLS 1.0 deprecated | **PASSED** | proto=Deprecated TLS 1.0, risk=30.0 |
| TC-040 | Unit Testing | TLS Analyzer | Unit: TLS 1.1 deprecated | **PASSED** | proto=Deprecated TLS 1.1, risk=30.0 |
| TC-041 | Unit Testing | TLS Analyzer | Unit: TLS 1.2 healthy | **PASSED** | proto=TLS 1.2, risk=0.0 |
| TC-042 | Unit Testing | TLS Analyzer | Unit: TLS 1.3 healthy | **PASSED** | proto=TLS 1.3, risk=0.0 |
| TC-043 | Unit Testing | TLS Analyzer | Unit: Self-signed cert adds risk | **PASSED** | proto=TLS 1.3, risk=25.0 |
| TC-044 | Unit Testing | TLS Analyzer | Unit: High SNI entropy adds risk | **PASSED** | proto=TLS 1.3, risk=22.0 |
| TC-045 | Unit Testing | TLS Analyzer | Unit: Moderate JA3 risk | **PASSED** | proto=TLS 1.2, risk=12.0 |
| TC-046 | Unit Testing | TLS Analyzer | Unit: High JA3 risk | **PASSED** | proto=TLS 1.2, risk=32.0 |
| TC-047 | Unit Testing | TLS Analyzer | Unit: Asymmetric uplink encrypted | **PASSED** | proto=TLS 1.2, risk=14.0 |
| TC-048 | Unit Testing | TLS Analyzer | Unit: Combined C2 max risk capped <= 100 | **PASSED** | proto=Deprecated TLS 1.0, risk=100.0 |
| TC-049 | Unit Testing | ML Inference | Unit: predict_flow classifies normal_https as Normal | **PASSED** | Normal (99.9%) |
| TC-050 | Unit Testing | ML Inference | Unit: predict_flow classifies ddos_flood as DDoS | **PASSED** | DDoS (99.68%) |
| TC-051 | Unit Testing | ML Inference | Unit: predict_flow classifies brute_force as BruteForce | **PASSED** | BruteForce (99.61%) |
| TC-052 | Unit Testing | ML Inference | Unit: predict_flow classifies port_scan as PortScan | **PASSED** | PortScan (99.34%) |
| TC-053 | Unit Testing | ML Inference | Unit: predict_flow classifies encrypted_c2 as EncryptedMalware | **PASSED** | EncryptedMalware (99.82%) |
| TC-054 | Unit Testing | ML Inference | Unit: predict_flow returns all 4 model votes | **PASSED** | {'Random Forest', 'SVM (RBF)', 'Autoencoder', 'Neural Net (ANN)'} |
| TC-055 | Unit Testing | ML Inference | Unit: predict_flow class probabilities sum to ~100% | **PASSED** | 99.99 |
| TC-056 | Unit Testing | ML Batch | Unit: predict_batch processes 60 sample CSV rows | **PASSED** | 60 |
| TC-057 | Unit Testing | ML Batch | Unit: predict_batch output keys complete | **PASSED** | keys ok |
| TC-058 | Unit Testing | IPS Manager | Unit: Fresh HybridIPSManager starts with 0 counters | **PASSED** | 0 |
| TC-059 | Unit Testing | IPS Manager | Unit: seed_initial_events populates 5 events | **PASSED** | 5 |
| TC-060 | Unit Testing | IPS Manager | Unit: Normal flow yields ALLOW action | **PASSED** | 'ALLOW' |
| TC-061 | Unit Testing | IPS Manager | Unit: DDoS flow yields AUTO_BLOCK and adds to blocklist | **PASSED** | 'AUTO_BLOCK' |
| TC-062 | Unit Testing | IPS Manager | Unit: Repeat flow from blocked IP yields BLOCKED (EXISTING RULE) | **PASSED** | 'BLOCKED (EXISTING RULE)' |
| TC-063 | Unit Testing | IPS Manager | Unit: PortScan flow yields RATE_LIMIT | **PASSED** | 'RATE_LIMIT' |
| TC-064 | Unit Testing | IPS Manager | Unit: Manual block adds IP with 100 threat score | **PASSED** | 100.0 |
| TC-065 | Unit Testing | IPS Manager | Unit: Unblock existing IP returns True | **PASSED** | unblocked |
| TC-066 | Unit Testing | IPS Manager | Unit: Unblock non-existent IP returns False | **PASSED** | not found |
| TC-067 | Unit Testing | IPS Manager | Unit: get_snapshot caps recent_events at <= 35 | **PASSED** | capped |
| TC-068 | Unit Testing | IPS Manager | Unit: generate_simulated_flow increments inspected count | **PASSED** | 1 |
| TC-069 | Unit Testing | IPS Manager | Unit: inspect_dataframe summarizes threats correctly | **PASSED** | 38 > 0 |
| TC-070 | Unit Testing | IPS Manager | Unit: Trained metrics accuracy >= 95% | **PASSED** | acc=100.0 |
| TC-071 | Validation Testing | API Validation | Val: POST /api/analyze rejects non-JSON text body with 400 | **PASSED** | HTTP 400 |
| TC-072 | Validation Testing | API Validation | Val: POST /api/analyze rejects JSON array body with 400 | **PASSED** | HTTP 400 |
| TC-073 | Validation Testing | API Validation | Val: POST /api/analyze rejects JSON string primitive with 400 | **PASSED** | HTTP 400 |
| TC-074 | Validation Testing | API Validation | Val: POST /api/analyze accepts empty JSON object with defaults | **PASSED** | HTTP 200 |
| TC-075 | Validation Testing | API Validation | Val: POST /api/simulate clamps count=0 up to 1 | **PASSED** | HTTP 200, events=1 |
| TC-076 | Validation Testing | API Validation | Val: POST /api/simulate clamps count=-50 up to 1 | **PASSED** | HTTP 200, events=1 |
| TC-077 | Validation Testing | API Validation | Val: POST /api/simulate clamps count=999 down to 10 | **PASSED** | HTTP 200, events=10 |
| TC-078 | Validation Testing | API Validation | Val: POST /api/simulate defaults missing count to 1 | **PASSED** | HTTP 200, events=1 |
| TC-079 | Validation Testing | API Validation | Val: POST /api/ips/block rejects missing IP with 400 | **PASSED** | HTTP 400 |
| TC-080 | Validation Testing | API Validation | Val: POST /api/ips/block rejects invalid IP string with 400 | **PASSED** | HTTP 400 |
| TC-081 | Validation Testing | API Validation | Val: POST /api/ips/unblock rejects missing IP with 400 | **PASSED** | HTTP 400 |
| TC-082 | Validation Testing | API Validation | Val: POST /api/ips/unblock rejects blank IP with 400 | **PASSED** | HTTP 400 |
| TC-083 | Validation Testing | API Validation | Val: POST /api/upload-csv rejects missing file field with 400 | **PASSED** | HTTP 400 |
| TC-084 | Validation Testing | API Validation | Val: POST /api/upload-csv rejects empty filename with 400 | **PASSED** | HTTP 400 |
| TC-085 | Validation Testing | API Validation | Val: POST /api/upload-csv rejects header-only empty CSV with 400 | **PASSED** | HTTP 400 |
| TC-086 | Validation Testing | API Validation | Val: POST /api/upload-csv rejects non-.csv file extension with 400 | **PASSED** | HTTP 400 |
| TC-087 | Validation Testing | API Validation | Val: GET /nonexistent-route returns 404 | **PASSED** | HTTP 404 |
| TC-088 | Validation Testing | API Validation | Val: DELETE /api/metrics returns 405 Method Not Allowed | **PASSED** | HTTP 405 |
| TC-089 | Validation Testing | API Validation | Val: PUT /api/analyze returns 405 Method Not Allowed | **PASSED** | HTTP 405 |
| TC-090 | Validation Testing | API Validation | Val: GET /api/analyze returns 405 Method Not Allowed | **PASSED** | HTTP 405 |
| TC-091 | Validation Testing | Normalization | Val: Negative duration_ms clamped to 1.0 | **PASSED** | duration_ms=1.0 |
| TC-092 | Validation Testing | Normalization | Val: Zero duration_ms clamped to 1.0 | **PASSED** | duration_ms=1.0 |
| TC-093 | Validation Testing | Normalization | Val: Negative packet_count clamped to 1.0 | **PASSED** | packet_count=1.0 |
| TC-094 | Validation Testing | Normalization | Val: Zero packet_count clamped to 1.0 | **PASSED** | packet_count=1.0 |
| TC-095 | Validation Testing | Normalization | Val: Derives byte_count from packet_count * mean_packet_size | **PASSED** | byte_count=5000.0 |
| TC-096 | Validation Testing | Normalization | Val: Derives mean_packet_size from byte_count / packet_count | **PASSED** | mean_packet_size=400.0 |
| TC-097 | Validation Testing | Normalization | Val: Derives packets_per_sec from count / duration | **PASSED** | packets_per_sec=100.0 |
| TC-098 | Validation Testing | Normalization | Val: Derives bytes_per_sec from bytes / duration | **PASSED** | bytes_per_sec=2000.0 |
| TC-099 | Validation Testing | Normalization | Val: JA3 risk > 1.0 clamped to 1.0 | **PASSED** | ja3_risk_score=1.0 |
| TC-100 | Validation Testing | Normalization | Val: JA3 risk < 0.0 clamped to 0.0 | **PASSED** | ja3_risk_score=0.0 |
| TC-101 | Validation Testing | Normalization | Val: Default src_ip applied when omitted | **PASSED** | src_ip=192.168.1.100 |
| TC-102 | Validation Testing | Normalization | Val: Default dst_ip applied when omitted | **PASSED** | dst_ip=10.0.0.15 |
| TC-103 | Validation Testing | Normalization | Val: Default dst_port 443 applied when omitted | **PASSED** | dst_port=443 |
| TC-104 | Validation Testing | Normalization | Val: Default tls_version_num 1.3 applied when omitted | **PASSED** | tls_version_num=1.3 |
| TC-105 | Validation Testing | Normalization | Val: Default cipher_strength_bits 256 applied when omitted | **PASSED** | cipher_strength_bits=256 |
| TC-106 | Validation Testing | Normalization | Val: String numeric fields coerced cleanly | **PASSED** | dst_port=8443 |
| TC-107 | Validation Testing | Normalization | Val: Whitespace stripped from SNI string | **PASSED** | sni=api.github.com |
| TC-108 | Validation Testing | Normalization | Val: Uppercase JA3 hash normalized to lowercase | **PASSED** | ja3_hash=e7d705a3286e19ea42f587b344ee6865 |
| TC-109 | Validation Testing | Normalization | Val: Malicious JA3 hash auto-raises ja3_risk_score | **PASSED** | ja3_risk_score=0.94 |
| TC-110 | Validation Testing | Normalization | Val: Auto-computes sni_entropy when sni given & entropy=0 | **PASSED** | sni_entropy=1.0 |
| TC-111 | Validation Testing | Normalization | Val: Preserves explicit sni_entropy when > 0 | **PASSED** | sni_entropy=3.5 |
| TC-112 | Validation Testing | Normalization | Val: Coerces boolean-like self_signed int | **PASSED** | is_self_signed_cert=1 |
| TC-113 | Validation Testing | Normalization | Val: Coerces failed_auth_count int | **PASSED** | failed_auth_count=12 |
| TC-114 | Validation Testing | Normalization | Val: Coerces unique_dst_ports int | **PASSED** | unique_dst_ports=42 |
| TC-115 | Validation Testing | Normalization | Val: Preserves upload_download_ratio float | **PASSED** | upload_download_ratio=2.75 |
| TC-116 | Validation Testing | UI Constraints | Val: src_ip input has required attribute | **PASSED** | required=true |
| TC-117 | Validation Testing | UI Constraints | Val: dst_port input min is 1 | **PASSED** | min=1 |
| TC-118 | Validation Testing | UI Constraints | Val: dst_port input max is 65535 | **PASSED** | max=65535 |
| TC-119 | Validation Testing | UI Constraints | Val: duration_ms input min is 1 | **PASSED** | min=1 |
| TC-120 | Validation Testing | UI Constraints | Val: packet_count input min is 1 | **PASSED** | min=1 |
| TC-121 | Validation Testing | UI Constraints | Val: mean_packet_size input min is 20 | **PASSED** | min=20 |
| TC-122 | Validation Testing | UI Constraints | Val: syn_flag_ratio input min is 0 | **PASSED** | min=0 |
| TC-123 | Validation Testing | UI Constraints | Val: syn_flag_ratio input max is 1 | **PASSED** | max=1 |
| TC-124 | Validation Testing | UI Constraints | Val: failed_auth_count input min is 0 | **PASSED** | min=0 |
| TC-125 | Validation Testing | UI Constraints | Val: unique_dst_ports input min is 1 | **PASSED** | min=1 |
| TC-126 | Validation Testing | UI Constraints | Val: ja3_risk_score input min is 0 | **PASSED** | min=0 |
| TC-127 | Validation Testing | UI Constraints | Val: ja3_risk_score input max is 1 | **PASSED** | max=1 |
| TC-128 | Validation Testing | UI Constraints | Val: manual_ip input has required attribute | **PASSED** | required=true |
| TC-129 | Validation Testing | UI Constraints | Val: csv_file input accepts .csv only | **PASSED** | accept=.csv |
| TC-130 | Validation Testing | UI Constraints | Val: csv_file input has required attribute | **PASSED** | required=true |
| TC-131 | Validation Testing | Selenium Config | Val: Rejects local BASE_URL #1 (http://localhost:5000) | **PASSED** | rejected http://localhost:5000 |
| TC-132 | Validation Testing | Selenium Config | Val: Rejects local BASE_URL #2 (http://127.0.0.1:8080) | **PASSED** | rejected http://127.0.0.1:8080 |
| TC-133 | Validation Testing | Selenium Config | Val: Rejects local BASE_URL #3 (https://0.0.0.0/) | **PASSED** | rejected https://0.0.0.0/ |
| TC-134 | Validation Testing | Selenium Config | Val: Rejects local BASE_URL #4 (http://[::1]:5000) | **PASSED** | rejected http://[::1]:5000 |
| TC-135 | Validation Testing | Selenium Config | Val: Rejects local BASE_URL #5 (https://app.local/) | **PASSED** | rejected https://app.local/ |
| TC-136 | Validation Testing | Selenium Config | Val: Rejects malformed BASE_URL '<empty>' | **PASSED** | rejected '' |
| TC-137 | Validation Testing | Selenium Config | Val: Rejects malformed BASE_URL 'ftp://example.com' | **PASSED** | rejected 'ftp://example.com' |
| TC-138 | Validation Testing | Selenium Config | Val: Rejects malformed BASE_URL 'example.com' | **PASSED** | rejected 'example.com' |
| TC-139 | Validation Testing | Selenium Config | Val: Rejects malformed BASE_URL 'https://' | **PASSED** | rejected 'https://' |
| TC-140 | Validation Testing | UI Constraints | Val: Empty manual IP does not add blocklist card | **PASSED** | cards=8 |
| TC-141 | Functional Testing | Attack Presets | Func: Preset normal_https classification and IPS action | **PASSED** | Normal / ALLOW |
| TC-142 | Functional Testing | Attack Presets | Func: Preset normal_https populates ML model votes | **PASSED** | votes ok |
| TC-143 | Functional Testing | Attack Presets | Func: Preset normal_https populates TLS metadata panel | **PASSED** | tls ok |
| TC-144 | Functional Testing | Attack Presets | Func: Preset ddos_flood classification and IPS action | **PASSED** | DDoS / BLOCKED (EXISTING RULE) |
| TC-145 | Functional Testing | Attack Presets | Func: Preset ddos_flood populates ML model votes | **PASSED** | votes ok |
| TC-146 | Functional Testing | Attack Presets | Func: Preset ddos_flood populates TLS metadata panel | **PASSED** | tls ok |
| TC-147 | Functional Testing | Attack Presets | Func: Preset brute_force classification and IPS action | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-148 | Functional Testing | Attack Presets | Func: Preset brute_force populates ML model votes | **PASSED** | votes ok |
| TC-149 | Functional Testing | Attack Presets | Func: Preset brute_force populates TLS metadata panel | **PASSED** | tls ok |
| TC-150 | Functional Testing | Attack Presets | Func: Preset port_scan classification and IPS action | **PASSED** | PortScan / RATE_LIMIT |
| TC-151 | Functional Testing | Attack Presets | Func: Preset port_scan populates ML model votes | **PASSED** | votes ok |
| TC-152 | Functional Testing | Attack Presets | Func: Preset port_scan populates TLS metadata panel | **PASSED** | tls ok |
| TC-153 | Functional Testing | Attack Presets | Func: Preset encrypted_c2 classification and IPS action | **PASSED** | EncryptedMalware / BLOCKED (EXISTING RULE) |
| TC-154 | Functional Testing | Attack Presets | Func: Preset encrypted_c2 populates ML model votes | **PASSED** | votes ok |
| TC-155 | Functional Testing | Attack Presets | Func: Preset encrypted_c2 populates TLS metadata panel | **PASSED** | tls ok |
| TC-156 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #1 (IP 10.30.1.10) | **PASSED** | Normal / ALLOW |
| TC-157 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #2 (IP 10.30.1.11) | **PASSED** | Normal / ALLOW |
| TC-158 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #3 (IP 10.30.1.12) | **PASSED** | Normal / ALLOW |
| TC-159 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #4 (IP 10.30.1.13) | **PASSED** | Normal / ALLOW |
| TC-160 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #5 (IP 10.30.1.14) | **PASSED** | Normal / ALLOW |
| TC-161 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #6 (IP 10.30.1.15) | **PASSED** | Normal / ALLOW |
| TC-162 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #7 (IP 10.30.1.16) | **PASSED** | Normal / ALLOW |
| TC-163 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #8 (IP 10.30.1.17) | **PASSED** | Normal / ALLOW |
| TC-164 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #9 (IP 10.30.1.18) | **PASSED** | Normal / ALLOW |
| TC-165 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #10 (IP 10.30.1.19) | **PASSED** | Normal / ALLOW |
| TC-166 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #11 (IP 10.30.1.20) | **PASSED** | Normal / ALLOW |
| TC-167 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #12 (IP 10.30.1.21) | **PASSED** | Normal / ALLOW |
| TC-168 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #13 (IP 10.30.1.22) | **PASSED** | Normal / ALLOW |
| TC-169 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #14 (IP 10.30.1.23) | **PASSED** | Normal / ALLOW |
| TC-170 | Functional Testing | Flow Analysis | Func: Normal HTTPS flow variant #15 (IP 10.30.1.24) | **PASSED** | Normal / ALLOW |
| TC-171 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #1 (port 80) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-172 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #2 (port 443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-173 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #3 (port 53) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-174 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #4 (port 8080) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-175 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #5 (port 8443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-176 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #6 (port 80) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-177 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #7 (port 443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-178 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #8 (port 53) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-179 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #9 (port 8080) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-180 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #10 (port 8443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-181 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #11 (port 80) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-182 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #12 (port 443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-183 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #13 (port 53) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-184 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #14 (port 8080) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-185 | Functional Testing | Flow Analysis | Func: DDoS SYN flood variant #15 (port 8443) | **PASSED** | DDoS / AUTO_BLOCK |
| TC-186 | Functional Testing | Flow Analysis | Func: BruteForce variant #1 (port 22, fails=9) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-187 | Functional Testing | Flow Analysis | Func: BruteForce variant #2 (port 3389, fails=10) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-188 | Functional Testing | Flow Analysis | Func: BruteForce variant #3 (port 21, fails=11) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-189 | Functional Testing | Flow Analysis | Func: BruteForce variant #4 (port 443, fails=12) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-190 | Functional Testing | Flow Analysis | Func: BruteForce variant #5 (port 22, fails=13) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-191 | Functional Testing | Flow Analysis | Func: BruteForce variant #6 (port 22, fails=14) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-192 | Functional Testing | Flow Analysis | Func: BruteForce variant #7 (port 3389, fails=15) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-193 | Functional Testing | Flow Analysis | Func: BruteForce variant #8 (port 21, fails=16) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-194 | Functional Testing | Flow Analysis | Func: BruteForce variant #9 (port 443, fails=17) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-195 | Functional Testing | Flow Analysis | Func: BruteForce variant #10 (port 22, fails=18) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-196 | Functional Testing | Flow Analysis | Func: BruteForce variant #11 (port 22, fails=19) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-197 | Functional Testing | Flow Analysis | Func: BruteForce variant #12 (port 3389, fails=20) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-198 | Functional Testing | Flow Analysis | Func: BruteForce variant #13 (port 21, fails=21) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-199 | Functional Testing | Flow Analysis | Func: BruteForce variant #14 (port 443, fails=22) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-200 | Functional Testing | Flow Analysis | Func: BruteForce variant #15 (port 22, fails=23) | **PASSED** | BruteForce / AUTO_BLOCK |
| TC-201 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #1 (16 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-202 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #2 (20 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-203 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #3 (24 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-204 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #4 (28 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-205 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #5 (32 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-206 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #6 (36 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-207 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #7 (40 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-208 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #8 (44 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-209 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #9 (48 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-210 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #10 (52 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-211 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #11 (56 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-212 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #12 (60 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-213 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #13 (64 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-214 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #14 (68 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-215 | Functional Testing | Flow Analysis | Func: PortScan sweep variant #15 (72 ports) | **PASSED** | PortScan / RATE_LIMIT |
| TC-216 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #1 (TLS 1.0) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-217 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #2 (TLS 1.1) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-218 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #3 (TLS 1.2) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-219 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #4 (TLS 1.0) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-220 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #5 (TLS 1.1) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-221 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #6 (TLS 1.2) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-222 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #7 (TLS 1.0) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-223 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #8 (TLS 1.1) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-224 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #9 (TLS 1.2) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-225 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #10 (TLS 1.0) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-226 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #11 (TLS 1.1) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-227 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #12 (TLS 1.2) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-228 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #13 (TLS 1.0) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-229 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #14 (TLS 1.1) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-230 | Functional Testing | Encrypted TLS | Func: Encrypted C2 variant #15 (TLS 1.2) | **PASSED** | EncryptedMalware / AUTO_BLOCK |
| TC-231 | Functional Testing | Live Simulation | Func: Simulate 5 Flows burst #1 | **PASSED** | 99->104 |
| TC-232 | Functional Testing | Live Simulation | Func: Simulate 5 Flows burst #2 | **PASSED** | 104->109 |
| TC-233 | Functional Testing | Live Simulation | Func: Simulate 5 Flows burst #3 | **PASSED** | 109->114 |
| TC-234 | Functional Testing | Live Simulation | Func: Simulate 5 Flows burst #4 | **PASSED** | 114->119 |
| TC-235 | Functional Testing | Live Simulation | Func: Simulate 5 Flows burst #5 | **PASSED** | 119->124 |
| TC-236 | Functional Testing | Live Simulation | Func: Start and Stop Live Stream cycle #1 | **PASSED** | toggled stream |
| TC-237 | Functional Testing | Live Simulation | Func: Start and Stop Live Stream cycle #2 | **PASSED** | toggled stream |
| TC-238 | Functional Testing | Live Simulation | Func: Start and Stop Live Stream cycle #3 | **PASSED** | toggled stream |
| TC-239 | Functional Testing | Live Simulation | Func: Start and Stop Live Stream cycle #4 | **PASSED** | toggled stream |
| TC-240 | Functional Testing | Live Simulation | Func: Start and Stop Live Stream cycle #5 | **PASSED** | toggled stream |
| TC-241 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.150 | **PASSED** | blocked 203.0.113.150 |
| TC-242 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.151 | **PASSED** | blocked 203.0.113.151 |
| TC-243 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.152 | **PASSED** | blocked 203.0.113.152 |
| TC-244 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.153 | **PASSED** | blocked 203.0.113.153 |
| TC-245 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.154 | **PASSED** | blocked 203.0.113.154 |
| TC-246 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.155 | **PASSED** | blocked 203.0.113.155 |
| TC-247 | Functional Testing | IPS Blocklist | Func: Manual block IP 203.0.113.156 | **PASSED** | blocked 203.0.113.156 |
| TC-248 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.150 | **PASSED** | unblocked 203.0.113.150 |
| TC-249 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.151 | **PASSED** | unblocked 203.0.113.151 |
| TC-250 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.152 | **PASSED** | unblocked 203.0.113.152 |
| TC-251 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.153 | **PASSED** | unblocked 203.0.113.153 |
| TC-252 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.154 | **PASSED** | unblocked 203.0.113.154 |
| TC-253 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.155 | **PASSED** | unblocked 203.0.113.155 |
| TC-254 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 203.0.113.156 | **PASSED** | unblocked 203.0.113.156 |
| TC-255 | Functional Testing | IPS Blocklist | Func: Manual unblock IP 185.220.101.47 | **PASSED** | unblocked 185.220.101.47 |
| TC-256 | Functional Testing | Batch CSV | Func: Upload full 60-row sample_traffic.csv via UI | **PASSED** | Rows: 60 Threats: 38 BruteForce: 9 DDoS: 9 EncryptedMalware: 7 Normal: 22 P |
| TC-257 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #1 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-258 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #2 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-259 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #3 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-260 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #4 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-261 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #5 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-262 | Functional Testing | Batch CSV | Func: Upload custom 2-row CSV batch #6 | **PASSED** | Rows: 2 Threats: 1 DDoS: 1 Normal: 1 |
| TC-263 | Functional Testing | Batch CSV | Func: Export Flagged CSV button triggers download cleanly | **PASSED** | clicked |
| TC-264 | Functional Testing | REST API E2E | Func: Browser fetch GET /api/metrics returns HTTP 200 | **PASSED** | 200 |
| TC-265 | Functional Testing | REST API E2E | Func: Browser fetch GET /api/dashboard returns HTTP 200 | **PASSED** | 200 |
| TC-266 | Functional Testing | REST API E2E | Func: Browser fetch GET /api/sample-csv returns HTTP 200 | **PASSED** | 200 |
| TC-267 | Functional Testing | Event Feed | Func: Click threat feed row #1 updates Verdict card | **PASSED** | row 0 -> Normal |
| TC-268 | Functional Testing | Event Feed | Func: Click threat feed row #2 updates Verdict card | **PASSED** | row 1 -> Normal |
| TC-269 | Functional Testing | Event Feed | Func: Click threat feed row #3 updates Verdict card | **PASSED** | row 2 -> BruteForce |
| TC-270 | Functional Testing | ML Retraining | Func: Retrain Models UI button refreshes metrics cleanly | **PASSED** | retrained |
| TC-271 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Desktop 1440x900 loads without horizontal overflow | **PASSED** | no horizontal overflow |
| TC-272 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Desktop 1440x900 topbar brand badge visible | **PASSED** | badge visible |
| TC-273 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Desktop 1440x900 KPI cards visible | **PASSED** | 4 |
| TC-274 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Desktop 1440x900 canvases retain non-zero width | **PASSED** | canvas ok |
| TC-275 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Tablet 768x1024 loads without horizontal overflow | **PASSED** | no horizontal overflow |
| TC-276 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Tablet 768x1024 topbar brand badge visible | **PASSED** | badge visible |
| TC-277 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Tablet 768x1024 KPI cards visible | **PASSED** | 4 |
| TC-278 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Tablet 768x1024 canvases retain non-zero width | **PASSED** | canvas ok |
| TC-279 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Mobile 390x844 loads without horizontal overflow | **PASSED** | no horizontal overflow |
| TC-280 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Mobile 390x844 topbar brand badge visible | **PASSED** | badge visible |
| TC-281 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Mobile 390x844 KPI cards visible | **PASSED** | 4 |
| TC-282 | UI/UX Testing | Responsive Layout | UI/UX: Viewport Mobile 390x844 canvases retain non-zero width | **PASSED** | canvas ok |
| TC-283 | UI/UX Testing | Visual & Accessibility | UI/UX: Dark theme background applied on body | **PASSED** | dark bg |
| TC-284 | UI/UX Testing | Visual & Accessibility | UI/UX: Topbar uses sticky positioning | **PASSED** | 'sticky' |
| TC-285 | UI/UX Testing | Visual & Accessibility | UI/UX: Topbar z-index prevents overlap issues | **PASSED** | z-index ok |
| TC-286 | UI/UX Testing | Visual & Accessibility | UI/UX: Primary button cursor is pointer | **PASSED** | 'pointer' |
| TC-287 | UI/UX Testing | Visual & Accessibility | UI/UX: All 5 preset chip buttons are visible and clickable | **PASSED** | 5 |
| TC-288 | UI/UX Testing | Visual & Accessibility | UI/UX: Flow form displays 12 visible inputs/selects | **PASSED** | 12 |
| TC-289 | UI/UX Testing | Visual & Accessibility | UI/UX: Every visible flow form input is wrapped in descriptive label | **PASSED** | 12 |
| TC-290 | UI/UX Testing | Visual & Accessibility | UI/UX: HTML document lang attribute is set to en | **PASSED** | 'en' |
| TC-291 | UI/UX Testing | Visual & Accessibility | UI/UX: Viewport meta tag configured for mobile scaling | **PASSED** | viewport meta |
| TC-292 | UI/UX Testing | Visual & Accessibility | UI/UX: All 5 panels render visible rounded cards | **PASSED** | all panels visible |
| TC-293 | UI/UX Testing | Visual & Accessibility | UI/UX: Verdict score ring displays % format | **PASSED** | score ring % |
| TC-294 | UI/UX Testing | Visual & Accessibility | UI/UX: Model benchmark table has 5 header columns | **PASSED** | True |
| TC-295 | UI/UX Testing | Visual & Accessibility | UI/UX: Threat feed table headers stay sticky inside scroll container | **PASSED** | 'sticky' |
| TC-296 | UI/UX Testing | Visual & Accessibility | UI/UX: Threat feed table container limits height for clean scrolling | **PASSED** | max-height |
| TC-297 | UI/UX Testing | Visual & Accessibility | UI/UX: Export Flagged CSV starts disabled before upload | **PASSED** | disabled initially |
| TC-298 | UI/UX Testing | Visual & Accessibility | UI/UX: Manual IP input shows placeholder guidance | **PASSED** | placeholder ok |
| TC-299 | UI/UX Testing | Visual & Accessibility | UI/UX: All 5 TLS version options available in dropdown | **PASSED** | 5 |
| TC-300 | UI/UX Testing | Visual & Accessibility | UI/UX: Self-signed cert dropdown has Yes/No options | **PASSED** | 2 |
| TC-301 | UI/UX Testing | Visual & Accessibility | UI/UX: Zero severe console errors during page render | **PASSED** | complete |
| TC-302 | UI/UX Testing | Visual & Accessibility | UI/UX: Distribution bars have non-zero width visual tracks | **PASSED** | tracks visible |
| TC-303 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #1 | **PASSED** | pill-ok |
| TC-304 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #2 | **PASSED** | pill-ok |
| TC-305 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #3 | **PASSED** | pill-ok |
| TC-306 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #4 | **PASSED** | pill-ok |
| TC-307 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #5 | **PASSED** | pill-ok |
| TC-308 | UI/UX Testing | Visual Feedback | UI/UX: Normal verdict renders green accent color #6 | **PASSED** | pill-ok |
| TC-309 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #1 | **PASSED** | pill-danger |
| TC-310 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #2 | **PASSED** | pill-danger |
| TC-311 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #3 | **PASSED** | pill-danger |
| TC-312 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #4 | **PASSED** | pill-danger |
| TC-313 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #5 | **PASSED** | pill-danger |
| TC-314 | UI/UX Testing | Visual Feedback | UI/UX: DDoS verdict renders danger pill-danger class #6 | **PASSED** | pill-danger |
| TC-315 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #1 | **PASSED** | pill-warn |
| TC-316 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #2 | **PASSED** | pill-warn |
| TC-317 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #3 | **PASSED** | pill-warn |
| TC-318 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #4 | **PASSED** | pill-warn |
| TC-319 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #5 | **PASSED** | pill-warn |
| TC-320 | UI/UX Testing | Visual Feedback | UI/UX: PortScan verdict renders warning pill-warn class #6 | **PASSED** | pill-warn |
| TC-321 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (app.py) | **PASSED** | app.py ok |
| TC-322 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (ml_engine.py) | **PASSED** | ml_engine.py ok |
| TC-323 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (ids_ips.py) | **PASSED** | ids_ips.py ok |
| TC-324 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (requirements.txt) | **PASSED** | requirements.txt ok |
| TC-325 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (templates/index.html) | **PASSED** | templates/index.html ok |
| TC-326 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (static/style.css) | **PASSED** | static/style.css ok |
| TC-327 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (static/app.js) | **PASSED** | static/app.js ok |
| TC-328 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (models/ids_bundle.joblib) | **PASSED** | models/ids_bundle.joblib ok |
| TC-329 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (data/sample_traffic.csv) | **PASSED** | data/sample_traffic.csv ok |
| TC-330 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (tests/test_ids_ips.py) | **PASSED** | tests/test_ids_ips.py ok |
| TC-331 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (scripts/build_pages.py) | **PASSED** | scripts/build_pages.py ok |
| TC-332 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (scripts/publish_pages_reports.py) | **PASSED** | scripts/publish_pages_reports.py ok |
| TC-333 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (.github/workflows/security-review.yml) | **PASSED** | .github/workflows/security-review.yml ok |
| TC-334 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (.github/workflows/deploy-and-test.yml) | **PASSED** | .github/workflows/deploy-and-test.yml ok |
| TC-335 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (.github/workflows/android-e2e.yml) | **PASSED** | .github/workflows/android-e2e.yml ok |
| TC-336 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (.github/workflows/deploy-reports.yml) | **PASSED** | .github/workflows/deploy-reports.yml ok |
| TC-337 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (mobile_appium_nodejs/package.json) | **PASSED** | mobile_appium_nodejs/package.json ok |
| TC-338 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (mobile_appium_nodejs/wdio.conf.js) | **PASSED** | mobile_appium_nodejs/wdio.conf.js ok |
| TC-339 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (mobile_appium_nodejs/tests/ids_ips_mobile.e2e.js) | **PASSED** | mobile_appium_nodejs/tests/ids_ips_mobile.e2e.js ok |
| TC-340 | Deployable Status Testing | Artifact Presence | Deploy: Required file exists (mobile_appium_nodejs/reporting/excelReporter.js) | **PASSED** | mobile_appium_nodejs/reporting/excelReporter.js ok |
| TC-341 | Deployable Status Testing | GitHub Pages Build | Deploy: build_pages.py generates dist/index.html | **PASSED** | index.html ok |
| TC-342 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/.nojekyll present for Pages assets | **PASSED** | .nojekyll ok |
| TC-343 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/index.html injects __STATIC_PAGES_MODE__ | **PASSED** | flag present |
| TC-344 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/index.html uses relative static/style.css | **PASSED** | relative css |
| TC-345 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/index.html uses relative static/app.js | **PASSED** | relative js |
| TC-346 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/static/app.js copied intact | **PASSED** | app.js copied |
| TC-347 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/static/style.css copied intact | **PASSED** | style.css copied |
| TC-348 | Deployable Status Testing | GitHub Pages Build | Deploy: dist/data/sample_traffic.csv bundled | **PASSED** | csv bundled |
| TC-349 | Deployable Status Testing | Node.js Appium | Deploy: mobile_appium_nodejs package.json defines test:mobile script | **PASSED** | script present |
| TC-350 | Deployable Status Testing | Node.js Appium | Deploy: mobile_appium_nodejs includes webdriverio dependency | **PASSED** | wdio present |
| TC-351 | Deployable Status Testing | Node.js Appium | Deploy: mobile_appium_nodejs includes appium dependency | **PASSED** | appium present |
| TC-352 | Deployable Status Testing | Node.js Appium | Deploy: mobile_appium_nodejs includes exceljs dependency | **PASSED** | exceljs present |
| TC-353 | Deployable Status Testing | Node.js Appium | Deploy: mobile_appium_nodejs spec defines 300 mobile tests | **PASSED** | 300 mobile suite |
| TC-354 | Deployable Status Testing | Node.js Appium | Deploy: GitHub remote origin configured in .git | **PASSED** | origin ok |
| TC-355 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint / responds HTTP 200 < 2s | **PASSED** | HTTP 200 (16.32ms) |
| TC-356 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint /api/metrics responds HTTP 200 < 2s | **PASSED** | HTTP 200 (4.57ms) |
| TC-357 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint /api/dashboard responds HTTP 200 < 2s | **PASSED** | HTTP 200 (5.4ms) |
| TC-358 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint /api/sample-csv responds HTTP 200 < 2s | **PASSED** | HTTP 200 (5.12ms) |
| TC-359 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint /static/style.css responds HTTP 200 < 2s | **PASSED** | HTTP 200 (14.93ms) |
| TC-360 | Deployable Status Testing | Health & SLA | Deploy: Live endpoint /static/app.js responds HTTP 200 < 2s | **PASSED** | HTTP 200 (7.48ms) |
