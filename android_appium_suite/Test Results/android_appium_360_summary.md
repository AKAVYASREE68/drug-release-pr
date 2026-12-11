# Android Appium 360-Case QA Summary & Deployable Status

- **Executed At:** 2026-12-11 22:52:37
- **Execution Mode:** `verify-local`
- **Target Device:** `emulator-5554` (Android `14`)
- **Total Unique Test Cases:** **360**
- **Passed:** **150** | **Failed:** **0** | **Skipped:** **210**
- **Android Deployable Status:** **READY FOR ANDROID CI EXECUTION (150/150 local Unit/Validation/Deployable checks passed; 210 device-dependent Appium cases skipped because no local Android Emulator/Appium server is attached)**

## Category Breakdown

| Category | Total | Passed | Failed | Skipped | Pass Rate | Avg (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mobile Unit Testing | 70 | 70 | 0 | 0 | 100.0% | 3.79 |
| Mobile Validation Testing | 70 | 40 | 0 | 30 | 57.14% | 0.02 |
| Mobile Functional Testing | 130 | 0 | 0 | 130 | 0.0% | 0.0 |
| Mobile UI/UX Testing | 50 | 0 | 0 | 50 | 0.0% | 0.0 |
| Android Deployable Status Testing | 40 | 40 | 0 | 0 | 100.0% | 1.49 |

## Complete 360 Mobile Test Cases Register (AND-001 to AND-360)

| ID | Category | Sub-Module | Test Name | Status | Observed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| AND-001 | Mobile Unit Testing | Android POM | Mobile Unit: Locator HEADING defined as valid tuple | **PASSED** | css selector:header.topbar h1 |
| AND-002 | Mobile Unit Testing | Android POM | Mobile Unit: Locator KPI_ACCURACY defined as valid tuple | **PASSED** | id:kpi-accuracy |
| AND-003 | Mobile Unit Testing | Android POM | Mobile Unit: Locator KPI_FLOWS defined as valid tuple | **PASSED** | id:kpi-flows |
| AND-004 | Mobile Unit Testing | Android POM | Mobile Unit: Locator FLOW_SUBMIT defined as valid tuple | **PASSED** | css selector:#flow-form button[type='submit'] |
| AND-005 | Mobile Unit Testing | Android POM | Mobile Unit: Locator VERDICT_LABEL defined as valid tuple | **PASSED** | id:verdict-label |
| AND-006 | Mobile Unit Testing | Android POM | Mobile Unit: Locator VERDICT_ACTION defined as valid tuple | **PASSED** | id:verdict-action |
| AND-007 | Mobile Unit Testing | Android POM | Mobile Unit: Locator BTN_BURST defined as valid tuple | **PASSED** | id:btn-burst |
| AND-008 | Mobile Unit Testing | Android POM | Mobile Unit: Locator BTN_STREAM defined as valid tuple | **PASSED** | id:btn-stream |
| AND-009 | Mobile Unit Testing | Android POM | Mobile Unit: Locator MANUAL_IP_INPUT defined as valid tuple | **PASSED** | id:manual-ip-input |
| AND-010 | Mobile Unit Testing | Android POM | Mobile Unit: Locator BLOCKLIST_BOX defined as valid tuple | **PASSED** | id:blocklist-container |
| AND-011 | Mobile Unit Testing | Appium Config | Mobile Unit: Default Appium server URL resolves cleanly | **PASSED** | http://127.0.0.1:4723 |
| AND-012 | Mobile Unit Testing | Appium Config | Mobile Unit: Default Android device name non-empty | **PASSED** | emulator-5554 |
| AND-013 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for empty | **PASSED** | entropy=0.0 |
| AND-014 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for repeat | **PASSED** | entropy=-0.0 |
| AND-015 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for balanced | **PASSED** | entropy=1.0 |
| AND-016 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for github | **PASSED** | entropy=3.522 |
| AND-017 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for microsoft | **PASSED** | entropy=3.293 |
| AND-018 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for dga_1 | **PASSED** | entropy=4.518 |
| AND-019 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for dga_2 | **PASSED** | entropy=4.414 |
| AND-020 | Mobile Unit Testing | TLS Entropy | Mobile Unit: SNI entropy for dga_3 | **PASSED** | entropy=4.812 |
| AND-021 | Mobile Unit Testing | Dataset | Mobile Unit: Synthetic generator creates 250 flows | **PASSED** | 250 |
| AND-022 | Mobile Unit Testing | Dataset | Mobile Unit: All 18 feature columns present | **PASSED** | 18 ok |
| AND-023 | Mobile Unit Testing | Dataset | Mobile Unit: All 5 attack classes represented | **PASSED** | 5 ok |
| AND-024 | Mobile Unit Testing | Dataset | Mobile Unit: Zero missing values in dataset | **PASSED** | 0 NaN |
| AND-025 | Mobile Unit Testing | Signatures | Mobile Unit: SYN flood rule SIG-DDOS-001 | **PASSED** | matched SIG-DDOS-001 |
| AND-026 | Mobile Unit Testing | Signatures | Mobile Unit: Port scan rule SIG-SCAN-002 | **PASSED** | matched SIG-SCAN-002 |
| AND-027 | Mobile Unit Testing | Signatures | Mobile Unit: Brute force SSH SIG-BRUTE-003 | **PASSED** | matched SIG-BRUTE-003 |
| AND-028 | Mobile Unit Testing | Signatures | Mobile Unit: Brute force RDP SIG-BRUTE-003 | **PASSED** | matched SIG-BRUTE-003 |
| AND-029 | Mobile Unit Testing | Signatures | Mobile Unit: High JA3 risk SIG-TLS-004B | **PASSED** | matched SIG-TLS-004B |
| AND-030 | Mobile Unit Testing | Signatures | Mobile Unit: Legacy TLS 1.0 SIG-TLS-005 | **PASSED** | matched SIG-TLS-005 |
| AND-031 | Mobile Unit Testing | Signatures | Mobile Unit: Legacy TLS 1.1 SIG-TLS-005 | **PASSED** | matched SIG-TLS-005 |
| AND-032 | Mobile Unit Testing | Signatures | Mobile Unit: Self-signed + DGA SIG-TLS-006 | **PASSED** | matched SIG-TLS-006 |
| AND-033 | Mobile Unit Testing | Signatures | Mobile Unit: Blacklisted JA3 #1 | **PASSED** | SIG-TLS-004 |
| AND-034 | Mobile Unit Testing | Signatures | Mobile Unit: Blacklisted JA3 #2 | **PASSED** | SIG-TLS-004 |
| AND-035 | Mobile Unit Testing | Signatures | Mobile Unit: Blacklisted JA3 #3 | **PASSED** | SIG-TLS-004 |
| AND-036 | Mobile Unit Testing | Signatures | Mobile Unit: Blacklisted JA3 #4 | **PASSED** | SIG-TLS-004 |
| AND-037 | Mobile Unit Testing | TLS Analyzer | Mobile Unit: TLS protocol label for v0.0 | **PASSED** | Plaintext / Non-TLS |
| AND-038 | Mobile Unit Testing | TLS Analyzer | Mobile Unit: TLS protocol label for v1.0 | **PASSED** | Deprecated TLS 1.0 |
| AND-039 | Mobile Unit Testing | TLS Analyzer | Mobile Unit: TLS protocol label for v1.2 | **PASSED** | TLS 1.2 |
| AND-040 | Mobile Unit Testing | TLS Analyzer | Mobile Unit: TLS protocol label for v1.3 | **PASSED** | TLS 1.3 |
| AND-041 | Mobile Unit Testing | ML Engine | Mobile Unit: predict_flow classifies normal_https | **PASSED** | Normal |
| AND-042 | Mobile Unit Testing | ML Engine | Mobile Unit: predict_flow classifies ddos_flood | **PASSED** | DDoS |
| AND-043 | Mobile Unit Testing | ML Engine | Mobile Unit: predict_flow classifies brute_force | **PASSED** | BruteForce |
| AND-044 | Mobile Unit Testing | ML Engine | Mobile Unit: predict_flow classifies port_scan | **PASSED** | PortScan |
| AND-045 | Mobile Unit Testing | ML Engine | Mobile Unit: predict_flow classifies encrypted_c2 | **PASSED** | EncryptedMalware |
| AND-046 | Mobile Unit Testing | IPS Manager | Mobile Unit: Seed initializes 5 mobile dashboard events | **PASSED** | 5 events |
| AND-047 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.10 | **PASSED** | blocked 10.55.0.10 |
| AND-048 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.11 | **PASSED** | blocked 10.55.0.11 |
| AND-049 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.12 | **PASSED** | blocked 10.55.0.12 |
| AND-050 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.13 | **PASSED** | blocked 10.55.0.13 |
| AND-051 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.14 | **PASSED** | blocked 10.55.0.14 |
| AND-052 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.15 | **PASSED** | blocked 10.55.0.15 |
| AND-053 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.16 | **PASSED** | blocked 10.55.0.16 |
| AND-054 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.17 | **PASSED** | blocked 10.55.0.17 |
| AND-055 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.18 | **PASSED** | blocked 10.55.0.18 |
| AND-056 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.19 | **PASSED** | blocked 10.55.0.19 |
| AND-057 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.20 | **PASSED** | blocked 10.55.0.20 |
| AND-058 | Mobile Unit Testing | IPS Manager | Mobile Unit: Block & verify policy for 10.55.0.21 | **PASSED** | blocked 10.55.0.21 |
| AND-059 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.10 | **PASSED** | Unblocked |
| AND-060 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.11 | **PASSED** | Unblocked |
| AND-061 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.12 | **PASSED** | Unblocked |
| AND-062 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.13 | **PASSED** | Unblocked |
| AND-063 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.14 | **PASSED** | Unblocked |
| AND-064 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.15 | **PASSED** | Unblocked |
| AND-065 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.16 | **PASSED** | Unblocked |
| AND-066 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.17 | **PASSED** | Unblocked |
| AND-067 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.18 | **PASSED** | Unblocked |
| AND-068 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.19 | **PASSED** | Unblocked |
| AND-069 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.20 | **PASSED** | Unblocked |
| AND-070 | Mobile Unit Testing | IPS Manager | Mobile Unit: Unblock & clear 10.55.0.21 | **PASSED** | Unblocked |
| AND-071 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp negative duration_ms | **PASSED** | duration_ms=1.0 |
| AND-072 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp zero duration_ms | **PASSED** | duration_ms=1.0 |
| AND-073 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp negative packet_count | **PASSED** | packet_count=1.0 |
| AND-074 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp zero packet_count | **PASSED** | packet_count=1.0 |
| AND-075 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp JA3 risk > 1.0 | **PASSED** | ja3_risk_score=1.0 |
| AND-076 | Mobile Validation Testing | Payload Normalization | Mobile Val: Clamp JA3 risk < 0.0 | **PASSED** | ja3_risk_score=0.0 |
| AND-077 | Mobile Validation Testing | Payload Normalization | Mobile Val: Derive byte_count | **PASSED** | byte_count=6000.0 |
| AND-078 | Mobile Validation Testing | Payload Normalization | Mobile Val: Derive mean_packet_size | **PASSED** | mean_packet_size=300.0 |
| AND-079 | Mobile Validation Testing | Payload Normalization | Mobile Val: Derive packets_per_sec | **PASSED** | packets_per_sec=80.0 |
| AND-080 | Mobile Validation Testing | Payload Normalization | Mobile Val: Derive bytes_per_sec | **PASSED** | bytes_per_sec=4000.0 |
| AND-081 | Mobile Validation Testing | Payload Normalization | Mobile Val: Default src_ip | **PASSED** | src_ip=192.168.1.100 |
| AND-082 | Mobile Validation Testing | Payload Normalization | Mobile Val: Default dst_ip | **PASSED** | dst_ip=10.0.0.15 |
| AND-083 | Mobile Validation Testing | Payload Normalization | Mobile Val: Default dst_port | **PASSED** | dst_port=443 |
| AND-084 | Mobile Validation Testing | Payload Normalization | Mobile Val: Default tls_version_num | **PASSED** | tls_version_num=1.3 |
| AND-085 | Mobile Validation Testing | Payload Normalization | Mobile Val: Default cipher_strength_bits | **PASSED** | cipher_strength_bits=256 |
| AND-086 | Mobile Validation Testing | Payload Normalization | Mobile Val: Strip SNI whitespace | **PASSED** | sni=mobile.api.org |
| AND-087 | Mobile Validation Testing | Payload Normalization | Mobile Val: Lowercase JA3 hash | **PASSED** | ja3_hash=abcdef1234 |
| AND-088 | Mobile Validation Testing | Payload Normalization | Mobile Val: Auto-calc SNI entropy | **PASSED** | sni_entropy=1.0 |
| AND-089 | Mobile Validation Testing | Payload Normalization | Mobile Val: Preserve explicit SNI entropy | **PASSED** | sni_entropy=3.4 |
| AND-090 | Mobile Validation Testing | Payload Normalization | Mobile Val: Coerce dst_port int | **PASSED** | dst_port=8443 |
| AND-091 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.0 | **PASSED** | ja3_risk=0.0 |
| AND-092 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.05 | **PASSED** | ja3_risk=0.05 |
| AND-093 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.1 | **PASSED** | ja3_risk=0.1 |
| AND-094 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.15 | **PASSED** | ja3_risk=0.15 |
| AND-095 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.2 | **PASSED** | ja3_risk=0.2 |
| AND-096 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.25 | **PASSED** | ja3_risk=0.25 |
| AND-097 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.3 | **PASSED** | ja3_risk=0.3 |
| AND-098 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.35 | **PASSED** | ja3_risk=0.35 |
| AND-099 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.4 | **PASSED** | ja3_risk=0.4 |
| AND-100 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.45 | **PASSED** | ja3_risk=0.45 |
| AND-101 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.5 | **PASSED** | ja3_risk=0.5 |
| AND-102 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.55 | **PASSED** | ja3_risk=0.55 |
| AND-103 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.6 | **PASSED** | ja3_risk=0.6 |
| AND-104 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.65 | **PASSED** | ja3_risk=0.65 |
| AND-105 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.7 | **PASSED** | ja3_risk=0.7 |
| AND-106 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.75 | **PASSED** | ja3_risk=0.75 |
| AND-107 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.8 | **PASSED** | ja3_risk=0.8 |
| AND-108 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.85 | **PASSED** | ja3_risk=0.85 |
| AND-109 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.9 | **PASSED** | ja3_risk=0.9 |
| AND-110 | Mobile Validation Testing | JA3 Bounds | Mobile Val: JA3 boundary score 0.95 | **PASSED** | ja3_risk=0.95 |
| AND-111 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: src_ip required | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-112 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: dst_port min 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-113 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: dst_port max 65535 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-114 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: duration_ms min 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-115 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: packet_count min 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-116 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: mean_packet_size min 20 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-117 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: syn_flag_ratio min 0 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-118 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: syn_flag_ratio max 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-119 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: failed_auth_count min 0 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-120 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: unique_dst_ports min 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-121 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: ja3_risk_score min 0 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-122 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: ja3_risk_score max 1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-123 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: manual_ip required | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-124 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: csv_input accept .csv | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-125 | Mobile Validation Testing | Mobile Form Constraints | Mobile Val: csv_input required | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-126 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-127 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-128 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-129 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-130 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-131 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-132 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-133 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-134 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-135 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-136 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #11 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-137 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #12 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-138 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #13 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-139 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #14 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-140 | Mobile Validation Testing | Empty Input Guard | Mobile Val: Empty IP guard check #15 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-141 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset normal_https (classification) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-142 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset normal_https (ips_action) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-143 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset normal_https (explainability) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-144 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset ddos_flood (classification) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-145 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset ddos_flood (ips_action) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-146 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset ddos_flood (explainability) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-147 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset brute_force (classification) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-148 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset brute_force (ips_action) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-149 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset brute_force (explainability) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-150 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset port_scan (classification) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-151 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset port_scan (ips_action) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-152 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset port_scan (explainability) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-153 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset encrypted_c2 (classification) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-154 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset encrypted_c2 (ips_action) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-155 | Mobile Functional Testing | Attack Presets | Mobile Func: Preset encrypted_c2 (explainability) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-156 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #1 (10.40.1.10) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-157 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #2 (10.40.1.11) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-158 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #3 (10.40.1.12) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-159 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #4 (10.40.1.13) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-160 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #5 (10.40.1.14) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-161 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #6 (10.40.1.15) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-162 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #7 (10.40.1.16) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-163 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #8 (10.40.1.17) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-164 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #9 (10.40.1.18) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-165 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #10 (10.40.1.19) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-166 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #11 (10.40.1.20) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-167 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #12 (10.40.1.21) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-168 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #13 (10.40.1.22) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-169 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #14 (10.40.1.23) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-170 | Mobile Functional Testing | Normal Mobile Flow | Mobile Func: Normal E2E #15 (10.40.1.24) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-171 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #1 (185.220.41.10) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-172 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #2 (185.220.41.11) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-173 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #3 (185.220.41.12) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-174 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #4 (185.220.41.13) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-175 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #5 (185.220.41.14) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-176 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #6 (185.220.41.15) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-177 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #7 (185.220.41.16) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-178 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #8 (185.220.41.17) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-179 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #9 (185.220.41.18) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-180 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #10 (185.220.41.19) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-181 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #11 (185.220.41.20) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-182 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #12 (185.220.41.21) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-183 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #13 (185.220.41.22) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-184 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #14 (185.220.41.23) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-185 | Mobile Functional Testing | DDoS Mobile Flow | Mobile Func: DDoS E2E #15 (185.220.41.24) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-186 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #1 (45.155.41.10) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-187 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #2 (45.155.41.11) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-188 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #3 (45.155.41.12) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-189 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #4 (45.155.41.13) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-190 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #5 (45.155.41.14) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-191 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #6 (45.155.41.15) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-192 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #7 (45.155.41.16) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-193 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #8 (45.155.41.17) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-194 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #9 (45.155.41.18) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-195 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #10 (45.155.41.19) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-196 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #11 (45.155.41.20) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-197 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #12 (45.155.41.21) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-198 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #13 (45.155.41.22) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-199 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #14 (45.155.41.23) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-200 | Mobile Functional Testing | BruteForce Mobile Flow | Mobile Func: BruteForce E2E #15 (45.155.41.24) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-201 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #1 (91.240.41.10) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-202 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #2 (91.240.41.11) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-203 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #3 (91.240.41.12) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-204 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #4 (91.240.41.13) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-205 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #5 (91.240.41.14) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-206 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #6 (91.240.41.15) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-207 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #7 (91.240.41.16) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-208 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #8 (91.240.41.17) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-209 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #9 (91.240.41.18) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-210 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #10 (91.240.41.19) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-211 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #11 (91.240.41.20) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-212 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #12 (91.240.41.21) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-213 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #13 (91.240.41.22) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-214 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #14 (91.240.41.23) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-215 | Mobile Functional Testing | PortScan Mobile Flow | Mobile Func: PortScan E2E #15 (91.240.41.24) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-216 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #1 (192.168.41.10) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-217 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #2 (192.168.41.11) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-218 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #3 (192.168.41.12) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-219 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #4 (192.168.41.13) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-220 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #5 (192.168.41.14) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-221 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #6 (192.168.41.15) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-222 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #7 (192.168.41.16) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-223 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #8 (192.168.41.17) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-224 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #9 (192.168.41.18) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-225 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #10 (192.168.41.19) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-226 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #11 (192.168.41.20) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-227 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #12 (192.168.41.21) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-228 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #13 (192.168.41.22) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-229 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #14 (192.168.41.23) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-230 | Mobile Functional Testing | EncryptedMalware Mobile Flow | Mobile Func: EncryptedMalware E2E #15 (192.168.41.24) | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-231 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-232 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-233 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-234 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-235 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-236 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-237 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-238 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-239 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-240 | Mobile Functional Testing | Mobile Live Burst | Mobile Func: Burst 5 flows #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-241 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-242 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-243 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-244 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-245 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-246 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-247 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-248 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-249 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-250 | Mobile Functional Testing | Mobile Stream | Mobile Func: Stream toggle cycle #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-251 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.20 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-252 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.20 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-253 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.21 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-254 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.21 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-255 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.22 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-256 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.22 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-257 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.23 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-258 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.23 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-259 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.24 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-260 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.24 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-261 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.25 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-262 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.25 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-263 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.26 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-264 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.26 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-265 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.27 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-266 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.27 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-267 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.28 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-268 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.28 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-269 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Block IP 198.51.100.29 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-270 | Mobile Functional Testing | Mobile IPS Blocklist | Mobile Func: Unblock IP 198.51.100.29 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-271 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Heading visible on Android viewport | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-272 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Subtitle describes Encrypted TLS | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-273 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Brand badge visible | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-274 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Zero horizontal overflow on Android screen | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-275 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Accuracy KPI displays % | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-276 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: PRF KPI displays 3 % values | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-277 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Latency KPI displays ms | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-278 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Model chart canvas non-zero | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-279 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Feature chart canvas non-zero | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-280 | Mobile UI/UX Testing | Layout & Charts | Mobile UI/UX: Model table renders 5 rows | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-281 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-282 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-283 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-284 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-285 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-286 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-287 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-288 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-289 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-290 | Mobile UI/UX Testing | Touch Gestures | Mobile UI/UX: Touch swipe down/up cycle #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-291 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-292 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-293 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-294 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-295 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-296 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-297 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-298 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-299 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-300 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: Normal verdict green pill-ok #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-301 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #1 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-302 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #2 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-303 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #3 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-304 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #4 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-305 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #5 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-306 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #6 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-307 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #7 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-308 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #8 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-309 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #9 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-310 | Mobile UI/UX Testing | Visual Feedback | Mobile UI/UX: DDoS verdict danger pill-danger #10 | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-311 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #1 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-312 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #2 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-313 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #3 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-314 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #4 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-315 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #5 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-316 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #6 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-317 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #7 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-318 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #8 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-319 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #9 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-320 | Mobile UI/UX Testing | Responsive Controls | Mobile UI/UX: Preset chip #10 clickable on mobile | **SKIPPED** | Skipped in --verify-local mode (no local Android Emulator / Appium server a |
| AND-321 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/config.py) | **PASSED** | ok |
| AND-322 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/driver_factory.py) | **PASSED** | ok |
| AND-323 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/requirements.txt) | **PASSED** | ok |
| AND-324 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/pages/base_mobile_page.py) | **PASSED** | ok |
| AND-325 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/pages/ids_ips_mobile_page.py) | **PASSED** | ok |
| AND-326 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/run_360_android_appium_suite.py) | **PASSED** | ok |
| AND-327 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (android_appium_suite/README.md) | **PASSED** | ok |
| AND-328 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/package.json) | **PASSED** | ok |
| AND-329 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/wdio.conf.js) | **PASSED** | ok |
| AND-330 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/pages/BaseMobilePage.js) | **PASSED** | ok |
| AND-331 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/pages/IdsIpsMobilePage.js) | **PASSED** | ok |
| AND-332 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/tests/ids_ips_mobile.e2e.js) | **PASSED** | ok |
| AND-333 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/reporting/excelReporter.js) | **PASSED** | ok |
| AND-334 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (mobile_appium_nodejs/README.md) | **PASSED** | ok |
| AND-335 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (.github/workflows/android-e2e.yml) | **PASSED** | ok |
| AND-336 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (.github/workflows/deploy-reports.yml) | **PASSED** | ok |
| AND-337 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (scripts/build_pages.py) | **PASSED** | ok |
| AND-338 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (scripts/publish_pages_reports.py) | **PASSED** | ok |
| AND-339 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (models/ids_bundle.joblib) | **PASSED** | ok |
| AND-340 | Android Deployable Status Testing | Suite & CI Artifacts | Android Deploy: File exists (data/sample_traffic.csv) | **PASSED** | ok |
| AND-341 | Android Deployable Status Testing | Pages Mobile App | Android Deploy: Static dist/index.html built for mobile WebView | **PASSED** | ok |
| AND-342 | Android Deployable Status Testing | Pages Mobile App | Android Deploy: Static mode enabled for offline/Pages mobile client | **PASSED** | ok |
| AND-343 | Android Deployable Status Testing | Pages Mobile App | Android Deploy: Mobile viewport meta tag in static HTML | **PASSED** | ok |
| AND-344 | Android Deployable Status Testing | Pages Mobile App | Android Deploy: Relative static/app.js path works on GitHub Pages | **PASSED** | ok |
| AND-345 | Android Deployable Status Testing | Pages Mobile App | Android Deploy: Relative static/style.css path works on GitHub Pages | **PASSED** | ok |
| AND-346 | Android Deployable Status Testing | Report Hosting | Android Deploy: reports/latest/execution-report.html generated | **PASSED** | ok |
| AND-347 | Android Deployable Status Testing | Report Hosting | Android Deploy: reports/history/build-001/ archived | **PASSED** | ok |
| AND-348 | Android Deployable Status Testing | Report Hosting | Android Deploy: reports/index.html build browser generated | **PASSED** | ok |
| AND-349 | Android Deployable Status Testing | CI Workflows | Android Deploy: android-e2e.yml configures Android Emulator API 34 | **PASSED** | ok |
| AND-350 | Android Deployable Status Testing | CI Workflows | Android Deploy: android-e2e.yml installs uiautomator2 driver | **PASSED** | ok |
| AND-351 | Android Deployable Status Testing | CI Workflows | Android Deploy: android-e2e.yml uploads artifacts even on failure | **PASSED** | ok |
| AND-352 | Android Deployable Status Testing | CI Workflows | Android Deploy: deploy-reports.yml triggers on workflow_run completion | **PASSED** | ok |
| AND-353 | Android Deployable Status Testing | CI Workflows | Android Deploy: deploy-reports.yml deploys via actions/deploy-pages@v4 | **PASSED** | ok |
| AND-354 | Android Deployable Status Testing | Node.js Appium | Android Deploy: Node.js Appium package includes webdriverio | **PASSED** | ok |
| AND-355 | Android Deployable Status Testing | Node.js Appium | Android Deploy: Node.js Appium package includes appium | **PASSED** | ok |
| AND-356 | Android Deployable Status Testing | Node.js Appium | Android Deploy: Node.js Appium package includes exceljs | **PASSED** | ok |
| AND-357 | Android Deployable Status Testing | Node.js Appium | Android Deploy: wdio.conf.js sets Android UiAutomator2 | **PASSED** | ok |
| AND-358 | Android Deployable Status Testing | Node.js Appium | Android Deploy: wdio.conf.js calls generateMobileExcelReport | **PASSED** | ok |
| AND-359 | Android Deployable Status Testing | Config | Android Deploy: Target web URL configured cleanly | **PASSED** | https://akavyasree68.github.io/drug-release-pr/ |
| AND-360 | Android Deployable Status Testing | Config | Android Deploy: Appium timeout >= 15s | **PASSED** | 20s |
