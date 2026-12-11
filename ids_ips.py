"""Signature-based detection, TLS metadata analyzer, and Intelligent IPS engine."""

from __future__ import annotations

from collections import Counter, deque
import ipaddress
import math
import random
import threading
import time
from typing import Any

from ml_engine import calculate_shannon_entropy, predict_batch, predict_flow

KNOWN_MALICIOUS_JA3 = {
    "e7d705a3286e19ea42f587b344ee6865": ("Trickbot/CobaltStrike TLS Profile", 0.94),
    "6734f37431670b3ab4292b8f60f29984": ("Dridex Encrypted C2 Beacon", 0.91),
    "51c64c77e60f3980eea90869b68c58a8": ("Metasploit Meterpreter HTTPS", 0.89),
    "a0e9f5d64349fb13191bc781f81f42e1": ("Tor/Proxy Automated Scanner", 0.78),
}

TRAFFIC_PRESETS: dict[str, dict[str, Any]] = {
    "normal_https": {
        "name": "Normal HTTPS Session",
        "src_ip": "192.168.10.24",
        "dst_ip": "104.18.21.42",
        "sni": "api.enterprise-portal.com",
        "ja3_hash": "773906b0efdefa24a7f2b8eb6985bf37",
        "duration_ms": 1350,
        "packet_count": 26,
        "byte_count": 17680,
        "packets_per_sec": 19.3,
        "bytes_per_sec": 13096,
        "mean_packet_size": 680,
        "iat_std_ms": 38.0,
        "syn_flag_ratio": 0.08,
        "ack_flag_ratio": 0.88,
        "failed_auth_count": 0,
        "unique_dst_ports": 1,
        "dst_port": 443,
        "tls_version_num": 1.3,
        "cipher_strength_bits": 256,
        "sni_entropy": 2.84,
        "is_self_signed_cert": 0,
        "ja3_risk_score": 0.05,
        "upload_download_ratio": 0.28,
    },
    "ddos_flood": {
        "name": "DDoS SYN Flood",
        "src_ip": "185.220.101.47",
        "dst_ip": "10.0.0.15",
        "sni": "",
        "ja3_hash": "",
        "duration_ms": 310,
        "packet_count": 1240,
        "byte_count": 99200,
        "packets_per_sec": 4000.0,
        "bytes_per_sec": 320000.0,
        "mean_packet_size": 80,
        "iat_std_ms": 0.8,
        "syn_flag_ratio": 0.94,
        "ack_flag_ratio": 0.05,
        "failed_auth_count": 0,
        "unique_dst_ports": 1,
        "dst_port": 443,
        "tls_version_num": 1.2,
        "cipher_strength_bits": 128,
        "sni_entropy": 2.4,
        "is_self_signed_cert": 0,
        "ja3_risk_score": 0.45,
        "upload_download_ratio": 6.8,
    },
    "brute_force": {
        "name": "SSH Credential Brute Force",
        "src_ip": "45.155.205.91",
        "dst_ip": "10.0.2.8",
        "sni": "",
        "ja3_hash": "",
        "duration_ms": 2100,
        "packet_count": 48,
        "byte_count": 10560,
        "packets_per_sec": 22.8,
        "bytes_per_sec": 5028.0,
        "mean_packet_size": 220,
        "iat_std_ms": 24.0,
        "syn_flag_ratio": 0.25,
        "ack_flag_ratio": 0.70,
        "failed_auth_count": 18,
        "unique_dst_ports": 1,
        "dst_port": 22,
        "tls_version_num": 0.0,
        "cipher_strength_bits": 0,
        "sni_entropy": 0.0,
        "is_self_signed_cert": 0,
        "ja3_risk_score": 0.15,
        "upload_download_ratio": 1.6,
    },
    "port_scan": {
        "name": "Stealth Port Scan",
        "src_ip": "91.240.118.172",
        "dst_ip": "10.0.0.10",
        "sni": "",
        "ja3_hash": "",
        "duration_ms": 260,
        "packet_count": 82,
        "byte_count": 4920,
        "packets_per_sec": 315.4,
        "bytes_per_sec": 18923.0,
        "mean_packet_size": 60,
        "iat_std_ms": 3.1,
        "syn_flag_ratio": 0.92,
        "ack_flag_ratio": 0.08,
        "failed_auth_count": 0,
        "unique_dst_ports": 64,
        "dst_port": 8080,
        "tls_version_num": 0.0,
        "cipher_strength_bits": 0,
        "sni_entropy": 0.0,
        "is_self_signed_cert": 0,
        "ja3_risk_score": 0.20,
        "upload_download_ratio": 4.2,
    },
    "encrypted_c2": {
        "name": "Encrypted TLS C2 Beacon",
        "src_ip": "192.168.10.88",
        "dst_ip": "198.51.100.77",
        "sni": "xk9q2m7p8z4v1n0a3c.cdn-sync.biz",
        "ja3_hash": "e7d705a3286e19ea42f587b344ee6865",
        "duration_ms": 3800,
        "packet_count": 58,
        "byte_count": 29580,
        "packets_per_sec": 15.2,
        "bytes_per_sec": 7784.0,
        "mean_packet_size": 510,
        "iat_std_ms": 11.5,
        "syn_flag_ratio": 0.12,
        "ack_flag_ratio": 0.84,
        "failed_auth_count": 1,
        "unique_dst_ports": 2,
        "dst_port": 8443,
        "tls_version_num": 1.1,
        "cipher_strength_bits": 128,
        "sni_entropy": 4.18,
        "is_self_signed_cert": 1,
        "ja3_risk_score": 0.94,
        "upload_download_ratio": 3.5,
    },
}


def _finite_float(val: Any, default: float) -> float:
    if val is None or val == "":
        return default
    num = float(val)
    if not math.isfinite(num):
        raise ValueError("Numeric field must be finite")
    return num


def _valid_ip(raw: Any, default: str) -> str:
    txt = str(raw or "").strip() or default
    try:
        return str(ipaddress.ip_address(txt))
    except ValueError:
        return default


def normalize_flow_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Coerce incoming flow metadata and derive missing rate/entropy fields cleanly."""
    data = dict(payload)
    duration_ms = max(_finite_float(data.get("duration_ms"), 1000.0), 1.0)
    packet_count = max(_finite_float(data.get("packet_count"), 20.0), 1.0)
    mean_packet_size = _finite_float(data.get("mean_packet_size"), 0.0)
    byte_count = _finite_float(data.get("byte_count"), 0.0)

    if byte_count <= 0 and mean_packet_size > 0:
        byte_count = packet_count * mean_packet_size
    elif mean_packet_size <= 0 and byte_count > 0:
        mean_packet_size = byte_count / packet_count

    duration_sec = duration_ms / 1000.0
    pps_raw = data.get("packets_per_sec")
    bps_raw = data.get("bytes_per_sec")
    packets_per_sec = _finite_float(pps_raw, packet_count / duration_sec) if pps_raw not in (None, "", 0, "0") else (packet_count / duration_sec)
    bytes_per_sec = _finite_float(bps_raw, byte_count / duration_sec) if bps_raw not in (None, "", 0, "0") else (byte_count / duration_sec)

    sni = str(data.get("sni", "") or "").strip()[:255]
    sni_entropy = _finite_float(data.get("sni_entropy"), 0.0)
    if sni and sni_entropy <= 0.0:
        sni_entropy = calculate_shannon_entropy(sni)

    ja3_hash = str(data.get("ja3_hash", "") or "").strip().lower()[:64]
    ja3_risk_score = _finite_float(data.get("ja3_risk_score"), 0.1)
    if ja3_hash in KNOWN_MALICIOUS_JA3:
        ja3_risk_score = max(ja3_risk_score, KNOWN_MALICIOUS_JA3[ja3_hash][1])

    return {
        "src_ip": _valid_ip(data.get("src_ip"), "192.168.1.100"),
        "dst_ip": _valid_ip(data.get("dst_ip"), "10.0.0.15"),
        "sni": sni,
        "ja3_hash": ja3_hash,
        "duration_ms": duration_ms,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "packets_per_sec": round(packets_per_sec, 2),
        "bytes_per_sec": round(bytes_per_sec, 2),
        "mean_packet_size": round(mean_packet_size, 2),
        "iat_std_ms": _finite_float(data.get("iat_std_ms"), 25.0),
        "syn_flag_ratio": _finite_float(data.get("syn_flag_ratio"), 0.1),
        "ack_flag_ratio": _finite_float(data.get("ack_flag_ratio"), 0.8),
        "failed_auth_count": int(_finite_float(data.get("failed_auth_count"), 0)),
        "unique_dst_ports": int(_finite_float(data.get("unique_dst_ports"), 1)),
        "dst_port": int(_finite_float(data.get("dst_port"), 443)),
        "tls_version_num": _finite_float(data.get("tls_version_num"), 1.3),
        "cipher_strength_bits": int(_finite_float(data.get("cipher_strength_bits"), 256)),
        "sni_entropy": round(sni_entropy, 3),
        "is_self_signed_cert": int(_finite_float(data.get("is_self_signed_cert"), 0)),
        "ja3_risk_score": round(min(max(ja3_risk_score, 0.0), 1.0), 3),
        "upload_download_ratio": _finite_float(data.get("upload_download_ratio"), 0.35),
    }


def evaluate_signatures(flow: dict[str, Any]) -> list[dict[str, str]]:
    """Evaluate deterministic Snort/Suricata-style flow and TLS metadata signatures."""
    hits: list[dict[str, str]] = []

    if flow["packets_per_sec"] >= 800 and flow["syn_flag_ratio"] >= 0.60:
        hits.append(
            {
                "rule_id": "SIG-DDOS-001",
                "name": "High-Rate SYN Flood",
                "category": "DDoS",
                "severity": "CRITICAL",
                "detail": f"{flow['packets_per_sec']:.0f} pkt/s with SYN ratio {flow['syn_flag_ratio']:.2f}",
            }
        )

    if flow["unique_dst_ports"] >= 10 and flow["mean_packet_size"] <= 140 and flow["syn_flag_ratio"] >= 0.55:
        hits.append(
            {
                "rule_id": "SIG-SCAN-002",
                "name": "Horizontal/Vertical Port Sweep",
                "category": "PortScan",
                "severity": "HIGH",
                "detail": f"{flow['unique_dst_ports']} unique dst ports probed with {flow['mean_packet_size']:.0f}B avg packets",
            }
        )

    if flow["failed_auth_count"] >= 5 and flow["dst_port"] in (21, 22, 3389, 443, 8080):
        hits.append(
            {
                "rule_id": "SIG-BRUTE-003",
                "name": "Repeated Authentication Failures",
                "category": "BruteForce",
                "severity": "HIGH",
                "detail": f"{flow['failed_auth_count']} failed logins targeting port {flow['dst_port']}",
            }
        )

    ja3_hash = flow.get("ja3_hash", "")
    if ja3_hash in KNOWN_MALICIOUS_JA3:
        desc, _ = KNOWN_MALICIOUS_JA3[ja3_hash]
        hits.append(
            {
                "rule_id": "SIG-TLS-004",
                "name": "Known Malicious JA3 Fingerprint",
                "category": "EncryptedMalware",
                "severity": "CRITICAL",
                "detail": f"Matched {desc} ({ja3_hash[:12]}...)",
            }
        )
    elif flow["ja3_risk_score"] >= 0.72:
        hits.append(
            {
                "rule_id": "SIG-TLS-004B",
                "name": "High-Risk TLS Client Fingerprint",
                "category": "EncryptedMalware",
                "severity": "HIGH",
                "detail": f"JA3 risk score {flow['ja3_risk_score']:.2f} exceeds 0.72 threshold",
            }
        )

    if 0 < flow["tls_version_num"] <= 1.1:
        hits.append(
            {
                "rule_id": "SIG-TLS-005",
                "name": "Deprecated TLS Protocol",
                "category": "EncryptedMalware",
                "severity": "MEDIUM",
                "detail": f"Negotiated TLS {flow['tls_version_num']:.1f} (insecure/legacy)",
            }
        )

    if flow["is_self_signed_cert"] == 1 and flow["sni_entropy"] >= 3.55 and flow["tls_version_num"] > 0:
        hits.append(
            {
                "rule_id": "SIG-TLS-006",
                "name": "Self-Signed Cert + DGA-like SNI",
                "category": "EncryptedMalware",
                "severity": "HIGH",
                "detail": f"Self-signed cert with high SNI entropy ({flow['sni_entropy']:.2f})",
            }
        )

    return hits


def analyze_tls_metadata(flow: dict[str, Any]) -> dict[str, Any]:
    """Inspect encrypted TLS metadata without decrypting packet payloads."""
    tls_ver = flow["tls_version_num"]
    findings: list[str] = []
    risk = 0.0

    if tls_ver == 0.0:
        protocol_label = "Plaintext / Non-TLS"
        if flow["dst_port"] in (443, 8443):
            findings.append("Non-TLS traffic observed on standard HTTPS port")
            risk += 25.0
    elif tls_ver <= 1.1:
        protocol_label = f"Deprecated TLS {tls_ver:.1f}"
        findings.append(f"Weak/deprecated TLS {tls_ver:.1f} handshake")
        risk += 30.0
    elif tls_ver == 1.2:
        protocol_label = "TLS 1.2"
    else:
        protocol_label = "TLS 1.3"

    if flow["is_self_signed_cert"] == 1:
        findings.append("Untrusted self-signed X.509 certificate")
        risk += 25.0

    if flow["sni_entropy"] >= 3.6:
        findings.append(f"High SNI domain entropy ({flow['sni_entropy']:.2f}) suggesting DGA/tunneling")
        risk += 22.0

    if flow["ja3_risk_score"] >= 0.65:
        findings.append(f"Suspicious JA3 fingerprint reputation ({flow['ja3_risk_score']:.2f})")
        risk += 32.0
    elif flow["ja3_risk_score"] >= 0.35:
        findings.append(f"Moderate JA3 anomaly score ({flow['ja3_risk_score']:.2f})")
        risk += 12.0

    if flow["upload_download_ratio"] >= 3.0 and tls_ver > 0:
        findings.append(f"Asymmetric uplink ratio ({flow['upload_download_ratio']:.1f}x) over encrypted channel")
        risk += 14.0

    if not findings and tls_ver >= 1.2:
        findings.append("Healthy TLS handshake metadata and trusted cipher profile")

    return {
        "encrypted": tls_ver > 0,
        "protocol": protocol_label,
        "cipher_bits": flow["cipher_strength_bits"],
        "sni": flow.get("sni") or "N/A",
        "sni_entropy": flow["sni_entropy"],
        "self_signed": bool(flow["is_self_signed_cert"]),
        "ja3_risk_score": flow["ja3_risk_score"],
        "tls_risk_score": round(min(risk, 100.0), 1),
        "findings": findings,
    }


class HybridIPSManager:
    """Thread-safe Hybrid IDS/IPS orchestrator, blocklist state, and telemetry store."""

    MAX_IP_ENTRIES = 5000

    def __init__(self, bundle: dict[str, Any]) -> None:
        self.bundle = bundle
        self._lock = threading.Lock()
        self.events: deque[dict[str, Any]] = deque(maxlen=120)
        self.blocklist: dict[str, dict[str, Any]] = {}
        self.rate_limited_ips: dict[str, dict[str, Any]] = {}
        self.counters = {
            "total_inspected": 0,
            "normal_allowed": 0,
            "threats_detected": 0,
            "auto_blocked": 0,
            "rate_limited": 0,
            "signature_hits": 0,
            "tls_anomalies": 0,
        }
        self.attack_counts: Counter[str] = Counter()

    def seed_initial_events(self) -> None:
        """Populate a small realistic initial history so the dashboard starts informative."""
        for key in ("normal_https", "normal_https", "port_scan", "encrypted_c2", "ddos_flood"):
            preset = dict(TRAFFIC_PRESETS[key])
            # Vary source IP slightly for normal entries
            if key == "normal_https":
                preset["src_ip"] = f"192.168.10.{random.randint(12, 65)}"
            self.inspect_flow(preset)

    def inspect_flow(self, raw_payload: dict[str, Any]) -> dict[str, Any]:
        """Run Signature + TLS Metadata + ML Hybrid Engine and apply IPS policy."""
        flow = normalize_flow_payload(raw_payload)
        sig_hits = evaluate_signatures(flow)
        tls_info = analyze_tls_metadata(flow)
        ml_result = predict_flow(self.bundle, flow)

        ml_label = ml_result["ml_label"]
        ml_conf = ml_result["ml_confidence"]
        ae_ratio = ml_result["model_votes"]["Autoencoder"]["ratio"]

        # Hybrid decision fusion
        final_label = ml_label
        detection_sources: list[str] = []
        if ml_label != "Normal":
            detection_sources.append("AI Ensemble")
        if sig_hits:
            detection_sources.append("Signature Engine")
            # Critical signature overrides if ML predicted Normal
            if final_label == "Normal":
                final_label = sig_hits[0]["category"]
        if ae_ratio >= 1.5 and final_label == "Normal":
            detection_sources.append("Autoencoder Anomaly")
            final_label = "EncryptedMalware" if tls_info["tls_risk_score"] >= 45 else "Anomalous"
        if tls_info["tls_risk_score"] >= 50:
            detection_sources.append("TLS Metadata")

        # Unified threat score [0..100]
        if final_label == "Normal":
            threat_score = round(
                min(45.0, (100.0 - ml_conf) * 0.4 + tls_info["tls_risk_score"] * 0.35 + ae_ratio * 8.0),
                1,
            )
        else:
            sig_bonus = 22.0 if any(s["severity"] == "CRITICAL" for s in sig_hits) else (12.0 if sig_hits else 0.0)
            threat_score = round(
                min(99.9, max(ml_conf * 0.85, 62.0) + sig_bonus + tls_info["tls_risk_score"] * 0.12),
                1,
            )

        src_ip = flow["src_ip"]
        now_str = time.strftime("%H:%M:%S")

        with self._lock:
            already_blocked = src_ip in self.blocklist

            if already_blocked:
                ips_action = "BLOCKED (EXISTING RULE)"
                severity = "CRITICAL"
            elif final_label == "Normal" and threat_score < 45.0:
                ips_action = "ALLOW"
                severity = "LOW"
            elif final_label == "PortScan" and not any(s["severity"] == "CRITICAL" for s in sig_hits):
                ips_action = "RATE_LIMIT"
                severity = "HIGH"
                self.rate_limited_ips[src_ip] = {
                    "ip": src_ip,
                    "reason": final_label,
                    "threat_score": threat_score,
                    "updated_at": now_str,
                }
                self.counters["rate_limited"] += 1
            elif final_label in ("DDoS", "EncryptedMalware") or threat_score >= 82.0 or any(
                s["severity"] == "CRITICAL" for s in sig_hits
            ):
                ips_action = "AUTO_BLOCK"
                severity = "CRITICAL"
                if len(self.blocklist) >= self.MAX_IP_ENTRIES and src_ip not in self.blocklist:
                    self.blocklist.pop(next(iter(self.blocklist)))
                self.blocklist[src_ip] = {
                    "ip": src_ip,
                    "reason": f"{final_label} ({', '.join(detection_sources) or 'AI Hybrid'})",
                    "threat_score": threat_score,
                    "blocked_at": now_str,
                    "hits": self.blocklist.get(src_ip, {}).get("hits", 0) + 1,
                }
                self.counters["auto_blocked"] += 1
            else:
                ips_action = "RATE_LIMIT"
                severity = "HIGH" if threat_score >= 65.0 else "MEDIUM"
                self.rate_limited_ips[src_ip] = {
                    "ip": src_ip,
                    "reason": final_label,
                    "threat_score": threat_score,
                    "updated_at": now_str,
                }
                self.counters["rate_limited"] += 1

            if already_blocked:
                self.blocklist[src_ip]["hits"] += 1

            self.counters["total_inspected"] += 1
            if final_label == "Normal":
                self.counters["normal_allowed"] += 1
            else:
                self.counters["threats_detected"] += 1
            if sig_hits:
                self.counters["signature_hits"] += len(sig_hits)
            if tls_info["tls_risk_score"] >= 40:
                self.counters["tls_anomalies"] += 1

            self.attack_counts[final_label] += 1

            event = {
                "id": self.counters["total_inspected"],
                "timestamp": now_str,
                "src_ip": src_ip,
                "dst_ip": flow["dst_ip"],
                "dst_port": flow["dst_port"],
                "protocol": tls_info["protocol"],
                "final_label": final_label,
                "threat_score": threat_score,
                "severity": severity,
                "ips_action": ips_action,
                "detection_sources": detection_sources or ["AI Ensemble"],
                "signatures": sig_hits,
                "tls_analysis": tls_info,
                "ml_result": ml_result,
                "flow_summary": {
                    "packets_per_sec": flow["packets_per_sec"],
                    "mean_packet_size": flow["mean_packet_size"],
                    "syn_flag_ratio": flow["syn_flag_ratio"],
                    "unique_dst_ports": flow["unique_dst_ports"],
                    "failed_auth_count": flow["failed_auth_count"],
                },
            }
            self.events.appendleft(event)
            return event

    def inspect_dataframe(self, df: Any) -> dict[str, Any]:
        """Batch-analyze uploaded CSV rows using vectorized ML + signature checks."""
        ml_rows = predict_batch(self.bundle, df)
        analyzed_rows: list[dict[str, Any]] = []
        class_summary: Counter[str] = Counter()

        for idx, (_, raw_row) in enumerate(df.iterrows()):
            row_dict = raw_row.to_dict()
            flow = normalize_flow_payload(row_dict)
            sigs = evaluate_signatures(flow)
            tls_info = analyze_tls_metadata(flow)
            ml_item = ml_rows[idx]

            label = ml_item["ml_label"]
            if label == "Normal" and sigs:
                label = sigs[0]["category"]
            elif label == "Normal" and ml_item["ae_ratio"] >= 2.0:
                label = "EncryptedMalware" if tls_info["tls_risk_score"] >= 45 else "Anomalous"

            action = "ALLOW"
            if label in ("DDoS", "EncryptedMalware") or any(s["severity"] == "CRITICAL" for s in sigs):
                action = "AUTO_BLOCK"
            elif label != "Normal":
                action = "RATE_LIMIT"

            class_summary[label] += 1
            analyzed_rows.append(
                {
                    "row": idx + 1,
                    "src_ip": flow["src_ip"],
                    "dst_port": flow["dst_port"],
                    "protocol": tls_info["protocol"],
                    "predicted_label": label,
                    "confidence_pct": ml_item["ml_confidence"],
                    "ae_anomaly": ml_item["ae_anomalous"],
                    "signatures_matched": len(sigs),
                    "tls_risk_score": tls_info["tls_risk_score"],
                    "ips_action": action,
                }
            )

        return {
            "total_rows": len(analyzed_rows),
            "threats_found": sum(v for k, v in class_summary.items() if k != "Normal"),
            "class_distribution": dict(class_summary),
            "rows": analyzed_rows,
        }

    def generate_simulated_flow(self) -> dict[str, Any]:
        """Generate a realistic randomized flow for live monitoring demonstration."""
        roll = random.random()
        if roll < 0.56:
            base = dict(TRAFFIC_PRESETS["normal_https"])
            base["src_ip"] = f"192.168.10.{random.randint(10, 120)}"
            base["packet_count"] = random.randint(14, 65)
            base["duration_ms"] = random.randint(400, 2800)
            base["sni"] = random.choice(
                ["cdn.microsoft.com", "api.github.com", "auth.okta.com", "portal.corp.local"]
            )
            base["sni_entropy"] = calculate_shannon_entropy(base["sni"])
        elif roll < 0.70:
            base = dict(TRAFFIC_PRESETS["ddos_flood"])
            base["src_ip"] = f"185.220.{random.randint(10, 240)}.{random.randint(2, 250)}"
            base["packets_per_sec"] = random.randint(1400, 5200)
        elif roll < 0.81:
            base = dict(TRAFFIC_PRESETS["brute_force"])
            base["src_ip"] = f"45.155.{random.randint(10, 240)}.{random.randint(2, 250)}"
            base["failed_auth_count"] = random.randint(8, 28)
        elif roll < 0.91:
            base = dict(TRAFFIC_PRESETS["port_scan"])
            base["src_ip"] = f"91.240.{random.randint(10, 240)}.{random.randint(2, 250)}"
            base["unique_dst_ports"] = random.randint(18, 95)
        else:
            base = dict(TRAFFIC_PRESETS["encrypted_c2"])
            base["src_ip"] = f"192.168.10.{random.randint(70, 99)}"
            base["dst_ip"] = f"198.51.100.{random.randint(10, 220)}"
        return self.inspect_flow(base)

    def block_ip_manual(self, ip: str, reason: str = "Manual Admin Block") -> dict[str, Any]:
        clean_ip = str(ipaddress.ip_address(ip.strip()))
        with self._lock:
            if len(self.blocklist) >= self.MAX_IP_ENTRIES and clean_ip not in self.blocklist:
                self.blocklist.pop(next(iter(self.blocklist)))
            entry = {
                "ip": clean_ip,
                "reason": reason[:160],
                "threat_score": 100.0,
                "blocked_at": time.strftime("%H:%M:%S"),
                "hits": self.blocklist.get(clean_ip, {}).get("hits", 0) + 1,
            }
            self.blocklist[clean_ip] = entry
            return entry

    def unblock_ip(self, ip: str) -> bool:
        with self._lock:
            removed = self.blocklist.pop(ip, None)
            self.rate_limited_ips.pop(ip, None)
            return removed is not None

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "counters": dict(self.counters),
                "attack_distribution": dict(self.attack_counts),
                "blocklist": list(self.blocklist.values()),
                "rate_limited": list(self.rate_limited_ips.values()),
                "recent_events": list(self.events)[:35],
            }
