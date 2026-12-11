"""ML dataset generation, training, evaluation, and inference engine for Hybrid IDS/IPS."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "data"
BUNDLE_PATH = MODEL_DIR / "ids_bundle.joblib"
BUNDLE_HASH_PATH = MODEL_DIR / "ids_bundle.sha256"
SAMPLE_CSV_PATH = DATA_DIR / "sample_traffic.csv"

ATTACK_CLASSES = [
    "Normal",
    "DDoS",
    "BruteForce",
    "PortScan",
    "EncryptedMalware",
]

FEATURE_COLUMNS = [
    "duration_ms",
    "packet_count",
    "byte_count",
    "packets_per_sec",
    "bytes_per_sec",
    "mean_packet_size",
    "iat_std_ms",
    "syn_flag_ratio",
    "ack_flag_ratio",
    "failed_auth_count",
    "unique_dst_ports",
    "dst_port",
    "tls_version_num",
    "cipher_strength_bits",
    "sni_entropy",
    "is_self_signed_cert",
    "ja3_risk_score",
    "upload_download_ratio",
]


def _clipped_normal(
    rng: np.random.Generator,
    mean: float,
    std: float,
    low: float,
    high: float,
    size: int,
) -> np.ndarray:
    vals = rng.normal(loc=mean, scale=std, size=size)
    return np.clip(vals, low, high)


def generate_synthetic_dataset(n_total: int = 4500, seed: int = 42) -> pd.DataFrame:
    """Generate a realistic flow + TLS metadata dataset across 5 traffic classes.

    Feature distributions are modeled after CIC-IDS2017 flow statistics and
    encrypted TLS metadata indicators (JA3 risk, SNI entropy, certificate flags).
    """
    rng = np.random.default_rng(seed)

    counts = {
        "Normal": int(n_total * 0.40),
        "DDoS": int(n_total * 0.16),
        "BruteForce": int(n_total * 0.15),
        "PortScan": int(n_total * 0.15),
        "EncryptedMalware": n_total - (
            int(n_total * 0.40) + int(n_total * 0.16) + int(n_total * 0.15) * 2
        ),
    }

    frames: list[pd.DataFrame] = []

    # 1. Normal HTTPS / Enterprise traffic
    n = counts["Normal"]
    dur = _clipped_normal(rng, 1400, 900, 40, 12000, n)
    pkts = _clipped_normal(rng, 28, 16, 4, 180, n).astype(int)
    mean_sz = _clipped_normal(rng, 680, 240, 80, 1460, n)
    bytes_tot = np.maximum(pkts * mean_sz, 200)
    pps = pkts / (dur / 1000.0)
    bps = bytes_tot / (dur / 1000.0)
    tls_ver = rng.choice([1.2, 1.3], size=n, p=[0.35, 0.65])
    cipher = rng.choice([128, 256], size=n, p=[0.30, 0.70])
    dst_port = rng.choice([443, 80, 8443, 53, 993], size=n, p=[0.65, 0.12, 0.10, 0.08, 0.05])
    frames.append(
        pd.DataFrame(
            {
                "duration_ms": dur,
                "packet_count": pkts,
                "byte_count": bytes_tot,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "mean_packet_size": mean_sz,
                "iat_std_ms": _clipped_normal(rng, 42, 22, 1, 250, n),
                "syn_flag_ratio": _clipped_normal(rng, 0.08, 0.05, 0.01, 0.35, n),
                "ack_flag_ratio": _clipped_normal(rng, 0.85, 0.09, 0.40, 0.98, n),
                "failed_auth_count": rng.binomial(2, 0.05, size=n),
                "unique_dst_ports": rng.integers(1, 4, size=n),
                "dst_port": dst_port,
                "tls_version_num": np.where(dst_port == 80, 0.0, tls_ver),
                "cipher_strength_bits": np.where(dst_port == 80, 0, cipher),
                "sni_entropy": _clipped_normal(rng, 2.75, 0.42, 1.2, 3.85, n),
                "is_self_signed_cert": rng.binomial(1, 0.03, size=n),
                "ja3_risk_score": _clipped_normal(rng, 0.08, 0.07, 0.0, 0.40, n),
                "upload_download_ratio": _clipped_normal(rng, 0.32, 0.18, 0.05, 1.4, n),
                "label": "Normal",
            }
        )
    )

    # 2. DDoS (SYN/UDP/HTTP Flood)
    n = counts["DDoS"]
    dur = _clipped_normal(rng, 450, 280, 15, 2500, n)
    pkts = _clipped_normal(rng, 950, 420, 120, 4500, n).astype(int)
    mean_sz = _clipped_normal(rng, 110, 65, 48, 520, n)
    bytes_tot = pkts * mean_sz
    pps = pkts / (dur / 1000.0)
    bps = bytes_tot / (dur / 1000.0)
    dst_port = rng.choice([80, 443, 53, 8080], size=n, p=[0.40, 0.40, 0.10, 0.10])
    frames.append(
        pd.DataFrame(
            {
                "duration_ms": dur,
                "packet_count": pkts,
                "byte_count": bytes_tot,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "mean_packet_size": mean_sz,
                "iat_std_ms": _clipped_normal(rng, 2.2, 2.0, 0.05, 18, n),
                "syn_flag_ratio": _clipped_normal(rng, 0.82, 0.14, 0.35, 1.0, n),
                "ack_flag_ratio": _clipped_normal(rng, 0.16, 0.12, 0.0, 0.60, n),
                "failed_auth_count": rng.binomial(2, 0.08, size=n),
                "unique_dst_ports": rng.integers(1, 5, size=n),
                "dst_port": dst_port,
                "tls_version_num": np.where(dst_port == 443, rng.choice([1.1, 1.2], size=n), 0.0),
                "cipher_strength_bits": np.where(dst_port == 443, 128, 0),
                "sni_entropy": _clipped_normal(rng, 2.6, 0.5, 0.5, 3.9, n),
                "is_self_signed_cert": rng.binomial(1, 0.10, size=n),
                "ja3_risk_score": _clipped_normal(rng, 0.42, 0.18, 0.05, 0.92, n),
                "upload_download_ratio": _clipped_normal(rng, 5.2, 2.1, 1.2, 15.0, n),
                "label": "DDoS",
            }
        )
    )

    # 3. BruteForce (SSH / RDP / HTTPS Auth)
    n = counts["BruteForce"]
    dur = _clipped_normal(rng, 2200, 950, 200, 8000, n)
    pkts = _clipped_normal(rng, 42, 18, 12, 150, n).astype(int)
    mean_sz = _clipped_normal(rng, 240, 80, 90, 560, n)
    bytes_tot = pkts * mean_sz
    pps = pkts / (dur / 1000.0)
    bps = bytes_tot / (dur / 1000.0)
    dst_port = rng.choice([22, 3389, 443, 21], size=n, p=[0.48, 0.25, 0.18, 0.09])
    frames.append(
        pd.DataFrame(
            {
                "duration_ms": dur,
                "packet_count": pkts,
                "byte_count": bytes_tot,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "mean_packet_size": mean_sz,
                "iat_std_ms": _clipped_normal(rng, 28, 15, 2, 95, n),
                "syn_flag_ratio": _clipped_normal(rng, 0.26, 0.10, 0.08, 0.58, n),
                "ack_flag_ratio": _clipped_normal(rng, 0.68, 0.12, 0.30, 0.92, n),
                "failed_auth_count": _clipped_normal(rng, 14, 6, 3, 45, n).astype(int),
                "unique_dst_ports": rng.integers(1, 3, size=n),
                "dst_port": dst_port,
                "tls_version_num": np.where(dst_port == 443, 1.2, 0.0),
                "cipher_strength_bits": np.where(dst_port == 443, 128, 0),
                "sni_entropy": _clipped_normal(rng, 2.5, 0.45, 1.0, 3.8, n),
                "is_self_signed_cert": rng.binomial(1, 0.12, size=n),
                "ja3_risk_score": _clipped_normal(rng, 0.35, 0.16, 0.05, 0.85, n),
                "upload_download_ratio": _clipped_normal(rng, 1.45, 0.5, 0.4, 3.8, n),
                "label": "BruteForce",
            }
        )
    )

    # 4. PortScan (Reconnaissance)
    n = counts["PortScan"]
    dur = _clipped_normal(rng, 320, 220, 10, 2000, n)
    pkts = _clipped_normal(rng, 68, 35, 15, 260, n).astype(int)
    mean_sz = _clipped_normal(rng, 64, 18, 40, 160, n)
    bytes_tot = pkts * mean_sz
    pps = pkts / (dur / 1000.0)
    bps = bytes_tot / (dur / 1000.0)
    frames.append(
        pd.DataFrame(
            {
                "duration_ms": dur,
                "packet_count": pkts,
                "byte_count": bytes_tot,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "mean_packet_size": mean_sz,
                "iat_std_ms": _clipped_normal(rng, 4.5, 3.5, 0.2, 25, n),
                "syn_flag_ratio": _clipped_normal(rng, 0.88, 0.10, 0.45, 1.0, n),
                "ack_flag_ratio": _clipped_normal(rng, 0.12, 0.09, 0.0, 0.48, n),
                "failed_auth_count": rng.binomial(2, 0.04, size=n),
                "unique_dst_ports": _clipped_normal(rng, 42, 22, 6, 180, n).astype(int),
                "dst_port": rng.integers(20, 10000, size=n),
                "tls_version_num": 0.0,
                "cipher_strength_bits": 0,
                "sni_entropy": _clipped_normal(rng, 1.8, 0.5, 0.0, 3.2, n),
                "is_self_signed_cert": np.zeros(n, dtype=int),
                "ja3_risk_score": _clipped_normal(rng, 0.25, 0.12, 0.0, 0.70, n),
                "upload_download_ratio": _clipped_normal(rng, 3.6, 1.4, 0.9, 10.0, n),
                "label": "PortScan",
            }
        )
    )

    # 5. EncryptedMalware (C2 beacon / exfiltration over TLS metadata)
    n = counts["EncryptedMalware"]
    dur = _clipped_normal(rng, 3400, 1400, 350, 14000, n)
    pkts = _clipped_normal(rng, 52, 24, 10, 210, n).astype(int)
    mean_sz = _clipped_normal(rng, 490, 190, 120, 1280, n)
    bytes_tot = pkts * mean_sz
    pps = pkts / (dur / 1000.0)
    bps = bytes_tot / (dur / 1000.0)
    frames.append(
        pd.DataFrame(
            {
                "duration_ms": dur,
                "packet_count": pkts,
                "byte_count": bytes_tot,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "mean_packet_size": mean_sz,
                "iat_std_ms": _clipped_normal(rng, 14, 10, 0.5, 65, n),
                "syn_flag_ratio": _clipped_normal(rng, 0.14, 0.07, 0.02, 0.42, n),
                "ack_flag_ratio": _clipped_normal(rng, 0.80, 0.10, 0.40, 0.97, n),
                "failed_auth_count": rng.binomial(3, 0.15, size=n),
                "unique_dst_ports": rng.integers(1, 5, size=n),
                "dst_port": rng.choice([443, 8443, 4443, 9001], size=n, p=[0.45, 0.25, 0.15, 0.15]),
                "tls_version_num": rng.choice([1.0, 1.1, 1.2], size=n, p=[0.30, 0.35, 0.35]),
                "cipher_strength_bits": rng.choice([128, 256], size=n, p=[0.65, 0.35]),
                "sni_entropy": _clipped_normal(rng, 3.92, 0.38, 2.7, 4.75, n),
                "is_self_signed_cert": rng.binomial(1, 0.72, size=n),
                "ja3_risk_score": _clipped_normal(rng, 0.79, 0.14, 0.35, 0.99, n),
                "upload_download_ratio": _clipped_normal(rng, 2.8, 1.1, 0.6, 8.5, n),
                "label": "EncryptedMalware",
            }
        )
    )

    df = pd.concat(frames, ignore_index=True)
    # Inject realistic borderline noise on 4% of samples to reflect real-world flow overlap
    n_noise = max(1, int(0.04 * len(df)))
    noise_idx = rng.choice(df.index, size=n_noise, replace=False)
    for col in ("packets_per_sec", "mean_packet_size", "iat_std_ms", "sni_entropy", "ja3_risk_score"):
        df.loc[noise_idx, col] = df.loc[noise_idx, col] * rng.uniform(0.55, 1.55, size=n_noise)
    df.loc[noise_idx[: n_noise // 2], "syn_flag_ratio"] = rng.uniform(0.15, 0.75, size=n_noise // 2)
    # Shuffle rows deterministically
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def _evaluate_multiclass(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)) * 100, 2),
        "precision": round(
            float(precision_score(y_true, y_pred, average="weighted", zero_division=0)) * 100,
            2,
        ),
        "recall": round(
            float(recall_score(y_true, y_pred, average="weighted", zero_division=0)) * 100,
            2,
        ),
        "f1": round(
            float(f1_score(y_true, y_pred, average="weighted", zero_division=0)) * 100,
            2,
        ),
    }


def train_and_save_models(force: bool = False) -> dict[str, Any]:
    """Train RF, SVM, MLP (ANN), and Autoencoder models, evaluate them, and persist via joblib."""
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if BUNDLE_PATH.exists() and not force:
        if BUNDLE_HASH_PATH.exists() and _verify_bundle_hash():
            return joblib.load(BUNDLE_PATH)
        raise ValueError("Model bundle integrity check failed; retrain required.")

    df = generate_synthetic_dataset(n_total=4500, seed=42)
    X = df[FEATURE_COLUMNS].astype(float)
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=42
    )

    # Save a compact sample CSV (mixed normal + attacks) for user upload testing
    sample_df = df.iloc[:60].copy()
    sample_df.to_csv(SAMPLE_CSV_PATH, index=False)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=120,
        max_depth=14,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(X_train_scaled, y_train)
    rf_pred = rf_model.predict(X_test_scaled)
    rf_probs = rf_model.predict_proba(X_test_scaled)

    # 2. Support Vector Machine (RBF + probability calibration)
    svm_model = CalibratedClassifierCV(
        SVC(
            kernel="rbf",
            C=2.5,
            gamma="scale",
            random_state=42,
        ),
        cv=3,
    )
    svm_model.fit(X_train_scaled, y_train)
    svm_pred = svm_model.predict(X_test_scaled)
    svm_probs = svm_model.predict_proba(X_test_scaled)

    # 3. Artificial Neural Network (MLPClassifier)
    ann_model = MLPClassifier(
        hidden_layer_sizes=(64, 32),
        activation="relu",
        alpha=1e-3,
        max_iter=250,
        early_stopping=True,
        random_state=42,
    )
    ann_model.fit(X_train_scaled, y_train)
    ann_pred = ann_model.predict(X_test_scaled)
    ann_probs = ann_model.predict_proba(X_test_scaled)

    # 4. Autoencoder Anomaly Detector (MLPRegressor trained ONLY on Normal traffic)
    normal_mask = y_train == "Normal"
    X_train_normal = X_train_scaled[normal_mask]
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(12, 6, 12),
        activation="relu",
        alpha=1e-3,
        max_iter=300,
        early_stopping=True,
        random_state=42,
    )
    autoencoder.fit(X_train_normal, X_train_normal)

    normal_recon = autoencoder.predict(X_train_normal)
    normal_mse = np.mean((X_train_normal - normal_recon) ** 2, axis=1)
    ae_threshold = float(np.percentile(normal_mse, 95))

    test_recon = autoencoder.predict(X_test_scaled)
    test_mse = np.mean((X_test_scaled - test_recon) ** 2, axis=1)
    ae_pred_binary = np.where(test_mse > ae_threshold, "Attack", "Normal")
    y_test_binary = np.where(y_test == "Normal", "Normal", "Attack")

    # Hybrid weighted soft-vote across RF (0.45), SVM (0.25), ANN (0.30)
    # Align class ordering
    classes = list(rf_model.classes_)
    hybrid_probs = 0.45 * rf_probs + 0.25 * svm_probs + 0.30 * ann_probs
    hybrid_pred = np.array([classes[idx] for idx in np.argmax(hybrid_probs, axis=1)])

    # Measure real batch inference latency & throughput on X_test
    t0 = time.perf_counter()
    _ = rf_model.predict_proba(X_test_scaled)
    _ = svm_model.predict_proba(X_test_scaled)
    _ = ann_model.predict_proba(X_test_scaled)
    _ = autoencoder.predict(X_test_scaled)
    elapsed_sec = max(time.perf_counter() - t0, 1e-6)
    avg_latency_ms = round((elapsed_sec / len(X_test_scaled)) * 1000.0, 3)
    flows_per_sec = int(len(X_test_scaled) / elapsed_sec)
    mean_pkts_per_flow = float(X_test["packet_count"].mean())
    packets_per_sec_throughput = int(flows_per_sec * mean_pkts_per_flow)

    cm = confusion_matrix(y_test, hybrid_pred, labels=ATTACK_CLASSES)
    feature_importance = sorted(
        [
            {"feature": col, "importance": round(float(imp), 4)}
            for col, imp in zip(FEATURE_COLUMNS, rf_model.feature_importances_)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    metrics = {
        "hybrid": {
            **_evaluate_multiclass(y_test, hybrid_pred),
            "latency_ms": avg_latency_ms,
            "flows_per_sec": flows_per_sec,
            "packets_per_sec": packets_per_sec_throughput,
        },
        "models": {
            "Random Forest": _evaluate_multiclass(y_test, rf_pred),
            "SVM (RBF)": _evaluate_multiclass(y_test, svm_pred),
            "Neural Net (ANN)": _evaluate_multiclass(y_test, ann_pred),
            "Autoencoder (Binary)": _evaluate_multiclass(y_test_binary, ae_pred_binary),
        },
        "dataset": {
            "total_samples": int(len(df)),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "classes": ATTACK_CLASSES,
            "class_counts": {k: int(v) for k, v in df["label"].value_counts().to_dict().items()},
        },
        "confusion_matrix": {
            "labels": ATTACK_CLASSES,
            "matrix": cm.tolist(),
        },
        "feature_importance": feature_importance[:10],
        "ae_threshold": round(ae_threshold, 5),
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    bundle = {
        "scaler": scaler,
        "rf": rf_model,
        "svm": svm_model,
        "ann": ann_model,
        "autoencoder": autoencoder,
        "ae_threshold": ae_threshold,
        "classes": classes,
        "feature_columns": FEATURE_COLUMNS,
        "metrics": metrics,
    }
    joblib.dump(bundle, BUNDLE_PATH)
    _write_bundle_hash()
    return bundle


def _compute_bundle_sha256() -> str:
    return hashlib.sha256(BUNDLE_PATH.read_bytes()).hexdigest()


def _write_bundle_hash() -> None:
    BUNDLE_HASH_PATH.write_text(_compute_bundle_sha256(), encoding="utf-8")


def _verify_bundle_hash() -> bool:
    if not BUNDLE_PATH.exists() or not BUNDLE_HASH_PATH.exists():
        return False
    expected = BUNDLE_HASH_PATH.read_text(encoding="utf-8").strip()
    actual = _compute_bundle_sha256()
    return hmac.compare_digest(expected, actual)


def load_bundle() -> dict[str, Any]:
    """Load persisted model bundle after verifying SHA-256 integrity."""
    if not BUNDLE_PATH.exists() or not BUNDLE_HASH_PATH.exists():
        return train_and_save_models(force=True)
    if not _verify_bundle_hash():
        raise ValueError("Model bundle checksum mismatch; refusing unsafe deserialization.")
    return joblib.load(BUNDLE_PATH)


def predict_flow(bundle: dict[str, Any], flow_features: dict[str, float]) -> dict[str, Any]:
    """Run RF, SVM, ANN, and Autoencoder inference on a single flow feature dict."""
    cols = bundle["feature_columns"]
    row = pd.DataFrame([{col: float(flow_features.get(col, 0.0)) for col in cols}], columns=cols)
    scaled = bundle["scaler"].transform(row)

    classes = bundle["classes"]
    t0 = time.perf_counter()
    rf_p = bundle["rf"].predict_proba(scaled)[0]
    svm_p = bundle["svm"].predict_proba(scaled)[0]
    ann_p = bundle["ann"].predict_proba(scaled)[0]
    recon = bundle["autoencoder"].predict(scaled)[0]
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    recon_mse = float(np.mean((scaled[0] - recon) ** 2))
    ae_threshold = float(bundle["ae_threshold"])
    ae_anomalous = recon_mse > ae_threshold
    anomaly_ratio = recon_mse / max(ae_threshold, 1e-6)

    hybrid_p = 0.45 * rf_p + 0.25 * svm_p + 0.30 * ann_p
    best_idx = int(np.argmax(hybrid_p))
    predicted_label = classes[best_idx]
    confidence = float(hybrid_p[best_idx])

    # If Autoencoder flags strong zero-day anomaly while classifier leans Normal with low margin
    if predicted_label == "Normal" and anomaly_ratio >= 2.2:
        # Boost non-Normal attack probability if encrypted or volumetric anomaly exists
        non_normal_indices = [i for i, c in enumerate(classes) if c != "Normal"]
        alt_idx = max(non_normal_indices, key=lambda i: hybrid_p[i])
        if hybrid_p[alt_idx] > 0.15:
            predicted_label = classes[alt_idx]
            confidence = max(float(hybrid_p[alt_idx]), 0.55)

    def _top_label(probs: np.ndarray) -> dict[str, Any]:
        idx = int(np.argmax(probs))
        return {"label": classes[idx], "confidence": round(float(probs[idx]) * 100, 1)}

    return {
        "ml_label": predicted_label,
        "ml_confidence": round(confidence * 100, 2),
        "class_probabilities": {
            cls: round(float(prob) * 100, 2) for cls, prob in zip(classes, hybrid_p)
        },
        "model_votes": {
            "Random Forest": _top_label(rf_p),
            "SVM (RBF)": _top_label(svm_p),
            "Neural Net (ANN)": _top_label(ann_p),
            "Autoencoder": {
                "label": "Anomaly" if ae_anomalous else "Normal",
                "mse": round(recon_mse, 4),
                "threshold": round(ae_threshold, 4),
                "ratio": round(anomaly_ratio, 2),
            },
        },
        "inference_latency_ms": latency_ms,
    }


def predict_batch(bundle: dict[str, Any], df: pd.DataFrame) -> list[dict[str, Any]]:
    """Vectorized batch inference for uploaded CSV flows."""
    cols = bundle["feature_columns"]
    clean_df = pd.DataFrame(
        {
            col: pd.to_numeric(
                df[col] if col in df.columns else pd.Series(0.0, index=df.index),
                errors="coerce",
            ).fillna(0.0)
            for col in cols
        }
    )
    scaled = bundle["scaler"].transform(clean_df)
    classes = bundle["classes"]

    rf_p = bundle["rf"].predict_proba(scaled)
    svm_p = bundle["svm"].predict_proba(scaled)
    ann_p = bundle["ann"].predict_proba(scaled)
    recon = bundle["autoencoder"].predict(scaled)
    recon_mse = np.mean((scaled - recon) ** 2, axis=1)
    ae_threshold = float(bundle["ae_threshold"])

    hybrid_p = 0.45 * rf_p + 0.25 * svm_p + 0.30 * ann_p
    results: list[dict[str, Any]] = []
    for i in range(len(clean_df)):
        best_idx = int(np.argmax(hybrid_p[i]))
        mse = float(recon_mse[i])
        results.append(
            {
                "ml_label": classes[best_idx],
                "ml_confidence": round(float(hybrid_p[i][best_idx]) * 100, 2),
                "ae_anomalous": bool(mse > ae_threshold),
                "ae_mse": round(mse, 4),
                "ae_ratio": round(mse / max(ae_threshold, 1e-6), 2),
            }
        )
    return results


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of an SNI hostname or domain string."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in freq.values()),
        3,
    )
