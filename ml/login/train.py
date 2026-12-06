"""Train & evaluate the ShadowTrace Login Anomaly Isolation Forest pipeline."""

from __future__ import annotations

import json
import random
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.login_features import LOGIN_ML_FEATURE_NAMES, engineer_login_features  # noqa: E402

MODEL_VERSION = "login-iforest-v1.0.0"


def _build_normal_events(n_events: int = 1200, seed: int = 42) -> pd.DataFrame:
    rng = random.Random(seed)
    base_time = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
    users = [
        ("alice.morgan@acme.sec", "203.0.113.14", "US", "New York"),
        ("bob.chen@acme.sec", "203.0.113.22", "US", "San Francisco"),
        ("carol.diaz@acme.sec", "198.51.100.18", "GB", "London"),
        ("david.kim@acme.sec", "198.51.100.41", "CA", "Toronto"),
        ("eve.patel@acme.sec", "198.51.100.77", "US", "Austin"),
        ("frank.miller@acme.sec", "203.0.113.99", "AU", "Sydney"),
    ]
    rows: list[dict] = []
    for i in range(n_events):
        user, ip, cc, city = rng.choice(users)
        day_offset = i // 40
        hour = rng.randint(8, 19)
        minute = rng.randint(0, 59)
        ts = base_time + timedelta(days=day_offset, hours=hour - 8, minutes=minute, seconds=rng.randint(0, 59))
        status = "failed" if rng.random() < 0.04 else "success"
        rows.append(
            {
                "event_timestamp": ts,
                "username": user,
                "source_ip": ip,
                "country_code": cc,
                "city": city,
                "user_agent": "Mozilla/5.0 Chrome/130",
                "status": status,
                "failure_reason": "typo" if status == "failed" else "",
            }
        )
    df = pd.DataFrame(rows).sort_values("event_timestamp").reset_index(drop=True)
    return df


def _build_eval_benchmark(seed: int = 99) -> tuple[pd.DataFrame, np.ndarray]:
    """Build a held-out labeled batch with normal baseline events + labeled attack sequences."""
    rng = random.Random(seed)
    normal_df = _build_normal_events(n_events=300, seed=seed)
    normal_df["label"] = 0

    attack_rows: list[dict] = []
    base = datetime(2026, 12, 1, 2, 10, tzinfo=UTC)

    # 1. Brute force burst + compromise (off-hours, 12 failed + 1 success from RU)
    for step in range(12):
        attack_rows.append(
            {
                "event_timestamp": base + timedelta(seconds=step * 20),
                "username": "alice.morgan@acme.sec",
                "source_ip": "185.220.101.45",
                "country_code": "RU",
                "city": "Moscow",
                "user_agent": "python-requests/2.32",
                "status": "failed",
                "failure_reason": "invalid_password",
                "label": 1,
            }
        )
    attack_rows.append(
        {
            "event_timestamp": base + timedelta(seconds=260),
            "username": "alice.morgan@acme.sec",
            "source_ip": "185.220.101.45",
            "country_code": "RU",
            "city": "Moscow",
            "user_agent": "python-requests/2.32",
            "status": "success",
            "failure_reason": "",
            "label": 1,
        }
    )

    # 2. Credential stuffing from single IP targeting 6 distinct accounts
    stuff_time = datetime(2026, 12, 2, 3, 15, tzinfo=UTC)
    targets = [
        "alice.morgan@acme.sec",
        "bob.chen@acme.sec",
        "carol.diaz@acme.sec",
        "david.kim@acme.sec",
        "eve.patel@acme.sec",
        "frank.miller@acme.sec",
    ]
    for idx, target in enumerate(targets):
        attack_rows.append(
            {
                "event_timestamp": stuff_time + timedelta(seconds=idx * 15),
                "username": target,
                "source_ip": "91.132.147.88",
                "country_code": "DE",
                "city": "Frankfurt",
                "user_agent": "curl/8.7.1",
                "status": "failed",
                "failure_reason": "invalid_password",
                "label": 1,
            }
        )

    # 3. Impossible travel / rapid geo jumps during daytime
    for j in range(6):
        t0 = datetime(2026, 12, 3 + j, 14, 0, tzinfo=UTC)
        attack_rows.append(
            {
                "event_timestamp": t0,
                "username": "bob.chen@acme.sec",
                "source_ip": "203.0.113.22",
                "country_code": "US",
                "city": "San Francisco",
                "user_agent": "Mozilla/5.0",
                "status": "success",
                "failure_reason": "",
                "label": 0,
            }
        )
        attack_rows.append(
            {
                "event_timestamp": t0 + timedelta(minutes=18),
                "username": "bob.chen@acme.sec",
                "source_ip": f"45.155.205.{90 + j}",
                "country_code": rng.choice(["JP", "BR", "KP", "NG"]),
                "city": "Remote",
                "user_agent": "Mozilla/5.0 Linux",
                "status": "success",
                "failure_reason": "",
                "label": 1,
            }
        )

    eval_df = pd.concat([normal_df, pd.DataFrame(attack_rows)], ignore_index=True)
    eval_df = eval_df.sort_values("event_timestamp").reset_index(drop=True)
    labels = eval_df.pop("label").to_numpy(dtype=int)
    return eval_df, labels


def decision_to_anomaly_probability(decision_scores: np.ndarray, threshold: float = 0.0) -> np.ndarray:
    """Convert IsolationForest decision_function scores (lower = more anomalous) into [0, 1]."""
    shifted = threshold - decision_scores
    probs = 1.0 / (1.0 + np.exp(-6.0 * shifted))
    return np.clip(np.round(probs, 4), 0.0, 1.0)


def train_and_evaluate() -> dict:
    """Train StandardScaler + IsolationForest model and evaluate on synthetic attack benchmarks."""
    artifacts_dir = REPO_ROOT / "ml" / "artifacts"
    backend_mirror_dir = REPO_ROOT / "backend" / "ml_artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    backend_mirror_dir.mkdir(parents=True, exist_ok=True)

    train_df = _build_normal_events(n_events=1200, seed=42)
    train_batch = engineer_login_features(train_df)

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=220,
                    contamination=0.015,
                    max_samples="auto",
                    random_state=42,
                    n_jobs=1,
                ),
            ),
        ]
    )
    pipeline.fit(train_batch.feature_matrix)

    # Evaluate on held-out labeled benchmark batch
    eval_df, y_true = _build_eval_benchmark(seed=99)
    eval_batch = engineer_login_features(eval_df)
    raw_decision = pipeline.decision_function(eval_batch.feature_matrix)
    ml_probs = decision_to_anomaly_probability(raw_decision)
    combined_scores = np.clip(0.50 * ml_probs + 0.50 * np.asarray(eval_batch.behavioral_scores), 0.0, 1.0)
    y_pred = np.where((combined_scores >= 0.45) | (ml_probs >= 0.65), 1, 0)

    cm = confusion_matrix(y_true, y_pred)
    metrics = {
        "model_version": MODEL_VERSION,
        "algorithm": "StandardScaler+IsolationForest",
        "train_baseline_events": int(len(train_df)),
        "eval_events": int(len(eval_df)),
        "eval_positive_anomalies": int(y_true.sum()),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "tn": int(cm[0][0]),
            "fp": int(cm[0][1]),
            "fn": int(cm[1][0]),
            "tp": int(cm[1][1]),
        },
        "feature_count": len(LOGIN_ML_FEATURE_NAMES),
    }

    bundle = {
        "pipeline": pipeline,
        "model_version": MODEL_VERSION,
        "feature_names": list(LOGIN_ML_FEATURE_NAMES),
        "metrics": metrics,
    }

    model_path = artifacts_dir / "login_isolation_forest.joblib"
    metrics_path = artifacts_dir / "login_model_metrics.json"
    joblib.dump(bundle, model_path, compress=3)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    shutil.copy2(model_path, backend_mirror_dir / model_path.name)
    shutil.copy2(metrics_path, backend_mirror_dir / metrics_path.name)
    return metrics


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary, indent=2))
