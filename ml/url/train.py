"""Train & evaluate the ShadowTrace URL phishing classifier using XGBoost + scikit-learn."""

from __future__ import annotations

import csv
import json
import random
import shutil
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.url_features import (  # noqa: E402
    PROTECTED_BRANDS,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    URL_ML_FEATURE_NAMES,
    extract_url_ml_feature_vector,
    normalize_and_parse_url,
)

MODEL_VERSION = "url-xgb-v1.0.0"

_BENIGN_DOMAINS = [
    "github.com",
    "docs.python.org",
    "fastapi.tiangolo.com",
    "react.dev",
    "typescriptlang.org",
    "postgresql.org",
    "redis.io",
    "mozilla.org",
    "wikipedia.org",
    "nist.gov",
    "cisa.gov",
    "owasp.org",
    "cloudflare.com",
    "stripe.com",
    "npmjs.com",
    "pypi.org",
    "docker.com",
    "ubuntu.com",
    "microsoft.com",
    "apple.com",
    "google.com",
    "amazon.com",
    "paypal.com",
    "dropbox.com",
    "example.org",
    "ietf.org",
    "w3.org",
    "arxiv.org",
]

_BENIGN_PATHS = [
    "/",
    "/docs/getting-started",
    "/security/advisories",
    "/blog/2026/release-notes",
    "/api/v2/reference",
    "/support/articles/overview",
    "/products/enterprise",
    "/pricing",
    "/about/team",
    "/guides/authentication",
    "/download/checksums",
    "/en-us/documentation/overview",
    "/status",
]

_PHISH_HOSTS = [
    "verify-account-portal",
    "secure-login-update",
    "auth-session-check",
    "billing-confirm-desk",
    "wallet-restore-now",
    "support-ticket-auth",
    "credential-recovery-hub",
    "identity-validation-srv",
    "mfa-reset-portal",
    "invoice-download-cdn",
]


def _random_entropy_token(rng: random.Random, length: int = 12) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def build_url_dataset(n_per_class: int = 900, seed: int = 42) -> list[tuple[str, int]]:
    """Generate a diverse, reproducible labeled URL dataset covering benign and malicious patterns."""
    rng = random.Random(seed)
    records: list[tuple[str, int]] = []

    brands = list(PROTECTED_BRANDS.keys())
    suspicious_tlds = sorted(SUSPICIOUS_TLDS)
    shorteners = sorted(SHORTENER_DOMAINS)

    # Benign samples (including realistic SaaS login URLs, hyphenated domains, and query tokens)
    for i in range(n_per_class):
        domain = rng.choice(_BENIGN_DOMAINS)
        path = rng.choice(_BENIGN_PATHS)
        sub = "" if rng.random() < 0.6 else rng.choice(["www.", "docs.", "api.", "status.", "blog.", "auth."])
        scheme = "https" if rng.random() < 0.94 else "http"
        query = f"?page={rng.randint(1, 20)}&lang=en" if rng.random() < 0.25 else ""
        if i % 10 == 0:
            path = "/login" if domain in {"github.com", "microsoft.com", "paypal.com"} else "/account/settings"
        elif i % 12 == 0:
            domain = f"my-company-portal-{rng.randint(10, 99)}.co.uk"
            path = "/reports/q4-summary"
        elif i % 14 == 0:
            domain = f"cloud-workspace-{rng.randint(1, 50)}.com"
            path = "/signin/sso"
        elif i % 25 == 0:
            # Benign edge cases with shorteners or dev paths
            domain = rng.choice(["bit.ly", "lnkd.in"])
            path = f"/docs-{rng.randint(100, 999)}"
        url = f"{scheme}://{sub}{domain}{path}{query}"
        records.append((url, 0))

    # Phishing & Malware samples across realistic attack families (including harder HTTPS lures)
    for i in range(n_per_class):
        pattern = i % 8
        brand = rng.choice(brands)
        tld = rng.choice(suspicious_tlds)
        host_base = rng.choice(_PHISH_HOSTS)

        if pattern == 0:
            url = f"http://{brand}.com.{host_base}.{tld}/login/verify?session={_random_entropy_token(rng, 10)}"
        elif pattern == 1:
            leet_brand = brand.replace("o", "0").replace("l", "1").replace("a", "4")
            url = f"http://{leet_brand}-secure-{_random_entropy_token(rng, 5)}.{tld}/account/confirm/password"
        elif pattern == 2:
            ip = f"{rng.randint(45, 212)}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            ext = rng.choice([".exe", ".ps1", ".zip", ".html", ""])
            port = f":{rng.choice([8080, 8443, 8888])}" if rng.random() < 0.5 else ""
            url = f"http://{ip}{port}/update/invoice{ext}?token={_random_entropy_token(rng, 8)}"
        elif pattern == 3:
            url = f"https://{brand}.com@xn--{brand[:4]}-{_random_entropy_token(rng, 4)}.{tld}/oauth/login"
        elif pattern == 4:
            url = f"https://secure.login.{brand}.account-check.{_random_entropy_token(rng, 8)}.{tld}/mfa/verify"
        elif pattern == 5:
            short = rng.choice(shorteners)
            url = f"http://{short}/{_random_entropy_token(rng, 7)}?redirect=verify-wallet"
        elif pattern == 6:
            # Harder HTTPS phishing domain with neutral .com TLD and brand impersonation
            url = f"https://{brand}-helpdesk-{rng.randint(10, 99)}.com/portal/auth"
        else:
            url = (
                f"http://{_random_entropy_token(rng, 14)}-{host_base}.com/"
                f"billing/invoice-{rng.randint(100, 999)}.exe?verify=1"
            )
        records.append((url, 1))

    rng.shuffle(records)
    return records


def train_and_evaluate() -> dict:
    """Train XGBoost URL classifier, evaluate metrics, and persist serialized artifacts."""
    dataset_dir = REPO_ROOT / "datasets" / "urls"
    artifacts_dir = REPO_ROOT / "ml" / "artifacts"
    backend_mirror_dir = REPO_ROOT / "backend" / "ml_artifacts"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    backend_mirror_dir.mkdir(parents=True, exist_ok=True)

    dataset = build_url_dataset(n_per_class=900, seed=42)
    csv_path = dataset_dir / "url_benchmark_dataset.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        writer.writerows(dataset)

    X_rows: list[list[float]] = []
    y_rows: list[int] = []
    for url, label in dataset:
        parsed = normalize_and_parse_url(url)
        X_rows.append(extract_url_ml_feature_vector(parsed.features))
        y_rows.append(label)

    X = np.asarray(X_rows, dtype=float)
    y = np.asarray(y_rows, dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    clf = XGBClassifier(
        n_estimators=160,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
        random_state=42,
        n_jobs=1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, y_pred)

    importances = {
        name: round(float(val), 4)
        for name, val in sorted(
            zip(URL_ML_FEATURE_NAMES, clf.feature_importances_, strict=True),
            key=lambda pair: pair[1],
            reverse=True,
        )
    }

    metrics = {
        "model_version": MODEL_VERSION,
        "algorithm": "XGBoostClassifier",
        "dataset_size": len(dataset),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred)), 4),
        "recall": round(float(recall_score(y_test, y_pred)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": {
            "tn": int(cm[0][0]),
            "fp": int(cm[0][1]),
            "fn": int(cm[1][0]),
            "tp": int(cm[1][1]),
        },
        "top_feature_importances": dict(list(importances.items())[:8]),
    }

    bundle = {
        "model": clf,
        "model_version": MODEL_VERSION,
        "feature_names": list(URL_ML_FEATURE_NAMES),
        "metrics": metrics,
    }

    model_path = artifacts_dir / "url_xgboost_model.joblib"
    metrics_path = artifacts_dir / "url_model_metrics.json"
    joblib.dump(bundle, model_path, compress=3)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    shutil.copy2(model_path, backend_mirror_dir / model_path.name)
    shutil.copy2(metrics_path, backend_mirror_dir / metrics_path.name)
    return metrics


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary, indent=2))
