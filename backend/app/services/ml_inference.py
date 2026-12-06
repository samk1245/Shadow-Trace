"""Live ML model loader & inference engine for URL XGBoost and Login Isolation Forest."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.schemas.url_analysis import UrlLexicalFeatures
from app.services.login_features import EngineeredLoginBatch
from app.services.url_features import URL_ML_FEATURE_NAMES, extract_url_ml_feature_vector


@dataclass(slots=True)
class UrlMlPrediction:
    available: bool
    probability: float | None
    model_version: str | None
    drivers: list[str]


def _resolve_artifact_path(filename: str) -> Path | None:
    env_dir = os.environ.get("SHADOWTRACE_ML_DIR", "").strip()
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir) / filename)

    here = Path(__file__).resolve()
    backend_dir = here.parents[2]
    repo_dir = here.parents[3] if len(here.parents) > 3 else backend_dir
    candidates.extend(
        [
            repo_dir / "ml" / "artifacts" / filename,
            backend_dir / "ml_artifacts" / filename,
            Path("/app/ml_artifacts") / filename,
            Path("/app/ml/artifacts") / filename,
        ]
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


@lru_cache(maxsize=1)
def _load_url_bundle() -> dict[str, Any] | None:
    path = _resolve_artifact_path("url_xgboost_model.joblib")
    if path is None:
        return None
    return joblib.load(path)


@lru_cache(maxsize=1)
def _load_login_bundle() -> dict[str, Any] | None:
    path = _resolve_artifact_path("login_isolation_forest.joblib")
    if path is None:
        return None
    return joblib.load(path)


def _describe_url_drivers(features: UrlLexicalFeatures) -> list[str]:
    drivers: list[str] = []
    if features.brand_impersonation_hits:
        drivers.append(f"brand_impersonation={','.join(features.brand_impersonation_hits)}")
    if features.phishing_keyword_hits:
        drivers.append(f"phishing_keywords={len(features.phishing_keyword_hits)}")
    if not features.has_https:
        drivers.append("no_https=1")
    if features.has_suspicious_tld:
        drivers.append("suspicious_tld=1")
    if features.has_ip_literal:
        drivers.append("ip_literal=1")
    if features.has_punycode:
        drivers.append("punycode=1")
    if features.has_userinfo:
        drivers.append("userinfo_mask=1")
    if features.subdomain_count >= 2:
        drivers.append(f"subdomains={features.subdomain_count}")
    if features.hyphen_count >= 2:
        drivers.append(f"hyphens={features.hyphen_count}")
    if features.domain_entropy >= 3.6:
        drivers.append(f"domain_entropy={features.domain_entropy}")
    return drivers[:5]


def predict_url_phishing(features: UrlLexicalFeatures) -> UrlMlPrediction:
    """Run live XGBoost probability inference on extracted URL lexical features."""
    bundle = _load_url_bundle()
    if bundle is None:
        return UrlMlPrediction(
            available=False,
            probability=None,
            model_version=None,
            drivers=_describe_url_drivers(features),
        )

    model = bundle["model"]
    version = str(bundle.get("model_version", "url-xgb-v1.0.0"))
    vec = np.asarray([extract_url_ml_feature_vector(features)], dtype=float)
    prob = float(model.predict_proba(vec)[0][1])
    prob = round(max(0.0, min(1.0, prob)), 4)
    return UrlMlPrediction(
        available=True,
        probability=prob,
        model_version=version,
        drivers=_describe_url_drivers(features),
    )


def score_login_batch(engineered: EngineeredLoginBatch) -> tuple[list[float], list[bool], str]:
    """Score engineered login feature matrix using trained IsolationForest + behavioral signals."""
    n = len(engineered.dataframe)
    bundle = _load_login_bundle()
    if bundle is None:
        scores = [round(s, 4) for s in engineered.behavioral_scores]
        flags = [s >= 0.45 for s in scores]
        return scores, flags, "behavioral-fallback-v1"

    pipeline = bundle["pipeline"]
    version = str(bundle.get("model_version", "login-iforest-v1.0.0"))
    raw_decision = pipeline.decision_function(engineered.feature_matrix)

    scores: list[float] = []
    flags: list[bool] = []
    for idx in range(n):
        decision = float(raw_decision[idx])
        ml_prob = 1.0 / (1.0 + math.exp(-6.0 * (0.0 - decision)))
        beh_score = float(engineered.behavioral_scores[idx])
        combined = round(max(0.0, min(1.0, 0.50 * ml_prob + 0.50 * beh_score)), 4)
        is_anom = combined >= 0.45 or ml_prob >= 0.65
        scores.append(combined)
        flags.append(bool(is_anom))

    return scores, flags, version


def get_ml_models_telemetry() -> dict[str, Any]:
    """Return loaded model versions and evaluation metrics for system/dashboard inspection."""
    url_metrics_path = _resolve_artifact_path("url_model_metrics.json")
    login_metrics_path = _resolve_artifact_path("login_model_metrics.json")

    url_metrics = (
        json.loads(url_metrics_path.read_text(encoding="utf-8"))
        if url_metrics_path is not None
        else None
    )
    login_metrics = (
        json.loads(login_metrics_path.read_text(encoding="utf-8"))
        if login_metrics_path is not None
        else None
    )
    return {
        "url_classifier": {
            "status": "active" if _load_url_bundle() is not None else "unavailable",
            "feature_count": len(URL_ML_FEATURE_NAMES),
            "metrics": url_metrics,
        },
        "login_anomaly_detector": {
            "status": "active" if _load_login_bundle() is not None else "unavailable",
            "metrics": login_metrics,
        },
    }
