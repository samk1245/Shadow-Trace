"""Pandas CSV schema validator and behavioral feature pipeline for authentication logs."""

import io
import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime

import numpy as np
import pandas as pd

from app.core.exceptions import BadRequestError

MAX_LOGIN_CSV_ROWS = 25_000

LOGIN_ML_FEATURE_NAMES: tuple[str, ...] = (
    "hour_of_day",
    "is_off_hours",
    "is_failed",
    "user_fail_rate",
    "ip_fail_rate",
    "user_events_15m",
    "ip_events_15m",
    "ip_distinct_users",
    "user_distinct_ips",
    "user_distinct_countries",
    "country_changed_rapidly",
    "failed_before_success",
    "is_rare_user_country",
    "is_rare_user_ip",
)

_COLUMN_ALIASES: dict[str, str] = {
    "timestamp": "event_timestamp",
    "event_timestamp": "event_timestamp",
    "time": "event_timestamp",
    "datetime": "event_timestamp",
    "username": "username",
    "user": "username",
    "email": "username",
    "account": "username",
    "source_ip": "source_ip",
    "ip_address": "source_ip",
    "ip": "source_ip",
    "status": "status",
    "outcome": "status",
    "result": "status",
    "country_code": "country_code",
    "country": "country_code",
    "city": "city",
    "user_agent": "user_agent",
    "ua": "user_agent",
    "failure_reason": "failure_reason",
    "reason": "failure_reason",
}

_STATUS_NORMALIZATION: dict[str, str] = {
    "success": "success",
    "succeeded": "success",
    "ok": "success",
    "allow": "success",
    "allowed": "success",
    "failed": "failed",
    "fail": "failed",
    "failure": "failed",
    "denied": "failed",
    "error": "failed",
    "mfa_challenge": "mfa_challenge",
    "mfa": "mfa_challenge",
    "challenge": "mfa_challenge",
}


@dataclass(slots=True)
class EngineeredLoginBatch:
    dataframe: pd.DataFrame
    feature_matrix: np.ndarray
    behavioral_reasons: list[list[str]]
    behavioral_scores: list[float]


def parse_and_validate_login_csv(raw_bytes: bytes) -> pd.DataFrame:
    """Validate CSV structure, required columns, timestamps, IP addresses, and statuses."""
    if not raw_bytes.strip():
        raise BadRequestError("Uploaded login CSV file is empty.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BadRequestError("Login CSV must be valid UTF-8 text.") from exc

    try:
        df = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
    except Exception as exc:
        raise BadRequestError(f"Malformed CSV format: {exc}") from exc

    if df.empty:
        raise BadRequestError("Login CSV contains headers but zero log rows.")
    if len(df) > MAX_LOGIN_CSV_ROWS:
        raise BadRequestError(
            f"Login CSV exceeds maximum allowed {MAX_LOGIN_CSV_ROWS:,} rows per batch."
        )

    renamed: dict[str, str] = {}
    for col in df.columns:
        canonical = _COLUMN_ALIASES.get(str(col).strip().lower())
        if canonical and canonical not in renamed.values():
            renamed[col] = canonical
    df = df.rename(columns=renamed)

    required = {"event_timestamp", "username", "source_ip", "status"}
    missing = sorted(required - set(df.columns))
    if missing:
        raise BadRequestError(
            f"Login CSV is missing required column(s): {', '.join(missing)}. "
            "Required columns: timestamp/event_timestamp, username, source_ip, status."
        )

    for optional_col in ("country_code", "city", "user_agent", "failure_reason"):
        if optional_col not in df.columns:
            df[optional_col] = ""

    # Validate & normalize every row cleanly
    timestamps: list[datetime] = []
    statuses: list[str] = []
    usernames: list[str] = []
    ips: list[str] = []

    for idx, row in df.iterrows():
        row_num = int(idx) + 2  # 1-indexed + header row
        raw_ts = str(row["event_timestamp"]).strip()
        try:
            parsed_ts = pd.to_datetime(raw_ts, utc=True)
            if pd.isna(parsed_ts):
                raise ValueError("NaT")
            timestamps.append(parsed_ts.to_pydatetime().astimezone(UTC))
        except Exception as exc:
            raise BadRequestError(f"Row {row_num}: invalid timestamp '{raw_ts}'.") from exc

        username = str(row["username"]).strip()
        if not username:
            raise BadRequestError(f"Row {row_num}: username cannot be empty.")
        usernames.append(username[:255])

        raw_ip = str(row["source_ip"]).strip()
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
            ips.append(str(ip_obj))
        except ValueError as exc:
            raise BadRequestError(f"Row {row_num}: invalid IP address '{raw_ip}'.") from exc

        raw_status = str(row["status"]).strip().lower()
        norm_status = _STATUS_NORMALIZATION.get(raw_status)
        if not norm_status:
            raise BadRequestError(
                f"Row {row_num}: unsupported status '{raw_status}'. "
                "Expected success, failed, or mfa_challenge."
            )
        statuses.append(norm_status)

    cleaned = pd.DataFrame(
        {
            "event_timestamp": pd.Series(timestamps, dtype="object"),
            "username": usernames,
            "source_ip": ips,
            "status": statuses,
            "country_code": df["country_code"].astype(str).str.strip().str.upper().str[:8],
            "city": df["city"].astype(str).str.strip().str[:120],
            "user_agent": df["user_agent"].astype(str).str.strip().str[:512],
            "failure_reason": df["failure_reason"].astype(str).str.strip().str[:128],
        }
    )
    cleaned["_orig_order"] = np.arange(len(cleaned))
    cleaned = cleaned.sort_values("event_timestamp", kind="mergesort").reset_index(drop=True)
    return cleaned


def engineer_login_features(df: pd.DataFrame) -> EngineeredLoginBatch:
    """Compute Pandas temporal, burst, geo-delta, and novelty features for each login row."""
    work = df.copy()
    ts_series = pd.to_datetime(work["event_timestamp"], utc=True)
    work["hour_of_day"] = ts_series.dt.hour.astype(float)
    work["is_off_hours"] = ((work["hour_of_day"] < 6) | (work["hour_of_day"] >= 23)).astype(float)
    work["is_failed"] = (work["status"] == "failed").astype(float)

    user_fail_rate_map = work.groupby("username")["is_failed"].mean().to_dict()
    ip_fail_rate_map = work.groupby("source_ip")["is_failed"].mean().to_dict()
    ip_distinct_users_map = work.groupby("source_ip")["username"].nunique().to_dict()
    user_distinct_ips_map = work.groupby("username")["source_ip"].nunique().to_dict()

    non_empty_countries = work[work["country_code"] != ""]
    user_distinct_countries_map = (
        non_empty_countries.groupby("username")["country_code"].nunique().to_dict()
        if not non_empty_countries.empty
        else {}
    )

    user_total_counts = work["username"].value_counts().to_dict()
    user_country_counts = work.groupby(["username", "country_code"]).size().to_dict()
    user_ip_counts = work.groupby(["username", "source_ip"]).size().to_dict()

    epochs = ts_series.astype("int64") // 10**9
    epochs_arr = epochs.to_numpy()
    usernames_arr = work["username"].tolist()
    ips_arr = work["source_ip"].tolist()
    countries_arr = work["country_code"].tolist()
    statuses_arr = work["status"].tolist()
    hours_arr = work["hour_of_day"].tolist()

    n = len(work)
    user_events_15m = np.ones(n, dtype=float)
    ip_events_15m = np.ones(n, dtype=float)
    country_changed_rapidly = np.zeros(n, dtype=float)
    failed_before_success = np.zeros(n, dtype=float)
    is_rare_user_country = np.zeros(n, dtype=float)
    is_rare_user_ip = np.zeros(n, dtype=float)

    user_indices: dict[str, list[int]] = {}
    ip_indices: dict[str, list[int]] = {}
    for i in range(n):
        user_indices.setdefault(usernames_arr[i], []).append(i)
        ip_indices.setdefault(ips_arr[i], []).append(i)

    # Sliding 15-minute (900s) burst counts per user & per IP
    for idxs in user_indices.values():
        left = 0
        recent_failed = 0
        prev_country = ""
        prev_country_epoch = -1
        for pos, row_idx in enumerate(idxs):
            t_cur = int(epochs_arr[row_idx])
            while left < pos and t_cur - int(epochs_arr[idxs[left]]) > 900:
                left += 1
            user_events_15m[row_idx] = float(pos - left + 1)

            # Check failed-then-success sequence within 30 minutes
            if statuses_arr[row_idx] == "failed":
                recent_failed += 1
            elif statuses_arr[row_idx] == "success":
                if recent_failed >= 3:
                    failed_before_success[row_idx] = 1.0
                recent_failed = 0

            c_cur = countries_arr[row_idx]
            if c_cur:
                if prev_country and c_cur != prev_country and (t_cur - prev_country_epoch) <= 7200:
                    country_changed_rapidly[row_idx] = 1.0
                prev_country = c_cur
                prev_country_epoch = t_cur

    for idxs in ip_indices.values():
        left = 0
        for pos, row_idx in enumerate(idxs):
            t_cur = int(epochs_arr[row_idx])
            while left < pos and t_cur - int(epochs_arr[idxs[left]]) > 900:
                left += 1
            ip_events_15m[row_idx] = float(pos - left + 1)

    for i in range(n):
        u = usernames_arr[i]
        c = countries_arr[i]
        ip = ips_arr[i]
        u_tot = user_total_counts.get(u, 1)
        if c and u_tot >= 3:
            c_freq = user_country_counts.get((u, c), 1) / u_tot
            if c_freq <= 0.2:
                is_rare_user_country[i] = 1.0
        if u_tot >= 4 and user_ip_counts.get((u, ip), 1) == 1:
            is_rare_user_ip[i] = 1.0

    # Compute per-event local IP failure rate and user-IP pair rarity rather than leaking
    # attacker geo counts back onto the victim's benign baseline rows.
    work["user_fail_rate"] = work["username"].map(user_fail_rate_map).astype(float)
    work["ip_fail_rate"] = work["source_ip"].map(ip_fail_rate_map).astype(float)
    work["user_events_15m"] = user_events_15m
    work["ip_events_15m"] = ip_events_15m
    work["ip_distinct_users"] = work["source_ip"].map(ip_distinct_users_map).astype(float)
    work["user_distinct_ips"] = np.where(is_rare_user_ip > 0.5, 2.0, 1.0)
    work["user_distinct_countries"] = np.where(is_rare_user_country > 0.5, 2.0, 1.0)
    work["country_changed_rapidly"] = country_changed_rapidly
    work["failed_before_success"] = failed_before_success
    work["is_rare_user_country"] = is_rare_user_country
    work["is_rare_user_ip"] = is_rare_user_ip

    feature_matrix = work[list(LOGIN_ML_FEATURE_NAMES)].to_numpy(dtype=float)

    behavioral_reasons: list[list[str]] = []
    behavioral_scores: list[float] = []

    for i in range(n):
        reasons: list[str] = []
        score = 0.0

        ip_burst = int(ip_events_15m[i])
        user_burst = int(user_events_15m[i])
        dist_users = int(work["ip_distinct_users"].iloc[i])
        u_fail_rate = float(work["user_fail_rate"].iloc[i])
        ip_f_rate = float(work["ip_fail_rate"].iloc[i])

        if ip_burst >= 5 and ip_f_rate >= 0.5:
            reasons.append(f"Brute-force burst: {ip_burst} attempts from {ips_arr[i]} within 15 minutes")
            score += 0.36
        elif user_burst >= 5 and u_fail_rate >= 0.5:
            reasons.append(f"Account attack burst: {user_burst} attempts for '{usernames_arr[i]}' within 15 minutes")
            score += 0.30

        if dist_users >= 3:
            reasons.append(f"Credential stuffing pattern: {ips_arr[i]} targeted {dist_users} distinct accounts")
            score += 0.35

        if country_changed_rapidly[i] > 0.5:
            reasons.append(
                f"Impossible travel / rapid geo jump involving {countries_arr[i]} within 2 hours"
            )
            score += 0.38

        if failed_before_success[i] > 0.5:
            reasons.append("Successful login immediately following multiple failed attempts (possible compromise)")
            score += 0.34

        if is_rare_user_country[i] > 0.5:
            reasons.append(f"Unfamiliar country '{countries_arr[i]}' for user '{usernames_arr[i]}'")
            score += 0.18

        if is_rare_user_ip[i] > 0.5:
            reasons.append(f"First-seen IP address {ips_arr[i]} for user '{usernames_arr[i]}'")
            score += 0.12

        if work["is_off_hours"].iloc[i] > 0.5:
            hr = int(hours_arr[i])
            reasons.append(f"Off-hours login activity ({hr:02d}:xx UTC)")
            score += 0.14

        if statuses_arr[i] == "failed" and u_fail_rate >= 0.6 and ip_burst < 5:
            reasons.append(f"Elevated failure ratio ({u_fail_rate:.0%}) on '{usernames_arr[i]}'")
            score += 0.14

        behavioral_reasons.append(reasons)
        behavioral_scores.append(min(1.0, round(score, 4)))

    return EngineeredLoginBatch(
        dataframe=work,
        feature_matrix=feature_matrix,
        behavioral_reasons=behavioral_reasons,
        behavioral_scores=behavioral_scores,
    )
