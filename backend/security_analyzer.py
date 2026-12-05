"""Deterministic security log analysis module (defensive / read-only).

Detects brute-force patterns, multiple failed login attempts, unusual off-hours
external logins, repeated authentication failures, and unauthorized privilege
escalation attempts using Pandas and explicit Python rules.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from utils.config import Settings, get_settings
from utils.helpers import severity_rank


class SecurityAnalyzer:
    """Analyzes security event logs with deterministic detection rules."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.security_logs_path: Path = self.settings.data_dir / "security_logs.csv"

    def load_logs_dataframe(self, path: Path | None = None) -> pd.DataFrame:
        """Load and clean security logs CSV using Pandas."""
        target = path or self.security_logs_path
        if not target.exists():
            raise FileNotFoundError(f"Security log file not found: {target}")

        df = pd.read_csv(target)
        return self._clean_dataframe(df)

    def _clean_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        required_cols = [
            "timestamp",
            "source_ip",
            "target_server",
            "username",
            "event_type",
            "status",
        ]
        missing = [c for c in required_cols if c not in df.columns]
        if missing:
            raise ValueError(f"Security log CSV is missing required columns: {missing}")

        cleaned = df.copy()
        cleaned["timestamp_dt"] = pd.to_datetime(cleaned["timestamp"], utc=True, errors="coerce")
        cleaned = cleaned.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")

        for col in ["source_ip", "target_server", "username", "event_type", "status"]:
            cleaned[col] = cleaned[col].astype(str).str.strip()

        cleaned["status"] = cleaned["status"].str.lower()
        cleaned["event_type"] = cleaned["event_type"].str.lower()
        cleaned["auth_method"] = (
            cleaned["auth_method"].astype(str).str.strip().str.lower()
            if "auth_method" in cleaned.columns
            else "unknown"
        )
        cleaned["geo_location"] = (
            cleaned["geo_location"].astype(str).str.strip()
            if "geo_location" in cleaned.columns
            else "Unknown"
        )
        cleaned["details"] = (
            cleaned["details"].astype(str).str.strip()
            if "details" in cleaned.columns
            else ""
        )
        return cleaned.reset_index(drop=True)

    def analyze_dataframe(self, df: pd.DataFrame) -> dict[str, Any]:
        """Run deterministic security detection rules on a cleaned security DataFrame."""
        cleaned = self._clean_dataframe(df) if "timestamp_dt" not in df.columns else df.copy()
        alerts: list[dict[str, Any]] = []
        flagged_indices: set[int] = set()

        window = pd.Timedelta(minutes=self.settings.brute_force_window_minutes)
        threshold = self.settings.failed_login_threshold

        # Rule 1: Potential brute-force / multiple failed auth attempts per (source_ip, target_server)
        failed_df = cleaned[cleaned["status"] == "failed"]
        for (source_ip, target_server), group in failed_df.groupby(["source_ip", "target_server"]):
            group = group.sort_values("timestamp_dt")
            times = list(group["timestamp_dt"])
            # Sliding window check
            max_in_window = 0
            window_rows = group
            for idx_pos, start_ts in enumerate(times):
                end_ts = start_ts + window
                sub = group[(group["timestamp_dt"] >= start_ts) & (group["timestamp_dt"] <= end_ts)]
                if len(sub) > max_in_window:
                    max_in_window = len(sub)
                    window_rows = sub

            if max_in_window >= threshold:
                usernames = sorted(window_rows["username"].unique().tolist())
                privileged_targeted = any(u in {"root", "admin", "administrator", "postgres"} for u in usernames)
                severity = "critical" if (max_in_window >= 10 or privileged_targeted) else "high"
                flagged_indices.update(window_rows.index.tolist())
                alerts.append(
                    {
                        "alert_id": f"SEC-BF-{source_ip.replace('.', '-')}-{target_server}",
                        "rule_name": "Brute-Force / Repeated Failed Logins",
                        "severity": severity,
                        "source_ip": source_ip,
                        "target_server": target_server,
                        "event_count": int(max_in_window),
                        "window_minutes": self.settings.brute_force_window_minutes,
                        "usernames": usernames,
                        "first_seen": window_rows["timestamp_dt"].min().strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "last_seen": window_rows["timestamp_dt"].max().strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "evidence": (
                            f"{max_in_window} failed authentication attempts from {source_ip} against "
                            f"{target_server} within {self.settings.brute_force_window_minutes} minutes "
                            f"(targeted users: {', '.join(usernames)})."
                        ),
                        "recommended_defensive_actions": [
                            f"Review and block or rate-limit source IP {source_ip} at the perimeter firewall/WAF.",
                            "Verify SSH PasswordAuthentication is disabled and enforce key-based auth + MFA.",
                            f"Inspect auth logs on {target_server} to confirm no successful login followed these attempts.",
                        ],
                    }
                )

        # Rule 2: Unusual off-hours / external password login success
        for idx, row in cleaned.iterrows():
            if row["status"] == "success":
                hour_utc = int(row["timestamp_dt"].hour)
                geo = str(row["geo_location"])
                is_external_or_unknown = any(
                    tag in geo.lower() for tag in ["unknown", "external", "offhours"]
                )
                is_off_hours = 0 <= hour_utc < 5
                if is_external_or_unknown and (is_off_hours or row["auth_method"] == "password"):
                    flagged_indices.add(idx)
                    alerts.append(
                        {
                            "alert_id": f"SEC-ANOM-{row['target_server']}-{idx}",
                            "rule_name": "Unusual Off-Hours External Login",
                            "severity": "critical",
                            "source_ip": row["source_ip"],
                            "target_server": row["target_server"],
                            "event_count": 1,
                            "window_minutes": 0,
                            "usernames": [row["username"]],
                            "first_seen": row["timestamp_dt"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "last_seen": row["timestamp_dt"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "evidence": (
                                f"Successful {row['auth_method']} login by '{row['username']}' on "
                                f"{row['target_server']} from {row['source_ip']} ({geo}) at "
                                f"{row['timestamp_dt'].strftime('%H:%M:%SZ')} UTC."
                            ),
                            "recommended_defensive_actions": [
                                f"Confirm immediately whether '{row['username']}' authorized this session.",
                                "Revoke active sessions and rotate credentials/SSH keys for the account.",
                                "Restrict SSH/database bastion access to VPN or trusted corporate CIDR blocks.",
                            ],
                        }
                    )

        # Rule 3: Unexpected privilege escalation (sudo_escalation)
        sudo_rows = cleaned[cleaned["event_type"] == "sudo_escalation"]
        for idx, row in sudo_rows.iterrows():
            flagged_indices.add(idx)
            sev = "critical" if row["status"] == "success" else "high"
            alerts.append(
                {
                    "alert_id": f"SEC-SUDO-{row['target_server']}-{idx}",
                    "rule_name": "Unauthorized Privilege Escalation Attempt",
                    "severity": sev,
                    "source_ip": row["source_ip"],
                    "target_server": row["target_server"],
                    "event_count": 1,
                    "window_minutes": 0,
                    "usernames": [row["username"]],
                    "first_seen": row["timestamp_dt"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen": row["timestamp_dt"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "evidence": (
                        f"Privilege escalation event ({row['status']}) by '{row['username']}' on "
                        f"{row['target_server']} from {row['source_ip']}: {row['details']}."
                    ),
                    "recommended_defensive_actions": [
                        f"Audit /etc/sudoers and PAM rules on {row['target_server']}.",
                        f"Verify integrity of service account '{row['username']}' and check running processes.",
                    ],
                }
            )

        # Rule 4: Repeated auth failures (3-4 attempts) or isolated low-severity failures
        remaining_failed = failed_df.loc[~failed_df.index.isin(flagged_indices)]
        for (source_ip, target_server), group in remaining_failed.groupby(["source_ip", "target_server"]):
            count = len(group)
            usernames = sorted(group["username"].unique().tolist())
            severity = "medium" if count >= 3 else "low"
            rule_name = (
                "Repeated Authentication Failures"
                if count >= 3
                else "Isolated Authentication Failure"
            )
            alerts.append(
                {
                    "alert_id": f"SEC-FAIL-{source_ip.replace('.', '-')}-{target_server}",
                    "rule_name": rule_name,
                    "severity": severity,
                    "source_ip": source_ip,
                    "target_server": target_server,
                    "event_count": int(count),
                    "window_minutes": self.settings.brute_force_window_minutes,
                    "usernames": usernames,
                    "first_seen": group["timestamp_dt"].min().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen": group["timestamp_dt"].max().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "evidence": (
                        f"{count} failed authentication event(s) from {source_ip} on {target_server} "
                        f"for user(s): {', '.join(usernames)}."
                    ),
                    "recommended_defensive_actions": [
                        "Monitor source IP for escalation above threshold.",
                        "Verify if a misconfigured service or expired credential is retrying.",
                    ],
                }
            )

        alerts.sort(key=lambda a: (severity_rank(a["severity"]), a["event_count"]), reverse=True)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for alert in alerts:
            sev = alert["severity"]
            if sev in severity_counts:
                severity_counts[sev] += 1

        export_df = cleaned.drop(columns=["timestamp_dt"], errors="ignore")
        return {
            "is_simulated": True,
            "data_source_note": "Simulated security authentication events analyzed via deterministic Python rules",
            "summary": {
                "total_events": int(len(cleaned)),
                "failed_events": int((cleaned["status"] == "failed").sum()),
                "success_events": int((cleaned["status"] == "success").sum()),
                "total_alerts": len(alerts),
                "severity_counts": severity_counts,
            },
            "alerts": alerts,
            "events": export_df.to_dict(orient="records"),
        }

    def analyze_default_logs(self) -> dict[str, Any]:
        """Load and analyze the default sample security logs."""
        df = self.load_logs_dataframe()
        return self.analyze_dataframe(df)

    def build_context_summary(self) -> str:
        """Build a concise factual security summary for the AI Copilot."""
        result = self.analyze_default_logs()
        summary = result["summary"]
        sc = summary["severity_counts"]
        lines = [
            "[SIMULATED SECURITY LOG ANALYSIS - DETERMINISTIC RULES]",
            (
                f"Events: {summary['total_events']} total ({summary['failed_events']} failed, "
                f"{summary['success_events']} success) | Active Alerts: {summary['total_alerts']} "
                f"(Critical={sc['critical']}, High={sc['high']}, Medium={sc['medium']}, Low={sc['low']})"
            ),
        ]
        for alert in result["alerts"]:
            lines.append(
                f"- [{alert['severity'].upper()}] {alert['rule_name']} | "
                f"IP={alert['source_ip']} -> {alert['target_server']} | Evidence: {alert['evidence']}"
            )
        return "\n".join(lines)

    def build_compact_context(self, max_alerts: int = 4) -> str:
        """Return a token-efficient security alert summary for LLM prompting."""
        result = self.analyze_default_logs()
        summary = result["summary"]
        sc = summary["severity_counts"]
        lines = [
            (
                f"[SECURITY] events={summary['total_events']} (failed={summary['failed_events']}) | "
                f"alerts={summary['total_alerts']} (crit={sc['critical']}, high={sc['high']}, "
                f"med={sc['medium']}, low={sc['low']})"
            )
        ]
        for alert in result["alerts"][:max_alerts]:
            lines.append(
                f"- [{alert['severity'].upper()}] {alert['rule_name']}: "
                f"{alert['source_ip']} -> {alert['target_server']} | {alert['evidence']}"
            )
        return "\n".join(lines)
