"""
alert_manager.py

Module responsible for managing alerts:
    - Persisting alerts to a file (alerts.log).
    - Keeping simple in-memory statistics for dashboard usage.
"""

import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from detector import Alert


class AlertManager:
    """
    Handles storage of alerts and accumulation of basic statistics.
    """

    def __init__(self, alert_log_path: str = "alerts.log") -> None:
        """
        Initialize the alert manager.

        :param alert_log_path: Path to the file where alerts will be stored as JSON lines.
        """
        self.alert_log_path = Path(alert_log_path)
        self.alerts: List[Alert] = []
        self.severity_counts: Counter = Counter()
        self.suspicious_ips: Counter = Counter()

    def record_alert(self, alert: Alert) -> None:
        """
        Record a single alert both in memory and on disk.

        :param alert: Alert instance to record.
        """
        self.alerts.append(alert)
        self.severity_counts[alert.severity] += 1
        if alert.source_ip:
            self.suspicious_ips[alert.source_ip] += 1

        # Append alert as JSON line to the log file.
        self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.alert_log_path.open("a", encoding="utf-8") as handle:
            json.dump(alert.to_dict(), handle)
            handle.write("\n")

    def record_alerts(self, alerts: Iterable[Alert]) -> None:
        """
        Record multiple alerts in sequence.

        :param alerts: Iterable of Alert instances.
        """
        for alert in alerts:
            self.record_alert(alert)

    def to_dashboard_state(
        self,
        total_events: int,
        failed_logins: int,
    ) -> Dict:
        """
        Build a serializable state snapshot for the dashboard.

        :param total_events: Total number of processed log events.
        :param failed_logins: Total number of failed login events.
        :return: Dictionary containing dashboard metrics.
        """
        return {
            "total_events": total_events,
            "failed_logins": failed_logins,
            "suspicious_ips": dict(self.suspicious_ips),
            "alert_severity_counts": dict(self.severity_counts),
        }

    @staticmethod
    def load_alerts_from_file(alert_log_path: str = "alerts.log") -> List[Dict]:
        """
        Load alert entries from an existing alerts.log file.

        :param alert_log_path: Path to the alerts log file.
        :return: List of alert dictionaries.
        """
        path = Path(alert_log_path)
        if not path.is_file():
            return []
        with path.open("r", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


__all__ = ["AlertManager"]

