"""
detector.py

Module responsible for detecting suspicious authentication events
such as brute-force attempts, suspicious successful logins,
and privilege escalation.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import Deque, Dict, Iterable, Iterator, List, Optional

from parser import ParsedLogEvent


@dataclass
class Alert:
    """
    Structured security alert produced by the detection engine.
    """

    timestamp: datetime
    alert_type: str
    severity: str
    description: str
    source_ip: Optional[str]
    username: Optional[str]
    related_events: List[Dict]

    def to_dict(self) -> Dict:
        """
        Convert this alert into a JSON-serializable dictionary.

        :return: Dictionary representation of the alert.
        """
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


class DetectionEngine:
    """
    Stateful detection engine that consumes ParsedLogEvent objects and
    yields Alert instances based on defined detection rules.

    Detection rules implemented:
        - Brute-force login attempts:
          More than 5 failed logins within 1 minute from the same IP.
        - Successful login after multiple failures:
          Successful login from an IP that had at least 3 failed logins
          in the last 5 minutes.
        - Privilege escalation:
          Any sudo usage is treated as a lower-severity alert.
    """

    def __init__(self) -> None:
        """
        Initialize the detection engine and its internal state.
        """
        self.failed_login_windows: Dict[str, Deque[ParsedLogEvent]] = defaultdict(deque)
        self.failed_login_history: Dict[str, Deque[ParsedLogEvent]] = defaultdict(deque)

    def _cleanup_old_failures(
        self, ip: str, now: datetime, window: timedelta, history_store: Dict[str, Deque[ParsedLogEvent]]
    ) -> None:
        """
        Remove old failed login events from the specified window for a given IP.

        :param ip: Source IP address.
        :param now: Current event timestamp.
        :param window: Time window to keep events within.
        :param history_store: Dictionary mapping IPs to deques of events.
        """
        events = history_store[ip]
        while events and events[0].timestamp and now - events[0].timestamp > window:
            events.popleft()

    def _handle_failed_login(self, event: ParsedLogEvent) -> Iterator[Alert]:
        """
        Process a failed login event and emit brute-force alerts if needed.

        :param event: Parsed failed login event.
        :return: Iterator of generated alerts (may be empty).
        """
        if event.timestamp is None or event.ip is None:
            return iter(())

        now = event.timestamp

        # Short window for brute-force detection.
        window_short = timedelta(minutes=1)
        self.failed_login_windows[event.ip].append(event)
        self._cleanup_old_failures(event.ip, now, window_short, self.failed_login_windows)

        # Longer window for detecting successful login after failures.
        window_long = timedelta(minutes=5)
        self.failed_login_history[event.ip].append(event)
        self._cleanup_old_failures(event.ip, now, window_long, self.failed_login_history)

        # Brute-force condition: more than 5 failed logins within 1 minute.
        failures_in_window = list(self.failed_login_windows[event.ip])
        if len(failures_in_window) > 5:
            description = (
                f"Detected possible brute-force attack: "
                f"{len(failures_in_window)} failed logins within 1 minute from IP {event.ip}."
            )
            related_events = [e.to_dict() for e in failures_in_window]
            alert = Alert(
                timestamp=now,
                alert_type="brute_force_login",
                severity="High",
                description=description,
                source_ip=event.ip,
                username=event.username,
                related_events=related_events,
            )
            return iter([alert])

        return iter(())

    def _handle_successful_login(self, event: ParsedLogEvent) -> Iterator[Alert]:
        """
        Process a successful login event and emit alerts when the login
        follows multiple recent failures from the same IP.

        :param event: Parsed successful login event.
        :return: Iterator of generated alerts (may be empty).
        """
        if event.timestamp is None or event.ip is None:
            return iter(())

        now = event.timestamp
        window_long = timedelta(minutes=5)

        # Clean up historical failures.
        self._cleanup_old_failures(event.ip, now, window_long, self.failed_login_history)
        failures_recent = list(self.failed_login_history[event.ip])

        # Condition: at least 3 failures in last 5 minutes followed by a success.
        if len(failures_recent) >= 3:
            description = (
                f"Successful login for user '{event.username}' from IP {event.ip} "
                f"after {len(failures_recent)} failed attempts in the last 5 minutes."
            )
            related_events = [e.to_dict() for e in failures_recent] + [event.to_dict()]
            alert = Alert(
                timestamp=now,
                alert_type="success_after_failures",
                severity="Medium",
                description=description,
                source_ip=event.ip,
                username=event.username,
                related_events=related_events,
            )
            return iter([alert])

        return iter(())

    @staticmethod
    def _handle_sudo(event: ParsedLogEvent) -> Iterator[Alert]:
        """
        Process a sudo event and emit a privilege escalation alert.

        :param event: Parsed sudo event.
        :return: Iterator of one low-severity alert.
        """
        if event.timestamp is None:
            return iter(())

        description = (
            f"Sudo command executed by user '{event.username}' "
            f"on host '{event.host}' via process '{event.process}'."
        )
        alert = Alert(
            timestamp=event.timestamp,
            alert_type="privilege_escalation",
            severity="Low",
            description=description,
            source_ip=event.ip,
            username=event.username,
            related_events=[event.to_dict()],
        )
        return iter([alert])

    def process_event(self, event: ParsedLogEvent) -> Iterator[Alert]:
        """
        Process a single ParsedLogEvent and yield any resulting alerts.

        :param event: Structured log event.
        :return: Iterator of Alert objects generated from this event.
        """
        if event.event_type == "failed_login":
            return self._handle_failed_login(event)
        if event.event_type == "successful_login":
            return self._handle_successful_login(event)
        if event.event_type == "sudo":
            return self._handle_sudo(event)
        return iter(())

    def process_events(self, events: Iterable[ParsedLogEvent]) -> Iterator[Alert]:
        """
        Convenience generator that processes an iterable of events.

        :param events: Iterable of ParsedLogEvent objects.
        :return: Iterator of Alert objects produced from all events.
        """
        for event in events:
            for alert in self.process_event(event):
                yield alert


__all__ = ["Alert", "DetectionEngine"]

