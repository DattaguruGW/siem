"""
parser.py

Module responsible for parsing raw Linux authentication log lines
into structured Python dictionaries.
"""

import re
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, Optional

# Example auth.log line formats this parser focuses on:
# - "Jan  1 12:34:56 host sshd[12345]: Failed password for invalid user admin from 192.0.2.1 port 54321 ssh2"
# - "Jan  1 12:35:01 host sshd[12345]: Accepted password for user1 from 192.0.2.1 port 54321 ssh2"
# - "Jan  1 12:36:00 host sudo:   user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/bin/bash"


MONTH_DAY_TIME_HOST_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
)

PROCESS_RE = re.compile(r"(?P<process>[a-zA-Z0-9_\-/]+)(?:\[(?P<pid>\d+)])?:\s+(?P<message>.*)$")

IP_RE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")

FAILED_LOGIN_RE = re.compile(r"Failed password for (invalid user )?(?P<user>\S+)")
SUCCESS_LOGIN_RE = re.compile(r"Accepted password for (?P<user>\S+)")
SUDO_RE = re.compile(r"sudo:")


@dataclass
class ParsedLogEvent:
    """
    Structured representation of a single auth log line.
    """

    raw: str
    timestamp: Optional[datetime]
    host: Optional[str]
    process: Optional[str]
    pid: Optional[int]
    message: str
    ip: Optional[str]
    username: Optional[str]
    event_type: Optional[str]

    def to_dict(self) -> Dict:
        """
        Convert the dataclass to a serializable dictionary.

        :return: Dictionary representation of the event.
        """
        data = asdict(self)
        # Serialize datetime into ISO 8601 string for JSON compatibility.
        if self.timestamp is not None:
            data["timestamp"] = self.timestamp.isoformat()
        else:
            data["timestamp"] = None
        return data


def _parse_timestamp(month: str, day: str, time_str: str) -> datetime:
    """
    Parse the timestamp components from the log entry.

    The year is not present in typical Linux auth logs, so this function
    uses the current year for educational simplicity.

    :param month: Abbreviated month name (e.g., 'Jan').
    :param day: Day of month as string.
    :param time_str: Time in HH:MM:SS format.
    :return: Parsed datetime object (naive, local time).
    """
    current_year = datetime.now().year
    combined = f"{current_year} {month} {int(day):02d} {time_str}"
    return datetime.strptime(combined, "%Y %b %d %H:%M:%S")


def parse_log_line(line: str) -> ParsedLogEvent:
    """
    Parse a raw log line into a ParsedLogEvent structure.

    The function is resilient and will attempt best-effort parsing.
    Fields that cannot be extracted are set to None.

    :param line: Raw log line from the authentication log.
    :return: ParsedLogEvent instance.
    """
    timestamp = None
    host = None
    process = None
    pid = None
    message = line
    ip = None
    username = None
    event_type = None

    # Extract timestamp and host.
    header_match = MONTH_DAY_TIME_HOST_RE.match(line)
    remaining = line
    if header_match:
        month = header_match.group("month")
        day = header_match.group("day")
        time_str = header_match.group("time")
        host = header_match.group("host")
        timestamp = _parse_timestamp(month, day, time_str)
        remaining = line[header_match.end() :]

    # Extract process, pid, and message.
    process_match = PROCESS_RE.match(remaining)
    if process_match:
        process = process_match.group("process")
        pid_str = process_match.group("pid")
        pid = int(pid_str) if pid_str is not None else None
        message = process_match.group("message")

    # Extract IP if present in the message.
    ip_match = IP_RE.search(message)
    if ip_match:
        ip = ip_match.group("ip")

    # Classify event type and username.
    if FAILED_LOGIN_RE.search(message):
        match = FAILED_LOGIN_RE.search(message)
        username = match.group("user")
        event_type = "failed_login"
    elif SUCCESS_LOGIN_RE.search(message):
        match = SUCCESS_LOGIN_RE.search(message)
        username = match.group("user")
        event_type = "successful_login"
    elif SUDO_RE.search(message):
        # For sudo lines the username usually appears before the colon.
        # Example: "sudo:   user1 : TTY=..."
        sudo_user_match = re.search(r"sudo:\s*(?P<user>[a-zA-Z0-9_.-]+)\s*:", message)
        if sudo_user_match:
            username = sudo_user_match.group("user")
        event_type = "sudo"

    return ParsedLogEvent(
        raw=line,
        timestamp=timestamp,
        host=host,
        process=process,
        pid=pid,
        message=message,
        ip=ip,
        username=username,
        event_type=event_type,
    )


__all__ = ["ParsedLogEvent", "parse_log_line"]

