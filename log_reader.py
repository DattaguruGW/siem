"""
log_reader.py

Module responsible for reading raw log files line by line.
"""

from pathlib import Path
from typing import Iterable, Iterator


def read_log_file(path: str) -> Iterator[str]:
    """
    Read a log file and yield lines one by one.

    This function is a thin wrapper around Python's file handling
    that adds basic validation and makes it easy to mock in tests.

    :param path: Path to the log file.
    :return: Iterator over log lines.
    :raises FileNotFoundError: If the provided path does not exist.
    """
    log_path = Path(path)

    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    # Use 'errors=ignore' to be resilient against encoding issues in real logs.
    with log_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            # Strip the trailing newline for consistent downstream processing.
            yield line.rstrip("\n")


def read_logs(paths: Iterable[str]) -> Iterator[str]:
    """
    Read multiple log files in sequence and yield all lines.

    :param paths: Iterable of log file paths.
    :return: Iterator over all lines from all provided files.
    """
    for path in paths:
        for line in read_log_file(path):
            yield line


__all__ = ["read_log_file", "read_logs"]

