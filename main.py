"""
main.py

Entry point for the Python-based SIEM Log Analyzer.

Two primary use cases:
    1. Run the log analysis on a given file.
    2. Start the Flask dashboard (after analysis has been run).
"""

import argparse
import json
from pathlib import Path
from typing import Tuple

from alert_manager import AlertManager
from dashboard import create_app
from detector import DetectionEngine
from log_reader import read_log_file
from parser import parse_log_line


def analyze_log_file(log_path: str, state_path: str = "state.json") -> Tuple[int, int]:
    """
    Analyze a single authentication log file.

    This function:
        - Reads the log file line by line.
        - Parses each line into structured events.
        - Feeds events into the detection engine.
        - Persists generated alerts to alerts.log.
        - Writes aggregated dashboard metrics to state.json.

    :param log_path: Path to the authentication log file.
    :param state_path: Path where aggregated state will be stored.
    :return: Tuple (total_events, failed_logins).
    """
    detection_engine = DetectionEngine()
    alert_manager = AlertManager(alert_log_path="alerts.log")

    total_events = 0
    failed_logins = 0

    for line in read_log_file(log_path):
        total_events += 1
        event = parse_log_line(line)

        if event.event_type == "failed_login":
            failed_logins += 1

        for alert in detection_engine.process_event(event):
            alert_manager.record_alert(alert)

    # Persist aggregated state for dashboard usage.
    state = alert_manager.to_dashboard_state(
        total_events=total_events,
        failed_logins=failed_logins,
    )
    Path(state_path).write_text(json.dumps(state, indent=2), encoding="utf-8")

    return total_events, failed_logins


def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments for the SIEM tool.

    :return: Namespace with parsed arguments.
    """
    parser = argparse.ArgumentParser(description="Python-based SIEM Log Analyzer")
    parser.add_argument(
        "--log-file",
        default="sample_logs/auth.log",
        help="Path to the authentication log file (default: sample_logs/auth.log).",
    )
    parser.add_argument(
        "--analyze",
        action="store_true",
        help="Run log analysis on the provided log file.",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Start the Flask dashboard (requires that analysis has been run).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dashboard host (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Dashboard port (default: 5000).",
    )
    return parser.parse_args()


def main() -> None:
    """
    Main entry function to coordinate analysis and dashboard.

    Users can:
        - Run only analysis.
        - Start only the dashboard.
        - Run analysis and then start the dashboard in a single command.
    """
    args = parse_args()

    if not args.analyze and not args.dashboard:
        # Default to analysis using the sample log.
        args.analyze = True

    if args.analyze:
        print(f"[+] Analyzing log file: {args.log_file}")
        total, failed = analyze_log_file(args.log_file)
        print(f"[+] Analysis complete. Total events: {total}, Failed logins: {failed}")
        print("[+] Alerts written to alerts.log")
        print("[+] Aggregated state written to state.json")

    if args.dashboard:
        print(f"[+] Starting dashboard at http://{args.host}:{args.port}")
        app = create_app()
        app.run(host=args.host, port=args.port, debug=True)


if __name__ == "__main__":
    main()

