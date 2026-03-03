## Python SIEM Log Analyzer (Educational Project)

A small but complete **Python-based SIEM log analyzer** designed for learning and portfolio use.  
It parses Linux authentication logs (e.g. `/var/log/auth.log`), detects common security events, and exposes a simple **Flask dashboard**.

### Features

- **Log ingestion**
  - Reads Linux auth logs (e.g. `/var/log/auth.log`) line by line.
  - Sample log file included at `sample_logs/auth.log`.

- **Parsing & normalization**
  - Extracts timestamps, host, process, PID, message.
  - Extracts IP addresses and usernames using **regular expressions**.
  - Identifies event types:
    - Failed SSH logins.
    - Successful SSH logins.
    - `sudo` privilege escalation events.
  - Stores parsed logs as structured dictionaries (JSON friendly).

- **Detection logic**
  - **Brute-force login detection**  
    More than 5 failed logins within 1 minute from the same IP → **High** severity alert.
  - **Successful login after multiple failures**  
    Successful login from an IP that had ≥ 3 failures in the last 5 minutes → **Medium** severity alert.
  - **Privilege escalation detection**  
    Any `sudo` usage → **Low** severity alert.

- **Alerting**
  - Alerts include:
    - Timestamp
    - Type
    - Severity (Low / Medium / High)
    - Source IP
    - Username
    - Human-readable description
  - Alerts are written to `alerts.log` as **JSON lines** (one alert per line).

- **Dashboard (Flask)**
  - Displays:
    - **Total events** processed.
    - **Failed logins** count.
    - **Suspicious IPs** (from alerts).
    - **Alert severity distribution**.
    - Recent alerts table (last 20 alerts).
  - Modern, dark-themed single-page UI.

- **Modular architecture**
  - `log_reader.py` – reads raw log files.
  - `parser.py` – parses and normalizes log lines.
  - `detector.py` – applies security detection rules.
  - `alert_manager.py` – persists alerts and aggregates statistics.
  - `dashboard.py` – Flask dashboard to visualize results.
  - `main.py` – CLI entrypoint and orchestration.

---

### Project Structure

```text
.
├── alert_manager.py
├── dashboard.py
├── detector.py
├── log_reader.py
├── main.py
├── parser.py
├── requirements.txt
├── sample_logs
│   └── auth.log
└── README.md
```

---

### Installation

1. **Create and activate a virtual environment (recommended)**

```bash
cd siem
python -m venv .venv
.\.venv\Scripts\activate   # Windows PowerShell
```

2. **Install dependencies**

```bash
pip install -r requirements.txt
```

---

### Usage

#### 1. Run analysis on sample log data

From the project root:

```bash
python main.py --analyze --log-file sample_logs/auth.log
```

This will:

- Read `sample_logs/auth.log`.
- Parse and classify each event.
- Detect brute-force attempts, suspicious logins, and `sudo` usage.
- Write alerts to `alerts.log`.
- Write aggregated dashboard state to `state.json`.

#### 2. Start the dashboard (after analysis)

```bash
python main.py --dashboard
```

Then open your browser at:

```text
http://127.0.0.1:5000
```

You can also combine analysis and dashboard in one command:

```bash
python main.py --analyze --dashboard --log-file sample_logs/auth.log
```

#### 3. Analyze a real `/var/log/auth.log` (Linux)

If you copy this project to a Linux system with `auth.log`:

```bash
python main.py --analyze --log-file /var/log/auth.log
python main.py --dashboard
```

> Note: Ensure the user running the script has read access to `/var/log/auth.log`.

---

### How Detection Works (High Level)

- **Parsing**
  - Each line is parsed by `parse_log_line()` in `parser.py`.
  - A `ParsedLogEvent` object is built with:
    - `timestamp` (current year + log timestamp).
    - `host`, `process`, `pid`, `message`.
    - Extracted `ip` and `username`.
    - `event_type` = `failed_login`, `successful_login`, or `sudo`.

- **Detection**
  - `DetectionEngine` in `detector.py` maintains rolling windows of failed logins per IP.
  - When a new event arrives:
    - Failed logins update two internal windows:
      - 1-minute window → brute-force check.
      - 5-minute window → context for later successes.
    - Successful login checks recent failures from the same IP.
    - `sudo` events always generate a low-severity alert.

- **Alert Management**
  - `AlertManager` in `alert_manager.py`:
    - Stores alerts in memory.
    - Appends each alert as a JSON line to `alerts.log`.
    - Keeps track of:
      - Severity counts.
      - Suspicious IP counts.
    - Produces a single `state.json` snapshot for the dashboard.

- **Dashboard**
  - `dashboard.py` exposes a Flask app.
  - Reads:
    - `state.json` for aggregates.
    - `alerts.log` for recent alerts.
  - Renders a simple threat overview in a single HTML page.

---

### Files and Key Functions

- `log_reader.py`
  - `read_log_file(path)` – yields log lines from a file.
  - `read_logs(paths)` – yields lines from multiple files.

- `parser.py`
  - `ParsedLogEvent` – dataclass representing a structured log event.
  - `parse_log_line(line)` – converts a raw log line into `ParsedLogEvent`.

- `detector.py`
  - `Alert` – dataclass representing a security alert.
  - `DetectionEngine` – maintains state and implements detection rules:
    - `process_event(event)` – processes one event and yields alerts.
    - `process_events(events)` – helper for iterable processing.

- `alert_manager.py`
  - `AlertManager` – manages alerts and dashboard metrics:
    - `record_alert(alert)` – writes alert to `alerts.log`.
    - `to_dashboard_state(total_events, failed_logins)` – builds metrics dict.
    - `load_alerts_from_file()` – helper for re-loading alerts.

- `dashboard.py`
  - `create_app()` – Flask application factory.
  - `/` route – renders main dashboard with metrics and alerts table.

- `main.py`
  - `analyze_log_file(log_path, state_path)` – orchestrates full analysis.
  - `parse_args()` – CLI argument parser.
  - `main()` – entrypoint, wires analysis and dashboard options.

---

### Resume / Portfolio Notes

You can describe this project on a cybersecurity resume as:

- **Built a Python-based SIEM log analyzer** that ingests Linux authentication logs, normalizes events, and detects brute-force attacks, suspicious logins, and privilege escalation activity.
- Implemented **stateful detection logic** with sliding time windows to identify attacks based on failed login bursts and subsequent successes.
- Developed a **Flask dashboard** to visualize security metrics, including alert severity distribution and suspicious IPs.
- Employed **modular, testable Python design** (separate reader, parser, detector, alert manager, and dashboard modules) and JSON-based alert storage for further integration.

This project is intentionally small and focused so it can be:

- Read and understood quickly by interviewers.
- Extended with additional detection rules, log sources, or enrichment (GeoIP, threat intel, etc.).

