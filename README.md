# Sentinel — Network Log Analyzer & Security Event Detection System

A Python + Streamlit project for an internship / learning portfolio. It reads server and network log files, extracts useful fields, applies transparent rule-based checks, stores each analysis in SQLite, and displays a dashboard.

> **Important:** This is a learning/demo tool. Alerts are indicators for human review, not proof that an attack occurred. It is not a replacement for a SIEM, firewall, endpoint protection, or professional incident-response process.

## 1. What the application does

- Upload `.log` or `.txt` files, or use the included sample.
- Parse common Apache/Nginx combined access logs and simple SSH/authentication messages.
- Extract timestamp, source IP, HTTP method, requested path, status code, event type, and original line.
- Detect rule-based indicators:
  - repeated failed logins from one IP;
  - suspicious request strings / sensitive paths;
  - unusually high HTTP error volume;
  - unusually high request volume.
- Show metrics, charts, alerts, and searchable parsed entries.
- Save analyses, parsed entries, and alerts in a local SQLite database.
- Export a JSON report or parsed entries as CSV.
- Reopen previous analyses after restarting the application.

## 2. Tools and technologies

| Tool / technology | Why it is used |
|---|---|
| Python 3.10+ | Main programming language and application logic |
| Streamlit | Builds the interactive web dashboard using Python |
| SQLite | Stores analysis history, parsed log entries, and security alerts in a local database file |
| SQL | Creates, inserts, selects, indexes, and deletes database records |
| Pandas | Organizes parsed entries into tables and supports filtering |
| Plotly | Creates interactive charts for status codes and source IPs |
| Regular expressions (`re`) | Extracts IPs, HTTP requests, authentication events, and suspicious patterns |
| VS Code | Code editor and debugging environment |
| Git (optional) | Version control and project history |

No external API is required. The app does not need a remote database server. SQLite creates its database automatically at `data/sentinel.db`.

## 3. Project folder structure

```text
sentinel_network_log_analyzer/
│
├── app.py                 # Streamlit interface and dashboard
├── log_parser.py          # Reads raw lines and extracts structured fields
├── analyzer.py            # Rule-based security checks and alert creation
├── database.py            # SQLite schema and database operations
├── requirements.txt       # Required Python packages
├── README.md              # Setup and project documentation
├── .gitignore
│
├── sample_logs/
│   └── sample_server.log  # Safe demonstration log data
│
└── data/
    └── sentinel.db        # Created automatically on first run
```

## 4. Installation on Windows (VS Code)

### Step 1 — Install Python
Install Python 3.10 or newer. During installation, enable **Add Python to PATH**. Verify in a new terminal:

```powershell
python --version
```

### Step 2 — Open the project
Extract the ZIP file. In VS Code choose **File → Open Folder** and select `sentinel_network_log_analyzer`.

### Step 3 — Create a virtual environment
Open **Terminal → New Terminal** in VS Code:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use Command Prompt terminal and run:

```cmd
.venv\Scripts\activate.bat
```

### Step 4 — Install packages

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 5 — Start the dashboard

```powershell
python -m streamlit run app.py
```

Streamlit normally opens the dashboard in your browser at `http://localhost:8501`. Keep the terminal running while using the app. Press `Ctrl + C` in the terminal to stop it.

### Step 6 — Test the project
1. Switch on **Use the included sample log file**.
2. Click **Analyze log file**.
3. Explore Overview, Security alerts, Log explorer, Reports, and History.
4. Stop and restart the app. Your saved analysis should still appear because it is stored in SQLite.
5. Upload your own `.log` or `.txt` file to analyze it.

## 5. How the application works

```text
User uploads a log file
        |
        v
log_parser.py
Reads each line and extracts fields
        |
        v
analyzer.py
Counts events and checks detection rules
        |
        v
database.py
Saves analysis + parsed entries + alerts to SQLite
        |
        v
app.py (Streamlit)
Displays dashboard, tables, charts, history and exports
```

### Processing stages

1. **Input:** A user chooses a text log file.
2. **Parsing:** Each non-empty line is examined. Apache/Nginx lines are parsed with a format-specific regular expression. Generic patterns are used for SSH authentication messages.
3. **Normalization:** Extracted values are placed into consistent fields such as `ip_address`, `method`, `path`, and `status_code`.
4. **Detection:** The analyzer counts failed logins and HTTP events and checks suspicious strings and paths.
5. **Persistence:** SQLite stores the analysis and its related entries and alerts.
6. **Presentation:** Streamlit reads saved records and renders dashboard metrics, charts, filters, and reports.

## 6. Database design

The database file is `data/sentinel.db`. It is created automatically; do not create it manually.

### Table: `analyses`
One row per uploaded file / analysis.

- `id` — unique analysis ID (primary key)
- `file_name` — uploaded filename
- `created_at` — time the analysis was saved
- `threshold` — failed-login threshold used
- `total_entries` — number of parsed records
- `alert_count` — number of alerts created
- `parse_stats` — parser summary stored as JSON text

### Table: `log_entries`
One row per parsed log line.

- `id` — primary key
- `analysis_id` — foreign key to `analyses.id`
- `timestamp`, `ip_address`, `method`, `path`, `status_code`
- `event_type`, `message`, `raw_line`

### Table: `security_alerts`
One row per alert.

- `id` — primary key
- `analysis_id` — foreign key to `analyses.id`
- `severity`, `alert_type`, `ip_address`
- `description`, `evidence`, `created_at`

Relationship: one analysis can have many log entries and many security alerts. Foreign keys use cascade deletion so deleting an analysis also deletes its child records.

## 7. Detection rules and their meaning

| Rule | Default behaviour | Why it may matter |
|---|---|---|
| Repeated failed logins | Alert when an IP reaches the sidebar threshold (default 5) | Could indicate password guessing; legitimate users can also mistype passwords |
| Suspicious request | Flags patterns such as `../`, `/.env`, SQL-like text, or script tags | May indicate scanning or an attempted exploit; context is essential |
| HTTP error volume | Medium alert at 10+ HTTP error entries from one IP | Can be caused by broken links or misconfigured clients, not necessarily an attack |
| High request volume | Medium alert at 100+ entries from one IP | Can indicate automation or heavy legitimate usage |

The rules are deliberately simple and visible so a student can explain them in a viva. They are not machine learning and do not prove malicious intent.

## 8. Important limitations / next improvements

- Log formats differ. The parser currently supports common Apache/Nginx combined access lines and basic SSH/authentication phrases. Add a parser for any other format you need.
- The application processes uploaded text files in memory. For very large logs, add chunked processing and background jobs.
- The current detection uses fixed thresholds. A production tool would tune thresholds to normal traffic and account for time windows, users, and services.
- IP address extraction is pattern-based and does not currently validate every octet or resolve hostnames.
- Authentication messages vary by operating system and service.
- The app is intended for local learning. Add authentication, access controls, audit logging, secure deployment, retention policies, and privacy review before exposing it to other users.
- Do not upload confidential production logs to an unapproved service. Remove secrets, tokens, usernames, and personal data before sharing logs.

## 9. Viva / project explanation

**Project title:** Sentinel — Network Log Analyzer & Security Event Detection System.

**Short explanation:**  
“My project is a Python-based log analysis application. The user uploads a server or network log file. Python regular expressions extract information such as IP addresses, request paths, HTTP status codes, and login events. A rule-based analyzer checks for patterns such as repeated failed logins and suspicious requests. The results are saved in an SQLite database, and Streamlit displays them through a dashboard with charts, alerts, searchable entries, history, and downloadable reports.”

**Why SQLite?**  
SQLite is lightweight, built into Python, and stores data in a local file. It is suitable for this single-user internship project and does not require a separate database server.

**Why no API?**  
The core task is to analyze log files supplied by the user. An API is not required. A future version could integrate threat-intelligence APIs, but that would need API keys, rate limits, privacy checks, and careful validation.

**Main Python concepts demonstrated:** modules, functions, lists, dictionaries, loops, conditional statements, regular expressions, exception handling, file handling, database connectivity, SQL queries, and data processing.

## 10. Useful SQL queries

You can inspect the database with DB Browser for SQLite (optional), or run these queries using Python / an SQLite client:

```sql
SELECT * FROM analyses ORDER BY created_at DESC;
SELECT ip_address, COUNT(*) AS failed_count
FROM log_entries
WHERE event_type = 'failed_login'
GROUP BY ip_address
ORDER BY failed_count DESC;
SELECT severity, alert_type, ip_address, description
FROM security_alerts
ORDER BY created_at DESC;
```

## 11. Suggested development roadmap

1. Understand the log file structure and project requirements.
2. Learn file handling and read a text log line by line.
3. Learn regular expressions and extract IP addresses.
4. Parse timestamps, HTTP methods, paths, and status codes.
5. Store parsed entries in SQLite.
6. Learn SQL queries and relationships between tables.
7. Build failed-login and suspicious-request detection rules.
8. Build the Streamlit dashboard layout and metrics.
9. Add charts, filters, and the log explorer.
10. Add JSON / CSV report downloads.
11. Test with normal and suspicious sample data.
12. Document limitations, screenshots, and future improvements.

## 12. Troubleshooting

- **`streamlit` is not recognized:** activate `.venv` and run `python -m streamlit run app.py`.
- **`ModuleNotFoundError: pandas/plotly/streamlit`:** run `pip install -r requirements.txt` in the activated environment.
- **Browser says site cannot be reached:** check that the terminal is still running Streamlit and that it shows the local URL.
- **Port 8501 is busy:** run `python -m streamlit run app.py --server.port 8502`.
- **Dashboard has no records:** choose a file, click **Analyze log file**, and check the green completion message.
- **Database reset:** use the sidebar's Delete all saved analyses control, or stop the app and remove `data/sentinel.db` (this permanently removes history).
