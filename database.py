import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).parent / "data" / "sentinel.db"

def get_database_path():
    return str(DB_PATH)

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            threshold INTEGER NOT NULL,
            total_entries INTEGER NOT NULL DEFAULT 0,
            alert_count INTEGER NOT NULL DEFAULT 0,
            parse_stats TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS log_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id INTEGER NOT NULL,
            timestamp TEXT,
            ip_address TEXT,
            method TEXT,
            path TEXT,
            status_code TEXT,
            event_type TEXT,
            message TEXT,
            raw_line TEXT,
            FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id INTEGER NOT NULL,
            severity TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            ip_address TEXT,
            description TEXT NOT NULL,
            evidence TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_entries_analysis ON log_entries(analysis_id);
        CREATE INDEX IF NOT EXISTS idx_entries_ip ON log_entries(ip_address);
        CREATE INDEX IF NOT EXISTS idx_alerts_analysis ON security_alerts(analysis_id);
        """)

def save_analysis(file_name, raw_text, entries, alerts, stats, threshold):
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    with get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO analyses(file_name, created_at, threshold, total_entries, alert_count, parse_stats) VALUES(?,?,?,?,?,?)",
            (file_name, now, threshold, len(entries), len(alerts), json.dumps(stats))
        )
        analysis_id = cur.lastrowid
        conn.executemany("""
            INSERT INTO log_entries(analysis_id,timestamp,ip_address,method,path,status_code,event_type,message,raw_line)
            VALUES(?,?,?,?,?,?,?,?,?)
        """, [
            (analysis_id, e.get("timestamp"), e.get("ip_address"), e.get("method"),
             e.get("path"), e.get("status_code"), e.get("event_type"),
             e.get("message"), e.get("raw_line")) for e in entries
        ])
        conn.executemany("""
            INSERT INTO security_alerts(analysis_id,severity,alert_type,ip_address,description,evidence,created_at)
            VALUES(?,?,?,?,?,?,?)
        """, [
            (analysis_id, a["severity"], a["alert_type"], a.get("ip_address"),
             a["description"], a.get("evidence", ""), now) for a in alerts
        ])
    return analysis_id

def get_analyses():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM analyses ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

def get_dashboard_data(analysis_id):
    with get_connection() as conn:
        analysis = conn.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
        if analysis is None:
            return None
        entries = conn.execute("""
            SELECT timestamp,ip_address,method,path,status_code,event_type,message,raw_line
            FROM log_entries WHERE analysis_id=? ORDER BY id
        """, (analysis_id,)).fetchall()
        alerts = conn.execute("""
            SELECT severity,alert_type,ip_address,description,evidence,created_at
            FROM security_alerts WHERE analysis_id=? ORDER BY
            CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, id
        """, (analysis_id,)).fetchall()
    import pandas as pd
    return {
        "analysis": dict(analysis),
        "entries": pd.DataFrame([dict(r) for r in entries], columns=[
            "timestamp","ip_address","method","path","status_code","event_type","message","raw_line"
        ]),
        "alerts": [dict(r) for r in alerts]
    }

def get_analysis_detail(analysis_id):
    return get_dashboard_data(analysis_id)

def delete_analysis(analysis_id):
    with get_connection() as conn:
        conn.execute("DELETE FROM analyses WHERE id=?", (analysis_id,))

def clear_all_data():
    with get_connection() as conn:
        conn.execute("DELETE FROM analyses")
        conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('analyses','log_entries','security_alerts')")
