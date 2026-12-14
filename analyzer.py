from collections import Counter, defaultdict
import re

SUSPICIOUS_PATHS = ("/admin", "/wp-login.php", "/phpmyadmin", "/.env", "/config", "/server-status")

def analyze_entries(entries, threshold=5):
    alerts = []
    failed_by_ip = Counter()
    errors_by_ip = Counter()
    requests_by_ip = Counter()
    suspicious_seen = set()

    for e in entries:
        ip = e.get("ip_address") or "Unknown"
        requests_by_ip[ip] += 1
        if e.get("event_type") == "failed_login":
            failed_by_ip[ip] += 1
        if e.get("event_type") == "http_error":
            errors_by_ip[ip] += 1
        path = (e.get("path") or "").lower()
        if e.get("event_type") == "suspicious_request" or any(p in path for p in SUSPICIOUS_PATHS):
            key = (ip, path or e.get("raw_line", "")[:80])
            if key not in suspicious_seen:
                suspicious_seen.add(key)
                alerts.append({
                    "severity": "High",
                    "alert_type": "Suspicious request pattern",
                    "ip_address": ip,
                    "description": "The log line contains a potentially dangerous request or sensitive endpoint.",
                    "evidence": e.get("raw_line", "")[:300]
                })

    for ip, count in failed_by_ip.items():
        if ip != "Unknown" and count >= threshold:
            alerts.append({
                "severity": "Critical" if count >= threshold * 2 else "High",
                "alert_type": "Repeated failed logins",
                "ip_address": ip,
                "description": f"{count} failed-login events were recorded from this IP (configured threshold: {threshold}).",
                "evidence": f"Failed login count: {count}"
            })

    for ip, count in errors_by_ip.items():
        if ip != "Unknown" and count >= 10:
            alerts.append({
                "severity": "Medium",
                "alert_type": "High HTTP error volume",
                "ip_address": ip,
                "description": f"{count} HTTP error responses were recorded from this IP.",
                "evidence": f"HTTP error count: {count}"
            })

    for ip, count in requests_by_ip.items():
        if ip != "Unknown" and count >= 100:
            alerts.append({
                "severity": "Medium",
                "alert_type": "High request volume",
                "ip_address": ip,
                "description": f"{count} log entries were associated with this IP. Review for automated or abusive traffic.",
                "evidence": f"Request count: {count}"
            })

    return alerts
