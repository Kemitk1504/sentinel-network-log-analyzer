import re
from datetime import datetime

# Common Apache/Nginx combined log format:
# 192.0.2.10 - - [25/Nov/2026:10:20:30 +0000] "GET /index.html HTTP/1.1" 200 123
APACHE_RE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)
# SSH/auth log examples: "Failed password for invalid user admin from 203.0.113.5 port 22 ssh2"
AUTH_FAIL_RE = re.compile(r'failed password|authentication failure|login failed|invalid password', re.I)
AUTH_SUCCESS_RE = re.compile(r'accepted password|accepted publickey|login successful|authentication success', re.I)
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
REQUEST_RE = re.compile(r'"?(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP/\d(?:\.\d))?"?', re.I)
SUSPICIOUS_WORDS = re.compile(r'(?i)(union\s+select|select.+from|<script|javascript:|/etc/passwd|\.\./|cmd=|powershell|/wp-login\.php)')

def normalize_timestamp(value):
    if not value:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).isoformat()
        except ValueError:
            pass
    return value

def parse_log_line(line, line_number):
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None

    entry = {
        "timestamp": None, "ip_address": "", "method": "", "path": "",
        "status_code": "", "event_type": "other", "message": raw,
        "raw_line": raw, "line_number": line_number
    }

    apache = APACHE_RE.search(raw)
    if apache:
        entry["ip_address"] = apache.group("ip")
        entry["timestamp"] = normalize_timestamp(apache.group("time"))
        request = apache.group("request")
        req = REQUEST_RE.search(request)
        if req:
            entry["method"] = req.group(1).upper()
            entry["path"] = req.group(2)
        entry["status_code"] = apache.group("status")
        status = int(apache.group("status"))
        entry["event_type"] = "http_error" if status >= 400 else "http_request"

    else:
        ip_match = IP_RE.search(raw)
        if ip_match:
            entry["ip_address"] = ip_match.group(0)
        req = REQUEST_RE.search(raw)
        if req:
            entry["method"], entry["path"] = req.group(1).upper(), req.group(2)
        status_match = re.search(r'\b([1-5]\d{2})\b', raw)
        if status_match and (entry["method"] or "http" in raw.lower()):
            entry["status_code"] = status_match.group(1)
            entry["event_type"] = "http_error" if int(entry["status_code"]) >= 400 else "http_request"

    if AUTH_FAIL_RE.search(raw):
        entry["event_type"] = "failed_login"
    elif AUTH_SUCCESS_RE.search(raw):
        entry["event_type"] = "successful_login"

    if SUSPICIOUS_WORDS.search(raw):
        entry["event_type"] = "suspicious_request"

    return entry

def parse_log_text(text):
    entries = []
    total_nonempty = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        if line.strip():
            total_nonempty += 1
            parsed = parse_log_line(line, line_number)
            if parsed:
                entries.append(parsed)
    stats = {
        "total_nonempty_lines": total_nonempty,
        "parsed_entries": len(entries),
        "unparsed_or_empty": total_nonempty - len(entries),
        "parser": "Apache/Nginx combined format + generic authentication/request pattern"
    }
    return entries, stats
