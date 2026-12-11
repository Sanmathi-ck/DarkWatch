import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import Alert

# Matches common Apache/Nginx combined log lines or simple space-separated logs
LOG_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)

SUSPICIOUS_PATHS = (
    "/wp-login.php",
    "/xmlrpc.php",
    "/.env",
    "/.git",
    "/phpmyadmin",
    "/admin/login",
    "/etc/passwd",
    "../",
    "union+select",
    "<script",
)


def analyze_access_logs(db: Session, user_id: int, raw_log_text: str, website_id: int | None = None) -> dict[str, Any]:
    lines = [ln.strip() for ln in raw_log_text.splitlines() if ln.strip()]
    parsed_count = 0
    ip_counts: Counter[str] = Counter()
    failed_login_ips: Counter[str] = Counter()
    suspicious_requests: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()

    for idx, line in enumerate(lines[:5000], start=1):
        match = LOG_PATTERN.search(line)
        if not match:
            continue
        parsed_count += 1
        ip = match.group("ip")
        path = match.group("path").lower()
        status_code = int(match.group("status"))
        method = match.group("method")
        timestamp = match.group("time")

        ip_counts[ip] += 1
        status_counts[str(status_code)] += 1

        if status_code in {401, 403} and any(k in path for k in ("login", "auth", "signin", "wp-login", "admin")):
            failed_login_ips[ip] += 1

        if any(pat in path for pat in SUSPICIOUS_PATHS):
            suspicious_requests.append({
                "line": idx,
                "ip": ip,
                "method": method,
                "path": match.group("path"),
                "status": status_code,
                "timestamp": timestamp,
            })

    generated_alerts: list[dict[str, Any]] = []

    for ip, count in failed_login_ips.items():
        if count >= 5:
            alert = Alert(
                user_id=user_id,
                website_id=website_id,
                category="log_activity",
                severity="high",
                title=f"Potential Brute-Force Login Attempts from {ip}",
                message=f"Observed {count} failed authentication responses (401/403) from {ip} in imported logs. Note: DarkWatch detects and alerts only; no automated blocking was performed.",
                evidence={"ip": ip, "failed_attempts": count},
            )
            db.add(alert)
            generated_alerts.append({"type": "brute_force", "ip": ip, "count": count, "severity": "high"})

    for ip, count in ip_counts.items():
        if count >= 50:
            alert = Alert(
                user_id=user_id,
                website_id=website_id,
                category="log_activity",
                severity="medium",
                title=f"Unusual Request Spike from {ip}",
                message=f"Source IP {ip} generated {count} requests in the analyzed log window.",
                evidence={"ip": ip, "request_count": count},
            )
            db.add(alert)
            generated_alerts.append({"type": "access_spike", "ip": ip, "count": count, "severity": "medium"})

    if suspicious_requests:
        alert = Alert(
            user_id=user_id,
            website_id=website_id,
            category="log_activity",
            severity="medium",
            title=f"{len(suspicious_requests)} Suspicious Request Pattern(s) Detected",
            message="Imported logs contain probes targeting sensitive files, admin endpoints, or injection patterns.",
            evidence={"samples": suspicious_requests[:10]},
        )
        db.add(alert)
        generated_alerts.append({"type": "suspicious_patterns", "count": len(suspicious_requests), "severity": "medium"})

    db.commit()
    return {
        "total_lines": len(lines),
        "parsed_requests": parsed_count,
        "unique_ips": len(ip_counts),
        "status_distribution": dict(status_counts),
        "top_ips": [{"ip": ip, "count": cnt} for ip, cnt in ip_counts.most_common(10)],
        "failed_login_sources": [{"ip": ip, "failed_count": cnt} for ip, cnt in failed_login_ips.most_common(10)],
        "suspicious_requests": suspicious_requests[:25],
        "alerts_generated": generated_alerts,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
