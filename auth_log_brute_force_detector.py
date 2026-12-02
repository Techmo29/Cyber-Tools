import argparse
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

SYSLOG_FAIL_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"authentication failure;.*rhost=(?P<ip>\d+\.\d+\.\d+\.\d+).*user=(?P<user>\S+)"),
]
SYSLOG_SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SYSLOG_TS_PATTERN = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")


def parse_syslog_timestamp(line: str, year: int) -> datetime | None:
    match = SYSLOG_TS_PATTERN.match(line)
    if not match:
        return None
    stamp = f"{year} {match.group('mon')} {int(match.group('day')):02d} {match.group('time')}"
    return datetime.strptime(stamp, "%Y %b %d %H:%M:%S")


def iter_events(log_path: Path, default_year: int):
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_num, raw in enumerate(handle, start=1):
            line = raw.strip()
            if not line:
                continue

            # Optional JSON log support (e.g., {"timestamp": "...", "ip": "...", "user": "...", "status": "fail|success"})
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                    ts_raw = data.get("timestamp")
                    ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).replace(tzinfo=None) if ts_raw else datetime.now()
                    ip = str(data.get("ip", "unknown"))
                    user = str(data.get("user", "unknown"))
                    status = str(data.get("status", "")).lower()
                    if status in {"fail", "failed", "failure"}:
                        yield ts, ip, user, "fail", line_num
                    elif status in {"success", "accepted", "ok"}:
                        yield ts, ip, user, "success", line_num
                    continue
                except json.JSONDecodeError:
                    pass

            ts = parse_syslog_timestamp(line, default_year) or datetime.now()
            for pattern in SYSLOG_FAIL_PATTERNS:
                m = pattern.search(line)
                if m:
                    yield ts, m.group("ip"), m.group("user"), "fail", line_num
                    break
            else:
                m_ok = SYSLOG_SUCCESS_PATTERN.search(line)
                if m_ok:
                    yield ts, m_ok.group("ip"), m_ok.group("user"), "success", line_num


def analyze_auth_logs(
    log_path: Path,
    window_seconds: int = 120,
    fail_threshold: int = 5,
    spray_user_threshold: int = 4,
    year: int = 2026,
):
    window = timedelta(seconds=window_seconds)
    ip_failures: dict[str, deque[datetime]] = defaultdict(deque)
    ip_users: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
    alerts = []

    for ts, ip, user, outcome, line_num in iter_events(log_path, year):
        if outcome == "fail":
            q = ip_failures[ip]
            q.append(ts)
            while q and (ts - q[0]) > window:
                q.popleft()

            uq = ip_users[ip]
            uq.append((ts, user))
            while uq and (ts - uq[0][0]) > window:
                uq.popleft()

            distinct_users = {u for _, u in uq}

            if len(q) >= fail_threshold:
                alerts.append({
                    "type": "BRUTE_FORCE_BURST",
                    "severity": "HIGH",
                    "timestamp": ts.isoformat(),
                    "ip": ip,
                    "failures_in_window": len(q),
                    "window_seconds": window_seconds,
                    "line": line_num,
                })

            if len(distinct_users) >= spray_user_threshold:
                alerts.append({
                    "type": "PASSWORD_SPRAY_PATTERN",
                    "severity": "MEDIUM",
                    "timestamp": ts.isoformat(),
                    "ip": ip,
                    "distinct_users": sorted(distinct_users),
                    "window_seconds": window_seconds,
                    "line": line_num,
                })

        elif outcome == "success":
            recent_fails = len(ip_failures[ip])
            if recent_fails >= max(2, fail_threshold // 2):
                alerts.append({
                    "type": "SUCCESS_AFTER_FAILURES",
                    "severity": "CRITICAL",
                    "timestamp": ts.isoformat(),
                    "ip": ip,
                    "user": user,
                    "prior_failures_in_window": recent_fails,
                    "line": line_num,
                })
            ip_failures[ip].clear()

    return alerts


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force, password spray, and post-failure logins.")
    parser.add_argument("logfile", type=Path, help="Path to auth/syslog or JSON auth log file")
    parser.add_argument("--window", type=int, default=120, help="Sliding time window in seconds (default: 120)")
    parser.add_argument("--fail-threshold", type=int, default=5, help="Failed attempts per IP before alerting")
    parser.add_argument("--spray-users", type=int, default=4, help="Distinct usernames targeted by one IP in window")
    parser.add_argument("--year", type=int, default=2026, help="Year for syslog timestamps lacking a year")
    parser.add_argument("--json-out", type=Path, help="Optional path to write alerts as JSON")
    args = parser.parse_args()

    alerts = analyze_auth_logs(
        log_path=args.logfile,
        window_seconds=args.window,
        fail_threshold=args.fail_threshold,
        spray_user_threshold=args.spray_users,
        year=args.year,
    )

    print(f"Total alerts generated: {len(alerts)}")
    for alert in alerts:
        print(f"[{alert['severity']}] {alert['type']} | ip={alert['ip']} | ts={alert['timestamp']} | details={alert}")

    if args.json_out:
        args.json_out.write_text(json.dumps(alerts, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
