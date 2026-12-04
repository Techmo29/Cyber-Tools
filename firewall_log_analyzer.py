#!/usr/bin/env python3
"""
firewall_log_analyzer.py
Parses UFW and iptables/netfilter firewall logs to detect port scans,
connection bursts, repeated drop/reject sources, and top targeted ports.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional


UFW_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r".*?\[UFW (?P<action>[A-Z]+)\]\s+(?P<fields>.*)$"
)

IPTABLES_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r".*?kernel:\s*(?:\[(?P<ktime>[^\]]+)\]\s*)?(?P<fields>.*)$"
)

KV_RE = re.compile(r"\b([A-Z0-9_]+)=([^\s]+)")


@dataclass
class FirewallEvent:
    timestamp: str
    epoch: float
    action: str
    src_ip: str
    dst_ip: str
    proto: str
    src_port: Optional[int]
    dst_port: Optional[int]
    tcp_flags: list[str]
    in_iface: str
    raw_line: str


@dataclass
class Alert:
    alert_type: str
    severity: str
    src_ip: str
    summary: str
    evidence: dict


def parse_syslog_timestamp(month_str: str, day_str: str, time_str: str, year: int) -> tuple[str, float]:
    dt_str = f"{year} {month_str} {int(day_str):02d} {time_str}"
    dt = datetime.strptime(dt_str, "%Y %b %d %H:%M:%S")
    return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()


def safe_int(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    try:
        num = int(val)
        return num if 0 <= num <= 65535 else None
    except ValueError:
        return None


def extract_tcp_flags(kv: dict[str, str]) -> list[str]:
    flags = []
    for key in ("SYN", "ACK", "FIN", "RST", "PSH", "URG"):
        if key in kv:
            flags.append(key)
    return flags


def parse_line(line: str, year: int) -> Optional[FirewallEvent]:
    line = line.rstrip("\r\n")
    if not line.strip():
        return None

    m = UFW_RE.match(line)
    if m:
        ts_str, epoch = parse_syslog_timestamp(m.group("month"), m.group("day"), m.group("time"), year)
        kv = dict(KV_RE.findall(m.group("fields")))
        src_ip = kv.get("SRC", "")
        if not src_ip:
            return None
        return FirewallEvent(
            timestamp=ts_str,
            epoch=epoch,
            action=m.group("action").upper(),
            src_ip=src_ip,
            dst_ip=kv.get("DST", ""),
            proto=kv.get("PROTO", "UNKNOWN").upper(),
            src_port=safe_int(kv.get("SPT")),
            dst_port=safe_int(kv.get("DPT")),
            tcp_flags=extract_tcp_flags(kv),
            in_iface=kv.get("IN", ""),
            raw_line=line,
        )

    m = IPTABLES_RE.match(line)
    if m:
        fields_str = m.group("fields")
        kv = dict(KV_RE.findall(fields_str))
        src_ip = kv.get("SRC", "")
        if not src_ip:
            return None

        action = "LOG"
        upper_fields = fields_str.upper()
        for token in ("DROP", "REJECT", "ACCEPT", "BLOCK"):
            if re.search(rf"\b{token}\b", upper_fields):
                action = "BLOCK" if token == "DROP" else token
                break

        ts_str, epoch = parse_syslog_timestamp(m.group("month"), m.group("day"), m.group("time"), year)
        return FirewallEvent(
            timestamp=ts_str,
            epoch=epoch,
            action=action,
            src_ip=src_ip,
            dst_ip=kv.get("DST", ""),
            proto=kv.get("PROTO", "UNKNOWN").upper(),
            src_port=safe_int(kv.get("SPT")),
            dst_port=safe_int(kv.get("DPT")),
            tcp_flags=extract_tcp_flags(kv),
            in_iface=kv.get("IN", ""),
            raw_line=line,
        )

    return None


def detect_anomalies(
    events: Iterable[FirewallEvent],
    window_sec: int = 60,
    port_scan_threshold: int = 15,
    burst_threshold: int = 40,
    drop_threshold: int = 25,
) -> tuple[list[Alert], dict]:
    alerts: list[Alert] = []

    # Sliding windows per source IP: deque of (epoch, dst_port, dst_ip, action, tcp_flags)
    ip_windows: dict[str, deque[tuple[float, Optional[int], str, str, list[str]]]] = defaultdict(deque)
    port_scan_emitted: set[str] = set()
    burst_emitted: set[str] = set()

    total_events = 0
    action_counts: dict[str, int] = defaultdict(int)
    src_drop_counts: dict[str, int] = defaultdict(int)
    dst_port_counts: dict[int, int] = defaultdict(int)
    src_total_counts: dict[str, int] = defaultdict(int)

    for ev in events:
        total_events += 1
        action_counts[ev.action] += 1
        src_total_counts[ev.src_ip] += 1

        if ev.action in {"BLOCK", "DROP", "REJECT"}:
            src_drop_counts[ev.src_ip] += 1

        if ev.dst_port is not None:
            dst_port_counts[ev.dst_port] += 1

        win = ip_windows[ev.src_ip]
        win.append((ev.epoch, ev.dst_port, ev.dst_ip, ev.action, ev.tcp_flags))

        cutoff = ev.epoch - window_sec
        while win and win[0][0] < cutoff:
            win.popleft()

        distinct_ports = {item[1] for item in win if item[1] is not None}
        distinct_targets = {item[2] for item in win if item[2]}
        syn_only_count = sum(1 for item in win if item[4] == ["SYN"])

        if len(distinct_ports) >= port_scan_threshold and ev.src_ip not in port_scan_emitted:
            port_scan_emitted.add(ev.src_ip)
            alerts.append(
                Alert(
                    alert_type="PORT_SCAN",
                    severity="HIGH",
                    src_ip=ev.src_ip,
                    summary=(
                        f"{ev.src_ip} probed {len(distinct_ports)} unique destination ports "
                        f"within {window_sec}s"
                    ),
                    evidence={
                        "window_sec": window_sec,
                        "unique_dst_ports": len(distinct_ports),
                        "sample_ports": sorted(distinct_ports)[:20],
                        "distinct_dst_ips": sorted(distinct_targets)[:10],
                        "timestamp": ev.timestamp,
                    },
                )
            )

        if len(win) >= burst_threshold and ev.src_ip not in burst_emitted:
            burst_emitted.add(ev.src_ip)
            sev = "HIGH" if syn_only_count >= int(burst_threshold * 0.7) else "MEDIUM"
            alerts.append(
                Alert(
                    alert_type="CONNECTION_BURST",
                    severity=sev,
                    src_ip=ev.src_ip,
                    summary=(
                        f"{ev.src_ip} generated {len(win)} firewall events "
                        f"({syn_only_count} SYN-only) within {window_sec}s"
                    ),
                    evidence={
                        "window_sec": window_sec,
                        "event_count": len(win),
                        "syn_only_count": syn_only_count,
                        "distinct_dst_ips": sorted(distinct_targets)[:10],
                        "timestamp": ev.timestamp,
                    },
                )
            )

    for src_ip, drops in src_drop_counts.items():
        if drops >= drop_threshold:
            alerts.append(
                Alert(
                    alert_type="HIGH_BLOCK_VOLUME",
                    severity="MEDIUM",
                    src_ip=src_ip,
                    summary=f"{src_ip} triggered {drops} blocked/dropped/rejected packets",
                    evidence={
                        "blocked_events": drops,
                        "total_events_from_ip": src_total_counts[src_ip],
                        "threshold": drop_threshold,
                    },
                )
            )

    stats = {
        "total_events": total_events,
        "actions": dict(sorted(action_counts.items(), key=lambda x: x[1], reverse=True)),
        "top_blocked_sources": sorted(src_drop_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "top_targeted_ports": sorted(dst_port_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "alert_count": len(alerts),
    }
    return alerts, stats


def export_csv(alerts: list[Alert], csv_path: Path) -> None:
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["alert_type", "severity", "src_ip", "summary", "evidence_json"])
        for a in alerts:
            writer.writerow(
                [
                    a.alert_type,
                    a.severity,
                    a.src_ip,
                    a.summary,
                    json.dumps(a.evidence, separators=(",", ":")),
                ]
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze UFW and iptables firewall logs for suspicious activity.")
    parser.add_argument("logfile", type=Path, help="Path to firewall log file (e.g., /var/log/ufw.log or kern.log)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Year to attach to syslog timestamps")
    parser.add_argument("--window", type=int, default=60, help="Sliding window size in seconds (default: 60)")
    parser.add_argument("--port-scan-threshold", type=int, default=15, help="Unique destination ports in window")
    parser.add_argument("--burst-threshold", type=int, default=40, help="Total events from one source IP in window")
    parser.add_argument("--drop-threshold", type=int, default=25, help="Total blocked/dropped events per source IP")
    parser.add_argument("--json-out", type=Path, help="Optional path to write full JSON report")
    parser.add_argument("--csv-out", type=Path, help="Optional path to write alerts CSV")
    args = parser.parse_args()

    if not args.logfile.exists():
        print(f"[!] Log file not found: {args.logfile}", file=sys.stderr)
        return 1

    events: list[FirewallEvent] = []
    with args.logfile.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parsed = parse_line(line, args.year)
            if parsed:
                events.append(parsed)

    alerts, stats = detect_anomalies(
        events,
        window_sec=args.window,
        port_scan_threshold=args.port_scan_threshold,
        burst_threshold=args.burst_threshold,
        drop_threshold=args.drop_threshold,
    )

    print("=== Firewall Log Summary ===")
    print(f"Total parsed events : {stats['total_events']}")
    print(f"Actions breakdown   : {stats['actions']}")
    print(f"Alerts generated    : {stats['alert_count']}")

    if stats["top_blocked_sources"]:
        print("\nTop Blocked Source IPs:")
        for ip, count in stats["top_blocked_sources"]:
            print(f"  - {ip:<16} {count} blocked events")

    if stats["top_targeted_ports"]:
        print("\nTop Targeted Destination Ports:")
        for port, count in stats["top_targeted_ports"]:
            print(f"  - Port {port:<6} {count} hits")

    if alerts:
        print("\n=== Security Alerts ===")
        for alert in alerts:
            print(f"[{alert.severity}] {alert.alert_type}: {alert.summary}")

    if args.json_out:
        payload = {
            "stats": stats,
            "alerts": [asdict(a) for a in alerts],
        }
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[+] JSON report written to {args.json_out}")

    if args.csv_out:
        export_csv(alerts, args.csv_out)
        print(f"[+] CSV alerts written to {args.csv_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
