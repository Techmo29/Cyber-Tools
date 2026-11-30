import argparse
import json
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path
from scapy.all import ARP, sniff


def load_baseline(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def save_baseline(path: Path, baseline: dict[str, str]) -> None:
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")


def emit_alert(severity: str, message: str, log_path: Path | None) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"[{ts}] [{severity}] {message}"
    print(line, flush=True)
    if log_path is not None:
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def analyze_packet(
    pkt,
    baseline: dict[str, str],
    learn_new: bool,
    log_path: Path | None,
    dirty_flag: list[bool],
) -> None:
    if not pkt.haslayer(ARP):
        return
    arp = pkt[ARP]
    ip = arp.psrc
    mac = arp.hwsrc.lower()
    if not ip or ip == "0.0.0.0" or not mac:
        return

    known_mac = baseline.get(ip)
    if known_mac is None:
        baseline[ip] = mac
        dirty_flag[0] = True
        if not learn_new:
            emit_alert("INFO", f"New IP-to-MAC observed: {ip} -> {mac}", log_path)
    elif known_mac != mac:
        emit_alert(
            "HIGH",
            f"ARP conflict/spoof suspected for {ip}: expected {known_mac}, saw {mac}",
            log_path,
        )
        if learn_new:
            baseline[ip] = mac
            dirty_flag[0] = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Monitor ARP traffic for spoofing and new hosts.")
    parser.add_argument("-i", "--interface", required=True, help="Network interface to sniff on")
    parser.add_argument("-b", "--baseline", default="arp_baseline.json", help="Baseline JSON file")
    parser.add_argument("-l", "--log", default="arp_alerts.log", help="Alert log file")
    parser.add_argument(
        "--learn",
        action="store_true",
        help="Quietly learn initial bindings without alerting on first-seen hosts",
    )
    args = parser.parse_args()

    baseline_path = Path(args.baseline)
    log_path = Path(args.log) if args.log else None
    baseline = load_baseline(baseline_path)
    dirty = [False]

    def handle_exit(_signum, _frame):
        if dirty[0]:
            save_baseline(baseline_path, baseline)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    sniff(
        iface=args.interface,
        filter="arp",
        store=False,
        prn=lambda p: analyze_packet(p, baseline, args.learn, log_path, dirty),
    )
    if dirty[0]:
        save_baseline(baseline_path, baseline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
