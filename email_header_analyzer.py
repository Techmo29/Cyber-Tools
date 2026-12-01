import argparse
import email
from email import policy
from email.utils import parseaddr
import json
import re
from pathlib import Path


def extract_domain(address_header: str | None) -> str:
    if not address_header:
        return ""
    _, addr = parseaddr(address_header)
    return addr.split("@")[-1].lower().strip() if "@" in addr else ""


def parse_auth_results(headers: list[str]) -> dict[str, str]:
    status = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    combined = " ".join(headers).lower()
    for mechanism in status:
        match = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", combined)
        if match:
            status[mechanism] = match.group(1)
    return status


def analyze_eml(file_path: Path) -> dict:
    raw_bytes = file_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = msg.get("From", "")
    reply_to_hdr = msg.get("Reply-To", "")
    return_path_hdr = msg.get("Return-Path", "")

    from_domain = extract_domain(from_hdr)
    reply_to_domain = extract_domain(reply_to_hdr)
    return_path_domain = extract_domain(return_path_hdr)

    auth_headers = msg.get_all("Authentication-Results", [])
    auth_status = parse_auth_results(auth_headers)

    received_hops = list(reversed(msg.get_all("Received", [])))

    warnings: list[str] = []
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        warnings.append(f"Reply-To domain ({reply_to_domain}) differs from From domain ({from_domain})")
    if return_path_domain and from_domain and return_path_domain != from_domain:
        warnings.append(f"Return-Path domain ({return_path_domain}) differs from From domain ({from_domain})")
    for mech, result in auth_status.items():
        if result in {"fail", "softfail", "permerror"}:
            warnings.append(f"{mech.upper()} check returned '{result}'")

    return {
        "file": str(file_path),
        "subject": msg.get("Subject", "(no subject)"),
        "from": from_hdr,
        "reply_to": reply_to_hdr or None,
        "return_path": return_path_hdr or None,
        "authentication": auth_status,
        "hop_count": len(received_hops),
        "warnings": warnings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze .eml email headers for spoofing and auth failures")
    parser.add_argument("eml_file", type=Path, help="Path to the .eml file to inspect")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    report = analyze_eml(args.eml_file)
    if args.json:
        print(json.dumps(report, indent=2))
        return

    print(f"Subject     : {report['subject']}")
    print(f"From        : {report['from']}")
    print(f"Reply-To    : {report['reply_to'] or 'N/A'}")
    print(f"Return-Path : {report['return_path'] or 'N/A'}")
    print(f"Auth Status : {report['authentication']}")
    print(f"Relay Hops  : {report['hop_count']}")
    print("Warnings    :")
    for item in report["warnings"] or ["None detected"]:
        print(f"  - {item}")


if __name__ == "__main__":
    main()
