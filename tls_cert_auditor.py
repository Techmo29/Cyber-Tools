import argparse
import datetime
import json
import socket
import ssl
import sys
from typing import Any


WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ADH", "AECDH")


def format_rdn(rdn: tuple) -> str:
    parts = []
    for entry in rdn:
        for key, value in entry:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def parse_cert_time(timestamp: str) -> datetime.datetime:
    return datetime.datetime.strptime(timestamp, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=datetime.timezone.utc
    )


def get_sans(cert: dict[str, Any]) -> list[str]:
    return [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]


def audit_target(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    findings: list[str] = []
    result: dict[str, Any] = {
        "host": host,
        "port": port,
        "reachable": False,
        "tls_version": None,
        "cipher": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "sans": [],
        "verified": False,
        "findings": findings,
    }

    context = ssl.create_default_context()
    cert = {}

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                result["reachable"] = True
                result["verified"] = True
                result["tls_version"] = ssock.version()
                result["cipher"] = ssock.cipher()
                cert = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        findings.append(f"HIGH: Certificate verification failed ({exc.verify_message or exc})")
        unverified_ctx = ssl.create_default_context()
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["reachable"] = True
                    result["tls_version"] = ssock.version()
                    result["cipher"] = ssock.cipher()
                    der_cert = ssock.getpeercert(binary_form=True)
                    if der_cert:
                        temp_file = None
                        import os
                        import tempfile

                        pem = ssl.DER_cert_to_PEM_cert(der_cert)
                        try:
                            with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as tf:
                                tf.write(pem)
                                temp_file = tf.name
                            cert = ssl._ssl._test_decode_cert(temp_file)
                        finally:
                            if temp_file and os.path.exists(temp_file):
                                os.remove(temp_file)
        except Exception as inner_exc:
            findings.append(f"ERROR: Could not inspect unverified certificate ({inner_exc})")
            return result
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError, ssl.SSLError) as exc:
        findings.append(f"ERROR: Connection failed ({exc})")
        return result

    if result["tls_version"] in WEAK_TLS_VERSIONS:
        findings.append(f"HIGH: Deprecated protocol negotiated ({result['tls_version']})")

    if result["cipher"]:
        cipher_name = result["cipher"][0]
        cipher_bits = result["cipher"][2]
        if any(token in cipher_name.upper() for token in WEAK_CIPHER_TOKENS):
            findings.append(f"HIGH: Weak cipher suite negotiated ({cipher_name})")
        if cipher_bits is not None and cipher_bits < 128:
            findings.append(f"HIGH: Weak cipher key length ({cipher_bits} bits)")

    if cert:
        subject = format_rdn(cert.get("subject", ()))
        issuer = format_rdn(cert.get("issuer", ()))
        result["subject"] = subject
        result["issuer"] = issuer
        result["sans"] = get_sans(cert)

        if subject and issuer and subject == issuer:
            findings.append("MEDIUM: Certificate appears to be self-signed")

        not_before_str = cert.get("notBefore")
        not_after_str = cert.get("notAfter")
        now = datetime.datetime.now(datetime.timezone.utc)

        if not_before_str:
            not_before = parse_cert_time(not_before_str)
            result["not_before"] = not_before.isoformat()
            if now < not_before:
                findings.append("HIGH: Certificate is not yet valid")

        if not_after_str:
            not_after = parse_cert_time(not_after_str)
            days_remaining = (not_after - now).days
            result["not_after"] = not_after.isoformat()
            result["days_remaining"] = days_remaining
            if days_remaining < 0:
                findings.append(f"CRITICAL: Certificate expired {abs(days_remaining)} day(s) ago")
            elif days_remaining <= 14:
                findings.append(f"HIGH: Certificate expires in {days_remaining} day(s)")
            elif days_remaining <= 30:
                findings.append(f"MEDIUM: Certificate expires soon ({days_remaining} days remaining)")

    if not findings:
        findings.append("OK: No immediate TLS or certificate issues detected")

    return result


def print_report(report: dict[str, Any]) -> None:
    print(f"Target:         {report['host']}:{report['port']}")
    print(f"Reachable:      {report['reachable']}")
    print(f"Verified:       {report['verified']}")
    print(f"TLS Version:    {report['tls_version'] or 'N/A'}")
    if report["cipher"]:
        name, proto, bits = report["cipher"]
        print(f"Cipher:         {name} ({proto}, {bits} bits)")
    else:
        print("Cipher:         N/A")
    print(f"Subject:        {report['subject'] or 'N/A'}")
    print(f"Issuer:         {report['issuer'] or 'N/A'}")
    print(f"Valid From:     {report['not_before'] or 'N/A'}")
    print(f"Valid Until:    {report['not_after'] or 'N/A'}")
    print(f"Days Remaining: {report['days_remaining'] if report['days_remaining'] is not None else 'N/A'}")
    if report["sans"]:
        preview = ", ".join(report["sans"][:10])
        suffix = f" (+{len(report['sans']) - 10} more)" if len(report["sans"]) > 10 else ""
        print(f"SANs:           {preview}{suffix}")
    print("Findings:")
    for item in report["findings"]:
        print(f"  - {item}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit a host's TLS version, cipher suite, and X.509 certificate."
    )
    parser.add_argument("host", help="Target hostname or domain")
    parser.add_argument("-p", "--port", type=int, default=443, help="Target port (default: 443)")
    parser.add_argument("-t", "--timeout", type=float, default=5.0, help="Socket timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    report = audit_target(args.host, port=args.port, timeout=args.timeout)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)

    return 0 if report["reachable"] else 1


if __name__ == "__main__":
    sys.exit(main())
