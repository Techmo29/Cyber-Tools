# Cyber-Tools

A collection of defensive monitoring, detection, and security utility scripts written in **Python** and **YARA** for network visibility, log correlation, endpoint integrity, and threat analysis.

## Repository Contents

| File | Category | Purpose |
| :--- | :--- | :--- |
| `network_packet_sniff.py` | Network Visibility | Captures and inspects network packets for traffic analysis. |
| `dns_tunneling_exfiltration_detector.py` | Network & Exfiltration | Identifies suspicious DNS patterns indicative of tunneling or data exfiltration. |
| `file_integrity_monitor.py` | Host & Endpoint Security | Tracks files using SHA-256 hashes to detect unauthorized changes. |
| `phishing_url_classifier.py` | Threat & Web Security | Extracts URL features to classify potentially malicious or phishing links. |
| `siem_correlator.py` | Detection & Log Analysis | Correlates security events to surface multi-event or high-signal alerts. |
| `password_strength_and_generator.py` | Credential Security | Evaluates password strength and generates credentials. |
| `suspicious_scripts.yar` | Static Detection (YARA) | YARA rules for flagging suspicious script patterns and indicators. |

## Getting Started

### Prerequisites


- **Python 3.10+**
- **YARA** (if running `suspicious_scripts.yar` via CLI or `yara-python`)
- Elevated privileges (`sudo` / Administrator) where raw packet capture or privileged network interfaces are required

### Installation

```bash
git clone [https://github.com/Techmo29/Cyber-Tools.git](https://github.com/Techmo29/Cyber-Tools.git)
cd Cyber-Tools
```

Install any required third-party packages used by the scripts (such as packet capture, CLI/data, or YARA bindings):

```bash
python3 -m pip install --upgrade pip
```

## Usage Overview

Run individual tools directly with Python depending on your workflow:

```bash
python3 file_integrity_monitor.py
python3 phishing_url_classifier.py
python3 dns_tunneling_exfiltration_detector.py
python3 siem_correlator.py
python3 network_packet_sniff.py
python3 password_strength_and_generator.py
```

To scan target files or directories with the YARA ruleset:

```bash
yara suspicious_scripts.yar <target_path>
```

> **Disclaimer:** These utilities are intended for authorized security testing, lab environments, learning, and defensive monitoring. Always obtain proper authorization before inspecting traffic or scanning systems you do not own or administer.

## Author

**Mufarowashe Muringani** ([Techmo29](https://github.com/Techmo29))
