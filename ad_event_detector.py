#!/usr/bin/env python3
"""
Active Directory Security Event Log Detector
Parses synthetic Windows Security Event logs to detect Kerberos ticket abuse
and password-spraying patterns, exporting structured SOC alerts.
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def detect_ad_threats(events):
    rc4_tgs_by_ip = defaultdict(list)
    failed_logons_by_ip = defaultdict(set)
    alerts = []

    for ev in events:
        eid = ev.get("event_id")
        ip = ev.get("source_ip")
        user = ev.get("user")

        # Pattern 1: Kerberoasting indicator (multiple RC4 service ticket requests)
        if eid == 4769 and ev.get("encryption") == "0x17":
            rc4_tgs_by_ip[ip].append(ev.get("spn") or user)

        # Pattern 2: AS-REP Roasting indicator (TGT request without pre-authentication)
        elif eid == 4768 and str(ev.get("pre_auth_type")) == "0":
            alerts.append({
                "source_ip": ip,
                "attack_type": "AS-REP Roasting",
                "affected_accounts": user,
                "event_count": 1,
                "severity": "HIGH",
                "mitre_category": "Credential Access",
                "mitigation": "Enable Kerberos pre-authentication and enforce strong passwords."
            })

        # Pattern 3: Password spraying indicator (failed logons across distinct accounts)
        elif eid == 4625:
            failed_logons_by_ip[ip].add(user)

    for ip, spns in rc4_tgs_by_ip.items():
        if len(set(spns)) >= 3:
            alerts.append({
                "source_ip": ip,
                "attack_type": "Kerberoasting",
                "affected_accounts": ", ".join(sorted(set(spns))),
                "event_count": len(spns),
                "severity": "HIGH",
                "mitre_category": "Credential Access",
                "mitigation": "Use AES encryption, gMSA accounts, and long random service passwords."
            })

    for ip, users in failed_logons_by_ip.items():
        if len(users) >= 3:
            alerts.append({
                "source_ip": ip,
                "attack_type": "Password Spraying",
                "affected_accounts": ", ".join(sorted(users)),
                "event_count": len(users),
                "severity": "MEDIUM",
                "mitre_category": "Credential Access",
                "mitigation": "Enable smart lockout policies, MFA, and monitor authentication spikes."
            })

    return alerts


def export_alerts(alerts, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "ad_alerts.json"
    csv_path = output_dir / "ad_alerts.csv"

    with json_path.open("w", encoding="utf-8") as jf:
        json.dump(alerts, jf, indent=2)

    fieldnames = [
        "source_ip", "attack_type", "affected_accounts",
        "event_count", "severity", "mitre_category", "mitigation"
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)

    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="Active Directory Event Log Threat Detector")
    parser.add_argument("-f", "--file", required=True, help="Path to AD event JSON file")
    parser.add_argument("-o", "--output", default="reports", help="Output directory")
    args = parser.parse_args()

    events = json.loads(Path(args.file).read_text(encoding="utf-8"))
    alerts = detect_ad_threats(events)

    print(f"[+] Parsed {len(events)} Windows AD events.")
    print(f"[+] Total Alerts Triggered: {len(alerts)}\n")
    for a in alerts:
        print(f"  [{a['severity']}] {a['attack_type']} | IP: {a['source_ip']} | Count: {a['event_count']}")
        print(f"      Targets: {a['affected_accounts']}")
        print(f"      Category: {a['mitre_category']}\n")

    json_path, csv_path = export_alerts(alerts, Path(args.output))
    print(f"[✓] Reports saved to:\n    - {json_path}\n    - {csv_path}")


if __name__ == "__main__":
    main()
