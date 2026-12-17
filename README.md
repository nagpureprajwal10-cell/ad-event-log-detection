# ad-event-log-detection
Python-based Active Directory Security Event Log Detector for Kerberoasting, AS-REP Roasting, and Password Spraying (Event IDs 4769, 4768, 4625)

# Active Directory Security Event Log Detector

A lightweight Python detection engineering tool that parses Windows Security Event Log exports (JSON) to identify **Kerberos ticket abuse** and **Active Directory credential attacks**—mapping detections to Windows Event IDs (`4769`, `4768`, `4625`) and MITRE ATT&CK **Credential Access** categories, while exporting structured JSON/CSV triage reports.

---

## Features
- **Kerberoasting Detection (`Event ID 4769`):** Flags source IPs requesting multiple distinct SPNs using weaker RC4 (`0x17`) encryption.
- **AS-REP Roasting Detection (`Event ID 4768`):** Alerts on TGT requests made without Kerberos pre-authentication (`pre_auth_type: 0`).
- **Password Spraying Detection (`Event ID 4625`):** Correlates failed logon events across multiple distinct usernames originating from the same source IP.
- **Structured SOC Reporting:** Exports triage-ready `ad_alerts.json` and `ad_alerts.csv` files inside `reports/` along with recommended hardening mitigations.

---

## Usage
```bash
git clone [https://github.com/nagpureprajwal10-cell/ad-event-log-detection.git](https://github.com/nagpureprajwal10-cell/ad-event-log-detection.git)
cd ad-event-log-detection
python3 ad_event_detector.py -f sample_ad_events.json -o reports
```

---

## Demo Output
![AD Event Log Detector Terminal Output](demo_output.png)

### Sample Alert Summary (`reports/ad_alerts.csv`)
| source_ip | attack_type | affected_accounts | event_count | severity | mitre_category | mitigation |
|---|---|---|---|---|---|---|
| `10.0.1.88` | **AS-REP Roasting** | `legacy_user` | 1 | **HIGH** | Credential Access | Enable Kerberos pre-authentication and enforce strong passwords. |
| `10.0.1.50` | **Kerberoasting** | `HOST/bkp01.lab.local, HTTP/web01.lab.local, MSSQLSvc/db01.lab.local:1433` | 3 | **HIGH** | Credential Access | Use AES encryption, gMSA accounts, and long random service passwords. |
| `10.0.1.99` | **Password Spraying** | `alice, bob, charlie, dave` | 4 | **MEDIUM** | Credential Access | Enable smart lockout policies, MFA, and monitor authentication spikes. |

*(Benign traffic from `10.0.1.12` using standard AES `0x12` encryption is ignored.)*

---

## Detection Logic & Hardening Reference

| Attack Technique | Windows Event ID | Detection Logic | Key Remediation |
|---|---|---|---|
| **Kerberoasting** | `4769` | `>= 3` unique SPNs requested with RC4 (`0x17`) from one IP | Enforce AES-256 encryption, adopt gMSAs, and rotate service account passwords |
| **AS-REP Roasting** | `4768` | `pre_auth_type == 0` on TGT request | Re-enable *"Do not require Kerberos preauthentication"* off on all AD accounts |
| **Password Spraying** | `4625` | `>= 3` distinct user accounts failing logon from one IP | Configure smart account lockout, deploy MFA, and monitor logon failure bursts |

---

## Disclaimer
The dataset (`sample_ad_events.json`) is a **synthetic Windows Security Event Log export** created solely for detection engineering, education, and portfolio demonstration purposes. No live enterprise Active Directory environment was targeted.
