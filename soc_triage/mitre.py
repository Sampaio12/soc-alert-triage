"""Small built-in MITRE ATT&CK mapping table.

Maps each known alert type to the tactic(s) and technique(s) it most
commonly indicates. This is a teaching aid for junior analysts, not
an authoritative ATT&CK dataset: technique IDs/names follow the
public MITRE ATT&CK framework (enterprise), and the mapping is
deliberately small so it can be read and challenged in one screen.
Add entries here — never silently — when a new alert type is added.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreMapping:
    tactic: str
    technique_id: str
    technique: str


# alert_type -> list of mappings, ordered most-likely first.
MAPPING: dict[str, list[MitreMapping]] = {
    "malware-detected": [
        MitreMapping("Execution", "T1204.002", "User Execution: Malicious File"),
        MitreMapping("Defense Evasion", "T1027", "Obfuscated Files or Information"),
    ],
    "ransomware-behavior": [
        MitreMapping("Impact", "T1486", "Data Encrypted for Impact"),
        MitreMapping("Defense Evasion", "T1070", "Indicator Removal"),
    ],
    "phishing": [
        MitreMapping("Initial Access", "T1566.001", "Phishing: Spearphishing Attachment"),
        MitreMapping("Initial Access", "T1566.002", "Phishing: Spearphishing Link"),
    ],
    "credential-stuffing": [
        MitreMapping("Credential Access", "T1110.004", "Brute Force: Credential Stuffing"),
        MitreMapping("Initial Access", "T1078", "Valid Accounts"),
    ],
    "brute-force": [
        MitreMapping("Credential Access", "T1110.001", "Brute Force: Password Guessing"),
    ],
    "anomalous-login": [
        MitreMapping("Initial Access", "T1078", "Valid Accounts"),
    ],
    "impossible-travel": [
        MitreMapping("Initial Access", "T1078", "Valid Accounts"),
        MitreMapping("Credential Access", "T1555", "Credentials from Password Stores"),
    ],
    "privilege-escalation": [
        MitreMapping("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
        MitreMapping("Privilege Escalation", "T1134", "Access Token Manipulation"),
    ],
    "lateral-movement": [
        MitreMapping("Lateral Movement", "T1021.001", "Remote Services: Remote Desktop Protocol"),
        MitreMapping("Lateral Movement", "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    ],
    "suspicious-powershell": [
        MitreMapping("Execution", "T1059.001", "Command and Scripting Interpreter: PowerShell"),
        MitreMapping("Defense Evasion", "T1027", "Obfuscated Files or Information"),
    ],
    "port-scan": [
        MitreMapping("Discovery", "T1046", "Network Service Discovery"),
        MitreMapping("Reconnaissance", "T1595.002", "Active Scanning: Vulnerability Scanning"),
    ],
    "dns-tunneling": [
        MitreMapping("Command and Control", "T1071.004", "Application Layer Protocol: DNS"),
        MitreMapping("Exfiltration", "T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol"),
    ],
    "beaconing": [
        MitreMapping("Command and Control", "T1071.001", "Application Layer Protocol: Web Protocols"),
    ],
    "data-exfiltration": [
        MitreMapping("Exfiltration", "T1041", "Exfiltration Over C2 Channel"),
        MitreMapping("Collection", "T1005", "Data from Local System"),
    ],
}


def map_alert(alert_type: str) -> list[MitreMapping]:
    """Return the MITRE mappings for an alert type (empty list if unknown)."""
    return list(MAPPING.get(alert_type, []))


def tactics_for(alert_type: str) -> list[str]:
    """Distinct tactic names for an alert type, in mapping order."""
    seen: list[str] = []
    for m in map_alert(alert_type):
        if m.tactic not in seen:
            seen.append(m.tactic)
    return seen
