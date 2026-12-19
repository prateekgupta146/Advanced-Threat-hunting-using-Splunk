# Advanced Threat Hunting Using Splunk

## 1. Project Overview

Advanced Threat Hunting Using Splunk is a hands-on Security Operations Center (SOC) project focused on proactively identifying suspicious activities, investigating endpoint telemetry, detecting potential security threats, and developing effective detection logic.

The project uses Splunk as the primary SIEM platform to analyze Windows Security Event Logs and Sysmon telemetry. It applies structured threat-hunting methodologies, custom Splunk Processing Language (SPL) queries, and MITRE ATT&CK techniques to investigate suspicious behavior.

## 2. Project Objectives

- Perform proactive threat hunting using SIEM-based log analysis.
- Investigate suspicious Windows endpoint activities.
- Develop custom SPL queries for threat detection.
- Identify abnormal authentication and process execution patterns.
- Investigate suspicious PowerShell and network activities.
- Correlate multiple security events to identify potential attack patterns.
- Map detection scenarios to MITRE ATT&CK.
- Document investigation findings and remediation recommendations.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM monitoring and log investigation |
| Sysmon | Windows endpoint telemetry |
| Windows Event Logs | Security event investigation |
| SPL | Threat-hunting and detection queries |
| MITRE ATT&CK | Adversary technique mapping |
| Python | Supporting log analysis and automation |

## 4. Threat-Hunting Scenarios

The project will investigate:

1. Suspicious PowerShell Activity
2. Brute-Force Login Attempts
3. Suspicious Process Execution
4. Account Creation and Privilege Changes
5. Persistence Mechanism Detection
6. Network Connection Anomalies
7. Suspicious File and Process Activity
8. Multi-Event Threat Correlation

## 5. Project Methodology

The investigation process follows these stages:

1. Define a threat-hunting hypothesis.
2. Identify relevant log sources.
3. Develop SPL detection queries.
4. Search and analyze endpoint telemetry.
5. Investigate suspicious events.
6. Correlate related security indicators.
7. Map findings to MITRE ATT&CK.
8. Document results and recommendations.

## 6. Repository Structure

```text
Advanced-Threat-Hunting-Splunk/
│
├── README.md
├── LICENSE
│
├── docs/
│   ├── PROJECT_OVERVIEW.md
│   ├── THREAT_HUNTING_METHODOLOGY.md
│   ├── ARCHITECTURE.md
│   ├── LOG_SOURCES.md
│   └── INVESTIGATION_WORKFLOW.md
│
├── spl/
│   ├── 01_suspicious_powershell.spl
│   ├── 02_brute_force_detection.spl
│   ├── 03_process_anomalies.spl
│   ├── 04_account_activity.spl
│   ├── 05_persistence_detection.spl
│   ├── 06_network_anomalies.spl
│   ├── 07_file_activity.spl
│   └── 08_threat_correlation.spl
│
├── detection-rules/
│   ├── DETECTION_RULES.md
│   ├── MITRE_MAPPING.md
│   └── FALSE_POSITIVE_ANALYSIS.md
│
├── investigations/
│   ├── CASE-001_POWERSHELL.md
│   ├── CASE-002_BRUTE_FORCE.md
│   └── CASE-003_PROCESS_ACTIVITY.md
│
├── reports/
│   ├── THREAT_HUNTING_REPORT.md
│   └── EXECUTIVE_SUMMARY.md
│
└── screenshots/
    └── README.md
```

## 7. Validation and Evidence Policy

All investigation findings will be based on available telemetry and documented test scenarios.

- Actual Splunk search results will be used as technical evidence.
- Screenshots will represent genuine observations from the lab.
- Simulated events will be identified as simulated.
- Illustrative diagrams will not be presented as actual detection evidence.
- Detection limitations and potential false positives will be documented.

## 8. Project Status

**Current phase:** Initial project setup and environment verification.

Detection implementation, investigation results, and validation evidence will be added as the project progresses.

## 9. Expected Outcome

The final deliverable will demonstrate practical SOC capabilities in:

- SIEM monitoring and investigation
- Threat hunting
- Security log analysis
- Detection engineering
- Endpoint monitoring
- Incident investigation
- MITRE ATT&CK mapping
- Security reporting

---

**Project:** Advanced Threat Hunting Using Splunk  
**Focus:** SOC Operations | Blue Team | Threat Detection Engineering
