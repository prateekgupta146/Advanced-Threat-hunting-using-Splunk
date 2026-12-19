# Advanced Threat Hunting Using Splunk

A hands-on Blue Team and Security Operations Center (SOC) project focused on proactive threat hunting, endpoint telemetry analysis, custom SIEM detection engineering, and structured security investigations using Splunk.

<p align="center">

![Splunk](https://img.shields.io/badge/SIEM-Splunk-000000?style=for-the-badge&logo=splunk&logoColor=white)
![Windows](https://img.shields.io/badge/Endpoint-Windows-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![Sysmon](https://img.shields.io/badge/Telemetry-Sysmon-2C3E50?style=for-the-badge)
![MITRE ATT%26CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-EA6B24?style=for-the-badge)
![SPL](https://img.shields.io/badge/Detection-SPL-4B8BBE?style=for-the-badge)
![Python](https://img.shields.io/badge/Automation-Python-3776AB?style=for-the-badge&logo=python&logoColor=white)

</p>

---

## 1. Project Overview

**Advanced Threat Hunting Using Splunk** is a practical SOC-focused project designed to demonstrate how security analysts proactively search for suspicious endpoint activities, investigate potential threats, and develop detection logic using Security Information and Event Management (SIEM) technology.

The project uses Splunk Enterprise as its primary SIEM platform to analyze Windows Security Event Logs and Sysmon telemetry. Custom Splunk Processing Language (SPL) queries are developed to investigate suspicious process execution, authentication anomalies, PowerShell activity, persistence mechanisms, network connections, and other potentially malicious behaviors.

The investigation methodology incorporates the **MITRE ATT&CK Framework** to categorize observed behaviors and connect detection scenarios with documented adversary techniques.

The repository contains threat-hunting documentation, SPL detection queries, detection engineering rules, investigation case studies, and security reporting materials.

## 2. Project Objectives

- Perform proactive threat hunting using SIEM-based log analysis.
- Analyze Windows Security Event Logs and Sysmon endpoint telemetry.
- Develop reusable SPL queries for identifying suspicious activities.
- Investigate abnormal authentication and process execution patterns.
- Identify potentially suspicious PowerShell and network activities.
- Examine account creation, privilege changes, and persistence indicators.
- Correlate multiple security events to identify potential attack patterns.
- Map relevant detection scenarios to MITRE ATT&CK techniques.
- Analyze false positives and document detection limitations.
- Prepare structured investigation reports and remediation recommendations.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM monitoring, searching, and investigation |
| Sysmon | Detailed Windows endpoint activity monitoring |
| Windows Event Logs | Authentication and security event analysis |
| Splunk Processing Language (SPL) | Threat-hunting and detection queries |
| MITRE ATT&CK | Adversary behavior and technique mapping |
| Python | Supporting log analysis and automation |
| Kali Linux | Controlled security testing environment where applicable |

## 4. Threat-Hunting Scenarios

The project includes eight primary threat-hunting scenarios.

| No. | Hunting Scenario | Investigation Focus |
|---|---|---|
| 01 | Suspicious PowerShell Activity | Encoded commands, suspicious command-line arguments, and script execution |
| 02 | Brute-Force Login Attempts | Repeated failed authentication attempts and unusual login patterns |
| 03 | Suspicious Process Execution | Unusual process behavior, parent-child relationships, and command-line activity |
| 04 | Account Activity | Account creation, account changes, and privilege-related events |
| 05 | Persistence Mechanisms | Scheduled task creation and other persistence indicators |
| 06 | Network Connection Anomalies | Unusual outbound connections and suspicious network activity |
| 07 | File and Process Activity | Suspicious file creation and related endpoint activity |
| 08 | Multi-Event Threat Correlation | Correlation of multiple indicators across a defined time window |

Each scenario is supported by relevant SPL query templates, detection considerations, and investigation guidance.

## 5. Threat-Hunting Methodology

The project follows a structured threat-hunting lifecycle:

1. **Hypothesis Development** – Define suspicious behaviors and formulate a hunting hypothesis.
2. **Log Source Identification** – Identify relevant Windows Security and Sysmon event sources.
3. **Query Development** – Create SPL queries to search for relevant indicators.
4. **Telemetry Analysis** – Examine collected endpoint and authentication events.
5. **Detection and Investigation** – Review suspicious findings and investigate supporting evidence.
6. **Event Correlation** – Connect related events using available fields and timestamps.
7. **MITRE ATT&CK Mapping** – Map observed behaviors to relevant adversary techniques where supported by evidence.
8. **Reporting and Recommendations** – Document findings, limitations, and suggested defensive actions.

## 6. Repository Structure

```text
Advanced-Threat-Hunting-Splunk/
│
├── README.md
├── LICENSE
│
├── docs/
│   ├── PROJECT_OVERVIEW.md
│   ├── ARCHITECTURE.md
│   ├── THREAT_HUNTING_METHODOLOGY.md
│   ├── LOG_SOURCES.md
│   └── INVESTIGATION_WORKFLOW.md
│
├── spl/
│   ├── README.md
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
    ├── README.md
    ├── 01_environment/
    ├── 02_threat_hunting/
    ├── 03_detection_results/
    ├── 04_investigations/
    └── 05_reports/
```

## 7. Detection Engineering and Investigation

The detection engineering component includes:

- Custom SPL query development.
- Detection logic and investigation conditions.
- Relevant Windows and Sysmon event identifiers.
- MITRE ATT&CK technique mapping.
- False-positive considerations.
- Investigation steps and recommended defensive actions.

The investigation component includes three documented case-study scenarios:

| Case ID | Investigation |
|---|---|
| CASE-001 | Suspicious PowerShell Activity |
| CASE-002 | Brute-Force Login Attempts |
| CASE-003 | Suspicious Process Activity |

These case studies provide structured investigation workflows for examining potentially suspicious endpoint behavior.

## 8. Validation and Evidence Policy

The project follows an evidence-based validation approach.

- Actual Splunk search results will be used as technical evidence.
- Genuine Windows and Sysmon screenshots will be used to demonstrate environment configuration and observed telemetry.
- Controlled test events will be clearly identified as simulated.
- Illustrative diagrams will be distinguished from actual detection evidence.
- Detection results will only be reported after relevant queries have been executed and reviewed.
- False positives, telemetry limitations, and field-mapping differences will be documented.
- Detection queries may require adjustments based on the actual Splunk index, sourcetype, and available event fields.

**Important:** The presence of a detection query in this repository does not, by itself, establish that a threat was detected or that the query has been validated against live telemetry.

## 9. Project Progress

| Project Component | Status |
|---|---|
| Project documentation | Prepared |
| Threat-hunting methodology | Prepared |
| SPL detection query library | Prepared |
| Detection engineering rules | Prepared |
| MITRE ATT&CK mapping | Prepared |
| False-positive analysis | Prepared |
| Investigation case studies | Prepared |
| Threat-hunting reports | Prepared |
| Screenshot and evidence organization | In progress |
| Actual telemetry validation | Pending verification |

*Status distinguishes prepared project documentation from detections and findings that still require validation using actual lab telemetry.*

## 10. Expected Learning Outcomes

This project demonstrates practical knowledge and skills in:

- Security Information and Event Management (SIEM).
- Proactive threat hunting.
- Windows security event analysis.
- Sysmon endpoint telemetry investigation.
- Splunk SPL query development.
- Detection engineering.
- Authentication and process monitoring.
- Threat correlation and investigation.
- MITRE ATT&CK framework application.
- False-positive analysis.
- SOC investigation documentation and reporting.

## 11. Security and Ethical Considerations

All testing and investigation activities should be performed in an authorized lab environment.

- Use controlled and isolated test environments.
- Do not perform unauthorized activity against third-party systems.
- Avoid exposing credentials, personal information, or sensitive log data in screenshots.
- Clearly distinguish simulated activity from real security incidents.
- Do not interpret an isolated suspicious event as confirmed compromise without supporting evidence.

## 12. Conclusion

Advanced Threat Hunting Using Splunk demonstrates a structured approach to identifying and investigating potentially malicious activities through SIEM-based telemetry analysis.

By combining Splunk, Sysmon, Windows Event Logs, custom SPL queries, detection engineering, and MITRE ATT&CK mapping, the project provides a practical foundation for developing Blue Team and SOC Analyst capabilities.

The repository is intended to serve as a technical portfolio demonstrating threat-hunting methodology, security log analysis, detection development, investigation workflows, and professional security reporting.

---

**Project:** Advanced Threat Hunting Using Splunk  
**Domain:** Cybersecurity | Security Operations Center | Blue Team  
**Primary Focus:** Threat Hunting | SIEM Monitoring | Detection Engineering  
**Primary Platform:** Splunk Enterprise  
**Framework:** MITRE ATT&CK
