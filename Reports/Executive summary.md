# Executive Summary – Advanced Threat Hunting with Splunk

## 1. Project Overview

The Advanced Threat Hunting with Splunk project demonstrates a structured approach to identifying and investigating potentially suspicious security activity through SIEM-based monitoring and threat hunting.

The project uses Splunk Enterprise, Windows Security Logs, and Sysmon telemetry to develop detection logic and document investigation workflows.

It is designed to demonstrate practical SOC Analyst skills, including log analysis, threat detection, event correlation, investigation documentation, and MITRE ATT&CK mapping.

---

## 2. Business and Security Objective

Organizations generate large volumes of endpoint and authentication events. Without effective monitoring and analysis, suspicious behavior may remain unnoticed.

This project addresses that challenge by documenting detection use cases and investigation procedures that help security analysts:

- Identify potentially suspicious endpoint activity.
- Investigate unusual authentication behavior.
- Review process execution and parent-child relationships.
- Examine persistence-related events.
- Analyze potentially unusual network and file activity.
- Correlate related security events.
- Communicate investigation findings.

---

## 3. Technologies Used

| Technology | Role |
|---|---|
| Splunk Enterprise | SIEM and log analysis |
| Windows | Endpoint telemetry |
| Sysmon | Detailed endpoint event collection |
| Kali Linux | Controlled security testing environment |
| SPL | Detection and threat-hunting queries |
| MITRE ATT&CK | Adversary behavior classification |
| GitHub | Project documentation and version control |

---

## 4. Key Project Components

### Detection Engineering

Eight SPL detection templates covering PowerShell execution, authentication failures, process anomalies, account activity, persistence, network connections, file creation, and event correlation.

### MITRE ATT&CK Mapping

Detection use cases are mapped to relevant adversary techniques to provide a common framework for describing suspicious behaviors.

### Security Investigations

Three documented investigation case studies:

- CASE-001: Suspicious PowerShell Execution.
- CASE-002: Brute Force Attack Investigation.
- CASE-003: Suspicious Process Activity.

### False Positive Analysis

The project documents common legitimate activity that may trigger detections and provides recommended tuning approaches.

### Technical Reporting

Technical and executive-level documentation describes the project scope, methodology, use cases, limitations, and recommendations.

---

## 5. Security Monitoring Coverage

The project focuses on these areas:

| Security Area | Monitoring Objective |
|---|---|
| PowerShell | Identify unusual scripting activity |
| Authentication | Review repeated failed logons |
| Process Execution | Examine unusual process behavior |
| Account Security | Monitor account and group changes |
| Persistence | Review scheduled task and registry activity |
| Network | Investigate unusual endpoint connections |
| File Activity | Examine suspicious file creation |
| Event Correlation | Connect related endpoint and authentication events |

---

## 6. Expected Security Value

When validated against appropriate telemetry, the documented detection use cases can support:

- Improved visibility into endpoint activity.
- More structured authentication investigations.
- Identification of suspicious process behavior.
- Better contextual analysis of security events.
- Consistent investigation documentation.
- More informed detection tuning.
- Improved communication between technical analysts and security stakeholders.

These are intended project outcomes, not measured results or claims of confirmed threat detection.

---

## 7. Limitations and Validation Status

The detection rules and investigation cases are documented as reusable templates.

Before operational use, they require:

- Validation against actual Splunk data.
- Verification of Windows and Sysmon field mappings.
- Confirmation of event collection configuration.
- Threshold tuning.
- Manual investigation of returned events.

No live detection rate, attack detection result, or incident-response success is claimed in this report.

---

## 8. Conclusion

The Advanced Threat Hunting with Splunk project demonstrates the core workflow of a SOC threat-hunting and detection engineering process.

By combining endpoint telemetry, SPL queries, MITRE ATT&CK mapping, false-positive analysis, and investigation documentation, the project provides a structured foundation for practical security monitoring.

The project highlights the importance of evidence-based investigation, continuous detection improvement, and accurate reporting in Security Operations Center environments.
