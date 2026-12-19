# Advanced Threat Hunting Report

## 1. Report Information

| Field | Details |
|---|---|
| Project | Advanced Threat Hunting with Splunk |
| Report Type | Technical Threat Hunting Report |
| SIEM Platform | Splunk Enterprise |
| Endpoint Telemetry | Windows Security Logs and Sysmon |
| Detection Language | Splunk Processing Language (SPL) |
| Framework | MITRE ATT&CK |
| Analyst Role | SOC Analyst |
| Report Status | Project Documentation |
| Validation Status | Live detection validation pending |

---

## 2. Executive Overview

This report documents an advanced threat-hunting and detection engineering project using Splunk Enterprise, Windows Security Logs, and Sysmon endpoint telemetry.

The project focuses on identifying potentially suspicious endpoint and authentication behaviors through structured SPL queries, detection rules, MITRE ATT&CK mapping, and investigation workflows.

The primary objective is to demonstrate how a SOC analyst can use SIEM capabilities to investigate security events, identify suspicious patterns, correlate telemetry, and document investigation outcomes.

The project includes eight detection use cases and three illustrative investigation scenarios.

The detection logic and investigation documentation are provided as reusable templates. Operational effectiveness and detection results must be established through execution against actual telemetry.

---

## 3. Project Objectives

The main objectives are:

1. Develop SPL-based threat-hunting queries.
2. Identify potentially suspicious PowerShell execution.
3. Investigate repeated failed authentication attempts.
4. Examine unusual process execution.
5. Identify account creation and group membership changes.
6. Investigate persistence-related activity.
7. Examine unusual network connections.
8. Identify suspicious file creation.
9. Correlate endpoint and authentication activity.
10. Map relevant behaviors to MITRE ATT&CK.
11. Document investigation and false-positive analysis.

---

## 4. Environment and Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| SIEM | Splunk Enterprise | Log search and analysis |
| Endpoint | Windows | Source of endpoint telemetry |
| Monitoring | Sysmon | Process and system activity monitoring |
| Attack Simulation Environment | Kali Linux | Controlled security testing environment |
| Detection Language | SPL | Detection and hunting queries |
| Threat Framework | MITRE ATT&CK | Adversary behavior mapping |
| Documentation | Markdown | Technical reporting |
| Version Control | GitHub | Project documentation and portfolio |

---

## 5. Threat Hunting Scope

The project covers the following activity categories:

### 5.1 PowerShell Execution

Review potentially suspicious PowerShell process execution, including encoded command arguments and unexpected execution contexts.

### 5.2 Authentication Activity

Investigate repeated failed authentication attempts and review related successful logons.

### 5.3 Process Execution

Examine executable paths, command-line arguments, and parent-child process relationships.

### 5.4 Account Activity

Review account creation and group membership changes.

### 5.5 Persistence

Investigate scheduled task creation and registry activity associated with persistence locations.

### 5.6 Network Activity

Review endpoint network connection telemetry and unusual process-to-destination relationships.

### 5.7 File Activity

Identify file creation activity requiring additional investigation.

### 5.8 Event Correlation

Combine authentication and process activity to identify hosts that require further investigation.

---

## 6. Detection Use Case Summary

| Detection ID | Detection Use Case | Primary Telemetry |
|---|---|---|
| DET-001 | Suspicious PowerShell Execution | Sysmon Event ID 1 |
| DET-002 | Multiple Failed Login Attempts | Windows Event ID 4625 |
| DET-003 | Suspicious Process Execution | Sysmon Event ID 1 |
| DET-004 | Account Creation and Privilege Changes | Windows Security Logs |
| DET-005 | Persistence-Related Activity | Windows and Sysmon |
| DET-006 | Unusual Network Connections | Sysmon Event ID 3 |
| DET-007 | Suspicious File Creation | Sysmon Event ID 11 |
| DET-008 | Correlated Authentication and Process Activity | Windows and Sysmon |

These use cases represent detection objectives, not confirmed detection outcomes.

---

## 7. Investigation Methodology

The project follows a structured threat-hunting workflow:

1. Define the behavior or threat hypothesis.
2. Identify relevant telemetry sources.
3. Develop an SPL query.
4. Search for potentially suspicious events.
5. Examine event details and contextual fields.
6. Correlate related endpoint and authentication activity.
7. Map supported behaviors to MITRE ATT&CK.
8. Analyze potential false positives.
9. Document findings and evidence.
10. Recommend appropriate investigation or escalation actions.

---

## 8. Investigation Case Studies

### CASE-001: Suspicious PowerShell Execution

**Objective:** Examine potentially suspicious PowerShell process creation and command-line behavior.

Investigation focus:
- Command-line arguments.
- Executing user.
- Parent process.
- Related endpoint events.
- Possible network and file activity.

**MITRE mapping:** T1059.001 – PowerShell.

**Case status:** Illustrative investigation template.

### CASE-002: Brute Force Attack Investigation

**Objective:** Examine repeated failed authentication attempts and potentially related successful logons.

Investigation focus:
- Failed logon frequency.
- Source IP address.
- Target accounts.
- Authentication types.
- Successful authentication events.

**MITRE mapping:** T1110 – Brute Force.

**Case status:** Illustrative investigation template.

### CASE-003: Suspicious Process Activity

**Objective:** Investigate unusual process execution and parent-child process relationships.

Investigation focus:
- Executable path.
- Command-line arguments.
- Parent process.
- Process hash.
- Related network and file activity.

**MITRE mapping:** T1059 – Command and Scripting Interpreter.

**Case status:** Illustrative investigation template.

---

## 9. False Positive Analysis

False positives are an important consideration in SIEM detection engineering.

Potential legitimate activities include:

- Authorized PowerShell administration.
- Users entering incorrect passwords.
- Approved software installations.
- Legitimate scheduled task creation.
- Normal application network communication.
- File creation by approved applications.

Recommended improvement practices:

1. Establish environment-specific thresholds.
2. Maintain approved administrative activity inventories.
3. Validate process and account context.
4. Correlate multiple telemetry sources.
5. Tune detection conditions carefully.
6. Document investigation outcomes.

---

## 10. MITRE ATT&CK Coverage

The project includes detection mappings associated with the following techniques:

| Technique | Description |
|---|---|
| T1059 | Command and Scripting Interpreter |
| T1059.001 | PowerShell |
| T1059.003 | Windows Command Shell |
| T1110 | Brute Force |
| T1136 | Create Account |
| T1098 | Account Manipulation |
| T1053.005 | Scheduled Task |
| T1547.001 | Registry Run Keys / Startup Folder |
| T1071 | Application Layer Protocol |
| T1105 | Ingress Tool Transfer |

Mappings should be confirmed against actual observed behavior. For example, file creation alone does not establish an ingress tool transfer.

---

## 11. Technical Limitations

The following limitations should be considered:

- Detection quality depends on telemetry availability.
- Windows and Sysmon event fields may differ across environments.
- Some detections require additional logging configuration.
- Sysmon network connection events depend on collection settings.
- PowerShell Script Block Logging must be enabled to collect relevant script block events.
- SPL queries require validation against actual indexes and field extractions.
- Detection thresholds require environment-specific tuning.
- Temporal correlation does not independently establish causation.

No detection should be considered operationally validated solely because its SPL query has been documented.

---

## 12. Recommendations

Recommended next steps include:

1. Validate each SPL query against actual Windows and Sysmon telemetry.
2. Confirm index and sourcetype mappings.
3. Review detection results manually.
4. Tune thresholds based on observed activity.
5. Establish approved activity allowlists.
6. Improve correlation across endpoint and authentication sources.
7. Record actual investigation evidence.
8. Maintain detection-rule version history.
9. Review MITRE ATT&CK mappings periodically.
10. Develop additional detection use cases as telemetry coverage improves.

---

## 13. Conclusion

The Advanced Threat Hunting with Splunk project provides a structured approach to SIEM-based threat hunting and detection engineering.

It combines SPL query development, endpoint telemetry analysis, authentication investigation, MITRE ATT&CK mapping, false-positive analysis, and SOC investigation documentation.

The project demonstrates the workflow and technical considerations involved in identifying and investigating potentially suspicious activity.

**Final status:** Documentation and detection templates prepared. Live telemetry validation and operational detection results remain subject to testing in the target environment.
