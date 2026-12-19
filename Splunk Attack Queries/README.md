# Splunk SPL Threat Hunting Queries

## Overview

This directory contains a collection of Splunk Search Processing Language (SPL) queries developed for proactive threat hunting and security event investigation.

The queries focus on identifying potentially suspicious activities across Windows endpoint environments using Windows Security Event Logs and Sysmon telemetry.

Each query addresses a specific threat-hunting scenario and includes relevant investigation context and MITRE ATT&CK technique references.

These queries are designed as reusable detection and investigation content for SOC Analyst and Blue Team workflows.

## Objectives

- Identify suspicious PowerShell execution patterns.
- Investigate repeated failed authentication attempts.
- Detect unusual process execution behavior.
- Monitor account creation and privileged group modifications.
- Investigate potential persistence mechanisms.
- Examine unusual endpoint network connections.
- Analyze suspicious file creation activity.
- Correlate security events to support threat investigations.

## Technology Stack

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM and security log analysis |
| SPL | Threat-hunting and detection queries |
| Windows Security Logs | Authentication and account activity |
| Sysmon | Endpoint process, network, and file telemetry |
| MITRE ATT&CK | Adversary behavior classification |

## Threat-Hunting Query Catalog

| No. | Query File | Hunting Scenario | MITRE ATT&CK |
|---|---|---|---|
| 01 | [Suspicious PowerShell](01_suspicious_powershell.spl) | Encoded commands and unusual PowerShell execution | T1059.001 |
| 02 | [Brute-Force Detection](02_brute_force_detection.spl) | Repeated failed authentication attempts | T1110 |
| 03 | [Process Anomalies](03_process_anomalies.spl) | Suspicious process execution and parent-child relationships | T1059 |
| 04 | [Account Activity](04_account_activity.spl) | Account creation and group membership changes | T1136, T1098 |
| 05 | [Persistence Detection](05_persistence_detection.spl) | Scheduled task and registry activity | T1053.005, T1547.001 |
| 06 | [Network Anomalies](06_network_anomalies.spl) | Repeated endpoint network connections | T1071, T1095 |
| 07 | [File Activity](07_file_activity.spl) | Suspicious file creation activity | T1105, T1036 |
| 08 | [Threat Correlation](08_threat_correlation.spl) | Correlation of authentication and process events | T1110, T1059 |

## Query Descriptions

### 01. Suspicious PowerShell Detection

Identifies potentially suspicious PowerShell execution, including encoded command arguments, dynamic expression execution, and download-related command patterns.

### 02. Brute-Force Detection

Examines repeated Windows authentication failures and groups events by host, source address, and account to identify patterns that warrant investigation.

### 03. Process Anomaly Detection

Investigates process execution patterns, selected command interpreters, and potentially suspicious parent-child process relationships.

### 04. Account Activity Detection

Monitors Windows account creation and security group membership modifications to identify potentially unauthorized account changes.

### 05. Persistence Detection

Examines scheduled task creation and registry activity that may be associated with persistence mechanisms.

### 06. Network Anomaly Detection

Analyzes endpoint network connection events to identify repeated connections and investigate unusual destination addresses or processes.

### 07. File Activity Detection

Examines file creation events, executable file types, and activity in commonly monitored user-writable directories.

### 08. Threat Correlation

Combines selected authentication and process events into a host-level timeline to support broader security investigations.

## Data Sources and Event IDs

| Data Source | Event ID | Purpose |
|---|---:|---|
| Windows Security | 4625 | Failed logon |
| Windows Security | 4720 | User account creation |
| Windows Security | 4728 | Member added to global security group |
| Windows Security | 4732 | Member added to local security group |
| Windows Security | 4698 | Scheduled task creation |
| Sysmon | 1 | Process creation |
| Sysmon | 3 | Network connection |
| Sysmon | 11 | File creation |
| Sysmon | 12 | Registry object creation or deletion |
| Sysmon | 13 | Registry value modification |

Additional event sources may be incorporated as the hunting environment expands.

## Execution Guidelines

1. Open Splunk Enterprise.
2. Navigate to the Search and Reporting application.
3. Open the required `.spl` query file.
4. Copy the SPL query into the Splunk search interface.
5. Confirm the index, sourcetype, and field names used in the query.
6. Adjust the time range according to the investigation objective.
7. Execute the query against available telemetry.
8. Examine the returned events and investigate suspicious patterns.
9. Document findings and potential false positives.

### Important Configuration Considerations

- The example queries use `index=windows` as a placeholder.
- Actual field names may differ depending on log ingestion and field extraction.
- Sysmon network event collection requires appropriate Sysmon configuration.
- PowerShell Script Block Logging must be enabled to collect Event ID 4104.
- Detection thresholds should be adjusted to the environment.
- A matching event does not automatically indicate malicious activity.

## Investigation and Validation

The SPL queries provide hunting logic and investigation starting points.

Their actual effectiveness must be evaluated against available endpoint telemetry. Query execution, detection accuracy, and investigation outcomes should only be reported after genuine validation.

No fabricated detection results or simulated Splunk screenshots are presented as real-world evidence.

## MITRE ATT&CK Integration

The queries reference relevant MITRE ATT&CK techniques to help classify suspicious behaviors and provide context during investigations.

Technique mappings are indicative and should be confirmed against the actual activity observed.

Reference: https://attack.mitre.org/

## Project Limitations

- Query results depend on available endpoint telemetry.
- Missing event collection can result in incomplete detection coverage.
- Some suspicious patterns may also occur during legitimate administrative activity.
- Correlation does not independently establish a causal relationship.
- Further investigation and contextual analysis are required before classifying activity as malicious.

## Project Classification

**Category:** Cybersecurity / Blue Team / SOC Operations

**Focus:** Splunk SIEM, SPL Threat Hunting, Endpoint Security Monitoring, Detection Engineering, and MITRE ATT&CK

**Repository:** Advanced-Threat-Hunting-Splunk
