# MITRE ATT&CK Detection Mapping

## 1. Overview

This document maps the threat-hunting detection rules in the Advanced Threat Hunting with Splunk project to relevant MITRE ATT&CK tactics and techniques.

The mapping provides a common framework for describing observed behaviors, identifying detection coverage, and supporting SOC investigations.

**Framework:** MITRE ATT&CK Enterprise  
**SIEM:** Splunk Enterprise  
**Telemetry:** Windows Security Logs and Sysmon

> MITRE mappings are hypotheses based on the behavior a detection is designed to identify. A matching event does not independently prove that an ATT&CK technique was successfully performed.

---

## 2. Detection-to-Technique Mapping

| Detection ID | Detection Name | MITRE Technique | Technique Name |
|---|---|---|---|
| DET-001 | Suspicious PowerShell Execution | T1059.001 | PowerShell |
| DET-002 | Multiple Failed Login Attempts | T1110 | Brute Force |
| DET-003 | Suspicious Process Execution | T1059 | Command and Scripting Interpreter |
| DET-004 | Account Creation | T1136 | Create Account |
| DET-004 | Privilege and Group Changes | T1098 | Account Manipulation |
| DET-005 | Scheduled Task Activity | T1053.005 | Scheduled Task |
| DET-005 | Registry Persistence | T1547.001 | Registry Run Keys / Startup Folder |
| DET-006 | Unusual Network Connections | T1071 | Application Layer Protocol |
| DET-007 | Suspicious File Creation | T1105 | Ingress Tool Transfer |
| DET-008 | Correlated Authentication and Process Activity | T1110 / T1059 | Brute Force / Command and Scripting Interpreter |

---

## 3. MITRE ATT&CK Tactic Coverage

| Tactic | Relevant Techniques | Project Detection |
|---|---|---|
| Execution | T1059, T1059.001 | DET-001, DET-003 |
| Persistence | T1053.005, T1547.001 | DET-005 |
| Privilege Escalation | Context-dependent account and registry activity | DET-004, DET-005 |
| Credential Access | T1110 | DET-002, DET-008 |
| Command and Control | T1071 | DET-006 |
| Defense Evasion | Requires additional supporting evidence | Contextual investigation |
| Initial Access | Requires additional supporting evidence | Contextual investigation |

Coverage is limited to the behaviors represented by the documented detection logic. The presence of a tactic in this table does not mean the project detects every technique within that tactic.

---

## 4. Technique Investigation Context

### T1059.001 – PowerShell

**Related detection:** DET-001

PowerShell is a legitimate administration and automation tool. It can also be used to execute scripts and commands during malicious activity.

**Analyst focus:**
- Command-line arguments.
- Parent process.
- Executing user.
- Script contents where available.
- Related network and file activity.

### T1110 – Brute Force

**Related detection:** DET-002

Repeated authentication failures may indicate password guessing or other credential-access attempts.

**Analyst focus:**
- Source address.
- Target accounts.
- Authentication type.
- Failure frequency.
- Related successful authentication events.

### T1059 – Command and Scripting Interpreter

**Related detection:** DET-003

Unexpected execution of command interpreters or scripts may require investigation.

**Analyst focus:**
- Process name and path.
- Parent-child relationships.
- Command-line arguments.
- Process hash.
- Associated endpoint events.

### T1136 – Create Account

**Related detection:** DET-004

Unexpected account creation can indicate unauthorized account establishment.

**Analyst focus:**
- Account creator.
- Newly created account.
- Account privileges.
- Authorization records.
- Related logon activity.

### T1098 – Account Manipulation

**Related detection:** DET-004

Changes to account properties or group membership may be relevant to unauthorized privilege or access changes.

**Analyst focus:**
- Initiating account.
- Target account.
- Group membership changes.
- Administrative authorization.
- Subsequent activity.

### T1053.005 – Scheduled Task

**Related detection:** DET-005

Scheduled task creation or modification may be used for legitimate automation or persistence.

**Analyst focus:**
- Task name and configuration.
- Creating account.
- Execution command.
- Task trigger and schedule.
- Related process activity.

### T1547.001 – Registry Run Keys / Startup Folder

**Related detection:** DET-005

Registry changes involving startup locations may indicate an attempt to maintain execution across system restarts.

**Analyst focus:**
- Registry path.
- Modified value.
- Executable or command referenced.
- Initiating process.
- Change authorization.

### T1071 – Application Layer Protocol

**Related detection:** DET-006

Unexpected network communication may warrant investigation for possible command-and-control behavior.

**Analyst focus:**
- Destination address.
- Destination port.
- Process initiating communication.
- Communication frequency.
- Network reputation and context.

### T1105 – Ingress Tool Transfer

**Related detection:** DET-007

File creation alone is not sufficient to identify an ingress tool transfer. Additional evidence of a file being transferred into the environment is necessary.

**Analyst focus:**
- File origin.
- Network transfer records.
- Creating process.
- File hash.
- Related execution activity.

---

## 5. Mapping Limitations

The following limitations should be considered:

1. A Windows or Sysmon event may represent legitimate activity.
2. Some ATT&CK techniques require multiple pieces of evidence.
3. A single event can be relevant to more than one technique.
4. Detection coverage depends on available telemetry.
5. Technique mappings should be reviewed as detection logic evolves.
6. Absence of an alert does not prove absence of adversary activity.

---

## 6. Reference

MITRE ATT&CK Enterprise Matrix:

https://attack.mitre.org/matrices/enterprise/

Technique references:

- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1059/
- https://attack.mitre.org/techniques/T1136/
- https://attack.mitre.org/techniques/T1098/
- https://attack.mitre.org/techniques/T1053/005/
- https://attack.mitre.org/techniques/T1547/001/
- https://attack.mitre.org/techniques/T1071/
- https://attack.mitre.org/techniques/T1105/

---

## 7. Conclusion

MITRE ATT&CK mapping connects individual detection rules with documented adversary behaviors. It helps SOC analysts communicate investigation findings, understand detection coverage, and identify opportunities for future improvements.

The mappings in this project should be confirmed against the actual evidence collected during an investigation.
