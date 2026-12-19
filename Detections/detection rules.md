# Detection Rules and Alert Logic

## 1. Overview

This document defines the detection rules developed for the Advanced Threat Hunting with Splunk project. These rules are designed to help SOC analysts identify potentially suspicious endpoint and account activity through Windows Security logs and Sysmon telemetry.

The detection logic focuses on identifying abnormal behaviors, investigating suspicious events, and supporting structured threat-hunting activities.

**SIEM Platform:** Splunk Enterprise  
**Primary Telemetry:** Windows Security Logs and Sysmon  
**Detection Language:** Splunk Processing Language (SPL)  
**Framework:** MITRE ATT&CK

> **Validation note:** The rules in this repository are documented detection templates. They must be tested against the target environment, actual event fields, indexes, and sourcetypes before being treated as operational detections.

---

## 2. Detection Rule Catalog

| Rule ID | Detection Name | Primary Data Source | Severity |
|---|---|---|---|
| DET-001 | Suspicious PowerShell Execution | Sysmon Event ID 1 | High |
| DET-002 | Multiple Failed Login Attempts | Windows Event ID 4625 | Medium |
| DET-003 | Suspicious Process Execution | Sysmon Event ID 1 | High |
| DET-004 | Account Creation and Privilege Changes | Windows Security Logs | High |
| DET-005 | Persistence-Related Activity | Windows and Sysmon | High |
| DET-006 | Unusual Network Connections | Sysmon Event ID 3 | Medium |
| DET-007 | Suspicious File Creation | Sysmon Event ID 11 | Medium |
| DET-008 | Correlated Authentication and Process Activity | Windows and Sysmon | High |

Severity represents an initial investigation priority, not a confirmed compromise classification.

---

## 3. Detailed Detection Rules

### DET-001: Suspicious PowerShell Execution

**Objective:** Identify potentially suspicious PowerShell commands that may indicate script-based execution or obfuscation.

**Data source:** Sysmon Event ID 1

**Detection indicators:**
- Encoded PowerShell command arguments.
- Hidden or non-interactive execution.
- Download-related command patterns.
- Unusual parent-child process relationships.

**Example SPL logic:**

```spl
index=windows EventCode=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*-enc*" OR CommandLine="*-encodedcommand*"
 OR CommandLine="*-windowstyle hidden*"
 OR CommandLine="*DownloadString*")
| table _time host User Image ParentImage CommandLine
| sort - _time
```

**MITRE ATT&CK:** T1059.001 – PowerShell

**Initial severity:** High

**Analyst response:**
1. Review the complete command line.
2. Identify the executing user and parent process.
3. Examine related process activity.
4. Check whether the command was expected administrative activity.
5. Escalate if malicious behavior is supported by additional evidence.

### DET-002: Multiple Failed Login Attempts

**Objective:** Detect repeated unsuccessful authentication attempts that may indicate password guessing or brute-force activity.

**Data source:** Windows Security Event ID 4625

**Detection indicators:**
- Repeated failed logons.
- Multiple failures associated with one account.
- Repeated attempts from one source address.
- Unusual authentication patterns.

**Example SPL logic:**

```spl
index=windows EventCode=4625
| stats count AS failed_attempts
        dc(TargetUserName) AS affected_accounts
        values(TargetUserName) AS usernames
        values(LogonType) AS logon_types
        by host, IpAddress
| where failed_attempts >= 5
| sort - failed_attempts
```

**MITRE ATT&CK:** T1110 – Brute Force

**Initial severity:** Medium

**Analyst response:**
1. Identify the source IP address.
2. Review affected user accounts.
3. Examine the authentication type.
4. Check for successful logons around the same period.
5. Determine whether the activity is legitimate or suspicious.

### DET-003: Suspicious Process Execution

**Objective:** Identify unusual process execution and potentially suspicious parent-child process relationships.

**Data source:** Sysmon Event ID 1

**Detection indicators:**
- Unexpected command interpreters.
- Unusual parent processes.
- Processes launched from temporary directories.
- Unexpected script or executable execution.

**Example SPL logic:**

```spl
index=windows EventCode=1
| eval suspicious_path=if(
    match(Image,"(?i)\\\\(temp|tmp|downloads)\\\\"),
    "Review",
    "Normal"
  )
| where suspicious_path="Review"
| table _time host User Image ParentImage CommandLine
| sort - _time
```

**MITRE ATT&CK:** T1059 – Command and Scripting Interpreter

**Initial severity:** High

**Analyst response:**
1. Examine the executable path.
2. Review the parent process.
3. Inspect the command-line arguments.
4. Check the process hash where available.
5. Correlate with other endpoint events.

### DET-004: Account Creation and Privilege Changes

**Objective:** Identify account creation and group membership changes that may indicate unauthorized account manipulation.

**Data source:** Windows Security Logs

**Relevant event IDs:**
- 4720 – User account created.
- 4728 – Member added to a security-enabled global group.
- 4732 – Member added to a security-enabled local group.

**Example SPL logic:**

```spl
index=windows EventCode IN (4720,4728,4732)
| eval activity=case(
    EventCode=4720, "User Account Created",
    EventCode=4728, "Global Group Membership Changed",
    EventCode=4732, "Local Group Membership Changed"
  )
| table _time host EventCode activity SubjectUserName
        TargetUserName MemberName
| sort - _time
```

**MITRE ATT&CK:**
- T1136 – Create Account
- T1098 – Account Manipulation

**Initial severity:** High

**Analyst response:**
1. Identify the account that initiated the change.
2. Review the affected account or group.
3. Confirm whether the change was authorized.
4. Examine surrounding authentication and process events.
5. Escalate unexpected privileged-account changes.

### DET-005: Persistence-Related Activity

**Objective:** Identify events associated with scheduled task creation and registry-based persistence locations.

**Data sources:**
- Windows Security Event ID 4698.
- Sysmon Event ID 12.
- Sysmon Event ID 13.

**Detection indicators:**
- New scheduled tasks.
- Registry object creation or deletion.
- Registry value modifications involving persistence-related locations.

**Example SPL logic:**

```spl
index=windows
(EventCode=4698 OR EventCode=12 OR EventCode=13)
| table _time host EventCode User TargetObject Details
        TaskName TaskContent
| sort - _time
```

**MITRE ATT&CK:**
- T1053.005 – Scheduled Task
- T1547.001 – Registry Run Keys / Startup Folder

**Initial severity:** High

**Analyst response:**
1. Review the scheduled task or registry activity.
2. Identify the account responsible.
3. Examine the task configuration or modified registry value.
4. Determine whether the change is authorized.
5. Correlate with process execution telemetry.

### DET-006: Unusual Network Connections

**Objective:** Identify endpoint network connections that may require further investigation.

**Data source:** Sysmon Event ID 3

**Detection indicators:**
- Unexpected destination addresses.
- Unusual destination ports.
- Connections initiated by uncommon processes.
- Repeated connections to unfamiliar external systems.

**Example SPL logic:**

```spl
index=windows EventCode=3
| stats count AS connection_count
        values(DestinationPort) AS destination_ports
        values(Image) AS processes
        by host DestinationIp
| sort - connection_count
```

**MITRE ATT&CK:** T1071 – Application Layer Protocol

**Initial severity:** Medium

**Analyst response:**
1. Identify the source host and destination IP.
2. Review the process responsible for the connection.
3. Examine destination ports and connection frequency.
4. Compare the destination with approved network activity.
5. Investigate suspicious communication patterns.

### DET-007: Suspicious File Creation

**Objective:** Identify file creation activity in locations that may be relevant to suspicious execution or payload staging.

**Data source:** Sysmon Event ID 11

**Detection indicators:**
- New executable files in temporary directories.
- Unexpected script creation.
- Files created by unusual processes.
- File creation associated with suspicious command execution.

**Example SPL logic:**

```spl
index=windows EventCode=11
| eval review_path=if(
    match(TargetFilename,"(?i)\\\\(temp|tmp|downloads)\\\\"),
    "Review",
    "Normal"
  )
| where review_path="Review"
| table _time host User Image TargetFilename
| sort - _time
```

**MITRE ATT&CK:** T1105 – Ingress Tool Transfer (only when supporting transfer evidence exists)

**Initial severity:** Medium

**Analyst response:**
1. Identify the created file and its location.
2. Review the process responsible for creating it.
3. Obtain and examine its hash where possible.
4. Correlate with network and process events.
5. Determine whether the file is expected or suspicious.

### DET-008: Correlated Authentication and Process Activity

**Objective:** Identify hosts with repeated failed authentication activity and suspicious process execution within a similar time window.

**Data sources:**
- Windows Event ID 4625.
- Sysmon Event ID 1.

**Example SPL logic:**

```spl
index=windows
(EventCode=4625 OR EventCode=1)
| eval activity=case(
    EventCode=4625, "Failed Authentication",
    EventCode=1, "Process Creation"
  )
| bin _time span=5m
| stats count AS event_count
        values(activity) AS observed_activity
        values(TargetUserName) AS accounts
        values(Image) AS processes
        values(CommandLine) AS commands
        by host _time
| where mvcount(observed_activity) > 1
| table _time host event_count observed_activity
        accounts processes commands
| sort - _time
```

**MITRE ATT&CK:**
- T1110 – Brute Force
- T1059 – Command and Scripting Interpreter

**Initial severity:** High

**Analyst response:**
1. Review the authentication events.
2. Examine process execution on the same host.
3. Compare timestamps and user identities.
4. Investigate whether the activities are related.
5. Escalate only when additional evidence supports suspicious behavior.

**Important:** Events occurring within the same five-minute window do not establish causation or prove that an account was compromised.

---

## 4. Detection Severity Classification

| Severity | Description | Recommended Action |
|---|---|---|
| Critical | Strong evidence of active compromise or severe malicious activity | Immediate escalation |
| High | Significant suspicious behavior requiring priority investigation | Investigate promptly |
| Medium | Unusual activity requiring contextual review | Investigate and correlate |
| Low | Informational or low-confidence activity | Monitor and document |

---

## 5. Detection Engineering Considerations

Before operational deployment, each detection should be reviewed for:

- Correct index and sourcetype configuration.
- Accurate event ID and field mappings.
- Appropriate time range and thresholds.
- Data-source coverage and collection configuration.
- Duplicate-event handling.
- Allowlisting of approved administrative activity.
- Performance and search scheduling.
- Alert severity and escalation requirements.

Field names such as `EventCode`, `EventID`, `Image`, `TargetFilename`, and `IpAddress` may vary depending on the Windows event format, Splunk add-ons, and field extractions.

---

## 6. Final Note

These rules provide a structured starting point for threat hunting and detection engineering. Their effectiveness depends on telemetry quality, environment-specific tuning, and analyst validation.

A detection alert should always be treated as an investigation lead rather than automatic proof of malicious activity.
