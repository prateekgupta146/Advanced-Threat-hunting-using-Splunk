# CASE-001: Suspicious PowerShell Execution Investigation

## 1. Case Information

| Field | Details |
|---|---|
| Case ID | CASE-001 |
| Case Title | Suspicious PowerShell Execution |
| Investigation Category | Endpoint Threat Hunting |
| Primary Tool | Splunk Enterprise |
| Telemetry Source | Sysmon |
| Relevant Event ID | Event ID 1 – Process Creation |
| MITRE ATT&CK | T1059.001 – PowerShell |
| Initial Severity | High |
| Case Status | Illustrative Investigation Scenario |
| Analyst Role | SOC Analyst |

---

## 2. Executive Summary

This case study demonstrates how a SOC analyst can investigate potentially suspicious PowerShell execution using endpoint telemetry collected through Sysmon and analyzed in Splunk.

PowerShell is commonly used for legitimate system administration. However, unexpected execution patterns, encoded commands, hidden execution windows, and suspicious parent-child process relationships may indicate malicious activity.

The objective is to identify potentially suspicious command execution, examine its surrounding context, and determine whether escalation is justified.

This is an illustrative investigation workflow, not a claim that a malicious event was observed in a live environment.

---

## 3. Investigation Objective

The investigation aims to:

- Identify potentially suspicious PowerShell execution.
- Examine command-line arguments.
- Identify the parent process.
- Determine the executing user and endpoint.
- Correlate related process activity.
- Identify additional indicators requiring investigation.
- Document the analyst's assessment.

---

## 4. Data Sources and Evidence Requirements

| Data Source | Relevant Information |
|---|---|
| Sysmon Event ID 1 | Process creation details |
| Windows Security Logs | User and authentication context |
| Sysmon Event ID 3 | Network connection context, if collected |
| Sysmon Event ID 11 | File creation activity |
| PowerShell Operational Logs | Script execution details, if enabled |

Important fields to review:

- `_time`
- `host`
- `User`
- `Image`
- `ParentImage`
- `CommandLine`
- `ProcessGuid`
- `ParentProcessGuid`
- `Hashes`

Field availability depends on the Sysmon configuration and Splunk field extraction.

---

## 5. Threat Hunting Query

The following SPL query searches for potentially suspicious PowerShell execution patterns.

```spl
index=windows EventCode=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*-enc*" OR CommandLine="*-encodedcommand*"
 OR CommandLine="*-windowstyle hidden*"
 OR CommandLine="*DownloadString*")
| table _time host User Image ParentImage
        CommandLine ProcessGuid ParentProcessGuid Hashes
| sort - _time
```

**Investigation purpose:**

- Identify PowerShell process creation.
- Highlight command-line patterns requiring review.
- Display process and parent-process context.
- Support further investigation.

**Note:** Confirm the index, event field names, and command-line extraction in the target Splunk environment before execution.

---

## 6. Investigation Procedure

### Step 1: Identify the PowerShell Process

Review the process creation event.

Questions:
- Was PowerShell executed?
- Which host generated the event?
- Which user account initiated execution?
- Was the process execution expected?

### Step 2: Examine the Command Line

Review the complete command-line arguments.

Look for:
- Encoded command arguments.
- Hidden execution options.
- Unexpected download-related commands.
- Unusual script locations.
- Suspicious command combinations.

A single suspicious keyword should not be treated as proof of malicious execution.

### Step 3: Examine Parent-Child Relationships

Identify the process that launched PowerShell.

Examples requiring contextual review:
- Office applications launching PowerShell.
- Script interpreters launching additional command interpreters.
- Unexpected applications initiating administrative commands.

### Step 4: Correlate Endpoint Activity

Search for related events around the process execution.

Review:
- Additional process creation events.
- File creation events.
- Network connection events.
- Authentication activity.
- Related PowerShell logs, where available.

### Step 5: Assess the Activity

Determine whether the activity is:

- Authorized administrative activity.
- Suspicious but inconclusive.
- Supported by evidence as malicious.
- Insufficiently documented for classification.

---

## 7. Evidence Collection Checklist

| Evidence | Required | Purpose |
|---|---|---|
| Process creation event | Yes | Confirm execution context |
| Command-line arguments | Yes | Examine execution behavior |
| Parent process | Yes | Understand process origin |
| Executing account | Yes | Identify user context |
| Process hash | Recommended | Support file identification |
| Network telemetry | If available | Examine possible communication |
| File activity | If available | Identify related file operations |
| Authentication context | If relevant | Correlate user activity |

---

## 8. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1059.001 | PowerShell | PowerShell-based execution |
| T1059 | Command and Scripting Interpreter | Broader scripting behavior |

Reference:

https://attack.mitre.org/techniques/T1059/001/

---

## 9. Analyst Assessment Template

Complete this section only after reviewing actual telemetry.

**Observed activity:** Pending evidence collection.

**Affected host:** To be determined.

**Executing account:** To be determined.

**Process details:** To be determined.

**Command-line analysis:** To be determined.

**Related activity:** To be determined.

**Analyst classification:** Pending investigation.

**Recommended action:** Review the process execution context, validate administrative authorization, and correlate additional endpoint telemetry before making an escalation decision.

---

## 10. Investigation Conclusion

This case study demonstrates a structured approach to investigating potentially suspicious PowerShell execution.

A SOC analyst should examine command-line arguments, process ancestry, user context, and related endpoint events before classifying the activity.

The investigation should be escalated when supporting evidence indicates unauthorized or malicious execution.

**Case status:** Illustrative investigation template – live validation pending.
