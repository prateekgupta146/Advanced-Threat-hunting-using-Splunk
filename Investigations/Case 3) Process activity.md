# CASE-003: Suspicious Process Activity Investigation

## 1. Case Information

| Field | Details |
|---|---|
| Case ID | CASE-003 |
| Case Title | Suspicious Process Execution and Parent-Child Analysis |
| Investigation Category | Endpoint Threat Hunting |
| Primary Tool | Splunk Enterprise |
| Telemetry Source | Sysmon |
| Relevant Event ID | 1 – Process Creation |
| MITRE ATT&CK | T1059 – Command and Scripting Interpreter |
| Initial Severity | High |
| Case Status | Illustrative Investigation Scenario |
| Analyst Role | SOC Analyst |

---

## 2. Executive Summary

This case study demonstrates how a SOC analyst can investigate unusual process execution using Sysmon telemetry and Splunk.

Unexpected process behavior may indicate suspicious script execution, misuse of legitimate administrative tools, or unusual application activity.

A process should not be considered malicious solely because it has an uncommon name, executes from a temporary directory, or has an unusual parent process.

The investigation focuses on process details, parent-child relationships, command-line arguments, user context, and associated endpoint activity.

This is an illustrative investigation workflow and does not represent a confirmed endpoint compromise.

---

## 3. Investigation Objectives

- Identify unusual process creation activity.
- Examine executable paths and command-line arguments.
- Investigate parent-child process relationships.
- Identify the executing user.
- Examine associated process and file activity.
- Correlate network activity where available.
- Document the investigation assessment.

---

## 4. Data Sources and Evidence Requirements

| Data Source | Event ID | Investigation Purpose |
|---|---|---|
| Sysmon | 1 | Process creation |
| Sysmon | 3 | Network connections |
| Sysmon | 11 | File creation |
| Windows Security Logs | 4624 | Successful authentication context |
| Windows Security Logs | 4688 | Process creation, if enabled |

Important fields:

- `_time`
- `host`
- `User`
- `Image`
- `ParentImage`
- `CommandLine`
- `ProcessGuid`
- `ParentProcessGuid`
- `Hashes`
- `CurrentDirectory`

Field availability depends on the telemetry configuration and Splunk field extraction.

---

## 5. Threat Hunting Query

The following SPL query identifies process executions from potentially unusual directories.

```spl
index=windows EventCode=1
| eval review_path=if(
    match(Image,"(?i)\\\\(temp|tmp|downloads)\\\\"),
    "Review",
    "Normal"
  )
| where review_path="Review"
| table _time host User Image ParentImage
        CommandLine ProcessGuid ParentProcessGuid Hashes
| sort - _time
```

**Investigation purpose:**

- Identify process execution from selected directories.
- Review executable paths.
- Examine parent-child relationships.
- Collect contextual information for further investigation.

The directory-based condition is a hunting heuristic, not a malware verdict.

---

## 6. Parent-Child Process Analysis

Parent-child relationships provide useful context about how processes are initiated.

Examples that may deserve contextual investigation include:

| Parent Process | Child Process | Investigation Consideration |
|---|---|---|
| Microsoft Office application | PowerShell | Review document and command context |
| Browser | Command interpreter | Review download and execution context |
| Script interpreter | Additional interpreter | Examine script behavior |
| Unknown executable | Administrative utility | Validate process origin |
| Unusual application | System utility | Review authorization and process ancestry |

These combinations can occur during legitimate operations. Their presence alone does not confirm malicious activity.

---

## 7. Investigation Procedure

### Step 1: Identify the Process

Review Sysmon Event ID 1.

Determine:
- Process name.
- Executable path.
- Hostname.
- Executing user.
- Process creation timestamp.

### Step 2: Review the Command Line

Inspect the complete command-line arguments.

Look for:
- Unexpected script execution.
- Unusual command combinations.
- Obfuscated arguments.
- Execution from uncommon directories.
- Unexpected use of system utilities.

### Step 3: Examine the Parent Process

Identify the process responsible for launching the suspicious process.

Review:
- Parent executable path.
- Parent command line, if available.
- Parent process GUID.
- Parent-child relationship.
- Whether the relationship is expected.

### Step 4: Review Process Identity

Where available, examine:
- File hash.
- Digital signature.
- File metadata.
- Executable location.
- User context.

A hash or signature should be evaluated alongside other evidence.

### Step 5: Correlate Related Endpoint Activity

Search for related Sysmon events.

**Network connection activity:**

```spl
index=windows EventCode=3
| table _time host Image User
        DestinationIp DestinationPort Protocol
| sort - _time
```

**File creation activity:**

```spl
index=windows EventCode=11
| table _time host Image TargetFilename
| sort - _time
```

Correlate the events using host, process information, and timestamps where available.

### Step 6: Review Authentication Context

Review Windows authentication events to understand which user was active around the process execution.

Consider:
- User identity.
- Logon type.
- Authentication timestamp.
- Related account activity.

### Step 7: Assess the Process Activity

Classify the activity as:

- Authorized application execution.
- Expected administrative activity.
- Unusual but inconclusive process behavior.
- Evidence-supported suspicious execution.
- Confirmed malicious activity only when sufficient evidence exists.

---

## 8. Evidence Collection Checklist

| Evidence | Required | Purpose |
|---|---|---|
| Sysmon Event ID 1 | Yes | Process creation details |
| Executable path | Yes | Identify process location |
| Command line | Recommended | Examine execution behavior |
| Parent process | Yes | Understand process origin |
| User context | Recommended | Identify execution identity |
| Process hash | Recommended | Support file identification |
| Network activity | If available | Identify communication |
| File activity | If available | Identify related file operations |
| Authentication events | If relevant | Establish user context |

---

## 9. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1059 | Command and Scripting Interpreter | Suspicious scripting activity |
| T1059.001 | PowerShell | PowerShell-based execution, where observed |
| T1059.003 | Windows Command Shell | Command Prompt activity, where observed |

The specific sub-technique should only be assigned when the observed process and behavior support that classification.

Reference:

https://attack.mitre.org/techniques/T1059/

---

## 10. Analyst Assessment Template

Complete this section after reviewing actual telemetry.

**Observed process:** To be determined.

**Affected host:** To be determined.

**Executing account:** To be determined.

**Executable path:** To be determined.

**Parent process:** To be determined.

**Command-line analysis:** To be determined.

**Related network activity:** To be determined.

**Related file activity:** To be determined.

**Process hash:** To be determined.

**Analyst classification:** Pending investigation.

**Recommended action:** Review executable origin, process ancestry, command-line arguments, and related endpoint events. Escalate when supporting evidence indicates unauthorized or malicious execution.

---

## 11. Recommended SOC Response

If suspicious process activity is supported by additional evidence:

1. Preserve relevant process and endpoint telemetry.
2. Identify the affected host and user.
3. Review the executable and associated file hashes.
4. Correlate related network and file activity.
5. Escalate to the incident response team according to organizational procedures.
6. Consider endpoint containment only through approved response processes.
7. Document investigation findings and evidence.

---

## 12. Investigation Conclusion

This case study demonstrates how process creation telemetry can help SOC analysts investigate potentially suspicious endpoint activity.

By examining executable paths, command lines, parent-child relationships, user context, and related endpoint events, analysts can build a more complete understanding of process behavior.

Process anomalies should be investigated using contextual evidence rather than isolated indicators.

**Case status:** Illustrative investigation template – live validation pending.
