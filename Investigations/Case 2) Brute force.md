# CASE-002: Brute Force Attack Investigation

## 1. Case Information

| Field | Details |
|---|---|
| Case ID | CASE-002 |
| Case Title | Multiple Failed Authentication Attempts |
| Investigation Category | Authentication Threat Hunting |
| Primary Tool | Splunk Enterprise |
| Telemetry Source | Windows Security Logs |
| Relevant Event ID | 4625 – Failed Logon |
| MITRE ATT&CK | T1110 – Brute Force |
| Initial Severity | Medium |
| Case Status | Illustrative Investigation Scenario |
| Analyst Role | SOC Analyst |

---

## 2. Executive Summary

This case study demonstrates how a SOC analyst can investigate repeated failed authentication attempts using Windows Security Event Logs and Splunk.

A high volume of failed logon attempts may indicate password guessing, brute-force activity, misconfigured applications, or users entering incorrect credentials.

The investigation focuses on identifying repeated failures, examining the source and affected accounts, checking for potentially related successful logons, and determining whether escalation is necessary.

This is an illustrative investigation scenario. It does not represent a confirmed attack or an observed incident.

---

## 3. Investigation Objectives

- Identify repeated failed authentication attempts.
- Determine the affected accounts.
- Identify the source IP address where available.
- Examine authentication types and timestamps.
- Search for potentially related successful logons.
- Differentiate legitimate failures from suspicious activity.
- Document the investigation outcome.

---

## 4. Data Sources and Evidence Requirements

| Data Source | Event ID | Investigation Purpose |
|---|---|---|
| Windows Security Logs | 4625 | Failed authentication |
| Windows Security Logs | 4624 | Successful authentication |
| Windows Security Logs | 4771 | Kerberos pre-authentication failure |
| Windows Security Logs | 4776 | Credential validation |
| Sysmon | 1 | Related process execution, if available |

Important fields to review:

- `_time`
- `host`
- `TargetUserName`
- `IpAddress`
- `LogonType`
- `Status`
- `SubStatus`
- `WorkstationName`

Field availability depends on the Windows event format and Splunk field extraction.

---

## 5. Threat Hunting Query

The following SPL query identifies accounts and source addresses associated with repeated failed logon attempts.

```spl
index=windows EventCode=4625
| stats count AS failed_attempts
        dc(TargetUserName) AS affected_accounts
        values(TargetUserName) AS usernames
        values(LogonType) AS logon_types
        values(Status) AS status_codes
        by host IpAddress
| where failed_attempts >= 5
| sort - failed_attempts
```

**Investigation purpose:**

- Count failed authentication attempts.
- Identify affected user accounts.
- Group activity by host and source IP.
- Highlight activity exceeding an illustrative threshold.

**Important:** The threshold of five failures is a starting example, not a universal brute-force threshold. Tune it according to the environment.

---

## 6. Investigation Procedure

### Step 1: Identify Repeated Failed Logons

Search for Windows Event ID 4625.

Review:
- Number of failed attempts.
- Time range of activity.
- Affected endpoint.
- Target account.
- Source address.

### Step 2: Examine the Source Address

Determine where the authentication attempts originated.

Review:
- Source IP address.
- Workstation name.
- Whether the source is internal or external.
- Whether the address belongs to an approved system.
- Whether the source is associated with multiple accounts.

An unfamiliar address is an investigation indicator, not automatic proof of malicious activity.

### Step 3: Examine Affected Accounts

Identify whether attempts target:

- One user account.
- Multiple user accounts.
- Privileged accounts.
- Service accounts.
- Disabled or non-existent accounts.

Repeated attempts across multiple accounts may warrant additional investigation.

### Step 4: Review Authentication Types

Examine the `LogonType` field and associated authentication details.

Determine whether the attempts involve:
- Interactive logons.
- Network logons.
- Remote interactive logons.
- Service-related authentication.

Interpret the event according to the actual logon type and system context.

### Step 5: Check for Successful Authentication

Search for successful logons around the suspicious activity.

```spl
index=windows EventCode=4624
| table _time host TargetUserName IpAddress
        LogonType AuthenticationPackageName
| sort - _time
```

Compare successful authentication events with the earlier failures.

A successful logon after repeated failures may deserve investigation, but it does not independently establish account compromise.

### Step 6: Correlate Additional Events

Where available, review:
- Related account lockout events.
- Authentication failures from other endpoints.
- Privileged account activity.
- Endpoint process activity.
- VPN, firewall, or identity-provider logs.

### Step 7: Determine Investigation Outcome

Classify the activity based on supporting evidence:

- Legitimate user authentication failures.
- Benign application or service misconfiguration.
- Suspicious repeated authentication attempts.
- Evidence-supported brute-force activity.
- Inconclusive activity requiring additional telemetry.

---

## 7. Evidence Collection Checklist

| Evidence | Required | Purpose |
|---|---|---|
| Event ID 4625 | Yes | Identify failed logons |
| Source IP address | Where available | Identify origin |
| Target account | Yes | Identify affected user |
| Logon type | Recommended | Understand authentication context |
| Event ID 4624 | Recommended | Check successful logons |
| Account lockout events | If available | Identify account impact |
| Authentication status codes | Recommended | Understand failure reason |
| VPN or firewall logs | If available | Add network context |

---

## 8. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | Repeated attempts to gain access |
| T1110.001 | Password Guessing | Repeated password attempts against an account |
| T1110.003 | Password Spraying | Attempts using a limited set of passwords across multiple accounts |

A failed authentication event alone does not prove which brute-force sub-technique was used. The classification requires supporting evidence about the observed behavior.

Reference:

https://attack.mitre.org/techniques/T1110/

---

## 9. Analyst Assessment Template

Complete this section after reviewing actual telemetry.

**Observed activity:** Pending evidence collection.

**Affected host:** To be determined.

**Source IP address:** To be determined.

**Affected accounts:** To be determined.

**Failed authentication count:** To be determined.

**Authentication types:** To be determined.

**Related successful logons:** To be determined.

**Analyst classification:** Pending investigation.

**Recommended action:** Review the source, affected accounts, authentication context, and any related successful logons. Escalate when supporting evidence indicates unauthorized authentication activity.

---

## 10. Recommended SOC Response

If the investigation supports suspicious authentication activity:

1. Escalate the case according to the organization's incident response process.
2. Notify the appropriate identity or security team.
3. Review account lockout and access-control policies.
4. Consider additional authentication protections.
5. Preserve relevant authentication logs.
6. Monitor for further attempts and related activity.

Account disabling, password resets, or blocking source addresses should follow approved organizational procedures.

---

## 11. Investigation Conclusion

This case study demonstrates how Splunk can support the investigation of repeated failed authentication attempts.

By reviewing event frequency, source addresses, affected accounts, authentication types, and successful logons, SOC analysts can distinguish routine authentication problems from potentially malicious activity.

**Case status:** Illustrative investigation template – live validation pending.
