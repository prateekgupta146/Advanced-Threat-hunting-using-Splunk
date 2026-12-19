# Log Sources and Event Reference
## Advanced Threat Hunting Using Splunk

### 1. Introduction

Effective threat hunting depends on the availability and quality of security telemetry.

This document identifies the Windows endpoint and security log sources relevant to the project and explains how they support different investigation scenarios.

The primary log sources are:

1. Windows Security Event Logs.
2. Microsoft Sysmon Operational Logs.
3. Additional endpoint and network telemetry where available.

### 2. Windows Security Event Logs

Windows Security Event Logs provide information about authentication, account management, privileges, and other security-related activities.

#### Important Event IDs

| Event ID | Description | Investigation use |
|---|---|---|
| 4624 | Successful logon | Authentication investigation |
| 4625 | Failed logon | Brute-force investigation |
| 4634 | Account logoff | Session analysis |
| 4648 | Explicit credential logon | Credential usage investigation |
| 4672 | Special privileges assigned | Privilege investigation |
| 4688 | Process creation | Process investigation |
| 4720 | User account created | Account monitoring |
| 4728 | Member added to global security group | Group membership investigation |
| 4732 | Member added to local security group | Privilege and account investigation |

Note: Event 4688 requires appropriate Windows process-creation auditing to be enabled.

### 3. Sysmon Operational Logs

Sysmon provides detailed information about endpoint activity.

It can help analysts investigate process execution, network activity, file creation, registry modifications, and other potentially suspicious behavior.

#### Important Sysmon Event IDs

| Event ID | Description | Investigation use |
|---|---|---|
| 1 | Process creation | Suspicious process investigation |
| 3 | Network connection | Network activity investigation |
| 7 | Image loaded | DLL and module investigation |
| 8 | CreateRemoteThread | Process injection investigation |
| 10 | Process access | Suspicious process access |
| 11 | File creation | File activity investigation |
| 12 | Registry object creation/deletion | Registry investigation |
| 13 | Registry value modification | Persistence investigation |
| 22 | DNS query | DNS activity investigation |

Event availability depends on the Sysmon configuration and event filtering rules.

### 4. Primary Log Source Mapping

| Hunting scenario | Primary source | Relevant event IDs |
|---|---|---|
| Suspicious PowerShell | Sysmon and PowerShell logs | Sysmon 1; PowerShell 4104 if enabled |
| Brute-force detection | Windows Security | 4625, 4624 |
| Process anomalies | Sysmon | 1 |
| Account activity | Windows Security | 4720, 4728, 4732 |
| Persistence | Sysmon and Windows logs | 11, 12, 13 and applicable task events |
| Network anomalies | Sysmon | 3, 22 |
| File activity | Sysmon | 11 |
| Threat correlation | Multiple sources | Depends on investigation |

### 5. Splunk Data Identification

The following SPL query can be used to discover available log sources:

```spl
index=*
| stats count by index sourcetype source host
| sort - count
```

This query helps identify:

- Available indexes.
- Event sourcetypes.
- Source paths.
- Reporting hosts.
- Event volume.

### 6. Sysmon Event Identification

The following search can help identify Sysmon-related events:

```spl
index=* earliest=-7d
("Microsoft-Windows-Sysmon" OR "Sysmon")
| head 50
```

The actual search conditions may need to be adjusted according to the configured index and sourcetype.

### 7. Windows Authentication Event Search

Example search for authentication event identifiers:

```spl
index=* earliest=-7d
(EventCode=4624 OR EventCode=4625)
| stats count by EventCode host
```

The field name may be `EventID` instead of `EventCode` depending on the ingestion configuration.

### 8. Log Source Validation

Before using any source in a detection query, verify:

1. The source is configured for collection.
2. Events are reaching Splunk.
3. Events are indexed successfully.
4. Relevant fields are extracted.
5. Timestamps are interpreted correctly.
6. The available retention period is sufficient.

### 9. Data Quality Considerations

Potential data-quality issues include:

- Missing event records.
- Incorrect timestamp interpretation.
- Inconsistent field names.
- Duplicate events.
- Incomplete endpoint telemetry.
- Disabled audit categories.
- Sysmon configuration filtering.
- Incorrect index or sourcetype assumptions.

These limitations should be considered during investigation and detection validation.

### 10. Project Data Source Status

The intended data sources for this project are Windows Security Event Logs and Sysmon Operational Logs.

Their availability must be confirmed against the actual Splunk environment before marking any detection as operationally validated.

### 11. Conclusion

Accurate log-source identification is essential for reliable threat hunting.

Understanding event identifiers, sourcetypes, field availability, and collection status enables SOC analysts to develop relevant detection queries and perform effective security investigations.
