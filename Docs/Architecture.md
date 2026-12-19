# Advanced Threat Hunting Using Splunk

## Project Architecture

### 1. Architecture Overview:
The Advanced Threat Hunting Using Splunk project follows a centralized security monitoring and investigation architecture.
Windows endpoint telemetry is collected through Sysmon and Windows Event Logs. The collected data is intended to be forwarded to Splunk Enterprise, where security analysts can perform event searches, develop detection queries, investigate suspicious activities, and correlate related security indicators.
The architecture supports proactive threat hunting and structured security investigation.

### 2. High-Level Architecture Diagram:
```mermaid
flowchart TB

    A["Windows Endpoint"]

    B["Sysmon"]
    C["Windows Security Event Logs"]

    D["Splunk Data Collection"]
    E["Splunk Enterprise SIEM"]

    F["SPL Threat Hunting Queries"]

    G["Suspicious Activity Detection"]
    H["Security Event Correlation"]

    I["MITRE ATT&CK Mapping"]
    J["SOC Investigation"]

    K["Threat Hunting Reports"]
    L["Security Recommendations"]

    A --> B
    A --> C

    B --> D
    C --> D

    D --> E

    E --> F

    F --> G
    G --> H

    H --> I
    I --> J

    J --> K
    J --> L
```

### 3. Architecture Components

#### 3.1 Windows Endpoint:
The Windows endpoint represents the monitored system in the security lab.

It generates operating system and application activity that can be investigated for potentially suspicious behavior.

Relevant activities include:

- Process execution
- User authentication
- Account management
- PowerShell execution
- File activity
- Network connections

#### 3.2 Sysmon:
Microsoft Sysmon provides detailed endpoint telemetry.

Relevant Sysmon event categories include:

| Event ID | Activity |
|---|---|
| 1 | Process creation |
| 3 | Network connection |
| 7 | Image loaded |
| 8 | CreateRemoteThread |
| 10 | Process access |
| 11 | File creation |
| 12 | Registry object creation/deletion |
| 13 | Registry value modification |
| 22 | DNS query |

The availability of individual events depends on Sysmon configuration and enabled logging options.

#### 3.3 Windows Security Event Logs:
Windows Security logs provide information about authentication and account-related activities.

Important event identifiers include:

| Event ID | Security activity |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4634 | Account logoff |
| 4648 | Logon using explicit credentials |
| 4672 | Special privileges assigned to a new logon |
| 4688 | Process creation, when enabled |
| 4720 | User account created |
| 4728 | Member added to a security-enabled global group |
| 4732 | Member added to a security-enabled local group |

These events can support authentication investigations and account activity monitoring.

#### 3.4 Splunk Data Collection:
The data collection layer receives security telemetry from configured Windows event sources.

Its responsibilities include:

- Receiving endpoint logs.
- Processing incoming event data.
- Identifying event sources and sourcetypes.
- Organizing events into searchable indexes.
- Making telemetry available for security investigations.

Successful collection and indexing must be verified before relying on a log source.

#### 3.5 Splunk Enterprise SIEM:
Splunk Enterprise acts as the central security analysis platform.

It supports:

- Event searching.
- Log filtering.
- Field extraction.
- Statistical analysis.
- Event correlation.
- Detection query development.
- Investigation reporting.

#### 3.6 SPL Threat Hunting Queries:
Splunk Processing Language (SPL) is used to investigate security events.
The project develops eight dedicated hunting queries covering suspicious PowerShell execution, authentication failures, process anomalies, account activity, persistence indicators, network anomalies, file activity, and multi-event correlation.

#### 3.7 Detection and Correlation Layer:
The detection layer identifies potentially suspicious behavior based on defined hunting logic.
Multiple events can be correlated to investigate patterns that may not be obvious when examining individual logs.
Detection results require contextual analysis to distinguish legitimate activity from potential threats.

#### 3.8 MITRE ATT&CK Mapping:
Relevant suspicious behaviors are mapped to MITRE ATT&CK tactics and techniques.
This helps organize detection coverage and communicate observed adversary behavior using a standardized framework.

#### 3.9 SOC Investigation and Reporting:
The final stage involves reviewing suspicious events, evaluating evidence, documenting investigation findings, and preparing security recommendations.

### 4. Data Flow:
The architecture follows this logical sequence:

1. Windows generates operating system and endpoint activity.
2. Sysmon records configured endpoint telemetry.
3. Windows Security auditing records authentication and account activities.
4. Configured collection mechanisms forward available events to Splunk.
5. Splunk indexes the collected telemetry.
6. SOC analysts execute SPL hunting queries.
7. Potentially suspicious events are identified for further investigation.
8. Related events are correlated.
9. Relevant behaviors are mapped to MITRE ATT&CK.
10. Investigation findings and recommendations are documented.

### 5. Security Monitoring Coverage

| Monitoring domain | Primary telemetry | Investigation objective |
|---|---|---|
| Process monitoring | Sysmon Event ID 1 | Identify suspicious process execution |
| Network monitoring | Sysmon Event ID 3 | Investigate unusual connections |
| Authentication | Windows Event ID 4624, 4625 | Identify abnormal login patterns |
| Account monitoring | Windows Event ID 4720, 4728, 4732 | Investigate account changes |
| File monitoring | Sysmon Event ID 11 | Examine suspicious file creation |
| Registry monitoring | Sysmon Event ID 12, 13 | Investigate registry modifications |
| DNS monitoring | Sysmon Event ID 22 | Examine unusual DNS activity |

### 6. Architecture Assumptions and Limitations

- Windows endpoint telemetry must be configured and available.
- Sysmon logging depends on the installed configuration.
- Windows Security auditing must be enabled for relevant event categories.
- Splunk ingestion and indexing must be validated.
- Detection effectiveness depends on event quality and field availability.
- Some investigations may require additional log sources.
- A suspicious indicator does not automatically establish malicious activity.

### 7. Architecture Outcome

This architecture establishes a structured foundation for SIEM-based threat hunting.

It connects endpoint telemetry, centralized log analysis, detection engineering, event correlation, MITRE ATT&CK mapping, and SOC investigation reporting into one defensive security workflow.

**Primary Platform:** Splunk Enterprise

**Monitoring Sources:** Windows Security Logs and Sysmon

**Security Domain:** SOC Operations | Threat Hunting | Blue Team
