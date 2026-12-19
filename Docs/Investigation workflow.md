# SOC Investigation Workflow
## Advanced Threat Hunting Using Splunk

### 1. Introduction

This document defines the investigation workflow followed in the Advanced Threat Hunting Using Splunk project.

It describes how a SOC analyst identifies suspicious activity, searches relevant telemetry, investigates events, correlates indicators, evaluates potential threats, and prepares investigation reports.

### 2. Investigation Lifecycle

The investigation workflow consists of the following stages:

1. Alert or hypothesis identification.
2. Initial event discovery.
3. Evidence collection.
4. Event analysis.
5. Contextual investigation.
6. Event correlation.
7. Threat classification.
8. Investigation documentation.
9. Remediation recommendations.

### 3. Stage 1: Hypothesis or Alert Identification

The investigation begins when a potentially suspicious activity is identified.

Examples:

- Multiple failed login attempts.
- Unusual PowerShell execution.
- Suspicious parent-child process relationships.
- Unexpected account creation.
- Unusual outbound network communication.

The analyst defines the investigation objective before performing the search.

### 4. Stage 2: Initial Event Discovery

Identify relevant data sources and execute appropriate SPL searches.

Example authentication search:

```spl
index=* EventCode=4625
| stats count by host user
| sort - count
```

Example process investigation:

```spl
index=* EventCode=1
| stats count by host Image ParentImage
| sort - count
```

These are illustrative searches. Field names and source filters must be adjusted to match actual indexed telemetry.

### 5. Stage 3: Evidence Collection

Collect relevant information from available security events.

Important evidence attributes:

- Event timestamp.
- Hostname.
- Username.
- Source IP address.
- Destination IP address.
- Process image.
- Parent process.
- Command-line arguments.
- Event identifier.
- Relevant event details.

Evidence should be recorded accurately without modifying the original event information.

### 6. Stage 4: Event Analysis

Analyze collected events to determine whether activity appears normal, unusual, or potentially malicious.

Investigative questions include:

- Is the activity expected on this endpoint?
- Is the account authorized to perform the activity?
- Is the process execution consistent with normal operations?
- Are there unusual command-line arguments?
- Is the source of authentication activity expected?
- Are there related events before or after the observed activity?

### 7. Stage 5: Contextual Investigation

Examine additional information to understand the activity.

Examples:

- Review historical activity from the same host.
- Compare similar events across endpoints.
- Examine account activity.
- Investigate process relationships.
- Review network communication.
- Check relevant threat intelligence indicators.

No single suspicious indicator should automatically be treated as proof of compromise.

### 8. Stage 6: Event Correlation

Correlate events using available attributes such as:

- Hostname.
- Username.
- Process identifier.
- Source IP address.
- Timestamp.
- Related event identifiers.

Example investigation pattern:

Repeated authentication failures followed by a successful login may indicate a potential account compromise scenario.

The analyst should examine the source, account context, timing, and other relevant evidence before assigning a conclusion.

### 9. Stage 7: Threat Classification

Classify investigation outcomes using the following categories:

| Classification | Meaning |
|---|---|
| Benign | Activity is supported as legitimate |
| Suspicious | Activity requires further investigation |
| Potential incident | Evidence indicates a possible security incident |
| Confirmed incident | Sufficient evidence supports malicious activity |

### 10. Stage 8: MITRE ATT&CK Mapping

Map relevant observed behavior to the appropriate MITRE ATT&CK technique.

Examples:

| Observed behavior | Potential technique |
|---|---|
| PowerShell execution | T1059.001 |
| Brute-force activity | T1110 |
| Scheduled task creation | T1053.005 |
| Account creation | T1136 |
| Windows command shell execution | T1059.003 |

Mapping should be based on observed behavior and supporting evidence.

### 11. Stage 9: Investigation Reporting

Every completed investigation should contain:

- Case identifier.
- Investigation title.
- Investigation objective.
- Initial hypothesis.
- Relevant log sources.
- SPL queries used.
- Evidence collected.
- Analysis and observations.
- MITRE ATT&CK mapping.
- Severity classification.
- False-positive considerations.
- Investigation conclusion.
- Recommended remediation.

### 12. Incident Response Recommendations

Depending on the investigation findings, recommendations may include:

- Review suspicious account activity.
- Reset compromised credentials.
- Disable unauthorized accounts.
- Restrict suspicious processes.
- Investigate affected endpoints.
- Block confirmed malicious network indicators.
- Review security monitoring configurations.
- Improve detection coverage.

Containment actions should be performed only with appropriate authorization.

### 13. Investigation Evidence Standards

The following evidence categories are maintained:

**Verified evidence:** Actual records observed in the Splunk environment.

**Simulation evidence:** Results from controlled test activities.

**Illustrative evidence:** Hypothetical examples used to explain investigation procedures.

**Unvalidated detection logic:** Queries and rules that have not yet been tested against actual telemetry.

These categories must remain clearly distinguished in the final project.

### 14. Investigation Outcome

This workflow establishes a consistent approach for conducting SOC investigations using Splunk.

It supports evidence-driven threat hunting, structured event analysis, security incident classification, and professional investigation reporting.
