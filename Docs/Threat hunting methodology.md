# Threat Hunting Methodology
## Advanced Threat Hunting Using Splunk

### 1. Introduction

Threat hunting is a proactive cybersecurity activity focused on identifying suspicious behavior, potential compromise indicators, and hidden threats within an organization's environment.

Unlike traditional reactive security monitoring, threat hunting involves investigating available security telemetry using predefined hypotheses, analytical queries, and contextual threat intelligence.

This project applies a structured threat-hunting methodology using Splunk Enterprise, Windows Event Logs, Sysmon telemetry, and MITRE ATT&CK.

### 2. Threat Hunting Objectives

The methodology aims to:

- Identify suspicious endpoint activities.
- Investigate potentially malicious authentication behavior.
- Detect unusual process execution patterns.
- Examine suspicious PowerShell activity.
- Identify potential persistence indicators.
- Investigate abnormal network communication.
- Correlate related security events.
- Improve detection coverage through analytical queries.

### 3. Threat Hunting Lifecycle

#### Phase 1: Hypothesis Development

A threat-hunting investigation begins with a hypothesis describing a potentially suspicious activity.

Examples:

- An attacker may be attempting repeated authentication against a Windows account.
- PowerShell may be used to execute suspicious commands.
- An unusual parent-child process relationship may indicate suspicious execution.
- A newly created scheduled task may indicate potential persistence.

Each hypothesis must be investigated using relevant telemetry.

#### Phase 2: Data Source Identification

Identify the log sources required to investigate the hypothesis.

Examples include:

- Sysmon process creation events.
- Windows Security authentication events.
- Windows account management events.
- Sysmon network connection events.
- Sysmon registry modification events.

The availability of each source must be verified in Splunk.

#### Phase 3: Query Development

Develop SPL searches to retrieve and analyze relevant events.

Queries may use:

- Search filters.
- Field extraction.
- Statistical aggregation.
- Time-based analysis.
- Event grouping.
- Conditional evaluation.
- Event correlation.

Each query should have a clearly documented investigation purpose.

#### Phase 4: Event Investigation

Examine the returned events to identify potentially suspicious characteristics.

Relevant attributes include:

- Event timestamp.
- Hostname.
- Username.
- Process name.
- Command-line arguments.
- Parent process.
- Source IP address.
- Destination IP address.
- Event identifier.

#### Phase 5: Threat Correlation

Correlate multiple events to identify relationships between activities.

For example, repeated failed logins followed by a successful authentication event may warrant further investigation.

Correlation must consider timestamps, account identities, hosts, and available contextual evidence.

#### Phase 6: Threat Classification

Evaluate the findings and determine whether the activity represents:

- Benign activity.
- Suspicious activity requiring further investigation.
- A potential security incident.
- A confirmed malicious activity supported by sufficient evidence.

Relevant findings are mapped to MITRE ATT&CK techniques.

#### Phase 7: Reporting and Recommendations

Document the investigation with:

- Investigation hypothesis.
- Relevant log sources.
- SPL queries.
- Observed evidence.
- Analysis and findings.
- MITRE ATT&CK mapping.
- False-positive considerations.
- Remediation recommendations.

### 4. Hunting Techniques

#### 4.1 Indicator-Based Hunting

Search for known indicators such as suspicious IP addresses, domains, filenames, and command-line patterns.

#### 4.2 Behavioral Hunting

Investigate activity patterns that may indicate malicious behavior, including unusual process execution and authentication anomalies.

#### 4.3 Anomaly-Based Hunting

Identify deviations from expected endpoint or account behavior using statistical analysis and contextual investigation.

#### 4.4 Correlation-Based Hunting

Connect related events across multiple log sources to identify potentially coordinated suspicious activity.

### 5. Threat Hunting Scenarios

| Scenario | Hunting focus |
|---|---|
| PowerShell investigation | Suspicious command execution |
| Authentication investigation | Repeated failed logins |
| Process investigation | Unusual process relationships |
| Account investigation | Account creation and privilege changes |
| Persistence investigation | Scheduled tasks and registry activity |
| Network investigation | Unusual connections |
| File investigation | Suspicious file creation |
| Correlation investigation | Related multi-event patterns |

### 6. Detection Validation

Detection queries must be evaluated against relevant telemetry.

Validation considerations:

1. Confirm the required data source exists.
2. Confirm the expected fields are available.
3. Execute the SPL query against an appropriate time range.
4. Examine returned events.
5. Review potential false positives.
6. Compare results against controlled test activity where possible.
7. Record validation status and limitations.

A query that has not been executed against actual telemetry must be labelled as unvalidated.

### 7. False-Positive Management

Legitimate administrative activities may resemble suspicious behavior.

Examples include:

- Authorized PowerShell administration.
- Repeated login failures caused by incorrect passwords.
- Legitimate software installation.
- Scheduled task creation by approved applications.
- Normal endpoint network communication.

Analysts should investigate contextual information before classifying an activity as malicious.

### 8. Investigation Severity Classification

| Severity | Description |
|---|---|
| Critical | Strong evidence of an active, high-impact compromise |
| High | Significant suspicious activity requiring urgent investigation |
| Medium | Suspicious activity requiring additional context |
| Low | Limited-risk or informational observation |

Severity should be assigned according to the evidence and potential impact, not merely the presence of an alert.

### 9. Methodology Outcome

This methodology establishes a repeatable threat-hunting process for SOC investigations using Splunk.

It supports proactive detection, structured event analysis, threat classification, and continuous improvement of security monitoring capabilities.
