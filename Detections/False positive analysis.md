# False Positive Analysis and Detection Tuning

## 1. Overview

False positives occur when a detection rule identifies activity as suspicious even though the activity is legitimate or authorized.

In a Security Operations Center (SOC), excessive false positives can increase alert fatigue, reduce analyst efficiency, and make genuine threats harder to identify.

This document describes common false-positive scenarios, investigation considerations, and recommended tuning strategies for the detection rules in this project.

---

## 2. False-Positive Analysis by Detection Rule

### DET-001: Suspicious PowerShell Execution

**Potential false-positive scenarios:**
- Administrators executing encoded scripts.
- Approved automation tools using PowerShell.
- Software installation and maintenance scripts.
- Legitimate scripts using hidden execution windows.

**Investigation considerations:**
- Verify the executing account.
- Review the parent process.
- Examine the complete command line.
- Check whether the script belongs to an approved task.
- Review execution time and system role.

**Recommended tuning:**
- Maintain an approved administrative script inventory.
- Identify known automation accounts.
- Use command-line context instead of relying on one keyword.
- Escalate only when additional suspicious indicators are present.

### DET-002: Multiple Failed Login Attempts

**Potential false-positive scenarios:**
- Users repeatedly entering incorrect passwords.
- Expired credentials stored in services.
- Applications attempting authentication with old credentials.
- Authorized vulnerability or security testing.

**Investigation considerations:**
- Identify the source IP address.
- Review the number of affected accounts.
- Examine authentication types.
- Look for successful logons after repeated failures.
- Check whether the source belongs to an approved system.

**Recommended tuning:**
- Establish environment-specific thresholds.
- Separate service-account activity from interactive logons.
- Consider time-based thresholds.
- Review repeated failures across multiple accounts.

### DET-003: Suspicious Process Execution

**Potential false-positive scenarios:**
- Legitimate applications running from temporary directories.
- Software installers and updaters.
- Developer tools and scripts.
- Approved administrative utilities.

**Investigation considerations:**
- Review the process path.
- Verify the executable publisher or hash where possible.
- Inspect the parent process.
- Check the executing user.
- Compare activity with normal endpoint behavior.

**Recommended tuning:**
- Maintain an approved software inventory.
- Use parent-child process context.
- Review file paths alongside process metadata.
- Avoid blocking processes solely because they execute from a temporary directory.

### DET-004: Account Creation and Privilege Changes

**Potential false-positive scenarios:**
- Authorized onboarding activity.
- Help-desk account administration.
- Approved group membership changes.
- Automated identity-management workflows.

**Investigation considerations:**
- Identify the account performing the change.
- Verify the target account.
- Review the affected group.
- Confirm change-ticket or administrator approval.
- Examine subsequent activity involving the modified account.

**Recommended tuning:**
- Maintain a list of authorized administrative accounts.
- Correlate account changes with approved change records.
- Prioritize unexpected changes involving privileged groups.
- Monitor unusual changes outside normal administrative periods.

### DET-005: Persistence-Related Activity

**Potential false-positive scenarios:**
- Legitimate software creating scheduled tasks.
- Approved endpoint-management tools.
- Software updates modifying registry values.
- Normal application installation and maintenance.

**Investigation considerations:**
- Identify the process responsible.
- Review the task configuration or registry value.
- Verify the executable path.
- Identify the initiating account.
- Confirm whether the activity is expected.

**Recommended tuning:**
- Maintain an inventory of approved scheduled tasks.
- Monitor sensitive registry locations.
- Correlate changes with software installation activity.
- Prioritize unexpected task commands and unfamiliar executable paths.

### DET-006: Unusual Network Connections

**Potential false-positive scenarios:**
- Normal browser traffic.
- Approved software updates.
- Endpoint security agent communication.
- Business applications connecting to external services.

**Investigation considerations:**
- Identify the initiating process.
- Review destination IP and port.
- Determine whether the destination is approved.
- Examine connection frequency.
- Correlate with DNS, proxy, or firewall records where available.

**Recommended tuning:**
- Maintain approved network destination lists.
- Establish normal communication patterns.
- Investigate unusual process-to-destination combinations.
- Avoid treating unfamiliar external connections as automatically malicious.

### DET-007: Suspicious File Creation

**Potential false-positive scenarios:**
- Normal downloads.
- Application installers.
- Temporary application files.
- Legitimate scripts created by development tools.

**Investigation considerations:**
- Review the file path and extension.
- Identify the creating process.
- Examine the file hash.
- Verify the source of the file.
- Correlate with process execution and network activity.

**Recommended tuning:**
- Establish approved software and download locations.
- Monitor sensitive directories.
- Use file hashes and process context.
- Distinguish normal file creation from suspicious transfer or execution behavior.

### DET-008: Correlated Authentication and Process Activity

**Potential false-positive scenarios:**
- Multiple unrelated activities occurring on the same host.
- Normal user authentication failures followed by routine application execution.
- Shared systems with multiple users.
- Automated administrative activity.

**Investigation considerations:**
- Compare event timestamps.
- Review account identities.
- Examine process command lines.
- Confirm whether the events share a meaningful context.
- Look for additional evidence linking the activities.

**Recommended tuning:**
- Use narrower time windows when appropriate.
- Correlate by user and host where reliable fields exist.
- Require additional suspicious indicators.
- Avoid assuming that temporal proximity establishes causation.

---

## 3. General False-Positive Reduction Strategy

The following process can help improve detection quality:

1. **Understand the alert:** Review the triggering event and detection conditions.
2. **Validate the telemetry:** Confirm the source, event ID, and extracted fields.
3. **Establish context:** Identify the user, host, process, and relevant activity.
4. **Check authorization:** Compare the activity against approved administrative and business operations.
5. **Correlate evidence:** Review related endpoint, authentication, and network events.
6. **Tune the rule:** Adjust thresholds, filters, and conditions carefully.
7. **Document the outcome:** Record why an alert was considered legitimate or suspicious.
8. **Re-test the detection:** Confirm that tuning does not suppress the intended detection behavior.

---

## 4. Detection Tuning Principles

| Tuning Area | Recommended Practice |
|---|---|
| Thresholds | Set thresholds based on observed environment behavior |
| Allowlisting | Exclude only verified and approved activity |
| Time windows | Select windows appropriate to the behavior being investigated |
| User context | Consider service accounts and privileged accounts separately |
| Host context | Account for servers, workstations, and administrative systems |
| Process context | Review parent process, command line, and executable path |
| Correlation | Combine related evidence rather than relying on one event |
| Documentation | Record every significant detection change |

---

## 5. False Positive vs. True Positive

| Investigation Factor | Potential False Positive | Potential True Positive |
|---|---|---|
| PowerShell | Approved administrative script | Unexpected obfuscated command with suspicious context |
| Authentication | User entering an incorrect password | Repeated failures across accounts from an unfamiliar source |
| Process execution | Approved installer | Unexpected process launched by an unusual parent |
| Account activity | Authorized onboarding | Unapproved privileged account creation |
| Persistence | Legitimate software update | Unapproved scheduled task or registry modification |
| Network activity | Known business application | Unusual process communicating with an unexplained destination |
| File activity | Normal software download | Suspicious file creation correlated with unexpected execution |

These are investigation examples, not definitive classification rules.

---

## 6. Alert Investigation Outcome Categories

Analysts should document investigation outcomes consistently.

| Outcome | Meaning |
|---|---|
| True Positive | The alert identifies activity that meets the detection objective and is supported by evidence |
| False Positive | The activity is legitimate and does not represent the suspected behavior |
| Benign True Positive | The detection correctly identifies the behavior, but the activity is authorized |
| Inconclusive | Available evidence is insufficient to classify the activity |

---

## 7. Continuous Improvement

Detection engineering should be an ongoing process.

Recommended improvement activities include:

- Reviewing recurring false positives.
- Updating detection thresholds.
- Improving field extraction and normalization.
- Adding relevant telemetry sources.
- Expanding correlation logic.
- Reviewing MITRE ATT&CK mappings.
- Testing detections against controlled scenarios.
- Recording rule changes and investigation outcomes.

---

## 8. Conclusion

Effective threat hunting requires more than generating alerts. SOC analysts must validate suspicious activity, understand the environment, investigate context, and continuously improve detection logic.

False-positive analysis helps maintain reliable detection coverage while reducing unnecessary investigation workload.

The tuning recommendations in this document are proposed practices and should be validated against actual environment data before deployment.
