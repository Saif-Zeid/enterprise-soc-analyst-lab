# Investigation: Multiple Failed Logins and Account Lockout

## Scenario

Multiple failed authentication attempts were generated against the local `employee1` account on `EMPLOYEE-PC` to simulate suspicious login activity.

The goal of this investigation was to detect repeated authentication failures in Splunk, create an alert for possible brute-force activity, and correlate the failed logons with a Windows account lockout event.

## Investigation Summary

| Field | Result |
|---|---|
| Alert | Multiple Failed Logins – Possible Brute Force |
| Affected account | `employee1` |
| Affected endpoint | `EMPLOYEE-PC` |
| Failed logons observed | 12 |
| Failure event | Windows Security Event ID `4625` |
| Lockout event | Windows Security Event ID `4740` |
| Source address | `::1` — local IPv6 loopback |
| Severity | High |
| Final classification | Benign test activity |
| MITRE ATT&CK technique | T1110 – Brute Force |

## Detection

Splunk monitored Windows Security Event ID `4625`, which records failed logon attempts.

The detection rule was configured to identify 5 or more failed logon attempts within a 5-minute window.

### SPL Query

```spl
index=* host="EMPLOYEE-PC" EventCode=4625
| stats count by Account_Name Source_Network_Address ComputerName
| where count >= 5
| sort - count
```

### Alert Configuration

- **Alert Name:** Multiple Failed Logins - Possible Brute Force
- **Alert Type:** Scheduled
- **Schedule:** Every 5 minutes
- **Cron Expression:** `*/5 * * * *`
- **Search Window:** Last 5 minutes
- **Trigger Condition:** Number of results greater than 0
- **Severity:** High
- **Action:** Add to Triggered Alerts

## Findings

The Splunk alert triggered after repeated failed authentication attempts were detected for the `employee1` account on `EMPLOYEE-PC`.

During the 5-minute detection window, Splunk identified:

- **Account:** `employee1`
- **Host:** `EMPLOYEE-PC`
- **Failed logon count:** 12
- **Source address:** `::1`
- **Windows Event ID:** `4625`

The address `::1` is the IPv6 loopback address, indicating that the authentication attempts originated from the local workstation.

The repeated authentication failures eventually caused Windows to lock the account.

A second Splunk search was used to identify the account lockout event:

```spl
index=* host="EMPLOYEE-PC" EventCode=4740
```

Windows Security Event ID `4740` confirmed that the `employee1` account had been locked out.

## Event Correlation

The investigation correlated two Windows Security events:

- **Event ID 4625:** An account failed to log on
- **Event ID 4740:** A user account was locked out

The activity followed this sequence:

```text
Repeated failed logon attempts
        ↓
Windows Event ID 4625
        ↓
Splunk Universal Forwarder
        ↓
Splunk Enterprise
        ↓
5+ failures detected within 5 minutes
        ↓
Splunk alert triggered
        ↓
Windows account lockout
        ↓
Windows Event ID 4740
```

## MITRE ATT&CK Mapping

The simulated activity maps to **MITRE ATT&CK technique T1110 – Brute Force** because repeated authentication attempts were made against a user account.

This mapping describes the observed behaviour and does not by itself prove malicious intent. The final classification was based on the known lab context and supporting evidence.

## Analyst Assessment

The repeated authentication failures exceeded the configured threshold and triggered the Splunk alert `Multiple Failed Logins - Possible Brute Force`.

Twelve failed logon attempts were observed against `employee1` during the detection window. The attempts originated from the local workstation, and Windows subsequently locked the account.

Because the authentication failures were intentionally generated for testing, the activity was classified as **benign test activity**.

In a real SOC environment, similar activity would require additional investigation to determine whether it resulted from:

- A user repeatedly entering an incorrect password
- A service using outdated credentials
- A brute-force authentication attempt
- Automated malicious activity
- A compromised account

## Response

The account lockout was confirmed using Windows Security Event ID `4740`.

The `employee1` account was checked through Windows Local Users and Groups and was confirmed to be usable again after the lockout period expired.

No additional remediation was required because the activity was intentionally generated as part of the SOC lab.

## Analyst Recommendations and Detection Improvements

In a production environment, the following actions would strengthen the investigation and response:

- Review the failed logon status and sub-status codes to determine the reason for each failure.
- Examine the logon type to identify whether the attempts were interactive, remote, network-based, or service-related.
- Compare the source address and workstation with the user's normal authentication activity.
- Search for successful logons after the failures to determine whether the password-guessing activity succeeded.
- Review other accounts for failures originating from the same source.
- Check whether an outdated service, scheduled task, or stored credential caused the repeated failures.
- Escalate the incident if the source is unauthorized, multiple accounts are targeted, or a successful login follows the failures.
- Tune the alert threshold using normal authentication patterns to reduce false positives while maintaining useful detection coverage.

### Detection Limitations

The current alert uses a fixed threshold of five failures within five minutes. This provides a useful baseline but may miss slower password-guessing attacks that remain below the threshold.

Future versions of the detection could include:

- Longer search windows
- Source-based aggregation across multiple accounts
- Correlation with successful logons
- User and host behaviour baselines
- Allowlisting for known service accounts or approved testing activity

## Skills Demonstrated

- Splunk Enterprise
- Splunk Search Processing Language (SPL)
- Splunk Universal Forwarder
- Windows Security Event Log analysis
- Windows Event ID 4625 investigation
- Windows Event ID 4740 investigation
- Threshold-based detection
- Scheduled alert creation
- Event correlation
- Alert triage
- Account lockout investigation
- MITRE ATT&CK mapping
- SOC incident analysis
- Security incident documentation

## Conclusion

This investigation demonstrated an end-to-end SOC detection workflow.

Windows authentication activity was collected from `EMPLOYEE-PC` using the Splunk Universal Forwarder and sent to the Splunk Enterprise server. Repeated failed logon attempts were identified using SPL, a threshold-based alert was created, and the resulting account lockout was correlated using Windows Security Event ID `4740`.

The lab demonstrated how a SOC analyst can move from raw endpoint logs to detection, alerting, investigation, correlation, final incident assessment, and recommendations for improving detection coverage.
