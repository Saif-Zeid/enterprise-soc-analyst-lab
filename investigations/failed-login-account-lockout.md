# Investigation: Multiple Failed Logins and Account Lockout

## Scenario

Multiple failed authentication attempts were generated against the local `employee1` account on `EMPLOYEE-PC` to simulate suspicious login activity.

## Detection

Splunk monitored Windows Security Event ID `4625`, which records failed logon attempts.

The detection rule was configured to trigger when 5 or more failed logon attempts were detected within a 5-minute window.

### SPL Query

```spl
index=* host="EMPLOYEE-PC" EventCode=4625
| stats count by Account_Name Source_Network_Address ComputerName
| where count >= 5
| sort - count

## Findings

The alert triggered after repeated failed logon attempts were detected for the `employee1` account on `EMPLOYEE-PC`.

During the 5-minute detection window, Splunk identified 12 failed authentication attempts.

The source address was `::1`, which is the IPv6 loopback address and indicates that the attempts originated from the local workstation.

Windows later generated Event ID `4740`, confirming that the `employee1` account was locked out after the repeated authentication failures.

## Analyst Assessment

The repeated authentication failures exceeded the configured threshold and triggered the Splunk alert `Multiple Failed Logins - Possible Brute Force`.

The activity originated from the local workstation. In this lab, the failed logons were intentionally generated for testing, so the activity was classified as benign test activity.

## Response

The account lockout was verified using Windows Security Event ID `4740`.

The `employee1` account was then checked in Local Users and Groups and confirmed to be usable again after the lockout period expired.
