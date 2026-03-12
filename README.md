# sentinel-threat-hunt-brute-force
SOC threat hunting investigation detecting brute force login attempts using Microsoft Sentinel and Azure Sign-in logs.

# SOC Threat Hunt Investigation: Brute Force Login Detection

## Overview

This project documents a **threat hunting investigation** performed using **Microsoft Sentinel and Azure Sign-in Logs** to detect potential brute force login activity against a user account.

Brute force attacks occur when an attacker repeatedly attempts to authenticate using different password combinations in order to gain unauthorized access.

This investigation identifies suspicious login patterns that may indicate credential attack activity.

---

# Scenario

The security team observed an unusual spike in failed login attempts within Azure authentication logs.

Management requested an investigation to determine whether any accounts were being targeted by a **brute force login attack**.

The goal of this investigation was to:

- Identify repeated failed login attempts
- Determine whether login attempts originated from multiple locations
- Identify potential account compromise
- Notify management if malicious activity was detected

---

# Target Environment

```
Log Source: Azure SignInLogs
Platform: Microsoft Sentinel
Investigation Type: Threat Hunting
```

---

# Threat Hunting Hypothesis

An attacker may be attempting to gain access to a user account through repeated login attempts from multiple IP addresses.

Indicators may include:

- High number of failed login attempts
- Login attempts from multiple geographic locations
- Rapid authentication attempts within a short time period

---

# Step 1 — Detect Failed Login Attempts

The **SigninLogs** table was queried to identify repeated authentication failures.

```kql
SigninLogs
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 5m)
| where FailedAttempts > 5
| order by FailedAttempts desc
```

This query identifies accounts experiencing multiple failed login attempts within a short time window.

---

# Step 2 — Identify Potential Brute Force Behavior

To identify accounts experiencing excessive authentication failures, the following query was used:

```kql
SigninLogs
| where ResultType != 0
| summarize FailedLoginAttempts = count() by UserPrincipalName, IPAddress
| where FailedLoginAttempts >= 10
| order by FailedLoginAttempts desc
```

This query highlights accounts receiving repeated failed authentication attempts from the same IP address.

---

# Step 3 — Identify Geographic Login Patterns

The following query was used to determine whether login attempts originated from multiple geographic locations.

```kql
SigninLogs
| summarize LoginAttempts = count() by UserPrincipalName, Location
| order by LoginAttempts desc
```

Multiple login attempts originating from different countries or regions may indicate a credential attack.

---

# Step 4 — Investigate Login Activity

To investigate a specific user account, the following query was used:

```kql
let UserInQuestion = "user@domain.com";
SigninLogs
| where UserPrincipalName == UserInQuestion
| project TimeGenerated, IPAddress, Location, ResultType, AppDisplayName
| order by TimeGenerated desc
```

This query provides detailed insight into login activity for the targeted account.

---

# Timeline of Events

| Time | Event |
|-----|------|
| Initial authentication failures detected |
| Multiple login attempts observed |
| Login attempts originated from multiple IP addresses |
| Investigation initiated |

---

# Indicators of Compromise

Potential indicators observed during brute force attacks include:

- High volume of failed login attempts
- Authentication attempts from unfamiliar IP addresses
- Login attempts from multiple geographic locations

---

# MITRE ATT&CK Mapping

| Technique | ID |
|----------|----|
| Brute Force | T1110 |
| Valid Accounts | T1078 |

---

# Summary

The investigation analyzed Azure authentication logs to determine whether brute force login attempts were occurring within the environment.

By analyzing repeated authentication failures, IP addresses, and login locations, the security team was able to identify potential suspicious login activity.

Monitoring authentication telemetry through Microsoft Sentinel allows analysts to quickly detect credential attack patterns and respond before accounts are compromised.

---

# Response

If a brute force attack is confirmed, recommended response actions include:

- Temporarily locking the targeted account
- Enabling conditional access policies
- Enforcing multi-factor authentication (MFA)
- Investigating associated IP addresses
- Notifying management and the affected user

---

# Tools Used

- Microsoft Sentinel
- Azure Sign-in Logs
- Kusto Query Language (KQL)

---

# Key Takeaways

- Brute force attacks can be detected through authentication log analysis
- Microsoft Sentinel provides powerful query capabilities for threat hunting
- Correlating login failures with IP and location data helps identify credential attacks
