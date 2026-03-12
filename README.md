# SOC Incident Response Report  
## Brute Force Detection Investigation

<img width="1024" height="1536" alt="image" src="https://github.com/user-attachments/assets/fd9f4d67-f875-467e-b5e4-db96535268fd" />


**Framework:** NIST SP 800-61  
**Environment:** Microsoft Sentinel / Microsoft Defender for Endpoint  

---

# Overview

This project documents a Security Operations Center (SOC) investigation into a brute force login attack detected within a Microsoft Sentinel environment.

The investigation was conducted using telemetry collected from Microsoft Defender for Endpoint and analyzed through Microsoft Sentinel and Azure Log Analytics.

The goal of the investigation was to:

- Detect repeated authentication failures
- Identify potential brute-force login attempts
- Verify whether any successful compromises occurred
- Implement containment measures to reduce the attack surface

---

# Incident Response Framework

This investigation follows the **NIST SP 800-61 Incident Response Lifecycle**:

1. Preparation  
2. Detection and Analysis  
3. Containment, Eradication, and Recovery  
4. Post-Incident Activities  
5. Closure  

---

# 1. Preparation

Prior to the incident, monitoring and response capabilities were already established within the environment.

## Roles and Responsibilities

**SOC Analyst**

- Monitor security alerts  
- Investigate incidents  
- Document findings  

**Security Operations Team**

- Provide escalation and investigation support  

**Incident Response Lead**

- Coordinate containment and remediation actions  

---

## Security Tools

- Microsoft Sentinel – centralized SIEM monitoring and analytics  
- Microsoft Defender for Endpoint – endpoint telemetry collection  
- Azure Log Analytics Workspace – centralized log storage and KQL querying  

---

## Logging Pipeline

Authentication attempts on virtual machines generate local log entries.

These logs are:

1. Collected by Microsoft Defender for Endpoint  
2. Stored within the **DeviceLogonEvents** table  
3. Forwarded to **Azure Log Analytics**  
4. Analyzed by **Microsoft Sentinel analytics rules**

This pipeline enables detection of suspicious authentication activity such as brute-force login attempts.

---

# 2. Detection and Analysis

## Alert Rule Creation

A scheduled analytics rule was created in Microsoft Sentinel to detect brute-force login attempts.

### Detection Logic

The rule detects when a remote IP address repeatedly fails authentication against the same virtual machine within a five-hour period.

---

## Detection Query

    DeviceLogonEvents
    | where ActionType == "LogonFailed" and TimeGenerated > ago(5h)
    | summarize EventCount = count() by RemoteIP, DeviceName
    | where EventCount >= 50

---

## Query Explanation

The query performs the following actions:

- Searches the **DeviceLogonEvents** table
- Filters events where the action type equals **LogonFailed**
- Limits results to the **last five hours**
- Groups events by:
  - Remote IP address
  - Target device name
- Counts the number of failed login attempts
- Returns results where **50 or more failures occurred**

---

# Alert Results

| Remote IP | Device Name | Failed Attempts |
|----------|-------------|----------------|
| 47.97.127.96 | otlab.z5bvzlx0idectyct0okhu05h | 134 |
| 10.0.0.8 | vmlinux.z5bvzlx0idectyct0okhu05h | 165 |
| 20.113.160.179 | ridge-vm-test | 260 |
| 88.214.25.124 | cruxe | 61 |
| 210.211.124.110 | analystyd | 69 |
| 46.202.141.248 | terr-mde-test | 86 |

---

## Observations

Several external IP addresses attempted repeated authentication attempts against multiple virtual machines.

The highest volume of failed attempts observed was:

- **260 failed login attempts**
- **Source IP:** 20.113.160.179
- **Target host:** ridge-vm-test

Additionally, an internal IP address **10.0.0.8** generated repeated failed login attempts. Because this is a private address, it likely originated from an internal system or automated process within the lab environment.

These activities align with the MITRE ATT&CK technique:

| Technique | ID |
|----------|----|
| Brute Force | T1110 |

---

# Verification of Successful Logins

To determine whether the brute-force attempts resulted in a successful compromise, a follow-up query was executed.

---

## Success Verification Query

    let attackers = dynamic([
    "47.97.127.96",
    "20.113.160.179",
    "88.214.25.124",
    "210.211.124.110",
    "46.202.141.248"
    ]);

    DeviceLogonEvents
    | where ActionType == "LogonSuccess"
    | where RemoteIP in (attackers)
    | project TimeGenerated, DeviceName, AccountName, RemoteIP
    | order by TimeGenerated desc

---

## Results

The query returned **no successful authentication events** from the identified attacking IP addresses.

This confirms that the brute-force attempts **did not result in a successful compromise**.

---

# 3. Containment, Eradication, and Recovery

## Containment

To prevent further brute-force login attempts, the **Network Security Group (NSG)** associated with the affected Azure virtual machine was modified.

The NSG was configured to restrict inbound RDP traffic (port 3389) so that **only the analyst’s local workstation IP address** could access the VM.

All other inbound traffic from the public internet was denied.

---

## NSG Security Control Implemented

| Rule | Action |
|-----|-------|
Allow RDP from Analyst Local IP | Permitted |
All other inbound RDP attempts | Denied |
Public internet access to VM | Blocked |

This configuration effectively removed the publicly exposed attack surface.

---

## Corporate Security Recommendation

Based on the findings from this investigation, the following improvement was recommended:

- Restrict inbound RDP access to trusted IP ranges only  
- Prevent public internet exposure of remote administrative services  
- Enforce these restrictions using **Azure Policy**

---

## Eradication

The brute-force attack did **not result in a successful compromise**.

Therefore:

- No malware removal was required  
- No persistence mechanisms were detected  
- No credentials were confirmed exposed  

No eradication actions were necessary.

---

## Recovery

Systems remained operational and unaffected.

After implementing the updated Network Security Group configuration, the system returned to normal monitoring status.

---

# 4. Post-Incident Activities

After containment actions were completed, a post-incident review was conducted.

---

## Documentation of Findings

The following investigation details were recorded:

- Detection rule used
- KQL queries executed during investigation
- IP addresses responsible for failed authentication attempts
- Targeted virtual machines
- Verification that no successful logins occurred
- Network Security Group changes implemented

---

## Lessons Learned

The investigation highlighted the risks associated with **publicly exposed Remote Desktop Protocol (RDP) services**.

Although the attack was unsuccessful, it demonstrated the importance of limiting administrative access to trusted sources.

Recommended improvements include:

- Restricting inbound access using Network Security Groups
- Preventing VMs from deploying with open RDP access
- Enforcing security baselines through Azure Policy

---

# 5. Closure

After completing the investigation and containment actions, the environment was reviewed to confirm that no further malicious activity was present.

---

## Final Verification Steps

- Confirmed that no successful login events occurred from attacker IP addresses
- Verified that the Network Security Group now restricts RDP access
- Ensured all investigation notes were documented

---

## Incident Classification

**True Positive – No Compromise**

A brute-force attack was successfully detected and validated through log analysis, but it did **not result in a system compromise**.

---

# Tools Used

- Microsoft Sentinel  
- Microsoft Defender for Endpoint  
- Azure Log Analytics  
- Kusto Query Language (KQL)

---

# Key Takeaways

- Internet-exposed RDP services attract automated brute-force attacks
- Microsoft Sentinel detection rules can identify repeated authentication failures
- Restricting RDP access significantly reduces attack surface
- Security policies should prevent public exposure of administrative services
