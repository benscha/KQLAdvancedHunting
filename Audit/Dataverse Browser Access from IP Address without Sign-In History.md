---
title: "Dataverse Browser Access from IP Address without Sign-In History"

description: |
  Detects browser activity in Microsoft Dataverse from external IP addresses for which the user has no successful
  Microsoft Entra ID sign-in in the last 14 days. Such a mismatch can indicate that a stolen session cookie
  is being replayed from a different system.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "Detection"

risk: |
  An attacker who replays a stolen session can act as the user in Dataverse without signing in again,
  which can bypass multi-factor authentication and expose business data.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity"
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs"
  - "https://learn.microsoft.com/en-us/power-platform/admin/block-cookie-replay-attack"

mitre:
  - id: "T1550.004"
    name: "Use Alternate Authentication Material: Web Session Cookie"
    url: "https://attack.mitre.org/techniques/T1550/004/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DataverseActivity"
    solution: "Microsoft Dataverse"
  - table: "SigninLogs"
    solution: "Microsoft Entra ID"
  - table: "AADNonInteractiveUserSignInLogs"
    solution: "Microsoft Entra ID"

version: "1.0"
created: "2026-12-18"
lastModified: "2026-12-18"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Dataverse Browser Access from IP Address without Sign-In History

## Query Information

### Description

This query monitors browser based user activity in the DataverseActivity table and compares the client IP address with the sign-in history of the same user. It reports activity from external IP addresses for which neither the interactive nor the non-interactive Microsoft Entra ID sign-in logs contain a successful sign-in of that user within the last 14 days.

Dataverse events are evaluated in a one hour window that ends one hour before execution, which gives the sign-in logs time to arrive. Internal networks, loopback addresses, platform accounts and listed technical accounts are excluded. Only users with at least one successful sign-in in the lookback period are evaluated. Each result summarizes the activity per user, IP address and Dataverse instance, including the executed messages, accessed entities, user agents and approximate location.

### Risk

Activity from an address without a matching sign-in can mean that an existing session is used on another system. Attackers who steal a session cookie can reuse it without repeating authentication and act with the permissions of the user. Analysts should determine whether the IP address belongs to the user and which data was accessed.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [DataverseActivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity)
- [AADNonInteractiveUserSignInLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs)
- [Safeguarding Dataverse sessions with IP cookie binding](https://learn.microsoft.com/en-us/power-platform/admin/block-cookie-replay-attack)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1550.004 | Use Alternate Authentication Material: Web Session Cookie | https://attack.mitre.org/techniques/T1550/004/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DataverseActivity` | Microsoft Dataverse |
| `SigninLogs` | Microsoft Entra ID |
| `AADNonInteractiveUserSignInLogs` | Microsoft Entra ID |

### False Positives and Tuning

Extend InternalRanges with all own networks, including VPN pools and proxy egress addresses. ipv4_is_in_any_range only evaluates IPv4, so internal IPv6 addresses are not excluded. Add technical accounts to ExcludedAccounts in lowercase, because the comparison is case sensitive.

Expected benign matches include users who change networks during an active session, for example between Wi-Fi and mobile data, as well as VPN or privacy relay services with changing egress addresses and rotating IPv6 addresses.

The query does not detect an attacker whose IP address already appears in a successful sign-in of the user. This includes adversary in the middle phishing where the sign-in and the later activity use the same address, and token refreshes from the attacker address. Clients without a browser user agent, users without sign-in history and Dataverse events that arrive more than one hour late are also not covered.

### Investigation Guidance

Check the ownership and reputation of the IP address and compare the location and user agents with the usual sign-ins of the user. Review Messages and Entities for exports, bulk reads or changes to permissions. Look for risky sign-ins, phishing clicks or infostealer alerts before the first event. If the activity cannot be explained, revoke the sessions of the user and reset the credentials. IP address based cookie binding in Dataverse can be evaluated as a preventive control.

### Detection Rule Settings

| Setting | Value |
| --- | --- |
| Severity | Medium |
| Run frequency | 1 hour |
| Query period | 14 days |
| Alert suppression | None |

---

## KQL Query

```kql
let dv_start = ago(2h);
let dv_end = ago(1h);
let signin_lookback = 14d;
// Own networks that should never trigger an alert (please review / extend, e.g. VPN pools)
let InternalRanges = dynamic(["147.86.0.0/16"]);
// Technical accounts with fhnw.ch suffix
let ExcludedAccounts = dynamic(["o365srvadmin.powerplatform@o365.fhnw.ch"]);
let DvHuman = DataverseActivity
    | where TimeGenerated between (dv_start .. dv_end)
    | extend UserId = tolower(UserId)
    | where UserId has "@" and UserId !endswith "@onmicrosoft.com" and UserId !in (ExcludedAccounts)
    | where UserAgent startswith "Mozilla/"                // browser sessions only, no platform services (CloudSSS etc.)
    | extend Ip = iff(ClientIp matches regex @"^\d{1,3}(\.\d{1,3}){3}:\d+$", tostring(split(ClientIp, ":")[0]), ClientIp)
    | where isnotempty(Ip) and Ip !in ("127.0.0.1", "::1")
    | extend IsInternal = ipv4_is_in_any_range(Ip, InternalRanges)
    | where IsInternal != true
    | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Events = count(),
                Messages = make_set(Message, 50), Entities = make_set(EntityName, 20),
                UserAgents = make_set(UserAgent, 5)
        by UserId, Ip, InstanceUrl;
let KnownIps = union isfuzzy=true
        (SigninLogs
         | where TimeGenerated > ago(signin_lookback)
         | project UserPrincipalName, IPAddress, ResultType = tostring(ResultType)),
        (AADNonInteractiveUserSignInLogs
         | where TimeGenerated > ago(signin_lookback)
         | project UserPrincipalName, IPAddress, ResultType = tostring(ResultType))
    | where ResultType == "0"
    | summarize by UserId = tolower(UserPrincipalName), Ip = IPAddress;
let UserHasSignins = KnownIps | distinct UserId;          // only evaluate users with sign-in history
DvHuman
| join kind=inner UserHasSignins on UserId
| join kind=leftanti KnownIps on UserId, Ip
| extend Geo = geo_info_from_ip_address(Ip)
| extend Country = tostring(Geo.country), City = tostring(Geo.city)
| project FirstSeen, LastSeen, UserId, Ip, Country, City, Events, Messages, Entities, UserAgents, InstanceUrl,
          AccountName = tostring(split(UserId, "@")[0]),
          UPNSuffix = tostring(split(UserId, "@")[1])
```
