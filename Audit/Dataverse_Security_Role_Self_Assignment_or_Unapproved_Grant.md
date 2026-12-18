---
title: "Dataverse Security Role Self Assignment or Unapproved Grant"

description: |
  Detects security role assignments in Microsoft Dataverse where a user assigns a role to their own account,
  or where a sensitive role is granted by someone who is not an approved administrator. Matches are enriched
  with the target user name and the latest Dataverse sign-in of the actor to support triage.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "Detection"

risk: |
  Unauthorized role assignments can give an attacker or malicious insider elevated and persistent access
  to business data and configuration in Dataverse and Power Platform environments.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity"
  - "https://learn.microsoft.com/en-us/power-platform/admin/assign-security-roles"
  - "https://learn.microsoft.com/en-us/power-platform/admin/database-security"

mitre:
  - id: "T1098.003"
    name: "Account Manipulation: Additional Cloud Roles"
    url: "https://attack.mitre.org/techniques/T1098/003/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DataverseActivity"
    solution: "Microsoft Dataverse"
  - table: "SigninLogs"
    solution: "Microsoft Entra ID"

version: "1.0"
created: "2026-12-18"
lastModified: "2026-12-18"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Dataverse Security Role Self Assignment or Unapproved Grant

## Query Information

### Description

This query monitors the DataverseActivity table for security role assignments to users. It evaluates Associate events on the systemuser entity, extracts the assigned role ID and reports two situations: a user assigning a security role to their own account, and a sensitive role being granted by someone who is not on the list of approved administrators. The Reason column shows which condition matched.

The target account is resolved to a user name through Dataverse activity of the last 14 days. The actor is enriched with the latest successful interactive Dataverse sign-in of the past day, including authentication requirement, risk level, IP address and country. Self assignments and actors whose latest sign-in only required single-factor authentication are rated High, all other matches Medium.

### Risk

Attackers or malicious insiders can assign security roles to escalate privileges or to keep persistent access to business data. A sensitive role such as System Administrator gives broad control over the affected environment. Analysts should determine whether the assignment was authorized and whether the actor account may be compromised.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [DataverseActivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity)
- [Assign security roles in Power Platform](https://learn.microsoft.com/en-us/power-platform/admin/assign-security-roles)
- [Predefined security roles and Dataverse environments](https://learn.microsoft.com/en-us/power-platform/admin/database-security)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1098.003 | Account Manipulation: Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DataverseActivity` | Microsoft Dataverse |
| `SigninLogs` | Microsoft Entra ID |

### False Positives and Tuning

Fill SensitiveRoleIds with the role IDs of all privileged roles. These IDs differ per business unit, so every copy has to be listed. Maintain ApprovedAdmins with the user names of legitimate administrators. Without valid role IDs, only self assignments are detected.

Expected benign matches include administrators who assign roles to themselves during environment setup. Microsoft documents that Power Platform and Dynamics 365 administrators have to elevate themselves to the System Administrator role, which may also appear as a self assignment. The approved administrator list does not suppress self assignments.

Target accounts without recent Dataverse activity remain unresolved. Accounts ending in @onmicrosoft.com are excluded as actors, so cloud-only administrators using that suffix are not covered. Events that arrive late can fall outside the one hour window.

### Investigation Guidance

Verify with the actor or through change records whether the assignment was requested. Resolve RoleId to the role name in the environment shown in InstanceUrl and check whether the target account still holds the role. Compare the IP address and user agent of the event with the sign-in details. The sign-in context is an indicator only, since it does not necessarily belong to the session in which the role was assigned. Review further Dataverse activity of both accounts after the assignment, especially additional role changes and bulk data access.

### Detection Rule Settings

| Setting | Value |
| --- | --- |
| Severity | Medium, raised to High per result through the AlertSeverity column |
| Run frequency | 1 hour |
| Query period | 14 days |
| Alert suppression | None |

---

## KQL Query

```kql
let query_frequency = 1h;
let resolve_lookback = 14d;
let dataverse_app_id = "00000007-0000-0000-c000-000000000000";
// roleid of sensitive roles (System Administrator, System Customizer, custom admin roles).
// roleid differs per business unit: enter all BU copies.
let SensitiveRoleIds = dynamic(["<roleid-system-administrator>", "<roleid-system-customizer>"]);
// Approved Dataverse / Power Platform admins (UPN, lowercase)
let ApprovedAdmins = dynamic(["<admin1@fhnw.ch>", "<admin2@fhnw.ch>"]);
// SystemUserId -> UPN from the table itself (for the target user)
let UserMap = DataverseActivity
    | where TimeGenerated > ago(resolve_lookback)
    | where isnotempty(SystemUserId) and UserId has "@"
    | summarize arg_max(TimeGenerated, UserId) by SystemUserId = tostring(SystemUserId)
    | project TargetSystemUserId = SystemUserId, TargetUserId = tolower(UserId);
let ActorSignin = SigninLogs
    | where TimeGenerated > ago(1d)
    | where ResourceIdentity == dataverse_app_id or AppId == dataverse_app_id
    | where ResultType == "0"
    | summarize arg_max(TimeGenerated, AuthenticationRequirement, IPAddress, RiskLevelDuringSignIn, Location)
        by ActorUserId = tolower(UserPrincipalName)
    | project ActorUserId, ActorLastSignin = TimeGenerated, ActorAuthRequirement = AuthenticationRequirement,
              ActorSigninIp = IPAddress, ActorSigninRisk = RiskLevelDuringSignIn, ActorSigninCountry = Location;
DataverseActivity
| where TimeGenerated > ago(query_frequency)
| where Message == "Associate" and EntityName == "systemuser"
| extend ActorUserId = tolower(UserId)
| where ActorUserId !endswith "@onmicrosoft.com"          // Platform service accounts
| mv-expand F = Fields
| where tostring(F.Name) == "role"
| extend RoleId = tostring(F.Value),
         TargetSystemUserId = tostring(EntityId),
         ActorSystemUserId = tostring(SystemUserId),
         Ip = iff(ClientIp matches regex @"^\d{1,3}(\.\d{1,3}){3}:\d+$", tostring(split(ClientIp, ":")[0]), ClientIp)
| extend SelfAssignment = TargetSystemUserId =~ ActorSystemUserId,
         SensitiveRole = RoleId in~ (SensitiveRoleIds),
         ApprovedActor = ActorUserId in~ (ApprovedAdmins)
| where SelfAssignment or (SensitiveRole and not(ApprovedActor))
| join kind=leftouter UserMap on TargetSystemUserId
| join kind=leftouter ActorSignin on ActorUserId
| extend AlertSeverity = iff(SelfAssignment or ActorAuthRequirement == "singleFactorAuthentication", "High", "Medium"),
         Reason = case(SelfAssignment, "Self-assignment of a security role",
                       "Sensitive role assigned by an unapproved user")
| project TimeGenerated, AlertSeverity, Reason, ActorUserId, Ip, UserAgent,
          TargetUserId, TargetSystemUserId, RoleId, SensitiveRole,
          ActorAuthRequirement, ActorSigninRisk, ActorSigninIp, ActorSigninCountry,
          InstanceUrl, OriginalObjectId,
          AccountName = tostring(split(ActorUserId, "@")[0]),
          UPNSuffix = tostring(split(ActorUserId, "@")[1])
```
