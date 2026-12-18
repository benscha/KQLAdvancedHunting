---
title: "Dataverse Data Export or Bulk Retrieval by Risky User"

description: |
  Detects users who export data from Microsoft Dataverse or retrieve a large number of records within 24 hours
  after a medium or high identity risk event or security alert. The correlation highlights possible data theft
  through a compromised account.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "Detection"

risk: |
  A compromised account can be used to collect and export large amounts of business or personal data
  from Dataverse before the account is contained.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity"
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aaduserriskevents"
  - "https://learn.microsoft.com/en-us/entra/id-protection/concept-risk-detection-types"

mitre:
  - id: "T1213"
    name: "Data from Information Repositories"
    url: "https://attack.mitre.org/techniques/T1213/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DataverseActivity"
    solution: "Microsoft Dataverse"
  - table: "AADUserRiskEvents"
    solution: "Microsoft Entra ID Protection"
  - table: "SecurityAlert"
    solution: "Microsoft Sentinel"

version: "1.0"
created: "2026-12-18"
lastModified: "2026-12-18"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Dataverse Data Export or Bulk Retrieval by Risky User

## Query Information

### Description

This query correlates data access in Microsoft Dataverse with recent risk signals for the same user. Risk signals are medium or high risk events from Microsoft Entra ID Protection that are not marked as dismissed, remediated or confirmed safe, and security alerts with medium or high severity that contain the user as an account entity.

For these users, the query evaluates the last hour of Dataverse activity. A result is returned when at least one export message was executed, such as ExportToExcel or ExecutePowerBISql, or when the estimated number of records read through RetrieveMultiple reaches the threshold of 1000. The first risk signal must precede the last Dataverse event by no more than one day.

Each result shows the activity per user and Dataverse instance together with the risk details. The SameIpAsRisk column is true when the Dataverse activity used an IP address that also appears in an Entra ID Protection risk event, which makes the finding more significant.

### Risk

Data exports shortly after a risk signal can indicate that an attacker is collecting data through a compromised account. Analysts should determine whether the account is compromised, which entities were accessed and whether sensitive or personal data left the environment.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [DataverseActivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity)
- [AADUserRiskEvents table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aaduserriskevents)
- [Risk detection types and levels in Microsoft Entra ID Protection](https://learn.microsoft.com/en-us/entra/id-protection/concept-risk-detection-types)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1213 | Data from Information Repositories | https://attack.mitre.org/techniques/T1213/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DataverseActivity` | Microsoft Dataverse |
| `AADUserRiskEvents` | Microsoft Entra ID Protection |
| `SecurityAlert` | Microsoft Sentinel |

### False Positives and Tuning

Adjust bulk_retrieve_threshold to the normal usage of the environment, since model driven apps and reports can read many records during regular work. Expected benign matches include users who export reports after a false positive risk event or an unrelated security alert. Noisy alerts can be excluded in the SecurityAlert part of the query.

Record counts are estimates. They are derived from the number of commas in QueryResults, so the result depends on the structure of that field. Events without usable content count as one record, which means that ExportedRecords may only reflect the number of export events.

The correlation uses the earliest risk signal of a user in the lookback period. If that signal is more than one day older than the last Dataverse event, the match is dropped even when a newer signal exists. Offline risk detections can take up to 48 hours to appear, so exports that happened before the risk became visible are not reported. Alerts without a UPN suffix in the account entity, accounts ending in @onmicrosoft.com and late arriving Dataverse events are not covered. The query excludes alerts with the term Dataverse in the name to avoid loops with related rules.

### Investigation Guidance

Start with results where SameIpAsRisk is true. Review RiskDetails and the related alerts, then compare IP addresses and user agents with the usual sign-ins of the user. Use Entities and Messages to determine which data was accessed and confirm the business reason with the user through a trusted channel. If a compromise is likely, revoke the sessions, reset the credentials and assess whether the exposed data triggers notification duties.

### Detection Rule Settings

| Setting | Value |
| --- | --- |
| Severity | High |
| Run frequency | 1 hour |
| Query period | 25 hours |
| Alert suppression | None |

---

## KQL Query

```kql
let query_frequency = 1h;
let risk_lookback = 1d;
let bulk_retrieve_threshold = 1000.0;       // records per hour via RetrieveMultiple, tune as needed
let ExportMessages = dynamic(["ExportToExcel", "ExportPdfDocument", "ExportWordDocument", "ExecutePowerBISql"]);
let RiskyUsers = union isfuzzy=true
        (AADUserRiskEvents
         | where TimeGenerated > ago(risk_lookback + query_frequency)
         | where RiskLevel in~ ("medium", "high")
         | where RiskState !in~ ("dismissed", "remediated", "confirmedSafe")
         | project RiskTime = TimeGenerated, UserId = tolower(UserPrincipalName),
                   RiskSource = "EntraIDProtection", RiskDetail = strcat(RiskEventType, " (", RiskLevel, ")"),
                   RiskIp = tostring(IpAddress)),
        (SecurityAlert
         | where TimeGenerated > ago(risk_lookback + query_frequency)
         | where AlertSeverity in ("Medium", "High")
         | where AlertName !has "Dataverse"                // avoid loops with these rules
         | mv-expand E = todynamic(Entities)
         | where tostring(E.Type) == "account" and isnotempty(tostring(E.UPNSuffix))
         | project RiskTime = TimeGenerated, UserId = tolower(strcat(tostring(E.Name), "@", tostring(E.UPNSuffix))),
                   RiskSource = ProviderName, RiskDetail = AlertName, RiskIp = "")
    | summarize FirstRiskTime = min(RiskTime), RiskDetails = make_set(RiskDetail, 20),
                RiskSources = make_set(RiskSource, 10), RiskIps = make_set_if(RiskIp, isnotempty(RiskIp), 20)
        by UserId;
DataverseActivity
| where TimeGenerated > ago(query_frequency)
| where Message in (ExportMessages) or Message == "RetrieveMultiple"
| extend UserId = tolower(UserId)
| where UserId has "@" and UserId !endswith "@onmicrosoft.com"
| extend QR = tostring(QueryResults)
| extend RecordCount = case(QR has ",", todouble(countof(QR, ",") + 1),
                            isnotempty(todouble(QR)), todouble(QR),
                            1.0)
| extend Ip = iff(ClientIp matches regex @"^\d{1,3}(\.\d{1,3}){3}:\d+$", tostring(split(ClientIp, ":")[0]), ClientIp)
| summarize FirstEvent = min(TimeGenerated), LastEvent = max(TimeGenerated),
            ExportEvents = countif(Message in (ExportMessages)),
            ExportedRecords = sumif(RecordCount, Message in (ExportMessages)),
            RetrievedRecords = sumif(RecordCount, Message == "RetrieveMultiple"),
            Messages = make_set(Message, 10), Entities = make_set(EntityName, 50),
            Ips = make_set(Ip, 20), UserAgents = make_set(UserAgent, 10)
    by UserId, InstanceUrl
| where ExportEvents > 0 or RetrievedRecords >= bulk_retrieve_threshold
| join kind=inner RiskyUsers on UserId
| where FirstRiskTime <= LastEvent and LastEvent - FirstRiskTime <= risk_lookback
| extend SameIpAsRisk = array_length(set_intersect(Ips, RiskIps)) > 0
| project FirstEvent, LastEvent, UserId, ExportEvents, ExportedRecords, RetrievedRecords,
          Messages, Entities, Ips, UserAgents, FirstRiskTime, RiskDetails, RiskSources, RiskIps,
          SameIpAsRisk, InstanceUrl,
          AccountName = tostring(split(UserId, "@")[0]),
          UPNSuffix = tostring(split(UserId, "@")[1])
```
