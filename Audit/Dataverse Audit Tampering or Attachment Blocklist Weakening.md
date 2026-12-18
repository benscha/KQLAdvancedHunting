---
title: "Dataverse Audit Tampering or Attachment Blocklist Weakening"

description: |
  Detects changes that weaken security controls in Microsoft Dataverse: deletion of audit data, deactivation of audit
  settings and removal of critical file extensions from the attachment blocklist. Such changes can hide malicious
  activity or prepare the upload of dangerous files.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "Detection"

risk: |
  Missing audit data prevents the detection and investigation of attacks in Dataverse. A weakened attachment
  blocklist allows executable and script files to be stored and distributed through the platform.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity"
  - "https://learn.microsoft.com/en-us/power-apps/developer/data-platform/auditing/overview"
  - "https://learn.microsoft.com/en-us/power-platform/admin/settings-privacy-security"

mitre:
  - id: "T1685.002"
    name: "Disable or Modify Tools: Disable or Modify Cloud Log"
    url: "https://attack.mitre.org/techniques/T1685/002/"
  - id: "T1070"
    name: "Indicator Removal"
    url: "https://attack.mitre.org/techniques/T1070/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DataverseActivity"
    solution: "Microsoft Dataverse"

version: "1.0"
created: "2026-12-18"
lastModified: "2026-12-18"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Dataverse Audit Tampering or Attachment Blocklist Weakening

## Query Information

### Description

This query monitors the DataverseActivity table for three types of changes that weaken security controls. The first part reports the deletion of audit data or record change history and the global deactivation of auditing. The second part reports updates in which one of the audit settings isauditenabled, isuseraccessauditenabled or isreadauditenabled is set to false.

The third part evaluates updates of the attachment blocklist in the organization settings. The new list is compared with a set of critical file extensions, such as exe, js, vbs and lnk. A result is returned when at least one of them is missing.

The Technique column describes the detected change. ChangedSetting shows the affected setting or message. NewValue shows the new audit value or, for the blocklist, the critical extensions that are missing.

### Risk

Attackers with administrative permissions can disable auditing or delete audit data to hide their activity. Removing extensions from the blocklist can prepare the distribution of malicious files. Analysts should determine whether the change was approved and which activity took place shortly before and after it.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [DataverseActivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity)
- [Dataverse auditing overview](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/auditing/overview)
- [Manage privacy and security settings in Power Platform](https://learn.microsoft.com/en-us/power-platform/admin/settings-privacy-security)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1685.002 | Disable or Modify Tools: Disable or Modify Cloud Log | https://attack.mitre.org/techniques/T1685/002/ |
| T1070 | Indicator Removal | https://attack.mitre.org/techniques/T1070/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DataverseActivity` | Microsoft Dataverse |

### False Positives and Tuning

Expected benign matches include planned configuration changes, the deletion of audit data to free storage or to fulfil privacy requests, and solution deployments. Results are not filtered by account. IsServiceAccount marks accounts ending in @onmicrosoft.com and can be used for tuning, but such accounts should not be excluded without review.

Adjust critical_extensions to the approved blocklist. The query only sees the new value, so a critical extension that was already missing is reported again with every update of the list.

Deletion of audit records through the BulkDelete message is not covered. Changes of table or column audit settings may be logged with other messages than Update and should be tested. Changes to blocked or allowed MIME types, a shortened audit retention period and events that arrive more than one hour late are also not covered. Since disabled auditing can stop further events, an additional check for missing DataverseActivity data is recommended.

### Investigation Guidance

Verify the change with the responsible administrator or through change records. Review the sign-ins of the account, the IP address and recent role assignments. If the change was not approved, restore the setting, preserve the events that are already stored in Microsoft Sentinel and examine all Dataverse activity of the account before the change. For a weakened blocklist, also review files that were uploaded after the change.

### Detection Rule Settings

| Setting | Value |
| --- | --- |
| Severity | High |
| Run frequency | 1 hour |
| Query period | 1 hour |
| Alert suppression | None |

---

## KQL Query

```kql
let query_frequency = 1h;
let audit_flags = dynamic(["isauditenabled", "isuseraccessauditenabled", "isreadauditenabled"]);
// Subset of the Dataverse default blocklist that must never be removed
let critical_extensions = dynamic(["exe", "dll", "bat", "cmd", "com", "js", "jse", "vbs", "vbe", "hta",
                                    "msi", "scr", "lnk", "jar", "wsf", "wsh", "reg", "cpl", "pif", "chm"]);
let base = DataverseActivity
    | where TimeGenerated > ago(query_frequency);
union
    (base
     | where Message in~ ("DeleteAuditData", "DeleteRecordChangeHistory", "Disable Organization Audit")
     | extend Technique = iff(Message =~ "Disable Organization Audit", "Audit disabled globally", "Audit data deleted"),
              ChangedSetting = Message, NewValue = ""),
    (base
     | where Message in~ ("Update", "UpdateAuditSettings")
     | where Fields has_any (audit_flags)
     | mv-expand F = Fields
     | where tostring(F.Name) in~ (audit_flags) and tobool(F.Value) == false
     | extend Technique = strcat("Audit setting disabled (", EntityName, ")"),
              ChangedSetting = tostring(F.Name), NewValue = tostring(F.Value)),
    (base
     | where Message == "Update" and EntityName =~ "organization"
     | where Fields has "blockedattachments"
     | mv-expand F = Fields
     | where tostring(F.Name) == "blockedattachments"
     | extend Removed = set_difference(critical_extensions, split(tolower(tostring(F.Value)), ";"))
     | where array_length(Removed) > 0
     | extend Technique = "Blocked file extensions removed",
              ChangedSetting = "blockedattachments", NewValue = strcat_array(Removed, ";"))
| extend Ip = iff(ClientIp matches regex @"^\d{1,3}(\.\d{1,3}){3}:\d+$", tostring(split(ClientIp, ":")[0]), ClientIp),
         IsServiceAccount = UserId endswith "@onmicrosoft.com"
| project TimeGenerated, Technique, UserId, IsServiceAccount, Ip, UserAgent,
          Message, EntityName, ChangedSetting, NewValue, InstanceUrl, OriginalObjectId,
          AccountName = tostring(split(UserId, "@")[0]),
          UPNSuffix = tostring(split(UserId, "@")[1])
```
