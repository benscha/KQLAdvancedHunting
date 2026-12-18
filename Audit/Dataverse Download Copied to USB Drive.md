---
title: "Dataverse Download Copied to USB Drive"

description: |
  Detects files that were downloaded from a Microsoft Dataverse environment and written to a USB drive on the same
  device within eight hours. The correlation by file hash highlights possible data exfiltration over removable media.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "Detection"

risk: |
  Business or personal data from Dataverse can leave the controlled environment on a USB drive,
  where access can no longer be monitored or revoked.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table"
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity"

mitre:
  - id: "T1052.001"
    name: "Exfiltration Over Physical Medium: Exfiltration over USB"
    url: "https://attack.mitre.org/techniques/T1052/001/"
  - id: "T1213"
    name: "Data from Information Repositories"
    url: "https://attack.mitre.org/techniques/T1213/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DeviceFileEvents"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceEvents"
    solution: "Microsoft Defender for Endpoint"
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

# Dataverse Download Copied to USB Drive

## Query Information

### Description

This query correlates file downloads from Microsoft Dataverse with write operations on USB drives. Downloads are identified in DeviceFileEvents through the origin or referrer URL of the configured Dataverse hosts. USB drives are identified through UsbDriveMounted events and matched to file operations by device and drive letter.

A result is returned when a file with the same SHA1 hash is created, renamed or modified on a mounted USB drive of the same device within eight hours after the download. Because the correlation uses the hash, a renamed file is still detected.

The result is enriched with Dataverse export events of the user from the last 24 hours. If at least one export exists, DataverseExportConfirmed is true and the severity is High, otherwise it is Medium. The output also contains the file paths and the vendor, product and serial number of the USB drive.

### Risk

Copying Dataverse data to removable media can indicate data theft by an insider or the use of a compromised device. It can also be a violation of data handling policies without malicious intent. Analysts should determine which data is in the file, whether the copy was authorized and where the USB drive is now.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [DeviceFileEvents table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)
- [DeviceEvents table in advanced hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [DataverseActivity table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dataverseactivity)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1052.001 | Exfiltration Over Physical Medium: Exfiltration over USB | https://attack.mitre.org/techniques/T1052/001/ |
| T1213 | Data from Information Repositories | https://attack.mitre.org/techniques/T1213/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DeviceFileEvents` | Microsoft Defender for Endpoint |
| `DeviceEvents` | Microsoft Defender for Endpoint |
| `DataverseActivity` | Microsoft Dataverse |

### False Positives and Tuning

Set DvHosts to the host names of all relevant Dataverse environments. Adjust copy_window if a shorter or longer period between download and copy is required, and adapt the query period of the rule accordingly. Expected benign matches include approved transfers to encrypted company drives, which can be excluded by serial number. One copy can produce several results, because creation, renaming and modification are evaluated separately.

DataverseExportConfirmed only shows that the user executed an export in the last 24 hours. It does not prove that the copied file originates from that export, and the export can also have happened after the copy.

The query does not detect files that were edited, compressed or encrypted before the copy, because the hash changes. Drives that were mounted more than 32 hours ago, files without a SHA1 hash or origin URL, systems without drive letters and devices without Defender for Endpoint are also not covered. Events that arrive more than one hour late can be missed.

### Investigation Guidance

Identify the content and classification of the file and confirm the business reason with the user or the line manager. Check whether the USB drive is a known company device and whether the same serial number was used on other systems. Review further file operations on the drive as well as recent Dataverse activity, sign-ins and alerts of the user. If the copy was not authorized, secure the drive and involve data protection and human resources according to the internal process.

### Detection Rule Settings

| Setting | Value |
| --- | --- |
| Severity | Medium, raised to High per result through the AlertSeverity column |
| Run frequency | 1 hour |
| Query period | 32 hours |
| Alert suppression | None |

---

## KQL Query

```kql
let lookback = 1d;
let query_frequency = 1h;
let copy_window = 8h;
let DvHosts = dynamic(["fhnw.crm4.dynamics.com"]);
let DvDownloads = DeviceFileEvents
    | where TimeGenerated > ago(lookback)
    | where ActionType == "FileCreated"
    | where FileOriginUrl has_any (DvHosts) or FileOriginReferrerUrl has_any (DvHosts)
    | where isnotempty(SHA1)
    | project DownloadTime = TimeGenerated, DeviceId, DeviceName, SHA1,
              DownloadedFile = FileName, DownloadPath = FolderPath, FileOriginUrl,
              UserUpn = tolower(InitiatingProcessAccountUpn);
let UsbMounts = DeviceEvents
    | where TimeGenerated > ago(lookback + copy_window)
    | where ActionType == "UsbDriveMounted"
    | extend AF = parse_json(AdditionalFields)
    | project MountTime = TimeGenerated, MountDeviceId = DeviceId,
              DriveLetter = toupper(tostring(AF.DriveLetter)),
              UsbProduct = tostring(AF.ProductName), UsbVendor = tostring(AF.Manufacturer),
              UsbSerial = tostring(AF.SerialNumber);
let UsbWrites = DeviceFileEvents
    | where TimeGenerated > ago(query_frequency)
    | where ActionType in ("FileCreated", "FileRenamed", "FileModified")
    | where isnotempty(SHA1)
    | extend TargetDrive = toupper(tostring(split(FolderPath, "\\")[0]))
    | join kind=inner UsbMounts on $left.DeviceId == $right.MountDeviceId, $left.TargetDrive == $right.DriveLetter
    | where TimeGenerated >= MountTime
    | summarize arg_max(MountTime, UsbProduct, UsbVendor, UsbSerial)
        by CopyTime = TimeGenerated, DeviceId, SHA1, CopiedFile = FileName, CopyPath = FolderPath;
let DvExports = DataverseActivity
    | where TimeGenerated > ago(lookback)
    | where Message in ("ExportToExcel", "ExportPdfDocument", "ExportWordDocument")
    | summarize DvExportMessages = make_set(Message, 10), DvExportEntities = make_set(EntityName, 20),
                DvLastExport = max(TimeGenerated)
        by UserUpn = tolower(UserId);
DvDownloads
| join kind=inner UsbWrites on DeviceId, SHA1
| where CopyTime between (DownloadTime .. (DownloadTime + copy_window))
| join kind=leftouter DvExports on UserUpn
| extend DataverseExportConfirmed = isnotempty(DvLastExport)
| extend AlertSeverity = iff(DataverseExportConfirmed, "High", "Medium")
| project CopyTime, AlertSeverity, UserUpn, DeviceName, DeviceId, DownloadedFile, DownloadPath, CopyPath,
          SHA1, FileOriginUrl, DownloadTime, UsbVendor, UsbProduct, UsbSerial,
          DataverseExportConfirmed, DvExportMessages, DvExportEntities, DvLastExport,
          AccountName = tostring(split(UserUpn, "@")[0]),
          UPNSuffix = tostring(split(UserUpn, "@")[1])
```
