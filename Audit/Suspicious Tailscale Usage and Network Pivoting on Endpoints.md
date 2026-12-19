---
title: "Suspicious Tailscale Usage and Network Pivoting on Endpoints"

description: |
  This query hunts for Tailscale activity on endpoints by correlating process, network and file telemetry.
  It scores each device by the number of signal types, uncommon file paths and command line arguments that
  indicate network pivoting or service exposure, so analysts can prioritize unapproved or suspicious usage.

# Options: Draft | InProgress | Stable | Deprecated
status: "Draft"

# Options: Detection | ThreatHunting | ThreatIntelligence | Audit | ExposureManagement | Vulnerability
queryType: "ThreatHunting"

risk: |
  Attackers can abuse Tailscale, a legitimate mesh VPN, to keep encrypted remote access to a compromised host,
  bypass perimeter controls and reach internal networks through subnet routes or exit nodes.

author:
  name: "Benjamin Zulliger"
  link: "https://github.com/benscha/KQLAdvancedHunting"

references:
  - "https://tailscale.com/docs/reference/faq/firewall-ports"
  - "https://socprime.com/active-threats/operation-poisson-breaking-down-an-entire-cybercriminal-operation/"

mitre:
  - id: "T1219"
    name: "Remote Access Tools"
    url: "https://attack.mitre.org/techniques/T1219/"
  - id: "T1572"
    name: "Protocol Tunneling"
    url: "https://attack.mitre.org/techniques/T1572/"
  - id: "T1090"
    name: "Proxy"
    url: "https://attack.mitre.org/techniques/T1090/"

# Add one entry for each table used by the query, including joined or subqueried tables.
dataSources:
  - table: "DeviceProcessEvents"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceNetworkEvents"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceFileEvents"
    solution: "Microsoft Defender for Endpoint"

version: "1.0"
created: "2026-12-19"
lastModified: "2026-12-19"
---

<!-- STATUS: uncomment the badge matching the status above -->
![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
<!-- ![Status: In Progress](https://img.shields.io/badge/status-in%20progress-eab308.svg) -->
<!-- ![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg) -->
<!-- ![Status: Deprecated](https://img.shields.io/badge/status-deprecated-ef4444.svg) -->

<!-- QUERY TYPE: uncomment the badge matching the queryType above -->
<!-- ![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg) -->
![Type: Threat Hunting](https://img.shields.io/badge/type-threat%20hunting-f97316.svg)
<!-- ![Type: Threat Intelligence](https://img.shields.io/badge/type-threat%20intelligence-a855f7.svg) -->
<!-- ![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg) -->
<!-- ![Type: Exposure Management](https://img.shields.io/badge/type-exposure%20management-8b5cf6.svg) -->
<!-- ![Type: Vulnerability](https://img.shields.io/badge/type-vulnerability-eab308.svg) -->

![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Suspicious Tailscale Usage and Network Pivoting on Endpoints

## Query Information

### Description

This Defender XDR Advanced Hunting query correlates three types of Tailscale telemetry per device. The process branch looks for Tailscale binaries and characteristic command line arguments. The network branch matches UDP traffic to remote port 41641 and connections to Tailscale hosts. The file branch covers created or modified Tailscale files.

Each hit is checked against the default installation paths on Windows and Linux. Process hits are also checked for arguments that indicate pivoting or exposure: route advertising, exit node advertising, authentication keys, funnel and serve.

Results are summarized per device and scored. Several signal types combined with pivot arguments score highest (95), followed by several signals with an uncommon path (90), pivot arguments alone (85), several signals alone (80) and an uncommon path alone (75). Only devices scoring 75 or higher are returned. A high score shows that Tailscale usage deserves review, it does not prove malicious activity.

### Risk

Tailscale is a legitimate mesh VPN, but attackers can abuse it to keep encrypted remote access to a compromised host, even after their original command and control channel is lost. Subnet routes and exit nodes can turn a single endpoint into a gateway to internal networks. Analysts should establish whether the installation is approved and whether the device exposes other systems or services.

### Author

- **Name:** Benjamin Zulliger
- **Link:** https://github.com/benscha/KQLAdvancedHunting

### References

- [Tailscale: What firewall ports should I open to use Tailscale?](https://tailscale.com/docs/reference/faq/firewall-ports)
- [SOC Prime: Operation Poisson](https://socprime.com/active-threats/operation-poisson-breaking-down-an-entire-cybercriminal-operation/)

### MITRE ATT&CK Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| T1219 | Remote Access Tools | https://attack.mitre.org/techniques/T1219/ |
| T1572 | Protocol Tunneling | https://attack.mitre.org/techniques/T1572/ |
| T1090 | Proxy | https://attack.mitre.org/techniques/T1090/ |

### Data Sources

| Table | Solution |
| --- | --- |
| `DeviceProcessEvents` | Microsoft Defender for Endpoint |
| `DeviceNetworkEvents` | Microsoft Defender for Endpoint |
| `DeviceFileEvents` | Microsoft Defender for Endpoint |

### False Positives and Tuning

Add approved systems to `allowedDevices` and adjust `lookback` to the hunting window. Regular installations can also appear, because files outside the default program folder, for example under ProgramData, count as an uncommon path. Browser visits to the Tailscale login page and Tailscale commands started through a shell are treated the same way.

Renamed binaries, self-hosted control servers and clients using a different UDP port may be missed. Relay connections to numbered DERP hosts such as `derp1.tailscale.com` and log traffic to `log.tailscale.com` are not matched by the current host list.

### Investigation Guidance

Confirm with the device owner whether Tailscale is approved, and review the accounts and indicators returned for the device. Check how the client was installed, which process started it and whether it was enrolled with an authentication key. If pivot arguments are present, determine which routes or services were exposed. Review the device timeline around the first seen time for other remote access tools, new services, scheduled tasks and unusual internal connections.

---

## KQL Query

```kql
let lookback = 24h;
let allowedDevices = dynamic([]); // Optional: ["testhost.contoso.com"]
let isCommonPath = (path:string) {
    path =~ @"C:\Program Files\Tailscale" or path startswith @"C:\Program Files\Tailscale\"
    or path in ("/usr/sbin", "/usr/bin") or path startswith_cs "/usr/sbin/" or path startswith_cs "/usr/bin/"
};
let ProcHits = DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where FileName in~ ("tailscale.exe", "tailscaled.exe", "tailscale", "tailscaled")
    or ProcessCommandLine contains "tailscale up" or ProcessCommandLine contains "tailscale set"
    or ProcessCommandLine contains "--advertise-routes" or ProcessCommandLine contains "--advertise-exit-node"
    or ProcessCommandLine contains "--accept-dns=false"
| project Timestamp, DeviceId, DeviceName, AccountName,
    Signal = "Process",
    Indicator = strcat(FileName, " | ", ProcessCommandLine),
    IsUncommonPath = not(isCommonPath(FolderPath)),
    HasPivotArgs = ProcessCommandLine contains "--advertise-routes"
        or ProcessCommandLine contains "--advertise-exit-node" or ProcessCommandLine contains "--auth-key"
        or ProcessCommandLine has_any ("funnel", "serve");
let NetHits = DeviceNetworkEvents
| where Timestamp >= ago(lookback)
| where (RemotePort == 41641 and Protocol =~ "Udp")
    or RemoteUrl has_any ("controlplane.tailscale.com", "login.tailscale.com", "derp.tailscale.com", "log.tailscale.io")
| extend Endpoint = iff(isnotempty(RemoteUrl), RemoteUrl, strcat(RemoteIP, ":", tostring(RemotePort))),
    IsUncommonPath = not(isCommonPath(InitiatingProcessFolderPath))
| summarize Timestamp = max(Timestamp), RemoteEndpoints = make_set(Endpoint, 20),
    NetworkEvents = count(), UncommonPathCount = countif(IsUncommonPath) by DeviceId, DeviceName
| project Timestamp, DeviceId, DeviceName, AccountName = "", Signal = "Network",
    Indicator = strcat("Events=", tostring(NetworkEvents), " | ", strcat_array(RemoteEndpoints, ", ")),
    IsUncommonPath = UncommonPathCount > 0, HasPivotArgs = false;
let FileHits = DeviceFileEvents
| where Timestamp >= ago(lookback)
| where ActionType in ("FileCreated", "FileModified")
| where FileName in~ ("tailscale.exe", "tailscaled.exe", "tailscale", "tailscaled") or FolderPath has "Tailscale"
| project Timestamp, DeviceId, DeviceName, AccountName = RequestAccountName,
    Signal = "File", Indicator = strcat(FolderPath, " | ", FileName),
    IsUncommonPath = not(isCommonPath(FolderPath)), HasPivotArgs = false;
union ProcHits, NetHits, FileHits
| where DeviceName !in~ (allowedDevices)
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Signals = make_set(Signal, 5),
    Accounts = make_set_if(AccountName, isnotempty(AccountName), 10), Indicators = make_set(Indicator, 15),
    UncommonPathCount = countif(IsUncommonPath), PivotArgsCount = countif(HasPivotArgs) by DeviceId, DeviceName
| extend SignalCount = array_length(Signals), AnyUncommonPath = UncommonPathCount > 0, AnyPivotArgs = PivotArgsCount > 0
| extend Score = case(
    SignalCount >= 2 and AnyPivotArgs, 95,
    SignalCount >= 2 and AnyUncommonPath, 90,
    AnyPivotArgs, 85,
    SignalCount >= 2, 80,
    AnyUncommonPath, 75,
    50)
| where Score >= 75
| project LastSeen, FirstSeen, Score, DeviceName, Signals, Accounts, Indicators
| order by Score desc, LastSeen desc
```
