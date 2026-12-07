# *Web Server Compromise Correlation: Webshell Drop, Access and Shell Execution*

## Query Information

#### MITRE ATT&CK Technique(s)

| Technique ID | Title    | Link    |
| ---  | --- | --- |
| T1505.003 | Server Software Component: Web Shell | https://attack.mitre.org/techniques/T1505/003 |
| T1190 | Exploit Public-Facing Application | https://attack.mitre.org/techniques/T1190 |
| T1595.003 | Active Scanning: Wordlist Scanning | https://attack.mitre.org/techniques/T1595/003 |



#### Description

This query correlates four independent signals of a web server compromise per host and raises a scored finding when they add up. It combines DeviceProcessEvents, DeviceFileEvents and DeviceNetworkEvents from Defender XDR with W3CIISLog from a connected Sentinel workspace. The first signal flags web server processes (w3wp, php, httpd, nginx, Tomcat, and Java or Node only when the host really accepts web traffic or the command line points to a Java application server) that spawn shells or reconnaissance tools, including the grandchild pattern w3wp > cmd > whoami. The second signal looks for script files such as .aspx, .jsp or .php, or a web.config, written into web directories by a web server, shell or suspicious writer process. The third signal joins IIS logs against these dropped files and fires when a newly written file is requested over HTTP afterwards, which is a strong indicator of an active webshell. The fourth signal detects wordlist style enumeration with many distinct paths and a high 4xx ratio within five minutes. Each signal carries a score, and only hosts reaching MinTotalScore (default 60) are returned, so enumeration alone never triggers. Severity is derived from the total score. Tune ExcludedCmdLines for legitimate health checks or deployment scripts, ScannerIPs (or a watchlist) for your own vulnerability scanners, and the web directory paths if your servers use non standard locations. Deployment tooling that writes script files via a shell is a typical false positive source. Linux web servers are covered by the process and file signals but not by the HTTP access signal, since it relies on IIS logs.

#### Author
- **Name: Benjamin Zulliger**
- **Github: https://github.com/benscha/KQLAdvancedHunting**
- **LinkedIn: https://www.linkedin.com/in/benjamin-zulliger/**


## Defender XDR
```KQL
// Web compromise: correlated detection per host
// Signals: web enumeration, script file drop, HTTP access to dropped file, shell/tool execution by web server
// ===== Parameters =====
let Lookback = 24h;          // Hunting: 24h. Analytics Rule: frequency plus correlation window
let MinTotalScore = 60;      // Enumeration alone (20) does not trigger
let ExcludedCmdLines = dynamic(["__no_exception__"]);   // Baseline: known legitimate calls (health checks, etc.)
let ScannerIPs = dynamic(["__no_exception__"]);         // Own vuln scanners, alternatively _GetWatchlist('VulnScanner')
let WebProcs = dynamic([
    "w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "nginx.exe",
    "tomcat.exe", "tomcat9.exe", "tomcat10.exe",
    "php-fpm", "httpd", "apache2", "nginx"
]);
let GenericRuntimes = dynamic(["java.exe", "java", "node.exe", "node"]);
let JavaWebHints = dynamic(["catalina", "tomcat", "jboss", "wildfly", "weblogic", "jetty", "websphere"]);
let ShellProcs = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "bash", "sh", "dash", "zsh"]);
let ChildTools = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "bash", "sh", "dash",
    "whoami.exe", "whoami", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe",
    "ipconfig.exe", "tasklist.exe", "quser.exe", "query.exe", "reg.exe", "sc.exe",
    "schtasks.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "curl",
    "wget.exe", "wget", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "python", "python3", "perl", "nc", "ncat", "id", "uname"
]);
let HighRiskTools = dynamic([
    "whoami.exe", "whoami", "nltest.exe", "certutil.exe", "bitsadmin.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "nc", "ncat"
]);
let HighRiskCmd = dynamic([
    "whoami", "nltest", "systeminfo", "quser", "-encodedcommand",
    "frombase64string", "downloadstring", "downloadfile", "invoke-webrequest",
    "urlcache", "-decode", "comsvcs", "minidump", "lsass", "vssadmin",
    "add-mppreference", "/etc/passwd", "/etc/shadow"
]);
let ScriptExt = dynamic([".aspx", ".ashx", ".asmx", ".asp", ".cshtml", ".jsp", ".jspx", ".php", ".phtml", ".php5"]);
let SuspiciousWriters = dynamic([
    "sqlservr.exe", "mysqld.exe", "mysqld", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "curl", "wget.exe", "wget", "mshta.exe"
]);
// Devices that actually accept web traffic (only relevant for java/node as parent)
let WebServerDevices = materialize(
    DeviceNetworkEvents
    | where Timestamp > ago(7d)
    | where ActionType == "InboundConnectionAccepted"
    | where LocalPort in (80, 443, 8080, 8443)
    | distinct DeviceId
);
// ===== Web server starts shell or recon tool (incl. grandchild process w3wp > cmd > whoami) =====
let WebserverShells =
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (ChildTools)
    | extend WebParent = case(
        InitiatingProcessFileName in~ (WebProcs) or InitiatingProcessFileName in~ (GenericRuntimes), InitiatingProcessFileName,
        InitiatingProcessFileName in~ (ShellProcs) and InitiatingProcessParentFileName in~ (WebProcs), InitiatingProcessParentFileName,
        "")
    | where isnotempty(WebParent)
    | where not(WebParent in~ (GenericRuntimes))
        or InitiatingProcessCommandLine has_any (JavaWebHints)
        or DeviceId in (WebServerDevices)
    | where not(ProcessCommandLine has_any (ExcludedCmdLines))
    | extend IsHighRisk = FileName in~ (HighRiskTools)
        or ProcessCommandLine has_any (HighRiskCmd)
        or (FileName in~ ("powershell.exe", "pwsh.exe")
            and ProcessCommandLine matches regex @"(?i)\s-e(c|n|nc|nco|ncod|ncode|ncoded)?\s")
    | summarize
        FirstSeen = min(Timestamp),
        LastSeen = max(Timestamp),
        DistinctCommands = dcount(ProcessCommandLine),
        HighRiskHits = countif(IsHighRisk),
        Commands = make_set(ProcessCommandLine, 20),
        Tools = make_set(FileName, 10),
        Accounts = make_set(AccountName, 10)
      by DeviceId, DeviceName, WebParent, TimeWindow = bin(Timestamp, 15m)
    | where HighRiskHits > 0 or DistinctCommands >= 3
    | extend
        Score = iff(HighRiskHits > 0, 60, 40),
        HostShort = tolower(tostring(split(DeviceName, ".")[0]));
// ===== Script file written in web directory by suspicious process =====
let WebScriptFiles = materialize(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | extend Ext = extract(@"(\.[a-z0-9]+)$", 1, tolower(FileName))
    | where Ext in (ScriptExt) or FileName =~ "web.config"
    | where FolderPath has_any ("wwwroot", "htdocs", "webapps", "inetpub", "HttpProxy", "ClientAccess")
        or FolderPath startswith "/var/www"
        or FolderPath startswith "/srv/www"
    | where InitiatingProcessFileName in~ (WebProcs)
        or InitiatingProcessFileName in~ (ShellProcs)
        or InitiatingProcessFileName in~ (SuspiciousWriters)
    | summarize
        FirstSeen = min(Timestamp),
        LastSeen = max(Timestamp),
        ScriptFiles = dcount(strcat(FolderPath, "|", FileName)),
        Files = make_set(FolderPath, 30),
        FileNames = make_set(tolower(FileName), 30)
      by DeviceId, DeviceName, InitiatingProcessFileName, TimeWindow = bin(Timestamp, 15m)
    | extend
        Score = iff(InitiatingProcessFileName in~ (WebProcs), 70, 50),
        HostShort = tolower(tostring(split(DeviceName, ".")[0]))
);
// ===== IIS Base =====
let IISBase = materialize(
    W3CIISLog
    | where TimeGenerated > ago(Lookback)
    | extend
        ClientIP = tostring(cIP),
        Path = tolower(tostring(csUriStem)),
        Status = toint(scStatus),
        Method = tostring(csMethod),
        HostShort = tolower(tostring(split(Computer, ".")[0]))
    | where ClientIP !in (ScannerIPs)
);
// ===== Web enumeration (weak signal on its own) =====
let WebEnumeration =
    IISBase
    | summarize
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated),
        Requests = count(),
        DistinctPaths = dcount(Path),
        Errors4xx = countif(Status between (400 .. 499)),
        SamplePaths = make_set(Path, 20),
        UserAgents = make_set(csUserAgent, 5)
      by ClientIP, Computer, HostShort, TimeWindow = bin(TimeGenerated, 5m)
    | where DistinctPaths >= 100 and Errors4xx * 1.0 / Requests >= 0.5
    | extend Score = 20;
// ===== HTTP access to a previously dropped script file (strong signal) =====
let WebshellAccess =
    IISBase
    | extend RequestedFile = extract(@"([^/]+)$", 1, Path)
    | where isnotempty(RequestedFile)
    | join kind=inner (
        WebScriptFiles
        | mv-expand DroppedFile = FileNames to typeof(string)
        | project DropHost = HostShort, DroppedFile, DropTime = FirstSeen
      ) on $left.HostShort == $right.DropHost, $left.RequestedFile == $right.DroppedFile
    | where TimeGenerated >= DropTime
    | summarize
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated),
        Requests = count(),
        Methods = make_set(Method, 5),
        Statuses = make_set(Status, 10),
        ClientIPs = make_set(ClientIP, 10)
      by HostShort, Computer, RequestedFile
    | extend Score = 80;
// ===== Correlation per host =====
let AllSignals = union
    (WebserverShells
        | project HostShort, DeviceName, Signal = "Web server starts shell/tool", Score, FirstSeen, LastSeen,
                  Evidence = bag_pack("WebParent", WebParent, "Commands", Commands, "Tools", Tools, "Accounts", Accounts)),
    (WebScriptFiles
        | project HostShort, DeviceName, Signal = "Script file written to web directory", Score, FirstSeen, LastSeen,
                  Evidence = bag_pack("Initiator", InitiatingProcessFileName, "Files", Files)),
    (WebshellAccess
        | project HostShort, DeviceName = Computer, Signal = "HTTP access to newly written script file", Score, FirstSeen, LastSeen,
                  Evidence = bag_pack("File", RequestedFile, "ClientIPs", ClientIPs, "Methods", Methods, "Statuses", Statuses)),
    (WebEnumeration
        | project HostShort, DeviceName = Computer, Signal = "Web enumeration", Score, FirstSeen, LastSeen,
                  Evidence = bag_pack("ClientIP", ClientIP, "DistinctPaths", DistinctPaths, "Errors4xx", Errors4xx,
                                      "SamplePaths", SamplePaths, "UserAgents", UserAgents));
AllSignals
| summarize
    FirstSeen = min(FirstSeen),
    LastSeen = max(LastSeen),
    Score = max(Score),
    Evidence = make_list(Evidence, 10),
    DeviceName = take_any(DeviceName)
  by HostShort, Signal
| summarize
    FirstSeen = min(FirstSeen),
    LastSeen = max(LastSeen),
    TotalScore = sum(Score),
    SignalCount = dcount(Signal),
    Signals = make_set(Signal),
    DeviceNames = make_set(DeviceName, 5),
    Details = make_list(bag_pack("Signal", Signal, "Evidence", Evidence), 20)
  by HostShort
| where TotalScore >= MinTotalScore
| extend Severity = case(TotalScore >= 120, "High", TotalScore >= 80, "Medium", "Low")
| project-reorder Severity, TotalScore, Signals, HostShort, FirstSeen, LastSeen
| order by TotalScore desc, LastSeen desc
```
