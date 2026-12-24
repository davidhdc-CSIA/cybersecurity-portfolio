# Threat Hunting & Incident Response with Microsoft Defender XDR

**Tools:** Microsoft Defender XDR, Defender for Endpoint, Advanced Hunting, Kusto Query Language (KQL)  
**Skills:** Endpoint investigation, authentication analysis, process-tree analysis, IOC analysis, persistence hunting, incident scoping, containment planning, MITRE ATT&CK, detection engineering  
**Environment:** Authorized Azure Cyber Range | Module 1: Core Investigation Skills  
**Analyst:** David Holt  
**Status:** Investigation completed; response and additional detection proposed

## Overview

I investigated a simulated incident in which a Finance employee reported unexpected overnight login prompts on a Windows workstation. I used Microsoft Defender Advanced Hunting to investigate the authentication activity and follow the evidence across endpoint, network, file, registry and alert telemetry.

What began as a suspicious logon developed into a confirmed endpoint compromise involving a malicious executable, command-and-control (C2) communication, multiple persistence mechanisms and an unauthorized local administrator account. I also identified a second endpoint targeted for lateral movement.

I completed all 11 exercise objectives using nine retained hunting queries and developed an incident investigation report and a proposed containment and remediation plan.

## Investigation at a Glance

| Finding | Outcome |
|---|---|
| Primary workstation | Confirmed compromise within the simulated exercise |
| Account used for unauthorized access | Support account |
| Execution | WMI provider host spawning a command shell and launching an executable from Windows Temp |
| Command and control | External domain and IP address identified |
| Malware | Executable identified and SHA-256 captured |
| Persistence | Three automatic execution mechanisms plus one unauthorized local administrator account |
| Lateral movement | Secondary server targeted; attempts reported blocked in the lab reference |
| Proposed incident severity | Critical, pending organization-specific severity criteria |

## How I Investigated

I started with a time-bound successful-logon search on the reported workstation. After identifying the suspicious account, I pivoted into process creation and network events. I then examined the suspicious file, registry modifications and process command lines to identify the persistence techniques. Finally, I expanded the hunt beyond the original endpoint using alert evidence.

```mermaid
flowchart TD
    A["Reported login anomaly"] --> B["Successful logons"]
    B --> C["Suspected compromised account"]
    C --> D["Process and parent-process analysis"]
    C --> E["Network communications"]
    D --> F["Malicious file and hash"]
    F --> G["Run key, task and service"]
    D --> H["Unauthorized local account"]
    H --> I["Reference: admin group membership"]
    G --> J["Cross-endpoint alert review"]
    I --> J
    E --> J
    J --> K["Containment and detection proposal"]
```

| Stage | Defender table | What I looked for |
|---|---|---|
| Q01 — Authentication | `DeviceLogonEvents` | Successful logons, account names and remote IPs |
| Q02 — Execution | `DeviceProcessEvents` | Processes associated with the suspicious account and their initiating processes |
| Q03 — Network | `DeviceNetworkEvents` | Remote URLs and processes associated with the account |
| Q04 — File | `DeviceFileEvents` | Implant filename, path and SHA-256 |
| Q05 — Registry | `DeviceRegistryEvents` | Run-key activity, registry value names and data |
| Q06 — Task | `DeviceProcessEvents` | Task-related command lines |
| Q07 — Service | `DeviceProcessEvents` | Service creation command lines |
| Q08 — Account | `DeviceProcessEvents` | Local user creation |
| Q09 — Scope | `AlertEvidence` | Alerts involving other endpoints in the lab fleet |

## Investigation Findings

### Authentication and remote execution

The initial investigation identified successful authentication involving a support account and an external IP address. I used that account as a pivot into the process and network telemetry.

The captured parent-child relationship was consistent with remote Windows Management Instrumentation (WMI) execution:

```mermaid
flowchart LR
    W["wmiprvse.exe"] --> C["cmd.exe"]
    C --> M["Suspicious executable in Windows Temp"]
    M --> N["External C2 traffic"]
```

The command-shell pattern was consistent with Impacket-style remote execution, but the process evidence does not uniquely establish the specific toolkit or how the credentials were obtained.

### Malware and command and control

I identified the implant's filename, Windows Temp location and SHA-256 hash, and identified an external C2 domain and IP address through network and authentication telemetry. The lab reference associates the implant with outbound traffic on TCP 443. That port is suggestive of HTTPS, but the protocol cannot be independently verified from the retained evidence.

### Persistence and privileged access

| Mechanism | Finding | Security significance |
|---|---|---|
| Registry Run value | Malicious autostart value | Launches the implant at user logon |
| Scheduled task | Deceptively named updater task | Provides recurring execution |
| Windows service | Deceptively named automatic service | Provides automatic service startup |
| Local account | Unauthorized user, later added to local Administrators | Provides persistent privileged access |

The four mechanisms show why simply quarantining the executable would not be sufficient. A response team would also need to remove the associated autostart artifacts, eliminate the unauthorized account and verify that malicious access has stopped.

### Scope and impact

| Asset or impact | Assessment |
|---|---|
| Primary workstation | Confirmed compromise |
| Secondary server | Targeted; successful compromise not established |
| Support account | Compromised within the exercise |
| Confidentiality | Potential exposure of sensitive Finance data; exfiltration not established |
| Integrity | Unauthorized file, registry, task, service and account changes confirmed in the scenario |
| Availability | Potential disruption; no actual outage established |

The investigation did not establish credential theft method, data exfiltration, compromise of the secondary server or additional affected hosts. I would expand the hunt before declaring the incident fully scoped.

## Reconstructed Activity Sequence

The exercise reference chronology was consulted to supplement the recorded findings. This public report summarizes the relative sequence without publishing the instructor's confidential timeline. The exact initial authentication and lateral movement times are not retained.

| Stage | Activity |
|---|---|
| Initial access | Unauthorized support-account authentication identified; exact position in chronology unresolved |
| Early C2 | PowerShell-associated communication with external infrastructure |
| Delivery | Implant placed in a Windows Temp directory |
| Execution | WMI-associated command shell launches the implant; external communication follows |
| Persistence | Run value, scheduled task and automatic service registered |
| Privileged backdoor | Local account created and subsequently added to Administrators |
| Scope expansion | Separate endpoint targeted; reference reports blocked attempts; timing unresolved |
| Reporting | Employee's help desk report initiates the investigation |

## Hunting Queries

The nine queries below are transcribed from my retained query-editor screenshots. I replaced lab-specific hostnames, account names and the implant filename with descriptive example values for publication. The time windows, table choices, filters and projected fields are retained. Run each block separately in an authorized environment after replacing the sample values. The queries cannot be retested against the original VM.

<details>
<summary>Q01 — Successful authentication</summary>

```kusto
let start_time = datetime(2026-04-21T02:00:00.00Z);
let end_time = datetime(2026-04-23T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceLogonEvents
| where TimeGenerated between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ActionType == "LogonSuccess"
| project TimeGenerated, DeviceName, ActionType, AccountName, RemoteIP
```

</details>

<details>
<summary>Q02 — Process activity associated with suspicious account</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceProcessEvents
| where TimeGenerated between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where AccountName == "lab-support"
| project TimeGenerated, DeviceName, ActionType,
    FileName, ProcessCommandLine, InitiatingProcessCommandLine, InitiatingProcessFileName
```

</details>

<details>
<summary>Q03 — Network activity attributed to suspicious account</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceNetworkEvents
| where TimeGenerated between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where InitiatingProcessAccountName == "lab-support"
| project TimeGenerated, DeviceName, ActionType, RemoteUrl, InitiatingProcessFileName
```

</details>

<details>
<summary>Q04 — Implant file and hash</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceFileEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where FolderPath has "suspect.exe"
| project Timestamp, ActionType, FileName, FolderPath, SHA256
```

</details>

<details>
<summary>Q05 — Registry persistence</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceRegistryEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where RegistryKey contains "run"
| where isnotempty(RegistryValueName)
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData
```

</details>

<details>
<summary>Q06 — Scheduled-task investigation</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ProcessCommandLine contains "tn"
| project Timestamp, ActionType, FileName, ProcessCommandLine
```

</details>

<details>
<summary>Q07 — Service creation</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ProcessCommandLine contains "sc.exe create"
| project Timestamp, ActionType, FileName, ProcessCommandLine
```

</details>

<details>
<summary>Q08 — Unauthorized account creation</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
DeviceProcessEvents
| where Timestamp between (start_time .. end_time)
| where DeviceName == HostInQuestion
| where ProcessCommandLine contains "net user"
| project Timestamp, ActionType, FileName, ProcessCommandLine
```

</details>

<details>
<summary>Q09 — Cross-endpoint alert investigation</summary>

```kusto
let start_time = datetime(2026-04-22T02:00:00.00Z);
let end_time = datetime(2026-04-22T08:00:00.00Z);
let HostInQuestion = "lab-ws01";
AlertEvidence
| where Timestamp between (start_time .. end_time)
| where DeviceName startswith "lab-"
| where DeviceName != HostInQuestion
| project TimeGenerated, DeviceName, Title
```

</details>

### Query improvements for a future hunt

These are proposed enhancements, not additional completed lab work.

- Standardize the timestamp column against the actual table schema. The retained queries mix `TimeGenerated` and `Timestamp`, including Q09, which filters one and projects the other.
- Include failed authentication, logon type, device ID, process IDs, remote IP and port; use account and device pivots together to avoid missing activity executed under other identities.
- Match file names separately from folder paths, collect the creating process and use available SHA-1 hashes when SHA-256 is not populated.
- Narrow the registry filter to Run and RunOnce paths, and the task/service filters to relevant actions and executable names.
- Correlate account creation with privileged group membership changes. Q08 alone does not capture the group-promotion event.
- Join alert evidence with incident or alert metadata, verify action outcomes and review additional devices for related indicators.

## Incident Containment and Remediation Plan (D1)

The following actions are **proposed**; the exercise was an investigation and these response actions were not executed.

| Priority | Action | Validation |
|---|---|---|
| P1 | Isolate the compromised workstation via Defender; collect available investigation evidence | Isolation status confirmed and evidence recorded |
| P1 | Disable the compromised support account and unauthorized administrator account; rotate the support credential and invalidate sessions where supported | Account and credential actions verified |
| P1 | Block the identified domain, external IP and implant hash through approved controls, reviewing shared-IP impact | Policy enforcement confirmed |
| P1 | Quarantine the implant and remove the malicious Run value, scheduled task, service and backdoor account | All four persistence mechanisms and executable absent |
| P2 | Expand the investigation to the targeted server and other endpoints; isolate additional endpoints if compromise or active risk is established | Scope review documented |
| Recovery | Rebuild the workstation from a trusted image, restore validated data and verify Defender health, account integrity and C2 suppression | Incident owner approves release from isolation |

Preserve relevant telemetry, process/file metadata and persistence configuration before destructive changes when feasible. Do not delay urgent containment solely to complete evidence collection. Continue monitoring after recovery and review how the compromised account obtained its privileges.

## MITRE ATT&CK

The following mappings describe the observed behaviors and qualified inferences, rather than claiming that every technique was independently revalidated.

| Tactic | Technique | Application |
|---|---|---|
| Initial access | [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Unauthorized use of a support account; acquisition method unknown |
| Execution | [T1047 — WMI](https://attack.mitre.org/techniques/T1047/) | WMI provider host associated with shell execution |
| Execution | [T1059.003 — Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Malicious executable launched through command shell |
| Execution | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Associated with early C2 contact in reference chronology |
| C2 | [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | Possible HTTPS C2, protocol unverified |
| C2 | [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | Implant delivery; exact transfer mechanism inferred |
| Persistence | [T1547.001 — Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/) | User-logon persistence |
| Persistence | [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | Scheduled implant execution |
| Persistence | [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/) | Automatically started malicious service |
| Persistence | [T1136.001 — Local Account](https://attack.mitre.org/techniques/T1136/001/) | Unauthorized local user creation |
| Privilege escalation / persistence | [T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | Addition to local Administrators |
| Lateral movement | [T1021.002 — SMB / Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) | Possible network file transfer or movement; exact mechanism not independently verified |

## Proposed Detection Engineering (D2)

**Detection:** New local account promoted to Administrators within five minutes  
**Severity:** High (proposed)  
**Status:** Experimental, not deployed or validated

I selected this behavior because it combines two related events into a higher-confidence signal of persistent privileged access. A file hash or domain can change; the requirement to grant administrator access to a newly created local backdoor account remains a useful behavioral indicator. The reference events occurred a little over one minute apart.

```mermaid
flowchart LR
    A["4720: New account"] --> B["Same endpoint + target SID + within 5 minutes"]
    C["4732: Added to local Administrators"] --> B
    B --> D["High-priority review"]
```

### Proposed KQL correlation

This is a new defensive detection example for a Log Analytics / Microsoft Sentinel environment with the `WindowsEvent` table and the relevant Windows Security auditing enabled. It is **not** an original query, a tested result, or a drop-in Defender custom detection. Verify table availability, field types, endpoint identity and event collection before using it.

```kusto
let lookback = 1h;
let max_delay = 5m;
let created =
    WindowsEvent
    | where TimeGenerated >= ago(lookback + max_delay)
    | where EventID == 4720
    | extend TargetSid = tostring(EventData.TargetSid)
    | where isnotempty(TargetSid)
    | project Computer, TargetSid,
              CreatedAt = TimeGenerated,
              NewUser = tostring(EventData.TargetUserName);
let promoted =
    WindowsEvent
    | where TimeGenerated >= ago(lookback)
    | where EventID == 4732
    // The well-known SID avoids dependence on a localized group name.
    | where tostring(EventData.TargetSid) == "S-1-5-32-544"
    | extend TargetSid = tostring(EventData.MemberSid)
    | where isnotempty(TargetSid)
    | project Computer, TargetSid,
              PromotedAt = TimeGenerated,
              Initiator = tostring(EventData.SubjectUserName);
created
| join kind=inner promoted on Computer, TargetSid
| where PromotedAt > CreatedAt
    and PromotedAt <= CreatedAt + max_delay
| project Computer, NewUser, TargetSid, CreatedAt, PromotedAt,
          Initiator, Delay = PromotedAt - CreatedAt
```

### Validation and tuning

| Test case | Expected outcome (not observed) |
|---|---|
| New user promoted on the same host within five minutes | Match |
| New user without administrator promotion | No match |
| Promotion of a different user or on another host | No match |
| Promotion outside the configured window | No match |
| Approved provisioning activity | Investigate and tune using documented authorized workflows |

For a production rule, account for late-arriving telemetry and duplicate matches. Require both events on the same endpoint and target SID, distinguish the target from the actor, and use stable device identifiers where available. Build alerts and entity mapping according to the selected platform. A single-event Sigma conjunction is not sufficient for two separate events; ordered temporal correlation would be an alternative implementation.

The proposed detection occurs relatively late in the attack chain. An earlier suspicious-WMI-child-process or unusual outbound-connection analytic could provide complementary coverage.

## Evidence and Limitations

This project is based on an authorized simulated Cyber Range exercise, my completed student findings and three retained screenshots of the original Advanced Hunting query editor. The original VM was decommissioned after the hunt, so historical query results, raw telemetry exports and finding screenshots are unavailable. The retained query screenshots show query text rather than historical result rows.

The exact flags, sensitive lab identifiers, original reference timeline, instructor answer key and private lab materials are not published. No evidence was recreated or fabricated. The public descriptions and sanitized query examples distinguish my completed investigation from proposed improvements and response actions.

## What It Demonstrates

This project gave me hands-on practice investigating a suspicious authentication event, pivoting between multiple Defender telemetry sources, and following an endpoint compromise through execution, C2, persistence and attempted lateral movement. It also gave me practice translating captured findings into a prioritized incident response plan and a behavioral detection proposal.

## References

- Microsoft Learn: [Advanced hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview), [DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), and [Defender device investigation](https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices)
- Microsoft Learn: Windows Security events [4720](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720) and [4732](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/techniques/enterprise/)
- Cyber Range, Module 1: Core Investigation Skills — authorized training exercise (private reference material not redistributed)
