# Wazuh SIEM Deployment and Log Analysis Report

This report documents a working Wazuh 4.12.0 SIEM monitoring three endpoints, the telemetry it collected over a 24-hour baseline (15th to 16th October 2026), and what that telemetry shows about normal behaviour, notable events and visibility gaps.

Statements that depend on a live query are paired with that query in Section 4, so each claim can be checked against the dashboard.

## 1. Purpose and Scope

All times are given in West Africa Time (WAT).

The Windows machine's hostname is `ZIC-PC`, but its Wazuh agent name is `Zic_windows`, so queries filter on:

`agent.name: "Zic_windows"`

## 2. Environment and Functional SIEM

The SIEM is a single-node Wazuh 4.12.0 deployment on Ubuntu, with the manager, indexer and dashboard installed together and three endpoints reporting into it.

### 2.1 Environment Inventory

| Component | Detail |
|---|---|
| Wazuh manager, indexer and dashboard | Version 4.12.0-1, amd64, on the Ubuntu host |
| Agent 000 | Ubuntu (server) - the manager host, collected locally |
| Agent 001 | Zic_windows - Windows 11 Pro 10.0.26100.1742, agent v4.12.0, Active |
| Agent 002 | Kali - Kali GNU/Linux 2024.3, agent v4.12.0, Active |

The manager, indexer and dashboard run together on one Ubuntu host named Ubuntu.

The Windows laptop and the Kali machine reach it over the local network (private 192.x addresses) and enrol with the manager on the standard Wazuh ports:

- TCP 1514
- TCP 1515

The manager lists itself as agent 000 and sees Zic_windows (001) and Kali (002), both Active.

The dashboard shows two active agents and zero disconnected agents, with 1,502 alerts in 24 hours:

| Alert Severity | Count |
|---|---:|
| Critical | 1 |
| High | 0 |
| Medium | 123 |
| Low | 1,378 |
| **Total** | **1,502** |

Alerts are flowing from agent to manager to indexer to dashboard, which confirms that the SIEM is functional.

## 3. Connected Log Sources

Four kinds of telemetry reach the SIEM from three hosts.

The Windows endpoint was strengthened beyond the default channels with Sysmon, command-line auditing and PowerShell logging.

### 3.1 Log Source Inventory

| Source | Host | Channel or File | Collection Method | What It Tells You | Status |
|---|---|---|---|---|---|
| Windows Security | Zic_windows | Security | Wazuh agent, eventchannel | Logons (4624, 4625), account changes, process creation (4688) | Collecting; 4624 observed |
| Sysmon | Zic_windows | Microsoft-Windows-Sysmon/Operational | Wazuh agent, eventchannel | Process creation (1), file creation (11), registry changes (13), DNS queries (22) | Collecting since 15 October, 01:56 |
| PowerShell Operational | Zic_windows | Microsoft-Windows-PowerShell/Operational | Wazuh agent, eventchannel | Script block content (4104) | Configured; events appear when scripts run |
| Windows Defender | Zic_windows | Microsoft-Windows-Windows Defender/Operational | Wazuh agent, eventchannel | Malware detections and scan activity | Configured; events appear on scans and detections |
| Linux auth and PAM | Kali | Default agent log collection | Wazuh agent | Session opened and closed (rules 5501, 5502) | Collecting |
| Linux auth, sudo and PAM | Ubuntu (agent 000) | Built-in local collection | Manager-host agent | Sudo to root (5402), PAM sessions | Collecting |
| File Integrity Monitoring | All agents | syscheck | Built-in agent module | Changes to monitored files and registry keys | Built in |
| Configuration Assessment | All agents | sca | Built-in agent module | Hardening score against a benchmark | Built in |
| Vulnerability Detection | Manager | Software inventory from agents | Built-in server module | Known CVEs in installed software | Built in |

The last three rows are built-in Wazuh modules rather than log files. Section 5.5 describes what normal looks like for each.

### 3.2 Windows Endpoint Configuration

Three changes were made on `Zic_windows`.

**1. Extra auditing**

Process creation auditing, command-line capture in event 4688, PowerShell script block logging and logon success and failure auditing were switched on.

**2. Sysmon**

The Sysmon64 service was installed and is running, using the community SwiftOnSecurity configuration:

`sysmonconfig-export.xml`

The rule names that configuration attaches to events, such as T1031 and T1050, show it is the active configuration.

**3. Agent collection**

The Sysmon, PowerShell and Defender channels were added to the agent's `ossec.conf` as `localfile` entries, then the agent service was restarted.

The audit policy and registry changes enabled:

- Event 4688 with command lines.
- Event 4104 for PowerShell script blocks.
- Successful and failed logon events.

The Sysmon64 service is running, producing process, file, registry and DNS telemetry on the endpoint.

The Windows agent configuration includes the following event channels:

- `Microsoft-Windows-Sysmon/Operational`
- `Microsoft-Windows-PowerShell/Operational`
- `Microsoft-Windows-Windows Defender/Operational`

The first Sysmon event in Wazuh (15 October, 01:56:08 WAT) is the agent's own `wazuh-agent.exe` restarting to load this configuration change.

### 3.3 Linux Endpoints

The Kali machine runs a normal Wazuh agent. The Ubuntu machine cannot, because it already hosts the manager.

The Kali Wazuh agent service is active and running with its following components:

- execd
- agentd
- syscheckd
- logcollector
- modulesd

It started at 18:05:59 CDT on 14 October, which is 00:05:59 WAT on 15 October.

Kali's own clock is on US Central time, so events should be compared using Wazuh's timestamp rather than the local log time.

An attempt to install the Wazuh agent package on the Ubuntu manager host failed because `wazuh-agent` conflicts with the installed `wazuh-manager` version 4.12.0-1.

The Ubuntu host is therefore monitored as built-in agent 000, which collects locally.

It is hidden from the dashboard's Agents table but visible with:

```bash
agent_control -l
```

Its events are found using:

`agent.id: "000"`

### 3.4 Full-Event Archiving

By default, Wazuh stores only events that match a rule.

Archiving was switched on so routine events are kept too, which is what a normal-behaviour baseline needs.

`logall` and `logall_json` are both set to `yes` in the manager's `ossec.conf`.

Filebeat ships the archives into daily:

`wazuh-archives-4.x-*`

indices.

The relevant global configuration includes:

```xml
<global>
  <logall>yes</logall>
  <logall_json>yes</logall_json>
  <agents_disconnection_time>10m</agents_disconnection_time>
  <agents_disconnection_alert_time>0</agents_disconnection_alert_time>
</global>
```

There were 11 daily archive indices, all green, from 2026.08.04 to 2026.10.15.

The 2026.10.15 index holds 31,400 documents (73.7 MB) and covers the baseline window.

Each archive index rolls over at 01:00 WAT, so it spans 01:00 WAT to 01:00 WAT the next day.

Archiving was already on before this project. The oldest archive index is 2026.08.04, so it has been collecting since at least 4 August 2026, though only on the days the manager was running.

## 4. Baseline Window and Method

The baseline window is:

- **Start:** 15 October 2026, 01:56 WAT
- **End:** 16 October 2026, 01:56 WAT
- **Duration:** 24 hours

It starts at the first Sysmon event (15 October, 01:56:08 WAT).

Sysmon data was confirmed up to 01:11 on 16 October, about 23 hours and 15 minutes.

The window was fixed before analysis, so every analysis uses the same range.

Two limits apply:

1. The window is about one day, so it shows a daily pattern but not weekday against weekend behaviour.
2. The first hours include the Sysmon installation and logging changes, so they show setup activity rather than normal use.

Everything was analysed in the dashboard with DQL queries, using `wazuh-archives-*` for all events and `wazuh-alerts-*` for alerts.

No rules were suppressed, so the noise stays visible and can be described.

### 4.1 Investigation Queries

| Question | Index | Query |
|---|---|---|
| All Sysmon events | archives | `agent.name: "Zic_windows" and data.win.system.providerName: "Microsoft-Windows-Sysmon"` |
| Process creation | archives | Same query, plus `and data.win.system.eventID: 1` |
| File creation | archives | Same query, plus `and data.win.system.eventID: 11` |
| Registry value set | archives | Same query, plus `and data.win.system.eventID: 13` |
| DNS queries | archives | Same query, plus `and data.win.system.eventID: 22` |
| Logons | archives | `agent.name: "Zic_windows" and data.win.system.eventID: 4624` |
| Failed logons | archives | `agent.name: "Zic_windows" and data.win.system.eventID: 4625` |
| Process creation auditing | archives | `agent.name: "Zic_windows" and data.win.system.eventID: 4688` |
| PowerShell script blocks | archives | `agent.name: "Zic_windows" and data.win.system.eventID: 4104` |
| Defender events | archives | `agent.name: "Zic_windows" and data.win.system.channel: "Microsoft-Windows-Windows Defender/Operational"` |
| Alert 92213 | alerts | `rule.id: 92213` |
| Authentication failures | alerts | `rule.groups: (authentication_failed or authentication_failures)` |
| Ubuntu manager host | archives | `agent.id: "000"` |
| Kali endpoint | archives | `agent.id: "002"` |

Each query is kept as a named Discover search, for example:

`Baseline - Process creation`

The queries are used with the relevant time range applied.

## 5. Log Analysis (A): Normal Behaviour

On this machine, normal is a daily rhythm of short start-up bursts (about 10:00 and 22:30), steady background activity from about 12:00 to 19:00, silence when the machine is off, and only low-severity alerts.

### 5.1 Volume and Daily Rhythm

There were 4,164 Sysmon events during the observed period.

Activity patterns:

| Time (WAT) | Observed Activity |
|---|---|
| 01:30–03:00 | Setup activity |
| 10:00–10:30 | About 500 events |
| 12:00–19:00 | Between 50 and 200 events per 30-minute bucket |
| 22:30–23:00 | Largest burst, about 1,500 events |
| 03:30–09:30 | No events received |
| 19:00–22:30 | No events received |

I read the empty periods as the machine being off or asleep and the two bursts as start-up activity.

The dashboard summary for the previous 24 hours, captured at 00:45 on 15 October, showed:

- 1,134 alerts.
- No alerts at level 12 or above.
- 1 authentication failure.
- 592 authentication successes.

Level 3 alerts dominate, and the MITRE view is mostly Valid Accounts, which comes from logon events.

The large spike at about 13:00 on 14 October most likely reflects the first deployment work that day, when agents enrol and run their first inventory, configuration and file-integrity scans, which produce many alerts at once.

### 5.2 Alerts That Are Normal

The routine rules are all level 3 and come from Zic_windows, Ubuntu and Kali, so each host has a recognisable low-level pattern.

| Rule ID | Description | Level | Seen On |
|---|---|---:|---|
| 60106 | Windows Logon Success | 3 | Zic_windows |
| 5402 | Successful sudo to ROOT executed | 3 | Ubuntu |
| 5501 | PAM: Login session opened | 3 | Ubuntu, Kali |
| 5502 | PAM: Login session closed | 3 | Ubuntu |
| 92213 | Executable file dropped in folder commonly used by malware | 15 | Zic_windows |

### 5.3 Logons

A Security event 4624 on Zic_windows shows a successful logon by SYSTEM:

- SID: `S-1-5-18`
- Logon ID: `0x3e7`
- Channel: Security

SYSTEM logons are Windows services starting sessions, the usual source of authentication successes on a Windows machine, so they are expected.

Interactive sign-ins by my own account, `user`, are expected at the start of each session (about 10:00 and 22:30 on 15 October).

Any other account name appearing here would be new.

### 5.4 Sysmon Telemetry by Event Type

Over the first day, four event types were sampled.

| Sysmon Event | Meaning | Count | Typical Content Seen |
|---|---|---:|---|
| 1 | Process creation | 157 | net.exe restarting the HP Audio Analytics service, sdbinst.exe |
| 11 | File created | 275 | Windows Update files written by svchost.exe, PowerShell's temporary policy-test file |
| 13 | Registry value set | 48 | services.exe setting ImagePath values for per-user services |
| 22 | DNS query | 470 | WhatsApp, Edge and Windows Search lookups |

#### Process Creation (Sysmon Event 1)

There were 157 events in bursts at about 01:30, 10:15, 13:30 and 22:30.

The newest rows are `net.exe` launched from:

```cmd
cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"
```

This is followed by `sdbinst.exe`, all at 22:55.

These are routine Windows and OEM maintenance activities, not user activity.

#### File Creation (Sysmon Event 11)

There were 275 events, spiking to about 150 at 22:30 with the start-up burst.

Most are Windows Update activities: `svchost.exe` writing files such as `turbocontainer.dll` under:

`C:\Windows\SoftwareDistribution\Download`

The rest is the PowerShell policy-test file:

`__PSScriptPolicyTest_*.ps1`

in Temp, which triggers the alert discussed in Section 6.1.

A trusted writer in a known folder is normal; an unfamiliar process, or an executable in Temp, would not be.

#### Registry Value Set (Sysmon Event 13)

There were 48 events in two bursts, about 10:00 and 22:30, matching the start-up bursts.

`services.exe` writes `ImagePath` under:

`HKLM\System\CurrentControlSet\Services`

for per-user services:

- WpnUserService
- webthreatdefusersvc
- UserDataSvc

Windows creates these at each sign-in.

Sysmon tags them T1031 and T1050 because malicious services write the same value.

The writer, `services.exe`, at start-up is what makes them benign here.

The tags also show the SwiftOnSecurity configuration is active.

#### DNS Queries (Sysmon Event 22)

There were 470 queries, peaking at about 120 near 17:30 and 130 at 22:30.

The names match installed software:

- `pps.whatsapp.net` (WhatsApp)
- `footprintdns.com` names from SearchHost.exe
- Edge lookups

Nothing unfamiliar stands out.

Sorting by:

`data.win.eventdata.queryName`

lists the top domains for the 17:30 peak.

### 5.5 Linux Hosts and Built-in Modules

Normal on the Linux hosts is a steady trickle of level 3 events:

- PAM sessions opening and closing (rules 5501 and 5502) on Ubuntu and Kali.
- Successful sudo to root (5402) on Ubuntu.

Failed SSH logins, new users or file changes there would stand out against that.

Sysmon event 3 (network connections) was not sampled; DNS queries serve as the network view.

| Module | What Normal Looks Like | How a Change Would Show |
|---|---|---|
| File Integrity Monitoring | Few changes to monitored files outside updates and my own edits | A change under a system folder or a start-up registry key |
| Configuration Assessment | A stable pass and fail count per host | A lower score or a newly failing check |
| Vulnerability Detection | A fixed set of known CVEs in installed software | A new critical CVE after installing software |

## 6. Log Analysis (B): Key Observations

The only critical alert in the window, rule 92213 at level 15, is a false positive caused by PowerShell itself.

Everything else seen was routine maintenance.

### 6.1 Rule 92213: Executable File Dropped in a Folder Commonly Used by Malware

| Field | Value |
|---|---|
| Rule | 92213, level 15, groups sysmon, sysmon_eid11_detections, windows |
| MITRE | T1105 (Ingress Tool Transfer) |
| Trigger | Sysmon event 11: `C:\Users\user\AppData\Local\Temp\__PSScriptPolicyTest_4iutzlic.qvf.ps1` created |
| Process and user | `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe`, `ZIC-PC\user` |
| Time | 15 October 2026, 01:56:21 WAT |
| Verdict | False positive |

The table above comes from the alert's Sysmon event 11 and rule fields.

The creating process is the genuine Windows PowerShell binary, run by my own account, and the rule fires on where a file lands, not on what it does, so it cannot tell this file from malware.

**Why it is benign**

PowerShell drops a short-lived test script with this name at start-up to check the script execution policy, then deletes it.

The alert came at 01:56, while I was running PowerShell to install Sysmon and enable logging.

The same filename pattern appeared again at 22:56 WAT:

`__PSScriptPolicyTest_wsokxzyo.hff.ps1`

The rule matches the pattern rather than one file, so that occurrence is expected to raise the same alert.

The 24-hour overview showed one critical alert at 02:17, which is the first occurrence.

**What would change my mind**

- A different creating process, such as an Office app, cmd.exe from a document, or a binary in Temp.
- A different filename.
- The file appearing at an hour when I was not using PowerShell.

**Tuning recommendation**

Not applied, so the evidence stays in the baseline.

In production I would add a child rule of 92213 at level 0 that matches this filename pattern when the image is `powershell.exe`, so real drops in Temp still alert.

### 6.2 HP Audio Analytics Service Restarts

Sysmon event 1 at 12:56 on 15 October shows `net.exe` and `net1.exe` run from:

```cmd
cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"
```

The same command recurs at 22:55.

It is the laptop's HP OEM software restarting an existing service, so I treat it as normal.

A different parent process or an unknown service name would be worth investigating.

### 6.3 Authentication Failure

The dashboard counted:

- 1 authentication failure.
- 592 authentication successes.

The failure rate is about 0.2%.

One isolated failure is consistent with a mistyped password or a service retrying a logon, and it is not the repeated-failure pattern that indicates guessing.

The Authentication failures query in Section 4 lists the event with its agent, user and time.

### 6.4 Noisy Rules

- **92213** is the loudest by severity but fires rarely. It is a tuning candidate, not a threat.
- **60106 (Windows Logon Success, level 3)** is the most frequent routine alert because services log on constantly. It is background noise to filter in dashboards, not to suppress.

### 6.5 Controlled Test Events

Test activity must be kept out of the baseline window, so these actions run after it ends.

Each one is generated in my own lab, then found in Wazuh by its time.

The last two columns record what was actually observed.

| Activity | How It Is Generated | Expected Event | Expected Wazuh Detection | Observed Time (WAT) | Observed Rule ID |
|---|---|---|---|---|---|
| 3 to 5 failed Windows logons | `net use \\localhost\c$ /user:labuser1 wrongpassword`, repeated | 4625 | Logon failure rule (60122), then a multiple-failures rule | To fill | To fill |
| Create then delete a local user | `net user labuser1 <password> /add`, then `/delete` | 4720, 4726 | User account created rule (60109) | To fill | To fill |
| A few PowerShell commands | `whoami`, `Get-Process` | 4104 | Script block events, searchable by event ID | To fill | To fill |
| Failed SSH logins | `ssh fisayo@localhost` with a wrong password, 3 to 4 times | Auth log failures | SSH and PAM authentication failure rules | To fill | To fill |
| sudo command | `sudo whoami` | Auth log entry | 5402 | To fill | To fill |

## 7. Log Analysis (C): Visibility Gaps

The biggest gaps are time-based: the SIEM only sees what happens while the machine and the manager are on.

The rest are about what was not collected.

| Gap | Evidence | Risk | Fix |
|---|---|---|---|
| Telemetry stops when the machine is off or asleep | No Sysmon events about 03:30 to 09:30 and 19:00 to 22:30 on 15 October; no archive index for 13 October | Activity in these periods is invisible, and an outage looks the same as a quiet night | Keep an outage log, confirm the disconnection alert fires (10-minute timeout), and keep the manager always on |
| Sysmon, 4688 and 4104 are recent | Sysmon's first event is 15 October 01:56; earlier data has only default Windows channels | No process, file, registry or DNS history before that time | Roll the same logging out before an endpoint is needed for investigations |
| Archive history is intermittent | 11 daily indices between 4 August and 15 October | Weak long-term baseline | Run the manager continuously and set index retention deliberately |
| Very short baseline | About one day | No weekday against weekend pattern, and rare scheduled tasks are missed | Extend to at least one week |
| Setup activity inside the baseline | Alert 92213 and Sysmon bursts at 01:30 to 03:00 | Normal behaviour is slightly overstated | Start the window after setup, or filter the setup hours out |
| Manager host cannot run an agent | dpkg conflict; agent 000 missing from the Agents table | The manager can be missed in agent-health checks | Check 000 with `agent_control -l`, or add a separate Ubuntu endpoint |
| Mixed clocks across hosts | Kali reports CDT, the dashboard shows WAT | Mistakes when lining up events from different hosts | Use Wazuh's timestamp, and set one timezone on every host |
| Archive fields flagged in Discover | `data.win.eventdata.*` fields show a warning icon in the `wazuh-archives-*` field list | Filtering and charting on those fields may be unreliable | Refresh the index pattern's field list |
| Endpoint disk exhaustion | Kali's root disk reached 100% and the system dropped into rescue mode, per the lab notes | No agent logging is possible while the host is down, and a full disk can stop logging silently | Alert on disk space and keep 20% free |
| Some sources not yet seen in Wazuh | Events from PowerShell (4104), process auditing (4688) and Defender are configured but not shown in this report | Configured does not mean collecting | Run the matching queries in Section 4 after each action that should produce them |
| No network or cloud view | Only endpoint and host logs are collected | Traffic, firewall, router, email and browser activity are not seen | Add firewall or DNS logs, and import packet captures if needed |

## 8. Challenges Faced

### 8.1 Kali on a Different Subnet

Kali got a different 192.168.x.x range although all VMs were bridged.

A hard-coded static eth0 block in:

`/etc/network/interfaces`

using `192.168.1.10` left NetworkManager reporting eth0 as unmanaged, so DHCP and `nmcli` changes did nothing.

Switching to DHCP and restarting networking fixed it.

### 8.2 SSH to Kali Refused

Kali has no SSH server by default.

Installing and enabling `openssh-server` fixed it.

### 8.3 No Agent on the Manager Host

`dpkg` refuses `wazuh-agent` alongside `wazuh-manager`, so Ubuntu is monitored as built-in agent 000, checked with:

```bash
agent_control -l
```

### 8.4 Two Names for the Windows Endpoint

The host is `ZIC-PC` but the agent is `Zic_windows`, so queries filter on `agent.name`.

### 8.5 Setup Noise

Sysmon, PowerShell and Defender data only arrived after `localfile` entries were added and the agent restarted.

That setup caused the rule 92213 false positive and the early Sysmon bursts.

### 8.6 Clocks, Uptime and Disk

Kali runs on US Central time while the dashboard displays WAT, so I compared Wazuh's own recorded timestamps rather than each host's local clock.

The Windows laptop and manager were not always on, leaving gaps and a missing 13 October archive index.

Kali's root disk hit 100% and dropped it into rescue mode, stopping logging.

### 8.7 Evidence Retention

The baseline data has since aged out of the dashboard, so Sections 5.4 and 6 rest on the Section 4 queries and the values observed at the time.

## 9. Conclusion

Wazuh 4.12.0 is working end to end across three hosts, and one day of archived telemetry gives a usable first picture of normal behaviour: low-severity logon and PAM alerts, start-up bursts, and routine OEM and Windows Update activity.

The one critical alert was a PowerShell false positive.

The baseline is only useful if changes from it would be noticed.

These are the changes I would investigate:

| If I Saw This Change | I Would Investigate Because |
|---|---|
| Any alert at level 12 or above (baseline: 0) | Nothing in normal use reaches that severity |
| Several 4625 failures, then a 4624 success (baseline: 1 failure) | It is the pattern of a password-guessing attack |
| An executable or script dropped in Temp by anything other than powershell.exe | It matches rule 92213 for a real reason |
| `net stop` or `net start` of a service from an unexpected parent | Only the HP service restart is normal here |
| Registry ImagePath changes by a process other than services.exe | Possible service persistence |
| DNS lookups from a process other than WhatsApp, Edge or Search | Possible unknown software or beaconing |
| Logons by accounts other than SYSTEM and user, or at odd hours | Possible unauthorised access |
| Zic_windows, Kali or the manager silent outside known off periods | Agent stopped, host down, or logging tampered with |

Two lessons stand out.

Visibility depends as much on uptime and enabled logging as on the SIEM itself, because the largest gaps were periods when nothing was running or nothing was configured.

The first gap I would close is the history gap: keep the manager running continuously, and enable Sysmon and command-line logging on every endpoint from day one.

## Appendix A: Outage Log

Record every shutdown, sleep, manager restart or agent disconnect during the baseline.

| Date and Time (WAT) | Event | Impact on Telemetry |
|---|---|---|
| 13 October 2026 | No archive index exists | No events stored for that day |
| 15 October, about 03:30 to 09:30 | No Sysmon events from Zic_windows | Machine off or asleep (inferred from the gap) |
| 15 October, about 19:00 to 22:30 | No Sysmon events from Zic_windows | Machine off or asleep (inferred from the gap) |
