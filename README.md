# Splunk Attack Detection Lab

**Status: in progress** — week 1 of a 2-week build. Last updated 2026-12-18.

An isolated home SOC lab: a Windows 11 VM instrumented with Sysmon, PowerShell script-block logging and
Windows audit policy, forwarding logs to Splunk Enterprise. I execute a MITRE ATT&CK-mapped attack chain
and write SPL detections for each step, measuring false positives against a baseline.

This README is a living document — it will grow as the lab is finished.

---

## Lab architecture

```
              ┌─────────────────────────────┐
              │     SPLUNK (host) :8000     │
              │     index: endpoint         │
              └──────────────▲──────────────┘
                             │ UF → 9997
        ┌────────────────────┴────────────────────┐
        │        host-only network 192.168.56.0/24│
        └────────────────────┬────────────────────┘
                             │
               ┌─────────────▼─────────────┐
               │        WIN-VICTIM          │
               │ Windows 11 (VM)            │
               │ Sysmon · Security · System │
               │ PowerShell · auditpol · UF │
               └───────────────────────────┘
```

Techniques are executed inside WIN-VICTIM itself — no attacker VM. Only one VM, no internet on the
host-only network, no external attacker box. This is a first lab, so the scope is deliberately small — it
is about telemetry and detection quality, not infrastructure.

## Telemetry

| Channel | Sourcetype |
|---|---|
| Sysmon (SwiftOnSecurity config) | `WinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Security | `WinEventLog:Security` |
| System | `WinEventLog:System` |
| PowerShell Operational | `WinEventLog:Microsoft-Windows-PowerShell/Operational` |

On the VM: Sysmon with the SwiftOnSecurity config, PowerShell script-block logging enabled, and advanced
audit policy set with `auditpol` (logon, account management, security state change, process creation).
The Universal Forwarder sends all four channels to Splunk on port 9997.

## Baseline

Collected **2026-12-17, 11:55–16:55** (America/New_York; 16:55–21:55 UTC) — 5 hours. Normal activity only:
real desktop use plus `benign-activity.ps1` (apps, file operations, routine commands) with idle time in
between. No attack techniques were run in this window.

**7,534 events:**

| Sourcetype | Events |
|---|---:|
| Sysmon | 3,787 |
| Security | 3,488 |
| System | 187 |
| PowerShell | 72 |

![Baseline dashboard]
<img width="2026" height="1118" alt="baseline-dashboard-2026-12-17" src="https://github.com/user-attachments/assets/a6be6817-a8c2-493b-b029-35cef4e284eb" />


Every detection below was run against this window; the matches are listed as baseline matches.

## Attack simulation

| # | ATT&CK | Technique | How it was simulated | Status |
|---|---|---|---|---|
| 1 | T1059.001 | PowerShell encoded command | base64-encoded command executed with `powershell -EncodedCommand` | done |
| 2 | T1547.001 | Registry Run key persistence | `reg add HKCU\...\CurrentVersion\Run /v Updater ...` | done |
| 3 | T1105 | Ingress tool transfer | `certutil -urlcache -f http://<host>:8080/payload.txt ...` | done (Defender disabled, see notes) |
| 4 | T1053.005 | Scheduled task | `schtasks /create /tn WindowsUpdateCheck ...` | validation pending |
| 5 | T1136.001 | Local account creation | `net user ... /add` + add to Administrators | validation pending |
| 6 | T1070.001 | Clear Security event log | `wevtutil cl Security` | not run yet |

The exact commands will be recorded in the incident report (in progress). The detection SPL is below.

## Detections

Baseline matches were measured over the window above. "Validated" means the detection returned the attack
event after the technique was run.

| ID | ATT&CK | Detection | Baseline matches | Status |
|---|---|---|---:|---|
| DET-001 | T1059.001 | Encoded / download-cradle PowerShell | 0 | validated |
| DET-002 | T1547.001 | Run key written | 5 | **false positives — tuning** |
| DET-003 | T1105 | certutil download | 0 | validated (after Defender disabled) |
| DET-004 | T1053.005 | Scheduled task created from shell | 0 | rule written, validation pending |
| DET-005 | T1136.001 | Local account created / added to Administrators | 0 | rule written, validation pending |
| DET-006 | T1070.001 | Security log cleared | — | not written yet |

<details>
<summary>Detection rules (SPL)</summary>

```spl
# DET-001 — T1059.001 encoded PowerShell
index=endpoint EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| where match(CommandLine, "(?i)-enc(odedcommand)?\s|frombase64string|downloadstring|-w(indowstyle)?\s+hidden")
| table _time, host, User, ParentImage, CommandLine

# DET-002 — T1547.001 Run key
index=endpoint EventCode=13 TargetObject="*\\CurrentVersion\\Run*"
| table _time, host, User, Image, TargetObject, Details

# DET-003 — T1105 certutil download
index=endpoint EventCode=1 Image="*\\certutil.exe"
| where match(CommandLine, "(?i)urlcache|split|decode")
| table _time, host, User, CommandLine, ParentImage

# DET-004 — T1053.005 scheduled task
index=endpoint EventCode=1 Image="*\\schtasks.exe"
| where match(CommandLine, "(?i)/create")
| table _time, host, User, CommandLine

# DET-005 — T1136.001 local account
index=endpoint (EventCode=4720 OR EventCode=4732)
| table _time, host, EventCode, TargetUserName, SubjectUserName, Message
```

</details>

## False positives and tuning

**DET-002 (Run key) produced 5 baseline matches — all benign:**

- 4 × `msedge.exe` writing `MicrosoftEdgeAutoLaunch_*` (Edge auto-launch)
- 1 × Lightshot installer (`setup-lightshot-...tmp`) writing its own Run entry

Both are legitimate auto-start writes. The detector currently has no allowlist, so it will fire on every
normal auto-start update. Next step: exclude known vendor auto-start writers and re-measure the baseline.
This is the rule I'm using to show that tuning is part of detection engineering, not an afterthought.

All other detections had 0 baseline matches.

## Notes and challenges

- **Started over because of XML.** My first attempt forwarded Windows events with `renderXml = true`.
  They indexed as `XmlWinEventLog:*` and Splunk's fields weren't extracted, so `EventCode=...`,
  `Image=...`, `CommandLine=...` matched nothing. I changed the forwarder to the default rendered format
  (`WinEventLog:*`), re-collected the baseline, and re-ran the techniques. Lesson: verify field extraction
  on day 1, before collecting data.
- **Windows Defender blocked certutil.** The T1105 download was stopped by Defender, so for the exercise I
  disabled real-time protection and ran it again. That's a lab-only change; in a real environment the
  Defender alert itself is another detection source.
- **PowerShell script-block logging** (4104) captured the decoded commands even when the command line was
  encoded — a good reminder that process-creation logs and script-block logs answer different questions.

## How to reproduce

1. Build an isolated Windows 11 VM on a host-only network and install Splunk Enterprise.
2. In the VM: install Sysmon (SwiftOnSecurity config), enable PowerShell script-block logging, set the
   audit policy, install the Splunk Universal Forwarder (do **not** set `renderXml = true`).
3. Collect a baseline of normal activity (a few hours), then run the six techniques.
4. Run the detections, record baseline matches and tune the noisy ones.

A detailed build guide and the full incident report are coming in a later update.

## Roadmap

- [x] Lab + host-only network
- [x] Sysmon / Security / System / PowerShell telemetry
- [x] Baseline (5 h, 7,534 events)
- [x] DET-001–DET-005 written
- [ ] DET-002 tuned (allowlist legitimate auto-start writers)
- [ ] DET-004, DET-005 validated

- [ ] Dashboard (events/day by sourcetype + detection-hits table)
- [ ] Alerts for the top 2–3 detections
- [ ] Incident report + full evidence pack
- [ ] Week 2: malware analysis lab

## Scope and limitations

- One Windows VM; techniques are run locally, so there is no external attacker host and no lateral movement.
- No Active Directory, no proxy/DNS logs, no EDR.
- Defender was disabled for technique 3 — a lab simplification, noted above.
- The baseline is 5 hours of one host's activity, not an enterprise baseline.

## Disclaimer

All activity here was performed in a private, isolated lab on systems I own. No real malware was executed
and nothing here should be run outside an isolated environment.

## Skills

Splunk SPL · Sysmon · Windows event logging · PowerShell script-block logging · Windows audit policy ·
MITRE ATT&CK · detection engineering · false-positive tuning · incident documentation (in progress)
