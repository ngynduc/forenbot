---
name: windows-artifacts
description: Find and correlate Windows host artifacts (event logs, registry, execution traces, NTFS, user activity, persistence). Use for any question about a Windows disk image or triage collection.
---

# Windows artifacts

Follow `dfir-investigation` for method and citation. This skill maps a
question to the artifacts that answer it. See
[references/artifact-map.md](references/artifact-map.md) for paths, event IDs
and parser commands.

## Orient first

1. Locate the system volume. For a disk image, find the partition offset with
   `mmls` and list files with `fls -r -o <offset>`; for a triage collection,
   use the collected tree directly.
2. Read `SYSTEM\Select\Current` and use that ControlSet. Read the time zone
   from `ControlSet00N\Control\TimeZoneInformation` and the host name from
   `ControlSet00N\Control\ComputerName\ComputerName`.
3. Map user SIDs to profiles from `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
   and accounts from the SAM hive.

## Question → first source

| Question | First source | Corroborate with |
| --- | --- | --- |
| Who logged on, from where, how? | Security.evtx 4624/4625/4634/4648/4672 (logon type, source IP, logon ID) | RDP logs (TerminalServices-*), 4778/4779, user hive last-write times |
| Was a program executed? | Prefetch (`.pf`, run count, last 8 run times), Security 4688, Sysmon 1 | Amcache.hve, ShimCache (presence only), BAM/DAM, UserAssist, SRUM |
| What was installed or configured to persist? | System 7045 / Security 4697 (services), `Services` key, Run/RunOnce keys, scheduled tasks (`Windows\System32\Tasks`, 4698), WMI subscriptions (`OBJECTS.DATA`) | Driver files on disk, service image path hash, first-run evidence |
| What did a script or command do? | PowerShell 4103/4104 (script block), console history `ConsoleHost_history.txt`, 4688 with command line | Sysmon 1/3/11, prefetch for the interpreter |
| Which files were created, renamed, deleted? | `$MFT`, `$UsnJrnl:$J`, `$LogFile` | Recycle Bin `$I`/`$R` pairs, LNK and Jump Lists, shellbags |
| What did the user open or browse? | LNK files, Jump Lists, RecentDocs, shellbags, browser history DBs | Office MRU, typed paths, prefetch of the viewer |
| What connected to the network? | Sysmon 3, Windows Firewall log, SRUM network usage, RDP/SMB logs | DNS client cache in memory, proxy logs |
| Were logs or traces cleared? | Security 1102, System 104, gaps in EventRecordID | USN entries for `.evtx`, prefetch for `wevtutil` |
| Which USB devices were attached? | `SYSTEM\...\Enum\USBSTOR`, `MountedDevices`, `setupapi.dev.log` | Partition/Diagnostic 1006, user `MountPoints2` |

## Rules of thumb

- Presence is not execution. ShimCache and a referenced DLL show that a file
  existed or was looked at; prefetch, 4688, Sysmon 1 or Amcache execution data
  show that it ran.
- Join on stable identifiers: logon ID within one host, process GUID in Sysmon,
  MFT record + sequence number, service name to image path.
- Keep the `EventRecordID`, channel, computer and UTC `TimeCreated` for every
  event you cite. Check record-ID gaps before claiming absence.
- Read a hive with its transaction logs (`.LOG1`/`.LOG2`) when it is dirty,
  or recent changes may be missing.
- For EVTX in Python: `from Evtx.Evtx import Evtx` then
  `with Evtx(path) as log: for record in log.records(): ...` and read named
  fields from `record.xml()`. `evtx_dump` / `EvtxECmd` work too.
