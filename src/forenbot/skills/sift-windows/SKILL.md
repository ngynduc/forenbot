---
name: sift-windows
description: Investigate event logs, registry hives, execution traces and shortcuts.
---

| Question | First source and parser | What to print and correlate |
| --- | --- | --- |
| Which account performed an action on a host? | Use Evtx.Evtx or evtx_dump.py on the relevant channel. Filter by provider, event ID and time. | Channel, EventRecordID, UTC time, computer, account and the event fields describing the action. Correlate logon IDs within the same host. |
| Was a program run? | Use sccainfo or pyscca on its .pf file. Use lnkinfo for a shortcut. | Executable, run count and available last-run times. A referenced DLL or shortcut target alone establishes a reference only. |
| Which configuration or service changed? | Use reglookup, Registry or dfwinreg on the specific hive. For SYSTEM resolve Select/Current before reading ControlSet keys. | Hive path, key, value and key last-write time. Join service names to service events and image paths. |
| Which file moved or disappeared? | Match Recycle Bin metadata to its data file by suffix. For a disk image use the filesystem offset and inode with fls and istat. | Source volume, original path, record ID and timestamp semantics. Match against another artifact before attributing the action to a user. |

For EVTX a small Python query can iterate records with
`with Evtx.Evtx(path) as log:` after `from Evtx import Evtx`.
Read named XML fields and preserve record numbers. Use inventory to select the
actual file. For extracted triage trees use the collected artifacts directly.
