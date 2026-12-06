# Windows artifact map

Paths are relative to the system volume root. `%USER%` is
`Users\<name>`. Parsers listed are common open-source options; use whichever
is installed.

## Event logs (`Windows\System32\winevt\Logs`)

| Channel | IDs | Meaning |
| --- | --- | --- |
| Security | 4624 / 4625 | Logon success / failure. Read `LogonType` (2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 9 new credentials, 10 remote interactive, 11 cached), `TargetUserName`, `IpAddress`, `TargetLogonId`. |
| Security | 4634 / 4647 | Logoff (join on logon ID). |
| Security | 4648 | Logon with explicit credentials (runas, lateral movement). |
| Security | 4672 | Special privileges assigned to a new logon. |
| Security | 4688 / 4689 | Process created / exited (command line only if auditing enabled). |
| Security | 4697 | Service installed. |
| Security | 4698–4702 | Scheduled task created / deleted / enabled / disabled / updated. |
| Security | 4720, 4722, 4724, 4728, 4732, 4756 | Account created, enabled, password reset, added to group. |
| Security | 4768 / 4769 / 4771 / 4776 | Kerberos TGT / service ticket / pre-auth failure, NTLM validation. |
| Security | 5140 / 5145 | Network share accessed / object checked. |
| Security | 1102 | Security log cleared. |
| System | 7045 | Service installed (image path, start type, account). |
| System | 7034 / 7036 / 7040 | Service crashed / state change / start type change. |
| System | 104 | Event log cleared. |
| System | 6005 / 6006 / 6008 | Event log service start / stop / unexpected shutdown. |
| Microsoft-Windows-PowerShell/Operational | 4103 / 4104 | Module logging / script block (may be split across records; reassemble by `ScriptBlockId`). |
| Windows PowerShell | 400 / 403 / 600 | Engine start / stop, provider start (host application line). |
| Microsoft-Windows-Sysmon/Operational | 1, 3, 7, 8, 10, 11, 12–14, 22 | Process create, network connect, image load, remote thread, process access, file create, registry, DNS query. |
| Microsoft-Windows-TaskScheduler/Operational | 106, 140, 141, 200, 201 | Task registered / updated / deleted / action started / completed. |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 21, 22, 24, 25 | RDP session logon, shell start, disconnect, reconnect. |
| Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational | 1149 | RDP network authentication succeeded (source IP). |
| Microsoft-Windows-WMI-Activity/Operational | 5857–5861 | WMI provider load, permanent event consumer. |
| Microsoft-Windows-Windows Defender/Operational | 1116, 1117, 5001 | Detection, action taken, real-time protection disabled. |
| Microsoft-Windows-Bits-Client/Operational | 3, 59, 60 | BITS job created / transfer started / stopped. |

Parsers: `python-evtx` (`Evtx`), `evtx_dump` (omerbenamram/evtx), `EvtxECmd`,
`chainsaw`, `hayabusa` for rule-based sweeps.

## Registry

| Hive | File | Keys of interest |
| --- | --- | --- |
| SYSTEM | `Windows\System32\config\SYSTEM` | `Select`, `ControlSet00N\Services`, `Control\TimeZoneInformation`, `Control\ComputerName`, `Control\Session Manager\AppCompatCache` (ShimCache), `Services\bam\State\UserSettings` (BAM), `Enum\USBSTOR`, `MountedDevices` |
| SOFTWARE | `...\config\SOFTWARE` | `Microsoft\Windows\CurrentVersion\Run*`, `Microsoft\Windows NT\CurrentVersion\Winlogon`, `...\Image File Execution Options`, `ProfileList`, `Uninstall`, `Schedule\TaskCache` |
| SAM | `...\config\SAM` | `Domains\Account\Users` (RID, last logon, password set, logon count) |
| SECURITY | `...\config\SECURITY` | LSA secrets, cached domain logons (presence only) |
| NTUSER.DAT | `%USER%\NTUSER.DAT` | `Software\Microsoft\Windows\CurrentVersion\Run*`, `Explorer\UserAssist` (ROT13), `Explorer\RecentDocs`, `Explorer\RunMRU`, `Explorer\TypedPaths`, `Explorer\MountPoints2`, `Explorer\ComDlg32` |
| UsrClass.dat | `%USER%\AppData\Local\Microsoft\Windows\UsrClass.dat` | Shellbags (`Local Settings\Software\Microsoft\Windows\Shell\BagMRU`) |
| Amcache | `Windows\AppCompat\Programs\Amcache.hve` | `Root\InventoryApplicationFile` (path, SHA-1 of first 30 MB, link date) |

Parsers: `regipy`, `python-registry`, `reglookup`, `RECmd`/`RegistryExplorer`,
`AppCompatCacheParser`, `AmcacheParser`, `dfwinreg`.

## Execution and file activity

| Artifact | Path | Notes |
| --- | --- | --- |
| Prefetch | `Windows\Prefetch\*.pf` | Run count, up to 8 last-run times (Win8+), files referenced. Compressed (MAM) on Win10+. Parsers: `pyscca`/`sccainfo`, `PECmd`. |
| SRUM | `Windows\System32\sru\SRUDB.dat` | Per-app network bytes and resource use per hour. Parser: `srum-dump`, `SrumECmd`. |
| LNK | `%USER%\AppData\Roaming\Microsoft\Windows\Recent\*.lnk` | Target path, MAC times of target, volume serial, machine ID. Parser: `lnkinfo`/`pylnk`, `LECmd`. |
| Jump Lists | `...\Recent\AutomaticDestinations`, `CustomDestinations` | Per-app recent files. Parser: `JLECmd`, `olefile` + LNK parsing. |
| Recycle Bin | `$Recycle.Bin\<SID>\$I*` / `$R*` | `$I` holds original path, size, deletion time; pair with `$R` by suffix. |
| MFT | `$MFT` | `$SI` vs `$FN` times, resident data, sequence numbers. Parser: `analyzeMFT`, `MFTECmd`, `istat`. |
| USN journal | `$Extend\$UsnJrnl:$J` | Create / rename / delete reasons with timestamps. Parser: `MFTECmd`, `usn.py`. |
| Scheduled tasks | `Windows\System32\Tasks\**` | XML: author, triggers, action command line. |
| WMI repository | `Windows\System32\wbem\Repository\OBJECTS.DATA` | Event filters, consumers, bindings. Parser: `PyWMIPersistenceFinder`, `flare-wmi`. |
| PowerShell history | `%USER%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | Plain text, no timestamps; date by file times. |
| Browser | Chromium `History` (SQLite, WebKit epoch µs), Firefox `places.sqlite` (PRTime µs) | Downloads, visits, search terms. |

## Disk images with The Sleuth Kit

```bash
mmls image.E01                       # partition table, start sectors
fsstat -o <start> image.E01          # filesystem type, cluster size
fls -r -p -o <start> image.E01       # recursive listing with paths
istat -o <start> image.E01 <inode>   # MFT entry, $SI/$FN times, data runs
icat -o <start> image.E01 <inode> > copy.bin
```

Export a hive or log with `icat` into the working directory and parse the copy.
