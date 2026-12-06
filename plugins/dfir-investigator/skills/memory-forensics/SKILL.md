---
name: memory-forensics
description: Analyze a RAM capture, hibernation file or crash dump with Volatility 3 to find processes, network connections, injected code and in-memory artifacts. Use when the evidence includes a memory image.
---

# Memory forensics

Follow `dfir-investigation` for method and citation. Commands use Volatility 3
(`vol`); adapt to MemProcFS or Volatility 2 if that is what is installed.

## Orient first

1. Identify the OS and build: `vol -f mem.raw windows.info` (or
   `banners.Banners` for Linux, then make sure a matching symbol table exists).
2. Record the capture time from `windows.info` (`SystemTime`) and use it to
   bound every "currently running" statement.

## Question → plugin

| Question | Windows plugin(s) | Notes |
| --- | --- | --- |
| Which processes ran, and who spawned whom? | `windows.pslist`, `windows.pstree`, `windows.psscan` | `psscan` finds unlinked or exited processes that `pslist` misses. |
| With what command line and from where? | `windows.cmdline`, `windows.dlllist`, `windows.envars` | Compare image path to the expected location for that name. |
| Which network connections existed? | `windows.netscan`, `windows.netstat` | Owner PID, local and remote endpoints, state, creation time. |
| Is there injected or unbacked code? | `windows.malfind`, `windows.vadinfo`, `windows.ldrmodules` | RWX private regions with a PE header or shellcode; dump with `--dump`. |
| Which handles, mutexes, files? | `windows.handles --pid N`, `windows.filescan`, `windows.dumpfiles` | Mutex names are useful IOCs. |
| Services and drivers? | `windows.svcscan`, `windows.modules`, `windows.modscan`, `windows.driverscan`, `windows.ssdt` | Unsigned or oddly located drivers, hooked SSDT entries. |
| Registry in memory? | `windows.registry.hivelist`, `windows.registry.printkey --key ...`, `windows.registry.userassist` | Volatile keys that are not on disk. |
| Credentials material present? | `windows.hashdump`, `windows.lsadump`, `windows.cachedump` | Report presence; never use recovered credentials. |
| Console history? | `windows.cmdscan`, `windows.consoles` (when available) | |
| Linux | `linux.pslist`, `linux.pstree`, `linux.bash`, `linux.sockstat`, `linux.malfind`, `linux.lsmod`, `linux.check_syscall` | Requires a symbol table matching the kernel. |

## Rules of thumb

- Cite the plugin, the PID and the virtual address or offset for each claim.
- Dumped regions and files go to the working directory; hash them and hand
  them to `file-triage` or `malware-reverse-engineering`.
- A string found in a process's memory shows it was present, not that the
  process used it. Tie it to a structure (handle, connection, VAD, module).
- `strings` over the whole image is a lead finder only; confirm hits with a
  plugin that gives context.
