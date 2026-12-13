# Memory Forensics with Volatility 3 (MemLabs Lab 1)

A first-pass analysis covering system identification, processes, command lines, network connections and injected code. The contents of the archive in finding 2 were not examined.

## Scenario

A training Windows memory dump from [MemLabs](https://github.com/stuxnet999/MemLabs), Lab 1. The aim is to work out what was happening on the machine when the snapshot was taken.

## Tools

- Volatility 3 (Framework 2.28.2)
- Ubuntu on Windows (WSL)

## System identification

The memory dump is from a 64-bit Windows 7 Service Pack 1 desktop, captured on 11 December 2019 at 14:38:00 UTC.

| Fact | Value | `windows.info` field |
|---|---|---|
| Operating system | Windows 7 SP1 (build 7601) | `NTBuildLab`, `NtMajorVersion`, `NtMinorVersion` |
| Architecture | 64-bit | `Is64Bit` |
| Type | Desktop (workstation) | `NtProductType` |
| Processors | 1 | `KeNumberProcessors` |
| Capture time | 2019-12-11 14:38:00 UTC | `SystemTime` |

```bash
vol -f MemoryDump_Lab1.raw windows.info
```

Full output: [`outputs/info.txt`](outputs/info.txt)

## Limitations

**Console history plugins don't support this Windows version.** `windows.cmdscan` failed on this Windows 7 SP1 image with:

```
NotImplementedError: This version of Windows is not supported: 6.1 15.7601!
```

`windows.consoles` relies on the same code. My workaround is to dump the memory of `conhost.exe`, which holds the text of the command window, and search it for command prompt text:

```bash
vol -o ~/dumps -f MemoryDump_Lab1.raw windows.memmap --pid 2692 --dump
strings -el ~/dumps/pid.2692.dmp | grep -A8 'C:\\.*>'
```

PID 2692 is the `conhost.exe` that started at the same second as `cmd.exe` (14:34:54 UTC).

## Findings

### 1. An oddly named command printed an encoded string

- **What I saw:** in the command prompt of user `SmartNet`, a command called `St4G3$1` was run. It printed a Base64 string, followed by "Press any key to continue . . .".
- **Where:** memory of `conhost.exe` (PID 2692), which started with `cmd.exe` (PID 1984) at 14:34:54 UTC.
- **Why it is unusual:** `St4G3$1` is not a standard Windows command, and encoding output hides its meaning from a casual look.
- **What it decodes to:** a challenge flag (left out here to avoid spoiling the lab).
- **Confidence:** high that the command was run and printed this text. I have not yet examined the file behind the command.

### 2. A second user had an archive called `Important.rar` open

- **What I saw:** `WinRAR.exe` (PID 1512) was opening `C:\Users\Alissa Simpson\Documents\Important.rar`.
- **Where:** `windows.cmdline` and `windows.pstree`. WinRAR started at 14:37:23 UTC under a second `explorer.exe` (PID 2504, session 2), which started at 14:37:14.
- **Why it is interesting:** it belongs to a different user from `SmartNet`, and the archive was opened about 40 seconds before the memory capture tool started (14:37:54).
- **Confidence:** high that the archive was opened. I have not yet seen what is inside it.

### 3. No active external network connections

- **What I saw:** filtering `windows.netscan` for established and closed connections showed two closed loopback (`::1`) connections between `wmpnetwk.exe` and `System`, and one closed `svchost.exe` entry with no port or real local address.
- **Interpretation:** the loopback traffic is local to the machine. The `svchost.exe` entry looks like a leftover or damaged record.
- **Confidence:** moderate. This only shows what was still in memory at capture time, so earlier connections could have been missed.

### 4. No confirmed injected code

- **What I saw:** `windows.malfind` returned 11 hits across 8 processes. None of the previews started with `MZ`, the marker of a Windows executable.
- **Repeated pattern:** `svchost.exe` (PIDs 816 and 472), `wmpnetwk.exe` and both `explorer.exe` processes share the same short jump stubs pointing to one address. Identical code in unrelated processes suggests a common system cause rather than a targeted injection.
- **Other hits:** mostly zeroes or data in the preview (`mspaint.exe`, `explorer.exe`, `SearchFilterHost`), and two code-like regions in `svchost.exe` (PID 948).
- **Confidence:** low to moderate. I only reviewed the short previews and did not dump or disassemble these regions, so this does not rule out injected code.

## What I'm unsure of

- What is inside `Important.rar`.
- What file or script `St4G3$1` runs.
- What `mspaint.exe` was being used for.
- Whether the `malfind` hits are all harmless.

## What I'd do next

- Locate `Important.rar` with `windows.filescan` and extract it with `windows.dumpfiles`.
- Examine the memory of `mspaint.exe` for the image that was open.
- Dump and inspect the `malfind` regions, starting with `svchost.exe` PID 948.
