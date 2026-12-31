# TryHackMe — SQ4: TBL-JUMP-01

> Sidequests 2026, part 4 (Windows, OSINT + reversing + priv-esc). An ex-contractor left his "device-health monitoring" agent running on a jump box after his contract ended, and nobody could remove it because his local admin password no longer works. You log in as a plain user and have to work out what the agent really does. The licence key (user flag) is recovered from a leftover crash dump's environment block. Root comes from a SYSTEM service that loads a missing "debug extension" DLL, spawns a tray in your session, and leaks a full-access handle to a SYSTEM `svchost` into it — which you reparent a `cmd` off to become SYSTEM.

## Access

- RDP as `testuser` / `Timberline2026!` to the box (no admin creds exist).
- Tools already on the box: Debugging Tools for Windows (`cdb`), Sysinternals, System Informer.

```bash
xfreerdp3 /v:<target-ip> /u:testuser /p:'Timberline2026!' /cert:ignore /dynamic-resolution +clipboard /drive:share,/tmp/sq4
```

## Mapping the agent

Enumerating non-Microsoft software finds **Timberline Systems** in `C:\Program Files` and `C:\ProgramData`, plus `C:\ProgramData\dbg` and a crash dump. The agent isn't a normal service — it's a **service DLL hosted in svchost**:

```
HKLM\SYSTEM\CurrentControlSet\Services\TimberlineDHS
  ImagePath  = C:\Windows\System32\svchost.exe -k TimberlineGroup
  ObjectName = LocalSystem        (runs as SYSTEM, auto-start)
  Parameters\ServiceDll = C:\Program Files\Timberline Systems\Device Health\core\TimberlineHealthCore.dll
```

The `core\` folder and its DLL are **access-denied** to `testuser`, so the DLL can't be read or swapped, and the service registry key isn't writable either. But there's a 26 MB **crash dump** of the svchost that hosted it: `...\Device Health\crashdumps\svchost.exe.4392.dmp`.

## User flag: the licence key in the crash dump

Strings in the dump show `LicenceKey=` and `TDHA_LICENCE_KEY` as bare constants with no value — the key isn't stored as plaintext data. But the dump is a full-memory dump of the process, so it contains the **process environment block**. Open it with `cdb` and print the environment:

```
cdb -z svchost.exe.4392.dmp -c "lmvm TimberlineHealthCore; !peb; q"
...
TDHA_LICENCE_KEY=THM{cr4sh_dump5_n3v3r_f0rg3t}
```

The agent reads its licence from `config\agent.conf` into the `TDHA_LICENCE_KEY` environment variable, and the crash dump captured it. That's the **user flag**.

## What the agent does

The dump has symbols (a `.pdb` in `C:\symcache`), so `cdb`'s `uf` gives real function names. `RunWorker` loops roughly like this, as SYSTEM:

1. `LoadAgentConfig` — reads `agent.conf`, parses `KEY=VALUE` lines, and for the `LICENCE` key calls `SetEnvironmentVariableW("TDHA_LICENCE_KEY", …)`.
2. `CloseLeftoverTrays` — kills stray `TimberlineHealthTray.exe`.
3. `GetInteractiveUserToken` — grabs the logged-on user's token (`WTSEnumerateSessions`/`WTSQueryUserToken`).
4. `GatherSessionAssetInfo` — reads **`TDHA_ASSET_TAG`** from *your* session environment and `lstrcpyW`s it into a 64-char stack buffer under the stack cookie (an overlong tag just trips `/GS` and crashes the service — a DoS, and exactly what the contractor's dump captured).
5. `EnableDebugLogging` — **if `logs\TDHADEBUG.log` exists**, it `LoadLibraryW`s `core\TimberlineHealthExt.dll`, `GetProcAddress("ExtStartSession")`, and calls it. The log folder grants `BUILTIN\Users:(WD)`, so you can create that file.
6. `LaunchTrayAsUser` / the ext — `CreateProcessAsUserW` launches the tray in your session.

When debug mode is on, `ExtStartSession` (inside the extension) is what launches the tray, with a `/debug` argument, and `RunWorker` adopts its process handle.

## Root: a leaked SYSTEM handle in the debug tray

Create the switch file to turn on the debug path:

```powershell
New-Item 'C:\ProgramData\Timberline Systems\Device Health\logs\TDHADEBUG.log' -ItemType File -Force
```

A `TimberlineHealthTray.exe … /debug` now runs **in your session, owned by `testuser`**. Enumerating its handles (`NtQuerySystemInformation(SystemExtendedHandleInformation)` + `NtQueryObject`) shows the bug:

```
handle=0x224  type=Process  access=0x1fffff  targetPID=2348   ← svchost (session 0, SYSTEM)
```

The extension created the tray with handle inheritance on and leaked a **full-access (`PROCESS_ALL_ACCESS`) handle to a SYSTEM `svchost`** into it. Because you own the tray, you can `DuplicateHandle` that handle out of it, then use it as the **parent process** for a new process (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`). The child inherits the parent's token and runs as **SYSTEM**:

```
testuser  --DuplicateHandle-->  [full-access handle to SYSTEM svchost]
          --UpdateProcThreadAttribute(PARENT_PROCESS)-->  CreateProcess(cmd)  ==>  nt authority\system
```

A P/Invoke helper (`OpenProcess(PROCESS_DUP_HANDLE)` on the tray → `DuplicateHandle` the `0x1fffff` Process handle → reparent `cmd.exe` off it) spawns a SYSTEM shell that writes its output where `testuser` can read it:

```
OK parent-svchost=2348 child=4504
nt authority\system
```

The root flag is at `C:\Users\Administrator\Desktop\flag.txt`:

```
THM{4_d00r_k3pt_0p3n_f0r_y}
```

## Answers

| Question | Answer |
|---|---|
| Monitoring agent's licence key | `THM{cr4sh_dump5_n3v3r_f0rg3t}` |
| Root flag | `THM{4_d00r_k3pt_0p3n_f0r_y}` |

## Takeaways

- **Crash dumps are credential stores.** A full-memory dump carries the whole environment block. The licence key was never in a readable file, but the dump of the SYSTEM service leaked it. Don't leave dumps of privileged services on disk where standard users can read them.
- **Reverse from symbols, not guesswork.** The leftover `.pdb` turned an opaque service DLL into named functions, which showed the debug path, the `LoadLibrary` of a missing extension, and the asset-tag handling in minutes.
- **Handle inheritance is a privilege boundary.** `CreateProcessAsUser` with `bInheritHandles = TRUE` from a SYSTEM service handed a full-access SYSTEM process handle to a user-owned child. Any such leaked handle with `PROCESS_CREATE_PROCESS` is a parent-process-reparenting path straight to SYSTEM. Services must not inherit privileged handles into processes they launch in a user's session.
- **A "debug mode" toggled by a world-writable file** (`logs\` granting `Users:WD`) let an unprivileged user switch on the whole vulnerable code path. Debug features gated on file existence in a user-writable directory are an attack surface.
- **The `lstrcpyW` of `TDHA_ASSET_TAG`** into a fixed buffer is a classic unbounded copy — here only a DoS thanks to `/GS`, and the likely cause of the contractor's original crash.
