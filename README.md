# blade

Windows kernel driver that scrubs NTFS USN journal entries and raw MFT reads before they get back to user mode. Also has a small process protection primitive on the side.

> Heads up: this is not the finished version. It is an older snapshot I had sitting around and figured I would just push it up. There are known flaws, some rough edges in the hook install path, and the manual-map comms path has not been hammered on in a while. Treat it as a reference, not something to run on anything you care about.

My other stuff lives at [github.com/MmAllocateIndependentPages](https://github.com/MmAllocateIndependentPages). This pairs really well with [24H2-PG-Bypass](https://github.com/MmAllocateIndependentPages/24H2-PG-Bypass), see the pairing section below.

## What it actually does

It hooks `Ntfs!NtfsFsdFileSystemControl` and `Ntfs!NtfsFsdRead` on the live `\FileSystem\Ntfs` driver object. When something calls `FSCTL_READ_USN_JOURNAL` or `FSCTL_ENUM_USN_DATA`, the completion routine walks the returned record stream and splices out any `USN_RECORD_V2/V3/V4` whose filename matches the filter list. The leading `NextUsn` cursor is left alone so the caller's enumeration cursor does not desync. Same idea for `IRP_MJ_READ` against `$MFT`, matching file record segments get zeroed before the IRP completes.

Filtering is wildcard friendly and case insensitive. Lists live in paged pool behind a fast mutex.

There is a side table keyed by `PIRP` so the completion routine does not have to clobber `IO_STACK_LOCATION::Context`, which fltmgr owns at NTFS's stack slot and will post op dereference.

### Process protection
`ObRegisterCallbacks` at altitude `23256`. Any PID on the protected list has its handle rights clamped to `SYNCHRONIZE | 0x1000` for both `HANDLE_CREATE` and `HANDLE_DUPLICATE`. Nothing fancy, but it keeps curious user mode tools from opening the controller with `PROCESS_VM_READ` etc.

### Comms
Two paths depending on how the driver got loaded, picked at runtime by `looks_like_manual_map` (probes `DriverSection`/`DriverStart`/`DriverSize`, since kdmapper style loaders leave those null).

* **SCM load**: standard `IoCreateDevice` plus symlink, IOCTL interface. The device and symlink names are GUID style so a strings dump on the sys file finds nothing identifying.
* **Manual map**: no device, no symlink. User mode opens any mounted NTFS volume and issues `DeviceIoControl` with `BLADE_FSCTL_COMMAND` (`0x00093878`) and `BLADE_MAGIC`. The NTFS hook sees the magic, pulls the request apart in place, and short circuits the IRP without ever letting NTFS see it.

## Target

* Windows 10 and 11, x64 only
* Built against WDK/SDK 10.0.26100 (24H2)
* PG bypass drop in is offset locked to 26100.8246, other builds work minus the PG bypass

## Repo layout

```
blade/
  blade.sln
  blade/
    blade.inf
    blade.vcxproj
    blade.vcxproj.filters
    blade.vcxproj.user
    Source/
      Core/
        Entry.cxx               DriverEntry, unload, IOCTL dispatch
      Hooks/
        NtfsHook.hpp            NTFS FsCtl and Read hooks, USN sanitizer
      Filter/
        Filter.hpp              filename filter list, protected PID list
      Protection/
        Protection.hpp          ObRegisterCallbacks handle stripper
      Comms/
        Comms.hpp               IOCTL codes, manual map FsCtl command
      Utility/
        Imports.hpp             kernel imports
        Structs.hpp             USN_RECORD_V2/V3/V4, DRIVER_OBJECT extras
        Utility.hpp             small helpers
```

## Commands

| Code | Name | Payload |
|---|---|---|
| `0x800` | `IOCTL_BLADE_HEARTBEAT` | out: `ULONG64` = `BLADE_MAGIC` (0xB1ADECAFE) |
| `0x801` | `IOCTL_BLADE_FILTER_ADD` | in: `WCHAR[]` (NOT null terminated) |
| `0x802` | `IOCTL_BLADE_FILTER_REMOVE` | in: `WCHAR[]` (NOT null terminated) |
| `0x803` | `IOCTL_BLADE_PROTECT_PID` | in: `ULONG64` pid |
| `0x804` | `IOCTL_BLADE_UNPROTECT_PID` | in: `ULONG64` pid |

Manual map alternative: `DeviceIoControl(hNtfsVolume, BLADE_FSCTL_COMMAND, &blade_fsctl_request_t, ...)` with `command` from the `blade_cmd_*` enum.

## Build

1. Visual Studio 2022 with Desktop development with C++ (MSVC v143)
2. Windows Driver Kit matching SDK 10.0.26100
3. Open `blade.sln`, pick Release / x64, build
4. On the test box:
   ```
   bcdedit /set testsigning on
   bcdedit /debug on            (optional, for WinDbg)
   shutdown /r /t 0
   ```
5. Load with `sc create blade type= kernel binPath= C:\path\to\blade.sys && sc start blade`, or just manual map it with kdmapper / whatever you use.

## Pairing with the PG bypass

`Core/Entry.cxx` pulls in a PG bypass module at the tail of `DriverEntry`. That module is the `pgscope` driver from [MmAllocateIndependentPages/24H2-PG-Bypass](https://github.com/MmAllocateIndependentPages/24H2-PG-Bypass), drop its headers in at the include path the entry file expects and it wires itself up on load. Without it blade still compiles if you stub out the two calls at the bottom of `DriverEntry`, but patching NTFS's dispatch table is exactly the kind of thing PatchGuard flags on the hour scale. The two are meant to go together.

## Notes

Research / educational. Test it in a VM with a kernel debugger attached. If the hook install faults halfway through, `Ntfs.sys` is in an inconsistent state until reboot.

The string `blade` does not appear in `.rdata` for the device or symlink names, those are GUID style on purpose. The `[blade]` debug print prefix is still there, strip it if you care.
