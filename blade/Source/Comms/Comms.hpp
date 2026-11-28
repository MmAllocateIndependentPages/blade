#pragma once

#define BLADE_DEVICE_TYPE 0x8000

#define IOCTL_BLADE_HEARTBEAT      CTL_CODE(BLADE_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BLADE_FILTER_ADD     CTL_CODE(BLADE_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BLADE_FILTER_REMOVE  CTL_CODE(BLADE_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BLADE_PROTECT_PID    CTL_CODE(BLADE_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BLADE_UNPROTECT_PID  CTL_CODE(BLADE_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define BLADE_MAGIC 0xB1ADECAFEULL

// Device / symlink names used only on the SCM-load path (dead code under
// manual-map / kdmapper, but the string literals still land in .rdata so
// they must not contain "blade" or any other mod-identifying substring).
// Named to look like one of the many anonymous WMI/driver devices Windows
// creates at boot — a grep on strings dump finds nothing distinctive.
#define DEVICE_NAME  L"\\Device\\{E5B91F4A-3F2A-4B81-9D4C-1F82A6E2B7C9}"
#define SYMLINK_NAME L"\\DosDevices\\{E5B91F4A-3F2A-4B81-9D4C-1F82A6E2B7C9}"

// -----------------------------------------------------------------------------
// Manual-map comms: rides the existing NTFS FsControl hook.
//
// From user-mode, open any mounted NTFS volume (CreateFileW(L"\\\\.\\C:", ...))
// and send DeviceIoControl(hVol, BLADE_FSCTL_COMMAND, &req, inLen,
//                           &resp, outLen, &bytes, NULL).
// The IRP routes to Ntfs!NtfsFsdFileSystemControl, which the driver has hooked;
// the hook recognizes our control code + magic and services it in-place,
// so no device object / symlink is needed.
// -----------------------------------------------------------------------------

// 0x9 == FILE_DEVICE_FILE_SYSTEM, function 0xE1E, METHOD_BUFFERED, FILE_ANY_ACCESS
// Precomputed so this header stays usable from both km (ntifs.h) and um (Windows.h).
#define BLADE_FSCTL_COMMAND 0x00093878UL

typedef enum _blade_command_e {
    blade_cmd_heartbeat     = 0,
    blade_cmd_filter_add    = 1,  // payload = WCHAR[] (NOT null-terminated), size in payload_bytes
    blade_cmd_filter_remove = 2,  // payload = WCHAR[] (NOT null-terminated), size in payload_bytes
    blade_cmd_protect_pid   = 3,  // payload = ULONG64 pid
    blade_cmd_unprotect_pid = 4,  // payload = ULONG64 pid
} blade_command_t;

#pragma pack(push, 8)
typedef struct _blade_fsctl_request_s {
    unsigned __int64 magic;         // BLADE_MAGIC
    unsigned long    command;       // blade_command_t
    unsigned long    payload_bytes; // trailing payload length
    // unsigned char payload[payload_bytes]; follows immediately
} blade_fsctl_request_t;

typedef struct _blade_fsctl_response_s {
    unsigned __int64 magic;   // BLADE_MAGIC echo
    long             status;  // NTSTATUS of the command
    unsigned __int64 value;   // heartbeat echoes BLADE_MAGIC here
} blade_fsctl_response_t;
#pragma pack(pop)
