#include "../Comms/Comms.hpp"
#include "../Protection/Protection.hpp"
#include "../Kurasagi/Module.hpp"
#include "../Kurasagi/Global.hpp"

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path);
static void     driver_unload(PDRIVER_OBJECT driver_object);
static NTSTATUS dispatch_create_close(PDEVICE_OBJECT device_object, PIRP irp);
static NTSTATUS dispatch_device_control(PDEVICE_OBJECT device_object, PIRP irp);

// kdmapper (and friends) call DriverEntry with a stack-allocated DRIVER_OBJECT
// that gets unwound as soon as the loader returns. A device glued onto that
// stub via IoCreateDevice then points at freed stack, so the next IRP against
// it bugchecks 0x3B. The IO manager populates a real LDR_DATA_TABLE_ENTRY in
// DriverSection on SCM loads and leaves it NULL on manual maps -- we use
// that to decide which path to walk.
static BOOLEAN looks_like_manual_map(PDRIVER_OBJECT driver_object) {
    if (!driver_object) return TRUE;

    BOOLEAN manual_map = TRUE;
    __try {
        if (driver_object->DriverSection != NULL &&
            driver_object->DriverStart   != NULL &&
            driver_object->DriverSize    != 0) {
            manual_map = FALSE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        manual_map = TRUE;
    }
    return manual_map;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path) {
    UNREFERENCED_PARAMETER(registry_path);

    const BOOLEAN manual_mapped = looks_like_manual_map(driver_object);
    DbgPrintEx(0, 0, "[blade] DriverEntry (DriverObject=%p, mode=%s)\n",
               driver_object, manual_mapped ? "manual-map" : "SCM");

    filter::initialize_filter_list();
    filter::initialize_protected_list();

    if (!manual_mapped) {
        driver_object->DriverUnload                         = driver_unload;
        driver_object->MajorFunction[IRP_MJ_CREATE]         = dispatch_create_close;
        driver_object->MajorFunction[IRP_MJ_CLOSE]          = dispatch_create_close;
        driver_object->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_device_control;

        UNICODE_STRING device_name   = RTL_CONSTANT_STRING(DEVICE_NAME);
        PDEVICE_OBJECT device_object = NULL;
        NTSTATUS device_status = IoCreateDevice(driver_object, 0, &device_name, FILE_DEVICE_UNKNOWN, 0, FALSE, &device_object);
        if (!NT_SUCCESS(device_status)) {
            DbgPrintEx(0, 0, "[blade] IoCreateDevice failed %lX\n", device_status);
            return device_status;
        }

        UNICODE_STRING symbolic_link = RTL_CONSTANT_STRING(SYMLINK_NAME);
        NTSTATUS link_status = IoCreateSymbolicLink(&symbolic_link, &device_name);
        if (!NT_SUCCESS(link_status)) {
            DbgPrintEx(0, 0, "[blade] IoCreateSymbolicLink failed %lX\n", link_status);
            IoDeleteDevice(device_object);
            return link_status;
        }
    }
    else {
        DbgPrintEx(0, 0, "[blade] manual-map: skipping DriverObject/device/symlink wiring\n");
    }

    NTSTATUS hook_status = hooks::install_ntfs_hooks();
    if (!NT_SUCCESS(hook_status)) {
        DbgPrintEx(0, 0, "[blade] NTFS hooks failed %lX (continuing)\n", hook_status);
    }

    NTSTATUS protection_status = protection::register_process_protection();
    if (!NT_SUCCESS(protection_status)) {
        DbgPrintEx(0, 0, "[blade] process protection failed %lX (continuing)\n", protection_status);
    }

    // Try kurasagi PG bypass (26100.8246-adapted). Failure is non-fatal —
    // blade still works, just with the existing PG BSOD-on-hour-scale risk.
    DbgPrintEx(0, 0, "[blade] kurasagi: InitializeRuntimeVariables...\n");
    if (gl::RtVar::InitializeRuntimeVariables()) {
        DbgPrintEx(0, 0, "[blade] kurasagi: KernelBase=%p SelfBase=%llX SelfSize=%llX\n",
                   gl::RtVar::KernelBase,
                   (ULONG64)gl::RtVar::Self::SelfBase,
                   (ULONG64)gl::RtVar::Self::SelfSize);
        if (wsbp::BypassPatchGuard()) {
            DbgPrintEx(0, 0, "[blade] kurasagi: PatchGuard bypassed OK\n");
        } else {
            DbgPrintEx(0, 0, "[blade] kurasagi: BypassPatchGuard failed (continuing)\n");
        }
    } else {
        DbgPrintEx(0, 0, "[blade] kurasagi: offset mismatch — build 26100.8246 required (continuing)\n");
    }

    DbgPrintEx(0, 0, "[blade] driver loaded OK\n");
    return STATUS_SUCCESS;
}

static void driver_unload(PDRIVER_OBJECT driver_object) {
    DbgPrintEx(0, 0, "[blade] unloading\n");

    hooks::uninstall_ntfs_hooks();
    protection::unregister_process_protection();

    UNICODE_STRING symbolic_link = RTL_CONSTANT_STRING(SYMLINK_NAME);
    IoDeleteSymbolicLink(&symbolic_link);
    if (driver_object->DeviceObject) {
        IoDeleteDevice(driver_object->DeviceObject);
    }

    filter::cleanup_filter_list();
    filter::cleanup_protected_list();

    DbgPrintEx(0, 0, "[blade] unloaded\n");
}

static NTSTATUS dispatch_create_close(PDEVICE_OBJECT device_object, PIRP irp) {
    UNREFERENCED_PARAMETER(device_object);
    irp->IoStatus.Status      = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;

    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS dispatch_device_control(PDEVICE_OBJECT device_object, PIRP irp) {
    UNREFERENCED_PARAMETER(device_object);

    PIO_STACK_LOCATION stack         = IoGetCurrentIrpStackLocation(irp);
    ULONG              control_code  = stack->Parameters.DeviceIoControl.IoControlCode;
    PVOID              input_buffer  = irp->AssociatedIrp.SystemBuffer;
    ULONG              input_length  = stack->Parameters.DeviceIoControl.InputBufferLength;
    PVOID              output_buffer = irp->AssociatedIrp.SystemBuffer;
    ULONG              output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;

    NTSTATUS  status      = STATUS_SUCCESS;
    ULONG_PTR information = 0;

    switch (control_code) {

    case IOCTL_BLADE_HEARTBEAT:
        if (output_length >= sizeof(ULONG64)) {
            *(ULONG64*)output_buffer = BLADE_MAGIC;
            information = sizeof(ULONG64);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_BLADE_FILTER_ADD:
        if (input_length >= sizeof(WCHAR)) {
            status = filter::add_filter((PWCHAR)input_buffer, input_length);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_BLADE_FILTER_REMOVE:
        if (input_length >= sizeof(WCHAR)) {
            status = filter::remove_filter((PWCHAR)input_buffer, input_length);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_BLADE_PROTECT_PID:
        if (input_length >= sizeof(ULONG64)) {
            status = filter::add_protected_process(*(ULONG64*)input_buffer);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_BLADE_UNPROTECT_PID:
        if (input_length >= sizeof(ULONG64)) {
            status = filter::remove_protected_process(*(ULONG64*)input_buffer);
        }
        else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    irp->IoStatus.Status      = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}
