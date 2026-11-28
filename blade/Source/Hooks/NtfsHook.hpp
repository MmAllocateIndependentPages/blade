#pragma once

#include "../Filter/Filter.hpp"
#include "../Comms/Comms.hpp"

#ifndef FSCTL_READ_USN_JOURNAL
#define FSCTL_READ_USN_JOURNAL 0x000900BBUL
#endif
#ifndef FSCTL_ENUM_USN_DATA
#define FSCTL_ENUM_USN_DATA    0x000900B3UL
#endif

namespace hooks {

    static PDRIVER_OBJECT   m_ntfs_driver_object        = NULL;
    static PDRIVER_DISPATCH m_original_fs_control       = NULL;
    static PDRIVER_DISPATCH m_original_read             = NULL;
    static volatile LONG    m_hook_reference_count      = 0;
    static volatile LONG    m_hooks_installed           = 0;

    typedef struct _usn_sanitize_context_s {
        PVOID                  user_output_buffer;
        PVOID                  user_input_buffer;
        ULONG                  user_input_length;
        ULONG64                saved_timeout;
        ULONG64                saved_bytes_to_wait;
        BOOLEAN                input_patched;
        PIO_COMPLETION_ROUTINE saved_completion_routine;
        PVOID                  saved_completion_context;
        UCHAR                  saved_completion_control;
    } usn_sanitize_context_t;

    typedef struct _raw_read_context_s {
        PIO_COMPLETION_ROUTINE saved_completion_routine;
        PVOID                  saved_completion_context;
        UCHAR                  saved_completion_control;
    } raw_read_context_t;

    // ------------------------------------------------------------------
    // Side-table: PIRP -> void* context, so our completion routine does
    // NOT need to clobber irp_stack->Context (fltmgr owns that field at
    // NTFS's stack location and will dereference it on its own post-op).
    // Lookups are O(N) with a global spinlock; N stays tiny because
    // entries are added at hook entry and removed in completion.
    // ------------------------------------------------------------------
    typedef struct _hook_sidetable_entry_s {
        LIST_ENTRY link;
        PIRP       irp;
        PVOID      ctx;
    } hook_sidetable_entry_t;

    static KSPIN_LOCK m_sidetable_lock;
    static LIST_ENTRY m_sidetable_head;
    static volatile LONG m_sidetable_initialized = 0;

    static void sidetable_init_once() {
        if (InterlockedCompareExchange(&m_sidetable_initialized, 1, 0) == 0) {
            KeInitializeSpinLock(&m_sidetable_lock);
            InitializeListHead(&m_sidetable_head);
        }
    }

    static NTSTATUS sidetable_insert(PIRP irp, PVOID ctx) {
        hook_sidetable_entry_t* e = (hook_sidetable_entry_t*)
            ExAllocatePoolWithTag(NonPagedPool, sizeof(*e), POOL_TAG);
        if (!e) return STATUS_INSUFFICIENT_RESOURCES;
        e->irp = irp;
        e->ctx = ctx;
        KIRQL old;
        KeAcquireSpinLock(&m_sidetable_lock, &old);
        InsertTailList(&m_sidetable_head, &e->link);
        KeReleaseSpinLock(&m_sidetable_lock, old);
        return STATUS_SUCCESS;
    }

    static PVOID sidetable_remove(PIRP irp) {
        PVOID result = NULL;
        KIRQL old;
        KeAcquireSpinLock(&m_sidetable_lock, &old);
        for (PLIST_ENTRY p = m_sidetable_head.Flink; p != &m_sidetable_head; p = p->Flink) {
            hook_sidetable_entry_t* e = CONTAINING_RECORD(p, hook_sidetable_entry_t, link);
            if (e->irp == irp) {
                result = e->ctx;
                RemoveEntryList(&e->link);
                KeReleaseSpinLock(&m_sidetable_lock, old);
                ExFreePoolWithTag(e, POOL_TAG);
                return result;
            }
        }
        KeReleaseSpinLock(&m_sidetable_lock, old);
        return NULL;
    }

    static BOOLEAN file_object_is_usn_journal(PFILE_OBJECT file_object) {
        if (!file_object) return FALSE;
        if (file_object->FileName.Length < sizeof(WCHAR)) return FALSE;
        if (!file_object->FileName.Buffer) return FALSE;

        ULONG                file_name_chars = file_object->FileName.Length / sizeof(WCHAR);
        static const wchar_t needle[]        = L"UsnJrnl";
        ULONG                needle_length   = (ULONG)(sizeof(needle) / sizeof(WCHAR) - 1);

        __try {
            if (util::wide_string_contains(file_object->FileName.Buffer, file_name_chars, needle, needle_length) >= 0) {
                return TRUE;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return FALSE;
        }
        return FALSE;
    }

    // Our completion wrapper. IoManager passes `completion_context_pointer` =
    // whatever was in irp_stack->Context at the time of IoCompleteRequest. We
    // DELIBERATELY did not change that field in the hook, so this value is
    // fltmgr's original context — we must preserve + forward it unchanged.
    // Our own sanitize_context_t lives in the side-table, keyed by IRP.
    static NTSTATUS usn_sanitize_completion(PDEVICE_OBJECT device_object, PIRP irp, PVOID completion_context_pointer) {
        // Look up our side-table entry (and remove it).
        usn_sanitize_context_t* sanitize_context = (usn_sanitize_context_t*)sidetable_remove(irp);
        PIO_COMPLETION_ROUTINE saved_routine = NULL;
        UCHAR                  saved_control = 0;
        if (sanitize_context) {
            saved_routine = sanitize_context->saved_completion_routine;
            saved_control = sanitize_context->saved_completion_control;

            // Always restore user input first (even on error) so caller's
            // READ_USN_JOURNAL_DATA struct is byte-identical on return.
            if (sanitize_context->input_patched &&
                sanitize_context->user_input_buffer &&
                KeGetCurrentIrql() == PASSIVE_LEVEL &&
                irp->Tail.Overlay.Thread == PsGetCurrentThread()) {
                __try {
                    *(ULONG64*)((PUCHAR)sanitize_context->user_input_buffer + 16) = sanitize_context->saved_timeout;
                    *(ULONG64*)((PUCHAR)sanitize_context->user_input_buffer + 24) = sanitize_context->saved_bytes_to_wait;
                } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }

            if (NT_SUCCESS(irp->IoStatus.Status) &&
                irp->IoStatus.Information > sizeof(USN) &&
                sanitize_context->user_output_buffer &&
                KeGetCurrentIrql() == PASSIVE_LEVEL &&
                irp->Tail.Overlay.Thread == PsGetCurrentThread()) {

                // Sanitize via kernel staging: copy user → staging at
                // PASSIVE (no lock, pageable OK), walk+compact in kernel
                // memory (lock-safe), copy staging → user back. Never
                // touches user memory while the filter spinlock is held.
                ULONG64 info_len = irp->IoStatus.Information;
                PVOID staging = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)info_len, POOL_TAG);
                if (staging) {
                    BOOLEAN ok = FALSE;
                    __try {
                        ProbeForRead(sanitize_context->user_output_buffer, info_len, 1);
                        RtlCopyMemory(staging, sanitize_context->user_output_buffer, (SIZE_T)info_len);
                        ok = TRUE;
                    } __except (EXCEPTION_EXECUTE_HANDLER) { ok = FALSE; }

                    if (ok) {
                        ULONG64 new_len = filter::sanitize_fs_control_buffer(staging, info_len);
                        __try {
                            ProbeForWrite(sanitize_context->user_output_buffer, info_len, 1);
                            RtlCopyMemory(sanitize_context->user_output_buffer, staging, (SIZE_T)new_len);
                            if (new_len < info_len) {
                                RtlZeroMemory((PUCHAR)sanitize_context->user_output_buffer + new_len, (SIZE_T)(info_len - new_len));
                            }
                            irp->IoStatus.Information = (ULONG_PTR)new_len;
                        } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    }

                    ExFreePoolWithTag(staging, POOL_TAG);
                }
            }

            ExFreePoolWithTag(sanitize_context, POOL_TAG);
        }

        InterlockedDecrement(&m_hook_reference_count);

        // Decide whether fltmgr's saved completion routine should run, based
        // on the flags it originally registered with.
        BOOLEAN invoke_saved = FALSE;
        if (saved_routine) {
            NTSTATUS st = irp->IoStatus.Status;
            if (NT_SUCCESS(st)  && (saved_control & SL_INVOKE_ON_SUCCESS)) invoke_saved = TRUE;
            if (!NT_SUCCESS(st) && (saved_control & SL_INVOKE_ON_ERROR))   invoke_saved = TRUE;
            if (irp->Cancel     && (saved_control & SL_INVOKE_ON_CANCEL))  invoke_saved = TRUE;
        }

        // Invoke fltmgr's routine with its own context (completion_context_pointer).
        // Context field was never changed, so this is exactly what fltmgr expects.
        if (invoke_saved) {
            return saved_routine(device_object, irp, completion_context_pointer);
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS forward_or_fail(PDRIVER_DISPATCH original, PDEVICE_OBJECT device_object, PIRP irp) {
        if (!original) {
            irp->IoStatus.Status      = STATUS_INVALID_DEVICE_REQUEST;
            irp->IoStatus.Information = 0;
            IoCompleteRequest(irp, IO_NO_INCREMENT);
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        return original(device_object, irp);
    }

    // Private FSCTL comms path: lets a user-mode controller add/remove filters
    // and manage protected pids without ever opening a device object we own,
    // so manual-mapped builds (kdmapper) still get runtime configuration.
    static NTSTATUS handle_blade_fsctl(PIRP irp) {
        PIO_STACK_LOCATION irp_stack     = IoGetCurrentIrpStackLocation(irp);
        ULONG              input_length  = irp_stack->Parameters.FileSystemControl.InputBufferLength;
        ULONG              output_length = irp_stack->Parameters.FileSystemControl.OutputBufferLength;
        PVOID              shared_buffer = irp->AssociatedIrp.SystemBuffer; // METHOD_BUFFERED: shared in/out

        NTSTATUS  status        = STATUS_INVALID_PARAMETER;
        ULONG_PTR information   = 0;
        ULONG64   response_val  = 0;

        __try {
            if (!shared_buffer || input_length < sizeof(blade_fsctl_request_t)) {
                status = STATUS_BUFFER_TOO_SMALL;
            }
            else {
                blade_fsctl_request_t* request = (blade_fsctl_request_t*)shared_buffer;

                if (request->magic != BLADE_MAGIC) {
                    status = STATUS_INVALID_PARAMETER;
                }
                else {
                    ULONG payload_bytes = request->payload_bytes;
                    if (payload_bytes > input_length - sizeof(blade_fsctl_request_t)) {
                        status = STATUS_INVALID_PARAMETER;
                    }
                    else {
                        PUCHAR payload = (PUCHAR)shared_buffer + sizeof(blade_fsctl_request_t);

                        switch (request->command) {
                        case blade_cmd_heartbeat:
                            response_val = BLADE_MAGIC;
                            status       = STATUS_SUCCESS;
                            break;

                        case blade_cmd_filter_add:
                            if (payload_bytes >= sizeof(WCHAR)) {
                                status = filter::add_filter((PWCHAR)payload, payload_bytes);
                            }
                            else status = STATUS_BUFFER_TOO_SMALL;
                            break;

                        case blade_cmd_filter_remove:
                            if (payload_bytes >= sizeof(WCHAR)) {
                                status = filter::remove_filter((PWCHAR)payload, payload_bytes);
                            }
                            else status = STATUS_BUFFER_TOO_SMALL;
                            break;

                        case blade_cmd_protect_pid:
                            if (payload_bytes >= sizeof(ULONG64)) {
                                status = filter::add_protected_process(*(ULONG64 UNALIGNED*)payload);
                            }
                            else status = STATUS_BUFFER_TOO_SMALL;
                            break;

                        case blade_cmd_unprotect_pid:
                            if (payload_bytes >= sizeof(ULONG64)) {
                                status = filter::remove_protected_process(*(ULONG64 UNALIGNED*)payload);
                            }
                            else status = STATUS_BUFFER_TOO_SMALL;
                            break;

                        default:
                            status = STATUS_INVALID_DEVICE_REQUEST;
                            break;
                        }
                    }
                }

                // Response overwrites the request in the shared buffer (METHOD_BUFFERED).
                if (output_length >= sizeof(blade_fsctl_response_t)) {
                    blade_fsctl_response_t* response = (blade_fsctl_response_t*)shared_buffer;
                    response->magic  = BLADE_MAGIC;
                    response->status = status;
                    response->value  = response_val;
                    information      = sizeof(blade_fsctl_response_t);
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            status      = STATUS_ACCESS_VIOLATION;
            information = 0;
        }

        irp->IoStatus.Status      = status;
        irp->IoStatus.Information = information;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return status;
    }

    static NTSTATUS ntfs_read_completion(PDEVICE_OBJECT device_object, PIRP irp, PVOID completion_context_pointer) {
        raw_read_context_t* raw_context = (raw_read_context_t*)sidetable_remove(irp);
        PIO_COMPLETION_ROUTINE saved_routine = NULL;
        UCHAR                  saved_control = 0;
        if (raw_context) {
            saved_routine = raw_context->saved_completion_routine;
            saved_control = raw_context->saved_completion_control;

            if (NT_SUCCESS(irp->IoStatus.Status) &&
                irp->IoStatus.Information >= 48 &&
                KeGetCurrentIrql() <= APC_LEVEL) {

                PVOID system_address = NULL;
                if (irp->MdlAddress) {
                    system_address = MmGetSystemAddressForMdlSafe(irp->MdlAddress, NormalPagePriority);
                }
                else if (irp->UserBuffer && irp->Tail.Overlay.Thread == PsGetCurrentThread()) {
                    system_address = irp->UserBuffer;
                }

                if (system_address) {
                    __try {
                        filter::sanitize_raw_usn_buffer(system_address, irp->IoStatus.Information);
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER) {
                    }
                }
            }
            ExFreePoolWithTag(raw_context, POOL_TAG);
        }

        InterlockedDecrement(&m_hook_reference_count);

        BOOLEAN invoke_saved = FALSE;
        if (saved_routine) {
            NTSTATUS st = irp->IoStatus.Status;
            if (NT_SUCCESS(st)  && (saved_control & SL_INVOKE_ON_SUCCESS)) invoke_saved = TRUE;
            if (!NT_SUCCESS(st) && (saved_control & SL_INVOKE_ON_ERROR))   invoke_saved = TRUE;
            if (irp->Cancel     && (saved_control & SL_INVOKE_ON_CANCEL))  invoke_saved = TRUE;
        }

        if (invoke_saved) {
            return saved_routine(device_object, irp, completion_context_pointer);
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS ntfs_read_hooked(PDEVICE_OBJECT device_object, PIRP irp) {
        // MINIMAL build: straight tail-call. See ntfs_fs_control_hooked.
        return m_original_read(device_object, irp);
    }

    static NTSTATUS ntfs_fs_control_hooked(PDEVICE_OBJECT device_object, PIRP irp) {
        PIO_STACK_LOCATION irp_stack = IoGetCurrentIrpStackLocation(irp);
        if (!irp_stack ||
            irp_stack->MinorFunction != IRP_MN_USER_FS_REQUEST ||
            irp->RequestorMode != UserMode) {
            return m_original_fs_control(device_object, irp);
        }

        ULONG control_code = irp_stack->Parameters.FileSystemControl.FsControlCode;

        if (control_code == BLADE_FSCTL_COMMAND) {
            return handle_blade_fsctl(irp);
        }

        if (control_code != FSCTL_READ_USN_JOURNAL && control_code != FSCTL_ENUM_USN_DATA) {
            return m_original_fs_control(device_object, irp);
        }

        // Forward UNMODIFIED — do NOT touch the user's input buffer
        // (BytesToWaitFor etc. are set by JournalTrace for a reason, and
        // patching them to 0 made it bail with "Couldn't query"). After
        // NTFS has filled the user's output buffer, sanitize via a kernel
        // staging copy using the COMPACTING sanitize: filtered records are
        // dropped entirely and the remaining pristine records are packed
        // back into the user buffer. We update IoStatus.Information to the
        // new length and zero-fill the trailing slack so JournalTrace sees
        // zero rows for continuity instead of placeholder "." rows.
        //
        // Why this is corruption-proof: no record bytes are ever modified.
        // Each emitted record is a byte-exact copy of what NTFS produced,
        // including RecordLength / FileNameLength / FileReferenceNumber /
        // ParentFileReferenceNumber — so every reader validator passes.
        // The next-USN cursor at buffer[0..8] is also preserved verbatim,
        // so the caller's continuation query advances normally.
        PVOID    user_out   = irp->UserBuffer;
        NTSTATUS sub_status = m_original_fs_control(device_object, irp);

        if (sub_status == STATUS_SUCCESS &&
            irp->IoStatus.Information > sizeof(USN) &&
            user_out &&
            filter::has_any_filters()) {

            ULONG64 info_len = irp->IoStatus.Information;
            PVOID   staging  = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)info_len, POOL_TAG);
            if (staging) {
                BOOLEAN copied_in = FALSE;
                __try {
                    ProbeForRead(user_out, info_len, 1);
                    RtlCopyMemory(staging, user_out, (SIZE_T)info_len);
                    copied_in = TRUE;
                } __except (EXCEPTION_EXECUTE_HANDLER) {}

                if (copied_in) {
                    ULONG64 new_len = filter::sanitize_fs_control_buffer(staging, info_len);
                    if (new_len > info_len) new_len = info_len;  // defensive
                    if (new_len < sizeof(USN)) new_len = sizeof(USN);  // keep cursor
                    __try {
                        ProbeForWrite(user_out, info_len, 1);
                        RtlCopyMemory(user_out, staging, (SIZE_T)new_len);
                        if (new_len < info_len) {
                            RtlZeroMemory((PUCHAR)user_out + new_len, (SIZE_T)(info_len - new_len));
                        }
                        irp->IoStatus.Information = (ULONG_PTR)new_len;
                    } __except (EXCEPTION_EXECUTE_HANDLER) {}
                }

                ExFreePoolWithTag(staging, POOL_TAG);
            }
        }

        return sub_status;
    }

    static NTSTATUS install_ntfs_hooks() {
        if (InterlockedCompareExchange(&m_hooks_installed, 1, 0) != 0) {
            return STATUS_ALREADY_INITIALIZED;
        }

        sidetable_init_once();

        UNICODE_STRING ntfs_path = RTL_CONSTANT_STRING(L"\\FileSystem\\Ntfs");
        NTSTATUS       status    = ObReferenceObjectByName(
            &ntfs_path, OBJ_CASE_INSENSITIVE, NULL, 0,
            *IoDriverObjectType, KernelMode, NULL,
            (PVOID*)&m_ntfs_driver_object
        );
        if (!NT_SUCCESS(status) || !m_ntfs_driver_object) {
            DbgPrintEx(0, 0, "[blade] ObReferenceObjectByName(Ntfs) failed: %lX\n", status);
            m_ntfs_driver_object = NULL;
            InterlockedExchange(&m_hooks_installed, 0);
            return NT_SUCCESS(status) ? STATUS_NOT_FOUND : status;
        }

        m_original_fs_control = m_ntfs_driver_object->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL];
        m_original_read       = m_ntfs_driver_object->MajorFunction[IRP_MJ_READ];
        DbgPrintEx(0, 0, "[blade] original FsCtl=%llX Read=%llX\n", (ULONG64)m_original_fs_control, (ULONG64)m_original_read);

        InterlockedExchangePointer((PVOID volatile*)&m_ntfs_driver_object->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL], (PVOID)ntfs_fs_control_hooked);
        InterlockedExchangePointer((PVOID volatile*)&m_ntfs_driver_object->MajorFunction[IRP_MJ_READ], (PVOID)ntfs_read_hooked);

        DbgPrintEx(0, 0, "[blade] NTFS FsCtl + Read hooks installed\n");
        return STATUS_SUCCESS;
    }

    static void uninstall_ntfs_hooks() {
        if (InterlockedCompareExchange(&m_hooks_installed, 0, 1) != 1) return;
        if (!m_ntfs_driver_object) return;

        if (m_original_read) {
            InterlockedExchangePointer((PVOID volatile*)&m_ntfs_driver_object->MajorFunction[IRP_MJ_READ], (PVOID)m_original_read);
        }
        if (m_original_fs_control) {
            InterlockedExchangePointer((PVOID volatile*)&m_ntfs_driver_object->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL], (PVOID)m_original_fs_control);
        }

        LARGE_INTEGER drain_delay;
        drain_delay.QuadPart = -10 * 1000;
        for (ULONG iteration = 0; iteration < 5000; iteration++) {
            if (InterlockedCompareExchange(&m_hook_reference_count, 0, 0) == 0) break;
            KeDelayExecutionThread(KernelMode, FALSE, &drain_delay);
        }

        ObDereferenceObject(m_ntfs_driver_object);
        m_ntfs_driver_object = NULL;

        DbgPrintEx(0, 0, "[blade] NTFS FsCtl + Read hooks removed\n");
    }

}
