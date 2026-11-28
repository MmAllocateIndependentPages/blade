#pragma once

#include "../Hooks/NtfsHook.hpp"

namespace protection {

    static PVOID m_object_callback_handle = NULL;

    static OB_PREOP_CALLBACK_STATUS object_pre_operation_callback( PVOID registration_context, POB_PRE_OPERATION_INFORMATION operation_info ) {
        UNREFERENCED_PARAMETER(registration_context);

        PEPROCESS target_process     = (PEPROCESS)operation_info->Object;
        HANDLE    process_identifier = PsGetProcessId(target_process);

        if (PsGetCurrentProcess() == PsInitialSystemProcess) return OB_PREOP_SUCCESS;
        if (PsGetCurrentProcess() == target_process)         return OB_PREOP_SUCCESS;

        if (filter::is_process_protected((ULONG64)(ULONG_PTR)process_identifier)) {
            const ACCESS_MASK allowed = SYNCHRONIZE | 0x1000;

            if (operation_info->Operation == OB_OPERATION_HANDLE_CREATE) {
                operation_info->Parameters->CreateHandleInformation.DesiredAccess &= allowed;
            }
            else if (operation_info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
                operation_info->Parameters->DuplicateHandleInformation.DesiredAccess &= allowed;
            }
        }

        return OB_PREOP_SUCCESS;
    }

    static NTSTATUS register_process_protection() {
        OB_OPERATION_REGISTRATION operation_registration = { 0 };
        operation_registration.ObjectType   = PsProcessType;
        operation_registration.Operations   = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
        operation_registration.PreOperation = object_pre_operation_callback;

        OB_CALLBACK_REGISTRATION registration = { 0 };
        registration.Version                    = ObGetFilterVersion();
        registration.OperationRegistrationCount = 1;
        RtlInitUnicodeString(&registration.Altitude, L"23256");
        registration.OperationRegistration      = &operation_registration;

        NTSTATUS status = ObRegisterCallbacks(&registration, &m_object_callback_handle);
        if (NT_SUCCESS(status)) {
            DbgPrintEx(0, 0, "[blade] ObRegisterCallbacks OK\n");
            return status;
        }

        DbgPrintEx(0, 0, "[blade] ObRegisterCallbacks failed %lX\n", status);
        m_object_callback_handle = NULL;
        return status;
    }

    static void unregister_process_protection() {
        if (m_object_callback_handle) {
            ObUnRegisterCallbacks(m_object_callback_handle);
            m_object_callback_handle = NULL;
            DbgPrintEx(0, 0, "[blade] ObCallback unregistered\n");
        }
    }
}
