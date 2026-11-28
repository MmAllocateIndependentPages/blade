#pragma once
#pragma warning(disable: 4996)

#include <ntifs.h>
#include <ntddk.h>
#include <intrin.h>
#include <ntimage.h>

// Strip every DbgPrintEx call project-wide so no plaintext "[blade] ..." /
// "[Kurasagi] ..." strings end up in the .rdata section where a RAM-dump
// strings grep would find them. Must come AFTER the <ntddk.h> / <ntifs.h>
// includes that declare the real DbgPrintEx. Compiles to ((void)0), the
// variadic arguments are never evaluated so there's zero runtime cost.
#ifdef DbgPrintEx
#undef DbgPrintEx
#endif
#define DbgPrintEx(ComponentId, Level, Format, ...) ((void)0)

extern "C" {
    NTSTATUS NTAPI ZwQuerySystemInformation(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength
    );

    NTSTATUS NTAPI ObReferenceObjectByName(
        PUNICODE_STRING ObjectPath,
        ULONG Attributes,
        PACCESS_STATE PassedAccessState,
        ACCESS_MASK DesiredAccess,
        POBJECT_TYPE ObjectType,
        KPROCESSOR_MODE AccessMode,
        PVOID ParseContext,
        PVOID* ObjectPtr
    );

    NTSTATUS NTAPI MmCopyVirtualMemory(
        PEPROCESS SourceProcess,
        PVOID SourceAddress,
        PEPROCESS TargetProcess,
        PVOID TargetAddress,
        SIZE_T BufferSize,
        KPROCESSOR_MODE PreviousMode,
        PSIZE_T ReturnSize
    );

    __declspec( dllimport ) POBJECT_TYPE* IoDriverObjectType;
}