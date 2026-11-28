#pragma once

#include "Imports.hpp"

#define SYSTEM_MODULE_INFORMATION 11
#define POOL_TAG 'Blde'

typedef struct _process_module_info_s {
    HANDLE  section;
    PVOID   mapped_base;
    PVOID   image_base;
    ULONG   image_size;
    ULONG   flags;
    USHORT  load_order_index;
    USHORT  init_order_index;
    USHORT  load_count;
    USHORT  offset_to_file_name;
    UCHAR   full_path_name[256];
} process_module_info_t;

typedef struct _process_module_list_s {
    ULONG                 number_of_modules;
    process_module_info_t modules[1];
} process_module_list_t;

#ifndef _USN_RECORD_V3_DEFINED
#define _USN_RECORD_V3_DEFINED
typedef struct _usn_record_v3_s {
    ULONG         record_length;
    USHORT        major_version;
    USHORT        minor_version;
    UCHAR         file_reference_number[16];
    UCHAR         parent_file_reference_number[16];
    USN           usn;
    LARGE_INTEGER time_stamp;
    ULONG         reason;
    ULONG         source_info;
    ULONG         security_id;
    ULONG         file_attributes;
    USHORT        file_name_length;
    USHORT        file_name_offset;
    WCHAR         file_name[1];
} usn_record_v3_t;
#endif
