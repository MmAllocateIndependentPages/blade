#pragma once

#include "../Utility/Utility.hpp"

namespace filter {

    typedef struct _filter_entry_s {
        struct _filter_entry_s* next;
        UNICODE_STRING          name;
    } filter_entry_t;

    typedef struct _protected_entry_s {
        struct _protected_entry_s* next;
        ULONG64                    process_id;
    } protected_entry_t;

    static filter_entry_t*    m_filter_list_head         = NULL;
    static KSPIN_LOCK         m_filter_lock;
    static BOOLEAN            m_filter_lock_initialized  = FALSE;

    static protected_entry_t* m_protected_list_head         = NULL;
    static KSPIN_LOCK         m_protected_lock;
    static BOOLEAN            m_protected_lock_initialized  = FALSE;

    // Needle storage: each entry is (char_count, xor-encoded-byte-array).
    // Bytes are the wide-char little-endian representation XORed with 0x5A per
    // byte. Decoded into a stack buffer only at the moment of comparison, then
    // wiped with RtlSecureZeroMemory. This keeps the plaintext names out of
    // .rdata where a RAM-dump `strings` grep would otherwise find them.
    // Decoded forms (DO NOT REFERENCE DIRECTLY — stay in source comments
    // only, which never reach the compiled binary):
    //   k_blk0 = "continuity"   (mod + jar artifacts)
    //   k_blk1 = "jnidispatch"  (shim / BYOVD temp drops)
    //   k_blk2 = "blade"        (this driver's own file names)
    //   k_blk3 = "iqvw64e"      (Intel vulnerable driver kdmapper uses)
    //   k_blk4 = "kdmapper"     (loader sources)
    //   k_blk5 = "mpper"        (shortened kdmapper filename variants)
    static const UCHAR k_blk0[] = { 0x39,0x5A,0x35,0x5A,0x34,0x5A,0x2E,0x5A,0x33,0x5A,0x34,0x5A,0x2F,0x5A,0x33,0x5A,0x2E,0x5A,0x23,0x5A };
    static const UCHAR k_blk1[] = { 0x30,0x5A,0x34,0x5A,0x33,0x5A,0x3E,0x5A,0x33,0x5A,0x29,0x5A,0x2A,0x5A,0x3B,0x5A,0x2E,0x5A,0x39,0x5A,0x32,0x5A };
    static const UCHAR k_blk2[] = { 0x38,0x5A,0x36,0x5A,0x3B,0x5A,0x3E,0x5A,0x3F,0x5A };
    static const UCHAR k_blk3[] = { 0x33,0x5A,0x2B,0x5A,0x2C,0x5A,0x2D,0x5A,0x6C,0x5A,0x6E,0x5A,0x3F,0x5A };
    static const UCHAR k_blk4[] = { 0x31,0x5A,0x3E,0x5A,0x37,0x5A,0x3B,0x5A,0x2A,0x5A,0x2A,0x5A,0x3F,0x5A,0x28,0x5A };
    static const UCHAR k_blk5[] = { 0x37,0x5A,0x2A,0x5A,0x2A,0x5A,0x3F,0x5A,0x28,0x5A };

    typedef struct _blocked_needle_s {
        const UCHAR* bytes;
        USHORT       chars;
    } blocked_needle_t;

    static const blocked_needle_t m_always_blocked_needles[] = {
        { k_blk0, 10 },
        { k_blk1, 11 },
        { k_blk2,  5 },
        { k_blk3,  7 },
        { k_blk4,  8 },
        { k_blk5,  5 },
    };
    static const ULONG m_always_blocked_count = sizeof(m_always_blocked_needles) / sizeof(m_always_blocked_needles[0]);

    static ULONG wide_length(const wchar_t* string) {
        ULONG length = 0;
        while (string[length] != L'\0') length++;
        return length;
    }

    static BOOLEAN name_matches_always_blocked(const wchar_t* file_name, ULONG file_name_length) {
        wchar_t decoded[32];
        BOOLEAN hit = FALSE;
        for (ULONG entry_index = 0; entry_index < m_always_blocked_count && !hit; entry_index++) {
            USHORT chars = m_always_blocked_needles[entry_index].chars;
            if (chars == 0 || chars > 32) continue;
            const UCHAR* src = m_always_blocked_needles[entry_index].bytes;
            for (USHORT i = 0; i < chars; i++) {
                UCHAR lo = (UCHAR)(src[i*2]     ^ 0x5A);
                UCHAR hi = (UCHAR)(src[i*2 + 1] ^ 0x5A);
                decoded[i] = (wchar_t)((USHORT)lo | ((USHORT)hi << 8));
            }
            if (util::wide_string_contains(file_name, file_name_length, decoded, chars) >= 0) {
                hit = TRUE;
            }
            RtlSecureZeroMemory(decoded, sizeof(decoded));
        }
        return hit;
    }

    static void initialize_filter_list() {
        KeInitializeSpinLock(&m_filter_lock);
        m_filter_lock_initialized = TRUE;
    }

    static void initialize_protected_list() {
        KeInitializeSpinLock(&m_protected_lock);
        m_protected_lock_initialized = TRUE;
    }

    static BOOLEAN has_any_filters() {
        return (m_filter_list_head != NULL) || (m_always_blocked_count > 0);
    }

    static NTSTATUS add_filter(PWCHAR name, ULONG byte_length) {
        if (!m_filter_lock_initialized) return STATUS_UNSUCCESSFUL;

        filter_entry_t* entry = (filter_entry_t*)ExAllocatePoolWithTag(NonPagedPool, sizeof(filter_entry_t), POOL_TAG);
        if (!entry) return STATUS_INSUFFICIENT_RESOURCES;
        RtlZeroMemory(entry, sizeof(filter_entry_t));

        entry->name.Buffer = (PWCHAR)ExAllocatePoolWithTag(NonPagedPool, byte_length, POOL_TAG);
        if (!entry->name.Buffer) {
            ExFreePoolWithTag(entry, POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlCopyMemory(entry->name.Buffer, name, byte_length);
        entry->name.Length        = (USHORT)byte_length;
        entry->name.MaximumLength = (USHORT)byte_length;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_filter_lock, &previous_irql);

        if (!m_filter_list_head) {
            m_filter_list_head = entry;
        }
        else {
            filter_entry_t* walker = m_filter_list_head;
            while (walker->next) walker = walker->next;
            walker->next = entry;
        }

        KeReleaseSpinLock(&m_filter_lock, previous_irql);

        DbgPrintEx(0, 0, "[blade] filter added: %wZ (%u bytes)\n", &entry->name, byte_length);
        return STATUS_SUCCESS;
    }

    static NTSTATUS remove_filter(PWCHAR name, ULONG byte_length) {
        if (!m_filter_lock_initialized) return STATUS_UNSUCCESSFUL;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_filter_lock, &previous_irql);

        filter_entry_t* previous_entry = NULL;
        filter_entry_t* walker         = m_filter_list_head;

        while (walker) {
            if (walker->name.Length == byte_length &&
                util::wide_string_equal(walker->name.Buffer, name, byte_length / sizeof(WCHAR))) {
                if (previous_entry) previous_entry->next = walker->next;
                else                m_filter_list_head  = walker->next;

                KeReleaseSpinLock(&m_filter_lock, previous_irql);
                ExFreePoolWithTag(walker->name.Buffer, POOL_TAG);
                ExFreePoolWithTag(walker, POOL_TAG);
                DbgPrintEx(0, 0, "[blade] filter removed\n");
                return STATUS_SUCCESS;
            }
            previous_entry = walker;
            walker         = walker->next;
        }

        KeReleaseSpinLock(&m_filter_lock, previous_irql);
        return STATUS_NOT_FOUND;
    }

    static void cleanup_filter_list() {
        if (!m_filter_lock_initialized) return;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_filter_lock, &previous_irql);

        filter_entry_t* walker = m_filter_list_head;
        while (walker) {
            filter_entry_t* next_entry = walker->next;
            ExFreePoolWithTag(walker->name.Buffer, POOL_TAG);
            ExFreePoolWithTag(walker, POOL_TAG);
            walker = next_entry;
        }
        m_filter_list_head = NULL;

        KeReleaseSpinLock(&m_filter_lock, previous_irql);
    }

    static BOOLEAN is_process_protected(ULONG64 process_id) {
        if (!m_protected_list_head) return FALSE;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_protected_lock, &previous_irql);

        protected_entry_t* walker = m_protected_list_head;
        BOOLEAN            found  = FALSE;
        while (walker) {
            if (walker->process_id == process_id) { found = TRUE; break; }
            walker = walker->next;
        }

        KeReleaseSpinLock(&m_protected_lock, previous_irql);
        return found;
    }

    static NTSTATUS add_protected_process(ULONG64 process_id) {
        if (!m_protected_lock_initialized) return STATUS_UNSUCCESSFUL;

        protected_entry_t* entry = (protected_entry_t*)ExAllocatePoolWithTag(NonPagedPool, sizeof(protected_entry_t), POOL_TAG);
        if (!entry) return STATUS_INSUFFICIENT_RESOURCES;
        RtlZeroMemory(entry, sizeof(protected_entry_t));
        entry->process_id = process_id;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_protected_lock, &previous_irql);
        entry->next           = m_protected_list_head;
        m_protected_list_head = entry;
        KeReleaseSpinLock(&m_protected_lock, previous_irql);

        DbgPrintEx(0, 0, "[blade] protected process %llu\n", process_id);
        return STATUS_SUCCESS;
    }

    static NTSTATUS remove_protected_process(ULONG64 process_id) {
        if (!m_protected_lock_initialized) return STATUS_UNSUCCESSFUL;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_protected_lock, &previous_irql);

        protected_entry_t* previous_entry = NULL;
        protected_entry_t* walker         = m_protected_list_head;

        while (walker) {
            if (walker->process_id == process_id) {
                if (previous_entry) previous_entry->next   = walker->next;
                else                m_protected_list_head  = walker->next;

                KeReleaseSpinLock(&m_protected_lock, previous_irql);
                ExFreePoolWithTag(walker, POOL_TAG);
                DbgPrintEx(0, 0, "[blade] unprotected process %llu\n", process_id);
                return STATUS_SUCCESS;
            }
            previous_entry = walker;
            walker         = walker->next;
        }

        KeReleaseSpinLock(&m_protected_lock, previous_irql);
        return STATUS_NOT_FOUND;
    }

    static void cleanup_protected_list() {
        if (!m_protected_lock_initialized) return;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_protected_lock, &previous_irql);

        protected_entry_t* walker = m_protected_list_head;
        while (walker) {
            protected_entry_t* next_entry = walker->next;
            ExFreePoolWithTag(walker, POOL_TAG);
            walker = next_entry;
        }
        m_protected_list_head = NULL;

        KeReleaseSpinLock(&m_protected_lock, previous_irql);
    }

    // ---------------- Parent-FRN -> real-path leak check ----------------
    //
    // A USN record whose own filename does not match our filter substrings
    // (e.g. "Entry.obj", "Memory.obj" sitting inside "built-blade-fix")
    // still leaks its full path, because tools like JournalTrace do a
    // side-channel NtQueryInformationFile(ParentFRN) lookup.
    //
    // To stop that, we open the parent by its file ID in the kernel, ask
    // NTFS for the normalized name, and check that against the same filter
    // substrings. Results are cached per-FRN so each parent dir is only
    // resolved once per boot.
    static HANDLE          m_volume_root_handle_c       = NULL;
    static BOOLEAN         m_volume_root_handle_tried   = FALSE;

    typedef struct _frn_cache_entry_s {
        UCHAR   parent_frn_bytes[16];
        USHORT  key_bytes;
        BOOLEAN valid;
        BOOLEAN leaks;
    } frn_cache_entry_t;

    static const ULONG FRN_CACHE_SIZE = 512;
    static frn_cache_entry_t m_frn_cache[FRN_CACHE_SIZE];
    static ULONG             m_frn_cache_next = 0;
    static KSPIN_LOCK        m_frn_cache_lock;
    static BOOLEAN           m_frn_cache_initialized = FALSE;

    static void ensure_frn_cache_initialized() {
        if (m_frn_cache_initialized) return;
        KeInitializeSpinLock(&m_frn_cache_lock);
        RtlZeroMemory(m_frn_cache, sizeof(m_frn_cache));
        m_frn_cache_next        = 0;
        m_frn_cache_initialized = TRUE;
    }

    static BOOLEAN frn_bytes_equal(const UCHAR* a, const UCHAR* b, SIZE_T n) {
        for (SIZE_T i = 0; i < n; i++) if (a[i] != b[i]) return FALSE;
        return TRUE;
    }

    // Returns TRUE if cache has an entry, writes the stored result into *leaks_out.
    static BOOLEAN frn_cache_lookup(const UCHAR* key, USHORT key_bytes, BOOLEAN* leaks_out) {
        for (ULONG i = 0; i < FRN_CACHE_SIZE; i++) {
            if (!m_frn_cache[i].valid) continue;
            if (m_frn_cache[i].key_bytes != key_bytes) continue;
            if (frn_bytes_equal(m_frn_cache[i].parent_frn_bytes, key, key_bytes)) {
                *leaks_out = m_frn_cache[i].leaks;
                return TRUE;
            }
        }
        return FALSE;
    }

    static void frn_cache_insert(const UCHAR* key, USHORT key_bytes, BOOLEAN leaks) {
        ULONG slot = m_frn_cache_next;
        m_frn_cache_next = (m_frn_cache_next + 1) % FRN_CACHE_SIZE;
        RtlZeroMemory(m_frn_cache[slot].parent_frn_bytes, 16);
        for (USHORT i = 0; i < key_bytes && i < 16; i++) {
            m_frn_cache[slot].parent_frn_bytes[i] = key[i];
        }
        m_frn_cache[slot].key_bytes = key_bytes;
        m_frn_cache[slot].valid     = TRUE;
        m_frn_cache[slot].leaks     = leaks;
    }

    static HANDLE get_volume_root_handle_c() {
        if (m_volume_root_handle_c) return m_volume_root_handle_c;
        if (m_volume_root_handle_tried) return NULL;
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) return NULL;

        UNICODE_STRING    vol_name = RTL_CONSTANT_STRING(L"\\??\\C:\\");
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK   iosb;
        HANDLE            handle = NULL;

        InitializeObjectAttributes(&oa, &vol_name,
                                   OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                                   NULL, NULL);

        NTSTATUS st = ZwCreateFile(
            &handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            NULL, 0);

        m_volume_root_handle_tried = TRUE;
        if (!NT_SUCCESS(st)) {
            DbgPrintEx(0, 0, "[blade] volume root open failed %lX\n", st);
            return NULL;
        }
        m_volume_root_handle_c = handle;
        return handle;
    }

    // Called OUTSIDE the filter spinlock (uses only static substrings so no
    // dynamic-filter lock is needed). Opens parent by FileID, queries the
    // normalized path, checks against m_always_blocked_substrings. Cached.
    static BOOLEAN parent_frn_leaks_filter(const UCHAR* parent_frn, USHORT key_bytes) {
        ensure_frn_cache_initialized();

        // Null parent FRN -> no leak possible
        BOOLEAN all_zero = TRUE;
        for (USHORT i = 0; i < key_bytes; i++) {
            if (parent_frn[i]) { all_zero = FALSE; break; }
        }
        if (all_zero) return FALSE;

        BOOLEAN cached_result;
        KIRQL   cache_irql;
        KeAcquireSpinLock(&m_frn_cache_lock, &cache_irql);
        BOOLEAN hit = frn_cache_lookup(parent_frn, key_bytes, &cached_result);
        KeReleaseSpinLock(&m_frn_cache_lock, cache_irql);
        if (hit) return cached_result;

        if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;

        HANDLE vol = get_volume_root_handle_c();
        if (!vol) return FALSE;

        // Build FileID buffer (zero-padded to 16 bytes for v3).
        UCHAR id_bytes[16] = {0};
        for (USHORT i = 0; i < key_bytes && i < 16; i++) id_bytes[i] = parent_frn[i];

        UNICODE_STRING id_name;
        id_name.Buffer        = (PWCHAR)id_bytes;
        id_name.Length        = key_bytes;
        id_name.MaximumLength = key_bytes;

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &id_name,
                                   OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                                   vol, NULL);

        HANDLE          h = NULL;
        IO_STATUS_BLOCK iosb;
        NTSTATUS st = ZwCreateFile(
            &h, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_OPEN_BY_FILE_ID | FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
            NULL, 0);

        BOOLEAN leaks = FALSE;
        if (NT_SUCCESS(st)) {
            const ULONG query_buf_size = 2048;
            PVOID query_buf = ExAllocatePoolWithTag(NonPagedPool, query_buf_size, POOL_TAG);
            if (query_buf) {
                FILE_NAME_INFORMATION* ni = (FILE_NAME_INFORMATION*)query_buf;
                NTSTATUS qst = ZwQueryInformationFile(h, &iosb, ni, query_buf_size, FileNameInformation);
                if (NT_SUCCESS(qst) && ni->FileNameLength >= sizeof(WCHAR)) {
                    ULONG chars = ni->FileNameLength / sizeof(WCHAR);
                    if (name_matches_always_blocked(ni->FileName, chars)) {
                        leaks = TRUE;
                    }
                }
                ExFreePoolWithTag(query_buf, POOL_TAG);
            }
            ZwClose(h);
        }

        KeAcquireSpinLock(&m_frn_cache_lock, &cache_irql);
        frn_cache_insert(parent_frn, key_bytes, leaks);
        KeReleaseSpinLock(&m_frn_cache_lock, cache_irql);
        return leaks;
    }

    // Extract the parent FRN from a record and ask parent_frn_leaks_filter.
    // Must be called at PASSIVE_LEVEL and WITHOUT the filter spinlock held.
    static BOOLEAN record_parent_path_leaks(PUSN_RECORD record) {
        if (record->MajorVersion == 2) {
            UCHAR id[8];
            RtlCopyMemory(id, &record->ParentFileReferenceNumber, 8);
            return parent_frn_leaks_filter(id, 8);
        }
        else if (record->MajorVersion == 3) {
            usn_record_v3_t* r3 = (usn_record_v3_t*)record;
            return parent_frn_leaks_filter(r3->parent_file_reference_number, 16);
        }
        return FALSE;
    }

    static BOOLEAN record_is_filtered_unsafe(PUSN_RECORD record) {
        PWCHAR file_name        = NULL;
        USHORT file_name_length = 0;

        if (record->MajorVersion == 2) {
            if (record->FileNameLength == 0) return FALSE;
            if ((ULONG)record->FileNameOffset + record->FileNameLength > record->RecordLength) return FALSE;
            file_name        = record->FileName;
            file_name_length = record->FileNameLength;
        }
        else if (record->MajorVersion == 3) {
            usn_record_v3_t* record_v3 = (usn_record_v3_t*)record;
            if (record_v3->file_name_length == 0) return FALSE;
            if ((ULONG)record_v3->file_name_offset + record_v3->file_name_length > record_v3->record_length) return FALSE;
            file_name        = record_v3->file_name;
            file_name_length = record_v3->file_name_length;
        }
        else {
            return FALSE;
        }

        ULONG file_name_chars = file_name_length / sizeof(WCHAR);

        if (name_matches_always_blocked(file_name, file_name_chars)) {
            return TRUE;
        }

        filter_entry_t* walker = m_filter_list_head;
        while (walker) {
            if (util::wide_string_contains(file_name, file_name_chars, walker->name.Buffer, walker->name.Length / sizeof(WCHAR)) >= 0) {
                return TRUE;
            }
            walker = walker->next;
        }
        return FALSE;
    }

    static ULONG64 sanitize_fs_control_buffer(PVOID buffer, ULONG64 length) {
        if (!has_any_filters()) return length;
        if (length <= sizeof(USN)) return length;

        PVOID staging = ExAllocatePoolWithTag(NonPagedPool, (SIZE_T)length, POOL_TAG);
        if (!staging) return length;

        RtlCopyMemory(staging, buffer, sizeof(USN));

        PUSN_RECORD record         = (PUSN_RECORD)(((PUCHAR)buffer) + sizeof(USN));
        ULONG64     remaining      = length - sizeof(USN);
        ULONG64     write_position = sizeof(USN);

        while (remaining >= sizeof(ULONG) * 2) {
            if (record->RecordLength == 0) break;
            if (record->RecordLength > remaining) break;

            // Parent-chain path leak check runs OUTSIDE the filter spinlock
            // (uses only static substrings + its own cache lock). This is
            // what catches "Entry.obj" sitting in "built-blade-fix" — the
            // leaf name misses our filter but the parent dir matches.
            BOOLEAN drop = record_parent_path_leaks(record);

            if (!drop) {
                KIRQL leaf_irql;
                KeAcquireSpinLock(&m_filter_lock, &leaf_irql);
                drop = record_is_filtered_unsafe(record);
                KeReleaseSpinLock(&m_filter_lock, leaf_irql);
            }

            if (!drop) {
                RtlCopyMemory((PUCHAR)staging + write_position, record, record->RecordLength);
                write_position += record->RecordLength;
            }

            remaining -= record->RecordLength;
            record     = (PUSN_RECORD)(((PUCHAR)record) + record->RecordLength);
        }

        RtlCopyMemory(buffer, staging, (SIZE_T)write_position);
        if (write_position < length) {
            RtlZeroMemory((PUCHAR)buffer + write_position, (SIZE_T)(length - write_position));
        }

        ExFreePoolWithTag(staging, POOL_TAG);
        return write_position;
    }

    // In-place sanitizer for FSCTL_READ_USN_JOURNAL / FSCTL_ENUM_USN_DATA
    // output. Preserves ALL record lengths and the overall buffer length so
    // the caller's cursor (next-USN / next-FRN at buffer[0..8]) and record
    // count stay exactly what NTFS produced. For each filtered record we
    // zero the variable-length FileName bytes at FileNameOffset for
    // FileNameLength bytes, then overwrite with a lone L"." (single wide
    // char) and set FileNameLength = sizeof(WCHAR). Scanners that match
    // on filename substring see nothing meaningful (just "."); scanners
    // that walk records by RecordLength keep walking cleanly; and strict
    // readers like fsutil / JournalTrace that validate FileNameLength > 0
    // against record-internal consistency no longer bail with
    // STATUS_DATA_ERROR (0xC000003E).
    static void sanitize_fs_control_buffer_inplace(PVOID buffer, ULONG64 length) {
        if (!has_any_filters()) return;
        if (!buffer || length <= sizeof(USN)) return;

        PUCHAR cursor    = (PUCHAR)buffer + sizeof(USN);
        ULONG64 remaining = length - sizeof(USN);

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_filter_lock, &previous_irql);

        while (remaining >= 60) {   // minimum USN_RECORD_V2 size
            PUSN_RECORD record = (PUSN_RECORD)cursor;
            ULONG record_length = record->RecordLength;
            if (record_length == 0 || record_length > remaining) break;
            if ((record_length & 0x7) != 0) break;

            if (record_is_filtered_unsafe(record)) {
                USHORT name_length = 0;
                USHORT name_offset = 0;
                if (record->MajorVersion == 2) {
                    name_length = record->FileNameLength;
                    name_offset = record->FileNameOffset;
                }
                else if (record->MajorVersion == 3) {
                    usn_record_v3_t* r3 = (usn_record_v3_t*)record;
                    name_length = r3->file_name_length;
                    name_offset = r3->file_name_offset;
                }
                if (name_length >= sizeof(WCHAR) &&
                    (ULONG)name_offset + name_length <= record_length) {
                    // Zero the full original slot (prevents trailing garbage
                    // beyond the new 1-char length), then write a single
                    // period as the replacement filename.
                    RtlZeroMemory(cursor + name_offset, name_length);
                    *(WCHAR UNALIGNED*)(cursor + name_offset) = L'.';
                    USHORT new_name_length = (USHORT)sizeof(WCHAR);
                    if (record->MajorVersion == 2) {
                        record->FileNameLength = new_name_length;
                    }
                    else {
                        usn_record_v3_t* r3 = (usn_record_v3_t*)record;
                        r3->file_name_length = new_name_length;
                    }
                }
                // Also wipe FileReferenceNumber + ParentFileReferenceNumber
                // so tools that do side-channel path resolution (JournalTrace
                // calls NtQueryInformationFile on the ParentFRN to display
                // the full path) get back STATUS_INVALID_PARAMETER instead
                // of resolving to the real "C:\...\continuity\..." path.
                //
                // Safe wrt the earlier STATUS_DATA_ERROR issue: that was a
                // NextRecord/RecordLength traversal failure caused by
                // FileNameLength=0 shrinking the computed record size.
                // FRN values are opaque IDs - they don't participate in
                // record size, NextRecord stepping, or buffer alignment,
                // so zeroing them cannot corrupt the record stream.
                // The on-disk $UsnJrnl:$J is never touched; we only mutate
                // the output buffer on the FSCTL return path.
                if (record->MajorVersion == 2) {
                    record->FileReferenceNumber       = 0;
                    record->ParentFileReferenceNumber = 0;
                }
                else if (record->MajorVersion == 3) {
                    usn_record_v3_t* r3 = (usn_record_v3_t*)record;
                    RtlZeroMemory(&r3->file_reference_number,        sizeof(r3->file_reference_number));
                    RtlZeroMemory(&r3->parent_file_reference_number, sizeof(r3->parent_file_reference_number));
                }
            }

            cursor    += record_length;
            remaining -= record_length;
        }

        KeReleaseSpinLock(&m_filter_lock, previous_irql);
    }

    static ULONG64 sanitize_raw_usn_buffer(PVOID buffer, ULONG64 length) {
        if (!has_any_filters()) return length;
        if (!buffer || length < sizeof(ULONG) * 2) return length;

        PUCHAR  cursor    = (PUCHAR)buffer;
        ULONG64 remaining = length;

        KIRQL previous_irql;
        KeAcquireSpinLock(&m_filter_lock, &previous_irql);

        while (remaining >= 48) {
            PUSN_RECORD record        = (PUSN_RECORD)cursor;
            ULONG       record_length = record->RecordLength;

            if (record_length >= 48 &&
                record_length <= remaining &&
                (record_length & 0x7) == 0 &&
                (record->MajorVersion == 2 || record->MajorVersion == 3)) {
                if (record_is_filtered_unsafe(record)) {
                    RtlZeroMemory(cursor + sizeof(ULONG), record_length - sizeof(ULONG));
                }
                cursor    += record_length;
                remaining -= record_length;
            }
            else {
                cursor    += 8;
                remaining -= 8;
            }
        }

        KeReleaseSpinLock(&m_filter_lock, previous_irql);
        return length;
    }
}
