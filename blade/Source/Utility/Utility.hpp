#pragma once

#include "Structs.hpp"

namespace util {

    static int wide_string_contains(const wchar_t* haystack, ULONG haystack_length,
                                    const wchar_t* needle,   ULONG needle_length) {
        if (haystack_length < needle_length || needle_length == 0) return -1;

        for (ULONG outer = 0; outer <= haystack_length - needle_length; outer++) {
            BOOLEAN matched = TRUE;
            for (ULONG inner = 0; inner < needle_length; inner++) {
                wchar_t left_char  = haystack[outer + inner];
                wchar_t right_char = needle[inner];
                if (left_char  >= L'A' && left_char  <= L'Z') left_char  += 32;
                if (right_char >= L'A' && right_char <= L'Z') right_char += 32;
                if (left_char != right_char) { matched = FALSE; break; }
            }
            if (matched) return (int)outer;
        }
        return -1;
    }

    static BOOLEAN wide_string_equal(const wchar_t* left, const wchar_t* right, ULONG length) {
        for (ULONG index = 0; index < length; index++) {
            if (left[index] != right[index]) return FALSE;
        }
        return TRUE;
    }
}
