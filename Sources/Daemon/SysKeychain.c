// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#define __STDC_WANT_LIB_EXT1__ 1
#include "SysKeychain.h"

#include <string.h>
#include <unistd.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

OSStatus xf_syskc_open(const char *path, SecKeychainRef *out_kc) {
    if (out_kc) {
        *out_kc = NULL;
    }
    if (!path || !out_kc) {
        return errSecParam;
    }
    (void)SecKeychainSetUserInteractionAllowed(FALSE);
    return SecKeychainOpen(path, out_kc);
}

OSStatus xf_syskc_create_temp(const char *path, const char *password, SecKeychainRef *out_kc) {
    if (out_kc) {
        *out_kc = NULL;
    }
    if (!path || !password || !out_kc) {
        return errSecParam;
    }
    (void)unlink(path);
    const UInt32 pw_len = (UInt32)strlen(password);
    SecKeychainRef kc = NULL;
    OSStatus st = SecKeychainCreate(path, pw_len, password, FALSE, NULL, &kc);
    if (st != errSecSuccess || !kc) {
        return (st != errSecSuccess) ? st : errSecInternalError;
    }
    OSStatus unlock_st = SecKeychainUnlock(kc, pw_len, password, TRUE);
    if (unlock_st != errSecSuccess) {
        CFRelease(kc);
        return unlock_st;
    }
    *out_kc = kc;
    return errSecSuccess;
}

static SecAccessRef create_daemon_only_access(void) {
    SecTrustedApplicationRef self_app = NULL;
    if (SecTrustedApplicationCreateFromPath(NULL, &self_app) != errSecSuccess || !self_app) {
        return NULL;
    }
    const void *items[1] = {self_app};
    CFArrayRef trusted_list = CFArrayCreate(kCFAllocatorDefault, items, 1, &kCFTypeArrayCallBacks);
    CFRelease(self_app);
    if (!trusted_list) {
        return NULL;
    }
    SecAccessRef access = NULL;
    (void)SecAccessCreate(CFSTR("XFinger Unlock Secret"), trusted_list, &access);
    CFRelease(trusted_list);
    return access;
}

OSStatus xf_syskc_delete_generic(SecKeychainRef kc, const char *service, const char *account) {
    if (!kc || !service || !account) {
        return errSecParam;
    }
    const UInt32 svc_len = (UInt32)strlen(service);
    const UInt32 acc_len = (UInt32)strlen(account);
    for (int guard = 0; guard < 8; ++guard) {
        SecKeychainItemRef item = NULL;
        OSStatus find_st = SecKeychainFindGenericPassword(
            kc, svc_len, service, acc_len, account, NULL, NULL, &item);
        if (find_st != errSecSuccess || !item) {
            break;
        }
        OSStatus del_st = SecKeychainItemDelete(item);
        CFRelease(item);
        if (del_st != errSecSuccess) {
            break;
        }
    }

    CFStringRef cf_service = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
    CFStringRef cf_account = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
    const void *kc_items[1] = {kc};
    CFArrayRef search_list = CFArrayCreate(kCFAllocatorDefault, kc_items, 1, &kCFTypeArrayCallBacks);
    if (!cf_service || !cf_account || !search_list) {
        if (cf_service) CFRelease(cf_service);
        if (cf_account) CFRelease(cf_account);
        if (search_list) CFRelease(search_list);
        return errSecAllocate;
    }

    const void *keys[4] = {kSecClass, kSecMatchSearchList, kSecAttrService, kSecAttrAccount};
    const void *vals[4] = {kSecClassGenericPassword, search_list, cf_service, cf_account};
    CFDictionaryRef query = CFDictionaryCreate(
        kCFAllocatorDefault,
        keys, vals, 4,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);

    OSStatus st = query ? SecItemDelete(query) : errSecAllocate;
    if (query) CFRelease(query);
    CFRelease(search_list);
    CFRelease(cf_account);
    CFRelease(cf_service);
    return (st == errSecItemNotFound) ? errSecSuccess : st;
}

OSStatus xf_syskc_write_generic(SecKeychainRef kc,
                                const char *service,
                                const char *account,
                                const void *bytes,
                                size_t len) {
    if (!kc || !service || !account || !bytes) {
        return errSecParam;
    }
    (void)xf_syskc_delete_generic(kc, service, account);

    CFStringRef cf_service = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
    CFStringRef cf_account = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
    CFMutableDataRef cf_data = CFDataCreateMutable(kCFAllocatorDefault, (CFIndex)len);
    if (!cf_service || !cf_account || !cf_data) {
        if (cf_service) CFRelease(cf_service);
        if (cf_account) CFRelease(cf_account);
        if (cf_data) CFRelease(cf_data);
        return errSecAllocate;
    }
    CFDataAppendBytes(cf_data, (const UInt8 *)bytes, (CFIndex)len);

    SecAccessRef access = create_daemon_only_access();
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        6,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    OSStatus st = errSecAllocate;
    if (query) {
        CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
        CFDictionarySetValue(query, kSecUseKeychain, kc);
        CFDictionarySetValue(query, kSecAttrService, cf_service);
        CFDictionarySetValue(query, kSecAttrAccount, cf_account);
        CFDictionarySetValue(query, kSecValueData, cf_data);
        if (access) {
            CFDictionarySetValue(query, kSecAttrAccess, access);
        }
        st = SecItemAdd(query, NULL);
        CFRelease(query);
    }

    if (access) CFRelease(access);
    UInt8 *mut_ptr = CFDataGetMutableBytePtr(cf_data);
    if (mut_ptr && len > 0) {
        (void)memset_s(mut_ptr, len, 0, len);
    }
    CFRelease(cf_data);
    CFRelease(cf_account);
    CFRelease(cf_service);
    return st;
}

OSStatus xf_syskc_read_generic(SecKeychainRef kc,
                               const char *service,
                               const char *account,
                               CFDataRef *out_data) {
    if (out_data) {
        *out_data = NULL;
    }
    if (!kc || !service || !account || !out_data) {
        return errSecParam;
    }

    CFStringRef cf_service = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
    CFStringRef cf_account = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
    const void *kc_items[1] = {kc};
    CFArrayRef search_list = CFArrayCreate(kCFAllocatorDefault, kc_items, 1, &kCFTypeArrayCallBacks);
    if (!cf_service || !cf_account || !search_list) {
        if (cf_service) CFRelease(cf_service);
        if (cf_account) CFRelease(cf_account);
        if (search_list) CFRelease(search_list);
        return errSecAllocate;
    }

    const void *keys[6] = {
        kSecClass, kSecMatchSearchList, kSecAttrService,
        kSecAttrAccount, kSecReturnData, kSecMatchLimit
    };
    const void *vals[6] = {
        kSecClassGenericPassword, search_list, cf_service,
        cf_account, kCFBooleanTrue, kSecMatchLimitOne
    };
    CFDictionaryRef query = CFDictionaryCreate(
        kCFAllocatorDefault,
        keys, vals, 6,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);

    CFTypeRef result = NULL;
    OSStatus st = query ? SecItemCopyMatching(query, &result) : errSecAllocate;
    if (query) CFRelease(query);
    CFRelease(search_list);
    CFRelease(cf_account);
    CFRelease(cf_service);

    if (st == errSecSuccess) {
        if (result && CFGetTypeID(result) == CFDataGetTypeID()) {
            *out_data = (CFDataRef)result;
        } else {
            if (result) CFRelease(result);
            return errSecDecode;
        }
    }
    return st;
}

#pragma clang diagnostic pop
