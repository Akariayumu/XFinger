// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#ifndef XF_SYS_KEYCHAIN_H
#define XF_SYS_KEYCHAIN_H

#include <Security/Security.h>
#include <stddef.h>

OSStatus xf_syskc_open(const char * _Nonnull path,
                       SecKeychainRef _Nullable * _Nonnull out_kc);

OSStatus xf_syskc_create_temp(const char * _Nonnull path,
                              const char * _Nonnull password,
                              SecKeychainRef _Nullable * _Nonnull out_kc);

OSStatus xf_syskc_write_generic(SecKeychainRef _Nonnull kc,
                                const char * _Nonnull service,
                                const char * _Nonnull account,
                                const void * _Nonnull bytes,
                                size_t len);

OSStatus xf_syskc_read_generic(SecKeychainRef _Nonnull kc,
                               const char * _Nonnull service,
                               const char * _Nonnull account,
                               CFDataRef _Nullable * _Nonnull out_data);

OSStatus xf_syskc_delete_generic(SecKeychainRef _Nonnull kc,
                                 const char * _Nonnull service,
                                 const char * _Nonnull account);

#endif /* XF_SYS_KEYCHAIN_H */
