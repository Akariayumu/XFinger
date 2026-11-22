/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Minimal zero-dependency GLib shim for standalone compilation of
 * vendor/fte3600/{auth.c,auth_profiles.c,sam7-brisk} on macOS & Linux.
 */
#ifndef XFINGER_GLIB_SHIM_H
#define XFINGER_GLIB_SHIM_H

#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include <assert.h>
#include <float.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
static inline void explicit_bzero(void *buf, size_t len) {
    if (buf && len > 0) {
        (void)memset_s(buf, len, 0, len);
    }
}
#endif

#ifdef __cplusplus
#define G_BEGIN_DECLS extern "C" {
#define G_END_DECLS   }
#else
#define G_BEGIN_DECLS
#define G_END_DECLS
#endif

G_BEGIN_DECLS

typedef int            gboolean;
typedef char           gchar;
typedef int            gint;
typedef unsigned int   guint;
typedef int32_t        gint32;
typedef uint8_t        guint8;
typedef uint16_t       guint16;
typedef uint32_t       guint32;
typedef uint64_t       guint64;
typedef size_t         gsize;
typedef ptrdiff_t      gssize;
typedef float          gfloat;
typedef double         gdouble;
typedef void          *gpointer;
typedef const void    *gconstpointer;
typedef uint32_t       GQuark;
typedef volatile int   gatomicrefcount;
typedef gint         (*GCompareFunc)(gconstpointer a, gconstpointer b);

#ifndef FALSE
#define FALSE 0
#endif
#ifndef TRUE
#define TRUE  1
#endif

#define G_MAXINT     INT_MAX
#define G_MAXUINT    UINT_MAX
#define G_MAXUINT16  UINT16_MAX
#define G_MAXUINT32  UINT32_MAX
#define G_MAXSIZE    SIZE_MAX
#define G_MAXDOUBLE  DBL_MAX

#define G_N_ELEMENTS(arr) (sizeof(arr) / sizeof((arr)[0]))
#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
#ifndef CLAMP
#define CLAMP(x, low, high) (((x) > (high)) ? (high) : (((x) < (low)) ? (low) : (x)))
#endif

#define G_STATIC_ASSERT(expr) _Static_assert(expr, #expr)
#define g_assert(expr)        assert(expr)
#define g_warning(...)        do { fprintf(stderr, "fte3600 warning: " __VA_ARGS__); fputc('\n', stderr); } while (0)

static inline gpointer g_malloc(gsize n_bytes) {
    if (n_bytes == 0) return NULL;
    gpointer p = malloc(n_bytes);
    if (!p) abort();
    return p;
}

static inline gpointer g_malloc0(gsize n_bytes) {
    if (n_bytes == 0) return NULL;
    gpointer p = calloc(1, n_bytes);
    if (!p) abort();
    return p;
}

static inline void g_free(gpointer mem) {
    free(mem);
}

#define g_new(struct_type, n_structs)  ((struct_type *)g_malloc(sizeof(struct_type) * (gsize)(n_structs)))
#define g_new0(struct_type, n_structs) ((struct_type *)g_malloc0(sizeof(struct_type) * (gsize)(n_structs)))

static inline gchar *g_strdup_printf(const gchar *fmt, ...) __attribute__((format(printf, 1, 2)));
static inline gchar *g_strdup_printf(const gchar *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return NULL;
    }
    gchar *buf = (gchar *)g_malloc((gsize)n + 1u);
    vsnprintf(buf, (gsize)n + 1u, fmt, ap2);
    va_end(ap2);
    return buf;
}

#define g_steal_pointer(pp) \
    (__extension__ ({ \
        __typeof__(*(pp)) *_p = (pp); \
        __typeof__(*_p) _val = *_p; \
        *_p = NULL; \
        _val; \
    }))

#define g_clear_pointer(pp, destroy) \
    do { \
        __typeof__(*(pp)) *_p = (pp); \
        __typeof__(*_p) _val = *_p; \
        *_p = NULL; \
        if (_val) (destroy)(_val); \
    } while (0)

static inline void _xf_glib_autofree(void *p) {
    void **pp = (void **)p;
    if (pp && *pp) {
        free(*pp);
        *pp = NULL;
    }
}

#define g_autofree __attribute__((cleanup(_xf_glib_autofree)))

#define _G_AUTOPTR_FUNC_NAME(TypeName) _glib_autoptr_cleanup_##TypeName
#define _G_AUTOPTR_TYPENAME(TypeName)  TypeName##_autoptr
#define _G_AUTO_FUNC_NAME(TypeName)    _glib_auto_cleanup_##TypeName

#define G_DEFINE_AUTOPTR_CLEANUP_FUNC(TypeName, func) \
    typedef TypeName *_G_AUTOPTR_TYPENAME(TypeName); \
    static inline void _G_AUTOPTR_FUNC_NAME(TypeName)(TypeName **_ptr) { \
        if (_ptr && *_ptr) { (func)(*_ptr); *_ptr = NULL; } \
    }

#define G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(TypeName, func) \
    static inline void _G_AUTO_FUNC_NAME(TypeName)(TypeName *_ptr) { \
        if (_ptr) (func)(_ptr); \
    }

#define g_autoptr(TypeName) __attribute__((cleanup(_G_AUTOPTR_FUNC_NAME(TypeName)))) _G_AUTOPTR_TYPENAME(TypeName)
#define g_auto(TypeName)    __attribute__((cleanup(_G_AUTO_FUNC_NAME(TypeName)))) TypeName

/* Atomic refcounting */
static inline void g_atomic_ref_count_init(gatomicrefcount *arc) {
    __atomic_store_n(arc, 1, __ATOMIC_SEQ_CST);
}
static inline void g_atomic_ref_count_inc(gatomicrefcount *arc) {
    (void)__atomic_fetch_add(arc, 1, __ATOMIC_SEQ_CST);
}
static inline gboolean g_atomic_ref_count_dec(gatomicrefcount *arc) {
    return __atomic_fetch_sub(arc, 1, __ATOMIC_SEQ_CST) == 1;
}

/* GError */
typedef struct _GError {
    GQuark domain;
    gint   code;
    gchar *message;
} GError;

static inline void g_error_free(GError *error) {
    if (error) {
        free(error->message);
        free(error);
    }
}

static inline void g_clear_error(GError **err) {
    if (err && *err) {
        g_error_free(*err);
        *err = NULL;
    }
}

static inline void g_set_error_literal(GError **err, GQuark domain, gint code, const gchar *message) {
    if (!err || *err != NULL) return;
    GError *e = g_new0(GError, 1);
    e->domain = domain;
    e->code = code;
    size_t len = message ? strlen(message) : 0;
    e->message = (gchar *)g_malloc(len + 1u);
    if (len) memcpy(e->message, message, len);
    e->message[len] = '\0';
    *err = e;
}

static inline void g_set_error(GError **err, GQuark domain, gint code, const gchar *format, ...) __attribute__((format(printf, 4, 5)));
static inline void g_set_error(GError **err, GQuark domain, gint code, const gchar *format, ...) {
    if (!err || *err != NULL) return;
    va_list ap, ap2;
    va_start(ap, format);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, format, ap);
    va_end(ap);
    GError *e = g_new0(GError, 1);
    e->domain = domain;
    e->code = code;
    e->message = (gchar *)g_malloc((n > 0 ? (gsize)n : 0u) + 1u);
    if (n >= 0) vsnprintf(e->message, (gsize)n + 1u, format, ap2);
    else e->message[0] = '\0';
    va_end(ap2);
    *err = e;
}

#define G_DEFINE_QUARK(QN, q_n) \
    GQuark q_n##_quark(void) { return (GQuark)0x46543336u; }

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GError, g_error_free)

/* GBytes */
typedef struct _GBytes {
    gatomicrefcount refs;
    guint8         *data;
    gsize           size;
} GBytes;

static inline GBytes *g_bytes_new_take(gpointer data, gsize size) {
    GBytes *b = g_new0(GBytes, 1);
    g_atomic_ref_count_init(&b->refs);
    b->data = (guint8 *)data;
    b->size = size;
    return b;
}

static inline GBytes *g_bytes_new(gconstpointer data, gsize size) {
    guint8 *copy = NULL;
    if (size > 0 && data != NULL) {
        copy = (guint8 *)g_malloc(size);
        memcpy(copy, data, size);
    }
    return g_bytes_new_take(copy, size);
}

static inline gconstpointer g_bytes_get_data(GBytes *bytes, gsize *size) {
    if (size) *size = bytes ? bytes->size : 0u;
    return bytes ? bytes->data : NULL;
}

static inline gsize g_bytes_get_size(GBytes *bytes) {
    return bytes ? bytes->size : 0u;
}

static inline void g_bytes_unref(GBytes *bytes) {
    if (bytes && g_atomic_ref_count_dec(&bytes->refs)) {
        free(bytes->data);
        free(bytes);
    }
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GBytes, g_bytes_unref)

/* GPtrArray */
typedef struct _GPtrArray {
    gpointer *pdata;
    guint     len;
} GPtrArray;

#define g_ptr_array_index(array, index_) ((array)->pdata[(index_)])

/* GArray */
typedef struct _GArray {
    gchar   *data;
    guint    len;
    guint    capacity;
    guint    elt_size;
    gboolean clear_;
} GArray;

static inline GArray *g_array_new(gboolean zero_terminated, gboolean clear_, guint elt_size) {
    (void)zero_terminated;
    GArray *a = g_new0(GArray, 1);
    a->elt_size = elt_size;
    a->clear_ = clear_;
    return a;
}

static inline GArray *g_array_append_vals(GArray *a, gconstpointer data, guint count) {
    if (!a || count == 0) return a;
    guint needed = a->len + count;
    if (needed > a->capacity) {
        guint next_cap = a->capacity ? a->capacity * 2u : 16u;
        while (next_cap < needed) next_cap *= 2u;
        gchar *next_buf = (gchar *)realloc(a->data, (gsize)next_cap * a->elt_size);
        if (!next_buf) abort();
        if (a->clear_) {
            memset(next_buf + (gsize)a->capacity * a->elt_size, 0,
                   (gsize)(next_cap - a->capacity) * a->elt_size);
        }
        a->data = next_buf;
        a->capacity = next_cap;
    }
    memcpy(a->data + (gsize)a->len * a->elt_size, data, (gsize)count * a->elt_size);
    a->len = needed;
    return a;
}

#define g_array_append_val(a, v) g_array_append_vals((a), &(v), 1u)
#define g_array_index(a, t, i)   (((t *)(void *)(a)->data)[(i)])

static inline void g_array_sort(GArray *a, GCompareFunc compare_func) {
    if (a && a->len > 1u && a->data) {
        qsort(a->data, a->len, a->elt_size, compare_func);
    }
}

static inline void _xf_g_array_free_full(GArray *a) {
    if (a) {
        free(a->data);
        free(a);
    }
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GArray, _xf_g_array_free_full)

/* GChecksum (SHA-256) */
typedef enum {
    G_CHECKSUM_SHA256 = 2
} GChecksumType;

#ifdef __APPLE__
typedef struct _GChecksum {
    CC_SHA256_CTX ctx;
    guint8        digest[32];
    gboolean      finalized;
} GChecksum;

static inline GChecksum *g_checksum_new(GChecksumType checksum_type) {
    if (checksum_type != G_CHECKSUM_SHA256) return NULL;
    GChecksum *c = g_new0(GChecksum, 1);
    CC_SHA256_Init(&c->ctx);
    return c;
}

static inline void g_checksum_update(GChecksum *checksum, const guint8 *data, gssize length) {
    if (!checksum || checksum->finalized || !data || length == 0) return;
    gsize rem = (length < 0) ? strlen((const char *)data) : (gsize)length;
    while (rem > 0) {
        CC_LONG chunk = (rem > 0x40000000u) ? 0x40000000u : (CC_LONG)rem;
        CC_SHA256_Update(&checksum->ctx, data, chunk);
        data += chunk;
        rem -= chunk;
    }
}

static inline void g_checksum_get_digest(GChecksum *checksum, guint8 *buffer, gsize *digest_len) {
    if (!checksum || !buffer || !digest_len || *digest_len < 32u) abort();
    if (!checksum->finalized) {
        CC_SHA256_Final(checksum->digest, &checksum->ctx);
        checksum->finalized = TRUE;
    }
    memcpy(buffer, checksum->digest, 32u);
    *digest_len = 32u;
}
#else
/* Portable FIPS 180-4 SHA-256 fallback for Linux host unit tests */
typedef struct _GChecksum {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
    uint8_t  digest[32];
    gboolean finalized;
} GChecksum;

static inline uint32_t _xf_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void _xf_sha256_block(uint32_t s[8], const uint8_t b[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    }
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t s0 = _xf_rotr32(w[i - 15], 7) ^ _xf_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = _xf_rotr32(w[i - 2], 17) ^ _xf_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=s[0], bb=s[1], c=s[2], d=s[3], e=s[4], f=s[5], g=s[6], h=s[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t S1 = _xf_rotr32(e, 6) ^ _xf_rotr32(e, 11) ^ _xf_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = _xf_rotr32(a, 2) ^ _xf_rotr32(a, 13) ^ _xf_rotr32(a, 22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    s[0]+=a; s[1]+=bb; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

static inline GChecksum *g_checksum_new(GChecksumType checksum_type) {
    if (checksum_type != G_CHECKSUM_SHA256) return NULL;
    GChecksum *c = g_new0(GChecksum, 1);
    c->state[0] = 0x6a09e667u; c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u; c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu; c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu; c->state[7] = 0x5be0cd19u;
    return c;
}

static inline void g_checksum_update(GChecksum *c, const guint8 *data, gssize length) {
    if (!c || c->finalized || !data || length == 0) return;
    size_t rem = (length < 0) ? strlen((const char *)data) : (size_t)length;
    c->bitcount += (uint64_t)rem * 8u;
    while (rem > 0) {
        size_t take = 64u - c->buflen;
        if (take > rem) take = rem;
        memcpy(c->buf + c->buflen, data, take);
        c->buflen += take;
        data += take;
        rem -= take;
        if (c->buflen == 64u) {
            _xf_sha256_block(c->state, c->buf);
            c->buflen = 0;
        }
    }
}

static inline void g_checksum_get_digest(GChecksum *c, guint8 *buffer, gsize *digest_len) {
    if (!c || !buffer || !digest_len || *digest_len < 32u) abort();
    if (!c->finalized) {
        c->buf[c->buflen++] = 0x80u;
        if (c->buflen > 56u) {
            memset(c->buf + c->buflen, 0, 64u - c->buflen);
            _xf_sha256_block(c->state, c->buf);
            c->buflen = 0;
        }
        memset(c->buf + c->buflen, 0, 56u - c->buflen);
        for (unsigned i = 0; i < 8; ++i) {
            c->buf[56 + i] = (uint8_t)(c->bitcount >> ((7u - i) * 8u));
        }
        _xf_sha256_block(c->state, c->buf);
        for (unsigned i = 0; i < 8; ++i) {
            c->digest[i * 4]     = (uint8_t)(c->state[i] >> 24);
            c->digest[i * 4 + 1] = (uint8_t)(c->state[i] >> 16);
            c->digest[i * 4 + 2] = (uint8_t)(c->state[i] >> 8);
            c->digest[i * 4 + 3] = (uint8_t)c->state[i];
        }
        c->finalized = TRUE;
    }
    memcpy(buffer, c->digest, 32u);
    *digest_len = 32u;
}
#endif

static inline void g_checksum_free(GChecksum *checksum) {
    free(checksum);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GChecksum, g_checksum_free)

G_END_DECLS

#endif /* XFINGER_GLIB_SHIM_H */
