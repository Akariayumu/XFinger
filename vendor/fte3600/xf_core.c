/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "xf_core.h"
#include "FocalTechSPIProtocol.h"
#include "fte3600_auth.h"
#include "fte3600_device_session.h"
#include "fte3600_ft9368.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#endif

struct xf_iokit_ctx {
#ifdef __APPLE__
    io_connect_t      connect;
    mach_vm_address_t shared_addr;
    mach_vm_size_t    shared_size;
#endif
    uint32_t          session_gen;
    uint32_t          last_irq_seq;
    uint32_t          acpi_speed_hz;
    uint8_t           spi_mode;
    volatile int     *cancel_flag;
};

struct xf_session {
    xf_transport_t                transport;
    void                         *transport_ctx;
    struct xf_iokit_ctx          *iokit_owned;
    struct fte3600_device_config  dev_cfg;
    struct fte3600_device_session *dev;
    uint8_t                      *fw_owned[2];
    char                         *firmware_dir;
    int                           latched_err;
    int                           needs_reopen;
    unsigned                      recoveries;
    Fte3600AuthIdentity           identity;
};

struct xf_enroll {
    Fte3600AuthIdentity    identity;
    Fte3600AuthEnrollment *inner;
};

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* Firmware verification metadata matching upstream linux_firmware.c */
struct fw_spec {
    enum fte3600_factory_model model;
    const char                *name;
    size_t                     size;
    const char                *sha256_hex;
};

static const struct fw_spec kFirmwareSpecs[] = {
    {FTE3600_MODEL_FT9338, "ft9338.bin",          14184, "ca4490163a1754639e945da3bd6ecbb4a498138962d611fc825dc129819efc46"},
    {FTE3600_MODEL_FT9348, "ft9348.bin",          10312, "48d658d588c297a5d749c1f4bd6a0f5bd3d6ede59040e1674f95fe9db08eede2"},
    {FTE3600_MODEL_FT9361, "ft9361.bin",          10396, "027d776b0f4da0857037bbfe6bd114f52394061c67e8459528f9b2e30114e64f"},
    {FTE3600_MODEL_FT9536, "ft9536.bin",          11934, "4a62b5d9a8a7b4620bec7843763b030632a5a37a54c4cb7ed2cd96d5c7451e79"},
    {FTE3600_MODEL_FT9368, "ft9368-app.bin",      27120, "9997aafac8eb9a1aecc7ba5b41212004fe1b325e7bdd1ea9ca08ae54b803e2e0"},
    {FTE3600_MODEL_FT9368, "ft9368-pramboot.bin",  6096, "c93a807eaaa34d9e79fbab77b86e910a419fd633ea98b628b72c64b285ffd191"},
};

static int verify_sha256_hex(const uint8_t *data, size_t len, const char *expected_hex) {
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!sum) return 0;
    g_checksum_update(sum, data, (gssize)len);
    uint8_t digest[32];
    gsize dlen = sizeof(digest);
    g_checksum_get_digest(sum, digest, &dlen);
    g_checksum_free(sum);
    char hex[65];
    for (size_t i = 0; i < 32; ++i) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';
    return strcmp(hex, expected_hex) == 0;
}

static uint8_t *load_verified_fw_file(int dir_fd, const struct fw_spec *spec, size_t alloc_cap) {
    if (alloc_cap < spec->size) return NULL;
    int fd = openat(dir_fd, spec->name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)spec->size) {
        close(fd);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)calloc(1, alloc_cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t done = 0;
    while (done < spec->size) {
        ssize_t n = read(fd, buf + done, spec->size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        done += (size_t)n;
    }
    close(fd);
    if (!verify_sha256_hex(buf, spec->size, spec->sha256_hex)) {
        free(buf);
        return NULL;
    }
    return buf;
}

static int load_firmware_for_model(const char *fw_dir,
                                   enum fte3600_factory_model model,
                                   struct fte3600_device_config *cfg,
                                   uint8_t *owned[2]) {
    if (!fw_dir || !cfg || !owned) return XF_ERR_FIRMWARE;

    int dir_fd = open(fw_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) return XF_ERR_FIRMWARE;

    /* Also accept <fw_dir>/fte3600/<file> layout if direct lookup misses */
    int sub_fd = openat(dir_fd, "fte3600", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);

    int rc = XF_ERR_FIRMWARE;
    for (size_t i = 0; i < G_N_ELEMENTS(kFirmwareSpecs); ++i) {
        if (kFirmwareSpecs[i].model != model) continue;

        if (model == FTE3600_MODEL_FT9368) {
            int use_fd = dir_fd;
            uint8_t *app = load_verified_fw_file(use_fd, &kFirmwareSpecs[4], 27120);
            if (!app && sub_fd >= 0) {
                use_fd = sub_fd;
                app = load_verified_fw_file(use_fd, &kFirmwareSpecs[4], 27120);
            }
            uint8_t *pram = app ? load_verified_fw_file(use_fd, &kFirmwareSpecs[5], 6144) : NULL;
            uint8_t *tail = pram ? load_verified_fw_file(use_fd, &kFirmwareSpecs[3], 11934) : NULL;
            if (!app || !pram || !tail) {
                free(app);
                free(pram);
                free(tail);
                break;
            }
            memcpy(pram + 6096, tail, 48);
            free(tail);
            if (!verify_sha256_hex(pram, 6144, "6dd63be4288cd7c248d4ab0e2aee73b8202bdf93df6617c7b70d9bb83182af79")) {
                free(app);
                free(pram);
                break;
            }
            cfg->startup.application = (struct fte3600_ft9368_boot_image){app, 27120, 27120};
            cfg->startup.pram = (struct fte3600_ft9368_boot_image){pram, 6096, 6144};
            owned[0] = app;
            owned[1] = pram;
            rc = XF_OK;
        } else {
            uint8_t *fw = load_verified_fw_file(dir_fd, &kFirmwareSpecs[i], kFirmwareSpecs[i].size);
            if (!fw && sub_fd >= 0) {
                fw = load_verified_fw_file(sub_fd, &kFirmwareSpecs[i], kFirmwareSpecs[i].size);
            }
            if (!fw) break;
            cfg->startup.firmware = fw;
            cfg->startup.firmware_length = kFirmwareSpecs[i].size;
            cfg->legacy_firmware_model = model;
            owned[0] = fw;
            rc = XF_OK;
        }
        break;
    }

    if (sub_fd >= 0) close(sub_fd);
    close(dir_fd);
    return rc;
}

/* Bridge callbacks from fte3600_device_io -> xf_session_t */
static uint32_t session_io_spi(void *context, uint8_t *buf, size_t len) {
    xf_session_t *s = (xf_session_t *)context;
    if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
        s->latched_err = XF_ERR_CANCELLED;
        return UINT32_C(0x80000002);
    }
    uint32_t rc = s->transport.spi(s->transport_ctx, buf, len);
    if ((rc >> 31) != 0 && s->latched_err == 0) {
        s->latched_err = XF_ERR_IO;
    }
    return rc;
}

static void session_io_wait_ms(void *context, uint32_t ms) {
    xf_session_t *s = (xf_session_t *)context;
    if (s->transport.wait_ms) s->transport.wait_ms(s->transport_ctx, ms);
}

static void session_io_wait_us(void *context, uint32_t us) {
    xf_session_t *s = (xf_session_t *)context;
    if (s->transport.wait_us) s->transport.wait_us(s->transport_ctx, us);
}

static uint32_t session_io_gpio(void *context, int level) {
    xf_session_t *s = (xf_session_t *)context;
    uint32_t rc = s->transport.reset(s->transport_ctx, level);
    if ((rc >> 31) != 0 && s->latched_err == 0) {
        s->latched_err = XF_ERR_IO;
    }
    return rc;
}

static uint32_t session_io_boundary(void *context, enum fte3600_factory_boundary which) {
    (void)context;
    (void)which;
    return 0;
}

static uint32_t session_io_clock_ms(void *context) {
    xf_session_t *s = (xf_session_t *)context;
    if (s->transport.clock_ms) return s->transport.clock_ms(s->transport_ctx);
    return (uint32_t)monotonic_ms();
}

static int session_io_error(void *context) {
    xf_session_t *s = (xf_session_t *)context;
    return s->latched_err;
}

static void session_io_clear_error(void *context) {
    xf_session_t *s = (xf_session_t *)context;
    if (s->latched_err != XF_ERR_SESSION_LOST) {
        s->latched_err = 0;
    }
}

void xf_cancel_flag_set(volatile int *flag) {
    if (flag) {
        __atomic_store_n((int *)(uintptr_t)flag, 1, __ATOMIC_SEQ_CST);
    }
}

int xf_cancel_flag_get(const volatile int *flag) {
    if (!flag) {
        return 0;
    }
    return __atomic_load_n((const int *)(uintptr_t)flag, __ATOMIC_SEQ_CST);
}

#ifdef __APPLE__
static uint32_t iokit_spi(void *ctx, uint8_t *buf, size_t len) {
    struct xf_iokit_ctx *io = (struct xf_iokit_ctx *)ctx;
    if (!buf || len == 0 || len > kFocalTechSPIMaxTransfer || len > io->shared_size) {
        return UINT32_C(0x80000001);
    }
    if (xf_cancel_flag_get(io->cancel_flag)) {
        return UINT32_C(0x80000002);
    }
    memcpy((void *)(uintptr_t)io->shared_addr, buf, len);
    const uint64_t scalar_in[1] = {(uint64_t)len};
    uint64_t scalar_out[1] = {0};
    uint32_t out_cnt = 1;
    kern_return_t kr = IOConnectCallScalarMethod(
        io->connect,
        kFocalTechSPIMethodSpiTransfer,
        scalar_in, 1,
        scalar_out, &out_cnt);
    if (kr != KERN_SUCCESS || scalar_out[0] != 0) {
        return UINT32_C(0x80000003);
    }
    memcpy(buf, (const void *)(uintptr_t)io->shared_addr, len);
    return 0;
}

static uint32_t iokit_reset(void *ctx, int level) {
    struct xf_iokit_ctx *io = (struct xf_iokit_ctx *)ctx;
    const uint64_t scalar_in[1] = {level ? 1ull : 0ull};
    kern_return_t kr = IOConnectCallScalarMethod(
        io->connect,
        kFocalTechSPIMethodSetReset,
        scalar_in, 1,
        NULL, NULL);
    return (kr == KERN_SUCCESS) ? 0u : UINT32_C(0x80000004);
}

static int iokit_wait_irq(void *ctx, uint32_t timeout_ms) {
    struct xf_iokit_ctx *io = (struct xf_iokit_ctx *)ctx;
    if (xf_cancel_flag_get(io->cancel_flag)) {
        return XF_ERR_CANCELLED;
    }

    uint64_t start_ms = monotonic_ms();
    for (;;) {
        uint32_t slice_ms = 0;
        if (timeout_ms > 0) {
            uint64_t elapsed = monotonic_ms() - start_ms;
            if (elapsed >= timeout_ms) {
                return 0;
            }
            uint64_t rem = timeout_ms - elapsed;
            slice_ms = (rem > 100u) ? 100u : (uint32_t)rem;
        }

        const uint64_t scalar_in[3] = {
            (uint64_t)io->last_irq_seq,
            (uint64_t)io->session_gen,
            (uint64_t)slice_ms
        };
        uint64_t scalar_out[4] = {0, 0, 0, 0};
        uint32_t out_cnt = 4;
        kern_return_t kr = IOConnectCallScalarMethod(
            io->connect,
            kFocalTechSPIMethodWaitIrq,
            scalar_in, 3,
            scalar_out, &out_cnt);
        if (kr != KERN_SUCCESS) {
            return XF_ERR_IO;
        }

        io->last_irq_seq = (uint32_t)scalar_out[0];
        const uint32_t wait_status = (uint32_t)scalar_out[3];
        if (wait_status == kFocalTechSPIWaitGenMismatch) {
            return XF_ERR_SESSION_LOST;
        }
        if (wait_status == kFocalTechSPIWaitEdge) {
            return 1;
        }
        if (timeout_ms == 0) {
            return 0;
        }
        if (xf_cancel_flag_get(io->cancel_flag)) {
            return XF_ERR_CANCELLED;
        }
    }
}

static void iokit_wait_ms(void *ctx, uint32_t ms) {
    (void)ctx;
    struct timespec req = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

static void iokit_wait_us(void *ctx, uint32_t us) {
    (void)ctx;
    struct timespec req = {(time_t)(us / 1000000u), (long)(us % 1000000u) * 1000L};
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

static uint32_t iokit_clock_ms(void *ctx) {
    (void)ctx;
    return (uint32_t)monotonic_ms();
}

static int iokit_is_cancelled(void *ctx) {
    struct xf_iokit_ctx *io = (struct xf_iokit_ctx *)ctx;
    return xf_cancel_flag_get(io->cancel_flag);
}
#endif /* __APPLE__ */

static int start_device_session(xf_session_t *s) {
    enum fte3600_device_error e = fte3600_device_create(&s->dev_cfg, &s->dev);
    if (e == FTE3600_DEVICE_OK) {
        e = fte3600_device_start(s->dev);
    }
    if (e == FTE3600_DEVICE_MISSING_FIRMWARE) {
        struct fte3600_device_status st;
        memset(&st, 0, sizeof(st));
        (void)fte3600_device_get_status(s->dev, &st);
        fte3600_device_close(s->dev);
        s->dev = NULL;

        int fw_rc = load_firmware_for_model(s->firmware_dir, st.model, &s->dev_cfg, s->fw_owned);
        if (fw_rc != XF_OK) {
            return fw_rc;
        }
        e = fte3600_device_create(&s->dev_cfg, &s->dev);
        if (e == FTE3600_DEVICE_OK) {
            e = fte3600_device_start(s->dev);
        }
    }
    if (e != FTE3600_DEVICE_OK) {
        if (s->latched_err == XF_ERR_CANCELLED || e == FTE3600_DEVICE_CANCELLED) {
            return XF_ERR_CANCELLED;
        }
        if (e == FTE3600_DEVICE_MISSING_FIRMWARE || e == FTE3600_DEVICE_FIRMWARE_MISMATCH) {
            return XF_ERR_FIRMWARE;
        }
        return XF_ERR_IO;
    }

    struct fte3600_device_status st;
    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK ||
        !fte3600_auth_identity_from_status(&st, &s->identity, NULL)) {
        return XF_ERR_INTERNAL;
    }
    return XF_OK;
}

int xf_core_open_custom(const xf_transport_t *transport,
                        void *ctx,
                        const char *firmware_dir,
                        xf_session_t **out) {
    if (out) *out = NULL;
    if (!transport || !out || !transport->spi || !transport->reset || !transport->wait_irq) {
        return XF_ERR_ARGS;
    }
    xf_session_t *s = (xf_session_t *)calloc(1, sizeof(*s));
    if (!s) return XF_ERR_INTERNAL;

    s->transport = *transport;
    s->transport_ctx = ctx;
    if (firmware_dir) {
        s->firmware_dir = strdup(firmware_dir);
    }
    s->dev_cfg.io = (struct fte3600_device_io){
        .context          = s,
        .spi              = session_io_spi,
        .wait_ms          = session_io_wait_ms,
        .wait_us          = session_io_wait_us,
        .gpio             = session_io_gpio,
        .boundary         = session_io_boundary,
        .clock_ms         = session_io_clock_ms,
        .error            = session_io_error,
        .clear_error      = session_io_clear_error,
        .release_and_sync = NULL,
    };
    s->dev_cfg.prefer_running_application = 1;

    int rc = start_device_session(s);
    if (rc != XF_OK) {
        xf_core_close(s);
        return rc;
    }
    *out = s;
    return XF_OK;
}

int xf_core_open_iokit(const char *firmware_dir, volatile int *cancel_flag, xf_session_t **out) {
    if (out) *out = NULL;
#ifndef __APPLE__
    (void)firmware_dir;
    (void)cancel_flag;
    return XF_ERR_IO;
#else
    if (!out) return XF_ERR_ARGS;

    io_service_t service = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching(kFocalTechSPIServiceName));
    if (service == IO_OBJECT_NULL) {
        return XF_ERR_IO;
    }

    io_connect_t connect = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS || connect == IO_OBJECT_NULL) {
        return XF_ERR_IO;
    }

    struct FocalTechSPIHwInfo hw;
    memset(&hw, 0, sizeof(hw));
    size_t hw_size = sizeof(hw);
    kr = IOConnectCallStructMethod(
        connect,
        kFocalTechSPIMethodGetHwInfo,
        NULL, 0,
        &hw, &hw_size);
    if (kr != KERN_SUCCESS || hw.abiVersion != kFocalTechSPIAbiVersion || hw.powerState == 0) {
        IOServiceClose(connect);
        return XF_ERR_IO;
    }

    const uint64_t cfg_in[2] = {hw.acpiSpeedHz, hw.spiMode};
    (void)IOConnectCallScalarMethod(connect, kFocalTechSPIMethodSetSpiConfig, cfg_in, 2, NULL, NULL);

    mach_vm_address_t map_addr = 0;
    mach_vm_size_t map_size = 0;
    kr = IOConnectMapMemory64(
        connect, 0, mach_task_self(),
        &map_addr, &map_size,
        kIOMapAnywhere);
    if (kr != KERN_SUCCESS || map_addr == 0 || map_size < kFocalTechSPIMaxTransfer) {
        IOServiceClose(connect);
        return XF_ERR_IO;
    }

    struct xf_iokit_ctx *io = (struct xf_iokit_ctx *)calloc(1, sizeof(*io));
    if (!io) {
        IOConnectUnmapMemory64(connect, 0, mach_task_self(), map_addr);
        IOServiceClose(connect);
        return XF_ERR_INTERNAL;
    }
    io->connect = connect;
    io->shared_addr = map_addr;
    io->shared_size = map_size;
    io->session_gen = hw.sessionGeneration;
    io->last_irq_seq = 0;
    io->acpi_speed_hz = hw.acpiSpeedHz;
    io->spi_mode = hw.spiMode;
    io->cancel_flag = cancel_flag;

    /* Sync initial irq_seq baseline via non-blocking waitIrq(timeout=0) */
    int drain_rc = iokit_wait_irq(io, 0);
    if (drain_rc < 0 && drain_rc != XF_ERR_CANCELLED) {
        IOConnectUnmapMemory64(connect, 0, mach_task_self(), map_addr);
        IOServiceClose(connect);
        free(io);
        return drain_rc;
    }

    const xf_transport_t transport = {
        .spi          = iokit_spi,
        .reset        = iokit_reset,
        .wait_irq     = iokit_wait_irq,
        .wait_ms      = iokit_wait_ms,
        .wait_us      = iokit_wait_us,
        .clock_ms     = iokit_clock_ms,
        .is_cancelled = iokit_is_cancelled,
    };

    xf_session_t *session = NULL;
    int rc = xf_core_open_custom(&transport, io, firmware_dir, &session);
    if (rc != XF_OK) {
        IOConnectUnmapMemory64(connect, 0, mach_task_self(), map_addr);
        IOServiceClose(connect);
        free(io);
        return rc;
    }
    session->iokit_owned = io;
    *out = session;
    return XF_OK;
#endif
}

int xf_core_get_info(const xf_session_t *s, xf_sensor_info_t *out) {
    if (!s || !s->dev || !out) return XF_ERR_ARGS;
    struct fte3600_device_status st;
    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK) {
        return XF_ERR_INTERNAL;
    }
    out->backend_model = s->identity.backend_model;
    out->chip_id = s->identity.chip_id;
    out->width = s->identity.width;
    out->height = s->identity.height;
    out->spi_calls = (uint32_t)st.spi_calls;
    return XF_OK;
}

static int drain_irq_edges(xf_session_t *s) {
    for (unsigned i = 0; i < 64; ++i) {
        int rc = s->transport.wait_irq(s->transport_ctx, 0);
        if (rc <= 0) return rc;
    }
    return XF_ERR_IO;
}

static int ft9368_has_contact(xf_session_t *s) {
    uint8_t info[32];
    const struct fte3600_device_io *io = &s->dev_cfg.io;
    const struct fte3600_ft9368_io byte = {io->context, io->spi, io->wait_ms};
    uint32_t status = fte3600_ft9368_info(sizeof(info), info, sizeof(info), &byte);
    if (io->error(io->context) || (status >> 31) != 0) {
        return -1;
    }
    if (info[19] != 0x93 || info[20] != 0x68 || info[2] == 0x22 ||
        (info[0] == 0xff && info[1] == 0xff)) {
        return -1;
    }
    return (info[1] == 0x11 && info[2] == 0x11) ? 1 : 0;
}

static int is_recoverable_fw9369_error(const xf_session_t *s, enum fte3600_device_error e) {
    if (s->latched_err != 0) {
        return 0;
    }
    return e == FTE3600_DEVICE_RECOVERY_REQUIRED ||
           e == FTE3600_DEVICE_CALIBRATION_ERROR ||
           e == FTE3600_DEVICE_ACQUISITION_ERROR ||
           e == FTE3600_DEVICE_STARTUP_ERROR;
}

static int restart_device_cleanly(xf_session_t *s, uint32_t max_wait_ms) {
    if (s->latched_err == XF_ERR_SESSION_LOST) {
        return XF_ERR_SESSION_LOST;
    }
    uint64_t start = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context);
    for (;;) {
        if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
            s->needs_reopen = 1;
            return XF_ERR_CANCELLED;
        }
        if (s->latched_err != XF_ERR_SESSION_LOST) {
            s->latched_err = 0;
        }
        (void)fte3600_device_cancel(s->dev);
        enum fte3600_device_error e = fte3600_device_start(s->dev);
        if (e == FTE3600_DEVICE_OK) {
            s->needs_reopen = 0;
            return XF_OK;
        }
        if (s->latched_err != 0) {
            s->needs_reopen = 1;
            return s->latched_err;
        }
        uint64_t elapsed = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context) - start;
        if (elapsed >= max_wait_ms) {
            s->needs_reopen = 1;
            return XF_ERR_IO;
        }
        uint32_t rem = max_wait_ms - (uint32_t)elapsed;
        s->dev_cfg.io.wait_ms(s->dev_cfg.io.context, rem < 120u ? rem : 120u);
    }
}

static int wait_fw_or_raw_release(xf_session_t *s, uint32_t timeout_ms) {
    struct fte3600_device_status st;
    memset(&st, 0, sizeof(st));
    (void)fte3600_device_get_status(s->dev, &st);

    uint64_t start = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context);
    for (;;) {
        if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
            s->needs_reopen = 1;
            return XF_ERR_CANCELLED;
        }
        int released = 0;
        enum fte3600_device_error e = fte3600_device_release_step(s->dev, &released);
        if (e == FTE3600_DEVICE_RECOVERY_REQUIRED && s->recoveries < 3) {
            ++s->recoveries;
            e = fte3600_device_recover_fw9369(s->dev, 1);
            if (e == FTE3600_DEVICE_OK) continue;
        }
        if (e != FTE3600_DEVICE_OK) {
            if (st.model == FTE3600_MODEL_FW9369 && is_recoverable_fw9369_error(s, e)) {
                uint64_t elapsed = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context) - start;
                uint32_t rem = (elapsed < timeout_ms) ? (timeout_ms - (uint32_t)elapsed) : 0u;
                /* Cold restart validates clean no-finger FDT & image baselines, confirming lift */
                return restart_device_cleanly(s, rem > 600u ? rem : 600u);
            }
            s->needs_reopen = 1;
            return (s->latched_err < 0) ? s->latched_err : XF_ERR_IO;
        }
        if (released) {
            return XF_OK;
        }
        uint64_t elapsed = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context) - start;
        if (elapsed >= timeout_ms) {
            return XF_ERR_TIMEOUT;
        }
        uint32_t rem = timeout_ms - (uint32_t)elapsed;
        s->dev_cfg.io.wait_ms(s->dev_cfg.io.context, rem < 20u ? rem : 20u);
    }
}

int xf_core_wait_and_capture(xf_session_t *s,
                             uint32_t timeout_ms,
                             uint8_t *out_pixels,
                             size_t capacity,
                             size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!s || !s->dev || !out_pixels || !out_len || timeout_ms == 0) {
        return XF_ERR_ARGS;
    }
    if (s->needs_reopen) {
        int rrc = restart_device_cleanly(s, timeout_ms < 2000u ? timeout_ms : 2000u);
        if (rrc != XF_OK) {
            return rrc;
        }
    }

    struct fte3600_device_status st;
    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK) {
        return XF_ERR_INTERNAL;
    }
    const size_t img_bytes = (size_t)st.width * st.height;
    if (capacity < img_bytes) {
        return XF_ERR_ARGS;
    }

    s->recoveries = 0;
    const uint64_t start_ms = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context);

    if (st.model == FTE3600_MODEL_FW9369) {
        int rel_rc = wait_fw_or_raw_release(s, timeout_ms);
        if (rel_rc != XF_OK) return rel_rc;
    } else {
        int drc = drain_irq_edges(s);
        if (drc < 0) return drc;
    }

    enum fte3600_device_error e = fte3600_device_arm(s->dev);
    if (e != FTE3600_DEVICE_OK && st.model == FTE3600_MODEL_FW9369 && is_recoverable_fw9369_error(s, e)) {
        if (restart_device_cleanly(s, 1500u) == XF_OK) {
            e = fte3600_device_arm(s->dev);
        }
    }
    if (e != FTE3600_DEVICE_OK) {
        return (s->latched_err < 0) ? s->latched_err : XF_ERR_IO;
    }

    int pending = 0;
    if (st.model == FTE3600_MODEL_FT9769) {
        int drc = drain_irq_edges(s);
        if (drc < 0) {
            (void)fte3600_device_cancel(s->dev);
            return drc;
        }
        if (fte3600_device_pending(s->dev, &pending) != FTE3600_DEVICE_OK) {
            (void)fte3600_device_cancel(s->dev);
            return XF_ERR_IO;
        }
    } else if (st.model == FTE3600_MODEL_FT9338 || st.model == FTE3600_MODEL_FT9348 ||
               st.model == FTE3600_MODEL_FT9361 || st.model == FTE3600_MODEL_FT9536 ||
               st.model == FTE3600_MODEL_FT9368) {
        /* Perform one initial post-arm check so a finger already resting on the
         * power button at S0ix wake captures immediately without needing a lift+retouch. */
        pending = 1;
    }

    for (;;) {
        if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
            (void)fte3600_device_cancel(s->dev);
            return XF_ERR_CANCELLED;
        }
        const uint64_t elapsed = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context) - start_ms;
        if (elapsed >= timeout_ms) {
            (void)fte3600_device_cancel(s->dev);
            return XF_ERR_TIMEOUT;
        }
        const uint32_t rem_ms = timeout_ms - (uint32_t)elapsed;

        if (st.model == FTE3600_MODEL_FW9369) {
            e = fte3600_device_irq(s->dev);
            if (e == FTE3600_DEVICE_RECOVERY_REQUIRED && s->recoveries < 3) {
                ++s->recoveries;
                if (fte3600_device_recover_fw9369(s->dev, 0) == FTE3600_DEVICE_OK) {
                    continue;
                }
            }
            if (e == FTE3600_DEVICE_OK) {
                break;
            }
            if (e != FTE3600_DEVICE_NO_FRAME) {
                if (is_recoverable_fw9369_error(s, e) && s->recoveries < 6) {
                    ++s->recoveries;
                    uint32_t rwait = rem_ms < 2000u ? (rem_ms > 600u ? rem_ms : 600u) : 2000u;
                    if (restart_device_cleanly(s, rwait) == XF_OK &&
                        fte3600_device_arm(s->dev) == FTE3600_DEVICE_OK) {
                        continue;
                    }
                }
                s->needs_reopen = 1;
                (void)fte3600_device_cancel(s->dev);
                return (s->latched_err < 0) ? s->latched_err : XF_ERR_IO;
            }
            int wrc = s->transport.wait_irq(s->transport_ctx, rem_ms < 20u ? rem_ms : 20u);
            if (wrc < 0) {
                s->needs_reopen = 1;
                (void)fte3600_device_cancel(s->dev);
                return wrc;
            }
            continue;
        }

        if (!pending) {
            int wrc = s->transport.wait_irq(s->transport_ctx, rem_ms);
            if (wrc < 0) {
                (void)fte3600_device_cancel(s->dev);
                return wrc;
            }
            if (wrc == 0) {
                (void)fte3600_device_cancel(s->dev);
                return XF_ERR_TIMEOUT;
            }
        }
        pending = 0;

        if (st.model == FTE3600_MODEL_FT9368) {
            int c = ft9368_has_contact(s);
            if (c < 0) {
                (void)fte3600_device_cancel(s->dev);
                return XF_ERR_IO;
            }
            if (c == 0) {
                continue;
            }
        }

        e = fte3600_device_irq(s->dev);
        if (e == FTE3600_DEVICE_NO_FRAME) {
            if (st.model == FTE3600_MODEL_FT9769) {
                int drc = drain_irq_edges(s);
                if (drc < 0 || fte3600_device_pending(s->dev, &pending) != FTE3600_DEVICE_OK) {
                    (void)fte3600_device_cancel(s->dev);
                    return (drc < 0) ? drc : XF_ERR_IO;
                }
            }
            continue;
        }
        if (e != FTE3600_DEVICE_OK) {
            (void)fte3600_device_cancel(s->dev);
            return (s->latched_err < 0) ? s->latched_err : XF_ERR_IO;
        }
        break;
    }

    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK ||
        fte3600_device_copy_image(s->dev, st.image_sequence, out_pixels, capacity) != FTE3600_DEVICE_OK) {
        return XF_ERR_IO;
    }
    *out_len = img_bytes;
    return XF_OK;
}

int xf_core_wait_finger_up(xf_session_t *s, uint32_t timeout_ms) {
    if (!s || !s->dev || timeout_ms == 0) return XF_ERR_ARGS;
    struct fte3600_device_status st;
    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK) {
        return XF_ERR_INTERNAL;
    }
    if (st.model == FTE3600_MODEL_FW9369 || st.model == FTE3600_MODEL_FT9769) {
        return wait_fw_or_raw_release(s, timeout_ms);
    }
    if (st.model == FTE3600_MODEL_FT9368) {
        uint64_t start = s->dev_cfg.io.clock_ms(s->dev_cfg.io.context);
        for (;;) {
            if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
                return XF_ERR_CANCELLED;
            }
            int c = ft9368_has_contact(s);
            if (c < 0) return XF_ERR_IO;
            if (c == 0) return XF_OK;
            if (s->dev_cfg.io.clock_ms(s->dev_cfg.io.context) - start >= timeout_ms) {
                return XF_ERR_TIMEOUT;
            }
            s->dev_cfg.io.wait_ms(s->dev_cfg.io.context, 20);
        }
    }
    /* Legacy models (FT9338/9348/9361/9536): brief debounce pause between touches */
    s->dev_cfg.io.wait_ms(s->dev_cfg.io.context, 250);
    return XF_OK;
}

int xf_core_enroll_begin_stages(const xf_sensor_info_t *info, uint32_t target_stages, xf_enroll_t **out) {
    if (out) *out = NULL;
    if (!info || !out) return XF_ERR_ARGS;

    xf_enroll_t *e = (xf_enroll_t *)calloc(1, sizeof(*e));
    if (!e) return XF_ERR_INTERNAL;
    e->identity = (Fte3600AuthIdentity){
        .backend_model      = info->backend_model,
        .chip_id            = info->chip_id,
        .width              = info->width,
        .height             = info->height,
        .processing_version = FTE3600_AUTH_PROCESSING_VERSION,
    };
    GError *err = NULL;
    e->inner = fte3600_auth_enrollment_new_with_target(&e->identity, (guint)target_stages, &err);
    if (!e->inner) {
        g_clear_error(&err);
        free(e);
        return XF_ERR_ARGS;
    }
    *out = e;
    return XF_OK;
}

int xf_core_enroll_begin(const xf_sensor_info_t *info, xf_enroll_t **out) {
    return xf_core_enroll_begin_stages(info, FTE3600_AUTH_ENROLL_SAMPLES, out);
}

static int map_auth_error(const GError *err) {
    if (!err) return XF_ERR_INTERNAL;
    switch ((Fte3600AuthError)err->code) {
        case FTE3600_AUTH_INVALID_ARGUMENT:
        case FTE3600_AUTH_UNSUPPORTED:
        case FTE3600_AUTH_INVALID_TEMPLATE:
        case FTE3600_AUTH_PROFILE_MISMATCH:
        case FTE3600_AUTH_INCOMPLETE:
            return XF_ERR_ARGS;
        case FTE3600_AUTH_LOW_QUALITY:
            return XF_ERR_LOW_QUALITY;
        case FTE3600_AUTH_INCONSISTENT:
            return XF_ERR_TOO_FAR;
        case FTE3600_AUTH_DUPLICATE:
            return XF_ERR_DUPLICATE;
        case FTE3600_AUTH_CANCELLED:
            return XF_ERR_CANCELLED;
        default:
            return XF_ERR_INTERNAL;
    }
}

int xf_core_enroll_step(xf_enroll_t *e, const uint8_t *pixels, size_t len, uint32_t *out_completed) {
    if (!e || !e->inner || !pixels || !out_completed) return XF_ERR_ARGS;
    guint completed = 0;
    GError *err = NULL;
    gboolean ok = fte3600_auth_enrollment_add(
        e->inner, pixels, len, e->identity.width, &completed, &err);
    *out_completed = (uint32_t)completed;
    if (!ok) {
        int rc = map_auth_error(err);
        g_clear_error(&err);
        return rc;
    }
    return XF_OK;
}

int xf_core_enroll_finish(xf_enroll_t *e, uint8_t *out_tmpl, size_t capacity, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!e || !e->inner || !out_tmpl || !out_len) return XF_ERR_ARGS;

    GError *err = NULL;
    Fte3600AuthTemplate *tmpl = fte3600_auth_enrollment_finish(e->inner, &err);
    if (!tmpl) {
        int rc = map_auth_error(err);
        g_clear_error(&err);
        return rc;
    }
    GBytes *wire = fte3600_auth_template_encode(tmpl);
    fte3600_auth_template_free(tmpl);
    if (!wire) return XF_ERR_INTERNAL;

    gsize wire_len = 0;
    const uint8_t *wire_data = (const uint8_t *)g_bytes_get_data(wire, &wire_len);
    if (!wire_data || wire_len == 0 || wire_len > capacity) {
        g_bytes_unref(wire);
        return XF_ERR_ARGS;
    }
    memcpy(out_tmpl, wire_data, wire_len);
    *out_len = wire_len;
    g_bytes_unref(wire);
    return XF_OK;
}

void xf_core_enroll_free(xf_enroll_t *e) {
    if (e) {
        fte3600_auth_enrollment_free(e->inner);
        free(e);
    }
}

int xf_core_identify(const xf_sensor_info_t *info,
                     const uint8_t *pixels,
                     size_t len,
                     const uint8_t *const *templates,
                     const size_t *tmpl_lens,
                     size_t tmpl_count,
                     int *out_index,
                     uint32_t *out_inliers) {
    if (out_index) *out_index = -1;
    if (out_inliers) *out_inliers = 0;
    if (!info || !pixels || !templates || !tmpl_lens || tmpl_count == 0 || !out_index) {
        return XF_ERR_ARGS;
    }

    const Fte3600AuthIdentity identity = {
        .backend_model      = info->backend_model,
        .chip_id            = info->chip_id,
        .width              = info->width,
        .height             = info->height,
        .processing_version = FTE3600_AUTH_PROCESSING_VERSION,
    };

    GError *err = NULL;
    Fte3600AuthProbe *probe = fte3600_auth_probe_new(&identity, pixels, len, identity.width, &err);
    if (!probe) {
        int rc = map_auth_error(err);
        g_clear_error(&err);
        return rc;
    }

    Fte3600AuthTemplate **decoded = (Fte3600AuthTemplate **)calloc(tmpl_count, sizeof(*decoded));
    if (!decoded) {
        fte3600_auth_probe_free(probe);
        return XF_ERR_INTERNAL;
    }

    size_t valid_count = 0;
    int *orig_indices = (int *)calloc(tmpl_count, sizeof(int));
    if (!orig_indices) {
        free(decoded);
        fte3600_auth_probe_free(probe);
        return XF_ERR_INTERNAL;
    }

    for (size_t i = 0; i < tmpl_count; ++i) {
        if (!templates[i] || tmpl_lens[i] == 0) continue;
        GBytes *bytes = g_bytes_new(templates[i], tmpl_lens[i]);
        GError *dec_err = NULL;
        Fte3600AuthTemplate *t = fte3600_auth_template_decode(bytes, &dec_err);
        g_bytes_unref(bytes);
        g_clear_error(&dec_err);
        if (t) {
            orig_indices[valid_count] = (int)i;
            decoded[valid_count++] = t;
        }
    }

    int rc = XF_ERR_NO_MATCH;
    if (valid_count > 0) {
        GPtrArray gallery = {(gpointer *)decoded, (guint)valid_count};
        gint best = -1;
        Fte3600AuthMatch match_res;
        memset(&match_res, 0, sizeof(match_res));
        if (fte3600_auth_identify(probe, &gallery, &best, &match_res, &err)) {
            if (best >= 0 && (size_t)best < valid_count && match_res.matched) {
                *out_index = orig_indices[best];
                if (out_inliers) *out_inliers = (uint32_t)match_res.inliers;
                rc = XF_OK;
            } else {
                rc = XF_ERR_NO_MATCH;
            }
        } else {
            rc = map_auth_error(err);
            g_clear_error(&err);
        }
    }

    for (size_t i = 0; i < valid_count; ++i) {
        fte3600_auth_template_free(decoded[i]);
    }
    free(orig_indices);
    free(decoded);
    fte3600_auth_probe_free(probe);
    return rc;
}

int xf_core_recapture_in_contact(xf_session_t *s,
                                 uint32_t settle_ms,
                                 uint8_t *out_pixels,
                                 size_t capacity,
                                 size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!s || !s->dev || !out_pixels || !out_len) {
        return XF_ERR_ARGS;
    }
    if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
        return XF_ERR_CANCELLED;
    }
    if (settle_ms > 0) {
        s->dev_cfg.io.wait_ms(s->dev_cfg.io.context, settle_ms);
    }
    if (s->transport.is_cancelled && s->transport.is_cancelled(s->transport_ctx)) {
        return XF_ERR_CANCELLED;
    }

    enum fte3600_device_error e = fte3600_device_recapture_fw9369(s->dev);
    if (e == FTE3600_DEVICE_NO_FRAME) {
        return XF_ERR_TIMEOUT;
    }
    if (e != FTE3600_DEVICE_OK) {
        s->needs_reopen = 1;
        return (s->latched_err < 0) ? s->latched_err : XF_ERR_IO;
    }

    struct fte3600_device_status st;
    if (fte3600_device_get_status(s->dev, &st) != FTE3600_DEVICE_OK) {
        return XF_ERR_INTERNAL;
    }
    const size_t img_bytes = (size_t)st.width * st.height;
    if (capacity < img_bytes ||
        fte3600_device_copy_image(s->dev, st.image_sequence, out_pixels, capacity) != FTE3600_DEVICE_OK) {
        return XF_ERR_IO;
    }
    *out_len = img_bytes;
    return XF_OK;
}

int xf_core_identify_and_learn(const xf_sensor_info_t *info,
                               const uint8_t *pixels,
                               size_t len,
                               const uint8_t *const *templates,
                               const size_t *tmpl_lens,
                               size_t tmpl_count,
                               int *out_index,
                               xf_identify_stats_t *out_stats,
                               uint8_t *out_learned_tmpl,
                               size_t learned_capacity,
                               size_t *out_learned_len) {
    if (out_index) *out_index = -1;
    if (out_stats) memset(out_stats, 0, sizeof(*out_stats));
    if (out_learned_len) *out_learned_len = 0;
    if (!info || !pixels || !templates || !tmpl_lens || tmpl_count == 0 || !out_index) {
        return XF_ERR_ARGS;
    }

    const Fte3600AuthIdentity identity = {
        .backend_model      = info->backend_model,
        .chip_id            = info->chip_id,
        .width              = info->width,
        .height             = info->height,
        .processing_version = FTE3600_AUTH_PROCESSING_VERSION,
    };

    GError *err = NULL;
    Fte3600AuthProbe *probe = fte3600_auth_probe_new(&identity, pixels, len, identity.width, &err);
    if (!probe) {
        int rc = map_auth_error(err);
        g_clear_error(&err);
        return rc;
    }
    if (out_stats) {
        out_stats->probe_features = (uint32_t)fte3600_auth_probe_feature_count(probe);
    }

    Fte3600AuthTemplate **decoded = (Fte3600AuthTemplate **)calloc(tmpl_count, sizeof(*decoded));
    if (!decoded) {
        fte3600_auth_probe_free(probe);
        return XF_ERR_INTERNAL;
    }

    size_t valid_count = 0;
    int *orig_indices = (int *)calloc(tmpl_count, sizeof(int));
    if (!orig_indices) {
        free(decoded);
        fte3600_auth_probe_free(probe);
        return XF_ERR_INTERNAL;
    }

    for (size_t i = 0; i < tmpl_count; ++i) {
        if (!templates[i] || tmpl_lens[i] == 0) continue;
        GBytes *bytes = g_bytes_new(templates[i], tmpl_lens[i]);
        GError *dec_err = NULL;
        Fte3600AuthTemplate *t = fte3600_auth_template_decode(bytes, &dec_err);
        g_bytes_unref(bytes);
        g_clear_error(&dec_err);
        if (t) {
            orig_indices[valid_count] = (int)i;
            decoded[valid_count++] = t;
        }
    }

    int rc = XF_ERR_NO_MATCH;
    if (valid_count > 0) {
        GPtrArray gallery = {(gpointer *)decoded, (guint)valid_count};
        gint best = -1;
        Fte3600AuthMatch match_res;
        memset(&match_res, 0, sizeof(match_res));
        if (fte3600_auth_identify(probe, &gallery, &best, &match_res, &err)) {
            if (out_stats) {
                out_stats->best_mutual = (uint32_t)match_res.mutual_matches;
                out_stats->best_inliers = (uint32_t)match_res.inliers;
            }
            if (best >= 0 && (size_t)best < valid_count && match_res.matched) {
                *out_index = orig_indices[best];
                rc = XF_OK;
                if (out_learned_tmpl && out_learned_len && learned_capacity > 0) {
                    gboolean appended = FALSE;
                    Fte3600AuthTemplate *enriched =
                        fte3600_auth_template_append_probe(decoded[best], probe, &appended);
                    if (enriched && appended) {
                        GBytes *wire = fte3600_auth_template_encode(enriched);
                        if (wire) {
                            gsize wire_len = 0;
                            const uint8_t *wire_data = (const uint8_t *)g_bytes_get_data(wire, &wire_len);
                            if (wire_data && wire_len > 0 && wire_len <= learned_capacity) {
                                memcpy(out_learned_tmpl, wire_data, wire_len);
                                *out_learned_len = wire_len;
                            }
                            g_bytes_unref(wire);
                        }
                        fte3600_auth_template_free(enriched);
                    }
                }
            } else {
                rc = XF_ERR_NO_MATCH;
            }
        } else {
            rc = map_auth_error(err);
            g_clear_error(&err);
        }
    }

    for (size_t i = 0; i < valid_count; ++i) {
        fte3600_auth_template_free(decoded[i]);
    }
    free(orig_indices);
    free(decoded);
    fte3600_auth_probe_free(probe);
    return rc;
}

void xf_core_close(xf_session_t *s) {
    if (!s) return;
    fte3600_device_close(s->dev);
#ifdef __APPLE__
    if (s->iokit_owned) {
        if (s->iokit_owned->shared_addr) {
            IOConnectUnmapMemory64(s->iokit_owned->connect, 0, mach_task_self(), s->iokit_owned->shared_addr);
        }
        if (s->iokit_owned->connect != IO_OBJECT_NULL) {
            IOServiceClose(s->iokit_owned->connect);
        }
        free(s->iokit_owned);
    }
#endif
    free(s->fw_owned[0]);
    free(s->fw_owned[1]);
    free(s->firmware_dir);
    free(s);
}

const char *xf_core_error_string(int err) {
    switch ((xf_error_t)err) {
        case XF_OK:               return "ok";
        case XF_ERR_ARGS:         return "invalid argument";
        case XF_ERR_IO:           return "hardware/IO error";
        case XF_ERR_TIMEOUT:      return "timed out";
        case XF_ERR_SESSION_LOST: return "session lost across system sleep";
        case XF_ERR_CANCELLED:    return "operation cancelled";
        case XF_ERR_FIRMWARE:     return "missing or invalid sensor firmware";
        case XF_ERR_LOW_QUALITY:  return "low quality or partial touch";
        case XF_ERR_DUPLICATE:    return "duplicate touch sample";
        case XF_ERR_NO_MATCH:     return "fingerprint did not match";
        case XF_ERR_TOO_FAR:      return "finger shifted too far from enrolled region";
        case XF_ERR_INTERNAL:
        default:                  return "internal error";
    }
}
