/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "FocalTechSPIProtocol.h"
#include "xf_core.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#endif

#define DEFAULT_FW_DIR "/Library/Application Support/XFinger/firmware"

static volatile int g_cancel_flag = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_cancel_flag = 1;
}

static void print_usage(FILE *out) {
    fprintf(out,
        "Usage: xfingerctl <subcommand> [options]\n\n"
        "Subcommands:\n"
        "  hwinfo                                    Query FocalTechSPI.kext hardware & power state\n"
        "  probe   [--fw-dir <dir>]                  Initialize FTE3600 sensor & print chip geometry\n"
        "  capture <out.pgm> [--fw-dir <dir>] [--timeout-ms <ms>]\n"
        "                                            Wait for touch and save 0600 grayscale PGM\n"
        "  enroll  <out.ftauth> [--fw-dir <dir>] [--timeout-ms <ms>]\n"
        "                                            Interactive 8-stage fingerprint enrollment\n"
        "  verify  <tmpl.ftauth>... [--fw-dir <dir>] [--timeout-ms <ms>]\n"
        "                                            Wait for touch and match against template(s)\n");
}

static int write_file_0600(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "Error: cannot open '%s' for writing: %s\n", path, strerror(errno));
        return -1;
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    (void)fchmod(fd, 0600);
    close(fd);
    return 0;
}

static uint8_t *read_regular_file(const char *path, size_t max_len, size_t *out_len) {
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_len) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t done = 0;
    while (done < sz) {
        ssize_t n = read(fd, buf + done, sz - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        done += (size_t)n;
    }
    close(fd);
    *out_len = sz;
    return buf;
}

static int cmd_hwinfo(void) {
#ifndef __APPLE__
    fprintf(stderr, "FocalTechSPI kext not loaded (non-macOS host)\n");
    return 1;
#else
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching(kFocalTechSPIServiceName));
    if (svc == IO_OBJECT_NULL) {
        fprintf(stderr, "FocalTechSPI kext not loaded (IOService '%s' not found; boot staged USB EFI first)\n",
                kFocalTechSPIServiceName);
        return 1;
    }
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
        fprintf(stderr, "failed to open FocalTechSPI UserClient (kr=0x%x; run with sudo as root)\n", kr);
        return 1;
    }
    struct FocalTechSPIHwInfo hw;
    memset(&hw, 0, sizeof(hw));
    size_t out_sz = sizeof(hw);
    kr = IOConnectCallStructMethod(conn, kFocalTechSPIMethodGetHwInfo, NULL, 0, &hw, &out_sz);
    IOServiceClose(conn);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "GetHwInfo failed (kr=0x%x)\n", kr);
        return 1;
    }
    printf("abiVersion        : %u\n", hw.abiVersion);
    printf("sessionGeneration : %u\n", hw.sessionGeneration);
    printf("acpiSpeedHz       : %u\n", hw.acpiSpeedHz);
    printf("resetGnum         : %u\n", hw.resetGnum);
    printf("irqGnum           : %u\n", hw.irqGnum);
    printf("spiMode           : %u\n", hw.spiMode);
    printf("irqActiveLow      : %u\n", hw.irqActiveLow);
    printf("powerState        : %u\n", hw.powerState);
    return 0;
#endif
}

static int cmd_probe(int argc, char **argv) {
    const char *fw_dir = DEFAULT_FW_DIR;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--fw-dir") == 0 && i + 1 < argc) {
            fw_dir = argv[++i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    xf_session_t *s = NULL;
    int rc = xf_core_open_iokit(fw_dir, &g_cancel_flag, &s);
    if (rc != XF_OK) {
        fprintf(stderr, "probe failed: %s (%d)\n", xf_core_error_string(rc), rc);
        return 1;
    }
    xf_sensor_info_t info;
    rc = xf_core_get_info(s, &info);
    xf_core_close(s);
    if (rc != XF_OK) {
        fprintf(stderr, "get_info failed: %s (%d)\n", xf_core_error_string(rc), rc);
        return 1;
    }
    printf("backend_model : 0x%04x\n", info.backend_model);
    printf("chip_id       : 0x%04x\n", info.chip_id);
    printf("width         : %u\n", info.width);
    printf("height        : %u\n", info.height);
    printf("spi_calls     : %u\n", info.spi_calls);
    return 0;
}

static int cmd_capture(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xfingerctl capture <out.pgm> [--fw-dir <dir>] [--timeout-ms <ms>]\n");
        return 2;
    }
    const char *out_path = argv[0];
    const char *fw_dir = DEFAULT_FW_DIR;
    uint32_t timeout_ms = 10000u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--fw-dir") == 0 && i + 1 < argc) {
            fw_dir = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    xf_session_t *s = NULL;
    int rc = xf_core_open_iokit(fw_dir, &g_cancel_flag, &s);
    if (rc != XF_OK) {
        fprintf(stderr, "open failed: %s (%d)\n", xf_core_error_string(rc), rc);
        return 1;
    }
    xf_sensor_info_t info;
    (void)xf_core_get_info(s, &info);
    size_t cap = (size_t)info.width * info.height;
    uint8_t *pixels = (uint8_t *)malloc(cap);
    if (!pixels) {
        xf_core_close(s);
        return 1;
    }

    printf("Touch power-button fingerprint sensor (timeout %u ms)...\n", timeout_ms);
    fflush(stdout);
    size_t out_len = 0;
    rc = xf_core_wait_and_capture(s, timeout_ms, pixels, cap, &out_len);
    xf_core_close(s);
    if (rc != XF_OK) {
        fprintf(stderr, "capture failed: %s (%d)\n", xf_core_error_string(rc), rc);
        free(pixels);
        return 1;
    }

    char header[64];
    int hlen = snprintf(header, sizeof(header), "P5\n%u %u\n255\n", info.width, info.height);
    uint8_t *pgm = (uint8_t *)malloc((size_t)hlen + out_len);
    if (!pgm) {
        free(pixels);
        return 1;
    }
    memcpy(pgm, header, (size_t)hlen);
    memcpy(pgm + hlen, pixels, out_len);
    int wrc = write_file_0600(out_path, pgm, (size_t)hlen + out_len);
    memset(pgm, 0, (size_t)hlen + out_len);
    memset(pixels, 0, cap);
    free(pgm);
    free(pixels);
    if (wrc != 0) return 1;

    printf("Saved %ux%u grayscale frame to %s\n", info.width, info.height, out_path);
    return 0;
}

static int cmd_enroll(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xfingerctl enroll <out.ftauth> [--fw-dir <dir>] [--timeout-ms <ms>]\n");
        return 2;
    }
    const char *out_path = argv[0];
    const char *fw_dir = DEFAULT_FW_DIR;
    uint32_t timeout_ms = 15000u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--fw-dir") == 0 && i + 1 < argc) {
            fw_dir = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    xf_session_t *s = NULL;
    int rc = xf_core_open_iokit(fw_dir, &g_cancel_flag, &s);
    if (rc != XF_OK) {
        fprintf(stderr, "open failed: %s (%d)\n", xf_core_error_string(rc), rc);
        return 1;
    }
    xf_sensor_info_t info;
    (void)xf_core_get_info(s, &info);

    xf_enroll_t *enroll = NULL;
    rc = xf_core_enroll_begin(&info, &enroll);
    if (rc != XF_OK) {
        fprintf(stderr, "enroll_begin failed: %s\n", xf_core_error_string(rc));
        xf_core_close(s);
        return 1;
    }

    size_t img_cap = (size_t)info.width * info.height;
    uint8_t *pixels = (uint8_t *)malloc(img_cap);
    uint32_t completed = 0;
    while (completed < 8u && !g_cancel_flag) {
        printf("[%u/8] Touch sensor...\n", completed + 1u);
        fflush(stdout);
        size_t out_len = 0;
        rc = xf_core_wait_and_capture(s, timeout_ms, pixels, img_cap, &out_len);
        if (rc != XF_OK) {
            fprintf(stderr, "capture error: %s\n", xf_core_error_string(rc));
            break;
        }
        rc = xf_core_enroll_step(enroll, pixels, out_len, &completed);
        if (rc == XF_ERR_LOW_QUALITY || rc == XF_ERR_DUPLICATE) {
            printf("  Retry (%s) — lift finger and reposition slightly.\n", xf_core_error_string(rc));
        } else if (rc != XF_OK) {
            fprintf(stderr, "enroll_step failed: %s\n", xf_core_error_string(rc));
            break;
        } else {
            printf("  Accepted sample %u/8. Lift finger...\n", completed);
        }
        (void)xf_core_wait_finger_up(s, 5000u);
    }

    int exit_code = 1;
    if (completed == 8u) {
        uint8_t *tmpl = (uint8_t *)malloc(240000);
        size_t tmpl_len = 0;
        if (tmpl && xf_core_enroll_finish(enroll, tmpl, 240000, &tmpl_len) == XF_OK) {
            if (write_file_0600(out_path, tmpl, tmpl_len) == 0) {
                printf("Enrollment complete: %s (%zu bytes)\n", out_path, tmpl_len);
                exit_code = 0;
            }
        }
        free(tmpl);
    }

    memset(pixels, 0, img_cap);
    free(pixels);
    xf_core_enroll_free(enroll);
    xf_core_close(s);
    return exit_code;
}

static int cmd_verify(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xfingerctl verify <tmpl.ftauth>... [--fw-dir <dir>] [--timeout-ms <ms>]\n");
        return 2;
    }
    const char *fw_dir = DEFAULT_FW_DIR;
    uint32_t timeout_ms = 10000u;
    const char *paths[16];
    size_t path_count = 0;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--fw-dir") == 0 && i + 1 < argc) {
            fw_dir = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (path_count < 16) {
            paths[path_count++] = argv[i];
        }
    }
    if (path_count == 0) {
        fprintf(stderr, "Error: at least one template file required\n");
        return 2;
    }

    uint8_t *tmpls[16] = {0};
    size_t lens[16] = {0};
    for (size_t i = 0; i < path_count; ++i) {
        tmpls[i] = read_regular_file(paths[i], 240000, &lens[i]);
        if (!tmpls[i]) {
            fprintf(stderr, "Error: failed to read template '%s'\n", paths[i]);
            for (size_t j = 0; j < i; ++j) free(tmpls[j]);
            return 1;
        }
    }

    xf_session_t *s = NULL;
    int rc = xf_core_open_iokit(fw_dir, &g_cancel_flag, &s);
    if (rc != XF_OK) {
        fprintf(stderr, "open failed: %s (%d)\n", xf_core_error_string(rc), rc);
        for (size_t i = 0; i < path_count; ++i) free(tmpls[i]);
        return 1;
    }

    xf_sensor_info_t info;
    (void)xf_core_get_info(s, &info);
    size_t img_cap = (size_t)info.width * info.height;
    uint8_t *pixels = (uint8_t *)malloc(img_cap);
    size_t out_len = 0;
    printf("Touch sensor to verify (%zu template(s) loaded)...\n", path_count);
    fflush(stdout);
    rc = xf_core_wait_and_capture(s, timeout_ms, pixels, img_cap, &out_len);
    xf_core_close(s);

    int exit_code = 1;
    if (rc == XF_OK) {
        int idx = -1;
        uint32_t inliers = 0;
        rc = xf_core_identify(
            &info, pixels, out_len,
            (const uint8_t *const *)tmpls, lens, path_count,
            &idx, &inliers);
        if (rc == XF_OK && idx >= 0) {
            printf("MATCHED template[%d] (%s) — inliers=%u\n", idx, paths[idx], inliers);
            exit_code = 0;
        } else {
            printf("NO MATCH (%s)\n", xf_core_error_string(rc));
        }
    } else {
        fprintf(stderr, "capture failed: %s\n", xf_core_error_string(rc));
    }

    memset(pixels, 0, img_cap);
    free(pixels);
    for (size_t i = 0; i < path_count; ++i) free(tmpls[i]);
    return exit_code;
}

int main(int argc, char **argv) {
    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return (argc >= 2) ? 0 : 2;
    }

    const char *sub = argv[1];
    if (strcmp(sub, "hwinfo") == 0) return cmd_hwinfo();
    if (strcmp(sub, "probe") == 0)  return cmd_probe(argc - 2, argv + 2);
    if (strcmp(sub, "capture") == 0) return cmd_capture(argc - 2, argv + 2);
    if (strcmp(sub, "enroll") == 0)  return cmd_enroll(argc - 2, argv + 2);
    if (strcmp(sub, "verify") == 0)  return cmd_verify(argc - 2, argv + 2);

    fprintf(stderr, "Unknown subcommand: %s\n", sub);
    print_usage(stderr);
    return 2;
}
