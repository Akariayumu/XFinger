/* SPDX-License-Identifier: BSD-3-Clause */
#include "xf_core.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include upstream hardware startup fixtures (FT9769 0x9391 & FW9369 0x9362) */
#include "include/fte3600_device_session.h"
struct event {
    int kind;
    uint32_t status, value;
    size_t length;
    const uint8_t *tx, *response;
    size_t size, offset;
};
struct fixture {
    const char *name;
    const struct event *events;
    size_t count;
    enum fte3600_factory_model model;
    uint16_t chip, raw, width, height, extra;
    const uint8_t *pram;
    size_t pram_length;
    const uint8_t *app;
    size_t app_length;
    const uint8_t *firmware;
    size_t firmware_length;
    const struct event *negative;
    size_t negative_count, unconfirmed_stop;
};
#include "device_session_fixtures.h"

#define TEST_SEED_PRIMARY 0x1296a73bu
#define TEST_SEED_OTHER   0xb8a30751u

static uint32_t next_rand(uint32_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static void generate_ridge_frame(uint8_t *pixels, uint32_t width, uint32_t height, uint32_t seed, uint32_t frame) {
    static const int shifts[9][2] = {
        {0, 0}, {1, 0}, {-1, 0}, {0, 1}, {0, -1}, {1, 1}, {-1, 1}, {1, -1}, {2, 1}
    };
    struct {
        double x, y, sigma, amplitude;
    } spots[96];

    assert(frame < 9);
    for (size_t i = 0; i < 96; ++i) {
        spots[i].x = next_rand(&seed) % width;
        spots[i].y = next_rand(&seed) % height;
        spots[i].sigma = 1.1 + (next_rand(&seed) % 240) / 100.0;
        spots[i].amplitude = (next_rand(&seed) & 1u) ? 52.0 : -52.0;
    }
    for (uint32_t y = 0; y < height; ++y) {
        for (uint32_t x = 0; x < width; ++x) {
            double v = 128.0;
            for (size_t i = 0; i < 96; ++i) {
                const double dx = (double)x - shifts[frame][0] - spots[i].x;
                const double dy = (double)y - shifts[frame][1] - spots[i].y;
                v += spots[i].amplitude * exp(-(dx * dx + dy * dy) / (2.0 * spots[i].sigma * spots[i].sigma));
            }
            int iv = (int)floor(v + 0.5);
            if (iv < 2) iv = 2;
            if (iv > 253) iv = 253;
            pixels[y * width + x] = (uint8_t)iv;
        }
    }
}

struct mock_bus {
    const struct fixture *fixture;
    size_t next;
    uint16_t words[32768];
    uint8_t bytes[256];
    uint8_t mode;
    uint64_t clock_us;
    size_t frame_pos;
    unsigned frames;
    unsigned app_probe_step;
    int finger_present;
    int finger_resting_on_arm;
    int hold_finger;
    int simulate_session_lost_on_wait;
    unsigned blocking_wait_irq_calls;
};

static void record_write(struct mock_bus *b, const uint8_t *tx, size_t n) {
    if (n >= 8 && tx[0] == 5 && tx[1] == 0xfa) {
        size_t at = ((size_t)(tx[2] & 0x7fu) << 8) | tx[3];
        for (size_t i = 6; i + 1 < n && at < 32768; i += 2, ++at) {
            b->words[at] = (uint16_t)(((uint16_t)tx[i] << 8) | tx[i + 1]);
        }
    }
    if (n == 5 && tx[0] == 0x11 && tx[1] == 0xee) {
        b->bytes[tx[2]] = tx[3];
    }
    if (n == 3) {
        if (tx[0] == 0x5a || tx[0] == 0xc0) b->mode = 0x50;
        if (tx[0] == 0xc4 || tx[0] == 0xc8) {
            b->mode = 0x54;
            b->frame_pos = 0;
        }
        if (tx[0] == 0xc2 && b->finger_resting_on_arm) {
            b->finger_present = 1;
        }
    }
}

static uint32_t mock_spi(void *ctx, uint8_t *tx, size_t n) {
    struct mock_bus *b = (struct mock_bus *)ctx;

    /* Handle initial prefer_running_application probe (0x70, 0x70, 0x10 0xef 0x20) */
    if (b->app_probe_step < 3) {
        if (b->app_probe_step < 2 && n == 1 && tx[0] == 0x70) {
            ++b->app_probe_step;
            return 0;
        }
        if (b->app_probe_step == 2 && n == 6 && tx[0] == 0x10 && tx[1] == 0xef && tx[2] == 0x20) {
            ++b->app_probe_step;
            tx[4] = 0;
            tx[5] = 0;
            return 0;
        }
    }

    while (b->next < b->fixture->count && b->fixture->events[b->next].kind != 0) {
        ++b->next;
    }
    if (b->next < b->fixture->count) {
        const struct event *e = &b->fixture->events[b->next++];
        assert(n == e->length && memcmp(tx, e->tx, n) == 0);
        record_write(b, tx, n);
        if (e->size) {
            memcpy(tx + e->offset, e->response, e->size);
        }
        return e->status;
    }

    if (tx[0] == 6 && n >= 8 && tx[1] == 0xf9) {
        size_t count = (n - 8) / 2;
        for (size_t i = 0; i < count; ++i) {
            size_t at = b->frame_pos + i;
            uint16_t v = (uint16_t)(1200 + (at * 53) % 2400);
            if (b->finger_present) {
                v = (uint16_t)(v - (300 + (at * 7) % 60));
            }
            tx[6 + 2 * i] = (uint8_t)(v >> 8);
            tx[7 + 2 * i] = (uint8_t)(v & 0xffu);
        }
        tx[n - 2] = 0;
        tx[n - 1] = 0;
        b->frame_pos += count;
        size_t total = (size_t)b->fixture->width * (b->fixture->height + b->fixture->extra);
        if (b->frame_pos == total) {
            ++b->frames;
            if (!b->hold_finger) {
                b->finger_present = 0;
            }
        }
        return 0;
    }
    if (n == 5 && tx[0] == 8 && tx[1] == 0xf7) {
        tx[4] = (tx[2] == 0x80) ? b->mode : b->bytes[tx[2]];
        return 0;
    }
    if (n >= 10 && tx[0] == 4 && tx[1] == 0xfb) {
        size_t at = ((size_t)(tx[2] & 0x7fu) << 8) | tx[3];
        uint16_t v = b->words[at];
        if (at == 0x1a82) {
            v = b->finger_present ? 0x0028 : 0x0020;
        } else if (at == 0x1a8b) {
            v = b->fixture->raw;
        }
        memset(tx + 6, 0, n - 6);
        tx[6] = (uint8_t)(v >> 8);
        tx[7] = (uint8_t)(v & 0xffu);
        return 0;
    }
    record_write(b, tx, n);
    return 0;
}

static uint32_t mock_reset(void *ctx, int level) {
    struct mock_bus *b = (struct mock_bus *)ctx;
    while (b->next < b->fixture->count &&
           (b->fixture->events[b->next].kind == 2 || b->fixture->events[b->next].kind == 3)) {
        ++b->next;
    }
    if (b->next < b->fixture->count && b->fixture->events[b->next].kind == 1) {
        assert((int)b->fixture->events[b->next].value == level);
        return b->fixture->events[b->next++].status;
    }
    return 0;
}

static int mock_wait_irq(void *ctx, uint32_t timeout_ms) {
    struct mock_bus *b = (struct mock_bus *)ctx;
    if (timeout_ms == 0) {
        return 0;
    }
    ++b->blocking_wait_irq_calls;
    if (b->simulate_session_lost_on_wait) {
        return XF_ERR_SESSION_LOST;
    }
    b->finger_present = 1;
    return 1;
}

static void mock_wait_ms(void *ctx, uint32_t ms) {
    struct mock_bus *b = (struct mock_bus *)ctx;
    b->clock_us += (uint64_t)ms * 1000u;
}

static void mock_wait_us(void *ctx, uint32_t us) {
    struct mock_bus *b = (struct mock_bus *)ctx;
    b->clock_us += us;
}

static uint32_t mock_clock_ms(void *ctx) {
    struct mock_bus *b = (struct mock_bus *)ctx;
    return (uint32_t)(b->clock_us / 1000u);
}

static int mock_is_cancelled(void *ctx) {
    (void)ctx;
    return 0;
}

static void test_brisk_enroll_and_identify(void) {
    const xf_sensor_info_t info = {
        .backend_model = 0x9361,
        .chip_id = 0x9361,
        .width = 64,
        .height = 80,
        .spi_calls = 0,
    };
    const size_t img_len = (size_t)info.width * info.height;
    uint8_t *img = (uint8_t *)malloc(img_len);
    assert(img != NULL);

    xf_enroll_t *enroll = NULL;
    assert(xf_core_enroll_begin(&info, &enroll) == XF_OK);
    assert(enroll != NULL);

    for (uint32_t stage = 0; stage < 8; ++stage) {
        uint32_t completed = 0;
        generate_ridge_frame(img, info.width, info.height, TEST_SEED_PRIMARY, stage);
        const int rc = xf_core_enroll_step(enroll, img, img_len, &completed);
        assert(rc == XF_OK);
        assert(completed == stage + 1u);
    }

    uint8_t *tmpl = (uint8_t *)malloc(60000);
    assert(tmpl != NULL);
    size_t tmpl_len = 0;
    assert(xf_core_enroll_finish(enroll, tmpl, 60000, &tmpl_len) == XF_OK);
    assert(tmpl_len > 40 && tmpl_len <= 60000);
    xf_core_enroll_free(enroll);

    const uint8_t *templates[1] = {tmpl};
    const size_t tmpl_lens[1] = {tmpl_len};

    generate_ridge_frame(img, info.width, info.height, TEST_SEED_PRIMARY, 8);
    int matched_idx = -1;
    uint32_t inliers = 0;
    assert(xf_core_identify(&info, img, img_len, templates, tmpl_lens, 1, &matched_idx, &inliers) == XF_OK);
    assert(matched_idx == 0);
    assert(inliers >= 5u);

    generate_ridge_frame(img, info.width, info.height, TEST_SEED_OTHER, 0);
    matched_idx = 99;
    assert(xf_core_identify(&info, img, img_len, templates, tmpl_lens, 1, &matched_idx, &inliers) == XF_ERR_NO_MATCH);
    assert(matched_idx == -1);

    memset(img, 128, img_len);
    assert(xf_core_identify(&info, img, img_len, templates, tmpl_lens, 1, &matched_idx, &inliers) == XF_ERR_LOW_QUALITY);

    free(tmpl);
    free(img);
}

static void test_s0ix_resting_finger_and_session_lost(void) {
    struct mock_bus *bus = (struct mock_bus *)calloc(1, sizeof(*bus));
    assert(bus != NULL);
    bus->fixture = &fixtures[2]; /* word-cold-9391 (FT9769 40x196) */
    bus->mode = 0x50;

    const xf_transport_t transport = {
        .spi = mock_spi,
        .reset = mock_reset,
        .wait_irq = mock_wait_irq,
        .wait_ms = mock_wait_ms,
        .wait_us = mock_wait_us,
        .clock_ms = mock_clock_ms,
        .is_cancelled = mock_is_cancelled,
    };

    xf_session_t *session = NULL;
    int rc = xf_core_open_custom(&transport, bus, NULL, &session);
    assert(rc == XF_OK);
    assert(session != NULL);

    xf_sensor_info_t info;
    assert(xf_core_get_info(session, &info) == XF_OK);
    assert(info.backend_model == 0x9769);
    assert(info.chip_id == 0x9391);
    assert(info.width == 40 && info.height == 196);

    /* (a) Finger already resting on integrated power button at S0ix wake:
     * fte3600_device_pending reports 1 right after arm -> captures immediately
     * with ZERO blocking wait_irq calls! */
    bus->finger_present = 0;
    bus->finger_resting_on_arm = 1;
    bus->hold_finger = 1;
    bus->blocking_wait_irq_calls = 0;

    uint8_t pixels[40 * 196];
    size_t out_len = 0;
    rc = xf_core_wait_and_capture(session, 5000, pixels, sizeof(pixels), &out_len);
    assert(rc == XF_OK);
    assert(out_len == sizeof(pixels));
    assert(bus->blocking_wait_irq_calls == 0u);

    /* Lift finger */
    bus->finger_resting_on_arm = 0;
    bus->hold_finger = 0;
    bus->finger_present = 0;
    assert(xf_core_wait_finger_up(session, 1000) == XF_OK);

    /* (b) S0ix sleep mid-wait: wait_irq returns XF_ERR_SESSION_LOST ->
     * xf_core_wait_and_capture aborts cleanly with XF_ERR_SESSION_LOST. */
    bus->simulate_session_lost_on_wait = 1;
    rc = xf_core_wait_and_capture(session, 5000, pixels, sizeof(pixels), &out_len);
    assert(rc == XF_ERR_SESSION_LOST);
    assert(bus->blocking_wait_irq_calls == 1u);

    xf_core_close(session);
    free(bus);
}

int main(void) {
    test_brisk_enroll_and_identify();
    test_s0ix_resting_finger_and_session_lost();
    printf("All xf_core tests passed\n");
    return 0;
}
