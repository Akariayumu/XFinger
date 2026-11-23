/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef XF_CORE_H
#define XF_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum xf_error {
    XF_OK               =  0,
    XF_ERR_ARGS         = -1,
    XF_ERR_IO           = -2,
    XF_ERR_TIMEOUT      = -3,
    XF_ERR_SESSION_LOST = -4,
    XF_ERR_CANCELLED    = -5,
    XF_ERR_FIRMWARE     = -6,
    XF_ERR_LOW_QUALITY  = -7,
    XF_ERR_DUPLICATE    = -8,
    XF_ERR_NO_MATCH     = -9,
    XF_ERR_INTERNAL     = -10,
    XF_ERR_TOO_FAR      = -11
} xf_error_t;

typedef struct xf_transport {
    uint32_t (*spi)(void *ctx, uint8_t *buf, size_t len);
    uint32_t (*reset)(void *ctx, int level);
    int      (*wait_irq)(void *ctx, uint32_t timeout_ms);
    void     (*wait_ms)(void *ctx, uint32_t ms);
    void     (*wait_us)(void *ctx, uint32_t us);
    uint32_t (*clock_ms)(void *ctx);
    int      (*is_cancelled)(void *ctx);
} xf_transport_t;

typedef struct xf_sensor_info {
    uint16_t backend_model;
    uint16_t chip_id;
    uint16_t width;
    uint16_t height;
    uint32_t spi_calls;
} xf_sensor_info_t;

typedef struct xf_identify_stats {
    uint32_t probe_features;
    uint32_t best_mutual;
    uint32_t best_inliers;
} xf_identify_stats_t;

typedef struct xf_session xf_session_t;
typedef struct xf_enroll  xf_enroll_t;

int xf_core_open_iokit(const char *firmware_dir, volatile int *cancel_flag, xf_session_t **out);
int xf_core_open_custom(const xf_transport_t *transport, void *ctx, const char *firmware_dir, xf_session_t **out);
int xf_core_get_info(const xf_session_t *s, xf_sensor_info_t *out);
int xf_core_wait_and_capture(xf_session_t *s, uint32_t timeout_ms, uint8_t *out_pixels, size_t capacity, size_t *out_len);
int xf_core_recapture_in_contact(xf_session_t *s, uint32_t settle_ms, uint8_t *out_pixels, size_t capacity, size_t *out_len);
int xf_core_wait_finger_up(xf_session_t *s, uint32_t timeout_ms);

int xf_core_enroll_begin(const xf_sensor_info_t *info, xf_enroll_t **out);
int xf_core_enroll_begin_stages(const xf_sensor_info_t *info, uint32_t target_stages, xf_enroll_t **out);
int xf_core_enroll_step(xf_enroll_t *e, const uint8_t *pixels, size_t len, uint32_t *out_completed);
int xf_core_enroll_finish(xf_enroll_t *e, uint8_t *out_tmpl, size_t capacity, size_t *out_len);
void xf_core_enroll_free(xf_enroll_t *e);

int xf_core_identify(const xf_sensor_info_t *info,
                     const uint8_t *pixels,
                     size_t len,
                     const uint8_t *const *templates,
                     const size_t *tmpl_lens,
                     size_t tmpl_count,
                     int *out_index,
                     uint32_t *out_inliers);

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
                               size_t *out_learned_len);

void xf_core_close(xf_session_t *s);

void xf_cancel_flag_set(volatile int *flag);
int  xf_cancel_flag_get(const volatile int *flag);
const char *xf_core_error_string(int err);

#ifdef __cplusplus
}
#endif

#endif /* XF_CORE_H */
