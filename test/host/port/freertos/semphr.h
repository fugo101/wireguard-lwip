/* SPDX-License-Identifier: MIT. Host stand-in for the FreeRTOS mutex API wireguardif.c uses. The tests are single-threaded,
 * so the only thing a mutex can catch is a nested take, which would deadlock on hardware: that aborts. The tests build
 * devices without wireguardif_init(), so a mutex that was never created (NULL) is one shared stand-in. */
#pragma once
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
typedef struct { int taken; } StaticSemaphore_t;
typedef StaticSemaphore_t *SemaphoreHandle_t;
static StaticSemaphore_t host_uncreated_mutex;
static inline SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *buf) { buf->taken = 0; return buf; }
static inline BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t wait) {
    (void)wait;
    if (s == NULL) s = &host_uncreated_mutex;
    if (s->taken) abort();
    s->taken = 1;
    return pdTRUE;
}
static inline BaseType_t xSemaphoreGive(SemaphoreHandle_t s) {
    if (s == NULL) s = &host_uncreated_mutex;
    if (!s->taken) abort();
    s->taken = 0;
    return pdTRUE;
}
