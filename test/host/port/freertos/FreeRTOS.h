/* SPDX-License-Identifier: MIT. Host stand-in for the FreeRTOS types wireguardif.c uses (the tests are single-threaded). */
#pragma once
#include <stdint.h>
typedef uint32_t TickType_t;
typedef long BaseType_t;
#define portMAX_DELAY ((TickType_t)0xffffffffUL)
#define pdTRUE ((BaseType_t)1)
#define pdFALSE ((BaseType_t)0)
