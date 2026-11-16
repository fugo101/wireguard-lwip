/* SPDX-License-Identifier: MIT. Host stand-in for ESP-IDF's esp_log.h at the device's default level, INFO: errors,
 * warnings and info lines are printed to stdout (the tests check which paths print), debug and verbose are compiled
 * out but stay type-checked. */
#pragma once
#include <stdio.h>
typedef enum { ESP_LOG_NONE, ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO, ESP_LOG_DEBUG, ESP_LOG_VERBOSE } esp_log_level_t;
#ifndef LOG_LOCAL_LEVEL
#define LOG_LOCAL_LEVEL ESP_LOG_INFO
#endif
#define esp_log_level_get(tag) ((void)(tag), LOG_LOCAL_LEVEL)
#define ESP_HOST_LOG(level, tag, ...) do { \
        if ((level) <= LOG_LOCAL_LEVEL) { printf("%s: ", (tag)); printf(__VA_ARGS__); printf("\n"); } \
    } while (0)
#define ESP_LOGE(tag, ...) ESP_HOST_LOG(ESP_LOG_ERROR, tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) ESP_HOST_LOG(ESP_LOG_WARN, tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) ESP_HOST_LOG(ESP_LOG_INFO, tag, __VA_ARGS__)
#define ESP_LOGD(tag, ...) ESP_HOST_LOG(ESP_LOG_DEBUG, tag, __VA_ARGS__)
#define ESP_LOGV(tag, ...) ESP_HOST_LOG(ESP_LOG_VERBOSE, tag, __VA_ARGS__)
