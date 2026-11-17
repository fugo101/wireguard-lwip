/* SPDX-License-Identifier: MIT. Host stand-in for the part of ESP-IDF's lwIP port header (arch/sys_arch.h) that
 * wireguardif.c uses. host_doubles.h implements sys_thread_tcpip(): the tests never run on tcpip_thread. */
#pragma once
#include <stdbool.h>
typedef enum {
    LWIP_CORE_LOCK_QUERY_HOLDER,
    LWIP_CORE_LOCK_MARK_HOLDER,
    LWIP_CORE_LOCK_UNMARK_HOLDER,
    LWIP_CORE_MARK_TCPIP_TASK,
    LWIP_CORE_IS_TCPIP_INITIALIZED,
} sys_thread_core_lock_t;
bool sys_thread_tcpip(sys_thread_core_lock_t type);
