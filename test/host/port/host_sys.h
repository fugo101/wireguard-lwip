/* SPDX-License-Identifier: MIT. Force-included by build.sh: the lwIP tcpip API that wireguardif.c calls, which lwIP
 * hides with NO_SYS=1. host_doubles.h implements it (the callback runs at once, as if posted to tcpip_thread). */
#pragma once
#include "lwip/err.h"
typedef void (*tcpip_callback_fn)(void *ctx);
err_t tcpip_callback(tcpip_callback_fn function, void *ctx);
err_t tcpip_try_callback(tcpip_callback_fn function, void *ctx);
