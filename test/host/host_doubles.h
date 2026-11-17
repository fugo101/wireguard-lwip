/* SPDX-License-Identifier: MIT. Host doubles shared by the test/host programs: the four platform functions, the
 * few lwIP functions wireguardif.c calls, packet capture, EXPECT and helpers. Include it right after wireguardif.c.
 * Based on the host reproduction by Tomasz Fiedoruk. */
#ifndef HOST_DOUBLES_H
#define HOST_DOUBLES_H
#include "crypto/refc/blake2s.h"
#include "crypto/refc/chacha20poly1305.h"
#include <assert.h>
#include <stdio.h>

static uint32_t clock_ms = 100000;
static uint32_t rng = 0x2468ace1u;
uint32_t wireguard_sys_now(void) { return clock_ms; }
static bool under_load; /* what wireguard_is_under_load() reports; tests may set it */
bool wireguard_is_under_load(void) { return under_load; }
void wireguard_random_bytes(void *out, size_t n) {
    uint8_t *p = out;
    while (n--) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; *p++ = (uint8_t)rng; }
}
void wireguard_tai64n_now(uint8_t *out) {
    static uint32_t stamp = 1;
    U64TO8_BIG(out, UINT64_C(0x400000000000000a) + 1800000000);
    U32TO8_BIG(out + 8, stamp++);
}
uint32_t napt_test_random(void) { return rng; }

/* The tests build devices without wireguardif_init(), which is what creates wireguardif.c's locks. */
__attribute__((constructor)) static void host_create_wg_locks(void) {
    s_wg_tx_lock = xSemaphoreCreateMutexStatic(&s_wg_tx_lock_buf);
    s_wg_hs_lock = xSemaphoreCreateMutexStatic(&s_wg_hs_lock_buf);
}

/* What the removed wireguard_encrypt_packet() did, for the far side of a test session: seal under the keypair's send
 * counter and advance it. (The device under test reserves its counter under the state lock instead.) */
__attribute__((unused)) static void host_encrypt_packet(uint8_t *dst, const uint8_t *src, size_t src_len, struct wireguard_keypair *keypair) {
    wireguard_aead_encrypt(dst, src, src_len, NULL, 0, keypair->sending_counter, keypair->sending_key);
    keypair->sending_counter++;
}

/* --- minimal lwIP doubles (no host networking) --- */
static bool pbuf_alloc_fails; /* tests may set it to simulate memory exhaustion */
struct pbuf *pbuf_alloc(pbuf_layer l, u16_t len, pbuf_type t) {
    (void)l; (void)t;
    if (pbuf_alloc_fails) return NULL;
    struct pbuf *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->payload = calloc(1, len ? len : 1); assert(p->payload);
    p->len = p->tot_len = len; p->ref = 1;
    return p;
}
u8_t pbuf_free(struct pbuf *p) { free(p->payload); free(p); return 1; }
err_t pbuf_take(struct pbuf *p, const void *d, u16_t n) { if (n > p->tot_len) return ERR_ARG; memcpy(p->payload, d, n); return ERR_OK; }
u16_t pbuf_copy_partial(const struct pbuf *p, void *d, u16_t n, u16_t off) {
    if (off >= p->tot_len) return 0;
    if (n > p->tot_len - off) n = p->tot_len - off;
    memcpy(d, (const uint8_t *)p->payload + off, n); return n;
}
void *mem_malloc(mem_size_t n) { return malloc(n); }
void *mem_calloc(mem_size_t n, mem_size_t s) { return calloc(n, s); }
void mem_free(void *p) { free(p); }
void sys_timeout(u32_t ms, sys_timeout_handler h, void *a) { (void)ms; (void)h; (void)a; }
void sys_untimeout(sys_timeout_handler h, void *a) { (void)h; (void)a; }
static unsigned link_up_calls;
void netif_set_link_up(struct netif *n) { link_up_calls++; n->flags |= NETIF_FLAG_LINK_UP; }
void netif_set_link_down(struct netif *n) { n->flags &= (u8_t)~NETIF_FLAG_LINK_UP; }
err_t tcpip_callback(tcpip_callback_fn f, void *ctx) { f(ctx); return ERR_OK; }
err_t tcpip_try_callback(tcpip_callback_fn f, void *ctx) { f(ctx); return ERR_OK; }
bool sys_thread_tcpip(sys_thread_core_lock_t type) { (void)type; return false; }
struct udp_pcb *udp_new(void) { return NULL; }
err_t udp_bind(struct udp_pcb *p, const ip_addr_t *a, u16_t port) { (void)p; (void)a; (void)port; return ERR_OK; }
void udp_bind_netif(struct udp_pcb *p, const struct netif *n) { (void)p; (void)n; }
void udp_recv(struct udp_pcb *p, udp_recv_fn f, void *a) { (void)p; (void)f; (void)a; }
void udp_remove(struct udp_pcb *p) { (void)p; }
#if LWIP_IPV4 && LWIP_IPV6
/* Dual stack: ipaddr_ntoa() lives in core/ip.c and ip6_addr.c wants netif_find(); neither is built here. */
char *ipaddr_ntoa(const ip_addr_t *a) { return IP_IS_V6(a) ? ip6addr_ntoa(ip_2_ip6(a)) : ip4addr_ntoa(ip_2_ip4(a)); }
struct netif *netif_find(const char *name) { (void)name; return NULL; }
#endif

static unsigned delivered, sent;
static ip_addr_t last_dst; static u16_t last_port;
static uint8_t last_wire[256]; static size_t last_len;
/* netif->input: in the firmware this is tcpip_input; here it counts what reaches the IP layer. */
static err_t test_input(struct pbuf *p, struct netif *inp) { (void)inp; delivered++; pbuf_free(p); return ERR_OK; }
/* A device's own UDP PCB, for tests whose direct sends go through udp_sendto() (a device without a PCB and without
 * output callbacks sends nothing). */
static struct udp_pcb host_udp_pcb;
err_t udp_sendto(struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *dst, u16_t port) {
    (void)pcb; sent++; last_dst = *dst; last_port = port;
    last_len = p->tot_len < sizeof(last_wire) ? p->tot_len : sizeof(last_wire);
    memcpy(last_wire, p->payload, last_len); return ERR_OK;
}

static unsigned checks, failures;
#define EXPECT(cond, what) do { checks++; if (!(cond)) { failures++; printf("FAIL %s (line %d)\n", what, __LINE__); } else printf("ok   %s\n", what); } while (0)

static void rx(struct wireguard_device *dev, const void *bytes, size_t n, uint32_t ip_host, u16_t port) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
    memcpy(p->payload, bytes, n);
    ip_addr_t a; IP_ADDR4(&a, ip_host >> 24, (ip_host >> 16) & 255, (ip_host >> 8) & 255, ip_host & 255);
    wireguardif_network_rx(dev, NULL, p, &a, port); /* frees p */
}
static uint32_t host_of(const ip_addr_t *a) { return lwip_ntohl(ip_2_ip4(a)->addr); }

#endif /* HOST_DOUBLES_H */
