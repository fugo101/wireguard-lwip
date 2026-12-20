/*
 * Build test for wireguard_lwip: adds a WireGuard netif and one peer and
 * starts a handshake, as in the README's lwIP code example, and calls some of
 * the newer peer API (wireguardif_add_allowed_ip(), wireguardif_set_endpoint()).
 * Compiled in CI for every supported ESP-IDF version; it is not meant to be
 * flashed.
 */
#include "esp_err.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include "wireguardif.h"

static const char *TAG = "wg_build_test";

static struct netif wg_netif_struct;

static void wg_setup(void *arg) {
    (void)arg;
    struct wireguardif_init_data wg = {0};
    wg.private_key = "8BU1giso23adjCk93dnpLJnK788bRAtpZxs8d+Jo+Vg=";
    wg.listen_port = 51820;
    wg.bind_netif = NULL;

    ip4_addr_t ipaddr, netmask, gateway;
    IP4_ADDR(&ipaddr, 192, 168, 40, 10);
    IP4_ADDR(&netmask, 255, 255, 255, 0);
    IP4_ADDR(&gateway, 192, 168, 40, 1);

    // Runs on the lwIP thread: wireguardif_init() is the netif_add() init function.
    struct netif *netif = netif_add(&wg_netif_struct, &ipaddr, &netmask, &gateway, &wg, &wireguardif_init, &tcpip_input);
    if (!netif) {
        ESP_LOGE(TAG, "netif_add failed");
        return;
    }
    netif_set_up(netif);

    struct wireguardif_peer peer;
    wireguardif_peer_init(&peer);
    peer.public_key = "cDfetaDFWnbxts2Pbz4vFYreikPEEVhTlV/sniIEBjo=";
    peer.preshared_key = NULL;
    IP_ADDR4(&peer.allowed_ip, 192, 168, 40, 1);
    IP_ADDR4(&peer.allowed_mask, 255, 255, 255, 255);
    IP_ADDR4(&peer.endpoint_ip, 203, 0, 113, 12);
    peer.endport_port = 51820;

    u8_t peer_index = WIREGUARDIF_INVALID_INDEX;
    err_t err = wireguardif_add_peer(netif, &peer, &peer_index);
    if ((err != ERR_OK) || (peer_index == WIREGUARDIF_INVALID_INDEX)) {
        ESP_LOGE(TAG, "wireguardif_add_peer failed: %d", err);
        return;
    }

#if LWIP_IPV6
    // A second allowed IP on the installed peer (IPv6 inside the tunnel).
    ip_addr_t ip6, mask6;
    IP_ADDR6(&ip6, PP_HTONL(0xfd7a115cUL), PP_HTONL(0xa1e00000UL), 0, PP_HTONL(1));
    IP_ADDR6(&mask6, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL);
    err = wireguardif_add_allowed_ip(netif, peer_index, &ip6, &mask6);
    ESP_LOGI(TAG, "wireguardif_add_allowed_ip: %d", err);
#endif

    // Move the endpoint without a handshake (roaming).
    ip_addr_t endpoint;
    IP_ADDR4(&endpoint, 198, 51, 100, 7);
    err = wireguardif_set_endpoint(netif, peer_index, &endpoint, 41641);
    ESP_LOGI(TAG, "wireguardif_set_endpoint: %d", err);

    err = wireguardif_connect(netif, peer_index);
    ESP_LOGI(TAG, "wireguardif_connect: %d", err);
}

void app_main(void) {
    esp_err_t err = nvs_flash_init();
    if ((err == ESP_ERR_NVS_NO_FREE_PAGES) || (err == ESP_ERR_NVS_NEW_VERSION_FOUND)) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    esp_log_level_set("wg", ESP_LOG_VERBOSE);
    if (tcpip_callback(wg_setup, NULL) != ERR_OK) {
        ESP_LOGE(TAG, "tcpip_callback failed");
    }
}
