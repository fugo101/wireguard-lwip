# WireGuard Implementation for lwIP

> **This is a fork maintained by FuGo**, adding DERP relay + magicsock integration,
> ESP-IDF 5.3 to 6.x support (GCC 15 compatible), an ESP-IDF component packaging (`CMakeLists.txt` +
> `idf_component.yml`), and multi-peer support (`CONFIG_WIREGUARD_MAX_PEERS`, up to 64)
> on top of Daniel Hope's original work below. Published to the ESP Component Registry as
> `fugo101/wireguard_lwip`, used by [fugo101/microlink](https://github.com/fugo101/microlink).
> See `CHANGELOG.md` for what changed and why.
>
> Supported ESP-IDF versions: 5.3 and later, up to but not including 7.0 (`>=5.3,<7.0` in
> `idf_component.yml`). CI builds `test/idf_app` with ESP-IDF 5.3, 5.4 and 6.1.

This project is a C implementation of the [WireGuard&reg;](https://www.wireguard.com/) protocol intended to be used with the [lwIP IP stack](https://www.nongnu.org/lwip/)

# Motivation

There is a desire to use secure communication in smaller embedded devices to communicate with off-premises devices; WireGuard&reg; seems perfect for this task due to its small code base and secure nature

This project tackles the problem of using WireGuard&reg; on embedded systems in that it is:
- malloc-free so fits into a fixed RAM size
- written entirely in C
- has low memory requirements in terms of stack size, flash storage and RAM
- compatible with the popular lwIP IP stack

# Code Layout

The code is split into four main portions

- wireguard.c contains the bulk of the WireGuard&reg; protocol code and is not specific to any particular IP stack
- wireguardif.c contains the lwIP integration code and makes a netif network interface and handles periodic tasks such as keepalive/expiration timers
- wireguard-platform.h contains the definition of the four functions to be implemented per platform (a sample implementation is given in wireguard-platform.sample)
- crypto code (see below)

## Crypto Code

The supplied cryptographic routines are written entirely in C and are not optimised for any particular platform. These work and use little memory but will probably be slow on your platform.

You will want to swap out the supplied versions for optimised C or assembly versions or those available through the O/S or crypto libraries on your platform. Simply edit the crypto.h header file to point at the routines you want to use.

The crypto routines supplied are:
- BLAKE2S - adapted from the implementation in the RFC itself at https://tools.ietf.org/html/rfc7693
- CHACHA20 - adapted from code at https://cr.yp.to/streamciphers/timings/estreambench/submissions/salsa20/chacha8/ref/chacha.c
- HCHACHA20 - implemented from scratch following description here https://tools.ietf.org/id/draft-arciszewski-xchacha-02.html
- POLY1305 - taken from https://github.com/floodyberry/poly1305-donna
- CHACHA20POLY1305 - implemented from scratch following description here https://tools.ietf.org/html/rfc7539
- AEAD_XChaCha20_Poly1305 - implemented from scratch following description here https://tools.ietf.org/id/draft-arciszewski-xchacha-02.html
- X25519 - taken from STROBE project at https://sourceforge.net/p/strobe, in addition there is a version optimised for Cortex-M0 processors which requires very little stack taken from https://munacl.cryptojedi.org/curve25519-cortexm0.shtml

# Integrating into your platform

You will need to implement a platform file that provides four functions (see wireguard-platform.h):
- wireguard_sys_now() - a monotonic counter used for calculating time differences - e.g. sys_now() from lwIP
- wireguard_tai64n_now() - a tai64n timestamp function returning the current timestamp. There are workarounds if your platform doesn't have access to a realtime clock or accurate time such as using a 32-bit boot counter + 64 bit uptime offset
- wireguard_is_under_load() - an indication of whether the system is currently under load and should generate cookie reply messages
- wireguard_random_bytes() - a good random number generator that is able to generate random data suitable to be used as crypto keys. The example uses rand() which on POSIX systems is *not* a good choice, it is intended that you use the hardware peripheral on your platform to generate random data

Peer endpoints are IPv4 only; IPv6 inside the tunnel needs a dual-stack lwIP - see "IPv6 Support" below.

# Handshake Replay Protection Across Restarts

WireGuard protects against replayed handshake initiations using the TAI64N timestamp inside each initiation (section 5.1 of the whitepaper). There are two sides to this:

- **Timestamps you send** - wireguard_tai64n_now() must keep increasing across restarts, otherwise the other end of the tunnel will silently ignore your handshakes after a reboot. See the boot counter example in example/wireguard-platform.c if you don't have an accurate clock.
- **Timestamps you receive** - the greatest timestamp received from each peer is only kept in RAM. Unless you persist it, an attacker who captured an old handshake initiation can replay it once after each restart, which will cause the device to send traffic to the attacker's address until a new handshake completes or the peer is reset.

On ESP-IDF, this component's wireguard_tai64n_now() (`src/wireguard-platform-esp32.c`) keeps the timestamps you send increasing across restarts without an accurate clock. Once the wall clock is set (to 2025 or later, e.g. by SNTP) it uses wall-clock time. Until then it counts uptime from a floor kept in NVS (namespace `ml_wg`, key `ts_floor`, in seconds): after a restart it starts 601 seconds above the saved floor. The floor is read at the first handshake initiation after boot, written at that initiation, and then written again at most once every 10 minutes while initiations are made, so it costs at most one NVS write per 10 minutes. Call nvs_flash_init() before the first handshake. A write that fails (NVS not initialised or full, or a flash error) is logged once as a warning with the tag "wg", until a write succeeds again, and retried at the next initiation; the floor only moves on once a write is committed. Without NVS the floor can be neither read nor saved: after each restart the timestamps start again from 2025-01-01 plus uptime, below those already sent, and peers ignore the handshakes until that catches up, unless the wall clock is set first.

To persist the received timestamp:
- set wireguardif_peer.remote_initiation_accepted to a callback before adding the peer - it is called each time a handshake initiation from that peer is accepted (typically every 2 minutes while traffic is flowing), call wireguardif_peer_greatest_timestamp() and save the result into non-volatile memory against this peer to be used at re-initialisation
- the callback runs in the lwIP thread (tcpip context) after the handshake response has been sent - don't block here, copy the value and defer any flash write or other storage to a separate task, otherwise the network stack will stall while it completes
- wireguardif_peer_greatest_timestamp() can also be used to read the value at any other time, e.g. to save peer's timestamp before a controlled shutdown
- only initiations older than the saved timestamp are protected after a restart - if you save less often to limit flash wear, any initiation accepted since the last save could be replayed once after a restart

Alternatively, if your device and its peers have accurate real time clocks (Linux peers use real time) you can avoid persisting anything by setting greatest_timestamp to the current TAI64N time minus an allowable amount for clock skew when adding the peer.

# lwIP Code Example
(note error checking omitted)

    #include "lwip/ip.h"
    #include "wireguardif.h"

    static struct netif wg_netif_struct = {0};
    static struct netif *wg_netif = NULL;
    static uint8_t wireguard_peer_index = WIREGUARDIF_INVALID_INDEX;

    static const char *peer_public_key = "cDfetaDFWnbxts2Pbz4vFYreikPEEVhTlV/sniIEBjo=";

    // Provided by your application - non-volatile storage for a peer's greatest handshake timestamp, keyed by the peer's public key
    void load_peer_timestamp(const char *public_key, uint8_t *timestamp);
    void save_peer_timestamp(const char *public_key, const uint8_t *timestamp);

    // Called by the WireGuard interface each time a handshake initiation from a peer is accepted - can save remote timestamp to prevent replays
    static void wireguard_initiation_accepted(struct netif *netif, u8_t peer_index) {
    	uint8_t timestamp[WIREGUARDIF_TIMESTAMP_LEN];
    	if (peer_index == wireguard_peer_index) {
    		if (wireguardif_peer_greatest_timestamp(netif, peer_index, timestamp, sizeof(timestamp)) == ERR_OK) {
    			// Remember for next reboot - save_peer_timestamp() must not block, e.g. it copies the value and signals your own task to write it to flash
    			save_peer_timestamp(peer_public_key, timestamp);
    		}
    	}
    }

    static void wireguard_setup() {
    	struct wireguardif_init_data wg = {0};
    	struct wireguardif_peer peer;
    	ip4_addr_t ipaddr, netmask, gateway;

    	IP4_ADDR(&ipaddr, 192, 168, 40, 10);
    	IP4_ADDR(&netmask, 255, 255, 255, 0);
    	IP4_ADDR(&gateway, 192, 168, 40, 1);

    	// Setup the WireGuard device structure
    	wg.private_key = "8BU1giso23adjCk93dnpLJnK788bRAtpZxs8d+Jo+Vg=";
    	wg.listen_port = 51820;
    	wg.bind_netif = NULL;

    	// Register the new WireGuard network interface with lwIP
    	wg_netif = netif_add(&wg_netif_struct, &ipaddr, &netmask, &gateway, &wg, &wireguardif_init, &ip_input);

    	// Mark the interface as administratively up, link up flag is set automatically when peer connects
    	netif_set_up(wg_netif);

    	// Initialise the first WireGuard peer structure
    	wireguardif_peer_init(&peer);
    	peer.public_key = peer_public_key;
    	peer.preshared_key = NULL;
    	// Allow all IPs through tunnel
    	IP_ADDR4(&peer.allowed_ip, 0, 0, 0, 0);
    	IP_ADDR4(&peer.allowed_mask, 0, 0, 0, 0);

    	// Optional: Restore the greatest handshake timestamp previously received from this peer (leave as all zero if none saved)
    	load_peer_timestamp(peer_public_key, peer.greatest_timestamp);
    	// Optional: Get notified each time the peer's handshake is accepted so the new timestamp can be saved
    	peer.remote_initiation_accepted = wireguard_initiation_accepted;

    	// If we know the endpoint's address can add here
    	IP_ADDR4(&peer.endpoint_ip, 10, 0, 0, 12);
    	peer.endport_port = 12345;

    	// Register the new WireGuard peer with the network interface
    	wireguardif_add_peer(wg_netif, &peer, &wireguard_peer_index);

    	if ((wireguard_peer_index != WIREGUARDIF_INVALID_INDEX) && !ip_addr_isany(&peer.endpoint_ip)) {
    		// Start outbound connection to peer
    		wireguardif_connect(wg_netif, wireguard_peer_index);
    	}
    }


# Locking and Threads
The library serialises its own state, so a wireguardif_ call does not have to run on the lwIP thread just to protect the peers. Two FreeRTOS mutexes, created by the first wireguardif_init() and shared by every WireGuard netif, do that:

- The **state lock** covers each peer's keypairs (next, current and previous), its endpoint (the current and the configured address, and whether it was last heard from over DERP), its session timing, its valid flag and the handshake-control fields (whether a handshake is due, when the last initiation went out, how many have been tried, whether the peer is active). Every keypair change takes it (except initialising a not-yet-published peer slot in wireguardif_add_peer(), under the handshake lock), and so does the send path from choosing a keypair to reserving the nonce. The send path copies the key out under the lock and runs ChaCha20-Poly1305 on the copy after unlocking, so the lock is only held for a few field reads and writes, never for crypto. The receive path decrypts without the lock, then, under the lock, checks that the keypair it used is still there and runs the replay check (which updates the replay window) before it touches the receive time, the endpoint or the keypair rotation. In the same locked section it checks that the decrypted packet's inner source routes back to this peer (longest-prefix match over all peers' allowed IPs). That result only decides whether the packet is delivered: as in Linux WireGuard, an authenticated packet with a wrong inner source still updates the endpoint, the receive time and the keypair rotation and still brings the link up; only the packet itself is dropped. Changes to a live peer's allowed IPs take the lock too.
- The **handshake lock** covers the handshake state (the handshake itself, cookies, mac1 and the greatest timestamp). It is held across the X25519 work of building or processing a handshake message. The send path never takes it, so data packets never wait for a handshake.
- When both are needed the order is handshake lock, then state lock. Neither is held across output (the device's UDP PCB, the DERP and UDP output callbacks) or any other lwIP call, because output may wait for the lwIP thread, which may itself be waiting for one of these locks. The output callbacks and the remote_initiation_accepted callback therefore run with no WireGuard lock held.

Which task can call what:

- **Peer calls**: wireguardif_add_peer(), wireguardif_remove_peer(), wireguardif_update_endpoint(), wireguardif_set_endpoint(), wireguardif_add_allowed_ip(), wireguardif_disconnect(), wireguardif_peer_is_up() and wireguardif_peer_greatest_timestamp() take the locks they need and make no lwIP call, so any task can call them, including the lwIP thread and a task holding the lwIP core lock.
- **Calls that send**: wireguardif_connect(), wireguardif_connect_derp(), wireguardif_periodic() and wireguardif_inject_packet() can send a packet before they return. With the device's own UDP socket that is udp_sendto(), so call them on the lwIP thread or with the core lock held (`LOCK_TCPIP_CORE()` / `UNLOCK_TCPIP_CORE()`, with `LWIP_TCPIP_CORE_LOCKING` enabled), or schedule them with `tcpip_callback()`. In magicsock mode (wireguardif_disable_socket_bind() and the output callbacks) any task can call them. The output callbacks then run on whichever task sends, that task or the lwIP thread for packets the IP stack sends, so they must be safe on both. wireguardif_periodic() keeps a round-robin position, so call it from one task only.
- **Received packets**: a decrypted packet is handed to `netif->input`, on the task that received it. If that is not the lwIP thread (magicsock mode, wireguardif_inject_packet()), add the netif with `tcpip_input` as its input function, not `ip_input`.
- **Netif setup and teardown**: wireguardif_init() runs as the netif_add() init function, and wireguardif_shutdown() and wireguardif_free() must run on the lwIP thread or with the core lock held. Set the output callbacks (wireguardif_set_derp_output(), wireguardif_set_udp_output(), wireguardif_set_udp_output_pbuf()) once, before traffic flows. wireguardif_detach_outputs() can be called from any task at any time: the send path reads each callback pointer once, so a send already under way may still call the old callback, with its old context or with NULL, and every callback must accept a NULL context. Install the packet filter (wireguardif_set_ip_filter()) once too, before traffic flows. Its rx_allow callback runs on the task that receives, tx_note on the task that sends through the netif (normally the lwIP thread), both with no WireGuard lock held, so state they share needs its own protection. wireguardif_force_derp_output() writes a single flag that the send path reads without a lock, so the next packet sees it.
- **remote_initiation_accepted** runs on the task that processed the initiation: the lwIP thread for the device's own socket, otherwise the task that passed the packet in (wireguardif_inject_packet()). It must not block, and it can call wireguardif_peer_greatest_timestamp(). When it runs on the lwIP thread, don't call `LOCK_TCPIP_CORE()` from it, as that deadlocks.
- The lower-level wireguard_ functions in wireguard.h take no locks. Go through wireguardif_.

**Link flag and ESP-IDF 6.** The netif link flag is up while a peer has a session. lwIP only allows netif_set_link_up()/netif_set_link_down() in its own context, so the library makes the change directly when it already runs there (the lwIP thread, or a task holding the core lock) and otherwise posts it with the non-blocking tcpip_try_callback(). A post dropped on a full mailbox is retried: link up on the next data packet, link down on the next timer tick. ESP-IDF 6 registers a global netif callback that reads `netif->state` as an `esp_netif_t *` on every link change. For a WireGuard netif, `netif->state` is the wireguard_device, so the library hides it (sets it to NULL) for the length of the link change and restores it right after. Another task may be inside a wireguardif_ call for the same netif at that moment, so the library finds a netif's device through its own registry, never through `netif->state` (`WIREGUARDIF_MAX_DEVICES`, 4 by default, live netifs; any beyond that, and a netif after wireguardif_detach_outputs(), fall back to `netif->state`). Application code shouldn't read `netif->state` of a WireGuard netif either: it is briefly NULL during a link change.

# Initialising struct wireguardif_peer
Always initialise the structure with `wireguardif_peer_init()`, or with `= {0}` or designated initialisers, before setting fields. A structure declared on the stack and filled in field by field without initialisation risks containing a garbage callback pointer, which the library will call.

# Tunnel MTU
wireguardif_init() gives the netif an MTU of 1280 bytes (`WIREGUARDIF_MTU`), Tailscale's tunnel MTU. With plain WireGuard peers that expect 1420, set `netif->mtu = 1420` after netif_add() returns (netif_add() runs wireguardif_init(), and nothing in the library changes the MTU later). In a build with `LWIP_IPV6` (the ESP-IDF default) and lwIP's default `LWIP_ND6_ALLOW_RA_UPDATES`, also set `netif->mtu6 = 1420`: lwIP copies it from `netif->mtu` only inside netif_add() and on link down.

# Peer Endpoints
A peer's endpoint must be a real underlay address. wireguardif_update_endpoint() and wireguardif_set_endpoint() return ERR_ARG for every IPv6 address, because the underlay is IPv4 only for now, and for an IPv4 address in 0.0.0.0/8, 127.0.0.0/8, 100.64.0.0/10 (the tailnet range), 169.254.0.0/16 or 224.0.0.0/3 (multicast, reserved and broadcast). The unspecified address (0.0.0.0, or :: for IPv6) is still accepted and means no endpoint (for wireguardif_set_endpoint(), send through DERP). When an authenticated packet arrives from one of these addresses, the peer's endpoint is not moved to it. An endpoint inside the tunnel would make every encrypted packet loop back into the WireGuard netif until the stack overflows, and any tailnet peer could cause that by sending a WireGuard packet to this device's tunnel address. The endpoint_ip given to wireguardif_add_peer() is not checked.

# IPv6 Support
Peer endpoints (the outer UDP) are IPv4 only. Inside the tunnel, with a dual-stack lwIP (`LWIP_IPV6=1`, the ESP-IDF default), IPv6 is carried like IPv4: an outgoing packet goes to the peer whose allowed IPs match its destination (add a peer's IPv6 prefix with `wireguardif_add_allowed_ip()`), and a decrypted IPv6 packet is accepted only if its source routes back to the peer that sent it.

# Handshake retries stop after about 90 seconds
wireguardif_connect() and wireguardif_connect_derp() make a peer active. While an active peer has no session, a handshake initiation goes out every 5 seconds (`REKEY_TIMEOUT`). As in wireguard-go, this stops after `MAX_TIMER_HANDSHAKES` (17) initiations, about 90 seconds (`REKEY_ATTEMPT_TIME`): the peer is made inactive and no more initiations are sent to it. This also happens when an active peer loses its session. Outgoing traffic does not restart the retries (packets for a peer without a session are dropped), but a handshake started by the peer still completes. To try again, call wireguardif_connect() or wireguardif_connect_derp() again, for example periodically while the tunnel is down. The count restarts on that call and when a handshake this device initiated completes. Rekeying a session that is up is not capped.

# Peer reset after 9 minutes without a session
All session keys and handshake state are wiped as per the WireGuard whitepaper (§6.3). For a peer with a configured endpoint, the endpoint also goes back to the configured address. A peer without a configured endpoint keeps the address it last learned. Note that this differs from several other implementations which keeps the last learned address regardless of configured address.

# Compile-time Log Level (ESP-IDF)
The component logs through esp_log with the tag "wg". In menuconfig, WireGuard (wireguard_lwip) → Compile-time log level (`CONFIG_WIREGUARD_LOG_LEVEL_*`) sets the highest level compiled in; messages above it are removed together with their strings. Default adds nothing, so the project's level (`CONFIG_LOG_MAXIMUM_LEVEL`) applies. The tag's run-time level still filters what is printed: `esp_log_level_set("wg", ESP_LOG_VERBOSE)` for the per-packet trace.

A component that uses this one can drive the level from its own option instead, without either component's Kconfig referring to the other. In the consumer's CMakeLists.txt, after `idf_component_register()` with wireguard_lwip in its `REQUIRES` or `PRIV_REQUIRES` (so this component's target already exists), set it only while this component's option is at Default:

```cmake
if(CONFIG_WIREGUARD_LOG_LEVEL_DEFAULT)
    idf_build_get_property(build_components BUILD_COMPONENTS)
    foreach(c ${build_components})
        if(c STREQUAL "wireguard_lwip" OR c MATCHES "__wireguard_lwip$")
            idf_component_get_property(wg_lib ${c} COMPONENT_LIB)
            target_compile_definitions(${wg_lib} PRIVATE LOG_LOCAL_LEVEL=${CONFIG_MY_LOG_LEVEL})
            break()
        endif()
    endforeach()
endif()
```

The loop looks the component name up on purpose. Installed from the component registry, this component is named `fugo101__wireguard_lwip`, not `wireguard_lwip`. The component manager rewrites the short name in `REQUIRES` and `PRIV_REQUIRES`, but not in `idf_component_get_property()`, which would stop CMake with "Failed to resolve component 'wireguard_lwip'". The loop also works when the component sits in a directory named `wireguard_lwip` (git submodule, `override_path`).

When this component's own option is set to anything but Default, it wins: the guard skips the consumer's definition, which would otherwise define `LOG_LOCAL_LEVEL` a second time on the same sources (a "LOG_LOCAL_LEVEL redefined" warning, an error with `-Werror`).

# More Information

WireGuard&reg; was created and developed by Jason A. Donenfeld. "WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld. See https://www.wireguard.com/ for more information

This project is not approved, sponsored or affiliated with WireGuard or with the community.

- The whitepaper https://www.wireguard.com/papers/wireguard.pdf
- The Wikipedia page https://en.wikipedia.org/wiki/WireGuard 

# License

The code is copyrighted under BSD 3 clause Copyright (c) 2021 Daniel Hope (www.floorsense.nz)

See LICENSE for details

# Contact

Daniel Hope at Smartalock
