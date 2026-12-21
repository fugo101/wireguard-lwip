# Changelog

## [2.0.1](https://github.com/fugo101/wireguard-lwip/compare/v2.0.0...v2.0.1) (2026-12-21)


### Bug Fixes

* **docs:** resolve the registry component name in the log-level snippet ([#35](https://github.com/fugo101/wireguard-lwip/issues/35)) ([6db1c98](https://github.com/fugo101/wireguard-lwip/commit/6db1c98d715da5622e5eeec8bfd9cfa6f7ebe745))

## [2.0.0](https://github.com/fugo101/wireguard-lwip/compare/v1.0.5...v2.0.0) (2026-12-20)

### Upstream sync

This release brings the fork level with both upstreams:

* **[smartalock/wireguard-lwip](https://github.com/smartalock/wireguard-lwip)** — the fork is now rebased on upstream `main` (`cfba916`, 0 commits behind), so Daniel Hope's October 2026 security series is part of the history. Its fixes were already shipped in 1.0.4 (#29); the rebase only changes history. Clones of the old `main` need `git fetch && git reset --hard origin/main`; tags `v1.0.0`–`v1.0.5` still point at the old commits.
* **[CamM2325/microlink](https://github.com/CamM2325/microlink)'s vendored copy** — 27 of its wireguard_lwip commits (CamM2325, Anton, kedimuzafer) were replayed with their authors kept and an `Upstream-Commit:` trailer; the rest were skipped because this fork already had an equivalent. Highlights:
  * **Thread safety:** a state lock and a handshake lock serialise keypair selection, nonce reservation and every keypair change, which closes a nonce-reuse race between concurrent senders (see "Locking and Threads" in the README).
  * **Endpoint hardening:** tunnel-internal, loopback, link-local, multicast and IPv6 endpoints are refused (an endpoint inside the tunnel made packets loop until the stack overflowed).
  * **Handshake timestamps** stay monotonic across reboots without a clock (an NVS floor in namespace `ml_wg`, key `ts_floor`).
  * **New:** IPv6 inside the tunnel, an IP packet filter hook for tailnet ACLs, a zero-copy pbuf output path, `wireguardif_set_endpoint()`, `wireguardif_add_allowed_ip()`, `wireguardif_free()`, `wireguardif_detach_outputs()`, configurable `WIREGUARD_MAX_PEERS` (up to 64).

Kept or added by this fork on top of upstream:

* All fork APIs stay: DERP relay and magicsock output, `wireguardif_inject_packet()`, `wireguardif_disconnect()`, `wireguardif_is_wireguard_packet()` and the remote greatest-timestamp callback (`remote_initiation_accepted`, `wireguardif_peer_greatest_timestamp()`), plus the fork's earlier fixes (one handshake retry per tick, reply via DERP when the last packet came via DERP, longest-prefix allowed-IP routing).
* `netif->state` is hidden while the link flag changes, because ESP-IDF 6's global netif callback reads it as an `esp_netif_t *` when PPP and bridge support are off. Code on other tasks finds the device through a small registry (`WIREGUARDIF_MAX_DEVICES`, default 4) instead.
* `WIREGUARD_LOG_LEVEL` is this component's own Kconfig option rather than a MicroLink symbol.
* ESP-IDF `>=5.3,<7.0` (was `>=6.0`); CI builds 5.3, 5.4 and 6.1.

**Upgrading from 1.x:** read the breaking changes below. MicroLink 3.x builds against 2.0.0 unchanged, but it depends on `^1.0.4`, so it keeps getting 1.x until it raises that range. Hardware validation was not performed for this release: it was checked with ESP-IDF builds (5.3, 5.4, 6.1) and host tests only.


### ⚠ BREAKING CHANGES

* **wireguard:** wireguard_encrypt_packet() is removed. It sealed with the keypair's send counter without a lock, so concurrent senders could reuse a nonce. Send through the netif output path instead; there is no replacement.
* **wireguard:** wireguardif_update_endpoint() and wireguardif_set_endpoint() return ERR_ARG for every IPv6 endpoint except :: (which, like 0.0.0.0, means no endpoint) (the underlay is IPv4-only; IPv6 endpoints were documented as unsupported but were accepted and sent to a garbage IPv4 destination), and IPv6 source addresses are no longer learned when a peer roams.
* **wireguard:** wireguardif_update_endpoint() returns ERR_ARG for an endpoint that is not a usable underlay address: IPv4 0.0.0.0/8 (0.0.0.0 itself still clears the endpoint), 127.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16 or 224.0.0.0/3 (multicast, reserved, broadcast), and IPv6 fd7a:115c:a1e0::/48, ff00::/8 or ::1. A peer's endpoint is no longer moved to such a source address when an authenticated packet arrives from it.
* **wireguardif:** the tunnel MTU default (WIREGUARDIF_MTU) is 1280, was 1420. For plain WireGuard peers that expect 1420, set netif->mtu = 1420 after netif_add() returns (wireguardif_init() runs inside it and nothing later resets the MTU). With LWIP_IPV6 and lwIP's default LWIP_ND6_ALLOW_RA_UPDATES, set netif->mtu6 = 1420 too: lwIP copies it from netif->mtu only in netif_add() and on link down.
* **wireguard:** an active peer without a session now stops retrying after MAX_TIMER_HANDSHAKES initiations (~90 s, as wireguard-go does) and peer->active is cleared; outgoing traffic does not restart it. Call wireguardif_connect() or wireguardif_connect_derp() again to retry (e.g. periodically while the tunnel is down).

### Features

* **build:** add a WIREGUARD_LOG_LEVEL compile-time log level ([9e71c50](https://github.com/fugo101/wireguard-lwip/commit/9e71c501d93db3946fb18905e44f44f569c772ad))
* **build:** support ESP-IDF 5.3 and later ([e5a6218](https://github.com/fugo101/wireguard-lwip/commit/e5a62185213ab2bd0c20ec712998144b4efd5725))
* **platform:** make WIREGUARD_MAX_PEERS configurable through Kconfig ([11a0a13](https://github.com/fugo101/wireguard-lwip/commit/11a0a133e08794ead0fa245c3d1417e1db8cbe9a))
* **wireguardif:** add an IP packet filter hook for tailnet ACLs ([6ea7e18](https://github.com/fugo101/wireguard-lwip/commit/6ea7e18b6ee0aa33d0b91ace1dc1f2c0ad46ffdb))
* **wireguardif:** add wireguardif_detach_outputs() for a netif that must be leaked ([f77bbd3](https://github.com/fugo101/wireguard-lwip/commit/f77bbd3ed2503b46d5edd518f8ce9739d56fbc35))
* **wireguardif:** add wireguardif_free() to release the device behind a netif ([2a66ec5](https://github.com/fugo101/wireguard-lwip/commit/2a66ec57db1f684cec3abea5988cd0e3460ccb72))
* **wireguardif:** add wireguardif_set_endpoint() to roam an established session ([73e36f5](https://github.com/fugo101/wireguard-lwip/commit/73e36f5dfe291cc682a5e4c5af1931e7e1badcf3))
* **wireguardif:** route IPv6 through the tunnel and add wireguardif_add_allowed_ip() ([5156a49](https://github.com/fugo101/wireguard-lwip/commit/5156a4912dc5d29f2daf19347a5bfc1f2b90ec65))


### Bug Fixes

* **platform:** advance the timestamp floor only after it is committed to NVS ([1f16c87](https://github.com/fugo101/wireguard-lwip/commit/1f16c8753a73d48eb063b1b92d00e4d47e53c5e0))
* **platform:** keep handshake timestamps monotonic across reboots ([c1dd278](https://github.com/fugo101/wireguard-lwip/commit/c1dd278db028144c239f433a11dea7a9250612e1))
* **wireguard:** cap handshake-initiation retries at wireguard-go's give-up limit ([181c148](https://github.com/fugo101/wireguard-lwip/commit/181c148a0f39f6c5a3b288d252e8a8a62d80c6fd))
* **wireguard:** count only a sendable session in the route tie-break and peer_is_up ([93bb78b](https://github.com/fugo101/wireguard-lwip/commit/93bb78b88d62226532bde2fa6d743b4ebdbe9dc0))
* **wireguard:** fix endpoint hijack, cryptokey-routing and nonce-reuse bugs ([f1a9bab](https://github.com/fugo101/wireguard-lwip/commit/f1a9bab5ee530c5da5967978311d09cf4c15dff8))
* **wireguardif:** avoid 64-bit printf conversions so newlib-nano works ([50e56ae](https://github.com/fugo101/wireguard-lwip/commit/50e56ae3650e2f0a005c1f59cbf91ff8ad5136c5))
* **wireguardif:** check a received packet's inner source under the state lock ([f53f4ab](https://github.com/fugo101/wireguard-lwip/commit/f53f4ab16b0d4880d619cd86b12da242260696b4))
* **wireguardif:** never block on the tcpip mailbox when setting the link flag ([3759d2f](https://github.com/fugo101/wireguard-lwip/commit/3759d2f677aabf579f5d6fa4e9daed43b91d84b2))
* **wireguardif:** serialise keypair use and mutation across tasks ([97ade70](https://github.com/fugo101/wireguard-lwip/commit/97ade705975199fee7753cd28a2dc5c56c4e59eb))
* **wireguardif:** set the netif link flag on tcpip_thread ([d6772bf](https://github.com/fugo101/wireguard-lwip/commit/d6772bf20ee47c4d93e6cc4803de30b960652e15))
* **wireguardif:** use Tailscale's 1280-byte tunnel MTU ([5e7896d](https://github.com/fugo101/wireguard-lwip/commit/5e7896d0d2cc9e6137cbeab99fcb88466eb1026a))
* **wireguardif:** write the handshake-control fields under the state lock everywhere ([bf3d763](https://github.com/fugo101/wireguard-lwip/commit/bf3d76314ac810015fa210b9232eee45261e0de7))
* **wireguard:** mark the protocol constants nonstring for GCC 15 ([59ea7c7](https://github.com/fugo101/wireguard-lwip/commit/59ea7c7cf4214421d1b4f577da14b8e430aeddfc))
* **wireguard:** never use a tunnel-internal address as a peer endpoint ([3af0f4f](https://github.com/fugo101/wireguard-lwip/commit/3af0f4f987f20e86ff2da58403c95e1068e6e557))
* **wireguard:** reject IPv6 link-local and IPv4-mapped endpoints, IPv4-only output ([267077d](https://github.com/fugo101/wireguard-lwip/commit/267077d53144cdcfc3a36f3c4d75e6fcc767a804))
* **wireguard:** remove the unlocked wireguard_encrypt_packet() ([033b84b](https://github.com/fugo101/wireguard-lwip/commit/033b84bde3e883e81dbfce2e37176e11fb43a589))


### Performance Improvements

* **build:** build the crypto sources with -O2 ([d07563e](https://github.com/fugo101/wireguard-lwip/commit/d07563ed124c32b9546e25b0488679b6936c0087))
* **wireguardif:** add a zero-copy pbuf output path ([f7b5af3](https://github.com/fugo101/wireguard-lwip/commit/f7b5af36c5798d0245bb97b70fa53487b367a4b2))

## [1.0.5](https://github.com/fugo101/wireguard-lwip/compare/v1.0.4...v1.0.5) (2026-11-10)


### Bug Fixes

* small fixes from the architecture review ([#22](https://github.com/fugo101/wireguard-lwip/issues/22)) ([#30](https://github.com/fugo101/wireguard-lwip/issues/30)) ([5a5575e](https://github.com/fugo101/wireguard-lwip/commit/5a5575e23346855c7f09aaded7b32420d2d48576))

## [1.0.4](https://github.com/fugo101/wireguard-lwip/compare/v1.0.3...v1.0.4) (2026-11-10)


### Bug Fixes

* accept an inner packet only if its source routes back to the sender (GHSA-335q-jvfv-r737) ([b00499a](https://github.com/fugo101/wireguard-lwip/commit/b00499aff0b6b4f6ac7ad9bbc6ddb8e6fcebeddf))
* check replay before endpoint roaming and guard short inner packets (GHSA-mqvf-8p8p-wjqg) ([b00499a](https://github.com/fugo101/wireguard-lwip/commit/b00499aff0b6b4f6ac7ad9bbc6ddb8e6fcebeddf))
* keep a DERP peer on DERP when its session state is reset ([b00499a](https://github.com/fugo101/wireguard-lwip/commit/b00499aff0b6b4f6ac7ad9bbc6ddb8e6fcebeddf))
* merge upstream security fixes (GHSA-7grw-r329-8g8c) ([b00499a](https://github.com/fugo101/wireguard-lwip/commit/b00499aff0b6b4f6ac7ad9bbc6ddb8e6fcebeddf))
* route each packet to its longest-prefix peer (GHSA-xr9h-pc9x-m684) ([b00499a](https://github.com/fugo101/wireguard-lwip/commit/b00499aff0b6b4f6ac7ad9bbc6ddb8e6fcebeddf))


### Documentation

* add CLAUDE.md and agent skills config ([#20](https://github.com/fugo101/wireguard-lwip/issues/20)) ([36e07dc](https://github.com/fugo101/wireguard-lwip/commit/36e07dc4cb5fbd07e3231e4ba364289f652d71d9))

## [1.0.3](https://github.com/fugo101/wireguard-lwip/compare/v1.0.2...v1.0.3) (2026-08-19)


### Bug Fixes

* longest-prefix-match in peer_lookup_by_allowed_ip ([#17](https://github.com/fugo101/wireguard-lwip/issues/17)) ([c0d20de](https://github.com/fugo101/wireguard-lwip/commit/c0d20dea0101660dfd31e9117cce66875c952d47))

## [1.0.2](https://github.com/fugo101/wireguard-lwip/compare/v1.0.1...v1.0.2) (2026-08-19)


### Bug Fixes

* throttle handshake retries + preserve DERP routing for stale endpoints ([#15](https://github.com/fugo101/wireguard-lwip/issues/15)) ([e13cae5](https://github.com/fugo101/wireguard-lwip/commit/e13cae50e246d9642f2a011e4f0641885cd29486))

## [1.0.1](https://github.com/fugo101/wireguard-lwip/compare/v1.0.0...v1.0.1) (2026-08-18)


### Bug Fixes

* use wall-clock time for the WireGuard handshake timestamp ([#13](https://github.com/fugo101/wireguard-lwip/issues/13)) ([dd5e921](https://github.com/fugo101/wireguard-lwip/commit/dd5e921cd57253d8b428c949fe06034f522059bc))

## 1.0.0 (2026-08-14)


### Features

* **esp32:** add ESP-IDF platform port ([#4](https://github.com/fugo101/wireguard-lwip/issues/4)) ([2933dd4](https://github.com/fugo101/wireguard-lwip/commit/2933dd44e9c7429ecff8f328210efee787981d50))
* **platform:** raise WIREGUARD_MAX_PEERS from 1 to 16 ([#1](https://github.com/fugo101/wireguard-lwip/issues/1)) ([b107f9f](https://github.com/fugo101/wireguard-lwip/commit/b107f9f783e9f02bd97b74ec05601ac6d7d4a1a5))
* **wireguard:** add DERP relay and magicsock UDP output API surface ([#2](https://github.com/fugo101/wireguard-lwip/issues/2)) ([3b85a12](https://github.com/fugo101/wireguard-lwip/commit/3b85a1235a8c4c52350d00a5e8a9c9ec7bb31f11))
* **wireguard:** implement DERP relay, magicsock output, dual-stack IP compat, and lwIP thread-safety fixes ([#3](https://github.com/fugo101/wireguard-lwip/issues/3)) ([193aac6](https://github.com/fugo101/wireguard-lwip/commit/193aac6483e08b97493bc2d6e3d368bfb6d719ad))


### Bug Fixes

* check source IP in cryptokey routing, not destination ([ac84f4c](https://github.com/fugo101/wireguard-lwip/commit/ac84f4cb2aa4c2e53682aa8914d7e93d88e25c84))


### Build

* add ESP-IDF component packaging ([88c4dcb](https://github.com/fugo101/wireguard-lwip/commit/88c4dcbb9e9b80ce8db9cf477fde8c569d68e9ef))
