# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

An ESP-IDF component (`fugo101/wireguard_lwip`) — a fork of `smartalock/wireguard-lwip`
(BSD-3-Clause, Daniel Hope). It is a malloc-free C implementation of WireGuard that
registers as an lwIP `netif`. The fork adds DERP relay + magicsock integration,
a configurable peer count (`CONFIG_WIREGUARD_MAX_PEERS`, 1-64), ESP-IDF 5.3 to 6.x
support (GCC 15 compatible), and lwIP thread-safety fixes. It is consumed by `fugo101/microlink`.

There is no standalone firmware build here — the component is compiled by the ESP-IDF
build of a consuming project. `test/host/` holds host tests that compile the real
`wireguardif.c` against small lwIP/platform doubles.

## Commands

```bash
pip install idf-component-manager          # 3.x; the 2.5.0 bundled with IDF 6.0.1 lacks `manifest lint`
compote manifest lint idf_component.yml    # validate the component manifest
compote -W component pack --project-dir . --name wireguard_lwip   # same validation the registry runs on upload
OUT=<scratch dir> sh test/host/build.sh   # host tests, IPv4-only and dual-stack; needs $IDF_PATH (lwIP headers); ends "result: pass"
git archive --prefix=wireguard_lwip/ HEAD | tar -x -C <scratch dir>   # the directory must be named wireguard_lwip (see below)
cd <scratch dir>/wireguard_lwip/test/idf_app && idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ci.verbose" build   # compile check (esp32s3)
```

CI (`.github/workflows/ci.yml`) runs the two `compote` commands and builds `test/idf_app` with
ESP-IDF 5.3, 5.4 and 6.1, each with `CONFIG_WIREGUARD_LOG_LEVEL` at Default and at Verbose
(`sdkconfig.ci.default` / `sdkconfig.ci.verbose`). `test/idf_app` pulls this component in through
`override_path` and builds it with `-Werror`; `override_path` names the component after its
directory, so the checkout must be in a directory named `wireguard_lwip` (CI checks out into one).
`test/consumer_app` consumes this component under its registry name `fugo101__wireguard_lwip`
(so the checkout directory must be named like it): CI configures it twice (job `consumer`) to
prove the README log-level snippet resolves the component and that the component's own level wins
over it. The supported range is `>=5.3,<7.0`
(`idf_component.yml`); keep the CI matrix at its oldest and newest ends. CI does not run the host
tests, so run them locally. To compile-check real changes in context, also build a consuming
ESP-IDF project against a local override of this component.

## Release / publish

- Conventional commits drive `release-please`; extra changelog types beyond the defaults:
  `compat` ("ESP-IDF compatibility"), plus `refactor`/`perf` are visible sections.
- `release-please` bumps `version:` in `idf_component.yml` via the
  `# x-release-please-version` marker — never hand-edit that version.
- On release, `publish-component` uploads to the ESP Component Registry under the
  `fugo101` namespace using GitHub OIDC (no stored registry token).
- `upstream-drift.yml` runs weekly, diffs against `smartalock/wireguard-lwip` by
  patch-id, and opens/updates a single `upstream-drift`-labelled issue. Keep changes
  rebase-friendly: upstream files are kept in git even when not compiled
  (`src/crypto/cortex/**` is excluded from the registry archive, not deleted).

## Architecture

Three layers, deliberately separated:

- **`src/wireguard.c` / `wireguard.h`** — protocol core (Noise_IK handshake, keypairs,
  replay window, cookies, base64 key parsing). It makes no lwIP calls, but `wireguard.h`
  uses lwIP types (`ip_addr_t`, `u16_t`, `struct netif`, `struct udp_pcb`) in the
  device/peer structs — an upstream design.
- **`src/wireguardif.c` / `wireguardif.h`** — lwIP glue: the `netif` driver, peer table,
  cryptokey routing, UDP rx/tx, and the periodic timer. Everything fork-specific lives here.
- **`src/crypto.h`** — the crypto swap point. It is *only* `#define`s mapping
  `wireguard_blake2s*` / `wireguard_x25519` / `wireguard_aead_*` onto an implementation.
  Swapping in hardware or vendor crypto means editing this header, not call sites.
  Default is `src/crypto/refc/` (portable C); `src/crypto/cortex/` is an unused
  Cortex-M0 asm X25519 kept for upstream parity.

Platform integration is four functions declared in `wireguard-platform.h`
(`wireguard_sys_now`, `wireguard_random_bytes`, `wireguard_tai64n_now`,
`wireguard_is_under_load`). `src/wireguard-platform-esp32.c` is the ESP32
implementation compiled into the component; `example/wireguard-platform.c` is the
upstream reference sample and is excluded from the package.

`WIREGUARD_MAX_PEERS` and `WIREGUARD_MAX_SRC_IPS` live in `wireguard-platform.h`; on
ESP-IDF the peer count comes from `CONFIG_WIREGUARD_MAX_PEERS` (`Kconfig`, 1-64, default 16).
All peers are statically allocated inside `struct wireguard_device` — raising the count
grows every device struct.

### Two operating modes

The interface runs in one of two modes, chosen at init:

1. **Standard lwIP mode** — `wireguardif_init` creates its own `udp_pcb`, binds
   `listen_port`, and arms a `sys_timeout(400ms, wireguardif_tmr)` that runs handshakes
   and keepalives on the lwIP tcpip thread.
2. **Magicsock mode** — the caller owns a single unified UDP socket. Call
   `wireguardif_disable_socket_bind()` *before* `wireguardif_init`, then
   `wireguardif_set_udp_output()` for tx and `wireguardif_inject_packet()` for rx
   (use `wireguardif_is_wireguard_packet()` to demux). In this mode the internal timer
   is **not** armed — the caller must call `wireguardif_periodic()` every ~400ms from its
   own task, so X25519/ChaCha20 never run on the tcpip thread.

`wireguardif_tmr` and `wireguardif_periodic` do the same work; changes to peer
expiry/keepalive/rekey logic must be made in **both**.

### DERP relay

Peers with no direct endpoint (`ip == 0.0.0.0` or `port == 0`) are sent via the
`wireguardif_set_derp_output()` callback, keyed by peer public key.
`wireguardif_force_derp_output(true)` routes everything through DERP (cellular mode).
`wireguardif_connect_derp()` starts a handshake for a DERP-only peer, where the normal
`wireguardif_connect()` would fail on the missing endpoint.

Invariant: `update_peer_addr()` must never overwrite a valid endpoint with `0.0.0.0` —
DERP-injected packets carry no real source address, and doing so breaks DERP routing
after the first packet.

### Thread safety

Only the tcpip thread may enter lwIP core functions. On the rx path, decrypted packets
are handed to `netif->input` (set to `tcpip_input` by the consumer) rather than
`ip_input()` directly — calling `ip_input()` from the caller's task races the tcpip
thread. Preserve this when touching `wireguardif_process_data_message`.

`wireguardif_shutdown()` cancels the timer and **must** be called before
`netif_remove`/`mem_free`, or `wireguardif_tmr` fires on freed memory.

### IPv4-only vs dual-stack lwIP

The `ip_addr_t` layout depends on the lwIP build, not its version: IPv4-only it is
`ip4_addr_t` itself (`->addr`); dual-stack (IPv4+IPv6, as ESP-IDF builds it) it is a
`u_addr` union plus a `type`. Go through lwIP's own `ip_2_ip4()` (e.g. pass
`ip_2_ip4(&mask)` to `ip_addr_netcmp`) rather than touching `ipaddr->addr` directly.

## Conventions

- Debug output is gated behind `WG_DEBUG_LOGGING` (default 0) in `wireguardif.c`;
  use `WG_DEBUG(...)`, not bare `printf`, on hot paths — verbose logging costs CPU and
  thermal headroom on ESP32.
- Upstream files use tabs and the original BSD-3-Clause header; keep both when editing
  them so the upstream diff stays readable.
- Two GCC 15 warning suppressions are pinned per-file in `CMakeLists.txt`
  (`-Wno-unterminated-string-initialization` on `wireguard.c`, `-Wno-stringop-overread`
  on `x25519.c`). Both are deliberate — do not "fix" the underlying code.

## Agent skills

### Issue tracker

GitHub Issues on `fugo101/wireguard-lwip` via `gh` (always `-R fugo101/wireguard-lwip`, never the `ghsa` fork). See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: root `GLOSSARY.md` + `docs/adr/`. See `docs/agents/domain.md`.
