idf_component_register(
    SRCS
        "src/wireguard.c"
        "src/wireguardif.c"
        "src/wireguard-filter.c"
        "src/crypto.c"
        "src/wireguard-platform-esp32.c"
        "src/crypto/refc/blake2s.c"
        "src/crypto/refc/chacha20.c"
        "src/crypto/refc/chacha20poly1305.c"
        "src/crypto/refc/poly1305-donna.c"
        "src/crypto/refc/x25519.c"
    INCLUDE_DIRS
        "src"
        "src/crypto/refc"
    REQUIRES
        lwip
        esp_timer
        nvs_flash
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    WIREGUARD_CRYPTO_REFC=1
)

# Compile-time log level (CONFIG_WIREGUARD_LOG_LEVEL_*, see Kconfig). A -D is
# seen before any esp_log.h include, unlike a #define in the sources. Default
# adds nothing: the project's level applies, or the LOG_LOCAL_LEVEL that a
# consumer component sets on this target from its own CMakeLists.txt.
if(NOT CONFIG_WIREGUARD_LOG_LEVEL_DEFAULT AND DEFINED CONFIG_WIREGUARD_LOG_LEVEL)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LOG_LOCAL_LEVEL=${CONFIG_WIREGUARD_LOG_LEVEL})
endif()

# GCC 15 errors on the sigma constant initialized as char[32] = "expand 32-byte k"
# (32 chars, no null terminator) — a deliberate, correct pattern for this crypto code.
set_source_files_properties(src/wireguard.c
    PROPERTIES COMPILE_FLAGS "-Wno-unterminated-string-initialization"
)

# False-positive GCC array-bounds check on this X25519 implementation.
set_source_files_properties(
    src/crypto/refc/x25519.c
    PROPERTIES COMPILE_FLAGS "-Wno-stringop-overread"
)

# The data path (ChaCha20-Poly1305, BLAKE2s) and the handshakes (X25519) are
# the hot code: build them with -O2 whatever the project-wide level is (-Os in
# the examples, -Og by default). Only a -O0 debugging build is left alone.
if(NOT CONFIG_COMPILER_OPTIMIZATION_NONE)
    set_source_files_properties(
        src/crypto/refc/blake2s.c
        src/crypto/refc/chacha20.c
        src/crypto/refc/chacha20poly1305.c
        src/crypto/refc/poly1305-donna.c
        src/crypto/refc/x25519.c
        PROPERTIES COMPILE_OPTIONS "-O2"
    )
endif()
