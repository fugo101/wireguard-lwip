idf_component_register(
    SRCS "main.c"
    PRIV_REQUIRES wireguard_lwip lwip esp_netif nvs_flash
)
