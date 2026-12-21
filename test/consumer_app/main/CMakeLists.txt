idf_component_register(
    SRCS "main.c"
    REQUIRES fugo101__wireguard_lwip
)

# The snippet from README.md, verbatim except LOG_LOCAL_LEVEL=2 (the README
# uses ${CONFIG_MY_LOG_LEVEL}).
if(CONFIG_WIREGUARD_LOG_LEVEL_DEFAULT)
    idf_build_get_property(build_components BUILD_COMPONENTS)
    foreach(c ${build_components})
        if(c STREQUAL "wireguard_lwip" OR c MATCHES "__wireguard_lwip$")
            idf_component_get_property(wg_lib ${c} COMPONENT_LIB)
            target_compile_definitions(${wg_lib} PRIVATE LOG_LOCAL_LEVEL=2)
            break()
        endif()
    endforeach()
endif()
