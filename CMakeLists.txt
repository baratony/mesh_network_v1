# Generated Cmake Pico project file

cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Initialise pico_sdk from installed location
# (note this can come from environment, CMake cache etc)

# == DO NOT EDIT THE FOLLOWING LINES for the Raspberry Pi Pico VS Code Extension to work ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.0)
set(toolchainVersion 15_2_Rel1)
set(picotoolVersion 2.3.0)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================================================================
set(PICO_BOARD pico CACHE STRING "Board type")

# Pull in Raspberry Pi Pico SDK (must be before project)
include(pico_sdk_import.cmake)

project(mesh_network_v1 C CXX ASM)

option(USING_FTP_SERVER "Use the FTP server instead of the onboard SD card" OFF)

if(USING_FTP_SERVER)
    message(STATUS "Storage backend: FTP server")
else()
    message(STATUS "Storage backend: microSD card")
endif()

set(MICROSD_SPI0_MISO_GPIO 16 CACHE STRING "microSD SPI0 MISO GPIO")
set(MICROSD_SPI0_MOSI_GPIO 19 CACHE STRING "microSD SPI0 MOSI GPIO")
set(MICROSD_SPI0_SCK_GPIO 18 CACHE STRING "microSD SPI0 SCK GPIO")
set(MICROSD_SPI0_CS_GPIO 17 CACHE STRING "microSD SPI0 chip-select GPIO")

set(PICO_MBEDTLS_CONFIG_FILE
    "${CMAKE_CURRENT_LIST_DIR}/mbedtls_config.h"
)

# Initialise the Raspberry Pi Pico SDK
pico_sdk_init()

if(NOT USING_FTP_SERVER)
    add_subdirectory(
        Ethernet_FTP/SD_Card/no-OS-FatFS-SD-SPI-RPi-Pico/FatFs_SPI
        "${CMAKE_CURRENT_BINARY_DIR}/FatFs_SPI"
    )
endif()

add_library(ethernet_setup STATIC
    Ethernet_FTP/ethernet_setup.c
    Ethernet_FTP/w5500.c
    Ethernet_FTP/wizchip_conf.c
    Ethernet_FTP/socket.c
)

target_include_directories(ethernet_setup PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/Ethernet_FTP
)

target_link_libraries(ethernet_setup
    PUBLIC
    pico_stdlib
    hardware_spi
    hardware_gpio
    pico_unique_id
)

# Add executable. Default name is the project name, version 0.1

add_executable(mesh_network_v1
    mesh_network_v1.c
    Test/test.c
    Website/site_server.c
    Website/site_assets.c
    Website/site_stats.c
    Website/vp_port_server.c
    Radio/ebyte_e32.c
    Radio/radio.c
    Radio/radio_packet_protocol.c
    Ethernet_FTP/ftp_client.c
    Cryptographic_Functions/Cryptographic_Functions.c
    Cryptographic_Functions/chacha20_drng.c
    Cryptographic_Functions/mini-gmp.c
)

if(NOT USING_FTP_SERVER)
    target_sources(mesh_network_v1 PRIVATE
        Ethernet_FTP/sd_card_hw_config.c
    )
    target_compile_definitions(mesh_network_v1 PRIVATE
        MICROSD_SPI0_MISO_GPIO=${MICROSD_SPI0_MISO_GPIO}
        MICROSD_SPI0_MOSI_GPIO=${MICROSD_SPI0_MOSI_GPIO}
        MICROSD_SPI0_SCK_GPIO=${MICROSD_SPI0_SCK_GPIO}
        MICROSD_SPI0_CS_GPIO=${MICROSD_SPI0_CS_GPIO}
    )
endif()

# Per-packet hex dumps of every received radio frame are a DoS amplifier
# (Security_Audit finding 15): the receive loop cannot keep up while it
# prints. Keep them OFF for production builds; turn them on with
# -DRADIO_DEBUG_RX_BYTES=TRUE when debugging the radio.
option(RADIO_DEBUG_RX_BYTES "Print received radio packet bytes" FALSE)
target_compile_definitions(mesh_network_v1 PRIVATE
    RADIO_DEBUG_RX_BYTES=$<BOOL:${RADIO_DEBUG_RX_BYTES}>
    USING_FTP_SERVER=$<BOOL:${USING_FTP_SERVER}>
)

pico_set_program_name(mesh_network_v1 "mesh_network_v1")
pico_set_program_version(mesh_network_v1 "0.1")

# Modify the below lines to enable/disable output over UART/USB
pico_enable_stdio_uart(mesh_network_v1 0)
pico_enable_stdio_usb(mesh_network_v1 1)

# Add the standard library to the build
target_link_libraries(mesh_network_v1
        pico_stdlib)

target_link_libraries(mesh_network_v1
    ethernet_setup
    hardware_flash
    hardware_gpio
    hardware_rtc
    hardware_uart
    hardware_regs
    pico_multicore
    pico_flash
    pico_mbedtls
    pico_rand
    pico_unique_id)

if(NOT USING_FTP_SERVER)
    target_link_libraries(mesh_network_v1 FatFs_SPI)
endif()

# Add the standard include files to the build
target_include_directories(mesh_network_v1 PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}
        ${CMAKE_CURRENT_LIST_DIR}/Radio
        ${CMAKE_CURRENT_LIST_DIR}/Cryptographic_Functions
        ${CMAKE_CURRENT_LIST_DIR}/Website
)

# Keep the final 8 KiB (two sectors) of the Pico's 2 MiB flash out of the
# firmware image:
#   - the LAST sector persists this node's identity record (radio.c);
#   - the sector below it persists this node's ENCRYPTED RSA key pair
#     (mesh_network_v1.c; Security_Audit finding 02 - the private exponent
#     must never live on the FTP server).
set(MESH_RESERVED_FLASH_SIZE 8192)
math(EXPR MESH_FIRMWARE_FLASH_SIZE "(2 * 1024 * 1024) - ${MESH_RESERVED_FLASH_SIZE}")
set(MESH_FLASH_REGION_DIR "${CMAKE_CURRENT_BINARY_DIR}/mesh_flash_region")
file(MAKE_DIRECTORY "${MESH_FLASH_REGION_DIR}")
set(PICO_FLASH_SIZE_BYTES_STRING "${MESH_FIRMWARE_FLASH_SIZE}")
configure_file(
    "${PICO_SDK_PATH}/src/rp2_common/pico_standard_link/pico_flash_region.template.ld"
    "${MESH_FLASH_REGION_DIR}/pico_flash_region.ld"
)
pico_add_linker_script_override_path(
    mesh_network_v1
    "${MESH_FLASH_REGION_DIR}"
    FILES pico_flash_region.ld
)

pico_add_extra_outputs(mesh_network_v1)
