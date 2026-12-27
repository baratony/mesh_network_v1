#include "ethernet_setup.h"
#include "wizchip_conf.h"
#include "socket.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "pico/stdlib.h"
#include "hardware/spi.h"
#include "hardware/gpio.h"
#include "pico/unique_id.h"

static ethernet_w5500_config_t w5500_config;

/* The HTTP server and its socket live in Website/site_server.c; this file is
 * only about the W5500 hardware and the SPI callbacks that drive it. */

static void ftp_data_cb(uint8_t *data, uint16_t len)
{
    for (uint16_t i = 0; i < len; ++i) {
        putchar(data[i]);
    }
}

static void wizchip_select(void)
{
    gpio_put(w5500_config.cs_pin, 0);
}

static void wizchip_deselect(void)
{
    gpio_put(w5500_config.cs_pin, 1);
}

static uint8_t wizchip_read_byte(void)
{
    uint8_t value = 0;
    spi_read_blocking(w5500_config.spi, 0x00, &value, 1);
    return value;
}

static void wizchip_write_byte(uint8_t value)
{
    spi_write_blocking(w5500_config.spi, &value, 1);
}

static void wizchip_read_burst(uint8_t *buf, uint16_t len)
{
    spi_read_blocking(w5500_config.spi, 0x00, buf, len);
}

static void wizchip_write_burst(uint8_t *buf, uint16_t len)
{
    spi_write_blocking(w5500_config.spi, buf, len);
}

bool init_w5500(const ethernet_w5500_config_t *config)
{
    if (config == NULL || config->spi == NULL) {
        printf("Invalid W5500 configuration\n");
        return false;
    }

    w5500_config = *config;

    stdio_init_all();
    sleep_ms(1000);

    spi_init(config->spi, 20 * 1000 * 1000);
    gpio_set_function(config->miso_pin, GPIO_FUNC_SPI);
    gpio_set_function(config->sck_pin, GPIO_FUNC_SPI);
    gpio_set_function(config->mosi_pin, GPIO_FUNC_SPI);

    gpio_init(config->cs_pin);
    gpio_set_dir(config->cs_pin, GPIO_OUT);
    gpio_put(config->cs_pin, 1);

    gpio_init(config->reset_pin);
    gpio_set_dir(config->reset_pin, GPIO_OUT);
    gpio_put(config->reset_pin, 0);
    sleep_ms(100);
    gpio_put(config->reset_pin, 1);
    sleep_ms(100);

    reg_wizchip_cs_cbfunc(wizchip_select, wizchip_deselect);
    reg_wizchip_spi_cbfunc(wizchip_read_byte, wizchip_write_byte);
    reg_wizchip_spiburst_cbfunc(wizchip_read_burst, wizchip_write_burst);

    uint8_t txsize[8] = {2, 2, 2, 2, 2, 2, 2, 2};
    uint8_t rxsize[8] = {2, 2, 2, 2, 2, 2, 2, 2};

    if (wizchip_init(txsize, rxsize) != 0) {
        printf("W5500 init failed\n");
        while (1) tight_loop_contents();
    }

    /* SECURITY (Security_Audit finding 17): every node used to ship the
     * SAME hard-coded MAC, which made device impersonation on the LAN
     * trivial (anyone could answer ARP for a node's IP) and made two nodes
     * on one network fight over the address. The MAC is now locally
     * administered (02:x...) and derived from this chip's unique ID, so
     * every node has a distinct, stable hardware identity. The IP stays
     * static because the pages and tools address the nodes by it - see the
     * audit for the recommended network-side follow-ups. */
    pico_unique_board_id_t board_id;
    pico_get_unique_board_id(&board_id);

    uint8_t derived_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < PICO_UNIQUE_BOARD_ID_SIZE_BYTES; ++i)
    {
        hash = (hash ^ board_id.id[i]) * 16777619u;
    }
    /* Spread the hash over the five variable MAC bytes. */
    for (size_t i = 0; i < 5; ++i)
    {
        hash = hash * 16777619u ^ (hash >> 13);
        derived_mac[i + 1] = (uint8_t)hash;
    }

    wiz_NetInfo netinfo = {
        .mac = {derived_mac[0], derived_mac[1], derived_mac[2],
                derived_mac[3], derived_mac[4], derived_mac[5]},
        .ip = {192, 168, 12, 200},
        .sn = {255, 255, 255, 0},
        .gw = {192, 168, 12, 1},
        .dns = {8, 8, 8, 8},
        .dhcp = NETINFO_STATIC
    };

    ctlnetwork(CN_SET_NETINFO, &netinfo);
    printf("W5500 ready\n");

    /* http_server_init() is not called here: it belongs to the site server and
     * main() opens it explicitly, after the network configuration is done. */
    return true;
}

/* --------------------------------------------------------------------------
 * The HTTP server used to be here: a hardcoded "Hello World" page sent back
 * for every request, with no routing. It has moved to Website/site_server.c,
 * which serves the real pages and dispatches the buttons. Only the W5500
 * plumbing above remains in this file.
 * -------------------------------------------------------------------------- */
