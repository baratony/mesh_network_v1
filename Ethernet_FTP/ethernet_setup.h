#ifndef ETHERNET_SETUP_H
#define ETHERNET_SETUP_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include "hardware/spi.h"

typedef struct {
	spi_inst_t *spi;
	uint miso_pin;
	uint cs_pin;
	uint sck_pin;
	uint mosi_pin;
	uint reset_pin;
} ethernet_w5500_config_t;

/**
 * Initialize the W5500 Ethernet controller and configure its network settings.
 *
 * This function initializes the configured Pico SPI peripheral, resets the
 * W5500, installs the WIZnet SPI callbacks, and applies the configured static
 * network settings.
 */
bool init_w5500(const ethernet_w5500_config_t *config);

/** Open the HTTP listener on port 80 using W5500 socket 2. */
void http_server_init(void);

/** Service one pending HTTP request; call regularly from the application loop. */
void http_server_poll(void);

/* NOTE: the two functions above are implemented in Website/site_server.c, not
 * here. ethernet_setup.c only owns the W5500 hardware; the site itself - its
 * pages, its routing, and the buttons - lives next to the Website folder. */

#ifdef __cplusplus
}
#endif

#endif
