#include "hardware/spi.h"
#include "hw_config.h"

#ifndef MICROSD_SPI0_MISO_GPIO
#define MICROSD_SPI0_MISO_GPIO 16
#endif
#ifndef MICROSD_SPI0_MOSI_GPIO
#define MICROSD_SPI0_MOSI_GPIO 19
#endif
#ifndef MICROSD_SPI0_SCK_GPIO
#define MICROSD_SPI0_SCK_GPIO 18
#endif
#ifndef MICROSD_SPI0_CS_GPIO
#define MICROSD_SPI0_CS_GPIO 17
#endif

static spi_t sd_spi = {
    .hw_inst = spi0,
    .miso_gpio = MICROSD_SPI0_MISO_GPIO,
    .mosi_gpio = MICROSD_SPI0_MOSI_GPIO,
    .sck_gpio = MICROSD_SPI0_SCK_GPIO,
    .baud_rate = 12 * 1000 * 1000,
};

static sd_card_t sd_card = {
    .pcName = "0:",
    .spi = &sd_spi,
    .ss_gpio = MICROSD_SPI0_CS_GPIO,
    .use_card_detect = false,
};

size_t sd_get_num(void)
{
    return 1;
}

sd_card_t *sd_get_by_num(size_t num)
{
    return num == 0 ? &sd_card : NULL;
}

size_t spi_get_num(void)
{
    return 1;
}

spi_t *spi_get_by_num(size_t num)
{
    return num == 0 ? &sd_spi : NULL;
}
