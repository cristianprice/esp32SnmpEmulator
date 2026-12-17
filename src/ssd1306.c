/* SSD1306 I2C panel backend: the w x h framebuffer is shown at (xoff, yoff) of the controller's 128x64 RAM. */
#include "board.h"
#if BOARD_DISPLAY == DISPLAY_SSD1306
#include <string.h>
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "display.h"

static const char *TAG = "ui";

#define ADDR      0x3C
#define RAM_COLS  128
#define RAM_ROWS  64
#define MAX_W     128

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static int s_w, s_h, s_xoff, s_yoff;

static esp_err_t cmds(const uint8_t *c, size_t n)
{
    uint8_t buf[32] = {0x00};
    memcpy(buf + 1, c, n);
    return i2c_master_transmit(s_dev, buf, n + 1, 100);
}

static esp_err_t clear_ram(void)
{
    static uint8_t buf[1 + RAM_COLS];
    memset(buf, 0, sizeof(buf));
    buf[0] = 0x40;
    for (int p = 0; p < RAM_ROWS / 8; p++) {
        const uint8_t pos[] = { (uint8_t)(0xB0 | p), 0x00, 0x10 };
        esp_err_t err = cmds(pos, sizeof(pos));
        if (err == ESP_OK) err = i2c_master_transmit(s_dev, buf, sizeof(buf), 100);
        if (err != ESP_OK) return err;
    }
    return ESP_OK;
}

esp_err_t disp_panel_init(const disp_cfg_t *c)
{
    int sda = c->sda, scl = c->scl, width = c->w, height = c->h, x_off = c->xoff, y_off = c->yoff;
    if (width < 1 || height < 1 || x_off < 0 || y_off < 0 || x_off + width > RAM_COLS || y_off + height > RAM_ROWS)
        return ESP_ERR_INVALID_ARG;
    s_w = width;
    s_h = height;
    s_xoff = x_off;
    s_yoff = y_off;
    i2c_master_bus_config_t bc = {
        .i2c_port = -1, .sda_io_num = sda, .scl_io_num = scl, .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7, .flags.enable_internal_pullup = true,
    };
    esp_err_t err = i2c_new_master_bus(&bc, &s_bus);
    if (err != ESP_OK) return err;
    err = i2c_master_probe(s_bus, ADDR, 100);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "no SSD1306 at 0x%02x (sda=%d scl=%d): %s", ADDR, sda, scl, esp_err_to_name(err));
        i2c_del_master_bus(s_bus);
        s_bus = NULL;
        return err;
    }
    i2c_device_config_t dc = { .dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = ADDR, .scl_speed_hz = 400000 };
    err = i2c_master_bus_add_device(s_bus, &dc, &s_dev);
    if (err != ESP_OK) return err;
    const uint8_t init[] = {
        /* full 64-row scan: small panels are wired to a window of the 128x64 RAM (x_off, y_off) */
        0xAE, 0xD5, 0x80, 0xA8, RAM_ROWS - 1, 0xD3, 0x00, 0x40, 0x8D, 0x14, 0x20, 0x02,
        0xA1, 0xC8, 0xDA, 0x12, 0x81, 0xCF, 0xD9, 0xF1, 0xDB, 0x40,
        0xAD, 0x30,   /* internal IREF (needed by the 72x40 SSD1306 variants, ignored elsewhere) */
        0x2E, 0xA4, 0xA6,
    };
    err = cmds(init, sizeof(init));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "init cmds failed: %s", esp_err_to_name(err));
        return err;
    }
    err = clear_ram();
    if (err == ESP_OK) err = disp_panel_flush();
    if (err != ESP_OK) ESP_LOGE(TAG, "first flush failed: %s", esp_err_to_name(err));
    if (err == ESP_OK) err = disp_panel_power(true);
    ESP_LOGI(TAG, "SSD1306 %dx%d at RAM offset %d,%d ready", width, height, x_off, y_off);
    return err;
}

/* Page addressing (one write per 8-row RAM page) works on SSD1306 clones and SH1106-style controllers;
 * the framebuffer is shifted by y_off rows, which need not be page aligned. */
esp_err_t disp_panel_flush(void)
{
    if (!s_dev) return ESP_ERR_INVALID_STATE;
    static uint8_t buf[1 + MAX_W];
    for (int p = s_yoff / 8; p <= (s_yoff + s_h - 1) / 8; p++) {
        const uint8_t pos[] = { (uint8_t)(0xB0 | p), (uint8_t)(0x00 | (s_xoff & 0x0F)), (uint8_t)(0x10 | (s_xoff >> 4)) };
        esp_err_t err = cmds(pos, sizeof(pos));
        if (err != ESP_OK) return err;
        buf[0] = 0x40;
        for (int x = 0; x < s_w; x++) {
            uint8_t v = 0;
            for (int b = 0; b < 8; b++) {
                int y = p * 8 + b - s_yoff;
                if (y >= 0 && y < s_h && disp_get(x, y)) v |= 1 << b;
            }
            buf[1 + x] = v;
        }
        err = i2c_master_transmit(s_dev, buf, s_w + 1, 100);
        if (err != ESP_OK) return err;
    }
    return ESP_OK;
}

esp_err_t disp_panel_power(bool on)
{
    if (!s_dev) return ESP_ERR_INVALID_STATE;
    uint8_t c = on ? 0xAF : 0xAE;
    return cmds(&c, 1);
}
#endif
