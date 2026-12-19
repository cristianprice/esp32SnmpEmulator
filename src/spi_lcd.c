/* ST77xx SPI panel backend: each framebuffer pixel is drawn as a BOARD_LCD_SCALE square in two colours. */
#include "board.h"
#if BOARD_DISPLAY == DISPLAY_ST7789 || BOARD_DISPLAY == DISPLAY_ST7735
#include <string.h>
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_lcd_panel_commands.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_st7789.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "display.h"

static const char *TAG = "ui";

#define SPI_HOST_ID  SPI2_HOST
#define MAX_LW       (128 / 8)
#if BOARD_DISPLAY == DISPLAY_ST7735
#define PANEL_NAME "ST7735S"
#define PANEL_COLOR_ORDER LCD_RGB_ELEMENT_ORDER_BGR
#else
#define PANEL_NAME "ST7789"
#define PANEL_COLOR_ORDER LCD_RGB_ELEMENT_ORDER_RGB
#endif

static esp_lcd_panel_handle_t s_panel;
static SemaphoreHandle_t s_done;
static uint16_t *s_strip;                /* one scaled framebuffer row, DMA capable */
static uint8_t s_prev[64][MAX_LW];       /* last flushed rows, to skip unchanged ones */
static bool s_prev_valid;
static int s_w, s_h, s_x0, s_y0;

/* The panel expects RGB565 big-endian on the wire */
static inline uint16_t be16(uint16_t c) { return (uint16_t)((c >> 8) | (c << 8)); }

static bool IRAM_ATTR on_done(esp_lcd_panel_io_handle_t io, esp_lcd_panel_io_event_data_t *e, void *ctx)
{
    BaseType_t woken = pdFALSE;
    xSemaphoreGiveFromISR(s_done, &woken);
    return woken == pdTRUE;
}

static esp_err_t fill_screen(uint16_t colour)
{
    for (int x = 0; x < BOARD_LCD_W * BOARD_LCD_SCALE; x++) s_strip[x] = be16(colour);
    for (int y = 0; y < BOARD_LCD_H; y += BOARD_LCD_SCALE) {
        int y1 = y + BOARD_LCD_SCALE > BOARD_LCD_H ? BOARD_LCD_H : y + BOARD_LCD_SCALE;
        esp_err_t err = esp_lcd_panel_draw_bitmap(s_panel, 0, y, BOARD_LCD_W, y1, s_strip);
        if (err != ESP_OK) return err;
        xSemaphoreTake(s_done, portMAX_DELAY);
    }
    return ESP_OK;
}

static esp_err_t init_controller(esp_lcd_panel_io_handle_t io)
{
    esp_err_t err = esp_lcd_panel_reset(s_panel);
    if (err != ESP_OK) return err;
#if BOARD_DISPLAY == DISPLAY_ST7735
    /* The ST7789 draw/window operations are compatible, but its RAMCTRL and
     * COLMOD settings are not. Bring up the ST7735S in 16-bit normal mode. */
    vTaskDelay(pdMS_TO_TICKS(120));
    err = esp_lcd_panel_io_tx_param(io, LCD_CMD_SLPOUT, NULL, 0);
    if (err != ESP_OK) return err;
    vTaskDelay(pdMS_TO_TICKS(120));
    const uint8_t rgb565 = 0x05;
    err = esp_lcd_panel_io_tx_param(io, LCD_CMD_COLMOD, &rgb565, sizeof(rgb565));
    if (err != ESP_OK) return err;
    err = esp_lcd_panel_io_tx_param(io, LCD_CMD_NORON, NULL, 0);
    if (err != ESP_OK) return err;
    vTaskDelay(pdMS_TO_TICKS(10));
#else
    err = esp_lcd_panel_init(s_panel);
    if (err != ESP_OK) return err;
#endif

    /* Both landscape layouts use MADCTL MV|MX, with board-specific RAM offsets. */
    err = esp_lcd_panel_invert_color(s_panel, true);
    if (err == ESP_OK) err = esp_lcd_panel_swap_xy(s_panel, true);
    if (err == ESP_OK) err = esp_lcd_panel_mirror(s_panel, true, false);
    if (err == ESP_OK) err = esp_lcd_panel_set_gap(s_panel, BOARD_LCD_X_GAP, BOARD_LCD_Y_GAP);
    return err;
}

esp_err_t disp_panel_init(const disp_cfg_t *c)
{
    if (c->w * BOARD_LCD_SCALE > BOARD_LCD_W || c->h * BOARD_LCD_SCALE > BOARD_LCD_H || c->w > MAX_LW * 8 || c->h > 64)
        return ESP_ERR_INVALID_ARG;
    s_w = c->w;
    s_h = c->h;
    s_x0 = (BOARD_LCD_W - s_w * BOARD_LCD_SCALE) / 2;
    s_y0 = (BOARD_LCD_H - s_h * BOARD_LCD_SCALE) / 2;

#if BOARD_LCD_BL >= 0
    gpio_config_t bl = { .pin_bit_mask = 1ULL << BOARD_LCD_BL, .mode = GPIO_MODE_OUTPUT };
    gpio_config(&bl);
    gpio_set_level(BOARD_LCD_BL, 0);
#endif

    size_t strip_px = BOARD_LCD_W * BOARD_LCD_SCALE;
    spi_bus_config_t bus = {
        .mosi_io_num = BOARD_LCD_MOSI, .miso_io_num = -1, .sclk_io_num = BOARD_LCD_SCLK,
        .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = strip_px * sizeof(uint16_t),
    };
    esp_err_t err = spi_bus_initialize(SPI_HOST_ID, &bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK) return err;
    s_strip = heap_caps_malloc(strip_px * sizeof(uint16_t), MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    s_done = xSemaphoreCreateBinary();
    if (!s_strip || !s_done) return ESP_ERR_NO_MEM;

    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t ioc = {
        .dc_gpio_num = BOARD_LCD_DC, .cs_gpio_num = BOARD_LCD_CS, .pclk_hz = BOARD_LCD_PCLK_HZ,
        .lcd_cmd_bits = 8, .lcd_param_bits = 8, .spi_mode = 0, .trans_queue_depth = 4,
        .on_color_trans_done = on_done,
    };
    err = esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)SPI_HOST_ID, &ioc, &io);
    if (err != ESP_OK) return err;
    esp_lcd_panel_dev_config_t pc = {
        .reset_gpio_num = BOARD_LCD_RST, .rgb_ele_order = PANEL_COLOR_ORDER, .bits_per_pixel = 16,
    };
    err = esp_lcd_new_panel_st7789(io, &pc, &s_panel);
    if (err != ESP_OK) return err;
    err = init_controller(io);
    if (err == ESP_OK) err = fill_screen(BOARD_LCD_BG);
    if (err == ESP_OK) err = disp_panel_power(true);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "%s init failed: %s", PANEL_NAME, esp_err_to_name(err));
        return err;
    }
    ESP_LOGI(TAG, "%s %dx%d, %dx%d framebuffer scaled x%d", PANEL_NAME,
             BOARD_LCD_W, BOARD_LCD_H, s_w, s_h, BOARD_LCD_SCALE);
    return ESP_OK;
}

esp_err_t disp_panel_flush(void)
{
    if (!s_panel) return ESP_ERR_INVALID_STATE;
    const uint16_t fg = be16(BOARD_LCD_FG), bg = be16(BOARD_LCD_BG);
    const int lw = s_w * BOARD_LCD_SCALE;
    for (int y = 0; y < s_h; y++) {
        uint8_t bits[MAX_LW] = {0};
        for (int x = 0; x < s_w; x++)
            if (disp_get(x, y)) bits[x / 8] |= 1 << (x & 7);
        if (s_prev_valid && !memcmp(bits, s_prev[y], sizeof(bits))) continue;
        memcpy(s_prev[y], bits, sizeof(bits));
        for (int x = 0; x < s_w; x++) {
            uint16_t c = bits[x / 8] & (1 << (x & 7)) ? fg : bg;
            for (int k = 0; k < BOARD_LCD_SCALE; k++) s_strip[x * BOARD_LCD_SCALE + k] = c;
        }
        for (int r = 1; r < BOARD_LCD_SCALE; r++) memcpy(s_strip + r * lw, s_strip, lw * sizeof(uint16_t));
        int py = s_y0 + y * BOARD_LCD_SCALE;
        esp_err_t err = esp_lcd_panel_draw_bitmap(s_panel, s_x0, py, s_x0 + lw, py + BOARD_LCD_SCALE, s_strip);
        if (err != ESP_OK) return err;
        xSemaphoreTake(s_done, portMAX_DELAY);
    }
    s_prev_valid = true;
    return ESP_OK;
}

esp_err_t disp_panel_power(bool on)
{
    if (!s_panel) return ESP_ERR_INVALID_STATE;
    esp_err_t err = esp_lcd_panel_disp_on_off(s_panel, on);
#if BOARD_LCD_BL >= 0
    gpio_set_level(BOARD_LCD_BL, on ? 1 : 0);
#endif
    return err;
}
#endif
