#pragma once
/* Minimal SSD1306 driver (I2C) with a 1-bit framebuffer and a 5x7 proportional font. */
#include <stdbool.h>
#include "esp_err.h"

esp_err_t ssd1306_init(int sda, int scl, int width, int height);
int       ssd1306_width(void);
int       ssd1306_height(void);
void      ssd1306_clear(void);
void      ssd1306_pixel(int x, int y, bool on);
void      ssd1306_fill_rect(int x, int y, int w, int h, bool on);
int       ssd1306_text_width(const char *s);
/* Draws s at (x, y) (top of an 8 px line), clipped at the right edge. Returns the end x. */
int       ssd1306_text(int x, int y, const char *s, bool on);
esp_err_t ssd1306_flush(void);
esp_err_t ssd1306_power(bool on);
