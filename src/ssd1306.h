#pragma once
/* Minimal SSD1306 driver (I2C) with a 1-bit framebuffer and two proportional fonts. */
#include <stdbool.h>
#include "esp_err.h"

/* The panel shows the width x height window at (x_off, y_off) of the controller's 128x64 RAM. */
esp_err_t ssd1306_init(int sda, int scl, int width, int height, int x_off, int y_off);
int       ssd1306_width(void);
int       ssd1306_height(void);
void      ssd1306_clear(void);
void      ssd1306_pixel(int x, int y, bool on);
void      ssd1306_fill_rect(int x, int y, int w, int h, bool on);
typedef enum { FONT_SMALL, FONT_BIG } ssd1306_font_t;   /* 5x7 in an 8 px line / bold 6x10 in a 10 px line */

int       ssd1306_font_height(ssd1306_font_t f);
int       ssd1306_text_width(const char *s, ssd1306_font_t f);
/* Draws s with its line top at (x, y), clipped at the right edge. Returns the end x. */
int       ssd1306_text(int x, int y, const char *s, bool on, ssd1306_font_t f);
esp_err_t ssd1306_flush(void);
esp_err_t ssd1306_power(bool on);
