#pragma once
/* 1-bit framebuffer display with two proportional fonts; the panel backend (ssd1306.c / st7789.c) comes from board.h. */
#include <stdbool.h>
#include "esp_err.h"

typedef struct {
    int sda, scl;       /* I2C panels only */
    int w, h;           /* logical framebuffer size */
    int xoff, yoff;     /* SSD1306: window position in controller RAM */
} disp_cfg_t;

typedef enum { FONT_SMALL, FONT_BIG } disp_font_t;   /* 5x7 in an 8 px line / bold 6x10 in a 10 px line */

esp_err_t disp_init(const disp_cfg_t *c);
int       disp_width(void);
int       disp_height(void);
void      disp_clear(void);
void      disp_pixel(int x, int y, bool on);
bool      disp_get(int x, int y);
void      disp_fill_rect(int x, int y, int w, int h, bool on);
int       disp_font_height(disp_font_t f);
int       disp_text_width(const char *s, disp_font_t f);
/* Draws s with its line top at (x, y), clipped at the right edge. Returns the end x. */
int       disp_text(int x, int y, const char *s, bool on, disp_font_t f);
esp_err_t disp_flush(void);
esp_err_t disp_power(bool on);

/* Panel backend, implemented by exactly one of ssd1306.c / st7789.c */
esp_err_t disp_panel_init(const disp_cfg_t *c);
esp_err_t disp_panel_flush(void);
esp_err_t disp_panel_power(bool on);
