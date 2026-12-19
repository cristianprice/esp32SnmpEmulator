#pragma once
/* Board-specific pins and defaults. Selected by -DBOARD_* or, if none is given, by the IDF target. */
#include "sdkconfig.h"

#if !defined(BOARD_ESP32C3_OLED) && !defined(BOARD_ESP32S3_GEEK) && !defined(BOARD_ESP32S3_POCKET)
#if CONFIG_IDF_TARGET_ESP32S3
#define BOARD_ESP32S3_GEEK 1
#else
#define BOARD_ESP32C3_OLED 1
#endif
#endif

#define DISPLAY_SSD1306 1
#define DISPLAY_ST7789  2
#define DISPLAY_ST7735  3

#if defined(BOARD_ESP32S3_GEEK)
/* Waveshare ESP32-S3-GEEK: 1.14" ST7789 240x135 IPS (SPI), BOOT button, no user LED */
#define BOARD_NAME              "ESP32-S3-GEEK"
#define BOARD_HOSTNAME          "snmpsim-s3"
#define BOARD_BTN_GPIO          0
#define BOARD_LED_GPIO          (-1)
#define BOARD_LED_ACTIVE_LOW    0
#define BOARD_GPIO_MAX          48
#define BOARD_DISPLAY           DISPLAY_ST7789
#define BOARD_LCD_MOSI          11
#define BOARD_LCD_SCLK          12
#define BOARD_LCD_CS            10
#define BOARD_LCD_DC            8
#define BOARD_LCD_RST           9
#define BOARD_LCD_BL            7
#define BOARD_LCD_W             240     /* landscape */
#define BOARD_LCD_H             135
#define BOARD_LCD_X_GAP         40      /* visible window inside the 240x320 controller RAM */
#define BOARD_LCD_Y_GAP         53
#define BOARD_LCD_PCLK_HZ       (40 * 1000 * 1000)
#define BOARD_LCD_SCALE         3       /* each framebuffer pixel is a 3x3 block */
#define BOARD_LCD_FG            0xFFFF  /* RGB565 white */
#define BOARD_LCD_BG            0x0006  /* RGB565 dark blue */
#define BOARD_DISP_SDA          (-1)    /* SPI panel: pins are fixed above */
#define BOARD_DISP_SCL          (-1)
#define BOARD_DISP_W            (BOARD_LCD_W / BOARD_LCD_SCALE)   /* 80x45 logical pixels */
#define BOARD_DISP_H            (BOARD_LCD_H / BOARD_LCD_SCALE)
#define BOARD_DISP_XOFF         0
#define BOARD_DISP_YOFF         0
#elif defined(BOARD_ESP32S3_POCKET)
/* Pocket-Dongle-S3 N16R8: 0.96" ST7735S (green-tab window), fixed backlight. */
#define BOARD_NAME              "Pocket-Dongle-S3"
#define BOARD_HOSTNAME          "snmpsim-pocket"
#define BOARD_BTN_GPIO          0
#define BOARD_LED_GPIO          (-1)
#define BOARD_LED_ACTIVE_LOW    0
#define BOARD_GPIO_MAX          48
#define BOARD_DISPLAY           DISPLAY_ST7735
#define BOARD_LCD_MOSI          11
#define BOARD_LCD_SCLK          10
#define BOARD_LCD_CS            12
#define BOARD_LCD_DC            13
#define BOARD_LCD_RST           14
#define BOARD_LCD_BL            (-1)
#define BOARD_LCD_W             160     /* landscape */
#define BOARD_LCD_H             80
#define BOARD_LCD_X_GAP         1
#define BOARD_LCD_Y_GAP         26
#define BOARD_LCD_PCLK_HZ       (20 * 1000 * 1000)
#define BOARD_LCD_SCALE         2
#define BOARD_LCD_FG            0xFFFF
#define BOARD_LCD_BG            0x0006
#define BOARD_DISP_SDA          (-1)
#define BOARD_DISP_SCL          (-1)
#define BOARD_DISP_W            (BOARD_LCD_W / BOARD_LCD_SCALE)
#define BOARD_DISP_H            (BOARD_LCD_H / BOARD_LCD_SCALE)
#define BOARD_DISP_XOFF         0
#define BOARD_DISP_YOFF         0
#else
/* ESP32-C3 0.42" OLED board: SSD1306 72x40 (window of 128x64 RAM), BOOT GPIO9, blue LED GPIO8 */
#define BOARD_NAME              "ESP32-C3-OLED"
#define BOARD_HOSTNAME          "snmpsim"
#define BOARD_BTN_GPIO          9
#define BOARD_LED_GPIO          8
#define BOARD_LED_ACTIVE_LOW    1
#define BOARD_GPIO_MAX          21
#define BOARD_DISPLAY           DISPLAY_SSD1306
#define BOARD_DISP_SDA          5
#define BOARD_DISP_SCL          6
#define BOARD_DISP_W            72
#define BOARD_DISP_H            40
#define BOARD_DISP_XOFF         30
#define BOARD_DISP_YOFF         12
#endif
