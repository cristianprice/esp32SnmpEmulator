/* Minimal ESP-IDF / FreeRTOS stand-ins for the host build of config_store.c and mib.c
 * (test_cfg_swap.c). Single-threaded: the recursive mutex is a counter. */
#pragma once
#include <stdio.h>
#include <stdint.h>

typedef int esp_err_t;
#define ESP_OK                0
#define ESP_FAIL              -1
#define ESP_ERR_NO_MEM        0x101
#define ESP_ERR_INVALID_ARG   0x102
#define ESP_ERR_INVALID_STATE 0x103
#define ESP_ERR_INVALID_SIZE  0x104
#define ESP_ERR_NOT_FOUND     0x105
static inline const char *esp_err_to_name(esp_err_t e) { return e == ESP_OK ? "ESP_OK" : "ESP_ERR"; }

typedef int *SemaphoreHandle_t;
#define portMAX_DELAY 0xFFFFFFFFu
static inline SemaphoreHandle_t xSemaphoreCreateRecursiveMutex(void)
{
    static int m;
    return &m;
}
static inline int xSemaphoreTakeRecursive(SemaphoreHandle_t m, uint32_t t) { (void)t; return ++*m > 0; }
static inline int xSemaphoreGiveRecursive(SemaphoreHandle_t m) { return --*m >= 0; }

#define ESP_LOGE(tag, fmt, ...) fprintf(stderr, "E %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) fprintf(stderr, "W %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) do { (void)(tag); } while (0)
#define ESP_LOGD(tag, fmt, ...) do { (void)(tag); } while (0)

typedef struct {
    const char *base_path;
    const char *partition_label;
    int format_if_mount_failed;
} esp_vfs_littlefs_conf_t;
static inline esp_err_t esp_vfs_littlefs_register(const esp_vfs_littlefs_conf_t *c) { (void)c; return ESP_FAIL; }

#define BOARD_GPIO_MAX 48
