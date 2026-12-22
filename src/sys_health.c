/* Task stack high-water marks and internal heap figures for get_status (M6/lesson 12, M4/lesson 9). */
#include "sys_health.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"

#define STACK_MARGIN 1024   /* keep at least 1 KB of every stack unused */

/* Long-lived tasks only: a handle looked up by name is used right away, so a task that can
 * delete itself (http_tls_usb, main) must not be listed. Every httpd instance is called
 * "httpd"; the MCP one is reported through the current task, since get_status runs on it. */
static const char *const s_tasks[] = {
    "sys_evt", "tiT", "esp_timer", "wifi", "mdns", "snmp", "net", "ui", "http_retire",
};

static void add_task(cJSON *arr, const char *name, TaskHandle_t h)
{
    if (!h) return;
    UBaseType_t free_min = uxTaskGetStackHighWaterMark(h);   /* bytes on ESP-IDF */
    cJSON *t = cJSON_CreateObject();
    cJSON_AddStringToObject(t, "name", name);
    cJSON_AddNumberToObject(t, "stack_free_min", free_min);
    if (free_min < STACK_MARGIN) cJSON_AddBoolToObject(t, "low", true);
    cJSON_AddItemToArray(arr, t);
}

cJSON *sys_health_tasks_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    add_task(arr, "mcp_httpd", xTaskGetCurrentTaskHandle());
    for (size_t i = 0; i < sizeof(s_tasks) / sizeof(s_tasks[0]); i++) add_task(arr, s_tasks[i], xTaskGetHandle(s_tasks[i]));
    return arr;
}

cJSON *sys_health_heap_json(void)
{
    const uint32_t caps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "free", heap_caps_get_free_size(caps));
    cJSON_AddNumberToObject(o, "min_free", heap_caps_get_minimum_free_size(caps));
    cJSON_AddNumberToObject(o, "largest_block", heap_caps_get_largest_free_block(caps));
    return o;
}
