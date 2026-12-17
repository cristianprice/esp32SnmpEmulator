#include <stdio.h>
#include <stdarg.h>
#include "esp_log.h"
#include "events.h"

static const char *TAG = "evt";
static ev_sink_t s_sink;

void events_set_sink(ev_sink_t sink) { s_sink = sink; }

void events_post(ev_type_t type, const char *fmt, ...)
{
    char text[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    if (type == EV_NET_STA_FAIL || type == EV_NET_STA_LOST || type == EV_CFG_ERROR || type == EV_TRAP_FAIL) {
        ESP_LOGW(TAG, "%s", text);
    } else {
        ESP_LOGI(TAG, "%s", text);
    }
    if (s_sink) s_sink(type, text);
}
