#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "cJSON.h"
#include "config_store.h"
#include "events.h"
#include "net.h"
#include "snmp_agent.h"
#include "trap_sender.h"
#include "ssd1306.h"
#include "ui.h"

static const char *TAG = "ui";

#define BTN_GPIO        9       /* BOOT button, active low */
#define LED_GPIO        8       /* blue LED, active low */
#define TICK_MS         50
#define REDRAW_MS       250
#define TOAST_MS        3000
#define HOME_IDLE_MS    15000
#define RESET_HOLD_MS   5000
#define LED_BLINK_MS    120
#define TOAST_DEPTH     8
/* Header bar (rows 0-12) + 2 body rows of 13 px on the 40 px panel. */
#define ROW_H           13
#define TOP             2
#define BAR_H           (TOP + 11)

typedef struct {
    ev_type_t type;
    char title[16];
    char line[2][24];       /* fixed body lines, or empty to wrap text */
    char text[64];
} toast_t;

enum { PAGE_NET, PAGE_SNMP, PAGE_TRAP, PAGE_SYS, PAGE_COUNT };

static QueueHandle_t s_toasts;
static volatile bool s_display_changed;
static volatile int64_t s_led_until;
static char s_last_trap[48];
static int64_t s_last_trap_at;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static const char *title_of(ev_type_t t, const char *text)
{
    switch (t) {
    case EV_NET_STA_CONNECTING:  return "CONNECTING";
    case EV_NET_STA_GOT_IP:      return strncmp(text, "ip changed", 10) ? "CONNECTED" : "NEW IP";
    case EV_NET_STA_FAIL:        return "WIFI FAIL";
    case EV_NET_STA_LOST:        return "LINK LOST";
    case EV_NET_AP_START:        return "HOTSPOT ON";
    case EV_NET_AP_CLIENT_JOIN:  return "CLIENT +1";
    case EV_NET_AP_CLIENT_LEAVE: return "CLIENT -1";
    case EV_NET_WIFI_SAVED:      return "NEW WIFI";
    case EV_CFG_LOADED:          return "CONFIG";
    case EV_CFG_SAVED:           return "SAVED";
    case EV_CFG_ERROR:           return "CFG ERROR";
    case EV_TRAP_SENT:           return "TRAP SENT";
    case EV_TRAP_FAIL:           return "TRAP FAIL";
    case EV_SNMP_SET:            return "SNMP SET";
    case EV_MCP:                 return "MCP";
    default:                     return "INFO";
    }
}

static bool important(ev_type_t t)
{
    return t == EV_NET_AP_START || t == EV_NET_STA_FAIL || t == EV_NET_STA_LOST || t == EV_NET_STA_GOT_IP ||
           t == EV_CFG_ERROR || t == EV_TRAP_FAIL || t == EV_NET_WIFI_SAVED;
}

/* Word-wrap text into up to max lines of the given font. Returns true when everything fit. */
static bool wrap(const char *text, ssd1306_font_t f, char out[][24], int max)
{
    int line = 0;
    char cur[24] = "";
    const char *p = text;
    for (int i = 0; i < max; i++) out[i][0] = 0;
    while (*p && line < max) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != ' ') e++;
        char word[24];
        int wl = e - p < (int)sizeof(word) - 1 ? (int)(e - p) : (int)sizeof(word) - 1;
        memcpy(word, p, wl);
        word[wl] = 0;
        char cand[48];
        snprintf(cand, sizeof(cand), "%s%s%s", cur, cur[0] ? " " : "", word);
        if (ssd1306_text_width(cand, f) <= ssd1306_width() && strlen(cand) < sizeof(cur)) {
            strcpy(cur, cand);
            p = e;
        } else if (!cur[0]) {
            strlcpy(out[line++], word, 24);
            p = e;
        } else {
            strlcpy(out[line++], cur, 24);
            cur[0] = 0;
        }
    }
    if (cur[0]) {
        if (line < max) strlcpy(out[line], cur, 24);
        else return false;
    }
    while (*p == ' ') p++;
    return !*p;
}

static void event_sink(ev_type_t type, const char *text)
{
    if (!s_toasts) return;
    toast_t to = { .type = type };
    strlcpy(to.title, title_of(type, text), sizeof(to.title));
    net_status_t st;
    net_get_status(&st);
    switch (type) {
    case EV_NET_STA_CONNECTING:
        strlcpy(to.line[0], st.ssid, sizeof(to.line[0]));
        snprintf(to.line[1], sizeof(to.line[1]), "try %d/%d", st.attempt, st.max_attempts);
        break;
    case EV_NET_STA_GOT_IP:
        strlcpy(to.line[0], st.ssid, sizeof(to.line[0]));
        strlcpy(to.line[1], st.ip, sizeof(to.line[1]));
        break;
    case EV_NET_AP_START:
        strlcpy(to.line[0], st.ap_ssid, sizeof(to.line[0]));
        strlcpy(to.line[1], "192.168.4.1", sizeof(to.line[1]));
        break;
    case EV_TRAP_SENT:
        s_led_until = now_ms() + LED_BLINK_MS;
        /* fall through */
    case EV_TRAP_FAIL:
        portENTER_CRITICAL(&s_mux);
        strlcpy(s_last_trap, text, sizeof(s_last_trap));
        s_last_trap_at = now_ms();
        portEXIT_CRITICAL(&s_mux);
        strlcpy(to.text, text, sizeof(to.text));
        break;
    default:
        strlcpy(to.text, text, sizeof(to.text));
        break;
    }
    if (xQueueSend(s_toasts, &to, 0) != pdTRUE && important(type)) {
        toast_t old;
        xQueueReceive(s_toasts, &old, 0);   /* drop the oldest to make room */
        xQueueSend(s_toasts, &to, 0);
    }
}

static void cfg_listener(unsigned changes)
{
    if (changes & CFG_CH_DISPLAY) s_display_changed = true;
}

/* ---- drawing ---------------------------------------------------------- */

/* Inverted header row; falls back to the small font when the big one does not fit. */
static void header(const char *left, const char *right)
{
    int w = ssd1306_width();
    ssd1306_fill_rect(0, 0, w, BAR_H, true);
    ssd1306_font_t f = FONT_BIG;
    int rw = right && *right ? ssd1306_text_width(right, f) : 0;
    if (ssd1306_text_width(left, f) + rw + 4 > w) {
        f = FONT_SMALL;
        rw = right && *right ? ssd1306_text_width(right, f) : 0;
    }
    int y = f == FONT_BIG ? TOP : TOP + 1;
    ssd1306_text(1, y, left, false, f);
    if (rw) ssd1306_text(w - rw - 1, y, right, false, f);
}

/* Body row 1 or 2 in the big font, or the small font (vertically centred) when too wide. */
static void row(int n, const char *s)
{
    if (!s || !*s) return;
    int y = TOP + n * ROW_H;
    if (ssd1306_text_width(s, FONT_BIG) <= ssd1306_width()) ssd1306_text(0, y, s, true, FONT_BIG);
    else ssd1306_text(0, y + 1, s, true, FONT_SMALL);
}

/* Free text under the header: two big rows if it fits, else three small rows. */
static void body_text(const char *text)
{
    char l[3][24];
    if (wrap(text, FONT_BIG, l, 2)) {
        row(1, l[0]);
        row(2, l[1]);
        return;
    }
    wrap(text, FONT_SMALL, l, 3);
    for (int i = 0; i < 3; i++) ssd1306_text(0, BAR_H + 1 + i * 8, l[i], true, FONT_SMALL);
}

static const char *mode_icon(const net_status_t *st)
{
    switch (st->mode) {
    case NET_MODE_STA:        return "W";
    case NET_MODE_AP:         return st->sta_retrying ? "A~" : "A";
    case NET_MODE_CONNECTING: return "..";
    default:                  return "-";
    }
}

static void draw_net(const net_status_t *st, int64_t t)
{
    char b[32];
    switch (st->mode) {
    case NET_MODE_STA:
        snprintf(b, sizeof(b), "%d", st->rssi);
        header("WIFI", b);
        /* alternate SSID and hostname every 3 s */
        row(1, (t / 3000) & 1 ? st->hostname : st->ssid);
        row(2, st->ip);
        break;
    case NET_MODE_AP:
        snprintf(b, sizeof(b), "%d%s", st->ap_clients, st->sta_retrying ? "~" : "");
        header("HOTSPOT", b);
        row(1, st->ap_ssid);
        row(2, st->ip[0] ? st->ip : "192.168.4.1");
        break;
    case NET_MODE_CONNECTING: {
        static const char spin[] = "|/-\\";
        snprintf(b, sizeof(b), "%c", spin[(t / REDRAW_MS) & 3]);
        header("JOIN", b);
        row(1, st->ssid);
        snprintf(b, sizeof(b), "try %d/%d", st->attempt, st->max_attempts);
        row(2, b);
        break;
    }
    default:
        header("NO NET", NULL);
        row(1, "use MCP");
        break;
    }
}

static double jnum(const cJSON *o, const char *k)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsNumber(v) ? v->valuedouble : 0;
}

static void draw_snmp(const net_status_t *st)
{
    char b[32];
    header("SNMP", mode_icon(st));
    cJSON *s = snmp_agent_stats_json();
    cJSON *tr = trap_stats_json();
    snprintf(b, sizeof(b), "rx %.0f", jnum(s, "in_pkts"));
    row(1, b);
    double fail = jnum(tr, "failed");
    if (fail) snprintf(b, sizeof(b), "trap %.0f/%.0f", jnum(tr, "sent"), fail);
    else snprintf(b, sizeof(b), "trap %.0f", jnum(tr, "sent"));
    row(2, b);
    cJSON_Delete(s);
    cJSON_Delete(tr);
}

static void fmt_age(char *b, size_t n, int64_t ms)
{
    int64_t s = ms / 1000;
    if (s < 60) snprintf(b, n, "%llds", s);
    else if (s < 3600) snprintf(b, n, "%lldm", s / 60);
    else snprintf(b, n, "%lldh", s / 3600);
}

static void draw_trap(const net_status_t *st, int64_t t)
{
    char txt[48], age[16] = "";
    int64_t at;
    portENTER_CRITICAL(&s_mux);
    strlcpy(txt, s_last_trap, sizeof(txt));
    at = s_last_trap_at;
    portEXIT_CRITICAL(&s_mux);
    if (txt[0]) fmt_age(age, sizeof(age), t - at);
    header("TRAP", age);
    body_text(txt[0] ? txt : "none yet");
}

static void draw_sys(const net_status_t *st, int64_t t)
{
    char b[32];
    header("SYS", mode_icon(st));
    int64_t s = t / 1000;
    if (s < 86400) snprintf(b, sizeof(b), "up %lldh%02lldm", s / 3600, s / 60 % 60);
    else snprintf(b, sizeof(b), "up %lldd%02lldh", s / 86400, s / 3600 % 24);
    row(1, b);
    snprintf(b, sizeof(b), "%luk%s", (unsigned long)(esp_get_free_heap_size() / 1024), cfg_dirty() ? " unsav" : "");
    row(2, b);
}

static void draw_toast(const toast_t *to)
{
    header(to->title, NULL);
    if (to->line[0][0] || to->line[1][0]) {
        row(1, to->line[0]);
        row(2, to->line[1]);
    } else {
        body_text(to->text);
    }
}

static void draw_reset(int64_t held)
{
    char b[24];
    header("RESET", NULL);
    row(1, "defaults");
    snprintf(b, sizeof(b), "in %llds", (RESET_HOLD_MS - held + 999) / 1000);
    row(2, b);
}

static void draw_splash(void)
{
    int w = ssd1306_width(), h = ssd1306_height();
    const char *a = "SNMP", *b = "SIM";
    ssd1306_clear();
    ssd1306_fill_rect(0, 0, w, 1, true);
    ssd1306_fill_rect(0, h - 1, w, 1, true);
    ssd1306_fill_rect(0, 0, 1, h, true);
    ssd1306_fill_rect(w - 1, 0, 1, h, true);
    ssd1306_text((w - ssd1306_text_width(a, FONT_BIG)) / 2, 8, a, true, FONT_BIG);
    ssd1306_text((w - ssd1306_text_width(b, FONT_BIG)) / 2, 21, b, true, FONT_BIG);
}

/* ---- task ------------------------------------------------------------- */

static bool display_enabled(void)
{
    cfg_lock();
    bool en = cfg_bool("display.enabled", true);
    cfg_unlock();
    return en;
}

static void ui_task(void *arg)
{
    bool have_display = arg != NULL;
    bool enabled = display_enabled();
    if (have_display && !enabled) ssd1306_power(false);
    int page = PAGE_NET;
    int64_t last_input = 0, last_draw = -REDRAW_MS, toast_until = 0, press_at = 0;
    bool pressed = false, reset_done = false, led_on = false;
    toast_t toast = {0};
    int64_t splash_until = now_ms() + 2000;

    for (;;) {
        int64_t t = now_ms();
        bool dirty = false;

        bool want_led = t < s_led_until;
        if (want_led != led_on) {
            gpio_set_level(LED_GPIO, want_led ? 0 : 1);
            led_on = want_led;
        }

        bool down = gpio_get_level(BTN_GPIO) == 0;
        if (down && !pressed) {
            pressed = true;
            press_at = t;
            reset_done = false;
            dirty = true;
        } else if (!down && pressed) {
            pressed = false;
            if (!reset_done && t - press_at < RESET_HOLD_MS) {
                if (t < toast_until) toast_until = 0;       /* first press just dismisses a toast */
                else page = (page + 1) % PAGE_COUNT;
            }
            last_input = t;
            dirty = true;
        } else if (pressed && !reset_done && t - press_at >= RESET_HOLD_MS) {
            reset_done = true;
            ESP_LOGW(TAG, "button held %ds: factory defaults into RAM", RESET_HOLD_MS / 1000);
            cfg_factory_reset();
        }

        if (page != PAGE_NET && t - last_input > HOME_IDLE_MS) {
            page = PAGE_NET;
            dirty = true;
        }

        if (s_display_changed) {
            s_display_changed = false;
            enabled = display_enabled();
            if (have_display) ssd1306_power(enabled);
            dirty = true;
        }

        if (t >= toast_until && xQueueReceive(s_toasts, &toast, 0) == pdTRUE) {
            toast_until = t + TOAST_MS;
            dirty = true;
        }

        if (have_display && enabled && t >= splash_until && (dirty || t - last_draw >= REDRAW_MS)) {
            net_status_t st;
            net_get_status(&st);
            ssd1306_clear();
            if (pressed && t - press_at >= 1000 && !reset_done) draw_reset(t - press_at);
            else if (t < toast_until) draw_toast(&toast);
            else if (page == PAGE_SNMP) draw_snmp(&st);
            else if (page == PAGE_TRAP) draw_trap(&st, t);
            else if (page == PAGE_SYS) draw_sys(&st, t);
            else draw_net(&st, t);
            esp_err_t fe = ssd1306_flush();
            if (fe != ESP_OK) ESP_LOGW(TAG, "flush failed: %s", esp_err_to_name(fe));
            last_draw = t;
        }
        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
    }
}

void ui_start(void)
{
    gpio_config_t btn = { .pin_bit_mask = 1ULL << BTN_GPIO, .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE };
    gpio_config(&btn);
    gpio_config_t led = { .pin_bit_mask = 1ULL << LED_GPIO, .mode = GPIO_MODE_OUTPUT };
    gpio_config(&led);
    gpio_set_level(LED_GPIO, 1);

    cfg_lock();
    int sda = cfg_int("display.sda", 5), scl = cfg_int("display.scl", 6);
    int w = cfg_int("display.width", 72), h = cfg_int("display.height", 40);
    int xo = cfg_int("display.x_offset", 30), yo = cfg_int("display.y_offset", 12);
    cfg_unlock();
    bool ok = ssd1306_init(sda, scl, w, h, xo, yo) == ESP_OK;
    if (ok) {
        draw_splash();
        ssd1306_flush();
    } else {
        ESP_LOGE(TAG, "OLED init failed, running headless");
    }
    s_toasts = xQueueCreate(TOAST_DEPTH, sizeof(toast_t));
    events_set_sink(event_sink);
    cfg_add_listener(cfg_listener);
    xTaskCreate(ui_task, "ui", 4096, ok ? (void *)1 : NULL, 2, NULL);
}
