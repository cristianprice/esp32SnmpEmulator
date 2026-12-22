/* WiFi: STA with hotspot fallback (PLAN §8). Credentials are written to NVS only by net_set_wifi(). */
#include "board.h"
#include <string.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "nvs.h"
#include "mdns.h"
#include "net.h"
#include "events.h"

static const char *TAG = "net";

#define CONNECT_TIMEOUT_MS  15000
#define MAX_ATTEMPTS        3
#define LOST_TO_AP_MS       30000
#define LOST_RETRY_MS       5000
#define AP_IP               "192.168.4.1"

typedef enum { Q_STA_DISC, Q_GOT_IP, Q_AP_JOIN, Q_AP_LEAVE, Q_SET_WIFI } qtype_t;
typedef struct { qtype_t t; int reason; uint8_t mac[6]; } qmsg_t;

typedef enum { S_CONNECTING, S_STA, S_LOST, S_AP, S_AP_TRYING } state_t;

static QueueHandle_t s_q;
static EventGroupHandle_t s_eg;
#define EG_OK   BIT0
#define EG_FAIL BIT1

static esp_netif_t *s_sta, *s_ap;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static net_status_t s_st;
static state_t s_state;
static int s_attempt;
static int64_t s_deadline, s_lost_since, s_next_retry;
static int s_retry_s = 60;
static uint8_t s_ap_channel = 1;
static bool s_set_pending;   /* a set_wifi is waiting for an outcome */
static char s_fail_reason[32];

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static const char *reason_str(int r)
{
    switch (r) {
    case WIFI_REASON_NO_AP_FOUND: return "NO_AP_FOUND";
    case WIFI_REASON_AUTH_FAIL: return "AUTH_FAIL";
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT: return "WRONG_PASSWORD";
    case WIFI_REASON_HANDSHAKE_TIMEOUT: return "HANDSHAKE_TIMEOUT";
    case WIFI_REASON_ASSOC_FAIL: return "ASSOC_FAIL";
    case WIFI_REASON_BEACON_TIMEOUT: return "BEACON_TIMEOUT";
    case WIFI_REASON_AUTH_EXPIRE: return "AUTH_EXPIRE";
    case WIFI_REASON_CONNECTION_FAIL: return "CONNECTION_FAIL";
    case 0: return "TIMEOUT";
    default: return "OTHER";
    }
}

/* ---------- NVS "netcfg" ---------- */

static void netcfg_load(void)
{
    strlcpy(s_st.hostname, BOARD_HOSTNAME, sizeof(s_st.hostname));
    nvs_handle_t h;
    if (nvs_open("netcfg", NVS_READONLY, &h) != ESP_OK) return;
    size_t len = sizeof(s_st.hostname);
    nvs_get_str(h, "hostname", s_st.hostname, &len);
    nvs_get_u8(h, "ap_channel", &s_ap_channel);
    int32_t r;
    if (nvs_get_i32(h, "sta_retry_s", &r) == ESP_OK && r >= 10) s_retry_s = r;
    nvs_close(h);
}

static void set_state(state_t st, net_mode_t mode)
{
    s_state = st;
    portENTER_CRITICAL(&s_mux);
    s_st.mode = mode;
    s_st.sta_retrying = (st == S_AP_TRYING);
    portEXIT_CRITICAL(&s_mux);
}

static void set_ip(const char *ip)
{
    portENTER_CRITICAL(&s_mux);
    strlcpy(s_st.ip, ip, sizeof(s_st.ip));
    portEXIT_CRITICAL(&s_mux);
}

/* ---------- WiFi event handlers (forward to the net task) ---------- */

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    qmsg_t m = {0};
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        m.t = Q_STA_DISC;
        m.reason = ((wifi_event_sta_disconnected_t *)data)->reason;
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        m.t = Q_GOT_IP;
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        m.t = Q_AP_JOIN;
        memcpy(m.mac, ((wifi_event_ap_staconnected_t *)data)->mac, 6);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
        m.t = Q_AP_LEAVE;
        memcpy(m.mac, ((wifi_event_ap_stadisconnected_t *)data)->mac, 6);
    } else {
        return;
    }
    xQueueSend(s_q, &m, 0);
}

/* ---------- mode helpers ---------- */

static bool have_ssid(void) { return s_st.ssid[0] != 0; }

static void start_connect_attempt(void)
{
    s_attempt++;
    s_deadline = now_ms() + CONNECT_TIMEOUT_MS;
    portENTER_CRITICAL(&s_mux);
    s_st.attempt = s_attempt;
    portEXIT_CRITICAL(&s_mux);
    events_post(EV_NET_STA_CONNECTING, "connecting to \"%s\" (attempt %d/%d)", s_st.ssid, s_attempt, MAX_ATTEMPTS);
    esp_wifi_connect();
}

static void begin_sta(void)
{
    esp_wifi_disconnect();
    esp_wifi_set_mode(WIFI_MODE_STA);
    s_attempt = 0;
    set_ip("");
    set_state(S_CONNECTING, NET_MODE_CONNECTING);
    start_connect_attempt();
}

static void start_hotspot(const char *why)
{
    esp_wifi_disconnect();
    wifi_config_t ap = {0};
    strlcpy((char *)ap.ap.ssid, s_st.ap_ssid, sizeof(ap.ap.ssid));
    ap.ap.ssid_len = strlen(s_st.ap_ssid);
    ap.ap.channel = s_ap_channel;
    ap.ap.authmode = WIFI_AUTH_OPEN;
    ap.ap.max_connection = 4;
    esp_wifi_set_mode(have_ssid() ? WIFI_MODE_APSTA : WIFI_MODE_AP);
    esp_wifi_set_config(WIFI_IF_AP, &ap);   /* storage is RAM: never written to NVS */
    set_ip(AP_IP);
    set_state(S_AP, NET_MODE_AP);
    s_next_retry = now_ms() + s_retry_s * 1000LL;
    events_post(EV_NET_AP_START, "%s, hotspot \"%s\" up at %s", why, s_st.ap_ssid, AP_IP);
    if (s_set_pending) {
        s_set_pending = false;
        xEventGroupSetBits(s_eg, EG_FAIL);
    }
}

static void connected(void)
{
    esp_netif_ip_info_t ip;
    esp_netif_get_ip_info(s_sta, &ip);
    char ips[16];
    snprintf(ips, sizeof(ips), IPSTR, IP2STR(&ip.ip));
    wifi_ap_record_t rec = {0};
    esp_wifi_sta_get_ap_info(&rec);
    bool was_ap = (s_state == S_AP_TRYING || s_state == S_AP);
    if (was_ap) esp_wifi_set_mode(WIFI_MODE_STA);   /* hotspot off */
    bool ip_changed = s_state == S_STA && strcmp(ips, s_st.ip);
    char old[16];
    strlcpy(old, s_st.ip, sizeof(old));
    set_ip(ips);
    portENTER_CRITICAL(&s_mux);
    s_st.rssi = rec.rssi;
    s_st.ap_clients = 0;
    portEXIT_CRITICAL(&s_mux);
    set_state(S_STA, NET_MODE_STA);
    if (ip_changed) {
        events_post(EV_NET_STA_GOT_IP, "ip changed %s -> %s", old, ips);
    } else {
        events_post(EV_NET_STA_GOT_IP, "connected \"%s\" ip=%s gw=" IPSTR " rssi=%d ch=%d%s", s_st.ssid, ips,
                    IP2STR(&ip.gw), rec.rssi, rec.primary, was_ap ? ", hotspot down" : "");
    }
    if (s_set_pending) {
        s_set_pending = false;
        xEventGroupSetBits(s_eg, EG_OK);
    }
}

static bool scan_for_saved(void)
{
    wifi_scan_config_t sc = { .ssid = (uint8_t *)s_st.ssid, .show_hidden = true };
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) return false;
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    esp_wifi_clear_ap_list();
    return n > 0;
}

/* ---------- state machine ---------- */

static void handle(const qmsg_t *m)
{
    switch (m->t) {
    case Q_GOT_IP:
        connected();
        break;
    case Q_STA_DISC:
        snprintf(s_fail_reason, sizeof(s_fail_reason), "%s", reason_str(m->reason));
        if (s_state == S_CONNECTING) {
            events_post(EV_NET_STA_FAIL, "connect \"%s\" failed: %s (attempt %d/%d)", s_st.ssid, s_fail_reason, s_attempt, MAX_ATTEMPTS);
            if (s_attempt >= MAX_ATTEMPTS) start_hotspot("saved network unreachable");
            else s_deadline = now_ms() + 2000LL * s_attempt;   /* backoff, then next attempt on tick */
        } else if (s_state == S_STA) {
            events_post(EV_NET_STA_LOST, "disconnected from \"%s\": %s", s_st.ssid, s_fail_reason);
            set_ip("");
            set_state(S_LOST, NET_MODE_CONNECTING);
            s_lost_since = now_ms();
            s_deadline = now_ms() + LOST_RETRY_MS;
            esp_wifi_connect();
        } else if (s_state == S_AP_TRYING) {
            ESP_LOGI(TAG, "retry \"%s\" failed: %s", s_st.ssid, s_fail_reason);
            set_state(S_AP, NET_MODE_AP);
            set_ip(AP_IP);
            if (s_set_pending) {
                s_set_pending = false;
                xEventGroupSetBits(s_eg, EG_FAIL);
                events_post(EV_NET_STA_FAIL, "new credentials failed: %s, staying in hotspot", s_fail_reason);
            }
        }
        break;
    case Q_AP_JOIN:
    case Q_AP_LEAVE: {
        wifi_sta_list_t l;
        int cnt = esp_wifi_ap_get_sta_list(&l) == ESP_OK ? l.num : 0;
        portENTER_CRITICAL(&s_mux);
        s_st.ap_clients = cnt;
        portEXIT_CRITICAL(&s_mux);
        events_post(m->t == Q_AP_JOIN ? EV_NET_AP_CLIENT_JOIN : EV_NET_AP_CLIENT_LEAVE, "ap client %s " MACSTR " (%d total)",
                    m->t == Q_AP_JOIN ? "joined" : "left", MAC2STR(m->mac), cnt);
        break;
    }
    case Q_SET_WIFI:
        if (s_state == S_AP || s_state == S_AP_TRYING) {
            /* keep the hotspot up until the new network works */
            esp_wifi_set_mode(WIFI_MODE_APSTA);
            set_state(S_AP_TRYING, NET_MODE_AP);
            s_deadline = now_ms() + CONNECT_TIMEOUT_MS;
            esp_wifi_disconnect();
            esp_wifi_connect();
        } else {
            begin_sta();
        }
        break;
    }
}

static void tick(void)
{
    int64_t t = now_ms();
    switch (s_state) {
    case S_CONNECTING:
        if (t >= s_deadline) {
            wifi_ap_record_t rec;
            if (esp_wifi_sta_get_ap_info(&rec) == ESP_OK) break;   /* associated, waiting for DHCP */
            if (s_attempt >= MAX_ATTEMPTS) {
                events_post(EV_NET_STA_FAIL, "connect \"%s\" failed: %s (attempt %d/%d)", s_st.ssid, "TIMEOUT", s_attempt, MAX_ATTEMPTS);
                start_hotspot("saved network unreachable");
            } else {
                esp_wifi_disconnect();
                start_connect_attempt();
            }
        }
        break;
    case S_STA: {
        wifi_ap_record_t rec;
        if (esp_wifi_sta_get_ap_info(&rec) == ESP_OK) {
            portENTER_CRITICAL(&s_mux);
            s_st.rssi = rec.rssi;
            portEXIT_CRITICAL(&s_mux);
        }
        break;
    }
    case S_LOST:
        if (t - s_lost_since >= LOST_TO_AP_MS) {
            start_hotspot("link down 30s");
        } else if (t >= s_deadline) {
            s_deadline = t + LOST_RETRY_MS;
            esp_wifi_connect();
        }
        break;
    case S_AP:
        if (have_ssid() && t >= s_next_retry) {
            s_next_retry = t + s_retry_s * 1000LL;
            if (s_st.ap_clients > 0) {
                ESP_LOGD(TAG, "retry skipped: %d hotspot client(s)", s_st.ap_clients);
                break;
            }
            bool found = scan_for_saved();
            if (found) {
                ESP_LOGI(TAG, "retry \"%s\" (scan found=yes)", s_st.ssid);
                set_state(S_AP_TRYING, NET_MODE_AP);
                s_deadline = t + CONNECT_TIMEOUT_MS;
                esp_wifi_connect();
            } else {
                ESP_LOGD(TAG, "retry \"%s\" (scan found=no)", s_st.ssid);
            }
        }
        break;
    case S_AP_TRYING:
        if (t >= s_deadline) {
            esp_wifi_disconnect();
            qmsg_t m = { .t = Q_STA_DISC, .reason = 0 };
            handle(&m);
        }
        break;
    }
}

static void net_task(void *arg)
{
    if (!have_ssid()) {
        events_post(EV_NET_AP_START, "no ssid configured, starting hotspot");
        start_hotspot("no wifi configured");
    } else {
        begin_sta();
    }
    for (;;) {
        qmsg_t m;
        if (xQueueReceive(s_q, &m, pdMS_TO_TICKS(500)) == pdTRUE) handle(&m);
        tick();
    }
}

void net_start(void)
{
    s_q = xQueueCreate(16, sizeof(qmsg_t));
    s_eg = xEventGroupCreate();
    netcfg_load();

    s_sta = esp_netif_create_default_wifi_sta();
    s_ap = esp_netif_create_default_wifi_ap();
    esp_netif_set_hostname(s_sta, s_st.hostname);

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));             /* loads stored STA credentials from NVS */
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);

    wifi_config_t sta = {0};
    esp_wifi_get_config(WIFI_IF_STA, &sta);
    strlcpy(s_st.ssid, (const char *)sta.sta.ssid, sizeof(s_st.ssid));
    s_st.max_attempts = MAX_ATTEMPTS;

    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    snprintf(s_st.ap_ssid, sizeof(s_st.ap_ssid), "snmpsim-%02X%02X", mac[4], mac[5]);

    esp_wifi_set_mode(have_ssid() ? WIFI_MODE_STA : WIFI_MODE_AP);
    ESP_ERROR_CHECK(esp_wifi_start());

    if (mdns_init() == ESP_OK) {
        mdns_hostname_set(s_st.hostname);
        mdns_instance_name_set("ESP32-C3 SNMP simulator");
        mdns_service_add(NULL, "_snmp", "_udp", 161, NULL, 0);
    }
    xTaskCreate(net_task, "net", 4096, NULL, 4, NULL);
}

void net_get_status(net_status_t *st)
{
    portENTER_CRITICAL(&s_mux);
    *st = s_st;
    portEXIT_CRITICAL(&s_mux);
}

cJSON *net_status_json(void)
{
    net_status_t st;
    net_get_status(&st);
    static const char *modes[] = { "off", "connecting", "sta", "hotspot" };
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "mode", modes[st.mode]);
    cJSON_AddStringToObject(o, "ip", st.ip);
    cJSON_AddStringToObject(o, "hostname", st.hostname);
    cJSON_AddStringToObject(o, "saved_ssid", st.ssid);
    if (st.mode == NET_MODE_STA) cJSON_AddNumberToObject(o, "rssi", st.rssi);
    if (st.mode == NET_MODE_AP) {
        cJSON_AddStringToObject(o, "hotspot_ssid", st.ap_ssid);
        cJSON_AddNumberToObject(o, "hotspot_clients", st.ap_clients);
        cJSON_AddBoolToObject(o, "retrying_saved", st.sta_retrying);
    }
    if (s_fail_reason[0]) cJSON_AddStringToObject(o, "last_failure", s_fail_reason);
    return o;
}

/* RFC 1123 label: what mDNS and DHCP can carry, and what fits s_st.hostname and NVS reload (L8). */
static bool valid_hostname(const char *h)
{
    size_t l = strlen(h);
    if (l < 1 || l > sizeof(s_st.hostname) - 1 || h[0] == '-' || h[l - 1] == '-') return false;
    for (const char *p = h; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '-')) return false;
    }
    return true;
}

bool net_set_wifi(const char *ssid, const char *pass, const char *hostname, int wait_s, char *err, size_t n)
{
    if (!ssid || !*ssid || strlen(ssid) > 32) { snprintf(err, n, "ssid: 1..32 chars"); return false; }
    if (pass && *pass && (strlen(pass) < 8 || strlen(pass) > 63)) { snprintf(err, n, "password: 8..63 chars (or empty for open)"); return false; }
    if (hostname && *hostname && !valid_hostname(hostname)) {
        snprintf(err, n, "hostname: 1..%u letters, digits or '-', not starting or ending with '-'", (unsigned)(sizeof(s_st.hostname) - 1));
        return false;
    }

    wifi_config_t sta = {0};
    strlcpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid));
    if (pass) strlcpy((char *)sta.sta.password, pass, sizeof(sta.sta.password));
    sta.sta.threshold.authmode = (pass && *pass) ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;
    sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sta.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;

    /* only place that writes WiFi config to NVS */
    esp_wifi_set_storage(WIFI_STORAGE_FLASH);
    wifi_mode_t mode;
    esp_wifi_get_mode(&mode);
    if (mode == WIFI_MODE_AP) esp_wifi_set_mode(WIFI_MODE_APSTA);
    esp_err_t e = esp_wifi_set_config(WIFI_IF_STA, &sta);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    if (e != ESP_OK) { snprintf(err, n, "esp_wifi_set_config: %s", esp_err_to_name(e)); return false; }

    if (hostname && *hostname && strcmp(hostname, s_st.hostname)) {   /* unchanged: skip the NVS write */
        nvs_handle_t h;
        if (nvs_open("netcfg", NVS_READWRITE, &h) == ESP_OK) {
            nvs_set_str(h, "hostname", hostname);
            nvs_commit(h);
            nvs_close(h);
        }
        portENTER_CRITICAL(&s_mux);
        strlcpy(s_st.hostname, hostname, sizeof(s_st.hostname));
        portEXIT_CRITICAL(&s_mux);
        esp_netif_set_hostname(s_sta, hostname);
        mdns_hostname_set(hostname);
    }

    portENTER_CRITICAL(&s_mux);
    strlcpy(s_st.ssid, ssid, sizeof(s_st.ssid));
    portEXIT_CRITICAL(&s_mux);
    events_post(EV_NET_WIFI_SAVED, "credentials changed via MCP ssid=\"%s\"", ssid);   /* password never logged */

    xEventGroupClearBits(s_eg, EG_OK | EG_FAIL);
    s_set_pending = true;
    qmsg_t m = { .t = Q_SET_WIFI };
    xQueueSend(s_q, &m, portMAX_DELAY);
    if (wait_s <= 0) return true;

    EventBits_t b = xEventGroupWaitBits(s_eg, EG_OK | EG_FAIL, pdTRUE, pdFALSE, pdMS_TO_TICKS(wait_s * 1000));
    if (b & EG_OK) return true;
    snprintf(err, n, "%s", (b & EG_FAIL) ? s_fail_reason : "still connecting");
    return false;
}
