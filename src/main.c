#include "esp_log.h"
#include "esp_err.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "nvs_flash.h"
#include "config_store.h"
#include "events.h"
#include "snmp_agent.h"
#include "trap_sender.h"
#include "net.h"
#include "mcp_server.h"
#include "http_sim.h"
#include "ui.h"

static const char *TAG = "main";

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    cfg_init();
    ESP_ERROR_CHECK(trap_sender_init());   /* locks exist before any task can send a trap */
    ui_start();
    net_start();
    snmp_agent_netif_init();
    snmp_agent_start();
    mcp_server_start();
    http_sim_start();
    ESP_LOGI(TAG, "esp32SnmpEmulator up (config from %s)", cfg_source());
}
