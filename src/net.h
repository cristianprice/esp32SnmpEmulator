#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "cJSON.h"

typedef enum { NET_MODE_OFF, NET_MODE_CONNECTING, NET_MODE_STA, NET_MODE_AP } net_mode_t;

typedef struct {
    net_mode_t mode;
    bool sta_retrying;          /* hotspot is up and the saved network is being retried */
    int attempt, max_attempts;  /* while connecting */
    char ssid[33];              /* saved/connected STA ssid */
    char ap_ssid[33];
    char ip[16];
    int rssi;
    int ap_clients;
    char hostname[33];
} net_status_t;

void net_start(void);
void net_get_status(net_status_t *st);
cJSON *net_status_json(void);

/* Store new STA credentials in NVS (the only NVS writer) and apply them now.
 * If wait_s > 0, block until connected or failed. Returns true when connected
 * (or when not waiting); err describes a failure. */
bool net_set_wifi(const char *ssid, const char *pass, const char *hostname, int wait_s, char *err, size_t n);
