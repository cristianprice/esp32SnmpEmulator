#pragma once
/* Conversion between config JSON values and the raw value layout used by lwIP's SNMP agent:
 * INTEGER s32, Counter32/Gauge32/TimeTicks u32, Counter64 u64, OCTET STRING bytes,
 * IpAddress 4 bytes, OBJECT IDENTIFIER u32[] (length in bytes). */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "cJSON.h"

#define MIBV_MAX_LEN 255

uint8_t     mibv_type_from_name(const char *name);   /* 0 = unknown */
const char *mibv_type_name(uint8_t type);
/* Converts JSON to raw. Strings may be given as "text" or {"hex":"0a0b"}; counter64 as number or decimal string. */
bool        mibv_from_json(uint8_t type, const cJSON *j, uint8_t *buf, size_t cap, uint16_t *len, char *err, size_t errn);
cJSON      *mibv_to_json(uint8_t type, const uint8_t *buf, uint16_t len);
