#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>
#include "mib_value.h"
#include "snmp_types.h"

static const struct { const char *name; uint8_t type; } s_types[] = {
    {"integer", ASN_INTEGER}, {"gauge32", ASN_GAUGE32}, {"counter32", ASN_COUNTER32},
    {"counter64", ASN_COUNTER64}, {"timeticks", ASN_TIMETICKS}, {"octet_string", ASN_OCTET_STR},
    {"oid", ASN_OID}, {"ipaddress", ASN_IPADDR},
};

uint8_t mibv_type_from_name(const char *name)
{
    if (!name) return 0;
    for (size_t i = 0; i < sizeof(s_types) / sizeof(s_types[0]); i++) {
        if (strcmp(name, s_types[i].name) == 0) return s_types[i].type;
    }
    return 0;
}

const char *mibv_type_name(uint8_t type)
{
    for (size_t i = 0; i < sizeof(s_types) / sizeof(s_types[0]); i++) {
        if (s_types[i].type == type) return s_types[i].name;
    }
    return "unknown";
}

static bool fail(char *err, size_t n, const char *msg)
{
    if (err && n) snprintf(err, n, "%s", msg);
    return false;
}

static bool get_number(const cJSON *j, double lo, double hi, double *out)
{
    if (!cJSON_IsNumber(j)) return false;
    double d = j->valuedouble;
    if (d < lo || d > hi || d != (double)(int64_t)d) return false;
    *out = d;
    return true;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = (char)tolower((unsigned char)c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

bool mibv_from_json(uint8_t type, const cJSON *j, uint8_t *buf, size_t cap, uint16_t *len, char *err, size_t errn)
{
    double d;
    switch (type) {
    case ASN_INTEGER: {
        if (!get_number(j, -2147483648.0, 2147483647.0, &d)) return fail(err, errn, "expected integer (-2^31..2^31-1)");
        int32_t v = (int32_t)d;
        memcpy(buf, &v, 4); *len = 4;
        return true;
    }
    case ASN_COUNTER32: case ASN_GAUGE32: case ASN_TIMETICKS: {
        if (!get_number(j, 0, 4294967295.0, &d)) return fail(err, errn, "expected unsigned 32-bit number");
        uint32_t v = (uint32_t)d;
        memcpy(buf, &v, 4); *len = 4;
        return true;
    }
    case ASN_COUNTER64: {
        uint64_t v;
        if (cJSON_IsString(j)) {
            char *end; errno = 0;
            const char *s = j->valuestring;
            if (!*s || *s == '-') return fail(err, errn, "expected unsigned 64-bit decimal string");
            v = strtoull(s, &end, 10);
            if (*end || errno) return fail(err, errn, "expected unsigned 64-bit decimal string");
        } else if (get_number(j, 0, 9007199254740991.0, &d)) {
            v = (uint64_t)d;
        } else {
            return fail(err, errn, "expected unsigned 64-bit number (use a string above 2^53)");
        }
        memcpy(buf, &v, 8); *len = 8;
        return true;
    }
    case ASN_OCTET_STR: {
        if (cJSON_IsString(j)) {
            size_t n = strlen(j->valuestring);
            if (n > cap) return fail(err, errn, "string too long (max 255)");
            memcpy(buf, j->valuestring, n); *len = (uint16_t)n;
            return true;
        }
        const cJSON *hex = cJSON_IsObject(j) ? cJSON_GetObjectItemCaseSensitive(j, "hex") : NULL;
        if (!cJSON_IsString(hex)) return fail(err, errn, "expected string or {\"hex\":\"..\"}");
        const char *h = hex->valuestring;
        size_t n = 0;
        while (*h) {
            if (*h == ':' || *h == ' ') { h++; continue; }
            int a = hexval(h[0]), b = h[1] ? hexval(h[1]) : -1;
            if (a < 0 || b < 0) return fail(err, errn, "invalid hex string");
            if (n >= cap) return fail(err, errn, "string too long (max 255)");
            buf[n++] = (uint8_t)(a << 4 | b);
            h += 2;
        }
        *len = (uint16_t)n;
        return true;
    }
    case ASN_IPADDR: {
        unsigned a, b, c, e; char tail;
        if (!cJSON_IsString(j) || sscanf(j->valuestring, "%u.%u.%u.%u%c", &a, &b, &c, &e, &tail) != 4 ||
            a > 255 || b > 255 || c > 255 || e > 255) {
            return fail(err, errn, "expected IPv4 address string");
        }
        buf[0] = (uint8_t)a; buf[1] = (uint8_t)b; buf[2] = (uint8_t)c; buf[3] = (uint8_t)e;
        *len = 4;
        return true;
    }
    case ASN_OID: {
        snmp_oid_t oid;
        if (!cJSON_IsString(j) || !oid_parse(j->valuestring, &oid)) return fail(err, errn, "expected dotted OID string");
        if (oid.len * 4u > cap) return fail(err, errn, "OID too long");
        memcpy(buf, oid.v, oid.len * 4u); *len = (uint16_t)(oid.len * 4u);
        return true;
    }
    default:
        return fail(err, errn, "unsupported type");
    }
}

cJSON *mibv_to_json(uint8_t type, const uint8_t *buf, uint16_t len)
{
    char tmp[16 * SNMP_MAX_OID_LEN];
    switch (type) {
    case ASN_INTEGER: { int32_t v = 0; memcpy(&v, buf, len >= 4 ? 4 : 0); return cJSON_CreateNumber(v); }
    case ASN_COUNTER32: case ASN_GAUGE32: case ASN_TIMETICKS: {
        uint32_t v = 0; memcpy(&v, buf, len >= 4 ? 4 : 0); return cJSON_CreateNumber(v);
    }
    case ASN_COUNTER64: {
        uint64_t v = 0; memcpy(&v, buf, len >= 8 ? 8 : 0);
        if (v <= 9007199254740991ULL) return cJSON_CreateNumber((double)v);
        snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
        return cJSON_CreateString(tmp);
    }
    case ASN_OCTET_STR: {
        bool printable = true;
        for (uint16_t i = 0; i < len; i++) {
            if (buf[i] < 0x20 || buf[i] > 0x7e) { printable = false; break; }
        }
        if (printable) {
            char *s = malloc(len + 1u);
            if (!s) return NULL;
            memcpy(s, buf, len); s[len] = 0;
            cJSON *r = cJSON_CreateString(s);
            free(s);
            return r;
        }
        char *h = malloc(len * 2u + 1u);
        if (!h) return NULL;
        for (uint16_t i = 0; i < len; i++) sprintf(h + 2 * i, "%02x", buf[i]);
        h[len * 2u] = 0;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "hex", h);
        free(h);
        return o;
    }
    case ASN_IPADDR:
        if (len != 4) return cJSON_CreateString("0.0.0.0");
        snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u", buf[0], buf[1], buf[2], buf[3]);
        return cJSON_CreateString(tmp);
    case ASN_OID: {
        snmp_oid_t oid = { .len = (uint8_t)((len / 4u) > SNMP_MAX_OID_LEN ? SNMP_MAX_OID_LEN : len / 4u) };
        memcpy(oid.v, buf, oid.len * 4u);
        oid_format(&oid, tmp, sizeof(tmp));
        return cJSON_CreateString(tmp);
    }
    default:
        return cJSON_CreateNull();
    }
}
