#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SNMP_MAX_OID_LEN   48
#define SNMP_MAX_VB        32
#define SNMP_MAX_MSG       1472

typedef struct {
    uint32_t v[SNMP_MAX_OID_LEN];
    uint8_t len;
} snmp_oid_t;

enum {
    ASN_INTEGER = 0x02, ASN_OCTET_STR = 0x04, ASN_NULL = 0x05, ASN_OID = 0x06, ASN_SEQUENCE = 0x30,
    ASN_IPADDR = 0x40, ASN_COUNTER32 = 0x41, ASN_GAUGE32 = 0x42, ASN_TIMETICKS = 0x43,
    ASN_OPAQUE = 0x44, ASN_COUNTER64 = 0x46,
    ASN_NOSUCHOBJECT = 0x80, ASN_NOSUCHINSTANCE = 0x81, ASN_ENDOFMIBVIEW = 0x82,
};

enum {
    PDU_GET = 0xA0, PDU_GETNEXT = 0xA1, PDU_RESPONSE = 0xA2, PDU_SET = 0xA3, PDU_TRAPV1 = 0xA4,
    PDU_GETBULK = 0xA5, PDU_INFORM = 0xA6, PDU_TRAPV2 = 0xA7, PDU_REPORT = 0xA8,
};


enum { SNMP_V1 = 0, SNMP_V2C = 1, SNMP_V3 = 3 };

/* A decoded or to-be-encoded value. String-like data is referenced, not owned. */
typedef struct {
    uint8_t type;
    int64_t i;              /* INTEGER */
    uint64_t u;             /* Counter32/Gauge32/TimeTicks/Counter64 */
    const uint8_t *s;       /* OCTET STRING / Opaque / IpAddress (4 bytes) */
    uint16_t slen;
    snmp_oid_t oid;         /* OBJECT IDENTIFIER */
} snmp_val_t;

/* oid helpers */
bool oid_parse(const char *str, snmp_oid_t *out);
bool oid_parse_suffix(const char *str, snmp_oid_t *out);   /* like oid_parse but accepts 1+ arcs */
int  oid_format(const snmp_oid_t *oid, char *buf, size_t cap);
int  oid_cmp(const snmp_oid_t *a, const snmp_oid_t *b);
bool oid_is_prefix(const snmp_oid_t *prefix, const snmp_oid_t *oid);
bool oid_append(snmp_oid_t *oid, uint32_t sub);
