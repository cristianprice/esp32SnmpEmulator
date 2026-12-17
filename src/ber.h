#pragma once
#include "snmp_types.h"

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool overflow;
} ber_w_t;

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
} ber_r_t;

void   ber_w_init(ber_w_t *w, uint8_t *buf, size_t cap);
/* Constructed types: writes tag + fixed 3-byte length (0x82 hh ll); returns a mark for ber_seq_end. */
size_t ber_seq_begin(ber_w_t *w, uint8_t tag);
void   ber_seq_end(ber_w_t *w, size_t mark);
void   ber_put_tl(ber_w_t *w, uint8_t tag, size_t len);
void   ber_put_raw(ber_w_t *w, const void *data, size_t len);
void   ber_put_int(ber_w_t *w, uint8_t tag, int64_t v);
void   ber_put_uint(ber_w_t *w, uint8_t tag, uint64_t v);
void   ber_put_str(ber_w_t *w, uint8_t tag, const void *data, size_t len);
void   ber_put_null(ber_w_t *w, uint8_t tag);
void   ber_put_oid(ber_w_t *w, const snmp_oid_t *oid);
bool   ber_put_val(ber_w_t *w, const snmp_val_t *v);

void   ber_r_init(ber_r_t *r, const uint8_t *p, size_t len);
bool   ber_read_tl(ber_r_t *r, uint8_t *tag, size_t *len);
/* Enter a constructed element: on success *inner spans its content and r is advanced past it. */
bool   ber_enter(ber_r_t *r, uint8_t expect_tag, ber_r_t *inner);
bool   ber_get_int(ber_r_t *r, int64_t *v);
bool   ber_get_str(ber_r_t *r, uint8_t expect_tag, const uint8_t **s, size_t *len);
bool   ber_get_oid(ber_r_t *r, snmp_oid_t *oid);
bool   ber_get_val(ber_r_t *r, snmp_val_t *v);
bool   ber_decode_oid(const uint8_t *p, size_t len, snmp_oid_t *oid);
