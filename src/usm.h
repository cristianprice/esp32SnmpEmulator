#pragma once
/* SNMPv3 USM primitives for outgoing traps/informs (RFC 3414, RFC 3826).
 * Incoming requests are handled by lwIP's own USM implementation.
 * Every function that returns bool checks every mbedTLS return value: on false the outputs
 * are zeroed, temporary key material is wiped and nothing is cached. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

enum { USM_AUTH_NONE = 0, USM_AUTH_MD5 = 1, USM_AUTH_SHA = 2 };
enum { USM_PRIV_NONE = 0, USM_PRIV_DES = 1, USM_PRIV_AES = 2 };

#define USM_AUTH_PARAM_LEN 12
#define USM_SALT_LEN       8
#define USM_ENGINE_ID_MAX  32   /* RFC 3411 SnmpEngineID: 5..32 octets */

/* Creates the cache/salt lock. Call once at boot, before any task that sends traps starts
 * (trap_sender_init() does). False when out of memory. */
bool usm_init(void);

int  usm_auth_from_name(const char *s);     /* "md5" | "sha" | "none"; -1 = invalid */
int  usm_priv_from_name(const char *s);     /* "des" | "aes" | "aes128" | "none"; -1 = invalid */

/* Password -> key localized to engine_id (RFC 3414 A.2). Results are cached in RAM
 * (localization costs ~0.5 s per key on the C3). key must hold 20 bytes.
 * USM_AUTH_NONE gives a zero key and true. False (key zeroed) on an empty password, an
 * engine ID over USM_ENGINE_ID_MAX or any mbedTLS failure. */
bool usm_localize(int auth, const char *pass, const uint8_t *engine_id, size_t elen, uint8_t key[20]);

/* HMAC-MD5-96 / HMAC-SHA-96 over msg. False (out zeroed) on an mbedTLS failure. */
bool usm_hmac96(int auth, const uint8_t key[20], const uint8_t *msg, size_t len, uint8_t out[USM_AUTH_PARAM_LEN]);

/* Encrypt a scoped PDU. out must have room for len + 8 bytes (DES padding).
 * salt receives msgPrivacyParameters. False (out wiped, *out_len 0) on an mbedTLS failure. */
bool usm_encrypt(int priv, const uint8_t priv_key[20], uint32_t boots, uint32_t etime,
                 const uint8_t *in, size_t len, uint8_t *out, size_t *out_len, uint8_t salt[USM_SALT_LEN]);
