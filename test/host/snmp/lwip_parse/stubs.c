/* Stubs (from SimStation) for the host build of lwIP's SNMP message parser: an empty MIB, an empty USM user
 * list and a transport that only counts replies. */
#include <stdlib.h>
#include <string.h>
#include "lwip/apps/snmp.h"
#include "lwip/apps/snmp_core.h"
#include "lwip/apps/snmpv3.h"
#include "snmp_core_priv.h"
#include "snmpv3_priv.h"
#include "snmp_msg.h"

struct snmp_statistics snmp_stats;   /* defined in snmp_core.c on the device */
int g_stub_get_user_calls, g_stub_sends;
const char *g_stub_engine_id = "";
u8_t g_stub_engine_id_len;
const char *g_stub_user = "user";   /* the one noAuthNoPriv user */

unsigned int lwip_port_rand(void) { return (unsigned int)random(); }

/* transport */
err_t snmp_sendto(void *handle, struct pbuf *p, const ip_addr_t *dst, u16_t port)
{
    (void)handle;
    (void)p;
    (void)dst;
    (void)port;
    g_stub_sends++;
    return ERR_OK;
}

u8_t snmp_get_local_ip_for_dst(void *handle, const ip_addr_t *dst, ip_addr_t *result)
{
    (void)handle;
    (void)dst;
    ip_addr_set_zero(result);
    return 1;
}

void snmp_authfail_trap(void) {}

/* USM: one engine ID, no users */
void snmpv3_get_engine_id(const char **id, u8_t *len)
{
    *id = g_stub_engine_id;
    *len = g_stub_engine_id_len;
}
u32_t snmpv3_get_engine_boots(void) { return 1; }
u32_t snmpv3_get_engine_time(void) { return 1; }
s32_t snmpv3_get_engine_boots_internal(void) { return 1; }
s32_t snmpv3_get_engine_time_internal(void) { return 1; }

err_t snmpv3_get_user(const char *username, snmpv3_auth_algo_t *auth_algo, u8_t *auth_key,
                      snmpv3_priv_algo_t *priv_algo, u8_t *priv_key)
{
    (void)auth_key;
    (void)priv_key;
    g_stub_get_user_calls++;
    if (strcmp(username, g_stub_user)) {
        return ERR_VAL;
    }
    if (auth_algo) {
        *auth_algo = SNMP_V3_AUTH_ALGO_INVAL;
    }
    if (priv_algo) {
        *priv_algo = SNMP_V3_PRIV_ALGO_INVAL;
    }
    return ERR_OK;
}

/* MIB: nothing exists */
u8_t snmp_get_node_instance_from_oid(const u32_t *oid, u8_t oid_len, struct snmp_node_instance *node_instance)
{
    (void)oid;
    (void)oid_len;
    (void)node_instance;
    return SNMP_ERR_NOSUCHOBJECT;
}

u8_t snmp_get_next_node_instance_from_oid(const u32_t *oid, u8_t oid_len, snmp_validate_node_instance_method validate_node_instance_method,
                                          void *validate_node_instance_arg, struct snmp_obj_id *node_oid, struct snmp_node_instance *node_instance)
{
    (void)oid;
    (void)oid_len;
    (void)validate_node_instance_method;
    (void)validate_node_instance_arg;
    (void)node_oid;
    (void)node_instance;
    return SNMP_ERR_ENDOFMIBVIEW;
}

void snmp_oid_assign(struct snmp_obj_id *target, const u32_t *oid, u8_t oid_len)
{
    if (oid_len > SNMP_MAX_OBJ_ID_LEN) {
        abort();
    }
    target->len = oid_len;
    if (oid_len) {
        memcpy(target->id, oid, oid_len * sizeof(u32_t));
    }
}
