/* SNMPv3 user name limits (review H6), see v3_limits.h. */
#include <stdio.h>
#include <string.h>
#include "v3_limits.h"

static const cJSON *v3_of(const cJSON *root)
{
    return cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "agent"), "v3");
}

size_t v3_engine_id_len(const cJSON *v3)
{
    /* same rule as build_engine_id() in snmp_agent.c: 10+ hex digits are used as given */
    const cJSON *e = cJSON_GetObjectItemCaseSensitive(v3, "engine_id");
    size_t l = cJSON_IsString(e) ? strlen(e->valuestring) : 0;
    return l >= 10 ? l / 2 : V3_DEFAULT_ENGINE_LEN;
}

bool v3_user_fits(size_t engine_id_len, const char *name)
{
    size_t l = name ? strlen(name) : 0;
    return l <= V3_NAME_MAX && engine_id_len + l <= V3_ENGINE_ID_NAME_MAX;
}

static const cJSON *find_user(const cJSON *users, const char *name)
{
    const cJSON *u;
    cJSON_ArrayForEach(u, users) {
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(u, "name");
        if (cJSON_IsString(nm) && !strcmp(nm->valuestring, name)) return u;
    }
    return NULL;
}

bool v3_check_user_limits(const cJSON *candidate, const cJSON *current, char *err, size_t n)
{
    const cJSON *nv3 = v3_of(candidate), *ov3 = v3_of(current);
    size_t elen = v3_engine_id_len(nv3);
    bool same_engine = current && elen == v3_engine_id_len(ov3);
    const cJSON *users = cJSON_GetObjectItemCaseSensitive(nv3, "users");
    const cJSON *old_users = cJSON_GetObjectItemCaseSensitive(ov3, "users");
    int i = 0;
    const cJSON *u;
    cJSON_ArrayForEach(u, users) {
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(u, "name");
        const char *name = cJSON_IsString(nm) ? nm->valuestring : "";
        if (!v3_user_fits(elen, name)) {
            const cJSON *old = find_user(old_users, name);
            if (!(same_engine && old && cJSON_Compare(old, u, true))) {
                size_t max = elen >= V3_ENGINE_ID_NAME_MAX ? 0 : V3_ENGINE_ID_NAME_MAX - elen;
                if (max > V3_NAME_MAX) max = V3_NAME_MAX;
                snprintf(err, n,
                         "agent.v3.users[%d].name: '%s' has %u chars; with the %u-byte engine ID at most %u are allowed "
                         "(engine ID + user name <= %d bytes)%s",
                         i, name, (unsigned)strlen(name), (unsigned)elen, (unsigned)max, V3_ENGINE_ID_NAME_MAX,
                         old && !same_engine ? "; shorten the user name or the engine ID" : "");
                return false;
            }
        }
        i++;
    }
    return true;
}
