/* review H6: engine ID + user name <= 30 bytes, names <= 31 (src/v3_limits.c), ASan/UBSan. */
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "v3_limits.h"

static int s_fail, s_checks;
#define CHECK(c)                                                                     \
    do {                                                                             \
        s_checks++;                                                                  \
        if (!(c)) {                                                                  \
            s_fail++;                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

static const char NAME19[] = "abcdefghijklmnopqrs";
static const char NAME20[] = "abcdefghijklmnopqrst";
static const char EID12[] = "800001869f03112233445566";            /* 12 bytes */
static const char EID32[] = "800001869f031122334455667788990011223344556677889900112233445566"; /* 32 bytes */

/* {"agent":{"v3":{"engine_id":eid,"users":[{"name":n1,"auth":"none"}, ...]}}} */
static cJSON *cfg(const char *eid, const char *n1, const char *n2)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *v3 = cJSON_AddObjectToObject(cJSON_AddObjectToObject(root, "agent"), "v3");
    if (eid) cJSON_AddStringToObject(v3, "engine_id", eid);
    cJSON *users = cJSON_AddArrayToObject(v3, "users");
    const char *names[2] = { n1, n2 };
    for (int i = 0; i < 2; i++) {
        if (!names[i]) continue;
        cJSON *u = cJSON_CreateObject();
        cJSON_AddStringToObject(u, "name", names[i]);
        cJSON_AddStringToObject(u, "auth", "none");
        cJSON_AddItemToArray(users, u);
    }
    return root;
}

static bool check(cJSON *cand, cJSON *cur)
{
    char err[200] = "";
    bool ok = v3_check_user_limits(cand, cur, err, sizeof(err));
    if (!ok) printf("  refused: %s\n", err);
    cJSON_Delete(cand);
    cJSON_Delete(cur);
    return ok;
}

int main(void)
{
    /* default MAC engine ID (11 bytes): 19 fits, 20 does not */
    CHECK(v3_user_fits(11, NAME19));
    CHECK(!v3_user_fits(11, NAME20));
    CHECK(!v3_user_fits(0, "abcdefghijklmnopqrstuvwxyz012345"));   /* 32 > 31 even without engine ID */
    CHECK(v3_user_fits(0, "abcdefghijklmnopqrstuvwxyz0123"));       /* 30 */
    CHECK(!v3_user_fits(32, "a"));
    CHECK(v3_engine_id_len(NULL) == 11);
    cJSON *c = cfg(EID12, NULL, NULL);
    CHECK(v3_engine_id_len(cJSON_GetObjectItem(cJSON_GetObjectItem(c, "agent"), "v3")) == 12);
    cJSON_Delete(c);
    c = cfg("", NULL, NULL);
    CHECK(v3_engine_id_len(cJSON_GetObjectItem(cJSON_GetObjectItem(c, "agent"), "v3")) == 11);
    cJSON_Delete(c);

    /* add: 11 + 19 passes, 11 + 20 fails, any user with a 32-byte engine ID fails */
    CHECK(check(cfg(NULL, NAME19, NULL), cfg(NULL, NULL, NULL)));
    CHECK(!check(cfg(NULL, NAME20, NULL), cfg(NULL, NULL, NULL)));
    CHECK(!check(cfg(EID32, "a", NULL), cfg(EID32, NULL, NULL)));
    CHECK(check(cfg(EID32, NULL, NULL), cfg(NULL, NULL, NULL)));   /* no users: any engine ID */
    CHECK(!check(cfg(NULL, NAME20, NULL), NULL));                  /* no current config */

    /* engine ID change: 12 bytes makes the 19-char user too long -> refused */
    CHECK(!check(cfg(EID12, NAME19, NULL), cfg(NULL, NAME19, NULL)));
    CHECK(check(cfg(EID12, "abcdefghijklmnopqr", NULL), cfg(NULL, "abcdefghijklmnopqr", NULL)));

    /* a stored user that does not fit stays (disabled) while unrelated edits go through ... */
    CHECK(check(cfg(NULL, NAME20, "bob"), cfg(NULL, NAME20, NULL)));
    /* ... but changing it, or changing the engine ID length, is refused */
    cJSON *cand = cfg(NULL, NAME20, NULL);
    cJSON_AddStringToObject(cJSON_GetArrayItem(cJSON_GetObjectItem(cJSON_GetObjectItem(cJSON_GetObjectItem(cand, "agent"), "v3"), "users"), 0),
                            "access", "rw");
    CHECK(!check(cand, cfg(NULL, NAME20, NULL)));
    CHECK(!check(cfg(EID12, NAME20, NULL), cfg(NULL, NAME20, NULL)));

    printf("test_v3_limits: %d checks, %d failed\n", s_checks, s_fail);
    return s_fail ? 1 : 0;
}
