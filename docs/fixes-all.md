# Branch fix/all: SNMP security and robustness fixes combined

- **What it is:** `origin/fix/snmp-security` (8623e39) with `origin/fix/robustness` (61e0bb3) merged in (`--no-ff`). Both are based on `main` at `111f0d3`.
- **Details per finding:** [`fixes-fix-snmp-security.md`](fixes-fix-snmp-security.md) and [`fixes-fix-robustness.md`](fixes-fix-robustness.md). This file covers the summary, the merge, the RAM cost of both together and the device test plan.
- **Testing:** build-only and host tests. No board was flashed. Every device check below is still to be run.

## Findings of emu-review.md

Commits are on `fix/snmp-security` (sec) or `fix/robustness` (rob), both in this branch's history, or on this branch itself (all; see [Fixes made on this branch](#fixes-made-on-this-branch-l2-l10)).

| id | finding | status | branch: commit |
|---|---|---|---|
| C1 | lwIP v3 msgAuthenticationParameters stack overflow | fixed: patched `lwip_patched/snmp_msg.c` (also msgUserName, contextName) | sec: 3951ab6 |
| H1 | `peek_request` fails open (`"\x01"` community, ro→rw for v3) | fixed: strict `snmp_peek()` + `SNMP_MSG_REQUEST_CHECK` binding | sec: 00429ac |
| H2 | Unbounded JSON nesting, boot loop | fixed: depth scan before every external parse, tree check in validation | rob: 0c504fa |
| H3 | `/mcp` body without overall deadline (slow loris) | fixed | rob: c142377, 9972ff9 |
| H4 | `send_trap` sysUpTime into an 8-byte stack buffer | fixed: `mib_read*` take the capacity | sec: 8b2e86a |
| H5 | Use-after-free when the MIB rebuild fails after the swap | fixed: view built from the candidate before the swap | sec: 3477e91 |
| H6 | usmUserTable walk overflow (engine ID + user name) | fixed: limits enforced, oversize stored users disabled | sec: 17a8088 |
| M1 | Long blocking work in the MCP task | fixed at the MCP layer (`send_trap` budget, `set_wifi` 15 s) | rob: af3664b, 81826d0 |
| M2 | v3 re-localization under the config lock | fixed: fingerprinted keys, localized in the snmp task outside the lock | sec: 37c8641 |
| M3 | Unbounded JSON-RPC batches, flash-wear storms | fixed: ≤ 20 messages, one flash write per request | rob: 5b847bb |
| M4 | C3 internal RAM not measured under load | partly: `get_status.heap_internal`; **needs device** (load measurement) | rob: 01564c0 |
| M5 | S3 not PSRAM-first | fixed in `sdkconfig.defaults.esp32s3`; **needs device** (soak) | rob: 47b201c |
| M6 | No task stack high-water marks | fixed: `get_status.tasks`; `sys_evt` stack 3072 | rob: 01564c0 |
| M7 | snmpEngineBoots fixed at 1; plaintext v3 passwords | boots fixed (NVS, once per boot); passwords skipped: inform senders need them to localize to each receiver's engine ID | sec: c8f68ec |
| M8 | ifIndex / ifType change across Wi-Fi mode switches | skipped: **needs device** confirmation first; fix suggestions in `fixes-fix-robustness.md` | — |
| M9 | `cfg_lock` held over flash writes and listener restarts | skipped: locking redesign of `config_store.c` / `http_tls.c`, too invasive next to H5 | — |
| L1 | v3 inform acks not authenticated | skipped: deferred (needs HMAC check + decrypt of the ack) | — |
| L2 | Unchecked mbedTLS returns in outbound USM (`usm.c`) | fixed: every return checked, key derivation done in `usm.c` with checked calls, nothing cached on failure, key material wiped | all: 61d140f |
| L3 | Lost updates between MCP edits and SNMP SET | fixed: `cfg_lock` held from copy to commit | rob: d280cea |
| L4 | lwIP refuses authNoPriv for privacy users | skipped: interop, deferred | — |
| L5 | lwIP SNMP size limits | skipped: raise only after the M4 RAM measurement (**needs device**) | — |
| L6 | httpd LRU purge | evaluated, kept (without it 4 idle clients lock MCP out) | rob: — (doc) |
| L7 | No overall send deadline for MCP replies | fixed | rob: e114507 |
| L8 | `set_wifi` hostname not validated | fixed | rob: 6735a4e |
| L9 | OID parsing edge cases | fixed: arcs > 2^32 − 1 and bad first arcs refused, `ber_put_oid` refuses overflow | sec: 308206b |
| L10 | Lazy mutex creation (`usm.c`, `trap_sender.c`) | fixed: both mutexes created in `trap_sender_init()` from `app_main` before any task starts; lazy creation removed | all: `L10:` commit |
| L11 | Hard-coded firmware version | fixed: `tools/fw_version.py` (`git describe`, `dependencies.lock` ignored for `-dirty`) | rob: 515ebe4, ad8392d |
| L12 | Embedded default config may go stale | checked: does not apply (incremental build regenerates it) | rob: — (doc) |
| L13 | Retained `sdkconfig.<env>` | README: delete `sdkconfig.<env>` after changing defaults | rob: e851fba |
| L14 | No regression scripts | host tests (ASan/UBSan) + `test/device/` on both branches | sec: 8623e39; rob: e851fba |
| L16 (lesson) | = M7 boots | see M7 | sec: c8f68ec |
| L17 (lesson) | Socket budget | table + `_Static_assert`; `LWIP_MAX_SOCKETS` 26 (C3) / 28 (S3) | rob: 6f30516 |
| L31 (lesson) | No answer to a SET on a read-only agent | patched defensively in `lwip_patched/snmp_msg.c` (not reachable here) | sec: 9951703 |

## Fixes made on this branch (L2, L10)

Static RAM is unchanged by both (DRAM/DIRAM equal to the fix/all row in the table below on all three envs).

### L2: unchecked mbedTLS returns in `usm.c` (outbound v3 traps and informs)

- **Where (before):** `usm.c:50-56` (cache-index SHA-1: `md_setup/starts/update/finish` unchecked, so an OOM left `h` as uninitialized stack that could hit or fill the key cache), `usm.c:71-73` (lwIP's `snmpv3_password_to_key_md5/sha()` are `void` and ignore every mbedTLS return), `usm.c:92` (`mbedtls_md_hmac` unchecked: 12 bytes of uninitialized stack sent as msgAuthenticationParameters), `usm.c:118` and `:134` (`des_setkey_enc` / `aes_setkey_enc` unchecked).
- **Fix (`src/usm.c`, `src/usm.h`):**
  - `usm_localize()` and `usm_hmac96()` now return `bool`; `usm_encrypt()` already did. On false the output is zeroed (`key`, `out`; `usm_encrypt` wipes `out` so no plaintext or partial ciphertext stays, and sets `*out_len = 0`).
  - Key localization (RFC 3414 A.2) is done in `usm.c` with checked `mbedtls_md_*` calls instead of lwIP's unchecked helpers. Empty passwords (lwIP would divide by zero) and engine IDs over 32 octets are refused.
  - Cache: if the cache-index hash fails, no lookup and no insert. A key is inserted only after the hash and the derivation both succeeded.
  - `mbedtls_md_info_from_type()` NULL is checked (localization and HMAC).
  - Temporary key material is wiped with `mbedtls_platform_zeroize` on every exit: the cache-index hash, the 64-byte password block, the intermediate `Ku`, the full HMAC digest and the DES pre-IV/IV.
  - There is no decrypt path in `usm.c` (outbound only; incoming v3 is lwIP's own USM, and inform acks are not decrypted, see L1).
- **Callers (`src/trap_sender.c`):** `send_one()` fails the receiver with "key localization failed" before anything is built or sent; `build_v3_msg()` returns 0 (and clears the frame) when the HMAC fails, so no frame goes out with a bad digest. The v3 credentials (passwords) and both localized keys in `send_one()` are wiped on every return (GCC `cleanup` attribute).
- **Not changed:** `snmp_agent.c:localize()` (agent-side keys for lwIP, review M2) still calls lwIP's `snmpv3_password_to_key_*()`, outside this finding's scope; it could use the same checked derivation.
- **Host test:** `make -C test/host/snmp usm` (in `all-tests`). `usm.c` is built with ASan/UBSan against IDF's own mbedTLS sources (minimal config) and every mbedTLS function it calls is wrapped (`-Wl,--wrap`) with a fail-the-Nth-call counter. Checks:
  - RFC 3414 A.3.1/A.3.2 key vectors ("maplesyrup") and an independent one-shot reference;
  - a cold localization is 16,400 mbedTLS calls: calls 1–16, every 509th and the last 16 are failed once each (65 points per algorithm, MD5 and SHA). Each must return false with a zero key, and the clean retry must do a full derivation (nothing was cached) and match the reference;
  - a cached key is not served when the cache-index hash fails;
  - HMAC (both calls) and DES/AES (setkey, crypt) failures: false, zeroed output, `*out_len == 0`; the successful ciphertext decrypts to the input.
  - Result: 868 checks, 0 failed.
- **RAM:** static DRAM/DIRAM +0 B on all three envs; image +820 B (C3), +752 B (GEEK), +748 B (Pocket). Stack in `send_one()`/`usm_localize()` about the same (the 64-byte block and `Ku` replace lwIP's 64/72-byte buffer).
- **Device check (later):** `send_trap` to a v3 authPriv receiver (MD5+DES and SHA+AES) still works (`snmptrapd` with the same user), and an inform to `snmptrapd` is acked.

### L10: racy lazy mutex creation

- **Where (before):** `usm.c:45` (`if (!s_lock) s_lock = xSemaphoreCreateMutex();` in `usm_localize`) and `trap_sender.c:765` (`if (!s_send_lock) s_send_lock = ...` in `trap_send`). Two tasks entering at once could each create a mutex, and one would lock a different mutex than the other. The `s_salt` seed in `usm_encrypt()` was lazily initialized the same way, without a lock.
- **Mutexes changed:**
  - `usm.c` `s_lock` (key cache, LRU stamp, privacy salt counter): created by the new `usm_init()`;
  - `trap_sender.c` `s_send_lock` (one `send_trap` at a time): created by the new `trap_sender_init()`, which calls `usm_init()` first.
- **Fix:** `app_main` calls `ESP_ERROR_CHECK(trap_sender_init())` right after `cfg_init()`, before `ui_start()`, `net_start()`, the SNMP agent and the MCP server (the only caller of `trap_send`, via `mcp_tools.c`). A failed creation stops the boot instead of leaving a NULL lock. Both lazy lines are gone; `grep -n 'if (!s_.*lock)' src/` finds nothing.
- **Salt:** the `s_salt` counter is now seeded and incremented under `s_lock`. It is still seeded at first use, so `esp_random()` normally runs with Wi-Fi up (true RNG); seeding at boot would draw it before the RF is on.
- **Other mutexes checked (no change):** `config_store.c` `s_mutex` (`cfg_init`), `http_payload.c` `s_lock` and `http_sim.c` `s_routes_lock` (`http_sim_start`) and `spi_lcd.c` `s_done` (binary semaphore, display init) are all created once in an init function. Note: `http_sim_start()` runs after `mcp_server_start()`, so in principle an MCP config commit that reaches `http_sim_apply()` before it would take a NULL `s_routes_lock`; Wi-Fi association takes seconds, so this is not reachable in practice, and it is not a lazy creation.
- **Host test:** `test_usm` calls `usm_init()` first; its stub mutex aborts on a NULL handle and counts creations (exactly 1 after init and after all tests). 871 checks, 0 failed.
- **RAM:** static +0 B on all envs. Heap: the two mutexes (about 90 B each with heap overhead) are allocated at boot instead of at the first `send_trap`; they were never freed before either. Image +136 B (C3), +96 B (GEEK), +100 B (Pocket); L2 + L10 together +956 / +848 / +848 B.
- **Device check (later):** boot log has no `trap_sender_init` error; two MCP clients calling `send_trap` at the same time both succeed.

## Merge resolutions

`git merge --no-ff origin/fix/robustness` on top of `origin/fix/snmp-security` stopped on one file.

- **`src/config_store.c`:**
  - The only textual conflict was the include block: both `v3_limits.h` (sec H6) and `json_depth.h` (rob H2) are kept.
  - The H2 hunks then merged cleanly into the security side's new structure. Checked by hand:
    - `validate_root(root, view, ...)` (sec H5) starts with `cJSON_IsObject`, then rob's `json_tree_too_deep` check with plain `ERR` (returns false; no view exists yet), well above `mib_build()`.
    - `parse_and_validate(text, view, ...)` keeps the security signature, and rob's `json_too_deep()` scan is its first statement.
    - `cfg_replace()` / `install()` (H5 candidate-view swap) are unchanged from the security branch.
    - `cfg_payload_can_remove()` is rob's version (depth scan before `cJSON_ParseWithOpts`).
- **`src/mcp_tools.c`, `src/CMakeLists.txt`:** merged automatically.
  - rob adds no new `mib_read`/`mib_read_next` call; the four existing calls carry sec's capacity argument (`grep -n mib_read src/*.c`).
  - `src/CMakeLists.txt` has sec's patched `snmp_msg.c` + `SNMP_MSG_REQUEST_CHECK` and rob's `esp_app_format` requirement.
- **Locking:** rob's L3 holds the recursive `cfg_lock` from copy to commit. With sec's M2 no key localization runs under that lock, and with H5 there is one `mib_build` per commit, so L3 does not lengthen lock hold time by a re-key.
- **`sdkconfig.defaults*`:** only rob changed them, so they merged as rob's, by key: `CONFIG_LWIP_MAX_SOCKETS` 26 in `sdkconfig.defaults` (C3) and 28 in `sdkconfig.defaults.esp32s3`; `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE=3072`; the S3 PSRAM keys `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=4096` and `CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y`. The Pocket env loads `sdkconfig.defaults.esp32s3` too, with `CONFIG_SPIRAM_MODE_OCT` on top.
- **README / docs:** only rob changed `README.md`. Both `docs/fixes-fix-*.md` are kept.
- **Follow-up commit on this branch (host tests):**
  - `test/host/snmp/Makefile`: `test_cfg_swap` builds the merged `config_store.c`, which now calls `json_too_deep()`, so it links `src/json_depth.c` (it failed to link without it).
  - `test_cfg_swap.c`: a candidate nested 20 levels deep must be refused by `cfg_replace()` with "nested deeper", and the live tree and view must stay as they were. This checks the merged order in `validate_root()`.

## Static RAM (esp_idf_size; base = main `111f0d3`; every build from freshly generated `sdkconfig.<env>`)

| env | DRAM/DIRAM used, main → fix/all | delta | sec alone | rob alone | left for heap | .bss | .data | image |
|---|---|---|---|---|---|---|---|---|
| esp32c3 (DRAM) | 132,654 → 133,240 | **+586 B** | +80 | +514 | 188,642 → 188,056 | +8 | +208 | +9,224 B |
| esp32s3geek (DIRAM) | 143,863 → 144,543 | +680 B | +72 | +608 | 197,897 → 197,217 | +120 | +192 | +8,204 B |
| esp32s3pocket (DIRAM) | 148,215 → 148,895 | +680 B | +72 | +608 | 193,545 → 192,865 | +120 | +192 | +8,208 B |

- The combined cost is the sum of the two branches (the C3 is 8 B under the sum, from alignment).
- **Runtime (not static):** `sys_evt` takes 768 B more stack from the heap on every env (rob M6), and lwIP has more socket slots, 24 → 26 on the C3 and 24 → 28 on the S3 (rob L17), which only use memory while open.
- **Lower transient heap:** one `mib_build` per config edit instead of two (sec H5).
- **Builds:** all three envs built from deleted `sdkconfig.<env>` files with **0 warnings** (none in the whole log). The generated files have `CONFIG_LWIP_MAX_SOCKETS` 26 (C3) / 28 (S3), `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE=3072` everywhere, and the PSRAM keys on both S3 envs (quad on the GEEK, octal on the Pocket).
- Base figures are the `111f0d3` builds both branches measured (identical in both docs).

## Host tests

| suite | command | result |
|---|---|---|
| security | `make -C test/host/snmp all-tests` | pass: test_peek 35,575 / test_v3_limits 18 / test_oid 19 checks, lwip 34 checks, lwip-unpatched: ASan stack-buffer-overflow (required), cfg 27 checks (23 + 4 merge checks), cfg-unfixed: ASan heap-use-after-free (required), usm 871 checks (L2, L10); 0 failed |
| robustness | `make -C test/host` | pass: json_depth 19, mcp_limits 54 checks, http_sim_path; 0 failed |

`test/host/snmp` writes to `OUT ?= /tmp/emu_snmp_host`, which other worktrees share. Pass `OUT=` to keep it separate.

## Device test plan (when a board is connected)

Flash one env at a time with this branch (`pio run -e <env> -t upload`; `platformio.ini` uploads to `/dev/ttyACM0`, so first make sure that port is the emulator board) after deleting `sdkconfig.<env>`, with the default config. Repeat on the C3 first (least RAM), then the GEEK and the Pocket. Scripts take the device IP (MCP port 8080) and exit non-zero on a failure.

1. **Baseline:** `python3 test/device/m6_health.py <ip>`. Record `firmware` (must be the commit's short hash with no `-dirty`, L11), task stack marks and `heap_internal`. Every task must have ≥ 1 KB free.
2. **H2:** `python3 test/device/h2_json_depth.py <ip>`. Changes nothing.
3. **H3 + L7:** `python3 test/device/h3_l7_slow_client.py <ip>`. Takes about 2 minutes.
4. **M1 + M3:** `python3 test/device/m1_m3_limits.py <ip> [--blackhole <unused-lan-ip>]`. Runs `save_config` once.
5. **C1, H1, H4, H6, M2, L32:** `python3 test/device/malformed.py <ip>`. Only RAM edits, which it undoes.
6. **M7 / L16:** `python3 test/device/malformed.py <ip> --reboot`. `engine_boots` must increase by exactly 1.
7. **Manual checks:**
   - L3: loop `snmpset` on an rw scalar while calling `update_scalar` on another object; the SET values must survive.
   - L8: `set_wifi` with a 40-character or `a b` hostname plus the current SSID and password must be rejected with no change.
   - L17: change both simulator ports at once while MCP has 4 clients; no "could not start" error.
   - M7 replay: replay a captured authenticated v3 SET after a reboot; expect `notInTimeWindow`.
8. **Soak (M4, M5, M6):** `python3 test/device/m6_health.py <ip> --loops 120` during an SNMPv3 authPriv walk, HTTPS GETs, `get_config`, a 5 s button factory reset and USB TLS provisioning. Every task ≥ 1 KB free, largest internal block ≥ 40 KB, no TLS or SNMP errors. On the C3 this is the M4 measurement that L5 waits for.
9. **M8 (confirm):** switch Wi-Fi STA → AP → APSTA with `set_wifi` and walk `ifTable` after each; note whether ifIndex/ifType change.

## Before merging to main

- L2 and L10 are fixed on this branch. L1, L4, L5, M8, M9 and the M7 password storage are deferred, with reasons above.
- M5 (PSRAM-first) and the `sys_evt` stack change are configuration changes that only a soak on hardware can confirm.
- Every build rewrites the tracked `dependencies.lock` for its target. It is not committed here; ignoring it or keeping one per target is still open.
