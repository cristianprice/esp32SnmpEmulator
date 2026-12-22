# Fixes on `fix/robustness`

- **Base:** `main` at `111f0d3`.
- **Scope:** the robustness findings of `emu-review.md` and lessons 1–4, 6, 9–12, 14, 17, 18 and 22–24 of `LESSONS_LEARNED.md`. The SNMP-protocol security findings (C1, H1, H4, H5, H6, M2, M7) are on `fix/snmp-security`.
- **Testing:** everything was built and host-tested only. No board was flashed, so every on-device check below is still to be run (scripts in `test/device/`).
- **Line numbers** refer to the files on this branch.

## Summary

| id | finding | status |
|---|---|---|
| H2 | Unbounded JSON nesting (lesson 1) | fixed: depth scan before every external parse, tree check in `cfg_validate` |
| H3 | `/mcp` body without an overall deadline (lesson 3) | fixed |
| M1 | Long blocking in the MCP task (lesson 4) | fixed at the MCP layer: `send_trap` budget of 20 s, `set_wifi` waits at most 15 s |
| M3 | Unbounded batches, flash-wear storms (lesson 6) | fixed: batch of at most 20 messages, one flash-writing tool per request, `save_config` without changes is a no-op, unchanged hostname not rewritten |
| L7 | No overall send deadline (lesson 2) | fixed |
| M6 | Stack high-water marks (lesson 12) | fixed: `get_status.tasks`; `sys_evt` stack 3072 |
| M4 (part) | Internal RAM not visible (lesson 9) | `get_status.heap_internal` added; load measurement still open |
| M5 | PSRAM-first on S3 (lesson 10) | fixed in `sdkconfig.defaults.esp32s3` (needs a soak) |
| L17 | Socket budget (lesson 17) | table + `_Static_assert`; `LWIP_MAX_SOCKETS` 26 (C3) / 28 (S3) |
| L11 | Version label stale (lesson 22) | fixed: `tools/fw_version.py` |
| L12 | Embedded config stale (lesson 23) | checked: does not apply on this platform |
| L13 | Retained `sdkconfig.<env>` (lesson 24) | README tells users to delete it |
| L8 | `set_wifi` hostname not validated | fixed |
| L3 | Lost updates between MCP edits and SNMP SET | fixed: config edit tools hold `cfg_lock` from copy to commit |
| L6 | httpd LRU purge (lesson 18) | evaluated, kept (see below) |
| L14 | No regression scripts (lesson 27) | `test/host` (ASan/UBSan) and `test/device` added for this branch's findings |

## Fixes

### H2: JSON nesting depth (lesson 1)

- **Where:**
  - `src/json_depth.c`, ported from SimStation (58311b7):
    - `json_too_deep()` is a linear scan that ignores brackets inside strings and escaped quotes.
    - `json_tree_too_deep()` is a bounded tree check.
    - `JSON_MAX_DEPTH` is 16. The deepest legitimate config is about 7 levels, and an MCP request adds 4.
  - `src/mcp_server.c:204`: the body is scanned before `cJSON_Parse`. Too deep → HTTP 200 with `-32700`.
  - `src/config_store.c:307` (`parse_and_validate`): the saved file and the built-in defaults are scanned before parsing.
    - On failure `cfg_init` falls back to the built-in defaults, so there is no boot loop.
    - `save_config` can then overwrite the file (see M3).
  - `src/config_store.c:557` (`cfg_payload_can_remove`): the saved file is scanned before parsing.
  - `src/config_store.c:222` (`cfg_validate`): a candidate tree deeper than 16 is rejected. Whatever can be installed (and so saved) can be loaded at boot.
    - Nested patches stay within 16: a 16-level request leaves at most 13 levels for a patch, including the section.
- **Test:** `test/host/test_json_depth.c`:
  - 16 levels pass and 17 fail, for both arrays and objects.
  - 2000 `[` fails.
  - Strings, escapes and leading `]` are handled.
  - The text scan and the tree check agree.
  - `data/config.json` and a deep legitimate request pass.
- **Device check:** `test/device/h2_json_depth.py`:
  - 2000 `[` → `-32700`.
  - A 20-level `update_config` is refused.
  - 16 levels parse, 17 do not.
  - No reset.

### H3: body receive deadline (lesson 3)

- **Where:** `src/mcp_server.c:196` calls `mcp_recv_body()` (`src/mcp_limits.c`).
  - Socket timeouts are retried only until `now + 30 s + 1 s per 2 KB`, which is 38 s for the 16 KB maximum. The deadline is checked before every receive, so trickling bytes does not extend it.
  - On deadline the handler returns `ESP_FAIL`, and httpd closes the socket.
  - Worst-case hold: deadline plus one 10 s `recv_wait_timeout`.
  - Any other receive error or a closed peer ends the loop at once. The timeout sentinel is `-1000`, distinct from `HTTPD_SOCK_ERR_FAIL` (-1). The first version used -1 and would have spun until the deadline on a reset socket; that was fixed in a follow-up commit.
- **Test:** `test/host/test_mcp_limits.c` with a simulated clock and socket:
  - A silent peer and a peer sending 1 byte per 9 s are cut off within deadline + one timeout.
  - A reset peer (-1) ends the loop after one call.
  - Normal, empty and closed bodies behave.
- **Device check:** `test/device/h3_l7_slow_client.py`. A `get_status` sent during a silent 16000-byte body must answer within about 53 s, and the silent socket must be closed.

### L7: response send deadline (lesson 2)

- **Where:** `src/mcp_server.c:149-173`. `send_json` installs a session send override (`deadline_send`) with a deadline of 30 s + 1 s per 2 KB of the response.
  - Once the deadline has passed, send fails, and httpd closes the connection.
  - The deadline is reset to "none" after each response, so httpd's own error replies are unchanged.
- **Test:** build only. There is **no host test** for this one: the override API is IDF's (`httpd_sess_set_send_override`).
- **Device check:** `test/device/h3_l7_slow_client.py`, L7 part.
  - The client requests `walk` with max 200, a reply of about 32 KB, larger than lwIP's 5760-byte TCP send buffer. A small reply would complete without the fix.
  - It reads with `SO_RCVBUF` 256 at 1 B/s.
  - A `get_status` must be answered after the deadline, and the device must cut the reader off before the full `Content-Length`.

### M1: long work in the MCP task (lesson 4)

- **Where:**
  - `src/mcp_tools.c:945` (`t_send_trap`) refuses a call when `mcp_trap_budget_ms()` (`src/mcp_limits.c`) exceeds 20 s. The error gives the computed figure.
  - The estimate mirrors `trap_sender.c`:
    - defaults: `timeout_ms` 1500, `retries` 2;
    - informs: `retries + 1` waits;
    - v3 informs: plus (retries + 1) discovery waits and one resync;
    - 100 ms pacing per datagram;
    - 1 s of key localization per v3 receiver;
    - 2 s per `.local` name;
    - 10 s per DNS name. Only a dotted quad with every octet 0–255 counts as an IP literal; `999.1.1.1` goes to `getaddrinfo`, so it is charged as a DNS name.
  - lwIP's real DNS worst case is 7 s per configured server, so with two dead servers one name can take 14 s. The estimate is a deliberate compromise, so that a single DNS name is still usable.
  - The README example (a v2c trap plus a v3 inform to `nms.local`) is about 14 s and runs.
  - `src/mcp_tools.c:1086`: `set_wifi` `wait_s` is capped at 15 s (schema maximum 15, was 60).
  - `trap_sender.c` is not touched; it belongs to the security branch.
- **Test:** `test/host/test_mcp_limits.c`:
  - the README example;
  - 50 × 6 × 10 s, refused;
  - literal, mDNS and DNS hosts;
  - v3 inform arithmetic;
  - invalid arguments, left to `trap_send`.
- **Device check:** `test/device/m1_m3_limits.py [--blackhole <ip>]`.
- **Follow-up:** a job-based `send_trap` (worker task plus `get_trap_job`, as in SimStation `sa_trap.c`) for fan-outs that need more than 20 s.

### M3: batches and flash writes (lesson 6)

- **Where:**
  - `src/mcp_server.c:219`: a batch that is empty or has more than 20 messages gets one `-32600` before anything runs (`mcp_batch_check`).
  - `src/mcp_tools.c:1280`: tools that write flash have `flash = true`:
    - `save_config`, `set_wifi`, `generate_http_tls`, `finish_http_payload` and `remove_http_payload`;
    - only the first such call in an HTTP request runs (`mcp_tools_request_begin` resets the count);
    - later ones get a tool error.
    - Payload `begin`/`append`/`abort` are not gated: an upload is bounded by the body size and one active upload.
  - `src/mcp_tools.c:471`: `save_config` does not rewrite the file when there are no unsaved changes and the source is `flash`. A device on built-in defaults always writes, so a rejected file can be replaced.
  - `src/net.c:441`: the hostname is written to NVS only when it changed.
- **Test:** `test/host/test_mcp_limits.c`: batch sizes 0/1/20/21, and a 16 KB body holding about 190 `save_config` calls.
- **Device check:** `test/device/m1_m3_limits.py`:
  - 21 → `-32600`;
  - 20 runs;
  - `[save_config, save_config]` runs the first and refuses the second.

### M6 / M4 (part): stack marks and internal heap (lessons 12, 9)

- **Where:**
  - `src/sys_health.c`: `get_status.tasks` lists `stack_free_min` (bytes) for:
    - the MCP httpd task (current task);
    - `sys_evt`, `tiT`, `esp_timer`, `wifi`, `mdns`, `snmp`, `net`, `ui` and `http_retire` (looked up by name, all long-lived);
    - each entry has `low: true` under 1 KB.
  - `get_status.heap_internal` shows internal `free`, `min_free` and `largest_block`.
  - `sdkconfig.defaults`: `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE=3072`, up from 2304. This costs 768 B of heap at runtime on every env and does not change static RAM.
- **Not done:**
  - Moving factory reset off the `ui` task. The marks now show whether it is needed.
  - The M4 load measurement itself.
- **Device check:** `test/device/m6_health.py --loops N` during an SNMPv3 walk, HTTPS GETs, `get_config`, a 5 s button reset and USB TLS provisioning. Every task must have ≥ 1 KB free, and the largest internal block must be ≥ 40 KB.

### M5: PSRAM-first on S3 (lesson 10)

- **Where:** `sdkconfig.defaults.esp32s3` (both S3 envs; never the C3):
  - `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=4096`;
  - `CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y`.
  - Task stacks stay internal.
  - `EXT_RAM_BSS_ATTR` / `SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY` were not added: they need a throughput check.
- **Device check:** this needs a 10-minute SNMPv3 authPriv + HTTPS + `get_config` soak (`m6_health.py --loops 120`) before release. Internal `min_free` should rise with no TLS or SNMP errors.

### L17: socket budget (lesson 17)

- **Where:** `src/socket_budget.h`. Each httpd instance uses 3 internal sockets plus its clients, and both generations of simulator listeners exist during a port change. The worst case is:

| user | C3 | S3 |
|---|---|---|
| MCP server (3 + 4) | 7 | 7 |
| HTTP simulator (3 + clients) | 4 | 5 |
| HTTPS simulator (3 + 1) | 4 | 4 |
| staged HTTP + HTTPS during a port change | 8 | 9 |
| `send_trap` UDP socket | 1 | 1 |
| SNMP agent netconn | 1 | 1 |
| **total** | **25** | **27** |

  - The total was above the previous 24.
  - `CONFIG_LWIP_MAX_SOCKETS` is now 26 (C3) and 28 (S3), and a `_Static_assert` keeps the table in step.
  - `mcp_server.c` and `http_sim.c` take `max_open_sockets` from the header.
  - mDNS, DNS and DHCP use raw PCBs.
  - UDP PCBs: `CONFIG_LWIP_MAX_UDP_PCBS` is 16 (checked in the generated sdkconfig). The users are SNMP 1, trap 1, the 5 httpd control sockets plus transient senders, mDNS, DNS, and the DHCP client and server. That is about 12 in steady state; this count is an estimate, not a measurement.
- **Device check:** change both simulator ports at once while MCP has 4 clients, and confirm there is no "could not start" error.

### L11 / L12 / L13: build hygiene (lessons 22–24)

- **L11:** `tools/fw_version.py` runs as a pre-script for every env.
  - It writes `git describe --always --tags --dirty` to `.pio/fw_version.txt`. That file is in the ignored build tree, so `.gitignore` is not touched.
  - It touches `CMakeLists.txt` on change, which forces a reconfigure. Expect a full rebuild after every commit.
  - The root `CMakeLists.txt` sets `PROJECT_VER` from that file.
  - `serverInfo.version` and `get_status.firmware` use `esp_app_get_description()->version`.
  - `-dirty` is appended only for tracked changes other than `dependencies.lock`, which every build rewrites with its target. Without that exclusion, a clean commit built after an S3 env was labelled `-dirty`; that was fixed in a follow-up commit.
  - Verified: the C3 image contained `47b201c-dirty` while uncommitted edits existed. All three final images carry the clean hash (see below).
- **L12:** checked and does not apply. After editing `data/config.json`, an incremental `pio run -e esp32c3` regenerated `config.json.S` and its object (13:53 → 14:00).
- **L13:** the README now says to delete `sdkconfig.<env>` after changing `sdkconfig.defaults*`, and the old hand-edit advice is gone. All builds on this branch ran from regenerated `sdkconfig.<env>` files.

### L8: hostname validation

- **Where:** `src/net.c:406`, `valid_hostname`. It allows 1–32 letters, digits or `-`, with no leading or trailing `-`, and is checked before any NVS write. This fixes the silent revert at the next boot.
- **Device check:** `set_wifi` with a 40-character or `a b` hostname plus the *current* SSID and password must be rejected without any change.

### L3: lost updates between MCP edits and SNMP SET

- **Where:** `src/mcp_tools.c:1283`. Tools with `cfg_tx` hold the recursive `cfg_lock` from `copy_root()` to `commit()`:
  - `update_config`;
  - scalar, table and row edits;
  - `restore_mib2`;
  - community and v3 user edits.
- **Effect:** an SNMP SET waits instead of being reverted.
- **Excluded:** `set_value` and `override_mib2`, which walk live MIB-II, and `send_trap` and `set_wifi`, which block.
- **Device check:** loop `snmpset` on an rw scalar while calling `update_scalar` on another object, then check that the SET values survive.

### L6: httpd LRU purge (lesson 18), kept

- **Kept:** `lru_purge_enable` stays on.
- **Why:**
  - This project has no async handlers, so every session the server loop sees is idle between requests.
  - IDF 5.5 closes the least recently used session through the control socket and then accepts.
  - Without LRU, 4 idle TCP connections would lock MCP out for good, because httpd has no idle timeout.
  - SimStation also kept LRU.

## Skipped or left to the security branch

| item | reason |
|---|---|
| M8 / lesson 14, ifTable renumbering | Code in `snmp_agent.c:424-440` (security branch). Suggested fix: re-run `netif_init_cb` from the Wi-Fi/IP start handlers, or a role-keyed proxy ifTable as in SimStation. |
| M9, `cfg_lock` held over flash writes and listener restarts | `config_store.c` / `http_tls.c` locking redesign; too invasive next to the security branch's `config_store.c` changes. |
| `s_send_lock` taken with `portMAX_DELAY` (`trap_sender.c:758`) | Security branch file. Its only caller is the MCP task, so it never contends. A 2 s bounded take is suggested. |
| L10, lazy mutex creation (`usm.c`, `trap_sender.c`) | Security branch files. |
| L1, L2, L4, L5, L9 | SNMP / USM / BER code (security branch). |
| H2 extra: reject unknown keys in `cfg_validate` | The depth check already prevents the crash. Rejecting unknown keys would break saved configs with extra fields. |
| M4 rest: C3 `MBEDTLS_DYNAMIC_BUFFER`, streaming `get_config`, 16 KB C3 config limit | Need on-device memory measurements first (now possible through `heap_internal`). |
| Factory reset off the `ui` task | Wait for the `ui` high-water mark from `m6_health.py`. |

## Static RAM (esp_idf_size; base = `111f0d3`, both builds from freshly generated `sdkconfig.<env>`)

| env | DRAM/DIRAM used, base → branch | delta | left for heap | .bss | .data | IRAM .text |
|---|---|---|---|---|---|---|
| esp32c3 | 132,654 → 133,168 | **+514 B** | 188,642 → 188,128 | +128 | +16 | +370 |
| esp32s3geek | 143,863 → 144,471 | +608 B | 197,897 → 197,289 | +240 | 0 | +368 |
| esp32s3pocket | 148,215 → 148,823 | +608 B | 193,545 → 192,937 | +240 | 0 | +368 |

**Full cost on the C3:**
- +514 B static;
- +768 B heap at runtime for the `sys_evt` stack;
- two more lwIP socket slots, which only use memory while open.

- **Static RAM:** most of the `.bss` growth is the two to four extra lwIP socket slots (L17). The rest are a few new statics.
- **Runtime (not static):** `sys_evt` gets 768 B more stack from the heap on every env (M6).
- **S3 envs:** most internal allocations above 4 KB and the mbedTLS buffers now come from PSRAM (M5), so internal heap headroom under load should rise. That still has to be measured.
- **Flash:** the image grows by about 4.3 KB (C3) and 4.0 KB (S3).
- **Build:** all three envs build with **0 warnings**.
- **Version label (L11):** the final C3, GEEK and Pocket images (built in that order from commit `ad8392d`) all carry `ad8392d` with no `-dirty` suffix, although the builds rewrote the tracked `dependencies.lock`.
  - `dependencies.lock` being rewritten per target is a pre-existing repo quirk. Possible fixes: ignore the file, or keep one per target. The user decides.

## Merge notes

- **`src/config_store.c` (security branch file):** this branch adds three small hunks, each marked `fix/robustness H2`, plus one `#include "json_depth.h"`:
  - in `cfg_validate`: the first check after "config must be a JSON object";
  - in `parse_and_validate`: before `cJSON_ParseWithOpts`;
  - in `cfg_payload_can_remove`: the `saved = ...` line.
  - Keep them when merging next to the security branch's `validate_v3` / engine-boots changes.
- **No other security-branch files are touched:** `snmp_agent.c`, `usm.c`, `ber.c`, `trap_sender.c`, `mib*.c` and lwIP are unchanged.
- **Shared files:**
  - `sdkconfig.defaults` changes `CONFIG_LWIP_MAX_SOCKETS` (24 → 26) and adds `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE`.
  - `sdkconfig.defaults.esp32s3` adds the PSRAM keys and `CONFIG_LWIP_MAX_SOCKETS=28`.
  - If the security branch also edits these files, merge by key.
- **After merging:** delete `sdkconfig.<env>` before building (lesson 24).
- **`.gitignore` is not touched:** the user's main tree has an uncommitted change there. The version file lives in `.pio/`, and the host-test build dir has its own `test/host/.gitignore`.
- **`src/CMakeLists.txt`:** this branch adds `esp_app_format` to REQUIRES. The security branch will probably edit the lwIP source list in the same file, and both changes merge cleanly unless they touch the same line.
