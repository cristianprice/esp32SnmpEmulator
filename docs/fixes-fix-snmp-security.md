# Branch fix/snmp-security: SNMP security and correctness fixes

- **Base:** `main` at `111f0d3`. One commit per finding; the title starts with the finding ID.
- **Inputs:** the review `emu-review.md` (C1, H1, H4, H5, H6, M2, M7) and the SimStation lessons 16 and 28 to 32. The fixes port SimStation's `lwip_patched/`, `sa_peek.c` and the `SNMP_MSG_REQUEST_CHECK` hook, adapted to the emulator (v1, configurable communities, per-user rw).
- **Testing:** build-only and host tests. No board was flashed, and `/dev/ttyACM0` was not used. `test/device/malformed.py` holds the device checks for later.

Line numbers refer to this branch.

## Host tests

Run them with `cd test/host/snmp && make all-tests`. All tests use gcc with ASan and UBSan, on a Linux host with the PlatformIO ESP-IDF package installed.

| target | what it runs | result |
|---|---|---|
| `test` | `test_peek` (malformed-frame corpus through the pre-parse), `test_v3_limits`, `test_oid` | 35,575 + 18 + 19 checks, 0 failed |
| `lwip` | the patched `lwip_patched/snmp_msg.c` with `snmp_asn1.c`, `snmp_pbuf_stream.c` and `pbuf.c`, frames through `snmp_receive()`, plus the request-check hook and a 200,000-frame differential fuzz against `snmp_peek()` | 34 checks, 0 failed; 71,278 mutated frames accepted by the pre-parse, 0 lwIP disagreements |
| `lwip-unpatched` | the same frames against the IDF `snmp_msg.c` | ASan reports `stack-buffer-overflow` (required) |
| `cfg` | `config_store.c` and `mib.c` (allocation failures injected), `mib_value.c`, `ber.c` and lwIP `snmp_core.c` with IDF stubs | 23 checks, 0 failed |
| `cfg-unfixed` | the same test against `config_store.c`/`mib.c` from `111f0d3` | ASan reports `heap-use-after-free` (required) |

## Findings

### C1. lwIP v3 msgAuthenticationParameters stack overflow, and the other header fields: fixed

- **Where:**
  - `lwip_patched/snmp_msg.c:979-986`: msgAuthenticationParameters.
  - `:956-960`: msgUserName.
  - `:1185-1188`: contextName.
  - `src/CMakeLists.txt` builds this file instead of `${LWIP_SNMP_DIR}/snmp_msg.c`.
- **Fix:** a patched copy of the IDF 5.5.6 file, with every change marked `PATCH` and the upstream licence kept.
  - msgAuthenticationParameters: the length is checked and the copy is capped at 12 bytes, so a longer value is a parse error.
  - msgUserName is capped at 31 bytes. A 32-byte name had no NUL, so every `strcmp` on it over-read.
  - contextName is capped at the size of its own field.
- **Not vendored: `snmp_core.c`.** Its GETNEXT-past-end hang needs a MIB whose base OID has one arc.
  - The emulator's MIBs start at `enterprise_oid`, which is at least 5 arcs (`mib.c` checks this), at `1.3.6.1.2.1` (the MIB-II proxy) and at `1.3.6.1.6.3.x`.
  - The one way to reach it was the enterprise MIB's initial `base_oid_len = 0` before the first view was installed. H5 now starts it at `1.3.6.1.4.1.99999`.
- **Tests:** `make lwip` and `make lwip-unpatched`.
  - Auth params of 13, 1,000 and 1,400 bytes, privacy params of 9, an engine ID of 33, a user name of 32 and a contextName of 33 are all parse errors.
  - All fields at their maximum still parse.
  - The unpatched file makes ASan abort.
- **Device check (later):** `malformed.py`, section C1. There must be no reply and no reboot (snmpEngineBoots is unchanged and uptime increases), and `asn_parse_errs` increases.

### H1. The pre-parse failed open: "\x01" community, 0x84 lengths and a decoy USM block: fixed

- **Where:**
  - `src/snmp_peek.c:93` (`snmp_peek`).
  - `src/snmp_agent.c:465` (`handle_request`, which replaces `peek_request`).
  - `src/snmp_agent.c:448` (`snmp_agent_request_check`).
  - Hook calls in `lwip_patched/snmp_msg.c:67`, `:963` and `:1211`.
- **Fix:**
  - **Strict pre-parse.** `snmp_peek()` reads the header element by element, the way lwIP does.
    - It never skips msgGlobalData by its declared length.
    - It follows lwIP's length rules: long form with any number of leading zero octets, at most 0xFFFE, no indefinite length.
    - It requires exact container ends, lwIP's field sizes, and no NUL in a community or user name.
    - It handles v1, v2c and v3.
  - **Drop before lwIP.** `handle_request()` drops each of these before lwIP sees it, and counts it:
    - malformed frames, counted in `inasnparseerrs`;
    - versions the agent does not know or has disabled, counted in `inbadversions`;
    - datagrams over 1,500 bytes;
    - unknown v1/v2c communities, counted in `inbadcommunitynames`.
  - **Write rights default to false.** For v3 they come from the user lwIP authenticates.
  - **v3 users lwIP must still answer.** An unknown or empty v3 user still goes to lwIP, read-only, for discovery and unknownUserName reports.
  - **No matchable placeholder communities.** The `"\x01"` and `"\x01v3"` placeholders are gone. Outside a request both lwIP communities are `""`, which lwIP never accepts.
  - **Request binding.** lwIP calls `SNMP_MSG_REQUEST_CHECK` with the version and community or user it decoded. The frame is dropped unless that matches what the pre-parse bound for this packet, so lwIP never processes a frame that the two parsers read differently.
- **Lesson 31 is not reachable:** during a request the write community is always the request's community or `"v3"`, never `""`. Read-only communities and users are refused per object:
  - in `ent_set_test` (`noAccess`);
  - in the MIB-II proxy, where the write access bit is masked (`notWritable`).
- **Tests:**
  - `test_peek` covers the corpus: oversize fields, NUL in names (including `"\x01\0public"`), an empty community, versions 2 and 4, a decoy msgGlobalData (+1 and +3), indefinite length, an extended tag, length 0xFFFF, a 5-byte INTEGER, leading-zero `0x86` lengths, trailing bytes, every truncation, and 100,000 random and mutated frames on exact-size heap buffers.
  - `make lwip` checks the hook: lwIP's own version and name reach it, it vetoes before any user lookup, and the differential fuzz finds no frame read differently.
- **Device check (later):** `malformed.py`, section H1.
  - Communities `\x01`, `\x01v3`, `\x01\0public`, `public\0x`, `""` and `v3` get no reply.
  - `public` with an `0x84` outer length is answered.
  - A `public` SET on the rw scalar `status` is refused.
  - A decoy msgGlobalData gets no reply.

### H4. sysUpTime read into an 8-byte stack buffer: fixed

- **Where:**
  - `src/trap_sender.c:538`.
  - `src/mib.c:20` (static assert) and `src/mib.c:759` (`read_instance`).
  - The `mib_read` and `mib_read_next` callers in `mcp_tools.c`.
- **Fix:**
  - `mib_read()` and `mib_read_next()` take the buffer capacity. They refuse a buffer smaller than `SNMP_MAX_VALUE_SIZE`, because lwIP's `get_value` has no size argument, and they refuse a returned length above the capacity.
  - sysUpTime is read into a `MIBV_MAX_LEN` buffer and used only when it is a 4-byte TimeTicks (`memcpy`, no unaligned load).
  - `_Static_assert(MIBV_MAX_LEN >= SNMP_MAX_VALUE_SIZE)`.
  - The other fixed-size reads were checked and are bounded already:
    - trap literal values (`mibv_from_json(..., sizeof(d->buf))`);
    - the inform-ack engine ID (`sl > 32` rejected);
    - OIDs (`oid_append` limit).
- **Tests:** the build-time assert. The `cfg` host test reads through `mib_read` with the capacity.
- **Device check (later):** `malformed.py`, section H4. Override sysUpTime with a 255-byte octet string, then `send_trap`. The trap must be sent with no crash.

### H5. Use-after-free when the MIB rebuild fails after the swap: fixed

- **Where:**
  - `src/config_store.c:220` (`validate_root`), `:395` (`install`), `:405` (`cfg_replace`) and `:529` (`cfg_reload`), plus `cfg_init`.
  - `src/mib.c:655` (`mib_install`, which replaces `mib_apply`).
- **Fix:**
  - The view is built once, from the candidate tree, during validation. This replaces the dry run plus the rebuild in the listener.
  - If the build fails, the change is rejected and the live tree and view stay as they were.
  - Otherwise tree and view are swapped together under the lock, the listeners run, and then the old view and the old tree are freed.
  - The snmp listener no longer rebuilds the view.
  - A side effect is one 28 KB `mib_build` per edit instead of two.
- **Tests:**
  - `make cfg` fails every `mib.c` allocation of a config change once, and then GETs and SETs the scalar through the active view. Every failure rejects the change, and ASan stays clean.
  - `make cfg-unfixed` runs the same test on `111f0d3`, and ASan reports the use-after-free.
- **Device check (later):** none practical without fault injection. The host test covers it.

### H6. usmUserTable walk overflow (engine ID + name > 30), and the 1-byte strcpy overflow: fixed

- **Where:**
  - `src/v3_limits.c:19` and `:35`.
  - `src/config_store.c:413`.
  - `src/snmp_agent.c:279` and `:149`.
- **Fix:**
  - **On edits.** `cfg_replace()` refuses new or changed users with engine ID + name > 30 or a name > 31. It also refuses engine ID changes that would make an existing user not fit. The error names the maximum, for example "at most 19 are allowed" with the default 11-byte engine ID.
  - **On load.** A stored config with such a user still loads; it does not fall back to defaults. The user stays in `config.json` but is **disabled**: `apply_users()` never hands it to lwIP, so it is not in the user count, the user list or lookups, and a warning is logged.
  - **Name storage.** Names are stored in 32 bytes and copied into lwIP's `char username[32]` with `strlcpy(..., 32)` (it was `strcpy`).
- **Tests:** `test_v3_limits`.
  - 11 + 19 passes, and 11 + 20 fails.
  - A 32-byte engine ID fails with any user.
  - An engine ID change to 12 bytes with a 19-character user is refused.
  - A stored 20-character user survives unrelated edits but cannot be changed.
- **Device check (later):** `malformed.py`, section H6.
  - `add_v3_user` with one character over the limit is refused.
  - The longest allowed name is accepted and walks cleanly.

### M2. v3 keys re-localized for every agent or community edit under the config lock: fixed

- **Where:** `src/snmp_agent.c:267` (`apply_users`) and `:315` (`rekey_pending`), called from the snmp task loop.
- **Fix:**
  - Each user carries an 8-byte SHA-1 fingerprint (`mbedtls_md`, already linked for lwIP USM) of the algorithms, passwords and engine ID its keys were made from.
  - `apply_users()` runs as the config listener with the lock held. It now only copies keys whose fingerprint is unchanged, which takes microseconds.
  - Users that need new keys are left **not ready**. lwIP cannot see them: they are left out of the user count, the user list and lookups, so their requests get unknownUserName and never an all-zero key.
  - The snmp task localizes the pending keys outside the config lock, one user at a time, with `vTaskDelay(1)` between users. The task keeps its priority, which is the same as httpd's, so FreeRTOS time slicing keeps MCP and HTTP running. Lower-priority tasks (`net` at 4, `ui` at 2) run only between users, so they can wait about 0.5 s per user on the C3, where before they waited for the whole batch. `vTaskPrioritySet()` was tried and dropped, because it costs about 0.4 KB of IRAM on the C3. It installs them only if the user table has not been rebuilt in the meantime (a generation counter).
  - SNMP waits during re-keying, but the config lock is free, so MCP and HTTP do not.
  - Re-keying now happens only on boot, on a password or algorithm change for that user, or on an engine ID change.
- **RAM:** `s_users` grows from 704 to 736 B (an 8-byte fingerprint and a ready flag per user, minus 1 byte of name), plus a transient heap copy of the user table (about 0.7 KB) in the listener.
- **Device check (later):** `malformed.py`, section M2. Run `snmpget` every 100 ms during 6 community edits; the maximum gap must be under 1 s. The serial log line "keyed in N ms (outside the config lock)" appears only after user or engine ID changes.

### Lesson 16 (review M7). snmpEngineBoots persisted; passwords: partly fixed

- **Boots:** `src/snmp_agent.c:556` (`boots_init`).
  - The value is read from NVS (`snmp/boots`), incremented and written once per boot from `snmp_agent_start()`, on the `app_main` task with its internal-RAM stack (lesson 11).
  - It stops at 2147483647. If NVS fails, it stays at 1 as before, with a warning.
  - `snmpv3_get_engine_boots()` and `get_v3_engine` report it, and so do v3 traps through `snmp_agent_engine_boots()`.
- **Localized keys instead of passwords: skipped, documented.** `trap_sender.c` sends v3 traps and informs as a configured agent user. For informs the authoritative engine is the *receiver's*, so the password is needed to localize to each receiver's engine ID; storing only agent-localized keys would break that.
  - Passwords are already never returned: `get_config` and `list_v3_users` mask them, and masked values keep the stored password on update.
  - Plaintext stays in `config.json` and in RAM.
  - Proper fix: store agent-localized keys for request handling, and keep or require passwords only for users used as inform senders.
- **Device check (later):** `malformed.py --reboot`: `engine_boots` must increase by exactly 1 across `reboot`.

### Lesson 31. No answer to a SET on a read-only agent: patched defensively

- **Where:** `lwip_patched/snmp_msg.c:344`.
- **Fix:** notWritable set while parsing (empty write community) is now an ordinary response, not a dropped USM report.
- As described under H1, the emulator never runs a request with an empty write community, so this was not reachable here. It is kept so that the vendored file matches SimStation's.
- **Tests:** `make lwip` (`EXPECT_RO_SET_ANSWER`).

### Lesson 32 (review L9). OID arcs over 32 bits: fixed

- **Where:** `src/ber.c:10` (`oid_parse`), `:16` (`oid_parse_suffix`) and `:196` (`ber_put_oid`).
- **Fix:**
  - Arcs are accumulated in 64 bits and rejected above 2^32 - 1. On the ESP32, `strtoul` saturated, so `4294967296` was accepted as `4294967295`.
  - Full OIDs need a first arc of 0 to 2, a second arc of 0 to 39 under 0 and 1, and no `80 + arc` overflow.
  - `ber_put_oid` refuses an unencodable OID (overflow) instead of wrapping.
- **Tests:** `test_oid`.
  - On a 64-bit host the old `strtoul` code also rejects 2^32, so that case passes there with or without the fix.
  - 2^64 + 1 and long digit strings check the new parser.
- **Device check (later):** `malformed.py`. `add_scalar` with an arc of 2^32 must be refused.

## RAM (static, esp_idf_size; base = main 111f0d3)

Static RAM from esp_idf_size, all three envs built from this branch with 0 warnings:

| env | main 111f0d3 | this branch | delta | left for heap (before Wi-Fi) |
|---|---|---|---|---|
| esp32c3 (DRAM) | 132,654 B | 132,734 B | **+80 B** | 188,562 B |
| esp32s3geek (DIRAM) | 143,863 B | 143,935 B | **+72 B** | 197,825 B |
| esp32s3pocket (DIRAM) | 148,215 B | 148,287 B | **+72 B** | 193,473 B |

The deltas, measured with `nm` on the C3:

| change | RAM | finding |
|---|---|---|
| `s_users`: fingerprint and ready flag | +32 B | M2, H6 |
| bind state (`s_bind_ver`, `s_bind_name[33]`) | about +40 B | H1 |
| `s_boots`, `s_users_gen`, `s_rekey` | +9 B | L16, M2 |

- The 1,500-byte receive copy is not new: it moved from a function `static` to `s_rx`.
- `.data` grows by 192 B because `mib.c`'s `s_base` gained an initialiser (H5). It moved out of `.bss`, so RAM is neutral and flash grows by 192 B.
- The transient heap is lower than before: one 28 KB `mib_build` per config edit instead of two.

## Merge notes

Checked with `git merge-tree --write-tree fix/snmp-security fix/robustness` (fix/robustness at `e851fba`):

- **`src/config_store.c`: one conflict.**
  - fix/robustness (H2) adds a JSON depth check at the top of `cfg_validate()` and at the top of `parse_and_validate()`.
  - Here, `cfg_validate()`'s body moved into `validate_root(root, view, ...)`, and `parse_and_validate()` gained a `mib_view_t **view` parameter.
  - To resolve:
    - Put their `json_tree_too_deep` check first in `validate_root()`, using plain `ERR` (it returns false), above `mib_build`; no view exists yet at that point.
    - Keep their `json_too_deep(text, ...)` check at the top of `parse_and_validate()` with the new signature.
    - Keep `cfg_payload_can_remove` as theirs.
- **Merged automatically:**
  - `src/CMakeLists.txt`: they add `esp_app_format` to REQUIRES; here the sources and compile definitions change.
  - `src/mcp_tools.c`: their L3, M1 and M3 against the four `mib_read`/`mib_read_next` call lines here.
  - Re-check `mcp_tools.c` after the merge: any new `mib_read*` call in their code needs the capacity argument (it is a compile error otherwise).
- **Tests:** host tests live in separate directories (`test/host/` theirs, `test/host/snmp/` here). Their device checks use `test/device/mcp.py`; `test/device/malformed.py` here is self-contained.
- **Together the branches are consistent:**
  - Their L3 holds `cfg_lock` from copy to commit. With M2, no key localization happens under that lock any more, and with H5 there is one `mib_build` per commit.
  - Their M9 save path, if they move it, does not touch the swap in `install()`.
- **Not done here (out of scope or deferred):**
  - Storing localized keys instead of passwords (see lesson 16).
  - lwIP's refusal of authNoPriv for privacy users (L4).
  - SNMP size limits (L5).
  - Authenticating v3 inform acknowledgements (L1).
- **Device checks:** run `python3 test/device/malformed.py <ip> [--reboot]` once a board is connected.
