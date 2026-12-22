# esp32SnmpEmulator

Firmware for an **ESP32-C3 OLED**, **Waveshare ESP32-S3-GEEK**, or **Pocket-Dongle-S3 N16R8** that acts as a configurable **SNMP agent / simulator** (v1, v2c, v3). It sends traps and informs on request, and includes an embedded **MCP server** for network configuration.

> The build targets share SNMP v1/v2c/v3, editable MIB-II overrides, on-demand traps and informs, MCP configuration, Wi-Fi with hotspot fallback, and an on-device status UI.

## Features

- **SNMP agent** built on the lwIP SNMP app that ships with ESP-IDF:
  - v1, v2c and v3 (USM: MD5/SHA auth, DES/AES-128 privacy).
  - MIB-II (system, interfaces, ip, icmp, tcp, udp, snmp) plus SNMPv2 framework/USM MIBs.
  - Custom enterprise **scalars and tables** defined in JSON.
  - **MIB-II overrides:** any MIB-II scalar or table can be replaced with simulated content (for example a fake ifTable). The LLM sets these via MCP. Over SNMP they are read-only. Objects without an override keep showing live data.
  - SNMP SET supported on `rw` objects. Changes stay in RAM only.
  - Any number of v1/v2c **communities** (up to 16), each `ro` or `rw`, and up to 8 **v3 users** with per-user `ro`/`rw` access. Both can be created and deleted through MCP.
- **Traps / informs** (v1, v2c, v3) are sent **only** when the LLM calls the `send_trap` MCP tool. The receivers are given in each call, and nothing is sent automatically.
- **MCP server** (JSON-RPC over HTTP, `POST /mcp`, no authentication). It provides tools to inspect and edit config, scalars, tables, rows, values, MIB-II overrides, communities and v3 users, plus walk, send traps, WiFi and reboot (see [MCP tools](#mcp-tools)).
- **HTTP(S) simulator:** opt-in HTTP and HTTPS listeners run alongside SNMP and MCP, serving configurable routes and streaming large response bodies from LittleFS.
- **Networking:** connects to the saved Wi-Fi network and advertises SNMP and MCP via mDNS. If no network is saved or the connection fails, it falls back to an open hotspot `snmpsim-XXXX` at `192.168.4.1`. It retries the saved network in the background when no hotspot clients are connected.
- **Display** (OLED or LCD) shows the mode (WIFI / HOTSPOT), SSID and IP, plus short messages for network and agent events.
- **Logging** goes to USB serial and the display only. Logs are never written to flash.

## Hardware

Pins and defaults for each build target are in `include/board.h`.

| Item | ESP32-C3 OLED (`esp32c3`) | Waveshare ESP32-S3-GEEK (`esp32s3geek`) | Pocket-Dongle-S3 N16R8 (`esp32s3pocket`) |
|---|---|---|---|
| SoC | ESP32-C3, 4 MB flash | ESP32-S3, 16 MB flash, 2 MB quad PSRAM | ESP32-S3, 16 MB flash, 8 MB octal PSRAM |
| Display | SSD1306 72×40, I²C 0x3C, SDA 5, SCL 6; RAM offset (30, 12) | ST7789 1.14" IPS 240×135, SPI: MOSI 11, SCLK 12, CS 10, DC 8, RST 9, backlight 7 | ST7735S 0.96" 160×80 (landscape), SPI: MOSI 11, SCLK 10, CS 12, DC 13, RST 14; fixed backlight |
| Button | BOOT (GPIO9) | BOOT (GPIO0) | BOOT (GPIO0) |
| Trap LED | GPIO8 (active low) | none | none |
| Default hostname | `snmpsim` | `snmpsim-s3` | `snmpsim-pocket` |
| Partitions | `partitions.csv` (2 MB app, ~2 MB LittleFS) | `partitions_16mb.csv` (4 MB app, 4 MB LittleFS) | `partitions_16mb.csv` (4 MB app, 4 MB LittleFS) |

All three targets use native USB-Serial-JTAG (`/dev/ttyACM0`). The GEEK scales its 80×45 UI framebuffer 3×; the Pocket scales its 80×40 framebuffer 2×. Both use the same status pages, event toasts and BOOT controls as the C3.

### Display, button and LED

- **Network page** (home screen): mode (`WIFI` + RSSI / `HOTSPOT` + client count / `CONNECTING`), SSID, IP and hostname.
- **Short press of BOOT** cycles through these pages:
  - Network
  - SNMP: packets rx/tx, traps sent/failed, auth failures
  - Last trap: text and age
  - System: uptime, free heap, config source, unsaved-changes flag
- **Returning home:** after 15 s without input the display goes back to the network page.
- **Mode icon:** the other pages show it top right: `W` = WiFi, `A` = hotspot, `A~` = hotspot while the saved network is retried.
- **Toasts:** events appear for 3 s (connected, hotspot on, config saved, trap sent/failed, MCP changes...). A press dismisses a toast.
- **Long press (5 s)** loads the factory defaults **into RAM**. A countdown is shown, and releasing early cancels. Flash is not changed until `save_config`.
- **LED** blinks on every trap or inform sent (C3 only).
- **Display on/off:** set `display.enabled` with `update_config`.
- **Display geometry:** the optional keys `sda`, `scl`, `width`, `height`, `x_offset` and `y_offset` in `display` are read at boot. When absent, the board defaults apply. On the C3, other small SSD1306 panels only need these values changed. On the S3 displays, `width`/`height` are logical pixels (at most 80×45 on the GEEK and 80×40 on the Pocket).
- **Fonts:** pages use a bold 6x10 font (X11 Schumacher Clean Bold). Text that doesn't fit falls back to a 5x7 font.

## Build & flash

Requires [PlatformIO](https://platformio.org/) (uses the pioarduino ESP-IDF 5.5 platform).

```sh
pio run                      # build (default env: esp32c3)
pio run -t upload            # flash firmware
pio run -t uploadfs          # flash LittleFS image with data/config.json (optional)
pio device monitor           # serial log
```

For the Waveshare ESP32-S3-GEEK, add `-e esp32s3geek` to each command. For the **Pocket-Dongle-S3 N16R8**, use `-e esp32s3pocket`, for example `pio run -e esp32s3pocket -t upload`. Its SDK configuration overrides the GEEK's quad PSRAM setting with octal PSRAM. Do not use this profile for a Pocket variant with different flash or PSRAM.

On a new board, run `uploadfs` once: without a formatted LittleFS partition the device runs on the built-in defaults and `save_config` cannot persist anything.

The default config (`data/config.json`) is also compiled into the firmware. The device uses it when `/littlefs/config.json` is missing or invalid.

After changing `sdkconfig.defaults*`, delete the generated `sdkconfig.<env>` file (for example `rm sdkconfig.esp32c3`) before building. PlatformIO keeps an existing `sdkconfig.<env>` and silently ignores the new defaults.

The firmware version (`get_status.firmware`, MCP `serverInfo.version`) is `git describe --always --tags --dirty`, refreshed before every build by `tools/fw_version.py`.

Host tests for the request limits and the JSON depth check run on Linux with ASan/UBSan: `make -C test/host`. On-device checks for later are in `test/device/`.

## Configuration

All configuration lives in a single JSON document in RAM.

- **Flash writes:** it is written to flash (`/littlefs/config.json`) **only** when the LLM calls the `save_config` MCP tool. SNMP SETs and MCP edits change only the RAM copy until then.
- **WiFi credentials:** stored in NVS. They are written only by the `set_wifi` MCP tool.

Main sections:

| Section | Content |
|---|---|
| `device` | sysName / sysLocation / sysContact |
| `agent` | UDP port, enterprise OID, allowed versions, communities, v3 engine ID and users |
| `mib` | exported `scalars` and `tables` (columns, index, rows, values): enterprise objects plus MIB-II overrides |
| `display`, `logging`, `mcp` | Display settings, log levels, MCP port |
| `http_sim` | HTTP/HTTPS enable flags, ports and route metadata with LittleFS payload IDs |

Communities and v3 users:

```json
"communities": [ { "name": "public", "access": "ro" }, { "name": "private", "access": "rw" } ],
"v3": { "engine_id": "", "users": [
  { "name": "simuser", "auth": "sha", "auth_pass": "authpass123", "priv": "aes128", "priv_pass": "privpass123", "access": "rw" } ] }
```

A request with an unknown community gets no reply. A SET with an `ro` community or `ro` v3 user gets `noAccess`/`notWritable`. The legacy form `"communities": {"read": "...", "write": "..."}` is still accepted. v3 auth is `none|md5|sha`, privacy `none|des|aes128`, and passwords need at least 8 characters. An empty `engine_id` is derived from the enterprise number and MAC (`80 01 86 9f 03 <MAC>` for PEN 99999).

Example scalar and table (see `data/config.json`):

```json
"scalars": [
  { "name": "temperature", "oid": "1.3.6.1.4.1.99999.1.1", "type": "integer", "access": "ro", "value": 25 }
],
"tables": [
  { "name": "portTable", "oid": "1.3.6.1.4.1.99999.2.1", "index": ["portIndex"],
    "columns": [ { "id": 1, "name": "portIndex", "type": "integer", "access": "na" },
                 { "id": 2, "name": "portDescr", "type": "octet_string", "access": "ro" } ],
    "rows": [ { "portIndex": 1, "portDescr": "uplink" } ] }
]
```

### MIB-II overrides

A scalar or table in `mib` whose OID is under `1.3.6.1.2.1` replaces that MIB-II object. Its live instances are hidden, and only the configured content is served. Overrides are read-only over SNMP (`access` cannot be `rw`), but the LLM can edit them through MCP. Tables can use `"raw_index": true`; each row then gives its instance suffix in `_index`, so no index columns need to be defined:

```json
{ "name": "ifTable", "oid": "1.3.6.1.2.1.2.2", "raw_index": true,
  "columns": [ { "id": 1, "name": "ifIndex", "type": "integer", "access": "ro" },
               { "id": 2, "name": "ifDescr", "type": "octet_string", "access": "ro" } ],
  "rows": [ { "_index": "1", "ifIndex": 1, "ifDescr": "GigabitEthernet0/1" },
            { "_index": "10", "ifIndex": 10, "ifDescr": "Vlan10" } ] }
```

Remove the entry to restore the live object. To reference a raw-index cell in MCP calls, put the suffix in brackets, e.g. `ifTable.ifDescr[10]`.

Supported types: `integer`, `octet_string`, `oid`, `ipaddress`, `counter32`, `gauge32`, `timeticks`, `counter64`.

## Usage examples

```sh
snmpwalk -v2c -c public snmpsim.local
snmpwalk -v3 -l authPriv -u simuser -a SHA -A authpass123 -x AES -X privpass123 snmpsim.local 1.3.6.1.4.1.99999
snmpset  -v2c -c private snmpsim.local 1.3.6.1.4.1.99999.1.2.0 s "degraded"
```

To connect an MCP client, point it at `http://<device-ip>:8080/mcp` (Streamable HTTP transport, JSON responses, no authentication). On a fresh board, join its `snmpsim-XXXX` hotspot and use `http://192.168.4.1:8080/mcp`. To move the board onto your Wi-Fi, call `set_wifi` from the hotspot, then reconnect the client to that network and use the IP shown on the board. Default LAN names are `snmpsim.local` (C3), `snmpsim-s3.local` (GEEK), and `snmpsim-pocket.local` (Pocket).

Use a read-only request to check MCP before enabling the simulator:

```sh
curl -fsS http://192.168.4.1:8080/mcp -H 'Content-Type: application/json' -d \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_http_status","arguments":{}}}'
```

An HTTP or HTTPS port of `0` in the result means that listener is off. `GET /` on the MCP port returns general device status.

## MCP tools

All edits apply immediately to the RAM config; call `save_config` to persist them.

| Group | Tools |
|---|---|
| Status / config | `get_status`, `get_config` (v3 passwords masked), `update_config` (JSON merge patch), `save_config`, `reload_config`, `factory_reset` |
| Scalars | `list_scalars`, `add_scalar`, `update_scalar`, `remove_scalar` |
| Tables / rows | `list_tables`, `get_table`, `add_table`, `update_table`, `remove_table`, `add_row`, `update_row`, `remove_row` |
| Values | `get_value`, `set_value` (on a live MIB-II object it creates an override automatically), `walk` |
| MIB-II | `list_mib2`, `override_mib2` (copy live data into the config), `restore_mib2` |
| Communities | `list_communities`, `add_community`, `update_community`, `remove_community` |
| v3 users | `list_v3_users`, `add_v3_user`, `update_v3_user`, `remove_v3_user`, `get_v3_engine` |
| Traps | `send_trap` |
| HTTP(S) | `get_http_status`, `list_http_routes`, `get_http_route`, `add_http_route`, `update_http_route`, `remove_http_route` |
| HTTP payloads | `begin_http_payload`, `append_http_payload`, `finish_http_payload`, `abort_http_payload`, `list_http_payloads`, `remove_http_payload` |
| HTTPS identity | `generate_http_tls`, `get_http_tls`, `arm_http_tls_usb` |
| System | `set_log_level`, `get_wifi`, `set_wifi`, `reboot` |

Example:

```sh
curl -s http://snmpsim.local:8080/mcp -H 'Content-Type: application/json' -d \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_community","arguments":{"name":"lab","access":"rw"}}}'
```

Request limits (MCP runs on a single server task):

- A body is at most 16 KB, nested at most 16 levels, and must arrive within 30 s plus 1 s per 2 KB. A response must be read within the same kind of deadline. Otherwise the connection is closed.
- A JSON-RPC batch holds at most 20 messages. Only one flash-writing tool (`save_config`, `set_wifi`, `generate_http_tls`, `finish_http_payload`, `remove_http_payload`) runs per request; send another in a separate request. `save_config` without unsaved changes does not rewrite the file.
- `set_wifi` waits at most 15 s (`wait_s`), and `send_trap` refuses calls that could take more than 20 s (see Traps).

### HTTP(S) simulator

The simulator is off by default. Use `update_config` with `section: "http_sim"` to set `http_enabled` or `https_enabled`. The default simulator ports are HTTP `80` and HTTPS `443`; management is separate on `8080`. Both simulator listeners use the same routes, match exact methods and normalized paths, and reserve every path starting with `/mcp`. `/` is available. Query strings do not affect route matching.

Existing saved port settings are preserved. If MCP is still on `80`, first free port `8080` if needed, set `mcp.port` to `8080`, call `save_config`, and reboot. Then reconnect to MCP on `8080` and set the simulator ports to `80` and `443`.

Call `add_http_route` with a `route` like:

```json
{"name":"health","method":"GET","path":"/health","status":200,
 "headers":{"Content-Type":"application/json"},"payload":"<published payload ID>"}
```

For a body, call `begin_http_payload` with the total byte `size`, then `append_http_payload` with `id`, `offset`, and `base64` for each chunk of up to 4096 raw bytes. Use the returned `offset` for the next call. `finish_http_payload` publishes the file at `/littlefs/http_payloads/<id>`. Set the route's `payload` to that ID and call `save_config` to persist the URL path and its payload reference under `http_sim.routes`. The body itself is never embedded in `config.json`. An upload writes flash immediately; an unsaved route assignment does not survive reboot. `remove_http_payload` rejects files used by live or saved routes. Check `list_http_payloads` for available space; the partition is shared with configuration and the TLS identity.

For HTTPS, use `generate_http_tls` with `unix_time` (current Unix seconds) and, optionally, `hostname`. Trust the returned public certificate in the client and connect using its DNS name. To use a custom identity, disable HTTPS, close any serial monitor, and use the local USB port with the `pyserial` package installed:

```sh
python3 scripts/provision_http_tls.py http://<device-ip>:8080/mcp /dev/ttyACM0 chain.pem key.pem
```

Use `--replace` to rotate an existing identity. Private keys never pass through MCP and are not encrypted at rest unless flash encryption is configured. Run the unauthenticated management listener only on a trusted network.

The C3 allows up to 8 routes and the S3 up to 24; both limit HTTPS to one client socket at a time. `get_http_status` reports active ports, counters, flash capacity and heap headroom.
If upgrading an existing build directory, delete the generated `sdkconfig.<env>` so the current defaults (HTTPS server, socket budget) apply.

### Traps

`send_trap` takes a trap OID (or `coldStart|warmStart|linkDown|linkUp|authenticationFailure`), optional varbinds (object refs such as `"status"` or `"ifTable.ifDescr[2]"`, or `{oid, type, value}` literals), and a list of receivers:

```json
{ "oid": "linkDown", "varbinds": ["ifTable.ifIndex[2]"],
  "receivers": [ { "host": "192.168.1.10", "port": 162, "version": "v2c", "community": "public" },
                 { "host": "nms.local", "version": "v3", "inform": true, "user": "simuser" } ] }
```

- Versions: `v1`, `v2c` (trap or `inform`), and `v3` (trap or inform). A v3 receiver uses a configured user (`user`) or inline `auth`/`auth_pass`/`priv`/`priv_pass`.
- v3 traps use the agent's engine ID, so the receiver needs `createUser -e 0x<engine id> ...`. v3 informs discover the receiver's engine ID.
- Each receiver gets a result: `sent`, `acked`, `timeout` or `error`.
- Limits: up to 50 receivers and 30 extra varbinds per call. Sending is paced to 10 messages/s.
- A call is refused when its worst case exceeds 20 s: every inform waits `timeout_ms` (default 1500) up to `retries + 1` times (default 2 retries), a v3 inform also discovers the engine first, and each host name costs a lookup (about 2 s for `.local`, up to about 10 s for DNS). Use IP addresses, fewer receivers or retries, or a smaller `timeout_ms` for large fan-outs.

## Project layout

```
src/
  main.c           boot sequence
  config_store.*   RAM config, validation, merge-patch, save (the only flash writer)
  mib.*, mib_value.*  enterprise MIB model (lwIP leaf node) and JSON <-> SNMP value conversion
  snmp_agent.*     lwIP SNMP glue: UDP loop, communities, v3 users, engine ID
  ber.*, snmp_types.h  BER encoder/decoder used by the trap sender
  usm.*            SNMPv3 USM crypto for outgoing messages (key localization, HMAC, DES/AES)
  trap_sender.*    v1/v2c/v3 traps and informs (engine discovery, retries)
  mcp_server.*     HTTP + JSON-RPC 2.0 MCP endpoint
  mcp_tools.*      MCP tool registry and implementations
  net.*            WiFi station / hotspot fallback, mDNS
  events.*         event bus -> serial log + display
  ui.*             display pages + toasts, BOOT button, LED
  display.*        1-bit framebuffer, 5x7 + bold 6x10 fonts (font_big.h), panel backend interface
  ssd1306.c        SSD1306 I2C panel backend (ESP32-C3 OLED)
  spi_lcd.c        ST7789 (GEEK) and ST7735S (Pocket) SPI panel backend
include/board.h    per-board pins and defaults
data/config.json   default configuration
partitions.csv     nvs, app, littlefs (4 MB, C3)
partitions_16mb.csv  nvs, app, littlefs (16 MB S3 boards)
sdkconfig.defaults(.esp32s3)  common / S3-specific sdkconfig
```

## License

See [LICENSE](LICENSE).
