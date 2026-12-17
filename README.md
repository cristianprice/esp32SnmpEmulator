# esp32SnmpEmulator

Firmware for an **ESP32-C3 0.42" OLED board** that acts as a configurable **SNMP agent / simulator** (v1, v2c, v3). It sends traps and informs on request, and includes an embedded **MCP server** so an LLM can configure the device over the network.

> **Status: work in progress.** The project setup, config store, MIB model and lwIP SNMP glue are written. WiFi/hotspot, OLED UI, trap sender and MCP server are still in progress.

## Features

- **SNMP agent** built on the lwIP SNMP app that ships with ESP-IDF:
  - v1, v2c and v3 (USM: MD5/SHA auth, DES/AES-128 privacy).
  - MIB-II (system, interfaces, ip, icmp, tcp, udp, snmp) plus SNMPv2 framework/USM MIBs.
  - Custom enterprise **scalars and tables** defined in JSON.
  - **MIB-II overrides:** any MIB-II scalar or table can be replaced with simulated content (for example a fake ifTable). The LLM sets these via MCP. Over SNMP they are read-only. Objects without an override keep showing live data.
  - SNMP SET supported on `rw` objects. Changes stay in RAM only.
  - Per-user read-only/read-write access for v3 users.
- **Traps / informs** (v1, v2c, v3) are sent **only** when the LLM calls the `send_trap` MCP tool. The receivers are given in each call, and nothing is sent automatically.
- **MCP server** (JSON-RPC over HTTP, `POST /mcp`, no authentication). It provides tools to inspect and edit config, scalars, tables, rows, values and v3 users, plus walk, send traps, WiFi and reboot.
- **Networking:** connects to the saved WiFi network. If no network is saved or the connection fails, it falls back to an open hotspot `snmpsim-XXXX` at `192.168.4.1`.
- **OLED** shows the mode (WIFI / HOTSPOT), SSID and IP, plus short messages for network and agent events.
- **Logging** goes to USB serial and OLED only. Logs are never written to flash.

## Hardware

| Item | Value |
|---|---|
| SoC | ESP32-C3, 4 MB flash |
| OLED | SSD1306 72×40, I²C 0x3C, SDA GPIO5, SCL GPIO6 |
| LED / Button | GPIO8 / BOOT (GPIO9) |
| USB | native USB-Serial-JTAG (`/dev/ttyACM0`) |

## Build & flash

Requires [PlatformIO](https://platformio.org/) (uses the pioarduino ESP-IDF 5.5 platform).

```sh
pio run                      # build
pio run -t upload            # flash firmware
pio run -t uploadfs          # flash LittleFS image with data/config.json (optional)
pio device monitor           # serial log
```

The default config (`data/config.json`) is also compiled into the firmware. The device uses it when `/littlefs/config.json` is missing or invalid.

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
| `display`, `logging`, `mcp` | OLED settings, log levels, MCP port |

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

To connect an MCP client, point it at `http://<device-ip>/mcp` (Streamable HTTP transport).

## Project layout

```
src/
  main.c           boot sequence
  config_store.*   RAM config, validation, merge-patch, save (the only flash writer)
  mib.*, mib_value.*  enterprise MIB model (lwIP leaf node) and JSON <-> SNMP value conversion
  snmp_agent.*     lwIP SNMP glue: UDP loop, communities, v3 users, engine ID
  ber.*, snmp_types.h  BER encoder/decoder used by the trap sender
  events.*         event bus -> serial log + OLED
data/config.json   default configuration
partitions.csv     nvs, app, littlefs
```

## License

See [LICENSE](LICENSE).
