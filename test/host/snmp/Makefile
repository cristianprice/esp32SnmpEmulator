# Host tests for the SNMP agent (gcc, ASan/UBSan). Run on a Linux host with the PlatformIO
# ESP-IDF package installed:
#   make test            unit tests of the portable agent code (ASan/UBSan):
#                        test_peek: malformed-frame corpus through the pre-parse (review H1)
#                        test_v3_limits: engine ID + user name limits (review H6)
#   make lwip            lwIP's SNMP parser as the device builds it (lwip_patched/snmp_msg.c):
#                        oversize v3 header fields are parse errors (review C1), the request
#                        check hook binds lwIP to the pre-parse (H1, incl. a differential fuzz)
#   make lwip-unpatched  the same frames against the unpatched IDF snmp_msg.c: ASan must report
#                        the stack overflow (proves that `make lwip` detects C1)
#   make all-tests       everything above
ROOT    := ../../..
SRC     := $(ROOT)/src
IDF     ?= $(HOME)/.platformio/packages/framework-espidf
OUT     ?= /tmp/emu_snmp_host
CC      ?= gcc
CJSON   := $(IDF)/components/json/cJSON
CFLAGS  := -std=gnu11 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
           -D_GNU_SOURCE -I$(SRC) -I.

# ---- lwIP SNMP message parser (patched copy vs. IDF original)
LWIP     := $(IDF)/components/lwip/lwip
LWIPSNMP := $(LWIP)/src/apps/snmp
LP       := lwip_parse
LWIP_CFLAGS := -std=gnu11 -g -O0 -fsanitize=address,undefined -fno-sanitize=shift -fno-omit-frame-pointer -D_GNU_SOURCE -w \
               -I$(LP) -I$(LWIP)/src/include -I$(LWIP)/contrib/ports/unix/port/include -I$(LWIPSNMP)
LWIP_SRCS := $(LWIPSNMP)/snmp_asn1.c $(LWIPSNMP)/snmp_pbuf_stream.c $(LWIP)/src/core/pbuf.c \
             $(LWIP)/src/core/def.c $(LWIP)/src/core/mem.c $(LWIP)/src/core/memp.c $(LP)/stubs.c $(LP)/test_lwip_parse.c
PATCHED_DEFS := -DSNMP_MSG_REQUEST_CHECK=test_request_check

$(OUT):
	mkdir -p $(OUT)

$(OUT)/test_peek: test_peek.c $(SRC)/snmp_peek.c $(SRC)/snmp_peek.h snmp_frames.h | $(OUT)
	$(CC) $(CFLAGS) test_peek.c $(SRC)/snmp_peek.c -o $@

$(OUT)/cJSON.o: $(CJSON)/cJSON.c | $(OUT)
	$(CC) -std=gnu11 -g -O1 -fsanitize=address,undefined -c $< -o $@

$(OUT)/test_v3_limits: test_v3_limits.c $(SRC)/v3_limits.c $(SRC)/v3_limits.h $(OUT)/cJSON.o | $(OUT)
	$(CC) $(CFLAGS) -I$(CJSON) test_v3_limits.c $(SRC)/v3_limits.c $(OUT)/cJSON.o -o $@

test: $(OUT)/test_peek $(OUT)/test_v3_limits
	$(OUT)/test_peek
	$(OUT)/test_v3_limits

$(OUT)/snmp_peek.o: $(SRC)/snmp_peek.c $(SRC)/snmp_peek.h | $(OUT)
	$(CC) $(CFLAGS) -c $(SRC)/snmp_peek.c -o $@

$(OUT)/test_lwip_parse: $(ROOT)/lwip_patched/snmp_msg.c $(LWIP_SRCS) $(LP)/lwipopts.h snmp_frames.h $(OUT)/snmp_peek.o | $(OUT)
	$(CC) $(LWIP_CFLAGS) $(PATCHED_DEFS) $(ROOT)/lwip_patched/snmp_msg.c $(LWIP_SRCS) $(OUT)/snmp_peek.o -o $@

$(OUT)/test_lwip_unpatched: $(LWIPSNMP)/snmp_msg.c $(LWIP_SRCS) $(LP)/lwipopts.h snmp_frames.h | $(OUT)
	$(CC) $(LWIP_CFLAGS) $(LWIPSNMP)/snmp_msg.c $(LWIP_SRCS) -o $@

lwip: $(OUT)/test_lwip_parse
	$(OUT)/test_lwip_parse

lwip-unpatched: $(OUT)/test_lwip_unpatched
	@if $(OUT)/test_lwip_unpatched > $(OUT)/unpatched.log 2>&1; then \
	    echo "unpatched lwIP was NOT caught"; exit 1; fi; \
	grep -m1 -E "stack-buffer-overflow|stack-use-after|buffer-overflow" $(OUT)/unpatched.log && \
	    echo "OK: ASan reports the overflow in the unpatched IDF snmp_msg.c"

all-tests: test lwip lwip-unpatched

clean:
	rm -rf $(OUT)

.PHONY: test lwip lwip-unpatched all-tests clean
