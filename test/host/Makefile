# Host tests for the pure-C parts of the firmware, built with ASan/UBSan.
#   make -C test/host            build and run every test
#   make -C test/host IDF=<path> use another ESP-IDF tree (cJSON comes from components/json)
IDF ?= $(HOME)/.platformio/packages/framework-espidf
CJSON_DIR := $(IDF)/components/json/cJSON
SRC := ../../src
CC ?= gcc
CFLAGS := -std=gnu11 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
          -fno-sanitize-recover=all -I$(SRC) -I$(CJSON_DIR) -DDATA_CONFIG='"../../data/config.json"'
OUT := build

TESTS := test_json_depth test_mcp_limits test_http_sim_path

all: $(addprefix $(OUT)/,$(TESTS))
	@set -e; for t in $(TESTS); do echo "== $$t"; ./$(OUT)/$$t; done

$(OUT):
	mkdir -p $(OUT)

$(OUT)/cJSON.o: $(CJSON_DIR)/cJSON.c | $(OUT)
	$(CC) $(filter-out -Werror -Wextra,$(CFLAGS)) -c $< -o $@

$(OUT)/test_json_depth: test_json_depth.c $(SRC)/json_depth.c $(OUT)/cJSON.o | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@

$(OUT)/test_mcp_limits: test_mcp_limits.c $(SRC)/mcp_limits.c $(OUT)/cJSON.o | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@

$(OUT)/test_http_sim_path: ../../tests/http_sim_path_test.c $(SRC)/http_sim_path.c | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@

clean:
	rm -rf $(OUT)

.PHONY: all clean
