# SIAP Stage 1 native qualification (Linux/GNU-compatible linker).
# Run from Tests: make test QSC_ROOT=/absolute/path/to/QSC
# Use a separate BUILD_DIR (or make clean) when changing compiler/ISA flags.
QSC_ROOT ?= ../../QSC
QSC_SOURCE_DIR := $(firstword $(foreach dir,$(QSC_ROOT) $(QSC_ROOT)/Source/QSC $(QSC_ROOT)/QSC,$(if $(and $(wildcard $(dir)/qsccommon.h),$(wildcard $(dir)/memutils.c)),$(dir))))
ifeq ($(QSC_SOURCE_DIR),)
ifneq ($(MAKECMDGOALS),clean)
$(error QSC sources not found under QSC_ROOT=$(QSC_ROOT))
endif
endif
BUILD_DIR ?= build
CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -g
CPPFLAGS += -I$(QSC_SOURCE_DIR) -I../Source/SIAP -DNDEBUG
COMMON_FLAGS = -std=gnu11 -ffunction-sections -fdata-sections -pthread
TEST_FLAGS = -Wall -Wextra -Wpedantic -DSIAP_TEST_FAULT_INJECTION
TEST_LINK_FLAGS = -Wl,--gc-sections,--wrap=qsc_memutils_malloc,--wrap=qsc_acp_generate
LDLIBS += -pthread -lm

QSC_MODULES = acp csp rdp sysutils cpuidex async rcs scb sha3 memutils intutils consoleutils fileutils folderutils stringutils timestamp
QSC_OBJECTS = $(addprefix $(BUILD_DIR)/qsc/,$(addsuffix .o,$(QSC_MODULES)))
SIAP_SOURCES = ../Source/SIAP/server.c ../Source/SIAP/siap.c ../Source/SIAP/logger.c
SIAP_HEADERS = $(wildcard ../Source/SIAP/*.h)
QSC_HEADERS = $(wildcard $(QSC_SOURCE_DIR)/*.h)

.PHONY: all test test-default test-extended clean
all: $(BUILD_DIR)/siaptest-default $(BUILD_DIR)/siaptest-extended

$(BUILD_DIR)/qsc/%.o: $(QSC_SOURCE_DIR)/%.c $(QSC_HEADERS)
	@mkdir -p $(BUILD_DIR)/qsc
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON_FLAGS) -c $< -o $@

$(BUILD_DIR)/qsc/libqsc.a: $(QSC_OBJECTS)
	$(AR) rcs $@ $(QSC_OBJECTS)

$(BUILD_DIR)/siaptest-default: siaptest.c $(SIAP_SOURCES) $(SIAP_HEADERS) $(BUILD_DIR)/qsc/libqsc.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON_FLAGS) $(TEST_FLAGS) siaptest.c $(SIAP_SOURCES) $(BUILD_DIR)/qsc/libqsc.a $(LDFLAGS) $(TEST_LINK_FLAGS) $(LDLIBS) -o $@

$(BUILD_DIR)/siaptest-extended: siaptest.c $(SIAP_SOURCES) $(SIAP_HEADERS) $(BUILD_DIR)/qsc/libqsc.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON_FLAGS) $(TEST_FLAGS) -DSIAP_EXTENDED_ENCRYPTION siaptest.c $(SIAP_SOURCES) $(BUILD_DIR)/qsc/libqsc.a $(LDFLAGS) $(TEST_LINK_FLAGS) $(LDLIBS) -o $@

test-default: $(BUILD_DIR)/siaptest-default
	cd $(BUILD_DIR) && ./siaptest-default </dev/null

test-extended: $(BUILD_DIR)/siaptest-extended
	cd $(BUILD_DIR) && ./siaptest-extended </dev/null

test: test-default test-extended

clean:
	rm -f -- $(QSC_OBJECTS) "$(BUILD_DIR)/qsc/libqsc.a" "$(BUILD_DIR)/siaptest-default" "$(BUILD_DIR)/siaptest-extended"
	-rmdir -- "$(BUILD_DIR)/qsc" "$(BUILD_DIR)"
