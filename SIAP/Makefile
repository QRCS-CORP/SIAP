# SIAP public native static library (Linux/GNU).
# Link the profile/ISA-matched QSC library; no enterprise sources.
QSC_ROOT ?= ../../QSC
QSC_SOURCE_DIR := $(firstword $(foreach dir,$(QSC_ROOT) $(QSC_ROOT)/Source/QSC $(QSC_ROOT)/QSC,$(if $(and $(wildcard $(dir)/qsccommon.h),$(wildcard $(dir)/memutils.c)),$(dir))))
ifeq ($(QSC_SOURCE_DIR),)
ifneq ($(MAKECMDGOALS),clean)
$(error QSC sources not found under QSC_ROOT=$(QSC_ROOT))
endif
endif
SIAP_PROFILE ?= 256
BUILD_DIR ?= build/$(SIAP_PROFILE)
CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -g
CPPFLAGS += -I$(QSC_SOURCE_DIR) -I../Source/SIAP -DNDEBUG
COMMON_FLAGS = -std=gnu11 -ffunction-sections -fdata-sections -pthread -Wall -Wextra -Wpedantic

ifeq ($(SIAP_PROFILE),512)
CPPFLAGS += -DSIAP_EXTENDED_ENCRYPTION
else ifneq ($(SIAP_PROFILE),256)
$(error SIAP_PROFILE must be 256 or 512)
endif

SOURCES = server.c siap.c logger.c
HEADERS = $(wildcard ../Source/SIAP/*.h $(QSC_SOURCE_DIR)/*.h)
OBJECTS = $(addprefix $(BUILD_DIR)/,$(SOURCES:.c=.o))

.PHONY: all clean
all: $(BUILD_DIR)/libsiap.a

$(BUILD_DIR)/%.o: ../Source/SIAP/%.c $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON_FLAGS) -c $< -o $@

$(BUILD_DIR)/libsiap.a: $(OBJECTS)
	$(AR) rcs $@ $(OBJECTS)

clean:
	rm -f -- $(OBJECTS) "$(BUILD_DIR)/libsiap.a"
	-rmdir -- "$(BUILD_DIR)"
