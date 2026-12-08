# SIAP public native static library (Linux/GNU).
# Link the profile/ISA-matched QSC library; no enterprise sources.
QSC_ROOT ?= ../../QSC/QSC
SIAP_PROFILE ?= 256
BUILD_DIR ?= build/$(SIAP_PROFILE)
CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -g
CPPFLAGS += -I$(QSC_ROOT) -I. -DNDEBUG
COMMON_FLAGS = -std=gnu11 -ffunction-sections -fdata-sections -pthread -Wall -Wextra -Wpedantic

ifeq ($(SIAP_PROFILE),512)
CPPFLAGS += -DSIAP_EXTENDED_ENCRYPTION
else ifneq ($(SIAP_PROFILE),256)
$(error SIAP_PROFILE must be 256 or 512)
endif

SOURCES = server.c siap.c logger.c
HEADERS = $(wildcard *.h $(QSC_ROOT)/*.h)
OBJECTS = $(addprefix $(BUILD_DIR)/,$(SOURCES:.c=.o))

.PHONY: all clean
all: $(BUILD_DIR)/libsiap.a

$(BUILD_DIR)/%.o: %.c $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON_FLAGS) -c $< -o $@

$(BUILD_DIR)/libsiap.a: $(OBJECTS)
	$(AR) rcs $@ $(OBJECTS)

clean:
	rm -f -- $(OBJECTS) "$(BUILD_DIR)/libsiap.a"
	-rmdir -- "$(BUILD_DIR)"
