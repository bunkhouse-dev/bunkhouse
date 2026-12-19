# libnss_bunkhouse.so.2 and its tests. Works with gcc and clang:
#   make                 the shipped library, in build/<compiler>/
#   make check           unit and thread tests under ASan and UBSan, run as UID 0
#   make tsan            the thread test under TSan
#   make fuzz            libFuzzer on the reader core (clang), FUZZ_SECONDS long
#   make tools           mktable, nsstest and bench, for tests/containers.sh

CC ?= cc
BUILD ?= build/$(notdir $(CC))
FUZZ_SECONDS ?= 60

TRIPLE := $(shell $(CC) -dumpmachine)
CET := $(if $(filter x86_64-% i386-% i686-%,$(TRIPLE)),-fcf-protection=full)
# Level 3 where the compiler has it. gcc 11, RHEL 9's, does not, and its C
# library then warns that it treats 3 as 2, which -Werror refuses.
FORTIFY := $(shell printf '\043include <stdio.h>\n' | $(CC) -O2 -Werror -D_FORTIFY_SOURCE=3 -E -x c - >/dev/null 2>&1 && echo 3 || echo 2)

WARN = -std=c11 -Wall -Wextra -Werror -Wshadow -Wpointer-arith \
	-Wstrict-prototypes -Wmissing-prototypes -Wvla
HARDEN = -O2 -fPIC -fvisibility=hidden -fno-strict-aliasing \
	-fstack-protector-strong -fstack-clash-protection $(CET) \
	-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY)
LIB_LDFLAGS = -shared -Wl,-soname,libnss_bunkhouse.so.2 \
	-Wl,--version-script=src/exports.map \
	-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,defs -Wl,--as-needed

# Test programs: the table path of a test build, never of the shipped one.
TEST_DIR = $(abspath $(BUILD))/t
TEST_DEFS = -DBH_TEST_TABLE_PATH='"$(TEST_DIR)/table"'
TEST_WARN = -std=c11 -Wall -Wextra -Werror -Wshadow -Wvla
SAN = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	-fno-sanitize-recover=all
TSAN = -O1 -g -fno-omit-frame-pointer -fsanitize=thread

SRC = src/table.c src/nss_bunkhouse.c
HDR = src/table.h

# The SHA-256 of C4's worked example.
EXAMPLE_SHA256 = 4cb45896c78e59d8ebfc12a57768bd9125f9e878c3370d0ba9fb99e441ced712

.PHONY: all check tsan fuzz tools clean

all: $(BUILD)/libnss_bunkhouse.so.2

$(BUILD)/libnss_bunkhouse.so.2: $(SRC) $(HDR) src/exports.map
	@mkdir -p $(BUILD)
	$(CC) $(WARN) $(HARDEN) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRC) \
		$(LIB_LDFLAGS) $(LDFLAGS) -pthread

$(BUILD)/unit: tests/unit.c tests/gen.c tests/gen.h $(SRC) $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(TEST_WARN) $(SAN) $(TEST_DEFS) -o $@ tests/unit.c tests/gen.c \
		$(SRC) -pthread

$(BUILD)/threads-asan: tests/threads.c tests/gen.c tests/gen.h $(SRC) $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(TEST_WARN) $(SAN) $(TEST_DEFS) -o $@ tests/threads.c \
		tests/gen.c $(SRC) -pthread

$(BUILD)/threads-tsan: tests/threads.c tests/gen.c tests/gen.h $(SRC) $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(TEST_WARN) $(TSAN) $(TEST_DEFS) -o $@ tests/threads.c \
		tests/gen.c $(SRC) -pthread

check: $(BUILD)/libnss_bunkhouse.so.2 $(BUILD)/unit $(BUILD)/threads-asan
	@mkdir -p $(TEST_DIR)
	$(BUILD)/unit
	echo "$(EXAMPLE_SHA256)  $(TEST_DIR)/example.table" | sha256sum -c -
	$(BUILD)/threads-asan
	sh tests/check-lib.sh $(BUILD)/libnss_bunkhouse.so.2

tsan: $(BUILD)/threads-tsan
	@mkdir -p $(TEST_DIR)
	$(BUILD)/threads-tsan

$(BUILD)/fuzz: tests/fuzz.c tests/gen.c tests/gen.h src/table.c $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(TEST_WARN) -O1 -g -fsanitize=fuzzer,address,undefined \
		-fno-sanitize-recover=all -o $@ tests/fuzz.c tests/gen.c src/table.c

fuzz: $(BUILD)/fuzz $(BUILD)/unit
	@mkdir -p $(TEST_DIR) $(BUILD)/corpus
	$(BUILD)/unit >/dev/null
	cp $(TEST_DIR)/example.table $(BUILD)/corpus/example
	$(BUILD)/fuzz -max_total_time=$(FUZZ_SECONDS) -print_final_stats=1 \
		$(BUILD)/corpus

TOOL_FLAGS = $(TEST_WARN) -O2 -g
$(BUILD)/mktable: tests/mktable.c tests/gen.c tests/gen.h
	@mkdir -p $(BUILD)
	$(CC) $(TOOL_FLAGS) -o $@ tests/mktable.c tests/gen.c

$(BUILD)/nsstest: tests/nsstest.c
	@mkdir -p $(BUILD)
	$(CC) $(TOOL_FLAGS) -o $@ tests/nsstest.c -pthread

$(BUILD)/bench: tests/bench.c tests/gen.c tests/gen.h $(SRC) $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(TOOL_FLAGS) $(TEST_DEFS) -o $@ tests/bench.c tests/gen.c \
		$(SRC) -pthread

tools: $(BUILD)/mktable $(BUILD)/nsstest $(BUILD)/bench

clean:
	rm -rf build
