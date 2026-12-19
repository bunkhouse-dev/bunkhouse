# Puts Bunkhouse where C4 names its programs, for testing on a machine
# before there is a package. The .deb and the one-line installer replace
# this.
#
#   make build              the three Go programs and the lookup module, in BUILD
#   make go                 the Go programs only (needs Go)
#   make module             the module only (needs a C compiler)
#   make install            as root; DESTDIR= stages the tree elsewhere
#   make uninstall          as root
#
# Paths, from C4: the agent /usr/sbin/bunkhoused, the key lookup
# /usr/libexec/bunkhouse/authorized-keys, the lookup module in the multiarch
# library directory, or /usr/lib64 on the RHEL family. The CLI goes to /usr/bin/bunkhouse. Enrolling is a
# separate step: bunkhoused enroll.

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
BUILD ?= $(ROOT)/dist/install
GO ?= go
CC ?= cc
MULTIARCH ?= $(shell $(CC) -print-multiarch 2>/dev/null)
# The RHEL family has no multiarch directory: its 64-bit libraries are in
# /usr/lib64.
LIBDIR ?= $(if $(MULTIARCH),/usr/lib/$(MULTIARCH),/usr/lib64)

.PHONY: build go module install uninstall

build: go module

go:
	@mkdir -p $(BUILD)
	cd $(ROOT) && CGO_ENABLED=0 $(GO) build -trimpath -o $(BUILD)/ \
		./cmd/bunkhoused ./cmd/bunkhouse ./cmd/bunkhouse-authorized-keys

module:
	$(MAKE) -C $(ROOT)/native/nss CC=$(CC) BUILD=$(BUILD)/nss

install:
	install -d -m 0755 $(DESTDIR)/usr/sbin $(DESTDIR)/usr/bin $(DESTDIR)/usr/libexec/bunkhouse $(DESTDIR)$(LIBDIR)
	install -m 0755 $(BUILD)/bunkhoused $(DESTDIR)/usr/sbin/bunkhoused
	install -m 0755 $(BUILD)/bunkhouse-authorized-keys $(DESTDIR)/usr/libexec/bunkhouse/authorized-keys
	install -m 0755 $(BUILD)/bunkhouse $(DESTDIR)/usr/bin/bunkhouse
	install -m 0644 $(BUILD)/nss/libnss_bunkhouse.so.2 $(DESTDIR)$(LIBDIR)/libnss_bunkhouse.so.2
	if [ -z "$(DESTDIR)" ]; then ldconfig; fi

# Run bunkhoused unenroll first on an enrolled machine.
uninstall:
	rm -f $(DESTDIR)/usr/sbin/bunkhoused $(DESTDIR)/usr/bin/bunkhouse \
		$(DESTDIR)/usr/libexec/bunkhouse/authorized-keys $(DESTDIR)$(LIBDIR)/libnss_bunkhouse.so.2
	-rmdir $(DESTDIR)/usr/libexec/bunkhouse
	if [ -z "$(DESTDIR)" ]; then ldconfig; fi
