# Makefile -- ACE (AES Concurrent Encryption service)
#
# On a QNX SDP 7.1 / 8.0 host, in a shell where qnxsdp-env.sh has been sourced:
#
#   make                              # x86_64 target (QEMU / VMware)
#   make ARCH=gcc_ntoaarch64le        # Raspberry Pi 4, 64-bit
#   make ARCH=gcc_ntoarmv7le          # 32-bit ARM boards
#   make USE_OPENSSL=1                # link libcrypto instead of the built-in
#                                     # AES/HMAC (OpenSSL must be in the image)
#   make clean
#
# Host-side checks that need no QNX at all:
#
#   make selftest     # NIST / RFC crypto vectors, runs anywhere with a cc
#   make hostcheck    # type-checks server.c and client.c against a stub header
#
# Notes
#   * QNX puts pthreads in libc, so there is no -lpthread here. If your SDP
#     still ships a libpthread, adding it does no harm.
#   * _POSIX_C_SOURCE is deliberately not defined: QNX gates the Neutrino
#     extensions (MsgSendv, name_attach, ...) behind its own feature macros.

ARCH        ?= gcc_ntox86_64
CC          := qcc -V$(ARCH)
CFLAGS      ?= -O2 -g -Wall -Wextra -std=gnu11
LDLIBS      ?=

USE_OPENSSL ?= 0
ifeq ($(USE_OPENSSL),1)
CFLAGS  += -DACE_USE_OPENSSL
LDLIBS  += -lcrypto
endif

HOSTCC      ?= cc

TARGETS = ace_server ace_client

all: $(TARGETS)

ace_server: server.o crypto.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

ace_client: client.o crypto.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c message.h crypto.h
	$(CC) $(CFLAGS) -c -o $@ $<

# ---- host-side crypto proof (no QNX required) ----
selftest: crypto_selftest
	./crypto_selftest

crypto_selftest: crypto.c crypto_selftest.c crypto.h
	$(HOSTCC) -O2 -std=c99 -Wall -Wextra -o $@ crypto.c crypto_selftest.c

# ---- host-side type check of the QNX-only sources ----
# hostcheck/qnx_stub.h declares the QNX API surface; it is never linked.
hostcheck:
	$(HOSTCC) -fsyntax-only -std=gnu11 -Wall -Wextra \
	    -Ihostcheck/include -I. server.c client.c
	@echo "hostcheck: no syntax or type errors"

clean:
	rm -f $(TARGETS) *.o crypto_selftest

.PHONY: all clean selftest hostcheck
