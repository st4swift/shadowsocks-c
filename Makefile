CC      ?= cc
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

# Auto-detect OpenSSL headers & libcrypto
OPENSSL_CFLAGS := $(shell pkg-config --cflags libcrypto 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs libcrypto 2>/dev/null)

ifeq ($(OPENSSL_LIBS),)
  ifneq ($(wildcard /opt/homebrew/opt/openssl/include/openssl/evp.h),)
    OPENSSL_CFLAGS := -I/opt/homebrew/opt/openssl/include
    OPENSSL_LIBS   := -L/opt/homebrew/opt/openssl/lib -lcrypto
  else ifneq ($(wildcard /usr/local/opt/openssl/include/openssl/evp.h),)
    OPENSSL_CFLAGS := -I/usr/local/opt/openssl/include
    OPENSSL_LIBS   := -L/usr/local/opt/openssl/lib -lcrypto
  else
    OPENSSL_LIBS   := -lcrypto
  endif
endif

PLATFORM_CFLAGS := -D_POSIX_C_SOURCE=200809L
ifeq ($(UNAME_S),Darwin)
  PLATFORM_CFLAGS += -D_DARWIN_C_SOURCE
endif

CFLAGS  := -std=c23 -Wall -Wextra -Werror -O2 -Isrc $(PLATFORM_CFLAGS) $(OPENSSL_CFLAGS) $(EXTRA_CFLAGS)
LDFLAGS := $(OPENSSL_LIBS) -lpthread $(EXTRA_LDFLAGS)

COMMON_SRCS := \
	src/log.c \
	src/buffer.c \
	src/addr.c \
	src/base64.c \
	src/blake3.c \
	src/xchacha20.c \
	src/replay.c \
	src/crypto.c \
	src/evloop.c \
	src/dns.c

SERVER_SRCS := \
	src/tcp_relay.c \
	src/udp_relay.c \
	src/config.c

CLIENT_SRCS := \
	src/local_tcp.c \
	src/local_udp.c \
	src/sysproxy.c \
	src/client_config.c

COMMON_OBJS := $(COMMON_SRCS:.c=.o)
SERVER_OBJS := $(SERVER_SRCS:.c=.o)
CLIENT_OBJS := $(CLIENT_SRCS:.c=.o)
SERVER_MAIN := src/main.o
CLIENT_MAIN := src/local_main.o

SERVER_TARGET := ss-server
CLIENT_TARGET := ss-local

.PHONY: all clean test asan debian13-x86_64 macos-dist

all: $(SERVER_TARGET) $(CLIENT_TARGET)

$(SERVER_TARGET): $(COMMON_OBJS) $(SERVER_OBJS) $(SERVER_MAIN)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(CLIENT_TARGET): $(COMMON_OBJS) $(CLIENT_OBJS) $(CLIENT_MAIN)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

test_crypto: tests/test_crypto.c $(COMMON_OBJS) $(SERVER_OBJS) $(CLIENT_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test_e2e: tests/test_e2e.c $(COMMON_OBJS) $(SERVER_OBJS) $(CLIENT_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: test_crypto test_e2e
	./test_crypto
	./test_e2e

asan: clean
	$(MAKE) EXTRA_CFLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" \
	        EXTRA_LDFLAGS="-fsanitize=address,undefined" test

macos-dist: all
	mkdir -p dist
	install -m 0755 $(SERVER_TARGET) dist/ss-server-macos-$(UNAME_M)
	install -m 0755 $(CLIENT_TARGET) dist/ss-local-macos-$(UNAME_M)

debian13-x86_64:
	mkdir -p dist
	rm -rf dist/.export-debian13
	docker build --platform linux/amd64 -f Dockerfile.debian13 --target export --output type=local,dest=dist/.export-debian13 .
	install -m 0755 dist/.export-debian13/ss-server-linux-x86_64 dist/ss-server-linux-x86_64
	install -m 0755 dist/.export-debian13/ss-local-linux-x86_64 dist/ss-local-linux-x86_64
	rm -rf dist/.export-debian13

clean:
	rm -f $(COMMON_OBJS) $(SERVER_OBJS) $(CLIENT_OBJS) $(SERVER_MAIN) $(CLIENT_MAIN) \
	      $(SERVER_TARGET) $(CLIENT_TARGET) test_crypto test_e2e
