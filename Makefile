CC      ?= cc
UNAME_S := $(shell uname -s)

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

CORE_SRCS := \
	src/log.c \
	src/buffer.c \
	src/addr.c \
	src/base64.c \
	src/blake3.c \
	src/xchacha20.c \
	src/replay.c \
	src/crypto.c \
	src/evloop.c \
	src/dns.c \
	src/tcp_relay.c \
	src/udp_relay.c \
	src/config.c

CORE_OBJS := $(CORE_SRCS:.c=.o)
MAIN_OBJ  := src/main.o

TARGET := ss-server

.PHONY: all clean test asan debian13-x86_64

all: $(TARGET)

$(TARGET): $(CORE_OBJS) $(MAIN_OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

test_crypto: tests/test_crypto.c $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test_e2e: tests/test_e2e.c $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: test_crypto test_e2e
	./test_crypto
	./test_e2e

asan: clean
	$(MAKE) EXTRA_CFLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" \
	        EXTRA_LDFLAGS="-fsanitize=address,undefined" test

debian13-x86_64:
	mkdir -p dist
	rm -rf dist/.export-debian13
	docker build --platform linux/amd64 -f Dockerfile.debian13 --target export --output type=local,dest=dist/.export-debian13 .
	install -m 0755 dist/.export-debian13/ss-server-linux-x86_64 dist/ss-server-linux-x86_64
	rm -rf dist/.export-debian13

clean:
	rm -f $(CORE_OBJS) $(MAIN_OBJ) $(TARGET) test_crypto test_e2e
