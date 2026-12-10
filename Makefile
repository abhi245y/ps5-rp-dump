PS5_PAYLOAD_SDK ?= ../ps5-discord/.deps/ps5-payload-sdk
SDK := $(abspath $(PS5_PAYLOAD_SDK))
CC_PS5 ?= $(SDK)/bin/prospero-clang
CC ?= cc
HOST_SANITIZERS ?= -fsanitize=address,undefined
CFLAGS := -std=gnu11 -Wall -Wextra -Werror -Isrc
.PHONY: all test clean
all: build/rp-dump.elf
build/rp-dump.elf: src/main.c src/dump.c src/dump.h src/tar.c src/tar.h
	mkdir -p build
	$(CC_PS5) $(CFLAGS) -O2 -DRP_PS5 -Wl,-Map,build/rp-dump.map -o $@ src/main.c src/dump.c src/tar.c
build/dump-test: tests/dump_test.c src/dump.c src/dump.h
	mkdir -p build
	$(CC) $(CFLAGS) -g -O1 $(HOST_SANITIZERS) -fno-omit-frame-pointer -o $@ tests/dump_test.c src/dump.c
build/tar-test: tests/tar_test.c src/tar.c src/tar.h
	mkdir -p build
	$(CC) $(CFLAGS) -g -O1 $(HOST_SANITIZERS) -fno-omit-frame-pointer -o $@ tests/tar_test.c src/tar.c
test: build/dump-test build/tar-test
	./build/dump-test
	./build/tar-test
clean:
	rm -rf build
