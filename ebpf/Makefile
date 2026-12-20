# SPDX-License-Identifier: MIT OR Apache-2.0
CLANG ?= clang
ARCH_INC := -I/usr/include/$(shell uname -m)-linux-gnu
CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/') $(ARCH_INC)

OBJS := te_tc_classifier.bpf.o te_end_bpf.bpf.o te_wg_obfs_proto.bpf.o te_xdp_bench.bpf.o

.PHONY: all clean

all: $(OBJS)

%.bpf.o: %.bpf.c
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS)
