# SPDX-License-Identifier: MIT OR Apache-2.0
CLANG ?= clang
ARCH_INC := -I/usr/include/$(shell uname -m)-linux-gnu
CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/') $(ARCH_INC)

OBJS := te_tc_classifier.bpf.o te_l2_pw.bpf.o te_end_bpf.bpf.o te_xdp_bench.bpf.o
EXP_OBJS := experimental/te_wg_obfs_proto.bpf.o
# BPF_PROG_TEST_RUN shims (crates/veer-ebpf/tests); not part of `all` and never packaged.
TEST_OBJS := test/te_l2_hwaccel_shim.bpf.o

.PHONY: all experimental test-objs check-headers clean

all: check-headers $(OBJS)

check-headers:
	echo '#include "include/te_l2_abi_v1.h"' | $(CLANG) $(CFLAGS) -x c -fsyntax-only -

experimental: $(EXP_OBJS)

test-objs: $(TEST_OBJS)

%.bpf.o: %.bpf.c
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(EXP_OBJS) $(TEST_OBJS)
