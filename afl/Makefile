# Build and run the same harness (csrc/harness.c) under AFL++.
#
#   make -C afl            # build ./sfm_afl and ./sfm_afl_hardened
#   make -C afl fuzz       # fuzz the vulnerable build for $(SECONDS) seconds
#
# afl-clang-fast with -fsanitize=fuzzer links AFL++'s libAFLDriver, which
# supplies main() and calls LLVMFuzzerTestOneInput, so no harness changes are
# needed to switch engines.

# Not CC: make predefines CC=cc, so `CC ?= ...` would silently use gcc.
AFL_CC  ?= afl-clang-fast
CFLAGS  := -std=c11 -g -O1 -fno-omit-frame-pointer -fsanitize=address,fuzzer -I../csrc
SRCS    := ../csrc/sfm.c ../csrc/harness.c
SECONDS ?= 60

all: sfm_afl sfm_afl_hardened

sfm_afl: $(SRCS) ../csrc/sfm.h
	$(AFL_CC) $(CFLAGS) $(SRCS) -o $@

sfm_afl_hardened: $(SRCS) ../csrc/sfm.h
	$(AFL_CC) $(CFLAGS) -DSFM_HARDENED $(SRCS) -o $@

fuzz: sfm_afl
	AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
	afl-fuzz -V $(SECONDS) -i ../corpus -o out -- ./sfm_afl

clean:
	rm -rf sfm_afl sfm_afl_hardened out

.PHONY: all fuzz clean
