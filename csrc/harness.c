/*
 * harness.c - libFuzzer-style entry point for the SFM parser.
 *
 * The same harness is driven by the Rust/LibAFL fuzzer in this repository
 * and by AFL++ (see afl/Makefile), so both engines exercise identical code.
 */
#include <stddef.h>
#include <stdint.h>

#include "sfm.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct sfm_message msg;

    if (sfm_parse(data, size, &msg) == SFM_OK) {
        sfm_free(&msg);
    }
    return 0;
}

/*
 * ASan defaults baked into the binary (ASAN_OPTIONS still overrides them).
 * abort_on_error=1 matters: by default ASan calls _exit(1) on Linux, which an
 * in-process fuzzer cannot tell apart from a normal exit. With abort() the
 * fuzzer's SIGABRT handler records the input as a crash.
 * Leak checking is off because the fuzzer process forks and restarts.
 */
const char *__asan_default_options(void);
const char *__asan_default_options(void)
{
    return "abort_on_error=1:detect_leaks=0:symbolize=0:print_legend=0:allocator_may_return_null=1";
}
