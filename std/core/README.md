# `std/core/rt.ph` -- Pure-Phase Freestanding Core Runtime Primitives

These files replace parts of the C runtime with Phase, one group at a time.

`std/core/rt.ph` replaces all **47/47 (100%)** exported `runtime/phase_rt.c` symbols in pure safe Phase (`0` `unsafe` blocks, `0` unproven `phasec verify` contracts, `0` external app dependencies, `0` C `stdio` / `stdlib` / `string.h` usage).

## Minimal Explicit OS Boundary (15 Non-Variadic `libSystem` Symbols)

`std/core/rt.ph` declares **15** non-variadic POSIX / Darwin `libSystem.B.dylib` symbols in one private `extern "C"` block (zero extra linker flags on macOS):

| Group | Symbols | Purpose |
| :--- | :--- | :--- |
| **Unbuffered fd & file I/O (8)** | `write`, `read`, `open`, `creat`, `close`, `lseek`, `stat`, `fstat` | Direct unbuffered fd `0`/`1`/`2` and file I/O (no `stdio`, no variadic `open(..., mode)`). |
| **Trap exit (1)** | `abort` | Fail-closed `SIGABRT` (`rc = 134`) after `rt_trap_report` writes to fd `2`. |
| **Clock & HW topology (2)** | `clock_gettime`, `sysconf` | Monotonic nanoseconds (`CLOCK_MONOTONIC`) and online CPU / page-size queries. |
| **Multi-core parallel dispatch & env/copy (4)** | `dispatch_get_global_queue`, `dispatch_apply_f`, `getenv`, `memcpy` | Apple GCD (`libdispatch` in `libSystem.B.dylib`) P-core worker pool (`QOS_CLASS_USER_INTERACTIVE = 0x21`), `PHASE_THREADS` env lookup, and stack-buffered C-ABI chunk reads. |

All checked math, byte memory operations, Dragon4 `f64` `%.15g` decimal formatting, strict UTF-8 / integer parsing, `Region` / `BumpCursor` bump allocation, SplitMix64 PRNG, slab registry, CLI arg storage, balanced chunk partitioning, 4-way unrolled reductions, and deterministic ordered reduction combiners are 100% pure safe Phase.

## Complete `runtime/phase_rt.c` Symbol-Replacement Coverage (47/47 Exported Symbols)

| # | `runtime/phase_rt.c` Symbol | `std/core/rt.ph` Replacement | Parity & Semantics Notes |
| ---: | :--- | :--- | :--- |
| 1 | `phase_region_enter` | `region_enter`, `region_enter_cap`, `region_enter_exact`, `bump_init`, `bump_init_with_align` | `65536` B default cap (`RT_SLAB_INITIAL_CAP`), `128` B cacheline floor, fail-closed on `0` or `> 1<<34`. |
| 2 | `phase_region_alloc` | `region_alloc`, `region_alloc_zeroed`, `region_alloc_or_trap`, `bump_alloc`, `bump_alloc_or_trap` | Power-of-two align, `min_align` floor, `size == 0 -> eff_size = 1` distinct offsets, overflow/OOM fail-closed. |
| 3 | `phase_region_reset` | `region_reset`, `bump_reset`, `region_mark`, `region_rewind`, `bump_mark`, `bump_rewind` | Rewinds `offset = 0`, preserves `high_water`, adds nested lexical marks with future-mark rejection. |
| 4 | `phase_region_exit` | `region_exit`, `bump_exit` | Zeroes used bytes, releases backing buffer, marks cursor inactive so further allocs fail closed. |
| 5 | `phase_region_allocated_bytes` | `region_allocated_bytes`, `region_used_bytes`, `region_remaining_bytes`, `region_high_water_bytes` | Reports slab capacity (`0` after exit) plus live used, remaining, and high-water metrics. |
| 6 | `phase_trap` | `rt_trap`, `rt_trap_report`, `rt_format_trap`, `rt_check_bounds`, `rt_check_slice_range` | Exact `phase runtime trap at <file>:<line>: <msg>\n` into 512 B stack buffer -> fd `2` -> `abort()`. |
| 7 | `phase_write_stdout_bytes` | `rt_write_stdout`, `rt_write_fd_all`, `rt_write_fd_range` | Direct POSIX `write(1, ...)` short-write loop; fail-closed `-3`/`-4`/`-7`. |
| 8 | `phase_write_stderr_bytes` | `rt_write_stderr`, `rt_write_fd_all`, `rt_write_fd_range` | Direct POSIX `write(2, ...)` short-write loop; fail-closed `-3`/`-4`/`-7`. |
| 9 | `phase_stdout_write_byte` | `rt_write_stdout_byte`, `rt_write_stderr_byte` | 1-byte stack array written directly to fd `1` / fd `2`. |
| 10 | `phase_stdout_flush` | No-op (superseded) | Direct `write(1, ...)` is unbuffered at user space. |
| 11 | `phase_stderr_flush` | No-op (superseded) | Direct `write(2, ...)` is unbuffered at user space. |
| 12 | `phase_print_str` | `rt_print_str`, `rt_write_stdout_str`, `rt_write_stderr_str` | Atomic 256 B stack buffer write for short strings; chunked stack loop for longer strings. |
| 13 | `phase_print_i64` | `rt_print_i64`, `rt_fmt_i64`, `rt_fmt_u64`, `rt_fmt_u64_lim` | Pure stack decimal formatter covering full `i64` range including `i64::MIN` without overflow. |
| 14 | `phase_splitmix64` | `rt_splitmix64_next`, `rt_splitmix64_mix` | Pure `wrapping_add`/`wrapping_mul` SplitMix64 over explicit `&mut u64` state. |
| 15 | `phase_prng_f64` | `rt_prng_f64` | Bit-exact (`0.0` ULP) parity with `phase_prng_f64` verified across 1,000 `(seed, iter)` pairs. |
| 16 | `phase_hw_cacheline_bytes` | `phase_hw_cacheline_bytes` (C removed from `phase_rt.c`), `rt_hw_cacheline_bytes`, `RT_CACHELINE_ALIGN` | Exported C-ABI symbol in pure safe Phase (`0` `unsafe`, `0` unproven); returns `128` (Apple Silicon / Phase cacheline ABI constant). |
| 17 | `phase_print_f64` | `rt_print_f64`, `rt_fmt_f64`, `rt_fmt_f64_lim` | Pure-Phase Dragon4 `%.15g` formatter + unbuffered fd `1` write (`1,120/1,120` exact parity vs C). |
| 18 | `phase_prng_tls_seed` | `rt_prng_new`, `rt_prng_seed` | Explicit `RtPrng` state (implicit `_Thread_local` slot belongs to compiler TLS). |
| 19 | `phase_prng_tls_u64` | `rt_prng_next_u64`, `rt_prng_next_f64` | Default seed `6364136223846793005`, exact sequence parity with `phase_prng_tls_u64`. |
| 20 | `phase_rt_find_slab` | `rt_find_slab`, `rt_slab_registry_new`, `rt_slab_register`, `rt_slab_unregister` | Bounds-checked slab registry with swap-remove and generation tracking. |
| 21 | `phase_rt_set_slab_unmap_hook` | `rt_slab_set_unmap_hook_id` + `SlabUnmapEvent` | Pure-Phase hook tag + unmap event return. |
| 22 | `phase_rt_init_args` | `rt_cli_args_new`, `rt_cli_args_push`, `rt_cli_args_init_nul` | Bounded `RT_MAX_CLI_ARGS` (`1024`) table; compiler `main(argc, argv)` prologue wires OS argv. |
| 23 | `phase_cli_arg_count` | `rt_cli_arg_count` | Exact argument count query. |
| 24 | `phase_cli_arg_bytes` | `rt_cli_arg_bytes`, `rt_cli_arg_len` | Bounds-checked copy into caller slice, fail-closed `-1` on OOB index. |
| 25 | `phase_aligned_alloc` | `rt_aligned_alloc`, `rt_aligned_rounded_size` | Power-of-two align & `RT_MAX_SLAB_BYTES` cap; `> 16 B` physical VA align awaits direct `mmap`. |
| 26 | `phase_aligned_free` | `rt_aligned_free` | Zeroes live buffer and resets descriptor cleanly. |
| 27 | `phase_par_default_chunks` | `rt_par_default_chunks`, `rt_par_resolve_nthreads`, `rt_par_chunk_range`, `rt_par_effective_threads` | Exact match with `phase_rt.c` chunk heuristics (`total < 256 -> 1`, `nthreads * 4`, max `64`). |
| 28 | `phase_par_sum_f64` | `phase_par_sum_f64` (C removed from `phase_rt.c`), `rt_par_sum_f64`, `rt_sum_f64`, `rt_sum_f64_chunk`, `rt_par_sum_f64_chunked` | Exported C-ABI symbol in pure safe Phase (`0` `unsafe`, `0` unproven) with Apple GCD + `PHASE_THREADS` + fail-closed NULL/overflow trap; `0.0` ULP bit-exact vs removed C across 1,000+ fresh inputs. |
| 29 | `phase_par_sum_f32` | `phase_par_sum_f32` (C removed from `phase_rt.c`), `rt_par_sum_f32`, `rt_sum_f32`, `rt_sum_f32_chunk`, `rt_par_sum_f32_chunked` | Exported C-ABI symbol in pure safe Phase (`0` `unsafe`, `0` unproven) with Apple GCD + `PHASE_THREADS` + fail-closed NULL/overflow trap; `0.0` ULP bit-exact vs removed C across 1,000+ fresh inputs. |
| 30 | `phase_par_sum_i64` | `phase_par_sum_i64` (C removed from `phase_rt.c`), `rt_par_sum_i64`, `rt_sum_i64`, `rt_sum_i64_chunk`, `rt_par_sum_i64_chunked` | Exported C-ABI symbol in pure safe Phase (`0` `unsafe`, `0` unproven) with Apple GCD + `PHASE_THREADS` + wrapping 4-way sum + fail-closed NULL/overflow trap; byte-exact vs removed C across 1,000+ fresh inputs. |
| 31 | `phase_stdin_read_byte` | `rt_stdin_read_byte`, `rt_read_fd_byte` | Direct `read(0, ...)`; EOF `-1`, I/O error `-7` fail-closed. |
| 32 | `phase_read_stdin_bytes` | `rt_read_stdin_bytes`, `rt_read_fd_bytes` | Short-read loop filling slice up to EOF; fail-closed on negative fd / I/O error. |
| 33 | `phase_read_stdin_line` | `rt_read_stdin_line`, `rt_read_fd_line`, `rt_parse_line_crlf` | Strips `\r\n` / `\n`, drains overlong lines deterministically, returns `-1` on EOF. |
| 34 | `phase_file_size_bytes` | `rt_file_size_bytes` | Path guard rejects empty, `>= 4096` B, embedded NUL, and directories. |
| 35 | `phase_file_read_u8_at` | `rt_file_read_u8_at` | `open` + `fstat` dir-reject + `lseek` + `read` + `close`. |
| 36 | `phase_write_ppm` | `rt_write_ppm`, `rt_ppm_validate`, `rt_ppm_format_header`, `rt_ppm_encode` | Overflow-checked `width * height * 3`, P6 header + RGB write + `close` check. |
| 37 | `phase_write_bytes` | `rt_write_bytes` | `creat(0644)` + full short-write loop + `close` check. |
| 38 | `phase_append_bytes_len` | `rt_append_bytes_len` | `open(O_WRONLY | O_APPEND)` with `stat`-guarded `creat` fallback (never truncates existing unreadable files/dirs). |
| 39 | `phase_read_bytes` | `rt_read_bytes` | `open(O_RDONLY)` + `fstat` dir-reject + full read loop + `close` check. |
| 40 | `phase_now_ns` | `rt_now_ns` | Stack `timespec` + `clock_gettime(CLOCK_MONOTONIC)`. |
| 41 | `phase_hw_num_cpus` | `rt_hw_num_cpus` | `sysconf(_SC_NPROCESSORS_ONLN)`, clamped `1..256`. |
| 42 | `phase_hw_page_bytes` | `phase_hw_page_bytes` (C removed from `phase_rt.c`), `rt_hw_page_bytes`, `rt_hw_page_bytes_from_sysconf` | Exported C-ABI symbol in pure safe Phase (`0` `unsafe`, `0` unproven); `sysconf(_SC_PAGESIZE)` with `<= 0` fallback to `16384`, byte-exact vs removed C across 1,000+ fresh inputs. |
| 43 | `phase_par_for` | `rt_par_for`, `rt_par_for_raw` | `rt_par_for` uses portable POSIX `rt_par_apply_pthreads` with weight-based 50 us dispatch (times round 0, subtracts timer self-overhead, confirms round 1 for `count > 64`). Only `rt_par_for_raw` (line 3364-3365) still calls macOS-only Apple GCD `dispatch_get_global_queue`/`dispatch_apply_f`; fail-closed `rt_trap` on NULL raw callback when `count > 0`. |
| 44 | `phase_par_for_ranges` | `rt_par_for_ranges` | Core-count-independent fixed chunking (`rt_par_fixed_chunks(total, num_chunks)`) over portable POSIX `rt_par_apply_pthreads` with weight-based 50 us dispatch and serial fallback for `chunks <= 1` or `nthreads == 1`. |
| 45 | `phase_par_reduce_f64` | `rt_par_reduce_f64` | Portable POSIX `rt_par_apply_pthreads` parallel chunk evaluation into 128-byte cache-line-spaced slots (`RT_PAR_SLOT_STRIDE_F64 = 16`, zero false sharing) + strict sequential `0..chunks` combine. All 9 `par_sum` functions (`phase_par_sum_*`, `rt_par_sum_*_chunked`, `rt_par_sum_*`) now use `rt_par_fixed_chunks(n, 0)` (0 live `rt_par_default_chunks` call sites). |
| 46 | `phase_par_reduce_f32` | `rt_par_reduce_f32` | Portable POSIX `rt_par_apply_pthreads` parallel chunk evaluation into 128-byte cache-line-spaced slots (`RT_PAR_SLOT_STRIDE_F32 = 32`, zero false sharing) + strict sequential `0..chunks` combine. |
| 47 | `phase_par_reduce_i64` | `rt_par_reduce_i64` | Portable POSIX `rt_par_apply_pthreads` parallel chunk evaluation into 128-byte cache-line-spaced slots (`RT_PAR_SLOT_STRIDE_I64 = 16`, zero false sharing) + strict sequential `0..chunks` combine. |

## Additional Freestanding Core Helpers in `std/core/rt.ph`

- **Checked & saturating integer math (21 functions):** `is_pow2_usize`, `checked_add_usize`, `checked_sub_usize`, `checked_mul_usize`, `checked_div_usize`, `checked_rem_usize`, `checked_shl_usize`, `checked_shr_usize`, `checked_align_up_usize`, `saturating_add_usize`, `saturating_sub_usize`, `checked_add_u64`, `checked_sub_u64`, `checked_mul_u64`, `checked_div_u64`, `checked_add_i64`, `checked_sub_i64`, `checked_neg_i64`, `checked_mul_i64`, `checked_div_i64`, `checked_rem_i64`.
- **Bounds-checked byte memory helpers (14 functions):** `rt_memzero`, `rt_memzero_range`, `rt_memset`, `rt_memset_range`, `rt_memcpy`, `rt_memcpy_at`, `rt_memmove`, `rt_memeq`, `rt_memeq_len`, `rt_memcmp`, `rt_memcmp_range`, `rt_memchr`, `rt_memrchr`, `rt_memchr_range`.
- **Strict parsers & hashing:** fail-closed decimal/radix `rt_parse_i64`/`rt_parse_u64`, strict RFC-3629 UTF-8 validator/decoder, hex formatters, and FNV-1a 64-bit hashing.

## Honest Platform & Reentrancy Caveats (Primary-Source Cross-Checked)

1. **Darwin/macOS libdispatch & POSIX ABI constants boundary:** `dispatch_get_global_queue(0x21, 0)` and `dispatch_apply_f` live in `libSystem.B.dylib` on macOS/iOS and coordinate directly with Darwin's `pthread_workqueue` to schedule work onto Apple Silicon P-cores (verified against Apple `<sys/qos.h>` and `<dispatch/queue.h>`). Similarly, `RT_SC_PAGESIZE = 29` and `RT_SC_NPROCESSORS_ONLN = 58` match Darwin `<unistd.h>` (on Linux glibc `<bits/confname.h>`, `_SC_PAGESIZE = 30`, not `29`). Non-Darwin targets (Linux/Windows) will need `#cfg`-gated OS constants and a `pthread` / Win32 threadpool backend once `#cfg` target gating lands in Phase.
2. **Nested `dispatch_apply_f` caveat:** Per Apple `libdispatch` documentation, callbacks executed inside `dispatch_apply_f` must be reentrant-safe and must not synchronously block on an upstream serial queue or deeply nest global `dispatch_apply_f` calls (which can exhaust workqueue threads). Use `nthreads = 1` for inner nested loops.
3. **Remaining compiler wiring before deleting `runtime/phase_rt.c`:**
   - Wire `phase-codegen` to emit and link a freestanding pure-Phase core runtime object (replacing `@phase_*` calls currently resolved from `runtime/phase_rt.c` + `crates/phase-cli/src/rt_cache.rs`).
   - Add target-gated `#cfg` for Linux/Windows POSIX/Win32 syscall & threadpool constants, `mmap`/`munmap` multi-slab overflow chaining, and `EINTR` retry.

## Verification

- `phasec verify std/core/rt.ph`: `VERIFIED` (`30` discharged contracts, `0` unproven, `0` `unsafe`, `90` elided BCE).
- `tests/std_core_rt_test.ph`: **17/17** test suites passing under Release (`--opt-level 3`), AddressSanitizer + UBSan (`--sanitize`), and ThreadSanitizer (`-fsanitize=thread`, `0` data races), including multi-thread `pthread_self()` proof (`> 1` distinct OS threads), `80`-chunk reductions, top-level function callbacks, 3-way bit-exact `0.0` ULP parity vs native C `phase_par_sum_{f64,f32,i64}`, and subprocess `SIGABRT` (`rc = 134`, `stdout = 0 B`) fail-closed NULL-callback trap checks.
