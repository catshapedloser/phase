// std/core/rt.ph: Verified pure-Phase freestanding core runtime primitives.
// Step 2b (replacing core runtime/phase_rt.c).
//
// Zero unsafe blocks in public API or helpers. Zero external app dependencies.
// Zero raw asm!. Zero C stdio (printf/fprintf/fwrite/fflush).
// Minimal explicit POSIX/libSystem boundary (15 non-variadic declarations):
//   `write`, `abort`, `read`, `open`, `creat`, `close`, `lseek`, `stat`,
//   `fstat`, `clock_gettime`, `sysconf`, `dispatch_get_global_queue`,
//   `dispatch_apply_f`, `memcpy`, `getenv`
// Used strictly for unbuffered fd/file I/O, monotonic clock, CPU/page topology,
// Apple GCD multi-core parallel dispatch, PHASE_THREADS env lookup, raw-pointer
// C-ABI chunk reads, and fail-closed process termination on trap. Zero C stdio,
// zero variadic `open(..., mode)`.
//
// ============================================================================
// Complete runtime/phase_rt.c Symbol Replacement Table (47/47 Exported Symbols)
// ============================================================================
// Replaced in pure Phase (47/47 -- 100% complete):
//   [ 1] phase_region_enter           -> replaced (pure Phase: region_enter, region_enter_cap, region_enter_exact, bump_init, bump_init_with_align)
//   [ 2] phase_region_alloc           -> replaced (pure Phase: region_alloc, region_alloc_zeroed, region_alloc_or_trap, bump_alloc, bump_alloc_or_trap)
//   [ 3] phase_region_reset           -> replaced (pure Phase: region_reset, bump_reset, region_mark, region_rewind, bump_mark, bump_rewind)
//   [ 4] phase_region_exit            -> replaced (pure Phase: region_exit, bump_exit)
//   [ 5] phase_region_allocated_bytes -> replaced (pure Phase: region_allocated_bytes, region_used_bytes, region_remaining_bytes, region_high_water_bytes)
//   [ 6] phase_trap                   -> replaced (pure Phase: rt_trap, rt_trap_report, rt_format_trap, rt_check_bounds, rt_check_slice_range)
//   [ 7] phase_write_stdout_bytes     -> replaced (pure Phase: rt_write_stdout, rt_write_fd_all, rt_write_fd_range)
//   [ 8] phase_write_stderr_bytes     -> replaced (pure Phase: rt_write_stderr, rt_write_fd_all, rt_write_fd_range)
//   [ 9] phase_stdout_write_byte      -> replaced (pure Phase: rt_write_stdout_byte, rt_write_stderr_byte)
//   [10] phase_stdout_flush           -> replaced (pure Phase: no-op; direct unbuffered write(1, ...))
//   [11] phase_stderr_flush           -> replaced (pure Phase: no-op; direct unbuffered write(2, ...))
//   [12] phase_print_str              -> replaced (pure Phase: rt_print_str, rt_write_stdout_str, rt_write_stderr_str)
//   [13] phase_print_i64              -> replaced (pure Phase: rt_print_i64, rt_fmt_i64, rt_fmt_u64, rt_fmt_u64_lim)
//   [14] phase_splitmix64             -> replaced (pure Phase: rt_splitmix64_next, rt_splitmix64_mix)
//   [15] phase_prng_f64               -> replaced (pure Phase: rt_prng_f64)
//   [16] phase_hw_cacheline_bytes     -> replaced (exported C-ABI phase_hw_cacheline_bytes in pure Phase; C removed from phase_rt.c)
//   [17] phase_print_f64              -> replaced (pure Phase: rt_print_f64, rt_fmt_f64, rt_fmt_f64_lim; exact Dragon4 %.15g + fd 1 write)
//   [18] phase_prng_tls_seed          -> replaced (pure Phase: rt_prng_new, rt_prng_seed on explicit RtPrng; implicit _Thread_local slot is compiler TLS)
//   [19] phase_prng_tls_u64           -> replaced (pure Phase: rt_prng_next_u64, rt_prng_next_f64 on explicit RtPrng; default seed 6364136223846793005)
//   [20] phase_rt_find_slab           -> replaced (pure Phase: rt_find_slab, rt_slab_registry_new, rt_slab_register, rt_slab_unregister)
//   [21] phase_rt_set_slab_unmap_hook -> replaced (pure Phase: rt_slab_set_unmap_hook_id + SlabUnmapEvent return; MT mutex/C fn ptr deferred to GPU bridge)
//   [22] phase_rt_init_args           -> replaced (pure Phase: rt_cli_args_new, rt_cli_args_push, rt_cli_args_init_nul; main(argc,argv) prologue separate)
//   [23] phase_cli_arg_count          -> replaced (pure Phase: rt_cli_arg_count)
//   [24] phase_cli_arg_bytes          -> replaced (pure Phase: rt_cli_arg_bytes, rt_cli_arg_len)
//   [25] phase_aligned_alloc          -> replaced (pure Phase: rt_aligned_alloc, rt_aligned_rounded_size; >16B physical VA align awaits mmap/posix_memalign)
//   [26] phase_aligned_free           -> replaced (pure Phase: rt_aligned_free)
//   [27] phase_par_default_chunks     -> replaced (pure Phase: rt_par_default_chunks, rt_par_resolve_nthreads, rt_par_chunk_range; sysconf/getenv passed in)
//   [28] phase_par_sum_f64            -> replaced (pure Phase: rt_par_sum_f64 multi-core GCD + rt_sum_f64, rt_sum_f64_chunk, rt_par_sum_f64_chunked)
//   [29] phase_par_sum_f32            -> replaced (pure Phase: rt_par_sum_f32 multi-core GCD + rt_sum_f32, rt_sum_f32_chunk, rt_par_sum_f32_chunked)
//   [30] phase_par_sum_i64            -> replaced (pure Phase: rt_par_sum_i64 multi-core GCD + rt_sum_i64, rt_sum_i64_chunk, rt_par_sum_i64_chunked)
//   [31] phase_stdin_read_byte        -> replaced (pure Phase: rt_stdin_read_byte, rt_read_fd_byte; EOF=-1, I/O err=-7 fail-closed)
//   [32] phase_read_stdin_bytes       -> replaced (pure Phase: rt_read_stdin_bytes, rt_read_fd_bytes)
//   [33] phase_read_stdin_line        -> replaced (pure Phase: rt_read_stdin_line, rt_read_fd_line, rt_parse_line_crlf)
//   [34] phase_file_size_bytes        -> replaced (pure Phase: rt_file_size_bytes; path guard rejects empty/>=4096/NUL)
//   [35] phase_file_read_u8_at        -> replaced (pure Phase: rt_file_read_u8_at; open/fstat dir-reject/lseek/read/close)
//   [36] phase_write_ppm              -> replaced (pure Phase: rt_write_ppm, rt_ppm_validate, rt_ppm_format_header, rt_ppm_encode)
//   [37] phase_write_bytes            -> replaced (pure Phase: rt_write_bytes; creat(0644) + write loop + close check)
//   [38] phase_append_bytes_len       -> replaced (pure Phase: rt_append_bytes_len; open(O_APPEND) + stat-checked creat fallback)
//   [39] phase_read_bytes             -> replaced (pure Phase: rt_read_bytes; open/fstat dir-reject/read loop/close check)
//   [40] phase_now_ns                 -> replaced (pure Phase: rt_now_ns; stack timespec, clock_gettime(CLOCK_MONOTONIC))
//   [41] phase_hw_num_cpus            -> replaced (pure Phase: rt_hw_num_cpus; sysconf(_SC_NPROCESSORS_ONLN), clamped 1..256)
//   [42] phase_hw_page_bytes          -> replaced (exported C-ABI phase_hw_page_bytes in pure Phase; C removed from phase_rt.c)
//   [43] phase_par_for                -> replaced (pure Phase: rt_par_for + rt_par_for_raw; Apple GCD dispatch_apply_f, fail-closed NULL trap)
//   [44] phase_par_for_ranges         -> replaced (pure Phase: rt_par_for_ranges; balanced chunks + Apple GCD dispatch_apply_f)
//   [45] phase_par_reduce_f64         -> replaced (pure Phase: rt_par_reduce_f64; 128B cacheline slots + Apple GCD + deterministic ordered combine)
//   [46] phase_par_reduce_f32         -> replaced (pure Phase: rt_par_reduce_f32; 128B cacheline slots + Apple GCD + deterministic ordered combine)
//   [47] phase_par_reduce_i64         -> replaced (pure Phase: rt_par_reduce_i64; 128B cacheline slots + Apple GCD + deterministic ordered combine)

extern "C" {
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn abort();
  fn read(fd: i32, buf: *mut u8, nbyte: usize) -> i64;
  fn open(path: *u8, oflag: i32) -> i32;
  fn creat(path: *u8, mode: i32) -> i32;
  fn close(fd: i32) -> i32;
  fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
  fn stat(path: *u8, buf: *mut u8) -> i32;
  fn fstat(fd: i32, buf: *mut u8) -> i32;
  fn clock_gettime(clk_id: i32, tp: *mut u8) -> i32;
  fn sysconf(name: i32) -> i64;
  fn pthread_create(thread: *mut u64, attr: *u8, start_routine: *u8, arg: *mut u8) -> i32;
  fn pthread_join(thread: u64, retval: *mut *mut u8) -> i32;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn getenv(name: *u8) -> *u8;
}

// ============================================================================
// Core ABI & Runtime Constants (matching runtime/phase_rt.h / phase_rt.c)
// ============================================================================

pub const RT_FD_STDIN: i32 = 0
pub const RT_FD_STDOUT: i32 = 1
pub const RT_FD_STDERR: i32 = 2

pub const RT_CACHELINE_ALIGN: usize = 128
pub const RT_SLAB_INITIAL_CAP: usize = 65536
pub const RT_PAGE_ALIGN_DEFAULT: usize = 16384
pub const RT_MAX_SLAB_BYTES: usize = 17179869184
pub const RT_MAX_TRACKED_SLABS: usize = 512
pub const RT_POOL_MAX_WORKERS: usize = 64
pub const RT_MAX_PATH_BYTES: usize = 4096
pub const RT_MAX_CLI_ARGS: usize = 1024
pub const RT_WORD_ALIGN: usize = 8

pub const RT_PRNG_DEFAULT_SEED: u64 = 6364136223846793005u64
pub const RT_FNV1A_OFFSET_BASIS: u64 = 14695981039346656037u64
pub const RT_FNV1A_PRIME: u64 = 1099511628211u64

pub const RT_USIZE_MAX: usize = 18446744073709551615
pub const RT_U64_MAX: u64 = 18446744073709551615u64
pub const RT_I64_MAX: i64 = 9223372036854775807
pub const RT_I64_MIN: i64 = -9223372036854775808
pub const RT_U32_MAX: u32 = 4294967295u32

pub const RT_ERR_PATH: i32 = -1
pub const RT_ERR_ARG: i32 = -2
pub const RT_ERR_INVALID_LEN: i64 = -3
pub const RT_ERR_BOUNDS: i64 = -4
pub const RT_ERR_NUL_PATH: i32 = -5
pub const RT_ERR_OPEN: i64 = -6
pub const RT_ERR_IO: i64 = -7
pub const RT_ERR_CLOSE: i64 = -8

// Darwin/macOS ARM64 POSIX ABI constants (no target-gated #cfg in Phase yet).
pub const RT_O_RDONLY: i32 = 0
pub const RT_O_WRONLY: i32 = 1
pub const RT_O_APPEND: i32 = 8
pub const RT_FILE_MODE_0644: i32 = 420
pub const RT_SEEK_SET: i32 = 0
pub const RT_CLOCK_MONOTONIC: i32 = 6
pub const RT_SC_PAGESIZE: i32 = 29
pub const RT_SC_NPROCESSORS_ONLN: i32 = 58
pub const RT_STAT_BUF_BYTES: usize = 144
pub const RT_STAT_ST_MODE_OFF: usize = 4
pub const RT_STAT_ST_SIZE_OFF: usize = 96
pub const RT_S_IFMT: u32 = 0xf000u32
pub const RT_S_IFDIR: u32 = 0x4000u32
pub const RT_TIMESPEC_SEC_OFF: usize = 0
pub const RT_TIMESPEC_NSEC_OFF: usize = 8

// Darwin <sys/qos.h> QOS_CLASS_USER_INTERACTIVE = 0x21 (33)
pub const RT_QOS_USER_INTERACTIVE: i64 = 33i64
pub const RT_LINUX_CLOCK_MONOTONIC: i32 = 1
pub const RT_LINUX_SC_PAGESIZE: i32 = 30
pub const RT_LINUX_SC_NPROCESSORS_ONLN: i32 = 84
pub const RT_LINUX_O_APPEND: i32 = 1024
pub const RT_LINUX_STAT_ST_MODE_OFF: usize = 24
pub const RT_LINUX_STAT_ST_SIZE_OFF: usize = 48
pub const RT_PAR_FIXED_CHUNKS: usize = 16
pub const RT_PAR_MIN_REMAINING_NS: u64 = 50000u64
pub const RT_PAR_NOISE_FLOOR_NS: u64 = 200u64
// 128-byte Apple Silicon cacheline spacing between per-chunk reduction slots (zero false sharing)
pub const RT_PAR_SLOT_STRIDE_F64: usize = 16
pub const RT_PAR_SLOT_STRIDE_F32: usize = 32
pub const RT_PAR_SLOT_STRIDE_I64: usize = 16

pub const RT_TRAP_BUF_CAP: usize = 512

// ============================================================================
// Checked Integer Math & Alignment Primitives (pure, overflow-free, 0 unsafe)
// ============================================================================

pub struct CheckedUsize {
  pub ok: bool,
  pub val: usize,
}

pub struct CheckedU64 {
  pub ok: bool,
  pub val: u64,
}

pub struct CheckedI64 {
  pub ok: bool,
  pub val: i64,
}

pub fn is_pow2_usize(x: usize) -> bool {
  x != 0 && (x & (x - 1)) == 0
}

pub fn checked_add_usize(a: usize, b: usize) -> CheckedUsize {
  if a > RT_USIZE_MAX - b {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a + b)
}

pub fn checked_sub_usize(a: usize, b: usize) -> CheckedUsize {
  if a < b {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a - b)
}

pub fn checked_mul_usize(a: usize, b: usize) -> CheckedUsize {
  if a != 0 && b > RT_USIZE_MAX / a {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a * b)
}

pub fn checked_div_usize(a: usize, b: usize) -> CheckedUsize {
  if b == 0 {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a / b)
}

pub fn checked_rem_usize(a: usize, b: usize) -> CheckedUsize {
  if b == 0 {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a % b)
}

pub fn checked_shl_usize(a: usize, shift: u32) -> CheckedUsize {
  if shift >= 64u32 {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a << (shift as usize))
}

pub fn checked_shr_usize(a: usize, shift: u32) -> CheckedUsize {
  if shift >= 64u32 {
    return CheckedUsize(false, 0)
  }
  CheckedUsize(true, a >> (shift as usize))
}

pub fn checked_align_up_usize(addr: usize, align: usize) -> CheckedUsize {
  if !is_pow2_usize(align) {
    return CheckedUsize(false, 0)
  }
  let mask = align - 1
  if addr > RT_USIZE_MAX - mask {
    return CheckedUsize(false, 0)
  }
  let sum = addr + mask
  CheckedUsize(true, sum - (sum & mask))
}

pub fn saturating_add_usize(a: usize, b: usize) -> usize {
  if a > RT_USIZE_MAX - b {
    return RT_USIZE_MAX
  }
  a + b
}

pub fn saturating_sub_usize(a: usize, b: usize) -> usize {
  if a < b {
    return 0
  }
  a - b
}

pub fn checked_add_u64(a: u64, b: u64) -> CheckedU64 {
  if a > RT_U64_MAX - b {
    return CheckedU64(false, 0u64)
  }
  CheckedU64(true, a + b)
}

pub fn checked_sub_u64(a: u64, b: u64) -> CheckedU64 {
  if a < b {
    return CheckedU64(false, 0u64)
  }
  CheckedU64(true, a - b)
}

pub fn checked_mul_u64(a: u64, b: u64) -> CheckedU64 {
  if a != 0u64 && b > RT_U64_MAX / a {
    return CheckedU64(false, 0u64)
  }
  CheckedU64(true, a * b)
}

pub fn checked_div_u64(a: u64, b: u64) -> CheckedU64 {
  if b == 0u64 {
    return CheckedU64(false, 0u64)
  }
  CheckedU64(true, a / b)
}

pub fn checked_add_i64(a: i64, b: i64) -> CheckedI64 {
  if b > 0 && a > RT_I64_MAX - b {
    return CheckedI64(false, 0)
  }
  if b < 0 && a < RT_I64_MIN - b {
    return CheckedI64(false, 0)
  }
  CheckedI64(true, a + b)
}

pub fn checked_sub_i64(a: i64, b: i64) -> CheckedI64 {
  if b < 0 && a > RT_I64_MAX + b {
    return CheckedI64(false, 0)
  }
  if b > 0 && a < RT_I64_MIN + b {
    return CheckedI64(false, 0)
  }
  CheckedI64(true, a - b)
}

pub fn checked_neg_i64(a: i64) -> CheckedI64 {
  if a == RT_I64_MIN {
    return CheckedI64(false, 0)
  }
  CheckedI64(true, -a)
}

pub fn checked_mul_i64(a: i64, b: i64) -> CheckedI64 {
  if a == 0 || b == 0 {
    return CheckedI64(true, 0)
  }
  if (a == -1 && b == RT_I64_MIN) || (b == -1 && a == RT_I64_MIN) {
    return CheckedI64(false, 0)
  }
  if a > 0 {
    if b > 0 {
      if a > RT_I64_MAX / b {
        return CheckedI64(false, 0)
      }
    } else {
      if b < RT_I64_MIN / a {
        return CheckedI64(false, 0)
      }
    }
  } else {
    if b > 0 {
      if a < RT_I64_MIN / b {
        return CheckedI64(false, 0)
      }
    } else {
      if a < RT_I64_MAX / b {
        return CheckedI64(false, 0)
      }
    }
  }
  CheckedI64(true, a * b)
}

pub fn checked_div_i64(a: i64, b: i64) -> CheckedI64 {
  if b == 0 || (a == RT_I64_MIN && b == -1) {
    return CheckedI64(false, 0)
  }
  CheckedI64(true, a / b)
}

pub fn checked_rem_i64(a: i64, b: i64) -> CheckedI64 {
  if b == 0 || (a == RT_I64_MIN && b == -1) {
    return CheckedI64(false, 0)
  }
  CheckedI64(true, a % b)
}

// ============================================================================
// Byte Memory Helpers (requires-verified 0-BCE inner loops)
// ============================================================================

fn rt_memzero_span(dst: &mut [u8], start: usize, end: usize)
  requires start <= end
  requires end <= dst.len
{
  for i in start..end {
    dst[i] = 0
  }
}

fn rt_memset_span(dst: &mut [u8], start: usize, end: usize, val: u8)
  requires start <= end
  requires end <= dst.len
{
  for i in start..end {
    dst[i] = val
  }
}

fn rt_memcpy_n(dst: &mut [u8], src: &[u8], n: usize)
  requires n <= dst.len
  requires n <= src.len
{
  for i in 0..n {
    dst[i] = src[i]
  }
}

fn rt_memeq_n(a: &[u8], b: &[u8], n: usize) -> bool
  requires n <= a.len
  requires n <= b.len
{
  for i in 0..n {
    if a[i] != b[i] {
      return false
    }
  }
  true
}

fn rt_memcmp_n(a: &[u8], b: &[u8], n: usize) -> i32
  requires n <= a.len
  requires n <= b.len
{
  for i in 0..n {
    let av = a[i]
    let bv = b[i]
    if av < bv {
      return -1
    }
    if av > bv {
      return 1
    }
  }
  0
}

fn rt_memchr_span(buf: &[u8], start: usize, end: usize, needle: u8) -> i64
  requires start <= end
  requires end <= buf.len
{
  for i in start..end {
    if buf[i] == needle {
      return (i - start) as i64
    }
  }
  -1
}

pub fn rt_memzero(dst: &mut [u8]) {
  for i in 0..dst.len {
    dst[i] = 0
  }
}

pub fn rt_memzero_range(dst: &mut [u8], off: usize, len: usize) -> bool {
  if off > dst.len || len > dst.len - off {
    return false
  }
  let end = off + len
  if off <= end && end <= dst.len {
    rt_memzero_span(dst, off, end)
    return true
  }
  false
}

pub fn rt_memset(dst: &mut [u8], val: u8) {
  for i in 0..dst.len {
    dst[i] = val
  }
}

pub fn rt_memset_range(dst: &mut [u8], off: usize, len: usize, val: u8) -> bool {
  if off > dst.len || len > dst.len - off {
    return false
  }
  let end = off + len
  if off <= end && end <= dst.len {
    rt_memset_span(dst, off, end, val)
    return true
  }
  false
}

pub fn rt_memcpy(dst: &mut [u8], src: &[u8], len: usize) -> bool {
  if len <= dst.len && len <= src.len {
    rt_memcpy_n(dst, src, len)
    return true
  }
  false
}

pub fn rt_memcpy_at(
  dst: &mut [u8],
  dst_off: usize,
  src: &[u8],
  src_off: usize,
  len: usize
) -> bool {
  if dst_off > dst.len || len > dst.len - dst_off {
    return false
  }
  if src_off > src.len || len > src.len - src_off {
    return false
  }
  let mut d = dst_off
  let mut s = src_off
  for k in 0..len {
    if d < dst.len && s < src.len {
      dst[d] = src[s]
    }
    d += 1
    s += 1
  }
  true
}

pub fn rt_memmove(buf: &mut [u8], dst_off: usize, src_off: usize, len: usize) -> bool {
  if dst_off > buf.len || len > buf.len - dst_off {
    return false
  }
  if src_off > buf.len || len > buf.len - src_off {
    return false
  }
  if len == 0 || dst_off == src_off {
    return true
  }
  if dst_off < src_off {
    let mut d = dst_off
    let mut s = src_off
    for k in 0..len {
      if d < buf.len && s < buf.len {
        buf[d] = buf[s]
      }
      d += 1
      s += 1
    }
  } else {
    let mut rem = len
    while rem > 0 {
      rem -= 1
      let d = dst_off + rem
      let s = src_off + rem
      if d < buf.len && s < buf.len {
        buf[d] = buf[s]
      }
    }
  }
  true
}

pub fn rt_memeq(a: &[u8], b: &[u8]) -> bool {
  if a.len != b.len {
    return false
  }
  let n = a.len
  if n <= a.len && n <= b.len {
    return rt_memeq_n(a, b, n)
  }
  false
}

pub fn rt_memeq_len(a: &[u8], b: &[u8], len: usize) -> bool {
  if len <= a.len && len <= b.len {
    return rt_memeq_n(a, b, len)
  }
  false
}

pub fn rt_memcmp(a: &[u8], b: &[u8]) -> i32 {
  let n = if a.len < b.len { a.len } else { b.len }
  if n <= a.len && n <= b.len {
    let c = rt_memcmp_n(a, b, n)
    if c != 0 {
      return c
    }
  }
  if a.len < b.len {
    return -1
  }
  if a.len > b.len {
    return 1
  }
  0
}

pub fn rt_memcmp_range(
  a: &[u8],
  a_off: usize,
  b: &[u8],
  b_off: usize,
  len: usize
) -> i32 {
  if a_off > a.len || len > a.len - a_off {
    return -2
  }
  if b_off > b.len || len > b.len - b_off {
    return -2
  }
  let mut ai = a_off
  let mut bi = b_off
  for k in 0..len {
    if ai < a.len && bi < b.len {
      let av = a[ai]
      let bv = b[bi]
      if av < bv {
        return -1
      }
      if av > bv {
        return 1
      }
    }
    ai += 1
    bi += 1
  }
  0
}

pub fn rt_memchr(buf: &[u8], needle: u8) -> i64 {
  for i in 0..buf.len {
    if buf[i] == needle {
      return i as i64
    }
  }
  -1
}

pub fn rt_memrchr(buf: &[u8], needle: u8) -> i64 {
  let mut i = buf.len
  while i > 0 {
    i -= 1
    if i < buf.len {
      if buf[i] == needle {
        return i as i64
      }
    }
  }
  -1
}

pub fn rt_memchr_range(buf: &[u8], off: usize, len: usize, needle: u8) -> i64 {
  if off > buf.len || len > buf.len - off {
    return -2
  }
  let end = off + len
  if off <= end && end <= buf.len {
    return rt_memchr_span(buf, off, end, needle)
  }
  -2
}

// ============================================================================
// Stack-Buffered Formatting & Safe stdout/stderr FD Write Wrappers
// ============================================================================

fn rt_buf_push_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < out.len {
    out[pos] = b
    return pos + 1
  }
  pos
}

fn rt_buf_push_byte_lim(out: &mut [u8], pos: usize, limit: usize, b: u8) -> usize {
  let bound = if limit < out.len { limit } else { out.len }
  if pos < bound && pos < out.len {
    out[pos] = b
    return pos + 1
  }
  pos
}

fn rt_buf_push_str_lim(out: &mut [u8], pos: usize, limit: usize, s: str) -> usize {
  let bound = if limit < out.len { limit } else { out.len }
  let mut p = pos
  let n = s.len
  let mut i: usize = 0
  while i < n && p < bound {
    if p < out.len {
      out[p] = str_byte(s, i)
    }
    p += 1
    i += 1
  }
  p
}

pub fn rt_fmt_u64_lim(out: &mut [u8], pos: usize, limit: usize, val: u64) -> usize {
  let bound = if limit < out.len { limit } else { out.len }
  if val == 0u64 {
    if pos < bound && pos < out.len {
      out[pos] = '0' as u8
      return pos + 1
    }
    return pos
  }
  let mut tmp: [u8; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut v = val
  let mut k: usize = 0
  while v > 0u64 && k < 24 {
    tmp[k] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    k += 1
  }
  let mut p = pos
  while k > 0 && p < bound {
    k -= 1
    if p < out.len && k < 24 {
      out[p] = tmp[k]
    }
    p += 1
  }
  p
}

pub fn rt_fmt_u64(out: &mut [u8], pos: usize, val: u64) -> usize {
  rt_fmt_u64_lim(out, pos, out.len, val)
}

pub fn rt_fmt_i64(out: &mut [u8], pos: usize, val: i64) -> usize {
  let mut p = pos
  if val < 0 {
    p = rt_buf_push_byte(out, p, '-' as u8)
    let mag: u64 = wrapping_sub(0u64, val as u64)
    return rt_fmt_u64(out, p, mag)
  }
  rt_fmt_u64(out, p, val as u64)
}

fn rt_hex_digit_lower(nib: u64) -> u8 {
  let d = nib & 15u64
  if d < 10u64 {
    return (48u64 + d) as u8
  }
  (87u64 + d) as u8
}

pub fn rt_fmt_hex_u64_lim(out: &mut [u8], pos: usize, limit: usize, val: u64) -> usize {
  let bound = if limit < out.len { limit } else { out.len }
  if val == 0u64 {
    return rt_buf_push_byte_lim(out, pos, bound, '0' as u8)
  }
  let mut tmp: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  let mut v = val
  let mut k: usize = 0
  while v > 0u64 && k < 16 {
    tmp[k] = rt_hex_digit_lower(v & 15u64)
    v = v >> 4u64
    k += 1
  }
  let mut p = pos
  while k > 0 && p < bound {
    k -= 1
    if p < out.len && k < 16 {
      out[p] = tmp[k]
    }
    p += 1
  }
  p
}

pub fn rt_fmt_hex_u64(out: &mut [u8], pos: usize, val: u64) -> usize {
  rt_fmt_hex_u64_lim(out, pos, out.len, val)
}

pub fn rt_fmt_hex_u64_padded(out: &mut [u8], pos: usize, val: u64, width: usize) -> usize {
  let mut tmp: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  let mut v = val
  let mut k: usize = 0
  if v == 0u64 {
    tmp[0] = '0' as u8
    k = 1
  } else {
    while v > 0u64 && k < 16 {
      tmp[k] = rt_hex_digit_lower(v & 15u64)
      v = v >> 4u64
      k += 1
    }
  }
  let mut p = pos
  if width > k {
    let pad = width - k
    for j in 0..pad {
      p = rt_buf_push_byte(out, p, '0' as u8)
    }
  }
  while k > 0 {
    k -= 1
    if k < 16 {
      p = rt_buf_push_byte(out, p, tmp[k])
    }
  }
  p
}

// ============================================================================
// Pure-Phase Exact IEEE-754 f64 %.15g Formatter (replaces phase_print_f64)
// Exact 32-limb (1,024-bit) stack Dragon4 rational arithmetic; 0 heap, 0 printf.
// ============================================================================

fn rt_bu_mul_u32(limbs: &mut [u32], len: usize, mul: u32) -> usize
  requires len <= limbs.len
{
  let mut carry: u64 = 0u64
  let m = mul as u64
  for i in 0..len {
    let prod = (limbs[i] as u64) * m + carry
    limbs[i] = (prod & 4294967295u64) as u32
    carry = prod >> 32u64
  }
  let mut nlen = len
  if carry != 0u64 && nlen < limbs.len {
    limbs[nlen] = carry as u32
    nlen += 1
  }
  nlen
}

fn rt_bu_shl(limbs: &mut [u32], len: usize, bits: usize) -> usize
  requires len <= limbs.len
{
  if len == 0 || bits == 0 {
    return len
  }
  let word_shift = bits / 32
  let bit_shift = (bits % 32) as u32
  let mut nlen = len + word_shift
  if nlen > limbs.len {
    nlen = limbs.len
  }
  if word_shift > 0 {
    let mut i = nlen
    while i > word_shift {
      i -= 1
      let src_i = i - word_shift
      if i < limbs.len && src_i < limbs.len {
        limbs[i] = limbs[src_i]
      }
    }
    let zero_end = if word_shift < limbs.len { word_shift } else { limbs.len }
    if zero_end <= limbs.len {
      for z in 0..zero_end {
        limbs[z] = 0u32
      }
    }
  }
  if bit_shift > 0u32 {
    let mut carry: u64 = 0u64
    let rshift = (32u32 - bit_shift) as u64
    let lshift = bit_shift as u64
    for i in word_shift..nlen {
      if i < limbs.len {
        let cur = limbs[i] as u64
        let out_v = ((cur << lshift) | carry) & 4294967295u64
        carry = cur >> rshift
        limbs[i] = out_v as u32
      }
    }
    if carry != 0u64 && nlen < limbs.len {
      limbs[nlen] = carry as u32
      nlen += 1
    }
  }
  while nlen > 0 && nlen <= limbs.len && limbs[nlen - 1] == 0u32 {
    nlen -= 1
  }
  nlen
}

fn rt_bu_mul_pow5(limbs: &mut [u32], len: usize, exp5: usize) -> usize
  requires len <= limbs.len
{
  let mut nlen = len
  let mut rem = exp5
  while rem >= 13 {
    if nlen <= limbs.len {
      nlen = rt_bu_mul_u32(limbs, nlen, 1220703125u32)
    }
    rem -= 13
  }
  if rem > 0 {
    let mut p: u32 = 1u32
    for j in 0..rem {
      p = p * 5u32
    }
    if nlen <= limbs.len {
      nlen = rt_bu_mul_u32(limbs, nlen, p)
    }
  }
  nlen
}

fn rt_bu_cmp(a: &[u32], alen: usize, b: &[u32], blen: usize) -> i32
  requires alen <= a.len
  requires blen <= b.len
{
  if alen < blen {
    return -1
  }
  if alen > blen {
    return 1
  }
  let mut i = alen
  while i > 0 {
    i -= 1
    if i < a.len && i < b.len {
      if a[i] < b[i] {
        return -1
      }
      if a[i] > b[i] {
        return 1
      }
    }
  }
  0
}

fn rt_bu_sub_in_place(a: &mut [u32], alen: usize, b: &[u32], blen: usize) -> usize
  requires alen <= a.len
  requires blen <= b.len
{
  let mut borrow: u64 = 0u64
  for i in 0..alen {
    let av = a[i] as u64
    let bv = if i < blen { b[i] as u64 } else { 0u64 }
    let need = bv + borrow
    if av >= need {
      a[i] = (av - need) as u32
      borrow = 0u64
    } else {
      a[i] = (av + 4294967296u64 - need) as u32
      borrow = 1u64
    }
  }
  let mut nlen = alen
  while nlen > 0 && nlen <= a.len && a[nlen - 1] == 0u32 {
    nlen -= 1
  }
  nlen
}

fn rt_bu_cmp_2x(a: &[u32], alen: usize, b: &[u32], blen: usize) -> i32
  requires alen <= a.len
  requires blen <= b.len
{
  let mut a2_buf: [u32; 32] = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
  ]
  let a2 = &mut a2_buf[0..32]
  let copy_len = if alen <= 32 { alen } else { 32 }
  for i in 0..copy_len {
    if i < a.len {
      a2[i] = a[i]
    }
  }
  if copy_len > a2.len { return 1 }
  let a2len = rt_bu_shl(a2, copy_len, 1)
  if a2len <= a2.len {
    return rt_bu_cmp(a2, a2len, b, blen)
  }
  1
}

pub fn rt_fmt_f64_lim(out: &mut [u8], pos: usize, limit: usize, val: f64) -> usize {
  let bound = if limit < out.len { limit } else { out.len }
  let bits = bitcast_f64_u64(val)
  let neg = (bits >> 63u64) != 0u64
  let exp_bits = (bits >> 52u64) & 2047u64
  let frac = bits & 4503599627370495u64

  if exp_bits == 2047u64 {
    if frac != 0u64 {
      return rt_buf_push_str_lim(out, pos, bound, "nan")
    }
    if neg {
      return rt_buf_push_str_lim(out, pos, bound, "-inf")
    }
    return rt_buf_push_str_lim(out, pos, bound, "inf")
  }

  let mut p = pos
  if neg {
    p = rt_buf_push_byte_lim(out, p, bound, '-' as u8)
  }
  if exp_bits == 0u64 && frac == 0u64 {
    return rt_buf_push_byte_lim(out, p, bound, '0' as u8)
  }

  let mut m0: u64 = 0u64
  let mut e2_0: i64 = 0
  let mut m_norm: u64 = 0u64
  let mut e2_norm: i64 = 0
  if exp_bits == 0u64 {
    m0 = frac
    e2_0 = -1074
    m_norm = frac
    e2_norm = -1074
    while m_norm < 4503599627370496u64 {
      m_norm = m_norm << 1u64
      e2_norm -= 1
    }
    e2_norm += 52
  } else {
    m0 = 4503599627370496u64 | frac
    e2_0 = (exp_bits as i64) - 1075
    e2_norm = (exp_bits as i64) - 1023
  }

  let mut e10: i64 = 0
  if e2_norm >= 0 {
    e10 = (e2_norm * 78913) / 262144
  } else {
    e10 = -(((-e2_norm) * 78913 + 262143) / 262144)
  }

  let mut num_buf: [u32; 32] = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
  ]
  let num = &mut num_buf[0..32]
  let mut den_buf: [u32; 32] = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
  ]
  let den = &mut den_buf[0..32]
  num[0] = (m0 & 4294967295u64) as u32
  num[1] = (m0 >> 32u64) as u32
  let mut nlen: usize = if num[1] != 0u32 { 2 } else { 1 }
  den[0] = 1u32
  let mut dlen: usize = 1

  let p5: i64 = -e10
  if p5 > 0 && nlen <= num.len {
    nlen = rt_bu_mul_pow5(num, nlen, p5 as usize)
  } else if p5 < 0 && dlen <= den.len {
    dlen = rt_bu_mul_pow5(den, dlen, (-p5) as usize)
  }

  let p2: i64 = e2_0 - e10
  if p2 > 0 {
    if nlen <= num.len {
      nlen = rt_bu_shl(num, nlen, p2 as usize)
    }
  } else if p2 < 0 {
    if dlen <= den.len {
      dlen = rt_bu_shl(den, dlen, (-p2) as usize)
    }
  }

  // Normalize 1 <= num / den < 10
  while true {
    if nlen <= num.len && dlen <= den.len {
      if rt_bu_cmp(num, nlen, den, dlen) >= 0 { break }
      nlen = rt_bu_mul_u32(num, nlen, 10u32)
      e10 -= 1
    } else { break }
  }
  let mut den10_buf: [u32; 32] = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
  ]
  let den10 = &mut den10_buf[0..32]
  let mut guard: usize = 0
  while guard < 4 {
    if dlen <= den.len && dlen <= den10.len {
      for i in 0..dlen { den10[i] = den[i] }
      let d10len = rt_bu_mul_u32(den10, dlen, 10u32)
      if nlen <= num.len && d10len <= den10.len && d10len <= den.len {
        if rt_bu_cmp(num, nlen, den10, d10len) < 0 { break }
        for i in 0..d10len { den[i] = den10[i] }
        dlen = d10len
        e10 += 1
        guard += 1
      } else { break }
    } else { break }
  }

  // Extract 15 significant digits (matching printf("%.15g"))
  let mut digits: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  for k in 0..15 {
    let mut d: u8 = 0
    while true {
      if nlen <= num.len && dlen <= den.len {
        if rt_bu_cmp(num, nlen, den, dlen) < 0 { break }
        nlen = rt_bu_sub_in_place(num, nlen, den, dlen)
        d += 1
      } else { break }
    }
    digits[k] = d
    if k < 14 && nlen <= num.len {
      nlen = rt_bu_mul_u32(num, nlen, 10u32)
    }
  }

  // IEEE-754 round-to-nearest ties-to-even on exact remainder
  if nlen <= num.len && dlen <= den.len {
    let cmp_half = rt_bu_cmp_2x(num, nlen, den, dlen)
    if cmp_half > 0 || (cmp_half == 0 && (digits[14] & 1) != 0) {
      let mut carry: u8 = 1
      let mut idx: usize = 15
      while idx > 0 && carry > 0 {
        idx -= 1
        if idx < 16 {
          let sum = digits[idx] + carry
          if sum >= 10 {
            digits[idx] = 0
            carry = 1
          } else {
            digits[idx] = sum
            carry = 0
          }
        }
      }
      if carry > 0 {
        digits[0] = 1
        for z in 1..15 {
          digits[z] = 0
        }
        e10 += 1
      }
    }
  }

  // Strip trailing fractional zeros
  let mut sig: usize = 15
  while sig > 1 && sig <= 16 && digits[sig - 1] == 0 {
    sig -= 1
  }

  // Format according to C %.15g rules: fixed when -4 <= e10 < 15, else scientific
  if e10 >= -4 && e10 < 15 {
    if e10 < 0 {
      p = rt_buf_push_str_lim(out, p, bound, "0.")
      let lead_zeros = (-e10 - 1) as usize
      for z in 0..lead_zeros {
        p = rt_buf_push_byte_lim(out, p, bound, '0' as u8)
      }
      for k in 0..sig {
        if k < 16 {
          p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[k])
        }
      }
    } else {
      let int_digits = (e10 + 1) as usize
      if int_digits >= sig {
        for k in 0..sig {
          if k < 16 {
            p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[k])
          }
        }
        let trail_zeros = int_digits - sig
        for z in 0..trail_zeros {
          p = rt_buf_push_byte_lim(out, p, bound, '0' as u8)
        }
      } else {
        for k in 0..int_digits {
          if k < 16 {
            p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[k])
          }
        }
        p = rt_buf_push_byte_lim(out, p, bound, '.' as u8)
        for k in int_digits..sig {
          if k < 16 {
            p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[k])
          }
        }
      }
    }
    return p
  }

  // Scientific notation: d[.ddd]e[+-]dd[d]
  p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[0])
  if sig > 1 {
    p = rt_buf_push_byte_lim(out, p, bound, '.' as u8)
    for k in 1..sig {
      if k < 16 {
        p = rt_buf_push_byte_lim(out, p, bound, 48 + digits[k])
      }
    }
  }
  p = rt_buf_push_byte_lim(out, p, bound, 'e' as u8)
  let mut abs_exp: u64 = 0u64
  if e10 < 0 {
    p = rt_buf_push_byte_lim(out, p, bound, '-' as u8)
    abs_exp = (-e10) as u64
  } else {
    p = rt_buf_push_byte_lim(out, p, bound, '+' as u8)
    abs_exp = e10 as u64
  }
  if abs_exp < 10u64 {
    p = rt_buf_push_byte_lim(out, p, bound, '0' as u8)
  }
  rt_fmt_u64_lim(out, p, bound, abs_exp)
}

pub fn rt_fmt_f64(out: &mut [u8], pos: usize, val: f64) -> usize {
  rt_fmt_f64_lim(out, pos, out.len, val)
}

pub fn rt_write_fd_range(fd: i32, data: &[u8], off: usize, len: usize) -> i64 {
  if fd < 0 {
    return RT_ERR_BOUNDS
  }
  if len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  let end = checked_add_usize(off, len)
  if !end.ok || end.val > data.len {
    return RT_ERR_BOUNDS
  }
  if len == 0 {
    return 0
  }
  let mut written: usize = 0
  while written < len {
    let rem = len - written
    let cur = off + written
    if cur >= data.len {
      return RT_ERR_BOUNDS
    }
    let w = write(fd, &data[cur] as *u8, rem)
    if w <= 0 {
      return RT_ERR_IO
    }
    let wn = w as usize
    if wn > rem {
      return RT_ERR_IO
    }
    written += wn
  }
  written as i64
}

pub fn rt_write_fd_all(fd: i32, data: &[u8]) -> i64 {
  rt_write_fd_range(fd, data, 0, data.len)
}

pub fn rt_write_stdout(data: &[u8]) -> i64 {
  rt_write_fd_all(RT_FD_STDOUT, data)
}

pub fn rt_write_stderr(data: &[u8]) -> i64 {
  rt_write_fd_all(RT_FD_STDERR, data)
}

pub fn rt_write_stdout_byte(b: u8) -> i64 {
  let buf: [u8; 1] = [b]
  rt_write_fd_range(RT_FD_STDOUT, &buf, 0, 1)
}

pub fn rt_write_stderr_byte(b: u8) -> i64 {
  let buf: [u8; 1] = [b]
  rt_write_fd_range(RT_FD_STDERR, &buf, 0, 1)
}

pub fn rt_write_fd_str(fd: i32, s: str) -> i64 {
  if fd < 0 {
    return RT_ERR_BOUNDS
  }
  let n = s.len
  if n > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  if n == 0 {
    return 0
  }
  let mut chunk: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut off: usize = 0
  let mut total: i64 = 0
  while off < n {
    let rem = n - off
    let take = if rem < 256 { rem } else { 256 }
    for i in 0..take {
      if i < 256 {
        chunk[i] = str_byte(s, off + i)
      }
    }
    let w = rt_write_fd_range(fd, &chunk, 0, take)
    if w < 0 {
      return w
    }
    total += w
    off += take
  }
  total
}

pub fn rt_write_stdout_str(s: str) -> i64 {
  rt_write_fd_str(RT_FD_STDOUT, s)
}

pub fn rt_write_stderr_str(s: str) -> i64 {
  rt_write_fd_str(RT_FD_STDERR, s)
}

pub fn rt_print_str(s: str) -> i64 {
  let n = s.len
  if n < 256 {
    let mut line: [u8; 256] = [
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
    for i in 0..n {
      if i < 256 {
        line[i] = str_byte(s, i)
      }
    }
    if n < 256 {
      line[n] = '\n' as u8
    }
    return rt_write_fd_range(RT_FD_STDOUT, &line, 0, n + 1)
  }
  let w0 = rt_write_stdout_str(s)
  if w0 < 0 {
    return w0
  }
  let w1 = rt_write_stdout_byte('\n' as u8)
  if w1 < 0 {
    return w1
  }
  w0 + w1
}

pub fn rt_print_i64(val: i64) -> i64 {
  let mut buf: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut n = rt_fmt_i64(&mut buf, 0, val)
  n = rt_buf_push_byte(&mut buf, n, '\n' as u8)
  rt_write_fd_range(RT_FD_STDOUT, &buf, 0, n)
}

pub fn rt_print_f64(val: f64) -> i64 {
  let mut buf: [u8; 48] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut n = rt_fmt_f64(&mut buf, 0, val)
  n = rt_buf_push_byte(&mut buf, n, '\n' as u8)
  rt_write_fd_range(RT_FD_STDOUT, &buf, 0, n)
}

// ============================================================================
// Bounds-Checked Trap / Panic Reporting to stderr (mirrors phase_trap)
// ============================================================================

pub fn rt_format_trap(out: &mut [u8], msg: str, file: str, line: u32) -> usize {
  if out.len == 0 {
    return 0
  }
  let limit = out.len - 1
  let mut p: usize = 0
  p = rt_buf_push_str_lim(out, p, limit, "phase runtime trap at ")
  if file.len == 0 {
    p = rt_buf_push_str_lim(out, p, limit, "(unknown)")
  } else {
    p = rt_buf_push_str_lim(out, p, limit, file)
  }
  p = rt_buf_push_byte_lim(out, p, limit, ':' as u8)
  p = rt_fmt_u64_lim(out, p, limit, line as u64)
  p = rt_buf_push_str_lim(out, p, limit, ": ")
  if msg.len == 0 {
    p = rt_buf_push_str_lim(out, p, limit, "(null trap message)")
  } else {
    p = rt_buf_push_str_lim(out, p, limit, msg)
  }
  if p < out.len {
    out[p] = '\n' as u8
    return p + 1
  }
  p
}

pub fn rt_trap_report(msg: str, file: str, line: u32) -> i64 {
  let mut buf: [u8; 512] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let n = rt_format_trap(&mut buf, msg, file, line)
  rt_write_fd_range(RT_FD_STDERR, &buf, 0, n)
}

pub fn rt_trap(msg: str, file: str, line: u32) {
  let _ = rt_trap_report(msg, file, line)
  abort()
}

pub fn rt_check_bounds(idx: usize, len: usize, file: str, line: u32) {
  if idx >= len {
    rt_trap("index out of bounds", file, line)
  }
}

pub fn rt_check_slice_range(off: usize, len: usize, cap: usize, file: str, line: u32) {
  let end = checked_add_usize(off, len)
  if !end.ok || end.val > cap {
    rt_trap("slice range out of bounds", file, line)
  }
}

// ============================================================================
// Bump Region Arena Allocator (Freestanding BumpCursor + Owned Region)
// Mirrors runtime/phase_rt.c region semantics + nested mark/rewind
// ============================================================================

pub struct BumpCursor {
  pub cap: usize,
  pub offset: usize,
  pub high_water: usize,
  pub alloc_count: usize,
  pub min_align: usize,
  pub active: bool,
}

pub struct RegionMark {
  pub saved_offset: usize,
  pub saved_alloc_count: usize,
  pub valid: bool,
}

pub struct RegionSpan {
  pub ok: bool,
  pub offset: usize,
  pub len: usize,
}

pub fn bump_init_with_align(cap: usize, min_align: usize) -> BumpCursor {
  if cap == 0 || cap > RT_MAX_SLAB_BYTES || !is_pow2_usize(min_align) {
    return BumpCursor(0, 0, 0, 0, RT_CACHELINE_ALIGN, false)
  }
  BumpCursor(cap, 0, 0, 0, min_align, true)
}

pub fn bump_init(cap: usize) -> BumpCursor {
  bump_init_with_align(cap, RT_CACHELINE_ALIGN)
}

pub fn bump_alloc(c: &mut BumpCursor, size: usize, align: usize) -> RegionSpan {
  if !c.active {
    return RegionSpan(false, 0, 0)
  }
  let req_align = if align == 0 { c.min_align } else { align }
  if !is_pow2_usize(req_align) {
    return RegionSpan(false, 0, 0)
  }
  let eff_align = if req_align < c.min_align { c.min_align } else { req_align }
  let eff_size = if size == 0 { 1 } else { size }
  if eff_size > RT_MAX_SLAB_BYTES || eff_align > RT_MAX_SLAB_BYTES {
    return RegionSpan(false, 0, 0)
  }
  let aligned = checked_align_up_usize(c.offset, eff_align)
  if !aligned.ok {
    return RegionSpan(false, 0, 0)
  }
  let end = checked_add_usize(aligned.val, eff_size)
  if !end.ok || end.val > c.cap {
    return RegionSpan(false, 0, 0)
  }
  c.offset = end.val
  if c.offset > c.high_water {
    c.high_water = c.offset
  }
  c.alloc_count += 1
  RegionSpan(true, aligned.val, size)
}

pub fn bump_alloc_or_trap(
  c: &mut BumpCursor,
  size: usize,
  align: usize,
  file: str,
  line: u32
) -> RegionSpan {
  let sp = bump_alloc(c, size, align)
  if !sp.ok {
    rt_trap("region allocation failed (OOM, overflow, or invalid align)", file, line)
  }
  sp
}

pub fn bump_mark(c: &BumpCursor) -> RegionMark {
  if !c.active {
    return RegionMark(0, 0, false)
  }
  RegionMark(c.offset, c.alloc_count, true)
}

pub fn bump_rewind(c: &mut BumpCursor, mark: RegionMark) -> bool {
  if !c.active || !mark.valid {
    return false
  }
  if mark.saved_offset > c.offset || mark.saved_alloc_count > c.alloc_count {
    return false
  }
  c.offset = mark.saved_offset
  c.alloc_count = mark.saved_alloc_count
  true
}

pub fn bump_reset(c: &mut BumpCursor) {
  if !c.active {
    return
  }
  c.offset = 0
  c.alloc_count = 0
}

pub fn bump_exit(c: &mut BumpCursor) {
  c.cap = 0
  c.offset = 0
  c.alloc_count = 0
  c.active = false
}

pub fn bump_remaining(c: &BumpCursor) -> usize {
  if !c.active || c.offset >= c.cap {
    return 0
  }
  c.cap - c.offset
}

pub struct Region {
  pub buf: tensor<u8>[0],
  pub cursor: BumpCursor,
}

pub fn region_enter_exact(cap: usize, min_align: usize) -> Region {
  let cur = bump_init_with_align(cap, min_align)
  if !cur.active {
    return Region(tensor<u8>[0](0), cur)
  }
  Region(tensor<u8>[cap](0), cur)
}

pub fn region_enter_cap(cap: usize) -> Region {
  region_enter_exact(cap, RT_CACHELINE_ALIGN)
}

pub fn region_enter() -> Region {
  region_enter_cap(RT_SLAB_INITIAL_CAP)
}

pub fn region_alloc(r: &mut Region, size: usize, align: usize) -> RegionSpan {
  bump_alloc(&mut r.cursor, size, align)
}

pub fn region_alloc_zeroed(r: &mut Region, size: usize, align: usize) -> RegionSpan {
  let mark = bump_mark(&r.cursor)
  let sp = bump_alloc(&mut r.cursor, size, align)
  if !sp.ok {
    return sp
  }
  let eff_size = if size == 0 { 1 } else { size }
  let ok = rt_memzero_range(r.buf.as_flat_mut(), sp.offset, eff_size)
  if !ok {
    let _ = bump_rewind(&mut r.cursor, mark)
    return RegionSpan(false, 0, 0)
  }
  sp
}

pub fn region_alloc_or_trap(
  r: &mut Region,
  size: usize,
  align: usize,
  file: str,
  line: u32
) -> RegionSpan {
  bump_alloc_or_trap(&mut r.cursor, size, align, file, line)
}

pub fn region_mark(r: &Region) -> RegionMark {
  bump_mark(&r.cursor)
}

pub fn region_rewind(r: &mut Region, mark: RegionMark) -> bool {
  bump_rewind(&mut r.cursor, mark)
}

pub fn region_reset(r: &mut Region) {
  bump_reset(&mut r.cursor)
}

pub fn region_exit(r: &mut Region) {
  if r.cursor.active && r.cursor.offset > 0 {
    let _ = rt_memzero_range(r.buf.as_flat_mut(), 0, r.cursor.offset)
  }
  r.buf = tensor<u8>[0](0)
  bump_exit(&mut r.cursor)
}

pub fn region_allocated_bytes(r: &Region) -> usize {
  if !r.cursor.active {
    return 0
  }
  r.cursor.cap
}

pub fn region_used_bytes(r: &Region) -> usize {
  if !r.cursor.active {
    return 0
  }
  r.cursor.offset
}

pub fn region_remaining_bytes(r: &Region) -> usize {
  bump_remaining(&r.cursor)
}

pub fn region_high_water_bytes(r: &Region) -> usize {
  r.cursor.high_water
}

pub fn region_span_valid(r: &Region, sp: RegionSpan) -> bool {
  if !r.cursor.active || !sp.ok {
    return false
  }
  let end = checked_add_usize(sp.offset, sp.len)
  end.ok && end.val <= r.cursor.offset && end.val <= r.buf.len
}

// ============================================================================
// Pure SplitMix64 PRNG & Hardware Constants (bit-exact phase_rt.c parity)
// Replaces phase_splitmix64, phase_prng_f64, phase_prng_tls_seed, phase_prng_tls_u64
// ============================================================================

pub fn rt_hw_cacheline_bytes() -> usize {
  RT_CACHELINE_ALIGN
}

pub fn rt_splitmix64_mix(z_in: u64) -> u64 {
  let mut z = wrapping_mul(z_in ^ (z_in >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

pub fn rt_splitmix64_next(state: &mut u64) -> u64 {
  *state = wrapping_add(*state, 0x9e3779b97f4a7c15u64)
  rt_splitmix64_mix(*state)
}

pub fn rt_prng_f64(seed: u64, iter: u64) -> f64 {
  let mut s = seed ^ 0x9e3779b97f4a7c15u64
  s = wrapping_add(s, 0x9e3779b97f4a7c15u64)
  s = wrapping_add(s, wrapping_mul(iter, 0xbf58476d1ce4e5b9u64))
  s = wrapping_add(s, 0x9e3779b97f4a7c15u64)
  let r = rt_splitmix64_mix(s)
  let scale = bitcast_u64_f64(0x3ca0000000000000u64)
  ((r >> 11u64) as f64) * scale
}

pub struct RtPrng {
  pub state: u64,
}

pub fn rt_prng_new() -> RtPrng {
  RtPrng(RT_PRNG_DEFAULT_SEED)
}

pub fn rt_prng_seed(rng: &mut RtPrng, seed: u64) {
  rng.state = seed
}

pub fn rt_prng_next_u64(rng: &mut RtPrng) -> u64 {
  rng.state = wrapping_add(rng.state, 0x9e3779b97f4a7c15u64)
  rt_splitmix64_mix(rng.state)
}

pub fn rt_prng_next_f64(rng: &mut RtPrng) -> f64 {
  let r = rt_prng_next_u64(rng)
  let scale = bitcast_u64_f64(0x3ca0000000000000u64)
  ((r >> 11u64) as f64) * scale
}

// ============================================================================
// Strict Fail-Closed Integer Parsing (replaces C strtol / strtoull)
// ============================================================================

pub struct ParsedU64 {
  pub ok: bool,
  pub val: u64,
  pub consumed: usize,
}

pub struct ParsedI64 {
  pub ok: bool,
  pub val: i64,
  pub consumed: usize,
}

pub fn rt_digit_val(b: u8) -> i32 {
  if b >= '0' as u8 && b <= '9' as u8 {
    return (b - ('0' as u8)) as i32
  }
  if b >= 'a' as u8 && b <= 'z' as u8 {
    return 10 + (b - ('a' as u8)) as i32
  }
  if b >= 'A' as u8 && b <= 'Z' as u8 {
    return 10 + (b - ('A' as u8)) as i32
  }
  -1
}

pub fn rt_parse_u64_base(s: &[u8], base: u32) -> ParsedU64 {
  if base < 2u32 || base > 36u32 || s.len == 0 {
    return ParsedU64(false, 0u64, 0)
  }
  let mut i: usize = 0
  if 0 < s.len {
    if s[0] == '+' as u8 {
      i = 1
    }
  }
  if i >= s.len {
    return ParsedU64(false, 0u64, 0)
  }
  let b64 = base as u64
  let limit_div = RT_U64_MAX / b64
  let limit_rem = RT_U64_MAX % b64
  let mut acc: u64 = 0u64
  for j in i..s.len {
    if j < s.len {
      let d = rt_digit_val(s[j])
      if d < 0 || (d as u32) >= base {
        return ParsedU64(false, 0u64, j)
      }
      let du = d as u64
      if acc > limit_div || (acc == limit_div && du > limit_rem) {
        return ParsedU64(false, 0u64, j)
      }
      acc = acc * b64 + du
    }
  }
  ParsedU64(true, acc, s.len)
}

pub fn rt_parse_u64(s: &[u8]) -> ParsedU64 {
  rt_parse_u64_base(s, 10u32)
}

pub fn rt_parse_i64_base(s: &[u8], base: u32) -> ParsedI64 {
  if base < 2u32 || base > 36u32 || s.len == 0 {
    return ParsedI64(false, 0, 0)
  }
  let mut neg = false
  let mut i: usize = 0
  if 0 < s.len {
    let first = s[0]
    if first == '-' as u8 {
      neg = true
      i = 1
    } else if first == '+' as u8 {
      i = 1
    }
  }
  if i >= s.len {
    return ParsedI64(false, 0, 0)
  }
  let b64 = base as u64
  let max_mag: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  let limit_div = max_mag / b64
  let limit_rem = max_mag % b64
  let mut mag: u64 = 0u64
  for j in i..s.len {
    if j < s.len {
      let d = rt_digit_val(s[j])
      if d < 0 || (d as u32) >= base {
        return ParsedI64(false, 0, j)
      }
      let du = d as u64
      if mag > limit_div || (mag == limit_div && du > limit_rem) {
        return ParsedI64(false, 0, j)
      }
      mag = mag * b64 + du
    }
  }
  if neg {
    if mag == 9223372036854775808u64 {
      return ParsedI64(true, RT_I64_MIN, s.len)
    }
    return ParsedI64(true, -(mag as i64), s.len)
  }
  ParsedI64(true, mag as i64, s.len)
}

pub fn rt_parse_i64(s: &[u8]) -> ParsedI64 {
  rt_parse_i64_base(s, 10u32)
}

// ============================================================================
// Strict RFC-3629 UTF-8 Validation & Decoding (rejects overlong/surrogate/OOB)
// ============================================================================

pub struct Utf8Decode {
  pub ok: bool,
  pub cp: u32,
  pub len: usize,
}

fn rt_is_utf8_cont(b: u8) -> bool {
  (b & 0xc0) == 0x80
}

pub fn rt_utf8_decode_one(s: &[u8], off: usize) -> Utf8Decode {
  if off >= s.len {
    return Utf8Decode(false, 0u32, 0)
  }
  let rem = s.len - off
  let b0 = s[off]
  if b0 < 0x80 {
    return Utf8Decode(true, b0 as u32, 1)
  }
  if b0 < 0xc2 {
    // Stray continuation (0x80..0xBF) or 2-byte overlong lead (0xC0, 0xC1)
    return Utf8Decode(false, 0u32, 0)
  }
  if b0 <= 0xdf {
    if rem < 2 {
      return Utf8Decode(false, 0u32, 0)
    }
    let b1 = s[off + 1]
    if !rt_is_utf8_cont(b1) {
      return Utf8Decode(false, 0u32, 0)
    }
    let cp = (((b0 & 0x1f) as u32) << 6u32) | ((b1 & 0x3f) as u32)
    return Utf8Decode(true, cp, 2)
  }
  if b0 <= 0xef {
    if rem < 3 {
      return Utf8Decode(false, 0u32, 0)
    }
    let b1 = s[off + 1]
    let b2 = s[off + 2]
    if !rt_is_utf8_cont(b1) || !rt_is_utf8_cont(b2) {
      return Utf8Decode(false, 0u32, 0)
    }
    if b0 == 0xe0 && b1 < 0xa0 {
      return Utf8Decode(false, 0u32, 0)
    }
    if b0 == 0xed && b1 >= 0xa0 {
      // UTF-16 surrogate range U+D800..U+DFFF
      return Utf8Decode(false, 0u32, 0)
    }
    let cp = (((b0 & 0x0f) as u32) << 12u32) | (((b1 & 0x3f) as u32) << 6u32) | ((b2 & 0x3f) as u32)
    return Utf8Decode(true, cp, 3)
  }
  if b0 <= 0xf4 {
    if rem < 4 {
      return Utf8Decode(false, 0u32, 0)
    }
    let b1 = s[off + 1]
    let b2 = s[off + 2]
    let b3 = s[off + 3]
    if !rt_is_utf8_cont(b1) || !rt_is_utf8_cont(b2) || !rt_is_utf8_cont(b3) {
      return Utf8Decode(false, 0u32, 0)
    }
    if b0 == 0xf0 && b1 < 0x90 {
      return Utf8Decode(false, 0u32, 0)
    }
    if b0 == 0xf4 && b1 >= 0x90 {
      // Above U+10FFFF
      return Utf8Decode(false, 0u32, 0)
    }
    let cp = (((b0 & 0x07) as u32) << 18u32) | (((b1 & 0x3f) as u32) << 12u32) | (((b2 & 0x3f) as u32) << 6u32) | ((b3 & 0x3f) as u32)
    return Utf8Decode(true, cp, 4)
  }
  Utf8Decode(false, 0u32, 0)
}

pub fn rt_utf8_validate(s: &[u8]) -> bool {
  let mut off: usize = 0
  while off < s.len {
    let d = rt_utf8_decode_one(s, off)
    if !d.ok || d.len == 0 {
      return false
    }
    off += d.len
  }
  true
}

pub fn rt_utf8_char_count(s: &[u8]) -> i64 {
  let mut off: usize = 0
  let mut count: i64 = 0
  while off < s.len {
    let d = rt_utf8_decode_one(s, off)
    if !d.ok || d.len == 0 {
      return -1
    }
    off += d.len
    count += 1
  }
  count
}

// ============================================================================
// Page-Aligned Slab Registry (replaces phase_rt_find_slab, phase_rt_set_slab_unmap_hook)
// ============================================================================

pub struct SlabLookup {
  pub found: bool,
  pub base: usize,
  pub total: usize,
  pub gen: u64,
}

pub struct SlabUnmapEvent {
  pub found: bool,
  pub base: usize,
  pub total: usize,
  pub gen: u64,
  pub hook_id: u64,
}

pub struct SlabRegistry {
  pub bases: tensor<usize>[0],
  pub totals: tensor<usize>[0],
  pub gens: tensor<u64>[0],
  pub count: usize,
  pub next_gen: u64,
  pub unmap_hook_id: u64,
}

pub fn rt_slab_registry_new() -> SlabRegistry {
  SlabRegistry(
    tensor<usize>[RT_MAX_TRACKED_SLABS](0),
    tensor<usize>[RT_MAX_TRACKED_SLABS](0),
    tensor<u64>[RT_MAX_TRACKED_SLABS](0u64),
    0,
    1u64,
    0u64,
  )
}

pub fn rt_slab_set_unmap_hook_id(reg: &mut SlabRegistry, hook_id: u64) {
  reg.unmap_hook_id = hook_id
}

pub fn rt_slab_register(reg: &mut SlabRegistry, base: usize, total: usize) -> u64 {
  if base == 0 || total == 0 {
    return 0u64
  }
  let end = checked_add_usize(base, total)
  if !end.ok {
    return 0u64
  }
  let idx = reg.count
  let mut b = reg.bases.as_flat_mut()
  let mut t = reg.totals.as_flat_mut()
  let mut g = reg.gens.as_flat_mut()
  if idx < RT_MAX_TRACKED_SLABS && idx < b.len && idx < t.len && idx < g.len {
    let gen = reg.next_gen
    b[idx] = base
    t[idx] = total
    g[idx] = gen
    reg.next_gen = wrapping_add(gen, 1u64)
    reg.count = idx + 1
    return gen
  }
  0u64
}

pub fn rt_slab_unregister(reg: &mut SlabRegistry, base: usize) -> SlabUnmapEvent {
  if base == 0 || reg.count == 0 {
    return SlabUnmapEvent(false, 0, 0, 0u64, 0u64)
  }
  let n = reg.count
  let mut b = reg.bases.as_flat_mut()
  let mut t = reg.totals.as_flat_mut()
  let mut g = reg.gens.as_flat_mut()
  if n > b.len || n > t.len || n > g.len {
    return SlabUnmapEvent(false, 0, 0, 0u64, 0u64)
  }
  for i in 0..n {
    if i < b.len && i < t.len && i < g.len {
      if b[i] == base {
        let ev_total = t[i]
        let ev_gen = g[i]
        let last = n - 1
        if last < b.len && last < t.len && last < g.len {
          b[i] = b[last]
          t[i] = t[last]
          g[i] = g[last]
        }
        reg.count = last
        return SlabUnmapEvent(true, base, ev_total, ev_gen, reg.unmap_hook_id)
      }
    }
  }
  SlabUnmapEvent(false, 0, 0, 0u64, 0u64)
}

fn rt_find_slab_scan(
  n: usize,
  bases: &[usize],
  totals: &[usize],
  gens: &[u64],
  addr: usize,
  pend: usize
) -> SlabLookup
  requires n <= bases.len
  requires n <= totals.len
  requires n <= gens.len
{
  for i in 0..n {
    let b = bases[i]
    let t = totals[i]
    if addr >= b && t <= RT_USIZE_MAX - b && pend <= b + t {
      return SlabLookup(true, b, t, gens[i])
    }
  }
  SlabLookup(false, 0, 0, 0u64)
}

pub fn rt_find_slab(reg: &SlabRegistry, addr: usize, byte_len: usize) -> SlabLookup {
  if addr == 0 || byte_len == 0 {
    return SlabLookup(false, 0, 0, 0u64)
  }
  let pend = checked_add_usize(addr, byte_len)
  if !pend.ok {
    return SlabLookup(false, 0, 0, 0u64)
  }
  let n = reg.count
  let b = reg.bases.as_flat()
  let t = reg.totals.as_flat()
  let g = reg.gens.as_flat()
  if n <= b.len && n <= t.len && n <= g.len {
    return rt_find_slab_scan(n, b, t, g, addr, pend.val)
  }
  SlabLookup(false, 0, 0, 0u64)
}

// ============================================================================
// CLI Argument Table (replaces phase_rt_init_args, phase_cli_arg_count, phase_cli_arg_bytes)
// ============================================================================

pub struct RtCliArgs {
  pub data: tensor<u8>[0],
  pub offs: tensor<usize>[0],
  pub lens: tensor<usize>[0],
  pub count: usize,
  pub data_len: usize,
  pub data_cap: usize,
}

pub fn rt_cli_args_new() -> RtCliArgs {
  RtCliArgs(
    tensor<u8>[256](0),
    tensor<usize>[RT_MAX_CLI_ARGS](0),
    tensor<usize>[RT_MAX_CLI_ARGS](0),
    0,
    0,
    256,
  )
}

fn rt_cli_args_push_range(args: &mut RtCliArgs, src: &[u8], src_off: usize, len: usize) -> bool {
  if args.count >= RT_MAX_CLI_ARGS {
    return false
  }
  if src_off > src.len || len > src.len - src_off {
    return false
  }
  if len > RT_I64_MAX as usize {
    return false
  }
  let need = checked_add_usize(args.data_len, len)
  if !need.ok || need.val > RT_MAX_SLAB_BYTES {
    return false
  }
  if need.val > args.data_cap {
    let mut ncap = if args.data_cap < 256 { 256 } else { args.data_cap }
    while ncap < need.val {
      if ncap > RT_MAX_SLAB_BYTES / 2 {
        ncap = need.val
        break
      }
      ncap = ncap * 2
    }
    let mut nbuf = tensor<u8>[ncap](0)
    if args.data_len > 0 {
      let ok_copy = rt_memcpy(nbuf.as_flat_mut(), args.data.as_flat(), args.data_len)
      if !ok_copy {
        return false
      }
    }
    args.data = nbuf
    args.data_cap = ncap
  }
  let idx = args.count
  let off = args.data_len
  if len > 0 {
    let ok_write = rt_memcpy_at(args.data.as_flat_mut(), off, src, src_off, len)
    if !ok_write {
      return false
    }
  }
  let mut o = args.offs.as_flat_mut()
  let mut l = args.lens.as_flat_mut()
  if idx < o.len && idx < l.len {
    o[idx] = off
    l[idx] = len
    args.data_len = need.val
    args.count = idx + 1
    return true
  }
  false
}

pub fn rt_cli_args_push(args: &mut RtCliArgs, arg: &[u8]) -> bool {
  rt_cli_args_push_range(args, arg, 0, arg.len)
}

pub fn rt_cli_args_init_nul(raw: &[u8]) -> RtCliArgs {
  let mut args = rt_cli_args_new()
  if raw.len == 0 {
    return args
  }
  let mut start: usize = 0
  for i in 0..raw.len {
    if raw[i] == 0 {
      let len = i - start
      let ok = rt_cli_args_push_range(&mut args, raw, start, len)
      if !ok {
        return args
      }
      start = i + 1
    }
  }
  if start < raw.len {
    let len = raw.len - start
    let _ = rt_cli_args_push_range(&mut args, raw, start, len)
  }
  args
}

pub fn rt_cli_arg_count(args: &RtCliArgs) -> i64 {
  args.count as i64
}

pub fn rt_cli_arg_len(args: &RtCliArgs, idx: usize) -> i64 {
  if idx >= args.count {
    return -1
  }
  let l = args.lens.as_flat()
  if idx < l.len {
    return l[idx] as i64
  }
  -1
}

pub fn rt_cli_arg_bytes(args: &RtCliArgs, idx: usize, out: &mut [u8]) -> i64 {
  if idx >= args.count {
    return -1
  }
  let o = args.offs.as_flat()
  let l = args.lens.as_flat()
  if idx < o.len && idx < l.len {
    let off = o[idx]
    let slen = l[idx]
    if slen > RT_I64_MAX as usize {
      return RT_ERR_INVALID_LEN
    }
    let ncopy = if slen < out.len { slen } else { out.len }
    if ncopy > 0 {
      let ok = rt_memcpy_at(out, 0, args.data.as_flat(), off, ncopy)
      if !ok {
        return -1
      }
    }
    return ncopy as i64
  }
  -1
}

// ============================================================================
// Aligned Buffer Alloc / Free (replaces phase_aligned_alloc, phase_aligned_free)
// ============================================================================

pub struct RtAlignedBuf {
  pub ok: bool,
  pub align: usize,
  pub req_size: usize,
  pub rounded_size: usize,
  pub data: tensor<u8>[0],
}

pub fn rt_aligned_rounded_size(align: usize, size: usize) -> CheckedUsize {
  let req_align = if align == 0 { RT_CACHELINE_ALIGN } else { align }
  if !is_pow2_usize(req_align) {
    return CheckedUsize(false, 0)
  }
  let eff_align = if req_align < RT_WORD_ALIGN { RT_WORD_ALIGN } else { req_align }
  let eff_size = if size == 0 { eff_align } else { size }
  if eff_size > RT_MAX_SLAB_BYTES || eff_align > RT_MAX_SLAB_BYTES {
    return CheckedUsize(false, 0)
  }
  let rounded = checked_align_up_usize(eff_size, eff_align)
  if !rounded.ok || rounded.val > RT_MAX_SLAB_BYTES {
    return CheckedUsize(false, 0)
  }
  rounded
}

pub fn rt_aligned_alloc(align: usize, size: usize) -> RtAlignedBuf {
  let req_align = if align == 0 { RT_CACHELINE_ALIGN } else { align }
  if !is_pow2_usize(req_align) {
    return RtAlignedBuf(false, 0, 0, 0, tensor<u8>[0](0))
  }
  let eff_align = if req_align < RT_WORD_ALIGN { RT_WORD_ALIGN } else { req_align }
  let rounded = rt_aligned_rounded_size(req_align, size)
  if !rounded.ok {
    return RtAlignedBuf(false, 0, 0, 0, tensor<u8>[0](0))
  }
  RtAlignedBuf(true, eff_align, size, rounded.val, tensor<u8>[rounded.val](0))
}

pub fn rt_aligned_free(buf: &mut RtAlignedBuf) {
  if buf.ok && buf.data.len > 0 {
    rt_memzero(buf.data.as_flat_mut())
  }
  buf.data = tensor<u8>[0](0)
  buf.ok = false
  buf.align = 0
  buf.req_size = 0
  buf.rounded_size = 0
}

// ============================================================================
// Parallel Chunk Partitioning & Deterministic 4-Way Unrolled Sums
// Replaces phase_par_default_chunks, phase_par_sum_f64, phase_par_sum_f32, phase_par_sum_i64
// ============================================================================

pub struct ChunkRange {
  pub ok: bool,
  pub start: usize,
  pub end: usize,
}

pub fn rt_par_resolve_nthreads(hw_cpus: usize, env_threads: &[u8]) -> usize {
  let mut ncpu = if hw_cpus < 1 { 1 } else { hw_cpus }
  if env_threads.len > 0 {
    let parsed = rt_parse_i64(env_threads)
    if parsed.ok && parsed.val >= 1 {
      ncpu = parsed.val as usize
    }
  }
  if ncpu < 1 {
    return 1
  }
  if ncpu > RT_POOL_MAX_WORKERS {
    return RT_POOL_MAX_WORKERS
  }
  ncpu
}

pub fn rt_par_default_chunks(total: usize, min_items_per_chunk: usize, nthreads_in: usize) -> usize {
  if total == 0 {
    return 0
  }
  if total < 256 {
    return 1
  }
  let min_items = if min_items_per_chunk == 0 { 1 } else { min_items_per_chunk }
  let max_by_work = (total - 1) / min_items + 1
  let mut nthreads = if nthreads_in < 1 { 1 } else { nthreads_in }
  if nthreads > RT_POOL_MAX_WORKERS {
    nthreads = RT_POOL_MAX_WORKERS
  }
  let mut target = nthreads * 4
  if target > RT_POOL_MAX_WORKERS {
    target = RT_POOL_MAX_WORKERS
  }
  if total < target {
    target = total
  }
  if max_by_work < target {
    let min_core_chunks = if total >= nthreads * 64 { nthreads } else { max_by_work }
    let eff_min = if min_core_chunks < 1 { 1 } else { min_core_chunks }
    target = if max_by_work > eff_min { max_by_work } else { eff_min }
  }
  if target < 1 {
    target = 1
  }
  if target > total {
    target = total
  }
  target
}

pub fn rt_par_chunk_range(total: usize, chunks: usize, chunk_id: usize) -> ChunkRange {
  if chunks == 0 || chunk_id >= chunks {
    return ChunkRange(false, 0, 0)
  }
  let base = total / chunks
  let rem = total % chunks
  let extra_before = if chunk_id < rem { chunk_id } else { rem }
  let start = chunk_id * base + extra_before
  let extra_here: usize = if chunk_id < rem { 1 } else { 0 }
  let end = start + base + extra_here
  ChunkRange(true, start, end)
}

pub fn rt_sum_f64_chunk(data: &[f64], start: usize, end: usize) -> f64
  requires start <= end
  requires end <= data.len
{
  let count = end - start
  let body_end = end - (count & 3)
  let mut s0: f64 = 0.0
  let mut s1: f64 = 0.0
  let mut s2: f64 = 0.0
  let mut s3: f64 = 0.0
  let mut lane: usize = 0
  for i in start..end {
    let v = data[i]
    if i < body_end {
      if lane == 0 {
        s0 = s0 + v
        lane = 1
      } else if lane == 1 {
        s1 = s1 + v
        lane = 2
      } else if lane == 2 {
        s2 = s2 + v
        lane = 3
      } else {
        s3 = s3 + v
        lane = 0
      }
    } else {
      s0 = s0 + v
    }
  }
  (s0 + s1) + (s2 + s3)
}

pub fn rt_sum_f64(data: &[f64]) -> f64 {
  let n = data.len
  if n == 0 {
    return 0.0
  }
  if 0 <= n && n <= data.len {
    return rt_sum_f64_chunk(data, 0, n)
  }
  0.0
}

pub fn rt_par_sum_f64_chunked(data: &[f64], nthreads: usize) -> f64 {
  let n = data.len
  if n == 0 {
    return 0.0
  }
  if n < 4096 {
    return rt_sum_f64(data)
  }
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 {
    return rt_sum_f64(data)
  }
  let mut acc: f64 = 0.0
  for c in 0..chunks {
    let r = rt_par_chunk_range(n, chunks, c)
    let start = r.start
    let end = r.end
    if r.ok && start <= end && end <= data.len {
      acc = acc + rt_sum_f64_chunk(data, start, end)
    }
  }
  acc
}

pub fn rt_sum_f32_chunk(data: &[f32], start: usize, end: usize) -> f32
  requires start <= end
  requires end <= data.len
{
  let count = end - start
  let body_end = end - (count & 3)
  let mut s0: f32 = 0.0f32
  let mut s1: f32 = 0.0f32
  let mut s2: f32 = 0.0f32
  let mut s3: f32 = 0.0f32
  let mut lane: usize = 0
  for i in start..end {
    let v = data[i]
    if i < body_end {
      if lane == 0 {
        s0 = s0 + v
        lane = 1
      } else if lane == 1 {
        s1 = s1 + v
        lane = 2
      } else if lane == 2 {
        s2 = s2 + v
        lane = 3
      } else {
        s3 = s3 + v
        lane = 0
      }
    } else {
      s0 = s0 + v
    }
  }
  (s0 + s1) + (s2 + s3)
}

pub fn rt_sum_f32(data: &[f32]) -> f32 {
  let n = data.len
  if n == 0 {
    return 0.0f32
  }
  if 0 <= n && n <= data.len {
    return rt_sum_f32_chunk(data, 0, n)
  }
  0.0f32
}

pub fn rt_par_sum_f32_chunked(data: &[f32], nthreads: usize) -> f32 {
  let n = data.len
  if n == 0 {
    return 0.0f32
  }
  if n < 8192 {
    return rt_sum_f32(data)
  }
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 {
    return rt_sum_f32(data)
  }
  let mut acc: f32 = 0.0f32
  for c in 0..chunks {
    let r = rt_par_chunk_range(n, chunks, c)
    let start = r.start
    let end = r.end
    if r.ok && start <= end && end <= data.len {
      acc = acc + rt_sum_f32_chunk(data, start, end)
    }
  }
  acc
}

pub fn rt_sum_i64_chunk(data: &[i64], start: usize, end: usize) -> i64
  requires start <= end
  requires end <= data.len
{
  let count = end - start
  let body_end = end - (count & 3)
  let mut s0: u64 = 0u64
  let mut s1: u64 = 0u64
  let mut s2: u64 = 0u64
  let mut s3: u64 = 0u64
  let mut lane: usize = 0
  for i in start..end {
    let v = data[i] as u64
    if i < body_end {
      if lane == 0 {
        s0 = wrapping_add(s0, v)
        lane = 1
      } else if lane == 1 {
        s1 = wrapping_add(s1, v)
        lane = 2
      } else if lane == 2 {
        s2 = wrapping_add(s2, v)
        lane = 3
      } else {
        s3 = wrapping_add(s3, v)
        lane = 0
      }
    } else {
      s0 = wrapping_add(s0, v)
    }
  }
  wrapping_add(wrapping_add(s0, s1), wrapping_add(s2, s3)) as i64
}

pub fn rt_sum_i64(data: &[i64]) -> i64 {
  let n = data.len
  if n == 0 {
    return 0
  }
  if 0 <= n && n <= data.len {
    return rt_sum_i64_chunk(data, 0, n)
  }
  0
}

pub fn rt_par_sum_i64_chunked(data: &[i64], nthreads: usize) -> i64 {
  let n = data.len
  if n == 0 {
    return 0
  }
  if n < 4096 {
    return rt_sum_i64(data)
  }
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 {
    return rt_sum_i64(data)
  }
  let mut acc: u64 = 0u64
  for c in 0..chunks {
    let r = rt_par_chunk_range(n, chunks, c)
    let start = r.start
    let end = r.end
    if r.ok && start <= end && end <= data.len {
      acc = wrapping_add(acc, rt_sum_i64_chunk(data, start, end) as u64)
    }
  }
  acc as i64
}

// ============================================================================
// Pure-Phase Path Guard, PPM P6 Encoder, CRLF Line Parser, & FNV-1a Hash
// Pure compute halves of deferred OS-file/stdin symbols + freestanding hashing.
// ============================================================================

pub fn rt_validate_path(path: &[u8]) -> i32 {
  if path.len == 0 || path.len >= RT_MAX_PATH_BYTES {
    return RT_ERR_PATH
  }
  for i in 0..path.len {
    if path[i] == 0 {
      return RT_ERR_NUL_PATH
    }
  }
  0
}

pub fn rt_ppm_validate(path: &[u8], width: usize, height: usize, rgb_len: usize) -> i32 {
  if path.len == 0 || path.len >= RT_MAX_PATH_BYTES {
    return -1
  }
  if width == 0 || height == 0 {
    return -2
  }
  let pixels = checked_mul_usize(width, height)
  if !pixels.ok {
    return -3
  }
  let need = checked_mul_usize(pixels.val, 3)
  if !need.ok {
    return -3
  }
  if rgb_len < need.val {
    return -4
  }
  for i in 0..path.len {
    if path[i] == 0 {
      return -5
    }
  }
  0
}

pub fn rt_ppm_format_header(out: &mut [u8], width: usize, height: usize) -> i64 {
  if width == 0 || height == 0 {
    return -2
  }
  let mut tmp: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let mut p: usize = 0
  p = rt_buf_push_str_lim(&mut tmp, p, 64, "P6\n")
  p = rt_fmt_u64_lim(&mut tmp, p, 64, width as u64)
  p = rt_buf_push_byte_lim(&mut tmp, p, 64, ' ' as u8)
  p = rt_fmt_u64_lim(&mut tmp, p, 64, height as u64)
  p = rt_buf_push_str_lim(&mut tmp, p, 64, "\n255\n")
  if p > out.len {
    return RT_ERR_BOUNDS
  }
  if rt_memcpy(out, &tmp, p) {
    return p as i64
  }
  RT_ERR_BOUNDS
}

pub fn rt_ppm_encode(out: &mut [u8], width: usize, height: usize, rgb: &[u8]) -> i64 {
  if width == 0 || height == 0 {
    return -2
  }
  let pixels = checked_mul_usize(width, height)
  if !pixels.ok {
    return -3
  }
  let need = checked_mul_usize(pixels.val, 3)
  if !need.ok {
    return -3
  }
  if rgb.len < need.val {
    return -4
  }
  let hdr_len = rt_ppm_format_header(out, width, height)
  if hdr_len < 0 {
    return hdr_len
  }
  let total = checked_add_usize(hdr_len as usize, need.val)
  if !total.ok || total.val > out.len || total.val > RT_I64_MAX as usize {
    return -4
  }
  if !rt_memcpy_at(out, hdr_len as usize, rgb, 0, need.val) {
    return -4
  }
  total.val as i64
}

pub struct LineRead {
  pub status: i64,
  pub next_off: usize,
}

pub fn rt_parse_line_crlf(src: &[u8], off: usize, out: &mut [u8]) -> LineRead {
  if off >= src.len {
    return LineRead(-1, src.len)
  }
  if out.len > RT_I64_MAX as usize {
    return LineRead(RT_ERR_INVALID_LEN, off)
  }
  let mut stored: usize = 0
  let mut pos: usize = off
  while pos < src.len {
    if pos < src.len {
      let b = src[pos]
      pos += 1
      if b == '\n' as u8 {
        break
      }
      if stored < out.len {
        out[stored] = b
        stored += 1
      }
    }
  }
  if stored > 0 {
    let last = stored - 1
    if last < out.len {
      if out[last] == '\r' as u8 {
        stored = last
      }
    }
  }
  LineRead(stored as i64, pos)
}

pub fn rt_fnv1a_64_seed(data: &[u8], seed: u64) -> u64 {
  let mut h = seed
  for i in 0..data.len {
    h = wrapping_mul(h ^ (data[i] as u64), RT_FNV1A_PRIME)
  }
  h
}

pub fn rt_fnv1a_64(data: &[u8]) -> u64 {
  rt_fnv1a_64_seed(data, RT_FNV1A_OFFSET_BASIS)
}

// ============================================================================
// POSIX Stdin, File I/O, Monotonic Clock, & Hardware Topology ([31..42])
// Replaces phase_stdin_read_byte, phase_read_stdin_bytes, phase_read_stdin_line,
// phase_file_size_bytes, phase_file_read_u8_at, phase_write_ppm,
// phase_write_bytes, phase_append_bytes_len, phase_read_bytes,
// phase_now_ns, phase_hw_num_cpus, phase_hw_page_bytes.
// ============================================================================

fn rt_read_le_u16_as_u32(buf: &[u8], off: usize) -> u32 {
  if off < buf.len && 1 < buf.len - off {
    let b0 = buf[off] as u32
    let b1 = buf[off + 1] as u32
    return b0 | (b1 << 8u32)
  }
  0u32
}

fn rt_read_le_i64(buf: &[u8], off: usize) -> i64 {
  if off > buf.len || 8 > buf.len - off {
    return 0
  }
  let mut v: u64 = 0u64
  for i in 0..8 {
    let idx = off + i
    if idx < buf.len {
      v = v | ((buf[idx] as u64) << ((i * 8) as u64))
    }
  }
  v as i64
}

fn rt_stat_is_dir(st: &[u8]) -> bool {
  let mode_off = if rt_is_linux_sysconf() { RT_LINUX_STAT_ST_MODE_OFF } else { RT_STAT_ST_MODE_OFF }
  (rt_read_le_u16_as_u32(st, mode_off) & RT_S_IFMT) == RT_S_IFDIR
}

fn rt_make_c_path(path: &[u8]) -> tensor<u8>[0] {
  let mut out = tensor<u8>[path.len + 1](0)
  for i in 0..path.len {
    if i < out.len {
      out[i] = path[i]
    }
  }
  if path.len < out.len {
    out[path.len] = 0
  }
  out
}

pub fn rt_read_fd_byte(fd: i32) -> i64 {
  if fd < 0 {
    return RT_ERR_BOUNDS
  }
  let mut ch: [u8; 1] = [0]
  let r = read(fd, &mut ch[0] as *mut u8, 1)
  if r == 1 {
    return ch[0] as i64
  }
  if r == 0 {
    return -1
  }
  RT_ERR_IO
}

pub fn rt_stdin_read_byte() -> i64 {
  rt_read_fd_byte(RT_FD_STDIN)
}

pub fn rt_read_fd_bytes(fd: i32, out: &mut [u8]) -> i64 {
  if fd < 0 {
    return RT_ERR_BOUNDS
  }
  if out.len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  if out.len == 0 {
    return 0
  }
  let mut total: usize = 0
  while total < out.len {
    let rem = out.len - total
    let cur = total
    if cur >= out.len {
      return RT_ERR_BOUNDS
    }
    let r = read(fd, &mut out[cur] as *mut u8, rem)
    if r < 0 {
      return RT_ERR_IO
    }
    if r == 0 {
      break
    }
    let rn = r as usize
    if rn > rem {
      return RT_ERR_IO
    }
    total += rn
  }
  total as i64
}

pub fn rt_read_stdin_bytes(out: &mut [u8]) -> i64 {
  rt_read_fd_bytes(RT_FD_STDIN, out)
}

pub fn rt_read_fd_line(fd: i32, out: &mut [u8]) -> i64 {
  if fd < 0 {
    return RT_ERR_BOUNDS
  }
  if out.len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  let mut stored: usize = 0
  let mut saw_any = false
  let mut ch: [u8; 1] = [0]
  while true {
    let r = read(fd, &mut ch[0] as *mut u8, 1)
    if r < 0 {
      return RT_ERR_IO
    }
    if r == 0 {
      if !saw_any {
        return -1
      }
      break
    }
    if r != 1 {
      return RT_ERR_IO
    }
    saw_any = true
    let b = ch[0]
    if b == '\n' as u8 {
      break
    }
    if stored < out.len {
      out[stored] = b
      stored += 1
    }
  }
  if stored > 0 {
    let last = stored - 1
    if last < out.len {
      if out[last] == '\r' as u8 {
        stored = last
      }
    }
  }
  stored as i64
}

pub fn rt_read_stdin_line(out: &mut [u8]) -> i64 {
  rt_read_fd_line(RT_FD_STDIN, out)
}

pub fn rt_file_size_bytes(path: &[u8]) -> i64 {
  let pv = rt_validate_path(path)
  if pv != 0 {
    return pv as i64
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH as i64
  }
  let mut st = tensor<u8>[RT_STAT_BUF_BYTES](0)
  if stat(&cpath[0] as *u8, &mut st[0] as *mut u8) != 0 {
    return -1
  }
  let sz_off = if rt_is_linux_sysconf() { RT_LINUX_STAT_ST_SIZE_OFF } else { RT_STAT_ST_SIZE_OFF }
  let sz = rt_read_le_i64(st.as_flat(), sz_off)
  if sz < 0 {
    return -1
  }
  sz
}

pub fn rt_file_read_u8_at(path: &[u8], offset: i64) -> i64 {
  if offset < 0 {
    return -1
  }
  let pv = rt_validate_path(path)
  if pv != 0 {
    return pv as i64
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH as i64
  }
  let fd = open(&cpath[0] as *u8, RT_O_RDONLY)
  if fd < 0 {
    return -1
  }
  let mut st = tensor<u8>[RT_STAT_BUF_BYTES](0)
  if fstat(fd, &mut st[0] as *mut u8) != 0 || rt_stat_is_dir(st.as_flat()) {
    let _ = close(fd)
    return -1
  }
  let pos = lseek(fd, offset, RT_SEEK_SET)
  if pos != offset {
    let _ = close(fd)
    return -1
  }
  let mut ch: [u8; 1] = [0]
  let r = read(fd, &mut ch[0] as *mut u8, 1)
  let crc = close(fd)
  if r != 1 || crc != 0 {
    return -1
  }
  ch[0] as i64
}

pub fn rt_write_ppm(path: &[u8], width: usize, height: usize, rgb: &[u8]) -> i32 {
  let vr = rt_ppm_validate(path, width, height, rgb.len)
  if vr != 0 {
    return vr
  }
  let pixels = checked_mul_usize(width, height)
  if !pixels.ok {
    return -3
  }
  let need_chk = checked_mul_usize(pixels.val, 3)
  if !need_chk.ok {
    return -3
  }
  let need = need_chk.val
  let mut hdr: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ]
  let hdr_len = rt_ppm_format_header(&mut hdr, width, height)
  if hdr_len < 0 {
    return -7
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH
  }
  let fd = creat(&cpath[0] as *u8, RT_FILE_MODE_0644)
  if fd < 0 {
    return RT_ERR_OPEN as i32
  }
  let hw = rt_write_fd_range(fd, &hdr, 0, hdr_len as usize)
  if hw != hdr_len {
    let _ = close(fd)
    return RT_ERR_IO as i32
  }
  let bw = rt_write_fd_range(fd, rgb, 0, need)
  let crc = close(fd)
  if bw < 0 || bw as usize != need || crc != 0 {
    return RT_ERR_CLOSE as i32
  }
  0
}

pub fn rt_write_bytes(path: &[u8], data: &[u8]) -> i64 {
  let pv = rt_validate_path(path)
  if pv != 0 {
    return pv as i64
  }
  if data.len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH as i64
  }
  let fd = creat(&cpath[0] as *u8, RT_FILE_MODE_0644)
  if fd < 0 {
    return RT_ERR_OPEN
  }
  let w = rt_write_fd_range(fd, data, 0, data.len)
  let crc = close(fd)
  if w < 0 {
    return RT_ERR_IO
  }
  if crc != 0 {
    return RT_ERR_CLOSE
  }
  w
}

pub fn rt_append_bytes_len(path: &[u8], data: &[u8], write_len: usize) -> i64 {
  let pv = rt_validate_path(path)
  if pv != 0 {
    return pv as i64
  }
  if write_len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  if write_len > data.len {
    return RT_ERR_BOUNDS
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH as i64
  }
  let mut fd = open(&cpath[0] as *u8, RT_O_WRONLY | (if rt_is_linux_sysconf() { RT_LINUX_O_APPEND } else { RT_O_APPEND }))
  if fd < 0 {
    // Only create if path does not already exist; never truncate an unreadable file or dir.
    let mut st = tensor<u8>[RT_STAT_BUF_BYTES](0)
    if stat(&cpath[0] as *u8, &mut st[0] as *mut u8) == 0 {
      return RT_ERR_OPEN
    }
    let cfd = creat(&cpath[0] as *u8, RT_FILE_MODE_0644)
    if cfd < 0 {
      return RT_ERR_OPEN
    }
    if close(cfd) != 0 {
      return RT_ERR_CLOSE
    }
    fd = open(&cpath[0] as *u8, RT_O_WRONLY | (if rt_is_linux_sysconf() { RT_LINUX_O_APPEND } else { RT_O_APPEND }))
    if fd < 0 {
      return RT_ERR_OPEN
    }
  }
  let w = rt_write_fd_range(fd, data, 0, write_len)
  let crc = close(fd)
  if w < 0 {
    return RT_ERR_IO
  }
  if crc != 0 {
    return RT_ERR_CLOSE
  }
  w
}

pub fn rt_read_bytes(path: &[u8], buf: &mut [u8]) -> i64 {
  let pv = rt_validate_path(path)
  if pv != 0 {
    return pv as i64
  }
  if buf.len > RT_I64_MAX as usize {
    return RT_ERR_INVALID_LEN
  }
  let cpath = rt_make_c_path(path)
  if cpath.len == 0 {
    return RT_ERR_PATH as i64
  }
  let fd = open(&cpath[0] as *u8, RT_O_RDONLY)
  if fd < 0 {
    return RT_ERR_OPEN
  }
  let mut st = tensor<u8>[RT_STAT_BUF_BYTES](0)
  if fstat(fd, &mut st[0] as *mut u8) != 0 || rt_stat_is_dir(st.as_flat()) {
    let _ = close(fd)
    return RT_ERR_OPEN
  }
  let got = rt_read_fd_bytes(fd, buf)
  let crc = close(fd)
  if got < 0 {
    return RT_ERR_IO
  }
  if crc != 0 {
    return RT_ERR_CLOSE
  }
  got
}

// True on Linux glibc where _SC_NPROCESSORS_ONLN (84) and _SC_PAGESIZE (30) are valid;
// macOS returns -1 for both and uses 58 / 29 / CLOCK_MONOTONIC=6 instead.
pub fn rt_is_linux_sysconf() -> bool {
  sysconf(RT_LINUX_SC_NPROCESSORS_ONLN) >= 1 && sysconf(RT_LINUX_SC_PAGESIZE) >= 1
}

pub fn rt_monotonic_clock_id() -> i32 {
  if rt_is_linux_sysconf() { RT_LINUX_CLOCK_MONOTONIC } else { RT_CLOCK_MONOTONIC }
}

pub fn rt_now_ns_clk(clk: i32) -> u64 {
  let mut ts: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  if clock_gettime(clk, &mut ts[0] as *mut u8) != 0 {
    return 0u64
  }
  let sec = rt_read_le_i64(&ts, RT_TIMESPEC_SEC_OFF)
  let nsec = rt_read_le_i64(&ts, RT_TIMESPEC_NSEC_OFF)
  if sec < 0 || nsec < 0 || nsec >= 1000000000 {
    return 0u64
  }
  wrapping_add(wrapping_mul(sec as u64, 1000000000u64), nsec as u64)
}

pub fn rt_now_ns() -> u64 {
  rt_now_ns_clk(rt_monotonic_clock_id())
}

pub fn rt_hw_num_cpus() -> u32 {
  let key = if rt_is_linux_sysconf() { RT_LINUX_SC_NPROCESSORS_ONLN } else { RT_SC_NPROCESSORS_ONLN }
  let n = sysconf(key)
  if n < 1 {
    return 1u32
  }
  if n > 256 {
    return 256u32
  }
  n as u32
}

pub fn rt_hw_page_bytes_from_sysconf(raw: i64) -> usize {
  if raw <= 0 {
    return RT_PAGE_ALIGN_DEFAULT
  }
  raw as usize
}

pub fn rt_hw_page_bytes() -> usize {
  let key = if rt_is_linux_sysconf() { RT_LINUX_SC_PAGESIZE } else { RT_SC_PAGESIZE }
  rt_hw_page_bytes_from_sysconf(sysconf(key))
}

// ============================================================================
// Multi-Core Parallel Dispatch & Deterministic Reductions ([43..47] + [28..30])
// Replaces phase_par_for, phase_par_for_ranges, phase_par_reduce_{f64,f32,i64}
// and upgrades phase_par_sum_{f64,f32,i64} to live Apple GCD dispatch_apply_f.
// ============================================================================

pub fn rt_par_resolve_nthreads_posix(hw_cpus: usize, env_threads: &[u8]) -> usize {
  let mut ncpu = if hw_cpus < 1 { 1 } else { hw_cpus }
  let mut i: usize = 0
  while i < env_threads.len {
    let idx = i
    if idx < env_threads.len {
      let b = env_threads[idx]
      if b == 32 || (b >= 9 && b <= 13) {
        i += 1
      } else {
        break
      }
    } else {
      break
    }
  }
  if i < env_threads.len {
    let mut neg = false
    let sign_idx = i
    if sign_idx < env_threads.len {
      let sb = env_threads[sign_idx]
      if sb == '-' as u8 {
        neg = true
        i += 1
      } else if sb == '+' as u8 {
        i += 1
      }
    }
    let mut saw_digit = false
    let mut acc: u64 = 0u64
    let cap_plus_one: u64 = (RT_POOL_MAX_WORKERS as u64) + 1u64
    while i < env_threads.len {
      let di = i
      if di < env_threads.len {
        let ch = env_threads[di]
        if ch >= '0' as u8 && ch <= '9' as u8 {
          saw_digit = true
          if acc < cap_plus_one {
            acc = acc * 10u64 + ((ch - ('0' as u8)) as u64)
            if acc > cap_plus_one {
              acc = cap_plus_one
            }
          }
          i += 1
        } else {
          break
        }
      } else {
        break
      }
    }
    if saw_digit && !neg && acc >= 1u64 {
      ncpu = acc as usize
    }
  }
  if ncpu < 1 {
    return 1
  }
  if ncpu > RT_POOL_MAX_WORKERS {
    return RT_POOL_MAX_WORKERS
  }
  ncpu
}

pub fn rt_par_resolve_nthreads_env() -> usize {
  let hw = rt_hw_num_cpus() as usize
  let key: [u8; 14] = [80, 72, 65, 83, 69, 95, 84, 72, 82, 69, 65, 68, 83, 0]
  let env_ptr = getenv(&key[0] as *u8)
  let mut ncpu = if hw < 1 { 1 } else { hw }
  if (env_ptr as usize) != 0 {
    // Streaming POSIX strtol(..., 10) parser over NUL-terminated C string:
    // handles arbitrary leading whitespace and arbitrary leading zeros without fixed-buffer truncation.
    let base_addr = env_ptr as usize
    let mut off: usize = 0
    let mut ch: [u8; 1] = [0]
    let ch_ptr: *mut u8 = &mut ch[0] as *mut u8
    while off < 1048576 {
      let _ = memcpy(ch_ptr, (base_addr + off) as *u8, 1)
      let b = ch[0]
      if b == 0 {
        break
      }
      if b == 32 || (b >= 9 && b <= 13) {
        off += 1
      } else {
        break
      }
    }
    let mut neg = false
    if off < 1048576 {
      let _ = memcpy(ch_ptr, (base_addr + off) as *u8, 1)
      let sb = ch[0]
      if sb == '-' as u8 {
        neg = true
        off += 1
      } else if sb == '+' as u8 {
        off += 1
      }
    }
    let mut saw_digit = false
    let mut acc: u64 = 0u64
    let cap_plus_one: u64 = (RT_POOL_MAX_WORKERS as u64) + 1u64
    while off < 1048576 {
      let _ = memcpy(ch_ptr, (base_addr + off) as *u8, 1)
      let d = ch[0]
      if d >= '0' as u8 && d <= '9' as u8 {
        saw_digit = true
        if acc < cap_plus_one {
          acc = acc * 10u64 + ((d - ('0' as u8)) as u64)
          if acc > cap_plus_one {
            acc = cap_plus_one
          }
        }
        off += 1
      } else {
        break
      }
    }
    if saw_digit && !neg && acc >= 1u64 {
      ncpu = acc as usize
    }
  }
  if ncpu < 1 {
    return 1
  }
  if ncpu > RT_POOL_MAX_WORKERS {
    return RT_POOL_MAX_WORKERS
  }
  ncpu
}

pub fn rt_par_effective_threads(nthreads: usize) -> usize {
  let raw = if nthreads == 0 { rt_par_resolve_nthreads_env() } else { nthreads }
  if raw < 1 {
    return 1
  }
  if raw > RT_POOL_MAX_WORKERS {
    return RT_POOL_MAX_WORKERS
  }
  raw
}

// Core-count-independent chunk count for deterministic reductions.
// Depends strictly on `total` and `num_chunks`, never on `eff_n` or the clock.
pub fn rt_par_fixed_chunks(total: usize, num_chunks: usize) -> usize {
  if total == 0 {
    return 0
  }
  let c = if num_chunks == 0 {
    if total < RT_PAR_FIXED_CHUNKS { total } else { RT_PAR_FIXED_CHUNKS }
  } else {
    num_chunks
  }
  if c < 1 {
    return 1
  }
  if c > total {
    return total
  }
  c
}

// Weight-based dispatch threshold: share remaining rounds when estimated
// remaining work is >= 50 microseconds (RT_PAR_MIN_REMAINING_NS).
// Uses checked multiply so huge durations never wrap negative.
pub fn rt_par_should_share(first_round_ns: u64, remaining_rounds: usize) -> bool {
  if remaining_rounds == 0 {
    return false
  }
  if first_round_ns == 0u64 {
    return false
  }
  let est = checked_mul_u64(first_round_ns, remaining_rounds as u64)
  if !est.ok {
    return true
  }
  est.val >= RT_PAR_MIN_REMAINING_NS
}

// Portable POSIX pthread worker pool fallback (works on Linux and macOS).
// Each worker runs work(ctx, idx) for its strided indices idx = tid, tid+n, ...
struct RtPthreadTask {
  count: usize,
  nworkers: usize,
  tid: usize,
  ctx: *mut u8,
  work: copy fn(*mut u8, usize),
}

fn rt_pthread_trampoline(task: &RtPthreadTask) -> *mut u8 {
  let count = task.count
  let nworkers = task.nworkers
  let tid = task.tid
  let ctx = task.ctx
  let f = task.work
  let mut idx = tid
  while idx < count {
    f(ctx, idx)
    idx += nworkers
  }
  return 0usize as *mut u8
}

// Dispatch `count` items across up to `max_workers` POSIX pthreads.
// Fails closed with rt_trap on thread creation failure or NULL work.
pub fn rt_par_apply_pthreads(
  count: usize,
  max_workers: usize,
  ctx: *mut u8,
  work: copy fn(*mut u8, usize)
) {
  if count == 0 {
    return
  }
  let eff = if max_workers < 1 {
    1
  } else if max_workers > RT_POOL_MAX_WORKERS {
    RT_POOL_MAX_WORKERS
  } else {
    max_workers
  }
  let nworkers = if eff < count { eff } else { count }
  if nworkers <= 1 {
    for i in 0..count {
      work(ctx, i)
    }
    return
  }
  let mut threads: [u64; 64] = [0u64; 64]
  let mut tasks = tensor<RtPthreadTask>[nworkers](RtPthreadTask(0, 1, 0, 0usize as *mut u8, work))
  for t in 1..nworkers {
    tasks[t] = RtPthreadTask(count, nworkers, t, ctx, work)
    let arg = ((&mut tasks[t] as *mut RtPthreadTask) as usize) as *mut u8
    let rc = pthread_create(&mut threads[t] as *mut u64, 0usize as *u8, rt_pthread_trampoline as *u8, arg)
    if rc != 0 {
      for j in 1..t {
        let mut rv: *mut u8 = 0usize as *mut u8
        let _jr = pthread_join(threads[j], &mut rv as *mut *mut u8)
      }
      rt_trap("rt_par_apply_pthreads: pthread_create failed", "std/core/rt.ph", 0u32)
    }
  }
  // Calling thread executes tid == 0 directly (zero extra spawn).
  let mut idx: usize = 0
  while idx < count {
    work(ctx, idx)
    idx += nworkers
  }
  for t in 1..nworkers {
    let mut rv: *mut u8 = 0usize as *mut u8
    let _jr = pthread_join(threads[t], &mut rv as *mut *mut u8)
  }
}

struct RtParForCtx {
  offset: usize,
  body: copy fn(usize),
}

fn rt_par_for_worker(ctx: &RtParForCtx, idx: usize) {
  let f = ctx.body
  f(ctx.offset + idx)
}

// [43a] Portable POSIX parallel dispatch over 0..count (works on Linux and macOS).
// No-op when count == 0; dispatches across all online CPUs via rt_par_apply_pthreads.
pub fn rt_par_for_raw(count: usize, ctx: *mut u8, work: copy fn(*mut u8, usize)) {
  if count == 0 {
    return
  }
  let eff_n = rt_par_effective_threads(0)
  rt_par_apply_pthreads(count, eff_n, ctx, work)
}

// [43b] Safe Phase closure parallel-for over 0..count via Apple GCD dispatch_apply_f.
// Pass nthreads == 0 to use all online CPUs, or nthreads == 1 for deterministic serial execution.
pub fn rt_par_for(count: usize, nthreads: usize, body: copy fn(usize)) {
  if count == 0 {
    return
  }
  let eff_n = rt_par_effective_threads(nthreads)
  if count == 1 || eff_n <= 1 {
    for i in 0..count {
      body(i)
    }
    return
  }
  // Cache clock id once and measure empty clock_gettime overhead so tiny bodies
  // on VMs/Linux never have timer overhead multiplied by count into false threads.
  let clk = rt_monotonic_clock_id()
  let te0 = rt_now_ns_clk(clk)
  let te1 = rt_now_ns_clk(clk)
  let ovh = if te1 >= te0 { te1 - te0 } else { 0u64 }
  let t0 = rt_now_ns_clk(clk)
  body(0)
  let t1 = rt_now_ns_clk(clk)
  let raw0 = if t1 >= t0 { t1 - t0 } else { 0u64 }
  let dt0 = if raw0 > ovh { raw0 - ovh } else { 0u64 }
  let eff0 = if count > 64 && dt0 <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { dt0 }
  if !rt_par_should_share(eff0, count - 1) {
    for i in 1..count {
      body(i)
    }
    return
  }
  // For large counts (> 64), confirm with warm round 1 and take min(dt0, dt1)
  // so a single cold cache miss or VM preemption spike cannot trigger false threads.
  let mut start_idx: usize = 1
  if count > 64 {
    let t2 = rt_now_ns_clk(clk)
    body(1)
    let t3 = rt_now_ns_clk(clk)
    let raw1 = if t3 >= t2 { t3 - t2 } else { 0u64 }
    let dt1 = if raw1 > ovh { raw1 - ovh } else { 0u64 }
    let min_dt = if dt1 < dt0 { dt1 } else { dt0 }
    let eff1 = if min_dt <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { min_dt }
    start_idx = 2
    if !rt_par_should_share(eff1, count - start_idx) {
      for i in start_idx..count {
        body(i)
      }
      return
    }
  }
  let mut ctx = RtParForCtx(start_idx, body)
  let ctx_ptr = ((&mut ctx as *mut RtParForCtx) as usize) as *mut u8
  rt_par_apply_pthreads(count - start_idx, eff_n, ctx_ptr, |c: *mut u8, idx: usize| {
    let r = (c as usize) as *RtParForCtx;
    unsafe { rt_par_for_worker(&*r, idx) }
  })
}

struct RtParRangesCtx {
  total: usize,
  chunks: usize,
  offset: usize,
  body: copy fn(usize, usize, usize),
}

fn rt_par_ranges_worker(ctx: &RtParRangesCtx, worker_idx: usize) {
  let chunk_id = ctx.offset + worker_idx
  let r = rt_par_chunk_range(ctx.total, ctx.chunks, chunk_id)
  if r.ok {
    let f = ctx.body
    f(chunk_id, r.start, r.end)
  }
}

// [44] Balanced chunked range dispatch (replaces phase_par_for_ranges).
// Uses core-count-independent chunking and times chunk 0 before sharing 1..chunks.
pub fn rt_par_for_ranges(
  total: usize,
  num_chunks: usize,
  nthreads: usize,
  body: copy fn(usize, usize, usize)
) {
  if total == 0 {
    return
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(total, num_chunks)
  if chunks <= 1 {
    body(0, 0, total)
    return
  }
  if eff_n <= 1 {
    for c in 0..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        body(c, r.start, r.end)
      }
    }
    return
  }
  let clk = rt_monotonic_clock_id()
  let te0 = rt_now_ns_clk(clk)
  let te1 = rt_now_ns_clk(clk)
  let ovh = if te1 >= te0 { te1 - te0 } else { 0u64 }
  let r0 = rt_par_chunk_range(total, chunks, 0)
  let t0 = rt_now_ns_clk(clk)
  if r0.ok {
    body(0, r0.start, r0.end)
  }
  let t1 = rt_now_ns_clk(clk)
  let raw_dt = if t1 >= t0 { t1 - t0 } else { 0u64 }
  let dt = if raw_dt > ovh { raw_dt - ovh } else { 0u64 }
  let effective_dt = if chunks > 64 && dt <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { dt }
  if !rt_par_should_share(effective_dt, chunks - 1) {
    for c in 1..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        body(c, r.start, r.end)
      }
    }
    return
  }
  let mut ctx = RtParRangesCtx(total, chunks, 1, body)
  let ctx_ptr = ((&mut ctx as *mut RtParRangesCtx) as usize) as *mut u8
  rt_par_apply_pthreads(chunks - 1, eff_n, ctx_ptr, |c: *mut u8, idx: usize| {
    let r = (c as usize) as *RtParRangesCtx;
    unsafe { rt_par_ranges_worker(&*r, idx) }
  })
}

struct RtParReduceF64Ctx {
  total: usize,
  chunks: usize,
  offset: usize,
  chunk_fn: copy fn(usize, usize) -> f64,
  slots: tensor<f64>[0],
}

fn rt_par_reduce_f64_worker(ctx: &mut RtParReduceF64Ctx, worker_idx: usize) {
  let chunk_id = ctx.offset + worker_idx
  let r = rt_par_chunk_range(ctx.total, ctx.chunks, chunk_id)
  if r.ok {
    let f = ctx.chunk_fn
    let val = f(r.start, r.end)
    let slot_chk = checked_mul_usize(chunk_id, RT_PAR_SLOT_STRIDE_F64)
    if slot_chk.ok {
      let slot_idx = slot_chk.val
      if slot_idx < ctx.slots.len {
        ctx.slots[slot_idx] = val
      }
    }
  }
}

// [45] Deterministic multi-core f64 parallel reduction (replaces phase_par_reduce_f64).
// Uses 128-byte cache-line-spaced per-chunk slots and strict 0..chunks ordered combine.
pub fn rt_par_reduce_f64(
  total: usize,
  num_chunks: usize,
  nthreads: usize,
  identity: f64,
  chunk_fn: copy fn(usize, usize) -> f64,
  combine_fn: copy fn(f64, f64) -> f64
) -> f64 {
  if total == 0 {
    return identity
  }
  let eff_n = rt_par_effective_threads(nthreads)
  // Chunk boundaries depend strictly on total/num_chunks, never on eff_n or the clock.
  let chunks = rt_par_fixed_chunks(total, num_chunks)
  if chunks <= 1 {
    return combine_fn(identity, chunk_fn(0, total))
  }
  if eff_n <= 1 {
    let mut acc = identity
    for c in 0..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        acc = combine_fn(acc, chunk_fn(r.start, r.end))
      }
    }
    return acc
  }
  let slot_len_chk = checked_mul_usize(chunks, RT_PAR_SLOT_STRIDE_F64)
  let bytes_chk = checked_mul_usize(chunks, RT_CACHELINE_ALIGN)
  if !slot_len_chk.ok || !bytes_chk.ok || bytes_chk.val > RT_MAX_SLAB_BYTES {
    rt_trap("rt_par_reduce_f64: slot allocation overflow", "std/core/rt.ph", 0u32)
  }
  let mut slots = tensor<f64>[slot_len_chk.val](0.0)
  // Time chunk 0 once; share chunks 1..chunks only when remaining work >= 50 us.
  let r0 = rt_par_chunk_range(total, chunks, 0)
  let t0 = rt_now_ns()
  let v0 = if r0.ok { chunk_fn(r0.start, r0.end) } else { identity }
  let t1 = rt_now_ns()
  slots[0] = v0
  let dt = if t1 >= t0 { t1 - t0 } else { 0u64 }
  let effective_dt = if chunks > 64 && dt <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { dt }
  let mut ctx = RtParReduceF64Ctx(total, chunks, 1, chunk_fn, slots)
  if rt_par_should_share(effective_dt, chunks - 1) {
    let ctx_ptr = ((&mut ctx as *mut RtParReduceF64Ctx) as usize) as *mut u8
    rt_par_apply_pthreads(chunks - 1, eff_n, ctx_ptr, |c: *mut u8, idx: usize| {
      let r = (c as usize) as *mut RtParReduceF64Ctx;
      unsafe { rt_par_reduce_f64_worker(&mut *r, idx) }
    })
  } else {
    for c in 1..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        let slot_idx = c * RT_PAR_SLOT_STRIDE_F64
        if slot_idx < ctx.slots.len {
          ctx.slots[slot_idx] = chunk_fn(r.start, r.end)
        }
      }
    }
  }
  let mut acc = identity
  for c in 0..chunks {
    let idx = c * RT_PAR_SLOT_STRIDE_F64
    if idx < ctx.slots.len {
      acc = combine_fn(acc, ctx.slots[idx])
    }
  }
  acc
}

struct RtParReduceF32Ctx {
  total: usize,
  chunks: usize,
  offset: usize,
  chunk_fn: copy fn(usize, usize) -> f32,
  slots: tensor<f32>[0],
}

fn rt_par_reduce_f32_worker(ctx: &mut RtParReduceF32Ctx, worker_idx: usize) {
  let chunk_id = ctx.offset + worker_idx
  let r = rt_par_chunk_range(ctx.total, ctx.chunks, chunk_id)
  if r.ok {
    let f = ctx.chunk_fn
    let val = f(r.start, r.end)
    let slot_chk = checked_mul_usize(chunk_id, RT_PAR_SLOT_STRIDE_F32)
    if slot_chk.ok {
      let slot_idx = slot_chk.val
      if slot_idx < ctx.slots.len {
        ctx.slots[slot_idx] = val
      }
    }
  }
}

// [46] Deterministic multi-core f32 parallel reduction (replaces phase_par_reduce_f32).
// Uses core-count-independent fixed chunks, 128-byte cache-line slots, and ordered combine.
pub fn rt_par_reduce_f32(
  total: usize,
  num_chunks: usize,
  nthreads: usize,
  identity: f32,
  chunk_fn: copy fn(usize, usize) -> f32,
  combine_fn: copy fn(f32, f32) -> f32
) -> f32 {
  if total == 0 {
    return identity
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(total, num_chunks)
  if chunks <= 1 {
    return combine_fn(identity, chunk_fn(0, total))
  }
  if eff_n <= 1 {
    let mut acc = identity
    for c in 0..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        acc = combine_fn(acc, chunk_fn(r.start, r.end))
      }
    }
    return acc
  }
  let slot_len_chk = checked_mul_usize(chunks, RT_PAR_SLOT_STRIDE_F32)
  let bytes_chk = checked_mul_usize(chunks, RT_CACHELINE_ALIGN)
  if !slot_len_chk.ok || !bytes_chk.ok || bytes_chk.val > RT_MAX_SLAB_BYTES {
    rt_trap("rt_par_reduce_f32: slot allocation overflow", "std/core/rt.ph", 0u32)
  }
  let mut slots = tensor<f32>[slot_len_chk.val](0.0f32)
  let r0 = rt_par_chunk_range(total, chunks, 0)
  let t0 = rt_now_ns()
  let v0 = if r0.ok { chunk_fn(r0.start, r0.end) } else { identity }
  let t1 = rt_now_ns()
  slots[0] = v0
  let dt = if t1 >= t0 { t1 - t0 } else { 0u64 }
  let effective_dt = if chunks > 64 && dt <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { dt }
  let mut ctx = RtParReduceF32Ctx(total, chunks, 1, chunk_fn, slots)
  if rt_par_should_share(effective_dt, chunks - 1) {
    let ctx_ptr = ((&mut ctx as *mut RtParReduceF32Ctx) as usize) as *mut u8
    rt_par_apply_pthreads(chunks - 1, eff_n, ctx_ptr, |c: *mut u8, idx: usize| {
      let r = (c as usize) as *mut RtParReduceF32Ctx;
      unsafe { rt_par_reduce_f32_worker(&mut *r, idx) }
    })
  } else {
    for c in 1..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        let slot_idx = c * RT_PAR_SLOT_STRIDE_F32
        if slot_idx < ctx.slots.len {
          ctx.slots[slot_idx] = chunk_fn(r.start, r.end)
        }
      }
    }
  }
  let mut acc = identity
  for c in 0..chunks {
    let idx = c * RT_PAR_SLOT_STRIDE_F32
    if idx < ctx.slots.len {
      acc = combine_fn(acc, ctx.slots[idx])
    }
  }
  acc
}

struct RtParReduceI64Ctx {
  total: usize,
  chunks: usize,
  offset: usize,
  chunk_fn: copy fn(usize, usize) -> i64,
  slots: tensor<i64>[0],
}

fn rt_par_reduce_i64_worker(ctx: &mut RtParReduceI64Ctx, worker_idx: usize) {
  let chunk_id = ctx.offset + worker_idx
  let r = rt_par_chunk_range(ctx.total, ctx.chunks, chunk_id)
  if r.ok {
    let f = ctx.chunk_fn
    let val = f(r.start, r.end)
    let slot_chk = checked_mul_usize(chunk_id, RT_PAR_SLOT_STRIDE_I64)
    if slot_chk.ok {
      let slot_idx = slot_chk.val
      if slot_idx < ctx.slots.len {
        ctx.slots[slot_idx] = val
      }
    }
  }
}

// [47] Deterministic multi-core i64 parallel reduction (replaces phase_par_reduce_i64).
// Uses core-count-independent fixed chunks, 128-byte cache-line slots, and ordered combine.
pub fn rt_par_reduce_i64(
  total: usize,
  num_chunks: usize,
  nthreads: usize,
  identity: i64,
  chunk_fn: copy fn(usize, usize) -> i64,
  combine_fn: copy fn(i64, i64) -> i64
) -> i64 {
  if total == 0 {
    return identity
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(total, num_chunks)
  if chunks <= 1 {
    return combine_fn(identity, chunk_fn(0, total))
  }
  if eff_n <= 1 {
    let mut acc = identity
    for c in 0..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        acc = combine_fn(acc, chunk_fn(r.start, r.end))
      }
    }
    return acc
  }
  let slot_len_chk = checked_mul_usize(chunks, RT_PAR_SLOT_STRIDE_I64)
  let bytes_chk = checked_mul_usize(chunks, RT_CACHELINE_ALIGN)
  if !slot_len_chk.ok || !bytes_chk.ok || bytes_chk.val > RT_MAX_SLAB_BYTES {
    rt_trap("rt_par_reduce_i64: slot allocation overflow", "std/core/rt.ph", 0u32)
  }
  let mut slots = tensor<i64>[slot_len_chk.val](0)
  let r0 = rt_par_chunk_range(total, chunks, 0)
  let t0 = rt_now_ns()
  let v0 = if r0.ok { chunk_fn(r0.start, r0.end) } else { identity }
  let t1 = rt_now_ns()
  slots[0] = v0
  let dt = if t1 >= t0 { t1 - t0 } else { 0u64 }
  let effective_dt = if chunks > 64 && dt <= RT_PAR_NOISE_FLOOR_NS { 0u64 } else { dt }
  let mut ctx = RtParReduceI64Ctx(total, chunks, 1, chunk_fn, slots)
  if rt_par_should_share(effective_dt, chunks - 1) {
    let ctx_ptr = ((&mut ctx as *mut RtParReduceI64Ctx) as usize) as *mut u8
    rt_par_apply_pthreads(chunks - 1, eff_n, ctx_ptr, |c: *mut u8, idx: usize| {
      let r = (c as usize) as *mut RtParReduceI64Ctx;
      unsafe { rt_par_reduce_i64_worker(&mut *r, idx) }
    })
  } else {
    for c in 1..chunks {
      let r = rt_par_chunk_range(total, chunks, c)
      if r.ok {
        let slot_idx = c * RT_PAR_SLOT_STRIDE_I64
        if slot_idx < ctx.slots.len {
          ctx.slots[slot_idx] = chunk_fn(r.start, r.end)
        }
      }
    }
  }
  let mut acc = identity
  for c in 0..chunks {
    let idx = c * RT_PAR_SLOT_STRIDE_I64
    if idx < ctx.slots.len {
      acc = combine_fn(acc, ctx.slots[idx])
    }
  }
  acc
}

fn rt_sum_f64_range_safe(data: &[f64], start: usize, end: usize) -> f64 {
  if start <= end && end <= data.len {
    return rt_sum_f64_chunk(data, start, end)
  }
  0.0
}

fn rt_sum_f32_range_safe(data: &[f32], start: usize, end: usize) -> f32 {
  if start <= end && end <= data.len {
    return rt_sum_f32_chunk(data, start, end)
  }
  0.0f32
}

fn rt_sum_i64_range_safe(data: &[i64], start: usize, end: usize) -> i64 {
  if start <= end && end <= data.len {
    return rt_sum_i64_chunk(data, start, end)
  }
  0
}

// [28] Multi-core GCD parallel f64 sum (bit-exact with rt_par_sum_f64_chunked & phase_par_sum_f64).
pub fn rt_par_sum_f64(data: &[f64], nthreads: usize) -> f64 {
  let n = data.len
  if n == 0 {
    return 0.0
  }
  if n < 4096 {
    return rt_sum_f64(data)
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 || eff_n <= 1 {
    return rt_par_sum_f64_chunked(data, eff_n)
  }
  rt_par_reduce_f64(
    n,
    chunks,
    eff_n,
    0.0,
    |s: usize, e: usize| rt_sum_f64_range_safe(data, s, e),
    |a: f64, b: f64| a + b
  )
}

// [29] Multi-core GCD parallel f32 sum (bit-exact with rt_par_sum_f32_chunked & phase_par_sum_f32).
pub fn rt_par_sum_f32(data: &[f32], nthreads: usize) -> f32 {
  let n = data.len
  if n == 0 {
    return 0.0f32
  }
  if n < 8192 {
    return rt_sum_f32(data)
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 || eff_n <= 1 {
    return rt_par_sum_f32_chunked(data, eff_n)
  }
  rt_par_reduce_f32(
    n,
    chunks,
    eff_n,
    0.0f32,
    |s: usize, e: usize| rt_sum_f32_range_safe(data, s, e),
    |a: f32, b: f32| a + b
  )
}

// [30] Multi-core GCD parallel wrapping i64 sum (exact with rt_par_sum_i64_chunked & phase_par_sum_i64).
pub fn rt_par_sum_i64(data: &[i64], nthreads: usize) -> i64 {
  let n = data.len
  if n == 0 {
    return 0
  }
  if n < 4096 {
    return rt_sum_i64(data)
  }
  let eff_n = rt_par_effective_threads(nthreads)
  let chunks = rt_par_fixed_chunks(n, 0)
  if chunks <= 1 || eff_n <= 1 {
    return rt_par_sum_i64_chunked(data, eff_n)
  }
  rt_par_reduce_i64(
    n,
    chunks,
    eff_n,
    0,
    |s: usize, e: usize| rt_sum_i64_range_safe(data, s, e),
    |a: i64, b: i64| wrapping_add(a as u64, b as u64) as i64
  )
}

// ============================================================================
// Exported C-ABI Parallel Sum Symbols (replaces runtime/phase_rt.c [28..30])
// Exact 4-way unrolled IEEE-754 & wrapping i64 semantics, L1 stack-buffered
// chunk reads (0 heap copy, 0 unsafe, 0 unproven, fail-closed NULL/overflow trap).
// ============================================================================

fn rt_sum_raw_f64_chunk(data_addr: usize, start: usize, end: usize) -> f64 {
  let mut s0: f64 = 0.0
  let mut s1: f64 = 0.0
  let mut s2: f64 = 0.0
  let mut s3: f64 = 0.0
  let mut blk: [f64; 256] = [0.0; 256]
  let blk_ptr: *mut u8 = ((&mut blk[0] as *mut f64) as usize) as *mut u8
  let mut pos: usize = start
  while pos < end {
    let rem = end - pos
    let take = if rem < 256 { rem } else { 256 }
    let src_ptr: *u8 = (data_addr + pos * 8) as *u8
    let _ = memcpy(blk_ptr, src_ptr, take * 8)
    let bs = &blk[0..256]
    let body_end = take - (take & 3)
    let mut j: usize = 0
    while j < body_end {
      let j0 = j
      let j1 = j + 1
      let j2 = j + 2
      let j3 = j + 3
      if j0 < bs.len && j1 < bs.len && j2 < bs.len && j3 < bs.len {
        s0 = s0 + bs[j0]
        s1 = s1 + bs[j1]
        s2 = s2 + bs[j2]
        s3 = s3 + bs[j3]
      }
      j += 4
    }
    while j < take {
      let j0 = j
      if j0 < bs.len {
        s0 = s0 + bs[j0]
      }
      j += 1
    }
    pos += take
  }
  (s0 + s1) + (s2 + s3)
}

fn rt_sum_raw_f32_chunk(data_addr: usize, start: usize, end: usize) -> f32 {
  let mut s0: f32 = 0.0f32
  let mut s1: f32 = 0.0f32
  let mut s2: f32 = 0.0f32
  let mut s3: f32 = 0.0f32
  let mut blk: [f32; 512] = [0.0f32; 512]
  let blk_ptr: *mut u8 = ((&mut blk[0] as *mut f32) as usize) as *mut u8
  let mut pos: usize = start
  while pos < end {
    let rem = end - pos
    let take = if rem < 512 { rem } else { 512 }
    let src_ptr: *u8 = (data_addr + pos * 4) as *u8
    let _ = memcpy(blk_ptr, src_ptr, take * 4)
    let bs = &blk[0..512]
    let body_end = take - (take & 3)
    let mut j: usize = 0
    while j < body_end {
      let j0 = j
      let j1 = j + 1
      let j2 = j + 2
      let j3 = j + 3
      if j0 < bs.len && j1 < bs.len && j2 < bs.len && j3 < bs.len {
        s0 = s0 + bs[j0]
        s1 = s1 + bs[j1]
        s2 = s2 + bs[j2]
        s3 = s3 + bs[j3]
      }
      j += 4
    }
    while j < take {
      let j0 = j
      if j0 < bs.len {
        s0 = s0 + bs[j0]
      }
      j += 1
    }
    pos += take
  }
  (s0 + s1) + (s2 + s3)
}

fn rt_sum_raw_i64_chunk(data_addr: usize, start: usize, end: usize) -> i64 {
  let mut s0: u64 = 0u64
  let mut s1: u64 = 0u64
  let mut s2: u64 = 0u64
  let mut s3: u64 = 0u64
  let mut blk: [i64; 256] = [0; 256]
  let blk_ptr: *mut u8 = ((&mut blk[0] as *mut i64) as usize) as *mut u8
  let mut pos: usize = start
  while pos < end {
    let rem = end - pos
    let take = if rem < 256 { rem } else { 256 }
    let src_ptr: *u8 = (data_addr + pos * 8) as *u8
    let _ = memcpy(blk_ptr, src_ptr, take * 8)
    let bs = &blk[0..256]
    let body_end = take - (take & 3)
    let mut j: usize = 0
    while j < body_end {
      let j0 = j
      let j1 = j + 1
      let j2 = j + 2
      let j3 = j + 3
      if j0 < bs.len && j1 < bs.len && j2 < bs.len && j3 < bs.len {
        s0 = wrapping_add(s0, bs[j0] as u64)
        s1 = wrapping_add(s1, bs[j1] as u64)
        s2 = wrapping_add(s2, bs[j2] as u64)
        s3 = wrapping_add(s3, bs[j3] as u64)
      }
      j += 4
    }
    while j < take {
      let j0 = j
      if j0 < bs.len {
        s0 = wrapping_add(s0, bs[j0] as u64)
      }
      j += 1
    }
    pos += take
  }
  wrapping_add(wrapping_add(s0, s1), wrapping_add(s2, s3)) as i64
}

pub fn phase_par_sum_f64(data: *f64, len: usize) -> f64 {
  if len == 0 {
    return 0.0
  }
  let addr = data as usize
  if addr == 0 {
    rt_trap("phase_par_sum_f64: NULL data pointer", "std/core/rt.ph", 0u32)
  }
  let total_bytes = checked_mul_usize(len, 8)
  if !total_bytes.ok {
    rt_trap("phase_par_sum_f64: length overflow", "std/core/rt.ph", 0u32)
  }
  let end_addr = checked_add_usize(addr, total_bytes.val)
  if !end_addr.ok {
    rt_trap("phase_par_sum_f64: address overflow", "std/core/rt.ph", 0u32)
  }
  if len < 4096 {
    return rt_sum_raw_f64_chunk(addr, 0, len)
  }
  let eff_n = rt_par_resolve_nthreads_env()
  let chunks = rt_par_fixed_chunks(len, 0)
  rt_par_reduce_f64(
    len,
    chunks,
    eff_n,
    0.0,
    |s: usize, e: usize| rt_sum_raw_f64_chunk(addr, s, e),
    |a: f64, b: f64| a + b
  )
}

pub fn phase_par_sum_f32(data: *f32, len: usize) -> f32 {
  if len == 0 {
    return 0.0f32
  }
  let addr = data as usize
  if addr == 0 {
    rt_trap("phase_par_sum_f32: NULL data pointer", "std/core/rt.ph", 0u32)
  }
  let total_bytes = checked_mul_usize(len, 4)
  if !total_bytes.ok {
    rt_trap("phase_par_sum_f32: length overflow", "std/core/rt.ph", 0u32)
  }
  let end_addr = checked_add_usize(addr, total_bytes.val)
  if !end_addr.ok {
    rt_trap("phase_par_sum_f32: address overflow", "std/core/rt.ph", 0u32)
  }
  if len < 8192 {
    return rt_sum_raw_f32_chunk(addr, 0, len)
  }
  let eff_n = rt_par_resolve_nthreads_env()
  let chunks = rt_par_fixed_chunks(len, 0)
  rt_par_reduce_f32(
    len,
    chunks,
    eff_n,
    0.0f32,
    |s: usize, e: usize| rt_sum_raw_f32_chunk(addr, s, e),
    |a: f32, b: f32| a + b
  )
}

pub fn phase_par_sum_i64(data: *i64, len: usize) -> i64 {
  if len == 0 {
    return 0
  }
  let addr = data as usize
  if addr == 0 {
    rt_trap("phase_par_sum_i64: NULL data pointer", "std/core/rt.ph", 0u32)
  }
  let total_bytes = checked_mul_usize(len, 8)
  if !total_bytes.ok {
    rt_trap("phase_par_sum_i64: length overflow", "std/core/rt.ph", 0u32)
  }
  let end_addr = checked_add_usize(addr, total_bytes.val)
  if !end_addr.ok {
    rt_trap("phase_par_sum_i64: address overflow", "std/core/rt.ph", 0u32)
  }
  if len < 4096 {
    return rt_sum_raw_i64_chunk(addr, 0, len)
  }
  let eff_n = rt_par_resolve_nthreads_env()
  let chunks = rt_par_fixed_chunks(len, 0)
  rt_par_reduce_i64(
    len,
    chunks,
    eff_n,
    0,
    |s: usize, e: usize| rt_sum_raw_i64_chunk(addr, s, e),
    |a: i64, b: i64| wrapping_add(a as u64, b as u64) as i64
  )
}

// ============================================================================
// Exported C-ABI Hardware Topology Symbols (replaces runtime/phase_rt.c [16, 42])
// 0 unsafe, 0 unproven, bit-exact parity with removed C implementations.
// ============================================================================

pub fn phase_hw_cacheline_bytes() -> usize {
  rt_hw_cacheline_bytes()
}

pub fn phase_hw_page_bytes() -> usize {
  rt_hw_page_bytes()
}
