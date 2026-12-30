#![no_prelude]
// Pure safe Phase native Apple Silicon Metal compute runtime.
// Replaces runtime/phase_gfx_metal.m (607 lines of Objective-C) with 0 unsafe
// blocks, 0 unproven contracts, 0 C stdio, 0 phase_rt.c deps, and 0 ObjC files.
//
// Exports all 10 C ABI symbols from runtime/phase_gfx_metal.h:
//   - phase_gfx_metal_shader_load
//   - phase_gfx_metal_dispatch_rgb
//   - phase_gfx_metal_shader_free
//   - phase_gfx_metal_live_allocs
//   - phase_gfx_metal_buf_alloc_f32
//   - phase_gfx_metal_buf_free
//   - phase_gfx_metal_buf_read_f32
//   - phase_gfx_metal_begin_batch
//   - phase_gfx_metal_end_batch
//   - phase_gfx_metal_dispatch_f32
//
// Link on macOS arm64 with:
//   -framework Metal -framework Foundation -lobjc
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_0
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_0_v
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_0_u64
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_1p
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_1p_v
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_2u
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_2p
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_2p_v
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_3p
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_p2u
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_p2u_v
//   -Wl,-alias,_objc_msgSend,_pgfx_oms_p2up

extern "C" {
  // libSystem (libc / POSIX / libdispatch)
  fn calloc(count: usize, size: usize) -> *u8;
  fn free(ptr: *u8);
  fn memcpy(dst: *u8, src: *u8, n: usize) -> *u8;
  fn memset(b: *u8, c: i32, len: usize) -> *u8;
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn sysconf(name: i32) -> i64;
  fn getenv(name: *u8) -> *u8;
  fn dispatch_semaphore_create(value: i64) -> *u8;
  fn dispatch_semaphore_wait(dsema: *u8, timeout: u64) -> i64;
  fn dispatch_semaphore_signal(dsema: *u8) -> i64;

  // Metal + libobjc runtime + typed ARM64 AAPCS64 objc_msgSend aliases
  fn MTLCreateSystemDefaultDevice() -> *u8;
  fn objc_autoreleasePoolPush() -> *u8;
  fn objc_autoreleasePoolPop(pool: *u8);
  fn objc_getClass(name: *u8) -> *u8;
  fn sel_registerName(name: *u8) -> *u8;
  fn objc_sync_enter(obj: *u8) -> i32;
  fn objc_sync_exit(obj: *u8) -> i32;
  fn objc_setAssociatedObject(obj: *u8, key: *u8, val: *u8, policy: usize);
  fn objc_getAssociatedObject(obj: *u8, key: *u8) -> *u8;

  fn pgfx_oms_0(obj: *u8, sel: *u8) -> *u8;
  fn pgfx_oms_0_v(obj: *u8, sel: *u8);
  fn pgfx_oms_0_u64(obj: *u8, sel: *u8) -> u64;
  fn pgfx_oms_1p(obj: *u8, sel: *u8, a0: *u8) -> *u8;
  fn pgfx_oms_1p_v(obj: *u8, sel: *u8, a0: *u8);
  fn pgfx_oms_2u(obj: *u8, sel: *u8, a0: usize, a1: usize) -> *u8;
  fn pgfx_oms_2p(obj: *u8, sel: *u8, a0: *u8, a1: *u8) -> *u8;
  fn pgfx_oms_2p_v(obj: *u8, sel: *u8, a0: *u8, a1: *u8);
  fn pgfx_oms_3p(obj: *u8, sel: *u8, a0: *u8, a1: *u8, a2: *u8) -> *u8;
  fn pgfx_oms_p2u(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize) -> *u8;
  fn pgfx_oms_p2u_v(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize);
  fn pgfx_oms_p2up(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize, a3: *u8) -> *u8;
}

// ============================================================================
// Constants & Process-Wide State Layout (anchored on NSProcessInfo via NSValue)
// ============================================================================

const PGFX_MAX_SLOTS: usize = 64usize
const PGFX_MAX_BUFS: usize = 64usize
const PGFX_MAX_BINDINGS: usize = 16usize
const PGFX_MAX_DIM: usize = 16384usize
const PGFX_MAX_SRC_BYTES: usize = 16777216usize
const PGFX_MAX_NAME_BYTES: usize = 256usize
const PGFX_INLINE_UNI_MAX: usize = 4096usize
const PGFX_USIZE_MAX: usize = 18446744073709551615usize
const PGFX_GEN_MASK: u64 = 0x007FFFFFFFFFFFFFu64

// macOS Darwin SDK constants (verified against Xcode SDK headers)
const PGFX_ASSOC_KEY: usize = 5784938605875844172usize // "PHGFXMTL" unique non-zero tag
const PGFX_OBJC_ASSOCIATION_RETAIN: usize = 769usize // 0x301 (atomic strong retain)
const PGFX_NSUTF8_ENCODING: usize = 4usize
const PGFX_SC_PAGESIZE: i32 = 29i32
const PGFX_DEFAULT_PAGE: usize = 16384usize
const PGFX_STORAGE_SHARED: usize = 0usize
const PGFX_CB_COMPLETED: u64 = 4u64
const PGFX_DISPATCH_FOREVER: u64 = 18446744073709551615u64

// State array word indices (each slot is 8 bytes = u64)
const PGFX_W_SEM: usize = 0usize
const PGFX_W_DEV: usize = 1usize
const PGFX_W_QUEUE: usize = 2usize
const PGFX_W_NEXT_GEN: usize = 3usize
const PGFX_W_LIVE_ALLOCS: usize = 4usize
const PGFX_W_PAGE_SIZE: usize = 5usize
const PGFX_W_BATCH_CB: usize = 6usize
const PGFX_W_BATCH_ENC: usize = 7usize

// Cached selectors (populated once during state init)
const PGFX_W_SEL_NEW_QUEUE: usize = 8usize
const PGFX_W_SEL_CMD_BUF: usize = 9usize
const PGFX_W_SEL_COMP_ENC: usize = 10usize
const PGFX_W_SEL_SET_PSO: usize = 11usize
const PGFX_W_SEL_SET_BUF: usize = 12usize
const PGFX_W_SEL_SET_BYTES: usize = 13usize
const PGFX_W_SEL_MAX_TG: usize = 14usize
const PGFX_W_SEL_DISPATCH: usize = 15usize
const PGFX_W_SEL_END_ENC: usize = 16usize
const PGFX_W_SEL_COMMIT: usize = 17usize
const PGFX_W_SEL_WAIT: usize = 18usize
const PGFX_W_SEL_STATUS: usize = 19usize
const PGFX_W_SEL_CONTENTS: usize = 20usize
const PGFX_W_SEL_MAX_BUF_LEN: usize = 21usize
const PGFX_W_SEL_NEW_BUF: usize = 22usize
const PGFX_W_SEL_NEW_BUF_NC: usize = 23usize
const PGFX_W_SEL_RETAIN: usize = 24usize
const PGFX_W_SEL_RELEASE: usize = 25usize
const PGFX_W_SEL_NEW_LIB: usize = 26usize
const PGFX_W_SEL_NEW_FN: usize = 27usize
const PGFX_W_SEL_NEW_PSO: usize = 28usize
const PGFX_W_SEL_ALLOC: usize = 29usize
const PGFX_W_SEL_INIT: usize = 30usize
const PGFX_W_SEL_INIT_BYTES: usize = 31usize

// Shader slots: 64 * 12 = 768 words starting at word 32
const PGFX_SHADERS_BASE: usize = 32usize
const PGFX_SHADER_STRIDE: usize = 12usize
const PGFX_SF_IN_USE: usize = 0usize
const PGFX_SF_GEN: usize = 1usize
const PGFX_SF_PSO: usize = 2usize
const PGFX_SF_RGB_BUF: usize = 3usize
const PGFX_SF_RGB_CAP: usize = 4usize
const PGFX_SF_UNI_BUF: usize = 5usize
const PGFX_SF_UNI_CAP: usize = 6usize
const PGFX_SF_NC_BUF: usize = 7usize
const PGFX_SF_NC_PTR: usize = 8usize
const PGFX_SF_NC_LEN: usize = 9usize

// Buffer slots: 64 * 4 = 256 words starting at word 800
const PGFX_BUFS_BASE: usize = 800usize
const PGFX_BUF_STRIDE: usize = 4usize
const PGFX_BF_IN_USE: usize = 0usize
const PGFX_BF_GEN: usize = 1usize
const PGFX_BF_BUF: usize = 2usize
const PGFX_BF_COUNT: usize = 3usize

const PGFX_STATE_WORDS: usize = 1056usize

struct PgfxMulRes {
  overflow: bool,
  val: usize,
}

struct PgfxDecodedHandle {
  ok: bool,
  idx: usize,
  gen: u64,
}

// ============================================================================
// Pure Safe Low-Level Helpers (0 unsafe, 0 phase_rt.c deps)
// ============================================================================

fn pgfx_null() -> *u8 {
  0usize as *u8
}

fn pgfx_is_null(p: *u8) -> bool {
  (p as usize) == 0usize
}

fn pgfx_mul_ovf(a: usize, b: usize) -> PgfxMulRes {
  if a == 0usize || b == 0usize {
    return PgfxMulRes(false, 0usize)
  }
  if a > PGFX_USIZE_MAX / b {
    return PgfxMulRes(true, 0usize)
  }
  PgfxMulRes(false, a * b)
}

fn pgfx_make_handle(idx: usize, gen: u64) -> i64 {
  let slot1: u64 = ((idx + 1usize) as u64) & 255u64
  ((gen << 8u64) | slot1) as i64
}

fn pgfx_decode_handle(handle: i64, max_slots: usize) -> PgfxDecodedHandle {
  if handle <= 0i64 {
    return PgfxDecodedHandle(false, 0usize, 0u64)
  }
  let uh: u64 = handle as u64
  let slot1: usize = (uh & 255u64) as usize
  let gen: u64 = uh >> 8u64
  if slot1 == 0usize || slot1 > max_slots || gen == 0u64 {
    return PgfxDecodedHandle(false, 0usize, 0u64)
  }
  PgfxDecodedHandle(true, slot1 - 1usize, gen)
}

fn pgfx_cstr(dst: &mut [u8], s: str) -> *u8 {
  let n: usize = s.len
  let max_copy: usize = if dst.len > 0usize { dst.len - 1usize } else { 0usize }
  let lim: usize = if n < max_copy { n } else { max_copy }
  let mut i: usize = 0usize
  while i < lim {
    if i < dst.len {
      dst[i] = str_byte(s, i)
    }
    i += 1usize
  }
  if lim < dst.len {
    dst[lim] = 0u8
  }
  if dst.len > 0usize {
    return &dst[0usize] as *u8
  }
  pgfx_null()
}

fn pgfx_cls(name: str) -> *u8 {
  let mut b: [u8; 64] = [0u8; 64]
  objc_getClass(pgfx_cstr(&mut b, name))
}

fn pgfx_sel(name: str) -> *u8 {
  let mut b: [u8; 96] = [0u8; 96]
  sel_registerName(pgfx_cstr(&mut b, name))
}

fn pgfx_read_u64(base: *u8, word_idx: usize) -> u64 {
  let mut out: [u64; 1] = [0u64; 1]
  let src: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(((&out[0usize] as *u64) as usize) as *u8, src, 8usize)
  out[0usize]
}

fn pgfx_write_u64(base: *u8, word_idx: usize, val: u64) {
  let src: [u64; 1] = [val; 1]
  let dst: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(dst, ((&src[0usize] as *u64) as usize) as *u8, 8usize)
}

fn pgfx_read_ptr(base: *u8, word_idx: usize) -> *u8 {
  (pgfx_read_u64(base, word_idx) as usize) as *u8
}

fn pgfx_write_ptr(base: *u8, word_idx: usize, p: *u8) {
  pgfx_write_u64(base, word_idx, (p as usize) as u64)
}

fn pgfx_read_i64_at(base: *u8, idx: usize) -> i64 {
  let mut out: [i64; 1] = [0i64; 1]
  let src: *u8 = ((base as usize) + idx * 8usize) as *u8
  let _ = memcpy(((&out[0usize] as *i64) as usize) as *u8, src, 8usize)
  out[0usize]
}

fn pgfx_read_u8_raw(p: *u8, off: usize) -> u8 {
  let mut b: [u8; 1] = [0u8; 1]
  let _ = memcpy(&b[0usize] as *u8, ((p as usize) + off) as *u8, 1usize)
  b[0usize]
}

fn pgfx_write_stderr_str(s: str) {
  let mut buf: [u8; 256] = [0u8; 256]
  let n: usize = s.len
  let mut off: usize = 0usize
  while off < n {
    let mut k: usize = 0usize
    while k < 256usize && off + k < n {
      buf[k] = str_byte(s, off + k)
      k += 1usize
    }
    let _ = write(2i32, &buf[0usize] as *u8, k)
    off += k
  }
}

fn pgfx_write_stderr_bytes(p: *u8, n: usize) {
  if pgfx_is_null(p) || n == 0usize {
    return
  }
  let _ = write(2i32, p, n)
}

fn pgfx_write_stderr_cstr(cstr: *u8) {
  if pgfx_is_null(cstr) {
    return
  }
  let mut n: usize = 0usize
  while n < 4096usize {
    if pgfx_read_u8_raw(cstr, n) == 0u8 {
      break
    }
    n += 1usize
  }
  if n > 0usize {
    let _ = write(2i32, cstr, n)
  }
}

fn pgfx_log_ns_error(prefix: str, err: *u8) {
  if pgfx_is_null(err) {
    return
  }
  let desc: *u8 = pgfx_oms_0(err, pgfx_sel("localizedDescription"))
  if pgfx_is_null(desc) {
    return
  }
  let utf8: *u8 = pgfx_oms_0(desc, pgfx_sel("UTF8String"))
  if pgfx_is_null(utf8) {
    return
  }
  pgfx_write_stderr_str(prefix)
  pgfx_write_stderr_cstr(utf8)
  pgfx_write_stderr_str("\n")
}

fn pgfx_release(st: *u8, obj: *u8) {
  if !pgfx_is_null(obj) {
    pgfx_oms_0_v(obj, pgfx_read_ptr(st, PGFX_W_SEL_RELEASE))
  }
}

fn pgfx_lock(st: *u8) {
  let sem: *u8 = pgfx_read_ptr(st, PGFX_W_SEM)
  if !pgfx_is_null(sem) {
    let _ = dispatch_semaphore_wait(sem, PGFX_DISPATCH_FOREVER)
  }
}

fn pgfx_unlock(st: *u8) {
  let sem: *u8 = pgfx_read_ptr(st, PGFX_W_SEM)
  if !pgfx_is_null(sem) {
    let _ = dispatch_semaphore_signal(sem)
  }
}

fn pgfx_process_info() -> *u8 {
  let cls: *u8 = pgfx_cls("NSProcessInfo")
  if pgfx_is_null(cls) {
    return pgfx_null()
  }
  pgfx_oms_0(cls, pgfx_sel("processInfo"))
}

// Lookup state without triggering initialization (used by live_allocs/free/end_batch).
fn pgfx_state_existing() -> *u8 {
  let pi: *u8 = pgfx_process_info()
  if pgfx_is_null(pi) {
    return pgfx_null()
  }
  let val: *u8 = objc_getAssociatedObject(pi, PGFX_ASSOC_KEY as *u8)
  if pgfx_is_null(val) {
    return pgfx_null()
  }
  pgfx_oms_0(val, pgfx_sel("pointerValue"))
}

// Thread-safe one-time state creation anchored via retained NSValue on NSProcessInfo.
fn pgfx_state_get_or_init() -> *u8 {
  let pi: *u8 = pgfx_process_info()
  if pgfx_is_null(pi) {
    return pgfx_null()
  }
  let sel_ptr: *u8 = pgfx_sel("pointerValue")
  let existing: *u8 = objc_getAssociatedObject(pi, PGFX_ASSOC_KEY as *u8)
  if !pgfx_is_null(existing) {
    return pgfx_oms_0(existing, sel_ptr)
  }

  let _ = objc_sync_enter(pi)
  let again: *u8 = objc_getAssociatedObject(pi, PGFX_ASSOC_KEY as *u8)
  if !pgfx_is_null(again) {
    let p: *u8 = pgfx_oms_0(again, sel_ptr)
    let _ = objc_sync_exit(pi)
    return p
  }

  let st: *u8 = calloc(PGFX_STATE_WORDS, 8usize)
  if pgfx_is_null(st) {
    let _ = objc_sync_exit(pi)
    return pgfx_null()
  }
  let sem: *u8 = dispatch_semaphore_create(1i64)
  if pgfx_is_null(sem) {
    free(st)
    let _ = objc_sync_exit(pi)
    return pgfx_null()
  }

  let pg_raw: i64 = sysconf(PGFX_SC_PAGESIZE)
  let pg: usize = if pg_raw > 0i64 { pg_raw as usize } else { PGFX_DEFAULT_PAGE }

  pgfx_write_ptr(st, PGFX_W_SEM, sem)
  pgfx_write_u64(st, PGFX_W_NEXT_GEN, 1u64)
  pgfx_write_u64(st, PGFX_W_LIVE_ALLOCS, 0u64)
  pgfx_write_u64(st, PGFX_W_PAGE_SIZE, pg as u64)

  pgfx_write_ptr(st, PGFX_W_SEL_NEW_QUEUE, pgfx_sel("newCommandQueue"))
  pgfx_write_ptr(st, PGFX_W_SEL_CMD_BUF, pgfx_sel("commandBuffer"))
  pgfx_write_ptr(st, PGFX_W_SEL_COMP_ENC, pgfx_sel("computeCommandEncoder"))
  pgfx_write_ptr(st, PGFX_W_SEL_SET_PSO, pgfx_sel("setComputePipelineState:"))
  pgfx_write_ptr(st, PGFX_W_SEL_SET_BUF, pgfx_sel("setBuffer:offset:atIndex:"))
  pgfx_write_ptr(st, PGFX_W_SEL_SET_BYTES, pgfx_sel("setBytes:length:atIndex:"))
  pgfx_write_ptr(st, PGFX_W_SEL_MAX_TG, pgfx_sel("maxTotalThreadsPerThreadgroup"))
  pgfx_write_ptr(st, PGFX_W_SEL_DISPATCH, pgfx_sel("dispatchThreads:threadsPerThreadgroup:"))
  pgfx_write_ptr(st, PGFX_W_SEL_END_ENC, pgfx_sel("endEncoding"))
  pgfx_write_ptr(st, PGFX_W_SEL_COMMIT, pgfx_sel("commit"))
  pgfx_write_ptr(st, PGFX_W_SEL_WAIT, pgfx_sel("waitUntilCompleted"))
  pgfx_write_ptr(st, PGFX_W_SEL_STATUS, pgfx_sel("status"))
  pgfx_write_ptr(st, PGFX_W_SEL_CONTENTS, pgfx_sel("contents"))
  pgfx_write_ptr(st, PGFX_W_SEL_MAX_BUF_LEN, pgfx_sel("maxBufferLength"))
  pgfx_write_ptr(st, PGFX_W_SEL_NEW_BUF, pgfx_sel("newBufferWithLength:options:"))
  pgfx_write_ptr(st, PGFX_W_SEL_NEW_BUF_NC, pgfx_sel("newBufferWithBytesNoCopy:length:options:deallocator:"))
  pgfx_write_ptr(st, PGFX_W_SEL_RETAIN, pgfx_sel("retain"))
  pgfx_write_ptr(st, PGFX_W_SEL_RELEASE, pgfx_sel("release"))
  pgfx_write_ptr(st, PGFX_W_SEL_NEW_LIB, pgfx_sel("newLibraryWithSource:options:error:"))
  pgfx_write_ptr(st, PGFX_W_SEL_NEW_FN, pgfx_sel("newFunctionWithName:"))
  pgfx_write_ptr(st, PGFX_W_SEL_NEW_PSO, pgfx_sel("newComputePipelineStateWithFunction:error:"))
  pgfx_write_ptr(st, PGFX_W_SEL_ALLOC, pgfx_sel("alloc"))
  pgfx_write_ptr(st, PGFX_W_SEL_INIT, pgfx_sel("init"))
  pgfx_write_ptr(st, PGFX_W_SEL_INIT_BYTES, pgfx_sel("initWithBytes:length:encoding:"))

  let cls_nsval: *u8 = pgfx_cls("NSValue")
  let wrapped: *u8 = if !pgfx_is_null(cls_nsval) {
    pgfx_oms_1p(cls_nsval, pgfx_sel("valueWithPointer:"), st)
  } else {
    pgfx_null()
  }
  if pgfx_is_null(wrapped) {
    pgfx_release(st, sem)
    free(st)
    let _ = objc_sync_exit(pi)
    return pgfx_null()
  }
  objc_setAssociatedObject(pi, PGFX_ASSOC_KEY as *u8, wrapped, PGFX_OBJC_ASSOCIATION_RETAIN)
  let _ = objc_sync_exit(pi)
  st
}

fn pgfx_gpu_disabled() -> bool {
  let mut key: [u8; 16] = [0u8; 16]
  let val: *u8 = getenv(pgfx_cstr(&mut key, "PHASE_NO_GPU"))
  if pgfx_is_null(val) {
    return false
  }
  let b0: u8 = pgfx_read_u8_raw(val, 0usize)
  if b0 == 0u8 {
    return false
  }
  let b1: u8 = pgfx_read_u8_raw(val, 1usize)
  if b0 == 48u8 && b1 == 0u8 {
    return false
  }
  true
}

fn pgfx_ensure_device_locked(st: *u8) -> bool {
  if pgfx_gpu_disabled() {
    return false
  }
  let cur_dev: *u8 = pgfx_read_ptr(st, PGFX_W_DEV)
  let cur_q: *u8 = pgfx_read_ptr(st, PGFX_W_QUEUE)
  if !pgfx_is_null(cur_dev) && !pgfx_is_null(cur_q) {
    return true
  }
  let dev: *u8 = MTLCreateSystemDefaultDevice()
  if pgfx_is_null(dev) {
    return false
  }
  let q: *u8 = pgfx_oms_0(dev, pgfx_read_ptr(st, PGFX_W_SEL_NEW_QUEUE))
  if pgfx_is_null(q) {
    pgfx_release(st, dev)
    return false
  }
  pgfx_write_ptr(st, PGFX_W_DEV, dev)
  pgfx_write_ptr(st, PGFX_W_QUEUE, q)
  true
}

fn pgfx_next_gen_locked(st: *u8) -> u64 {
  let raw: u64 = pgfx_read_u64(st, PGFX_W_NEXT_GEN)
  let mut gen: u64 = raw & PGFX_GEN_MASK
  let mut nxt: u64 = raw + 1u64
  if gen == 0u64 {
    gen = 1u64
    nxt = 2u64
  }
  if nxt > PGFX_GEN_MASK {
    nxt = 1u64
  }
  pgfx_write_u64(st, PGFX_W_NEXT_GEN, nxt)
  gen
}

fn pgfx_live_add_locked(st: *u8, delta: i64) {
  let cur: i64 = pgfx_read_u64(st, PGFX_W_LIVE_ALLOCS) as i64
  pgfx_write_u64(st, PGFX_W_LIVE_ALLOCS, (cur + delta) as u64)
}

fn pgfx_dispatch_2d(st: *u8, enc: *u8, pso: *u8, w: usize, h: usize) {
  let max_tg_raw: u64 = pgfx_oms_0_u64(pso, pgfx_read_ptr(st, PGFX_W_SEL_MAX_TG))
  let max_tg: usize = if max_tg_raw > 0u64 { max_tg_raw as usize } else { 1usize }
  let mut tw: usize = 16usize
  let mut th: usize = 16usize
  while tw * th > max_tg && th > 1usize {
    th = th >> 1usize
  }
  while tw * th > max_tg && tw > 1usize {
    tw = tw >> 1usize
  }
  if tw > w {
    tw = w
  }
  if th > h {
    th = h
  }
  // Fresh caller-owned 24-byte MTLSize copies per ARM64 AAPCS64 Stage B.3 (>16B indirect rule).
  let grid: [u64; 3] = [w as u64, h as u64, 1u64]
  let tgsz: [u64; 3] = [tw as u64, th as u64, 1u64]
  pgfx_oms_2p_v(
    enc,
    pgfx_read_ptr(st, PGFX_W_SEL_DISPATCH),
    ((&grid[0usize] as *u64) as usize) as *u8,
    ((&tgsz[0usize] as *u64) as usize) as *u8
  )
}

// ============================================================================
// Exported C ABI (10/10 symbols from runtime/phase_gfx_metal.h)
// ============================================================================

pub fn phase_gfx_metal_shader_load(
  metal_src: *u8,
  src_len: usize,
  kernel_name: *u8,
  name_len: usize
) -> i64 {
  if pgfx_is_null(metal_src) || src_len == 0usize || pgfx_is_null(kernel_name) || name_len == 0usize {
    return -1i64
  }
  if src_len > PGFX_MAX_SRC_BYTES || name_len > PGFX_MAX_NAME_BYTES {
    return -1i64
  }

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_get_or_init()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -2i64
  }

  pgfx_lock(st)
  let dev_ok: bool = pgfx_ensure_device_locked(st)
  let dev: *u8 = if dev_ok { pgfx_read_ptr(st, PGFX_W_DEV) } else { pgfx_null() }
  pgfx_unlock(st)
  if pgfx_is_null(dev) {
    objc_autoreleasePoolPop(pool)
    return -2i64
  }

  let sel_alloc: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_ALLOC)
  let sel_init: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_INIT)
  let sel_init_bytes: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_INIT_BYTES)
  let cls_nsstr: *u8 = pgfx_cls("NSString")
  let cls_opts: *u8 = pgfx_cls("MTLCompileOptions")
  if pgfx_is_null(cls_nsstr) || pgfx_is_null(cls_opts) {
    objc_autoreleasePoolPop(pool)
    return -1i64
  }

  let src_alloc: *u8 = pgfx_oms_0(cls_nsstr, sel_alloc)
  let src_str: *u8 = if !pgfx_is_null(src_alloc) {
    pgfx_oms_p2u(src_alloc, sel_init_bytes, metal_src, src_len, PGFX_NSUTF8_ENCODING)
  } else {
    pgfx_null()
  }
  let fn_alloc: *u8 = pgfx_oms_0(cls_nsstr, sel_alloc)
  let fn_name: *u8 = if !pgfx_is_null(fn_alloc) {
    pgfx_oms_p2u(fn_alloc, sel_init_bytes, kernel_name, name_len, PGFX_NSUTF8_ENCODING)
  } else {
    pgfx_null()
  }
  if pgfx_is_null(src_str) || pgfx_is_null(fn_name) {
    pgfx_release(st, src_str)
    pgfx_release(st, fn_name)
    objc_autoreleasePoolPop(pool)
    return -1i64
  }

  let opts_alloc: *u8 = pgfx_oms_0(cls_opts, sel_alloc)
  let opts: *u8 = if !pgfx_is_null(opts_alloc) {
    pgfx_oms_0(opts_alloc, sel_init)
  } else {
    pgfx_null()
  }

  let mut err_slot: [usize; 1] = [0usize; 1]
  let lib: *u8 = pgfx_oms_3p(
    dev,
    pgfx_read_ptr(st, PGFX_W_SEL_NEW_LIB),
    src_str,
    opts,
    ((&err_slot[0usize] as *usize) as usize) as *u8
  )
  pgfx_release(st, src_str)
  pgfx_release(st, opts)
  if pgfx_is_null(lib) {
    pgfx_log_ns_error("phase_gfx_metal_shader_load: MSL compile error: ", err_slot[0usize] as *u8)
    pgfx_release(st, fn_name)
    objc_autoreleasePoolPop(pool)
    return -3i64
  }

  let fn_obj: *u8 = pgfx_oms_1p(lib, pgfx_read_ptr(st, PGFX_W_SEL_NEW_FN), fn_name)
  pgfx_release(st, fn_name)
  pgfx_release(st, lib)
  if pgfx_is_null(fn_obj) {
    pgfx_write_stderr_str("phase_gfx_metal_shader_load: kernel `")
    pgfx_write_stderr_bytes(kernel_name, name_len)
    pgfx_write_stderr_str("` not found\n")
    objc_autoreleasePoolPop(pool)
    return -4i64
  }

  err_slot[0usize] = 0usize
  let pso: *u8 = pgfx_oms_2p(
    dev,
    pgfx_read_ptr(st, PGFX_W_SEL_NEW_PSO),
    fn_obj,
    ((&err_slot[0usize] as *usize) as usize) as *u8
  )
  pgfx_release(st, fn_obj)
  if pgfx_is_null(pso) {
    pgfx_log_ns_error("phase_gfx_metal_shader_load: pipeline error: ", err_slot[0usize] as *u8)
    objc_autoreleasePoolPop(pool)
    return -5i64
  }

  pgfx_lock(st)
  let mut chosen: usize = PGFX_MAX_SLOTS
  let mut i: usize = 0usize
  while i < PGFX_MAX_SLOTS {
    let base: usize = PGFX_SHADERS_BASE + i * PGFX_SHADER_STRIDE
    if pgfx_read_u64(st, base + PGFX_SF_IN_USE) == 0u64 {
      chosen = i
      break
    }
    i += 1usize
  }
  if chosen == PGFX_MAX_SLOTS {
    pgfx_unlock(st)
    pgfx_release(st, pso)
    objc_autoreleasePoolPop(pool)
    return -6i64
  }

  let gen: u64 = pgfx_next_gen_locked(st)
  let sbase: usize = PGFX_SHADERS_BASE + chosen * PGFX_SHADER_STRIDE
  pgfx_write_u64(st, sbase + PGFX_SF_IN_USE, 1u64)
  pgfx_write_u64(st, sbase + PGFX_SF_GEN, gen)
  pgfx_write_ptr(st, sbase + PGFX_SF_PSO, pso)
  pgfx_write_u64(st, sbase + PGFX_SF_RGB_BUF, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_RGB_CAP, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_UNI_BUF, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_UNI_CAP, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_NC_BUF, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_NC_PTR, 0u64)
  pgfx_write_u64(st, sbase + PGFX_SF_NC_LEN, 0u64)
  pgfx_live_add_locked(st, 1i64)
  pgfx_unlock(st)

  objc_autoreleasePoolPop(pool)
  pgfx_make_handle(chosen, gen)
}

pub fn phase_gfx_metal_dispatch_rgb(
  shader: i64,
  uniforms_f32: *f32,
  uniforms_len: usize,
  out_rgb: *mut u8,
  out_rgb_len: usize,
  w: usize,
  h: usize
) -> i32 {
  let dec: PgfxDecodedHandle = pgfx_decode_handle(shader, PGFX_MAX_SLOTS)
  if !dec.ok {
    return -1i32
  }
  let out_ptr: *u8 = (out_rgb as usize) as *u8
  let uni_ptr: *u8 = (uniforms_f32 as usize) as *u8
  if w == 0usize || h == 0usize || w > PGFX_MAX_DIM || h > PGFX_MAX_DIM || pgfx_is_null(out_ptr) {
    return -2i32
  }
  if uniforms_len > 0usize && pgfx_is_null(uni_ptr) {
    return -2i32
  }
  let pix_r: PgfxMulRes = pgfx_mul_ovf(w, h)
  if pix_r.overflow {
    return -2i32
  }
  let rgb_r: PgfxMulRes = pgfx_mul_ovf(pix_r.val, 3usize)
  if rgb_r.overflow || rgb_r.val > out_rgb_len {
    return -2i32
  }
  let rgb_bytes: usize = rgb_r.val
  let uni_eff: usize = if uniforms_len > 0usize { uniforms_len } else { 1usize }
  let uni_r: PgfxMulRes = pgfx_mul_ovf(uni_eff, 4usize)
  if uni_r.overflow {
    return -2i32
  }
  let uni_bytes: usize = uni_r.val

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  pgfx_lock(st)
  let sbase: usize = PGFX_SHADERS_BASE + dec.idx * PGFX_SHADER_STRIDE
  let in_use: u64 = pgfx_read_u64(st, sbase + PGFX_SF_IN_USE)
  let sgen: u64 = pgfx_read_u64(st, sbase + PGFX_SF_GEN)
  let pso: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_PSO)
  let dev: *u8 = pgfx_read_ptr(st, PGFX_W_DEV)
  let queue: *u8 = pgfx_read_ptr(st, PGFX_W_QUEUE)
  if in_use == 0u64 || sgen != dec.gen || pgfx_is_null(pso) || pgfx_is_null(dev) || pgfx_is_null(queue) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  let max_buf: usize = pgfx_oms_0_u64(dev, pgfx_read_ptr(st, PGFX_W_SEL_MAX_BUF_LEN)) as usize
  if rgb_bytes > max_buf || uni_bytes > max_buf {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -4i32
  }

  // UMA zero-copy path when caller slice is page-aligned; else cached StorageModeShared buffer
  let pg_raw: usize = pgfx_read_u64(st, PGFX_W_PAGE_SIZE) as usize
  let pg: usize = if pg_raw > 0usize { pg_raw } else { PGFX_DEFAULT_PAGE }
  let mask: usize = pg - 1usize
  let mut use_nocopy: bool = (((out_ptr as usize) & mask) == 0usize) && ((out_rgb_len & mask) == 0usize)
  let mut rgb_buf: *u8 = pgfx_null()

  if use_nocopy {
    let nc_buf: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_NC_BUF)
    let nc_ptr: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_NC_PTR)
    let nc_len: usize = pgfx_read_u64(st, sbase + PGFX_SF_NC_LEN) as usize
    if !pgfx_is_null(nc_buf) && (nc_ptr as usize) == (out_ptr as usize) && nc_len == out_rgb_len {
      rgb_buf = nc_buf
    } else {
      let fresh_nc: *u8 = pgfx_oms_p2up(
        dev,
        pgfx_read_ptr(st, PGFX_W_SEL_NEW_BUF_NC),
        out_ptr,
        out_rgb_len,
        PGFX_STORAGE_SHARED,
        pgfx_null()
      )
      if pgfx_is_null(fresh_nc) {
        use_nocopy = false
      } else {
        pgfx_release(st, nc_buf)
        pgfx_write_ptr(st, sbase + PGFX_SF_NC_BUF, fresh_nc)
        pgfx_write_ptr(st, sbase + PGFX_SF_NC_PTR, out_ptr)
        pgfx_write_u64(st, sbase + PGFX_SF_NC_LEN, out_rgb_len as u64)
        rgb_buf = fresh_nc
      }
    }
  }

  if !use_nocopy {
    let cur_rgb: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_RGB_BUF)
    let cur_cap: usize = pgfx_read_u64(st, sbase + PGFX_SF_RGB_CAP) as usize
    if pgfx_is_null(cur_rgb) || cur_cap < rgb_bytes {
      let nb: *u8 = pgfx_oms_2u(dev, pgfx_read_ptr(st, PGFX_W_SEL_NEW_BUF), rgb_bytes, PGFX_STORAGE_SHARED)
      if pgfx_is_null(nb) {
        pgfx_unlock(st)
        objc_autoreleasePoolPop(pool)
        return -5i32
      }
      pgfx_release(st, cur_rgb)
      pgfx_write_ptr(st, sbase + PGFX_SF_RGB_BUF, nb)
      pgfx_write_u64(st, sbase + PGFX_SF_RGB_CAP, rgb_bytes as u64)
      rgb_buf = nb
    } else {
      rgb_buf = cur_rgb
    }
  }

  let inline_uni: bool = uni_bytes <= PGFX_INLINE_UNI_MAX
  let mut uni_buf: *u8 = pgfx_null()
  if !inline_uni {
    let cur_uni: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_UNI_BUF)
    let cur_ucap: usize = pgfx_read_u64(st, sbase + PGFX_SF_UNI_CAP) as usize
    if pgfx_is_null(cur_uni) || cur_ucap < uni_bytes {
      let nu: *u8 = pgfx_oms_2u(dev, pgfx_read_ptr(st, PGFX_W_SEL_NEW_BUF), uni_bytes, PGFX_STORAGE_SHARED)
      if pgfx_is_null(nu) {
        pgfx_unlock(st)
        objc_autoreleasePoolPop(pool)
        return -5i32
      }
      pgfx_release(st, cur_uni)
      pgfx_write_ptr(st, sbase + PGFX_SF_UNI_BUF, nu)
      pgfx_write_u64(st, sbase + PGFX_SF_UNI_CAP, uni_bytes as u64)
      uni_buf = nu
    } else {
      uni_buf = cur_uni
    }
    let u_dst: *u8 = pgfx_oms_0(uni_buf, pgfx_read_ptr(st, PGFX_W_SEL_CONTENTS))
    if !pgfx_is_null(u_dst) && uniforms_len > 0usize {
      let _ = memcpy(u_dst, uni_ptr, uniforms_len * 4usize)
    }
  }

  let cb: *u8 = pgfx_oms_0(queue, pgfx_read_ptr(st, PGFX_W_SEL_CMD_BUF))
  if pgfx_is_null(cb) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -6i32
  }
  let enc: *u8 = pgfx_oms_0(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMP_ENC))
  if pgfx_is_null(enc) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -6i32
  }

  let sel_set_buf: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_SET_BUF)
  let sel_set_bytes: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_SET_BYTES)
  pgfx_oms_1p_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_SET_PSO), pso)
  pgfx_oms_p2u_v(enc, sel_set_buf, rgb_buf, 0usize, 0usize)
  if inline_uni {
    if uniforms_len > 0usize {
      pgfx_oms_p2u_v(enc, sel_set_bytes, uni_ptr, uni_bytes, 1usize)
    } else {
      let zero_uni: [f32; 1] = [0.0f32; 1]
      pgfx_oms_p2u_v(enc, sel_set_bytes, ((&zero_uni[0usize] as *f32) as usize) as *u8, 4usize, 1usize)
    }
  } else {
    pgfx_oms_p2u_v(enc, sel_set_buf, uni_buf, 0usize, 1usize)
  }

  let dims: [u32; 2] = [w as u32, h as u32]
  pgfx_oms_p2u_v(enc, sel_set_bytes, ((&dims[0usize] as *u32) as usize) as *u8, 8usize, 2usize)

  pgfx_dispatch_2d(st, enc, pso, w, h)
  pgfx_oms_0_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_END_ENC))
  pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMMIT))
  pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_WAIT))

  let status: u64 = pgfx_oms_0_u64(cb, pgfx_read_ptr(st, PGFX_W_SEL_STATUS))
  let rc: i32 = if status == PGFX_CB_COMPLETED { 0i32 } else { -6i32 }
  if rc == 0i32 && !use_nocopy {
    let r_src: *u8 = pgfx_oms_0(rgb_buf, pgfx_read_ptr(st, PGFX_W_SEL_CONTENTS))
    if !pgfx_is_null(r_src) {
      let _ = memcpy(out_ptr, r_src, rgb_bytes)
    }
  }

  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
  rc
}

pub fn phase_gfx_metal_shader_free(shader: i64) {
  let dec: PgfxDecodedHandle = pgfx_decode_handle(shader, PGFX_MAX_SLOTS)
  if !dec.ok {
    return
  }
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return
  }

  pgfx_lock(st)
  let sbase: usize = PGFX_SHADERS_BASE + dec.idx * PGFX_SHADER_STRIDE
  let in_use: u64 = pgfx_read_u64(st, sbase + PGFX_SF_IN_USE)
  let sgen: u64 = pgfx_read_u64(st, sbase + PGFX_SF_GEN)
  if in_use != 0u64 && sgen == dec.gen {
    pgfx_release(st, pgfx_read_ptr(st, sbase + PGFX_SF_PSO))
    pgfx_release(st, pgfx_read_ptr(st, sbase + PGFX_SF_RGB_BUF))
    pgfx_release(st, pgfx_read_ptr(st, sbase + PGFX_SF_UNI_BUF))
    pgfx_release(st, pgfx_read_ptr(st, sbase + PGFX_SF_NC_BUF))
    pgfx_write_u64(st, sbase + PGFX_SF_IN_USE, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_GEN, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_PSO, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_RGB_BUF, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_RGB_CAP, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_UNI_BUF, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_UNI_CAP, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_NC_BUF, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_NC_PTR, 0u64)
    pgfx_write_u64(st, sbase + PGFX_SF_NC_LEN, 0u64)
    pgfx_live_add_locked(st, -1i64)
  }
  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
}

pub fn phase_gfx_metal_live_allocs() -> i64 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return 0i64
  }
  pgfx_lock(st)
  let n: i64 = pgfx_read_u64(st, PGFX_W_LIVE_ALLOCS) as i64
  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
  n
}

pub fn phase_gfx_metal_buf_alloc_f32(count: usize) -> i64 {
  if count == 0usize {
    return -1i64
  }
  let bytes_r: PgfxMulRes = pgfx_mul_ovf(count, 4usize)
  if bytes_r.overflow {
    return -1i64
  }
  let bytes: usize = bytes_r.val

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_get_or_init()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -2i64
  }

  pgfx_lock(st)
  if !pgfx_ensure_device_locked(st) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -2i64
  }
  let dev: *u8 = pgfx_read_ptr(st, PGFX_W_DEV)
  let max_buf: usize = pgfx_oms_0_u64(dev, pgfx_read_ptr(st, PGFX_W_SEL_MAX_BUF_LEN)) as usize
  if bytes > max_buf {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i64
  }

  let mut chosen: usize = PGFX_MAX_BUFS
  let mut i: usize = 0usize
  while i < PGFX_MAX_BUFS {
    let bbase: usize = PGFX_BUFS_BASE + i * PGFX_BUF_STRIDE
    if pgfx_read_u64(st, bbase + PGFX_BF_IN_USE) == 0u64 {
      chosen = i
      break
    }
    i += 1usize
  }
  if chosen == PGFX_MAX_BUFS {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -4i64
  }

  let buf: *u8 = pgfx_oms_2u(dev, pgfx_read_ptr(st, PGFX_W_SEL_NEW_BUF), bytes, PGFX_STORAGE_SHARED)
  if pgfx_is_null(buf) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -5i64
  }
  let raw: *u8 = pgfx_oms_0(buf, pgfx_read_ptr(st, PGFX_W_SEL_CONTENTS))
  if !pgfx_is_null(raw) {
    let _ = memset(raw, 0i32, bytes)
  }

  let gen: u64 = pgfx_next_gen_locked(st)
  let bbase: usize = PGFX_BUFS_BASE + chosen * PGFX_BUF_STRIDE
  pgfx_write_u64(st, bbase + PGFX_BF_IN_USE, 1u64)
  pgfx_write_u64(st, bbase + PGFX_BF_GEN, gen)
  pgfx_write_ptr(st, bbase + PGFX_BF_BUF, buf)
  pgfx_write_u64(st, bbase + PGFX_BF_COUNT, count as u64)
  pgfx_live_add_locked(st, 1i64)
  pgfx_unlock(st)

  objc_autoreleasePoolPop(pool)
  pgfx_make_handle(chosen, gen)
}

pub fn phase_gfx_metal_buf_free(buf: i64) {
  let dec: PgfxDecodedHandle = pgfx_decode_handle(buf, PGFX_MAX_BUFS)
  if !dec.ok {
    return
  }
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return
  }

  pgfx_lock(st)
  let bbase: usize = PGFX_BUFS_BASE + dec.idx * PGFX_BUF_STRIDE
  let in_use: u64 = pgfx_read_u64(st, bbase + PGFX_BF_IN_USE)
  let bgen: u64 = pgfx_read_u64(st, bbase + PGFX_BF_GEN)
  if in_use != 0u64 && bgen == dec.gen {
    pgfx_release(st, pgfx_read_ptr(st, bbase + PGFX_BF_BUF))
    pgfx_write_u64(st, bbase + PGFX_BF_IN_USE, 0u64)
    pgfx_write_u64(st, bbase + PGFX_BF_GEN, 0u64)
    pgfx_write_u64(st, bbase + PGFX_BF_BUF, 0u64)
    pgfx_write_u64(st, bbase + PGFX_BF_COUNT, 0u64)
    pgfx_live_add_locked(st, -1i64)
  }
  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
}

pub fn phase_gfx_metal_buf_read_f32(buf: i64, out: *mut f32, count: usize) -> i32 {
  let out_ptr: *u8 = (out as usize) as *u8
  let dec: PgfxDecodedHandle = pgfx_decode_handle(buf, PGFX_MAX_BUFS)
  if pgfx_is_null(out_ptr) || count == 0usize || !dec.ok {
    return -1i32
  }
  let bytes_r: PgfxMulRes = pgfx_mul_ovf(count, 4usize)
  if bytes_r.overflow {
    return -2i32
  }
  let bytes: usize = bytes_r.val

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  pgfx_lock(st)
  let bbase: usize = PGFX_BUFS_BASE + dec.idx * PGFX_BUF_STRIDE
  let in_use: u64 = pgfx_read_u64(st, bbase + PGFX_BF_IN_USE)
  let bgen: u64 = pgfx_read_u64(st, bbase + PGFX_BF_GEN)
  let bobj: *u8 = pgfx_read_ptr(st, bbase + PGFX_BF_BUF)
  let bcnt: usize = pgfx_read_u64(st, bbase + PGFX_BF_COUNT) as usize
  if in_use == 0u64 || bgen != dec.gen || pgfx_is_null(bobj) || count > bcnt {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let src: *u8 = pgfx_oms_0(bobj, pgfx_read_ptr(st, PGFX_W_SEL_CONTENTS))
  if pgfx_is_null(src) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let _ = memcpy(out_ptr, src, bytes)
  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
  0i32
}

pub fn phase_gfx_metal_buf_write_f32(buf: i64, src: *f32, count: usize) -> i32 {
  let src_ptr: *u8 = (src as usize) as *u8
  let dec: PgfxDecodedHandle = pgfx_decode_handle(buf, PGFX_MAX_BUFS)
  if pgfx_is_null(src_ptr) || count == 0usize || !dec.ok {
    return -1i32
  }
  let bytes_r: PgfxMulRes = pgfx_mul_ovf(count, 4usize)
  if bytes_r.overflow {
    return -2i32
  }
  let bytes: usize = bytes_r.val

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  pgfx_lock(st)
  let bbase: usize = PGFX_BUFS_BASE + dec.idx * PGFX_BUF_STRIDE
  let in_use: u64 = pgfx_read_u64(st, bbase + PGFX_BF_IN_USE)
  let bgen: u64 = pgfx_read_u64(st, bbase + PGFX_BF_GEN)
  let bobj: *u8 = pgfx_read_ptr(st, bbase + PGFX_BF_BUF)
  let bcnt: usize = pgfx_read_u64(st, bbase + PGFX_BF_COUNT) as usize
  if in_use == 0u64 || bgen != dec.gen || pgfx_is_null(bobj) || count > bcnt {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let dst: *u8 = pgfx_oms_0(bobj, pgfx_read_ptr(st, PGFX_W_SEL_CONTENTS))
  if pgfx_is_null(dst) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let _ = memcpy(dst, src_ptr, bytes)
  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
  0i32
}

pub fn phase_gfx_metal_run_kernel_1d_f32(
  metal_src: *u8,
  src_len: usize,
  kernel_name: *u8,
  name_len: usize,
  buf_ptrs: *u8,
  buf_is_mut: *u8,
  num_bufs: usize,
  elem_count: usize
) -> i32 {
  if pgfx_gpu_disabled() {
    pgfx_write_stderr_str("phase gpu error: Metal GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  if num_bufs == 0usize || num_bufs > PGFX_MAX_BINDINGS {
    pgfx_write_stderr_str("phase gpu error: invalid #gpu buffer count\n")
    return -11i32
  }
  if pgfx_is_null(buf_ptrs) || pgfx_is_null(buf_is_mut) {
    pgfx_write_stderr_str("phase gpu error: null #gpu buffer metadata\n")
    return -11i32
  }
  if elem_count > 4294967295usize || elem_count > PGFX_MAX_DIM {
    pgfx_write_stderr_str("phase gpu error: #gpu elem_count exceeds Metal 1D dispatch limit\n")
    return -12i32
  }
  let shader: i64 = phase_gfx_metal_shader_load(metal_src, src_len, kernel_name, name_len)
  if shader <= 0i64 {
    pgfx_write_stderr_str("phase gpu error: Metal GPU unavailable or shader compilation failed\n")
    return -13i32
  }
  if elem_count == 0usize {
    phase_gfx_metal_shader_free(shader)
    return 0i32
  }

  let mut handles: [i64; 16] = [0i64; 16]
  let mut alloced: usize = 0usize
  let mut rc: i32 = 0i32
  while alloced < num_bufs {
    let h: i64 = phase_gfx_metal_buf_alloc_f32(elem_count)
    if h <= 0i64 {
      pgfx_write_stderr_str("phase gpu error: Metal buffer allocation failed\n")
      rc = -14i32
      break
    }
    handles[alloced] = h
    let bp: *f32 = (pgfx_read_i64_at(buf_ptrs, alloced) as usize) as *f32
    if pgfx_is_null((bp as usize) as *u8) {
      pgfx_write_stderr_str("phase gpu error: null #gpu slice pointer\n")
      alloced += 1usize
      rc = -14i32
      break
    }
    let wrc: i32 = phase_gfx_metal_buf_write_f32(h, bp, elem_count)
    alloced += 1usize
    if wrc != 0i32 {
      pgfx_write_stderr_str("phase gpu error: Metal buffer upload failed\n")
      rc = -15i32
      break
    }
  }

  if rc == 0i32 {
    let mut len_u32: [u32; 1] = [elem_count as u32; 1]
    let drc: i32 = phase_gfx_metal_dispatch_f32(
      shader,
      &handles[0usize] as *i64,
      num_bufs,
      ((&len_u32[0usize] as *u32) as usize) as *f32,
      1usize,
      elem_count,
      1usize
    )
    if drc != 0i32 {
      pgfx_write_stderr_str("phase gpu error: Metal compute dispatch failed\n")
      rc = -16i32
    }
  }

  if rc == 0i32 {
    let mut ri: usize = 0usize
    while ri < num_bufs {
      if pgfx_read_u8_raw(buf_is_mut, ri) != 0u8 {
        let bp: *mut f32 = (pgfx_read_i64_at(buf_ptrs, ri) as usize) as *mut f32
        let rrc: i32 = phase_gfx_metal_buf_read_f32(handles[ri], bp, elem_count)
        if rrc != 0i32 {
          pgfx_write_stderr_str("phase gpu error: Metal buffer readback failed\n")
          rc = -17i32
          break
        }
      }
      ri += 1usize
    }
  }

  let mut fi: usize = 0usize
  while fi < alloced {
    if fi < PGFX_MAX_BINDINGS {
      phase_gfx_metal_buf_free(handles[fi])
    }
    fi += 1usize
  }
  phase_gfx_metal_shader_free(shader)
  rc
}

pub fn phase_gfx_metal_begin_batch() -> i32 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_get_or_init()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -1i32
  }

  pgfx_lock(st)
  if !pgfx_ensure_device_locked(st) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -1i32
  }
  if !pgfx_is_null(pgfx_read_ptr(st, PGFX_W_BATCH_CB)) || !pgfx_is_null(pgfx_read_ptr(st, PGFX_W_BATCH_ENC)) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -2i32
  }
  let queue: *u8 = pgfx_read_ptr(st, PGFX_W_QUEUE)
  let cb: *u8 = pgfx_oms_0(queue, pgfx_read_ptr(st, PGFX_W_SEL_CMD_BUF))
  if pgfx_is_null(cb) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let enc: *u8 = pgfx_oms_0(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMP_ENC))
  if pgfx_is_null(enc) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  // Retain across autorelease pool drain until phase_gfx_metal_end_batch releases them.
  let sel_ret: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_RETAIN)
  let _ = pgfx_oms_0(cb, sel_ret)
  let _ = pgfx_oms_0(enc, sel_ret)
  pgfx_write_ptr(st, PGFX_W_BATCH_CB, cb)
  pgfx_write_ptr(st, PGFX_W_BATCH_ENC, enc)
  pgfx_unlock(st)

  objc_autoreleasePoolPop(pool)
  0i32
}

pub fn phase_gfx_metal_end_batch() -> i32 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -1i32
  }

  pgfx_lock(st)
  let cb: *u8 = pgfx_read_ptr(st, PGFX_W_BATCH_CB)
  let enc: *u8 = pgfx_read_ptr(st, PGFX_W_BATCH_ENC)
  if pgfx_is_null(cb) || pgfx_is_null(enc) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -1i32
  }
  pgfx_write_u64(st, PGFX_W_BATCH_CB, 0u64)
  pgfx_write_u64(st, PGFX_W_BATCH_ENC, 0u64)

  pgfx_oms_0_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_END_ENC))
  pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMMIT))
  pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_WAIT))
  let status: u64 = pgfx_oms_0_u64(cb, pgfx_read_ptr(st, PGFX_W_SEL_STATUS))
  let rc: i32 = if status == PGFX_CB_COMPLETED { 0i32 } else { -2i32 }

  pgfx_release(st, enc)
  pgfx_release(st, cb)
  pgfx_unlock(st)

  objc_autoreleasePoolPop(pool)
  rc
}

pub fn phase_gfx_metal_dispatch_f32(
  shader: i64,
  buf_handles: *i64,
  num_bufs: usize,
  uniforms_f32: *f32,
  uniforms_len: usize,
  w: usize,
  h: usize
) -> i32 {
  let sdec: PgfxDecodedHandle = pgfx_decode_handle(shader, PGFX_MAX_SLOTS)
  if !sdec.ok {
    return -1i32
  }
  let bh_ptr: *u8 = (buf_handles as usize) as *u8
  let uni_ptr: *u8 = (uniforms_f32 as usize) as *u8
  if w == 0usize || h == 0usize || w > PGFX_MAX_DIM || h > PGFX_MAX_DIM || num_bufs > PGFX_MAX_BINDINGS {
    return -2i32
  }
  if (num_bufs > 0usize && pgfx_is_null(bh_ptr)) || (uniforms_len > 0usize && pgfx_is_null(uni_ptr)) {
    return -2i32
  }
  let mut uni_bytes: usize = 0usize
  if uniforms_len > 0usize {
    let ur: PgfxMulRes = pgfx_mul_ovf(uniforms_len, 4usize)
    if ur.overflow || ur.val > PGFX_INLINE_UNI_MAX {
      return -2i32
    }
    uni_bytes = ur.val
  }

  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pgfx_state_existing()
  if pgfx_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  pgfx_lock(st)
  let sbase: usize = PGFX_SHADERS_BASE + sdec.idx * PGFX_SHADER_STRIDE
  let s_in_use: u64 = pgfx_read_u64(st, sbase + PGFX_SF_IN_USE)
  let s_gen: u64 = pgfx_read_u64(st, sbase + PGFX_SF_GEN)
  let pso: *u8 = pgfx_read_ptr(st, sbase + PGFX_SF_PSO)
  let dev: *u8 = pgfx_read_ptr(st, PGFX_W_DEV)
  let queue: *u8 = pgfx_read_ptr(st, PGFX_W_QUEUE)
  if s_in_use == 0u64 || s_gen != sdec.gen || pgfx_is_null(pso) || pgfx_is_null(dev) || pgfx_is_null(queue) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  // Validate all buffer handles BEFORE creating or mutating any Metal encoder (fail-closed).
  let mut resolved_bufs: [usize; 16] = [0usize; 16]
  let mut bi: usize = 0usize
  while bi < num_bufs {
    let hval: i64 = pgfx_read_i64_at(bh_ptr, bi)
    let bdec: PgfxDecodedHandle = pgfx_decode_handle(hval, PGFX_MAX_BUFS)
    if !bdec.ok {
      pgfx_unlock(st)
      objc_autoreleasePoolPop(pool)
      return -5i32
    }
    let bbase: usize = PGFX_BUFS_BASE + bdec.idx * PGFX_BUF_STRIDE
    let b_in_use: u64 = pgfx_read_u64(st, bbase + PGFX_BF_IN_USE)
    let b_gen: u64 = pgfx_read_u64(st, bbase + PGFX_BF_GEN)
    let b_obj: *u8 = pgfx_read_ptr(st, bbase + PGFX_BF_BUF)
    if b_in_use == 0u64 || b_gen != bdec.gen || pgfx_is_null(b_obj) {
      pgfx_unlock(st)
      objc_autoreleasePoolPop(pool)
      return -5i32
    }
    if bi < PGFX_MAX_BINDINGS {
      resolved_bufs[bi] = b_obj as usize
    }
    bi += 1usize
  }

  let bcb: *u8 = pgfx_read_ptr(st, PGFX_W_BATCH_CB)
  let benc: *u8 = pgfx_read_ptr(st, PGFX_W_BATCH_ENC)
  let batched: bool = !pgfx_is_null(bcb) && !pgfx_is_null(benc)
  let cb: *u8 = if batched { bcb } else { pgfx_oms_0(queue, pgfx_read_ptr(st, PGFX_W_SEL_CMD_BUF)) }
  let enc: *u8 = if batched {
    benc
  } else if !pgfx_is_null(cb) {
    pgfx_oms_0(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMP_ENC))
  } else {
    pgfx_null()
  }
  if pgfx_is_null(cb) || pgfx_is_null(enc) {
    pgfx_unlock(st)
    objc_autoreleasePoolPop(pool)
    return -4i32
  }

  let sel_set_buf: *u8 = pgfx_read_ptr(st, PGFX_W_SEL_SET_BUF)
  pgfx_oms_1p_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_SET_PSO), pso)
  let mut k: usize = 0usize
  while k < num_bufs {
    if k < PGFX_MAX_BINDINGS {
      pgfx_oms_p2u_v(enc, sel_set_buf, resolved_bufs[k] as *u8, 0usize, k)
    }
    k += 1usize
  }
  if uniforms_len > 0usize {
    pgfx_oms_p2u_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_SET_BYTES), uni_ptr, uni_bytes, num_bufs)
  }

  pgfx_dispatch_2d(st, enc, pso, w, h)

  let mut rc: i32 = 0i32
  if !batched {
    pgfx_oms_0_v(enc, pgfx_read_ptr(st, PGFX_W_SEL_END_ENC))
    pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_COMMIT))
    pgfx_oms_0_v(cb, pgfx_read_ptr(st, PGFX_W_SEL_WAIT))
    let status: u64 = pgfx_oms_0_u64(cb, pgfx_read_ptr(st, PGFX_W_SEL_STATUS))
    rc = if status == PGFX_CB_COMPLETED { 0i32 } else { -6i32 }
  }

  pgfx_unlock(st)
  objc_autoreleasePoolPop(pool)
  rc
}
