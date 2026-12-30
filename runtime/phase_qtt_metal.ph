#![no_prelude]
// Pure safe Phase native Apple Silicon Metal 4 MTLTextureType3D QTT runtime.
// Replaces runtime/phase_qtt.m (450 lines of Objective-C) with 0 unsafe blocks,
// 0 unproven contracts, 0 C stdio, 0 phase_rt.c deps, and 0 ObjC files.
//
// Exports all 3 C ABI symbols from runtime/phase_qtt.h:
//   - phase_qtt_gpu_available
//   - phase_qtt_gpu_shutdown
//   - phase_qtt_gpu_upload_sample
//
// Link on macOS arm64 with:
//   -framework Metal -framework Foundation -lobjc
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_0
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_0_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_0_u8
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_0_u64
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1p
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1p_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1p_u8
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1u_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1i64_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_1u8_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_2u
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_2p
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_2p_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_3p
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_pu_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_p2u
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_p2u_v
//   -Wl,-alias,_objc_msgSend,_pqtt_oms_blit_copy

extern "C" {
  // libSystem (libc / libdispatch)
  fn calloc(count: usize, size: usize) -> *u8;
  fn free(ptr: *u8);
  fn memcpy(dst: *u8, src: *u8, n: usize) -> *u8;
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

  fn pqtt_oms_0(obj: *u8, sel: *u8) -> *u8;
  fn pqtt_oms_0_v(obj: *u8, sel: *u8);
  fn pqtt_oms_0_u8(obj: *u8, sel: *u8) -> u8;
  fn pqtt_oms_0_u64(obj: *u8, sel: *u8) -> u64;
  fn pqtt_oms_1p(obj: *u8, sel: *u8, a0: *u8) -> *u8;
  fn pqtt_oms_1p_v(obj: *u8, sel: *u8, a0: *u8);
  fn pqtt_oms_1p_u8(obj: *u8, sel: *u8, a0: *u8) -> u8;
  fn pqtt_oms_1u_v(obj: *u8, sel: *u8, a0: usize);
  fn pqtt_oms_1i64_v(obj: *u8, sel: *u8, a0: i64);
  fn pqtt_oms_1u8_v(obj: *u8, sel: *u8, a0: u8);
  fn pqtt_oms_2u(obj: *u8, sel: *u8, a0: usize, a1: usize) -> *u8;
  fn pqtt_oms_2p(obj: *u8, sel: *u8, a0: *u8, a1: *u8) -> *u8;
  fn pqtt_oms_2p_v(obj: *u8, sel: *u8, a0: *u8, a1: *u8);
  fn pqtt_oms_3p(obj: *u8, sel: *u8, a0: *u8, a1: *u8, a2: *u8) -> *u8;
  fn pqtt_oms_pu_v(obj: *u8, sel: *u8, a0: *u8, a1: usize);
  fn pqtt_oms_p2u(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize) -> *u8;
  fn pqtt_oms_p2u_v(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize);
  fn pqtt_oms_blit_copy(
    obj: *u8,
    sel: *u8,
    src_buf: *u8,
    src_off: usize,
    src_bpr: usize,
    src_bpi: usize,
    src_size_ptr: *u8,
    dst_tex: *u8,
    dst_slice: usize,
    dst_level: usize,
    dst_origin_ptr: *u8
  );

  // CPU QTT coherence hooks from runtime/phase_qtt.c
  fn phase_qtt_cpu_set_gpu_free_hook(cb: *u8);
  fn phase_qtt_cpu_query_meta(
    handle: i64,
    out_side: *mut usize,
    out_channels: *mut usize,
    out_content_version: *mut u64,
    out_slot_idx: *mut usize
  ) -> i32;
  fn phase_qtt_cpu_snapshot_bricks_rgba(
    handle: i64,
    full_volume: i32,
    expected_version: u64,
    brick_coords_xyz: *i32,
    n_bricks: usize,
    dyn_gain: f32,
    out_stage_rgba: *mut f32,
    out_stage_floats: usize,
    out_content_version: *mut u64
  ) -> i32;
}

// ============================================================================
// Constants & Process-Wide State Layout (anchored on NSProcessInfo via NSValue)
// ============================================================================

const PQTT_MAX_HANDLES: usize = 64usize
const PQTT_UINT32_MAX: usize = 4294967295usize
const PQTT_USIZE_MAX: usize = 18446744073709551615usize

// macOS Darwin Metal/Foundation SDK constants (verified against Xcode headers)
const PQTT_ASSOC_KEY: usize = 5784964862583805004usize // "PHQTTMTL" unique tag
const PQTT_OBJC_ASSOCIATION_RETAIN: usize = 769usize // 0x301
const PQTT_NSUTF8_ENCODING: usize = 4usize
const PQTT_STORAGE_SHARED: usize = 0usize
const PQTT_TEX_TYPE_3D: usize = 7usize // MTLTextureType3D
const PQTT_PIXEL_RGBA32F: usize = 125usize // MTLPixelFormatRGBA32Float
const PQTT_TEX_USAGE_READ: usize = 1usize // MTLTextureUsageShaderRead
const PQTT_CB_COMPLETED: u64 = 4u64
const PQTT_MATH_MODE_SAFE: i64 = 0i64
const PQTT_DISPATCH_FOREVER: u64 = 18446744073709551615u64

const PQTT_BYTES_PER_ROW: usize = 128usize // 8 * 4 * sizeof(float)
const PQTT_BYTES_PER_IMG: usize = 1024usize // 64 * 4 * sizeof(float)
const PQTT_BYTES_PER_BRICK: usize = 8192usize // 512 * 4 * sizeof(float)

// Core state word indices (each slot is 8 bytes = u64)
const PQTT_W_SEM: usize = 0usize
const PQTT_W_DEV: usize = 1usize
const PQTT_W_QUEUE: usize = 2usize
const PQTT_W_PSO_NEAR: usize = 3usize
const PQTT_W_PSO_TRILIN_HW: usize = 4usize
const PQTT_W_PSO_TRILIN_SW: usize = 5usize
const PQTT_W_HW_F32_FILTER: usize = 6usize
const PQTT_W_INIT_STATE: usize = 7usize // 0 = uninit, 1 = ready, 2 = unavailable
const PQTT_W_STAGE_BUF: usize = 8usize
const PQTT_W_STAGE_CAP: usize = 9usize
const PQTT_W_COORDS_BUF: usize = 10usize
const PQTT_W_COORDS_CAP: usize = 11usize
const PQTT_W_OUT_BUF: usize = 12usize
const PQTT_W_OUT_CAP: usize = 13usize

// Cached Objective-C selectors
const PQTT_W_SEL_NEW_QUEUE: usize = 14usize
const PQTT_W_SEL_CMD_BUF: usize = 15usize
const PQTT_W_SEL_BLIT_ENC: usize = 16usize
const PQTT_W_SEL_COMP_ENC: usize = 17usize
const PQTT_W_SEL_SET_PSO: usize = 18usize
const PQTT_W_SEL_SET_TEX: usize = 19usize
const PQTT_W_SEL_SET_BUF: usize = 20usize
const PQTT_W_SEL_SET_BYTES: usize = 21usize
const PQTT_W_SEL_TEW: usize = 22usize
const PQTT_W_SEL_DISPATCH: usize = 23usize
const PQTT_W_SEL_BLIT_COPY: usize = 24usize
const PQTT_W_SEL_END_ENC: usize = 25usize
const PQTT_W_SEL_COMMIT: usize = 26usize
const PQTT_W_SEL_WAIT: usize = 27usize
const PQTT_W_SEL_STATUS: usize = 28usize
const PQTT_W_SEL_CONTENTS: usize = 29usize
const PQTT_W_SEL_NEW_BUF: usize = 30usize
const PQTT_W_SEL_NEW_TEX: usize = 31usize
const PQTT_W_SEL_RELEASE: usize = 32usize
const PQTT_W_SEL_NEW_LIB: usize = 33usize
const PQTT_W_SEL_NEW_FN: usize = 34usize
const PQTT_W_SEL_NEW_PSO: usize = 35usize
const PQTT_W_SEL_ALLOC: usize = 36usize
const PQTT_W_SEL_INIT: usize = 37usize
const PQTT_W_SEL_INIT_BYTES: usize = 38usize
const PQTT_W_SEL_RESPONDS: usize = 39usize
const PQTT_W_SEL_SET_MATH_MODE: usize = 40usize
const PQTT_W_SEL_SET_FAST_MATH: usize = 41usize
const PQTT_W_SEL_SUPPORTS_F32: usize = 42usize
const PQTT_W_SEL_SET_TEX_TYPE: usize = 43usize
const PQTT_W_SEL_SET_PIX_FMT: usize = 44usize
const PQTT_W_SEL_SET_WIDTH: usize = 45usize
const PQTT_W_SEL_SET_HEIGHT: usize = 46usize
const PQTT_W_SEL_SET_DEPTH: usize = 47usize
const PQTT_W_SEL_SET_MIPMAP: usize = 48usize
const PQTT_W_SEL_SET_STOR: usize = 49usize
const PQTT_W_SEL_SET_USAGE: usize = 50usize

// Per-handle 3D texture slot table: 64 * 5 = 320 words starting at word 56
const PQTT_SLOTS_BASE: usize = 56usize
const PQTT_SLOT_STRIDE: usize = 5usize
const PQTT_SF_TEX: usize = 0usize
const PQTT_SF_OWNER: usize = 1usize
const PQTT_SF_SIDE: usize = 2usize
const PQTT_SF_VER: usize = 3usize
const PQTT_SF_INIT: usize = 4usize

const PQTT_STATE_WORDS: usize = 376usize

struct PqttMulRes {
  overflow: bool,
  val: usize,
}

// ============================================================================
// Pure Safe Low-Level Helpers (0 unsafe, 0 phase_rt.c deps)
// ============================================================================

fn pqtt_null() -> *u8 {
  0usize as *u8
}

fn pqtt_is_null(p: *u8) -> bool {
  (p as usize) == 0usize
}

fn pqtt_mul_ovf(a: usize, b: usize) -> PqttMulRes {
  if a == 0usize || b == 0usize {
    return PqttMulRes(false, 0usize)
  }
  if a > PQTT_USIZE_MAX / b {
    return PqttMulRes(true, 0usize)
  }
  PqttMulRes(false, a * b)
}

fn pqtt_is_finite_f32(x: f32) -> bool {
  let inp: [f32; 1] = [x; 1]
  let mut bits: [u32; 1] = [0u32; 1]
  let _ = memcpy(
    ((&bits[0usize] as *u32) as usize) as *u8,
    ((&inp[0usize] as *f32) as usize) as *u8,
    4usize
  )
  (bits[0usize] & 0x7F800000u32) != 0x7F800000u32
}

fn pqtt_read_u64(base: *u8, word_idx: usize) -> u64 {
  let mut out: [u64; 1] = [0u64; 1]
  let src: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(((&out[0usize] as *u64) as usize) as *u8, src, 8usize)
  out[0usize]
}

fn pqtt_write_u64(base: *u8, word_idx: usize, val: u64) {
  let src: [u64; 1] = [val; 1]
  let dst: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(dst, ((&src[0usize] as *u64) as usize) as *u8, 8usize)
}

fn pqtt_read_ptr(base: *u8, word_idx: usize) -> *u8 {
  (pqtt_read_u64(base, word_idx) as usize) as *u8
}

fn pqtt_write_ptr(base: *u8, word_idx: usize, p: *u8) {
  pqtt_write_u64(base, word_idx, (p as usize) as u64)
}

fn pqtt_read_i32_at(base: *u8, idx: usize) -> i32 {
  let mut out: [i32; 1] = [0i32; 1]
  let src: *u8 = ((base as usize) + idx * 4usize) as *u8
  let _ = memcpy(((&out[0usize] as *i32) as usize) as *u8, src, 4usize)
  out[0usize]
}

fn pqtt_cstr(dst: &mut [u8], s: str) -> *u8 {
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
  pqtt_null()
}

fn pqtt_cls(name: str) -> *u8 {
  let mut b: [u8; 64] = [0u8; 64]
  objc_getClass(pqtt_cstr(&mut b, name))
}

fn pqtt_sel(name: str) -> *u8 {
  let mut b: [u8; 192] = [0u8; 192]
  sel_registerName(pqtt_cstr(&mut b, name))
}

fn pqtt_release(st: *u8, obj: *u8) {
  if !pqtt_is_null(obj) {
    pqtt_oms_0_v(obj, pqtt_read_ptr(st, PQTT_W_SEL_RELEASE))
  }
}

fn pqtt_lock(st: *u8) {
  let sem: *u8 = pqtt_read_ptr(st, PQTT_W_SEM)
  if !pqtt_is_null(sem) {
    let _ = dispatch_semaphore_wait(sem, PQTT_DISPATCH_FOREVER)
  }
}

fn pqtt_unlock(st: *u8) {
  let sem: *u8 = pqtt_read_ptr(st, PQTT_W_SEM)
  if !pqtt_is_null(sem) {
    let _ = dispatch_semaphore_signal(sem)
  }
}

fn pqtt_append_str(dst: *u8, off: usize, s: str) -> usize {
  let mut chunk: [u8; 256] = [0u8; 256]
  let n: usize = s.len
  let mut i: usize = 0usize
  let mut cur: usize = off
  while i < n {
    let mut k: usize = 0usize
    while k < 256usize && i + k < n {
      chunk[k] = str_byte(s, i + k)
      k += 1usize
    }
    let _ = memcpy(((dst as usize) + cur) as *u8, &chunk[0usize] as *u8, k)
    cur += k
    i += k
  }
  cur
}

// ============================================================================
// Embedded Byte-Exact Copy of runtime/phase_qtt.metal
// ============================================================================

fn pqtt_msl_source() -> str {
  "#include <metal_stdlib>\nusing namespace metal;\n\nstruct PhaseQttSample3DParams {\n    uint n_queries;\n    uint width;\n    uint height;\n    uint depth;\n};\n\nstatic inline float phase_qtt_safe_coord(float u) {\n    /* Bit-level IEEE-754 NaN check (immune to fast-math elision even under options:nil) */\n    uint bits = as_type<uint>(u);\n    if ((bits & 0x7FFFFFFFu) > 0x7F800000u) return 0.0f;\n    return clamp(u, 0.0f, 1.0f);\n}\n\nstatic inline float3 phase_qtt_safe_uvw(float3 uvw) {\n    return float3(phase_qtt_safe_coord(uvw.x),\n                  phase_qtt_safe_coord(uvw.y),\n                  phase_qtt_safe_coord(uvw.z));\n}\n\nkernel void phase_msl_qtt_sample_nearest(\n    texture3d<float, access::sample> vol [[texture(0)]],\n    device const float4 *coords [[buffer(0)]],\n    device float4 *out_rgba [[buffer(1)]],\n    constant PhaseQttSample3DParams &p [[buffer(2)]],\n    uint gid [[thread_position_in_grid]]\n) {\n    if (gid >= p.n_queries || p.width == 0u || p.height == 0u || p.depth == 0u) return;\n    constexpr sampler s(coord::normalized, address::clamp_to_edge, filter::nearest);\n    float3 uvw = phase_qtt_safe_uvw(coords[gid].xyz);\n    out_rgba[gid] = vol.sample(s, uvw);\n}\n\nkernel void phase_msl_qtt_sample_trilinear_hw(\n    texture3d<float, access::sample> vol [[texture(0)]],\n    device const float4 *coords [[buffer(0)]],\n    device float4 *out_rgba [[buffer(1)]],\n    constant PhaseQttSample3DParams &p [[buffer(2)]],\n    uint gid [[thread_position_in_grid]]\n) {\n    if (gid >= p.n_queries || p.width == 0u || p.height == 0u || p.depth == 0u) return;\n    constexpr sampler s(coord::normalized, address::clamp_to_edge, filter::linear);\n    float3 uvw = phase_qtt_safe_uvw(coords[gid].xyz);\n    out_rgba[gid] = vol.sample(s, uvw);\n}\n\nkernel void phase_msl_qtt_sample_trilinear_sw(\n    texture3d<float, access::read> vol [[texture(0)]],\n    device const float4 *coords [[buffer(0)]],\n    device float4 *out_rgba [[buffer(1)]],\n    constant PhaseQttSample3DParams &p [[buffer(2)]],\n    uint gid [[thread_position_in_grid]]\n) {\n    if (gid >= p.n_queries || p.width == 0u || p.height == 0u || p.depth == 0u) return;\n    float3 uvw = phase_qtt_safe_uvw(coords[gid].xyz);\n    float3 dims = float3(float(p.width), float(p.height), float(p.depth));\n    float3 fpos = clamp(uvw * dims - float3(0.5f), float3(0.0f), dims - float3(1.0f));\n    float3 fl = floor(fpos);\n    float3 t = fpos - fl;\n    int3 max_idx = int3(int(p.width) - 1, int(p.height) - 1, int(p.depth) - 1);\n    int3 i0 = clamp(int3(fl), int3(0), max_idx);\n    int3 i1 = clamp(i0 + int3(1), int3(0), max_idx);\n    float4 c000 = vol.read(uint3(i0.x, i0.y, i0.z));\n    float4 c100 = vol.read(uint3(i1.x, i0.y, i0.z));\n    float4 c010 = vol.read(uint3(i0.x, i1.y, i0.z));\n    float4 c110 = vol.read(uint3(i1.x, i1.y, i0.z));\n    float4 c001 = vol.read(uint3(i0.x, i0.y, i1.z));\n    float4 c101 = vol.read(uint3(i1.x, i0.y, i1.z));\n    float4 c011 = vol.read(uint3(i0.x, i1.y, i1.z));\n    float4 c111 = vol.read(uint3(i1.x, i1.y, i1.z));\n    float4 c00 = mix(c000, c100, t.x);\n    float4 c10 = mix(c010, c110, t.x);\n    float4 c01 = mix(c001, c101, t.x);\n    float4 c11 = mix(c011, c111, t.x);\n    float4 c0 = mix(c00, c10, t.y);\n    float4 c1 = mix(c01, c11, t.y);\n    out_rgba[gid] = mix(c0, c1, t.z);\n}\n"
}

fn pqtt_make_nsstring_msl(st: *u8) -> *u8 {
  let s: str = pqtt_msl_source()
  let total: usize = s.len
  let buf: *u8 = calloc(total, 1usize)
  if pqtt_is_null(buf) {
    return pqtt_null()
  }
  let _ = pqtt_append_str(buf, 0usize, s)
  let cls_nsstr: *u8 = pqtt_cls("NSString")
  if pqtt_is_null(cls_nsstr) {
    free(buf)
    return pqtt_null()
  }
  let alloc_obj: *u8 = pqtt_oms_0(cls_nsstr, pqtt_read_ptr(st, PQTT_W_SEL_ALLOC))
  let ns: *u8 = if !pqtt_is_null(alloc_obj) {
    pqtt_oms_p2u(alloc_obj, pqtt_read_ptr(st, PQTT_W_SEL_INIT_BYTES), buf, total, PQTT_NSUTF8_ENCODING)
  } else {
    pqtt_null()
  }
  free(buf)
  ns
}

fn pqtt_make_nsstring_literal(st: *u8, s: str) -> *u8 {
  let mut buf: [u8; 64] = [0u8; 64]
  let n: usize = s.len
  if n >= 64usize {
    return pqtt_null()
  }
  let mut i: usize = 0usize
  while i < n {
    buf[i] = str_byte(s, i)
    i += 1usize
  }
  let cls_nsstr: *u8 = pqtt_cls("NSString")
  if pqtt_is_null(cls_nsstr) {
    return pqtt_null()
  }
  let alloc_obj: *u8 = pqtt_oms_0(cls_nsstr, pqtt_read_ptr(st, PQTT_W_SEL_ALLOC))
  if pqtt_is_null(alloc_obj) {
    return pqtt_null()
  }
  pqtt_oms_p2u(
    alloc_obj,
    pqtt_read_ptr(st, PQTT_W_SEL_INIT_BYTES),
    &buf[0usize] as *u8,
    n,
    PQTT_NSUTF8_ENCODING
  )
}

// ============================================================================
// Process-Wide State, CPU Free Hook, & Metal 3D Context
// ============================================================================

fn pqtt_process_info() -> *u8 {
  let cls: *u8 = pqtt_cls("NSProcessInfo")
  if pqtt_is_null(cls) {
    return pqtt_null()
  }
  pqtt_oms_0(cls, pqtt_sel("processInfo"))
}

fn pqtt_state_existing() -> *u8 {
  let pi: *u8 = pqtt_process_info()
  if pqtt_is_null(pi) {
    return pqtt_null()
  }
  let val: *u8 = objc_getAssociatedObject(pi, PQTT_ASSOC_KEY as *u8)
  if pqtt_is_null(val) {
    return pqtt_null()
  }
  pqtt_oms_0(val, pqtt_sel("pointerValue"))
}

fn pqtt_state_get_or_init() -> *u8 {
  let pi: *u8 = pqtt_process_info()
  if pqtt_is_null(pi) {
    return pqtt_null()
  }
  let sel_ptr: *u8 = pqtt_sel("pointerValue")
  let existing: *u8 = objc_getAssociatedObject(pi, PQTT_ASSOC_KEY as *u8)
  if !pqtt_is_null(existing) {
    return pqtt_oms_0(existing, sel_ptr)
  }

  let _ = objc_sync_enter(pi)
  let again: *u8 = objc_getAssociatedObject(pi, PQTT_ASSOC_KEY as *u8)
  if !pqtt_is_null(again) {
    let p: *u8 = pqtt_oms_0(again, sel_ptr)
    let _ = objc_sync_exit(pi)
    return p
  }

  let st: *u8 = calloc(PQTT_STATE_WORDS, 8usize)
  if pqtt_is_null(st) {
    let _ = objc_sync_exit(pi)
    return pqtt_null()
  }
  let sem: *u8 = dispatch_semaphore_create(1i64)
  if pqtt_is_null(sem) {
    free(st)
    let _ = objc_sync_exit(pi)
    return pqtt_null()
  }

  pqtt_write_ptr(st, PQTT_W_SEM, sem)
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_QUEUE, pqtt_sel("newCommandQueue"))
  pqtt_write_ptr(st, PQTT_W_SEL_CMD_BUF, pqtt_sel("commandBuffer"))
  pqtt_write_ptr(st, PQTT_W_SEL_BLIT_ENC, pqtt_sel("blitCommandEncoder"))
  pqtt_write_ptr(st, PQTT_W_SEL_COMP_ENC, pqtt_sel("computeCommandEncoder"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_PSO, pqtt_sel("setComputePipelineState:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_TEX, pqtt_sel("setTexture:atIndex:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_BUF, pqtt_sel("setBuffer:offset:atIndex:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_BYTES, pqtt_sel("setBytes:length:atIndex:"))
  pqtt_write_ptr(st, PQTT_W_SEL_TEW, pqtt_sel("threadExecutionWidth"))
  pqtt_write_ptr(st, PQTT_W_SEL_DISPATCH, pqtt_sel("dispatchThreads:threadsPerThreadgroup:"))
  pqtt_write_ptr(
    st,
    PQTT_W_SEL_BLIT_COPY,
    pqtt_sel("copyFromBuffer:sourceOffset:sourceBytesPerRow:sourceBytesPerImage:sourceSize:toTexture:destinationSlice:destinationLevel:destinationOrigin:")
  )
  pqtt_write_ptr(st, PQTT_W_SEL_END_ENC, pqtt_sel("endEncoding"))
  pqtt_write_ptr(st, PQTT_W_SEL_COMMIT, pqtt_sel("commit"))
  pqtt_write_ptr(st, PQTT_W_SEL_WAIT, pqtt_sel("waitUntilCompleted"))
  pqtt_write_ptr(st, PQTT_W_SEL_STATUS, pqtt_sel("status"))
  pqtt_write_ptr(st, PQTT_W_SEL_CONTENTS, pqtt_sel("contents"))
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_BUF, pqtt_sel("newBufferWithLength:options:"))
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_TEX, pqtt_sel("newTextureWithDescriptor:"))
  pqtt_write_ptr(st, PQTT_W_SEL_RELEASE, pqtt_sel("release"))
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_LIB, pqtt_sel("newLibraryWithSource:options:error:"))
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_FN, pqtt_sel("newFunctionWithName:"))
  pqtt_write_ptr(st, PQTT_W_SEL_NEW_PSO, pqtt_sel("newComputePipelineStateWithFunction:error:"))
  pqtt_write_ptr(st, PQTT_W_SEL_ALLOC, pqtt_sel("alloc"))
  pqtt_write_ptr(st, PQTT_W_SEL_INIT, pqtt_sel("init"))
  pqtt_write_ptr(st, PQTT_W_SEL_INIT_BYTES, pqtt_sel("initWithBytes:length:encoding:"))
  pqtt_write_ptr(st, PQTT_W_SEL_RESPONDS, pqtt_sel("respondsToSelector:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_MATH_MODE, pqtt_sel("setMathMode:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_FAST_MATH, pqtt_sel("setFastMathEnabled:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SUPPORTS_F32, pqtt_sel("supports32BitFloatFiltering"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_TEX_TYPE, pqtt_sel("setTextureType:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_PIX_FMT, pqtt_sel("setPixelFormat:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_WIDTH, pqtt_sel("setWidth:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_HEIGHT, pqtt_sel("setHeight:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_DEPTH, pqtt_sel("setDepth:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_MIPMAP, pqtt_sel("setMipmapLevelCount:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_STOR, pqtt_sel("setStorageMode:"))
  pqtt_write_ptr(st, PQTT_W_SEL_SET_USAGE, pqtt_sel("setUsage:"))

  let cls_nsval: *u8 = pqtt_cls("NSValue")
  let wrapped: *u8 = if !pqtt_is_null(cls_nsval) {
    pqtt_oms_1p(cls_nsval, pqtt_sel("valueWithPointer:"), st)
  } else {
    pqtt_null()
  }
  if pqtt_is_null(wrapped) {
    pqtt_release(st, sem)
    free(st)
    let _ = objc_sync_exit(pi)
    return pqtt_null()
  }
  objc_setAssociatedObject(pi, PQTT_ASSOC_KEY as *u8, wrapped, PQTT_OBJC_ASSOCIATION_RETAIN)
  let _ = objc_sync_exit(pi)
  st
}

fn pqtt_clear_slot_locked(st: *u8, slot_idx: usize) {
  let base: usize = PQTT_SLOTS_BASE + slot_idx * PQTT_SLOT_STRIDE
  let tex: *u8 = pqtt_read_ptr(st, base + PQTT_SF_TEX)
  pqtt_write_u64(st, base + PQTT_SF_TEX, 0u64)
  pqtt_write_u64(st, base + PQTT_SF_OWNER, 0u64)
  pqtt_write_u64(st, base + PQTT_SF_SIDE, 0u64)
  pqtt_write_u64(st, base + PQTT_SF_VER, 0u64)
  pqtt_write_u64(st, base + PQTT_SF_INIT, 0u64)
  pqtt_release(st, tex)
}

fn phase_qtt_gpu_on_cpu_free(handle: i64, slot_idx: usize) {
  if slot_idx >= PQTT_MAX_HANDLES || handle <= 0i64 {
    return
  }
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pqtt_state_existing()
  if pqtt_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return
  }
  pqtt_lock(st)
  let base: usize = PQTT_SLOTS_BASE + slot_idx * PQTT_SLOT_STRIDE
  let owner: i64 = pqtt_read_u64(st, base + PQTT_SF_OWNER) as i64
  if owner == handle {
    pqtt_clear_slot_locked(st, slot_idx)
  }
  pqtt_unlock(st)
  objc_autoreleasePoolPop(pool)
}

fn pqtt_ensure_init_locked(st: *u8) -> bool {
  let state: u64 = pqtt_read_u64(st, PQTT_W_INIT_STATE)
  if state == 1u64 {
    return true
  }
  if state == 2u64 {
    return false
  }

  let pool: *u8 = objc_autoreleasePoolPush()
  let dev: *u8 = MTLCreateSystemDefaultDevice()
  if pqtt_is_null(dev) {
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }
  let queue: *u8 = pqtt_oms_0(dev, pqtt_read_ptr(st, PQTT_W_SEL_NEW_QUEUE))
  if pqtt_is_null(queue) {
    pqtt_release(st, dev)
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let src_str: *u8 = pqtt_make_nsstring_msl(st)
  if pqtt_is_null(src_str) {
    pqtt_release(st, queue)
    pqtt_release(st, dev)
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let cls_opts: *u8 = pqtt_cls("MTLCompileOptions")
  let opts_alloc: *u8 = if !pqtt_is_null(cls_opts) {
    pqtt_oms_0(cls_opts, pqtt_read_ptr(st, PQTT_W_SEL_ALLOC))
  } else {
    pqtt_null()
  }
  let opts: *u8 = if !pqtt_is_null(opts_alloc) {
    pqtt_oms_0(opts_alloc, pqtt_read_ptr(st, PQTT_W_SEL_INIT))
  } else {
    pqtt_null()
  }
  if !pqtt_is_null(opts) {
    let sel_math: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_SET_MATH_MODE)
    if pqtt_oms_1p_u8(opts, pqtt_read_ptr(st, PQTT_W_SEL_RESPONDS), sel_math) != 0u8 {
      pqtt_oms_1i64_v(opts, sel_math, PQTT_MATH_MODE_SAFE)
    } else {
      pqtt_oms_1u8_v(opts, pqtt_read_ptr(st, PQTT_W_SEL_SET_FAST_MATH), 0u8)
    }
  }

  let mut err_slot: [usize; 1] = [0usize; 1]
  let lib: *u8 = pqtt_oms_3p(
    dev,
    pqtt_read_ptr(st, PQTT_W_SEL_NEW_LIB),
    src_str,
    opts,
    ((&err_slot[0usize] as *usize) as usize) as *u8
  )
  pqtt_release(st, src_str)
  pqtt_release(st, opts)
  if pqtt_is_null(lib) {
    pqtt_release(st, queue)
    pqtt_release(st, dev)
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let s_near: *u8 = pqtt_make_nsstring_literal(st, "phase_msl_qtt_sample_nearest")
  let s_hw: *u8 = pqtt_make_nsstring_literal(st, "phase_msl_qtt_sample_trilinear_hw")
  let s_sw: *u8 = pqtt_make_nsstring_literal(st, "phase_msl_qtt_sample_trilinear_sw")
  let sel_fn: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_NEW_FN)
  let fn_near: *u8 = if !pqtt_is_null(s_near) { pqtt_oms_1p(lib, sel_fn, s_near) } else { pqtt_null() }
  let fn_hw: *u8 = if !pqtt_is_null(s_hw) { pqtt_oms_1p(lib, sel_fn, s_hw) } else { pqtt_null() }
  let fn_sw: *u8 = if !pqtt_is_null(s_sw) { pqtt_oms_1p(lib, sel_fn, s_sw) } else { pqtt_null() }
  pqtt_release(st, s_near)
  pqtt_release(st, s_hw)
  pqtt_release(st, s_sw)
  pqtt_release(st, lib)
  if pqtt_is_null(fn_near) || pqtt_is_null(fn_hw) || pqtt_is_null(fn_sw) {
    pqtt_release(st, fn_near)
    pqtt_release(st, fn_hw)
    pqtt_release(st, fn_sw)
    pqtt_release(st, queue)
    pqtt_release(st, dev)
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let sel_pso: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_NEW_PSO)
  err_slot[0usize] = 0usize
  let p_near: *u8 = pqtt_oms_2p(dev, sel_pso, fn_near, ((&err_slot[0usize] as *usize) as usize) as *u8)
  err_slot[0usize] = 0usize
  let p_hw: *u8 = pqtt_oms_2p(dev, sel_pso, fn_hw, ((&err_slot[0usize] as *usize) as usize) as *u8)
  err_slot[0usize] = 0usize
  let p_sw: *u8 = pqtt_oms_2p(dev, sel_pso, fn_sw, ((&err_slot[0usize] as *usize) as usize) as *u8)
  pqtt_release(st, fn_near)
  pqtt_release(st, fn_hw)
  pqtt_release(st, fn_sw)
  if pqtt_is_null(p_near) || pqtt_is_null(p_hw) || pqtt_is_null(p_sw) {
    pqtt_release(st, p_near)
    pqtt_release(st, p_hw)
    pqtt_release(st, p_sw)
    pqtt_release(st, queue)
    pqtt_release(st, dev)
    pqtt_write_u64(st, PQTT_W_INIT_STATE, 2u64)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let sel_f32: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_SUPPORTS_F32)
  let mut hw_filter: u64 = 0u64
  if pqtt_oms_1p_u8(dev, pqtt_read_ptr(st, PQTT_W_SEL_RESPONDS), sel_f32) != 0u8 {
    if pqtt_oms_0_u8(dev, sel_f32) != 0u8 {
      hw_filter = 1u64
    }
  }

  pqtt_write_ptr(st, PQTT_W_DEV, dev)
  pqtt_write_ptr(st, PQTT_W_QUEUE, queue)
  pqtt_write_ptr(st, PQTT_W_PSO_NEAR, p_near)
  pqtt_write_ptr(st, PQTT_W_PSO_TRILIN_HW, p_hw)
  pqtt_write_ptr(st, PQTT_W_PSO_TRILIN_SW, p_sw)
  pqtt_write_u64(st, PQTT_W_HW_F32_FILTER, hw_filter)
  pqtt_write_u64(st, PQTT_W_INIT_STATE, 1u64)
  phase_qtt_cpu_set_gpu_free_hook(phase_qtt_gpu_on_cpu_free as *u8)
  objc_autoreleasePoolPop(pool)
  true
}

fn pqtt_ensure_slot_tex3d_locked(st: *u8, slot_idx: usize, handle: i64, side: usize) -> bool {
  if slot_idx >= PQTT_MAX_HANDLES {
    return false
  }
  let base: usize = PQTT_SLOTS_BASE + slot_idx * PQTT_SLOT_STRIDE
  let cur_tex: *u8 = pqtt_read_ptr(st, base + PQTT_SF_TEX)
  let cur_owner: i64 = pqtt_read_u64(st, base + PQTT_SF_OWNER) as i64
  let cur_side: usize = pqtt_read_u64(st, base + PQTT_SF_SIDE) as usize
  if !pqtt_is_null(cur_tex) && cur_owner == handle && cur_side == side {
    return true
  }

  let pool: *u8 = objc_autoreleasePoolPush()
  pqtt_clear_slot_locked(st, slot_idx)

  let cls_desc: *u8 = pqtt_cls("MTLTextureDescriptor")
  let desc_alloc: *u8 = if !pqtt_is_null(cls_desc) {
    pqtt_oms_0(cls_desc, pqtt_read_ptr(st, PQTT_W_SEL_ALLOC))
  } else {
    pqtt_null()
  }
  let desc: *u8 = if !pqtt_is_null(desc_alloc) {
    pqtt_oms_0(desc_alloc, pqtt_read_ptr(st, PQTT_W_SEL_INIT))
  } else {
    pqtt_null()
  }
  if pqtt_is_null(desc) {
    objc_autoreleasePoolPop(pool)
    return false
  }

  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_TEX_TYPE), PQTT_TEX_TYPE_3D)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_PIX_FMT), PQTT_PIXEL_RGBA32F)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_WIDTH), side)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_HEIGHT), side)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_DEPTH), side)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_MIPMAP), 1usize)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_STOR), PQTT_STORAGE_SHARED)
  pqtt_oms_1u_v(desc, pqtt_read_ptr(st, PQTT_W_SEL_SET_USAGE), PQTT_TEX_USAGE_READ)

  let dev: *u8 = pqtt_read_ptr(st, PQTT_W_DEV)
  let tex: *u8 = pqtt_oms_1p(dev, pqtt_read_ptr(st, PQTT_W_SEL_NEW_TEX), desc)
  pqtt_release(st, desc)
  if pqtt_is_null(tex) {
    objc_autoreleasePoolPop(pool)
    return false
  }

  pqtt_write_ptr(st, base + PQTT_SF_TEX, tex)
  pqtt_write_u64(st, base + PQTT_SF_OWNER, handle as u64)
  pqtt_write_u64(st, base + PQTT_SF_SIDE, side as u64)
  pqtt_write_u64(st, base + PQTT_SF_VER, 0u64)
  pqtt_write_u64(st, base + PQTT_SF_INIT, 0u64)
  objc_autoreleasePoolPop(pool)
  true
}

fn pqtt_ensure_buf_locked(st: *u8, buf_word: usize, cap_word: usize, need_in: usize) -> bool {
  let need: usize = if need_in == 0usize { 256usize } else { need_in }
  let cur_buf: *u8 = pqtt_read_ptr(st, buf_word)
  let cur_cap: usize = pqtt_read_u64(st, cap_word) as usize
  if !pqtt_is_null(cur_buf) && cur_cap >= need {
    return true
  }
  if need > PQTT_USIZE_MAX - 4095usize {
    return false
  }
  let alloc_sz: usize = (need + 4095usize) & (PQTT_USIZE_MAX - 4095usize)
  if alloc_sz < need {
    return false
  }
  let dev: *u8 = pqtt_read_ptr(st, PQTT_W_DEV)
  let nb: *u8 = pqtt_oms_2u(dev, pqtt_read_ptr(st, PQTT_W_SEL_NEW_BUF), alloc_sz, PQTT_STORAGE_SHARED)
  if pqtt_is_null(nb) {
    return false
  }
  pqtt_release(st, cur_buf)
  pqtt_write_ptr(st, buf_word, nb)
  pqtt_write_u64(st, cap_word, alloc_sz as u64)
  true
}

// ============================================================================
// Exported C ABI (3/3 symbols from runtime/phase_qtt.h)
// ============================================================================

pub fn phase_qtt_gpu_available() -> i32 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pqtt_state_get_or_init()
  if pqtt_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return 0i32
  }
  pqtt_lock(st)
  let ok: bool = pqtt_ensure_init_locked(st)
  pqtt_unlock(st)
  objc_autoreleasePoolPop(pool)
  if ok { 1i32 } else { 0i32 }
}

pub fn phase_qtt_gpu_shutdown() {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pqtt_state_existing()
  if pqtt_is_null(st) {
    phase_qtt_cpu_set_gpu_free_hook(pqtt_null())
    objc_autoreleasePoolPop(pool)
    return
  }
  pqtt_lock(st)
  let inner_pool: *u8 = objc_autoreleasePoolPush()
  let mut i: usize = 0usize
  while i < PQTT_MAX_HANDLES {
    pqtt_clear_slot_locked(st, i)
    i += 1usize
  }

  let b_stage: *u8 = pqtt_read_ptr(st, PQTT_W_STAGE_BUF)
  let b_coords: *u8 = pqtt_read_ptr(st, PQTT_W_COORDS_BUF)
  let b_out: *u8 = pqtt_read_ptr(st, PQTT_W_OUT_BUF)
  let p_near: *u8 = pqtt_read_ptr(st, PQTT_W_PSO_NEAR)
  let p_hw: *u8 = pqtt_read_ptr(st, PQTT_W_PSO_TRILIN_HW)
  let p_sw: *u8 = pqtt_read_ptr(st, PQTT_W_PSO_TRILIN_SW)
  let queue: *u8 = pqtt_read_ptr(st, PQTT_W_QUEUE)
  let dev: *u8 = pqtt_read_ptr(st, PQTT_W_DEV)

  pqtt_write_u64(st, PQTT_W_STAGE_BUF, 0u64)
  pqtt_write_u64(st, PQTT_W_STAGE_CAP, 0u64)
  pqtt_write_u64(st, PQTT_W_COORDS_BUF, 0u64)
  pqtt_write_u64(st, PQTT_W_COORDS_CAP, 0u64)
  pqtt_write_u64(st, PQTT_W_OUT_BUF, 0u64)
  pqtt_write_u64(st, PQTT_W_OUT_CAP, 0u64)
  pqtt_write_u64(st, PQTT_W_PSO_NEAR, 0u64)
  pqtt_write_u64(st, PQTT_W_PSO_TRILIN_HW, 0u64)
  pqtt_write_u64(st, PQTT_W_PSO_TRILIN_SW, 0u64)
  pqtt_write_u64(st, PQTT_W_QUEUE, 0u64)
  pqtt_write_u64(st, PQTT_W_DEV, 0u64)
  pqtt_write_u64(st, PQTT_W_HW_F32_FILTER, 0u64)
  pqtt_write_u64(st, PQTT_W_INIT_STATE, 0u64)

  pqtt_release(st, b_stage)
  pqtt_release(st, b_coords)
  pqtt_release(st, b_out)
  pqtt_release(st, p_near)
  pqtt_release(st, p_hw)
  pqtt_release(st, p_sw)
  pqtt_release(st, queue)
  pqtt_release(st, dev)

  // Clear hook INSIDE mutex so concurrent ensure_init_locked() and shutdown() are totally ordered (9C-NEW-3).
  phase_qtt_cpu_set_gpu_free_hook(pqtt_null())
  objc_autoreleasePoolPop(inner_pool)
  pqtt_unlock(st)
  objc_autoreleasePoolPop(pool)
}

pub fn phase_qtt_gpu_upload_sample(
  handle: i64,
  brick_coords_xyz: *i32,
  n_bricks: usize,
  coords_xyzw: *f32,
  out_rgba: *mut f32,
  n_queries: usize,
  dyn_gain: f32,
  filter_mode: i32
) -> i32 {
  if filter_mode < 0i32 || filter_mode > 2i32 {
    return -1i32
  }
  if !pqtt_is_finite_f32(dyn_gain) {
    return -5i32
  }
  if n_queries > 0usize && ((coords_xyzw as usize) == 0usize || (out_rgba as usize) == 0usize) {
    return -1i32
  }
  if n_queries > PQTT_UINT32_MAX {
    return -6i32
  }
  if n_bricks > 0usize && (brick_coords_xyz as usize) == 0usize {
    return -1i32
  }

  let mut side_slot: [usize; 1] = [0usize; 1]
  let mut ch_slot: [usize; 1] = [0usize; 1]
  let mut ver_slot: [u64; 1] = [0u64; 1]
  let mut idx_slot: [usize; 1] = [0usize; 1]
  if phase_qtt_cpu_query_meta(
    handle,
    &mut side_slot[0usize] as *mut usize,
    &mut ch_slot[0usize] as *mut usize,
    &mut ver_slot[0usize] as *mut u64,
    &mut idx_slot[0usize] as *mut usize
  ) != 0i32
  {
    return -1i32
  }
  let side: usize = side_slot[0usize]
  let channels: usize = ch_slot[0usize]
  let slot_idx: usize = idx_slot[0usize]
  if side == 0usize || (channels != 1usize && channels != 4usize) || slot_idx >= PQTT_MAX_HANDLES {
    return -1i32
  }
  let bricks_per_side: usize = side >> 3usize
  let total_vol_bricks: usize = bricks_per_side * bricks_per_side * bricks_per_side

  if n_bricks > 0usize {
    let b_raw: *u8 = (brick_coords_xyz as usize) as *u8
    let mut b: usize = 0usize
    while b < n_bricks {
      let bx: i32 = pqtt_read_i32_at(b_raw, b * 3usize + 0usize)
      let by: i32 = pqtt_read_i32_at(b_raw, b * 3usize + 1usize)
      let bz: i32 = pqtt_read_i32_at(b_raw, b * 3usize + 2usize)
      if bx < 0i32 || by < 0i32 || bz < 0i32
        || (bx as usize) >= bricks_per_side
        || (by as usize) >= bricks_per_side
        || (bz as usize) >= bricks_per_side
      {
        return -3i32
      }
      b += 1usize
    }
  }

  let outer_pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = pqtt_state_get_or_init()
  if pqtt_is_null(st) {
    objc_autoreleasePoolPop(outer_pool)
    return -10i32
  }
  pqtt_lock(st)
  if !pqtt_ensure_init_locked(st) {
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -10i32
  }

  // Re-verify handle liveness INSIDE mutex BEFORE growing staging buffers or allocating texture (9C-QTT1).
  let mut live_side: [usize; 1] = [0usize; 1]
  let mut live_ch: [usize; 1] = [0usize; 1]
  let mut live_ver: [u64; 1] = [0u64; 1]
  let mut live_idx: [usize; 1] = [0usize; 1]
  if phase_qtt_cpu_query_meta(
    handle,
    &mut live_side[0usize] as *mut usize,
    &mut live_ch[0usize] as *mut usize,
    &mut live_ver[0usize] as *mut u64,
    &mut live_idx[0usize] as *mut usize
  ) != 0i32
    || live_side[0usize] != side
    || live_ch[0usize] != channels
    || live_idx[0usize] != slot_idx
  {
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -1i32
  }
  let meta_ver: u64 = live_ver[0usize]

  let q_mul: PqttMulRes = pqtt_mul_ovf(n_queries, 16usize)
  if q_mul.overflow {
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -6i32
  }
  let query_bytes: usize = q_mul.val

  let sbase: usize = PQTT_SLOTS_BASE + slot_idx * PQTT_SLOT_STRIDE
  let cur_tex: *u8 = pqtt_read_ptr(st, sbase + PQTT_SF_TEX)
  let cur_owner: i64 = pqtt_read_u64(st, sbase + PQTT_SF_OWNER) as i64
  let cur_side: usize = pqtt_read_u64(st, sbase + PQTT_SF_SIDE) as usize
  let cur_init: u64 = pqtt_read_u64(st, sbase + PQTT_SF_INIT)
  let slot_matches: bool = !pqtt_is_null(cur_tex)
    && cur_owner == handle
    && cur_side == side
    && cur_init != 0u64
  let expected_ver: u64 = if slot_matches {
    pqtt_read_u64(st, sbase + PQTT_SF_VER)
  } else {
    0u64
  }
  let mut do_full_upload: bool = n_bricks == 0usize || !slot_matches || expected_ver != meta_ver

  let mut snap_ver_slot: [u64; 1] = [meta_ver; 1]
  let sel_contents: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_CONTENTS)
  while true {
    let upload_bricks: usize = if do_full_upload { total_vol_bricks } else { n_bricks }
    let s_mul: PqttMulRes = pqtt_mul_ovf(upload_bricks, PQTT_BYTES_PER_BRICK)
    if s_mul.overflow {
      pqtt_unlock(st)
      objc_autoreleasePoolPop(outer_pool)
      return -6i32
    }
    if !pqtt_ensure_buf_locked(st, PQTT_W_STAGE_BUF, PQTT_W_STAGE_CAP, s_mul.val) {
      pqtt_unlock(st)
      objc_autoreleasePoolPop(outer_pool)
      return -2i32
    }
    let stage_buf: *u8 = pqtt_read_ptr(st, PQTT_W_STAGE_BUF)
    let stage_ptr: *u8 = pqtt_oms_0(stage_buf, sel_contents)
    let snap_rc: i32 = phase_qtt_cpu_snapshot_bricks_rgba(
      handle,
      if do_full_upload { 1i32 } else { 0i32 },
      expected_ver,
      brick_coords_xyz,
      n_bricks,
      dyn_gain,
      (stage_ptr as usize) as *mut f32,
      upload_bricks * 2048usize,
      &mut snap_ver_slot[0usize] as *mut u64
    )
    if snap_rc == 1i32 && !do_full_upload {
      do_full_upload = true
      continue
    }
    if snap_rc != 0i32 {
      pqtt_unlock(st)
      objc_autoreleasePoolPop(outer_pool)
      return snap_rc
    }
    break
  }

  if !pqtt_ensure_slot_tex3d_locked(st, slot_idx, handle, side) {
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -11i32
  }
  let tex3d: *u8 = pqtt_read_ptr(st, sbase + PQTT_SF_TEX)
  if !pqtt_ensure_buf_locked(st, PQTT_W_COORDS_BUF, PQTT_W_COORDS_CAP, query_bytes)
    || !pqtt_ensure_buf_locked(st, PQTT_W_OUT_BUF, PQTT_W_OUT_CAP, query_bytes)
  {
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -2i32
  }

  let stage_buf: *u8 = pqtt_read_ptr(st, PQTT_W_STAGE_BUF)
  let coords_buf: *u8 = pqtt_read_ptr(st, PQTT_W_COORDS_BUF)
  let out_buf: *u8 = pqtt_read_ptr(st, PQTT_W_OUT_BUF)
  if n_queries > 0usize {
    let coords_ptr: *u8 = pqtt_oms_0(coords_buf, sel_contents)
    let _ = memcpy(coords_ptr, (coords_xyzw as usize) as *u8, query_bytes)
  }

  let mut status: i32 = 0i32
  let inner_pool: *u8 = objc_autoreleasePoolPush()
  let queue: *u8 = pqtt_read_ptr(st, PQTT_W_QUEUE)
  let cmd: *u8 = pqtt_oms_0(queue, pqtt_read_ptr(st, PQTT_W_SEL_CMD_BUF))
  if pqtt_is_null(cmd) {
    objc_autoreleasePoolPop(inner_pool)
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -12i32
  }

  let blit: *u8 = pqtt_oms_0(cmd, pqtt_read_ptr(st, PQTT_W_SEL_BLIT_ENC))
  if pqtt_is_null(blit) {
    objc_autoreleasePoolPop(inner_pool)
    pqtt_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -12i32
  }

  let sel_blit_copy: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_BLIT_COPY)
  let bsize: [u64; 3] = [8u64, 8u64, 8u64]
  let bsize_ptr: *u8 = ((&bsize[0usize] as *u64) as usize) as *u8
  if do_full_upload {
    let mut b_idx: usize = 0usize
    let mut bx: usize = 0usize
    while bx < bricks_per_side {
      let mut by: usize = 0usize
      while by < bricks_per_side {
        let mut bz: usize = 0usize
        while bz < bricks_per_side {
          let orig: [u64; 3] = [(bx * 8usize) as u64, (by * 8usize) as u64, (bz * 8usize) as u64]
          pqtt_oms_blit_copy(
            blit,
            sel_blit_copy,
            stage_buf,
            b_idx * PQTT_BYTES_PER_BRICK,
            PQTT_BYTES_PER_ROW,
            PQTT_BYTES_PER_IMG,
            bsize_ptr,
            tex3d,
            0usize,
            0usize,
            ((&orig[0usize] as *u64) as usize) as *u8
          )
          b_idx += 1usize
          bz += 1usize
        }
        by += 1usize
      }
      bx += 1usize
    }
  } else {
    let b_raw: *u8 = (brick_coords_xyz as usize) as *u8
    let mut b: usize = 0usize
    while b < n_bricks {
      let ox: usize = (pqtt_read_i32_at(b_raw, b * 3usize + 0usize) as usize) * 8usize
      let oy: usize = (pqtt_read_i32_at(b_raw, b * 3usize + 1usize) as usize) * 8usize
      let oz: usize = (pqtt_read_i32_at(b_raw, b * 3usize + 2usize) as usize) * 8usize
      let orig: [u64; 3] = [ox as u64, oy as u64, oz as u64]
      pqtt_oms_blit_copy(
        blit,
        sel_blit_copy,
        stage_buf,
        b * PQTT_BYTES_PER_BRICK,
        PQTT_BYTES_PER_ROW,
        PQTT_BYTES_PER_IMG,
        bsize_ptr,
        tex3d,
        0usize,
        0usize,
        ((&orig[0usize] as *u64) as usize) as *u8
      )
      b += 1usize
    }
  }
  pqtt_oms_0_v(blit, pqtt_read_ptr(st, PQTT_W_SEL_END_ENC))

  if n_queries > 0usize {
    let hw_f32: u64 = pqtt_read_u64(st, PQTT_W_HW_F32_FILTER)
    let pso: *u8 = if filter_mode == 0i32 {
      pqtt_read_ptr(st, PQTT_W_PSO_NEAR)
    } else if filter_mode == 2i32 {
      pqtt_read_ptr(st, PQTT_W_PSO_TRILIN_SW)
    } else if hw_f32 != 0u64 {
      pqtt_read_ptr(st, PQTT_W_PSO_TRILIN_HW)
    } else {
      pqtt_read_ptr(st, PQTT_W_PSO_TRILIN_SW)
    }

    let params: [u32; 4] = [n_queries as u32, side as u32, side as u32, side as u32]
    let enc: *u8 = pqtt_oms_0(cmd, pqtt_read_ptr(st, PQTT_W_SEL_COMP_ENC))
    if pqtt_is_null(enc) {
      objc_autoreleasePoolPop(inner_pool)
      pqtt_unlock(st)
      objc_autoreleasePoolPop(outer_pool)
      return -12i32
    }

    let sel_set_buf: *u8 = pqtt_read_ptr(st, PQTT_W_SEL_SET_BUF)
    pqtt_oms_1p_v(enc, pqtt_read_ptr(st, PQTT_W_SEL_SET_PSO), pso)
    pqtt_oms_pu_v(enc, pqtt_read_ptr(st, PQTT_W_SEL_SET_TEX), tex3d, 0usize)
    pqtt_oms_p2u_v(enc, sel_set_buf, coords_buf, 0usize, 0usize)
    pqtt_oms_p2u_v(enc, sel_set_buf, out_buf, 0usize, 1usize)
    pqtt_oms_p2u_v(
      enc,
      pqtt_read_ptr(st, PQTT_W_SEL_SET_BYTES),
      ((&params[0usize] as *u32) as usize) as *u8,
      16usize,
      2usize
    )

    let mut tg_w: usize = pqtt_oms_0_u64(pso, pqtt_read_ptr(st, PQTT_W_SEL_TEW)) as usize
    if tg_w == 0usize {
      tg_w = 32usize
    }
    if tg_w > 256usize {
      tg_w = 256usize
    }
    let grid: [u64; 3] = [n_queries as u64, 1u64, 1u64]
    let tgsz: [u64; 3] = [tg_w as u64, 1u64, 1u64]
    pqtt_oms_2p_v(
      enc,
      pqtt_read_ptr(st, PQTT_W_SEL_DISPATCH),
      ((&grid[0usize] as *u64) as usize) as *u8,
      ((&tgsz[0usize] as *u64) as usize) as *u8
    )
    pqtt_oms_0_v(enc, pqtt_read_ptr(st, PQTT_W_SEL_END_ENC))
  }

  pqtt_oms_0_v(cmd, pqtt_read_ptr(st, PQTT_W_SEL_COMMIT))
  pqtt_oms_0_v(cmd, pqtt_read_ptr(st, PQTT_W_SEL_WAIT))
  if pqtt_oms_0_u64(cmd, pqtt_read_ptr(st, PQTT_W_SEL_STATUS)) != PQTT_CB_COMPLETED {
    status = -13i32
  }
  objc_autoreleasePoolPop(inner_pool)

  if status == 0i32 {
    pqtt_write_u64(st, sbase + PQTT_SF_INIT, 1u64)
    pqtt_write_u64(st, sbase + PQTT_SF_VER, snap_ver_slot[0usize])
    if n_queries > 0usize {
      let out_ptr: *u8 = pqtt_oms_0(out_buf, sel_contents)
      let _ = memcpy((out_rgba as usize) as *u8, out_ptr, query_bytes)
    }
  }
  pqtt_unlock(st)
  objc_autoreleasePoolPop(outer_pool)
  status
}
