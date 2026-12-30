#![no_prelude]
// Pure safe Phase native Apple Silicon Metal 4 Adaptive-SB runtime.
// Replaces runtime/phase_sb.m (462 lines of Objective-C) with 0 unsafe blocks,
// 0 unproven contracts, 0 C stdio, 0 phase_rt.c deps, and 0 ObjC files.
//
// Exports all 7 C ABI symbols from runtime/phase_sb.h:
//   - phase_sb_gpu_available
//   - phase_sb_gpu_shutdown
//   - phase_sb_gpu_run_dsb
//   - phase_sb_gpu_run_bsb_i8
//   - phase_sb_gpu_solve_qubo_ex
//   - phase_sb_gpu_solve_qubo
//   - phase_sb_gpu_replan_tactical
//
// Link on macOS arm64 with:
//   -framework Metal -framework Foundation -lobjc
//   -Wl,-alias,_objc_msgSend,_psb_oms_0
//   -Wl,-alias,_objc_msgSend,_psb_oms_0_v
//   -Wl,-alias,_objc_msgSend,_psb_oms_0_u64
//   -Wl,-alias,_objc_msgSend,_psb_oms_0_f64
//   -Wl,-alias,_objc_msgSend,_psb_oms_1p
//   -Wl,-alias,_objc_msgSend,_psb_oms_1p_v
//   -Wl,-alias,_objc_msgSend,_psb_oms_1p_u8
//   -Wl,-alias,_objc_msgSend,_psb_oms_1i64_v
//   -Wl,-alias,_objc_msgSend,_psb_oms_1u8_v
//   -Wl,-alias,_objc_msgSend,_psb_oms_2u
//   -Wl,-alias,_objc_msgSend,_psb_oms_2p
//   -Wl,-alias,_objc_msgSend,_psb_oms_2p_v
//   -Wl,-alias,_objc_msgSend,_psb_oms_3p
//   -Wl,-alias,_objc_msgSend,_psb_oms_p2u
//   -Wl,-alias,_objc_msgSend,_psb_oms_p2u_v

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

  fn psb_oms_0(obj: *u8, sel: *u8) -> *u8;
  fn psb_oms_0_v(obj: *u8, sel: *u8);
  fn psb_oms_0_u64(obj: *u8, sel: *u8) -> u64;
  fn psb_oms_0_f64(obj: *u8, sel: *u8) -> f64;
  fn psb_oms_1p(obj: *u8, sel: *u8, a0: *u8) -> *u8;
  fn psb_oms_1p_v(obj: *u8, sel: *u8, a0: *u8);
  fn psb_oms_1p_u8(obj: *u8, sel: *u8, a0: *u8) -> u8;
  fn psb_oms_1i64_v(obj: *u8, sel: *u8, a0: i64);
  fn psb_oms_1u8_v(obj: *u8, sel: *u8, a0: u8);
  fn psb_oms_2u(obj: *u8, sel: *u8, a0: usize, a1: usize) -> *u8;
  fn psb_oms_2p(obj: *u8, sel: *u8, a0: *u8, a1: *u8) -> *u8;
  fn psb_oms_2p_v(obj: *u8, sel: *u8, a0: *u8, a1: *u8);
  fn psb_oms_3p(obj: *u8, sel: *u8, a0: *u8, a1: *u8, a2: *u8) -> *u8;
  fn psb_oms_p2u(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize) -> *u8;
  fn psb_oms_p2u_v(obj: *u8, sel: *u8, a0: *u8, a1: usize, a2: usize);

  // CPU Adaptive-SB helpers from runtime/phase_sb.c
  fn phase_sb_cpu_set_last_backend(backend: i32);
  fn phase_sb_cpu_alloc128(bytes: usize) -> *u8;
  fn phase_sb_cpu_free(ptr: *u8, bytes: usize);
  fn phase_sb_cpu_analyze_qubo(
    q_mat: *f32,
    n: usize,
    j_sym_out: *mut f32,
    h_pad_out: *mut f32,
    inv_out: *mut u8
  ) -> i32;
  fn phase_sb_cpu_pack_j_planes(
    j_sym: *f32,
    n: usize,
    p_planes: usize,
    j_planes_out: *mut u32,
    j_scale_out: *mut f32
  ) -> i32;
  fn phase_sb_cpu_pack_j_i8(
    j_sym: *f32,
    n: usize,
    j_i8_out: *mut i8,
    j_i8_scale_out: *mut f32
  ) -> i32;
  fn phase_sb_cpu_solve_qubo_ex(
    q_mat: *f32,
    out_bits: *mut i32,
    n: usize,
    n_steps: usize,
    n_replicas: usize,
    p_planes: usize,
    mode: i32,
    seed: u64
  ) -> f64;
  fn phase_sb_cpu_replan_tactical(
    gi_squad: *f32,
    out_stances: *mut i32,
    num_squads: usize,
    n_steps: usize,
    frame_id: u64,
    seed: u64
  ) -> f64;
}

// ============================================================================
// Constants & Process-Wide State Layout (anchored on NSProcessInfo via NSValue)
// ============================================================================

const PSB_BACKEND_NONE: i32 = -1i32
const PSB_BACKEND_GPU_DSB: i32 = 2i32
const PSB_BACKEND_GPU_BSB_I8: i32 = 3i32

const PSB_MIN_PLANES: usize = 2usize
const PSB_MAX_PLANES: usize = 8usize
const PSB_CPU_MAX_N: usize = 4096usize
const PSB_GPU_MAX_N: usize = 512usize
const PSB_MAX_REPLICAS: usize = 16384usize
const PSB_MAX_STEPS: usize = 16777216usize

// macOS Darwin SDK constants (verified against Xcode Metal/Foundation headers)
const PSB_ASSOC_KEY: usize = 5784965884359464012usize // "PHSBMETL" unique tag
const PSB_OBJC_ASSOCIATION_RETAIN: usize = 769usize // 0x301
const PSB_NSUTF8_ENCODING: usize = 4usize
const PSB_STORAGE_SHARED: usize = 0usize
const PSB_CB_COMPLETED: u64 = 4u64
const PSB_MATH_MODE_SAFE: i64 = 0i64
const PSB_DISPATCH_FOREVER: u64 = 18446744073709551615u64
const PSB_QNAN_U64: u64 = 9221120237041090560u64 // 0x7FF8000000000000

// State array word indices (each slot is 8 bytes = u64)
const PSB_W_SEM: usize = 0usize
const PSB_W_DEV: usize = 1usize
const PSB_W_QUEUE: usize = 2usize
const PSB_W_PSO_DSB: usize = 3usize
const PSB_W_PSO_DSB2R: usize = 4usize
const PSB_W_PSO_BSB_I8: usize = 5usize

// Cached Objective-C selectors (populated once during state init)
const PSB_W_SEL_NEW_QUEUE: usize = 6usize
const PSB_W_SEL_CMD_BUF: usize = 7usize
const PSB_W_SEL_COMP_ENC: usize = 8usize
const PSB_W_SEL_SET_PSO: usize = 9usize
const PSB_W_SEL_SET_BUF: usize = 10usize
const PSB_W_SEL_SET_BYTES: usize = 11usize
const PSB_W_SEL_DISPATCH_TG: usize = 12usize
const PSB_W_SEL_END_ENC: usize = 13usize
const PSB_W_SEL_COMMIT: usize = 14usize
const PSB_W_SEL_WAIT: usize = 15usize
const PSB_W_SEL_STATUS: usize = 16usize
const PSB_W_SEL_GPU_START: usize = 17usize
const PSB_W_SEL_GPU_END: usize = 18usize
const PSB_W_SEL_CONTENTS: usize = 19usize
const PSB_W_SEL_NEW_BUF_BYTES: usize = 20usize
const PSB_W_SEL_NEW_BUF_LEN: usize = 21usize
const PSB_W_SEL_RETAIN: usize = 22usize
const PSB_W_SEL_RELEASE: usize = 23usize
const PSB_W_SEL_NEW_LIB: usize = 24usize
const PSB_W_SEL_NEW_FN: usize = 25usize
const PSB_W_SEL_NEW_PSO: usize = 26usize
const PSB_W_SEL_ALLOC: usize = 27usize
const PSB_W_SEL_INIT: usize = 28usize
const PSB_W_SEL_INIT_BYTES: usize = 29usize
const PSB_W_SEL_RESPONDS: usize = 30usize
const PSB_W_SEL_SET_MATH_MODE: usize = 31usize
const PSB_W_SEL_SET_FAST_MATH: usize = 32usize

const PSB_STATE_WORDS: usize = 36usize

// ============================================================================
// Pure Safe Low-Level Helpers (0 unsafe, 0 phase_rt.c deps)
// ============================================================================

fn psb_null() -> *u8 {
  0usize as *u8
}

fn psb_is_null(p: *u8) -> bool {
  (p as usize) == 0usize
}

fn psb_nan_f64() -> f64 {
  let bits: [u64; 1] = [PSB_QNAN_U64; 1]
  let mut out: [f64; 1] = [0.0f64; 1]
  let _ = memcpy(
    ((&out[0usize] as *f64) as usize) as *u8,
    ((&bits[0usize] as *u64) as usize) as *u8,
    8usize
  )
  out[0usize]
}

fn psb_f32_to_u32(x: f32) -> u32 {
  let inp: [f32; 1] = [x; 1]
  let mut out: [u32; 1] = [0u32; 1]
  let _ = memcpy(
    ((&out[0usize] as *u32) as usize) as *u8,
    ((&inp[0usize] as *f32) as usize) as *u8,
    4usize
  )
  out[0usize]
}

fn psb_u32_to_f32(b: u32) -> f32 {
  let inp: [u32; 1] = [b; 1]
  let mut out: [f32; 1] = [0.0f32; 1]
  let _ = memcpy(
    ((&out[0usize] as *f32) as usize) as *u8,
    ((&inp[0usize] as *u32) as usize) as *u8,
    4usize
  )
  out[0usize]
}

fn psb_is_finite_f32(x: f32) -> bool {
  let bits: u32 = psb_f32_to_u32(x)
  (bits & 0x7F800000u32) != 0x7F800000u32
}

fn psb_read_u64(base: *u8, word_idx: usize) -> u64 {
  let mut out: [u64; 1] = [0u64; 1]
  let src: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(((&out[0usize] as *u64) as usize) as *u8, src, 8usize)
  out[0usize]
}

fn psb_write_u64(base: *u8, word_idx: usize, val: u64) {
  let src: [u64; 1] = [val; 1]
  let dst: *u8 = ((base as usize) + word_idx * 8usize) as *u8
  let _ = memcpy(dst, ((&src[0usize] as *u64) as usize) as *u8, 8usize)
}

fn psb_read_ptr(base: *u8, word_idx: usize) -> *u8 {
  (psb_read_u64(base, word_idx) as usize) as *u8
}

fn psb_write_ptr(base: *u8, word_idx: usize, p: *u8) {
  psb_write_u64(base, word_idx, (p as usize) as u64)
}

fn psb_read_f32_at(base: *u8, idx: usize) -> f32 {
  let mut out: [f32; 1] = [0.0f32; 1]
  let src: *u8 = ((base as usize) + idx * 4usize) as *u8
  let _ = memcpy(((&out[0usize] as *f32) as usize) as *u8, src, 4usize)
  out[0usize]
}

fn psb_read_u32_at(base: *u8, idx: usize) -> u32 {
  let mut out: [u32; 1] = [0u32; 1]
  let src: *u8 = ((base as usize) + idx * 4usize) as *u8
  let _ = memcpy(((&out[0usize] as *u32) as usize) as *u8, src, 4usize)
  out[0usize]
}

fn psb_write_i32_at(base: *u8, idx: usize, val: i32) {
  let src: [i32; 1] = [val; 1]
  let dst: *u8 = ((base as usize) + idx * 4usize) as *u8
  let _ = memcpy(dst, ((&src[0usize] as *i32) as usize) as *u8, 4usize)
}

fn psb_write_f64(dst: *mut f64, val: f64) {
  let dst_u: usize = dst as usize
  if dst_u != 0usize {
    let src: [f64; 1] = [val; 1]
    let _ = memcpy(dst_u as *u8, ((&src[0usize] as *f64) as usize) as *u8, 8usize)
  }
}

fn psb_cstr(dst: &mut [u8], s: str) -> *u8 {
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
  psb_null()
}

fn psb_cls(name: str) -> *u8 {
  let mut b: [u8; 64] = [0u8; 64]
  objc_getClass(psb_cstr(&mut b, name))
}

fn psb_sel(name: str) -> *u8 {
  let mut b: [u8; 96] = [0u8; 96]
  sel_registerName(psb_cstr(&mut b, name))
}

fn psb_retain(st: *u8, obj: *u8) {
  if !psb_is_null(obj) {
    let _ = psb_oms_0(obj, psb_read_ptr(st, PSB_W_SEL_RETAIN))
  }
}

fn psb_release(st: *u8, obj: *u8) {
  if !psb_is_null(obj) {
    psb_oms_0_v(obj, psb_read_ptr(st, PSB_W_SEL_RELEASE))
  }
}

fn psb_lock(st: *u8) {
  let sem: *u8 = psb_read_ptr(st, PSB_W_SEM)
  if !psb_is_null(sem) {
    let _ = dispatch_semaphore_wait(sem, PSB_DISPATCH_FOREVER)
  }
}

fn psb_unlock(st: *u8) {
  let sem: *u8 = psb_read_ptr(st, PSB_W_SEM)
  if !psb_is_null(sem) {
    let _ = dispatch_semaphore_signal(sem)
  }
}

fn psb_append_str(dst: *u8, off: usize, s: str) -> usize {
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
// Embedded Byte-Exact Copy of runtime/phase_sb.metal
// ============================================================================

fn psb_msl_part0() -> str {
  "#include <metal_stdlib>\nusing namespace metal;\n\nstruct PhaseSbParams {\n    uint N;\n    uint W;\n    uint P; /* bit-planes for dSB, or K4 for bSB-INT8 */\n    uint n_steps;\n    uint n_replicas;\n    uint seed_lo;\n    uint seed_hi;\n    float a0;\n    float c0;\n    float dt;\n    float j_scale;\n    float damp;\n    float x_bias;\n    float x_amp;\n};\n\nstatic inline float phase_sb_det_init_u(uint seed_mix, uint replica, uint spin, uint salt) {\n    uint x = seed_mix ^ (replica * 0x9E3779B9u) ^ (spin * 0x85EBCA6Bu) ^ salt;\n    x ^= x >> 16;\n    x *= 0x7FEB352Du;\n    x ^= x >> 15;\n    x *= 0x846CA68Bu;\n    x ^= x >> 16;\n    return float(x & 0x00FFFFFFu) * (2.0f / 16777216.0f) - 1.0f;\n}\n\nstatic inline float phase_sb_safe_f32(float v) {\n    return isfinite(v) ? v : 0.0f;\n}\n\nstatic inline void phase_sb_clamp_xy(thread float &x, thread float &y) {\n    if (!isfinite(x) || !isfinite(y)) {\n        x = 0.0f;\n        y = 0.0f;\n    } else if (x > 1.0f) {\n        x = 1.0f;\n        y = 0.0f;\n    } else if (x < -1.0f) {\n        x = -1.0f;\n        y = 0.0f;\n    }\n}\n\nstatic inline char phase_sb_quant_x_i8(float x) {\n    float sx = isfinite(x) ? clamp(x, -1.0f, 1.0f) : 0.0f;\n    return char(clamp(int(rint(sx * 127.0f)), -127, 127));\n}\n\n"
}

fn psb_msl_part1() -> str {
  "kernel void phase_msl_dsb_qubo(\n    device const uint *j_planes [[buffer(0)]],\n    device const float *h_pad [[buffer(1)]],\n    device uint *out_spins [[buffer(2)]],\n    constant PhaseSbParams &p [[buffer(3)]],\n    uint tgid [[threadgroup_position_in_grid]],\n    uint tid [[thread_index_in_threadgroup]],\n    uint simd_lane [[thread_index_in_simdgroup]],\n    uint simd_gid [[simdgroup_index_in_threadgroup]]\n) {\n    if (p.N == 0u || p.N > 512u || p.W == 0u || p.W > 16u || p.P < 2u || p.P > 8u) return;\n    const uint r_base = tgid * 4u;\n    if (r_base >= p.n_replicas) return;\n    threadgroup uint s_bits[4][16];\n\n    const uint seed_mix = p.seed_lo ^ p.seed_hi;\n    const uint i0 = tid;\n    const uint i1 = tid + 256u;\n    const bool a0_valid = (i0 < p.N);\n    const bool a1_valid = (i1 < p.N);\n    const float h0 = a0_valid ? phase_sb_safe_f32(h_pad[i0]) : 0.0f;\n    const float h1 = a1_valid ? phase_sb_safe_f32(h_pad[i1]) : 0.0f;\n\n    float x0[4], y0[4], x1[4], y1[4];\n    for (uint r = 0u; r < 4u; ++r) {\n        uint rep = r_base + r;\n        bool rv = (rep < p.n_replicas);\n        x0[r] = (rv && a0_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i0, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y0[r] = (rv && a0_valid) ? (phase_sb_det_init_u(seed_mix, rep, i0, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        x1[r] = (rv && a1_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i1, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y1[r] = (rv && a1_valid) ? (phase_sb_det_init_u(seed_mix, rep, i1, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        uint w0 = uint(simd_vote::vote_t(simd_ballot(rv && a0_valid && (x0[r] >= 0.0f))));\n        uint w1 = uint(simd_vote::vote_t(simd_ballot(rv && a1_valid && (x1[r] >= 0.0f))));\n        if (simd_lane == 0u) {\n            if (simd_gid < p.W) s_bits[r][simd_gid] = w0;\n            if (8u + simd_gid < p.W) s_bits[r][8u + simd_gid] = w1;\n        }\n    }\n    threadgroup_barrier(mem_flags::mem_threadgroup);\n\n    const uint W = p.W;\n    const uint P = p.P;\n    const int N_pad = int(W * 32u);\n    const float c0_dt = p.c0 * p.dt;\n    const float a0_dt = p.a0 * p.dt;\n    const float damp = p.damp;\n    const float inv_steps = (p.n_steps > 1u) ? (1.0f / float(p.n_steps - 1u)) : 1.0f;\n    const uint rb0 = simd_gid;\n    const uint rb1 = 8u + simd_gid;\n\n    for (uint step = 0u; step < p.n_steps; ++step) {\n        const float a_t = (p.n_steps > 1u) ? (p.a0 * (float(step) * inv_steps)) : p.a0;\n        const float neg_da_dt = -(p.a0 - a_t) * p.dt;\n\n        int base_acc0 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[0][simd_lane]) : 0u));\n        int base_acc1 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[1][simd_lane]) : 0u));\n        int base_acc2 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[2][simd_lane]) : 0u));\n        int base_acc3 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[3][simd_lane]) : 0u));\n\n        if (a0_valid) {\n            int acc0 = base_acc0, acc1 = base_acc1, acc2 = base_acc2, acc3 = base_acc3;\n            for (uint pl = 0u; pl < P; ++pl) {\n                const uint base_off = (rb0 * P + pl) * W * 32u + simd_lane;\n                uint xs0 = 0u, xs1 = 0u, xs2 = 0u, xs3 = 0u;\n                for (uint w = 0u; w < W; ++w) {\n                    uint jw = j_planes[base_off + w * 32u];\n                    xs0 += popcount(~(jw ^ s_bits[0][w]));\n                    xs1 += popcount(~(jw ^ s_bits[1][w]));\n                    xs2 += popcount(~(jw ^ s_bits[2][w]));\n                    xs3 += popcount(~(jw ^ s_bits[3][w]));\n                }\n                int t0 = int(xs0 << pl), t1 = int(xs1 << pl), t2 = int(xs2 << pl), t3 = int(xs3 << pl);\n                if (pl + 1u == P) {\n                    acc0 -= t0; acc1 -= t1; acc2 -= t2; acc3 -= t3;\n                } else {\n                    acc0 += t0; acc1 += t1; acc2 += t2; acc3 += t3;\n                }\n            }\n            int accs[4] = { acc0, acc1, acc2, acc3 };\n            for (uint r = 0u; r < 4u; ++r) {\n                float f = fma(float(accs[r]), p.j_scale, h0);\n                y0[r] = fma(f, c0_dt, fma(x0[r], neg_da_dt, y0[r] * damp));\n                x0[r] = fma(y0[r], a0_dt, x0[r]);\n                phase_sb_clamp_xy(x0[r], y0[r]);\n            }\n        }\n\n        if (a1_valid) {\n            int acc0 = base_acc0, acc1 = base_acc1, acc2 = base_acc2, acc3 = base_acc3;\n            for (uint pl = 0u; pl < P; ++pl) {\n                const uint base_off = (rb1 * P + pl) * W * 32u + simd_lane;\n                uint xs0 = 0u, xs1 = 0u, xs2 = 0u, xs3 = 0u;\n                for (uint w = 0u; w < W; ++w) {\n                    uint jw = j_planes[base_off + w * 32u];\n                    xs0 += popcount(~(jw ^ s_bits[0][w]));\n                    xs1 += popcount(~(jw ^ s_bits[1][w]));\n                    xs2 += popcount(~(jw ^ s_bits[2][w]));\n                    xs3 += popcount(~(jw ^ s_bits[3][w]));\n                }\n                int t0 = int(xs0 << pl), t1 = int(xs1 << pl), t2 = int(xs2 << pl), t3 = int(xs3 << pl);\n                if (pl + 1u == P) {\n                    acc0 -= t0; acc1 -= t1; acc2 -= t2; acc3 -= t3;\n                } else {\n                    acc0 += t0; acc1 += t1; acc2 += t2; acc3 += t3;\n                }\n            }\n            int accs[4] = { acc0, acc1, acc2, acc3 };\n            for (uint r = 0u; r < 4u; ++r) {\n                float f = fma(float(accs[r]), p.j_scale, h1);\n                y1[r] = fma(f, c0_dt, fma(x1[r], neg_da_dt, y1[r] * damp));\n                x1[r] = fma(y1[r], a0_dt, x1[r]);\n                phase_sb_clamp_xy(x1[r], y1[r]);\n            }\n        }\n\n        uint nw0[4], nw1[4];\n        for (uint r = 0u; r < 4u; ++r) {\n            bool rv = (r_base + r < p.n_replicas);\n            nw0[r] = uint(simd_vote::vote_t(simd_ballot(rv && a0_valid && (x0[r] >= 0.0f))));\n            nw1[r] = uint(simd_vote::vote_t(simd_ballot(rv && a1_valid && (x1[r] >= 0.0f))));\n        }\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n        if (simd_lane == 0u) {\n            for (uint r = 0u; r < 4u; ++r) {\n                if (simd_gid < W) s_bits[r][simd_gid] = nw0[r];\n                if (8u + simd_gid < W) s_bits[r][8u + simd_gid] = nw1[r];\n            }\n        }\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n    }\n\n    if (tid < W) {\n        for (uint r = 0u; r < 4u; ++r) {\n            uint rep = r_base + r;\n            if (rep < p.n_replicas) {\n                out_spins[rep * W + tid] = s_bits[r][tid];\n            }\n        }\n    }\n}\n\n"
}

fn psb_msl_part2() -> str {
  "kernel void phase_msl_dsb_qubo_2r(\n    device const uint *j_planes [[buffer(0)]],\n    device const float *h_pad [[buffer(1)]],\n    device uint *out_spins [[buffer(2)]],\n    constant PhaseSbParams &p [[buffer(3)]],\n    uint tgid [[threadgroup_position_in_grid]],\n    uint tid [[thread_index_in_threadgroup]],\n    uint simd_lane [[thread_index_in_simdgroup]],\n    uint simd_gid [[simdgroup_index_in_threadgroup]]\n) {\n    if (p.N == 0u || p.N > 512u || p.W == 0u || p.W > 16u || p.P < 2u || p.P > 8u) return;\n    const uint r_base = tgid * 2u;\n    if (r_base >= p.n_replicas) return;\n    threadgroup uint s_bits[2][16];\n\n    const uint seed_mix = p.seed_lo ^ p.seed_hi;\n    const uint i0 = tid;\n    const uint i1 = tid + 256u;\n    const bool a0_valid = (i0 < p.N);\n    const bool a1_valid = (i1 < p.N);\n    const float h0 = a0_valid ? phase_sb_safe_f32(h_pad[i0]) : 0.0f;\n    const float h1 = a1_valid ? phase_sb_safe_f32(h_pad[i1]) : 0.0f;\n\n    float x0[2], y0[2], x1[2], y1[2];\n    for (uint r = 0u; r < 2u; ++r) {\n        uint rep = r_base + r;\n        bool rv = (rep < p.n_replicas);\n        x0[r] = (rv && a0_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i0, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y0[r] = (rv && a0_valid) ? (phase_sb_det_init_u(seed_mix, rep, i0, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        x1[r] = (rv && a1_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i1, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y1[r] = (rv && a1_valid) ? (phase_sb_det_init_u(seed_mix, rep, i1, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        uint w0 = uint(simd_vote::vote_t(simd_ballot(rv && a0_valid && (x0[r] >= 0.0f))));\n        uint w1 = uint(simd_vote::vote_t(simd_ballot(rv && a1_valid && (x1[r] >= 0.0f))));\n        if (simd_lane == 0u) {\n            if (simd_gid < p.W) s_bits[r][simd_gid] = w0;\n            if (8u + simd_gid < p.W) s_bits[r][8u + simd_gid] = w1;\n        }\n    }\n    threadgroup_barrier(mem_flags::mem_threadgroup);\n\n    const uint W = p.W;\n    const uint P = p.P;\n    const int N_pad = int(W * 32u);\n    const float c0_dt = p.c0 * p.dt;\n    const float a0_dt = p.a0 * p.dt;\n    const float damp = p.damp;\n    const float inv_steps = (p.n_steps > 1u) ? (1.0f / float(p.n_steps - 1u)) : 1.0f;\n    const uint rb0 = simd_gid;\n    const uint rb1 = 8u + simd_gid;\n\n    for (uint step = 0u; step < p.n_steps; ++step) {\n        const float a_t = (p.n_steps > 1u) ? (p.a0 * (float(step) * inv_steps)) : p.a0;\n        const float neg_da_dt = -(p.a0 - a_t) * p.dt;\n\n        int base_acc0 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[0][simd_lane]) : 0u));\n        int base_acc1 = N_pad - int(simd_sum((simd_lane < W) ? popcount(s_bits[1][simd_lane]) : 0u));\n\n        if (a0_valid) {\n            int acc0 = base_acc0, acc1 = base_acc1;\n            for (uint pl = 0u; pl < P; ++pl) {\n                const uint base_off = (rb0 * P + pl) * W * 32u + simd_lane;\n                uint xs0 = 0u, xs1 = 0u;\n                for (uint w = 0u; w < W; ++w) {\n                    uint jw = j_planes[base_off + w * 32u];\n                    xs0 += popcount(~(jw ^ s_bits[0][w]));\n                    xs1 += popcount(~(jw ^ s_bits[1][w]));\n                }\n                int t0 = int(xs0 << pl), t1 = int(xs1 << pl);\n                if (pl + 1u == P) { acc0 -= t0; acc1 -= t1; } else { acc0 += t0; acc1 += t1; }\n            }\n            int accs[2] = { acc0, acc1 };\n            for (uint r = 0u; r < 2u; ++r) {\n                float f = fma(float(accs[r]), p.j_scale, h0);\n                y0[r] = fma(f, c0_dt, fma(x0[r], neg_da_dt, y0[r] * damp));\n                x0[r] = fma(y0[r], a0_dt, x0[r]);\n                phase_sb_clamp_xy(x0[r], y0[r]);\n            }\n        }\n\n        if (a1_valid) {\n            int acc0 = base_acc0, acc1 = base_acc1;\n            for (uint pl = 0u; pl < P; ++pl) {\n                const uint base_off = (rb1 * P + pl) * W * 32u + simd_lane;\n                uint xs0 = 0u, xs1 = 0u;\n                for (uint w = 0u; w < W; ++w) {\n                    uint jw = j_planes[base_off + w * 32u];\n                    xs0 += popcount(~(jw ^ s_bits[0][w]));\n                    xs1 += popcount(~(jw ^ s_bits[1][w]));\n                }\n                int t0 = int(xs0 << pl), t1 = int(xs1 << pl);\n                if (pl + 1u == P) { acc0 -= t0; acc1 -= t1; } else { acc0 += t0; acc1 += t1; }\n            }\n            int accs[2] = { acc0, acc1 };\n            for (uint r = 0u; r < 2u; ++r) {\n                float f = fma(float(accs[r]), p.j_scale, h1);\n                y1[r] = fma(f, c0_dt, fma(x1[r], neg_da_dt, y1[r] * damp));\n                x1[r] = fma(y1[r], a0_dt, x1[r]);\n                phase_sb_clamp_xy(x1[r], y1[r]);\n            }\n        }\n\n        uint nw0[2], nw1[2];\n        for (uint r = 0u; r < 2u; ++r) {\n            bool rv = (r_base + r < p.n_replicas);\n            nw0[r] = uint(simd_vote::vote_t(simd_ballot(rv && a0_valid && (x0[r] >= 0.0f))));\n            nw1[r] = uint(simd_vote::vote_t(simd_ballot(rv && a1_valid && (x1[r] >= 0.0f))));\n        }\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n        if (simd_lane == 0u) {\n            for (uint r = 0u; r < 2u; ++r) {\n                if (simd_gid < W) s_bits[r][simd_gid] = nw0[r];\n                if (8u + simd_gid < W) s_bits[r][8u + simd_gid] = nw1[r];\n            }\n        }\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n    }\n\n    if (tid < W) {\n        for (uint r = 0u; r < 2u; ++r) {\n            uint rep = r_base + r;\n            if (rep < p.n_replicas) out_spins[rep * W + tid] = s_bits[r][tid];\n        }\n    }\n}\n\n"
}

fn psb_msl_part3() -> str {
  "kernel void phase_msl_bsb_i8_qubo(\n    device const char4 *j_i8_4 [[buffer(0)]],\n    device const float *h_pad [[buffer(1)]],\n    device uint *out_spins [[buffer(2)]],\n    constant PhaseSbParams &p [[buffer(3)]],\n    uint tgid [[threadgroup_position_in_grid]],\n    uint tid [[thread_index_in_threadgroup]],\n    uint simd_lane [[thread_index_in_simdgroup]],\n    uint simd_gid [[simdgroup_index_in_threadgroup]]\n) {\n    if (p.N == 0u || p.N > 512u || p.W == 0u || p.W > 16u || p.P == 0u || p.P > 128u) return;\n    const uint r_base = tgid * 2u;\n    if (r_base >= p.n_replicas) return;\n    threadgroup char x_q[2][512];\n\n    const uint seed_mix = p.seed_lo ^ p.seed_hi;\n    const uint i0 = tid;\n    const uint i1 = tid + 256u;\n    const bool a0_valid = (i0 < p.N);\n    const bool a1_valid = (i1 < p.N);\n    const float h0 = a0_valid ? phase_sb_safe_f32(h_pad[i0]) : 0.0f;\n    const float h1 = a1_valid ? phase_sb_safe_f32(h_pad[i1]) : 0.0f;\n\n    float x0[2], y0[2], x1[2], y1[2];\n    for (uint r = 0u; r < 2u; ++r) {\n        uint rep = r_base + r;\n        bool rv = (rep < p.n_replicas);\n        x0[r] = (rv && a0_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i0, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y0[r] = (rv && a0_valid) ? (phase_sb_det_init_u(seed_mix, rep, i0, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        x1[r] = (rv && a1_valid) ? clamp(p.x_bias + phase_sb_det_init_u(seed_mix, rep, i1, 0x12345678u) * p.x_amp, -1.0f, 1.0f) : 0.0f;\n        y1[r] = (rv && a1_valid) ? (phase_sb_det_init_u(seed_mix, rep, i1, 0x9ABCDEF0u) * 0.1f) : 0.0f;\n        x_q[r][i0] = a0_valid ? phase_sb_quant_x_i8(x0[r]) : char(0);\n        x_q[r][i1] = a1_valid ? phase_sb_quant_x_i8(x1[r]) : char(0);\n    }\n    threadgroup_barrier(mem_flags::mem_threadgroup);\n\n    const uint W = p.W;\n    const uint K4 = p.P;\n    const float c0_dt = p.c0 * p.dt;\n    const float a0_dt = p.a0 * p.dt;\n    const float f_scale = p.j_scale * (1.0f / 127.0f);\n    const float damp = p.damp;\n    const float inv_steps = (p.n_steps > 1u) ? (1.0f / float(p.n_steps - 1u)) : 1.0f;\n    const uint j_base0 = simd_gid * K4 * 32u + simd_lane;\n    const uint j_base1 = (8u + simd_gid) * K4 * 32u + simd_lane;\n\n    for (uint step = 0u; step < p.n_steps; ++step) {\n        const float a_t = (p.n_steps > 1u) ? (p.a0 * (float(step) * inv_steps)) : p.a0;\n        const float neg_da_dt = -(p.a0 - a_t) * p.dt;\n\n        if (a0_valid) {\n            int acc0 = 0, acc1 = 0;\n            for (uint k4 = 0u; k4 < K4; ++k4) {\n                char4 jv = j_i8_4[j_base0 + k4 * 32u];\n                uint b = k4 * 4u;\n                acc0 += int(jv.x) * int(x_q[0][b]) + int(jv.y) * int(x_q[0][b + 1u])\n                      + int(jv.z) * int(x_q[0][b + 2u]) + int(jv.w) * int(x_q[0][b + 3u]);\n                acc1 += int(jv.x) * int(x_q[1][b]) + int(jv.y) * int(x_q[1][b + 1u])\n                      + int(jv.z) * int(x_q[1][b + 2u]) + int(jv.w) * int(x_q[1][b + 3u]);\n            }\n            int accs[2] = { acc0, acc1 };\n            for (uint r = 0u; r < 2u; ++r) {\n                float f = fma(float(accs[r]), f_scale, h0);\n                y0[r] = fma(f, c0_dt, fma(x0[r], neg_da_dt, y0[r] * damp));\n                x0[r] = fma(y0[r], a0_dt, x0[r]);\n                phase_sb_clamp_xy(x0[r], y0[r]);\n            }\n        }\n        if (a1_valid) {\n            int acc0 = 0, acc1 = 0;\n            for (uint k4 = 0u; k4 < K4; ++k4) {\n                char4 jv = j_i8_4[j_base1 + k4 * 32u];\n                uint b = k4 * 4u;\n                acc0 += int(jv.x) * int(x_q[0][b]) + int(jv.y) * int(x_q[0][b + 1u])\n                      + int(jv.z) * int(x_q[0][b + 2u]) + int(jv.w) * int(x_q[0][b + 3u]);\n                acc1 += int(jv.x) * int(x_q[1][b]) + int(jv.y) * int(x_q[1][b + 1u])\n                      + int(jv.z) * int(x_q[1][b + 2u]) + int(jv.w) * int(x_q[1][b + 3u]);\n            }\n            int accs[2] = { acc0, acc1 };\n            for (uint r = 0u; r < 2u; ++r) {\n                float f = fma(float(accs[r]), f_scale, h1);\n                y1[r] = fma(f, c0_dt, fma(x1[r], neg_da_dt, y1[r] * damp));\n                x1[r] = fma(y1[r], a0_dt, x1[r]);\n                phase_sb_clamp_xy(x1[r], y1[r]);\n            }\n        }\n\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n        for (uint r = 0u; r < 2u; ++r) {\n            if (a0_valid) x_q[r][i0] = phase_sb_quant_x_i8(x0[r]);\n            if (a1_valid) x_q[r][i1] = phase_sb_quant_x_i8(x1[r]);\n        }\n        threadgroup_barrier(mem_flags::mem_threadgroup);\n    }\n\n    for (uint r = 0u; r < 2u; ++r) {\n        uint rep = r_base + r;\n        bool rv = (rep < p.n_replicas);\n        uint w0 = uint(simd_vote::vote_t(simd_ballot(rv && a0_valid && (x0[r] >= 0.0f))));\n        uint w1 = uint(simd_vote::vote_t(simd_ballot(rv && a1_valid && (x1[r] >= 0.0f))));\n        if (simd_lane == 0u && rv) {\n            if (simd_gid < W) out_spins[rep * W + simd_gid] = w0;\n            if (8u + simd_gid < W) out_spins[rep * W + 8u + simd_gid] = w1;\n        }\n    }\n}\n"
}

fn psb_make_nsstring_msl(st: *u8) -> *u8 {
  let p0: str = psb_msl_part0()
  let p1: str = psb_msl_part1()
  let p2: str = psb_msl_part2()
  let p3: str = psb_msl_part3()
  let total: usize = p0.len + p1.len + p2.len + p3.len
  let buf: *u8 = calloc(total, 1usize)
  if psb_is_null(buf) {
    return psb_null()
  }
  let o1: usize = psb_append_str(buf, 0usize, p0)
  let o2: usize = psb_append_str(buf, o1, p1)
  let o3: usize = psb_append_str(buf, o2, p2)
  let _o4: usize = psb_append_str(buf, o3, p3)
  let cls_nsstr: *u8 = psb_cls("NSString")
  if psb_is_null(cls_nsstr) {
    free(buf)
    return psb_null()
  }
  let alloc_obj: *u8 = psb_oms_0(cls_nsstr, psb_read_ptr(st, PSB_W_SEL_ALLOC))
  let ns: *u8 = if !psb_is_null(alloc_obj) {
    psb_oms_p2u(alloc_obj, psb_read_ptr(st, PSB_W_SEL_INIT_BYTES), buf, total, PSB_NSUTF8_ENCODING)
  } else {
    psb_null()
  }
  free(buf)
  ns
}

fn psb_make_nsstring_literal(st: *u8, s: str) -> *u8 {
  let mut buf: [u8; 64] = [0u8; 64]
  let n: usize = s.len
  if n >= 64usize {
    return psb_null()
  }
  let mut i: usize = 0usize
  while i < n {
    buf[i] = str_byte(s, i)
    i += 1usize
  }
  let cls_nsstr: *u8 = psb_cls("NSString")
  if psb_is_null(cls_nsstr) {
    return psb_null()
  }
  let alloc_obj: *u8 = psb_oms_0(cls_nsstr, psb_read_ptr(st, PSB_W_SEL_ALLOC))
  if psb_is_null(alloc_obj) {
    return psb_null()
  }
  psb_oms_p2u(
    alloc_obj,
    psb_read_ptr(st, PSB_W_SEL_INIT_BYTES),
    &buf[0usize] as *u8,
    n,
    PSB_NSUTF8_ENCODING
  )
}

// ============================================================================
// Process-Wide State & Context Initialization
// ============================================================================

fn psb_process_info() -> *u8 {
  let cls: *u8 = psb_cls("NSProcessInfo")
  if psb_is_null(cls) {
    return psb_null()
  }
  psb_oms_0(cls, psb_sel("processInfo"))
}

fn psb_state_existing() -> *u8 {
  let pi: *u8 = psb_process_info()
  if psb_is_null(pi) {
    return psb_null()
  }
  let val: *u8 = objc_getAssociatedObject(pi, PSB_ASSOC_KEY as *u8)
  if psb_is_null(val) {
    return psb_null()
  }
  psb_oms_0(val, psb_sel("pointerValue"))
}

fn psb_state_get_or_init() -> *u8 {
  let pi: *u8 = psb_process_info()
  if psb_is_null(pi) {
    return psb_null()
  }
  let sel_ptr: *u8 = psb_sel("pointerValue")
  let existing: *u8 = objc_getAssociatedObject(pi, PSB_ASSOC_KEY as *u8)
  if !psb_is_null(existing) {
    return psb_oms_0(existing, sel_ptr)
  }

  let _ = objc_sync_enter(pi)
  let again: *u8 = objc_getAssociatedObject(pi, PSB_ASSOC_KEY as *u8)
  if !psb_is_null(again) {
    let p: *u8 = psb_oms_0(again, sel_ptr)
    let _ = objc_sync_exit(pi)
    return p
  }

  let st: *u8 = calloc(PSB_STATE_WORDS, 8usize)
  if psb_is_null(st) {
    let _ = objc_sync_exit(pi)
    return psb_null()
  }
  let sem: *u8 = dispatch_semaphore_create(1i64)
  if psb_is_null(sem) {
    free(st)
    let _ = objc_sync_exit(pi)
    return psb_null()
  }

  psb_write_ptr(st, PSB_W_SEM, sem)
  psb_write_ptr(st, PSB_W_SEL_NEW_QUEUE, psb_sel("newCommandQueue"))
  psb_write_ptr(st, PSB_W_SEL_CMD_BUF, psb_sel("commandBuffer"))
  psb_write_ptr(st, PSB_W_SEL_COMP_ENC, psb_sel("computeCommandEncoder"))
  psb_write_ptr(st, PSB_W_SEL_SET_PSO, psb_sel("setComputePipelineState:"))
  psb_write_ptr(st, PSB_W_SEL_SET_BUF, psb_sel("setBuffer:offset:atIndex:"))
  psb_write_ptr(st, PSB_W_SEL_SET_BYTES, psb_sel("setBytes:length:atIndex:"))
  psb_write_ptr(st, PSB_W_SEL_DISPATCH_TG, psb_sel("dispatchThreadgroups:threadsPerThreadgroup:"))
  psb_write_ptr(st, PSB_W_SEL_END_ENC, psb_sel("endEncoding"))
  psb_write_ptr(st, PSB_W_SEL_COMMIT, psb_sel("commit"))
  psb_write_ptr(st, PSB_W_SEL_WAIT, psb_sel("waitUntilCompleted"))
  psb_write_ptr(st, PSB_W_SEL_STATUS, psb_sel("status"))
  psb_write_ptr(st, PSB_W_SEL_GPU_START, psb_sel("GPUStartTime"))
  psb_write_ptr(st, PSB_W_SEL_GPU_END, psb_sel("GPUEndTime"))
  psb_write_ptr(st, PSB_W_SEL_CONTENTS, psb_sel("contents"))
  psb_write_ptr(st, PSB_W_SEL_NEW_BUF_BYTES, psb_sel("newBufferWithBytes:length:options:"))
  psb_write_ptr(st, PSB_W_SEL_NEW_BUF_LEN, psb_sel("newBufferWithLength:options:"))
  psb_write_ptr(st, PSB_W_SEL_RETAIN, psb_sel("retain"))
  psb_write_ptr(st, PSB_W_SEL_RELEASE, psb_sel("release"))
  psb_write_ptr(st, PSB_W_SEL_NEW_LIB, psb_sel("newLibraryWithSource:options:error:"))
  psb_write_ptr(st, PSB_W_SEL_NEW_FN, psb_sel("newFunctionWithName:"))
  psb_write_ptr(st, PSB_W_SEL_NEW_PSO, psb_sel("newComputePipelineStateWithFunction:error:"))
  psb_write_ptr(st, PSB_W_SEL_ALLOC, psb_sel("alloc"))
  psb_write_ptr(st, PSB_W_SEL_INIT, psb_sel("init"))
  psb_write_ptr(st, PSB_W_SEL_INIT_BYTES, psb_sel("initWithBytes:length:encoding:"))
  psb_write_ptr(st, PSB_W_SEL_RESPONDS, psb_sel("respondsToSelector:"))
  psb_write_ptr(st, PSB_W_SEL_SET_MATH_MODE, psb_sel("setMathMode:"))
  psb_write_ptr(st, PSB_W_SEL_SET_FAST_MATH, psb_sel("setFastMathEnabled:"))

  let cls_nsval: *u8 = psb_cls("NSValue")
  let wrapped: *u8 = if !psb_is_null(cls_nsval) {
    psb_oms_1p(cls_nsval, psb_sel("valueWithPointer:"), st)
  } else {
    psb_null()
  }
  if psb_is_null(wrapped) {
    psb_release(st, sem)
    free(st)
    let _ = objc_sync_exit(pi)
    return psb_null()
  }
  objc_setAssociatedObject(pi, PSB_ASSOC_KEY as *u8, wrapped, PSB_OBJC_ASSOCIATION_RETAIN)
  let _ = objc_sync_exit(pi)
  st
}

fn psb_ensure_ctx_locked(st: *u8) -> bool {
  if !psb_is_null(psb_read_ptr(st, PSB_W_DEV)) {
    return true
  }
  let pool: *u8 = objc_autoreleasePoolPush()
  let dev: *u8 = MTLCreateSystemDefaultDevice()
  if psb_is_null(dev) {
    objc_autoreleasePoolPop(pool)
    return false
  }
  let queue: *u8 = psb_oms_0(dev, psb_read_ptr(st, PSB_W_SEL_NEW_QUEUE))
  if psb_is_null(queue) {
    psb_release(st, dev)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let src_str: *u8 = psb_make_nsstring_msl(st)
  if psb_is_null(src_str) {
    psb_release(st, queue)
    psb_release(st, dev)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let cls_opts: *u8 = psb_cls("MTLCompileOptions")
  let opts_alloc: *u8 = if !psb_is_null(cls_opts) {
    psb_oms_0(cls_opts, psb_read_ptr(st, PSB_W_SEL_ALLOC))
  } else {
    psb_null()
  }
  let opts: *u8 = if !psb_is_null(opts_alloc) {
    psb_oms_0(opts_alloc, psb_read_ptr(st, PSB_W_SEL_INIT))
  } else {
    psb_null()
  }
  if !psb_is_null(opts) {
    let sel_math: *u8 = psb_read_ptr(st, PSB_W_SEL_SET_MATH_MODE)
    if psb_oms_1p_u8(opts, psb_read_ptr(st, PSB_W_SEL_RESPONDS), sel_math) != 0u8 {
      psb_oms_1i64_v(opts, sel_math, PSB_MATH_MODE_SAFE)
    } else {
      psb_oms_1u8_v(opts, psb_read_ptr(st, PSB_W_SEL_SET_FAST_MATH), 0u8)
    }
  }

  let mut err_slot: [usize; 1] = [0usize; 1]
  let lib: *u8 = psb_oms_3p(
    dev,
    psb_read_ptr(st, PSB_W_SEL_NEW_LIB),
    src_str,
    opts,
    ((&err_slot[0usize] as *usize) as usize) as *u8
  )
  psb_release(st, src_str)
  psb_release(st, opts)
  if psb_is_null(lib) {
    psb_release(st, queue)
    psb_release(st, dev)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let s_dsb: *u8 = psb_make_nsstring_literal(st, "phase_msl_dsb_qubo")
  let s_dsb2: *u8 = psb_make_nsstring_literal(st, "phase_msl_dsb_qubo_2r")
  let s_bsb8: *u8 = psb_make_nsstring_literal(st, "phase_msl_bsb_i8_qubo")
  let sel_fn: *u8 = psb_read_ptr(st, PSB_W_SEL_NEW_FN)
  let f_dsb: *u8 = if !psb_is_null(s_dsb) { psb_oms_1p(lib, sel_fn, s_dsb) } else { psb_null() }
  let f_dsb2: *u8 = if !psb_is_null(s_dsb2) { psb_oms_1p(lib, sel_fn, s_dsb2) } else { psb_null() }
  let f_bsb8: *u8 = if !psb_is_null(s_bsb8) { psb_oms_1p(lib, sel_fn, s_bsb8) } else { psb_null() }
  psb_release(st, s_dsb)
  psb_release(st, s_dsb2)
  psb_release(st, s_bsb8)
  psb_release(st, lib)
  if psb_is_null(f_dsb) || psb_is_null(f_dsb2) || psb_is_null(f_bsb8) {
    psb_release(st, f_dsb)
    psb_release(st, f_dsb2)
    psb_release(st, f_bsb8)
    psb_release(st, queue)
    psb_release(st, dev)
    objc_autoreleasePoolPop(pool)
    return false
  }

  let sel_pso: *u8 = psb_read_ptr(st, PSB_W_SEL_NEW_PSO)
  err_slot[0usize] = 0usize
  let p_dsb: *u8 = psb_oms_2p(dev, sel_pso, f_dsb, ((&err_slot[0usize] as *usize) as usize) as *u8)
  err_slot[0usize] = 0usize
  let p_dsb2: *u8 = psb_oms_2p(dev, sel_pso, f_dsb2, ((&err_slot[0usize] as *usize) as usize) as *u8)
  err_slot[0usize] = 0usize
  let p_bsb8: *u8 = psb_oms_2p(dev, sel_pso, f_bsb8, ((&err_slot[0usize] as *usize) as usize) as *u8)
  psb_release(st, f_dsb)
  psb_release(st, f_dsb2)
  psb_release(st, f_bsb8)
  if psb_is_null(p_dsb) || psb_is_null(p_dsb2) || psb_is_null(p_bsb8) {
    psb_release(st, p_dsb)
    psb_release(st, p_dsb2)
    psb_release(st, p_bsb8)
    psb_release(st, queue)
    psb_release(st, dev)
    objc_autoreleasePoolPop(pool)
    return false
  }

  psb_write_ptr(st, PSB_W_DEV, dev)
  psb_write_ptr(st, PSB_W_QUEUE, queue)
  psb_write_ptr(st, PSB_W_PSO_DSB, p_dsb)
  psb_write_ptr(st, PSB_W_PSO_DSB2R, p_dsb2)
  psb_write_ptr(st, PSB_W_PSO_BSB_I8, p_bsb8)
  objc_autoreleasePoolPop(pool)
  true
}

fn psb_validate_floats(
  h_pad: *f32,
  n: usize,
  a0: f32,
  c0: f32,
  dt: f32,
  j_scale: f32,
  damp: f32,
  x_bias: f32,
  x_amp: f32
) -> i32 {
  if !psb_is_finite_f32(a0) || !psb_is_finite_f32(c0) || !psb_is_finite_f32(dt)
    || !psb_is_finite_f32(j_scale) || !psb_is_finite_f32(damp)
    || !psb_is_finite_f32(x_bias) || !psb_is_finite_f32(x_amp)
  {
    return -4i32
  }
  if a0 < 0.0f32 || c0 < 0.0f32 || dt <= 0.0f32 || j_scale < 0.0f32 || damp < 0.0f32 || x_amp < 0.0f32 {
    return -2i32
  }
  let h_raw: *u8 = (h_pad as usize) as *u8
  let mut i: usize = 0usize
  while i < n {
    if !psb_is_finite_f32(psb_read_f32_at(h_raw, i)) {
      return -4i32
    }
    i += 1usize
  }
  0i32
}

fn psb_dispatch_kernel(
  st: *u8,
  dev: *u8,
  q: *u8,
  pso: *u8,
  j_ptr: *u8,
  j_bytes: usize,
  h_ptr: *u8,
  h_bytes: usize,
  out_ptr: *u8,
  out_bytes: usize,
  n_u32: u32,
  w_u32: u32,
  p_or_k4_u32: u32,
  n_steps_u32: u32,
  n_replicas_u32: u32,
  seed: u64,
  a0: f32,
  c0: f32,
  dt: f32,
  j_scale: f32,
  damp: f32,
  x_bias: f32,
  x_amp: f32,
  n_tgs: usize,
  gpu_ms_out: *mut f64
) -> i32 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let sel_buf_b: *u8 = psb_read_ptr(st, PSB_W_SEL_NEW_BUF_BYTES)
  let sel_buf_l: *u8 = psb_read_ptr(st, PSB_W_SEL_NEW_BUF_LEN)
  let b_j: *u8 = psb_oms_p2u(dev, sel_buf_b, j_ptr, j_bytes, PSB_STORAGE_SHARED)
  let b_h: *u8 = psb_oms_p2u(dev, sel_buf_b, h_ptr, h_bytes, PSB_STORAGE_SHARED)
  let b_out: *u8 = psb_oms_2u(dev, sel_buf_l, out_bytes, PSB_STORAGE_SHARED)
  if psb_is_null(b_j) || psb_is_null(b_h) || psb_is_null(b_out) {
    psb_release(st, b_j)
    psb_release(st, b_h)
    psb_release(st, b_out)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  let params: [u32; 14] = [
    n_u32,
    w_u32,
    p_or_k4_u32,
    n_steps_u32,
    n_replicas_u32,
    (seed & 0xFFFFFFFFu64) as u32,
    (seed >> 32u64) as u32,
    psb_f32_to_u32(a0),
    psb_f32_to_u32(c0),
    psb_f32_to_u32(dt),
    psb_f32_to_u32(j_scale),
    psb_f32_to_u32(damp),
    psb_f32_to_u32(x_bias),
    psb_f32_to_u32(x_amp),
  ]

  let cmd: *u8 = psb_oms_0(q, psb_read_ptr(st, PSB_W_SEL_CMD_BUF))
  if psb_is_null(cmd) {
    psb_release(st, b_j)
    psb_release(st, b_h)
    psb_release(st, b_out)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }
  let enc: *u8 = psb_oms_0(cmd, psb_read_ptr(st, PSB_W_SEL_COMP_ENC))
  if psb_is_null(enc) {
    psb_release(st, b_j)
    psb_release(st, b_h)
    psb_release(st, b_out)
    objc_autoreleasePoolPop(pool)
    return -3i32
  }

  let sel_set_buf: *u8 = psb_read_ptr(st, PSB_W_SEL_SET_BUF)
  psb_oms_1p_v(enc, psb_read_ptr(st, PSB_W_SEL_SET_PSO), pso)
  psb_oms_p2u_v(enc, sel_set_buf, b_j, 0usize, 0usize)
  psb_oms_p2u_v(enc, sel_set_buf, b_h, 0usize, 1usize)
  psb_oms_p2u_v(enc, sel_set_buf, b_out, 0usize, 2usize)
  psb_oms_p2u_v(
    enc,
    psb_read_ptr(st, PSB_W_SEL_SET_BYTES),
    ((&params[0usize] as *u32) as usize) as *u8,
    56usize,
    3usize
  )

  // Fresh caller-owned 24-byte MTLSize copies per ARM64 AAPCS64 Stage B.3.
  let tgs: [u64; 3] = [n_tgs as u64, 1u64, 1u64]
  let tptg: [u64; 3] = [256u64, 1u64, 1u64]
  psb_oms_2p_v(
    enc,
    psb_read_ptr(st, PSB_W_SEL_DISPATCH_TG),
    ((&tgs[0usize] as *u64) as usize) as *u8,
    ((&tptg[0usize] as *u64) as usize) as *u8
  )
  psb_oms_0_v(enc, psb_read_ptr(st, PSB_W_SEL_END_ENC))
  psb_oms_0_v(cmd, psb_read_ptr(st, PSB_W_SEL_COMMIT))
  psb_oms_0_v(cmd, psb_read_ptr(st, PSB_W_SEL_WAIT))

  let status: u64 = psb_oms_0_u64(cmd, psb_read_ptr(st, PSB_W_SEL_STATUS))
  if status != PSB_CB_COMPLETED {
    psb_release(st, b_j)
    psb_release(st, b_h)
    psb_release(st, b_out)
    objc_autoreleasePoolPop(pool)
    return -4i32
  }

  let contents: *u8 = psb_oms_0(b_out, psb_read_ptr(st, PSB_W_SEL_CONTENTS))
  let _ = memcpy(out_ptr, contents, out_bytes)
  if (gpu_ms_out as usize) != 0usize {
    let t0: f64 = psb_oms_0_f64(cmd, psb_read_ptr(st, PSB_W_SEL_GPU_START))
    let t1: f64 = psb_oms_0_f64(cmd, psb_read_ptr(st, PSB_W_SEL_GPU_END))
    let ms: f64 = if t1 > t0 { (t1 - t0) * 1000.0f64 } else { 0.0f64 }
    psb_write_f64(gpu_ms_out, ms)
  }

  psb_release(st, b_j)
  psb_release(st, b_h)
  psb_release(st, b_out)
  objc_autoreleasePoolPop(pool)
  0i32
}

fn psb_qubo_energy_rep(q_mat: *f32, rw_base: *u8, n: usize) -> f64 {
  let q_raw: *u8 = (q_mat as usize) as *u8
  let w_cnt: usize = (n + 31usize) / 32usize
  let mut rw: [u32; 16] = [0u32; 16]
  let mut wk: usize = 0usize
  while wk < w_cnt && wk < 16usize {
    rw[wk] = psb_read_u32_at(rw_base, wk)
    wk += 1usize
  }
  let mut e: f64 = 0.0f64
  let mut i: usize = 0usize
  while i < n {
    let wi: usize = i >> 5usize
    let bi: u32 = (i & 31usize) as u32
    if wi < 16usize && ((rw[wi] >> bi) & 1u32) != 0u32 {
      let row_off: usize = i * n
      e = e + (psb_read_f32_at(q_raw, row_off + i) as f64)
      let mut j: usize = i + 1usize
      while j < n {
        let wj: usize = j >> 5usize
        let bj: u32 = (j & 31usize) as u32
        if wj < 16usize && ((rw[wj] >> bj) & 1u32) != 0u32 {
          let qij: f64 = psb_read_f32_at(q_raw, row_off + j) as f64
          let qji: f64 = psb_read_f32_at(q_raw, j * n + i) as f64
          e = e + 0.5f64 * (qij + qji)
        }
        j += 1usize
      }
    }
    i += 1usize
  }
  e
}

// ============================================================================
// Exported C ABI (7/7 symbols from runtime/phase_sb.h)
// ============================================================================

pub fn phase_sb_gpu_available() -> i32 {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = psb_state_get_or_init()
  if psb_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return 0i32
  }
  psb_lock(st)
  let ok: bool = psb_ensure_ctx_locked(st)
  psb_unlock(st)
  objc_autoreleasePoolPop(pool)
  if ok { 1i32 } else { 0i32 }
}

pub fn phase_sb_gpu_shutdown() {
  let pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = psb_state_existing()
  if psb_is_null(st) {
    objc_autoreleasePoolPop(pool)
    return
  }
  psb_lock(st)
  let p_bsb8: *u8 = psb_read_ptr(st, PSB_W_PSO_BSB_I8)
  let p_dsb2: *u8 = psb_read_ptr(st, PSB_W_PSO_DSB2R)
  let p_dsb: *u8 = psb_read_ptr(st, PSB_W_PSO_DSB)
  let queue: *u8 = psb_read_ptr(st, PSB_W_QUEUE)
  let dev: *u8 = psb_read_ptr(st, PSB_W_DEV)
  psb_write_u64(st, PSB_W_PSO_BSB_I8, 0u64)
  psb_write_u64(st, PSB_W_PSO_DSB2R, 0u64)
  psb_write_u64(st, PSB_W_PSO_DSB, 0u64)
  psb_write_u64(st, PSB_W_QUEUE, 0u64)
  psb_write_u64(st, PSB_W_DEV, 0u64)
  psb_release(st, p_bsb8)
  psb_release(st, p_dsb2)
  psb_release(st, p_dsb)
  psb_release(st, queue)
  psb_release(st, dev)
  psb_unlock(st)
  objc_autoreleasePoolPop(pool)
}

pub fn phase_sb_gpu_run_dsb(
  j_planes: *u32,
  h_pad: *f32,
  out_spins_rep_major: *mut u32,
  n: usize,
  p_planes: usize,
  n_replicas: usize,
  n_steps: usize,
  seed: u64,
  a0: f32,
  c0: f32,
  dt: f32,
  j_scale: f32,
  damp: f32,
  x_bias: f32,
  x_amp: f32,
  gpu_ms_out: *mut f64
) -> i32 {
  psb_write_f64(gpu_ms_out, 0.0f64)
  if (j_planes as usize) == 0usize || (h_pad as usize) == 0usize || (out_spins_rep_major as usize) == 0usize {
    return -1i32
  }
  if n == 0usize || n > PSB_GPU_MAX_N || p_planes < PSB_MIN_PLANES || p_planes > PSB_MAX_PLANES
    || n_replicas == 0usize || n_replicas > PSB_MAX_REPLICAS
    || n_steps == 0usize || n_steps > PSB_MAX_STEPS
  {
    return -2i32
  }
  let fchk: i32 = psb_validate_floats(h_pad, n, a0, c0, dt, j_scale, damp, x_bias, x_amp)
  if fchk != 0i32 {
    return fchk
  }

  let w: usize = (n + 31usize) / 32usize
  let j_bytes: usize = w * p_planes * w * 32usize * 4usize
  let h_bytes: usize = w * 32usize * 4usize
  let out_bytes: usize = n_replicas * w * 4usize

  let outer_pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = psb_state_get_or_init()
  if psb_is_null(st) {
    objc_autoreleasePoolPop(outer_pool)
    return -5i32
  }
  psb_lock(st)
  if !psb_ensure_ctx_locked(st) {
    psb_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -5i32
  }
  let dev: *u8 = psb_read_ptr(st, PSB_W_DEV)
  let q: *u8 = psb_read_ptr(st, PSB_W_QUEUE)
  let pso: *u8 = if n_replicas <= 32usize {
    psb_read_ptr(st, PSB_W_PSO_DSB2R)
  } else {
    psb_read_ptr(st, PSB_W_PSO_DSB)
  }
  psb_retain(st, dev)
  psb_retain(st, q)
  psb_retain(st, pso)
  psb_unlock(st)

  let n_tgs: usize = if n_replicas <= 32usize {
    (n_replicas + 1usize) / 2usize
  } else {
    (n_replicas + 3usize) / 4usize
  }
  let rc: i32 = psb_dispatch_kernel(
    st,
    dev,
    q,
    pso,
    (j_planes as usize) as *u8,
    j_bytes,
    (h_pad as usize) as *u8,
    h_bytes,
    (out_spins_rep_major as usize) as *u8,
    out_bytes,
    n as u32,
    w as u32,
    p_planes as u32,
    n_steps as u32,
    n_replicas as u32,
    seed,
    a0,
    c0,
    dt,
    j_scale,
    damp,
    x_bias,
    x_amp,
    n_tgs,
    gpu_ms_out
  )
  psb_release(st, pso)
  psb_release(st, q)
  psb_release(st, dev)
  objc_autoreleasePoolPop(outer_pool)
  rc
}

pub fn phase_sb_gpu_run_bsb_i8(
  j_i8_packed: *i8,
  h_pad: *f32,
  out_spins_rep_major: *mut u32,
  n: usize,
  n_replicas: usize,
  n_steps: usize,
  seed: u64,
  a0: f32,
  c0: f32,
  dt: f32,
  j_i8_scale: f32,
  damp: f32,
  x_bias: f32,
  x_amp: f32,
  gpu_ms_out: *mut f64
) -> i32 {
  psb_write_f64(gpu_ms_out, 0.0f64)
  if (j_i8_packed as usize) == 0usize || (h_pad as usize) == 0usize || (out_spins_rep_major as usize) == 0usize {
    return -1i32
  }
  if n == 0usize || n > PSB_GPU_MAX_N
    || n_replicas == 0usize || n_replicas > PSB_MAX_REPLICAS
    || n_steps == 0usize || n_steps > PSB_MAX_STEPS
  {
    return -2i32
  }
  let fchk: i32 = psb_validate_floats(h_pad, n, a0, c0, dt, j_i8_scale, damp, x_bias, x_amp)
  if fchk != 0i32 {
    return fchk
  }

  let w: usize = (n + 31usize) / 32usize
  let k4: usize = (n + 3usize) / 4usize
  let j_bytes: usize = w * k4 * 128usize
  let h_bytes: usize = w * 32usize * 4usize
  let out_bytes: usize = n_replicas * w * 4usize

  let outer_pool: *u8 = objc_autoreleasePoolPush()
  let st: *u8 = psb_state_get_or_init()
  if psb_is_null(st) {
    objc_autoreleasePoolPop(outer_pool)
    return -5i32
  }
  psb_lock(st)
  if !psb_ensure_ctx_locked(st) {
    psb_unlock(st)
    objc_autoreleasePoolPop(outer_pool)
    return -5i32
  }
  let dev: *u8 = psb_read_ptr(st, PSB_W_DEV)
  let q: *u8 = psb_read_ptr(st, PSB_W_QUEUE)
  let pso: *u8 = psb_read_ptr(st, PSB_W_PSO_BSB_I8)
  psb_retain(st, dev)
  psb_retain(st, q)
  psb_retain(st, pso)
  psb_unlock(st)

  let n_tgs: usize = (n_replicas + 1usize) / 2usize
  let rc: i32 = psb_dispatch_kernel(
    st,
    dev,
    q,
    pso,
    (j_i8_packed as usize) as *u8,
    j_bytes,
    (h_pad as usize) as *u8,
    h_bytes,
    (out_spins_rep_major as usize) as *u8,
    out_bytes,
    n as u32,
    w as u32,
    k4 as u32,
    n_steps as u32,
    n_replicas as u32,
    seed,
    a0,
    c0,
    dt,
    j_i8_scale,
    damp,
    x_bias,
    x_amp,
    n_tgs,
    gpu_ms_out
  )
  psb_release(st, pso)
  psb_release(st, q)
  psb_release(st, dev)
  objc_autoreleasePoolPop(outer_pool)
  rc
}

pub fn phase_sb_gpu_solve_qubo_ex(
  q_mat: *f32,
  out_bits: *mut i32,
  n: usize,
  n_steps: usize,
  n_replicas: usize,
  p_planes: usize,
  mode: i32,
  seed: u64
) -> f64 {
  phase_sb_cpu_set_last_backend(PSB_BACKEND_NONE)
  if (q_mat as usize) == 0usize || (out_bits as usize) == 0usize {
    return psb_nan_f64()
  }
  if n < 2usize || n > PSB_CPU_MAX_N || n_steps == 0usize
    || n_replicas == 0usize || n_replicas > PSB_MAX_REPLICAS
  {
    return psb_nan_f64()
  }
  if p_planes < PSB_MIN_PLANES || p_planes > PSB_MAX_PLANES {
    return psb_nan_f64()
  }
  if mode < -1i32 || mode > 1i32 {
    return psb_nan_f64()
  }

  if n > PSB_GPU_MAX_N || n_steps > PSB_MAX_STEPS || phase_sb_gpu_available() == 0i32 {
    return phase_sb_cpu_solve_qubo_ex(q_mat, out_bits, n, n_steps, n_replicas, p_planes, mode, seed)
  }

  let w: usize = (n + 31usize) / 32usize
  let n_pad: usize = w * 32usize
  let k4: usize = (n + 3usize) / 4usize
  let j_bytes: usize = n * n * 4usize
  let h_bytes: usize = n_pad * 4usize
  let out_bytes: usize = n_replicas * w * 4usize

  let j_sym_raw: *u8 = phase_sb_cpu_alloc128(j_bytes)
  let h_pad_raw: *u8 = phase_sb_cpu_alloc128(h_bytes)
  let out_rep_raw: *u8 = phase_sb_cpu_alloc128(out_bytes)
  if psb_is_null(j_sym_raw) || psb_is_null(h_pad_raw) || psb_is_null(out_rep_raw) {
    phase_sb_cpu_free(out_rep_raw, out_bytes)
    phase_sb_cpu_free(h_pad_raw, h_bytes)
    phase_sb_cpu_free(j_sym_raw, j_bytes)
    return psb_nan_f64()
  }

  // phase_sb_invariants_t exact 48-byte C layout:
  // [5]=a0, [6]=c0, [7]=dt, [8]=damp, [9]=x_bias, [10]=x_amp, [11]=selected_mode
  let mut inv_words: [u32; 12] = [0u32; 12]
  let mut rc: i32 = phase_sb_cpu_analyze_qubo(
    q_mat,
    n,
    (j_sym_raw as usize) as *mut f32,
    (h_pad_raw as usize) as *mut f32,
    ((&mut inv_words[0usize] as *mut u32) as usize) as *mut u8
  )
  if rc != 0i32 {
    phase_sb_cpu_free(out_rep_raw, out_bytes)
    phase_sb_cpu_free(h_pad_raw, h_bytes)
    phase_sb_cpu_free(j_sym_raw, j_bytes)
    return psb_nan_f64()
  }

  let inv_a0: f32 = psb_u32_to_f32(inv_words[5usize])
  let inv_c0: f32 = psb_u32_to_f32(inv_words[6usize])
  let inv_dt: f32 = psb_u32_to_f32(inv_words[7usize])
  let inv_damp: f32 = psb_u32_to_f32(inv_words[8usize])
  let inv_x_bias: f32 = psb_u32_to_f32(inv_words[9usize])
  let inv_x_amp: f32 = psb_u32_to_f32(inv_words[10usize])
  let inv_mode: i32 = inv_words[11usize] as i32
  let sel_mode: i32 = if mode < 0i32 { inv_mode } else { mode }

  if sel_mode == 0i32 {
    let jp_bytes: usize = w * p_planes * w * 32usize * 4usize
    let j_planes_raw: *u8 = phase_sb_cpu_alloc128(jp_bytes)
    if psb_is_null(j_planes_raw) {
      rc = -3i32
    } else {
      let mut j_scale_slot: [f32; 1] = [1.0f32; 1]
      rc = phase_sb_cpu_pack_j_planes(
        (j_sym_raw as usize) as *f32,
        n,
        p_planes,
        (j_planes_raw as usize) as *mut u32,
        &mut j_scale_slot[0usize] as *mut f32
      )
      if rc == 0i32 {
        rc = phase_sb_gpu_run_dsb(
          (j_planes_raw as usize) as *u32,
          (h_pad_raw as usize) as *f32,
          (out_rep_raw as usize) as *mut u32,
          n,
          p_planes,
          n_replicas,
          n_steps,
          seed,
          inv_a0,
          inv_c0,
          inv_dt,
          j_scale_slot[0usize],
          inv_damp,
          inv_x_bias,
          inv_x_amp,
          0usize as *mut f64
        )
      }
      phase_sb_cpu_free(j_planes_raw, jp_bytes)
    }
    phase_sb_cpu_set_last_backend(if rc == 0i32 { PSB_BACKEND_GPU_DSB } else { PSB_BACKEND_NONE })
  } else {
    let ji8_bytes: usize = w * k4 * 128usize
    let j_i8_raw: *u8 = phase_sb_cpu_alloc128(ji8_bytes)
    if psb_is_null(j_i8_raw) {
      rc = -3i32
    } else {
      let mut j_i8_scale_slot: [f32; 1] = [1.0f32; 1]
      rc = phase_sb_cpu_pack_j_i8(
        (j_sym_raw as usize) as *f32,
        n,
        (j_i8_raw as usize) as *mut i8,
        &mut j_i8_scale_slot[0usize] as *mut f32
      )
      if rc == 0i32 {
        rc = phase_sb_gpu_run_bsb_i8(
          (j_i8_raw as usize) as *i8,
          (h_pad_raw as usize) as *f32,
          (out_rep_raw as usize) as *mut u32,
          n,
          n_replicas,
          n_steps,
          seed,
          inv_a0,
          inv_c0,
          inv_dt,
          j_i8_scale_slot[0usize],
          inv_damp,
          inv_x_bias,
          inv_x_amp,
          0usize as *mut f64
        )
      }
      phase_sb_cpu_free(j_i8_raw, ji8_bytes)
    }
    phase_sb_cpu_set_last_backend(if rc == 0i32 { PSB_BACKEND_GPU_BSB_I8 } else { PSB_BACKEND_NONE })
  }

  let mut best_e: f64 = psb_nan_f64()
  if rc == 0i32 {
    let mut best_rep: usize = 0usize
    let mut has_best: bool = false
    let mut r: usize = 0usize
    while r < n_replicas {
      let rw_ptr: *u8 = ((out_rep_raw as usize) + r * w * 4usize) as *u8
      let e: f64 = psb_qubo_energy_rep(q_mat, rw_ptr, n)
      if !has_best || e < best_e {
        best_e = e
        best_rep = r
        has_best = true
      }
      r += 1usize
    }
    let bw_ptr: *u8 = ((out_rep_raw as usize) + best_rep * w * 4usize) as *u8
    let out_bits_raw: *u8 = (out_bits as usize) as *u8
    let mut i: usize = 0usize
    while i < n {
      let word: u32 = psb_read_u32_at(bw_ptr, i >> 5usize)
      let bit: i32 = ((word >> ((i & 31usize) as u32)) & 1u32) as i32
      psb_write_i32_at(out_bits_raw, i, bit)
      i += 1usize
    }
  }

  phase_sb_cpu_free(out_rep_raw, out_bytes)
  phase_sb_cpu_free(h_pad_raw, h_bytes)
  phase_sb_cpu_free(j_sym_raw, j_bytes)
  best_e
}

pub fn phase_sb_gpu_solve_qubo(
  q_mat: *f32,
  out_bits: *mut i32,
  n: usize,
  n_steps: usize,
  n_replicas: usize,
  seed: u64
) -> f64 {
  phase_sb_gpu_solve_qubo_ex(q_mat, out_bits, n, n_steps, n_replicas, 6usize, -1i32, seed)
}

pub fn phase_sb_gpu_replan_tactical(
  gi_squad: *f32,
  out_stances: *mut i32,
  num_squads: usize,
  n_steps: usize,
  frame_id: u64,
  seed: u64
) -> f64 {
  phase_sb_cpu_replan_tactical(gi_squad, out_stances, num_squads, n_steps, frame_id, seed)
}
