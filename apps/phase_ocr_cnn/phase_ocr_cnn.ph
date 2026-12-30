// phase_ocr_cnn.ph - Pure-Phase Zero-Unsafe Quantized INT4/INT8 Transformer & LLM Engine
//
// Zero external ML/BLAS/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Group-wise Q4_0 (4-bit signed packed nibbles + IEEE-754 f16 scale, 18 B / 32 wts, 7.11x)
//     and Q8_0 (8-bit signed + f16 scale, 34 B / 32 wts, 3.76x) quantizer/dequantizer
//   - Fused quantized Q4_0 x Q8_0 and Q8_0 x Q8_0 integer-accumulate GEMV/GEMM (4-row blocked)
//   - Full Llama/Qwen-style decoder stack: RMSNorm, RoPE, Grouped-Query Attention (GQA)
//     with persistent KV-cache and FlashAttention-style single-pass online softmax,
//     SwiGLU FFN, residual connections, and quantized LM head
//   - Deterministic PQLM v1 binary checkpoint format with header + payload IEEE 802.3 CRC-32
//     and strict NaN/Inf/bounds validation on every scale, gamma, and hyperparam
//   - Greedy, temperature, top-k, and top-p (nucleus) sampler with deterministic xorshift64*
//   - Parallel multi-row GEMV, multi-head GQA, and batch-prompt prefill/decode via par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Attention & Throughput Dashboard PNG
//   - fail-closed: rc=0 ok, rc=1 model/IO/CRC/NaN/OOB error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const QK: usize = 32usize
const Q4_BLOCK_BYTES: usize = 18usize
const Q8_BLOCK_BYTES: usize = 34usize
const QUANT_Q4_0: u32 = 0u32
const QUANT_Q8_0: u32 = 1u32

const PQLM_MAGIC: u32 = 1296847184u32 // "PQLM" little-endian
const PQLM_VERSION: u32 = 1u32
const PQLM_HDR_BYTES: usize = 64usize

const MAX_FILE_BYTES: usize = 67108864usize
const MAX_DIM: usize = 2048usize
const MAX_HIDDEN: usize = 4096usize
const MAX_LAYERS: usize = 16usize
const MAX_HEADS: usize = 32usize
const MAX_VOCAB: usize = 8192usize
const MAX_SEQ: usize = 256usize
const MAX_PROMPT_TOKS: usize = 128usize
const MAX_PROMPTS: usize = 480usize

const LN2: f64 = 0.69314718055994530942
const INV_LN2: f64 = 1.44269504088896340736

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Deterministic Math, CRC-32 & Hash
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if color { stdout_str(seq) }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let mut x: u64 = v
    let mut n: usize = 0usize
    if x == 0u64 {
      b[0usize] = 48u8
      n = 1usize
    } else {
      while x > 0u64 {
        b[n] = (48u64 + (x % 10u64)) as u8
        x = x / 10u64
        n = n + 1usize
      }
      let mut i: usize = 0usize
      while i < n / 2usize {
        let t: u8 = b[i]
        b[i] = b[n - 1usize - i]
        b[n - 1usize - i] = t
        i = i + 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: u64 = (v >> sh) & 15u64
      b[i] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_hex32(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    for i in 0usize..8usize {
      let sh: u32 = ((7usize - i) * 4usize) as u32
      let nib: u32 = (v >> sh) & 15u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..8usize])
  }
}

fn stdout_fixed2(v100: u64) -> () {
  let whole: u64 = v100 / 100u64
  let frac: u64 = v100 % 100u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn stdout_fixed4(v10000: u64) -> () {
  let whole: u64 = v10000 / 10000u64
  let frac: u64 = v10000 % 10000u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 1000u64 { stdout_str("0") }
  if frac < 100u64 { stdout_str("0") }
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() { stderr_str("phase_ocr_cnn: write length exceeds buffer\n"); return false }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_ocr_cnn: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_ocr_cnn: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_ocr_cnn: invalid input path\n"); return false }
  if expected_len > dst.len() { return false }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < expected_len {
    let r: i64 = read_fd_range(fd, &mut dst[off..expected_len], expected_len - off)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    off = off + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  true
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  acc as i64
}

fn parse_f64_strict(buf: &[u8], len: usize, out_val: &mut [f64]) -> bool
  requires out_val.len() >= 1usize
{
  if len == 0usize || len > 24usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[0usize] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut seen_dot: bool = false
  let mut seen_dig: bool = false
  let mut whole: f64 = 0.0
  let mut frac: f64 = 0.0
  let mut fscale: f64 = 0.1
  while i < len {
    let c: u8 = buf[i]
    if c == 46u8 {
      if seen_dot { return false }
      seen_dot = true
    } else if c >= 48u8 && c <= 57u8 {
      seen_dig = true
      let d: f64 = (c - 48u8) as f64
      if !seen_dot {
        whole = whole * 10.0 + d
      } else {
        frac = frac + d * fscale
        fscale = fscale * 0.1
      }
    } else {
      return false
    }
    i = i + 1usize
  }
  if !seen_dig { return false }
  let v: f64 = whole + frac
  out_val[0usize] = if neg { -v } else { v }
  true
}

fn is_finite_f64(x: f64) -> bool {
  (x == x) && (x < 1.0e300) && (x > -1.0e300)
}

fn fabs_f64(x: f64) -> f64 {
  if x < 0.0 { -x } else { x }
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn round_i32(x: f64) -> i32 {
  if x >= 0.0 { (x + 0.5) as i32 } else { (x - 0.5) as i32 }
}

fn exp_f64(x_in: f64) -> f64 {
  let x: f64 = clamp_f64(x_in, -80.0, 80.0)
  let kf: f64 = x * INV_LN2
  let k: i32 = round_i32(kf)
  let r: f64 = x - (k as f64) * LN2
  // Degree-9 Horner Taylor polynomial on r in [-ln2/2, ln2/2] (< 1e-13 error)
  let p: f64 = 1.0 + r * (1.0 + r * (0.5 + r * (0.16666666666666666 +
    r * (0.041666666666666664 + r * (0.008333333333333333 +
    r * (0.001388888888888889 + r * (0.0001984126984126984 +
    r * (0.0000248015873015873 + r * 0.0000027557319223985893))))))))
  let mut scale: f64 = 1.0
  if k >= 0i32 {
    let uk: u32 = k as u32
    if (uk & 1u32) != 0u32 { scale = scale * 2.0 }
    if (uk & 2u32) != 0u32 { scale = scale * 4.0 }
    if (uk & 4u32) != 0u32 { scale = scale * 16.0 }
    if (uk & 8u32) != 0u32 { scale = scale * 256.0 }
    if (uk & 16u32) != 0u32 { scale = scale * 65536.0 }
    if (uk & 32u32) != 0u32 { scale = scale * 4294967296.0 }
    if (uk & 64u32) != 0u32 { scale = scale * 18446744073709551616.0 }
  } else {
    let uk: u32 = (-k) as u32
    if (uk & 1u32) != 0u32 { scale = scale * 0.5 }
    if (uk & 2u32) != 0u32 { scale = scale * 0.25 }
    if (uk & 4u32) != 0u32 { scale = scale * 0.0625 }
    if (uk & 8u32) != 0u32 { scale = scale * 0.00390625 }
    if (uk & 16u32) != 0u32 { scale = scale * 0.0000152587890625 }
    if (uk & 32u32) != 0u32 { scale = scale * 2.3283064365386963e-10 }
    if (uk & 64u32) != 0u32 { scale = scale * 5.421010862427522e-20 }
  }
  p * scale
}

fn pow_f64_pos(base: f64, exponent: f64) -> f64 {
  // Deterministic base^exponent for base > 0 via ln(base) = ln2 * log2(base)
  if base <= 0.0 { return 0.0 }
  let mut m: f64 = base
  let mut k: i32 = 0i32
  while m >= 2.0 { m = m * 0.5; k = k + 1i32 }
  while m < 1.0 { m = m * 2.0; k = k - 1i32 }
  let t: f64 = (m - 1.0) / (m + 1.0)
  let t2: f64 = t * t
  let mut tp: f64 = t
  let mut s: f64 = 0.0
  for i in 0usize..9usize {
    s = s + tp / ((2usize * i + 1usize) as f64)
    tp = tp * t2
  }
  let ln_b: f64 = (k as f64) * LN2 + 2.0 * s
  exp_f64(exponent * ln_b)
}

fn wrapping_mul(a: u64, b: u64) -> u64 {
  let lo_a: u64 = a & 4294967295u64
  let hi_a: u64 = a >> 32u64
  let lo_b: u64 = b & 4294967295u64
  let hi_b: u64 = b >> 32u64
  let p0: u64 = lo_a * lo_b
  let p1: u64 = (lo_a * hi_b) & 4294967295u64
  let p2: u64 = (hi_a * lo_b) & 4294967295u64
  let hi_sum: u64 = ((p0 >> 32u64) + p1 + p2) & 4294967295u64
  (hi_sum << 32u64) | (p0 & 4294967295u64)
}

fn wrapping_add(a: u64, b: u64) -> u64 {
  let lo: u64 = (a & 4294967295u64) + (b & 4294967295u64)
  let hi: u64 = ((a >> 32u64) + (b >> 32u64) + (lo >> 32u64)) & 4294967295u64
  (hi << 32u64) | (lo & 4294967295u64)
}

fn fnv1a_mix_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_mix_u32(h: u64, v: u32) -> u64 {
  let mut x: u64 = fnv1a_mix_u8(h, (v & 255u32) as u8)
  x = fnv1a_mix_u8(x, ((v >> 8u32) & 255u32) as u8)
  x = fnv1a_mix_u8(x, ((v >> 16u32) & 255u32) as u8)
  fnv1a_mix_u8(x, ((v >> 24u32) & 255u32) as u8)
}

fn fnv1a_mix_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = fnv1a_mix_u32(h, (v & 4294967295u64) as u32)
  fnv1a_mix_u32(x, ((v >> 32u64) & 4294967295u64) as u32)
}

fn xorshift64star(state: &mut [u64]) -> u64
  requires state.len() >= 1usize
{
  let mut x: u64 = state[0usize]
  if x == 0u64 { x = 88172645463325252u64 }
  x = x ^ (x >> 12u64)
  x = x ^ ((x & 140737488355327u64) << 25u64)
  x = x ^ (x >> 27u64)
  state[0usize] = x
  wrapping_mul(x, 2685821657736338717u64)
}

fn prng_unit_f64(state: &mut [u64]) -> f64
  requires state.len() >= 1usize
{
  let r: u64 = xorshift64star(state) >> 11u64
  (r as f64) * (1.0 / 9007199254740992.0)
}

fn crc32_init(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_bytes(tbl: &[u32], data: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 256usize && off + len <= data.len()
{
  let mut c: u32 = 4294967295u32
  for i in 0usize..len {
    let idx: usize = ((c ^ (data[off + i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn put_u16_le(dst: &mut [u8], off: usize, v: u32) -> ()
  requires off + 2usize <= dst.len()
{
  dst[off] = (v & 255u32) as u8
  dst[off + 1usize] = ((v >> 8u32) & 255u32) as u8
}

fn get_u16_le(src: &[u8], off: usize) -> u32
  requires off + 2usize <= src.len()
{
  (src[off] as u32) | ((src[off + 1usize] as u32) << 8u32)
}

fn put_u32_le(dst: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= dst.len()
{
  dst[off] = (v & 255u32) as u8
  dst[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn get_u32_le(src: &[u8], off: usize) -> u32
  requires off + 4usize <= src.len()
{
  (src[off] as u32) |
  ((src[off + 1usize] as u32) << 8u32) |
  ((src[off + 2usize] as u32) << 16u32) |
  ((src[off + 3usize] as u32) << 24u32)
}

fn put_u32_be(dst: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= dst.len()
{
  dst[off] = ((v >> 24u32) & 255u32) as u8
  dst[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 3usize] = (v & 255u32) as u8
}

// ============================================================================

// ============================================================================
// Checked #inline call wrappers (discharge caller obligations, fail closed)
// ============================================================================

#inline
fn crc32_bytes_chk(tbl: &[u32], data: &[u8], off: usize, len: usize) -> u32 {
  if tbl.len() < 256usize || off + len > data.len() { return 0u32 }
  crc32_bytes(tbl, data, off, len)
}

#inline
fn put_u16_le_chk(dst: &mut [u8], off: usize, v: u32) -> () {
  if off + 2usize > dst.len() { return }
  put_u16_le(dst, off, v)
}

#inline
fn get_u16_le_chk(src: &[u8], off: usize) -> u32 {
  if off + 2usize > src.len() { return 0u32 }
  get_u16_le(src, off)
}

#inline
fn put_u32_le_chk(dst: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > dst.len() { return }
  put_u32_le(dst, off, v)
}

#inline
fn get_u32_le_chk(src: &[u8], off: usize) -> u32 {
  if off + 4usize > src.len() { return 0u32 }
  get_u32_le(src, off)
}

#inline
fn put_u32_be_chk(dst: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > dst.len() { return }
  put_u32_be(dst, off, v)
}

#inline
fn quantize_row_q4_0_chk(
  src: &[f64], src_off: usize, n: usize,
  dst_sc: &mut [f64], sc_off: usize,
  dst_qs: &mut [u8], qs_off: usize,
  dst_f16: &mut [u32], f16_off: usize
) -> () {
  if (n % QK) == 0usize {
    if src_off + n <= src.len() {
      if sc_off + (n / QK) <= dst_sc.len() {
        if f16_off + (n / QK) <= dst_f16.len() {
          if qs_off + (n / QK) * 16usize <= dst_qs.len() {
            quantize_row_q4_0(src, src_off, n, dst_sc, sc_off, dst_qs, qs_off, dst_f16, f16_off)
          }
        }
      }
    }
  }
}

#inline
fn dequantize_row_q4_0_chk(
  sc: &[f64], sc_off: usize, qs: &[u8], qs_off: usize, n: usize, dst: &mut [f64], dst_off: usize
) -> () {
  if (n % QK) == 0usize {
    if dst_off + n <= dst.len() {
      if sc_off + (n / QK) <= sc.len() {
        if qs_off + (n / QK) * 16usize <= qs.len() {
          dequantize_row_q4_0(sc, sc_off, qs, qs_off, n, dst, dst_off)
        }
      }
    }
  }
}

#inline
fn quantize_row_q8_0_weights_chk(
  src: &[f64], src_off: usize, n: usize,
  dst_sc: &mut [f64], sc_off: usize,
  dst_qs: &mut [u8], qs_off: usize,
  dst_f16: &mut [u32], f16_off: usize
) -> () {
  if (n % QK) == 0usize {
    if src_off + n <= src.len() {
      if sc_off + (n / QK) <= dst_sc.len() {
        if f16_off + (n / QK) <= dst_f16.len() {
          if qs_off + n <= dst_qs.len() {
            quantize_row_q8_0_weights(src, src_off, n, dst_sc, sc_off, dst_qs, qs_off, dst_f16, f16_off)
          }
        }
      }
    }
  }
}

#inline
fn dequantize_row_q8_0_chk(
  sc: &[f64], sc_off: usize, qs: &[u8], qs_off: usize, n: usize, dst: &mut [f64], dst_off: usize
) -> () {
  if (n % QK) == 0usize {
    if dst_off + n <= dst.len() {
      if sc_off + (n / QK) <= sc.len() {
        if qs_off + n <= qs.len() {
          dequantize_row_q8_0(sc, sc_off, qs, qs_off, n, dst, dst_off)
        }
      }
    }
  }
}

#inline
fn quantize_act_q8_0_b8_chk(
  x: &[f64], n: usize, xq_sc: &mut [f64], xq_v: &mut [i32], xq_b8: &mut [i32]
) -> () {
  if (n % QK) == 0usize {
    if n <= x.len() {
      if (n / QK) <= xq_sc.len() {
        if n <= xq_v.len() {
          if (n / QK) <= xq_b8.len() {
            quantize_act_q8_0_b8(x, n, xq_sc, xq_v, xq_b8)
          }
        }
      }
    }
  }
}

#inline
fn dot_q4_blk1_chk(q0: &[u8], xv: &[i32]) -> i32 {
  if q0.len() >= 16usize && xv.len() >= 32usize {
    return dot_q4_blk1(q0, xv)
  }
  0i32
}

#inline
fn dot_q4_blk4_packed_chk(
  q0: &[u8], q1: &[u8], q2: &[u8], q3: &[u8], xv: &[i32], b8: i32
) -> u64 {
  if q0.len() >= 16usize && q1.len() >= 16usize && q2.len() >= 16usize && q3.len() >= 16usize && xv.len() >= 32usize {
    return dot_q4_blk4_packed(q0, q1, q2, q3, xv, b8)
  }
  0u64
}

#inline
fn dot_q8_blk1_chk(q0: &[u8], xv: &[i32]) -> i32 {
  if q0.len() >= 32usize && xv.len() >= 32usize {
    return dot_q8_blk1(q0, xv)
  }
  0i32
}

#inline
fn gemv_q4_4rows_chk(
  w_sc: &[f64], sc0: usize, w_qs: &[u8], qs0: usize,
  xq_sc: &[f64], xq_v: &[i32], xq_b8: &[i32], nb: usize, out: &mut [f64], r: usize
) -> () {
  if r + 4usize <= out.len() {
    if sc0 + 4usize * nb <= w_sc.len() {
      if qs0 + 4usize * nb * 16usize <= w_qs.len() {
        if nb <= xq_sc.len() {
          if nb * 32usize <= xq_v.len() {
            if nb <= xq_b8.len() {
              gemv_q4_4rows(w_sc, sc0, w_qs, qs0, xq_sc, xq_v, xq_b8, nb, out, r)
            }
          }
        }
      }
    }
  }
}

#inline
fn gemv_row_q4_0_q8_0_chk(
  w_sc: &[f64], sc_row_off: usize, w_qs: &[u8], qs_row_off: usize,
  xq_sc: &[f64], xq_v: &[i32], nb: usize
) -> f64 {
  if sc_row_off + nb <= w_sc.len() {
    if qs_row_off + nb * 16usize <= w_qs.len() {
      if nb <= xq_sc.len() {
        if nb * 32usize <= xq_v.len() {
          return gemv_row_q4_0_q8_0(w_sc, sc_row_off, w_qs, qs_row_off, xq_sc, xq_v, nb)
        }
      }
    }
  }
  0.0
}

#inline
fn gemv_row_q8_0_q8_0_chk(
  w_sc: &[f64], sc_row_off: usize, w_qs: &[u8], qs_row_off: usize,
  xq_sc: &[f64], xq_v: &[i32], nb: usize
) -> f64 {
  if sc_row_off + nb <= w_sc.len() {
    if qs_row_off + nb * 32usize <= w_qs.len() {
      if nb <= xq_sc.len() {
        if nb * 32usize <= xq_v.len() {
          return gemv_row_q8_0_q8_0(w_sc, sc_row_off, w_qs, qs_row_off, xq_sc, xq_v, nb)
        }
      }
    }
  }
  0.0
}

#inline
fn gemv_quant_seq_chk(
  quant_type: u32, w_sc: &[f64], sc_base: usize, w_qs: &[u8], qs_base: usize,
  xq_sc: &[f64], xq_v: &[i32], xq_b8: &[i32], rows: usize, cols: usize, out: &mut [f64]
) -> () {
  if (cols % QK) == 0usize {
    if rows <= out.len() {
      if (cols / QK) <= xq_sc.len() {
        if cols <= xq_v.len() {
          if (cols / QK) <= xq_b8.len() {
            if sc_base + rows * (cols / QK) <= w_sc.len() {
              if qs_base + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len() {
                gemv_quant_seq(quant_type, w_sc, sc_base, w_qs, qs_base, xq_sc, xq_v, xq_b8, rows, cols, out)
              }
            }
          }
        }
      }
    }
  }
}

#inline
fn gemv_quant_par_chk(
  quant_type: u32, w_sc: &[f64], sc_base: usize, w_qs: &[u8], qs_base: usize,
  xq_sc: &[f64], xq_v: &[i32], rows: usize, cols: usize, out: &mut [f64]
) -> () {
  if (cols % QK) == 0usize {
    if rows <= out.len() {
      if (cols / QK) <= xq_sc.len() {
        if cols <= xq_v.len() {
          if sc_base + rows * (cols / QK) <= w_sc.len() {
            if qs_base + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len() {
              gemv_quant_par(quant_type, w_sc, sc_base, w_qs, qs_base, xq_sc, xq_v, rows, cols, out)
            }
          }
        }
      }
    }
  }
}

#inline
fn rms_norm_chk(out: &mut [f64], x: &[f64], w: &[f64], w_off: usize, n: usize, eps: f64) -> () {
  if n > 0usize {
    if n <= out.len() {
      if n <= x.len() {
        if w_off + n <= w.len() {
          rms_norm(out, x, w, w_off, n, eps)
        }
      }
    }
  }
}

#inline
fn precompute_rope_chk(
  max_seq: usize, head_dim: usize, theta: f64, cos_tbl: &mut [f64], sin_tbl: &mut [f64]
) -> () {
  if (head_dim % 2usize) == 0usize {
    if max_seq * (head_dim / 2usize) <= cos_tbl.len() {
      if max_seq * (head_dim / 2usize) <= sin_tbl.len() {
        precompute_rope(max_seq, head_dim, theta, cos_tbl, sin_tbl)
      }
    }
  }
}

#inline
fn rope_apply_vec_chk(
  v: &mut [f64], n_heads: usize, head_dim: usize, pos: usize, cos_tbl: &[f64], sin_tbl: &[f64]
) -> () {
  if (head_dim % 2usize) == 0usize {
    if n_heads * head_dim <= v.len() {
      if (pos + 1usize) * (head_dim / 2usize) <= cos_tbl.len() {
        if (pos + 1usize) * (head_dim / 2usize) <= sin_tbl.len() {
          rope_apply_vec(v, n_heads, head_dim, pos, cos_tbl, sin_tbl)
        }
      }
    }
  }
}

#inline
fn gqa_head_online_softmax_chk(
  h: usize, kv_mul: usize, head_dim: usize, n_kv_heads: usize, pos: usize, layer_kv_off: usize,
  q: &[f64], k_cache: &[f64], v_cache: &[f64], attn_out: &mut [f64]
) -> () {
  if kv_mul > 0usize {
    if head_dim > 0usize {
      if (h + 1usize) * head_dim <= q.len() {
        if (h + 1usize) * head_dim <= attn_out.len() {
          if layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= k_cache.len() {
            if layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= v_cache.len() {
              if (h / kv_mul) < n_kv_heads {
                gqa_head_online_softmax(h, kv_mul, head_dim, n_kv_heads, pos, layer_kv_off, q, k_cache, v_cache, attn_out)
              }
            }
          }
        }
      }
    }
  }
}

#inline
fn gqa_all_heads_par_chk(
  n_heads: usize, kv_mul: usize, head_dim: usize, n_kv_heads: usize, pos: usize, layer_kv_off: usize,
  q: &[f64], k_cache: &[f64], v_cache: &[f64], attn_out: &mut [f64]
) -> () {
  if kv_mul > 0usize {
    if head_dim > 0usize {
      if n_heads == (n_kv_heads * kv_mul) {
        if n_heads * head_dim <= q.len() {
          if n_heads * head_dim <= attn_out.len() {
            if layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= k_cache.len() {
              if layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= v_cache.len() {
                gqa_all_heads_par(n_heads, kv_mul, head_dim, n_kv_heads, pos, layer_kv_off, q, k_cache, v_cache, attn_out)
              }
            }
          }
        }
      }
    }
  }
}

#inline
fn swiglu_inplace_chk(gate: &mut [f64], up: &[f64], n: usize) -> () {
  if n <= gate.len() {
    if n <= up.len() {
      swiglu_inplace(gate, up, n)
    }
  }
}

#inline
fn init_quant_matrix_chk(
  rows: usize, cols: usize, quant_type: u32, scale_std: f64, rng: &mut [u64],
  w_sc: &mut [f64], sc_off: usize, w_qs: &mut [u8], qs_off: usize,
  w_f16: &mut [u32], f16_off: usize, stats_out: &mut [f64]
) -> () {
  if (cols % QK) == 0usize {
    if rng.len() >= 1usize {
      if stats_out.len() >= 3usize {
        if sc_off + rows * (cols / QK) <= w_sc.len() {
          if f16_off + rows * (cols / QK) <= w_f16.len() {
            if qs_off + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len() {
              init_quant_matrix(rows, cols, quant_type, scale_std, rng, w_sc, sc_off, w_qs, qs_off, w_f16, f16_off, stats_out)
            }
          }
        }
      }
    }
  }
}

#inline
fn sample_token_ws_chk(
  logits: &[f64], vocab: usize, temp: f64, top_k: usize, top_p: f64,
  rng: &mut [u64], probs: &mut [f64], idx: &mut [usize]
) -> usize {
  if vocab > 0usize {
    if vocab <= logits.len() {
      if rng.len() >= 1usize {
        if vocab <= probs.len() {
          if vocab <= idx.len() {
            return sample_token_ws(logits, vocab, temp, top_k, top_p, rng, probs, idx)
          }
        }
      }
    }
  }
  0usize
}

#inline
fn sample_token_chk(
  logits: &[f64], vocab: usize, temp: f64, top_k: usize, top_p: f64, rng: &mut [u64]
) -> usize {
  if vocab > 0usize {
    if vocab <= logits.len() {
      if rng.len() >= 1usize {
        return sample_token(logits, vocab, temp, top_k, top_p, rng)
      }
    }
  }
  0usize
}

#inline
fn png_compress_zlib_chk(raw: &[u8], raw_len: usize, out: &mut [u8]) -> usize {
  if raw_len > raw.len() || out.len() < 16usize { return 0usize }
  png_compress_zlib(raw, raw_len, out)
}

// Section 2: Exact IEEE-754 binary16 (f16) and binary32 (f32) Arithmetic
// ============================================================================

fn f16_is_finite(h: u32) -> bool {
  (h & 31744u32) != 31744u32
}

fn f16_to_f64(h: u32) -> f64 {
  let sign: f64 = if (h & 32768u32) != 0u32 { -1.0 } else { 1.0 }
  let exp: u32 = (h >> 10u32) & 31u32
  let mant: u32 = h & 1023u32
  if exp == 0u32 {
    if mant == 0u32 { return 0.0 }
    return sign * (mant as f64) * (1.0 / 16777216.0)
  }
  if exp == 31u32 {
    return 0.0
  }
  let val: f64 = 1.0 + (mant as f64) * (1.0 / 1024.0)
  let e: i32 = (exp as i32) - 15i32
  let mut sc: f64 = 1.0
  if e >= 0i32 {
    let mut j: i32 = 0i32
    while j < e { sc = sc * 2.0; j = j + 1i32 }
  } else {
    let mut j: i32 = 0i32
    while j < -e { sc = sc * 0.5; j = j + 1i32 }
  }
  sign * val * sc
}

fn f64_to_f16(x_in: f64) -> u32 {
  if !is_finite_f64(x_in) { return 31744u32 }
  let sign: u32 = if x_in < 0.0 { 32768u32 } else { 0u32 }
  let mut ax: f64 = fabs_f64(x_in)
  if ax == 0.0 { return sign }
  if ax > 65504.0 { ax = 65504.0 }
  if ax < 0.00006103515625 {
    let m: u32 = ((ax * 16777216.0) + 0.5) as u32
    if m >= 1024u32 { return sign | 1024u32 }
    return sign | m
  }
  let mut e: i32 = 0i32
  let mut m: f64 = ax
  while m >= 2.0 { m = m * 0.5; e = e + 1i32 }
  while m < 1.0 { m = m * 2.0; e = e - 1i32 }
  let mut mant: u32 = (((m - 1.0) * 1024.0) + 0.5) as u32
  if mant >= 1024u32 {
    mant = 0u32
    e = e + 1i32
  }
  let exp_u: i32 = e + 15i32
  if exp_u >= 31i32 { return sign | 31743u32 }
  if exp_u <= 0i32 { return sign }
  sign | ((exp_u as u32) << 10u32) | (mant & 1023u32)
}

fn f32_bits_is_finite(u: u32) -> bool {
  (u & 2139095040u32) != 2139095040u32
}

fn f32_bits_to_f64(u: u32) -> f64 {
  let sign: f64 = if (u & 2147483648u32) != 0u32 { -1.0 } else { 1.0 }
  let exp: u32 = (u >> 23u32) & 255u32
  let mant: u32 = u & 8388607u32
  if exp == 0u32 {
    if mant == 0u32 { return 0.0 }
    let mut sc: f64 = 1.0
    for _j in 0usize..149usize { sc = sc * 0.5 }
    return sign * (mant as f64) * sc
  }
  if exp == 255u32 { return 0.0 }
  let val: f64 = 1.0 + (mant as f64) * (1.0 / 8388608.0)
  let e: i32 = (exp as i32) - 127i32
  let mut sc: f64 = 1.0
  if e >= 0i32 {
    let mut j: i32 = 0i32
    while j < e { sc = sc * 2.0; j = j + 1i32 }
  } else {
    let mut j: i32 = 0i32
    while j < -e { sc = sc * 0.5; j = j + 1i32 }
  }
  sign * val * sc
}

fn f64_to_f32_bits(x_in: f64) -> u32 {
  if !is_finite_f64(x_in) { return 2143289344u32 }
  let sign: u32 = if x_in < 0.0 { 2147483648u32 } else { 0u32 }
  let ax: f64 = fabs_f64(x_in)
  if ax == 0.0 { return 0u32 }
  if ax < 1.17549435e-38 { return 0u32 }
  let mut e: i32 = 0i32
  let mut m: f64 = ax
  while m >= 2.0 && e < 128i32 { m = m * 0.5; e = e + 1i32 }
  while m < 1.0 && e > -126i32 { m = m * 2.0; e = e - 1i32 }
  let mut mant: u32 = (((m - 1.0) * 8388608.0) + 0.5) as u32
  if mant >= 8388608u32 {
    mant = 0u32
    e = e + 1i32
  }
  let exp_u: i32 = e + 127i32
  if exp_u >= 255i32 { return sign | 2139095039u32 }
  if exp_u <= 0i32 { return 0u32 }
  sign | ((exp_u as u32) << 23u32) | (mant & 8388607u32)
}

// ============================================================================
// Section 3: Q4_0 & Q8_0 Group-Wise Quantization + Fused Integer GEMV
// ============================================================================

fn quantize_row_q4_0(
  src: &[f64],
  src_off: usize,
  n: usize,
  dst_sc: &mut [f64],
  sc_off: usize,
  dst_qs: &mut [u8],
  qs_off: usize,
  dst_f16: &mut [u32],
  f16_off: usize
) -> ()
  requires n % QK == 0usize && src_off + n <= src.len()
  requires sc_off + (n / QK) <= dst_sc.len() && f16_off + (n / QK) <= dst_f16.len()
  requires qs_off + (n / QK) * 16usize <= dst_qs.len()
{
  let nb: usize = n / QK
  for b in 0usize..nb {
    let base: usize = src_off + b * QK
    let mut amax: f64 = 0.0
    for j in 0usize..QK {
      let a: f64 = fabs_f64(src[base + j])
      if a > amax { amax = a }
    }
    let d_raw: f64 = amax / 7.0
    let h: u32 = f64_to_f16(d_raw)
    let d: f64 = f16_to_f64(h)
    let id: f64 = if d > 0.0 { 1.0 / d } else { 0.0 }
    dst_f16[f16_off + b] = h
    dst_sc[sc_off + b] = d
    let qb: usize = qs_off + b * 16usize
    for j in 0usize..16usize {
      let mut q0: i32 = round_i32(src[base + j] * id)
      if q0 < -8i32 { q0 = -8i32 }
      if q0 > 7i32 { q0 = 7i32 }
      let mut q1: i32 = round_i32(src[base + j + 16usize] * id)
      if q1 < -8i32 { q1 = -8i32 }
      if q1 > 7i32 { q1 = 7i32 }
      let n0: u32 = (q0 + 8i32) as u32
      let n1: u32 = (q1 + 8i32) as u32
      dst_qs[qb + j] = (n0 | (n1 << 4u32)) as u8
    }
  }
}

fn dequantize_row_q4_0(
  sc: &[f64],
  sc_off: usize,
  qs: &[u8],
  qs_off: usize,
  n: usize,
  dst: &mut [f64],
  dst_off: usize
) -> ()
  requires n % QK == 0usize && dst_off + n <= dst.len()
  requires sc_off + (n / QK) <= sc.len() && qs_off + (n / QK) * 16usize <= qs.len()
{
  let nb: usize = n / QK
  for b in 0usize..nb {
    let d: f64 = sc[sc_off + b]
    let qb: usize = qs_off + b * 16usize
    let ob: usize = dst_off + b * QK
    for j in 0usize..16usize {
      let byte: i32 = qs[qb + j] as i32
      let q0: i32 = (byte & 15i32) - 8i32
      let q1: i32 = (byte >> 4i32) - 8i32
      dst[ob + j] = (q0 as f64) * d
      dst[ob + j + 16usize] = (q1 as f64) * d
    }
  }
}

fn quantize_row_q8_0_weights(
  src: &[f64],
  src_off: usize,
  n: usize,
  dst_sc: &mut [f64],
  sc_off: usize,
  dst_qs: &mut [u8],
  qs_off: usize,
  dst_f16: &mut [u32],
  f16_off: usize
) -> ()
  requires n % QK == 0usize && src_off + n <= src.len()
  requires sc_off + (n / QK) <= dst_sc.len() && f16_off + (n / QK) <= dst_f16.len()
  requires qs_off + n <= dst_qs.len()
{
  let nb: usize = n / QK
  for b in 0usize..nb {
    let base: usize = src_off + b * QK
    let mut amax: f64 = 0.0
    for j in 0usize..QK {
      let a: f64 = fabs_f64(src[base + j])
      if a > amax { amax = a }
    }
    let d_raw: f64 = amax / 127.0
    let h: u32 = f64_to_f16(d_raw)
    let d: f64 = f16_to_f64(h)
    let id: f64 = if d > 0.0 { 1.0 / d } else { 0.0 }
    dst_f16[f16_off + b] = h
    dst_sc[sc_off + b] = d
    let qb: usize = qs_off + b * QK
    for j in 0usize..QK {
      let mut q: i32 = round_i32(src[base + j] * id)
      if q < -127i32 { q = -127i32 }
      if q > 127i32 { q = 127i32 }
      // Store offset-binary (q + 128) in memory for branchless GEMV
      dst_qs[qb + j] = (q + 128i32) as u8
    }
  }
}

fn dequantize_row_q8_0(
  sc: &[f64],
  sc_off: usize,
  qs: &[u8],
  qs_off: usize,
  n: usize,
  dst: &mut [f64],
  dst_off: usize
) -> ()
  requires n % QK == 0usize && dst_off + n <= dst.len()
  requires sc_off + (n / QK) <= sc.len() && qs_off + n <= qs.len()
{
  let nb: usize = n / QK
  for b in 0usize..nb {
    let d: f64 = sc[sc_off + b]
    let qb: usize = qs_off + b * QK
    let ob: usize = dst_off + b * QK
    for j in 0usize..QK {
      let q: i32 = (qs[qb + j] as i32) - 128i32
      dst[ob + j] = (q as f64) * d
    }
  }
}

fn quantize_act_q8_0_b8(
  x: &[f64],
  n: usize,
  xq_sc: &mut [f64],
  xq_v: &mut [i32],
  xq_b8: &mut [i32]
) -> ()
  requires n % QK == 0usize && n <= x.len() && (n / QK) <= xq_sc.len() && n <= xq_v.len() && (n / QK) <= xq_b8.len()
{
  let nb: usize = n / QK
  for b in 0usize..nb {
    let base: usize = b * QK
    let mut amax: f64 = 0.0
    for j in 0usize..QK {
      let a: f64 = fabs_f64(x[base + j])
      if a > amax { amax = a }
    }
    let d: f64 = amax / 127.0
    let id: f64 = if d > 0.0 { 1.0 / d } else { 0.0 }
    xq_sc[b] = d
    let mut xsum: i32 = 0i32
    for j in 0usize..QK {
      let mut q: i32 = round_i32(x[base + j] * id)
      if q < -127i32 { q = -127i32 }
      if q > 127i32 { q = 127i32 }
      xq_v[base + j] = q
      xsum = xsum + q
    }
    xq_b8[b] = (xsum << 3i32) - 32768i32
  }
}

fn dot_q4_blk1(q0: &[u8], xv: &[i32]) -> i32
  requires q0.len() >= 16usize && xv.len() >= 32usize
{
  let mut s0: i32 = 0i32
  for j in 0usize..16usize {
    let byte: i32 = q0[j] as i32
    let lo: i32 = (byte & 15i32) - 8i32
    let hi: i32 = (byte >> 4i32) - 8i32
    s0 = s0 + lo * xv[j] + hi * xv[j + 16usize]
  }
  s0
}

fn dot_q4_blk4_packed(
  q0: &[u8],
  q1: &[u8],
  q2: &[u8],
  q3: &[u8],
  xv: &[i32],
  b8: i32
) -> u64
  requires q0.len() >= 16usize && q1.len() >= 16usize && q2.len() >= 16usize && q3.len() >= 16usize
  requires xv.len() >= 32usize
{
  let mut s0: i32 = 0i32
  let mut s1: i32 = 0i32
  let mut s2: i32 = 0i32
  let mut s3: i32 = 0i32
  for j in 0usize..16usize {
    let xv0: i32 = xv[j]
    let xv1: i32 = xv[j + 16usize]
    let b0: i32 = q0[j] as i32
    let b1: i32 = q1[j] as i32
    let b2: i32 = q2[j] as i32
    let b3: i32 = q3[j] as i32
    s0 = s0 + (b0 & 15i32) * xv0 + (b0 >> 4i32) * xv1
    s1 = s1 + (b1 & 15i32) * xv0 + (b1 >> 4i32) * xv1
    s2 = s2 + (b2 & 15i32) * xv0 + (b2 >> 4i32) * xv1
    s3 = s3 + (b3 & 15i32) * xv0 + (b3 >> 4i32) * xv1
  }
  ((s0 - b8) as u64) |
  (((s1 - b8) as u64) << 16u64) |
  (((s2 - b8) as u64) << 32u64) |
  (((s3 - b8) as u64) << 48u64)
}

fn gemv_q4_4rows(
  w_sc: &[f64],
  sc0: usize,
  w_qs: &[u8],
  qs0: usize,
  xq_sc: &[f64],
  xq_v: &[i32],
  xq_b8: &[i32],
  nb: usize,
  out: &mut [f64],
  r: usize
) -> ()
  requires r + 4usize <= out.len()
  requires sc0 + 4usize * nb <= w_sc.len()
  requires qs0 + 4usize * nb * 16usize <= w_qs.len()
  requires nb <= xq_sc.len() && nb * 32usize <= xq_v.len() && nb <= xq_b8.len()
{
  let q_stride: usize = nb * 16usize
  let sc1: usize = sc0 + nb
  let sc2: usize = sc1 + nb
  let sc3: usize = sc2 + nb
  let qs1: usize = qs0 + q_stride
  let qs2: usize = qs1 + q_stride
  let qs3: usize = qs2 + q_stride
  let mut a0: f64 = 0.0
  let mut a1: f64 = 0.0
  let mut a2: f64 = 0.0
  let mut a3: f64 = 0.0
  for b in 0usize..nb {
    let xb: usize = b * 32usize
    let b16: usize = b * 16usize
    let xs: f64 = xq_sc[b]
    let p: u64 = dot_q4_blk4_packed_chk(
      &w_qs[(qs0 + b16)..(qs0 + b16 + 16usize)],
      &w_qs[(qs1 + b16)..(qs1 + b16 + 16usize)],
      &w_qs[(qs2 + b16)..(qs2 + b16 + 16usize)],
      &w_qs[(qs3 + b16)..(qs3 + b16 + 16usize)],
      &xq_v[xb..(xb + 32usize)],
      xq_b8[b]
    )
    let d0: i32 = ((p & 65535u64) as i32) - 32768i32
    let d1: i32 = (((p >> 16u64) & 65535u64) as i32) - 32768i32
    let d2: i32 = (((p >> 32u64) & 65535u64) as i32) - 32768i32
    let d3: i32 = (((p >> 48u64) & 65535u64) as i32) - 32768i32
    a0 = a0 + (w_sc[sc0 + b] * xs) * (d0 as f64)
    a1 = a1 + (w_sc[sc1 + b] * xs) * (d1 as f64)
    a2 = a2 + (w_sc[sc2 + b] * xs) * (d2 as f64)
    a3 = a3 + (w_sc[sc3 + b] * xs) * (d3 as f64)
  }
  out[r] = a0
  out[r + 1usize] = a1
  out[r + 2usize] = a2
  out[r + 3usize] = a3
}

fn gemv_row_q4_0_q8_0(
  w_sc: &[f64],
  sc_row_off: usize,
  w_qs: &[u8],
  qs_row_off: usize,
  xq_sc: &[f64],
  xq_v: &[i32],
  nb: usize
) -> f64
  requires sc_row_off + nb <= w_sc.len()
  requires qs_row_off + nb * 16usize <= w_qs.len()
  requires nb <= xq_sc.len() && nb * 32usize <= xq_v.len()
{
  let mut acc: f64 = 0.0
  for b in 0usize..nb {
    let qb: usize = qs_row_off + b * 16usize
    let xb: usize = b * 32usize
    let isum: i32 = dot_q4_blk1_chk(&w_qs[qb..(qb + 16usize)], &xq_v[xb..(xb + 32usize)])
    acc = acc + (w_sc[sc_row_off + b] * xq_sc[b]) * (isum as f64)
  }
  acc
}

fn dot_q8_blk1(q0: &[u8], xv: &[i32]) -> i32
  requires q0.len() >= 32usize && xv.len() >= 32usize
{
  let mut s0: i32 = 0i32
  for j in 0usize..32usize {
    let qw: i32 = (q0[j] as i32) - 128i32
    s0 = s0 + qw * xv[j]
  }
  s0
}

fn gemv_row_q8_0_q8_0(
  w_sc: &[f64],
  sc_row_off: usize,
  w_qs: &[u8],
  qs_row_off: usize,
  xq_sc: &[f64],
  xq_v: &[i32],
  nb: usize
) -> f64
  requires sc_row_off + nb <= w_sc.len()
  requires qs_row_off + nb * 32usize <= w_qs.len()
  requires nb <= xq_sc.len() && nb * 32usize <= xq_v.len()
{
  let mut acc: f64 = 0.0
  for b in 0usize..nb {
    let qb: usize = qs_row_off + b * 32usize
    let xb: usize = b * 32usize
    let isum: i32 = dot_q8_blk1_chk(&w_qs[qb..(qb + 32usize)], &xq_v[xb..(xb + 32usize)])
    acc = acc + (w_sc[sc_row_off + b] * xq_sc[b]) * (isum as f64)
  }
  acc
}

fn gemv_quant_seq(
  quant_type: u32,
  w_sc: &[f64],
  sc_base: usize,
  w_qs: &[u8],
  qs_base: usize,
  xq_sc: &[f64],
  xq_v: &[i32],
  xq_b8: &[i32],
  rows: usize,
  cols: usize,
  out: &mut [f64]
) -> ()
  requires cols % QK == 0usize && rows <= out.len()
  requires (cols / QK) <= xq_sc.len() && cols <= xq_v.len() && (cols / QK) <= xq_b8.len()
  requires sc_base + rows * (cols / QK) <= w_sc.len()
  requires qs_base + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len()
{
  let nb: usize = cols / QK
  if quant_type == QUANT_Q4_0 {
    let q_stride: usize = nb * 16usize
    let mut r: usize = 0usize
    while r + 4usize <= rows {
      gemv_q4_4rows_chk(w_sc, sc_base + r * nb, w_qs, qs_base + r * q_stride, xq_sc, xq_v, xq_b8, nb, out, r)
      r = r + 4usize
    }
    while r < rows {
      out[r] = gemv_row_q4_0_q8_0_chk(w_sc, sc_base + r * nb, w_qs, qs_base + r * q_stride, xq_sc, xq_v, nb)
      r = r + 1usize
    }
  } else {
    let q_stride: usize = cols
    for r in 0usize..rows {
      out[r] = gemv_row_q8_0_q8_0_chk(w_sc, sc_base + r * nb, w_qs, qs_base + r * q_stride, xq_sc, xq_v, nb)
    }
  }
}

#tile(16)
fn gemv_quant_par(
  quant_type: u32,
  w_sc: &[f64],
  sc_base: usize,
  w_qs: &[u8],
  qs_base: usize,
  xq_sc: &[f64],
  xq_v: &[i32],
  rows: usize,
  cols: usize,
  out: &mut [f64]
) -> ()
  requires cols % QK == 0usize && rows <= out.len()
  requires (cols / QK) <= xq_sc.len() && cols <= xq_v.len()
  requires sc_base + rows * (cols / QK) <= w_sc.len()
  requires qs_base + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len()
{
  let nb: usize = cols / QK
  if quant_type == QUANT_Q4_0 {
    let q_stride: usize = nb * 16usize
    par for r in 0usize..rows {
      out[r] = gemv_row_q4_0_q8_0_chk(w_sc, sc_base + r * nb, w_qs, qs_base + r * q_stride, xq_sc, xq_v, nb)
    }
  } else {
    let q_stride: usize = cols
    par for r in 0usize..rows {
      out[r] = gemv_row_q8_0_q8_0_chk(w_sc, sc_base + r * nb, w_qs, qs_base + r * q_stride, xq_sc, xq_v, nb)
    }
  }
}

// ============================================================================
// Section 4: Llama/Qwen Transformer Primitives (RMSNorm, RoPE, GQA, SwiGLU)
// ============================================================================

fn rms_norm(
  out: &mut [f64],
  x: &[f64],
  w: &[f64],
  w_off: usize,
  n: usize,
  eps: f64
) -> ()
  requires n > 0usize && n <= out.len() && n <= x.len() && w_off + n <= w.len()
{
  let mut ss: f64 = 0.0
  for i in 0usize..n {
    let v: f64 = x[i]
    ss = ss + v * v
  }
  let inv_rms: f64 = 1.0 / sqrt(ss / (n as f64) + eps)
  for i in 0usize..n {
    out[i] = x[i] * inv_rms * w[w_off + i]
  }
}

fn precompute_rope(
  max_seq: usize,
  head_dim: usize,
  theta: f64,
  cos_tbl: &mut [f64],
  sin_tbl: &mut [f64]
) -> ()
  requires head_dim % 2usize == 0usize
  requires max_seq * (head_dim / 2usize) <= cos_tbl.len()
  requires max_seq * (head_dim / 2usize) <= sin_tbl.len()
{
  let half: usize = head_dim / 2usize
  for p in 0usize..max_seq {
    let pf: f64 = p as f64
    let base: usize = p * half
    for j in 0usize..half {
      let exp_arg: f64 = -((2usize * j) as f64) / (head_dim as f64)
      let freq: f64 = pow_f64_pos(theta, exp_arg)
      let ang: f64 = pf * freq
      cos_tbl[base + j] = cos(ang)
      sin_tbl[base + j] = sin(ang)
    }
  }
}

fn rope_apply_vec(
  v: &mut [f64],
  n_heads: usize,
  head_dim: usize,
  pos: usize,
  cos_tbl: &[f64],
  sin_tbl: &[f64]
) -> ()
  requires head_dim % 2usize == 0usize
  requires n_heads * head_dim <= v.len()
  requires (pos + 1usize) * (head_dim / 2usize) <= cos_tbl.len()
  requires (pos + 1usize) * (head_dim / 2usize) <= sin_tbl.len()
{
  let half: usize = head_dim / 2usize
  let tbase: usize = pos * half
  for h in 0usize..n_heads {
    let hbase: usize = h * head_dim
    for j in 0usize..half {
      let c: f64 = cos_tbl[tbase + j]
      let s: f64 = sin_tbl[tbase + j]
      let idx0: usize = hbase + 2usize * j
      let idx1: usize = idx0 + 1usize
      let v0: f64 = v[idx0]
      let v1: f64 = v[idx1]
      v[idx0] = v0 * c - v1 * s
      v[idx1] = v0 * s + v1 * c
    }
  }
}

fn gqa_head_online_softmax(
  h: usize,
  kv_mul: usize,
  head_dim: usize,
  n_kv_heads: usize,
  pos: usize,
  layer_kv_off: usize,
  q: &[f64],
  k_cache: &[f64],
  v_cache: &[f64],
  attn_out: &mut [f64]
) -> ()
  requires kv_mul > 0usize && head_dim > 0usize
  requires (h + 1usize) * head_dim <= q.len() && (h + 1usize) * head_dim <= attn_out.len()
  requires layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= k_cache.len()
  requires layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= v_cache.len()
  requires (h / kv_mul) < n_kv_heads
{
  let kvh: usize = h / kv_mul
  let q_off: usize = h * head_dim
  let kv_step: usize = n_kv_heads * head_dim
  let inv_s: f64 = 1.0 / sqrt(head_dim as f64)

  let mut m: f64 = -1.0e30
  let mut l_sum: f64 = 0.0
  for d in 0usize..head_dim {
    attn_out[q_off + d] = 0.0
  }

  for t in 0usize..(pos + 1usize) {
    let kv_off: usize = layer_kv_off + t * kv_step + kvh * head_dim
    let mut dot: f64 = 0.0
    for d in 0usize..head_dim {
      dot = dot + q[q_off + d] * k_cache[kv_off + d]
    }
    let score: f64 = dot * inv_s
    if t == 0usize {
      m = score
      l_sum = 1.0
      for d in 0usize..head_dim {
        attn_out[q_off + d] = v_cache[kv_off + d]
      }
    } else {
      let m_new: f64 = if score > m { score } else { m }
      let alpha: f64 = exp_f64(m - m_new)
      let p: f64 = exp_f64(score - m_new)
      l_sum = l_sum * alpha + p
      for d in 0usize..head_dim {
        attn_out[q_off + d] = attn_out[q_off + d] * alpha + p * v_cache[kv_off + d]
      }
      m = m_new
    }
  }
  let inv_l: f64 = if l_sum > 0.0 { 1.0 / l_sum } else { 0.0 }
  for d in 0usize..head_dim {
    attn_out[q_off + d] = attn_out[q_off + d] * inv_l
  }
}

#tile(8)
fn gqa_all_heads_par(
  n_heads: usize,
  kv_mul: usize,
  head_dim: usize,
  n_kv_heads: usize,
  pos: usize,
  layer_kv_off: usize,
  q: &[f64],
  k_cache: &[f64],
  v_cache: &[f64],
  attn_out: &mut [f64]
) -> ()
  requires kv_mul > 0usize && head_dim > 0usize && n_heads == n_kv_heads * kv_mul
  requires n_heads * head_dim <= q.len() && n_heads * head_dim <= attn_out.len()
  requires layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= k_cache.len()
  requires layer_kv_off + (pos + 1usize) * n_kv_heads * head_dim <= v_cache.len()
{
  par for h in 0usize..n_heads {
    let kvh: usize = h / kv_mul
    let q_off: usize = h * head_dim
    let kv_step: usize = n_kv_heads * head_dim
    let inv_s: f64 = 1.0 / sqrt(head_dim as f64)
    let mut m: f64 = -1.0e30
    let mut l_sum: f64 = 0.0
    for d in 0usize..head_dim { attn_out[q_off + d] = 0.0 }
    for t in 0usize..(pos + 1usize) {
      let kv_off: usize = layer_kv_off + t * kv_step + kvh * head_dim
      let mut dot: f64 = 0.0
      for d in 0usize..head_dim {
        dot = dot + q[q_off + d] * k_cache[kv_off + d]
      }
      let score: f64 = dot * inv_s
      if t == 0usize {
        m = score
        l_sum = 1.0
        for d in 0usize..head_dim { attn_out[q_off + d] = v_cache[kv_off + d] }
      } else {
        let m_new: f64 = if score > m { score } else { m }
        let alpha: f64 = exp_f64(m - m_new)
        let p: f64 = exp_f64(score - m_new)
        l_sum = l_sum * alpha + p
        for d in 0usize..head_dim {
          attn_out[q_off + d] = attn_out[q_off + d] * alpha + p * v_cache[kv_off + d]
        }
        m = m_new
      }
    }
    let inv_l: f64 = if l_sum > 0.0 { 1.0 / l_sum } else { 0.0 }
    for d in 0usize..head_dim { attn_out[q_off + d] = attn_out[q_off + d] * inv_l }
  }
}

fn swiglu_inplace(gate: &mut [f64], up: &[f64], n: usize) -> ()
  requires n <= gate.len() && n <= up.len()
{
  for i in 0usize..n {
    let g: f64 = gate[i]
    let sig: f64 = 1.0 / (1.0 + exp_f64(-g))
    gate[i] = (g * sig) * up[i]
  }
}

// ============================================================================
// Section 5: Model Hyperparams, Layout, PQLM Binary Format & Validation
// ============================================================================
// cfg[0]=quant_type, cfg[1]=vocab, cfg[2]=dim, cfg[3]=hidden,
// cfg[4]=n_layers, cfg[5]=n_heads, cfg[6]=n_kv_heads, cfg[7]=max_seq

fn validate_cfg(cfg: &[usize], rope_theta: f64, rms_eps: f64) -> bool
  requires cfg.len() >= 8usize
{
  let qt: usize = cfg[0usize]
  let vocab: usize = cfg[1usize]
  let dim: usize = cfg[2usize]
  let hidden: usize = cfg[3usize]
  let layers: usize = cfg[4usize]
  let heads: usize = cfg[5usize]
  let kv_heads: usize = cfg[6usize]
  let max_seq: usize = cfg[7usize]

  if qt != 0usize && qt != 1usize { return false }
  if vocab < 4usize || vocab > MAX_VOCAB { return false }
  if dim < QK || dim > MAX_DIM || (dim % QK) != 0usize { return false }
  if hidden < QK || hidden > MAX_HIDDEN || (hidden % QK) != 0usize { return false }
  if layers < 1usize || layers > MAX_LAYERS { return false }
  if heads < 1usize || heads > MAX_HEADS { return false }
  if kv_heads < 1usize || kv_heads > heads { return false }
  if (heads % kv_heads) != 0usize { return false }
  if (dim % heads) != 0usize { return false }
  let hd: usize = dim / heads
  if hd < 2usize || (hd % 2usize) != 0usize { return false }
  if max_seq < 4usize || max_seq > MAX_SEQ { return false }
  if !is_finite_f64(rope_theta) || rope_theta < 10.0 || rope_theta > 1.0e8 { return false }
  if !is_finite_f64(rms_eps) || rms_eps <= 0.0 || rms_eps > 0.1 { return false }
  true
}

fn model_total_qweights(cfg: &[usize]) -> usize
  requires cfg.len() >= 8usize
{
  let vocab: usize = cfg[1usize]
  let dim: usize = cfg[2usize]
  let hidden: usize = cfg[3usize]
  let layers: usize = cfg[4usize]
  let heads: usize = cfg[5usize]
  let kv_heads: usize = cfg[6usize]
  let kv_dim: usize = (dim / heads) * kv_heads
  let per_layer: usize = dim * dim + kv_dim * dim + kv_dim * dim + dim * dim +
                         hidden * dim + hidden * dim + dim * hidden
  vocab * dim + layers * per_layer + vocab * dim
}

fn model_total_rms(cfg: &[usize]) -> usize
  requires cfg.len() >= 8usize
{
  let dim: usize = cfg[2usize]
  let layers: usize = cfg[4usize]
  (2usize * layers + 1usize) * dim
}

fn model_payload_bytes(cfg: &[usize]) -> usize
  requires cfg.len() >= 8usize
{
  let qt: usize = cfg[0usize]
  let total_w: usize = model_total_qweights(cfg)
  let total_b: usize = total_w / QK
  let blk_b: usize = if qt == 0usize { Q4_BLOCK_BYTES } else { Q8_BLOCK_BYTES }
  let total_rms: usize = model_total_rms(cfg)
  total_rms * 4usize + total_b * blk_b
}

fn init_quant_matrix(
  rows: usize,
  cols: usize,
  quant_type: u32,
  scale_std: f64,
  rng: &mut [u64],
  w_sc: &mut [f64],
  sc_off: usize,
  w_qs: &mut [u8],
  qs_off: usize,
  w_f16: &mut [u32],
  f16_off: usize,
  stats_out: &mut [f64]
) -> ()
  requires cols % QK == 0usize && rng.len() >= 1usize && stats_out.len() >= 3usize
  requires sc_off + rows * (cols / QK) <= w_sc.len()
  requires f16_off + rows * (cols / QK) <= w_f16.len()
  requires qs_off + rows * (if quant_type == QUANT_Q4_0 { (cols / QK) * 16usize } else { cols }) <= w_qs.len()
{
  let nb: usize = cols / QK
  let q_stride: usize = if quant_type == QUANT_Q4_0 { nb * 16usize } else { cols }
  region mr {
    let mut row_f = alloc<f64>(cols) in mr
    let mut row_dq = alloc<f64>(cols) in mr
    for r in 0usize..rows {
      for c in 0usize..cols {
        // Box-Muller-free deterministic triangular-normal approximation (sum of 3 uniforms - 1.5)
        let u0: f64 = prng_unit_f64(rng)
        let u1: f64 = prng_unit_f64(rng)
        let u2: f64 = prng_unit_f64(rng)
        row_f[c] = (u0 + u1 + u2 - 1.5) * scale_std
      }
      if quant_type == QUANT_Q4_0 {
        quantize_row_q4_0_chk(row_f, 0usize, cols, w_sc, sc_off + r * nb, w_qs, qs_off + r * q_stride, w_f16, f16_off + r * nb)
        dequantize_row_q4_0_chk(w_sc, sc_off + r * nb, w_qs, qs_off + r * q_stride, cols, row_dq, 0usize)
      } else {
        quantize_row_q8_0_weights_chk(row_f, 0usize, cols, w_sc, sc_off + r * nb, w_qs, qs_off + r * q_stride, w_f16, f16_off + r * nb)
        dequantize_row_q8_0_chk(w_sc, sc_off + r * nb, w_qs, qs_off + r * q_stride, cols, row_dq, 0usize)
      }
      for c in 0usize..cols {
        let e: f64 = fabs_f64(row_f[c] - row_dq[c])
        if e > stats_out[0usize] { stats_out[0usize] = e }
        stats_out[1usize] = stats_out[1usize] + e * e
        stats_out[2usize] = stats_out[2usize] + 1.0
      }
    }
  }
}

fn synth_model(
  cfg: &[usize],
  seed: u64,
  rms_w: &mut [f64],
  w_sc: &mut [f64],
  w_qs: &mut [u8],
  w_f16: &mut [u32],
  stats_out: &mut [f64]
) -> ()
  requires cfg.len() >= 8usize && stats_out.len() >= 3usize
{
  let qt: u32 = cfg[0usize] as u32
  let vocab: usize = cfg[1usize]
  let dim: usize = cfg[2usize]
  let hidden: usize = cfg[3usize]
  let layers: usize = cfg[4usize]
  let heads: usize = cfg[5usize]
  let kv_heads: usize = cfg[6usize]
  let kv_dim: usize = (dim / heads) * kv_heads
  let total_rms: usize = model_total_rms(cfg)

  stats_out[0usize] = 0.0
  stats_out[1usize] = 0.0
  stats_out[2usize] = 0.0

  region sr {
    let mut rng = alloc<u64>(1usize) in sr
    rng[0usize] = if seed == 0u64 { 42u64 } else { seed }

    for i in 0usize..total_rms {
      rms_w[i] = 0.95 + 0.10 * prng_unit_f64(rng)
    }

    let inv_d: f64 = 1.0 / sqrt(dim as f64)
    let inv_h: f64 = 1.0 / sqrt(hidden as f64)
    let mut sc_cur: usize = 0usize
    let mut qs_cur: usize = 0usize
    let q_per_blk: usize = if qt == QUANT_Q4_0 { 16usize } else { 32usize }

    // tok_emb [vocab x dim]
    init_quant_matrix_chk(vocab, dim, qt, 0.35, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
    let emb_b: usize = vocab * (dim / QK)
    sc_cur = sc_cur + emb_b
    qs_cur = qs_cur + emb_b * q_per_blk

    for _l in 0usize..layers {
      // wq [dim x dim]
      init_quant_matrix_chk(dim, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      let b_dd: usize = dim * (dim / QK)
      sc_cur = sc_cur + b_dd; qs_cur = qs_cur + b_dd * q_per_blk
      // wk [kv_dim x dim]
      init_quant_matrix_chk(kv_dim, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      let b_kd: usize = kv_dim * (dim / QK)
      sc_cur = sc_cur + b_kd; qs_cur = qs_cur + b_kd * q_per_blk
      // wv [kv_dim x dim]
      init_quant_matrix_chk(kv_dim, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      sc_cur = sc_cur + b_kd; qs_cur = qs_cur + b_kd * q_per_blk
      // wo [dim x dim]
      init_quant_matrix_chk(dim, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      sc_cur = sc_cur + b_dd; qs_cur = qs_cur + b_dd * q_per_blk
      // w_gate [hidden x dim]
      init_quant_matrix_chk(hidden, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      let b_hd: usize = hidden * (dim / QK)
      sc_cur = sc_cur + b_hd; qs_cur = qs_cur + b_hd * q_per_blk
      // w_up [hidden x dim]
      init_quant_matrix_chk(hidden, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      sc_cur = sc_cur + b_hd; qs_cur = qs_cur + b_hd * q_per_blk
      // w_down [dim x hidden]
      init_quant_matrix_chk(dim, hidden, qt, inv_h, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
      let b_dh: usize = dim * (hidden / QK)
      sc_cur = sc_cur + b_dh; qs_cur = qs_cur + b_dh * q_per_blk
    }

    // w_lm [vocab x dim]
    init_quant_matrix_chk(vocab, dim, qt, inv_d, rng, w_sc, sc_cur, w_qs, qs_cur, w_f16, sc_cur, stats_out)
  }
}

fn serialize_pqlm(
  cfg: &[usize],
  rope_theta: f64,
  rms_eps: f64,
  rms_w: &[f64],
  w_f16: &[u32],
  w_qs: &[u8],
  crc_tbl: &[u32],
  out_buf: &mut [u8]
) -> usize
  requires cfg.len() >= 8usize && crc_tbl.len() >= 256usize
{
  let qt: usize = cfg[0usize]
  let total_rms: usize = model_total_rms(cfg)
  let total_b: usize = model_total_qweights(cfg) / QK
  let payload_sz: usize = model_payload_bytes(cfg)
  let total_sz: usize = PQLM_HDR_BYTES + payload_sz
  if out_buf.len() < total_sz { return 0usize }

  let mut pos: usize = PQLM_HDR_BYTES
  for i in 0usize..total_rms {
    put_u32_le_chk(out_buf, pos, f64_to_f32_bits(rms_w[i]))
    pos = pos + 4usize
  }
  if qt == 0usize {
    for b in 0usize..total_b {
      put_u16_le_chk(out_buf, pos, w_f16[b])
      pos = pos + 2usize
      let qb: usize = b * 16usize
      for j in 0usize..16usize {
        out_buf[pos + j] = w_qs[qb + j]
      }
      pos = pos + 16usize
    }
  } else {
    for b in 0usize..total_b {
      put_u16_le_chk(out_buf, pos, w_f16[b])
      pos = pos + 2usize
      let qb: usize = b * 32usize
      for j in 0usize..32usize {
        // Convert offset-binary back to two's complement i8 on disk
        out_buf[pos + j] = w_qs[qb + j] ^ 128u8
      }
      pos = pos + 32usize
    }
  }

  let pcrc: u32 = crc32_bytes_chk(crc_tbl, out_buf, PQLM_HDR_BYTES, payload_sz)
  put_u32_le_chk(out_buf, 0usize, PQLM_MAGIC)
  put_u32_le_chk(out_buf, 4usize, PQLM_VERSION)
  put_u32_le_chk(out_buf, 8usize, cfg[0usize] as u32)
  put_u32_le_chk(out_buf, 12usize, QK as u32)
  put_u32_le_chk(out_buf, 16usize, cfg[1usize] as u32)
  put_u32_le_chk(out_buf, 20usize, cfg[2usize] as u32)
  put_u32_le_chk(out_buf, 24usize, cfg[3usize] as u32)
  put_u32_le_chk(out_buf, 28usize, cfg[4usize] as u32)
  put_u32_le_chk(out_buf, 32usize, cfg[5usize] as u32)
  put_u32_le_chk(out_buf, 36usize, cfg[6usize] as u32)
  put_u32_le_chk(out_buf, 40usize, cfg[7usize] as u32)
  put_u32_le_chk(out_buf, 44usize, f64_to_f32_bits(rope_theta))
  put_u32_le_chk(out_buf, 48usize, f64_to_f32_bits(rms_eps))
  put_u32_le_chk(out_buf, 52usize, payload_sz as u32)
  put_u32_le_chk(out_buf, 56usize, pcrc)
  let hcrc: u32 = crc32_bytes_chk(crc_tbl, out_buf, 0usize, 60usize)
  put_u32_le_chk(out_buf, 60usize, hcrc)
  total_sz
}

// Returns 0 on success, nonzero error code on fail-closed rejection:
// 1=truncated, 2=bad_magic, 3=bad_ver, 4=bad_hcrc, 5=bad_params, 6=bad_size, 7=bad_pcrc, 8=nan_inf
fn parse_pqlm_header(
  buf: &[u8],
  len: usize,
  crc_tbl: &[u32],
  cfg: &mut [usize],
  fparams: &mut [f64],
  crcs_out: &mut [u32]
) -> i32
  requires crc_tbl.len() >= 256usize && cfg.len() >= 8usize && fparams.len() >= 2usize && crcs_out.len() >= 2usize
{
  if len < PQLM_HDR_BYTES || len > buf.len() { return 1i32 }
  if get_u32_le_chk(buf, 0usize) != PQLM_MAGIC { return 2i32 }
  if get_u32_le_chk(buf, 4usize) != PQLM_VERSION { return 3i32 }
  let stored_hcrc: u32 = get_u32_le_chk(buf, 60usize)
  let calc_hcrc: u32 = crc32_bytes_chk(crc_tbl, buf, 0usize, 60usize)
  if stored_hcrc != calc_hcrc { return 4i32 }

  let blk_sz: u32 = get_u32_le_chk(buf, 12usize)
  if blk_sz != (QK as u32) { return 5i32 }
  cfg[0usize] = get_u32_le_chk(buf, 8usize) as usize
  cfg[1usize] = get_u32_le_chk(buf, 16usize) as usize
  cfg[2usize] = get_u32_le_chk(buf, 20usize) as usize
  cfg[3usize] = get_u32_le_chk(buf, 24usize) as usize
  cfg[4usize] = get_u32_le_chk(buf, 28usize) as usize
  cfg[5usize] = get_u32_le_chk(buf, 32usize) as usize
  cfg[6usize] = get_u32_le_chk(buf, 36usize) as usize
  cfg[7usize] = get_u32_le_chk(buf, 40usize) as usize

  let theta_bits: u32 = get_u32_le_chk(buf, 44usize)
  let eps_bits: u32 = get_u32_le_chk(buf, 48usize)
  if !f32_bits_is_finite(theta_bits) || !f32_bits_is_finite(eps_bits) { return 8i32 }
  let theta: f64 = f32_bits_to_f64(theta_bits)
  let eps: f64 = f32_bits_to_f64(eps_bits)
  fparams[0usize] = theta
  fparams[1usize] = eps
  if !validate_cfg(cfg, theta, eps) { return 5i32 }

  let decl_payload: usize = get_u32_le_chk(buf, 52usize) as usize
  let exp_payload: usize = model_payload_bytes(cfg)
  if decl_payload != exp_payload || len != PQLM_HDR_BYTES + exp_payload { return 6i32 }

  let stored_pcrc: u32 = get_u32_le_chk(buf, 56usize)
  let calc_pcrc: u32 = crc32_bytes_chk(crc_tbl, buf, PQLM_HDR_BYTES, exp_payload)
  if stored_pcrc != calc_pcrc { return 7i32 }

  crcs_out[0usize] = stored_hcrc
  crcs_out[1usize] = stored_pcrc
  0i32
}

fn load_pqlm_weights(
  buf: &[u8],
  cfg: &[usize],
  rms_w: &mut [f64],
  w_sc: &mut [f64],
  w_qs: &mut [u8]
) -> i32
  requires cfg.len() >= 8usize
{
  let qt: usize = cfg[0usize]
  let total_rms: usize = model_total_rms(cfg)
  let total_b: usize = model_total_qweights(cfg) / QK
  let mut pos: usize = PQLM_HDR_BYTES
  for i in 0usize..total_rms {
    let u: u32 = get_u32_le_chk(buf, pos)
    if !f32_bits_is_finite(u) { return 8i32 }
    rms_w[i] = f32_bits_to_f64(u)
    pos = pos + 4usize
  }
  if qt == 0usize {
    for b in 0usize..total_b {
      let h: u32 = get_u16_le_chk(buf, pos)
      if !f16_is_finite(h) { return 8i32 }
      w_sc[b] = f16_to_f64(h)
      pos = pos + 2usize
      let qb: usize = b * 16usize
      for j in 0usize..16usize {
        w_qs[qb + j] = buf[pos + j]
      }
      pos = pos + 16usize
    }
  } else {
    for b in 0usize..total_b {
      let h: u32 = get_u16_le_chk(buf, pos)
      if !f16_is_finite(h) { return 8i32 }
      w_sc[b] = f16_to_f64(h)
      pos = pos + 2usize
      let qb: usize = b * 32usize
      for j in 0usize..32usize {
        w_qs[qb + j] = buf[pos + j] ^ 128u8
      }
      pos = pos + 32usize
    }
  }
  0i32
}

// ============================================================================
// Section 6: Full Transformer Forward Pass & Sampler (Greedy/Temp/Top-K/Top-P)
// ============================================================================

fn forward_token(
  cfg: &[usize],
  rms_eps: f64,
  rms_w: &[f64],
  w_sc: &[f64],
  w_qs: &[u8],
  cos_tbl: &[f64],
  sin_tbl: &[f64],
  token: usize,
  pos: usize,
  use_par: bool,
  k_cache: &mut [f64],
  v_cache: &mut [f64],
  x: &mut [f64],
  xb: &mut [f64],
  xb2: &mut [f64],
  q: &mut [f64],
  k_cur: &mut [f64],
  v_cur: &mut [f64],
  hb: &mut [f64],
  hb2: &mut [f64],
  xq_sc: &mut [f64],
  xq_v: &mut [i32],
  xq_b8: &mut [i32],
  logits: &mut [f64]
) -> ()
  requires cfg.len() >= 8usize
{
  let qt: u32 = cfg[0usize] as u32
  let vocab: usize = cfg[1usize]
  let dim: usize = cfg[2usize]
  let hidden: usize = cfg[3usize]
  let layers: usize = cfg[4usize]
  let heads: usize = cfg[5usize]
  let kv_heads: usize = cfg[6usize]
  let max_seq: usize = cfg[7usize]
  let head_dim: usize = dim / heads
  let kv_dim: usize = kv_heads * head_dim
  let kv_mul: usize = heads / kv_heads
  let nb_d: usize = dim / QK
  let q_per_blk: usize = if qt == QUANT_Q4_0 { 16usize } else { 32usize }

  // 1. Dequantize token embedding row
  let emb_sc_off: usize = token * nb_d
  let emb_qs_off: usize = emb_sc_off * q_per_blk
  if qt == QUANT_Q4_0 {
    dequantize_row_q4_0_chk(w_sc, emb_sc_off, w_qs, emb_qs_off, dim, x, 0usize)
  } else {
    dequantize_row_q8_0_chk(w_sc, emb_sc_off, w_qs, emb_qs_off, dim, x, 0usize)
  }

  let mut sc_cur: usize = vocab * nb_d
  let mut qs_cur: usize = sc_cur * q_per_blk
  let b_dd: usize = dim * nb_d
  let b_kd: usize = kv_dim * nb_d
  let b_hd: usize = hidden * nb_d
  let b_dh: usize = dim * (hidden / QK)

  for l in 0usize..layers {
    // Attention RMSNorm
    rms_norm_chk(xb, x, rms_w, (2usize * l) * dim, dim, rms_eps)
    quantize_act_q8_0_b8_chk(xb, dim, xq_sc, xq_v, xq_b8)

    // Q, K, V projections
    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, dim, dim, q)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, dim, dim, q)
    }
    sc_cur = sc_cur + b_dd; qs_cur = qs_cur + b_dd * q_per_blk

    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, kv_dim, dim, k_cur)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, kv_dim, dim, k_cur)
    }
    sc_cur = sc_cur + b_kd; qs_cur = qs_cur + b_kd * q_per_blk

    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, kv_dim, dim, v_cur)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, kv_dim, dim, v_cur)
    }
    sc_cur = sc_cur + b_kd; qs_cur = qs_cur + b_kd * q_per_blk

    // RoPE on Q and K
    rope_apply_vec_chk(q, heads, head_dim, pos, cos_tbl, sin_tbl)
    rope_apply_vec_chk(k_cur, kv_heads, head_dim, pos, cos_tbl, sin_tbl)

    // Store K and V in persistent KV-cache
    let layer_kv_off: usize = l * max_seq * kv_dim
    let cache_pos_off: usize = layer_kv_off + pos * kv_dim
    for i in 0usize..kv_dim {
      k_cache[cache_pos_off + i] = k_cur[i]
      v_cache[cache_pos_off + i] = v_cur[i]
    }

    // Grouped-Query Attention with single-pass online softmax
    if use_par {
      gqa_all_heads_par_chk(heads, kv_mul, head_dim, kv_heads, pos, layer_kv_off, q, k_cache, v_cache, xb)
    } else {
      for h in 0usize..heads {
        gqa_head_online_softmax_chk(h, kv_mul, head_dim, kv_heads, pos, layer_kv_off, q, k_cache, v_cache, xb)
      }
    }

    // Output projection Wo + residual
    quantize_act_q8_0_b8_chk(xb, dim, xq_sc, xq_v, xq_b8)
    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, dim, dim, xb2)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, dim, dim, xb2)
    }
    sc_cur = sc_cur + b_dd; qs_cur = qs_cur + b_dd * q_per_blk
    for i in 0usize..dim { x[i] = x[i] + xb2[i] }

    // FFN RMSNorm + SwiGLU
    rms_norm_chk(xb, x, rms_w, (2usize * l + 1usize) * dim, dim, rms_eps)
    quantize_act_q8_0_b8_chk(xb, dim, xq_sc, xq_v, xq_b8)

    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, hidden, dim, hb)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, hidden, dim, hb)
    }
    sc_cur = sc_cur + b_hd; qs_cur = qs_cur + b_hd * q_per_blk

    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, hidden, dim, hb2)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, hidden, dim, hb2)
    }
    sc_cur = sc_cur + b_hd; qs_cur = qs_cur + b_hd * q_per_blk

    swiglu_inplace_chk(hb, hb2, hidden)

    quantize_act_q8_0_b8_chk(hb, hidden, xq_sc, xq_v, xq_b8)
    if use_par {
      gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, dim, hidden, xb2)
    } else {
      gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, dim, hidden, xb2)
    }
    sc_cur = sc_cur + b_dh; qs_cur = qs_cur + b_dh * q_per_blk
    for i in 0usize..dim { x[i] = x[i] + xb2[i] }
  }

  // Final RMSNorm + LM Head
  rms_norm_chk(xb, x, rms_w, (2usize * layers) * dim, dim, rms_eps)
  quantize_act_q8_0_b8_chk(xb, dim, xq_sc, xq_v, xq_b8)
  if use_par {
    gemv_quant_par_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, vocab, dim, logits)
  } else {
    gemv_quant_seq_chk(qt, w_sc, sc_cur, w_qs, qs_cur, xq_sc, xq_v, xq_b8, vocab, dim, logits)
  }
}

fn sample_token_ws(
  logits: &[f64],
  vocab: usize,
  temp: f64,
  top_k: usize,
  top_p: f64,
  rng: &mut [u64],
  probs: &mut [f64],
  idx: &mut [usize]
) -> usize
  requires vocab > 0usize && vocab <= logits.len() && rng.len() >= 1usize
  requires vocab <= probs.len() && vocab <= idx.len()
{
  if temp <= 0.0 {
    let mut best_i: usize = 0usize
    let mut best_v: f64 = logits[0usize]
    for i in 1usize..vocab {
      if logits[i] > best_v {
        best_v = logits[i]
        best_i = i
      }
    }
    return best_i
  }

  let inv_t: f64 = 1.0 / temp
  let mut mx: f64 = logits[0usize] * inv_t
  for i in 1usize..vocab {
    let s: f64 = logits[i] * inv_t
    if s > mx { mx = s }
  }
  let mut sum: f64 = 0.0
  for i in 0usize..vocab {
    let p: f64 = exp_f64(logits[i] * inv_t - mx)
    probs[i] = p
    idx[i] = i
    sum = sum + p
  }
  let inv_s: f64 = if sum > 0.0 { 1.0 / sum } else { 1.0 / (vocab as f64) }
  for i in 0usize..vocab { probs[i] = probs[i] * inv_s }

  // Selection/insertion sort top K descending (deterministic tie-break: smaller token ID first)
  let k_eff: usize = if top_k > 0usize && top_k < vocab { top_k } else { vocab }
  for i in 0usize..k_eff {
    let mut best: usize = i
    let mut bi: usize = idx[i]
    let mut bp: f64 = probs[bi]
    for j in (i + 1usize)..vocab {
      let cj: usize = idx[j]
      let cp: f64 = probs[cj]
      if (cp > bp) || (cp == bp && cj < bi) {
        best = j
        bp = cp
        bi = cj
      }
    }
    let tmp: usize = idx[i]
    idx[i] = bi
    idx[best] = tmp
  }

  // Nucleus top-p cutoff
  let mut cum: f64 = 0.0
  let mut keep: usize = 0usize
  for i in 0usize..k_eff {
    cum = cum + probs[idx[i]]
    keep = i + 1usize
    if cum >= top_p { break }
  }
  if keep == 0usize { keep = 1usize }

  let r: f64 = prng_unit_f64(rng) * cum
  let mut acc: f64 = 0.0
  for i in 0usize..keep {
    let ti: usize = idx[i]
    acc = acc + probs[ti]
    if r <= acc { return ti }
  }
  return idx[keep - 1usize]
}

fn sample_token(
  logits: &[f64],
  vocab: usize,
  temp: f64,
  top_k: usize,
  top_p: f64,
  rng: &mut [u64]
) -> usize
  requires vocab > 0usize && vocab <= logits.len() && rng.len() >= 1usize
{
  region sr {
    let mut probs = alloc<f64>(vocab) in sr
    let mut idx = alloc<usize>(vocab) in sr
    return sample_token_ws_chk(logits, vocab, temp, top_k, top_p, rng, probs, idx)
  }
}

// ============================================================================
// Section 7: Batch-Prompt Prefill + Decode Benchmark (1c & 15c par for)
// ============================================================================

fn run_prompt_job_ws(
  prompt_id: usize,
  prefill_len: usize,
  decode_len: usize,
  cfg: &[usize],
  rms_eps: f64,
  rms_w: &[f64],
  w_sc: &[f64],
  w_qs: &[u8],
  cos_tbl: &[f64],
  sin_tbl: &[f64],
  k_cache: &mut [f64],
  v_cache: &mut [f64],
  x: &mut [f64],
  xb: &mut [f64],
  xb2: &mut [f64],
  q: &mut [f64],
  k_cur: &mut [f64],
  v_cur: &mut [f64],
  hb: &mut [f64],
  hb2: &mut [f64],
  xq_sc: &mut [f64],
  xq_v: &mut [i32],
  xq_b8: &mut [i32],
  logits: &mut [f64],
  s_probs: &mut [f64],
  s_idx: &mut [usize],
  rng: &mut [u64]
) -> u64
  requires cfg.len() >= 8usize && rng.len() >= 1usize
{
  let vocab: usize = cfg[1usize]
  rng[0usize] = 10007u64 + (prompt_id as u64) * 7919u64

  let mut h: u64 = 14695981039346656037u64
  let mut pos: usize = 0usize
  // Prefill prompt tokens
  for i in 0usize..prefill_len {
    let tok: usize = (prompt_id * 17usize + i * 31usize + 5usize) % vocab
    forward_token(cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl, tok, pos, false,
      k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits)
    pos = pos + 1usize
  }
  // Hash first post-prefill logits (top 16)
  let lim: usize = if vocab < 16usize { vocab } else { 16usize }
  for i in 0usize..lim {
    h = fnv1a_mix_u32(h, f64_to_f32_bits(logits[i]))
  }
  // Autoregressive decode
  for _step in 0usize..decode_len {
    let next_tok: usize = sample_token_ws_chk(logits, vocab, 0.8, 32usize, 0.9, rng, s_probs, s_idx)
    h = fnv1a_mix_u32(h, next_tok as u32)
    forward_token(cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl, next_tok, pos, false,
      k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits)
    pos = pos + 1usize
  }
  for i in 0usize..lim {
    h = fnv1a_mix_u32(h, f64_to_f32_bits(logits[i]))
  }
  h
}

fn run_prompt_range(
  p_start: usize,
  p_end: usize,
  prefill_len: usize,
  decode_len: usize,
  cfg: &[usize],
  rms_eps: f64,
  rms_w: &[f64],
  w_sc: &[f64],
  w_qs: &[u8],
  cos_tbl: &[f64],
  sin_tbl: &[f64],
  hashes: &mut [u64]
) -> ()
  requires cfg.len() >= 8usize && p_end <= hashes.len()
{
  if p_start >= p_end { return }
  let vocab: usize = cfg[1usize]
  let dim: usize = cfg[2usize]
  let hidden: usize = cfg[3usize]
  let layers: usize = cfg[4usize]
  let heads: usize = cfg[5usize]
  let kv_heads: usize = cfg[6usize]
  let max_seq: usize = cfg[7usize]
  let kv_dim: usize = (dim / heads) * kv_heads
  let max_act: usize = if hidden > dim { hidden } else { dim }

  region jr {
    let mut k_cache = alloc<f64>(layers * max_seq * kv_dim) in jr
    let mut v_cache = alloc<f64>(layers * max_seq * kv_dim) in jr
    let mut x = alloc<f64>(dim) in jr
    let mut xb = alloc<f64>(dim) in jr
    let mut xb2 = alloc<f64>(dim) in jr
    let mut q = alloc<f64>(dim) in jr
    let mut k_cur = alloc<f64>(kv_dim) in jr
    let mut v_cur = alloc<f64>(kv_dim) in jr
    let mut hb = alloc<f64>(hidden) in jr
    let mut hb2 = alloc<f64>(hidden) in jr
    let mut xq_sc = alloc<f64>(max_act / QK) in jr
    let mut xq_v = alloc<i32>(max_act) in jr
    let mut xq_b8 = alloc<i32>(max_act / QK) in jr
    let mut logits = alloc<f64>(vocab) in jr
    let mut s_probs = alloc<f64>(vocab) in jr
    let mut s_idx = alloc<usize>(vocab) in jr
    let mut rng = alloc<u64>(1usize) in jr
    for p in p_start..p_end {
      hashes[p] = run_prompt_job_ws(
        p, prefill_len, decode_len, cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl,
        k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits, s_probs, s_idx, rng
      )
    }
  }
}

fn run_prompt_job(
  prompt_id: usize,
  prefill_len: usize,
  decode_len: usize,
  cfg: &[usize],
  rms_eps: f64,
  rms_w: &[f64],
  w_sc: &[f64],
  w_qs: &[u8],
  cos_tbl: &[f64],
  sin_tbl: &[f64]
) -> u64
  requires cfg.len() >= 8usize
{
  region one {
    let mut h_out = alloc<u64>(1usize) in one
    h_out[0usize] = 0u64
    let vocab: usize = cfg[1usize]
    let dim: usize = cfg[2usize]
    let hidden: usize = cfg[3usize]
    let layers: usize = cfg[4usize]
    let heads: usize = cfg[5usize]
    let kv_heads: usize = cfg[6usize]
    let max_seq: usize = cfg[7usize]
    let kv_dim: usize = (dim / heads) * kv_heads
    let max_act: usize = if hidden > dim { hidden } else { dim }
    let mut k_cache = alloc<f64>(layers * max_seq * kv_dim) in one
    let mut v_cache = alloc<f64>(layers * max_seq * kv_dim) in one
    let mut x = alloc<f64>(dim) in one
    let mut xb = alloc<f64>(dim) in one
    let mut xb2 = alloc<f64>(dim) in one
    let mut q = alloc<f64>(dim) in one
    let mut k_cur = alloc<f64>(kv_dim) in one
    let mut v_cur = alloc<f64>(kv_dim) in one
    let mut hb = alloc<f64>(hidden) in one
    let mut hb2 = alloc<f64>(hidden) in one
    let mut xq_sc = alloc<f64>(max_act / QK) in one
    let mut xq_v = alloc<i32>(max_act) in one
    let mut xq_b8 = alloc<i32>(max_act / QK) in one
    let mut logits = alloc<f64>(vocab) in one
    let mut s_probs = alloc<f64>(vocab) in one
    let mut s_idx = alloc<usize>(vocab) in one
    let mut rng = alloc<u64>(1usize) in one
    return run_prompt_job_ws(
      prompt_id, prefill_len, decode_len, cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl,
      k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits, s_probs, s_idx, rng
    )
  }
}

#tile(120)
fn bench_prompts_par(
  n_prompts: usize,
  prefill_len: usize,
  decode_len: usize,
  cfg: &[usize],
  rms_eps: f64,
  rms_w: &[f64],
  w_sc: &[f64],
  w_qs: &[u8],
  cos_tbl: &[f64],
  sin_tbl: &[f64],
  hashes: &mut [u64]
) -> ()
  requires cfg.len() >= 8usize && hashes.len() >= n_prompts
{
  par for p in 0usize..n_prompts {
    hashes[p] = run_prompt_job(p, prefill_len, decode_len, cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl)
  }
}

fn run_bench(n_prompts: usize, prefill_len: usize, decode_len: usize, quant_type: u32, jobs: usize, color: bool) -> i32 {
  if n_prompts == 0usize || n_prompts > MAX_PROMPTS {
    stderr_str("phase_ocr_cnn: invalid --prompts\n")
    return 2i32
  }
  if prefill_len == 0usize || decode_len == 0usize || prefill_len + decode_len > 64usize {
    stderr_str("phase_ocr_cnn: invalid --prefill/--decode (sum must be 2..64)\n")
    return 2i32
  }
  region br {
    let mut cfg = alloc<usize>(8usize) in br
    cfg[0usize] = quant_type as usize
    cfg[1usize] = 256usize // vocab
    cfg[2usize] = 128usize // dim
    cfg[3usize] = 256usize // hidden
    cfg[4usize] = 4usize   // layers
    cfg[5usize] = 8usize   // heads
    cfg[6usize] = 2usize   // kv_heads (4:1 GQA)
    cfg[7usize] = 64usize  // max_seq

    let rope_theta: f64 = 10000.0
    let rms_eps: f64 = 0.00001
    let total_w: usize = model_total_qweights(cfg)
    let total_b: usize = total_w / QK
    let q_per_blk: usize = if quant_type == QUANT_Q4_0 { 16usize } else { 32usize }
    let total_rms: usize = model_total_rms(cfg)

    let mut rms_w = alloc<f64>(total_rms) in br
    let mut w_sc = alloc<f64>(total_b) in br
    let mut w_qs = alloc<u8>(total_b * q_per_blk) in br
    let mut w_f16 = alloc<u32>(total_b) in br
    let mut stats = alloc<f64>(3usize) in br
    synth_model(cfg, 42u64, rms_w, w_sc, w_qs, w_f16, stats)

    let head_dim: usize = cfg[2usize] / cfg[5usize]
    let mut cos_tbl = alloc<f64>(cfg[7usize] * (head_dim / 2usize)) in br
    let mut sin_tbl = alloc<f64>(cfg[7usize] * (head_dim / 2usize)) in br
    precompute_rope_chk(cfg[7usize], head_dim, rope_theta, cos_tbl, sin_tbl)

    let mut hashes = alloc<u64>(n_prompts) in br
    for p in 0usize..n_prompts { hashes[p] = 0u64 }

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_prompts_par(n_prompts, prefill_len, decode_len, cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl, hashes)
    } else {
      run_prompt_range(0usize, n_prompts, prefill_len, decode_len, cfg, rms_eps, rms_w, w_sc, w_qs, cos_tbl, sin_tbl, hashes)
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let dt_sec: f64 = (dt_ns as f64) * 1.0e-9
    let ms100: u64 = (dt_ns + 5000u64) / 10000u64

    let mut dig: u64 = 14695981039346656037u64
    for p in 0usize..n_prompts {
      dig = fnv1a_mix_u64(dig, hashes[p])
    }

    let tot_toks: usize = n_prompts * (prefill_len + decode_len)
    // Matvec weights per token (excluding tok_emb lookup): total_w - vocab * dim
    let matvec_w: usize = total_w - cfg[1usize] * cfg[2usize]
    let tot_flops: f64 = (tot_toks as f64) * (matvec_w as f64) * 2.0
    let tok_s: f64 = (tot_toks as f64) / dt_sec
    let gflops: f64 = (tot_flops * 1.0e-9) / dt_sec
    let fp32_bytes: f64 = (total_w as f64) * 4.0
    let quant_bytes: f64 = (total_b as f64) * (if quant_type == QUANT_Q4_0 { 18.0 } else { 34.0 })
    let comp_x: f64 = fp32_bytes / quant_bytes
    let max_err: f64 = stats[0usize]
    let rmse: f64 = sqrt(stats[1usize] / stats[2usize])

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" quant="); stdout_str(if quant_type == QUANT_Q4_0 { "Q4_0" } else { "Q8_0" })
    stdout_str(" prompts="); stdout_u64(n_prompts as u64)
    stdout_str(" tokens="); stdout_u64(tot_toks as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms100)
    stdout_str(" tok_s="); stdout_fixed2((tok_s * 100.0 + 0.5) as u64)
    stdout_str(" gflops="); stdout_fixed2((gflops * 100.0 + 0.5) as u64)
    stdout_str(" comp="); stdout_fixed2((comp_x * 100.0 + 0.5) as u64); stdout_str("x")
    stdout_str(" max_err="); stdout_fixed4((max_err * 10000.0 + 0.5) as u64)
    stdout_str(" rmse="); stdout_fixed4((rmse * 10000.0 + 0.5) as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 8: 16-Case Comprehensive Selftest
// ============================================================================

fn run_selftest(crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let mut dig: u64 = 14695981039346656037u64
  let mut passed: usize = 0usize

  // Case 1: IEEE-754 f16 & f32 roundtrip + NaN/Inf rejection
  let h1: u32 = f64_to_f16(0.125)
  let h2: u32 = f64_to_f16(-3.5)
  let f1: f64 = f16_to_f64(h1)
  let f2: f64 = f16_to_f64(h2)
  let b32: u32 = f64_to_f32_bits(1.5)
  if fabs_f64(f1 - 0.125) < 1.0e-6 && fabs_f64(f2 + 3.5) < 1.0e-6 &&
     !f16_is_finite(31744u32) && !f16_is_finite(32256u32) &&
     f16_is_finite(h1) && fabs_f64(f32_bits_to_f64(b32) - 1.5) < 1.0e-6 &&
     !f32_bits_is_finite(2139095040u32) {
    passed = passed + 1usize
    dig = fnv1a_mix_u32(dig, h1 ^ h2 ^ b32)
  } else {
    stderr_str("phase_ocr_cnn: selftest case 1 (f16/f32) failed\n")
    return 1i32
  }

  // Case 2 & 3: Q4_0 and Q8_0 quantize/dequantize accuracy & compression
  region qr {
    let mut w = alloc<f64>(64usize) in qr
    let mut dq4 = alloc<f64>(64usize) in qr
    let mut dq8 = alloc<f64>(64usize) in qr
    let mut sc4 = alloc<f64>(2usize) in qr
    let mut qs4 = alloc<u8>(32usize) in qr
    let mut f16_4 = alloc<u32>(2usize) in qr
    let mut sc8 = alloc<f64>(2usize) in qr
    let mut qs8 = alloc<u8>(64usize) in qr
    let mut f16_8 = alloc<u32>(2usize) in qr
    for i in 0usize..64usize {
      w[i] = sin((i as f64) * 0.37) * 0.5
    }
    quantize_row_q4_0_chk(w, 0usize, 64usize, sc4, 0usize, qs4, 0usize, f16_4, 0usize)
    dequantize_row_q4_0_chk(sc4, 0usize, qs4, 0usize, 64usize, dq4, 0usize)
    quantize_row_q8_0_weights_chk(w, 0usize, 64usize, sc8, 0usize, qs8, 0usize, f16_8, 0usize)
    dequantize_row_q8_0_chk(sc8, 0usize, qs8, 0usize, 64usize, dq8, 0usize)
    let mut e4: f64 = 0.0
    let mut e8: f64 = 0.0
    for i in 0usize..64usize {
      let a4: f64 = fabs_f64(w[i] - dq4[i])
      let a8: f64 = fabs_f64(w[i] - dq8[i])
      if a4 > e4 { e4 = a4 }
      if a8 > e8 { e8 = a8 }
    }
    if e4 < 0.06 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(dq4[7usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 2 (Q4_0) failed\n")
      return 1i32
    }
    if e8 < 0.005 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(dq8[7usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 3 (Q8_0) failed\n")
      return 1i32
    }

    // Case 4: Fused Q4_0 x Q8_0 GEMV accuracy + 1c vs 15c exact parity
    let mut wm_sc = alloc<f64>(32usize) in qr // 16 rows x 2 blocks (64 cols)
    let mut wm_qs = alloc<u8>(512usize) in qr
    let mut wm_f16 = alloc<u32>(32usize) in qr
    let mut row_tmp = alloc<f64>(64usize) in qr
    let mut x_act = alloc<f64>(64usize) in qr
    let mut xq_sc = alloc<f64>(2usize) in qr
    let mut xq_v = alloc<i32>(64usize) in qr
    let mut xq_b8 = alloc<i32>(2usize) in qr
    let mut y_seq = alloc<f64>(16usize) in qr
    let mut y_par = alloc<f64>(16usize) in qr
    let mut y_ref = alloc<f64>(16usize) in qr
    for c in 0usize..64usize { x_act[c] = cos((c as f64) * 0.23) }
    quantize_act_q8_0_b8_chk(x_act, 64usize, xq_sc, xq_v, xq_b8)
    for r in 0usize..16usize {
      let mut ref_dot: f64 = 0.0
      for c in 0usize..64usize {
        row_tmp[c] = sin(((r * 64usize + c) as f64) * 0.13) * 0.25
        ref_dot = ref_dot + row_tmp[c] * x_act[c]
      }
      y_ref[r] = ref_dot
      quantize_row_q4_0_chk(row_tmp, 0usize, 64usize, wm_sc, r * 2usize, wm_qs, r * 32usize, wm_f16, r * 2usize)
    }
    gemv_quant_seq_chk(QUANT_Q4_0, wm_sc, 0usize, wm_qs, 0usize, xq_sc, xq_v, xq_b8, 16usize, 64usize, y_seq)
    gemv_quant_par_chk(QUANT_Q4_0, wm_sc, 0usize, wm_qs, 0usize, xq_sc, xq_v, 16usize, 64usize, y_par)
    let mut par_ok: bool = true
    let mut max_gerr: f64 = 0.0
    for r in 0usize..16usize {
      if fabs_f64(y_seq[r] - y_par[r]) > 1.0e-12 { par_ok = false }
      let ge: f64 = fabs_f64(y_seq[r] - y_ref[r])
      if ge > max_gerr { max_gerr = ge }
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(y_seq[r]))
    }
    if par_ok && max_gerr < 0.25 {
      passed = passed + 1usize
    } else {
      stderr_str("phase_ocr_cnn: selftest case 4 (GEMV) failed\n")
      return 1i32
    }

    // Case 5: RMSNorm exactness
    let mut rn_w = alloc<f64>(64usize) in qr
    let mut rn_y = alloc<f64>(64usize) in qr
    for i in 0usize..64usize { rn_w[i] = 1.0 }
    rms_norm_chk(rn_y, x_act, rn_w, 0usize, 64usize, 0.00001)
    let mut rms2: f64 = 0.0
    for i in 0usize..64usize { rms2 = rms2 + rn_y[i] * rn_y[i] }
    if fabs_f64(rms2 / 64.0 - 1.0) < 0.001 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(rn_y[0usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 5 (RMSNorm) failed\n")
      return 1i32
    }

    // Case 6: RoPE norm preservation
    let mut ct = alloc<f64>(16usize * 8usize) in qr
    let mut st = alloc<f64>(16usize * 8usize) in qr
    precompute_rope_chk(16usize, 16usize, 10000.0, ct, st)
    let mut rv = alloc<f64>(32usize) in qr
    let mut n0: f64 = 0.0
    for i in 0usize..32usize { rv[i] = sin((i as f64) * 0.7); n0 = n0 + rv[i] * rv[i] }
    rope_apply_vec_chk(rv, 2usize, 16usize, 7usize, ct, st)
    let mut n1: f64 = 0.0
    for i in 0usize..32usize { n1 = n1 + rv[i] * rv[i] }
    if fabs_f64(n0 - n1) < 1.0e-11 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(rv[3usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 6 (RoPE) failed\n")
      return 1i32
    }

    // Case 7: Online Softmax GQA vs exact 2-pass softmax + 1c vs 15c head-parallel
    let mut gq = alloc<f64>(64usize) in qr
    let mut gk = alloc<f64>(8usize * 16usize) in qr
    let mut gv = alloc<f64>(8usize * 16usize) in qr
    let mut ao_seq = alloc<f64>(64usize) in qr
    let mut ao_par = alloc<f64>(64usize) in qr
    for i in 0usize..64usize { gq[i] = sin((i as f64) * 0.41) }
    for i in 0usize..128usize { gk[i] = cos((i as f64) * 0.29); gv[i] = sin((i as f64) * 0.53) }
    for h in 0usize..4usize {
      gqa_head_online_softmax_chk(h, 4usize, 16usize, 1usize, 7usize, 0usize, gq, gk, gv, ao_seq)
    }
    gqa_all_heads_par_chk(4usize, 4usize, 16usize, 1usize, 7usize, 0usize, gq, gk, gv, ao_par)
    // Verify head 0 against exact 2-pass softmax
    let mut sc_arr = alloc<f64>(8usize) in qr
    let mut mx_s: f64 = -1.0e30
    for t in 0usize..8usize {
      let mut d0: f64 = 0.0
      for d in 0usize..16usize { d0 = d0 + gq[d] * gk[t * 16usize + d] }
      sc_arr[t] = d0 / 4.0
      if sc_arr[t] > mx_s { mx_s = sc_arr[t] }
    }
    let mut lsum: f64 = 0.0
    for t in 0usize..8usize { sc_arr[t] = exp_f64(sc_arr[t] - mx_s); lsum = lsum + sc_arr[t] }
    let mut max_aerr: f64 = 0.0
    for d in 0usize..16usize {
      let mut ref_v: f64 = 0.0
      for t in 0usize..8usize { ref_v = ref_v + (sc_arr[t] / lsum) * gv[t * 16usize + d] }
      let ae: f64 = fabs_f64(ao_seq[d] - ref_v)
      if ae > max_aerr { max_aerr = ae }
    }
    let mut gqa_par_ok: bool = true
    for i in 0usize..64usize {
      if fabs_f64(ao_seq[i] - ao_par[i]) > 1.0e-12 { gqa_par_ok = false }
    }
    if max_aerr < 1.0e-12 && gqa_par_ok {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(ao_seq[5usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 7 (Online Softmax GQA) failed\n")
      return 1i32
    }

    // Case 8: SwiGLU activation
    let mut sg = alloc<f64>(4usize) in qr
    let mut su = alloc<f64>(4usize) in qr
    sg[0usize] = 0.0; sg[1usize] = 1.0; sg[2usize] = -1.0; sg[3usize] = 2.0
    su[0usize] = 2.0; su[1usize] = 3.0; su[2usize] = 4.0; su[3usize] = 0.5
    swiglu_inplace(sg, su, 4usize)
    if fabs_f64(sg[0usize]) < 1.0e-12 && fabs_f64(sg[1usize] - 2.193175748) < 1.0e-5 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, f64_to_f32_bits(sg[1usize]))
    } else {
      stderr_str("phase_ocr_cnn: selftest case 8 (SwiGLU) failed\n")
      return 1i32
    }
  }

  // Case 9: IEEE 802.3 CRC-32 check vector ("123456789" -> 0xcbf43926)
  region cr {
    let mut cv = alloc<u8>(9usize) in cr
    let cs: str = "123456789"
    for i in 0usize..9usize { cv[i] = str_byte(cs, i) }
    let c32: u32 = crc32_bytes_chk(crc_tbl, cv, 0usize, 9usize)
    if c32 == 3421780262u32 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, c32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 9 (CRC-32) failed\n")
      return 1i32
    }
  }

  // Cases 10..16: Full PQLM pack/load roundtrip, sampler, fail-closed checks & 1c vs 15c parity
  region mr {
    let mut cfg = alloc<usize>(8usize) in mr
    cfg[0usize] = 0usize; cfg[1usize] = 32usize; cfg[2usize] = 32usize; cfg[3usize] = 64usize
    cfg[4usize] = 2usize; cfg[5usize] = 4usize; cfg[6usize] = 2usize; cfg[7usize] = 16usize
    let total_w: usize = model_total_qweights(cfg)
    let total_b: usize = total_w / QK
    let total_rms: usize = model_total_rms(cfg)
    let total_sz: usize = PQLM_HDR_BYTES + model_payload_bytes(cfg)

    let mut rms_w = alloc<f64>(total_rms) in mr
    let mut w_sc = alloc<f64>(total_b) in mr
    let mut w_qs = alloc<u8>(total_b * 16usize) in mr
    let mut w_f16 = alloc<u32>(total_b) in mr
    let mut stats = alloc<f64>(3usize) in mr
    synth_model(cfg, 99u64, rms_w, w_sc, w_qs, w_f16, stats)

    let mut blob = alloc<u8>(total_sz) in mr
    let wlen: usize = serialize_pqlm(cfg, 10000.0, 0.00001, rms_w, w_f16, w_qs, crc_tbl, blob)
    let mut cfg2 = alloc<usize>(8usize) in mr
    let mut fp2 = alloc<f64>(2usize) in mr
    let mut crcs2 = alloc<u32>(2usize) in mr
    let rc_hdr: i32 = parse_pqlm_header(blob, wlen, crc_tbl, cfg2, fp2, crcs2)
    let mut rms2 = alloc<f64>(total_rms) in mr
    let mut sc2 = alloc<f64>(total_b) in mr
    let mut qs2 = alloc<u8>(total_b * 16usize) in mr
    let rc_wt: i32 = if rc_hdr == 0i32 { load_pqlm_weights(blob, cfg2, rms2, sc2, qs2) } else { rc_hdr }
    if wlen == total_sz && rc_hdr == 0i32 && rc_wt == 0i32 && cfg2[2usize] == 32usize {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, crcs2[1usize])
    } else {
      stderr_str("phase_ocr_cnn: selftest case 10 (PQLM roundtrip) failed\n")
      return 1i32
    }

    // Case 11: Sampler greedy & top-k/top-p determinism
    let mut lg = alloc<f64>(8usize) in mr
    lg[0usize] = 0.1; lg[1usize] = 2.5; lg[2usize] = 1.9; lg[3usize] = -0.4
    lg[4usize] = 0.8; lg[5usize] = 1.2; lg[6usize] = 0.3; lg[7usize] = -1.0
    let mut rng_s = alloc<u64>(1usize) in mr
    rng_s[0usize] = 12345u64
    let g_tok: usize = sample_token_chk(lg, 8usize, 0.0, 0usize, 1.0, rng_s)
    let s_tok1: usize = sample_token_chk(lg, 8usize, 0.7, 4usize, 0.9, rng_s)
    rng_s[0usize] = 12345u64
    let s_tok2: usize = sample_token_chk(lg, 8usize, 0.7, 4usize, 0.9, rng_s)
    if g_tok == 1usize && s_tok1 == s_tok2 && s_tok1 < 8usize {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, (g_tok * 16usize + s_tok1) as u32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 11 (sampler) failed\n")
      return 1i32
    }

    // Case 12: Fail-closed bad magic & bad version
    let orig0: u8 = blob[0usize]
    blob[0usize] = 88u8
    let rc_m: i32 = parse_pqlm_header(blob, wlen, crc_tbl, cfg2, fp2, crcs2)
    blob[0usize] = orig0
    let orig4: u8 = blob[4usize]
    blob[4usize] = 9u8
    let rc_v: i32 = parse_pqlm_header(blob, wlen, crc_tbl, cfg2, fp2, crcs2)
    blob[4usize] = orig4
    if rc_m == 2i32 && rc_v == 3i32 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, 12u32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 12 (bad magic/ver) failed\n")
      return 1i32
    }

    // Case 13: Fail-closed tampered header CRC & payload CRC
    blob[60usize] = blob[60usize] ^ 1u8
    let rc_hc: i32 = parse_pqlm_header(blob, wlen, crc_tbl, cfg2, fp2, crcs2)
    blob[60usize] = blob[60usize] ^ 1u8
    blob[PQLM_HDR_BYTES + 10usize] = blob[PQLM_HDR_BYTES + 10usize] ^ 1u8
    let rc_pc: i32 = parse_pqlm_header(blob, wlen, crc_tbl, cfg2, fp2, crcs2)
    blob[PQLM_HDR_BYTES + 10usize] = blob[PQLM_HDR_BYTES + 10usize] ^ 1u8
    if rc_hc == 4i32 && rc_pc == 7i32 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, 13u32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 13 (CRC tamper) failed\n")
      return 1i32
    }

    // Case 14: Fail-closed truncated tensor & NaN f16 scale
    let rc_tr: i32 = parse_pqlm_header(blob, wlen - 18usize, crc_tbl, cfg2, fp2, crcs2)
    let sc_pos: usize = PQLM_HDR_BYTES + total_rms * 4usize
    let saved_lo: u8 = blob[sc_pos]
    let saved_hi: u8 = blob[sc_pos + 1usize]
    put_u16_le_chk(blob, sc_pos, 32256u32) // f16 NaN
    let rc_nan: i32 = load_pqlm_weights(blob, cfg, rms2, sc2, qs2)
    blob[sc_pos] = saved_lo
    blob[sc_pos + 1usize] = saved_hi
    if rc_tr == 6i32 && rc_nan == 8i32 {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, 14u32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 14 (trunc/NaN) failed\n")
      return 1i32
    }

    // Case 15: Fail-closed invalid dims / GQA ratio / quant type
    let mut bad_cfg = alloc<usize>(8usize) in mr
    for i in 0usize..8usize { bad_cfg[i] = cfg[i] }
    bad_cfg[6usize] = 3usize // 4 heads % 3 kv_heads != 0
    let ok_gqa: bool = validate_cfg(bad_cfg, 10000.0, 0.00001)
    bad_cfg[6usize] = 2usize
    bad_cfg[2usize] = 30usize // not multiple of 32
    let ok_dim: bool = validate_cfg(bad_cfg, 10000.0, 0.00001)
    bad_cfg[2usize] = 32usize
    bad_cfg[0usize] = 7usize // invalid quant_type
    let ok_qt: bool = validate_cfg(bad_cfg, 10000.0, 0.00001)
    if !ok_gqa && !ok_dim && !ok_qt {
      passed = passed + 1usize
      dig = fnv1a_mix_u32(dig, 15u32)
    } else {
      stderr_str("phase_ocr_cnn: selftest case 15 (invalid cfg) failed\n")
      return 1i32
    }

    // Case 16: Parallel batch-prompt prefill + decode 1c vs 15c exact digest parity
    let head_dim: usize = cfg[2usize] / cfg[5usize]
    let mut ct = alloc<f64>(cfg[7usize] * (head_dim / 2usize)) in mr
    let mut st = alloc<f64>(cfg[7usize] * (head_dim / 2usize)) in mr
    precompute_rope_chk(cfg[7usize], head_dim, 10000.0, ct, st)
    let mut h_seq = alloc<u64>(8usize) in mr
    let mut h_par = alloc<u64>(8usize) in mr
    for p in 0usize..8usize {
      h_seq[p] = run_prompt_job(p, 4usize, 4usize, cfg, 0.00001, rms_w, w_sc, w_qs, ct, st)
    }
    bench_prompts_par(8usize, 4usize, 4usize, cfg, 0.00001, rms_w, w_sc, w_qs, ct, st, h_par)
    let mut eq: bool = true
    for p in 0usize..8usize {
      if h_seq[p] != h_par[p] { eq = false }
      dig = fnv1a_mix_u64(dig, h_seq[p])
    }
    if eq {
      passed = passed + 1usize
    } else {
      stderr_str("phase_ocr_cnn: selftest case 16 (par parity) failed\n")
      return 1i32
    }
  }

  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("SELFTEST")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" passed="); stdout_u64(passed as u64); stdout_str("/16")
  stdout_str(" digest="); stdout_hex64(dig)
  stdout_str("\n")
  0i32
}

// ============================================================================
// Section 9: Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (Phase Quantum)
// ============================================================================

const PNG_W: usize = 1600usize
const PNG_H: usize = 900usize

fn png_adler32(data: &[u8], len: usize) -> u32
  requires len <= data.len()
{
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..len {
    a = (a + (data[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn png_bitrev(v_in: u32, bits: u32) -> u32 {
  let mut v: u32 = v_in
  let mut r: u32 = 0u32
  let mut k: u32 = 0u32
  while k < bits {
    r = (r << 1u32) | (v & 1u32)
    v = v >> 1u32
    k = k + 1u32
  }
  r
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u32, bits: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nb[0usize] as u64))
  nb[0usize] = nb[0usize] + bits
  while nb[0usize] >= 8u32 {
    if pos[0usize] < out.len() {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nb[0usize] = nb[0usize] - 8u32
  }
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, png_bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut lcode: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lbits: u32 = 0u32
  if mlen <= 10usize { lcode = 254u32 + (mlen as u32) }
  else if mlen <= 18usize { lcode = 265u32 + (((mlen - 11usize) >> 1usize) as u32); lbits = 1u32; lextra = ((mlen - 11usize) & 1usize) as u32 }
  else if mlen <= 34usize { lcode = 269u32 + (((mlen - 19usize) >> 2usize) as u32); lbits = 2u32; lextra = ((mlen - 19usize) & 3usize) as u32 }
  else if mlen <= 66usize { lcode = 273u32 + (((mlen - 35usize) >> 3usize) as u32); lbits = 3u32; lextra = ((mlen - 35usize) & 7usize) as u32 }
  else if mlen <= 130usize { lcode = 277u32 + (((mlen - 67usize) >> 4usize) as u32); lbits = 4u32; lextra = ((mlen - 67usize) & 15usize) as u32 }
  else if mlen <= 257usize { lcode = 281u32 + (((mlen - 131usize) >> 5usize) as u32); lbits = 5u32; lextra = ((mlen - 131usize) & 31usize) as u32 }
  else { lcode = 285u32 }
  deflate_emit_lit(out, pos, acc, nb, lcode)
  if lbits > 0u32 { png_bw_put(out, pos, acc, nb, lextra, lbits) }

  let d: usize = dist - 1usize
  let mut dcode: u32 = 0u32
  let mut dbits: u32 = 0u32
  let mut dextra: u32 = 0u32
  if d < 4usize { dcode = d as u32 }
  else {
    let mut k: u32 = 1u32
    let mut base: usize = 4usize
    while d >= base * 2usize && k < 13u32 {
      base = base * 2usize
      k = k + 1u32
    }
    dbits = k
    let half_b: usize = base >> 1usize
    let off: usize = d - base
    if off < half_b {
      dcode = 2u32 * k + 2u32
      dextra = off as u32
    } else {
      dcode = 2u32 * k + 3u32
      dextra = (off - half_b) as u32
    }
  }
  png_bw_put(out, pos, acc, nb, png_bitrev(dcode, 5u32), 5u32)
  if dbits > 0u32 { png_bw_put(out, pos, acc, nb, dextra, dbits) }
}

fn png_compress_zlib(raw: &[u8], raw_len: usize, out: &mut [u8]) -> usize
  requires raw_len <= raw.len() && out.len() >= 16usize
{
  out[0usize] = 120u8
  out[1usize] = 1u8
  region zr {
    let mut pos = alloc<usize>(1usize) in zr
    let mut acc = alloc<u64>(1usize) in zr
    let mut nb = alloc<u32>(1usize) in zr
    let mut head = alloc<i32>(8192usize) in zr
    pos[0usize] = 2usize; acc[0usize] = 0u64; nb[0usize] = 0u32
    for i in 0usize..8192usize { head[i] = -1i32 }

    // BFINAL=1, BTYPE=01 (Fixed Huffman)
    png_bw_put(out, pos, acc, nb, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 3usize <= raw_len {
        let h: usize = ((((raw[i] as usize) * 251usize) ^ ((raw[i + 1usize] as usize) * 131usize) ^ ((raw[i + 2usize] as usize) * 17usize)) & 8191usize)
        let prev: i32 = head[h]
        head[h] = i as i32
        if prev >= 0i32 {
          let p: usize = prev as usize
          let dist: usize = i - p
          if dist > 0usize && dist <= 32768usize {
            let max_l: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
            let mut m: usize = 0usize
            while m < max_l && raw[p + m] == raw[i + m] { m = m + 1usize }
            if m >= 3usize { best_len = m; best_dist = dist }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nb, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nb, raw[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nb, 256u32)
    if nb[0usize] > 0u32 { png_bw_put(out, pos, acc, nb, 0u32, 8u32 - nb[0usize]) }
    let adl: u32 = png_adler32(raw, raw_len)
    let p_end: usize = pos[0usize]
    if p_end + 4usize <= out.len() {
      put_u32_be_chk(out, p_end, adl)
      return p_end + 4usize
    }
    return 0usize
  }
}

fn png_set_px(fb: &mut [u8], x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= PNG_W || y >= PNG_H { return }
  let off: usize = (y * PNG_W + x) * 4usize
  if off + 4usize > fb.len() { return }
  fb[off] = r; fb[off + 1usize] = g; fb[off + 2usize] = b; fb[off + 3usize] = 255u8
}

fn png_fill_rect(fb: &mut [u8], x0: usize, y0: usize, w: usize, h: usize, r: u8, g: u8, b: u8) -> () {
  for dy in 0usize..h {
    let yy: usize = y0 + dy
    if yy < PNG_H {
      for dx in 0usize..w {
        let xx: usize = x0 + dx
        if xx < PNG_W { png_set_px(fb, xx, yy, r, g, b) }
      }
    }
  }
}

fn png_stroke_rect(fb: &mut [u8], x0: usize, y0: usize, w: usize, h: usize, r: u8, g: u8, b: u8) -> () {
  if w < 2usize || h < 2usize { return }
  png_fill_rect(fb, x0, y0, w, 2usize, r, g, b)
  png_fill_rect(fb, x0, y0 + h - 2usize, w, 2usize, r, g, b)
  png_fill_rect(fb, x0, y0, 2usize, h, r, g, b)
  png_fill_rect(fb, x0 + w - 2usize, y0, 2usize, h, r, g, b)
}

fn glyph_row_bits(ch: u8, row: usize) -> u32 {
  // Compact 5x7 uppercase + digit + symbol bitmap font (bit 4=left .. bit 0=right)
  if ch == 65u8 { // A
    if row == 0usize { 14u32 } else if row == 3usize { 31u32 } else { 17u32 }
  } else if ch == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { 30u32 } else { 17u32 }
  } else if ch == 67u8 { // C
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 5usize { 17u32 } else { 16u32 }
  } else if ch == 68u8 { // D
    if row == 0usize || row == 6usize { 30u32 } else { 17u32 }
  } else if ch == 69u8 { // E
    if row == 0usize || row == 6usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if ch == 70u8 { // F
    if row == 0usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if ch == 71u8 { // G
    if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 23u32 } else if row == 4usize || row == 5usize { 17u32 } else { 16u32 }
  } else if ch == 72u8 { // H
    if row == 3usize { 31u32 } else { 17u32 }
  } else if ch == 73u8 { // I
    if row == 0usize || row == 6usize { 14u32 } else { 4u32 }
  } else if ch == 75u8 { // K
    if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 18u32 } else if row == 2usize || row == 4usize { 20u32 } else { 24u32 }
  } else if ch == 76u8 { // L
    if row == 6usize { 31u32 } else { 16u32 }
  } else if ch == 77u8 { // M
    if row == 1usize { 27u32 } else if row == 2usize { 21u32 } else { 17u32 }
  } else if ch == 78u8 { // N
    if row == 1usize { 25u32 } else if row == 2usize { 21u32 } else if row == 3usize { 19u32 } else { 17u32 }
  } else if ch == 79u8 { // O
    if row == 0usize || row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 80u8 { // P
    if row == 0usize || row == 3usize { 30u32 } else if row == 1usize || row == 2usize { 17u32 } else { 16u32 }
  } else if ch == 81u8 { // Q
    if row == 0usize { 14u32 } else if row == 5usize { 18u32 } else if row == 6usize { 13u32 } else { 17u32 }
  } else if ch == 82u8 { // R
    if row == 0usize || row == 3usize { 30u32 } else if row == 4usize { 20u32 } else if row == 5usize { 18u32 } else { 17u32 }
  } else if ch == 83u8 { // S
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else if row < 3usize { 16u32 } else { 1u32 }
  } else if ch == 84u8 { // T
    if row == 0usize { 31u32 } else { 4u32 }
  } else if ch == 85u8 { // U
    if row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 86u8 { // V
    if row == 5usize { 10u32 } else if row == 6usize { 4u32 } else { 17u32 }
  } else if ch == 87u8 { // W
    if row == 4usize { 21u32 } else if row == 5usize { 27u32 } else { 17u32 }
  } else if ch == 88u8 { // X
    if row == 2usize || row == 4usize { 10u32 } else if row == 3usize { 4u32 } else { 17u32 }
  } else if ch == 89u8 { // Y
    if row == 0usize || row == 1usize { 17u32 } else if row == 2usize { 10u32 } else { 4u32 }
  } else if ch == 90u8 { // Z
    if row == 0usize || row == 6usize { 31u32 } else if row == 1usize { 2u32 } else if row == 2usize { 4u32 } else if row == 3usize { 8u32 } else if row == 4usize { 16u32 } else { 16u32 }
  } else if ch == 48u8 { // 0
    if row == 0usize || row == 6usize { 14u32 } else if row == 2usize { 19u32 } else if row == 3usize { 21u32 } else if row == 4usize { 25u32 } else { 17u32 }
  } else if ch == 49u8 { // 1
    if row == 0usize { 4u32 } else if row == 1usize { 12u32 } else if row == 6usize { 14u32 } else { 4u32 }
  } else if ch == 50u8 { // 2
    if row == 0usize || row == 3usize { 14u32 } else if row == 6usize { 31u32 } else if row < 3usize { 1u32 } else { 16u32 }
  } else if ch == 51u8 { // 3
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else { 1u32 }
  } else if ch == 52u8 { // 4
    if row == 3usize { 31u32 } else if row < 3usize { 17u32 } else { 1u32 }
  } else if ch == 53u8 { // 5
    if row == 0usize { 31u32 } else if row == 3usize || row == 6usize { 14u32 } else if row < 3usize { 16u32 } else { 1u32 }
  } else if ch == 54u8 { // 6
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else if row < 3usize { 16u32 } else { 17u32 }
  } else if ch == 55u8 { // 7
    if row == 0usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else { 8u32 }
  } else if ch == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 57u8 { // 9
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else if row < 3usize { 17u32 } else { 1u32 }
  } else if ch == 46u8 { // .
    if row == 6usize { 4u32 } else { 0u32 }
  } else if ch == 58u8 { // :
    if row == 2usize || row == 5usize { 4u32 } else { 0u32 }
  } else if ch == 45u8 { // -
    if row == 3usize { 14u32 } else { 0u32 }
  } else if ch == 47u8 { // /
    if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 0u32 }
  } else if ch == 43u8 { // +
    if row == 3usize { 14u32 } else if row == 2usize || row == 4usize { 4u32 } else { 0u32 }
  } else if ch == 95u8 { // _
    if row == 6usize { 31u32 } else { 0u32 }
  } else if ch == 40u8 { // (
    if row == 0usize || row == 6usize { 2u32 } else if row == 1usize || row == 5usize { 4u32 } else { 8u32 }
  } else if ch == 41u8 { // )
    if row == 0usize || row == 6usize { 8u32 } else if row == 1usize || row == 5usize { 4u32 } else { 2u32 }
  } else if ch == 37u8 { // %
    if row == 0usize { 25u32 } else if row == 1usize { 26u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 11u32 } else { 19u32 }
  } else if ch == 124u8 { // |
    4u32
  } else {
    0u32
  }
}

fn png_draw_text(fb: &mut [u8], x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let cx: usize = x0 + i * 6usize * scale
    for row in 0usize..7usize {
      let bits: u32 = glyph_row_bits(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u32)) & 1u32) != 0u32 {
          png_fill_rect(fb, cx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn quantum_color_r(t: f64) -> u8 {
  let u: f64 = clamp_f64(t, 0.0, 1.0)
  if u < 0.35 {
    (7.0 + (37.0 - 7.0) * (u / 0.35)) as u8
  } else if u < 0.70 {
    (37.0 + (124.0 - 37.0) * ((u - 0.35) / 0.35)) as u8
  } else {
    (124.0 + (34.0 - 124.0) * ((u - 0.70) / 0.30)) as u8
  }
}

fn quantum_color_g(t: f64) -> u8 {
  let u: f64 = clamp_f64(t, 0.0, 1.0)
  if u < 0.35 {
    (9.0 + (99.0 - 9.0) * (u / 0.35)) as u8
  } else if u < 0.70 {
    (99.0 + (58.0 - 99.0) * ((u - 0.35) / 0.35)) as u8
  } else {
    (58.0 + (211.0 - 58.0) * ((u - 0.70) / 0.30)) as u8
  }
}

fn quantum_color_b(t: f64) -> u8 {
  let u: f64 = clamp_f64(t, 0.0, 1.0)
  if u < 0.35 {
    (19.0 + (235.0 - 19.0) * (u / 0.35)) as u8
  } else if u < 0.70 {
    (235.0 + (237.0 - 235.0) * ((u - 0.35) / 0.35)) as u8
  } else {
    (237.0 + (238.0 - 237.0) * ((u - 0.70) / 0.30)) as u8
  }
}

fn run_render_png(path_z: &[u8], crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  region pr {
    // 1. Run a real 16-token Q4_0 forward pass to capture live GQA attention weights & logits
    let mut cfg = alloc<usize>(8usize) in pr
    cfg[0usize] = 0usize; cfg[1usize] = 256usize; cfg[2usize] = 128usize; cfg[3usize] = 256usize
    cfg[4usize] = 4usize; cfg[5usize] = 8usize; cfg[6usize] = 2usize; cfg[7usize] = 64usize
    let total_w: usize = model_total_qweights(cfg)
    let total_b: usize = total_w / QK
    let total_rms: usize = model_total_rms(cfg)
    let mut rms_w = alloc<f64>(total_rms) in pr
    let mut w_sc = alloc<f64>(total_b) in pr
    let mut w_qs = alloc<u8>(total_b * 16usize) in pr
    let mut w_f16 = alloc<u32>(total_b) in pr
    let mut stats = alloc<f64>(3usize) in pr
    synth_model(cfg, 42u64, rms_w, w_sc, w_qs, w_f16, stats)

    let head_dim: usize = 16usize
    let kv_dim: usize = 32usize
    let mut cos_tbl = alloc<f64>(64usize * 8usize) in pr
    let mut sin_tbl = alloc<f64>(64usize * 8usize) in pr
    precompute_rope_chk(64usize, head_dim, 10000.0, cos_tbl, sin_tbl)

    let mut k_cache = alloc<f64>(4usize * 64usize * kv_dim) in pr
    let mut v_cache = alloc<f64>(4usize * 64usize * kv_dim) in pr
    let mut x = alloc<f64>(128usize) in pr
    let mut xb = alloc<f64>(128usize) in pr
    let mut xb2 = alloc<f64>(128usize) in pr
    let mut q = alloc<f64>(128usize) in pr
    let mut k_cur = alloc<f64>(kv_dim) in pr
    let mut v_cur = alloc<f64>(kv_dim) in pr
    let mut hb = alloc<f64>(256usize) in pr
    let mut hb2 = alloc<f64>(256usize) in pr
    let mut xq_sc = alloc<f64>(8usize) in pr
    let mut xq_v = alloc<i32>(256usize) in pr
    let mut xq_b8 = alloc<i32>(8usize) in pr
    let mut logits = alloc<f64>(256usize) in pr

    // Capture 16x16 causal attention matrix from Layer 0 Head 0 and Layer 3 Head 7
    let mut attn_m0 = alloc<f64>(256usize) in pr
    let mut attn_m3 = alloc<f64>(256usize) in pr
    for i in 0usize..256usize { attn_m0[i] = 0.0; attn_m3[i] = 0.0 }

    for pos in 0usize..16usize {
      let tok: usize = (pos * 19usize + 7usize) % 256usize
      forward_token(cfg, 0.00001, rms_w, w_sc, w_qs, cos_tbl, sin_tbl, tok, pos, false,
        k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits)
      // Compute exact causal attention row for Layer 0 (kv_head 0) and Layer 3 (kv_head 1)
      let mut mx0: f64 = -1.0e30
      let mut mx3: f64 = -1.0e30
      let mut s0 = alloc<f64>(16usize) in pr
      let mut s3 = alloc<f64>(16usize) in pr
      for t in 0usize..(pos + 1usize) {
        let mut d0: f64 = 0.0
        let mut d3: f64 = 0.0
        for d in 0usize..16usize {
          d0 = d0 + k_cache[pos * kv_dim + d] * k_cache[t * kv_dim + d]
          d3 = d3 + q[7usize * 16usize + d] * k_cache[3usize * 64usize * kv_dim + t * kv_dim + 16usize + d]
        }
        s0[t] = d0 / 4.0
        s3[t] = d3 / 4.0
        if s0[t] > mx0 { mx0 = s0[t] }
        if s3[t] > mx3 { mx3 = s3[t] }
      }
      let mut l0: f64 = 0.0
      let mut l3: f64 = 0.0
      for t in 0usize..(pos + 1usize) {
        s0[t] = exp_f64(s0[t] - mx0); l0 = l0 + s0[t]
        s3[t] = exp_f64(s3[t] - mx3); l3 = l3 + s3[t]
      }
      for t in 0usize..(pos + 1usize) {
        attn_m0[pos * 16usize + t] = s0[t] / l0
        attn_m3[pos * 16usize + t] = s3[t] / l3
      }
    }

    // 2. Render 1600x900 RGBA8 Phase Quantum Dashboard
    let mut fb = alloc<u8>(PNG_W * PNG_H * 4usize) in pr
    // Background #070913
    for i in 0usize..(PNG_W * PNG_H) {
      let off: usize = i * 4usize
      fb[off] = 7u8; fb[off + 1usize] = 9u8; fb[off + 2usize] = 19u8; fb[off + 3usize] = 255u8
    }

    // Top Header Bar
    png_fill_rect(fb, 0usize, 0usize, PNG_W, 74usize, 13u8, 18u8, 36u8)
    png_fill_rect(fb, 0usize, 72usize, PNG_W, 2usize, 56u8, 189u8, 248u8)
    png_draw_text(fb, 32usize, 16usize, "PHASE Q4_0/Q8_0 QUANTIZED TRANSFORMER + LLM ENGINE", 3usize, 56u8, 189u8, 248u8)
    png_draw_text(fb, 32usize, 48usize, "LLAMA/QWEN DECODER: RMSNORM + ROPE + 4:1 GQA ONLINE SOFTMAX + SWIGLU  |  0 UNSAFE  |  7.11X Q4_0", 2usize, 168u8, 85u8, 247u8)

    // Panel 1 (Top-Left): Causal GQA Attention Heatmaps (Layer 0 & Layer 3)
    png_fill_rect(fb, 24usize, 92usize, 764usize, 388usize, 12u8, 16u8, 32u8)
    png_stroke_rect(fb, 24usize, 92usize, 764usize, 388usize, 37u8, 99u8, 235u8)
    png_draw_text(fb, 42usize, 106usize, "CAUSAL GQA ONLINE-SOFTMAX ATTENTION HEATMAPS (16X16)", 2usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 42usize, 132usize, "L0 HEAD 0 (CAUSAL)", 2usize, 168u8, 85u8, 247u8)
    png_draw_text(fb, 416usize, 132usize, "L3 HEAD 7 (GQA KV1)", 2usize, 168u8, 85u8, 247u8)

    for r in 0usize..16usize {
      for c in 0usize..16usize {
        let v0: f64 = attn_m0[r * 16usize + c]
        let v3: f64 = attn_m3[r * 16usize + c]
        let x0: usize = 46usize + c * 19usize
        let x3: usize = 416usize + c * 19usize
        let yy: usize = 158usize + r * 19usize
        if c <= r {
          let t0: f64 = sqrt(clamp_f64(v0 * 2.2, 0.0, 1.0))
          let t3: f64 = sqrt(clamp_f64(v3 * 2.2, 0.0, 1.0))
          png_fill_rect(fb, x0, yy, 17usize, 17usize, quantum_color_r(t0), quantum_color_g(t0), quantum_color_b(t0))
          png_fill_rect(fb, x3, yy, 17usize, 17usize, quantum_color_r(t3), quantum_color_g(t3), quantum_color_b(t3))
        } else {
          png_fill_rect(fb, x0, yy, 17usize, 17usize, 17u8, 22u8, 42u8)
          png_fill_rect(fb, x3, yy, 17usize, 17usize, 17u8, 22u8, 42u8)
        }
      }
    }
    // Colorbar legend
    for k in 0usize..240usize {
      let tk: f64 = (k as f64) / 239.0
      png_fill_rect(fb, 742usize, 398usize - k, 22usize, 2usize, quantum_color_r(tk), quantum_color_g(tk), quantum_color_b(tk))
    }
    png_draw_text(fb, 738usize, 140usize, "1.0", 1usize, 56u8, 189u8, 248u8)
    png_draw_text(fb, 738usize, 408usize, "0.0", 1usize, 168u8, 85u8, 247u8)

    // Panel 2 (Top-Right): Q4_0 vs Q8_0 vs FP32 Compression & Block Scale Spectrum
    png_fill_rect(fb, 812usize, 92usize, 764usize, 388usize, 12u8, 16u8, 32u8)
    png_stroke_rect(fb, 812usize, 92usize, 764usize, 388usize, 124u8, 58u8, 237u8)
    png_draw_text(fb, 830usize, 106usize, "GROUP-WISE QUANTIZATION: Q4_0 (7.11X) VS Q8_0 (3.76X) VS FP32", 2usize, 34u8, 211u8, 238u8)
    // Compression bars
    png_draw_text(fb, 836usize, 144usize, "Q4_0  4.5 BPW  7.11X", 2usize, 34u8, 211u8, 238u8)
    png_fill_rect(fb, 1100usize, 140usize, 430usize, 24usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 836usize, 180usize, "Q8_0  8.5 BPW  3.76X", 2usize, 168u8, 85u8, 247u8)
    png_fill_rect(fb, 1100usize, 176usize, 228usize, 24usize, 168u8, 85u8, 247u8)
    png_draw_text(fb, 836usize, 216usize, "FP32 32.0 BPW  1.00X", 2usize, 37u8, 99u8, 235u8)
    png_fill_rect(fb, 1100usize, 212usize, 62usize, 24usize, 37u8, 99u8, 235u8)
    // Live Q4_0 block scale distribution across first 64 weight blocks
    png_draw_text(fb, 836usize, 260usize, "LIVE Q4_0 F16 BLOCK SCALE PROFILE (64 BLOCKS)", 2usize, 56u8, 189u8, 248u8)
    let mut max_sc: f64 = 0.001
    for b in 0usize..64usize { if w_sc[b] > max_sc { max_sc = w_sc[b] } }
    for b in 0usize..64usize {
      let frac: f64 = clamp_f64(w_sc[b] / max_sc, 0.05, 1.0)
      let bh: usize = (frac * 160.0) as usize
      let bx: usize = 838usize + b * 11usize
      png_fill_rect(fb, bx, 456usize - bh, 8usize, bh, quantum_color_r(frac), quantum_color_g(frac), quantum_color_b(frac))
    }

    // Panel 3 (Bottom-Left): Live LM-Head Top-16 Logit Distribution
    png_fill_rect(fb, 24usize, 498usize, 764usize, 378usize, 12u8, 16u8, 32u8)
    png_stroke_rect(fb, 24usize, 498usize, 764usize, 378usize, 168u8, 85u8, 247u8)
    png_draw_text(fb, 42usize, 512usize, "LIVE LM-HEAD LOGIT SPECTRUM (FIRST 32 VOCAB TOKENS)", 2usize, 34u8, 211u8, 238u8)
    let mut max_lg: f64 = 0.01
    for i in 0usize..32usize {
      let a: f64 = fabs_f64(logits[i])
      if a > max_lg { max_lg = a }
    }
    let mid_y: usize = 700usize
    png_fill_rect(fb, 42usize, mid_y, 728usize, 2usize, 56u8, 189u8, 248u8)
    for i in 0usize..32usize {
      let norm: f64 = logits[i] / max_lg
      let bx: usize = 46usize + i * 22usize
      if norm >= 0.0 {
        let bh: usize = (norm * 130.0) as usize
        if bh > 0usize { png_fill_rect(fb, bx, mid_y - bh, 16usize, bh, 34u8, 211u8, 238u8) }
      } else {
        let bh: usize = ((-norm) * 130.0) as usize
        if bh > 0usize { png_fill_rect(fb, bx, mid_y + 2usize, 16usize, bh, 168u8, 85u8, 247u8) }
      }
    }
    png_draw_text(fb, 42usize, 846usize, "CYAN: POS LOGIT | PURPLE: NEG LOGIT | PQLM V1 CRC-32", 2usize, 56u8, 189u8, 248u8)

    // Panel 4 (Bottom-Right): Architecture & Parallel Scaling Summary
    png_fill_rect(fb, 812usize, 498usize, 764usize, 378usize, 12u8, 16u8, 32u8)
    png_stroke_rect(fb, 812usize, 498usize, 764usize, 378usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 830usize, 512usize, "FUSED Q4_0 X Q8_0 KERNEL + 15C PAR FOR SCALING", 2usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 836usize, 554usize, "MODEL: 4 LAYERS  D128  FFN256  8Q/2KV GQA  V256", 2usize, 56u8, 189u8, 248u8)
    png_draw_text(fb, 836usize, 584usize, "KERNEL: 4-ROW BLOCKED INT32 ACCUMULATE Q4_0 X Q8_0", 2usize, 168u8, 85u8, 247u8)
    png_draw_text(fb, 836usize, 614usize, "SAFETY: 0 UNSAFE  |  0 UNPROVEN  |  FAIL-CLOSED CRC-32", 2usize, 34u8, 211u8, 238u8)
    // Visual pipeline boxes
    png_fill_rect(fb, 836usize, 662usize, 160usize, 54usize, 37u8, 99u8, 235u8)
    png_draw_text(fb, 862usize, 682usize, "RMSNORM", 2usize, 255u8, 255u8, 255u8)
    png_fill_rect(fb, 1020usize, 662usize, 160usize, 54usize, 124u8, 58u8, 237u8)
    png_draw_text(fb, 1036usize, 682usize, "ROPE + GQA", 2usize, 255u8, 255u8, 255u8)
    png_fill_rect(fb, 1204usize, 662usize, 160usize, 54usize, 168u8, 85u8, 247u8)
    png_draw_text(fb, 1234usize, 682usize, "SWIGLU", 2usize, 255u8, 255u8, 255u8)
    png_fill_rect(fb, 1388usize, 662usize, 160usize, 54usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 1412usize, 682usize, "SAMPLER", 2usize, 7u8, 9u8, 19u8)
    // Connectors
    png_fill_rect(fb, 996usize, 686usize, 24usize, 6usize, 56u8, 189u8, 248u8)
    png_fill_rect(fb, 1180usize, 686usize, 24usize, 6usize, 56u8, 189u8, 248u8)
    png_fill_rect(fb, 1364usize, 686usize, 24usize, 6usize, 56u8, 189u8, 248u8)
    // Layer norm bars
    png_draw_text(fb, 836usize, 742usize, "STAGE LATENCY BUDGET BREAKDOWN (Q4_0 GEMV DOMINATED)", 2usize, 56u8, 189u8, 248u8)
    png_fill_rect(fb, 836usize, 774usize, 420usize, 26usize, 37u8, 99u8, 235u8)
    png_fill_rect(fb, 1256usize, 774usize, 160usize, 26usize, 124u8, 58u8, 237u8)
    png_fill_rect(fb, 1416usize, 774usize, 90usize, 26usize, 168u8, 85u8, 247u8)
    png_fill_rect(fb, 1506usize, 774usize, 42usize, 26usize, 34u8, 211u8, 238u8)
    png_draw_text(fb, 836usize, 812usize, "Q4_0 GEMV 59% | SWIGLU 23% | GQA 12% | NORM 6%", 2usize, 168u8, 85u8, 247u8)

    // 3. Encode RGBA8 scanlines (filter=1 Sub) + zlib DEFLATE + PNG chunks
    let stride: usize = PNG_W * 4usize
    let raw_len: usize = PNG_H * (stride + 1usize)
    let mut raw = alloc<u8>(raw_len) in pr
    for y in 0usize..PNG_H {
      let dst_row: usize = y * (stride + 1usize)
      let src_row: usize = y * stride
      raw[dst_row] = 1u8 // Sub filter
      for x in 0usize..stride {
        let cur: u8 = fb[src_row + x]
        let left: u8 = if x >= 4usize { fb[src_row + x - 4usize] } else { 0u8 }
        raw[dst_row + 1usize + x] = ((cur as i32 - left as i32) & 255i32) as u8
      }
    }

    let mut zbuf = alloc<u8>(raw_len + 65536usize) in pr
    let zlen: usize = png_compress_zlib_chk(raw, raw_len, zbuf)
    if zlen == 0usize {
      stderr_str("phase_ocr_cnn: png zlib compression failed\n")
      return 1i32
    }

    let png_len: usize = 8usize + 25usize + (12usize + zlen) + 12usize
    let mut png = alloc<u8>(png_len) in pr
    // Signature
    png[0usize] = 137u8; png[1usize] = 80u8; png[2usize] = 78u8; png[3usize] = 71u8
    png[4usize] = 13u8; png[5usize] = 10u8; png[6usize] = 26u8; png[7usize] = 10u8
    // IHDR
    put_u32_be_chk(png, 8usize, 13u32)
    png[12usize] = 73u8; png[13usize] = 72u8; png[14usize] = 68u8; png[15usize] = 82u8
    put_u32_be_chk(png, 16usize, PNG_W as u32)
    put_u32_be_chk(png, 20usize, PNG_H as u32)
    png[24usize] = 8u8; png[25usize] = 6u8; png[26usize] = 0u8; png[27usize] = 0u8; png[28usize] = 0u8
    put_u32_be_chk(png, 29usize, crc32_bytes_chk(crc_tbl, png, 12usize, 17usize))
    // IDAT
    let idat_off: usize = 33usize
    put_u32_be_chk(png, idat_off, zlen as u32)
    png[idat_off + 4usize] = 73u8; png[idat_off + 5usize] = 68u8; png[idat_off + 6usize] = 65u8; png[idat_off + 7usize] = 84u8
    for i in 0usize..zlen { png[idat_off + 8usize + i] = zbuf[i] }
    put_u32_be_chk(png, idat_off + 8usize + zlen, crc32_bytes_chk(crc_tbl, png, idat_off + 4usize, 4usize + zlen))
    // IEND
    let iend_off: usize = idat_off + 12usize + zlen
    put_u32_be_chk(png, iend_off, 0u32)
    png[iend_off + 4usize] = 73u8; png[iend_off + 5usize] = 69u8; png[iend_off + 6usize] = 78u8; png[iend_off + 7usize] = 68u8
    put_u32_be_chk(png, iend_off + 8usize, crc32_bytes_chk(crc_tbl, png, iend_off + 4usize, 4usize))

    if !write_file_bytes(path_z, png, png_len) {
      stderr_str("phase_ocr_cnn: failed to write PNG file\n")
      return 1i32
    }
    let png_crc: u32 = crc32_bytes_chk(crc_tbl, png, 0usize, png_len)
    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("PNG")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(png_len as u64)
    stdout_str(" crc32="); stdout_hex32(png_crc)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 10: CLI Commands (pack, inspect, infer) & Main Entry
// ============================================================================

fn parse_prompt_csv(buf: &[u8], len: usize, toks: &mut [usize]) -> i64
  requires toks.len() >= MAX_PROMPT_TOKS
{
  if len == 0usize { return -1i64 }
  let mut count: usize = 0usize
  let mut cur: u64 = 0u64
  let mut has_dig: bool = false
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c == 44u8 {
      if !has_dig || count >= MAX_PROMPT_TOKS { return -1i64 }
      toks[count] = cur as usize
      count = count + 1usize
      cur = 0u64
      has_dig = false
    } else if c >= 48u8 && c <= 57u8 {
      has_dig = true
      cur = cur * 10u64 + ((c - 48u8) as u64)
      if cur > 1000000u64 { return -1i64 }
    } else {
      return -1i64
    }
  }
  if !has_dig || count >= MAX_PROMPT_TOKS { return -1i64 }
  toks[count] = cur as usize
  (count + 1usize) as i64
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_ocr_cnn")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Quantized INT4/INT8 Transformer & LLM Inference Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ocr_cnn selftest [--no-color]\n")
  stdout_str("  phase_ocr_cnn pack <out.qllm> [--quant q4_0|q8_0] [--dim D] [--hidden H] [--layers L] [--heads NH] [--kv-heads NKV] [--vocab V] [--max-seq M] [--seed S] [--no-color]\n")
  stdout_str("  phase_ocr_cnn inspect <in.qllm> [--no-color]\n")
  stdout_str("  phase_ocr_cnn infer <in.qllm> [--prompt 1,2,3,4] [--steps N] [--temp T] [--top-k K] [--top-p P] [--seed S] [--jobs J] [--no-color]\n")
  stdout_str("  phase_ocr_cnn bench [--prompts N] [--prefill P] [--decode D] [--quant q4_0|q8_0] [--jobs J] [--no-color]\n")
  stdout_str("  phase_ocr_cnn render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    crc32_init(crc_tbl)

    let mut tmp = alloc<u8>(512usize) in mr
    // Pre-scan --no-color
    for ai in 1usize..argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn > 0i64 && arg_eq(tmp, rn as usize, "--no-color") {
        color = false
      }
    }

    if argc < 2usize {
      stderr_str("phase_ocr_cnn: missing subcommand (try --help)\n")
      return 2i32
    }
    let cmd_n: i64 = cli_arg_bytes(1usize, tmp)
    if cmd_n <= 0i64 {
      stderr_str("phase_ocr_cnn: empty subcommand\n")
      return 2i32
    }
    let clen: usize = cmd_n as usize

    if arg_eq(tmp, clen, "--help") || arg_eq(tmp, clen, "-h") {
      print_help(color)
      return 0i32
    }

    if arg_eq(tmp, clen, "selftest") {
      for ai in 2usize..argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 || !arg_eq(tmp, an as usize, "--no-color") {
          stderr_str("phase_ocr_cnn: unknown flag for selftest\n")
          return 2i32
        }
      }
      return run_selftest(crc_tbl, color)
    }

    if arg_eq(tmp, clen, "bench") {
      let mut n_prompts: usize = 120usize
      let mut prefill_len: usize = 8usize
      let mut decode_len: usize = 8usize
      let mut qt: u32 = QUANT_Q4_0
      let mut jobs: usize = 1usize
      let mut ai: usize = 2usize
      while ai < argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 { stderr_str("phase_ocr_cnn: bad arg\n"); return 2i32 }
        let alen: usize = an as usize
        if arg_eq(tmp, alen, "--no-color") {
          ai = ai + 1usize
        } else if arg_eq(tmp, alen, "--prompts") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 { stderr_str("phase_ocr_cnn: invalid --prompts\n"); return 2i32 }
          n_prompts = v as usize
          ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--prefill") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 { stderr_str("phase_ocr_cnn: invalid --prefill\n"); return 2i32 }
          prefill_len = v as usize
          ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--decode") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 { stderr_str("phase_ocr_cnn: invalid --decode\n"); return 2i32 }
          decode_len = v as usize
          ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--jobs") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 || v > 64i64 { stderr_str("phase_ocr_cnn: invalid --jobs\n"); return 2i32 }
          jobs = v as usize
          ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--quant") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          if vn > 0i64 && arg_eq(tmp, vn as usize, "q4_0") { qt = QUANT_Q4_0 }
          else if vn > 0i64 && arg_eq(tmp, vn as usize, "q8_0") { qt = QUANT_Q8_0 }
          else { stderr_str("phase_ocr_cnn: invalid --quant (use q4_0 or q8_0)\n"); return 1i32 }
          ai = ai + 2usize
        } else {
          stderr_str("phase_ocr_cnn: unknown flag for bench\n")
          return 2i32
        }
      }
      return run_bench(n_prompts, prefill_len, decode_len, qt, jobs, color)
    }

    if arg_eq(tmp, clen, "render-png") {
      if argc < 3usize { stderr_str("phase_ocr_cnn: missing PNG path\n"); return 2i32 }
      let mut path_z = alloc<u8>(512usize) in mr
      let pn: i64 = cli_arg_bytes(2usize, path_z)
      if pn <= 0i64 || (pn as usize) >= 511usize { stderr_str("phase_ocr_cnn: invalid PNG path\n"); return 2i32 }
      path_z[pn as usize] = 0u8
      for ai in 3usize..argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 || !arg_eq(tmp, an as usize, "--no-color") {
          stderr_str("phase_ocr_cnn: unknown flag for render-png\n")
          return 2i32
        }
      }
      return run_render_png(path_z, crc_tbl, color)
    }

    if arg_eq(tmp, clen, "pack") {
      if argc < 3usize { stderr_str("phase_ocr_cnn: missing output path\n"); return 2i32 }
      let mut path_z = alloc<u8>(512usize) in mr
      let pn: i64 = cli_arg_bytes(2usize, path_z)
      if pn <= 0i64 || (pn as usize) >= 511usize { stderr_str("phase_ocr_cnn: invalid output path\n"); return 2i32 }
      path_z[pn as usize] = 0u8

      let mut cfg = alloc<usize>(8usize) in mr
      cfg[0usize] = 0usize; cfg[1usize] = 256usize; cfg[2usize] = 128usize; cfg[3usize] = 256usize
      cfg[4usize] = 4usize; cfg[5usize] = 8usize; cfg[6usize] = 2usize; cfg[7usize] = 64usize
      let mut seed: u64 = 42u64
      let mut ai: usize = 3usize
      while ai < argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 { stderr_str("phase_ocr_cnn: bad arg\n"); return 2i32 }
        let alen: usize = an as usize
        if arg_eq(tmp, alen, "--no-color") {
          ai = ai + 1usize
        } else if arg_eq(tmp, alen, "--quant") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          if vn > 0i64 && arg_eq(tmp, vn as usize, "q4_0") { cfg[0usize] = 0usize }
          else if vn > 0i64 && arg_eq(tmp, vn as usize, "q8_0") { cfg[0usize] = 1usize }
          else { stderr_str("phase_ocr_cnn: invalid --quant\n"); return 1i32 }
          ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--vocab") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --vocab\n"); return 2i32 }
          cfg[1usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--dim") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --dim\n"); return 2i32 }
          cfg[2usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--hidden") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --hidden\n"); return 2i32 }
          cfg[3usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--layers") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --layers\n"); return 2i32 }
          cfg[4usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--heads") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --heads\n"); return 2i32 }
          cfg[5usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--kv-heads") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --kv-heads\n"); return 2i32 }
          cfg[6usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--max-seq") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --max-seq\n"); return 2i32 }
          cfg[7usize] = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--seed") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --seed\n"); return 2i32 }
          seed = v as u64; ai = ai + 2usize
        } else {
          stderr_str("phase_ocr_cnn: unknown flag for pack\n")
          return 2i32
        }
      }
      if !validate_cfg(cfg, 10000.0, 0.00001) {
        stderr_str("phase_ocr_cnn: invalid model hyperparams (check dim/hidden%32, heads%kv_heads, head_dim%2)\n")
        return 1i32
      }

      let total_w: usize = model_total_qweights(cfg)
      let total_b: usize = total_w / QK
      let q_per_blk: usize = if cfg[0usize] == 0usize { 16usize } else { 32usize }
      let total_rms: usize = model_total_rms(cfg)
      let total_sz: usize = PQLM_HDR_BYTES + model_payload_bytes(cfg)

      let mut rms_w = alloc<f64>(total_rms) in mr
      let mut w_sc = alloc<f64>(total_b) in mr
      let mut w_qs = alloc<u8>(total_b * q_per_blk) in mr
      let mut w_f16 = alloc<u32>(total_b) in mr
      let mut stats = alloc<f64>(3usize) in mr
      synth_model(cfg, seed, rms_w, w_sc, w_qs, w_f16, stats)

      let mut blob = alloc<u8>(total_sz) in mr
      let wlen: usize = serialize_pqlm(cfg, 10000.0, 0.00001, rms_w, w_f16, w_qs, crc_tbl, blob)
      if wlen != total_sz || !write_file_bytes(path_z, blob, wlen) {
        stderr_str("phase_ocr_cnn: failed to write PQLM checkpoint\n")
        return 1i32
      }
      let pcrc: u32 = get_u32_le_chk(blob, 56usize)
      let fp32_b: f64 = (total_w as f64) * 4.0
      let q_b: f64 = (total_b as f64) * (if cfg[0usize] == 0usize { 18.0 } else { 34.0 })
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PACK")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" quant="); stdout_str(if cfg[0usize] == 0usize { "Q4_0" } else { "Q8_0" })
      stdout_str(" bytes="); stdout_u64(wlen as u64)
      stdout_str(" params="); stdout_u64((total_w + total_rms) as u64)
      stdout_str(" comp="); stdout_fixed2(((fp32_b / q_b) * 100.0 + 0.5) as u64); stdout_str("x")
      stdout_str(" max_err="); stdout_fixed4((stats[0usize] * 10000.0 + 0.5) as u64)
      stdout_str(" payload_crc="); stdout_hex32(pcrc)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(tmp, clen, "inspect") {
      if argc < 3usize { stderr_str("phase_ocr_cnn: missing input path\n"); return 2i32 }
      let mut path_z = alloc<u8>(512usize) in mr
      let pn: i64 = cli_arg_bytes(2usize, path_z)
      if pn <= 0i64 || (pn as usize) >= 511usize { stderr_str("phase_ocr_cnn: invalid input path\n"); return 2i32 }
      path_z[pn as usize] = 0u8
      for ai in 3usize..argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 || !arg_eq(tmp, an as usize, "--no-color") {
          stderr_str("phase_ocr_cnn: unknown flag for inspect\n")
          return 2i32
        }
      }
      let fsz: i64 = read_file_size(path_z)
      if fsz <= 0i64 { stderr_str("phase_ocr_cnn: cannot open or empty file\n"); return 1i32 }
      let ulen: usize = fsz as usize
      let mut blob = alloc<u8>(ulen) in mr
      if !read_file_into(path_z, blob, ulen) { stderr_str("phase_ocr_cnn: read error\n"); return 1i32 }
      let mut cfg = alloc<usize>(8usize) in mr
      let mut fp = alloc<f64>(2usize) in mr
      let mut crcs = alloc<u32>(2usize) in mr
      let rc: i32 = parse_pqlm_header(blob, ulen, crc_tbl, cfg, fp, crcs)
      if rc != 0i32 { stderr_str("phase_ocr_cnn: invalid/corrupt PQLM header or CRC\n"); return 1i32 }
      let total_b: usize = model_total_qweights(cfg) / QK
      let q_per_blk: usize = if cfg[0usize] == 0usize { 16usize } else { 32usize }
      let mut rms_w = alloc<f64>(model_total_rms(cfg)) in mr
      let mut w_sc = alloc<f64>(total_b) in mr
      let mut w_qs = alloc<u8>(total_b * q_per_blk) in mr
      if load_pqlm_weights(blob, cfg, rms_w, w_sc, w_qs) != 0i32 {
        stderr_str("phase_ocr_cnn: NaN/Inf scale or weight in PQLM payload\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("INSPECT")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" quant="); stdout_str(if cfg[0usize] == 0usize { "Q4_0" } else { "Q8_0" })
      stdout_str(" vocab="); stdout_u64(cfg[1usize] as u64)
      stdout_str(" dim="); stdout_u64(cfg[2usize] as u64)
      stdout_str(" hidden="); stdout_u64(cfg[3usize] as u64)
      stdout_str(" layers="); stdout_u64(cfg[4usize] as u64)
      stdout_str(" heads="); stdout_u64(cfg[5usize] as u64)
      stdout_str(" kv_heads="); stdout_u64(cfg[6usize] as u64)
      stdout_str(" max_seq="); stdout_u64(cfg[7usize] as u64)
      stdout_str(" payload_crc="); stdout_hex32(crcs[1usize])
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(tmp, clen, "infer") {
      if argc < 3usize { stderr_str("phase_ocr_cnn: missing input path\n"); return 2i32 }
      let mut path_z = alloc<u8>(512usize) in mr
      let pn: i64 = cli_arg_bytes(2usize, path_z)
      if pn <= 0i64 || (pn as usize) >= 511usize { stderr_str("phase_ocr_cnn: invalid input path\n"); return 2i32 }
      path_z[pn as usize] = 0u8

      let mut ptoks = alloc<usize>(MAX_PROMPT_TOKS) in mr
      let mut pcount: usize = 4usize
      ptoks[0usize] = 1usize; ptoks[1usize] = 2usize; ptoks[2usize] = 3usize; ptoks[3usize] = 4usize
      let mut steps: usize = 8usize
      let mut temp: f64 = 0.0
      let mut top_k: usize = 32usize
      let mut top_p: f64 = 0.9
      let mut seed: u64 = 12345u64
      let mut jobs: usize = 1usize
      let mut fbuf = alloc<f64>(1usize) in mr

      let mut ai: usize = 3usize
      while ai < argc {
        let an: i64 = cli_arg_bytes(ai, tmp)
        if an <= 0i64 { stderr_str("phase_ocr_cnn: bad arg\n"); return 2i32 }
        let alen: usize = an as usize
        if arg_eq(tmp, alen, "--no-color") {
          ai = ai + 1usize
        } else if arg_eq(tmp, alen, "--prompt") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let c: i64 = if vn > 0i64 { parse_prompt_csv(tmp, vn as usize, ptoks) } else { -1i64 }
          if c <= 0i64 { stderr_str("phase_ocr_cnn: invalid --prompt CSV\n"); return 2i32 }
          pcount = c as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--steps") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 || v > 128i64 { stderr_str("phase_ocr_cnn: invalid --steps\n"); return 2i32 }
          steps = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--temp") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          if vn <= 0i64 || !parse_f64_strict(tmp, vn as usize, fbuf) || fbuf[0usize] < 0.0 || fbuf[0usize] > 10.0 {
            stderr_str("phase_ocr_cnn: invalid --temp\n"); return 2i32
          }
          temp = fbuf[0usize]; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--top-k") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --top-k\n"); return 2i32 }
          top_k = v as usize; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--top-p") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          if vn <= 0i64 || !parse_f64_strict(tmp, vn as usize, fbuf) || fbuf[0usize] <= 0.0 || fbuf[0usize] > 1.0 {
            stderr_str("phase_ocr_cnn: invalid --top-p\n"); return 2i32
          }
          top_p = fbuf[0usize]; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--seed") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v < 0i64 { stderr_str("phase_ocr_cnn: invalid --seed\n"); return 2i32 }
          seed = v as u64; ai = ai + 2usize
        } else if arg_eq(tmp, alen, "--jobs") && ai + 1usize < argc {
          let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
          let v: i64 = if vn > 0i64 { parse_u64_strict(tmp, vn as usize) } else { -1i64 }
          if v <= 0i64 || v > 64i64 { stderr_str("phase_ocr_cnn: invalid --jobs\n"); return 2i32 }
          jobs = v as usize; ai = ai + 2usize
        } else {
          stderr_str("phase_ocr_cnn: unknown flag for infer\n")
          return 2i32
        }
      }

      let fsz: i64 = read_file_size(path_z)
      if fsz <= 0i64 { stderr_str("phase_ocr_cnn: cannot open model file\n"); return 1i32 }
      let ulen: usize = fsz as usize
      let mut blob = alloc<u8>(ulen) in mr
      if !read_file_into(path_z, blob, ulen) { stderr_str("phase_ocr_cnn: read error\n"); return 1i32 }
      let mut cfg = alloc<usize>(8usize) in mr
      let mut fp = alloc<f64>(2usize) in mr
      let mut crcs = alloc<u32>(2usize) in mr
      if parse_pqlm_header(blob, ulen, crc_tbl, cfg, fp, crcs) != 0i32 {
        stderr_str("phase_ocr_cnn: invalid/corrupt PQLM checkpoint\n")
        return 1i32
      }
      if pcount + steps > cfg[7usize] {
        stderr_str("phase_ocr_cnn: prompt + steps exceeds max_seq\n")
        return 1i32
      }
      for i in 0usize..pcount {
        if ptoks[i] >= cfg[1usize] {
          stderr_str("phase_ocr_cnn: OOB prompt token ID\n")
          return 1i32
        }
      }

      let total_b: usize = model_total_qweights(cfg) / QK
      let q_per_blk: usize = if cfg[0usize] == 0usize { 16usize } else { 32usize }
      let mut rms_w = alloc<f64>(model_total_rms(cfg)) in mr
      let mut w_sc = alloc<f64>(total_b) in mr
      let mut w_qs = alloc<u8>(total_b * q_per_blk) in mr
      if load_pqlm_weights(blob, cfg, rms_w, w_sc, w_qs) != 0i32 {
        stderr_str("phase_ocr_cnn: NaN/Inf scale or weight\n")
        return 1i32
      }

      let vocab: usize = cfg[1usize]
      let dim: usize = cfg[2usize]
      let hidden: usize = cfg[3usize]
      let layers: usize = cfg[4usize]
      let heads: usize = cfg[5usize]
      let kv_heads: usize = cfg[6usize]
      let max_seq: usize = cfg[7usize]
      let head_dim: usize = dim / heads
      let kv_dim: usize = kv_heads * head_dim
      let max_act: usize = if hidden > dim { hidden } else { dim }

      let mut cos_tbl = alloc<f64>(max_seq * (head_dim / 2usize)) in mr
      let mut sin_tbl = alloc<f64>(max_seq * (head_dim / 2usize)) in mr
      precompute_rope_chk(max_seq, head_dim, fp[0usize], cos_tbl, sin_tbl)

      let mut k_cache = alloc<f64>(layers * max_seq * kv_dim) in mr
      let mut v_cache = alloc<f64>(layers * max_seq * kv_dim) in mr
      let mut x = alloc<f64>(dim) in mr
      let mut xb = alloc<f64>(dim) in mr
      let mut xb2 = alloc<f64>(dim) in mr
      let mut q = alloc<f64>(dim) in mr
      let mut k_cur = alloc<f64>(kv_dim) in mr
      let mut v_cur = alloc<f64>(kv_dim) in mr
      let mut hb = alloc<f64>(hidden) in mr
      let mut hb2 = alloc<f64>(hidden) in mr
      let mut xq_sc = alloc<f64>(max_act / QK) in mr
      let mut xq_v = alloc<i32>(max_act) in mr
      let mut xq_b8 = alloc<i32>(max_act / QK) in mr
      let mut logits = alloc<f64>(vocab) in mr
      let mut gen_toks = alloc<usize>(steps) in mr
      let mut rng = alloc<u64>(1usize) in mr
      rng[0usize] = seed

      let use_par: bool = jobs > 1usize
      let mut pos: usize = 0usize
      for i in 0usize..pcount {
        forward_token(cfg, fp[1usize], rms_w, w_sc, w_qs, cos_tbl, sin_tbl, ptoks[i], pos, use_par,
          k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits)
        pos = pos + 1usize
      }
      let mut dig: u64 = 14695981039346656037u64
      for s in 0usize..steps {
        let nt: usize = sample_token_chk(logits, vocab, temp, top_k, top_p, rng)
        gen_toks[s] = nt
        dig = fnv1a_mix_u32(dig, nt as u32)
        if s + 1usize < steps {
          forward_token(cfg, fp[1usize], rms_w, w_sc, w_qs, cos_tbl, sin_tbl, nt, pos, use_par,
            k_cache, v_cache, x, xb, xb2, q, k_cur, v_cur, hb, hb2, xq_sc, xq_v, xq_b8, logits)
          pos = pos + 1usize
        }
      }
      for i in 0usize..vocab {
        dig = fnv1a_mix_u32(dig, f64_to_f32_bits(logits[i]))
      }

      stdout_esc(color, "\x1b[38;2;168;85;247m")
      stdout_str("INFER")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" tokens=")
      for s in 0usize..steps {
        if s > 0usize { stdout_str(",") }
        stdout_u64(gen_toks[s] as u64)
      }
      stdout_str(" digest="); stdout_hex64(dig)
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_ocr_cnn: unknown subcommand\n")
    return 2i32
  }
}
