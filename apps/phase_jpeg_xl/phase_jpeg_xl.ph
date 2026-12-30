// phase_jpeg_xl.ph - Pure-Phase Zero-Unsafe JPEG XL Modular + VarDCT Codec Core
// (XYB Perceptual + RCT YCoCg-R + Reversible Squeeze + Adaptive ClampedGrad Predictor +
//  8x8 VarDCT Adaptive Quantization + 12-bit rANS Entropy Coder + 1600x900 Phase Quantum PNG)
//
// 100% pure safe Phase: 0 unsafe, 0 unproven contracts, pure ASCII, libSystem.B.dylib only.
// Fail-closed exit codes: rc=0 ok, rc=1 codec/IO error, rc=2 CLI error (stdout=0 B on error).

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const MAX_DIM: usize = 8192usize
const MAX_PIXELS: usize = 16777216usize
const MAX_FILE_BYTES: usize = 67108864usize
const MAX_SQUEEZE: usize = 4usize
const HDR_SIZE: usize = 32usize

const MODE_MODULAR: u8 = 0u8
const MODE_VARDCT: u8 = 1u8

// rANS constants: 12-bit probability precision, 16-bit renormalization
const RANS_PROB_BITS: u32 = 12u32
const RANS_PROB_SCALE: u32 = 4096u32
const RANS_L: u32 = 65536u32
const RANS_MAX_SYM: usize = 48usize
const TOKEN_EOB: u8 = 47u8

// XYB opsin absorbance bias (JPEG XL specification)
const XYB_BIAS: f64 = 0.0037930732552754493

// Error codes
const ERR_OK: i64 = 0i64
const ERR_BAD_MAGIC: i64 = -1i64
const ERR_BAD_HEADER: i64 = -2i64
const ERR_BAD_CRC: i64 = -3i64
const ERR_TRUNCATED: i64 = -4i64
const ERR_TRAILING: i64 = -5i64
const ERR_BAD_DIMS: i64 = -6i64
const ERR_BAD_STREAM: i64 = -7i64
const ERR_CAPACITY: i64 = -8i64

// ============================================================================
// Section 1: Low-Level I/O, ANSI/NO_COLOR, Formatting, Hashing, Dual CRC
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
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

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() {
    stderr_str("phase_jpeg_xl: write length exceeds buffer\n")
    return false
  }
  let mut off: usize = 0usize
  while off < len && len <= data.len() {
    let rem: usize = len - off
    let w: i64 = write_fd_range(fd, &data[off..len], rem)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() {
    stderr_str("phase_jpeg_xl: invalid output path\n")
    return false
  }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() {
    stderr_str("phase_jpeg_xl: invalid input path\n")
    return -1i64
  }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() {
    stderr_str("phase_jpeg_xl: invalid input path\n")
    return false
  }
  if expected_len > dst.len() { return false }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < expected_len && expected_len <= dst.len() {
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
      let mut j: usize = n - 1usize
      while i < j {
        let t: u8 = b[i]; b[i] = b[j]; b[j] = t
        i = i + 1usize; j = j - 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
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

fn ends_with_ci(buf: &[u8], len: usize, suf: str) -> bool {
  let slen: usize = suf.len()
  if len < slen { return false }
  let off: usize = len - slen
  for i in 0usize..slen {
    let mut a: u8 = buf[off + i]
    if a >= 65u8 && a <= 90u8 { a = a + 32u8 }
    if a != str_byte(suf, i) { return false }
  }
  true
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  if off + len > buf.len() { return h }
  for i in 0usize..len {
    h = h ^ (buf[off + i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  h
}

fn fnv1a_u32s(buf: &[u32], len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  if len > buf.len() { return h }
  for i in 0usize..len {
    let v: u32 = buf[i]
    h = wrapping_mul(h ^ ((v & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 24u32) & 255u32) as u64), 1099511628211u64)
  }
  h
}

fn init_crc_table(tbl: &mut [u32], poly: u32) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = poly ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
  if tbl.len() >= 1024usize {
    for i in 0usize..256usize {
      let c0: u32 = tbl[i]
      let c1: u32 = tbl[(c0 & 255u32) as usize] ^ (c0 >> 8u32)
      let c2: u32 = tbl[(c1 & 255u32) as usize] ^ (c1 >> 8u32)
      let c3: u32 = tbl[(c2 & 255u32) as usize] ^ (c2 >> 8u32)
      tbl[256usize + i] = c1
      tbl[512usize + i] = c2
      tbl[768usize + i] = c3
    }
  }
}

fn crc32_calc(tbl: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 256usize
{
  if off + len > buf.len() { return 0u32 }
  let mut c: u32 = 4294967295u32
  let mut i: usize = 0usize
  if tbl.len() >= 1024usize {
    let end4: usize = (len >> 2usize) << 2usize
    while i < end4 {
      let p: usize = off + i
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      if p3 >= buf.len() { break }
      let b0: u32 = (c ^ (buf[p] as u32)) & 255u32
      let b1: u32 = ((c >> 8u32) ^ (buf[p1] as u32)) & 255u32
      let b2: u32 = ((c >> 16u32) ^ (buf[p2] as u32)) & 255u32
      let b3: u32 = ((c >> 24u32) ^ (buf[p3] as u32)) & 255u32
      let i0: usize = 768usize + (b0 as usize)
      let i1: usize = 512usize + (b1 as usize)
      let i2: usize = 256usize + (b2 as usize)
      let i3: usize = b3 as usize
      if i0 >= tbl.len() || i1 >= tbl.len() || i2 >= tbl.len() || i3 >= tbl.len() { break }
      c = tbl[i0] ^ tbl[i1] ^ tbl[i2] ^ tbl[i3]
      i = i + 4usize
    }
  }
  while i < len {
    let pi: usize = off + i
    if pi >= buf.len() { break }
    let idx: usize = ((c ^ (buf[pi] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn store_le16(buf: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  if pos >= buf.len() || p1 >= buf.len() { return }
  buf[pos] = (v & 255u32) as u8
  buf[p1] = ((v >> 8u32) & 255u32) as u8
}

fn load_le16(buf: &[u8], pos: usize) -> u32 {
  let p1: usize = pos + 1usize
  if pos >= buf.len() || p1 >= buf.len() { return 0u32 }
  (buf[pos] as u32) | ((buf[p1] as u32) << 8u32)
}

fn store_le32(buf: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() { return }
  buf[pos] = (v & 255u32) as u8
  buf[p1] = ((v >> 8u32) & 255u32) as u8
  buf[p2] = ((v >> 16u32) & 255u32) as u8
  buf[p3] = ((v >> 24u32) & 255u32) as u8
}

fn load_le32(buf: &[u8], pos: usize) -> u32 {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() { return 0u32 }
  (buf[pos] as u32) | ((buf[p1] as u32) << 8u32) | ((buf[p2] as u32) << 16u32) | ((buf[p3] as u32) << 24u32)
}

fn store_be32(buf: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() { return }
  buf[pos] = ((v >> 24u32) & 255u32) as u8
  buf[p1] = ((v >> 16u32) & 255u32) as u8
  buf[p2] = ((v >> 8u32) & 255u32) as u8
  buf[p3] = (v & 255u32) as u8
}

// ============================================================================
// Section 2: Deterministic Pure-Phase Math & XYB / RCT Color Transforms
// ============================================================================

fn ln_f64(x: f64) -> f64 {
  if x <= 0.0 { return -1000.0 }
  let mut m: f64 = x
  let mut e: i32 = 0i32
  while m >= 2.0 { m = m * 0.5; e = e + 1i32 }
  while m < 0.5 { m = m * 2.0; e = e - 1i32 }
  if m > 1.4142135623730951 { m = m * 0.5; e = e + 1i32 }
  let y: f64 = (m - 1.0) / (m + 1.0)
  let y2: f64 = y * y
  let mut term: f64 = y
  let mut sum: f64 = y
  let mut k: i32 = 3i32
  while k <= 25i32 {
    term = term * y2
    sum = sum + term / (k as f64)
    k = k + 2i32
  }
  2.0 * sum + (e as f64) * 0.6931471805599453
}

fn exp_f64(x: f64) -> f64 {
  // Range reduce x = k * ln(2) + r, |r| <= 0.35
  let inv_ln2: f64 = 1.4426950408889634
  let kf: f64 = x * inv_ln2
  let k: i32 = if kf >= 0.0 { (kf + 0.5) as i32 } else { (kf - 0.5) as i32 }
  let r: f64 = x - (k as f64) * 0.6931471805599453
  let mut term: f64 = 1.0
  let mut sum: f64 = 1.0
  for i in 1usize..18usize {
    term = term * r / (i as f64)
    sum = sum + term
  }
  let mut p: f64 = sum
  let mut kk: i32 = k
  while kk > 0i32 { p = p * 2.0; kk = kk - 1i32 }
  while kk < 0i32 { p = p * 0.5; kk = kk + 1i32 }
  p
}

fn log10_f64(x: f64) -> f64 {
  ln_f64(x) * 0.4342944819032518
}

// Deterministic cube root for x in [0.001, 1.5] using 64-entry seed + 3 Newton steps
fn init_cbrt_seed(seed: &mut [f64]) -> ()
  requires seed.len() >= 65usize
{
  for i in 0usize..65usize {
    let x: f64 = ((i as f64) + 0.5) / 64.0
    let mut g: f64 = 0.5 + 0.5 * x
    for _it in 0usize..12usize {
      g = (2.0 * g + x / (g * g)) * 0.3333333333333333
    }
    seed[i] = g
  }
}

fn cbrt_fast_det(x: f64, seed: &[f64]) -> f64
  requires seed.len() >= 65usize
{
  if x <= 0.0 { return 0.0 }
  let mut idx_i: i32 = (x * 64.0) as i32
  if idx_i < 0i32 { idx_i = 0i32 }
  if idx_i > 64i32 { idx_i = 64i32 }
  let mut g: f64 = seed[idx_i as usize]
  g = (2.0 * g + x / (g * g)) * 0.3333333333333333
  g = (2.0 * g + x / (g * g)) * 0.3333333333333333
  g = (2.0 * g + x / (g * g)) * 0.3333333333333333
  g
}

fn init_srgb_luts(s2l: &mut [f64], l2s: &mut [u8]) -> ()
  requires s2l.len() >= 256usize && l2s.len() >= 4096usize
{
  for i in 0usize..256usize {
    let u: f64 = (i as f64) / 255.0
    if u <= 0.04045 {
      s2l[i] = u / 12.92
    } else {
      s2l[i] = exp_f64(2.4 * ln_f64((u + 0.055) / 1.055))
    }
  }
  for i in 0usize..4096usize {
    let v: f64 = (i as f64) / 4095.0
    let s: f64 = if v <= 0.0031308 {
      12.92 * v
    } else {
      1.055 * exp_f64((1.0 / 2.4) * ln_f64(v)) - 0.055
    }
    let iv: i32 = (s * 255.0 + 0.5) as i32
    l2s[i] = if iv <= 0i32 { 0u8 } else if iv >= 255i32 { 255u8 } else { iv as u8 }
  }
}

fn bit_len_u32(v: u32) -> u32 {
  if v == 0u32 { return 0u32 }
  let mut x: u32 = v
  let mut b: u32 = 1u32
  if x >= 65536u32 { x = x >> 16u32; b = b + 16u32 }
  if x >= 256u32 { x = x >> 8u32; b = b + 8u32 }
  if x >= 16u32 { x = x >> 4u32; b = b + 4u32 }
  if x >= 4u32 { x = x >> 2u32; b = b + 2u32 }
  if x >= 2u32 { b = b + 1u32 }
  b
}

fn clamp_u8_i32(v: i32) -> u8 {
  if v <= 0i32 { 0u8 } else if v >= 255i32 { 255u8 } else { v as u8 }
}

fn iabs(v: i32) -> i32 {
  if v < 0i32 { -v } else { v }
}

// Reversible Color Transform (YCoCg-R) forward: RGBA u32 -> 4 i32 planes
fn rct_forward(px: &[u32], n: usize, c0: &mut [i32], c1: &mut [i32], c2: &mut [i32], c3: &mut [i32]) -> ()
  requires n <= px.len() && n <= c0.len() && n <= c1.len() && n <= c2.len() && n <= c3.len()
{
  for i in 0usize..n {
    let p: u32 = px[i]
    let a: i32 = ((p >> 24u32) & 255u32) as i32
    let r: i32 = ((p >> 16u32) & 255u32) as i32
    let g: i32 = ((p >> 8u32) & 255u32) as i32
    let b: i32 = (p & 255u32) as i32
    let co: i32 = r - b
    let t: i32 = b + (co >> 1i32)
    let cg: i32 = g - t
    let y: i32 = t + (cg >> 1i32)
    c0[i] = y
    c1[i] = co
    c2[i] = cg
    c3[i] = a
  }
}

// Reversible Color Transform (YCoCg-R) inverse: 4 i32 planes -> RGBA u32
fn rct_inverse(c0: &[i32], c1: &[i32], c2: &[i32], c3: &[i32], n: usize, px: &mut [u32]) -> ()
  requires n <= c0.len() && n <= c1.len() && n <= c2.len() && n <= c3.len() && n <= px.len()
{
  for i in 0usize..n {
    let y: i32 = c0[i]
    let co: i32 = c1[i]
    let cg: i32 = c2[i]
    let a: i32 = c3[i]
    let t: i32 = y - (cg >> 1i32)
    let g: i32 = cg + t
    let b: i32 = t - (co >> 1i32)
    let r: i32 = b + co
    px[i] = ((clamp_u8_i32(a) as u32) << 24u32) | ((clamp_u8_i32(r) as u32) << 16u32) | ((clamp_u8_i32(g) as u32) << 8u32) | (clamp_u8_i32(b) as u32)
  }
}

// Perceptual XYB forward (opsin absorbance cube-root) on padded (pw, ph) grid
fn xyb_forward_padded(
  px: &[u32], w: usize, h: usize, pw: usize, ph: usize,
  s2l: &[f64], cbrt_seed: &[f64], cbrt_bias: f64,
  px_x: &mut [f64], px_y: &mut [f64], px_b: &mut [f64]
) -> ()
  requires s2l.len() >= 256usize && cbrt_seed.len() >= 65usize
  requires w * h <= px.len() && pw * ph <= px_x.len() && pw * ph <= px_y.len() && pw * ph <= px_b.len()
{
  if w == pw && h == ph {
    let n: usize = w * h
    for di in 0usize..n {
      if di >= px.len() || di >= px_x.len() || di >= px_y.len() || di >= px_b.len() { return }
      let p: u32 = px[di]
      let r: f64 = s2l[((p >> 16u32) & 255u32) as usize]
      let g: f64 = s2l[((p >> 8u32) & 255u32) as usize]
      let b: f64 = s2l[(p & 255u32) as usize]
      let lo: f64 = 0.300000 * r + 0.622000 * g + 0.078000 * b + XYB_BIAS
      let mo: f64 = 0.230000 * r + 0.692000 * g + 0.078000 * b + XYB_BIAS
      let so: f64 = 0.24342268924547819 * r + 0.20476744424496821 * g + 0.55180986650955360 * b + XYB_BIAS
      let lc: f64 = cbrt_fast_det(lo, cbrt_seed) - cbrt_bias
      let mc: f64 = cbrt_fast_det(mo, cbrt_seed) - cbrt_bias
      let sc: f64 = cbrt_fast_det(so, cbrt_seed) - cbrt_bias
      px_x[di] = 0.5 * (lc - mc)
      px_y[di] = 0.5 * (lc + mc)
      px_b[di] = sc
    }
    return
  }
  for y in 0usize..ph {
    let sy: usize = if y < h { y } else { h - 1usize }
    let srow: usize = sy * w
    let drow: usize = y * pw
    for x in 0usize..pw {
      let sx: usize = if x < w { x } else { w - 1usize }
      let si: usize = srow + sx
      let di: usize = drow + x
      if si >= px.len() || di >= px_x.len() || di >= px_y.len() || di >= px_b.len() { return }
      let p: u32 = px[si]
      let r: f64 = s2l[((p >> 16u32) & 255u32) as usize]
      let g: f64 = s2l[((p >> 8u32) & 255u32) as usize]
      let b: f64 = s2l[(p & 255u32) as usize]
      let lo: f64 = 0.300000 * r + 0.622000 * g + 0.078000 * b + XYB_BIAS
      let mo: f64 = 0.230000 * r + 0.692000 * g + 0.078000 * b + XYB_BIAS
      let so: f64 = 0.24342268924547819 * r + 0.20476744424496821 * g + 0.55180986650955360 * b + XYB_BIAS
      let lc: f64 = cbrt_fast_det(lo, cbrt_seed) - cbrt_bias
      let mc: f64 = cbrt_fast_det(mo, cbrt_seed) - cbrt_bias
      let sc: f64 = cbrt_fast_det(so, cbrt_seed) - cbrt_bias
      px_x[di] = 0.5 * (lc - mc)
      px_y[di] = 0.5 * (lc + mc)
      px_b[di] = sc
    }
  }
}

// Perceptual XYB inverse -> RGBA u32 (using supplied alpha plane)
fn xyb_inverse_crop(
  px_x: &[f64], px_y: &[f64], px_b: &[f64], alpha: &[u8],
  w: usize, h: usize, pw: usize, ph: usize,
  l2s: &[u8], cbrt_bias: f64, px_out: &mut [u32]
) -> ()
  requires l2s.len() >= 4096usize && w * h <= px_out.len() && w * h <= alpha.len()
  requires pw * ph <= px_x.len() && pw * ph <= px_y.len() && pw * ph <= px_b.len()
  requires w <= pw && h <= ph
{
  for y in 0usize..h {
    let srow: usize = y * pw
    let drow: usize = y * w
    for x in 0usize..w {
      let si: usize = srow + x
      let di: usize = drow + x
      if si >= px_x.len() || si >= px_y.len() || si >= px_b.len() || di >= alpha.len() || di >= px_out.len() { return }
      let xv: f64 = px_x[si]
      let yv: f64 = px_y[si]
      let bv: f64 = px_b[si]
      let lc: f64 = yv + xv + cbrt_bias
      let mc: f64 = yv - xv + cbrt_bias
      let sc: f64 = bv + cbrt_bias
      let lo: f64 = lc * lc * lc - XYB_BIAS
      let mo: f64 = mc * mc * mc - XYB_BIAS
      let so: f64 = sc * sc * sc - XYB_BIAS
      let mut r: f64 = 11.031566901960783 * lo - 9.866943921568629 * mo - 0.16462299647058826 * so
      let mut g: f64 = -3.254147380392157 * lo + 4.418770392156863 * mo - 0.16462299647058826 * so
      let mut b: f64 = -3.6588512862745097 * lo + 2.7129230470588235 * mo + 1.9459282392156863 * so
      if r < 0.0 { r = 0.0 } else if r > 1.0 { r = 1.0 }
      if g < 0.0 { g = 0.0 } else if g > 1.0 { g = 1.0 }
      if b < 0.0 { b = 0.0 } else if b > 1.0 { b = 1.0 }
      let ri: usize = (r * 4095.0 + 0.5) as usize
      let gi: usize = (g * 4095.0 + 0.5) as usize
      let bi: usize = (b * 4095.0 + 0.5) as usize
      let r8: u32 = l2s[ri & 4095usize] as u32
      let g8: u32 = l2s[gi & 4095usize] as u32
      let b8: u32 = l2s[bi & 4095usize] as u32
      let a8: u32 = alpha[di] as u32
      px_out[di] = (a8 << 24u32) | (r8 << 16u32) | (g8 << 8u32) | b8
    }
  }
}

// ============================================================================
// Section 3: Modular Mode - Reversible Squeeze + Adaptive Gradient Predictor
// ============================================================================

fn squeeze_horiz_fwd(plane: &mut [i32], stride: usize, cw: usize, ch: usize, tmp: &mut [i32]) -> ()
  requires cw <= stride && ch * stride <= plane.len() && cw <= tmp.len()
{
  if cw <= 1usize { return }
  let w0: usize = (cw + 1usize) >> 1usize
  let w1: usize = cw >> 1usize
  for y in 0usize..ch {
    let row: usize = y * stride
    for i in 0usize..w1 {
      let i0: usize = row + i * 2usize
      let i1: usize = i0 + 1usize
      let tw: usize = w0 + i
      if i1 >= plane.len() || tw >= tmp.len() { return }
      let a: i32 = plane[i0]
      let b: i32 = plane[i1]
      tmp[i] = (a + b) >> 1i32
      tmp[tw] = a - b
    }
    if w0 > w1 {
      let ls: usize = row + cw - 1usize
      if ls >= plane.len() || w1 >= tmp.len() { return }
      tmp[w1] = plane[ls]
    }
    for x in 0usize..cw {
      let di: usize = row + x
      if di >= plane.len() || x >= tmp.len() { return }
      plane[di] = tmp[x]
    }
  }
}

fn squeeze_horiz_inv(plane: &mut [i32], stride: usize, cw: usize, ch: usize, tmp: &mut [i32]) -> ()
  requires cw <= stride && ch * stride <= plane.len() && cw <= tmp.len()
{
  if cw <= 1usize { return }
  let w0: usize = (cw + 1usize) >> 1usize
  let w1: usize = cw >> 1usize
  for y in 0usize..ch {
    let row: usize = y * stride
    for i in 0usize..w1 {
      let r0: usize = row + i
      let r1: usize = row + w0 + i
      let t0: usize = i * 2usize
      let t1: usize = t0 + 1usize
      if r0 >= plane.len() || r1 >= plane.len() || t1 >= tmp.len() { return }
      let avg: i32 = plane[r0]
      let diff: i32 = plane[r1]
      let b: i32 = avg - (diff >> 1i32)
      let a: i32 = b + diff
      tmp[t0] = a
      tmp[t1] = b
    }
    if w0 > w1 {
      let r1: usize = row + w1
      let t1: usize = cw - 1usize
      if r1 >= plane.len() || t1 >= tmp.len() { return }
      tmp[t1] = plane[r1]
    }
    for x in 0usize..cw {
      let di: usize = row + x
      if di >= plane.len() || x >= tmp.len() { return }
      plane[di] = tmp[x]
    }
  }
}

fn squeeze_vert_fwd(plane: &mut [i32], stride: usize, cw: usize, ch: usize, tmp: &mut [i32]) -> ()
  requires cw <= stride && ch * stride <= plane.len() && ch * cw <= tmp.len()
{
  if ch <= 1usize { return }
  let h0: usize = (ch + 1usize) >> 1usize
  let h1: usize = ch >> 1usize
  for i in 0usize..h1 {
    let r0: usize = (i * 2usize) * stride
    let r1: usize = (i * 2usize + 1usize) * stride
    let da: usize = i * cw
    let dd: usize = (h0 + i) * cw
    for x in 0usize..cw {
      let p0: usize = r0 + x
      let p1: usize = r1 + x
      let ta: usize = da + x
      let td: usize = dd + x
      if p0 >= plane.len() || p1 >= plane.len() || ta >= tmp.len() || td >= tmp.len() { return }
      let a: i32 = plane[p0]
      let b: i32 = plane[p1]
      tmp[ta] = (a + b) >> 1i32
      tmp[td] = a - b
    }
  }
  if h0 > h1 {
    let rs: usize = (ch - 1usize) * stride
    let da: usize = h1 * cw
    for x in 0usize..cw {
      let ps: usize = rs + x
      let ta: usize = da + x
      if ps >= plane.len() || ta >= tmp.len() { return }
      tmp[ta] = plane[ps]
    }
  }
  for y in 0usize..ch {
    let dr: usize = y * stride
    let sr: usize = y * cw
    for x in 0usize..cw {
      let dp: usize = dr + x
      let sp: usize = sr + x
      if dp >= plane.len() || sp >= tmp.len() { return }
      plane[dp] = tmp[sp]
    }
  }
}

fn squeeze_vert_inv(plane: &mut [i32], stride: usize, cw: usize, ch: usize, tmp: &mut [i32]) -> ()
  requires cw <= stride && ch * stride <= plane.len() && ch * cw <= tmp.len()
{
  if ch <= 1usize { return }
  let h0: usize = (ch + 1usize) >> 1usize
  let h1: usize = ch >> 1usize
  for i in 0usize..h1 {
    let ra: usize = i * stride
    let rd: usize = (h0 + i) * stride
    let d0: usize = (i * 2usize) * cw
    let d1: usize = (i * 2usize + 1usize) * cw
    for x in 0usize..cw {
      let pa: usize = ra + x
      let pd: usize = rd + x
      let t0: usize = d0 + x
      let t1: usize = d1 + x
      if pa >= plane.len() || pd >= plane.len() || t0 >= tmp.len() || t1 >= tmp.len() { return }
      let avg: i32 = plane[pa]
      let diff: i32 = plane[pd]
      let b: i32 = avg - (diff >> 1i32)
      let a: i32 = b + diff
      tmp[t0] = a
      tmp[t1] = b
    }
  }
  if h0 > h1 {
    let ra: usize = h1 * stride
    let d0: usize = (ch - 1usize) * cw
    for x in 0usize..cw {
      let pa: usize = ra + x
      let t0: usize = d0 + x
      if pa >= plane.len() || t0 >= tmp.len() { return }
      tmp[t0] = plane[pa]
    }
  }
  for y in 0usize..ch {
    let dr: usize = y * stride
    let sr: usize = y * cw
    for x in 0usize..cw {
      let dp: usize = dr + x
      let sp: usize = sr + x
      if dp >= plane.len() || sp >= tmp.len() { return }
      plane[dp] = tmp[sp]
    }
  }
}

fn squeeze_2d_fwd(plane: &mut [i32], w: usize, h: usize, levels: usize, tmp: &mut [i32]) -> ()
  requires w * h <= plane.len() && w * h <= tmp.len()
{
  let mut cw: usize = w
  let mut ch: usize = h
  for _lv in 0usize..levels {
    if cw > 1usize {
      if cw <= w && ch * w <= plane.len() && cw <= tmp.len() {
        squeeze_horiz_fwd(plane, w, cw, ch, tmp)
      }
    }
    if ch > 1usize {
      if cw <= w && ch * w <= plane.len() && ch * cw <= tmp.len() {
        squeeze_vert_fwd(plane, w, cw, ch, tmp)
      }
    }
    cw = (cw + 1usize) >> 1usize
    ch = (ch + 1usize) >> 1usize
  }
}

fn squeeze_2d_inv(plane: &mut [i32], w: usize, h: usize, levels: usize, tmp: &mut [i32]) -> ()
  requires w * h <= plane.len() && w * h <= tmp.len()
{
  if levels == 0usize || levels > MAX_SQUEEZE { return }
  let mut ws = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut hs = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut cw: usize = w
  let mut ch: usize = h
  for lv in 0usize..levels {
    ws[lv] = cw
    hs[lv] = ch
    cw = (cw + 1usize) >> 1usize
    ch = (ch + 1usize) >> 1usize
  }
  let mut lv: usize = levels
  while lv > 0usize {
    lv = lv - 1usize
    let lw: usize = ws[lv]
    let lh: usize = hs[lv]
    if lh > 1usize {
      if lw <= w && lh * w <= plane.len() && lh * lw <= tmp.len() {
        squeeze_vert_inv(plane, w, lw, lh, tmp)
      }
    }
    if lw > 1usize {
      if lw <= w && lh * w <= plane.len() && lw <= tmp.len() {
        squeeze_horiz_inv(plane, w, lw, lh, tmp)
      }
    }
  }
}

fn clamped_grad(west: i32, north: i32, nw: i32) -> i32 {
  let lo: i32 = if west < north { west } else { north }
  let hi: i32 = if west > north { west } else { north }
  let g: i32 = west + north - nw
  if g < lo { lo } else if g > hi { hi } else { g }
}

// Adaptive 5-mode predictor selector (0=Zero, 1=W, 2=N, 3=Avg, 4=ClampedGrad) on LL subband
fn modular_predict_ll_fwd(plane: &mut [i32], stride: usize, llw: usize, llh: usize, tmp: &mut [i32]) -> u8
  requires llw <= stride && llh * stride <= plane.len() && llw * llh <= tmp.len()
{
  let mut sad0: u64 = 0u64
  let mut sad1: u64 = 0u64
  let mut sad2: u64 = 0u64
  let mut sad3: u64 = 0u64
  let mut sad4: u64 = 0u64
  for y in 0usize..llh {
    let row: usize = y * stride
    let prow: usize = if y > 0usize { (y - 1usize) * stride } else { 0usize }
    for x in 0usize..llw {
      let ri: usize = row + x
      if ri >= plane.len() { return 0u8 }
      let v: i32 = plane[ri]
      let wv: i32 = if x > 0usize {
        let wi: usize = ri - 1usize
        if wi >= plane.len() { return 0u8 }
        plane[wi]
      } else { 0i32 }
      let pi: usize = prow + x
      let nv: i32 = if y > 0usize {
        if pi >= plane.len() { return 0u8 }
        plane[pi]
      } else { wv }
      let nwv: i32 = if y > 0usize {
        if x > 0usize {
          let nwi: usize = pi - 1usize
          if nwi >= plane.len() { return 0u8 }
          plane[nwi]
        } else { nv }
      } else { wv }
      sad0 = sad0 + (iabs(v) as u64)
      sad1 = sad1 + (iabs(v - wv) as u64)
      sad2 = sad2 + (iabs(v - nv) as u64)
      sad3 = sad3 + (iabs(v - ((wv + nv) >> 1i32)) as u64)
      sad4 = sad4 + (iabs(v - clamped_grad(wv, nv, nwv)) as u64)
    }
  }
  let mut best: u8 = 0u8
  let mut bsad: u64 = sad0
  if sad1 < bsad { bsad = sad1; best = 1u8 }
  if sad2 < bsad { bsad = sad2; best = 2u8 }
  if sad3 < bsad { bsad = sad3; best = 3u8 }
  if sad4 < bsad { best = 4u8 }

  if best == 0u8 { return 0u8 }

  for y in 0usize..llh {
    let row: usize = y * stride
    let prow: usize = if y > 0usize { (y - 1usize) * stride } else { 0usize }
    let trow: usize = y * llw
    for x in 0usize..llw {
      let ri: usize = row + x
      let ti: usize = trow + x
      if ri >= plane.len() || ti >= tmp.len() { return 0u8 }
      let v: i32 = plane[ri]
      let wv: i32 = if x > 0usize {
        let wi: usize = ri - 1usize
        if wi >= plane.len() { return 0u8 }
        plane[wi]
      } else { 0i32 }
      let pi: usize = prow + x
      let nv: i32 = if y > 0usize {
        if pi >= plane.len() { return 0u8 }
        plane[pi]
      } else { wv }
      let nwv: i32 = if y > 0usize {
        if x > 0usize {
          let nwi: usize = pi - 1usize
          if nwi >= plane.len() { return 0u8 }
          plane[nwi]
        } else { nv }
      } else { wv }
      let pred: i32 = if best == 1u8 { wv }
        else if best == 2u8 { nv }
        else if best == 3u8 { (wv + nv) >> 1i32 }
        else { clamped_grad(wv, nv, nwv) }
      tmp[ti] = v - pred
    }
  }
  for y in 0usize..llh {
    let row: usize = y * stride
    let trow: usize = y * llw
    for x in 0usize..llw {
      let ri: usize = row + x
      let ti: usize = trow + x
      if ri >= plane.len() || ti >= tmp.len() { return 0u8 }
      plane[ri] = tmp[ti]
    }
  }
  best
}

fn modular_predict_ll_inv(plane: &mut [i32], stride: usize, llw: usize, llh: usize, pred_id: u8) -> ()
  requires llw <= stride && llh * stride <= plane.len()
{
  if pred_id == 0u8 || llw == 0usize || llh == 0usize { return }
  // Row 0: nv = wv, nwv = wv -> all predictors 1..4 predict wv!
  let mut wv0: i32 = 0i32
  for x in 0usize..llw {
    if x >= plane.len() { return }
    let v: i32 = plane[x] + wv0
    plane[x] = v
    wv0 = v
  }
  if pred_id == 1u8 {
    for y in 1usize..llh {
      let row: usize = y * stride
      let mut wv: i32 = 0i32
      for x in 0usize..llw {
        let ri: usize = row + x
        if ri >= plane.len() { return }
        let v: i32 = plane[ri] + wv
        plane[ri] = v
        wv = v
      }
    }
  } else if pred_id == 2u8 {
    for y in 1usize..llh {
      let row: usize = y * stride
      let prow: usize = (y - 1usize) * stride
      for x in 0usize..llw {
        let ri: usize = row + x
        let pi: usize = prow + x
        if ri >= plane.len() || pi >= plane.len() { return }
        plane[ri] = plane[ri] + plane[pi]
      }
    }
  } else if pred_id == 3u8 {
    for y in 1usize..llh {
      let row: usize = y * stride
      let prow: usize = (y - 1usize) * stride
      let mut wv: i32 = 0i32
      for x in 0usize..llw {
        let ri: usize = row + x
        let pi: usize = prow + x
        if ri >= plane.len() || pi >= plane.len() { return }
        let nv: i32 = plane[pi]
        let v: i32 = plane[ri] + ((wv + nv) >> 1i32)
        plane[ri] = v
        wv = v
      }
    }
  } else {
    for y in 1usize..llh {
      let row: usize = y * stride
      let prow: usize = (y - 1usize) * stride
      if row >= plane.len() || prow >= plane.len() { return }
      let nv0: i32 = plane[prow]
      let mut wv: i32 = plane[row] + clamped_grad(0i32, nv0, nv0)
      plane[row] = wv
      let mut nwv: i32 = nv0
      for x in 1usize..llw {
        let ri: usize = row + x
        let pi: usize = prow + x
        if ri >= plane.len() || pi >= plane.len() { return }
        let nv: i32 = plane[pi]
        let v: i32 = plane[ri] + clamped_grad(wv, nv, nwv)
        plane[ri] = v
        wv = v
        nwv = nv
      }
    }
  }
}

// ============================================================================
// Section 4: VarDCT Mode - 8x8 DCT-II / IDCT-II, Adaptive Quantization, ZigZag
// ============================================================================

// Standard 8x8 ZigZag scan order
fn init_zigzag(zz: &mut [usize]) -> ()
  requires zz.len() >= 64usize
{
  zz[0usize] = 0usize;  zz[1usize] = 1usize;  zz[2usize] = 8usize;  zz[3usize] = 16usize
  zz[4usize] = 9usize;  zz[5usize] = 2usize;  zz[6usize] = 3usize;  zz[7usize] = 10usize
  zz[8usize] = 17usize; zz[9usize] = 24usize; zz[10usize] = 32usize; zz[11usize] = 25usize
  zz[12usize] = 18usize; zz[13usize] = 11usize; zz[14usize] = 4usize; zz[15usize] = 5usize
  zz[16usize] = 12usize; zz[17usize] = 19usize; zz[18usize] = 26usize; zz[19usize] = 33usize
  zz[20usize] = 40usize; zz[21usize] = 48usize; zz[22usize] = 41usize; zz[23usize] = 34usize
  zz[24usize] = 27usize; zz[25usize] = 20usize; zz[26usize] = 13usize; zz[27usize] = 6usize
  zz[28usize] = 7usize;  zz[29usize] = 14usize; zz[30usize] = 21usize; zz[31usize] = 28usize
  zz[32usize] = 35usize; zz[33usize] = 42usize; zz[34usize] = 49usize; zz[35usize] = 56usize
  zz[36usize] = 57usize; zz[37usize] = 50usize; zz[38usize] = 43usize; zz[39usize] = 36usize
  zz[40usize] = 29usize; zz[41usize] = 22usize; zz[42usize] = 15usize; zz[43usize] = 23usize
  zz[44usize] = 30usize; zz[45usize] = 37usize; zz[46usize] = 44usize; zz[47usize] = 51usize
  zz[48usize] = 58usize; zz[49usize] = 59usize; zz[50usize] = 52usize; zz[51usize] = 45usize
  zz[52usize] = 38usize; zz[53usize] = 31usize; zz[54usize] = 39usize; zz[55usize] = 46usize
  zz[56usize] = 53usize; zz[57usize] = 60usize; zz[58usize] = 61usize; zz[59usize] = 54usize
  zz[60usize] = 47usize; zz[61usize] = 55usize; zz[62usize] = 62usize; zz[63usize] = 63usize
}

// Exact orthonormal 8x8 2D DCT-II (Loeffler-style butterfly, pure f64, inlined for zero-BCE)
fn dct2d_8x8(src: &[f64], dst: &mut [f64], tmp: &mut [f64]) -> ()
  requires src.len() >= 64usize && dst.len() >= 64usize && tmp.len() >= 64usize
{
  let c1: f64 = 0.4903926402016152
  let c3: f64 = 0.4157348061512726
  let c5: f64 = 0.27778511650980114
  let c7: f64 = 0.09754516100806417
  let inv_sq8: f64 = 0.3535533905932738
  let c2: f64 = 0.46193976625564337
  let c6: f64 = 0.1913417161825449

  for r in 0usize..8usize {
    let o: usize = r * 8usize
    let x0: f64 = src[o]
    let x1: f64 = src[o + 1usize]
    let x2: f64 = src[o + 2usize]
    let x3: f64 = src[o + 3usize]
    let x4: f64 = src[o + 4usize]
    let x5: f64 = src[o + 5usize]
    let x6: f64 = src[o + 6usize]
    let x7: f64 = src[o + 7usize]
    let s07: f64 = x0 + x7; let d07: f64 = x0 - x7
    let s16: f64 = x1 + x6; let d16: f64 = x1 - x6
    let s25: f64 = x2 + x5; let d25: f64 = x2 - x5
    let s34: f64 = x3 + x4; let d34: f64 = x3 - x4
    let e0: f64 = s07 + s34; let e1: f64 = s16 + s25
    let e2: f64 = s07 - s34; let e3: f64 = s16 - s25
    tmp[o] = inv_sq8 * (e0 + e1)
    tmp[o + 4usize] = inv_sq8 * (e0 - e1)
    tmp[o + 2usize] = c2 * e2 + c6 * e3
    tmp[o + 6usize] = c6 * e2 - c2 * e3
    tmp[o + 1usize] = c1 * d07 + c3 * d16 + c5 * d25 + c7 * d34
    tmp[o + 3usize] = c3 * d07 - c7 * d16 - c1 * d25 - c5 * d34
    tmp[o + 5usize] = c5 * d07 - c1 * d16 + c7 * d25 + c3 * d34
    tmp[o + 7usize] = c7 * d07 - c5 * d16 + c3 * d25 - c1 * d34
  }
  for c in 0usize..8usize {
    let x0: f64 = tmp[c]
    let x1: f64 = tmp[c + 8usize]
    let x2: f64 = tmp[c + 16usize]
    let x3: f64 = tmp[c + 24usize]
    let x4: f64 = tmp[c + 32usize]
    let x5: f64 = tmp[c + 40usize]
    let x6: f64 = tmp[c + 48usize]
    let x7: f64 = tmp[c + 56usize]
    let s07: f64 = x0 + x7; let d07: f64 = x0 - x7
    let s16: f64 = x1 + x6; let d16: f64 = x1 - x6
    let s25: f64 = x2 + x5; let d25: f64 = x2 - x5
    let s34: f64 = x3 + x4; let d34: f64 = x3 - x4
    let e0: f64 = s07 + s34; let e1: f64 = s16 + s25
    let e2: f64 = s07 - s34; let e3: f64 = s16 - s25
    dst[c] = inv_sq8 * (e0 + e1)
    dst[c + 32usize] = inv_sq8 * (e0 - e1)
    dst[c + 16usize] = c2 * e2 + c6 * e3
    dst[c + 48usize] = c6 * e2 - c2 * e3
    dst[c + 8usize] = c1 * d07 + c3 * d16 + c5 * d25 + c7 * d34
    dst[c + 24usize] = c3 * d07 - c7 * d16 - c1 * d25 - c5 * d34
    dst[c + 40usize] = c5 * d07 - c1 * d16 + c7 * d25 + c3 * d34
    dst[c + 56usize] = c7 * d07 - c5 * d16 + c3 * d25 - c1 * d34
  }
}

// Exact orthonormal 8x8 2D IDCT-II (transpose of DCT-II, pure f64, inlined for zero-BCE)
fn idct2d_8x8(src: &[f64], dst: &mut [f64], tmp: &mut [f64]) -> ()
  requires src.len() >= 64usize && dst.len() >= 64usize && tmp.len() >= 64usize
{
  let c1: f64 = 0.4903926402016152
  let c3: f64 = 0.4157348061512726
  let c5: f64 = 0.27778511650980114
  let c7: f64 = 0.09754516100806417
  let inv_sq8: f64 = 0.3535533905932738
  let c2: f64 = 0.46193976625564337
  let c6: f64 = 0.1913417161825449

  for r in 0usize..8usize {
    let o: usize = r * 8usize
    let x0: f64 = src[o]
    let x1: f64 = src[o + 1usize]
    let x2: f64 = src[o + 2usize]
    let x3: f64 = src[o + 3usize]
    let x4: f64 = src[o + 4usize]
    let x5: f64 = src[o + 5usize]
    let x6: f64 = src[o + 6usize]
    let x7: f64 = src[o + 7usize]
    let a0: f64 = inv_sq8 * (x0 + x4); let a1: f64 = inv_sq8 * (x0 - x4)
    let a2: f64 = c2 * x2 + c6 * x6; let a3: f64 = c6 * x2 - c2 * x6
    let e0: f64 = a0 + a2; let e1: f64 = a1 + a3
    let e2: f64 = a1 - a3; let e3: f64 = a0 - a2
    let o0: f64 = c1 * x1 + c3 * x3 + c5 * x5 + c7 * x7
    let o1: f64 = c3 * x1 - c7 * x3 - c1 * x5 - c5 * x7
    let o2: f64 = c5 * x1 - c1 * x3 + c7 * x5 + c3 * x7
    let o3: f64 = c7 * x1 - c5 * x3 + c3 * x5 - c1 * x7
    tmp[o] = e0 + o0; tmp[o + 7usize] = e0 - o0
    tmp[o + 1usize] = e1 + o1; tmp[o + 6usize] = e1 - o1
    tmp[o + 2usize] = e2 + o2; tmp[o + 5usize] = e2 - o2
    tmp[o + 3usize] = e3 + o3; tmp[o + 4usize] = e3 - o3
  }
  for c in 0usize..8usize {
    let x0: f64 = tmp[c]
    let x1: f64 = tmp[c + 8usize]
    let x2: f64 = tmp[c + 16usize]
    let x3: f64 = tmp[c + 24usize]
    let x4: f64 = tmp[c + 32usize]
    let x5: f64 = tmp[c + 40usize]
    let x6: f64 = tmp[c + 48usize]
    let x7: f64 = tmp[c + 56usize]
    let a0: f64 = inv_sq8 * (x0 + x4); let a1: f64 = inv_sq8 * (x0 - x4)
    let a2: f64 = c2 * x2 + c6 * x6; let a3: f64 = c6 * x2 - c2 * x6
    let e0: f64 = a0 + a2; let e1: f64 = a1 + a3
    let e2: f64 = a1 - a3; let e3: f64 = a0 - a2
    let o0: f64 = c1 * x1 + c3 * x3 + c5 * x5 + c7 * x7
    let o1: f64 = c3 * x1 - c7 * x3 - c1 * x5 - c5 * x7
    let o2: f64 = c5 * x1 - c1 * x3 + c7 * x5 + c3 * x7
    let o3: f64 = c7 * x1 - c5 * x3 + c3 * x5 - c1 * x7
    dst[c] = e0 + o0; dst[c + 56usize] = e0 - o0
    dst[c + 8usize] = e1 + o1; dst[c + 48usize] = e1 - o1
    dst[c + 16usize] = e2 + o2; dst[c + 40usize] = e2 - o2
    dst[c + 24usize] = e3 + o3; dst[c + 32usize] = e3 - o3
  }
}

fn init_qmatrices(quality: u8, qmat: &mut [f64], iqmat: &mut [f64]) -> ()
  requires qmat.len() >= 192usize && iqmat.len() >= 192usize
{
  let dist: f64 = ((100u32 - (quality as u32)) as f64) * 0.08 + 0.15
  let mut base0: f64 = 0.0022
  let mut base1: f64 = 0.0045
  let mut base2: f64 = 0.0070
  for ch in 0usize..3usize {
    let bq: f64 = if ch == 0usize { base0 } else if ch == 1usize { base1 } else { base2 }
    let off: usize = ch * 64usize
    for v in 0usize..8usize {
      for u in 0usize..8usize {
        let freq: f64 = 1.0 + 0.22 * ((u + v) as f64) + 0.04 * ((u * u + v * v) as f64)
        let step: f64 = bq * freq * dist
        qmat[off + v * 8usize + u] = step
        iqmat[off + v * 8usize + u] = 1.0 / step
      }
    }
  }
}

fn blk_q_factor(bq: u8) -> f64 {
  if bq == 0u8 { 0.80 }
  else if bq == 1u8 { 1.00 }
  else if bq == 2u8 { 1.25 }
  else { 1.55 }
}

fn inv_blk_q_factor(bq: u8) -> f64 {
  if bq == 0u8 { 1.25 }
  else if bq == 1u8 { 1.00 }
  else if bq == 2u8 { 0.80 }
  else { 0.6451612903225806 }
}

// ============================================================================
// Section 5: 12-Bit rANS Entropy Coder (Hybrid-Uint Tokens + 16-Bit Renorm)
// ============================================================================

fn zigzag_fold(v: i32) -> u32 {
  let mask: u32 = (v >> 31i32) as u32
  ((v as u32) << 1u32) ^ mask
}

fn zigzag_unfold(u: u32) -> i32 {
  let m: u32 = if (u & 1u32) != 0u32 { 4294967295u32 } else { 0u32 }
  ((u >> 1u32) ^ m) as i32
}

// Encode a token stream + extra-bits stream into dst[pos..] using 12-bit rANS.
// Reuses caller-provided rbuf/ebuf scratch arrays to avoid per-channel allocations.
// Returns new pos, or ERR_CAPACITY on overflow.
fn rans_encode_from_hist_ebuf(
  tokens: &[u8], n_tok: usize,
  hist: &[u32], ebuf: &[u8], epos: usize,
  dst: &mut [u8], pos0: usize,
  rbuf: &mut [u8]
) -> i64
  requires n_tok <= tokens.len() && hist.len() >= 64usize
  requires n_tok * 2usize + 16usize <= rbuf.len() && epos <= ebuf.len()
{
  if n_tok == 0usize { return ERR_BAD_STREAM }
  region rr {
    let mut freq = alloc<u32>(64usize) in rr
    let mut fst = alloc<u32>(64usize) in rr
    let mut rcp = alloc<u64>(64usize) in rr
    let mut rsh = alloc<u64>(64usize) in rr
    for s in 0usize..64usize { freq[s] = 0u32; fst[s] = 0u32; rcp[s] = 0u64; rsh[s] = 0u64 }

    // Normalize histogram to sum == 4096 (deterministic)
    let total: u64 = n_tok as u64
    let mut fsum: u32 = 0u32
    let mut nused: usize = 0usize
    let mut max_sym: usize = 0usize
    let mut max_h: u32 = 0u32
    for s in 0usize..48usize {
      let h: u32 = hist[s]
      if h > 0u32 {
        nused = nused + 1usize
        if h > max_h { max_h = h; max_sym = s }
        let mut f: u32 = (((h as u64) * 4096u64 + (total >> 1u64)) / total) as u32
        if f == 0u32 { f = 1u32 }
        if s >= freq.len() { return ERR_BAD_STREAM }
        freq[s] = f
        fsum = fsum + f
      }
    }
    if max_sym >= freq.len() { return ERR_BAD_STREAM }
    while fsum < RANS_PROB_SCALE {
      freq[max_sym] = freq[max_sym] + 1u32
      fsum = fsum + 1u32
    }
    while fsum > RANS_PROB_SCALE {
      let mut best_s: usize = max_sym
      let mut best_f: u32 = 0u32
      for s in 0usize..48usize {
        if s < freq.len() && freq[s] > 1u32 && freq[s] > best_f {
          best_f = freq[s]
          best_s = s
        }
      }
      if best_s >= freq.len() { return ERR_BAD_STREAM }
      freq[best_s] = freq[best_s] - 1u32
      fsum = fsum - 1u32
    }

    let mut cum: u32 = 0u32
    for s in 0usize..48usize {
      if s >= freq.len() || s >= fst.len() || s >= rcp.len() || s >= rsh.len() { return ERR_BAD_STREAM }
      let f: u32 = freq[s]
      fst[s] = (f << 12u32) | cum
      cum = cum + f
      if f == 1u32 {
        rcp[s] = 1u64
        rsh[s] = 0u64
      } else if f > 1u32 {
        let sh: u64 = (31u32 + bit_len_u32(f - 1u32)) as u64
        rcp[s] = ((1u64 << sh) + (f as u64) - 1u64) / (f as u64)
        rsh[s] = sh
      }
    }

    // Encode rANS backwards into reusable scratch buffer using exact reciprocal multiplication (zero udiv)
    let rbuf_cap: usize = n_tok * 2usize + 16usize
    let mut rptr: usize = rbuf_cap
    let mut state: u32 = RANS_L
    let mut i: usize = n_tok
    while i > 0usize {
      i = i - 1usize
      if i >= tokens.len() { return ERR_CAPACITY }
      let s: usize = (tokens[i] as usize) & 63usize
      let fs: u32 = fst[s]
      let f: u32 = fs >> 12u32
      let st: u32 = fs & 4095u32
      if (state >> 20u32) >= f {
        if rptr < 2usize { return ERR_CAPACITY }
        rptr = rptr - 2usize
        if rptr + 1usize >= rbuf.len() { return ERR_CAPACITY }
        rbuf[rptr] = (state & 255u32) as u8
        rbuf[rptr + 1usize] = ((state >> 8u32) & 255u32) as u8
        state = state >> 16u32
      }
      let q: u32 = (((state as u64) * rcp[s]) >> rsh[s]) as u32
      let rem: u32 = state - q * f
      state = (q << 12u32) + rem + st
    }
    if rptr < 4usize { return ERR_CAPACITY }
    rptr = rptr - 4usize
    store_le32(rbuf, rptr, state)
    let rbytes: usize = rbuf_cap - rptr

    // Write stream header + rANS bytes + extra bytes to dst
    let need: usize = 1usize + nused * 3usize + 8usize + rbytes + epos
    if pos0 + need > dst.len() { return ERR_CAPACITY }
    let mut p: usize = pos0
    if p >= dst.len() { return ERR_CAPACITY }
    dst[p] = nused as u8
    p = p + 1usize
    for s in 0usize..RANS_MAX_SYM {
      if s < freq.len() && freq[s] > 0u32 {
        if p >= dst.len() { return ERR_CAPACITY }
        dst[p] = s as u8
        store_le16(dst, p + 1usize, freq[s])
        p = p + 3usize
      }
    }
    store_le32(dst, p, rbytes as u32); p = p + 4usize
    store_le32(dst, p, epos as u32); p = p + 4usize
    for k in 0usize..rbytes {
      let di: usize = p + k
      let si: usize = rptr + k
      if di >= dst.len() || si >= rbuf.len() { return ERR_CAPACITY }
      dst[di] = rbuf[si]
    }
    p = p + rbytes
    for k in 0usize..epos {
      let di: usize = p + k
      if di >= dst.len() || k >= ebuf.len() { return ERR_CAPACITY }
      dst[di] = ebuf[k]
    }
    p = p + epos
    p as i64
  }
}

// Decode a fixed count of Hybrid-Uint signed i32 values (Modular mode) via rANS.
// Uses packed 32-bit LUT: (freq << 18) | (start << 6) | sym (1 load instead of 3).
// Returns new byte offset in src, or negative ERR_*.
fn rans_decode_i32s_ws(
  src: &[u8], pos0: usize, end: usize, n_vals: usize, out: &mut [i32], lut: &mut [u32]
) -> i64
  requires n_vals <= out.len() && end <= src.len() && lut.len() >= 4096usize
{
  if pos0 + 9usize > end || pos0 >= src.len() { return ERR_TRUNCATED }
  let nused: usize = src[pos0] as usize
  if nused == 0usize || nused > RANS_MAX_SYM { return ERR_BAD_STREAM }
  let hdr_end: usize = pos0 + 1usize + nused * 3usize + 8usize
  if hdr_end > end { return ERR_TRUNCATED }

  let mut freq = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut seen = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]

  let mut p: usize = pos0 + 1usize
  let mut fsum: u32 = 0u32
  for _k in 0usize..nused {
    if p >= src.len() { return ERR_TRUNCATED }
    let s: usize = src[p] as usize
    let f: u32 = load_le16(src, p + 1usize)
    p = p + 3usize
    if s >= 47usize || seen[s] != 0u8 || f == 0u32 || f > RANS_PROB_SCALE {
      return ERR_BAD_STREAM
    }
    seen[s] = 1u8
    freq[s] = f
    fsum = fsum + f
  }
  if fsum != RANS_PROB_SCALE { return ERR_BAD_STREAM }

  let mut cum: usize = 0usize
  for s in 0usize..47usize {
    if s >= freq.len() { return ERR_BAD_STREAM }
    let f: usize = freq[s] as usize
    let packed: u32 = ((f as u32) << 18u32) | ((cum as u32) << 6u32) | (s as u32)
    for j in 0usize..f {
      lut[(cum + j) & 4095usize] = packed
    }
    cum = cum + f
  }

  let rbytes: usize = load_le32(src, p) as usize; p = p + 4usize
  let ebytes: usize = load_le32(src, p) as usize; p = p + 4usize
  if rbytes < 4usize || (rbytes & 1usize) != 0usize { return ERR_BAD_STREAM }
  if p + rbytes + ebytes > end { return ERR_TRUNCATED }

  let rend: usize = p + rbytes
  let mut rpos: usize = p
  let mut state: u32 = load_le32(src, rpos)
  rpos = rpos + 4usize
  if state < RANS_L { return ERR_BAD_STREAM }

  let eend: usize = rend + ebytes
  let mut epos: usize = rend
  let mut acc: u64 = 0u64
  let mut nb: u32 = 0u32

  for i in 0usize..n_vals {
    let slot: u32 = state & 4095u32
    let ent: u32 = lut[slot as usize]
    let tok: u32 = ent & 63u32
    let st: u32 = (ent >> 6u32) & 4095u32
    let f: u32 = ent >> 18u32
    state = f * (state >> 12u32) + (slot - st)
    if state < RANS_L {
      if rpos + 2usize > rend || rpos + 1usize >= src.len() { return ERR_BAD_STREAM }
      let lo: u32 = (src[rpos] as u32) | ((src[rpos + 1usize] as u32) << 8u32)
      rpos = rpos + 2usize
      state = (state << 16u32) | lo
    }

    let u: u32 = if tok < 16u32 {
      tok
    } else {
      let kk: u32 = tok - 16u32
      let eb: u32 = (kk >> 1u32) + 3u32
      while nb < eb {
        if epos >= eend || epos >= src.len() { return ERR_BAD_STREAM }
        acc = acc | ((src[epos] as u64) << (nb as u64))
        epos = epos + 1usize
        nb = nb + 8u32
      }
      let mask: u64 = (1u64 << (eb as u64)) - 1u64
      let ev: u32 = (acc & mask) as u32
      acc = acc >> (eb as u64)
      nb = nb - eb
      ((2u32 | (kk & 1u32)) << eb) | ev
    }
    let m: u32 = if (u & 1u32) != 0u32 { 4294967295u32 } else { 0u32 }
    out[i] = ((u >> 1u32) ^ m) as i32
  }

  // Strict fail-closed end-of-stream verification
  if state != RANS_L || rpos != rend { return ERR_BAD_STREAM }
  if epos != eend { return ERR_BAD_STREAM }
  if nb >= 8u32 || acc != 0u64 { return ERR_BAD_STREAM }
  eend as i64
}

fn rans_decode_i32s(
  src: &[u8], pos0: usize, end: usize, n_vals: usize, out: &mut [i32]
) -> i64
  requires n_vals <= out.len() && end <= src.len()
{
  region rr {
    let mut lut = alloc<u32>(4096usize) in rr
    rans_decode_i32s_ws(src, pos0, end, n_vals, out, lut)
  }
}

// Fused VarDCT decode: rANS decode (DC delta + ZigZag AC with EOB) -> dequant -> IDCT-II -> dst plane.
// Eliminates the 256 KiB intermediate c0 coefficient buffer and ch-dispatch branches in the pixel loop.
fn rans_decode_vardct_plane_ws(
  src: &[u8], pos0: usize, end: usize,
  bx_n: usize, by_n: usize, pw: usize,
  blk_q: &[u8], qmat: &[f64], q_off: usize, zz: &[usize],
  blk_dct: &mut [f64], blk_out: &mut [f64], blk_tmp: &mut [f64],
  dst_plane: &mut [f64], lut: &mut [u32]
) -> i64
  requires end <= src.len() && lut.len() >= 4096usize
  requires qmat.len() >= 192usize && q_off + 64usize <= qmat.len() && zz.len() >= 64usize
  requires blk_dct.len() >= 64usize && blk_out.len() >= 64usize && blk_tmp.len() >= 64usize
  requires bx_n * by_n <= blk_q.len() && (by_n * 8usize) * pw <= dst_plane.len() && (bx_n * 8usize) <= pw
{
  if pos0 + 9usize > end || pos0 >= src.len() { return ERR_TRUNCATED }
  let nused: usize = src[pos0] as usize
  if nused == 0usize || nused > RANS_MAX_SYM { return ERR_BAD_STREAM }
  let hdr_end: usize = pos0 + 1usize + nused * 3usize + 8usize
  if hdr_end > end { return ERR_TRUNCATED }

  let mut freq = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
                  0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut seen = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
                  0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]

  let mut p: usize = pos0 + 1usize
  let mut fsum: u32 = 0u32
  for _k in 0usize..nused {
    if p >= src.len() { return ERR_TRUNCATED }
    let s: usize = src[p] as usize
    let f: u32 = load_le16(src, p + 1usize)
    p = p + 3usize
    if s >= 48usize || seen[s] != 0u8 || f == 0u32 || f > RANS_PROB_SCALE {
      return ERR_BAD_STREAM
    }
    seen[s] = 1u8
    freq[s] = f
    fsum = fsum + f
  }
  if fsum != RANS_PROB_SCALE { return ERR_BAD_STREAM }

  let mut cum: usize = 0usize
  for s in 0usize..48usize {
    if s >= freq.len() { return ERR_BAD_STREAM }
    let f: usize = freq[s] as usize
    let packed: u32 = ((f as u32) << 18u32) | ((cum as u32) << 6u32) | (s as u32)
    for j in 0usize..f {
      lut[(cum + j) & 4095usize] = packed
    }
    cum = cum + f
  }

  let rbytes: usize = load_le32(src, p) as usize; p = p + 4usize
  let ebytes: usize = load_le32(src, p) as usize; p = p + 4usize
  if rbytes < 4usize || (rbytes & 1usize) != 0usize { return ERR_BAD_STREAM }
  if p + rbytes + ebytes > end { return ERR_TRUNCATED }

  let rend: usize = p + rbytes
  let mut rpos: usize = p
  let mut state: u32 = load_le32(src, rpos)
  rpos = rpos + 4usize
  if state < RANS_L { return ERR_BAD_STREAM }

  let eend: usize = rend + ebytes
  let mut epos: usize = rend
  let mut acc: u64 = 0u64
  let mut nb: u32 = 0u32

  let mut prev_dc: i32 = 0i32
  let mut bi: usize = 0usize
  for by in 0usize..by_n {
    for bx in 0usize..bx_n {
      if bi >= blk_q.len() { return ERR_CAPACITY }
      let qf: f64 = blk_q_factor(blk_q[bi])
      bi = bi + 1usize

      // Decode DC delta
      let slot0: u32 = state & 4095u32
      let ent0: u32 = lut[slot0 as usize]
      let tok0: u32 = ent0 & 63u32
      if tok0 >= (TOKEN_EOB as u32) { return ERR_BAD_STREAM }
      let st0: u32 = (ent0 >> 6u32) & 4095u32
      let f0: u32 = ent0 >> 18u32
      state = f0 * (state >> 12u32) + (slot0 - st0)
      if state < RANS_L {
        if rpos + 2usize > rend || rpos + 1usize >= src.len() { return ERR_BAD_STREAM }
        let lo: u32 = (src[rpos] as u32) | ((src[rpos + 1usize] as u32) << 8u32)
        rpos = rpos + 2usize
        state = (state << 16u32) | lo
      }
      let u0: u32 = if tok0 < 16u32 {
        tok0
      } else {
        let kk: u32 = tok0 - 16u32
        let eb: u32 = (kk >> 1u32) + 3u32
        while nb < eb {
          if epos >= eend || epos >= src.len() { return ERR_BAD_STREAM }
          acc = acc | ((src[epos] as u64) << (nb as u64))
          epos = epos + 1usize
          nb = nb + 8u32
        }
        let mask: u64 = (1u64 << (eb as u64)) - 1u64
        let ev: u32 = (acc & mask) as u32
        acc = acc >> (eb as u64)
        nb = nb - eb
        ((2u32 | (kk & 1u32)) << eb) | ev
      }
      let dc: i32 = prev_dc + zigzag_unfold(u0)
      prev_dc = dc
      let dc_zi: usize = zz[0usize]
      let dc_qi: usize = q_off + dc_zi
      if dc_zi >= blk_dct.len() || dc_qi >= qmat.len() { return ERR_CAPACITY }
      blk_dct[dc_zi] = (dc as f64) * qmat[dc_qi] * qf

      // Decode AC 1..63 until EOB, dequantizing inline
      let mut k: usize = 1usize
      while k < 64usize {
        let slot: u32 = state & 4095u32
        let ent: u32 = lut[slot as usize]
        let tok: u32 = ent & 63u32
        let st: u32 = (ent >> 6u32) & 4095u32
        let f: u32 = ent >> 18u32
        state = f * (state >> 12u32) + (slot - st)
        if state < RANS_L {
          if rpos + 2usize > rend || rpos + 1usize >= src.len() { return ERR_BAD_STREAM }
          let lo: u32 = (src[rpos] as u32) | ((src[rpos + 1usize] as u32) << 8u32)
          rpos = rpos + 2usize
          state = (state << 16u32) | lo
        }
        if tok == (TOKEN_EOB as u32) {
          for z in k..64usize {
            let zz_i: usize = zz[z]
            if zz_i < blk_dct.len() { blk_dct[zz_i] = 0.0 }
          }
          k = 64usize
        } else {
          let u: u32 = if tok < 16u32 {
            tok
          } else {
            let kk: u32 = tok - 16u32
            let eb: u32 = (kk >> 1u32) + 3u32
            while nb < eb {
              if epos >= eend || epos >= src.len() { return ERR_BAD_STREAM }
              acc = acc | ((src[epos] as u64) << (nb as u64))
              epos = epos + 1usize
              nb = nb + 8u32
            }
            let mask: u64 = (1u64 << (eb as u64)) - 1u64
            let ev: u32 = (acc & mask) as u32
            acc = acc >> (eb as u64)
            nb = nb - eb
            ((2u32 | (kk & 1u32)) << eb) | ev
          }
          let m: u32 = if (u & 1u32) != 0u32 { 4294967295u32 } else { 0u32 }
          let qv: i32 = ((u >> 1u32) ^ m) as i32
          let zi: usize = zz[k]
          let qi: usize = q_off + zi
          if zi >= blk_dct.len() || qi >= qmat.len() { return ERR_CAPACITY }
          blk_dct[zi] = (qv as f64) * qmat[qi] * qf
          k = k + 1usize
        }
      }

      idct2d_8x8(blk_dct, blk_out, blk_tmp)
      for ry in 0usize..8usize {
        let drow: usize = (by * 8usize + ry) * pw + bx * 8usize
        let srow: usize = ry * 8usize
        for rx in 0usize..8usize {
          let di: usize = drow + rx
          let si: usize = srow + rx
          if di >= dst_plane.len() || si >= blk_out.len() { return ERR_CAPACITY }
          dst_plane[di] = blk_out[si]
        }
      }
    }
  }

  if state != RANS_L || rpos != rend { return ERR_BAD_STREAM }
  if epos != eend { return ERR_BAD_STREAM }
  if nb >= 8u32 || acc != 0u64 { return ERR_BAD_STREAM }
  eend as i64
}

// ============================================================================
// Section 6: JXL1 Framed Container (Modular + VarDCT Encode & Decode)
// ============================================================================

fn tokenize_hist_ebuf_i32(
  vals: &[i32], n: usize, tokens: &mut [u8], hist: &mut [u32], ebuf: &mut [u8]
) -> usize
  requires n <= vals.len() && n <= tokens.len() && hist.len() >= 64usize
  requires n * 3usize + 16usize <= ebuf.len()
{
  for s in 0usize..64usize { hist[s] = 0u32 }
  let mut epos: usize = 0usize
  let mut acc: u64 = 0u64
  let mut nb: u32 = 0u32
  for i in 0usize..n {
    let u: u32 = zigzag_fold(vals[i])
    if u < 16u32 {
      tokens[i] = u as u8
      let su: usize = u as usize
      hist[su] = hist[su] + 1u32
    } else {
      let b: u32 = bit_len_u32(u)
      let eb: u32 = b - 2u32
      let sym: u32 = 16u32 + (b - 5u32) * 2u32 + ((u >> eb) & 1u32)
      let ev: u32 = u & ((1u32 << eb) - 1u32)
      tokens[i] = sym as u8
      let su: usize = (sym as usize) & 63usize
      hist[su] = hist[su] + 1u32
      acc = acc | ((ev as u64) << (nb as u64))
      nb = nb + eb
      if nb >= 32u32 {
        let e1: usize = epos + 1usize
        let e2: usize = epos + 2usize
        let e3: usize = epos + 3usize
        if epos >= ebuf.len() || e1 >= ebuf.len() || e2 >= ebuf.len() || e3 >= ebuf.len() { return 0usize }
        ebuf[epos] = (acc & 255u64) as u8
        ebuf[e1] = ((acc >> 8u64) & 255u64) as u8
        ebuf[e2] = ((acc >> 16u64) & 255u64) as u8
        ebuf[e3] = ((acc >> 24u64) & 255u64) as u8
        epos = epos + 4usize
        acc = acc >> 32u64
        nb = nb - 32u32
      }
    }
  }
  while nb > 0u32 {
    if epos >= ebuf.len() { return 0usize }
    ebuf[epos] = (acc & 255u64) as u8
    epos = epos + 1usize
    acc = acc >> 8u64
    nb = if nb >= 8u32 { nb - 8u32 } else { 0u32 }
  }
  epos
}

fn jxl_encode_modular_ws(
  px: &[u32], w: usize, h: usize, squeeze_levels: usize,
  crc_ieee: &[u32], crc_cast: &[u32], dst: &mut [u8],
  c0: &mut [i32], c1: &mut [i32], c2: &mut [i32], c3: &mut [i32], tmp: &mut [i32],
  tokens: &mut [u8], hist: &mut [u32],
  rbuf: &mut [u8], ebuf: &mut [u8]
) -> i64
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
  requires w * h <= px.len()
  requires w * h <= c0.len() && w * h <= c1.len() && w * h <= c2.len() && w * h <= c3.len() && w * h <= tmp.len()
  requires w * h <= tokens.len() && hist.len() >= 64usize
  requires w * h * 2usize + 16usize <= rbuf.len() && w * h * 3usize + 16usize <= ebuf.len()
{
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_BAD_DIMS }
  let npix: usize = w * h
  if npix > MAX_PIXELS { return ERR_BAD_DIMS }
  if squeeze_levels > MAX_SQUEEZE { return ERR_BAD_HEADER }
  if dst.len() < HDR_SIZE + 8usize { return ERR_CAPACITY }
  if npix == 0usize || npix > px.len() || npix > c0.len() || npix > c1.len() || npix > c2.len() || npix > c3.len() || npix > tmp.len() || npix > tokens.len() {
    return ERR_CAPACITY
  }
  if npix * 2usize + 16usize > rbuf.len() || npix * 3usize + 16usize > ebuf.len() {
    return ERR_CAPACITY
  }

  rct_forward(px, npix, c0, c1, c2, c3)

  let mut alpha_const: bool = true
  let a0: i32 = c3[0usize]
  for i in 1usize..npix {
    if c3[i] != a0 { alpha_const = false; break }
  }

  let mut llw: usize = w
  let mut llh: usize = h
  for _lv in 0usize..squeeze_levels {
    llw = (llw + 1usize) >> 1usize
    llh = (llh + 1usize) >> 1usize
  }

  let mut pos: usize = HDR_SIZE
  if pos + 6usize > dst.len() { return ERR_CAPACITY }
  let a_flag: u8 = if alpha_const { 1u8 } else { 0u8 }
  let p1_idx: usize = pos + 1usize
  if pos >= dst.len() || p1_idx >= dst.len() { return ERR_CAPACITY }
  dst[pos] = a_flag
  dst[p1_idx] = (a0 & 255i32) as u8
  let pred_off: usize = pos + 2usize
  let pr1: usize = pred_off + 1usize
  let pr2: usize = pred_off + 2usize
  let pr3: usize = pred_off + 3usize
  pos = pos + 6usize

  // Channel 0 (Y)
  if squeeze_levels > 0usize { squeeze_2d_fwd(c0, w, h, squeeze_levels, tmp) }
  if llw > w || llh * w > c0.len() || llw * llh > tmp.len() { return ERR_CAPACITY }
  if pred_off >= dst.len() { return ERR_CAPACITY }
  dst[pred_off] = modular_predict_ll_fwd(c0, w, llw, llh, tmp)
  let epos0: usize = tokenize_hist_ebuf_i32(c0, npix, tokens, hist, ebuf)
  if epos0 > ebuf.len() { return ERR_CAPACITY }
  let p0: i64 = rans_encode_from_hist_ebuf(tokens, npix, hist, ebuf, epos0, dst, pos, rbuf)
  if p0 < 0i64 { return p0 }
  pos = p0 as usize

  // Channel 1 (Co)
  if squeeze_levels > 0usize { squeeze_2d_fwd(c1, w, h, squeeze_levels, tmp) }
  if llw > w || llh * w > c1.len() || llw * llh > tmp.len() { return ERR_CAPACITY }
  if pr1 >= dst.len() { return ERR_CAPACITY }
  dst[pr1] = modular_predict_ll_fwd(c1, w, llw, llh, tmp)
  let epos1: usize = tokenize_hist_ebuf_i32(c1, npix, tokens, hist, ebuf)
  if epos1 > ebuf.len() { return ERR_CAPACITY }
  let p1: i64 = rans_encode_from_hist_ebuf(tokens, npix, hist, ebuf, epos1, dst, pos, rbuf)
  if p1 < 0i64 { return p1 }
  pos = p1 as usize

  // Channel 2 (Cg)
  if squeeze_levels > 0usize { squeeze_2d_fwd(c2, w, h, squeeze_levels, tmp) }
  if llw > w || llh * w > c2.len() || llw * llh > tmp.len() { return ERR_CAPACITY }
  if pr2 >= dst.len() { return ERR_CAPACITY }
  dst[pr2] = modular_predict_ll_fwd(c2, w, llw, llh, tmp)
  let epos2: usize = tokenize_hist_ebuf_i32(c2, npix, tokens, hist, ebuf)
  if epos2 > ebuf.len() { return ERR_CAPACITY }
  let p2: i64 = rans_encode_from_hist_ebuf(tokens, npix, hist, ebuf, epos2, dst, pos, rbuf)
  if p2 < 0i64 { return p2 }
  pos = p2 as usize

  // Channel 3 (Alpha, if non-constant)
  if !alpha_const {
    if squeeze_levels > 0usize { squeeze_2d_fwd(c3, w, h, squeeze_levels, tmp) }
    if llw > w || llh * w > c3.len() || llw * llh > tmp.len() { return ERR_CAPACITY }
    if pr3 >= dst.len() { return ERR_CAPACITY }
    dst[pr3] = modular_predict_ll_fwd(c3, w, llw, llh, tmp)
    let epos3: usize = tokenize_hist_ebuf_i32(c3, npix, tokens, hist, ebuf)
    if epos3 > ebuf.len() { return ERR_CAPACITY }
    let p3: i64 = rans_encode_from_hist_ebuf(tokens, npix, hist, ebuf, epos3, dst, pos, rbuf)
    if p3 < 0i64 { return p3 }
    pos = p3 as usize
  } else {
    if pr3 >= dst.len() { return ERR_CAPACITY }
    dst[pr3] = 0u8
  }

  let payload_len: usize = pos - HDR_SIZE
  if dst.len() < 8usize { return ERR_CAPACITY }
  dst[0usize] = 255u8; dst[1usize] = 10u8; dst[2usize] = 74u8; dst[3usize] = 88u8
  dst[4usize] = 1u8
  dst[5usize] = MODE_MODULAR
  dst[6usize] = 100u8
  dst[7usize] = squeeze_levels as u8
  store_le32(dst, 8usize, w as u32)
  store_le32(dst, 12usize, h as u32)
  store_le32(dst, 16usize, 0u32)
  store_le32(dst, 20usize, payload_len as u32)
  let pcrc: u32 = crc32_calc(crc_cast, dst, HDR_SIZE, payload_len)
  store_le32(dst, 24usize, pcrc)
  let hcrc: u32 = crc32_calc(crc_ieee, dst, 0usize, 28usize)
  store_le32(dst, 28usize, hcrc)
  pos as i64
}

fn jxl_encode_modular(
  px: &[u32], w: usize, h: usize, squeeze_levels: usize,
  crc_ieee: &[u32], crc_cast: &[u32], dst: &mut [u8]
) -> i64
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
  requires w * h <= px.len()
{
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_BAD_DIMS }
  let npix: usize = w * h
  if npix > MAX_PIXELS { return ERR_BAD_DIMS }
  region mr {
    let mut c0 = alloc<i32>(npix) in mr
    let mut c1 = alloc<i32>(npix) in mr
    let mut c2 = alloc<i32>(npix) in mr
    let mut c3 = alloc<i32>(npix) in mr
    let mut tmp = alloc<i32>(npix) in mr
    let mut tokens = alloc<u8>(npix) in mr
    let mut hist = alloc<u32>(64usize) in mr
    let mut rbuf = alloc<u8>(npix * 2usize + 16usize) in mr
    let mut ebuf = alloc<u8>(npix * 3usize + 16usize) in mr
    if w * h > c0.len() || w * h > c1.len() || w * h > c2.len() || w * h > c3.len() || w * h > tmp.len() || w * h > tokens.len() || (w * h) * 2usize + 16usize > rbuf.len() || (w * h) * 3usize + 16usize > ebuf.len() {
      return ERR_CAPACITY
    }
    jxl_encode_modular_ws(px, w, h, squeeze_levels, crc_ieee, crc_cast, dst,
      c0, c1, c2, c3, tmp, tokens, hist, rbuf, ebuf)
  }
}

fn jxl_encode_vardct_ws(
  px: &[u32], w: usize, h: usize, quality: u8,
  s2l: &[f64], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32], dst: &mut [u8],
  px_x: &mut [f64], px_y: &mut [f64], px_b: &mut [f64],
  qmat: &mut [f64], iqmat: &mut [f64],
  blk_q: &mut [u8], blk_in: &mut [f64], blk_dct: &mut [f64], blk_tmp: &mut [f64],
  q_all: &mut [i32],
  tokens: &mut [u8], hist: &mut [u32],
  rbuf: &mut [u8], ebuf: &mut [u8],
  a_plane: &mut [i32], a_tmp: &mut [i32]
) -> i64
  requires s2l.len() >= 256usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
  requires w * h <= px.len()
  requires qmat.len() >= 192usize && iqmat.len() >= 192usize
  requires blk_in.len() >= 64usize && blk_dct.len() >= 64usize && blk_tmp.len() >= 64usize
  requires hist.len() >= 64usize
{
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_BAD_DIMS }
  let npix: usize = w * h
  if npix > MAX_PIXELS { return ERR_BAD_DIMS }
  if quality < 1u8 || quality > 100u8 { return ERR_BAD_HEADER }
  let bx_n: usize = (w + 7usize) >> 3usize
  let by_n: usize = (h + 7usize) >> 3usize
  let pw: usize = bx_n << 3usize
  let ph: usize = by_n << 3usize
  let n_blocks: usize = bx_n * by_n
  let p_pix: usize = pw * ph
  let max_tok: usize = n_blocks * 64usize
  if p_pix > px_x.len() || p_pix > px_y.len() || p_pix > px_b.len() || n_blocks > blk_q.len() || 3usize * max_tok > q_all.len() {
    return ERR_CAPACITY
  }
  if max_tok > tokens.len() || npix > tokens.len() {
    return ERR_CAPACITY
  }
  if max_tok * 2usize + 16usize > rbuf.len() || max_tok * 3usize + 16usize > ebuf.len() || npix * 2usize + 16usize > rbuf.len() || npix * 3usize + 16usize > ebuf.len() {
    return ERR_CAPACITY
  }
  if npix > a_plane.len() || npix > a_tmp.len() { return ERR_CAPACITY }
  if pw * ph > px_x.len() || pw * ph > px_y.len() || pw * ph > px_b.len() { return ERR_CAPACITY }

  xyb_forward_padded(px, w, h, pw, ph, s2l, cbrt_seed, cbrt_bias, px_x, px_y, px_b)
  init_qmatrices(quality, qmat, iqmat)

  let mut alpha_const: bool = true
  if px.len() < 1usize { return ERR_CAPACITY }
  let a0: u8 = ((px[0usize] >> 24u32) & 255u32) as u8
  for i in 1usize..npix {
    if i >= px.len() { return ERR_CAPACITY }
    if (((px[i] >> 24u32) & 255u32) as u8) != a0 { alpha_const = false; break }
  }

  // Compute Y DCT first to derive per-block adaptive quantization field
  for by in 0usize..by_n {
    for bx in 0usize..bx_n {
      let bi: usize = by * bx_n + bx
      if bi >= blk_q.len() { return ERR_CAPACITY }
      for ry in 0usize..8usize {
        let srow: usize = (by * 8usize + ry) * pw + bx * 8usize
        let drow: usize = ry * 8usize
        for rx in 0usize..8usize {
          let si: usize = srow + rx
          let di: usize = drow + rx
          if si >= px_y.len() || di >= blk_in.len() { return ERR_CAPACITY }
          blk_in[di] = px_y[si]
        }
      }
      dct2d_8x8(blk_in, blk_dct, blk_tmp)
      let mut ac_sum: f64 = 0.0
      for k in 1usize..64usize {
        let v: f64 = blk_dct[k]
        ac_sum = ac_sum + (if v < 0.0 { -v } else { v })
      }
      let ac_avg: f64 = ac_sum / 63.0
      let bq: u8 = if ac_avg < 0.008 { 0u8 }
        else if ac_avg < 0.025 { 1u8 }
        else if ac_avg < 0.060 { 2u8 }
        else { 3u8 }
      blk_q[bi] = bq
      let inv_qf: f64 = inv_blk_q_factor(bq)
      let boff: usize = (n_blocks + bi) * 64usize
      for k in 0usize..64usize {
        let zi: usize = zz[k]
        let qi_off: usize = boff + k
        if zi >= 64usize || qi_off >= q_all.len() { return ERR_CAPACITY }
        let scaled: f64 = blk_dct[zi] * iqmat[64usize + zi] * inv_qf
        let qi: i32 = if scaled >= 0.0 { (scaled + 0.5) as i32 } else { (scaled - 0.5) as i32 }
        q_all[qi_off] = qi
      }
    }
  }

  // X channel with adaptive quant_field
  for by in 0usize..by_n {
    for bx in 0usize..bx_n {
      let bi: usize = by * bx_n + bx
      if bi >= blk_q.len() { return ERR_CAPACITY }
      for ry in 0usize..8usize {
        let srow: usize = (by * 8usize + ry) * pw + bx * 8usize
        let drow: usize = ry * 8usize
        for rx in 0usize..8usize {
          let si: usize = srow + rx
          let di: usize = drow + rx
          if si >= px_x.len() || di >= blk_in.len() { return ERR_CAPACITY }
          blk_in[di] = px_x[si]
        }
      }
      dct2d_8x8(blk_in, blk_dct, blk_tmp)
      let inv_qf: f64 = inv_blk_q_factor(blk_q[bi])
      let boff: usize = bi * 64usize
      for k in 0usize..64usize {
        let zi: usize = zz[k]
        let qi_off: usize = boff + k
        if zi >= 64usize || qi_off >= q_all.len() { return ERR_CAPACITY }
        let scaled: f64 = blk_dct[zi] * iqmat[zi] * inv_qf
        let qi: i32 = if scaled >= 0.0 { (scaled + 0.5) as i32 } else { (scaled - 0.5) as i32 }
        q_all[qi_off] = qi
      }
    }
  }

  // B channel with adaptive quant_field
  let b_coff: usize = 2usize * n_blocks * 64usize
  for by in 0usize..by_n {
    for bx in 0usize..bx_n {
      let bi: usize = by * bx_n + bx
      if bi >= blk_q.len() { return ERR_CAPACITY }
      for ry in 0usize..8usize {
        let srow: usize = (by * 8usize + ry) * pw + bx * 8usize
        let drow: usize = ry * 8usize
        for rx in 0usize..8usize {
          let si: usize = srow + rx
          let di: usize = drow + rx
          if si >= px_b.len() || di >= blk_in.len() { return ERR_CAPACITY }
          blk_in[di] = px_b[si]
        }
      }
      dct2d_8x8(blk_in, blk_dct, blk_tmp)
      let inv_qf: f64 = inv_blk_q_factor(blk_q[bi])
      let boff: usize = b_coff + bi * 64usize
      for k in 0usize..64usize {
        let zi: usize = zz[k]
        let qi_off: usize = boff + k
        if zi >= 64usize || qi_off >= q_all.len() { return ERR_CAPACITY }
        let scaled: f64 = blk_dct[zi] * iqmat[128usize + zi] * inv_qf
        let qi: i32 = if scaled >= 0.0 { (scaled + 0.5) as i32 } else { (scaled - 0.5) as i32 }
        q_all[qi_off] = qi
      }
    }
  }

  // Write VarDCT payload header: [a_flag, a0, packed_blk_q...]
  let bq_bytes: usize = (n_blocks + 3usize) >> 2usize
  let mut pos: usize = HDR_SIZE
  if pos >= dst.len() || pos + 1usize >= dst.len() || pos + 2usize + bq_bytes > dst.len() { return ERR_CAPACITY }
  dst[pos] = if alpha_const { 1u8 } else { 0u8 }
  dst[pos + 1usize] = a0
  pos = pos + 2usize
  for i in 0usize..bq_bytes {
    let base: usize = i * 4usize
    let di: usize = pos + i
    if base >= blk_q.len() || di >= dst.len() { return ERR_CAPACITY }
    let mut b: u8 = blk_q[base] & 3u8
    if base + 1usize < n_blocks && base + 1usize < blk_q.len() { b = b | ((blk_q[base + 1usize] & 3u8) << 2u8) }
    if base + 2usize < n_blocks && base + 2usize < blk_q.len() { b = b | ((blk_q[base + 2usize] & 3u8) << 4u8) }
    if base + 3usize < n_blocks && base + 3usize < blk_q.len() { b = b | ((blk_q[base + 3usize] & 3u8) << 6u8) }
    dst[di] = b
  }
  pos = pos + bq_bytes

  // Tokenize + hist + extra-bits pack & rANS-encode each XYB channel (DC delta + ZigZag AC + EOB)
  for ch in 0usize..3usize {
    for s in 0usize..64usize { hist[s] = 0u32 }
    let c_off: usize = ch * n_blocks * 64usize
    let mut nt: usize = 0usize
    let mut epos: usize = 0usize
    let mut acc: u64 = 0u64
    let mut nb: u32 = 0u32
    let mut prev_dc: i32 = 0i32
    for bi in 0usize..n_blocks {
      let boff: usize = c_off + bi * 64usize
      if boff >= q_all.len() || nt >= tokens.len() { return ERR_CAPACITY }
      let dc: i32 = q_all[boff]
      let dcd: i32 = dc - prev_dc
      prev_dc = dc
      let u0: u32 = zigzag_fold(dcd)
      if u0 < 16u32 {
        tokens[nt] = u0 as u8
        let su: usize = u0 as usize
        if su >= hist.len() { return ERR_CAPACITY }
        hist[su] = hist[su] + 1u32
      } else {
        let b: u32 = bit_len_u32(u0)
        let eb: u32 = b - 2u32
        let sym: u32 = 16u32 + (b - 5u32) * 2u32 + ((u0 >> eb) & 1u32)
        let ev: u32 = u0 & ((1u32 << eb) - 1u32)
        tokens[nt] = sym as u8
        let su: usize = (sym as usize) & 63usize
        hist[su] = hist[su] + 1u32
        acc = acc | ((ev as u64) << (nb as u64))
        nb = nb + eb
        if nb >= 32u32 {
          if epos + 4usize > ebuf.len() { return ERR_CAPACITY }
          let e1: usize = epos + 1usize
          let e2: usize = epos + 2usize
          let e3: usize = epos + 3usize
          if epos >= ebuf.len() || e1 >= ebuf.len() || e2 >= ebuf.len() || e3 >= ebuf.len() { return ERR_CAPACITY }
          ebuf[epos] = (acc & 255u64) as u8
          ebuf[e1] = ((acc >> 8u64) & 255u64) as u8
          ebuf[e2] = ((acc >> 16u64) & 255u64) as u8
          ebuf[e3] = ((acc >> 24u64) & 255u64) as u8
          epos = epos + 4usize
          acc = acc >> 32u64
          nb = nb - 32u32
        }
      }
      nt = nt + 1usize

      let mut last_nz: usize = 0usize
      for k in 1usize..64usize {
        let qi_off: usize = boff + k
        if qi_off >= q_all.len() { return ERR_CAPACITY }
        if q_all[qi_off] != 0i32 { last_nz = k }
      }
      for k in 1usize..(last_nz + 1usize) {
        let qi_off: usize = boff + k
        if qi_off >= q_all.len() || nt >= tokens.len() { return ERR_CAPACITY }
        let u: u32 = zigzag_fold(q_all[qi_off])
        if u < 16u32 {
          tokens[nt] = u as u8
          let su: usize = u as usize
          if su >= hist.len() { return ERR_CAPACITY }
          hist[su] = hist[su] + 1u32
        } else {
          let b: u32 = bit_len_u32(u)
          let eb: u32 = b - 2u32
          let sym: u32 = 16u32 + (b - 5u32) * 2u32 + ((u >> eb) & 1u32)
          let ev: u32 = u & ((1u32 << eb) - 1u32)
          tokens[nt] = sym as u8
          let su: usize = (sym as usize) & 63usize
          hist[su] = hist[su] + 1u32
          acc = acc | ((ev as u64) << (nb as u64))
          nb = nb + eb
          if nb >= 32u32 {
            if epos + 4usize > ebuf.len() { return ERR_CAPACITY }
            ebuf[epos] = (acc & 255u64) as u8
            ebuf[epos + 1usize] = ((acc >> 8u64) & 255u64) as u8
            ebuf[epos + 2usize] = ((acc >> 16u64) & 255u64) as u8
            ebuf[epos + 3usize] = ((acc >> 24u64) & 255u64) as u8
            epos = epos + 4usize
            acc = acc >> 32u64
            nb = nb - 32u32
          }
        }
        nt = nt + 1usize
      }
      if last_nz < 63usize {
        if nt >= tokens.len() { return ERR_CAPACITY }
        tokens[nt] = TOKEN_EOB
        hist[47usize] = hist[47usize] + 1u32
        nt = nt + 1usize
      }
    }
    while nb > 0u32 {
      if epos >= ebuf.len() { return ERR_CAPACITY }
      ebuf[epos] = (acc & 255u64) as u8
      epos = epos + 1usize
      acc = acc >> 8u64
      nb = if nb >= 8u32 { nb - 8u32 } else { 0u32 }
    }
    if nt > tokens.len() || nt * 2usize + 16usize > rbuf.len() || epos > ebuf.len() { return ERR_CAPACITY }
    let p_next: i64 = rans_encode_from_hist_ebuf(tokens, nt, hist, ebuf, epos, dst, pos, rbuf)
    if p_next < 0i64 { return p_next }
    pos = p_next as usize
  }

  // If alpha is non-constant, encode alpha with ClampedGrad + rANS
  if !alpha_const {
    for i in 0usize..npix {
      if i >= a_plane.len() || i >= px.len() { return ERR_CAPACITY }
      a_plane[i] = ((px[i] >> 24u32) & 255u32) as i32
    }
    if pos + 1usize > dst.len() { return ERR_CAPACITY }
    if h * w > a_plane.len() || w * h > a_tmp.len() { return ERR_CAPACITY }
    dst[pos] = modular_predict_ll_fwd(a_plane, w, w, h, a_tmp)
    pos = pos + 1usize
    let epos_a: usize = tokenize_hist_ebuf_i32(a_plane, npix, tokens, hist, ebuf)
    if epos_a > ebuf.len() { return ERR_CAPACITY }
    let pa: i64 = rans_encode_from_hist_ebuf(tokens, npix, hist, ebuf, epos_a, dst, pos, rbuf)
    if pa < 0i64 { return pa }
    pos = pa as usize
  }

  let payload_len: usize = pos - HDR_SIZE
  if dst.len() < 8usize { return ERR_CAPACITY }
  dst[0usize] = 255u8; dst[1usize] = 10u8; dst[2usize] = 74u8; dst[3usize] = 88u8
  dst[4usize] = 1u8
  dst[5usize] = MODE_VARDCT
  dst[6usize] = quality
  dst[7usize] = 0u8
  store_le32(dst, 8usize, w as u32)
  store_le32(dst, 12usize, h as u32)
  store_le32(dst, 16usize, 0u32)
  store_le32(dst, 20usize, payload_len as u32)
  let pcrc: u32 = crc32_calc(crc_cast, dst, HDR_SIZE, payload_len)
  store_le32(dst, 24usize, pcrc)
  let hcrc: u32 = crc32_calc(crc_ieee, dst, 0usize, 28usize)
  store_le32(dst, 28usize, hcrc)
  pos as i64
}

fn jxl_encode_vardct(
  px: &[u32], w: usize, h: usize, quality: u8,
  s2l: &[f64], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32], dst: &mut [u8]
) -> i64
  requires s2l.len() >= 256usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
  requires w * h <= px.len()
{
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_BAD_DIMS }
  let npix: usize = w * h
  if npix > MAX_PIXELS { return ERR_BAD_DIMS }
  let bx_n: usize = (w + 7usize) >> 3usize
  let by_n: usize = (h + 7usize) >> 3usize
  let n_blocks: usize = bx_n * by_n
  let p_pix: usize = (bx_n << 3usize) * (by_n << 3usize)
  let max_tok: usize = if n_blocks * 64usize > npix { n_blocks * 64usize } else { npix }
  region vr {
    let mut px_x = alloc<f64>(p_pix) in vr
    let mut px_y = alloc<f64>(p_pix) in vr
    let mut px_b = alloc<f64>(p_pix) in vr
    let mut qmat = alloc<f64>(192usize) in vr
    let mut iqmat = alloc<f64>(192usize) in vr
    let mut blk_q = alloc<u8>(n_blocks) in vr
    let mut blk_in = alloc<f64>(64usize) in vr
    let mut blk_dct = alloc<f64>(64usize) in vr
    let mut blk_tmp = alloc<f64>(64usize) in vr
    let mut q_all = alloc<i32>(3usize * n_blocks * 64usize) in vr
    let mut tokens = alloc<u8>(max_tok) in vr
    let mut hist = alloc<u32>(64usize) in vr
    let mut rbuf = alloc<u8>(max_tok * 2usize + 16usize) in vr
    let mut ebuf = alloc<u8>(max_tok * 3usize + 16usize) in vr
    let mut a_plane = alloc<i32>(npix) in vr
    let mut a_tmp = alloc<i32>(npix) in vr
    jxl_encode_vardct_ws(px, w, h, quality, s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, dst,
      px_x, px_y, px_b, qmat, iqmat, blk_q, blk_in, blk_dct, blk_tmp, q_all,
      tokens, hist, rbuf, ebuf, a_plane, a_tmp)
  }
}

// Strict fail-closed JXL1 header parser.
// hdr_out: [0]=mode, [1]=quality, [2]=squeeze_levels, [3]=w, [4]=h, [5]=payload_bytes
fn jxl_parse_header(
  src: &[u8], len: usize, crc_ieee: &[u32], crc_cast: &[u32], hdr_out: &mut [usize]
) -> i64
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize && hdr_out.len() >= 6usize
{
  if len > src.len() { return ERR_TRUNCATED }
  if len < 32usize || src.len() < 8usize { return ERR_TRUNCATED }
  if src[0usize] != 255u8 || src[1usize] != 10u8 || src[2usize] != 74u8 || src[3usize] != 88u8 {
    return ERR_BAD_MAGIC
  }
  let hcrc_exp: u32 = load_le32(src, 28usize)
  let hcrc_got: u32 = crc32_calc(crc_ieee, src, 0usize, 28usize)
  if hcrc_got != hcrc_exp { return ERR_BAD_CRC }

  let ver: u8 = src[4usize]
  let mode: u8 = src[5usize]
  let quality: u8 = src[6usize]
  let sq: u8 = src[7usize]
  let w: usize = load_le32(src, 8usize) as usize
  let h: usize = load_le32(src, 12usize) as usize
  let flags_tile: u32 = load_le32(src, 16usize)
  let plen: usize = load_le32(src, 20usize) as usize
  let pcrc_exp: u32 = load_le32(src, 24usize)

  if ver != 1u8 { return ERR_BAD_HEADER }
  if mode != MODE_MODULAR && mode != MODE_VARDCT { return ERR_BAD_HEADER }
  if quality < 1u8 || quality > 100u8 { return ERR_BAD_HEADER }
  if mode == MODE_MODULAR && (sq as usize) > MAX_SQUEEZE { return ERR_BAD_HEADER }
  if mode == MODE_VARDCT && sq != 0u8 { return ERR_BAD_HEADER }
  if flags_tile != 0u32 { return ERR_BAD_HEADER }
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_BAD_DIMS }
  if w * h > MAX_PIXELS { return ERR_BAD_DIMS }
  if plen == 0usize { return ERR_TRUNCATED }
  if HDR_SIZE + plen > len { return ERR_TRUNCATED }
  if HDR_SIZE + plen < len { return ERR_TRAILING }

  let pcrc_got: u32 = crc32_calc(crc_cast, src, HDR_SIZE, plen)
  if pcrc_got != pcrc_exp { return ERR_BAD_CRC }

  hdr_out[0usize] = mode as usize
  hdr_out[1usize] = quality as usize
  hdr_out[2usize] = sq as usize
  hdr_out[3usize] = w
  hdr_out[4usize] = h
  hdr_out[5usize] = plen
  ERR_OK
}

fn jxl_decode_mem_ws(
  src: &[u8], len: usize,
  l2s: &[u8], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  px_out: &mut [u32], hdr_out: &mut [usize],
  c0: &mut [i32], c1: &mut [i32], c2: &mut [i32], c3: &mut [i32], tmp: &mut [i32],
  lut: &mut [u32],
  px_x: &mut [f64], px_y: &mut [f64], px_b: &mut [f64],
  blk_q: &mut [u8], alpha: &mut [u8],
  blk_dct: &mut [f64], blk_out: &mut [f64], blk_tmp: &mut [f64],
  qmat: &mut [f64], iqmat: &mut [f64]
) -> i64
  requires l2s.len() >= 4096usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize && hdr_out.len() >= 6usize
  requires lut.len() >= 4096usize && blk_dct.len() >= 64usize && blk_out.len() >= 64usize && blk_tmp.len() >= 64usize
  requires qmat.len() >= 192usize && iqmat.len() >= 192usize
{
  let hrc: i64 = jxl_parse_header(src, len, crc_ieee, crc_cast, hdr_out)
  if hrc != ERR_OK { return hrc }
  let mode: u8 = hdr_out[0usize] as u8
  let quality: u8 = hdr_out[1usize] as u8
  let sq: usize = hdr_out[2usize]
  let w: usize = hdr_out[3usize]
  let h: usize = hdr_out[4usize]
  let npix: usize = w * h
  if npix > px_out.len() { return ERR_CAPACITY }
  let end: usize = HDR_SIZE + hdr_out[5usize]
  if end > src.len() { return ERR_TRUNCATED }

  if mode == MODE_MODULAR {
    if HDR_SIZE + 6usize > end || src.len() < 38usize { return ERR_TRUNCATED }
    let a_flag: u8 = src[32usize]
    let a0: i32 = src[33usize] as i32
    if a_flag > 1u8 { return ERR_BAD_STREAM }
    let pr0: u8 = src[34usize]
    let pr1: u8 = src[35usize]
    let pr2: u8 = src[36usize]
    let pr3: u8 = src[37usize]
    if pr0 > 4u8 || pr1 > 4u8 || pr2 > 4u8 || pr3 > 4u8 { return ERR_BAD_STREAM }
    if npix > c0.len() || npix > c1.len() || npix > c2.len() || npix > c3.len() || npix > tmp.len() {
      return ERR_CAPACITY
    }

    let mut llw: usize = w
    let mut llh: usize = h
    for _lv in 0usize..sq {
      llw = (llw + 1usize) >> 1usize
      llh = (llh + 1usize) >> 1usize
    }

    let mut pos: usize = HDR_SIZE + 6usize
    let p0: i64 = rans_decode_i32s_ws(src, pos, end, npix, c0, lut)
    if p0 < 0i64 { return p0 }
    pos = p0 as usize
    if llw > w || llh * w > c0.len() || w * h > c0.len() || w * h > tmp.len() { return ERR_CAPACITY }
    modular_predict_ll_inv(c0, w, llw, llh, pr0)
    if sq > 0usize { squeeze_2d_inv(c0, w, h, sq, tmp) }

    let p1: i64 = rans_decode_i32s_ws(src, pos, end, npix, c1, lut)
    if p1 < 0i64 { return p1 }
    pos = p1 as usize
    if llw > w || llh * w > c1.len() || w * h > c1.len() || w * h > tmp.len() { return ERR_CAPACITY }
    modular_predict_ll_inv(c1, w, llw, llh, pr1)
    if sq > 0usize { squeeze_2d_inv(c1, w, h, sq, tmp) }

    let p2: i64 = rans_decode_i32s_ws(src, pos, end, npix, c2, lut)
    if p2 < 0i64 { return p2 }
    pos = p2 as usize
    if llw > w || llh * w > c2.len() || w * h > c2.len() || w * h > tmp.len() { return ERR_CAPACITY }
    modular_predict_ll_inv(c2, w, llw, llh, pr2)
    if sq > 0usize { squeeze_2d_inv(c2, w, h, sq, tmp) }

    if a_flag == 0u8 {
      let p3: i64 = rans_decode_i32s_ws(src, pos, end, npix, c3, lut)
      if p3 < 0i64 { return p3 }
      pos = p3 as usize
      if llw > w || llh * w > c3.len() || w * h > c3.len() || w * h > tmp.len() { return ERR_CAPACITY }
      modular_predict_ll_inv(c3, w, llw, llh, pr3)
      if sq > 0usize { squeeze_2d_inv(c3, w, h, sq, tmp) }
    } else {
      for i in 0usize..npix { c3[i] = a0 }
    }

    if pos != end { return ERR_TRAILING }
    rct_inverse(c0, c1, c2, c3, npix, px_out)
    ERR_OK
  } else {
    // VarDCT decode
    let bx_n: usize = (w + 7usize) >> 3usize
    let by_n: usize = (h + 7usize) >> 3usize
    let pw: usize = bx_n << 3usize
    let ph: usize = by_n << 3usize
    let n_blocks: usize = bx_n * by_n
    let bq_bytes: usize = (n_blocks + 3usize) >> 2usize
    if HDR_SIZE + 2usize + bq_bytes > end { return ERR_TRUNCATED }
    if n_blocks > blk_q.len() || pw * ph > px_x.len() || pw * ph > px_y.len() || pw * ph > px_b.len() || npix > alpha.len() || npix > c1.len() {
      return ERR_CAPACITY
    }
    if w > pw || h > ph { return ERR_BAD_DIMS }

    if src.len() < 34usize { return ERR_TRUNCATED }
    let a_flag: u8 = src[32usize]
    let a0: u8 = src[33usize]
    if a_flag > 1u8 { return ERR_BAD_STREAM }

    let mut pos: usize = HDR_SIZE + 2usize
    for i in 0usize..bq_bytes {
      let si: usize = pos + i
      let base: usize = i * 4usize
      if si >= src.len() || base >= blk_q.len() { return ERR_CAPACITY }
      let b: u8 = src[si]
      blk_q[base] = b & 3u8
      let b1: usize = base + 1usize
      let b2: usize = base + 2usize
      let b3: usize = base + 3usize
      if b1 < n_blocks && b1 < blk_q.len() { blk_q[b1] = (b >> 2u8) & 3u8 }
      if b2 < n_blocks && b2 < blk_q.len() { blk_q[b2] = (b >> 4u8) & 3u8 }
      if b3 < n_blocks && b3 < blk_q.len() { blk_q[b3] = (b >> 6u8) & 3u8 }
    }
    pos = pos + bq_bytes

    init_qmatrices(quality, qmat, iqmat)
    if bx_n * by_n > blk_q.len() || bx_n * 8usize > pw || (by_n * 8usize) * pw > px_x.len() || (by_n * 8usize) * pw > px_y.len() || (by_n * 8usize) * pw > px_b.len() {
      return ERR_CAPACITY
    }

    let p0: i64 = rans_decode_vardct_plane_ws(src, pos, end, bx_n, by_n, pw, blk_q, qmat, 0usize, zz, blk_dct, blk_out, blk_tmp, px_x, lut)
    if p0 < 0i64 { return p0 }
    pos = p0 as usize
    let p1: i64 = rans_decode_vardct_plane_ws(src, pos, end, bx_n, by_n, pw, blk_q, qmat, 64usize, zz, blk_dct, blk_out, blk_tmp, px_y, lut)
    if p1 < 0i64 { return p1 }
    pos = p1 as usize
    let p2: i64 = rans_decode_vardct_plane_ws(src, pos, end, bx_n, by_n, pw, blk_q, qmat, 128usize, zz, blk_dct, blk_out, blk_tmp, px_b, lut)
    if p2 < 0i64 { return p2 }
    pos = p2 as usize

    if a_flag == 1u8 {
      for i in 0usize..npix { alpha[i] = a0 }
    } else {
      if pos + 1usize > end { return ERR_TRUNCATED }
      let apr: u8 = src[pos]
      if apr > 4u8 { return ERR_BAD_STREAM }
      pos = pos + 1usize
      let pa: i64 = rans_decode_i32s_ws(src, pos, end, npix, c1, lut)
      if pa < 0i64 { return pa }
      pos = pa as usize
      if h * w > c1.len() { return ERR_CAPACITY }
      modular_predict_ll_inv(c1, w, w, h, apr)
      for i in 0usize..npix { alpha[i] = clamp_u8_i32(c1[i]) }
    }

    if pos != end { return ERR_TRAILING }
    if w * h > px_out.len() || w * h > alpha.len() { return ERR_CAPACITY }
    xyb_inverse_crop(px_x, px_y, px_b, alpha, w, h, pw, ph, l2s, cbrt_bias, px_out)
    ERR_OK
  }
}

fn jxl_decode_mem(
  src: &[u8], len: usize,
  l2s: &[u8], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  px_out: &mut [u32], hdr_out: &mut [usize]
) -> i64
  requires l2s.len() >= 4096usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize && hdr_out.len() >= 6usize
{
  let hrc: i64 = jxl_parse_header(src, len, crc_ieee, crc_cast, hdr_out)
  if hrc != ERR_OK { return hrc }
  let mode: u8 = hdr_out[0usize] as u8
  let w: usize = hdr_out[3usize]
  let h: usize = hdr_out[4usize]
  let npix: usize = w * h
  let bx_n: usize = (w + 7usize) >> 3usize
  let by_n: usize = (h + 7usize) >> 3usize
  let n_blocks: usize = if mode == MODE_VARDCT { bx_n * by_n } else { 1usize }
  let p_pix: usize = if mode == MODE_VARDCT { (bx_n << 3usize) * (by_n << 3usize) } else { 1usize }
  let c0_cap: usize = if mode == MODE_MODULAR { npix } else { 1usize }
  let alpha_cap: usize = if mode == MODE_VARDCT { npix } else { 1usize }
  region dr {
    let mut c0 = alloc<i32>(c0_cap) in dr
    let mut c1 = alloc<i32>(npix) in dr
    let mut c2 = alloc<i32>(if mode == MODE_MODULAR { npix } else { 1usize }) in dr
    let mut c3 = alloc<i32>(if mode == MODE_MODULAR { npix } else { 1usize }) in dr
    let mut tmp = alloc<i32>(if mode == MODE_MODULAR { npix } else { 1usize }) in dr
    let mut lut = alloc<u32>(4096usize) in dr
    let mut px_x = alloc<f64>(p_pix) in dr
    let mut px_y = alloc<f64>(p_pix) in dr
    let mut px_b = alloc<f64>(p_pix) in dr
    let mut blk_q = alloc<u8>(n_blocks) in dr
    let mut alpha = alloc<u8>(alpha_cap) in dr
    let mut blk_dct = alloc<f64>(64usize) in dr
    let mut blk_out = alloc<f64>(64usize) in dr
    let mut blk_tmp = alloc<f64>(64usize) in dr
    let mut qmat = alloc<f64>(192usize) in dr
    let mut iqmat = alloc<f64>(192usize) in dr
    jxl_decode_mem_ws(src, len, l2s, cbrt_bias, zz, crc_ieee, crc_cast, px_out, hdr_out,
      c0, c1, c2, c3, tmp, lut, px_x, px_y, px_b, blk_q, alpha, blk_dct, blk_out, blk_tmp, qmat, iqmat)
  }
}

// ============================================================================
// Section 7: PAM / PPM Image I/O, Deterministic Corpus Generator & PSNR
// ============================================================================

fn compute_psnr_x100(a: &[u32], b: &[u32], n: usize) -> u64
  requires n <= a.len() && n <= b.len()
{
  if n == 0usize { return 9999u64 }
  let mut mse_sum: u64 = 0u64
  for i in 0usize..n {
    let pa: u32 = a[i]
    let pb: u32 = b[i]
    let dr: i32 = (((pa >> 16u32) & 255u32) as i32) - (((pb >> 16u32) & 255u32) as i32)
    let dg: i32 = (((pa >> 8u32) & 255u32) as i32) - (((pb >> 8u32) & 255u32) as i32)
    let db: i32 = ((pa & 255u32) as i32) - ((pb & 255u32) as i32)
    mse_sum = mse_sum + ((dr * dr + dg * dg + db * db) as u64)
  }
  if mse_sum == 0u64 { return 9999u64 }
  let mse: f64 = (mse_sum as f64) / ((n * 3usize) as f64)
  let psnr: f64 = 10.0 * log10_f64(65025.0 / mse)
  if psnr <= 0.0 { return 0u64 }
  if psnr >= 99.99 { return 9999u64 }
  (psnr * 100.0 + 0.5) as u64
}

fn pixels_equal(a: &[u32], b: &[u32], n: usize) -> bool
  requires n <= a.len() && n <= b.len()
{
  for i in 0usize..n {
    if a[i] != b[i] { return false }
  }
  true
}

// Deterministic 4-archetype image generator (matches C++20 and Python 3 bit-for-bit)
fn gen_corpus_image(idx: usize, w: usize, h: usize, dst: &mut [u32]) -> ()
  requires w * h <= dst.len()
{
  let kind: usize = idx & 3usize
  let seed: u32 = (wrapping_mul(idx as u32, 2654435761u32)) ^ 0x9e3779b9u32
  for y in 0usize..h {
    let row: usize = y * w
    for x in 0usize..w {
      let xi: i32 = x as i32
      let yi: i32 = y as i32
      let mut r: i32 = 0i32
      let mut g: i32 = 0i32
      let mut b: i32 = 0i32
      let mut a: i32 = 255i32
      if kind == 0usize {
        // Smooth Phase Quantum orbital gradient + soft ring
        let dx: i32 = xi - ((w >> 1usize) as i32)
        let dy: i32 = yi - ((h >> 1usize) as i32)
        let d2: i32 = (dx * dx + dy * dy) >> 6i32
        let wave: i32 = ((d2 + ((seed & 63u32) as i32)) & 127i32)
        r = 12i32 + ((xi * 110i32) / (w as i32)) + (wave >> 1i32)
        g = 24i32 + ((yi * 140i32) / (h as i32)) + ((127i32 - wave) >> 1i32)
        b = 64i32 + (((xi + yi) * 90i32) / ((w + h) as i32)) + (wave >> 2i32)
      } else if kind == 1usize {
        // Geometric UI tiles + sharp edges + subtle vignette
        let bx: i32 = (xi >> 4i32) + ((seed & 7u32) as i32)
        let by: i32 = (yi >> 4i32) + (((seed >> 3u32) & 7u32) as i32)
        let pat: i32 = (bx * 3i32 + by * 5i32) & 7i32
        r = 20i32 + pat * 28i32 + ((xi & 15i32) << 1i32)
        g = 40i32 + ((7i32 - pat) * 24i32) + ((yi & 15i32) << 1i32)
        b = 90i32 + (pat * 20i32)
      } else if kind == 2usize {
        // Harmonic diagonal bands + non-trivial alpha
        let s1: i32 = ((xi * 3i32 + yi * 2i32 + ((seed & 31u32) as i32)) & 255i32)
        let s2: i32 = ((xi * 2i32 - yi * 3i32 + 512i32) & 255i32)
        let t1: i32 = if s1 < 128i32 { s1 * 2i32 } else { (255i32 - s1) * 2i32 }
        let t2: i32 = if s2 < 128i32 { s2 * 2i32 } else { (255i32 - s2) * 2i32 }
        r = 16i32 + (t1 >> 1i32) + (t2 >> 2i32)
        g = 32i32 + (t2 >> 1i32) + (t1 >> 3i32)
        b = 80i32 + ((t1 + t2) >> 2i32)
        a = 192i32 + ((t1 >> 2i32) & 63i32)
      } else {
        // Photographic-style ridge + texture micro-contrast
        let hval: u32 = wrapping_mul((wrapping_mul(x as u32, 73856093u32)) ^ (wrapping_mul(y as u32, 19349663u32)) ^ seed, 2654435761u32)
        let grain: i32 = (((hval >> 24u32) & 15u32) as i32) - 8i32
        let base_r: i32 = 30i32 + ((xi * 180i32) / (w as i32))
        let base_g: i32 = 50i32 + ((yi * 160i32) / (h as i32))
        let base_b: i32 = 120i32 + (((xi ^ yi) & 63i32))
        r = base_r + grain
        g = base_g + grain
        b = base_b + grain
      }
      dst[row + x] = ((clamp_u8_i32(a) as u32) << 24u32) | ((clamp_u8_i32(r) as u32) << 16u32) | ((clamp_u8_i32(g) as u32) << 8u32) | (clamp_u8_i32(b) as u32)
    }
  }
}

// Parse PPM (P6) or PAM (P7 RGBA/RGB) header & pixels fail-closed
fn parse_pnm_header(buf: &[u8], len: usize, info_out: &mut [usize]) -> bool
  requires info_out.len() >= 4usize
{
  if len < 11usize || len > buf.len() { return false }
  if buf[0usize] == 80u8 && buf[1usize] == 54u8 {
    // P6: binary RGB PPM
    let mut p: usize = 2usize
    let mut vals = [0usize, 0usize, 0usize]
    for vi in 0usize..3usize {
      while p < len && p < buf.len() {
        let c: u8 = buf[p]
        if c == 35u8 {
          while p < len && p < buf.len() && buf[p] != 10u8 { p = p + 1usize }
        } else if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
          p = p + 1usize
        } else {
          break
        }
      }
      let start: usize = p
      while p < len && p < buf.len() && buf[p] >= 48u8 && buf[p] <= 57u8 { p = p + 1usize }
      if p == start { return false }
      let v: i64 = parse_u64_strict(&buf[start..p], p - start)
      if v <= 0i64 { return false }
      if vi < vals.len() { vals[vi] = v as usize } else { return false }
    }
    if p >= len || p >= buf.len() { return false }
    let sep: u8 = buf[p]
    if sep != 32u8 && sep != 9u8 && sep != 10u8 && sep != 13u8 { return false }
    p = p + 1usize
    let w: usize = vals[0usize]
    let h: usize = vals[1usize]
    let maxv: usize = vals[2usize]
    if maxv != 255usize || w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return false }
    if w * h > MAX_PIXELS { return false }
    if p + w * h * 3usize != len { return false }
    info_out[0usize] = w
    info_out[1usize] = h
    info_out[2usize] = 3usize
    info_out[3usize] = p
    return true
  } else if buf[0usize] == 80u8 && buf[1usize] == 55u8 && buf[2usize] == 10u8 {
    // P7: PAM
    let mut p: usize = 3usize
    let mut w: usize = 0usize
    let mut h: usize = 0usize
    let mut depth: usize = 0usize
    let mut maxv: usize = 0usize
    let mut saw_end: bool = false
    while p < len && p < buf.len() {
      let ls: usize = p
      while p < len && p < buf.len() && buf[p] != 10u8 { p = p + 1usize }
      if p >= len || p >= buf.len() { return false }
      let le: usize = p
      p = p + 1usize
      let llen: usize = le - ls
      if llen == 0usize || ls >= buf.len() || buf[ls] == 35u8 { continue }
      if arg_eq(&buf[ls..le], llen, "ENDHDR") { saw_end = true; break }
      let mut sp: usize = ls
      while sp < le && sp < buf.len() && buf[sp] != 32u8 { sp = sp + 1usize }
      if sp >= le { return false }
      let kl: usize = sp - ls
      let vs: usize = sp + 1usize
      let vl: usize = le - vs
      if arg_eq(&buf[ls..sp], kl, "WIDTH") {
        let v: i64 = parse_u64_strict(&buf[vs..le], vl)
        if v <= 0i64 { return false }
        w = v as usize
      } else if arg_eq(&buf[ls..sp], kl, "HEIGHT") {
        let v: i64 = parse_u64_strict(&buf[vs..le], vl)
        if v <= 0i64 { return false }
        h = v as usize
      } else if arg_eq(&buf[ls..sp], kl, "DEPTH") {
        let v: i64 = parse_u64_strict(&buf[vs..le], vl)
        if v != 3i64 && v != 4i64 { return false }
        depth = v as usize
      } else if arg_eq(&buf[ls..sp], kl, "MAXVAL") {
        let v: i64 = parse_u64_strict(&buf[vs..le], vl)
        if v != 255i64 { return false }
        maxv = 255usize
      } else if arg_eq(&buf[ls..sp], kl, "TUPLTYPE") {
        // accept RGB or RGB_ALPHA
      } else {
        return false
      }
    }
    if !saw_end || maxv != 255usize || (depth != 3usize && depth != 4usize) { return false }
    if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return false }
    if w * h > MAX_PIXELS { return false }
    if p + w * h * depth != len { return false }
    info_out[0usize] = w
    info_out[1usize] = h
    info_out[2usize] = depth
    info_out[3usize] = p
    return true
  }
  false
}

fn load_pnm_pixels(buf: &[u8], w: usize, h: usize, depth: usize, off: usize, px_out: &mut [u32]) -> ()
  requires w * h <= px_out.len() && off + w * h * depth <= buf.len()
{
  let npix: usize = w * h
  if depth == 4usize {
    for i in 0usize..npix {
      let bi: usize = off + i * 4usize
      let b1: usize = bi + 1usize
      let b2: usize = bi + 2usize
      let b3: usize = bi + 3usize
      if b3 >= buf.len() || i >= px_out.len() { return }
      let r: u32 = buf[bi] as u32
      let g: u32 = buf[b1] as u32
      let b: u32 = buf[b2] as u32
      let a: u32 = buf[b3] as u32
      px_out[i] = (a << 24u32) | (r << 16u32) | (g << 8u32) | b
    }
  } else {
    for i in 0usize..npix {
      let bi: usize = off + i * 3usize
      let b1: usize = bi + 1usize
      let b2: usize = bi + 2usize
      if b2 >= buf.len() || i >= px_out.len() { return }
      let r: u32 = buf[bi] as u32
      let g: u32 = buf[b1] as u32
      let b: u32 = buf[b2] as u32
      px_out[i] = (255u32 << 24u32) | (r << 16u32) | (g << 8u32) | b
    }
  }
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n > dst.len() { return pos }
  for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
  pos + n
}

fn append_u64(dst: &mut [u8], pos: usize, v: u64) -> usize {
  if pos + 24usize > dst.len() { return pos }
  if v == 0u64 { dst[pos] = 48u8; return pos + 1usize }
  let mut tmp = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut x: u64 = v
  let mut n: usize = 0usize
  while x > 0u64 && n < 20usize {
    tmp[n] = (48u64 + (x % 10u64)) as u8
    x = x / 10u64
    n = n + 1usize
  }
  for i in 0usize..n {
    dst[pos + i] = tmp[n - 1usize - i]
  }
  pos + n
}

fn write_pam_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool
  requires w * h <= px.len()
{
  let npix: usize = w * h
  region pr {
    let mut out = alloc<u8>(128usize + npix * 4usize) in pr
    let mut p: usize = 0usize
    p = append_str(out, p, "P7\nWIDTH ")
    p = append_u64(out, p, w as u64)
    p = append_str(out, p, "\nHEIGHT ")
    p = append_u64(out, p, h as u64)
    p = append_str(out, p, "\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n")
    for i in 0usize..npix {
      let v: u32 = px[i]
      out[p] = ((v >> 16u32) & 255u32) as u8
      out[p + 1usize] = ((v >> 8u32) & 255u32) as u8
      out[p + 2usize] = (v & 255u32) as u8
      out[p + 3usize] = ((v >> 24u32) & 255u32) as u8
      p = p + 4usize
    }
    write_file_bytes(path_z, out, p)
  }
}

fn write_ppm_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool
  requires w * h <= px.len()
{
  let npix: usize = w * h
  region pr {
    let mut out = alloc<u8>(64usize + npix * 3usize) in pr
    let mut p: usize = 0usize
    p = append_str(out, p, "P6\n")
    p = append_u64(out, p, w as u64)
    p = append_str(out, p, " ")
    p = append_u64(out, p, h as u64)
    p = append_str(out, p, "\n255\n")
    for i in 0usize..npix {
      let v: u32 = px[i]
      out[p] = ((v >> 16u32) & 255u32) as u8
      out[p + 1usize] = ((v >> 8u32) & 255u32) as u8
      out[p + 2usize] = (v & 255u32) as u8
      p = p + 3usize
    }
    write_file_bytes(path_z, out, p)
  }
}

// ============================================================================
// Section 8: Pure-Phase RGBA8 DEFLATE PNG Encoder & 1600x900 Quantum Dashboard
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires len <= buf.len()
{
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut end: usize = i + 5552usize
    if end > len { end = len }
    while i < end {
      s1 = s1 + (buf[i] as u32)
      s2 = s2 + s1
      i = i + 1usize
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn png_rev_bits(v: u32, n: u32) -> u32 {
  let mut x: u32 = v
  let mut r: u32 = 0u32
  for _i in 0u32..n {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u32, n: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | ((val as u64) << (nb[0usize] as u64))
  let mut b: u32 = nb[0usize] + n
  let mut p: usize = pos[0usize]
  while b >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    b = b - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
}

fn png_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nb, png_rev_bits(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, png_rev_bits(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, png_rev_bits(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, png_rev_bits(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn png_emit_len(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if mlen <= 10u32 {
    png_emit_lit(out, pos, acc, nb, 254u32 + mlen)
  } else if mlen <= 18u32 {
    let d: u32 = mlen - 11u32
    png_emit_lit(out, pos, acc, nb, 265u32 + (d >> 1u32))
    png_bw_put(out, pos, acc, nb, d & 1u32, 1u32)
  } else if mlen <= 34u32 {
    let d: u32 = mlen - 19u32
    png_emit_lit(out, pos, acc, nb, 269u32 + (d >> 2u32))
    png_bw_put(out, pos, acc, nb, d & 3u32, 2u32)
  } else if mlen <= 66u32 {
    let d: u32 = mlen - 35u32
    png_emit_lit(out, pos, acc, nb, 273u32 + (d >> 3u32))
    png_bw_put(out, pos, acc, nb, d & 7u32, 3u32)
  } else if mlen <= 130u32 {
    let d: u32 = mlen - 67u32
    png_emit_lit(out, pos, acc, nb, 277u32 + (d >> 4u32))
    png_bw_put(out, pos, acc, nb, d & 15u32, 4u32)
  } else if mlen <= 257u32 {
    let d: u32 = mlen - 131u32
    png_emit_lit(out, pos, acc, nb, 281u32 + (d >> 5u32))
    png_bw_put(out, pos, acc, nb, d & 31u32, 5u32)
  } else {
    png_emit_lit(out, pos, acc, nb, 285u32)
  }
}

fn png_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], dist: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let d0: u32 = dist - 1u32
  if d0 < 4u32 {
    png_bw_put(out, pos, acc, nb, png_rev_bits(d0, 5u32), 5u32)
  } else {
    let b: u32 = bit_len_u32(d0)
    let eb: u32 = b - 2u32
    let code: u32 = (eb + 1u32) * 2u32 + ((d0 >> eb) & 1u32)
    let extra: u32 = d0 & ((1u32 << eb) - 1u32)
    png_bw_put(out, pos, acc, nb, png_rev_bits(code, 5u32), 5u32)
    png_bw_put(out, pos, acc, nb, extra, eb)
  }
}

fn write_png_rgba_file(path_z: &[u8], rgba: &[u8], w: usize, h: usize, crc_ieee: &[u32]) -> bool
  requires w * h * 4usize <= rgba.len() && crc_ieee.len() >= 256usize
{
  let row_bytes: usize = w * 4usize
  let raw_len: usize = h * (row_bytes + 1usize)
  region pr {
    // Build Sub-filtered scanlines (filter type 1)
    let mut raw = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * (row_bytes + 1usize)
      if drow >= raw.len() { return false }
      raw[drow] = 1u8
      for x in 0usize..row_bytes {
        let si: usize = srow + x
        let di: usize = drow + 1usize + x
        if si >= rgba.len() || di >= raw.len() { return false }
        let cur: u8 = rgba[si]
        let left: u8 = if x >= 4usize {
          let li: usize = si - 4usize
          if li >= rgba.len() { return false }
          rgba[li]
        } else { 0u8 }
        raw[di] = ((cur as u32 + 256u32 - (left as u32)) & 255u32) as u8
      }
    }

    // Zlib + Fixed-Huffman LZ77 DEFLATE
    let zcap: usize = raw_len + (raw_len >> 2usize) + 4096usize
    let mut zbuf = alloc<u8>(zcap) in pr
    let mut head = alloc<i32>(32768usize) in pr
    for i in 0usize..32768usize { head[i] = -1i32 }

    if zbuf.len() < 2usize { return false }
    zbuf[0usize] = 120u8
    zbuf[1usize] = 1u8
    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nb = alloc<u32>(1usize) in pr
    pos[0usize] = 2usize; acc[0usize] = 0u64; nb[0usize] = 0u32

    // BFINAL=1, BTYPE=01 (fixed Huffman)
    png_bw_put(zbuf, pos, acc, nb, 1u32, 1u32)
    png_bw_put(zbuf, pos, acc, nb, 1u32, 2u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 3usize < raw_len && i + 3usize < raw.len() {
        let h3: usize = (((raw[i] as usize) << 10usize) ^ ((raw[i + 1usize] as usize) << 5usize) ^ (raw[i + 2usize] as usize)) & 32767usize
        let prev_i: i32 = head[h3]
        head[h3] = i as i32
        if prev_i >= 0i32 {
          let p: usize = prev_i as usize
          let dist: usize = i - p
          if dist >= 1usize && dist <= 32768usize {
            let mut max_m: usize = raw_len - i
            if max_m > 258usize { max_m = 258usize }
            let mut m: usize = 0usize
            while m < max_m {
              let pm: usize = p + m
              let im: usize = i + m
              if pm >= raw.len() || im >= raw.len() { break }
              if raw[pm] != raw[im] { break }
              m = m + 1usize
            }
            if m >= 3usize { best_len = m; best_dist = dist }
          }
        }
      }
      if best_len >= 3usize {
        png_emit_len(zbuf, pos, acc, nb, best_len as u32)
        png_emit_dist(zbuf, pos, acc, nb, best_dist as u32)
        i = i + best_len
      } else {
        if i >= raw.len() { return false }
        png_emit_lit(zbuf, pos, acc, nb, raw[i] as u32)
        i = i + 1usize
      }
    }
    png_emit_lit(zbuf, pos, acc, nb, 256u32)
    if nb[0usize] > 0u32 {
      png_bw_put(zbuf, pos, acc, nb, 0u32, 8u32 - nb[0usize])
    }
    let adler: u32 = png_adler32(raw, raw_len)
    let zp: usize = pos[0usize]
    store_be32(zbuf, zp, adler)
    let zlen: usize = zp + 4usize

    // Assemble PNG file
    let png_cap: usize = 8usize + 25usize + 12usize + zlen + 12usize
    let mut png = alloc<u8>(png_cap) in pr
    if png.len() < 8usize { return false }
    png[0usize] = 137u8; png[1usize] = 80u8; png[2usize] = 78u8; png[3usize] = 71u8
    png[4usize] = 13u8; png[5usize] = 10u8; png[6usize] = 26u8; png[7usize] = 10u8
    let mut o: usize = 8usize
    // IHDR
    store_be32(png, o, 13u32); o = o + 4usize
    let ihdr_s: usize = o
    let ih1: usize = o + 1usize
    let ih2: usize = o + 2usize
    let ih3: usize = o + 3usize
    if o >= png.len() || ih1 >= png.len() || ih2 >= png.len() || ih3 >= png.len() { return false }
    png[o] = 73u8; png[ih1] = 72u8; png[ih2] = 68u8; png[ih3] = 82u8; o = o + 4usize
    store_be32(png, o, w as u32); o = o + 4usize
    store_be32(png, o, h as u32); o = o + 4usize
    let ic1: usize = o + 1usize
    let ic2: usize = o + 2usize
    let ic3: usize = o + 3usize
    let ic4: usize = o + 4usize
    if o >= png.len() || ic1 >= png.len() || ic2 >= png.len() || ic3 >= png.len() || ic4 >= png.len() { return false }
    png[o] = 8u8; png[ic1] = 6u8; png[ic2] = 0u8; png[ic3] = 0u8; png[ic4] = 0u8; o = o + 5usize
    store_be32(png, o, crc32_calc(crc_ieee, png, ihdr_s, 17usize)); o = o + 4usize
    // IDAT
    store_be32(png, o, zlen as u32); o = o + 4usize
    let idat_s: usize = o
    let id1: usize = o + 1usize
    let id2: usize = o + 2usize
    let id3: usize = o + 3usize
    if o >= png.len() || id1 >= png.len() || id2 >= png.len() || id3 >= png.len() { return false }
    png[o] = 73u8; png[id1] = 68u8; png[id2] = 65u8; png[id3] = 84u8; o = o + 4usize
    for k in 0usize..zlen {
      let di: usize = o + k
      if di >= png.len() || k >= zbuf.len() { return false }
      png[di] = zbuf[k]
    }
    o = o + zlen
    store_be32(png, o, crc32_calc(crc_ieee, png, idat_s, 4usize + zlen)); o = o + 4usize
    // IEND
    store_be32(png, o, 0u32); o = o + 4usize
    let iend_s: usize = o
    let ie1: usize = o + 1usize
    let ie2: usize = o + 2usize
    let ie3: usize = o + 3usize
    if o >= png.len() || ie1 >= png.len() || ie2 >= png.len() || ie3 >= png.len() { return false }
    png[o] = 73u8; png[ie1] = 69u8; png[ie2] = 78u8; png[ie3] = 68u8; o = o + 4usize
    store_be32(png, o, crc32_calc(crc_ieee, png, iend_s, 4usize)); o = o + 4usize

    write_file_bytes(path_z, png, o)
  }
}

// Compact 5x7 bitmap font for crisp zero-overlap dashboard labels
fn glyph_row(ch: u8, r: usize) -> u8 {
  if r >= 7usize { return 0u8 }
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let mut idx: usize = 99usize
  if c >= 48u8 && c <= 57u8 {
    idx = (c - 48u8) as usize
  } else if c >= 65u8 && c <= 90u8 {
    idx = 10usize + ((c - 65u8) as usize)
  } else {
    let p: str = "%&()*+,-./:=>|"
    for i in 0usize..14usize {
      if c == str_byte(p, i) { idx = 36usize + i; break }
    }
  }
  if idx >= 50usize { return 0u8 }
  let g: str = ">ACEIA>4<4444>>A168@O>A161A>26:BO22O@N11A>68@NAA>O124888>AA>AA>>AA?12<>AAOAAANAANAAN>A@@@A>LBAAABLO@@L@@OO@@L@@@>A@CAA>AAAOAAA>44444>72222B<ABDHDBA@@@@@@OAKEAAAAAIECAAA>AAAAA>NAAN@@@>AAAEB=NAANDBA>@@>11>O444444AAAAAA>AAAAA:4AAAAEKAA::4::AAA:4444O1248@O0I248C0<B<DBB=248884284222480:4O4:0004>4000000048000>000000000401248@0004004000>0>000@848@04444444"
  str_byte(g, idx * 7usize + r) - 48u8
}

fn draw_fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  let mut y: usize = y0
  let y1: usize = if y0 + rh > h { h } else { y0 + rh }
  let x1: usize = if x0 + rw > w { w } else { x0 + rw }
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let idx: usize = (y * w + x) * 4usize
      if idx + 3usize < rgba.len() {
        rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
      }
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  draw_fill_rect(rgba, w, h, x0, y0, rw, 2usize, r, g, b)
  draw_fill_rect(rgba, w, h, x0, y0 + rh - 2usize, rw, 2usize, r, g, b)
  draw_fill_rect(rgba, w, h, x0, y0, 2usize, rh, r, g, b)
  draw_fill_rect(rgba, w, h, x0 + rw - 2usize, y0, 2usize, rh, r, g, b)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8) -> () {
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let ax: i32 = iabs(dx)
  let ay: i32 = iabs(dy)
  let steps: i32 = if ax > ay { ax } else { ay }
  if steps == 0i32 { return }
  for s in 0i32..(steps + 1i32) {
    let x: i32 = x0 + (dx * s) / steps
    let y: i32 = y0 + (dy * s) / steps
    if x >= 1i32 && y >= 1i32 && (x as usize) + 1usize < w && (y as usize) + 1usize < h {
      draw_fill_rect(rgba, w, h, (x - 1i32) as usize, (y - 1i32) as usize, 3usize, 3usize, r, g, b)
    }
  }
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, buf: &[u8], len: usize, scale: usize, r: u8, g: u8, b: u8) -> () {
  for i in 0usize..len {
    let ch: u8 = buf[i]
    let gx: usize = x0 + i * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          draw_fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8, tmp: &mut [u8]) -> () {
  let n: usize = if s.len() > tmp.len() { tmp.len() } else { s.len() }
  for i in 0usize..n { tmp[i] = str_byte(s, i) }
  draw_text_buf(rgba, w, h, x0, y0, tmp, n, scale, r, g, b)
}

fn append_fixed2(dst: &mut [u8], pos: usize, v100: u64) -> usize {
  let mut p: usize = append_u64(dst, pos, v100 / 100u64)
  p = append_str(dst, p, ".")
  let frac: u64 = v100 % 100u64
  if frac < 10u64 { p = append_str(dst, p, "0") }
  append_u64(dst, p, frac)
}

fn blit_u32_scaled(
  rgba: &mut [u8], cw: usize, ch: usize, dx0: usize, dy0: usize, dw: usize, dh: usize,
  src: &[u32], sw: usize, sh: usize
) -> ()
  requires sw * sh <= src.len()
{
  for y in 0usize..dh {
    let sy: usize = (y * sh) / dh
    let dy: usize = dy0 + y
    if dy >= ch { continue }
    for x in 0usize..dw {
      let sx: usize = (x * sw) / dw
      let dx: usize = dx0 + x
      if dx >= cw { continue }
      let p: u32 = src[sy * sw + sx]
      let idx: usize = (dy * cw + dx) * 4usize
      if idx + 3usize < rgba.len() {
        rgba[idx] = ((p >> 16u32) & 255u32) as u8
        rgba[idx + 1usize] = ((p >> 8u32) & 255u32) as u8
        rgba[idx + 2usize] = (p & 255u32) as u8
        rgba[idx + 3usize] = 255u8
      }
    }
  }
}

fn render_quantum_dashboard(
  path_z: &[u8], s2l: &[f64], l2s: &[u8], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32], color: bool
) -> i32
  requires s2l.len() >= 256usize && l2s.len() >= 4096usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  let cw: usize = 1600usize
  let ch: usize = 900usize
  let sw: usize = 256usize
  let sh: usize = 256usize
  let npix: usize = sw * sh

  region dr {
    let mut rgba = alloc<u8>(cw * ch * 4usize) in dr
    // Deep Phase Quantum background (#070913)
    draw_fill_rect(rgba, cw, ch, 0usize, 0usize, cw, ch, 7u8, 9u8, 19u8)
    let mut lbl = alloc<u8>(128usize) in dr
    // Top header banner (#0e1428 with #38bdf8 bottom accent)
    draw_fill_rect(rgba, cw, ch, 0usize, 0usize, cw, 78usize, 14u8, 20u8, 40u8)
    draw_fill_rect(rgba, cw, ch, 0usize, 76usize, cw, 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, cw, ch, 36usize, 18usize, "PHASE JPEG XL CODEC CORE", 3usize, 56u8, 189u8, 248u8, lbl)
    draw_text(rgba, cw, ch, 36usize, 50usize, "PURE SAFE PHASE  |  MODULAR (RCT+SQUEEZE+rANS) & VARDCT (XYB+8x8 DCT+ADAPTIVE Q)", 2usize, 168u8, 85u8, 247u8, lbl)

    // Live source image + Modular + VarDCT runs
    let mut src_px = alloc<u32>(npix) in dr
    gen_corpus_image(0usize, sw, sh, src_px)

    let mut enc_buf = alloc<u8>(npix * 6usize) in dr
    let mut dec_px = alloc<u32>(npix) in dr
    let mut hdr = alloc<usize>(8usize) in dr

    let mod_bytes: i64 = jxl_encode_modular(src_px, sw, sh, 2usize, crc_ieee, crc_cast, enc_buf)
    if mod_bytes <= 0i64 { stderr_str("phase_jpeg_xl: render-png modular encode failed\n"); return 1i32 }
    let _mrc: i64 = jxl_decode_mem(enc_buf, mod_bytes as usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec_px, hdr)

    // Visualize 2-level Squeeze pyramid on Y channel
    let mut c0 = alloc<i32>(npix) in dr
    let mut c1 = alloc<i32>(npix) in dr
    let mut c2 = alloc<i32>(npix) in dr
    let mut c3 = alloc<i32>(npix) in dr
    let mut stmp = alloc<i32>(npix) in dr
    rct_forward(src_px, npix, c0, c1, c2, c3)
    squeeze_2d_fwd(c0, sw, sh, 2usize, stmp)
    let mut sq_vis = alloc<u32>(npix) in dr
    for y in 0usize..sh {
      for x in 0usize..sw {
        let v: i32 = c0[y * sw + x]
        if x < 64usize && y < 64usize {
          let g: u32 = clamp_u8_i32(v) as u32
          sq_vis[y * sw + x] = (255u32 << 24u32) | ((g >> 1u32) << 16u32) | (g << 8u32) | 238u32
        } else {
          let mag: i32 = iabs(v) * 6i32
          let r8: u32 = clamp_u8_i32(40i32 + mag) as u32
          let g8: u32 = clamp_u8_i32(20i32 + (mag >> 1i32)) as u32
          let b8: u32 = clamp_u8_i32(90i32 + mag) as u32
          sq_vis[y * sw + x] = (255u32 << 24u32) | (r8 << 16u32) | (g8 << 8u32) | b8
        }
      }
    }

    // Visualize XYB perceptual space
    let mut x_pl = alloc<f64>(npix) in dr
    let mut y_pl = alloc<f64>(npix) in dr
    let mut b_pl = alloc<f64>(npix) in dr
    xyb_forward_padded(src_px, sw, sh, sw, sh, s2l, cbrt_seed, cbrt_bias, x_pl, y_pl, b_pl)
    let mut xyb_vis = alloc<u32>(npix) in dr
    for i in 0usize..npix {
      let xv: i32 = ((x_pl[i] * 1800.0) + 128.0) as i32
      let yv: i32 = (y_pl[i] * 255.0) as i32
      let bv: i32 = (b_pl[i] * 255.0) as i32
      xyb_vis[i] = (255u32 << 24u32) | ((clamp_u8_i32(xv) as u32) << 16u32) | ((clamp_u8_i32(yv) as u32) << 8u32) | (clamp_u8_i32(bv) as u32)
    }

    // Live VarDCT Q=85 encode/decode + Rate-Distortion sweep Q=25,45,65,80,85,92,96
    let mut qs = [25u8, 45u8, 65u8, 80u8, 85u8, 92u8, 96u8]
    let mut rd_bpp = alloc<u64>(7usize) in dr
    let mut rd_psnr = alloc<u64>(7usize) in dr
    let mut vd85_px = alloc<u32>(npix) in dr
    let mut vd85_bytes: u64 = 0u64
    let mut vd85_psnr: u64 = 0u64

    for qi in 0usize..7usize {
      let vb: i64 = jxl_encode_vardct(src_px, sw, sh, qs[qi], s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, enc_buf)
      if vb <= 0i64 { stderr_str("phase_jpeg_xl: render-png vardct encode failed\n"); return 1i32 }
      let _vrc: i64 = jxl_decode_mem(enc_buf, vb as usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec_px, hdr)
      let ps: u64 = compute_psnr_x100(src_px, dec_px, npix)
      let bpp100: u64 = ((vb as u64) * 800u64) / (npix as u64)
      rd_bpp[qi] = bpp100
      rd_psnr[qi] = ps
      if qs[qi] == 85u8 {
        vd85_bytes = vb as u64
        vd85_psnr = ps
        for k in 0usize..npix { vd85_px[k] = dec_px[k] }
      }
    }

    // Top Row: 4 Stage Cards (width=365, height=340, y=104)
    let mut card_x = [36usize, 424usize, 812usize, 1200usize]
    for ci in 0usize..4usize {
      draw_fill_rect(rgba, cw, ch, card_x[ci], 104usize, 364usize, 344usize, 15u8, 22u8, 42u8)
      let br: u8 = if ci == 0usize { 37u8 } else if ci == 1usize { 124u8 } else if ci == 2usize { 168u8 } else { 34u8 }
      let bg: u8 = if ci == 0usize { 99u8 } else if ci == 1usize { 58u8 } else if ci == 2usize { 85u8 } else { 211u8 }
      let bb: u8 = if ci == 0usize { 235u8 } else if ci == 1usize { 237u8 } else if ci == 2usize { 247u8 } else { 238u8 }
      draw_rect_border(rgba, cw, ch, card_x[ci], 104usize, 364usize, 344usize, br, bg, bb)
    }

    draw_text(rgba, cw, ch, 54usize, 120usize, "1. SOURCE RGBA (256x256)", 2usize, 56u8, 189u8, 248u8, lbl)
    blit_u32_scaled(rgba, cw, ch, 90usize, 154usize, 256usize, 256usize, src_px, sw, sh)
    draw_text(rgba, cw, ch, 54usize, 422usize, "RAW 262,144 B (32.00 BPP)", 2usize, 203u8, 213u8, 225u8, lbl)

    draw_text(rgba, cw, ch, 442usize, 120usize, "2. MODULAR SQUEEZE (2-LVL)", 2usize, 168u8, 85u8, 247u8, lbl)
    blit_u32_scaled(rgba, cw, ch, 478usize, 154usize, 256usize, 256usize, sq_vis, sw, sh)
    let mut ll: usize = append_str(lbl, 0usize, "LOSSLESS ")
    ll = append_u64(lbl, ll, mod_bytes as u64)
    ll = append_str(lbl, ll, " B (")
    ll = append_fixed2(lbl, ll, ((mod_bytes as u64) * 800u64) / (npix as u64))
    ll = append_str(lbl, ll, " BPP)")
    draw_text_buf(rgba, cw, ch, 442usize, 422usize, lbl, ll, 2usize, 203u8, 213u8, 225u8)

    draw_text(rgba, cw, ch, 830usize, 120usize, "3. XYB OPSIN PERCEPTUAL", 2usize, 168u8, 85u8, 247u8, lbl)
    blit_u32_scaled(rgba, cw, ch, 866usize, 154usize, 256usize, 256usize, xyb_vis, sw, sh)
    draw_text(rgba, cw, ch, 830usize, 422usize, "CBRT(M*RGB+B) -> X,Y,B", 2usize, 203u8, 213u8, 225u8, lbl)

    draw_text(rgba, cw, ch, 1218usize, 120usize, "4. VARDCT Q=85 RECON", 2usize, 34u8, 211u8, 238u8, lbl)
    blit_u32_scaled(rgba, cw, ch, 1254usize, 154usize, 256usize, 256usize, vd85_px, sw, sh)
    ll = append_str(lbl, 0usize, "PSNR ")
    ll = append_fixed2(lbl, ll, vd85_psnr)
    ll = append_str(lbl, ll, " DB | ")
    ll = append_fixed2(lbl, ll, (vd85_bytes * 800u64) / (npix as u64))
    ll = append_str(lbl, ll, " BPP")
    draw_text_buf(rgba, cw, ch, 1218usize, 422usize, lbl, ll, 2usize, 34u8, 211u8, 238u8)

    // Bottom Left: Rate-Distortion Curve (x=36..788, y=476..864)
    draw_fill_rect(rgba, cw, ch, 36usize, 476usize, 752usize, 388usize, 15u8, 22u8, 42u8)
    draw_rect_border(rgba, cw, ch, 36usize, 476usize, 752usize, 388usize, 37u8, 99u8, 235u8)
    draw_text(rgba, cw, ch, 58usize, 494usize, "VARDCT RATE-DISTORTION CURVE (Q=25..96)", 2usize, 56u8, 189u8, 248u8, lbl)

    let gx0: usize = 112usize
    let gy0: usize = 536usize
    let gw: usize = 636usize
    let gh: usize = 264usize
    draw_fill_rect(rgba, cw, ch, gx0, gy0, gw, gh, 9u8, 13u8, 26u8)
    for gi in 0usize..5usize {
      let yy: usize = gy0 + (gi * gh) / 4usize
      draw_fill_rect(rgba, cw, ch, gx0, yy, gw, 1usize, 30u8, 41u8, 69u8)
      let db_val: u64 = 52u64 - (gi as u64) * 7u64
      ll = append_u64(lbl, 0usize, db_val)
      ll = append_str(lbl, ll, "DB")
      draw_text_buf(rgba, cw, ch, 48usize, yy - 6usize, lbl, ll, 2usize, 148u8, 163u8, 184u8)
    }
    draw_text(rgba, cw, ch, gx0 + 200usize, 822usize, "BITRATE (BPP) ->", 2usize, 148u8, 163u8, 184u8, lbl)

    let max_bpp: u64 = if rd_bpp[6usize] > 100u64 { (rd_bpp[6usize] * 115u64) / 100u64 } else { 400u64 }
    let mut px_pts = alloc<i32>(7usize) in dr
    let mut py_pts = alloc<i32>(7usize) in dr
    for qi in 0usize..7usize {
      let bx: usize = gx0 + 16usize + (((rd_bpp[qi] * ((gw - 32usize) as u64)) / max_bpp) as usize)
      let mut ps_clamped: u64 = rd_psnr[qi]
      if ps_clamped < 2400u64 { ps_clamped = 2400u64 }
      if ps_clamped > 5200u64 { ps_clamped = 5200u64 }
      let by: usize = gy0 + gh - ((((ps_clamped - 2400u64) * (gh as u64)) / 2800u64) as usize)
      px_pts[qi] = bx as i32
      py_pts[qi] = by as i32
    }
    for qi in 0usize..6usize {
      draw_line(rgba, cw, ch, px_pts[qi], py_pts[qi], px_pts[qi + 1usize], py_pts[qi + 1usize], 34u8, 211u8, 238u8)
    }
    for qi in 0usize..7usize {
      draw_fill_rect(rgba, cw, ch, (px_pts[qi] - 5i32) as usize, (py_pts[qi] - 5i32) as usize, 11usize, 11usize, 168u8, 85u8, 247u8)
      draw_fill_rect(rgba, cw, ch, (px_pts[qi] - 2i32) as usize, (py_pts[qi] - 2i32) as usize, 5usize, 5usize, 226u8, 232u8, 240u8)
    }

    // Bottom Right: Compression Bars & Architecture Telemetry (x=812..1564, y=476..864)
    draw_fill_rect(rgba, cw, ch, 812usize, 476usize, 752usize, 388usize, 15u8, 22u8, 42u8)
    draw_rect_border(rgba, cw, ch, 812usize, 476usize, 752usize, 388usize, 124u8, 58u8, 237u8)
    draw_text(rgba, cw, ch, 834usize, 494usize, "BITRATE COMPARISON & PIPELINE TELEMETRY", 2usize, 168u8, 85u8, 247u8, lbl)

    let bar_x: usize = 1090usize
    let bar_max_w: usize = 340usize
    let mod_bpp: u64 = ((mod_bytes as u64) * 800u64) / (npix as u64)

    // 5 clean horizontal bars
    let mut b_y = [540usize, 588usize, 636usize, 684usize, 732usize]
    let mut b_val = [3200u64, mod_bpp, rd_bpp[6usize], rd_bpp[4usize], rd_bpp[1usize]]
    for bi in 0usize..5usize {
      let y: usize = b_y[bi]
      if bi == 0usize { draw_text(rgba, cw, ch, 834usize, y + 6usize, "RAW RGBA8", 2usize, 203u8, 213u8, 225u8, lbl) }
      else if bi == 1usize { draw_text(rgba, cw, ch, 834usize, y + 6usize, "MODULAR LOSSLESS", 2usize, 56u8, 189u8, 248u8, lbl) }
      else if bi == 2usize { draw_text(rgba, cw, ch, 834usize, y + 6usize, "VARDCT Q=96", 2usize, 168u8, 85u8, 247u8, lbl) }
      else if bi == 3usize { draw_text(rgba, cw, ch, 834usize, y + 6usize, "VARDCT Q=85", 2usize, 34u8, 211u8, 238u8, lbl) }
      else { draw_text(rgba, cw, ch, 834usize, y + 6usize, "VARDCT Q=45", 2usize, 37u8, 99u8, 235u8, lbl) }

      draw_fill_rect(rgba, cw, ch, bar_x, y, bar_max_w, 26usize, 24u8, 33u8, 58u8)
      let mut bw: usize = ((b_val[bi] * (bar_max_w as u64)) / 3200u64) as usize
      if bw < 6usize { bw = 6usize }
      if bw > bar_max_w { bw = bar_max_w }
      let r8: u8 = if bi == 0usize { 100u8 } else if bi == 1usize { 56u8 } else if bi == 2usize { 168u8 } else if bi == 3usize { 34u8 } else { 37u8 }
      let g8: u8 = if bi == 0usize { 116u8 } else if bi == 1usize { 189u8 } else if bi == 2usize { 85u8 } else if bi == 3usize { 211u8 } else { 99u8 }
      let b8: u8 = if bi == 0usize { 139u8 } else if bi == 1usize { 248u8 } else if bi == 2usize { 247u8 } else if bi == 3usize { 238u8 } else { 235u8 }
      draw_fill_rect(rgba, cw, ch, bar_x, y, bw, 26usize, r8, g8, b8)

      ll = append_fixed2(lbl, 0usize, b_val[bi])
      ll = append_str(lbl, ll, " BPP")
      draw_text_buf(rgba, cw, ch, bar_x + bar_max_w + 14usize, y + 6usize, lbl, ll, 2usize, 226u8, 232u8, 240u8)
    }

    draw_fill_rect(rgba, cw, ch, 834usize, 782usize, 706usize, 60usize, 10u8, 15u8, 30u8)
    draw_rect_border(rgba, cw, ch, 834usize, 782usize, 706usize, 60usize, 34u8, 211u8, 238u8)
    draw_text(rgba, cw, ch, 852usize, 796usize, "VERIFIED: 0 UNSAFE | 0 UNPROVEN | IEEE CRC-32 + CRC-32C", 2usize, 34u8, 211u8, 238u8, lbl)
    draw_text(rgba, cw, ch, 852usize, 820usize, "12-BIT rANS (16B RENORM) | CLAMPEDGRAD | 8x8 ADAPTIVE Q", 2usize, 56u8, 189u8, 248u8, lbl)

    if !write_png_rgba_file(path_z, rgba, cw, ch, crc_ieee) {
      stderr_str("phase_jpeg_xl: failed to write PNG\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("RENDER_PNG")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" 1600x900 RGBA8 modular_bytes="); stdout_u64(mod_bytes as u64)
    stdout_str(" vardct85_bytes="); stdout_u64(vd85_bytes)
    stdout_str(" vardct85_psnr="); stdout_fixed2(vd85_psnr)
    stdout_str("dB\n")
    0i32
  }
}

// ============================================================================
// Section 9: Selftest, Parallel Multi-Tile Bench (par for), and CLI Entrypoint
// ============================================================================

fn run_selftest(
  s2l: &[f64], l2s: &[u8], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32], color: bool
) -> i32
  requires s2l.len() >= 256usize && l2s.len() >= 4096usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  let mut passed: usize = 0usize
  let total: usize = 16usize
  let mut dig: u64 = 14695981039346656037u64

  region sr {
    let mut px = alloc<u32>(16384usize) in sr
    let mut dec = alloc<u32>(16384usize) in sr
    let mut enc = alloc<u8>(131072usize) in sr
    let mut hdr = alloc<usize>(8usize) in sr

    // Cases 0..5: Modular lossless bit-exact across odd/even dims & squeeze 0..3
    let mut ws = [1usize, 7usize, 19usize, 33usize, 64usize, 128usize]
    let mut hs = [1usize, 5usize, 13usize, 29usize, 64usize, 96usize]
    let mut sqs = [0usize, 1usize, 2usize, 2usize, 3usize, 2usize]
    for ci in 0usize..6usize {
      let w: usize = ws[ci]
      let h: usize = hs[ci]
      let n: usize = w * h
      if w * h <= px.len() && n <= px.len() && n <= dec.len() {
        gen_corpus_image(ci, w, h, px)
        let el: i64 = jxl_encode_modular(px, w, h, sqs[ci], crc_ieee, crc_cast, enc)
        if el > HDR_SIZE as i64 {
          let rc: i64 = jxl_decode_mem(enc, el as usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr)
          if rc == ERR_OK && hdr[3usize] == w && hdr[4usize] == h && pixels_equal(px, dec, n) {
            passed = passed + 1usize
            dig = wrapping_mul(dig ^ fnv1a_bytes(enc, 0usize, el as usize), 1099511628211u64)
          }
        }
      }
    }

    // Cases 6..9: VarDCT monotonic PSNR across Q=30,60,85,95 on 64x64 + non-multiple-of-8 37x29
    let mut vqs = [30u8, 60u8, 85u8, 95u8]
    let mut prev_psnr: u64 = 0u64
    gen_corpus_image(0usize, 64usize, 64usize, px)
    for qi in 0usize..4usize {
      let w: usize = if qi == 3usize { 37usize } else { 64usize }
      let h: usize = if qi == 3usize { 29usize } else { 64usize }
      let n: usize = w * h
      if qi == 3usize && w * h <= px.len() { gen_corpus_image(2usize, w, h, px) }
      if w * h <= px.len() && n <= px.len() && n <= dec.len() {
        let el: i64 = jxl_encode_vardct(px, w, h, vqs[qi], s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, enc)
        if el > HDR_SIZE as i64 {
          let rc: i64 = jxl_decode_mem(enc, el as usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr)
          let ps: u64 = compute_psnr_x100(px, dec, n)
          let ok_q: bool = if qi == 3usize { ps >= 3000u64 } else { ps > prev_psnr && ps >= 2400u64 }
          if rc == ERR_OK && ok_q {
            passed = passed + 1usize
            if qi < 3usize { prev_psnr = ps }
            dig = wrapping_mul(dig ^ fnv1a_bytes(enc, 0usize, el as usize) ^ fnv1a_u32s(dec, n), 1099511628211u64)
          }
        }
      }
    }

    // Cases 10..15: 6 fail-closed negative controls
    gen_corpus_image(1usize, 16usize, 16usize, px)
    let el_good: i64 = jxl_encode_modular(px, 16usize, 16usize, 1usize, crc_ieee, crc_cast, enc)
    let glen: usize = el_good as usize

    // 10: Bad magic
    let mut bad = alloc<u8>(glen + 8usize) in sr
    if glen < 32usize || glen >= bad.len() || glen > enc.len() { return 1i32 }
    for k in 0usize..glen {
      if k >= bad.len() || k >= enc.len() { return 1i32 }
      bad[k] = enc[k]
    }
    bad[0usize] = 0u8
    if jxl_decode_mem(bad, glen, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_BAD_MAGIC { passed = passed + 1usize }

    // 11: Bad header CRC
    for k in 0usize..glen {
      if k >= bad.len() || k >= enc.len() { return 1i32 }
      bad[k] = enc[k]
    }
    if 28usize >= bad.len() { return 1i32 }
    bad[28usize] = bad[28usize] ^ 1u8
    if jxl_decode_mem(bad, glen, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_BAD_CRC { passed = passed + 1usize }

    // 12: Bad payload CRC-32C
    for k in 0usize..glen {
      if k >= bad.len() || k >= enc.len() { return 1i32 }
      bad[k] = enc[k]
    }
    if 40usize >= bad.len() { return 1i32 }
    bad[40usize] = bad[40usize] ^ 1u8
    if jxl_decode_mem(bad, glen, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_BAD_CRC { passed = passed + 1usize }

    // 13: Truncated bitstream
    if jxl_decode_mem(enc, glen - 5usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_TRUNCATED { passed = passed + 1usize }

    // 14: Trailing garbage
    for k in 0usize..glen {
      if k >= bad.len() || k >= enc.len() { return 1i32 }
      bad[k] = enc[k]
    }
    bad[glen] = 255u8
    if jxl_decode_mem(bad, glen + 1usize, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_TRAILING { passed = passed + 1usize }

    // 15: Corrupted rANS stream with re-signed valid CRCs (proves rANS decoder itself fails closed!)
    for k in 0usize..glen {
      if k >= bad.len() || k >= enc.len() { return 1i32 }
      bad[k] = enc[k]
    }
    if 38usize >= bad.len() { return 1i32 }
    let nused0: usize = bad[38usize] as usize
    let rstate_off: usize = 32usize + 6usize + 1usize + nused0 * 3usize + 8usize
    if rstate_off + 3usize >= bad.len() { return 1i32 }
    bad[rstate_off] = bad[rstate_off] ^ 255u8
    bad[rstate_off + 2usize] = 0u8
    bad[rstate_off + 3usize] = 0u8
    let plen: usize = glen - 32usize
    store_le32(bad, 24usize, crc32_calc(crc_cast, bad, 32usize, plen))
    store_le32(bad, 28usize, crc32_calc(crc_ieee, bad, 0usize, 28usize))
    if jxl_decode_mem(bad, glen, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec, hdr) == ERR_BAD_STREAM { passed = passed + 1usize }
  }

  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("SELFTEST ")
  stdout_esc(color, "\x1b[0m")
  stdout_u64(passed as u64)
  stdout_str("/")
  stdout_u64(total as u64)
  if passed == total { stdout_str(" PASS digest=") } else { stdout_str(" FAIL digest=") }
  stdout_hex64(dig)
  stdout_str("\n")
  if passed == total { 0i32 } else { 1i32 }
}

#tile(128)
fn bench_gen_par(n_tiles: usize, w: usize, h: usize, npix: usize, corpus: &mut [u32]) -> () {
  par for i in 0usize..n_tiles {
    let cs: &mut [u32] = &mut corpus[i * npix..(i + 1usize) * npix]
    if w * h <= cs.len() {
      gen_corpus_image(i, w, h, cs)
    }
  }
}

fn bench_enc_chunk(
  c: usize, per_c: usize, w: usize, h: usize, npix: usize, enc_stride: usize,
  corpus_c: &[u32], s2l: &[f64], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  enc_pool_c: &mut [u8], enc_lens_c: &mut [i64]
) -> ()
  requires s2l.len() >= 256usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  let n_blocks: usize = ((w + 7usize) >> 3usize) * ((h + 7usize) >> 3usize)
  region wr {
    let mut c0 = alloc<i32>(npix) in wr
    let mut c1 = alloc<i32>(npix) in wr
    let mut c2 = alloc<i32>(npix) in wr
    let mut c3 = alloc<i32>(npix) in wr
    let mut tmp = alloc<i32>(npix) in wr
    let mut tokens = alloc<u8>(npix) in wr
    let mut hist = alloc<u32>(64usize) in wr
    let mut rbuf = alloc<u8>(npix * 2usize + 16usize) in wr
    let mut ebuf = alloc<u8>(npix * 3usize + 16usize) in wr
    let mut px_x = alloc<f64>(npix) in wr
    let mut px_y = alloc<f64>(npix) in wr
    let mut px_b = alloc<f64>(npix) in wr
    let mut qmat = alloc<f64>(192usize) in wr
    let mut iqmat = alloc<f64>(192usize) in wr
    let mut blk_q = alloc<u8>(n_blocks) in wr
    let mut blk_in = alloc<f64>(64usize) in wr
    let mut blk_dct = alloc<f64>(64usize) in wr
    let mut blk_tmp = alloc<f64>(64usize) in wr
    let mut q_all = alloc<i32>(3usize * n_blocks * 64usize) in wr
    if w * h > c0.len() || w * h > c1.len() || w * h > c2.len() || w * h > c3.len() || w * h > tmp.len() || w * h > tokens.len() || (w * h) * 2usize + 16usize > rbuf.len() || (w * h) * 3usize + 16usize > ebuf.len() {
      return
    }
    for k in 0usize..per_c {
      let gi: usize = c * per_c + k
      let px_s: &[u32] = &corpus_c[k * npix..(k + 1usize) * npix]
      let mut el: i64 = ERR_CAPACITY
      if w * h <= px_s.len() {
        el = if (gi & 1usize) == 0usize {
          jxl_encode_modular_ws(px_s, w, h, 2usize, crc_ieee, crc_cast,
            &mut enc_pool_c[k * enc_stride..(k + 1usize) * enc_stride],
            c0, c1, c2, c3, tmp, tokens, hist, rbuf, ebuf)
        } else {
          jxl_encode_vardct_ws(px_s, w, h, 85u8, s2l, cbrt_seed, cbrt_bias, zz,
            crc_ieee, crc_cast, &mut enc_pool_c[k * enc_stride..(k + 1usize) * enc_stride],
            px_x, px_y, px_b, qmat, iqmat, blk_q, blk_in, blk_dct, blk_tmp, q_all,
            tokens, hist, rbuf, ebuf, c0, tmp)
        }
      }
      enc_lens_c[k] = el
    }
  }
}

#tile(128)
fn bench_enc_par(
  n_tiles: usize, w: usize, h: usize, npix: usize, enc_stride: usize,
  corpus: &[u32], s2l: &[f64], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  enc_pool: &mut [u8], enc_lens: &mut [i64]
) -> ()
  requires s2l.len() >= 256usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  par for i in 0usize..n_tiles {
    let px_s: &[u32] = &corpus[i * npix..(i + 1usize) * npix]
    let mut el: i64 = ERR_CAPACITY
    if w * h <= px_s.len() {
      el = if (i & 1usize) == 0usize {
        jxl_encode_modular(px_s, w, h, 2usize, crc_ieee, crc_cast,
          &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride])
      } else {
        jxl_encode_vardct(px_s, w, h, 85u8, s2l, cbrt_seed, cbrt_bias, zz,
          crc_ieee, crc_cast, &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride])
      }
    }
    enc_lens[i] = el
  }
}

fn bench_dec_chunk(
  per_c: usize, npix: usize, enc_stride: usize,
  enc_pool_c: &[u8], enc_lens_c: &[i64],
  l2s: &[u8], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  dec_pool_c: &mut [u32], dec_rc_c: &mut [i64]
) -> ()
  requires l2s.len() >= 4096usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  region wr {
    let mut hdr = alloc<usize>(8usize) in wr
    let mut c0 = alloc<i32>(npix) in wr
    let mut c1 = alloc<i32>(npix) in wr
    let mut c2 = alloc<i32>(npix) in wr
    let mut c3 = alloc<i32>(npix) in wr
    let mut tmp = alloc<i32>(npix) in wr
    let mut lut = alloc<u32>(4096usize) in wr
    let mut px_x = alloc<f64>(npix) in wr
    let mut px_y = alloc<f64>(npix) in wr
    let mut px_b = alloc<f64>(npix) in wr
    let mut blk_q = alloc<u8>(1024usize) in wr
    let mut alpha = alloc<u8>(npix) in wr
    let mut blk_dct = alloc<f64>(64usize) in wr
    let mut blk_out = alloc<f64>(64usize) in wr
    let mut blk_tmp = alloc<f64>(64usize) in wr
    let mut qmat = alloc<f64>(192usize) in wr
    let mut iqmat = alloc<f64>(192usize) in wr
    for k in 0usize..per_c {
      dec_rc_c[k] = jxl_decode_mem_ws(
        &enc_pool_c[k * enc_stride..(k + 1usize) * enc_stride], enc_lens_c[k] as usize,
        l2s, cbrt_bias, zz, crc_ieee, crc_cast,
        &mut dec_pool_c[k * npix..(k + 1usize) * npix], hdr,
        c0, c1, c2, c3, tmp, lut, px_x, px_y, px_b, blk_q, alpha, blk_dct, blk_out, blk_tmp, qmat, iqmat
      )
    }
  }
}

#tile(128)
fn bench_dec_par(
  n_tiles: usize, npix: usize, enc_stride: usize,
  enc_pool: &[u8], enc_lens: &[i64],
  l2s: &[u8], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32],
  dec_pool: &mut [u32], dec_rc: &mut [i64]
) -> ()
  requires l2s.len() >= 4096usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  par for i in 0usize..n_tiles {
    region dr {
      let mut hdr = alloc<usize>(8usize) in dr
      dec_rc[i] = jxl_decode_mem(
        &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize,
        l2s, cbrt_bias, zz, crc_ieee, crc_cast,
        &mut dec_pool[i * npix..(i + 1usize) * npix], hdr
      )
    }
  }
}

fn run_bench(
  n_tiles: usize, jobs: usize,
  s2l: &[f64], l2s: &[u8], cbrt_seed: &[f64], cbrt_bias: f64, zz: &[usize],
  crc_ieee: &[u32], crc_cast: &[u32], color: bool
) -> i32
  requires s2l.len() >= 256usize && l2s.len() >= 4096usize && cbrt_seed.len() >= 65usize && zz.len() >= 64usize
  requires crc_ieee.len() >= 256usize && crc_cast.len() >= 256usize
{
  let w: usize = 256usize
  let h: usize = 256usize
  let npix: usize = w * h
  let enc_stride: usize = npix * 5usize + 4096usize

  region br {
    let mut corpus = alloc<u32>(n_tiles * npix) in br
    if jobs > 1usize {
      bench_gen_par(n_tiles, w, h, npix, corpus)
    } else {
      for i in 0usize..n_tiles {
        let cs: &mut [u32] = &mut corpus[i * npix..(i + 1usize) * npix]
        if w * h <= cs.len() { gen_corpus_image(i, w, h, cs) }
      }
    }

    let mut enc_pool = alloc<u8>(n_tiles * enc_stride) in br
    let mut enc_lens = alloc<i64>(n_tiles) in br
    let mut dec_pool = alloc<u32>(n_tiles * npix) in br
    let mut dec_rc = alloc<i64>(n_tiles) in br

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_enc_par(n_tiles, w, h, npix, enc_stride, corpus, s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, enc_pool, enc_lens)
    } else {
      bench_enc_chunk(0usize, n_tiles, w, h, npix, enc_stride, corpus, s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, enc_pool, enc_lens)
    }
    let t1: u64 = now_ns()

    let mut total_jxl: u64 = 0u64
    for i in 0usize..n_tiles {
      if enc_lens[i] <= HDR_SIZE as i64 {
        stderr_str("phase_jpeg_xl: encode failed during bench\n")
        return 1i32
      }
      total_jxl = total_jxl + (enc_lens[i] as u64)
    }

    let t2: u64 = now_ns()
    if jobs > 1usize {
      bench_dec_par(n_tiles, npix, enc_stride, enc_pool, enc_lens, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec_pool, dec_rc)
    } else {
      bench_dec_chunk(n_tiles, npix, enc_stride, enc_pool, enc_lens, l2s, cbrt_bias, zz, crc_ieee, crc_cast, dec_pool, dec_rc)
    }
    let t3: u64 = now_ns()

    let mut jxl_dig: u64 = 14695981039346656037u64
    let mut px_dig: u64 = 14695981039346656037u64
    let mut psnr_sum: u64 = 0u64
    let mut psnr_cnt: u64 = 0u64
    for i in 0usize..n_tiles {
      if dec_rc[i] != ERR_OK {
        stderr_str("phase_jpeg_xl: decode failed during bench\n")
        return 1i32
      }
      if (i & 1usize) == 0usize {
        let c_s: &[u32] = &corpus[i * npix..(i + 1usize) * npix]
        let d_s: &[u32] = &dec_pool[i * npix..(i + 1usize) * npix]
        if npix <= c_s.len() && npix <= d_s.len() {
          if !pixels_equal(c_s, d_s, npix) {
            stderr_str("phase_jpeg_xl: modular lossless mismatch during bench\n")
            return 1i32
          }
        } else {
          stderr_str("phase_jpeg_xl: modular lossless mismatch during bench\n")
          return 1i32
        }
      } else {
        let c_s: &[u32] = &corpus[i * npix..(i + 1usize) * npix]
        let d_s: &[u32] = &dec_pool[i * npix..(i + 1usize) * npix]
        if npix <= c_s.len() && npix <= d_s.len() {
          psnr_sum = psnr_sum + compute_psnr_x100(c_s, d_s, npix)
          psnr_cnt = psnr_cnt + 1u64
        }
      }
      jxl_dig = wrapping_mul(jxl_dig ^ fnv1a_bytes(&enc_pool[i * enc_stride..(i + 1usize) * enc_stride], 0usize, enc_lens[i] as usize), 1099511628211u64)
      px_dig = wrapping_mul(px_dig ^ fnv1a_u32s(&dec_pool[i * npix..(i + 1usize) * npix], npix), 1099511628211u64)
    }
    let comb_dig: u64 = wrapping_mul(jxl_dig ^ px_dig, 1099511628211u64)
    let raw_bytes: u64 = (n_tiles * npix * 4usize) as u64
    let tot_px: u64 = (n_tiles * npix) as u64
    let enc_us: u64 = (t1 - t0) / 1000u64
    let dec_us: u64 = (t3 - t2) / 1000u64
    let tot_us: u64 = enc_us + dec_us
    let enc_mpx100: u64 = if enc_us > 0u64 { (tot_px * 100u64) / enc_us } else { 0u64 }
    let dec_mpx100: u64 = if dec_us > 0u64 { (tot_px * 100u64) / dec_us } else { 0u64 }
    let avg_psnr: u64 = if psnr_cnt > 0u64 { psnr_sum / psnr_cnt } else { 9999u64 }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" tiles="); stdout_u64(n_tiles as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_bytes)
    stdout_str(" jxl_bytes="); stdout_u64(total_jxl)
    stdout_str(" ratio="); stdout_fixed2((total_jxl * 10000u64) / raw_bytes)
    stdout_str("% vardct_psnr="); stdout_fixed2(avg_psnr)
    stdout_str("dB enc_ms="); stdout_fixed2(enc_us / 10u64)
    stdout_str(" dec_ms="); stdout_fixed2(dec_us / 10u64)
    stdout_str(" total_ms="); stdout_fixed2(tot_us / 10u64)
    stdout_str(" enc_mpx="); stdout_fixed2(enc_mpx100)
    stdout_str(" dec_mpx="); stdout_fixed2(dec_mpx100)
    stdout_str(" jxl_digest="); stdout_hex64(jxl_dig)
    stdout_str(" px_digest="); stdout_hex64(px_dig)
    stdout_str(" digest="); stdout_hex64(comb_dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_jpeg_xl")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase JPEG XL Modular + VarDCT Image Codec Core\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_jpeg_xl [--no-color] selftest [--no-color]\n")
  stdout_str("  phase_jpeg_xl [--no-color] encode <in.pam|in.ppm> <out.jxl> [--modular|--vardct] [--quality 1..100] [--levels 0..4] [--no-color]\n")
  stdout_str("  phase_jpeg_xl [--no-color] decode <in.jxl> <out.pam|out.ppm|out.png> [--no-color]\n")
  stdout_str("  phase_jpeg_xl [--no-color] bench [--tiles N] [--jobs J] [--no-color]\n")
  stdout_str("  phase_jpeg_xl [--no-color] render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_ieee = alloc<u32>(1024usize) in mr
    let mut crc_cast = alloc<u32>(1024usize) in mr
    init_crc_table(crc_ieee, 3988292384u32)
    init_crc_table(crc_cast, 2197175160u32)

    let mut s2l = alloc<f64>(256usize) in mr
    let mut l2s = alloc<u8>(4096usize) in mr
    init_srgb_luts(s2l, l2s)

    let mut cbrt_seed = alloc<f64>(65usize) in mr
    init_cbrt_seed(cbrt_seed)
    let cbrt_bias: f64 = cbrt_fast_det(XYB_BIAS, cbrt_seed)

    let mut zz = alloc<usize>(64usize) in mr
    init_zigzag(zz)

    if argc < 2usize {
      stderr_str("phase_jpeg_xl: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut mode: u8 = MODE_MODULAR
    let mut quality: u8 = 85u8
    let mut levels: usize = 2usize
    let mut n_tiles: usize = 128usize
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_jpeg_xl: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_jpeg_xl: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--modular") {
        mode = MODE_MODULAR
      } else if arg_eq(tmp, alen, "--vardct") {
        mode = MODE_VARDCT
      } else if arg_eq(tmp, alen, "--quality") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jpeg_xl: --quality requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_jpeg_xl: invalid --quality\n"); return 2i32 }
        let qv: i64 = parse_u64_strict(tmp, vn as usize)
        if qv < 1i64 || qv > 100i64 { stderr_str("phase_jpeg_xl: --quality must be 1..100\n"); return 2i32 }
        quality = qv as u8
      } else if arg_eq(tmp, alen, "--levels") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jpeg_xl: --levels requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_jpeg_xl: invalid --levels\n"); return 2i32 }
        let lv: i64 = parse_u64_strict(tmp, vn as usize)
        if lv < 0i64 || lv > (MAX_SQUEEZE as i64) { stderr_str("phase_jpeg_xl: --levels must be 0..4\n"); return 2i32 }
        levels = lv as usize
      } else if arg_eq(tmp, alen, "--tiles") || arg_eq(tmp, alen, "--images") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jpeg_xl: --tiles requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_jpeg_xl: invalid --tiles\n"); return 2i32 }
        let tv: i64 = parse_u64_strict(tmp, vn as usize)
        if tv < 1i64 || tv > 4096i64 { stderr_str("phase_jpeg_xl: --tiles must be 1..4096\n"); return 2i32 }
        n_tiles = tv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_jpeg_xl: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_jpeg_xl: invalid --jobs\n"); return 2i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 64i64 { stderr_str("phase_jpeg_xl: --jobs must be 1..64\n"); return 2i32 }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_jpeg_xl: unknown flag\n")
        return 2i32
      } else {
        if cmd_len == 0usize {
          if alen >= 63usize { stderr_str("phase_jpeg_xl: unknown command\n"); return 2i32 }
          for k in 0usize..alen { cmd[k] = tmp[k] }
          cmd[alen] = 0u8
          cmd_len = alen
        } else if pos1_len == 0usize {
          for k in 0usize..alen { pos1[k] = tmp[k] }
          pos1[alen] = 0u8
          pos1_len = alen
        } else if pos2_len == 0usize {
          for k in 0usize..alen { pos2[k] = tmp[k] }
          pos2[alen] = 0u8
          pos2_len = alen
        } else {
          stderr_str("phase_jpeg_xl: too many positional arguments\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if cmd_len == 0usize {
      stderr_str("phase_jpeg_xl: missing command\n")
      return 2i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_jpeg_xl: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(s2l, l2s, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, color)
    } else if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_jpeg_xl: bench takes no positional args\n"); return 2i32 }
      return run_bench(n_tiles, jobs, s2l, l2s, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, color)
    } else if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_jpeg_xl: render-png requires <out.png>\n")
        return 2i32
      }
      return render_quantum_dashboard(pos1, s2l, l2s, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, color)
    } else if arg_eq(cmd, cmd_len, "encode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_jpeg_xl: encode requires <in.pam|in.ppm> <out.jxl>\n")
        return 2i32
      }
      let fsz: i64 = read_file_size(pos1)
      if fsz <= 0i64 { stderr_str("phase_jpeg_xl: cannot read input file\n"); return 1i32 }
      let ulen: usize = fsz as usize
      region er {
        let mut fbuf = alloc<u8>(ulen) in er
        if !read_file_into(pos1, fbuf, ulen) { stderr_str("phase_jpeg_xl: read error\n"); return 1i32 }
        let mut info = alloc<usize>(4usize) in er
        if !parse_pnm_header(fbuf, ulen, info) { stderr_str("phase_jpeg_xl: invalid PAM/PPM input\n"); return 1i32 }
        let w: usize = info[0usize]
        let h: usize = info[1usize]
        let npix: usize = w * h
        let pnm_depth: usize = info[2usize]
        let pnm_off: usize = info[3usize]
        let mut px = alloc<u32>(npix) in er
        if w * h <= px.len() && pnm_off + (w * h) * pnm_depth <= fbuf.len() {
          load_pnm_pixels(fbuf, w, h, pnm_depth, pnm_off, px)
        } else {
          stderr_str("phase_jpeg_xl: invalid PAM/PPM dimensions\n")
          return 1i32
        }
        let mut out = alloc<u8>(npix * 6usize + 4096usize) in er
        let el: i64 = if mode == MODE_MODULAR {
          jxl_encode_modular(px, w, h, levels, crc_ieee, crc_cast, out)
        } else {
          jxl_encode_vardct(px, w, h, quality, s2l, cbrt_seed, cbrt_bias, zz, crc_ieee, crc_cast, out)
        }
        if el <= HDR_SIZE as i64 { stderr_str("phase_jpeg_xl: encode failed\n"); return 1i32 }
        if !write_file_bytes(pos2, out, el as usize) { stderr_str("phase_jpeg_xl: cannot write output file\n"); return 1i32 }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ENCODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" mode="); stdout_str(if mode == MODE_MODULAR { "modular" } else { "vardct" })
        stdout_str(" dims="); stdout_u64(w as u64); stdout_str("x"); stdout_u64(h as u64)
        stdout_str(" bytes="); stdout_u64(el as u64)
        stdout_str(" digest="); stdout_hex64(fnv1a_bytes(out, 0usize, el as usize))
        stdout_str("\n")
        return 0i32
      }
    } else if arg_eq(cmd, cmd_len, "decode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_jpeg_xl: decode requires <in.jxl> <out.pam|out.ppm|out.png>\n")
        return 2i32
      }
      let fsz: i64 = read_file_size(pos1)
      if fsz <= 0i64 { stderr_str("phase_jpeg_xl: cannot read input file\n"); return 1i32 }
      let ulen: usize = fsz as usize
      region dr {
        let mut fbuf = alloc<u8>(ulen) in dr
        if !read_file_into(pos1, fbuf, ulen) { stderr_str("phase_jpeg_xl: read error\n"); return 1i32 }
        let mut hdr = alloc<usize>(8usize) in dr
        let hrc: i64 = jxl_parse_header(fbuf, ulen, crc_ieee, crc_cast, hdr)
        if hrc != ERR_OK { stderr_str("phase_jpeg_xl: invalid JXL stream\n"); return 1i32 }
        let w: usize = hdr[3usize]
        let h: usize = hdr[4usize]
        let npix: usize = w * h
        let mut px = alloc<u32>(npix) in dr
        let drc: i64 = jxl_decode_mem(fbuf, ulen, l2s, cbrt_bias, zz, crc_ieee, crc_cast, px, hdr)
        if drc != ERR_OK { stderr_str("phase_jpeg_xl: corrupt JXL bitstream\n"); return 1i32 }
        let ok: bool = if ends_with_ci(pos2, pos2_len, ".png") {
          let mut rgba = alloc<u8>(npix * 4usize) in dr
          if (w * h) * 4usize > rgba.len() {
            stderr_str("phase_jpeg_xl: buffer capacity error\n")
            return 1i32
          }
          for i in 0usize..npix {
            let v: u32 = px[i]
            rgba[i * 4usize] = ((v >> 16u32) & 255u32) as u8
            rgba[i * 4usize + 1usize] = ((v >> 8u32) & 255u32) as u8
            rgba[i * 4usize + 2usize] = (v & 255u32) as u8
            rgba[i * 4usize + 3usize] = ((v >> 24u32) & 255u32) as u8
          }
          write_png_rgba_file(pos2, rgba, w, h, crc_ieee)
        } else if ends_with_ci(pos2, pos2_len, ".ppm") {
          if w * h > px.len() { return 1i32 }
          write_ppm_file(pos2, px, w, h)
        } else {
          if w * h > px.len() { return 1i32 }
          write_pam_file(pos2, px, w, h)
        }
        if !ok { stderr_str("phase_jpeg_xl: cannot write output file\n"); return 1i32 }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("DECODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" mode="); stdout_str(if hdr[0usize] == 0usize { "modular" } else { "vardct" })
        stdout_str(" dims="); stdout_u64(w as u64); stdout_str("x"); stdout_u64(h as u64)
        stdout_str(" px_digest="); stdout_hex64(fnv1a_u32s(px, npix))
        stdout_str("\n")
        return 0i32
      }
    } else {
      stderr_str("phase_jpeg_xl: unknown command\n")
      return 2i32
    }
  }
}
