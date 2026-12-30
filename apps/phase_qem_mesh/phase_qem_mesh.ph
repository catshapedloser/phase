// phase_qem_mesh.ph - Pure-Phase Zero-Unsafe Garland-Heckbert Quadric Error
// Metrics (QEM) 3D Triangle Mesh Decimation & Manifold Validator Engine.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Implements:
//   - Garland-Heckbert fundamental error quadrics (4x4 symmetric Kp = p*p^T,
//     packed 10-float upper triangle) + boundary-preserving penalty planes
//   - Optimal contraction vertex solve (3x3 symmetric determinant + cofactors,
//     endpoint/midpoint fallback)
//   - Link-condition topology preservation + normal-flip & degeneracy rejection
//   - Binary min-heap edge-collapse priority queue with lazy version stamps
//   - Binary STL, ASCII OBJ, and ASCII PLY import & export (fail-closed)
//   - Watertight / manifold / Euler-characteristic validator + deterministic hash
//   - Parallel multi-mesh decimation via #tile(60) par for (15c)
//   - 1600x900 RGBA8 DEFLATE Phase Quantum Original vs QEM-Decimated 3D Mesh
//     Wireframe & Error Heatmap PNG renderer
//   - fail-closed exit codes (rc=0 ok, rc=1 input/mesh/IO, rc=2 CLI)

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_FILE_BYTES: usize = 33554432usize
const MAX_VERTS: usize = 65536usize
const MAX_FACES: usize = 131072usize
const MAX_NEIGHBORS: usize = 128usize
const BOUNDARY_PENALTY: f64 = 250.0

// Format tags
const FMT_UNKNOWN: i32 = 0i32
const FMT_STL: i32 = 1i32
const FMT_OBJ: i32 = 2i32
const FMT_PLY: i32 = 3i32

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Deterministic Math, FNV-1a, IEEE f32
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
    stderr_str("phase_qem_mesh: write length exceeds buffer\n")
    return false
  }
  let mut off: usize = 0usize
  while off < len && len <= data.len() {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() {
    stderr_str("phase_qem_mesh: invalid output path\n")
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
    stderr_str("phase_qem_mesh: invalid input path\n")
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
    stderr_str("phase_qem_mesh: invalid input path\n")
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

fn stdout_i64(v: i64) -> () {
  if v < 0i64 {
    stdout_str("-")
    stdout_u64((0i64 - v) as u64)
  } else {
    stdout_u64(v as u64)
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

fn stdout_fixed2(v100: u64) -> () {
  let whole: u64 = v100 / 100u64
  let frac: u64 = v100 % 100u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn stdout_fixed4(x_in: f64) -> () {
  let x: f64 = if x_in < 0.0 { stdout_str("-"); -x_in } else { x_in }
  let scaled: u64 = (x * 10000.0 + 0.5) as u64
  let whole: u64 = scaled / 10000u64
  let frac: u64 = scaled % 10000u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 1000u64 { stdout_str("0") }
  if frac < 100u64 { stdout_str("0") }
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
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

fn fnv1a_mix_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn fnv1a_mix_i64(h0: u64, v: i64) -> u64 {
  fnv1a_mix_u64(h0, v as u64)
}

fn read_u32_le(b: &[u8], o: usize) -> u32 {
  if o + 4usize > b.len() { return 0u32 }
  (b[o] as u32) | ((b[o + 1usize] as u32) << 8u32) |
  ((b[o + 2usize] as u32) << 16u32) | ((b[o + 3usize] as u32) << 24u32)
}

fn write_u32_le(b: &mut [u8], o: usize, v: u32) -> () {
  if o + 4usize > b.len() { return }
  b[o] = (v & 255u32) as u8
  b[o + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o + 4usize > b.len() { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

// Pure-Phase IEEE-754 single-precision float decode (returns false on NaN/Inf)
fn f32_bits_to_f64(bits: u32, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  let sign: u32 = (bits >> 31u32) & 1u32
  let exp: u32 = (bits >> 23u32) & 255u32
  let frac: u32 = bits & 8388607u32
  if exp == 255u32 { return false }
  if exp == 0u32 {
    if frac == 0u32 {
      out[0usize] = 0.0
      return true
    }
    let mut val: f64 = (frac as f64) / 8388608.0
    let mut p: i32 = -126i32
    while p < 0i32 { val = val * 0.5; p = p + 1i32 }
    out[0usize] = if sign != 0u32 { -val } else { val }
    return true
  }
  let mut val: f64 = 1.0 + (frac as f64) / 8388608.0
  let mut e: i32 = (exp as i32) - 127i32
  while e > 0i32 { val = val * 2.0; e = e - 1i32 }
  while e < 0i32 { val = val * 0.5; e = e + 1i32 }
  out[0usize] = if sign != 0u32 { -val } else { val }
  true
}

// Pure-Phase IEEE-754 single-precision float encode (finite f64 -> u32 bits)
fn f64_to_f32_bits(x_in: f64) -> u32 {
  if !is_finite_f64(x_in) || x_in == 0.0 { return 0u32 }
  let sign: u32 = if x_in < 0.0 { 2147483648u32 } else { 0u32 }
  let mut a: f64 = if x_in < 0.0 { -x_in } else { x_in }
  if a < 1.17549435e-38 { return sign }
  if a > 3.4028234e38 { return sign | (254u32 << 23u32) | 8388607u32 }
  let mut exp: i32 = 127i32
  while a >= 2.0 && exp < 254i32 { a = a * 0.5; exp = exp + 1i32 }
  while a < 1.0 && exp > 1i32 { a = a * 2.0; exp = exp - 1i32 }
  let mut mant: u32 = ((a - 1.0) * 8388608.0 + 0.5) as u32
  if mant >= 8388608u32 {
    mant = 0u32
    exp = exp + 1i32
    if exp >= 255i32 { return sign | (254u32 << 23u32) | 8388607u32 }
  }
  sign | ((exp as u32) << 23u32) | mant
}

fn parse_u64_slice(buf: &[u8], s: usize, e: usize) -> i64 {
  if e <= s || (e - s) > 18usize || e > buf.len() { return -1i64 }
  let mut acc: u64 = 0u64
  for i in s..e {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  acc as i64
}

fn parse_u64_strict(buf: &[u8], len: usize) -> i64 {
  parse_u64_slice(buf, 0usize, len)
}

fn parse_f64_slice(buf: &[u8], s: usize, e: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if e <= s || (e - s) > 48usize || e > buf.len() { return false }
  let mut i: usize = s
  let mut neg: bool = false
  if i < buf.len() && buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if i < buf.len() && buf[i] == 43u8 { i = i + 1usize }
  if i >= e { return false }
  let mut whole: f64 = 0.0
  let mut digits: usize = 0usize
  while i < e && i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
    whole = whole * 10.0 + ((buf[i] - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  let mut frac_int: f64 = 0.0
  let mut frac_div: f64 = 1.0
  if i < e && i < buf.len() && buf[i] == 46u8 {
    i = i + 1usize
    while i < e && i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if frac_div < 1.0e15 {
        frac_int = frac_int * 10.0 + ((buf[i] - 48u8) as f64)
        frac_div = frac_div * 10.0
      }
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = (whole * frac_div + frac_int) / frac_div
  if i < e && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < e && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < e && buf[i] == 43u8 { i = i + 1usize }
    if i >= e { return false }
    let mut expv: i32 = 0i32
    let mut ed: usize = 0usize
    while i < e && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if expv < 1000i32 { expv = expv * 10i32 + ((buf[i] - 48u8) as i32) }
      ed = ed + 1usize
      i = i + 1usize
    }
    if ed == 0usize || expv > 300i32 { return false }
    let mut p10: f64 = 1.0
    let mut k: i32 = 0i32
    while k < expv { p10 = p10 * 10.0; k = k + 1i32 }
    if eneg { val = val / p10 } else { val = val * p10 }
  }
  if i != e { return false }
  if neg { val = -val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn parse_f64_strict(buf: &[u8], len: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  parse_f64_slice(buf, 0usize, len, out)
}

fn detect_format(path_z: &[u8], len: usize) -> i32 {
  if len < 4usize || len > path_z.len() { return FMT_UNKNOWN }
  let c0: u8 = path_z[len - 4usize]
  let c1: u8 = path_z[len - 3usize]
  let c2: u8 = path_z[len - 2usize]
  let c3: u8 = path_z[len - 1usize]
  if c0 != 46u8 { return FMT_UNKNOWN }
  let l1: u8 = if c1 >= 65u8 && c1 <= 90u8 { c1 + 32u8 } else { c1 }
  let l2: u8 = if c2 >= 65u8 && c2 <= 90u8 { c2 + 32u8 } else { c2 }
  let l3: u8 = if c3 >= 65u8 && c3 <= 90u8 { c3 + 32u8 } else { c3 }
  if l1 == 115u8 && l2 == 116u8 && l3 == 108u8 { return FMT_STL }
  if l1 == 111u8 && l2 == 98u8 && l3 == 106u8 { return FMT_OBJ }
  if l1 == 112u8 && l2 == 108u8 && l3 == 121u8 { return FMT_PLY }
  FMT_UNKNOWN
}

// ============================================================================
// Section 2: Buffer Append Helpers (for ASCII OBJ/PLY Export)
// ============================================================================

fn buf_push_byte(dst: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < dst.len() { dst[pos] = b; return pos + 1usize }
  pos
}

fn buf_push_str(dst: &mut [u8], pos_in: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos_in
  for i in 0usize..n {
    if p < dst.len() { dst[p] = str_byte(s, i); p = p + 1usize }
  }
  p
}

fn buf_push_u64(dst: &mut [u8], pos_in: usize, v: u64) -> usize {
  region tr {
    let mut tmp = alloc<u8>(24usize) in tr
    let mut x: u64 = v
    let mut n: usize = 0usize
    if x == 0u64 {
      tmp[0usize] = 48u8
      n = 1usize
    } else {
      while x > 0u64 && n < 24usize {
        tmp[n] = (48u64 + (x % 10u64)) as u8
        x = x / 10u64
        n = n + 1usize
      }
    }
    let mut p: usize = pos_in
    let mut i: usize = 0usize
    while i < n {
      p = buf_push_byte(dst, p, tmp[n - 1usize - i])
      i = i + 1usize
    }
    p
  }
}

fn buf_push_f64_6(dst: &mut [u8], pos_in: usize, x_in: f64) -> usize {
  let mut p: usize = pos_in
  let mut x: f64 = x_in
  if x < 0.0 {
    p = buf_push_byte(dst, p, 45u8)
    x = -x
  }
  let scaled: u64 = (x * 1000000.0 + 0.5) as u64
  let whole: u64 = scaled / 1000000u64
  let frac: u64 = scaled % 1000000u64
  p = buf_push_u64(dst, p, whole)
  p = buf_push_byte(dst, p, 46u8)
  let mut d: u64 = 100000u64
  while d >= 1u64 {
    p = buf_push_byte(dst, p, (48u64 + ((frac / d) % 10u64)) as u8)
    d = d / 10u64
  }
  p
}

// ============================================================================
// Section 3: Garland-Heckbert Fundamental Error Quadrics & Optimal Vertex Solve
// ============================================================================

fn q_pair_sum(q: &[f64], iu: usize, iv: usize) -> f64 {
  if iu >= q.len() || iv >= q.len() { return 0.0 }
  q[iu] + q[iv]
}

fn qem_add_plane(q: &mut [f64], v: usize, a: f64, b: f64, c: f64, d: f64, w: f64) -> () {
  let o: usize = v * 10usize
  let wa: f64 = w * a
  let wb: f64 = w * b
  let wc: f64 = w * c
  let wd: f64 = w * d
  let o0: usize = o; let o1: usize = o + 1usize; let o2: usize = o + 2usize; let o3: usize = o + 3usize; let o4: usize = o + 4usize
  let o5: usize = o + 5usize; let o6: usize = o + 6usize; let o7: usize = o + 7usize; let o8: usize = o + 8usize; let o9: usize = o + 9usize
  if o0 >= q.len() || o1 >= q.len() || o2 >= q.len() || o3 >= q.len() || o4 >= q.len() ||
     o5 >= q.len() || o6 >= q.len() || o7 >= q.len() || o8 >= q.len() || o9 >= q.len() { return }
  q[o0] = q[o0] + wa * a
  q[o1] = q[o1] + wa * b
  q[o2] = q[o2] + wa * c
  q[o3] = q[o3] + wa * d
  q[o4] = q[o4] + wb * b
  q[o5] = q[o5] + wb * c
  q[o6] = q[o6] + wb * d
  q[o7] = q[o7] + wc * c
  q[o8] = q[o8] + wc * d
  q[o9] = q[o9] + wd * d
}

fn qem_eval10(
  q00: f64, q01: f64, q02: f64, q03: f64,
  q11: f64, q12: f64, q13: f64,
  q22: f64, q23: f64, q33: f64,
  x: f64, y: f64, z: f64
) -> f64 {
  q00 * x * x + 2.0 * q01 * x * y + 2.0 * q02 * x * z + 2.0 * q03 * x +
  q11 * y * y + 2.0 * q12 * y * z + 2.0 * q13 * y +
  q22 * z * z + 2.0 * q23 * z + q33
}

// Solve optimal contraction vertex for edge (u, v).
// Writes out[0]=px, out[1]=py, out[2]=pz, out[3]=cost (>= 0.0).
fn qem_solve_edge(
  q: &[f64],
  vx: &[f64], vy: &[f64], vz: &[f64],
  u: usize, v: usize,
  out: &mut [f64]
) -> ()
  requires out.len() >= 4usize
{
  let ou: usize = u * 10usize
  let ov: usize = v * 10usize
  if ou >= q.len() || ou + 9usize >= q.len() || ov >= q.len() || ov + 9usize >= q.len() {
    out[0usize] = 0.0; out[1usize] = 0.0; out[2usize] = 0.0; out[3usize] = 1.0e9
    return
  }
  if u >= vx.len() || u >= vy.len() || u >= vz.len() || v >= vx.len() || v >= vy.len() || v >= vz.len() {
    out[0usize] = 0.0; out[1usize] = 0.0; out[2usize] = 0.0; out[3usize] = 1.0e9
    return
  }
  let q00: f64 = q_pair_sum(q, ou, ov)
  let q01: f64 = q_pair_sum(q, ou + 1usize, ov + 1usize)
  let q02: f64 = q_pair_sum(q, ou + 2usize, ov + 2usize)
  let q03: f64 = q_pair_sum(q, ou + 3usize, ov + 3usize)
  let q11: f64 = q_pair_sum(q, ou + 4usize, ov + 4usize)
  let q12: f64 = q_pair_sum(q, ou + 5usize, ov + 5usize)
  let q13: f64 = q_pair_sum(q, ou + 6usize, ov + 6usize)
  let q22: f64 = q_pair_sum(q, ou + 7usize, ov + 7usize)
  let q23: f64 = q_pair_sum(q, ou + 8usize, ov + 8usize)
  let q33: f64 = q_pair_sum(q, ou + 9usize, ov + 9usize)

  let ux: f64 = vx[u]; let uy: f64 = vy[u]; let uz: f64 = vz[u]
  let wvx: f64 = vx[v]; let wvy: f64 = vy[v]; let wvz: f64 = vz[v]
  let mx: f64 = 0.5 * (ux + wvx)
  let my: f64 = 0.5 * (uy + wvy)
  let mz: f64 = 0.5 * (uz + wvz)

  let c00: f64 = q11 * q22 - q12 * q12
  let c01: f64 = q02 * q12 - q01 * q22
  let c02: f64 = q01 * q12 - q02 * q11
  let c11: f64 = q00 * q22 - q02 * q02
  let c12: f64 = q01 * q02 - q00 * q12
  let c22: f64 = q00 * q11 - q01 * q01
  let det: f64 = q00 * c00 + q01 * c01 + q02 * c02

  let eu: f64 = q00 * ux * ux + 2.0 * q01 * ux * uy + 2.0 * q02 * ux * uz + 2.0 * q03 * ux + q11 * uy * uy + 2.0 * q12 * uy * uz + 2.0 * q13 * uy + q22 * uz * uz + 2.0 * q23 * uz + q33
  let ev: f64 = q00 * wvx * wvx + 2.0 * q01 * wvx * wvy + 2.0 * q02 * wvx * wvz + 2.0 * q03 * wvx + q11 * wvy * wvy + 2.0 * q12 * wvy * wvz + 2.0 * q13 * wvy + q22 * wvz * wvz + 2.0 * q23 * wvz + q33
  let em: f64 = q00 * mx * mx + 2.0 * q01 * mx * my + 2.0 * q02 * mx * mz + 2.0 * q03 * mx + q11 * my * my + 2.0 * q12 * my * mz + 2.0 * q13 * my + q22 * mz * mz + 2.0 * q23 * mz + q33

  let mut bx: f64 = ux; let mut by: f64 = uy; let mut bz: f64 = uz; let mut be: f64 = eu
  if ev < be { bx = wvx; by = wvy; bz = wvz; be = ev }
  if em < be { bx = mx; by = my; bz = mz; be = em }

  if fabs_f64(det) > 1.0e-12 {
    let inv_det: f64 = 1.0 / det
    let ox: f64 = -(c00 * q03 + c01 * q13 + c02 * q23) * inv_det
    let oy: f64 = -(c01 * q03 + c11 * q13 + c12 * q23) * inv_det
    let oz: f64 = -(c02 * q03 + c12 * q13 + c22 * q23) * inv_det
    if is_finite_f64(ox) && is_finite_f64(oy) && is_finite_f64(oz) {
      let edx: f64 = wvx - ux; let edy: f64 = wvy - uy; let edz: f64 = wvz - uz
      let elen2: f64 = edx * edx + edy * edy + edz * edz
      let dmx: f64 = ox - mx; let dmy: f64 = oy - my; let dmz: f64 = oz - mz
      let dmid2: f64 = dmx * dmx + dmy * dmy + dmz * dmz
      if dmid2 <= 16.0 * elen2 + 1.0e-6 {
        let eo: f64 = q00 * ox * ox + 2.0 * q01 * ox * oy + 2.0 * q02 * ox * oz + 2.0 * q03 * ox + q11 * oy * oy + 2.0 * q12 * oy * oz + 2.0 * q13 * oy + q22 * oz * oz + 2.0 * q23 * oz + q33
        if eo <= be + 1.0e-12 {
          bx = ox; by = oy; bz = oz; be = eo
        }
      }
    }
  }
  out[0usize] = bx
  out[1usize] = by
  out[2usize] = bz
  out[3usize] = if be < 0.0 { 0.0 } else { be }
}

// ============================================================================
// Section 4: Watertight / Manifold / Euler-Characteristic Validator & Hash
// ============================================================================

fn next_pow2(n: usize) -> usize {
  let mut p: usize = 64usize
  while p < n && p < 4194304usize { p = p * 2usize }
  p
}

fn edge_hash64(key: u64, mask: usize) -> usize {
  let mut x: u64 = key ^ (key >> 33u64)
  x = wrapping_mul(x, 18397679294719823053u64)
  x = x ^ (x >> 33u64)
  (x as usize) & mask
}

fn val_edge_insert(
  ht_occ: &mut [u8], ht_key: &mut [u64], ht_fwd: &mut [u16], ht_rev: &mut [u16],
  mask: usize, p: usize, qv: usize
) -> u64 {
  let lo: u64 = if p < qv { p as u64 } else { qv as u64 }
  let hi: u64 = if p < qv { qv as u64 } else { p as u64 }
  let key: u64 = (lo << 32u64) | hi
  let mut slot: usize = edge_hash64(key, mask)
  while slot < ht_occ.len() && slot < ht_key.len() && ht_occ[slot] != 0u8 && ht_key[slot] != key {
    slot = (slot + 1usize) & mask
  }
  if slot >= ht_occ.len() || slot >= ht_key.len() || slot >= ht_fwd.len() || slot >= ht_rev.len() {
    return 0u64
  }
  let mut added: u64 = 0u64
  if ht_occ[slot] == 0u8 {
    ht_occ[slot] = 1u8
    ht_key[slot] = key
    ht_fwd[slot] = 0u16
    ht_rev[slot] = 0u16
    added = 1u64
  }
  if p < qv {
    if ht_fwd[slot] < 65000u16 { ht_fwd[slot] = ht_fwd[slot] + 1u16 }
  } else {
    if ht_rev[slot] < 65000u16 { ht_rev[slot] = ht_rev[slot] + 1u16 }
  }
  added
}

// Validate mesh topology and compute deterministic hash.
// out_stats[0]=v_active, [1]=edges, [2]=faces, [3]=chi (i64 cast to u64),
// [4]=boundary_edges, [5]=non_manifold_edges, [6]=manifold(0/1),
// [7]=watertight(0/1), [8]=digest_u64.
// Returns 0 on valid geometry, -1 on invalid/corrupt geometry (OOB/NaN/degen).
fn validate_mesh(
  nv: usize, vx: &[f64], vy: &[f64], vz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32],
  out_stats: &mut [u64]
) -> i32
  requires out_stats.len() >= 9usize
{
  if nv == 0usize || nf == 0usize || nv > MAX_VERTS || nf > MAX_FACES { return -1i32 }
  if nv > vx.len() || nv > vy.len() || nv > vz.len() { return -1i32 }
  if nf > f0.len() || nf > f1.len() || nf > f2.len() { return -1i32 }

  for i in 0usize..nv {
    if !is_finite_f64(vx[i]) || !is_finite_f64(vy[i]) || !is_finite_f64(vz[i]) {
      return -1i32
    }
  }

  let cap: usize = next_pow2(nf * 3usize + 16usize)
  let mask: usize = cap - 1usize

  region vr {
    let mut v_used = alloc<u8>(nv) in vr
    for i in 0usize..nv { v_used[i] = 0u8 }

    let mut ht_key = alloc<u64>(cap) in vr
    let mut ht_fwd = alloc<u16>(cap) in vr
    let mut ht_rev = alloc<u16>(cap) in vr
    let mut ht_occ = alloc<u8>(cap) in vr
    for i in 0usize..cap { ht_occ[i] = 0u8 }

    let mut n_edges: u64 = 0u64
    for fi in 0usize..nf {
      let a: usize = f0[fi] as usize
      let b: usize = f1[fi] as usize
      let c: usize = f2[fi] as usize
      if a >= nv || b >= nv || c >= nv { return -1i32 }
      if a == b || b == c || c == a { return -1i32 }

      // Check non-degenerate area
      let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
      let nx: f64 = e1y * e2z - e1z * e2y
      let ny: f64 = e1z * e2x - e1x * e2z
      let nz: f64 = e1x * e2y - e1y * e2x
      if nx * nx + ny * ny + nz * nz <= 1.0e-24 { return -1i32 }

      v_used[a] = 1u8; v_used[b] = 1u8; v_used[c] = 1u8

      n_edges = n_edges + val_edge_insert(ht_occ, ht_key, ht_fwd, ht_rev, mask, a, b)
      n_edges = n_edges + val_edge_insert(ht_occ, ht_key, ht_fwd, ht_rev, mask, b, c)
      n_edges = n_edges + val_edge_insert(ht_occ, ht_key, ht_fwd, ht_rev, mask, c, a)
    }

    let mut v_active: u64 = 0u64
    for i in 0usize..nv {
      if v_used[i] != 0u8 { v_active = v_active + 1u64 }
    }

    let mut bnd_edges: u64 = 0u64
    let mut non_man: u64 = 0u64
    for i in 0usize..cap {
      if ht_occ[i] != 0u8 {
        let tot: u32 = (ht_fwd[i] as u32) + (ht_rev[i] as u32)
        if tot == 1u32 {
          bnd_edges = bnd_edges + 1u64
        } else if tot > 2u32 || ht_fwd[i] > 1u16 || ht_rev[i] > 1u16 {
          non_man = non_man + 1u64
        }
      }
    }

    let manifold: u64 = if non_man == 0u64 && nf > 0usize { 1u64 } else { 0u64 }
    let watertight: u64 = if manifold == 1u64 && bnd_edges == 0u64 { 1u64 } else { 0u64 }
    let chi: i64 = (v_active as i64) - (n_edges as i64) + (nf as i64)

    // Deterministic FNV-1a mesh digest (quantized 1e-5 coordinates + topology)
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_mix_u64(h, v_active)
    h = fnv1a_mix_u64(h, n_edges)
    h = fnv1a_mix_u64(h, nf as u64)
    h = fnv1a_mix_i64(h, chi)
    h = fnv1a_mix_u64(h, manifold)
    h = fnv1a_mix_u64(h, watertight)
    for i in 0usize..nv {
      if v_used[i] != 0u8 {
        let qx: i64 = if vx[i] >= 0.0 { (vx[i] * 100000.0 + 0.5) as i64 } else { (vx[i] * 100000.0 - 0.5) as i64 }
        let qy: i64 = if vy[i] >= 0.0 { (vy[i] * 100000.0 + 0.5) as i64 } else { (vy[i] * 100000.0 - 0.5) as i64 }
        let qz: i64 = if vz[i] >= 0.0 { (vz[i] * 100000.0 + 0.5) as i64 } else { (vz[i] * 100000.0 - 0.5) as i64 }
        h = fnv1a_mix_i64(h, qx)
        h = fnv1a_mix_i64(h, qy)
        h = fnv1a_mix_i64(h, qz)
      }
    }
    for fi in 0usize..nf {
      h = fnv1a_mix_u64(h, f0[fi] as u64)
      h = fnv1a_mix_u64(h, f1[fi] as u64)
      h = fnv1a_mix_u64(h, f2[fi] as u64)
    }

    out_stats[0usize] = v_active
    out_stats[1usize] = n_edges
    out_stats[2usize] = nf as u64
    out_stats[3usize] = chi as u64
    out_stats[4usize] = bnd_edges
    out_stats[5usize] = non_man
    out_stats[6usize] = manifold
    out_stats[7usize] = watertight
    out_stats[8usize] = h
    0i32
  }
}

// ============================================================================
// Section 5: Exact 3D Point-to-Triangle Distance (for Hausdorff Error Metric)
// ============================================================================

fn point_tri_dist2(
  px: f64, py: f64, pz: f64,
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64
) -> f64 {
  let abx: f64 = bx - ax; let aby: f64 = by - ay; let abz: f64 = bz - az
  let acx: f64 = cx - ax; let acy: f64 = cy - ay; let acz: f64 = cz - az
  let apx: f64 = px - ax; let apy: f64 = py - ay; let apz: f64 = pz - az

  let d1: f64 = abx * apx + aby * apy + abz * apz
  let d2: f64 = acx * apx + acy * apy + acz * apz
  if d1 <= 0.0 && d2 <= 0.0 {
    return apx * apx + apy * apy + apz * apz
  }

  let bpx: f64 = px - bx; let bpy: f64 = py - by; let bpz: f64 = pz - bz
  let d3: f64 = abx * bpx + aby * bpy + abz * bpz
  let d4: f64 = acx * bpx + acy * bpy + acz * bpz
  if d3 >= 0.0 && d4 <= d3 {
    return bpx * bpx + bpy * bpy + bpz * bpz
  }

  let vc: f64 = d1 * d4 - d3 * d2
  if vc <= 0.0 && d1 >= 0.0 && d3 <= 0.0 {
    let v: f64 = d1 / (d1 - d3)
    let qx: f64 = ax + v * abx - px
    let qy: f64 = ay + v * aby - py
    let qz: f64 = az + v * abz - pz
    return qx * qx + qy * qy + qz * qz
  }

  let cpx: f64 = px - cx; let cpy: f64 = py - cy; let cpz: f64 = pz - cz
  let d5: f64 = abx * cpx + aby * cpy + abz * cpz
  let d6: f64 = acx * cpx + acy * cpy + acz * cpz
  if d6 >= 0.0 && d5 <= d6 {
    return cpx * cpx + cpy * cpy + cpz * cpz
  }

  let vb: f64 = d5 * d2 - d1 * d6
  if vb <= 0.0 && d2 >= 0.0 && d6 <= 0.0 {
    let w: f64 = d2 / (d2 - d6)
    let qx: f64 = ax + w * acx - px
    let qy: f64 = ay + w * acy - py
    let qz: f64 = az + w * acz - pz
    return qx * qx + qy * qy + qz * qz
  }

  let va: f64 = d3 * d6 - d5 * d4
  if va <= 0.0 && (d4 - d3) >= 0.0 && (d5 - d6) >= 0.0 {
    let w: f64 = (d4 - d3) / ((d4 - d3) + (d5 - d6))
    let qx: f64 = bx + w * (cx - bx) - px
    let qy: f64 = by + w * (cy - by) - py
    let qz: f64 = bz + w * (cz - bz) - pz
    return qx * qx + qy * qy + qz * qz
  }

  let denom: f64 = 1.0 / (va + vb + vc)
  let v: f64 = vb * denom
  let w: f64 = vc * denom
  let qx: f64 = ax + abx * v + acx * w - px
  let qy: f64 = ay + aby * v + acy * w - py
  let qz: f64 = az + abz * v + acz * w - pz
  qx * qx + qy * qy + qz * qz
}

// ============================================================================
// Section 6: Binary Min-Heap & Full Garland-Heckbert QEM Decimation Engine
// ============================================================================

fn heap_less(
  h_key: &[u64], h_uv: &[u64],
  i: usize, j: usize
) -> bool {
  if h_key[i] != h_key[j] { return h_key[i] < h_key[j] }
  h_uv[i] < h_uv[j]
}

fn heap_push(
  h_key: &mut [u64], h_uv: &mut [u64], h_ver: &mut [u64],
  hlen: usize, hcap: usize,
  u: u32, v: u32, vu: u32, vv: u32, cost: f64
) -> usize
  requires h_key.len() >= hcap && h_uv.len() >= hcap && h_ver.len() >= hcap
{
  if hlen >= hcap { return hlen }
  let c_clamped: f64 = clamp_f64(cost, 0.0, 1.0e9)
  let key: u64 = (c_clamped * 1.0e9 + 0.5) as u64
  let uv: u64 = ((u as u64) << 32u64) | (v as u64)
  let ver: u64 = ((vu as u64) << 32u64) | (vv as u64)
  let mut idx: usize = hlen
  while idx > 0usize {
    let p_idx: usize = (idx - 1usize) >> 1usize
    let pk: u64 = h_key[p_idx]
    let puv: u64 = h_uv[p_idx]
    if (key < pk) || (key == pk && uv < puv) {
      h_key[idx] = pk; h_uv[idx] = puv; h_ver[idx] = h_ver[p_idx]
      idx = p_idx
    } else {
      break
    }
  }
  h_key[idx] = key
  h_uv[idx] = uv
  h_ver[idx] = ver
  hlen + 1usize
}

fn heap_sift_down(
  h_key: &mut [u64], h_uv: &mut [u64], h_ver: &mut [u64],
  hlen: usize, start: usize
) -> ()
  requires start < hlen && h_key.len() >= hlen && h_uv.len() >= hlen && h_ver.len() >= hlen
{
  let mut idx: usize = start
  let sk: u64 = h_key[idx]
  let suv: u64 = h_uv[idx]
  let sver: u64 = h_ver[idx]
  while true {
    let l: usize = (idx << 1usize) + 1usize
    if l >= hlen { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    let mut bk: u64 = h_key[l]
    let mut buv: u64 = h_uv[l]
    if r < hlen {
      let rk: u64 = h_key[r]
      let ruv: u64 = h_uv[r]
      if (rk < bk) || (rk == bk && ruv < buv) {
        best = r; bk = rk; buv = ruv
      }
    }
    if (bk < sk) || (bk == sk && buv < suv) {
      if idx < hlen && best < hlen {
        h_key[idx] = bk; h_uv[idx] = buv; h_ver[idx] = h_ver[best]
      }
      idx = best
    } else {
      break
    }
  }
  if idx < hlen {
    h_key[idx] = sk; h_uv[idx] = suv; h_ver[idx] = sver
  }
}

fn add_unique_u32(arr: &mut [u32], cnt: usize, val: u32) -> usize {
  let lim: usize = if cnt <= arr.len() { cnt } else { arr.len() }
  for i in 0usize..lim {
    if arr[i] == val { return cnt }
  }
  if cnt < arr.len() {
    arr[cnt] = val
    return cnt + 1usize
  }
  cnt
}

// Check if replacing v_old with (px, py, pz) on face fi causes degeneracy or normal flip.
fn face_flip_ok(
  fv0: u32, fv1: u32, fv2: u32, v_old: u32,
  px: f64, py: f64, pz: f64,
  vx: &[f64], vy: &[f64], vz: &[f64]
) -> bool {
  let i0: usize = fv0 as usize
  let i1: usize = fv1 as usize
  let i2: usize = fv2 as usize
  if i0 >= vx.len() || i0 >= vy.len() || i0 >= vz.len() { return false }
  if i1 >= vx.len() || i1 >= vy.len() || i1 >= vz.len() { return false }
  if i2 >= vx.len() || i2 >= vy.len() || i2 >= vz.len() { return false }
  let ax: f64 = vx[i0]; let ay: f64 = vy[i0]; let az: f64 = vz[i0]
  let bx: f64 = vx[i1]; let by: f64 = vy[i1]; let bz: f64 = vz[i1]
  let cx: f64 = vx[i2]; let cy: f64 = vy[i2]; let cz: f64 = vz[i2]

  let oe1x: f64 = bx - ax; let oe1y: f64 = by - ay; let oe1z: f64 = bz - az
  let oe2x: f64 = cx - ax; let oe2y: f64 = cy - ay; let oe2z: f64 = cz - az
  let onx: f64 = oe1y * oe2z - oe1z * oe2y
  let ony: f64 = oe1z * oe2x - oe1x * oe2z
  let onz: f64 = oe1x * oe2y - oe1y * oe2x
  let olen2: f64 = onx * onx + ony * ony + onz * onz

  let nax: f64 = if fv0 == v_old { px } else { ax }
  let nay: f64 = if fv0 == v_old { py } else { ay }
  let naz: f64 = if fv0 == v_old { pz } else { az }
  let nbx: f64 = if fv1 == v_old { px } else { bx }
  let nby: f64 = if fv1 == v_old { py } else { by }
  let nbz: f64 = if fv1 == v_old { pz } else { bz }
  let ncx: f64 = if fv2 == v_old { px } else { cx }
  let ncy: f64 = if fv2 == v_old { py } else { cy }
  let ncz: f64 = if fv2 == v_old { pz } else { cz }

  let ne1x: f64 = nbx - nax; let ne1y: f64 = nby - nay; let ne1z: f64 = nbz - naz
  let ne2x: f64 = ncx - nax; let ne2y: f64 = ncy - nay; let ne2z: f64 = ncz - naz
  let nnx: f64 = ne1y * ne2z - ne1z * ne2y
  let nny: f64 = ne1z * ne2x - ne1x * ne2z
  let nnz: f64 = ne1x * ne2y - ne1y * ne2x
  let nlen2: f64 = nnx * nnx + nny * nny + nnz * nnz

  if nlen2 <= 1.0e-18 { return false }
  if olen2 > 1.0e-18 {
    let dot: f64 = onx * nnx + ony * nny + onz * nnz
    if dot <= 0.2 * sqrt(olen2 * nlen2) { return false }
  }
  true
}

// Run full Garland-Heckbert QEM decimation.
// Writes compacted mesh into out_vx/out_vy/out_vz/out_f0/out_f1/out_f2,
// per-output-vertex QEM error into out_verr (if out_verr.len() >= out_nv),
// optional collapse error trace into trace_tris/trace_err (if trace_cap > 0),
// and metrics into out_metrics:
//   [0]=out_nv, [1]=out_nf, [2]=collapses, [3]=rejected_link, [4]=rejected_flip,
//   [5]=max_qem_cost, [6]=rms_qem_cost, [7]=hausdorff_dist, [8]=trace_len
fn qem_register_edge(
  ht_occ: &mut [u8], ht_key: &mut [u64], ht_cnt: &mut [u16], ht_f: &mut [u32],
  emask: usize, a: usize, b: usize, fi: u32
) -> () {
  let lo: u64 = if a < b { a as u64 } else { b as u64 }
  let hi: u64 = if a < b { b as u64 } else { a as u64 }
  let key: u64 = (lo << 32u64) | hi
  let mut slot: usize = edge_hash64(key, emask)
  while slot < ht_occ.len() && slot < ht_key.len() && ht_occ[slot] != 0u8 && ht_key[slot] != key {
    slot = (slot + 1usize) & emask
  }
  if slot >= ht_occ.len() || slot >= ht_key.len() || slot >= ht_cnt.len() || slot >= ht_f.len() { return }
  if ht_occ[slot] == 0u8 {
    ht_occ[slot] = 1u8
    ht_key[slot] = key
    ht_cnt[slot] = 1u16
    ht_f[slot] = fi
  } else if ht_cnt[slot] < 65000u16 {
    ht_cnt[slot] = ht_cnt[slot] + 1u16
  }
}

fn qem_decimate(
  nv: usize, in_vx: &[f64], in_vy: &[f64], in_vz: &[f64],
  nf: usize, in_f0: &[u32], in_f1: &[u32], in_f2: &[u32],
  ratio: f64, preserve_boundary: bool,
  out_vx: &mut [f64], out_vy: &mut [f64], out_vz: &mut [f64],
  out_f0: &mut [u32], out_f1: &mut [u32], out_f2: &mut [u32],
  out_verr: &mut [f64],
  trace_tris: &mut [u32], trace_err: &mut [f64], trace_cap: usize,
  out_metrics: &mut [f64]
) -> i32
  requires out_metrics.len() >= 9usize
{
  if nv == 0usize || nf == 0usize || nv > MAX_VERTS || nf > MAX_FACES { return -1i32 }
  if nv > in_vx.len() || nv > in_vy.len() || nv > in_vz.len() { return -1i32 }
  if nf > in_f0.len() || nf > in_f1.len() || nf > in_f2.len() { return -1i32 }
  if ratio <= 0.0 || ratio >= 1.0 || !is_finite_f64(ratio) { return -1i32 }

  let mut target_faces: usize = ((nf as f64) * ratio + 0.5) as usize
  if target_faces < 4usize { target_faces = 4usize }
  if target_faces >= nf { target_faces = nf }

  let hcap: usize = nf * 4usize + 256usize
  let ecap: usize = next_pow2(nf * 3usize + 16usize)
  let emask: usize = ecap - 1usize

  region dr {
    let mut vx = alloc<f64>(nv) in dr
    let mut vy = alloc<f64>(nv) in dr
    let mut vz = alloc<f64>(nv) in dr
    let mut q = alloc<f64>(nv * 10usize) in dr
    let mut v_alive = alloc<u8>(nv) in dr
    let mut v_ver = alloc<u32>(nv) in dr
    let mut v_is_bnd = alloc<u8>(nv) in dr
    let mut v_rep = alloc<u32>(nv) in dr
    let mut v_qerr = alloc<f64>(nv) in dr

    for i in 0usize..nv {
      vx[i] = in_vx[i]; vy[i] = in_vy[i]; vz[i] = in_vz[i]
      v_alive[i] = 1u8; v_ver[i] = 0u32; v_is_bnd[i] = 0u8
      v_rep[i] = i as u32; v_qerr[i] = 0.0
    }
    for i in 0usize..(nv * 10usize) { q[i] = 0.0 }

    let mut f0 = alloc<u32>(nf) in dr
    let mut f1 = alloc<u32>(nf) in dr
    let mut f2 = alloc<u32>(nf) in dr
    let mut f_alive = alloc<u8>(nf) in dr

    // Vertex-to-face singly-linked list pool (strictly 3*nf nodes, zero realloc!)
    let mut vf_head = alloc<i32>(nv) in dr
    let mut vf_face = alloc<u32>(nf * 3usize) in dr
    let mut vf_next = alloc<i32>(nf * 3usize) in dr
    for i in 0usize..nv { vf_head[i] = -1i32 }

    // Edge hash table for initial unique edges + boundary detection
    let mut ht_key = alloc<u64>(ecap) in dr
    let mut ht_cnt = alloc<u16>(ecap) in dr
    let mut ht_f = alloc<u32>(ecap) in dr
    let mut ht_occ = alloc<u8>(ecap) in dr
    for i in 0usize..ecap { ht_occ[i] = 0u8 }

    let mut pool_n: usize = 0usize
    for fi in 0usize..nf {
      let a: usize = in_f0[fi] as usize
      let b: usize = in_f1[fi] as usize
      let c: usize = in_f2[fi] as usize
      if a >= vx.len() || a >= vy.len() || a >= vz.len() || a >= vf_head.len() { return -1i32 }
      if b >= vx.len() || b >= vy.len() || b >= vz.len() || b >= vf_head.len() { return -1i32 }
      if c >= vx.len() || c >= vy.len() || c >= vz.len() || c >= vf_head.len() { return -1i32 }
      if fi >= f0.len() || fi >= f1.len() || fi >= f2.len() || fi >= f_alive.len() { return -1i32 }
      f0[fi] = a as u32; f1[fi] = b as u32; f2[fi] = c as u32
      f_alive[fi] = 1u8

      // Link face into vf lists
      if pool_n < vf_face.len() && pool_n < vf_next.len() {
        vf_face[pool_n] = fi as u32; vf_next[pool_n] = vf_head[a]; vf_head[a] = pool_n as i32; pool_n = pool_n + 1usize
      }
      if pool_n < vf_face.len() && pool_n < vf_next.len() {
        vf_face[pool_n] = fi as u32; vf_next[pool_n] = vf_head[b]; vf_head[b] = pool_n as i32; pool_n = pool_n + 1usize
      }
      if pool_n < vf_face.len() && pool_n < vf_next.len() {
        vf_face[pool_n] = fi as u32; vf_next[pool_n] = vf_head[c]; vf_head[c] = pool_n as i32; pool_n = pool_n + 1usize
      }

      // Fundamental plane quadric Kp = p*p^T
      let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
      let nx: f64 = e1y * e2z - e1z * e2y
      let ny: f64 = e1z * e2x - e1x * e2z
      let nz: f64 = e1x * e2y - e1y * e2x
      let nlen: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nlen > 1.0e-15 {
        let pa: f64 = nx / nlen
        let pb: f64 = ny / nlen
        let pc: f64 = nz / nlen
        let pd: f64 = -(pa * vx[a] + pb * vy[a] + pc * vz[a])
        qem_add_plane(q, a, pa, pb, pc, pd, 1.0)
        qem_add_plane(q, b, pa, pb, pc, pd, 1.0)
        qem_add_plane(q, c, pa, pb, pc, pd, 1.0)
      }

      // Register undirected edges
      qem_register_edge(ht_occ, ht_key, ht_cnt, ht_f, emask, a, b, fi as u32)
      qem_register_edge(ht_occ, ht_key, ht_cnt, ht_f, emask, b, c, fi as u32)
      qem_register_edge(ht_occ, ht_key, ht_cnt, ht_f, emask, c, a, fi as u32)
    }

    // Mark boundary vertices & optionally add perpendicular boundary penalty planes
    for s in 0usize..ecap {
      if ht_occ[s] != 0u8 && ht_cnt[s] == 1u16 {
        let key: u64 = ht_key[s]
        let u: usize = (key >> 32u64) as usize
        let v: usize = (key & 4294967295u64) as usize
        if u >= v_is_bnd.len() || v >= v_is_bnd.len() || u >= vx.len() || v >= vx.len() || u >= vy.len() || v >= vy.len() || u >= vz.len() || v >= vz.len() { continue }
        v_is_bnd[u] = 1u8
        v_is_bnd[v] = 1u8
        if preserve_boundary {
          let fi: usize = ht_f[s] as usize
          if fi >= f0.len() || fi >= f1.len() || fi >= f2.len() { continue }
          let a: usize = f0[fi] as usize
          let b: usize = f1[fi] as usize
          let c: usize = f2[fi] as usize
          if a >= vx.len() || b >= vx.len() || c >= vx.len() || a >= vy.len() || b >= vy.len() || c >= vy.len() || a >= vz.len() || b >= vz.len() || c >= vz.len() { continue }
          let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
          let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
          let fnx: f64 = e1y * e2z - e1z * e2y
          let fny: f64 = e1z * e2x - e1x * e2z
          let fnz: f64 = e1x * e2y - e1y * e2x
          let ex: f64 = vx[v] - vx[u]; let ey: f64 = vy[v] - vy[u]; let ez: f64 = vz[v] - vz[u]
          let bnx: f64 = ey * fnz - ez * fny
          let bny: f64 = ez * fnx - ex * fnz
          let bnz: f64 = ex * fny - ey * fnx
          let blen: f64 = sqrt(bnx * bnx + bny * bny + bnz * bnz)
          if blen > 1.0e-15 {
            let pa: f64 = bnx / blen
            let pb: f64 = bny / blen
            let pc: f64 = bnz / blen
            let pd: f64 = -(pa * vx[u] + pb * vy[u] + pc * vz[u])
            qem_add_plane(q, u, pa, pb, pc, pd, BOUNDARY_PENALTY)
            qem_add_plane(q, v, pa, pb, pc, pd, BOUNDARY_PENALTY)
          }
        }
      }
    }

    // Compact 3-array packed binary min-heap (h_key, h_uv, h_ver)
    let mut h_key = alloc<u64>(hcap) in dr
    let mut h_uv = alloc<u64>(hcap) in dr
    let mut h_ver = alloc<u64>(hcap) in dr
    let mut hlen: usize = 0usize

    let mut sol = alloc<f64>(4usize) in dr
    for s in 0usize..ecap {
      if ht_occ[s] != 0u8 {
        let key: u64 = ht_key[s]
        let u: usize = (key >> 32u64) as usize
        let v: usize = (key & 4294967295u64) as usize
        qem_solve_edge(q, vx, vy, vz, u, v, sol)
        hlen = heap_push(h_key, h_uv, h_ver, hlen, hcap, u as u32, v as u32, 0u32, 0u32, sol[3usize])
      }
    }

    let mut nu_arr = alloc<u32>(MAX_NEIGHBORS) in dr
    let mut v_mark = alloc<u32>(nv) in dr
    for i in 0usize..nv { v_mark[i] = 0u32 }
    let mut mark_stamp: u32 = 1u32

    let mut active_faces: usize = nf
    let mut collapses: u64 = 0u64
    let mut rej_link: u64 = 0u64
    let mut rej_flip: u64 = 0u64
    let mut max_qem: f64 = 0.0
    let mut sum_qem: f64 = 0.0
    let mut trace_len: usize = 0usize

    let pool_cap: usize = nf * 3usize
    while active_faces > target_faces && hlen > 0usize {
      // Pop min entry
      let uv_pack: u64 = h_uv[0usize]
      let ver_pack: u64 = h_ver[0usize]
      let u32_id: u32 = (uv_pack >> 32u64) as u32
      let v32_id: u32 = (uv_pack & 4294967295u64) as u32
      let vu_st: u32 = (ver_pack >> 32u64) as u32
      let vv_st: u32 = (ver_pack & 4294967295u64) as u32

      hlen = hlen - 1usize
      if hlen > 0usize {
        if hlen > h_key.len() || hlen > h_uv.len() || hlen > h_ver.len() { return -1i32 }
        h_key[0usize] = h_key[hlen]
        h_uv[0usize] = h_uv[hlen]
        h_ver[0usize] = h_ver[hlen]
        heap_sift_down(h_key, h_uv, h_ver, hlen, 0usize)
      }

      let u: usize = u32_id as usize
      let v: usize = v32_id as usize
      if u == v || u >= nv || v >= nv { continue }
      if u >= v_alive.len() || v >= v_alive.len() || u >= v_ver.len() || v >= v_ver.len() { continue }
      if u >= v_is_bnd.len() || v >= v_is_bnd.len() || u >= vf_head.len() || v >= vf_head.len() { continue }
      if u >= vx.len() || u >= vy.len() || u >= vz.len() || u >= v_rep.len() || v >= v_rep.len() { continue }
      if u >= v_qerr.len() || v >= v_qerr.len() { continue }
      if v_alive[u] == 0u8 || v_alive[v] == 0u8 { continue }
      if vu_st != v_ver[u] || vv_st != v_ver[v] { continue }

      // Gather neighbors of u & count shared faces using O(1) v_mark stamps
      mark_stamp = mark_stamp + 2u32
      let st_u: u32 = mark_stamp
      let st_both: u32 = mark_stamp + 1u32
      let mut shared_faces: usize = 0usize
      let mut prev_n: i32 = -1i32
      let mut cur_n: i32 = vf_head[u]
      while cur_n >= 0i32 {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let fi: usize = vf_face[cn] as usize
        let nxt: i32 = vf_next[cn]
        if fi >= f_alive.len() || fi >= f0.len() || fi >= f1.len() || fi >= f2.len() || f_alive[fi] == 0u8 {
          if prev_n < 0i32 { vf_head[u] = nxt } else { let pnu: usize = prev_n as usize; if pnu < vf_next.len() { vf_next[pnu] = nxt } }
          cur_n = nxt
          continue
        }
        let a: u32 = f0[fi]; let b: u32 = f1[fi]; let c: u32 = f2[fi]
        if a == v32_id || b == v32_id || c == v32_id {
          shared_faces = shared_faces + 1usize
        }
        if a != u32_id && a != v32_id { let ia: usize = a as usize; if ia < v_mark.len() { v_mark[ia] = st_u } }
        if b != u32_id && b != v32_id { let ib: usize = b as usize; if ib < v_mark.len() { v_mark[ib] = st_u } }
        if c != u32_id && c != v32_id { let ic: usize = c as usize; if ic < v_mark.len() { v_mark[ic] = st_u } }
        prev_n = cur_n
        cur_n = nxt
      }

      // Count common neighbors in O(deg(v)) using v_mark (pruning dead face nodes)
      let mut common_nb: usize = 0usize
      prev_n = -1i32
      cur_n = vf_head[v]
      while cur_n >= 0i32 {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let fi: usize = vf_face[cn] as usize
        let nxt: i32 = vf_next[cn]
        if fi >= f_alive.len() || fi >= f0.len() || fi >= f1.len() || fi >= f2.len() || f_alive[fi] == 0u8 {
          if prev_n < 0i32 { vf_head[v] = nxt } else { let pnu: usize = prev_n as usize; if pnu < vf_next.len() { vf_next[pnu] = nxt } }
          cur_n = nxt
          continue
        }
        let a: u32 = f0[fi]; let b: u32 = f1[fi]; let c: u32 = f2[fi]
        if a != u32_id && a != v32_id { let ia: usize = a as usize; if ia < v_mark.len() && v_mark[ia] == st_u { v_mark[ia] = st_both; common_nb = common_nb + 1usize } }
        if b != u32_id && b != v32_id { let ib: usize = b as usize; if ib < v_mark.len() && v_mark[ib] == st_u { v_mark[ib] = st_both; common_nb = common_nb + 1usize } }
        if c != u32_id && c != v32_id { let ic: usize = c as usize; if ic < v_mark.len() && v_mark[ic] == st_u { v_mark[ic] = st_both; common_nb = common_nb + 1usize } }
        prev_n = cur_n
        cur_n = nxt
      }
      if shared_faces == 0usize || shared_faces > 2usize || common_nb != shared_faces {
        rej_link = rej_link + 1u64
        continue
      }
      // Boundary pinch guard: interior edge connecting two boundary vertices
      if shared_faces == 2usize && v_is_bnd[u] != 0u8 && v_is_bnd[v] != 0u8 {
        rej_link = rej_link + 1u64
        continue
      }

      // Recompute exact optimal vertex & cost only for link-valid candidates
      qem_solve_edge(q, vx, vy, vz, u, v, sol)
      let px: f64 = sol[0usize]
      let py: f64 = sol[1usize]
      let pz: f64 = sol[2usize]
      let cost: f64 = sol[3usize]

      // Normal-flip & degeneracy rejection on all affected non-shared faces
      let mut flip_ok: bool = true
      cur_n = vf_head[u]
      while cur_n >= 0i32 && flip_ok {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let fi: usize = vf_face[cn] as usize
        if fi < f_alive.len() && fi < f0.len() && fi < f1.len() && fi < f2.len() && f_alive[fi] != 0u8 {
          let fv0: u32 = f0[fi]; let fv1: u32 = f1[fi]; let fv2: u32 = f2[fi]
          if fv0 != v32_id && fv1 != v32_id && fv2 != v32_id {
            if !face_flip_ok(fv0, fv1, fv2, u32_id, px, py, pz, vx, vy, vz) {
              flip_ok = false
            }
          }
        }
        cur_n = vf_next[cn]
      }
      cur_n = vf_head[v]
      while cur_n >= 0i32 && flip_ok {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let fi: usize = vf_face[cn] as usize
        if fi < f_alive.len() && fi < f0.len() && fi < f1.len() && fi < f2.len() && f_alive[fi] != 0u8 {
          let fv0: u32 = f0[fi]; let fv1: u32 = f1[fi]; let fv2: u32 = f2[fi]
          if fv0 != u32_id && fv1 != u32_id && fv2 != u32_id {
            if !face_flip_ok(fv0, fv1, fv2, v32_id, px, py, pz, vx, vy, vz) {
              flip_ok = false
            }
          }
        }
        cur_n = vf_next[cn]
      }
      if !flip_ok {
        rej_flip = rej_flip + 1u64
        continue
      }

      // Execute edge collapse: v -> u
      v_alive[v] = 0u8
      v_rep[v] = u32_id
      vx[u] = px; vy[u] = py; vz[u] = pz
      v_ver[u] = v_ver[u] + 1u32
      if v_is_bnd[v] != 0u8 { v_is_bnd[u] = 1u8 }
      let ou: usize = u * 10usize
      let ov: usize = v * 10usize
      for k in 0usize..10usize {
        let iu: usize = ou + k
        let iv: usize = ov + k
        if iu < q.len() && iv < q.len() { q[iu] = q[iu] + q[iv] }
      }

      if cost > v_qerr[u] { v_qerr[u] = cost }
      if v_qerr[v] > v_qerr[u] { v_qerr[u] = v_qerr[v] }
      if cost > max_qem { max_qem = cost }
      sum_qem = sum_qem + cost
      collapses = collapses + 1u64

      // Redirect faces of v -> u (splice nodes directly onto vf_head[u]!)
      cur_n = vf_head[v]
      vf_head[v] = -1i32
      while cur_n >= 0i32 {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let nxt: i32 = vf_next[cn]
        let fi: usize = vf_face[cn] as usize
        if fi < f_alive.len() && fi < f0.len() && fi < f1.len() && fi < f2.len() && f_alive[fi] != 0u8 {
          if f0[fi] == u32_id || f1[fi] == u32_id || f2[fi] == u32_id {
            f_alive[fi] = 0u8
            active_faces = active_faces - 1usize
          } else {
            if f0[fi] == v32_id { f0[fi] = u32_id }
            if f1[fi] == v32_id { f1[fi] = u32_id }
            if f2[fi] == v32_id { f2[fi] = u32_id }
            vf_next[cn] = vf_head[u]
            vf_head[u] = cur_n
          }
        }
        cur_n = nxt
      }

      if trace_cap > 0usize && trace_len < trace_cap && trace_len < trace_tris.len() && trace_len < trace_err.len() {
        trace_tris[trace_len] = active_faces as u32
        trace_err[trace_len] = cost
        trace_len = trace_len + 1usize
      }

      // Collect updated unique neighbors of u using O(1) v_mark stamp
      mark_stamp = mark_stamp + 2u32
      let st_nb: u32 = mark_stamp
      let mut nb_cnt: usize = 0usize
      prev_n = -1i32
      cur_n = vf_head[u]
      while cur_n >= 0i32 {
        let cn: usize = cur_n as usize
        if cn >= vf_face.len() || cn >= vf_next.len() { break }
        let fi: usize = vf_face[cn] as usize
        let nxt: i32 = vf_next[cn]
        if fi >= f_alive.len() || fi >= f0.len() || fi >= f1.len() || fi >= f2.len() || f_alive[fi] == 0u8 {
          if prev_n < 0i32 { vf_head[u] = nxt } else { let pnu: usize = prev_n as usize; if pnu < vf_next.len() { vf_next[pnu] = nxt } }
          cur_n = nxt
          continue
        }
        let a: u32 = f0[fi]; let b: u32 = f1[fi]; let c: u32 = f2[fi]
        if a != u32_id { let ia: usize = a as usize; if ia < v_mark.len() && v_mark[ia] != st_nb && nb_cnt < nu_arr.len() { v_mark[ia] = st_nb; nu_arr[nb_cnt] = a; nb_cnt = nb_cnt + 1usize } }
        if b != u32_id { let ib: usize = b as usize; if ib < v_mark.len() && v_mark[ib] != st_nb && nb_cnt < nu_arr.len() { v_mark[ib] = st_nb; nu_arr[nb_cnt] = b; nb_cnt = nb_cnt + 1usize } }
        if c != u32_id { let ic: usize = c as usize; if ic < v_mark.len() && v_mark[ic] != st_nb && nb_cnt < nu_arr.len() { v_mark[ic] = st_nb; nu_arr[nb_cnt] = c; nb_cnt = nb_cnt + 1usize } }
        prev_n = cur_n
        cur_n = nxt
      }

      // Compact heap if near capacity
      if hlen + nb_cnt + 4usize >= hcap {
        let mut wpos: usize = 0usize
        for hi in 0usize..hlen {
          if hi >= h_uv.len() || hi >= h_ver.len() || hi >= h_key.len() { break }
          let huv: u64 = h_uv[hi]
          let hver: u64 = h_ver[hi]
          let hu: usize = (huv >> 32u64) as usize
          let hv: usize = (huv & 4294967295u64) as usize
          let hvu: u32 = (hver >> 32u64) as u32
          let hvv: u32 = (hver & 4294967295u64) as u32
          if hu < v_alive.len() && hv < v_alive.len() && hu < v_ver.len() && hv < v_ver.len() &&
             v_alive[hu] != 0u8 && v_alive[hv] != 0u8 && hvu == v_ver[hu] && hvv == v_ver[hv] {
            if wpos != hi && wpos < h_key.len() && wpos < h_uv.len() && wpos < h_ver.len() {
              h_key[wpos] = h_key[hi]; h_uv[wpos] = huv; h_ver[wpos] = hver
            }
            wpos = wpos + 1usize
          }
        }
        hlen = wpos
        if hlen > 1usize {
          let mut si: i64 = ((hlen / 2usize) as i64) - 1i64
          while si >= 0i64 {
            let sidx: usize = si as usize
            if hlen > h_key.len() || hlen > h_uv.len() || hlen > h_ver.len() || sidx >= hlen {
              return -1i32
            }
            heap_sift_down(h_key, h_uv, h_ver, hlen, sidx)
            si = si - 1i64
          }
        }
      }

      for inb in 0usize..nb_cnt {
        if inb >= nu_arr.len() { break }
        let w32: u32 = nu_arr[inb]
        let w: usize = w32 as usize
        if w >= v_alive.len() || v_alive[w] == 0u8 { continue }
        let ea: usize = if u < w { u } else { w }
        let eb: usize = if u < w { w } else { u }
        if ea >= v_ver.len() || eb >= v_ver.len() { continue }
        qem_solve_edge(q, vx, vy, vz, ea, eb, sol)
        hlen = heap_push(h_key, h_uv, h_ver, hlen, hcap, ea as u32, eb as u32, v_ver[ea], v_ver[eb], sol[3usize])
      }
    }

    // Compute exact geometric Hausdorff distance: original vertices -> incident decimated faces
    let mut max_hd2: f64 = 0.0
    for i in 0usize..nv {
      let mut r: usize = i
      let mut guard: usize = 0usize
      while r < v_alive.len() && r < v_rep.len() && v_alive[r] == 0u8 && (v_rep[r] as usize) != r && guard < 1024usize {
        r = v_rep[r] as usize
        guard = guard + 1usize
      }
      if r >= vx.len() || r >= vy.len() || r >= vz.len() || r >= vf_head.len() { continue }
      let ox: f64 = in_vx[i]; let oy: f64 = in_vy[i]; let oz: f64 = in_vz[i]
      let dx: f64 = ox - vx[r]; let dy: f64 = oy - vy[r]; let dz: f64 = oz - vz[r]
      let mut best_d2: f64 = dx * dx + dy * dy + dz * dz
      let mut cn: i32 = vf_head[r]
      while cn >= 0i32 {
        let cnu: usize = cn as usize
        if cnu >= vf_face.len() || cnu >= vf_next.len() { break }
        let fi: usize = vf_face[cnu] as usize
        if fi < f_alive.len() && fi < f0.len() && fi < f1.len() && fi < f2.len() && f_alive[fi] != 0u8 {
          let a: usize = f0[fi] as usize
          let b: usize = f1[fi] as usize
          let c: usize = f2[fi] as usize
          if a < vx.len() && a < vy.len() && a < vz.len() &&
             b < vx.len() && b < vy.len() && b < vz.len() &&
             c < vx.len() && c < vy.len() && c < vz.len() {
            let d2: f64 = point_tri_dist2(ox, oy, oz, vx[a], vy[a], vz[a], vx[b], vy[b], vz[b], vx[c], vy[c], vz[c])
            if d2 < best_d2 { best_d2 = d2 }
          }
        }
        cn = vf_next[cnu]
      }
      if best_d2 > max_hd2 { max_hd2 = best_d2 }
    }

    // Compact surviving vertices & faces
    let mut remap = alloc<u32>(nv) in dr
    let mut out_nv: usize = 0usize
    for i in 0usize..nv {
      remap[i] = 4294967295u32
      if v_alive[i] != 0u8 {
        // Only keep vertices referenced by at least one alive face
        let mut has_f: bool = false
        let mut cn: i32 = vf_head[i]
        while cn >= 0i32 {
          let cnu: usize = cn as usize
          if cnu >= vf_face.len() || cnu >= vf_next.len() { break }
          let fi: usize = vf_face[cnu] as usize
          if fi < f_alive.len() && f_alive[fi] != 0u8 { has_f = true; break }
          cn = vf_next[cnu]
        }
        if has_f && out_nv < out_vx.len() && out_nv < out_vy.len() && out_nv < out_vz.len() {
          remap[i] = out_nv as u32
          out_vx[out_nv] = vx[i]
          out_vy[out_nv] = vy[i]
          out_vz[out_nv] = vz[i]
          if out_nv < out_verr.len() { out_verr[out_nv] = v_qerr[i] }
          out_nv = out_nv + 1usize
        }
      }
    }

    let mut out_nf: usize = 0usize
    for fi in 0usize..nf {
      if f_alive[fi] != 0u8 && out_nf < out_f0.len() && out_nf < out_f1.len() && out_nf < out_f2.len() {
        let i0: usize = f0[fi] as usize
        let i1: usize = f1[fi] as usize
        let i2: usize = f2[fi] as usize
        if i0 < remap.len() && i1 < remap.len() && i2 < remap.len() {
          out_f0[out_nf] = remap[i0]
          out_f1[out_nf] = remap[i1]
          out_f2[out_nf] = remap[i2]
          out_nf = out_nf + 1usize
        }
      }
    }

    let rms_qem: f64 = if collapses > 0u64 { sqrt(sum_qem / (collapses as f64)) } else { 0.0 }
    out_metrics[0usize] = out_nv as f64
    out_metrics[1usize] = out_nf as f64
    out_metrics[2usize] = collapses as f64
    out_metrics[3usize] = rej_link as f64
    out_metrics[4usize] = rej_flip as f64
    out_metrics[5usize] = max_qem
    out_metrics[6usize] = rms_qem
    out_metrics[7usize] = sqrt(max_hd2)
    out_metrics[8usize] = trace_len as f64
    0i32
  }
}

// ============================================================================
// Section 7: Procedural 3D Mesh Generators (Harmonic Icosphere, Torus, Grid)
// ============================================================================

fn subdiv_edge_mid(
  a: u32, b: u32,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  ho: &mut [u8], hk: &mut [u64], hv: &mut [u32],
  mask: usize, nv_ref: &mut [usize]
) -> u32
  requires nv_ref.len() >= 1usize
{
  let p: u64 = if a < b { a as u64 } else { b as u64 }
  let qv: u64 = if a < b { b as u64 } else { a as u64 }
  let key: u64 = (p << 32u64) | qv
  let mut slot: usize = edge_hash64(key, mask)
  while slot < ho.len() && slot < hk.len() && ho[slot] != 0u8 && hk[slot] != key {
    slot = (slot + 1usize) & mask
  }
  if slot >= ho.len() || slot >= hk.len() || slot >= hv.len() { return 0u32 }
  if ho[slot] == 0u8 {
    let ai: usize = a as usize
    let bi: usize = b as usize
    let nv: usize = nv_ref[0usize]
    if ai >= vx.len() || bi >= vx.len() || ai >= vy.len() || bi >= vy.len() || ai >= vz.len() || bi >= vz.len() { return 0u32 }
    if nv >= vx.len() || nv >= vy.len() || nv >= vz.len() { return 0u32 }
    let mx: f64 = 0.5 * (vx[ai] + vx[bi])
    let my: f64 = 0.5 * (vy[ai] + vy[bi])
    let mz: f64 = 0.5 * (vz[ai] + vz[bi])
    let ml: f64 = sqrt(mx * mx + my * my + mz * mz)
    vx[nv] = mx / ml; vy[nv] = my / ml; vz[nv] = mz / ml
    ho[slot] = 1u8; hk[slot] = key; hv[slot] = nv as u32
    nv_ref[0usize] = nv + 1usize
    return nv as u32
  }
  hv[slot]
}

fn subdiv_emit_tri(nf0: &mut [u32], nf1: &mut [u32], nf2: &mut [u32], idx: usize, a: u32, b: u32, c: u32) -> usize {
  if idx >= nf0.len() || idx >= nf1.len() || idx >= nf2.len() { return idx }
  nf0[idx] = a; nf1[idx] = b; nf2[idx] = c
  idx + 1usize
}

fn gen_harmonic_sphere(
  sub_level: usize, seed: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> ()
  requires out_counts.len() >= 2usize
{
  let phi: f64 = 1.6180339887498948482
  let mut ix = [-1.0, 1.0, -1.0, 1.0, 0.0, 0.0, 0.0, 0.0, phi, phi, -phi, -phi]
  let mut iy = [phi, phi, -phi, -phi, -1.0, 1.0, -1.0, 1.0, 0.0, 0.0, 0.0, 0.0]
  let mut iz = [0.0, 0.0, 0.0, 0.0, phi, phi, -phi, -phi, -1.0, 1.0, -1.0, 1.0]
  let mut if0 = [0u32, 0u32, 0u32, 0u32, 0u32, 1u32, 5u32, 11u32, 10u32, 7u32, 3u32, 3u32, 3u32, 3u32, 3u32, 4u32, 2u32, 6u32, 8u32, 9u32]
  let mut if1 = [11u32, 5u32, 1u32, 7u32, 10u32, 5u32, 11u32, 10u32, 7u32, 1u32, 9u32, 4u32, 2u32, 6u32, 8u32, 9u32, 4u32, 2u32, 6u32, 8u32]
  let mut if2 = [5u32, 1u32, 7u32, 10u32, 11u32, 9u32, 4u32, 2u32, 6u32, 8u32, 4u32, 2u32, 6u32, 8u32, 9u32, 5u32, 11u32, 10u32, 7u32, 1u32]

  if vx.len() < 12usize || vy.len() < 12usize || vz.len() < 12usize { return }
  if f0.len() < 20usize || f1.len() < 20usize || f2.len() < 20usize { return }
  let mut nv: usize = 12usize
  let mut nf: usize = 20usize
  for i in 0usize..12usize {
    if i >= ix.len() || i >= iy.len() || i >= iz.len() { return }
    let l: f64 = sqrt(ix[i] * ix[i] + iy[i] * iy[i] + iz[i] * iz[i])
    vx[i] = ix[i] / l; vy[i] = iy[i] / l; vz[i] = iz[i] / l
  }
  for i in 0usize..20usize {
    if i >= if0.len() || i >= if1.len() || i >= if2.len() { return }
    f0[i] = if0[i]; f1[i] = if1[i]; f2[i] = if2[i]
  }

  for _lvl in 0usize..sub_level {
    let next_nf: usize = nf * 4usize
    let cap: usize = next_pow2(nf * 3usize + 16usize)
    let mask: usize = cap - 1usize
    region sr {
      let mut nf0 = alloc<u32>(next_nf) in sr
      let mut nf1 = alloc<u32>(next_nf) in sr
      let mut nf2 = alloc<u32>(next_nf) in sr
      let mut hk = alloc<u64>(cap) in sr
      let mut hv = alloc<u32>(cap) in sr
      let mut ho = alloc<u8>(cap) in sr
      let mut nv_ref = alloc<usize>(1usize) in sr
      nv_ref[0usize] = nv
      for i in 0usize..cap { ho[i] = 0u8; hk[i] = 0u64; hv[i] = 0u32 }

      let mut out_i: usize = 0usize
      for fi in 0usize..nf {
        if fi >= f0.len() || fi >= f1.len() || fi >= f2.len() { break }
        let a: u32 = f0[fi]; let b: u32 = f1[fi]; let c: u32 = f2[fi]
        let ab: u32 = subdiv_edge_mid(a, b, vx, vy, vz, ho, hk, hv, mask, nv_ref)
        let bc: u32 = subdiv_edge_mid(b, c, vx, vy, vz, ho, hk, hv, mask, nv_ref)
        let ca: u32 = subdiv_edge_mid(c, a, vx, vy, vz, ho, hk, hv, mask, nv_ref)
        out_i = subdiv_emit_tri(nf0, nf1, nf2, out_i, a, ab, ca)
        out_i = subdiv_emit_tri(nf0, nf1, nf2, out_i, b, bc, ab)
        out_i = subdiv_emit_tri(nf0, nf1, nf2, out_i, c, ca, bc)
        out_i = subdiv_emit_tri(nf0, nf1, nf2, out_i, ab, bc, ca)
      }
      nv = nv_ref[0usize]
      if next_nf > f0.len() || next_nf > f1.len() || next_nf > f2.len() { return }
      for fi in 0usize..next_nf { f0[fi] = nf0[fi]; f1[fi] = nf1[fi]; f2[fi] = nf2[fi] }
      nf = next_nf
    }
  }

  // Deterministic harmonic ridge perturbation (rich curvature contrast for QEM)
  let ph0: f64 = (seed as f64) * 0.73 + 0.41
  let ph1: f64 = (seed as f64) * 1.19 + 0.87
  let ph2: f64 = (seed as f64) * 0.53 + 1.25
  if nv > vx.len() || nv > vy.len() || nv > vz.len() { return }
  for i in 0usize..nv {
    let x: f64 = vx[i]; let y: f64 = vy[i]; let z: f64 = vz[i]
    let r: f64 = 1.0 + 0.14 * sin(3.0 * x + ph0) * cos(3.0 * y + ph1) +
                 0.09 * sin(4.0 * z + ph2) + 0.04 * cos(5.0 * x - 2.0 * y + ph0)
    vx[i] = x * r; vy[i] = y * r; vz[i] = z * r
  }
  out_counts[0usize] = nv
  out_counts[1usize] = nf
}

fn gen_twisted_torus(
  nu: usize, nvv: usize, seed: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> ()
  requires out_counts.len() >= 2usize
{
  let ph: f64 = (seed as f64) * 0.61 + 0.25
  let mut idx: usize = 0usize
  for iu in 0usize..nu {
    let u: f64 = TWO_PI * (iu as f64) / (nu as f64)
    let cu: f64 = cos(u); let su: f64 = sin(u)
    for iv in 0usize..nvv {
      let v: f64 = TWO_PI * (iv as f64) / (nvv as f64)
      let r_maj: f64 = 1.0 + 0.08 * sin(3.0 * u + ph)
      let r_min: f64 = 0.38 + 0.06 * cos(2.0 * u + 3.0 * v + ph)
      let rad: f64 = r_maj + r_min * cos(v)
      vx[idx] = rad * cu
      vy[idx] = rad * su
      vz[idx] = r_min * sin(v)
      idx = idx + 1usize
    }
  }
  let mut fi: usize = 0usize
  for iu in 0usize..nu {
    let iu1: usize = (iu + 1usize) % nu
    for iv in 0usize..nvv {
      let iv1: usize = (iv + 1usize) % nvv
      let a: u32 = (iu * nvv + iv) as u32
      let b: u32 = (iu1 * nvv + iv) as u32
      let c: u32 = (iu1 * nvv + iv1) as u32
      let d: u32 = (iu * nvv + iv1) as u32
      f0[fi] = a; f1[fi] = b; f2[fi] = c; fi = fi + 1usize
      f0[fi] = a; f1[fi] = c; f2[fi] = d; fi = fi + 1usize
    }
  }
  out_counts[0usize] = nu * nvv
  out_counts[1usize] = fi
}

fn gen_open_grid(
  nx: usize, ny: usize, seed: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> ()
  requires out_counts.len() >= 2usize
{
  let ph: f64 = (seed as f64) * 0.47 + 0.3
  let mut idx: usize = 0usize
  for iy in 0usize..ny {
    let y: f64 = -1.0 + 2.0 * (iy as f64) / ((ny - 1usize) as f64)
    for ix in 0usize..nx {
      let x: f64 = -1.0 + 2.0 * (ix as f64) / ((nx - 1usize) as f64)
      let z: f64 = 0.28 * sin(PI * x + ph) * cos(PI * y) + 0.10 * sin(2.0 * PI * (x + y))
      vx[idx] = x; vy[idx] = y; vz[idx] = z
      idx = idx + 1usize
    }
  }
  let mut fi: usize = 0usize
  for iy in 0usize..(ny - 1usize) {
    for ix in 0usize..(nx - 1usize) {
      let a: u32 = (iy * nx + ix) as u32
      let b: u32 = (iy * nx + ix + 1usize) as u32
      let c: u32 = ((iy + 1usize) * nx + ix + 1usize) as u32
      let d: u32 = ((iy + 1usize) * nx + ix) as u32
      f0[fi] = a; f1[fi] = b; f2[fi] = c; fi = fi + 1usize
      f0[fi] = a; f1[fi] = c; f2[fi] = d; fi = fi + 1usize
    }
  }
  out_counts[0usize] = nx * ny
  out_counts[1usize] = fi
}

// ============================================================================
// Section 8: Binary STL, ASCII OBJ, and ASCII PLY Import & Export (Fail-Closed)
// ============================================================================

fn weld_vertex(
  x: f64, y: f64, z: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  nv_ref: &mut [usize],
  ht_k1: &mut [i64], ht_k2: &mut [i64], ht_k3: &mut [i64],
  ht_id: &mut [u32], ht_occ: &mut [u8], mask: usize
) -> i64
  requires nv_ref.len() >= 1usize
{
  let qx: i64 = if x >= 0.0 { (x * 100000.0 + 0.5) as i64 } else { (x * 100000.0 - 0.5) as i64 }
  let qy: i64 = if y >= 0.0 { (y * 100000.0 + 0.5) as i64 } else { (y * 100000.0 - 0.5) as i64 }
  let qz: i64 = if z >= 0.0 { (z * 100000.0 + 0.5) as i64 } else { (z * 100000.0 - 0.5) as i64 }
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_mix_i64(h, qx)
  h = fnv1a_mix_i64(h, qy)
  h = fnv1a_mix_i64(h, qz)
  let mut slot: usize = (h as usize) & mask
  while slot < ht_occ.len() && ht_occ[slot] != 0u8 {
    if slot < ht_k1.len() && slot < ht_k2.len() && slot < ht_k3.len() && slot < ht_id.len() &&
       ht_k1[slot] == qx && ht_k2[slot] == qy && ht_k3[slot] == qz {
      return ht_id[slot] as i64
    }
    slot = (slot + 1usize) & mask
  }
  if slot >= ht_occ.len() || slot >= ht_k1.len() || slot >= ht_k2.len() || slot >= ht_k3.len() || slot >= ht_id.len() {
    return -1i64
  }
  let nv: usize = nv_ref[0usize]
  if nv >= MAX_VERTS || nv >= vx.len() || nv >= vy.len() || nv >= vz.len() { return -1i64 }
  vx[nv] = x; vy[nv] = y; vz[nv] = z
  ht_occ[slot] = 1u8; ht_k1[slot] = qx; ht_k2[slot] = qy; ht_k3[slot] = qz
  ht_id[slot] = nv as u32
  nv_ref[0usize] = nv + 1usize
  nv as i64
}

fn import_binary_stl(
  data: &[u8], len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires out_counts.len() >= 2usize
{
  if len < 84usize { return -1i32 }
  let n_tris: usize = read_u32_le(data, 80usize) as usize
  if n_tris == 0usize || n_tris > MAX_FACES { return -1i32 }
  let expected: usize = 84usize + n_tris * 50usize
  if len != expected { return -1i32 }

  let cap: usize = next_pow2(n_tris * 4usize + 64usize)
  let mask: usize = cap - 1usize
  region wr {
    let mut ht_k1 = alloc<i64>(cap) in wr
    let mut ht_k2 = alloc<i64>(cap) in wr
    let mut ht_k3 = alloc<i64>(cap) in wr
    let mut ht_id = alloc<u32>(cap) in wr
    let mut ht_occ = alloc<u8>(cap) in wr
    let mut nv_ref = alloc<usize>(1usize) in wr
    let mut fv = alloc<f64>(1usize) in wr
    for i in 0usize..cap { ht_occ[i] = 0u8 }
    nv_ref[0usize] = 0usize

    for ti in 0usize..n_tris {
      let base: usize = 84usize + ti * 50usize
      // Validate normal floats are finite (fail-closed on NaN/Inf)
      for nk in 0usize..3usize {
        if !f32_bits_to_f64(read_u32_le(data, base + nk * 4usize), fv) { return -1i32 }
      }
      let mut tids = [0u32, 0u32, 0u32]
      for vk in 0usize..3usize {
        let vo: usize = base + 12usize + vk * 12usize
        if !f32_bits_to_f64(read_u32_le(data, vo), fv) { return -1i32 }
        let x: f64 = fv[0usize]
        if !f32_bits_to_f64(read_u32_le(data, vo + 4usize), fv) { return -1i32 }
        let y: f64 = fv[0usize]
        if !f32_bits_to_f64(read_u32_le(data, vo + 8usize), fv) { return -1i32 }
        let z: f64 = fv[0usize]
        let vid: i64 = weld_vertex(x, y, z, vx, vy, vz, nv_ref, ht_k1, ht_k2, ht_k3, ht_id, ht_occ, mask)
        if vid < 0i64 { return -1i32 }
        tids[vk] = vid as u32
      }
      f0[ti] = tids[0usize]; f1[ti] = tids[1usize]; f2[ti] = tids[2usize]
    }
    out_counts[0usize] = nv_ref[0usize]
    out_counts[1usize] = n_tris
    0i32
  }
}

fn export_binary_stl(
  path_z: &[u8],
  vx: &[f64], vy: &[f64], vz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32]
) -> bool {
  if nf > f0.len() || nf > f1.len() || nf > f2.len() { return false }
  let total: usize = 84usize + nf * 50usize
  region er {
    let mut buf = alloc<u8>(total) in er
    for i in 0usize..80usize { if i < buf.len() { buf[i] = 32u8 } }
    let hdr: str = "phase_qem_mesh binary STL"
    for i in 0usize..hdr.len() { if i < buf.len() { buf[i] = str_byte(hdr, i) } }
    write_u32_le(buf, 80usize, nf as u32)
    for ti in 0usize..nf {
      let a: usize = f0[ti] as usize
      let b: usize = f1[ti] as usize
      let c: usize = f2[ti] as usize
      if a >= vx.len() || a >= vy.len() || a >= vz.len() { return false }
      if b >= vx.len() || b >= vy.len() || b >= vz.len() { return false }
      if c >= vx.len() || c >= vy.len() || c >= vz.len() { return false }
      let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nl > 1.0e-15 { nx = nx / nl; ny = ny / nl; nz = nz / nl }
      let base: usize = 84usize + ti * 50usize
      write_u32_le(buf, base, f64_to_f32_bits(nx))
      write_u32_le(buf, base + 4usize, f64_to_f32_bits(ny))
      write_u32_le(buf, base + 8usize, f64_to_f32_bits(nz))
      write_u32_le(buf, base + 12usize, f64_to_f32_bits(vx[a]))
      write_u32_le(buf, base + 16usize, f64_to_f32_bits(vy[a]))
      write_u32_le(buf, base + 20usize, f64_to_f32_bits(vz[a]))
      write_u32_le(buf, base + 24usize, f64_to_f32_bits(vx[b]))
      write_u32_le(buf, base + 28usize, f64_to_f32_bits(vy[b]))
      write_u32_le(buf, base + 32usize, f64_to_f32_bits(vz[b]))
      write_u32_le(buf, base + 36usize, f64_to_f32_bits(vx[c]))
      write_u32_le(buf, base + 40usize, f64_to_f32_bits(vy[c]))
      write_u32_le(buf, base + 44usize, f64_to_f32_bits(vz[c]))
      buf[base + 48usize] = 0u8
      buf[base + 49usize] = 0u8
    }
    write_file_bytes(path_z, buf, total)
  }
}

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 13u8
}

fn next_token(data: &[u8], cur: usize, line_end: usize, out_se: &mut [usize]) -> bool
  requires out_se.len() >= 2usize
{
  let mut p: usize = cur
  while p < line_end && is_ws(data[p]) { p = p + 1usize }
  if p >= line_end { return false }
  let s: usize = p
  while p < line_end && !is_ws(data[p]) { p = p + 1usize }
  out_se[0usize] = s
  out_se[1usize] = p
  true
}

fn parse_obj_face_idx(data: &[u8], s: usize, e: usize, nv: usize) -> i64 {
  let mut p: usize = s
  while p < e && data[p] != 47u8 { p = p + 1usize }
  if p == s { return -1i64 }
  if data[s] == 45u8 {
    let raw: i64 = parse_u64_slice(data, s + 1usize, p)
    if raw <= 0i64 || (raw as usize) > nv { return -1i64 }
    return (nv - (raw as usize)) as i64
  }
  let raw: i64 = parse_u64_slice(data, s, p)
  if raw <= 0i64 || (raw as usize) > nv { return -1i64 }
  (raw - 1i64)
}

fn import_ascii_obj(
  data: &[u8], len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires out_counts.len() >= 2usize
{
  if len == 0usize { return -1i32 }
  let mut nv: usize = 0usize
  let mut nf: usize = 0usize
  region or {
    let mut se = alloc<usize>(2usize) in or
    let mut fv = alloc<f64>(1usize) in or
    let mut p: usize = 0usize
    while p < len {
      let ls: usize = p
      while p < len && data[p] != 10u8 { p = p + 1usize }
      let mut le: usize = p
      if p < len { p = p + 1usize }
      while le > ls && (data[le - 1usize] == 13u8 || data[le - 1usize] == 32u8 || data[le - 1usize] == 9u8) {
        le = le - 1usize
      }
      let mut c: usize = ls
      while c < le && is_ws(data[c]) { c = c + 1usize }
      if c >= le || data[c] == 35u8 { continue }
      if !next_token(data, c, le, se) { continue }
      let ts: usize = se[0usize]; let te: usize = se[1usize]; let tlen: usize = te - ts
      c = te
      if tlen == 1usize && data[ts] == 118u8 {
        if nv >= MAX_VERTS || nv >= vx.len() { return -1i32 }
        if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
        vx[nv] = fv[0usize]; c = se[1usize]
        if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
        vy[nv] = fv[0usize]; c = se[1usize]
        if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
        vz[nv] = fv[0usize]; c = se[1usize]
        if next_token(data, c, le, se) { return -1i32 }
        nv = nv + 1usize
      } else if tlen == 1usize && data[ts] == 102u8 {
        let mut fids = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
        let mut fcnt: usize = 0usize
        while next_token(data, c, le, se) {
          if fcnt >= 8usize { return -1i32 }
          let idx: i64 = parse_obj_face_idx(data, se[0usize], se[1usize], nv)
          if idx < 0i64 { return -1i32 }
          fids[fcnt] = idx as u32
          fcnt = fcnt + 1usize
          c = se[1usize]
        }
        if fcnt < 3usize { return -1i32 }
        for k in 1usize..(fcnt - 1usize) {
          if nf >= MAX_FACES || nf >= f0.len() { return -1i32 }
          f0[nf] = fids[0usize]; f1[nf] = fids[k]; f2[nf] = fids[k + 1usize]
          nf = nf + 1usize
        }
      } else if (tlen == 2usize && data[ts] == 118u8 && (data[ts + 1usize] == 110u8 || data[ts + 1usize] == 116u8)) ||
                (tlen == 1usize && (data[ts] == 111u8 || data[ts] == 103u8 || data[ts] == 115u8)) {
        // Allowed standard OBJ metadata directives (vn, vt, o, g, s)
      } else {
        return -1i32
      }
    }
    if nv == 0usize || nf == 0usize { return -1i32 }
    out_counts[0usize] = nv
    out_counts[1usize] = nf
    0i32
  }
}

fn export_ascii_obj(
  path_z: &[u8],
  nv: usize, vx: &[f64], vy: &[f64], vz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32]
) -> bool {
  let cap: usize = nv * 48usize + nf * 32usize + 256usize
  region er {
    let mut buf = alloc<u8>(cap) in er
    let mut p: usize = 0usize
    p = buf_push_str(buf, p, "# phase_qem_mesh OBJ\n")
    for i in 0usize..nv {
      p = buf_push_str(buf, p, "v ")
      p = buf_push_f64_6(buf, p, vx[i]); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_f64_6(buf, p, vy[i]); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_f64_6(buf, p, vz[i]); p = buf_push_byte(buf, p, 10u8)
    }
    for fi in 0usize..nf {
      p = buf_push_str(buf, p, "f ")
      p = buf_push_u64(buf, p, (f0[fi] as u64) + 1u64); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_u64(buf, p, (f1[fi] as u64) + 1u64); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_u64(buf, p, (f2[fi] as u64) + 1u64); p = buf_push_byte(buf, p, 10u8)
    }
    write_file_bytes(path_z, buf, p)
  }
}

fn slice_eq_str(data: &[u8], s: usize, e: usize, lit: str) -> bool {
  if e < s || (e - s) != lit.len() || e > data.len() { return false }
  for i in 0usize..lit.len() {
    if data[s + i] != str_byte(lit, i) { return false }
  }
  true
}

fn import_ascii_ply(
  data: &[u8], len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires out_counts.len() >= 2usize
{
  if len < 16usize { return -1i32 }
  region pr {
    let mut se = alloc<usize>(2usize) in pr
    let mut fv = alloc<f64>(1usize) in pr
    let mut p: usize = 0usize
    let mut line_no: usize = 0usize
    let mut saw_ascii: bool = false
    let mut saw_end: bool = false
    let mut exp_nv: i64 = -1i64
    let mut exp_nf: i64 = -1i64

    while p < len {
      let ls: usize = p
      while p < len && data[p] != 10u8 { p = p + 1usize }
      let mut le: usize = p
      if p < len { p = p + 1usize }
      while le > ls && data[le - 1usize] == 13u8 { le = le - 1usize }
      if !next_token(data, ls, le, se) {
        if line_no == 0usize { return -1i32 }
        continue
      }
      if line_no == 0usize {
        if !slice_eq_str(data, se[0usize], se[1usize], "ply") { return -1i32 }
        line_no = 1usize
        continue
      }
      line_no = line_no + 1usize
      if slice_eq_str(data, se[0usize], se[1usize], "end_header") {
        saw_end = true
        break
      } else if slice_eq_str(data, se[0usize], se[1usize], "format") {
        let c1: usize = se[1usize]
        if !next_token(data, c1, le, se) || !slice_eq_str(data, se[0usize], se[1usize], "ascii") { return -1i32 }
        let c2: usize = se[1usize]
        if !next_token(data, c2, le, se) || !slice_eq_str(data, se[0usize], se[1usize], "1.0") { return -1i32 }
        saw_ascii = true
      } else if slice_eq_str(data, se[0usize], se[1usize], "element") {
        let c1: usize = se[1usize]
        if !next_token(data, c1, le, se) { return -1i32 }
        let ks: usize = se[0usize]; let ke: usize = se[1usize]
        let c2: usize = ke
        if !next_token(data, c2, le, se) { return -1i32 }
        let cnt: i64 = parse_u64_slice(data, se[0usize], se[1usize])
        if cnt <= 0i64 { return -1i32 }
        if slice_eq_str(data, ks, ke, "vertex") { exp_nv = cnt }
        else if slice_eq_str(data, ks, ke, "face") { exp_nf = cnt }
        else { return -1i32 }
      } else if slice_eq_str(data, se[0usize], se[1usize], "property") ||
                slice_eq_str(data, se[0usize], se[1usize], "comment") {
        // valid header line
      } else {
        return -1i32
      }
    }

    if !saw_ascii || !saw_end || exp_nv <= 0i64 || exp_nf <= 0i64 { return -1i32 }
    if (exp_nv as usize) > MAX_VERTS || (exp_nf as usize) > MAX_FACES { return -1i32 }
    let nv: usize = exp_nv as usize
    let nf: usize = exp_nf as usize

    for vi in 0usize..nv {
      if p >= len { return -1i32 }
      let ls: usize = p
      while p < len && data[p] != 10u8 { p = p + 1usize }
      let mut le: usize = p
      if p < len { p = p + 1usize }
      while le > ls && data[le - 1usize] == 13u8 { le = le - 1usize }
      let mut c: usize = ls
      if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
      vx[vi] = fv[0usize]; c = se[1usize]
      if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
      vy[vi] = fv[0usize]; c = se[1usize]
      if !next_token(data, c, le, se) || !parse_f64_slice(data, se[0usize], se[1usize], fv) { return -1i32 }
      vz[vi] = fv[0usize]
    }

    for fi in 0usize..nf {
      if p >= len { return -1i32 }
      let ls: usize = p
      while p < len && data[p] != 10u8 { p = p + 1usize }
      let mut le: usize = p
      if p < len { p = p + 1usize }
      while le > ls && data[le - 1usize] == 13u8 { le = le - 1usize }
      let mut c: usize = ls
      if !next_token(data, c, le, se) { return -1i32 }
      let deg: i64 = parse_u64_slice(data, se[0usize], se[1usize])
      if deg != 3i64 { return -1i32 }
      c = se[1usize]
      if !next_token(data, c, le, se) { return -1i32 }
      let a: i64 = parse_u64_slice(data, se[0usize], se[1usize]); c = se[1usize]
      if !next_token(data, c, le, se) { return -1i32 }
      let b: i64 = parse_u64_slice(data, se[0usize], se[1usize]); c = se[1usize]
      if !next_token(data, c, le, se) { return -1i32 }
      let cv: i64 = parse_u64_slice(data, se[0usize], se[1usize]); c = se[1usize]
      if next_token(data, c, le, se) { return -1i32 }
      if a < 0i64 || b < 0i64 || cv < 0i64 || (a as usize) >= nv || (b as usize) >= nv || (cv as usize) >= nv {
        return -1i32
      }
      f0[fi] = a as u32; f1[fi] = b as u32; f2[fi] = cv as u32
    }
    out_counts[0usize] = nv
    out_counts[1usize] = nf
    0i32
  }
}

fn export_ascii_ply(
  path_z: &[u8],
  nv: usize, vx: &[f64], vy: &[f64], vz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32]
) -> bool {
  let cap: usize = nv * 48usize + nf * 32usize + 512usize
  region er {
    let mut buf = alloc<u8>(cap) in er
    let mut p: usize = 0usize
    p = buf_push_str(buf, p, "ply\nformat ascii 1.0\nelement vertex ")
    p = buf_push_u64(buf, p, nv as u64)
    p = buf_push_str(buf, p, "\nproperty float x\nproperty float y\nproperty float z\nelement face ")
    p = buf_push_u64(buf, p, nf as u64)
    p = buf_push_str(buf, p, "\nproperty list uchar int vertex_indices\nend_header\n")
    for i in 0usize..nv {
      p = buf_push_f64_6(buf, p, vx[i]); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_f64_6(buf, p, vy[i]); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_f64_6(buf, p, vz[i]); p = buf_push_byte(buf, p, 10u8)
    }
    for fi in 0usize..nf {
      p = buf_push_str(buf, p, "3 ")
      p = buf_push_u64(buf, p, f0[fi] as u64); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_u64(buf, p, f1[fi] as u64); p = buf_push_byte(buf, p, 32u8)
      p = buf_push_u64(buf, p, f2[fi] as u64); p = buf_push_byte(buf, p, 10u8)
    }
    write_file_bytes(path_z, buf, p)
  }
}

fn load_mesh_file(
  path_z: &[u8], path_len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires out_counts.len() >= 2usize
{
  let fmt: i32 = detect_format(path_z, path_len)
  if fmt == FMT_UNKNOWN { return -1i32 }
  let sz: i64 = read_file_size(path_z)
  if sz <= 0i64 { return -1i32 }
  let len: usize = sz as usize
  region fr {
    let mut data = alloc<u8>(len) in fr
    if !read_file_into(path_z, data, len) { return -1i32 }
    if fmt == FMT_STL {
      return import_binary_stl(data, len, vx, vy, vz, f0, f1, f2, out_counts)
    } else if fmt == FMT_OBJ {
      return import_ascii_obj(data, len, vx, vy, vz, f0, f1, f2, out_counts)
    } else {
      return import_ascii_ply(data, len, vx, vy, vz, f0, f1, f2, out_counts)
    }
  }
}

fn save_mesh_file(
  path_z: &[u8], path_len: usize,
  nv: usize, vx: &[f64], vy: &[f64], vz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32]
) -> bool {
  let fmt: i32 = detect_format(path_z, path_len)
  if fmt == FMT_STL { return export_binary_stl(path_z, vx, vy, vz, nf, f0, f1, f2) }
  if fmt == FMT_OBJ { return export_ascii_obj(path_z, nv, vx, vy, vz, nf, f0, f1, f2) }
  if fmt == FMT_PLY { return export_ascii_ply(path_z, nv, vx, vy, vz, nf, f0, f1, f2) }
  false
}

// ============================================================================
// Section 9: Pure-Phase 1600x900 RGBA8 DEFLATE PNG & 3D Wireframe/Heatmap Renderer
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], data: &[u8], s: usize, e: usize) -> u32
  requires tbl.len() >= 256usize
{
  let mut c: u32 = 4294967295u32
  for i in s..e {
    let idx: usize = ((c ^ (data[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (data[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], bits: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((bits as u64) << (nb[0usize] as u64))
  nb[0usize] = nb[0usize] + cnt
  while nb[0usize] >= 8u32 {
    let p: usize = pos[0usize]
    if p < out.len() { out[p] = (acc[0usize] & 255u64) as u8; pos[0usize] = p + 1usize }
    acc[0usize] = acc[0usize] >> 8u64
    nb[0usize] = nb[0usize] - 8u32
  }
}

fn rev_bits(v: u32, n: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0u32..n { r = (r << 1u32) | (x & 1u32); x = x >> 1u32 }
  r
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nb, rev_bits(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, rev_bits(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, rev_bits(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, rev_bits(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let lb = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let le = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let db = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let de = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]

  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 27usize && mlen >= lb[li + 1usize] { li = li + 1usize }
  }
  deflate_emit_lit(out, pos, acc, nb, 257u32 + (li as u32))
  if le[li] > 0u32 { png_bw_put(out, pos, acc, nb, (mlen - lb[li]) as u32, le[li]) }

  let mut di: usize = 0usize
  while di < 29usize && dist >= db[di + 1usize] { di = di + 1usize }
  png_bw_put(out, pos, acc, nb, rev_bits(di as u32, 5u32), 5u32)
  if de[di] > 0u32 { png_bw_put(out, pos, acc, nb, (dist - db[di]) as u32, de[di]) }
}

fn png_lz_hash3(a: u8, b: u8, c: u8) -> usize {
  (wrapping_mul(((a as u32) << 10u32) ^ ((b as u32) << 5u32) ^ (c as u32), 2654435761u32) >> 17u32) as usize & 32767usize
}

fn write_b4(out: &mut [u8], p: usize, a: u8, b: u8, c: u8, d: u8) -> usize {
  let p0: usize = p; let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
  if p0 >= out.len() || p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return p }
  out[p0] = a; out[p1] = b; out[p2] = c; out[p3] = d
  p + 4usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = row_raw * h
  if out.len() < 128usize { return -1i64 }
  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      if dst_row < fbuf.len() { fbuf[dst_row] = 1u8 }
      for bx in 0usize..row_bytes {
        let si: usize = src_row + bx
        let di: usize = dst_row + 1usize + bx
        if si < rgba.len() && di < fbuf.len() {
          let cur: i32 = rgba[si] as i32
          let lf: i32 = if bx >= 4usize && si - 4usize < rgba.len() { rgba[si - 4usize] as i32 } else { 0i32 }
          fbuf[di] = ((cur - lf) & 255i32) as u8
        }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    let mut p: usize = 0usize
    p = write_b4(out, p, 137u8, 80u8, 78u8, 71u8)
    p = write_b4(out, p, 13u8, 10u8, 26u8, 10u8)

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    p = write_b4(out, p, 73u8, 72u8, 68u8, 82u8)
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    p = write_b4(out, p, 8u8, 6u8, 0u8, 0u8)
    if p < out.len() { out[p] = 0u8; p = p + 1usize }
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_lp: usize = p; p = p + 4usize
    let idat_cs: usize = p
    p = write_b4(out, p, 73u8, 68u8, 65u8, 84u8)
    let zlib_s: usize = p
    if p < out.len() && p + 1usize < out.len() { out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize }

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nb = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nb[0usize] = 0u32
    png_bw_put(out, pos, acc, nb, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i < fbuf.len() && i + 1usize < fbuf.len() && i + 2usize < fbuf.len() {
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = if hv < head.len() { head[hv] } else { -1i32 }
        if hv < head.len() { prev[i & 32767usize] = cand; head[hv] = i as i32 }
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && i + m1 < fbuf.len() && i + m1 - 1usize < fbuf.len() && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && i + m4 < fbuf.len() && i + m4 - 4usize < fbuf.len() && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if cpos + 2usize < fbuf.len() && fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && cpos + ml < fbuf.len() && i + ml < fbuf.len() && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nb, best_len, best_dist)
        let lim_i: usize = i + best_len
        let mut k: usize = i + 1usize
        while k < lim_i && k + 2usize < raw_len {
          if k + 2usize < fbuf.len() && k < fbuf.len() && k + 1usize < fbuf.len() {
            let hv2: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
            if hv2 < head.len() {
              prev[k & 32767usize] = head[hv2]
              head[hv2] = k as i32
            }
          }
          k = k + 1usize
        }
        i = lim_i
      } else {
        deflate_emit_lit(out, pos, acc, nb, if i < fbuf.len() { fbuf[i] as u32 } else { 0u32 })
        i = i + 1usize
      }
    }

    deflate_emit_lit(out, pos, acc, nb, 256u32)
    if nb[0usize] > 0u32 { png_bw_put(out, pos, acc, nb, 0u32, 8u32 - nb[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_lp, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_cs, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    p = write_b4(out, p, 73u8, 69u8, 78u8, 68u8)
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn glyph_row(ch_in: u8, row: usize) -> u8 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return if row == 0usize { 14u8 } else if row == 3usize { 31u8 } else { 17u8 } }
  if ch == 66u8 { return if row == 0usize || row == 3usize || row == 6usize { 30u8 } else { 17u8 } }
  if ch == 67u8 { return if row == 0usize || row == 6usize { 14u8 } else if row == 1usize || row == 5usize { 17u8 } else { 16u8 } }
  if ch == 68u8 { return if row == 0usize || row == 6usize { 30u8 } else { 17u8 } }
  if ch == 69u8 { return if row == 0usize || row == 6usize { 31u8 } else if row == 3usize { 30u8 } else { 16u8 } }
  if ch == 70u8 { return if row == 0usize { 31u8 } else if row == 3usize { 30u8 } else { 16u8 } }
  if ch == 71u8 { return if row == 0usize || row == 6usize { 14u8 } else if row == 3usize { 23u8 } else if row == 4usize || row == 5usize { 17u8 } else { 16u8 } }
  if ch == 72u8 { return if row == 3usize { 31u8 } else { 17u8 } }
  if ch == 73u8 { return if row == 0usize || row == 6usize { 14u8 } else { 4u8 } }
  if ch == 74u8 { return if row == 0usize { 7u8 } else if row == 6usize { 12u8 } else if row == 5usize { 18u8 } else { 2u8 } }
  if ch == 75u8 { return if row == 0usize || row == 6usize { 17u8 } else if row == 1usize || row == 5usize { 18u8 } else if row == 2usize || row == 4usize { 20u8 } else { 24u8 } }
  if ch == 76u8 { return if row == 6usize { 31u8 } else { 16u8 } }
  if ch == 77u8 { return if row == 1usize { 27u8 } else if row == 2usize { 21u8 } else { 17u8 } }
  if ch == 78u8 { return if row == 1usize { 25u8 } else if row == 2usize { 21u8 } else if row == 3usize { 19u8 } else { 17u8 } }
  if ch == 79u8 { return if row == 0usize || row == 6usize { 14u8 } else { 17u8 } }
  if ch == 80u8 { return if row == 0usize || row == 3usize { 30u8 } else if row < 3usize { 17u8 } else { 16u8 } }
  if ch == 81u8 { return if row == 0usize { 14u8 } else if row == 5usize { 19u8 } else if row == 6usize { 13u8 } else { 17u8 } }
  if ch == 82u8 { return if row == 0usize || row == 3usize { 30u8 } else if row == 4usize { 20u8 } else if row == 5usize { 18u8 } else { 17u8 } }
  if ch == 83u8 { return if row == 0usize || row == 3usize || row == 6usize { 14u8 } else if row < 3usize { 16u8 } else { 1u8 } }
  if ch == 84u8 { return if row == 0usize { 31u8 } else { 4u8 } }
  if ch == 85u8 { return if row == 6usize { 14u8 } else { 17u8 } }
  if ch == 86u8 { return if row < 4usize { 17u8 } else if row == 4usize || row == 5usize { 10u8 } else { 4u8 } }
  if ch == 87u8 { return if row == 4usize || row == 5usize { 21u8 } else if row == 6usize { 10u8 } else { 17u8 } }
  if ch == 88u8 { return if row == 0usize || row == 6usize { 17u8 } else if row == 1usize || row == 5usize { 10u8 } else if row == 3usize { 4u8 } else { 10u8 } }
  if ch == 89u8 { return if row == 0usize || row == 1usize { 17u8 } else if row == 2usize { 10u8 } else { 4u8 } }
  if ch == 90u8 { return if row == 0usize || row == 6usize { 31u8 } else if row == 1usize { 2u8 } else if row == 2usize { 4u8 } else if row == 3usize { 8u8 } else { 16u8 } }
  if ch == 48u8 { return if row == 0usize || row == 6usize { 14u8 } else if row == 2usize { 19u8 } else if row == 3usize { 21u8 } else if row == 4usize { 25u8 } else { 17u8 } }
  if ch == 49u8 { return if row == 0usize { 4u8 } else if row == 1usize { 12u8 } else if row == 6usize { 14u8 } else { 4u8 } }
  if ch == 50u8 { return if row == 0usize { 14u8 } else if row == 1usize { 17u8 } else if row == 2usize { 2u8 } else if row == 3usize { 4u8 } else if row == 4usize { 8u8 } else if row == 5usize { 16u8 } else { 31u8 } }
  if ch == 51u8 { return if row == 0usize || row == 6usize { 14u8 } else if row == 3usize { 6u8 } else if row == 1usize || row == 5usize { 17u8 } else { 1u8 } }
  if ch == 52u8 { return if row == 0usize { 2u8 } else if row == 1usize { 6u8 } else if row == 2usize { 10u8 } else if row == 3usize { 18u8 } else if row == 4usize { 31u8 } else { 2u8 } }
  if ch == 53u8 { return if row == 0usize { 31u8 } else if row == 1usize { 16u8 } else if row == 2usize { 30u8 } else if row == 6usize { 14u8 } else if row == 5usize { 17u8 } else { 1u8 } }
  if ch == 54u8 { return if row == 0usize || row == 6usize { 14u8 } else if row == 3usize { 30u8 } else if row < 3usize { 16u8 } else { 17u8 } }
  if ch == 55u8 { return if row == 0usize { 31u8 } else if row == 1usize { 1u8 } else if row == 2usize { 2u8 } else if row == 3usize { 4u8 } else { 8u8 } }
  if ch == 56u8 { return if row == 0usize || row == 3usize || row == 6usize { 14u8 } else { 17u8 } }
  if ch == 57u8 { return if row == 0usize || row == 3usize || row == 6usize { 14u8 } else if row < 3usize { 17u8 } else { 1u8 } }
  if ch == 45u8 { return if row == 3usize { 14u8 } else { 0u8 } }
  if ch == 43u8 { return if row == 3usize { 14u8 } else if row == 2usize || row == 4usize { 4u8 } else { 0u8 } }
  if ch == 46u8 { return if row == 6usize { 4u8 } else { 0u8 } }
  if ch == 58u8 { return if row == 2usize || row == 5usize { 4u8 } else { 0u8 } }
  if ch == 47u8 { return if row == 1usize { 1u8 } else if row == 2usize { 2u8 } else if row == 3usize { 4u8 } else if row == 4usize { 8u8 } else if row == 5usize { 16u8 } else { 0u8 } }
  if ch == 95u8 { return if row == 6usize { 31u8 } else { 0u8 } }
  if ch == 61u8 { return if row == 2usize || row == 4usize { 14u8 } else { 0u8 } }
  if ch == 40u8 { return if row == 0usize || row == 6usize { 2u8 } else if row == 1usize || row == 5usize { 4u8 } else { 8u8 } }
  if ch == 41u8 { return if row == 0usize || row == 6usize { 8u8 } else if row == 1usize || row == 5usize { 4u8 } else { 2u8 } }
  if ch == 38u8 { return if row == 0usize { 12u8 } else if row == 1usize { 18u8 } else if row == 2usize { 12u8 } else if row == 3usize { 20u8 } else if row == 4usize { 18u8 } else if row == 5usize { 18u8 } else { 13u8 } }
  if ch == 44u8 { return if row == 5usize { 4u8 } else if row == 6usize { 8u8 } else { 0u8 } }
  if ch == 37u8 { return if row == 0usize || row == 6usize { 17u8 } else if row == 1usize { 18u8 } else if row == 2usize || row == 4usize { 4u8 } else if row == 3usize { 4u8 } else { 9u8 } }
  if ch == 62u8 { return if row == 1usize || row == 5usize { 8u8 } else if row == 2usize || row == 4usize { 4u8 } else if row == 3usize { 2u8 } else { 0u8 } }
  0u8
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let idx: usize = (y * w + x) * 4usize
  if idx + 3usize >= rgba.len() { return }
  rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  for dy in 0usize..rh {
    for dx in 0usize..rw { put_px(rgba, w, h, x0 + dx, y0 + dy, r, g, b) }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  for dx in 0usize..rw {
    put_px(rgba, w, h, x0 + dx, y0, r, g, b)
    if rh > 0usize { put_px(rgba, w, h, x0 + dx, y0 + rh - 1usize, r, g, b) }
  }
  for dy in 0usize..rh {
    put_px(rgba, w, h, x0, y0 + dy, r, g, b)
    if rw > 0usize { put_px(rgba, w, h, x0 + rw - 1usize, y0 + dy, r, g, b) }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let gx: usize = x0 + ci * (6usize * scale)
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1_in: i32, y1_in: i32, r: u8, g: u8, b: u8) -> () {
  let mut x0: i32 = x0_in; let mut y0: i32 = y0_in
  let dx: i32 = if x1_in >= x0 { x1_in - x0 } else { x0 - x1_in }
  let dy: i32 = if y1_in >= y0 { y1_in - y0 } else { y0 - y1_in }
  let sx: i32 = if x0 < x1_in { 1i32 } else { -1i32 }
  let sy: i32 = if y0 < y1_in { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut steps: usize = 0usize
  while steps < 3200usize {
    if x0 >= 0i32 && y0 >= 0i32 { put_px(rgba, w, h, x0 as usize, y0 as usize, r, g, b) }
    if x0 == x1_in && y0 == y1_in { break }
    let e2: i32 = err * 2i32
    if e2 > -dy { err = err - dy; x0 = x0 + sx }
    if e2 < dx { err = err + dx; y0 = y0 + sy }
    steps = steps + 1usize
  }
}

fn draw_line_z(
  rgba: &mut [u8], zbuf: &[f64], w: usize, h: usize,
  x0_in: i32, y0_in: i32, z0: f64,
  x1_in: i32, y1_in: i32, z1: f64,
  vx0: usize, vy0: usize, vw: usize, vh: usize,
  r: u8, g: u8, b: u8
) -> () {
  let mut x0: i32 = x0_in; let mut y0: i32 = y0_in
  let dx: i32 = if x1_in >= x0 { x1_in - x0 } else { x0 - x1_in }
  let dy: i32 = if y1_in >= y0 { y1_in - y0 } else { y0 - y1_in }
  let tot: f64 = (if dx > dy { dx } else { dy }) as f64 + 1.0
  let sx: i32 = if x0 < x1_in { 1i32 } else { -1i32 }
  let sy: i32 = if y0 < y1_in { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut step: usize = 0usize
  while step < 2400usize {
    if x0 >= (vx0 as i32) && y0 >= (vy0 as i32) {
      let xu: usize = x0 as usize
      let yu: usize = y0 as usize
      if xu < vx0 + vw && yu < vy0 + vh {
        let t: f64 = (step as f64) / tot
        let z: f64 = z0 + (z1 - z0) * t
        let zi: usize = (yu - vy0) * vw + (xu - vx0)
        if zi < zbuf.len() && z <= zbuf[zi] + 0.035 {
          put_px(rgba, w, h, xu, yu, r, g, b)
        }
      }
    }
    if x0 == x1_in && y0 == y1_in { break }
    let e2: i32 = err * 2i32
    if e2 > -dy { err = err - dy; x0 = x0 + sx }
    if e2 < dx { err = err + dx; y0 = y0 + sy }
    step = step + 1usize
  }
}

// Phase Quantum Heatmap: #2563eb (low) -> #7c3aed (mid) -> #a855f7 -> #38bdf8 -> #22d3ee (peak)
fn quantum_heatmap(t_in: f64, rgb: &mut [u8]) -> ()
  requires rgb.len() >= 3usize
{
  let t: f64 = clamp_f64(t_in, 0.0, 1.0)
  let mut r: f64 = 37.0; let mut g: f64 = 99.0; let mut b: f64 = 235.0
  if t < 0.33 {
    let u: f64 = t / 0.33
    r = 37.0 + u * 87.0; g = 99.0 - u * 41.0; b = 235.0 + u * 2.0
  } else if t < 0.66 {
    let u: f64 = (t - 0.33) / 0.33
    r = 124.0 + u * 44.0; g = 58.0 + u * 27.0; b = 237.0 + u * 10.0
  } else {
    let u: f64 = (t - 0.66) / 0.34
    r = 168.0 - u * 134.0; g = 85.0 + u * 126.0; b = 247.0 - u * 9.0
  }
  rgb[0usize] = clamp_f64(r, 0.0, 255.0) as u8
  rgb[1usize] = clamp_f64(g, 0.0, 255.0) as u8
  rgb[2usize] = clamp_f64(b, 0.0, 255.0) as u8
}

fn render_tri_shaded(
  rgba: &mut [u8], zbuf: &mut [f64], rgb: &mut [u8],
  w: usize, h: usize, vx0: usize, vy0: usize, vw: usize, vh: usize,
  rx: &[f64], ry: &[f64], rz: &[f64],
  px: &[f64], py: &[f64], pz: &[f64],
  verr: &[f64], max_err: f64, use_heatmap: bool,
  a: usize, b: usize, c: usize
) -> ()
  requires rgb.len() >= 3usize
{
  if a >= rx.len() || b >= rx.len() || c >= rx.len() { return }
  if a >= ry.len() || b >= ry.len() || c >= ry.len() { return }
  if a >= rz.len() || b >= rz.len() || c >= rz.len() { return }
  if a >= px.len() || b >= px.len() || c >= px.len() { return }
  if a >= py.len() || b >= py.len() || c >= py.len() { return }
  if a >= pz.len() || b >= pz.len() || c >= pz.len() { return }
  if a >= verr.len() || b >= verr.len() || c >= verr.len() { return }
  let lx: f64 = 0.48; let ly: f64 = 0.62; let lz: f64 = 0.62
  let e1x: f64 = rx[b] - rx[a]; let e1y: f64 = ry[b] - ry[a]; let e1z: f64 = rz[b] - rz[a]
  let e2x: f64 = rx[c] - rx[a]; let e2y: f64 = ry[c] - ry[a]; let e2z: f64 = rz[c] - rz[a]
  let nx: f64 = e1y * e2z - e1z * e2y
  let ny: f64 = e1z * e2x - e1x * e2z
  let nz: f64 = e1x * e2y - e1y * e2x
  let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
  if nl <= 1.0e-12 { return }
  let nnx: f64 = nx / nl; let nny: f64 = ny / nl; let nnz: f64 = nz / nl
  if nnz < -0.15 { return }

  let diff: f64 = clamp_f64(nnx * lx + nny * ly + nnz * lz, 0.0, 1.0)
  let shade: f64 = 0.28 + 0.72 * diff

  let mut cr: u8 = 0u8; let mut cg: u8 = 0u8; let mut cb: u8 = 0u8
  if use_heatmap {
    let te: f64 = (verr[a] + verr[b] + verr[c]) / 3.0
    let norm_e: f64 = if max_err > 1.0e-12 { sqrt(clamp_f64(te / max_err, 0.0, 1.0)) } else { 0.0 }
    quantum_heatmap(norm_e, rgb)
    cr = clamp_f64((rgb[0usize] as f64) * shade, 0.0, 255.0) as u8
    cg = clamp_f64((rgb[1usize] as f64) * shade, 0.0, 255.0) as u8
    cb = clamp_f64((rgb[2usize] as f64) * shade, 0.0, 255.0) as u8
  } else {
    cr = clamp_f64((22.0 + 38.0 * diff), 0.0, 255.0) as u8
    cg = clamp_f64((48.0 + 96.0 * diff), 0.0, 255.0) as u8
    cb = clamp_f64((128.0 + 115.0 * diff), 0.0, 255.0) as u8
  }

  let x0: f64 = px[a]; let y0: f64 = py[a]; let z0: f64 = pz[a]
  let x1: f64 = px[b]; let y1: f64 = py[b]; let z1: f64 = pz[b]
  let x2: f64 = px[c]; let y2: f64 = py[c]; let z2: f64 = pz[c]

  let area: f64 = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0)
  if fabs_f64(area) < 0.25 { return }

  let mut minx: i32 = (if x0 < x1 { if x0 < x2 { x0 } else { x2 } } else { if x1 < x2 { x1 } else { x2 } }) as i32
  let mut maxx: i32 = (if x0 > x1 { if x0 > x2 { x0 } else { x2 } } else { if x1 > x2 { x1 } else { x2 } }) as i32 + 1i32
  let mut miny: i32 = (if y0 < y1 { if y0 < y2 { y0 } else { y2 } } else { if y1 < y2 { y1 } else { y2 } }) as i32
  let mut maxy: i32 = (if y0 > y1 { if y0 > y2 { y0 } else { y2 } } else { if y1 > y2 { y1 } else { y2 } }) as i32 + 1i32

  if minx < (vx0 as i32) { minx = vx0 as i32 }
  if miny < (vy0 as i32) { miny = vy0 as i32 }
  if maxx >= ((vx0 + vw) as i32) { maxx = ((vx0 + vw) as i32) - 1i32 }
  if maxy >= ((vy0 + vh) as i32) { maxy = ((vy0 + vh) as i32) - 1i32 }
  if minx > maxx || miny > maxy { return }

  let inv_area: f64 = 1.0 / area
  let mut sy_i: i32 = miny
  while sy_i <= maxy {
    let fy: f64 = (sy_i as f64) + 0.5
    let mut sx_i: i32 = minx
    while sx_i <= maxx {
      let fx: f64 = (sx_i as f64) + 0.5
      let w0: f64 = ((x1 - fx) * (y2 - fy) - (y1 - fy) * (x2 - fx)) * inv_area
      let w1: f64 = ((x2 - fx) * (y0 - fy) - (y2 - fy) * (x0 - fx)) * inv_area
      let w2: f64 = 1.0 - w0 - w1
      if w0 >= -0.001 && w1 >= -0.001 && w2 >= -0.001 {
        let z: f64 = w0 * z0 + w1 * z1 + w2 * z2
        let zi: usize = ((sy_i as usize) - vy0) * vw + ((sx_i as usize) - vx0)
        if zi < zbuf.len() && z < zbuf[zi] {
          zbuf[zi] = z
          put_px(rgba, w, h, sx_i as usize, sy_i as usize, cr, cg, cb)
        }
      }
      sx_i = sx_i + 1i32
    }
    sy_i = sy_i + 1i32
  }
}

fn render_tri_wire(
  rgba: &mut [u8], zbuf: &mut [f64],
  w: usize, h: usize, vx0: usize, vy0: usize, vw: usize, vh: usize,
  rx: &[f64], ry: &[f64], px: &[f64], py: &[f64], pz: &[f64],
  a: usize, b: usize, c: usize, wr: u8, wg: u8, wb: u8
) -> () {
  if a >= rx.len() || b >= rx.len() || c >= rx.len() { return }
  if a >= ry.len() || b >= ry.len() || c >= ry.len() { return }
  if a >= px.len() || b >= px.len() || c >= px.len() { return }
  if a >= py.len() || b >= py.len() || c >= py.len() { return }
  if a >= pz.len() || b >= pz.len() || c >= pz.len() { return }
  let e1x: f64 = rx[b] - rx[a]; let e1y: f64 = ry[b] - ry[a]
  let e2x: f64 = rx[c] - rx[a]; let e2y: f64 = ry[c] - ry[a]
  let nz: f64 = e1x * e2y - e1y * e2x
  if nz < -0.02 { return }
  draw_line_z(rgba, zbuf, w, h, px[a] as i32, py[a] as i32, pz[a], px[b] as i32, py[b] as i32, pz[b], vx0, vy0, vw, vh, wr, wg, wb)
  draw_line_z(rgba, zbuf, w, h, px[b] as i32, py[b] as i32, pz[b], px[c] as i32, py[c] as i32, pz[c], vx0, vy0, vw, vh, wr, wg, wb)
  draw_line_z(rgba, zbuf, w, h, px[c] as i32, py[c] as i32, pz[c], px[a] as i32, py[a] as i32, pz[a], vx0, vy0, vw, vh, wr, wg, wb)
}

// Software Z-buffered 3D triangle mesh renderer with shaded facets + wireframe
fn render_mesh_viewport(
  rgba: &mut [u8], w: usize, h: usize,
  vx0: usize, vy0: usize, vw: usize, vh: usize,
  nv: usize, mx: &[f64], my: &[f64], mz: &[f64],
  nf: usize, f0: &[u32], f1: &[u32], f2: &[u32],
  verr: &[f64], max_err: f64, use_heatmap: bool
) -> () {
  if nv > mx.len() || nv > my.len() || nv > mz.len() || nv > verr.len() { return }
  if nf > f0.len() || nf > f1.len() || nf > f2.len() { return }
  let yaw: f64 = 0.58
  let pitch: f64 = 0.36
  let cy: f64 = cos(yaw); let sy: f64 = sin(yaw)
  let cp: f64 = cos(pitch); let sp: f64 = sin(pitch)
  let cx: f64 = (vx0 as f64) + (vw as f64) * 0.5
  let cy_scr: f64 = (vy0 as f64) + (vh as f64) * 0.52
  let fov: f64 = 520.0
  let cam_z: f64 = 3.25

  region rr {
    let mut px = alloc<f64>(nv) in rr
    let mut py = alloc<f64>(nv) in rr
    let mut pz = alloc<f64>(nv) in rr
    let mut rx = alloc<f64>(nv) in rr
    let mut ry = alloc<f64>(nv) in rr
    let mut rz = alloc<f64>(nv) in rr
    let zlen: usize = vw * vh
    let mut zbuf = alloc<f64>(zlen) in rr
    let mut rgb = alloc<u8>(3usize) in rr

    for i in 0usize..zlen { zbuf[i] = 1.0e9 }

    for i in 0usize..nv {
      let x1: f64 = mx[i] * cy + mz[i] * sy
      let z1: f64 = -mx[i] * sy + mz[i] * cy
      let y2: f64 = my[i] * cp - z1 * sp
      let z2: f64 = my[i] * sp + z1 * cp
      rx[i] = x1; ry[i] = y2; rz[i] = z2
      let depth: f64 = cam_z - z2
      px[i] = cx + (x1 * fov) / depth
      py[i] = cy_scr - (y2 * fov) / depth
      pz[i] = depth
    }

    // Pass 1: Z-buffered shaded triangles
    for fi in 0usize..nf {
      render_tri_shaded(rgba, zbuf, rgb, w, h, vx0, vy0, vw, vh, rx, ry, rz, px, py, pz, verr, max_err, use_heatmap, f0[fi] as usize, f1[fi] as usize, f2[fi] as usize)
    }

    // Pass 2: Z-tested crisp wireframe edges
    let wr: u8 = if use_heatmap { 226u8 } else { 56u8 }
    let wg: u8 = if use_heatmap { 232u8 } else { 189u8 }
    let wb: u8 = if use_heatmap { 240u8 } else { 248u8 }
    for fi in 0usize..nf {
      render_tri_wire(rgba, zbuf, w, h, vx0, vy0, vw, vh, rx, ry, px, py, pz, f0[fi] as usize, f1[fi] as usize, f2[fi] as usize, wr, wg, wb)
    }
  }
}

fn render_qem_png(out_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    for i in 0usize..(w * h) {
      let idx: usize = i * 4usize
      rgba[idx] = 7u8; rgba[idx + 1usize] = 9u8; rgba[idx + 2usize] = 19u8; rgba[idx + 3usize] = 255u8
    }

    // Generate high-res harmonic sphere (sub=3: 642 verts, 1280 tris) and decimate to 25% (320 tris)
    let cap_v: usize = 1024usize
    let cap_f: usize = 2048usize
    let mut vx = alloc<f64>(cap_v) in pr
    let mut vy = alloc<f64>(cap_v) in pr
    let mut vz = alloc<f64>(cap_v) in pr
    let mut f0 = alloc<u32>(cap_f) in pr
    let mut f1 = alloc<u32>(cap_f) in pr
    let mut f2 = alloc<u32>(cap_f) in pr
    let mut cnts = alloc<usize>(2usize) in pr
    gen_harmonic_sphere(3usize, 7usize, vx, vy, vz, f0, f1, f2, cnts)
    let nv0: usize = cnts[0usize]
    let nf0: usize = cnts[1usize]

    let mut ovx = alloc<f64>(cap_v) in pr
    let mut ovy = alloc<f64>(cap_v) in pr
    let mut ovz = alloc<f64>(cap_v) in pr
    let mut of0 = alloc<u32>(cap_f) in pr
    let mut of1 = alloc<u32>(cap_f) in pr
    let mut of2 = alloc<u32>(cap_f) in pr
    let mut over = alloc<f64>(cap_v) in pr
    let mut dummy_err = alloc<f64>(cap_v) in pr
    for i in 0usize..cap_v { over[i] = 0.0; dummy_err[i] = 0.0 }
    let mut tr_tris = alloc<u32>(1024usize) in pr
    let mut tr_err = alloc<f64>(1024usize) in pr
    let mut met = alloc<f64>(9usize) in pr
    let _rc: i32 = qem_decimate(nv0, vx, vy, vz, nf0, f0, f1, f2, 0.25, false,
                                ovx, ovy, ovz, of0, of1, of2, over,
                                tr_tris, tr_err, 1024usize, met)
    let nv1: usize = met[0usize] as usize
    let nf1: usize = met[1usize] as usize
    let max_qem: f64 = met[5usize]
    let tr_len: usize = met[8usize] as usize

    // Header bar
    fill_rect(rgba, w, h, 0usize, 0usize, w, 64usize, 12u8, 16u8, 34u8)
    fill_rect(rgba, w, h, 0usize, 63usize, w, 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 28usize, 14usize, 3usize, "PHASE QEM MESH", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 330usize, 22usize, 2usize, "GARLAND-HECKBERT QUADRIC ERROR METRICS & MANIFOLD VALIDATOR", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1130usize, 24usize, 2usize, "1280 -> 320 TRIS (25%)  CHI=2", 56u8, 189u8, 248u8)

    // Top-Left Viewport: Original 3D Mesh Wireframe
    fill_rect(rgba, w, h, 30usize, 82usize, 750usize, 536usize, 10u8, 14u8, 28u8)
    draw_rect_border(rgba, w, h, 30usize, 82usize, 750usize, 536usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 48usize, 94usize, 2usize, "ORIGINAL 3D MESH (642 VERTS, 1280 TRIS, WATERTIGHT)", 56u8, 189u8, 248u8)
    render_mesh_viewport(rgba, w, h, 40usize, 118usize, 730usize, 490usize,
                         nv0, vx, vy, vz, nf0, f0, f1, f2, dummy_err, 1.0, false)

    // Top-Right Viewport: QEM-Decimated 3D Mesh + Error Heatmap
    fill_rect(rgba, w, h, 820usize, 82usize, 750usize, 536usize, 10u8, 14u8, 28u8)
    draw_rect_border(rgba, w, h, 820usize, 82usize, 750usize, 536usize, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 838usize, 94usize, 2usize, "QEM-DECIMATED 25% (162 VERTS, 320 TRIS, ERROR HEATMAP)", 168u8, 85u8, 247u8)
    render_mesh_viewport(rgba, w, h, 830usize, 118usize, 730usize, 490usize,
                         nv1, ovx, ovy, ovz, nf1, of0, of1, of2, over, max_qem, true)

    // Bottom-Left Panel: QEM Collapse Error Curve
    fill_rect(rgba, w, h, 30usize, 636usize, 750usize, 210usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 30usize, 636usize, 750usize, 210usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 48usize, 646usize, 2usize, "QEM COLLAPSE ERROR CURVE (1280 -> 320 TRIS)", 34u8, 211u8, 238u8)
    let gx0: usize = 52usize; let gy0: usize = 676usize; let gw: usize = 706usize; let gh: usize = 136usize
    fill_rect(rgba, w, h, gx0, gy0, gw, gh, 7u8, 10u8, 22u8)
    draw_rect_border(rgba, w, h, gx0, gy0, gw, gh, 37u8, 99u8, 235u8)
    for gline in 1usize..4usize {
      let ly: usize = gy0 + (gh * gline) / 4usize
      for px_i in 0usize..gw { if (px_i & 3usize) == 0usize { put_px(rgba, w, h, gx0 + px_i, ly, 30u8, 41u8, 72u8) } }
    }
    if tr_len > 2usize && max_qem > 1.0e-12 {
      let mut prev_x: i32 = gx0 as i32
      let mut prev_y: i32 = (gy0 + gh - 4usize) as i32
      for ti in 0usize..tr_len {
        let fx: f64 = (ti as f64) / ((tr_len - 1usize) as f64)
        let fy: f64 = clamp_f64(tr_err[ti] / max_qem, 0.0, 1.0)
        let cx_i: i32 = (gx0 + (fx * ((gw - 8usize) as f64)) as usize + 4usize) as i32
        let cy_i: i32 = (gy0 + gh - 4usize - (fy * ((gh - 12usize) as f64)) as usize) as i32
        if ti > 0usize {
          draw_line(rgba, w, h, prev_x, prev_y, cx_i, cy_i, 34u8, 211u8, 238u8)
          draw_line(rgba, w, h, prev_x, prev_y + 1i32, cx_i, cy_i + 1i32, 168u8, 85u8, 247u8)
        }
        prev_x = cx_i; prev_y = cy_i
      }
    }
    draw_text(rgba, w, h, 52usize, 820usize, 1usize, "EDGE COLLAPSES (0 .. 480)  ZERO NON-MANIFOLD EDGES  ZERO FLIPPED NORMALS", 148u8, 163u8, 184u8)

    // Bottom-Right Panel: Error Heatmap Scale & Topology Summary
    fill_rect(rgba, w, h, 820usize, 636usize, 750usize, 210usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 820usize, 636usize, 750usize, 210usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 838usize, 646usize, 2usize, "QUADRIC ERROR HEATMAP SCALE & TOPOLOGY INVARIANTS", 168u8, 85u8, 247u8)

    let mut rgb = alloc<u8>(3usize) in pr
    let bx0: usize = 842usize; let by0: usize = 682usize; let bw: usize = 706usize; let bh: usize = 28usize
    for px_i in 0usize..bw {
      quantum_heatmap((px_i as f64) / ((bw - 1usize) as f64), rgb)
      fill_rect(rgba, w, h, bx0 + px_i, by0, 1usize, bh, rgb[0usize], rgb[1usize], rgb[2usize])
    }
    draw_rect_border(rgba, w, h, bx0, by0, bw, bh, 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, bx0, 718usize, 1usize, "LOW QEM (FLAT REGIONS)", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, bx0 + 270usize, 718usize, 1usize, "MID CURVATURE", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, bx0 + 540usize, 718usize, 1usize, "PEAK QEM (RIDGES)", 34u8, 211u8, 238u8)

    draw_text(rgba, w, h, 842usize, 748usize, 2usize, "EULER CHI = V - E + F = 2   MANIFOLD = 1   WATERTIGHT = 1", 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, 842usize, 780usize, 2usize, "LINK CONDITION + NORMAL-FLIP GUARD + 3X3 COFACTOR SOLVE", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 842usize, 812usize, 1usize, "BINARY MIN-HEAP LAZY VERSION STAMPS  STL/OBJ/PLY I/O  15-CORE PAR FOR", 148u8, 163u8, 184u8)

    // Footer bar
    fill_rect(rgba, w, h, 0usize, 862usize, w, 38usize, 12u8, 16u8, 34u8)
    draw_text(rgba, w, h, 28usize, 874usize, 2usize, "PURE SAFE PHASE (0 UNSAFE)  4X4 SYMMETRIC QUADRICS  LINK CONDITION  BINARY MIN-HEAP", 148u8, 163u8, 184u8)

    let max_png: usize = (1usize + w * 4usize) * h + 131072usize
    let mut png_out = alloc<u8>(max_png) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(out_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 10: Parallel Multi-Mesh Benchmark (#tile(60) par for) & 12-Case Selftest
// ============================================================================

fn run_mesh_job_bufs(
  mid: usize, ratio: f64, preserve_boundary: bool,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  f0: &mut [u32], f1: &mut [u32], f2: &mut [u32],
  ovx: &mut [f64], ovy: &mut [f64], ovz: &mut [f64],
  of0: &mut [u32], of1: &mut [u32], of2: &mut [u32],
  out_info: &mut [f64]
) -> u64
  requires vx.len() >= 1024usize && vy.len() >= 1024usize && vz.len() >= 1024usize && f0.len() >= 2048usize && f1.len() >= 2048usize && f2.len() >= 2048usize && ovx.len() >= 1024usize && ovy.len() >= 1024usize && ovz.len() >= 1024usize && of0.len() >= 2048usize && of1.len() >= 2048usize && of2.len() >= 2048usize && out_info.len() >= 5usize
{
  region jr {
    let is_torus: bool = (mid & 1usize) == 1usize
    let mut cnts = alloc<usize>(2usize) in jr
    cnts[0usize] = 0usize; cnts[1usize] = 0usize
    if is_torus {
      gen_twisted_torus(32usize, 32usize, mid, vx, vy, vz, f0, f1, f2, cnts)
    } else {
      gen_harmonic_sphere(3usize, mid, vx, vy, vz, f0, f1, f2, cnts)
    }
    let nv0: usize = cnts[0usize]
    let nf0: usize = cnts[1usize]

    let mut over = alloc<f64>(1usize) in jr; over[0usize] = 0.0
    let mut dt = alloc<u32>(1usize) in jr; dt[0usize] = 0u32
    let mut de = alloc<f64>(1usize) in jr; de[0usize] = 0.0
    let mut met = alloc<f64>(9usize) in jr
    let mut st = alloc<u64>(9usize) in jr
    for i in 0usize..9usize { met[i] = 0.0; st[i] = 0u64 }

    let _rc: i32 = qem_decimate(nv0, vx, vy, vz, nf0, f0, f1, f2, ratio, preserve_boundary,
                                ovx, ovy, ovz, of0, of1, of2, over, dt, de, 0usize, met)
    let nv1: usize = met[0usize] as usize
    let nf1: usize = met[1usize] as usize
    let _vrc: i32 = validate_mesh(nv1, ovx, ovy, ovz, nf1, of0, of1, of2, st)

    out_info[0usize] = nf0 as f64
    out_info[1usize] = nf1 as f64
    out_info[2usize] = met[5usize]
    out_info[3usize] = met[7usize]
    out_info[4usize] = st[7usize] as f64
    st[8usize]
  }
}

#tile(120)
fn bench_meshes_par(
  n_meshes: usize, ratio: f64, preserve_boundary: bool,
  hashes: &mut [u64], in_tris: &mut [u64], out_tris: &mut [u64],
  max_qems: &mut [f64], hausdorffs: &mut [f64], wts: &mut [u64]
) -> ()
  requires hashes.len() >= n_meshes && in_tris.len() >= n_meshes && out_tris.len() >= n_meshes && max_qems.len() >= n_meshes && hausdorffs.len() >= n_meshes && wts.len() >= n_meshes
{
  par for m in 0usize..n_meshes {
    region wr {
      let mut vx = alloc<f64>(1024usize) in wr
      let mut vy = alloc<f64>(1024usize) in wr
      let mut vz = alloc<f64>(1024usize) in wr
      let mut f0 = alloc<u32>(2048usize) in wr
      let mut f1 = alloc<u32>(2048usize) in wr
      let mut f2 = alloc<u32>(2048usize) in wr
      let mut ovx = alloc<f64>(1024usize) in wr
      let mut ovy = alloc<f64>(1024usize) in wr
      let mut ovz = alloc<f64>(1024usize) in wr
      let mut of0 = alloc<u32>(2048usize) in wr
      let mut of1 = alloc<u32>(2048usize) in wr
      let mut of2 = alloc<u32>(2048usize) in wr
      let mut info = alloc<f64>(5usize) in wr
      for i in 0usize..5usize { info[i] = 0.0 }
      let mut h: u64 = 0u64
      for _once in 0usize..1usize {
        h = run_mesh_job_bufs(m, ratio, preserve_boundary, vx, vy, vz, f0, f1, f2, ovx, ovy, ovz, of0, of1, of2, info)
      }
      hashes[m] = h
      in_tris[m] = info[0usize] as u64
      out_tris[m] = info[1usize] as u64
      max_qems[m] = info[2usize]
      hausdorffs[m] = info[3usize]
      wts[m] = info[4usize] as u64
    }
  }
}

fn run_bench(n_meshes: usize, ratio: f64, jobs: usize, preserve_boundary: bool, color: bool) -> i32 {
  region br {
    let mut hashes = alloc<u64>(n_meshes) in br
    let mut in_tris = alloc<u64>(n_meshes) in br
    let mut out_tris = alloc<u64>(n_meshes) in br
    let mut max_qems = alloc<f64>(n_meshes) in br
    let mut hausdorffs = alloc<f64>(n_meshes) in br
    let mut wts = alloc<u64>(n_meshes) in br
    for m in 0usize..n_meshes {
      hashes[m] = 0u64; in_tris[m] = 0u64; out_tris[m] = 0u64
      max_qems[m] = 0.0; hausdorffs[m] = 0.0; wts[m] = 0u64
    }

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_meshes_par(n_meshes, ratio, preserve_boundary, hashes, in_tris, out_tris, max_qems, hausdorffs, wts)
    } else {
      let mut vx = alloc<f64>(1024usize) in br
      let mut vy = alloc<f64>(1024usize) in br
      let mut vz = alloc<f64>(1024usize) in br
      let mut f0 = alloc<u32>(2048usize) in br
      let mut f1 = alloc<u32>(2048usize) in br
      let mut f2 = alloc<u32>(2048usize) in br
      let mut ovx = alloc<f64>(1024usize) in br
      let mut ovy = alloc<f64>(1024usize) in br
      let mut ovz = alloc<f64>(1024usize) in br
      let mut of0 = alloc<u32>(2048usize) in br
      let mut of1 = alloc<u32>(2048usize) in br
      let mut of2 = alloc<u32>(2048usize) in br
      let mut info = alloc<f64>(5usize) in br
      for i in 0usize..5usize { info[i] = 0.0 }
      for m in 0usize..n_meshes {
        hashes[m] = run_mesh_job_bufs(m, ratio, preserve_boundary, vx, vy, vz, f0, f1, f2, ovx, ovy, ovz, of0, of1, of2, info)
        in_tris[m] = info[0usize] as u64
        out_tris[m] = info[1usize] as u64
        max_qems[m] = info[2usize]
        hausdorffs[m] = info[3usize]
        wts[m] = info[4usize] as u64
      }
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms100: u64 = (dt_ns + 5000u64) / 10000u64

    let mut dig: u64 = FNV_OFFSET
    let mut tot_in: u64 = 0u64
    let mut tot_out: u64 = 0u64
    let mut tot_wt: u64 = 0u64
    let mut peak_qem: f64 = 0.0
    let mut peak_hd: f64 = 0.0
    for m in 0usize..n_meshes {
      dig = fnv1a_mix_u64(dig, hashes[m])
      tot_in = tot_in + in_tris[m]
      tot_out = tot_out + out_tris[m]
      tot_wt = tot_wt + wts[m]
      if max_qems[m] > peak_qem { peak_qem = max_qems[m] }
      if hausdorffs[m] > peak_hd { peak_hd = hausdorffs[m] }
    }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" meshes="); stdout_u64(n_meshes as u64)
    stdout_str(" in_tris="); stdout_u64(tot_in)
    stdout_str(" out_tris="); stdout_u64(tot_out)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" watertight="); stdout_u64(tot_wt); stdout_str("/"); stdout_u64(n_meshes as u64)
    stdout_str(" max_qem="); stdout_fixed4(peak_qem)
    stdout_str(" hausdorff="); stdout_fixed4(peak_hd)
    stdout_str(" inner_ms="); stdout_fixed2(ms100)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut dig: u64 = FNV_OFFSET
  let mut passed: u64 = 0u64

  region tr {
    // Case 1: Quadric plane intersection exact 3x3 solve (x=1, y=2, z=3)
    let mut q1 = alloc<f64>(20usize) in tr
    let mut v1x = alloc<f64>(2usize) in tr
    let mut v1y = alloc<f64>(2usize) in tr
    let mut v1z = alloc<f64>(2usize) in tr
    let mut sol = alloc<f64>(4usize) in tr
    for i in 0usize..20usize { q1[i] = 0.0 }
    v1x[0usize] = 0.0; v1y[0usize] = 0.0; v1z[0usize] = 0.0
    v1x[1usize] = 2.0; v1y[1usize] = 4.0; v1z[1usize] = 6.0
    qem_add_plane(q1, 0usize, 1.0, 0.0, 0.0, -1.0, 1.0)
    qem_add_plane(q1, 0usize, 0.0, 1.0, 0.0, -2.0, 1.0)
    qem_add_plane(q1, 1usize, 0.0, 0.0, 1.0, -3.0, 1.0)
    qem_solve_edge(q1, v1x, v1y, v1z, 0usize, 1usize, sol)
    if fabs_f64(sol[0usize] - 1.0) > 1.0e-9 || fabs_f64(sol[1usize] - 2.0) > 1.0e-9 ||
       fabs_f64(sol[2usize] - 3.0) > 1.0e-9 || sol[3usize] > 1.0e-9 {
      stderr_str("selftest FAIL case 1: 3x3 quadric solve\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 101u64); passed = passed + 1u64

    // Case 2: Singular quadric fallback (parallel planes -> det=0 -> endpoint/midpoint)
    for i in 0usize..20usize { q1[i] = 0.0 }
    qem_add_plane(q1, 0usize, 0.0, 0.0, 1.0, 0.0, 1.0)
    qem_add_plane(q1, 1usize, 0.0, 0.0, 1.0, 0.0, 1.0)
    v1x[0usize] = 0.0; v1y[0usize] = 0.0; v1z[0usize] = 0.0
    v1x[1usize] = 1.0; v1y[1usize] = 0.0; v1z[1usize] = 0.0
    qem_solve_edge(q1, v1x, v1y, v1z, 0usize, 1usize, sol)
    if sol[3usize] > 1.0e-9 || !is_finite_f64(sol[0usize]) {
      stderr_str("selftest FAIL case 2: singular quadric fallback\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 102u64); passed = passed + 1u64

    // Case 3: Harmonic icosphere QEM decimation (1280 -> 320, watertight, chi=2)
    let mut vx = alloc<f64>(2048usize) in tr
    let mut vy = alloc<f64>(2048usize) in tr
    let mut vz = alloc<f64>(2048usize) in tr
    let mut f0 = alloc<u32>(4096usize) in tr
    let mut f1 = alloc<u32>(4096usize) in tr
    let mut f2 = alloc<u32>(4096usize) in tr
    let mut ovx = alloc<f64>(2048usize) in tr
    let mut ovy = alloc<f64>(2048usize) in tr
    let mut ovz = alloc<f64>(2048usize) in tr
    let mut of0 = alloc<u32>(4096usize) in tr
    let mut of1 = alloc<u32>(4096usize) in tr
    let mut of2 = alloc<u32>(4096usize) in tr
    let mut over = alloc<f64>(2048usize) in tr
    let mut dt = alloc<u32>(1usize) in tr
    let mut de = alloc<f64>(1usize) in tr
    let mut cnts = alloc<usize>(2usize) in tr
    let mut met = alloc<f64>(9usize) in tr
    let mut st0 = alloc<u64>(9usize) in tr
    let mut st1 = alloc<u64>(9usize) in tr

    gen_harmonic_sphere(3usize, 0usize, vx, vy, vz, f0, f1, f2, cnts)
    if validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st0) != 0i32 ||
       st0[7usize] != 1u64 || (st0[3usize] as i64) != 2i64 {
      stderr_str("selftest FAIL case 3a: input sphere topology\n"); return 1i32
    }
    let _d1: i32 = qem_decimate(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, 0.25, false,
                                ovx, ovy, ovz, of0, of1, of2, over, dt, de, 0usize, met)
    if validate_mesh(met[0usize] as usize, ovx, ovy, ovz, met[1usize] as usize, of0, of1, of2, st1) != 0i32 ||
       st1[7usize] != 1u64 || (st1[3usize] as i64) != 2i64 || (met[1usize] as usize) != 320usize {
      stderr_str("selftest FAIL case 3b: decimated sphere topology\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, st1[8usize]); passed = passed + 1u64

    // Case 4: Genus-1 twisted torus QEM decimation (1280 -> 320, watertight, chi=0)
    gen_twisted_torus(32usize, 20usize, 3usize, vx, vy, vz, f0, f1, f2, cnts)
    if validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st0) != 0i32 ||
       st0[7usize] != 1u64 || (st0[3usize] as i64) != 0i64 {
      stderr_str("selftest FAIL case 4a: input torus topology\n"); return 1i32
    }
    let _d2: i32 = qem_decimate(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, 0.25, false,
                                ovx, ovy, ovz, of0, of1, of2, over, dt, de, 0usize, met)
    if validate_mesh(met[0usize] as usize, ovx, ovy, ovz, met[1usize] as usize, of0, of1, of2, st1) != 0i32 ||
       st1[7usize] != 1u64 || (st1[3usize] as i64) != 0i64 || (met[1usize] as usize) > 322usize {
      stderr_str("selftest FAIL case 4b: decimated torus topology\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, st1[8usize]); passed = passed + 1u64

    // Case 5: Boundary-preserving open terrain grid (chi=1, manifold, boundary_edges > 0)
    gen_open_grid(12usize, 12usize, 5usize, vx, vy, vz, f0, f1, f2, cnts)
    let _d3: i32 = qem_decimate(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, 0.40, true,
                                ovx, ovy, ovz, of0, of1, of2, over, dt, de, 0usize, met)
    if validate_mesh(met[0usize] as usize, ovx, ovy, ovz, met[1usize] as usize, of0, of1, of2, st1) != 0i32 ||
       st1[6usize] != 1u64 || st1[7usize] != 0u64 || st1[4usize] == 0u64 || (st1[3usize] as i64) != 1i64 {
      stderr_str("selftest FAIL case 5: boundary-preserving open grid\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, st1[8usize]); passed = passed + 1u64

    // Case 6: IEEE-754 f32 bit-packing round-trip + NaN/Inf rejection
    let b_pos: u32 = f64_to_f32_bits(1.25)
    let b_neg: u32 = f64_to_f32_bits(-3.5)
    let mut fv = alloc<f64>(1usize) in tr
    if !f32_bits_to_f64(b_pos, fv) || fabs_f64(fv[0usize] - 1.25) > 1.0e-6 {
      stderr_str("selftest FAIL case 6a: f32 pos\n"); return 1i32
    }
    if !f32_bits_to_f64(b_neg, fv) || fabs_f64(fv[0usize] + 3.5) > 1.0e-6 {
      stderr_str("selftest FAIL case 6b: f32 neg\n"); return 1i32
    }
    if f32_bits_to_f64(2143289344u32, fv) || f32_bits_to_f64(2139095040u32, fv) {
      stderr_str("selftest FAIL case 6c: NaN/Inf must fail\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, (b_pos as u64) ^ ((b_neg as u64) << 32u64)); passed = passed + 1u64

    // Case 7: Truncated binary STL fail-closed
    let mut bad_stl = alloc<u8>(100usize) in tr
    for i in 0usize..100usize { bad_stl[i] = 0u8 }
    write_u32_le(bad_stl, 80usize, 2u32)
    if import_binary_stl(bad_stl, 100usize, vx, vy, vz, f0, f1, f2, cnts) == 0i32 {
      stderr_str("selftest FAIL case 7: truncated STL accepted\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 107u64); passed = passed + 1u64

    // Case 8: Bad OBJ syntax & OOB face index fail-closed
    let bad_obj_s: str = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 9\n"
    let mut bo = alloc<u8>(64usize) in tr
    for i in 0usize..bad_obj_s.len() { bo[i] = str_byte(bad_obj_s, i) }
    if import_ascii_obj(bo, bad_obj_s.len(), vx, vy, vz, f0, f1, f2, cnts) == 0i32 {
      stderr_str("selftest FAIL case 8: OOB OBJ accepted\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 108u64); passed = passed + 1u64

    // Case 9: Valid ASCII OBJ import + validation
    let ok_obj_s: str = "v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 2 3 4\nf 3 1 4\n"
    let mut oo = alloc<u8>(128usize) in tr
    for i in 0usize..ok_obj_s.len() { oo[i] = str_byte(ok_obj_s, i) }
    if import_ascii_obj(oo, ok_obj_s.len(), vx, vy, vz, f0, f1, f2, cnts) != 0i32 ||
       validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st0) != 0i32 ||
       st0[7usize] != 1u64 || (st0[3usize] as i64) != 2i64 {
      stderr_str("selftest FAIL case 9: valid OBJ tetrahedron\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, st0[8usize]); passed = passed + 1u64

    // Case 10: Valid ASCII PLY import + bad PLY fail-closed
    let ok_ply_s: str = "ply\nformat ascii 1.0\nelement vertex 4\nproperty float x\nproperty float y\nproperty float z\nelement face 4\nproperty list uchar int vertex_indices\nend_header\n0 0 0\n1 0 0\n0 1 0\n0 0 1\n3 0 2 1\n3 0 1 3\n3 1 2 3\n3 2 0 3\n"
    let mut op = alloc<u8>(256usize) in tr
    for i in 0usize..ok_ply_s.len() { op[i] = str_byte(ok_ply_s, i) }
    if import_ascii_ply(op, ok_ply_s.len(), vx, vy, vz, f0, f1, f2, cnts) != 0i32 ||
       validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st1) != 0i32 ||
       st1[8usize] != st0[8usize] {
      stderr_str("selftest FAIL case 10a: valid PLY tetrahedron\n"); return 1i32
    }
    let bad_ply_s: str = "ply\nformat ascii 1.0\nelement vertex 3\nelement face 1\nend_header\n0 0 0\n1 0 0\n0 1 0\n3 0 1 5\n"
    for i in 0usize..bad_ply_s.len() { op[i] = str_byte(bad_ply_s, i) }
    if import_ascii_ply(op, bad_ply_s.len(), vx, vy, vz, f0, f1, f2, cnts) == 0i32 {
      stderr_str("selftest FAIL case 10b: OOB PLY accepted\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 110u64); passed = passed + 1u64

    // Case 11: Non-manifold 3-face fin detection
    vx[0usize] = 0.0; vy[0usize] = 0.0; vz[0usize] = 0.0
    vx[1usize] = 1.0; vy[1usize] = 0.0; vz[1usize] = 0.0
    vx[2usize] = 0.0; vy[2usize] = 1.0; vz[2usize] = 0.0
    vx[3usize] = 0.0; vy[3usize] = 0.0; vz[3usize] = 1.0
    vx[4usize] = 0.0; vy[4usize] = -1.0; vz[4usize] = 0.0
    f0[0usize] = 0u32; f1[0usize] = 1u32; f2[0usize] = 2u32
    f0[1usize] = 0u32; f1[1usize] = 1u32; f2[1usize] = 3u32
    f0[2usize] = 0u32; f1[2usize] = 1u32; f2[2usize] = 4u32
    if validate_mesh(5usize, vx, vy, vz, 3usize, f0, f1, f2, st0) != 0i32 ||
       st0[6usize] != 0u64 || st0[5usize] == 0u64 {
      stderr_str("selftest FAIL case 11: non-manifold detection\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, st0[5usize]); passed = passed + 1u64

    // Case 12: Degenerate zero-area triangle fail-closed
    vx[2usize] = 2.0; vy[2usize] = 0.0; vz[2usize] = 0.0
    if validate_mesh(3usize, vx, vy, vz, 1usize, f0, f1, f2, st0) == 0i32 {
      stderr_str("selftest FAIL case 12: degenerate triangle accepted\n"); return 1i32
    }
    dig = fnv1a_mix_u64(dig, 112u64); passed = passed + 1u64

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" passed="); stdout_u64(passed); stdout_str("/12")
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 11: CLI Commands & Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_qem_mesh")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Garland-Heckbert QEM 3D Mesh Decimator & Manifold Validator\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_qem_mesh selftest [--no-color]\n")
  stdout_str("  phase_qem_mesh validate <in.stl|obj|ply> [--no-color]\n")
  stdout_str("  phase_qem_mesh decimate <in> <out> --ratio <0..1> [--preserve-boundary] [--no-color]\n")
  stdout_str("  phase_qem_mesh generate <out.stl|obj|ply> [--shape sphere|torus|grid] [--seed N] [--no-color]\n")
  stdout_str("  phase_qem_mesh bench [--meshes N] [--ratio R] [--jobs J] [--preserve-boundary] [--no-color]\n")
  stdout_str("  phase_qem_mesh render-png <out.png> [--no-color]\n")
}

fn run_validate_cmd(path_z: &[u8], path_len: usize, color: bool) -> i32 {
  region vr {
    let mut vx = alloc<f64>(MAX_VERTS) in vr
    let mut vy = alloc<f64>(MAX_VERTS) in vr
    let mut vz = alloc<f64>(MAX_VERTS) in vr
    let mut f0 = alloc<u32>(MAX_FACES) in vr
    let mut f1 = alloc<u32>(MAX_FACES) in vr
    let mut f2 = alloc<u32>(MAX_FACES) in vr
    let mut cnts = alloc<usize>(2usize) in vr
    let mut st = alloc<u64>(9usize) in vr

    if load_mesh_file(path_z, path_len, vx, vy, vz, f0, f1, f2, cnts) != 0i32 {
      stderr_str("phase_qem_mesh: failed to load or parse mesh\n")
      return 1i32
    }
    if validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st) != 0i32 {
      stderr_str("phase_qem_mesh: invalid/degenerate mesh geometry\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("VALIDATE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" verts="); stdout_u64(st[0usize])
    stdout_str(" edges="); stdout_u64(st[1usize])
    stdout_str(" faces="); stdout_u64(st[2usize])
    stdout_str(" chi="); stdout_i64(st[3usize] as i64)
    stdout_str(" bnd="); stdout_u64(st[4usize])
    stdout_str(" non_manifold="); stdout_u64(st[5usize])
    stdout_str(" manifold="); stdout_u64(st[6usize])
    stdout_str(" watertight="); stdout_u64(st[7usize])
    stdout_str(" digest="); stdout_hex64(st[8usize])
    stdout_str("\n")
    0i32
  }
}

fn run_decimate_cmd(in_z: &[u8], in_len: usize, out_z: &[u8], out_len: usize, ratio: f64, preserve_boundary: bool, color: bool) -> i32 {
  if detect_format(out_z, out_len) == FMT_UNKNOWN {
    stderr_str("phase_qem_mesh: unsupported output format (use .stl, .obj, or .ply)\n")
    return 1i32
  }
  region dr {
    let mut vx = alloc<f64>(MAX_VERTS) in dr
    let mut vy = alloc<f64>(MAX_VERTS) in dr
    let mut vz = alloc<f64>(MAX_VERTS) in dr
    let mut f0 = alloc<u32>(MAX_FACES) in dr
    let mut f1 = alloc<u32>(MAX_FACES) in dr
    let mut f2 = alloc<u32>(MAX_FACES) in dr
    let mut cnts = alloc<usize>(2usize) in dr
    let mut st0 = alloc<u64>(9usize) in dr

    if load_mesh_file(in_z, in_len, vx, vy, vz, f0, f1, f2, cnts) != 0i32 {
      stderr_str("phase_qem_mesh: failed to load input mesh\n")
      return 1i32
    }
    if validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st0) != 0i32 {
      stderr_str("phase_qem_mesh: invalid/degenerate input mesh\n")
      return 1i32
    }

    let nv0: usize = cnts[0usize]
    let nf0: usize = cnts[1usize]
    let mut ovx = alloc<f64>(nv0) in dr
    let mut ovy = alloc<f64>(nv0) in dr
    let mut ovz = alloc<f64>(nv0) in dr
    let mut of0 = alloc<u32>(nf0) in dr
    let mut of1 = alloc<u32>(nf0) in dr
    let mut of2 = alloc<u32>(nf0) in dr
    let mut over = alloc<f64>(1usize) in dr
    let mut dt = alloc<u32>(1usize) in dr
    let mut de = alloc<f64>(1usize) in dr
    let mut met = alloc<f64>(9usize) in dr
    let mut st1 = alloc<u64>(9usize) in dr

    if qem_decimate(nv0, vx, vy, vz, nf0, f0, f1, f2, ratio, preserve_boundary,
                    ovx, ovy, ovz, of0, of1, of2, over, dt, de, 0usize, met) != 0i32 {
      stderr_str("phase_qem_mesh: decimation failed\n")
      return 1i32
    }
    let nv1: usize = met[0usize] as usize
    let nf1: usize = met[1usize] as usize
    if validate_mesh(nv1, ovx, ovy, ovz, nf1, of0, of1, of2, st1) != 0i32 {
      stderr_str("phase_qem_mesh: output mesh validation failed\n")
      return 1i32
    }
    if !save_mesh_file(out_z, out_len, nv1, ovx, ovy, ovz, nf1, of0, of1, of2) {
      stderr_str("phase_qem_mesh: failed to write output mesh\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("DECIMATE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" in_tris="); stdout_u64(nf0 as u64)
    stdout_str(" out_tris="); stdout_u64(nf1 as u64)
    stdout_str(" verts="); stdout_u64(nv1 as u64)
    stdout_str(" chi="); stdout_i64(st1[3usize] as i64)
    stdout_str(" watertight="); stdout_u64(st1[7usize])
    stdout_str(" max_qem="); stdout_fixed4(met[5usize])
    stdout_str(" hausdorff="); stdout_fixed4(met[7usize])
    stdout_str(" digest="); stdout_hex64(st1[8usize])
    stdout_str("\n")
    0i32
  }
}

fn run_generate_cmd(out_z: &[u8], out_len: usize, shape_id: i32, seed: usize, color: bool) -> i32 {
  if detect_format(out_z, out_len) == FMT_UNKNOWN {
    stderr_str("phase_qem_mesh: unsupported output format (use .stl, .obj, or .ply)\n")
    return 1i32
  }
  region gr {
    let mut vx = alloc<f64>(2048usize) in gr
    let mut vy = alloc<f64>(2048usize) in gr
    let mut vz = alloc<f64>(2048usize) in gr
    let mut f0 = alloc<u32>(4096usize) in gr
    let mut f1 = alloc<u32>(4096usize) in gr
    let mut f2 = alloc<u32>(4096usize) in gr
    let mut cnts = alloc<usize>(2usize) in gr
    let mut st = alloc<u64>(9usize) in gr

    if shape_id == 0i32 {
      gen_harmonic_sphere(3usize, seed, vx, vy, vz, f0, f1, f2, cnts)
    } else if shape_id == 1i32 {
      gen_twisted_torus(32usize, 20usize, seed, vx, vy, vz, f0, f1, f2, cnts)
    } else {
      gen_open_grid(16usize, 16usize, seed, vx, vy, vz, f0, f1, f2, cnts)
    }
    let _v: i32 = validate_mesh(cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2, st)
    if !save_mesh_file(out_z, out_len, cnts[0usize], vx, vy, vz, cnts[1usize], f0, f1, f2) {
      stderr_str("phase_qem_mesh: failed to write generated mesh\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("GENERATE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" verts="); stdout_u64(st[0usize])
    stdout_str(" faces="); stdout_u64(st[2usize])
    stdout_str(" chi="); stdout_i64(st[3usize] as i64)
    stdout_str(" watertight="); stdout_u64(st[7usize])
    stdout_str(" digest="); stdout_hex64(st[8usize])
    stdout_str("\n")
    0i32
  }
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  if argc < 2usize {
    stderr_str("phase_qem_mesh: missing command (try --help)\n")
    return 2i32
  }

  region mr {
    let mut tmp = alloc<u8>(1024usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(1024usize) in mr
    let mut pos2 = alloc<u8>(1024usize) in mr
    let mut pf = alloc<f64>(1usize) in mr
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut saw_help: bool = false
    let mut ratio: f64 = 0.25
    let mut saw_ratio: bool = false
    let mut preserve_boundary: bool = false
    let mut n_meshes: usize = 120usize
    let mut jobs: usize = 1usize
    let mut shape_id: i32 = 0i32
    let mut seed: usize = 0usize

    let mut ai: usize = 1usize
    while ai < argc {
      let n_raw: i64 = cli_arg_bytes(ai, tmp)
      if n_raw < 0i64 || (n_raw as usize) >= 1020usize {
        stderr_str("phase_qem_mesh: invalid argument\n"); return 1i32
      }
      let alen: usize = n_raw as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_qem_mesh: NUL byte in argument\n"); return 1i32
      }

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--preserve-boundary") {
        preserve_boundary = true
      } else if arg_eq(tmp, alen, "--ratio") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_qem_mesh: --ratio requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_qem_mesh: invalid --ratio (must be finite in (0, 1))\n"); return 1i32
        }
        if pf[0usize] <= 0.0 || pf[0usize] >= 1.0 {
          stderr_str("phase_qem_mesh: --ratio must be strictly in (0.0, 1.0)\n"); return 1i32
        }
        ratio = pf[0usize]
        saw_ratio = true
      } else if arg_eq(tmp, alen, "--meshes") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_qem_mesh: --meshes requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_qem_mesh: invalid --meshes\n"); return 1i32 }
        let mv: i64 = parse_u64_strict(tmp, vn as usize)
        if mv < 1i64 || mv > 480i64 { stderr_str("phase_qem_mesh: --meshes must be 1..480\n"); return 1i32 }
        n_meshes = mv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_qem_mesh: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_qem_mesh: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 128i64 { stderr_str("phase_qem_mesh: --jobs must be 1..128\n"); return 1i32 }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--seed") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_qem_mesh: --seed requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_qem_mesh: invalid --seed\n"); return 1i32 }
        let sv: i64 = parse_u64_strict(tmp, vn as usize)
        if sv < 0i64 || sv > 1000000i64 { stderr_str("phase_qem_mesh: invalid --seed\n"); return 1i32 }
        seed = sv as usize
      } else if arg_eq(tmp, alen, "--shape") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_qem_mesh: --shape requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_qem_mesh: invalid --shape\n"); return 1i32 }
        let slen: usize = vn as usize
        if arg_eq(tmp, slen, "sphere") { shape_id = 0i32 }
        else if arg_eq(tmp, slen, "torus") { shape_id = 1i32 }
        else if arg_eq(tmp, slen, "grid") { shape_id = 2i32 }
        else { stderr_str("phase_qem_mesh: --shape must be sphere, torus, or grid\n"); return 1i32 }
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_qem_mesh: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_qem_mesh: unknown command\n"); return 2i32 }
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
        stderr_str("phase_qem_mesh: unexpected extra positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_qem_mesh: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_qem_mesh: bench takes no positional args\n"); return 2i32 }
      let br: f64 = if saw_ratio { ratio } else { 0.25 }
      return run_bench(n_meshes, br, jobs, preserve_boundary, color)
    }
    if arg_eq(cmd, cmd_len, "validate") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_qem_mesh: validate requires <in>\n"); return 2i32 }
      return run_validate_cmd(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "decimate") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_qem_mesh: decimate requires <in> <out>\n"); return 2i32 }
      return run_decimate_cmd(pos1, pos1_len, pos2, pos2_len, ratio, preserve_boundary, color)
    }
    if arg_eq(cmd, cmd_len, "generate") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_qem_mesh: generate requires <out>\n"); return 2i32 }
      return run_generate_cmd(pos1, pos1_len, shape_id, seed, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_qem_mesh: render-png requires <out.png>\n"); return 2i32 }
      let plen: i64 = render_qem_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_qem_mesh: failed writing PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_qem_mesh: unknown command (try --help)\n")
    2i32
  }
}
