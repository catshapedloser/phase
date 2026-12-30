// phase_slam.ph
// Pure-Phase Zero-Unsafe 3D SE(3) Pose-Graph SLAM & LM Optimizer:
//   - Real SO(3)/SE(3) Lie-group math: hat/vee, Rodrigues exp/log with exact
//     small-angle Taylor guards & pi-angle fallback, Adjoint Adj(T), compose, inverse
//   - Exact analytical 6x6 left/right SE(3) Jacobians (Barfoot closed-form Q)
//   - Huber and Cauchy robust kernels + Mahalanobis chi-squared loop-closure
//     outlier rejection
//   - Gauge-fixed (anchor pose 0) sparse 6x6 block LDL^T linear solver with
//     symbolic fill-in and Levenberg-Marquardt adaptive damping
//   - Strict fail-closed .g2o parser (VERTEX_SE3:QUAT + EDGE_SE3:QUAT) with
//     6x6 SPD information-matrix check and BFS graph connectivity check
//   - Parallel multi-graph batch optimization via `par for` (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum 3D SLAM Dashboard PNG
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS /usr/lib/libSystem.B.dylib POSIX syscalls, libm, and GCD for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes & Core Math
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL: i32 = -2i32
const ERR_PARSE: i32 = -3i32
const ERR_NAN: i32 = -4i32
const ERR_PARAM: i32 = -5i32
const ERR_OOB: i32 = -6i32
const ERR_SPD: i32 = -7i32
const ERR_DISCONN: i32 = -8i32
const ERR_SINGULAR: i32 = -9i32
const ERR_EMPTY: i32 = -10i32

const MAX_POSES: usize = 256usize
const MAX_EDGES: usize = 4096usize
const MAX_G2O_BYTES: usize = 8388608usize

const KERNEL_NONE: i32 = 0i32
const KERNEL_HUBER: i32 = 1i32
const KERNEL_CAUCHY: i32 = 2i32

const PI: f64 = 3.14159265358979323846f64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  x
}

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { return a }
  b
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { return a }
  b
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { return lo }
  if x > hi { return hi }
  x
}

fn is_finite_f64(x: f64) -> bool {
  if x != x { return false }
  if x > 1.0e300f64 || x < -1.0e300f64 { return false }
  true
}

fn floor_f64(x: f64) -> f64 {
  if !is_finite_f64(x) { return x }
  if abs_f64(x) >= 4503599627370496.0f64 { return x }
  let t: i64 = x as i64
  let tf: f64 = t as f64
  if tf > x { return tf - 1.0f64 }
  tf
}

fn round_i64_f64(x: f64) -> i64 {
  if x >= 0.0f64 { return floor_f64(x + 0.5f64) as i64 }
  0i64 - (floor_f64(0.5f64 - x) as i64)
}

fn ln_f64(x_in: f64) -> f64 {
  if x_in <= 0.0f64 { return -700.0f64 }
  let mut m: f64 = x_in
  let mut k: i64 = 0i64
  while m >= 1.4142135623730951f64 { m = m * 0.5f64; k = k + 1i64 }
  while m < 0.7071067811865476f64 { m = m * 2.0f64; k = k - 1i64 }
  let u: f64 = (m - 1.0f64) / (m + 1.0f64)
  let u2: f64 = u * u
  let mut p: f64 = 1.0f64 / 17.0f64
  p = (1.0f64 / 15.0f64) + u2 * p
  p = (1.0f64 / 13.0f64) + u2 * p
  p = (1.0f64 / 11.0f64) + u2 * p
  p = (1.0f64 / 9.0f64) + u2 * p
  p = (1.0f64 / 7.0f64) + u2 * p
  p = (1.0f64 / 5.0f64) + u2 * p
  p = (1.0f64 / 3.0f64) + u2 * p
  p = 1.0f64 + u2 * p
  2.0f64 * u * p + (k as f64) * 0.69314718055994530942f64
}

fn atan_pos_f64(z_in: f64) -> f64 {
  let mut z: f64 = z_in
  let mut flip: bool = false
  if z > 1.0f64 { z = 1.0f64 / z; flip = true }
  let mut shift: bool = false
  if z > 0.2679491924311227f64 {
    let s3: f64 = 1.7320508075688772f64
    z = (z * s3 - 1.0f64) / (s3 + z)
    shift = true
  }
  let z2: f64 = z * z
  let mut p: f64 = 1.0f64 / 21.0f64
  p = (1.0f64 / 19.0f64) - z2 * p
  p = (1.0f64 / 17.0f64) - z2 * p
  p = (1.0f64 / 15.0f64) - z2 * p
  p = (1.0f64 / 13.0f64) - z2 * p
  p = (1.0f64 / 11.0f64) - z2 * p
  p = (1.0f64 / 9.0f64) - z2 * p
  p = (1.0f64 / 7.0f64) - z2 * p
  p = (1.0f64 / 5.0f64) - z2 * p
  p = (1.0f64 / 3.0f64) - z2 * p
  p = 1.0f64 - z2 * p
  let mut r: f64 = z * p
  if shift { r = r + 0.5235987755982989f64 }
  if flip { r = 1.5707963267948966f64 - r }
  r
}

fn atan2_f64(y: f64, x: f64) -> f64 {
  if x > 0.0f64 {
    let a: f64 = atan_pos_f64(abs_f64(y) / x)
    return if y < 0.0f64 { 0.0f64 - a } else { a }
  }
  if x < 0.0f64 {
    let a: f64 = PI - atan_pos_f64(abs_f64(y) / (0.0f64 - x))
    return if y < 0.0f64 { 0.0f64 - a } else { a }
  }
  if y > 0.0f64 { return 0.5f64 * PI }
  if y < 0.0f64 { return -0.5f64 * PI }
  0.0f64
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v
  for _b in 0usize..8usize {
    h = h ^ (x & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    x = x >> 8u64
  }
  h
}

fn fnv1a_f64_q(h_in: u64, v: f64, scale: f64) -> u64 {
  let q: i64 = round_i64_f64(v * scale)
  fnv1a_u64(h_in, q as u64)
}

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let n: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..n {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  h
}

fn xorshift64star(st: &mut [u64]) -> u64
  requires st.len() >= 1usize
{
  let mut x: u64 = st[0usize]
  x = x ^ (x >> 12u64)
  x = x ^ (x << 25u64)
  x = x ^ (x >> 27u64)
  st[0usize] = x
  wrapping_mul(x, 2685821657736338717u64)
}

fn rng_uniform01(st: &mut [u64]) -> f64
  requires st.len() >= 1usize
{
  let r: u64 = xorshift64star(st) >> 11u64
  (r as f64) * (1.0f64 / 9007199254740992.0f64)
}

fn rng_gauss(st: &mut [u64]) -> f64
  requires st.len() >= 1usize
{
  let u1: f64 = max_f64(rng_uniform01(st), 1.0e-12f64)
  let u2: f64 = rng_uniform01(st)
  sqrt(-2.0f64 * ln_f64(u1)) * cos(2.0f64 * PI * u2)
}

// ============================================================================
// 2. Formatting, ANSI (NO_COLOR), Strict Parsing & POSIX File I/O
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
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && off + i < buf.len() {
    buf[off + i] = str_byte(s, i)
    i = i + 1usize
  }
  i
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut v: u64 = val
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut w: usize = 0usize
    while w < n && off + w < buf.len() {
      buf[off + w] = tmp[n - 1usize - w]
      w = w + 1usize
    }
    w
  }
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  let mut w: usize = 0usize
  while w < 16usize && off + w < buf.len() {
    let nib: usize = ((val >> ((15usize - w) * 4usize) as u64) & 15u64) as usize
    buf[off + w] = str_byte(hex, nib)
    w = w + 1usize
  }
  w
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize) -> usize {
  if !is_finite_f64(v_in) { return copy_str_to_buf("nan", buf, off) }
  let mut p: usize = off
  let mut scale: f64 = 1.0f64
  for _d in 0usize..decs { scale = scale * 10.0f64 }
  let mut scaled: i64 = round_i64_f64(v_in * scale)
  if scaled < 0i64 {
    if p < buf.len() { buf[p] = 45u8; p = p + 1usize }
    scaled = 0i64 - scaled
  }
  let mut iscale: u64 = 1u64
  for _d2 in 0usize..decs { iscale = iscale * 10u64 }
  let ipart: u64 = (scaled as u64) / iscale
  let fpart: u64 = (scaled as u64) % iscale
  p = p + write_u64_dec(buf, p, ipart)
  if decs > 0usize {
    if p < buf.len() { buf[p] = 46u8; p = p + 1usize }
    let mut div: u64 = iscale / 10u64
    for _d3 in 0usize..decs {
      let dig: u64 = (fpart / div) % 10u64
      if p < buf.len() { buf[p] = (48u64 + dig) as u8; p = p + 1usize }
      if div > 1u64 { div = div / 10u64 }
    }
  }
  p - off
}

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 13u8 || c == 10u8
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  let n: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..n {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn slice_eq_lit(buf: &[u8], s: usize, e: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if e < s || e - s != n { return false }
  for i in 0usize..n {
    if buf[s + i] != str_byte(lit, i) { return false }
  }
  true
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  slice_eq_lit(buf, 0usize, len, lit)
}

fn parse_i64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [i64]) -> bool
  requires out.len() >= 1usize
{
  if s_in >= e || e > buf.len() { return false }
  let mut p: usize = s_in
  let mut neg: bool = false
  if buf[p] == 45u8 { neg = true; p = p + 1usize }
  else if buf[p] == 43u8 { p = p + 1usize }
  if p >= e { return false }
  let mut acc: i64 = 0i64
  while p < e {
    let c: u8 = buf[p]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 900000000000000000i64 { return false }
    acc = acc * 10i64 + ((c - 48u8) as i64)
    p = p + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_f64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if s_in >= e || e > buf.len() { return false }
  let mut p: usize = s_in
  let mut neg: bool = false
  if buf[p] == 45u8 { neg = true; p = p + 1usize }
  else if buf[p] == 43u8 { p = p + 1usize }
  if p >= e { return false }
  let mut val: f64 = 0.0f64
  let mut digits: usize = 0usize
  while p < e && buf[p] >= 48u8 && buf[p] <= 57u8 {
    val = val * 10.0f64 + ((buf[p] - 48u8) as f64)
    digits = digits + 1usize
    p = p + 1usize
  }
  if p < e && buf[p] == 46u8 {
    p = p + 1usize
    let mut frac: f64 = 0.1f64
    while p < e && buf[p] >= 48u8 && buf[p] <= 57u8 {
      val = val + ((buf[p] - 48u8) as f64) * frac
      frac = frac * 0.1f64
      digits = digits + 1usize
      p = p + 1usize
    }
  }
  if digits == 0usize { return false }
  if p < e && (buf[p] == 101u8 || buf[p] == 69u8) {
    p = p + 1usize
    let mut eneg: bool = false
    if p < e && buf[p] == 45u8 { eneg = true; p = p + 1usize }
    else if p < e && buf[p] == 43u8 { p = p + 1usize }
    let mut edig: usize = 0usize
    let mut ev: i64 = 0i64
    while p < e && buf[p] >= 48u8 && buf[p] <= 57u8 {
      if ev < 400i64 { ev = ev * 10i64 + ((buf[p] - 48u8) as i64) }
      edig = edig + 1usize
      p = p + 1usize
    }
    if edig == 0usize || ev > 300i64 { return false }
    let mut pow10: f64 = 1.0f64
    let mut k: i64 = 0i64
    while k < ev { pow10 = pow10 * 10.0f64; k = k + 1i64 }
    if eneg { val = val / pow10 } else { val = val * pow10 }
  }
  if p != e { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn read_file_all_bytes(path: &[u8], pn: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if pn == 0usize || pn >= 4095usize || pn > path.len() { return ERR_IO }
  for i in 0usize..pn {
    if path[i] == 0u8 { return ERR_NUL }
  }
  let fd: i32 = open_ro(&path[0usize..pn])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target && target <= dst.len() {
    let n: i64 = read_fd_range(fd, &mut dst[got..target], target - got)
    if n <= 0i64 { let _c2: i32 = close_fd(fd); return ERR_IO }
    got = got + (n as usize)
  }
  let _c3: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all_bytes(path: &[u8], pn: usize, src: &[u8], len: usize) -> i32 {
  if pn == 0usize || pn >= 4095usize || pn > path.len() || len > src.len() { return ERR_IO }
  for i in 0usize..pn {
    if path[i] == 0u8 { return ERR_NUL }
  }
  let fd: i32 = creat_file(&path[0usize..pn], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len && len <= src.len() {
    let n: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    sent = sent + (n as usize)
  }
  let _c2: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. SO(3) / SE(3) Lie Group & Exact Analytical 6x6 Jacobians
// ============================================================================

fn mat3_mul(a: &[f64], ao: usize, b: &[f64], bo: usize, out: &mut [f64], oo: usize) -> ()
  requires ao + 9usize <= a.len()
  requires bo + 9usize <= b.len()
  requires oo + 9usize <= out.len()
{
  let as_: &[f64] = &a[ao..(ao + 9usize)]
  let bs_: &[f64] = &b[bo..(bo + 9usize)]
  let os_: &mut [f64] = &mut out[oo..(oo + 9usize)]
  if as_.len() < 9usize || bs_.len() < 9usize || os_.len() < 9usize { return }
  for r in 0usize..3usize {
    let r3: usize = r * 3usize
    let a0: f64 = as_[r3]
    let a1: f64 = as_[r3 + 1usize]
    let a2: f64 = as_[r3 + 2usize]
    for c in 0usize..3usize {
      os_[r3 + c] = a0 * bs_[c] + a1 * bs_[3usize + c] + a2 * bs_[6usize + c]
    }
  }
}

fn mat3_vec(m: &[f64], mo: usize, v: &[f64], vo: usize, out: &mut [f64], oo: usize) -> ()
  requires mo + 9usize <= m.len()
  requires vo + 3usize <= v.len()
  requires oo + 3usize <= out.len()
{
  let ms: &[f64] = &m[mo..(mo + 9usize)]
  let vs: &[f64] = &v[vo..(vo + 3usize)]
  let os: &mut [f64] = &mut out[oo..(oo + 3usize)]
  if ms.len() < 9usize || vs.len() < 3usize || os.len() < 3usize { return }
  let v0: f64 = vs[0usize]; let v1: f64 = vs[1usize]; let v2: f64 = vs[2usize]
  os[0usize] = ms[0usize] * v0 + ms[1usize] * v1 + ms[2usize] * v2
  os[1usize] = ms[3usize] * v0 + ms[4usize] * v1 + ms[5usize] * v2
  os[2usize] = ms[6usize] * v0 + ms[7usize] * v1 + ms[8usize] * v2
}

fn mat3_tvec(m: &[f64], mo: usize, v: &[f64], vo: usize, out: &mut [f64], oo: usize) -> ()
  requires mo + 9usize <= m.len()
  requires vo + 3usize <= v.len()
  requires oo + 3usize <= out.len()
{
  let ms: &[f64] = &m[mo..(mo + 9usize)]
  let vs: &[f64] = &v[vo..(vo + 3usize)]
  let os: &mut [f64] = &mut out[oo..(oo + 3usize)]
  if ms.len() < 9usize || vs.len() < 3usize || os.len() < 3usize { return }
  let v0: f64 = vs[0usize]; let v1: f64 = vs[1usize]; let v2: f64 = vs[2usize]
  os[0usize] = ms[0usize] * v0 + ms[3usize] * v1 + ms[6usize] * v2
  os[1usize] = ms[1usize] * v0 + ms[4usize] * v1 + ms[7usize] * v2
  os[2usize] = ms[2usize] * v0 + ms[5usize] * v1 + ms[8usize] * v2
}

fn so3_hat(w: &[f64], wo: usize, out: &mut [f64], oo: usize) -> ()
  requires wo + 3usize <= w.len()
  requires oo + 9usize <= out.len()
{
  let ws: &[f64] = &w[wo..(wo + 3usize)]
  let os: &mut [f64] = &mut out[oo..(oo + 9usize)]
  if ws.len() < 3usize || os.len() < 9usize { return }
  let wx: f64 = ws[0usize]; let wy: f64 = ws[1usize]; let wz: f64 = ws[2usize]
  os[0usize] = 0.0f64; os[1usize] = 0.0f64 - wz; os[2usize] = wy
  os[3usize] = wz;     os[4usize] = 0.0f64;      os[5usize] = 0.0f64 - wx
  os[6usize] = 0.0f64 - wy; os[7usize] = wx;     os[8usize] = 0.0f64
}

fn so3_vee(m: &[f64], mo: usize, out: &mut [f64], oo: usize) -> ()
  requires mo + 9usize <= m.len()
  requires oo + 3usize <= out.len()
{
  let ms: &[f64] = &m[mo..(mo + 9usize)]
  let os: &mut [f64] = &mut out[oo..(oo + 3usize)]
  if ms.len() < 9usize || os.len() < 3usize { return }
  os[0usize] = 0.5f64 * (ms[7usize] - ms[5usize])
  os[1usize] = 0.5f64 * (ms[2usize] - ms[6usize])
  os[2usize] = 0.5f64 * (ms[3usize] - ms[1usize])
}

fn so3_exp(phi: &[f64], po: usize, r_out: &mut [f64], ro: usize) -> ()
  requires po + 3usize <= phi.len()
  requires ro + 9usize <= r_out.len()
{
  let ps: &[f64] = &phi[po..(po + 3usize)]
  let rs: &mut [f64] = &mut r_out[ro..(ro + 9usize)]
  if ps.len() < 3usize || rs.len() < 9usize { return }
  let x: f64 = ps[0usize]; let y: f64 = ps[1usize]; let z: f64 = ps[2usize]
  let t2: f64 = x * x + y * y + z * z
  let t: f64 = sqrt(t2)
  let mut a: f64 = 1.0f64
  let mut b: f64 = 0.5f64
  if t < 1.0e-6f64 {
    a = 1.0f64 - t2 * (1.0f64 / 6.0f64) + t2 * t2 * (1.0f64 / 120.0f64)
    b = 0.5f64 - t2 * (1.0f64 / 24.0f64) + t2 * t2 * (1.0f64 / 720.0f64)
  } else {
    a = sin(t) / t
    b = (1.0f64 - cos(t)) / t2
  }
  let xx: f64 = x * x; let yy: f64 = y * y; let zz: f64 = z * z
  let xy: f64 = x * y; let xz: f64 = x * z; let yz: f64 = y * z
  rs[0usize] = 1.0f64 - b * (yy + zz)
  rs[1usize] = b * xy - a * z
  rs[2usize] = b * xz + a * y
  rs[3usize] = b * xy + a * z
  rs[4usize] = 1.0f64 - b * (xx + zz)
  rs[5usize] = b * yz - a * x
  rs[6usize] = b * xz - a * y
  rs[7usize] = b * yz + a * x
  rs[8usize] = 1.0f64 - b * (xx + yy)
}

fn so3_log(r: &[f64], ro: usize, phi_out: &mut [f64], po: usize) -> ()
  requires ro + 9usize <= r.len()
  requires po + 3usize <= phi_out.len()
{
  let rs: &[f64] = &r[ro..(ro + 9usize)]
  let ps: &mut [f64] = &mut phi_out[po..(po + 3usize)]
  if rs.len() < 9usize || ps.len() < 3usize { return }
  let r00: f64 = rs[0usize]; let r11: f64 = rs[4usize]; let r22: f64 = rs[8usize]
  let cos_t: f64 = clamp_f64((r00 + r11 + r22 - 1.0f64) * 0.5f64, -1.0f64, 1.0f64)
  let vx: f64 = 0.5f64 * (rs[7usize] - rs[5usize])
  let vy: f64 = 0.5f64 * (rs[2usize] - rs[6usize])
  let vz: f64 = 0.5f64 * (rs[3usize] - rs[1usize])
  let sin_t: f64 = sqrt(vx * vx + vy * vy + vz * vz)
  let t: f64 = atan2_f64(sin_t, cos_t)
  if t < 1.0e-6f64 {
    let sc: f64 = 1.0f64 + t * t * (1.0f64 / 6.0f64) + 7.0f64 * t * t * t * t * (1.0f64 / 360.0f64)
    ps[0usize] = vx * sc; ps[1usize] = vy * sc; ps[2usize] = vz * sc
    return
  }
  if PI - t < 1.0e-5f64 {
    let mut ax: f64 = 0.0f64; let mut ay: f64 = 0.0f64; let mut az: f64 = 0.0f64
    if r00 >= r11 && r00 >= r22 {
      ax = sqrt(max_f64(0.5f64 * (r00 + 1.0f64), 1.0e-18f64))
      let inv2: f64 = 0.5f64 / ax
      ay = 0.5f64 * (rs[1usize] + rs[3usize]) * inv2
      az = 0.5f64 * (rs[2usize] + rs[6usize]) * inv2
    } else if r11 >= r22 {
      ay = sqrt(max_f64(0.5f64 * (r11 + 1.0f64), 1.0e-18f64))
      let inv2: f64 = 0.5f64 / ay
      ax = 0.5f64 * (rs[1usize] + rs[3usize]) * inv2
      az = 0.5f64 * (rs[5usize] + rs[7usize]) * inv2
    } else {
      az = sqrt(max_f64(0.5f64 * (r22 + 1.0f64), 1.0e-18f64))
      let inv2: f64 = 0.5f64 / az
      ax = 0.5f64 * (rs[2usize] + rs[6usize]) * inv2
      ay = 0.5f64 * (rs[5usize] + rs[7usize]) * inv2
    }
    let an: f64 = sqrt(ax * ax + ay * ay + az * az)
    if an > 1.0e-15f64 { ax = ax / an; ay = ay / an; az = az / an }
    if ax * vx + ay * vy + az * vz < 0.0f64 { ax = 0.0f64 - ax; ay = 0.0f64 - ay; az = 0.0f64 - az }
    ps[0usize] = ax * t; ps[1usize] = ay * t; ps[2usize] = az * t
    return
  }
  let sc: f64 = t / sin_t
  ps[0usize] = vx * sc; ps[1usize] = vy * sc; ps[2usize] = vz * sc
}

fn so3_left_jac(phi: &[f64], po: usize, v_out: &mut [f64], vo: usize) -> ()
  requires po + 3usize <= phi.len()
  requires vo + 9usize <= v_out.len()
{
  let ps: &[f64] = &phi[po..(po + 3usize)]
  let vs: &mut [f64] = &mut v_out[vo..(vo + 9usize)]
  if ps.len() < 3usize || vs.len() < 9usize { return }
  let x: f64 = ps[0usize]; let y: f64 = ps[1usize]; let z: f64 = ps[2usize]
  let t2: f64 = x * x + y * y + z * z
  let t: f64 = sqrt(t2)
  let mut b: f64 = 0.5f64
  let mut c: f64 = 1.0f64 / 6.0f64
  if t < 1.0e-6f64 {
    b = 0.5f64 - t2 * (1.0f64 / 24.0f64) + t2 * t2 * (1.0f64 / 720.0f64)
    c = (1.0f64 / 6.0f64) - t2 * (1.0f64 / 120.0f64) + t2 * t2 * (1.0f64 / 5040.0f64)
  } else {
    b = (1.0f64 - cos(t)) / t2
    c = (t - sin(t)) / (t2 * t)
  }
  let xx: f64 = x * x; let yy: f64 = y * y; let zz: f64 = z * z
  let xy: f64 = x * y; let xz: f64 = x * z; let yz: f64 = y * z
  vs[0usize] = 1.0f64 - c * (yy + zz)
  vs[1usize] = c * xy - b * z
  vs[2usize] = c * xz + b * y
  vs[3usize] = c * xy + b * z
  vs[4usize] = 1.0f64 - c * (xx + zz)
  vs[5usize] = c * yz - b * x
  vs[6usize] = c * xz - b * y
  vs[7usize] = c * yz + b * x
  vs[8usize] = 1.0f64 - c * (xx + yy)
}

fn so3_left_jac_inv(phi: &[f64], po: usize, vi_out: &mut [f64], vo: usize) -> ()
  requires po + 3usize <= phi.len()
  requires vo + 9usize <= vi_out.len()
{
  let ps: &[f64] = &phi[po..(po + 3usize)]
  let vs: &mut [f64] = &mut vi_out[vo..(vo + 9usize)]
  if ps.len() < 3usize || vs.len() < 9usize { return }
  let x: f64 = ps[0usize]; let y: f64 = ps[1usize]; let z: f64 = ps[2usize]
  let t2: f64 = x * x + y * y + z * z
  let t: f64 = sqrt(t2)
  let mut d: f64 = 1.0f64 / 12.0f64
  if t < 1.0e-6f64 {
    d = (1.0f64 / 12.0f64) + t2 * (1.0f64 / 720.0f64) + t2 * t2 * (1.0f64 / 30240.0f64)
  } else {
    let ht: f64 = 0.5f64 * t
    d = (1.0f64 - ht * cos(ht) / sin(ht)) / t2
  }
  let xx: f64 = x * x; let yy: f64 = y * y; let zz: f64 = z * z
  let xy: f64 = x * y; let xz: f64 = x * z; let yz: f64 = y * z
  vs[0usize] = 1.0f64 - d * (yy + zz)
  vs[1usize] = d * xy + 0.5f64 * z
  vs[2usize] = d * xz - 0.5f64 * y
  vs[3usize] = d * xy - 0.5f64 * z
  vs[4usize] = 1.0f64 - d * (xx + zz)
  vs[5usize] = d * yz + 0.5f64 * x
  vs[6usize] = d * xz + 0.5f64 * y
  vs[7usize] = d * yz - 0.5f64 * x
  vs[8usize] = 1.0f64 - d * (xx + yy)
}

fn se3_exp(xi: &[f64], xo: usize, r_out: &mut [f64], ro: usize, t_out: &mut [f64], to: usize) -> ()
  requires xo + 6usize <= xi.len()
  requires ro + 9usize <= r_out.len()
  requires to + 3usize <= t_out.len()
{
  let xo3: usize = xo + 3usize
  if xo3 + 3usize > xi.len() || xo + 3usize > xi.len() { return }
  so3_exp(xi, xo3, r_out, ro)
  region sr {
    let mut v = alloc<f64>(9usize) in sr
    so3_left_jac(xi, xo3, v, 0usize)
    mat3_vec(v, 0usize, xi, xo, t_out, to)
  }
}

fn se3_log(r: &[f64], ro: usize, t: &[f64], to: usize, xi_out: &mut [f64], xo: usize) -> ()
  requires ro + 9usize <= r.len()
  requires to + 3usize <= t.len()
  requires xo + 6usize <= xi_out.len()
{
  let xo3: usize = xo + 3usize
  if xo3 + 3usize > xi_out.len() || xo + 3usize > xi_out.len() { return }
  so3_log(r, ro, xi_out, xo3)
  region sr {
    let mut vi = alloc<f64>(9usize) in sr
    so3_left_jac_inv(xi_out, xo3, vi, 0usize)
    mat3_vec(vi, 0usize, t, to, xi_out, xo)
  }
}

fn se3_compose(
  ra: &[f64], rao: usize, ta: &[f64], tao: usize,
  rb: &[f64], rbo: usize, tb: &[f64], tbo: usize,
  rc: &mut [f64], rco: usize, tc: &mut [f64], tco: usize
) -> ()
  requires rao + 9usize <= ra.len()
  requires tao + 3usize <= ta.len()
  requires rbo + 9usize <= rb.len()
  requires tbo + 3usize <= tb.len()
  requires rco + 9usize <= rc.len()
  requires tco + 3usize <= tc.len()
{
  mat3_mul(ra, rao, rb, rbo, rc, rco)
  mat3_vec(ra, rao, tb, tbo, tc, tco)
  let tas: &[f64] = &ta[tao..(tao + 3usize)]
  let tcs: &mut [f64] = &mut tc[tco..(tco + 3usize)]
  if tas.len() < 3usize || tcs.len() < 3usize { return }
  tcs[0usize] = tcs[0usize] + tas[0usize]
  tcs[1usize] = tcs[1usize] + tas[1usize]
  tcs[2usize] = tcs[2usize] + tas[2usize]
}

fn se3_inverse(
  r: &[f64], ro: usize, t: &[f64], to: usize,
  ri: &mut [f64], rio: usize, ti: &mut [f64], tio: usize
) -> ()
  requires ro + 9usize <= r.len()
  requires to + 3usize <= t.len()
  requires rio + 9usize <= ri.len()
  requires tio + 3usize <= ti.len()
{
  if true {
    let rs: &[f64] = &r[ro..(ro + 9usize)]
    let ris: &mut [f64] = &mut ri[rio..(rio + 9usize)]
    if rs.len() < 9usize || ris.len() < 9usize { return }
    for a in 0usize..3usize {
      for b in 0usize..3usize {
        ris[a * 3usize + b] = rs[b * 3usize + a]
      }
    }
  }
  mat3_tvec(r, ro, t, to, ti, tio)
  let tis: &mut [f64] = &mut ti[tio..(tio + 3usize)]
  if tis.len() < 3usize { return }
  tis[0usize] = 0.0f64 - tis[0usize]
  tis[1usize] = 0.0f64 - tis[1usize]
  tis[2usize] = 0.0f64 - tis[2usize]
}

fn se3_adjoint(r: &[f64], ro: usize, t: &[f64], to: usize, adj: &mut [f64], ws: &mut [f64]) -> ()
  requires ro + 9usize <= r.len()
  requires to + 3usize <= t.len()
  requires adj.len() >= 36usize
  requires ws.len() >= 18usize
{
  let rs: &[f64] = &r[ro..(ro + 9usize)]
  let ts: &[f64] = &t[to..(to + 3usize)]
  if rs.len() < 9usize || ts.len() < 3usize { return }
  let t0: f64 = ts[0usize]; let t1: f64 = ts[1usize]; let t2: f64 = ts[2usize]
  ws[0usize] = 0.0f64;  ws[1usize] = 0.0f64 - t2; ws[2usize] = t1
  ws[3usize] = t2;      ws[4usize] = 0.0f64;      ws[5usize] = 0.0f64 - t0
  ws[6usize] = 0.0f64 - t1; ws[7usize] = t0;      ws[8usize] = 0.0f64
  for a in 0usize..3usize {
    let a3: usize = a * 3usize
    let x0: f64 = ws[a3]; let x1: f64 = ws[a3 + 1usize]; let x2: f64 = ws[a3 + 2usize]
    for b in 0usize..3usize {
      ws[9usize + a3 + b] = x0 * rs[b] + x1 * rs[3usize + b] + x2 * rs[6usize + b]
    }
  }
  for i in 0usize..36usize { adj[i] = 0.0f64 }
  for a in 0usize..3usize {
    for b in 0usize..3usize {
      let rv: f64 = rs[a * 3usize + b]
      adj[a * 6usize + b] = rv
      adj[a * 6usize + 3usize + b] = ws[9usize + a * 3usize + b]
      adj[(a + 3usize) * 6usize + 3usize + b] = rv
    }
  }
}

fn mat3_mul_in_ws(ws: &mut [f64], ao: usize, bo: usize, oo: usize) -> ()
  requires ao + 9usize <= ws.len()
  requires bo + 9usize <= ws.len()
  requires oo + 9usize <= ws.len()
{
  let n: usize = ws.len()
  for i in 0usize..3usize {
    let i3: usize = i * 3usize
    let ai0: usize = ao + i3
    let ai1: usize = ai0 + 1usize
    let ai2: usize = ai0 + 2usize
    let mut a0: f64 = 0.0f64
    let mut a1: f64 = 0.0f64
    let mut a2: f64 = 0.0f64
    if ai0 < n && ai1 < n && ai2 < n {
      a0 = ws[ai0]
      a1 = ws[ai1]
      a2 = ws[ai2]
    }
    for j in 0usize..3usize {
      let bi0: usize = bo + j
      let bi1: usize = bi0 + 3usize
      let bi2: usize = bi0 + 6usize
      let oi: usize = oo + i3 + j
      if bi0 < n && bi1 < n && bi2 < n && oi < n {
        ws[oi] = a0 * ws[bi0] + a1 * ws[bi1] + a2 * ws[bi2]
      }
    }
  }
}

fn se3_left_jac_inv_ws(xi: &[f64], xo: usize, jli: &mut [f64], ws: &mut [f64]) -> ()
  requires xo + 6usize <= xi.len()
  requires jli.len() >= 36usize
  requires ws.len() >= 126usize
{
  let xo3: usize = xo + 3usize
  if xo3 + 3usize > xi.len() || xo + 3usize > xi.len() { return }
  so3_hat(xi, xo3, ws, 0usize)
  so3_hat(xi, xo, ws, 9usize)
  mat3_mul_in_ws(ws, 0usize, 0usize, 18usize)
  mat3_mul_in_ws(ws, 0usize, 9usize, 27usize)
  mat3_mul_in_ws(ws, 9usize, 0usize, 36usize)
  mat3_mul_in_ws(ws, 27usize, 0usize, 45usize)
  mat3_mul_in_ws(ws, 18usize, 9usize, 54usize)
  mat3_mul_in_ws(ws, 9usize, 18usize, 63usize)
  mat3_mul_in_ws(ws, 27usize, 18usize, 72usize)
  mat3_mul_in_ws(ws, 18usize, 36usize, 81usize)

  let wx: f64 = xi[xo + 3usize]; let wy: f64 = xi[xo + 4usize]; let wz: f64 = xi[xo + 5usize]
  let t2: f64 = wx * wx + wy * wy + wz * wz
  let t: f64 = sqrt(t2)
  let mut c1: f64 = 1.0f64 / 6.0f64
  let mut c2: f64 = 1.0f64 / 24.0f64
  let mut c3: f64 = 1.0f64 / 120.0f64
  if t < 1.0e-4f64 {
    let t4: f64 = t2 * t2
    c1 = (1.0f64 / 6.0f64) - t2 * (1.0f64 / 120.0f64) + t4 * (1.0f64 / 5040.0f64)
    c2 = (1.0f64 / 24.0f64) - t2 * (1.0f64 / 720.0f64) + t4 * (1.0f64 / 40320.0f64)
    c3 = (1.0f64 / 120.0f64) - t2 * (1.0f64 / 2520.0f64) + t4 * (1.0f64 / 120960.0f64)
  } else {
    let s: f64 = sin(t); let c: f64 = cos(t)
    let t3: f64 = t2 * t; let t4: f64 = t2 * t2; let t5: f64 = t4 * t
    c1 = (t - s) / t3
    c2 = (t2 + 2.0f64 * c - 2.0f64) / (2.0f64 * t4)
    c3 = (2.0f64 * t - 3.0f64 * s + t * c) / (2.0f64 * t5)
  }
  for k in 0usize..9usize {
    ws[90usize + k] = 0.5f64 * ws[9usize + k] + c1 * (ws[27usize + k] + ws[36usize + k] + ws[45usize + k]) + c2 * (ws[54usize + k] + ws[63usize + k] - 3.0f64 * ws[45usize + k]) + c3 * (ws[72usize + k] + ws[81usize + k])
  }
  so3_left_jac_inv(xi, xo3, ws, 99usize)
  mat3_mul_in_ws(ws, 99usize, 90usize, 108usize)
  mat3_mul_in_ws(ws, 108usize, 99usize, 117usize)
  for i in 0usize..36usize { jli[i] = 0.0f64 }
  for a in 0usize..3usize {
    for b in 0usize..3usize {
      let vv: f64 = ws[99usize + a * 3usize + b]
      jli[a * 6usize + b] = vv
      jli[a * 6usize + 3usize + b] = 0.0f64 - ws[117usize + a * 3usize + b]
      jli[(a + 3usize) * 6usize + 3usize + b] = vv
    }
  }
}

fn se3_right_jac_inv(xi: &[f64], xo: usize, jri: &mut [f64], nxi: &mut [f64], ws: &mut [f64]) -> ()
  requires xo + 6usize <= xi.len()
  requires jri.len() >= 36usize
  requires nxi.len() >= 6usize
  requires ws.len() >= 126usize
{
  for k in 0usize..6usize { nxi[k] = 0.0f64 - xi[xo + k] }
  se3_left_jac_inv_ws(nxi, 0usize, jri, ws)
}

fn quat_to_rot(qx: f64, qy: f64, qz: f64, qw: f64, r_out: &mut [f64], ro: usize) -> bool
  requires ro + 9usize <= r_out.len()
{
  let n2: f64 = qx * qx + qy * qy + qz * qz + qw * qw
  if !is_finite_f64(n2) || n2 < 1.0e-12f64 { return false }
  let rs: &mut [f64] = &mut r_out[ro..(ro + 9usize)]
  if rs.len() < 9usize { return false }
  let inv: f64 = 1.0f64 / sqrt(n2)
  let x: f64 = qx * inv; let y: f64 = qy * inv; let z: f64 = qz * inv; let w: f64 = qw * inv
  let xx: f64 = x * x; let yy: f64 = y * y; let zz: f64 = z * z
  let xy: f64 = x * y; let xz: f64 = x * z; let yz: f64 = y * z
  let wx: f64 = w * x; let wy: f64 = w * y; let wz: f64 = w * z
  rs[0usize] = 1.0f64 - 2.0f64 * (yy + zz)
  rs[1usize] = 2.0f64 * (xy - wz)
  rs[2usize] = 2.0f64 * (xz + wy)
  rs[3usize] = 2.0f64 * (xy + wz)
  rs[4usize] = 1.0f64 - 2.0f64 * (xx + zz)
  rs[5usize] = 2.0f64 * (yz - wx)
  rs[6usize] = 2.0f64 * (xz - wy)
  rs[7usize] = 2.0f64 * (yz + wx)
  rs[8usize] = 1.0f64 - 2.0f64 * (xx + yy)
  true
}

fn rot_to_quat(r: &[f64], ro: usize, q_out: &mut [f64]) -> ()
  requires ro + 9usize <= r.len()
  requires q_out.len() >= 4usize
{
  let rs: &[f64] = &r[ro..(ro + 9usize)]
  if rs.len() < 9usize { return }
  let r00: f64 = rs[0usize]; let r11: f64 = rs[4usize]; let r22: f64 = rs[8usize]
  let tr: f64 = r00 + r11 + r22
  let mut qx: f64 = 0.0f64; let mut qy: f64 = 0.0f64; let mut qz: f64 = 0.0f64; let mut qw: f64 = 1.0f64
  if tr > 0.0f64 {
    let s: f64 = 2.0f64 * sqrt(tr + 1.0f64)
    qw = 0.25f64 * s
    qx = (rs[7usize] - rs[5usize]) / s
    qy = (rs[2usize] - rs[6usize]) / s
    qz = (rs[3usize] - rs[1usize]) / s
  } else if r00 > r11 && r00 > r22 {
    let s: f64 = 2.0f64 * sqrt(max_f64(1.0f64 + r00 - r11 - r22, 1.0e-18f64))
    qw = (rs[7usize] - rs[5usize]) / s
    qx = 0.25f64 * s
    qy = (rs[1usize] + rs[3usize]) / s
    qz = (rs[2usize] + rs[6usize]) / s
  } else if r11 > r22 {
    let s: f64 = 2.0f64 * sqrt(max_f64(1.0f64 + r11 - r00 - r22, 1.0e-18f64))
    qw = (rs[2usize] - rs[6usize]) / s
    qx = (rs[1usize] + rs[3usize]) / s
    qy = 0.25f64 * s
    qz = (rs[5usize] + rs[7usize]) / s
  } else {
    let s: f64 = 2.0f64 * sqrt(max_f64(1.0f64 + r22 - r00 - r11, 1.0e-18f64))
    qw = (rs[3usize] - rs[1usize]) / s
    qx = (rs[2usize] + rs[6usize]) / s
    qy = (rs[5usize] + rs[7usize]) / s
    qz = 0.25f64 * s
  }
  if qw < 0.0f64 { qx = 0.0f64 - qx; qy = 0.0f64 - qy; qz = 0.0f64 - qz; qw = 0.0f64 - qw }
  let inv: f64 = 1.0f64 / sqrt(qx * qx + qy * qy + qz * qz + qw * qw)
  q_out[0usize] = qx * inv; q_out[1usize] = qy * inv; q_out[2usize] = qz * inv; q_out[3usize] = qw * inv
}

// ============================================================================
// 4. 6x6 Matrix Ops, SPD Check & Blocked Sparse LDL^T Linear Solver
// ============================================================================

fn spd_invert_6x6_ws(a: &[f64], inv_out: &mut [f64], ws: &mut [f64]) -> bool
  requires a.len() >= 36usize
  requires inv_out.len() >= 36usize
  requires ws.len() >= 54usize
{
  for i in 0usize..36usize { ws[i] = 0.0f64 }
  for j in 0usize..6usize {
    let j6: usize = j * 6usize
    let mut s: f64 = a[j6 + j]
    for k in 0usize..j {
      let ljk: f64 = ws[j6 + k]
      s = s - ljk * ljk * ws[36usize + k]
    }
    if !is_finite_f64(s) || s <= 1.0e-15f64 { return false }
    ws[36usize + j] = s
    let inv_dj: f64 = 1.0f64 / s
    ws[j6 + j] = 1.0f64
    for i in (j + 1usize)..6usize {
      let i6: usize = i * 6usize
      let mut t: f64 = a[i6 + j]
      for k in 0usize..j {
        t = t - ws[i6 + k] * ws[j6 + k] * ws[36usize + k]
      }
      ws[i6 + j] = t * inv_dj
    }
  }
  for c in 0usize..6usize {
    for i in 0usize..6usize {
      let i6: usize = i * 6usize
      let mut s: f64 = if i == c { 1.0f64 } else { 0.0f64 }
      for k in 0usize..i { s = s - ws[i6 + k] * ws[42usize + k] }
      ws[42usize + i] = s
    }
    let mut ii: usize = 6usize
    while ii > 0usize {
      ii = ii - 1usize
      if ii < 6usize {
        let mut s: f64 = ws[42usize + ii] / ws[36usize + ii]
        for k in (ii + 1usize)..6usize {
          if k < 6usize {
            s = s - ws[k * 6usize + ii] * ws[48usize + k]
          }
        }
        ws[48usize + ii] = s
      }
    }
    for i in 0usize..6usize { inv_out[i * 6usize + c] = ws[48usize + i] }
  }
  true
}

fn spd_invert_6x6(a: &[f64], ao: usize, inv_out: &mut [f64], io: usize) -> bool
  requires ao + 36usize <= a.len()
  requires io + 36usize <= inv_out.len()
{
  region sr {
    let mut ws = alloc<f64>(54usize) in sr
    let sa: &[f64] = &a[ao..(ao + 36usize)]
    let si: &mut [f64] = &mut inv_out[io..(io + 36usize)]
    if sa.len() < 36usize || si.len() < 36usize { return false }
    spd_invert_6x6_ws(sa, si, ws)
  }
}

fn check_info_spd_6x6(info: &[f64], io: usize) -> bool
  requires io + 36usize <= info.len()
{
  for i in 0usize..36usize {
    if !is_finite_f64(info[io + i]) { return false }
  }
  region cr {
    let mut inv = alloc<f64>(36usize) in cr
    spd_invert_6x6(info, io, inv, 0usize)
  }
}

fn mat6_mul_s(a: &[f64], b: &[f64], out: &mut [f64]) -> ()
  requires a.len() >= 36usize
  requires b.len() >= 36usize
  requires out.len() >= 36usize
{
  for r in 0usize..6usize {
    let r6: usize = r * 6usize
    let a0: f64 = a[r6];          let a1: f64 = a[r6 + 1usize]; let a2: f64 = a[r6 + 2usize]
    let a3: f64 = a[r6 + 3usize]; let a4: f64 = a[r6 + 4usize]; let a5: f64 = a[r6 + 5usize]
    for c in 0usize..6usize {
      out[r6 + c] = a0 * b[c] + a1 * b[6usize + c] + a2 * b[12usize + c] + a3 * b[18usize + c] + a4 * b[24usize + c] + a5 * b[30usize + c]
    }
  }
}

fn mat6_sub_abt_s(dst: &mut [f64], a: &[f64], b: &[f64]) -> ()
  requires dst.len() >= 36usize
  requires a.len() >= 36usize
  requires b.len() >= 36usize
{
  for r in 0usize..6usize {
    let r6: usize = r * 6usize
    let a0: f64 = a[r6];          let a1: f64 = a[r6 + 1usize]; let a2: f64 = a[r6 + 2usize]
    let a3: f64 = a[r6 + 3usize]; let a4: f64 = a[r6 + 4usize]; let a5: f64 = a[r6 + 5usize]
    for c in 0usize..6usize {
      let c6: usize = c * 6usize
      let s: f64 = a0 * b[c6] + a1 * b[c6 + 1usize] + a2 * b[c6 + 2usize] + a3 * b[c6 + 3usize] + a4 * b[c6 + 4usize] + a5 * b[c6 + 5usize]
      dst[r6 + c] = dst[r6 + c] - s
    }
  }
}

fn mat6_add_atb_s(dst: &mut [f64], a: &[f64], b: &[f64]) -> ()
  requires dst.len() >= 36usize
  requires a.len() >= 36usize
  requires b.len() >= 36usize
{
  for r in 0usize..6usize {
    let r6: usize = r * 6usize
    let a0: f64 = a[r];           let a1: f64 = a[6usize + r];  let a2: f64 = a[12usize + r]
    let a3: f64 = a[18usize + r]; let a4: f64 = a[24usize + r]; let a5: f64 = a[30usize + r]
    for c in 0usize..6usize {
      let s: f64 = a0 * b[c] + a1 * b[6usize + c] + a2 * b[12usize + c] + a3 * b[18usize + c] + a4 * b[24usize + c] + a5 * b[30usize + c]
      dst[r6 + c] = dst[r6 + c] + s
    }
  }
}

fn build_block_sparsity_ws(
  n_free: usize, n_edges: usize,
  eu: &[usize], ev: &[usize],
  blk_id: &mut [i32],
  row_ptr: &mut [usize], col_idx: &mut [i32],
  col_ptr: &mut [usize], row_idx: &mut [i32],
  col_blk: &mut [i32],
  nz: &mut [u8], active: &mut [usize]
) -> usize
  requires eu.len() >= n_edges
  requires ev.len() >= n_edges
  requires blk_id.len() >= n_free * n_free
  requires row_ptr.len() >= n_free + 1usize
  requires col_ptr.len() >= n_free + 1usize
  requires nz.len() >= n_free * n_free
  requires active.len() >= n_free
{
  for i in 0usize..(n_free * n_free) { nz[i] = 0u8; blk_id[i] = -1i32 }
  for i in 0usize..n_free {
    let di: usize = i * n_free + i
    if di < nz.len() { nz[di] = 1u8 }
  }
  for e in 0usize..n_edges {
    let u: usize = eu[e]; let v: usize = ev[e]
    if u > 0usize && v > 0usize && u != v {
      let mut a: usize = u - 1usize
      let mut b: usize = v - 1usize
      if a < b { let t: usize = a; a = b; b = t }
      let idx: usize = a * n_free + b
      if idx < nz.len() { nz[idx] = 1u8 }
    }
  }
  for k in 0usize..n_free {
    let mut cnt: usize = 0usize
    for i in (k + 1usize)..n_free {
      let idx: usize = i * n_free + k
      if idx < nz.len() && nz[idx] != 0u8 && cnt < active.len() {
        active[cnt] = i
        cnt = cnt + 1usize
      }
    }
    for p in 0usize..cnt {
      if p < active.len() {
        let r1: usize = active[p]
        for q in 0usize..p {
          if q < active.len() {
            let r2: usize = active[q]
            let idx: usize = r1 * n_free + r2
            if idx < nz.len() { nz[idx] = 1u8 }
          }
        }
      }
    }
  }
  let mut nnz: usize = 0usize
  row_ptr[0usize] = 0usize
  for i in 0usize..n_free {
    for j in 0usize..i {
      let idx: usize = i * n_free + j
      if idx < nz.len() && idx < blk_id.len() && nz[idx] != 0u8 {
        blk_id[idx] = nnz as i32
        if nnz < col_idx.len() { col_idx[nnz] = j as i32 }
        nnz = nnz + 1usize
      }
    }
    let ip1: usize = i + 1usize
    if ip1 < row_ptr.len() { row_ptr[ip1] = nnz }
  }
  let mut cpos: usize = 0usize
  col_ptr[0usize] = 0usize
  for j in 0usize..n_free {
    for i in (j + 1usize)..n_free {
      let idx: usize = i * n_free + j
      if idx < blk_id.len() {
        let bid: i32 = blk_id[idx]
        if bid >= 0i32 && cpos < row_idx.len() && cpos < col_blk.len() {
          row_idx[cpos] = i as i32
          col_blk[cpos] = bid
          cpos = cpos + 1usize
        }
      }
    }
    let jp1: usize = j + 1usize
    if jp1 < col_ptr.len() { col_ptr[jp1] = cpos }
  }
  nnz
}

fn solve_sparse_block_ldlt(
  n_free: usize, nnz: usize,
  h_diag: &[f64], h_off: &[f64], rhs_neg: &[f64], lambda: f64,
  blk_id: &[i32],
  row_ptr: &[usize], col_idx: &[i32],
  col_ptr: &[usize], row_idx: &[i32], col_blk: &[i32],
  d_blk: &mut [f64], d_inv: &mut [f64], l_blk: &mut [f64], w_col: &mut [f64],
  l1_tmp: &mut [f64], y: &mut [f64], z: &mut [f64], spd_ws: &mut [f64],
  dx_out: &mut [f64]
) -> bool
  requires h_diag.len() >= n_free * 36usize
  requires h_off.len() >= nnz * 36usize
  requires rhs_neg.len() >= n_free * 6usize
  requires blk_id.len() >= n_free * n_free
  requires row_ptr.len() >= n_free + 1usize
  requires col_ptr.len() >= n_free + 1usize
  requires d_blk.len() >= n_free * 36usize
  requires d_inv.len() >= n_free * 36usize
  requires l_blk.len() >= (nnz + 1usize) * 36usize
  requires w_col.len() >= n_free * 36usize
  requires l1_tmp.len() >= 36usize
  requires y.len() >= n_free * 6usize
  requires z.len() >= n_free * 6usize
  requires spd_ws.len() >= 54usize
  requires dx_out.len() >= n_free * 6usize
{
  for i in 0usize..(n_free * 36usize) { d_blk[i] = h_diag[i] }
  for i in 0usize..n_free {
    let base: usize = i * 36usize
    for k in 0usize..6usize {
      let idx: usize = base + k * 6usize + k
      if idx < d_blk.len() {
        let dv: f64 = d_blk[idx]
        let diag_v: f64 = max_f64(dv, 1.0e-6f64)
        d_blk[idx] = dv + lambda * diag_v
      }
    }
  }
  for i in 0usize..(nnz * 36usize) { l_blk[i] = h_off[i] }

  for j in 0usize..n_free {
    let j36: usize = j * 36usize
    let mut inv_ok: bool = false
    if true {
      let sd_j: &[f64] = &d_blk[j36..(j36 + 36usize)]
      let sdi_j: &mut [f64] = &mut d_inv[j36..(j36 + 36usize)]
      if sd_j.len() < 36usize || sdi_j.len() < 36usize { return false }
      inv_ok = spd_invert_6x6_ws(sd_j, sdi_j, spd_ws)
    }
    if !inv_ok {
      return false
    }
    let jp1: usize = j + 1usize
    if j >= col_ptr.len() || jp1 >= col_ptr.len() { return false }
    let cs: usize = col_ptr[j]
    let ce: usize = col_ptr[jp1]
    for p in cs..ce {
      if p >= col_blk.len() || p < cs { return false }
      let bid: usize = col_blk[p] as usize
      let boff: usize = bid * 36usize
      let woff: usize = (p - cs) * 36usize
      for k in 0usize..36usize {
        let wk: usize = woff + k
        let bk: usize = boff + k
        if wk < w_col.len() && bk < l_blk.len() { w_col[wk] = l_blk[bk] }
      }
      let sw_p: &[f64] = &w_col[woff..(woff + 36usize)]
      let sdi_p: &[f64] = &d_inv[j36..(j36 + 36usize)]
      let sl_p: &mut [f64] = &mut l_blk[boff..(boff + 36usize)]
      if sw_p.len() < 36usize || sdi_p.len() < 36usize || sl_p.len() < 36usize { return false }
      mat6_mul_s(sw_p, sdi_p, sl_p)
    }
    for p in cs..ce {
      if p >= row_idx.len() || p >= col_blk.len() || p < cs { return false }
      let r1: usize = row_idx[p] as usize
      let b1: usize = (col_blk[p] as usize) * 36usize
      let w1: usize = (p - cs) * 36usize
      for k in 0usize..36usize {
        let b1k: usize = b1 + k
        if b1k < l_blk.len() { l1_tmp[k] = l_blk[b1k] }
      }
      let r1o: usize = r1 * 36usize
      if true {
        let sd_r1: &mut [f64] = &mut d_blk[r1o..(r1o + 36usize)]
        let sw_1: &[f64] = &w_col[w1..(w1 + 36usize)]
        if sd_r1.len() < 36usize || sw_1.len() < 36usize { return false }
        mat6_sub_abt_s(sd_r1, l1_tmp, sw_1)
      }
      for q in cs..p {
        if q >= row_idx.len() || q < cs { return false }
        let r2: usize = row_idx[q] as usize
        let w2: usize = (q - cs) * 36usize
        let bidx: usize = r1 * n_free + r2
        if bidx >= blk_id.len() { return false }
        let tid: i32 = blk_id[bidx]
        if tid >= 0i32 {
          let toff: usize = (tid as usize) * 36usize
          let sl_t: &mut [f64] = &mut l_blk[toff..(toff + 36usize)]
          let sw_2: &[f64] = &w_col[w2..(w2 + 36usize)]
          if sl_t.len() < 36usize || sw_2.len() < 36usize { return false }
          mat6_sub_abt_s(sl_t, l1_tmp, sw_2)
        }
      }
    }
  }

  for i in 0usize..n_free {
    let io: usize = i * 6usize
    for k in 0usize..6usize {
      let iok: usize = io + k
      if iok < y.len() && iok < rhs_neg.len() { y[iok] = rhs_neg[iok] }
    }
    let ip1: usize = i + 1usize
    if i >= row_ptr.len() || ip1 >= row_ptr.len() { return false }
    let rs: usize = row_ptr[i]
    let re: usize = row_ptr[ip1]
    for p in rs..re {
      if p >= col_idx.len() { return false }
      let jo: usize = (col_idx[p] as usize) * 6usize
      let loff: usize = p * 36usize
      for r in 0usize..6usize {
        let mut s: f64 = 0.0f64
        let lr: usize = loff + r * 6usize
        for c in 0usize..6usize {
          let lrc: usize = lr + c
          let joc: usize = jo + c
          if lrc < l_blk.len() && joc < y.len() { s = s + l_blk[lrc] * y[joc] }
        }
        let ior: usize = io + r
        if ior < y.len() { y[ior] = y[ior] - s }
      }
    }
  }
  for i in 0usize..n_free {
    let io: usize = i * 6usize
    let dio: usize = i * 36usize
    for r in 0usize..6usize {
      let mut s: f64 = 0.0f64
      let dr: usize = dio + r * 6usize
      for c in 0usize..6usize {
        let drc: usize = dr + c
        let ioc: usize = io + c
        if drc < d_inv.len() && ioc < y.len() { s = s + d_inv[drc] * y[ioc] }
      }
      let ior: usize = io + r
      if ior < z.len() { z[ior] = s }
    }
  }
  let mut ii: usize = n_free
  while ii > 0usize {
    ii = ii - 1usize
    let io: usize = ii * 6usize
    for k in 0usize..6usize {
      let iok: usize = io + k
      if iok < dx_out.len() && iok < z.len() { dx_out[iok] = z[iok] }
    }
    let iip1: usize = ii + 1usize
    if ii >= col_ptr.len() || iip1 >= col_ptr.len() { return false }
    let cs: usize = col_ptr[ii]
    let ce: usize = col_ptr[iip1]
    for p in cs..ce {
      if p >= row_idx.len() || p >= col_blk.len() { return false }
      let ro: usize = (row_idx[p] as usize) * 6usize
      let loff: usize = (col_blk[p] as usize) * 36usize
      for c in 0usize..6usize {
        let mut s: f64 = 0.0f64
        for k in 0usize..6usize {
          let lkc: usize = loff + k * 6usize + c
          let rok: usize = ro + k
          if lkc < l_blk.len() && rok < dx_out.len() { s = s + l_blk[lkc] * dx_out[rok] }
        }
        let ioc: usize = io + c
        if ioc < dx_out.len() { dx_out[ioc] = dx_out[ioc] - s }
      }
    }
  }
  true
}

// ============================================================================
// 5. Robust Kernels, Connectivity Check & 3D SE(3) LM Pose-Graph Optimizer
// ============================================================================

fn kernel_weight_cost(kernel: i32, delta: f64, d2: f64, out_wc: &mut [f64]) -> ()
  requires out_wc.len() >= 2usize
{
  if kernel == KERNEL_HUBER {
    let c2: f64 = delta * delta
    if d2 <= c2 {
      out_wc[0usize] = 1.0f64; out_wc[1usize] = d2
    } else {
      let d: f64 = sqrt(d2)
      out_wc[0usize] = delta / d
      out_wc[1usize] = 2.0f64 * delta * d - c2
    }
    return
  }
  if kernel == KERNEL_CAUCHY {
    let c2: f64 = delta * delta
    let s: f64 = 1.0f64 + d2 / c2
    out_wc[0usize] = 1.0f64 / s
    out_wc[1usize] = c2 * ln_f64(s)
    return
  }
  out_wc[0usize] = 1.0f64
  out_wc[1usize] = d2
}

fn check_graph_connected(n_poses: usize, n_edges: usize, eu: &[usize], ev: &[usize], vis: &mut [u8], que: &mut [usize]) -> bool
  requires eu.len() >= n_edges
  requires ev.len() >= n_edges
  requires vis.len() >= n_poses
  requires que.len() >= n_poses
{
  if n_poses < 2usize { return false }
  for i in 0usize..n_poses { vis[i] = 0u8 }
  vis[0usize] = 1u8
  que[0usize] = 0usize
  let mut head: usize = 0usize
  let mut tail: usize = 1usize
  while head < tail {
    let cur: usize = que[head]
    head = head + 1usize
    for e in 0usize..n_edges {
      let u: usize = eu[e]; let v: usize = ev[e]
      if u == cur && v < n_poses && vis[v] == 0u8 {
        vis[v] = 1u8; que[tail] = v; tail = tail + 1usize
      } else if v == cur && u < n_poses && vis[u] == 0u8 {
        vis[u] = 1u8; que[tail] = u; tail = tail + 1usize
      }
    }
  }
  tail == n_poses
}

fn edge_error_and_chi2(
  rot: &[f64], pos: &[f64],
  u: usize, v: usize,
  zr: &[f64], zro: usize, zt: &[f64], zto: usize,
  info: &[f64], io: usize,
  e_out: &mut [f64],
  tji_r: &mut [f64], tji_t: &mut [f64]
) -> f64
  requires u * 9usize + 9usize <= rot.len()
  requires v * 9usize + 9usize <= rot.len()
  requires u * 3usize + 3usize <= pos.len()
  requires v * 3usize + 3usize <= pos.len()
  requires zro + 9usize <= zr.len()
  requires zto + 3usize <= zt.len()
  requires io + 36usize <= info.len()
  requires e_out.len() >= 6usize
  requires tji_r.len() >= 9usize
  requires tji_t.len() >= 3usize
{
  region er {
    let mut ri = alloc<f64>(9usize) in er
    let mut ti = alloc<f64>(3usize) in er
    let mut rij = alloc<f64>(9usize) in er
    let mut tij = alloc<f64>(3usize) in er
    let mut zri = alloc<f64>(9usize) in er
    let mut zti = alloc<f64>(3usize) in er
    let mut err_r = alloc<f64>(9usize) in er
    let mut err_t = alloc<f64>(3usize) in er
    let mut vi = alloc<f64>(9usize) in er

    se3_inverse(rot, u * 9usize, pos, u * 3usize, ri, 0usize, ti, 0usize)
    se3_compose(ri, 0usize, ti, 0usize, rot, v * 9usize, pos, v * 3usize, rij, 0usize, tij, 0usize)
    se3_inverse(rij, 0usize, tij, 0usize, tji_r, 0usize, tji_t, 0usize)
    se3_inverse(zr, zro, zt, zto, zri, 0usize, zti, 0usize)
    se3_compose(zri, 0usize, zti, 0usize, rij, 0usize, tij, 0usize, err_r, 0usize, err_t, 0usize)
    so3_log(err_r, 0usize, e_out, 3usize)
    so3_left_jac_inv(e_out, 3usize, vi, 0usize)
    mat3_vec(vi, 0usize, err_t, 0usize, e_out, 0usize)

    let mut d2: f64 = 0.0f64
    for a in 0usize..6usize {
      let mut s: f64 = 0.0f64
      for b in 0usize..6usize { s = s + info[io + a * 6usize + b] * e_out[b] }
      d2 = d2 + e_out[a] * s
    }
    if d2 < 0.0f64 { 0.0f64 } else { d2 }
  }
}

fn eval_graph_cost(
  n_edges: usize,
  rot: &[f64], pos: &[f64],
  eu: &[usize], ev: &[usize],
  ezr: &[f64], ezt: &[f64], einfo: &[f64], eactive: &[u8],
  kernel: i32, kdelta: f64
) -> f64
  requires eu.len() >= n_edges
  requires ev.len() >= n_edges
  requires eactive.len() >= n_edges
{
  region cr {
    let mut ev6 = alloc<f64>(6usize) in cr
    let mut tji_r = alloc<f64>(9usize) in cr
    let mut tji_t = alloc<f64>(3usize) in cr
    let mut wc = alloc<f64>(2usize) in cr
    let mut total: f64 = 0.0f64
    for e in 0usize..n_edges {
      if eactive[e] == 0u8 { continue }
      let u: usize = eu[e]; let v: usize = ev[e]
      let ezr_o: usize = e * 9usize
      let ezt_o: usize = e * 3usize
      let einf_o: usize = e * 36usize
      if u * 9usize + 9usize <= rot.len() && v * 9usize + 9usize <= rot.len() && u * 3usize + 3usize <= pos.len() && v * 3usize + 3usize <= pos.len() && ezr_o + 9usize <= ezr.len() && ezt_o + 3usize <= ezt.len() && einf_o + 36usize <= einfo.len() {
        let d2: f64 = edge_error_and_chi2(
          rot, pos, u, v, ezr, ezr_o, ezt, ezt_o,
          einfo, einf_o, ev6, tji_r, tji_t)
        kernel_weight_cost(kernel, kdelta, d2, wc)
        total = total + wc[1usize]
      }
    }
    total
  }
}

fn compute_pose_rmse(n_poses: usize, pos: &[f64], gt_pos: &[f64]) -> f64
  requires pos.len() >= n_poses * 3usize
  requires gt_pos.len() >= n_poses * 3usize
{
  if n_poses == 0usize { return 0.0f64 }
  let mut s: f64 = 0.0f64
  let mut o: usize = 0usize
  for _i in 0usize..n_poses {
    let o1: usize = o + 1usize
    let o2: usize = o + 2usize
    if o2 < pos.len() && o2 < gt_pos.len() && o1 < pos.len() && o1 < gt_pos.len() && o < pos.len() && o < gt_pos.len() {
      let dx: f64 = pos[o] - gt_pos[o]
      let dy: f64 = pos[o1] - gt_pos[o1]
      let dz: f64 = pos[o2] - gt_pos[o2]
      s = s + dx * dx + dy * dy + dz * dz
    }
    o = o + 3usize
  }
  sqrt(s / (n_poses as f64))
}

fn trajectory_digest(n_poses: usize, rot: &[f64], pos: &[f64]) -> u64
  requires rot.len() >= n_poses * 9usize
  requires pos.len() >= n_poses * 3usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, n_poses as u64)
  let mut po: usize = 0usize
  let mut ro: usize = 0usize
  for _i in 0usize..n_poses {
    let po1: usize = po + 1usize
    let po2: usize = po + 2usize
    if po < pos.len() && po1 < pos.len() && po2 < pos.len() {
      h = fnv1a_f64_q(h, pos[po], 10000.0f64)
      h = fnv1a_f64_q(h, pos[po1], 10000.0f64)
      h = fnv1a_f64_q(h, pos[po2], 10000.0f64)
    }
    let ro4: usize = ro + 4usize
    let ro8: usize = ro + 8usize
    if ro < rot.len() && ro4 < rot.len() && ro8 < rot.len() {
      h = fnv1a_f64_q(h, rot[ro], 10000.0f64)
      h = fnv1a_f64_q(h, rot[ro4], 10000.0f64)
      h = fnv1a_f64_q(h, rot[ro8], 10000.0f64)
    }
    po = po + 3usize
    ro = ro + 9usize
  }
  h
}

fn optimize_pose_graph(
  n_poses: usize, n_edges: usize,
  rot: &mut [f64], pos: &mut [f64],
  eu: &[usize], ev: &[usize],
  ezr: &[f64], ezt: &[f64], einfo: &[f64], eloop: &[u8],
  max_iters: usize, kernel: i32, kdelta: f64, chi2_thresh: f64, init_lambda: f64,
  out_stats: &mut [f64], chi2_hist: &mut [f64], loop_d2_out: &mut [f64], loop_rej_out: &mut [u8]
) -> i32
  requires rot.len() >= n_poses * 9usize
  requires pos.len() >= n_poses * 3usize
  requires eu.len() >= n_edges
  requires ev.len() >= n_edges
  requires eloop.len() >= n_edges
  requires out_stats.len() >= 8usize
{
  if n_poses < 2usize || n_poses > MAX_POSES || n_edges < 1usize || n_edges > MAX_EDGES {
    return ERR_PARAM
  }
  if max_iters < 1usize || max_iters > 500usize || !is_finite_f64(kdelta) || kdelta <= 0.0f64 || !is_finite_f64(init_lambda) || init_lambda <= 0.0f64 {
    return ERR_PARAM
  }
  let n_free: usize = n_poses - 1usize
  region or {
    let mut bfs_vis = alloc<u8>(n_poses) in or
    let mut bfs_que = alloc<usize>(n_poses) in or
    if !check_graph_connected(n_poses, n_edges, eu, ev, bfs_vis, bfs_que) {
      return ERR_DISCONN
    }

    let mut eactive = alloc<u8>(n_edges) in or
    for e in 0usize..n_edges { eactive[e] = 1u8 }

    let mut n_loops: usize = 0usize
    let mut n_rej: usize = 0usize
    let mut ev6 = alloc<f64>(6usize) in or
    let mut tji_r = alloc<f64>(9usize) in or
    let mut tji_t = alloc<f64>(3usize) in or
    for e in 0usize..n_edges {
      if eloop[e] != 0u8 { n_loops = n_loops + 1usize }
    }

    let max_off: usize = (n_free * (n_free - 1usize)) / 2usize + 1usize
    let mut blk_id = alloc<i32>(n_free * n_free) in or
    let mut row_ptr = alloc<usize>(n_free + 1usize) in or
    let mut col_idx = alloc<i32>(max_off) in or
    let mut col_ptr = alloc<usize>(n_free + 1usize) in or
    let mut row_idx = alloc<i32>(max_off) in or
    let mut col_blk = alloc<i32>(max_off) in or
    let mut nz_ws = alloc<u8>(n_free * n_free) in or
    let mut act_ws = alloc<usize>(n_free) in or
    let nnz: usize = build_block_sparsity_ws(n_free, n_edges, eu, ev, blk_id, row_ptr, col_idx, col_ptr, row_idx, col_blk, nz_ws, act_ws)

    let mut h_diag = alloc<f64>(n_free * 36usize) in or
    let mut h_off = alloc<f64>((nnz + 1usize) * 36usize) in or
    let mut rhs_neg = alloc<f64>(n_free * 6usize) in or
    let mut dx = alloc<f64>(n_free * 6usize) in or
    let mut d_blk = alloc<f64>(n_free * 36usize + 126usize) in or
    let mut d_inv = alloc<f64>(n_free * 36usize) in or
    let mut l_blk = alloc<f64>((nnz + 1usize) * 36usize) in or
    let mut w_col = alloc<f64>(n_free * 36usize) in or
    let mut l1_tmp = alloc<f64>(36usize) in or
    let mut y_ws = alloc<f64>(n_free * 6usize) in or
    let mut z_ws = alloc<f64>(n_free * 6usize) in or
    let mut spd_ws = alloc<f64>(54usize) in or
    let mut rot_try = alloc<f64>(n_poses * 9usize) in or
    let mut pos_try = alloc<f64>(n_poses * 3usize) in or

    let mut jri = alloc<f64>(36usize) in or
    let mut adj = alloc<f64>(36usize) in or
    let mut ji = alloc<f64>(36usize) in or
    let mut w_om = alloc<f64>(36usize) in or
    let mut om_ji = alloc<f64>(36usize) in or
    let mut om_jj = alloc<f64>(36usize) in or
    let mut om_e = alloc<f64>(6usize) in or
    let mut wc = alloc<f64>(2usize) in or
    let mut dr = alloc<f64>(9usize) in or
    let mut dt = alloc<f64>(3usize) in or

    let mut s_log_ws = alloc<f64>(9usize) in or
    let mut s_nxi = alloc<f64>(6usize) in or

    let init_chi2: f64 = eval_graph_cost(n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eactive, kernel, kdelta)
    let mut cur_chi2: f64 = init_chi2
    if chi2_hist.len() > 0usize { chi2_hist[0usize] = cur_chi2 }

    let mut lambda: f64 = init_lambda
    let mut iters_done: usize = 0usize
    let mut converged: bool = false
    let gate_iter: usize = if chi2_thresh > 0.0f64 && n_loops > 0usize {
      if max_iters >= 6usize { 4usize } else { max_iters / 2usize }
    } else {
      999999usize
    }
    let mut gated: bool = false

    for it in 0usize..max_iters {
      if converged { break }
      let cur_k: i32 = if !gated && gate_iter < 999999usize { KERNEL_CAUCHY } else { kernel }
      let cur_kd: f64 = if !gated && gate_iter < 999999usize { max_f64(kdelta * 2.0f64, 4.0f64) } else { kdelta }
      for k in 0usize..(n_free * 36usize) { h_diag[k] = 0.0f64 }
      for k in 0usize..(nnz * 36usize) { h_off[k] = 0.0f64 }
      for k in 0usize..(n_free * 6usize) { rhs_neg[k] = 0.0f64 }

      for e in 0usize..n_edges {
        if eactive[e] == 0u8 { continue }
        let u: usize = eu[e]; let v: usize = ev[e]
        let e9: usize = e * 9usize
        let e3: usize = e * 3usize
        let io: usize = e * 36usize
        if u * 9usize + 9usize > rot.len() || v * 9usize + 9usize > rot.len() || u * 3usize + 3usize > pos.len() || v * 3usize + 3usize > pos.len() || e9 + 9usize > ezr.len() || e3 + 3usize > ezt.len() || io + 36usize > einfo.len() || d_blk.len() < 126usize {
          return ERR_OOB
        }
        let d2: f64 = edge_error_and_chi2(
          rot, pos, u, v, ezr, e9, ezt, e3,
          einfo, io, ev6, tji_r, tji_t)
        kernel_weight_cost(cur_k, cur_kd, d2, wc)
        let w: f64 = wc[0usize]

        se3_right_jac_inv(ev6, 0usize, jri, s_nxi, d_blk)
        se3_adjoint(tji_r, 0usize, tji_t, 0usize, adj, d_blk)
        mat6_mul_s(jri, adj, ji)
        for k in 0usize..36usize { ji[k] = 0.0f64 - ji[k] }

        for k in 0usize..36usize { w_om[k] = w * einfo[io + k] }

        for a in 0usize..6usize {
          let mut s: f64 = 0.0f64
          for b in 0usize..6usize { s = s + w_om[a * 6usize + b] * ev6[b] }
          om_e[a] = s
        }

        if u > 0usize {
          let ui: usize = u - 1usize
          let u36: usize = ui * 36usize
          mat6_mul_s(w_om, ji, om_ji)
          let hd_u: &mut [f64] = &mut h_diag[u36..(u36 + 36usize)]
          if hd_u.len() < 36usize { return ERR_OOB }
          mat6_add_atb_s(hd_u, ji, om_ji)
          let uo: usize = ui * 6usize
          for r in 0usize..6usize {
            let mut s: f64 = 0.0f64
            for k in 0usize..6usize { s = s + ji[k * 6usize + r] * om_e[k] }
            rhs_neg[uo + r] = rhs_neg[uo + r] - s
          }
        }
        if v > 0usize {
          let vi: usize = v - 1usize
          let v36: usize = vi * 36usize
          mat6_mul_s(w_om, jri, om_jj)
          let hd_v: &mut [f64] = &mut h_diag[v36..(v36 + 36usize)]
          if hd_v.len() < 36usize { return ERR_OOB }
          mat6_add_atb_s(hd_v, jri, om_jj)
          let vo: usize = vi * 6usize
          for r in 0usize..6usize {
            let mut s: f64 = 0.0f64
            for k in 0usize..6usize { s = s + jri[k * 6usize + r] * om_e[k] }
            rhs_neg[vo + r] = rhs_neg[vo + r] - s
          }
        }
        if u > 0usize && v > 0usize && u != v {
          let ui: usize = u - 1usize
          let vi: usize = v - 1usize
          if ui > vi {
            let bid: i32 = blk_id[ui * n_free + vi]
            if bid >= 0i32 {
              let bo: usize = (bid as usize) * 36usize
              let ho_b: &mut [f64] = &mut h_off[bo..(bo + 36usize)]
              if ho_b.len() < 36usize { return ERR_OOB }
              mat6_add_atb_s(ho_b, ji, om_jj)
            }
          } else {
            let bid: i32 = blk_id[vi * n_free + ui]
            if bid >= 0i32 {
              let bo: usize = (bid as usize) * 36usize
              let ho_b: &mut [f64] = &mut h_off[bo..(bo + 36usize)]
              if ho_b.len() < 36usize { return ERR_OOB }
              mat6_add_atb_s(ho_b, jri, om_ji)
            }
          }
        }
      }

      let base_cost: f64 = eval_graph_cost(n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eactive, cur_k, cur_kd)
      let mut accepted: bool = false
      for _lm in 0usize..8usize {
        if accepted { break }
        if h_off.len() < nnz * 36usize || d_blk.len() < n_free * 36usize { return ERR_OOB }
        let ok: bool = solve_sparse_block_ldlt(
          n_free, nnz, h_diag, h_off, rhs_neg, lambda,
          blk_id, row_ptr, col_idx, col_ptr, row_idx, col_blk,
          d_blk, d_inv, l_blk, w_col, l1_tmp, y_ws, z_ws, spd_ws, dx)
        if !ok {
          lambda = lambda * 10.0f64
          if lambda > 1.0e12f64 { return ERR_SINGULAR }
          continue
        }
        let mut step_n2: f64 = 0.0f64
        for k in 0usize..(n_free * 6usize) { step_n2 = step_n2 + dx[k] * dx[k] }
        for k in 0usize..9usize { rot_try[k] = rot[k] }
        for k in 0usize..3usize { pos_try[k] = pos[k] }
        for i in 1usize..n_poses {
          let fi: usize = i - 1usize
          let fo: usize = fi * 6usize
          let fo3: usize = fo + 3usize
          let i9: usize = i * 9usize
          let i3: usize = i * 3usize
          if fo3 + 3usize > dx.len() || fo + 3usize > dx.len() || i9 + 9usize > rot.len() || i3 + 3usize > pos.len() || i9 + 9usize > rot_try.len() || i3 + 3usize > pos_try.len() {
            return ERR_OOB
          }
          so3_exp(dx, fo3, dr, 0usize)
          so3_left_jac(dx, fo3, s_log_ws, 0usize)
          mat3_vec(s_log_ws, 0usize, dx, fo, dt, 0usize)
          se3_compose(rot, i9, pos, i3, dr, 0usize, dt, 0usize, rot_try, i9, pos_try, i3)
        }
        let new_cost: f64 = eval_graph_cost(n_edges, rot_try, pos_try, eu, ev, ezr, ezt, einfo, eactive, cur_k, cur_kd)
        if is_finite_f64(new_cost) && new_cost <= base_cost + 1.0e-12f64 {
          let rel: f64 = abs_f64(base_cost - new_cost) / (base_cost + 1.0e-12f64)
          for k in 0usize..(n_poses * 9usize) { rot[k] = rot_try[k] }
          for k in 0usize..(n_poses * 3usize) { pos[k] = pos_try[k] }
          cur_chi2 = eval_graph_cost(n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eactive, kernel, kdelta)
          lambda = max_f64(lambda * 0.3f64, 1.0e-9f64)
          accepted = true
          iters_done = it + 1usize
          if iters_done < chi2_hist.len() { chi2_hist[iters_done] = cur_chi2 }
          if gated && (sqrt(step_n2) < 1.0e-8f64 || rel < 1.0e-10f64) { converged = true }
          if !gated && gate_iter >= 999999usize && (sqrt(step_n2) < 1.0e-8f64 || rel < 1.0e-10f64) { converged = true }
        } else {
          lambda = min_f64(lambda * 5.0f64, 1.0e12f64)
        }
      }
      if !gated && it + 1usize == gate_iter {
        gated = true
        let mut li: usize = 0usize
        for e in 0usize..n_edges {
          if eloop[e] != 0u8 {
            let u_g: usize = eu[e]; let v_g: usize = ev[e]
            let e9_g: usize = e * 9usize; let e3_g: usize = e * 3usize; let e36_g: usize = e * 36usize
            if u_g * 9usize + 9usize > rot.len() || v_g * 9usize + 9usize > rot.len() || u_g * 3usize + 3usize > pos.len() || v_g * 3usize + 3usize > pos.len() || e9_g + 9usize > ezr.len() || e3_g + 3usize > ezt.len() || e36_g + 36usize > einfo.len() {
              return ERR_OOB
            }
            let d2: f64 = edge_error_and_chi2(
              rot, pos, u_g, v_g, ezr, e9_g, ezt, e3_g,
              einfo, e36_g, ev6, tji_r, tji_t)
            let rej: u8 = if d2 > chi2_thresh { 1u8 } else { 0u8 }
            if li < loop_d2_out.len() { loop_d2_out[li] = d2 }
            if li < loop_rej_out.len() { loop_rej_out[li] = rej }
            li = li + 1usize
            if rej != 0u8 {
              eactive[e] = 0u8
              n_rej = n_rej + 1usize
            }
          }
        }
        cur_chi2 = eval_graph_cost(n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eactive, kernel, kdelta)
        lambda = init_lambda
      } else if !accepted && gated {
        converged = true
      } else if !accepted && gate_iter >= 999999usize {
        converged = true
      }
    }

    out_stats[0usize] = init_chi2
    out_stats[1usize] = cur_chi2
    out_stats[2usize] = iters_done as f64
    out_stats[3usize] = n_loops as f64
    out_stats[4usize] = n_rej as f64
    out_stats[5usize] = nnz as f64
    out_stats[6usize] = lambda
    out_stats[7usize] = 0.0f64
    OK
  }
}

// ============================================================================
// 6. Synthetic 3D Multi-Loop SLAM Generator & Strict .g2o Export / Import
// ============================================================================

fn set_diag_info(einfo: &mut [f64], ne: usize, wt: f64, wr: f64) -> () {
  let io: usize = ne * 36usize
  let es: &mut [f64] = &mut einfo[io..(io + 36usize)]
  if es.len() < 36usize { return }
  for k in 0usize..36usize { es[k] = 0.0f64 }
  es[0usize] = wt; es[7usize] = wt; es[14usize] = wt
  es[21usize] = wr; es[28usize] = wr; es[35usize] = wr
}

fn generate_3d_slam_graph(
  n_poses: usize, n_loops_req: usize, n_outliers: usize, noise_scale: f64, seed: u64,
  gt_rot: &mut [f64], gt_pos: &mut [f64],
  rot: &mut [f64], pos: &mut [f64],
  eu: &mut [usize], ev: &mut [usize],
  ezr: &mut [f64], ezt: &mut [f64], einfo: &mut [f64], eloop: &mut [u8]
) -> usize
  requires gt_rot.len() >= n_poses * 9usize
  requires gt_pos.len() >= n_poses * 3usize
  requires rot.len() >= n_poses * 9usize
  requires pos.len() >= n_poses * 3usize
{
  region gr {
    let mut st = alloc<u64>(1usize) in gr
    st[0usize] = if seed == 0u64 { 1u64 } else { seed }

    // 3D figure-8 / multi-level helical trajectory so robot revisits 3D regions
    let mut xi = alloc<f64>(6usize) in gr
    let mut rtmp = alloc<f64>(9usize) in gr
    let mut ttmp = alloc<f64>(3usize) in gr
    for i in 0usize..n_poses {
      let s: f64 = (i as f64) / (max_f64((n_poses - 1usize) as f64, 1.0f64))
      let ang: f64 = 4.0f64 * PI * s
      let rad: f64 = 12.0f64 + 2.5f64 * cos(2.0f64 * ang)
      let gx: f64 = rad * cos(ang) - 14.5f64
      let gy: f64 = rad * sin(ang)
      let gz: f64 = 2.8f64 * sin(0.5f64 * ang) + 0.9f64 * sin(2.0f64 * ang)
      gt_pos[i * 3usize] = gx
      gt_pos[i * 3usize + 1usize] = gy
      gt_pos[i * 3usize + 2usize] = gz
      xi[0usize] = 0.0f64; xi[1usize] = 0.0f64; xi[2usize] = 0.0f64
      xi[3usize] = 0.12f64 * sin(ang)
      xi[4usize] = 0.10f64 * cos(0.5f64 * ang)
      xi[5usize] = ang + 0.5f64 * PI
      let i9: usize = i * 9usize
      if i9 + 9usize <= gt_rot.len() { so3_exp(xi, 3usize, gt_rot, i9) }
    }

    // Pose 0 anchored at ground truth
    for k in 0usize..9usize { rot[k] = gt_rot[k] }
    for k in 0usize..3usize { pos[k] = gt_pos[k] }

    let mut ri = alloc<f64>(9usize) in gr
    let mut ti = alloc<f64>(3usize) in gr
    let mut rel_r = alloc<f64>(9usize) in gr
    let mut rel_t = alloc<f64>(3usize) in gr
    let mut nr = alloc<f64>(9usize) in gr
    let mut nt = alloc<f64>(3usize) in gr
    let mut ne: usize = 0usize

    // Odometry edges (i -> i+1) with accumulated 3D drift
    let t_std: f64 = 0.06f64 * noise_scale
    let r_std: f64 = 0.009f64 * noise_scale
    let w_t_odom: f64 = 1.0f64 / max_f64(t_std * t_std, 1.0e-6f64)
    let w_r_odom: f64 = 1.0f64 / max_f64(r_std * r_std, 1.0e-6f64)

    for i in 0usize..(n_poses - 1usize) {
      let j: usize = i + 1usize
      let i9: usize = i * 9usize; let i3: usize = i * 3usize
      let j9: usize = j * 9usize; let j3: usize = j * 3usize
      let ne9: usize = ne * 9usize; let ne3: usize = ne * 3usize
      if i9 + 9usize > gt_rot.len() || i3 + 3usize > gt_pos.len() || j9 + 9usize > gt_rot.len() || j3 + 3usize > gt_pos.len() || ne9 + 9usize > ezr.len() || ne3 + 3usize > ezt.len() || i9 + 9usize > rot.len() || i3 + 3usize > pos.len() {
        return ne
      }
      se3_inverse(gt_rot, i9, gt_pos, i3, ri, 0usize, ti, 0usize)
      se3_compose(ri, 0usize, ti, 0usize, gt_rot, j9, gt_pos, j3, rel_r, 0usize, rel_t, 0usize)

      xi[0usize] = rng_gauss(st) * t_std
      xi[1usize] = rng_gauss(st) * t_std
      xi[2usize] = rng_gauss(st) * t_std
      xi[3usize] = rng_gauss(st) * r_std
      xi[4usize] = rng_gauss(st) * r_std
      xi[5usize] = rng_gauss(st) * r_std
      se3_exp(xi, 0usize, nr, 0usize, nt, 0usize)
      se3_compose(rel_r, 0usize, rel_t, 0usize, nr, 0usize, nt, 0usize, ezr, ne9, ezt, ne3)
      se3_compose(rot, i9, pos, i3, ezr, ne9, ezt, ne3, rtmp, 0usize, ttmp, 0usize)
      for k in 0usize..9usize { rot[j * 9usize + k] = rtmp[k] }
      for k in 0usize..3usize { pos[j * 3usize + k] = ttmp[k] }

      eu[ne] = i; ev[ne] = j; eloop[ne] = 0u8
      set_diag_info(einfo, ne, w_t_odom, w_r_odom)
      ne = ne + 1usize
    }

    // True loop closures connecting second half of trajectory back to first half
    let half: usize = n_poses / 2usize
    let t_std_lc: f64 = 0.05f64 * noise_scale
    let r_std_lc: f64 = 0.012f64 * noise_scale
    let w_t_lc: f64 = 1.0f64 / max_f64(t_std_lc * t_std_lc, 1.0e-6f64)
    let w_r_lc: f64 = 1.0f64 / max_f64(r_std_lc * r_std_lc, 1.0e-6f64)
    let mut lc_added: usize = 0usize
    let stride: usize = if n_loops_req > 0usize && half > n_loops_req { half / n_loops_req } else { 1usize }
    let mut k_idx: usize = 1usize
    while lc_added < n_loops_req && k_idx + half < n_poses && ne < MAX_EDGES {
      let u: usize = k_idx
      let v: usize = k_idx + half
      let u9: usize = u * 9usize; let u3: usize = u * 3usize
      let v9: usize = v * 9usize; let v3: usize = v * 3usize
      let ne9: usize = ne * 9usize; let ne3: usize = ne * 3usize
      if u9 + 9usize > gt_rot.len() || u3 + 3usize > gt_pos.len() || v9 + 9usize > gt_rot.len() || v3 + 3usize > gt_pos.len() || ne9 + 9usize > ezr.len() || ne3 + 3usize > ezt.len() {
        return ne
      }
      se3_inverse(gt_rot, u9, gt_pos, u3, ri, 0usize, ti, 0usize)
      se3_compose(ri, 0usize, ti, 0usize, gt_rot, v9, gt_pos, v3, rel_r, 0usize, rel_t, 0usize)
      xi[0usize] = rng_gauss(st) * t_std_lc
      xi[1usize] = rng_gauss(st) * t_std_lc
      xi[2usize] = rng_gauss(st) * t_std_lc
      xi[3usize] = rng_gauss(st) * r_std_lc
      xi[4usize] = rng_gauss(st) * r_std_lc
      xi[5usize] = rng_gauss(st) * r_std_lc
      se3_exp(xi, 0usize, nr, 0usize, nt, 0usize)
      se3_compose(rel_r, 0usize, rel_t, 0usize, nr, 0usize, nt, 0usize, ezr, ne9, ezt, ne3)
      eu[ne] = u; ev[ne] = v; eloop[ne] = 1u8
      set_diag_info(einfo, ne, w_t_lc, w_r_lc)
      ne = ne + 1usize
      lc_added = lc_added + 1usize
      k_idx = k_idx + stride
    }

    // Corrupted outlier loop closures (large false translation/rotation jump)
    for oi in 0usize..n_outliers {
      if ne >= MAX_EDGES { break }
      let u: usize = (oi * 5usize + 3usize) % max_f64((n_poses / 3usize) as f64, 2.0f64) as usize
      let v: usize = n_poses - 1usize - ((oi * 3usize + 2usize) % max_f64((n_poses / 3usize) as f64, 2.0f64) as usize)
      if u + 2usize >= v { continue }
      let u9: usize = u * 9usize; let u3: usize = u * 3usize
      let v9: usize = v * 9usize; let v3: usize = v * 3usize
      let ne9: usize = ne * 9usize; let ne3: usize = ne * 3usize
      if u9 + 9usize > gt_rot.len() || u3 + 3usize > gt_pos.len() || v9 + 9usize > gt_rot.len() || v3 + 3usize > gt_pos.len() || ne9 + 9usize > ezr.len() || ne3 + 3usize > ezt.len() {
        return ne
      }
      se3_inverse(gt_rot, u9, gt_pos, u3, ri, 0usize, ti, 0usize)
      se3_compose(ri, 0usize, ti, 0usize, gt_rot, v9, gt_pos, v3, rel_r, 0usize, rel_t, 0usize)
      xi[0usize] = 9.5f64 + 1.2f64 * (oi as f64)
      xi[1usize] = -7.8f64
      xi[2usize] = 4.2f64
      xi[3usize] = 0.75f64; xi[4usize] = -0.55f64; xi[5usize] = 1.10f64
      se3_exp(xi, 0usize, nr, 0usize, nt, 0usize)
      se3_compose(rel_r, 0usize, rel_t, 0usize, nr, 0usize, nt, 0usize, ezr, ne9, ezt, ne3)
      eu[ne] = u; ev[ne] = v; eloop[ne] = 1u8
      set_diag_info(einfo, ne, w_t_lc, w_r_lc)
      ne = ne + 1usize
    }
    let _u1: f64 = rtmp[0usize] + ttmp[0usize]
    ne
  }
}

fn format_g2o(
  n_poses: usize, n_edges: usize,
  rot: &[f64], pos: &[f64],
  eu: &[usize], ev: &[usize],
  ezr: &[f64], ezt: &[f64], einfo: &[f64],
  out: &mut [u8]
) -> usize {
  region fr {
    let mut q = alloc<f64>(4usize) in fr
    let mut p: usize = 0usize
    for i in 0usize..n_poses {
      let i9: usize = i * 9usize
      if i9 + 9usize <= rot.len() { rot_to_quat(rot, i9, q) }
      p = p + copy_str_to_buf("VERTEX_SE3:QUAT ", out, p)
      p = p + write_u64_dec(out, p, i as u64)
      for k in 0usize..3usize {
        out[p] = 32u8; p = p + 1usize
        p = p + write_f64_fixed(out, p, pos[i * 3usize + k], 6usize)
      }
      for k in 0usize..4usize {
        out[p] = 32u8; p = p + 1usize
        p = p + write_f64_fixed(out, p, q[k], 6usize)
      }
      out[p] = 10u8; p = p + 1usize
    }
    for e in 0usize..n_edges {
      let e9: usize = e * 9usize
      if e9 + 9usize <= ezr.len() { rot_to_quat(ezr, e9, q) }
      p = p + copy_str_to_buf("EDGE_SE3:QUAT ", out, p)
      p = p + write_u64_dec(out, p, eu[e] as u64)
      out[p] = 32u8; p = p + 1usize
      p = p + write_u64_dec(out, p, ev[e] as u64)
      for k in 0usize..3usize {
        out[p] = 32u8; p = p + 1usize
        p = p + write_f64_fixed(out, p, ezt[e * 3usize + k], 6usize)
      }
      for k in 0usize..4usize {
        out[p] = 32u8; p = p + 1usize
        p = p + write_f64_fixed(out, p, q[k], 6usize)
      }
      let io: usize = e * 36usize
      for r in 0usize..6usize {
        for c in r..6usize {
          out[p] = 32u8; p = p + 1usize
          p = p + write_f64_fixed(out, p, einfo[io + r * 6usize + c], 4usize)
        }
      }
      out[p] = 10u8; p = p + 1usize
    }
    p
  }
}

fn parse_g2o_strict(
  buf: &[u8], len: usize,
  rot: &mut [f64], pos: &mut [f64],
  eu: &mut [usize], ev: &mut [usize],
  ezr: &mut [f64], ezt: &mut [f64], einfo: &mut [f64], eloop: &mut [u8],
  out_counts: &mut [usize]
) -> i32
  requires out_counts.len() >= 2usize
{
  if len == 0usize { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }

  region pr {
    let mut seen = alloc<u8>(MAX_POSES) in pr
    for i in 0usize..MAX_POSES { seen[i] = 0u8 }
    let mut ts = alloc<usize>(40usize) in pr
    let mut te = alloc<usize>(40usize) in pr
    let mut iv = alloc<i64>(1usize) in pr
    let mut fv = alloc<f64>(1usize) in pr

    let mut max_vid: usize = 0usize
    let mut n_verts: usize = 0usize
    let mut n_edges: usize = 0usize
    let mut p: usize = 0usize

    while p < len {
      let ls: usize = p
      while p < len && buf[p] != 10u8 { p = p + 1usize }
      let le: usize = p
      if p < len && buf[p] == 10u8 { p = p + 1usize }

      let mut nt: usize = 0usize
      let mut q: usize = ls
      while q < le {
        while q < le && is_ws(buf[q]) { q = q + 1usize }
        if q >= le { break }
        if buf[q] == 35u8 { break }
        let s0: usize = q
        while q < le && !is_ws(buf[q]) { q = q + 1usize }
        if nt >= 36usize { return ERR_PARSE }
        ts[nt] = s0; te[nt] = q; nt = nt + 1usize
      }
      if nt == 0usize { continue }

      if slice_eq_lit(buf, ts[0usize], te[0usize], "VERTEX_SE3:QUAT") {
        if nt != 9usize { return ERR_PARSE }
        if !parse_i64_slice(buf, ts[1usize], te[1usize], iv) { return ERR_PARSE }
        if iv[0usize] < 0i64 || (iv[0usize] as usize) >= MAX_POSES { return ERR_OOB }
        let vid: usize = iv[0usize] as usize
        if seen[vid] != 0u8 { return ERR_PARSE }
        seen[vid] = 1u8
        if vid + 1usize > max_vid { max_vid = vid + 1usize }
        n_verts = n_verts + 1usize

        for k in 0usize..3usize {
          if !parse_f64_slice(buf, ts[2usize + k], te[2usize + k], fv) { return ERR_NAN }
          pos[vid * 3usize + k] = fv[0usize]
        }
        let mut qv = alloc<f64>(4usize) in pr
        for k in 0usize..4usize {
          if !parse_f64_slice(buf, ts[5usize + k], te[5usize + k], fv) { return ERR_NAN }
          qv[k] = fv[0usize]
        }
        let v9: usize = vid * 9usize
        if v9 + 9usize > rot.len() { return ERR_OOB }
        if !quat_to_rot(qv[0usize], qv[1usize], qv[2usize], qv[3usize], rot, v9) {
          return ERR_NAN
        }
      } else if slice_eq_lit(buf, ts[0usize], te[0usize], "EDGE_SE3:QUAT") {
        if nt != 31usize { return ERR_PARSE }
        if n_edges >= MAX_EDGES { return ERR_OOB }
        if !parse_i64_slice(buf, ts[1usize], te[1usize], iv) { return ERR_PARSE }
        if iv[0usize] < 0i64 || (iv[0usize] as usize) >= MAX_POSES { return ERR_OOB }
        let u: usize = iv[0usize] as usize
        if !parse_i64_slice(buf, ts[2usize], te[2usize], iv) { return ERR_PARSE }
        if iv[0usize] < 0i64 || (iv[0usize] as usize) >= MAX_POSES { return ERR_OOB }
        let v: usize = iv[0usize] as usize
        if u == v { return ERR_PARSE }

        for k in 0usize..3usize {
          if !parse_f64_slice(buf, ts[3usize + k], te[3usize + k], fv) { return ERR_NAN }
          ezt[n_edges * 3usize + k] = fv[0usize]
        }
        let mut qv = alloc<f64>(4usize) in pr
        for k in 0usize..4usize {
          if !parse_f64_slice(buf, ts[6usize + k], te[6usize + k], fv) { return ERR_NAN }
          qv[k] = fv[0usize]
        }
        let e9: usize = n_edges * 9usize
        if e9 + 9usize > ezr.len() { return ERR_OOB }
        if !quat_to_rot(qv[0usize], qv[1usize], qv[2usize], qv[3usize], ezr, e9) {
          return ERR_NAN
        }

        let io: usize = n_edges * 36usize
        if io + 36usize > einfo.len() { return ERR_OOB }
        let mut ti: usize = 10usize
        for r in 0usize..6usize {
          for c in r..6usize {
            if !parse_f64_slice(buf, ts[ti], te[ti], fv) { return ERR_NAN }
            einfo[io + r * 6usize + c] = fv[0usize]
            einfo[io + c * 6usize + r] = fv[0usize]
            ti = ti + 1usize
          }
        }
        if !check_info_spd_6x6(einfo, io) { return ERR_SPD }
        eu[n_edges] = u; ev[n_edges] = v
        let diff: usize = if u > v { u - v } else { v - u }
        eloop[n_edges] = if diff > 1usize { 1u8 } else { 0u8 }
        n_edges = n_edges + 1usize
      } else {
        return ERR_PARSE
      }
    }

    if n_verts < 2usize || n_edges < 1usize || n_verts != max_vid { return ERR_PARSE }
    for i in 0usize..n_verts {
      if seen[i] == 0u8 { return ERR_OOB }
    }
    for e in 0usize..n_edges {
      if eu[e] >= n_verts || ev[e] >= n_verts { return ERR_OOB }
    }
    out_counts[0usize] = n_verts
    out_counts[1usize] = n_edges
    OK
  }
}

// ============================================================================
// 7. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Encoder & Quantum SLAM Dashboard
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[p1] = ((v >> 16u32) & 255u32) as u8
    out[p2] = ((v >> 8u32) & 255u32) as u8
    out[p3] = (v & 255u32) as u8
  }
}

fn build_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for n in 0usize..256usize {
    let mut c: u32 = n as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[n] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize
{
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let len_base: [usize; 29] = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb: [u32; 29] = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let dst_base: [usize; 30] = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb: [u32; 30] = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut li: usize = 0usize
  while li < 28usize {
    let li1: usize = li + 1usize
    if li1 < 29usize && mlen >= len_base[li1] { li = li1 } else { break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if li < 29usize && len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let mut di: usize = 0usize
  while di < 29usize {
    let di1: usize = di + 1usize
    if di1 < 30usize && dist >= dst_base[di1] { di = di1 } else { break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if di < 30usize && dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  if crc_tbl.len() < 256usize { return -1i64 }
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      if dst_row < fbuf.len() { fbuf[dst_row] = 1u8 }
      for bx in 0usize..row_bytes {
        let si: usize = src_row + bx
        let cur: i32 = if si < rgba.len() { rgba[si] as i32 } else { 0i32 }
        let mut lf: i32 = 0i32
        if bx >= 4usize {
          let lfi: usize = si - 4usize
          if lfi < rgba.len() { lf = rgba[lfi] as i32 }
        }
        let di: usize = dst_row + 1usize + bx
        if di < fbuf.len() { fbuf[di] = ((cur - lf) & 255i32) as u8 }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 64usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    if p + 17usize > out.len() { return -1i64 }
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
      out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8
    }
    p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if p < out.len() && q1 < out.len() && q2 < out.len() && q3 < out.len() && q4 < out.len() {
      out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8
    }
    p = p + 5usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_lp: usize = p; p = p + 4usize
    let idat_cs: usize = p
    if p + 6usize > out.len() { return -1i64 }
    let d1: usize = p + 1usize; let d2: usize = p + 2usize; let d3: usize = p + 3usize
    if p < out.len() && d1 < out.len() && d2 < out.len() && d3 < out.len() {
      out[p] = 73u8; out[d1] = 68u8; out[d2] = 65u8; out[d3] = 84u8
    }
    p = p + 4usize
    let z_s: usize = p
    let z1: usize = p + 1usize
    if p < out.len() && z1 < out.len() { out[p] = 120u8; out[z1] = 1u8 }
    p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    let mut head = alloc<i32>(32768usize) in pr
    let mut prev = alloc<i32>(32768usize) in pr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i + 3usize <= raw_len && i < fbuf.len() && i1 < fbuf.len() && i2 < fbuf.len() {
        let h3: usize = lz_hash3(fbuf[i], fbuf[i1], fbuf[i2])
        if h3 < head.len() {
          let mut cand: i32 = head[h3]
          let iw: usize = i & 32767usize
          if iw < prev.len() { prev[iw] = cand }
          head[h3] = i as i32
          let mut chain: usize = 0usize
          while cand >= 0i32 && chain < 10usize {
            let cu: usize = cand as usize
            if i <= cu || i - cu > 32768usize { break }
            let max_m: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
            let mut ml: usize = 0usize
            while ml < max_m {
              let cm: usize = cu + ml
              let im: usize = i + ml
              if cm < fbuf.len() && im < fbuf.len() && fbuf[cm] == fbuf[im] { ml = ml + 1usize } else { break }
            }
            if ml >= 3usize && ml > best_len {
              best_len = ml; best_dist = i - cu
              if best_len >= 64usize { break }
            }
            let cuw: usize = cu & 32767usize
            cand = if cuw < prev.len() { prev[cuw] } else { -1i32 }
            chain = chain + 1usize
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len {
          let ni: usize = i + k
          let ni1: usize = ni + 1usize
          let ni2: usize = ni + 2usize
          if ni + 3usize <= raw_len && ni < fbuf.len() && ni1 < fbuf.len() && ni2 < fbuf.len() {
            let h3n: usize = lz_hash3(fbuf[ni], fbuf[ni1], fbuf[ni2])
            let niw: usize = ni & 32767usize
            if h3n < head.len() && niw < prev.len() {
              prev[niw] = head[h3n]
              head[h3n] = ni as i32
            }
          }
          k = k + 1usize
        }
        i = i + best_len
      } else {
        if i < fbuf.len() { deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32) }
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_lp, (p - z_s) as u32)
    write_be_u32(out, p, crc32_range(crc_tbl, out, idat_cs, p)); p = p + 4usize
    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize; let e2: usize = p + 2usize; let e3: usize = p + 3usize
    if p < out.len() && e1 < out.len() && e2 < out.len() && e3 < out.len() {
      out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8
    }
    p = p + 4usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: f64) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= rgba.len() || o1 >= rgba.len() || o2 >= rgba.len() || o3 >= rgba.len() { return }
  let inv: f64 = 1.0f64 - a
  rgba[off] = clamp_f64((rgba[off] as f64) * inv + (r as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[o1]  = clamp_f64((rgba[o1] as f64) * inv + (g as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[o2]  = clamp_f64((rgba[o2] as f64) * inv + (b as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[o3]  = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: f64) -> () {
  let mut y: i64 = y0
  while y < y0 + rh {
    let mut x: i64 = x0
    while x < x0 + rw {
      blend_px(rgba, w, h, x, y, r, g, b, a)
      x = x + 1i64
    }
    y = y + 1i64
  }
}

fn stroke_rect(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: f64) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, 1i64, r, g, b, a)
  fill_rect(rgba, w, h, x0, y0 + rh - 1i64, rw, 1i64, r, g, b, a)
  fill_rect(rgba, w, h, x0, y0, 1i64, rh, r, g, b, a)
  fill_rect(rgba, w, h, x0 + rw - 1i64, y0, 1i64, rh, r, g, b, a)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, r: u8, g: u8, b: u8, a: f64, thick: i64) -> () {
  let dx: f64 = (x1 - x0) as f64
  let dy: f64 = (y1 - y0) as f64
  let steps: i64 = max_f64(abs_f64(dx), abs_f64(dy)) as i64
  if steps <= 0i64 {
    fill_rect(rgba, w, h, x0 - thick / 2i64, y0 - thick / 2i64, thick, thick, r, g, b, a)
    return
  }
  let inv: f64 = 1.0f64 / (steps as f64)
  let mut s: i64 = 0i64
  while s <= steps {
    let fx: i64 = round_i64_f64((x0 as f64) + dx * (s as f64) * inv)
    let fy: i64 = round_i64_f64((y0 as f64) + dy * (s as f64) * inv)
    fill_rect(rgba, w, h, fx - thick / 2i64, fy - thick / 2i64, thick, thick, r, g, b, a)
    s = s + 1i64
  }
}

fn draw_disk(rgba: &mut [u8], w: usize, h: usize, cx: i64, cy: i64, rad: i64, r: u8, g: u8, b: u8, a: f64) -> () {
  let r2: i64 = rad * rad
  let mut dy: i64 = 0i64 - rad
  while dy <= rad {
    let mut dx: i64 = 0i64 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 { blend_px(rgba, w, h, cx + dx, cy + dy, r, g, b, a) }
      dx = dx + 1i64
    }
    dy = dy + 1i64
  }
}

fn glyph_bits(c: u8) -> u64 {
  let u: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if u == 48u8 { return 15629733422u64 }
  if u == 49u8 { return 15170933124u64 }
  if u == 50u8 { return 33558693422u64 }
  if u == 51u8 { return 32247317566u64 }
  if u == 52u8 { return 2247698626u64 }
  if u == 53u8 { return 15603923487u64 }
  if u == 54u8 { return 15621224974u64 }
  if u == 55u8 { return 8866891839u64 }
  if u == 56u8 { return 15621113390u64 }
  if u == 57u8 { return 12953568814u64 }
  if u == 65u8 { return 18842895918u64 }
  if u == 66u8 { return 32801506878u64 }
  if u == 67u8 { return 15620129326u64 }
  if u == 68u8 { return 30687151708u64 }
  if u == 69u8 { return 33840644639u64 }
  if u == 70u8 { return 17734517279u64 }
  if u == 71u8 { return 15621407278u64 }
  if u == 72u8 { return 18842895921u64 }
  if u == 73u8 { return 15170932878u64 }
  if u == 74u8 { return 13507823687u64 }
  if u == 75u8 { return 18879369809u64 }
  if u == 76u8 { return 33840185872u64 }
  if u == 77u8 { return 18842572657u64 }
  if u == 78u8 { return 18842507057u64 }
  if u == 79u8 { return 15621211694u64 }
  if u == 80u8 { return 17734518334u64 }
  if u == 81u8 { return 14585218606u64 }
  if u == 82u8 { return 18879563326u64 }
  if u == 83u8 { return 32247333391u64 }
  if u == 84u8 { return 4433514655u64 }
  if u == 85u8 { return 15621211697u64 }
  if u == 86u8 { return 4648912433u64 }
  if u == 87u8 { return 19182306865u64 }
  if u == 88u8 { return 18834663985u64 }
  if u == 89u8 { return 4433521201u64 }
  if u == 90u8 { return 33831389247u64 }
  if u == 45u8 { return 1015808u64 }
  if u == 46u8 { return 13287555072u64 }
  if u == 58u8 { return 415248768u64 }
  if u == 47u8 { return 545394753u64 }
  if u == 40u8 { return 2290360450u64 }
  if u == 41u8 { return 8726317192u64 }
  if u == 61u8 { return 32537600u64 }
  if u == 43u8 { return 139432064u64 }
  if u == 62u8 { return 8726284424u64 }
  if u == 38u8 { return 14584926796u64 }
  if u == 124u8 { return 4433514628u64 }
  if u == 95u8 { return 33285996544u64 }
  0u64
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, buf: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  for ci in 0usize..len {
    let ch: u8 = buf[ci]
    let cx: i64 = x0 + (ci as i64) * 6i64 * scale
    let gb: u64 = glyph_bits(ch)
    for row in 0usize..7usize {
      let bits: u8 = ((gb >> ((row * 5usize) as u64)) & 31u64) as u8
      for col in 0usize..5usize {
        if ((bits >> (4usize - col) as u8) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 1.0f64)
        }
      }
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  region tr {
    let mut b_arr = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { b_arr[i] = str_byte(s, i) }
    draw_text_buf(rgba, w, h, x0, y0, scale, b_arr, n, r, g, b)
  }
}

fn project_slam_3d(
  x: f64, y: f64, z: f64,
  cx: f64, cy: f64, cz: f64,
  cyaw: f64, syaw: f64, cpit: f64, spit: f64,
  ox: f64, oy: f64, fov: f64, dist: f64,
  out_xy: &mut [i64]
) -> ()
  requires out_xy.len() >= 2usize
{
  let lx: f64 = x - cx
  let ly: f64 = y - cy
  let lz: f64 = z - cz
  let rx: f64 = lx * cyaw - ly * syaw
  let ry0: f64 = lx * syaw + ly * cyaw
  let rz: f64 = lz * cpit - ry0 * spit
  let ry: f64 = lz * spit + ry0 * cpit
  let sc: f64 = fov / max_f64(dist + ry, 5.0f64)
  out_xy[0usize] = round_i64_f64(ox + rx * sc)
  out_xy[1usize] = round_i64_f64(oy - rz * sc)
}

fn dist3(a: &[f64], ao: usize, b: &[f64], bo: usize) -> f64 {
  let as_: &[f64] = &a[ao..(ao + 3usize)]
  let bs_: &[f64] = &b[bo..(bo + 3usize)]
  if as_.len() < 3usize || bs_.len() < 3usize { return 0.0f64 }
  let dx: f64 = as_[0usize] - bs_[0usize]
  let dy: f64 = as_[1usize] - bs_[1usize]
  let dz: f64 = as_[2usize] - bs_[2usize]
  sqrt(dx * dx + dy * dy + dz * dz)
}

fn draw_traj_3d(
  rgba: &mut [u8], w: usize, h: usize, n_poses: usize, pts: &[f64],
  cx: f64, cy: f64, cz: f64, cyaw: f64, syaw: f64, cpit: f64, spit: f64,
  ox: f64, oy: f64, fov: f64, dist: f64,
  r: u8, g: u8, b: u8, a: f64, thick: i64, dots: bool,
  p0: &mut [i64], p1: &mut [i64]
) -> ()
  requires p0.len() >= 2usize
  requires p1.len() >= 2usize
{
  for i in 0usize..(n_poses - 1usize) {
    let j: usize = i + 1usize
    project_slam_3d(pts[i * 3usize], pts[i * 3usize + 1usize], pts[i * 3usize + 2usize], cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p0)
    project_slam_3d(pts[j * 3usize], pts[j * 3usize + 1usize], pts[j * 3usize + 2usize], cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p1)
    draw_line(rgba, w, h, p0[0usize], p0[1usize], p1[0usize], p1[1usize], r, g, b, a, thick)
    if dots && (i % 4usize) == 0usize { draw_disk(rgba, w, h, p0[0usize], p0[1usize], 4i64, r, g, b, 1.0f64) }
  }
}

fn draw_legend_item(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, label: str) -> () {
  fill_rect(rgba, w, h, x, y + 4i64, 18i64, 6i64, r, g, b, 1.0f64)
  draw_text(rgba, w, h, x + 26i64, y, 2i64, label, r, g, b)
}

fn draw_panel(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, pw: i64, ph: i64, br: u8, bg: u8, bb: u8, ba: f64) -> () {
  fill_rect(rgba, w, h, x, y, pw, ph, 10u8, 14u8, 28u8, 0.84f64)
  stroke_rect(rgba, w, h, x, y, pw, ph, br, bg, bb, ba)
}

fn run_render_png(out_path: &[u8], out_plen: usize, color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let n_poses: usize = 96usize
  let n_loops_req: usize = 16usize
  let n_outliers: usize = 4usize

  region rr {
    let mut gt_rot = alloc<f64>(n_poses * 9usize) in rr
    let mut gt_pos = alloc<f64>(n_poses * 3usize) in rr
    let mut init_rot = alloc<f64>(n_poses * 9usize) in rr
    let mut init_pos = alloc<f64>(n_poses * 3usize) in rr
    let mut rot = alloc<f64>(n_poses * 9usize) in rr
    let mut pos = alloc<f64>(n_poses * 3usize) in rr
    let mut eu = alloc<usize>(MAX_EDGES) in rr
    let mut ev = alloc<usize>(MAX_EDGES) in rr
    let mut ezr = alloc<f64>(MAX_EDGES * 9usize) in rr
    let mut ezt = alloc<f64>(MAX_EDGES * 3usize) in rr
    let mut einfo = alloc<f64>(MAX_EDGES * 36usize) in rr
    let mut eloop = alloc<u8>(MAX_EDGES) in rr

    let n_edges: usize = generate_3d_slam_graph(
      n_poses, n_loops_req, n_outliers, 1.35f64, 424242u64,
      gt_rot, gt_pos, init_rot, init_pos, eu, ev, ezr, ezt, einfo, eloop)
    for k in 0usize..(n_poses * 9usize) { rot[k] = init_rot[k] }
    for k in 0usize..(n_poses * 3usize) { pos[k] = init_pos[k] }

    let init_rmse: f64 = compute_pose_rmse(n_poses, init_pos, gt_pos)
    let mut stats = alloc<f64>(8usize) in rr
    let mut chi2_hist = alloc<f64>(32usize) in rr
    for k in 0usize..32usize { chi2_hist[k] = -1.0f64 }
    let mut loop_d2 = alloc<f64>(32usize) in rr
    let mut loop_rej = alloc<u8>(32usize) in rr

    if eu.len() < n_edges || ev.len() < n_edges || eloop.len() < n_edges { return 1i32 }
    let rc: i32 = optimize_pose_graph(
      n_poses, n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eloop,
      25usize, KERNEL_HUBER, 2.0f64, 36.0f64, 1.0e-3f64,
      stats, chi2_hist, loop_d2, loop_rej)
    if rc != OK {
      stderr_str("error: render-png SLAM optimization failed\n")
      return 1i32
    }
    let final_rmse: f64 = compute_pose_rmse(n_poses, pos, gt_pos)
    let traj_dig: u64 = trajectory_digest(n_poses, rot, pos)

    let mut rgba = alloc<u8>(w * h * 4usize) in rr
    for y in 0usize..h {
      let gv: u8 = (19usize + (y * 14usize) / h) as u8
      for x in 0usize..w {
        let off: usize = (y * w + x) * 4usize
        rgba[off] = 7u8; rgba[off + 1usize] = 9u8; rgba[off + 2usize] = gv; rgba[off + 3usize] = 255u8
      }
    }

    // Header bar
    draw_panel(rgba, w, h, 24i64, 18i64, 1552i64, 62i64, 37u8, 99u8, 235u8, 0.85f64)
    draw_text(rgba, w, h, 44i64, 31i64, 3i64, "PHASE SLAM - 3D SE(3) POSE-GRAPH & LM OPTIMIZER", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 44i64, 58i64, 2i64, "RODRIGUES LIE GROUP + ANALYTICAL 6X6 JACOBIANS + SPARSE BLOCK LDLT + HUBER/CHI2 OUTLIER GATING", 168u8, 196u8, 235u8)

    // Left main 3D viewport panel (24..950, 96..824)
    let vp_x: i64 = 24i64; let vp_y: i64 = 96i64; let vp_w: i64 = 926i64; let vp_h: i64 = 728i64
    draw_panel(rgba, w, h, vp_x, vp_y, vp_w, vp_h, 56u8, 189u8, 248u8, 0.65f64)
    draw_text(rgba, w, h, vp_x + 18i64, vp_y + 16i64, 2i64, "3D SE(3) TRAJECTORY: NOISY ODOMETRY VS OPTIMIZED MAP", 56u8, 189u8, 248u8)

    // Compute centroid of ground truth for camera framing
    let mut cx: f64 = 0.0f64; let mut cy: f64 = 0.0f64; let mut cz: f64 = 0.0f64
    for i in 0usize..n_poses {
      cx = cx + gt_pos[i * 3usize]; cy = cy + gt_pos[i * 3usize + 1usize]; cz = cz + gt_pos[i * 3usize + 2usize]
    }
    cx = cx / (n_poses as f64); cy = cy / (n_poses as f64); cz = cz / (n_poses as f64)
    let yaw: f64 = 0.58f64; let pit: f64 = 0.44f64
    let cyaw: f64 = cos(yaw); let syaw: f64 = sin(yaw)
    let cpit: f64 = cos(pit); let spit: f64 = sin(pit)
    let ox: f64 = (vp_x + vp_w / 2i64) as f64
    let oy: f64 = (vp_y + vp_h / 2i64 + 28i64) as f64
    let fov: f64 = 960.0f64; let dist: f64 = 48.0f64
    let mut p0 = alloc<i64>(2usize) in rr
    let mut p1 = alloc<i64>(2usize) in rr

    // 3D perspective floor grid (fitted inside viewport)
    let gz_floor: f64 = cz - 5.0f64
    let mut gi: i64 = -4i64
    while gi <= 4i64 {
      let gv: f64 = (gi as f64) * 3.5f64
      project_slam_3d(cx - 14.0f64, cy + gv, gz_floor, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p0)
      project_slam_3d(cx + 14.0f64, cy + gv, gz_floor, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p1)
      draw_line(rgba, w, h, p0[0usize], p0[1usize], p1[0usize], p1[1usize], 37u8, 99u8, 235u8, 0.25f64, 1i64)
      project_slam_3d(cx + gv, cy - 14.0f64, gz_floor, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p0)
      project_slam_3d(cx + gv, cy + 14.0f64, gz_floor, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p1)
      draw_line(rgba, w, h, p0[0usize], p0[1usize], p1[0usize], p1[1usize], 37u8, 99u8, 235u8, 0.25f64, 1i64)
      gi = gi + 1i64
    }

    // Ground-truth, noisy odometry, loop closures, and optimized SE(3) trajectories
    draw_traj_3d(rgba, w, h, n_poses, gt_pos, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, 100u8, 130u8, 180u8, 0.45f64, 2i64, false, p0, p1)
    draw_traj_3d(rgba, w, h, n_poses, init_pos, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, 168u8, 85u8, 247u8, 0.80f64, 2i64, false, p0, p1)

    let mut lidx: usize = 0usize
    for e in 0usize..n_edges {
      if eloop[e] != 0u8 {
        let u: usize = eu[e]; let v: usize = ev[e]
        let is_rej: bool = lidx < 32usize && loop_rej[lidx] != 0u8
        lidx = lidx + 1usize
        project_slam_3d(pos[u * 3usize], pos[u * 3usize + 1usize], pos[u * 3usize + 2usize], cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p0)
        project_slam_3d(pos[v * 3usize], pos[v * 3usize + 1usize], pos[v * 3usize + 2usize], cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p1)
        if is_rej {
          draw_line(rgba, w, h, p0[0usize], p0[1usize], p1[0usize], p1[1usize], 244u8, 63u8, 94u8, 0.65f64, 2i64)
        } else {
          draw_line(rgba, w, h, p0[0usize], p0[1usize], p1[0usize], p1[1usize], 56u8, 189u8, 248u8, 0.72f64, 2i64)
        }
      }
    }

    draw_traj_3d(rgba, w, h, n_poses, pos, cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, 34u8, 211u8, 238u8, 0.96f64, 3i64, true, p0, p1)
    project_slam_3d(pos[0usize], pos[1usize], pos[2usize], cx, cy, cz, cyaw, syaw, cpit, spit, ox, oy, fov, dist, p0)
    draw_disk(rgba, w, h, p0[0usize], p0[1usize], 7i64, 255u8, 255u8, 255u8, 1.0f64)
    draw_disk(rgba, w, h, p0[0usize], p0[1usize], 4i64, 37u8, 99u8, 235u8, 1.0f64)

    // Viewport legend (bottom-left inside viewport)
    let ly: i64 = vp_y + vp_h - 37i64
    fill_rect(rgba, w, h, vp_x + 16i64, vp_y + vp_h - 46i64, 894i64, 32i64, 7u8, 9u8, 19u8, 0.85f64)
    stroke_rect(rgba, w, h, vp_x + 16i64, vp_y + vp_h - 46i64, 894i64, 32i64, 37u8, 99u8, 235u8, 0.55f64)
    draw_legend_item(rgba, w, h, vp_x + 30i64, ly, 34u8, 211u8, 238u8, "OPTIMIZED")
    draw_legend_item(rgba, w, h, vp_x + 188i64, ly, 168u8, 85u8, 247u8, "NOISY ODOM")
    draw_legend_item(rgba, w, h, vp_x + 360i64, ly, 56u8, 189u8, 248u8, "INLIER LOOP")
    draw_legend_item(rgba, w, h, vp_x + 544i64, ly, 244u8, 63u8, 94u8, "OUTLIER REJ")
    draw_legend_item(rgba, w, h, vp_x + 730i64, ly, 160u8, 180u8, 210u8, "TRUTH")

    // Right column panels (968..1576, w=608)
    let rx0: i64 = 968i64; let rw: i64 = 608i64

    // Panel R1: LM Convergence Curve (y=96..328, h=232)
    let r1y: i64 = 96i64; let r1h: i64 = 232i64
    draw_panel(rgba, w, h, rx0, r1y, rw, r1h, 124u8, 58u8, 237u8, 0.75f64)
    draw_text(rgba, w, h, rx0 + 16i64, r1y + 14i64, 2i64, "LM CONVERGENCE: LOG10(CHI2) VS ITERATION", 168u8, 85u8, 247u8)
    let n_hist: usize = (stats[2usize] as usize) + 1usize
    let px0: i64 = rx0 + 36i64; let py0: i64 = r1y + 48i64; let pw: i64 = rw - 56i64; let ph: i64 = 152i64
    stroke_rect(rgba, w, h, px0, py0, pw, ph, 37u8, 99u8, 235u8, 0.45f64)
    let mut y_min: f64 = 1.0e9f64; let mut y_max: f64 = -1.0e9f64
    for k in 0usize..n_hist {
      if k < 32usize && chi2_hist[k] >= 0.0f64 {
        let lv: f64 = ln_f64(max_f64(chi2_hist[k], 1.0e-6f64)) / ln_f64(10.0f64)
        if lv < y_min { y_min = lv }
        if lv > y_max { y_max = lv }
      }
    }
    if y_max <= y_min + 0.1f64 { y_max = y_min + 1.0f64 }
    for k in 0usize..n_hist {
      if k + 1usize < n_hist && k + 1usize < 32usize && chi2_hist[k] >= 0.0f64 && chi2_hist[k + 1usize] >= 0.0f64 {
        let lv0: f64 = ln_f64(max_f64(chi2_hist[k], 1.0e-6f64)) / ln_f64(10.0f64)
        let lv1: f64 = ln_f64(max_f64(chi2_hist[k + 1usize], 1.0e-6f64)) / ln_f64(10.0f64)
        let gx0: i64 = px0 + ((k as i64) * pw) / max_f64((n_hist - 1usize) as f64, 1.0f64) as i64
        let gx1: i64 = px0 + (((k + 1usize) as i64) * pw) / max_f64((n_hist - 1usize) as f64, 1.0f64) as i64
        let gy0: i64 = py0 + ph - round_i64_f64(((lv0 - y_min) / (y_max - y_min)) * ((ph - 16i64) as f64)) - 8i64
        let gy1: i64 = py0 + ph - round_i64_f64(((lv1 - y_min) / (y_max - y_min)) * ((ph - 16i64) as f64)) - 8i64
        draw_line(rgba, w, h, gx0, gy0, gx1, gy1, 34u8, 211u8, 238u8, 1.0f64, 3i64)
        draw_disk(rgba, w, h, gx0, gy0, 4i64, 56u8, 189u8, 248u8, 1.0f64)
      }
    }

    // Panel R2: Per-Pose 3D Translation Error (y=344..576, h=232)
    let r2y: i64 = 344i64; let r2h: i64 = 232i64
    draw_panel(rgba, w, h, rx0, r2y, rw, r2h, 56u8, 189u8, 248u8, 0.70f64)
    draw_text(rgba, w, h, rx0 + 16i64, r2y + 14i64, 2i64, "PER-POSE 3D ERROR: NOISY (PURPLE) VS OPT (CYAN)", 56u8, 189u8, 248u8)
    let epy0: i64 = r2y + 48i64
    stroke_rect(rgba, w, h, px0, epy0, pw, ph, 37u8, 99u8, 235u8, 0.45f64)
    let mut max_err: f64 = 0.5f64
    for i in 0usize..n_poses {
      let o: usize = i * 3usize
      let e0: f64 = dist3(init_pos, o, gt_pos, o)
      if e0 > max_err { max_err = e0 }
    }
    for i in 0usize..(n_poses - 1usize) {
      let j: usize = i + 1usize
      let o0: usize = i * 3usize; let o1: usize = j * 3usize
      let en0: f64 = dist3(init_pos, o0, gt_pos, o0)
      let en1: f64 = dist3(init_pos, o1, gt_pos, o1)
      let eo0: f64 = dist3(pos, o0, gt_pos, o0)
      let eo1: f64 = dist3(pos, o1, gt_pos, o1)
      let gx0: i64 = px0 + ((i as i64) * pw) / ((n_poses - 1usize) as i64)
      let gx1: i64 = px0 + ((j as i64) * pw) / ((n_poses - 1usize) as i64)
      let yn0: i64 = epy0 + ph - round_i64_f64((en0 / max_err) * ((ph - 12i64) as f64)) - 6i64
      let yn1: i64 = epy0 + ph - round_i64_f64((en1 / max_err) * ((ph - 12i64) as f64)) - 6i64
      let yo0: i64 = epy0 + ph - round_i64_f64((eo0 / max_err) * ((ph - 12i64) as f64)) - 6i64
      let yo1: i64 = epy0 + ph - round_i64_f64((eo1 / max_err) * ((ph - 12i64) as f64)) - 6i64
      draw_line(rgba, w, h, gx0, yn0, gx1, yn1, 168u8, 85u8, 247u8, 0.90f64, 2i64)
      draw_line(rgba, w, h, gx0, yo0, gx1, yo1, 34u8, 211u8, 238u8, 1.0f64, 3i64)
    }

    // Panel R3: Loop-Closure Outlier Gating & Telemetry Card (y=592..824, h=232)
    let r3y: i64 = 592i64; let r3h: i64 = 232i64
    draw_panel(rgba, w, h, rx0, r3y, rw, r3h, 37u8, 99u8, 235u8, 0.75f64)
    draw_text(rgba, w, h, rx0 + 16i64, r3y + 14i64, 2i64, "LOOP-CLOSURE MAHALANOBIS CHI2 GATING", 34u8, 211u8, 238u8)
    let nl: usize = stats[3usize] as usize
    let bw_px: i64 = if nl > 0usize { max_f64((pw / (nl as i64) - 4i64) as f64, 6.0f64) as i64 } else { 10i64 }
    let bar_h: i64 = 110i64; let bar_y: i64 = r3y + 46i64
    stroke_rect(rgba, w, h, px0, bar_y, pw, bar_h, 37u8, 99u8, 235u8, 0.40f64)
    for k in 0usize..nl {
      if k >= 32usize { break }
      let lv: f64 = clamp_f64(ln_f64(max_f64(loop_d2[k], 1.0f64)) / ln_f64(10.0f64) / 5.5f64, 0.05f64, 1.0f64)
      let bh: i64 = round_i64_f64(lv * ((bar_h - 10i64) as f64))
      let bx: i64 = px0 + 6i64 + (k as i64) * (bw_px + 4i64)
      if loop_rej[k] != 0u8 {
        fill_rect(rgba, w, h, bx, bar_y + bar_h - bh - 4i64, bw_px, bh, 244u8, 63u8, 94u8, 0.90f64)
      } else {
        fill_rect(rgba, w, h, bx, bar_y + bar_h - bh - 4i64, bw_px, bh, 56u8, 189u8, 248u8, 0.90f64)
      }
    }
    let mut tb = alloc<u8>(256usize) in rr
    let mut tl: usize = 0usize
    tl = tl + copy_str_to_buf("RMSE: ", tb, tl); tl = tl + write_f64_fixed(tb, tl, init_rmse, 3usize)
    tl = tl + copy_str_to_buf("M -> ", tb, tl); tl = tl + write_f64_fixed(tb, tl, final_rmse, 3usize)
    tl = tl + copy_str_to_buf("M  |  OUTLIERS REJ: ", tb, tl); tl = tl + write_u64_dec(tb, tl, stats[4usize] as u64)
    tl = tl + copy_str_to_buf("/", tb, tl); tl = tl + write_u64_dec(tb, tl, stats[3usize] as u64)
    draw_text_buf(rgba, w, h, rx0 + 18i64, r3y + 170i64, 2i64, tb, tl, 226u8, 232u8, 240u8)

    tl = 0usize
    tl = tl + copy_str_to_buf("CHI2: ", tb, tl); tl = tl + write_f64_fixed(tb, tl, stats[0usize], 1usize)
    tl = tl + copy_str_to_buf(" -> ", tb, tl); tl = tl + write_f64_fixed(tb, tl, stats[1usize], 2usize)
    tl = tl + copy_str_to_buf("  |  ITERS: ", tb, tl); tl = tl + write_u64_dec(tb, tl, stats[2usize] as u64)
    draw_text_buf(rgba, w, h, rx0 + 18i64, r3y + 196i64, 2i64, tb, tl, 56u8, 189u8, 248u8)

    // Footer bar
    draw_panel(rgba, w, h, 24i64, 838i64, 1552i64, 44i64, 37u8, 99u8, 235u8, 0.65f64)
    tl = 0usize
    tl = tl + copy_str_to_buf("PURE SAFE PHASE | 0 UNSAFE | POSES=", tb, tl); tl = tl + write_u64_dec(tb, tl, n_poses as u64)
    tl = tl + copy_str_to_buf(" EDGES=", tb, tl); tl = tl + write_u64_dec(tb, tl, n_edges as u64)
    tl = tl + copy_str_to_buf(" NNZ_BLK=", tb, tl); tl = tl + write_u64_dec(tb, tl, stats[5usize] as u64)
    tl = tl + copy_str_to_buf(" DIGEST=", tb, tl); tl = tl + write_u64_hex16(tb, tl, traj_dig)
    draw_text_buf(rgba, w, h, 44i64, 853i64, 2i64, tb, tl, 168u8, 196u8, 235u8)

    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_buf = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let plen_out: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_buf)
    if plen_out <= 0i64 {
      stderr_str("error: PNG encoding failed\n")
      return 1i32
    }
    let wrc: i32 = write_file_all_bytes(out_path, out_plen, png_buf, plen_out as usize)
    if wrc != OK {
      stderr_str("error: failed to write PNG file\n")
      return 1i32
    }
    let png_dig: u64 = fnv1a_bytes(png_buf, plen_out as usize)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_slam render-png")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(384usize) in rr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" bytes=", ob, op); op = op + write_u64_dec(ob, op, plen_out as u64)
    op = op + copy_str_to_buf(" init_rmse=", ob, op); op = op + write_f64_fixed(ob, op, init_rmse, 4usize)
    op = op + copy_str_to_buf(" final_rmse=", ob, op); op = op + write_f64_fixed(ob, op, final_rmse, 4usize)
    op = op + copy_str_to_buf(" init_chi2=", ob, op); op = op + write_f64_fixed(ob, op, stats[0usize], 2usize)
    op = op + copy_str_to_buf(" final_chi2=", ob, op); op = op + write_f64_fixed(ob, op, stats[1usize], 4usize)
    op = op + copy_str_to_buf(" rejected=", ob, op); op = op + write_u64_dec(ob, op, stats[4usize] as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, png_dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 8. Selftest (10-Case Lie Group, Jacobian, Solver, SLAM & Fail-Closed)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut pass: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET

    let mut mask: u64 = 0u64
    // Test 1: SO(3) hat/vee
    let mut w = alloc<f64>(3usize) in sr
    let mut m = alloc<f64>(9usize) in sr
    let mut w2 = alloc<f64>(3usize) in sr
    w[0usize] = 0.3f64; w[1usize] = -0.7f64; w[2usize] = 1.1f64
    so3_hat(w, 0usize, m, 0usize)
    so3_vee(m, 0usize, w2, 0usize)
    let e1: f64 = abs_f64(w[0usize] - w2[0usize]) + abs_f64(w[1usize] - w2[1usize]) + abs_f64(w[2usize] - w2[2usize])
    if e1 < 1.0e-12f64 { pass = pass + 1u64; mask = mask | 1u64 }
    dig = fnv1a_f64_q(dig, e1, 1.0e9f64)

    // Test 2: SO(3) exp/log (general + small-angle Taylor + near-pi)
    let mut r = alloc<f64>(9usize) in sr
    let mut phi = alloc<f64>(3usize) in sr
    let mut phi2 = alloc<f64>(3usize) in sr
    let mut e2: f64 = 0.0f64
    phi[0usize] = 0.4f64; phi[1usize] = -0.5f64; phi[2usize] = 0.6f64
    so3_exp(phi, 0usize, r, 0usize); so3_log(r, 0usize, phi2, 0usize)
    for k in 0usize..3usize { e2 = e2 + abs_f64(phi[k] - phi2[k]) }
    phi[0usize] = 1.0e-8f64; phi[1usize] = -2.0e-8f64; phi[2usize] = 3.0e-8f64
    so3_exp(phi, 0usize, r, 0usize); so3_log(r, 0usize, phi2, 0usize)
    for k in 0usize..3usize { e2 = e2 + abs_f64(phi[k] - phi2[k]) }
    phi[0usize] = 0.0f64; phi[1usize] = 0.0f64; phi[2usize] = PI - 1.0e-6f64
    so3_exp(phi, 0usize, r, 0usize); so3_log(r, 0usize, phi2, 0usize)
    for k in 0usize..3usize { e2 = e2 + abs_f64(phi[k] - phi2[k]) }
    if e2 < 1.0e-9f64 { pass = pass + 1u64; mask = mask | 2u64 }
    dig = fnv1a_f64_q(dig, e2, 1.0e9f64)

    // Test 3: SE(3) exp/log roundtrip
    let mut xi = alloc<f64>(6usize) in sr
    let mut xi2 = alloc<f64>(6usize) in sr
    let mut t = alloc<f64>(3usize) in sr
    xi[0usize] = 1.2f64; xi[1usize] = -0.8f64; xi[2usize] = 2.5f64
    xi[3usize] = 0.35f64; xi[4usize] = -0.45f64; xi[5usize] = 0.55f64
    se3_exp(xi, 0usize, r, 0usize, t, 0usize)
    se3_log(r, 0usize, t, 0usize, xi2, 0usize)
    let mut e3: f64 = 0.0f64
    for k in 0usize..6usize { e3 = e3 + abs_f64(xi[k] - xi2[k]) }
    if e3 < 1.0e-11f64 { pass = pass + 1u64; mask = mask | 4u64 }
    dig = fnv1a_f64_q(dig, e3, 1.0e9f64)

    // Test 4: SE(3) inverse & Adjoint identity T * Exp(d) * T^-1 == Exp(Adj(T) * d)
    let mut ri = alloc<f64>(9usize) in sr
    let mut ti = alloc<f64>(3usize) in sr
    let mut dr = alloc<f64>(9usize) in sr
    let mut dt = alloc<f64>(3usize) in sr
    let mut r1 = alloc<f64>(9usize) in sr
    let mut t1 = alloc<f64>(3usize) in sr
    let mut r2 = alloc<f64>(9usize) in sr
    let mut t2 = alloc<f64>(3usize) in sr
    let mut adj = alloc<f64>(36usize) in sr
    let mut dxi = alloc<f64>(6usize) in sr
    let mut axi = alloc<f64>(6usize) in sr
    se3_inverse(r, 0usize, t, 0usize, ri, 0usize, ti, 0usize)
    let mut st_ws = alloc<f64>(126usize) in sr
    let mut st_nxi = alloc<f64>(6usize) in sr
    se3_adjoint(r, 0usize, t, 0usize, adj, st_ws)
    dxi[0usize] = 0.1f64; dxi[1usize] = -0.2f64; dxi[2usize] = 0.15f64
    dxi[3usize] = 0.05f64; dxi[4usize] = -0.07f64; dxi[5usize] = 0.09f64
    se3_exp(dxi, 0usize, dr, 0usize, dt, 0usize)
    se3_compose(r, 0usize, t, 0usize, dr, 0usize, dt, 0usize, r1, 0usize, t1, 0usize)
    se3_compose(r1, 0usize, t1, 0usize, ri, 0usize, ti, 0usize, r2, 0usize, t2, 0usize)
    for a in 0usize..6usize {
      let mut s: f64 = 0.0f64
      for b in 0usize..6usize { s = s + adj[a * 6usize + b] * dxi[b] }
      axi[a] = s
    }
    se3_exp(axi, 0usize, r1, 0usize, t1, 0usize)
    let mut e4: f64 = 0.0f64
    for k in 0usize..9usize { e4 = e4 + abs_f64(r1[k] - r2[k]) }
    for k in 0usize..3usize { e4 = e4 + abs_f64(t1[k] - t2[k]) }
    if e4 < 1.0e-11f64 { pass = pass + 1u64; mask = mask | 8u64 }
    dig = fnv1a_f64_q(dig, e4, 1.0e9f64)

    // Test 5: Analytical 6x6 left/right Jacobians vs central finite differences
    let mut prot = alloc<f64>(18usize) in sr
    let mut ppos = alloc<f64>(6usize) in sr
    let mut zr = alloc<f64>(9usize) in sr
    let mut zt = alloc<f64>(3usize) in sr
    let mut info = alloc<f64>(36usize) in sr
    for k in 0usize..36usize { info[k] = 0.0f64 }
    for k in 0usize..6usize { info[k * 6usize + k] = 1.0f64 }
    se3_exp(xi, 0usize, prot, 0usize, ppos, 0usize)
    xi2[0usize] = 2.0f64; xi2[1usize] = 0.5f64; xi2[2usize] = -1.0f64
    xi2[3usize] = -0.2f64; xi2[4usize] = 0.6f64; xi2[5usize] = -0.3f64
    se3_exp(xi2, 0usize, prot, 9usize, ppos, 3usize)
    axi[0usize] = 0.7f64; axi[1usize] = 0.9f64; axi[2usize] = -2.9f64
    axi[3usize] = -0.4f64; axi[4usize] = 0.8f64; axi[5usize] = -0.7f64
    se3_exp(axi, 0usize, zr, 0usize, zt, 0usize)

    let mut ev0 = alloc<f64>(6usize) in sr
    let mut tji_r = alloc<f64>(9usize) in sr
    let mut tji_t = alloc<f64>(3usize) in sr
    let mut su_t: usize = 0usize
    let mut sv_t: usize = 1usize
    let mut sz_t: usize = 0usize
    let _d0: f64 = edge_error_and_chi2(prot, ppos, su_t, sv_t, zr, sz_t, zt, sz_t, info, sz_t, ev0, tji_r, tji_t)
    let mut jri = alloc<f64>(36usize) in sr
    let mut ji_an = alloc<f64>(36usize) in sr
    se3_right_jac_inv(ev0, 0usize, jri, st_nxi, st_ws)
    se3_adjoint(tji_r, 0usize, tji_t, 0usize, adj, st_ws)
    mat6_mul_s(jri, adj, ji_an)
    for k in 0usize..36usize { ji_an[k] = 0.0f64 - ji_an[k] }

    let eps: f64 = 1.0e-6f64
    let mut ep = alloc<f64>(6usize) in sr
    let mut em = alloc<f64>(6usize) in sr
    let mut r_save = alloc<f64>(9usize) in sr
    let mut t_save = alloc<f64>(3usize) in sr
    let mut max_jerr: f64 = 0.0f64
    for pose_idx in 0usize..2usize {
      for k in 0usize..9usize { r_save[k] = prot[pose_idx * 9usize + k] }
      for k in 0usize..3usize { t_save[k] = ppos[pose_idx * 3usize + k] }
      for col in 0usize..6usize {
        for k in 0usize..6usize { dxi[k] = 0.0f64 }
        dxi[col] = eps
        se3_exp(dxi, 0usize, dr, 0usize, dt, 0usize)
        se3_compose(r_save, 0usize, t_save, 0usize, dr, 0usize, dt, 0usize, prot, pose_idx * 9usize, ppos, pose_idx * 3usize)
        let _dp: f64 = edge_error_and_chi2(prot, ppos, su_t, sv_t, zr, sz_t, zt, sz_t, info, sz_t, ep, tji_r, tji_t)
        dxi[col] = 0.0f64 - eps
        se3_exp(dxi, 0usize, dr, 0usize, dt, 0usize)
        se3_compose(r_save, 0usize, t_save, 0usize, dr, 0usize, dt, 0usize, prot, pose_idx * 9usize, ppos, pose_idx * 3usize)
        let _dm: f64 = edge_error_and_chi2(prot, ppos, su_t, sv_t, zr, sz_t, zt, sz_t, info, sz_t, em, tji_r, tji_t)
        for row in 0usize..6usize {
          let fd: f64 = (ep[row] - em[row]) / (2.0f64 * eps)
          let an: f64 = if pose_idx == 0usize { ji_an[row * 6usize + col] } else { jri[row * 6usize + col] }
          let err: f64 = abs_f64(fd - an)
          if err > max_jerr { max_jerr = err }
        }
      }
      for k in 0usize..9usize { prot[pose_idx * 9usize + k] = r_save[k] }
      for k in 0usize..3usize { ppos[pose_idx * 3usize + k] = t_save[k] }
    }
    let _ = sz_t
    if max_jerr < 1.0e-6f64 { pass = pass + 1u64; mask = mask | 16u64 }
    dig = fnv1a_f64_q(dig, max_jerr, 1.0e8f64)

    // Test 6: 6x6 SPD invert accuracy
    let mut spd = alloc<f64>(36usize) in sr
    let mut spdi = alloc<f64>(36usize) in sr
    let mut prod = alloc<f64>(36usize) in sr
    for a in 0usize..6usize {
      for b in 0usize..6usize {
        spd[a * 6usize + b] = if a == b { 10.0f64 + (a as f64) } else { 0.5f64 }
      }
    }
    let spd_ok: bool = spd_invert_6x6(spd, 0usize, spdi, 0usize)
    mat6_mul_s(spd, spdi, prod)
    let mut e6: f64 = 0.0f64
    for a in 0usize..6usize {
      for b in 0usize..6usize {
        let tgt: f64 = if a == b { 1.0f64 } else { 0.0f64 }
        e6 = e6 + abs_f64(prod[a * 6usize + b] - tgt)
      }
    }
    if spd_ok && e6 < 1.0e-12f64 { pass = pass + 1u64; mask = mask | 32u64 }
    dig = fnv1a_f64_q(dig, e6, 1.0e9f64)

    // Test 7: Robust kernels Huber & Cauchy
    let mut wc = alloc<f64>(2usize) in sr
    kernel_weight_cost(KERNEL_HUBER, 2.0f64, 9.0f64, wc)
    let h_ok: bool = abs_f64(wc[0usize] - (2.0f64 / 3.0f64)) < 1.0e-12f64 && abs_f64(wc[1usize] - 8.0f64) < 1.0e-12f64
    kernel_weight_cost(KERNEL_CAUCHY, 2.0f64, 12.0f64, wc)
    let c_ok: bool = abs_f64(wc[0usize] - 0.25f64) < 1.0e-12f64
    if h_ok && c_ok { pass = pass + 1u64; mask = mask | 64u64 }
    dig = fnv1a_u64(dig, if h_ok && c_ok { 1u64 } else { 0u64 })

    // Test 8 & 9: 3D SLAM optimization convergence + outlier rejection
    let np: usize = 36usize
    let mut gtr = alloc<f64>(np * 9usize) in sr
    let mut gtp = alloc<f64>(np * 3usize) in sr
    let mut r_g = alloc<f64>(np * 9usize) in sr
    let mut p_g = alloc<f64>(np * 3usize) in sr
    let mut eu = alloc<usize>(256usize) in sr
    let mut ev = alloc<usize>(256usize) in sr
    let mut ezr = alloc<f64>(256usize * 9usize) in sr
    let mut ezt = alloc<f64>(256usize * 3usize) in sr
    let mut einfo = alloc<f64>(256usize * 36usize) in sr
    let mut eloop = alloc<u8>(256usize) in sr
    let mut st = alloc<f64>(8usize) in sr
    let mut ch = alloc<f64>(24usize) in sr
    let mut ld = alloc<f64>(16usize) in sr
    let mut lr = alloc<u8>(16usize) in sr
    let ne: usize = generate_3d_slam_graph(np, 8usize, 2usize, 1.0f64, 777u64, gtr, gtp, r_g, p_g, eu, ev, ezr, ezt, einfo, eloop)
    if eu.len() < ne || ev.len() < ne || eloop.len() < ne { return 1i32 }
    let rmse0: f64 = compute_pose_rmse(np, p_g, gtp)
    let orc: i32 = optimize_pose_graph(np, ne, r_g, p_g, eu, ev, ezr, ezt, einfo, eloop, 20usize, KERNEL_HUBER, 2.0f64, 36.0f64, 1.0e-3f64, st, ch, ld, lr)
    let rmse1: f64 = compute_pose_rmse(np, p_g, gtp)
    if orc == OK && st[1usize] < st[0usize] * 0.1f64 && rmse1 < rmse0 * 0.6f64 { pass = pass + 1u64; mask = mask | 128u64 }
    if (st[4usize] as usize) == 2usize { pass = pass + 1u64; mask = mask | 256u64 }
    dig = fnv1a_u64(dig, trajectory_digest(np, r_g, p_g))

    // Test 10: Fail-closed non-SPD info & disconnected graph
    let mut bad_info = alloc<f64>(36usize) in sr
    for k in 0usize..36usize { bad_info[k] = 0.0f64 }
    bad_info[0usize] = -1.0f64
    let spd_rej: bool = !check_info_spd_6x6(bad_info, 0usize)
    let mut du = alloc<usize>(1usize) in sr
    let mut dv = alloc<usize>(1usize) in sr
    du[0usize] = 0usize; dv[0usize] = 1usize
    let mut st_vis = alloc<u8>(4usize) in sr
    let mut st_que = alloc<usize>(4usize) in sr
    let dis_rej: bool = !check_graph_connected(4usize, 1usize, du, dv, st_vis, st_que)
    if spd_rej && dis_rej { pass = pass + 1u64; mask = mask | 512u64 }
    dig = fnv1a_u64(dig, pass)
    let _m_u: u64 = mask

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_slam selftest")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in sr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" passed=", ob, op); op = op + write_u64_dec(ob, op, pass)
    op = op + copy_str_to_buf("/10 rmse=", ob, op); op = op + write_f64_fixed(ob, op, rmse0, 4usize)
    op = op + copy_str_to_buf("->", ob, op); op = op + write_f64_fixed(ob, op, rmse1, 4usize)
    op = op + copy_str_to_buf(" rejected=", ob, op); op = op + write_u64_dec(ob, op, st[4usize] as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    if pass == 10u64 { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 9. Matched-Core Multi-Graph Parallel SLAM Benchmark (`par for`)
// ============================================================================

fn bench_slam_run_one(
  idx: usize, n_poses: usize, max_iters: usize, kernel: i32,
  gtr: &mut [f64], gtp: &mut [f64], rot: &mut [f64], pos: &mut [f64],
  eu: &mut [usize], ev: &mut [usize], ezr: &mut [f64], ezt: &mut [f64],
  einfo: &mut [f64], eloop: &mut [u8],
  st: &mut [f64], ch: &mut [f64], ld: &mut [f64], lr: &mut [u8]
) -> u64 {
  let seed: u64 = 1009u64 + (idx as u64) * 7919u64
  if gtr.len() < n_poses * 9usize || gtp.len() < n_poses * 3usize || rot.len() < n_poses * 9usize || pos.len() < n_poses * 3usize || st.len() < 8usize {
    return 0u64
  }
  let ne: usize = generate_3d_slam_graph(n_poses, n_poses / 6usize, 2usize, 1.15f64, seed, gtr, gtp, rot, pos, eu, ev, ezr, ezt, einfo, eloop)
  if eu.len() < ne || ev.len() < ne || eloop.len() < ne { return 0u64 }
  let rmse0: f64 = compute_pose_rmse(n_poses, pos, gtp)
  let _rc: i32 = optimize_pose_graph(n_poses, ne, rot, pos, eu, ev, ezr, ezt, einfo, eloop, max_iters, kernel, 2.0f64, 36.0f64, 1.0e-3f64, st, ch, ld, lr)
  st[5usize] = rmse0
  st[6usize] = compute_pose_rmse(n_poses, pos, gtp)
  trajectory_digest(n_poses, rot, pos)
}

fn bench_slam_par(
  n_graphs: usize, n_poses: usize, max_iters: usize, kernel: i32,
  s_dig: &mut [u64], s_c0: &mut [f64], s_c1: &mut [f64], s_r0: &mut [f64], s_r1: &mut [f64], s_it: &mut [f64], s_rj: &mut [f64]
) -> ()
  requires s_dig.len() >= n_graphs
  requires s_c0.len() >= n_graphs
  requires s_c1.len() >= n_graphs
  requires s_r0.len() >= n_graphs
  requires s_r1.len() >= n_graphs
  requires s_it.len() >= n_graphs
  requires s_rj.len() >= n_graphs
{
  // Tile to 120 GCD tasks (up from the untiled w1=16 cap for n_graphs=180)
  // to avoid static-chunk E-core stragglers on heterogeneous 5P+10E ARM64.
  #tile(120)
  par for idx in 0usize..n_graphs {
    region br {
      let mut gtr = alloc<f64>(n_poses * 9usize) in br
      let mut gtp = alloc<f64>(n_poses * 3usize) in br
      let mut rot = alloc<f64>(n_poses * 9usize) in br
      let mut pos = alloc<f64>(n_poses * 3usize) in br
      let max_e: usize = n_poses + 32usize
      let mut eu = alloc<usize>(max_e) in br
      let mut ev = alloc<usize>(max_e) in br
      let mut ezr = alloc<f64>(max_e * 9usize) in br
      let mut ezt = alloc<f64>(max_e * 3usize) in br
      let mut einfo = alloc<f64>(max_e * 36usize) in br
      let mut eloop = alloc<u8>(max_e) in br
      let mut st = alloc<f64>(8usize) in br
      let mut ch = alloc<f64>(2usize) in br
      let mut ld = alloc<f64>(2usize) in br
      let mut lr = alloc<u8>(2usize) in br
      s_dig[idx] = bench_slam_run_one(idx, n_poses, max_iters, kernel, gtr, gtp, rot, pos, eu, ev, ezr, ezt, einfo, eloop, st, ch, ld, lr)
      s_c0[idx] = st[0usize]; s_c1[idx] = st[1usize]
      s_r0[idx] = st[5usize]; s_r1[idx] = st[6usize]
      s_it[idx] = st[2usize]; s_rj[idx] = st[4usize]
    }
  }
}

fn run_bench(n_graphs: usize, n_poses: usize, max_iters: usize, kernel: i32, jobs: usize, color: bool) -> i32 {
  if n_graphs < 1usize || n_graphs > 512usize || n_poses < 8usize || n_poses > MAX_POSES || max_iters < 1usize || max_iters > 200usize || jobs < 1usize || jobs > 64usize {
    stderr_str("error: invalid bench parameters\n")
    return 1i32
  }
  region br {
    let mut s_dig = alloc<u64>(n_graphs) in br
    let mut s_c0 = alloc<f64>(n_graphs) in br
    let mut s_c1 = alloc<f64>(n_graphs) in br
    let mut s_r0 = alloc<f64>(n_graphs) in br
    let mut s_r1 = alloc<f64>(n_graphs) in br
    let mut s_it = alloc<f64>(n_graphs) in br
    let mut s_rj = alloc<f64>(n_graphs) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut gtr = alloc<f64>(n_poses * 9usize) in br
      let mut gtp = alloc<f64>(n_poses * 3usize) in br
      let mut rot = alloc<f64>(n_poses * 9usize) in br
      let mut pos = alloc<f64>(n_poses * 3usize) in br
      let max_e: usize = n_poses + 32usize
      let mut eu = alloc<usize>(max_e) in br
      let mut ev = alloc<usize>(max_e) in br
      let mut ezr = alloc<f64>(max_e * 9usize) in br
      let mut ezt = alloc<f64>(max_e * 3usize) in br
      let mut einfo = alloc<f64>(max_e * 36usize) in br
      let mut eloop = alloc<u8>(max_e) in br
      let mut st = alloc<f64>(8usize) in br
      let mut ch = alloc<f64>(2usize) in br
      let mut ld = alloc<f64>(2usize) in br
      let mut lr = alloc<u8>(2usize) in br
      for idx in 0usize..n_graphs {
        s_dig[idx] = bench_slam_run_one(idx, n_poses, max_iters, kernel, gtr, gtp, rot, pos, eu, ev, ezr, ezt, einfo, eloop, st, ch, ld, lr)
        s_c0[idx] = st[0usize]; s_c1[idx] = st[1usize]
        s_r0[idx] = st[5usize]; s_r1[idx] = st[6usize]
        s_it[idx] = st[2usize]; s_rj[idx] = st[4usize]
      }
    } else {
      bench_slam_par(n_graphs, n_poses, max_iters, kernel, s_dig, s_c0, s_c1, s_r0, s_r1, s_it, s_rj)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64

    let mut dig: u64 = FNV_OFFSET
    let mut sc0: f64 = 0.0f64; let mut sc1: f64 = 0.0f64
    let mut sr0: f64 = 0.0f64; let mut sr1: f64 = 0.0f64
    let mut sit: u64 = 0u64; let mut srj: u64 = 0u64
    for idx in 0usize..n_graphs {
      dig = fnv1a_u64(dig, s_dig[idx])
      sc0 = sc0 + s_c0[idx]; sc1 = sc1 + s_c1[idx]
      sr0 = sr0 + s_r0[idx]; sr1 = sr1 + s_r1[idx]
      sit = sit + (s_it[idx] as u64); srj = srj + (s_rj[idx] as u64)
    }
    let nf: f64 = n_graphs as f64
    let gps: f64 = if inner_ms > 0.001f64 { nf / (inner_ms * 0.001f64) } else { 0.0f64 }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_slam bench")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(512usize) in br
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" graphs=", ob, op); op = op + write_u64_dec(ob, op, n_graphs as u64)
    op = op + copy_str_to_buf(" poses=", ob, op); op = op + write_u64_dec(ob, op, n_poses as u64)
    op = op + copy_str_to_buf(" jobs=", ob, op); op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf(" iters=", ob, op); op = op + write_u64_dec(ob, op, sit)
    op = op + copy_str_to_buf(" rejected=", ob, op); op = op + write_u64_dec(ob, op, srj)
    op = op + copy_str_to_buf(" init_chi2=", ob, op); op = op + write_f64_fixed(ob, op, sc0 / nf, 2usize)
    op = op + copy_str_to_buf(" final_chi2=", ob, op); op = op + write_f64_fixed(ob, op, sc1 / nf, 4usize)
    op = op + copy_str_to_buf(" init_rmse=", ob, op); op = op + write_f64_fixed(ob, op, sr0 / nf, 4usize)
    op = op + copy_str_to_buf(" final_rmse=", ob, op); op = op + write_f64_fixed(ob, op, sr1 / nf, 4usize)
    op = op + copy_str_to_buf(" inner_ms=", ob, op); op = op + write_f64_fixed(ob, op, inner_ms, 3usize)
    op = op + copy_str_to_buf(" graphs_s=", ob, op); op = op + write_f64_fixed(ob, op, gps, 1usize)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 10. CLI Entrypoint (`selftest`, `export-g2o`, `optimize`, `bench`, `render-png`)
// ============================================================================

fn parse_kernel_arg(buf: &[u8], n: usize) -> i32 {
  if arg_eq(buf, n, "none") { return KERNEL_NONE }
  if arg_eq(buf, n, "huber") { return KERNEL_HUBER }
  if arg_eq(buf, n, "cauchy") { return KERNEL_CAUCHY }
  -1i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_slam")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase 3D SE(3) Pose-Graph SLAM & LM Optimizer\nUsage:\n  phase_slam selftest [--no-color]\n  phase_slam export-g2o <out.g2o> [--poses N] [--loops L] [--outliers K] [--noise S] [--seed S] [--no-color]\n  phase_slam optimize <in.g2o> [--max-iters M] [--kernel none|huber|cauchy] [--kernel-delta C] [--chi2-thresh T] [--lambda L] [--no-color]\n  phase_slam bench [--graphs M] [--poses N] [--max-iters K] [--kernel none|huber|cauchy] [--jobs J] [--no-color]\n  phase_slam render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let ac: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut val_b = alloc<u8>(4096usize) in mr
    let mut cmd_b = alloc<u8>(128usize) in mr
    let mut path_b = alloc<u8>(4096usize) in mr
    let mut iv = alloc<i64>(1usize) in mr
    let mut fv = alloc<f64>(1usize) in mr

    for i in 1usize..ac {
      let n: usize = cli_arg_bytes(i, tmp) as usize
      if has_nul_byte(tmp, n) {
        stderr_str("error: NUL byte in CLI argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--no-color") { color = false }
    }
    if ac < 2usize {
      stderr_str("error: missing command (try --help)\n")
      return 2i32
    }
    let cmd_len: usize = cli_arg_bytes(1usize, cmd_b) as usize
    if arg_eq(cmd_b, cmd_len, "--help") || arg_eq(cmd_b, cmd_len, "-h") {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd_b, cmd_len, "selftest") {
      for i in 2usize..ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if !arg_eq(tmp, n, "--no-color") {
          stderr_str("error: unknown flag for selftest\n")
          return 2i32
        }
      }
      return run_selftest(color)
    }

    if arg_eq(cmd_b, cmd_len, "render-png") {
      if ac < 3usize {
        stderr_str("error: render-png requires <out.png>\n")
        return 2i32
      }
      let plen: usize = cli_arg_bytes(2usize, path_b) as usize
      for i in 3usize..ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if !arg_eq(tmp, n, "--no-color") {
          stderr_str("error: unknown flag for render-png\n")
          return 2i32
        }
      }
      return run_render_png(path_b, plen, color)
    }

    if arg_eq(cmd_b, cmd_len, "export-g2o") {
      if ac < 3usize {
        stderr_str("error: export-g2o requires <out.g2o>\n")
        return 2i32
      }
      let plen: usize = cli_arg_bytes(2usize, path_b) as usize
      let mut n_poses: usize = 64usize
      let mut n_loops: usize = 10usize
      let mut n_out: usize = 2usize
      let mut noise: f64 = 1.0f64
      let mut seed: u64 = 2026u64
      let mut i: usize = 3usize
      while i < ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, n, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, n, "--poses") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 4i64 || (iv[0usize] as usize) > MAX_POSES { stderr_str("error: invalid --poses\n"); return 1i32 }
          n_poses = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--loops") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 0i64 || iv[0usize] > 512i64 { stderr_str("error: invalid --loops\n"); return 1i32 }
          n_loops = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--outliers") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 0i64 || iv[0usize] > 64i64 { stderr_str("error: invalid --outliers\n"); return 1i32 }
          n_out = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--noise") {
          if !parse_f64_slice(val_b, 0usize, vn, fv) || fv[0usize] <= 0.0f64 { stderr_str("error: invalid --noise\n"); return 1i32 }
          noise = fv[0usize]
        } else if arg_eq(tmp, n, "--seed") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 0i64 { stderr_str("error: invalid --seed\n"); return 1i32 }
          seed = iv[0usize] as u64
        } else {
          stderr_str("error: unknown flag for export-g2o\n"); return 2i32
        }
        i = i + 2usize
      }
      region er {
        let mut gtr = alloc<f64>(n_poses * 9usize) in er
        let mut gtp = alloc<f64>(n_poses * 3usize) in er
        let mut rot = alloc<f64>(n_poses * 9usize) in er
        let mut pos = alloc<f64>(n_poses * 3usize) in er
        let mut eu = alloc<usize>(MAX_EDGES) in er
        let mut ev = alloc<usize>(MAX_EDGES) in er
        let mut ezr = alloc<f64>(MAX_EDGES * 9usize) in er
        let mut ezt = alloc<f64>(MAX_EDGES * 3usize) in er
        let mut einfo = alloc<f64>(MAX_EDGES * 36usize) in er
        let mut eloop = alloc<u8>(MAX_EDGES) in er
        let ne: usize = generate_3d_slam_graph(n_poses, n_loops, n_out, noise, seed, gtr, gtp, rot, pos, eu, ev, ezr, ezt, einfo, eloop)
        let mut gbuf = alloc<u8>(1048576usize) in er
        let glen: usize = format_g2o(n_poses, ne, rot, pos, eu, ev, ezr, ezt, einfo, gbuf)
        if write_file_all_bytes(path_b, plen, gbuf, glen) != OK {
          stderr_str("error: failed to write g2o file\n"); return 1i32
        }
        let dig: u64 = fnv1a_bytes(gbuf, glen)
        stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("phase_slam export-g2o")
        stdout_esc(color, "[0m")
        let mut ob = alloc<u8>(256usize) in er
        let mut op: usize = 0usize
        op = op + copy_str_to_buf(" poses=", ob, op); op = op + write_u64_dec(ob, op, n_poses as u64)
        op = op + copy_str_to_buf(" edges=", ob, op); op = op + write_u64_dec(ob, op, ne as u64)
        op = op + copy_str_to_buf(" bytes=", ob, op); op = op + write_u64_dec(ob, op, glen as u64)
        op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
        op = op + copy_str_to_buf("\n", ob, op)
        let _w: i64 = write_stdout_bytes(&ob[0usize..op])
        return 0i32
      }
    }

    if arg_eq(cmd_b, cmd_len, "optimize") {
      if ac < 3usize {
        stderr_str("error: optimize requires <in.g2o>\n")
        return 2i32
      }
      let plen: usize = cli_arg_bytes(2usize, path_b) as usize
      let mut max_iters: usize = 25usize
      let mut kernel: i32 = KERNEL_HUBER
      let mut kdelta: f64 = 2.0f64
      let mut chi2_thresh: f64 = 36.0f64
      let mut init_lam: f64 = 1.0e-3f64
      let mut i: usize = 3usize
      while i < ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, n, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, n, "--max-iters") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 1i64 || iv[0usize] > 500i64 { stderr_str("error: invalid --max-iters\n"); return 1i32 }
          max_iters = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--kernel") {
          kernel = parse_kernel_arg(val_b, vn)
          if kernel < 0i32 { stderr_str("error: invalid --kernel\n"); return 1i32 }
        } else if arg_eq(tmp, n, "--kernel-delta") {
          if !parse_f64_slice(val_b, 0usize, vn, fv) || fv[0usize] <= 0.0f64 { stderr_str("error: invalid --kernel-delta\n"); return 1i32 }
          kdelta = fv[0usize]
        } else if arg_eq(tmp, n, "--chi2-thresh") {
          if !parse_f64_slice(val_b, 0usize, vn, fv) || fv[0usize] < 0.0f64 { stderr_str("error: invalid --chi2-thresh\n"); return 1i32 }
          chi2_thresh = fv[0usize]
        } else if arg_eq(tmp, n, "--lambda") {
          if !parse_f64_slice(val_b, 0usize, vn, fv) || fv[0usize] <= 0.0f64 { stderr_str("error: invalid --lambda\n"); return 1i32 }
          init_lam = fv[0usize]
        } else {
          stderr_str("error: unknown flag for optimize\n"); return 2i32
        }
        i = i + 2usize
      }
      region or {
        let mut raw = alloc<u8>(MAX_G2O_BYTES) in or
        let mut rlen = alloc<usize>(1usize) in or
        let rrc: i32 = read_file_all_bytes(path_b, plen, raw, rlen)
        if rrc != OK { stderr_str("error: cannot read input g2o file\n"); return 1i32 }
        let mut rot = alloc<f64>(MAX_POSES * 9usize) in or
        let mut pos = alloc<f64>(MAX_POSES * 3usize) in or
        let mut eu = alloc<usize>(MAX_EDGES) in or
        let mut ev = alloc<usize>(MAX_EDGES) in or
        let mut ezr = alloc<f64>(MAX_EDGES * 9usize) in or
        let mut ezt = alloc<f64>(MAX_EDGES * 3usize) in or
        let mut einfo = alloc<f64>(MAX_EDGES * 36usize) in or
        let mut eloop = alloc<u8>(MAX_EDGES) in or
        let mut cnts = alloc<usize>(2usize) in or
        let prc: i32 = parse_g2o_strict(raw, rlen[0usize], rot, pos, eu, ev, ezr, ezt, einfo, eloop, cnts)
        if prc != OK {
          if prc == ERR_EMPTY { stderr_str("error: empty g2o file\n") }
          else if prc == ERR_NUL { stderr_str("error: NUL byte in g2o file\n") }
          else if prc == ERR_OOB { stderr_str("error: out-of-bounds vertex ID\n") }
          else if prc == ERR_SPD { stderr_str("error: non-positive-definite information matrix\n") }
          else if prc == ERR_NAN { stderr_str("error: NaN/Inf or invalid pose/covariance\n") }
          else { stderr_str("error: malformed g2o syntax\n") }
          return 1i32
        }
        let n_poses: usize = cnts[0usize]
        let n_edges: usize = cnts[1usize]
        if rot.len() < n_poses * 9usize || pos.len() < n_poses * 3usize || eu.len() < n_edges || ev.len() < n_edges || eloop.len() < n_edges {
          return 1i32
        }
        let mut stats = alloc<f64>(8usize) in or
        let mut ch = alloc<f64>(2usize) in or
        let mut ld = alloc<f64>(2usize) in or
        let mut lr = alloc<u8>(2usize) in or
        let t0: u64 = now_ns()
        let orc: i32 = optimize_pose_graph(n_poses, n_edges, rot, pos, eu, ev, ezr, ezt, einfo, eloop, max_iters, kernel, kdelta, chi2_thresh, init_lam, stats, ch, ld, lr)
        let t1: u64 = now_ns()
        if orc != OK {
          if orc == ERR_DISCONN { stderr_str("error: disconnected pose graph\n") }
          else if orc == ERR_SINGULAR { stderr_str("error: singular Hessian in LM solver\n") }
          else { stderr_str("error: pose-graph optimization failed\n") }
          return 1i32
        }
        let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
        let dig: u64 = trajectory_digest(n_poses, rot, pos)
        stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("phase_slam optimize")
        stdout_esc(color, "[0m")
        let mut ob = alloc<u8>(384usize) in or
        let mut op: usize = 0usize
        op = op + copy_str_to_buf(" poses=", ob, op); op = op + write_u64_dec(ob, op, n_poses as u64)
        op = op + copy_str_to_buf(" edges=", ob, op); op = op + write_u64_dec(ob, op, n_edges as u64)
        op = op + copy_str_to_buf(" loops=", ob, op); op = op + write_u64_dec(ob, op, stats[3usize] as u64)
        op = op + copy_str_to_buf(" rejected=", ob, op); op = op + write_u64_dec(ob, op, stats[4usize] as u64)
        op = op + copy_str_to_buf(" iters=", ob, op); op = op + write_u64_dec(ob, op, stats[2usize] as u64)
        op = op + copy_str_to_buf(" init_chi2=", ob, op); op = op + write_f64_fixed(ob, op, stats[0usize], 2usize)
        op = op + copy_str_to_buf(" final_chi2=", ob, op); op = op + write_f64_fixed(ob, op, stats[1usize], 4usize)
        op = op + copy_str_to_buf(" inner_ms=", ob, op); op = op + write_f64_fixed(ob, op, inner_ms, 3usize)
        op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
        op = op + copy_str_to_buf("\n", ob, op)
        let _w: i64 = write_stdout_bytes(&ob[0usize..op])
        return 0i32
      }
    }

    if arg_eq(cmd_b, cmd_len, "bench") {
      let mut n_graphs: usize = 180usize
      let mut n_poses: usize = 80usize
      let mut max_iters: usize = 25usize
      let mut kernel: i32 = KERNEL_HUBER
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, n, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, n, "--graphs") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 1i64 || iv[0usize] > 512i64 { stderr_str("error: invalid --graphs\n"); return 1i32 }
          n_graphs = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--poses") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 8i64 || (iv[0usize] as usize) > MAX_POSES { stderr_str("error: invalid --poses\n"); return 1i32 }
          n_poses = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--max-iters") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 1i64 || iv[0usize] > 200i64 { stderr_str("error: invalid --max-iters\n"); return 1i32 }
          max_iters = iv[0usize] as usize
        } else if arg_eq(tmp, n, "--kernel") {
          kernel = parse_kernel_arg(val_b, vn)
          if kernel < 0i32 { stderr_str("error: invalid --kernel\n"); return 1i32 }
        } else if arg_eq(tmp, n, "--jobs") {
          if !parse_i64_slice(val_b, 0usize, vn, iv) || iv[0usize] < 1i64 || iv[0usize] > 64i64 { stderr_str("error: invalid --jobs\n"); return 1i32 }
          jobs = iv[0usize] as usize
        } else {
          stderr_str("error: unknown flag for bench\n"); return 2i32
        }
        i = i + 2usize
      }
      return run_bench(n_graphs, n_poses, max_iters, kernel, jobs, color)
    }

    stderr_str("error: unknown command (try --help)\n")
    2i32
  }
}
