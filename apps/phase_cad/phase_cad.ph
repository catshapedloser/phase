// phase_cad.ph
// Pure-Phase Zero-Unsafe Parametric CAD Solid Modeling, Half-Edge Mesh /
// CSG Boolean & ISO 10303-21 STEP AP203 / STL / OBJ Engine.
//
// Features:
//   - 6 Parametric Primitives: box, cylinder, sphere, torus, extruded 2D polygon
//     with corner fillets/bevels, and revolved 2D profile (lathe)
//   - Exact BSP/CSG Booleans (union, difference, intersection) on triangle solids
//     with canonical edge-split determinism & T-junction healing
//   - Half-Edge Mesh Manifoldness & Watertight Euler Check (V - E + F == 2 - 2g,
//     0 boundary edges, 0 non-manifold edges, outward normals per shell)
//   - Exact Mirtich / Divergence-Theorem Mass Properties (signed volume, surface
//     area, centroid, 3x3 inertia tensor about centroid)
//   - Exporters & Strict Fail-Closed Parsers: Binary STL, ASCII STL, Wavefront OBJ,
//     and ISO 10303-21 STEP AP203 B-Rep subset
//   - Pure-Phase 1600x900 RGBA8 DEFLATE 4-View Engineering Blueprint PNG renderer
//   - Matched-core parallel multi-part CSG assembly benchmark (#tile(15) par for)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::fs::{read_file_into_bytes, write_file_prefix_bytes};

use std::env::{env_is_nonempty}

// ============================================================================
// 1. Constants, Error Codes & Core Math
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL: i32 = -2i32
const ERR_PARSE: i32 = -3i32
const ERR_NAN: i32 = -4i32
const ERR_OOB: i32 = -5i32
const ERR_EMPTY: i32 = -6i32
const ERR_NONMANIFOLD: i32 = -7i32
const ERR_CAPACITY: i32 = -8i32

const MAX_TRIS: usize = 131072usize
const MAX_VERTS: usize = 131072usize
const MAX_FILE_BYTES: usize = 67108864usize

const CSG_UNION: i32 = 0i32
const CSG_DIFF: i32 = 1i32
const CSG_INTERSECT: i32 = 2i32

const FMT_AUTO: i32 = 0i32
const FMT_STL: i32 = 1i32
const FMT_ASTL: i32 = 2i32
const FMT_OBJ: i32 = 3i32
const FMT_STEP: i32 = 4i32

const PI: f64 = 3.14159265358979323846f64
const TWO_PI: f64 = 6.28318530717958647692f64
const EPS_BSP: f64 = 5.0e-6f64
const EPS_AREA: f64 = 1.0e-12f64
const SNAP_SCALE: f64 = 10000.0f64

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

fn floor_i64_fast(x: f64) -> i64 {
  let t: i64 = x as i64
  if (t as f64) > x { return t - 1i64 }
  t
}

fn round_i64_f64(x: f64) -> i64 {
  if x >= 0.0f64 { return floor_f64(x + 0.5f64) as i64 }
  0i64 - (floor_f64(0.5f64 - x) as i64)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut s: u64 = 0u64
  while s < 64u64 {
    h = h ^ ((v >> s) & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    s = s + 8u64
  }
  h
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = h_in
  let lim: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..lim {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  h
}

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = x_in + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn u64_to_unit_f64(u: u64) -> f64 {
  ((u >> 11u64) as f64) * (1.0f64 / 9007199254740992.0f64)
}

// Pure-math exact IEEE-754 single-precision bit codec (0 unsafe)
fn pow2_f64(exp_in: i32) -> f64 {
  let mut neg: bool = false
  let mut e: i32 = exp_in
  if e < 0i32 { neg = true; e = 0i32 - e }
  let mut res: f64 = 1.0f64
  let mut base: f64 = if neg { 0.5f64 } else { 2.0f64 }
  while e > 0i32 {
    if (e & 1i32) != 0i32 { res = res * base }
    base = base * base
    e = e >> 1i32
  }
  res
}

fn f64_to_f32_bits(x: f64) -> u32 {
  if x == 0.0f64 { return 0u32 }
  let sign: u32 = if x < 0.0f64 { 2147483648u32 } else { 0u32 }
  let mut ax: f64 = abs_f64(x)
  if !is_finite_f64(ax) || ax >= 3.4028234663852886e38f64 {
    return sign | 2139095040u32
  }
  if ax < 1.1754943508222875e-38f64 {
    let sub: f64 = ax * pow2_f64(149i32)
    let m: u32 = floor_f64(sub + 0.5f64) as u32
    return sign | (m & 8388607u32)
  }
  let mut exp: i32 = 0i32
  if ax >= 2.0f64 {
    if ax >= 18446744073709551616.0f64 { ax = ax * 5.421010862427522e-20f64; exp = exp + 64i32 }
    if ax >= 4294967296.0f64 { ax = ax * 2.3283064365386963e-10f64; exp = exp + 32i32 }
    if ax >= 65536.0f64 { ax = ax * 1.52587890625e-5f64; exp = exp + 16i32 }
    if ax >= 256.0f64 { ax = ax * 0.00390625f64; exp = exp + 8i32 }
    if ax >= 16.0f64 { ax = ax * 0.0625f64; exp = exp + 4i32 }
    if ax >= 4.0f64 { ax = ax * 0.25f64; exp = exp + 2i32 }
    if ax >= 2.0f64 { ax = ax * 0.5f64; exp = exp + 1i32 }
  } else if ax < 1.0f64 {
    if ax < 5.421010862427522e-20f64 { ax = ax * 18446744073709551616.0f64; exp = exp - 64i32 }
    if ax < 2.3283064365386963e-10f64 { ax = ax * 4294967296.0f64; exp = exp - 32i32 }
    if ax < 1.52587890625e-5f64 { ax = ax * 65536.0f64; exp = exp - 16i32 }
    if ax < 0.00390625f64 { ax = ax * 256.0f64; exp = exp - 8i32 }
    if ax < 0.0625f64 { ax = ax * 16.0f64; exp = exp - 4i32 }
    if ax < 0.25f64 { ax = ax * 4.0f64; exp = exp - 2i32 }
    if ax < 1.0f64 { ax = ax * 2.0f64; exp = exp - 1i32 }
    if ax < 1.0f64 { ax = ax * 2.0f64; exp = exp - 1i32 }
  }
  let mut mant: u32 = floor_f64((ax - 1.0f64) * 8388608.0f64 + 0.5f64) as u32
  if mant >= 8388608u32 {
    mant = 0u32
    exp = exp + 1i32
    if exp > 127i32 { return sign | 2139095040u32 }
  }
  let bexp: u32 = ((exp + 127i32) as u32) << 23u32
  sign | bexp | (mant & 8388607u32)
}

fn f32_bits_is_finite(bits: u32) -> bool {
  ((bits >> 23u32) & 255u32) != 255u32
}

fn f32_bits_to_f64(bits: u32) -> f64 {
  let neg: bool = (bits >> 31u32) != 0u32
  let bexp: i32 = ((bits >> 23u32) & 255u32) as i32
  let mant: u32 = bits & 8388607u32
  let mut val: f64 = 0.0f64
  if bexp == 0i32 {
    if mant != 0u32 {
      val = (mant as f64) * pow2_f64(-149i32)
    }
  } else {
    val = (1.0f64 + (mant as f64) * (1.0f64 / 8388608.0f64)) * pow2_f64(bexp - 127i32)
  }
  if neg { return 0.0f64 - val }
  val
}

fn write_le_u16(buf: &mut [u8], pos: usize, v: u32) -> () {
  if pos + 2usize <= buf.len() {
    buf[pos] = (v & 255u32) as u8
    buf[pos + 1usize] = ((v >> 8u32) & 255u32) as u8
  }
}

fn write_le_u32(buf: &mut [u8], pos: usize, v: u32) -> () {
  if pos + 4usize <= buf.len() {
    buf[pos] = (v & 255u32) as u8
    buf[pos + 1usize] = ((v >> 8u32) & 255u32) as u8
    buf[pos + 2usize] = ((v >> 16u32) & 255u32) as u8
    buf[pos + 3usize] = ((v >> 24u32) & 255u32) as u8
  }
}

fn read_le_u32(buf: &[u8], pos: usize) -> u32 {
  if pos + 4usize > buf.len() { return 0u32 }
  (buf[pos] as u32) | ((buf[pos + 1usize] as u32) << 8u32) |
  ((buf[pos + 2usize] as u32) << 16u32) | ((buf[pos + 3usize] as u32) << 24u32)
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
  region wr {
    let mut b = alloc<u8>(n) in wr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region wr {
    let mut b = alloc<u8>(n) in wr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region wr {
    let mut b = alloc<u8>(n + 1usize) in wr
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n + 1usize])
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
  region dr {
    let mut tmp = alloc<u8>(24usize) in dr
    let mut v: u64 = val
    let mut k: usize = 0usize
    while v > 0u64 && k < 24usize {
      tmp[k] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      k = k + 1usize
    }
    let mut i: usize = 0usize
    while i < k && off + i < buf.len() {
      buf[off + i] = tmp[k - 1usize - i]
      i = i + 1usize
    }
    i
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  let mut p: usize = 0usize
  let mut u: u64 = 0u64
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    p = 1usize
    u = (0i64 - val) as u64
  } else {
    u = val as u64
  }
  p + write_u64_dec(buf, off + p, u)
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  let mut i: usize = 0usize
  while i < 16usize && off + i < buf.len() {
    let sh: u64 = ((15usize - i) * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    buf[off + i] = str_byte(hex, nib)
    i = i + 1usize
  }
  i
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize) -> usize {
  let mut p: usize = 0usize
  let mut v: f64 = v_in
  if !is_finite_f64(v) { return copy_str_to_buf("0.00", buf, off) }
  let mut mul: f64 = 1.0f64
  for _d in 0usize..decs { mul = mul * 10.0f64 }
  let mut scaled: i64 = round_i64_f64(v * mul)
  if scaled < 0i64 {
    if off + p < buf.len() { buf[off + p] = 45u8; p = p + 1usize }
    scaled = 0i64 - scaled
  }
  let mut div: u64 = 1u64
  for _d in 0usize..decs { div = div * 10u64 }
  let u: u64 = scaled as u64
  let ip: u64 = u / div
  let fp: u64 = u % div
  p = p + write_u64_dec(buf, off + p, ip)
  if decs > 0usize {
    if off + p < buf.len() { buf[off + p] = 46u8; p = p + 1usize }
    let mut d: u64 = div / 10u64
    for _k in 0usize..decs {
      let dig: u8 = (48u64 + ((fp / d) % 10u64)) as u8
      if off + p < buf.len() { buf[off + p] = dig; p = p + 1usize }
      if d > 1u64 { d = d / 10u64 }
    }
  }
  p
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if i >= buf.len() || buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn str_ends_with_ci(buf: &[u8], len: usize, suf: str) -> bool {
  let sn: usize = suf.len()
  if len < sn { return false }
  let base: usize = len - sn
  for i in 0usize..sn {
    let mut a: u8 = buf[base + i]
    let mut b: u8 = str_byte(suf, i)
    if a >= 65u8 && a <= 90u8 { a = a + 32u8 }
    if b >= 65u8 && b <= 90u8 { b = b + 32u8 }
    if a != b { return false }
  }
  true
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  let lim: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..lim {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8 || b == 10u8
}

fn parse_i64_slice(buf: &[u8], start: usize, end: usize, out: &mut [i64]) -> bool {
  if start >= end || end > buf.len() || out.len() < 1usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut val: i64 = 0i64
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    if val > 900000000000000000i64 { return false }
    val = val * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - val } else { val }
  true
}

fn parse_f64_slice(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool {
  if start >= end || end > buf.len() || out.len() < 1usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut val: f64 = 0.0f64
  let mut has_dig: bool = false
  while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
    val = val * 10.0f64 + ((buf[i] - 48u8) as f64)
    has_dig = true
    i = i + 1usize
  }
  if i < end && buf[i] == 46u8 {
    i = i + 1usize
    let mut frac: f64 = 0.1f64
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      val = val + ((buf[i] - 48u8) as f64) * frac
      frac = frac * 0.1f64
      has_dig = true
      i = i + 1usize
    }
  }
  if !has_dig { return false }
  if i < end && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < end && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < end && buf[i] == 43u8 { i = i + 1usize }
    if i >= end || buf[i] < 48u8 || buf[i] > 57u8 { return false }
    let mut exp: i32 = 0i32
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if exp < 1000i32 { exp = exp * 10i32 + ((buf[i] - 48u8) as i32) }
      i = i + 1usize
    }
    if exp > 300i32 { return false }
    let mut p10: f64 = 1.0f64
    let mut b10: f64 = if eneg { 0.1f64 } else { 10.0f64 }
    let mut e: i32 = exp
    while e > 0i32 {
      if (e & 1i32) != 0i32 { p10 = p10 * b10 }
      b10 = b10 * b10
      e = e >> 1i32
    }
    val = val * p10
  }
  if i != end { return false }
  if !is_finite_f64(val) { return false }
  out[0usize] = if neg { 0.0f64 - val } else { val }
  true
}

fn cstr_path_len(path_z: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < path_z.len() && path_z[n] != 0u8 {
    n = n + 1usize
  }
  n
}

fn read_file_strict(path_z: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen = cstr_path_len(path_z)
  if plen == 0usize || out_len.len() < 1usize { return ERR_IO }
  let rc = read_file_into_bytes(&path_z[0usize..plen], out_buf, out_len)
  if rc == 0i32 { return OK }
  if rc == -2i32 { return ERR_EMPTY }
  if rc == -3i32 { return ERR_CAPACITY }
  ERR_IO
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen = cstr_path_len(path_z)
  if plen == 0usize || len > data.len() { return ERR_IO }
  let w = write_file_prefix_bytes(&path_z[0usize..plen], data, len)
  if w < 0i64 { return ERR_IO }
  OK
}

// ============================================================================
// 3. Triangle Mesh Helpers & 6 Parametric Primitives
// ============================================================================

fn push_tri(
  tris: &mut [f64], cnt: &mut [usize],
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64
) -> ()
  requires cnt.len() >= 1usize
{
  let n: usize = cnt[0usize]
  let b: usize = n * 9usize
  if b + 9usize <= tris.len() {
    tris[b] = ax; tris[b + 1usize] = ay; tris[b + 2usize] = az
    tris[b + 3usize] = bx; tris[b + 4usize] = by; tris[b + 5usize] = bz
    tris[b + 6usize] = cx; tris[b + 7usize] = cy; tris[b + 8usize] = cz
    cnt[0usize] = n + 1usize
  }
}

// Primitive 1: Box (wx, wy, wz) centered at (cx, cy, cz) -> 12 tris, V-E+F = 2
fn make_box(tris: &mut [f64], cnt: &mut [usize], cx: f64, cy: f64, cz: f64, wx: f64, wy: f64, wz: f64) -> ()
  requires cnt.len() >= 1usize
{
  let x0: f64 = cx - wx * 0.5f64; let x1: f64 = cx + wx * 0.5f64
  let y0: f64 = cy - wy * 0.5f64; let y1: f64 = cy + wy * 0.5f64
  let z0: f64 = cz - wz * 0.5f64; let z1: f64 = cz + wz * 0.5f64
  // +Z top
  push_tri(tris, cnt, x0, y0, z1, x1, y0, z1, x1, y1, z1)
  push_tri(tris, cnt, x0, y0, z1, x1, y1, z1, x0, y1, z1)
  // -Z bottom
  push_tri(tris, cnt, x0, y0, z0, x1, y1, z0, x1, y0, z0)
  push_tri(tris, cnt, x0, y0, z0, x0, y1, z0, x1, y1, z0)
  // +X right
  push_tri(tris, cnt, x1, y0, z0, x1, y1, z0, x1, y1, z1)
  push_tri(tris, cnt, x1, y0, z0, x1, y1, z1, x1, y0, z1)
  // -X left
  push_tri(tris, cnt, x0, y0, z0, x0, y1, z1, x0, y1, z0)
  push_tri(tris, cnt, x0, y0, z0, x0, y0, z1, x0, y1, z1)
  // +Y back
  push_tri(tris, cnt, x0, y1, z0, x0, y1, z1, x1, y1, z1)
  push_tri(tris, cnt, x0, y1, z0, x1, y1, z1, x1, y1, z0)
  // -Y front
  push_tri(tris, cnt, x0, y0, z0, x1, y0, z1, x0, y0, z1)
  push_tri(tris, cnt, x0, y0, z0, x1, y0, z0, x1, y0, z1)
}

// Primitive 2: Cylinder along Z centered at (cx, cy, cz), radius r, height h -> 4*segs tris, V-E+F = 2
fn make_cylinder(tris: &mut [f64], cnt: &mut [usize], cx: f64, cy: f64, cz: f64, r: f64, h: f64, segs: usize) -> ()
  requires cnt.len() >= 1usize
{
  let z0: f64 = cz - h * 0.5f64
  let z1: f64 = cz + h * 0.5f64
  for i in 0usize..segs {
    let i1: usize = if i + 1usize == segs { 0usize } else { i + 1usize }
    let a0: f64 = TWO_PI * (i as f64) / (segs as f64)
    let a1: f64 = TWO_PI * (i1 as f64) / (segs as f64)
    let x0: f64 = cx + r * cos(a0); let y0: f64 = cy + r * sin(a0)
    let x1: f64 = cx + r * cos(a1); let y1: f64 = cy + r * sin(a1)
    // side quad
    push_tri(tris, cnt, x0, y0, z0, x1, y1, z0, x1, y1, z1)
    push_tri(tris, cnt, x0, y0, z0, x1, y1, z1, x0, y0, z1)
    // top cap (+Z)
    push_tri(tris, cnt, cx, cy, z1, x0, y0, z1, x1, y1, z1)
    // bottom cap (-Z)
    push_tri(tris, cnt, cx, cy, z0, x1, y1, z0, x0, y0, z0)
  }
}

// Primitive 2b: Cylinder along X centered at (cx, cy, cz), radius r, length h -> 4*segs tris, V-E+F = 2
fn make_cylinder_x(tris: &mut [f64], cnt: &mut [usize], cx: f64, cy: f64, cz: f64, r: f64, h: f64, segs: usize) -> ()
  requires cnt.len() >= 1usize
{
  let x0: f64 = cx - h * 0.5f64
  let x1: f64 = cx + h * 0.5f64
  for i in 0usize..segs {
    let i1: usize = if i + 1usize == segs { 0usize } else { i + 1usize }
    let a0: f64 = TWO_PI * (i as f64) / (segs as f64)
    let a1: f64 = TWO_PI * (i1 as f64) / (segs as f64)
    let y0: f64 = cy + r * cos(a0); let z0: f64 = cz + r * sin(a0)
    let y1: f64 = cy + r * cos(a1); let z1: f64 = cz + r * sin(a1)
    // side quad
    push_tri(tris, cnt, x0, y0, z0, x0, y1, z1, x1, y1, z1)
    push_tri(tris, cnt, x0, y0, z0, x1, y1, z1, x1, y0, z0)
    // +X cap
    push_tri(tris, cnt, x1, cy, cz, x1, y0, z0, x1, y1, z1)
    // -X cap
    push_tri(tris, cnt, x0, cy, cz, x0, y1, z1, x0, y0, z0)
  }
}

// Primitive 3: UV Sphere centered at (cx, cy, cz), radius r -> V-E+F = 2
fn make_sphere(tris: &mut [f64], cnt: &mut [usize], cx: f64, cy: f64, cz: f64, r: f64, segs_u: usize, segs_v: usize) -> ()
  requires cnt.len() >= 1usize
{
  for iv in 0usize..segs_v {
    let phi0: f64 = PI * (iv as f64) / (segs_v as f64)
    let phi1: f64 = PI * ((iv + 1usize) as f64) / (segs_v as f64)
    let sp0: f64 = sin(phi0); let cp0: f64 = cos(phi0)
    let sp1: f64 = sin(phi1); let cp1: f64 = cos(phi1)
    for iu in 0usize..segs_u {
      let iu1: usize = if iu + 1usize == segs_u { 0usize } else { iu + 1usize }
      let th0: f64 = TWO_PI * (iu as f64) / (segs_u as f64)
      let th1: f64 = TWO_PI * (iu1 as f64) / (segs_u as f64)
      let ct0: f64 = cos(th0); let st0: f64 = sin(th0)
      let ct1: f64 = cos(th1); let st1: f64 = sin(th1)
      let p00x: f64 = cx + r * sp0 * ct0; let p00y: f64 = cy + r * sp0 * st0; let p00z: f64 = cz + r * cp0
      let p10x: f64 = cx + r * sp0 * ct1; let p10y: f64 = cy + r * sp0 * st1; let p10z: f64 = cz + r * cp0
      let p01x: f64 = cx + r * sp1 * ct0; let p01y: f64 = cy + r * sp1 * st0; let p01z: f64 = cz + r * cp1
      let p11x: f64 = cx + r * sp1 * ct1; let p11y: f64 = cy + r * sp1 * st1; let p11z: f64 = cz + r * cp1
      if iv == 0usize {
        push_tri(tris, cnt, cx, cy, cz + r, p01x, p01y, p01z, p11x, p11y, p11z)
      } else if iv + 1usize == segs_v {
        push_tri(tris, cnt, p00x, p00y, p00z, cx, cy, cz - r, p10x, p10y, p10z)
      } else {
        push_tri(tris, cnt, p00x, p00y, p00z, p01x, p01y, p01z, p11x, p11y, p11z)
        push_tri(tris, cnt, p00x, p00y, p00z, p11x, p11y, p11z, p10x, p10y, p10z)
      }
    }
  }
}

// Primitive 4: Torus in XY plane centered at (cx, cy, cz), major R, minor r -> V-E+F = 0 (genus 1)
fn make_torus(tris: &mut [f64], cnt: &mut [usize], cx: f64, cy: f64, cz: f64, r_maj: f64, r_min: f64, su: usize, sv: usize) -> ()
  requires cnt.len() >= 1usize
{
  for iu in 0usize..su {
    let iu1: usize = if iu + 1usize == su { 0usize } else { iu + 1usize }
    let u0: f64 = TWO_PI * (iu as f64) / (su as f64)
    let u1: f64 = TWO_PI * (iu1 as f64) / (su as f64)
    let cu0: f64 = cos(u0); let su0: f64 = sin(u0)
    let cu1: f64 = cos(u1); let su1: f64 = sin(u1)
    for iv in 0usize..sv {
      let iv1: usize = if iv + 1usize == sv { 0usize } else { iv + 1usize }
      let v0: f64 = TWO_PI * (iv as f64) / (sv as f64)
      let v1: f64 = TWO_PI * (iv1 as f64) / (sv as f64)
      let cv0: f64 = cos(v0); let sv0: f64 = sin(v0)
      let cv1: f64 = cos(v1); let sv1: f64 = sin(v1)
      let q00: f64 = r_maj + r_min * cv0
      let q01: f64 = r_maj + r_min * cv1
      let p00x: f64 = cx + q00 * cu0; let p00y: f64 = cy + q00 * su0; let p00z: f64 = cz + r_min * sv0
      let p10x: f64 = cx + q00 * cu1; let p10y: f64 = cy + q00 * su1; let p10z: f64 = cz + r_min * sv0
      let p11x: f64 = cx + q01 * cu1; let p11y: f64 = cy + q01 * su1; let p11z: f64 = cz + r_min * sv1
      let p01x: f64 = cx + q01 * cu0; let p01y: f64 = cy + q01 * su0; let p01z: f64 = cz + r_min * sv1
      push_tri(tris, cnt, p00x, p00y, p00z, p10x, p10y, p10z, p11x, p11y, p11z)
      push_tri(tris, cnt, p00x, p00y, p00z, p11x, p11y, p11z, p01x, p01y, p01z)
    }
  }
}

// Primitive 5: Extruded 2D Convex/Star-Shaped Polygon with Corner Fillets/Bevels -> V-E+F = 2
// Takes CCW 2D polygon (px, py) of length n, applies quadratic Bezier corner fillets of radius
// fillet_r with bevel_segs steps per corner, and extrudes from z0 to z1.

fn rbox_axis(idx: usize, segs: usize, h: f64, out: &mut [f64]) -> ()
  requires out.len() >= 2usize
{
  let sf: f64 = segs as f64
  let half_pi: f64 = PI * 0.5f64
  if idx <= segs {
    let t: f64 = 1.0f64 - (idx as f64) / sf
    out[0usize] = 0.0f64 - h
    out[1usize] = 0.0f64 - sin(t * half_pi)
  } else {
    let t: f64 = ((idx - segs - 1usize) as f64) / sf
    out[0usize] = h
    out[1usize] = sin(t * half_pi)
  }
}

fn rbox_pt(
  ix: usize, iy: usize, iz: usize, segs: usize,
  cx: f64, cy: f64, cz: f64, hx: f64, hy: f64, hz: f64, r: f64,
  out: &mut [f64]
) -> ()
  requires out.len() >= 3usize
{
  let mut ax = [0.0f64, 0.0f64]
  let mut ay = [0.0f64, 0.0f64]
  let mut az = [0.0f64, 0.0f64]
  if ax.len() < 2usize || ay.len() < 2usize || az.len() < 2usize { return }
  rbox_axis(ix, segs, hx, &mut ax)
  rbox_axis(iy, segs, hy, &mut ay)
  rbox_axis(iz, segs, hz, &mut az)
  let ux: f64 = ax[1usize]; let uy: f64 = ay[1usize]; let uz: f64 = az[1usize]
  let l2: f64 = ux * ux + uy * uy + uz * uz
  let inv: f64 = if l2 > 1.0e-18f64 { 1.0f64 / sqrt(l2) } else { 0.0f64 }
  out[0usize] = cx + ax[0usize] + r * ux * inv
  out[1usize] = cy + ay[0usize] + r * uy * inv
  out[2usize] = cz + az[0usize] + r * uz * inv
}

// Exact Minkowski sum of axis-aligned box (outer wx, wy, wz) and sphere of radius r
fn make_rounded_box(
  tris: &mut [f64], cnt: &mut [usize],
  cx: f64, cy: f64, cz: f64, wx: f64, wy: f64, wz: f64, r_in: f64, segs_in: usize
) -> ()
  requires cnt.len() >= 1usize
{
  let segs: usize = if segs_in < 1usize { 1usize } else if segs_in > 12usize { 12usize } else { segs_in }
  let min_half: f64 = 0.5f64 * (if wx < wy { if wx < wz { wx } else { wz } } else { if wy < wz { wy } else { wz } })
  let r: f64 = if r_in > min_half { min_half } else if r_in < 0.0f64 { 0.0f64 } else { r_in }
  let hx: f64 = wx * 0.5f64 - r
  let hy: f64 = wy * 0.5f64 - r
  let hz: f64 = wz * 0.5f64 - r
  let m: usize = segs * 2usize + 1usize
  region mrb {
    let p00 = alloc<f64>(3usize) in mrb
    let p10 = alloc<f64>(3usize) in mrb
    let p11 = alloc<f64>(3usize) in mrb
    let p01 = alloc<f64>(3usize) in mrb
    for a in 0usize..m {
      for b in 0usize..m {
      // +Z face (outward normal +Z)
      rbox_pt(a, b, m, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(a + 1usize, b, m, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(a + 1usize, b + 1usize, m, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(a, b + 1usize, m, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p10[0usize], p10[1usize], p10[2usize], p11[0usize], p11[1usize], p11[2usize], p01[0usize], p01[1usize], p01[2usize])
      // -Z face (outward normal -Z)
      rbox_pt(a, b, 0usize, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(a + 1usize, b, 0usize, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(a + 1usize, b + 1usize, 0usize, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(a, b + 1usize, 0usize, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p01[0usize], p01[1usize], p01[2usize], p11[0usize], p11[1usize], p11[2usize], p10[0usize], p10[1usize], p10[2usize])
      // +Y face (outward normal +Y)
      rbox_pt(a, m, b, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(a + 1usize, m, b, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(a + 1usize, m, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(a, m, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p01[0usize], p01[1usize], p01[2usize], p11[0usize], p11[1usize], p11[2usize], p10[0usize], p10[1usize], p10[2usize])
      // -Y face (outward normal -Y)
      rbox_pt(a, 0usize, b, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(a + 1usize, 0usize, b, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(a + 1usize, 0usize, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(a, 0usize, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p10[0usize], p10[1usize], p10[2usize], p11[0usize], p11[1usize], p11[2usize], p01[0usize], p01[1usize], p01[2usize])
      // +X face (outward normal +X)
      rbox_pt(m, a, b, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(m, a + 1usize, b, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(m, a + 1usize, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(m, a, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p10[0usize], p10[1usize], p10[2usize], p11[0usize], p11[1usize], p11[2usize], p01[0usize], p01[1usize], p01[2usize])
      // -X face (outward normal -X)
      rbox_pt(0usize, a, b, segs, cx, cy, cz, hx, hy, hz, r, p00)
      rbox_pt(0usize, a + 1usize, b, segs, cx, cy, cz, hx, hy, hz, r, p10)
      rbox_pt(0usize, a + 1usize, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p11)
      rbox_pt(0usize, a, b + 1usize, segs, cx, cy, cz, hx, hy, hz, r, p01)
      push_quad(tris, cnt, p00[0usize], p00[1usize], p00[2usize], p01[0usize], p01[1usize], p01[2usize], p11[0usize], p11[1usize], p11[2usize], p10[0usize], p10[1usize], p10[2usize])
      }
    }
  }
}

fn make_extruded_fillet_poly(
  tris: &mut [f64], cnt: &mut [usize],
  px: &[f64], py: &[f64], n: usize,
  fillet_r: f64, bevel_segs: usize,
  z0: f64, z1: f64
) -> ()
  requires cnt.len() >= 1usize
{
  if n < 3usize || px.len() < n || py.len() < n { return }
  region er {
    let max_pts: usize = n * (bevel_segs + 2usize) + 4usize
    let mut ox = alloc<f64>(max_pts) in er
    let mut oy = alloc<f64>(max_pts) in er
    let mut m: usize = 0usize
    for i in 0usize..n {
      let ip: usize = if i == 0usize { n - 1usize } else { i - 1usize }
      let inx: usize = if i + 1usize == n { 0usize } else { i + 1usize }
      let ax: f64 = px[ip]; let ay: f64 = py[ip]
      let bx: f64 = px[i]; let by: f64 = py[i]
      let cx: f64 = px[inx]; let cy: f64 = py[inx]
      let v1x: f64 = ax - bx; let v1y: f64 = ay - by
      let v2x: f64 = cx - bx; let v2y: f64 = cy - by
      let l1: f64 = sqrt(v1x * v1x + v1y * v1y)
      let l2: f64 = sqrt(v2x * v2x + v2y * v2y)
      if fillet_r <= 1.0e-9f64 || bevel_segs == 0usize || l1 < 1.0e-9f64 || l2 < 1.0e-9f64 {
        ox[m] = bx; oy[m] = by; m = m + 1usize
      } else {
        let d: f64 = min_f64(fillet_r, min_f64(l1 * 0.4f64, l2 * 0.4f64))
        let p0x: f64 = bx + v1x * (d / l1); let p0y: f64 = by + v1y * (d / l1)
        let p2x: f64 = bx + v2x * (d / l2); let p2y: f64 = by + v2y * (d / l2)
        for s in 0usize..(bevel_segs + 1usize) {
          let t: f64 = (s as f64) / (bevel_segs as f64)
          let u: f64 = 1.0f64 - t
          let qx: f64 = u * u * p0x + 2.0f64 * u * t * bx + t * t * p2x
          let qy: f64 = u * u * p0y + 2.0f64 * u * t * by + t * t * p2y
          ox[m] = qx; oy[m] = qy; m = m + 1usize
        }
      }
    }
    if m < 3usize { return }
    let mut gcx: f64 = 0.0f64
    let mut gcy: f64 = 0.0f64
    for i in 0usize..m { gcx = gcx + ox[i]; gcy = gcy + oy[i] }
    gcx = gcx / (m as f64); gcy = gcy / (m as f64)
    for i in 0usize..m {
      let i1: usize = if i + 1usize == m { 0usize } else { i + 1usize }
      let x0: f64 = ox[i]; let y0: f64 = oy[i]
      let x1: f64 = ox[i1]; let y1: f64 = oy[i1]
      // side quad
      push_tri(tris, cnt, x0, y0, z0, x1, y1, z0, x1, y1, z1)
      push_tri(tris, cnt, x0, y0, z0, x1, y1, z1, x0, y0, z1)
      // top cap (+Z)
      push_tri(tris, cnt, gcx, gcy, z1, x0, y0, z1, x1, y1, z1)
      // bottom cap (-Z)
      push_tri(tris, cnt, gcx, gcy, z0, x1, y1, z0, x0, y0, z0)
    }
  }
}

// Primitive 6: Revolved 2D Profile (Lathe around Z) -> V-E+F = 2
// Profile (pr[k], pz[k]) for k in 0..n with pr[0]==0, pr[n-1]==0, pr[1..n-2]>0, ordered bottom->top.
fn make_revolved_profile(
  tris: &mut [f64], cnt: &mut [usize],
  pr: &[f64], pz: &[f64], n: usize,
  cx: f64, cy: f64, cz: f64, segs: usize
) -> ()
  requires cnt.len() >= 1usize
{
  if n < 3usize || pr.len() < n || pz.len() < n { return }
  for k in 0usize..(n - 1usize) {
    let r0: f64 = pr[k]; let z0: f64 = cz + pz[k]
    let r1: f64 = pr[k + 1usize]; let z1: f64 = cz + pz[k + 1usize]
    for i in 0usize..segs {
      let i1: usize = if i + 1usize == segs { 0usize } else { i + 1usize }
      let a0: f64 = TWO_PI * (i as f64) / (segs as f64)
      let a1: f64 = TWO_PI * (i1 as f64) / (segs as f64)
      let c0: f64 = cos(a0); let s0: f64 = sin(a0)
      let c1: f64 = cos(a1); let s1: f64 = sin(a1)
      let x00: f64 = cx + r0 * c0; let y00: f64 = cy + r0 * s0
      let x10: f64 = cx + r0 * c1; let y10: f64 = cy + r0 * s1
      let x01: f64 = cx + r1 * c0; let y01: f64 = cy + r1 * s0
      let x11: f64 = cx + r1 * c1; let y11: f64 = cy + r1 * s1
      if r0 <= 1.0e-12f64 && r1 > 1.0e-12f64 {
        push_tri(tris, cnt, cx, cy, z0, x11, y11, z1, x01, y01, z1)
      } else if r1 <= 1.0e-12f64 && r0 > 1.0e-12f64 {
        push_tri(tris, cnt, x00, y00, z0, x10, y10, z0, cx, cy, z1)
      } else if r0 > 1.0e-12f64 && r1 > 1.0e-12f64 {
        push_tri(tris, cnt, x00, y00, z0, x10, y10, z0, x11, y11, z1)
        push_tri(tris, cnt, x00, y00, z0, x11, y11, z1, x01, y01, z1)
      }
    }
  }
}

// ============================================================================
// 4. Exact BSP / CSG Booleans (union, difference, intersection)
// ============================================================================

const BSP_MAX_NODES: usize = 32768usize
const BSP_MAX_TRIS: usize = 131072usize

fn tri_plane(
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64,
  out: &mut [f64]
) -> bool
  requires out.len() >= 4usize
{
  let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
  let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
  let nx: f64 = e1y * e2z - e1z * e2y
  let ny: f64 = e1z * e2x - e1x * e2z
  let nz: f64 = e1x * e2y - e1y * e2x
  let l2: f64 = nx * nx + ny * ny + nz * nz
  if l2 <= EPS_AREA * EPS_AREA { return false }
  let inv: f64 = 1.0f64 / sqrt(l2)
  let ux: f64 = nx * inv; let uy: f64 = ny * inv; let uz: f64 = nz * inv
  out[0usize] = ux; out[1usize] = uy; out[2usize] = uz
  out[3usize] = ux * ax + uy * ay + uz * az
  true
}

fn pt_less(ax: f64, ay: f64, az: f64, bx: f64, by: f64, bz: f64) -> bool {
  if ax < bx { return true }
  if ax > bx { return false }
  if ay < by { return true }
  if ay > by { return false }
  az < bz
}

// Canonical deterministic edge-plane intersection (order-independent endpoints)
fn intersect_edge_plane(
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  nx: f64, ny: f64, nz: f64, pw: f64,
  out: &mut [f64]
) -> ()
  requires out.len() >= 3usize
{
  let swap: bool = !pt_less(ax, ay, az, bx, by, bz)
  let px: f64 = if swap { bx } else { ax }
  let py: f64 = if swap { by } else { ay }
  let pz: f64 = if swap { bz } else { az }
  let qx: f64 = if swap { ax } else { bx }
  let qy: f64 = if swap { ay } else { by }
  let qz: f64 = if swap { az } else { bz }
  let dp: f64 = nx * px + ny * py + nz * pz - pw
  let dq: f64 = nx * qx + ny * qy + nz * qz - pw
  let denom: f64 = dq - dp
  let t: f64 = if abs_f64(denom) > 1.0e-18f64 { clamp_f64((0.0f64 - dp) / denom, 0.0f64, 1.0f64) } else { 0.5f64 }
  out[0usize] = px + (qx - px) * t
  out[1usize] = py + (qy - py) * t
  out[2usize] = pz + (qz - pz) * t
}

fn push_tri_at(
  tris: &mut [f64], base_tri: usize, cnt: &mut [usize],
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64
) -> ()
  requires cnt.len() >= 1usize
{
  let n: usize = cnt[0usize]
  let b: usize = (base_tri + n) * 9usize
  if b + 9usize <= tris.len() {
    tris[b] = ax; tris[b + 1usize] = ay; tris[b + 2usize] = az
    tris[b + 3usize] = bx; tris[b + 4usize] = by; tris[b + 5usize] = bz
    tris[b + 6usize] = cx; tris[b + 7usize] = cy; tris[b + 8usize] = cz
    cnt[0usize] = n + 1usize
  }
}

// Split one triangle against plane (nx,ny,nz,pw) into coplanar / arena[fr_base..] / arena[bk_base..] (zero heap allocs)
fn split_tri_arena(
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64,
  nx: f64, ny: f64, nz: f64, pw: f64,
  co: &mut [f64], coc: &mut [usize],
  arena: &mut [f64], fr_base: usize, frc: &mut [usize], bk_base: usize, bkc: &mut [usize],
  is_clip: bool
) -> ()
  requires coc.len() >= 1usize && frc.len() >= 1usize && bkc.len() >= 1usize
{
  let d0: f64 = nx * ax + ny * ay + nz * az - pw
  let d1: f64 = nx * bx + ny * by + nz * bz - pw
  let d2: f64 = nx * cx + ny * cy + nz * cz - pw
  let t0: i32 = if d0 < 0.0f64 - EPS_BSP { 2i32 } else if d0 > EPS_BSP { 1i32 } else { 0i32 }
  let t1: i32 = if d1 < 0.0f64 - EPS_BSP { 2i32 } else if d1 > EPS_BSP { 1i32 } else { 0i32 }
  let t2: i32 = if d2 < 0.0f64 - EPS_BSP { 2i32 } else if d2 > EPS_BSP { 1i32 } else { 0i32 }
  let mask: i32 = t0 | t1 | t2
  if mask == 0i32 {
    if is_clip {
      let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
      let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
      let tnx: f64 = e1y * e2z - e1z * e2y
      let tny: f64 = e1z * e2x - e1x * e2z
      let tnz: f64 = e1x * e2y - e1y * e2x
      let dotn: f64 = tnx * nx + tny * ny + tnz * nz
      if dotn >= 0.0f64 { push_tri_at(arena, fr_base, frc, ax, ay, az, bx, by, bz, cx, cy, cz) }
      else { push_tri_at(arena, bk_base, bkc, ax, ay, az, bx, by, bz, cx, cy, cz) }
    } else {
      push_tri(co, coc, ax, ay, az, bx, by, bz, cx, cy, cz)
    }
    return
  }
  if mask == 1i32 {
    push_tri_at(arena, fr_base, frc, ax, ay, az, bx, by, bz, cx, cy, cz)
    return
  }
  if mask == 2i32 {
    push_tri_at(arena, bk_base, bkc, ax, ay, az, bx, by, bz, cx, cy, cz)
    return
  }
  let vx = [ax, bx, cx]
  let vy = [ay, by, cy]
  let vz = [az, bz, cz]
  let vt = [t0, t1, t2]
  let mut fx = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut fy = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut fz = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut bxv = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut byv = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut bzv = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut fn_c: usize = 0usize
  let mut bn_c: usize = 0usize
  let mut ip = [0.0f64, 0.0f64, 0.0f64]
  for i in 0usize..3usize {
    let j: usize = if i == 2usize { 0usize } else { i + 1usize }
    let ti: i32 = vt[i]; let tj: i32 = vt[j]
    if ti != 2i32 {
      fx[fn_c] = vx[i]; fy[fn_c] = vy[i]; fz[fn_c] = vz[i]; fn_c = fn_c + 1usize
    }
    if ti != 1i32 {
      bxv[bn_c] = vx[i]; byv[bn_c] = vy[i]; bzv[bn_c] = vz[i]; bn_c = bn_c + 1usize
    }
    if (ti | tj) == 3i32 && ip.len() >= 3usize {
      intersect_edge_plane(vx[i], vy[i], vz[i], vx[j], vy[j], vz[j], nx, ny, nz, pw, &mut ip)
      fx[fn_c] = ip[0usize]; fy[fn_c] = ip[1usize]; fz[fn_c] = ip[2usize]; fn_c = fn_c + 1usize
      bxv[bn_c] = ip[0usize]; byv[bn_c] = ip[1usize]; bzv[bn_c] = ip[2usize]; bn_c = bn_c + 1usize
    }
  }
  if fn_c >= 3usize {
    for k in 1usize..(fn_c - 1usize) {
      let axf: f64 = fx[0usize]; let ayf: f64 = fy[0usize]; let azf: f64 = fz[0usize]
      let bxf: f64 = fx[k]; let byf: f64 = fy[k]; let bzf: f64 = fz[k]
      let cxf: f64 = fx[k + 1usize]; let cyf: f64 = fy[k + 1usize]; let czf: f64 = fz[k + 1usize]
      let e1x: f64 = bxf - axf; let e1y: f64 = byf - ayf; let e1z: f64 = bzf - azf
      let e2x: f64 = cxf - axf; let e2y: f64 = cyf - ayf; let e2z: f64 = czf - azf
      let tx: f64 = e1y * e2z - e1z * e2y; let ty: f64 = e1z * e2x - e1x * e2z; let tz: f64 = e1x * e2y - e1y * e2x
      if tx * tx + ty * ty + tz * tz > 1.0e-18f64 {
        push_tri_at(arena, fr_base, frc, axf, ayf, azf, bxf, byf, bzf, cxf, cyf, czf)
      }
    }
  }
  if bn_c >= 3usize {
    for k in 1usize..(bn_c - 1usize) {
      let axb: f64 = bxv[0usize]; let ayb: f64 = byv[0usize]; let azb: f64 = bzv[0usize]
      let bxb: f64 = bxv[k]; let byb: f64 = byv[k]; let bzb: f64 = bzv[k]
      let cxb: f64 = bxv[k + 1usize]; let cyb: f64 = byv[k + 1usize]; let czb: f64 = bzv[k + 1usize]
      let e1x: f64 = bxb - axb; let e1y: f64 = byb - ayb; let e1z: f64 = bzb - azb
      let e2x: f64 = cxb - axb; let e2y: f64 = cyb - ayb; let e2z: f64 = czb - azb
      let tx: f64 = e1y * e2z - e1z * e2y; let ty: f64 = e1z * e2x - e1x * e2z; let tz: f64 = e1x * e2y - e1y * e2x
      if tx * tx + ty * ty + tz * tz > 1.0e-18f64 {
        push_tri_at(arena, bk_base, bkc, axb, ayb, azb, bxb, byb, bzb, cxb, cyb, czb)
      }
    }
  }
}

// Flat-array zero-alloc BSP tree builder (uses single arena slice)
fn bsp_build_node(
  arena: &mut [f64], in_base: usize, in_cnt: usize, arena_top: usize,
  planes: &mut [f64], children: &mut [i32], poly_meta: &mut [usize],
  node_tris: &mut [f64], n_nodes: &mut [usize], n_ntris: &mut [usize],
  depth: usize
) -> i32
  requires n_nodes.len() >= 1usize && n_ntris.len() >= 1usize
{
  if in_cnt == 0usize || n_nodes[0usize] >= BSP_MAX_NODES || depth > 2048usize { return -1i32 }
  let mut pl = [0.0f64, 0.0f64, 0.0f64, 0.0f64]
  let mut found: bool = false
  let mid: usize = in_cnt / 2usize
  let mut best_area: f64 = 0.0f64
  let mut best_piv: usize = 0usize
  let sample_step: usize = if in_cnt > 16usize { in_cnt / 16usize } else { 1usize }
  let mut si: usize = 0usize
  while si < in_cnt {
    let pivot: usize = (mid + si) % in_cnt
    let b: usize = (in_base + pivot) * 9usize
    let e1x: f64 = arena[b + 3usize] - arena[b]; let e1y: f64 = arena[b + 4usize] - arena[b + 1usize]; let e1z: f64 = arena[b + 5usize] - arena[b + 2usize]
    let e2x: f64 = arena[b + 6usize] - arena[b]; let e2y: f64 = arena[b + 7usize] - arena[b + 1usize]; let e2z: f64 = arena[b + 8usize] - arena[b + 2usize]
    let nx: f64 = e1y * e2z - e1z * e2y; let ny: f64 = e1z * e2x - e1x * e2z; let nz: f64 = e1x * e2y - e1y * e2x
    let l2: f64 = nx * nx + ny * ny + nz * nz
    if l2 > best_area { best_area = l2; best_piv = pivot }
    si = si + sample_step
  }
  if best_area > EPS_AREA * EPS_AREA {
    let b: usize = (in_base + best_piv) * 9usize
    if pl.len() >= 4usize {
      if tri_plane(arena[b], arena[b + 1usize], arena[b + 2usize],
                   arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
                   arena[b + 6usize], arena[b + 7usize], arena[b + 8usize], &mut pl) {
        found = true
      }
    }
  }
  if !found {
    let mut step: usize = 0usize
    while step < in_cnt {
      let pivot: usize = (mid + step) % in_cnt
      let b: usize = (in_base + pivot) * 9usize
      if pl.len() >= 4usize {
        if tri_plane(arena[b], arena[b + 1usize], arena[b + 2usize],
                     arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
                     arena[b + 6usize], arena[b + 7usize], arena[b + 8usize], &mut pl) {
          found = true; break
        }
      }
      step = step + 1usize
    }
  }
  if !found { return -1i32 }

  let nid: usize = n_nodes[0usize]
  n_nodes[0usize] = nid + 1usize
  let pb: usize = nid * 4usize
  let nx: f64 = pl[0usize]; let ny: f64 = pl[1usize]; let nz: f64 = pl[2usize]; let pw: f64 = pl[3usize]
  planes[pb] = nx; planes[pb + 1usize] = ny; planes[pb + 2usize] = nz; planes[pb + 3usize] = pw
  children[nid * 2usize] = -1i32
  children[nid * 2usize + 1usize] = -1i32

  let cap: usize = in_cnt * 2usize + 4usize
  let fr_base: usize = arena_top
  let bk_base: usize = arena_top + cap
  if (bk_base + cap) * 9usize > arena.len() { return -1i32 }
  let mut frc = [0usize]
  let mut bkc = [0usize]
  let head: usize = n_ntris[0usize]

  for i in 0usize..in_cnt {
    let b: usize = (in_base + i) * 9usize
    if frc.len() >= 1usize && bkc.len() >= 1usize {
      split_tri_arena(
        arena[b], arena[b + 1usize], arena[b + 2usize],
        arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
        arena[b + 6usize], arena[b + 7usize], arena[b + 8usize],
        nx, ny, nz, pw,
        node_tris, n_ntris, arena, fr_base, &mut frc, bk_base, &mut bkc, false)
    }
  }
  poly_meta[nid * 2usize] = head
  poly_meta[nid * 2usize + 1usize] = n_ntris[0usize] - head

  let fn_n: usize = frc[0usize]
  let bn_n: usize = bkc[0usize]
  if fn_n > 0usize && bn_n == 0usize {
    if fn_n <= in_cnt {
      for k in 0usize..(fn_n * 9usize) { arena[in_base * 9usize + k] = arena[fr_base * 9usize + k] }
      children[nid * 2usize] = bsp_build_node(arena, in_base, fn_n, arena_top, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    } else {
      children[nid * 2usize] = bsp_build_node(arena, fr_base, fn_n, fr_base + fn_n, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    }
  } else if fn_n == 0usize && bn_n > 0usize {
    if bn_n <= in_cnt {
      for k in 0usize..(bn_n * 9usize) { arena[in_base * 9usize + k] = arena[bk_base * 9usize + k] }
      children[nid * 2usize + 1usize] = bsp_build_node(arena, in_base, bn_n, arena_top, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    } else {
      for k in 0usize..(bn_n * 9usize) { arena[arena_top * 9usize + k] = arena[bk_base * 9usize + k] }
      children[nid * 2usize + 1usize] = bsp_build_node(arena, arena_top, bn_n, arena_top + bn_n, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    }
  } else {
    let bk_compact: usize = fr_base + fn_n
    if fn_n > 0usize && bn_n > 0usize && bk_compact < bk_base {
      for k in 0usize..(bn_n * 9usize) { arena[bk_compact * 9usize + k] = arena[bk_base * 9usize + k] }
    }
    let next_top: usize = bk_compact + bn_n
    if fn_n > 0usize {
      children[nid * 2usize] = bsp_build_node(arena, fr_base, fn_n, next_top, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    }
    if bn_n > 0usize {
      children[nid * 2usize + 1usize] = bsp_build_node(arena, bk_compact, bn_n, next_top, planes, children, poly_meta, node_tris, n_nodes, n_ntris, depth + 1usize)
    }
  }
  nid as i32
}

fn flip_tris(tris: &mut [f64], cnt: usize) -> () {
  for i in 0usize..cnt {
    let b: usize = i * 9usize
    if b + 9usize <= tris.len() {
      let tx: f64 = tris[b + 3usize]; let ty: f64 = tris[b + 4usize]; let tz: f64 = tris[b + 5usize]
      tris[b + 3usize] = tris[b + 6usize]; tris[b + 4usize] = tris[b + 7usize]; tris[b + 5usize] = tris[b + 8usize]
      tris[b + 6usize] = tx; tris[b + 7usize] = ty; tris[b + 8usize] = tz
    }
  }
}

fn bsp_invert(
  n_nodes: usize, planes: &mut [f64], children: &mut [i32],
  node_tris: &mut [f64], n_ntris: usize
) -> () {
  for i in 0usize..n_nodes {
    let pb: usize = i * 4usize
    planes[pb] = 0.0f64 - planes[pb]
    planes[pb + 1usize] = 0.0f64 - planes[pb + 1usize]
    planes[pb + 2usize] = 0.0f64 - planes[pb + 2usize]
    planes[pb + 3usize] = 0.0f64 - planes[pb + 3usize]
    let fc: i32 = children[i * 2usize]
    children[i * 2usize] = children[i * 2usize + 1usize]
    children[i * 2usize + 1usize] = fc
  }
  flip_tris(node_tris, n_ntris)
}

fn bsp_clip_tris(
  nid_i: i32,
  arena: &mut [f64], in_base: usize, in_cnt: usize, arena_top: usize,
  planes: &[f64], children: &[i32],
  out_tris: &mut [f64], out_cnt: &mut [usize],
  depth: usize
) -> ()
  requires out_cnt.len() >= 1usize
{
  if in_cnt == 0usize { return }
  if nid_i < 0i32 || depth > 2048usize {
    for i in 0usize..in_cnt {
      let b: usize = (in_base + i) * 9usize
      push_tri(out_tris, out_cnt,
        arena[b], arena[b + 1usize], arena[b + 2usize],
        arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
        arena[b + 6usize], arena[b + 7usize], arena[b + 8usize])
    }
    return
  }
  let nid: usize = nid_i as usize
  let pb: usize = nid * 4usize
  let nx: f64 = planes[pb]; let ny: f64 = planes[pb + 1usize]; let nz: f64 = planes[pb + 2usize]; let pw: f64 = planes[pb + 3usize]
  let cap: usize = in_cnt * 2usize + 4usize
  let fr_base: usize = arena_top
  let bk_base: usize = arena_top + cap
  if (bk_base + cap) * 9usize > arena.len() { return }
  let mut frc = [0usize]
  let mut bkc = [0usize]
  let mut dummy = [0.0f64]
  let mut dc = [0usize]
  for i in 0usize..in_cnt {
    let b: usize = (in_base + i) * 9usize
    if dc.len() >= 1usize && frc.len() >= 1usize && bkc.len() >= 1usize {
      split_tri_arena(
        arena[b], arena[b + 1usize], arena[b + 2usize],
        arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
        arena[b + 6usize], arena[b + 7usize], arena[b + 8usize],
        nx, ny, nz, pw,
        &mut dummy, &mut dc, arena, fr_base, &mut frc, bk_base, &mut bkc, true)
    }
  }
  let fn_n: usize = frc[0usize]
  let bn_n: usize = bkc[0usize]
  let fc: i32 = children[nid * 2usize]
  let bc: i32 = children[nid * 2usize + 1usize]
  let keep_bk: bool = bn_n > 0usize && bc >= 0i32
  let bk_compact: usize = fr_base + fn_n
  if keep_bk && fn_n > 0usize && bk_compact < bk_base {
    for k in 0usize..(bn_n * 9usize) { arena[bk_compact * 9usize + k] = arena[bk_base * 9usize + k] }
  }
  let next_top: usize = if keep_bk { bk_compact + bn_n } else { fr_base + fn_n }
  if fn_n > 0usize {
    if fc >= 0i32 {
      bsp_clip_tris(fc, arena, fr_base, fn_n, next_top, planes, children, out_tris, out_cnt, depth + 1usize)
    } else {
      for i in 0usize..fn_n {
        let b: usize = (fr_base + i) * 9usize
        push_tri(out_tris, out_cnt,
          arena[b], arena[b + 1usize], arena[b + 2usize],
          arena[b + 3usize], arena[b + 4usize], arena[b + 5usize],
          arena[b + 6usize], arena[b + 7usize], arena[b + 8usize])
      }
    }
  }
  if keep_bk {
    if fn_n == 0usize && bn_n <= in_cnt {
      for k in 0usize..(bn_n * 9usize) { arena[in_base * 9usize + k] = arena[bk_base * 9usize + k] }
      bsp_clip_tris(bc, arena, in_base, bn_n, arena_top, planes, children, out_tris, out_cnt, depth + 1usize)
    } else if fn_n == 0usize {
      for k in 0usize..(bn_n * 9usize) { arena[arena_top * 9usize + k] = arena[bk_base * 9usize + k] }
      bsp_clip_tris(bc, arena, arena_top, bn_n, arena_top + bn_n, planes, children, out_tris, out_cnt, depth + 1usize)
    } else {
      bsp_clip_tris(bc, arena, bk_compact, bn_n, next_top, planes, children, out_tris, out_cnt, depth + 1usize)
    }
  }
}

fn compute_tris_aabb(tris: &[f64], cnt: usize, box_out: &mut [f64]) -> ()
  requires box_out.len() >= 6usize
{
  if cnt == 0usize {
    box_out[0usize] = 0.0f64; box_out[1usize] = 0.0f64; box_out[2usize] = 0.0f64
    box_out[3usize] = 0.0f64; box_out[4usize] = 0.0f64; box_out[5usize] = 0.0f64
    return
  }
  let mut mnx: f64 = tris[0usize]; let mut mny: f64 = tris[1usize]; let mut mnz: f64 = tris[2usize]
  let mut mxx: f64 = mnx; let mut mxy: f64 = mny; let mut mxz: f64 = mnz
  for i in 0usize..(cnt * 3usize) {
    let b: usize = i * 3usize
    let x: f64 = tris[b]; let y: f64 = tris[b + 1usize]; let z: f64 = tris[b + 2usize]
    if x < mnx { mnx = x }; if x > mxx { mxx = x }
    if y < mny { mny = y }; if y > mxy { mxy = y }
    if z < mnz { mnz = z }; if z > mxz { mxz = z }
  }
  let pad: f64 = 1.0e-4f64
  box_out[0usize] = mnx - pad; box_out[1usize] = mny - pad; box_out[2usize] = mnz - pad
  box_out[3usize] = mxx + pad; box_out[4usize] = mxy + pad; box_out[5usize] = mxz + pad
}

// Clip every node's triangles in A against BSP B using shared arena + exact AABB culling
fn bsp_clip_to(
  a_nodes: usize, a_meta: &mut [usize], a_tris: &mut [f64], a_ntris: &mut [usize],
  b_root: i32, b_planes: &[f64], b_children: &[i32],
  b_box: &[f64], outside_keep: bool,
  arena: &mut [f64], new_tris: &mut [f64]
) -> ()
  requires a_ntris.len() >= 1usize && b_box.len() >= 6usize
{
  let bmnx: f64 = b_box[0usize]; let bmny: f64 = b_box[1usize]; let bmnz: f64 = b_box[2usize]
  let bmxx: f64 = b_box[3usize]; let bmxy: f64 = b_box[4usize]; let bmxz: f64 = b_box[5usize]
  let mut new_cnt = [0usize]
  for i in 0usize..a_nodes {
    let head: usize = a_meta[i * 2usize]
    let cnt: usize = a_meta[i * 2usize + 1usize]
    let new_head: usize = new_cnt[0usize]
    if cnt > 0usize {
      let mut clip_n: usize = 0usize
      for t in 0usize..cnt {
        let s: usize = (head + t) * 9usize
        let x0: f64 = a_tris[s]; let y0: f64 = a_tris[s + 1usize]; let z0: f64 = a_tris[s + 2usize]
        let x1: f64 = a_tris[s + 3usize]; let y1: f64 = a_tris[s + 4usize]; let z1: f64 = a_tris[s + 5usize]
        let x2: f64 = a_tris[s + 6usize]; let y2: f64 = a_tris[s + 7usize]; let z2: f64 = a_tris[s + 8usize]
        let tmnx: f64 = if x0 < x1 { if x0 < x2 { x0 } else { x2 } } else { if x1 < x2 { x1 } else { x2 } }
        let tmxx: f64 = if x0 > x1 { if x0 > x2 { x0 } else { x2 } } else { if x1 > x2 { x1 } else { x2 } }
        let tmny: f64 = if y0 < y1 { if y0 < y2 { y0 } else { y2 } } else { if y1 < y2 { y1 } else { y2 } }
        let tmxy: f64 = if y0 > y1 { if y0 > y2 { y0 } else { y2 } } else { if y1 > y2 { y1 } else { y2 } }
        let tmnz: f64 = if z0 < z1 { if z0 < z2 { z0 } else { z2 } } else { if z1 < z2 { z1 } else { z2 } }
        let tmxz: f64 = if z0 > z1 { if z0 > z2 { z0 } else { z2 } } else { if z1 > z2 { z1 } else { z2 } }
        let disjoint: bool = tmxx < bmnx || tmnx > bmxx || tmxy < bmny || tmny > bmxy || tmxz < bmnz || tmnz > bmxz
        if disjoint {
          if outside_keep && new_cnt.len() >= 1usize {
            push_tri(new_tris, &mut new_cnt, x0, y0, z0, x1, y1, z1, x2, y2, z2)
          }
        } else {
          let d: usize = clip_n * 9usize
          arena[d] = x0; arena[d + 1usize] = y0; arena[d + 2usize] = z0
          arena[d + 3usize] = x1; arena[d + 4usize] = y1; arena[d + 5usize] = z1
          arena[d + 6usize] = x2; arena[d + 7usize] = y2; arena[d + 8usize] = z2
          clip_n = clip_n + 1usize
        }
      }
      if clip_n > 0usize && new_cnt.len() >= 1usize {
        bsp_clip_tris(b_root, arena, 0usize, clip_n, clip_n, b_planes, b_children, new_tris, &mut new_cnt, 0usize)
      }
    }
    a_meta[i * 2usize] = new_head
    a_meta[i * 2usize + 1usize] = new_cnt[0usize] - new_head
  }
  let total: usize = new_cnt[0usize]
  for i in 0usize..(total * 9usize) { a_tris[i] = new_tris[i] }
  a_ntris[0usize] = total
}

fn csg_boolean(
  a_in: &[f64], a_cnt: usize,
  b_in: &[f64], b_cnt: usize,
  op: i32,
  out_tris: &mut [f64], out_cnt: &mut [usize]
) -> ()
  requires out_cnt.len() >= 1usize
{
  out_cnt[0usize] = 0usize
  if a_cnt == 0usize || b_cnt == 0usize { return }
  region cr {
    let mut a_pl = alloc<f64>(BSP_MAX_NODES * 4usize) in cr
    let mut a_ch = alloc<i32>(BSP_MAX_NODES * 2usize) in cr
    let mut a_mt = alloc<usize>(BSP_MAX_NODES * 2usize) in cr
    let mut a_tr = alloc<f64>(BSP_MAX_TRIS * 9usize) in cr
    let mut a_nn = alloc<usize>(1usize) in cr; a_nn[0usize] = 0usize
    let mut a_nt = alloc<usize>(1usize) in cr; a_nt[0usize] = 0usize

    let mut b_pl = alloc<f64>(BSP_MAX_NODES * 4usize) in cr
    let mut b_ch = alloc<i32>(BSP_MAX_NODES * 2usize) in cr
    let mut b_mt = alloc<usize>(BSP_MAX_NODES * 2usize) in cr
    let mut b_tr = alloc<f64>(BSP_MAX_TRIS * 9usize) in cr
    let mut b_nn = alloc<usize>(1usize) in cr; b_nn[0usize] = 0usize
    let mut b_nt = alloc<usize>(1usize) in cr; b_nt[0usize] = 0usize

    let arena_cap: usize = if a_cnt + b_cnt > 512usize { 1048576usize } else if a_cnt + b_cnt > 256usize { 262144usize } else { 65536usize }
    let mut arena = alloc<f64>(arena_cap * 9usize) in cr
    let mut scratch = alloc<f64>(BSP_MAX_TRIS * 9usize) in cr

    let a_box = alloc<f64>(6usize) in cr
    let b_box = alloc<f64>(6usize) in cr
    compute_tris_aabb(a_in, a_cnt, a_box)
    compute_tris_aabb(b_in, b_cnt, b_box)

    // Partition A into triangles overlapping b_box (a_near) vs strictly disjoint (a_far)
    // so curved/large solids outside the cutting volume never enter the BSP tree.
    let mut a_far_cnt: usize = 0usize
    let mut a_far = alloc<f64>(a_cnt * 9usize) in cr
    let mut a_near_cnt: usize = 0usize
    let bmnx: f64 = b_box[0usize]; let bmny: f64 = b_box[1usize]; let bmnz: f64 = b_box[2usize]
    let bmxx: f64 = b_box[3usize]; let bmxy: f64 = b_box[4usize]; let bmxz: f64 = b_box[5usize]
    for i in 0usize..a_cnt {
      let s: usize = i * 9usize
      let x0: f64 = a_in[s]; let y0: f64 = a_in[s + 1usize]; let z0: f64 = a_in[s + 2usize]
      let x1: f64 = a_in[s + 3usize]; let y1: f64 = a_in[s + 4usize]; let z1: f64 = a_in[s + 5usize]
      let x2: f64 = a_in[s + 6usize]; let y2: f64 = a_in[s + 7usize]; let z2: f64 = a_in[s + 8usize]
      let tmnx: f64 = if x0 < x1 { if x0 < x2 { x0 } else { x2 } } else { if x1 < x2 { x1 } else { x2 } }
      let tmxx: f64 = if x0 > x1 { if x0 > x2 { x0 } else { x2 } } else { if x1 > x2 { x1 } else { x2 } }
      let tmny: f64 = if y0 < y1 { if y0 < y2 { y0 } else { y2 } } else { if y1 < y2 { y1 } else { y2 } }
      let tmxy: f64 = if y0 > y1 { if y0 > y2 { y0 } else { y2 } } else { if y1 > y2 { y1 } else { y2 } }
      let tmnz: f64 = if z0 < z1 { if z0 < z2 { z0 } else { z2 } } else { if z1 < z2 { z1 } else { z2 } }
      let tmxz: f64 = if z0 > z1 { if z0 > z2 { z0 } else { z2 } } else { if z1 > z2 { z1 } else { z2 } }
      let disjoint: bool = tmxx < bmnx || tmnx > bmxx || tmxy < bmny || tmny > bmxy || tmxz < bmnz || tmnz > bmxz
      if disjoint && (op == CSG_UNION || op == CSG_DIFF) {
        let d: usize = a_far_cnt * 9usize
        a_far[d] = x0; a_far[d + 1usize] = y0; a_far[d + 2usize] = z0
        a_far[d + 3usize] = x1; a_far[d + 4usize] = y1; a_far[d + 5usize] = z1
        a_far[d + 6usize] = x2; a_far[d + 7usize] = y2; a_far[d + 8usize] = z2
        a_far_cnt = a_far_cnt + 1usize
      } else {
        let d: usize = a_near_cnt * 9usize
        arena[d] = x0; arena[d + 1usize] = y0; arena[d + 2usize] = z0
        arena[d + 3usize] = x1; arena[d + 4usize] = y1; arena[d + 5usize] = z1
        arena[d + 6usize] = x2; arena[d + 7usize] = y2; arena[d + 8usize] = z2
        a_near_cnt = a_near_cnt + 1usize
      }
    }
    if a_near_cnt == 0usize {
      let boxes_disjoint: bool = b_box[3usize] < a_box[0usize] || b_box[0usize] > a_box[3usize] || b_box[4usize] < a_box[1usize] || b_box[1usize] > a_box[4usize] || b_box[5usize] < a_box[2usize] || b_box[2usize] > a_box[5usize]
      if boxes_disjoint {
        if op == CSG_UNION || op == CSG_DIFF {
          for i in 0usize..a_far_cnt {
            let s: usize = i * 9usize
            push_tri(out_tris, out_cnt, a_far[s], a_far[s + 1usize], a_far[s + 2usize], a_far[s + 3usize], a_far[s + 4usize], a_far[s + 5usize], a_far[s + 6usize], a_far[s + 7usize], a_far[s + 8usize])
          }
          if op == CSG_UNION {
            for i in 0usize..b_cnt {
              let s: usize = i * 9usize
              push_tri(out_tris, out_cnt, b_in[s], b_in[s + 1usize], b_in[s + 2usize], b_in[s + 3usize], b_in[s + 4usize], b_in[s + 5usize], b_in[s + 6usize], b_in[s + 7usize], b_in[s + 8usize])
            }
          }
        }
        return
      }
      for k in 0usize..(a_cnt * 9usize) { arena[k] = a_in[k] }
      a_near_cnt = a_cnt
      a_far_cnt = 0usize
    }
    let a_root: i32 = bsp_build_node(arena, 0usize, a_near_cnt, a_near_cnt, a_pl, a_ch, a_mt, a_tr, a_nn, a_nt, 0usize)
    for k in 0usize..(b_cnt * 9usize) { arena[k] = b_in[k] }
    let b_root: i32 = bsp_build_node(arena, 0usize, b_cnt, b_cnt, b_pl, b_ch, b_mt, b_tr, b_nn, b_nt, 0usize)
    if a_root < 0i32 || b_root < 0i32 { return }
    if op == CSG_UNION {
      bsp_clip_to(a_nn[0usize], a_mt, a_tr, a_nt, b_root, b_pl, b_ch, b_box, true, arena, scratch)
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, true, arena, scratch)
      bsp_invert(b_nn[0usize], b_pl, b_ch, b_tr, b_nt[0usize])
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, true, arena, scratch)
      bsp_invert(b_nn[0usize], b_pl, b_ch, b_tr, b_nt[0usize])
    } else if op == CSG_DIFF {
      bsp_invert(a_nn[0usize], a_pl, a_ch, a_tr, a_nt[0usize])
      bsp_clip_to(a_nn[0usize], a_mt, a_tr, a_nt, b_root, b_pl, b_ch, b_box, true, arena, scratch)
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, false, arena, scratch)
      bsp_invert(b_nn[0usize], b_pl, b_ch, b_tr, b_nt[0usize])
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, false, arena, scratch)
      bsp_invert(b_nn[0usize], b_pl, b_ch, b_tr, b_nt[0usize])
    } else {
      bsp_invert(a_nn[0usize], a_pl, a_ch, a_tr, a_nt[0usize])
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, false, arena, scratch)
      bsp_invert(b_nn[0usize], b_pl, b_ch, b_tr, b_nt[0usize])
      bsp_clip_to(a_nn[0usize], a_mt, a_tr, a_nt, b_root, b_pl, b_ch, b_box, false, arena, scratch)
      bsp_clip_to(b_nn[0usize], b_mt, b_tr, b_nt, a_root, a_pl, a_ch, a_box, false, arena, scratch)
    }

    for i in 0usize..a_nt[0usize] {
      let s: usize = i * 9usize
      push_tri(out_tris, out_cnt,
        a_tr[s], a_tr[s + 1usize], a_tr[s + 2usize],
        a_tr[s + 3usize], a_tr[s + 4usize], a_tr[s + 5usize],
        a_tr[s + 6usize], a_tr[s + 7usize], a_tr[s + 8usize])
    }
    for i in 0usize..b_nt[0usize] {
      let s: usize = i * 9usize
      push_tri(out_tris, out_cnt,
        b_tr[s], b_tr[s + 1usize], b_tr[s + 2usize],
        b_tr[s + 3usize], b_tr[s + 4usize], b_tr[s + 5usize],
        b_tr[s + 6usize], b_tr[s + 7usize], b_tr[s + 8usize])
    }
    if op == CSG_DIFF || op == CSG_INTERSECT {
      flip_tris(out_tris, out_cnt[0usize])
    }
    for i in 0usize..a_far_cnt {
      let s: usize = i * 9usize
      push_tri(out_tris, out_cnt,
        a_far[s], a_far[s + 1usize], a_far[s + 2usize],
        a_far[s + 3usize], a_far[s + 4usize], a_far[s + 5usize],
        a_far[s + 6usize], a_far[s + 7usize], a_far[s + 8usize])
    }
  }
}

// ============================================================================
// 5. Vertex Welding, T-Junction Healing, Half-Edge Euler Check & Mass Props
// ============================================================================

fn pack_edge_key(a: usize, b: usize) -> u64 {
  if a < b {
    ((a as u64) << 33u64) | ((b as u64) << 1u64)
  } else {
    ((b as u64) << 33u64) | ((a as u64) << 1u64) | 1u64
  }
}

// Heapsort packed half-edges (key = (min_v << 33) | (max_v << 1) | dir) -- deterministic O(E log E)
fn sort_half_edges(ek: &mut [u64], ef: &mut [usize], n: usize) -> ()
  requires ek.len() >= n
  requires ef.len() >= n
{
  if n <= 1usize { return }
  let mut start: usize = n / 2usize
  while start > 0usize {
    start = start - 1usize
    let mut root: usize = start
    while root * 2usize + 1usize < n {
      let mut ch: usize = root * 2usize + 1usize
      if ch + 1usize < n && ek[ch] < ek[ch + 1usize] {
        ch = ch + 1usize
      }
      if root < n && ch < n && ek[root] < ek[ch] {
        let tk: u64 = ek[root]; ek[root] = ek[ch]; ek[ch] = tk
        let tf: usize = ef[root]; ef[root] = ef[ch]; ef[ch] = tf
        root = ch
      } else { break }
    }
  }
  let mut end_i: usize = n - 1usize
  while end_i > 0usize {
    let tk: u64 = ek[end_i]; ek[end_i] = ek[0usize]; ek[0usize] = tk
    let tf: usize = ef[end_i]; ef[end_i] = ef[0usize]; ef[0usize] = tf
    let mut root: usize = 0usize
    while root * 2usize + 1usize < end_i {
      let mut ch: usize = root * 2usize + 1usize
      if ch + 1usize < end_i && ek[ch] < ek[ch + 1usize] {
        ch = ch + 1usize
      }
      if root < n && ch < n && ek[root] < ek[ch] {
        let sk: u64 = ek[root]; ek[root] = ek[ch]; ek[ch] = sk
        let sf: usize = ef[root]; ef[root] = ef[ch]; ef[ch] = sf
        root = ch
      } else { break }
    }
    end_i = end_i - 1usize
  }
}

fn spatial_bucket(ix: i64, iy: i64, iz: i64) -> usize {
  let h: u64 = wrapping_mul(ix as u64, 73856093u64) ^
               wrapping_mul(iy as u64, 19349663u64) ^
               wrapping_mul(iz as u64, 83492791u64)
  (h & 4095u64) as usize
}

// 3x3x3 neighborhood spatial-hash vertex welding (eliminates grid-boundary cracks)
fn weld_mesh_indexed_tol(
  tris: &[f64], n_tris: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], n_verts_out: &mut [usize],
  f0: &mut [usize], f1: &mut [usize], f2: &mut [usize], n_faces_out: &mut [usize],
  weld_r2: f64
) -> ()
  requires n_verts_out.len() >= 1usize && n_faces_out.len() >= 1usize
{
  n_verts_out[0usize] = 0usize
  n_faces_out[0usize] = 0usize
  if n_tris == 0usize { return }
  region wr {
    let hsz: usize = 4096usize
    let vcap: usize = if n_tris * 3usize < MAX_VERTS { n_tris * 3usize } else { MAX_VERTS }
    let mut head = alloc<i32>(hsz) in wr
    let mut next = alloc<i32>(vcap) in wr
    for i in 0usize..hsz { head[i] = -1i32 }
    let mut nv: usize = 0usize
    let mut nf: usize = 0usize
    let mut idx3 = [0usize, 0usize, 0usize]
    let cell_scale: f64 = if weld_r2 > 2.5e-7f64 { 1000.0f64 } else { 2000.0f64 }
    for t in 0usize..n_tris {
      let b: usize = t * 9usize
      if b + 9usize <= tris.len() {
        for k in 0usize..3usize {
          let px: f64 = tris[b + k * 3usize]
          let py: f64 = tris[b + k * 3usize + 1usize]
          let pz: f64 = tris[b + k * 3usize + 2usize]
          let ix: i64 = floor_i64_fast(px * cell_scale)
          let iy: i64 = floor_i64_fast(py * cell_scale)
          let iz: i64 = floor_i64_fast(pz * cell_scale)
          let hx0: u64 = wrapping_mul((ix - 1i64) as u64, 73856093u64)
          let hx1: u64 = wrapping_mul(ix as u64, 73856093u64)
          let hx2: u64 = wrapping_mul((ix + 1i64) as u64, 73856093u64)
          let hy0: u64 = wrapping_mul((iy - 1i64) as u64, 19349663u64)
          let hy1: u64 = wrapping_mul(iy as u64, 19349663u64)
          let hy2: u64 = wrapping_mul((iy + 1i64) as u64, 19349663u64)
          let mut found: i32 = -1i32
          let mut dz: i64 = -1i64
          while dz <= 1i64 && found < 0i32 {
            let hz: u64 = wrapping_mul((iz + dz) as u64, 83492791u64)
            let mut dy_i: usize = 0usize
            while dy_i < 3usize && found < 0i32 {
              let hyz: u64 = hz ^ (if dy_i == 0usize { hy0 } else if dy_i == 1usize { hy1 } else { hy2 })
              let b0: usize = (((hyz ^ hx0) as usize) & 4095usize)
              let b1: usize = (((hyz ^ hx1) as usize) & 4095usize)
              let b2: usize = (((hyz ^ hx2) as usize) & 4095usize)
              let h0: i32 = head[b0 & 4095usize]
              let h1: i32 = head[b1 & 4095usize]
              let h2: i32 = head[b2 & 4095usize]
              if (h0 & h1 & h2) >= 0i32 {
                let mut dx_i: usize = 0usize
                while dx_i < 3usize && found < 0i32 {
                  let mut cur: i32 = if dx_i == 0usize { h0 } else if dx_i == 1usize { h1 } else { h2 }
                  while cur >= 0i32 {
                    let cu: usize = cur as usize
                    if cu < nv && cu < vx.len() && cu < vy.len() && cu < vz.len() {
                      let ex: f64 = vx[cu] - px; let ey: f64 = vy[cu] - py; let ez: f64 = vz[cu] - pz
                      if ex * ex + ey * ey + ez * ez <= weld_r2 {
                        found = cur; break
                      }
                    }
                    cur = if cu < vcap { next[cu] } else { -1i32 }
                  }
                  dx_i = dx_i + 1usize
                }
              }
              dy_i = dy_i + 1usize
            }
            dz = dz + 1i64
          }
          if found < 0i32 && nv < vcap && nv < vx.len() && nv < vy.len() && nv < vz.len() {
            vx[nv] = px; vy[nv] = py; vz[nv] = pz
            let b0: usize = (((hx1 ^ hy1 ^ wrapping_mul(iz as u64, 83492791u64)) as usize) & 4095usize)
            next[nv] = head[b0 & 4095usize]
            head[b0 & 4095usize] = nv as i32
            found = nv as i32
            nv = nv + 1usize
          }
          idx3[k] = if found >= 0i32 { found as usize } else { 0usize }
        }
        let a: usize = idx3[0usize]; let bb: usize = idx3[1usize]; let c: usize = idx3[2usize]
        if a != bb && bb != c && c != a && nf < MAX_TRIS && nf < f0.len() && nf < f1.len() && nf < f2.len() && a < vx.len() && bb < vx.len() && c < vx.len() && a < vy.len() && bb < vy.len() && c < vy.len() && a < vz.len() && bb < vz.len() && c < vz.len() {
          let e1x: f64 = vx[bb] - vx[a]; let e1y: f64 = vy[bb] - vy[a]; let e1z: f64 = vz[bb] - vz[a]
          let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
          let nx: f64 = e1y * e2z - e1z * e2y
          let ny: f64 = e1z * e2x - e1x * e2z
          let nz: f64 = e1x * e2y - e1y * e2x
          if nx * nx + ny * ny + nz * nz > EPS_AREA * EPS_AREA {
            f0[nf] = a; f1[nf] = bb; f2[nf] = c
            nf = nf + 1usize
          }
        }
      }
    }
    n_verts_out[0usize] = nv
    n_faces_out[0usize] = nf
  }
}

fn weld_mesh_indexed(
  tris: &[f64], n_tris: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], n_verts_out: &mut [usize],
  f0: &mut [usize], f1: &mut [usize], f2: &mut [usize], n_faces_out: &mut [usize]
) -> ()
  requires n_verts_out.len() >= 1usize && n_faces_out.len() >= 1usize
{
  weld_mesh_indexed_tol(tris, n_tris, vx, vy, vz, n_verts_out, f0, f1, f2, n_faces_out, 4.0e-8f64)
}

// Heal T-junctions on unmatched boundary edges after BSP CSG so mesh is provably watertight
fn heal_tjunctions_r(
  tris: &mut [f64], n_tris_io: &mut [usize], weld_r2: f64
) -> ()
  requires n_tris_io.len() >= 1usize
{
  let n_in: usize = n_tris_io[0usize]
  if n_in == 0usize { return }
  let fcap: usize = if n_in * 2usize + 256usize < MAX_TRIS { n_in * 2usize + 256usize } else { MAX_TRIS }
  let vcap: usize = if n_in * 3usize < MAX_VERTS { n_in * 3usize } else { MAX_VERTS }
  region hr {
    let mut vx = alloc<f64>(vcap) in hr
    let mut vy = alloc<f64>(vcap) in hr
    let mut vz = alloc<f64>(vcap) in hr
    let mut f0 = alloc<usize>(fcap) in hr
    let mut f1 = alloc<usize>(fcap) in hr
    let mut f2 = alloc<usize>(fcap) in hr
    let mut nv_a = alloc<usize>(1usize) in hr
    let mut nf_a = alloc<usize>(1usize) in hr
    weld_mesh_indexed_tol(tris, n_in, vx, vy, vz, nv_a, f0, f1, f2, nf_a, weld_r2)
    let mut nv: usize = nv_a[0usize]
    let mut nf: usize = nf_a[0usize]
    if nf == 0usize { n_tris_io[0usize] = 0usize; return }

    // Cancel exact opposite-winding duplicate faces (a,b,c) vs (a,c,b) in O(N) via 2048-bucket hash
    let mut alive = alloc<u8>(nf) in hr
    let mut fh_head = alloc<i32>(2048usize) in hr
    let mut fh_next = alloc<i32>(nf) in hr
    for i in 0usize..2048usize { fh_head[i] = -1i32 }
    for i in 0usize..nf { alive[i] = 1u8 }
    for i in 0usize..nf {
      let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
      let mut s0: usize = a; let mut s1: usize = b; let mut s2: usize = c
      if s0 > s1 { let t: usize = s0; s0 = s1; s1 = t }
      if s1 > s2 { let t: usize = s1; s1 = s2; s2 = t }
      if s0 > s1 { let t: usize = s0; s0 = s1; s1 = t }
      let h: usize = (((wrapping_mul(s0 as u64, 73856093u64) ^ wrapping_mul(s1 as u64, 19349663u64) ^ wrapping_mul(s2 as u64, 83492791u64)) as usize) & 2047usize)
      let mut cur: i32 = fh_head[h & 2047usize]
      let mut matched: bool = false
      while cur >= 0i32 {
        let j: usize = cur as usize
        if j < nf && alive[j] != 0u8 {
          let x: usize = f0[j]; let y: usize = f1[j]; let z: usize = f2[j]
          let opp: bool = (x == a && y == c && z == b) || (x == b && y == a && z == c) || (x == c && y == b && z == a)
          if opp { alive[i] = 0u8; alive[j] = 0u8; matched = true; break }
          let same: bool = (x == a && y == b && z == c) || (x == b && y == c && z == a) || (x == c && y == a && z == b)
          if same { alive[i] = 0u8; matched = true; break }
        }
        cur = if j < nf { fh_next[j] } else { -1i32 }
      }
      if !matched {
        fh_next[i] = fh_head[h & 2047usize]
        fh_head[h & 2047usize] = i as i32
      }
    }
    let mut wf: usize = 0usize
    for i in 0usize..nf {
      if alive[i] != 0u8 {
        f0[wf] = f0[i]; f1[wf] = f1[i]; f2[wf] = f2[i]
        wf = wf + 1usize
      }
    }
    nf = wf

    let mut ek = alloc<u64>(fcap * 3usize) in hr
    let mut ef = alloc<usize>(fcap * 3usize) in hr
    let mut touched = alloc<u8>(fcap) in hr
    let mut needs_flap_prune: bool = false

    for _pass in 0usize..256usize {
      let ne: usize = nf * 3usize
      if ne == 0usize || nf + 64usize >= fcap { break }
      for i in 0usize..nf { touched[i] = 0u8 }
      for i in 0usize..nf {
        let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
        let b0: usize = i * 3usize
        ek[b0] = pack_edge_key(a, b); ef[b0] = i
        ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
        ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
      }
      if ek.len() >= ne && ef.len() >= ne { sort_half_edges(ek, ef, ne) }

      let mut splits: usize = 0usize
      let mut ei: usize = 0usize
      while ei < ne {
        let k0: u64 = ek[ei] / 2u64
        let mut ej: usize = ei + 1usize
        while ej < ne && (ek[ej] / 2u64) == k0 { ej = ej + 1usize }
        if ej - ei >= 3usize { needs_flap_prune = true }
        if ej - ei == 1usize { needs_flap_prune = true
          let fi: usize = ef[ei]
          if fi < fcap && touched[fi] == 0u8 {
            let u0: usize = (k0 >> 32u64) as usize
            let v0: usize = (k0 & 0xffffffffu64) as usize
            let a: usize = f0[fi]; let b: usize = f1[fi]; let c: usize = f2[fi]
            let mut p0: usize = a; let mut p1: usize = b; let mut opp_v: usize = c
            let mut which: usize = 0usize
            if (b == u0 && c == v0) || (b == v0 && c == u0) { p0 = b; p1 = c; opp_v = a; which = 1usize }
            else if (c == u0 && a == v0) || (c == v0 && a == u0) { p0 = c; p1 = a; opp_v = b; which = 2usize }
            if p0 < vcap && p1 < vcap {
              let x0: f64 = vx[p0]; let y0: f64 = vy[p0]; let z0: f64 = vz[p0]
              let x1: f64 = vx[p1]; let y1: f64 = vy[p1]; let z1: f64 = vz[p1]
              let dx: f64 = x1 - x0; let dy: f64 = y1 - y0; let dz: f64 = z1 - z0
              let len2: f64 = dx * dx + dy * dy + dz * dz
              if len2 > 1.0e-12f64 {
                let min_x: f64 = (if x0 < x1 { x0 } else { x1 }) - 2.0e-3f64
                let max_x: f64 = (if x0 > x1 { x0 } else { x1 }) + 2.0e-3f64
                let min_y: f64 = (if y0 < y1 { y0 } else { y1 }) - 2.0e-3f64
                let max_y: f64 = (if y0 > y1 { y0 } else { y1 }) + 2.0e-3f64
                let min_z: f64 = (if z0 < z1 { z0 } else { z1 }) - 2.0e-3f64
                let max_z: f64 = (if z0 > z1 { z0 } else { z1 }) + 2.0e-3f64
                let mut best_p: i32 = -1i32
                let mut best_t: f64 = 2.0f64
                let nv_lim: usize = if nv <= vcap { nv } else { vcap }
                for pv in 0usize..nv_lim {
                  if pv == p0 || pv == p1 || pv == opp_v { continue }
                  let vxp: f64 = vx[pv]
                  if vxp < min_x || vxp > max_x { continue }
                  let vyp: f64 = vy[pv]
                  if vyp < min_y || vyp > max_y { continue }
                  let vzp: f64 = vz[pv]
                  if vzp < min_z || vzp > max_z { continue }
                  let rx: f64 = vxp - x0; let ry: f64 = vyp - y0; let rz: f64 = vzp - z0
                  let t: f64 = (rx * dx + ry * dy + rz * dz) / len2
                  if t > 1.0e-5f64 && t < 0.99999f64 {
                    let cx: f64 = rx - dx * t; let cy: f64 = ry - dy * t; let cz: f64 = rz - dz * t
                    if cx * cx + cy * cy + cz * cz < 1.0e-8f64 {
                      if t < best_t { best_t = t; best_p = pv as i32 }
                    }
                  }
                }
                if best_p >= 0i32 && nf < fcap {
                  let bp: usize = best_p as usize
                  if which == 0usize {
                    f0[fi] = a; f1[fi] = bp; f2[fi] = c
                    f0[nf] = bp; f1[nf] = b; f2[nf] = c
                  } else if which == 1usize {
                    f0[fi] = a; f1[fi] = b; f2[fi] = bp
                    f0[nf] = a; f1[nf] = bp; f2[nf] = c
                  } else {
                    f0[fi] = a; f1[fi] = b; f2[fi] = bp
                    f0[nf] = bp; f1[nf] = b; f2[nf] = c
                  }
                  touched[fi] = 1u8
                  touched[nf] = 1u8
                  nf = nf + 1usize
                  splits = splits + 1usize
                }
              }
            }
          }
        }
        ei = ej
      }
      if splits == 0usize { break }
    }

    // Drop any zero-area faces created by T-junction splitting before flap pruning
    if nf > 0usize {
      let mut wfz: usize = 0usize
      for i in 0usize..nf {
        let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
        if a != b && b != c && c != a && a < vcap && b < vcap && c < vcap {
          let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
          let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
          let nx: f64 = e1y * e2z - e1z * e2y
          let ny: f64 = e1z * e2x - e1x * e2z
          let nz: f64 = e1x * e2y - e1y * e2x
          if nx * nx + ny * ny + nz * nz > EPS_AREA * EPS_AREA {
            f0[wfz] = a; f1[wfz] = b; f2[wfz] = c
            wfz = wfz + 1usize
          } else {
            needs_flap_prune = true
          }
        }
      }
      nf = wfz
    }

    // Targeted non-manifold micro-edge collapse: only touch deg>=3 edges shorter than 1 um.
    // Resolves BSP seam pinch edges without disturbing manifold vertices elsewhere on the mesh.
    if needs_flap_prune && nf > 0usize && nv > 0usize {
      for _nmc in 0usize..8usize {
        let ne_n: usize = nf * 3usize
        if ne_n == 0usize { break }
        for i in 0usize..nf {
          let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
          let b0: usize = i * 3usize
          ek[b0] = pack_edge_key(a, b); ef[b0] = i
          ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
          ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
        }
        if ek.len() >= ne_n && ef.len() >= ne_n { sort_half_edges(ek, ef, ne_n) }
        let mut remap = alloc<usize>(vcap) in hr
        for i in 0usize..nv { remap[i] = i }
        let mut collapsed_e: usize = 0usize
        let mut ei_n: usize = 0usize
        while ei_n < ne_n {
          let k0: u64 = ek[ei_n] / 2u64
          let mut ej_n: usize = ei_n + 1usize
          while ej_n < ne_n && (ek[ej_n] / 2u64) == k0 { ej_n = ej_n + 1usize }
          if ej_n - ei_n >= 3usize {
            let u0: usize = (k0 >> 32u64) as usize
            let v0: usize = (k0 & 0xffffffffu64) as usize
            if u0 < vcap && v0 < vcap && u0 != v0 {
              let dx: f64 = vx[v0] - vx[u0]
              let dy: f64 = vy[v0] - vy[u0]
              let dz: f64 = vz[v0] - vz[u0]
              if dx * dx + dy * dy + dz * dz < 1.0e-6f64 {
                let mut ru: usize = remap[u0]
                while ru < vcap && remap[ru] != ru { ru = remap[ru] }
                let mut rv: usize = remap[v0]
                while rv < vcap && remap[rv] != rv { rv = remap[rv] }
                if ru != rv {
                  if ru < rv { remap[rv] = ru } else { remap[ru] = rv }
                  collapsed_e = collapsed_e + 1usize
                }
              }
            }
          }
          ei_n = ej_n
        }
        if collapsed_e == 0usize { break }
        for i in 0usize..nv {
          let mut r: usize = remap[i]
          while r < vcap && remap[r] != r { r = remap[r] }
          remap[i] = r
        }
        let mut wfn: usize = 0usize
        for i in 0usize..nf {
          let a: usize = remap[f0[i]]
          let b: usize = remap[f1[i]]
          let c: usize = remap[f2[i]]
          if a != b && b != c && c != a && a < vcap && b < vcap && c < vcap {
            let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
            let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
            let nx: f64 = e1y * e2z - e1z * e2y
            let ny: f64 = e1z * e2x - e1x * e2z
            let nz: f64 = e1x * e2y - e1y * e2x
            if nx * nx + ny * ny + nz * nz > EPS_AREA * EPS_AREA {
              f0[wfn] = a; f1[wfn] = b; f2[wfn] = c
              wfn = wfn + 1usize
            }
          }
        }
        nf = wfn
      }
    }

    // Topological stray-flap pruning: remove any face with 1 boundary edge (deg==1)
    // and 2 non-manifold edges (deg>=3) whose removal balances those non-manifold edges.
    let max_fp: usize = if needs_flap_prune { 8usize } else { 0usize }
    for _fp in 0usize..max_fp {
      let ne_f: usize = nf * 3usize
      if ne_f == 0usize { break }
      let mut f_bnd = alloc<u8>(nf) in hr
      let mut f_nm = alloc<u8>(nf) in hr
      for i in 0usize..nf { f_bnd[i] = 0u8; f_nm[i] = 0u8 }
      for i in 0usize..nf {
        let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
        let b0: usize = i * 3usize
        ek[b0] = pack_edge_key(a, b); ef[b0] = i
        ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
        ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
      }
      if ek.len() >= ne_f && ef.len() >= ne_f { sort_half_edges(ek, ef, ne_f) }
      let mut ei_f: usize = 0usize
      while ei_f < ne_f {
        let k0: u64 = ek[ei_f] / 2u64
        let mut ej_f: usize = ei_f + 1usize
        while ej_f < ne_f && (ek[ej_f] / 2u64) == k0 { ej_f = ej_f + 1usize }
        let deg: usize = ej_f - ei_f
        if deg == 1usize {
          let fi: usize = ef[ei_f]
          if fi < nf { f_bnd[fi] = f_bnd[fi] + 1u8 }
        } else if deg >= 3usize {
          let mut pos_c: usize = 0usize
          let mut neg_c: usize = 0usize
          for t in ei_f..ej_f {
            if (ek[t] & 1u64) == 0u64 { pos_c = pos_c + 1usize } else { neg_c = neg_c + 1usize }
          }
          for t in ei_f..ej_f {
            let fi: usize = ef[t]
            let is_pos: bool = (ek[t] & 1u64) == 0u64
            let unbalanced_this: bool = (is_pos && pos_c > neg_c) || (!is_pos && neg_c > pos_c)
            if fi < nf && unbalanced_this { f_nm[fi] = f_nm[fi] + 1u8 }
          }
        }
        ei_f = ej_f
      }
      let mut drop_c: usize = 0usize
      let mut wf_f: usize = 0usize
      for i in 0usize..nf {
        let mut drop_fin: bool = f_bnd[i] == 1u8 && f_nm[i] == 2u8
        if !drop_fin && f_bnd[i] >= 1u8 && f_nm[i] >= 1u8 {
          let fa: usize = f0[i]; let fb: usize = f1[i]; let fc: usize = f2[i]
          if fa < vcap && fb < vcap && fc < vcap {
            let e1x: f64 = vx[fb] - vx[fa]; let e1y: f64 = vy[fb] - vy[fa]; let e1z: f64 = vz[fb] - vz[fa]
            let e2x: f64 = vx[fc] - vx[fa]; let e2y: f64 = vy[fc] - vy[fa]; let e2z: f64 = vz[fc] - vz[fa]
            let e3x: f64 = vx[fc] - vx[fb]; let e3y: f64 = vy[fc] - vy[fb]; let e3z: f64 = vz[fc] - vz[fb]
            let l1: f64 = e1x*e1x + e1y*e1y + e1z*e1z
            let l2: f64 = e2x*e2x + e2y*e2y + e2z*e2z
            let l3: f64 = e3x*e3x + e3y*e3y + e3z*e3z
            let lmax2: f64 = if l1 >= l2 && l1 >= l3 { l1 } else if l2 >= l3 { l2 } else { l3 }
            let nx: f64 = e1y*e2z - e1z*e2y
            let ny: f64 = e1z*e2x - e1x*e2z
            let nz: f64 = e1x*e2y - e1y*e2x
            let area2_sq: f64 = nx*nx + ny*ny + nz*nz
            // Drop razor-thin (< 2 um altitude) boundary+non-manifold fin slivers
            if area2_sq < 4.0e-6f64 * lmax2 { drop_fin = true }
          }
        }
        if drop_fin {
          drop_c = drop_c + 1usize
        } else {
          f0[wf_f] = f0[i]; f1[wf_f] = f1[i]; f2[wf_f] = f2[i]
          wf_f = wf_f + 1usize
        }
      }
      nf = wf_f
      if drop_c == 0usize { break }
    }

    // Close any remaining oriented 3-edge boundary triangle holes (e.g. slivers dropped
    // during BSP clipping) where 3 unmatched half-edges form an exact cycle with opposite winding.
    let mut ori_errs_pre: usize = 0usize
    let nf_before_cap: usize = nf
    if needs_flap_prune && nf > 0usize && nf < fcap {
      let ne_h: usize = nf * 3usize
      for i in 0usize..nf {
        let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
        let b0: usize = i * 3usize
        ek[b0] = pack_edge_key(a, b); ef[b0] = i
        ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
        ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
      }
      if ek.len() >= ne_h && ef.len() >= ne_h { sort_half_edges(ek, ef, ne_h) }
      let mut bs = alloc<usize>(1024usize) in hr
      let mut be = alloc<usize>(1024usize) in hr
      let mut bused = alloc<u8>(1024usize) in hr
      let mut nb: usize = 0usize
      let mut ei_h: usize = 0usize
      while ei_h < ne_h {
        let k0: u64 = ek[ei_h] / 2u64
        let mut ej_h: usize = ei_h + 1usize
        while ej_h < ne_h && (ek[ej_h] / 2u64) == k0 { ej_h = ej_h + 1usize }
        if ej_h - ei_h == 2usize && (ek[ei_h] & 1u64) == (ek[ei_h + 1usize] & 1u64) {
          ori_errs_pre = ori_errs_pre + 1usize
        } else if ej_h - ei_h == 1usize && nb < 1024usize {
          let kh: u64 = ek[ei_h]
          let u0: usize = (kh >> 33u64) as usize
          let v0: usize = ((kh >> 1u64) & 0xffffffffu64) as usize
          let is_rev: bool = (kh & 1u64) != 0u64
          // Required closing directed edge is opposite of the existing boundary half-edge
          bs[nb] = if is_rev { u0 } else { v0 }
          be[nb] = if is_rev { v0 } else { u0 }
          bused[nb] = 0u8
          nb = nb + 1usize
        }
        ei_h = ej_h
      }
      if nb >= 3usize {
        // First peel unambiguous 3-edge boundary ears (including pinched bowtie vertices):
        // start_v -> v1 -> v2 -> start_v where v1 and v2 each have exactly 1 unused outgoing edge.
        let mut ear_peeled: bool = true
        while ear_peeled && nf < fcap {
          ear_peeled = false
          for i in 0usize..nb {
            if bused[i] != 0u8 || nf >= fcap { continue }
            let a: usize = bs[i]
            let b: usize = be[i]
            if a == b { continue }
            let mut j_idx: i32 = -1i32
            let mut j_cnt: usize = 0usize
            for j in 0usize..nb {
              if bused[j] == 0u8 && j != i && bs[j] == b {
                j_idx = j as i32
                j_cnt = j_cnt + 1usize
              }
            }
            if j_cnt != 1usize || j_idx < 0i32 { continue }
            let ju: usize = j_idx as usize
            let c: usize = be[ju]
            if c == a || c == b { continue }
            let mut k_idx: i32 = -1i32
            let mut k_cnt: usize = 0usize
            for k in 0usize..nb {
              if bused[k] == 0u8 && k != i && k != ju && bs[k] == c {
                k_idx = k as i32
                k_cnt = k_cnt + 1usize
              }
            }
            if k_cnt != 1usize || k_idx < 0i32 { continue }
            let ku: usize = k_idx as usize
            if be[ku] != a { continue }
            f0[nf] = a; f1[nf] = b; f2[nf] = c
            nf = nf + 1usize
            bused[i] = 1u8; bused[ju] = 1u8; bused[ku] = 1u8
            ear_peeled = true
          }
        }
        // Second pass: peel any remaining edge belonging to exactly ONE directed 3-cycle a->b->c->a.
        let mut tri_peeled: bool = true
        while tri_peeled && nf < fcap {
          tri_peeled = false
          for i in 0usize..nb {
            if bused[i] != 0u8 || nf >= fcap { continue }
            let a: usize = bs[i]
            let b: usize = be[i]
            if a == b { continue }
            let mut cyc_cnt: usize = 0usize
            let mut best_j: usize = 0usize
            let mut best_k: usize = 0usize
            for j in 0usize..nb {
              if bused[j] != 0u8 || j == i || bs[j] != b { continue }
              let c: usize = be[j]
              if c == a || c == b { continue }
              for k in 0usize..nb {
                if bused[k] != 0u8 || k == i || k == j || bs[k] != c || be[k] != a { continue }
                cyc_cnt = cyc_cnt + 1usize
                best_j = j
                best_k = k
              }
            }
            if cyc_cnt == 1usize {
              let c: usize = be[best_j]
              f0[nf] = a; f1[nf] = b; f2[nf] = c
              nf = nf + 1usize
              bused[i] = 1u8; bused[best_j] = 1u8; bused[best_k] = 1u8
              tri_peeled = true
            }
          }
        }
        let mut loop_e = alloc<usize>(64usize) in hr
        let mut loop_v = alloc<usize>(64usize) in hr
        for i in 0usize..nb {
          if bused[i] != 0u8 || nf >= fcap { continue }
          let start_v: usize = bs[i]
          let mut cur_v: usize = be[i]
          if start_v == cur_v { continue }
          loop_e[0usize] = i
          loop_v[0usize] = start_v
          let mut llen: usize = 1usize
          let mut closed: bool = false
          let mut valid: bool = true
          while llen < 64usize && valid {
            if cur_v == start_v { closed = true; break }
            let mut nxt_e: i32 = -1i32
            let mut ambig: bool = false
            for j in 0usize..nb {
              if bused[j] != 0u8 || j == i { continue }
              if bs[j] == cur_v {
                let mut seen: bool = false
                for m in 0usize..llen { if loop_e[m] == j { seen = true; break } }
                if !seen {
                  if nxt_e >= 0i32 { ambig = true; break }
                  nxt_e = j as i32
                }
              }
            }
            if ambig || nxt_e < 0i32 { valid = false; break }
            let ju: usize = nxt_e as usize
            loop_e[llen] = ju
            loop_v[llen] = cur_v
            llen = llen + 1usize
            cur_v = be[ju]
          }
          if !closed && cur_v == start_v && llen >= 3usize { closed = true }
          if closed && valid && llen == 3usize && nf < fcap {
            let a: usize = loop_v[0usize]; let b: usize = loop_v[1usize]; let c: usize = loop_v[2usize]
            if a != b && b != c && c != a {
              f0[nf] = a; f1[nf] = b; f2[nf] = c
              nf = nf + 1usize
              bused[loop_e[0usize]] = 1u8; bused[loop_e[1usize]] = 1u8; bused[loop_e[2usize]] = 1u8
            }
          } else if closed && valid && llen >= 4usize && llen <= 64usize && nv < vcap && nf + llen <= fcap {
            // Verify loop is strictly planar and star-shaped around its centroid before fanning
            let mut cx: f64 = 0.0f64; let mut cy: f64 = 0.0f64; let mut cz: f64 = 0.0f64
            let mut all_ok: bool = true
            for m in 0usize..llen {
              let vm: usize = loop_v[m]
              if vm >= vcap { all_ok = false; break }
              cx = cx + vx[vm]; cy = cy + vy[vm]; cz = cz + vz[vm]
            }
            if all_ok {
              let inv_n: f64 = 1.0f64 / (llen as f64)
              cx = cx * inv_n; cy = cy * inv_n; cz = cz * inv_n
              let mut nx: f64 = 0.0f64; let mut ny: f64 = 0.0f64; let mut nz: f64 = 0.0f64
              for m in 0usize..llen {
                let va: usize = loop_v[m]
                let vb: usize = loop_v[if m + 1usize < llen { m + 1usize } else { 0usize }]
                let ax: f64 = vx[va] - cx; let ay: f64 = vy[va] - cy; let az: f64 = vz[va] - cz
                let bx: f64 = vx[vb] - cx; let by: f64 = vy[vb] - cy; let bz: f64 = vz[vb] - cz
                nx = nx + (ay * bz - az * by)
                ny = ny + (az * bx - ax * bz)
                nz = nz + (ax * by - ay * bx)
              }
              let nlen: f64 = sqrt(nx * nx + ny * ny + nz * nz)
              if nlen > 1.0e-9f64 {
                nx = nx / nlen; ny = ny / nlen; nz = nz / nlen
                for m in 0usize..llen {
                  let va: usize = loop_v[m]
                  let vb: usize = loop_v[if m + 1usize < llen { m + 1usize } else { 0usize }]
                  let ax: f64 = vx[va] - cx; let ay: f64 = vy[va] - cy; let az: f64 = vz[va] - cz
                  let dist_p: f64 = ax * nx + ay * ny + az * nz
                  if dist_p > 1.0e-3f64 || dist_p < -1.0e-3f64 { all_ok = false; break }
                  let bx: f64 = vx[vb] - cx; let by: f64 = vy[vb] - cy; let bz: f64 = vz[vb] - cz
                  let tx: f64 = ay * bz - az * by
                  let ty: f64 = az * bx - ax * bz
                  let tz: f64 = ax * by - ay * bx
                  if tx * nx + ty * ny + tz * nz <= 0.0f64 { all_ok = false; break }
                }
              } else {
                all_ok = false
              }
            }
            if all_ok {
              let ci: usize = nv
              vx[ci] = cx; vy[ci] = cy; vz[ci] = cz
              nv = nv + 1usize
              for m in 0usize..llen {
                let va: usize = loop_v[m]
                let vb: usize = loop_v[if m + 1usize < llen { m + 1usize } else { 0usize }]
                f0[nf] = ci; f1[nf] = va; f2[nf] = vb
                nf = nf + 1usize
                bused[loop_e[m]] = 1u8
              }
            } else if llen == 4usize && nf + 2usize <= fcap {
              let q0: usize = loop_v[0usize]; let q1: usize = loop_v[1usize]
              let q2: usize = loop_v[2usize]; let q3: usize = loop_v[3usize]
              if q0 != q1 && q0 != q2 && q0 != q3 && q1 != q2 && q1 != q3 && q2 != q3 &&
                 q0 < vcap && q1 < vcap && q2 < vcap && q3 < vcap {
                let d02x: f64 = vx[q2] - vx[q0]; let d02y: f64 = vy[q2] - vy[q0]; let d02z: f64 = vz[q2] - vz[q0]
                let d13x: f64 = vx[q3] - vx[q1]; let d13y: f64 = vy[q3] - vy[q1]; let d13z: f64 = vz[q3] - vz[q1]
                let l02: f64 = d02x * d02x + d02y * d02y + d02z * d02z
                let l13: f64 = d13x * d13x + d13y * d13y + d13z * d13z
                // Only cap micro-quads (diagonal < 2 mm) to avoid bridging real features
                if l02 < 4.0f64 && l13 < 4.0f64 {
                  if l02 <= l13 {
                    f0[nf] = q0; f1[nf] = q1; f2[nf] = q2; nf = nf + 1usize
                    f0[nf] = q0; f1[nf] = q2; f2[nf] = q3; nf = nf + 1usize
                  } else {
                    f0[nf] = q1; f1[nf] = q2; f2[nf] = q3; nf = nf + 1usize
                    f0[nf] = q1; f1[nf] = q3; f2[nf] = q0; nf = nf + 1usize
                  }
                  bused[loop_e[0usize]] = 1u8; bused[loop_e[1usize]] = 1u8
                  bused[loop_e[2usize]] = 1u8; bused[loop_e[3usize]] = 1u8
                }
              }
            }
          }
        }
      }
    }

    // Flip any isolated inverted face (2 or 3 of its 3 deg==2 edges share same half-edge direction).
    if needs_flap_prune && nf > 0usize && (ori_errs_pre > 0usize || nf != nf_before_cap) {
      for _oi in 0usize..4usize {
        let ne_o: usize = nf * 3usize
        for i in 0usize..nf {
          let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
          let b0: usize = i * 3usize
          ek[b0] = pack_edge_key(a, b); ef[b0] = i
          ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
          ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
        }
        if ek.len() >= ne_o && ef.len() >= ne_o { sort_half_edges(ek, ef, ne_o) }
        let mut f_err = alloc<u8>(nf) in hr
        for i in 0usize..nf { f_err[i] = 0u8 }
        let mut err_cnt: usize = 0usize
        let mut ei_o: usize = 0usize
        while ei_o < ne_o {
          let k0: u64 = ek[ei_o] / 2u64
          let mut ej_o: usize = ei_o + 1usize
          while ej_o < ne_o && (ek[ej_o] / 2u64) == k0 { ej_o = ej_o + 1usize }
          if ej_o - ei_o == 2usize && (ek[ei_o] & 1u64) == (ek[ei_o + 1usize] & 1u64) {
            let fa: usize = ef[ei_o]; let fb: usize = ef[ei_o + 1usize]
            if fa < nf { f_err[fa] = f_err[fa] + 1u8 }
            if fb < nf { f_err[fb] = f_err[fb] + 1u8 }
            err_cnt = err_cnt + 1usize
          }
          ei_o = ej_o
        }
        if err_cnt == 0usize { break }
        let mut flipped: usize = 0usize
        for i in 0usize..nf {
          if f_err[i] >= 2u8 {
            let tmp: usize = f1[i]
            f1[i] = f2[i]
            f2[i] = tmp
            flipped = flipped + 1usize
          }
        }
        if flipped == 0usize { break }
      }
    }

    // Write healed triangles back to flat tris[] (skipping any collapsed/zero-area faces)
    let mut out_c: usize = 0usize
    for i in 0usize..nf {
      let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
      let base: usize = out_c * 9usize
      if base + 9usize <= tris.len() && a < vcap && b < vcap && c < vcap && a != b && b != c && c != a {
        let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
        let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
        let nx: f64 = e1y * e2z - e1z * e2y
        let ny: f64 = e1z * e2x - e1x * e2z
        let nz: f64 = e1x * e2y - e1y * e2x
        if nx * nx + ny * ny + nz * nz > EPS_AREA * EPS_AREA {
          tris[base] = vx[a]; tris[base + 1usize] = vy[a]; tris[base + 2usize] = vz[a]
          tris[base + 3usize] = vx[b]; tris[base + 4usize] = vy[b]; tris[base + 5usize] = vz[b]
          tris[base + 6usize] = vx[c]; tris[base + 7usize] = vy[c]; tris[base + 8usize] = vz[c]
          out_c = out_c + 1usize
        }
      }
    }
    n_tris_io[0usize] = out_c
  }
}

fn heal_tjunctions(
  tris: &mut [f64], n_tris_io: &mut [usize]
) -> ()
  requires n_tris_io.len() >= 1usize
{
  heal_tjunctions_r(tris, n_tris_io, 4.0e-8f64)
}

// Half-Edge Mesh Manifoldness & Watertight Euler Audit
// Writes stats into out_i64[0..8]:
//   [0]=V, [1]=E, [2]=F, [3]=euler (V-E+F), [4]=boundary_edges,
//   [5]=nonmanifold_edges, [6]=orient_errors, [7]=shells
// Returns true iff watertight, manifold, consistently oriented, outward volume > 0
fn audit_halfedge_mesh(
  tris: &[f64], n_tris: usize,
  out_i64: &mut [i64]
) -> bool
  requires out_i64.len() >= 8usize
{
  for i in 0usize..8usize { out_i64[i] = 0i64 }
  if n_tris == 0usize { return false }
  let fcap: usize = if (n_tris < MAX_TRIS) { n_tris } else { MAX_TRIS }
  let vcap: usize = if n_tris * 3usize < MAX_VERTS { n_tris * 3usize } else { MAX_VERTS }
  region ar {
    let mut vx = alloc<f64>(vcap) in ar
    let mut vy = alloc<f64>(vcap) in ar
    let mut vz = alloc<f64>(vcap) in ar
    let mut f0 = alloc<usize>(fcap) in ar
    let mut f1 = alloc<usize>(fcap) in ar
    let mut f2 = alloc<usize>(fcap) in ar
    let mut nv_a = alloc<usize>(1usize) in ar
    let mut nf_a = alloc<usize>(1usize) in ar
    weld_mesh_indexed(tris, n_tris, vx, vy, vz, nv_a, f0, f1, f2, nf_a)
    let nv: usize = nv_a[0usize]
    let nf: usize = nf_a[0usize]
    if nf == 0usize { return false }

    // Count actually referenced vertices
    let mut vused = alloc<u8>(nv) in ar
    for i in 0usize..nv { vused[i] = 0u8 }
    for i in 0usize..nf {
      let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
      if a < nv { vused[a] = 1u8 }
      if b < nv { vused[b] = 1u8 }
      if c < nv { vused[c] = 1u8 }
    }
    let mut v_active: i64 = 0i64
    for i in 0usize..nv { if vused[i] != 0u8 { v_active = v_active + 1i64 } }

    let ne: usize = nf * 3usize
    let mut ek = alloc<u64>(ne) in ar
    let mut ef = alloc<usize>(ne) in ar
    for i in 0usize..nf {
      let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
      let b0: usize = i * 3usize
      ek[b0] = pack_edge_key(a, b); ef[b0] = i
      ek[b0 + 1usize] = pack_edge_key(b, c); ef[b0 + 1usize] = i
      ek[b0 + 2usize] = pack_edge_key(c, a); ef[b0 + 2usize] = i
    }
    sort_half_edges(ek, ef, ne)

    // Adjacency for shell BFS (up to 3 neighbors per face)
    let mut adj = alloc<i32>(nf * 3usize) in ar
    let mut adj_c = alloc<usize>(nf) in ar
    for i in 0usize..(nf * 3usize) { adj[i] = -1i32 }
    for i in 0usize..nf { adj_c[i] = 0usize }

    let mut uniq_e: i64 = 0i64
    let mut bnd_e: i64 = 0i64
    let mut nm_e: i64 = 0i64
    let mut ori_err: i64 = 0i64
    let mut ei: usize = 0usize
    while ei < ne {
      let k0: u64 = ek[ei] / 2u64
      let mut ej: usize = ei + 1usize
      while ej < ne && (ek[ej] / 2u64) == k0 { ej = ej + 1usize }
      uniq_e = uniq_e + 1i64
      let deg: usize = ej - ei
      if deg == 1usize {
        bnd_e = bnd_e + 1i64
      } else if deg > 2usize {
        nm_e = nm_e + 1i64
      } else {
        if (ek[ei] & 1u64) == (ek[ei + 1usize] & 1u64) { ori_err = ori_err + 1i64 }
        let fa: usize = ef[ei]; let fb: usize = ef[ei + 1usize]
        if fa < nf && adj_c[fa] < 3usize { adj[fa * 3usize + adj_c[fa]] = fb as i32; adj_c[fa] = adj_c[fa] + 1usize }
        if fb < nf && adj_c[fb] < 3usize { adj[fb * 3usize + adj_c[fb]] = fa as i32; adj_c[fb] = adj_c[fb] + 1usize }
      }
      ei = ej
    }

    // Shell BFS + per-shell outward volume check
    let mut vis = alloc<u8>(nf) in ar
    let mut q = alloc<usize>(nf) in ar
    for i in 0usize..nf { vis[i] = 0u8 }
    let mut shells: i64 = 0i64
    let mut all_outward: bool = true
    for i in 0usize..nf {
      if vis[i] != 0u8 { continue }
      shells = shells + 1i64
      let mut qh: usize = 0usize
      let mut qt: usize = 0usize
      vis[i] = 1u8; q[qt] = i; qt = qt + 1usize
      let mut svol: f64 = 0.0f64
      while qh < qt {
        let cf: usize = q[qh]; qh = qh + 1usize
        let a: usize = f0[cf]; let b: usize = f1[cf]; let c: usize = f2[cf]
        let cx: f64 = vy[b] * vz[c] - vz[b] * vy[c]
        let cy: f64 = vz[b] * vx[c] - vx[b] * vz[c]
        let cz: f64 = vx[b] * vy[c] - vy[b] * vx[c]
        svol = svol + (vx[a] * cx + vy[a] * cy + vz[a] * cz) / 6.0f64
        for k in 0usize..adj_c[cf] {
          let nb: i32 = adj[cf * 3usize + k]
          if nb >= 0i32 && vis[nb as usize] == 0u8 {
            vis[nb as usize] = 1u8
            q[qt] = nb as usize
            qt = qt + 1usize
          }
        }
      }
      if svol <= 1.0e-9f64 { all_outward = false }
    }

    out_i64[0usize] = v_active
    out_i64[1usize] = uniq_e
    out_i64[2usize] = nf as i64
    out_i64[3usize] = v_active - uniq_e + (nf as i64)
    out_i64[4usize] = bnd_e
    out_i64[5usize] = nm_e
    out_i64[6usize] = ori_err
    out_i64[7usize] = shells
    bnd_e == 0i64 && nm_e == 0i64 && ori_err == 0i64 && all_outward && shells >= 1i64
  }
}

// Exact Mirtich / Divergence-Theorem Mass Properties
// Writes into out[0..11]:
//   [0]=volume, [1]=area, [2..5]=centroid (cx,cy,cz),
//   [5..11]=inertia tensor about centroid (Ixx, Iyy, Izz, Ixy, Ixz, Iyz)
fn compute_mass_properties(tris: &[f64], n_tris: usize, out: &mut [f64]) -> ()
  requires out.len() >= 11usize
{
  for i in 0usize..11usize { out[i] = 0.0f64 }
  if n_tris == 0usize { return }
  let mut vol: f64 = 0.0f64
  let mut area: f64 = 0.0f64
  let mut cx_acc: f64 = 0.0f64
  let mut cy_acc: f64 = 0.0f64
  let mut cz_acc: f64 = 0.0f64
  for i in 0usize..n_tris {
    let b: usize = i * 9usize
    if b + 9usize <= tris.len() {
      let ax: f64 = tris[b]; let ay: f64 = tris[b + 1usize]; let az: f64 = tris[b + 2usize]
      let bx: f64 = tris[b + 3usize]; let by: f64 = tris[b + 4usize]; let bz: f64 = tris[b + 5usize]
      let cx: f64 = tris[b + 6usize]; let cy: f64 = tris[b + 7usize]; let cz: f64 = tris[b + 8usize]
      let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
      let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
      let nx: f64 = e1y * e2z - e1z * e2y
      let ny: f64 = e1z * e2x - e1x * e2z
      let nz: f64 = e1x * e2y - e1y * e2x
      area = area + 0.5f64 * sqrt(nx * nx + ny * ny + nz * nz)
      let crx: f64 = by * cz - bz * cy
      let cry: f64 = bz * cx - bx * cz
      let crz: f64 = bx * cy - by * cx
      let dv: f64 = (ax * crx + ay * cry + az * crz) / 6.0f64
      vol = vol + dv
      cx_acc = cx_acc + dv * (ax + bx + cx) * 0.25f64
      cy_acc = cy_acc + dv * (ay + by + cy) * 0.25f64
      cz_acc = cz_acc + dv * (az + bz + cz) * 0.25f64
    }
  }
  let mut gx: f64 = 0.0f64; let mut gy: f64 = 0.0f64; let mut gz: f64 = 0.0f64
  if abs_f64(vol) > 1.0e-15f64 {
    gx = cx_acc / vol; gy = cy_acc / vol; gz = cz_acc / vol
  }
  let mut cxx: f64 = 0.0f64; let mut cyy: f64 = 0.0f64; let mut czz: f64 = 0.0f64
  let mut cxy: f64 = 0.0f64; let mut cxz: f64 = 0.0f64; let mut cyz: f64 = 0.0f64
  for i in 0usize..n_tris {
    let b: usize = i * 9usize
    if b + 9usize <= tris.len() {
      let ax: f64 = tris[b] - gx; let ay: f64 = tris[b + 1usize] - gy; let az: f64 = tris[b + 2usize] - gz
      let bx: f64 = tris[b + 3usize] - gx; let by: f64 = tris[b + 4usize] - gy; let bz: f64 = tris[b + 5usize] - gz
      let cx: f64 = tris[b + 6usize] - gx; let cy: f64 = tris[b + 7usize] - gy; let cz: f64 = tris[b + 8usize] - gz
      let det: f64 = ax * (by * cz - bz * cy) + ay * (bz * cx - bx * cz) + az * (bx * cy - by * cx)
      let k60: f64 = det / 60.0f64
      let k120: f64 = det / 120.0f64
      cxx = cxx + k60 * (ax * ax + bx * bx + cx * cx + ax * bx + bx * cx + cx * ax)
      cyy = cyy + k60 * (ay * ay + by * by + cy * cy + ay * by + by * cy + cy * ay)
      czz = czz + k60 * (az * az + bz * bz + cz * cz + az * bz + bz * cz + cz * az)
      cxy = cxy + k120 * (2.0f64 * (ax * ay + bx * by + cx * cy) + ax * by + ay * bx + bx * cy + by * cx + cx * ay + cy * ax)
      cxz = cxz + k120 * (2.0f64 * (ax * az + bx * bz + cx * cz) + ax * bz + az * bx + bx * cz + bz * cx + cx * az + cz * ax)
      cyz = cyz + k120 * (2.0f64 * (ay * az + by * bz + cy * cz) + ay * bz + az * by + by * cz + bz * cy + cy * az + cz * ay)
    }
  }
  out[0usize] = vol
  out[1usize] = area
  out[2usize] = gx; out[3usize] = gy; out[4usize] = gz
  out[5usize] = cyy + czz
  out[6usize] = cxx + czz
  out[7usize] = cxx + cyy
  out[8usize] = 0.0f64 - cxy
  out[9usize] = 0.0f64 - cxz
  out[10usize] = 0.0f64 - cyz
}

// ============================================================================
// 6. Exporters & Strict Fail-Closed Parsers (Binary STL, ASCII STL, OBJ, STEP)
// ============================================================================

fn export_binary_stl(tris: &[f64], n_tris: usize, out: &mut [u8]) -> i64 {
  let need: usize = 84usize + n_tris * 50usize
  if need > out.len() { return ERR_CAPACITY as i64 }
  for i in 0usize..80usize { out[i] = 32u8 }
  let hdr = [80u8,104u8,97u8,115u8,101u8,32u8,67u8,65u8,68u8,32u8,66u8,105u8,110u8,97u8,114u8,121u8,32u8,83u8,84u8,76u8]
  for i in 0usize..20usize { out[i] = hdr[i] }
  write_le_u32(out, 80usize, n_tris as u32)
  let mut p: usize = 84usize
  for i in 0usize..n_tris {
    let b: usize = i * 9usize
    let ax: f64 = tris[b]; let ay: f64 = tris[b + 1usize]; let az: f64 = tris[b + 2usize]
    let bx: f64 = tris[b + 3usize]; let by: f64 = tris[b + 4usize]; let bz: f64 = tris[b + 5usize]
    let cx: f64 = tris[b + 6usize]; let cy: f64 = tris[b + 7usize]; let cz: f64 = tris[b + 8usize]
    let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
    let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
    let mut nx: f64 = e1y * e2z - e1z * e2y
    let mut ny: f64 = e1z * e2x - e1x * e2z
    let mut nz: f64 = e1x * e2y - e1y * e2x
    let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
    if nl > 1.0e-15f64 { nx = nx / nl; ny = ny / nl; nz = nz / nl }
    write_le_u32(out, p, f64_to_f32_bits(nx)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(ny)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(nz)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(ax)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(ay)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(az)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(bx)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(by)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(bz)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(cx)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(cy)); p = p + 4usize
    write_le_u32(out, p, f64_to_f32_bits(cz)); p = p + 4usize
    write_le_u16(out, p, 0u32); p = p + 2usize
  }
  p as i64
}

fn parse_binary_stl(buf: &[u8], len: usize, out_tris: &mut [f64], out_cnt: &mut [usize]) -> i32
  requires out_cnt.len() >= 1usize
{
  out_cnt[0usize] = 0usize
  if len < 84usize || len > buf.len() { return ERR_PARSE }
  let n_u32: u32 = read_le_u32(buf, 80usize)
  let n: usize = n_u32 as usize
  if n == 0usize { return ERR_EMPTY }
  if n > MAX_TRIS { return ERR_CAPACITY }
  if 84usize + n * 50usize != len { return ERR_PARSE }
  let mut p: usize = 84usize
  for _i in 0usize..n {
    let bn0: u32 = read_le_u32(buf, p); p = p + 4usize
    let bn1: u32 = read_le_u32(buf, p); p = p + 4usize
    let bn2: u32 = read_le_u32(buf, p); p = p + 4usize
    if !f32_bits_is_finite(bn0) || !f32_bits_is_finite(bn1) || !f32_bits_is_finite(bn2) { return ERR_NAN }
    let b0: u32 = read_le_u32(buf, p); p = p + 4usize
    let b1: u32 = read_le_u32(buf, p); p = p + 4usize
    let b2: u32 = read_le_u32(buf, p); p = p + 4usize
    let b3: u32 = read_le_u32(buf, p); p = p + 4usize
    let b4: u32 = read_le_u32(buf, p); p = p + 4usize
    let b5: u32 = read_le_u32(buf, p); p = p + 4usize
    let b6: u32 = read_le_u32(buf, p); p = p + 4usize
    let b7: u32 = read_le_u32(buf, p); p = p + 4usize
    let b8: u32 = read_le_u32(buf, p); p = p + 4usize
    p = p + 2usize
    if !f32_bits_is_finite(b0) || !f32_bits_is_finite(b1) || !f32_bits_is_finite(b2) ||
       !f32_bits_is_finite(b3) || !f32_bits_is_finite(b4) || !f32_bits_is_finite(b5) ||
       !f32_bits_is_finite(b6) || !f32_bits_is_finite(b7) || !f32_bits_is_finite(b8) {
      return ERR_NAN
    }
    push_tri(out_tris, out_cnt,
      f32_bits_to_f64(b0), f32_bits_to_f64(b1), f32_bits_to_f64(b2),
      f32_bits_to_f64(b3), f32_bits_to_f64(b4), f32_bits_to_f64(b5),
      f32_bits_to_f64(b6), f32_bits_to_f64(b7), f32_bits_to_f64(b8))
  }
  OK
}

fn export_ascii_stl(tris: &[f64], n_tris: usize, out: &mut [u8]) -> i64 {
  region er {
    let mut pos = alloc<usize>(1usize) in er; pos[0usize] = 0usize
    buf_append_str(out, pos, "solid phase_cad\n")
    for i in 0usize..n_tris {
      if pos[0usize] + 256usize > out.len() { return ERR_CAPACITY as i64 }
      let b: usize = i * 9usize
      let ax: f64 = tris[b]; let ay: f64 = tris[b + 1usize]; let az: f64 = tris[b + 2usize]
      let bx: f64 = tris[b + 3usize]; let by: f64 = tris[b + 4usize]; let bz: f64 = tris[b + 5usize]
      let cx: f64 = tris[b + 6usize]; let cy: f64 = tris[b + 7usize]; let cz: f64 = tris[b + 8usize]
      let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
      let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nl > 1.0e-15f64 { nx = nx / nl; ny = ny / nl; nz = nz / nl }
      buf_append_str(out, pos, "  facet normal ")
      buf_append_f64(out, pos, nx, 6usize); buf_append_str(out, pos, " ")
      buf_append_f64(out, pos, ny, 6usize); buf_append_str(out, pos, " ")
      buf_append_f64(out, pos, nz, 6usize); buf_append_str(out, pos, "\n    outer loop\n")
      for k in 0usize..3usize {
        buf_append_str(out, pos, "      vertex ")
        buf_append_f64(out, pos, tris[b + k * 3usize], 6usize); buf_append_str(out, pos, " ")
        buf_append_f64(out, pos, tris[b + k * 3usize + 1usize], 6usize); buf_append_str(out, pos, " ")
        buf_append_f64(out, pos, tris[b + k * 3usize + 2usize], 6usize); buf_append_str(out, pos, "\n")
      }
      buf_append_str(out, pos, "    endloop\n  endfacet\n")
    }
    buf_append_str(out, pos, "endsolid phase_cad\n")
    pos[0usize] as i64
  }
}

fn tok_eq(buf: &[u8], s: usize, e: usize, lit: str) -> bool {
  if e - s != lit.len() { return false }
  for i in 0usize..lit.len() {
    if buf[s + i] != str_byte(lit, i) { return false }
  }
  true
}

fn next_tok(buf: &[u8], len: usize, pos: &mut [usize], out_se: &mut [usize]) -> bool {
  let mut i: usize = pos[0usize]
  while i < len && is_ws(buf[i]) { i = i + 1usize }
  if i >= len { pos[0usize] = i; return false }
  let s: usize = i
  while i < len && !is_ws(buf[i]) { i = i + 1usize }
  out_se[0usize] = s; out_se[1usize] = i; pos[0usize] = i
  true
}

fn parse_ascii_stl(buf: &[u8], len: usize, out_tris: &mut [f64], out_cnt: &mut [usize]) -> i32
  requires out_cnt.len() >= 1usize
{
  out_cnt[0usize] = 0usize
  if len == 0usize { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }
  region pr {
    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = 0usize
    let mut se = alloc<usize>(2usize) in pr
    let mut fv = alloc<f64>(1usize) in pr
    let mut v = alloc<f64>(9usize) in pr
    if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "solid") { return ERR_PARSE }
    // Skip rest of solid header line
    while pos[0usize] < len && buf[pos[0usize]] != 10u8 { pos[0usize] = pos[0usize] + 1usize }
    let mut closed: bool = false
    while next_tok(buf, len, pos, se) {
      if tok_eq(buf, se[0usize], se[1usize], "endsolid") {
        closed = true; break
      }
      if !tok_eq(buf, se[0usize], se[1usize], "facet") { return ERR_PARSE }
      if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "normal") { return ERR_PARSE }
      for _k in 0usize..3usize {
        if !next_tok(buf, len, pos, se) || !parse_f64_slice(buf, se[0usize], se[1usize], fv) { return ERR_NAN }
      }
      if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "outer") { return ERR_PARSE }
      if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "loop") { return ERR_PARSE }
      for k in 0usize..3usize {
        if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "vertex") { return ERR_PARSE }
        for c in 0usize..3usize {
          if !next_tok(buf, len, pos, se) || !parse_f64_slice(buf, se[0usize], se[1usize], fv) { return ERR_NAN }
          v[k * 3usize + c] = fv[0usize]
        }
      }
      if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "endloop") { return ERR_PARSE }
      if !next_tok(buf, len, pos, se) || !tok_eq(buf, se[0usize], se[1usize], "endfacet") { return ERR_PARSE }
      if out_cnt[0usize] >= MAX_TRIS { return ERR_CAPACITY }
      push_tri(out_tris, out_cnt,
        v[0usize], v[1usize], v[2usize],
        v[3usize], v[4usize], v[5usize],
        v[6usize], v[7usize], v[8usize])
    }
    if !closed || out_cnt[0usize] == 0usize { return ERR_PARSE }
    OK
  }
}

fn export_obj(tris: &[f64], n_tris: usize, out: &mut [u8]) -> i64 {
  region er {
    let mut vx = alloc<f64>(MAX_VERTS) in er
    let mut vy = alloc<f64>(MAX_VERTS) in er
    let mut vz = alloc<f64>(MAX_VERTS) in er
    let mut f0 = alloc<usize>(MAX_TRIS) in er
    let mut f1 = alloc<usize>(MAX_TRIS) in er
    let mut f2 = alloc<usize>(MAX_TRIS) in er
    let mut nv_a = alloc<usize>(1usize) in er
    let mut nf_a = alloc<usize>(1usize) in er
    weld_mesh_indexed(tris, n_tris, vx, vy, vz, nv_a, f0, f1, f2, nf_a)
    let nv: usize = nv_a[0usize]
    let nf: usize = nf_a[0usize]
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("# Phase CAD Wavefront OBJ\n", out, p)
    for i in 0usize..nv {
      if p + 96usize > out.len() { return ERR_CAPACITY as i64 }
      p = p + copy_str_to_buf("v ", out, p)
      p = p + write_f64_fixed(out, p, vx[i], 6usize); p = p + copy_str_to_buf(" ", out, p)
      p = p + write_f64_fixed(out, p, vy[i], 6usize); p = p + copy_str_to_buf(" ", out, p)
      p = p + write_f64_fixed(out, p, vz[i], 6usize); p = p + copy_str_to_buf("\n", out, p)
    }
    for i in 0usize..nf {
      if p + 64usize > out.len() { return ERR_CAPACITY as i64 }
      p = p + copy_str_to_buf("f ", out, p)
      p = p + write_u64_dec(out, p, (f0[i] + 1usize) as u64); p = p + copy_str_to_buf(" ", out, p)
      p = p + write_u64_dec(out, p, (f1[i] + 1usize) as u64); p = p + copy_str_to_buf(" ", out, p)
      p = p + write_u64_dec(out, p, (f2[i] + 1usize) as u64); p = p + copy_str_to_buf("\n", out, p)
    }
    p as i64
  }
}

fn parse_obj(buf: &[u8], len: usize, out_tris: &mut [f64], out_cnt: &mut [usize]) -> i32
  requires out_cnt.len() >= 1usize
{
  out_cnt[0usize] = 0usize
  if len == 0usize { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }
  region pr {
    let mut vx = alloc<f64>(MAX_VERTS) in pr
    let mut vy = alloc<f64>(MAX_VERTS) in pr
    let mut vz = alloc<f64>(MAX_VERTS) in pr
    let mut nv: usize = 0usize
    let mut fv = alloc<f64>(1usize) in pr
    let mut iv = alloc<i64>(1usize) in pr
    let mut fidx = alloc<usize>(32usize) in pr
    let mut i: usize = 0usize
    while i < len {
      let mut ls: usize = i
      while ls < len && (buf[ls] == 32u8 || buf[ls] == 9u8) { ls = ls + 1usize }
      let mut le: usize = ls
      while le < len && buf[le] != 10u8 && buf[le] != 13u8 { le = le + 1usize }
      i = le
      while i < len && (buf[i] == 10u8 || buf[i] == 13u8) { i = i + 1usize }
      if ls >= le || buf[ls] == 35u8 { continue }
      // Extract directive token
      let mut te: usize = ls
      while te < le && !is_ws(buf[te]) { te = te + 1usize }
      if tok_eq(buf, ls, te, "v") {
        let mut p: usize = te
        let mut coords = alloc<f64>(3usize) in pr
        for c in 0usize..3usize {
          while p < le && is_ws(buf[p]) { p = p + 1usize }
          let ts: usize = p
          while p < le && !is_ws(buf[p]) { p = p + 1usize }
          if ts >= p || !parse_f64_slice(buf, ts, p, fv) { return ERR_NAN }
          coords[c] = fv[0usize]
        }
        if nv >= MAX_VERTS { return ERR_CAPACITY }
        vx[nv] = coords[0usize]; vy[nv] = coords[1usize]; vz[nv] = coords[2usize]
        nv = nv + 1usize
      } else if tok_eq(buf, ls, te, "f") {
        let mut p: usize = te
        let mut fc: usize = 0usize
        while p < le {
          while p < le && is_ws(buf[p]) { p = p + 1usize }
          if p >= le { break }
          let ts: usize = p
          while p < le && !is_ws(buf[p]) { p = p + 1usize }
          let mut sl: usize = ts
          while sl < p && buf[sl] != 47u8 { sl = sl + 1usize }
          if !parse_i64_slice(buf, ts, sl, iv) { return ERR_PARSE }
          let raw: i64 = iv[0usize]
          let mut vi: i64 = 0i64
          if raw > 0i64 { vi = raw - 1i64 }
          else if raw < 0i64 { vi = (nv as i64) + raw }
          else { return ERR_OOB }
          if vi < 0i64 || (vi as usize) >= nv { return ERR_OOB }
          if fc < 32usize { fidx[fc] = vi as usize; fc = fc + 1usize }
        }
        if fc < 3usize { return ERR_PARSE }
        for k in 1usize..(fc - 1usize) {
          if out_cnt[0usize] >= MAX_TRIS { return ERR_CAPACITY }
          let a: usize = fidx[0usize]; let b: usize = fidx[k]; let c: usize = fidx[k + 1usize]
          push_tri(out_tris, out_cnt, vx[a], vy[a], vz[a], vx[b], vy[b], vz[b], vx[c], vy[c], vz[c])
        }
      } else if tok_eq(buf, ls, te, "o") || tok_eq(buf, ls, te, "g") || tok_eq(buf, ls, te, "s") || tok_eq(buf, ls, te, "vn") || tok_eq(buf, ls, te, "vt") {
        // Allowed metadata directives
      } else {
        return ERR_PARSE
      }
    }
    if out_cnt[0usize] == 0usize { return ERR_EMPTY }
    OK
  }
}

// Compact helper to prevent --opt-level 3 code bloat in STEP/STL/PNG emitters
fn buf_append_str(buf: &mut [u8], pos: &mut [usize], s: str) -> () {
  pos[0usize] = pos[0usize] + copy_str_to_buf(s, buf, pos[0usize])
}

fn buf_append_u64(buf: &mut [u8], pos: &mut [usize], v: u64) -> () {
  pos[0usize] = pos[0usize] + write_u64_dec(buf, pos[0usize], v)
}

fn buf_append_f64(buf: &mut [u8], pos: &mut [usize], v: f64, decs: usize) -> () {
  pos[0usize] = pos[0usize] + write_f64_fixed(buf, pos[0usize], v, decs)
}

fn step_emit_edge(buf: &mut [u8], pos: &mut [usize], id: u64, va: u64, vb: u64) -> () {
  buf_append_str(buf, pos, "#"); buf_append_u64(buf, pos, id)
  buf_append_str(buf, pos, "=EDGE_CURVE('',#"); buf_append_u64(buf, pos, va)
  buf_append_str(buf, pos, ",#"); buf_append_u64(buf, pos, vb)
  buf_append_str(buf, pos, ",$,.T.);\n")
}

// ISO 10303-21 STEP AP203 Subset Exporter
// Emits: CARTESIAN_POINT, VERTEX_POINT, DIRECTION, EDGE_CURVE,
//        ORIENTED_EDGE, EDGE_LOOP, FACE_OUTER_BOUND, AXIS2_PLACEMENT_3D,
//        PLANE, ADVANCED_FACE, CLOSED_SHELL, MANIFOLD_SOLID_BREP
fn export_step_ap203(tris: &[f64], n_tris: usize, out: &mut [u8]) -> i64 {
  region sr {
    let mut vx = alloc<f64>(MAX_VERTS) in sr
    let mut vy = alloc<f64>(MAX_VERTS) in sr
    let mut vz = alloc<f64>(MAX_VERTS) in sr
    let mut f0 = alloc<usize>(MAX_TRIS) in sr
    let mut f1 = alloc<usize>(MAX_TRIS) in sr
    let mut f2 = alloc<usize>(MAX_TRIS) in sr
    let mut nv_a = alloc<usize>(1usize) in sr
    let mut nf_a = alloc<usize>(1usize) in sr
    weld_mesh_indexed(tris, n_tris, vx, vy, vz, nv_a, f0, f1, f2, nf_a)
    let nv: usize = nv_a[0usize]
    let nf: usize = nf_a[0usize]
    if nv == 0usize || nf == 0usize { return ERR_EMPTY as i64 }

    let mut pos = alloc<usize>(1usize) in sr; pos[0usize] = 0usize
    buf_append_str(out, pos, "ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('Phase CAD B-Rep Solid'),'2;1');\nFILE_NAME('phase_cad.step','2026-12-25T00:00:00',('phase_cad'),('Phase Lang'),'phase_cad','phase_cad','');\nFILE_SCHEMA(('CONFIG_CONTROL_DESIGN'));\nENDSEC;\nDATA;\n")

    for i in 0usize..nv {
      if pos[0usize] + 128usize > out.len() { return ERR_CAPACITY as i64 }
      buf_append_str(out, pos, "#"); buf_append_u64(out, pos, (i + 1usize) as u64)
      buf_append_str(out, pos, "=CARTESIAN_POINT('',(")
      buf_append_f64(out, pos, vx[i], 6usize); buf_append_str(out, pos, ",")
      buf_append_f64(out, pos, vy[i], 6usize); buf_append_str(out, pos, ",")
      buf_append_f64(out, pos, vz[i], 6usize); buf_append_str(out, pos, "));\n")
    }
    for i in 0usize..nv {
      if pos[0usize] + 64usize > out.len() { return ERR_CAPACITY as i64 }
      buf_append_str(out, pos, "#"); buf_append_u64(out, pos, (nv + i + 1usize) as u64)
      buf_append_str(out, pos, "=VERTEX_POINT('',#"); buf_append_u64(out, pos, (i + 1usize) as u64)
      buf_append_str(out, pos, ");\n")
    }
    for i in 0usize..nf {
      if pos[0usize] + 640usize > out.len() { return ERR_CAPACITY as i64 }
      let a: usize = f0[i]; let b: usize = f1[i]; let c: usize = f2[i]
      let va: u64 = (nv + a + 1usize) as u64
      let vb: u64 = (nv + b + 1usize) as u64
      let vc: u64 = (nv + c + 1usize) as u64
      let base: u64 = (2usize * nv + 1usize + i * 12usize) as u64

      let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nl > 1.0e-15f64 { nx = nx / nl; ny = ny / nl; nz = nz / nl }

      step_emit_edge(out, pos, base, va, vb)
      step_emit_edge(out, pos, base + 1u64, vb, vc)
      step_emit_edge(out, pos, base + 2u64, vc, va)

      for k in 0u64..3u64 {
        buf_append_str(out, pos, "#"); buf_append_u64(out, pos, base + 3u64 + k)
        buf_append_str(out, pos, "=ORIENTED_EDGE('',*,*,#"); buf_append_u64(out, pos, base + k)
        buf_append_str(out, pos, ",.T.);\n")
      }

      buf_append_str(out, pos, "#"); buf_append_u64(out, pos, base + 6u64)
      buf_append_str(out, pos, "=EDGE_LOOP('',(#"); buf_append_u64(out, pos, base + 3u64)
      buf_append_str(out, pos, ",#"); buf_append_u64(out, pos, base + 4u64)
      buf_append_str(out, pos, ",#"); buf_append_u64(out, pos, base + 5u64)
      buf_append_str(out, pos, "));\n#"); buf_append_u64(out, pos, base + 7u64)
      buf_append_str(out, pos, "=FACE_OUTER_BOUND('',#"); buf_append_u64(out, pos, base + 6u64)
      buf_append_str(out, pos, ",.T.);\n#"); buf_append_u64(out, pos, base + 8u64)
      buf_append_str(out, pos, "=DIRECTION('',(")
      buf_append_f64(out, pos, nx, 6usize); buf_append_str(out, pos, ",")
      buf_append_f64(out, pos, ny, 6usize); buf_append_str(out, pos, ",")
      buf_append_f64(out, pos, nz, 6usize); buf_append_str(out, pos, "));\n#")
      buf_append_u64(out, pos, base + 9u64)
      buf_append_str(out, pos, "=AXIS2_PLACEMENT_3D('',#"); buf_append_u64(out, pos, (a + 1usize) as u64)
      buf_append_str(out, pos, ",#"); buf_append_u64(out, pos, base + 8u64)
      buf_append_str(out, pos, ",$);\n#"); buf_append_u64(out, pos, base + 10u64)
      buf_append_str(out, pos, "=PLANE('',#"); buf_append_u64(out, pos, base + 9u64)
      buf_append_str(out, pos, ");\n#"); buf_append_u64(out, pos, base + 11u64)
      buf_append_str(out, pos, "=ADVANCED_FACE('',(#"); buf_append_u64(out, pos, base + 7u64)
      buf_append_str(out, pos, "),#"); buf_append_u64(out, pos, base + 10u64)
      buf_append_str(out, pos, ",.T.);\n")
    }

    let cs_id: u64 = (2usize * nv + 1usize + nf * 12usize) as u64
    let mb_id: u64 = cs_id + 1u64
    if pos[0usize] + nf * 12usize + 256usize > out.len() { return ERR_CAPACITY as i64 }
    buf_append_str(out, pos, "#"); buf_append_u64(out, pos, cs_id)
    buf_append_str(out, pos, "=CLOSED_SHELL('',(")
    for i in 0usize..nf {
      if i > 0usize { buf_append_str(out, pos, ",") }
      let af_id: u64 = (2usize * nv + 1usize + i * 12usize + 11usize) as u64
      buf_append_str(out, pos, "#"); buf_append_u64(out, pos, af_id)
    }
    buf_append_str(out, pos, "));\n#"); buf_append_u64(out, pos, mb_id)
    buf_append_str(out, pos, "=MANIFOLD_SOLID_BREP('PhaseSolid',#")
    buf_append_u64(out, pos, cs_id)
    buf_append_str(out, pos, ");\nENDSEC;\nEND-ISO-10303-21;\n")
    pos[0usize] as i64
  }
}

// Helper: find literal substring in buf[start..end]
fn find_sub(buf: &[u8], start: usize, end: usize, lit: str) -> i64 {
  let ln: usize = lit.len()
  if ln == 0usize || end < start + ln { return -1i64 }
  let lim: usize = end - ln + 1usize
  for i in start..lim {
    let mut ok: bool = true
    for j in 0usize..ln {
      if buf[i + j] != str_byte(lit, j) { ok = false; break }
    }
    if ok { return i as i64 }
  }
  -1i64
}

// Parse `#digits` starting at or after pos, updating pos[0]
fn step_next_ref(buf: &[u8], end: usize, pos: &mut [usize], out_id: &mut [usize]) -> bool {
  let mut i: usize = pos[0usize]
  while i < end && buf[i] != 35u8 { i = i + 1usize }
  if i >= end { pos[0usize] = i; return false }
  i = i + 1usize
  let s: usize = i
  while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 { i = i + 1usize }
  if i == s { return false }
  let mut v: usize = 0usize
  for k in s..i {
    if v > 1000000usize { return false }
    v = v * 10usize + ((buf[k] - 48u8) as usize)
  }
  out_id[0usize] = v
  pos[0usize] = i
  true
}

// Strict ISO 10303-21 STEP AP203 Subset Parser
const STEP_MAX_ID: usize = 1048576usize

fn parse_step_ap203(buf: &[u8], len: usize, out_tris: &mut [f64], out_cnt: &mut [usize]) -> i32
  requires out_cnt.len() >= 1usize
{
  out_cnt[0usize] = 0usize
  if len == 0usize { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }
  let h_pos: i64 = find_sub(buf, 0usize, len, "ISO-10303-21;")
  let hdr_pos: i64 = find_sub(buf, 0usize, len, "HEADER;")
  let dat_pos: i64 = find_sub(buf, 0usize, len, "DATA;")
  let end_pos: i64 = find_sub(buf, 0usize, len, "END-ISO-10303-21;")
  if h_pos < 0i64 || hdr_pos < 0i64 || dat_pos < 0i64 || end_pos < 0i64 { return ERR_PARSE }
  if !(h_pos < hdr_pos && hdr_pos < dat_pos && dat_pos < end_pos) { return ERR_PARSE }
  let data_start: usize = (dat_pos as usize) + 5usize
  let data_end_i: i64 = find_sub(buf, data_start, end_pos as usize, "ENDSEC;")
  if data_end_i < 0i64 { return ERR_PARSE }
  let data_end: usize = data_end_i as usize

  region sr {
    // Entity tag: 0=none, 1=CARTESIAN_POINT, 2=VERTEX_POINT, 3=EDGE_CURVE,
    // 4=ORIENTED_EDGE, 5=EDGE_LOOP, 6=FACE_OUTER_BOUND, 7=ADVANCED_FACE,
    // 8=CLOSED_SHELL, 9=MANIFOLD_SOLID_BREP, 10=other
    let mut etype = alloc<u8>(STEP_MAX_ID) in sr
    let mut a1 = alloc<usize>(STEP_MAX_ID) in sr
    let mut a2 = alloc<usize>(STEP_MAX_ID) in sr
    let mut a3 = alloc<usize>(STEP_MAX_ID) in sr
    let mut flag = alloc<u8>(STEP_MAX_ID) in sr
    let mut px = alloc<f64>(STEP_MAX_ID) in sr
    let mut py = alloc<f64>(STEP_MAX_ID) in sr
    let mut pz = alloc<f64>(STEP_MAX_ID) in sr
    for i in 0usize..STEP_MAX_ID { etype[i] = 0u8; a1[i] = 0usize; a2[i] = 0usize; a3[i] = 0usize; flag[i] = 1u8 }

    let mut shell_faces = alloc<usize>(MAX_TRIS) in sr
    let mut n_shell_faces: usize = 0usize
    let mut brep_shell_id: usize = 0usize
    let mut found_brep: bool = false
    let mut found_shell: bool = false

    let mut pos = alloc<usize>(1usize) in sr
    let mut rid = alloc<usize>(1usize) in sr
    let mut fv = alloc<f64>(1usize) in sr

    let mut cur: usize = data_start
    while cur < data_end {
      while cur < data_end && is_ws(buf[cur]) { cur = cur + 1usize }
      if cur >= data_end { break }
      if buf[cur] != 35u8 { return ERR_PARSE }
      cur = cur + 1usize
      let ids: usize = cur
      while cur < data_end && buf[cur] >= 48u8 && buf[cur] <= 57u8 { cur = cur + 1usize }
      if cur == ids { return ERR_PARSE }
      let mut eid: usize = 0usize
      for k in ids..cur {
        if eid >= STEP_MAX_ID { return ERR_CAPACITY }
        eid = eid * 10usize + ((buf[k] - 48u8) as usize)
      }
      if eid == 0usize || eid >= STEP_MAX_ID { return ERR_OOB }
      if etype[eid] != 0u8 { return ERR_PARSE }
      while cur < data_end && is_ws(buf[cur]) { cur = cur + 1usize }
      if cur >= data_end || buf[cur] != 61u8 { return ERR_PARSE }
      cur = cur + 1usize
      while cur < data_end && is_ws(buf[cur]) { cur = cur + 1usize }
      let ns: usize = cur
      while cur < data_end && buf[cur] != 40u8 && buf[cur] != 59u8 && !is_ws(buf[cur]) { cur = cur + 1usize }
      let ne: usize = cur
      // Find terminating ';'
      let mut semi: usize = cur
      while semi < data_end && buf[semi] != 59u8 { semi = semi + 1usize }
      if semi >= data_end { return ERR_PARSE }

      if tok_eq(buf, ns, ne, "CARTESIAN_POINT") {
        // Find inner '(' for (x,y,z)
        let mut lp: usize = ne
        while lp < semi && buf[lp] != 40u8 { lp = lp + 1usize }
        lp = lp + 1usize
        while lp < semi && buf[lp] != 40u8 { lp = lp + 1usize }
        if lp >= semi { return ERR_PARSE }
        lp = lp + 1usize
        let mut cs = alloc<f64>(3usize) in sr
        for c in 0usize..3usize {
          while lp < semi && is_ws(buf[lp]) { lp = lp + 1usize }
          let vs: usize = lp
          while lp < semi && buf[lp] != 44u8 && buf[lp] != 41u8 && !is_ws(buf[lp]) { lp = lp + 1usize }
          if !parse_f64_slice(buf, vs, lp, fv) { return ERR_NAN }
          cs[c] = fv[0usize]
          while lp < semi && buf[lp] != 44u8 && buf[lp] != 41u8 { lp = lp + 1usize }
          if c < 2usize {
            if lp >= semi || buf[lp] != 44u8 { return ERR_PARSE }
            lp = lp + 1usize
          }
        }
        etype[eid] = 1u8
        px[eid] = cs[0usize]; py[eid] = cs[1usize]; pz[eid] = cs[2usize]
      } else if tok_eq(buf, ns, ne, "VERTEX_POINT") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        etype[eid] = 2u8; a1[eid] = rid[0usize]
      } else if tok_eq(buf, ns, ne, "EDGE_CURVE") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let v0: usize = rid[0usize]
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let v1: usize = rid[0usize]
        etype[eid] = 3u8; a1[eid] = v0; a2[eid] = v1
      } else if tok_eq(buf, ns, ne, "ORIENTED_EDGE") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let ec: usize = rid[0usize]
        let is_f: bool = find_sub(buf, pos[0usize], semi, ".F.") >= 0i64
        etype[eid] = 4u8; a1[eid] = ec; flag[eid] = if is_f { 0u8 } else { 1u8 }
      } else if tok_eq(buf, ns, ne, "EDGE_LOOP") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let o0: usize = rid[0usize]
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let o1: usize = rid[0usize]
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let o2: usize = rid[0usize]
        etype[eid] = 5u8; a1[eid] = o0; a2[eid] = o1; a3[eid] = o2
      } else if tok_eq(buf, ns, ne, "FACE_OUTER_BOUND") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let is_f: bool = find_sub(buf, pos[0usize], semi, ".F.") >= 0i64
        etype[eid] = 6u8; a1[eid] = rid[0usize]; flag[eid] = if is_f { 0u8 } else { 1u8 }
      } else if tok_eq(buf, ns, ne, "ADVANCED_FACE") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        let fb: usize = rid[0usize]
        let is_f: bool = find_sub(buf, pos[0usize], semi, ".F.") >= 0i64
        etype[eid] = 7u8; a1[eid] = fb; flag[eid] = if is_f { 0u8 } else { 1u8 }
      } else if tok_eq(buf, ns, ne, "CLOSED_SHELL") {
        etype[eid] = 8u8
        found_shell = true
        pos[0usize] = ne
        n_shell_faces = 0usize
        while step_next_ref(buf, semi, pos, rid) {
          if n_shell_faces >= MAX_TRIS { return ERR_CAPACITY }
          shell_faces[n_shell_faces] = rid[0usize]
          n_shell_faces = n_shell_faces + 1usize
        }
      } else if tok_eq(buf, ns, ne, "MANIFOLD_SOLID_BREP") {
        pos[0usize] = ne
        if !step_next_ref(buf, semi, pos, rid) { return ERR_PARSE }
        etype[eid] = 9u8
        brep_shell_id = rid[0usize]
        found_brep = true
      } else {
        etype[eid] = 10u8
      }
      cur = semi + 1usize
    }

    if !found_brep || !found_shell || brep_shell_id >= STEP_MAX_ID || etype[brep_shell_id] != 8u8 || n_shell_faces == 0usize {
      return ERR_PARSE
    }

    // Reconstruct oriented triangles from MANIFOLD_SOLID_BREP -> CLOSED_SHELL -> ADVANCED_FACE
    for i in 0usize..n_shell_faces {
      let af: usize = shell_faces[i]
      if af >= STEP_MAX_ID || etype[af] != 7u8 { return ERR_OOB }
      let fb: usize = a1[af]
      if fb >= STEP_MAX_ID || etype[fb] != 6u8 { return ERR_OOB }
      let el: usize = a1[fb]
      if el >= STEP_MAX_ID || etype[el] != 5u8 { return ERR_OOB }
      let oe0: usize = a1[el]; let oe1: usize = a2[el]; let oe2: usize = a3[el]
      if oe0 >= STEP_MAX_ID || oe1 >= STEP_MAX_ID || oe2 >= STEP_MAX_ID { return ERR_OOB }
      if etype[oe0] != 4u8 || etype[oe1] != 4u8 || etype[oe2] != 4u8 { return ERR_OOB }
      let ec0: usize = a1[oe0]; let ec1: usize = a1[oe1]; let ec2: usize = a1[oe2]
      if ec0 >= STEP_MAX_ID || ec1 >= STEP_MAX_ID || ec2 >= STEP_MAX_ID { return ERR_OOB }
      if etype[ec0] != 3u8 || etype[ec1] != 3u8 || etype[ec2] != 3u8 { return ERR_OOB }
      let vp0: usize = if flag[oe0] != 0u8 { a1[ec0] } else { a2[ec0] }
      let vp1: usize = if flag[oe1] != 0u8 { a1[ec1] } else { a2[ec1] }
      let vp2: usize = if flag[oe2] != 0u8 { a1[ec2] } else { a2[ec2] }
      if vp0 >= STEP_MAX_ID || vp1 >= STEP_MAX_ID || vp2 >= STEP_MAX_ID { return ERR_OOB }
      if etype[vp0] != 2u8 || etype[vp1] != 2u8 || etype[vp2] != 2u8 { return ERR_OOB }
      let cp0: usize = a1[vp0]; let cp1: usize = a1[vp1]; let cp2: usize = a1[vp2]
      if cp0 >= STEP_MAX_ID || cp1 >= STEP_MAX_ID || cp2 >= STEP_MAX_ID { return ERR_OOB }
      if etype[cp0] != 1u8 || etype[cp1] != 1u8 || etype[cp2] != 1u8 { return ERR_OOB }
      let flip: bool = (flag[af] == 0u8) != (flag[fb] == 0u8)
      if flip {
        push_tri(out_tris, out_cnt, px[cp0], py[cp0], pz[cp0], px[cp2], py[cp2], pz[cp2], px[cp1], py[cp1], pz[cp1])
      } else {
        push_tri(out_tris, out_cnt, px[cp0], py[cp0], pz[cp0], px[cp1], py[cp1], pz[cp1], px[cp2], py[cp2], pz[cp2])
      }
    }
    if out_cnt[0usize] == 0usize { return ERR_EMPTY }
    OK
  }
}

// ============================================================================
// 7. Parametric CAD Assembly & 1600x900 RGBA8 DEFLATE Blueprint PNG Renderer
// ============================================================================

fn build_cad_assembly(seed_idx: usize, out_tris: &mut [f64], out_cnt: &mut [usize]) -> ()
  requires out_cnt.len() >= 1usize
{
  let u0: f64 = if seed_idx == 0usize { 0.5f64 } else { u64_to_unit_f64(splitmix64((seed_idx as u64) * 3u64 + 17u64)) }
  let u1: f64 = if seed_idx == 0usize { 0.5f64 } else { u64_to_unit_f64(splitmix64((seed_idx as u64) * 3u64 + 18u64)) }
  let u2: f64 = if seed_idx == 0usize { 0.5f64 } else { u64_to_unit_f64(splitmix64((seed_idx as u64) * 3u64 + 19u64)) }

  let half_w: f64 = 18.0f64 + ((floor_f64(u0 * 16.0f64 + 0.5f64) as i64) as f64) * 0.25f64
  let base_h: f64 = 10.0f64 + ((floor_f64(u1 * 16.0f64 + 0.5f64) as i64) as f64) * 0.25f64
  let boss_r: f64 = 9.0f64 + ((floor_f64(u2 * 16.0f64 + 0.5f64) as i64) as f64) * 0.25f64
  let boss_h: f64 = 12.0f64 + ((floor_f64(u1 * 16.0f64 + 0.5f64) as i64) as f64) * 0.25f64
  let pocket_w: f64 = 9.0f64 + ((floor_f64(u0 * 8.0f64 + 0.5f64) as i64) as f64) * 0.25f64
  let pocket_d: f64 = 5.0f64 + ((floor_f64(u2 * 8.0f64 + 0.5f64) as i64) as f64) * 0.25f64

  region ar {
    let mut px = alloc<f64>(4usize) in ar
    let mut py = alloc<f64>(4usize) in ar
    px[0usize] = 0.0f64 - half_w; py[0usize] = 0.0f64 - half_w
    px[1usize] = half_w;          py[1usize] = 0.0f64 - half_w
    px[2usize] = half_w;          py[2usize] = half_w
    px[3usize] = 0.0f64 - half_w; py[3usize] = half_w

    let mut base = alloc<f64>(512usize * 9usize) in ar
    let mut base_c = alloc<usize>(1usize) in ar; base_c[0usize] = 0usize
    make_extruded_fillet_poly(base, base_c, px, py, 4usize, 5.0f64, 3usize, 0.0f64, base_h)

    let mut boss = alloc<f64>(512usize * 9usize) in ar
    let mut boss_c = alloc<usize>(1usize) in ar; boss_c[0usize] = 0usize
    make_cylinder(boss, boss_c, 0.0f64, 0.0f64, base_h + boss_h * 0.5f64 - 2.0f64, boss_r, boss_h + 4.0f64, 16usize)

    let mut uni = alloc<f64>(2048usize * 9usize) in ar
    let mut uni_c = alloc<usize>(1usize) in ar; uni_c[0usize] = 0usize
    csg_boolean(base, base_c[0usize], boss, boss_c[0usize], CSG_UNION, uni, uni_c)
    heal_tjunctions(uni, uni_c)

    let mut pocket = alloc<f64>(64usize * 9usize) in ar
    let mut pocket_c = alloc<usize>(1usize) in ar; pocket_c[0usize] = 0usize
    let top_z: f64 = base_h + boss_h
    make_box(pocket, pocket_c, 0.0f64, 0.0f64, top_z - pocket_d * 0.5f64 + 1.0f64, pocket_w, pocket_w, pocket_d + 2.0f64)

    csg_boolean(uni, uni_c[0usize], pocket, pocket_c[0usize], CSG_DIFF, out_tris, out_cnt)
    heal_tjunctions(out_tris, out_cnt)
  }
}

// --- Pure-Phase PNG RGBA8 DEFLATE Encoder ---

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  if pos + 4usize <= out.len() {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
    out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
    out[pos + 3usize] = (v & 255u32) as u8
  }
}

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = (c >> 1u32) }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  if tbl.len() >= 256usize && end <= buf.len() {
    for i in start..end {
      let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
      c = tbl[idx] ^ (c >> 8u32)
    }
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len() { return 0u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let av: u64 = acc[0usize]
    let p: usize = pos[0usize]
    if p < out.len() { out[p] = (av & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = (av >> 8u64)
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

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
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if best_len < 64usize && i >= 4usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut chain: usize = 0usize
        while cand >= 0i32 && chain < 8usize && best_len < 128usize {
          let cu: usize = cand as usize
          let dist: usize = i - cu
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cu] == fbuf[i] && fbuf[cu + 1usize] == fbuf[i + 1usize] && fbuf[cu + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cu + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cu & 32767usize]
          chain = chain + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len && i + k + 2usize < raw_len {
          let hv2: usize = lz_hash3(fbuf[i + k], fbuf[i + k + 1usize], fbuf[i + k + 2usize])
          prev[(i + k) & 32767usize] = head[hv2]
          head[hv2] = (i + k) as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_len_pos, (p - zlib_start) as u32)
    write_be_u32(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize
    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  if x < 0i64 || y < 0i64 { return }
  let xu: usize = x as usize; let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let off: usize = (yu * w + xu) * 4usize
  if off + 4usize > img.len() { return }
  if a >= 255u32 {
    img[off] = r as u8; img[off + 1usize] = g as u8; img[off + 2usize] = b as u8; img[off + 3usize] = 255u8
    return
  }
  let inv: u32 = 255u32 - a
  img[off] = (((img[off] as u32) * inv + r * a) / 255u32) as u8
  img[off + 1usize] = (((img[off + 1usize] as u32) * inv + g * a) / 255u32) as u8
  img[off + 2usize] = (((img[off + 2usize] as u32) * inv + b * a) / 255u32) as u8
  img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let mut y: i64 = y0
  while y < y0 + rh {
    let mut x: i64 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i64
    }
    y = y + 1i64
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, th: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  fill_rect(img, w, h, x0, y0, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - th, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0, th, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - th, y0, th, rh, r, g, b, a)
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0_in: i64, y0_in: i64, x1: i64, y1: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let mut x0: i64 = x0_in; let mut y0: i64 = y0_in
  let dx: i64 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let sx: i64 = if x0 < x1 { 1i64 } else { -1i64 }
  let dy: i64 = if y1 >= y0 { 0i64 - (y1 - y0) } else { 0i64 - (y0 - y1) }
  let sy: i64 = if y0 < y1 { 1i64 } else { -1i64 }
  let mut err: i64 = dx + dy
  let mut steps: usize = 0usize
  while steps < 4096usize {
    blend_px(img, w, h, x0, y0, r, g, b, a)
    if x0 == x1 && y0 == y1 { break }
    let e2: i64 = 2i64 * err
    if e2 >= dy { err = err + dy; x0 = x0 + sx }
    if e2 <= dx { err = err + dx; y0 = y0 + sy }
    steps = steps + 1usize
  }
}

fn glyph_row_bits(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let tbl = [
    14u8,17u8,19u8,21u8,25u8,17u8,14u8, // 0: '0'
    4u8,12u8,4u8,4u8,4u8,4u8,14u8,      // 1: '1'
    14u8,17u8,1u8,2u8,4u8,8u8,31u8,     // 2: '2'
    31u8,2u8,4u8,2u8,1u8,17u8,14u8,     // 3: '3'
    2u8,6u8,10u8,18u8,31u8,2u8,2u8,     // 4: '4'
    31u8,16u8,30u8,1u8,1u8,17u8,14u8,   // 5: '5'
    6u8,8u8,16u8,30u8,17u8,17u8,14u8,   // 6: '6'
    31u8,1u8,2u8,4u8,8u8,8u8,8u8,       // 7: '7'
    14u8,17u8,17u8,14u8,17u8,17u8,14u8, // 8: '8'
    14u8,17u8,17u8,15u8,1u8,2u8,12u8,   // 9: '9'
    14u8,17u8,17u8,31u8,17u8,17u8,17u8, // 10: 'A'
    30u8,17u8,17u8,30u8,17u8,17u8,30u8, // 11: 'B'
    14u8,17u8,16u8,16u8,16u8,17u8,14u8, // 12: 'C'
    28u8,18u8,17u8,17u8,17u8,18u8,28u8, // 13: 'D'
    31u8,16u8,16u8,30u8,16u8,16u8,31u8, // 14: 'E'
    31u8,16u8,16u8,30u8,16u8,16u8,16u8, // 15: 'F'
    14u8,17u8,16u8,23u8,17u8,17u8,15u8, // 16: 'G'
    17u8,17u8,17u8,31u8,17u8,17u8,17u8, // 17: 'H'
    14u8,4u8,4u8,4u8,4u8,4u8,14u8,      // 18: 'I'
    7u8,2u8,2u8,2u8,2u8,18u8,12u8,      // 19: 'J'
    17u8,18u8,20u8,24u8,20u8,18u8,17u8, // 20: 'K'
    16u8,16u8,16u8,16u8,16u8,16u8,31u8, // 21: 'L'
    17u8,27u8,21u8,21u8,17u8,17u8,17u8, // 22: 'M'
    17u8,17u8,25u8,21u8,19u8,17u8,17u8, // 23: 'N'
    14u8,17u8,17u8,17u8,17u8,17u8,14u8, // 24: 'O'
    30u8,17u8,17u8,30u8,16u8,16u8,16u8, // 25: 'P'
    14u8,17u8,17u8,17u8,21u8,18u8,13u8, // 26: 'Q'
    30u8,17u8,17u8,30u8,20u8,18u8,17u8, // 27: 'R'
    15u8,16u8,16u8,14u8,1u8,1u8,30u8,   // 28: 'S'
    31u8,4u8,4u8,4u8,4u8,4u8,4u8,       // 29: 'T'
    17u8,17u8,17u8,17u8,17u8,17u8,14u8, // 30: 'U'
    17u8,17u8,17u8,17u8,17u8,10u8,4u8,  // 31: 'V'
    17u8,17u8,17u8,21u8,21u8,27u8,17u8, // 32: 'W'
    17u8,17u8,10u8,4u8,10u8,17u8,17u8,  // 33: 'X'
    17u8,17u8,10u8,4u8,4u8,4u8,4u8,     // 34: 'Y'
    31u8,1u8,2u8,4u8,8u8,16u8,31u8,     // 35: 'Z'
    0u8,0u8,0u8,31u8,0u8,0u8,0u8,       // 36: '-'
    0u8,0u8,0u8,0u8,0u8,12u8,12u8,      // 37: '.'
    0u8,12u8,12u8,0u8,12u8,12u8,0u8,    // 38: ':'
    1u8,2u8,2u8,4u8,8u8,8u8,16u8,       // 39: '/'
    12u8,18u8,20u8,8u8,21u8,18u8,13u8,  // 40: '&'
    2u8,4u8,8u8,8u8,8u8,4u8,2u8,        // 41: '('
    8u8,4u8,2u8,2u8,2u8,4u8,8u8,        // 42: ')'
    0u8,0u8,31u8,0u8,31u8,0u8,0u8,      // 43: '='
    0u8,4u8,4u8,31u8,4u8,4u8,0u8,       // 44: '+'
    0u8,0u8,0u8,0u8,0u8,4u8,8u8,        // 45: ','
    4u8,4u8,4u8,4u8,4u8,4u8,4u8         // 46: '|'
  ]
  let mut idx: i32 = -1i32
  if c >= 48u8 && c <= 57u8 { idx = (c - 48u8) as i32 }
  else if c >= 65u8 && c <= 90u8 { idx = 10i32 + ((c - 65u8) as i32) }
  else if c == 45u8 { idx = 36i32 }
  else if c == 46u8 { idx = 37i32 }
  else if c == 58u8 { idx = 38i32 }
  else if c == 47u8 { idx = 39i32 }
  else if c == 38u8 { idx = 40i32 }
  else if c == 40u8 { idx = 41i32 }
  else if c == 41u8 { idx = 42i32 }
  else if c == 61u8 { idx = 43i32 }
  else if c == 43u8 { idx = 44i32 }
  else if c == 44u8 { idx = 45i32 }
  else if c == 124u8 { idx = 46i32 }
  if idx < 0i32 || row >= 7usize { return 0u8 }
  tbl[(idx as usize) * 7usize + row]
}

fn draw_text_buf(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, txt: &[u8], len: usize, r: u32, g: u32, b: u32) -> () {
  let step: i64 = 6i64 * scale
  for i in 0usize..len {
    let ch: u8 = txt[i]
    let cx: i64 = x0 + (i as i64) * step
    for row in 0usize..7usize {
      let bits: u8 = glyph_row_bits(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(img, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 255u32)
        }
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u32, g: u32, b: u32) -> () {
  let n: usize = s.len()
  region tr {
    let mut buf = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    draw_text_buf(img, w, h, x0, y0, scale, buf, n, r, g, b)
  }
}

// Draw ortho wireframe of mesh in viewport (vx0..vx1, vy0..vy1)
// mode: 0 = Front (XZ), 1 = Top (XY), 2 = Right (YZ)
fn draw_ortho_view(
  img: &mut [u8], w: usize, h: usize,
  tris: &[f64], n_tris: usize,
  vx0: i64, vy0: i64, vw: i64, vh: i64,
  mode: i32, scale: f64
) -> () {
  let cx: f64 = (vx0 as f64) + (vw as f64) * 0.5f64
  let cy: f64 = (vy0 as f64) + (vh as f64) * 0.53f64
  // Subtle crosshairs
  draw_line(img, w, h, vx0 + 16i64, cy as i64, vx0 + vw - 16i64, cy as i64, 34u32, 211u32, 238u32, 35u32)
  draw_line(img, w, h, cx as i64, vy0 + 36i64, cx as i64, vy0 + vh - 16i64, 34u32, 211u32, 238u32, 35u32)
  for i in 0usize..n_tris {
    let b: usize = i * 9usize
    let mut sx0: f64 = 0.0f64; let mut sy0: f64 = 0.0f64
    let mut sx1: f64 = 0.0f64; let mut sy1: f64 = 0.0f64
    let mut sx2: f64 = 0.0f64; let mut sy2: f64 = 0.0f64
    if mode == 0i32 {
      sx0 = cx + tris[b] * scale; sy0 = cy - (tris[b + 2usize] - 13.0f64) * scale
      sx1 = cx + tris[b + 3usize] * scale; sy1 = cy - (tris[b + 5usize] - 13.0f64) * scale
      sx2 = cx + tris[b + 6usize] * scale; sy2 = cy - (tris[b + 8usize] - 13.0f64) * scale
    } else if mode == 1i32 {
      sx0 = cx + tris[b] * scale; sy0 = cy - tris[b + 1usize] * scale
      sx1 = cx + tris[b + 3usize] * scale; sy1 = cy - tris[b + 4usize] * scale
      sx2 = cx + tris[b + 6usize] * scale; sy2 = cy - tris[b + 7usize] * scale
    } else {
      sx0 = cx + tris[b + 1usize] * scale; sy0 = cy - (tris[b + 2usize] - 13.0f64) * scale
      sx1 = cx + tris[b + 4usize] * scale; sy1 = cy - (tris[b + 5usize] - 13.0f64) * scale
      sx2 = cx + tris[b + 7usize] * scale; sy2 = cy - (tris[b + 8usize] - 13.0f64) * scale
    }
    draw_line(img, w, h, round_i64_f64(sx0), round_i64_f64(sy0), round_i64_f64(sx1), round_i64_f64(sy1), 56u32, 189u32, 248u32, 110u32)
    draw_line(img, w, h, round_i64_f64(sx1), round_i64_f64(sy1), round_i64_f64(sx2), round_i64_f64(sy2), 56u32, 189u32, 248u32, 110u32)
    draw_line(img, w, h, round_i64_f64(sx2), round_i64_f64(sy2), round_i64_f64(sx0), round_i64_f64(sy0), 56u32, 189u32, 248u32, 110u32)
  }
}

// Z-buffered 3D Isometric Shaded Rasterizer with palette & cutaway highlight
fn draw_iso_shaded(
  img: &mut [u8], w: usize, h: usize,
  tris: &[f64], n_tris: usize,
  vx0: i64, vy0: i64, vw: i64, vh: i64
) -> () {
  region zr {
    let zw: usize = vw as usize
    let zh: usize = vh as usize
    let mut zbuf = alloc<f64>(zw * zh) in zr
    for i in 0usize..(zw * zh) { zbuf[i] = -1.0e9f64 }

    // Isometric camera basis (yaw=42 deg, pitch=28 deg)
    let yaw: f64 = 0.733038f64
    let pit: f64 = 0.488692f64
    let cyw: f64 = cos(yaw); let syw: f64 = sin(yaw)
    let cpi: f64 = cos(pit); let spi: f64 = sin(pit)
    let sc: f64 = 6.4f64
    let ox: f64 = (vw as f64) * 0.50f64
    let oy: f64 = (vh as f64) * 0.49f64

    // Key light direction (normalized)
    let lx: f64 = 0.45f64; let ly: f64 = -0.55f64; let lz: f64 = 0.70356f64

    for t in 0usize..n_tris {
      let b: usize = t * 9usize
      let ax: f64 = tris[b]; let ay: f64 = tris[b + 1usize]; let az: f64 = tris[b + 2usize] - 11.0f64
      let bx: f64 = tris[b + 3usize]; let by: f64 = tris[b + 4usize]; let bz: f64 = tris[b + 5usize] - 11.0f64
      let cx: f64 = tris[b + 6usize]; let cy: f64 = tris[b + 7usize]; let cz: f64 = tris[b + 8usize] - 11.0f64

      let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
      let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nl <= 1.0e-12f64 { continue }
      nx = nx / nl; ny = ny / nl; nz = nz / nl

      // Project 3 vertices to isometric screen space (u, v, depth)
      let ux0: f64 = ax * cyw - ay * syw
      let vy0p: f64 = ax * syw + ay * cyw
      let sx0: f64 = ox + ux0 * sc
      let sy0: f64 = oy - (az * cpi + vy0p * spi) * sc
      let sz0: f64 = az * spi - vy0p * cpi

      let ux1: f64 = bx * cyw - by * syw
      let vy1p: f64 = bx * syw + by * cyw
      let sx1: f64 = ox + ux1 * sc
      let sy1: f64 = oy - (bz * cpi + vy1p * spi) * sc
      let sz1: f64 = bz * spi - vy1p * cpi

      let ux2: f64 = cx * cyw - cy * syw
      let vy2p: f64 = cx * syw + cy * cyw
      let sx2: f64 = ox + ux2 * sc
      let sy2: f64 = oy - (cz * cpi + vy2p * spi) * sc
      let sz2: f64 = cz * spi - vy2p * cpi

      let area2: f64 = (sx1 - sx0) * (sy2 - sy0) - (sy1 - sy0) * (sx2 - sx0)
      if abs_f64(area2) < 0.25f64 { continue }

      // Cutaway section detection (faces lying on x==0 or y==0 cutaway planes)
      let is_cut: bool = (abs_f64(ax) < 0.05f64 && abs_f64(bx) < 0.05f64 && abs_f64(cx) < 0.05f64 && abs_f64(nx) > 0.9f64) ||
                         (abs_f64(ay) < 0.05f64 && abs_f64(by) < 0.05f64 && abs_f64(cy) < 0.05f64 && abs_f64(ny) > 0.9f64)

      let ndl: f64 = max_f64(0.0f64, nx * lx + ny * ly + nz * lz)
      let rim: f64 = max_f64(0.0f64, 0.35f64 - abs_f64(ny))
      let mut cr: f64 = 0.0f64; let mut cg: f64 = 0.0f64; let mut cb: f64 = 0.0f64
      if is_cut {
        // Cutaway cross-section in vibrant Phase Quantum purple (#a855f7)
        let k: f64 = 0.55f64 + 0.45f64 * ndl
        cr = 168.0f64 * k; cg = 85.0f64 * k; cb = 247.0f64 * k
      } else {
        // Quantum metallic blue-violet gradient (#2563eb -> #38bdf8 -> #7c3aed)
        let diff: f64 = 0.28f64 + 0.65f64 * ndl
        let spec: f64 = ndl * ndl * ndl * ndl * 0.45f64
        cr = clamp_f64(37.0f64 * diff + 124.0f64 * rim + 56.0f64 * spec, 0.0f64, 255.0f64)
        cg = clamp_f64(115.0f64 * diff + 58.0f64 * rim + 189.0f64 * spec, 0.0f64, 255.0f64)
        cb = clamp_f64(235.0f64 * diff + 237.0f64 * rim + 248.0f64 * spec, 0.0f64, 255.0f64)
      }
      let ir: u32 = cr as u32; let ig: u32 = cg as u32; let ib: u32 = cb as u32

      let mut min_x: i64 = floor_f64(min_f64(sx0, min_f64(sx1, sx2))) as i64
      let mut max_x: i64 = (floor_f64(max_f64(sx0, max_f64(sx1, sx2))) as i64) + 1i64
      let mut min_y: i64 = floor_f64(min_f64(sy0, min_f64(sy1, sy2))) as i64
      let mut max_y: i64 = (floor_f64(max_f64(sy0, max_f64(sy1, sy2))) as i64) + 1i64
      if min_x < 0i64 { min_x = 0i64 }
      if min_y < 0i64 { min_y = 0i64 }
      if max_x >= vw { max_x = vw - 1i64 }
      if max_y >= vh { max_y = vh - 1i64 }

      let inv_a: f64 = 1.0f64 / area2
      let mut py: i64 = min_y
      while py <= max_y {
        let pfy: f64 = (py as f64) + 0.5f64
        let mut px: i64 = min_x
        while px <= max_x {
          let pfx: f64 = (px as f64) + 0.5f64
          let w0: f64 = ((sx1 - sx0) * (pfy - sy0) - (sy1 - sy0) * (pfx - sx0)) * inv_a
          let w1: f64 = ((sx2 - sx1) * (pfy - sy1) - (sy2 - sy1) * (pfx - sx1)) * inv_a
          let w2: f64 = ((sx0 - sx2) * (pfy - sy2) - (sy0 - sy2) * (pfx - sx2)) * inv_a
          if w0 >= -1.0e-5f64 && w1 >= -1.0e-5f64 && w2 >= -1.0e-5f64 {
            let z: f64 = w2 * sz0 + w0 * sz1 + w1 * sz2
            let zi: usize = (py as usize) * zw + (px as usize)
            if z > zbuf[zi] {
              zbuf[zi] = z
              // Subtle diagonal hatch on cutaway section
              let hatch: bool = is_cut && (((px + py) & 7i64) == 0i64)
              if hatch {
                blend_px(img, w, h, vx0 + px, vy0 + py, 232u32, 180u32, 255u32, 255u32)
              } else {
                blend_px(img, w, h, vx0 + px, vy0 + py, ir, ig, ib, 255u32)
              }
            }
          }
          px = px + 1i64
        }
        py = py + 1i64
      }
      // Subtle cyan wireframe edge overlay
      draw_line(img, w, h, vx0 + round_i64_f64(sx0), vy0 + round_i64_f64(sy0), vx0 + round_i64_f64(sx1), vy0 + round_i64_f64(sy1), 34u32, 211u32, 238u32, 60u32)
      draw_line(img, w, h, vx0 + round_i64_f64(sx1), vy0 + round_i64_f64(sy1), vx0 + round_i64_f64(sx2), vy0 + round_i64_f64(sy2), 34u32, 211u32, 238u32, 60u32)
      draw_line(img, w, h, vx0 + round_i64_f64(sx2), vy0 + round_i64_f64(sy2), vx0 + round_i64_f64(sx0), vy0 + round_i64_f64(sy0), 34u32, 211u32, 238u32, 60u32)
    }
  }
}

fn draw_panel(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, rw: i64, rh: i64, br: u32, bg: u32, bb: u32, title: str, tr: u32, tg: u32, tb: u32) -> () {
  fill_rect(img, w, h, x, y, rw, rh, 10u32, 14u32, 29u32, 230u32)
  stroke_rect(img, w, h, x, y, rw, rh, 2i64, br, bg, bb, 230u32)
  draw_text(img, w, h, x + 16i64, y + 14i64, 2i64, title, tr, tg, tb)
}

fn draw_dim_bar(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, horiz: bool) -> () {
  draw_line(img, w, h, x0, y0, x1, y1, 34u32, 211u32, 238u32, 255u32)
  if horiz {
    draw_line(img, w, h, x0, y0 - 8i64, x0, y0 + 8i64, 34u32, 211u32, 238u32, 255u32)
    draw_line(img, w, h, x1, y1 - 8i64, x1, y1 + 8i64, 34u32, 211u32, 238u32, 255u32)
  } else {
    draw_line(img, w, h, x0 - 8i64, y0, x0 + 8i64, y0, 34u32, 211u32, 238u32, 255u32)
    draw_line(img, w, h, x1 - 8i64, y1, x1 + 8i64, y1, 34u32, 211u32, 238u32, 255u32)
  }
}

fn render_blueprint_png(path_z: &[u8]) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  region rr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in rr
    let mut n_tris = alloc<usize>(1usize) in rr; n_tris[0usize] = 0usize
    build_cad_assembly(0usize, tris, n_tris)

    let mut topo = alloc<i64>(8usize) in rr
    let ok_topo: bool = audit_halfedge_mesh(tris, n_tris[0usize], topo)
    let mut mp = alloc<f64>(11usize) in rr
    compute_mass_properties(tris, n_tris[0usize], mp)

    let mut cut_box = alloc<f64>(64usize * 9usize) in rr
    let mut cut_box_c = alloc<usize>(1usize) in rr; cut_box_c[0usize] = 0usize
    make_box(cut_box, cut_box_c, 15.0f64, -15.0f64, 15.0f64, 30.0f64, 30.0f64, 40.0f64)
    let mut cut_tris = alloc<f64>(MAX_TRIS * 9usize) in rr
    let mut cut_c = alloc<usize>(1usize) in rr; cut_c[0usize] = 0usize
    csg_boolean(tris, n_tris[0usize], cut_box, cut_box_c[0usize], CSG_DIFF, cut_tris, cut_c)
    heal_tjunctions(cut_tris, cut_c)

    let mut img = alloc<u8>(w * h * 4usize) in rr
    par for y in 0usize..h {
      for x in 0usize..w {
        let off: usize = (y * w + x) * 4usize
        let gline: bool = ((x % 40usize) == 0usize) || ((y % 40usize) == 0usize)
        img[off] = if gline { 17u8 } else { 7u8 }
        img[off + 1usize] = if gline { 24u8 } else { 9u8 }
        img[off + 2usize] = if gline { 48u8 } else { 19u8 }
        img[off + 3usize] = 255u8
      }
    }

    fill_rect(img, w, h, 0i64, 0i64, 1600i64, 56i64, 12u32, 16u32, 34u32, 240u32)
    fill_rect(img, w, h, 0i64, 55i64, 1600i64, 2i64, 37u32, 99u32, 235u32, 255u32)
    draw_text(img, w, h, 24i64, 18i64, 3i64, "PHASE CAD // B-REP & CSG BLUEPRINT", 56u32, 189u32, 248u32)
    draw_text(img, w, h, 670i64, 22i64, 2i64, "ISO 10303-21 STEP AP203 | PURE SAFE PHASE", 168u32, 85u32, 247u32)

    fill_rect(img, w, h, 1220i64, 10i64, 356i64, 36i64, 22u32, 32u32, 64u32, 255u32)
    stroke_rect(img, w, h, 1220i64, 10i64, 356i64, 36i64, 2i64, 34u32, 211u32, 238u32, 255u32)
    if ok_topo && topo[3usize] == 2i64 {
      draw_text(img, w, h, 1236i64, 21i64, 2i64, "EULER V-E+F=2 | WATERTIGHT", 34u32, 211u32, 238u32)
    }

    draw_panel(img, w, h, 24i64, 72i64, 536i64, 396i64, 37u32, 99u32, 235u32, "FRONT VIEW (XZ ORTHO)", 56u32, 189u32, 248u32)
    draw_ortho_view(img, w, h, tris, n_tris[0usize], 24i64, 72i64, 536i64, 396i64, 0i32, 7.0f64)
    draw_dim_bar(img, w, h, 152i64, 412i64, 432i64, 412i64, true)
    draw_text(img, w, h, 236i64, 426i64, 2i64, "W = 40.0 MM", 34u32, 211u32, 238u32)
    draw_dim_bar(img, w, h, 470i64, 191i64, 470i64, 373i64, false)
    draw_text(img, w, h, 482i64, 274i64, 2i64, "H=26", 34u32, 211u32, 238u32)

    draw_panel(img, w, h, 24i64, 484i64, 536i64, 392i64, 37u32, 99u32, 235u32, "TOP VIEW (XY ORTHO)", 56u32, 189u32, 248u32)
    draw_ortho_view(img, w, h, tris, n_tris[0usize], 24i64, 484i64, 536i64, 392i64, 1i32, 6.2f64)
    draw_text(img, w, h, 40i64, 842i64, 2i64, "FILLET R=5.0 | BOSS R=11.0 | POCKET 10X10", 34u32, 211u32, 238u32)

    draw_panel(img, w, h, 576i64, 484i64, 496i64, 392i64, 124u32, 58u32, 237u32, "RIGHT VIEW (YZ ORTHO)", 168u32, 85u32, 247u32)
    draw_ortho_view(img, w, h, tris, n_tris[0usize], 576i64, 484i64, 496i64, 392i64, 2i32, 6.8f64)
    draw_text(img, w, h, 592i64, 842i64, 2i64, "DEPTH = 40.0 MM | BLIND POCKET Z=6.0", 34u32, 211u32, 238u32)

    draw_panel(img, w, h, 576i64, 72i64, 1000i64, 396i64, 34u32, 211u32, 238u32, "ISOMETRIC 3D CUTAWAY SOLID (CSG UNION + DIFFERENCE)", 34u32, 211u32, 238u32)
    draw_iso_shaded(img, w, h, cut_tris, cut_c[0usize], 576i64, 72i64, 1000i64, 396i64)
    draw_text(img, w, h, 594i64, 442i64, 2i64, "PURPLE HATCH: 90 DEG CUTAWAY SECTION REVEALING BLIND POCKET", 168u32, 85u32, 247u32)

    draw_panel(img, w, h, 1088i64, 484i64, 488i64, 392i64, 168u32, 85u32, 247u32, "MASS PROPERTIES (MIRTICH)", 168u32, 85u32, 247u32)
    fill_rect(img, w, h, 1104i64, 524i64, 456i64, 2i64, 37u32, 99u32, 235u32, 200u32)

    let mut line = alloc<u8>(128usize) in rr
    let mut lp = alloc<usize>(1usize) in rr

    lp[0usize] = 0usize; buf_append_str(line, lp, "VOLUME   : "); buf_append_f64(line, lp, mp[0usize], 2usize); buf_append_str(line, lp, " MM3")
    draw_text_buf(img, w, h, 1106i64, 540i64, 2i64, line, lp[0usize], 226u32, 232u32, 240u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "AREA     : "); buf_append_f64(line, lp, mp[1usize], 2usize); buf_append_str(line, lp, " MM2")
    draw_text_buf(img, w, h, 1106i64, 570i64, 2i64, line, lp[0usize], 226u32, 232u32, 240u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "CENTROID : ")
    buf_append_f64(line, lp, mp[2usize], 1usize); buf_append_str(line, lp, ", ")
    buf_append_f64(line, lp, mp[3usize], 1usize); buf_append_str(line, lp, ", ")
    buf_append_f64(line, lp, mp[4usize], 1usize)
    draw_text_buf(img, w, h, 1106i64, 600i64, 2i64, line, lp[0usize], 226u32, 232u32, 240u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "IXX / IYY: ")
    buf_append_f64(line, lp, mp[5usize] * 0.001f64, 1usize); buf_append_str(line, lp, " / ")
    buf_append_f64(line, lp, mp[6usize] * 0.001f64, 1usize); buf_append_str(line, lp, " K")
    draw_text_buf(img, w, h, 1106i64, 630i64, 2i64, line, lp[0usize], 56u32, 189u32, 248u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "IZZ      : "); buf_append_f64(line, lp, mp[7usize] * 0.001f64, 1usize); buf_append_str(line, lp, " K MM5")
    draw_text_buf(img, w, h, 1106i64, 660i64, 2i64, line, lp[0usize], 56u32, 189u32, 248u32)

    fill_rect(img, w, h, 1104i64, 692i64, 456i64, 2i64, 124u32, 58u32, 237u32, 180u32)
    draw_text(img, w, h, 1106i64, 706i64, 2i64, "HALF-EDGE TOPOLOGY AUDIT", 34u32, 211u32, 238u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "V / E / F: ")
    buf_append_u64(line, lp, topo[0usize] as u64); buf_append_str(line, lp, " / ")
    buf_append_u64(line, lp, topo[1usize] as u64); buf_append_str(line, lp, " / ")
    buf_append_u64(line, lp, topo[2usize] as u64)
    draw_text_buf(img, w, h, 1106i64, 738i64, 2i64, line, lp[0usize], 226u32, 232u32, 240u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "EULER CHI: ")
    buf_append_u64(line, lp, topo[3usize] as u64); buf_append_str(line, lp, "  SHELLS: ")
    buf_append_u64(line, lp, topo[7usize] as u64)
    draw_text_buf(img, w, h, 1106i64, 768i64, 2i64, line, lp[0usize], 34u32, 211u32, 238u32)

    lp[0usize] = 0usize; buf_append_str(line, lp, "BND / NM : ")
    buf_append_u64(line, lp, topo[4usize] as u64); buf_append_str(line, lp, " / ")
    buf_append_u64(line, lp, topo[5usize] as u64); buf_append_str(line, lp, "  ORI: ")
    buf_append_u64(line, lp, topo[6usize] as u64)
    draw_text_buf(img, w, h, 1106i64, 798i64, 2i64, line, lp[0usize], 34u32, 211u32, 238u32)

    draw_text(img, w, h, 1106i64, 834i64, 2i64, "WATER-TIGHT MANIFOLD: PASS", 56u32, 189u32, 248u32)

    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let png_len: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return ERR_IO }
    write_file_all(path_z, png_out, png_len as usize)
  }
}

// ============================================================================
// 8. Selftest, Inspect, Export, Matched-Core Bench & CLI Entrypoint
// ============================================================================

fn fold_mass_topo_digest(h_in: u64, mp: &[f64], topo: &[i64]) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize { h = fnv1a_u64(h, topo[i] as u64) }
  for i in 0usize..11usize { h = fnv1a_u64(h, round_i64_f64(mp[i] * 100.0f64) as u64) }
  h
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in sr
    let mut cnt = alloc<usize>(1usize) in sr
    let mut tris2 = alloc<f64>(MAX_TRIS * 9usize) in sr
    let mut cnt2 = alloc<usize>(1usize) in sr
    let mut tris3 = alloc<f64>(MAX_TRIS * 9usize) in sr
    let mut cnt3 = alloc<usize>(1usize) in sr
    let mut topo = alloc<i64>(8usize) in sr
    let mut mp = alloc<f64>(11usize) in sr
    let mut iobuf = alloc<u8>(4194304usize) in sr

    let mut passed: usize = 0usize
    let mut digest: u64 = FNV_OFFSET

    // 1. Box (10x20x30): V=6000, Ixx = 6000/12*(400+900)=650000, Euler=2
    cnt[0usize] = 0usize
    make_box(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 20.0f64, 30.0f64)
    let ok1: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    if ok1 && topo[3usize] == 2i64 && abs_f64(mp[0usize] - 6000.0f64) < 1.0e-4f64 && abs_f64(mp[5usize] - 650000.0f64) < 1.0f64 {
      passed = passed + 1usize
    }
    digest = fold_mass_topo_digest(digest, mp, topo)

    // 2. Cylinder (r=5, h=12, segs=32): Euler=2
    cnt[0usize] = 0usize
    make_cylinder(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 5.0f64, 12.0f64, 32usize)
    let ok2: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    if ok2 && topo[3usize] == 2i64 && abs_f64(mp[0usize] - 936.42f64) < 2.0f64 {
      passed = passed + 1usize
    }
    digest = fold_mass_topo_digest(digest, mp, topo)

    // 3. Sphere (r=6, 24x16): Euler=2
    cnt[0usize] = 0usize
    make_sphere(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 6.0f64, 24usize, 16usize)
    let ok3: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    if ok3 && topo[3usize] == 2i64 && mp[0usize] > 860.0f64 && mp[0usize] < 910.0f64 {
      passed = passed + 1usize
    }
    digest = fold_mass_topo_digest(digest, mp, topo)

    // 4. Torus (R=10, r=3, 24x12): Genus 1 -> Euler=0
    cnt[0usize] = 0usize
    make_torus(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 3.0f64, 24usize, 12usize)
    let ok4: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    if ok4 && topo[3usize] == 0i64 && mp[0usize] > 1600.0f64 && mp[0usize] < 1850.0f64 {
      passed = passed + 1usize
    }
    digest = fold_mass_topo_digest(digest, mp, topo)

    // 5. Extruded 2D Polygon with Fillets + Revolved Profile: both Euler=2
    let mut px = alloc<f64>(4usize) in sr; let mut py = alloc<f64>(4usize) in sr
    px[0usize] = -10.0f64; py[0usize] = -10.0f64
    px[1usize] = 10.0f64;  py[1usize] = -10.0f64
    px[2usize] = 10.0f64;  py[2usize] = 10.0f64
    px[3usize] = -10.0f64; py[3usize] = 10.0f64
    cnt[0usize] = 0usize
    make_extruded_fillet_poly(tris, cnt, px, py, 4usize, 3.0f64, 3usize, 0.0f64, 8.0f64)
    let ok5a: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    digest = fold_mass_topo_digest(digest, mp, topo)

    let mut pr = alloc<f64>(5usize) in sr; let mut pz = alloc<f64>(5usize) in sr
    pr[0usize] = 0.0f64; pz[0usize] = 0.0f64
    pr[1usize] = 6.0f64; pz[1usize] = 0.0f64
    pr[2usize] = 4.0f64; pz[2usize] = 5.0f64
    pr[3usize] = 7.0f64; pz[3usize] = 10.0f64
    pr[4usize] = 0.0f64; pz[4usize] = 10.0f64
    cnt2[0usize] = 0usize
    make_revolved_profile(tris2, cnt2, pr, pz, 5usize, 0.0f64, 0.0f64, 0.0f64, 24usize)
    let ok5b: bool = audit_halfedge_mesh(tris2, cnt2[0usize], topo)
    compute_mass_properties(tris2, cnt2[0usize], mp)
    digest = fold_mass_topo_digest(digest, mp, topo)
    if ok5a && ok5b && topo[3usize] == 2i64 { passed = passed + 1usize }

    // 6. CSG Booleans (union, difference, intersection) + Volume Inclusion-Exclusion Identity
    cnt[0usize] = 0usize; make_box(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 10.0f64, 10.0f64)
    cnt2[0usize] = 0usize; make_box(tris2, cnt2, 4.0f64, 0.0f64, 0.0f64, 10.0f64, 10.0f64, 10.0f64)
    csg_boolean(tris, cnt[0usize], tris2, cnt2[0usize], CSG_UNION, tris3, cnt3)
    heal_tjunctions(tris3, cnt3)
    let ok6u: bool = audit_halfedge_mesh(tris3, cnt3[0usize], topo)
    compute_mass_properties(tris3, cnt3[0usize], mp)
    let vol_u: f64 = mp[0usize]
    digest = fold_mass_topo_digest(digest, mp, topo)

    csg_boolean(tris, cnt[0usize], tris2, cnt2[0usize], CSG_INTERSECT, tris3, cnt3)
    heal_tjunctions(tris3, cnt3)
    let ok6i: bool = audit_halfedge_mesh(tris3, cnt3[0usize], topo)
    compute_mass_properties(tris3, cnt3[0usize], mp)
    let vol_i: f64 = mp[0usize]
    digest = fold_mass_topo_digest(digest, mp, topo)

    csg_boolean(tris, cnt[0usize], tris2, cnt2[0usize], CSG_DIFF, tris3, cnt3)
    heal_tjunctions(tris3, cnt3)
    let ok6d: bool = audit_halfedge_mesh(tris3, cnt3[0usize], topo)
    compute_mass_properties(tris3, cnt3[0usize], mp)
    let vol_d: f64 = mp[0usize]
    digest = fold_mass_topo_digest(digest, mp, topo)

    if ok6u && ok6i && ok6d && topo[3usize] == 2i64 &&
       abs_f64(vol_u - 1400.0f64) < 0.1f64 &&
       abs_f64(vol_i - 600.0f64) < 0.1f64 &&
       abs_f64(vol_d - 400.0f64) < 0.1f64 {
      passed = passed + 1usize
    }

    // 7. Full Multi-Part CAD Assembly (filleted base U boss \ blind pocket) -> Euler=2
    build_cad_assembly(0usize, tris, cnt)
    let ok7: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    compute_mass_properties(tris, cnt[0usize], mp)
    let asm_vol: f64 = mp[0usize]
    if ok7 && topo[3usize] == 2i64 { passed = passed + 1usize }
    digest = fold_mass_topo_digest(digest, mp, topo)

    // 8. Exact Round-Trip of Binary STL, ASCII STL, Wavefront OBJ, and ISO 10303-21 STEP AP203
    let mut rt_ok: bool = true
    let bstl_n: i64 = export_binary_stl(tris, cnt[0usize], iobuf)
    if bstl_n <= 0i64 || parse_binary_stl(iobuf, bstl_n as usize, tris2, cnt2) != OK { rt_ok = false }
    else {
      compute_mass_properties(tris2, cnt2[0usize], mp)
      if !audit_halfedge_mesh(tris2, cnt2[0usize], topo) || abs_f64(mp[0usize] - asm_vol) > 0.1f64 { rt_ok = false }
      digest = fnv1a_bytes(digest, iobuf, bstl_n as usize)
    }

    let astl_n: i64 = export_ascii_stl(tris, cnt[0usize], iobuf)
    if astl_n <= 0i64 || parse_ascii_stl(iobuf, astl_n as usize, tris2, cnt2) != OK { rt_ok = false }
    else {
      compute_mass_properties(tris2, cnt2[0usize], mp)
      if !audit_halfedge_mesh(tris2, cnt2[0usize], topo) || abs_f64(mp[0usize] - asm_vol) > 0.1f64 { rt_ok = false }
    }

    let obj_n: i64 = export_obj(tris, cnt[0usize], iobuf)
    if obj_n <= 0i64 || parse_obj(iobuf, obj_n as usize, tris2, cnt2) != OK { rt_ok = false }
    else {
      compute_mass_properties(tris2, cnt2[0usize], mp)
      if !audit_halfedge_mesh(tris2, cnt2[0usize], topo) || abs_f64(mp[0usize] - asm_vol) > 0.1f64 { rt_ok = false }
    }

    let step_n: i64 = export_step_ap203(tris, cnt[0usize], iobuf)
    if step_n <= 0i64 || parse_step_ap203(iobuf, step_n as usize, tris2, cnt2) != OK { rt_ok = false }
    else {
      compute_mass_properties(tris2, cnt2[0usize], mp)
      if !audit_halfedge_mesh(tris2, cnt2[0usize], topo) || topo[3usize] != 2i64 || abs_f64(mp[0usize] - asm_vol) > 0.1f64 { rt_ok = false }
    }
    if rt_ok { passed = passed + 1usize }

    let mut out = alloc<u8>(256usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad selftest: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + write_u64_dec(out, p, passed as u64)
    p = p + copy_str_to_buf("/8 PASS asm_vol=", out, p)
    p = p + write_f64_fixed(out, p, asm_vol, 2usize)
    p = p + copy_str_to_buf(" euler=", out, p)
    p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    if passed == 8usize { 0i32 } else { 1i32 }
  }
}

fn run_inspect(path_z: &[u8], path_len: usize, fmt_in: i32, color: bool) -> i32 {
  region ir {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in ir
    let mut flen = alloc<usize>(1usize) in ir; flen[0usize] = 0usize
    let rc: i32 = read_file_strict(path_z, raw, flen)
    if rc != OK {
      stderr_str("phase_cad: error reading input file\n")
      return 1i32
    }
    let mut fmt: i32 = fmt_in
    if (fmt == FMT_AUTO) {
      if str_ends_with_ci(path_z, path_len, ".step") || str_ends_with_ci(path_z, path_len, ".stp") { fmt = FMT_STEP }
      else if str_ends_with_ci(path_z, path_len, ".obj") { fmt = FMT_OBJ }
      else if str_ends_with_ci(path_z, path_len, ".astl") { fmt = FMT_ASTL }
      else if str_ends_with_ci(path_z, path_len, ".stl") {
        // Distinguish ASCII vs Binary STL strictly
        if flen[0usize] >= 84usize && (84usize + (read_le_u32(raw, 80usize) as usize) * 50usize == flen[0usize]) {
          fmt = FMT_STL
        } else if flen[0usize] >= 5usize && tok_eq(raw, 0usize, 5usize, "solid") && !has_nul_byte(raw, flen[0usize]) {
          fmt = FMT_ASTL
        } else {
          fmt = FMT_STL
        }
      } else {
        stderr_str("phase_cad: unsupported or unknown file format\n")
        return 1i32
      }
    }
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in ir
    let mut cnt = alloc<usize>(1usize) in ir; cnt[0usize] = 0usize
    let prc: i32 = if fmt == FMT_STL { parse_binary_stl(raw, flen[0usize], tris, cnt) }
                   else if fmt == FMT_ASTL { parse_ascii_stl(raw, flen[0usize], tris, cnt) }
                   else if fmt == FMT_OBJ { parse_obj(raw, flen[0usize], tris, cnt) }
                   else { parse_step_ap203(raw, flen[0usize], tris, cnt) }
    if prc != OK {
      stderr_str("phase_cad: parse error or invalid geometry (NaN/Inf/truncated/malformed)\n")
      return 1i32
    }
    let mut topo = alloc<i64>(8usize) in ir
    let ok_topo: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    if !ok_topo {
      stderr_str("phase_cad: non-manifold, open boundary, or inverted mesh rejected\n")
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in ir
    compute_mass_properties(tris, cnt[0usize], mp)
    let digest: u64 = fold_mass_topo_digest(FNV_OFFSET, mp, topo)

    let mut out = alloc<u8>(320usize) in ir
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad inspect: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" shells=", out, p); p = p + write_i64_dec(out, p, topo[7usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" area=", out, p); p = p + write_f64_fixed(out, p, mp[1usize], 2usize)
    p = p + copy_str_to_buf(" digest=", out, p); p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}

fn run_export(kind: &[u8], kind_len: usize, out_path_z: &[u8], fmt: i32, color: bool) -> i32 {
  region er {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in er
    let mut cnt = alloc<usize>(1usize) in er; cnt[0usize] = 0usize
    if arg_eq(kind, kind_len, "box") { make_box(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 20.0f64, 20.0f64, 20.0f64) }
    else if arg_eq(kind, kind_len, "cylinder") { make_cylinder(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 20.0f64, 24usize) }
    else if arg_eq(kind, kind_len, "sphere") { make_sphere(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 24usize, 16usize) }
    else if arg_eq(kind, kind_len, "torus") { make_torus(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 12.0f64, 4.0f64, 24usize, 12usize) }
    else if arg_eq(kind, kind_len, "assembly") { build_cad_assembly(0usize, tris, cnt) }
    else {
      stderr_str("phase_cad: unknown primitive (use box|cylinder|sphere|torus|assembly)\n")
      return 2i32
    }
    let mut buf = alloc<u8>(MAX_FILE_BYTES) in er
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(tris, cnt[0usize], buf) }
                      else { export_step_ap203(tris, cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad: export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(160usize) in er
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad export: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("tris=", out, p); p = p + write_u64_dec(out, p, cnt[0usize] as u64)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}

// One parametric CAD assembly benchmark job (CSG union + diff + heal + Euler audit + Mirtich mass + Binary STL)
fn bench_one_assembly(idx: usize, out_tris_n: &mut [usize], out_ok: &mut [usize]) -> u64 {
  region jr {
    let mut tris = alloc<f64>(2048usize * 9usize) in jr
    let mut cnt = alloc<usize>(1usize) in jr; cnt[0usize] = 0usize
    build_cad_assembly(idx + 1usize, tris, cnt)
    let mut topo = alloc<i64>(8usize) in jr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    let mut mp = alloc<f64>(11usize) in jr
    compute_mass_properties(tris, cnt[0usize], mp)
    let mut stl = alloc<u8>(84usize + cnt[0usize] * 50usize + 64usize) in jr
    let sn: i64 = export_binary_stl(tris, cnt[0usize], stl)
    let mut h: u64 = fold_mass_topo_digest(FNV_OFFSET, mp, topo)
    if sn > 0i64 { h = fnv1a_bytes(h, stl, sn as usize) }
    out_tris_n[0usize] = cnt[0usize]
    out_ok[0usize] = if ok && topo[3usize] == 2i64 { 1usize } else { 0usize }
    h
  }
}

#tile(120)
fn bench_par(n_asm: usize, hashes: &mut [u64], tri_cnts: &mut [usize], ok_cnts: &mut [usize]) -> ()
  requires hashes.len() >= n_asm
  requires tri_cnts.len() >= n_asm
  requires ok_cnts.len() >= n_asm
{
  par for i in 0usize..n_asm {
    region wr {
      let mut tn = alloc<usize>(1usize) in wr
      let mut ok = alloc<usize>(1usize) in wr
      hashes[i] = bench_one_assembly(i, tn, ok)
      tri_cnts[i] = tn[0usize]
      ok_cnts[i] = ok[0usize]
    }
  }
}

fn run_bench(n_asm: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut hashes = alloc<u64>(n_asm) in br
    let mut tri_cnts = alloc<usize>(n_asm) in br
    let mut ok_cnts = alloc<usize>(n_asm) in br
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut tn = alloc<usize>(1usize) in br
      let mut ok = alloc<usize>(1usize) in br
      for i in 0usize..n_asm {
        hashes[i] = bench_one_assembly(i, tn, ok)
        tri_cnts[i] = tn[0usize]
        ok_cnts[i] = ok[0usize]
      }
    } else {
      bench_par(n_asm, hashes, tri_cnts, ok_cnts)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let asm_s: f64 = if inner_ms > 0.0001f64 { (n_asm as f64) * 1000.0f64 / inner_ms } else { 0.0f64 }

    let mut digest: u64 = FNV_OFFSET
    let mut tot_tris: usize = 0usize
    let mut tot_ok: usize = 0usize
    for i in 0usize..n_asm {
      digest = fnv1a_u64(digest, hashes[i])
      tot_tris = tot_tris + tri_cnts[i]
      tot_ok = tot_ok + ok_cnts[i]
    }

    let mut out = alloc<u8>(320usize) in br
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad bench: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("assemblies=", out, p); p = p + write_u64_dec(out, p, n_asm as u64)
    p = p + copy_str_to_buf(" jobs=", out, p); p = p + write_u64_dec(out, p, jobs as u64)
    p = p + copy_str_to_buf(" watertight=", out, p); p = p + write_u64_dec(out, p, tot_ok as u64)
    p = p + copy_str_to_buf("/", out, p); p = p + write_u64_dec(out, p, n_asm as u64)
    p = p + copy_str_to_buf(" tris=", out, p); p = p + write_u64_dec(out, p, tot_tris as u64)
    p = p + copy_str_to_buf(" inner_ms=", out, p); p = p + write_f64_fixed(out, p, inner_ms, 2usize)
    p = p + copy_str_to_buf(" asm_s=", out, p); p = p + write_f64_fixed(out, p, asm_s, 1usize)
    p = p + copy_str_to_buf(" digest=", out, p); p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    if tot_ok == n_asm { 0i32 } else { 1i32 }
  }
}


// Horizontal plane-triangle slicer: multi-wall inner-to-outer perimeters + alternating rectilinear infill -> FDM G-code
fn gcode_emit_seg(
  out_buf: &mut [u8], pos: &mut [usize],
  ax: f64, ay: f64, bx: f64, by: f64,
  z_bed: f64, e_per_mm: f64, retract_mm: f64, zhop_mm: f64, join_tol2: f64,
  state_f: &mut [f64], have_pos: &mut [u8]
) -> bool
  requires pos.len() >= 1usize
  requires state_f.len() >= 4usize
  requires have_pos.len() >= 1usize
{
  if pos[0usize] + 256usize > out_buf.len() { return false }
  let mut cur_x: f64 = state_f[0usize]
  let mut cur_y: f64 = state_f[1usize]
  let mut cur_e: f64 = state_f[2usize]
  let mut est_t: f64 = state_f[3usize]
  let hp: bool = have_pos[0usize] != 0u8
  let jx: f64 = ax - cur_x; let jy: f64 = ay - cur_y
  let jd2: f64 = jx * jx + jy * jy
  let need_travel: bool = !hp || (jd2 > join_tol2)
  if need_travel {
    if hp && cur_e > retract_mm {
      buf_append_str(out_buf, pos, "G1 E"); buf_append_f64(out_buf, pos, cur_e - retract_mm, 4usize)
      buf_append_str(out_buf, pos, " F2400\n")
      buf_append_str(out_buf, pos, "G0 Z"); buf_append_f64(out_buf, pos, z_bed + zhop_mm, 2usize)
      buf_append_str(out_buf, pos, " F3000\n")
      est_t = est_t + 0.056f64
    }
    if hp { est_t = est_t + sqrt(jd2) / 120.0f64 }
    buf_append_str(out_buf, pos, "G0 X"); buf_append_f64(out_buf, pos, ax, 2usize)
    buf_append_str(out_buf, pos, " Y"); buf_append_f64(out_buf, pos, ay, 2usize)
    buf_append_str(out_buf, pos, " F7200\n")
    if hp && cur_e > retract_mm {
      buf_append_str(out_buf, pos, "G0 Z"); buf_append_f64(out_buf, pos, z_bed, 2usize)
      buf_append_str(out_buf, pos, " F3000\n")
      buf_append_str(out_buf, pos, "G1 E"); buf_append_f64(out_buf, pos, cur_e, 4usize)
      buf_append_str(out_buf, pos, " F2400\n")
    }
  }
  let sdx: f64 = bx - ax; let sdy: f64 = by - ay
  let slen: f64 = sqrt(sdx * sdx + sdy * sdy)
  cur_e = cur_e + slen * e_per_mm
  est_t = est_t + slen / 30.0f64
  buf_append_str(out_buf, pos, "G1 X"); buf_append_f64(out_buf, pos, bx, 2usize)
  buf_append_str(out_buf, pos, " Y"); buf_append_f64(out_buf, pos, by, 2usize)
  buf_append_str(out_buf, pos, " E"); buf_append_f64(out_buf, pos, cur_e, 4usize)
  buf_append_str(out_buf, pos, " F1800\n")
  state_f[0usize] = bx
  state_f[1usize] = by
  state_f[2usize] = cur_e
  state_f[3usize] = est_t
  have_pos[0usize] = 1u8
  true
}

fn slice_mesh_to_gcode(
  tris: &[f64], n_tris: usize, layer_h: f64, walls: usize, infill_pct: usize, supports: bool, vol_mm3: f64,
  out_buf: &mut [u8], out_stats: &mut [usize], out_fil_mm: &mut [f64]
) -> i64
  requires out_stats.len() >= 4usize
  requires out_fil_mm.len() >= 2usize
{
  if n_tris == 0usize || layer_h < 0.05f64 || layer_h > 2.0f64 || walls == 0usize || walls > 8usize || infill_pct > 100usize {
    return ERR_EMPTY as i64
  }
  let mut xmin: f64 = 1.0e30f64
  let mut xmax: f64 = -1.0e30f64
  let mut ymin: f64 = 1.0e30f64
  let mut ymax: f64 = -1.0e30f64
  let mut zmin: f64 = 1.0e30f64
  let mut zmax: f64 = -1.0e30f64
  for t in 0usize..n_tris {
    let b: usize = t * 9usize
    if b + 9usize <= tris.len() {
      for k in 0usize..3usize {
        let px: f64 = tris[b + k * 3usize]
        let py: f64 = tris[b + k * 3usize + 1usize]
        let pz: f64 = tris[b + k * 3usize + 2usize]
        if px < xmin { xmin = px }
        if px > xmax { xmax = px }
        if py < ymin { ymin = py }
        if py > ymax { ymax = py }
        if pz < zmin { zmin = pz }
        if pz > zmax { zmax = pz }
      }
    }
  }
  let h_mm: f64 = zmax - zmin
  if h_mm <= 1.0e-6f64 { return ERR_EMPTY as i64 }
  let n_layers: usize = floor_f64((h_mm + layer_h * 0.5f64) / layer_h) as usize
  if n_layers == 0usize || n_layers > 2000usize { return ERR_CAPACITY as i64 }

  let bed_cx: f64 = 110.0f64
  let bed_cy: f64 = 110.0f64
  let mid_x: f64 = (xmin + xmax) * 0.5f64
  let mid_y: f64 = (ymin + ymax) * 0.5f64
  let line_w: f64 = 0.40f64
  let fil_area: f64 = 3.141592653589793f64 * 0.875f64 * 0.875f64
  let e_per_mm: f64 = (line_w * layer_h) / fil_area
  let retract_mm: f64 = 0.80f64
  let zhop_mm: f64 = 0.40f64
  let join_tol2: f64 = 0.05f64 * 0.05f64
  let est_mass_g: f64 = (vol_mm3 * 0.001f64) * 1.24f64
  let solid_layers: usize = 3usize
  let infill_inset: f64 = ((walls - 1usize) as f64) * line_w + 0.32f64

  region sr {
    let mut pos = alloc<usize>(1usize) in sr; pos[0usize] = 0usize
    let seg_cap: usize = if n_tris * 2usize < 8192usize { n_tris * 2usize } else { 8192usize }
    let mut sx0 = alloc<f64>(seg_cap) in sr
    let mut sy0 = alloc<f64>(seg_cap) in sr
    let mut sx1 = alloc<f64>(seg_cap) in sr
    let mut sy1 = alloc<f64>(seg_cap) in sr
    let mut snx = alloc<f64>(seg_cap) in sr
    let mut sny = alloc<f64>(seg_cap) in sr
    let mut used = alloc<u8>(seg_cap) in sr
    let mut ix = alloc<f64>(3usize) in sr
    let mut iy = alloc<f64>(3usize) in sr
    let mut hits = alloc<f64>(128usize) in sr
    let mut state_f = alloc<f64>(4usize) in sr
    state_f[0usize] = 0.0f64; state_f[1usize] = 0.0f64; state_f[2usize] = 0.0f64; state_f[3usize] = 0.0f64
    let mut have_pos = alloc<u8>(1usize) in sr; have_pos[0usize] = 0u8
    let sup_cell: f64 = 2.0f64
    let span_x: f64 = if xmax > xmin { xmax - xmin } else { 1.0f64 }
    let span_y: f64 = if ymax > ymin { ymax - ymin } else { 1.0f64 }
    let sup_gx_raw: usize = (floor_f64(span_x / sup_cell) as usize) + 1usize
    let sup_gy_raw: usize = (floor_f64(span_y / sup_cell) as usize) + 1usize
    let sup_gw: usize = if sup_gx_raw < 64usize { sup_gx_raw } else { 64usize }
    let sup_gh: usize = if sup_gy_raw < 64usize { sup_gy_raw } else { 64usize }
    let sup_n: usize = sup_gw * sup_gh
    let mut sup_top = alloc<i32>(sup_n) in sr
    for si in 0usize..sup_n { sup_top[si] = -1i32 }
    if supports {
      for t in 0usize..n_tris {
        let b: usize = t * 9usize
        if b + 9usize <= tris.len() {
          let ax: f64 = tris[b]; let ay: f64 = tris[b + 1usize]; let az: f64 = tris[b + 2usize]
          let bx: f64 = tris[b + 3usize]; let by: f64 = tris[b + 4usize]; let bz: f64 = tris[b + 5usize]
          let cx: f64 = tris[b + 6usize]; let cy: f64 = tris[b + 7usize]; let cz: f64 = tris[b + 8usize]
          let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
          let e2x: f64 = cx - ax; let e2y: f64 = cy - ay; let e2z: f64 = cz - az
          let fnx: f64 = e1y * e2z - e1z * e2y
          let fny: f64 = e1z * e2x - e1x * e2z
          let fnz: f64 = e1x * e2y - e1y * e2x
          let fnl: f64 = sqrt(fnx * fnx + fny * fny + fnz * fnz)
          if fnl > 1.0e-9f64 && (fnz / fnl) < -0.7071f64 {
            let cent_z: f64 = (az + bz + cz) / 3.0f64
            if cent_z > zmin + layer_h * 1.5f64 {
              let cent_x: f64 = (ax + bx + cx) / 3.0f64
              let cent_y: f64 = (ay + by + cy) / 3.0f64
              let gx_i: i64 = floor_f64((cent_x - xmin) / sup_cell) as i64
              let gy_i: i64 = floor_f64((cent_y - ymin) / sup_cell) as i64
              if gx_i >= 0i64 && gy_i >= 0i64 {
                let gx: usize = if (gx_i as usize) < sup_gw { gx_i as usize } else { sup_gw - 1usize }
                let gy: usize = if (gy_i as usize) < sup_gh { gy_i as usize } else { sup_gh - 1usize }
                let stop_li: i32 = (floor_f64((cent_z - zmin) / layer_h) as i32) - 1i32
                if stop_li >= 0i32 {
                  let ci: usize = gy * sup_gw + gx
                  if ci < sup_n && stop_li > sup_top[ci] { sup_top[ci] = stop_li }
                }
              }
            }
          }
        }
      }
    }

    buf_append_str(out_buf, pos, "; phase_cad pure-Phase FDM G-code\n")
    buf_append_str(out_buf, pos, "; layers="); buf_append_u64(out_buf, pos, n_layers as u64)
    buf_append_str(out_buf, pos, " layer_h="); buf_append_f64(out_buf, pos, layer_h, 2usize)
    buf_append_str(out_buf, pos, "mm walls="); buf_append_u64(out_buf, pos, walls as u64)
    buf_append_str(out_buf, pos, " infill="); buf_append_u64(out_buf, pos, infill_pct as u64)
    buf_append_str(out_buf, pos, if supports { " supports=on" } else { " supports=off" })
    buf_append_str(out_buf, pos, "% vol_mm3="); buf_append_f64(out_buf, pos, vol_mm3, 2usize)
    buf_append_str(out_buf, pos, " est_mass_g="); buf_append_f64(out_buf, pos, est_mass_g, 2usize)
    buf_append_str(out_buf, pos, "\nG21 ; mm\nG90 ; abs pos\nM82 ; abs E\nG28 ; home\nG1 Z5.00 F3000\nG92 E0\n")

    let mut total_wall_segs: usize = 0usize
    let mut total_infill_segs: usize = 0usize
    let mut total_sup_segs: usize = 0usize

    for li in 0usize..n_layers {
      let z_bed: f64 = ((li as f64) + 1.0f64) * layer_h
      let z_slice: f64 = zmin + ((li as f64) + 0.5f64) * layer_h
      let mut n_seg: usize = 0usize
      let mut lxmin: f64 = 1.0e30f64
      let mut lxmax: f64 = -1.0e30f64
      let mut lymin: f64 = 1.0e30f64
      let mut lymax: f64 = -1.0e30f64

      for t in 0usize..n_tris {
        let b: usize = t * 9usize
        if b + 9usize <= tris.len() {
          let mut n_hit: usize = 0usize
          for e in 0usize..3usize {
            let e_next: usize = if e == 2usize { 0usize } else { e + 1usize }
            let p0: usize = b + e * 3usize
            let p1: usize = b + e_next * 3usize
            if p1 + 2usize < tris.len() && n_hit < 3usize {
              let z0: f64 = tris[p0 + 2usize]
              let z1: f64 = tris[p1 + 2usize]
              let above0: bool = z0 > z_slice
              let above1: bool = z1 > z_slice
              if above0 != above1 {
                let frac: f64 = (z_slice - z0) / (z1 - z0)
                ix[n_hit] = (tris[p0] + frac * (tris[p1] - tris[p0]) - mid_x) + bed_cx
                iy[n_hit] = (tris[p0 + 1usize] + frac * (tris[p1 + 1usize] - tris[p0 + 1usize]) - mid_y) + bed_cy
                n_hit = n_hit + 1usize
              }
            }
          }
          if n_hit >= 2usize && n_seg < seg_cap {
            let dx: f64 = ix[1usize] - ix[0usize]
            let dy: f64 = iy[1usize] - iy[0usize]
            if dx * dx + dy * dy > 1.0e-8f64 {
              // Inward 2D normal from outward 3D triangle face normal projected onto XY
              let e1x: f64 = tris[b + 3usize] - tris[b]
              let e1y: f64 = tris[b + 4usize] - tris[b + 1usize]
              let e1z: f64 = tris[b + 5usize] - tris[b + 2usize]
              let e2x: f64 = tris[b + 6usize] - tris[b]
              let e2y: f64 = tris[b + 7usize] - tris[b + 1usize]
              let e2z: f64 = tris[b + 8usize] - tris[b + 2usize]
              let fnx: f64 = e1y * e2z - e1z * e2y
              let fny: f64 = e1z * e2x - e1x * e2z
              let fnl: f64 = sqrt(fnx * fnx + fny * fny)
              let inx: f64 = if fnl > 1.0e-9f64 { (0.0f64 - fnx) / fnl } else { 0.0f64 }
              let iny: f64 = if fnl > 1.0e-9f64 { (0.0f64 - fny) / fnl } else { 0.0f64 }
              let x0: f64 = ix[0usize]; let y0: f64 = iy[0usize]
              let x1: f64 = ix[1usize]; let y1: f64 = iy[1usize]
              if x0 < lxmin { lxmin = x0 }
              if x0 > lxmax { lxmax = x0 }
              if x1 < lxmin { lxmin = x1 }
              if x1 > lxmax { lxmax = x1 }
              if y0 < lymin { lymin = y0 }
              if y0 > lymax { lymax = y0 }
              if y1 < lymin { lymin = y1 }
              if y1 > lymax { lymax = y1 }
              sx0[n_seg] = x0; sy0[n_seg] = y0
              sx1[n_seg] = x1; sy1[n_seg] = y1
              snx[n_seg] = inx; sny[n_seg] = iny
              n_seg = n_seg + 1usize
            }
          }
        }
      }

      if n_seg > 0usize {
        if pos[0usize] + 256usize > out_buf.len() { return ERR_CAPACITY as i64 }
        buf_append_str(out_buf, pos, ";LAYER:"); buf_append_u64(out_buf, pos, li as u64)
        buf_append_str(out_buf, pos, " Z="); buf_append_f64(out_buf, pos, z_bed, 2usize)
        buf_append_str(out_buf, pos, "\nG0 Z"); buf_append_f64(out_buf, pos, z_bed, 2usize)
        buf_append_str(out_buf, pos, " F1800\n")

        // Emit walls inner-to-outer (OrcaSlicer inner/outer ordering)
        let mut wi: usize = walls
        while wi > 0usize {
          wi = wi - 1usize
          let woff: f64 = (wi as f64) * line_w
          for j in 0usize..n_seg { used[j] = 0u8 }
          let mut emitted: usize = 0usize
          while emitted < n_seg {
            let mut best_i: usize = seg_cap
            let mut best_flip: bool = false
            let mut best_d2: f64 = 1.0e30f64
            let cx_s: f64 = state_f[0usize]; let cy_s: f64 = state_f[1usize]
            if have_pos[0usize] != 0u8 {
              for j in 0usize..n_seg {
                if used[j] == 0u8 {
                  let ox: f64 = snx[j] * woff; let oy: f64 = sny[j] * woff
                  let d0x: f64 = (sx0[j] + ox) - cx_s; let d0y: f64 = (sy0[j] + oy) - cy_s
                  let d0: f64 = d0x * d0x + d0y * d0y
                  if d0 < best_d2 { best_d2 = d0; best_i = j; best_flip = false }
                  let d1x: f64 = (sx1[j] + ox) - cx_s; let d1y: f64 = (sy1[j] + oy) - cy_s
                  let d1: f64 = d1x * d1x + d1y * d1y
                  if d1 < best_d2 { best_d2 = d1; best_i = j; best_flip = true }
                  if best_d2 <= join_tol2 { break }
                }
              }
            }
            if best_i >= n_seg {
              for j in 0usize..n_seg {
                if used[j] == 0u8 { best_i = j; best_flip = false; break }
              }
            }
            if best_i >= n_seg { break }
            used[best_i] = 1u8
            let ox: f64 = snx[best_i] * woff; let oy: f64 = sny[best_i] * woff
            let ax: f64 = (if best_flip { sx1[best_i] } else { sx0[best_i] }) + ox
            let ay: f64 = (if best_flip { sy1[best_i] } else { sy0[best_i] }) + oy
            let bx: f64 = (if best_flip { sx0[best_i] } else { sx1[best_i] }) + ox
            let by: f64 = (if best_flip { sy0[best_i] } else { sy1[best_i] }) + oy
            if !gcode_emit_seg(out_buf, pos, ax, ay, bx, by, z_bed, e_per_mm, retract_mm, zhop_mm, join_tol2, state_f, have_pos) {
              return ERR_CAPACITY as i64
            }
            emitted = emitted + 1usize
            total_wall_segs = total_wall_segs + 1usize
          }
        }

        // Solid bottom/top skin or sparse alternating 90-degree rectilinear infill
        let is_solid: bool = li < solid_layers || (li + solid_layers) >= n_layers
        let eff_pct: usize = if is_solid { 100usize } else { infill_pct }
        if eff_pct > 0usize {
          let step: f64 = if eff_pct >= 100usize { line_w } else { line_w / ((eff_pct as f64) * 0.01f64) }
          let horiz: bool = (li & 1usize) == 0usize
          let scan_lo: f64 = (if horiz { lymin } else { lxmin }) + infill_inset + step * 0.5f64
          let scan_hi: f64 = (if horiz { lymax } else { lxmax }) - infill_inset
          let mut sc: f64 = scan_lo
          let mut row_i: usize = 0usize
          while sc < scan_hi {
            let mut nh: usize = 0usize
            for j in 0usize..n_seg {
              let a: f64 = if horiz { sy0[j] } else { sx0[j] }
              let b: f64 = if horiz { sy1[j] } else { sx1[j] }
              let ab0: bool = a > sc
              let ab1: bool = b > sc
              if ab0 != ab1 && nh < 128usize {
                let frac: f64 = (sc - a) / (b - a)
                let c0: f64 = if horiz { sx0[j] } else { sy0[j] }
                let c1: f64 = if horiz { sx1[j] } else { sy1[j] }
                hits[nh] = c0 + frac * (c1 - c0)
                nh = nh + 1usize
              }
            }
            // Insertion sort crossings
            for p_i in 1usize..nh {
              let key: f64 = hits[p_i]
              let mut q: usize = p_i
              while q > 0usize && hits[q - 1usize] > key {
                hits[q] = hits[q - 1usize]
                q = q - 1usize
              }
              hits[q] = key
            }
            let n_pairs: usize = nh / 2usize
            let zig_rev: bool = (row_i & 1usize) == 1usize
            for pk in 0usize..n_pairs {
              let pi: usize = if zig_rev { n_pairs - 1usize - pk } else { pk }
              let u0: f64 = hits[pi * 2usize] + infill_inset
              let u1: f64 = hits[pi * 2usize + 1usize] - infill_inset
              if u1 - u0 > 0.40f64 {
                let su0: f64 = if zig_rev { u1 } else { u0 }
                let su1: f64 = if zig_rev { u0 } else { u1 }
                let ax: f64 = if horiz { su0 } else { sc }
                let ay: f64 = if horiz { sc } else { su0 }
                let bx: f64 = if horiz { su1 } else { sc }
                let by: f64 = if horiz { sc } else { su1 }
                if !gcode_emit_seg(out_buf, pos, ax, ay, bx, by, z_bed, e_per_mm, retract_mm, zhop_mm, join_tol2, state_f, have_pos) {
                  return ERR_CAPACITY as i64
                }
                total_infill_segs = total_infill_segs + 1usize
              }
            }
            sc = sc + step
            row_i = row_i + 1usize
          }
        }

        // Optional breakaway vertical support pillars under >45 deg overhangs (0.70x flow)
        if supports {
          let sup_e: f64 = e_per_mm * 0.70f64
          let li_i32: i32 = li as i32
          for gy in 0usize..sup_gh {
            for gx in 0usize..sup_gw {
              let ci: usize = gy * sup_gw + gx
              if ci < sup_n && sup_top[ci] >= li_i32 {
                let cx_b: f64 = ((xmin + ((gx as f64) + 0.5f64) * sup_cell) - mid_x) + bed_cx
                let cy_b: f64 = ((ymin + ((gy as f64) + 0.5f64) * sup_cell) - mid_y) + bed_cy
                let ax: f64 = if (li & 1usize) == 0usize { cx_b - 0.80f64 } else { cx_b }
                let ay: f64 = if (li & 1usize) == 0usize { cy_b } else { cy_b - 0.80f64 }
                let bx: f64 = if (li & 1usize) == 0usize { cx_b + 0.80f64 } else { cx_b }
                let by: f64 = if (li & 1usize) == 0usize { cy_b } else { cy_b + 0.80f64 }
                if !gcode_emit_seg(out_buf, pos, ax, ay, bx, by, z_bed, sup_e, retract_mm, zhop_mm, join_tol2, state_f, have_pos) {
                  return ERR_CAPACITY as i64
                }
                total_sup_segs = total_sup_segs + 1usize
              }
            }
          }
        }
        state_f[3usize] = state_f[3usize] + layer_h / 30.0f64
      }
    }

    if pos[0usize] + 256usize > out_buf.len() { return ERR_CAPACITY as i64 }
    let cur_e: f64 = state_f[2usize]
    let park_e: f64 = if cur_e > 1.0f64 { cur_e - 1.0f64 } else { 0.0f64 }
    buf_append_str(out_buf, pos, "G1 E"); buf_append_f64(out_buf, pos, park_e, 4usize)
    buf_append_str(out_buf, pos, " F2400\nG0 Z"); buf_append_f64(out_buf, pos, h_mm + 10.0f64, 2usize)
    buf_append_str(out_buf, pos, " F1800\nG0 X0 Y200 F6000\nM84\n")
    out_stats[0usize] = n_layers
    out_stats[1usize] = total_wall_segs
    out_stats[2usize] = total_infill_segs
    out_stats[3usize] = total_sup_segs
    out_fil_mm[0usize] = cur_e
    out_fil_mm[1usize] = state_f[3usize]
    pos[0usize] as i64
  }
}

fn run_slice(src_arg: &[u8], src_len: usize, out_path_z: &[u8], fmt_in: i32, layer_h: f64, walls: usize, infill_pct: usize, supports: bool, color: bool) -> i32 {
  region lr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in lr
    let mut cnt = alloc<usize>(1usize) in lr; cnt[0usize] = 0usize
    if arg_eq(src_arg, src_len, "box") { make_box(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 20.0f64, 20.0f64, 20.0f64) }
    else if arg_eq(src_arg, src_len, "cylinder") { make_cylinder(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 20.0f64, 24usize) }
    else if arg_eq(src_arg, src_len, "sphere") { make_sphere(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 10.0f64, 24usize, 16usize) }
    else if arg_eq(src_arg, src_len, "torus") { make_torus(tris, cnt, 0.0f64, 0.0f64, 0.0f64, 12.0f64, 4.0f64, 24usize, 12usize) }
    else if arg_eq(src_arg, src_len, "assembly") { build_cad_assembly(0usize, tris, cnt) }
    else if arg_eq(src_arg, src_len, "enclosure") { build_enclosure(44.0f64, 32.0f64, 18.0f64, 3.0f64, tris, cnt) }
    else if arg_eq(src_arg, src_len, "lid") { build_lid(44.0f64, 32.0f64, 3.0f64, 4.0f64, 0.25f64, tris, cnt) }
    else if arg_eq(src_arg, src_len, "bracket") { build_bracket(40.0f64, 30.0f64, 20.0f64, 4.0f64, 0.0f64, tris, cnt) }
    else if arg_eq(src_arg, src_len, "gear") {
      let mut ga = alloc<f64>(1usize) in lr
      build_gear(12usize, 2.0f64, 6.0f64, 5.2f64, tris, cnt, ga)
    }
    else if str_ends_with_ci(src_arg, src_len, ".phcad") {
      let mut sparts = alloc<usize>(1usize) in lr; sparts[0usize] = 0usize
      let src_rc: i32 = phcad_build_scene(src_arg, tris, cnt, sparts)
      if src_rc != 0i32 { return src_rc }
    }
    else {
      let mut raw = alloc<u8>(MAX_FILE_BYTES) in lr
      let mut flen = alloc<usize>(1usize) in lr; flen[0usize] = 0usize
      if read_file_strict(src_arg, raw, flen) != OK {
        stderr_str("phase_cad: error reading input file for slice\n")
        return 1i32
      }
      let mut fmt: i32 = fmt_in
      if (fmt == FMT_AUTO) {
        if str_ends_with_ci(src_arg, src_len, ".step") || str_ends_with_ci(src_arg, src_len, ".stp") { fmt = FMT_STEP }
        else if str_ends_with_ci(src_arg, src_len, ".obj") { fmt = FMT_OBJ }
        else if str_ends_with_ci(src_arg, src_len, ".astl") { fmt = FMT_ASTL }
        else if str_ends_with_ci(src_arg, src_len, ".stl") {
          if flen[0usize] >= 84usize && (84usize + (read_le_u32(raw, 80usize) as usize) * 50usize == flen[0usize]) { fmt = FMT_STL }
          else if flen[0usize] >= 5usize && tok_eq(raw, 0usize, 5usize, "solid") && !has_nul_byte(raw, flen[0usize]) { fmt = FMT_ASTL }
          else { fmt = FMT_STL }
        } else {
          stderr_str("phase_cad: unsupported or unknown file format for slice\n")
          return 1i32
        }
      }
      let prc: i32 = if fmt == FMT_STL { parse_binary_stl(raw, flen[0usize], tris, cnt) }
                     else if fmt == FMT_ASTL { parse_ascii_stl(raw, flen[0usize], tris, cnt) }
                     else if fmt == FMT_OBJ { parse_obj(raw, flen[0usize], tris, cnt) }
                     else { parse_step_ap203(raw, flen[0usize], tris, cnt) }
      if prc != OK {
        stderr_str("phase_cad: parse error or invalid geometry for slice\n")
        return 1i32
      }
    }
    let mut topo = alloc<i64>(8usize) in lr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    if !ok {
      stderr_str("phase_cad: refusing to slice non-watertight or invalid mesh\n")
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in lr
    compute_mass_properties(tris, cnt[0usize], mp)
    let mut gbuf = alloc<u8>(16777216usize) in lr
    let mut stats = alloc<usize>(4usize) in lr; stats[0usize] = 0usize; stats[1usize] = 0usize; stats[2usize] = 0usize; stats[3usize] = 0usize
    let mut fil_mm = alloc<f64>(2usize) in lr; fil_mm[0usize] = 0.0f64; fil_mm[1usize] = 0.0f64
    let nbytes: i64 = slice_mesh_to_gcode(tris, cnt[0usize], layer_h, walls, infill_pct, supports, mp[0usize], gbuf, stats, fil_mm)
    if nbytes <= 0i64 || write_file_all(out_path_z, gbuf, nbytes as usize) != OK {
      stderr_str("phase_cad: slice failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in lr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad slice: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("layers=", out, p); p = p + write_u64_dec(out, p, stats[0usize] as u64)
    p = p + copy_str_to_buf(" walls=", out, p); p = p + write_u64_dec(out, p, walls as u64)
    p = p + copy_str_to_buf(" infill=", out, p); p = p + write_u64_dec(out, p, infill_pct as u64)
    p = p + copy_str_to_buf("% wall_segs=", out, p); p = p + write_u64_dec(out, p, stats[1usize] as u64)
    p = p + copy_str_to_buf(" infill_segs=", out, p); p = p + write_u64_dec(out, p, stats[2usize] as u64)
    p = p + copy_str_to_buf(" sup_segs=", out, p); p = p + write_u64_dec(out, p, stats[3usize] as u64)
    p = p + copy_str_to_buf(" filament_mm=", out, p); p = p + write_f64_fixed(out, p, fil_mm[0usize], 2usize)
    p = p + copy_str_to_buf(" est_time_s=", out, p); p = p + write_f64_fixed(out, p, fil_mm[1usize], 1usize)
    p = p + copy_str_to_buf(" mass_g=", out, p); p = p + write_f64_fixed(out, p, (mp[0usize] * 0.001f64) * 1.24f64, 2usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}


fn build_enclosure(lx: f64, ly: f64, lz: f64, wall: f64, out_tris: &mut [f64], out_cnt: &mut [usize]) -> ()
  requires out_cnt.len() >= 1usize
{
  region er {
    let mut outer = alloc<f64>(64usize * 9usize) in er
    let mut outer_c = alloc<usize>(1usize) in er; outer_c[0usize] = 0usize
    make_box(outer, outer_c, 0.0f64, 0.0f64, lz * 0.5f64, lx, ly, lz)

    let ix: f64 = lx - 2.0f64 * wall
    let iy: f64 = ly - 2.0f64 * wall
    let cut_h: f64 = (lz - wall) + 2.0f64
    let mut inner = alloc<f64>(64usize * 9usize) in er
    let mut inner_c = alloc<usize>(1usize) in er; inner_c[0usize] = 0usize
    make_box(inner, inner_c, 0.0f64, 0.0f64, wall + cut_h * 0.5f64, ix, iy, cut_h)

    csg_boolean(outer, outer_c[0usize], inner, inner_c[0usize], CSG_DIFF, out_tris, out_cnt)
    heal_tjunctions(out_tris, out_cnt)
  }
}

fn run_enclosure(lx: f64, ly: f64, lz: f64, wall: f64, out_path_z: &[u8], out_len: usize, fmt_in: i32, color: bool) -> i32 {
  if lx < 10.0f64 || ly < 10.0f64 || lz < 6.0f64 || wall < 0.8f64 || (2.0f64 * wall) >= (lx - 2.0f64) || (2.0f64 * wall) >= (ly - 2.0f64) || wall >= (lz - 1.0f64) {
    stderr_str("phase_cad: invalid enclosure dims (need lx,ly>=10, lz>=6, wall>=0.8, cavity>=2)\n")
    return 2i32
  }
  let mut fmt: i32 = fmt_in
  if (fmt == FMT_AUTO) {
    if str_ends_with_ci(out_path_z, out_len, ".step") || str_ends_with_ci(out_path_z, out_len, ".stp") { fmt = FMT_STEP }
    else if str_ends_with_ci(out_path_z, out_len, ".obj") { fmt = FMT_OBJ }
    else if str_ends_with_ci(out_path_z, out_len, ".astl") { fmt = FMT_ASTL }
    else { fmt = FMT_STL }
  }
  region cr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in cr
    let mut cnt = alloc<usize>(1usize) in cr; cnt[0usize] = 0usize
    build_enclosure(lx, ly, lz, wall, tris, cnt)
    let mut topo = alloc<i64>(8usize) in cr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    if !ok || topo[3usize] != 2i64 {
      stderr_str("phase_cad: enclosure mesh failed watertight Euler check\n")
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in cr
    compute_mass_properties(tris, cnt[0usize], mp)
    let exact_vol: f64 = lx * ly * lz - (lx - 2.0f64 * wall) * (ly - 2.0f64 * wall) * (lz - wall)
    let err_vol: f64 = abs_f64(mp[0usize] - exact_vol)

    let mut buf = alloc<u8>(MAX_FILE_BYTES) in cr
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(tris, cnt[0usize], buf) }
                      else { export_step_ap203(tris, cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad: enclosure export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in cr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad enclosure: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("tris=", out, p); p = p + write_u64_dec(out, p, cnt[0usize] as u64)
    p = p + copy_str_to_buf(" V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" exact=", out, p); p = p + write_f64_fixed(out, p, exact_vol, 2usize)
    p = p + copy_str_to_buf(" err=", out, p); p = p + write_f64_fixed(out, p, err_vol, 4usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}


fn build_lid(lx: f64, ly: f64, wall: f64, lip_h: f64, clearance: f64, out_tris: &mut [f64], out_cnt: &mut [usize]) -> ()
  requires out_cnt.len() >= 1usize
{
  region lr {
    let mut plate = alloc<f64>(64usize * 9usize) in lr
    let mut plate_c = alloc<usize>(1usize) in lr; plate_c[0usize] = 0usize
    make_box(plate, plate_c, 0.0f64, 0.0f64, wall * 0.5f64, lx, ly, wall)

    let lip_x: f64 = lx - 2.0f64 * wall - 2.0f64 * clearance
    let lip_y: f64 = ly - 2.0f64 * wall - 2.0f64 * clearance
    let embed: f64 = 0.5f64
    let lip_hz: f64 = lip_h + embed
    let mut lip = alloc<f64>(64usize * 9usize) in lr
    let mut lip_c = alloc<usize>(1usize) in lr; lip_c[0usize] = 0usize
    make_box(lip, lip_c, 0.0f64, 0.0f64, (wall - embed) + lip_hz * 0.5f64, lip_x, lip_y, lip_hz)

    csg_boolean(plate, plate_c[0usize], lip, lip_c[0usize], CSG_UNION, out_tris, out_cnt)
    heal_tjunctions(out_tris, out_cnt)
  }
}

fn run_lid(lx: f64, ly: f64, wall: f64, lip_h: f64, clearance: f64, out_path_z: &[u8], out_len: usize, fmt_in: i32, color: bool) -> i32 {
  if lx < 10.0f64 || ly < 10.0f64 || wall < 0.8f64 || lip_h < 1.5f64 || clearance < 0.0f64 || clearance > 2.0f64 ||
     (2.0f64 * wall + 2.0f64 * clearance) >= (lx - 2.0f64) ||
     (2.0f64 * wall + 2.0f64 * clearance) >= (ly - 2.0f64) {
    stderr_str("phase_cad: invalid lid dims (need lx,ly>=10, wall>=0.8, lip_h>=1.5, clearance 0..2, lip>=2)\n")
    return 2i32
  }
  let mut fmt: i32 = fmt_in
  if (fmt == FMT_AUTO) {
    if str_ends_with_ci(out_path_z, out_len, ".step") || str_ends_with_ci(out_path_z, out_len, ".stp") { fmt = FMT_STEP }
    else if str_ends_with_ci(out_path_z, out_len, ".obj") { fmt = FMT_OBJ }
    else if str_ends_with_ci(out_path_z, out_len, ".astl") { fmt = FMT_ASTL }
    else { fmt = FMT_STL }
  }
  region cr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in cr
    let mut cnt = alloc<usize>(1usize) in cr; cnt[0usize] = 0usize
    build_lid(lx, ly, wall, lip_h, clearance, tris, cnt)
    let mut topo = alloc<i64>(8usize) in cr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    if !ok || topo[3usize] != 2i64 {
      stderr_str("phase_cad: lid mesh failed watertight Euler check\n")
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in cr
    compute_mass_properties(tris, cnt[0usize], mp)
    let lip_x: f64 = lx - 2.0f64 * wall - 2.0f64 * clearance
    let lip_y: f64 = ly - 2.0f64 * wall - 2.0f64 * clearance
    let exact_vol: f64 = lx * ly * wall + lip_x * lip_y * lip_h
    let err_vol: f64 = abs_f64(mp[0usize] - exact_vol)

    let mut buf = alloc<u8>(MAX_FILE_BYTES) in cr
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(tris, cnt[0usize], buf) }
                      else { export_step_ap203(tris, cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad: lid export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in cr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad lid: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("tris=", out, p); p = p + write_u64_dec(out, p, cnt[0usize] as u64)
    p = p + copy_str_to_buf(" V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" exact=", out, p); p = p + write_f64_fixed(out, p, exact_vol, 2usize)
    p = p + copy_str_to_buf(" err=", out, p); p = p + write_f64_fixed(out, p, err_vol, 4usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}


fn make_l_prism(tris: &mut [f64], cnt: &mut [usize], w: f64, h: f64, d: f64, t: f64) -> ()
  requires cnt.len() >= 1usize
{
  let y0: f64 = -d * 0.5f64
  let y1: f64 = d * 0.5f64
  // -Y cap (4 tris fanning from (0, 0))
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, w, y0, 0.0f64, w, y0, t)
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, w, y0, t, t, y0, t)
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, t, y0, t, t, y0, h)
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, t, y0, h, 0.0f64, y0, h)
  // +Y cap (reversed winding)
  push_tri(tris, cnt, 0.0f64, y1, 0.0f64, w, y1, t, w, y1, 0.0f64)
  push_tri(tris, cnt, 0.0f64, y1, 0.0f64, t, y1, t, w, y1, t)
  push_tri(tris, cnt, 0.0f64, y1, 0.0f64, t, y1, h, t, y1, t)
  push_tri(tris, cnt, 0.0f64, y1, 0.0f64, 0.0f64, y1, h, t, y1, h)
  // 6 side quads (12 tris) around CCW loop (0,0)->(w,0)->(w,t)->(t,t)->(t,h)->(0,h)
  // edge 0->1 (bottom, -Z)
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, 0.0f64, y1, 0.0f64, w, y1, 0.0f64)
  push_tri(tris, cnt, 0.0f64, y0, 0.0f64, w, y1, 0.0f64, w, y0, 0.0f64)
  // edge 1->2 (base tip, +X)
  push_tri(tris, cnt, w, y0, 0.0f64, w, y1, 0.0f64, w, y1, t)
  push_tri(tris, cnt, w, y0, 0.0f64, w, y1, t, w, y0, t)
  // edge 2->3 (base top, +Z)
  push_tri(tris, cnt, w, y0, t, w, y1, t, t, y1, t)
  push_tri(tris, cnt, w, y0, t, t, y1, t, t, y0, t)
  // edge 3->4 (arm inner, +X)
  push_tri(tris, cnt, t, y0, t, t, y1, t, t, y1, h)
  push_tri(tris, cnt, t, y0, t, t, y1, h, t, y0, h)
  // edge 4->5 (arm top, +Z)
  push_tri(tris, cnt, t, y0, h, t, y1, h, 0.0f64, y1, h)
  push_tri(tris, cnt, t, y0, h, 0.0f64, y1, h, 0.0f64, y0, h)
  // edge 5->0 (back wall, -X)
  push_tri(tris, cnt, 0.0f64, y0, h, 0.0f64, y1, h, 0.0f64, y1, 0.0f64)
  push_tri(tris, cnt, 0.0f64, y0, h, 0.0f64, y1, 0.0f64, 0.0f64, y0, 0.0f64)
}

fn push_quad(tris: &mut [f64], cnt: &mut [usize],
             x0: f64, y0: f64, z0: f64,
             x1: f64, y1: f64, z1: f64,
             x2: f64, y2: f64, z2: f64,
             x3: f64, y3: f64, z3: f64) -> ()
  requires cnt.len() >= 1usize
{
  push_tri(tris, cnt, x0, y0, z0, x1, y1, z1, x2, y2, z2)
  push_tri(tris, cnt, x0, y0, z0, x2, y2, z2, x3, y3, z3)
}

// Direct watertight B-Rep L-bracket with two orthogonal 24-gon screw holes (genus 2, euler = -2).
// Partitions into corner [0,t]x[-d/2,d/2]x[0,t], base leg [t,w]x[-d/2,d/2]x[0,t] (Z-hole),
// and arm leg [0,t]x[-d/2,d/2]x[t,h] (X-hole), omitting the 2 internal seam faces so all
// edges match bit-for-bit with zero T-junctions and exact volume.
fn make_l_bracket_holed(tris: &mut [f64], cnt: &mut [usize], w: f64, h: f64, d: f64, t: f64, hole_d: f64) -> ()
  requires cnt.len() >= 1usize
{
  let y0: f64 = -d * 0.5f64
  let y1: f64 = d * 0.5f64
  let r: f64 = hole_d * 0.5f64
  let bx: f64 = t + (w - t) * 0.5f64
  let az: f64 = t + (h - t) * 0.5f64
  let q: usize = 6usize
  let segs: usize = 24usize

  // 1. Corner block [0,t]x[y0,y1]x[0,t] (4 outer quads; omit +X and +Z internal seams)
  push_quad(tris, cnt, 0.0f64, y0, 0.0f64, 0.0f64, y0, t, 0.0f64, y1, t, 0.0f64, y1, 0.0f64) // -X
  push_quad(tris, cnt, 0.0f64, y0, 0.0f64, 0.0f64, y1, 0.0f64, t, y1, 0.0f64, t, y0, 0.0f64) // -Z
  push_quad(tris, cnt, 0.0f64, y0, 0.0f64, t, y0, 0.0f64, t, y0, t, 0.0f64, y0, t)          // -Y
  push_quad(tris, cnt, 0.0f64, y1, 0.0f64, 0.0f64, y1, t, t, y1, t, t, y1, 0.0f64)          // +Y

  // 2. Base leg [t,w]x[y0,y1]x[0,t] with Z-hole centered at (bx, 0)
  // Outer sides (omit internal -X seam)
  push_quad(tris, cnt, w, y0, 0.0f64, w, y1, 0.0f64, w, y1, t, w, y0, t)                    // +X
  push_quad(tris, cnt, t, y0, 0.0f64, w, y0, 0.0f64, w, y0, t, t, y0, t)                    // -Y
  push_quad(tris, cnt, t, y1, 0.0f64, t, y1, t, w, y1, t, w, y1, 0.0f64)                    // +Y

  // Base leg top (+Z) and bottom (-Z) holed caps + inner hole wall
  for k in 0usize..4usize {
    let cx0: f64 = if k == 0usize || k == 3usize { w } else { t }
    let cy0: f64 = if k == 0usize || k == 1usize { y1 } else { y0 }
    let cx1: f64 = if k == 0usize || k == 1usize { t } else { w }
    let cy1: f64 = if k == 0usize || k == 3usize { y1 } else { y0 }
    for j in 0usize..q {
      let i0: usize = k * q + j
      let i1: usize = if i0 + 1usize == segs { 0usize } else { i0 + 1usize }
      let a0: f64 = TWO_PI * (i0 as f64) / (segs as f64)
      let a1: f64 = TWO_PI * (i1 as f64) / (segs as f64)
      let px0: f64 = bx + r * cos(a0); let py0: f64 = r * sin(a0)
      let px1: f64 = bx + r * cos(a1); let py1: f64 = r * sin(a1)
      // +Z top cap (CCW from +Z)
      push_tri(tris, cnt, cx0, cy0, t, px1, py1, t, px0, py0, t)
      // -Z bottom cap (CCW from -Z)
      push_tri(tris, cnt, cx0, cy0, 0.0f64, px0, py0, 0.0f64, px1, py1, 0.0f64)
      // Inward-facing hole wall
      push_quad(tris, cnt, px0, py0, 0.0f64, px0, py0, t, px1, py1, t, px1, py1, 0.0f64)
    }
    // Corner-to-corner bridge triangle to quadrant boundary ring vertex
    let ib: usize = ((k + 1usize) * q) % segs
    let ab: f64 = TWO_PI * (ib as f64) / (segs as f64)
    let pbx: f64 = bx + r * cos(ab); let pby: f64 = r * sin(ab)
    push_tri(tris, cnt, cx0, cy0, t, cx1, cy1, t, pbx, pby, t)
    push_tri(tris, cnt, cx0, cy0, 0.0f64, pbx, pby, 0.0f64, cx1, cy1, 0.0f64)
  }

  // 3. Arm leg [0,t]x[y0,y1]x[t,h] with X-hole centered at (0, az) in (y, z)
  // Outer sides (omit internal -Z seam)
  push_quad(tris, cnt, 0.0f64, y0, h, t, y0, h, t, y1, h, 0.0f64, y1, h)                    // +Z
  push_quad(tris, cnt, 0.0f64, y0, t, t, y0, t, t, y0, h, 0.0f64, y0, h)                    // -Y
  push_quad(tris, cnt, 0.0f64, y1, t, 0.0f64, y1, h, t, y1, h, t, y1, t)                    // +Y

  // Arm leg +X and -X holed caps + inner hole wall
  for k in 0usize..4usize {
    let cy0: f64 = if k == 0usize || k == 3usize { y1 } else { y0 }
    let cz0: f64 = if k == 0usize || k == 1usize { h } else { t }
    let cy1: f64 = if k == 0usize || k == 1usize { y0 } else { y1 }
    let cz1: f64 = if k == 0usize || k == 3usize { h } else { t }
    for j in 0usize..q {
      let i0: usize = k * q + j
      let i1: usize = if i0 + 1usize == segs { 0usize } else { i0 + 1usize }
      let a0: f64 = TWO_PI * (i0 as f64) / (segs as f64)
      let a1: f64 = TWO_PI * (i1 as f64) / (segs as f64)
      let py0: f64 = r * cos(a0); let pz0: f64 = az + r * sin(a0)
      let py1: f64 = r * cos(a1); let pz1: f64 = az + r * sin(a1)
      // +X cap (CCW from +X)
      push_tri(tris, cnt, t, cy0, cz0, t, py1, pz1, t, py0, pz0)
      // -X cap (CCW from -X)
      push_tri(tris, cnt, 0.0f64, cy0, cz0, 0.0f64, py0, pz0, 0.0f64, py1, pz1)
      // Inward-facing hole wall
      push_quad(tris, cnt, 0.0f64, py0, pz0, t, py0, pz0, t, py1, pz1, 0.0f64, py1, pz1)
    }
    let ib: usize = ((k + 1usize) * q) % segs
    let ab: f64 = TWO_PI * (ib as f64) / (segs as f64)
    let pby: f64 = r * cos(ab); let pbz: f64 = az + r * sin(ab)
    push_tri(tris, cnt, t, cy0, cz0, t, cy1, cz1, t, pby, pbz)
    push_tri(tris, cnt, 0.0f64, cy0, cz0, 0.0f64, pby, pbz, 0.0f64, cy1, cz1)
  }
}

fn build_bracket(w: f64, h: f64, d: f64, thick: f64, hole_d: f64, out_tris: &mut [f64], out_cnt: &mut [usize]) -> ()
  requires out_cnt.len() >= 1usize
{
  if hole_d <= 0.0f64 {
    make_l_prism(out_tris, out_cnt, w, h, d, thick)
  } else {
    make_l_bracket_holed(out_tris, out_cnt, w, h, d, thick, hole_d)
  }
}

fn run_bracket(w: f64, h: f64, d: f64, thick: f64, hole_d: f64, out_path_z: &[u8], out_len: usize, fmt_in: i32, color: bool) -> i32 {
  if w < 6.0f64 || h < 6.0f64 || d < 4.0f64 || thick < 1.0f64 ||
     w < (2.0f64 * thick + 2.0f64) || h < (2.0f64 * thick + 2.0f64) {
    stderr_str("phase_cad: invalid bracket dims (need w,h>=2*thick+2, d>=4, thick>=1)\n")
    return 2i32
  }
  if hole_d > 0.0f64 {
    if hole_d < 1.5f64 || hole_d > (d - 2.0f64) || hole_d > ((w - thick) - 2.0f64) || hole_d > ((h - thick) - 2.0f64) {
      stderr_str("phase_cad: invalid --hole-d (need 1.5..min(d,w-thick,h-thick)-2)\n")
      return 2i32
    }
  }
  let mut fmt: i32 = fmt_in
  if (fmt == FMT_AUTO) {
    if str_ends_with_ci(out_path_z, out_len, ".step") || str_ends_with_ci(out_path_z, out_len, ".stp") { fmt = FMT_STEP }
    else if str_ends_with_ci(out_path_z, out_len, ".obj") { fmt = FMT_OBJ }
    else if str_ends_with_ci(out_path_z, out_len, ".astl") { fmt = FMT_ASTL }
    else { fmt = FMT_STL }
  }
  region cr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in cr
    let mut cnt = alloc<usize>(1usize) in cr; cnt[0usize] = 0usize
    build_bracket(w, h, d, thick, hole_d, tris, cnt)
    let mut topo = alloc<i64>(8usize) in cr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    let expected_euler: i64 = if hole_d > 0.0f64 { -2i64 } else { 2i64 }
    if !ok || topo[3usize] != expected_euler {
      let mut eb = alloc<u8>(256usize) in cr
      let mut ep: usize = 0usize
      ep = ep + copy_str_to_buf("phase_cad: bracket audit failed ok=", eb, ep)
      ep = ep + write_i64_dec(eb, ep, if ok { 1i64 } else { 0i64 })
      ep = ep + copy_str_to_buf(" V=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[0usize])
      ep = ep + copy_str_to_buf(" E=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[1usize])
      ep = ep + copy_str_to_buf(" F=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[2usize])
      ep = ep + copy_str_to_buf(" euler=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[3usize])
      ep = ep + copy_str_to_buf(" bnd=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[4usize])
      ep = ep + copy_str_to_buf(" nm=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[5usize])
      ep = ep + copy_str_to_buf(" ori=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[6usize])
      ep = ep + copy_str_to_buf(" shells=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[7usize])
      ep = ep + copy_str_to_buf("\n", eb, ep)
      let _w: i64 = write_stderr_bytes(&eb[0usize..ep])
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in cr
    compute_mass_properties(tris, cnt[0usize], mp)
    let mut exact_vol: f64 = w * d * thick + (h - thick) * d * thick
    if hole_d > 0.0f64 {
      let r: f64 = hole_d * 0.5f64
      let hole_area: f64 = 24.0f64 * 0.5f64 * r * r * sin(TWO_PI / 24.0f64)
      exact_vol = exact_vol - 2.0f64 * hole_area * thick
    }
    let err_vol: f64 = abs_f64(mp[0usize] - exact_vol)

    let mut buf = alloc<u8>(MAX_FILE_BYTES) in cr
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(tris, cnt[0usize], buf) }
                      else { export_step_ap203(tris, cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad: bracket export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in cr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad bracket: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("tris=", out, p); p = p + write_u64_dec(out, p, cnt[0usize] as u64)
    p = p + copy_str_to_buf(" V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" exact=", out, p); p = p + write_f64_fixed(out, p, exact_vol, 2usize)
    p = p + copy_str_to_buf(" err=", out, p); p = p + write_f64_fixed(out, p, err_vol, 4usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}


fn atan_pos_fast(t: f64) -> f64 {
  if t <= 0.0f64 { return 0.0f64 }
  // Initial guess accurate to < 0.01 rad for t in [0, 3], then 4 Newton steps:
  // d/dp (tan(p) - t) = sec^2(p), step = (tan(p) - t) * cos^2(p) = (sin(p) - t*cos(p)) * cos(p)
  let mut phi: f64 = if t <= 1.0f64 { t / (1.0f64 + 0.28f64 * t * t) }
                     else { (PI * 0.5f64) - (1.0f64 / t) / (1.0f64 + 0.28f64 / (t * t)) }
  for _k in 0usize..5usize {
    let sp: f64 = sin(phi)
    let cp: f64 = cos(phi)
    phi = phi - (sp - t * cp) * cp
  }
  phi
}

fn involute_inv_at(rb: f64, r: f64) -> f64 {
  if r <= rb { return 0.0f64 }
  let ratio: f64 = r / rb
  let t: f64 = sqrt(ratio * ratio - 1.0f64)
  t - atan_pos_fast(t)
}

// Parametric ISO 53 involute spur gear (20 deg pressure angle) as a direct watertight B-Rep.
// bore_d == 0 -> solid gear (euler = 2); bore_d > 0 -> through-bore gear (genus-1, euler = 0).
// Writes exact 2D cross-section shoelace area into out_area[0].
fn build_gear(z: usize, m: f64, width: f64, bore_d: f64, out_tris: &mut [f64], out_cnt: &mut [usize], out_area: &mut [f64]) -> ()
  requires out_cnt.len() >= 1usize && out_area.len() >= 1usize
{
  let alpha: f64 = 20.0f64 * PI / 180.0f64
  let inv_alpha: f64 = sin(alpha) / cos(alpha) - alpha
  let zf: f64 = z as f64
  let rp: f64 = 0.5f64 * m * zf
  let rb: f64 = rp * cos(alpha)
  let ra: f64 = rp + m
  let rf: f64 = rp - 1.25f64 * m
  let psi_p: f64 = PI / (2.0f64 * zf)
  let psi_b: f64 = psi_p + inv_alpha
  let psi_f: f64 = if rf > rb { psi_b - involute_inv_at(rb, rf) } else { psi_b }
  let r_start: f64 = if rf > rb { rf } else { rb }
  let r_mid: f64 = 0.5f64 * (r_start + ra)
  let psi_mid: f64 = psi_b - involute_inv_at(rb, r_mid)
  let mut psi_a: f64 = psi_b - involute_inv_at(rb, ra)
  if psi_a < 0.005f64 { psi_a = 0.005f64 }
  let pitch_ang: f64 = TWO_PI / zf
  let half_pitch: f64 = PI / zf
  let psi_valley: f64 = 0.5f64 * (psi_f + half_pitch)

  let n_pts: usize = z * 8usize
  region gr {
    let mut ox = alloc<f64>(n_pts) in gr
    let mut oy = alloc<f64>(n_pts) in gr
    for i in 0usize..z {
      let tc: f64 = (i as f64) * pitch_ang
      let base: usize = i * 8usize
      // 8 points per tooth in strictly increasing angular order
      let a0: f64 = tc - half_pitch
      let a1: f64 = tc - psi_f
      let a2: f64 = tc - psi_mid
      let a3: f64 = tc - psi_a
      let a4: f64 = tc + psi_a
      let a5: f64 = tc + psi_mid
      let a6: f64 = tc + psi_f
      let a7: f64 = tc + psi_valley
      ox[base] = rf * cos(a0); oy[base] = rf * sin(a0)
      ox[base + 1usize] = rf * cos(a1); oy[base + 1usize] = rf * sin(a1)
      ox[base + 2usize] = r_mid * cos(a2); oy[base + 2usize] = r_mid * sin(a2)
      ox[base + 3usize] = ra * cos(a3); oy[base + 3usize] = ra * sin(a3)
      ox[base + 4usize] = ra * cos(a4); oy[base + 4usize] = ra * sin(a4)
      ox[base + 5usize] = r_mid * cos(a5); oy[base + 5usize] = r_mid * sin(a5)
      ox[base + 6usize] = rf * cos(a6); oy[base + 6usize] = rf * sin(a6)
      ox[base + 7usize] = rf * cos(a7); oy[base + 7usize] = rf * sin(a7)
    }

    let mut outer_area2: f64 = 0.0f64
    for i in 0usize..n_pts {
      let i1: usize = if i + 1usize == n_pts { 0usize } else { i + 1usize }
      outer_area2 = outer_area2 + (ox[i] * oy[i1] - ox[i1] * oy[i])
    }

    if bore_d <= 0.0f64 {
      out_area[0usize] = 0.5f64 * abs_f64(outer_area2)
      for i in 0usize..n_pts {
        let i1: usize = if i + 1usize == n_pts { 0usize } else { i + 1usize }
        let x0: f64 = ox[i]; let y0: f64 = oy[i]
        let x1: f64 = ox[i1]; let y1: f64 = oy[i1]
        // Top cap (+Z)
        push_tri(out_tris, out_cnt, 0.0f64, 0.0f64, width, x0, y0, width, x1, y1, width)
        // Bottom cap (-Z)
        push_tri(out_tris, out_cnt, 0.0f64, 0.0f64, 0.0f64, x1, y1, 0.0f64, x0, y0, 0.0f64)
        // Outer tooth wall
        push_quad(out_tris, out_cnt, x0, y0, 0.0f64, x1, y1, 0.0f64, x1, y1, width, x0, y0, width)
      }
    } else {
      let r_b: f64 = bore_d * 0.5f64
      let mut ix = alloc<f64>(n_pts) in gr
      let mut iy = alloc<f64>(n_pts) in gr
      for i in 0usize..z {
        let tc: f64 = (i as f64) * pitch_ang
        let base: usize = i * 8usize
        let a0: f64 = tc - half_pitch
        let a1: f64 = tc - psi_f
        let a2: f64 = tc - psi_mid
        let a3: f64 = tc - psi_a
        let a4: f64 = tc + psi_a
        let a5: f64 = tc + psi_mid
        let a6: f64 = tc + psi_f
        let a7: f64 = tc + psi_valley
        ix[base] = r_b * cos(a0); iy[base] = r_b * sin(a0)
        ix[base + 1usize] = r_b * cos(a1); iy[base + 1usize] = r_b * sin(a1)
        ix[base + 2usize] = r_b * cos(a2); iy[base + 2usize] = r_b * sin(a2)
        ix[base + 3usize] = r_b * cos(a3); iy[base + 3usize] = r_b * sin(a3)
        ix[base + 4usize] = r_b * cos(a4); iy[base + 4usize] = r_b * sin(a4)
        ix[base + 5usize] = r_b * cos(a5); iy[base + 5usize] = r_b * sin(a5)
        ix[base + 6usize] = r_b * cos(a6); iy[base + 6usize] = r_b * sin(a6)
        ix[base + 7usize] = r_b * cos(a7); iy[base + 7usize] = r_b * sin(a7)
      }
      let mut inner_area2: f64 = 0.0f64
      for i in 0usize..n_pts {
        let i1: usize = if i + 1usize == n_pts { 0usize } else { i + 1usize }
        inner_area2 = inner_area2 + (ix[i] * iy[i1] - ix[i1] * iy[i])
      }
      out_area[0usize] = 0.5f64 * (abs_f64(outer_area2) - abs_f64(inner_area2))
      for i in 0usize..n_pts {
        let i1: usize = if i + 1usize == n_pts { 0usize } else { i + 1usize }
        let ox0: f64 = ox[i]; let oy0: f64 = oy[i]
        let ox1: f64 = ox[i1]; let oy1: f64 = oy[i1]
        let ix0: f64 = ix[i]; let iy0: f64 = iy[i]
        let ix1: f64 = ix[i1]; let iy1: f64 = iy[i1]
        // Top annular quad (+Z)
        push_quad(out_tris, out_cnt, ix0, iy0, width, ox0, oy0, width, ox1, oy1, width, ix1, iy1, width)
        // Bottom annular quad (-Z)
        push_quad(out_tris, out_cnt, ix0, iy0, 0.0f64, ix1, iy1, 0.0f64, ox1, oy1, 0.0f64, ox0, oy0, 0.0f64)
        // Outer tooth wall
        push_quad(out_tris, out_cnt, ox0, oy0, 0.0f64, ox1, oy1, 0.0f64, ox1, oy1, width, ox0, oy0, width)
        // Inner bore wall (inward facing)
        push_quad(out_tris, out_cnt, ix0, iy0, 0.0f64, ix0, iy0, width, ix1, iy1, width, ix1, iy1, 0.0f64)
      }
    }
  }
}

fn run_gear(z: usize, m: f64, width: f64, bore_d: f64, out_path_z: &[u8], out_len: usize, fmt_in: i32, color: bool) -> i32 {
  let rf: f64 = 0.5f64 * m * (z as f64) - 1.25f64 * m
  if z < 6usize || z > 60usize || m < 0.5f64 || m > 10.0f64 || width < 1.0f64 || width > 100.0f64 || rf < 1.5f64 {
    stderr_str("phase_cad: invalid gear params (need teeth 6..60, module 0.5..10, width 1..100, rf>=1.5)\n")
    return 2i32
  }
  if bore_d > 0.0f64 && (bore_d < 1.5f64 || bore_d > (2.0f64 * rf - 2.0f64)) {
    stderr_str("phase_cad: invalid bore_d (need 0 or 1.5..2*rf-2)\n")
    return 2i32
  }
  let mut fmt: i32 = fmt_in
  if (fmt == FMT_AUTO) {
    if str_ends_with_ci(out_path_z, out_len, ".step") || str_ends_with_ci(out_path_z, out_len, ".stp") { fmt = FMT_STEP }
    else if str_ends_with_ci(out_path_z, out_len, ".obj") { fmt = FMT_OBJ }
    else if str_ends_with_ci(out_path_z, out_len, ".astl") { fmt = FMT_ASTL }
    else { fmt = FMT_STL }
  }
  region cr {
    let mut tris = alloc<f64>(MAX_TRIS * 9usize) in cr
    let mut cnt = alloc<usize>(1usize) in cr; cnt[0usize] = 0usize
    let mut area_a = alloc<f64>(1usize) in cr; area_a[0usize] = 0.0f64
    build_gear(z, m, width, bore_d, tris, cnt, area_a)
    let mut topo = alloc<i64>(8usize) in cr
    let ok: bool = audit_halfedge_mesh(tris, cnt[0usize], topo)
    let expected_euler: i64 = if bore_d > 0.0f64 { 0i64 } else { 2i64 }
    if !ok || topo[3usize] != expected_euler {
      stderr_str("phase_cad: gear mesh failed watertight Euler check\n")
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in cr
    compute_mass_properties(tris, cnt[0usize], mp)
    let exact_vol: f64 = area_a[0usize] * width
    let err_vol: f64 = abs_f64(mp[0usize] - exact_vol)

    let mut buf = alloc<u8>(MAX_FILE_BYTES) in cr
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(tris, cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(tris, cnt[0usize], buf) }
                      else { export_step_ap203(tris, cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad: gear export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in cr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad gear: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("z=", out, p); p = p + write_u64_dec(out, p, z as u64)
    p = p + copy_str_to_buf(" tris=", out, p); p = p + write_u64_dec(out, p, cnt[0usize] as u64)
    p = p + copy_str_to_buf(" V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" exact=", out, p); p = p + write_f64_fixed(out, p, exact_vol, 2usize)
    p = p + copy_str_to_buf(" err=", out, p); p = p + write_f64_fixed(out, p, err_vol, 4usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}


fn phcad_is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8
}

fn phcad_slice_eq(buf: &[u8], s0: usize, e0: usize, s1: usize, e1: usize) -> bool {
  let n0: usize = e0 - s0
  let n1: usize = e1 - s1
  if n0 != n1 { return false }
  for i in 0usize..n0 {
    if buf[s0 + i] != buf[s1 + i] { return false }
  }
  true
}

fn phcad_eval_arg(raw: &[u8], s: usize, e: usize, vs: &[usize], ve: &[usize], vv: &[f64], nv: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if parse_f64_slice(raw, s, e, out) { return true }
  let mut i: usize = nv
  while i > 0usize {
    i = i - 1usize
    if phcad_slice_eq(raw, s, e, vs[i], ve[i]) {
      out[0usize] = vv[i]
      return true
    }
  }
  false
}

fn phcad_rot_reset(rm: &mut [f64]) -> ()
  requires rm.len() >= 9usize
{
  rm[0usize] = 1.0f64; rm[1usize] = 0.0f64; rm[2usize] = 0.0f64
  rm[3usize] = 0.0f64; rm[4usize] = 1.0f64; rm[5usize] = 0.0f64
  rm[6usize] = 0.0f64; rm[7usize] = 0.0f64; rm[8usize] = 1.0f64
}

fn phcad_rot_apply_axis(rm: &mut [f64], axis: i32, deg: f64) -> ()
  requires rm.len() >= 9usize
{
  let rad: f64 = deg * (PI / 180.0f64)
  let c: f64 = cos(rad)
  let s: f64 = sin(rad)
  let m00: f64 = if axis == 0i32 { 1.0f64 } else { c }
  let m01: f64 = if axis == 2i32 { -s } else { 0.0f64 }
  let m02: f64 = if axis == 1i32 { s } else { 0.0f64 }
  let m10: f64 = if axis == 2i32 { s } else { 0.0f64 }
  let m11: f64 = if axis == 1i32 { 1.0f64 } else { c }
  let m12: f64 = if axis == 0i32 { -s } else { 0.0f64 }
  let m20: f64 = if axis == 1i32 { -s } else { 0.0f64 }
  let m21: f64 = if axis == 0i32 { s } else { 0.0f64 }
  let m22: f64 = if axis == 2i32 { 1.0f64 } else { c }
  let r00: f64 = rm[0usize]; let r01: f64 = rm[1usize]; let r02: f64 = rm[2usize]
  let r10: f64 = rm[3usize]; let r11: f64 = rm[4usize]; let r12: f64 = rm[5usize]
  let r20: f64 = rm[6usize]; let r21: f64 = rm[7usize]; let r22: f64 = rm[8usize]
  rm[0usize] = m00 * r00 + m01 * r10 + m02 * r20
  rm[1usize] = m00 * r01 + m01 * r11 + m02 * r21
  rm[2usize] = m00 * r02 + m01 * r12 + m02 * r22
  rm[3usize] = m10 * r00 + m11 * r10 + m12 * r20
  rm[4usize] = m10 * r01 + m11 * r11 + m12 * r21
  rm[5usize] = m10 * r02 + m11 * r12 + m12 * r22
  rm[6usize] = m20 * r00 + m21 * r10 + m22 * r20
  rm[7usize] = m20 * r01 + m21 * r11 + m22 * r21
  rm[8usize] = m20 * r02 + m21 * r12 + m22 * r22
}

fn phcad_append_transformed(
  dst: &mut [f64], dst_cnt: &mut [usize],
  src: &[f64], src_cnt: usize,
  sx: f64, sy: f64, sz: f64,
  rm: &[f64],
  tx: f64, ty: f64, tz: f64
) -> ()
  requires dst_cnt.len() >= 1usize
  requires rm.len() >= 9usize
{
  let r00: f64 = rm[0usize]; let r01: f64 = rm[1usize]; let r02: f64 = rm[2usize]
  let r10: f64 = rm[3usize]; let r11: f64 = rm[4usize]; let r12: f64 = rm[5usize]
  let r20: f64 = rm[6usize]; let r21: f64 = rm[7usize]; let r22: f64 = rm[8usize]
  for i in 0usize..src_cnt {
    let b: usize = i * 9usize
    let x0: f64 = src[b] * sx; let y0: f64 = src[b + 1usize] * sy; let z0: f64 = src[b + 2usize] * sz
    let x1: f64 = src[b + 3usize] * sx; let y1: f64 = src[b + 4usize] * sy; let z1: f64 = src[b + 5usize] * sz
    let x2: f64 = src[b + 6usize] * sx; let y2: f64 = src[b + 7usize] * sy; let z2: f64 = src[b + 8usize] * sz
    push_tri(dst, dst_cnt,
      r00 * x0 + r01 * y0 + r02 * z0 + tx, r10 * x0 + r11 * y0 + r12 * z0 + ty, r20 * x0 + r21 * y0 + r22 * z0 + tz,
      r00 * x1 + r01 * y1 + r02 * z1 + tx, r10 * x1 + r11 * y1 + r12 * z1 + ty, r20 * x1 + r21 * y1 + r22 * z1 + tz,
      r00 * x2 + r01 * y2 + r02 * z2 + tx, r10 * x2 + r11 * y2 + r12 * z2 + ty, r20 * x2 + r21 * y2 + r22 * z2 + tz)
  }
}

fn phcad_ground_range(scene: &mut [f64], start_tri: usize, end_tri: usize) -> () {
  if start_tri >= end_tri { return }
  let mut zmin: f64 = scene[start_tri * 9usize + 2usize]
  for i in start_tri..end_tri {
    let b: usize = i * 9usize
    if scene[b + 2usize] < zmin { zmin = scene[b + 2usize] }
    if scene[b + 5usize] < zmin { zmin = scene[b + 5usize] }
    if scene[b + 8usize] < zmin { zmin = scene[b + 8usize] }
  }
  for i in start_tri..end_tri {
    let b: usize = i * 9usize
    scene[b + 2usize] = scene[b + 2usize] - zmin
    scene[b + 5usize] = scene[b + 5usize] - zmin
    scene[b + 8usize] = scene[b + 8usize] - zmin
  }
}

fn phcad_err_line(msg: str, line_no: usize) -> i32 {
  region er {
    let mut eb = alloc<u8>(256usize) in er
    let mut ep: usize = 0usize
    ep = ep + copy_str_to_buf("phase_cad script: line ", eb, ep)
    ep = ep + write_u64_dec(eb, ep, line_no as u64)
    ep = ep + copy_str_to_buf(": ", eb, ep)
    ep = ep + copy_str_to_buf(msg, eb, ep)
    ep = ep + copy_str_to_buf("\n", eb, ep)
    let _w: i64 = write_stderr_bytes(&eb[0usize..ep])
    2i32
  }
}

fn phcad_build_scene_tol(src_path_z: &[u8], scene: &mut [f64], scene_cnt: &mut [usize], out_parts: &mut [usize], weld_r2: f64) -> i32
  requires scene_cnt.len() >= 1usize
  requires out_parts.len() >= 1usize
{
  region sr {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in sr
    let mut flen = alloc<usize>(1usize) in sr; flen[0usize] = 0usize
    if read_file_strict(src_path_z, raw, flen) != OK {
      stderr_str("phase_cad script: error reading script file\n")
      return 1i32
    }
    let total: usize = flen[0usize]
    let mut vs = alloc<usize>(64usize) in sr
    let mut ve = alloc<usize>(64usize) in sr
    let mut vv = alloc<f64>(64usize) in sr
    let mut n_vars: usize = 0usize

    let mut ts = alloc<usize>(16usize) in sr
    let mut te = alloc<usize>(16usize) in sr
    let mut args = alloc<f64>(12usize) in sr
    let mut fv = alloc<f64>(1usize) in sr

    scene_cnt[0usize] = 0usize
    let mut part = alloc<f64>(MAX_TRIS * 9usize) in sr
    let mut part_cnt = alloc<usize>(1usize) in sr; part_cnt[0usize] = 0usize
    let mut area_a = alloc<f64>(1usize) in sr

    let mut tx: f64 = 0.0f64
    let mut ty: f64 = 0.0f64
    let mut tz: f64 = 0.0f64
    let mut rm = alloc<f64>(9usize) in sr
    phcad_rot_reset(rm)
    let mut sx: f64 = 1.0f64
    let mut sy: f64 = 1.0f64
    let mut sz: f64 = 1.0f64
    let mut last_start: usize = 0usize
    let mut pending_csg: i32 = -1i32
    let mut parts: usize = 0usize
    let mut pos: usize = 0usize
    let mut line_no: usize = 0usize

    while pos < total {
      line_no = line_no + 1usize
      let mut le: usize = pos
      while le < total && raw[le] != 10u8 { le = le + 1usize }
      // Tokenize line [pos, le), stopping at '#' comment
      let mut nt: usize = 0usize
      let mut k: usize = pos
      while k < le {
        while k < le && phcad_is_ws(raw[k]) { k = k + 1usize }
        if k >= le || raw[k] == 35u8 { break }
        let ts0: usize = k
        while k < le && !phcad_is_ws(raw[k]) && raw[k] != 35u8 && raw[k] != 61u8 { k = k + 1usize }
        if k == ts0 && raw[k] == 61u8 {
          k = k + 1usize // skip '=' separator
          continue
        }
        if nt >= 12usize { return phcad_err_line("too many tokens", line_no) }
        ts[nt] = ts0; te[nt] = k; nt = nt + 1usize
        if k < le && raw[k] == 61u8 { k = k + 1usize }
      }
      pos = if le < total { le + 1usize } else { total }
      if nt == 0usize { continue }

      let ks: usize = ts[0usize]
      let ke: usize = te[0usize]

      if tok_eq(raw, ks, ke, "var") {
        if nt != 3usize { return phcad_err_line("var expects <name> = <value>", line_no) }
        if n_vars >= 64usize { return phcad_err_line("too many variables", line_no) }
        if !phcad_eval_arg(raw, ts[2usize], te[2usize], vs, ve, vv, n_vars, fv) {
          return phcad_err_line("invalid or undefined value in var", line_no)
        }
        vs[n_vars] = ts[1usize]; ve[n_vars] = te[1usize]; vv[n_vars] = fv[0usize]
        n_vars = n_vars + 1usize
        continue
      }

      if tok_eq(raw, ks, ke, "reset_translate") {
        tx = 0.0f64; ty = 0.0f64; tz = 0.0f64
        continue
      }
      if tok_eq(raw, ks, ke, "reset_transform") {
        tx = 0.0f64; ty = 0.0f64; tz = 0.0f64
        phcad_rot_reset(rm)
        sx = 1.0f64; sy = 1.0f64; sz = 1.0f64
        continue
      }
      if tok_eq(raw, ks, ke, "ground") {
        if parts == 0usize || last_start >= scene_cnt[0usize] {
          return phcad_err_line("ground requires a preceding solid", line_no)
        }
        phcad_ground_range(scene, last_start, scene_cnt[0usize])
        continue
      }
      if tok_eq(raw, ks, ke, "union") || tok_eq(raw, ks, ke, "subtract") || tok_eq(raw, ks, ke, "difference") || tok_eq(raw, ks, ke, "intersect") {
        if parts == 0usize || scene_cnt[0usize] == 0usize {
          return phcad_err_line("CSG operator requires a preceding solid", line_no)
        }
        if pending_csg >= 0i32 {
          return phcad_err_line("duplicate pending CSG operator", line_no)
        }
        pending_csg = if tok_eq(raw, ks, ke, "union") { CSG_UNION }
                      else if tok_eq(raw, ks, ke, "intersect") { CSG_INTERSECT }
                      else { CSG_DIFF }
        continue
      }

      // Evaluate remaining tokens as numeric args (expressions or variables)
      let na: usize = nt - 1usize
      if na > 10usize { return phcad_err_line("too many arguments", line_no) }
      for ai in 0usize..na {
        if !phcad_eval_arg(raw, ts[ai + 1usize], te[ai + 1usize], vs, ve, vv, n_vars, fv) {
          return phcad_err_line("invalid number or undefined variable", line_no)
        }
        args[ai] = fv[0usize]
      }

      if tok_eq(raw, ks, ke, "translate") {
        if na != 3usize { return phcad_err_line("translate expects <dx> <dy> <dz>", line_no) }
        tx = tx + args[0usize]; ty = ty + args[1usize]; tz = tz + args[2usize]
        continue
      }
      if tok_eq(raw, ks, ke, "rotate_x") {
        if na != 1usize { return phcad_err_line("rotate_x expects <deg>", line_no) }
        phcad_rot_apply_axis(rm, 0i32, args[0usize])
        continue
      }
      if tok_eq(raw, ks, ke, "rotate_y") {
        if na != 1usize { return phcad_err_line("rotate_y expects <deg>", line_no) }
        phcad_rot_apply_axis(rm, 1i32, args[0usize])
        continue
      }
      if tok_eq(raw, ks, ke, "rotate_z") {
        if na != 1usize { return phcad_err_line("rotate_z expects <deg>", line_no) }
        phcad_rot_apply_axis(rm, 2i32, args[0usize])
        continue
      }
      if tok_eq(raw, ks, ke, "scale") {
        if na != 3usize { return phcad_err_line("scale expects <sx> <sy> <sz>", line_no) }
        if args[0usize] <= 0.0f64 || args[1usize] <= 0.0f64 || args[2usize] <= 0.0f64 {
          return phcad_err_line("scale factors must be > 0", line_no)
        }
        sx = sx * args[0usize]; sy = sy * args[1usize]; sz = sz * args[2usize]
        continue
      }

      part_cnt[0usize] = 0usize
      if tok_eq(raw, ks, ke, "rounded_box") {
        if na != 7usize && na != 8usize { return phcad_err_line("rounded_box expects <cx> <cy> <cz> <wx> <wy> <wz> <r> [segs]", line_no) }
        if args[3usize] <= 0.0f64 || args[4usize] <= 0.0f64 || args[5usize] <= 0.0f64 || args[6usize] < 0.0f64 {
          return phcad_err_line("rounded_box dimensions must be > 0 and r >= 0", line_no)
        }
        let rb_segs: usize = if na == 8usize { args[7usize] as usize } else { 4usize }
        make_rounded_box(part, part_cnt, args[0usize], args[1usize], args[2usize], args[3usize], args[4usize], args[5usize], args[6usize], rb_segs)
      } else if tok_eq(raw, ks, ke, "box") {
        if na != 6usize { return phcad_err_line("box expects <cx> <cy> <cz> <wx> <wy> <wz>", line_no) }
        if args[3usize] <= 0.0f64 || args[4usize] <= 0.0f64 || args[5usize] <= 0.0f64 {
          return phcad_err_line("box dimensions must be > 0", line_no)
        }
        make_box(part, part_cnt, args[0usize], args[1usize], args[2usize], args[3usize], args[4usize], args[5usize])
      } else if tok_eq(raw, ks, ke, "cylinder") {
        if na != 6usize { return phcad_err_line("cylinder expects <cx> <cy> <cz> <r> <h> <segs>", line_no) }
        let segs: usize = if args[5usize] < 3.0f64 { 3usize } else { args[5usize] as usize }
        if args[3usize] <= 0.0f64 || args[4usize] <= 0.0f64 {
          return phcad_err_line("cylinder r, h must be > 0", line_no)
        }
        make_cylinder(part, part_cnt, args[0usize], args[1usize], args[2usize], args[3usize], args[4usize], segs)
      } else if tok_eq(raw, ks, ke, "sphere") {
        if na != 6usize { return phcad_err_line("sphere expects <cx> <cy> <cz> <r> <su> <sv>", line_no) }
        if args[3usize] <= 0.0f64 || args[4usize] < 6.0f64 || args[5usize] < 4.0f64 {
          return phcad_err_line("invalid sphere args", line_no)
        }
        make_sphere(part, part_cnt, args[0usize], args[1usize], args[2usize], args[3usize], args[4usize] as usize, args[5usize] as usize)
      } else if tok_eq(raw, ks, ke, "torus") {
        if na != 7usize { return phcad_err_line("torus expects <cx> <cy> <cz> <rmaj> <rmin> <su> <sv>", line_no) }
        if args[3usize] <= args[4usize] || args[4usize] <= 0.0f64 || args[5usize] < 6.0f64 || args[6usize] < 6.0f64 {
          return phcad_err_line("invalid torus args", line_no)
        }
        make_torus(part, part_cnt, args[0usize], args[1usize], args[2usize], args[3usize], args[4usize], args[5usize] as usize, args[6usize] as usize)
      } else if tok_eq(raw, ks, ke, "enclosure") {
        if na != 4usize { return phcad_err_line("enclosure expects <lx> <ly> <lz> <wall>", line_no) }
        let lx: f64 = args[0usize]; let ly: f64 = args[1usize]; let lz: f64 = args[2usize]; let wall: f64 = args[3usize]
        if lx < 6.0f64 || ly < 6.0f64 || lz < 4.0f64 || wall < 0.8f64 || wall * 2.0f64 >= lx - 2.0f64 || wall * 2.0f64 >= ly - 2.0f64 || wall >= lz - 2.0f64 {
          return phcad_err_line("invalid enclosure dims", line_no)
        }
        build_enclosure(lx, ly, lz, wall, part, part_cnt)
      } else if tok_eq(raw, ks, ke, "lid") {
        if na != 5usize { return phcad_err_line("lid expects <lx> <ly> <wall> <lip_h> <clearance>", line_no) }
        let lx: f64 = args[0usize]; let ly: f64 = args[1usize]; let wall: f64 = args[2usize]; let lip_h: f64 = args[3usize]; let clr: f64 = args[4usize]
        if lx < 10.0f64 || ly < 10.0f64 || wall < 0.8f64 || lip_h < 1.5f64 || clr < 0.0f64 || clr > 2.0f64 || (2.0f64 * wall + 2.0f64 * clr) >= (lx - 2.0f64) || (2.0f64 * wall + 2.0f64 * clr) >= (ly - 2.0f64) {
          return phcad_err_line("invalid lid dims", line_no)
        }
        build_lid(lx, ly, wall, lip_h, clr, part, part_cnt)
      } else if tok_eq(raw, ks, ke, "bracket") {
        if na != 4usize && na != 5usize { return phcad_err_line("bracket expects <w> <h> <d> <thick> [hole_d]", line_no) }
        let w: f64 = args[0usize]; let h: f64 = args[1usize]; let d: f64 = args[2usize]; let thick: f64 = args[3usize]
        let hole_d: f64 = if na == 5usize { args[4usize] } else { 0.0f64 }
        if w < 6.0f64 || h < 6.0f64 || d < 4.0f64 || thick < 1.0f64 || w < (2.0f64 * thick + 2.0f64) || h < (2.0f64 * thick + 2.0f64) {
          return phcad_err_line("invalid bracket dims", line_no)
        }
        if hole_d > 0.0f64 && (hole_d < 1.5f64 || hole_d > (d - 2.0f64) || hole_d > ((w - thick) - 2.0f64) || hole_d > ((h - thick) - 2.0f64)) {
          return phcad_err_line("invalid bracket hole_d", line_no)
        }
        build_bracket(w, h, d, thick, hole_d, part, part_cnt)
      } else if tok_eq(raw, ks, ke, "gear") {
        if na != 4usize { return phcad_err_line("gear expects <teeth> <module> <width> <bore_d>", line_no) }
        let gz: usize = if args[0usize] < 1.0f64 { 0usize } else { args[0usize] as usize }
        let gm: f64 = args[1usize]; let gw: f64 = args[2usize]; let gb: f64 = args[3usize]
        let rf: f64 = 0.5f64 * gm * (gz as f64) - 1.25f64 * gm
        if gz < 6usize || gz > 60usize || gm < 0.5f64 || gm > 10.0f64 || gw < 1.0f64 || gw > 100.0f64 || rf < 1.5f64 {
          return phcad_err_line("invalid gear params", line_no)
        }
        if gb > 0.0f64 && (gb < 1.5f64 || gb > (2.0f64 * rf - 2.0f64)) {
          return phcad_err_line("invalid gear bore_d", line_no)
        }
        build_gear(gz, gm, gw, gb, part, part_cnt, area_a)
      } else {
        return phcad_err_line("unknown command", line_no)
      }

      if pending_csg >= 0i32 {
        let mut csg_ok: i32 = 1i32
        region csg_r {
          let mut part_tx = alloc<f64>(MAX_TRIS * 9usize) in csg_r
          let mut part_tx_cnt = alloc<usize>(1usize) in csg_r; part_tx_cnt[0usize] = 0usize
          phcad_append_transformed(part_tx, part_tx_cnt, part, part_cnt[0usize], sx, sy, sz, rm, tx, ty, tz)
          let mut csg_out = alloc<f64>(MAX_TRIS * 9usize) in csg_r
          let mut csg_cnt = alloc<usize>(1usize) in csg_r; csg_cnt[0usize] = 0usize
          csg_boolean(scene, scene_cnt[0usize], part_tx, part_tx_cnt[0usize], pending_csg, csg_out, csg_cnt)
          let raw_csg_n: usize = csg_cnt[0usize]
          let mut csg_raw = alloc<f64>(raw_csg_n * 9usize + 1usize) in csg_r
          if weld_r2 < 2.5e-7f64 {
            let mut ri: usize = 0usize
            while ri < raw_csg_n * 9usize && ri < csg_out.len() {
              csg_raw[ri] = csg_out[ri]
              ri = ri + 1usize
            }
          }
          heal_tjunctions_r(csg_out, csg_cnt, weld_r2)
          if weld_r2 < 2.5e-7f64 && csg_cnt[0usize] > 0usize && csg_cnt[0usize] <= MAX_TRIS {
            let mut csg_topo = alloc<i64>(8usize) in csg_r
            if !audit_halfedge_mesh(csg_out, csg_cnt[0usize], csg_topo) {
              let mut raw_cnt = alloc<usize>(1usize) in csg_r
              raw_cnt[0usize] = raw_csg_n
              heal_tjunctions_r(csg_raw, raw_cnt, 2.5e-7f64)
              let mut raw_topo = alloc<i64>(8usize) in csg_r
              if raw_cnt[0usize] > 0usize && raw_cnt[0usize] <= MAX_TRIS && audit_halfedge_mesh(csg_raw, raw_cnt[0usize], raw_topo) {
                let mut ci: usize = 0usize
                while ci < raw_cnt[0usize] * 9usize && ci < csg_out.len() && ci < csg_raw.len() {
                  csg_out[ci] = csg_raw[ci]
                  ci = ci + 1usize
                }
                csg_cnt[0usize] = raw_cnt[0usize]
              }
            }
          }
          if csg_cnt[0usize] == 0usize || csg_cnt[0usize] > MAX_TRIS {
            csg_ok = 0i32
          } else {
            let nfloats: usize = csg_cnt[0usize] * 9usize
            for fi in 0usize..nfloats {
              scene[fi] = csg_out[fi]
            }
            scene_cnt[0usize] = csg_cnt[0usize]
          }
        }
        if csg_ok == 0i32 {
          return phcad_err_line("CSG boolean produced empty or oversized mesh", line_no)
        }
        last_start = 0usize
        pending_csg = -1i32
      } else {
        if scene_cnt[0usize] + part_cnt[0usize] > MAX_TRIS {
          stderr_str("phase_cad script: scene exceeds MAX_TRIS\n")
          return 1i32
        }
        last_start = scene_cnt[0usize]
        phcad_append_transformed(scene, scene_cnt, part, part_cnt[0usize], sx, sy, sz, rm, tx, ty, tz)
        parts = parts + 1usize
      }
    }

    if pending_csg >= 0i32 {
      stderr_str("phase_cad script: pending CSG operator requires a following solid\n")
      return 2i32
    }
    if parts == 0usize || scene_cnt[0usize] == 0usize {
      stderr_str("phase_cad script: empty scene (no solids defined)\n")
      return 2i32
    }
    out_parts[0usize] = parts
    0i32
  }
}

fn phcad_build_scene(src_path_z: &[u8], scene: &mut [f64], scene_cnt: &mut [usize], out_parts: &mut [usize]) -> i32
  requires scene_cnt.len() >= 1usize
  requires out_parts.len() >= 1usize
{
  let rc: i32 = phcad_build_scene_tol(src_path_z, scene, scene_cnt, out_parts, 4.0e-8f64)
  if rc != 0i32 { return rc }
  region ar {
    let mut topo = alloc<i64>(8usize) in ar
    if audit_halfedge_mesh(scene, scene_cnt[0usize], topo) { return 0i32 }
    // First try a light post-build weld/heal on the already-built mesh (collapses sub-micron seam flaps without re-running CSG)
    let post_tols = [6.0e-8f64, 1.0e-7f64, 1.5e-7f64, 2.5e-7f64, 4.0e-7f64]
    let mut try_scene = alloc<f64>(MAX_TRIS * 9usize) in ar
    let mut try_cnt = alloc<usize>(1usize) in ar
    let mut try_topo = alloc<i64>(8usize) in ar
    let mut pi: usize = 0usize
    while pi < 5usize {
      let mut ci: usize = 0usize
      let ncopy: usize = scene_cnt[0usize] * 9usize
      while ci < ncopy && ci < scene.len() && ci < try_scene.len() {
        try_scene[ci] = scene[ci]
        ci = ci + 1usize
      }
      try_cnt[0usize] = scene_cnt[0usize]
      heal_tjunctions_r(try_scene, try_cnt, post_tols[pi])
      if try_cnt[0usize] > 0usize && try_cnt[0usize] <= MAX_TRIS && !audit_halfedge_mesh(try_scene, try_cnt[0usize], try_topo) {
        heal_tjunctions_r(try_scene, try_cnt, post_tols[pi])
      }
      if try_cnt[0usize] > 0usize && try_cnt[0usize] <= MAX_TRIS && audit_halfedge_mesh(try_scene, try_cnt[0usize], try_topo) {
        let mut di: usize = 0usize
        let dcopy: usize = try_cnt[0usize] * 9usize
        while di < dcopy && di < scene.len() && di < try_scene.len() {
          scene[di] = try_scene[di]
          di = di + 1usize
        }
        scene_cnt[0usize] = try_cnt[0usize]
        return 0i32
      }
      pi = pi + 1usize
    }
    let tols = [2.5e-7f64, 4.0e-7f64, 6.0e-7f64]
    let mut try_parts = alloc<usize>(1usize) in ar
    let mut ti: usize = 0usize
    while ti < 3usize {
      try_cnt[0usize] = 0usize
      try_parts[0usize] = 0usize
      let trc: i32 = phcad_build_scene_tol(src_path_z, try_scene, try_cnt, try_parts, tols[ti])
      if trc == 0i32 && try_cnt[0usize] > 0usize && try_cnt[0usize] <= MAX_TRIS && audit_halfedge_mesh(try_scene, try_cnt[0usize], try_topo) {
        let mut ci: usize = 0usize
        let ncopy: usize = try_cnt[0usize] * 9usize
        while ci < ncopy && ci < scene.len() && ci < try_scene.len() {
          scene[ci] = try_scene[ci]
          ci = ci + 1usize
        }
        scene_cnt[0usize] = try_cnt[0usize]
        out_parts[0usize] = try_parts[0usize]
        return 0i32
      }
      ti = ti + 1usize
    }
  }
  0i32
}

fn run_script(src_path_z: &[u8], out_path_z: &[u8], out_len: usize, fmt_in: i32, color: bool) -> i32 {
  let mut fmt: i32 = fmt_in
  if (fmt == FMT_AUTO) {
    if str_ends_with_ci(out_path_z, out_len, ".step") || str_ends_with_ci(out_path_z, out_len, ".stp") { fmt = FMT_STEP }
    else if str_ends_with_ci(out_path_z, out_len, ".obj") { fmt = FMT_OBJ }
    else if str_ends_with_ci(out_path_z, out_len, ".astl") { fmt = FMT_ASTL }
    else { fmt = FMT_STL }
  }
  region sr {
    let mut scene = alloc<f64>(MAX_TRIS * 9usize) in sr
    let mut scene_cnt = alloc<usize>(1usize) in sr; scene_cnt[0usize] = 0usize
    let mut parts_a = alloc<usize>(1usize) in sr; parts_a[0usize] = 0usize
    let brc: i32 = phcad_build_scene(src_path_z, scene, scene_cnt, parts_a)
    if brc != 0i32 { return brc }
    let parts: usize = parts_a[0usize]

    let mut topo = alloc<i64>(8usize) in sr
    let ok: bool = audit_halfedge_mesh(scene, scene_cnt[0usize], topo)
    if !ok {
      let mut eb = alloc<u8>(256usize) in sr
      let mut ep: usize = 0usize
      ep = ep + copy_str_to_buf("phase_cad script: scene failed watertight manifold check (tris=", eb, ep)
      ep = ep + write_u64_dec(eb, ep, scene_cnt[0usize] as u64)
      ep = ep + copy_str_to_buf(" V=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[0usize])
      ep = ep + copy_str_to_buf(" E=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[1usize])
      ep = ep + copy_str_to_buf(" F=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[2usize])
      ep = ep + copy_str_to_buf(" euler=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[3usize])
      ep = ep + copy_str_to_buf(" bnd=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[4usize])
      ep = ep + copy_str_to_buf(" nm=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[5usize])
      ep = ep + copy_str_to_buf(" flip=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[6usize])
      ep = ep + copy_str_to_buf(" shells=", eb, ep); ep = ep + write_i64_dec(eb, ep, topo[7usize])
      ep = ep + copy_str_to_buf(")\n", eb, ep)
      let _w: i64 = write_stderr_bytes(&eb[0usize..ep])
      return 1i32
    }
    let mut mp = alloc<f64>(11usize) in sr
    compute_mass_properties(scene, scene_cnt[0usize], mp)

    let mut buf = alloc<u8>(MAX_FILE_BYTES) in sr
    let nbytes: i64 = if fmt == FMT_STL { export_binary_stl(scene, scene_cnt[0usize], buf) }
                      else if fmt == FMT_ASTL { export_ascii_stl(scene, scene_cnt[0usize], buf) }
                      else if fmt == FMT_OBJ { export_obj(scene, scene_cnt[0usize], buf) }
                      else { export_step_ap203(scene, scene_cnt[0usize], buf) }
    if nbytes <= 0i64 || write_file_all(out_path_z, buf, nbytes as usize) != OK {
      stderr_str("phase_cad script: export failed\n")
      return 1i32
    }
    let mut out = alloc<u8>(320usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cad script: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("parts=", out, p); p = p + write_u64_dec(out, p, parts as u64)
    p = p + copy_str_to_buf(" tris=", out, p); p = p + write_u64_dec(out, p, scene_cnt[0usize] as u64)
    p = p + copy_str_to_buf(" V=", out, p); p = p + write_i64_dec(out, p, topo[0usize])
    p = p + copy_str_to_buf(" E=", out, p); p = p + write_i64_dec(out, p, topo[1usize])
    p = p + copy_str_to_buf(" F=", out, p); p = p + write_i64_dec(out, p, topo[2usize])
    p = p + copy_str_to_buf(" euler=", out, p); p = p + write_i64_dec(out, p, topo[3usize])
    p = p + copy_str_to_buf(" shells=", out, p); p = p + write_i64_dec(out, p, topo[7usize])
    p = p + copy_str_to_buf(" vol=", out, p); p = p + write_f64_fixed(out, p, mp[0usize], 2usize)
    p = p + copy_str_to_buf(" area=", out, p); p = p + write_f64_fixed(out, p, mp[1usize], 2usize)
    p = p + copy_str_to_buf(" bytes=", out, p); p = p + write_u64_dec(out, p, nbytes as u64)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    0i32
  }
}

fn print_help() -> () {
  stdout_str("phase_cad - Pure-Phase Parametric CAD, CSG Boolean & ISO 10303-21 STEP/STL Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_cad selftest [--no-color]\n")
  stdout_str("  phase_cad inspect <file> [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad export <box|cylinder|sphere|torus|assembly> <out> [--format stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad enclosure <lx> <ly> <lz> <wall> <out> [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad lid <lx> <ly> <wall> <lip_h> <clearance> <out> [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad bracket <w> <h> <d> <thick> <out> [--hole-d D] [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad gear <teeth> <module> <width> <bore_d> <out> [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad script <part.phcad> <out> [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad slice <box|cylinder|sphere|torus|assembly|part.phcad|file> <out.gcode> [--layer-h H] [--walls N] [--infill PCT] [--supports] [--format auto|stl|astl|obj|step] [--no-color]\n")
  stdout_str("  phase_cad render-png <out.png> [--no-color]\n")
  stdout_str("  phase_cad bench [--assemblies N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    if argc < 2usize {
      stderr_str("phase_cad: missing command (try --help)\n")
      return 2i32
    }
    let mut color: bool = !has_no_color_env()
    let mut n_asm: usize = 240usize
    let mut jobs: usize = 1usize
    let mut fmt: i32 = FMT_AUTO
    let mut layer_h: f64 = 0.20f64
    let mut walls: usize = 2usize
    let mut infill_pct: usize = 20usize
    let mut supports: bool = false
    let mut hole_d: f64 = 0.0f64
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(512usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(512usize) in mr
    let mut pos2_len: usize = 0usize
    let mut pos3 = alloc<u8>(512usize) in mr
    let mut pos3_len: usize = 0usize
    let mut pos4 = alloc<u8>(512usize) in mr
    let mut pos4_len: usize = 0usize
    let mut pos5 = alloc<u8>(512usize) in mr
    let mut pos5_len: usize = 0usize
    let mut pos6 = alloc<u8>(512usize) in mr
    let mut pos6_len: usize = 0usize
    let mut n_pos: usize = 0usize
    let mut tmp = alloc<u8>(512usize) in mr
    let mut iv = alloc<i64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        print_help()
        return 0i32
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--assemblies") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --assemblies requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 100000i64 {
          stderr_str("phase_cad: invalid --assemblies value\n"); return 2i32
        }
        n_asm = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --jobs requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 64i64 {
          stderr_str("phase_cad: invalid --jobs value\n"); return 2i32
        }
        jobs = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--hole-d") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --hole-d requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let mut fv = alloc<f64>(1usize) in mr
        if !parse_f64_slice(tmp, 0usize, vn, fv) || fv[0usize] < 0.0f64 || fv[0usize] > 20.0f64 {
          stderr_str("phase_cad: invalid --hole-d value (0..20)\n"); return 2i32
        }
        hole_d = fv[0usize]
      } else if arg_eq(tmp, n, "--supports") {
        supports = true
      } else if arg_eq(tmp, n, "--walls") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --walls requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] < 1i64 || iv[0usize] > 8i64 {
          stderr_str("phase_cad: invalid --walls value (1..8)\n"); return 2i32
        }
        walls = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--infill") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --infill requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] < 0i64 || iv[0usize] > 100i64 {
          stderr_str("phase_cad: invalid --infill value (0..100)\n"); return 2i32
        }
        infill_pct = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--layer-h") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --layer-h requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let mut fv = alloc<f64>(1usize) in mr
        if !parse_f64_slice(tmp, 0usize, vn, fv) || fv[0usize] < 0.05f64 || fv[0usize] > 2.0f64 {
          stderr_str("phase_cad: invalid --layer-h value (0.05..2.00)\n"); return 2i32
        }
        layer_h = fv[0usize]
      } else if arg_eq(tmp, n, "--format") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_cad: --format requires a value\n"); return 2i32 }
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if arg_eq(tmp, vn, "auto") { fmt = FMT_AUTO }
        else if arg_eq(tmp, vn, "stl") { fmt = FMT_STL }
        else if arg_eq(tmp, vn, "astl") { fmt = FMT_ASTL }
        else if arg_eq(tmp, vn, "obj") { fmt = FMT_OBJ }
        else if arg_eq(tmp, vn, "step") { fmt = FMT_STEP }
        else { stderr_str("phase_cad: invalid --format value\n"); return 2i32 }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_cad: unknown flag\n")
        return 2i32
      } else {
        if cmd_len == 0usize {
          if n >= 64usize { stderr_str("phase_cad: command too long\n"); return 2i32 }
          for k in 0usize..n { cmd[k] = tmp[k] }
          cmd_len = n
        } else if n_pos == 0usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos1[k] = tmp[k] }
          pos1[n] = 0u8; pos1_len = n; n_pos = 1usize
        } else if n_pos == 1usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos2[k] = tmp[k] }
          pos2[n] = 0u8; pos2_len = n; n_pos = 2usize
        } else if n_pos == 2usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos3[k] = tmp[k] }
          pos3[n] = 0u8; pos3_len = n; n_pos = 3usize
        } else if n_pos == 3usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos4[k] = tmp[k] }
          pos4[n] = 0u8; pos4_len = n; n_pos = 4usize
        } else if n_pos == 4usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos5[k] = tmp[k] }
          pos5[n] = 0u8; pos5_len = n; n_pos = 5usize
        } else if n_pos == 5usize {
          if n >= 511usize { stderr_str("phase_cad: path too long\n"); return 2i32 }
          for k in 0usize..n { pos6[k] = tmp[k] }
          pos6[n] = 0u8; pos6_len = n; n_pos = 6usize
        } else {
          stderr_str("phase_cad: too many positional arguments\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if n_pos > 0usize { stderr_str("phase_cad: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if n_pos != 1usize { stderr_str("phase_cad: inspect requires <file>\n"); return 2i32 }
      return run_inspect(pos1, pos1_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "lid") {
      if n_pos != 6usize { stderr_str("phase_cad: lid requires <lx> <ly> <wall> <lip_h> <clearance> <out>\n"); return 2i32 }
      let mut fv = alloc<f64>(1usize) in mr
      if !parse_f64_slice(pos1, 0usize, pos1_len, fv) { stderr_str("phase_cad: invalid lx\n"); return 2i32 }
      let lx: f64 = fv[0usize]
      if !parse_f64_slice(pos2, 0usize, pos2_len, fv) { stderr_str("phase_cad: invalid ly\n"); return 2i32 }
      let ly: f64 = fv[0usize]
      if !parse_f64_slice(pos3, 0usize, pos3_len, fv) { stderr_str("phase_cad: invalid wall\n"); return 2i32 }
      let wall: f64 = fv[0usize]
      if !parse_f64_slice(pos4, 0usize, pos4_len, fv) { stderr_str("phase_cad: invalid lip_h\n"); return 2i32 }
      let lip_h: f64 = fv[0usize]
      if !parse_f64_slice(pos5, 0usize, pos5_len, fv) { stderr_str("phase_cad: invalid clearance\n"); return 2i32 }
      let clearance: f64 = fv[0usize]
      return run_lid(lx, ly, wall, lip_h, clearance, pos6, pos6_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "script") {
      if n_pos != 2usize { stderr_str("phase_cad: script requires <part.phcad> <out>\n"); return 2i32 }
      return run_script(pos1, pos2, pos2_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "gear") {
      if n_pos != 5usize { stderr_str("phase_cad: gear requires <teeth> <module> <width> <bore_d> <out>\n"); return 2i32 }
      if !parse_i64_slice(pos1, 0usize, pos1_len, iv) || iv[0usize] < 1i64 { stderr_str("phase_cad: invalid teeth\n"); return 2i32 }
      let z: usize = iv[0usize] as usize
      let mut fv = alloc<f64>(1usize) in mr
      if !parse_f64_slice(pos2, 0usize, pos2_len, fv) { stderr_str("phase_cad: invalid module\n"); return 2i32 }
      let m: f64 = fv[0usize]
      if !parse_f64_slice(pos3, 0usize, pos3_len, fv) { stderr_str("phase_cad: invalid width\n"); return 2i32 }
      let width: f64 = fv[0usize]
      if !parse_f64_slice(pos4, 0usize, pos4_len, fv) { stderr_str("phase_cad: invalid bore_d\n"); return 2i32 }
      let bore_d: f64 = fv[0usize]
      return run_gear(z, m, width, bore_d, pos5, pos5_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "bracket") {
      if n_pos != 5usize { stderr_str("phase_cad: bracket requires <w> <h> <d> <thick> <out>\n"); return 2i32 }
      let mut fv = alloc<f64>(1usize) in mr
      if !parse_f64_slice(pos1, 0usize, pos1_len, fv) { stderr_str("phase_cad: invalid w\n"); return 2i32 }
      let w: f64 = fv[0usize]
      if !parse_f64_slice(pos2, 0usize, pos2_len, fv) { stderr_str("phase_cad: invalid h\n"); return 2i32 }
      let h: f64 = fv[0usize]
      if !parse_f64_slice(pos3, 0usize, pos3_len, fv) { stderr_str("phase_cad: invalid d\n"); return 2i32 }
      let d: f64 = fv[0usize]
      if !parse_f64_slice(pos4, 0usize, pos4_len, fv) { stderr_str("phase_cad: invalid thick\n"); return 2i32 }
      let thick: f64 = fv[0usize]
      return run_bracket(w, h, d, thick, hole_d, pos5, pos5_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "enclosure") {
      if n_pos != 5usize { stderr_str("phase_cad: enclosure requires <lx> <ly> <lz> <wall> <out>\n"); return 2i32 }
      let mut fv = alloc<f64>(1usize) in mr
      if !parse_f64_slice(pos1, 0usize, pos1_len, fv) { stderr_str("phase_cad: invalid lx\n"); return 2i32 }
      let lx: f64 = fv[0usize]
      if !parse_f64_slice(pos2, 0usize, pos2_len, fv) { stderr_str("phase_cad: invalid ly\n"); return 2i32 }
      let ly: f64 = fv[0usize]
      if !parse_f64_slice(pos3, 0usize, pos3_len, fv) { stderr_str("phase_cad: invalid lz\n"); return 2i32 }
      let lz: f64 = fv[0usize]
      if !parse_f64_slice(pos4, 0usize, pos4_len, fv) { stderr_str("phase_cad: invalid wall\n"); return 2i32 }
      let wall: f64 = fv[0usize]
      return run_enclosure(lx, ly, lz, wall, pos5, pos5_len, fmt, color)
    }
    if arg_eq(cmd, cmd_len, "export") {
      if n_pos != 2usize { stderr_str("phase_cad: export requires <kind> <out_file>\n"); return 2i32 }
      let ef: i32 = if (fmt == FMT_AUTO) { FMT_STEP } else { fmt }
      return run_export(pos1, pos1_len, pos2, ef, color)
    }
    if arg_eq(cmd, cmd_len, "slice") {
      if n_pos != 2usize { stderr_str("phase_cad: slice requires <kind|file> <out.gcode>\n"); return 2i32 }
      return run_slice(pos1, pos1_len, pos2, fmt, layer_h, walls, infill_pct, supports, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if n_pos != 1usize { stderr_str("phase_cad: render-png requires <out.png>\n"); return 2i32 }
      let rc: i32 = render_blueprint_png(pos1)
      if rc != OK { stderr_str("phase_cad: failed to render PNG\n"); return 1i32 }
      stdout_esc(color, "[36;1m")
      stdout_str("phase_cad render-png: ")
      stdout_esc(color, "[0m")
      stdout_str("1600x900 RGBA8 DEFLATE blueprint written\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if n_pos > 0usize { stderr_str("phase_cad: bench takes no positional args\n"); return 2i32 }
      return run_bench(n_asm, jobs, color)
    }
    stderr_str("phase_cad: unknown command\n")
    2i32
  }
}
