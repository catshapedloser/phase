// phase_chem_md.ph
// Pure-Phase Zero-Unsafe 3D Velocity-Verlet Molecular Dynamics (MD) Simulator:
//   - 3D periodic boundary conditions (minimum-image convention)
//   - FCC crystal lattice initializer + Maxwell-Boltzmann velocity seeding (zero COM drift)
//   - Shifted-force Lennard-Jones 12-6 potential + optional Wolf-summed electrostatics
//     with exact C^1 energy and force continuity at cutoff rc
//   - O(N) linked-cell spatial neighbor list with Verlet buffer skin
//   - Symplectic Velocity-Verlet integrator (NVE energy conservation |dE/E|)
//     + Berendsen velocity-rescaling thermostat (NVT)
//   - Real-time radial distribution function g(r), MSD, temperature, virial pressure,
//     and total energy trace
//   - Extended XYZ export (`export-xyz`) and strict fail-closed XYZ simulation (`sim`)
//   - Matched-core multi-system parallel MD ensemble (`bench`, `#tile(60) par for`)
//   - 1600x900 RGBA8 DEFLATE Phase Quantum 3D Molecular Lattice, Energy Drift & g(r)
//     Dashboard PNG renderer (`render-png`)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS /usr/lib/libSystem.B.dylib POSIX syscalls, libm, and GCD for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes & Core Math
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL: i32 = -2i32
const ERR_PARSE: i32 = -3i32
const ERR_NAN: i32 = -4i32
const ERR_PARAM: i32 = -5i32
const ERR_OVERLAP: i32 = -6i32
const ERR_EMPTY: i32 = -7i32
const ERR_CAPACITY: i32 = -8i32

const MAX_ATOMS: usize = 8192usize
const MAX_XYZ_BYTES: usize = 8388608usize
const MAX_PAIRS_PER_ATOM: usize = 96usize
const RDF_BINS: usize = 64usize

const PI: f64 = 3.14159265358979323846f64
const INV_SQRT_PI: f64 = 0.56418958354775628695f64
const OVERLAP_EPS2: f64 = 1.0e-18f64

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

fn exp_f64(x_in: f64) -> f64 {
  if x_in < -700.0f64 { return 0.0f64 }
  if x_in > 700.0f64 { return 1.0e300f64 }
  let ln2: f64 = 0.69314718055994530942f64
  let inv_ln2: f64 = 1.44269504088896340736f64
  let k: i64 = round_i64_f64(x_in * inv_ln2)
  let r: f64 = x_in - (k as f64) * ln2
  let mut p: f64 = 1.0f64 + r * 0.09090909090909091f64
  p = 1.0f64 + r * p * 0.1f64
  p = 1.0f64 + r * p * 0.1111111111111111f64
  p = 1.0f64 + r * p * 0.125f64
  p = 1.0f64 + r * p * 0.14285714285714285f64
  p = 1.0f64 + r * p * 0.16666666666666666f64
  p = 1.0f64 + r * p * 0.2f64
  p = 1.0f64 + r * p * 0.25f64
  p = 1.0f64 + r * p * 0.3333333333333333f64
  p = 1.0f64 + r * p * 0.5f64
  p = 1.0f64 + r * p
  if k == 0i64 { return p }
  let mut scale: f64 = 1.0f64
  let mut kk: i64 = k
  if kk > 0i64 {
    let mut b: f64 = 2.0f64
    while kk > 0i64 {
      if (kk & 1i64) != 0i64 { scale = scale * b }
      b = b * b
      kk = kk >> 1i64
    }
  } else {
    kk = 0i64 - kk
    let mut b: f64 = 0.5f64
    while kk > 0i64 {
      if (kk & 1i64) != 0i64 { scale = scale * b }
      b = b * b
      kk = kk >> 1i64
    }
  }
  p * scale
}

fn ln_f64(x_in: f64) -> f64 {
  if x_in <= 0.0f64 { return -1.0e300f64 }
  let ln2: f64 = 0.69314718055994530942f64
  let mut y: f64 = x_in
  let mut k: i64 = 0i64
  while y >= 1.5f64 { y = y * 0.5f64; k = k + 1i64 }
  while y < 0.75f64 { y = y * 2.0f64; k = k - 1i64 }
  let t: f64 = (y - 1.0f64) / (y + 1.0f64)
  let t2: f64 = t * t
  let mut term: f64 = t
  let mut sum: f64 = t
  let mut d: f64 = 3.0f64
  for _i in 0usize..9usize {
    term = term * t2
    sum = sum + term / d
    d = d + 2.0f64
  }
  2.0f64 * sum + (k as f64) * ln2
}

fn cbrt_f64(x: f64) -> f64 {
  if x <= 0.0f64 { return 0.0f64 }
  let mut y: f64 = exp_f64(ln_f64(x) / 3.0f64)
  for _i in 0usize..3usize {
    y = y - (y * y * y - x) / (3.0f64 * y * y)
  }
  y
}

fn erfc_f64(x_in: f64) -> f64 {
  let x: f64 = abs_f64(x_in)
  let mut r: f64 = 0.0f64
  if x <= 1.5f64 {
    // Exact division-free Horner Maclaurin for erf(x) = (2/sqrt(pi)) * x * sum_{k=0..15} (-x^2)^k / (k!(2k+1))
    let z: f64 = x * x
    let mut p: f64 = -2.467198438859217e-14f64
    p = 3.956041776105825e-13f64 + z * p
    p = -5.948893781845691e-12f64 + z * p
    p = 8.352246869711351e-11f64 + z * p
    p = -1.089423504744959e-9f64 + z * p
    p = 1.311971657801638e-8f64 + z * p
    p = -1.448640710722854e-7f64 + z * p
    p = 1.454524950504712e-6f64 + z * p
    p = -1.316872427983539e-5f64 + z * p
    p = 1.068376068376068e-4f64 + z * p
    p = -7.575757575757576e-4f64 + z * p
    p = 4.629629629629630e-3f64 + z * p
    p = -2.380952380952381e-2f64 + z * p
    p = 0.1f64 + z * p
    p = -0.3333333333333333f64 + z * p
    p = 1.0f64 + z * p
    r = 1.0f64 - (2.0f64 * INV_SQRT_PI) * x * p
  } else if x > 27.0f64 {
    r = 0.0f64
  } else {
    let mut cf: f64 = 0.0f64
    let mut k: usize = 20usize
    while k >= 1usize {
      cf = (0.5f64 * (k as f64)) / (x + cf)
      k = k - 1usize
    }
    r = (INV_SQRT_PI * exp_f64(0.0f64 - x * x)) / (x + cf)
  }
  if x_in < 0.0f64 { return 2.0f64 - r }
  r
}

fn wrap_coord(x: f64, box_l: f64) -> f64 {
  let mut r: f64 = x - floor_f64(x / box_l) * box_l
  if r >= box_l { r = r - box_l }
  if r < 0.0f64 { r = r + box_l }
  r
}

fn wrap_coord_fast(x: f64, box_l: f64) -> f64 {
  let mut r: f64 = x
  if r >= box_l { r = r - box_l } else if r < 0.0f64 { r = r + box_l }
  if r >= box_l || r < 0.0f64 { return wrap_coord(r, box_l) }
  r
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

fn fnv1a_f64_q(h_in: u64, v: f64, scale: f64) -> u64 {
  let q: i64 = round_i64_f64(v * scale)
  fnv1a_u64(h_in, q as u64)
}

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  for i in 0usize..n {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  h
}

fn xorshift64star(state: &mut [u64]) -> u64 {
  let mut x: u64 = state[0usize]
  if x == 0u64 { x = 88172645463325252u64 }
  x = x ^ (x >> 12u64)
  x = x ^ (x << 25u64)
  x = x ^ (x >> 27u64)
  state[0usize] = x
  wrapping_mul(x, 2685821657736338717u64)
}

fn rng_uniform01(state: &mut [u64]) -> f64 {
  let r: u64 = xorshift64star(state) >> 11u64
  let u: f64 = ((r as f64) + 0.5f64) * (1.0f64 / 9007199254740992.0f64)
  clamp_f64(u, 1.0e-12f64, 1.0f64 - 1.0e-12f64)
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
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < buf.len() {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    n
  }
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  for i in 0usize..16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    if off + i < buf.len() {
      buf[off + i] = str_byte(hex, nib)
    }
  }
  16usize
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize) -> usize {
  let mut p: usize = off
  if !is_finite_f64(v_in) {
    return copy_str_to_buf("nan", buf, p)
  }
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0f64 - v
  }
  let mut mult: f64 = 1.0f64
  for _d in 0usize..decs { mult = mult * 10.0f64 }
  let scaled: u64 = floor_f64(v * mult + 0.5f64) as u64
  let m_u64: u64 = mult as u64
  let ipart: u64 = scaled / m_u64
  let fpart: u64 = scaled % m_u64
  p = p + write_u64_dec(buf, p, ipart)
  if decs > 0usize {
    if p < buf.len() { buf[p] = 46u8 }
    p = p + 1usize
    let mut div: u64 = m_u64 / 10u64
    for _d in 0usize..decs {
      let dig: u64 = (fpart / div) % 10u64
      if p < buf.len() { buf[p] = (48u64 + dig) as u8 }
      p = p + 1usize
      if div > 1u64 { div = div / 10u64 }
    }
  }
  p - off
}

fn write_f64_sci(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  let mut p: usize = off
  if !is_finite_f64(v_in) { return copy_str_to_buf("nan", buf, p) }
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0f64 - v
  }
  if v == 0.0f64 {
    return (p - off) + copy_str_to_buf("0.000e+00", buf, p)
  }
  let mut e: i64 = 0i64
  while v >= 10.0f64 && e < 300i64 { v = v * 0.1f64; e = e + 1i64 }
  while v < 1.0f64 && e > -300i64 { v = v * 10.0f64; e = e - 1i64 }
  p = p + write_f64_fixed(buf, p, v, 3usize)
  if p < buf.len() { buf[p] = 101u8 }
  p = p + 1usize
  if e >= 0i64 {
    if p < buf.len() { buf[p] = 43u8 }
    p = p + 1usize
  } else {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    e = 0i64 - e
  }
  if e < 10i64 {
    if p < buf.len() { buf[p] = 48u8 }
    p = p + 1usize
  }
  p = p + write_u64_dec(buf, p, e as u64)
  p - off
}

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 13u8 || c == 10u8
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  for i in 0usize..n {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn parse_i64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [i64]) -> bool {
  if s_in >= e || e > buf.len() { return false }
  let mut i: usize = s_in
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= e { return false }
  let mut acc: i64 = 0i64
  while i < e {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    let d: i64 = (c - 48u8) as i64
    if acc > 922337203685477580i64 { return false }
    acc = acc * 10i64 + d
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_f64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [f64]) -> bool {
  if s_in >= e || e > buf.len() { return false }
  let mut i: usize = s_in
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= e { return false }
  let mut val: f64 = 0.0f64
  let mut has_dig: bool = false
  while i < e && buf[i] >= 48u8 && buf[i] <= 57u8 {
    val = val * 10.0f64 + ((buf[i] - 48u8) as f64)
    has_dig = true
    i = i + 1usize
  }
  if i < e && buf[i] == 46u8 {
    i = i + 1usize
    let mut frac: f64 = 0.1f64
    while i < e && buf[i] >= 48u8 && buf[i] <= 57u8 {
      val = val + ((buf[i] - 48u8) as f64) * frac
      frac = frac * 0.1f64
      has_dig = true
      i = i + 1usize
    }
  }
  if !has_dig { return false }
  if i < e && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < e && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < e && buf[i] == 43u8 { i = i + 1usize }
    if i >= e { return false }
    let mut exp_v: i64 = 0i64
    while i < e && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if exp_v < 1000i64 { exp_v = exp_v * 10i64 + ((buf[i] - 48u8) as i64) }
      i = i + 1usize
    }
    if exp_v > 300i64 { return false }
    let mut k: i64 = 0i64
    while k < exp_v {
      if eneg { val = val * 0.1f64 } else { val = val * 10.0f64 }
      k = k + 1i64
    }
  }
  if i != e { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if len != n || len > buf.len() { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn read_file_all_bytes(path: &[u8], pn: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if pn == 0usize || pn > 4095usize || pn > path.len() || has_nul_byte(path, pn) { return ERR_IO }
  let fd: i32 = open_ro(&path[0usize..pn])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz <= 0i64 || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    if sz == 0i64 { return ERR_EMPTY }
    return ERR_IO
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all_bytes(path: &[u8], pn: usize, src: &[u8], len: usize) -> i32 {
  if pn == 0usize || pn > 4095usize || pn > path.len() || has_nul_byte(path, pn) || len > src.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..pn], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. FCC Lattice Initializer & Maxwell-Boltzmann Velocity Seeding
// ============================================================================

fn init_fcc_lattice(
  nc: usize, box_l: f64, q0: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ux: &mut [f64], uy: &mut [f64], uz: &mut [f64],
  q: &mut [f64]
) -> usize
  requires px.len() >= 4usize * nc * nc * nc
  requires py.len() >= 4usize * nc * nc * nc
  requires pz.len() >= 4usize * nc * nc * nc
  requires ux.len() >= 4usize * nc * nc * nc
  requires uy.len() >= 4usize * nc * nc * nc
  requires uz.len() >= 4usize * nc * nc * nc
  requires q.len() >= 4usize * nc * nc * nc
{
  let a: f64 = box_l / (nc as f64)
  let shift: f64 = 0.25f64 * a
  let mut idx: usize = 0usize
  for iz in 0usize..nc {
    let z0: f64 = (iz as f64) * a + shift
    for iy in 0usize..nc {
      let y0: f64 = (iy as f64) * a + shift
      for ix in 0usize..nc {
        let x0: f64 = (ix as f64) * a + shift
        for b in 0usize..4usize {
          let bx: f64 = if b == 1usize || b == 2usize { 0.5f64 * a } else { 0.0f64 }
          let by: f64 = if b == 1usize || b == 3usize { 0.5f64 * a } else { 0.0f64 }
          let bz: f64 = if b == 2usize || b == 3usize { 0.5f64 * a } else { 0.0f64 }
          let x: f64 = wrap_coord(x0 + bx, box_l)
          let y: f64 = wrap_coord(y0 + by, box_l)
          let z: f64 = wrap_coord(z0 + bz, box_l)
          if idx < px.len() {
            px[idx] = x; py[idx] = y; pz[idx] = z
            ux[idx] = x; uy[idx] = y; uz[idx] = z
            // Electroneutral alternating charges on FCC sublattices (2 positive, 2 negative per cell)
            let sgn: f64 = if b == 0usize || b == 1usize { 1.0f64 } else { -1.0f64 }
            q[idx] = q0 * sgn
          }
          idx = idx + 1usize
        }
      }
    }
  }
  idx
}

fn seed_maxwell_boltzmann(
  n: usize, target_t: f64, seed: u64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64]
) -> ()
  requires n >= 2usize
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
{
  region sr {
    let mut rng = alloc<u64>(1usize) in sr
    rng[0usize] = if seed == 0u64 { 123456789u64 } else { seed }
    let mut sx: f64 = 0.0f64
    let mut sy: f64 = 0.0f64
    let mut sz: f64 = 0.0f64
    for i in 0usize..n {
      let u1: f64 = rng_uniform01(rng)
      let u2: f64 = rng_uniform01(rng)
      let u3: f64 = rng_uniform01(rng)
      let u4: f64 = rng_uniform01(rng)
      let r1: f64 = sqrt(-2.0f64 * ln_f64(u1))
      let r2: f64 = sqrt(-2.0f64 * ln_f64(u3))
      let t1: f64 = 2.0f64 * PI * u2
      let t2: f64 = 2.0f64 * PI * u4
      let gx: f64 = r1 * cos(t1)
      let gy: f64 = r1 * sin(t1)
      let gz: f64 = r2 * cos(t2)
      vx[i] = gx; vy[i] = gy; vz[i] = gz
      sx = sx + gx; sy = sy + gy; sz = sz + gz
    }
    let inv_n: f64 = 1.0f64 / (n as f64)
    let cmx: f64 = sx * inv_n
    let cmy: f64 = sy * inv_n
    let cmz: f64 = sz * inv_n
    let mut ke2: f64 = 0.0f64
    for i in 0usize..n {
      let x: f64 = vx[i] - cmx
      let y: f64 = vy[i] - cmy
      let z: f64 = vz[i] - cmz
      vx[i] = x; vy[i] = y; vz[i] = z
      ke2 = ke2 + x * x + y * y + z * z
    }
    let dof: f64 = (3usize * (n - 1usize)) as f64
    let t_inst: f64 = ke2 / dof
    let scale: f64 = if t_inst > 1.0e-18f64 { sqrt(target_t / t_inst) } else { 0.0f64 }
    for i in 0usize..n {
      vx[i] = vx[i] * scale
      vy[i] = vy[i] * scale
      vz[i] = vz[i] * scale
    }
  }
}

// ============================================================================
// 4. Shifted-Force LJ 12-6 + Wolf Electrostatics & O(N) Linked-Cell Verlet List
// ============================================================================

fn lj_sf_cutoff_u(rc: f64) -> f64 {
  let ir2: f64 = 1.0f64 / (rc * rc)
  let ir6: f64 = ir2 * ir2 * ir2
  4.0f64 * (ir6 * ir6 - ir6)
}

fn lj_sf_cutoff_f(rc: f64) -> f64 {
  let ir2: f64 = 1.0f64 / (rc * rc)
  let ir6: f64 = ir2 * ir2 * ir2
  24.0f64 * (2.0f64 * ir6 * ir6 - ir6) / rc
}

fn wolf_v(r: f64, alpha: f64) -> f64 {
  erfc_f64(alpha * r) / r
}

fn wolf_f(r: f64, alpha: f64) -> f64 {
  let ar: f64 = alpha * r
  let ir: f64 = 1.0f64 / r
  erfc_f64(ar) * ir * ir + (2.0f64 * alpha * INV_SQRT_PI) * exp_f64(0.0f64 - ar * ar) * ir
}

fn build_verlet_cell_list(
  n: usize, box_l: f64, r_list: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  rx0: &mut [f64], ry0: &mut [f64], rz0: &mut [f64],
  cell_head: &mut [i32], cell_next: &mut [i32],
  nb_off: &mut [usize], nb_idx: &mut [usize]
) -> i32
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires rx0.len() >= n
  requires ry0.len() >= n
  requires rz0.len() >= n
  requires cell_head.len() >= 4096usize
  requires cell_next.len() >= n
  requires nb_off.len() >= n + 1usize
{
  let half_l: f64 = 0.5f64 * box_l
  let rl2: f64 = r_list * r_list
  let max_pairs: usize = nb_idx.len()

  for i in 0usize..n {
    rx0[i] = px[i]
    ry0[i] = py[i]
    rz0[i] = pz[i]
  }

  let nc_raw: i64 = floor_f64(box_l / r_list) as i64
  let nc: usize = if nc_raw < 1i64 { 1usize } else if nc_raw > 16i64 { 16usize } else { nc_raw as usize }
  let n_cells: usize = nc * nc * nc
  if n_cells > 4096usize || n_cells > cell_head.len() { return ERR_CAPACITY }

  if nc < 3usize {
    // Small box fallback: still O(N) cell grid degenerates to < 3 cells per axis;
    // build exact i < j Verlet list with minimum-image convention (no periodic self-double-count).
    let mut cur: usize = 0usize
    for i in 0usize..n {
      nb_off[i] = cur
      let xi: f64 = px[i]; let yi: f64 = py[i]; let zi: f64 = pz[i]
      let mut j: usize = i + 1usize
      while j < n {
        let mut dx: f64 = xi - px[j]
        let mut dy: f64 = yi - py[j]
        let mut dz: f64 = zi - pz[j]
        if dx > half_l { dx = dx - box_l } else if dx < -half_l { dx = dx + box_l }
        if dy > half_l { dy = dy - box_l } else if dy < -half_l { dy = dy + box_l }
        if dz > half_l { dz = dz - box_l } else if dz < -half_l { dz = dz + box_l }
        let r2: f64 = dx * dx + dy * dy + dz * dz
        if r2 < OVERLAP_EPS2 { return ERR_OVERLAP }
        if r2 < rl2 {
          if cur >= max_pairs { return ERR_CAPACITY }
          nb_idx[cur] = j
          cur = cur + 1usize
        }
        j = j + 1usize
      }
    }
    nb_off[n] = cur
    return OK
  }

  // Standard O(N) 3D linked-cell list (nc >= 3 per axis, 27 unique neighbor cells)
  for c in 0usize..n_cells { cell_head[c] = -1i32 }
  let inv_cell: f64 = (nc as f64) / box_l
  let nc_i: i64 = nc as i64
  for i in 0usize..n {
    let mut cx: i64 = (px[i] * inv_cell) as i64
    let mut cy: i64 = (py[i] * inv_cell) as i64
    let mut cz: i64 = (pz[i] * inv_cell) as i64
    if cx < 0i64 { cx = 0i64 } else if cx >= nc_i { cx = nc_i - 1i64 }
    if cy < 0i64 { cy = 0i64 } else if cy >= nc_i { cy = nc_i - 1i64 }
    if cz < 0i64 { cz = 0i64 } else if cz >= nc_i { cz = nc_i - 1i64 }
    let cid: usize = ((cz as usize) * nc + (cy as usize)) * nc + (cx as usize)
    cell_next[i] = cell_head[cid]
    cell_head[cid] = i as i32
  }

  let mut cur: usize = 0usize
  for i in 0usize..n {
    nb_off[i] = cur
    let xi: f64 = px[i]; let yi: f64 = py[i]; let zi: f64 = pz[i]
    let mut cx: i64 = (xi * inv_cell) as i64
    let mut cy: i64 = (yi * inv_cell) as i64
    let mut cz: i64 = (zi * inv_cell) as i64
    if cx < 0i64 { cx = 0i64 } else if cx >= nc_i { cx = nc_i - 1i64 }
    if cy < 0i64 { cy = 0i64 } else if cy >= nc_i { cy = nc_i - 1i64 }
    if cz < 0i64 { cz = 0i64 } else if cz >= nc_i { cz = nc_i - 1i64 }

    let mut dzc: i64 = -1i64
    while dzc <= 1i64 {
      let mut nz: i64 = cz + dzc
      if nz < 0i64 { nz = nz + nc_i } else if nz >= nc_i { nz = nz - nc_i }
      let nz_off: usize = (nz as usize) * nc
      let mut dyc: i64 = -1i64
      while dyc <= 1i64 {
        let mut ny: i64 = cy + dyc
        if ny < 0i64 { ny = ny + nc_i } else if ny >= nc_i { ny = ny - nc_i }
        let ny_off: usize = (nz_off + (ny as usize)) * nc
        let mut dxc: i64 = -1i64
        while dxc <= 1i64 {
          let mut nx: i64 = cx + dxc
          if nx < 0i64 { nx = nx + nc_i } else if nx >= nc_i { nx = nx - nc_i }
          let cid: usize = ny_off + (nx as usize)
          let mut j_i: i32 = cell_head[cid]
          while j_i >= 0i32 {
            let j: usize = j_i as usize
            if j > i && j < n {
              let mut dx: f64 = xi - px[j]
              let mut dy: f64 = yi - py[j]
              let mut dz: f64 = zi - pz[j]
              if dx > half_l { dx = dx - box_l } else if dx < -half_l { dx = dx + box_l }
              if dy > half_l { dy = dy - box_l } else if dy < -half_l { dy = dy + box_l }
              if dz > half_l { dz = dz - box_l } else if dz < -half_l { dz = dz + box_l }
              let r2: f64 = dx * dx + dy * dy + dz * dz
              if r2 < OVERLAP_EPS2 { return ERR_OVERLAP }
              if r2 < rl2 {
                if cur >= max_pairs { return ERR_CAPACITY }
                nb_idx[cur] = j
                cur = cur + 1usize
              }
            }
            j_i = if j < n { cell_next[j] } else { -1i32 }
          }
          dxc = dxc + 1i64
        }
        dyc = dyc + 1i64
      }
      dzc = dzc + 1i64
    }
  }
  nb_off[n] = cur
  OK
}

fn needs_verlet_rebuild(
  n: usize, box_l: f64, r_skin: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  rx0: &[f64], ry0: &[f64], rz0: &[f64]
) -> bool
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires rx0.len() >= n
  requires ry0.len() >= n
  requires rz0.len() >= n
{
  let half_l: f64 = 0.5f64 * box_l
  let thresh: f64 = 0.25f64 * r_skin * r_skin
  for i in 0usize..n {
    let mut dx: f64 = px[i] - rx0[i]
    let mut dy: f64 = py[i] - ry0[i]
    let mut dz: f64 = pz[i] - rz0[i]
    if dx > half_l { dx = dx - box_l } else if dx < -half_l { dx = dx + box_l }
    if dy > half_l { dy = dy - box_l } else if dy < -half_l { dy = dy + box_l }
    if dz > half_l { dz = dz - box_l } else if dz < -half_l { dz = dz + box_l }
    if dx * dx + dy * dy + dz * dz >= thresh { return true }
  }
  false
}

fn compute_forces_verlet(
  n: usize, box_l: f64, rc: f64,
  has_charge: bool, alpha: f64,
  uc_lj: f64, fc_lj: f64, vc_wolf: f64, fc_wolf: f64, u_self: f64,
  sample_rdf: bool, rdf_hist: &mut [u64],
  px: &[f64], py: &[f64], pz: &[f64], q: &[f64],
  nb_off: &[usize], nb_idx: &[usize],
  fx: &mut [f64], fy: &mut [f64], fz: &mut [f64],
  out_pe_vir: &mut [f64]
) -> i32
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires q.len() >= n
  requires nb_off.len() >= n + 1usize
  requires fx.len() >= n
  requires fy.len() >= n
  requires fz.len() >= n
  requires out_pe_vir.len() >= 2usize
  requires rdf_hist.len() >= RDF_BINS
{
  for i in 0usize..n {
    fx[i] = 0.0f64
    fy[i] = 0.0f64
    fz[i] = 0.0f64
  }
  let half_l: f64 = 0.5f64 * box_l
  let rc2: f64 = rc * rc
  let inv_dr: f64 = (RDF_BINS as f64) / rc
  let max_k: usize = nb_idx.len()
  let mut pe: f64 = u_self
  let mut vir: f64 = 0.0f64
  let two_a_inv_spi: f64 = 2.0f64 * alpha * INV_SQRT_PI
  let c_lj: f64 = (0.0f64 - uc_lj) - rc * fc_lj
  let c_wolf: f64 = (0.0f64 - vc_wolf) - rc * fc_wolf

  let mut ks: usize = nb_off[0usize]
  for i in 0usize..n {
    let xi: f64 = px[i]
    let yi: f64 = py[i]
    let zi: f64 = pz[i]
    let qi: f64 = q[i]
    let mut fxi: f64 = 0.0f64
    let mut fyi: f64 = 0.0f64
    let mut fzi: f64 = 0.0f64
    let ke: usize = nb_off[i + 1usize]
    if ke <= max_k && ks <= ke {
      for k in ks..ke {
        let j: usize = nb_idx[k]
        if j < n {
          let mut dx: f64 = xi - px[j]
          let mut dy: f64 = yi - py[j]
          let mut dz: f64 = zi - pz[j]
          if dx > half_l { dx = dx - box_l } else if dx < -half_l { dx = dx + box_l }
          if dy > half_l { dy = dy - box_l } else if dy < -half_l { dy = dy + box_l }
          if dz > half_l { dz = dz - box_l } else if dz < -half_l { dz = dz + box_l }
          let r2: f64 = dx * dx + dy * dy + dz * dz
          if r2 < OVERLAP_EPS2 { return ERR_OVERLAP }
          if r2 < rc2 {
            let ir2: f64 = 1.0f64 / r2
            let r: f64 = sqrt(r2)
            let inv_r: f64 = r * ir2
            let ir6: f64 = ir2 * ir2 * ir2
            let ir12: f64 = ir6 * ir6
            let mut u_pair: f64 = 4.0f64 * (ir12 - ir6) + r * fc_lj + c_lj
            let mut f_scal: f64 = 24.0f64 * (2.0f64 * ir12 - ir6) * inv_r - fc_lj
            if has_charge {
              let qij: f64 = qi * q[j]
              if qij != 0.0f64 {
                let ar: f64 = alpha * r
                let z: f64 = ar * ar
                let erfc_ar: f64 = erfc_f64(ar)
                let ez: f64 = if z <= 0.5f64 {
                  let mut ep: f64 = 1.0f64 - z * 0.08333333333333333f64
                  ep = 1.0f64 - z * ep * 0.09090909090909091f64
                  ep = 1.0f64 - z * ep * 0.1f64
                  ep = 1.0f64 - z * ep * 0.1111111111111111f64
                  ep = 1.0f64 - z * ep * 0.125f64
                  ep = 1.0f64 - z * ep * 0.14285714285714285f64
                  ep = 1.0f64 - z * ep * 0.16666666666666666f64
                  ep = 1.0f64 - z * ep * 0.2f64
                  ep = 1.0f64 - z * ep * 0.25f64
                  ep = 1.0f64 - z * ep * 0.3333333333333333f64
                  ep = 1.0f64 - z * ep * 0.5f64
                  1.0f64 - z * ep
                } else {
                  exp_f64(0.0f64 - z)
                }
                let vw: f64 = erfc_ar * inv_r
                let fw: f64 = erfc_ar * ir2 + two_a_inv_spi * ez * inv_r
                u_pair = u_pair + qij * (vw + r * fc_wolf + c_wolf)
                f_scal = f_scal + qij * (fw - fc_wolf)
              }
            }
            pe = pe + u_pair
            vir = vir + r * f_scal
            let f_over_r: f64 = f_scal * inv_r
            let dfx: f64 = f_over_r * dx
            let dfy: f64 = f_over_r * dy
            let dfz: f64 = f_over_r * dz
            fxi = fxi + dfx
            fyi = fyi + dfy
            fzi = fzi + dfz
            fx[j] = fx[j] - dfx
            fy[j] = fy[j] - dfy
            fz[j] = fz[j] - dfz
            if sample_rdf {
              let b: usize = (r * inv_dr) as usize
              if b < RDF_BINS { rdf_hist[b] = rdf_hist[b] + 2u64 }
            }
          }
        }
      }
    }
    ks = ke
    fx[i] = fx[i] + fxi
    fy[i] = fy[i] + fyi
    fz[i] = fz[i] + fzi
  }
  out_pe_vir[0usize] = pe
  out_pe_vir[1usize] = vir
  OK
}

// ============================================================================
// 5. Velocity-Verlet Integrator, Berendsen NVT Thermostat & Telemetry
// ============================================================================

fn verlet_half1_drift(
  n: usize, dt: f64, box_l: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ux: &mut [f64], uy: &mut [f64], uz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  fx: &[f64], fy: &[f64], fz: &[f64]
) -> ()
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires ux.len() >= n
  requires uy.len() >= n
  requires uz.len() >= n
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
  requires fx.len() >= n
  requires fy.len() >= n
  requires fz.len() >= n
{
  let hdt: f64 = 0.5f64 * dt
  for i in 0usize..n {
    let vxi: f64 = vx[i] + hdt * fx[i]
    let vyi: f64 = vy[i] + hdt * fy[i]
    let vzi: f64 = vz[i] + hdt * fz[i]
    vx[i] = vxi; vy[i] = vyi; vz[i] = vzi
    let dx: f64 = dt * vxi
    let dy: f64 = dt * vyi
    let dz: f64 = dt * vzi
    ux[i] = ux[i] + dx
    uy[i] = uy[i] + dy
    uz[i] = uz[i] + dz
    px[i] = wrap_coord_fast(px[i] + dx, box_l)
    py[i] = wrap_coord_fast(py[i] + dy, box_l)
    pz[i] = wrap_coord_fast(pz[i] + dz, box_l)
  }
}

fn verlet_half2_ke(
  n: usize, dt: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  fx: &[f64], fy: &[f64], fz: &[f64]
) -> f64
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
  requires fx.len() >= n
  requires fy.len() >= n
  requires fz.len() >= n
{
  let hdt: f64 = 0.5f64 * dt
  let mut ke2: f64 = 0.0f64
  for i in 0usize..n {
    let vxi: f64 = vx[i] + hdt * fx[i]
    let vyi: f64 = vy[i] + hdt * fy[i]
    let vzi: f64 = vz[i] + hdt * fz[i]
    vx[i] = vxi; vy[i] = vyi; vz[i] = vzi
    ke2 = ke2 + vxi * vxi + vyi * vyi + vzi * vzi
  }
  0.5f64 * ke2
}

fn apply_berendsen(
  n: usize, dt: f64, tau: f64, target_t: f64, cur_ke: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64]
) -> f64
  requires n >= 2usize
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
{
  let dof: f64 = (3usize * (n - 1usize)) as f64
  let t_inst: f64 = (2.0f64 * cur_ke) / dof
  if t_inst <= 1.0e-18f64 { return cur_ke }
  let arg: f64 = 1.0f64 + (dt / tau) * (target_t / t_inst - 1.0f64)
  let lam: f64 = clamp_f64(sqrt(max_f64(arg, 0.25f64)), 0.5f64, 2.0f64)
  for i in 0usize..n {
    vx[i] = vx[i] * lam
    vy[i] = vy[i] * lam
    vz[i] = vz[i] * lam
  }
  cur_ke * lam * lam
}

fn compute_msd(
  n: usize,
  ux: &[f64], uy: &[f64], uz: &[f64],
  u0x: &[f64], u0y: &[f64], u0z: &[f64]
) -> f64
  requires n >= 1usize
  requires ux.len() >= n
  requires uy.len() >= n
  requires uz.len() >= n
  requires u0x.len() >= n
  requires u0y.len() >= n
  requires u0z.len() >= n
{
  let mut s: f64 = 0.0f64
  for i in 0usize..n {
    let dx: f64 = ux[i] - u0x[i]
    let dy: f64 = uy[i] - u0y[i]
    let dz: f64 = uz[i] - u0z[i]
    s = s + dx * dx + dy * dy + dz * dz
  }
  s / (n as f64)
}

fn normalize_rdf(
  n: usize, box_l: f64, rc: f64, samples: usize,
  rdf_hist: &[u64], rdf_g: &mut [f64]
) -> f64
  requires rdf_hist.len() >= RDF_BINS
  requires rdf_g.len() >= RDF_BINS
{
  let dr: f64 = rc / (RDF_BINS as f64)
  let vol: f64 = box_l * box_l * box_l
  let rho: f64 = (n as f64) / vol
  let n_samp: f64 = if samples > 0usize { samples as f64 } else { 1.0f64 }
  let pre: f64 = (4.0f64 / 3.0f64) * PI * rho * (n as f64) * n_samp
  let mut g_max: f64 = 0.0f64
  for b in 0usize..RDF_BINS {
    let r0: f64 = (b as f64) * dr
    let r1: f64 = r0 + dr
    let dv: f64 = r1 * r1 * r1 - r0 * r0 * r0
    let norm: f64 = pre * dv
    let g: f64 = if norm > 1.0e-18f64 { (rdf_hist[b] as f64) / norm } else { 0.0f64 }
    rdf_g[b] = g
    if g > g_max { g_max = g }
  }
  g_max
}

fn trajectory_digest(
  n: usize, px: &[f64], py: &[f64], pz: &[f64],
  vx: &[f64], vy: &[f64], vz: &[f64],
  ke: f64, pe: f64, temp: f64, press: f64, msd: f64, g_max: f64
) -> u64
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, n as u64)
  for i in 0usize..n {
    h = fnv1a_f64_q(h, px[i], 100000.0f64)
    h = fnv1a_f64_q(h, py[i], 100000.0f64)
    h = fnv1a_f64_q(h, pz[i], 100000.0f64)
    h = fnv1a_f64_q(h, vx[i], 100000.0f64)
    h = fnv1a_f64_q(h, vy[i], 100000.0f64)
    h = fnv1a_f64_q(h, vz[i], 100000.0f64)
  }
  h = fnv1a_f64_q(h, ke, 100000.0f64)
  h = fnv1a_f64_q(h, pe, 100000.0f64)
  h = fnv1a_f64_q(h, temp, 100000.0f64)
  h = fnv1a_f64_q(h, press, 100000.0f64)
  h = fnv1a_f64_q(h, msd, 100000.0f64)
  h = fnv1a_f64_q(h, g_max, 100000.0f64)
  h
}

fn validate_md_params(n: usize, box_l: f64, rc: f64, r_skin: f64, dt: f64, temp: f64, tau: f64, alpha: f64) -> i32 {
  if n < 2usize || n > MAX_ATOMS { return ERR_PARAM }
  if !is_finite_f64(box_l) || box_l <= 0.0f64 { return ERR_PARAM }
  if !is_finite_f64(rc) || rc <= 0.0f64 || rc >= 0.5f64 * box_l { return ERR_PARAM }
  if !is_finite_f64(r_skin) || r_skin < 0.0f64 || (rc + r_skin) >= 0.5f64 * box_l { return ERR_PARAM }
  if !is_finite_f64(dt) || dt <= 0.0f64 || dt > 0.05f64 { return ERR_PARAM }
  if !is_finite_f64(temp) || temp <= 0.0f64 || temp > 100.0f64 { return ERR_PARAM }
  if !is_finite_f64(tau) || tau < 0.0f64 { return ERR_PARAM }
  if !is_finite_f64(alpha) || alpha < 0.0f64 { return ERR_PARAM }
  OK
}

// Run a complete MD simulation on initialized arrays; fills out_stats[0..8]:
// [0]=KE, [1]=PE, [2]=T, [3]=P, [4]=max_dE_E, [5]=MSD, [6]=g_max, [7]=rebuilds
fn run_md_trajectory_ws(
  n: usize, box_l: f64, rc: f64, r_skin: f64, dt: f64,
  steps: usize, target_t: f64, tau: f64, alpha: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ux: &mut [f64], uy: &mut [f64], uz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  q: &[f64],
  fx: &mut [f64], fy: &mut [f64], fz: &mut [f64],
  rx0: &mut [f64], ry0: &mut [f64], rz0: &mut [f64],
  u0x: &mut [f64], u0y: &mut [f64], u0z: &mut [f64],
  cell_head: &mut [i32], cell_next: &mut [i32],
  nb_off: &mut [usize], nb_idx: &mut [usize],
  rdf_hist: &mut [u64], pe_vir: &mut [f64],
  rdf_g: &mut [f64],
  out_stats: &mut [f64],
  out_digest: &mut [u64]
) -> i32
  requires n >= 2usize
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires ux.len() >= n
  requires uy.len() >= n
  requires uz.len() >= n
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
  requires q.len() >= n
  requires fx.len() >= n
  requires fy.len() >= n
  requires fz.len() >= n
  requires rx0.len() >= n
  requires ry0.len() >= n
  requires rz0.len() >= n
  requires u0x.len() >= n
  requires u0y.len() >= n
  requires u0z.len() >= n
  requires cell_head.len() >= 4096usize
  requires cell_next.len() >= n
  requires nb_off.len() >= n + 1usize
  requires rdf_hist.len() >= RDF_BINS
  requires pe_vir.len() >= 2usize
  requires rdf_g.len() >= RDF_BINS
  requires out_stats.len() >= 8usize
  requires out_digest.len() >= 1usize
{
  let vrc: i32 = validate_md_params(n, box_l, rc, r_skin, dt, target_t, tau, alpha)
  if vrc != OK { return vrc }

  let mut sum_q2: f64 = 0.0f64
  for i in 0usize..n {
    if !is_finite_f64(px[i]) || !is_finite_f64(py[i]) || !is_finite_f64(pz[i]) { return ERR_NAN }
    if !is_finite_f64(vx[i]) || !is_finite_f64(vy[i]) || !is_finite_f64(vz[i]) { return ERR_NAN }
    if !is_finite_f64(q[i]) { return ERR_NAN }
    sum_q2 = sum_q2 + q[i] * q[i]
  }
  let has_charge: bool = sum_q2 > 1.0e-18f64 && alpha > 0.0f64
  let uc_lj: f64 = lj_sf_cutoff_u(rc)
  let fc_lj: f64 = lj_sf_cutoff_f(rc)
  let vc_wolf: f64 = if has_charge { wolf_v(rc, alpha) } else { 0.0f64 }
  let fc_wolf: f64 = if has_charge { wolf_f(rc, alpha) } else { 0.0f64 }
  let u_self: f64 = if has_charge {
    0.0f64 - (erfc_f64(alpha * rc) / (2.0f64 * rc) + alpha * INV_SQRT_PI) * sum_q2
  } else { 0.0f64 }

  for b in 0usize..RDF_BINS { rdf_hist[b] = 0u64 }
  for i in 0usize..n {
    u0x[i] = ux[i]; u0y[i] = uy[i]; u0z[i] = uz[i]
  }

  let r_list: f64 = rc + r_skin
  let b0: i32 = build_verlet_cell_list(n, box_l, r_list, px, py, pz, rx0, ry0, rz0, cell_head, cell_next, nb_off, nb_idx)
  if b0 != OK { return b0 }
  let mut rebuilds: usize = 1usize

  let f0: i32 = compute_forces_verlet(n, box_l, rc, has_charge, alpha, uc_lj, fc_lj, vc_wolf, fc_wolf, u_self,
    false, rdf_hist, px, py, pz, q, nb_off, nb_idx, fx, fy, fz, pe_vir)
  if f0 != OK { return f0 }

  let mut ke: f64 = 0.0f64
  for i in 0usize..n { ke = ke + 0.5f64 * (vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]) }
  let mut pe: f64 = pe_vir[0usize]
  let mut vir: f64 = pe_vir[1usize]
  let e0: f64 = ke + pe
  let e0_denom: f64 = max_f64(abs_f64(e0), 1.0e-12f64)
  let mut max_de_e: f64 = 0.0f64
  let mut rdf_samples: usize = 0usize
  let rdf_every: usize = if steps >= 20usize { 5usize } else { 1usize }

  for st in 0usize..steps {
    verlet_half1_drift(n, dt, box_l, px, py, pz, ux, uy, uz, vx, vy, vz, fx, fy, fz)
    if needs_verlet_rebuild(n, box_l, r_skin, px, py, pz, rx0, ry0, rz0) {
      let br: i32 = build_verlet_cell_list(n, box_l, r_list, px, py, pz, rx0, ry0, rz0, cell_head, cell_next, nb_off, nb_idx)
      if br != OK { return br }
      rebuilds = rebuilds + 1usize
    }
    let do_rdf: bool = ((st + 1usize) % rdf_every) == 0usize
    let fr: i32 = compute_forces_verlet(n, box_l, rc, has_charge, alpha, uc_lj, fc_lj, vc_wolf, fc_wolf, u_self,
      do_rdf, rdf_hist, px, py, pz, q, nb_off, nb_idx, fx, fy, fz, pe_vir)
    if fr != OK { return fr }
    if do_rdf { rdf_samples = rdf_samples + 1usize }
    pe = pe_vir[0usize]
    vir = pe_vir[1usize]
    ke = verlet_half2_ke(n, dt, vx, vy, vz, fx, fy, fz)
    if tau > 0.0f64 {
      ke = apply_berendsen(n, dt, tau, target_t, ke, vx, vy, vz)
    } else {
      let de_e: f64 = abs_f64((ke + pe) - e0) / e0_denom
      if de_e > max_de_e { max_de_e = de_e }
    }
  }

  let dof: f64 = (3usize * (n - 1usize)) as f64
  let temp: f64 = (2.0f64 * ke) / dof
  let vol: f64 = box_l * box_l * box_l
  let press: f64 = ((n as f64) * temp + vir / 3.0f64) / vol
  let msd: f64 = compute_msd(n, ux, uy, uz, u0x, u0y, u0z)
  let g_max: f64 = normalize_rdf(n, box_l, rc, rdf_samples, rdf_hist, rdf_g)
  let dig: u64 = trajectory_digest(n, px, py, pz, vx, vy, vz, ke, pe, temp, press, msd, g_max)

  out_stats[0usize] = ke
  out_stats[1usize] = pe
  out_stats[2usize] = temp
  out_stats[3usize] = press
  out_stats[4usize] = max_de_e
  out_stats[5usize] = msd
  out_stats[6usize] = g_max
  out_stats[7usize] = rebuilds as f64
  out_digest[0usize] = dig
  OK
}

fn run_md_trajectory(
  n: usize, box_l: f64, rc: f64, r_skin: f64, dt: f64,
  steps: usize, target_t: f64, tau: f64, alpha: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ux: &mut [f64], uy: &mut [f64], uz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  q: &[f64],
  rdf_g: &mut [f64],
  out_stats: &mut [f64],
  out_digest: &mut [u64]
) -> i32
  requires n >= 2usize
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires ux.len() >= n
  requires uy.len() >= n
  requires uz.len() >= n
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
  requires q.len() >= n
  requires rdf_g.len() >= RDF_BINS
  requires out_stats.len() >= 8usize
  requires out_digest.len() >= 1usize
{
  let max_pairs: usize = n * MAX_PAIRS_PER_ATOM
  region mr {
    let mut fx = alloc<f64>(n) in mr
    let mut fy = alloc<f64>(n) in mr
    let mut fz = alloc<f64>(n) in mr
    let mut rx0 = alloc<f64>(n) in mr
    let mut ry0 = alloc<f64>(n) in mr
    let mut rz0 = alloc<f64>(n) in mr
    let mut u0x = alloc<f64>(n) in mr
    let mut u0y = alloc<f64>(n) in mr
    let mut u0z = alloc<f64>(n) in mr
    let mut cell_head = alloc<i32>(4096usize) in mr
    let mut cell_next = alloc<i32>(n) in mr
    let mut nb_off = alloc<usize>(n + 1usize) in mr
    let mut nb_idx = alloc<usize>(max_pairs) in mr
    let mut rdf_hist = alloc<u64>(RDF_BINS) in mr
    let mut pe_vir = alloc<f64>(2usize) in mr
    run_md_trajectory_ws(n, box_l, rc, r_skin, dt, steps, target_t, tau, alpha,
      px, py, pz, ux, uy, uz, vx, vy, vz, q,
      fx, fy, fz, rx0, ry0, rz0, u0x, u0y, u0z,
      cell_head, cell_next, nb_off, nb_idx, rdf_hist, pe_vir,
      rdf_g, out_stats, out_digest)
  }
}

// ============================================================================
// 6. Extended XYZ Export & Strict Fail-Closed XYZ Parser
// ============================================================================

fn format_xyz(
  n: usize, box_l: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  vx: &[f64], vy: &[f64], vz: &[f64], q: &[f64],
  out: &mut [u8]
) -> usize
  requires px.len() >= n
  requires py.len() >= n
  requires pz.len() >= n
  requires vx.len() >= n
  requires vy.len() >= n
  requires vz.len() >= n
  requires q.len() >= n
{
  let mut p: usize = 0usize
  p = p + write_u64_dec(out, p, n as u64)
  p = p + copy_str_to_buf("\nbox=", out, p)
  p = p + write_f64_fixed(out, p, box_l, 8usize)
  p = p + copy_str_to_buf(" phase_chem_md extended xyz\n", out, p)
  for i in 0usize..n {
    p = p + copy_str_to_buf("Ar ", out, p)
    p = p + write_f64_fixed(out, p, px[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, py[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, pz[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, vx[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, vy[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, vz[i], 7usize); p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, q[i], 5usize); p = p + copy_str_to_buf("\n", out, p)
  }
  p
}

fn parse_xyz_strict(
  buf: &[u8], len: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], q: &mut [f64],
  out_n: &mut [usize], out_box: &mut [f64]
) -> i32 {
  if len == 0usize || len > buf.len() { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }
  region pr {
    let mut iv = alloc<i64>(1usize) in pr
    let mut fv = alloc<f64>(1usize) in pr
    let mut pos: usize = 0usize

    // Line 1: atom count
    let l1s: usize = pos
    while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
    let mut l1e: usize = pos
    if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }
    let mut s1: usize = l1s
    while s1 < l1e && is_ws(buf[s1]) { s1 = s1 + 1usize }
    while l1e > s1 && is_ws(buf[l1e - 1usize]) { l1e = l1e - 1usize }
    if !parse_i64_slice(buf, s1, l1e, iv) { return ERR_PARSE }
    let n_i64: i64 = iv[0usize]
    if n_i64 < 2i64 || (n_i64 as usize) > MAX_ATOMS { return ERR_PARAM }
    let n_want: usize = n_i64 as usize

    // Line 2: comment line (optional box=<L>)
    if pos >= len { return ERR_PARSE }
    let l2s: usize = pos
    while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
    let l2e: usize = pos
    if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }
    let mut box_found: f64 = -1.0f64
    let mut k: usize = l2s
    while k + 4usize < l2e {
      if buf[k] == 98u8 && buf[k + 1usize] == 111u8 && buf[k + 2usize] == 120u8 && buf[k + 3usize] == 61u8 {
        let vs: usize = k + 4usize
        let mut ve: usize = vs
        while ve < l2e && !is_ws(buf[ve]) { ve = ve + 1usize }
        if !parse_f64_slice(buf, vs, ve, fv) { return ERR_NAN }
        box_found = fv[0usize]
        break
      }
      k = k + 1usize
    }

    // Atom lines: <sym> x y z [vx vy vz [q]]
    let mut got: usize = 0usize
    let mut vals = alloc<f64>(7usize) in pr
    while pos < len {
      let ls: usize = pos
      while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
      let mut le: usize = pos
      if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }
      let mut s: usize = ls
      while s < le && is_ws(buf[s]) { s = s + 1usize }
      while le > s && is_ws(buf[le - 1usize]) { le = le - 1usize }
      if s >= le { continue }
      if got >= n_want { return ERR_PARSE }

      // Skip species token (must be non-empty ASCII letters)
      let sym_s: usize = s
      while s < le && !is_ws(buf[s]) { s = s + 1usize }
      if s <= sym_s { return ERR_PARSE }

      let mut nf: usize = 0usize
      while s < le {
        while s < le && is_ws(buf[s]) { s = s + 1usize }
        if s >= le { break }
        let ts: usize = s
        while s < le && !is_ws(buf[s]) { s = s + 1usize }
        if nf >= 7usize { return ERR_PARSE }
        if !parse_f64_slice(buf, ts, s, fv) { return ERR_NAN }
        vals[nf] = fv[0usize]
        nf = nf + 1usize
      }
      if nf != 3usize && nf != 6usize && nf != 7usize { return ERR_PARSE }
      px[got] = vals[0usize]; py[got] = vals[1usize]; pz[got] = vals[2usize]
      vx[got] = if nf >= 6usize { vals[3usize] } else { 0.0f64 }
      vy[got] = if nf >= 6usize { vals[4usize] } else { 0.0f64 }
      vz[got] = if nf >= 6usize { vals[5usize] } else { 0.0f64 }
      q[got] = if nf == 7usize { vals[6usize] } else { 0.0f64 }
      got = got + 1usize
    }
    if got != n_want { return ERR_PARSE }
    out_n[0usize] = n_want
    out_box[0usize] = box_found
    OK
  }
}

// ============================================================================
// 7. Pure-Phase RGBA8 DEFLATE PNG Encoder & 5x7 Bitmap Font
// ============================================================================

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
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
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
    let p: usize = pos[0usize]
    if p < out.len() { out[p] = (acc[0usize] & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = acc[0usize] >> 8u64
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
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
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
      if i + 3usize <= raw_len {
        let h3: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[h3]
        prev[i & 32767usize] = cand
        head[h3] = i as i32
        let mut chain: usize = 0usize
        while cand >= 0i32 && chain < 12usize {
          let cu: usize = cand as usize
          if i <= cu || i - cu > 32768usize { break }
          let max_m: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
          let mut ml: usize = 0usize
          while ml < max_m && fbuf[cu + ml] == fbuf[i + ml] { ml = ml + 1usize }
          if ml >= 3usize && ml > best_len {
            best_len = ml
            best_dist = i - cu
            if best_len >= 64usize { break }
          }
          cand = prev[cu & 32767usize]
          chain = chain + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len {
          let ni: usize = i + k
          if ni + 3usize <= raw_len {
            let h3n: usize = lz_hash3(fbuf[ni], fbuf[ni + 1usize], fbuf[ni + 2usize])
            prev[ni & 32767usize] = head[h3n]
            head[h3n] = ni as i32
          }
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

fn blend_px(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: f64) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let idx: usize = ((y as usize) * w + (x as usize)) * 4usize
  if idx + 3usize >= rgba.len() { return }
  let ia: f64 = 1.0f64 - a
  rgba[idx] = clamp_f64((rgba[idx] as f64) * ia + (r as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[idx + 1usize] = clamp_f64((rgba[idx + 1usize] as f64) * ia + (g as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[idx + 2usize] = clamp_f64((rgba[idx + 2usize] as f64) * ia + (b as f64) * a, 0.0f64, 255.0f64) as u8
  rgba[idx + 3usize] = 255u8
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
  let mut x: i64 = x0
  while x < x0 + rw {
    blend_px(rgba, w, h, x, y0, r, g, b, a)
    blend_px(rgba, w, h, x, y0 + rh - 1i64, r, g, b, a)
    x = x + 1i64
  }
  let mut y: i64 = y0
  while y < y0 + rh {
    blend_px(rgba, w, h, x0, y, r, g, b, a)
    blend_px(rgba, w, h, x0 + rw - 1i64, y, r, g, b, a)
    y = y + 1i64
  }
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, r: u8, g: u8, b: u8, a: f64, thick: i64) -> () {
  let dx: f64 = (x1 - x0) as f64
  let dy: f64 = (y1 - y0) as f64
  let steps: i64 = max_f64(abs_f64(dx), abs_f64(dy)) as i64
  if steps <= 0i64 {
    blend_px(rgba, w, h, x0, y0, r, g, b, a)
    return
  }
  let inv_s: f64 = 1.0f64 / (steps as f64)
  let mut k: i64 = 0i64
  while k <= steps {
    let cx: i64 = round_i64_f64((x0 as f64) + dx * (k as f64) * inv_s)
    let cy: i64 = round_i64_f64((y0 as f64) + dy * (k as f64) * inv_s)
    let mut oy: i64 = 0i64 - thick
    while oy <= thick {
      let mut ox: i64 = 0i64 - thick
      while ox <= thick {
        blend_px(rgba, w, h, cx + ox, cy + oy, r, g, b, a)
        ox = ox + 1i64
      }
      oy = oy + 1i64
    }
    k = k + 1i64
  }
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { if row == 0usize { return 14u8 } else if row == 3usize { return 31u8 } else { return 17u8 } }
  if ch == 66u8 { if row == 0usize || row == 3usize || row == 6usize { return 30u8 } else { return 17u8 } }
  if ch == 67u8 { if row == 0usize || row == 6usize { return 14u8 } else if row == 1usize || row == 5usize { return 17u8 } else { return 16u8 } }
  if ch == 68u8 { if row == 0usize || row == 6usize { return 28u8 } else if row == 1usize || row == 5usize { return 18u8 } else { return 17u8 } }
  if ch == 69u8 { if row == 0usize || row == 6usize { return 31u8 } else if row == 3usize { return 30u8 } else { return 16u8 } }
  if ch == 70u8 { if row == 0usize { return 31u8 } else if row == 3usize { return 30u8 } else { return 16u8 } }
  if ch == 71u8 { if row == 0usize || row == 6usize { return 14u8 } else if row == 3usize { return 23u8 } else if row == 4usize || row == 5usize { return 17u8 } else { return 16u8 } }
  if ch == 72u8 { if row == 3usize { return 31u8 } else { return 17u8 } }
  if ch == 73u8 { if row == 0usize || row == 6usize { return 14u8 } else { return 4u8 } }
  if ch == 74u8 { if row == 0usize { return 15u8 } else if row == 6usize { return 12u8 } else if row == 5usize { return 18u8 } else { return 2u8 } }
  if ch == 75u8 { if row == 0usize || row == 6usize { return 17u8 } else if row == 1usize || row == 5usize { return 18u8 } else if row == 2usize || row == 4usize { return 20u8 } else { return 24u8 } }
  if ch == 76u8 { if row == 6usize { return 31u8 } else { return 16u8 } }
  if ch == 77u8 { if row == 1usize { return 27u8 } else if row == 2usize { return 21u8 } else { return 17u8 } }
  if ch == 78u8 { if row == 1usize { return 25u8 } else if row == 2usize { return 21u8 } else if row == 3usize { return 19u8 } else { return 17u8 } }
  if ch == 79u8 { if row == 0usize || row == 6usize { return 14u8 } else { return 17u8 } }
  if ch == 80u8 { if row == 0usize || row == 3usize { return 30u8 } else if row == 1usize || row == 2usize { return 17u8 } else { return 16u8 } }
  if ch == 81u8 { if row == 0usize { return 14u8 } else if row == 4usize { return 21u8 } else if row == 5usize { return 18u8 } else if row == 6usize { return 13u8 } else { return 17u8 } }
  if ch == 82u8 { if row == 0usize || row == 3usize { return 30u8 } else if row == 4usize { return 20u8 } else if row == 5usize { return 18u8 } else { return 17u8 } }
  if ch == 83u8 { if row == 0usize || row == 6usize { return 15u8 } else if row == 3usize { return 14u8 } else if row == 1usize || row == 2usize { return 16u8 } else { return 1u8 } }
  if ch == 84u8 { if row == 0usize { return 31u8 } else { return 4u8 } }
  if ch == 85u8 { if row == 6usize { return 14u8 } else { return 17u8 } }
  if ch == 86u8 { if row == 5usize { return 10u8 } else if row == 6usize { return 4u8 } else { return 17u8 } }
  if ch == 87u8 { if row == 4usize || row == 5usize { return 21u8 } else if row == 6usize { return 10u8 } else { return 17u8 } }
  if ch == 88u8 { if row == 0usize || row == 6usize { return 17u8 } else if row == 1usize || row == 5usize { return 10u8 } else if row == 2usize || row == 4usize { return 4u8 } else { return 4u8 } }
  if ch == 89u8 { if row == 0usize || row == 1usize { return 17u8 } else if row == 2usize { return 10u8 } else { return 4u8 } }
  if ch == 90u8 { if row == 0usize || row == 6usize { return 31u8 } else if row == 1usize { return 1u8 } else if row == 2usize { return 2u8 } else if row == 3usize { return 4u8 } else if row == 4usize { return 8u8 } else { return 16u8 } }
  if ch == 48u8 { if row == 0usize || row == 6usize { return 14u8 } else if row == 2usize { return 19u8 } else if row == 3usize { return 21u8 } else if row == 4usize { return 25u8 } else { return 17u8 } }
  if ch == 49u8 { if row == 0usize { return 4u8 } else if row == 1usize { return 12u8 } else if row == 6usize { return 14u8 } else { return 4u8 } }
  if ch == 50u8 { if row == 0usize { return 14u8 } else if row == 1usize { return 17u8 } else if row == 2usize { return 1u8 } else if row == 3usize { return 6u8 } else if row == 4usize { return 8u8 } else if row == 5usize { return 16u8 } else { return 31u8 } }
  if ch == 51u8 { if row == 0usize || row == 6usize { return 14u8 } else if row == 3usize { return 6u8 } else if row == 1usize || row == 5usize { return 17u8 } else { return 1u8 } }
  if ch == 52u8 { if row == 0usize { return 2u8 } else if row == 1usize { return 6u8 } else if row == 2usize { return 10u8 } else if row == 3usize { return 18u8 } else if row == 4usize { return 31u8 } else { return 2u8 } }
  if ch == 53u8 { if row == 0usize { return 31u8 } else if row == 1usize { return 16u8 } else if row == 2usize { return 30u8 } else if row == 6usize { return 14u8 } else if row == 5usize { return 17u8 } else { return 1u8 } }
  if ch == 54u8 { if row == 0usize || row == 6usize { return 14u8 } else if row == 3usize { return 30u8 } else if row == 1usize || row == 2usize { return 16u8 } else { return 17u8 } }
  if ch == 55u8 { if row == 0usize { return 31u8 } else if row == 1usize { return 1u8 } else if row == 2usize { return 2u8 } else if row == 3usize { return 4u8 } else { return 8u8 } }
  if ch == 56u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 } else { return 17u8 } }
  if ch == 57u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 } else if row == 1usize || row == 2usize { return 17u8 } else { return 1u8 } }
  if ch == 46u8 { if row == 6usize { return 4u8 } else { return 0u8 } }
  if ch == 45u8 { if row == 3usize { return 14u8 } else { return 0u8 } }
  if ch == 43u8 { if row == 3usize { return 14u8 } else if row == 2usize || row == 4usize { return 4u8 } else { return 0u8 } }
  if ch == 58u8 { if row == 2usize || row == 5usize { return 4u8 } else { return 0u8 } }
  if ch == 61u8 { if row == 2usize || row == 4usize { return 14u8 } else { return 0u8 } }
  if ch == 47u8 { if row == 1usize { return 1u8 } else if row == 2usize { return 2u8 } else if row == 3usize { return 4u8 } else if row == 4usize { return 8u8 } else if row == 5usize { return 16u8 } else { return 0u8 } }
  if ch == 95u8 { if row == 6usize { return 31u8 } else { return 0u8 } }
  if ch == 124u8 { return 4u8 }
  if ch == 40u8 { if row == 0usize || row == 6usize { return 2u8 } else if row == 1usize || row == 5usize { return 4u8 } else { return 8u8 } }
  if ch == 41u8 { if row == 0usize || row == 6usize { return 8u8 } else if row == 1usize || row == 5usize { return 4u8 } else { return 2u8 } }
  0u8
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, buf: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  for ci in 0usize..n {
    let ch: u8 = buf[ci]
    let gx: i64 = x0 + (ci as i64) * 6i64 * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, gx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 1.0f64)
        }
      }
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  region tr {
    let mut bbuf = alloc<u8>(n) in tr
    for i in 0usize..n { bbuf[i] = str_byte(s, i) }
    draw_text_buf(rgba, w, h, x0, y0, scale, bbuf, n, r, g, b)
  }
}

// ============================================================================
// 8. 1600x900 Phase Quantum 3D Molecular Lattice, Energy Drift & RDF Dashboard
// ============================================================================

fn project_3d(
  x: f64, y: f64, z: f64, half_l: f64,
  cos_yaw: f64, sin_yaw: f64, cos_pit: f64, sin_pit: f64,
  cx: f64, cy: f64, fov: f64, cam_d: f64,
  out_s: &mut [f64]
) -> () {
  let lx: f64 = x - half_l
  let ly: f64 = y - half_l
  let lz: f64 = z - half_l
  let rx: f64 = lx * cos_yaw - lz * sin_yaw
  let rz0: f64 = lx * sin_yaw + lz * cos_yaw
  let ry: f64 = ly * cos_pit - rz0 * sin_pit
  let rz: f64 = ly * sin_pit + rz0 * cos_pit
  let depth: f64 = cam_d - rz
  let sc: f64 = fov / max_f64(depth, 1.0f64)
  out_s[0usize] = cx + rx * sc
  out_s[1usize] = cy - ry * sc
  out_s[2usize] = depth
  out_s[3usize] = sc
}

fn draw_shaded_sphere(
  rgba: &mut [u8], zbuf: &mut [f64], w: usize, h: usize,
  sx: f64, sy: f64, depth: f64, rad: f64,
  cr: f64, cg: f64, cb: f64,
  clip_x0: i64, clip_y0: i64, clip_x1: i64, clip_y1: i64
) -> () {
  let irad: i64 = (floor_f64(rad) as i64) + 2i64
  let ix0: i64 = round_i64_f64(sx) - irad
  let iy0: i64 = round_i64_f64(sy) - irad
  let ix1: i64 = round_i64_f64(sx) + irad
  let iy1: i64 = round_i64_f64(sy) + irad
  let r2: f64 = rad * rad
  let mut py: i64 = iy0
  while py <= iy1 {
    if py >= clip_y0 && py < clip_y1 {
      let dy: f64 = (py as f64) - sy
      let mut px: i64 = ix0
      while px <= ix1 {
        if px >= clip_x0 && px < clip_x1 {
          let dx: f64 = (px as f64) - sx
          let d2: f64 = dx * dx + dy * dy
          if d2 <= r2 {
            let nz: f64 = sqrt(max_f64(0.0f64, 1.0f64 - d2 / max_f64(r2, 1.0e-6f64)))
            let pdepth: f64 = depth - nz * 0.45f64
            let zi: usize = (py as usize) * w + (px as usize)
            if zi < zbuf.len() && pdepth < zbuf[zi] {
              zbuf[zi] = pdepth
              let nx: f64 = dx / max_f64(rad, 1.0f64)
              let ny: f64 = (0.0f64 - dy) / max_f64(rad, 1.0f64)
              let diff: f64 = max_f64(0.0f64, nx * -0.45f64 + ny * 0.55f64 + nz * 0.70f64)
              let rim: f64 = (1.0f64 - nz) * (1.0f64 - nz)
              let hx: f64 = -0.35f64; let hy: f64 = 0.45f64; let hz: f64 = 0.82f64
              let spec0: f64 = max_f64(0.0f64, nx * hx + ny * hy + nz * hz)
              let spec: f64 = spec0 * spec0 * spec0 * spec0 * spec0 * spec0 * spec0 * spec0
              let fog: f64 = clamp_f64(1.35f64 - depth * 0.032f64, 0.35f64, 1.0f64)
              let rr: f64 = (cr * (0.20f64 + 0.80f64 * diff) + 56.0f64 * rim + 220.0f64 * spec) * fog
              let gg: f64 = (cg * (0.20f64 + 0.80f64 * diff) + 189.0f64 * rim + 240.0f64 * spec) * fog
              let bb: f64 = (cb * (0.20f64 + 0.80f64 * diff) + 248.0f64 * rim + 255.0f64 * spec) * fog
              let pidx: usize = zi * 4usize
              if pidx + 3usize < rgba.len() {
                rgba[pidx] = clamp_f64(rr, 0.0f64, 255.0f64) as u8
                rgba[pidx + 1usize] = clamp_f64(gg, 0.0f64, 255.0f64) as u8
                rgba[pidx + 2usize] = clamp_f64(bb, 0.0f64, 255.0f64) as u8
                rgba[pidx + 3usize] = 255u8
              }
            }
          }
        }
        px = px + 1i64
      }
    }
    py = py + 1i64
  }
}

fn run_render_png(out_path: &[u8], out_plen: usize, color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let nc: usize = 5usize
  let n: usize = 4usize * nc * nc * nc // 500 atoms
  let rho: f64 = 0.80f64
  let box_l: f64 = cbrt_f64((n as f64) / rho)
  let rc: f64 = 2.5f64
  let r_skin: f64 = 0.35f64
  let dt: f64 = 0.0025f64
  let steps: usize = 320usize
  let target_t: f64 = 1.05f64

  region rr {
    let mut px = alloc<f64>(n) in rr; let mut py = alloc<f64>(n) in rr; let mut pz = alloc<f64>(n) in rr
    let mut ux = alloc<f64>(n) in rr; let mut uy = alloc<f64>(n) in rr; let mut uz = alloc<f64>(n) in rr
    let mut u0x = alloc<f64>(n) in rr; let mut u0y = alloc<f64>(n) in rr; let mut u0z = alloc<f64>(n) in rr
    let mut vx = alloc<f64>(n) in rr; let mut vy = alloc<f64>(n) in rr; let mut vz = alloc<f64>(n) in rr
    let mut fx = alloc<f64>(n) in rr; let mut fy = alloc<f64>(n) in rr; let mut fz = alloc<f64>(n) in rr
    let mut rx0 = alloc<f64>(n) in rr; let mut ry0 = alloc<f64>(n) in rr; let mut rz0 = alloc<f64>(n) in rr
    let mut q = alloc<f64>(n) in rr
    let mut cell_head = alloc<i32>(4096usize) in rr
    let mut cell_next = alloc<i32>(n) in rr
    let mut nb_off = alloc<usize>(n + 1usize) in rr
    let mut nb_idx = alloc<usize>(n * MAX_PAIRS_PER_ATOM) in rr
    let mut rdf_hist = alloc<u64>(RDF_BINS) in rr
    let mut rdf_g = alloc<f64>(RDF_BINS) in rr
    let mut pe_vir = alloc<f64>(2usize) in rr
    let mut ke_tr = alloc<f64>(steps) in rr
    let mut pe_tr = alloc<f64>(steps) in rr
    let mut et_tr = alloc<f64>(steps) in rr
    let mut de_tr = alloc<f64>(steps) in rr
    let mut msd_tr = alloc<f64>(steps) in rr
    for b in 0usize..RDF_BINS { rdf_hist[b] = 0u64 }

    let _na: usize = init_fcc_lattice(nc, box_l, 0.35f64, px, py, pz, ux, uy, uz, q)
    seed_maxwell_boltzmann(n, target_t, 20261225u64, vx, vy, vz)
    for i in 0usize..n { u0x[i] = ux[i]; u0y[i] = uy[i]; u0z[i] = uz[i] }

    let alpha: f64 = 0.25f64
    let uc_lj: f64 = lj_sf_cutoff_u(rc)
    let fc_lj: f64 = lj_sf_cutoff_f(rc)
    let vc_w: f64 = wolf_v(rc, alpha)
    let fc_w: f64 = wolf_f(rc, alpha)
    let mut sq2: f64 = 0.0f64
    for i in 0usize..n { sq2 = sq2 + q[i] * q[i] }
    let u_self: f64 = 0.0f64 - (erfc_f64(alpha * rc) / (2.0f64 * rc) + alpha * INV_SQRT_PI) * sq2

    let _b0: i32 = build_verlet_cell_list(n, box_l, rc + r_skin, px, py, pz, rx0, ry0, rz0, cell_head, cell_next, nb_off, nb_idx)
    let _f0: i32 = compute_forces_verlet(n, box_l, rc, true, alpha, uc_lj, fc_lj, vc_w, fc_w, u_self,
      false, rdf_hist, px, py, pz, q, nb_off, nb_idx, fx, fy, fz, pe_vir)

    let mut ke: f64 = 0.0f64
    for i in 0usize..n { ke = ke + 0.5f64 * (vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]) }
    let e0: f64 = ke + pe_vir[0usize]
    let e0_den: f64 = max_f64(abs_f64(e0), 1.0e-12f64)
    let mut rebuilds: usize = 1usize
    let mut rdf_samples: usize = 0usize
    let mut max_de: f64 = 0.0f64
    let mut last_press: f64 = 0.0f64
    let mut last_temp: f64 = target_t

    for st in 0usize..steps {
      verlet_half1_drift(n, dt, box_l, px, py, pz, ux, uy, uz, vx, vy, vz, fx, fy, fz)
      if needs_verlet_rebuild(n, box_l, r_skin, px, py, pz, rx0, ry0, rz0) {
        let _br: i32 = build_verlet_cell_list(n, box_l, rc + r_skin, px, py, pz, rx0, ry0, rz0, cell_head, cell_next, nb_off, nb_idx)
        rebuilds = rebuilds + 1usize
      }
      let do_rdf: bool = st >= 40usize && ((st % 4usize) == 0usize)
      let _fr: i32 = compute_forces_verlet(n, box_l, rc, true, alpha, uc_lj, fc_lj, vc_w, fc_w, u_self,
        do_rdf, rdf_hist, px, py, pz, q, nb_off, nb_idx, fx, fy, fz, pe_vir)
      if do_rdf { rdf_samples = rdf_samples + 1usize }
      ke = verlet_half2_ke(n, dt, vx, vy, vz, fx, fy, fz)
      let pe: f64 = pe_vir[0usize]
      let et: f64 = ke + pe
      let de: f64 = abs_f64(et - e0) / e0_den
      if de > max_de { max_de = de }
      ke_tr[st] = ke
      pe_tr[st] = pe
      et_tr[st] = et
      de_tr[st] = de
      msd_tr[st] = compute_msd(n, ux, uy, uz, u0x, u0y, u0z)
      last_temp = (2.0f64 * ke) / ((3usize * (n - 1usize)) as f64)
      last_press = ((n as f64) * last_temp + pe_vir[1usize] / 3.0f64) / (box_l * box_l * box_l)
    }
    let g_max: f64 = normalize_rdf(n, box_l, rc, rdf_samples, rdf_hist, rdf_g)

    // Allocate 1600x900 RGBA8 canvas & Z-buffer
    let mut rgba = alloc<u8>(w * h * 4usize) in rr
    let mut zbuf = alloc<f64>(w * h) in rr
    for i in 0usize..(w * h) { zbuf[i] = 1.0e9f64 }

    // Background Phase Quantum deep indigo gradient (#070913 -> #0f162b with subtle radial nebula)
    for y in 0usize..h {
      let fy: f64 = (y as f64) / (h as f64)
      for x in 0usize..w {
        let fx0: f64 = (x as f64) / (w as f64)
        let gx: f64 = (fx0 - 0.30f64) * 1.9f64
        let gy: f64 = (fy - 0.52f64) * 1.7f64
        let neb: f64 = max_f64(0.0f64, 1.0f64 - sqrt(gx * gx + gy * gy))
        let r0: f64 = 7.0f64 + 12.0f64 * fy + 24.0f64 * neb * neb
        let g0: f64 = 9.0f64 + 14.0f64 * fy + 16.0f64 * neb * neb
        let b0: f64 = 19.0f64 + 28.0f64 * fy + 58.0f64 * neb * neb
        let idx: usize = (y * w + x) * 4usize
        rgba[idx] = clamp_f64(r0, 0.0f64, 255.0f64) as u8
        rgba[idx + 1usize] = clamp_f64(g0, 0.0f64, 255.0f64) as u8
        rgba[idx + 2usize] = clamp_f64(b0, 0.0f64, 255.0f64) as u8
        rgba[idx + 3usize] = 255u8
      }
    }

    // Header bar
    fill_rect(rgba, w, h, 0i64, 0i64, 1600i64, 66i64, 10u8, 14u8, 30u8, 0.92f64)
    fill_rect(rgba, w, h, 0i64, 65i64, 1600i64, 2i64, 56u8, 189u8, 248u8, 0.85f64)
    draw_text(rgba, w, h, 28i64, 18i64, 3i64, "PHASE_CHEM_MD", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 282i64, 24i64, 2i64, "VELOCITY-VERLET 3D MOLECULAR DYNAMICS // SHIFTED-FORCE LJ + WOLF", 226u8, 232u8, 240u8)
    fill_rect(rgba, w, h, 1136i64, 16i64, 440i64, 34i64, 37u8, 99u8, 235u8, 0.25f64)
    stroke_rect(rgba, w, h, 1136i64, 16i64, 440i64, 34i64, 56u8, 189u8, 248u8, 0.8f64)
    draw_text(rgba, w, h, 1152i64, 26i64, 2i64, "0 UNSAFE | NVE + WOLF | O(N) VERLET", 56u8, 189u8, 248u8)

    // Panel 1 (Left): 3D Periodic Molecular Lattice
    let p1x: i64 = 24i64; let p1y: i64 = 88i64; let p1w: i64 = 900i64; let p1h: i64 = 788i64
    fill_rect(rgba, w, h, p1x, p1y, p1w, p1h, 11u8, 15u8, 31u8, 0.78f64)
    stroke_rect(rgba, w, h, p1x, p1y, p1w, p1h, 56u8, 189u8, 248u8, 0.55f64)
    draw_text(rgba, w, h, p1x + 18i64, p1y + 14i64, 2i64, "3D PERIODIC FCC LATTICE (N=500 | RHO=0.80 | WOLF Q=+/-0.35)", 56u8, 189u8, 248u8)

    // Draw 3D periodic simulation box wireframe + shaded atoms
    let half_l: f64 = 0.5f64 * box_l
    let yaw: f64 = 0.62f64
    let pit: f64 = 0.42f64
    let cyaw: f64 = cos(yaw); let syaw: f64 = sin(yaw)
    let cpit: f64 = cos(pit); let spit: f64 = sin(pit)
    let cam_cx: f64 = (p1x as f64) + 450.0f64
    let cam_cy: f64 = (p1y as f64) + 415.0f64
    let fov: f64 = 1080.0f64
    let cam_d: f64 = box_l * 2.15f64

    let mut prj = alloc<f64>(4usize) in rr
    let mut cx_b = alloc<f64>(8usize) in rr
    let mut cy_b = alloc<f64>(8usize) in rr
    for ci in 0usize..8usize {
      let bx: f64 = if (ci & 1usize) != 0usize { box_l } else { 0.0f64 }
      let by: f64 = if (ci & 2usize) != 0usize { box_l } else { 0.0f64 }
      let bz: f64 = if (ci & 4usize) != 0usize { box_l } else { 0.0f64 }
      project_3d(bx, by, bz, half_l, cyaw, syaw, cpit, spit, cam_cx, cam_cy, fov, cam_d, prj)
      cx_b[ci] = prj[0usize]; cy_b[ci] = prj[1usize]
    }
    // 12 cube edges:
    let ce0 = [0usize,2usize,4usize,6usize, 0usize,1usize,4usize,5usize, 0usize,1usize,2usize,3usize]
    let ce1 = [1usize,3usize,5usize,7usize, 2usize,3usize,6usize,7usize, 4usize,5usize,6usize,7usize]
    for ei in 0usize..12usize {
      let a: usize = ce0[ei]; let b: usize = ce1[ei]
      draw_line(rgba, w, h, round_i64_f64(cx_b[a]), round_i64_f64(cy_b[a]),
        round_i64_f64(cx_b[b]), round_i64_f64(cy_b[b]), 56u8, 189u8, 248u8, 0.45f64, 0i64)
    }

    // Project all 500 atoms
    let mut ax = alloc<f64>(n) in rr
    let mut ay = alloc<f64>(n) in rr
    let mut ad = alloc<f64>(n) in rr
    let mut ar = alloc<f64>(n) in rr
    for i in 0usize..n {
      project_3d(px[i], py[i], pz[i], half_l, cyaw, syaw, cpit, spit, cam_cx, cam_cy, fov, cam_d, prj)
      ax[i] = prj[0usize]; ay[i] = prj[1usize]; ad[i] = prj[2usize]; ar[i] = prj[3usize] * 0.25f64
    }

    // Subtle nearest-neighbor coordination bonds (r < 1.28 sigma, unwrapped within box)
    for i in 0usize..n {
      let ks: usize = nb_off[i]
      let ke: usize = nb_off[i + 1usize]
      for k in ks..ke {
        let j: usize = nb_idx[k]
        if j < n {
          let dx: f64 = px[i] - px[j]
          let dy: f64 = py[i] - py[j]
          let dz: f64 = pz[i] - pz[j]
          if dx * dx + dy * dy + dz * dz < 1.55f64 {
            draw_line(rgba, w, h, round_i64_f64(ax[i]), round_i64_f64(ay[i]),
              round_i64_f64(ax[j]), round_i64_f64(ay[j]), 124u8, 58u8, 237u8, 0.20f64, 0i64)
          }
        }
      }
    }

    // Draw Z-buffered shaded 3D spheres colored by charge + kinetic speed (cyan/blue vs violet/magenta)
    for i in 0usize..n {
      let spd: f64 = clamp_f64(sqrt(vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]) * 0.35f64, 0.0f64, 1.0f64)
      let cr: f64 = if q[i] > 0.0f64 { 34.0f64 + 60.0f64 * spd } else { 124.0f64 + 65.0f64 * spd }
      let cg: f64 = if q[i] > 0.0f64 { 170.0f64 + 65.0f64 * spd } else { 70.0f64 + 55.0f64 * spd }
      let cb: f64 = if q[i] > 0.0f64 { 248.0f64 } else { 247.0f64 }
      draw_shaded_sphere(rgba, zbuf, w, h, ax[i], ay[i], ad[i], ar[i], cr, cg, cb,
        p1x + 4i64, p1y + 40i64, p1x + p1w - 4i64, p1y + p1h - 44i64)
    }

    // Legend inside Panel 1 bottom
    fill_rect(rgba, w, h, p1x + 18i64, p1y + p1h - 34i64, 14i64, 14i64, 34u8, 211u8, 238u8, 1.0f64)
    draw_text(rgba, w, h, p1x + 38i64, p1y + p1h - 33i64, 2i64, "Q=+0.35 CATION", 200u8, 230u8, 250u8)
    fill_rect(rgba, w, h, p1x + 236i64, p1y + p1h - 34i64, 14i64, 14i64, 168u8, 85u8, 247u8, 1.0f64)
    draw_text(rgba, w, h, p1x + 256i64, p1y + p1h - 33i64, 2i64, "Q=-0.35 ANION", 220u8, 200u8, 250u8)
    draw_text(rgba, w, h, p1x + 448i64, p1y + p1h - 33i64, 2i64, "SPEED-GLOW | BONDS R LE 1.25 SIGMA", 148u8, 163u8, 184u8)

    // Panel 2 (Right Top): Radial Distribution Function g(r)
    let rxp: i64 = 944i64; let rw: i64 = 632i64
    let p2y: i64 = 88i64; let p2h: i64 = 250i64
    fill_rect(rgba, w, h, rxp, p2y, rw, p2h, 11u8, 15u8, 31u8, 0.82f64)
    stroke_rect(rgba, w, h, rxp, p2y, rw, p2h, 34u8, 211u8, 238u8, 0.55f64)
    draw_text(rgba, w, h, rxp + 16i64, p2y + 12i64, 2i64, "RADIAL DISTRIBUTION FUNCTION G(R) (0..RC)", 34u8, 211u8, 238u8)

    let gx0: i64 = rxp + 48i64; let gy0: i64 = p2y + 42i64; let gw: i64 = rw - 72i64; let gh: i64 = 176i64
    fill_rect(rgba, w, h, gx0, gy0, gw, gh, 7u8, 9u8, 19u8, 0.90f64)
    let g_scale: f64 = max_f64(g_max * 1.15f64, 2.5f64)
    // Ideal gas reference line g(r) = 1.0
    let y_one: i64 = gy0 + gh - round_i64_f64((1.0f64 / g_scale) * (gh as f64))
    let mut dx_dash: i64 = gx0
    while dx_dash < gx0 + gw {
      draw_line(rgba, w, h, dx_dash, y_one, dx_dash + 6i64, y_one, 148u8, 163u8, 184u8, 0.55f64, 0i64)
      dx_dash = dx_dash + 12i64
    }
    draw_text(rgba, w, h, gx0 + 6i64, y_one - 14i64, 1i64, "G=1.0 IDEAL", 148u8, 163u8, 184u8)

    let mut prev_x: i64 = gx0
    let mut prev_y: i64 = gy0 + gh
    for b in 0usize..RDF_BINS {
      let cx_p: i64 = gx0 + round_i64_f64(((b as f64) + 0.5f64) / (RDF_BINS as f64) * (gw as f64))
      let cy_p: i64 = gy0 + gh - round_i64_f64(clamp_f64(rdf_g[b] / g_scale, 0.0f64, 1.0f64) * (gh as f64))
      // Shaded vertical bar under curve
      fill_rect(rgba, w, h, cx_p - 3i64, cy_p, 7i64, gy0 + gh - cy_p, 37u8, 99u8, 235u8, 0.30f64)
      if b > 0usize {
        draw_line(rgba, w, h, prev_x, prev_y, cx_p, cy_p, 34u8, 211u8, 238u8, 0.95f64, 1i64)
      }
      prev_x = cx_p; prev_y = cy_p
    }
    stroke_rect(rgba, w, h, gx0, gy0, gw, gh, 56u8, 189u8, 248u8, 0.45f64)
    draw_text(rgba, w, h, gx0, gy0 + gh + 8i64, 1i64, "R=0.0", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, gx0 + gw / 2i64 - 24i64, gy0 + gh + 8i64, 1i64, "R=1.25", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, gx0 + gw - 42i64, gy0 + gh + 8i64, 1i64, "RC=2.5", 148u8, 163u8, 184u8)

    // Panel 3 (Right Middle): Symplectic NVE Energy Conservation & |dE/E| Drift
    let p3y: i64 = 356i64; let p3h: i64 = 250i64
    fill_rect(rgba, w, h, rxp, p3y, rw, p3h, 11u8, 15u8, 31u8, 0.82f64)
    stroke_rect(rgba, w, h, rxp, p3y, rw, p3h, 168u8, 85u8, 247u8, 0.55f64)
    draw_text(rgba, w, h, rxp + 16i64, p3y + 12i64, 2i64, "SYMPLECTIC NVE ENERGY DRIFT |DE/E| (320 STEPS)", 168u8, 85u8, 247u8)

    let ex0: i64 = rxp + 48i64; let ey0: i64 = p3y + 42i64; let ew: i64 = rw - 72i64; let eh: i64 = 176i64
    fill_rect(rgba, w, h, ex0, ey0, ew, eh, 7u8, 9u8, 19u8, 0.90f64)
    let de_ceil: f64 = max_f64(max_de * 1.35f64, 1.0e-5f64)
    let mut px_e: i64 = ex0
    let mut py_e: i64 = ey0 + eh
    for st in 0usize..steps {
      let cx_e: i64 = ex0 + round_i64_f64((st as f64) / ((steps - 1usize) as f64) * (ew as f64))
      let cy_e: i64 = ey0 + eh - round_i64_f64(clamp_f64(de_tr[st] / de_ceil, 0.0f64, 1.0f64) * (eh as f64))
      if st > 0usize {
        draw_line(rgba, w, h, px_e, py_e, cx_e, cy_e, 168u8, 85u8, 247u8, 0.95f64, 1i64)
      }
      px_e = cx_e; py_e = cy_e
    }
    stroke_rect(rgba, w, h, ex0, ey0, ew, eh, 168u8, 85u8, 247u8, 0.45f64)
    draw_text(rgba, w, h, ex0, ey0 + eh + 8i64, 1i64, "STEP 0", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, ex0 + ew - 54i64, ey0 + eh + 8i64, 1i64, "STEP 320", 148u8, 163u8, 184u8)

    // Panel 4 (Right Bottom): MSD(t) & Live Physics Telemetry
    let p4y: i64 = 624i64; let p4h: i64 = 252i64
    fill_rect(rgba, w, h, rxp, p4y, rw, p4h, 11u8, 15u8, 31u8, 0.82f64)
    stroke_rect(rgba, w, h, rxp, p4y, rw, p4h, 56u8, 189u8, 248u8, 0.55f64)
    draw_text(rgba, w, h, rxp + 16i64, p4y + 12i64, 2i64, "MEAN-SQUARED DISPLACEMENT MSD(T) + TELEMETRY", 56u8, 189u8, 248u8)

    let mx0: i64 = rxp + 48i64; let my0: i64 = p4y + 42i64; let mw: i64 = 330i64; let mh: i64 = 176i64
    fill_rect(rgba, w, h, mx0, my0, mw, mh, 7u8, 9u8, 19u8, 0.90f64)
    let msd_max: f64 = max_f64(msd_tr[steps - 1usize] * 1.25f64, 0.05f64)
    let mut px_m: i64 = mx0
    let mut py_m: i64 = my0 + mh
    for st in 0usize..steps {
      let cx_m: i64 = mx0 + round_i64_f64((st as f64) / ((steps - 1usize) as f64) * (mw as f64))
      let cy_m: i64 = my0 + mh - round_i64_f64(clamp_f64(msd_tr[st] / msd_max, 0.0f64, 1.0f64) * (mh as f64))
      if st > 0usize {
        draw_line(rgba, w, h, px_m, py_m, cx_m, cy_m, 56u8, 189u8, 248u8, 0.95f64, 1i64)
      }
      px_m = cx_m; py_m = cy_m
    }
    stroke_rect(rgba, w, h, mx0, my0, mw, mh, 56u8, 189u8, 248u8, 0.45f64)

    // Telemetry numbers on right side of Panel 4
    let tx: i64 = mx0 + mw + 22i64
    let mut tb = alloc<u8>(64usize) in rr
    let mut tl: usize = 0usize
    tl = copy_str_to_buf("T = ", tb, 0usize); tl = tl + write_f64_fixed(tb, tl, last_temp, 4usize)
    draw_text_buf(rgba, w, h, tx, my0 + 8i64, 2i64, tb, tl, 34u8, 211u8, 238u8)
    tl = copy_str_to_buf("P = ", tb, 0usize); tl = tl + write_f64_fixed(tb, tl, last_press, 3usize)
    draw_text_buf(rgba, w, h, tx, my0 + 36i64, 2i64, tb, tl, 226u8, 232u8, 240u8)
    tl = copy_str_to_buf("DE/E=", tb, 0usize); tl = tl + write_f64_sci(tb, tl, max_de)
    draw_text_buf(rgba, w, h, tx, my0 + 64i64, 2i64, tb, tl, 168u8, 85u8, 247u8)
    tl = copy_str_to_buf("GMAX=", tb, 0usize); tl = tl + write_f64_fixed(tb, tl, g_max, 3usize)
    draw_text_buf(rgba, w, h, tx, my0 + 92i64, 2i64, tb, tl, 34u8, 211u8, 238u8)
    tl = copy_str_to_buf("MSD =", tb, 0usize); tl = tl + write_f64_fixed(tb, tl, msd_tr[steps - 1usize], 4usize)
    draw_text_buf(rgba, w, h, tx, my0 + 120i64, 2i64, tb, tl, 56u8, 189u8, 248u8)
    tl = copy_str_to_buf("LIST=", tb, 0usize); tl = tl + write_u64_dec(tb, tl, rebuilds as u64)
    draw_text_buf(rgba, w, h, tx, my0 + 148i64, 2i64, tb, tl, 148u8, 163u8, 184u8)

    // Encode RGBA8 DEFLATE PNG
    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let out_cap: usize = (1usize + w * 4usize) * h + 131072usize
    let mut png_out = alloc<u8>(out_cap) in rr
    let png_len: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if png_len <= 0i64 {
      stderr_str("error: PNG encode failed\n")
      return 1i32
    }
    let wrc: i32 = write_file_all_bytes(out_path, out_plen, png_out, png_len as usize)
    if wrc != OK {
      stderr_str("error: failed to write PNG output\n")
      return 1i32
    }
    let png_dig: u64 = fnv1a_bytes(png_out, png_len as usize)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_chem_md render-png")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in rr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" 1600x900 atoms=500 steps=320 max_de_e=", ob, op)
    op = op + write_f64_sci(ob, op, max_de)
    op = op + copy_str_to_buf(" g_max=", ob, op)
    op = op + write_f64_fixed(ob, op, g_max, 4usize)
    op = op + copy_str_to_buf(" bytes=", ob, op)
    op = op + write_u64_dec(ob, op, png_len as u64)
    op = op + copy_str_to_buf(" digest=", ob, op)
    op = op + write_u64_hex16(ob, op, png_dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 9. 10-Case Physics & Fail-Closed Selftest
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  let mut passed: usize = 0usize
  let mut dig: u64 = FNV_OFFSET

  region tr {
    // Test 1: FCC lattice geometry (nc=4 -> 256 atoms, nearest neighbor = a / sqrt(2))
    let nc: usize = 4usize
    let n1: usize = 256usize
    let rho: f64 = 0.80f64
    let box_l: f64 = cbrt_f64((n1 as f64) / rho)
    let mut px = alloc<f64>(n1) in tr; let mut py = alloc<f64>(n1) in tr; let mut pz = alloc<f64>(n1) in tr
    let mut ux = alloc<f64>(n1) in tr; let mut uy = alloc<f64>(n1) in tr; let mut uz = alloc<f64>(n1) in tr
    let mut vx = alloc<f64>(n1) in tr; let mut vy = alloc<f64>(n1) in tr; let mut vz = alloc<f64>(n1) in tr
    let mut q = alloc<f64>(n1) in tr
    let got_n: usize = init_fcc_lattice(nc, box_l, 0.5f64, px, py, pz, ux, uy, uz, q)
    let a: f64 = box_l / 4.0f64
    let nn_exp: f64 = a / sqrt(2.0f64)
    let mut min_r2: f64 = 1.0e9f64
    let mut sum_q: f64 = 0.0f64
    for i in 0usize..n1 { sum_q = sum_q + q[i] }
    for j in 1usize..n1 {
      let mut dx: f64 = px[0usize] - px[j]
      let mut dy: f64 = py[0usize] - py[j]
      let mut dz: f64 = pz[0usize] - pz[j]
      if dx > 0.5f64 * box_l { dx = dx - box_l } else if dx < -0.5f64 * box_l { dx = dx + box_l }
      if dy > 0.5f64 * box_l { dy = dy - box_l } else if dy < -0.5f64 * box_l { dy = dy + box_l }
      if dz > 0.5f64 * box_l { dz = dz - box_l } else if dz < -0.5f64 * box_l { dz = dz + box_l }
      let d2: f64 = dx * dx + dy * dy + dz * dz
      if d2 < min_r2 { min_r2 = d2 }
    }
    if got_n == 256usize && abs_f64(sqrt(min_r2) - nn_exp) < 1.0e-11f64 && abs_f64(sum_q) < 1.0e-12f64 {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, sqrt(min_r2), 1000000.0f64)
    }

    // Test 2: Maxwell-Boltzmann zero COM drift & exact target temperature
    seed_maxwell_boltzmann(n1, 1.25f64, 42u64, vx, vy, vz)
    let mut cmx: f64 = 0.0f64; let mut cmy: f64 = 0.0f64; let mut cmz: f64 = 0.0f64; let mut ke2: f64 = 0.0f64
    for i in 0usize..n1 {
      cmx = cmx + vx[i]; cmy = cmy + vy[i]; cmz = cmz + vz[i]
      ke2 = ke2 + vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]
    }
    let t_chk: f64 = ke2 / ((3usize * (n1 - 1usize)) as f64)
    if abs_f64(cmx) < 1.0e-10f64 && abs_f64(cmy) < 1.0e-10f64 && abs_f64(cmz) < 1.0e-10f64 && abs_f64(t_chk - 1.25f64) < 1.0e-10f64 {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, t_chk, 1000000.0f64)
    }

    // Test 3: Shifted-force LJ C^1 continuity at rc and finite-difference force match
    let rc: f64 = 2.5f64
    let ucl: f64 = lj_sf_cutoff_u(rc); let fcl: f64 = lj_sf_cutoff_f(rc)
    let r_t: f64 = 1.35f64; let h_fd: f64 = 1.0e-6f64
    let r_p: f64 = r_t + h_fd; let r_m: f64 = r_t - h_fd
    let ir2p: f64 = 1.0f64 / (r_p * r_p); let ir6p: f64 = ir2p * ir2p * ir2p
    let up: f64 = 4.0f64 * (ir6p * ir6p - ir6p) - ucl + (r_p - rc) * fcl
    let ir2m: f64 = 1.0f64 / (r_m * r_m); let ir6m: f64 = ir2m * ir2m * ir2m
    let um: f64 = 4.0f64 * (ir6m * ir6m - ir6m) - ucl + (r_m - rc) * fcl
    let fd_lj: f64 = 0.0f64 - (up - um) / (2.0f64 * h_fd)
    let ir2t: f64 = 1.0f64 / (r_t * r_t); let ir6t: f64 = ir2t * ir2t * ir2t
    let an_lj: f64 = 24.0f64 * (2.0f64 * ir6t * ir6t - ir6t) / r_t - fcl
    if abs_f64(fd_lj - an_lj) < 1.0e-6f64 {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, an_lj, 1000000.0f64)
    }

    // Test 4: Wolf shifted-force electrostatics C^1 continuity and finite-difference match
    let al: f64 = 0.25f64
    let vcw: f64 = wolf_v(rc, al); let fcw: f64 = wolf_f(rc, al)
    let uwp: f64 = wolf_v(r_p, al) - vcw + (r_p - rc) * fcw
    let uwm: f64 = wolf_v(r_m, al) - vcw + (r_m - rc) * fcw
    let fd_w: f64 = 0.0f64 - (uwp - uwm) / (2.0f64 * h_fd)
    let an_w: f64 = wolf_f(r_t, al) - fcw
    if abs_f64(fd_w - an_w) < 1.0e-6f64 {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, an_w, 1000000.0f64)
    }

    // Test 5: O(N) linked-cell Verlet list exact match vs direct O(N^2) pair force
    let n5: usize = 256usize
    let mut fx_v = alloc<f64>(n5) in tr; let mut fy_v = alloc<f64>(n5) in tr; let mut fz_v = alloc<f64>(n5) in tr
    let mut rx0 = alloc<f64>(n5) in tr; let mut ry0 = alloc<f64>(n5) in tr; let mut rz0 = alloc<f64>(n5) in tr
    let mut ch = alloc<i32>(4096usize) in tr; let mut cn = alloc<i32>(n5) in tr
    let mut no = alloc<usize>(n5 + 1usize) in tr; let mut ni = alloc<usize>(n5 * MAX_PAIRS_PER_ATOM) in tr
    let mut rh = alloc<u64>(RDF_BINS) in tr; let mut pv = alloc<f64>(2usize) in tr
    for b in 0usize..RDF_BINS { rh[b] = 0u64 }
    let _b5: i32 = build_verlet_cell_list(n5, box_l, rc + 0.35f64, px, py, pz, rx0, ry0, rz0, ch, cn, no, ni)
    let _f5: i32 = compute_forces_verlet(n5, box_l, rc, false, 0.0f64, ucl, fcl, 0.0f64, 0.0f64, 0.0f64,
      false, rh, px, py, pz, q, no, ni, fx_v, fy_v, fz_v, pv)
    let mut pe_ref: f64 = 0.0f64
    let mut fx0_ref: f64 = 0.0f64
    for i in 0usize..n5 {
      let mut j: usize = i + 1usize
      while j < n5 {
        let mut dx: f64 = px[i] - px[j]; let mut dy: f64 = py[i] - py[j]; let mut dz: f64 = pz[i] - pz[j]
        if dx > 0.5f64 * box_l { dx = dx - box_l } else if dx < -0.5f64 * box_l { dx = dx + box_l }
        if dy > 0.5f64 * box_l { dy = dy - box_l } else if dy < -0.5f64 * box_l { dy = dy + box_l }
        if dz > 0.5f64 * box_l { dz = dz - box_l } else if dz < -0.5f64 * box_l { dz = dz + box_l }
        let r2: f64 = dx * dx + dy * dy + dz * dz
        if r2 < rc * rc {
          let r: f64 = sqrt(r2); let ir: f64 = 1.0f64 / r; let ir2: f64 = ir * ir; let ir6: f64 = ir2 * ir2 * ir2
          pe_ref = pe_ref + 4.0f64 * (ir6 * ir6 - ir6) - ucl + (r - rc) * fcl
          let fs: f64 = (24.0f64 * (2.0f64 * ir6 * ir6 - ir6) * ir - fcl) * ir
          if i == 0usize { fx0_ref = fx0_ref + fs * dx }
        }
        j = j + 1usize
      }
    }
    if abs_f64(pv[0usize] - pe_ref) < 1.0e-9f64 && abs_f64(fx_v[0usize] - fx0_ref) < 1.0e-9f64 {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, pv[0usize], 100000.0f64)
    }

    // Test 6: NVE symplectic energy conservation (neutral LJ, 150 steps, |dE/E| < 5e-4)
    let mut rdf_g = alloc<f64>(RDF_BINS) in tr
    let mut st6 = alloc<f64>(8usize) in tr
    let mut dg6 = alloc<u64>(1usize) in tr
    let _i6: usize = init_fcc_lattice(4usize, box_l, 0.0f64, px, py, pz, ux, uy, uz, q)
    seed_maxwell_boltzmann(n1, 0.85f64, 777u64, vx, vy, vz)
    let r6: i32 = run_md_trajectory(n1, box_l, rc, 0.35f64, 0.0025f64, 150usize, 0.85f64, 0.0f64, 0.0f64,
      px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st6, dg6)
    if r6 == OK && st6[4usize] < 5.0e-4f64 {
      passed = passed + 1usize
      dig = fnv1a_u64(dig, dg6[0usize])
    }

    // Test 7: NVE with Wolf electrostatics (q0=0.5, alpha=0.25, |dE/E| < 5e-4)
    let _i7: usize = init_fcc_lattice(4usize, box_l, 0.5f64, px, py, pz, ux, uy, uz, q)
    seed_maxwell_boltzmann(n1, 0.85f64, 888u64, vx, vy, vz)
    let r7: i32 = run_md_trajectory(n1, box_l, rc, 0.35f64, 0.0025f64, 120usize, 0.85f64, 0.0f64, 0.25f64,
      px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st6, dg6)
    if r7 == OK && st6[4usize] < 5.0e-4f64 {
      passed = passed + 1usize
      dig = fnv1a_u64(dig, dg6[0usize])
    }

    // Test 8: Berendsen NVT thermostat relaxation (T_init=1.6 -> T_target=0.85)
    let _i8: usize = init_fcc_lattice(4usize, box_l, 0.0f64, px, py, pz, ux, uy, uz, q)
    seed_maxwell_boltzmann(n1, 1.60f64, 999u64, vx, vy, vz)
    let r8: i32 = run_md_trajectory(n1, box_l, rc, 0.35f64, 0.0025f64, 150usize, 0.85f64, 0.08f64, 0.0f64,
      px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st6, dg6)
    if r8 == OK && abs_f64(st6[2usize] - 0.85f64) < 0.15f64 {
      passed = passed + 1usize
      dig = fnv1a_u64(dig, dg6[0usize])
    }

    // Test 9: RDF g(r) first-shell peak > 1.8, MSD > 0, finite virial pressure
    if st6[6usize] > 1.8f64 && st6[5usize] > 0.0f64 && is_finite_f64(st6[3usize]) {
      passed = passed + 1usize
      dig = fnv1a_f64_q(dig, st6[6usize], 100000.0f64)
    }

    // Test 10: Fail-closed overlapping zero-distance particles
    px[1usize] = px[0usize]; py[1usize] = py[0usize]; pz[1usize] = pz[0usize]
    let r10: i32 = run_md_trajectory(n1, box_l, rc, 0.35f64, 0.0025f64, 5usize, 0.85f64, 0.0f64, 0.0f64,
      px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st6, dg6)
    if r10 == ERR_OVERLAP {
      passed = passed + 1usize
      dig = fnv1a_u64(dig, 10u64)
    }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_chem_md selftest")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(160usize) in tr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" ", ob, op)
    op = op + write_u64_dec(ob, op, passed as u64)
    op = op + copy_str_to_buf("/10 PASS digest=", ob, op)
    op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    if passed == 10usize { return 0i32 }
    1i32
  }
}

// ============================================================================
// 10. Multi-System Matched-Core Benchmark (`bench`, `#tile(60) par for`)
// ============================================================================

fn bench_md_par(
  n_sys: usize, nc: usize, steps: usize, dt: f64, rc: f64, r_skin: f64,
  s_dig: &mut [u64], s_de: &mut [f64], s_t: &mut [f64], s_p: &mut [f64],
  s_msd: &mut [f64], s_gmax: &mut [f64], s_reb: &mut [f64]
) -> ()
  requires nc >= 2usize
  requires s_dig.len() >= n_sys * 64usize
  requires s_de.len() >= n_sys * 64usize
  requires s_t.len() >= n_sys * 64usize
  requires s_p.len() >= n_sys * 64usize
  requires s_msd.len() >= n_sys * 64usize
  requires s_gmax.len() >= n_sys * 64usize
  requires s_reb.len() >= n_sys * 64usize
{
  let n: usize = 4usize * nc * nc * nc
  let max_pairs: usize = n * MAX_PAIRS_PER_ATOM
  let span: usize = n_sys * 64usize
  par for c in 0usize..span {
    if (c & 63usize) == 0usize {
      let idx: usize = c / 64usize
      if idx < n_sys {
        let rho: f64 = 0.72f64 + 0.02f64 * ((idx % 5usize) as f64)
        let box_l: f64 = cbrt_f64((n as f64) / rho)
        let t0: f64 = 0.75f64 + 0.05f64 * ((idx % 7usize) as f64)
        let tau: f64 = if (idx & 1usize) == 1usize { 0.10f64 } else { 0.0f64 }
        let q0: f64 = if (idx & 3usize) == 3usize { 0.45f64 } else { 0.0f64 }
        let alpha: f64 = if q0 > 0.0f64 { 0.25f64 } else { 0.0f64 }
        let seed: u64 = 1001u64 + (idx as u64) * 7919u64
        region lr {
          let mut px = alloc<f64>(n) in lr; let mut py = alloc<f64>(n) in lr; let mut pz = alloc<f64>(n) in lr
          let mut ux = alloc<f64>(n) in lr; let mut uy = alloc<f64>(n) in lr; let mut uz = alloc<f64>(n) in lr
          let mut vx = alloc<f64>(n) in lr; let mut vy = alloc<f64>(n) in lr; let mut vz = alloc<f64>(n) in lr
          let mut q = alloc<f64>(n) in lr
          let mut fx = alloc<f64>(n) in lr; let mut fy = alloc<f64>(n) in lr; let mut fz = alloc<f64>(n) in lr
          let mut rx0 = alloc<f64>(n) in lr; let mut ry0 = alloc<f64>(n) in lr; let mut rz0 = alloc<f64>(n) in lr
          let mut u0x = alloc<f64>(n) in lr; let mut u0y = alloc<f64>(n) in lr; let mut u0z = alloc<f64>(n) in lr
          let mut cell_head = alloc<i32>(4096usize) in lr
          let mut cell_next = alloc<i32>(n) in lr
          let mut nb_off = alloc<usize>(n + 1usize) in lr
          let mut nb_idx = alloc<usize>(max_pairs) in lr
          let mut rdf_hist = alloc<u64>(RDF_BINS) in lr
          let mut pe_vir = alloc<f64>(2usize) in lr
          let mut rdf_g = alloc<f64>(RDF_BINS) in lr
          let mut st = alloc<f64>(8usize) in lr
          let mut dig = alloc<u64>(1usize) in lr
          if n >= 2usize && px.len() >= 4usize * nc * nc * nc && py.len() >= 4usize * nc * nc * nc && pz.len() >= 4usize * nc * nc * nc && ux.len() >= 4usize * nc * nc * nc && uy.len() >= 4usize * nc * nc * nc && uz.len() >= 4usize * nc * nc * nc && q.len() >= 4usize * nc * nc * nc {
            let _na: usize = init_fcc_lattice(nc, box_l, q0, px, py, pz, ux, uy, uz, q)
            seed_maxwell_boltzmann(n, t0, seed, vx, vy, vz)
            let _rc: i32 = run_md_trajectory_ws(n, box_l, rc, r_skin, dt, steps, t0, tau, alpha,
              px, py, pz, ux, uy, uz, vx, vy, vz, q,
              fx, fy, fz, rx0, ry0, rz0, u0x, u0y, u0z,
              cell_head, cell_next, nb_off, nb_idx, rdf_hist, pe_vir,
              rdf_g, st, dig)
            s_dig[c] = dig[0usize]
            s_de[c] = st[4usize]
            s_t[c] = st[2usize]
            s_p[c] = st[3usize]
            s_msd[c] = st[5usize]
            s_gmax[c] = st[6usize]
            s_reb[c] = st[7usize]
          }
        }
      }
    }
  }
}

fn run_bench(n_sys: usize, nc: usize, steps: usize, dt: f64, rc: f64, r_skin: f64, jobs: usize, color: bool) -> i32 {
  if n_sys < 1usize || n_sys > 1024usize || nc < 2usize || nc > 10usize || steps < 1usize || steps > 20000usize {
    stderr_str("error: invalid bench parameters\n")
    return 1i32
  }
  let n_atoms: usize = 4usize * nc * nc * nc
  let min_box: f64 = cbrt_f64((n_atoms as f64) / 0.80f64)
  if validate_md_params(n_atoms, min_box, rc, r_skin, dt, 1.0f64, 0.0f64, 0.25f64) != OK {
    stderr_str("error: invalid MD physics parameters for bench box\n")
    return 1i32
  }

  region br {
    let span: usize = if jobs > 1usize { n_sys * 64usize } else { n_sys }
    let mut s_dig = alloc<u64>(span) in br
    let mut s_de = alloc<f64>(span) in br
    let mut s_t = alloc<f64>(span) in br
    let mut s_p = alloc<f64>(span) in br
    let mut s_msd = alloc<f64>(span) in br
    let mut s_gmax = alloc<f64>(span) in br
    let mut s_reb = alloc<f64>(span) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let max_pairs: usize = n_atoms * MAX_PAIRS_PER_ATOM
      let mut px = alloc<f64>(n_atoms) in br; let mut py = alloc<f64>(n_atoms) in br; let mut pz = alloc<f64>(n_atoms) in br
      let mut ux = alloc<f64>(n_atoms) in br; let mut uy = alloc<f64>(n_atoms) in br; let mut uz = alloc<f64>(n_atoms) in br
      let mut vx = alloc<f64>(n_atoms) in br; let mut vy = alloc<f64>(n_atoms) in br; let mut vz = alloc<f64>(n_atoms) in br
      let mut q = alloc<f64>(n_atoms) in br
      let mut fx = alloc<f64>(n_atoms) in br; let mut fy = alloc<f64>(n_atoms) in br; let mut fz = alloc<f64>(n_atoms) in br
      let mut rx0 = alloc<f64>(n_atoms) in br; let mut ry0 = alloc<f64>(n_atoms) in br; let mut rz0 = alloc<f64>(n_atoms) in br
      let mut u0x = alloc<f64>(n_atoms) in br; let mut u0y = alloc<f64>(n_atoms) in br; let mut u0z = alloc<f64>(n_atoms) in br
      let mut cell_head = alloc<i32>(4096usize) in br
      let mut cell_next = alloc<i32>(n_atoms) in br
      let mut nb_off = alloc<usize>(n_atoms + 1usize) in br
      let mut nb_idx = alloc<usize>(max_pairs) in br
      let mut rdf_hist = alloc<u64>(RDF_BINS) in br
      let mut pe_vir = alloc<f64>(2usize) in br
      let mut rdf_g = alloc<f64>(RDF_BINS) in br
      let mut st = alloc<f64>(8usize) in br
      let mut dig = alloc<u64>(1usize) in br
      for idx in 0usize..n_sys {
        let rho: f64 = 0.72f64 + 0.02f64 * ((idx % 5usize) as f64)
        let box_l: f64 = cbrt_f64((n_atoms as f64) / rho)
        let t0_s: f64 = 0.75f64 + 0.05f64 * ((idx % 7usize) as f64)
        let tau: f64 = if (idx & 1usize) == 1usize { 0.10f64 } else { 0.0f64 }
        let q0: f64 = if (idx & 3usize) == 3usize { 0.45f64 } else { 0.0f64 }
        let alpha: f64 = if q0 > 0.0f64 { 0.25f64 } else { 0.0f64 }
        let seed: u64 = 1001u64 + (idx as u64) * 7919u64
        let _na: usize = init_fcc_lattice(nc, box_l, q0, px, py, pz, ux, uy, uz, q)
        seed_maxwell_boltzmann(n_atoms, t0_s, seed, vx, vy, vz)
        let _rc: i32 = run_md_trajectory_ws(n_atoms, box_l, rc, r_skin, dt, steps, t0_s, tau, alpha,
          px, py, pz, ux, uy, uz, vx, vy, vz, q,
          fx, fy, fz, rx0, ry0, rz0, u0x, u0y, u0z,
          cell_head, cell_next, nb_off, nb_idx, rdf_hist, pe_vir,
          rdf_g, st, dig)
        s_dig[idx] = dig[0usize]
        s_de[idx] = st[4usize]
        s_t[idx] = st[2usize]
        s_p[idx] = st[3usize]
        s_msd[idx] = st[5usize]
        s_gmax[idx] = st[6usize]
        s_reb[idx] = st[7usize]
      }
    } else {
      let req_len: usize = n_sys * 64usize
      if s_dig.len() < req_len || s_de.len() < req_len || s_t.len() < req_len || s_p.len() < req_len || s_msd.len() < req_len || s_gmax.len() < req_len || s_reb.len() < req_len {
        return 1i32
      }
      bench_md_par(n_sys, nc, steps, dt, rc, r_skin, s_dig, s_de, s_t, s_p, s_msd, s_gmax, s_reb)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64

    let mut digest: u64 = FNV_OFFSET
    let mut max_de: f64 = 0.0f64
    let mut sum_t: f64 = 0.0f64
    let mut sum_p: f64 = 0.0f64
    let mut sum_msd: f64 = 0.0f64
    let mut sum_g: f64 = 0.0f64
    let mut sum_reb: u64 = 0u64
    let stride: usize = if jobs > 1usize { 64usize } else { 1usize }
    for idx in 0usize..n_sys {
      let k: usize = idx * stride
      digest = fnv1a_u64(digest, s_dig[k])
      if s_de[k] > max_de { max_de = s_de[k] }
      sum_t = sum_t + s_t[k]
      sum_p = sum_p + s_p[k]
      sum_msd = sum_msd + s_msd[k]
      sum_g = sum_g + s_gmax[k]
      sum_reb = sum_reb + (s_reb[k] as u64)
    }
    let atom_steps: u64 = (n_sys as u64) * (n_atoms as u64) * (steps as u64)
    let rate: f64 = if inner_ms > 0.001f64 { (atom_steps as f64) / (inner_ms * 0.001f64) } else { 0.0f64 }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_chem_md bench")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(512usize) in br
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" systems=", ob, op); op = op + write_u64_dec(ob, op, n_sys as u64)
    op = op + copy_str_to_buf(" atoms=", ob, op); op = op + write_u64_dec(ob, op, n_atoms as u64)
    op = op + copy_str_to_buf(" steps=", ob, op); op = op + write_u64_dec(ob, op, steps as u64)
    op = op + copy_str_to_buf(" atom_steps=", ob, op); op = op + write_u64_dec(ob, op, atom_steps)
    op = op + copy_str_to_buf(" jobs=", ob, op); op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf(" rebuilds=", ob, op); op = op + write_u64_dec(ob, op, sum_reb)
    op = op + copy_str_to_buf(" max_de_e=", ob, op); op = op + write_f64_sci(ob, op, max_de)
    op = op + copy_str_to_buf(" mean_t=", ob, op); op = op + write_f64_fixed(ob, op, sum_t / (n_sys as f64), 4usize)
    op = op + copy_str_to_buf(" mean_p=", ob, op); op = op + write_f64_fixed(ob, op, sum_p / (n_sys as f64), 4usize)
    op = op + copy_str_to_buf(" mean_msd=", ob, op); op = op + write_f64_fixed(ob, op, sum_msd / (n_sys as f64), 4usize)
    op = op + copy_str_to_buf(" rdf_peak=", ob, op); op = op + write_f64_fixed(ob, op, sum_g / (n_sys as f64), 4usize)
    op = op + copy_str_to_buf(" inner_ms=", ob, op); op = op + write_f64_fixed(ob, op, inner_ms, 3usize)
    op = op + copy_str_to_buf(" atom_steps_s=", ob, op); op = op + write_u64_dec(ob, op, rate as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, digest)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 11. CLI Entrypoint (`selftest`, `export-xyz`, `sim`, `bench`, `render-png`)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_chem_md")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase 3D Velocity-Verlet Molecular Dynamics Simulator\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_chem_md selftest [--no-color]\n")
  stdout_str("  phase_chem_md export-xyz <out.xyz> [--nc N] [--rho R] [--temp T] [--steps S] [--dt D] [--rc R] [--charge Q] [--seed S] [--no-color]\n")
  stdout_str("  phase_chem_md sim <in.xyz> [--box L] [--steps S] [--dt D] [--rc R] [--skin S] [--temp T] [--tau TAU] [--alpha A] [--no-color]\n")
  stdout_str("  phase_chem_md bench [--systems M] [--nc N] [--steps S] [--dt D] [--rc R] [--skin S] [--jobs J] [--no-color]\n")
  stdout_str("  phase_chem_md render-png <out.png> [--no-color]\n")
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

    if arg_eq(cmd_b, cmd_len, "export-xyz") {
      if ac < 3usize {
        stderr_str("error: export-xyz requires <out.xyz>\n")
        return 2i32
      }
      let plen: usize = cli_arg_bytes(2usize, path_b) as usize
      let mut nc: i64 = 4i64
      let mut rho: f64 = 0.80f64
      let mut temp: f64 = 0.85f64
      let mut steps: i64 = 20i64
      let mut dt: f64 = 0.0025f64
      let mut rc: f64 = 2.5f64
      let mut q0: f64 = 0.0f64
      let mut seed: i64 = 42i64
      let mut i: usize = 3usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, fl, "--nc") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --nc\n"); return 1i32 }; nc = iv[0usize] }
        else if arg_eq(tmp, fl, "--rho") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --rho\n"); return 1i32 }; rho = fv[0usize] }
        else if arg_eq(tmp, fl, "--temp") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --temp\n"); return 1i32 }; temp = fv[0usize] }
        else if arg_eq(tmp, fl, "--steps") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --steps\n"); return 1i32 }; steps = iv[0usize] }
        else if arg_eq(tmp, fl, "--dt") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --dt\n"); return 1i32 }; dt = fv[0usize] }
        else if arg_eq(tmp, fl, "--rc") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --rc\n"); return 1i32 }; rc = fv[0usize] }
        else if arg_eq(tmp, fl, "--charge") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --charge\n"); return 1i32 }; q0 = fv[0usize] }
        else if arg_eq(tmp, fl, "--seed") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --seed\n"); return 1i32 }; seed = iv[0usize] }
        else { stderr_str("error: unknown flag for export-xyz\n"); return 2i32 }
        i = i + 2usize
      }
      if nc < 2i64 || nc > 12i64 || !is_finite_f64(rho) || rho <= 0.0f64 || rho > 2.0f64 || steps < 0i64 || steps > 20000i64 || seed < 0i64 {
        stderr_str("error: invalid export-xyz parameters\n")
        return 1i32
      }
      let ncu: usize = nc as usize
      let n: usize = 4usize * ncu * ncu * ncu
      let box_l: f64 = cbrt_f64((n as f64) / rho)
      if validate_md_params(n, box_l, rc, 0.35f64, dt, temp, 0.0f64, 0.25f64) != OK {
        stderr_str("error: invalid MD physics parameters\n")
        return 1i32
      }
      let mut px = alloc<f64>(n) in mr; let mut py = alloc<f64>(n) in mr; let mut pz = alloc<f64>(n) in mr
      let mut ux = alloc<f64>(n) in mr; let mut uy = alloc<f64>(n) in mr; let mut uz = alloc<f64>(n) in mr
      let mut vx = alloc<f64>(n) in mr; let mut vy = alloc<f64>(n) in mr; let mut vz = alloc<f64>(n) in mr
      let mut q = alloc<f64>(n) in mr
      let mut rdf_g = alloc<f64>(RDF_BINS) in mr
      let mut st = alloc<f64>(8usize) in mr
      let mut dig = alloc<u64>(1usize) in mr
      let _na: usize = init_fcc_lattice(ncu, box_l, q0, px, py, pz, ux, uy, uz, q)
      seed_maxwell_boltzmann(n, temp, seed as u64, vx, vy, vz)
      let al: f64 = if q0 != 0.0f64 { 0.25f64 } else { 0.0f64 }
      let trc: i32 = run_md_trajectory(n, box_l, rc, 0.35f64, dt, steps as usize, temp, 0.0f64, al,
        px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st, dig)
      if trc != OK { stderr_str("error: simulation failed during export-xyz\n"); return 1i32 }
      let mut xbuf = alloc<u8>(n * 128usize + 256usize) in mr
      let xlen: usize = format_xyz(n, box_l, px, py, pz, vx, vy, vz, q, xbuf)
      if write_file_all_bytes(path_b, plen, xbuf, xlen) != OK {
        stderr_str("error: failed to write XYZ file\n")
        return 1i32
      }
      let fdig: u64 = fnv1a_bytes(xbuf, xlen)
      stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("phase_chem_md export-xyz")
      stdout_esc(color, "[0m")
      let mut ob = alloc<u8>(256usize) in mr
      let mut op: usize = 0usize
      op = op + copy_str_to_buf(" atoms=", ob, op); op = op + write_u64_dec(ob, op, n as u64)
      op = op + copy_str_to_buf(" box=", ob, op); op = op + write_f64_fixed(ob, op, box_l, 6usize)
      op = op + copy_str_to_buf(" temp=", ob, op); op = op + write_f64_fixed(ob, op, st[2usize], 4usize)
      op = op + copy_str_to_buf(" max_de_e=", ob, op); op = op + write_f64_sci(ob, op, st[4usize])
      op = op + copy_str_to_buf(" bytes=", ob, op); op = op + write_u64_dec(ob, op, xlen as u64)
      op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, fdig)
      op = op + copy_str_to_buf("\n", ob, op)
      let _w: i64 = write_stdout_bytes(&ob[0usize..op])
      return 0i32
    }

    if arg_eq(cmd_b, cmd_len, "sim") {
      if ac < 3usize {
        stderr_str("error: sim requires <in.xyz>\n")
        return 2i32
      }
      let plen: usize = cli_arg_bytes(2usize, path_b) as usize
      let mut box_override: f64 = -1.0f64
      let mut steps: i64 = 50i64
      let mut dt: f64 = 0.0025f64
      let mut rc: f64 = 2.5f64
      let mut r_skin: f64 = 0.35f64
      let mut temp: f64 = 0.85f64
      let mut tau: f64 = 0.0f64
      let mut alpha: f64 = 0.25f64
      let mut i: usize = 3usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, fl, "--box") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --box\n"); return 1i32 }; box_override = fv[0usize] }
        else if arg_eq(tmp, fl, "--steps") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --steps\n"); return 1i32 }; steps = iv[0usize] }
        else if arg_eq(tmp, fl, "--dt") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --dt\n"); return 1i32 }; dt = fv[0usize] }
        else if arg_eq(tmp, fl, "--rc") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --rc\n"); return 1i32 }; rc = fv[0usize] }
        else if arg_eq(tmp, fl, "--skin") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --skin\n"); return 1i32 }; r_skin = fv[0usize] }
        else if arg_eq(tmp, fl, "--temp") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --temp\n"); return 1i32 }; temp = fv[0usize] }
        else if arg_eq(tmp, fl, "--tau") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --tau\n"); return 1i32 }; tau = fv[0usize] }
        else if arg_eq(tmp, fl, "--alpha") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --alpha\n"); return 1i32 }; alpha = fv[0usize] }
        else { stderr_str("error: unknown flag for sim\n"); return 2i32 }
        i = i + 2usize
      }
      if steps < 0i64 || steps > 20000i64 { stderr_str("error: invalid --steps\n"); return 1i32 }
      let mut fbuf = alloc<u8>(MAX_XYZ_BYTES) in mr
      let mut flen = alloc<usize>(1usize) in mr
      let rrc: i32 = read_file_all_bytes(path_b, plen, fbuf, flen)
      if rrc != OK { stderr_str("error: failed to read XYZ file\n"); return 1i32 }
      let mut px = alloc<f64>(MAX_ATOMS) in mr; let mut py = alloc<f64>(MAX_ATOMS) in mr; let mut pz = alloc<f64>(MAX_ATOMS) in mr
      let mut ux = alloc<f64>(MAX_ATOMS) in mr; let mut uy = alloc<f64>(MAX_ATOMS) in mr; let mut uz = alloc<f64>(MAX_ATOMS) in mr
      let mut vx = alloc<f64>(MAX_ATOMS) in mr; let mut vy = alloc<f64>(MAX_ATOMS) in mr; let mut vz = alloc<f64>(MAX_ATOMS) in mr
      let mut q = alloc<f64>(MAX_ATOMS) in mr
      let mut out_n = alloc<usize>(1usize) in mr
      let mut out_box = alloc<f64>(1usize) in mr
      let prc: i32 = parse_xyz_strict(fbuf, flen[0usize], px, py, pz, vx, vy, vz, q, out_n, out_box)
      if prc != OK { stderr_str("error: invalid or malformed XYZ file\n"); return 1i32 }
      let n: usize = out_n[0usize]
      let box_l: f64 = if box_override > 0.0f64 { box_override } else { out_box[0usize] }
      if box_override <= 0.0f64 && box_override != -1.0f64 { stderr_str("error: non-positive --box\n"); return 1i32 }
      if !is_finite_f64(box_l) || box_l <= 0.0f64 { stderr_str("error: missing or non-positive box length\n"); return 1i32 }
      for k in 0usize..n {
        px[k] = wrap_coord(px[k], box_l); py[k] = wrap_coord(py[k], box_l); pz[k] = wrap_coord(pz[k], box_l)
        ux[k] = px[k]; uy[k] = py[k]; uz[k] = pz[k]
      }
      let mut rdf_g = alloc<f64>(RDF_BINS) in mr
      let mut st = alloc<f64>(8usize) in mr
      let mut dig = alloc<u64>(1usize) in mr
      if n < 2usize || px.len() < n || py.len() < n || pz.len() < n || ux.len() < n || uy.len() < n || uz.len() < n || vx.len() < n || vy.len() < n || vz.len() < n || q.len() < n {
        stderr_str("error: invalid atom count in XYZ file\n")
        return 1i32
      }
      let s_rc: i32 = run_md_trajectory(n, box_l, rc, r_skin, dt, steps as usize, temp, tau, alpha,
        px, py, pz, ux, uy, uz, vx, vy, vz, q, rdf_g, st, dig)
      if s_rc == ERR_OVERLAP { stderr_str("error: overlapping zero-distance particles detected\n"); return 1i32 }
      if s_rc != OK { stderr_str("error: invalid simulation parameters or state\n"); return 1i32 }

      stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("phase_chem_md sim")
      stdout_esc(color, "[0m")
      let mut ob = alloc<u8>(384usize) in mr
      let mut op: usize = 0usize
      op = op + copy_str_to_buf(" atoms=", ob, op); op = op + write_u64_dec(ob, op, n as u64)
      op = op + copy_str_to_buf(" steps=", ob, op); op = op + write_u64_dec(ob, op, steps as u64)
      op = op + copy_str_to_buf(" ke=", ob, op); op = op + write_f64_fixed(ob, op, st[0usize], 4usize)
      op = op + copy_str_to_buf(" pe=", ob, op); op = op + write_f64_fixed(ob, op, st[1usize], 4usize)
      op = op + copy_str_to_buf(" temp=", ob, op); op = op + write_f64_fixed(ob, op, st[2usize], 4usize)
      op = op + copy_str_to_buf(" press=", ob, op); op = op + write_f64_fixed(ob, op, st[3usize], 4usize)
      op = op + copy_str_to_buf(" max_de_e=", ob, op); op = op + write_f64_sci(ob, op, st[4usize])
      op = op + copy_str_to_buf(" msd=", ob, op); op = op + write_f64_fixed(ob, op, st[5usize], 5usize)
      op = op + copy_str_to_buf(" rdf_peak=", ob, op); op = op + write_f64_fixed(ob, op, st[6usize], 4usize)
      op = op + copy_str_to_buf(" rebuilds=", ob, op); op = op + write_u64_dec(ob, op, st[7usize] as u64)
      op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig[0usize])
      op = op + copy_str_to_buf("\n", ob, op)
      let _w: i64 = write_stdout_bytes(&ob[0usize..op])
      return 0i32
    }

    if arg_eq(cmd_b, cmd_len, "bench") {
      let mut n_sys: i64 = 60i64
      let mut nc: i64 = 4i64
      let mut steps: i64 = 120i64
      let mut dt: f64 = 0.0025f64
      let mut rc: f64 = 2.5f64
      let mut r_skin: f64 = 0.35f64
      let mut jobs: i64 = 1i64
      let mut i: usize = 2usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if i + 1usize >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
        let vl: usize = cli_arg_bytes(i + 1usize, val_b) as usize
        if arg_eq(tmp, fl, "--systems") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --systems\n"); return 1i32 }; n_sys = iv[0usize] }
        else if arg_eq(tmp, fl, "--nc") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --nc\n"); return 1i32 }; nc = iv[0usize] }
        else if arg_eq(tmp, fl, "--steps") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --steps\n"); return 1i32 }; steps = iv[0usize] }
        else if arg_eq(tmp, fl, "--dt") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --dt\n"); return 1i32 }; dt = fv[0usize] }
        else if arg_eq(tmp, fl, "--rc") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --rc\n"); return 1i32 }; rc = fv[0usize] }
        else if arg_eq(tmp, fl, "--skin") { if !parse_f64_slice(val_b, 0usize, vl, fv) { stderr_str("error: bad --skin\n"); return 1i32 }; r_skin = fv[0usize] }
        else if arg_eq(tmp, fl, "--jobs") { if !parse_i64_slice(val_b, 0usize, vl, iv) { stderr_str("error: bad --jobs\n"); return 1i32 }; jobs = iv[0usize] }
        else { stderr_str("error: unknown flag for bench\n"); return 2i32 }
        i = i + 2usize
      }
      if n_sys < 1i64 || nc < 2i64 || steps < 1i64 || jobs < 1i64 || jobs > 64i64 {
        stderr_str("error: invalid bench parameter\n")
        return 1i32
      }
      return run_bench(n_sys as usize, nc as usize, steps as usize, dt, rc, r_skin, jobs as usize, color)
    }

    stderr_str("error: unknown command (try --help)\n")
    2i32
  }
}
