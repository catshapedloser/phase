// phase_ldpc.ph
// Pure-Phase Zero-Unsafe 5G NR Quasi-Cyclic LDPC + GF(256) Reed-Solomon FEC Codec:
//   - 5G NR BG2-inspired Quasi-Cyclic LDPC base graph (10x20, girth >= 6 for Z in
//     {32,48,52,64,96,128}, 4x4 dual-diagonal core + single-diagonal extension)
//   - Linear-time systematic QC-LDPC encoder + exact syndrome check H * c^T = 0 (mod 2)
//   - Layered Normalized Min-Sum Belief Propagation (LNMS BP) soft-decision decoder
//     with early-exit syndrome termination over f64 LLRs
//   - GF(256) Reed-Solomon (x^8 + x^4 + x^3 + x^2 + 1, primitive 0x11D, FCR=0)
//     encoder + syndrome + Berlekamp-Massey + Chien search + Forney decoder
//   - Deterministic AWGN BPSK channel simulator + Eb/N0 BER/FER waterfall sweep
//   - Parallel multi-codeword batch encode/decode/sweep via `par for` (15c)
//   - Fail-closed CLI (`selftest`, `encode`, `decode`, `rs-test`,
//     `verify-matrix`, `sweep`, `bench`, `render-png`) + NO_COLOR support
//   - 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG renderer (`render-png`)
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
const ERR_UNCORRECTABLE: i32 = -6i32
const ERR_SYNDROME: i32 = -7i32
const ERR_MATRIX: i32 = -8i32

const KB: usize = 10usize
const MB_MAX: usize = 10usize
const NB_MAX: usize = 20usize
const Z_MIN: usize = 8usize
const Z_MAX: usize = 128usize
const N_MAX: usize = 4096usize
const M_MAX: usize = 1280usize
const E_MAX: usize = 16384usize
const MAX_FILE_BYTES: usize = 4194304usize

const PI: f64 = 3.14159265358979323846f64
const LN10: f64 = 2.30258509299404568402f64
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
  if y < 0.0625f64 {
    while y < 0.0625f64 { y = y * 16.0f64; k = k - 4i64 }
  }
  if y < 0.25f64 { y = y * 4.0f64; k = k - 2i64 }
  if y < 0.7071067811865475f64 { y = y * 2.0f64; k = k - 1i64 }
  if y < 0.7071067811865475f64 { y = y * 2.0f64; k = k - 1i64 }
  if y >= 1.4142135623730951f64 {
    while y >= 1.4142135623730951f64 { y = y * 0.5f64; k = k + 1i64 }
  }
  let t: f64 = (y - 1.0f64) / (y + 1.0f64)
  let t2: f64 = t * t
  let mut p: f64 = 0.07692307692307693f64
  p = 0.09090909090909091f64 + t2 * p
  p = 0.1111111111111111f64 + t2 * p
  p = 0.14285714285714285f64 + t2 * p
  p = 0.2f64 + t2 * p
  p = 0.3333333333333333f64 + t2 * p
  2.0f64 * (t + t * t2 * p) + (k as f64) * ln2
}

fn log10_f64(x: f64) -> f64 {
  ln_f64(x) / LN10
}

fn pow10_f64(x: f64) -> f64 {
  exp_f64(x * LN10)
}

fn erfc_f64(x_in: f64) -> f64 {
  let x: f64 = abs_f64(x_in)
  let mut r: f64 = 0.0f64
  if x <= 1.5f64 {
    let z: f64 = x * x
    let mut p: f64 = -2.467198438859217e-14f64
    p = 3.956041776105825e-13f64 + z * p
    p = -5.948893781845691e-12f64 + z * p
    p = 8.352246869711351e-11f64 + z * p
    p = -1.089423504744959e-9f64 + z * p
    p = 1.311971657801638e-8f64 + z * p
    p = -1.448640710722854e-7f64 + z * p
    p = 1.454736473494649e-6f64 + z * p
    p = -1.319320454346256e-5f64 + z * p
    p = 1.072579935723476e-4f64 + z * p
    p = -7.752431987914454e-4f64 + z * p
    p = 4.909644462451841e-3f64 + z * p
    p = -2.679396171725496e-2f64 + z * p
    p = 1.1283791670955126e-1f64 + z * p
    p = -3.7612638903183754e-1f64 + z * p
    p = 1.1283791670955126f64 + z * p
    r = 1.0f64 - x * p
  } else if x < 27.0f64 {
    let mut cf: f64 = 0.0f64
    let mut k: i64 = 24i64
    while k >= 1i64 {
      cf = (0.5f64 * (k as f64)) / (x + cf)
      k = k - 1i64
    }
    r = (0.56418958354775628695f64 * exp_f64(0.0f64 - x * x)) / (x + cf)
  }
  if x_in < 0.0f64 { return 2.0f64 - r }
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

fn fnv1a_bytes(buf: &[u8], len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let lim: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..lim {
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
  region sr {
    let mut b = alloc<u8>(n) in sr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region sr {
    let mut b = alloc<u8>(n) in sr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region sr {
    let mut b = alloc<u8>(n + 1usize) in sr
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let mut k: usize = 0usize
  while k < n && off + k < buf.len() {
    buf[off + k] = str_byte(s, k)
    k = k + 1usize
  }
  k
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if off >= buf.len() { return 0usize }
  if val == 0u64 { buf[off] = 48u8; return 1usize }
  region tr {
    let mut tmp = alloc<u8>(24usize) in tr
    let mut v: u64 = val
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut k: usize = 0usize
    while k < n && off + k < buf.len() {
      buf[off + k] = tmp[n - 1usize - k]
      k = k + 1usize
    }
    k
  }
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let mut k: usize = 0usize
  while k < 16usize && off + k < buf.len() {
    let sh: u64 = (15usize - k) as u64 * 4u64
    let nib: u64 = (val >> sh) & 15u64
    buf[off + k] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    k = k + 1usize
  }
  k
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize) -> usize {
  if !is_finite_f64(v_in) { return copy_str_to_buf("nan", buf, off) }
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8; p = p + 1usize }
    v = 0.0f64 - v
  }
  let mut scale: u64 = 1u64
  for _i in 0usize..decs { scale = scale * 10u64 }
  let scaled: u64 = floor_f64(v * (scale as f64) + 0.5f64) as u64
  let ip: u64 = scaled / scale
  let fp: u64 = scaled % scale
  p = p + write_u64_dec(buf, p, ip)
  if decs > 0usize {
    if p < buf.len() { buf[p] = 46u8; p = p + 1usize }
    let mut div: u64 = scale / 10u64
    for _i in 0usize..decs {
      let d: u64 = (fp / div) % 10u64
      if p < buf.len() { buf[p] = (48u64 + d) as u8; p = p + 1usize }
      if div > 1u64 { div = div / 10u64 }
    }
  }
  p - off
}

fn write_f64_sci(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  if !is_finite_f64(v_in) { return copy_str_to_buf("nan", buf, off) }
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8; p = p + 1usize }
    v = 0.0f64 - v
  }
  if v == 0.0f64 { return (p - off) + copy_str_to_buf("0.000e+00", buf, p) }
  let mut exp10: i64 = 0i64
  while v >= 10.0f64 { v = v * 0.1f64; exp10 = exp10 + 1i64 }
  while v < 1.0f64 { v = v * 10.0f64; exp10 = exp10 - 1i64 }
  let scaled: u64 = floor_f64(v * 1000.0f64 + 0.5f64) as u64
  if scaled >= 10000u64 {
    p = p + copy_str_to_buf("1.000", buf, p)
    exp10 = exp10 + 1i64
  } else {
    p = p + write_f64_fixed(buf, p, (scaled as f64) * 0.001f64, 3usize)
  }
  if p < buf.len() { buf[p] = 101u8; p = p + 1usize }
  if exp10 < 0i64 {
    if p < buf.len() { buf[p] = 45u8; p = p + 1usize }
    exp10 = 0i64 - exp10
  } else {
    if p < buf.len() { buf[p] = 43u8; p = p + 1usize }
  }
  if exp10 < 10i64 {
    if p < buf.len() { buf[p] = 48u8; p = p + 1usize }
  }
  p = p + write_u64_dec(buf, p, exp10 as u64)
  p - off
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  let lim: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..lim { if buf[i] == 0u8 { return true } }
  false
}

fn is_ws(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8
}

fn parse_i64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [i64]) -> bool {
  if out.len() < 1usize || s_in >= e || e > buf.len() || e - s_in > 64usize { return false }
  let mut i: usize = s_in
  let mut neg: bool = false
  if i >= buf.len() { return false }
  let c0: u8 = buf[i]
  if c0 == 45u8 { neg = true; i = i + 1usize }
  else if c0 == 43u8 { i = i + 1usize }
  if i >= e { return false }
  let mut acc: i64 = 0i64
  while i < e && i < buf.len() {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 922337203685477580i64 { return false }
    acc = acc * 10i64 + ((c - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_f64_slice(buf: &[u8], s_in: usize, e: usize, out: &mut [f64]) -> bool {
  if out.len() < 1usize || s_in >= e || e > buf.len() || e - s_in > 64usize { return false }
  let mut i: usize = s_in
  let mut neg: bool = false
  if i >= buf.len() { return false }
  let c0: u8 = buf[i]
  if c0 == 45u8 { neg = true; i = i + 1usize }
  else if c0 == 43u8 { i = i + 1usize }
  if i >= e { return false }
  let mut acc: f64 = 0.0f64
  let mut digits: usize = 0usize
  while i < e && i < buf.len() {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { break }
    acc = acc * 10.0f64 + ((ch - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < e && i < buf.len() && buf[i] == 46u8 {
    i = i + 1usize
    let mut frac: f64 = 0.1f64
    while i < e && i < buf.len() {
      let ch: u8 = buf[i]
      if ch < 48u8 || ch > 57u8 { break }
      acc = acc + ((ch - 48u8) as f64) * frac
      frac = frac * 0.1f64
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  if i < e && i < buf.len() {
    let ec: u8 = buf[i]
    if ec == 101u8 || ec == 69u8 {
      i = i + 1usize
      let mut eneg: bool = false
      if i < e && i < buf.len() {
        let sc: u8 = buf[i]
        if sc == 45u8 { eneg = true; i = i + 1usize }
        else if sc == 43u8 { i = i + 1usize }
      }
      let mut edig: usize = 0usize
      let mut ev: i64 = 0i64
      while i < e && i < buf.len() {
        let dc: u8 = buf[i]
        if dc < 48u8 || dc > 57u8 { break }
        if ev < 1000i64 { ev = ev * 10i64 + ((dc - 48u8) as i64) }
        edig = edig + 1usize
        i = i + 1usize
      }
      if edig == 0usize { return false }
      if ev > 300i64 { return false }
      let mut p10: f64 = 1.0f64
      for _k in 0i64..ev { p10 = p10 * 10.0f64 }
      acc = if eneg { acc / p10 } else { acc * p10 }
    }
  }
  if i != e { return false }
  let res: f64 = if neg { 0.0f64 - acc } else { acc }
  if !is_finite_f64(res) { return false }
  out[0usize] = res
  true
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  let ln: usize = lit.len()
  if len != ln || len > buf.len() { return false }
  for i in 0usize..ln { if buf[i] != str_byte(lit, i) { return false } }
  true
}

fn read_file_all_bytes(path: &[u8], pn: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if pn == 0usize || pn >= 4096usize || pn > path.len() || out_len.len() < 1usize || has_nul_byte(path, pn) { return ERR_IO }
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
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want && want <= dst.len() {
    let rd: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if rd <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (rd as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all_bytes(path: &[u8], pn: usize, src: &[u8], len: usize) -> i32 {
  if pn == 0usize || pn >= 4096usize || pn > path.len() || has_nul_byte(path, pn) || len > src.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..pn], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut off: usize = 0usize
  while off < len && len <= src.len() {
    let wr: i64 = write_fd_range(fd, &src[off..len], len - off)
    if wr <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    off = off + (wr as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

fn write_le_u16(buf: &mut [u8], pos: usize, v: u16) -> () {
  if pos + 2usize <= buf.len() {
    buf[pos] = (v & 255u16) as u8
    buf[pos + 1usize] = ((v >> 8u16) & 255u16) as u8
  }
}

fn read_le_u16(buf: &[u8], pos: usize) -> u16 {
  if pos + 2usize > buf.len() { return 0u16 }
  (buf[pos] as u16) | ((buf[pos + 1usize] as u16) << 8u16)
}

fn write_le_u64(buf: &mut [u8], pos: usize, v: u64) -> () {
  if pos + 8usize <= buf.len() {
    for k in 0usize..8usize {
      buf[pos + k] = ((v >> ((k as u64) * 8u64)) & 255u64) as u8
    }
  }
}

fn read_le_u64(buf: &[u8], pos: usize) -> u64 {
  let mut v: u64 = 0u64
  if pos <= buf.len() && buf.len() - pos >= 8usize {
    for k in 0usize..8usize {
      v = v | ((buf[pos + k] as u64) << ((k as u64) * 8u64))
    }
  }
  v
}

// IEEE-754 f64 <-> u64 portable pure-Phase bit encoder/decoder for .llr files
fn f64_to_ieee_bits(x: f64) -> u64 {
  if x == 0.0f64 { return 0u64 }
  let mut sign: u64 = 0u64
  let mut v: f64 = x
  if v < 0.0f64 { sign = 1u64 << 63u64; v = 0.0f64 - v }
  let mut exp: i64 = 1023i64
  while v >= 2.0f64 && exp < 2046i64 { v = v * 0.5f64; exp = exp + 1i64 }
  while v < 1.0f64 && exp > 1i64 { v = v * 2.0f64; exp = exp - 1i64 }
  let frac: f64 = (v - 1.0f64) * 4503599627370496.0f64
  let mant: u64 = (floor_f64(frac + 0.5f64) as u64) & 4503599627370495u64
  sign | ((exp as u64) << 52u64) | mant
}

fn ieee_bits_to_f64(bits: u64, out: &mut [f64]) -> bool {
  let exp_raw: u64 = (bits >> 52u64) & 2047u64
  if exp_raw == 2047u64 { return false } // NaN or Inf -> fail closed
  let sign: bool = (bits >> 63u64) != 0u64
  let mant: u64 = bits & 4503599627370495u64
  if exp_raw == 0u64 {
    if mant == 0u64 { out[0usize] = 0.0f64; return true }
    let mut v: f64 = (mant as f64) / 4503599627370496.0f64
    let mut k: i64 = 1022i64
    while k > 0i64 { v = v * 0.5f64; k = k - 1i64 }
    out[0usize] = if sign { 0.0f64 - v } else { v }
    return true
  }
  let mut v: f64 = 1.0f64 + (mant as f64) / 4503599627370496.0f64
  let e: i64 = (exp_raw as i64) - 1023i64
  if e > 0i64 {
    let mut k: i64 = e
    let mut b: f64 = 2.0f64
    while k > 0i64 {
      if (k & 1i64) != 0i64 { v = v * b }
      b = b * b
      k = k >> 1i64
    }
  } else if e < 0i64 {
    let mut k: i64 = 0i64 - e
    let mut b: f64 = 0.5f64
    while k > 0i64 {
      if (k & 1i64) != 0i64 { v = v * b }
      b = b * b
      k = k >> 1i64
    }
  }
  out[0usize] = if sign { 0.0f64 - v } else { v }
  true
}

// ============================================================================
// 3. GF(256) Reed-Solomon Codec (x^8 + x^4 + x^3 + x^2 + 1, 0x11D, FCR=0)
// ============================================================================

fn gf_init(gf_exp: &mut [u8], gf_log: &mut [u8]) -> ()
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
{
  let mut x: u32 = 1u32
  for i in 0usize..255usize {
    gf_exp[i] = x as u8
    gf_log[x as usize] = i as u8
    x = x << 1u32
    if (x & 256u32) != 0u32 { x = x ^ 285u32 } // 0x11D = 285
  }
  gf_log[0usize] = 0u8
  for i in 255usize..512usize {
    gf_exp[i] = gf_exp[i - 255usize]
  }
}

fn gf_mul(a: u8, b: u8, gf_exp: &[u8], gf_log: &[u8]) -> u8
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
{
  if a == 0u8 || b == 0u8 { return 0u8 }
  let la: usize = gf_log[a as usize] as usize
  let lb: usize = gf_log[b as usize] as usize
  gf_exp[la + lb]
}

fn gf_div(a: u8, b: u8, gf_exp: &[u8], gf_log: &[u8]) -> u8
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
{
  if a == 0u8 || b == 0u8 { return 0u8 }
  let la: usize = gf_log[a as usize] as usize
  let lb: usize = gf_log[b as usize] as usize
  gf_exp[la + 255usize - lb]
}

fn rs_build_gen(nsym: usize, gf_exp: &[u8], gf_log: &[u8], gen: &mut [u8]) -> ()
  requires nsym >= 2usize && nsym <= 64usize
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
  requires gen.len() >= nsym + 1usize
{
  for i in 0usize..(nsym + 1usize) { gen[i] = 0u8 }
  gen[0usize] = 1u8
  // g(x) = prod_{i=0..nsym-1} (x - alpha^i), gen[0] = coeff of x^deg (monic)
  for i in 0usize..nsym {
    let root: u8 = gf_exp[i]
    let mut j: usize = i + 1usize
    while j > 0usize {
      gen[j] = gen[j] ^ gf_mul(gen[j - 1usize], root, gf_exp, gf_log)
      j = j - 1usize
    }
  }
}

fn rs_encode(
  msg: &[u8], k: usize, nsym: usize,
  gen: &[u8], gf_exp: &[u8], gf_log: &[u8],
  cw: &mut [u8]
) -> ()
  requires k >= 1usize && nsym >= 2usize && k + nsym <= 255usize
  requires msg.len() >= k
  requires gen.len() >= nsym + 1usize
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
  requires cw.len() >= k + nsym
{
  for i in 0usize..k { cw[i] = msg[i] }
  for i in 0usize..nsym { cw[k + i] = 0u8 }
  for i in 0usize..k {
    let fb: u8 = msg[i] ^ cw[k]
    if fb != 0u8 {
      let lfb: usize = gf_log[fb as usize] as usize
      for j in 0usize..(nsym - 1usize) {
        let g: u8 = gen[j + 1usize]
        let prod: u8 = if g != 0u8 { gf_exp[(gf_log[g as usize] as usize) + lfb] } else { 0u8 }
        cw[k + j] = cw[k + j + 1usize] ^ prod
      }
      let gl: u8 = gen[nsym]
      cw[k + nsym - 1usize] = if gl != 0u8 { gf_exp[(gf_log[gl as usize] as usize) + lfb] } else { 0u8 }
    } else {
      for j in 0usize..(nsym - 1usize) {
        cw[k + j] = cw[k + j + 1usize]
      }
      cw[k + nsym - 1usize] = 0u8
    }
  }
}

fn rs_syndromes(
  cw: &[u8], n: usize, nsym: usize,
  gf_exp: &[u8], gf_log: &[u8],
  syn: &mut [u8]
) -> bool
  requires n >= 3usize && n <= 255usize && nsym >= 2usize && nsym <= 64usize
  requires cw.len() >= n
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
  requires syn.len() >= nsym
{
  let mut any_nz: bool = false
  for j in 0usize..nsym {
    let mut acc: u8 = 0u8
    for i in 0usize..n {
      if acc != 0u8 {
        acc = gf_exp[(gf_log[acc as usize] as usize) + j]
      }
      acc = acc ^ cw[i]
    }
    syn[j] = acc
    if acc != 0u8 { any_nz = true }
  }
  any_nz
}

// Berlekamp-Massey + Chien Search + Forney Algorithm (FCR=0)
// Returns >= 0 (exact count of corrected symbol errors), or ERR_UNCORRECTABLE (< 0).
fn rs_decode(
  cw: &mut [u8], n: usize, nsym: usize,
  gf_exp: &[u8], gf_log: &[u8]
) -> i32
  requires n >= 3usize && n <= 255usize && nsym >= 2usize && nsym <= 64usize && nsym < n
  requires cw.len() >= n
  requires gf_exp.len() >= 512usize
  requires gf_log.len() >= 256usize
{
  // Zero-allocation fast path: check if all syndromes are 0 before creating a region
  let mut fast_err: bool = false
  for j in 0usize..nsym {
    let mut acc: u8 = 0u8
    for i in 0usize..n {
      if acc != 0u8 { acc = gf_exp[(gf_log[acc as usize] as usize) + j] }
      acc = acc ^ cw[i]
    }
    if acc != 0u8 { fast_err = true; break }
  }
  if !fast_err { return 0i32 }

  let t: usize = nsym / 2usize
  region rsr {
    let mut syn = alloc<u8>(64usize) in rsr
    let _has_err: bool = rs_syndromes(cw, n, nsym, gf_exp, gf_log, syn)

    // Berlekamp-Massey: C(x) = error locator polynomial
    let mut c_poly = alloc<u8>(66usize) in rsr
    let mut b_poly = alloc<u8>(66usize) in rsr
    let mut t_poly = alloc<u8>(66usize) in rsr
    for i in 0usize..66usize { c_poly[i] = 0u8; b_poly[i] = 0u8; t_poly[i] = 0u8 }
    c_poly[0usize] = 1u8
    b_poly[0usize] = 1u8
    let mut l_deg: usize = 0usize
    let mut m_shift: usize = 1usize
    let mut b_disc: u8 = 1u8

    for step in 0usize..nsym {
      let mut d: u8 = syn[step]
      for i in 1usize..(l_deg + 1usize) {
        d = d ^ gf_mul(c_poly[i], syn[step - i], gf_exp, gf_log)
      }
      if d == 0u8 {
        m_shift = m_shift + 1usize
      } else {
        for i in 0usize..(nsym + 1usize) { t_poly[i] = c_poly[i] }
        let coef: u8 = gf_div(d, b_disc, gf_exp, gf_log)
        for i in 0usize..(nsym + 1usize) {
          if i + m_shift <= nsym && b_poly[i] != 0u8 {
            c_poly[i + m_shift] = c_poly[i + m_shift] ^ gf_mul(coef, b_poly[i], gf_exp, gf_log)
          }
        }
        if 2usize * l_deg <= step {
          l_deg = step + 1usize - l_deg
          for i in 0usize..(nsym + 1usize) { b_poly[i] = t_poly[i] }
          b_disc = d
          m_shift = 1usize
        } else {
          m_shift = m_shift + 1usize
        }
      }
    }

    if l_deg == 0usize || l_deg > t { return ERR_UNCORRECTABLE }

    // Chien search over pos = 0..n-1 (degree p = n - 1 - pos)
    let mut err_pos = alloc<usize>(34usize) in rsr
    let mut n_found: usize = 0usize
    for pos in 0usize..n {
      let p: usize = n - 1usize - pos
      let xi_inv: u8 = gf_exp[(255usize - p) % 255usize]
      let mut val: u8 = c_poly[0usize]
      let mut xp: u8 = xi_inv
      for j in 1usize..(l_deg + 1usize) {
        val = val ^ gf_mul(c_poly[j], xp, gf_exp, gf_log)
        xp = gf_mul(xp, xi_inv, gf_exp, gf_log)
      }
      if val == 0u8 {
        if n_found >= 34usize { return ERR_UNCORRECTABLE }
        err_pos[n_found] = pos
        n_found = n_found + 1usize
      }
    }
    if n_found != l_deg { return ERR_UNCORRECTABLE }

    // Error evaluator Omega(x) = (S(x) * Lambda(x)) mod x^nsym
    let mut omega = alloc<u8>(66usize) in rsr
    for i in 0usize..nsym {
      let mut acc: u8 = 0u8
      let jmax: usize = if i < l_deg { i } else { l_deg }
      for j in 0usize..(jmax + 1usize) {
        acc = acc ^ gf_mul(syn[i - j], c_poly[j], gf_exp, gf_log)
      }
      omega[i] = acc
    }

    // Forney algorithm (FCR = 0): e_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1)
    for k in 0usize..n_found {
      let pos: usize = err_pos[k]
      let p: usize = n - 1usize - pos
      let xi: u8 = gf_exp[p]
      let xi_inv: u8 = gf_exp[(255usize - p) % 255usize]
      let mut num: u8 = 0u8
      let mut xp: u8 = 1u8
      for j in 0usize..nsym {
        num = num ^ gf_mul(omega[j], xp, gf_exp, gf_log)
        xp = gf_mul(xp, xi_inv, gf_exp, gf_log)
      }
      // Formal derivative Lambda'(xi_inv) in GF(2^8): sum_{odd j} c_poly[j] * xi_inv^(j-1)
      let mut den: u8 = 0u8
      let mut xp2: u8 = 1u8
      let xi_inv2: u8 = gf_mul(xi_inv, xi_inv, gf_exp, gf_log)
      let mut j: usize = 1usize
      while j <= l_deg {
        den = den ^ gf_mul(c_poly[j], xp2, gf_exp, gf_log)
        xp2 = gf_mul(xp2, xi_inv2, gf_exp, gf_log)
        j = j + 2usize
      }
      if den == 0u8 { return ERR_UNCORRECTABLE }
      let mag: u8 = gf_mul(xi, gf_div(num, den, gf_exp, gf_log), gf_exp, gf_log)
      cw[pos] = cw[pos] ^ mag
    }

    // Mandatory post-correction syndrome verification (fail closed if residual error)
    let still_bad: bool = rs_syndromes(cw, n, nsym, gf_exp, gf_log, syn)
    if still_bad { return ERR_UNCORRECTABLE }
    n_found as i32
  }
}

// ============================================================================
// 4. 5G NR Quasi-Cyclic LDPC Base Graph, Systematic Encoder & LNMS BP Decoder
// ============================================================================

fn bg_init_table(bg: &mut [i32]) -> ()
  requires bg.len() >= 200usize
{
  let s: str = "yCdjOQ..W.00........n8.1.+C7.S100.......5.XEK.xQd...00.......bi.teX..T0..0......3r..O..x..R...0......e5..W..W..k...0....r..4..g..q..K...0.....I4Y....x...a...0..Z....9TC..2.......0..1.N...bb..m.......0"
  for i in 0usize..200usize {
    let c: u8 = str_byte(s, i)
    let mut v: i32 = -1i32
    if c >= 48u8 && c <= 57u8 { v = (c - 48u8) as i32 }
    else if c >= 65u8 && c <= 90u8 { v = (c - 55u8) as i32 }
    else if c >= 97u8 && c <= 122u8 { v = (c - 61u8) as i32 }
    else if c == 43u8 { v = 62i32 }
    else if c == 47u8 { v = 63i32 }
    bg[i] = v
  }
}

fn bg_shift_z(bg: &[i32], br: usize, bc: usize, z: usize) -> i32
  requires bg.len() >= 200usize
{
  if br >= MB_MAX || bc >= NB_MAX { return -1i32 }
  let raw: i32 = bg[br * NB_MAX + bc]
  if raw < 0i32 { return -1i32 }
  ((raw as usize) % z) as i32
}

fn validate_ldpc_params(z: usize, mb: usize) -> bool {
  if z < Z_MIN || z > Z_MAX { return false }
  mb == 4usize || mb == 6usize || mb == 8usize || mb == 10usize
}

fn ldpc_build_csr(
  bg: &[i32], z: usize, mb: usize,
  row_off: &mut [usize], col_idx: &mut [u16]
) -> usize
  requires bg.len() >= 200usize
  requires z >= Z_MIN && z <= Z_MAX && mb >= 4usize && mb <= MB_MAX
  requires row_off.len() >= mb * z + 1usize
  requires col_idx.len() >= E_MAX
{
  let nb: usize = KB + mb
  let mut e: usize = 0usize
  let mut r_idx: usize = 0usize
  for br in 0usize..mb {
    for zi in 0usize..z {
      row_off[r_idx] = e
      for bc in 0usize..nb {
        let sh: i32 = bg_shift_z(bg, br, bc, z)
        if sh >= 0i32 {
          col_idx[e] = (bc * z + ((zi + (sh as usize)) % z)) as u16
          e = e + 1usize
        }
      }
      r_idx = r_idx + 1usize
    }
  }
  row_off[r_idx] = e
  e
}

fn ldpc_encode_sys(
  bg: &[i32], info: &[u8], z: usize, mb: usize, cw: &mut [u8]
) -> ()
  requires bg.len() >= 200usize
  requires z >= Z_MIN && z <= Z_MAX && mb >= 4usize && mb <= MB_MAX
  requires info.len() >= KB * z
  requires cw.len() >= (KB + mb) * z
{
  let k_bits: usize = KB * z
  for i in 0usize..k_bits { cw[i] = info[i] & 1u8 }

  region er {
    let mut lam = alloc<u8>(4usize * z) in er
    for i in 0usize..(4usize * z) { lam[i] = 0u8 }
    for br in 0usize..4usize {
      let lo: usize = br * z
      for bc in 0usize..KB {
        let sh_i: i32 = bg_shift_z(bg, br, bc, z)
        if sh_i >= 0i32 {
          let sh: usize = sh_i as usize
          let co: usize = bc * z
          let split: usize = z - sh
          for zi in 0usize..split {
            lam[lo + zi] = lam[lo + zi] ^ cw[co + zi + sh]
          }
          for zi in split..z {
            lam[lo + zi] = lam[lo + zi] ^ cw[co + zi - split]
          }
        }
      }
    }

    // Solve 4x4 dual-diagonal core: P(1)*p0 = lam0 ^ lam1 ^ lam2 ^ lam3
    let p0_off: usize = KB * z
    let p1_off: usize = (KB + 1usize) * z
    let p2_off: usize = (KB + 2usize) * z
    let p3_off: usize = (KB + 3usize) * z
    for zi in 0usize..(z - 1usize) {
      cw[p0_off + zi + 1usize] = lam[zi] ^ lam[z + zi] ^ lam[2usize * z + zi] ^ lam[3usize * z + zi]
    }
    cw[p0_off] = lam[z - 1usize] ^ lam[2usize * z - 1usize] ^ lam[3usize * z - 1usize] ^ lam[4usize * z - 1usize]
    for zi in 0usize..z {
      let p0v: u8 = cw[p0_off + zi]
      cw[p1_off + zi] = lam[zi] ^ p0v
      let p3v: u8 = lam[3usize * z + zi] ^ p0v
      cw[p3_off + zi] = p3v
      cw[p2_off + zi] = lam[2usize * z + zi] ^ p3v
    }

    // Extension parity rows br = 4..mb-1 (identity block at col KB + br)
    for br in 4usize..mb {
      let pr_off: usize = (KB + br) * z
      for zi in 0usize..z { cw[pr_off + zi] = 0u8 }
      for bc in 0usize..(KB + 4usize) {
        let sh_i: i32 = bg_shift_z(bg, br, bc, z)
        if sh_i >= 0i32 {
          let sh: usize = sh_i as usize
          let co: usize = bc * z
          let split: usize = z - sh
          for zi in 0usize..split {
            cw[pr_off + zi] = cw[pr_off + zi] ^ cw[co + zi + sh]
          }
          for zi in split..z {
            cw[pr_off + zi] = cw[pr_off + zi] ^ cw[co + zi - split]
          }
        }
      }
    }
  }
}

fn ldpc_syndrome_bits(
  cw: &[u8], m_rows: usize,
  row_off: &[usize], col_idx: &[u16]
) -> usize
  requires m_rows <= M_MAX
  requires row_off.len() >= m_rows + 1usize
  requires col_idx.len() >= E_MAX
  requires cw.len() >= N_MAX
{
  let mut bad: usize = 0usize
  for r in 0usize..m_rows {
    let s: usize = row_off[r]
    let e: usize = row_off[r + 1usize]
    let mut pbit: u8 = 0u8
    let mut idx: usize = s
    while idx < e {
      let v: usize = col_idx[idx] as usize
      if v < N_MAX { pbit = pbit ^ (cw[v] & 1u8) }
      idx = idx + 1usize
    }
    if pbit != 0u8 { bad = bad + 1usize }
  }
  bad
}

fn ln_u01(u: f64) -> f64 {
  let ln2: f64 = 0.69314718055994530942f64
  let mut y: f64 = u
  let mut k: i64 = 0i64
  if y < 0.0625f64 {
    while y < 0.0625f64 { y = y * 16.0f64; k = k - 4i64 }
  }
  if y < 0.25f64 { y = y * 4.0f64; k = k - 2i64 }
  if y < 0.7071067811865475f64 { y = y * 2.0f64; k = k - 1i64 }
  if y < 0.7071067811865475f64 { y = y * 2.0f64; k = k - 1i64 }
  let t: f64 = (y - 1.0f64) / (y + 1.0f64)
  let t2: f64 = t * t
  let mut p: f64 = 0.07692307692307693f64
  p = 0.09090909090909091f64 + t2 * p
  p = 0.1111111111111111f64 + t2 * p
  p = 0.14285714285714285f64 + t2 * p
  p = 0.2f64 + t2 * p
  p = 0.3333333333333333f64 + t2 * p
  2.0f64 * (t + t * t2 * p) + (k as f64) * ln2
}

fn ldpc_syndrome_any(
  llr: &[f64], m_rows: usize,
  row_off: &[usize], col_idx: &[u16]
) -> bool
  requires m_rows <= 1280usize
  requires row_off.len() >= m_rows + 1usize
  requires col_idx.len() >= 16384usize
  requires llr.len() >= 4096usize
{
  for r in 0usize..m_rows {
    let s: usize = row_off[r]
    let e: usize = row_off[r + 1usize]
    let mut pbit: u32 = 0u32
    let mut idx: usize = s
    while idx < e {
      let v: usize = (col_idx[idx & 16383usize] as usize) & 4095usize
      let b: u32 = if llr[v] < 0.0f64 { 1u32 } else { 0u32 }
      pbit = pbit ^ b
      idx = idx + 1usize
    }
    if pbit != 0u32 { return true }
  }
  false
}

fn ldpc_syndrome_llr(
  llr: &[f64], m_rows: usize,
  row_off: &[usize], col_idx: &[u16]
) -> usize
  requires m_rows <= 1280usize
  requires row_off.len() >= m_rows + 1usize
  requires col_idx.len() >= 16384usize
  requires llr.len() >= 4096usize
{
  let mut bad: usize = 0usize
  for r in 0usize..m_rows {
    let s: usize = row_off[r]
    let e: usize = row_off[r + 1usize]
    let mut pbit: u32 = 0u32
    let mut idx: usize = s
    while idx < e {
      let v: usize = (col_idx[idx & 16383usize] as usize) & 4095usize
      let b: u32 = if llr[v] < 0.0f64 { 1u32 } else { 0u32 }
      pbit = pbit ^ b
      idx = idx + 1usize
    }
    if pbit != 0u32 { bad = bad + 1usize }
  }
  bad
}

// Layered Normalized Min-Sum Belief Propagation (LNMS BP) with Early-Exit Syndrome
// out_stats[0] = iterations used, out_stats[1] = final violated checks
fn ldpc_decode_lnms(
  ch_llr: &[f64], n_bits: usize, m_rows: usize, n_edges: usize,
  row_off: &[usize], col_idx: &[u16],
  max_iter: usize, alpha: f64, trace_syn: bool,
  post_llr: &mut [f64], c2v: &mut [f64],
  hard_out: &mut [u8], syn_trace: &mut [usize], out_stats: &mut [usize],
  q_tmp: &mut [f64], q_sgn: &mut [u32]
) -> ()
  requires n_bits <= 4096usize && m_rows <= 1280usize && n_edges <= 16384usize
  requires ch_llr.len() >= n_bits && post_llr.len() >= 4096usize && hard_out.len() >= n_bits
  requires row_off.len() >= m_rows + 1usize && col_idx.len() >= 16384usize && c2v.len() >= 16384usize
  requires syn_trace.len() >= 64usize && out_stats.len() >= 2usize
  requires q_tmp.len() >= 32usize && q_sgn.len() >= 32usize
{
  for v in 0usize..n_bits {
    let cv: f64 = ch_llr[v]
    post_llr[v] = if cv < -64.0f64 { -64.0f64 } else if cv > 64.0f64 { 64.0f64 } else { cv }
  }

  let syn0_bad: bool = if trace_syn {
    let s0: usize = ldpc_syndrome_llr(post_llr, m_rows, row_off, col_idx)
    syn_trace[0usize] = s0
    s0 != 0usize
  } else {
    ldpc_syndrome_any(post_llr, m_rows, row_off, col_idx)
  }
  if !syn0_bad {
    for v in 0usize..n_bits { hard_out[v] = if post_llr[v] < 0.0f64 { 1u8 } else { 0u8 } }
    out_stats[0usize] = 0usize
    out_stats[1usize] = 0usize
    return
  }

  for e in 0usize..n_edges {
    c2v[e] = 0.0f64
  }

  let mut used_iter: usize = 0usize
  let mut last_syn: usize = 1usize

  for it in 1usize..(max_iter + 1usize) {
    used_iter = it
    for r in 0usize..m_rows {
      let s: usize = row_off[r]
      let e: usize = row_off[r + 1usize]
      if e <= s { continue }
      let deg: usize = e - s
      if deg > 32usize { continue }

      let mut sp: u32 = 0u32
      let mut min1: f64 = 1.0e9f64
      let mut min2: f64 = 1.0e9f64
      let mut idx1: usize = 0usize

      for k in 0usize..deg {
        let ei: usize = (s + k) & 16383usize
        let v: usize = (col_idx[ei] as usize) & 4095usize
        let q: f64 = post_llr[v] - c2v[ei]
        let km: usize = k & 31usize
        q_tmp[km] = q
        let neg: u32 = if q < 0.0f64 { 1u32 } else { 0u32 }
        q_sgn[km] = neg
        sp = sp ^ neg
        let aq: f64 = if q < 0.0f64 { 0.0f64 - q } else { q }
        if aq < min1 {
          min2 = min1
          min1 = aq
          idx1 = k
        } else if aq < min2 {
          min2 = aq
        }
      }

      let am1: f64 = alpha * min1
      let m1: f64 = if am1 > 30.0f64 { 30.0f64 } else { am1 }
      let am2: f64 = alpha * min2
      let m2: f64 = if am2 > 30.0f64 { 30.0f64 } else { am2 }

      for k in 0usize..deg {
        let ei: usize = (s + k) & 16383usize
        let v: usize = (col_idx[ei] as usize) & 4095usize
        let km: usize = k & 31usize
        let q: f64 = q_tmp[km]
        let mag: f64 = if k == idx1 { m2 } else { m1 }
        let new_r: f64 = if (sp ^ q_sgn[km]) != 0u32 { 0.0f64 - mag } else { mag }
        c2v[ei] = new_r
        let nv: f64 = q + new_r
        post_llr[v] = if nv < -64.0f64 { -64.0f64 } else if nv > 64.0f64 { 64.0f64 } else { nv }
      }
    }

    if trace_syn || it == max_iter {
      last_syn = ldpc_syndrome_llr(post_llr, m_rows, row_off, col_idx)
      if it < 64usize { syn_trace[it] = last_syn }
      if last_syn == 0usize { break }
    } else if !ldpc_syndrome_any(post_llr, m_rows, row_off, col_idx) {
      last_syn = 0usize
      break
    }
  }

  for v in 0usize..n_bits {
    hard_out[v] = if post_llr[v] < 0.0f64 { 1u8 } else { 0u8 }
  }
  out_stats[0usize] = used_iter
  out_stats[1usize] = last_syn
}

// ============================================================================
// 5. AWGN BPSK Channel Simulator & Bit/Byte Packing Helpers
// ============================================================================

fn awgn_bpsk_llr(
  cw: &[u8], n_bits: usize, rate: f64, ebn0_db: f64,
  rng: &mut [u64], out_llr: &mut [f64]
) -> ()
  requires n_bits <= N_MAX && cw.len() >= n_bits && out_llr.len() >= n_bits && rng.len() >= 1usize
{
  let ebn0_lin: f64 = pow10_f64(ebn0_db * 0.1f64)
  let inv_2r_e: f64 = 1.0f64 / (2.0f64 * rate * ebn0_lin)
  let sigma: f64 = sqrt(inv_2r_e)
  let llr_scale: f64 = 4.0f64 * rate * ebn0_lin
  let mut r_st: u64 = rng[0usize]
  if r_st == 0u64 { r_st = 88172645463325252u64 }
  let inv53: f64 = 1.0f64 / 9007199254740992.0f64
  let mut i: usize = 0usize
  while i < n_bits {
    r_st = r_st ^ (r_st >> 12u64)
    r_st = r_st ^ (r_st << 25u64)
    r_st = r_st ^ (r_st >> 27u64)
    let r1: u64 = wrapping_mul(r_st, 2685821657736338717u64)
    let u1_raw: f64 = ((r1 >> 11u64) as f64) * inv53
    let u1: f64 = if u1_raw < 1.0e-12f64 { 1.0e-12f64 } else if u1_raw > 0.999999999999f64 { 0.999999999999f64 } else { u1_raw }

    r_st = r_st ^ (r_st >> 12u64)
    r_st = r_st ^ (r_st << 25u64)
    r_st = r_st ^ (r_st >> 27u64)
    let r2: u64 = wrapping_mul(r_st, 2685821657736338717u64)
    let u2_raw: f64 = ((r2 >> 11u64) as f64) * inv53
    let u2: f64 = if u2_raw < 1.0e-12f64 { 1.0e-12f64 } else if u2_raw > 0.999999999999f64 { 0.999999999999f64 } else { u2_raw }
    let rad: f64 = sqrt(-2.0f64 * ln_u01(u1))
    // Pure-Phase quadrant-reduced minimax sincos on u2 in (0, 1) (err < 1e-15, zero libm trig calls!)
    let q: i64 = (u2 * 4.0f64 + 0.5f64) as i64
    let x: f64 = (u2 - (q as f64) * 0.25f64) * (2.0f64 * PI)
    let x2: f64 = x * x
    let cs: f64 = 1.0f64 + x2 * (-0.5f64 + x2 * (0.041666666666666664f64 + x2 * (-0.001388888888888889f64 + x2 * (0.0000248015873015873f64 + x2 * (-0.0000002755731922398589f64 + x2 * 0.00000000208767569878681f64)))))
    let sn: f64 = x * (1.0f64 + x2 * (-0.16666666666666666f64 + x2 * (0.008333333333333333f64 + x2 * (-0.0001984126984126984f64 + x2 * (0.0000027557319223985893f64 - x2 * 0.00000002505210838544172f64)))))
    let cv: f64 = if q == 1i64 { 0.0f64 - sn } else if q == 2i64 { 0.0f64 - cs } else if q == 3i64 { sn } else { cs }
    let sv: f64 = if q == 1i64 { cs } else if q == 2i64 { 0.0f64 - sn } else if q == 3i64 { 0.0f64 - cs } else { sn }
    let g0: f64 = rad * cv
    let g1: f64 = rad * sv
    let s0: f64 = if (cw[i] & 1u8) == 0u8 { 1.0f64 } else { -1.0f64 }
    out_llr[i] = llr_scale * (s0 + sigma * g0)
    if i + 1usize < n_bits {
      let s1: f64 = if (cw[i + 1usize] & 1u8) == 0u8 { 1.0f64 } else { -1.0f64 }
      out_llr[i + 1usize] = llr_scale * (s1 + sigma * g1)
    }
    i = i + 2usize
  }
  rng[0usize] = r_st
}

fn bytes_to_bits(src: &[u8], n_bytes: usize, dst: &mut [u8]) -> ()
  requires n_bytes * 8usize <= dst.len() && n_bytes <= src.len()
{
  for i in 0usize..n_bytes {
    let b: u8 = src[i]
    for k in 0usize..8usize {
      dst[i * 8usize + k] = (b >> (k as u8)) & 1u8
    }
  }
}

fn bits_to_bytes(src: &[u8], n_bytes: usize, dst: &mut [u8]) -> ()
  requires n_bytes * 8usize <= src.len() && n_bytes <= dst.len()
{
  for i in 0usize..n_bytes {
    let mut b: u8 = 0u8
    for k in 0usize..8usize {
      if (src[i * 8usize + k] & 1u8) != 0u8 {
        b = b | (1u8 << (k as u8))
      }
    }
    dst[i] = b
  }
}

// ============================================================================
// 6. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Encoder & Drawing Primitives
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
    let _w0: usize = wr_u8(out, pos, ((v >> 24u32) & 255u32) as u8)
    let _w1: usize = wr_u8(out, p1, ((v >> 16u32) & 255u32) as u8)
    let _w2: usize = wr_u8(out, p2, ((v >> 8u32) & 255u32) as u8)
    let _w3: usize = wr_u8(out, p3, (v & 255u32) as u8)
  }
}

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len() >= 256usize {
    for i in 0usize..256usize {
      let mut c: u32 = i as u32
      for _k in 0usize..8usize {
        if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
        else { c = c >> 1u32 }
      }
      tbl[i] = c
    }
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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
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

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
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
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize {
    if k + 1usize < len_base.len() && mlen < len_base[k + 1usize] { li = k; break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if li < len_eb.len() && li < len_base.len() && len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize {
    if k + 1usize < dst_base.len() && dist < dst_base[k + 1usize] { di = k; break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if di < dst_eb.len() && di < dst_base.len() && dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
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
      if dst_row >= fbuf.len() { return -2i64 }
      let _wf: usize = wr_u8(fbuf, dst_row, 1u8)
      for bx in 0usize..row_bytes {
        let si: usize = src_row + bx
        let di: usize = dst_row + 1usize + bx
        if si >= rgba.len() || di >= fbuf.len() { return -2i64 }
        let cur: i32 = rd_u8(rgba, si) as i32
        let lf: i32 = if bx >= 4usize && si - 4usize < rgba.len() { rd_u8(rgba, si - 4usize) as i32 } else { 0i32 }
        let _wb: usize = wr_u8(fbuf, di, ((cur - lf) & 255i32) as u8)
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 16usize { return -2i64 }
    let mut p: usize = 0usize
    if p < out.len() { p = wr_u8(out, p, 137u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 80u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 78u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 71u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 13u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 10u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 26u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 10u8) } else { return -2i64 }
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    if p < out.len() { p = wr_u8(out, p, 73u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 72u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 68u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 82u8) } else { return -2i64 }
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    if p < out.len() { p = wr_u8(out, p, 8u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 6u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 0u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 0u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 0u8) } else { return -2i64 }
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    if p < out.len() { p = wr_u8(out, p, 73u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 68u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 65u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 84u8) } else { return -2i64 }
    let zlib_start: usize = p
    if p < out.len() { p = wr_u8(out, p, 120u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 1u8) } else { return -2i64 }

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
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        if i >= fbuf.len() || i1 >= fbuf.len() || i2 >= fbuf.len() { return -2i64 }
        let h3: usize = lz_hash3(rd_u8(fbuf, i), rd_u8(fbuf, i1), rd_u8(fbuf, i2)) & 32767usize
        let mut cand: i32 = head[h3]
        prev[i & 32767usize] = cand
        head[h3] = i as i32
        let mut chain: usize = 0usize
        while cand >= 0i32 && chain < 12usize {
          let cu: usize = cand as usize
          if i <= cu || i - cu > 32768usize { break }
          let max_m: usize = if raw_len - i < 258usize { raw_len - i } else { 258usize }
          let mut ml: usize = 0usize
          while ml < max_m {
            let ca: usize = cu + ml
            let ia: usize = i + ml
            if ca < fbuf.len() && ia < fbuf.len() {
              if rd_u8(fbuf, ca) != rd_u8(fbuf, ia) { break }
            } else { break }
            ml = ml + 1usize
          }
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
            let n1: usize = ni + 1usize
            let n2: usize = ni + 2usize
            if ni >= fbuf.len() || n1 >= fbuf.len() || n2 >= fbuf.len() { return -2i64 }
            let h3n: usize = lz_hash3(rd_u8(fbuf, ni), rd_u8(fbuf, n1), rd_u8(fbuf, n2)) & 32767usize
            prev[ni & 32767usize] = head[h3n]
            head[h3n] = ni as i32
          }
          k = k + 1usize
        }
        i = i + best_len
      } else {
        if i >= fbuf.len() { return -2i64 }
        deflate_emit_lit(out, pos, acc, nbits, rd_u8(fbuf, i) as u32)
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
    if p < out.len() { p = wr_u8(out, p, 73u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 69u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 78u8) } else { return -2i64 }
    if p < out.len() { p = wr_u8(out, p, 68u8) } else { return -2i64 }
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn wr_u8(b: &mut [u8], p: usize, v: u8) -> usize
  requires p < b.len()
{
  b[p] = v
  p + 1usize
}

fn rd_u8(b: &[u8], p: usize) -> u8
  requires p < b.len()
{
  b[p]
}

fn blend_px(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: u32) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let idx: usize = ((y as usize) * w + (x as usize)) * 4usize
  if idx + 3usize >= rgba.len() { return }
  let ia: u32 = 255u32 - a
  let i1: usize = idx + 1usize
  let i2: usize = idx + 2usize
  let i3: usize = idx + 3usize
  if idx < rgba.len() && i1 < rgba.len() && i2 < rgba.len() && i3 < rgba.len() {
    let v0: u32 = ((rd_u8(rgba, idx) as u32) * ia + (r as u32) * a) / 255u32
    let _p0: usize = wr_u8(rgba, idx, v0 as u8)
    let v1: u32 = ((rd_u8(rgba, i1) as u32) * ia + (g as u32) * a) / 255u32
    let _p1: usize = wr_u8(rgba, i1, v1 as u8)
    let v2: u32 = ((rd_u8(rgba, i2) as u32) * ia + (b as u32) * a) / 255u32
    let _p2: usize = wr_u8(rgba, i2, v2 as u8)
    let _p3: usize = wr_u8(rgba, i3, 255u8)
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: u32) -> () {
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

fn stroke_rect(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: u32) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, 1i64, r, g, b, a)
  fill_rect(rgba, w, h, x0, y0 + rh - 1i64, rw, 1i64, r, g, b, a)
  fill_rect(rgba, w, h, x0, y0, 1i64, rh, r, g, b, a)
  fill_rect(rgba, w, h, x0 + rw - 1i64, y0, 1i64, rh, r, g, b, a)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, r: u8, g: u8, b: u8, a: u32, thick: i64) -> () {
  let dx: i64 = x1 - x0
  let dy: i64 = y1 - y0
  let adx: i64 = if dx < 0i64 { 0i64 - dx } else { dx }
  let ady: i64 = if dy < 0i64 { 0i64 - dy } else { dy }
  let steps: i64 = if adx > ady { if adx < 1i64 { 1i64 } else { adx } } else { if ady < 1i64 { 1i64 } else { ady } }
  for s in 0i64..(steps + 1i64) {
    let cx: i64 = x0 + (dx * s) / steps
    let cy: i64 = y0 + (dy * s) / steps
    let mut oy: i64 = 0i64 - thick
    while oy <= thick {
      let mut ox: i64 = 0i64 - thick
      while ox <= thick {
        blend_px(rgba, w, h, cx + ox, cy + oy, r, g, b, a)
        ox = ox + 1i64
      }
      oy = oy + 1i64
    }
  }
}

fn glyph_bits(c: u8) -> u64 {
  if c == 124u8 { return 4433514628u64 }
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch < 32u8 || ch > 95u8 { return 0u64 }
  let tbl = [
    0u64, 0u64, 0u64, 0u64, 0u64, 27718197619u64, 0u64, 0u64,
    2290360450u64, 8726317192u64, 0u64, 139432064u64, 4232u64, 1015808u64, 396u64, 1143087376u64,
    15623448110u64, 4701950094u64, 15603929375u64, 33357366830u64, 2359917634u64, 33854359086u64, 6728664622u64, 33321787656u64,
    15621113390u64, 15621129292u64, 415248768u64, 0u64, 0u64, 32537600u64, 17452568848u64, 0u64,
    0u64, 15621670449u64, 32801506878u64, 15620129326u64, 30687151708u64, 33840644639u64, 33840644624u64, 15620359727u64,
    18842895921u64, 15170932878u64, 7585466956u64, 18879369809u64, 17734058527u64, 19182306865u64, 19115132465u64, 15621211694u64,
    32801505808u64, 15621215821u64, 32801509969u64, 16660235326u64, 33424543876u64, 18842437166u64, 18842436932u64, 18842572657u64,
    18834663985u64, 18834657412u64, 33321787935u64, 0u64, 0u64, 0u64, 4648337408u64, 31u64
  ]
  tbl[(ch - 32u8) as usize]
}

fn draw_glyph(rgba: &mut [u8], w: usize, h: usize, cx: i64, y0: i64, scale: i64, ch: u8, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  for ry in 0usize..7usize {
    let rowb: u8 = ((bits >> (((6usize - ry) * 5usize) as u64)) & 31u64) as u8
    for rx in 0usize..5usize {
      if ((rowb >> ((4usize - rx) as u8)) & 1u8) != 0u8 {
        fill_rect(rgba, w, h, cx + (rx as i64) * scale, y0 + (ry as i64) * scale, scale, scale, r, g, b, 255u32)
      }
    }
  }
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, buf: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  let mut cx: i64 = x0
  for i in 0usize..len {
    draw_glyph(rgba, w, h, cx, y0, scale, buf[i], r, g, b)
    cx = cx + 6i64 * scale
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  region tr {
    let mut bbuf = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { bbuf[i] = str_byte(s, i) }
    draw_text_buf(rgba, w, h, x0, y0, scale, bbuf, n, r, g, b)
  }
}

// ============================================================================
// 7. End-to-End Frame Simulation Kernel (Concatenated RS(80,64) + 5G QC-LDPC)
// ============================================================================

// Simulates one concatenated FEC frame:
//   - Deterministic payload -> RS(k_bytes, k_bytes-16) outer encode (when z>=32)
//   - 5G NR QC-LDPC systematic encode + exact syndrome check
//   - AWGN BPSK channel at frame SNR + optional outer burst error check
//   - Layered NMS BP soft-decision decode + RS outer BM/Chien-Forney decode
// out_m[0]=bit_errs, out_m[1]=frame_err, out_m[2]=iters, out_m[3]=rs_fixed, out_m[4]=syn_fail
fn run_fec_frame_ws(
  frame_idx: usize, bg: &[i32], z: usize, mb: usize, snr_base: f64, max_iter: usize, alpha: f64,
  row_off: &[usize], col_idx: &[u16], n_edges: usize,
  gf_exp: &[u8], gf_log: &[u8], rs_gen: &[u8],
  payload: &mut [u8], rs_cw: &mut [u8], info_bits: &mut [u8], tx_cw: &mut [u8],
  ch_llr: &mut [f64], post_llr: &mut [f64], c2v: &mut [f64], hard_out: &mut [u8],
  syn_tr: &mut [usize], dec_st: &mut [usize], rx_bytes: &mut [u8],
  q_tmp: &mut [f64], q_sgn: &mut [u32], rng: &mut [u64],
  out_m: &mut [u64]
) -> u64
  requires bg.len() >= 200usize
  requires z >= Z_MIN && z <= Z_MAX && mb >= 4usize && mb <= MB_MAX && n_edges <= E_MAX
  requires row_off.len() >= mb * z + 1usize && col_idx.len() >= E_MAX
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && rs_gen.len() >= 17usize
  requires payload.len() >= 256usize && rs_cw.len() >= 256usize && rx_bytes.len() >= 256usize
  requires info_bits.len() >= (KB + mb) * z && tx_cw.len() >= (KB + mb) * z && hard_out.len() >= (KB + mb) * z
  requires ch_llr.len() >= (KB + mb) * z && post_llr.len() >= N_MAX && c2v.len() >= E_MAX
  requires syn_tr.len() >= 64usize && dec_st.len() >= 2usize
  requires q_tmp.len() >= 32usize && q_sgn.len() >= 32usize && rng.len() >= 1usize
  requires out_m.len() >= 5usize
{
  let k_bits: usize = KB * z
  let n_bits: usize = (KB + mb) * z
  let m_rows: usize = mb * z
  let rate: f64 = (k_bits as f64) / (n_bits as f64)
  let k_bytes: usize = k_bits / 8usize
  let use_rs: bool = k_bytes >= 32usize && k_bytes <= 255usize
  let rs_nsym: usize = 16usize
  let rs_k: usize = if use_rs { k_bytes - rs_nsym } else { k_bytes }
  if rs_k > payload.len() || k_bytes > rs_cw.len() || k_bytes > rx_bytes.len() || k_bytes == 0usize {
    out_m[0usize] = 0u64; out_m[1usize] = 1u64; out_m[2usize] = 0u64; out_m[3usize] = 0u64; out_m[4usize] = 1u64
    return 0u64
  }
  let frame_snr: f64 = snr_base + 0.20f64 * (((frame_idx % 5usize) as f64) - 2.0f64)

  rng[0usize] = 1001u64 + (frame_idx as u64) * 7919u64
  for i in 0usize..rs_k {
    if i < payload.len() {
      let _wp: usize = wr_u8(payload, i, (xorshift64star(rng) & 255u64) as u8)
    }
  }
  if use_rs {
    if rs_k >= 1usize && (rs_k + rs_nsym) <= 255usize && payload.len() >= rs_k && rs_cw.len() >= (rs_k + rs_nsym) {
      rs_encode(payload, rs_k, rs_nsym, rs_gen, gf_exp, gf_log, rs_cw)
    }
  } else {
    for i in 0usize..k_bytes {
      if i < rs_cw.len() && i < payload.len() {
        let _wr: usize = wr_u8(rs_cw, i, rd_u8(payload, i))
      }
    }
  }
  if (k_bytes * 8usize) <= info_bits.len() && k_bytes <= rs_cw.len() {
    bytes_to_bits(rs_cw, k_bytes, info_bits)
  }
  if info_bits.len() >= (KB * z) {
    ldpc_encode_sys(bg, info_bits, z, mb, tx_cw)
  }

  if n_bits <= N_MAX && tx_cw.len() >= n_bits && ch_llr.len() >= n_bits {
    awgn_bpsk_llr(tx_cw, n_bits, rate, frame_snr, rng, ch_llr)
  }
  if n_bits <= 4096usize && m_rows <= 1280usize && n_edges <= 16384usize && ch_llr.len() >= n_bits && post_llr.len() >= 4096usize && hard_out.len() >= n_bits && row_off.len() >= (m_rows + 1usize) && col_idx.len() >= 16384usize && c2v.len() >= 16384usize {
    ldpc_decode_lnms(ch_llr, n_bits, m_rows, n_edges, row_off, col_idx,
      max_iter, alpha, false, post_llr, c2v, hard_out, syn_tr, dec_st, q_tmp, q_sgn)
  }

  if (k_bytes * 8usize) <= hard_out.len() && k_bytes <= rx_bytes.len() {
    bits_to_bytes(hard_out, k_bytes, rx_bytes)
  }

  let mut rs_fixed: u64 = 0u64
  if use_rs {
    if (frame_idx & 7usize) == 0usize && dec_st[1usize] == 0usize {
      let p0: usize = (frame_idx * 13usize) % k_bytes
      let p1: usize = (p0 + 1usize) % k_bytes
      if p0 < rx_bytes.len() && p1 < rx_bytes.len() {
        let _x0: usize = wr_u8(rx_bytes, p0, rd_u8(rx_bytes, p0) ^ 165u8)
        let _x1: usize = wr_u8(rx_bytes, p1, rd_u8(rx_bytes, p1) ^ 90u8)
      }
    }
    if k_bytes >= 3usize && k_bytes <= 255usize && rs_nsym < k_bytes && rx_bytes.len() >= k_bytes {
      let rc_rs: i32 = rs_decode(rx_bytes, k_bytes, rs_nsym, gf_exp, gf_log)
      if rc_rs > 0i32 { rs_fixed = rc_rs as u64 }
    }
  }

  let mut bit_errs: u64 = 0u64
  for i in 0usize..rs_k {
    if i < rx_bytes.len() && i < payload.len() {
      let mut diff: u8 = rd_u8(rx_bytes, i) ^ rd_u8(payload, i)
      while diff != 0u8 {
        bit_errs = bit_errs + ((diff & 1u8) as u64)
        diff = diff >> 1u8
      }
    }
  }
  out_m[0usize] = bit_errs
  out_m[1usize] = if bit_errs > 0u64 { 1u64 } else { 0u64 }
  out_m[2usize] = dec_st[0usize] as u64
  out_m[3usize] = rs_fixed
  out_m[4usize] = if dec_st[1usize] > 0usize { 1u64 } else { 0u64 }

  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, bit_errs)
  h = fnv1a_u64(h, dec_st[0usize] as u64)
  h = fnv1a_u64(h, dec_st[1usize] as u64)
  h = fnv1a_u64(h, rs_fixed)
  for i in 0usize..rs_k {
    if i < rx_bytes.len() {
      h = h ^ (rd_u8(rx_bytes, i) as u64)
      h = wrapping_mul(h, FNV_PRIME)
    }
  }
  h
}

#tile(60)
fn bench_ldpc_par(
  n_frames: usize, n_chunks: usize, bg: &[i32], z: usize, mb: usize, snr_base: f64, max_iter: usize, alpha: f64,
  row_off: &[usize], col_idx: &[u16], n_edges: usize,
  gf_exp: &[u8], gf_log: &[u8], rs_gen: &[u8],
  s_dig: &mut [u64], s_berr: &mut [u64], s_ferr: &mut [u64],
  s_iter: &mut [u64], s_rsf: &mut [u64]
) -> ()
  requires bg.len() >= 200usize
  requires z >= Z_MIN && z <= Z_MAX && mb >= 4usize && mb <= MB_MAX && n_edges <= E_MAX
  requires n_chunks >= 1usize && n_chunks <= 60usize
  requires row_off.len() >= mb * z + 1usize && col_idx.len() >= E_MAX
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && rs_gen.len() >= 17usize
  requires s_dig.len() >= 60usize
  requires s_berr.len() >= 60usize
  requires s_ferr.len() >= 60usize
  requires s_iter.len() >= 60usize
  requires s_rsf.len() >= 60usize
{
  let n_bits_cap: usize = (KB + mb) * z
  let per: usize = (n_frames + n_chunks - 1usize) / n_chunks
  par for ch in 0usize..60usize {
    if ch < n_chunks {
      let f0: usize = ch * per
      let f1_raw: usize = f0 + per
      let f1: usize = if f1_raw < n_frames { f1_raw } else { n_frames }
      region lr {
        let mut payload = alloc<u8>(256usize) in lr
        let mut rs_cw = alloc<u8>(256usize) in lr
        let mut info_bits = alloc<u8>(n_bits_cap) in lr
        let mut tx_cw = alloc<u8>(n_bits_cap) in lr
        let mut ch_llr = alloc<f64>(n_bits_cap) in lr
        let mut post_llr = alloc<f64>(N_MAX) in lr
        let mut c2v = alloc<f64>(E_MAX) in lr
        let mut hard_out = alloc<u8>(n_bits_cap) in lr
        let mut syn_tr = alloc<usize>(64usize) in lr
        let mut dec_st = alloc<usize>(2usize) in lr
        let mut rx_bytes = alloc<u8>(256usize) in lr
        let mut q_tmp = alloc<f64>(32usize) in lr
        let mut q_sgn = alloc<u32>(32usize) in lr
        let mut rng = alloc<u64>(1usize) in lr
        let mut om = alloc<u64>(5usize) in lr
        let mut ch_dig: u64 = 0u64
        let mut ch_be: u64 = 0u64; let mut ch_fe: u64 = 0u64
        let mut ch_it: u64 = 0u64; let mut ch_rs: u64 = 0u64
        let mut f: usize = f0
        while f < f1 {
          if info_bits.len() >= ((KB + mb) * z) && tx_cw.len() >= ((KB + mb) * z) && hard_out.len() >= ((KB + mb) * z) && ch_llr.len() >= ((KB + mb) * z) {
            let h: u64 = run_fec_frame_ws(f, bg, z, mb, snr_base, max_iter, alpha,
              row_off, col_idx, n_edges, gf_exp, gf_log, rs_gen,
              payload, rs_cw, info_bits, tx_cw, ch_llr, post_llr, c2v, hard_out,
              syn_tr, dec_st, rx_bytes, q_tmp, q_sgn, rng, om)
            ch_dig = wrapping_add(ch_dig, fnv1a_u64(FNV_OFFSET ^ wrapping_mul(f as u64, 11400714819323198485u64), h))
            ch_be = ch_be + om[0usize]; ch_fe = ch_fe + om[1usize]
            ch_it = ch_it + om[2usize]; ch_rs = ch_rs + om[3usize]
          }
          f = f + 1usize
        }
        s_dig[ch] = ch_dig
        s_berr[ch] = ch_be; s_ferr[ch] = ch_fe; s_iter[ch] = ch_it; s_rsf[ch] = ch_rs
      }
    }
  }
}

// ============================================================================
// 8. Subcommands: selftest, rs-test, verify-matrix, encode, decode, sweep, bench, render-png
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut bg = alloc<i32>(200usize) in sr
    bg_init_table(bg)
    let mut gf_exp = alloc<u8>(512usize) in sr
    let mut gf_log = alloc<u8>(256usize) in sr
    gf_init(gf_exp, gf_log)
    let mut gen32 = alloc<u8>(33usize) in sr
    rs_build_gen(32usize, gf_exp, gf_log, gen32)
    let mut gen16 = alloc<u8>(17usize) in sr
    rs_build_gen(16usize, gf_exp, gf_log, gen16)

    let mut row_off = alloc<usize>(M_MAX + 1usize) in sr
    let mut col_idx = alloc<u16>(E_MAX) in sr
    let mut pass: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET

    // T1: GF(256) multiplicative inverse & exp/log identity
    let mut gf_ok: bool = true
    for a in 1usize..256usize {
      let inv: u8 = gf_div(1u8, a as u8, gf_exp, gf_log)
      if gf_mul(a as u8, inv, gf_exp, gf_log) != 1u8 { gf_ok = false }
    }
    if gf_ok { pass = pass + 1u64; dig = fnv1a_u64(dig, 101u64) }

    // T2: RS(255,223) systematic encode + zero syndrome + 16-byte burst recovery
    let mut msg223 = alloc<u8>(223usize) in sr
    let mut cw255 = alloc<u8>(255usize) in sr
    let mut cw255_rx = alloc<u8>(255usize) in sr
    let mut syn32 = alloc<u8>(32usize) in sr
    for i in 0usize..223usize { msg223[i] = ((i * 37usize + 11usize) & 255usize) as u8 }
    rs_encode(msg223, 223usize, 32usize, gen32, gf_exp, gf_log, cw255)
    let s0_255: bool = rs_syndromes(cw255, 255usize, 32usize, gf_exp, gf_log, syn32)
    for i in 0usize..255usize { cw255_rx[i] = cw255[i] }
    for b in 0usize..16usize { cw255_rx[40usize + b] = cw255_rx[40usize + b] ^ ((b * 13usize + 7usize) as u8) }
    let rc255: i32 = rs_decode(cw255_rx, 255usize, 32usize, gf_exp, gf_log)
    let mut eq255: bool = !s0_255 && rc255 == 16i32
    for i in 0usize..255usize { if cw255_rx[i] != cw255[i] { eq255 = false } }
    if eq255 { pass = pass + 1u64; dig = fnv1a_u64(dig, fnv1a_bytes(cw255, 255usize)) }

    // T3: RS(255,223) fail-closed on 17 > t=16 burst errors
    for i in 0usize..255usize { cw255_rx[i] = cw255[i] }
    for b in 0usize..17usize { cw255_rx[10usize + b] = cw255_rx[10usize + b] ^ ((b * 19usize + 3usize) as u8) }
    let rc_fail: i32 = rs_decode(cw255_rx, 255usize, 32usize, gf_exp, gf_log)
    if rc_fail == ERR_UNCORRECTABLE { pass = pass + 1u64; dig = fnv1a_u64(dig, 303u64) }

    // T4: Shortened RS(80,64) encode + 8-byte burst recovery
    let mut msg64 = alloc<u8>(64usize) in sr
    let mut cw80 = alloc<u8>(80usize) in sr
    let mut cw80_rx = alloc<u8>(80usize) in sr
    for i in 0usize..64usize { msg64[i] = ((i * 53usize + 29usize) & 255usize) as u8 }
    rs_encode(msg64, 64usize, 16usize, gen16, gf_exp, gf_log, cw80)
    for i in 0usize..80usize { cw80_rx[i] = cw80[i] }
    for b in 0usize..8usize { cw80_rx[20usize + b] = cw80_rx[20usize + b] ^ ((b * 23usize + 5usize) as u8) }
    let rc80: i32 = rs_decode(cw80_rx, 80usize, 16usize, gf_exp, gf_log)
    let mut eq80: bool = rc80 == 8i32
    for i in 0usize..80usize { if cw80_rx[i] != cw80[i] { eq80 = false } }
    if eq80 { pass = pass + 1u64; dig = fnv1a_u64(dig, fnv1a_bytes(cw80, 80usize)) }

    // T5: QC-LDPC systematic encode + exact syndrome H*c^T=0 across Z={32,52,64} & Mb={4,6,8,10}
    let mut ldpc_syn_ok: bool = true
    let zs = [32usize, 52usize, 64usize]
    let mbs = [4usize, 6usize, 8usize, 10usize]
    let mut info = alloc<u8>(N_MAX) in sr
    let mut lcw = alloc<u8>(N_MAX) in sr
    for zi in 0usize..3usize {
      let z: usize = zs[zi]
      for mi in 0usize..4usize {
        let mb: usize = mbs[mi]
        if z < Z_MIN || z > Z_MAX || mb < 4usize || mb > MB_MAX || row_off.len() < ((mb * z) + 1usize) || info.len() < (KB * z) || lcw.len() < ((KB + mb) * z) || (mb * z) > M_MAX {
          return 1i32
        }
        let _ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
        for i in 0usize..(KB * z) { info[i] = (((i * 7usize + zi * 3usize + mi) >> 1usize) & 1usize) as u8 }
        ldpc_encode_sys(bg, info, z, mb, lcw)
        if ldpc_syndrome_bits(lcw, mb * z, row_off, col_idx) != 0usize { ldpc_syn_ok = false }
        dig = fnv1a_u64(dig, fnv1a_bytes(lcw, (KB + mb) * z))
      }
    }
    if ldpc_syn_ok { pass = pass + 1u64 }

    // T6: Base-graph girth >= 6 check (zero 4-cycles at Z=64)
    let mut cyc4: usize = 0usize
    for r1 in 0usize..10usize {
      for r2 in (r1 + 1usize)..10usize {
        for c1 in 0usize..20usize {
          let h11: i32 = bg_shift_z(bg, r1, c1, 64usize)
          let h21: i32 = bg_shift_z(bg, r2, c1, 64usize)
          if h11 < 0i32 || h21 < 0i32 { continue }
          for c2 in (c1 + 1usize)..20usize {
            let h12: i32 = bg_shift_z(bg, r1, c2, 64usize)
            let h22: i32 = bg_shift_z(bg, r2, c2, 64usize)
            if h12 < 0i32 || h22 < 0i32 { continue }
            let diff: i32 = (h11 - h21 + h22 - h12) % 64i32
            if diff == 0i32 { cyc4 = cyc4 + 1usize }
          }
        }
      }
    }
    if cyc4 == 0usize { pass = pass + 1u64; dig = fnv1a_u64(dig, 606u64) }

    // T7: LNMS BP early-exit at iter 0 on clean channel + full recovery at Eb/N0 = 3.0 dB
    let z64: usize = 64usize
    let mb10: usize = 10usize
    if z64 < Z_MIN || z64 > Z_MAX || mb10 < 4usize || mb10 > MB_MAX { return 1i32 }
    let ne64: usize = ldpc_build_csr(bg, z64, mb10, row_off, col_idx)
    if ne64 > 16384usize || ne64 > E_MAX { return 1i32 }
    bytes_to_bits(cw80, 80usize, info)
    ldpc_encode_sys(bg, info, z64, mb10, lcw)
    let mut ch_llr = alloc<f64>(N_MAX) in sr
    let mut post_llr = alloc<f64>(N_MAX) in sr
    let mut c2v = alloc<f64>(E_MAX) in sr
    let mut hard = alloc<u8>(N_MAX) in sr
    let mut syn_tr = alloc<usize>(64usize) in sr
    let mut dec_st = alloc<usize>(2usize) in sr
    let mut q_tmp = alloc<f64>(32usize) in sr
    let mut q_sgn = alloc<u32>(32usize) in sr
    for v in 0usize..1280usize { ch_llr[v] = if lcw[v] == 0u8 { 8.0f64 } else { -8.0f64 } }
    if c2v.len() < 16384usize { return 1i32 }
    ldpc_decode_lnms(ch_llr, 1280usize, 640usize, ne64, row_off, col_idx, 20usize, 0.75f64, false,
      post_llr, c2v, hard, syn_tr, dec_st, q_tmp, q_sgn)
    if dec_st[0usize] == 0usize && dec_st[1usize] == 0usize {
      pass = pass + 1u64; dig = fnv1a_u64(dig, 707u64)
    }

    // T8: LNMS BP noisy AWGN recovery at Eb/N0 = 2.8 dB
    let mut rng = alloc<u64>(1usize) in sr
    rng[0usize] = 424242u64
    awgn_bpsk_llr(lcw, 1280usize, 0.5f64, 2.8f64, rng, ch_llr)
    ldpc_decode_lnms(ch_llr, 1280usize, 640usize, ne64, row_off, col_idx, 20usize, 0.75f64, false,
      post_llr, c2v, hard, syn_tr, dec_st, q_tmp, q_sgn)
    let mut be8: usize = 0usize
    for v in 0usize..640usize { if hard[v] != info[v] { be8 = be8 + 1usize } }
    let bp_iters8: usize = dec_st[0usize]
    if dec_st[1usize] == 0usize && be8 == 0usize && bp_iters8 > 0usize {
      pass = pass + 1u64; dig = fnv1a_u64(dig, bp_iters8 as u64)
    }

    // T9: Concatenated RS(80,64) + QC-LDPC(1280,640) end-to-end frame test
    let mut om = alloc<u64>(5usize) in sr
    let mut pay_ws = alloc<u8>(256usize) in sr
    let mut rscw_ws = alloc<u8>(256usize) in sr
    let mut rx_ws = alloc<u8>(256usize) in sr
    let fh: u64 = run_fec_frame_ws(0usize, bg, z64, mb10, 2.6f64, 20usize, 0.75f64,
      row_off, col_idx, ne64, gf_exp, gf_log, gen16,
      pay_ws, rscw_ws, info, lcw, ch_llr, post_llr, c2v, hard, syn_tr, dec_st, rx_ws, q_tmp, q_sgn, rng, om)
    if om[0usize] == 0u64 && om[3usize] == 2u64 {
      pass = pass + 1u64; dig = fnv1a_u64(dig, fh)
    }

    // T10: IEEE-754 f64 bit round-trip & NaN/Inf fail-closed check
    let mut rt_v = alloc<f64>(1usize) in sr
    let b_ok: u64 = f64_to_ieee_bits(-3.75f64)
    let ok_rt: bool = ieee_bits_to_f64(b_ok, rt_v)
    let nan_rej: bool = !ieee_bits_to_f64(9221120237041090560u64, rt_v)
    let inf_rej: bool = !ieee_bits_to_f64(9218868437227405312u64, rt_v)
    if ok_rt && abs_f64(rt_v[0usize] + 3.75f64) < 1.0e-12f64 && nan_rej && inf_rej {
      pass = pass + 1u64; dig = fnv1a_u64(dig, 1010u64)
    }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc selftest")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in sr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" passed=", ob, op); op = op + write_u64_dec(ob, op, pass)
    op = op + copy_str_to_buf("/10 girth_4cyc=", ob, op); op = op + write_u64_dec(ob, op, cyc4 as u64)
    op = op + copy_str_to_buf(" bp_iters=", ob, op); op = op + write_u64_dec(ob, op, bp_iters8 as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    if pass == 10u64 { 0i32 } else { 1i32 }
  }
}

fn run_rs_test(n_rs: usize, k_rs: usize, n_err: usize, seed: u64, color: bool) -> i32 {
  if n_rs < 4usize || n_rs > 255usize || k_rs < 1usize || k_rs >= n_rs {
    stderr_str("error: invalid RS parameters (require 1 <= k < n <= 255)\n")
    return 1i32
  }
  let nsym: usize = n_rs - k_rs
  if (nsym & 1usize) != 0usize || nsym < 2usize || nsym > 64usize {
    stderr_str("error: RS parity count (n - k) must be even in 2..64\n")
    return 1i32
  }
  if n_err > n_rs {
    stderr_str("error: error count exceeds RS codeword length\n")
    return 1i32
  }
  region rtr {
    let mut gf_exp = alloc<u8>(512usize) in rtr
    let mut gf_log = alloc<u8>(256usize) in rtr
    gf_init(gf_exp, gf_log)
    let mut gen = alloc<u8>(66usize) in rtr
    rs_build_gen(nsym, gf_exp, gf_log, gen)
    let mut msg = alloc<u8>(256usize) in rtr
    let mut cw = alloc<u8>(256usize) in rtr
    let mut rx = alloc<u8>(256usize) in rtr
    let mut rng = alloc<u64>(1usize) in rtr
    rng[0usize] = if seed == 0u64 { 12345u64 } else { seed }
    for i in 0usize..k_rs { msg[i] = (xorshift64star(rng) & 255u64) as u8 }
    if (k_rs + nsym) > 255usize || cw.len() < (k_rs + nsym) || nsym >= n_rs {
      stderr_str("error: invalid RS bounds\n")
      return 1i32
    }
    rs_encode(msg, k_rs, nsym, gen, gf_exp, gf_log, cw)
    for i in 0usize..n_rs { rx[i] = cw[i] }
    // Inject contiguous burst of n_err nonzero symbol errors
    let start: usize = (seed as usize) % (n_rs - n_err + 1usize)
    for b in 0usize..n_err {
      let mut mask: u8 = (xorshift64star(rng) & 255u64) as u8
      if mask == 0u8 { mask = 171u8 }
      rx[start + b] = rx[start + b] ^ mask
    }
    let fixed: i32 = rs_decode(rx, n_rs, nsym, gf_exp, gf_log)
    if fixed < 0i32 {
      stderr_str("error: uncorrectable RS burst errors (> t)\n")
      return 1i32
    }
    for i in 0usize..n_rs {
      if rx[i] != cw[i] {
        stderr_str("error: RS miscorrection detected\n")
        return 1i32
      }
    }
    let dig: u64 = fnv1a_bytes(rx, n_rs)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc rs-test")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in rtr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" n=", ob, op); op = op + write_u64_dec(ob, op, n_rs as u64)
    op = op + copy_str_to_buf(" k=", ob, op); op = op + write_u64_dec(ob, op, k_rs as u64)
    op = op + copy_str_to_buf(" t=", ob, op); op = op + write_u64_dec(ob, op, (nsym / 2usize) as u64)
    op = op + copy_str_to_buf(" injected=", ob, op); op = op + write_u64_dec(ob, op, n_err as u64)
    op = op + copy_str_to_buf(" fixed=", ob, op); op = op + write_u64_dec(ob, op, fixed as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn run_verify_matrix(path: &[u8], plen: usize, color: bool) -> i32 {
  region vmr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in vmr
    let mut flen = alloc<usize>(1usize) in vmr
    if read_file_all_bytes(path, plen, fbuf, flen) != OK {
      stderr_str("error: failed to read parity matrix file\n")
      return 1i32
    }
    let len: usize = flen[0usize]
    if len == 0usize || len > fbuf.len() || has_nul_byte(fbuf, len) {
      stderr_str("error: empty or NUL-containing parity matrix file\n")
      return 1i32
    }
    let mut vals = alloc<i64>(2048usize) in vmr
    let mut nv: usize = 0usize
    let mut iv = alloc<i64>(1usize) in vmr
    let mut p: usize = 0usize
    while p < len && p < fbuf.len() {
      while p < len && p < fbuf.len() && is_ws(fbuf[p]) { p = p + 1usize }
      if p >= len || p >= fbuf.len() { break }
      if fbuf[p] == 35u8 {
        while p < len && p < fbuf.len() && fbuf[p] != 10u8 { p = p + 1usize }
        continue
      }
      let s: usize = p
      while p < len && p < fbuf.len() && !is_ws(fbuf[p]) { p = p + 1usize }
      if !parse_i64_slice(fbuf, s, p, iv) {
        stderr_str("error: malformed integer in parity matrix\n")
        return 1i32
      }
      if nv >= 2048usize {
        stderr_str("error: parity matrix exceeds maximum entries\n")
        return 1i32
      }
      vals[nv] = iv[0usize]
      nv = nv + 1usize
    }
    if nv < 3usize {
      stderr_str("error: truncated parity matrix header\n")
      return 1i32
    }
    let mb: i64 = vals[0usize]
    let nb: i64 = vals[1usize]
    let z: i64 = vals[2usize]
    if mb < 2i64 || mb > 32i64 || nb <= mb || nb > 64i64 || z < 2i64 || z > 256i64 {
      stderr_str("error: invalid parity matrix dimensions or lifting Z\n")
      return 1i32
    }
    let need: usize = 3usize + (mb as usize) * (nb as usize)
    if nv != need {
      stderr_str("error: parity matrix entry count does not match Mb*Nb\n")
      return 1i32
    }
    let mbu: usize = mb as usize
    let nbu: usize = nb as usize
    let mut nnz: usize = 0usize
    for r in 0usize..mbu {
      let mut rw: usize = 0usize
      for c in 0usize..nbu {
        let vi: usize = 3usize + r * nbu + c
        if vi >= vals.len() { return 1i32 }
        let v: i64 = vals[vi]
        if v < -1i64 || v >= z {
          stderr_str("error: parity matrix circulant shift out of range [-1, Z-1]\n")
          return 1i32
        }
        if v >= 0i64 { rw = rw + 1usize; nnz = nnz + 1usize }
      }
      if rw == 0usize {
        stderr_str("error: parity matrix has all-zero check row\n")
        return 1i32
      }
    }
    let mut cyc4: usize = 0usize
    for r1 in 0usize..mbu {
      for r2 in (r1 + 1usize)..mbu {
        for c1 in 0usize..nbu {
          let i11: usize = 3usize + r1 * nbu + c1
          let i21: usize = 3usize + r2 * nbu + c1
          if i11 >= vals.len() || i21 >= vals.len() { return 1i32 }
          let h11: i64 = vals[i11]
          let h21: i64 = vals[i21]
          if h11 < 0i64 || h21 < 0i64 { continue }
          for c2 in (c1 + 1usize)..nbu {
            let i12: usize = 3usize + r1 * nbu + c2
            let i22: usize = 3usize + r2 * nbu + c2
            if i12 >= vals.len() || i22 >= vals.len() { return 1i32 }
            let h12: i64 = vals[i12]
            let h22: i64 = vals[i22]
            if h12 < 0i64 || h22 < 0i64 { continue }
            if ((h11 - h21 + h22 - h12) % z) == 0i64 { cyc4 = cyc4 + 1usize }
          }
        }
      }
    }
    let mut dig: u64 = FNV_OFFSET
    for i in 0usize..nv { dig = fnv1a_u64(dig, vals[i] as u64) }
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc verify-matrix")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in vmr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" mb=", ob, op); op = op + write_u64_dec(ob, op, mbu as u64)
    op = op + copy_str_to_buf(" nb=", ob, op); op = op + write_u64_dec(ob, op, nbu as u64)
    op = op + copy_str_to_buf(" z=", ob, op); op = op + write_u64_dec(ob, op, z as u64)
    op = op + copy_str_to_buf(" nnz=", ob, op); op = op + write_u64_dec(ob, op, nnz as u64)
    op = op + copy_str_to_buf(" cycles4=", ob, op); op = op + write_u64_dec(ob, op, cyc4 as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn run_encode(in_p: &[u8], in_l: usize, out_p: &[u8], out_l: usize, z: usize, mb: usize, use_rs: bool, snr_out: f64, emit_llr: bool, seed: u64, color: bool) -> i32 {
  if !validate_ldpc_params(z, mb) {
    stderr_str("error: invalid LDPC lifting Z or base rows Mb\n")
    return 1i32
  }
  if emit_llr && (!is_finite_f64(snr_out) || snr_out < -10.0f64 || snr_out > 40.0f64) {
    stderr_str("error: invalid SNR for LLR emission\n")
    return 1i32
  }
  let k_bits: usize = KB * z
  let n_bits: usize = (KB + mb) * z
  let k_bytes: usize = k_bits / 8usize
  let rs_nsym: usize = if use_rs { 16usize } else { 0usize }
  if use_rs && (k_bytes < 20usize || k_bytes > 255usize) {
    stderr_str("error: RS outer code requires 20 <= K/8 <= 255\n")
    return 1i32
  }
  let max_pay: usize = k_bytes - rs_nsym

  region er {
    let mut ibuf = alloc<u8>(4096usize) in er
    let mut ilen = alloc<usize>(1usize) in er
    if read_file_all_bytes(in_p, in_l, ibuf, ilen) != OK {
      stderr_str("error: failed to read input payload file\n")
      return 1i32
    }
    let pay_len: usize = ilen[0usize]
    if pay_len == 0usize || pay_len > max_pay {
      stderr_str("error: payload size must be in 1..max_payload bytes\n")
      return 1i32
    }

    let mut pay_pad = alloc<u8>(256usize) in er
    let mut rs_cw = alloc<u8>(256usize) in er
    for i in 0usize..256usize { pay_pad[i] = 0u8; rs_cw[i] = 0u8 }
    if pay_len > ibuf.len() || pay_len > pay_pad.len() { return 1i32 }
    for i in 0usize..pay_len { pay_pad[i] = ibuf[i] }

    if use_rs {
      let mut gf_exp = alloc<u8>(512usize) in er
      let mut gf_log = alloc<u8>(256usize) in er
      let mut gen = alloc<u8>(17usize) in er
      gf_init(gf_exp, gf_log)
      rs_build_gen(16usize, gf_exp, gf_log, gen)
      if max_pay < 1usize || (max_pay + 16usize) > 255usize || pay_pad.len() < max_pay || rs_cw.len() < (max_pay + 16usize) {
        return 1i32
      }
      rs_encode(pay_pad, max_pay, 16usize, gen, gf_exp, gf_log, rs_cw)
    } else {
      if k_bytes > pay_pad.len() || k_bytes > rs_cw.len() { return 1i32 }
      for i in 0usize..k_bytes { rs_cw[i] = pay_pad[i] }
    }

    let mut bg = alloc<i32>(200usize) in er
    bg_init_table(bg)
    let mut info_bits = alloc<u8>(N_MAX) in er
    let mut tx_cw = alloc<u8>(N_MAX) in er
    let mut row_off = alloc<usize>(M_MAX + 1usize) in er
    let mut col_idx = alloc<u16>(E_MAX) in er
    if z < Z_MIN || z > Z_MAX || mb < 4usize || mb > MB_MAX || row_off.len() < ((mb * z) + 1usize) {
      return 1i32
    }
    let _ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
    if (k_bytes * 8usize) > info_bits.len() || k_bytes > rs_cw.len() || info_bits.len() < (KB * z) || tx_cw.len() < ((KB + mb) * z) || (mb * z) > M_MAX {
      return 1i32
    }
    bytes_to_bits(rs_cw, k_bytes, info_bits)
    ldpc_encode_sys(bg, info_bits, z, mb, tx_cw)
    let syn: usize = ldpc_syndrome_bits(tx_cw, mb * z, row_off, col_idx)
    if syn != 0usize {
      stderr_str("error: encoder syndrome verification failed\n")
      return 1i32
    }

    let out_cap: usize = 16usize + n_bits * 8usize
    let mut obuf = alloc<u8>(out_cap) in er
    if obuf.len() < 16usize { return 1i32 }
    let _o0: usize = wr_u8(obuf, 0usize, 80u8); let _o1: usize = wr_u8(obuf, 1usize, 76u8) // 'P','L'
    if emit_llr {
      let _o2: usize = wr_u8(obuf, 2usize, 76u8); let _o3: usize = wr_u8(obuf, 3usize, 82u8) // 'L','R'
    } else {
      let _o2: usize = wr_u8(obuf, 2usize, 68u8); let _o3: usize = wr_u8(obuf, 3usize, 80u8) // 'D','P'
    }
    let _o4: usize = wr_u8(obuf, 4usize, 1u8)
    let _o5: usize = wr_u8(obuf, 5usize, if use_rs { 1u8 } else { 0u8 })
    write_le_u16(obuf, 6usize, z as u16)
    let _o8: usize = wr_u8(obuf, 8usize, mb as u8)
    let _o9: usize = wr_u8(obuf, 9usize, rs_nsym as u8)
    write_le_u16(obuf, 10usize, pay_len as u16)
    write_le_u16(obuf, 12usize, n_bits as u16)
    write_le_u16(obuf, 14usize, 0u16)

    let mut out_len: usize = 16usize
    if emit_llr {
      let mut llrs = alloc<f64>(N_MAX) in er
      let mut rng = alloc<u64>(1usize) in er
      rng[0usize] = if seed == 0u64 { 7777u64 } else { seed }
      if n_bits > N_MAX || tx_cw.len() < n_bits || llrs.len() < n_bits {
        return 1i32
      }
      awgn_bpsk_llr(tx_cw, n_bits, (k_bits as f64) / (n_bits as f64), snr_out, rng, llrs)
      for i in 0usize..n_bits {
        let qv: f64 = (round_i64_f64(llrs[i] * 65536.0f64) as f64) / 65536.0f64
        write_le_u64(obuf, 16usize + i * 8usize, f64_to_ieee_bits(qv))
      }
      out_len = 16usize + n_bits * 8usize
    } else {
      let n_bytes: usize = (n_bits + 7usize) / 8usize
      let mut packed = alloc<u8>(512usize) in er
      if (n_bytes * 8usize) > tx_cw.len() || n_bytes > packed.len() || 16usize + n_bytes > obuf.len() {
        return 1i32
      }
      bits_to_bytes(tx_cw, n_bytes, packed)
      for i in 0usize..n_bytes {
        let oi: usize = 16usize + i
        if oi >= obuf.len() { return 1i32 }
        let _w0: usize = wr_u8(obuf, oi, packed[i])
      }
      out_len = 16usize + n_bytes
    }

    if write_file_all_bytes(out_p, out_l, obuf, out_len) != OK {
      stderr_str("error: failed to write encoded output file\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(obuf, out_len)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc encode")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in er
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" z=", ob, op); op = op + write_u64_dec(ob, op, z as u64)
    op = op + copy_str_to_buf(" mb=", ob, op); op = op + write_u64_dec(ob, op, mb as u64)
    op = op + copy_str_to_buf(" k_bits=", ob, op); op = op + write_u64_dec(ob, op, k_bits as u64)
    op = op + copy_str_to_buf(" n_bits=", ob, op); op = op + write_u64_dec(ob, op, n_bits as u64)
    op = op + copy_str_to_buf(" syndrome=", ob, op); op = op + write_u64_dec(ob, op, syn as u64)
    op = op + copy_str_to_buf(" bytes=", ob, op); op = op + write_u64_dec(ob, op, out_len as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn run_decode(in_p: &[u8], in_l: usize, out_p: &[u8], out_l: usize, max_iter: usize, alpha: f64, color: bool) -> i32 {
  if max_iter < 1usize || max_iter > 63usize || !is_finite_f64(alpha) || alpha <= 0.0f64 || alpha > 1.5f64 {
    stderr_str("error: invalid decode parameters (--iters or --alpha)\n")
    return 1i32
  }
  region dr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in dr
    let mut flen = alloc<usize>(1usize) in dr
    if read_file_all_bytes(in_p, in_l, fbuf, flen) != OK {
      stderr_str("error: failed to read codeword/LLR file\n")
      return 1i32
    }
    let len: usize = flen[0usize]
    if len < 16usize {
      stderr_str("error: truncated codeword/LLR file\n")
      return 1i32
    }
    let is_cw: bool = fbuf[0usize] == 80u8 && fbuf[1usize] == 76u8 && fbuf[2usize] == 68u8 && fbuf[3usize] == 80u8
    let is_llr: bool = fbuf[0usize] == 80u8 && fbuf[1usize] == 76u8 && fbuf[2usize] == 76u8 && fbuf[3usize] == 82u8
    if (!is_cw && !is_llr) || fbuf[4usize] != 1u8 {
      stderr_str("error: invalid codeword/LLR file magic or version\n")
      return 1i32
    }
    let use_rs: bool = (fbuf[5usize] & 1u8) != 0u8
    let z: usize = read_le_u16(fbuf, 6usize) as usize
    let mb: usize = fbuf[8usize] as usize
    let rs_nsym: usize = fbuf[9usize] as usize
    let pay_len: usize = read_le_u16(fbuf, 10usize) as usize
    let n_bits: usize = read_le_u16(fbuf, 12usize) as usize
    if !validate_ldpc_params(z, mb) || n_bits != (KB + mb) * z {
      stderr_str("error: invalid LDPC header parameters in file\n")
      return 1i32
    }
    let k_bytes: usize = (KB * z) / 8usize
    if (use_rs && rs_nsym != 16usize) || (!use_rs && rs_nsym != 0usize) || pay_len == 0usize || pay_len + rs_nsym > k_bytes {
      stderr_str("error: invalid RS/payload header parameters in file\n")
      return 1i32
    }

    let mut ch_llr = alloc<f64>(N_MAX) in dr
    if is_llr {
      if len != 16usize + n_bits * 8usize {
        stderr_str("error: truncated or oversized LLR payload\n")
        return 1i32
      }
      let mut fv = alloc<f64>(1usize) in dr
      for i in 0usize..n_bits {
        let bits: u64 = read_le_u64(fbuf, 16usize + i * 8usize)
        if !ieee_bits_to_f64(bits, fv) {
          stderr_str("error: NaN or Inf LLR detected\n")
          return 1i32
        }
        ch_llr[i] = fv[0usize]
      }
    } else {
      let n_bytes: usize = (n_bits + 7usize) / 8usize
      if len != 16usize + n_bytes {
        stderr_str("error: truncated or oversized codeword payload\n")
        return 1i32
      }
      for i in 0usize..n_bits {
        let bi: usize = 16usize + (i / 8usize)
        if bi >= fbuf.len() || i >= ch_llr.len() { return 1i32 }
        let b: u8 = (rd_u8(fbuf, bi) >> ((i & 7usize) as u8)) & 1u8
        ch_llr[i] = if b == 0u8 { 8.0f64 } else { -8.0f64 }
      }
    }

    let mut bg = alloc<i32>(200usize) in dr
    bg_init_table(bg)
    let mut row_off = alloc<usize>(M_MAX + 1usize) in dr
    let mut col_idx = alloc<u16>(E_MAX) in dr
    if z < Z_MIN || z > Z_MAX || mb < 4usize || mb > MB_MAX || row_off.len() < ((mb * z) + 1usize) {
      return 1i32
    }
    let ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
    let mut post_llr = alloc<f64>(N_MAX) in dr
    let mut c2v = alloc<f64>(E_MAX) in dr
    let mut hard = alloc<u8>(N_MAX) in dr
    let mut syn_tr = alloc<usize>(64usize) in dr
    let mut dec_st = alloc<usize>(2usize) in dr
    let mut q_tmp = alloc<f64>(32usize) in dr
    let mut q_sgn = alloc<u32>(32usize) in dr
    if n_bits > 4096usize || (mb * z) > 1280usize || ne > 16384usize || ch_llr.len() < n_bits || hard.len() < n_bits {
      return 1i32
    }
    ldpc_decode_lnms(ch_llr, n_bits, mb * z, ne, row_off, col_idx,
      max_iter, alpha, false, post_llr, c2v, hard, syn_tr, dec_st, q_tmp, q_sgn)

    let mut rx_bytes = alloc<u8>(256usize) in dr
    if (k_bytes * 8usize) > hard.len() || k_bytes > rx_bytes.len() {
      return 1i32
    }
    bits_to_bytes(hard, k_bytes, rx_bytes)

    let mut rs_fixed: i32 = 0i32
    if use_rs {
      let mut gf_exp = alloc<u8>(512usize) in dr
      let mut gf_log = alloc<u8>(256usize) in dr
      gf_init(gf_exp, gf_log)
      if k_bytes < 3usize || k_bytes > 255usize || rs_nsym < 2usize || rs_nsym > 64usize || rs_nsym >= k_bytes || rx_bytes.len() < k_bytes {
        return 1i32
      }
      rs_fixed = rs_decode(rx_bytes, k_bytes, rs_nsym, gf_exp, gf_log)
      if rs_fixed < 0i32 {
        stderr_str("error: uncorrectable outer RS errors after LDPC decode\n")
        return 1i32
      }
    } else if dec_st[1usize] != 0usize {
      stderr_str("error: LDPC syndrome failed to converge\n")
      return 1i32
    }

    if write_file_all_bytes(out_p, out_l, rx_bytes, pay_len) != OK {
      stderr_str("error: failed to write decoded payload file\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(rx_bytes, pay_len)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc decode")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in dr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" bytes=", ob, op); op = op + write_u64_dec(ob, op, pay_len as u64)
    op = op + copy_str_to_buf(" iters=", ob, op); op = op + write_u64_dec(ob, op, dec_st[0usize] as u64)
    op = op + copy_str_to_buf(" syn_err=", ob, op); op = op + write_u64_dec(ob, op, dec_st[1usize] as u64)
    op = op + copy_str_to_buf(" rs_fixed=", ob, op); op = op + write_u64_dec(ob, op, rs_fixed as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// Shared 1c/15c batch evaluator for both `sweep` and `bench`
// out_agg[0]=digest, [1]=sum_be, [2]=sum_fe, [3]=sum_it, [4]=sum_rs, [5]=elapsed_ns
fn eval_fec_batch(
  frames: usize, bg: &[i32], z: usize, mb: usize, snr: f64, max_iter: usize, alpha: f64, jobs: usize,
  row_off: &[usize], col_idx: &[u16], ne: usize,
  gf_exp: &[u8], gf_log: &[u8], rs_gen: &[u8],
  out_agg: &mut [u64]
) -> ()
  requires bg.len() >= 200usize
  requires z >= Z_MIN && z <= Z_MAX && mb >= 4usize && mb <= MB_MAX && ne <= E_MAX
  requires row_off.len() >= mb * z + 1usize && col_idx.len() >= E_MAX
  requires gf_exp.len() >= 512usize && gf_log.len() >= 256usize && rs_gen.len() >= 17usize
  requires out_agg.len() >= 6usize
{
  region er {
    let mut digest: u64 = 0u64
    let mut sum_be: u64 = 0u64; let mut sum_fe: u64 = 0u64
    let mut sum_it: u64 = 0u64; let mut sum_rs: u64 = 0u64

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut payload = alloc<u8>(256usize) in er
      let mut rs_cw = alloc<u8>(256usize) in er
      let mut info_bits = alloc<u8>(N_MAX) in er
      let mut tx_cw = alloc<u8>(N_MAX) in er
      let mut ch_llr = alloc<f64>(N_MAX) in er
      let mut post_llr = alloc<f64>(N_MAX) in er
      let mut c2v = alloc<f64>(E_MAX) in er
      let mut hard_out = alloc<u8>(N_MAX) in er
      let mut syn_tr = alloc<usize>(64usize) in er
      let mut dec_st = alloc<usize>(2usize) in er
      let mut rx_bytes = alloc<u8>(256usize) in er
      let mut q_tmp = alloc<f64>(32usize) in er
      let mut q_sgn = alloc<u32>(32usize) in er
      let mut rng = alloc<u64>(1usize) in er
      let mut om = alloc<u64>(5usize) in er
      for f in 0usize..frames {
        if info_bits.len() >= ((KB + mb) * z) && tx_cw.len() >= ((KB + mb) * z) && hard_out.len() >= ((KB + mb) * z) && ch_llr.len() >= ((KB + mb) * z) {
          let h: u64 = run_fec_frame_ws(f, bg, z, mb, snr, max_iter, alpha,
            row_off, col_idx, ne, gf_exp, gf_log, rs_gen,
            payload, rs_cw, info_bits, tx_cw, ch_llr, post_llr, c2v, hard_out,
            syn_tr, dec_st, rx_bytes, q_tmp, q_sgn, rng, om)
          digest = wrapping_add(digest, fnv1a_u64(FNV_OFFSET ^ wrapping_mul(f as u64, 11400714819323198485u64), h))
          sum_be = sum_be + om[0usize]; sum_fe = sum_fe + om[1usize]
          sum_it = sum_it + om[2usize]; sum_rs = sum_rs + om[3usize]
        }
      }
    } else {
      let n_chunks: usize = if frames < 60usize { frames } else { 60usize }
      let mut s_dig = alloc<u64>(60usize) in er
      let mut s_berr = alloc<u64>(60usize) in er
      let mut s_ferr = alloc<u64>(60usize) in er
      let mut s_iter = alloc<u64>(60usize) in er
      let mut s_rsf = alloc<u64>(60usize) in er
      if n_chunks >= 1usize && n_chunks <= 60usize {
        bench_ldpc_par(frames, n_chunks, bg, z, mb, snr, max_iter, alpha,
          row_off, col_idx, ne, gf_exp, gf_log, rs_gen,
          s_dig, s_berr, s_ferr, s_iter, s_rsf)
      }
      if n_chunks > s_dig.len() || n_chunks > s_berr.len() || n_chunks > s_ferr.len() || n_chunks > s_iter.len() || n_chunks > s_rsf.len() {
        return
      }
      for ch in 0usize..n_chunks {
        digest = wrapping_add(digest, s_dig[ch])
        sum_be = sum_be + s_berr[ch]; sum_fe = sum_fe + s_ferr[ch]
        sum_it = sum_it + s_iter[ch]; sum_rs = sum_rs + s_rsf[ch]
      }
    }
    let t1: u64 = now_ns()
    out_agg[0usize] = digest; out_agg[1usize] = sum_be; out_agg[2usize] = sum_fe
    out_agg[3usize] = sum_it; out_agg[4usize] = sum_rs; out_agg[5usize] = t1 - t0
  }
}

fn run_sweep(z: usize, mb: usize, frames: usize, snr_start: f64, snr_end: f64, snr_step: f64, max_iter: usize, alpha: f64, jobs: usize, color: bool) -> i32 {
  if !validate_ldpc_params(z, mb) || frames < 1usize || frames > 4096usize || max_iter < 1usize || max_iter > 63usize || jobs < 1usize || jobs > 64usize {
    stderr_str("error: invalid sweep parameters\n")
    return 1i32
  }
  if !is_finite_f64(snr_start) || !is_finite_f64(snr_end) || !is_finite_f64(snr_step) || !is_finite_f64(alpha) || snr_step <= 0.0f64 || snr_end < snr_start || alpha <= 0.0f64 || alpha > 1.5f64 {
    stderr_str("error: invalid SNR range or alpha\n")
    return 1i32
  }
  let n_pts: usize = (floor_f64((snr_end - snr_start) / snr_step + 1.0e-9f64) as usize) + 1usize
  if n_pts > 40usize { stderr_str("error: too many SNR sweep points (max 40)\n"); return 1i32 }
  region swr {
    let mut bg = alloc<i32>(200usize) in swr
    bg_init_table(bg)
    let mut row_off = alloc<usize>(M_MAX + 1usize) in swr
    let mut col_idx = alloc<u16>(E_MAX) in swr
    if z < Z_MIN || z > Z_MAX || mb < 4usize || mb > MB_MAX || row_off.len() < ((mb * z) + 1usize) {
      return 1i32
    }
    let ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
    if ne > E_MAX { return 1i32 }
    let mut gf_exp = alloc<u8>(512usize) in swr
    let mut gf_log = alloc<u8>(256usize) in swr
    let mut rs_gen = alloc<u8>(17usize) in swr
    gf_init(gf_exp, gf_log)
    rs_build_gen(16usize, gf_exp, gf_log, rs_gen)
    let mut agg = alloc<u64>(6usize) in swr
    let k_bytes: usize = (KB * z) / 8usize
    let pay_bits: u64 = ((if k_bytes >= 32usize { k_bytes - 16usize } else { k_bytes }) * 8usize) as u64
    let mut total_dig: u64 = FNV_OFFSET

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc sweep")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in swr
    let mut op: usize = copy_str_to_buf(" z=", ob, 0usize)
    op = op + write_u64_dec(ob, op, z as u64)
    op = op + copy_str_to_buf(" mb=", ob, op); op = op + write_u64_dec(ob, op, mb as u64)
    op = op + copy_str_to_buf(" frames=", ob, op); op = op + write_u64_dec(ob, op, frames as u64)
    op = op + copy_str_to_buf(" jobs=", ob, op); op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w0: i64 = write_stdout_bytes(&ob[0usize..op])

    for pt in 0usize..n_pts {
      let snr: f64 = snr_start + (pt as f64) * snr_step
      eval_fec_batch(frames, bg, z, mb, snr, max_iter, alpha, jobs, row_off, col_idx, ne, gf_exp, gf_log, rs_gen, agg)
      total_dig = fnv1a_u64(total_dig, agg[0usize])
      let ber: f64 = (agg[1usize] as f64) / ((frames as u64 * pay_bits) as f64)
      let fer: f64 = (agg[2usize] as f64) / (frames as f64)
      let avg_it: f64 = (agg[3usize] as f64) / (frames as f64)
      op = copy_str_to_buf("  ebn0_db=", ob, 0usize)
      op = op + write_f64_fixed(ob, op, snr, 2usize)
      op = op + copy_str_to_buf(" ber=", ob, op); op = op + write_f64_sci(ob, op, ber)
      op = op + copy_str_to_buf(" fer=", ob, op); op = op + write_f64_sci(ob, op, fer)
      op = op + copy_str_to_buf(" avg_iters=", ob, op); op = op + write_f64_fixed(ob, op, avg_it, 2usize)
      op = op + copy_str_to_buf("\n", ob, op)
      let _wp: i64 = write_stdout_bytes(&ob[0usize..op])
    }
    op = copy_str_to_buf("sweep_digest=", ob, 0usize)
    op = op + write_u64_hex16(ob, op, total_dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _wd: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn run_bench(z: usize, mb: usize, frames: usize, snr: f64, max_iter: usize, alpha: f64, jobs: usize, color: bool) -> i32 {
  if !validate_ldpc_params(z, mb) || frames < 1usize || frames > 8192usize || max_iter < 1usize || max_iter > 63usize || jobs < 1usize || jobs > 64usize {
    stderr_str("error: invalid bench parameters\n")
    return 1i32
  }
  if !is_finite_f64(snr) || snr < -10.0f64 || snr > 40.0f64 || !is_finite_f64(alpha) || alpha <= 0.0f64 || alpha > 1.5f64 {
    stderr_str("error: invalid bench SNR or alpha\n")
    return 1i32
  }
  region br {
    let mut bg = alloc<i32>(200usize) in br
    bg_init_table(bg)
    let mut row_off = alloc<usize>(M_MAX + 1usize) in br
    let mut col_idx = alloc<u16>(E_MAX) in br
    if z < Z_MIN || z > Z_MAX || mb < 4usize || mb > MB_MAX || row_off.len() < ((mb * z) + 1usize) {
      return 1i32
    }
    let ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
    if ne > E_MAX { return 1i32 }
    let mut gf_exp = alloc<u8>(512usize) in br
    let mut gf_log = alloc<u8>(256usize) in br
    let mut rs_gen = alloc<u8>(17usize) in br
    gf_init(gf_exp, gf_log)
    rs_build_gen(16usize, gf_exp, gf_log, rs_gen)
    let mut agg = alloc<u64>(6usize) in br
    eval_fec_batch(frames, bg, z, mb, snr, max_iter, alpha, jobs, row_off, col_idx, ne, gf_exp, gf_log, rs_gen, agg)

    let inner_ms: f64 = (agg[5usize] as f64) / 1000000.0f64
    let k_bits: u64 = (KB * z) as u64
    let k_bytes: usize = (KB * z) / 8usize
    let pay_bits: u64 = ((if k_bytes >= 32usize { k_bytes - 16usize } else { k_bytes }) * 8usize) as u64
    let info_mbps: f64 = if inner_ms > 0.001f64 { ((frames as u64 * k_bits) as f64) / (inner_ms * 1000.0f64) } else { 0.0f64 }
    let ber: f64 = (agg[1usize] as f64) / ((frames as u64 * pay_bits) as f64)
    let fer: f64 = (agg[2usize] as f64) / (frames as f64)
    let avg_it: f64 = (agg[3usize] as f64) / (frames as f64)

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc bench")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(512usize) in br
    let mut op: usize = copy_str_to_buf(" frames=", ob, 0usize)
    op = op + write_u64_dec(ob, op, frames as u64)
    op = op + copy_str_to_buf(" z=", ob, op); op = op + write_u64_dec(ob, op, z as u64)
    op = op + copy_str_to_buf(" mb=", ob, op); op = op + write_u64_dec(ob, op, mb as u64)
    op = op + copy_str_to_buf(" snr=", ob, op); op = op + write_f64_fixed(ob, op, snr, 2usize)
    op = op + copy_str_to_buf(" jobs=", ob, op); op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf(" ber=", ob, op); op = op + write_f64_sci(ob, op, ber)
    op = op + copy_str_to_buf(" fer=", ob, op); op = op + write_f64_sci(ob, op, fer)
    op = op + copy_str_to_buf(" avg_iters=", ob, op); op = op + write_f64_fixed(ob, op, avg_it, 2usize)
    op = op + copy_str_to_buf(" rs_fixed=", ob, op); op = op + write_u64_dec(ob, op, agg[4usize])
    op = op + copy_str_to_buf(" inner_ms=", ob, op); op = op + write_f64_fixed(ob, op, inner_ms, 3usize)
    op = op + copy_str_to_buf(" info_mbps=", ob, op); op = op + write_f64_fixed(ob, op, info_mbps, 2usize)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, agg[0usize])
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn draw_polyline_log(rgba: &mut [u8], w: usize, h: usize, px0: i64, py0: i64, pw: i64, ph: i64, vals: &[f64], n: usize, r: u8, g: u8, b: u8, thick: i64) -> () {
  if n < 2usize || n > vals.len() { return }
  let den: i64 = (n - 1usize) as i64
  for si in 0usize..(n - 1usize) {
    let x1: i64 = px0 + ((si as i64) * pw) / den
    let x2: i64 = px0 + (((si + 1usize) as i64) * pw) / den
    let y1: i64 = py0 + round_i64_f64((0.0f64 - clamp_f64(log10_f64(vals[si]), -6.0f64, 0.0f64)) * ((ph as f64) / 6.0f64))
    let y2: i64 = py0 + round_i64_f64((0.0f64 - clamp_f64(log10_f64(vals[si + 1usize]), -6.0f64, 0.0f64)) * ((ph as f64) / 6.0f64))
    draw_line(rgba, w, h, x1, y1, x2, y2, r, g, b, 245u32, thick)
  }
}

fn draw_polyline_lin(rgba: &mut [u8], w: usize, h: usize, px0: i64, py0: i64, pw: i64, ph: i64, vals: &[f64], n: usize, ymax: f64, r: u8, g: u8, b: u8, thick: i64) -> () {
  if n < 2usize || n > vals.len() { return }
  let den: i64 = (n - 1usize) as i64
  for it in 0usize..(n - 1usize) {
    let x1: i64 = px0 + ((it as i64) * pw) / den
    let x2: i64 = px0 + (((it + 1usize) as i64) * pw) / den
    let y1: i64 = py0 + ph - round_i64_f64(clamp_f64(vals[it] / ymax, 0.0f64, 1.0f64) * (ph as f64))
    let y2: i64 = py0 + ph - round_i64_f64(clamp_f64(vals[it + 1usize] / ymax, 0.0f64, 1.0f64) * (ph as f64))
    draw_line(rgba, w, h, x1, y1, x2, y2, r, g, b, 245u32, thick)
  }
}

fn run_render_png(out_path: &[u8], out_plen: usize, color: bool) -> i32 {
  if out_plen == 0usize || out_plen >= 4096usize || has_nul_byte(out_path, out_plen) {
    stderr_str("error: invalid output PNG path\n")
    return 1i32
  }
  let w: usize = 1600usize
  let h: usize = 900usize

  region rr {
    let mut bg = alloc<i32>(200usize) in rr
    bg_init_table(bg)
    let z: usize = 64usize
    let mb: usize = 10usize
    let n_bits: usize = 1280usize
    let m_rows: usize = 640usize
    let mut row_off = alloc<usize>(M_MAX + 1usize) in rr
    let mut col_idx = alloc<u16>(E_MAX) in rr
    let ne: usize = ldpc_build_csr(bg, z, mb, row_off, col_idx)
    if ne > 16384usize { return 1i32 }
    let mut gf_exp = alloc<u8>(512usize) in rr
    let mut gf_log = alloc<u8>(256usize) in rr
    let mut rs_gen = alloc<u8>(17usize) in rr
    gf_init(gf_exp, gf_log)
    rs_build_gen(16usize, gf_exp, gf_log, rs_gen)

    let n_snr: usize = 9usize
    let mut snr_pts = alloc<f64>(n_snr) in rr
    let mut ber_unc = alloc<f64>(n_snr) in rr
    let mut ber_ldpc = alloc<f64>(n_snr) in rr
    let mut ber_cat = alloc<f64>(n_snr) in rr
    let mut conv1 = alloc<f64>(21usize) in rr
    let mut conv2 = alloc<f64>(21usize) in rr
    let mut conv3 = alloc<f64>(21usize) in rr
    for k in 0usize..21usize { conv1[k] = 0.0f64; conv2[k] = 0.0f64; conv3[k] = 0.0f64 }

    let mut info_b = alloc<u8>(N_MAX) in rr
    let mut tx_cw = alloc<u8>(N_MAX) in rr
    let mut ch_llr = alloc<f64>(N_MAX) in rr
    let mut post_llr = alloc<f64>(N_MAX) in rr
    let mut c2v = alloc<f64>(E_MAX) in rr
    let mut hard = alloc<u8>(N_MAX) in rr
    let mut syn_tr = alloc<usize>(64usize) in rr
    let mut dec_st = alloc<usize>(2usize) in rr
    let mut q_tmp = alloc<f64>(32usize) in rr
    let mut q_sgn = alloc<u32>(32usize) in rr
    let mut pay = alloc<u8>(64usize) in rr
    let mut rscw = alloc<u8>(80usize) in rr
    let mut rx_b = alloc<u8>(80usize) in rr
    let mut rng = alloc<u64>(1usize) in rr
    let wf_frames: usize = 40usize

    for si in 0usize..n_snr {
      let snr: f64 = (si as f64) * 0.4f64
      snr_pts[si] = snr
      ber_unc[si] = 0.5f64 * erfc_f64(sqrt(pow10_f64(snr * 0.1f64)))
      let mut be_l: u64 = 0u64
      let mut be_c: u64 = 0u64
      for f in 0usize..wf_frames {
        rng[0usize] = 50001u64 + (si as u64) * 1009u64 + (f as u64) * 7919u64
        for i in 0usize..64usize { pay[i] = (xorshift64star(rng) & 255u64) as u8 }
        rs_encode(pay, 64usize, 16usize, rs_gen, gf_exp, gf_log, rscw)
        bytes_to_bits(rscw, 80usize, info_b)
        ldpc_encode_sys(bg, info_b, z, mb, tx_cw)
        awgn_bpsk_llr(tx_cw, n_bits, 0.5f64, snr, rng, ch_llr)
        for k in 0usize..21usize { syn_tr[k] = 0usize }
        ldpc_decode_lnms(ch_llr, n_bits, m_rows, ne, row_off, col_idx, 20usize, 0.75f64, true,
          post_llr, c2v, hard, syn_tr, dec_st, q_tmp, q_sgn)
        for v in 0usize..640usize { if hard[v] != info_b[v] { be_l = be_l + 1u64 } }
        bits_to_bytes(hard, 80usize, rx_b)
        let _rr: i32 = rs_decode(rx_b, 80usize, 16usize, gf_exp, gf_log)
        for i in 0usize..64usize {
          let mut d: u8 = rx_b[i] ^ pay[i]
          while d != 0u8 { be_c = be_c + ((d & 1u8) as u64); d = d >> 1u8 }
        }
        // Accumulate Tanner convergence at SNR = 1.2 dB (si=3), 2.0 dB (si=5), 2.8 dB (si=7)
        if f < 8usize && (si == 3usize || si == 5usize || si == 7usize) {
          for k in 0usize..21usize {
            let sv: f64 = (syn_tr[k] as f64) * 0.125f64
            if si == 3usize { conv1[k] = conv1[k] + sv }
            else if si == 5usize { conv2[k] = conv2[k] + sv }
            else { conv3[k] = conv3[k] + sv }
          }
        }
      }
      ber_ldpc[si] = max_f64((be_l as f64) / ((wf_frames * 640usize) as f64), 1.0e-6f64)
      ber_cat[si] = max_f64((be_c as f64) / ((wf_frames * 512usize) as f64), 1.0e-6f64)
    }

    let mut rgba = alloc<u8>(w * h * 4usize) in rr
    for p in 0usize..(w * h) {
      rgba[p * 4usize] = 7u8; rgba[p * 4usize + 1usize] = 9u8
      rgba[p * 4usize + 2usize] = 19u8; rgba[p * 4usize + 3usize] = 255u8
    }

    // Draw header, 4 panel boxes, 2 plot frames, and 6 RS burst-bar rects in one loop
    let fx_a = [24i64, 24i64, 812i64, 24i64, 812i64, 890i64, 96i64, 834i64, 1460i64, 960i64, 834i64, 1408i64, 1020i64]
    let fy_a = [18i64, 96i64, 96i64, 496i64, 496i64, 154i64, 552i64, 578i64, 578i64, 578i64, 650i64, 650i64, 650i64]
    let fw_a = [1552i64, 764i64, 764i64, 764i64, 764i64, 650i64, 660i64, 718i64, 92i64, 46i64, 574i64, 144i64, 72i64]
    let fh_a = [62i64, 382i64, 382i64, 380i64, 380i64, 264i64, 260i64, 26i64, 26i64, 26i64, 26i64, 26i64, 26i64]
    let fr_a = [15u8, 12u8, 12u8, 12u8, 12u8, 7u8, 7u8, 37u8, 124u8, 34u8, 37u8, 168u8, 34u8]
    let fg_a = [22u8, 17u8, 17u8, 17u8, 17u8, 10u8, 10u8, 99u8, 58u8, 211u8, 99u8, 85u8, 211u8]
    let fb_a = [44u8, 35u8, 35u8, 35u8, 35u8, 22u8, 22u8, 235u8, 237u8, 238u8, 235u8, 247u8, 238u8]
    let fa_a = [235u32, 240u32, 240u32, 240u32, 240u32, 245u32, 245u32, 216u32, 230u32, 245u32, 216u32, 230u32, 245u32]
    let sr_a = [56u8, 37u8, 124u8, 34u8, 168u8, 56u8, 56u8]
    let sg_a = [189u8, 99u8, 58u8, 211u8, 85u8, 189u8, 189u8]
    let sb_a = [248u8, 235u8, 237u8, 238u8, 247u8, 248u8, 248u8]
    let sa_a = [165u32, 180u32, 180u32, 180u32, 180u32, 115u32, 115u32]
    for ri in 0usize..13usize {
      if ri < fx_a.len() && ri < fy_a.len() && ri < fw_a.len() && ri < fh_a.len() && ri < fr_a.len() && ri < fg_a.len() && ri < fb_a.len() && ri < fa_a.len() {
        fill_rect(rgba, w, h, fx_a[ri], fy_a[ri], fw_a[ri], fh_a[ri], fr_a[ri], fg_a[ri], fb_a[ri], fa_a[ri])
        if ri < 7usize && ri < sr_a.len() && ri < sg_a.len() && ri < sb_a.len() && ri < sa_a.len() {
          stroke_rect(rgba, w, h, fx_a[ri], fy_a[ri], fw_a[ri], fh_a[ri], sr_a[ri], sg_a[ri], sb_a[ri], sa_a[ri])
        }
      }
    }

    // Panel 1: 5G NR QC-LDPC Base Graph Circulant Matrix (10x20)
    let gx0: i64 = 52i64; let gy0: i64 = 158i64; let cw_cell: i64 = 35i64; let ch_cell: i64 = 28i64
    let mut nb_str = alloc<u8>(16usize) in rr
    for br in 0usize..10usize {
      for bc in 0usize..20usize {
        let cx: i64 = gx0 + (bc as i64) * cw_cell
        let cy: i64 = gy0 + (br as i64) * ch_cell
        let sh: i32 = bg_shift_z(bg, br, bc, 64usize)
        if sh < 0i32 {
          fill_rect(rgba, w, h, cx + 1i64, cy + 1i64, cw_cell - 2i64, ch_cell - 2i64, 18u8, 24u8, 46u8, 180u32)
        } else {
          let t: f64 = (sh as f64) / 63.0f64
          let cr: u8 = if bc < 10usize { (37.0f64 + 19.0f64 * t) as u8 } else if bc < 14usize { 124u8 } else { 168u8 }
          let cg: u8 = if bc < 10usize { (99.0f64 + 112.0f64 * t) as u8 } else if bc < 14usize { 58u8 } else { 85u8 }
          let cb: u8 = if bc < 10usize { (235.0f64 + 3.0f64 * t) as u8 } else if bc < 14usize { 237u8 } else { 247u8 }
          fill_rect(rgba, w, h, cx + 1i64, cy + 1i64, cw_cell - 2i64, ch_cell - 2i64, cr, cg, cb, 235u32)
          let nl: usize = write_u64_dec(nb_str, 0usize, sh as u64)
          draw_text_buf(rgba, w, h, cx + 7i64, cy + 10i64, 1i64, nb_str, nl, 240u8, 248u8, 255u8)
        }
      }
    }
    draw_line(rgba, w, h, gx0 + 10i64 * cw_cell, gy0 - 4i64, gx0 + 10i64 * cw_cell, gy0 + 10i64 * ch_cell + 4i64, 34u8, 211u8, 238u8, 245u32, 1i64)
    draw_line(rgba, w, h, gx0 + 14i64 * cw_cell, gy0 - 4i64, gx0 + 14i64 * cw_cell, gy0 + 10i64 * ch_cell + 4i64, 168u8, 85u8, 247u8, 245u32, 1i64)

    // Panel 2: AWGN BPSK BER / FER Waterfall Curve
    let px0: i64 = 890i64; let py0: i64 = 154i64; let pw: i64 = 650i64; let ph: i64 = 264i64
    for dec in 0i64..7i64 {
      let gy: i64 = py0 + (dec * ph) / 6i64
      draw_line(rgba, w, h, px0, gy, px0 + pw, gy, 37u8, 99u8, 235u8, 64u32, 0i64)
      let lp: usize = copy_str_to_buf("1E-", nb_str, 0usize) + write_u64_dec(nb_str, 3usize, dec as u64)
      draw_text_buf(rgba, w, h, px0 - 52i64, gy - 4i64, 1i64, nb_str, lp, 148u8, 175u8, 215u8)
    }
    for xi in 0usize..n_snr {
      let gx: i64 = px0 + ((xi as i64) * pw) / ((n_snr - 1usize) as i64)
      draw_line(rgba, w, h, gx, py0, gx, py0 + ph, 37u8, 99u8, 235u8, 52u32, 0i64)
      if (xi & 1usize) == 0usize {
        let nl: usize = write_f64_fixed(nb_str, 0usize, snr_pts[xi], 1usize)
        draw_text_buf(rgba, w, h, gx - 10i64, py0 + ph + 10i64, 1i64, nb_str, nl, 168u8, 195u8, 230u8)
      }
    }
    draw_polyline_log(rgba, w, h, px0, py0, pw, ph, ber_unc, n_snr, 168u8, 85u8, 247u8, 1i64)
    draw_polyline_log(rgba, w, h, px0, py0, pw, ph, ber_ldpc, n_snr, 56u8, 189u8, 248u8, 1i64)
    draw_polyline_log(rgba, w, h, px0, py0, pw, ph, ber_cat, n_snr, 34u8, 211u8, 238u8, 2i64)

    // Panel 3: Tanner Graph Syndrome Convergence
    let cx0: i64 = 96i64; let cy0: i64 = 552i64; let cw_p: i64 = 660i64; let ch_p: i64 = 260i64
    for yi in 0i64..5i64 {
      let gy: i64 = cy0 + (yi * ch_p) / 4i64
      draw_line(rgba, w, h, cx0, gy, cx0 + cw_p, gy, 37u8, 99u8, 235u8, 64u32, 0i64)
      let nl: usize = write_u64_dec(nb_str, 0usize, ((4i64 - yi) * 90i64) as u64)
      draw_text_buf(rgba, w, h, cx0 - 44i64, gy - 4i64, 1i64, nb_str, nl, 148u8, 175u8, 215u8)
    }
    draw_polyline_lin(rgba, w, h, cx0, cy0, cw_p, ch_p, conv1, 21usize, 360.0f64, 168u8, 85u8, 247u8, 1i64)
    draw_polyline_lin(rgba, w, h, cx0, cy0, cw_p, ch_p, conv2, 21usize, 360.0f64, 56u8, 189u8, 248u8, 1i64)
    draw_polyline_lin(rgba, w, h, cx0, cy0, cw_p, ch_p, conv3, 21usize, 360.0f64, 34u8, 211u8, 238u8, 2i64)
    for it_lbl in 0i64..5i64 {
      let lx: i64 = cx0 + (it_lbl * cw_p) / 4i64
      let nl: usize = write_u64_dec(nb_str, 0usize, (it_lbl * 5i64) as u64)
      draw_text_buf(rgba, w, h, lx - 6i64, cy0 + ch_p + 10i64, 1i64, nb_str, nl, 168u8, 195u8, 230u8)
    }

    // Render all static dashboard titles & captions via a single call site
    let lx_a = [44i64, 44i64, 42i64, 42i64, 52i64, 830i64, 830i64, 42i64, 42i64, 830i64, 834i64, 842i64, 1468i64, 834i64, 842i64, 834i64, 834i64]
    let ly_a = [30i64, 58i64, 110i64, 134i64, 448i64, 110i64, 448i64, 510i64, 844i64, 510i64, 550i64, 586i64, 586i64, 622i64, 658i64, 804i64, 834i64]
    let ls_a = [3i64, 2i64, 2i64, 1i64, 2i64, 2i64, 2i64, 2i64, 2i64, 2i64, 2i64, 1i64, 1i64, 2i64, 1i64, 2i64, 2i64]
    let lr_a = [226u8, 34u8, 56u8, 168u8, 148u8, 56u8, 210u8, 56u8, 210u8, 168u8, 56u8, 240u8, 240u8, 56u8, 240u8, 168u8, 56u8]
    let lg_a = [240u8, 211u8, 189u8, 185u8, 210u8, 189u8, 232u8, 189u8, 232u8, 85u8, 189u8, 248u8, 248u8, 189u8, 248u8, 85u8, 189u8]
    let lb_a = [255u8, 238u8, 248u8, 220u8, 248u8, 248u8, 255u8, 248u8, 255u8, 247u8, 248u8, 255u8, 255u8, 248u8, 255u8, 247u8, 248u8]
    for li in 0usize..17usize {
      let mut txt: str = "PURE RGBA8 DEFLATE | 0 UNSAFE | 0 UNPROVEN"
      if li == 0usize { txt = "PHASE_LDPC | 5G NR QC-LDPC + GF(256) REED-SOLOMON FEC" }
      else if li == 1usize { txt = "BG2 10X20 Z=64 GIRTH>=6 | LAYERED NMS BP (ALPHA=0.75) | RS(80,64) 0X11D | 0 UNSAFE" }
      else if li == 2usize { txt = "5G NR QC-LDPC BASE GRAPH H_B (10X20, Z=64, 0 4-CYCLES)" }
      else if li == 3usize { txt = "INFO COLS 0..9 (BLUE/CYAN) | DUAL-DIAG CORE 10..13 (PURPLE) | EXT I_Z 14..19 (VIOLET)" }
      else if li == 4usize { txt = "N=1280 K=640 M=640 EDGES=4608 RATE=0.500" }
      else if li == 5usize { txt = "AWGN BPSK BER / FER WATERFALL (EB/N0 0.0 - 3.2 DB)" }
      else if li == 6usize { txt = "PURPLE: UNCODED | SKY: QC-LDPC | CYAN: RS+LDPC" }
      else if li == 7usize { txt = "TANNER SYNDROME CONVERGENCE (VIOLATED CHECKS / ITER)" }
      else if li == 8usize { txt = "PURPLE: 1.2 DB | SKY: 2.0 DB | CYAN: 2.8 DB (EARLY EXIT)" }
      else if li == 9usize { txt = "GF(256) REED-SOLOMON + LIVE CODEC TELEMETRY" }
      else if li == 10usize { txt = "RS(255,223) T=16 (128-BIT BURST CORRECTION)" }
      else if li == 11usize { txt = "223 INFO SYMBOLS" }
      else if li == 12usize { txt = "32 PAR" }
      else if li == 13usize { txt = "CONCAT RS(80,64) T=8 + QC-LDPC(1280,640)" }
      else if li == 14usize { txt = "64B PAYLOAD + 16B RS PARITY -> 1280B LDPC" }
      else if li == 15usize { txt = "BM + CHIEN + FORNEY | FAIL-CLOSED >T | PURE PHASE" }
      if li < lx_a.len() && li < ly_a.len() && li < ls_a.len() && li < lr_a.len() && li < lg_a.len() && li < lb_a.len() {
        draw_text(rgba, w, h, lx_a[li], ly_a[li], ls_a[li], txt, lr_a[li], lg_a[li], lb_a[li])
      }
    }

    let mut tb = alloc<u8>(128usize) in rr
    let mut tp: usize = copy_str_to_buf("EB/N0=2.0DB  UNCODED=", tb, 0usize)
    tp = tp + write_f64_sci(tb, tp, ber_unc[5usize])
    tp = tp + copy_str_to_buf("  RS+LDPC=", tb, tp)
    tp = tp + write_f64_sci(tb, tp, ber_cat[5usize])
    draw_text_buf(rgba, w, h, 834i64, 704i64, 2i64, tb, tp, 226u8, 240u8, 255u8)

    tp = copy_str_to_buf("EB/N0=2.8DB  UNCODED=", tb, 0usize)
    tp = tp + write_f64_sci(tb, tp, ber_unc[7usize])
    tp = tp + copy_str_to_buf("  RS+LDPC=", tb, tp)
    tp = tp + write_f64_sci(tb, tp, ber_cat[7usize])
    draw_text_buf(rgba, w, h, 834i64, 734i64, 2i64, tb, tp, 34u8, 211u8, 238u8)

    tp = copy_str_to_buf("SYNDROME AT 2.8DB: ITER0=", tb, 0usize)
    tp = tp + write_f64_fixed(tb, tp, conv3[0usize], 1usize)
    tp = tp + copy_str_to_buf(" -> FINAL=", tb, tp)
    tp = tp + write_f64_fixed(tb, tp, conv3[20usize], 1usize)
    draw_text_buf(rgba, w, h, 834i64, 764i64, 2i64, tb, tp, 168u8, 195u8, 235u8)

    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { stderr_str("error: PNG encoding failed\n"); return 1i32 }
    let plenu: usize = plen as usize
    if write_file_all_bytes(out_path, out_plen, png_out, plenu) != OK {
      stderr_str("error: failed to write PNG file\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(png_out, plenu)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("phase_ldpc render-png")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(256usize) in rr
    let mut op: usize = copy_str_to_buf(" width=1600 height=900 bytes=", ob, 0usize)
    op = op + write_u64_dec(ob, op, plenu as u64)
    op = op + copy_str_to_buf(" digest=", ob, op); op = op + write_u64_hex16(ob, op, dig)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 9. CLI Entrypoint
// ============================================================================

fn parse_cli_i64(ac: usize, idx: usize, val_b: &mut [u8], out: &mut [i64]) -> i32 {
  if idx >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
  let vl: usize = cli_arg_bytes(idx, val_b) as usize
  if !parse_i64_slice(val_b, 0usize, vl, out) { stderr_str("error: invalid integer flag\n"); return 1i32 }
  0i32
}

fn parse_cli_f64(ac: usize, idx: usize, val_b: &mut [u8], out: &mut [f64]) -> i32 {
  if idx >= ac { stderr_str("error: missing flag value\n"); return 2i32 }
  let vl: usize = cli_arg_bytes(idx, val_b) as usize
  if !parse_f64_slice(val_b, 0usize, vl, out) { stderr_str("error: invalid float flag\n"); return 1i32 }
  0i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_ldpc")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase 5G NR QC-LDPC + GF(256) Reed-Solomon FEC Codec\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ldpc selftest [--no-color]\n")
  stdout_str("  phase_ldpc encode <in.bin> <out.cw|out.llr> [--z Z] [--mb MB] [--rs] [--snr DB] [--seed S] [--no-color]\n")
  stdout_str("  phase_ldpc decode <in.cw|in.llr> <out.bin> [--iters N] [--alpha A] [--no-color]\n")
  stdout_str("  phase_ldpc rs-test [--n N] [--k K] [--errors E] [--seed S] [--no-color]\n")
  stdout_str("  phase_ldpc verify-matrix <in.bg> [--no-color]\n")
  stdout_str("  phase_ldpc sweep [--z Z] [--mb MB] [--frames F] [--snr-start A] [--snr-end B] [--snr-step S] [--iters I] [--alpha A] [--jobs J] [--no-color]\n")
  stdout_str("  phase_ldpc bench [--z Z] [--mb MB] [--frames F] [--snr DB] [--iters I] [--alpha A] [--jobs J] [--no-color]\n")
  stdout_str("  phase_ldpc render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let ac: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut val_b = alloc<u8>(4096usize) in mr
    let mut cmd_b = alloc<u8>(128usize) in mr
    let mut p1_b = alloc<u8>(4096usize) in mr
    let mut p2_b = alloc<u8>(4096usize) in mr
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
        if !arg_eq(tmp, n, "--no-color") { stderr_str("error: unknown flag for selftest\n"); return 2i32 }
      }
      return run_selftest(color)
    }

    if arg_eq(cmd_b, cmd_len, "render-png") {
      if ac < 3usize { stderr_str("error: render-png requires <out.png>\n"); return 2i32 }
      let plen: usize = cli_arg_bytes(2usize, p1_b) as usize
      for i in 3usize..ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if !arg_eq(tmp, n, "--no-color") { stderr_str("error: unknown flag for render-png\n"); return 2i32 }
      }
      return run_render_png(p1_b, plen, color)
    }

    if arg_eq(cmd_b, cmd_len, "verify-matrix") {
      if ac < 3usize { stderr_str("error: verify-matrix requires <in.bg>\n"); return 2i32 }
      let plen: usize = cli_arg_bytes(2usize, p1_b) as usize
      for i in 3usize..ac {
        let n: usize = cli_arg_bytes(i, tmp) as usize
        if !arg_eq(tmp, n, "--no-color") { stderr_str("error: unknown flag for verify-matrix\n"); return 2i32 }
      }
      return run_verify_matrix(p1_b, plen, color)
    }

    if arg_eq(cmd_b, cmd_len, "rs-test") {
      let mut n_rs: i64 = 255i64; let mut k_rs: i64 = 223i64; let mut errs: i64 = 16i64; let mut seed: i64 = 42i64
      let mut i: usize = 2usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        let rc: i32 = parse_cli_i64(ac, i + 1usize, val_b, iv)
        if rc != 0i32 { return rc }
        if arg_eq(tmp, fl, "--n") { n_rs = iv[0usize] }
        else if arg_eq(tmp, fl, "--k") { k_rs = iv[0usize] }
        else if arg_eq(tmp, fl, "--errors") { errs = iv[0usize] }
        else if arg_eq(tmp, fl, "--seed") { seed = iv[0usize] }
        else { stderr_str("error: unknown flag for rs-test\n"); return 2i32 }
        i = i + 2usize
      }
      if n_rs < 0i64 || k_rs < 0i64 || errs < 0i64 || seed < 0i64 { stderr_str("error: negative rs-test parameter\n"); return 1i32 }
      return run_rs_test(n_rs as usize, k_rs as usize, errs as usize, seed as u64, color)
    }

    if arg_eq(cmd_b, cmd_len, "encode") {
      if ac < 4usize { stderr_str("error: encode requires <in.bin> <out.cw>\n"); return 2i32 }
      let l1: usize = cli_arg_bytes(2usize, p1_b) as usize
      let l2: usize = cli_arg_bytes(3usize, p2_b) as usize
      let mut z: i64 = 64i64; let mut mb: i64 = 10i64; let mut use_rs: bool = false
      let mut emit_llr: bool = false; let mut snr: f64 = 3.0f64; let mut seed: i64 = 7777i64
      let mut i: usize = 4usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if arg_eq(tmp, fl, "--rs") { use_rs = true; i = i + 1usize; continue }
        if arg_eq(tmp, fl, "--snr") {
          let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }
          snr = fv[0usize]; emit_llr = true
        } else {
          let rc: i32 = parse_cli_i64(ac, i + 1usize, val_b, iv); if rc != 0i32 { return rc }
          if arg_eq(tmp, fl, "--z") { z = iv[0usize] }
          else if arg_eq(tmp, fl, "--mb") { mb = iv[0usize] }
          else if arg_eq(tmp, fl, "--seed") { seed = iv[0usize] }
          else { stderr_str("error: unknown flag for encode\n"); return 2i32 }
        }
        i = i + 2usize
      }
      if z < 0i64 || mb < 0i64 || seed < 0i64 { stderr_str("error: invalid encode parameters\n"); return 1i32 }
      return run_encode(p1_b, l1, p2_b, l2, z as usize, mb as usize, use_rs, snr, emit_llr, seed as u64, color)
    }

    if arg_eq(cmd_b, cmd_len, "decode") {
      if ac < 4usize { stderr_str("error: decode requires <in.llr> <out.bin>\n"); return 2i32 }
      let l1: usize = cli_arg_bytes(2usize, p1_b) as usize
      let l2: usize = cli_arg_bytes(3usize, p2_b) as usize
      let mut iters: i64 = 20i64; let mut alpha: f64 = 0.75f64
      let mut i: usize = 4usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if arg_eq(tmp, fl, "--iters") { let rc: i32 = parse_cli_i64(ac, i + 1usize, val_b, iv); if rc != 0i32 { return rc }; iters = iv[0usize] }
        else if arg_eq(tmp, fl, "--alpha") { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; alpha = fv[0usize] }
        else { stderr_str("error: unknown flag for decode\n"); return 2i32 }
        i = i + 2usize
      }
      if iters < 1i64 { stderr_str("error: invalid --iters\n"); return 1i32 }
      return run_decode(p1_b, l1, p2_b, l2, iters as usize, alpha, color)
    }

    if arg_eq(cmd_b, cmd_len, "sweep") || arg_eq(cmd_b, cmd_len, "bench") {
      let is_sweep: bool = arg_eq(cmd_b, cmd_len, "sweep")
      let mut z: i64 = 64i64; let mut mb: i64 = 10i64
      let mut frames: i64 = if is_sweep { 60i64 } else { 2400i64 }
      let mut snr: f64 = 1.8f64; let mut snr_s: f64 = 0.5f64; let mut snr_e: f64 = 3.5f64; let mut snr_st: f64 = 0.5f64
      let mut iters: i64 = 20i64; let mut alpha: f64 = 0.75f64; let mut jobs: i64 = 1i64
      let mut i: usize = 2usize
      while i < ac {
        let fl: usize = cli_arg_bytes(i, tmp) as usize
        if arg_eq(tmp, fl, "--no-color") { i = i + 1usize; continue }
        if arg_eq(tmp, fl, "--snr") && !is_sweep { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; snr = fv[0usize] }
        else if arg_eq(tmp, fl, "--snr-start") && is_sweep { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; snr_s = fv[0usize] }
        else if arg_eq(tmp, fl, "--snr-end") && is_sweep { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; snr_e = fv[0usize] }
        else if arg_eq(tmp, fl, "--snr-step") && is_sweep { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; snr_st = fv[0usize] }
        else if arg_eq(tmp, fl, "--alpha") { let rc: i32 = parse_cli_f64(ac, i + 1usize, val_b, fv); if rc != 0i32 { return rc }; alpha = fv[0usize] }
        else {
          let rc: i32 = parse_cli_i64(ac, i + 1usize, val_b, iv); if rc != 0i32 { return rc }
          if arg_eq(tmp, fl, "--z") { z = iv[0usize] }
          else if arg_eq(tmp, fl, "--mb") { mb = iv[0usize] }
          else if arg_eq(tmp, fl, "--frames") { frames = iv[0usize] }
          else if arg_eq(tmp, fl, "--iters") { iters = iv[0usize] }
          else if arg_eq(tmp, fl, "--jobs") { jobs = iv[0usize] }
          else { stderr_str("error: unknown flag\n"); return 2i32 }
        }
        i = i + 2usize
      }
      if z < 0i64 || mb < 0i64 || frames < 1i64 || iters < 1i64 || jobs < 1i64 { stderr_str("error: invalid parameter\n"); return 1i32 }
      if is_sweep { return run_sweep(z as usize, mb as usize, frames as usize, snr_s, snr_e, snr_st, iters as usize, alpha, jobs as usize, color) }
      return run_bench(z as usize, mb as usize, frames as usize, snr, iters as usize, alpha, jobs as usize, color)
    }

    stderr_str("error: unknown command (try --help)\n")
    2i32
  }
}
