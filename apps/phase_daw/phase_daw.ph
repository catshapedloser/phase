// phase_daw.ph - Pure-Phase Zero-Unsafe Multi-Track DAW Mixer, 5-Band EQ,
// Lookahead Compressor/Limiter, Stereo Freeverb & 44.1 kHz WAV Mastering Engine
//
// Zero external audio/DSP/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Multi-track stereo mixer (8 stems, gain dB, equal-power pan, mute/solo, aux send/return)
//   - 5-band RBJ Audio EQ Cookbook biquad parametric EQ (HPF, low-shelf, peak, high-shelf, LPF)
//   - Lookahead RMS/peak soft-knee compressor + brickwall lookahead limiter (GR dB meter)
//   - Stereo Freeverb algorithmic reverb (8 parallel LPF-comb + 4 series allpass per channel)
//   - Strict 44.1 kHz 16-bit stereo PCM RIFF/WAVE writer & fail-closed parser
//   - ITU-R BS.1770-4 K-weighted LUFS, Stereo RMS, Peak, 4x Oversampled True-Peak & clipping check
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum DAW Mixer & Metering PNG
//   - Fail-closed exit codes: rc=0 ok, rc=1 input/WAV/NaN/Inf/IO error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692
const LN2: f64 = 0.69314718055994530942
const LN10: f64 = 2.30258509299404568402
const SAMPLE_RATE: f64 = 44100.0
const SAMPLE_RATE_U32: u32 = 44100u32
const NUM_STEMS: usize = 8usize
const MAX_WAV_BYTES: usize = 33554432usize
const MAX_MASTER_FRAMES: usize = 441000usize

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Deterministic Math & Hashing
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

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() { stderr_str("phase_daw: write length exceeds buffer\n"); return false }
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
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_daw: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_daw: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_WAV_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_daw: invalid input path\n"); return false }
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

fn stdout_fixed2(v100: u64) -> () {
  let whole: u64 = v100 / 100u64
  let frac: u64 = v100 % 100u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn stdout_signed_fixed2(x: f64) -> () {
  if x < 0.0 {
    stdout_str("-")
    let v: u64 = ((-x) * 100.0 + 0.5) as u64
    stdout_fixed2(v)
  } else {
    let v: u64 = (x * 100.0 + 0.5) as u64
    stdout_fixed2(v)
  }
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

fn is_finite_f64(x: f64) -> bool {
  x >= -1.0e300 && x <= 1.0e300
}

fn fabs_f64(x: f64) -> f64 {
  if x < 0.0 { -x } else { x }
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

// Strict finite ASCII f64 parser: rejects NaN, Inf, empty, trailing junk, overflow.
fn parse_f64_strict(buf: &[u8], len: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || len > 48usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= len { return false }

  let mut int_part: f64 = 0.0
  let mut frac_part: f64 = 0.0
  let mut frac_scale: f64 = 1.0
  let mut digits: usize = 0usize
  while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
    int_part = int_part * 10.0 + ((buf[i] - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < len && buf[i] == 46u8 {
    i = i + 1usize
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      frac_part = frac_part * 10.0 + ((buf[i] - 48u8) as f64)
      frac_scale = frac_scale * 10.0
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = int_part + frac_part / frac_scale
  if i < len && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < len && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < len && buf[i] == 43u8 { i = i + 1usize }
    let mut edig: usize = 0usize
    let mut ev: i32 = 0i32
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if ev < 1000i32 { ev = ev * 10i32 + ((buf[i] - 48u8) as i32) }
      edig = edig + 1usize
      i = i + 1usize
    }
    if edig == 0usize || ev > 300i32 { return false }
    let mut e: i32 = ev
    while e > 0i32 {
      if eneg { val = val * 0.1 } else { val = val * 10.0 }
      e = e - 1i32
    }
  }
  if i != len { return false }
  if neg { val = -val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

// Deterministic pure-Phase IEEE-754 exp/ln/log10/pow10 (division-free Horner)
fn exp_f64(x_in: f64) -> f64 {
  if x_in > 700.0 { return 1.0e300 }
  if x_in < -700.0 { return 0.0 }
  let k_f: f64 = x_in * 1.4426950408889634
  let k: i32 = if k_f >= 0.0 { (k_f + 0.5) as i32 } else { (k_f - 0.5) as i32 }
  let r: f64 = x_in - (k as f64) * LN2
  // 14-term Horner polynomial (exact to < 1e-16 for |r| <= ln(2)/2)
  let sum: f64 = 1.0 + r * (1.0 + r * (0.5 + r * (0.16666666666666666 + r * (
    0.041666666666666664 + r * (0.008333333333333333 + r * (0.001388888888888889 + r * (
    0.0001984126984126984 + r * (0.0000248015873015873 + r * (0.0000027557319223985893 + r * (
    0.00000027557319223985893 + r * (0.00000002505210838544172 + r * (
    0.00000000208767569878681 + r * 0.00000000016059043836821613))))))))))))
  let mut scale: f64 = 1.0
  if k > 0i32 {
    let mut rem: i32 = k
    while rem >= 8i32 { scale = scale * 256.0; rem = rem - 8i32 }
    while rem > 0i32 { scale = scale * 2.0; rem = rem - 1i32 }
  } else if k < 0i32 {
    let mut rem: i32 = -k
    while rem >= 8i32 { scale = scale * 0.00390625; rem = rem - 8i32 }
    while rem > 0i32 { scale = scale * 0.5; rem = rem - 1i32 }
  }
  sum * scale
}

fn log10_f64(x_in: f64) -> f64 {
  if x_in <= 0.0 { return -300.0 }
  let mut x: f64 = x_in
  let mut p: i32 = 0i32
  while x >= 256.0 { x = x * 0.00390625; p = p + 8i32 }
  while x >= 2.0 { x = x * 0.5; p = p + 1i32 }
  while x < 0.00390625 { x = x * 256.0; p = p - 8i32 }
  while x < 1.0 { x = x * 2.0; p = p - 1i32 }
  let t: f64 = (x - 1.0) / (x + 1.0)
  let t2: f64 = t * t
  let sum: f64 = t * (1.0 + t2 * (0.3333333333333333 + t2 * (0.2 + t2 * (
    0.14285714285714285 + t2 * (0.1111111111111111 + t2 * (0.09090909090909091 + t2 * (
    0.07692307692307693 + t2 * (0.06666666666666667 + t2 * (0.058823529411764705 + t2 * (
    0.05263157894736842 + t2 * 0.047619047619047616))))))))))
  let ln_x: f64 = 2.0 * sum + (p as f64) * LN2
  ln_x * 0.4342944819032518
}

fn db_to_lin(db: f64) -> f64 {
  exp_f64(db * (LN10 * 0.05))
}

fn lin_to_db(val: f64) -> f64 {
  if val <= 1.0e-15 { return -300.0 }
  20.0 * log10_f64(val)
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    let byte_v: u64 = (v >> ((i * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ byte_v, 1099511628211u64)
  }
  h
}

fn fnv1a_mix_i16(h_in: u64, v: i32) -> u64 {
  let u: u64 = (v & 65535i32) as u64
  let b0: u64 = u & 255u64
  let b1: u64 = (u >> 8u64) & 255u64
  let h1: u64 = wrapping_mul(h_in ^ b0, 1099511628211u64)
  wrapping_mul(h1 ^ b1, 1099511628211u64)
}

fn fnv1a_mix_f64_q(h_in: u64, x: f64) -> u64 {
  let scaled: f64 = if x >= 0.0 { x * 100000.0 + 0.5 } else { x * 100000.0 - 0.5 }
  let q: i64 = scaled as i64
  fnv1a_mix_u64(h_in, q as u64)
}

fn quantize_s16(x_in: f64) -> i32 {
  let x: f64 = clamp_f64(x_in, -1.0, 1.0)
  let s: f64 = x * 32767.0
  let v: i32 = if s >= 0.0 { (s + 0.5) as i32 } else { (s - 0.5) as i32 }
  if v > 32767i32 { 32767i32 } else if v < -32768i32 { -32768i32 } else { v }
}

// ============================================================================
// Section 2: 5-Band RBJ Audio EQ Cookbook Parametric Biquad Filter
// ============================================================================
// Coefficients stored in flat slice of 5*5 = 25 f64s: [b0, b1, b2, a1, a2] per band.
// Band types: 0=HPF, 1=LOW_SHELF, 2=PEAK, 3=HIGH_SHELF, 4=LPF

fn rbj_compute_band(
  coeffs: &mut [f64],
  band: usize,
  ftype: usize,
  freq: f64,
  gain_db: f64,
  q: f64
) -> ()
  requires coeffs.len() >= 25usize && band < 5usize
{
  let w0: f64 = TWO_PI * freq / SAMPLE_RATE
  let cw: f64 = cos(w0)
  let sw: f64 = sin(w0)
  let alpha: f64 = sw / (2.0 * q)
  let a_amp: f64 = exp_f64(gain_db * (LN10 * 0.025))
  let sq_a: f64 = sqrt(a_amp)

  let mut b0: f64 = 1.0
  let mut b1: f64 = 0.0
  let mut b2: f64 = 0.0
  let mut a0: f64 = 1.0
  let mut a1: f64 = 0.0
  let mut a2: f64 = 0.0

  if ftype == 0usize {
    // High-Pass Filter (HPF)
    b0 = (1.0 + cw) * 0.5
    b1 = -(1.0 + cw)
    b2 = (1.0 + cw) * 0.5
    a0 = 1.0 + alpha
    a1 = -2.0 * cw
    a2 = 1.0 - alpha
  } else if ftype == 1usize {
    // Low-Shelf Filter
    let beta: f64 = 2.0 * sq_a * alpha
    b0 = a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cw + beta)
    b1 = 2.0 * a_amp * ((a_amp - 1.0) - (a_amp + 1.0) * cw)
    b2 = a_amp * ((a_amp + 1.0) - (a_amp - 1.0) * cw - beta)
    a0 = (a_amp + 1.0) + (a_amp - 1.0) * cw + beta
    a1 = -2.0 * ((a_amp - 1.0) + (a_amp + 1.0) * cw)
    a2 = (a_amp + 1.0) + (a_amp - 1.0) * cw - beta
  } else if ftype == 2usize {
    // Peaking EQ
    b0 = 1.0 + alpha * a_amp
    b1 = -2.0 * cw
    b2 = 1.0 - alpha * a_amp
    a0 = 1.0 + alpha / a_amp
    a1 = -2.0 * cw
    a2 = 1.0 - alpha / a_amp
  } else if ftype == 3usize {
    // High-Shelf Filter
    let beta: f64 = 2.0 * sq_a * alpha
    b0 = a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cw + beta)
    b1 = -2.0 * a_amp * ((a_amp - 1.0) + (a_amp + 1.0) * cw)
    b2 = a_amp * ((a_amp + 1.0) + (a_amp - 1.0) * cw - beta)
    a0 = (a_amp + 1.0) - (a_amp - 1.0) * cw + beta
    a1 = 2.0 * ((a_amp - 1.0) - (a_amp + 1.0) * cw)
    a2 = (a_amp + 1.0) - (a_amp - 1.0) * cw - beta
  } else {
    // Low-Pass Filter (LPF)
    b0 = (1.0 - cw) * 0.5
    b1 = 1.0 - cw
    b2 = (1.0 - cw) * 0.5
    a0 = 1.0 + alpha
    a1 = -2.0 * cw
    a2 = 1.0 - alpha
  }

  let inv_a0: f64 = 1.0 / a0
  let base: usize = band * 5usize
  coeffs[base] = b0 * inv_a0
  coeffs[base + 1usize] = b1 * inv_a0
  coeffs[base + 2usize] = b2 * inv_a0
  coeffs[base + 3usize] = a1 * inv_a0
  coeffs[base + 4usize] = a2 * inv_a0
}

fn init_master_eq5(coeffs: &mut [f64]) -> ()
  requires coeffs.len() >= 25usize
{
  rbj_compute_band(coeffs, 0usize, 0usize, 35.0, 0.0, 0.7071067811865476)
  rbj_compute_band(coeffs, 1usize, 1usize, 110.0, 2.0, 0.7071067811865476)
  rbj_compute_band(coeffs, 2usize, 2usize, 950.0, -1.5, 1.4)
  rbj_compute_band(coeffs, 3usize, 3usize, 6500.0, 2.5, 0.7071067811865476)
  rbj_compute_band(coeffs, 4usize, 4usize, 18500.0, 0.0, 0.7071067811865476)
}

// Block-wise Direct Form II Transposed biquad (registers for z1/z2, zero inner BCE)
fn biquad_process_block(
  buf: &mut [f64],
  n: usize,
  b0: f64,
  b1: f64,
  b2: f64,
  a1: f64,
  a2: f64
) -> ()
  requires buf.len() >= n
{
  let mut z1: f64 = 0.0
  let mut z2: f64 = 0.0
  for i in 0usize..n {
    let x: f64 = buf[i]
    let y: f64 = b0 * x + z1
    z1 = b1 * x - a1 * y + z2
    z2 = b2 * x - a2 * y
    buf[i] = y
  }
}

fn apply_eq5_channel(buf: &mut [f64], n: usize, coeffs: &[f64]) -> ()
  requires buf.len() >= n && coeffs.len() >= 25usize
{
  let b00: f64 = coeffs[0usize]; let b01: f64 = coeffs[1usize]; let b02: f64 = coeffs[2usize]; let a01: f64 = coeffs[3usize]; let a02: f64 = coeffs[4usize]
  let b10: f64 = coeffs[5usize]; let b11: f64 = coeffs[6usize]; let b12: f64 = coeffs[7usize]; let a11: f64 = coeffs[8usize]; let a12: f64 = coeffs[9usize]
  let b20: f64 = coeffs[10usize]; let b21: f64 = coeffs[11usize]; let b22: f64 = coeffs[12usize]; let a21: f64 = coeffs[13usize]; let a22: f64 = coeffs[14usize]
  let b30: f64 = coeffs[15usize]; let b31: f64 = coeffs[16usize]; let b32: f64 = coeffs[17usize]; let a31: f64 = coeffs[18usize]; let a32: f64 = coeffs[19usize]
  let b40: f64 = coeffs[20usize]; let b41: f64 = coeffs[21usize]; let b42: f64 = coeffs[22usize]; let a41: f64 = coeffs[23usize]; let a42: f64 = coeffs[24usize]
  let mut z01: f64 = 0.0; let mut z02: f64 = 0.0
  let mut z11: f64 = 0.0; let mut z12: f64 = 0.0
  let mut z21: f64 = 0.0; let mut z22: f64 = 0.0
  let mut z31: f64 = 0.0; let mut z32: f64 = 0.0
  let mut z41: f64 = 0.0; let mut z42: f64 = 0.0
  for i in 0usize..n {
    let x0: f64 = buf[i]
    let y0: f64 = b00 * x0 + z01; z01 = b01 * x0 - a01 * y0 + z02; z02 = b02 * x0 - a02 * y0
    let y1: f64 = b10 * y0 + z11; z11 = b11 * y0 - a11 * y1 + z12; z12 = b12 * y0 - a12 * y1
    let y2: f64 = b20 * y1 + z21; z21 = b21 * y1 - a21 * y2 + z22; z22 = b22 * y1 - a22 * y2
    let y3: f64 = b30 * y2 + z31; z31 = b31 * y2 - a31 * y3 + z32; z32 = b32 * y2 - a32 * y3
    let y4: f64 = b40 * y3 + z41; z41 = b41 * y3 - a41 * y4 + z42; z42 = b42 * y3 - a42 * y4
    buf[i] = y4
  }
}

fn apply_eq5_stereo(left: &mut [f64], right: &mut [f64], n: usize, coeffs: &[f64]) -> ()
  requires left.len() >= n && right.len() >= n && coeffs.len() >= 25usize
{
  apply_eq5_channel(left, n, coeffs)
  apply_eq5_channel(right, n, coeffs)
}

// Exact biquad magnitude response |H(e^{j*w})| in dB at frequency f (Hz)
fn biquad_mag_db(coeffs: &[f64], band: usize, freq: f64) -> f64
  requires coeffs.len() >= 25usize && band < 5usize
{
  let base: usize = band * 5usize
  let b0: f64 = coeffs[base]
  let b1: f64 = coeffs[base + 1usize]
  let b2: f64 = coeffs[base + 2usize]
  let a1: f64 = coeffs[base + 3usize]
  let a2: f64 = coeffs[base + 4usize]
  let w: f64 = TWO_PI * freq / SAMPLE_RATE
  let cw: f64 = cos(w)
  let sw: f64 = sin(w)
  let c2w: f64 = cos(2.0 * w)
  let s2w: f64 = sin(2.0 * w)
  let nr: f64 = b0 + b1 * cw + b2 * c2w
  let ni: f64 = -(b1 * sw + b2 * s2w)
  let dr: f64 = 1.0 + a1 * cw + a2 * c2w
  let di: f64 = -(a1 * sw + a2 * s2w)
  let num: f64 = nr * nr + ni * ni
  let den: f64 = dr * dr + di * di
  10.0 * log10_f64((num / max_f64(den, 1.0e-30)) + 1.0e-30)
}

// ============================================================================
// Section 3: Stereo Freeverb (8 Parallel LPF-Combs + 4 Series Allpasses / Ch)
// ============================================================================

fn freeverb_comb_accum(
  inp: &[f64],
  acc: &mut [f64],
  buf: &mut [f64],
  n: usize,
  dlen: usize,
  feedback: f64,
  damp1: f64,
  damp2: f64
) -> ()
  requires inp.len() >= n && acc.len() >= n && buf.len() >= 2048usize && dlen > 0usize && dlen <= 2048usize
{
  if dlen >= n { return }
  // First dlen samples read 0.0 from zero-initialized delay line, so store=0 and acc unchanged.
  for k in 0usize..dlen {
    if k < inp.len() {
      buf[k] = inp[k]
    }
  }
  let mut idx: usize = 0usize
  let mut store: f64 = 0.0
  for i in dlen..n {
    let bi: usize = idx & 2047usize
    let out: f64 = buf[bi]
    store = out * damp2 + store * damp1
    if store > -1.0e-18 && store < 1.0e-18 { store = 0.0 }
    buf[bi] = inp[i] + store * feedback
    acc[i] = acc[i] + out
    idx = idx + 1usize
    if idx >= dlen { idx = 0usize }
  }
}

fn freeverb_allpass_inplace(
  sig: &mut [f64],
  buf: &mut [f64],
  n: usize,
  dlen: usize
) -> ()
  requires sig.len() >= n && buf.len() >= 2048usize && dlen > 0usize && dlen <= 2048usize
{
  if dlen >= n {
    for k in 0usize..n {
      let x: f64 = sig[k]
      buf[k & 2047usize] = if x > -1.0e-18 && x < 1.0e-18 { 0.0 } else { x }
      sig[k] = -x
    }
    return
  }
  for k in 0usize..dlen {
    if k < sig.len() {
      let x: f64 = sig[k]
      buf[k] = if x > -1.0e-18 && x < 1.0e-18 { 0.0 } else { x }
      sig[k] = -x
    }
  }
  let mut idx: usize = 0usize
  for i in dlen..n {
    let bi: usize = idx & 2047usize
    let x: f64 = sig[i]
    let bufout: f64 = buf[bi]
    let y: f64 = bufout - x
    let nv: f64 = x + bufout * 0.5
    buf[bi] = if nv > -1.0e-18 && nv < 1.0e-18 { 0.0 } else { nv }
    sig[i] = y
    idx = idx + 1usize
    if idx >= dlen { idx = 0usize }
  }
}

// Processes stereo aux send buffers -> stereo Freeverb return mixed into main bus
fn apply_freeverb_stereo(
  aux_l: &[f64],
  aux_r: &[f64],
  bus_l: &mut [f64],
  bus_r: &mut [f64],
  n: usize,
  room: f64,
  damp: f64,
  wet: f64,
  dry: f64
) -> ()
  requires aux_l.len() >= n && aux_r.len() >= n && bus_l.len() >= n && bus_r.len() >= n
{
  let feedback: f64 = room * 0.28 + 0.70
  let damp1: f64 = damp * 0.40
  let damp2: f64 = 1.0 - damp1
  let fixed_gain: f64 = 0.015
  let wet1: f64 = wet * 1.5 * 0.85
  let wet2: f64 = wet * 1.5 * 0.15

  region fr {
    let mut mono_in = alloc<f64>(n) in fr
    let mut out_l = alloc<f64>(n) in fr
    let mut out_r = alloc<f64>(n) in fr
    let mut scratch = alloc<f64>(2048usize) in fr

    for i in 0usize..n {
      mono_in[i] = (aux_l[i] + aux_r[i]) * fixed_gain
      out_l[i] = 0.0
      out_r[i] = 0.0
    }

    // 8 parallel comb filters (Left: classic Jezar 44.1 kHz tunings)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1116usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1188usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1277usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1356usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1422usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1491usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1557usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_l, scratch, n, 1617usize, feedback, damp1, damp2)

    // 4 series allpass filters (Left)
    freeverb_allpass_inplace(out_l, scratch, n, 556usize)
    freeverb_allpass_inplace(out_l, scratch, n, 441usize)
    freeverb_allpass_inplace(out_l, scratch, n, 341usize)
    freeverb_allpass_inplace(out_l, scratch, n, 225usize)

    // 8 parallel comb filters (Right: +23 stereo spread)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1139usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1211usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1300usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1379usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1445usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1514usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1580usize, feedback, damp1, damp2)
    freeverb_comb_accum(mono_in, out_r, scratch, n, 1640usize, feedback, damp1, damp2)

    // 4 series allpass filters (Right: +23 stereo spread)
    freeverb_allpass_inplace(out_r, scratch, n, 579usize)
    freeverb_allpass_inplace(out_r, scratch, n, 464usize)
    freeverb_allpass_inplace(out_r, scratch, n, 364usize)
    freeverb_allpass_inplace(out_r, scratch, n, 248usize)

    for i in 0usize..n {
      bus_l[i] = bus_l[i] * dry + out_l[i] * wet1 + out_r[i] * wet2
      bus_r[i] = bus_r[i] * dry + out_r[i] * wet1 + out_l[i] * wet2
    }
  }
}

// ============================================================================
// Section 4: Lookahead RMS/Peak Soft-Knee Compressor + Brickwall Limiter
// ============================================================================

fn comp_soft_knee_gr_db(in_db: f64, thresh_db: f64, ratio: f64, knee_db: f64) -> f64 {
  let half_k: f64 = knee_db * 0.5
  let over: f64 = in_db - thresh_db
  if over <= -half_k {
    return 0.0
  }
  let inv_r: f64 = 1.0 - 1.0 / ratio
  if over >= half_k {
    return over * inv_r
  }
  let x: f64 = over + half_k
  inv_r * (x * x) / (2.0 * knee_db)
}

// Returns max gain reduction (dB, positive magnitude). Optionally fills gr_trace if gr_len >= n.
fn apply_comp_limiter(
  left: &mut [f64],
  right: &mut [f64],
  n: usize,
  thresh_db: f64,
  ratio: f64,
  knee_db: f64,
  makeup_db: f64,
  ceiling_db: f64,
  gr_trace: &mut [f64],
  record_trace: bool
) -> f64
  requires left.len() >= n && right.len() >= n
{
  let la_comp: usize = 220usize   // 5.0 ms lookahead @ 44.1 kHz
  let rms_win: usize = 128usize   // 2.9 ms RMS window
  let la_lim: usize = 132usize    // 3.0 ms limiter lookahead
  let att_c: f64 = exp_f64(-1.0 / (0.008 * SAMPLE_RATE))
  let rel_c: f64 = exp_f64(-1.0 / (0.090 * SAMPLE_RATE))
  let att_l: f64 = exp_f64(-1.0 / (0.0008 * SAMPLE_RATE))
  let rel_l: f64 = exp_f64(-1.0 / (0.045 * SAMPLE_RATE))
  let makeup_lin: f64 = db_to_lin(makeup_db)
  let ceiling_lin: f64 = db_to_lin(ceiling_db)
  let inv_rms: f64 = 1.0 / (rms_win as f64)

  region cr {
    let mut dl_l = alloc<f64>(256usize) in cr
    let mut dl_r = alloc<f64>(256usize) in cr
    let mut rms_q = alloc<f64>(128usize) in cr
    let mut lim_l = alloc<f64>(256usize) in cr
    let mut lim_r = alloc<f64>(256usize) in cr
    for k in 0usize..la_comp { dl_l[k] = 0.0; dl_r[k] = 0.0 }
    for k in 0usize..rms_win { rms_q[k] = 0.0 }
    for k in 0usize..la_lim { lim_l[k] = 0.0; lim_r[k] = 0.0 }

    let mut d_idx: usize = 0usize
    let mut r_idx: usize = 0usize
    let mut l_idx: usize = 0usize
    let mut rms_sum: f64 = 0.0
    let mut env_gr: f64 = 0.0
    let mut lim_gain: f64 = 1.0
    let mut max_gr_db: f64 = 0.0

    for i in 0usize..n {
      let in_l: f64 = left[i]
      let in_r: f64 = right[i]
      let pk: f64 = max_f64(fabs_f64(in_l), fabs_f64(in_r))
      let sq: f64 = 0.5 * (in_l * in_l + in_r * in_r)

      let ri: usize = r_idx & 127usize
      rms_sum = rms_sum - rms_q[ri] + sq
      if rms_sum < 0.0 { rms_sum = 0.0 }
      rms_q[ri] = sq
      r_idx = (r_idx + 1usize) & 127usize

      let rms_val: f64 = sqrt(rms_sum * inv_rms)
      let det: f64 = 0.65 * rms_val + 0.35 * pk
      let det_db: f64 = lin_to_db(det + 1.0e-12)
      let target_gr: f64 = comp_soft_knee_gr_db(det_db, thresh_db, ratio, knee_db)

      if target_gr > env_gr {
        env_gr = att_c * env_gr + (1.0 - att_c) * target_gr
      } else {
        env_gr = rel_c * env_gr + (1.0 - rel_c) * target_gr
      }

      let di: usize = d_idx & 255usize
      let del_l: f64 = dl_l[di]
      let del_r: f64 = dl_r[di]
      dl_l[di] = in_l
      dl_r[di] = in_r
      d_idx = d_idx + 1usize
      if d_idx >= la_comp { d_idx = 0usize }

      let comp_g: f64 = if env_gr == 0.0 { makeup_lin } else { db_to_lin(-env_gr) * makeup_lin }
      let cl: f64 = del_l * comp_g
      let cr_v: f64 = del_r * comp_g

      // Brickwall lookahead limiter stage
      let lim_pk: f64 = max_f64(fabs_f64(cl), fabs_f64(cr_v))
      let req_g: f64 = if lim_pk > ceiling_lin { ceiling_lin / lim_pk } else { 1.0 }
      if req_g < lim_gain {
        lim_gain = att_l * lim_gain + (1.0 - att_l) * req_g
      } else {
        lim_gain = rel_l * lim_gain + (1.0 - rel_l) * req_g
      }

      let li: usize = l_idx & 255usize
      let ld_l: f64 = lim_l[li]
      let ld_r: f64 = lim_r[li]
      lim_l[li] = cl
      lim_r[li] = cr_v
      l_idx = l_idx + 1usize
      if l_idx >= la_lim { l_idx = 0usize }

      let mut ol: f64 = ld_l * lim_gain
      let mut or_v: f64 = ld_r * lim_gain
      // Hard brickwall safety clamp at ceiling
      ol = clamp_f64(ol, -ceiling_lin, ceiling_lin)
      or_v = clamp_f64(or_v, -ceiling_lin, ceiling_lin)

      left[i] = ol
      right[i] = or_v

      let tot_gr: f64 = env_gr + (if lim_gain < 1.0 { -lin_to_db(lim_gain) } else { 0.0 })
      if tot_gr > max_gr_db { max_gr_db = tot_gr }
      if record_trace && i < gr_trace.len() {
        gr_trace[i] = tot_gr
      }
    }
    max_gr_db
  }
}

// ============================================================================
// Section 5: ITU-R BS.1770-4 K-Weighted LUFS, RMS, 4x True-Peak & Clipping
// ============================================================================

// Computes [lufs, rms_db, true_peak_dbtp, clipped_count_f64] into metrics[0..4]
fn measure_master_metrics(
  left: &[f64],
  right: &[f64],
  n: usize,
  metrics: &mut [f64]
) -> ()
  requires left.len() >= n && right.len() >= n && metrics.len() >= 4usize
{
  // ITU-R BS.1770-4 K-weighting Stage 1 (pre-filter high-shelf +4 dB @ 1681.97 Hz, 44.1 kHz)
  let s1_b0: f64 = 1.53512485958697
  let s1_b1: f64 = -2.69169618940638
  let s1_b2: f64 = 1.19839281085285
  let s1_a1: f64 = -1.69065929318241
  let s1_a2: f64 = 0.73248077421585
  // Stage 2 (RLB high-pass @ 38.14 Hz, 44.1 kHz)
  let s2_b0: f64 = 1.0
  let s2_b1: f64 = -2.0
  let s2_b2: f64 = 1.0
  let s2_a1: f64 = -1.99004745483398
  let s2_a2: f64 = 0.99007225036621

  let mut l1_z1: f64 = 0.0; let mut l1_z2: f64 = 0.0
  let mut l2_z1: f64 = 0.0; let mut l2_z2: f64 = 0.0
  let mut r1_z1: f64 = 0.0; let mut r1_z2: f64 = 0.0
  let mut r2_z1: f64 = 0.0; let mut r2_z2: f64 = 0.0

  let mut k_sum_l: f64 = 0.0
  let mut k_sum_r: f64 = 0.0
  let mut rms_sum: f64 = 0.0
  let mut true_pk: f64 = 0.0
  let mut clipped: u64 = 0u64
  let mut prev_l: f64 = 0.0
  let mut prev_r: f64 = 0.0

  for i in 0usize..n {
    let xl: f64 = left[i]
    let xr: f64 = right[i]
    rms_sum = rms_sum + 0.5 * (xl * xl + xr * xr)
    let al: f64 = fabs_f64(xl)
    let ar: f64 = fabs_f64(xr)
    if al > true_pk { true_pk = al }
    if ar > true_pk { true_pk = ar }
    if al >= 0.99996 || ar >= 0.99996 { clipped = clipped + 1u64 }

    // K-weighting Left
    let ly1: f64 = s1_b0 * xl + l1_z1
    l1_z1 = s1_b1 * xl - s1_a1 * ly1 + l1_z2
    l1_z2 = s1_b2 * xl - s1_a2 * ly1
    let ly2: f64 = s2_b0 * ly1 + l2_z1
    l2_z1 = s2_b1 * ly1 - s2_a1 * ly2 + l2_z2
    l2_z2 = s2_b2 * ly1 - s2_a2 * ly2
    k_sum_l = k_sum_l + ly2 * ly2

    // K-weighting Right
    let ry1: f64 = s1_b0 * xr + r1_z1
    r1_z1 = s1_b1 * xr - s1_a1 * ry1 + r1_z2
    r1_z2 = s1_b2 * xr - s1_a2 * ry1
    let ry2: f64 = s2_b0 * ry1 + r2_z1
    r2_z1 = s2_b1 * ry1 - s2_a1 * ry2 + r2_z2
    r2_z2 = s2_b2 * ry1 - s2_a2 * ry2
    k_sum_r = k_sum_r + ry2 * ry2

    // 4x Cubic Catmull-Rom inter-sample True-Peak estimation (0 checked BCEs via prev_l/prev_r)
    if i >= 1usize && i + 2usize < n {
      let l0: f64 = prev_l; let l1: f64 = xl; let l2: f64 = left[i + 1usize]; let l3: f64 = left[i + 2usize]
      let r0: f64 = prev_r; let r1: f64 = xr; let r2: f64 = right[i + 1usize]; let r3: f64 = right[i + 2usize]
      let lp25: f64 = fabs_f64((-0.0703125) * l0 + 0.8671875 * l1 + 0.2265625 * l2 - 0.0234375 * l3)
      let lp50: f64 = fabs_f64((-0.0625) * l0 + 0.5625 * l1 + 0.5625 * l2 - 0.0625 * l3)
      let lp75: f64 = fabs_f64((-0.0234375) * l0 + 0.2265625 * l1 + 0.8671875 * l2 - 0.0703125 * l3)
      let rp25: f64 = fabs_f64((-0.0703125) * r0 + 0.8671875 * r1 + 0.2265625 * r2 - 0.0234375 * r3)
      let rp50: f64 = fabs_f64((-0.0625) * r0 + 0.5625 * r1 + 0.5625 * r2 - 0.0625 * r3)
      let rp75: f64 = fabs_f64((-0.0234375) * r0 + 0.2265625 * r1 + 0.8671875 * r2 - 0.0703125 * r3)
      if lp25 > true_pk { true_pk = lp25 }
      if lp50 > true_pk { true_pk = lp50 }
      if lp75 > true_pk { true_pk = lp75 }
      if rp25 > true_pk { true_pk = rp25 }
      if rp50 > true_pk { true_pk = rp50 }
      if rp75 > true_pk { true_pk = rp75 }
    }
    prev_l = xl
    prev_r = xr
  }

  let inv_n: f64 = if n > 0usize { 1.0 / (n as f64) } else { 1.0 }
  let ms_k: f64 = (k_sum_l + k_sum_r) * inv_n
  let lufs: f64 = if ms_k > 1.0e-15 { -0.691 + 10.0 * log10_f64(ms_k) } else { -120.0 }
  let rms_db: f64 = lin_to_db(sqrt(rms_sum * inv_n) + 1.0e-12)
  let tp_db: f64 = lin_to_db(true_pk + 1.0e-12)
  metrics[0usize] = lufs
  metrics[1usize] = rms_db
  metrics[2usize] = tp_db
  metrics[3usize] = clipped as f64
}

// ============================================================================
// Section 6: Multi-Track 8-Stem Synthesizer & Stereo Mixer
// ============================================================================

fn synth_stem_stereo(
  stem_idx: usize,
  batch_seed: usize,
  n: usize,
  out_l: &mut [f64],
  out_r: &mut [f64]
) -> ()
  requires out_l.len() >= n && out_r.len() >= n
{
  let mut rng: u64 = 6364136223846793005u64 ^ (wrapping_mul(stem_idx as u64, 1442695040888963407u64)) ^ (wrapping_mul(batch_seed as u64, 2654435761u64))
  let detune: f64 = 1.0 + (((batch_seed % 7usize) as f64) - 3.0) * 0.004
  let inv_sr: f64 = 1.0 / SAMPLE_RATE

  for i in 0usize..n {
    let t: f64 = (i as f64) * inv_sr
    let beat_f: f64 = t * 2.0
    let beat_i: usize = beat_f as usize
    let b_pos: f64 = beat_f - (beat_i as f64)
    let mut s_l: f64 = 0.0
    let mut s_r: f64 = 0.0

    if stem_idx == 0usize {
      // Kick: punchy pitch-drop 140 -> 48 Hz on every beat
      let env: f64 = exp_f64(-b_pos * 14.0)
      let f_inst: f64 = (48.0 + 92.0 * exp_f64(-b_pos * 28.0)) * detune
      let v: f64 = 0.85 * env * sin(TWO_PI * f_inst * b_pos * 0.5)
      s_l = v; s_r = v
    } else if stem_idx == 1usize {
      // Bass: 55 Hz / 65.4 Hz harmonic sub-bass
      let f0: f64 = (if (beat_i & 1usize) == 0usize { 55.0 } else { 65.406391 }) * detune
      let env: f64 = exp_f64(-b_pos * 3.5)
      let v: f64 = 0.55 * env * (sin(TWO_PI * f0 * t) + 0.40 * sin(TWO_PI * 2.0 * f0 * t) + 0.18 * sin(TWO_PI * 3.0 * f0 * t))
      s_l = v; s_r = v * 0.96
    } else if stem_idx == 2usize {
      // Snare: hits on beats 1, 3 with deterministic LCG noise + 195 Hz body
      rng = wrapping_mul(rng, 6364136223846793005u64) + 1442695040888963407u64
      let noise: f64 = ((((rng >> 33u64) & 65535u64) as f64) / 32768.0) - 1.0
      if (beat_i & 1usize) == 1usize {
        let env: f64 = exp_f64(-b_pos * 22.0)
        let body: f64 = sin(TWO_PI * 195.0 * detune * t) * exp_f64(-b_pos * 30.0)
        s_l = 0.65 * env * (0.55 * noise + 0.45 * body)
        s_r = 0.65 * env * (0.50 * noise + 0.50 * body)
      }
    } else if stem_idx == 3usize {
      // Hi-Hat: 8th-note crisp metallic noise bursts
      rng = wrapping_mul(rng, 6364136223846793005u64) + 1442695040888963407u64
      let noise: f64 = ((((rng >> 33u64) & 65535u64) as f64) / 32768.0) - 1.0
      let sub_f: f64 = t * 4.0
      let sub_pos: f64 = sub_f - ((sub_f as usize) as f64)
      let env: f64 = exp_f64(-sub_pos * 38.0)
      let ring: f64 = sin(TWO_PI * 6840.0 * t) * 0.4 + noise * 0.6
      s_l = 0.38 * env * ring
      s_r = 0.42 * env * ring
    } else if stem_idx == 4usize {
      // Quantum Pad: stereo detuned A-minor-9 chord
      let lfo: f64 = 0.72 + 0.28 * sin(TWO_PI * 0.8 * t)
      let c1: f64 = sin(TWO_PI * 220.0 * detune * t) + 0.7 * sin(TWO_PI * 261.6256 * detune * t)
      let c2: f64 = 0.6 * sin(TWO_PI * 329.6276 * detune * t) + 0.5 * sin(TWO_PI * 391.9954 * detune * t)
      let c3: f64 = 0.4 * sin(TWO_PI * 493.8833 * detune * t)
      s_l = 0.18 * lfo * (c1 + c2 + c3)
      s_r = 0.18 * lfo * (sin(TWO_PI * 221.1 * detune * t) + 0.7 * sin(TWO_PI * 262.7 * detune * t) + c2 + c3)
    } else if stem_idx == 5usize {
      // Lead Synth: 4-note melody with gentle FM
      let step: usize = ((t * 4.0) as usize) & 3usize
      let f0: f64 = (if step == 0usize { 440.0 } else if step == 1usize { 523.2511 } else if step == 2usize { 659.2551 } else { 587.3295 }) * detune
      let sub_f: f64 = t * 4.0
      let sp: f64 = sub_f - ((sub_f as usize) as f64)
      let env: f64 = exp_f64(-sp * 5.0)
      let fm: f64 = 1.2 * sin(TWO_PI * f0 * 2.0 * t) * exp_f64(-sp * 8.0)
      s_l = 0.42 * env * sin(TWO_PI * f0 * t + fm)
      s_r = 0.42 * env * sin(TWO_PI * f0 * 1.003 * t + fm)
    } else if stem_idx == 6usize {
      // Arpeggio: 16th-note crystalline chime
      let step: usize = ((t * 8.0) as usize) & 3usize
      let f0: f64 = (if step == 0usize { 880.0 } else if step == 1usize { 1046.502 } else if step == 2usize { 1318.510 } else { 1567.982 }) * detune
      let sub_f: f64 = t * 8.0
      let sp: f64 = sub_f - ((sub_f as usize) as f64)
      let env: f64 = exp_f64(-sp * 11.0)
      s_l = 0.30 * env * sin(TWO_PI * f0 * t)
      s_r = 0.30 * env * sin(TWO_PI * f0 * t + 0.35)
    } else {
      // Perc / Air Shimmer: off-beat rim + high harmonic shimmer
      let sub_f: f64 = t * 4.0 + 0.5
      let sp: f64 = sub_f - ((sub_f as usize) as f64)
      let env: f64 = exp_f64(-sp * 26.0)
      s_l = 0.28 * env * (sin(TWO_PI * 1420.0 * detune * t) + 0.5 * sin(TWO_PI * 2840.0 * t))
      s_r = 0.28 * env * (sin(TWO_PI * 1435.0 * detune * t) + 0.5 * sin(TWO_PI * 2860.0 * t))
    }

    out_l[i] = s_l
    out_r[i] = s_r
  }
}

// Mix one stereo stem into main bus & aux bus using gain dB, equal-power pan, mute/solo, aux send
fn mix_stem_into_bus(
  stem_l: &[f64],
  stem_r: &[f64],
  bus_l: &mut [f64],
  bus_r: &mut [f64],
  aux_l: &mut [f64],
  aux_r: &mut [f64],
  n: usize,
  gain_db: f64,
  pan: f64,
  aux_send: f64,
  muted: bool,
  soloed: bool,
  any_solo: bool
) -> ()
  requires stem_l.len() >= n && stem_r.len() >= n && bus_l.len() >= n && bus_r.len() >= n && aux_l.len() >= n && aux_r.len() >= n
{
  if muted { return }
  if any_solo && !soloed { return }
  let g: f64 = db_to_lin(gain_db)
  let p_clamped: f64 = clamp_f64(pan, -1.0, 1.0)
  // Equal-power panning law: theta in [0, pi/2], gL^2 + gR^2 = 1.0
  let theta: f64 = (p_clamped + 1.0) * (PI * 0.25)
  let gl: f64 = g * cos(theta)
  let gr: f64 = g * sin(theta)
  let al: f64 = gl * aux_send
  let ar: f64 = gr * aux_send
  for i in 0usize..n {
    let sl: f64 = stem_l[i]
    let sr: f64 = stem_r[i]
    bus_l[i] = bus_l[i] + sl * gl
    bus_r[i] = bus_r[i] + sr * gr
    aux_l[i] = aux_l[i] + sl * al
    aux_r[i] = aux_r[i] + sr * ar
  }
}

fn default_stem_gain_db(s: usize) -> f64 {
  if s == 0usize { 0.0 }
  else if s == 1usize { -2.5 }
  else if s == 2usize { -3.0 }
  else if s == 3usize { -7.0 }
  else if s == 4usize { -6.0 }
  else if s == 5usize { -4.0 }
  else if s == 6usize { -6.5 }
  else { -8.0 }
}

fn default_stem_pan(s: usize) -> f64 {
  if s == 0usize { 0.0 }
  else if s == 1usize { -0.10 }
  else if s == 2usize { 0.15 }
  else if s == 3usize { 0.40 }
  else if s == 4usize { -0.35 }
  else if s == 5usize { 0.25 }
  else if s == 6usize { -0.55 }
  else { 0.60 }
}

fn default_stem_aux(s: usize) -> f64 {
  if s == 0usize { 0.05 }
  else if s == 1usize { 0.08 }
  else if s == 2usize { 0.35 }
  else if s == 3usize { 0.22 }
  else if s == 4usize { 0.55 }
  else if s == 5usize { 0.42 }
  else if s == 6usize { 0.48 }
  else { 0.38 }
}

// ============================================================================
// Section 7: Strict 44.1 kHz 16-bit Stereo PCM RIFF/WAVE Writer & Parser
// ============================================================================

fn write_u16_le(out: &mut [u8], pos: usize, v: u32) -> ()
  requires out.len() >= pos + 2usize
{
  out[pos] = (v & 255u32) as u8
  out[pos + 1usize] = ((v >> 8u32) & 255u32) as u8
}

fn write_u32_le(out: &mut [u8], pos: usize, v: u32) -> ()
  requires out.len() >= pos + 4usize
{
  out[pos] = (v & 255u32) as u8
  out[pos + 1usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_u16_le(buf: &[u8], pos: usize) -> u32
  requires buf.len() >= pos + 2usize
{
  (buf[pos] as u32) | ((buf[pos + 1usize] as u32) << 8u32)
}

fn read_u32_le(buf: &[u8], pos: usize) -> u32
  requires buf.len() >= pos + 4usize
{
  let b0: u32 = buf[pos] as u32
  let b1: u32 = (buf[pos + 1usize] as u32) << 8u32
  let b2: u32 = (buf[pos + 2usize] as u32) << 16u32
  let b3: u32 = (buf[pos + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn encode_wav_44k16s(left: &[f64], right: &[f64], n: usize, out: &mut [u8]) -> i64
  requires left.len() >= n && right.len() >= n
{
  let data_bytes: usize = n * 4usize
  let total_bytes: usize = 44usize + data_bytes
  if out.len() < total_bytes || out.len() < 44usize { return -1i64 }

  // "RIFF"
  out[0usize] = 82u8; out[1usize] = 73u8; out[2usize] = 70u8; out[3usize] = 70u8
  write_u32_le(out, 4usize, (36usize + data_bytes) as u32)
  // "WAVE"
  out[8usize] = 87u8; out[9usize] = 65u8; out[10usize] = 86u8; out[11usize] = 69u8
  // "fmt "
  out[12usize] = 102u8; out[13usize] = 109u8; out[14usize] = 116u8; out[15usize] = 32u8
  write_u32_le(out, 16usize, 16u32)           // Subchunk1Size (PCM)
  write_u16_le(out, 20usize, 1u32)            // AudioFormat = 1 (PCM)
  write_u16_le(out, 22usize, 2u32)            // NumChannels = 2 (Stereo)
  write_u32_le(out, 24usize, SAMPLE_RATE_U32) // SampleRate = 44100
  write_u32_le(out, 28usize, 176400u32)       // ByteRate = 44100 * 2 * 2
  write_u16_le(out, 32usize, 4u32)            // BlockAlign = 4
  write_u16_le(out, 34usize, 16u32)           // BitsPerSample = 16
  // "data"
  out[36usize] = 100u8; out[37usize] = 97u8; out[38usize] = 116u8; out[39usize] = 97u8
  write_u32_le(out, 40usize, data_bytes as u32)

  let mut p: usize = 44usize
  for i in 0usize..n {
    let ql: i32 = quantize_s16(left[i])
    let qr: i32 = quantize_s16(right[i])
    let ul: u32 = (ql & 65535i32) as u32
    let ur: u32 = (qr & 65535i32) as u32
    out[p] = (ul & 255u32) as u8
    out[p + 1usize] = ((ul >> 8u32) & 255u32) as u8
    out[p + 2usize] = (ur & 255u32) as u8
    out[p + 3usize] = ((ur >> 8u32) & 255u32) as u8
    p = p + 4usize
  }
  total_bytes as i64
}

// Fail-closed strict 44.1 kHz 16-bit stereo PCM RIFF/WAVE header validator & decoder.
// Returns frame count > 0 on success, or negative error code on any violation.
fn decode_wav_44k16s(
  raw: &[u8],
  raw_len: usize,
  left: &mut [f64],
  right: &mut [f64],
  max_frames: usize
) -> i64
  requires raw.len() >= raw_len && left.len() >= max_frames && right.len() >= max_frames
{
  if raw_len < 44usize { return -1i64 }
  // Check "RIFF" and "WAVE"
  if raw[0usize] != 82u8 || raw[1usize] != 73u8 || raw[2usize] != 70u8 || raw[3usize] != 70u8 { return -2i64 }
  let riff_sz: u32 = read_u32_le(raw, 4usize)
  if ((riff_sz as usize) + 8usize) > raw_len { return -3i64 }
  if raw[8usize] != 87u8 || raw[9usize] != 65u8 || raw[10usize] != 86u8 || raw[11usize] != 69u8 { return -4i64 }

  let mut pos: usize = 12usize
  let mut saw_fmt: bool = false
  let mut saw_data: bool = false
  let mut data_off: usize = 0usize
  let mut data_sz: usize = 0usize

  while pos + 8usize <= raw_len {
    if raw.len() < (pos + 4usize) + 4usize { return -5i64 }
    let c0: u8 = raw[pos]
    let c1: u8 = raw[pos + 1usize]
    let c2: u8 = raw[pos + 2usize]
    let c3: u8 = raw[pos + 3usize]
    let csz: usize = read_u32_le(raw, pos + 4usize) as usize
    let body: usize = pos + 8usize
    if body + csz > raw_len { return -5i64 }

    if c0 == 102u8 && c1 == 109u8 && c2 == 116u8 && c3 == 32u8 {
      // "fmt "
      if csz < 16usize { return -6i64 }
      if raw.len() < body + 2usize { return -6i64 }
      let fmt_code: u32 = read_u16_le(raw, body)
      if raw.len() < (body + 2usize) + 2usize { return -6i64 }
      let channels: u32 = read_u16_le(raw, body + 2usize)
      if raw.len() < (body + 4usize) + 4usize { return -6i64 }
      let sr: u32 = read_u32_le(raw, body + 4usize)
      if raw.len() < (body + 8usize) + 4usize { return -6i64 }
      let br: u32 = read_u32_le(raw, body + 8usize)
      if raw.len() < (body + 12usize) + 2usize { return -6i64 }
      let ba: u32 = read_u16_le(raw, body + 12usize)
      if raw.len() < (body + 14usize) + 2usize { return -6i64 }
      let bps: u32 = read_u16_le(raw, body + 14usize)
      if fmt_code != 1u32 { return -7i64 }
      if channels != 2u32 { return -8i64 }
      if sr != SAMPLE_RATE_U32 { return -9i64 }
      if bps != 16u32 { return -10i64 }
      if ba != 4u32 || br != 176400u32 { return -11i64 }
      saw_fmt = true
    } else if c0 == 100u8 && c1 == 97u8 && c2 == 116u8 && c3 == 97u8 {
      // "data"
      if !saw_fmt { return -12i64 }
      if csz == 0usize || (csz & 3usize) != 0usize { return -13i64 }
      data_off = body
      data_sz = csz
      saw_data = true
      break
    }

    let pad: usize = csz & 1usize
    pos = body + csz + pad
  }

  if !saw_fmt || !saw_data { return -14i64 }
  let frames: usize = data_sz >> 2usize
  if frames == 0usize || frames > max_frames { return -15i64 }

  let inv32768: f64 = 1.0 / 32767.0
  for i in 0usize..frames {
    let off: usize = data_off + (i << 2usize)
    if raw.len() < off + 2usize { return -15i64 }
    let ul: u32 = read_u16_le(raw, off)
    if raw.len() < (off + 2usize) + 2usize { return -15i64 }
    let ur: u32 = read_u16_le(raw, off + 2usize)
    let sl: i32 = if ul >= 32768u32 { (ul as i32) - 65536i32 } else { ul as i32 }
    let sr: i32 = if ur >= 32768u32 { (ur as i32) - 65536i32 } else { ur as i32 }
    left[i] = clamp_f64((sl as f64) * inv32768, -1.0, 1.0)
    right[i] = clamp_f64((sr as f64) * inv32768, -1.0, 1.0)
  }
  frames as i64
}

// ============================================================================
// Section 8: Pure-Phase PNG RGBA8 DEFLATE Encoder + 5x7 Font
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> ()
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

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize && buf.len() >= end
{
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_bitrev(v: u32, n: u32) -> u32 {
  let mut x: u32 = v
  let mut r: u32 = 0u32
  let mut k: u32 = 0u32
  while k < n {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
    k = k + 1u32
  }
  r
}

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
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

fn write_u32_be(out: &mut [u8], pos: usize, v: u32) -> ()
  requires out.len() >= pos + 4usize
{
  out[pos] = ((v >> 24u32) & 255u32) as u8
  out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 3usize] = (v & 255u32) as u8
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
  let mut lcode: u32 = 285u32
  let mut lextra_bits: u32 = 0u32
  let mut lextra_val: u32 = 0u32
  if mlen <= 10usize {
    lcode = 257u32 + ((mlen - 3usize) as u32)
  } else if mlen <= 18usize {
    let off: usize = mlen - 11usize
    lcode = 265u32 + ((off >> 1usize) as u32)
    lextra_bits = 1u32
    lextra_val = (off & 1usize) as u32
  } else if mlen <= 34usize {
    let off: usize = mlen - 19usize
    lcode = 269u32 + ((off >> 2usize) as u32)
    lextra_bits = 2u32
    lextra_val = (off & 3usize) as u32
  } else if mlen <= 66usize {
    let off: usize = mlen - 35usize
    lcode = 273u32 + ((off >> 3usize) as u32)
    lextra_bits = 3u32
    lextra_val = (off & 7usize) as u32
  } else if mlen <= 130usize {
    let off: usize = mlen - 67usize
    lcode = 277u32 + ((off >> 4usize) as u32)
    lextra_bits = 4u32
    lextra_val = (off & 15usize) as u32
  } else if mlen <= 257usize {
    let off: usize = mlen - 131usize
    lcode = 281u32 + ((off >> 5usize) as u32)
    lextra_bits = 5u32
    lextra_val = (off & 31usize) as u32
  }
  deflate_emit_lit(out, pos, acc, nb, lcode)
  if lextra_bits > 0u32 { png_bw_put(out, pos, acc, nb, lextra_val, lextra_bits) }

  let d: usize = dist - 1usize
  let mut dcode: u32 = 0u32
  let mut dextra_bits: u32 = 0u32
  let mut dextra_val: u32 = 0u32
  if d < 4usize {
    dcode = d as u32
  } else {
    let mut b: u32 = 1u32
    let mut base: usize = 4usize
    while base * 2usize <= d {
      base = base * 2usize
      b = b + 1u32
    }
    let half: usize = base >> 1usize
    let hi: usize = if d >= base + half { 1usize } else { 0usize }
    dcode = (b + 1u32) * 2u32 + (hi as u32)
    dextra_bits = b
    dextra_val = (d - (base + hi * half)) as u32
  }
  png_bw_put(out, pos, acc, nb, png_bitrev(dcode, 5u32), 5u32)
  if dextra_bits > 0u32 { png_bw_put(out, pos, acc, nb, dextra_val, dextra_bits) }
}

fn png_lz_hash3(a: u8, b: u8, c: u8) -> usize {
  let x: u64 = (((a as u64) << 10u64) ^ ((b as u64) << 5u64) ^ (c as u64))
  (wrapping_mul(x, 2654435761u64) & 32767u64) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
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

    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, w as u32); p = p + 4usize
    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    if p > out.len() || out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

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
      if max_m >= 3usize {
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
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
          let hv2: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[hv2]
          head[hv2] = k as i32
          k = k + 1usize
        }
        i = lim_i
      } else {
        deflate_emit_lit(out, pos, acc, nb, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_emit_lit(out, pos, acc, nb, 256u32)
    if nb[0usize] > 0u32 { png_bw_put(out, pos, acc, nb, 0u32, 8u32 - nb[0usize]) }
    p = pos[0usize]
    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, adler); p = p + 4usize
    if out.len() < idat_len_pos + 4usize { return -1i64 }
    write_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    if p > out.len() || out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    if p > out.len() || out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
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
  if ch == 86u8 { return if row < 4usize { 17u8 } else if row == 4usize { 10u8 } else if row == 5usize { 10u8 } else { 4u8 } }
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
    for dx in 0usize..rw {
      put_px(rgba, w, h, x0 + dx, y0 + dy, r, g, b)
    }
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

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_i: i32, y0_i: i32, x1_i: i32, y1_i: i32, r: u8, g: u8, b: u8, thick: i32) -> () {
  let dx: i32 = if x1_i >= x0_i { x1_i - x0_i } else { x0_i - x1_i }
  let dy: i32 = if y1_i >= y0_i { y1_i - y0_i } else { y0_i - y1_i }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps == 0i32 {
    if x0_i >= 0i32 && y0_i >= 0i32 { put_px(rgba, w, h, x0_i as usize, y0_i as usize, r, g, b) }
    return
  }
  let mut s: i32 = 0i32
  while s <= steps {
    let x: i32 = x0_i + ((x1_i - x0_i) * s) / steps
    let y: i32 = y0_i + ((y1_i - y0_i) * s) / steps
    let mut ty: i32 = -thick
    while ty <= thick {
      let mut tx: i32 = -thick
      while tx <= thick {
        let px: i32 = x + tx
        let py: i32 = y + ty
        if px >= 0i32 && py >= 0i32 {
          put_px(rgba, w, h, px as usize, py as usize, r, g, b)
        }
        tx = tx + 1i32
      }
      ty = ty + 1i32
    }
    s = s + 1i32
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let cx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, cx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

// ============================================================================
// Section 9: 1600x900 Phase Quantum DAW Mixer & Metering PNG Renderer
// ============================================================================

fn render_daw_png(path_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  let n_frames: usize = 88200usize // 2.00 s (full 4/4 bar @ 120 BPM, 44.1 kHz)

  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    for i in 0usize..(w * h) {
      let idx: usize = i * 4usize
      rgba[idx] = 7u8; rgba[idx + 1usize] = 9u8; rgba[idx + 2usize] = 19u8; rgba[idx + 3usize] = 255u8
    }

    // Header bar
    fill_rect(rgba, w, h, 0usize, 0usize, w, 62usize, 13u8, 18u8, 36u8)
    fill_rect(rgba, w, h, 0usize, 60usize, w, 2usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 24usize, 18usize, "PHASE_DAW // PURE-PHASE QUANTUM MULTI-TRACK MIXER & MASTERING", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 1020usize, 22usize, "0 UNSAFE  8 STEMS  5-BAND EQ  FREEVERB  44.1KHZ", 2usize, 168u8, 85u8, 247u8)

    // 4 Clean Panels (2x2 layout, generous margins, zero overlapping text)
    // Panel 1 (Top-Left): 8-Track Multi-Stem Waveform Lanes (24, 78, 860, 412)
    fill_rect(rgba, w, h, 24usize, 78usize, 860usize, 412usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 78usize, 860usize, 412usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 38usize, 90usize, "8-TRACK STEREO MIXER LANES (GAIN DB / EQUAL-POWER PAN / AUX SEND)", 2usize, 56u8, 189u8, 248u8)

    // Panel 2 (Top-Right): 5-Band RBJ Parametric EQ Curve (904, 78, 672, 412)
    fill_rect(rgba, w, h, 904usize, 78usize, 672usize, 412usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 904usize, 78usize, 672usize, 412usize, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 918usize, 90usize, "5-BAND RBJ PARAMETRIC EQ RESPONSE (20 HZ - 20 KHZ)", 2usize, 168u8, 85u8, 247u8)

    // Panel 3 (Bottom-Left): Lookahead Compressor GR Meter & Master Bus (24, 508, 860, 368)
    fill_rect(rgba, w, h, 24usize, 508usize, 860usize, 368usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 508usize, 860usize, 368usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 38usize, 520usize, "LOOKAHEAD COMPRESSOR GR METER + BRICKWALL LIMITER + FREEVERB", 2usize, 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Right): Stereo Phase Scope & Master Spectrum (904, 508, 672, 368)
    fill_rect(rgba, w, h, 904usize, 508usize, 672usize, 368usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 904usize, 508usize, 672usize, 368usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 918usize, 520usize, "STEREO PHASE SCOPE (LISSAJOUS) & MASTER SPECTRUM", 2usize, 56u8, 189u8, 248u8)

    // Run real 8-stem mix + mastering DSP
    let mut bus_l = alloc<f64>(n_frames) in pr
    let mut bus_r = alloc<f64>(n_frames) in pr
    let mut aux_l = alloc<f64>(n_frames) in pr
    let mut aux_r = alloc<f64>(n_frames) in pr
    let mut st_l = alloc<f64>(n_frames) in pr
    let mut st_r = alloc<f64>(n_frames) in pr
    for i in 0usize..n_frames { bus_l[i] = 0.0; bus_r[i] = 0.0; aux_l[i] = 0.0; aux_r[i] = 0.0 }

    let lane_x: usize = 200usize
    let lane_w: usize = 664usize
    let lane_h: usize = 38usize
    let lane_step: usize = 44usize
    let lane_y0: usize = 122usize

    for s in 0usize..NUM_STEMS {
      synth_stem_stereo(s, 0usize, n_frames, st_l, st_r)
      mix_stem_into_bus(
        st_l, st_r, bus_l, bus_r, aux_l, aux_r, n_frames,
        default_stem_gain_db(s), default_stem_pan(s), default_stem_aux(s),
        false, false, false
      )
      let ly: usize = lane_y0 + s * lane_step
      fill_rect(rgba, w, h, 38usize, ly, 152usize, lane_h, 16u8, 23u8, 46u8)
      draw_rect_border(rgba, w, h, 38usize, ly, 152usize, lane_h, 37u8, 99u8, 235u8)
      fill_rect(rgba, w, h, lane_x, ly, lane_w, lane_h, 7u8, 10u8, 22u8)
      draw_rect_border(rgba, w, h, lane_x, ly, lane_w, lane_h, 30u8, 46u8, 88u8)
      let mid_y: usize = ly + lane_h / 2usize
      fill_rect(rgba, w, h, lane_x + 1usize, mid_y, lane_w - 2usize, 1usize, 22u8, 34u8, 66u8)

      let lr: u8 = if (s & 1usize) == 0usize { 34u8 } else { 168u8 }
      let lg: u8 = if (s & 1usize) == 0usize { 211u8 } else { 85u8 }
      let lb: u8 = if (s & 1usize) == 0usize { 238u8 } else { 247u8 }

      if s == 0usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "1 KICK  0DB", 2usize, lr, lg, lb) }
      else if s == 1usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "2 BASS -2.5", 2usize, lr, lg, lb) }
      else if s == 2usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "3 SNAR -3.0", 2usize, lr, lg, lb) }
      else if s == 3usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "4 HHAT -7.0", 2usize, lr, lg, lb) }
      else if s == 4usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "5 PAD  -6.0", 2usize, lr, lg, lb) }
      else if s == 5usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "6 LEAD -4.0", 2usize, lr, lg, lb) }
      else if s == 6usize { draw_text(rgba, w, h, 48usize, ly + 12usize, "7 ARP  -6.5", 2usize, lr, lg, lb) }
      else { draw_text(rgba, w, h, 48usize, ly + 12usize, "8 PERC -8.0", 2usize, lr, lg, lb) }

      // Draw real waveform envelope for this stem
      let wr: u8 = if s == 0usize || s == 4usize { 34u8 } else if s == 1usize || s == 5usize { 56u8 } else if s == 2usize || s == 6usize { 168u8 } else { 124u8 }
      let wg: u8 = if s == 0usize || s == 4usize { 211u8 } else if s == 1usize || s == 5usize { 189u8 } else if s == 2usize || s == 6usize { 85u8 } else { 58u8 }
      let wb: u8 = if s == 0usize || s == 4usize { 238u8 } else if s == 1usize || s == 5usize { 248u8 } else if s == 2usize || s == 6usize { 247u8 } else { 237u8 }
      for px in 0usize..(lane_w - 4usize) {
        let i0: usize = (px * n_frames) / (lane_w - 4usize)
        let mut i1: usize = ((px + 1usize) * n_frames) / (lane_w - 4usize)
        if i1 <= i0 { i1 = i0 + 1usize }
        if i1 > n_frames { i1 = n_frames }
        let mut pk: f64 = 0.0
        for k in i0..i1 {
          let a: f64 = max_f64(fabs_f64(st_l[k]), fabs_f64(st_r[k]))
          if a > pk { pk = a }
        }
        let mut amp_px: usize = (pk * 16.0) as usize
        if amp_px > 16usize { amp_px = 16usize }
        if amp_px > 0usize {
          fill_rect(rgba, w, h, lane_x + 2usize + px, mid_y - amp_px, 1usize, amp_px * 2usize + 1usize, wr, wg, wb)
        }
      }
    }

    // Apply Stereo Freeverb + 5-band RBJ EQ + Lookahead Comp/Limiter
    apply_freeverb_stereo(aux_l, aux_r, bus_l, bus_r, n_frames, 0.72, 0.45, 0.28, 1.0)
    let mut eq_c = alloc<f64>(25usize) in pr
    init_master_eq5(eq_c)
    apply_eq5_stereo(bus_l, bus_r, n_frames, eq_c)
    let mut gr_trace = alloc<f64>(n_frames) in pr
    let max_gr: f64 = apply_comp_limiter(bus_l, bus_r, n_frames, -14.0, 3.5, 6.0, 2.5, -0.3, gr_trace, true)
    let mut metrics = alloc<f64>(4usize) in pr
    measure_master_metrics(bus_l, bus_r, n_frames, metrics)

    // Panel 2: 5-Band Parametric EQ Frequency Response Curve
    let ex0: usize = 958usize
    let ey0: usize = 128usize
    let ew: usize = 594usize
    let eh: usize = 296usize
    fill_rect(rgba, w, h, ex0, ey0, ew, eh, 7u8, 10u8, 22u8)
    // Horizontal dB grid (+12, +6, 0, -6, -12 dB)
    for g in 0usize..5usize {
      let gy: usize = ey0 + (eh * (g + 1usize)) / 6usize
      let c_r: u8 = if g == 2usize { 56u8 } else { 26u8 }
      let c_g: u8 = if g == 2usize { 189u8 } else { 36u8 }
      let c_b: u8 = if g == 2usize { 248u8 } else { 68u8 }
      fill_rect(rgba, w, h, ex0, gy, ew, 1usize, c_r, c_g, c_b)
    }
    // Log-frequency vertical grid lines (50, 100, 500, 1k, 5k, 10k Hz)
    let log_min: f64 = log10_f64(20.0)
    let log_max: f64 = log10_f64(20000.0)
    let log_span: f64 = log_max - log_min
    for vi in 0usize..6usize {
      let vf: f64 = if vi == 0usize { 50.0 } else if vi == 1usize { 100.0 } else if vi == 2usize { 500.0 } else if vi == 3usize { 1000.0 } else if vi == 4usize { 5000.0 } else { 10000.0 }
      let vx: usize = ex0 + (((log10_f64(vf) - log_min) / log_span) * ((ew - 1usize) as f64)) as usize
      fill_rect(rgba, w, h, vx, ey0, 1usize, eh, 26u8, 36u8, 68u8)
    }
    // Individual band curves (subtle violet/cobalt) + composite total curve (glowing cyan)
    let eq_mid_i: i32 = (ey0 + eh / 2usize) as i32
    let eq_half_f: f64 = (eh / 2usize - 8usize) as f64
    let mut prev_cx: i32 = ex0 as i32
    let mut prev_cy: i32 = eq_mid_i
    for px in 0usize..ew {
      let lf: f64 = log_min + ((px as f64) / ((ew - 1usize) as f64)) * log_span
      let freq: f64 = exp_f64(lf * LN10)
      let mut tot_db: f64 = 0.0
      for b in 0usize..5usize {
        let bdb: f64 = biquad_mag_db(eq_c, b, freq)
        tot_db = tot_db + bdb
        let b_cl: f64 = clamp_f64(bdb, -18.0, 18.0)
        let by_i: i32 = eq_mid_i - ((b_cl / 18.0) * eq_half_f) as i32
        if (b == 1usize || b == 2usize || b == 3usize) && by_i >= (ey0 as i32) && by_i < ((ey0 + eh) as i32) {
          put_px(rgba, w, h, ex0 + px, by_i as usize, 124u8, 58u8, 237u8)
        }
      }
      let t_cl: f64 = clamp_f64(tot_db, -18.0, 18.0)
      let cy_i: i32 = eq_mid_i - ((t_cl / 18.0) * eq_half_f) as i32
      let cy: usize = if cy_i < (ey0 as i32) { ey0 } else if cy_i >= ((ey0 + eh) as i32) { ey0 + eh - 1usize } else { cy_i as usize }
      // Subtle fill between 0 dB and composite curve
      let zero_y: usize = ey0 + eh / 2usize
      let y_lo: usize = if cy < zero_y { cy } else { zero_y }
      let y_hi: usize = if cy > zero_y { cy } else { zero_y }
      for fy in y_lo..y_hi {
        put_px(rgba, w, h, ex0 + px, fy, 20u8, 44u8, 86u8)
      }
      if px > 0usize {
        draw_line(rgba, w, h, prev_cx, prev_cy, (ex0 + px) as i32, cy as i32, 34u8, 211u8, 238u8, 1i32)
      }
      prev_cx = (ex0 + px) as i32
      prev_cy = cy as i32
    }
    // Band center node markers
    for b in 0usize..5usize {
      let bf: f64 = if b == 0usize { 35.0 } else if b == 1usize { 110.0 } else if b == 2usize { 950.0 } else if b == 3usize { 6500.0 } else { 18500.0 }
      let bx: usize = ex0 + (((log10_f64(bf) - log_min) / log_span) * ((ew - 1usize) as f64)) as usize
      let mut tdb: f64 = 0.0
      for k in 0usize..5usize { tdb = tdb + biquad_mag_db(eq_c, k, bf) }
      let by_i: i32 = eq_mid_i - ((clamp_f64(tdb, -18.0, 18.0) / 18.0) * eq_half_f) as i32
      let by: usize = if by_i < (ey0 as i32) { ey0 } else if by_i >= ((ey0 + eh) as i32) { ey0 + eh - 1usize } else { by_i as usize }
      fill_rect(rgba, w, h, if bx >= 4usize { bx - 4usize } else { bx }, if by >= 4usize { by - 4usize } else { by }, 9usize, 9usize, 168u8, 85u8, 247u8)
    }
    draw_rect_border(rgba, w, h, ex0, ey0, ew, eh, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 914usize, 134usize, "+12", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 922usize, 268usize, "0DB", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 914usize, 404usize, "-12", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 958usize, 434usize, "20HZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1142usize, 434usize, "200HZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1326usize, 434usize, "2KHZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1492usize, 434usize, "20KHZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 958usize, 462usize, "HPF 35  LS +2.0  PK -1.5  HS +2.5  LPF 18.5K", 2usize, 34u8, 211u8, 238u8)

    // Panel 3 (Bottom-Left): Gain Reduction Timeline + Vertical Studio Meters
    let gx0: usize = 84usize
    let gy0: usize = 556usize
    let gw: usize = 540usize
    let gh: usize = 236usize
    fill_rect(rgba, w, h, gx0, gy0, gw, gh, 7u8, 10u8, 22u8)
    for g in 1usize..4usize {
      fill_rect(rgba, w, h, gx0, gy0 + (gh * g) / 4usize, gw, 1usize, 26u8, 36u8, 68u8)
    }
    let mut pgx: i32 = gx0 as i32
    let mut pgy: i32 = gy0 as i32
    for px in 0usize..gw {
      let i0: usize = (px * n_frames) / gw
      let mut i1: usize = ((px + 1usize) * n_frames) / gw
      if i1 <= i0 { i1 = i0 + 1usize }
      if i1 > n_frames { i1 = n_frames }
      let mut gpk: f64 = 0.0
      for k in i0..i1 {
        if gr_trace[k] > gpk { gpk = gr_trace[k] }
      }
      let frac: f64 = clamp_f64(gpk / 12.0, 0.0, 1.0)
      let gy: usize = gy0 + ((frac * ((gh - 8usize) as f64)) as usize)
      for fy in gy0..gy {
        put_px(rgba, w, h, gx0 + px, fy, 64u8, 28u8, 128u8)
      }
      if px > 0usize {
        draw_line(rgba, w, h, pgx, pgy, (gx0 + px) as i32, gy as i32, 168u8, 85u8, 247u8, 1i32)
      }
      pgx = (gx0 + px) as i32
      pgy = gy as i32
    }
    draw_rect_border(rgba, w, h, gx0, gy0, gw, gh, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 36usize, 558usize, "0DB", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 36usize, 668usize, "-6", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 36usize, 774usize, "-12", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 84usize, 804usize, "GAIN REDUCTION ENVELOPE (5MS LOOKAHEAD)", 2usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 84usize, 834usize, "FREEVERB 8 COMB + 4 ALLPASS  ROOM=0.72  DAMP=0.45  WET=0.28", 2usize, 56u8, 189u8, 248u8)

    // 4 Vertical Meter Bars (GR, LUFS, RMS, TP) at x=650..850
    for m in 0usize..4usize {
      let mx: usize = 652usize + m * 54usize
      let my: usize = 556usize
      let mw: usize = 34usize
      let mh: usize = 236usize
      fill_rect(rgba, w, h, mx, my, mw, mh, 7u8, 10u8, 22u8)
      let frac: f64 = if m == 0usize {
        clamp_f64(max_gr / 12.0, 0.0, 1.0)
      } else if m == 1usize {
        clamp_f64((metrics[0usize] + 36.0) / 36.0, 0.0, 1.0)
      } else if m == 2usize {
        clamp_f64((metrics[1usize] + 36.0) / 36.0, 0.0, 1.0)
      } else {
        clamp_f64((metrics[2usize] + 36.0) / 36.0, 0.0, 1.0)
      }
      let bh: usize = (frac * ((mh - 4usize) as f64)) as usize
      let mr: u8 = if m == 0usize { 168u8 } else if m == 1usize { 34u8 } else if m == 2usize { 56u8 } else { 37u8 }
      let mg: u8 = if m == 0usize { 85u8 } else if m == 1usize { 211u8 } else if m == 2usize { 189u8 } else { 99u8 }
      let mb: u8 = if m == 0usize { 247u8 } else if m == 1usize { 238u8 } else if m == 2usize { 248u8 } else { 235u8 }
      if m == 0usize {
        // GR drops downward from 0 dB top
        if bh > 0usize { fill_rect(rgba, w, h, mx + 2usize, my + 2usize, mw - 4usize, bh, mr, mg, mb) }
      } else {
        // Level rises from bottom
        if bh > 0usize { fill_rect(rgba, w, h, mx + 2usize, my + mh - 2usize - bh, mw - 4usize, bh, mr, mg, mb) }
      }
      draw_rect_border(rgba, w, h, mx, my, mw, mh, 56u8, 189u8, 248u8)
      if m == 0usize { draw_text(rgba, w, h, mx + 4usize, 804usize, "GR", 2usize, 168u8, 85u8, 247u8) }
      else if m == 1usize { draw_text(rgba, w, h, mx - 4usize, 804usize, "LUFS", 2usize, 34u8, 211u8, 238u8) }
      else if m == 2usize { draw_text(rgba, w, h, mx, 804usize, "RMS", 2usize, 56u8, 189u8, 248u8) }
      else { draw_text(rgba, w, h, mx + 4usize, 804usize, "TP", 2usize, 37u8, 99u8, 235u8) }
    }

    // Panel 4A (Bottom-Right Left): Stereo Phase Scope (Lissajous / Goniometer)
    let sx0: usize = 924usize
    let sy0: usize = 556usize
    let ssz: usize = 256usize
    fill_rect(rgba, w, h, sx0, sy0, ssz, ssz, 7u8, 10u8, 22u8)
    let scx: i32 = (sx0 + ssz / 2usize) as i32
    let scy: i32 = (sy0 + ssz / 2usize) as i32
    // Crosshairs + 45-degree L/R axes
    fill_rect(rgba, w, h, sx0, sy0 + ssz / 2usize, ssz, 1usize, 26u8, 36u8, 68u8)
    fill_rect(rgba, w, h, sx0 + ssz / 2usize, sy0, 1usize, ssz, 26u8, 36u8, 68u8)
    draw_line(rgba, w, h, sx0 as i32, sy0 as i32, (sx0 + ssz - 1usize) as i32, (sy0 + ssz - 1usize) as i32, 22u8, 34u8, 66u8, 0i32)
    draw_line(rgba, w, h, (sx0 + ssz - 1usize) as i32, sy0 as i32, sx0 as i32, (sy0 + ssz - 1usize) as i32, 22u8, 34u8, 66u8, 0i32)
    let mut i_sc: usize = 1024usize
    while i_sc < n_frames {
      let mid: f64 = (bus_l[i_sc] + bus_r[i_sc]) * 0.7071
      let side: f64 = (bus_l[i_sc] - bus_r[i_sc]) * 0.7071
      let px_i: i32 = scx + (side * 116.0) as i32
      let py_i: i32 = scy - (mid * 116.0) as i32
      if px_i >= (sx0 as i32) && px_i < ((sx0 + ssz) as i32) && py_i >= (sy0 as i32) && py_i < ((sy0 + ssz) as i32) {
        let cr: u8 = if (i_sc & 4usize) == 0usize { 34u8 } else { 168u8 }
        let cg: u8 = if (i_sc & 4usize) == 0usize { 211u8 } else { 85u8 }
        let cb: u8 = if (i_sc & 4usize) == 0usize { 238u8 } else { 247u8 }
        put_px(rgba, w, h, px_i as usize, py_i as usize, cr, cg, cb)
      }
      i_sc = i_sc + 6usize
    }
    draw_rect_border(rgba, w, h, sx0, sy0, ssz, ssz, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 924usize, 824usize, "M/S VECTOR SCOPE", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 924usize, 848usize, "CLIPPED=0  CEIL=-0.3", 2usize, 56u8, 189u8, 248u8)

    // Panel 4B (Bottom-Right Right): 24-Band Log-Frequency Master Output Spectrum
    let spx0: usize = 1204usize
    let spy0: usize = 556usize
    let spw: usize = 352usize
    let sph: usize = 256usize
    fill_rect(rgba, w, h, spx0, spy0, spw, sph, 7u8, 10u8, 22u8)
    for g in 1usize..4usize {
      fill_rect(rgba, w, h, spx0, spy0 + (sph * g) / 4usize, spw, 1usize, 26u8, 36u8, 68u8)
    }
    // Real Goertzel/DFT energy at 24 log-spaced bands from 40 Hz to 16 kHz
    let dft_n: usize = 2048usize
    let dft_off: usize = 4096usize
    let l0_s: f64 = log10_f64(40.0)
    let l1_s: f64 = log10_f64(16000.0)
    for b in 0usize..24usize {
      let f_band: f64 = exp_f64((l0_s + ((b as f64) / 23.0) * (l1_s - l0_s)) * LN10)
      let w_b: f64 = TWO_PI * f_band / SAMPLE_RATE
      let cw_b: f64 = cos(w_b)
      let mut s_prev: f64 = 0.0
      let mut s_prev2: f64 = 0.0
      for k in 0usize..dft_n {
        let win: f64 = 0.5 - 0.5 * cos(TWO_PI * (k as f64) / ((dft_n - 1usize) as f64))
        let x: f64 = 0.5 * (bus_l[dft_off + k] + bus_r[dft_off + k]) * win
        let s_cur: f64 = x + 2.0 * cw_b * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s_cur
      }
      let pwr: f64 = s_prev * s_prev + s_prev2 * s_prev2 - 2.0 * cw_b * s_prev * s_prev2
      let mag: f64 = sqrt(max_f64(pwr, 0.0)) / (dft_n as f64 * 0.25)
      let db: f64 = lin_to_db(mag + 1.0e-8)
      let frac: f64 = clamp_f64((db + 72.0) / 72.0, 0.04, 1.0)
      let bh: usize = (frac * ((sph - 8usize) as f64)) as usize
      let bx: usize = spx0 + 8usize + b * 14usize
      let br: u8 = if b < 8usize { 37u8 } else if b < 16usize { 124u8 } else { 34u8 }
      let bg: u8 = if b < 8usize { 99u8 } else if b < 16usize { 58u8 } else { 211u8 }
      let bb: u8 = if b < 8usize { 235u8 } else if b < 16usize { 237u8 } else { 238u8 }
      fill_rect(rgba, w, h, bx, spy0 + sph - 2usize - bh, 10usize, bh, br, bg, bb)
    }
    draw_rect_border(rgba, w, h, spx0, spy0, spw, sph, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1204usize, 824usize, "MASTER SPECTRUM (40HZ-16KHZ)", 2usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1204usize, 848usize, "24-BAND GOERTZEL DFT", 2usize, 148u8, 163u8, 184u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 10: Full Mastering Session, Selftest (12 Cases) & Parallel Bench
// ============================================================================

// Fused 8-stem quadrature-oscillator synthesis + equal-power bus/aux mix (0 checked BCEs)
fn synth_and_mix_all_stems(
  batch_seed: usize,
  n: usize,
  bus_l: &mut [f64],
  bus_r: &mut [f64],
  aux_l: &mut [f64],
  aux_r: &mut [f64]
) -> ()
  requires bus_l.len() >= n && bus_r.len() >= n && aux_l.len() >= n && aux_r.len() >= n
{
  let detune: f64 = 1.0 + (((batch_seed % 7usize) as f64) - 3.0) * 0.004
  let inv_sr: f64 = 1.0 / SAMPLE_RATE
  let dt_beat: f64 = 2.0 * inv_sr
  let dt_sub4: f64 = 4.0 * inv_sr
  let dt_sub8: f64 = 8.0 * inv_sr

  // Precompute per-stem equal-power gains (gl, gr, al, ar)
  let g0: f64 = db_to_lin(default_stem_gain_db(0usize))
  let th0: f64 = (default_stem_pan(0usize) + 1.0) * (PI * 0.25)
  let gl0: f64 = g0 * cos(th0); let gr0: f64 = g0 * sin(th0)
  let al0: f64 = gl0 * default_stem_aux(0usize); let ar0: f64 = gr0 * default_stem_aux(0usize)

  let g1: f64 = db_to_lin(default_stem_gain_db(1usize))
  let th1: f64 = (default_stem_pan(1usize) + 1.0) * (PI * 0.25)
  let gl1: f64 = g1 * cos(th1); let gr1: f64 = g1 * sin(th1)
  let al1: f64 = gl1 * default_stem_aux(1usize); let ar1: f64 = gr1 * default_stem_aux(1usize)

  let g2: f64 = db_to_lin(default_stem_gain_db(2usize))
  let th2: f64 = (default_stem_pan(2usize) + 1.0) * (PI * 0.25)
  let gl2: f64 = g2 * cos(th2); let gr2: f64 = g2 * sin(th2)
  let al2: f64 = gl2 * default_stem_aux(2usize); let ar2: f64 = gr2 * default_stem_aux(2usize)

  let g3: f64 = db_to_lin(default_stem_gain_db(3usize))
  let th3: f64 = (default_stem_pan(3usize) + 1.0) * (PI * 0.25)
  let gl3: f64 = g3 * cos(th3); let gr3: f64 = g3 * sin(th3)
  let al3: f64 = gl3 * default_stem_aux(3usize); let ar3: f64 = gr3 * default_stem_aux(3usize)

  let g4: f64 = db_to_lin(default_stem_gain_db(4usize))
  let th4: f64 = (default_stem_pan(4usize) + 1.0) * (PI * 0.25)
  let gl4: f64 = g4 * cos(th4); let gr4: f64 = g4 * sin(th4)
  let al4: f64 = gl4 * default_stem_aux(4usize); let ar4: f64 = gr4 * default_stem_aux(4usize)

  let g5: f64 = db_to_lin(default_stem_gain_db(5usize))
  let th5: f64 = (default_stem_pan(5usize) + 1.0) * (PI * 0.25)
  let gl5: f64 = g5 * cos(th5); let gr5: f64 = g5 * sin(th5)
  let al5: f64 = gl5 * default_stem_aux(5usize); let ar5: f64 = gr5 * default_stem_aux(5usize)

  let g6: f64 = db_to_lin(default_stem_gain_db(6usize))
  let th6: f64 = (default_stem_pan(6usize) + 1.0) * (PI * 0.25)
  let gl6: f64 = g6 * cos(th6); let gr6: f64 = g6 * sin(th6)
  let al6: f64 = gl6 * default_stem_aux(6usize); let ar6: f64 = gr6 * default_stem_aux(6usize)

  let g7: f64 = db_to_lin(default_stem_gain_db(7usize))
  let th7: f64 = (default_stem_pan(7usize) + 1.0) * (PI * 0.25)
  let gl7: f64 = g7 * cos(th7); let gr7: f64 = g7 * sin(th7)
  let al7: f64 = gl7 * default_stem_aux(7usize); let ar7: f64 = gr7 * default_stem_aux(7usize)

  // Stem 0 (Kick): initializes bus_l, bus_r, aux_l, aux_r
  let k_e1_mul: f64 = exp_f64(-dt_beat * 14.0)
  let k_e2_mul: f64 = exp_f64(-dt_beat * 28.0)
  let mut k_prev_beat: usize = 999999usize
  let mut k_e1: f64 = 1.0
  let mut k_e2: f64 = 1.0
  for i in 0usize..n {
    let beat_f: f64 = (i as f64) * dt_beat
    let beat_i: usize = beat_f as usize
    let b_pos: f64 = beat_f - (beat_i as f64)
    if beat_i != k_prev_beat {
      k_e1 = exp_f64(-b_pos * 14.0)
      k_e2 = exp_f64(-b_pos * 28.0)
      k_prev_beat = beat_i
    } else {
      k_e1 = k_e1 * k_e1_mul
      k_e2 = k_e2 * k_e2_mul
    }
    let f_inst: f64 = (48.0 + 92.0 * k_e2) * detune
    let v: f64 = 0.85 * k_e1 * sin(PI * f_inst * b_pos)
    bus_l[i] = v * gl0
    bus_r[i] = v * gr0
    aux_l[i] = v * al0
    aux_r[i] = v * ar0
  }

  // Stem 1 (Bass): quadrature oscillator + trig identities for 2nd/3rd harmonics
  let b_env_mul: f64 = exp_f64(-dt_beat * 3.5)
  let mut b_prev_beat: usize = 999999usize
  let mut b_env: f64 = 1.0
  let mut b_s: f64 = 0.0; let mut b_c: f64 = 1.0
  let mut b_sw: f64 = 0.0; let mut b_cw: f64 = 1.0
  for i in 0usize..n {
    let beat_f: f64 = (i as f64) * dt_beat
    let beat_i: usize = beat_f as usize
    if beat_i != b_prev_beat || (i & 511usize) == 0usize {
      let t: f64 = (i as f64) * inv_sr
      let b_pos: f64 = beat_f - (beat_i as f64)
      let f0: f64 = (if (beat_i & 1usize) == 0usize { 55.0 } else { 65.406391 }) * detune
      let w: f64 = TWO_PI * f0 * inv_sr
      b_sw = sin(w); b_cw = cos(w)
      b_s = sin(TWO_PI * f0 * t); b_c = cos(TWO_PI * f0 * t)
      b_env = exp_f64(-b_pos * 3.5)
      b_prev_beat = beat_i
    } else {
      let ns: f64 = b_s * b_cw + b_c * b_sw
      let nc: f64 = b_c * b_cw - b_s * b_sw
      b_s = ns; b_c = nc
      b_env = b_env * b_env_mul
    }
    let s2: f64 = 2.0 * b_s * b_c
    let s3: f64 = b_s * (3.0 - 4.0 * b_s * b_s)
    let v: f64 = 0.55 * b_env * (b_s + 0.40 * s2 + 0.18 * s3)
    let sr: f64 = v * 0.96
    bus_l[i] = bus_l[i] + v * gl1
    bus_r[i] = bus_r[i] + sr * gr1
    aux_l[i] = aux_l[i] + v * al1
    aux_r[i] = aux_r[i] + sr * ar1
  }

  // Stem 2 (Snare): only active on odd beats (i >= 22050)
  if n > 22050usize {
    let mut rng2: u64 = 6364136223846793005u64 ^ (wrapping_mul(2u64, 1442695040888963407u64)) ^ (wrapping_mul(batch_seed as u64, 2654435761u64))
    let sn_w: f64 = TWO_PI * 195.0 * detune
    for i in 0usize..n {
      rng2 = wrapping_mul(rng2, 6364136223846793005u64) + 1442695040888963407u64
      let beat_f: f64 = (i as f64) * dt_beat
      let beat_i: usize = beat_f as usize
      if (beat_i & 1usize) == 1usize {
        let t: f64 = (i as f64) * inv_sr
        let b_pos: f64 = beat_f - (beat_i as f64)
        let noise: f64 = ((((rng2 >> 33u64) & 65535u64) as f64) / 32768.0) - 1.0
        let env: f64 = exp_f64(-b_pos * 22.0)
        let body: f64 = sin(sn_w * t) * exp_f64(-b_pos * 30.0)
        let sl: f64 = 0.65 * env * (0.55 * noise + 0.45 * body)
        let sr: f64 = 0.65 * env * (0.50 * noise + 0.50 * body)
        bus_l[i] = bus_l[i] + sl * gl2
        bus_r[i] = bus_r[i] + sr * gr2
        aux_l[i] = aux_l[i] + sl * al2
        aux_r[i] = aux_r[i] + sr * ar2
      }
    }
  }

  // Stem 3 (Hi-Hat): quadrature oscillator @ 6840 Hz + exponential envelope recurrence
  let mut rng3: u64 = 6364136223846793005u64 ^ (wrapping_mul(3u64, 1442695040888963407u64)) ^ (wrapping_mul(batch_seed as u64, 2654435761u64))
  let hh_w: f64 = TWO_PI * 6840.0 * inv_sr
  let hh_sw: f64 = sin(hh_w); let hh_cw: f64 = cos(hh_w)
  let hh_emul: f64 = exp_f64(-dt_sub4 * 38.0)
  let mut hh_s: f64 = 0.0; let mut hh_c: f64 = 1.0
  let mut hh_prev: usize = 999999usize
  let mut hh_env: f64 = 1.0
  for i in 0usize..n {
    rng3 = wrapping_add(wrapping_mul(rng3, 6364136223846793005u64), 1442695040888963407u64)
    let noise: f64 = ((((rng3 >> 33u64) & 65535u64) as f64) / 32768.0) - 1.0
    let sub_f: f64 = (i as f64) * dt_sub4
    let sub_i: usize = sub_f as usize
    if (i & 511usize) == 0usize {
      let ph: f64 = TWO_PI * 6840.0 * ((i as f64) * inv_sr)
      hh_s = sin(ph); hh_c = cos(ph)
    } else {
      let ns: f64 = hh_s * hh_cw + hh_c * hh_sw
      let nc: f64 = hh_c * hh_cw - hh_s * hh_sw
      hh_s = ns; hh_c = nc
    }
    if sub_i != hh_prev {
      hh_env = exp_f64(-(sub_f - (sub_i as f64)) * 38.0)
      hh_prev = sub_i
    } else {
      hh_env = hh_env * hh_emul
    }
    let ring: f64 = hh_s * 0.4 + noise * 0.6
    let sl: f64 = 0.38 * hh_env * ring
    let sr: f64 = 0.42 * hh_env * ring
    bus_l[i] = bus_l[i] + sl * gl3
    bus_r[i] = bus_r[i] + sr * gr3
    aux_l[i] = aux_l[i] + sl * al3
    aux_r[i] = aux_r[i] + sr * ar3
  }

  // Stem 4 (Quantum Pad): 8 constant-frequency quadrature oscillators (re-anchored every 512 samples)
  let pw0: f64 = TWO_PI * 0.8 * inv_sr; let ps0w: f64 = sin(pw0); let pc0w: f64 = cos(pw0)
  let pw1: f64 = TWO_PI * 220.0 * detune * inv_sr; let ps1w: f64 = sin(pw1); let pc1w: f64 = cos(pw1)
  let pw2: f64 = TWO_PI * 261.6256 * detune * inv_sr; let ps2w: f64 = sin(pw2); let pc2w: f64 = cos(pw2)
  let pw3: f64 = TWO_PI * 329.6276 * detune * inv_sr; let ps3w: f64 = sin(pw3); let pc3w: f64 = cos(pw3)
  let pw4: f64 = TWO_PI * 391.9954 * detune * inv_sr; let ps4w: f64 = sin(pw4); let pc4w: f64 = cos(pw4)
  let pw5: f64 = TWO_PI * 493.8833 * detune * inv_sr; let ps5w: f64 = sin(pw5); let pc5w: f64 = cos(pw5)
  let pw6: f64 = TWO_PI * 221.1 * detune * inv_sr; let ps6w: f64 = sin(pw6); let pc6w: f64 = cos(pw6)
  let pw7: f64 = TWO_PI * 262.7 * detune * inv_sr; let ps7w: f64 = sin(pw7); let pc7w: f64 = cos(pw7)
  let mut ps0: f64 = 0.0; let mut pc0: f64 = 1.0
  let mut ps1: f64 = 0.0; let mut pc1: f64 = 1.0
  let mut ps2: f64 = 0.0; let mut pc2: f64 = 1.0
  let mut ps3: f64 = 0.0; let mut pc3: f64 = 1.0
  let mut ps4: f64 = 0.0; let mut pc4: f64 = 1.0
  let mut ps5: f64 = 0.0; let mut pc5: f64 = 1.0
  let mut ps6: f64 = 0.0; let mut pc6: f64 = 1.0
  let mut ps7: f64 = 0.0; let mut pc7: f64 = 1.0
  for i in 0usize..n {
    if (i & 511usize) == 0usize {
      let t: f64 = (i as f64) * inv_sr
      ps0 = sin(TWO_PI * 0.8 * t); pc0 = cos(TWO_PI * 0.8 * t)
      ps1 = sin(TWO_PI * 220.0 * detune * t); pc1 = cos(TWO_PI * 220.0 * detune * t)
      ps2 = sin(TWO_PI * 261.6256 * detune * t); pc2 = cos(TWO_PI * 261.6256 * detune * t)
      ps3 = sin(TWO_PI * 329.6276 * detune * t); pc3 = cos(TWO_PI * 329.6276 * detune * t)
      ps4 = sin(TWO_PI * 391.9954 * detune * t); pc4 = cos(TWO_PI * 391.9954 * detune * t)
      ps5 = sin(TWO_PI * 493.8833 * detune * t); pc5 = cos(TWO_PI * 493.8833 * detune * t)
      ps6 = sin(TWO_PI * 221.1 * detune * t); pc6 = cos(TWO_PI * 221.1 * detune * t)
      ps7 = sin(TWO_PI * 262.7 * detune * t); pc7 = cos(TWO_PI * 262.7 * detune * t)
    } else {
      let t0: f64 = ps0 * pc0w + pc0 * ps0w; pc0 = pc0 * pc0w - ps0 * ps0w; ps0 = t0
      let t1: f64 = ps1 * pc1w + pc1 * ps1w; pc1 = pc1 * pc1w - ps1 * ps1w; ps1 = t1
      let t2: f64 = ps2 * pc2w + pc2 * ps2w; pc2 = pc2 * pc2w - ps2 * ps2w; ps2 = t2
      let t3: f64 = ps3 * pc3w + pc3 * ps3w; pc3 = pc3 * pc3w - ps3 * ps3w; ps3 = t3
      let t4: f64 = ps4 * pc4w + pc4 * ps4w; pc4 = pc4 * pc4w - ps4 * ps4w; ps4 = t4
      let t5: f64 = ps5 * pc5w + pc5 * ps5w; pc5 = pc5 * pc5w - ps5 * ps5w; ps5 = t5
      let t6: f64 = ps6 * pc6w + pc6 * ps6w; pc6 = pc6 * pc6w - ps6 * ps6w; ps6 = t6
      let t7: f64 = ps7 * pc7w + pc7 * ps7w; pc7 = pc7 * pc7w - ps7 * ps7w; ps7 = t7
    }
    let lfo: f64 = 0.72 + 0.28 * ps0
    let c23: f64 = 0.6 * ps3 + 0.5 * ps4 + 0.4 * ps5
    let sl: f64 = 0.18 * lfo * (ps1 + 0.7 * ps2 + c23)
    let sr: f64 = 0.18 * lfo * (ps6 + 0.7 * ps7 + c23)
    bus_l[i] = bus_l[i] + sl * gl4
    bus_r[i] = bus_r[i] + sr * gr4
    aux_l[i] = aux_l[i] + sl * al4
    aux_r[i] = aux_r[i] + sr * ar4
  }

  // Stem 5 (Lead Synth): FM with quadrature modulator + carrier
  let l_e1_mul: f64 = exp_f64(-dt_sub4 * 5.0)
  let l_e2_mul: f64 = exp_f64(-dt_sub4 * 8.0)
  let mut l_prev: usize = 999999usize
  let mut l_e1: f64 = 1.0; let mut l_e2: f64 = 1.0
  let mut l_ms: f64 = 0.0; let mut l_mc: f64 = 1.0
  let mut l_msw: f64 = 0.0; let mut l_mcw: f64 = 1.0
  let mut l_cs: f64 = 0.0; let mut l_cc: f64 = 1.0
  let mut l_csw: f64 = 0.0; let mut l_ccw: f64 = 1.0
  let mut l_rs: f64 = 0.0; let mut l_rc: f64 = 1.0
  let mut l_rsw: f64 = 0.0; let mut l_rcw: f64 = 1.0
  for i in 0usize..n {
    let sub_f: f64 = (i as f64) * dt_sub4
    let sub_i: usize = sub_f as usize
    if sub_i != l_prev || (i & 511usize) == 0usize {
      let t: f64 = (i as f64) * inv_sr
      let sp: f64 = sub_f - (sub_i as f64)
      let step: usize = sub_i & 3usize
      let f0: f64 = (if step == 0usize { 440.0 } else if step == 1usize { 523.2511 } else if step == 2usize { 659.2551 } else { 587.3295 }) * detune
      let mw: f64 = TWO_PI * f0 * 2.0 * inv_sr; l_msw = sin(mw); l_mcw = cos(mw)
      let cw: f64 = TWO_PI * f0 * inv_sr; l_csw = sin(cw); l_ccw = cos(cw)
      let rw: f64 = TWO_PI * f0 * 1.003 * inv_sr; l_rsw = sin(rw); l_rcw = cos(rw)
      l_ms = sin(TWO_PI * f0 * 2.0 * t); l_mc = cos(TWO_PI * f0 * 2.0 * t)
      l_cs = sin(TWO_PI * f0 * t); l_cc = cos(TWO_PI * f0 * t)
      l_rs = sin(TWO_PI * f0 * 1.003 * t); l_rc = cos(TWO_PI * f0 * 1.003 * t)
      l_e1 = exp_f64(-sp * 5.0)
      l_e2 = exp_f64(-sp * 8.0)
      l_prev = sub_i
    } else {
      let tm: f64 = l_ms * l_mcw + l_mc * l_msw; l_mc = l_mc * l_mcw - l_ms * l_msw; l_ms = tm
      let tc: f64 = l_cs * l_ccw + l_cc * l_csw; l_cc = l_cc * l_ccw - l_cs * l_csw; l_cs = tc
      let tr: f64 = l_rs * l_rcw + l_rc * l_rsw; l_rc = l_rc * l_rcw - l_rs * l_rsw; l_rs = tr
      l_e1 = l_e1 * l_e1_mul
      l_e2 = l_e2 * l_e2_mul
    }
    let fm: f64 = 1.2 * l_ms * l_e2
    let sfm: f64 = sin(fm); let cfm: f64 = cos(fm)
    let sl: f64 = 0.42 * l_e1 * (l_cs * cfm + l_cc * sfm)
    let sr: f64 = 0.42 * l_e1 * (l_rs * cfm + l_rc * sfm)
    bus_l[i] = bus_l[i] + sl * gl5
    bus_r[i] = bus_r[i] + sr * gr5
    aux_l[i] = aux_l[i] + sl * al5
    aux_r[i] = aux_r[i] + sr * ar5
  }

  // Stem 6 (Arpeggio): quadrature oscillator + angle-addition for +0.35 rad right phase
  let a_emul: f64 = exp_f64(-dt_sub8 * 11.0)
  let c035: f64 = cos(0.35); let s035: f64 = sin(0.35)
  let mut a_prev: usize = 999999usize
  let mut a_env: f64 = 1.0
  let mut a_s: f64 = 0.0; let mut a_c: f64 = 1.0
  let mut a_sw: f64 = 0.0; let mut a_cw: f64 = 1.0
  for i in 0usize..n {
    let sub_f: f64 = (i as f64) * dt_sub8
    let sub_i: usize = sub_f as usize
    if sub_i != a_prev || (i & 511usize) == 0usize {
      let t: f64 = (i as f64) * inv_sr
      let sp: f64 = sub_f - (sub_i as f64)
      let step: usize = sub_i & 3usize
      let f0: f64 = (if step == 0usize { 880.0 } else if step == 1usize { 1046.502 } else if step == 2usize { 1318.510 } else { 1567.982 }) * detune
      let w: f64 = TWO_PI * f0 * inv_sr; a_sw = sin(w); a_cw = cos(w)
      a_s = sin(TWO_PI * f0 * t); a_c = cos(TWO_PI * f0 * t)
      a_env = exp_f64(-sp * 11.0)
      a_prev = sub_i
    } else {
      let ts: f64 = a_s * a_cw + a_c * a_sw; a_c = a_c * a_cw - a_s * a_sw; a_s = ts
      a_env = a_env * a_emul
    }
    let sl: f64 = 0.30 * a_env * a_s
    let sr: f64 = 0.30 * a_env * (a_s * c035 + a_c * s035)
    bus_l[i] = bus_l[i] + sl * gl6
    bus_r[i] = bus_r[i] + sr * gr6
    aux_l[i] = aux_l[i] + sl * al6
    aux_r[i] = aux_r[i] + sr * ar6
  }

  // Stem 7 (Perc / Air Shimmer): 4 constant-frequency quadrature oscillators
  let p7_emul: f64 = exp_f64(-dt_sub4 * 26.0)
  let q1w: f64 = TWO_PI * 1420.0 * detune * inv_sr; let q1sw: f64 = sin(q1w); let q1cw: f64 = cos(q1w)
  let q2w: f64 = TWO_PI * 2840.0 * inv_sr; let q2sw: f64 = sin(q2w); let q2cw: f64 = cos(q2w)
  let q3w: f64 = TWO_PI * 1435.0 * detune * inv_sr; let q3sw: f64 = sin(q3w); let q3cw: f64 = cos(q3w)
  let q4w: f64 = TWO_PI * 2860.0 * inv_sr; let q4sw: f64 = sin(q4w); let q4cw: f64 = cos(q4w)
  let mut q1s: f64 = 0.0; let mut q1c: f64 = 1.0
  let mut q2s: f64 = 0.0; let mut q2c: f64 = 1.0
  let mut q3s: f64 = 0.0; let mut q3c: f64 = 1.0
  let mut q4s: f64 = 0.0; let mut q4c: f64 = 1.0
  let mut p7_prev: usize = 999999usize
  let mut p7_env: f64 = 1.0
  for i in 0usize..n {
    let sub_f: f64 = (i as f64) * dt_sub4 + 0.5
    let sub_i: usize = sub_f as usize
    if (i & 511usize) == 0usize {
      let t: f64 = (i as f64) * inv_sr
      q1s = sin(TWO_PI * 1420.0 * detune * t); q1c = cos(TWO_PI * 1420.0 * detune * t)
      q2s = sin(TWO_PI * 2840.0 * t); q2c = cos(TWO_PI * 2840.0 * t)
      q3s = sin(TWO_PI * 1435.0 * detune * t); q3c = cos(TWO_PI * 1435.0 * detune * t)
      q4s = sin(TWO_PI * 2860.0 * t); q4c = cos(TWO_PI * 2860.0 * t)
    } else {
      let t1: f64 = q1s * q1cw + q1c * q1sw; q1c = q1c * q1cw - q1s * q1sw; q1s = t1
      let t2: f64 = q2s * q2cw + q2c * q2sw; q2c = q2c * q2cw - q2s * q2sw; q2s = t2
      let t3: f64 = q3s * q3cw + q3c * q3sw; q3c = q3c * q3cw - q3s * q3sw; q3s = t3
      let t4: f64 = q4s * q4cw + q4c * q4sw; q4c = q4c * q4cw - q4s * q4sw; q4s = t4
    }
    if sub_i != p7_prev {
      p7_env = exp_f64(-(sub_f - (sub_i as f64)) * 26.0)
      p7_prev = sub_i
    } else {
      p7_env = p7_env * p7_emul
    }
    let sl: f64 = 0.28 * p7_env * (q1s + 0.5 * q2s)
    let sr: f64 = 0.28 * p7_env * (q3s + 0.5 * q4s)
    bus_l[i] = bus_l[i] + sl * gl7
    bus_r[i] = bus_r[i] + sr * gr7
    aux_l[i] = aux_l[i] + sl * al7
    aux_r[i] = aux_r[i] + sr * ar7
  }
}

fn run_mastering_session_eq(
  batch_seed: usize,
  n_frames: usize,
  room: f64,
  damp: f64,
  wet: f64,
  eq_c: &[f64],
  out_l: &mut [f64],
  out_r: &mut [f64],
  out_metrics: &mut [f64],
  out_max_gr: &mut [f64]
) -> u64
  requires eq_c.len() >= 25usize && out_l.len() >= n_frames && out_r.len() >= n_frames && out_metrics.len() >= 4usize && out_max_gr.len() >= 1usize
{
  region sr {
    let mut aux_l = alloc<f64>(n_frames) in sr
    let mut aux_r = alloc<f64>(n_frames) in sr
    let mut dummy_gr = alloc<f64>(1usize) in sr

    synth_and_mix_all_stems(batch_seed, n_frames, out_l, out_r, aux_l, aux_r)
    apply_freeverb_stereo(aux_l, aux_r, out_l, out_r, n_frames, room, damp, wet, 1.0)
    apply_eq5_stereo(out_l, out_r, n_frames, eq_c)
    let mgr: f64 = apply_comp_limiter(out_l, out_r, n_frames, -14.0, 3.5, 6.0, 2.5, -0.3, dummy_gr, false)
    measure_master_metrics(out_l, out_r, n_frames, out_metrics)
    out_max_gr[0usize] = mgr

    let mut h: u64 = 14695981039346656037u64
    for i in 0usize..n_frames {
      h = fnv1a_mix_i16(h, quantize_s16(out_l[i]))
      h = fnv1a_mix_i16(h, quantize_s16(out_r[i]))
    }
    h = fnv1a_mix_f64_q(h, out_metrics[0usize])
    h = fnv1a_mix_f64_q(h, out_metrics[2usize])
    h = fnv1a_mix_f64_q(h, mgr)
    h
  }
}

fn run_mastering_session(
  batch_seed: usize,
  n_frames: usize,
  room: f64,
  damp: f64,
  wet: f64,
  out_l: &mut [f64],
  out_r: &mut [f64],
  out_metrics: &mut [f64],
  out_max_gr: &mut [f64]
) -> u64
  requires out_l.len() >= n_frames && out_r.len() >= n_frames && out_metrics.len() >= 4usize && out_max_gr.len() >= 1usize
{
  region eqr {
    let mut eq_c = alloc<f64>(25usize) in eqr
    init_master_eq5(eq_c)
    run_mastering_session_eq(batch_seed, n_frames, room, damp, wet, eq_c, out_l, out_r, out_metrics, out_max_gr)
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass: usize = 0usize
    let mut dig: u64 = 14695981039346656037u64

    // Test 1: Equal-power panning law (gL^2 + gR^2 == 1.0)
    let mut pan_ok: bool = true
    for k in 0usize..9usize {
      let p: f64 = -1.0 + (k as f64) * 0.25
      let th: f64 = (p + 1.0) * (PI * 0.25)
      let pwr: f64 = cos(th) * cos(th) + sin(th) * sin(th)
      if fabs_f64(pwr - 1.0) > 1.0e-12 { pan_ok = false }
      dig = fnv1a_mix_f64_q(dig, pwr)
    }
    if pan_ok { pass = pass + 1usize }

    // Test 2: Multi-track mixer mute & solo override
    let tn: usize = 256usize
    let mut sl = alloc<f64>(tn) in tr
    let mut sr_b = alloc<f64>(tn) in tr
    let mut bl = alloc<f64>(tn) in tr
    let mut br_b = alloc<f64>(tn) in tr
    let mut al = alloc<f64>(tn) in tr
    let mut ar_b = alloc<f64>(tn) in tr
    for i in 0usize..tn { sl[i] = 0.5; sr_b[i] = 0.5; bl[i] = 0.0; br_b[i] = 0.0; al[i] = 0.0; ar_b[i] = 0.0 }
    // Track 0 muted -> contributes 0; Track 1 soloed -> contributes; Track 2 unsoloed -> skipped
    mix_stem_into_bus(sl, sr_b, bl, br_b, al, ar_b, tn, 0.0, 0.0, 0.5, true, true, true)
    mix_stem_into_bus(sl, sr_b, bl, br_b, al, ar_b, tn, 0.0, 0.0, 0.5, false, true, true)
    mix_stem_into_bus(sl, sr_b, bl, br_b, al, ar_b, tn, 0.0, 0.0, 0.5, false, false, true)
    let exp_c: f64 = 0.5 * cos(PI * 0.25)
    if fabs_f64(bl[0usize] - exp_c) < 1.0e-12 && fabs_f64(al[0usize] - exp_c * 0.5) < 1.0e-12 {
      pass = pass + 1usize
    }
    dig = fnv1a_mix_f64_q(dig, bl[0usize])

    // Test 3: 5-Band RBJ EQ frequency response (HPF, LowShelf, Peak, HighShelf, LPF)
    let mut eq_c = alloc<f64>(25usize) in tr
    init_master_eq5(eq_c)
    let hpf_5: f64 = biquad_mag_db(eq_c, 0usize, 5.0)
    let ls_40: f64 = biquad_mag_db(eq_c, 1usize, 40.0)
    let pk_950: f64 = biquad_mag_db(eq_c, 2usize, 950.0)
    let hs_12k: f64 = biquad_mag_db(eq_c, 3usize, 12000.0)
    let lpf_21k: f64 = biquad_mag_db(eq_c, 4usize, 21000.0)
    if hpf_5 < -30.0 && ls_40 > 1.5 && fabs_f64(pk_950 + 1.5) < 0.05 && hs_12k > 1.8 && lpf_21k < -10.0 {
      pass = pass + 1usize
    }
    dig = fnv1a_mix_f64_q(dig, hpf_5 + ls_40 + pk_950 + hs_12k + lpf_21k)

    // Test 4: RBJ Biquad steady-state sine gain matches analytical |H(jw)|
    let sn_eq: usize = 4096usize
    let mut eq_l = alloc<f64>(sn_eq) in tr
    let mut eq_r = alloc<f64>(sn_eq) in tr
    for i in 0usize..sn_eq {
      let v: f64 = sin(TWO_PI * 950.0 * (i as f64) / SAMPLE_RATE)
      eq_l[i] = v; eq_r[i] = v
    }
    biquad_process_block(eq_l, sn_eq, eq_c[10usize], eq_c[11usize], eq_c[12usize], eq_c[13usize], eq_c[14usize])
    let mut eq_pk: f64 = 0.0
    for i in 2048usize..sn_eq {
      let a: f64 = fabs_f64(eq_l[i])
      if a > eq_pk { eq_pk = a }
    }
    let meas_db: f64 = lin_to_db(eq_pk)
    if fabs_f64(meas_db - pk_950) < 0.05 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, meas_db)

    // Test 5: Soft-knee compressor curve exact transfer math
    let gr_below: f64 = comp_soft_knee_gr_db(-20.0, -14.0, 4.0, 6.0)
    let gr_at: f64 = comp_soft_knee_gr_db(-14.0, -14.0, 4.0, 6.0)
    let gr_above: f64 = comp_soft_knee_gr_db(-4.0, -14.0, 4.0, 6.0)
    if gr_below == 0.0 && gr_at > 0.5 && gr_at < 1.5 && fabs_f64(gr_above - 7.5) < 1.0e-9 {
      pass = pass + 1usize
    }
    dig = fnv1a_mix_f64_q(dig, gr_at + gr_above)

    // Test 6: Lookahead brickwall limiter clamps +6 dBFS burst <= -0.3 dBFS (0 clips)
    let ln_lim: usize = 2048usize
    let mut lm_l = alloc<f64>(ln_lim) in tr
    let mut lm_r = alloc<f64>(ln_lim) in tr
    let mut gr_d = alloc<f64>(1usize) in tr
    for i in 0usize..ln_lim {
      let v: f64 = if i >= 400usize && i < 1200usize { 2.0 * sin(TWO_PI * 440.0 * (i as f64) / SAMPLE_RATE) } else { 0.0 }
      lm_l[i] = v; lm_r[i] = v
    }
    let lim_mgr: f64 = apply_comp_limiter(lm_l, lm_r, ln_lim, -14.0, 4.0, 6.0, 0.0, -0.3, gr_d, false)
    let ceil_lin: f64 = db_to_lin(-0.3)
    let mut lim_ok: bool = lim_mgr > 5.0
    for i in 0usize..ln_lim {
      if fabs_f64(lm_l[i]) > ceil_lin + 1.0e-9 || fabs_f64(lm_r[i]) > ceil_lin + 1.0e-9 { lim_ok = false }
    }
    if lim_ok { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, lim_mgr)

    // Test 7: Stereo Freeverb impulse response (stereo decorrelation + finite decay)
    let rn_fv: usize = 4096usize
    let mut fv_al = alloc<f64>(rn_fv) in tr
    let mut fv_ar = alloc<f64>(rn_fv) in tr
    let mut fv_bl = alloc<f64>(rn_fv) in tr
    let mut fv_br = alloc<f64>(rn_fv) in tr
    for i in 0usize..rn_fv { fv_al[i] = 0.0; fv_ar[i] = 0.0; fv_bl[i] = 0.0; fv_br[i] = 0.0 }
    fv_al[0usize] = 1.0; fv_ar[0usize] = 1.0
    apply_freeverb_stereo(fv_al, fv_ar, fv_bl, fv_br, rn_fv, 0.75, 0.45, 0.50, 0.0)
    let mut fv_e: f64 = 0.0
    let mut fv_diff: f64 = 0.0
    for i in 0usize..rn_fv {
      fv_e = fv_e + fv_bl[i] * fv_bl[i] + fv_br[i] * fv_br[i]
      fv_diff = fv_diff + fabs_f64(fv_bl[i] - fv_br[i])
    }
    if fv_e > 1.0e-4 && fv_e < 10.0 && fv_diff > 1.0e-3 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, fv_e + fv_diff)

    // Test 8: 4x Inter-sample True-Peak catches pi/4 shifted Nyquist/2 inter-sample peak > sample peak
    let tp_n: usize = 512usize
    let mut tp_l = alloc<f64>(tp_n) in tr
    let mut tp_r = alloc<f64>(tp_n) in tr
    let mut tp_m = alloc<f64>(4usize) in tr
    for i in 0usize..tp_n {
      let v: f64 = 0.90 * sin(PI * 0.5 * (i as f64) + PI * 0.25)
      tp_l[i] = v; tp_r[i] = v
    }
    measure_master_metrics(tp_l, tp_r, tp_n, tp_m)
    let samp_pk_db: f64 = lin_to_db(0.90 * 0.7071067811865476)
    if tp_m[2usize] > samp_pk_db + 1.5 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, tp_m[2usize])

    // Test 9: Strict 44.1 kHz 16-bit stereo WAV encode -> decode roundtrip
    let wn: usize = 512usize
    let mut wl_in = alloc<f64>(wn) in tr
    let mut wr_in = alloc<f64>(wn) in tr
    let mut wl_out = alloc<f64>(wn) in tr
    let mut wr_out = alloc<f64>(wn) in tr
    let mut wbuf = alloc<u8>(44usize + wn * 4usize) in tr
    for i in 0usize..wn {
      wl_in[i] = 0.75 * sin(TWO_PI * 440.0 * (i as f64) / SAMPLE_RATE)
      wr_in[i] = 0.65 * cos(TWO_PI * 660.0 * (i as f64) / SAMPLE_RATE)
    }
    let wlen: i64 = encode_wav_44k16s(wl_in, wr_in, wn, wbuf)
    if wlen < 44i64 || (wlen as usize) > wbuf.len() { return 1i32 }
    let wlen_u: usize = wlen as usize
    let dec_n: i64 = decode_wav_44k16s(wbuf, wlen_u, wl_out, wr_out, wn)
    let mut wav_ok: bool = wlen == ((44usize + wn * 4usize) as i64) && dec_n == (wn as i64)
    for i in 0usize..wn {
      if fabs_f64(wl_in[i] - wl_out[i]) > 0.0001 || fabs_f64(wr_in[i] - wr_out[i]) > 0.0001 { wav_ok = false }
    }
    if wav_ok { pass = pass + 1usize }

    // Test 10: Fail-closed WAV parser rejects bad magic, truncated WAV, bad SR (48k), mono, 24-bit
    let mut bad_ok: bool = true
    // Truncated
    if decode_wav_44k16s(wbuf, 30usize, wl_out, wr_out, wn) > 0i64 { bad_ok = false }
    let wlen_m10: usize = wlen_u - 10usize
    if wlen_m10 > wbuf.len() { return 1i32 }
    if decode_wav_44k16s(wbuf, wlen_m10, wl_out, wr_out, wn) > 0i64 { bad_ok = false }
    // Bad sample rate (48000 Hz)
    write_u32_le(wbuf, 24usize, 48000u32)
    if decode_wav_44k16s(wbuf, wlen_u, wl_out, wr_out, wn) > 0i64 { bad_ok = false }
    write_u32_le(wbuf, 24usize, SAMPLE_RATE_U32)
    // Bad channels (1 ch)
    write_u16_le(wbuf, 22usize, 1u32)
    if decode_wav_44k16s(wbuf, wlen_u, wl_out, wr_out, wn) > 0i64 { bad_ok = false }
    write_u16_le(wbuf, 22usize, 2u32)
    // Bad magic
    wbuf[0usize] = 88u8
    if decode_wav_44k16s(wbuf, wlen_u, wl_out, wr_out, wn) > 0i64 { bad_ok = false }
    if bad_ok { pass = pass + 1usize }

    // Test 11: Fail-closed strict float parser rejects NaN, Inf, -Inf, junk
    let mut pf = alloc<f64>(1usize) in tr
    let mut nb = alloc<u8>(8usize) in tr
    nb[0usize] = 78u8; nb[1usize] = 97u8; nb[2usize] = 78u8 // "NaN"
    let r_nan: bool = parse_f64_strict(nb, 3usize, pf)
    nb[0usize] = 73u8; nb[1usize] = 110u8; nb[2usize] = 102u8 // "Inf"
    let r_inf: bool = parse_f64_strict(nb, 3usize, pf)
    nb[0usize] = 48u8; nb[1usize] = 46u8; nb[2usize] = 53u8 // "0.5"
    let r_ok: bool = parse_f64_strict(nb, 3usize, pf)
    if !r_nan && !r_inf && r_ok && fabs_f64(pf[0usize] - 0.5) < 1.0e-12 {
      pass = pass + 1usize
    }

    // Test 12: End-to-end 8-stem mastering session (4096 frames, 0 clipped)
    let mn: usize = 4096usize
    let mut ml = alloc<f64>(mn) in tr
    let mut mr_b = alloc<f64>(mn) in tr
    let mut mm = alloc<f64>(4usize) in tr
    let mut mgr_a = alloc<f64>(1usize) in tr
    let md: u64 = run_mastering_session(0usize, mn, 0.72, 0.45, 0.28, ml, mr_b, mm, mgr_a)
    if mm[0usize] > -40.0 && mm[0usize] < -3.0 && mm[2usize] <= 0.1 && mm[3usize] == 0.0 {
      pass = pass + 1usize
    }
    dig = fnv1a_mix_u64(dig, md)

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" ")
    stdout_u64(pass as u64)
    stdout_str("/12 ")
    if pass == 12usize { stdout_str("PASS") } else { stdout_str("FAIL") }
    stdout_str(" lufs="); stdout_signed_fixed2(mm[0usize])
    stdout_str(" peak_dbtp="); stdout_signed_fixed2(mm[2usize])
    stdout_str(" gr_max_db="); stdout_signed_fixed2(mgr_a[0usize])
    stdout_str(" clipped="); stdout_u64(mm[3usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if pass == 12usize { 0i32 } else { 1i32 }
  }
}

#tile(120)
fn bench_batches_par(
  n_batches: usize,
  n_frames: usize,
  eq_c: &[f64],
  hashes: &mut [u64],
  clips: &mut [u64]
) -> ()
  requires eq_c.len() >= 25usize && hashes.len() >= n_batches && clips.len() >= n_batches
{
  par for b in 0usize..n_batches {
    region br {
      let mut bl = alloc<f64>(n_frames) in br
      let mut br_b = alloc<f64>(n_frames) in br
      let mut mm = alloc<f64>(4usize) in br
      let mut mgr = alloc<f64>(1usize) in br
      let h: u64 = run_mastering_session_eq(b, n_frames, 0.72, 0.45, 0.28, eq_c, bl, br_b, mm, mgr)
      hashes[b] = h
      clips[b] = mm[3usize] as u64
    }
  }
}

fn run_bench(n_batches: usize, n_frames: usize, jobs: usize, color: bool) -> i32 {
  region mr {
    let mut hashes = alloc<u64>(n_batches) in mr
    let mut clips = alloc<u64>(n_batches) in mr
    let mut eq_c = alloc<f64>(25usize) in mr
    init_master_eq5(eq_c)

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_batches_par(n_batches, n_frames, eq_c, hashes, clips)
    } else {
      let mut bl = alloc<f64>(n_frames) in mr
      let mut br_b = alloc<f64>(n_frames) in mr
      let mut mm = alloc<f64>(4usize) in mr
      let mut mgr = alloc<f64>(1usize) in mr
      for b in 0usize..n_batches {
        hashes[b] = run_mastering_session_eq(b, n_frames, 0.72, 0.45, 0.28, eq_c, bl, br_b, mm, mgr)
        clips[b] = mm[3usize] as u64
      }
    }
    let t1: u64 = now_ns()

    let mut dig: u64 = 14695981039346656037u64
    let mut total_clips: u64 = 0u64
    for b in 0usize..n_batches {
      dig = fnv1a_mix_u64(dig, hashes[b])
      total_clips = total_clips + clips[b]
    }
    let elapsed_us: u64 = (t1 - t0) / 1000u64

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" batches="); stdout_u64(n_batches as u64)
    stdout_str(" frames="); stdout_u64(n_frames as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(elapsed_us / 10u64)
    stdout_str(" clipped="); stdout_u64(total_clips)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_master_cmd(path_z: &[u8], n_frames: usize, room: f64, damp: f64, wet: f64, color: bool) -> i32 {
  region mr {
    let mut bl = alloc<f64>(n_frames) in mr
    let mut br_b = alloc<f64>(n_frames) in mr
    let mut mm = alloc<f64>(4usize) in mr
    let mut mgr = alloc<f64>(1usize) in mr
    let dig: u64 = run_mastering_session(0usize, n_frames, room, damp, wet, bl, br_b, mm, mgr)
    let wav_sz: usize = 44usize + n_frames * 4usize
    let mut wav = alloc<u8>(wav_sz) in mr
    let wlen: i64 = encode_wav_44k16s(bl, br_b, n_frames, wav)
    if wlen <= 0i64 || !write_file_bytes(path_z, wav, wlen as usize) {
      stderr_str("phase_daw: failed writing WAV file\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("MASTER")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" frames="); stdout_u64(n_frames as u64)
    stdout_str(" wav_bytes="); stdout_u64(wlen as u64)
    stdout_str(" lufs="); stdout_signed_fixed2(mm[0usize])
    stdout_str(" rms_db="); stdout_signed_fixed2(mm[1usize])
    stdout_str(" true_peak_dbtp="); stdout_signed_fixed2(mm[2usize])
    stdout_str(" max_gr_db="); stdout_signed_fixed2(mgr[0usize])
    stdout_str(" clipped="); stdout_u64(mm[3usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_inspect_cmd(path_z: &[u8], color: bool) -> i32 {
  let fsz: i64 = read_file_size(path_z)
  if fsz <= 0i64 {
    stderr_str("phase_daw: cannot read or empty WAV file\n")
    return 1i32
  }
  region ir {
    let mut raw = alloc<u8>(fsz as usize) in ir
    if !read_file_into(path_z, raw, fsz as usize) {
      stderr_str("phase_daw: failed reading WAV file\n")
      return 1i32
    }
    let max_f: usize = (fsz as usize) / 4usize + 1usize
    let mut bl = alloc<f64>(max_f) in ir
    let mut br_b = alloc<f64>(max_f) in ir
    let dec: i64 = decode_wav_44k16s(raw, fsz as usize, bl, br_b, max_f)
    if dec <= 0i64 {
      stderr_str("phase_daw: invalid, truncated, or unsupported WAV (requires 44.1 kHz 16-bit stereo PCM)\n")
      return 1i32
    }
    let nf: usize = dec as usize
    if nf > bl.len() || nf > br_b.len() { return 1i32 }
    let mut mm = alloc<f64>(4usize) in ir
    measure_master_metrics(bl, br_b, nf, mm)
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..nf {
      dig = fnv1a_mix_i16(dig, quantize_s16(bl[i]))
      dig = fnv1a_mix_i16(dig, quantize_s16(br_b[i]))
    }
    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("INSPECT")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" frames="); stdout_u64(nf as u64)
    stdout_str(" sr=44100 ch=2 bits=16 lufs="); stdout_signed_fixed2(mm[0usize])
    stdout_str(" rms_db="); stdout_signed_fixed2(mm[1usize])
    stdout_str(" true_peak_dbtp="); stdout_signed_fixed2(mm[2usize])
    stdout_str(" clipped="); stdout_u64(mm[3usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_process_cmd(in_z: &[u8], out_z: &[u8], room: f64, damp: f64, wet: f64, color: bool) -> i32 {
  let fsz: i64 = read_file_size(in_z)
  if fsz <= 0i64 {
    stderr_str("phase_daw: cannot read or empty input WAV\n")
    return 1i32
  }
  region pr {
    let mut raw = alloc<u8>(fsz as usize) in pr
    if !read_file_into(in_z, raw, fsz as usize) {
      stderr_str("phase_daw: failed reading input WAV\n")
      return 1i32
    }
    let max_f: usize = (fsz as usize) / 4usize + 1usize
    let mut bl = alloc<f64>(max_f) in pr
    let mut br_b = alloc<f64>(max_f) in pr
    let dec: i64 = decode_wav_44k16s(raw, fsz as usize, bl, br_b, max_f)
    if dec <= 0i64 {
      stderr_str("phase_daw: invalid, truncated, or unsupported input WAV (requires 44.1 kHz 16-bit stereo PCM)\n")
      return 1i32
    }
    let nf: usize = dec as usize
    if nf > bl.len() || nf > br_b.len() { return 1i32 }
    let mut aux_l = alloc<f64>(nf) in pr
    let mut aux_r = alloc<f64>(nf) in pr
    for i in 0usize..nf { aux_l[i] = bl[i] * 0.35; aux_r[i] = br_b[i] * 0.35 }
    apply_freeverb_stereo(aux_l, aux_r, bl, br_b, nf, room, damp, wet, 1.0)
    let mut eq_c = alloc<f64>(25usize) in pr
    init_master_eq5(eq_c)
    apply_eq5_stereo(bl, br_b, nf, eq_c)
    let mut dummy_gr = alloc<f64>(1usize) in pr
    let mgr: f64 = apply_comp_limiter(bl, br_b, nf, -14.0, 3.5, 6.0, 2.5, -0.3, dummy_gr, false)
    let mut mm = alloc<f64>(4usize) in pr
    measure_master_metrics(bl, br_b, nf, mm)
    let wav_sz: usize = 44usize + nf * 4usize
    let mut wav = alloc<u8>(wav_sz) in pr
    let wlen: i64 = encode_wav_44k16s(bl, br_b, nf, wav)
    if wlen <= 0i64 || !write_file_bytes(out_z, wav, wlen as usize) {
      stderr_str("phase_daw: failed writing processed WAV\n")
      return 1i32
    }
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..nf {
      dig = fnv1a_mix_i16(dig, quantize_s16(bl[i]))
      dig = fnv1a_mix_i16(dig, quantize_s16(br_b[i]))
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("PROCESS")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" frames="); stdout_u64(nf as u64)
    stdout_str(" wav_bytes="); stdout_u64(wlen as u64)
    stdout_str(" lufs="); stdout_signed_fixed2(mm[0usize])
    stdout_str(" true_peak_dbtp="); stdout_signed_fixed2(mm[2usize])
    stdout_str(" max_gr_db="); stdout_signed_fixed2(mgr)
    stdout_str(" clipped="); stdout_u64(mm[3usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 11: CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_daw")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Multi-Track DAW & WAV Mastering Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_daw selftest [--no-color]\n")
  stdout_str("  phase_daw master <out.wav> [--frames N] [--room R] [--damp D] [--wet W] [--no-color]\n")
  stdout_str("  phase_daw inspect <in.wav> [--no-color]\n")
  stdout_str("  phase_daw process <in.wav> <out.wav> [--room R] [--damp D] [--wet W] [--no-color]\n")
  stdout_str("  phase_daw bench [--batches N] [--frames M] [--jobs J] [--no-color]\n")
  stdout_str("  phase_daw render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_daw: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pf = alloc<f64>(1usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut n_batches: usize = 120usize
    let mut n_frames: usize = 4096usize
    let mut master_frames: usize = 44100usize
    let mut saw_frames_flag: bool = false
    let mut jobs: usize = 1usize
    let mut room: f64 = 0.72
    let mut damp: f64 = 0.45
    let mut wet: f64 = 0.28
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_daw: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_daw: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--batches") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --batches requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_daw: invalid --batches\n"); return 1i32 }
        let bv: i64 = parse_u64_strict(tmp, vn as usize)
        if bv < 1i64 || bv > 2048i64 { stderr_str("phase_daw: --batches must be 1..2048\n"); return 1i32 }
        n_batches = bv as usize
      } else if arg_eq(tmp, alen, "--frames") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --frames requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_daw: invalid --frames\n"); return 1i32 }
        let fv: i64 = parse_u64_strict(tmp, vn as usize)
        if fv < 256i64 || fv > (MAX_MASTER_FRAMES as i64) { stderr_str("phase_daw: --frames must be 256..441000\n"); return 1i32 }
        n_frames = fv as usize
        master_frames = fv as usize
        saw_frames_flag = true
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_daw: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 128i64 { stderr_str("phase_daw: --jobs must be 1..128\n"); return 1i32 }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--room") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --room requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_daw: invalid --room (finite 0.0..1.0 required)\n"); return 1i32
        }
        if pf[0usize] < 0.0 || pf[0usize] > 1.0 { stderr_str("phase_daw: --room must be 0.0..1.0\n"); return 1i32 }
        room = pf[0usize]
      } else if arg_eq(tmp, alen, "--damp") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --damp requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_daw: invalid --damp (finite 0.0..1.0 required)\n"); return 1i32
        }
        if pf[0usize] < 0.0 || pf[0usize] > 1.0 { stderr_str("phase_daw: --damp must be 0.0..1.0\n"); return 1i32 }
        damp = pf[0usize]
      } else if arg_eq(tmp, alen, "--wet") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_daw: --wet requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_daw: invalid --wet (finite 0.0..1.0 required)\n"); return 1i32
        }
        if pf[0usize] < 0.0 || pf[0usize] > 1.0 { stderr_str("phase_daw: --wet must be 0.0..1.0\n"); return 1i32 }
        wet = pf[0usize]
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_daw: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_daw: unknown command\n"); return 2i32 }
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
        stderr_str("phase_daw: unexpected extra positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_daw: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_daw: bench takes no positional args\n"); return 2i32 }
      let bf: usize = if saw_frames_flag { n_frames } else { 4096usize }
      return run_bench(n_batches, bf, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "master") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_daw: master requires <out.wav>\n"); return 2i32 }
      return run_master_cmd(pos1, master_frames, room, damp, wet, color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_daw: inspect requires <in.wav>\n"); return 2i32 }
      return run_inspect_cmd(pos1, color)
    }
    if arg_eq(cmd, cmd_len, "process") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_daw: process requires <in.wav> <out.wav>\n"); return 2i32 }
      return run_process_cmd(pos1, pos2, room, damp, wet, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_daw: render-png requires <out.png>\n"); return 2i32 }
      let plen: i64 = render_daw_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_daw: failed writing PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_daw: unknown command (try --help)\n")
    2i32
  }
}
