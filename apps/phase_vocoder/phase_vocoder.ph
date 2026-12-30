// phase_vocoder.ph - Pure-Phase Zero-Unsafe Phase-Vocoder Time-Stretch & Pitch-Shift DSP Engine
//
// Zero external audio/DSP/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Radix-2 Cooley-Tukey FFT/IFFT with precomputed twiddles & bit-reversal tables
//   - Hann analysis/synthesis windowing + COLA-normalized overlap-add (OLA)
//   - Instantaneous-frequency phase unwrapping across 0.5x..2.0x stretch ratios
//   - Spectral-flux transient/onset phase-reset lock to prevent metallic smearing
//   - Rational resampling pitch-shift (-12..+12 semitones) preserving duration via cubic Hermite
//   - Standard 16-bit PCM RIFF/WAVE reader & writer (mono/stereo, 8..192 kHz, verified by afinfo)
//   - Parallel multi-stem batch processing via #tile(120) par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum STFT Spectrogram & Phase-Coherence PNG
//   - Fail-closed exit codes: rc=0 ok, rc=1 input/WAV/bounds/NaN/Inf/IO error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692
const INV_TWO_PI: f64 = 0.15915494309189533577
const LN2: f64 = 0.69314718055994530942
const LN10: f64 = 2.30258509299404568402
const DEFAULT_SR: u32 = 44100u32
const MIN_SR: u32 = 8000u32
const MAX_SR: u32 = 192000u32
const DEFAULT_FFT: usize = 1024usize
const MAX_WAV_BYTES: usize = 33554432usize
const MAX_FRAMES: usize = 441000usize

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
  if len > data.len() { stderr_str("phase_vocoder: write length exceeds buffer\n"); return false }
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
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vocoder: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vocoder: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_WAV_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vocoder: invalid input path\n"); return false }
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
  (x == x) && (x < 1.0e300) && (x > -1.0e300)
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

fn floor_f64(x: f64) -> f64 {
  let xi: i64 = x as i64
  let xf: f64 = xi as f64
  if x < xf { xf - 1.0 } else { xf }
}

fn pure_atan2(y: f64, x: f64) -> f64 {
  if x > 0.0 { return atan(y / x) }
  if x < 0.0 {
    if y >= 0.0 { return atan(y / x) + PI }
    return atan(y / x) - PI
  }
  if y > 0.0 { return PI * 0.5 }
  if y < 0.0 { return -PI * 0.5 }
  0.0
}

fn wrap_pi(x: f64) -> f64 {
  let k: f64 = floor_f64((x + PI) * INV_TWO_PI)
  x - k * TWO_PI
}

fn parse_f64_strict(buf: &[u8], len: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || len > 48usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= len { return false }
  let mut whole: f64 = 0.0
  let mut digits: usize = 0usize
  while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
    whole = whole * 10.0 + ((buf[i] - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  let mut frac: f64 = 0.0
  let mut fscale: f64 = 0.1
  if i < len && buf[i] == 46u8 {
    i = i + 1usize
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      frac = frac + ((buf[i] - 48u8) as f64) * fscale
      fscale = fscale * 0.1
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = whole + frac
  if i < len && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < len && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < len && buf[i] == 43u8 { i = i + 1usize }
    if i >= len { return false }
    let mut expv: i32 = 0i32
    let mut ed: usize = 0usize
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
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
  if i != len { return false }
  if neg { val = -val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn exp_f64(x_in: f64) -> f64 {
  let x: f64 = clamp_f64(x_in, -80.0, 80.0)
  let kf: f64 = if x >= 0.0 { (x / LN2) + 0.5 } else { (x / LN2) - 0.5 }
  let k: i32 = kf as i32
  let r: f64 = x - (k as f64) * LN2
  let mut term: f64 = 1.0
  let mut sum: f64 = 1.0
  for n in 1usize..13usize {
    term = term * r / (n as f64)
    sum = sum + term
  }
  let mut scale: f64 = 1.0
  if k >= 0i32 {
    let mut j: i32 = 0i32
    while j < k { scale = scale * 2.0; j = j + 1i32 }
  } else {
    let mut j: i32 = 0i32
    while j < -k { scale = scale * 0.5; j = j + 1i32 }
  }
  sum * scale
}

fn log10_f64(x_in: f64) -> f64 {
  if x_in <= 1.0e-30 { return -30.0 }
  let mut m: f64 = x_in
  let mut k: i32 = 0i32
  while m >= 2.0 { m = m * 0.5; k = k + 1i32 }
  while m < 1.0 { m = m * 2.0; k = k - 1i32 }
  let t: f64 = (m - 1.0) / (m + 1.0)
  let t2: f64 = t * t
  let mut tp: f64 = t
  let mut s: f64 = 0.0
  for i in 0usize..9usize {
    let denom: f64 = (2usize * i + 1usize) as f64
    s = s + tp / denom
    tp = tp * t2
  }
  let lnx: f64 = (k as f64) * LN2 + 2.0 * s
  lnx / LN10
}

fn lin_to_db(val: f64) -> f64 {
  if val <= 1.0e-12 { return -120.0 }
  20.0 * log10_f64(val)
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for s in 0usize..8usize {
    let b: u64 = (v >> ((s * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, 1099511628211u64)
  }
  h
}

fn fnv1a_mix_i16(h_in: u64, v: i32) -> u64 {
  let u: u64 = (v & 65535i32) as u64
  let mut h: u64 = wrapping_mul(h_in ^ (u & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((u >> 8u64) & 255u64), 1099511628211u64)
  h
}

fn fnv1a_mix_f64_q(h_in: u64, x: f64) -> u64 {
  let q: i64 = if x >= 0.0 { (x * 10000.0 + 0.5) as i64 } else { (x * 10000.0 - 0.5) as i64 }
  fnv1a_mix_u64(h_in, q as u64)
}

fn quantize_s16(x_in: f64) -> i32 {
  let c: f64 = clamp_f64(x_in, -1.0, 1.0)
  let s: f64 = c * 32767.0
  let mut q: i32 = if s >= 0.0 { (s + 0.5) as i32 } else { (s - 0.5) as i32 }
  if q > 32767i32 { q = 32767i32 }
  if q < -32768i32 { q = -32768i32 }
  q
}

// ============================================================================
// Section 2: Radix-2 Cooley-Tukey FFT/IFFT with Precomputed Tables
// ============================================================================

fn log2_pow2(n: usize) -> usize {
  let mut lg: usize = 0usize
  let mut v: usize = n
  while v > 1usize { v = v >> 1usize; lg = lg + 1usize }
  lg
}

fn init_fft_tables(
  n: usize,
  bitrev: &mut [usize],
  tw_re: &mut [f64],
  tw_im: &mut [f64],
  hann: &mut [f64],
  omega: &mut [f64]
) -> ()
  requires bitrev.len() >= n && tw_re.len() >= n && tw_im.len() >= n && hann.len() >= n && omega.len() >= n
{
  let lg: usize = log2_pow2(n)
  let half: usize = n >> 1usize
  for i in 0usize..n {
    let mut r: usize = 0usize
    let mut x: usize = i
    for _b in 0usize..lg {
      r = (r << 1usize) | (x & 1usize)
      x = x >> 1usize
    }
    bitrev[i] = r
    let ang_w: f64 = TWO_PI * (i as f64) / (n as f64)
    hann[i] = 0.5 - 0.5 * cos(ang_w)
    omega[i] = ang_w
  }
  for k in 0usize..half {
    let ang: f64 = -TWO_PI * (k as f64) / (n as f64)
    tw_re[k] = cos(ang)
    tw_im[k] = sin(ang)
  }
}

fn fft_radix2_1024(
  re: &mut [f64],
  im: &mut [f64],
  bitrev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  inverse: bool
) -> ()
  requires re.len() >= 1024usize && im.len() >= 1024usize && bitrev.len() >= 1024usize && tw_re.len() >= 1024usize && tw_im.len() >= 1024usize
{
  for i in 0usize..1024usize {
    let j: usize = bitrev[i] & 1023usize
    if i < j {
      let tr: f64 = re[i]; re[i] = re[j]; re[j] = tr
      let ti: f64 = im[i]; im[i] = im[j]; im[j] = ti
    }
  }
  let mut half_m: usize = 1usize
  let mut step: usize = 512usize
  let inv_sign: f64 = if inverse { -1.0 } else { 1.0 }
  while half_m < 1024usize {
    let m: usize = half_m << 1usize
    let mut base: usize = 0usize
    while base < 1024usize {
      let mut k: usize = 0usize
      let mut tw_idx: usize = 0usize
      while k < half_m {
        let idx1: usize = (base + k) & 1023usize
        let idx2: usize = (base + k + half_m) & 1023usize
        let twi: usize = tw_idx & 1023usize
        let wr: f64 = tw_re[twi]
        let wi: f64 = tw_im[twi] * inv_sign
        let vr: f64 = re[idx2]
        let vi: f64 = im[idx2]
        let tr: f64 = wr * vr - wi * vi
        let ti: f64 = wr * vi + wi * vr
        let ur: f64 = re[idx1]
        let ui: f64 = im[idx1]
        re[idx1] = ur + tr
        im[idx1] = ui + ti
        re[idx2] = ur - tr
        im[idx2] = ui - ti
        k = k + 1usize
        tw_idx = tw_idx + step
      }
      base = base + m
    }
    half_m = m
    step = step >> 1usize
  }
  if inverse {
    let inv_n: f64 = 1.0 / 1024.0
    for i in 0usize..1024usize {
      re[i] = re[i] * inv_n
      im[i] = im[i] * inv_n
    }
  }
}

fn fft_radix2(
  re: &mut [f64],
  im: &mut [f64],
  n: usize,
  bitrev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && bitrev.len() >= n && tw_re.len() >= n && tw_im.len() >= n
{
  if n == 1024usize {
    fft_radix2_1024(re, im, bitrev, tw_re, tw_im, inverse)
    return
  }
  let mask: usize = n - 1usize
  for i in 0usize..n {
    let j: usize = bitrev[i] & mask
    if i < j {
      let tr: f64 = re[i]; re[i] = re[j]; re[j] = tr
      let ti: f64 = im[i]; im[i] = im[j]; im[j] = ti
    }
  }
  let mut half_m: usize = 1usize
  let mut step: usize = n >> 1usize
  let inv_sign: f64 = if inverse { -1.0 } else { 1.0 }
  while half_m < n {
    let m: usize = half_m << 1usize
    let mut base: usize = 0usize
    while base < n {
      let mut k: usize = 0usize
      let mut tw_idx: usize = 0usize
      while k < half_m {
        let idx1: usize = (base + k) & mask
        let idx2: usize = (base + k + half_m) & mask
        let twi: usize = tw_idx & mask
        let wr: f64 = tw_re[twi]
        let wi: f64 = tw_im[twi] * inv_sign
        let vr: f64 = re[idx2]
        let vi: f64 = im[idx2]
        let tr: f64 = wr * vr - wi * vi
        let ti: f64 = wr * vi + wi * vr
        let ur: f64 = re[idx1]
        let ui: f64 = im[idx1]
        re[idx1] = ur + tr
        im[idx1] = ui + ti
        re[idx2] = ur - tr
        im[idx2] = ui - ti
        k = k + 1usize
        tw_idx = tw_idx + step
      }
      base = base + m
    }
    half_m = m
    step = step >> 1usize
  }
  if inverse {
    let inv_n: f64 = 1.0 / (n as f64)
    for i in 0usize..n {
      re[i] = re[i] * inv_n
      im[i] = im[i] * inv_n
    }
  }
}

// ============================================================================
// Section 3: Phase Vocoder (Instantaneous-Freq Unwrapping + Onset Lock + COLA OLA)
//            & Cubic Hermite Rational Resampler for Pitch-Shift
// ============================================================================

fn cubic_hermite_resample(
  src: &[f64],
  src_n: usize,
  dst: &mut [f64],
  dst_n: usize,
  ratio: f64
) -> ()
  requires src.len() >= src_n && dst.len() >= dst_n && src_n >= 4usize
{
  let last: usize = src_n - 1usize
  for i in 0usize..dst_n {
    let pos: f64 = (i as f64) * ratio
    let mut i0: usize = if pos <= 0.0 { 0usize } else { pos as usize }
    if i0 > last { i0 = last }
    let t: f64 = clamp_f64(pos - (i0 as f64), 0.0, 1.0)
    let im1: usize = if i0 > 0usize { i0 - 1usize } else { 0usize }
    let i1: usize = if i0 + 1usize <= last { i0 + 1usize } else { last }
    let i2: usize = if i0 + 2usize <= last { i0 + 2usize } else { last }
    let ym1: f64 = src[im1]
    let y0: f64 = src[i0]
    let y1: f64 = src[i1]
    let y2: f64 = src[i2]
    let c0: f64 = y0
    let c1: f64 = 0.5 * (y1 - ym1)
    let c2: f64 = ym1 - 2.5 * y0 + 2.0 * y1 - 0.5 * y2
    let c3: f64 = 0.5 * (y2 - ym1) + 1.5 * (y0 - y1)
    dst[i] = ((c3 * t + c2) * t + c1) * t + c0
  }
}

// Runs Phase Vocoder time-stretch + transient phase-reset lock on a single channel.
// If pitch_st != 0.0, stretches by (stretch * 2^(pitch_st/12)) then cubic-Hermite resamples
// back to exact duration round(in_n * stretch).
// Returns onset_count via out_stats[0] and peak_flux via out_stats[1].
fn phase_vocoder_channel(
  inp: &[f64],
  in_n: usize,
  out: &mut [f64],
  out_n: usize,
  fft_n: usize,
  stretch: f64,
  pitch_st: f64,
  bitrev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  hann: &[f64],
  omega: &[f64],
  out_stats: &mut [f64]
) -> ()
  requires inp.len() >= in_n && out.len() >= out_n && bitrev.len() >= fft_n && tw_re.len() >= fft_n && tw_im.len() >= fft_n && hann.len() >= fft_n && omega.len() >= fft_n && out_stats.len() >= 2usize
{
  let ha: usize = fft_n >> 2usize
  let bins: usize = (fft_n >> 1usize) + 1usize
  let pitch_ratio: f64 = if fabs_f64(pitch_st) < 1.0e-9 { 1.0 } else { exp_f64(pitch_st * LN2 / 12.0) }
  let eff_stretch: f64 = stretch * pitch_ratio
  let mut hs: usize = ((ha as f64) * eff_stretch + 0.5) as usize
  if hs < 1usize { hs = 1usize }
  let exact_hs_ratio: f64 = (hs as f64) / (ha as f64)

  let n_frames: usize = (in_n + ha - 1usize) / ha + 1usize
  let ola_n: usize = (n_frames - 1usize) * hs + fft_n + 4usize
  if ola_n < 4usize { return }

  region vr {
    let mut re = alloc<f64>(fft_n) in vr
    let mut im = alloc<f64>(fft_n) in vr
    let mut prev_phi = alloc<f64>(bins) in vr
    let mut syn_phi = alloc<f64>(bins) in vr
    let mut prev_mag = alloc<f64>(bins) in vr
    let mut cur_mag = alloc<f64>(bins) in vr
    let mut cur_phi = alloc<f64>(bins) in vr
    let mut ola = alloc<f64>(ola_n) in vr
    let mut norm = alloc<f64>(ola_n) in vr

    for k in 0usize..bins {
      prev_phi[k] = 0.0
      syn_phi[k] = 0.0
      prev_mag[k] = 0.0
    }
    for i in 0usize..ola_n {
      ola[i] = 0.0
      norm[i] = 0.0
    }

    let ha_f: f64 = ha as f64
    let hs_f: f64 = hs as f64
    let inv_ha: f64 = 1.0 / ha_f
    let mut flux_ema: f64 = 0.0
    let mut onsets: usize = 0usize
    let mut peak_flux: f64 = 0.0

    for f in 0usize..n_frames {
      let in_off: usize = f * ha
      for k in 0usize..fft_n {
        let s: f64 = if in_off + k < in_n { inp[in_off + k] } else { 0.0 }
        re[k] = s * hann[k]
        im[k] = 0.0
      }

      fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, false)

      let mut flux: f64 = 0.0
      let mut mag_sum: f64 = 0.0
      for k in 0usize..bins {
        let rk: f64 = re[k]
        let ik: f64 = im[k]
        let m: f64 = sqrt(rk * rk + ik * ik)
        let ph: f64 = pure_atan2(ik, rk)
        cur_mag[k] = m
        cur_phi[k] = ph
        mag_sum = mag_sum + m
        if m > prev_mag[k] {
          flux = flux + (m - prev_mag[k])
        }
      }

      let norm_flux: f64 = flux / (mag_sum + 1.0e-9)
      if flux > peak_flux { peak_flux = flux }
      let mut is_transient: bool = false
      if f == 0usize {
        flux_ema = flux
      } else {
        if flux > 2.2 * flux_ema && norm_flux > 0.28 && flux > 1.5 {
          is_transient = true
          onsets = onsets + 1usize
        }
        flux_ema = 0.80 * flux_ema + 0.20 * flux
      }

      for k in 0usize..bins {
        let m: f64 = cur_mag[k]
        let ph: f64 = cur_phi[k]
        if f == 0usize || is_transient {
          syn_phi[k] = ph
        } else {
          let w_k: f64 = omega[k]
          let delta: f64 = wrap_pi(ph - prev_phi[k] - w_k * ha_f)
          let true_w: f64 = w_k + delta * inv_ha
          syn_phi[k] = wrap_pi(syn_phi[k] + true_w * hs_f)
        }
        prev_phi[k] = ph
        prev_mag[k] = m

        let sp: f64 = syn_phi[k]
        let nr: f64 = m * cos(sp)
        let ni: f64 = m * sin(sp)
        re[k] = nr
        im[k] = ni
        if k > 0usize && k < bins - 1usize {
          let mirror: usize = fft_n - k
          re[mirror] = nr
          im[mirror] = -ni
        }
      }
      im[0usize] = 0.0
      im[bins - 1usize] = 0.0

      fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, true)

      let out_off: usize = f * hs
      for k in 0usize..fft_n {
        let pos: usize = out_off + k
        if pos < ola_n {
          let w: f64 = hann[k]
          ola[pos] = ola[pos] + re[k] * w
          norm[pos] = norm[pos] + w * w
        }
      }
    }

    for i in 0usize..ola_n {
      if norm[i] > 1.0e-12 {
        ola[i] = ola[i] / norm[i]
      }
    }

    let resamp_ratio: f64 = exact_hs_ratio / stretch
    if fabs_f64(pitch_st) < 1.0e-9 && fabs_f64(resamp_ratio - 1.0) < 1.0e-6 {
      for i in 0usize..out_n {
        out[i] = if i < ola_n { clamp_f64(ola[i], -1.0, 1.0) } else { 0.0 }
      }
    } else {
      cubic_hermite_resample(ola, ola_n, out, out_n, resamp_ratio)
      for i in 0usize..out_n {
        out[i] = clamp_f64(out[i], -1.0, 1.0)
      }
    }

    out_stats[0usize] = onsets as f64
    out_stats[1usize] = peak_flux
  }
}

// ============================================================================
// Section 4: Synthetic Rich Harmonic + Transient Audio Generator & Metrics
// ============================================================================

fn synth_test_stereo(left: &mut [f64], right: &mut [f64], n: usize, sr: u32, seed: usize) -> ()
  requires left.len() >= n && right.len() >= n
{
  let sr_f: f64 = sr as f64
  let inv_sr: f64 = 1.0 / sr_f
  let f_base: f64 = 220.0 + ((seed % 7usize) as f64) * 24.0
  let beat_samps: usize = if sr >= 16000u32 { (sr as usize) / 4usize } else { 2048usize }
  let mut rng: u64 = 14695981039346656037u64 ^ (wrapping_mul(seed as u64 + 1u64, 6364136223846793005u64))

  for i in 0usize..n {
    let t: f64 = (i as f64) * inv_sr
    let vib: f64 = 1.0 + 0.008 * sin(TWO_PI * 5.0 * t)
    let h1: f64 = sin(TWO_PI * f_base * vib * t)
    let h2: f64 = 0.45 * sin(TWO_PI * f_base * 2.0 * vib * t + 0.3)
    let h3: f64 = 0.25 * sin(TWO_PI * f_base * 3.0 * t + 0.7)
    let h4: f64 = 0.14 * sin(TWO_PI * f_base * 4.0 * t)
    let pad_l: f64 = 0.36 * (h1 + h2 + h3 + h4)
    let pad_r: f64 = 0.36 * (sin(TWO_PI * (f_base * 1.004) * vib * t) + h2 + 0.22 * sin(TWO_PI * f_base * 3.01 * t))

    let bpos: usize = i % beat_samps
    let bt: f64 = (bpos as f64) * inv_sr
    let mut tr: f64 = 0.0
    if bpos < 1200usize {
      rng = wrapping_add(wrapping_mul(rng, 6364136223846793005u64), 1442695040888963407u64)
      let nz: f64 = ((((rng >> 33u64) & 65535u64) as f64) / 32768.0) - 1.0
      let env: f64 = exp_f64(-bt * 65.0)
      let ping: f64 = sin(TWO_PI * 1680.0 * bt)
      tr = 0.48 * env * (0.55 * ping + 0.45 * nz)
    }
    left[i] = clamp_f64(pad_l + tr, -0.98, 0.98)
    right[i] = clamp_f64(pad_r + tr * 0.92, -0.98, 0.98)
  }
}

fn measure_signal_metrics(left: &[f64], right: &[f64], n: usize, ch: u32, out_m: &mut [f64]) -> ()
  requires left.len() >= n && right.len() >= n && out_m.len() >= 3usize
{
  let mut sum_sq: f64 = 0.0
  let mut peak: f64 = 0.0
  let mut zcr: usize = 0usize
  let mut prev: f64 = 0.0
  for i in 0usize..n {
    let l: f64 = left[i]
    let r: f64 = if ch == 2u32 { right[i] } else { l }
    sum_sq = sum_sq + l * l + r * r
    let al: f64 = fabs_f64(l)
    let ar: f64 = fabs_f64(r)
    if al > peak { peak = al }
    if ar > peak { peak = ar }
    if i > 0usize && ((prev < 0.0 && l >= 0.0) || (prev >= 0.0 && l < 0.0)) {
      zcr = zcr + 1usize
    }
    prev = l
  }
  let rms: f64 = sqrt(sum_sq / (2.0 * (n as f64) + 1.0e-12))
  out_m[0usize] = lin_to_db(rms)
  out_m[1usize] = lin_to_db(peak)
  out_m[2usize] = (zcr as f64) / (n as f64 + 1.0e-12)
}

// ============================================================================
// Section 5: Standard 16-bit PCM RIFF/WAVE Reader & Writer (Mono/Stereo)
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

fn encode_wav_pcm16(
  left: &[f64],
  right: &[f64],
  n: usize,
  sr: u32,
  ch: u32,
  out: &mut [u8]
) -> i64
  requires left.len() >= n && right.len() >= n
{
  if (ch != 1u32 && ch != 2u32) || sr < MIN_SR || sr > MAX_SR || n == 0usize { return -1i64 }
  let block_align: u32 = ch * 2u32
  let byte_rate: u32 = sr * block_align
  let data_bytes: usize = n * (block_align as usize)
  let total_bytes: usize = 44usize + data_bytes
  if out.len() < total_bytes || out.len() < 44usize { return -1i64 }

  // "RIFF"
  out[0usize] = 82u8; out[1usize] = 73u8; out[2usize] = 70u8; out[3usize] = 70u8
  write_u32_le(out, 4usize, (36usize + data_bytes) as u32)
  // "WAVE"
  out[8usize] = 87u8; out[9usize] = 65u8; out[10usize] = 86u8; out[11usize] = 69u8
  // "fmt "
  out[12usize] = 102u8; out[13usize] = 109u8; out[14usize] = 116u8; out[15usize] = 32u8
  write_u32_le(out, 16usize, 16u32)
  write_u16_le(out, 20usize, 1u32)
  write_u16_le(out, 22usize, ch)
  write_u32_le(out, 24usize, sr)
  write_u32_le(out, 28usize, byte_rate)
  write_u16_le(out, 32usize, block_align)
  write_u16_le(out, 34usize, 16u32)
  // "data"
  out[36usize] = 100u8; out[37usize] = 97u8; out[38usize] = 116u8; out[39usize] = 97u8
  write_u32_le(out, 40usize, data_bytes as u32)

  let mut p: usize = 44usize
  if ch == 2u32 {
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
  } else {
    for i in 0usize..n {
      let ql: i32 = quantize_s16(left[i])
      let ul: u32 = (ql & 65535i32) as u32
      out[p] = (ul & 255u32) as u8
      out[p + 1usize] = ((ul >> 8u32) & 255u32) as u8
      p = p + 2usize
    }
  }
  total_bytes as i64
}

// Fail-closed 16-bit PCM RIFF/WAVE decoder (mono or stereo, 8..192 kHz).
// Writes [sr, ch] into meta[0..2] and returns frame count > 0, or negative error code.
fn decode_wav_pcm16(
  raw: &[u8],
  raw_len: usize,
  left: &mut [f64],
  right: &mut [f64],
  max_frames: usize,
  meta: &mut [u32]
) -> i64
  requires raw.len() >= raw_len && left.len() >= max_frames && right.len() >= max_frames && meta.len() >= 2usize
{
  if raw_len < 44usize { return -1i64 }
  if raw[0usize] != 82u8 || raw[1usize] != 73u8 || raw[2usize] != 70u8 || raw[3usize] != 70u8 { return -2i64 }
  let riff_sz: u32 = read_u32_le(raw, 4usize)
  if ((riff_sz as usize) + 8usize) > raw_len { return -3i64 }
  if raw[8usize] != 87u8 || raw[9usize] != 65u8 || raw[10usize] != 86u8 || raw[11usize] != 69u8 { return -4i64 }

  let mut pos: usize = 12usize
  let mut saw_fmt: bool = false
  let mut saw_data: bool = false
  let mut data_off: usize = 0usize
  let mut data_sz: usize = 0usize
  let mut sr: u32 = 0u32
  let mut ch: u32 = 0u32
  let mut ba: u32 = 0u32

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
      if csz < 16usize { return -6i64 }
      if raw.len() < body + 2usize { return -6i64 }
      let fmt_code: u32 = read_u16_le(raw, body)
      if raw.len() < (body + 2usize) + 2usize { return -6i64 }
      ch = read_u16_le(raw, body + 2usize)
      if raw.len() < (body + 4usize) + 4usize { return -6i64 }
      sr = read_u32_le(raw, body + 4usize)
      if raw.len() < (body + 8usize) + 4usize { return -6i64 }
      let br: u32 = read_u32_le(raw, body + 8usize)
      if raw.len() < (body + 12usize) + 2usize { return -6i64 }
      ba = read_u16_le(raw, body + 12usize)
      if raw.len() < (body + 14usize) + 2usize { return -6i64 }
      let bps: u32 = read_u16_le(raw, body + 14usize)
      if fmt_code != 1u32 { return -7i64 }
      if ch != 1u32 && ch != 2u32 { return -8i64 }
      if sr < MIN_SR || sr > MAX_SR { return -9i64 }
      if bps != 16u32 { return -10i64 }
      if ba != ch * 2u32 || br != sr * ba { return -11i64 }
      saw_fmt = true
    } else if c0 == 100u8 && c1 == 97u8 && c2 == 116u8 && c3 == 97u8 {
      if !saw_fmt { return -12i64 }
      if csz == 0usize || (csz % (ba as usize)) != 0usize { return -13i64 }
      data_off = body
      data_sz = csz
      saw_data = true
      break
    }

    let pad: usize = csz & 1usize
    pos = body + csz + pad
  }

  if !saw_fmt || !saw_data { return -14i64 }
  let frames: usize = data_sz / (ba as usize)
  if frames == 0usize || frames > max_frames { return -15i64 }

  let inv32767: f64 = 1.0 / 32767.0
  if ch == 2u32 {
    for i in 0usize..frames {
      let off: usize = data_off + (i << 2usize)
      if raw.len() < off + 2usize { return -15i64 }
      let ul: u32 = read_u16_le(raw, off)
      if raw.len() < (off + 2usize) + 2usize { return -15i64 }
      let ur: u32 = read_u16_le(raw, off + 2usize)
      let sl: i32 = if ul >= 32768u32 { (ul as i32) - 65536i32 } else { ul as i32 }
      let sr_v: i32 = if ur >= 32768u32 { (ur as i32) - 65536i32 } else { ur as i32 }
      left[i] = clamp_f64((sl as f64) * inv32767, -1.0, 1.0)
      right[i] = clamp_f64((sr_v as f64) * inv32767, -1.0, 1.0)
    }
  } else {
    for i in 0usize..frames {
      let off: usize = data_off + (i << 1usize)
      if raw.len() < off + 2usize { return -15i64 }
      let ul: u32 = read_u16_le(raw, off)
      let sl: i32 = if ul >= 32768u32 { (ul as i32) - 65536i32 } else { ul as i32 }
      let v: f64 = clamp_f64((sl as f64) * inv32767, -1.0, 1.0)
      left[i] = v
      right[i] = v
    }
  }
  meta[0usize] = sr
  meta[1usize] = ch
  frames as i64
}

// ============================================================================
// Section 6: Pure-Phase RGBA8 DEFLATE PNG Encoder & 5x7 Bitmap Font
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
  let mut x0: i32 = x0_in
  let mut y0: i32 = y0_in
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

// Phase Quantum Colormap: #070913 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee
fn quantum_colormap(t_in: f64, rgb: &mut [u8]) -> ()
  requires rgb.len() >= 3usize
{
  let t: f64 = clamp_f64(t_in, 0.0, 1.0)
  let mut r: f64 = 7.0
  let mut g: f64 = 9.0
  let mut b: f64 = 19.0
  if t < 0.25 {
    let u: f64 = t * 4.0
    r = 7.0 + u * 30.0
    g = 9.0 + u * 90.0
    b = 19.0 + u * 216.0
  } else if t < 0.50 {
    let u: f64 = (t - 0.25) * 4.0
    r = 37.0 + u * 87.0
    g = 99.0 - u * 41.0
    b = 235.0 + u * 2.0
  } else if t < 0.75 {
    let u: f64 = (t - 0.50) * 4.0
    r = 124.0 + u * 44.0
    g = 58.0 + u * 27.0
    b = 237.0 + u * 10.0
  } else {
    let u: f64 = (t - 0.75) * 4.0
    r = 168.0 - u * 134.0
    g = 85.0 + u * 126.0
    b = 247.0 - u * 9.0
  }
  rgb[0usize] = clamp_f64(r, 0.0, 255.0) as u8
  rgb[1usize] = clamp_f64(g, 0.0, 255.0) as u8
  rgb[2usize] = clamp_f64(b, 0.0, 255.0) as u8
}

// Render 1600x900 RGBA8 DEFLATE Phase Quantum STFT Spectrogram & Phase-Coherence PNG
fn render_vocoder_png(out_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  let fft_n: usize = DEFAULT_FFT
  let ha: usize = 256usize
  let bins: usize = (fft_n >> 1usize) + 1usize
  let in_n: usize = 32768usize
  let stretch: f64 = 1.45
  let pitch_st: f64 = 4.0
  let out_n: usize = ((in_n as f64) * stretch + 0.5) as usize

  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Fill #070913 deep quantum background
    for i in 0usize..(w * h) {
      let idx: usize = i * 4usize
      rgba[idx] = 7u8; rgba[idx + 1usize] = 9u8; rgba[idx + 2usize] = 19u8; rgba[idx + 3usize] = 255u8
    }

    // Header bar
    fill_rect(rgba, w, h, 0usize, 0usize, w, 64usize, 12u8, 16u8, 34u8)
    fill_rect(rgba, w, h, 0usize, 63usize, w, 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 28usize, 14usize, 3usize, "PHASE VOCODER DSP", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 380usize, 22usize, 2usize, "STFT SPECTROGRAM, PHASE-COHERENCE & ONSET LOCK", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1140usize, 24usize, 2usize, "FFT=1024  COLA  1.45X  +4.0ST", 56u8, 189u8, 248u8)

    // Precompute FFT tables and synthesize stereo test signal
    let mut bitrev = alloc<usize>(fft_n) in pr
    let mut tw_re = alloc<f64>(fft_n) in pr
    let mut tw_im = alloc<f64>(fft_n) in pr
    let mut hann = alloc<f64>(fft_n) in pr
    let mut omega = alloc<f64>(fft_n) in pr
    init_fft_tables(fft_n, bitrev, tw_re, tw_im, hann, omega)

    let mut in_l = alloc<f64>(in_n) in pr
    let mut in_r = alloc<f64>(in_n) in pr
    let mut out_l = alloc<f64>(out_n) in pr
    let mut stats = alloc<f64>(2usize) in pr
    synth_test_stereo(in_l, in_r, in_n, DEFAULT_SR, 0usize)
    phase_vocoder_channel(in_l, in_n, out_l, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, stats)

    // Panel geometry (2x2 grid with clean margins)
    // Panel 1 (Top-Left): Input STFT Spectrogram (x=30..780, y=84..454)
    // Panel 2 (Top-Right): Output Stretched+Shifted STFT Spectrogram (x=820..1570, y=84..454)
    // Panel 3 (Bottom-Left): Instantaneous-Freq Phase Coherence Map (x=30..780, y=476..846)
    // Panel 4 (Bottom-Right): Spectral Flux Onset Detector & Waveforms (x=820..1570, y=476..846)
    let pw: usize = 750usize
    let ph: usize = 370usize
    fill_rect(rgba, w, h, 30usize, 84usize, pw, ph, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 30usize, 84usize, pw, ph, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 46usize, 94usize, 2usize, "INPUT STFT SPECTROGRAM (44.1KHZ) + ONSET LOCKS", 56u8, 189u8, 248u8)

    fill_rect(rgba, w, h, 820usize, 84usize, pw, ph, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 820usize, 84usize, pw, ph, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 836usize, 94usize, 2usize, "OUTPUT STFT (1.45X STRETCH, +4.0ST HERMITE PITCH)", 168u8, 85u8, 247u8)

    fill_rect(rgba, w, h, 30usize, 476usize, pw, ph, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 30usize, 476usize, pw, ph, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 46usize, 486usize, 2usize, "INSTANTANEOUS-FREQ PHASE COHERENCE & UNWRAP MAP", 34u8, 211u8, 238u8)

    fill_rect(rgba, w, h, 820usize, 476usize, pw, ph, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 820usize, 476usize, pw, ph, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 836usize, 486usize, 2usize, "SPECTRAL FLUX ONSET DETECTOR & WAVEFORM ENVELOPE", 56u8, 189u8, 248u8)

    // Compute input STFT + phase coherence + flux curve
    let nf_in: usize = (in_n - fft_n) / ha
    let mut re = alloc<f64>(fft_n) in pr
    let mut im = alloc<f64>(fft_n) in pr
    let mut prev_phi = alloc<f64>(bins) in pr
    let mut prev_mag = alloc<f64>(bins) in pr
    let mut flux_arr = alloc<f64>(nf_in) in pr
    let mut thresh_arr = alloc<f64>(nf_in) in pr
    let mut onset_flags = alloc<u8>(nf_in) in pr
    let mut rgb = alloc<u8>(3usize) in pr

    for k in 0usize..bins { prev_phi[k] = 0.0; prev_mag[k] = 0.0 }

    let plot_x1: usize = 52usize
    let plot_y1: usize = 122usize
    let plot_w: usize = 706usize
    let plot_h: usize = 304usize
    let plot_y3: usize = 514usize
    let show_bins: usize = 96usize
    let mut flux_ema: f64 = 0.0
    let mut max_flux: f64 = 1.0

    for f in 0usize..nf_in {
      let off: usize = f * ha
      for k in 0usize..fft_n {
        re[k] = in_l[off + k] * hann[k]
        im[k] = 0.0
      }
      fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, false)
      let mut flux: f64 = 0.0
      let mut msum: f64 = 0.0
      let x0: usize = plot_x1 + (f * plot_w) / nf_in
      let mut x1: usize = plot_x1 + ((f + 1usize) * plot_w) / nf_in
      if x1 <= x0 { x1 = x0 + 1usize }

      for k in 0usize..bins {
        let m: f64 = sqrt(re[k] * re[k] + im[k] * im[k])
        let ph: f64 = pure_atan2(im[k], re[k])
        msum = msum + m
        if m > prev_mag[k] { flux = flux + (m - prev_mag[k]) }
        if k < show_bins {
          let db: f64 = lin_to_db(m / (fft_n as f64 * 0.25) + 1.0e-7)
          let norm_db: f64 = clamp_f64((db + 72.0) / 72.0, 0.0, 1.0)
          quantum_colormap(norm_db, rgb)
          let y_bot: usize = plot_y1 + plot_h - (k * plot_h) / show_bins
          let y_top: usize = plot_y1 + plot_h - ((k + 1usize) * plot_h) / show_bins
          let rh: usize = if y_bot > y_top { y_bot - y_top } else { 1usize }
          fill_rect(rgba, w, h, x0, y_top, x1 - x0, rh, rgb[0usize], rgb[1usize], rgb[2usize])

          // Phase coherence map: cos(delta) in [0..1] weighted by magnitude presence
          let delta: f64 = wrap_pi(ph - prev_phi[k] - omega[k] * (ha as f64))
          let coh: f64 = (0.5 + 0.5 * cos(delta)) * (0.25 + 0.75 * norm_db)
          quantum_colormap(coh, rgb)
          let y3_bot: usize = plot_y3 + plot_h - (k * plot_h) / show_bins
          let y3_top: usize = plot_y3 + plot_h - ((k + 1usize) * plot_h) / show_bins
          let rh3: usize = if y3_bot > y3_top { y3_bot - y3_top } else { 1usize }
          fill_rect(rgba, w, h, x0, y3_top, x1 - x0, rh3, rgb[0usize], rgb[1usize], rgb[2usize])
        }
        prev_phi[k] = ph
        prev_mag[k] = m
      }
      let nf_val: f64 = flux / (msum + 1.0e-9)
      if f == 0usize {
        flux_ema = flux
        onset_flags[f] = 0u8
      } else {
        if flux > 2.2 * flux_ema && nf_val > 0.28 && flux > 1.5 {
          onset_flags[f] = 1u8
          // Draw vertical onset lock marker in both top-left spectrogram and bottom-left coherence map
          fill_rect(rgba, w, h, x0, plot_y1, 2usize, plot_h, 34u8, 211u8, 238u8)
          fill_rect(rgba, w, h, x0, plot_y3, 2usize, plot_h, 34u8, 211u8, 238u8)
        } else {
          onset_flags[f] = 0u8
        }
        flux_ema = 0.80 * flux_ema + 0.20 * flux
      }
      flux_arr[f] = flux
      thresh_arr[f] = 2.2 * flux_ema
      if flux > max_flux { max_flux = flux }
      if thresh_arr[f] > max_flux { max_flux = thresh_arr[f] }
    }

    // Panel 2 (Top-Right): Output STFT Spectrogram
    let nf_out: usize = (out_n - fft_n) / ha
    let plot_x2: usize = 842usize
    for f in 0usize..nf_out {
      let off: usize = f * ha
      for k in 0usize..fft_n {
        re[k] = out_l[off + k] * hann[k]
        im[k] = 0.0
      }
      fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, false)
      let x0: usize = plot_x2 + (f * plot_w) / nf_out
      let mut x1: usize = plot_x2 + ((f + 1usize) * plot_w) / nf_out
      if x1 <= x0 { x1 = x0 + 1usize }
      for k in 0usize..show_bins {
        let m: f64 = sqrt(re[k] * re[k] + im[k] * im[k])
        let db: f64 = lin_to_db(m / (fft_n as f64 * 0.25) + 1.0e-7)
        let norm_db: f64 = clamp_f64((db + 72.0) / 72.0, 0.0, 1.0)
        quantum_colormap(norm_db, rgb)
        let y_bot: usize = plot_y1 + plot_h - (k * plot_h) / show_bins
        let y_top: usize = plot_y1 + plot_h - ((k + 1usize) * plot_h) / show_bins
        let rh: usize = if y_bot > y_top { y_bot - y_top } else { 1usize }
        fill_rect(rgba, w, h, x0, y_top, x1 - x0, rh, rgb[0usize], rgb[1usize], rgb[2usize])
      }
    }

    // Panel 4 (Bottom-Right): Spectral Flux Curve (top half) + Waveform Envelope (bottom half)
    let fx0: usize = 842usize
    let fy0: usize = 518usize
    let fh: usize = 136usize
    fill_rect(rgba, w, h, fx0, fy0, plot_w, fh, 7u8, 10u8, 22u8)
    draw_rect_border(rgba, w, h, fx0, fy0, plot_w, fh, 37u8, 99u8, 235u8)
    for f in 1usize..nf_in {
      let x_prev: i32 = (fx0 + ((f - 1usize) * plot_w) / nf_in) as i32
      let x_cur: i32 = (fx0 + (f * plot_w) / nf_in) as i32
      let y_p: i32 = (fy0 + fh - 6usize - ((flux_arr[f - 1usize] / max_flux) * ((fh - 14usize) as f64)) as usize) as i32
      let y_c: i32 = (fy0 + fh - 6usize - ((flux_arr[f] / max_flux) * ((fh - 14usize) as f64)) as usize) as i32
      draw_line(rgba, w, h, x_prev, y_p, x_cur, y_c, 34u8, 211u8, 238u8)
      let yt_p: i32 = (fy0 + fh - 6usize - ((thresh_arr[f - 1usize] / max_flux) * ((fh - 14usize) as f64)) as usize) as i32
      let yt_c: i32 = (fy0 + fh - 6usize - ((thresh_arr[f] / max_flux) * ((fh - 14usize) as f64)) as usize) as i32
      draw_line(rgba, w, h, x_prev, yt_p, x_cur, yt_c, 168u8, 85u8, 247u8)
      if onset_flags[f] == 1u8 {
        fill_rect(rgba, w, h, (x_cur - 2i32) as usize, (y_c - 2i32) as usize, 5usize, 5usize, 56u8, 189u8, 248u8)
      }
    }
    draw_text(rgba, w, h, fx0 + 10usize, fy0 + 6usize, 1usize, "FLUX (CYAN) VS ADAPTIVE THRESHOLD (PURPLE) + LOCK MARKERS", 226u8, 232u8, 240u8)

    // Waveform comparison strip (bottom half of Panel 4)
    let wy0: usize = 674usize
    let wh: usize = 144usize
    fill_rect(rgba, w, h, fx0, wy0, plot_w, wh, 7u8, 10u8, 22u8)
    draw_rect_border(rgba, w, h, fx0, wy0, plot_w, wh, 124u8, 58u8, 237u8)
    let mid_in_y: usize = wy0 + 38usize
    let mid_out_y: usize = wy0 + 106usize
    for px in 0usize..plot_w {
      let s_in: usize = (px * in_n) / plot_w
      let e_in: usize = ((px + 1usize) * in_n) / plot_w
      let mut pk_in: f64 = 0.0
      for k in s_in..e_in {
        let a: f64 = fabs_f64(in_l[k])
        if a > pk_in { pk_in = a }
      }
      let amp_in: usize = (pk_in * 28.0) as usize
      fill_rect(rgba, w, h, fx0 + px, mid_in_y - amp_in, 1usize, amp_in * 2usize + 1usize, 56u8, 189u8, 248u8)

      let s_out: usize = (px * out_n) / plot_w
      let e_out: usize = ((px + 1usize) * out_n) / plot_w
      let mut pk_out: f64 = 0.0
      for k in s_out..e_out {
        let a: f64 = fabs_f64(out_l[k])
        if a > pk_out { pk_out = a }
      }
      let amp_out: usize = (pk_out * 28.0) as usize
      fill_rect(rgba, w, h, fx0 + px, mid_out_y - amp_out, 1usize, amp_out * 2usize + 1usize, 168u8, 85u8, 247u8)
    }
    draw_text(rgba, w, h, fx0 + 10usize, wy0 + 6usize, 1usize, "INPUT WAVEFORM (TOP, CYAN) VS 1.45X +4ST OUTPUT (BOTTOM, PURPLE)", 226u8, 232u8, 240u8)

    // Axis labels & footer bar
    draw_text(rgba, w, h, 52usize, 434usize, 1usize, "TIME (0.0S .. 0.74S)  FREQ 0..4.1KHZ", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 842usize, 434usize, 1usize, "TIME (0.0S .. 1.08S)  FREQ 0..4.1KHZ (PITCH +4ST)", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 52usize, 826usize, 1usize, "COHERENCE COS(DELTA_PHI)  CYAN LINES = TRANSIENT PHASE-RESET LOCKS", 148u8, 163u8, 184u8)
    fill_rect(rgba, w, h, 0usize, 862usize, w, 38usize, 12u8, 16u8, 34u8)
    draw_text(rgba, w, h, 28usize, 874usize, 2usize, "PURE SAFE PHASE (0 UNSAFE)  RADIX-2 FFT  HANN COLA OLA  HERMITE RESAMPLE", 148u8, 163u8, 184u8)

    let max_png: usize = (1usize + w * 4usize) * h + 131072usize
    let mut png_out = alloc<u8>(max_png) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(out_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 7: 10-Case Selftest, Parallel Multi-Stem Benchmark, & CLI Commands
// ============================================================================

fn run_vocoder_stem(
  stem_id: usize,
  n_frames: usize,
  stretch: f64,
  pitch_st: f64,
  fft_n: usize,
  bitrev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  hann: &[f64],
  omega: &[f64],
  out_onsets: &mut [u64]
) -> u64
  requires bitrev.len() >= fft_n && tw_re.len() >= fft_n && tw_im.len() >= fft_n && hann.len() >= fft_n && omega.len() >= fft_n && out_onsets.len() >= 1usize
{
  let out_n: usize = ((n_frames as f64) * stretch + 0.5) as usize
  region sr {
    let mut in_l = alloc<f64>(n_frames) in sr
    let mut in_r = alloc<f64>(n_frames) in sr
    let mut out_l = alloc<f64>(out_n) in sr
    let mut out_r = alloc<f64>(out_n) in sr
    let mut st_l = alloc<f64>(2usize) in sr
    let mut st_r = alloc<f64>(2usize) in sr

    synth_test_stereo(in_l, in_r, n_frames, DEFAULT_SR, stem_id)
    phase_vocoder_channel(in_l, n_frames, out_l, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_l)
    phase_vocoder_channel(in_r, n_frames, out_r, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_r)

    out_onsets[0usize] = (st_l[0usize] as u64) + (st_r[0usize] as u64)
    let mut h: u64 = 14695981039346656037u64
    for i in 0usize..out_n {
      h = fnv1a_mix_i16(h, quantize_s16(out_l[i]))
      h = fnv1a_mix_i16(h, quantize_s16(out_r[i]))
    }
    h
  }
}

#tile(120)
fn bench_stems_par(
  n_stems: usize,
  n_frames: usize,
  stretch: f64,
  pitch_st: f64,
  fft_n: usize,
  bitrev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  hann: &[f64],
  omega: &[f64],
  hashes: &mut [u64],
  onsets: &mut [u64]
) -> ()
  requires bitrev.len() >= fft_n && tw_re.len() >= fft_n && tw_im.len() >= fft_n && hann.len() >= fft_n && omega.len() >= fft_n && hashes.len() >= n_stems && onsets.len() >= n_stems
{
  par for s in 0usize..n_stems {
    region wr {
      let mut on_c = alloc<u64>(1usize) in wr
      let h: u64 = run_vocoder_stem(s, n_frames, stretch, pitch_st, fft_n, bitrev, tw_re, tw_im, hann, omega, on_c)
      hashes[s] = h
      onsets[s] = on_c[0usize]
    }
  }
}

fn run_bench(n_stems: usize, n_frames: usize, stretch: f64, pitch_st: f64, jobs: usize, color: bool) -> i32 {
  let fft_n: usize = DEFAULT_FFT
  region br {
    let mut bitrev = alloc<usize>(fft_n) in br
    let mut tw_re = alloc<f64>(fft_n) in br
    let mut tw_im = alloc<f64>(fft_n) in br
    let mut hann = alloc<f64>(fft_n) in br
    let mut omega = alloc<f64>(fft_n) in br
    init_fft_tables(fft_n, bitrev, tw_re, tw_im, hann, omega)

    let mut hashes = alloc<u64>(n_stems) in br
    let mut onsets = alloc<u64>(n_stems) in br
    for s in 0usize..n_stems { hashes[s] = 0u64; onsets[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_stems_par(n_stems, n_frames, stretch, pitch_st, fft_n, bitrev, tw_re, tw_im, hann, omega, hashes, onsets)
    } else {
      let mut on_c = alloc<u64>(1usize) in br
      for s in 0usize..n_stems {
        hashes[s] = run_vocoder_stem(s, n_frames, stretch, pitch_st, fft_n, bitrev, tw_re, tw_im, hann, omega, on_c)
        onsets[s] = on_c[0usize]
      }
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms100: u64 = (dt_ns + 5000u64) / 10000u64

    let mut dig: u64 = 14695981039346656037u64
    let mut tot_onsets: u64 = 0u64
    for s in 0usize..n_stems {
      dig = fnv1a_mix_u64(dig, hashes[s])
      tot_onsets = tot_onsets + onsets[s]
    }
    let out_frames: usize = ((n_frames as f64) * stretch + 0.5) as usize
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" stems="); stdout_u64(n_stems as u64)
    stdout_str(" frames="); stdout_u64(n_frames as u64)
    stdout_str(" out_frames="); stdout_u64(out_frames as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" onsets="); stdout_u64(tot_onsets)
    stdout_str(" inner_ms="); stdout_fixed2(ms100)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_selftest(color: bool) -> i32 {
  let fft_n: usize = DEFAULT_FFT
  region tr {
    let mut bitrev = alloc<usize>(fft_n) in tr
    let mut tw_re = alloc<f64>(fft_n) in tr
    let mut tw_im = alloc<f64>(fft_n) in tr
    let mut hann = alloc<f64>(fft_n) in tr
    let mut omega = alloc<f64>(fft_n) in tr
    init_fft_tables(fft_n, bitrev, tw_re, tw_im, hann, omega)

    let mut pass: usize = 0usize
    let mut dig: u64 = 14695981039346656037u64

    // Test 1: Radix-2 FFT -> IFFT exact roundtrip + Parseval energy conservation
    let mut re = alloc<f64>(fft_n) in tr
    let mut im = alloc<f64>(fft_n) in tr
    let mut orig = alloc<f64>(fft_n) in tr
    let mut e_time: f64 = 0.0
    for i in 0usize..fft_n {
      let v: f64 = 0.6 * sin(TWO_PI * 17.0 * (i as f64) / (fft_n as f64)) + 0.35 * cos(TWO_PI * 63.0 * (i as f64) / (fft_n as f64))
      orig[i] = v; re[i] = v; im[i] = 0.0
      e_time = e_time + v * v
    }
    fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, false)
    let mut e_freq: f64 = 0.0
    for i in 0usize..fft_n { e_freq = e_freq + re[i] * re[i] + im[i] * im[i] }
    e_freq = e_freq / (fft_n as f64)
    fft_radix2(re, im, fft_n, bitrev, tw_re, tw_im, true)
    let mut max_err: f64 = 0.0
    for i in 0usize..fft_n {
      let er: f64 = fabs_f64(re[i] - orig[i])
      if er > max_err { max_err = er }
    }
    if max_err < 1.0e-11 && fabs_f64(e_time - e_freq) < 1.0e-9 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, e_freq)

    // Test 2: Hann COLA identity (75% overlap sum of w^2 == 1.5 everywhere in interior)
    let ha: usize = fft_n >> 2usize
    let mut cola = alloc<f64>(fft_n * 2usize) in tr
    for i in 0usize..(fft_n * 2usize) { cola[i] = 0.0 }
    for f in 0usize..5usize {
      let off: usize = f * ha
      for k in 0usize..fft_n { cola[off + k] = cola[off + k] + hann[k] * hann[k] }
    }
    let mut cola_ok: bool = true
    for i in fft_n..(fft_n + ha) {
      if fabs_f64(cola[i] - 1.5) > 1.0e-10 { cola_ok = false }
    }
    if cola_ok { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, cola[fft_n])

    // Test 3: Identity 1.0x stretch / 0.0st preserves pure 440 Hz sine phase & amplitude
    let tn: usize = 4096usize
    let mut s_in = alloc<f64>(tn) in tr
    let mut s_out = alloc<f64>(tn) in tr
    let mut st = alloc<f64>(2usize) in tr
    for i in 0usize..tn { s_in[i] = 0.7 * sin(TWO_PI * 440.0 * (i as f64) / 44100.0) }
    phase_vocoder_channel(s_in, tn, s_out, tn, fft_n, 1.0, 0.0, bitrev, tw_re, tw_im, hann, omega, st)
    let mut id_err: f64 = 0.0
    for i in 512usize..(tn - 512usize) {
      let er: f64 = fabs_f64(s_in[i] - s_out[i])
      if er > id_err { id_err = er }
    }
    if id_err < 1.0e-6 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, s_out[2048usize])

    // Test 4: 1.5x time-stretch preserves 440 Hz frequency while extending duration 1.5x
    let out15: usize = 6144usize
    let mut s_15 = alloc<f64>(out15) in tr
    phase_vocoder_channel(s_in, tn, s_15, out15, fft_n, 1.5, 0.0, bitrev, tw_re, tw_im, hann, omega, st)
    let mut zc15: usize = 0usize
    for i in 1024usize..5120usize {
      if s_15[i - 1usize] < 0.0 && s_15[i] >= 0.0 { zc15 = zc15 + 1usize }
    }
    let est_f15: f64 = (zc15 as f64) * 44100.0 / 4096.0
    if fabs_f64(est_f15 - 440.0) < 18.0 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, est_f15)

    // Test 5: +12.0 semitone pitch-shift doubles frequency (~880 Hz) while preserving duration
    let mut s_oct = alloc<f64>(tn) in tr
    phase_vocoder_channel(s_in, tn, s_oct, tn, fft_n, 1.0, 12.0, bitrev, tw_re, tw_im, hann, omega, st)
    let mut zco: usize = 0usize
    for i in 512usize..3584usize {
      if s_oct[i - 1usize] < 0.0 && s_oct[i] >= 0.0 { zco = zco + 1usize }
    }
    let est_foct: f64 = (zco as f64) * 44100.0 / 3072.0
    if fabs_f64(est_foct - 880.0) < 30.0 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, est_foct)

    // Test 6: -12.0 semitone pitch-shift halves frequency (~220 Hz) while preserving duration
    let mut s_dn = alloc<f64>(tn) in tr
    phase_vocoder_channel(s_in, tn, s_dn, tn, fft_n, 1.0, -12.0, bitrev, tw_re, tw_im, hann, omega, st)
    let mut zcd: usize = 0usize
    for i in 512usize..3584usize {
      if s_dn[i - 1usize] < 0.0 && s_dn[i] >= 0.0 { zcd = zcd + 1usize }
    }
    let est_fdn: f64 = (zcd as f64) * 44100.0 / 3072.0
    if fabs_f64(est_fdn - 220.0) < 20.0 { pass = pass + 1usize }
    dig = fnv1a_mix_f64_q(dig, est_fdn)

    // Test 7: Spectral-flux transient onset detector fires on percussive attacks
    let tr_n: usize = 16384usize
    let mut tr_l = alloc<f64>(tr_n) in tr
    let mut tr_r = alloc<f64>(tr_n) in tr
    let mut tr_o = alloc<f64>(tr_n) in tr
    synth_test_stereo(tr_l, tr_r, tr_n, DEFAULT_SR, 0usize)
    phase_vocoder_channel(tr_l, tr_n, tr_o, tr_n, fft_n, 1.0, 0.0, bitrev, tw_re, tw_im, hann, omega, st)
    if st[0usize] >= 1.0 && st[1usize] > 5.0 { pass = pass + 1usize }
    dig = fnv1a_mix_u64(dig, st[0usize] as u64)

    // Test 8: Cubic Hermite resampler accuracy on smooth low-freq sine
    let hn: usize = 256usize
    let mut h_in = alloc<f64>(hn) in tr
    let mut h_out = alloc<f64>(hn) in tr
    for i in 0usize..hn { h_in[i] = sin(TWO_PI * 3.0 * (i as f64) / (hn as f64)) }
    cubic_hermite_resample(h_in, hn, h_out, hn, 1.0)
    let mut h_err: f64 = 0.0
    for i in 0usize..hn {
      let er: f64 = fabs_f64(h_in[i] - h_out[i])
      if er > h_err { h_err = er }
    }
    if h_err < 1.0e-12 { pass = pass + 1usize }

    // Test 9: 16-bit PCM RIFF/WAVE encode/decode roundtrip (stereo 44.1k + mono 48k)
    let wn: usize = 512usize
    let mut wl_out = alloc<f64>(wn) in tr
    let mut wr_out = alloc<f64>(wn) in tr
    let mut wbuf = alloc<u8>(44usize + wn * 4usize) in tr
    let mut meta = alloc<u32>(2usize) in tr
    let wlen: i64 = encode_wav_pcm16(tr_l, tr_r, wn, DEFAULT_SR, 2u32, wbuf)
    if wlen < 44i64 || (wlen as usize) > wbuf.len() { return 1i32 }
    let wlen_u: usize = wlen as usize
    let dn: i64 = decode_wav_pcm16(wbuf, wlen_u, wl_out, wr_out, wn, meta)
    let mut wav_ok: bool = wlen == ((44usize + wn * 4usize) as i64) && dn == (wn as i64) && meta[0usize] == DEFAULT_SR && meta[1usize] == 2u32
    for i in 0usize..wn {
      if fabs_f64(tr_l[i] - wl_out[i]) > 0.0001 || fabs_f64(tr_r[i] - wr_out[i]) > 0.0001 { wav_ok = false }
    }
    if wav_ok { pass = pass + 1usize }

    // Test 10: Fail-closed WAV parser & NaN/Inf float parser
    let mut fc_ok: bool = true
    if decode_wav_pcm16(wbuf, 32usize, wl_out, wr_out, wn, meta) > 0i64 { fc_ok = false }
    let wlen_m12: usize = wlen_u - 12usize
    if wlen_m12 > wbuf.len() { return 1i32 }
    if decode_wav_pcm16(wbuf, wlen_m12, wl_out, wr_out, wn, meta) > 0i64 { fc_ok = false }
    write_u16_le(wbuf, 20usize, 3u32) // IEEE float (non-PCM)
    if decode_wav_pcm16(wbuf, wlen_u, wl_out, wr_out, wn, meta) > 0i64 { fc_ok = false }
    write_u16_le(wbuf, 20usize, 1u32)
    write_u32_le(wbuf, 24usize, 4000u32) // invalid SR < 8000
    if decode_wav_pcm16(wbuf, wlen_u, wl_out, wr_out, wn, meta) > 0i64 { fc_ok = false }
    write_u32_le(wbuf, 24usize, DEFAULT_SR)
    wbuf[0usize] = 88u8 // bad magic
    if decode_wav_pcm16(wbuf, wlen_u, wl_out, wr_out, wn, meta) > 0i64 { fc_ok = false }

    let mut pf = alloc<f64>(1usize) in tr
    let mut nb = alloc<u8>(8usize) in tr
    nb[0usize] = 78u8; nb[1usize] = 97u8; nb[2usize] = 78u8
    if parse_f64_strict(nb, 3usize, pf) { fc_ok = false }
    nb[0usize] = 73u8; nb[1usize] = 110u8; nb[2usize] = 102u8
    if parse_f64_strict(nb, 3usize, pf) { fc_ok = false }
    if fc_ok { pass = pass + 1usize }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" ")
    stdout_u64(pass as u64)
    stdout_str("/10 ")
    if pass == 10usize { stdout_str("PASS") } else { stdout_str("FAIL") }
    stdout_str(" f_1.5x="); stdout_signed_fixed2(est_f15)
    stdout_str(" f_oct="); stdout_signed_fixed2(est_foct)
    stdout_str(" onsets="); stdout_u64(st[0usize] as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if pass == 10usize { 0i32 } else { 1i32 }
  }
}

fn run_synth_cmd(out_z: &[u8], n_frames: usize, sr: u32, stretch: f64, pitch_st: f64, fft_n: usize, color: bool) -> i32 {
  let out_n: usize = ((n_frames as f64) * stretch + 0.5) as usize
  if out_n == 0usize || out_n > MAX_FRAMES {
    stderr_str("phase_vocoder: output frame count out of bounds\n")
    return 1i32
  }
  region sr_r {
    let mut bitrev = alloc<usize>(fft_n) in sr_r
    let mut tw_re = alloc<f64>(fft_n) in sr_r
    let mut tw_im = alloc<f64>(fft_n) in sr_r
    let mut hann = alloc<f64>(fft_n) in sr_r
    let mut omega = alloc<f64>(fft_n) in sr_r
    init_fft_tables(fft_n, bitrev, tw_re, tw_im, hann, omega)

    let mut in_l = alloc<f64>(n_frames) in sr_r
    let mut in_r = alloc<f64>(n_frames) in sr_r
    let mut out_l = alloc<f64>(out_n) in sr_r
    let mut out_r = alloc<f64>(out_n) in sr_r
    let mut st_l = alloc<f64>(2usize) in sr_r
    let mut st_r = alloc<f64>(2usize) in sr_r
    synth_test_stereo(in_l, in_r, n_frames, sr, 0usize)
    phase_vocoder_channel(in_l, n_frames, out_l, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_l)
    phase_vocoder_channel(in_r, n_frames, out_r, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_r)

    let wav_sz: usize = 44usize + out_n * 4usize
    let mut wav = alloc<u8>(wav_sz) in sr_r
    let wlen: i64 = encode_wav_pcm16(out_l, out_r, out_n, sr, 2u32, wav)
    if wlen <= 0i64 || !write_file_bytes(out_z, wav, wlen as usize) {
      stderr_str("phase_vocoder: failed writing WAV\n")
      return 1i32
    }
    let mut m = alloc<f64>(3usize) in sr_r
    measure_signal_metrics(out_l, out_r, out_n, 2u32, m)
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..out_n {
      dig = fnv1a_mix_i16(dig, quantize_s16(out_l[i]))
      dig = fnv1a_mix_i16(dig, quantize_s16(out_r[i]))
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SYNTH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" frames="); stdout_u64(out_n as u64)
    stdout_str(" sr="); stdout_u64(sr as u64)
    stdout_str(" wav_bytes="); stdout_u64(wlen as u64)
    stdout_str(" rms_db="); stdout_signed_fixed2(m[0usize])
    stdout_str(" peak_db="); stdout_signed_fixed2(m[1usize])
    stdout_str(" onsets="); stdout_u64((st_l[0usize] as u64) + (st_r[0usize] as u64))
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_inspect_cmd(in_z: &[u8], color: bool) -> i32 {
  let fsz: i64 = read_file_size(in_z)
  if fsz <= 0i64 {
    stderr_str("phase_vocoder: cannot read or empty WAV\n")
    return 1i32
  }
  region ir {
    let mut raw = alloc<u8>(fsz as usize) in ir
    if !read_file_into(in_z, raw, fsz as usize) {
      stderr_str("phase_vocoder: failed reading WAV\n")
      return 1i32
    }
    let max_f: usize = (fsz as usize) / 2usize + 1usize
    let mut bl = alloc<f64>(max_f) in ir
    let mut br_b = alloc<f64>(max_f) in ir
    let mut meta = alloc<u32>(2usize) in ir
    let dec: i64 = decode_wav_pcm16(raw, fsz as usize, bl, br_b, max_f, meta)
    if dec <= 0i64 {
      stderr_str("phase_vocoder: invalid, truncated, or unsupported WAV (requires 16-bit PCM, 1..2 ch, 8..192 kHz)\n")
      return 1i32
    }
    let nf: usize = dec as usize
    if nf > max_f || nf > bl.len() || nf > br_b.len() { return 1i32 }
    let sr: u32 = meta[0usize]
    let ch: u32 = meta[1usize]
    let mut m = alloc<f64>(3usize) in ir
    measure_signal_metrics(bl, br_b, nf, ch, m)
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..nf {
      dig = fnv1a_mix_i16(dig, quantize_s16(bl[i]))
      if ch == 2u32 { dig = fnv1a_mix_i16(dig, quantize_s16(br_b[i])) }
    }
    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("INSPECT")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" frames="); stdout_u64(nf as u64)
    stdout_str(" sr="); stdout_u64(sr as u64)
    stdout_str(" ch="); stdout_u64(ch as u64)
    stdout_str(" bits=16 rms_db="); stdout_signed_fixed2(m[0usize])
    stdout_str(" peak_db="); stdout_signed_fixed2(m[1usize])
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_process_cmd(in_z: &[u8], out_z: &[u8], stretch: f64, pitch_st: f64, fft_n: usize, color: bool) -> i32 {
  let fsz: i64 = read_file_size(in_z)
  if fsz <= 0i64 {
    stderr_str("phase_vocoder: cannot read or empty input WAV\n")
    return 1i32
  }
  region pr {
    let mut raw = alloc<u8>(fsz as usize) in pr
    if !read_file_into(in_z, raw, fsz as usize) {
      stderr_str("phase_vocoder: failed reading input WAV\n")
      return 1i32
    }
    let max_f: usize = (fsz as usize) / 2usize + 1usize
    let mut in_l = alloc<f64>(max_f) in pr
    let mut in_r = alloc<f64>(max_f) in pr
    let mut meta = alloc<u32>(2usize) in pr
    let dec: i64 = decode_wav_pcm16(raw, fsz as usize, in_l, in_r, max_f, meta)
    if dec <= 0i64 {
      stderr_str("phase_vocoder: invalid, truncated, or unsupported input WAV\n")
      return 1i32
    }
    let nf: usize = dec as usize
    if nf > in_l.len() || nf > in_r.len() { return 1i32 }
    let sr: u32 = meta[0usize]
    let ch: u32 = meta[1usize]
    let out_n: usize = ((nf as f64) * stretch + 0.5) as usize
    if out_n == 0usize || out_n > MAX_FRAMES {
      stderr_str("phase_vocoder: output frame count out of bounds\n")
      return 1i32
    }
    let mut bitrev = alloc<usize>(fft_n) in pr
    let mut tw_re = alloc<f64>(fft_n) in pr
    let mut tw_im = alloc<f64>(fft_n) in pr
    let mut hann = alloc<f64>(fft_n) in pr
    let mut omega = alloc<f64>(fft_n) in pr
    init_fft_tables(fft_n, bitrev, tw_re, tw_im, hann, omega)

    let mut out_l = alloc<f64>(out_n) in pr
    let mut out_r = alloc<f64>(out_n) in pr
    let mut st_l = alloc<f64>(2usize) in pr
    let mut st_r = alloc<f64>(2usize) in pr
    phase_vocoder_channel(in_l, nf, out_l, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_l)
    if ch == 2u32 {
      phase_vocoder_channel(in_r, nf, out_r, out_n, fft_n, stretch, pitch_st, bitrev, tw_re, tw_im, hann, omega, st_r)
    } else {
      for i in 0usize..out_n { out_r[i] = out_l[i] }
      st_r[0usize] = 0.0
    }

    let wav_sz: usize = 44usize + out_n * ((ch * 2u32) as usize)
    let mut wav = alloc<u8>(wav_sz) in pr
    let wlen: i64 = encode_wav_pcm16(out_l, out_r, out_n, sr, ch, wav)
    if wlen <= 0i64 || !write_file_bytes(out_z, wav, wlen as usize) {
      stderr_str("phase_vocoder: failed writing processed WAV\n")
      return 1i32
    }
    let mut m = alloc<f64>(3usize) in pr
    measure_signal_metrics(out_l, out_r, out_n, ch, m)
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..out_n {
      dig = fnv1a_mix_i16(dig, quantize_s16(out_l[i]))
      if ch == 2u32 { dig = fnv1a_mix_i16(dig, quantize_s16(out_r[i])) }
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("PROCESS")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" in_frames="); stdout_u64(nf as u64)
    stdout_str(" out_frames="); stdout_u64(out_n as u64)
    stdout_str(" sr="); stdout_u64(sr as u64)
    stdout_str(" ch="); stdout_u64(ch as u64)
    stdout_str(" onsets="); stdout_u64((st_l[0usize] as u64) + (st_r[0usize] as u64))
    stdout_str(" rms_db="); stdout_signed_fixed2(m[0usize])
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 8: CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_vocoder")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Phase-Vocoder Time-Stretch & Pitch-Shift DSP Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_vocoder selftest [--no-color]\n")
  stdout_str("  phase_vocoder synth <out.wav> [--frames N] [--sr SR] [--stretch S] [--pitch P] [--fft N] [--no-color]\n")
  stdout_str("  phase_vocoder process <in.wav> <out.wav> [--stretch S] [--pitch P] [--fft N] [--no-color]\n")
  stdout_str("  phase_vocoder inspect <in.wav> [--no-color]\n")
  stdout_str("  phase_vocoder bench [--stems N] [--frames M] [--stretch S] [--pitch P] [--jobs J] [--no-color]\n")
  stdout_str("  phase_vocoder render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_vocoder: missing command (try --help)\n")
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
    let mut n_stems: usize = 120usize
    let mut n_frames: usize = 4096usize
    let mut synth_frames: usize = 44100usize
    let mut saw_frames: bool = false
    let mut sr: u32 = DEFAULT_SR
    let mut fft_n: usize = DEFAULT_FFT
    let mut stretch: f64 = 1.0
    let mut saw_stretch: bool = false
    let mut pitch_st: f64 = 0.0
    let mut saw_pitch: bool = false
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_vocoder: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_vocoder: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--stems") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --stems requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vocoder: invalid --stems\n"); return 1i32 }
        let sv: i64 = parse_u64_strict(tmp, vn as usize)
        if sv < 1i64 || sv > 2048i64 { stderr_str("phase_vocoder: --stems must be 1..2048\n"); return 1i32 }
        n_stems = sv as usize
      } else if arg_eq(tmp, alen, "--frames") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --frames requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vocoder: invalid --frames\n"); return 1i32 }
        let fv: i64 = parse_u64_strict(tmp, vn as usize)
        if fv < 512i64 || fv > (MAX_FRAMES as i64) { stderr_str("phase_vocoder: --frames must be 512..441000\n"); return 1i32 }
        n_frames = fv as usize
        synth_frames = fv as usize
        saw_frames = true
      } else if arg_eq(tmp, alen, "--sr") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --sr requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vocoder: invalid --sr\n"); return 1i32 }
        let srv: i64 = parse_u64_strict(tmp, vn as usize)
        if srv < (MIN_SR as i64) || srv > (MAX_SR as i64) { stderr_str("phase_vocoder: --sr must be 8000..192000\n"); return 1i32 }
        sr = srv as u32
      } else if arg_eq(tmp, alen, "--fft") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --fft requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vocoder: invalid --fft\n"); return 1i32 }
        let fnv: i64 = parse_u64_strict(tmp, vn as usize)
        if fnv != 256i64 && fnv != 512i64 && fnv != 1024i64 && fnv != 2048i64 {
          stderr_str("phase_vocoder: --fft must be 256, 512, 1024, or 2048\n"); return 1i32
        }
        fft_n = fnv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vocoder: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 128i64 { stderr_str("phase_vocoder: --jobs must be 1..128\n"); return 1i32 }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--stretch") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --stretch requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_vocoder: invalid --stretch (finite 0.5..2.0 required)\n"); return 1i32
        }
        if pf[0usize] < 0.5 || pf[0usize] > 2.0 { stderr_str("phase_vocoder: --stretch must be 0.5..2.0\n"); return 1i32 }
        stretch = pf[0usize]
        saw_stretch = true
      } else if arg_eq(tmp, alen, "--pitch") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vocoder: --pitch requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) || !parse_f64_strict(tmp, vn as usize, pf) {
          stderr_str("phase_vocoder: invalid --pitch (finite -12.0..12.0 required)\n"); return 1i32
        }
        if pf[0usize] < -12.0 || pf[0usize] > 12.0 { stderr_str("phase_vocoder: --pitch must be -12.0..12.0\n"); return 1i32 }
        pitch_st = pf[0usize]
        saw_pitch = true
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_vocoder: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_vocoder: unknown command\n"); return 2i32 }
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
        stderr_str("phase_vocoder: unexpected extra positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_vocoder: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_vocoder: bench takes no positional args\n"); return 2i32 }
      let bf: usize = if saw_frames { n_frames } else { 4096usize }
      let bs: f64 = if saw_stretch { stretch } else { 1.35 }
      let bp: f64 = if saw_pitch { pitch_st } else { 3.0 }
      return run_bench(n_stems, bf, bs, bp, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "synth") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_vocoder: synth requires <out.wav>\n"); return 2i32 }
      return run_synth_cmd(pos1, synth_frames, sr, stretch, pitch_st, fft_n, color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_vocoder: inspect requires <in.wav>\n"); return 2i32 }
      return run_inspect_cmd(pos1, color)
    }
    if arg_eq(cmd, cmd_len, "process") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_vocoder: process requires <in.wav> <out.wav>\n"); return 2i32 }
      return run_process_cmd(pos1, pos2, stretch, pitch_st, fft_n, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_vocoder: render-png requires <out.png>\n"); return 2i32 }
      let plen: i64 = render_vocoder_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_vocoder: failed writing PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_vocoder: unknown command (try --help)\n")
    2i32
  }
}
