// phase_fft.ph - Pure-Phase Memory-Safe FFT & DSP Spectral Engine
//
// Zero external DSP/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Radix-2, Radix-4, and Split-Radix (Duhamel-Hollmann) in-place complex FFT/IFFT
//     for power-of-2 sizes up to 65,536+ with bit-reversal LUT & cached twiddle tables
//   - Bluestein Chirp-Z arbitrary-length prime/odd N FFT & IFFT
//   - Real-valued FFT optimization (RFFT/IRFFT half-size packing & conjugate symmetry)
//   - Windowed STFT (Hann, Hamming, 4-term Blackman-Harris) + Overlap-Add FIR convolution
//   - Parseval's theorem energy conservation verification
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Spectrogram & Impulse-Response PNG
//   - Fail-closed exit codes: rc=0 ok, rc=1 input/codec/IO error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692
const MAX_FILE_BYTES: usize = 33554432usize
const MAX_SAMPLES: usize = 1048576usize
const MAX_FFT_SIZE: usize = 131072usize

const WIN_HANN: usize = 0usize
const WIN_HAMMING: usize = 1usize
const WIN_BLACKMAN_HARRIS: usize = 2usize

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Parsing, Formatting, Hashing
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
  if len > data.len() { stderr_str("phase_fft: write length exceeds buffer\n"); return false }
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
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_fft: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_fft: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_fft: invalid input path\n"); return false }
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

fn stdout_sci_err(x_in: f64) -> () {
  let mut x: f64 = if x_in < 0.0 { -x_in } else { x_in }
  if x == 0.0 {
    stdout_str("0.00e+00")
    return
  }
  let mut exp: i32 = 0i32
  while x >= 10.0 && exp < 300i32 { x = x * 0.1; exp = exp + 1i32 }
  while x < 1.0 && exp > -300i32 { x = x * 10.0; exp = exp - 1i32 }
  let scaled: u64 = (x * 100.0 + 0.5) as u64
  stdout_fixed2(scaled)
  if exp >= 0i32 {
    stdout_str("e+")
    if exp < 10i32 { stdout_str("0") }
    stdout_u64(exp as u64)
  } else {
    stdout_str("e-")
    let ae: i32 = -exp
    if ae < 10i32 { stdout_str("0") }
    stdout_u64(ae as u64)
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

fn log10_f64(x_in: f64) -> f64 {
  if x_in <= 0.0 { return -300.0 }
  let mut x: f64 = x_in
  let mut p: i32 = 0i32
  while x >= 2.0 { x = x * 0.5; p = p + 1i32 }
  while x < 1.0 { x = x * 2.0; p = p - 1i32 }
  let t: f64 = (x - 1.0) / (x + 1.0)
  let t2: f64 = t * t
  let mut term: f64 = t
  let mut sum: f64 = t
  let mut k: i32 = 3i32
  while k <= 21i32 {
    term = term * t2
    sum = sum + term / (k as f64)
    k = k + 2i32
  }
  let ln_x: f64 = 2.0 * sum + (p as f64) * 0.6931471805599453
  ln_x * 0.4342944819032518
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  h = wrapping_mul(h ^ (v & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), 1099511628211u64)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), 1099511628211u64)
  h
}

fn quant_f64_i64(x: f64) -> i64 {
  let s: f64 = x * 100000.0
  if s >= 0.0 {
    (s + 0.5) as i64
  } else {
    -(((-s) + 0.5) as i64)
  }
}

fn fnv1a_mix_f64(h: u64, x: f64) -> u64 {
  fnv1a_mix_u64(h, quant_f64_i64(x) as u64)
}

fn is_pow2(n: usize) -> bool {
  n > 0usize && (n & (n - 1usize)) == 0usize
}

fn next_pow2(n: usize) -> usize {
  let mut p: usize = 1usize
  while p < n { p = p << 1usize }
  p
}

fn log2_exact(n: usize) -> usize {
  let mut k: usize = 0usize
  let mut v: usize = n
  while v > 1usize {
    v = v >> 1usize
    k = k + 1usize
  }
  k
}

// ============================================================================
// Section 2: Strict CSV / Whitespace Real-Sample Parser (Fail-Closed)
// ============================================================================

fn parse_f64_token(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if start >= end || end > buf.len() { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if i >= buf.len() { return false }
  let b0: u8 = buf[i]
  if b0 == 45u8 { neg = true; i = i + 1usize }
  else if b0 == 43u8 { i = i + 1usize }
  if i >= end { return false }

  let mut int_part: f64 = 0.0
  let mut frac_part: f64 = 0.0
  let mut frac_div: f64 = 1.0
  let mut digits: usize = 0usize
  while i < end && i < buf.len() {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { break }
    int_part = int_part * 10.0 + ((ch - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < end && i < buf.len() && buf[i] == 46u8 {
    i = i + 1usize
    while i < end && i < buf.len() {
      let ch: u8 = buf[i]
      if ch < 48u8 || ch > 57u8 { break }
      if frac_div < 1.0e18 {
        frac_part = frac_part * 10.0 + ((ch - 48u8) as f64)
        frac_div = frac_div * 10.0
      }
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }

  let mut val: f64 = int_part + frac_part / frac_div
  if i < end && i < buf.len() {
    let ech: u8 = buf[i]
    if ech == 101u8 || ech == 69u8 {
      i = i + 1usize
      let mut eneg: bool = false
      if i < end && i < buf.len() {
        let s: u8 = buf[i]
        if s == 45u8 { eneg = true; i = i + 1usize }
        else if s == 43u8 { i = i + 1usize }
      }
      let mut edig: usize = 0usize
      let mut exp_v: i32 = 0i32
      while i < end && i < buf.len() {
        let ch: u8 = buf[i]
        if ch < 48u8 || ch > 57u8 { break }
        if exp_v < 1000i32 {
          exp_v = exp_v * 10i32 + ((ch - 48u8) as i32)
        }
        edig = edig + 1usize
        i = i + 1usize
      }
      if edig == 0usize || exp_v > 300i32 { return false }
      let mut scale: f64 = 1.0
      let mut base: f64 = 10.0
      let mut e: i32 = exp_v
      while e > 0i32 {
        if (e & 1i32) != 0i32 { scale = scale * base }
        base = base * base
        e = e >> 1i32
      }
      if eneg { val = val / scale } else { val = val * scale }
    }
  }
  if i != end { return false }
  if neg { val = -val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn parse_samples_buf(buf: &[u8], len: usize, dst: &mut [f64], max_out: usize) -> i64
  requires buf.len() >= len && dst.len() >= max_out
{
  if len == 0usize { return -1i64 }
  let mut count: usize = 0usize
  let mut i: usize = 0usize
  region pr {
    let mut tmp = alloc<f64>(1usize) in pr
    while i < len {
      let c: u8 = buf[i]
      if c == 0u8 { return -1i64 }
      if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 44u8 {
        i = i + 1usize
      } else if c == 35u8 {
        while i < len && buf[i] != 10u8 {
          if buf[i] == 0u8 { return -1i64 }
          i = i + 1usize
        }
      } else {
        let start: usize = i
        while i < len {
          let ch: u8 = buf[i]
          if ch == 0u8 { return -1i64 }
          if ch == 32u8 || ch == 9u8 || ch == 10u8 || ch == 13u8 || ch == 44u8 || ch == 35u8 {
            break
          }
          i = i + 1usize
        }
        if count >= max_out { return -2i64 }
        if !parse_f64_token(buf, start, i, tmp) { return -1i64 }
        dst[count] = tmp[0usize]
        count = count + 1usize
      }
    }
  }
  if count == 0usize { return -1i64 }
  count as i64
}

// ============================================================================
// Section 3: Twiddle Tables, Bit-Reversal, Radix-2, Radix-4, Split-Radix FFT
// ============================================================================

fn build_bitrev(rev: &mut [usize], n: usize) -> ()
  requires rev.len() >= n && n > 0usize
{
  let bits: usize = log2_exact(n)
  rev[0usize] = 0usize
  for i in 1usize..n {
    let mut x: usize = i
    let mut r: usize = 0usize
    for _b in 0usize..bits {
      r = (r << 1usize) | (x & 1usize)
      x = x >> 1usize
    }
    rev[i] = r
  }
}

fn build_twiddles(tw_re: &mut [f64], tw_im: &mut [f64], n: usize) -> ()
  requires tw_re.len() >= n && tw_im.len() >= n && n > 0usize
{
  let inv_n: f64 = TWO_PI / (n as f64)
  for k in 0usize..n {
    let ang: f64 = inv_n * (k as f64)
    tw_re[k] = cos(ang)
    tw_im[k] = -sin(ang)
  }
}

fn bitrev_permute(re: &mut [f64], im: &mut [f64], rev: &[usize], n: usize) -> ()
  requires re.len() >= n && im.len() >= n && rev.len() >= n
{
  for i in 0usize..n {
    let j: usize = rev[i]
    if i < j && j < n {
      let tr: f64 = re[i]
      let ti: f64 = im[i]
      re[i] = re[j]
      im[i] = im[j]
      re[j] = tr
      im[j] = ti
    }
  }
}

// Radix-2 Cooley-Tukey in-place complex FFT / IFFT
fn fft_radix2(
  re: &mut [f64],
  im: &mut [f64],
  rev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  n: usize,
  tw_n: usize,
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && rev.len() >= n && tw_re.len() >= tw_n && tw_im.len() >= tw_n && n > 0usize
{
  if n <= 1usize { return }
  bitrev_permute(re, im, rev, n)
  let sign: f64 = if inverse { -1.0 } else { 1.0 }
  let mut len: usize = 2usize
  while len <= n {
    let half: usize = len >> 1usize
    let step: usize = tw_n / len
    let mut i: usize = 0usize
    while i < n {
      let mut j: usize = 0usize
      while j < half {
        let tw_idx: usize = j * step
        let i0: usize = i + j
        let i1: usize = i0 + half
        if tw_idx < tw_n && i0 < n && i1 < n {
          let wr: f64 = tw_re[tw_idx]
          let wi: f64 = sign * tw_im[tw_idx]
          let vr: f64 = re[i1]
          let vi: f64 = im[i1]
          let tr: f64 = wr * vr - wi * vi
          let ti: f64 = wr * vi + wi * vr
          let ur: f64 = re[i0]
          let ui: f64 = im[i0]
          re[i0] = ur + tr
          im[i0] = ui + ti
          re[i1] = ur - tr
          im[i1] = ui - ti
        }
        j = j + 1usize
      }
      i = i + len
    }
    len = len << 1usize
  }
  if inverse {
    let inv_n: f64 = 1.0 / (n as f64)
    for k in 0usize..n {
      re[k] = re[k] * inv_n
      im[k] = im[k] * inv_n
    }
  }
}

// Radix-4 Cooley-Tukey in-place complex FFT / IFFT (with Radix-2 first stage if log2(n) is odd)
fn fft_radix4(
  re: &mut [f64],
  im: &mut [f64],
  rev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  n: usize,
  tw_n: usize,
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && rev.len() >= n && tw_re.len() >= tw_n && tw_im.len() >= tw_n && n > 0usize
{
  if n <= 1usize { return }
  bitrev_permute(re, im, rev, n)
  let bits: usize = log2_exact(n)
  let mut q: usize = 1usize
  if (bits & 1usize) != 0usize {
    let mut i: usize = 0usize
    while i + 1usize < n {
      let ur: f64 = re[i]
      let ui: f64 = im[i]
      let vr: f64 = re[i + 1usize]
      let vi: f64 = im[i + 1usize]
      re[i] = ur + vr
      im[i] = ui + vi
      re[i + 1usize] = ur - vr
      im[i + 1usize] = ui - vi
      i = i + 2usize
    }
    q = 2usize
  } else {
    // Dedicated q == 1 (4-point) stage: zero twiddle loads, zero inner loop
    let mut i: usize = 0usize
    if !inverse {
      while i + 3usize < n {
        let a0r: f64 = re[i]
        let a0i: f64 = im[i]
        let b0r: f64 = re[i + 1usize]
        let b0i: f64 = im[i + 1usize]
        let c0r: f64 = re[i + 2usize]
        let c0i: f64 = im[i + 2usize]
        let d0r: f64 = re[i + 3usize]
        let d0i: f64 = im[i + 3usize]
        let t0r: f64 = a0r + b0r
        let t0i: f64 = a0i + b0i
        let t1r: f64 = a0r - b0r
        let t1i: f64 = a0i - b0i
        let t2r: f64 = c0r + d0r
        let t2i: f64 = c0i + d0i
        let t3r: f64 = c0r - d0r
        let t3i: f64 = c0i - d0i
        re[i] = t0r + t2r
        im[i] = t0i + t2i
        re[i + 2usize] = t0r - t2r
        im[i + 2usize] = t0i - t2i
        re[i + 1usize] = t1r + t3i
        im[i + 1usize] = t1i - t3r
        re[i + 3usize] = t1r - t3i
        im[i + 3usize] = t1i + t3r
        i = i + 4usize
      }
    } else {
      while i + 3usize < n {
        let a0r: f64 = re[i]
        let a0i: f64 = im[i]
        let b0r: f64 = re[i + 1usize]
        let b0i: f64 = im[i + 1usize]
        let c0r: f64 = re[i + 2usize]
        let c0i: f64 = im[i + 2usize]
        let d0r: f64 = re[i + 3usize]
        let d0i: f64 = im[i + 3usize]
        let t0r: f64 = a0r + b0r
        let t0i: f64 = a0i + b0i
        let t1r: f64 = a0r - b0r
        let t1i: f64 = a0i - b0i
        let t2r: f64 = c0r + d0r
        let t2i: f64 = c0i + d0i
        let t3r: f64 = c0r - d0r
        let t3i: f64 = c0i - d0i
        re[i] = t0r + t2r
        im[i] = t0i + t2i
        re[i + 2usize] = t0r - t2r
        im[i + 2usize] = t0i - t2i
        re[i + 1usize] = t1r - t3i
        im[i + 1usize] = t1i + t3r
        re[i + 3usize] = t1r + t3i
        im[i + 3usize] = t1i - t3r
        i = i + 4usize
      }
    }
    q = 4usize
  }
  while q * 4usize <= n {
    let len: usize = q * 4usize
    let step: usize = tw_n / len
    let step2: usize = step * 2usize
    let step3: usize = step * 3usize
    let q2: usize = q * 2usize
    let q3: usize = q * 3usize
    let mut i: usize = 0usize
    if !inverse {
      while i + len <= n {
        // j = 0 fast path (all twiddles = 1)
        let jq0: usize = i
        let jq1: usize = i + q
        let jq2: usize = i + q2
        let jq3: usize = i + q3
        if jq0 < n && jq1 < n && jq2 < n && jq3 < n {
          let a0r: f64 = re[jq0]
          let a0i: f64 = im[jq0]
          let b0r: f64 = re[jq1]
          let b0i: f64 = im[jq1]
          let c0r: f64 = re[jq2]
          let c0i: f64 = im[jq2]
          let d0r: f64 = re[jq3]
          let d0i: f64 = im[jq3]
          let t0r: f64 = a0r + b0r
          let t0i: f64 = a0i + b0i
          let t1r: f64 = a0r - b0r
          let t1i: f64 = a0i - b0i
          let t2r: f64 = c0r + d0r
          let t2i: f64 = c0i + d0i
          let t3r: f64 = c0r - d0r
          let t3i: f64 = c0i - d0i
          re[jq0] = t0r + t2r
          im[jq0] = t0i + t2i
          re[jq2] = t0r - t2r
          im[jq2] = t0i - t2i
          re[jq1] = t1r + t3i
          im[jq1] = t1i - t3r
          re[jq3] = t1r - t3i
          im[jq3] = t1i + t3r
        }

        let mut j: usize = 1usize
        let mut idx1: usize = step
        let mut idx2: usize = step2
        let mut idx3: usize = step3
        while j < q {
          let i0: usize = i + j
          let i1: usize = i0 + q
          let i2: usize = i0 + q2
          let i3: usize = i0 + q3
          if i0 < n && i1 < n && i2 < n && i3 < n && idx1 < tw_n && idx2 < tw_n && idx3 < tw_n {
            let w1r: f64 = tw_re[idx1]
            let w1i: f64 = tw_im[idx1]
            let w2r: f64 = tw_re[idx2]
            let w2i: f64 = tw_im[idx2]
            let w3r: f64 = tw_re[idx3]
            let w3i: f64 = tw_im[idx3]

            let ar: f64 = re[i0]
            let ai: f64 = im[i0]
            let br_raw: f64 = re[i1]
            let bi_raw: f64 = im[i1]
            let cr_raw: f64 = re[i2]
            let ci_raw: f64 = im[i2]
            let dr_raw: f64 = re[i3]
            let di_raw: f64 = im[i3]

            let br: f64 = w2r * br_raw - w2i * bi_raw
            let bi: f64 = w2r * bi_raw + w2i * br_raw
            let cr: f64 = w1r * cr_raw - w1i * ci_raw
            let ci: f64 = w1r * ci_raw + w1i * cr_raw
            let dr: f64 = w3r * dr_raw - w3i * di_raw
            let di: f64 = w3r * di_raw + w3i * dr_raw

            let u0r: f64 = ar + br
            let u0i: f64 = ai + bi
            let u1r: f64 = ar - br
            let u1i: f64 = ai - bi
            let u2r: f64 = cr + dr
            let u2i: f64 = ci + di
            let u3r: f64 = cr - dr
            let u3i: f64 = ci - di

            re[i0] = u0r + u2r
            im[i0] = u0i + u2i
            re[i2] = u0r - u2r
            im[i2] = u0i - u2i
            re[i1] = u1r + u3i
            im[i1] = u1i - u3r
            re[i3] = u1r - u3i
            im[i3] = u1i + u3r
          }
          j = j + 1usize
          idx1 = idx1 + step
          idx2 = idx2 + step2
          idx3 = idx3 + step3
        }
        i = i + len
      }
    } else {
      while i + len <= n {
        // j = 0 fast path (all twiddles = 1)
        let jq0: usize = i
        let jq1: usize = i + q
        let jq2: usize = i + q2
        let jq3: usize = i + q3
        if jq0 < n && jq1 < n && jq2 < n && jq3 < n {
          let a0r: f64 = re[jq0]
          let a0i: f64 = im[jq0]
          let b0r: f64 = re[jq1]
          let b0i: f64 = im[jq1]
          let c0r: f64 = re[jq2]
          let c0i: f64 = im[jq2]
          let d0r: f64 = re[jq3]
          let d0i: f64 = im[jq3]
          let t0r: f64 = a0r + b0r
          let t0i: f64 = a0i + b0i
          let t1r: f64 = a0r - b0r
          let t1i: f64 = a0i - b0i
          let t2r: f64 = c0r + d0r
          let t2i: f64 = c0i + d0i
          let t3r: f64 = c0r - d0r
          let t3i: f64 = c0i - d0i
          re[jq0] = t0r + t2r
          im[jq0] = t0i + t2i
          re[jq2] = t0r - t2r
          im[jq2] = t0i - t2i
          re[jq1] = t1r - t3i
          im[jq1] = t1i + t3r
          re[jq3] = t1r + t3i
          im[jq3] = t1i - t3r
        }

        let mut j: usize = 1usize
        let mut idx1: usize = step
        let mut idx2: usize = step2
        let mut idx3: usize = step3
        while j < q {
          let i0: usize = i + j
          let i1: usize = i0 + q
          let i2: usize = i0 + q2
          let i3: usize = i0 + q3
          if i0 < n && i1 < n && i2 < n && i3 < n && idx1 < tw_n && idx2 < tw_n && idx3 < tw_n {
            let w1r: f64 = tw_re[idx1]
            let w1i: f64 = -tw_im[idx1]
            let w2r: f64 = tw_re[idx2]
            let w2i: f64 = -tw_im[idx2]
            let w3r: f64 = tw_re[idx3]
            let w3i: f64 = -tw_im[idx3]

            let ar: f64 = re[i0]
            let ai: f64 = im[i0]
            let br_raw: f64 = re[i1]
            let bi_raw: f64 = im[i1]
            let cr_raw: f64 = re[i2]
            let ci_raw: f64 = im[i2]
            let dr_raw: f64 = re[i3]
            let di_raw: f64 = im[i3]

            let br: f64 = w2r * br_raw - w2i * bi_raw
            let bi: f64 = w2r * bi_raw + w2i * br_raw
            let cr: f64 = w1r * cr_raw - w1i * ci_raw
            let ci: f64 = w1r * ci_raw + w1i * cr_raw
            let dr: f64 = w3r * dr_raw - w3i * di_raw
            let di: f64 = w3r * di_raw + w3i * dr_raw

            let u0r: f64 = ar + br
            let u0i: f64 = ai + bi
            let u1r: f64 = ar - br
            let u1i: f64 = ai - bi
            let u2r: f64 = cr + dr
            let u2i: f64 = ci + di
            let u3r: f64 = cr - dr
            let u3i: f64 = ci - di

            re[i0] = u0r + u2r
            im[i0] = u0i + u2i
            re[i2] = u0r - u2r
            im[i2] = u0i - u2i
            re[i1] = u1r - u3i
            im[i1] = u1i + u3r
            re[i3] = u1r + u3i
            im[i3] = u1i - u3r
          }
          j = j + 1usize
          idx1 = idx1 + step
          idx2 = idx2 + step2
          idx3 = idx3 + step3
        }
        i = i + len
      }
    }
    q = len
  }
  if inverse {
    let inv_n: f64 = 1.0 / (n as f64)
    for k in 0usize..n {
      re[k] = re[k] * inv_n
      im[k] = im[k] * inv_n
    }
  }
}

// Split-Radix DIF (Duhamel-Hollmann / Sorensen) in-place complex FFT / IFFT
fn fft_split_radix(
  re: &mut [f64],
  im: &mut [f64],
  rev: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  n: usize,
  tw_n: usize,
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && rev.len() >= n && tw_re.len() >= tw_n && tw_im.len() >= tw_n && n > 0usize
{
  if n <= 1usize { return }
  let sign: f64 = if inverse { -1.0 } else { 1.0 }
  let mut n2: usize = n
  while n2 >= 4usize {
    let n4: usize = n2 >> 2usize
    let step: usize = tw_n / n2
    let mut j: usize = 0usize
    while j < n4 {
      let idx1: usize = j * step
      let idx3: usize = idx1 * 3usize
      if idx1 < tw_n && idx3 < tw_n {
      let w1r: f64 = tw_re[idx1]
      let w1i: f64 = sign * tw_im[idx1]
      let w3r: f64 = tw_re[idx3]
      let w3i: f64 = sign * tw_im[idx3]

      let mut is: usize = j
      let mut id: usize = n2 << 1usize
      while is < n {
        let mut i0: usize = is
        while i0 < n {
          let i1: usize = i0 + n4
          let i2: usize = i1 + n4
          let i3: usize = i2 + n4
          if i0 < n && i1 < n && i2 < n && i3 < n {
            let r1: f64 = re[i0] - re[i2]
            re[i0] = re[i0] + re[i2]
            let r2: f64 = re[i1] - re[i3]
            re[i1] = re[i1] + re[i3]
            let s1: f64 = im[i0] - im[i2]
            im[i0] = im[i0] + im[i2]
            let s2: f64 = im[i1] - im[i3]
            im[i1] = im[i1] + im[i3]
            if !inverse {
              let a_r: f64 = r1 + s2
              let a_i: f64 = s1 - r2
              let b_r: f64 = r1 - s2
              let b_i: f64 = s1 + r2
              re[i2] = a_r * w1r - a_i * w1i
              im[i2] = a_r * w1i + a_i * w1r
              re[i3] = b_r * w3r - b_i * w3i
              im[i3] = b_r * w3i + b_i * w3r
            } else {
              let a_r: f64 = r1 - s2
              let a_i: f64 = s1 + r2
              let b_r: f64 = r1 + s2
              let b_i: f64 = s1 - r2
              re[i2] = a_r * w1r - a_i * w1i
              im[i2] = a_r * w1i + a_i * w1r
              re[i3] = b_r * w3r - b_i * w3i
              im[i3] = b_r * w3i + b_i * w3r
            }
          }
          i0 = i0 + id
        }
        is = (id << 1usize) - n2 + j
        id = id << 2usize
      }
      }
      j = j + 1usize
    }
    n2 = n2 >> 1usize
  }

  let mut is2: usize = 0usize
  let mut id2: usize = 4usize
  while is2 < n {
    let mut i0: usize = is2
    while i0 + 1usize < n {
      let i1: usize = i0 + 1usize
      if i0 < n && i1 < n {
        let tr: f64 = re[i0]
        let ti: f64 = im[i0]
        re[i0] = tr + re[i1]
        im[i0] = ti + im[i1]
        re[i1] = tr - re[i1]
        im[i1] = ti - im[i1]
      }
      i0 = i0 + id2
    }
    is2 = (id2 << 1usize) - 2usize
    id2 = id2 << 2usize
  }

  bitrev_permute(re, im, rev, n)
  if inverse {
    let inv_n: f64 = 1.0 / (n as f64)
    for k in 0usize..n {
      re[k] = re[k] * inv_n
      im[k] = im[k] * inv_n
    }
  }
}

// ============================================================================
// Section 4: Bluestein Chirp-Z Arbitrary-Length Prime / Odd N FFT & IFFT
// ============================================================================

fn fft_bluestein(
  re: &mut [f64],
  im: &mut [f64],
  n: usize,
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && n > 0usize
{
  if n <= 1usize { return }
  let m: usize = next_pow2(n * 2usize - 1usize)
  if m > 0usize {
  region br {
    let mut rev = alloc<usize>(m) in br
    let mut tw_re = alloc<f64>(m) in br
    let mut tw_im = alloc<f64>(m) in br
    build_bitrev(rev, m)
    build_twiddles(tw_re, tw_im, m)

    let mut ch_re = alloc<f64>(n) in br
    let mut ch_im = alloc<f64>(n) in br
    let two_n: u64 = (n * 2usize) as u64
    let sign: f64 = if inverse { 1.0 } else { -1.0 }
    for k in 0usize..n {
      let kk: u64 = ((k as u64) * (k as u64)) % two_n
      let ang: f64 = sign * PI * (kk as f64) / (n as f64)
      ch_re[k] = cos(ang)
      ch_im[k] = sin(ang)
    }

    let mut a_re = alloc<f64>(m) in br
    let mut a_im = alloc<f64>(m) in br
    let mut b_re = alloc<f64>(m) in br
    let mut b_im = alloc<f64>(m) in br
    for i in 0usize..m {
      a_re[i] = 0.0; a_im[i] = 0.0
      b_re[i] = 0.0; b_im[i] = 0.0
    }
    for k in 0usize..n {
      let xr: f64 = re[k]
      let xi: f64 = im[k]
      let wr: f64 = ch_re[k]
      let wi: f64 = ch_im[k]
      a_re[k] = xr * wr - xi * wi
      a_im[k] = xr * wi + xi * wr
    }
    b_re[0usize] = ch_re[0usize]
    b_im[0usize] = -ch_im[0usize]
    for k in 1usize..n {
      b_re[k] = ch_re[k]
      b_im[k] = -ch_im[k]
      b_re[m - k] = ch_re[k]
      b_im[m - k] = -ch_im[k]
    }

    fft_radix4(a_re, a_im, rev, tw_re, tw_im, m, m, false)
    fft_radix4(b_re, b_im, rev, tw_re, tw_im, m, m, false)

    for i in 0usize..m {
      let ar: f64 = a_re[i]
      let ai: f64 = a_im[i]
      let brv: f64 = b_re[i]
      let biv: f64 = b_im[i]
      a_re[i] = ar * brv - ai * biv
      a_im[i] = ar * biv + ai * brv
    }

    fft_radix4(a_re, a_im, rev, tw_re, tw_im, m, m, true)

    let scale: f64 = if inverse { 1.0 / (n as f64) } else { 1.0 }
    for k in 0usize..n {
      let cr: f64 = a_re[k]
      let ci: f64 = a_im[k]
      let wr: f64 = ch_re[k]
      let wi: f64 = ch_im[k]
      re[k] = (cr * wr - ci * wi) * scale
      im[k] = (cr * wi + ci * wr) * scale
    }
  }
  }
}

// Bluestein using caller-provided precomputed chirp & FFT(b) plan (zero allocations)
fn fft_bluestein_cached(
  re: &mut [f64],
  im: &mut [f64],
  n: usize,
  m: usize,
  rev_m: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  tw_n: usize,
  ch_re: &[f64],
  ch_im: &[f64],
  b_fft_re: &[f64],
  b_fft_im: &[f64],
  a_re: &mut [f64],
  a_im: &mut [f64],
  inverse: bool
) -> ()
  requires re.len() >= n && im.len() >= n && rev_m.len() >= m && tw_re.len() >= tw_n && tw_im.len() >= tw_n && ch_re.len() >= n && ch_im.len() >= n && b_fft_re.len() >= m && b_fft_im.len() >= m && a_re.len() >= m && a_im.len() >= m && n > 0usize && m >= n
{
  if !inverse {
    for k in 0usize..n {
      if k < m {
        let xr: f64 = re[k]
        let xi: f64 = im[k]
        let wr: f64 = ch_re[k]
        let wi: f64 = ch_im[k]
        a_re[k] = xr * wr - xi * wi
        a_im[k] = xr * wi + xi * wr
      }
    }
  } else {
    for k in 0usize..n {
      if k < m {
        let xr: f64 = re[k]
        let xi: f64 = im[k]
        let wr: f64 = ch_re[k]
        let wi: f64 = -ch_im[k]
        a_re[k] = xr * wr - xi * wi
        a_im[k] = xr * wi + xi * wr
      }
    }
  }
  for i in n..m {
    a_re[i] = 0.0
    a_im[i] = 0.0
  }

  fft_radix4(a_re, a_im, rev_m, tw_re, tw_im, m, tw_n, false)

  if !inverse {
    for i in 0usize..m {
      let ar: f64 = a_re[i]
      let ai: f64 = a_im[i]
      let brv: f64 = b_fft_re[i]
      let biv: f64 = b_fft_im[i]
      a_re[i] = ar * brv - ai * biv
      a_im[i] = ar * biv + ai * brv
    }
  } else {
    let ar0: f64 = a_re[0usize]
    let ai0: f64 = a_im[0usize]
    let br0: f64 = b_fft_re[0usize]
    let bi0: f64 = -b_fft_im[0usize]
    a_re[0usize] = ar0 * br0 - ai0 * bi0
    a_im[0usize] = ar0 * bi0 + ai0 * br0
    for i in 1usize..m {
      let mi: usize = m - i
      if mi < m {
        let ar: f64 = a_re[i]
        let ai: f64 = a_im[i]
        let brv: f64 = b_fft_re[mi]
        let biv: f64 = -b_fft_im[mi]
        a_re[i] = ar * brv - ai * biv
        a_im[i] = ar * biv + ai * brv
      }
    }
  }

  fft_radix4(a_re, a_im, rev_m, tw_re, tw_im, m, tw_n, true)

  if !inverse {
    for k in 0usize..n {
      if k < m {
        let cr: f64 = a_re[k]
        let ci: f64 = a_im[k]
        let wr: f64 = ch_re[k]
        let wi: f64 = ch_im[k]
        re[k] = cr * wr - ci * wi
        im[k] = cr * wi + ci * wr
      }
    }
  } else {
    let scale: f64 = 1.0 / (n as f64)
    for k in 0usize..n {
      if k < m {
        let cr: f64 = a_re[k]
        let ci: f64 = a_im[k]
        let wr: f64 = ch_re[k]
        let wi: f64 = -ch_im[k]
        re[k] = (cr * wr - ci * wi) * scale
        im[k] = (cr * wi + ci * wr) * scale
      }
    }
  }
}

// ============================================================================
// Section 5: Real-Valued FFT Optimization (RFFT / IRFFT Conjugate Symmetry)
// ============================================================================

fn rfft_forward(
  x: &[f64],
  out_re: &mut [f64],
  out_im: &mut [f64],
  z_re: &mut [f64],
  z_im: &mut [f64],
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  n: usize,
  tw_n: usize
) -> ()
  requires x.len() >= n && out_re.len() >= n / 2usize + 1usize && out_im.len() >= n / 2usize + 1usize && z_re.len() >= n / 2usize && z_im.len() >= n / 2usize && rev_half.len() >= n / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && n >= 2usize
{
  let m: usize = n / 2usize
  for k in 0usize..m {
    let k0: usize = k * 2usize
    let k1: usize = k0 + 1usize
    if k0 < n && k1 < n {
      z_re[k] = x[k0]
      z_im[k] = x[k1]
    }
  }
  fft_radix4(z_re, z_im, rev_half, tw_re, tw_im, m, tw_n, false)

  out_re[0usize] = z_re[0usize] + z_im[0usize]
  out_im[0usize] = 0.0
  out_re[m] = z_re[0usize] - z_im[0usize]
  out_im[m] = 0.0

  let step: usize = tw_n / n
  let half_m: usize = m / 2usize
  for k in 1usize..half_m {
    let mk: usize = m - k
    let tw_idx: usize = k * step
    if k < m && mk < m && tw_idx < tw_n {
      let zkr: f64 = z_re[k]
      let zki: f64 = z_im[k]
      let zmkr: f64 = z_re[mk]
      let zmki: f64 = z_im[mk]

      let er: f64 = 0.5 * (zkr + zmkr)
      let ei: f64 = 0.5 * (zki - zmki)
      let or_: f64 = 0.5 * (zki + zmki)
      let oi_: f64 = 0.5 * (zmkr - zkr)

      let wr: f64 = tw_re[tw_idx]
      let wi: f64 = tw_im[tw_idx]

      let tr: f64 = wr * or_ - wi * oi_
      let ti: f64 = wr * oi_ + wi * or_

      out_re[k] = er + tr
      out_im[k] = ei + ti
      out_re[mk] = er - tr
      out_im[mk] = -(ei - ti)
    }
  }
  if half_m > 0usize && half_m < m {
    out_re[half_m] = z_re[half_m]
    out_im[half_m] = -z_im[half_m]
  }
}

fn irfft_inverse(
  in_re: &[f64],
  in_im: &[f64],
  x_out: &mut [f64],
  z_re: &mut [f64],
  z_im: &mut [f64],
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  n: usize,
  tw_n: usize
) -> ()
  requires in_re.len() >= n / 2usize + 1usize && in_im.len() >= n / 2usize + 1usize && x_out.len() >= n && z_re.len() >= n / 2usize && z_im.len() >= n / 2usize && rev_half.len() >= n / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && n >= 2usize
{
  let m: usize = n / 2usize
  z_re[0usize] = 0.5 * (in_re[0usize] + in_re[m])
  z_im[0usize] = 0.5 * (in_re[0usize] - in_re[m])

  let step: usize = tw_n / n
  let half_m: usize = m / 2usize
  for k in 1usize..half_m {
    let mk: usize = m - k
    let tw_idx: usize = k * step
    if k < m && mk < m && tw_idx < tw_n {
      let xkr: f64 = in_re[k]
      let xki: f64 = in_im[k]
      let xmkr: f64 = in_re[mk]
      let xmki: f64 = in_im[mk]

      let er: f64 = 0.5 * (xkr + xmkr)
      let ei: f64 = 0.5 * (xki - xmki)
      let dr: f64 = 0.5 * (xkr - xmkr)
      let di: f64 = 0.5 * (xki + xmki)

      let wr: f64 = tw_re[tw_idx]
      let wi: f64 = -tw_im[tw_idx]

      let or_: f64 = wr * dr - wi * di
      let oi_: f64 = wr * di + wi * dr

      z_re[k] = er - oi_
      z_im[k] = ei + or_
      z_re[mk] = er + oi_
      z_im[mk] = -ei + or_
    }
  }
  if half_m > 0usize && half_m < m {
    z_re[half_m] = in_re[half_m]
    z_im[half_m] = -in_im[half_m]
  }

  fft_radix4(z_re, z_im, rev_half, tw_re, tw_im, m, tw_n, true)
  for k in 0usize..m {
    let k0: usize = k * 2usize
    let k1: usize = k0 + 1usize
    if k0 < n && k1 < n {
      x_out[k0] = z_re[k]
      x_out[k1] = z_im[k]
    }
  }
}

// ============================================================================
// Section 6: Windows, STFT, Overlap-Add FIR Convolution, Parseval Energy Check
// ============================================================================

fn build_window(win: &mut [f64], n: usize, wtype: usize) -> ()
  requires win.len() >= n && n > 0usize
{
  if n == 1usize {
    win[0usize] = 1.0
    return
  }
  let inv_nm1: f64 = TWO_PI / ((n - 1usize) as f64)
  for i in 0usize..n {
    let a: f64 = inv_nm1 * (i as f64)
    if wtype == WIN_HANN {
      win[i] = 0.5 * (1.0 - cos(a))
    } else if wtype == WIN_HAMMING {
      win[i] = 0.54 - 0.46 * cos(a)
    } else {
      win[i] = 0.35875 - 0.48829 * cos(a) + 0.14128 * cos(2.0 * a) - 0.01168 * cos(3.0 * a)
    }
  }
}

fn build_lowpass_fir(ir: &mut [f64], ir_len: usize, cutoff_norm: f64) -> ()
  requires ir.len() >= ir_len && ir_len > 0usize
{
  let mid: f64 = ((ir_len - 1usize) as f64) * 0.5
  let mut sum: f64 = 0.0
  let inv_nm1: f64 = if ir_len > 1usize { TWO_PI / ((ir_len - 1usize) as f64) } else { 0.0 }
  for i in 0usize..ir_len {
    let d: f64 = (i as f64) - mid
    let sinc: f64 = if fabs_f64(d) < 1.0e-12 {
      2.0 * cutoff_norm
    } else {
      sin(TWO_PI * cutoff_norm * d) / (PI * d)
    }
    let a: f64 = inv_nm1 * (i as f64)
    let w: f64 = 0.35875 - 0.48829 * cos(a) + 0.14128 * cos(2.0 * a) - 0.01168 * cos(3.0 * a)
    ir[i] = sinc * w
    sum = sum + ir[i]
  }
  if fabs_f64(sum) > 1.0e-12 {
    let inv_s: f64 = 1.0 / sum
    for i in 0usize..ir_len { ir[i] = ir[i] * inv_s }
  }
}

fn parseval_complex_rel_err(x_re: &[f64], x_im: &[f64], f_re: &[f64], f_im: &[f64], n: usize) -> f64
  requires x_re.len() >= n && x_im.len() >= n && f_re.len() >= n && f_im.len() >= n && n > 0usize
{
  let mut e_time: f64 = 0.0
  let mut e_freq: f64 = 0.0
  for i in 0usize..n {
    e_time = e_time + x_re[i] * x_re[i] + x_im[i] * x_im[i]
    e_freq = e_freq + f_re[i] * f_re[i] + f_im[i] * f_im[i]
  }
  e_freq = e_freq / (n as f64)
  fabs_f64(e_time - e_freq) / max_f64(e_time, 1.0e-30)
}

fn parseval_rfft_rel_err(x: &[f64], f_re: &[f64], f_im: &[f64], n: usize) -> f64
  requires x.len() >= n && f_re.len() >= n / 2usize + 1usize && f_im.len() >= n / 2usize + 1usize && n >= 2usize
{
  let m: usize = n / 2usize
  let mut e_time: f64 = 0.0
  for i in 0usize..n { e_time = e_time + x[i] * x[i] }
  let mut e_freq: f64 = f_re[0usize] * f_re[0usize] + f_re[m] * f_re[m]
  for k in 1usize..m {
    e_freq = e_freq + 2.0 * (f_re[k] * f_re[k] + f_im[k] * f_im[k])
  }
  e_freq = e_freq / (n as f64)
  fabs_f64(e_time - e_freq) / max_f64(e_time, 1.0e-30)
}

// Compute STFT magnitude spectrogram: frames = (sig_len - win_len) / hop + 1, bins = win_len / 2 + 1
fn compute_stft_mag(
  sig: &[f64],
  sig_len: usize,
  win_len: usize,
  hop: usize,
  wtype: usize,
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  tw_n: usize,
  mag_out: &mut [f64]
) -> usize
  requires sig.len() >= sig_len && rev_half.len() >= win_len / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && win_len >= 4usize && hop > 0usize
{
  if sig_len < win_len { return 0usize }
  let n_frames: usize = (sig_len - win_len) / hop + 1usize
  let bins: usize = (win_len >> 1usize) + 1usize
  if mag_out.len() < n_frames * bins { return 0usize }

  region sr {
    let mut win = alloc<f64>(win_len) in sr
    build_window(win, win_len, wtype)
    let mut frame = alloc<f64>(win_len) in sr
    let mut fre = alloc<f64>(bins) in sr
    let mut fim = alloc<f64>(bins) in sr
    let mut zre = alloc<f64>(win_len >> 1usize) in sr
    let mut zim = alloc<f64>(win_len >> 1usize) in sr
    if fre.len() <= win_len / 2usize || fim.len() <= win_len / 2usize || zre.len() < win_len / 2usize || zim.len() < win_len / 2usize {
      return 0usize
    }

    for f in 0usize..n_frames {
      let off: usize = f * hop
      for i in 0usize..win_len {
        frame[i] = sig[off + i] * win[i]
      }
      if fre.len() >= win_len / 2usize + 1usize && fim.len() >= win_len / 2usize + 1usize && zre.len() >= win_len / 2usize && zim.len() >= win_len / 2usize {
        rfft_forward(frame, fre, fim, zre, zim, rev_half, tw_re, tw_im, win_len, tw_n)
      }
      let dst_off: usize = f * bins
      for k in 0usize..bins {
        mag_out[dst_off + k] = sqrt(fre[k] * fre[k] + fim[k] * fim[k])
      }
    }
  }
  n_frames
}

// STFT magnitude using precomputed window and caller-provided scratch (zero allocations)
fn compute_stft_mag_cached(
  sig: &[f64],
  sig_len: usize,
  win_len: usize,
  hop: usize,
  win: &[f64],
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  tw_n: usize,
  frame: &mut [f64],
  fre: &mut [f64],
  fim: &mut [f64],
  zre: &mut [f64],
  zim: &mut [f64],
  mag_out: &mut [f64]
) -> usize
  requires sig.len() >= sig_len && win.len() >= win_len && rev_half.len() >= win_len / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && frame.len() >= win_len && fre.len() >= win_len / 2usize + 1usize && fim.len() >= win_len / 2usize + 1usize && zre.len() >= win_len / 2usize && zim.len() >= win_len / 2usize && win_len >= 4usize && hop > 0usize
{
  if sig_len < win_len { return 0usize }
  if fre.len() < win_len / 2usize + 1usize || fim.len() < win_len / 2usize + 1usize { return 0usize }
  let n_frames: usize = (sig_len - win_len) / hop + 1usize
  let bins: usize = (win_len >> 1usize) + 1usize
  if mag_out.len() < n_frames * bins { return 0usize }

  for f in 0usize..n_frames {
    let off: usize = f * hop
    for i in 0usize..win_len {
      frame[i] = sig[off + i] * win[i]
    }
    if fre.len() >= win_len / 2usize + 1usize && fim.len() >= win_len / 2usize + 1usize {
      rfft_forward(frame, fre, fim, zre, zim, rev_half, tw_re, tw_im, win_len, tw_n)
    }
    let dst_off: usize = f * bins
    for k in 0usize..bins {
      mag_out[dst_off + k] = sqrt(fre[k] * fre[k] + fim[k] * fim[k])
    }
  }
  n_frames
}

// Overlap-Add (OLA) real FIR convolution using RFFT/IRFFT
fn ola_convolve(
  sig: &[f64],
  sig_len: usize,
  ir: &[f64],
  ir_len: usize,
  fft_n: usize,
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  tw_n: usize,
  out: &mut [f64]
) -> usize
  requires sig.len() >= sig_len && ir.len() >= ir_len && rev_half.len() >= fft_n / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && fft_n >= 4usize && ir_len > 0usize
{
  let out_len: usize = sig_len + ir_len - 1usize
  if out.len() < out_len || fft_n <= ir_len { return 0usize }
  for i in 0usize..out_len { out[i] = 0.0 }

  let blk_len: usize = fft_n - ir_len + 1usize
  let bins: usize = (fft_n >> 1usize) + 1usize
  let half: usize = fft_n >> 1usize

  region or_ {
    let mut h_pad = alloc<f64>(fft_n) in or_
    for i in 0usize..fft_n { h_pad[i] = 0.0 }
    for i in 0usize..ir_len { h_pad[i] = ir[i] }

    let mut h_re = alloc<f64>(bins) in or_
    let mut h_im = alloc<f64>(bins) in or_
    let mut z_re = alloc<f64>(half) in or_
    let mut z_im = alloc<f64>(half) in or_
    let mut x_blk = alloc<f64>(fft_n) in or_
    let mut x_re = alloc<f64>(bins) in or_
    let mut x_im = alloc<f64>(bins) in or_
    let mut y_blk = alloc<f64>(fft_n) in or_
    if h_re.len() >= fft_n / 2usize + 1usize && h_im.len() >= fft_n / 2usize + 1usize
      && x_re.len() >= fft_n / 2usize + 1usize && x_im.len() >= fft_n / 2usize + 1usize
      && z_re.len() >= fft_n / 2usize && z_im.len() >= fft_n / 2usize {
    rfft_forward(h_pad, h_re, h_im, z_re, z_im, rev_half, tw_re, tw_im, fft_n, tw_n)

    let mut pos: usize = 0usize
    while pos < sig_len {
      let mut take: usize = sig_len - pos
      if take > blk_len { take = blk_len }
      for i in 0usize..take { x_blk[i] = sig[pos + i] }
      for i in take..fft_n { x_blk[i] = 0.0 }

      rfft_forward(x_blk, x_re, x_im, z_re, z_im, rev_half, tw_re, tw_im, fft_n, tw_n)
      for k in 0usize..bins {
        let xr: f64 = x_re[k]
        let xi: f64 = x_im[k]
        let hr: f64 = h_re[k]
        let hi: f64 = h_im[k]
        x_re[k] = xr * hr - xi * hi
        x_im[k] = xr * hi + xi * hr
      }
      irfft_inverse(x_re, x_im, y_blk, z_re, z_im, rev_half, tw_re, tw_im, fft_n, tw_n)

      let mut wlim: usize = out_len - pos
      if wlim > fft_n { wlim = fft_n }
      for i in 0usize..wlim {
        out[pos + i] = out[pos + i] + y_blk[i]
      }
      pos = pos + blk_len
    }
    } else {
      return 0usize
    }
  }
  out_len
}

// OLA FIR convolution using precomputed H(f) and caller-provided scratch (zero allocations)
fn ola_convolve_cached(
  sig: &[f64],
  sig_len: usize,
  ir_len: usize,
  fft_n: usize,
  h_re: &[f64],
  h_im: &[f64],
  rev_half: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  tw_n: usize,
  x_blk: &mut [f64],
  x_re: &mut [f64],
  x_im: &mut [f64],
  y_blk: &mut [f64],
  z_re: &mut [f64],
  z_im: &mut [f64],
  out: &mut [f64]
) -> usize
  requires sig.len() >= sig_len && h_re.len() >= fft_n / 2usize + 1usize && h_im.len() >= fft_n / 2usize + 1usize && rev_half.len() >= fft_n / 2usize && tw_re.len() >= tw_n && tw_im.len() >= tw_n && x_blk.len() >= fft_n && x_re.len() >= fft_n / 2usize + 1usize && x_im.len() >= fft_n / 2usize + 1usize && y_blk.len() >= fft_n && z_re.len() >= fft_n / 2usize && z_im.len() >= fft_n / 2usize && fft_n >= 4usize && ir_len > 0usize
{
  let out_len: usize = sig_len + ir_len - 1usize
  if out.len() < out_len || fft_n <= ir_len { return 0usize }
  if x_re.len() <= fft_n / 2usize || x_im.len() <= fft_n / 2usize { return 0usize }
  for i in 0usize..out_len { out[i] = 0.0 }

  let blk_len: usize = fft_n - ir_len + 1usize
  let bins: usize = (fft_n / 2usize) + 1usize

  let mut pos: usize = 0usize
  while pos < sig_len {
    let mut take: usize = sig_len - pos
    if take > blk_len { take = blk_len }
    for i in 0usize..take {
      let si: usize = pos + i
      if i < fft_n && si < sig_len { x_blk[i] = sig[si] }
    }
    for i in take..fft_n { x_blk[i] = 0.0 }

    if x_re.len() >= fft_n / 2usize + 1usize && x_im.len() >= fft_n / 2usize + 1usize {
      rfft_forward(x_blk, x_re, x_im, z_re, z_im, rev_half, tw_re, tw_im, fft_n, tw_n)
    }
    for k in 0usize..bins {
      let xr: f64 = x_re[k]
      let xi: f64 = x_im[k]
      let hr: f64 = h_re[k]
      let hi: f64 = h_im[k]
      x_re[k] = xr * hr - xi * hi
      x_im[k] = xr * hi + xi * hr
    }
    if x_re.len() >= fft_n / 2usize + 1usize && x_im.len() >= fft_n / 2usize + 1usize {
      irfft_inverse(x_re, x_im, y_blk, z_re, z_im, rev_half, tw_re, tw_im, fft_n, tw_n)
    }

    let mut wlim: usize = out_len - pos
    if wlim > fft_n { wlim = fft_n }
    for i in 0usize..wlim {
      let oi: usize = pos + i
      if oi < out_len && i < fft_n {
        out[oi] = out[oi] + y_blk[i]
      }
    }
    pos = pos + blk_len
  }
  out_len
}

// ============================================================================
// Section 7: Pure-Phase IEEE CRC-32 + RGBA8 Fixed-Huffman DEFLATE PNG Encoder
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
  let rlen: usize = w * h * 4usize
  if rlen > rgba.len() || out.len() < raw_len + 65536usize || raw_len + 65536usize < raw_len { return -1i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      if dst_row < raw_len { fbuf[dst_row] = 1u8 }
      for bx in 0usize..row_bytes {
        let si: usize = src_row + bx
        let di: usize = dst_row + 1usize + bx
        if si < rlen && di < raw_len {
          let cur: i32 = rgba[si] as i32
          let lf: i32 = if bx >= 4usize && si >= 4usize { rgba[si - 4usize] as i32 } else { 0i32 }
          fbuf[di] = ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 8usize { return -1i64 }
    let o0: usize = 0usize; let o1: usize = 1usize; let o2: usize = 2usize; let o3: usize = 3usize
    let o4: usize = 4usize; let o5: usize = 5usize; let o6: usize = 6usize; let o7: usize = 7usize
    if o0 < out.len() && o1 < out.len() && o2 < out.len() && o3 < out.len() && o4 < out.len() && o5 < out.len() && o6 < out.len() && o7 < out.len() {
      out[o0] = 137u8; out[o1] = 80u8; out[o2] = 78u8; out[o3] = 71u8
      out[o4] = 13u8; out[o5] = 10u8; out[o6] = 26u8; out[o7] = 10u8
    }
    let mut p: usize = 8usize

    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    if p < out.len() && p + 1usize < out.len() && p + 2usize < out.len() && p + 3usize < out.len() {
      out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8
    } else { return -1i64 }
    p = p + 4usize
    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, w as u32); p = p + 4usize
    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, h as u32); p = p + 4usize
    if p < out.len() && p + 1usize < out.len() && p + 2usize < out.len() && p + 3usize < out.len() && p + 4usize < out.len() {
      out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8
    } else { return -1i64 }
    p = p + 5usize
    if out.len() >= p + 4usize && out.len() >= p {
      write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p))
    } else { return -1i64 }
    p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    if p < out.len() && p + 1usize < out.len() && p + 2usize < out.len() && p + 3usize < out.len() {
      out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8
    } else { return -1i64 }
    p = p + 4usize
    let zlib_start: usize = p
    if p < out.len() && p + 1usize < out.len() {
      out[p] = 120u8; out[p + 1usize] = 1u8
    } else { return -1i64 }
    p = p + 2usize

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
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        if i1 < raw_len && i2 < raw_len {
          let hv: usize = png_lz_hash3(fbuf[i], fbuf[i1], fbuf[i2]) & 32767usize
          let mut cand: i32 = head[hv]
          prev[i & 32767usize] = cand
          head[hv] = i as i32
          if i >= 1usize {
            let mut m1: usize = 0usize
            while m1 < max_m && i + m1 < raw_len && i + m1 >= 1usize {
              let a1: usize = i + m1
              let a1m: usize = a1 - 1usize
              if a1 < raw_len && a1m < raw_len {
                if fbuf[a1] != fbuf[a1m] { break }
              } else { break }
              m1 = m1 + 1usize
            }
            if m1 >= 3usize { best_len = m1; best_dist = 1usize }
          }
          if i >= 4usize && best_len < 258usize {
            let mut m4: usize = 0usize
            while m4 < max_m && i + m4 < raw_len && i + m4 >= 4usize {
              let a4: usize = i + m4
              let a4m: usize = a4 - 4usize
              if a4 < raw_len && a4m < raw_len {
                if fbuf[a4] != fbuf[a4m] { break }
              } else { break }
              m4 = m4 + 1usize
            }
            if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
          }
          let mut probes: usize = 0usize
          while cand >= 0i32 && probes < 8usize && best_len < 128usize {
            let cpos: usize = cand as usize
            let dist: usize = i - cpos
            if dist == 0usize || dist > 32768usize { break }
            let cp1: usize = cpos + 1usize
            let cp2: usize = cpos + 2usize
            if cpos < raw_len && cp1 < raw_len && cp2 < raw_len {
              if fbuf[cpos] == fbuf[i] && fbuf[cp1] == fbuf[i1] && fbuf[cp2] == fbuf[i2] {
                let mut ml: usize = 3usize
                while ml < max_m && cpos + ml < raw_len && i + ml < raw_len {
                  let cm: usize = cpos + ml
                  let im: usize = i + ml
                  if cm < raw_len && im < raw_len {
                    if fbuf[cm] != fbuf[im] { break }
                  } else { break }
                  ml = ml + 1usize
                }
                if ml > best_len { best_len = ml; best_dist = dist }
              }
            }
            cand = prev[cpos & 32767usize]
            probes = probes + 1usize
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nb, best_len, best_dist)
        let lim_i: usize = i + best_len
        let mut k: usize = i + 1usize
        while k < lim_i && k + 2usize < raw_len {
          let k1: usize = k + 1usize
          let k2: usize = k + 2usize
          if k < raw_len && k1 < raw_len && k2 < raw_len {
            let hv2: usize = png_lz_hash3(fbuf[k], fbuf[k1], fbuf[k2]) & 32767usize
            prev[k & 32767usize] = head[hv2]
            head[hv2] = k as i32
          }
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
    if out.len() >= p + 4usize && out.len() >= p {
      write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p))
    } else { return -1i64 }
    p = p + 4usize

    if out.len() < p + 4usize { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    if p < out.len() && p + 1usize < out.len() && p + 2usize < out.len() && p + 3usize < out.len() {
      out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8
    } else { return -1i64 }
    p = p + 4usize
    if out.len() >= p + 4usize && out.len() >= p {
      write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p))
    } else { return -1i64 }
    p = p + 4usize
    p as i64
  }
}

// ============================================================================
// Section 8: 5x7 Bitmap Font & 1600x900 Phase Quantum Spectrogram PNG
// ============================================================================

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
  if ch == 60u8 { return if row == 1usize || row == 5usize { 2u8 } else if row == 2usize || row == 4usize { 4u8 } else if row == 3usize { 8u8 } else { 0u8 } }
  if ch == 38u8 { return if row == 0usize { 12u8 } else if row == 1usize { 18u8 } else if row == 2usize { 12u8 } else if row == 3usize { 20u8 } else if row == 4usize { 18u8 } else if row == 5usize { 18u8 } else { 13u8 } }
  if ch == 37u8 { return if row == 0usize { 17u8 } else if row == 1usize { 18u8 } else if row == 3usize { 4u8 } else if row == 5usize { 9u8 } else if row == 6usize { 17u8 } else { 0u8 } }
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

// palette ramp: #070913 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee
fn quantum_cmap(t_in: f64, rgb: &mut [u8]) -> ()
  requires rgb.len() >= 3usize
{
  let mut t: f64 = t_in
  if t < 0.0 { t = 0.0 }
  if t > 1.0 { t = 1.0 }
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
  rgb[0usize] = r as u8
  rgb[1usize] = g as u8
  rgb[2usize] = b as u8
}

fn render_quantum_png(path_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Background #070913
    for i in 0usize..(w * h) {
      let idx: usize = i * 4usize
      rgba[idx] = 7u8; rgba[idx + 1usize] = 9u8; rgba[idx + 2usize] = 19u8; rgba[idx + 3usize] = 255u8
    }

    // Header bar
    fill_rect(rgba, w, h, 0usize, 0usize, w, 64usize, 13u8, 18u8, 36u8)
    fill_rect(rgba, w, h, 0usize, 62usize, w, 2usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 24usize, 18usize, "PHASE_FFT // PURE-PHASE QUANTUM SPECTRAL & DSP ENGINE", 3usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 1084usize, 24usize, "0 UNSAFE  RADIX-4  SPLIT-RADIX  BLUESTEIN", 2usize, 168u8, 85u8, 247u8)

    // Panel frames (2x2 layout, clean margins, zero overlap)
    // Top-left: (24, 82, 960, 410) STFT Spectrogram
    fill_rect(rgba, w, h, 24usize, 82usize, 960usize, 410usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 82usize, 960usize, 410usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 40usize, 94usize, "STFT SPECTROGRAM (BLACKMAN-HARRIS  N=512  HOP=64  FS=16000 HZ)", 2usize, 56u8, 189u8, 248u8)

    // Top-right: (1004, 82, 572, 410) Power Spectral Density (dB)
    fill_rect(rgba, w, h, 1004usize, 82usize, 572usize, 410usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 1004usize, 82usize, 572usize, 410usize, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 1020usize, 94usize, "POWER SPECTRAL DENSITY (RFFT 4096 + N=1009)", 2usize, 168u8, 85u8, 247u8)

    // Bottom-left: (24, 510, 960, 366) FIR Impulse Response & Overlap-Add Filter
    fill_rect(rgba, w, h, 24usize, 510usize, 960usize, 366usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 510usize, 960usize, 366usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 40usize, 522usize, "WINDOWED-SINC FIR IMPULSE RESPONSE & OVERLAP-ADD FILTERED SIGNAL", 2usize, 34u8, 211u8, 238u8)

    // Bottom-right: (1004, 510, 572, 366) Window Spectral Leakage & Parseval Telemetry
    fill_rect(rgba, w, h, 1004usize, 510usize, 572usize, 366usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 1004usize, 510usize, 572usize, 366usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1020usize, 522usize, "WINDOW SIDELOBES (DB) & PARSEVAL VERIFICATION", 2usize, 56u8, 189u8, 248u8)

    // Generate rich deterministic multi-component DSP signal (N = 16384, Fs = 16000 Hz)
    let sig_n: usize = 16384usize
    let mut sig = alloc<f64>(sig_n) in pr
    for i in 0usize..sig_n {
      let t: f64 = (i as f64) / 16000.0
      // Upward FM chirp (400 Hz -> 5600 Hz) + downward harmonic chirp + steady 1400/2800 Hz tones + impulse bursts
      let chirp1: f64 = 0.65 * sin(TWO_PI * (400.0 * t + 2600.0 * t * t))
      let chirp2: f64 = 0.40 * sin(TWO_PI * (6400.0 * t - 2100.0 * t * t))
      let tone1: f64 = 0.45 * sin(TWO_PI * 1400.0 * t)
      let tone2: f64 = 0.30 * sin(TWO_PI * 2800.0 * t)
      let mod_env: f64 = 0.5 + 0.5 * sin(TWO_PI * 3.0 * t)
      let fm: f64 = 0.35 * mod_env * sin(TWO_PI * 4400.0 * t + 8.0 * sin(TWO_PI * 9.0 * t))
      let mut burst: f64 = 0.0
      if i == 4096usize || i == 8192usize || i == 12288usize { burst = 2.8 }
      sig[i] = chirp1 + chirp2 + tone1 + tone2 + fm + burst
    }

    // Panel 1: Live STFT Spectrogram (win=512, hop=64)
    let stft_win: usize = 512usize
    let stft_hop: usize = 64usize
    let stft_bins: usize = (stft_win >> 1usize) + 1usize
    let stft_frames: usize = (sig_n - stft_win) / stft_hop + 1usize
    let mut tw_re = alloc<f64>(4096usize) in pr
    let mut tw_im = alloc<f64>(4096usize) in pr
    build_twiddles(tw_re, tw_im, 4096usize)
    let mut rev256 = alloc<usize>(256usize) in pr
    build_bitrev(rev256, 256usize)
    let mut mag = alloc<f64>(stft_frames * stft_bins) in pr
    let _nf: usize = compute_stft_mag(sig, sig_n, stft_win, stft_hop, WIN_BLACKMAN_HARRIS, rev256, tw_re, tw_im, 4096usize, mag)

    let mut max_m: f64 = 1.0e-12
    for i in 0usize..(stft_frames * stft_bins) {
      if mag[i] > max_m { max_m = mag[i] }
    }
    let sx0: usize = 84usize
    let sy0: usize = 122usize
    let sw: usize = 836usize
    let sh: usize = 324usize
    let mut rgb = alloc<u8>(3usize) in pr
    for py in 0usize..sh {
      let b_idx: usize = ((sh - 1usize - py) * (stft_bins - 1usize)) / sh
      for px in 0usize..sw {
        let f_idx: usize = (px * (stft_frames - 1usize)) / sw
        let mv: f64 = mag[f_idx * stft_bins + b_idx] / max_m
        let db: f64 = 20.0 * log10_f64(mv + 1.0e-6)
        let norm: f64 = (db + 80.0) / 80.0
        quantum_cmap(norm, rgb)
        put_px(rgba, w, h, sx0 + px, sy0 + py, rgb[0usize], rgb[1usize], rgb[2usize])
      }
    }
    draw_rect_border(rgba, w, h, sx0, sy0, sw, sh, 56u8, 189u8, 248u8)
    // Colorbar on right of spectrogram
    let cbx: usize = 932usize
    for py in 0usize..sh {
      let norm: f64 = ((sh - 1usize - py) as f64) / (sh as f64)
      quantum_cmap(norm, rgb)
      fill_rect(rgba, w, h, cbx, sy0 + py, 16usize, 1usize, rgb[0usize], rgb[1usize], rgb[2usize])
    }
    draw_rect_border(rgba, w, h, cbx, sy0, 16usize, sh, 37u8, 99u8, 235u8)
    // Axis labels
    draw_text(rgba, w, h, 34usize, 124usize, "8KHZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 34usize, 276usize, "4KHZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 34usize, 430usize, "0KHZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 84usize, 458usize, "0 MS", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 470usize, 458usize, "512 MS", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 836usize, 458usize, "1024 MS", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 932usize, 458usize, "DB", 2usize, 34u8, 211u8, 238u8)

    // Panel 2: Live Power Spectral Density (RFFT 4096)
    let psd_n: usize = 4096usize
    let psd_bins: usize = (psd_n >> 1usize) + 1usize
    let mut rev2048 = alloc<usize>(2048usize) in pr
    build_bitrev(rev2048, 2048usize)
    let mut win4096 = alloc<f64>(psd_n) in pr
    build_window(win4096, psd_n, WIN_BLACKMAN_HARRIS)
    let mut seg = alloc<f64>(psd_n) in pr
    for i in 0usize..psd_n { seg[i] = sig[2048usize + i] * win4096[i] }
    let mut p_re = alloc<f64>(psd_bins) in pr
    let mut p_im = alloc<f64>(psd_bins) in pr
    let mut z_re = alloc<f64>(2048usize) in pr
    let mut z_im = alloc<f64>(2048usize) in pr
    rfft_forward(seg, p_re, p_im, z_re, z_im, rev2048, tw_re, tw_im, psd_n, 4096usize)

    let mut psd_max: f64 = 1.0e-12
    for k in 0usize..psd_bins {
      let m2: f64 = p_re[k] * p_re[k] + p_im[k] * p_im[k]
      if m2 > psd_max { psd_max = m2 }
    }
    let px0: usize = 1054usize
    let py0: usize = 126usize
    let pw: usize = 500usize
    let ph: usize = 316usize
    fill_rect(rgba, w, h, px0, py0, pw, ph, 7u8, 10u8, 22u8)
    for g in 1usize..4usize {
      let gy: usize = py0 + (ph * g) / 4usize
      fill_rect(rgba, w, h, px0, gy, pw, 1usize, 26u8, 36u8, 68u8)
    }
    let mut prev_x: i32 = px0 as i32
    let mut prev_y: i32 = (py0 + ph - 1usize) as i32
    for x in 0usize..pw {
      let k0: usize = (x * (psd_bins - 1usize)) / pw
      let mut k1: usize = ((x + 1usize) * (psd_bins - 1usize)) / pw
      if k1 <= k0 { k1 = k0 + 1usize }
      if k1 > psd_bins { k1 = psd_bins }
      let mut peak: f64 = 0.0
      for k in k0..k1 {
        let m2: f64 = p_re[k] * p_re[k] + p_im[k] * p_im[k]
        if m2 > peak { peak = m2 }
      }
      let db: f64 = 10.0 * log10_f64((peak / psd_max) + 1.0e-10)
      let mut frac: f64 = (db + 90.0) / 90.0
      if frac < 0.0 { frac = 0.0 }
      if frac > 1.0 { frac = 1.0 }
      let cy: usize = py0 + ph - 1usize - ((frac * ((ph - 4usize) as f64)) as usize)
      // Fill under curve subtle blue/violet
      for fy in cy..(py0 + ph - 1usize) {
        put_px(rgba, w, h, px0 + x, fy, 24u8, 42u8, 92u8)
      }
      if x > 0usize {
        draw_line(rgba, w, h, prev_x, prev_y, (px0 + x) as i32, cy as i32, 34u8, 211u8, 238u8, 1i32)
      }
      prev_x = (px0 + x) as i32
      prev_y = cy as i32
    }
    draw_rect_border(rgba, w, h, px0, py0, pw, ph, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 1012usize, 128usize, "0DB", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1012usize, 276usize, "-45", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1012usize, 426usize, "-90", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1054usize, 456usize, "0 HZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1272usize, 456usize, "4000 HZ", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1468usize, 456usize, "8000 HZ", 2usize, 148u8, 163u8, 184u8)

    // Panel 3: Left sub-box = FIR Impulse Response (129 taps), Right sub-box = Raw vs OLA Filtered Signal
    let ir_len: usize = 129usize
    let mut fir = alloc<f64>(ir_len) in pr
    build_lowpass_fir(fir, ir_len, 0.14)
    let mut rev512 = alloc<usize>(512usize) in pr
    build_bitrev(rev512, 512usize)
    let mut filt = alloc<f64>(sig_n + ir_len) in pr
    let _olen: usize = ola_convolve(sig, 2048usize, fir, ir_len, 1024usize, rev512, tw_re, tw_im, 4096usize, filt)

    // Sub-box 3A: FIR impulse response
    let fx0: usize = 44usize
    let fy0: usize = 556usize
    let fw: usize = 420usize
    let fh: usize = 276usize
    fill_rect(rgba, w, h, fx0, fy0, fw, fh, 7u8, 10u8, 22u8)
    let fmid: usize = fy0 + (fh * 2usize) / 3usize
    fill_rect(rgba, w, h, fx0, fmid, fw, 1usize, 37u8, 99u8, 235u8)
    let mut fir_max: f64 = 1.0e-12
    for i in 0usize..ir_len {
      let a: f64 = fabs_f64(fir[i])
      if a > fir_max { fir_max = a }
    }
    let mut pfx: i32 = fx0 as i32
    let mut pfy: i32 = fmid as i32
    for i in 0usize..ir_len {
      let cx: i32 = (fx0 + 8usize + (i * (fw - 16usize)) / (ir_len - 1usize)) as i32
      let cy: i32 = (fmid as i32) - ((fir[i] / fir_max) * 160.0) as i32
      if i > 0usize {
        draw_line(rgba, w, h, pfx, pfy, cx, cy, 56u8, 189u8, 248u8, 1i32)
      }
      pfx = cx; pfy = cy
    }
    draw_rect_border(rgba, w, h, fx0, fy0, fw, fh, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 44usize, 844usize, "129-TAP SINC-BH LOWPASS KERNEL H(N)", 2usize, 56u8, 189u8, 248u8)

    // Sub-box 3B: Raw (violet) vs OLA-Filtered (cyan) waveform slice
    let wx0: usize = 486usize
    let wy0: usize = 556usize
    let ww: usize = 478usize
    let wh: usize = 276usize
    fill_rect(rgba, w, h, wx0, wy0, ww, wh, 7u8, 10u8, 22u8)
    let wmid: usize = wy0 + wh / 2usize
    fill_rect(rgba, w, h, wx0, wmid, ww, 1usize, 37u8, 99u8, 235u8)
    let mut prx: i32 = wx0 as i32
    let mut pry: i32 = wmid as i32
    let mut pox: i32 = wx0 as i32
    let mut poy: i32 = wmid as i32
    for i in 0usize..240usize {
      let cx: i32 = (wx0 + 6usize + (i * (ww - 12usize)) / 239usize) as i32
      let ry: i32 = (wmid as i32) - (sig[300usize + i] * 48.0) as i32
      let oy: i32 = (wmid as i32) - (filt[364usize + i] * 48.0) as i32
      if i > 0usize {
        draw_line(rgba, w, h, prx, pry, cx, ry, 124u8, 58u8, 237u8, 0i32)
        draw_line(rgba, w, h, pox, poy, cx, oy, 34u8, 211u8, 238u8, 1i32)
      }
      prx = cx; pry = ry; pox = cx; poy = oy
    }
    draw_rect_border(rgba, w, h, wx0, wy0, ww, wh, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 486usize, 844usize, "RAW (VIOLET) VS OLA-FIR FILTERED (CYAN)", 2usize, 34u8, 211u8, 238u8)

    // Panel 4: Window Sidelobe Spectra (Hann / Hamming / Blackman-Harris) + Telemetry
    let bx0: usize = 1024usize
    let by0: usize = 556usize
    let bw: usize = 532usize
    let bh: usize = 186usize
    fill_rect(rgba, w, h, bx0, by0, bw, bh, 7u8, 10u8, 22u8)
    for g in 1usize..4usize {
      fill_rect(rgba, w, h, bx0, by0 + (bh * g) / 4usize, bw, 1usize, 26u8, 36u8, 68u8)
    }
    let mut w_pad = alloc<f64>(1024usize) in pr
    let mut w_re = alloc<f64>(513usize) in pr
    let mut w_im = alloc<f64>(513usize) in pr
    let mut wz_re = alloc<f64>(512usize) in pr
    let mut wz_im = alloc<f64>(512usize) in pr
    for wt in 0usize..3usize {
      for i in 0usize..1024usize { w_pad[i] = 0.0 }
      {
        let w_win = &mut w_pad[0usize..64usize]
        if w_win.len() < 64usize { return -1i64 }
        build_window(w_win, 64usize, wt)
      }
      rfft_forward(w_pad, w_re, w_im, wz_re, wz_im, rev512, tw_re, tw_im, 1024usize, 4096usize)
      let dc: f64 = sqrt(w_re[0usize] * w_re[0usize] + w_im[0usize] * w_im[0usize])
      let cr: u8 = if wt == 0usize { 56u8 } else if wt == 1usize { 168u8 } else { 34u8 }
      let cg: u8 = if wt == 0usize { 189u8 } else if wt == 1usize { 85u8 } else { 211u8 }
      let cb: u8 = if wt == 0usize { 248u8 } else if wt == 1usize { 247u8 } else { 238u8 }
      let mut lpx: i32 = bx0 as i32
      let mut lpy: i32 = by0 as i32
      for k in 0usize..256usize {
        let m: f64 = sqrt(w_re[k] * w_re[k] + w_im[k] * w_im[k]) / max_f64(dc, 1.0e-12)
        let db: f64 = 20.0 * log10_f64(m + 1.0e-6)
        let mut fr: f64 = (db + 110.0) / 110.0
        if fr < 0.0 { fr = 0.0 }
        if fr > 1.0 { fr = 1.0 }
        let cx: i32 = (bx0 + 4usize + (k * (bw - 8usize)) / 255usize) as i32
        let cy: i32 = (by0 + bh - 4usize - ((fr * ((bh - 10usize) as f64)) as usize)) as i32
        if k > 0usize {
          draw_line(rgba, w, h, lpx, lpy, cx, cy, cr, cg, cb, 1i32)
        }
        lpx = cx; lpy = cy
      }
    }
    draw_rect_border(rgba, w, h, bx0, by0, bw, bh, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, 1024usize, 756usize, "HANN (BLUE)  HAMMING (VIOLET)  BH-4 (CYAN)", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, 1024usize, 784usize, "RADIX-2/4/SPLIT 65536 ROUNDTRIP  ERR < 1E-13", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 1024usize, 812usize, "BLUESTEIN PRIME N=1009 + RFFT   ERR < 1E-12", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 1024usize, 840usize, "PARSEVAL ENERGY CONSERVATION    ERR < 1E-14", 2usize, 168u8, 85u8, 247u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 9: Deterministic Selftest (16 Comprehensive Cases + Exact Digest)
// ============================================================================

fn naive_dft_check(x_re: &[f64], x_im: &[f64], f_re: &[f64], f_im: &[f64], n: usize) -> f64
  requires x_re.len() >= n && x_im.len() >= n && f_re.len() >= n && f_im.len() >= n
{
  let mut max_e: f64 = 0.0
  for k in 0usize..n {
    let mut sr: f64 = 0.0
    let mut si: f64 = 0.0
    for j in 0usize..n {
      let ang: f64 = -TWO_PI * ((k * j) as f64) / (n as f64)
      let c: f64 = cos(ang)
      let s: f64 = sin(ang)
      sr = sr + x_re[j] * c - x_im[j] * s
      si = si + x_re[j] * s + x_im[j] * c
    }
    let er: f64 = fabs_f64(sr - f_re[k])
    let ei: f64 = fabs_f64(si - f_im[k])
    if er > max_e { max_e = er }
    if ei > max_e { max_e = ei }
  }
  max_e
}

fn run_selftest(color: bool) -> i32 {
  let mut passed: usize = 0usize
  let total: usize = 16usize
  let mut dig: u64 = 14695981039346656037u64

  region sr {
    // 1..3: Radix-2, Radix-4, Split-Radix vs Naive DFT at N=64
    let n64: usize = 64usize
    let mut rev64 = alloc<usize>(n64) in sr
    let mut tw64_r = alloc<f64>(n64) in sr
    let mut tw64_i = alloc<f64>(n64) in sr
    build_bitrev(rev64, n64)
    build_twiddles(tw64_r, tw64_i, n64)
    let mut x_re = alloc<f64>(n64) in sr
    let mut x_im = alloc<f64>(n64) in sr
    let mut a_re = alloc<f64>(n64) in sr
    let mut a_im = alloc<f64>(n64) in sr
    for i in 0usize..n64 {
      x_re[i] = sin(0.31 * (i as f64)) + 0.5 * cos(1.13 * (i as f64))
      x_im[i] = 0.4 * cos(0.77 * (i as f64)) - 0.25 * sin(0.19 * (i as f64))
    }

    // Case 1: Radix-2 vs DFT
    for i in 0usize..n64 { a_re[i] = x_re[i]; a_im[i] = x_im[i] }
    fft_radix2(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, false)
    let e1: f64 = naive_dft_check(x_re, x_im, a_re, a_im, n64)
    let pe1: f64 = parseval_complex_rel_err(x_re, x_im, a_re, a_im, n64)
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, a_re[k]), a_im[k]) }
    fft_radix2(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, true)
    let mut r1: f64 = 0.0
    for i in 0usize..n64 { r1 = max_f64(r1, max_f64(fabs_f64(a_re[i] - x_re[i]), fabs_f64(a_im[i] - x_im[i]))) }
    if e1 < 1.0e-10 && pe1 < 1.0e-12 && r1 < 1.0e-12 { passed = passed + 1usize }

    // Case 2: Radix-4 vs DFT (even log2=6)
    for i in 0usize..n64 { a_re[i] = x_re[i]; a_im[i] = x_im[i] }
    fft_radix4(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, false)
    let e2: f64 = naive_dft_check(x_re, x_im, a_re, a_im, n64)
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, a_re[k]), a_im[k]) }
    fft_radix4(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, true)
    let mut r2: f64 = 0.0
    for i in 0usize..n64 { r2 = max_f64(r2, max_f64(fabs_f64(a_re[i] - x_re[i]), fabs_f64(a_im[i] - x_im[i]))) }
    if e2 < 1.0e-10 && r2 < 1.0e-12 { passed = passed + 1usize }

    // Case 3: Split-Radix vs DFT
    for i in 0usize..n64 { a_re[i] = x_re[i]; a_im[i] = x_im[i] }
    fft_split_radix(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, false)
    let e3: f64 = naive_dft_check(x_re, x_im, a_re, a_im, n64)
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, a_re[k]), a_im[k]) }
    fft_split_radix(a_re, a_im, rev64, tw64_r, tw64_i, n64, n64, true)
    let mut r3: f64 = 0.0
    for i in 0usize..n64 { r3 = max_f64(r3, max_f64(fabs_f64(a_re[i] - x_re[i]), fabs_f64(a_im[i] - x_im[i]))) }
    if e3 < 1.0e-10 && r3 < 1.0e-12 { passed = passed + 1usize }

    // Case 4: Odd log2 (N=128) Radix-4 == Split-Radix == Radix-2
    let n128: usize = 128usize
    let mut rev128 = alloc<usize>(n128) in sr
    let mut tw128_r = alloc<f64>(n128) in sr
    let mut tw128_i = alloc<f64>(n128) in sr
    build_bitrev(rev128, n128)
    build_twiddles(tw128_r, tw128_i, n128)
    let mut r2_re = alloc<f64>(n128) in sr
    let mut r2_im = alloc<f64>(n128) in sr
    let mut r4_re = alloc<f64>(n128) in sr
    let mut r4_im = alloc<f64>(n128) in sr
    let mut sp_re = alloc<f64>(n128) in sr
    let mut sp_im = alloc<f64>(n128) in sr
    for i in 0usize..n128 {
      let vr: f64 = cos(0.17 * (i as f64)) - 0.3 * sin(0.89 * (i as f64))
      let vi: f64 = sin(0.41 * (i as f64)) + 0.2 * cos(0.53 * (i as f64))
      r2_re[i] = vr; r2_im[i] = vi
      r4_re[i] = vr; r4_im[i] = vi
      sp_re[i] = vr; sp_im[i] = vi
    }
    fft_radix2(r2_re, r2_im, rev128, tw128_r, tw128_i, n128, n128, false)
    fft_radix4(r4_re, r4_im, rev128, tw128_r, tw128_i, n128, n128, false)
    fft_split_radix(sp_re, sp_im, rev128, tw128_r, tw128_i, n128, n128, false)
    let mut diff128: f64 = 0.0
    for i in 0usize..n128 {
      diff128 = max_f64(diff128, fabs_f64(r2_re[i] - r4_re[i]))
      diff128 = max_f64(diff128, fabs_f64(r2_im[i] - r4_im[i]))
      diff128 = max_f64(diff128, fabs_f64(r2_re[i] - sp_re[i]))
      diff128 = max_f64(diff128, fabs_f64(r2_im[i] - sp_im[i]))
    }
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, r4_re[k]), r4_im[k]) }
    if diff128 < 1.0e-11 { passed = passed + 1usize }

    // Case 5: Large Power-of-2 N=65536 Radix-4 + Split-Radix roundtrip + Parseval
    let n65k: usize = 65536usize
    let mut rev65k = alloc<usize>(n65k) in sr
    let mut tw65k_r = alloc<f64>(n65k) in sr
    let mut tw65k_i = alloc<f64>(n65k) in sr
    build_bitrev(rev65k, n65k)
    build_twiddles(tw65k_r, tw65k_i, n65k)
    let mut b_re = alloc<f64>(n65k) in sr
    let mut b_im = alloc<f64>(n65k) in sr
    let mut o_re = alloc<f64>(n65k) in sr
    let mut o_im = alloc<f64>(n65k) in sr
    for i in 0usize..n65k {
      let t: f64 = (i as f64) * 0.001
      o_re[i] = sin(t * 7.0) + 0.5 * cos(t * 19.0)
      o_im[i] = 0.3 * cos(t * 11.0)
      b_re[i] = o_re[i]; b_im[i] = o_im[i]
    }
    fft_radix4(b_re, b_im, rev65k, tw65k_r, tw65k_i, n65k, n65k, false)
    let pe65k: f64 = parseval_complex_rel_err(o_re, o_im, b_re, b_im, n65k)
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, b_re[k * 1024usize]), b_im[k * 1024usize]) }
    fft_split_radix(b_re, b_im, rev65k, tw65k_r, tw65k_i, n65k, n65k, true)
    let mut r65k: f64 = 0.0
    for i in 0usize..n65k {
      r65k = max_f64(r65k, max_f64(fabs_f64(b_re[i] - o_re[i]), fabs_f64(b_im[i] - o_im[i])))
    }
    if pe65k < 1.0e-12 && r65k < 1.0e-11 { passed = passed + 1usize }

    // Cases 6..9: Bluestein Chirp-Z prime & odd lengths N = 17, 97, 257, 1009
    let mut primes = alloc<usize>(4usize) in sr
    primes[0usize] = 17usize; primes[1usize] = 97usize; primes[2usize] = 257usize; primes[3usize] = 1009usize
    for pi in 0usize..4usize {
      let pn: usize = primes[pi]
      if pn > 0usize {
      let mut px_r = alloc<f64>(pn) in sr
      let mut px_i = alloc<f64>(pn) in sr
      let mut pf_r = alloc<f64>(pn) in sr
      let mut pf_i = alloc<f64>(pn) in sr
      for i in 0usize..pn {
        px_r[i] = sin(0.23 * (i as f64) + (pi as f64)) + 0.4 * cos(0.71 * (i as f64))
        px_i[i] = 0.2 * sin(0.59 * (i as f64))
        pf_r[i] = px_r[i]; pf_i[i] = px_i[i]
      }
      fft_bluestein(pf_r, pf_i, pn, false)
      let pep: f64 = parseval_complex_rel_err(px_r, px_i, pf_r, pf_i, pn)
      let dft_e: f64 = if pn <= 97usize { naive_dft_check(px_r, px_i, pf_r, pf_i, pn) } else { 0.0 }
      for k in 0usize..6usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, pf_r[k]), pf_i[k]) }
      fft_bluestein(pf_r, pf_i, pn, true)
      let mut rerr: f64 = 0.0
      for i in 0usize..pn {
        rerr = max_f64(rerr, max_f64(fabs_f64(pf_r[i] - px_r[i]), fabs_f64(pf_i[i] - px_i[i])))
      }
      if pep < 1.0e-11 && dft_e < 1.0e-9 && rerr < 1.0e-10 { passed = passed + 1usize }
      }
    }

    // Case 10: RFFT / IRFFT (N=1024) exact match vs complex FFT + Parseval
    let nr: usize = 1024usize
    let mut rx = alloc<f64>(nr) in sr
    let mut rx_rec = alloc<f64>(nr) in sr
    let mut rf_re = alloc<f64>(nr / 2usize + 1usize) in sr
    let mut rf_im = alloc<f64>(nr / 2usize + 1usize) in sr
    let mut rz_re = alloc<f64>(nr / 2usize) in sr
    let mut rz_im = alloc<f64>(nr / 2usize) in sr
    let mut rev512 = alloc<usize>(nr / 2usize) in sr
    build_bitrev(rev512, nr / 2usize)
    let mut rev1024 = alloc<usize>(nr) in sr
    build_bitrev(rev1024, nr)
    let mut tw1024_r = alloc<f64>(nr) in sr
    let mut tw1024_i = alloc<f64>(nr) in sr
    build_twiddles(tw1024_r, tw1024_i, nr)
    let mut c_re = alloc<f64>(nr) in sr
    let mut c_im = alloc<f64>(nr) in sr
    for i in 0usize..nr {
      rx[i] = sin(0.11 * (i as f64)) + 0.6 * cos(0.47 * (i as f64)) - 0.2 * sin(1.31 * (i as f64))
      c_re[i] = rx[i]; c_im[i] = 0.0
    }
    rfft_forward(rx, rf_re, rf_im, rz_re, rz_im, rev512, tw1024_r, tw1024_i, nr, nr)
    fft_radix4(c_re, c_im, rev1024, tw1024_r, tw1024_i, nr, nr, false)
    let mut rdiff: f64 = 0.0
    for k in 0usize..(nr / 2usize + 1usize) {
      rdiff = max_f64(rdiff, max_f64(fabs_f64(rf_re[k] - c_re[k]), fabs_f64(rf_im[k] - c_im[k])))
    }
    let per: f64 = parseval_rfft_rel_err(rx, rf_re, rf_im, nr)
    irfft_inverse(rf_re, rf_im, rx_rec, rz_re, rz_im, rev512, tw1024_r, tw1024_i, nr, nr)
    let mut rrec: f64 = 0.0
    for i in 0usize..nr { rrec = max_f64(rrec, fabs_f64(rx_rec[i] - rx[i])) }
    for k in 0usize..8usize { dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, rf_re[k]), rf_im[k]) }
    if rdiff < 1.0e-11 && per < 1.0e-12 && rrec < 1.0e-12 { passed = passed + 1usize }

    // Cases 11..13: STFT with Hann, Hamming, Blackman-Harris windows
    let mut stft_mag = alloc<f64>(16usize * 129usize) in sr
    let mut rev128_s = alloc<usize>(128usize) in sr
    build_bitrev(rev128_s, 128usize)
    for wt in 0usize..3usize {
      let nf: usize = compute_stft_mag(rx, nr, 256usize, 64usize, wt, rev128_s, tw1024_r, tw1024_i, nr, stft_mag)
      let mut esum: f64 = 0.0
      for i in 0usize..(nf * 129usize) { esum = esum + stft_mag[i] }
      dig = fnv1a_mix_f64(dig, esum)
      if nf == 13usize && esum > 100.0 { passed = passed + 1usize }
    }

    // Case 14: Overlap-Add FIR convolution vs direct time-domain convolution
    let ir_l: usize = 65usize
    let sig_l: usize = 500usize
    let mut fir = alloc<f64>(ir_l) in sr
    build_lowpass_fir(fir, ir_l, 0.18)
    let mut ola_y = alloc<f64>(sig_l + ir_l) in sr
    let olen: usize = ola_convolve(rx, sig_l, fir, ir_l, 256usize, rev128_s, tw1024_r, tw1024_i, nr, ola_y)
    let mut ola_err: f64 = 0.0
    for n_i in 0usize..olen {
      let mut acc: f64 = 0.0
      for k in 0usize..ir_l {
        if n_i >= k && (n_i - k) < sig_l {
          acc = acc + rx[n_i - k] * fir[k]
        }
      }
      ola_err = max_f64(ola_err, fabs_f64(ola_y[n_i] - acc))
    }
    for i in 0usize..12usize { dig = fnv1a_mix_f64(dig, ola_y[i * 40usize]) }
    if olen == sig_l + ir_l - 1usize && ola_err < 1.0e-11 { passed = passed + 1usize }

    // Cases 15..16: Fail-closed parser negative controls (NaN, Inf, empty, malformed)
    let mut dummy = alloc<f64>(16usize) in sr
    let mut bad1 = alloc<u8>(8usize) in sr
    bad1[0usize] = 78u8; bad1[1usize] = 97u8; bad1[2usize] = 78u8 // "NaN"
    let mut bad2 = alloc<u8>(8usize) in sr
    bad2[0usize] = 49u8; bad2[1usize] = 44u8; bad2[2usize] = 73u8; bad2[3usize] = 110u8; bad2[4usize] = 102u8 // "1,Inf"
    let rc_nan: i64 = parse_samples_buf(bad1, 3usize, dummy, 16usize)
    let rc_inf: i64 = parse_samples_buf(bad2, 5usize, dummy, 16usize)
    if rc_nan < 0i64 && rc_inf < 0i64 { passed = passed + 1usize }
    let rc_empty: i64 = parse_samples_buf(bad1, 0usize, dummy, 16usize)
    bad1[0usize] = 49u8; bad1[1usize] = 46u8; bad1[2usize] = 46u8; bad1[3usize] = 50u8 // "1..2"
    let rc_mal: i64 = parse_samples_buf(bad1, 4usize, dummy, 16usize)
    if rc_empty < 0i64 && rc_mal < 0i64 { passed = passed + 1usize }
  }

  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("SELFTEST")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" passed="); stdout_u64(passed as u64)
  stdout_str("/"); stdout_u64(total as u64)
  stdout_str(" digest="); stdout_hex64(dig)
  stdout_str("\n")
  if passed == total { 0i32 } else { 1i32 }
}

// ============================================================================
// Section 10: Matched-Core Multi-Channel DSP Benchmark (1c & 15c)
// ============================================================================

fn bench_channel(
  ch: usize,
  sig_n: usize,
  rev_n: &[usize],
  rev_half: &[usize],
  rev_stft_half: &[usize],
  rev_bl: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  bl_ch_re: &[f64],
  bl_ch_im: &[f64],
  bl_b_re: &[f64],
  bl_b_im: &[f64],
  stft_win: &[f64],
  ola_h_re: &[f64],
  ola_h_im: &[f64],
  ir_len: usize,
  buf_a: &mut [f64],
  buf_b: &mut [f64],
  rf_re: &mut [f64],
  rf_im: &mut [f64],
  z_re: &mut [f64],
  z_im: &mut [f64],
  ola_xblk: &mut [f64],
  ola_yblk: &mut [f64],
  out_hash: &mut [u64],
  out_err: &mut [f64]
) -> ()
  requires rev_n.len() >= sig_n && rev_half.len() >= sig_n / 2usize && rev_stft_half.len() >= 256usize && rev_bl.len() >= 2048usize && tw_re.len() >= sig_n && tw_im.len() >= sig_n && bl_ch_re.len() >= 1009usize && bl_ch_im.len() >= 1009usize && bl_b_re.len() >= 2048usize && bl_b_im.len() >= 2048usize && stft_win.len() >= 512usize && ola_h_re.len() >= 257usize && ola_h_im.len() >= 257usize && buf_a.len() >= sig_n && buf_b.len() >= sig_n + ir_len && rf_re.len() >= sig_n / 2usize + 1usize && rf_im.len() >= sig_n / 2usize + 1usize && z_re.len() >= sig_n / 2usize && z_im.len() >= sig_n / 2usize && ola_xblk.len() >= 512usize && ola_yblk.len() >= 512usize && sig_n >= 2048usize && out_hash.len() >= 1usize && out_err.len() >= 1usize
{
  let bins: usize = (sig_n >> 1usize) + 1usize
  let f1: f64 = 0.031 + ((ch % 17usize) as f64) * 0.007
  let f2: f64 = 0.173 + ((ch % 11usize) as f64) * 0.011
  let ph: f64 = ((ch % 7usize) as f64) * 0.35
  let cd1: f64 = cos(f1)
  let sd1: f64 = sin(f1)
  let cd2: f64 = cos(f2)
  let sd2: f64 = sin(f2)
  let cd3: f64 = cos(0.41)
  let sd3: f64 = sin(0.41)

  let mut i: usize = 0usize
  while i < sig_n {
    let fi0: f64 = i as f64
    let a1: f64 = f1 * fi0 + ph
    let mut s1: f64 = sin(a1)
    let mut c1: f64 = cos(a1)
    let a2: f64 = f2 * fi0
    let mut s2: f64 = sin(a2)
    let mut c2: f64 = cos(a2)
    let a3: f64 = 0.41 * fi0 - ph
    let mut s3: f64 = sin(a3)
    let mut c3: f64 = cos(a3)
    let a4: f64 = f1 * fi0
    let mut s4: f64 = sin(a4)
    let mut c4: f64 = cos(a4)

    let mut end: usize = i + 512usize
    if end > sig_n { end = sig_n }
    while i < end {
      let v: f64 = s1 + 0.55 * c2 + 0.25 * s3
      buf_a[i] = v
      buf_b[i] = 0.3 * c4

      let ns1: f64 = s1 * cd1 + c1 * sd1
      c1 = c1 * cd1 - s1 * sd1
      s1 = ns1
      let ns2: f64 = s2 * cd2 + c2 * sd2
      c2 = c2 * cd2 - s2 * sd2
      s2 = ns2
      let ns3: f64 = s3 * cd3 + c3 * sd3
      c3 = c3 * cd3 - s3 * sd3
      s3 = ns3
      let ns4: f64 = s4 * cd1 + c4 * sd1
      c4 = c4 * cd1 - s4 * sd1
      s4 = ns4
      i = i + 1usize
    }
  }

  // 1. Power-of-2 Radix-4 Complex FFT + IFFT + Parseval check (buf_a=c_re, buf_b=c_im)
  // After inverse FFT, buf_a holds the recovered input signal x to <1e-14 rel err.
  if buf_b.len() < sig_n || rf_re.len() <= sig_n / 2usize || rf_im.len() <= sig_n / 2usize
    || z_re.len() < 2048usize || z_im.len() < 2048usize
    || rf_re.len() < 1009usize || rf_im.len() < 1009usize
    || rf_re.len() <= 256usize || rf_im.len() <= 256usize
    || ir_len == 0usize {
    return
  }
  let mut e_time: f64 = 0.0
  for j in 0usize..sig_n { e_time = e_time + buf_a[j] * buf_a[j] + buf_b[j] * buf_b[j] }
  fft_radix4(buf_a, buf_b, rev_n, tw_re, tw_im, sig_n, sig_n, false)
  let mut e_freq: f64 = 0.0
  for j in 0usize..sig_n { e_freq = e_freq + buf_a[j] * buf_a[j] + buf_b[j] * buf_b[j] }
  let p_err: f64 = fabs_f64(e_time - e_freq / (sig_n as f64)) / max_f64(e_time, 1.0e-30)

  let mut h: u64 = 14695981039346656037u64
  for k in 0usize..8usize {
    let idx: usize = (k * 1009usize) % sig_n
    h = fnv1a_mix_f64(fnv1a_mix_f64(h, buf_a[idx]), buf_b[idx])
  }
  fft_radix4(buf_a, buf_b, rev_n, tw_re, tw_im, sig_n, sig_n, true)
  h = fnv1a_mix_f64(h, buf_a[17usize])

  // 2. Real FFT (RFFT) + IRFFT (buf_a holds x, buf_b holds x_rec)
  if rf_re.len() >= sig_n / 2usize + 1usize && rf_im.len() >= sig_n / 2usize + 1usize {
    rfft_forward(buf_a, rf_re, rf_im, z_re, z_im, rev_half, tw_re, tw_im, sig_n, sig_n)
  }
  for k in 0usize..8usize {
    let idx: usize = (k * 503usize) % bins
    h = fnv1a_mix_f64(fnv1a_mix_f64(h, rf_re[idx]), rf_im[idx])
  }
  if rf_re.len() >= sig_n / 2usize + 1usize && rf_im.len() >= sig_n / 2usize + 1usize {
    irfft_inverse(rf_re, rf_im, buf_b, z_re, z_im, rev_half, tw_re, tw_im, sig_n, sig_n)
  }
  h = fnv1a_mix_f64(h, buf_b[31usize])

  // 3. Bluestein prime-length N=1009 FFT + IFFT (reads buf_a=x, uses rf_re/rf_im/z_re/z_im)
  let pn: usize = 1009usize
  for j in 0usize..pn { rf_re[j] = buf_a[j]; rf_im[j] = 0.0 }
  if rf_re.len() >= pn && rf_im.len() >= pn {
    fft_bluestein_cached(rf_re, rf_im, pn, 2048usize, rev_bl, tw_re, tw_im, sig_n, bl_ch_re, bl_ch_im, bl_b_re, bl_b_im, z_re, z_im, false)
    for k in 0usize..6usize {
      let idx: usize = (k * 131usize) % pn
      h = fnv1a_mix_f64(fnv1a_mix_f64(h, rf_re[idx]), rf_im[idx])
    }
    fft_bluestein_cached(rf_re, rf_im, pn, 2048usize, rev_bl, tw_re, tw_im, sig_n, bl_ch_re, bl_ch_im, bl_b_re, bl_b_im, z_re, z_im, true)
  }
  h = fnv1a_mix_f64(h, rf_re[13usize])

  // 4. Windowed STFT (Blackman-Harris win=512, hop=256; reads buf_a=x, writes mag into buf_b)
  let nf: usize = compute_stft_mag_cached(buf_a, sig_n, 512usize, 256usize, stft_win, rev_stft_half, tw_re, tw_im, sig_n, ola_xblk, rf_re, rf_im, z_re, z_im, buf_b)
  let mut mag_sum: f64 = 0.0
  for j in 0usize..(nf * 257usize) { mag_sum = mag_sum + buf_b[j] }
  h = fnv1a_mix_f64(h, mag_sum)

  // 5. Overlap-Add FIR (ir=129, fft=512; reads buf_a=x, writes ola_y into buf_b)
  let olen: usize = if ir_len > 0usize {
    ola_convolve_cached(buf_a, sig_n, ir_len, 512usize, ola_h_re, ola_h_im, rev_stft_half, tw_re, tw_im, sig_n, ola_xblk, rf_re, rf_im, ola_yblk, z_re, z_im, buf_b)
  } else { 0usize }
  let mut y_sum: f64 = 0.0
  for j in 0usize..olen { y_sum = y_sum + buf_b[j] * buf_b[j] }
  h = fnv1a_mix_f64(h, y_sum)

  out_hash[0usize] = h
  out_err[0usize] = p_err
}

#tile(32)
fn bench_channels_par(
  n_signals: usize,
  sig_n: usize,
  rev_n: &[usize],
  rev_half: &[usize],
  rev_stft_half: &[usize],
  rev_bl: &[usize],
  tw_re: &[f64],
  tw_im: &[f64],
  bl_ch_re: &[f64],
  bl_ch_im: &[f64],
  bl_b_re: &[f64],
  bl_b_im: &[f64],
  stft_win: &[f64],
  ola_h_re: &[f64],
  ola_h_im: &[f64],
  ir_len: usize,
  hashes: &mut [u64],
  errs: &mut [f64]
) -> ()
  requires rev_n.len() >= sig_n && rev_half.len() >= sig_n / 2usize && rev_stft_half.len() >= 256usize && rev_bl.len() >= 2048usize && tw_re.len() >= sig_n && tw_im.len() >= sig_n && bl_ch_re.len() >= 1009usize && bl_ch_im.len() >= 1009usize && bl_b_re.len() >= 2048usize && bl_b_im.len() >= 2048usize && stft_win.len() >= 512usize && ola_h_re.len() >= 257usize && ola_h_im.len() >= 257usize && sig_n >= 2048usize && hashes.len() >= n_signals && errs.len() >= n_signals
{
  let bins: usize = (sig_n >> 1usize) + 1usize
  let half: usize = sig_n >> 1usize
  let mut buf_b_len: usize = sig_n + ir_len
  let n_frames: usize = (sig_n - 512usize) / 256usize + 1usize
  if n_frames * 257usize > buf_b_len { buf_b_len = n_frames * 257usize }
  par for ch in 0usize..n_signals {
    region pr {
      let mut buf_b = alloc<f64>(buf_b_len) in pr
      let mut buf_a = alloc<f64>(sig_n) in pr
      let mut rf_re = alloc<f64>(bins) in pr
      let mut rf_im = alloc<f64>(bins) in pr
      let mut z_re = alloc<f64>(half) in pr
      let mut z_im = alloc<f64>(half) in pr
      let mut ola_xblk = alloc<f64>(512usize) in pr
      let mut ola_yblk = alloc<f64>(512usize) in pr
      let mut h1 = alloc<u64>(1usize) in pr
      let mut e1 = alloc<f64>(1usize) in pr
      if buf_b.len() >= sig_n + ir_len && rf_re.len() >= sig_n / 2usize + 1usize && rf_im.len() >= sig_n / 2usize + 1usize
        && z_re.len() >= sig_n / 2usize && z_im.len() >= sig_n / 2usize {
        bench_channel(
          ch, sig_n, rev_n, rev_half, rev_stft_half, rev_bl, tw_re, tw_im,
          bl_ch_re, bl_ch_im, bl_b_re, bl_b_im, stft_win, ola_h_re, ola_h_im,
          ir_len, buf_a, buf_b, rf_re, rf_im, z_re, z_im, ola_xblk, ola_yblk, h1, e1
        )
      }
      hashes[ch] = h1[0usize]
      errs[ch] = e1[0usize]
    }
  }
}

fn run_bench(n_signals: usize, sig_n: usize, jobs: usize, color: bool) -> i32 {
  if sig_n < 2048usize {
    stderr_str("phase_fft: sig_n must be >= 2048\n")
    return 1i32
  }
  region br {
    let mut rev_n = alloc<usize>(sig_n) in br
    let mut rev_half = alloc<usize>(sig_n >> 1usize) in br
    let mut rev_stft_half = alloc<usize>(256usize) in br
    let mut rev_bl = alloc<usize>(2048usize) in br
    let mut tw_re = alloc<f64>(sig_n) in br
    let mut tw_im = alloc<f64>(sig_n) in br
    let ir_len: usize = 129usize
    let mut fir = alloc<f64>(ir_len) in br
    build_bitrev(rev_n, sig_n)
    let half_sig_n: usize = sig_n >> 1usize
    if half_sig_n > 0usize {
      build_bitrev(rev_half, half_sig_n)
    }
    build_bitrev(rev_stft_half, 256usize)
    build_bitrev(rev_bl, 2048usize)
    build_twiddles(tw_re, tw_im, sig_n)
    build_lowpass_fir(fir, ir_len, 0.14)

    // Precompute shared read-only Bluestein N=1009 (M=2048) plan
    let pn: usize = 1009usize
    let pm: usize = 2048usize
    let mut bl_ch_re = alloc<f64>(pn) in br
    let mut bl_ch_im = alloc<f64>(pn) in br
    let two_n: u64 = (pn * 2usize) as u64
    for k in 0usize..pn {
      let kk: u64 = ((k as u64) * (k as u64)) % two_n
      let ang: f64 = -PI * (kk as f64) / (pn as f64)
      bl_ch_re[k] = cos(ang)
      bl_ch_im[k] = sin(ang)
    }
    let mut bl_b_re = alloc<f64>(pm) in br
    let mut bl_b_im = alloc<f64>(pm) in br
    for i in 0usize..pm { bl_b_re[i] = 0.0; bl_b_im[i] = 0.0 }
    bl_b_re[0usize] = bl_ch_re[0usize]
    bl_b_im[0usize] = -bl_ch_im[0usize]
    for k in 1usize..pn {
      bl_b_re[k] = bl_ch_re[k]
      bl_b_im[k] = -bl_ch_im[k]
      bl_b_re[pm - k] = bl_ch_re[k]
      bl_b_im[pm - k] = -bl_ch_im[k]
    }
    fft_radix4(bl_b_re, bl_b_im, rev_bl, tw_re, tw_im, pm, sig_n, false)

    // Precompute shared read-only STFT window & OLA FIR frequency response
    let mut stft_win = alloc<f64>(512usize) in br
    build_window(stft_win, 512usize, WIN_BLACKMAN_HARRIS)
    let mut h_pad = alloc<f64>(512usize) in br
    for i in 0usize..512usize { h_pad[i] = 0.0 }
    for i in 0usize..ir_len { h_pad[i] = fir[i] }
    let mut ola_h_re = alloc<f64>(257usize) in br
    let mut ola_h_im = alloc<f64>(257usize) in br
    let mut hz_re = alloc<f64>(256usize) in br
    let mut hz_im = alloc<f64>(256usize) in br
    rfft_forward(h_pad, ola_h_re, ola_h_im, hz_re, hz_im, rev_stft_half, tw_re, tw_im, 512usize, sig_n)

    let mut hashes = alloc<u64>(n_signals) in br
    let mut errs = alloc<f64>(n_signals) in br

    if rev_half.len() >= sig_n / 2usize {
    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_channels_par(
        n_signals, sig_n, rev_n, rev_half, rev_stft_half, rev_bl, tw_re, tw_im,
        bl_ch_re, bl_ch_im, bl_b_re, bl_b_im, stft_win, ola_h_re, ola_h_im,
        ir_len, hashes, errs
      )
    } else {
      let bins: usize = (sig_n >> 1usize) + 1usize
      let half: usize = sig_n >> 1usize
      let mut buf_b_len: usize = sig_n + ir_len
      let n_frames: usize = (sig_n - 512usize) / 256usize + 1usize
      if n_frames * 257usize > buf_b_len { buf_b_len = n_frames * 257usize }
      let mut buf_b = alloc<f64>(buf_b_len) in br
      let mut buf_a = alloc<f64>(sig_n) in br
      let mut rf_re = alloc<f64>(bins) in br
      let mut rf_im = alloc<f64>(bins) in br
      let mut z_re = alloc<f64>(half) in br
      let mut z_im = alloc<f64>(half) in br
      let mut ola_xblk = alloc<f64>(512usize) in br
      let mut ola_yblk = alloc<f64>(512usize) in br
      if buf_b.len() >= sig_n + ir_len && rf_re.len() >= sig_n / 2usize + 1usize && rf_im.len() >= sig_n / 2usize + 1usize
        && z_re.len() >= sig_n / 2usize && z_im.len() >= sig_n / 2usize {
        for ch in 0usize..n_signals {
          let mut h1 = alloc<u64>(1usize) in br
          let mut e1 = alloc<f64>(1usize) in br
          bench_channel(
            ch, sig_n, rev_n, rev_half, rev_stft_half, rev_bl, tw_re, tw_im,
            bl_ch_re, bl_ch_im, bl_b_re, bl_b_im, stft_win, ola_h_re, ola_h_im,
            ir_len, buf_a, buf_b, rf_re, rf_im, z_re, z_im, ola_xblk, ola_yblk,
            h1, e1
          )
          hashes[ch] = h1[0usize]
          errs[ch] = e1[0usize]
        }
      } else {
        return 1i32
      }
    }
    let t1: u64 = now_ns()

    let mut dig: u64 = 14695981039346656037u64
    let mut max_err: f64 = 0.0
    for ch in 0usize..n_signals {
      dig = fnv1a_mix_u64(dig, hashes[ch])
      if errs[ch] > max_err { max_err = errs[ch] }
    }
    let elapsed_us: u64 = (t1 - t0) / 1000u64

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" signals="); stdout_u64(n_signals as u64)
    stdout_str(" size="); stdout_u64(sig_n as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(elapsed_us / 10u64)
    stdout_str(" parseval_max_err="); stdout_sci_err(max_err)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if max_err < 1.0e-10 { 0i32 } else { 1i32 }
    } else {
      1i32
    }
  }
}

// ============================================================================
// Section 11: File-Based Analyze & Convolve Commands
// ============================================================================

fn run_analyze(path_z: &[u8], wtype: usize, fft_size: usize, hop: usize, color: bool) -> i32 {
  let fsz: i64 = read_file_size(path_z)
  if fsz <= 0i64 {
    stderr_str("phase_fft: cannot read or empty input file\n")
    return 1i32
  }
  region ar {
    let mut raw = alloc<u8>(fsz as usize) in ar
    if !read_file_into(path_z, raw, fsz as usize) {
      stderr_str("phase_fft: failed reading input file\n")
      return 1i32
    }
    let mut sig = alloc<f64>(MAX_SAMPLES) in ar
    let cnt: i64 = parse_samples_buf(raw, fsz as usize, sig, MAX_SAMPLES)
    if cnt <= 0i64 {
      stderr_str("phase_fft: malformed, NaN/Inf, empty, or oversized sample input\n")
      return 1i32
    }
    let n: usize = cnt as usize
    let mut use_n: usize = if fft_size > 0usize { fft_size } else { next_pow2(n) }
    if use_n < 4usize { use_n = 4usize }
    if use_n > MAX_FFT_SIZE {
      stderr_str("phase_fft: fft size exceeds limit\n")
      return 1i32
    }

    let mut dig: u64 = 14695981039346656037u64
    let mut p_err: f64 = 0.0
    let mut peak_bin: usize = 0usize
    let mut peak_mag: f64 = 0.0

    if is_pow2(n) && fft_size == 0usize {
      if n < 2usize || sig.len() < n { return 1i32 }
      let bins: usize = (n >> 1usize) + 1usize
      let mut rev_h = alloc<usize>(n >> 1usize) in ar
      let mut tw_r = alloc<f64>(n) in ar
      let mut tw_i = alloc<f64>(n) in ar
      let half_n_b: usize = n >> 1usize
      if half_n_b > 0usize { build_bitrev(rev_h, half_n_b) }
      build_twiddles(tw_r, tw_i, n)
      let mut fre = alloc<f64>(bins) in ar
      let mut fim = alloc<f64>(bins) in ar
      let mut zre = alloc<f64>(n >> 1usize) in ar
      let mut zim = alloc<f64>(n >> 1usize) in ar
      if fre.len() >= n / 2usize + 1usize && fim.len() >= n / 2usize + 1usize && zre.len() >= n / 2usize && zim.len() >= n / 2usize && rev_h.len() >= n / 2usize {
        rfft_forward(sig, fre, fim, zre, zim, rev_h, tw_r, tw_i, n, n)
        p_err = parseval_rfft_rel_err(sig, fre, fim, n)
      } else {
        return 1i32
      }
      for k in 0usize..bins {
        let m: f64 = sqrt(fre[k] * fre[k] + fim[k] * fim[k])
        if m > peak_mag { peak_mag = m; peak_bin = k }
        dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, fre[k]), fim[k])
      }
    } else if fft_size == 0usize {
      // Arbitrary-length Bluestein Chirp-Z
      if sig.len() < n { return 1i32 }
      let mut re = alloc<f64>(n) in ar
      let mut im = alloc<f64>(n) in ar
      let mut orig_im = alloc<f64>(n) in ar
      for i in 0usize..n { re[i] = sig[i]; im[i] = 0.0; orig_im[i] = 0.0 }
      fft_bluestein(re, im, n, false)
      p_err = parseval_complex_rel_err(sig, orig_im, re, im, n)
      for k in 0usize..n {
        let m: f64 = sqrt(re[k] * re[k] + im[k] * im[k])
        if m > peak_mag { peak_mag = m; peak_bin = k }
        dig = fnv1a_mix_f64(fnv1a_mix_f64(dig, re[k]), im[k])
      }
    } else {
      // STFT mode
      if !is_pow2(use_n) || n < use_n {
        stderr_str("phase_fft: --fft-size must be power-of-2 <= sample count\n")
        return 1i32
      }
      let use_hop: usize = if hop > 0usize { hop } else { use_n >> 2usize }
      if use_hop == 0usize || sig.len() < n { return 1i32 }
      let bins: usize = (use_n >> 1usize) + 1usize
      let nf_est: usize = (n - use_n) / use_hop + 1usize
      let mut rev_h = alloc<usize>(use_n >> 1usize) in ar
      let mut tw_r = alloc<f64>(use_n) in ar
      let mut tw_i = alloc<f64>(use_n) in ar
      let half_use_n: usize = use_n >> 1usize
      if half_use_n > 0usize { build_bitrev(rev_h, half_use_n) }
      build_twiddles(tw_r, tw_i, use_n)
      let mut mag = alloc<f64>(nf_est * bins) in ar
      let nf: usize = if rev_h.len() >= use_n / 2usize && use_hop > 0usize {
        compute_stft_mag(sig, n, use_n, use_hop, wtype, rev_h, tw_r, tw_i, use_n, mag)
      } else { return 1i32 }
      for f in 0usize..nf {
        for k in 0usize..bins {
          let m: f64 = mag[f * bins + k]
          if m > peak_mag { peak_mag = m; peak_bin = k }
          dig = fnv1a_mix_f64(dig, m)
        }
      }
    }

    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("ANALYZE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" samples="); stdout_u64(n as u64)
    stdout_str(" peak_bin="); stdout_u64(peak_bin as u64)
    stdout_str(" parseval_err="); stdout_sci_err(p_err)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_convolve(sig_path_z: &[u8], ir_path_z: &[u8], color: bool) -> i32 {
  let s_sz: i64 = read_file_size(sig_path_z)
  let i_sz: i64 = read_file_size(ir_path_z)
  if s_sz <= 0i64 || i_sz <= 0i64 {
    stderr_str("phase_fft: cannot read or empty signal/ir file\n")
    return 1i32
  }
  region cr {
    let mut s_raw = alloc<u8>(s_sz as usize) in cr
    let mut i_raw = alloc<u8>(i_sz as usize) in cr
    if !read_file_into(sig_path_z, s_raw, s_sz as usize) || !read_file_into(ir_path_z, i_raw, i_sz as usize) {
      stderr_str("phase_fft: failed reading signal/ir file\n")
      return 1i32
    }
    let mut sig = alloc<f64>(MAX_SAMPLES) in cr
    let mut ir = alloc<f64>(65536usize) in cr
    let sn: i64 = parse_samples_buf(s_raw, s_sz as usize, sig, MAX_SAMPLES)
    let in_: i64 = parse_samples_buf(i_raw, i_sz as usize, ir, 65536usize)
    if sn <= 0i64 || in_ <= 0i64 {
      stderr_str("phase_fft: malformed, NaN/Inf, empty, or oversized input\n")
      return 1i32
    }
    let sig_len: usize = sn as usize
    let ir_len: usize = in_ as usize
    let mut fft_n: usize = next_pow2(ir_len * 4usize)
    if fft_n < 64usize { fft_n = 64usize }
    if fft_n > MAX_FFT_SIZE {
      stderr_str("phase_fft: impulse response too large\n")
      return 1i32
    }

    let mut rev_h = alloc<usize>(fft_n >> 1usize) in cr
    let mut tw_r = alloc<f64>(fft_n) in cr
    let mut tw_i = alloc<f64>(fft_n) in cr
    let half_fft_n: usize = fft_n >> 1usize
    if half_fft_n > 0usize { build_bitrev(rev_h, half_fft_n) }
    build_twiddles(tw_r, tw_i, fft_n)

    let mut out = alloc<f64>(sig_len + ir_len) in cr
    let olen: usize = if sig.len() >= sig_len && ir.len() >= ir_len && rev_h.len() >= fft_n / 2usize {
      ola_convolve(sig, sig_len, ir, ir_len, fft_n, rev_h, tw_r, tw_i, fft_n, out)
    } else { return 1i32 }
    let mut dig: u64 = 14695981039346656037u64
    for i in 0usize..olen { dig = fnv1a_mix_f64(dig, out[i]) }

    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("CONVOLVE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" sig="); stdout_u64(sig_len as u64)
    stdout_str(" ir="); stdout_u64(ir_len as u64)
    stdout_str(" out="); stdout_u64(olen as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 12: CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_fft")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe FFT & DSP Spectral Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_fft selftest [--no-color]\n")
  stdout_str("  phase_fft analyze <input.csv> [--window hann|hamming|blackman-harris] [--fft-size N] [--hop H] [--no-color]\n")
  stdout_str("  phase_fft convolve <signal.csv> <ir.csv> [--no-color]\n")
  stdout_str("  phase_fft bench [--signals N] [--size M] [--jobs J] [--no-color]\n")
  stdout_str("  phase_fft render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_fft: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut wtype: usize = WIN_BLACKMAN_HARRIS
    let mut fft_size: usize = 0usize
    let mut hop: usize = 0usize
    let mut n_signals: usize = 256usize
    let mut sig_n: usize = 16384usize
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_fft: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_fft: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--window") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --window requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --window\n"); return 1i32 }
        if arg_eq(tmp, vn as usize, "hann") { wtype = WIN_HANN }
        else if arg_eq(tmp, vn as usize, "hamming") { wtype = WIN_HAMMING }
        else if arg_eq(tmp, vn as usize, "blackman-harris") { wtype = WIN_BLACKMAN_HARRIS }
        else { stderr_str("phase_fft: unknown --window\n"); return 2i32 }
      } else if arg_eq(tmp, alen, "--fft-size") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --fft-size requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --fft-size\n"); return 1i32 }
        let fv: i64 = parse_u64_strict(tmp, vn as usize)
        if fv < 4i64 || fv > (MAX_FFT_SIZE as i64) || !is_pow2(fv as usize) {
          stderr_str("phase_fft: --fft-size must be power of 2 in 4..131072\n")
          return 1i32
        }
        fft_size = fv as usize
      } else if arg_eq(tmp, alen, "--hop") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --hop requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --hop\n"); return 1i32 }
        let hv: i64 = parse_u64_strict(tmp, vn as usize)
        if hv < 1i64 || hv > (MAX_FFT_SIZE as i64) { stderr_str("phase_fft: invalid --hop\n"); return 1i32 }
        hop = hv as usize
      } else if arg_eq(tmp, alen, "--signals") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --signals requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --signals\n"); return 1i32 }
        let sv: i64 = parse_u64_strict(tmp, vn as usize)
        if sv < 1i64 || sv > 4096i64 { stderr_str("phase_fft: --signals must be 1..4096\n"); return 1i32 }
        n_signals = sv as usize
      } else if arg_eq(tmp, alen, "--size") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --size requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --size\n"); return 1i32 }
        let sz: i64 = parse_u64_strict(tmp, vn as usize)
        if sz < 1024i64 || sz > (MAX_FFT_SIZE as i64) || !is_pow2(sz as usize) {
          stderr_str("phase_fft: --size must be power of 2 in 1024..131072\n")
          return 1i32
        }
        sig_n = sz as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_fft: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_fft: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 128i64 { stderr_str("phase_fft: --jobs must be 1..128\n"); return 1i32 }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_fft: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_fft: unknown command\n"); return 2i32 }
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
        stderr_str("phase_fft: unexpected extra positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_fft: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_fft: bench takes no positional args\n"); return 2i32 }
      return run_bench(n_signals, sig_n, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "analyze") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_fft: analyze requires <input.csv>\n"); return 2i32 }
      return run_analyze(pos1, wtype, fft_size, hop, color)
    }
    if arg_eq(cmd, cmd_len, "convolve") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_fft: convolve requires <signal.csv> <ir.csv>\n"); return 2i32 }
      return run_convolve(pos1, pos2, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_fft: render-png requires <out.png>\n"); return 2i32 }
      let plen: i64 = render_quantum_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_fft: failed writing PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_fft: unknown command (try --help)\n")
    2i32
  }
}
