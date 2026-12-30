// phase_wavelet.ph - Pure-Phase Memory-Safe 2D Wavelet Image Codec
// (Le Gall 5/3 Lossless Integer Lifting + CDF 9/7 Lossy Floating Lifting +
//  Progressive Bitplane/Block-Zero-Tree Entropy Coder + 1600x900 Phase Quantum PNG)
//
// Zero external image/compression libraries, 100% safe Phase, pure ASCII source.
// Implements:
//   - Strict 32-byte PWV1 container with IEEE CRC-32 header & payload checksums
//   - ITU-T T.800 RCT (reversible) & ICT (irreversible) 4-channel RGBA color transforms
//   - Multi-level 2D separable Le Gall 5/3 integer lifting (symmetric boundary extension)
//   - Multi-level 2D separable CDF 9/7 floating lifting (symmetric boundary extension)
//     with subband-weighted dead-zone scalar quantization & exact PSNR (dB) / SSIM
//   - Progressive coarse-to-fine 4x4 block-zero-tree + bitplane significance/refinement coder
//   - Pure-Phase RGBA8 DEFLATE PNG encoder + 1600x900 Phase Quantum dashboard
//   - Fail-closed exit codes: rc=0 ok, rc=1 codec/IO error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const MAX_DIM: usize = 8192usize
const MAX_PIXELS: usize = 16777216usize
const MAX_FILE_BYTES: usize = 67108864usize
const MAX_LEVELS: usize = 6usize
const HDR_SIZE: usize = 32usize

const MODE_53: u8 = 0u8
const MODE_97: u8 = 1u8

// CDF 9/7 lifting constants (ITU-T T.800 Annex F.3.8.2)
const CDF_ALPHA: f64 = -1.586134342059924
const CDF_BETA: f64 = -0.052980118572961
const CDF_GAMMA: f64 = 0.882911075530934
const CDF_DELTA: f64 = 0.443506852043971
const CDF_K: f64 = 1.230174104914001
const CDF_INV_K: f64 = 0.8128930661159614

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
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Parsing, Formatting, Hash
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
  if len > data.len() { stderr_str("phase_wavelet: write length exceeds buffer\n"); return false }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let w: i64 = write_fd_range(fd, &data[off..len], rem)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_wavelet: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_wavelet: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_wavelet: invalid input path\n"); return false }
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
      while x > 0u64 && n < b.len() {
        b[n] = (48u64 + (x % 10u64)) as u8
        x = x / 10u64
        n = n + 1usize
      }
      let mut i: usize = 0usize
      while i < n / 2usize {
        let j: usize = n - 1usize - i
        if i < b.len() && j < b.len() {
          let t: u8 = b[i]
          b[i] = b[j]
          b[j] = t
        }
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

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn ends_with_str(buf: &[u8], len: usize, suf: str) -> bool {
  let slen: usize = suf.len()
  if len < slen { return false }
  let off: usize = len - slen
  for i in 0usize..slen {
    if buf[off + i] != str_byte(suf, i) { return false }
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

fn err_name(rc: i64) -> str {
  if rc == ERR_BAD_MAGIC { return "bad_magic" }
  if rc == ERR_BAD_HEADER { return "bad_header" }
  if rc == ERR_BAD_CRC { return "bad_checksum" }
  if rc == ERR_TRUNCATED { return "truncated" }
  if rc == ERR_TRAILING { return "trailing_bytes" }
  if rc == ERR_BAD_DIMS { return "bad_dims" }
  if rc == ERR_BAD_STREAM { return "bad_bitstream" }
  if rc == ERR_CAPACITY { return "capacity" }
  "error"
}

fn fnv1a_bytes(buf: &[u8], start: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  let end: usize = start + len
  if end > buf.len() { return 0u64 }
  for i in start..end {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  h
}

fn fnv1a_u32s(buf: &[u32], len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  if len > buf.len() { return 0u64 }
  for i in 0usize..len {
    let v: u32 = buf[i]
    h = wrapping_mul(h ^ ((v & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 24u32) & 255u32) as u64), 1099511628211u64)
  }
  h
}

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
  requires tbl.len() >= 256usize
{
  if end > buf.len() || start > end { return 0u32 }
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn store_le32(buf: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < buf.len() && p1 < buf.len() && p2 < buf.len() && p3 < buf.len() {
    buf[pos] = (v & 255u32) as u8
    buf[p1] = ((v >> 8u32) & 255u32) as u8
    buf[p2] = ((v >> 16u32) & 255u32) as u8
    buf[p3] = ((v >> 24u32) & 255u32) as u8
  }
}

fn load_le32(buf: &[u8], pos: usize) -> u32 {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < buf.len() && p1 < buf.len() && p2 < buf.len() && p3 < buf.len() {
    return (buf[pos] as u32) | ((buf[p1] as u32) << 8u32) | ((buf[p2] as u32) << 16u32) | ((buf[p3] as u32) << 24u32)
  }
  0u32
}

// Pure-Phase math helpers (no libm dependency, deterministic f64)
fn sqrt_f64(x: f64) -> f64 {
  if x <= 0.0 { return 0.0 }
  let mut g: f64 = if x > 1.0 { x * 0.5 } else { 1.0 }
  for _i in 0usize..24usize {
    g = 0.5 * (g + x / g)
  }
  g
}

fn ln_f64(x: f64) -> f64 {
  if x <= 0.0 { return -1000.0 }
  let mut m: f64 = x
  let mut e: i32 = 0i32
  while m >= 2.0 { m = m * 0.5; e = e + 1i32 }
  while m < 0.5 { m = m * 2.0; e = e - 1i32 }
  // Reduce further to [0.707, 1.414]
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

fn log10_f64(x: f64) -> f64 {
  ln_f64(x) * 0.4342944819032518
}

fn clamp_u8_i32(v: i32) -> u8 {
  if v <= 0i32 { return 0u8 }
  if v >= 255i32 { return 255u8 }
  v as u8
}

fn round_clamp_u8(v: f64) -> u8 {
  if v <= 0.0 { return 0u8 }
  if v >= 255.0 { return 255u8 }
  (v + 0.5) as u8
}

fn floor_div2(v: i32) -> i32 {
  v >> 1i32
}

fn floor_div4(v: i32) -> i32 {
  v >> 2i32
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

// ============================================================================
// Section 2: Le Gall 5/3 Lossless Integer 2D Lifting (BCE-Elided Row-Major)
// ============================================================================

fn lift53_row_fwd(row: &mut [i32], n: usize, s: &mut [i32], d: &mut [i32]) -> ()
  requires n <= row.len() && (n + 1usize) / 2usize <= s.len() && n / 2usize <= d.len()
{
  if n <= 1usize { return }
  let n_even: usize = (n + 1usize) / 2usize
  let n_odd: usize = n / 2usize
  if n_even == 0usize || n_odd == 0usize || n_even > s.len() || n_odd > d.len() || n_odd > n_even || n > row.len() || n_even + n_odd > row.len() { return }
  let ne_m1: usize = n_even - 1usize
  let no_m1: usize = n_odd - 1usize
  let n_m1: usize = n - 1usize

  let mut ri: usize = 0usize
  for i in 0usize..n_odd {
    let ri1: usize = ri + 1usize
    if i < s.len() && i < d.len() && ri < row.len() && ri1 < row.len() {
      s[i] = row[ri]
      d[i] = row[ri1]
    }
    ri = ri + 2usize
  }
  if n_even > n_odd && n_odd < s.len() && n_m1 < row.len() {
    s[n_odd] = row[n_m1]
  }

  // Predict: d[i] -= (s[i] + s[i+1]) >> 1
  if n_odd >= 2usize {
    let lim: usize = n_odd - 1usize
    for i in 0usize..lim {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() {
        d[i] = d[i] - floor_div2(s[i] + s[ip1])
      }
    }
  }
  let last_o: usize = no_m1
  let lo_p1: usize = last_o + 1usize
  let sr: i32 = if lo_p1 < n_even && lo_p1 < s.len() {
    s[lo_p1]
  } else if ne_m1 < s.len() {
    s[ne_m1]
  } else { 0i32 }
  if last_o < d.len() && last_o < s.len() {
    d[last_o] = d[last_o] - floor_div2(s[last_o] + sr)
  }

  // Update: s[i] += (d[i-1] + d[i] + 2) >> 2
  if s.len() >= 1usize && d.len() >= 1usize {
    s[0usize] = s[0usize] + floor_div4(d[0usize] + d[0usize] + 2i32)
  }
  if n_even >= 3usize {
    let lim_u: usize = ne_m1
    for i in 1usize..lim_u {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() {
        s[i] = s[i] + floor_div4(d[im1] + d[i] + 2i32)
      }
    }
  }
  if n_even >= 2usize {
    let last_e: usize = ne_m1
    let le_m1: usize = last_e - 1usize
    let dl: i32 = if le_m1 < d.len() { d[le_m1] } else { 0i32 }
    let dr: i32 = if last_e < n_odd && last_e < d.len() {
      d[last_e]
    } else if no_m1 < d.len() {
      d[no_m1]
    } else { 0i32 }
    if last_e < s.len() {
      s[last_e] = s[last_e] + floor_div4(dl + dr + 2i32)
    }
  }

  for i in 0usize..n_even {
    if i < row.len() && i < s.len() { row[i] = s[i] }
  }
  for i in 0usize..n_odd {
    let dst: usize = n_even + i
    if dst < row.len() && i < d.len() { row[dst] = d[i] }
  }
}

fn lift53_row_inv(row: &mut [i32], n: usize, s: &mut [i32], d: &mut [i32]) -> ()
  requires n <= row.len() && (n + 1usize) / 2usize <= s.len() && n / 2usize <= d.len()
{
  if n <= 1usize { return }
  let n_even: usize = (n + 1usize) / 2usize
  let n_odd: usize = n / 2usize
  if n_even == 0usize || n_odd == 0usize || n_even > s.len() || n_odd > d.len() || n_odd > n_even || n > row.len() || n_even + n_odd > row.len() { return }
  let ne_m1: usize = n_even - 1usize
  let no_m1: usize = n_odd - 1usize
  let n_m1: usize = n - 1usize

  for i in 0usize..n_even {
    if i < s.len() && i < row.len() { s[i] = row[i] }
  }
  for i in 0usize..n_odd {
    let src: usize = n_even + i
    if i < d.len() && src < row.len() { d[i] = row[src] }
  }

  // Undo Update
  if s.len() >= 1usize && d.len() >= 1usize {
    s[0usize] = s[0usize] - floor_div4(d[0usize] + d[0usize] + 2i32)
  }
  if n_even >= 3usize {
    let lim_u: usize = ne_m1
    for i in 1usize..lim_u {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() {
        s[i] = s[i] - floor_div4(d[im1] + d[i] + 2i32)
      }
    }
  }
  if n_even >= 2usize {
    let last_e: usize = ne_m1
    let le_m1: usize = last_e - 1usize
    let dl: i32 = if le_m1 < d.len() { d[le_m1] } else { 0i32 }
    let dr: i32 = if last_e < n_odd && last_e < d.len() {
      d[last_e]
    } else if no_m1 < d.len() {
      d[no_m1]
    } else { 0i32 }
    if last_e < s.len() {
      s[last_e] = s[last_e] - floor_div4(dl + dr + 2i32)
    }
  }

  // Undo Predict
  if n_odd >= 2usize {
    let lim: usize = no_m1
    for i in 0usize..lim {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() {
        d[i] = d[i] + floor_div2(s[i] + s[ip1])
      }
    }
  }
  let last_o: usize = no_m1
  let lo_p1: usize = last_o + 1usize
  let sr: i32 = if lo_p1 < n_even && lo_p1 < s.len() {
    s[lo_p1]
  } else if ne_m1 < s.len() {
    s[ne_m1]
  } else { 0i32 }
  if last_o < d.len() && last_o < s.len() {
    d[last_o] = d[last_o] + floor_div2(s[last_o] + sr)
  }

  let mut ri: usize = 0usize
  for i in 0usize..n_odd {
    let ri1: usize = ri + 1usize
    if i < s.len() && i < d.len() && ri < row.len() && ri1 < row.len() {
      row[ri] = s[i]
      row[ri1] = d[i]
    }
    ri = ri + 2usize
  }
  if n_even > n_odd && n_odd < s.len() && n_m1 < row.len() {
    row[n_m1] = s[n_odd]
  }
}

fn lift53_v_pred_row(d_row: &mut [i32], s0: &[i32], s1: &[i32], n: usize) -> ()
  requires n <= d_row.len() && n <= s0.len() && n <= s1.len()
{
  for x in 0usize..n {
    d_row[x] = d_row[x] - floor_div2(s0[x] + s1[x])
  }
}

fn lift53_v_upd_row(s_row: &mut [i32], d0: &[i32], d1: &[i32], n: usize) -> ()
  requires n <= s_row.len() && n <= d0.len() && n <= d1.len()
{
  for x in 0usize..n {
    s_row[x] = s_row[x] + floor_div4(d0[x] + d1[x] + 2i32)
  }
}

fn lift53_v_unupd_row(s_row: &mut [i32], d0: &[i32], d1: &[i32], n: usize) -> ()
  requires n <= s_row.len() && n <= d0.len() && n <= d1.len()
{
  for x in 0usize..n {
    s_row[x] = s_row[x] - floor_div4(d0[x] + d1[x] + 2i32)
  }
}

fn lift53_v_unpred_row(d_row: &mut [i32], s0: &[i32], s1: &[i32], n: usize) -> ()
  requires n <= d_row.len() && n <= s0.len() && n <= s1.len()
{
  for x in 0usize..n {
    d_row[x] = d_row[x] + floor_div2(s0[x] + s1[x])
  }
}

fn copy_i32_slice(dst: &mut [i32], src: &[i32], n: usize) -> ()
  requires n <= dst.len() && n <= src.len()
{
  for x in 0usize..n { dst[x] = src[x] }
}

fn dwt53_2d_fwd(plane: &mut [i32], w: usize, h: usize, levels: usize, sbuf: &mut [i32], dbuf: &mut [i32], srows: &mut [i32], drows: &mut [i32]) -> ()
  requires w * h <= plane.len() && w <= sbuf.len() && w <= dbuf.len() && w * h <= srows.len() && w * h <= drows.len()
{
  let mut cw: usize = w
  let mut ch: usize = h
  for _lvl in 0usize..levels {
    if cw <= 1usize && ch <= 1usize { break }
    if cw > 1usize {
      for y in 0usize..ch {
        let base: usize = y * w
        let end_b: usize = base + cw
        if base <= end_b && end_b <= plane.len() {
          let row_s: &mut [i32] = &mut plane[base..end_b]
          if cw <= row_s.len() && ((cw + 1usize) / 2usize) <= sbuf.len() && (cw / 2usize) <= dbuf.len() {
            lift53_row_fwd(row_s, cw, sbuf, dbuf)
          }
        }
      }
    }
    if ch > 1usize {
      let ne: usize = (ch + 1usize) / 2usize
      let no: usize = ch / 2usize
      for i in 0usize..no {
        let sy0: usize = (i * 2usize) * w
        let sy0_e: usize = sy0 + cw
        let sy1: usize = (i * 2usize + 1usize) * w
        let sy1_e: usize = sy1 + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && sy0 <= sy0_e && sy0_e <= plane.len() {
          let dst0: &mut [i32] = &mut srows[r0..r1]
          let src0: &[i32] = &plane[sy0..sy0_e]
          if cw <= dst0.len() && cw <= src0.len() {
            copy_i32_slice(dst0, src0, cw)
          }
        }
        if r0 <= r1 && r1 <= drows.len() && sy1 <= sy1_e && sy1_e <= plane.len() {
          let dst1: &mut [i32] = &mut drows[r0..r1]
          let src1: &[i32] = &plane[sy1..sy1_e]
          if cw <= dst1.len() && cw <= src1.len() {
            copy_i32_slice(dst1, src1, cw)
          }
        }
      }
      if ne > no {
        let sy: usize = (ch - 1usize) * w
        let sy_e: usize = sy + cw
        let r0: usize = no * cw
        let r1: usize = (no + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && sy <= sy_e && sy_e <= plane.len() {
          let dst: &mut [i32] = &mut srows[r0..r1]
          let src: &[i32] = &plane[sy..sy_e]
          if cw <= dst.len() && cw <= src.len() {
            copy_i32_slice(dst, src, cw)
          }
        }
      }
      for i in 0usize..no {
        let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
          let dr: &mut [i32] = &mut drows[r0..r1]
          let s0: &[i32] = &srows[r0..r1]
          let s1: &[i32] = &srows[r1a..r1b]
          if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
            lift53_v_pred_row(dr, s0, s1, cw)
          }
        }
      }
      for i in 0usize..ne {
        let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
        let i1: usize = if i < no { i } else { no - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r0a: usize = i0 * cw
        let r0b: usize = (i0 + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
          let sr: &mut [i32] = &mut srows[r0..r1]
          let d0: &[i32] = &drows[r0a..r0b]
          let d1: &[i32] = &drows[r1a..r1b]
          if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
            lift53_v_upd_row(sr, d0, d1, cw)
          }
        }
      }
      for i in 0usize..ne {
        let dst: usize = i * w
        let dst_e: usize = dst + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if dst <= dst_e && dst_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
          let ds: &mut [i32] = &mut plane[dst..dst_e]
          let ss: &[i32] = &srows[r0..r1]
          if cw <= ds.len() && cw <= ss.len() {
            copy_i32_slice(ds, ss, cw)
          }
        }
      }
      for i in 0usize..no {
        let dst: usize = (ne + i) * w
        let dst_e: usize = dst + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if dst <= dst_e && dst_e <= plane.len() && r0 <= r1 && r1 <= drows.len() {
          let ds: &mut [i32] = &mut plane[dst..dst_e]
          let ss: &[i32] = &drows[r0..r1]
          if cw <= ds.len() && cw <= ss.len() {
            copy_i32_slice(ds, ss, cw)
          }
        }
      }
    }
    cw = (cw + 1usize) / 2usize
    ch = (ch + 1usize) / 2usize
  }
}

fn dwt53_2d_inv(plane: &mut [i32], w: usize, h: usize, levels: usize, sbuf: &mut [i32], dbuf: &mut [i32], srows: &mut [i32], drows: &mut [i32]) -> ()
  requires w * h <= plane.len() && w <= sbuf.len() && w <= dbuf.len() && w * h <= srows.len() && w * h <= drows.len()
{
  region lr {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in lr
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in lr
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      if lv >= lws.len() || lv >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      if ch > 1usize {
        let ne: usize = (ch + 1usize) / 2usize
        let no: usize = ch / 2usize
        for i in 0usize..ne {
          let src: usize = i * w
          let src_e: usize = src + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if r0 <= r1 && r1 <= srows.len() && src <= src_e && src_e <= plane.len() {
            let ds: &mut [i32] = &mut srows[r0..r1]
            let ss: &[i32] = &plane[src..src_e]
            if cw <= ds.len() && cw <= ss.len() {
              copy_i32_slice(ds, ss, cw)
            }
          }
        }
        for i in 0usize..no {
          let src: usize = (ne + i) * w
          let src_e: usize = src + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if r0 <= r1 && r1 <= drows.len() && src <= src_e && src_e <= plane.len() {
            let ds: &mut [i32] = &mut drows[r0..r1]
            let ss: &[i32] = &plane[src..src_e]
            if cw <= ds.len() && cw <= ss.len() {
              copy_i32_slice(ds, ss, cw)
            }
          }
        }
        for i in 0usize..ne {
          let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
          let i1: usize = if i < no { i } else { no - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r0a: usize = i0 * cw
          let r0b: usize = (i0 + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
            let sr: &mut [i32] = &mut srows[r0..r1]
            let d0: &[i32] = &drows[r0a..r0b]
            let d1: &[i32] = &drows[r1a..r1b]
            if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
              lift53_v_unupd_row(sr, d0, d1, cw)
            }
          }
        }
        for i in 0usize..no {
          let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
            let dr: &mut [i32] = &mut drows[r0..r1]
            let s0: &[i32] = &srows[r0..r1]
            let s1: &[i32] = &srows[r1a..r1b]
            if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
              lift53_v_unpred_row(dr, s0, s1, cw)
            }
          }
        }
        for i in 0usize..no {
          let dy0: usize = (i * 2usize) * w
          let dy0_e: usize = dy0 + cw
          let dy1: usize = (i * 2usize + 1usize) * w
          let dy1_e: usize = dy1 + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if dy0 <= dy0_e && dy0_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
            let ds0: &mut [i32] = &mut plane[dy0..dy0_e]
            let ss0: &[i32] = &srows[r0..r1]
            if cw <= ds0.len() && cw <= ss0.len() {
              copy_i32_slice(ds0, ss0, cw)
            }
          }
          if dy1 <= dy1_e && dy1_e <= plane.len() && r0 <= r1 && r1 <= drows.len() {
            let ds1: &mut [i32] = &mut plane[dy1..dy1_e]
            let ss1: &[i32] = &drows[r0..r1]
            if cw <= ds1.len() && cw <= ss1.len() {
              copy_i32_slice(ds1, ss1, cw)
            }
          }
        }
        if ne > no {
          let dy: usize = (ch - 1usize) * w
          let dy_e: usize = dy + cw
          let r0: usize = no * cw
          let r1: usize = (no + 1usize) * cw
          if dy <= dy_e && dy_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
            let ds: &mut [i32] = &mut plane[dy..dy_e]
            let ss: &[i32] = &srows[r0..r1]
            if cw <= ds.len() && cw <= ss.len() {
              copy_i32_slice(ds, ss, cw)
            }
          }
        }
      }
      if cw > 1usize {
        for y in 0usize..ch {
          let base: usize = y * w
          let base_e: usize = base + cw
          if base <= base_e && base_e <= plane.len() {
            let row_s: &mut [i32] = &mut plane[base..base_e]
            if cw <= row_s.len() && ((cw + 1usize) / 2usize) <= sbuf.len() && (cw / 2usize) <= dbuf.len() {
              lift53_row_inv(row_s, cw, sbuf, dbuf)
            }
          }
        }
      }
    }
  }
}

// ============================================================================
// Section 3: CDF 9/7 Lossy Floating-Point 2D Lifting (BCE-Elided Row-Major)
// ============================================================================

fn lift97_row_fwd(row: &mut [f64], n: usize, s: &mut [f64], d: &mut [f64]) -> ()
  requires n <= row.len() && (n + 1usize) / 2usize <= s.len() && n / 2usize <= d.len()
{
  if n <= 1usize { return }
  let ne: usize = (n + 1usize) / 2usize
  let no: usize = n / 2usize
  if ne == 0usize || no == 0usize || ne > s.len() || no > d.len() || no > ne || n > row.len() || ne + no > row.len() { return }
  let ne_m1: usize = ne - 1usize
  let no_m1: usize = no - 1usize
  let n_m1: usize = n - 1usize

  let mut ri: usize = 0usize
  for i in 0usize..no {
    let ri1: usize = ri + 1usize
    if i < s.len() && i < d.len() && ri < row.len() && ri1 < row.len() {
      s[i] = row[ri]
      d[i] = row[ri1]
    }
    ri = ri + 2usize
  }
  if ne > no && no < s.len() && n_m1 < row.len() { s[no] = row[n_m1] }

  // Step 1: alpha (predict)
  if no >= 2usize {
    for i in 0usize..no_m1 {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() { d[i] = d[i] + CDF_ALPHA * (s[i] + s[ip1]) }
    }
  }
  let lo: usize = no_m1
  let lo_p1: usize = lo + 1usize
  let sr1: f64 = if lo_p1 < ne && lo_p1 < s.len() { s[lo_p1] } else if ne_m1 < s.len() { s[ne_m1] } else { 0.0 }
  if lo < d.len() && lo < s.len() { d[lo] = d[lo] + CDF_ALPHA * (s[lo] + sr1) }

  // Step 2: beta (update)
  if s.len() >= 1usize && d.len() >= 1usize { s[0usize] = s[0usize] + CDF_BETA * (d[0usize] + d[0usize]) }
  if ne >= 3usize {
    for i in 1usize..ne_m1 {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() { s[i] = s[i] + CDF_BETA * (d[im1] + d[i]) }
    }
  }
  if ne >= 2usize {
    let le: usize = ne_m1
    let le_m1: usize = le - 1usize
    let dr2: f64 = if le < no && le < d.len() { d[le] } else if no_m1 < d.len() { d[no_m1] } else { 0.0 }
    if le < s.len() && le_m1 < d.len() { s[le] = s[le] + CDF_BETA * (d[le_m1] + dr2) }
  }

  // Step 3: gamma (predict)
  if no >= 2usize {
    for i in 0usize..no_m1 {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() { d[i] = d[i] + CDF_GAMMA * (s[i] + s[ip1]) }
    }
  }
  let sr3: f64 = if lo_p1 < ne && lo_p1 < s.len() { s[lo_p1] } else if ne_m1 < s.len() { s[ne_m1] } else { 0.0 }
  if lo < d.len() && lo < s.len() { d[lo] = d[lo] + CDF_GAMMA * (s[lo] + sr3) }

  // Step 4: delta (update)
  if s.len() >= 1usize && d.len() >= 1usize { s[0usize] = s[0usize] + CDF_DELTA * (d[0usize] + d[0usize]) }
  if ne >= 3usize {
    for i in 1usize..ne_m1 {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() { s[i] = s[i] + CDF_DELTA * (d[im1] + d[i]) }
    }
  }
  if ne >= 2usize {
    let le: usize = ne_m1
    let le_m1: usize = le - 1usize
    let dr4: f64 = if le < no && le < d.len() { d[le] } else if no_m1 < d.len() { d[no_m1] } else { 0.0 }
    if le < s.len() && le_m1 < d.len() { s[le] = s[le] + CDF_DELTA * (d[le_m1] + dr4) }
  }

  // Step 5: scale & pack
  for i in 0usize..ne {
    if i < row.len() && i < s.len() { row[i] = s[i] * CDF_INV_K }
  }
  for i in 0usize..no {
    let dst: usize = ne + i
    if dst < row.len() && i < d.len() { row[dst] = d[i] * CDF_K }
  }
}

fn lift97_row_inv(row: &mut [f64], n: usize, s: &mut [f64], d: &mut [f64]) -> ()
  requires n <= row.len() && (n + 1usize) / 2usize <= s.len() && n / 2usize <= d.len()
{
  if n <= 1usize { return }
  let ne: usize = (n + 1usize) / 2usize
  let no: usize = n / 2usize
  if ne == 0usize || no == 0usize || ne > s.len() || no > d.len() || no > ne || n > row.len() || ne + no > row.len() { return }
  let ne_m1: usize = ne - 1usize
  let no_m1: usize = no - 1usize
  let n_m1: usize = n - 1usize

  for i in 0usize..ne {
    if i < s.len() && i < row.len() { s[i] = row[i] * CDF_K }
  }
  for i in 0usize..no {
    let src: usize = ne + i
    if i < d.len() && src < row.len() { d[i] = row[src] * CDF_INV_K }
  }

  // Undo delta
  if s.len() >= 1usize && d.len() >= 1usize { s[0usize] = s[0usize] - CDF_DELTA * (d[0usize] + d[0usize]) }
  if ne >= 3usize {
    for i in 1usize..ne_m1 {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() { s[i] = s[i] - CDF_DELTA * (d[im1] + d[i]) }
    }
  }
  if ne >= 2usize {
    let le: usize = ne_m1
    let le_m1: usize = le - 1usize
    let dr4: f64 = if le < no && le < d.len() { d[le] } else if no_m1 < d.len() { d[no_m1] } else { 0.0 }
    if le < s.len() && le_m1 < d.len() { s[le] = s[le] - CDF_DELTA * (d[le_m1] + dr4) }
  }

  // Undo gamma
  let lo: usize = no_m1
  let lo_p1: usize = lo + 1usize
  if no >= 2usize {
    for i in 0usize..no_m1 {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() { d[i] = d[i] - CDF_GAMMA * (s[i] + s[ip1]) }
    }
  }
  let sr3: f64 = if lo_p1 < ne && lo_p1 < s.len() { s[lo_p1] } else if ne_m1 < s.len() { s[ne_m1] } else { 0.0 }
  if lo < d.len() && lo < s.len() { d[lo] = d[lo] - CDF_GAMMA * (s[lo] + sr3) }

  // Undo beta
  if s.len() >= 1usize && d.len() >= 1usize { s[0usize] = s[0usize] - CDF_BETA * (d[0usize] + d[0usize]) }
  if ne >= 3usize {
    for i in 1usize..ne_m1 {
      let im1: usize = i - 1usize
      if i < s.len() && i < d.len() && im1 < d.len() { s[i] = s[i] - CDF_BETA * (d[im1] + d[i]) }
    }
  }
  if ne >= 2usize {
    let le: usize = ne_m1
    let le_m1: usize = le - 1usize
    let dr2: f64 = if le < no && le < d.len() { d[le] } else if no_m1 < d.len() { d[no_m1] } else { 0.0 }
    if le < s.len() && le_m1 < d.len() { s[le] = s[le] - CDF_BETA * (d[le_m1] + dr2) }
  }

  // Undo alpha
  if no >= 2usize {
    for i in 0usize..no_m1 {
      let ip1: usize = i + 1usize
      if i < d.len() && i < s.len() && ip1 < s.len() { d[i] = d[i] - CDF_ALPHA * (s[i] + s[ip1]) }
    }
  }
  let sr1: f64 = if lo_p1 < ne && lo_p1 < s.len() { s[lo_p1] } else if ne_m1 < s.len() { s[ne_m1] } else { 0.0 }
  if lo < d.len() && lo < s.len() { d[lo] = d[lo] - CDF_ALPHA * (s[lo] + sr1) }

  let mut ri: usize = 0usize
  for i in 0usize..no {
    let ri1: usize = ri + 1usize
    if i < s.len() && i < d.len() && ri < row.len() && ri1 < row.len() {
      row[ri] = s[i]
      row[ri1] = d[i]
    }
    ri = ri + 2usize
  }
  if ne > no && no < s.len() && n_m1 < row.len() { row[n_m1] = s[no] }
}

fn copy_f64_slice(dst: &mut [f64], src: &[f64], n: usize) -> ()
  requires n <= dst.len() && n <= src.len()
{
  for x in 0usize..n { dst[x] = src[x] }
}

fn lift97_v_row(dst: &mut [f64], a: &[f64], b: &[f64], n: usize, c: f64) -> ()
  requires n <= dst.len() && n <= a.len() && n <= b.len()
{
  for x in 0usize..n {
    dst[x] = dst[x] + c * (a[x] + b[x])
  }
}

fn scale_f64_slice(dst: &mut [f64], n: usize, c: f64) -> ()
  requires n <= dst.len()
{
  for x in 0usize..n { dst[x] = dst[x] * c }
}

fn dwt97_2d_fwd(plane: &mut [f64], w: usize, h: usize, levels: usize, sbuf: &mut [f64], dbuf: &mut [f64], srows: &mut [f64], drows: &mut [f64]) -> ()
  requires w * h <= plane.len() && w <= sbuf.len() && w <= dbuf.len() && w * h <= srows.len() && w * h <= drows.len()
{
  let mut cw: usize = w
  let mut ch: usize = h
  for _lvl in 0usize..levels {
    if cw <= 1usize && ch <= 1usize { break }
    if cw > 1usize {
      for y in 0usize..ch {
        let base: usize = y * w
        let base_e: usize = base + cw
        if base <= base_e && base_e <= plane.len() {
          let row_s: &mut [f64] = &mut plane[base..base_e]
          if cw <= row_s.len() && ((cw + 1usize) / 2usize) <= sbuf.len() && (cw / 2usize) <= dbuf.len() {
            lift97_row_fwd(row_s, cw, sbuf, dbuf)
          }
        }
      }
    }
    if ch > 1usize {
      let ne: usize = (ch + 1usize) / 2usize
      let no: usize = ch / 2usize
      for i in 0usize..no {
        let sy0: usize = (i * 2usize) * w
        let sy0_e: usize = sy0 + cw
        let sy1: usize = (i * 2usize + 1usize) * w
        let sy1_e: usize = sy1 + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && sy0 <= sy0_e && sy0_e <= plane.len() {
          let ds0: &mut [f64] = &mut srows[r0..r1]
          let ss0: &[f64] = &plane[sy0..sy0_e]
          if cw <= ds0.len() && cw <= ss0.len() {
            copy_f64_slice(ds0, ss0, cw)
          }
        }
        if r0 <= r1 && r1 <= drows.len() && sy1 <= sy1_e && sy1_e <= plane.len() {
          let ds1: &mut [f64] = &mut drows[r0..r1]
          let ss1: &[f64] = &plane[sy1..sy1_e]
          if cw <= ds1.len() && cw <= ss1.len() {
            copy_f64_slice(ds1, ss1, cw)
          }
        }
      }
      if ne > no {
        let sy: usize = (ch - 1usize) * w
        let sy_e: usize = sy + cw
        let r0: usize = no * cw
        let r1: usize = (no + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && sy <= sy_e && sy_e <= plane.len() {
          let ds: &mut [f64] = &mut srows[r0..r1]
          let ss: &[f64] = &plane[sy..sy_e]
          if cw <= ds.len() && cw <= ss.len() {
            copy_f64_slice(ds, ss, cw)
          }
        }
      }
      for i in 0usize..no {
        let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
          let dr: &mut [f64] = &mut drows[r0..r1]
          let s0: &[f64] = &srows[r0..r1]
          let s1: &[f64] = &srows[r1a..r1b]
          if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
            lift97_v_row(dr, s0, s1, cw, CDF_ALPHA)
          }
        }
      }
      for i in 0usize..ne {
        let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
        let i1: usize = if i < no { i } else { no - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r0a: usize = i0 * cw
        let r0b: usize = (i0 + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
          let sr: &mut [f64] = &mut srows[r0..r1]
          let d0: &[f64] = &drows[r0a..r0b]
          let d1: &[f64] = &drows[r1a..r1b]
          if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
            lift97_v_row(sr, d0, d1, cw, CDF_BETA)
          }
        }
      }
      for i in 0usize..no {
        let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
          let dr: &mut [f64] = &mut drows[r0..r1]
          let s0: &[f64] = &srows[r0..r1]
          let s1: &[f64] = &srows[r1a..r1b]
          if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
            lift97_v_row(dr, s0, s1, cw, CDF_GAMMA)
          }
        }
      }
      for i in 0usize..ne {
        let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
        let i1: usize = if i < no { i } else { no - 1usize }
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        let r0a: usize = i0 * cw
        let r0b: usize = (i0 + 1usize) * cw
        let r1a: usize = i1 * cw
        let r1b: usize = (i1 + 1usize) * cw
        if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
          let sr: &mut [f64] = &mut srows[r0..r1]
          let d0: &[f64] = &drows[r0a..r0b]
          let d1: &[f64] = &drows[r1a..r1b]
          if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
            lift97_v_row(sr, d0, d1, cw, CDF_DELTA)
          }
        }
      }
      if ne * cw <= srows.len() { scale_f64_slice(srows, ne * cw, CDF_INV_K) }
      if no * cw <= drows.len() { scale_f64_slice(drows, no * cw, CDF_K) }
      for i in 0usize..ne {
        let dst: usize = i * w
        let dst_e: usize = dst + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if dst <= dst_e && dst_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
          let ds: &mut [f64] = &mut plane[dst..dst_e]
          let ss: &[f64] = &srows[r0..r1]
          if cw <= ds.len() && cw <= ss.len() {
            copy_f64_slice(ds, ss, cw)
          }
        }
      }
      for i in 0usize..no {
        let dst: usize = (ne + i) * w
        let dst_e: usize = dst + cw
        let r0: usize = i * cw
        let r1: usize = (i + 1usize) * cw
        if dst <= dst_e && dst_e <= plane.len() && r0 <= r1 && r1 <= drows.len() {
          let ds: &mut [f64] = &mut plane[dst..dst_e]
          let ss: &[f64] = &drows[r0..r1]
          if cw <= ds.len() && cw <= ss.len() {
            copy_f64_slice(ds, ss, cw)
          }
        }
      }
    }
    cw = (cw + 1usize) / 2usize
    ch = (ch + 1usize) / 2usize
  }
}

fn dwt97_2d_inv(plane: &mut [f64], w: usize, h: usize, levels: usize, sbuf: &mut [f64], dbuf: &mut [f64], srows: &mut [f64], drows: &mut [f64]) -> ()
  requires w * h <= plane.len() && w <= sbuf.len() && w <= dbuf.len() && w * h <= srows.len() && w * h <= drows.len()
{
  region lr {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in lr
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in lr
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      if lv >= lws.len() || lv >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      if ch > 1usize {
        let ne: usize = (ch + 1usize) / 2usize
        let no: usize = ch / 2usize
        for i in 0usize..ne {
          let src: usize = i * w
          let src_e: usize = src + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if r0 <= r1 && r1 <= srows.len() && src <= src_e && src_e <= plane.len() {
            let ds: &mut [f64] = &mut srows[r0..r1]
            let ss: &[f64] = &plane[src..src_e]
            if cw <= ds.len() && cw <= ss.len() {
              copy_f64_slice(ds, ss, cw)
            }
          }
        }
        for i in 0usize..no {
          let src: usize = (ne + i) * w
          let src_e: usize = src + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if r0 <= r1 && r1 <= drows.len() && src <= src_e && src_e <= plane.len() {
            let ds: &mut [f64] = &mut drows[r0..r1]
            let ss: &[f64] = &plane[src..src_e]
            if cw <= ds.len() && cw <= ss.len() {
              copy_f64_slice(ds, ss, cw)
            }
          }
        }
        if ne * cw <= srows.len() { scale_f64_slice(srows, ne * cw, CDF_K) }
        if no * cw <= drows.len() { scale_f64_slice(drows, no * cw, CDF_INV_K) }
        for i in 0usize..ne {
          let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
          let i1: usize = if i < no { i } else { no - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r0a: usize = i0 * cw
          let r0b: usize = (i0 + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
            let sr: &mut [f64] = &mut srows[r0..r1]
            let d0: &[f64] = &drows[r0a..r0b]
            let d1: &[f64] = &drows[r1a..r1b]
            if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
              lift97_v_row(sr, d0, d1, cw, -CDF_DELTA)
            }
          }
        }
        for i in 0usize..no {
          let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
            let dr: &mut [f64] = &mut drows[r0..r1]
            let s0: &[f64] = &srows[r0..r1]
            let s1: &[f64] = &srows[r1a..r1b]
            if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
              lift97_v_row(dr, s0, s1, cw, -CDF_GAMMA)
            }
          }
        }
        for i in 0usize..ne {
          let i0: usize = if i > 0usize { i - 1usize } else { 0usize }
          let i1: usize = if i < no { i } else { no - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r0a: usize = i0 * cw
          let r0b: usize = (i0 + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= srows.len() && r0a <= r0b && r0b <= drows.len() && r1a <= r1b && r1b <= drows.len() {
            let sr: &mut [f64] = &mut srows[r0..r1]
            let d0: &[f64] = &drows[r0a..r0b]
            let d1: &[f64] = &drows[r1a..r1b]
            if cw <= sr.len() && cw <= d0.len() && cw <= d1.len() {
              lift97_v_row(sr, d0, d1, cw, -CDF_BETA)
            }
          }
        }
        for i in 0usize..no {
          let i1: usize = if i + 1usize < ne { i + 1usize } else { ne - 1usize }
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          let r1a: usize = i1 * cw
          let r1b: usize = (i1 + 1usize) * cw
          if r0 <= r1 && r1 <= drows.len() && r1 <= srows.len() && r1a <= r1b && r1b <= srows.len() {
            let dr: &mut [f64] = &mut drows[r0..r1]
            let s0: &[f64] = &srows[r0..r1]
            let s1: &[f64] = &srows[r1a..r1b]
            if cw <= dr.len() && cw <= s0.len() && cw <= s1.len() {
              lift97_v_row(dr, s0, s1, cw, -CDF_ALPHA)
            }
          }
        }
        for i in 0usize..no {
          let dy0: usize = (i * 2usize) * w
          let dy0_e: usize = dy0 + cw
          let dy1: usize = (i * 2usize + 1usize) * w
          let dy1_e: usize = dy1 + cw
          let r0: usize = i * cw
          let r1: usize = (i + 1usize) * cw
          if dy0 <= dy0_e && dy0_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
            let ds0: &mut [f64] = &mut plane[dy0..dy0_e]
            let ss0: &[f64] = &srows[r0..r1]
            if cw <= ds0.len() && cw <= ss0.len() {
              copy_f64_slice(ds0, ss0, cw)
            }
          }
          if dy1 <= dy1_e && dy1_e <= plane.len() && r0 <= r1 && r1 <= drows.len() {
            let ds1: &mut [f64] = &mut plane[dy1..dy1_e]
            let ss1: &[f64] = &drows[r0..r1]
            if cw <= ds1.len() && cw <= ss1.len() {
              copy_f64_slice(ds1, ss1, cw)
            }
          }
        }
        if ne > no {
          let dy: usize = (ch - 1usize) * w
          let dy_e: usize = dy + cw
          let r0: usize = no * cw
          let r1: usize = (no + 1usize) * cw
          if dy <= dy_e && dy_e <= plane.len() && r0 <= r1 && r1 <= srows.len() {
            let ds: &mut [f64] = &mut plane[dy..dy_e]
            let ss: &[f64] = &srows[r0..r1]
            if cw <= ds.len() && cw <= ss.len() {
              copy_f64_slice(ds, ss, cw)
            }
          }
        }
      }
      if cw > 1usize {
        for y in 0usize..ch {
          let base: usize = y * w
          let base_e: usize = base + cw
          if base <= base_e && base_e <= plane.len() {
            let row_s: &mut [f64] = &mut plane[base..base_e]
            if cw <= row_s.len() && ((cw + 1usize) / 2usize) <= sbuf.len() && (cw / 2usize) <= dbuf.len() {
              lift97_row_inv(row_s, cw, sbuf, dbuf)
            }
          }
        }
      }
    }
  }
}

// ============================================================================
// Section 4: Subband-Weighted Dead-Zone Quantization (CDF 9/7)
// ============================================================================

fn subband_qstep(base_q: f64, sb_type: usize, lvl: usize, ch_idx: usize) -> f64 {
  // sb_type: 0=LL, 1=HL, 2=LH, 3=HH; lvl: 0=finest .. levels-1=coarsest
  // Finer levels have larger quantization steps; coarser levels & LL preserve structure.
  let mut mul: f64 = 1.0
  if sb_type == 0usize { mul = 0.25 }
  else if sb_type == 3usize { mul = 1.30 / (1.0 + 0.30 * (lvl as f64)) }
  else { mul = 1.00 / (1.0 + 0.25 * (lvl as f64)) }
  if ch_idx == 1usize || ch_idx == 2usize { mul = mul * 1.20 }
  let q: f64 = base_q * mul
  if q < 0.25 { 0.25 } else { q }
}

fn quant_subband(fplane: &[f64], iplane: &mut [i32], stride: usize, x0: usize, y0: usize, bw: usize, bh: usize, q: f64) -> ()
  requires (y0 + bh) * stride <= fplane.len() && (y0 + bh) * stride <= iplane.len() && x0 + bw <= stride
{
  let inv_q: f64 = 1.0 / q
  for y in y0..(y0 + bh) {
    let row: usize = y * stride
    for x in x0..(x0 + bw) {
      let v: f64 = fplane[row + x] * inv_q
      let mut qi: i32 = v as i32
      if qi > 1048575i32 { qi = 1048575i32 }
      if qi < -1048575i32 { qi = -1048575i32 }
      iplane[row + x] = qi
    }
  }
}

fn dequant_subband(iplane: &[i32], fplane: &mut [f64], stride: usize, x0: usize, y0: usize, bw: usize, bh: usize, q: f64) -> ()
  requires (y0 + bh) * stride <= iplane.len() && (y0 + bh) * stride <= fplane.len() && x0 + bw <= stride
{
  for y in y0..(y0 + bh) {
    let row: usize = y * stride
    for x in x0..(x0 + bw) {
      let qi: i32 = iplane[row + x]
      if qi == 0i32 {
        fplane[row + x] = 0.0
      } else if qi > 0i32 {
        fplane[row + x] = ((qi as f64) + 0.375) * q
      } else {
        fplane[row + x] = ((qi as f64) - 0.375) * q
      }
    }
  }
}

fn quant_plane_97(fplane: &[f64], iplane: &mut [i32], w: usize, h: usize, levels: usize, base_q: f64, ch_idx: usize) -> ()
  requires w * h <= fplane.len() && w * h <= iplane.len()
{
  region qr {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in qr
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in qr
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    if actual >= lws.len() || actual >= lhs.len() { return }
    let ll_w: usize = lws[actual]
    let ll_h: usize = lhs[actual]
    if (0usize + ll_h) * w <= fplane.len() && (0usize + ll_h) * w <= iplane.len() && (0usize + ll_w) <= w {
      quant_subband(fplane, iplane, w, 0usize, 0usize, ll_w, ll_h, subband_qstep(base_q, 0usize, actual, ch_idx))
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      let lv1: usize = lv + 1usize
      if lv >= lws.len() || lv >= lhs.len() || lv1 >= lws.len() || lv1 >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      let nw: usize = lws[lv1]
      let nh: usize = lhs[lv1]
      if cw > nw {
        if (0usize + nh) * w <= fplane.len() && (0usize + nh) * w <= iplane.len() && (nw + (cw - nw)) <= w {
          quant_subband(fplane, iplane, w, nw, 0usize, cw - nw, nh, subband_qstep(base_q, 1usize, lv, ch_idx))
        }
      }
      if ch > nh {
        if (nh + (ch - nh)) * w <= fplane.len() && (nh + (ch - nh)) * w <= iplane.len() && (0usize + nw) <= w {
          quant_subband(fplane, iplane, w, 0usize, nh, nw, ch - nh, subband_qstep(base_q, 2usize, lv, ch_idx))
        }
      }
      if cw > nw && ch > nh {
        if (nh + (ch - nh)) * w <= fplane.len() && (nh + (ch - nh)) * w <= iplane.len() && (nw + (cw - nw)) <= w {
          quant_subband(fplane, iplane, w, nw, nh, cw - nw, ch - nh, subband_qstep(base_q, 3usize, lv, ch_idx))
        }
      }
    }
  }
}

fn dequant_plane_97(iplane: &[i32], fplane: &mut [f64], w: usize, h: usize, levels: usize, base_q: f64, ch_idx: usize) -> ()
  requires w * h <= iplane.len() && w * h <= fplane.len()
{
  region qr {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in qr
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in qr
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    if actual >= lws.len() || actual >= lhs.len() { return }
    let ll_w: usize = lws[actual]
    let ll_h: usize = lhs[actual]
    if (0usize + ll_h) * w <= iplane.len() && (0usize + ll_h) * w <= fplane.len() && (0usize + ll_w) <= w {
      dequant_subband(iplane, fplane, w, 0usize, 0usize, ll_w, ll_h, subband_qstep(base_q, 0usize, actual, ch_idx))
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      let lv1: usize = lv + 1usize
      if lv >= lws.len() || lv >= lhs.len() || lv1 >= lws.len() || lv1 >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      let nw: usize = lws[lv1]
      let nh: usize = lhs[lv1]
      if cw > nw {
        if (0usize + nh) * w <= iplane.len() && (0usize + nh) * w <= fplane.len() && (nw + (cw - nw)) <= w {
          dequant_subband(iplane, fplane, w, nw, 0usize, cw - nw, nh, subband_qstep(base_q, 1usize, lv, ch_idx))
        }
      }
      if ch > nh {
        if (nh + (ch - nh)) * w <= iplane.len() && (nh + (ch - nh)) * w <= fplane.len() && (0usize + nw) <= w {
          dequant_subband(iplane, fplane, w, 0usize, nh, nw, ch - nh, subband_qstep(base_q, 2usize, lv, ch_idx))
        }
      }
      if cw > nw && ch > nh {
        if (nh + (ch - nh)) * w <= iplane.len() && (nh + (ch - nh)) * w <= fplane.len() && (nw + (cw - nw)) <= w {
          dequant_subband(iplane, fplane, w, nw, nh, cw - nw, ch - nh, subband_qstep(base_q, 3usize, lv, ch_idx))
        }
      }
    }
  }
}

// ============================================================================
// Section 5: Progressive Bitplane / 4x4 Block-Zero-Tree Entropy Coder
// ============================================================================
// LSB-first 64-bit bit writer and fail-closed bit reader.

fn bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u64, nbits: u32) -> bool
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | (val << (nb[0usize] as u64))
  let mut b: u32 = nb[0usize] + nbits
  let mut p: usize = pos[0usize]
  let olen: usize = out.len()
  while b >= 8u32 {
    if p >= olen { return false }
    out[p] = (a & 255u64) as u8
    p = p + 1usize
    a = a >> 8u64
    b = b - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
  true
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32]) -> bool
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if nb[0usize] > 0u32 {
    let p: usize = pos[0usize]
    if p >= out.len() { return false }
    out[p] = (acc[0usize] & 255u64) as u8
    pos[0usize] = p + 1usize
    acc[0usize] = 0u64
    nb[0usize] = 0u32
  }
  true
}

fn br_get(src: &[u8], end: usize, pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], nbits: u32, ok: &mut [u8]) -> u64
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize && ok.len() >= 1usize && end <= src.len()
{
  if nbits == 0u32 { return 0u64 }
  let mut a: u64 = acc[0usize]
  let mut b: u32 = nb[0usize]
  let mut p: usize = pos[0usize]
  while b < nbits {
    if p >= end {
      ok[0usize] = 0u8
      return 0u64
    }
    a = a | ((src[p] as u64) << (b as u64))
    p = p + 1usize
    b = b + 8u32
  }
  let mask: u64 = (1u64 << (nbits as u64)) - 1u64
  let v: u64 = a & mask
  acc[0usize] = a >> (nbits as u64)
  nb[0usize] = b - nbits
  pos[0usize] = p
  v
}

fn encode_zrun(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], zrun_in: usize) -> bool
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut r: usize = zrun_in
  while r > 0usize {
    let chunk: usize = if r > 63usize { 63usize } else { r }
    if !bw_put(out, pos, acc, nb, ((chunk as u64) << 1u64), 7u32) { return false }
    r = r - chunk
  }
  true
}

fn encode_subband(
  plane: &[i32],
  stride: usize,
  x0: usize,
  y0: usize,
  bw: usize,
  bh: usize,
  out: &mut [u8],
  pos: &mut [usize],
  acc: &mut [u64],
  nb: &mut [u32],
  abs_blk: &mut [u32],
  sgn_blk: &mut [u32],
  stats: &mut [u64]
) -> bool
  requires (y0 + bh) * stride <= plane.len() && x0 + bw <= stride && pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize && abs_blk.len() >= 16usize && sgn_blk.len() >= 16usize && stats.len() >= 2usize
{
  if bw == 0usize || bh == 0usize { return true }
  let bx_cnt: usize = (bw + 3usize) / 4usize
  let by_cnt: usize = (bh + 3usize) / 4usize
  let olen: usize = out.len()
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut b: u32 = nb[0usize]
  let mut zrun: usize = 0usize
  let mut zero_blks: u64 = 0u64
  let mut total_blks: u64 = 0u64

  for by in 0usize..by_cnt {
    let sy0: usize = y0 + by * 4usize
    let sy1: usize = if sy0 + 4usize <= y0 + bh { sy0 + 4usize } else { y0 + bh }
    let full_y: bool = (sy1 - sy0) == 4usize
    for bx in 0usize..bx_cnt {
      let sx0: usize = x0 + bx * 4usize
      let sx1: usize = if sx0 + 4usize <= x0 + bw { sx0 + 4usize } else { x0 + bw }
      let full_4x4: bool = full_y && (sx1 - sx0) == 4usize
      let mut k: usize = 0usize
      let mut or_all: u32 = 0u32
      if full_4x4 {
        for dy in 0usize..4usize {
          let row: usize = (sy0 + dy) * stride + sx0
          let jb: usize = dy * 4usize
          for dx in 0usize..4usize {
            let p_idx: usize = row + dx
            let v: i32 = if p_idx < plane.len() { plane[p_idx] } else { 0i32 }
            let av: u32 = if v < 0i32 { (-v) as u32 } else { v as u32 }
            let j_idx: usize = jb + dx
            if j_idx < abs_blk.len() && j_idx < sgn_blk.len() {
              abs_blk[j_idx] = av
              sgn_blk[j_idx] = if v < 0i32 { 1u32 } else { 0u32 }
            }
            or_all = or_all | av
          }
        }
        k = 16usize
      } else {
        for y in sy0..sy1 {
          let row: usize = y * stride
          for x in sx0..sx1 {
            let p_idx: usize = row + x
            let v: i32 = if p_idx < plane.len() { plane[p_idx] } else { 0i32 }
            let av: u32 = if v < 0i32 { (-v) as u32 } else { v as u32 }
            if k < 16usize {
              abs_blk[k] = av
              sgn_blk[k] = if v < 0i32 { 1u32 } else { 0u32 }
            }
            or_all = or_all | av
            k = k + 1usize
          }
        }
      }
      total_blks = total_blks + 1u64
      if or_all == 0u32 {
        zrun = zrun + 1usize
        zero_blks = zero_blks + 1u64
      } else {
        while zrun > 0usize {
          let chunk: usize = if zrun > 63usize { 63usize } else { zrun }
          a = a | (((chunk as u64) << 1u64) << (b as u64))
          b = b + 7u32
          if b >= 32u32 {
            let o1: usize = p + 1usize
            let o2: usize = p + 2usize
            let o3: usize = p + 3usize
            if p >= out.len() || o1 >= out.len() || o2 >= out.len() || o3 >= out.len() { return false }
            out[p] = (a & 255u64) as u8
            out[o1] = ((a >> 8u64) & 255u64) as u8
            out[o2] = ((a >> 16u64) & 255u64) as u8
            out[o3] = ((a >> 24u64) & 255u64) as u8
            p = p + 4usize; a = a >> 32u64; b = b - 32u32
          }
          zrun = zrun - chunk
        }
        let b_bp: u32 = bit_len_u32(or_all)
        if b_bp == 0u32 || b_bp > 24u32 { return false }
        a = a | ((1u64 | ((b_bp as u64) << 1u64)) << (b as u64))
        b = b + 6u32
        if b >= 32u32 {
          let o1: usize = p + 1usize
          let o2: usize = p + 2usize
          let o3: usize = p + 3usize
          if p >= out.len() || o1 >= out.len() || o2 >= out.len() || o3 >= out.len() { return false }
          out[p] = (a & 255u64) as u8
          out[o1] = ((a >> 8u64) & 255u64) as u8
          out[o2] = ((a >> 16u64) & 255u64) as u8
          out[o3] = ((a >> 24u64) & 255u64) as u8
          p = p + 4usize; a = a >> 32u64; b = b - 32u32
        }
        let mut sig_mask: u32 = 0u32
        let mut bp: u32 = b_bp
        if full_4x4 {
          while bp > 0u32 {
            bp = bp - 1u32
            let mut cur_bits: u64 = 0u64
            let mut sign_bits: u64 = 0u64
            let mut sign_cnt: u32 = 0u32
            for j in 0usize..16usize {
              let bbit: u32 = (abs_blk[j] >> bp) & 1u32
              if bbit != 0u32 {
                let jmask: u32 = 1u32 << (j as u32)
                cur_bits = cur_bits | (jmask as u64)
                if (sig_mask & jmask) == 0u32 {
                  sign_bits = sign_bits | ((sgn_blk[j] as u64) << (sign_cnt as u64))
                  sign_cnt = sign_cnt + 1u32
                }
              }
            }
            sig_mask = sig_mask | (cur_bits as u32)
            a = a | (cur_bits << (b as u64))
            b = b + 16u32
            if sign_cnt > 0u32 {
              a = a | (sign_bits << (b as u64))
              b = b + sign_cnt
            }
            if b >= 32u32 {
              let o1: usize = p + 1usize
              let o2: usize = p + 2usize
              let o3: usize = p + 3usize
              if p >= out.len() || o1 >= out.len() || o2 >= out.len() || o3 >= out.len() { return false }
              out[p] = (a & 255u64) as u8
              out[o1] = ((a >> 8u64) & 255u64) as u8
              out[o2] = ((a >> 16u64) & 255u64) as u8
              out[o3] = ((a >> 24u64) & 255u64) as u8
              p = p + 4usize; a = a >> 32u64; b = b - 32u32
            }
          }
        } else {
          if k > 16usize { return false }
          while bp > 0u32 {
            bp = bp - 1u32
            let mut cur_bits: u64 = 0u64
            let mut sign_bits: u64 = 0u64
            let mut sign_cnt: u32 = 0u32
            for j in 0usize..k {
              let bbit: u32 = (abs_blk[j] >> bp) & 1u32
              if bbit != 0u32 {
                let jmask: u32 = 1u32 << (j as u32)
                cur_bits = cur_bits | (jmask as u64)
                if (sig_mask & jmask) == 0u32 {
                  sign_bits = sign_bits | ((sgn_blk[j] as u64) << (sign_cnt as u64))
                  sign_cnt = sign_cnt + 1u32
                }
              }
            }
            sig_mask = sig_mask | (cur_bits as u32)
            a = a | (cur_bits << (b as u64))
            b = b + (k as u32)
            if sign_cnt > 0u32 {
              a = a | (sign_bits << (b as u64))
              b = b + sign_cnt
            }
            if b >= 32u32 {
              let o1: usize = p + 1usize
              let o2: usize = p + 2usize
              let o3: usize = p + 3usize
              if p >= out.len() || o1 >= out.len() || o2 >= out.len() || o3 >= out.len() { return false }
              out[p] = (a & 255u64) as u8
              out[o1] = ((a >> 8u64) & 255u64) as u8
              out[o2] = ((a >> 16u64) & 255u64) as u8
              out[o3] = ((a >> 24u64) & 255u64) as u8
              p = p + 4usize; a = a >> 32u64; b = b - 32u32
            }
          }
        }
      }
    }
  }
  while zrun > 0usize {
    let chunk: usize = if zrun > 63usize { 63usize } else { zrun }
    a = a | (((chunk as u64) << 1u64) << (b as u64))
    b = b + 7u32
    while b >= 8u32 {
      if p >= out.len() { return false }
      out[p] = (a & 255u64) as u8
      p = p + 1usize; a = a >> 8u64; b = b - 8u32
    }
    zrun = zrun - chunk
  }
  while b >= 8u32 {
    if p >= out.len() { return false }
    out[p] = (a & 255u64) as u8
    p = p + 1usize; a = a >> 8u64; b = b - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
  stats[0usize] = stats[0usize] + zero_blks
  stats[1usize] = stats[1usize] + total_blks
  true
}

fn decode_subband(
  plane: &mut [i32],
  stride: usize,
  x0: usize,
  y0: usize,
  bw: usize,
  bh: usize,
  src: &[u8],
  end: usize,
  pos: &mut [usize],
  acc: &mut [u64],
  nb: &mut [u32],
  ok: &mut [u8],
  abs_blk: &mut [u32],
  sgn_blk: &mut [u32]
) -> bool
  requires (y0 + bh) * stride <= plane.len() && x0 + bw <= stride && end <= src.len() && pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize && ok.len() >= 1usize && abs_blk.len() >= 16usize && sgn_blk.len() >= 16usize
{
  if bw == 0usize || bh == 0usize { return true }
  let bx_cnt: usize = (bw + 3usize) / 4usize
  let by_cnt: usize = (bh + 3usize) / 4usize
  let total_blks: usize = bx_cnt * by_cnt
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut b: u32 = nb[0usize]
  let mut bidx: usize = 0usize
  let mut bx: usize = 0usize
  let mut by: usize = 0usize

  while bidx < total_blks {
    if b < 7u32 {
      let s1: usize = p + 1usize
      let s2: usize = p + 2usize
      let s3: usize = p + 3usize
      if p + 4usize <= end && p < src.len() && s1 < src.len() && s2 < src.len() && s3 < src.len() {
        let w32: u64 = (src[p] as u64) | ((src[s1] as u64) << 8u64) | ((src[s2] as u64) << 16u64) | ((src[s3] as u64) << 24u64)
        a = a | (w32 << (b as u64))
        p = p + 4usize; b = b + 32u32
      } else {
        while b < 7u32 && p < end {
          a = a | ((src[p] as u64) << (b as u64))
          p = p + 1usize; b = b + 8u32
        }
      }
    }
    if b < 1u32 { ok[0usize] = 0u8; return false }
    let flag: u64 = a & 1u64
    a = a >> 1u64; b = b - 1u32
    if flag == 0u64 {
      if b < 6u32 { ok[0usize] = 0u8; return false }
      let run: usize = (a & 63u64) as usize
      a = a >> 6u64; b = b - 6u32
      if run == 0usize || bidx + run > total_blks { ok[0usize] = 0u8; return false }
      for _r in 0usize..run {
        let sy0: usize = y0 + by * 4usize
        let sy1: usize = if sy0 + 4usize <= y0 + bh { sy0 + 4usize } else { y0 + bh }
        let sx0: usize = x0 + bx * 4usize
        let sx1: usize = if sx0 + 4usize <= x0 + bw { sx0 + 4usize } else { x0 + bw }
        for y in sy0..sy1 {
          let row: usize = y * stride
          for x in sx0..sx1 {
            let p_idx: usize = row + x
            if p_idx < plane.len() { plane[p_idx] = 0i32 }
          }
        }
        bidx = bidx + 1usize
        bx = bx + 1usize
        if bx == bx_cnt { bx = 0usize; by = by + 1usize }
      }
    } else {
      if b < 5u32 { ok[0usize] = 0u8; return false }
      let b_bp: u32 = (a & 31u64) as u32
      a = a >> 5u64; b = b - 5u32
      if b_bp == 0u32 || b_bp > 24u32 { ok[0usize] = 0u8; return false }
      let sy0: usize = y0 + by * 4usize
      let sy1: usize = if sy0 + 4usize <= y0 + bh { sy0 + 4usize } else { y0 + bh }
      let sx0: usize = x0 + bx * 4usize
      let sx1: usize = if sx0 + 4usize <= x0 + bw { sx0 + 4usize } else { x0 + bw }
      let full_4x4: bool = (sy1 - sy0) == 4usize && (sx1 - sx0) == 4usize
      if full_4x4 {
        for j in 0usize..16usize { abs_blk[j] = 0u32; sgn_blk[j] = 0u32 }
        let mut sig_mask: u32 = 0u32
        let mut bp: u32 = b_bp
        while bp > 0u32 {
          bp = bp - 1u32
          if b < 32u32 {
            let s1: usize = p + 1usize
            let s2: usize = p + 2usize
            let s3: usize = p + 3usize
            if p + 4usize <= end && p < src.len() && s1 < src.len() && s2 < src.len() && s3 < src.len() {
              let w32: u64 = (src[p] as u64) | ((src[s1] as u64) << 8u64) | ((src[s2] as u64) << 16u64) | ((src[s3] as u64) << 24u64)
              a = a | (w32 << (b as u64))
              p = p + 4usize; b = b + 32u32
            } else {
              while b < 32u32 && p < end {
                a = a | ((src[p] as u64) << (b as u64))
                p = p + 1usize; b = b + 8u32
              }
            }
          }
          if b < 16u32 { ok[0usize] = 0u8; return false }
          let cur_bits: u32 = (a & 65535u64) as u32
          a = a >> 16u64; b = b - 16u32
          let new_sig: u32 = cur_bits & (sig_mask ^ 65535u32)
          let bit_val: u32 = 1u32 << bp
          if new_sig != 0u32 {
            let mut sc: u32 = 0u32
            let mut tns: u32 = new_sig
            while tns != 0u32 { tns = tns & (tns - 1u32); sc = sc + 1u32 }
            if b < sc { ok[0usize] = 0u8; return false }
            let mut signs: u32 = (a & ((1u64 << (sc as u64)) - 1u64)) as u32
            a = a >> (sc as u64); b = b - sc
            for j in 0usize..16usize {
              let jm: u32 = 1u32 << (j as u32)
              if (cur_bits & jm) != 0u32 {
                abs_blk[j] = abs_blk[j] | bit_val
                if (new_sig & jm) != 0u32 {
                  sgn_blk[j] = signs & 1u32
                  signs = signs >> 1u32
                }
              }
            }
          } else if cur_bits != 0u32 {
            for j in 0usize..16usize {
              if ((cur_bits >> (j as u32)) & 1u32) != 0u32 {
                abs_blk[j] = abs_blk[j] | bit_val
              }
            }
          }
          sig_mask = sig_mask | cur_bits
        }
        for dy in 0usize..4usize {
          let row: usize = (sy0 + dy) * stride + sx0
          let jb: usize = dy * 4usize
          for dx in 0usize..4usize {
            let av: i32 = abs_blk[jb + dx] as i32
            let p_idx: usize = row + dx
            if p_idx < plane.len() {
              plane[p_idx] = if sgn_blk[jb + dx] != 0u32 { -av } else { av }
            }
          }
        }
      } else {
        let k: usize = (sy1 - sy0) * (sx1 - sx0)
        if k > 16usize { ok[0usize] = 0u8; return false }
        let ku: u32 = k as u32
        let kmask: u64 = (1u64 << (ku as u64)) - 1u64
        for j in 0usize..k { abs_blk[j] = 0u32; sgn_blk[j] = 0u32 }
        let mut sig_mask: u32 = 0u32
        let mut bp: u32 = b_bp
        while bp > 0u32 {
          bp = bp - 1u32
          while b < ku && p < end {
            a = a | ((src[p] as u64) << (b as u64))
            p = p + 1usize; b = b + 8u32
          }
          if b < ku { ok[0usize] = 0u8; return false }
          let cur_bits: u32 = (a & kmask) as u32
          a = a >> (ku as u64); b = b - ku
          let new_sig: u32 = cur_bits & (sig_mask ^ 65535u32)
          let bit_val: u32 = 1u32 << bp
          if new_sig != 0u32 {
            let mut sc: u32 = 0u32
            let mut tns: u32 = new_sig
            while tns != 0u32 { tns = tns & (tns - 1u32); sc = sc + 1u32 }
            while b < sc && p < end {
              a = a | ((src[p] as u64) << (b as u64))
              p = p + 1usize; b = b + 8u32
            }
            if b < sc { ok[0usize] = 0u8; return false }
            let mut signs: u32 = (a & ((1u64 << (sc as u64)) - 1u64)) as u32
            a = a >> (sc as u64); b = b - sc
            for j in 0usize..k {
              let jm: u32 = 1u32 << (j as u32)
              if (cur_bits & jm) != 0u32 {
                abs_blk[j] = abs_blk[j] | bit_val
                if (new_sig & jm) != 0u32 {
                  sgn_blk[j] = signs & 1u32
                  signs = signs >> 1u32
                }
              }
            }
          } else if cur_bits != 0u32 {
            for j in 0usize..k {
              if ((cur_bits >> (j as u32)) & 1u32) != 0u32 {
                abs_blk[j] = abs_blk[j] | bit_val
              }
            }
          }
          sig_mask = sig_mask | cur_bits
        }
        let mut j: usize = 0usize
        for y in sy0..sy1 {
          let row: usize = y * stride
          for x in sx0..sx1 {
            let av: i32 = abs_blk[j] as i32
            plane[row + x] = if sgn_blk[j] != 0u32 { -av } else { av }
            j = j + 1usize
          }
        }
      }
      bidx = bidx + 1usize
      bx = bx + 1usize
      if bx == bx_cnt { bx = 0usize; by = by + 1usize }
    }
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
  true
}

fn encode_plane_subbands(
  plane: &[i32],
  w: usize,
  h: usize,
  levels: usize,
  out: &mut [u8],
  pos: &mut [usize],
  acc: &mut [u64],
  nb: &mut [u32],
  abs_blk: &mut [u32],
  sgn_blk: &mut [u32],
  stats: &mut [u64]
) -> bool
  requires w * h <= plane.len() && pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize && abs_blk.len() >= 16usize && sgn_blk.len() >= 16usize && stats.len() >= 2usize
{
  region er {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in er
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in er
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return false }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    if actual >= lws.len() || actual >= lhs.len() { return false }
    let ll_w: usize = lws[actual]
    let ll_h: usize = lhs[actual]
    if (0usize + ll_h) * w > plane.len() || (0usize + ll_w) > w { return false }
    if !encode_subband(plane, w, 0usize, 0usize, ll_w, ll_h, out, pos, acc, nb, abs_blk, sgn_blk, stats) {
      return false
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      let lv1: usize = lv + 1usize
      if lv >= lws.len() || lv >= lhs.len() || lv1 >= lws.len() || lv1 >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      let nw: usize = lws[lv1]
      let nh: usize = lhs[lv1]
      if cw > nw {
        if (0usize + nh) * w > plane.len() || (nw + (cw - nw)) > w { return false }
        if !encode_subband(plane, w, nw, 0usize, cw - nw, nh, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return false }
      }
      if ch > nh {
        if (nh + (ch - nh)) * w > plane.len() || (0usize + nw) > w { return false }
        if !encode_subband(plane, w, 0usize, nh, nw, ch - nh, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return false }
      }
      if cw > nw && ch > nh {
        if (nh + (ch - nh)) * w > plane.len() || (nw + (cw - nw)) > w { return false }
        if !encode_subband(plane, w, nw, nh, cw - nw, ch - nh, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return false }
      }
    }
    true
  }
}

fn decode_plane_subbands(
  plane: &mut [i32],
  w: usize,
  h: usize,
  levels: usize,
  src: &[u8],
  end: usize,
  pos: &mut [usize],
  acc: &mut [u64],
  nb: &mut [u32],
  ok: &mut [u8],
  abs_blk: &mut [u32],
  sgn_blk: &mut [u32]
) -> bool
  requires w * h <= plane.len() && end <= src.len() && pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize && ok.len() >= 1usize && abs_blk.len() >= 16usize && sgn_blk.len() >= 16usize
{
  region dr {
    let mut lws = alloc<usize>(MAX_LEVELS + 1usize) in dr
    let mut lhs = alloc<usize>(MAX_LEVELS + 1usize) in dr
    lws[0usize] = w
    lhs[0usize] = h
    let mut actual: usize = 0usize
    if levels > MAX_LEVELS { return false }
    for l in 0usize..levels {
      let l1: usize = l + 1usize
      if l >= lws.len() || l >= lhs.len() || l1 >= lws.len() || l1 >= lhs.len() { break }
      if lws[l] <= 1usize && lhs[l] <= 1usize { break }
      lws[l1] = (lws[l] + 1usize) / 2usize
      lhs[l1] = (lhs[l] + 1usize) / 2usize
      actual = l1
    }
    if actual >= lws.len() || actual >= lhs.len() { return false }
    let ll_w: usize = lws[actual]
    let ll_h: usize = lhs[actual]
    if (0usize + ll_h) * w > plane.len() || (0usize + ll_w) > w { return false }
    if !decode_subband(plane, w, 0usize, 0usize, ll_w, ll_h, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) {
      return false
    }
    let mut lv: usize = actual
    while lv > 0usize {
      lv = lv - 1usize
      let lv1: usize = lv + 1usize
      if lv >= lws.len() || lv >= lhs.len() || lv1 >= lws.len() || lv1 >= lhs.len() { break }
      let cw: usize = lws[lv]
      let ch: usize = lhs[lv]
      let nw: usize = lws[lv1]
      let nh: usize = lhs[lv1]
      if cw > nw {
        if (0usize + nh) * w > plane.len() || (nw + (cw - nw)) > w { return false }
        if !decode_subband(plane, w, nw, 0usize, cw - nw, nh, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return false }
      }
      if ch > nh {
        if (nh + (ch - nh)) * w > plane.len() || (0usize + nw) > w { return false }
        if !decode_subband(plane, w, 0usize, nh, nw, ch - nh, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return false }
      }
      if cw > nw && ch > nh {
        if (nh + (ch - nh)) * w > plane.len() || (nw + (cw - nw)) > w { return false }
        if !decode_subband(plane, w, nw, nh, cw - nw, ch - nh, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return false }
      }
    }
    true
  }
}

// ============================================================================
// Section 6: Full PWV1 Encode / Decode + Quality Metrics (PSNR & SSIM)
// ============================================================================
// Pixel layout: packed u32 = (A<<24) | (R<<16) | (G<<8) | B

fn pwv_parse_header(src: &[u8], len: usize, crc_tbl: &[u32], hdr: &mut [usize]) -> i64
  requires crc_tbl.len() >= 256usize && hdr.len() >= 8usize
{
  if len < HDR_SIZE || len > src.len() || src.len() < 8usize { return ERR_TRUNCATED }
  if src[0usize] != 80u8 || src[1usize] != 87u8 || src[2usize] != 86u8 || src[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u8 = src[4usize]
  let mode: u8 = src[5usize]
  let levels: usize = src[6usize] as usize
  let ctx: u8 = src[7usize]
  if ver != 1u8 || mode > 1u8 || levels == 0usize || levels > MAX_LEVELS || ctx > 1u8 {
    return ERR_BAD_HEADER
  }
  let w: usize = load_le32(src, 8usize) as usize
  let h: usize = load_le32(src, 12usize) as usize
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM || w * h > MAX_PIXELS {
    return ERR_BAD_DIMS
  }
  let qstep_x256: usize = load_le32(src, 16usize) as usize
  if mode == MODE_53 && qstep_x256 != 0usize { return ERR_BAD_HEADER }
  if mode == MODE_97 && (qstep_x256 == 0usize || qstep_x256 > 16777216usize) { return ERR_BAD_HEADER }
  let pay_len: usize = load_le32(src, 20usize) as usize
  let pay_crc: u32 = load_le32(src, 24usize)
  let hdr_crc: u32 = load_le32(src, 28usize)
  if crc32_range(crc_tbl, src, 0usize, 28usize) != hdr_crc { return ERR_BAD_CRC }
  if HDR_SIZE + pay_len > len { return ERR_TRUNCATED }
  if HDR_SIZE + pay_len < len { return ERR_TRAILING }
  if crc32_range(crc_tbl, src, HDR_SIZE, HDR_SIZE + pay_len) != pay_crc { return ERR_BAD_CRC }

  hdr[0usize] = mode as usize
  hdr[1usize] = levels
  hdr[2usize] = w
  hdr[3usize] = h
  hdr[4usize] = qstep_x256
  hdr[5usize] = pay_len
  hdr[6usize] = ctx as usize
  hdr[7usize] = pay_crc as usize
  ERR_OK
}

fn pwv_encode_mem(
  px: &[u32],
  w: usize,
  h: usize,
  mode: u8,
  levels: usize,
  qstep_x256: u32,
  crc_tbl: &[u32],
  out: &mut [u8],
  stats: &mut [u64]
) -> i64
  requires crc_tbl.len() >= 256usize && stats.len() >= 2usize
{
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM || w * h > MAX_PIXELS { return ERR_BAD_DIMS }
  let n: usize = w * h
  if n > px.len() || out.len() < HDR_SIZE + 64usize { return ERR_CAPACITY }
  if levels == 0usize || levels > MAX_LEVELS || mode > 1u8 { return ERR_BAD_HEADER }
  if mode == MODE_53 && qstep_x256 != 0u32 { return ERR_BAD_HEADER }
  if mode == MODE_97 && qstep_x256 == 0u32 { return ERR_BAD_HEADER }

  stats[0usize] = 0u64
  stats[1usize] = 0u64

  region er {
    let mut pos = alloc<usize>(1usize) in er
    let mut acc = alloc<u64>(1usize) in er
    let mut nb = alloc<u32>(1usize) in er
    let mut abs_blk = alloc<u32>(16usize) in er
    let mut sgn_blk = alloc<u32>(16usize) in er
    pos[0usize] = HDR_SIZE
    acc[0usize] = 0u64
    nb[0usize] = 0u32

    if mode == MODE_53 {
      let mut c0 = alloc<i32>(n) in er
      let mut c1 = alloc<i32>(n) in er
      let mut c2 = alloc<i32>(n) in er
      let mut c3 = alloc<i32>(n) in er
      let mut sbuf = alloc<i32>(w) in er
      let mut dbuf = alloc<i32>(w) in er
      let mut srows = alloc<i32>(n) in er
      let mut drows = alloc<i32>(n) in er
      if w * h > c0.len() || w * h > c1.len() || w * h > c2.len() || w * h > c3.len() || w * h > srows.len() || w * h > drows.len() {
        return ERR_CAPACITY
      }

      // RCT forward
      for i in 0usize..n {
        let p: u32 = px[i]
        let a: i32 = ((p >> 24u32) & 255u32) as i32
        let r: i32 = ((p >> 16u32) & 255u32) as i32
        let g: i32 = ((p >> 8u32) & 255u32) as i32
        let b: i32 = (p & 255u32) as i32
        c0[i] = floor_div4(r + 2i32 * g + b) - 128i32
        c1[i] = b - g
        c2[i] = r - g
        c3[i] = a - 128i32
      }

      dwt53_2d_fwd(c0, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_fwd(c1, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_fwd(c2, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_fwd(c3, w, h, levels, sbuf, dbuf, srows, drows)

      if !encode_plane_subbands(c0, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }
      if !encode_plane_subbands(c1, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }
      if !encode_plane_subbands(c2, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }
      if !encode_plane_subbands(c3, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }
    } else {
      let mut f0 = alloc<f64>(n) in er
      let mut f1 = alloc<f64>(n) in er
      let mut f2 = alloc<f64>(n) in er
      let mut f3 = alloc<f64>(n) in er
      let mut qbuf = alloc<i32>(n) in er
      let mut sbuf = alloc<f64>(w) in er
      let mut dbuf = alloc<f64>(w) in er
      let mut srows = alloc<f64>(n) in er
      let mut drows = alloc<f64>(n) in er
      if w * h > f0.len() || w * h > f1.len() || w * h > f2.len() || w * h > f3.len() || w * h > qbuf.len() || w * h > srows.len() || w * h > drows.len() {
        return ERR_CAPACITY
      }
      let base_q: f64 = (qstep_x256 as f64) / 256.0

      // ICT forward
      for i in 0usize..n {
        let p: u32 = px[i]
        let a: f64 = (((p >> 24u32) & 255u32) as f64) - 128.0
        let r: f64 = (((p >> 16u32) & 255u32) as f64) - 128.0
        let g: f64 = (((p >> 8u32) & 255u32) as f64) - 128.0
        let b: f64 = ((p & 255u32) as f64) - 128.0
        f0[i] = 0.299 * r + 0.587 * g + 0.114 * b
        f1[i] = -0.16875 * r - 0.33126 * g + 0.5 * b
        f2[i] = 0.5 * r - 0.41869 * g - 0.08131 * b
        f3[i] = a
      }

      dwt97_2d_fwd(f0, w, h, levels, sbuf, dbuf, srows, drows)
      quant_plane_97(f0, qbuf, w, h, levels, base_q, 0usize)
      if !encode_plane_subbands(qbuf, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }

      dwt97_2d_fwd(f1, w, h, levels, sbuf, dbuf, srows, drows)
      quant_plane_97(f1, qbuf, w, h, levels, base_q, 1usize)
      if !encode_plane_subbands(qbuf, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }

      dwt97_2d_fwd(f2, w, h, levels, sbuf, dbuf, srows, drows)
      quant_plane_97(f2, qbuf, w, h, levels, base_q, 2usize)
      if !encode_plane_subbands(qbuf, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }

      dwt97_2d_fwd(f3, w, h, levels, sbuf, dbuf, srows, drows)
      quant_plane_97(f3, qbuf, w, h, levels, base_q, 3usize)
      if !encode_plane_subbands(qbuf, w, h, levels, out, pos, acc, nb, abs_blk, sgn_blk, stats) { return ERR_CAPACITY }
    }

    if !bw_flush(out, pos, acc, nb) { return ERR_CAPACITY }
    let total_len: usize = pos[0usize]
    let pay_len: usize = total_len - HDR_SIZE
    let pay_crc: u32 = crc32_range(crc_tbl, out, HDR_SIZE, total_len)

    if out.len() < 8usize { return ERR_CAPACITY }
    out[0usize] = 80u8; out[1usize] = 87u8; out[2usize] = 86u8; out[3usize] = 49u8
    out[4usize] = 1u8
    out[5usize] = mode
    out[6usize] = levels as u8
    out[7usize] = 1u8
    store_le32(out, 8usize, w as u32)
    store_le32(out, 12usize, h as u32)
    store_le32(out, 16usize, qstep_x256)
    store_le32(out, 20usize, pay_len as u32)
    store_le32(out, 24usize, pay_crc)
    let hdr_crc: u32 = crc32_range(crc_tbl, out, 0usize, 28usize)
    store_le32(out, 28usize, hdr_crc)
    total_len as i64
  }
}

fn pwv_decode_mem(
  src: &[u8],
  len: usize,
  crc_tbl: &[u32],
  px_out: &mut [u32],
  hdr_out: &mut [usize]
) -> i64
  requires crc_tbl.len() >= 256usize && hdr_out.len() >= 8usize
{
  let hrc: i64 = pwv_parse_header(src, len, crc_tbl, hdr_out)
  if hrc < 0i64 { return hrc }
  let mode: u8 = hdr_out[0usize] as u8
  let levels: usize = hdr_out[1usize]
  let w: usize = hdr_out[2usize]
  let h: usize = hdr_out[3usize]
  let qstep_x256: usize = hdr_out[4usize]
  let pay_len: usize = hdr_out[5usize]
  let n: usize = w * h
  if n > px_out.len() { return ERR_CAPACITY }

  region dr {
    let mut pos = alloc<usize>(1usize) in dr
    let mut acc = alloc<u64>(1usize) in dr
    let mut nb = alloc<u32>(1usize) in dr
    let mut ok = alloc<u8>(1usize) in dr
    let mut abs_blk = alloc<u32>(16usize) in dr
    let mut sgn_blk = alloc<u32>(16usize) in dr
    pos[0usize] = HDR_SIZE
    acc[0usize] = 0u64
    nb[0usize] = 0u32
    ok[0usize] = 1u8
    let end: usize = HDR_SIZE + pay_len
    if end > src.len() { return ERR_TRUNCATED }

    if mode == MODE_53 {
      let mut c0 = alloc<i32>(n) in dr
      let mut c1 = alloc<i32>(n) in dr
      let mut c2 = alloc<i32>(n) in dr
      let mut c3 = alloc<i32>(n) in dr
      let mut sbuf = alloc<i32>(w) in dr
      let mut dbuf = alloc<i32>(w) in dr
      let mut srows = alloc<i32>(n) in dr
      let mut drows = alloc<i32>(n) in dr
      if w * h > c0.len() || w * h > c1.len() || w * h > c2.len() || w * h > c3.len() || w * h > srows.len() || w * h > drows.len() {
        return ERR_CAPACITY
      }

      if !decode_plane_subbands(c0, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      if !decode_plane_subbands(c1, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      if !decode_plane_subbands(c2, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      if !decode_plane_subbands(c3, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      if pos[0usize] != end || acc[0usize] != 0u64 { return ERR_BAD_STREAM }

      dwt53_2d_inv(c0, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_inv(c1, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_inv(c2, w, h, levels, sbuf, dbuf, srows, drows)
      dwt53_2d_inv(c3, w, h, levels, sbuf, dbuf, srows, drows)

      // RCT inverse
      for i in 0usize..n {
        let y: i32 = c0[i] + 128i32
        let cb: i32 = c1[i]
        let cr: i32 = c2[i]
        let g: i32 = y - floor_div4(cb + cr)
        let r: i32 = cr + g
        let b: i32 = cb + g
        let a: i32 = c3[i] + 128i32
        px_out[i] = ((clamp_u8_i32(a) as u32) << 24u32) | ((clamp_u8_i32(r) as u32) << 16u32) | ((clamp_u8_i32(g) as u32) << 8u32) | (clamp_u8_i32(b) as u32)
      }
    } else {
      let mut f0 = alloc<f64>(n) in dr
      let mut f1 = alloc<f64>(n) in dr
      let mut f2 = alloc<f64>(n) in dr
      let mut f3 = alloc<f64>(n) in dr
      let mut qbuf = alloc<i32>(n) in dr
      let mut sbuf = alloc<f64>(w) in dr
      let mut dbuf = alloc<f64>(w) in dr
      let mut srows = alloc<f64>(n) in dr
      let mut drows = alloc<f64>(n) in dr
      if w * h > f0.len() || w * h > f1.len() || w * h > f2.len() || w * h > f3.len() || w * h > qbuf.len() || w * h > srows.len() || w * h > drows.len() {
        return ERR_CAPACITY
      }
      let base_q: f64 = (qstep_x256 as f64) / 256.0

      if !decode_plane_subbands(qbuf, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      dequant_plane_97(qbuf, f0, w, h, levels, base_q, 0usize)
      dwt97_2d_inv(f0, w, h, levels, sbuf, dbuf, srows, drows)

      if !decode_plane_subbands(qbuf, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      dequant_plane_97(qbuf, f1, w, h, levels, base_q, 1usize)
      dwt97_2d_inv(f1, w, h, levels, sbuf, dbuf, srows, drows)

      if !decode_plane_subbands(qbuf, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      dequant_plane_97(qbuf, f2, w, h, levels, base_q, 2usize)
      dwt97_2d_inv(f2, w, h, levels, sbuf, dbuf, srows, drows)

      if !decode_plane_subbands(qbuf, w, h, levels, src, end, pos, acc, nb, ok, abs_blk, sgn_blk) { return ERR_BAD_STREAM }
      if pos[0usize] != end || acc[0usize] != 0u64 { return ERR_BAD_STREAM }
      dequant_plane_97(qbuf, f3, w, h, levels, base_q, 3usize)
      dwt97_2d_inv(f3, w, h, levels, sbuf, dbuf, srows, drows)

      // ICT inverse
      for i in 0usize..n {
        let y: f64 = f0[i]
        let cb: f64 = f1[i]
        let cr: f64 = f2[i]
        let a: f64 = f3[i] + 128.0
        let r: f64 = y + 1.402 * cr + 128.0
        let g: f64 = y - 0.34413 * cb - 0.71414 * cr + 128.0
        let b: f64 = y + 1.772 * cb + 128.0
        px_out[i] = ((round_clamp_u8(a) as u32) << 24u32) | ((round_clamp_u8(r) as u32) << 16u32) | ((round_clamp_u8(g) as u32) << 8u32) | (round_clamp_u8(b) as u32)
      }
    }
    ERR_OK
  }
}

fn compute_psnr_rgb(a: &[u32], b: &[u32], n: usize) -> f64 {
  if n == 0usize || n > a.len() || n > b.len() { return 0.0 }
  let mut sse: f64 = 0.0
  for i in 0usize..n {
    let pa: u32 = a[i]
    let pb: u32 = b[i]
    let dr: f64 = (((pa >> 16u32) & 255u32) as f64) - (((pb >> 16u32) & 255u32) as f64)
    let dg: f64 = (((pa >> 8u32) & 255u32) as f64) - (((pb >> 8u32) & 255u32) as f64)
    let db: f64 = ((pa & 255u32) as f64) - ((pb & 255u32) as f64)
    sse = sse + dr * dr + dg * dg + db * db
  }
  if sse == 0.0 { return 99.99 }
  let mse: f64 = sse / ((n * 3usize) as f64)
  10.0 * log10_f64(65025.0 / mse)
}

fn compute_ssim_luma(a: &[u32], b: &[u32], w: usize, h: usize) -> f64 {
  let n: usize = w * h
  if n == 0usize || n > a.len() || n > b.len() { return 0.0 }
  let c1: f64 = 6.5025
  let c2: f64 = 58.5225
  let bx_cnt: usize = if w >= 8usize { w / 8usize } else { 1usize }
  let by_cnt: usize = if h >= 8usize { h / 8usize } else { 1usize }
  let bw: usize = if w >= 8usize { 8usize } else { w }
  let bh: usize = if h >= 8usize { 8usize } else { h }
  let cnt: f64 = (bw * bh) as f64
  let mut ssim_sum: f64 = 0.0
  let mut nblk: usize = 0usize

  for by in 0usize..by_cnt {
    let y0: usize = by * bh
    for bx in 0usize..bx_cnt {
      let x0: usize = bx * bw
      let mut sx: f64 = 0.0
      let mut sy: f64 = 0.0
      let mut sxx: f64 = 0.0
      let mut syy: f64 = 0.0
      let mut sxy: f64 = 0.0
      for y in y0..(y0 + bh) {
        let row: usize = y * w
        for x in x0..(x0 + bw) {
          let pa: u32 = a[row + x]
          let pb: u32 = b[row + x]
          let la: f64 = 0.299 * (((pa >> 16u32) & 255u32) as f64) + 0.587 * (((pa >> 8u32) & 255u32) as f64) + 0.114 * ((pa & 255u32) as f64)
          let lb: f64 = 0.299 * (((pb >> 16u32) & 255u32) as f64) + 0.587 * (((pb >> 8u32) & 255u32) as f64) + 0.114 * ((pb & 255u32) as f64)
          sx = sx + la
          sy = sy + lb
          sxx = sxx + la * la
          syy = syy + lb * lb
          sxy = sxy + la * lb
        }
      }
      let mx: f64 = sx / cnt
      let my: f64 = sy / cnt
      let mut vx: f64 = sxx / cnt - mx * mx
      let mut vy: f64 = syy / cnt - my * my
      if vx < 0.0 { vx = 0.0 }
      if vy < 0.0 { vy = 0.0 }
      let vxy: f64 = sxy / cnt - mx * my
      let num: f64 = (2.0 * mx * my + c1) * (2.0 * vxy + c2)
      let den: f64 = (mx * mx + my * my + c1) * (vx + vy + c2)
      ssim_sum = ssim_sum + num / den
      nblk = nblk + 1usize
    }
  }
  ssim_sum / (nblk as f64)
}

fn pixels_equal(a: &[u32], b: &[u32], n: usize) -> bool {
  if n > a.len() || n > b.len() { return false }
  for i in 0usize..n {
    if a[i] != b[i] { return false }
  }
  true
}

// ============================================================================
// Section 7: PAM / PPM Image I/O
// ============================================================================

fn parse_pnm_token(buf: &[u8], len: usize, off: &mut [usize]) -> i64
  requires off.len() >= 1usize
{
  let mut p: usize = off[0usize]
  while p < len && p < buf.len() {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize }
    else if c == 35u8 {
      while p < len && p < buf.len() && buf[p] != 10u8 { p = p + 1usize }
    } else { break }
  }
  if p >= len || p >= buf.len() { return -1i64 }
  let mut v: i64 = 0i64
  let mut d: usize = 0usize
  while p < len && p < buf.len() && buf[p] >= 48u8 && buf[p] <= 57u8 {
    v = v * 10i64 + ((buf[p] - 48u8) as i64)
    p = p + 1usize
    d = d + 1usize
    if d > 10usize { return -1i64 }
  }
  if d == 0usize { return -1i64 }
  off[0usize] = p
  v
}

fn read_pnm_mem(buf: &[u8], len: usize, px: &mut [u32], info: &mut [usize]) -> bool
  requires info.len() >= 2usize
{
  if len < 10usize || len > buf.len() { return false }
  // P6 PPM
  if buf[0usize] == 80u8 && buf[1usize] == 54u8 {
    region pr {
      let mut off = alloc<usize>(1usize) in pr
      off[0usize] = 2usize
      let w_i: i64 = parse_pnm_token(buf, len, off)
      let h_i: i64 = parse_pnm_token(buf, len, off)
      let mv: i64 = parse_pnm_token(buf, len, off)
      if w_i <= 0i64 || h_i <= 0i64 || mv != 255i64 { return false }
      let w: usize = w_i as usize
      let h: usize = h_i as usize
      if w > MAX_DIM || h > MAX_DIM || w * h > MAX_PIXELS || w * h > px.len() { return false }
      let p: usize = off[0usize] + 1usize
      let n: usize = w * h
      if p + n * 3usize != len { return false }
      let mut bp: usize = p
      for i in 0usize..n {
        let bp1: usize = bp + 1usize
        let bp2: usize = bp + 2usize
        if bp >= buf.len() || bp1 >= buf.len() || bp2 >= buf.len() { return false }
        let r: u32 = buf[bp] as u32
        let g: u32 = buf[bp1] as u32
        let b: u32 = buf[bp2] as u32
        if i < px.len() {
          px[i] = (255u32 << 24u32) | (r << 16u32) | (g << 8u32) | b
        }
        bp = bp + 3usize
      }
      info[0usize] = w
      info[1usize] = h
      return true
    }
  }
  // P7 PAM (RGBA)
  if buf[0usize] == 80u8 && buf[1usize] == 55u8 && buf[2usize] == 10u8 {
    let mut p: usize = 3usize
    let mut w: usize = 0usize
    let mut h: usize = 0usize
    let mut depth: usize = 0usize
    let mut maxv: usize = 0usize
    let mut found_end: bool = false
    while p < len {
      let line_start: usize = p
      while p < len && buf[p] != 10u8 { p = p + 1usize }
      let line_end: usize = p
      if p < len { p = p + 1usize }
      let llen: usize = line_end - line_start
      if llen == 6usize {
        let ls1: usize = line_start + 1usize
        let ls2: usize = line_start + 2usize
        let ls3: usize = line_start + 3usize
        let ls4: usize = line_start + 4usize
        let ls5: usize = line_start + 5usize
        if line_start < buf.len() && ls1 < buf.len() && ls2 < buf.len() && ls3 < buf.len() && ls4 < buf.len() && ls5 < buf.len() {
          if buf[line_start] == 69u8 && buf[ls1] == 78u8 && buf[ls2] == 68u8 && buf[ls3] == 72u8 && buf[ls4] == 68u8 && buf[ls5] == 82u8 {
            found_end = true
            break
          }
        }
      }
      if llen > 6usize {
        let ls5: usize = line_start + 5usize
        if line_start < buf.len() && ls5 < buf.len() && buf[line_start] == 87u8 && buf[ls5] == 32u8 {
          let v: i64 = parse_u64_strict(&buf[line_start + 6usize..line_end], llen - 6usize)
          if v <= 0i64 { return false }
          w = v as usize
        } else if llen > 7usize {
          let ls6: usize = line_start + 6usize
          if line_start < buf.len() && ls6 < buf.len() && buf[line_start] == 72u8 && buf[ls6] == 32u8 {
            let v: i64 = parse_u64_strict(&buf[line_start + 7usize..line_end], llen - 7usize)
            if v <= 0i64 { return false }
            h = v as usize
          } else if line_start < buf.len() && ls5 < buf.len() && buf[line_start] == 68u8 && buf[ls5] == 32u8 {
            let v: i64 = parse_u64_strict(&buf[line_start + 6usize..line_end], llen - 6usize)
            if v <= 0i64 { return false }
            depth = v as usize
          } else if line_start < buf.len() && ls6 < buf.len() && buf[line_start] == 77u8 && buf[ls6] == 32u8 {
            let v: i64 = parse_u64_strict(&buf[line_start + 7usize..line_end], llen - 7usize)
            if v <= 0i64 { return false }
            maxv = v as usize
          }
        } else if line_start < buf.len() && ls5 < buf.len() && buf[line_start] == 68u8 && buf[ls5] == 32u8 {
          let v: i64 = parse_u64_strict(&buf[line_start + 6usize..line_end], llen - 6usize)
          if v <= 0i64 { return false }
          depth = v as usize
        }
      }
    }
    if !found_end || w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM || w * h > MAX_PIXELS || maxv != 255usize || (depth != 3usize && depth != 4usize) {
      return false
    }
    let n: usize = w * h
    if n > px.len() || p + n * depth != len { return false }
    if depth == 4usize {
      let mut bp: usize = p
      for i in 0usize..n {
        let bp1: usize = bp + 1usize
        let bp2: usize = bp + 2usize
        let bp3: usize = bp + 3usize
        if bp >= buf.len() || bp1 >= buf.len() || bp2 >= buf.len() || bp3 >= buf.len() { return false }
        let r: u32 = buf[bp] as u32
        let g: u32 = buf[bp1] as u32
        let b: u32 = buf[bp2] as u32
        let a: u32 = buf[bp3] as u32
        px[i] = (a << 24u32) | (r << 16u32) | (g << 8u32) | b
        bp = bp + 4usize
      }
    } else {
      let mut bp: usize = p
      for i in 0usize..n {
        let bp1: usize = bp + 1usize
        let bp2: usize = bp + 2usize
        if bp >= buf.len() || bp1 >= buf.len() || bp2 >= buf.len() { return false }
        let r: u32 = buf[bp] as u32
        let g: u32 = buf[bp1] as u32
        let b: u32 = buf[bp2] as u32
        px[i] = (255u32 << 24u32) | (r << 16u32) | (g << 8u32) | b
        bp = bp + 3usize
      }
    }
    info[0usize] = w
    info[1usize] = h
    return true
  }
  false
}

fn append_str_buf(dst: &mut [u8], p: usize, s: str) -> usize {
  let n: usize = s.len()
  if p + n > dst.len() { return p }
  for i in 0usize..n { dst[p + i] = str_byte(s, i) }
  p + n
}

fn append_u64_buf(dst: &mut [u8], p: usize, v: u64) -> usize {
  let mut tmp: u64 = v
  let mut digits: usize = 0usize
  let start: usize = p
  if tmp == 0u64 {
    if p < dst.len() { dst[p] = 48u8 }
    return p + 1usize
  }
  while tmp > 0u64 {
    let dst_i: usize = p + digits
    if dst_i >= dst.len() { break }
    dst[dst_i] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
    digits = digits + 1usize
  }
  for i in 0usize..(digits / 2usize) {
    let li: usize = start + i
    let ri: usize = start + digits - 1usize - i
    if li < dst.len() && ri < dst.len() {
      let t: u8 = dst[li]
      dst[li] = dst[ri]
      dst[ri] = t
    }
  }
  start + digits
}

fn write_pam_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool {
  let n: usize = w * h
  if n > px.len() { return false }
  region wr {
    let mut buf = alloc<u8>(n * 4usize + 128usize) in wr
    let mut p: usize = 0usize
    p = append_str_buf(buf, p, "P7\nWIDTH ")
    p = append_u64_buf(buf, p, w as u64)
    p = append_str_buf(buf, p, "\nHEIGHT ")
    p = append_u64_buf(buf, p, h as u64)
    p = append_str_buf(buf, p, "\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n")
    for i in 0usize..n {
      let c: u32 = px[i]
      buf[p] = ((c >> 16u32) & 255u32) as u8
      buf[p + 1usize] = ((c >> 8u32) & 255u32) as u8
      buf[p + 2usize] = (c & 255u32) as u8
      buf[p + 3usize] = ((c >> 24u32) & 255u32) as u8
      p = p + 4usize
    }
    write_file_bytes(path_z, buf, p)
  }
}

fn write_ppm_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool {
  let n: usize = w * h
  if n > px.len() { return false }
  region wr {
    let mut buf = alloc<u8>(n * 3usize + 64usize) in wr
    let mut p: usize = 0usize
    p = append_str_buf(buf, p, "P6\n")
    p = append_u64_buf(buf, p, w as u64)
    p = append_str_buf(buf, p, " ")
    p = append_u64_buf(buf, p, h as u64)
    p = append_str_buf(buf, p, "\n255\n")
    for i in 0usize..n {
      let c: u32 = px[i]
      buf[p] = ((c >> 16u32) & 255u32) as u8
      buf[p + 1usize] = ((c >> 8u32) & 255u32) as u8
      buf[p + 2usize] = (c & 255u32) as u8
      p = p + 3usize
    }
    write_file_bytes(path_z, buf, p)
  }
}

// ============================================================================
// Section 8: Pure-Phase RGBA8 DEFLATE PNG Encoder
// ============================================================================

fn bitrev(v: u32, n: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0usize..(n as usize) {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len() { return 1u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut blk: usize = len - i
    if blk > 5552usize { blk = 5552usize }
    let end_i: usize = i + blk
    for k in i..end_i {
      s1 = s1 + (buf[k] as u32)
      s2 = s2 + s1
    }
    i = end_i
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn write_u32_be(out: &mut [u8], pos: usize, v: u32) -> () {
  if pos + 3usize < out.len() {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
    out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
    out[pos + 3usize] = (v & 255u32) as u8
  }
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u32, n: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | ((val as u64) << (nb[0usize] as u64))
  let mut b: u32 = nb[0usize] + n
  let mut p: usize = pos[0usize]
  let olen: usize = out.len()
  while b >= 8u32 {
    if p < olen { out[p] = (a & 255u64) as u8 }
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
    png_bw_put(out, pos, acc, nb, bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut lcode: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lval: u32 = 0u32
  if mlen <= 10usize { lcode = 257u32 + (mlen - 3usize) as u32 }
  else if mlen <= 18usize { lcode = 265u32 + ((mlen - 11usize) / 2usize) as u32; lextra = 1u32; lval = ((mlen - 11usize) & 1usize) as u32 }
  else if mlen <= 34usize { lcode = 269u32 + ((mlen - 19usize) / 4usize) as u32; lextra = 2u32; lval = ((mlen - 19usize) & 3usize) as u32 }
  else if mlen <= 66usize { lcode = 273u32 + ((mlen - 35usize) / 8usize) as u32; lextra = 3u32; lval = ((mlen - 35usize) & 7usize) as u32 }
  else if mlen <= 130usize { lcode = 277u32 + ((mlen - 67usize) / 16usize) as u32; lextra = 4u32; lval = ((mlen - 67usize) & 15usize) as u32 }
  else if mlen <= 257usize { lcode = 281u32 + ((mlen - 131usize) / 32usize) as u32; lextra = 5u32; lval = ((mlen - 131usize) & 31usize) as u32 }
  else { lcode = 285u32 }
  deflate_emit_lit(out, pos, acc, nb, lcode)
  if lextra > 0u32 { png_bw_put(out, pos, acc, nb, lval, lextra) }

  let mut dcode: u32 = 0u32
  let mut dextra: u32 = 0u32
  let mut dval: u32 = 0u32
  if dist <= 4usize { dcode = (dist - 1usize) as u32 }
  else {
    let mut base: usize = 5usize
    let mut span: usize = 2usize
    let mut eb: u32 = 1u32
    let mut dc: u32 = 4u32
    while dist >= base + span * 2usize {
      base = base + span * 2usize
      span = span * 2usize
      eb = eb + 1u32
      dc = dc + 2u32
    }
    if dist < base + span { dcode = dc; dextra = eb; dval = (dist - base) as u32 }
    else { dcode = dc + 1u32; dextra = eb; dval = (dist - base - span) as u32 }
  }
  png_bw_put(out, pos, acc, nb, bitrev(dcode, 5u32), 5u32)
  if dextra > 0u32 { png_bw_put(out, pos, acc, nb, dval, dextra) }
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
      if dst_row < fbuf.len() { fbuf[dst_row] = 1u8 }
      for bx in 0usize..row_bytes {
        let s_cur: usize = src_row + bx
        let cur: i32 = if s_cur < rgba.len() { rgba[s_cur] as i32 } else { 0i32 }
        let lf: i32 = if bx >= 4usize && s_cur >= 4usize {
          let s_lf: usize = s_cur - 4usize
          if s_lf < rgba.len() { rgba[s_lf] as i32 } else { 0i32 }
        } else { 0i32 }
        let d_idx: usize = dst_row + 1usize + bx
        if d_idx < fbuf.len() {
          fbuf[d_idx] = ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 8usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    if p + 4usize > out.len() { return -1i64 }
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
      out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8
    }
    p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize
    let q2: usize = p + 2usize
    let q3: usize = p + 3usize
    let q4: usize = p + 4usize
    if p < out.len() && q1 < out.len() && q2 < out.len() && q3 < out.len() && q4 < out.len() {
      out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8
    }
    p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    let r1: usize = p + 1usize
    let r2: usize = p + 2usize
    let r3: usize = p + 3usize
    if p < out.len() && r1 < out.len() && r2 < out.len() && r3 < out.len() {
      out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8
    }
    p = p + 4usize
    let zlib_start: usize = p
    let z1: usize = p + 1usize
    if p < out.len() && z1 < out.len() { out[p] = 120u8; out[z1] = 1u8 }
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
        if i1 >= fbuf.len() || i2 >= fbuf.len() { break }
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i1], fbuf[i2])
        let mut cand: i32 = if hv < head.len() { head[hv] } else { -1i32 }
        prev[i & 32767usize] = cand
        if hv < head.len() { head[hv] = i as i32 }
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m {
            let cur_i: usize = i + m1
            if cur_i == 0usize || cur_i >= fbuf.len() { break }
            let prv_i: usize = cur_i - 1usize
            if prv_i >= fbuf.len() || fbuf[cur_i] != fbuf[prv_i] { break }
            m1 = m1 + 1usize
          }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m {
            let cur_i: usize = i + m4
            if cur_i < 4usize || cur_i >= fbuf.len() { break }
            let prv_i: usize = cur_i - 4usize
            if prv_i >= fbuf.len() || fbuf[cur_i] != fbuf[prv_i] { break }
            m4 = m4 + 1usize
          }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          let c1: usize = cpos + 1usize
          let c2: usize = cpos + 2usize
          if c2 >= fbuf.len() || c1 >= fbuf.len() || cpos >= fbuf.len() { break }
          if fbuf[cpos] == fbuf[i] && fbuf[c1] == fbuf[i1] && fbuf[c2] == fbuf[i2] {
            let mut ml: usize = 3usize
            while ml < max_m {
              let cm: usize = cpos + ml
              let im: usize = i + ml
              if cm >= fbuf.len() || im >= fbuf.len() || fbuf[cm] != fbuf[im] { break }
              ml = ml + 1usize
            }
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
          let k1: usize = k + 1usize
          let k2: usize = k + 2usize
          if k >= fbuf.len() || k1 >= fbuf.len() || k2 >= fbuf.len() { break }
          let hv2: usize = png_lz_hash3(fbuf[k], fbuf[k1], fbuf[k2])
          if hv2 < head.len() {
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
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    let e1: usize = p + 1usize
    let e2: usize = p + 2usize
    let e3: usize = p + 3usize
    if p < out.len() && e1 < out.len() && e2 < out.len() && e3 < out.len() {
      out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8
    }
    p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn write_png_from_argb(path_z: &[u8], px: &[u32], w: usize, h: usize, crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let n: usize = w * h
  if n > px.len() { return -1i64 }
  region pr {
    let mut rgba = alloc<u8>(n * 4usize) in pr
    for i in 0usize..n {
      let c: u32 = px[i]
      rgba[i * 4usize] = ((c >> 16u32) & 255u32) as u8
      rgba[i * 4usize + 1usize] = ((c >> 8u32) & 255u32) as u8
      rgba[i * 4usize + 2usize] = (c & 255u32) as u8
      rgba[i * 4usize + 3usize] = ((c >> 24u32) & 255u32) as u8
    }
    let mut out = alloc<u8>(n * 4usize + h + 65536usize) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 9: 1600x900 Phase Quantum PNG Visualizer (Subband Pyramid + Heatmap + R-D Curve)
// ============================================================================

fn glyph_row(ch: u8, row: usize) -> u8 {
  // Compact 5x7 uppercase + digits + punctuation bitmap font
  if ch == 65u8 { // A
    if row == 0usize { return 14u8 }; if row == 1usize || row == 2usize { return 17u8 }
    if row == 3usize { return 31u8 }; return 17u8
  }
  if ch == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }; return 17u8
  }
  if ch == 67u8 { // C
    if row == 0usize || row == 6usize { return 14u8 }; if row == 1usize || row == 5usize { return 17u8 }; return 16u8
  }
  if ch == 68u8 { // D
    if row == 0usize || row == 6usize { return 28u8 }; if row == 1usize || row == 5usize { return 18u8 }; return 17u8
  }
  if ch == 69u8 { // E
    if row == 0usize || row == 6usize { return 31u8 }; if row == 3usize { return 28u8 }; return 16u8
  }
  if ch == 70u8 { // F
    if row == 0usize { return 31u8 }; if row == 3usize { return 28u8 }; return 16u8
  }
  if ch == 71u8 { // G
    if row == 0usize || row == 6usize { return 14u8 }; if row == 1usize { return 16u8 }
    if row == 3usize { return 23u8 }; if row == 4usize || row == 5usize { return 17u8 }; return 16u8
  }
  if ch == 72u8 { // H
    if row == 3usize { return 31u8 }; return 17u8
  }
  if ch == 73u8 { // I
    if row == 0usize || row == 6usize { return 14u8 }; return 4u8
  }
  if ch == 74u8 { // J
    if row == 0usize { return 15u8 }; if row == 5usize { return 18u8 }; if row == 6usize { return 12u8 }; return 2u8
  }
  if ch == 75u8 { // K
    if row == 0usize || row == 6usize { return 17u8 }; if row == 1usize || row == 5usize { return 18u8 }
    if row == 2usize || row == 4usize { return 20u8 }; return 24u8
  }
  if ch == 76u8 { // L
    if row == 6usize { return 31u8 }; return 16u8
  }
  if ch == 77u8 { // M
    if row == 0usize { return 17u8 }; if row == 1usize { return 27u8 }; if row == 2usize { return 21u8 }; return 17u8
  }
  if ch == 78u8 { // N
    if row == 1usize { return 25u8 }; if row == 2usize { return 21u8 }; if row == 3usize { return 19u8 }; return 17u8
  }
  if ch == 79u8 { // O
    if row == 0usize || row == 6usize { return 14u8 }; return 17u8
  }
  if ch == 80u8 { // P
    if row == 0usize || row == 3usize { return 30u8 }; if row == 1usize || row == 2usize { return 17u8 }; return 16u8
  }
  if ch == 81u8 { // Q
    if row == 0usize { return 14u8 }; if row == 4usize { return 21u8 }; if row == 5usize { return 18u8 }
    if row == 6usize { return 13u8 }; return 17u8
  }
  if ch == 82u8 { // R
    if row == 0usize || row == 3usize { return 30u8 }; if row == 1usize || row == 2usize { return 17u8 }
    if row == 4usize { return 20u8 }; if row == 5usize { return 18u8 }; return 17u8
  }
  if ch == 83u8 { // S
    if row == 0usize || row == 6usize { return 14u8 }; if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 14u8 }; return 1u8
  }
  if ch == 84u8 { // T
    if row == 0usize { return 31u8 }; return 4u8
  }
  if ch == 85u8 { // U
    if row == 6usize { return 14u8 }; return 17u8
  }
  if ch == 86u8 { // V
    if row <= 3usize { return 17u8 }; if row == 4usize { return 17u8 }; if row == 5usize { return 10u8 }; return 4u8
  }
  if ch == 87u8 { // W
    if row <= 3usize { return 17u8 }; if row == 4usize { return 21u8 }; if row == 5usize { return 27u8 }; return 17u8
  }
  if ch == 88u8 { // X
    if row == 0usize || row == 6usize { return 17u8 }; if row == 1usize || row == 5usize { return 10u8 }
    if row == 2usize || row == 4usize { return 4u8 }; return 4u8
  }
  if ch == 89u8 { // Y
    if row == 0usize || row == 1usize { return 17u8 }; if row == 2usize { return 10u8 }; return 4u8
  }
  if ch == 90u8 { // Z
    if row == 0usize || row == 6usize { return 31u8 }; if row == 1usize { return 2u8 }
    if row == 2usize { return 4u8 }; if row == 3usize { return 8u8 }; if row == 4usize { return 16u8 }; return 16u8
  }
  if ch == 48u8 { // 0
    if row == 0usize || row == 6usize { return 14u8 }; if row == 2usize { return 19u8 }
    if row == 3usize { return 21u8 }; if row == 4usize { return 25u8 }; return 17u8
  }
  if ch == 49u8 { // 1
    if row == 0usize { return 4u8 }; if row == 1usize { return 12u8 }; if row == 6usize { return 14u8 }; return 4u8
  }
  if ch == 50u8 { // 2
    if row == 0usize { return 14u8 }; if row == 1usize || row == 2usize { return 1u8 }
    if row == 3usize { return 14u8 }; if row == 4usize || row == 5usize { return 16u8 }; return 31u8
  }
  if ch == 51u8 { // 3
    if row == 0usize || row == 3usize || row == 6usize { return 30u8 }; return 1u8
  }
  if ch == 52u8 { // 4
    if row <= 2usize { return 17u8 }; if row == 3usize { return 31u8 }; return 1u8
  }
  if ch == 53u8 { // 5
    if row == 0usize { return 31u8 }; if row == 1usize || row == 2usize { return 16u8 }
    if row == 3usize { return 30u8 }; if row == 6usize { return 30u8 }; return 1u8
  }
  if ch == 54u8 { // 6
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; if row <= 2usize { return 16u8 }; return 17u8
  }
  if ch == 55u8 { // 7
    if row == 0usize { return 31u8 }; if row == 1usize { return 2u8 }; if row == 2usize { return 4u8 }; return 8u8
  }
  if ch == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; return 17u8
  }
  if ch == 57u8 { // 9
    if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; if row <= 2usize { return 17u8 }; return 1u8
  }
  if ch == 46u8 { if row == 6usize { return 4u8 }; return 0u8 } // .
  if ch == 58u8 { if row == 2usize || row == 5usize { return 4u8 }; return 0u8 } // :
  if ch == 45u8 { if row == 3usize { return 14u8 }; return 0u8 } // -
  if ch == 47u8 { // /
    if row == 1usize { return 1u8 }; if row == 2usize { return 2u8 }; if row == 3usize { return 4u8 }
    if row == 4usize { return 8u8 }; if row == 5usize { return 16u8 }; return 0u8
  }
  if ch == 37u8 { // %
    if row == 0usize { return 25u8 }; if row == 1usize { return 26u8 }; if row == 3usize { return 4u8 }
    if row == 5usize { return 11u8 }; if row == 6usize { return 19u8 }; return 0u8
  }
  if ch == 40u8 { if row == 0usize || row == 6usize { return 2u8 }; if row == 1usize || row == 5usize { return 4u8 }; return 8u8 } // (
  if ch == 41u8 { if row == 0usize || row == 6usize { return 8u8 }; if row == 1usize || row == 5usize { return 4u8 }; return 2u8 } // )
  if ch == 61u8 { if row == 2usize || row == 4usize { return 14u8 }; return 0u8 } // =
  if ch == 124u8 { return 4u8 } // |
  if ch == 43u8 { if row == 3usize { return 14u8 }; if row == 2usize || row == 4usize { return 4u8 }; return 0u8 } // +
  0u8
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let off: usize = (y * w + x) * 4usize
  if off + 3usize < rgba.len() {
    rgba[off] = r; rgba[off + 1usize] = g; rgba[off + 2usize] = b; rgba[off + 3usize] = 255u8
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  for y in y0..y1 {
    for x in x0..x1 { put_px(rgba, w, h, x, y, r, g, b) }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  if rw < 2usize || rh < 2usize { return }
  for x in x0..(x0 + rw) {
    put_px(rgba, w, h, x, y0, r, g, b)
    put_px(rgba, w, h, x, y0 + rh - 1usize, r, g, b)
  }
  for y in y0..(y0 + rh) {
    put_px(rgba, w, h, x0, y, r, g, b)
    put_px(rgba, w, h, x0 + rw - 1usize, y, r, g, b)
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
  for s in 0usize..((steps + 1i32) as usize) {
    let t: f64 = (s as f64) / (steps as f64)
    let cx: i32 = ((x0_i as f64) + ((x1_i - x0_i) as f64) * t + 0.5) as i32
    let cy: i32 = ((y0_i as f64) + ((y1_i - y0_i) as f64) * t + 0.5) as i32
    let mut oy: i32 = -thick
    while oy <= thick {
      let mut ox: i32 = -thick
      while ox <= thick {
        let px: i32 = cx + ox
        let py: i32 = cy + oy
        if px >= 0i32 && py >= 0i32 { put_px(rgba, w, h, px as usize, py as usize, r, g, b) }
        ox = ox + 1i32
      }
      oy = oy + 1i32
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let gx: usize = x0 + i * 6usize * scale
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

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, buf: &[u8], len: usize, scale: usize, r: u8, g: u8, b: u8) -> () {
  for i in 0usize..len {
    let mut ch: u8 = buf[i]
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let gx: usize = x0 + i * 6usize * scale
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

fn append_fixed2_buf(dst: &mut [u8], p: usize, v100: u64) -> usize {
  let mut q: usize = append_u64_buf(dst, p, v100 / 100u64)
  q = append_str_buf(dst, q, ".")
  let f: u64 = v100 % 100u64
  if f < 10u64 { q = append_str_buf(dst, q, "0") }
  append_u64_buf(dst, q, f)
}

fn quantum_color_map(t_in: f64, rgb_out: &mut [u8]) -> ()
  requires rgb_out.len() >= 3usize
{
  let mut t: f64 = t_in
  if t < 0.0 { t = 0.0 }
  if t > 1.0 { t = 1.0 }
  // Phase Quantum gradient: #070913 -> #2563eb -> #7c3aed -> #a855f7 -> #22d3ee
  let mut r: f64 = 7.0
  let mut g: f64 = 9.0
  let mut b: f64 = 19.0
  if t < 0.33 {
    let u: f64 = t / 0.33
    r = 7.0 + u * (37.0 - 7.0)
    g = 9.0 + u * (99.0 - 9.0)
    b = 19.0 + u * (235.0 - 19.0)
  } else if t < 0.66 {
    let u: f64 = (t - 0.33) / 0.33
    r = 37.0 + u * (168.0 - 37.0)
    g = 99.0 + u * (85.0 - 99.0)
    b = 235.0 + u * (247.0 - 235.0)
  } else {
    let u: f64 = (t - 0.66) / 0.34
    r = 168.0 + u * (34.0 - 168.0)
    g = 85.0 + u * (211.0 - 85.0)
    b = 247.0 + u * (238.0 - 247.0)
  }
  rgb_out[0usize] = round_clamp_u8(r)
  rgb_out[1usize] = round_clamp_u8(g)
  rgb_out[2usize] = round_clamp_u8(b)
}

fn gen_corpus_image(idx: usize, w: usize, h: usize, out: &mut [u32]) -> ()
  requires w * h <= out.len()
{
  let arch: usize = idx % 4usize
  let seed: u32 = (wrapping_mul(idx as u32, 2654435761u32)) ^ 135792468u32
  for y in 0usize..h {
    let row: usize = y * w
    for x in 0usize..w {
      let mut r: i32 = 0i32
      let mut g: i32 = 0i32
      let mut b: i32 = 0i32
      let mut a: i32 = 255i32
      if arch == 0usize {
        // Smooth Phase Quantum orbital rings + radial gradient
        let dx: i32 = (x as i32) - ((w / 2usize) as i32)
        let dy: i32 = (y as i32) - ((h / 2usize) as i32)
        let d2: i32 = (dx * dx + dy * dy) / 64i32
        let ring: i32 = ((d2 + ((seed & 63u32) as i32)) & 63i32)
        let boost: i32 = if ring < 12i32 { (12i32 - ring) * 14i32 } else { 0i32 }
        r = 18i32 + (((x * 90usize) / w) as i32) + boost / 2i32
        g = 24i32 + (((y * 130usize) / h) as i32) + boost
        b = 64i32 + ((((x + y) * 90usize) / (w + h)) as i32) + boost
      } else if arch == 1usize {
        // Sharp geometric wavelet test blocks + diagonal ramps
        let bx: usize = (x / 32usize) + (idx & 3usize)
        let by: usize = (y / 32usize) + ((idx >> 2usize) & 3usize)
        if ((bx + by) & 1usize) == 0usize {
          r = 37i32 + ((x & 31usize) as i32) * 3i32
          g = 99i32 + ((y & 31usize) as i32) * 3i32
          b = 215i32
        } else {
          r = 124i32 + ((y & 31usize) as i32) * 2i32
          g = 58i32 + ((x & 31usize) as i32) * 2i32
          b = 237i32
        }
        if (x % 32usize) == 0usize || (y % 32usize) == 0usize {
          r = 34i32; g = 211i32; b = 238i32
        }
      } else if arch == 2usize {
        // Multi-frequency harmonic wave field + alpha vignette
        let sx: i32 = (((x * 3usize + idx * 7usize) & 63usize) as i32) - 32i32
        let sy: i32 = (((y * 5usize + idx * 11usize) & 63usize) as i32) - 32i32
        let wv: i32 = (sx * sx + sy * sy) / 16i32
        r = 25i32 + wv
        g = 80i32 + ((((x ^ y) + idx * 5usize) & 127usize) as i32)
        b = 140i32 + (wv / 2i32)
        a = 180i32 + (((x + y) & 63usize) as i32)
      } else {
        // Natural-like smooth terrain + fine edge detail
        let tx: i32 = ((x * 200usize) / w) as i32
        let ty: i32 = ((y * 180usize) / h) as i32
        let edge: i32 = if ((x + y * 2usize + idx * 13usize) & 63usize) < 4usize { 60i32 } else { 0i32 }
        r = 30i32 + (tx / 2i32) + edge
        g = 40i32 + (ty / 2i32) + edge / 2i32
        b = 90i32 + ((tx + ty) / 4i32) + edge
      }
      out[row + x] = ((clamp_u8_i32(a) as u32) << 24u32) | ((clamp_u8_i32(r) as u32) << 16u32) | ((clamp_u8_i32(g) as u32) << 8u32) | (clamp_u8_i32(b) as u32)
    }
  }
}

fn render_quantum_png(path_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let W: usize = 1600usize
  let H: usize = 900usize
  let IW: usize = 256usize
  let IH: usize = 256usize
  let IN: usize = IW * IH

  region vr {
    let mut rgba = alloc<u8>(W * H * 4usize) in vr
    // Deep Phase Quantum background #070913
    for i in 0usize..(W * H) {
      rgba[i * 4usize] = 7u8
      rgba[i * 4usize + 1usize] = 9u8
      rgba[i * 4usize + 2usize] = 19u8
      rgba[i * 4usize + 3usize] = 255u8
    }

    // Generate live 256x256 test image
    let mut src_px = alloc<u32>(IN) in vr
    gen_corpus_image(0usize, IW, IH, src_px)
    // Add crisp geometric ring & reticle overlay for rich multi-scale wavelet detail
    for y in 0usize..IH {
      for x in 0usize..IW {
        let dx: i32 = (x as i32) - 128i32
        let dy: i32 = (y as i32) - 128i32
        let r2: i32 = dx * dx + dy * dy
        if (r2 >= 3400i32 && r2 <= 3700i32) || (r2 >= 8200i32 && r2 <= 8600i32) {
          src_px[y * IW + x] = (255u32 << 24u32) | (34u32 << 16u32) | (211u32 << 8u32) | 238u32
        } else if (x == 128usize || y == 128usize) && r2 < 10000i32 {
          src_px[y * IW + x] = (255u32 << 24u32) | (168u32 << 16u32) | (85u32 << 8u32) | 247u32
        }
      }
    }

    // 1. Run live 3-level 5/3 lossless DWT for subband pyramid visualization + lossless encode
    let mut y_plane = alloc<i32>(IN) in vr
    for i in 0usize..IN {
      let p: u32 = src_px[i]
      let r: i32 = ((p >> 16u32) & 255u32) as i32
      let g: i32 = ((p >> 8u32) & 255u32) as i32
      let b: i32 = (p & 255u32) as i32
      y_plane[i] = floor_div4(r + 2i32 * g + b) - 128i32
    }
    let mut sbuf = alloc<i32>(IW) in vr
    let mut dbuf = alloc<i32>(IW) in vr
    let mut srows = alloc<i32>(IN) in vr
    let mut drows = alloc<i32>(IN) in vr
    dwt53_2d_fwd(y_plane, IW, IH, 3usize, sbuf, dbuf, srows, drows)

    let mut enc_buf = alloc<u8>(IN * 6usize + 4096usize) in vr
    let mut dec_px = alloc<u32>(IN) in vr
    let mut hdr = alloc<usize>(8usize) in vr
    let mut st53 = alloc<u64>(2usize) in vr
    let len53: i64 = pwv_encode_mem(src_px, IW, IH, MODE_53, 3usize, 0u32, crc_tbl, enc_buf, st53)
    let _d53: i64 = pwv_decode_mem(enc_buf, len53 as usize, crc_tbl, dec_px, hdr)
    let exact53: bool = pixels_equal(src_px, dec_px, IN)
    let bpp53: f64 = ((len53 as f64) * 8.0) / (IN as f64)

    // 2. Run live CDF 9/7 Rate-Distortion sweep across 7 qsteps
    let mut rd_q = alloc<u32>(7usize) in vr
    rd_q[0usize] = 256u32    // Q=1
    rd_q[1usize] = 512u32    // Q=2
    rd_q[2usize] = 1024u32   // Q=4
    rd_q[3usize] = 2048u32   // Q=8
    rd_q[4usize] = 3072u32   // Q=12
    rd_q[5usize] = 5120u32   // Q=20
    rd_q[6usize] = 8192u32   // Q=32
    let mut rd_bpp = alloc<f64>(7usize) in vr
    let mut rd_psnr = alloc<f64>(7usize) in vr
    let mut rd_ssim = alloc<f64>(7usize) in vr
    let mut dec_q16 = alloc<u32>(IN) in vr
    let mut st97_q16 = alloc<u64>(2usize) in vr
    let mut len97_q16: i64 = 0i64

    for qi in 0usize..7usize {
      let mut st = alloc<u64>(2usize) in vr
      let el: i64 = pwv_encode_mem(src_px, IW, IH, MODE_97, 3usize, rd_q[qi], crc_tbl, enc_buf, st)
      let _dr: i64 = pwv_decode_mem(enc_buf, el as usize, crc_tbl, dec_px, hdr)
      rd_bpp[qi] = ((el as f64) * 8.0) / (IN as f64)
      rd_psnr[qi] = compute_psnr_rgb(src_px, dec_px, IN)
      rd_ssim[qi] = compute_ssim_luma(src_px, dec_px, IW, IH)
      if qi == 4usize {
        for k in 0usize..IN { dec_q16[k] = dec_px[k] }
        st97_q16[0usize] = st[0usize]
        st97_q16[1usize] = st[1usize]
        len97_q16 = el
      }
    }

    // Header Bar
    fill_rect(rgba, W, H, 0usize, 0usize, W, 74usize, 13u8, 18u8, 36u8)
    fill_rect(rgba, W, H, 0usize, 74usize, W, 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 28usize, 16usize, "PHASE WAVELET -- 2D LIFTING DWT CODEC", 3usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, 28usize, 48usize, "LE GALL 5/3 LOSSLESS + CDF 9/7 LOSSY + PROGRESSIVE BITPLANE CODER", 2usize, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, 1260usize, 26usize, "PURE SAFE PHASE", 2usize, 34u8, 211u8, 238u8)

    // Panel 1 (Left): 3-Level Multi-Subband Pyramid (x=24..528, y=92..560)
    fill_rect(rgba, W, H, 24usize, 92usize, 504usize, 468usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 24usize, 92usize, 504usize, 468usize, 37u8, 99u8, 235u8)
    draw_text(rgba, W, H, 40usize, 106usize, "3-LEVEL DWT SUBBAND PYRAMID", 2usize, 34u8, 211u8, 238u8)

    // Render 256x256 pyramid scaled to 384x384 at (84, 144)
    let py_x0: usize = 84usize
    let py_y0: usize = 144usize
    let py_sz: usize = 384usize
    let mut rgb3 = alloc<u8>(3usize) in vr
    for py in 0usize..py_sz {
      let sy: usize = (py * IH) / py_sz
      for px_i in 0usize..py_sz {
        let sx: usize = (px_i * IW) / py_sz
        let v: i32 = y_plane[sy * IW + sx]
        let mut t: f64 = 0.0
        if sx < 32usize && sy < 32usize {
          t = ((v + 128i32) as f64) / 255.0
        } else {
          let av: f64 = if v < 0i32 { (-v) as f64 } else { v as f64 }
          t = sqrt_f64(av / 64.0)
        }
        quantum_color_map(t, rgb3)
        put_px(rgba, W, H, py_x0 + px_i, py_y0 + py, rgb3[0usize], rgb3[1usize], rgb3[2usize])
      }
    }
    // Crisp subband divider lines
    draw_rect_border(rgba, W, H, py_x0, py_y0, py_sz, py_sz, 56u8, 189u8, 248u8)
    // Level 1 split (192)
    draw_line(rgba, W, H, (py_x0 + 192usize) as i32, py_y0 as i32, (py_x0 + 192usize) as i32, (py_y0 + 383usize) as i32, 34u8, 211u8, 238u8, 0i32)
    draw_line(rgba, W, H, py_x0 as i32, (py_y0 + 192usize) as i32, (py_x0 + 383usize) as i32, (py_y0 + 192usize) as i32, 34u8, 211u8, 238u8, 0i32)
    // Level 2 split (96)
    draw_line(rgba, W, H, (py_x0 + 96usize) as i32, py_y0 as i32, (py_x0 + 96usize) as i32, (py_y0 + 191usize) as i32, 168u8, 85u8, 247u8, 0i32)
    draw_line(rgba, W, H, py_x0 as i32, (py_y0 + 96usize) as i32, (py_x0 + 191usize) as i32, (py_y0 + 96usize) as i32, 168u8, 85u8, 247u8, 0i32)
    // Level 3 split (48)
    draw_line(rgba, W, H, (py_x0 + 48usize) as i32, py_y0 as i32, (py_x0 + 48usize) as i32, (py_y0 + 95usize) as i32, 56u8, 189u8, 248u8, 0i32)
    draw_line(rgba, W, H, py_x0 as i32, (py_y0 + 48usize) as i32, (py_x0 + 95usize) as i32, (py_y0 + 48usize) as i32, 56u8, 189u8, 248u8, 0i32)
    // Subband labels (non-overlapping, crisp dark badge behind text)
    fill_rect(rgba, W, H, py_x0 + 4usize, py_y0 + 4usize, 36usize, 18usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 7usize, py_y0 + 6usize, "LL3", 1usize, 34u8, 211u8, 238u8)
    fill_rect(rgba, W, H, py_x0 + 104usize, py_y0 + 8usize, 44usize, 20usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 108usize, py_y0 + 11usize, "HL2", 2usize, 168u8, 85u8, 247u8)
    fill_rect(rgba, W, H, py_x0 + 8usize, py_y0 + 104usize, 44usize, 20usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 12usize, py_y0 + 107usize, "LH2", 2usize, 168u8, 85u8, 247u8)
    fill_rect(rgba, W, H, py_x0 + 204usize, py_y0 + 12usize, 46usize, 22usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 208usize, py_y0 + 16usize, "HL1", 2usize, 56u8, 189u8, 248u8)
    fill_rect(rgba, W, H, py_x0 + 12usize, py_y0 + 204usize, 46usize, 22usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 16usize, py_y0 + 208usize, "LH1", 2usize, 56u8, 189u8, 248u8)
    fill_rect(rgba, W, H, py_x0 + 204usize, py_y0 + 204usize, 46usize, 22usize, 7u8, 9u8, 19u8)
    draw_text(rgba, W, H, py_x0 + 208usize, py_y0 + 208usize, "HH1", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 40usize, 538usize, "LL3 COARSE + 9 DETAIL SUBBANDS", 2usize, 148u8, 163u8, 184u8)

    // Panel 2 (Center): Lossy 9/7 Reconstruction + 16x Error Heatmap (x=548..1052, y=92..560)
    fill_rect(rgba, W, H, 548usize, 92usize, 504usize, 468usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 548usize, 92usize, 504usize, 468usize, 124u8, 58u8, 237u8)
    draw_text(rgba, W, H, 564usize, 106usize, "CDF 9/7 RECON + 16X ERROR HEATMAP", 2usize, 168u8, 85u8, 247u8)

    let tile_sz: usize = 224usize
    let t1_x: usize = 568usize
    let t2_x: usize = 808usize
    let t_y: usize = 160usize
    let mut max_err: i32 = 0i32
    for py in 0usize..tile_sz {
      let sy: usize = (py * IH) / tile_sz
      for px_i in 0usize..tile_sz {
        let sx: usize = (px_i * IW) / tile_sz
        let idx_p: usize = sy * IW + sx
        let sp: u32 = src_px[idx_p]
        let dp: u32 = dec_q16[idx_p]
        // Left tile: CDF 9/7 Q=16 reconstruction
        put_px(rgba, W, H, t1_x + px_i, t_y + py, ((dp >> 16u32) & 255u32) as u8, ((dp >> 8u32) & 255u32) as u8, (dp & 255u32) as u8)
        // Right tile: 16x amplified reconstruction error heatmap
        let er: i32 = (((sp >> 16u32) & 255u32) as i32) - (((dp >> 16u32) & 255u32) as i32)
        let eg: i32 = (((sp >> 8u32) & 255u32) as i32) - (((dp >> 8u32) & 255u32) as i32)
        let eb: i32 = ((sp & 255u32) as i32) - ((dp & 255u32) as i32)
        let ae: i32 = (if er < 0i32 { -er } else { er }) + (if eg < 0i32 { -eg } else { eg }) + (if eb < 0i32 { -eb } else { eb })
        let avg_e: i32 = ae / 3i32
        if avg_e > max_err { max_err = avg_e }
        let et: f64 = ((avg_e as f64) * 16.0) / 255.0
        quantum_color_map(et, rgb3)
        put_px(rgba, W, H, t2_x + px_i, t_y + py, rgb3[0usize], rgb3[1usize], rgb3[2usize])
      }
    }
    draw_rect_border(rgba, W, H, t1_x, t_y, tile_sz, tile_sz, 56u8, 189u8, 248u8)
    draw_rect_border(rgba, W, H, t2_x, t_y, tile_sz, tile_sz, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, t1_x, 140usize, "CDF 9/7 Q=12", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, t2_x, 140usize, "16X ERR HEATMAP", 2usize, 34u8, 211u8, 238u8)

    // Heatmap legend bar
    for lx in 0usize..464usize {
      quantum_color_map((lx as f64) / 464.0, rgb3)
      fill_rect(rgba, W, H, 568usize + lx, 404usize, 1usize, 14usize, rgb3[0usize], rgb3[1usize], rgb3[2usize])
    }
    draw_text(rgba, W, H, 568usize, 426usize, "ERR 0", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, 948usize, 426usize, "ERR 16+", 2usize, 34u8, 211u8, 238u8)

    // Live Q=16 metric readouts
    let mut tb = alloc<u8>(96usize) in vr
    let mut tp: usize = append_str_buf(tb, 0usize, "PSNR: ")
    tp = append_fixed2_buf(tb, tp, (rd_psnr[4usize] * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " DB   SSIM: 0.")
    let ssim4: u64 = (rd_ssim[4usize] * 10000.0 + 0.5) as u64
    if ssim4 >= 10000u64 {
      tp = append_str_buf(tb, tp - 2usize, "1.0000")
    } else {
      if ssim4 < 1000u64 { tp = append_str_buf(tb, tp, "0") }
      tp = append_u64_buf(tb, tp, ssim4)
    }
    draw_text_buf(rgba, W, H, 568usize, 466usize, tb, tp, 2usize, 34u8, 211u8, 238u8)

    tp = append_str_buf(tb, 0usize, "RATE: ")
    tp = append_fixed2_buf(tb, tp, (rd_bpp[4usize] * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " BPP  BYTES: ")
    tp = append_u64_buf(tb, tp, len97_q16 as u64)
    draw_text_buf(rgba, W, H, 568usize, 502usize, tb, tp, 2usize, 226u8, 232u8, 240u8)

    // Panel 3 (Right): Rate-Distortion Curve (BPP vs PSNR dB) (x=1072..1576, y=92..560)
    fill_rect(rgba, W, H, 1072usize, 92usize, 504usize, 468usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 1072usize, 92usize, 504usize, 468usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 1088usize, 106usize, "RATE-DISTORTION (BPP VS PSNR DB)", 2usize, 34u8, 211u8, 238u8)

    let gx0: usize = 1148usize
    let gy0: usize = 152usize
    let gw: usize = 400usize
    let gh: usize = 328usize
    fill_rect(rgba, W, H, gx0, gy0, gw, gh, 7u8, 10u8, 22u8)
    // Grid lines
    for gi in 0usize..5usize {
      let gy: usize = gy0 + (gi * gh) / 4usize
      draw_line(rgba, W, H, gx0 as i32, gy as i32, (gx0 + gw) as i32, gy as i32, 30u8, 41u8, 72u8, 0i32)
      let gx: usize = gx0 + (gi * gw) / 4usize
      draw_line(rgba, W, H, gx as i32, gy0 as i32, gx as i32, (gy0 + gh) as i32, 30u8, 41u8, 72u8, 0i32)
    }
    draw_rect_border(rgba, W, H, gx0, gy0, gw, gh, 56u8, 189u8, 248u8)

    // Y-axis ticks (20..60 dB)
    draw_text(rgba, W, H, 1090usize, gy0, "60DB", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, 1090usize, gy0 + gh / 2usize - 6usize, "40DB", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, 1090usize, gy0 + gh - 14usize, "20DB", 2usize, 148u8, 163u8, 184u8)
    // X-axis ticks (0..max_bpp)
    let mut max_bpp: f64 = rd_bpp[0usize] * 1.15
    if max_bpp < 4.0 { max_bpp = 4.0 }
    draw_text(rgba, W, H, gx0, gy0 + gh + 10usize, "0 BPP", 2usize, 148u8, 163u8, 184u8)
    tp = append_fixed2_buf(tb, 0usize, (max_bpp * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " BPP")
    draw_text_buf(rgba, W, H, gx0 + gw - 110usize, gy0 + gh + 10usize, tb, tp, 2usize, 148u8, 163u8, 184u8)

    // Plot R-D curve points & connecting segments
    let mut prev_px: i32 = 0i32
    let mut prev_py: i32 = 0i32
    for qi in 0usize..7usize {
      let mut xn: f64 = rd_bpp[qi] / max_bpp
      if xn > 1.0 { xn = 1.0 }
      let mut yn: f64 = (rd_psnr[qi] - 20.0) / 40.0
      if yn < 0.0 { yn = 0.0 }
      if yn > 1.0 { yn = 1.0 }
      let cx: i32 = (gx0 as i32) + ((xn * (gw as f64)) as i32)
      let cy: i32 = ((gy0 + gh) as i32) - ((yn * (gh as f64)) as i32)
      if qi > 0usize {
        draw_line(rgba, W, H, prev_px, prev_py, cx, cy, 34u8, 211u8, 238u8, 1i32)
      }
      fill_rect(rgba, W, H, (cx - 5i32) as usize, (cy - 5i32) as usize, 11usize, 11usize, 168u8, 85u8, 247u8)
      fill_rect(rgba, W, H, (cx - 2i32) as usize, (cy - 2i32) as usize, 5usize, 5usize, 226u8, 232u8, 240u8)
      prev_px = cx
      prev_py = cy
    }
    draw_text(rgba, W, H, 1088usize, 526usize, "7 LIVE CDF 9/7 Q-STEPS (Q=1..32)", 2usize, 56u8, 189u8, 248u8)

    // Bottom Strip: Left = Compression Bars, Right = Codec Telemetry (y=580..876)
    fill_rect(rgba, W, H, 24usize, 580usize, 764usize, 296usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 24usize, 580usize, 764usize, 296usize, 37u8, 99u8, 235u8)
    draw_text(rgba, W, H, 44usize, 598usize, "LIVE BITRATE COMPARISON (BPP)", 2usize, 34u8, 211u8, 238u8)

    // 4 horizontal bars: RAW 32 bpp, 5/3 Lossless, 9/7 Q=4, 9/7 Q=16, 9/7 Q=64
    let bar_x: usize = 250usize
    let bar_maxw: usize = 420usize
    // Row 0: RAW RGBA8 (32.00 BPP)
    draw_text(rgba, W, H, 44usize, 640usize, "RAW RGBA8", 2usize, 148u8, 163u8, 184u8)
    fill_rect(rgba, W, H, bar_x, 638usize, bar_maxw, 22usize, 51u8, 65u8, 85u8)
    draw_text(rgba, W, H, bar_x + bar_maxw + 12usize, 640usize, "32.00", 2usize, 148u8, 163u8, 184u8)

    // Row 1: 5/3 Lossless
    let w53: usize = ((bpp53 / 32.0) * (bar_maxw as f64)) as usize
    draw_text(rgba, W, H, 44usize, 684usize, "5/3 LOSSLESS", 2usize, 56u8, 189u8, 248u8)
    fill_rect(rgba, W, H, bar_x, 682usize, if w53 < 6usize { 6usize } else { w53 }, 22usize, 37u8, 99u8, 235u8)
    tp = append_fixed2_buf(tb, 0usize, (bpp53 * 100.0 + 0.5) as u64)
    draw_text_buf(rgba, W, H, bar_x + bar_maxw + 12usize, 684usize, tb, tp, 2usize, 56u8, 189u8, 248u8)

    // Row 2: 9/7 Q=4
    let wq4: usize = ((rd_bpp[2usize] / 32.0) * (bar_maxw as f64)) as usize
    draw_text(rgba, W, H, 44usize, 728usize, "9/7 Q=4", 2usize, 168u8, 85u8, 247u8)
    fill_rect(rgba, W, H, bar_x, 726usize, if wq4 < 6usize { 6usize } else { wq4 }, 22usize, 124u8, 58u8, 237u8)
    tp = append_fixed2_buf(tb, 0usize, (rd_bpp[2usize] * 100.0 + 0.5) as u64)
    draw_text_buf(rgba, W, H, bar_x + bar_maxw + 12usize, 728usize, tb, tp, 2usize, 168u8, 85u8, 247u8)

    // Row 3: 9/7 Q=12
    let wq16: usize = ((rd_bpp[4usize] / 32.0) * (bar_maxw as f64)) as usize
    draw_text(rgba, W, H, 44usize, 772usize, "9/7 Q=12", 2usize, 34u8, 211u8, 238u8)
    fill_rect(rgba, W, H, bar_x, 770usize, if wq16 < 6usize { 6usize } else { wq16 }, 22usize, 34u8, 211u8, 238u8)
    tp = append_fixed2_buf(tb, 0usize, (rd_bpp[4usize] * 100.0 + 0.5) as u64)
    draw_text_buf(rgba, W, H, bar_x + bar_maxw + 12usize, 772usize, tb, tp, 2usize, 34u8, 211u8, 238u8)

    // Row 4: 9/7 Q=32
    let wq64: usize = ((rd_bpp[6usize] / 32.0) * (bar_maxw as f64)) as usize
    draw_text(rgba, W, H, 44usize, 816usize, "9/7 Q=32", 2usize, 56u8, 189u8, 248u8)
    fill_rect(rgba, W, H, bar_x, 814usize, if wq64 < 6usize { 6usize } else { wq64 }, 22usize, 56u8, 189u8, 248u8)
    tp = append_fixed2_buf(tb, 0usize, (rd_bpp[6usize] * 100.0 + 0.5) as u64)
    draw_text_buf(rgba, W, H, bar_x + bar_maxw + 12usize, 816usize, tb, tp, 2usize, 56u8, 189u8, 248u8)

    // Bottom-Right: Codec Telemetry & Verification Card (x=812..1576, y=580..876)
    fill_rect(rgba, W, H, 812usize, 580usize, 764usize, 296usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 812usize, 580usize, 764usize, 296usize, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, 832usize, 598usize, "CODEC TELEMETRY + VERIFICATION", 2usize, 168u8, 85u8, 247u8)

    draw_text(rgba, W, H, 832usize, 642usize, if exact53 { "5/3 LOSSLESS ROUNDTRIP: BIT-EXACT PASS" } else { "5/3 LOSSLESS ROUNDTRIP: FAIL" }, 2usize, 34u8, 211u8, 238u8)
    tp = append_str_buf(tb, 0usize, "5/3 SIZE: ")
    tp = append_u64_buf(tb, tp, len53 as u64)
    tp = append_str_buf(tb, tp, " B  (RAW 262144 B)")
    draw_text_buf(rgba, W, H, 832usize, 682usize, tb, tp, 2usize, 226u8, 232u8, 240u8)

    let zskip: u64 = if st97_q16[1usize] > 0u64 { (st97_q16[0usize] * 10000u64) / st97_q16[1usize] } else { 0u64 }
    tp = append_str_buf(tb, 0usize, "9/7 Q=12 ZERO-BLOCK SKIP: ")
    tp = append_fixed2_buf(tb, tp, zskip)
    tp = append_str_buf(tb, tp, "%")
    draw_text_buf(rgba, W, H, 832usize, 722usize, tb, tp, 2usize, 56u8, 189u8, 248u8)

    tp = append_str_buf(tb, 0usize, "9/7 Q=1 PSNR: ")
    tp = append_fixed2_buf(tb, tp, (rd_psnr[0usize] * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " DB   Q=32: ")
    tp = append_fixed2_buf(tb, tp, (rd_psnr[6usize] * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " DB")
    draw_text_buf(rgba, W, H, 832usize, 762usize, tb, tp, 2usize, 226u8, 232u8, 240u8)

    draw_text(rgba, W, H, 832usize, 802usize, "CONTAINER: PWV1 + IEEE CRC-32 FAIL-CLOSED", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, 832usize, 838usize, "SAFETY: 0 UNSAFE | 0 UNPROVEN | LIBSYSTEM ONLY", 2usize, 34u8, 211u8, 238u8)

    let mut png_out = alloc<u8>(W * H * 4usize + H + 65536usize) in vr
    let plen: i64 = encode_png_rgba8(rgba, W, H, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 10: Selftest & Multi-Core Benchmark
// ============================================================================

fn run_selftest(crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let total_cases: usize = 16usize
  let mut passed: usize = 0usize
  let mut dig: u64 = 14695981039346656037u64

  region sr {
    let mut enc = alloc<u8>(131072usize) in sr
    let mut dec = alloc<u32>(16384usize) in sr
    let mut hdr = alloc<usize>(8usize) in sr
    let mut st = alloc<u64>(2usize) in sr

    // Cases 1..6: Lossless 5/3 bit-exact across odd/even/tiny/large dims & levels
    let mut dims_w = alloc<usize>(6usize) in sr
    let mut dims_h = alloc<usize>(6usize) in sr
    let mut lvls = alloc<usize>(6usize) in sr
    dims_w[0usize] = 1usize; dims_h[0usize] = 1usize; lvls[0usize] = 1usize
    dims_w[1usize] = 2usize; dims_h[1usize] = 2usize; lvls[1usize] = 1usize
    dims_w[2usize] = 17usize; dims_h[2usize] = 13usize; lvls[2usize] = 3usize
    dims_w[3usize] = 31usize; dims_h[3usize] = 29usize; lvls[3usize] = 4usize
    dims_w[4usize] = 64usize; dims_h[4usize] = 64usize; lvls[4usize] = 4usize
    dims_w[5usize] = 128usize; dims_h[5usize] = 96usize; lvls[5usize] = 5usize

    for ci in 0usize..6usize {
      let w: usize = dims_w[ci]
      let h: usize = dims_h[ci]
      let n: usize = w * h
      let mut img = alloc<u32>(n) in sr
      if w * h <= img.len() {
        gen_corpus_image(ci, w, h, img)
      }
      let el: i64 = pwv_encode_mem(img, w, h, MODE_53, lvls[ci], 0u32, crc_tbl, enc, st)
      if el > HDR_SIZE as i64 {
        let rc: i64 = pwv_decode_mem(enc, el as usize, crc_tbl, dec, hdr)
        if rc == ERR_OK && pixels_equal(img, dec, n) {
          passed = passed + 1usize
          dig = wrapping_mul(dig ^ fnv1a_bytes(enc, 0usize, el as usize), 1099511628211u64)
        }
      }
    }

    // Cases 7..10: Lossy 9/7 across qsteps (verify monotonic PSNR & high SSIM)
    let mut img64 = alloc<u32>(4096usize) in sr
    gen_corpus_image(0usize, 64usize, 64usize, img64)
    let mut prev_psnr: f64 = 100.0
    let mut qvals = alloc<u32>(4usize) in sr
    qvals[0usize] = 256u32   // Q=1
    qvals[1usize] = 1024u32  // Q=4
    qvals[2usize] = 2048u32  // Q=8
    qvals[3usize] = 4096u32  // Q=16
    for qi in 0usize..4usize {
      let el: i64 = pwv_encode_mem(img64, 64usize, 64usize, MODE_97, 3usize, qvals[qi], crc_tbl, enc, st)
      if el > HDR_SIZE as i64 {
        let rc: i64 = pwv_decode_mem(enc, el as usize, crc_tbl, dec, hdr)
        if rc == ERR_OK {
          let psnr: f64 = compute_psnr_rgb(img64, dec, 4096usize)
          let ssim: f64 = compute_ssim_luma(img64, dec, 64usize, 64usize)
          if psnr <= prev_psnr + 0.1 && psnr > 24.0 && ssim > 0.70 {
            passed = passed + 1usize
            prev_psnr = psnr
            dig = wrapping_mul(dig ^ fnv1a_bytes(enc, 0usize, el as usize), 1099511628211u64)
            dig = wrapping_mul(dig ^ fnv1a_u32s(dec, 4096usize), 1099511628211u64)
          }
        }
      }
    }

    // Cases 11..16: Adversarial fail-closed negative controls
    let valid_len: usize = pwv_encode_mem(img64, 64usize, 64usize, MODE_53, 3usize, 0u32, crc_tbl, enc, st) as usize
    // 11: bad magic
    enc[0usize] = 88u8
    if pwv_decode_mem(enc, valid_len, crc_tbl, dec, hdr) == ERR_BAD_MAGIC { passed = passed + 1usize }
    enc[0usize] = 80u8
    // 12: bad header CRC
    enc[28usize] = enc[28usize] ^ 1u8
    if pwv_decode_mem(enc, valid_len, crc_tbl, dec, hdr) == ERR_BAD_CRC { passed = passed + 1usize }
    enc[28usize] = enc[28usize] ^ 1u8
    // 13: bad payload CRC
    enc[HDR_SIZE] = enc[HDR_SIZE] ^ 1u8
    if pwv_decode_mem(enc, valid_len, crc_tbl, dec, hdr) == ERR_BAD_CRC { passed = passed + 1usize }
    enc[HDR_SIZE] = enc[HDR_SIZE] ^ 1u8
    // 14: truncated stream
    if pwv_decode_mem(enc, valid_len - 1usize, crc_tbl, dec, hdr) == ERR_TRUNCATED { passed = passed + 1usize }
    // 15: trailing garbage
    enc[valid_len] = 0u8
    if pwv_decode_mem(enc, valid_len + 1usize, crc_tbl, dec, hdr) == ERR_TRAILING { passed = passed + 1usize }
    // 16: bad dims (w=0)
    let mut bad_hdr = alloc<u8>(64usize) in sr
    for i in 0usize..HDR_SIZE { bad_hdr[i] = enc[i] }
    store_le32(bad_hdr, 8usize, 0u32)
    store_le32(bad_hdr, 28usize, crc32_range(crc_tbl, bad_hdr, 0usize, 28usize))
    if pwv_decode_mem(bad_hdr, HDR_SIZE, crc_tbl, dec, hdr) == ERR_BAD_DIMS { passed = passed + 1usize }
  }

  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("SELFTEST ")
  stdout_esc(color, "\x1b[0m")
  stdout_u64(passed as u64)
  stdout_str("/")
  stdout_u64(total_cases as u64)
  if passed == total_cases { stdout_str(" PASS digest=") } else { stdout_str(" FAIL digest=") }
  stdout_hex64(dig)
  stdout_str("\n")
  if passed == total_cases { 0i32 } else { 1i32 }
}

#tile(128)
fn bench_gen_par(n_images: usize, w: usize, h: usize, npix: usize, corpus: &mut [u32]) -> () {
  par for i in 0usize..n_images {
    let cs: &mut [u32] = &mut corpus[i * npix..(i + 1usize) * npix]
    if w * h <= cs.len() {
      gen_corpus_image(i, w, h, cs)
    }
  }
}

#tile(128)
fn bench_enc_par(
  n_images: usize,
  w: usize,
  h: usize,
  npix: usize,
  enc_stride: usize,
  corpus: &[u32],
  crc_tbl: &[u32],
  enc_pool: &mut [u8],
  enc_lens: &mut [i64]
) -> ()
  requires crc_tbl.len() >= 256usize
{
  par for i in 0usize..n_images {
    region er {
      let mut st = alloc<u64>(2usize) in er
      let mode: u8 = if (i & 1usize) == 0usize { MODE_53 } else { MODE_97 }
      let qx: u32 = if mode == MODE_53 { 0u32 } else { 2048u32 }
      let el: i64 = pwv_encode_mem(
        &corpus[i * npix..(i + 1usize) * npix], w, h, mode, 3usize, qx, crc_tbl,
        &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], st
      )
      enc_lens[i] = el
    }
  }
}

#tile(128)
fn bench_dec_par(
  n_images: usize,
  npix: usize,
  enc_stride: usize,
  enc_pool: &[u8],
  enc_lens: &[i64],
  crc_tbl: &[u32],
  dec_pool: &mut [u32],
  dec_rc: &mut [i64]
) -> ()
  requires crc_tbl.len() >= 256usize
{
  par for i in 0usize..n_images {
    region dr {
      let mut hdr = alloc<usize>(8usize) in dr
      let rc: i64 = pwv_decode_mem(
        &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize, crc_tbl,
        &mut dec_pool[i * npix..(i + 1usize) * npix], hdr
      )
      dec_rc[i] = rc
    }
  }
}

fn run_bench(n_images: usize, jobs: usize, crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 256usize
  let h: usize = 256usize
  let npix: usize = w * h
  let enc_stride: usize = npix * 5usize + 4096usize

  region br {
    let mut corpus = alloc<u32>(n_images * npix) in br
    if jobs > 1usize {
      bench_gen_par(n_images, w, h, npix, corpus)
    } else {
      for i in 0usize..n_images {
        let cs: &mut [u32] = &mut corpus[i * npix..(i + 1usize) * npix]
        if w * h <= cs.len() {
          gen_corpus_image(i, w, h, cs)
        }
      }
    }

    let mut enc_pool = alloc<u8>(n_images * enc_stride) in br
    let mut enc_lens = alloc<i64>(n_images) in br
    let mut dec_pool = alloc<u32>(n_images * npix) in br
    let mut dec_rc = alloc<i64>(n_images) in br

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_enc_par(n_images, w, h, npix, enc_stride, corpus, crc_tbl, enc_pool, enc_lens)
    } else {
      region er {
        let mut st = alloc<u64>(2usize) in er
        for i in 0usize..n_images {
          let mode: u8 = if (i & 1usize) == 0usize { MODE_53 } else { MODE_97 }
          let qx: u32 = if mode == MODE_53 { 0u32 } else { 2048u32 }
          enc_lens[i] = pwv_encode_mem(
            &corpus[i * npix..(i + 1usize) * npix], w, h, mode, 3usize, qx, crc_tbl,
            &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], st
          )
        }
      }
    }
    let t1: u64 = now_ns()

    let mut total_pwv: u64 = 0u64
    for i in 0usize..n_images {
      if enc_lens[i] <= HDR_SIZE as i64 {
        stderr_str("phase_wavelet: encode failed during bench\n")
        return 1i32
      }
      total_pwv = total_pwv + (enc_lens[i] as u64)
    }

    let t2: u64 = now_ns()
    if jobs > 1usize {
      bench_dec_par(n_images, npix, enc_stride, enc_pool, enc_lens, crc_tbl, dec_pool, dec_rc)
    } else {
      region dr {
        let mut hdr = alloc<usize>(8usize) in dr
        for i in 0usize..n_images {
          dec_rc[i] = pwv_decode_mem(
            &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize, crc_tbl,
            &mut dec_pool[i * npix..(i + 1usize) * npix], hdr
          )
        }
      }
    }
    let t3: u64 = now_ns()

    let mut pwv_dig: u64 = 14695981039346656037u64
    let mut px_dig: u64 = 14695981039346656037u64
    for i in 0usize..n_images {
      if dec_rc[i] != ERR_OK {
        stderr_str("phase_wavelet: decode failed during bench\n")
        return 1i32
      }
      if (i & 1usize) == 0usize {
        if !pixels_equal(&corpus[i * npix..(i + 1usize) * npix], &dec_pool[i * npix..(i + 1usize) * npix], npix) {
          stderr_str("phase_wavelet: 5/3 lossless mismatch during bench\n")
          return 1i32
        }
      }
      pwv_dig = wrapping_mul(pwv_dig ^ fnv1a_bytes(&enc_pool[i * enc_stride..(i + 1usize) * enc_stride], 0usize, enc_lens[i] as usize), 1099511628211u64)
      px_dig = wrapping_mul(px_dig ^ fnv1a_u32s(&dec_pool[i * npix..(i + 1usize) * npix], npix), 1099511628211u64)
    }
    let comb_dig: u64 = wrapping_mul(pwv_dig ^ px_dig, 1099511628211u64)
    let raw_bytes: u64 = (n_images * npix * 4usize) as u64
    let enc_us: u64 = (t1 - t0) / 1000u64
    let dec_us: u64 = (t3 - t2) / 1000u64
    let tot_us: u64 = enc_us + dec_us

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" images="); stdout_u64(n_images as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_bytes)
    stdout_str(" pwv_bytes="); stdout_u64(total_pwv)
    stdout_str(" ratio="); stdout_fixed2((total_pwv * 10000u64) / raw_bytes)
    stdout_str("% enc_ms="); stdout_fixed2(enc_us / 10u64)
    stdout_str(" dec_ms="); stdout_fixed2(dec_us / 10u64)
    stdout_str(" total_ms="); stdout_fixed2(tot_us / 10u64)
    stdout_str(" pwv_digest="); stdout_hex64(pwv_dig)
    stdout_str(" px_digest="); stdout_hex64(px_dig)
    stdout_str(" digest="); stdout_hex64(comb_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 11: CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_wavelet")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase 2D Wavelet Image Codec (Le Gall 5/3 Lossless + CDF 9/7 Lossy)\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_wavelet selftest [--no-color]\n")
  stdout_str("  phase_wavelet encode <in.pam|in.ppm> <out.pwv> [--mode 53|97] [--levels 1..6] [--qstep N] [--no-color]\n")
  stdout_str("  phase_wavelet decode <in.pwv> <out.pam|out.ppm|out.png> [--no-color]\n")
  stdout_str("  phase_wavelet roundtrip <in.pwv|in.pam|in.ppm> [--mode 53|97] [--levels 1..6] [--qstep N] [--no-color]\n")
  stdout_str("  phase_wavelet render-png <out.png> [--no-color]\n")
  stdout_str("  phase_wavelet bench [--images N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_wavelet: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut mode: u8 = MODE_53
    let mut levels: usize = 3usize
    let mut qstep: usize = 0usize
    let mut qstep_set: bool = false
    let mut n_images: usize = 128usize
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_wavelet: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_wavelet: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--mode") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wavelet: --mode requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_wavelet: invalid --mode\n"); return 1i32 }
        if arg_eq(tmp, vn as usize, "53") { mode = MODE_53 }
        else if arg_eq(tmp, vn as usize, "97") { mode = MODE_97 }
        else { stderr_str("phase_wavelet: unknown --mode (use 53 or 97)\n"); return 2i32 }
      } else if arg_eq(tmp, alen, "--levels") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wavelet: --levels requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_wavelet: invalid --levels\n"); return 1i32 }
        let lv: i64 = parse_u64_strict(tmp, vn as usize)
        if lv < 1i64 || lv > (MAX_LEVELS as i64) { stderr_str("phase_wavelet: --levels must be 1..6\n"); return 1i32 }
        levels = lv as usize
      } else if arg_eq(tmp, alen, "--qstep") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wavelet: --qstep requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_wavelet: invalid --qstep\n"); return 1i32 }
        let qv: i64 = parse_u64_strict(tmp, vn as usize)
        if qv < 1i64 || qv > 1024i64 { stderr_str("phase_wavelet: --qstep must be 1..1024\n"); return 1i32 }
        qstep = qv as usize
        qstep_set = true
      } else if arg_eq(tmp, alen, "--images") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wavelet: --images requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_wavelet: invalid --images\n"); return 1i32 }
        let iv: i64 = parse_u64_strict(tmp, vn as usize)
        if iv < 1i64 || iv > 4096i64 { stderr_str("phase_wavelet: --images must be 1..4096\n"); return 1i32 }
        n_images = iv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wavelet: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_wavelet: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 64i64 { stderr_str("phase_wavelet: --jobs must be 1..64\n"); return 1i32 }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_wavelet: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_wavelet: unknown command\n"); return 2i32 }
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
        stderr_str("phase_wavelet: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if cmd_len == 0usize {
      stderr_str("phase_wavelet: missing command\n")
      return 2i32
    }

    let qstep_x256: u32 = if mode == MODE_53 {
      0u32
    } else if qstep_set {
      (qstep * 256usize) as u32
    } else {
      2048u32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_wavelet: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(crc_tbl, color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_wavelet: bench takes no positional args\n"); return 2i32 }
      return run_bench(n_images, jobs, crc_tbl, color)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_wavelet: render-png requires <out.png>\n")
        return 2i32
      }
      let plen: i64 = render_quantum_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_wavelet: failed to write PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("RENDER_PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" width=1600 height=900 png_bytes=")
      stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "encode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_wavelet: encode requires <in.pam|in.ppm> <out.pwv>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_wavelet: cannot read input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region er {
        let mut fbuf = alloc<u8>(fsz) in er
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_wavelet: file read error\n"); return 1i32 }
        let mut px = alloc<u32>(MAX_PIXELS) in er
        let mut info = alloc<usize>(2usize) in er
        if !read_pnm_mem(fbuf, fsz, px, info) {
          stderr_str("phase_wavelet: invalid PAM/PPM input\n")
          return 1i32
        }
        let w: usize = info[0usize]
        let h: usize = info[1usize]
        let n: usize = w * h
        let mut out = alloc<u8>(n * 6usize + 65536usize) in er
        let mut st = alloc<u64>(2usize) in er
        let elen: i64 = pwv_encode_mem(px, w, h, mode, levels, qstep_x256, crc_tbl, out, st)
        if elen <= 0i64 {
          stderr_str("phase_wavelet: encode error: "); stderr_str(err_name(elen)); stderr_str("\n")
          return 1i32
        }
        if !write_file_bytes(pos2, out, elen as usize) {
          stderr_str("phase_wavelet: failed to write .pwv file\n")
          return 1i32
        }
        let raw_b: u64 = (n * 4usize) as u64
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ENCODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" mode="); stdout_str(if mode == MODE_53 { "53" } else { "97" })
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" levels="); stdout_u64(levels as u64)
        stdout_str(" raw_bytes="); stdout_u64(raw_b)
        stdout_str(" pwv_bytes="); stdout_u64(elen as u64)
        stdout_str(" ratio="); stdout_fixed2(((elen as u64) * 10000u64) / raw_b)
        stdout_str("% digest="); stdout_hex64(fnv1a_bytes(out, 0usize, elen as usize))
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "decode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_wavelet: decode requires <in.pwv> <out.pam|out.ppm|out.png>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_wavelet: cannot read input .pwv file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region dr {
        let mut fbuf = alloc<u8>(fsz) in dr
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_wavelet: file read error\n"); return 1i32 }
        let mut hdr = alloc<usize>(8usize) in dr
        let hrc: i64 = pwv_parse_header(fbuf, fsz, crc_tbl, hdr)
        if hrc < 0i64 {
          stderr_str("phase_wavelet: "); stderr_str(err_name(hrc)); stderr_str("\n")
          return 1i32
        }
        let w: usize = hdr[2usize]
        let h: usize = hdr[3usize]
        let mut px = alloc<u32>(w * h) in dr
        let rc: i64 = pwv_decode_mem(fbuf, fsz, crc_tbl, px, hdr)
        if rc < 0i64 {
          stderr_str("phase_wavelet: "); stderr_str(err_name(rc)); stderr_str("\n")
          return 1i32
        }
        let mut wok: bool = false
        if ends_with_str(pos2, pos2_len, ".png") {
          wok = write_png_from_argb(pos2, px, w, h, crc_tbl) > 0i64
        } else if ends_with_str(pos2, pos2_len, ".ppm") {
          wok = write_ppm_file(pos2, px, w, h)
        } else {
          wok = write_pam_file(pos2, px, w, h)
        }
        if !wok { stderr_str("phase_wavelet: failed to write decoded image\n"); return 1i32 }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("DECODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" mode="); stdout_str(if hdr[0usize] == 0usize { "53" } else { "97" })
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" pwv_bytes="); stdout_u64(fsz as u64)
        stdout_str(" digest="); stdout_hex64(fnv1a_u32s(px, w * h))
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "roundtrip") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_wavelet: roundtrip requires <in.pwv|in.pam|in.ppm>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_wavelet: cannot read input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region rr {
        let mut fbuf = alloc<u8>(fsz) in rr
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_wavelet: file read error\n"); return 1i32 }
        let is_pwv: bool = fsz >= 4usize && fbuf[0usize] == 80u8 && fbuf[1usize] == 87u8 && fbuf[2usize] == 86u8 && fbuf[3usize] == 49u8
        let mut w: usize = 0usize
        let mut h: usize = 0usize
        let mut px_orig = alloc<u32>(MAX_PIXELS) in rr
        if is_pwv {
          let mut hdr = alloc<usize>(8usize) in rr
          let hrc: i64 = pwv_parse_header(fbuf, fsz, crc_tbl, hdr)
          if hrc < 0i64 { stderr_str("phase_wavelet: "); stderr_str(err_name(hrc)); stderr_str("\n"); return 1i32 }
          w = hdr[2usize]; h = hdr[3usize]
          let drc: i64 = pwv_decode_mem(fbuf, fsz, crc_tbl, px_orig, hdr)
          if drc < 0i64 { stderr_str("phase_wavelet: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32 }
        } else {
          let mut info = alloc<usize>(2usize) in rr
          if !read_pnm_mem(fbuf, fsz, px_orig, info) {
            stderr_str("phase_wavelet: invalid PWV/PAM/PPM input\n")
            return 1i32
          }
          w = info[0usize]; h = info[1usize]
        }
        let n: usize = w * h
        let mut enc = alloc<u8>(n * 6usize + 65536usize) in rr
        let mut st = alloc<u64>(2usize) in rr
        let elen: i64 = pwv_encode_mem(px_orig, w, h, mode, levels, qstep_x256, crc_tbl, enc, st)
        if elen <= 0i64 { stderr_str("phase_wavelet: "); stderr_str(err_name(elen)); stderr_str("\n"); return 1i32 }
        let mut px_dec = alloc<u32>(n) in rr
        let mut hdr2 = alloc<usize>(8usize) in rr
        let drc2: i64 = pwv_decode_mem(enc, elen as usize, crc_tbl, px_dec, hdr2)
        if drc2 < 0i64 { stderr_str("phase_wavelet: "); stderr_str(err_name(drc2)); stderr_str("\n"); return 1i32 }
        if mode == MODE_53 && !pixels_equal(px_orig, px_dec, n) {
          stderr_str("phase_wavelet: 5/3 lossless roundtrip mismatch\n")
          return 1i32
        }
        let psnr: f64 = compute_psnr_rgb(px_orig, px_dec, n)
        let ssim: f64 = compute_ssim_luma(px_orig, px_dec, w, h)
        let raw_b: u64 = (n * 4usize) as u64
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ROUNDTRIP")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" mode="); stdout_str(if mode == MODE_53 { "53" } else { "97" })
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" raw_bytes="); stdout_u64(raw_b)
        stdout_str(" pwv_bytes="); stdout_u64(elen as u64)
        stdout_str(" ratio="); stdout_fixed2(((elen as u64) * 10000u64) / raw_b)
        stdout_str("% psnr_db="); stdout_fixed2((psnr * 100.0 + 0.5) as u64)
        stdout_str(" ssim="); stdout_fixed4((ssim * 10000.0 + 0.5) as u64)
        stdout_str(" px_digest="); stdout_hex64(fnv1a_u32s(px_dec, n))
        stdout_str(" pwv_digest="); stdout_hex64(fnv1a_bytes(enc, 0usize, elen as usize))
        stdout_str("\n")
      }
      return 0i32
    }

    stderr_str("phase_wavelet: unknown command\n")
    return 2i32
  }
}
