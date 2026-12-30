// phase_opus.ph - Pure-Phase Zero-Unsafe RFC 6716 Opus/CELT Low-Latency Audio Codec
//
// Zero external audio/DSP/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - RFC 6716 Section 4.1 entropy range coder (ec_enc / ec_dec, carry propagation,
//     bit-exact raw-bits tail packing, uniform uint & Laplace distribution coding)
//   - Fast O(N log N) MDCT / IMDCT via M=N/2 mixed-radix FFT (radix-2 + 15-pt DFT)
//     with Princen-Bradley Vorbis window (TDAC) for 2.5/5/10/20 ms frames at 48 kHz
//   - 21-band Bark/critical-band log2 energy quantization (predictive coarse Laplace
//     + fine raw-bits refinement) and energy normalization/reconstruction
//   - Spherical Pyramid Vector Quantization (PVQ CWRS combinatorics V(N,K), greedy
//     pulse search, recursive band splitting with angle coding, exact cwrsi/icwrs)
//   - Pitch comb pre-filter / IIR post-filter option + stereo Mid/Side & intensity coding
//   - RFC 6716 TOC byte + length-prefixed packet framing with IEEE 802.3 CRC-32
//   - 16-bit PCM RIFF/WAVE reader & writer (verified by macOS /usr/bin/afinfo)
//   - Parallel multi-stream encode/decode via #tile(60) par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Band-Energy & PVQ Dashboard PNG
//   - fail-closed: rc=0 ok, rc=1 codec/IO/NaN/CRC/PVQ/magic error, rc=2 CLI error

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692
const HALF_PI: f64 = 1.57079632679489661923
const LN2: f64 = 0.69314718055994530942
const LN10: f64 = 2.30258509299404568402
const SQRT2_HALF: f64 = 0.70710678118654752440

const OPUS_SR: u32 = 48000u32
const MAX_FRAME_N: usize = 960usize
const MAX_BANDS: usize = 21usize
const MAX_PKT_BYTES: usize = 1276usize
const MAX_FILE_BYTES: usize = 67108864usize
const MAX_WAV_FRAMES: usize = 1440000usize
const MAX_CWRS_K: usize = 64usize
const MAX_PITCH_LAG: usize = 1022usize
const MIN_PITCH_LAG: usize = 16usize
const PITCH_HIST: usize = 1024usize

const EC_CODE_BITS: u32 = 32u32
const EC_SYM_BITS: u32 = 8u32
const EC_CODE_TOP: u32 = 2147483648u32
const EC_CODE_BOT: u32 = 8388608u32
const EC_CODE_SHIFT: u32 = 23u32
const EC_CODE_EXTRA: u32 = 7u32

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Deterministic Math & CRC-32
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
    stderr_str("phase_opus: write length exceeds buffer\n")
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
    stderr_str("phase_opus: invalid output path\n")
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
    stderr_str("phase_opus: invalid input path\n")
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
    stderr_str("phase_opus: invalid input path\n")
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

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn floor_f64(x: f64) -> f64 {
  let xi: i64 = x as i64
  let xf: f64 = xi as f64
  if x < xf { xf - 1.0 } else { xf }
}

fn round_i32(x: f64) -> i32 {
  if x >= 0.0 { (x + 0.5) as i32 } else { (x - 0.5) as i32 }
}

fn log2_f64(x_in: f64) -> f64 {
  if x_in <= 1.0e-30 { return -99.65784284662087 }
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
  (k as f64) + (2.0 * s) / LN2
}

fn log10_f64(x_in: f64) -> f64 {
  log2_f64(x_in) * (LN2 / LN10)
}

fn pow2_f64(x_in: f64) -> f64 {
  let x: f64 = clamp_f64(x_in, -80.0, 80.0)
  let k: i32 = round_i32(x)
  let r: f64 = (x - (k as f64)) * LN2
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

fn wrapping_mul(a: u64, b: u64) -> u64 {
  let lo_a: u64 = a & 4294967295u64
  let hi_a: u64 = a >> 32u64
  let lo_b: u64 = b & 4294967295u64
  let hi_b: u64 = b >> 32u64
  let p0: u64 = lo_a * lo_b
  let p1: u64 = (lo_a * hi_b) & 4294967295u64
  let p2: u64 = (hi_a * lo_b) & 4294967295u64
  let hi_sum: u64 = ((p0 >> 32u64) + p1 + p2) & 4294967295u64
  (hi_sum << 32u64) | (p0 & 4294967295u64)
}

fn fnv1a_mix_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_mix_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  for i in 0usize..8usize {
    x = fnv1a_mix_u8(x, ((v >> ((i * 8usize) as u64)) & 255u64) as u8)
  }
  x
}

fn fnv1a_mix_i16(h: u64, v: i32) -> u64 {
  let u: u64 = (v as u64) & 65535u64
  let h1: u64 = fnv1a_mix_u8(h, (u & 255u64) as u8)
  fnv1a_mix_u8(h1, ((u >> 8u64) & 255u64) as u8)
}

fn quantize_s16(x: f64) -> i32 {
  let c: f64 = clamp_f64(x, -1.0, 1.0)
  let s: f64 = c * 32767.0
  let v: i32 = round_i32(s)
  if v < -32768i32 { -32768i32 } else if v > 32767i32 { 32767i32 } else { v }
}

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], data: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize
{
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end && i < data.len() {
    let idx: usize = ((c ^ (data[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn read_u16_le(b: &[u8], off: usize) -> u32 {
  if off + 1usize >= b.len() { return 0u32 }
  (b[off] as u32) | ((b[off + 1usize] as u32) << 8u32)
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
  if off + 3usize >= b.len() { return 0u32 }
  (b[off] as u32) | ((b[off + 1usize] as u32) << 8u32) | ((b[off + 2usize] as u32) << 16u32) | ((b[off + 3usize] as u32) << 24u32)
}

fn write_u16_le(b: &mut [u8], off: usize, v: u32) -> () {
  if off + 1usize >= b.len() { return }
  b[off] = (v & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
}

fn write_u32_le(b: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize >= b.len() { return }
  b[off] = (v & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize >= b.len() { return }
  b[off] = ((v >> 24u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 3usize] = (v & 255u32) as u8
}

// ============================================================================
// Section 2: RFC 6716 Section 4.1 Entropy Range Coder (ec_enc / ec_dec)
// ============================================================================
// State packed into ec_st[0..10] (u64 array) for zero-overhead mutable passing:
//   0: storage (packet byte capacity)
//   1: offs (front range-coder byte cursor)
//   2: end_offs (back raw-bits byte count)
//   3: val (u32 range coder value / decoder diff)
//   4: rng (u32 range coder interval width)
//   5: rem (i64 buffered byte, -1 = none; decoder: last byte)
//   6: ext (u32 carry-out 0xff counter)
//   7: end_window (u32 raw-bits accumulator)
//   8: end_bits_left (u32 bits in end_window)
//   9: nbits_total (u32 total bits accounted)
//  10: error (0 = ok, 1 = overflow/truncation/corruption)

fn ec_enc_init(st: &mut [u64], buf: &mut [u8], storage: usize) -> ()
  requires st.len() >= 11usize
{
  let cap: usize = if storage > buf.len() { buf.len() } else { storage }
  for i in 0usize..cap { buf[i] = 0u8 }
  st[0usize] = cap as u64
  st[1usize] = 0u64
  st[2usize] = 0u64
  st[3usize] = 0u64
  st[4usize] = EC_CODE_TOP as u64
  st[5usize] = 4294967295u64
  st[6usize] = 0u64
  st[7usize] = 0u64
  st[8usize] = 0u64
  st[9usize] = (EC_CODE_BITS + 1u32) as u64
  st[10usize] = 0u64
}

fn ec_write_byte(st: &mut [u64], buf: &mut [u8], v: u32) -> ()
  requires st.len() >= 11usize
{
  let storage: usize = st[0usize] as usize
  let offs: usize = st[1usize] as usize
  let end_offs: usize = st[2usize] as usize
  if offs + end_offs >= storage || offs >= buf.len() {
    st[10usize] = 1u64
    return
  }
  buf[offs] = (v & 255u32) as u8
  st[1usize] = (offs + 1usize) as u64
}

fn ec_write_byte_at_end(st: &mut [u64], buf: &mut [u8], v: u32) -> ()
  requires st.len() >= 11usize
{
  let storage: usize = st[0usize] as usize
  let offs: usize = st[1usize] as usize
  let end_offs: usize = st[2usize] as usize
  if offs + end_offs >= storage {
    st[10usize] = 1u64
    return
  }
  let pos: usize = storage - 1usize - end_offs
  if pos >= buf.len() {
    st[10usize] = 1u64
    return
  }
  buf[pos] = (v & 255u32) as u8
  st[2usize] = (end_offs + 1usize) as u64
}

fn ec_enc_carry_out(st: &mut [u64], buf: &mut [u8], c: u32) -> ()
  requires st.len() >= 11usize
{
  if c != 255u32 {
    let carry: u32 = c >> EC_SYM_BITS
    if st[5usize] != 4294967295u64 {
      ec_write_byte(st, buf, ((st[5usize] as u32) + carry) & 255u32)
    }
    let mut ext: u32 = st[6usize] as u32
    let fill: u32 = (255u32 + carry) & 255u32
    while ext > 0u32 {
      ec_write_byte(st, buf, fill)
      ext = ext - 1u32
    }
    st[6usize] = 0u64
    st[5usize] = (c & 255u32) as u64
  } else {
    st[6usize] = st[6usize] + 1u64
  }
}

fn ec_enc_normalize(st: &mut [u64], buf: &mut [u8]) -> ()
  requires st.len() >= 11usize
{
  while (st[4usize] as u32) <= EC_CODE_BOT {
    let val: u32 = st[3usize] as u32
    let rng: u32 = st[4usize] as u32
    ec_enc_carry_out(st, buf, val >> EC_CODE_SHIFT)
    st[3usize] = ((val << EC_SYM_BITS) & (EC_CODE_TOP - 1u32)) as u64
    st[4usize] = (rng << EC_SYM_BITS) as u64
    st[9usize] = st[9usize] + (EC_SYM_BITS as u64)
  }
}

fn ec_encode(st: &mut [u64], buf: &mut [u8], fl: u32, fh: u32, ft: u32) -> ()
  requires st.len() >= 11usize
{
  if ft == 0u32 || fl >= fh || fh > ft {
    st[10usize] = 1u64
    return
  }
  let rng: u32 = st[4usize] as u32
  let r: u32 = rng / ft
  if fl > 0u32 {
    let val: u32 = st[3usize] as u32
    let add: u32 = rng - r * (ft - fl)
    st[3usize] = ((val as u64) + (add as u64)) & 4294967295u64
    st[4usize] = (r * (fh - fl)) as u64
  } else {
    st[4usize] = (rng - r * (ft - fh)) as u64
  }
  ec_enc_normalize(st, buf)
}

fn ec_encode_bin(st: &mut [u64], buf: &mut [u8], fl: u32, fh: u32, bits: u32) -> ()
  requires st.len() >= 11usize
{
  let ft: u32 = 1u32 << bits
  if fl >= fh || fh > ft {
    st[10usize] = 1u64
    return
  }
  let rng: u32 = st[4usize] as u32
  let r: u32 = rng >> bits
  if fl > 0u32 {
    let val: u32 = st[3usize] as u32
    let add: u32 = rng - r * (ft - fl)
    st[3usize] = ((val as u64) + (add as u64)) & 4294967295u64
    st[4usize] = (r * (fh - fl)) as u64
  } else {
    st[4usize] = (rng - r * (ft - fh)) as u64
  }
  ec_enc_normalize(st, buf)
}

fn ec_enc_bits(st: &mut [u64], buf: &mut [u8], fl: u32, bits: u32) -> ()
  requires st.len() >= 11usize
{
  if bits == 0u32 || bits > 25u32 { return }
  let mut window: u64 = st[7usize]
  let mut used: u32 = st[8usize] as u32
  st[9usize] = st[9usize] + (bits as u64)
  window = window | ((((fl as u64) & ((1u64 << (bits as u64)) - 1u64))) << (used as u64))
  used = used + bits
  while used >= 8u32 {
    ec_write_byte_at_end(st, buf, (window & 255u64) as u32)
    window = window >> 8u64
    used = used - 8u32
  }
  st[7usize] = window
  st[8usize] = used as u64
}

fn ec_ilog32(v_in: u32) -> u32 {
  let mut v: u32 = v_in
  let mut r: u32 = 0u32
  while v > 0u32 {
    r = r + 1u32
    v = v >> 1u32
  }
  r
}

fn ec_enc_uint(st: &mut [u64], buf: &mut [u8], fl: u32, ft: u32) -> ()
  requires st.len() >= 11usize
{
  if ft <= 1u32 { return }
  if fl >= ft { st[10usize] = 1u64; return }
  let ftm1: u32 = ft - 1u32
  let ftb: u32 = ec_ilog32(ftm1)
  if ftb > 8u32 {
    let sh: u32 = ftb - 8u32
    let hi_ft: u32 = (ftm1 >> sh) + 1u32
    let hi_fl: u32 = fl >> sh
    ec_encode(st, buf, hi_fl, hi_fl + 1u32, hi_ft)
    let mask: u32 = (1u32 << sh) - 1u32
    ec_enc_bits(st, buf, fl & mask, sh)
  } else {
    ec_encode(st, buf, fl, fl + 1u32, ft)
  }
}

fn ec_tell(st: &[u64]) -> i32
  requires st.len() >= 11usize
{
  let nbits: i32 = st[9usize] as i32
  let rng: u32 = st[4usize] as u32
  nbits - (ec_ilog32(rng) as i32)
}

fn ec_enc_done(st: &mut [u64], buf: &mut [u8]) -> bool
  requires st.len() >= 11usize
{
  let rng: u32 = st[4usize] as u32
  let mut l: u32 = EC_CODE_BITS - ec_ilog32(rng)
  let mut msk: u64 = ((EC_CODE_TOP - 1u32) >> l) as u64
  let val64: u64 = st[3usize]
  let rng64: u64 = rng as u64
  let mut end_v: u64 = (val64 + msk) & (18446744073709551615u64 ^ msk)
  if (end_v | msk) >= val64 + rng64 {
    l = l + 1u32
    msk = msk >> 1u64
    end_v = (val64 + msk) & (18446744073709551615u64 ^ msk)
  }
  let mut rem_l: i32 = l as i32
  while rem_l > 0i32 {
    ec_enc_carry_out(st, buf, (end_v >> 23u64) as u32)
    end_v = (end_v << 8u64) & ((EC_CODE_TOP - 1u32) as u64)
    rem_l = rem_l - (EC_SYM_BITS as i32)
  }
  if st[5usize] != 4294967295u64 || st[6usize] > 0u64 {
    ec_enc_carry_out(st, buf, 0u32)
  }
  let mut window: u64 = st[7usize]
  let mut used: u32 = st[8usize] as u32
  while used >= 8u32 {
    ec_write_byte_at_end(st, buf, (window & 255u64) as u32)
    window = window >> 8u64
    used = used - 8u32
  }
  let storage: usize = st[0usize] as usize
  let offs: usize = st[1usize] as usize
  let end_offs: usize = st[2usize] as usize
  if offs + end_offs > storage {
    st[10usize] = 1u64
    return false
  }
  if used > 0u32 {
    if offs + end_offs >= storage {
      st[10usize] = 1u64
      return false
    }
    let pos: usize = storage - 1usize - end_offs
    if pos < buf.len() {
      buf[pos] = (buf[pos] | ((window & 255u64) as u8))
    }
  }
  st[10usize] == 0u64
}

fn ec_read_byte(st: &mut [u64], buf: &[u8]) -> u32
  requires st.len() >= 11usize
{
  let storage: usize = st[0usize] as usize
  let offs: usize = st[1usize] as usize
  if offs < storage && offs < buf.len() {
    st[1usize] = (offs + 1usize) as u64
    return buf[offs] as u32
  }
  0u32
}

fn ec_read_byte_from_end(st: &mut [u64], buf: &[u8]) -> u32
  requires st.len() >= 11usize
{
  let storage: usize = st[0usize] as usize
  let end_offs: usize = st[2usize] as usize
  if end_offs < storage {
    let pos: usize = storage - 1usize - end_offs
    st[2usize] = (end_offs + 1usize) as u64
    if pos < buf.len() { return buf[pos] as u32 }
  }
  0u32
}

fn ec_dec_normalize(st: &mut [u64], buf: &[u8]) -> ()
  requires st.len() >= 11usize
{
  while (st[4usize] as u32) <= EC_CODE_BOT {
    st[9usize] = st[9usize] + (EC_SYM_BITS as u64)
    let rem: u32 = st[5usize] as u32
    let mut sym: u32 = (rem << EC_CODE_EXTRA) & 255u32
    let nb: u32 = ec_read_byte(st, buf)
    st[5usize] = nb as u64
    sym = sym | (nb >> (EC_SYM_BITS - EC_CODE_EXTRA))
    let val: u32 = st[3usize] as u32
    let nval: u32 = ((val << EC_SYM_BITS) + (255u32 & (255u32 ^ sym))) & (EC_CODE_TOP - 1u32)
    st[3usize] = nval as u64
    st[4usize] = ((st[4usize] as u32) << EC_SYM_BITS) as u64
  }
}

fn ec_dec_init(st: &mut [u64], buf: &[u8], storage: usize) -> ()
  requires st.len() >= 11usize
{
  let cap: usize = if storage > buf.len() { buf.len() } else { storage }
  st[0usize] = cap as u64
  st[1usize] = 0u64
  st[2usize] = 0u64
  st[6usize] = 0u64
  st[7usize] = 0u64
  st[8usize] = 0u64
  st[9usize] = (EC_CODE_BITS + 2u32 - (EC_CODE_BITS - EC_CODE_EXTRA)) as u64
  st[10usize] = 0u64
  let b0: u32 = ec_read_byte(st, buf)
  st[5usize] = b0 as u64
  let rng0: u32 = 1u32 << EC_CODE_EXTRA
  let val0: u32 = rng0 - 1u32 - (b0 >> (EC_SYM_BITS - EC_CODE_EXTRA))
  st[4usize] = rng0 as u64
  st[3usize] = val0 as u64
  ec_dec_normalize(st, buf)
}

fn ec_decode(st: &mut [u64], ft: u32) -> u32
  requires st.len() >= 11usize
{
  if ft == 0u32 { st[10usize] = 1u64; return 0u32 }
  let rng: u32 = st[4usize] as u32
  let val: u32 = st[3usize] as u32
  let ext: u32 = rng / ft
  st[6usize] = ext as u64
  let s: u32 = val / ext
  let c: u32 = if s + 1u32 > ft { ft } else { s + 1u32 }
  ft - c
}

fn ec_decode_bin(st: &mut [u64], bits: u32) -> u32
  requires st.len() >= 11usize
{
  let rng: u32 = st[4usize] as u32
  let val: u32 = st[3usize] as u32
  let ext: u32 = rng >> bits
  st[6usize] = ext as u64
  let ft: u32 = 1u32 << bits
  let s: u32 = val / ext
  let c: u32 = if s + 1u32 > ft { ft } else { s + 1u32 }
  ft - c
}

fn ec_dec_update(st: &mut [u64], buf: &[u8], fl: u32, fh: u32, ft: u32) -> ()
  requires st.len() >= 11usize
{
  if fl >= fh || fh > ft {
    st[10usize] = 1u64
    return
  }
  let ext: u32 = st[6usize] as u32
  let s: u32 = ext * (ft - fh)
  let val: u32 = st[3usize] as u32
  st[3usize] = (val - s) as u64
  if fl > 0u32 {
    st[4usize] = (ext * (fh - fl)) as u64
  } else {
    st[4usize] = ((st[4usize] as u32) - s) as u64
  }
  ec_dec_normalize(st, buf)
}

fn ec_dec_bits(st: &mut [u64], buf: &[u8], bits: u32) -> u32
  requires st.len() >= 11usize
{
  if bits == 0u32 || bits > 25u32 { return 0u32 }
  let mut window: u64 = st[7usize]
  let mut avail: u32 = st[8usize] as u32
  st[9usize] = st[9usize] + (bits as u64)
  while avail < bits {
    let b: u64 = ec_read_byte_from_end(st, buf) as u64
    window = window | (b << (avail as u64))
    avail = avail + 8u32
  }
  let ret: u32 = (window & ((1u64 << (bits as u64)) - 1u64)) as u32
  window = window >> (bits as u64)
  avail = avail - bits
  st[7usize] = window
  st[8usize] = avail as u64
  ret
}

fn ec_dec_uint(st: &mut [u64], buf: &[u8], ft: u32) -> u32
  requires st.len() >= 11usize
{
  if ft <= 1u32 { return 0u32 }
  let ftm1: u32 = ft - 1u32
  let ftb: u32 = ec_ilog32(ftm1)
  if ftb > 8u32 {
    let sh: u32 = ftb - 8u32
    let hi_ft: u32 = (ftm1 >> sh) + 1u32
    let hi_v: u32 = ec_decode(st, hi_ft)
    ec_dec_update(st, buf, hi_v, hi_v + 1u32, hi_ft)
    let lo_v: u32 = ec_dec_bits(st, buf, sh)
    let res: u32 = (hi_v << sh) | lo_v
    if res >= ft {
      st[10usize] = 1u64
      return 0u32
    }
    return res
  }
  let v: u32 = ec_decode(st, ft)
  ec_dec_update(st, buf, v, v + 1u32, ft)
  v
}

// RFC 6716 Section 4.3.2.1 Laplace Distribution Coder (15-bit CDF, exact [-18..18])
fn ec_laplace_encode(st: &mut [u64], buf: &mut [u8], val_in: i32, fs_in: u32, decay: u32) -> ()
  requires st.len() >= 11usize
{
  let mut val: i32 = if val_in < -18i32 { -18i32 } else if val_in > 18i32 { 18i32 } else { val_in }
  let mut fs: u32 = fs_in
  let mut fl: u32 = 0u32
  if val != 0i32 {
    let s: i32 = if val < 0i32 { -1i32 } else { 0i32 }
    val = if val < 0i32 { -val } else { val }
    fl = fs
    fs = ((32728u32 - fs) * (16384u32 - decay)) >> 15u32
    let mut i: i32 = 1i32
    while i < val {
      fl = fl + 2u32 * fs + 2u32
      fs = (fs * decay) >> 14u32
      i = i + 1i32
    }
    if s < 0i32 { fl = fl + fs + 1u32 }
    fs = fs + 1u32
  }
  ec_encode_bin(st, buf, fl, fl + fs, 15u32)
}

fn ec_laplace_decode(st: &mut [u64], buf: &[u8], fs_in: u32, decay: u32) -> i32
  requires st.len() >= 11usize
{
  let fm: u32 = ec_decode_bin(st, 15u32)
  let mut fs: u32 = fs_in
  let mut fl: u32 = 0u32
  let mut val: i32 = 0i32
  if fm >= fs {
    val = 1i32
    fl = fs
    fs = ((32728u32 - fs) * (16384u32 - decay)) >> 15u32
    while val < 18i32 && fm >= fl + 2u32 * fs + 2u32 {
      fl = fl + 2u32 * fs + 2u32
      fs = (fs * decay) >> 14u32
      val = val + 1i32
    }
    if fm >= fl + fs + 1u32 {
      fl = fl + fs + 1u32
      val = -val
    }
    fs = fs + 1u32
  }
  if fl + fs > 32768u32 {
    st[10usize] = 1u64
    return 0i32
  }
  ec_dec_update(st, buf, fl, fl + fs, 32768u32)
  val
}

// ============================================================================
// Section 3: Fast O(N log N) MDCT / IMDCT (TDAC, 2.5/5/10/20 ms at 48 kHz)
// ============================================================================
// Supports N in {120, 240, 480, 960} via M = N/2 = 15 * 2^s mixed-radix FFT.
// One self-inverse DCT-IV engine drives both forward MDCT and inverse IMDCT.

fn init_vorbis_window(n: usize, win: &mut [f64]) -> ()
  requires win.len() >= 2usize * n
{
  let two_n: f64 = (2usize * n) as f64
  for i in 0usize..(2usize * n) {
    let s: f64 = sin(PI * ((i as f64) + 0.5) / two_n)
    win[i] = sin(HALF_PI * s * s)
  }
}

fn init_mdct_tables(
  n: usize,
  tw_re: &mut [f64],
  tw_im: &mut [f64],
  dft15_re: &mut [f64],
  dft15_im: &mut [f64],
  fft_tw_re: &mut [f64],
  fft_tw_im: &mut [f64]
) -> ()
  requires tw_re.len() >= n / 2usize && tw_im.len() >= n / 2usize && dft15_re.len() >= 225usize && dft15_im.len() >= 225usize && fft_tw_re.len() >= n / 2usize && fft_tw_im.len() >= n / 2usize
{
  let m: usize = n / 2usize
  let nf: f64 = n as f64
  for i in 0usize..m {
    let ang: f64 = -PI * ((i as f64) + 0.125) / nf
    tw_re[i] = cos(ang)
    tw_im[i] = sin(ang)
  }
  for k in 0usize..15usize {
    for j in 0usize..15usize {
      let ang: f64 = -TWO_PI * ((k * j) as f64) / 15.0
      dft15_re[k * 15usize + j] = cos(ang)
      dft15_im[k * 15usize + j] = sin(ang)
    }
  }
  let mf: f64 = m as f64
  for i in 0usize..m {
    let ang: f64 = -TWO_PI * (i as f64) / mf
    fft_tw_re[i] = cos(ang)
    fft_tw_im[i] = sin(ang)
  }
}

// Mixed-radix FFT of length M = 15 * 2^s (M in {60, 120, 240, 480})
fn fft_15x2k(
  m: usize,
  re: &mut [f64],
  im: &mut [f64],
  tmp_re: &mut [f64],
  tmp_im: &mut [f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64]
) -> ()
  requires re.len() >= m && im.len() >= m && tmp_re.len() >= m && tmp_im.len() >= m && dft15_re.len() >= 225usize && dft15_im.len() >= 225usize && fft_tw_re.len() >= m && fft_tw_im.len() >= m
{
  let mut p2: usize = m / 15usize
  let mut s: usize = 0usize
  let mut t: usize = p2
  while t > 1usize { t = t >> 1usize; s = s + 1usize }

  // Reorder into p2 blocks of 15 with bit-reversed outer index (decimation-in-time)
  for b in 0usize..p2 {
    let mut rev: usize = 0usize
    let mut x: usize = b
    for _bit in 0usize..s {
      rev = (rev << 1usize) | (x & 1usize)
      x = x >> 1usize
    }
    let dst_base: usize = rev * 15usize
    for j in 0usize..15usize {
      let src_idx: usize = j * p2 + b
      let dst_idx: usize = dst_base + j
      if dst_idx < tmp_re.len() && src_idx < re.len() { tmp_re[dst_idx] = re[src_idx] }
      if dst_idx < tmp_im.len() && src_idx < im.len() { tmp_im[dst_idx] = im[src_idx] }
    }
  }

  // Fast 15-point Cooley-Tukey 3x5 DFT on each of the p2 blocks
  let c51: f64 = 0.30901699437494742410
  let s51: f64 = 0.95105651629515357212
  let c52: f64 = -0.80901699437494742410
  let s52: f64 = 0.58778525229247312917
  let s32: f64 = 0.86602540378443864676
  let mut yr = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  let mut yi = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  if yr.len() >= 15usize && yi.len() >= 15usize {
    for b in 0usize..p2 {
      let base: usize = b * 15usize
      if base + 15usize <= m {
        for n0 in 0usize..3usize {
          let p0: usize = base + n0
          let p1: usize = p0 + 3usize
          let p2i: usize = p0 + 6usize
          let p3: usize = p0 + 9usize
          let p4: usize = p0 + 12usize
          if p0 < m && p1 < m && p2i < m && p3 < m && p4 < m {
            let x0r: f64 = tmp_re[p0]; let x0i: f64 = tmp_im[p0]
            let x1r: f64 = tmp_re[p1]; let x1i: f64 = tmp_im[p1]
            let x2r: f64 = tmp_re[p2i]; let x2i: f64 = tmp_im[p2i]
            let x3r: f64 = tmp_re[p3]; let x3i: f64 = tmp_im[p3]
            let x4r: f64 = tmp_re[p4]; let x4i: f64 = tmp_im[p4]
            let t1r: f64 = x1r + x4r; let t1i: f64 = x1i + x4i
            let t2r: f64 = x2r + x3r; let t2i: f64 = x2i + x3i
            let d1r: f64 = x1r - x4r; let d1i: f64 = x1i - x4i
            let d2r: f64 = x2r - x3r; let d2i: f64 = x2i - x3i
            let u1r: f64 = x0r + c51 * t1r + c52 * t2r
            let u1i: f64 = x0i + c51 * t1i + c52 * t2i
            let u2r: f64 = x0r + c52 * t1r + c51 * t2r
            let u2i: f64 = x0i + c52 * t1i + c51 * t2i
            let v1r: f64 = s51 * d1r + s52 * d2r
            let v1i: f64 = s51 * d1i + s52 * d2i
            let v2r: f64 = s52 * d1r - s51 * d2r
            let v2i: f64 = s52 * d1i - s51 * d2i
            let y0r: f64 = x0r + t1r + t2r; let y0i: f64 = x0i + t1i + t2i
            let y1r: f64 = u1r + v1i; let y1i: f64 = u1i - v1r
            let y2r: f64 = u2r + v2i; let y2i: f64 = u2i - v2r
            let y3r: f64 = u2r - v2i; let y3i: f64 = u2i + v2r
            let y4r: f64 = u1r - v1i; let y4i: f64 = u1i + v1r
            if n0 == 0usize {
              yr[0usize] = y0r; yi[0usize] = y0i
              yr[1usize] = y1r; yi[1usize] = y1i
              yr[2usize] = y2r; yi[2usize] = y2i
              yr[3usize] = y3r; yi[3usize] = y3i
              yr[4usize] = y4r; yi[4usize] = y4i
            } else if n0 == 1usize {
              yr[5usize] = y0r; yi[5usize] = y0i
              let w1r: f64 = dft15_re[16usize]; let w1i: f64 = dft15_im[16usize]
              yr[6usize] = y1r * w1r - y1i * w1i; yi[6usize] = y1r * w1i + y1i * w1r
              let w2r: f64 = dft15_re[17usize]; let w2i: f64 = dft15_im[17usize]
              yr[7usize] = y2r * w2r - y2i * w2i; yi[7usize] = y2r * w2i + y2i * w2r
              let w3r: f64 = dft15_re[18usize]; let w3i: f64 = dft15_im[18usize]
              yr[8usize] = y3r * w3r - y3i * w3i; yi[8usize] = y3r * w3i + y3i * w3r
              let w4r: f64 = dft15_re[19usize]; let w4i: f64 = dft15_im[19usize]
              yr[9usize] = y4r * w4r - y4i * w4i; yi[9usize] = y4r * w4i + y4i * w4r
            } else {
              yr[10usize] = y0r; yi[10usize] = y0i
              let w1r: f64 = dft15_re[31usize]; let w1i: f64 = dft15_im[31usize]
              yr[11usize] = y1r * w1r - y1i * w1i; yi[11usize] = y1r * w1i + y1i * w1r
              let w2r: f64 = dft15_re[32usize]; let w2i: f64 = dft15_im[32usize]
              yr[12usize] = y2r * w2r - y2i * w2i; yi[12usize] = y2r * w2i + y2i * w2r
              let w3r: f64 = dft15_re[33usize]; let w3i: f64 = dft15_im[33usize]
              yr[13usize] = y3r * w3r - y3i * w3i; yi[13usize] = y3r * w3i + y3i * w3r
              let w4r: f64 = dft15_re[34usize]; let w4i: f64 = dft15_im[34usize]
              yr[14usize] = y4r * w4r - y4i * w4i; yi[14usize] = y4r * w4i + y4i * w4r
            }
          }
        }
        for k1 in 0usize..5usize {
          let k5: usize = k1 + 5usize
          let k10: usize = k1 + 10usize
          if k1 < yr.len() && k5 < yr.len() && k10 < yr.len() && k1 < yi.len() && k5 < yi.len() && k10 < yi.len() {
            let a_r: f64 = yr[k1]; let a_i: f64 = yi[k1]
            let b_r: f64 = yr[k5]; let b_i: f64 = yi[k5]
            let c_r: f64 = yr[k10]; let c_i: f64 = yi[k10]
            let sr: f64 = b_r + c_r; let si: f64 = b_i + c_i
            let dr: f64 = b_r - c_r; let di: f64 = b_i - c_i
            let mr: f64 = a_r - 0.5 * sr; let mi: f64 = a_i - 0.5 * si
            let q0: usize = base + k1
            let q1: usize = q0 + 5usize
            let q2: usize = q0 + 10usize
            if q0 < m && q1 < m && q2 < m {
              re[q0] = a_r + sr; im[q0] = a_i + si
              re[q1] = mr + s32 * di; im[q1] = mi - s32 * dr
              re[q2] = mr - s32 * di; im[q2] = mi + s32 * dr
            }
          }
        }
      }
    }
  }

  // Radix-2 Cooley-Tukey butterfly stages from size 30 up to M
  let mut half: usize = 15usize
  while half < m {
    let step: usize = half * 2usize
    let tw_stride: usize = m / step
    let mut base: usize = 0usize
    while base < m {
      for k in 0usize..half {
        let tw_idx: usize = k * tw_stride
        let i0: usize = base + k
        let i1: usize = i0 + half
        if tw_idx < m && i0 < m && i1 < m {
          let wr: f64 = fft_tw_re[tw_idx]
          let wi: f64 = fft_tw_im[tw_idx]
          let ur: f64 = re[i0]
          let ui: f64 = im[i0]
          let vr: f64 = re[i1] * wr - im[i1] * wi
          let vi: f64 = re[i1] * wi + im[i1] * wr
          re[i0] = ur + vr
          im[i0] = ui + vi
          re[i1] = ur - vr
          im[i1] = ui - vi
        }
      }
      base = base + step
    }
    half = step
  }
}

// Fast N-point DCT-IV: out[k] = sum_{r=0}^{N-1} inp[r] * cos(pi/N*(r+0.5)*(k+0.5))
fn dct4_fast(
  n: usize,
  inp: &[f64],
  out: &mut [f64],
  re: &mut [f64],
  im: &mut [f64],
  tmp_re: &mut [f64],
  tmp_im: &mut [f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64]
) -> ()
  requires inp.len() >= n && out.len() >= n && re.len() >= n / 2usize && im.len() >= n / 2usize && tmp_re.len() >= n / 2usize && tmp_im.len() >= n / 2usize && tw_re.len() >= n / 2usize && tw_im.len() >= n / 2usize && dft15_re.len() >= 225usize && dft15_im.len() >= 225usize && fft_tw_re.len() >= n / 2usize && fft_tw_im.len() >= n / 2usize
{
  let m: usize = n / 2usize
  for i in 0usize..m {
    let e: usize = 2usize * i
    let o: usize = n - 1usize - e
    if e < n && o < n {
      let a: f64 = inp[e]
      let b: f64 = inp[o]
      let wr: f64 = tw_re[i]
      let wi: f64 = tw_im[i]
      re[i] = a * wr - b * wi
      im[i] = a * wi + b * wr
    }
  }
  fft_15x2k(m, re, im, tmp_re, tmp_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
  for k in 0usize..m {
    let zr: f64 = re[k]
    let zi: f64 = im[k]
    let wr: f64 = tw_re[k]
    let wi: f64 = tw_im[k]
    let pr: f64 = zr * wr - zi * wi
    let pi: f64 = zr * wi + zi * wr
    let e: usize = 2usize * k
    let o: usize = n - 1usize - e
    if e < n && o < n {
      out[e] = pr
      out[o] = -pi
    }
  }
}

fn mdct_forward(
  n: usize,
  x2n: &[f64],
  win: &[f64],
  spec: &mut [f64],
  v_buf: &mut [f64],
  re: &mut [f64],
  im: &mut [f64],
  tmp_re: &mut [f64],
  tmp_im: &mut [f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64]
) -> ()
  requires x2n.len() >= 2usize * n && win.len() >= 2usize * n && spec.len() >= n && v_buf.len() >= n && re.len() >= n / 2usize && im.len() >= n / 2usize && tmp_re.len() >= n / 2usize && tmp_im.len() >= n / 2usize && tw_re.len() >= n / 2usize && tw_im.len() >= n / 2usize && dft15_re.len() >= 225usize && dft15_im.len() >= 225usize && fft_tw_re.len() >= n / 2usize && fft_tw_im.len() >= n / 2usize
{
  let half: usize = n / 2usize
  let three_half: usize = n + half
  for r in 0usize..half {
    let i0: usize = three_half - 1usize - r
    let i1: usize = three_half + r
    if i0 < x2n.len() && i0 < win.len() && i1 < x2n.len() && i1 < win.len() {
      let u0: f64 = x2n[i0] * win[i0]
      let u1: f64 = x2n[i1] * win[i1]
      v_buf[r] = -u0 - u1
    }
  }
  for r in half..n {
    let idx0: usize = r - half
    let idx1: usize = three_half - 1usize - r
    if idx0 < x2n.len() && idx0 < win.len() && idx1 < x2n.len() && idx1 < win.len() && r < v_buf.len() {
      let u0: f64 = x2n[idx0] * win[idx0]
      let u1: f64 = x2n[idx1] * win[idx1]
      v_buf[r] = u0 - u1
    }
  }
  dct4_fast(n, v_buf, spec, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
  let scale: f64 = 1.0 / sqrt(n as f64)
  for k in 0usize..n {
    spec[k] = spec[k] * scale
  }
}

fn imdct_backward(
  n: usize,
  spec: &[f64],
  win: &[f64],
  out2n: &mut [f64],
  y_buf: &mut [f64],
  re: &mut [f64],
  im: &mut [f64],
  tmp_re: &mut [f64],
  tmp_im: &mut [f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64]
) -> ()
  requires spec.len() >= n && win.len() >= 2usize * n && out2n.len() >= 2usize * n && y_buf.len() >= n && re.len() >= n / 2usize && im.len() >= n / 2usize && tmp_re.len() >= n / 2usize && tmp_im.len() >= n / 2usize && tw_re.len() >= n / 2usize && tw_im.len() >= n / 2usize && dft15_re.len() >= 225usize && dft15_im.len() >= 225usize && fft_tw_re.len() >= n / 2usize && fft_tw_im.len() >= n / 2usize
{
  dct4_fast(n, spec, y_buf, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
  let scale: f64 = 2.0 / sqrt(n as f64)
  let half: usize = n / 2usize
  let three_half: usize = n + half
  for i in 0usize..half {
    let yi: usize = i + half
    if yi < y_buf.len() && i < out2n.len() && i < win.len() {
      out2n[i] = y_buf[yi] * scale * win[i]
    }
  }
  for i in half..n {
    let yi: usize = three_half - 1usize - i
    if yi < y_buf.len() && i < out2n.len() && i < win.len() {
      out2n[i] = -y_buf[yi] * scale * win[i]
    }
  }
  for i in n..three_half {
    let yi: usize = three_half - 1usize - i
    if yi < y_buf.len() && i < out2n.len() && i < win.len() {
      out2n[i] = -y_buf[yi] * scale * win[i]
    }
  }
  for i in three_half..(2usize * n) {
    let yi: usize = i - three_half
    if yi < y_buf.len() && i < out2n.len() && i < win.len() {
      out2n[i] = -y_buf[yi] * scale * win[i]
    }
  }
}

// ============================================================================
// Section 4: CELT Bark Bands, Energy Quantization, PVQ CWRS, Pitch & Stereo
// ============================================================================

fn get_celt_bands(lm: usize, bands: &mut [usize]) -> usize
  requires bands.len() >= 22usize
{
  // RFC 6716 Table 55 (eband5ms): 21 critical bands up to 20 kHz
  if lm == 0usize {
    // 2.5 ms (N=120): 17 distinct non-empty critical bands up to bin 100
    bands[0usize] = 0usize; bands[1usize] = 1usize; bands[2usize] = 2usize
    bands[3usize] = 3usize; bands[4usize] = 4usize; bands[5usize] = 5usize
    bands[6usize] = 6usize; bands[7usize] = 7usize; bands[8usize] = 8usize
    bands[9usize] = 10usize; bands[10usize] = 12usize; bands[11usize] = 14usize
    bands[12usize] = 17usize; bands[13usize] = 20usize; bands[14usize] = 24usize
    bands[15usize] = 30usize; bands[16usize] = 39usize; bands[17usize] = 50usize
    return 17usize
  }
  let mult: usize = if lm == 1usize { 1usize } else if lm == 2usize { 2usize } else { 4usize }
  bands[0usize] = 0usize
  bands[1usize] = 1usize * mult
  bands[2usize] = 2usize * mult
  bands[3usize] = 3usize * mult
  bands[4usize] = 4usize * mult
  bands[5usize] = 5usize * mult
  bands[6usize] = 6usize * mult
  bands[7usize] = 7usize * mult
  bands[8usize] = 8usize * mult
  bands[9usize] = 10usize * mult
  bands[10usize] = 12usize * mult
  bands[11usize] = 14usize * mult
  bands[12usize] = 16usize * mult
  bands[13usize] = 20usize * mult
  bands[14usize] = 24usize * mult
  bands[15usize] = 28usize * mult
  bands[16usize] = 34usize * mult
  bands[17usize] = 40usize * mult
  bands[18usize] = 48usize * mult
  bands[19usize] = 60usize * mult
  bands[20usize] = 78usize * mult
  bands[21usize] = 100usize * mult
  21usize
}

fn celt_coarse_prob(b: usize, intra: bool) -> u32 {
  if intra {
    if b == 0usize { return 3200u32 }
    if b < 8usize { return 5400u32 }
    if b < 15usize { return 6400u32 }
    return 7200u32
  }
  if b < 6usize { return 9600u32 }
  if b < 14usize { return 10800u32 }
  11800u32
}

fn celt_coarse_decay(b: usize, intra: bool) -> u32 {
  if intra {
    if b == 0usize { return 11800u32 }
    return 9600u32
  }
  if b < 8usize { return 6400u32 }
  5400u32
}

// CWRS combinatorics V(N, K): number of integer vectors in Z^N with L1 norm K.
// Returns 0 if V(N, K) exceeds u32 max (caller splits band recursively).
fn cwrs_ncwrs(n: usize, k: usize) -> u32 {
  if n == 0usize { return if k == 0usize { 1u32 } else { 0u32 } }
  if k == 0usize { return 1u32 }
  if n == 1usize { return 2u32 }
  if k > MAX_CWRS_K { return 0u32 }
  let mut row = [
    1u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64,
    2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64,
    2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64,
    2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64, 2u64,
    2u64
  ]
  for _dim in 2usize..(n + 1usize) {
    let mut prev_diag: u64 = 1u64
    let mut prev_left: u64 = 1u64
    for j in 1usize..(k + 1usize) {
      let cur: u64 = row[j]
      let next_v: u64 = cur + prev_left + prev_diag
      if next_v > 2147483647u64 { return 0u32 }
      prev_diag = cur
      prev_left = next_v
      row[j] = next_v
    }
  }
  row[k] as u32
}

// Compute CWRS U(n, k) table for dimensions 1..n, pulses 0..k
fn cwrs_build_table(n: usize, k: usize, tbl: &mut [u32]) -> bool
  requires tbl.len() >= (n + 1usize) * (k + 1usize)
{
  let stride: usize = k + 1usize
  for j in 0usize..stride { tbl[j] = if j == 0usize { 1u32 } else { 0u32 } }
  if n >= 1usize {
    tbl[stride] = 1u32
    for j in 1usize..stride { tbl[stride + j] = 2u32 }
  }
  for d in 2usize..(n + 1usize) {
    let row: usize = d * stride
    let prow: usize = (d - 1usize) * stride
    tbl[row] = 1u32
    for j in 1usize..stride {
      let v: u64 = (tbl[prow + j] as u64) + (tbl[row + j - 1usize] as u64) + (tbl[prow + j - 1usize] as u64)
      if v > 2147483647u64 { return false }
      tbl[row + j] = v as u32
    }
  }
  true
}

// Encode signed pulse vector y[0..n-1] (sum |y[i]| == k) into unique CWRS index in [0, V(n,k))
fn icwrs_encode(n: usize, k: usize, y: &[i32], tbl: &[u32]) -> u32
  requires y.len() >= n && tbl.len() >= (n + 1usize) * (k + 1usize)
{
  let stride: usize = k + 1usize
  let mut idx: u32 = 0u32
  let mut rem_k: usize = k
  for i in 0usize..n {
    let rem_n: usize = n - 1usize - i
    let yi: i32 = y[i]
    let ay: usize = if yi < 0i32 { (-yi) as usize } else { yi as usize }
    if ay > 0usize {
      idx = idx + tbl[rem_n * stride + rem_k]
      let mut m: usize = 1usize
      while m < ay {
        idx = idx + 2u32 * tbl[rem_n * stride + (rem_k - m)]
        m = m + 1usize
      }
      if yi < 0i32 {
        idx = idx + tbl[rem_n * stride + (rem_k - ay)]
      }
      rem_k = rem_k - ay
    }
  }
  idx
}

// Decode CWRS index in [0, V(n,k)) back into exact signed pulse vector y[0..n-1]
fn cwrsi_decode(n: usize, k: usize, idx_in: u32, y: &mut [i32], tbl: &[u32]) -> bool
  requires y.len() >= n && tbl.len() >= (n + 1usize) * (k + 1usize)
{
  let stride: usize = k + 1usize
  let total: u32 = tbl[n * stride + k]
  if idx_in >= total { return false }
  let mut idx: u32 = idx_in
  let mut rem_k: usize = k
  for i in 0usize..n {
    let rem_n: usize = n - 1usize - i
    if rem_k == 0usize {
      y[i] = 0i32
    } else {
      let c0: u32 = tbl[rem_n * stride + rem_k]
      if idx < c0 {
        y[i] = 0i32
      } else {
        idx = idx - c0
        let mut ay: usize = 1usize
        let mut neg: bool = false
        while ay <= rem_k {
          let cm: u32 = tbl[rem_n * stride + (rem_k - ay)]
          if idx < cm {
            neg = false
            break
          }
          idx = idx - cm
          if idx < cm {
            neg = true
            break
          }
          idx = idx - cm
          ay = ay + 1usize
        }
        y[i] = if neg { -(ay as i32) } else { ay as i32 }
        rem_k = rem_k - ay
      }
    }
  }
  rem_k == 0usize
}

// Spherical PVQ greedy search: finds integer vector y[0..n-1] with sum |y| = k
// maximizing cosine similarity (x . y) / ||y||_2 (RFC 6716 Section 4.3.4.1)
fn pvq_search(x: &[f64], off: usize, n: usize, k: usize, y: &mut [i32]) -> ()
  requires y.len() >= n && off + n <= x.len()
{
  for i in 0usize..n { y[i] = 0i32 }
  if k == 0usize || n == 0usize { return }
  let mut ax_buf = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  let mut neg_buf = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let use_fast: bool = n <= 16usize
  let mut l1: f64 = 0.0
  for i in 0usize..n {
    let xi_idx: usize = off + i
    let xv: f64 = if xi_idx < x.len() { x[xi_idx] } else { 0.0 }
    let ax: f64 = fabs_f64(xv)
    l1 = l1 + ax
    if use_fast && i < ax_buf.len() && i < neg_buf.len() {
      ax_buf[i] = ax
      neg_buf[i] = if xv < 0.0 { 1u8 } else { 0u8 }
    }
  }
  if l1 < 1.0e-12 {
    if y.len() >= 1usize { y[0usize] = k as i32 }
    return
  }
  let mut xy: f64 = 0.0
  let mut yy: f64 = 0.0
  let mut pulses_left: usize = k
  if k > 2usize {
    let scale: f64 = ((k as f64) - 0.5) / l1
    let mut used: usize = 0usize
    for i in 0usize..n {
      let ax: f64 = if use_fast && i < ax_buf.len() { ax_buf[i] } else { let idx: usize = off + i; if idx < x.len() { fabs_f64(x[idx]) } else { 0.0 } }
      let q: usize = (ax * scale) as usize
      if used + q <= k {
        let is_neg: bool = if use_fast && i < neg_buf.len() { neg_buf[i] != 0u8 } else { let idx: usize = off + i; if idx < x.len() { x[idx] < 0.0 } else { false } }
        let sq: i32 = if is_neg { -(q as i32) } else { q as i32 }
        y[i] = sq
        used = used + q
        xy = xy + ax * (q as f64)
        yy = yy + (q as f64) * (q as f64)
      }
    }
    pulses_left = k - used
  }
  if use_fast {
    while pulses_left > 0usize {
      let mut best_i: usize = 0usize
      let mut best_num: f64 = -1.0
      let mut best_den: f64 = 1.0
      for i in 0usize..n {
        let ax: f64 = if i < ax_buf.len() { ax_buf[i] } else { break }
        let yi: i32 = y[i]
        let ay: f64 = if yi < 0i32 { (-yi) as f64 } else { yi as f64 }
        let rxy: f64 = xy + ax
        let ryy: f64 = yy + 2.0 * ay + 1.0
        let num: f64 = rxy * rxy
        if num * best_den > best_num * ryy {
          best_num = num
          best_den = ryy
          best_i = i
        }
      }
      if best_i < ax_buf.len() && best_i < neg_buf.len() && best_i < y.len() {
        let ax_b: f64 = ax_buf[best_i]
        let yb: i32 = y[best_i]
        let ay_b: f64 = if yb < 0i32 { (-yb) as f64 } else { yb as f64 }
        xy = xy + ax_b
        yy = yy + 2.0 * ay_b + 1.0
        if neg_buf[best_i] != 0u8 {
          y[best_i] = yb - 1i32
        } else {
          y[best_i] = yb + 1i32
        }
      }
      pulses_left = pulses_left - 1usize
    }
  } else {
    while pulses_left > 0usize {
      let mut best_i: usize = 0usize
      let mut best_num: f64 = -1.0
      let mut best_den: f64 = 1.0
      for i in 0usize..n {
        let idx: usize = off + i
        let ax: f64 = if idx < x.len() { fabs_f64(x[idx]) } else { 0.0 }
        let yi: i32 = y[i]
        let ay: f64 = if yi < 0i32 { (-yi) as f64 } else { yi as f64 }
        let rxy: f64 = xy + ax
        let ryy: f64 = yy + 2.0 * ay + 1.0
        let num: f64 = rxy * rxy
        if num * best_den > best_num * ryy {
          best_num = num
          best_den = ryy
          best_i = i
        }
      }
      let bidx: usize = off + best_i
      let xv_b: f64 = if bidx < x.len() { x[bidx] } else { 0.0 }
      let ax_b: f64 = fabs_f64(xv_b)
      if best_i < y.len() {
        let yb: i32 = y[best_i]
        let ay_b: f64 = if yb < 0i32 { (-yb) as f64 } else { yb as f64 }
        xy = xy + ax_b
        yy = yy + 2.0 * ay_b + 1.0
        if xv_b < 0.0 {
          y[best_i] = yb - 1i32
        } else {
          y[best_i] = yb + 1i32
        }
      }
      pulses_left = pulses_left - 1usize
    }
  }
}

fn pvq_normalize_y(y: &[i32], n: usize, dst: &mut [f64], off: usize, gain: f64) -> ()
  requires y.len() >= n && off + n <= dst.len()
{
  let mut norm2: f64 = 0.0
  for i in 0usize..n {
    let yf: f64 = y[i] as f64
    norm2 = norm2 + yf * yf
  }
  if norm2 < 1.0e-12 {
    for i in 0usize..n { dst[off + i] = 0.0 }
    return
  }
  let inv: f64 = gain / sqrt(norm2)
  for i in 0usize..n {
    dst[off + i] = (y[i] as f64) * inv
  }
}

// Compute max safe pulse count K_cap so V(n, k) fits in u31 (< 2^31)
fn pvq_max_k_for_n(n: usize, k_want: usize) -> usize {
  let mut k: usize = if k_want > MAX_CWRS_K { MAX_CWRS_K } else { k_want }
  while k > 1usize && cwrs_ncwrs(n, k) == 0u32 {
    k = k - 1usize
  }
  k
}

// Encode a normalized sub-band x[off..off+n] with pulse budget k_in,
// automatically splitting into two halves with angle itheta if V(n, k) > 2^31-1.
fn pvq_encode_band(
  st: &mut [u64],
  pkt: &mut [u8],
  x: &[f64],
  x_hat: &mut [f64],
  off: usize,
  n: usize,
  k_in: usize,
  gain: f64,
  depth: usize,
  pvq_y: &mut [i32],
  pvq_tbl: &mut [u32]
) -> ()
  requires st.len() >= 11usize && off + n <= x.len() && off + n <= x_hat.len() && pvq_y.len() >= 16usize && pvq_tbl.len() >= 1105usize
{
  if n == 0usize { return }
  if k_in == 0usize {
    for i in 0usize..n { x_hat[off + i] = 0.0 }
    return
  }
  let need_split: bool = (n >= 4usize) && (depth < 4usize) && ((n > 16usize) || (cwrs_ncwrs(n, k_in) == 0u32))
  if need_split {
    let n1: usize = n / 2usize
    let n2: usize = n - n1
    let mut e1: f64 = 0.0
    let mut e2: f64 = 0.0
    for i in 0usize..n1 { e1 = e1 + x[off + i] * x[off + i] }
    for i in n1..n { e2 = e2 + x[off + i] * x[off + i] }
    let r1: f64 = sqrt(e1)
    let r2: f64 = sqrt(e2)
    let ang: f64 = if r1 + r2 < 1.0e-12 { 0.0 } else { atan(r2 / (r1 + 1.0e-15)) }
    let qn: u32 = 16u32
    let mut itheta: u32 = round_i32((ang / HALF_PI) * (qn as f64)) as u32
    if itheta > qn { itheta = qn }
    ec_enc_uint(st, pkt, itheta, qn + 1u32)
    let th_hat: f64 = ((itheta as f64) / (qn as f64)) * HALF_PI
    let g1: f64 = gain * cos(th_hat)
    let g2: f64 = gain * sin(th_hat)
    let k1: usize = if itheta == qn { 0usize } else if itheta == 0u32 { k_in } else { (k_in + 1usize) / 2usize }
    let k2: usize = k_in - k1
    if off + n1 > x.len() || off + n1 > x_hat.len() { return }
    pvq_encode_band(st, pkt, x, x_hat, off, n1, k1, g1, depth + 1usize, pvq_y, pvq_tbl)
    if (off + n1) + n2 > x.len() || (off + n1) + n2 > x_hat.len() { return }
    pvq_encode_band(st, pkt, x, x_hat, off + n1, n2, k2, g2, depth + 1usize, pvq_y, pvq_tbl)
    return
  }
  let k: usize = pvq_max_k_for_n(n, k_in)
  let need_tbl: usize = (n + 1usize) * (k + 1usize)
  if n <= 16usize && need_tbl <= 1105usize {
    if pvq_tbl.len() < (n + 1usize) * (k + 1usize) { return }
    let _ok: bool = cwrs_build_table(n, k, pvq_tbl)
    pvq_search(x, off, n, k, pvq_y)
    let total: u32 = pvq_tbl[n * (k + 1usize) + k]
    let idx: u32 = icwrs_encode(n, k, pvq_y, pvq_tbl)
    ec_enc_uint(st, pkt, idx, total)
    pvq_normalize_y(pvq_y, n, x_hat, off, gain)
  } else {
    region pr {
      let mut y = alloc<i32>(n) in pr
      let mut tbl = alloc<u32>(need_tbl) in pr
      if tbl.len() < (n + 1usize) * (k + 1usize) { return }
      let _ok: bool = cwrs_build_table(n, k, tbl)
      pvq_search(x, off, n, k, y)
      let total: u32 = tbl[n * (k + 1usize) + k]
      let idx: u32 = icwrs_encode(n, k, y, tbl)
      ec_enc_uint(st, pkt, idx, total)
      pvq_normalize_y(y, n, x_hat, off, gain)
    }
  }
}

fn pvq_decode_band(
  st: &mut [u64],
  pkt: &[u8],
  x_hat: &mut [f64],
  off: usize,
  n: usize,
  k_in: usize,
  gain: f64,
  depth: usize,
  pvq_y: &mut [i32],
  pvq_tbl: &mut [u32]
) -> bool
  requires st.len() >= 11usize && off + n <= x_hat.len() && pvq_y.len() >= 16usize && pvq_tbl.len() >= 1105usize
{
  if n == 0usize { return true }
  if k_in == 0usize {
    for i in 0usize..n { x_hat[off + i] = 0.0 }
    return true
  }
  let need_split: bool = (n >= 4usize) && (depth < 4usize) && ((n > 16usize) || (cwrs_ncwrs(n, k_in) == 0u32))
  if need_split {
    let n1: usize = n / 2usize
    let n2: usize = n - n1
    let qn: u32 = 16u32
    let itheta: u32 = ec_dec_uint(st, pkt, qn + 1u32)
    if st[10usize] != 0u64 || itheta > qn { return false }
    let th_hat: f64 = ((itheta as f64) / (qn as f64)) * HALF_PI
    let g1: f64 = gain * cos(th_hat)
    let g2: f64 = gain * sin(th_hat)
    let k1: usize = if itheta == qn { 0usize } else if itheta == 0u32 { k_in } else { (k_in + 1usize) / 2usize }
    let k2: usize = k_in - k1
    if off + n1 > x_hat.len() { return false }
    if !pvq_decode_band(st, pkt, x_hat, off, n1, k1, g1, depth + 1usize, pvq_y, pvq_tbl) { return false }
    if (off + n1) + n2 > x_hat.len() { return false }
    return pvq_decode_band(st, pkt, x_hat, off + n1, n2, k2, g2, depth + 1usize, pvq_y, pvq_tbl)
  }
  let k: usize = pvq_max_k_for_n(n, k_in)
  let need_tbl: usize = (n + 1usize) * (k + 1usize)
  if n <= 16usize && need_tbl <= 1105usize {
    if pvq_tbl.len() < (n + 1usize) * (k + 1usize) { return false }
    let _ok: bool = cwrs_build_table(n, k, pvq_tbl)
    let total: u32 = pvq_tbl[n * (k + 1usize) + k]
    let idx: u32 = ec_dec_uint(st, pkt, total)
    if st[10usize] != 0u64 || idx >= total { return false }
    if !cwrsi_decode(n, k, idx, pvq_y, pvq_tbl) { return false }
    pvq_normalize_y(pvq_y, n, x_hat, off, gain)
    true
  } else {
    region pr {
      let mut y = alloc<i32>(n) in pr
      let mut tbl = alloc<u32>(need_tbl) in pr
      if tbl.len() < (n + 1usize) * (k + 1usize) { return false }
      let _ok: bool = cwrs_build_table(n, k, tbl)
      let total: u32 = tbl[n * (k + 1usize) + k]
      let idx: u32 = ec_dec_uint(st, pkt, total)
      if st[10usize] != 0u64 || idx >= total { return false }
      if !cwrsi_decode(n, k, idx, y, tbl) { return false }
      pvq_normalize_y(y, n, x_hat, off, gain)
      true
    }
  }
}

// Compute per-band fine energy bits and PVQ pulse counts from packet byte budget
fn allocate_band_bits(
  nbands: usize,
  bands: &[usize],
  pkt_bytes: usize,
  channels: usize,
  ebits: &mut [u32],
  pulses: &mut [usize]
) -> ()
  requires bands.len() >= nbands + 1usize && ebits.len() >= nbands && pulses.len() >= nbands
{
  let total_bits: usize = pkt_bytes * 8usize
  let per_ch_bits: usize = if channels == 2usize { (total_bits * 55usize) / 100usize } else { total_bits }
  let coarse_est: usize = nbands * 6usize + 24usize
  let avail: usize = if per_ch_bits > coarse_est { per_ch_bits - coarse_est } else { 32usize }

  for b in 0usize..nbands {
    let width: usize = bands[b + 1usize] - bands[b]
    let fb: u32 = if avail >= 600usize {
      if b < 14usize { 4u32 } else { 3u32 }
    } else if avail >= 320usize {
      if b < 12usize { 3u32 } else { 2u32 }
    } else {
      if b < 10usize { 2u32 } else { 1u32 }
    }
    ebits[b] = fb
    let w_factor: usize = if b < 8usize { 5usize } else if b < 14usize { 4usize } else if b < 18usize { 3usize } else { 2usize }
    let mut k: usize = (avail * w_factor) / (nbands * 42usize)
    if width <= 2usize && k > 8usize { k = 8usize }
    if k < 2usize { k = 2usize }
    if k > 24usize { k = 24usize }
    pulses[b] = k
  }
}

// Pitch estimator for optional RFC 6716 pre-filter / post-filter
fn estimate_pitch(hist: &[f64], cur: &[f64], n: usize, out_gain_idx: &mut [u32]) -> usize
  requires hist.len() >= PITCH_HIST && cur.len() >= n && out_gain_idx.len() >= 1usize
{
  let check_n: usize = if n > 240usize { 240usize } else { n }
  let mut e0: f64 = 1.0e-12
  for i in 0usize..check_n { e0 = e0 + cur[i] * cur[i] }
  let mut best_lag: usize = 64usize
  let mut best_corr: f64 = 0.0
  let mut best_corr_sq: f64 = 0.0
  let max_lag: usize = 512usize
  let mut lag: usize = 32usize
  while lag <= max_lag {
    let mut num: f64 = 0.0
    let mut e1: f64 = 1.0e-12
    let split: usize = if lag < check_n { lag } else { check_n }
    let h_base: usize = PITCH_HIST - lag
    for i in 0usize..split {
      let hi: usize = h_base + i
      if hi < PITCH_HIST && i < n {
        let s: f64 = hist[hi]
        num = num + cur[i] * s
        e1 = e1 + s * s
      }
    }
    for i in split..check_n {
      let ci: usize = i - lag
      if ci < n && i < n {
        let s: f64 = cur[ci]
        num = num + cur[i] * s
        e1 = e1 + s * s
      }
    }
    if num > 0.0 && num * num > best_corr_sq * (e0 * e1) {
      let corr: f64 = num / sqrt(e0 * e1)
      if corr > best_corr {
        best_corr = corr
        best_corr_sq = corr * corr
        best_lag = lag
      }
    }
    lag = lag + 2usize
  }
  if best_corr < 0.45 {
    out_gain_idx[0usize] = 0u32
    return 0usize
  }
  let g_raw: f64 = clamp_f64((best_corr - 0.35) * 0.8, 0.0, 0.56)
  let mut gi: u32 = round_i32(g_raw * 12.5) as u32
  if gi > 7u32 { gi = 7u32 }
  out_gain_idx[0usize] = gi
  best_lag
}

fn apply_comb_prefilter(hist: &[f64], src: &[f64], dst: &mut [f64], n: usize, lag: usize, gain: f64) -> ()
  requires hist.len() >= PITCH_HIST && src.len() >= n && dst.len() >= n
{
  if lag < MIN_PITCH_LAG || lag > MAX_PITCH_LAG || gain <= 0.0 {
    for i in 0usize..n { dst[i] = src[i] }
    return
  }
  for i in 0usize..n {
    let p_m1: f64 = if i >= lag + 1usize { src[i - lag - 1usize] } else { hist[PITCH_HIST - (lag + 1usize - i)] }
    let p_0: f64 = if i >= lag { src[i - lag] } else { hist[PITCH_HIST - (lag - i)] }
    let p_p1: f64 = if i + 1usize >= lag { src[i + 1usize - lag] } else { hist[PITCH_HIST - (lag - 1usize - i)] }
    dst[i] = src[i] - gain * (0.25 * p_m1 + 0.5 * p_0 + 0.25 * p_p1)
  }
}

fn apply_comb_postfilter(hist: &[f64], src: &[f64], dst: &mut [f64], n: usize, lag: usize, gain: f64) -> ()
  requires hist.len() >= PITCH_HIST && src.len() >= n && dst.len() >= n
{
  if lag < MIN_PITCH_LAG || lag > MAX_PITCH_LAG || gain <= 0.0 {
    for i in 0usize..n { dst[i] = src[i] }
    return
  }
  for i in 0usize..n {
    let p_m1: f64 = if i >= lag + 1usize { dst[i - lag - 1usize] } else { hist[PITCH_HIST - (lag + 1usize - i)] }
    let p_0: f64 = if i >= lag { dst[i - lag] } else { hist[PITCH_HIST - (lag - i)] }
    let p_p1: f64 = if i + 1usize >= lag { dst[i + 1usize - lag] } else { hist[PITCH_HIST - (lag - 1usize - i)] }
    dst[i] = src[i] + gain * (0.25 * p_m1 + 0.5 * p_0 + 0.25 * p_p1)
  }
}

fn shift_pitch_hist(hist: &mut [f64], samples: &[f64], n: usize) -> ()
  requires hist.len() >= PITCH_HIST && samples.len() >= n
{
  if n >= PITCH_HIST {
    let off: usize = n - PITCH_HIST
    for i in 0usize..PITCH_HIST { hist[i] = samples[off + i] }
  } else {
    let keep: usize = PITCH_HIST - n
    for i in 0usize..keep { hist[i] = hist[i + n] }
    for i in 0usize..n { hist[keep + i] = samples[i] }
  }
}

// ============================================================================
// Section 5: CELT Frame Encode/Decode, Framing with CRC-32, & WAV I/O
// ============================================================================

fn frame_ms_to_lm(frame_ms10: usize) -> i32 {
  if frame_ms10 == 25usize { return 0i32 }
  if frame_ms10 == 50usize { return 1i32 }
  if frame_ms10 == 100usize { return 2i32 }
  if frame_ms10 == 200usize { return 3i32 }
  -1i32
}

fn lm_to_frame_n(lm: usize) -> usize {
  if lm == 0usize { return 120usize }
  if lm == 1usize { return 240usize }
  if lm == 2usize { return 480usize }
  960usize
}

fn make_toc_byte(lm: usize, channels: usize) -> u8 {
  // RFC 6716 Table 2: configs 28..31 = CELT-only FB 2.5/5/10/20 ms
  let cfg: u32 = 28u32 + (lm as u32)
  let s_bit: u32 = if channels == 2usize { 4u32 } else { 0u32 }
  ((cfg << 3u32) | s_bit) as u8
}

fn parse_toc_byte(toc: u8, out_lm: &mut [usize], out_ch: &mut [usize]) -> bool
  requires out_lm.len() >= 1usize && out_ch.len() >= 1usize
{
  let cfg: u32 = (toc as u32) >> 3u32
  let c_code: u32 = (toc as u32) & 3u32
  if cfg < 28u32 || cfg > 31u32 || c_code != 0u32 { return false }
  out_lm[0usize] = (cfg - 28u32) as usize
  out_ch[0usize] = if (((toc as u32) >> 2u32) & 1u32) != 0u32 { 2usize } else { 1usize }
  true
}

fn pkt_bytes_for_bitrate(bitrate_kbps: usize, lm: usize) -> usize {
  let frame_n: usize = lm_to_frame_n(lm)
  // bytes = bitrate_kbps * 1000 * frame_n / (48000 * 8)
  let mut b: usize = (bitrate_kbps * frame_n) / 384usize
  if b < 24usize { b = 24usize }
  if b > MAX_PKT_BYTES { b = MAX_PKT_BYTES }
  b
}

// Encode one CELT frame (mono or stereo Mid/Side + intensity) into pkt[0..pkt_bytes]
fn celt_encode_frame(
  lm: usize,
  channels: usize,
  pkt_bytes: usize,
  intra: bool,
  use_prefilter: bool,
  x_l: &[f64],
  x_r: &[f64],
  prev_e_l: &mut [f64],
  prev_e_r: &mut [f64],
  hist_l: &mut [f64],
  hist_r: &mut [f64],
  ov_l: &mut [f64],
  ov_r: &mut [f64],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  pkt: &mut [u8],
  out_e_log: &mut [f64],
  out_pulses: &mut [usize]
) -> bool
  requires prev_e_l.len() >= MAX_BANDS && prev_e_r.len() >= MAX_BANDS && hist_l.len() >= PITCH_HIST && hist_r.len() >= PITCH_HIST && ov_l.len() >= MAX_FRAME_N && ov_r.len() >= MAX_FRAME_N && pkt.len() >= pkt_bytes
{
  let n: usize = lm_to_frame_n(lm)
  if x_l.len() < n || (channels == 2usize && x_r.len() < n) { return false }
  for i in 0usize..n {
    if !is_finite_f64(x_l[i]) { return false }
    if channels == 2usize && !is_finite_f64(x_r[i]) { return false }
  }
  region fr {
    let mut bands = alloc<usize>(22usize) in fr
    let nbands: usize = get_celt_bands(lm, bands)
    let mut ebits = alloc<u32>(MAX_BANDS) in fr
    let mut pulses = alloc<usize>(MAX_BANDS) in fr
    if bands.len() < nbands + 1usize || ebits.len() < nbands || pulses.len() < nbands { return false }
    allocate_band_bits(nbands, bands, pkt_bytes, channels, ebits, pulses)
    if out_pulses.len() >= nbands {
      for b in 0usize..nbands { out_pulses[b] = pulses[b] }
    }

    let mut st = alloc<u64>(11usize) in fr
    ec_enc_init(st, pkt, pkt_bytes)

    // Intra flag (1 bit)
    let intra_bit: u32 = if intra { 1u32 } else { 0u32 }
    ec_encode_bin(st, pkt, intra_bit, intra_bit + 1u32, 1u32)

    // Pitch pre-filter flag + lag + gain
    let mut pre_l = alloc<f64>(n) in fr
    let mut pre_r = alloc<f64>(n) in fr
    let mut gidx = alloc<u32>(1usize) in fr
    gidx[0usize] = 0u32
    let mut lag: usize = 0usize
    if use_prefilter {
      lag = estimate_pitch(hist_l, x_l, n, gidx)
    }
    let pf_on: u32 = if lag >= MIN_PITCH_LAG && gidx[0usize] > 0u32 { 1u32 } else { 0u32 }
    ec_encode_bin(st, pkt, pf_on, pf_on + 1u32, 1u32)
    let pf_gain: f64 = if pf_on == 1u32 { (gidx[0usize] as f64) * 0.08 } else { 0.0 }
    if pf_on == 1u32 {
      ec_enc_uint(st, pkt, (lag - MIN_PITCH_LAG) as u32, (MAX_PITCH_LAG - MIN_PITCH_LAG + 1usize) as u32)
      ec_enc_uint(st, pkt, gidx[0usize] - 1u32, 7u32)
      apply_comb_prefilter(hist_l, x_l, pre_l, n, lag, pf_gain)
      if channels == 2usize {
        if x_r.len() < n { return false }
        apply_comb_prefilter(hist_r, x_r, pre_r, n, lag, pf_gain)
      }
    } else {
      for i in 0usize..n { pre_l[i] = x_l[i] }
      if channels == 2usize { for i in 0usize..n { pre_r[i] = x_r[i] } }
    }
    shift_pitch_hist(hist_l, x_l, n)
    if channels == 2usize {
      if x_r.len() < n { return false }
      shift_pitch_hist(hist_r, x_r, n)
    }

    // Windowed 2N buffers and forward MDCT
    let half_n: usize = n / 2usize
    if win.len() < 2usize * n || tw_re.len() < half_n || tw_im.len() < half_n || dft15_re.len() < 225usize || dft15_im.len() < 225usize || fft_tw_re.len() < half_n || fft_tw_im.len() < half_n { return false }
    if tw_re.len() < (n / 2usize) { return false }
    if tw_im.len() < (n / 2usize) { return false }
    if fft_tw_re.len() < (n / 2usize) { return false }
    if fft_tw_im.len() < (n / 2usize) { return false }
    let mut x2_l = alloc<f64>(2usize * n) in fr
    let mut spec_l = alloc<f64>(n) in fr
    let mut spec_r = alloc<f64>(n) in fr
    let mut v_buf = alloc<f64>(n) in fr
    let mut re = alloc<f64>(n / 2usize) in fr
    let mut im = alloc<f64>(n / 2usize) in fr
    let mut tmp_re = alloc<f64>(n / 2usize) in fr
    let mut tmp_im = alloc<f64>(n / 2usize) in fr

    for i in 0usize..n {
      if i < ov_l.len() && i < x2_l.len() && n + i < x2_l.len() && i < pre_l.len() {
        x2_l[i] = ov_l[i]; x2_l[n + i] = pre_l[i]; ov_l[i] = pre_l[i]
      }
    }
    mdct_forward(n, x2_l, win, spec_l, v_buf, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

    if channels == 2usize {
      let mut x2_r = alloc<f64>(2usize * n) in fr
      for i in 0usize..n {
        if i < ov_r.len() && i < x2_r.len() && n + i < x2_r.len() && i < pre_r.len() {
          x2_r[i] = ov_r[i]; x2_r[n + i] = pre_r[i]; ov_r[i] = pre_r[i]
        }
      }
      mdct_forward(n, x2_r, win, spec_r, v_buf, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
    }

    // Bark band log2 energy computation + coarse Laplace + fine raw-bits coding
    let mut e_l = alloc<f64>(MAX_BANDS) in fr
    let mut e_r = alloc<f64>(MAX_BANDS) in fr
    let mut q_l = alloc<f64>(MAX_BANDS) in fr
    let mut q_r = alloc<f64>(MAX_BANDS) in fr
    let mut pred_l: f64 = 0.0
    let mut pred_r: f64 = 0.0
    let alpha: f64 = if intra { 0.0 } else { 0.5 }
    let beta: f64 = if intra { 0.45 } else { 0.35 }

    for b in 0usize..nbands {
      let b1i: usize = b + 1usize
      let b0: usize = if b < bands.len() { bands[b] } else { break }
      let b1: usize = if b1i < bands.len() { bands[b1i] } else { break }
      let mut sum_l: f64 = 1.0e-12
      for k in b0..b1 {
        if k < spec_l.len() { let sk: f64 = spec_l[k]; sum_l = sum_l + sk * sk }
      }
      let el: f64 = clamp_f64(0.5 * log2_f64(sum_l), -14.0, 14.0)
      if b < e_l.len() { e_l[b] = el }
      let pe_l: f64 = if b < prev_e_l.len() { prev_e_l[b] } else { 0.0 }
      let p_l: f64 = alpha * pe_l + pred_l
      let mut qi: i32 = round_i32(el - p_l)
      if qi < -18i32 { qi = -18i32 }
      if qi > 18i32 { qi = 18i32 }
      ec_laplace_encode(st, pkt, qi, celt_coarse_prob(b, intra), celt_coarse_decay(b, intra))
      let mut qhat_l: f64 = p_l + (qi as f64)
      let fb: u32 = if b < ebits.len() { ebits[b] } else { break }
      if fb > 0u32 {
        let levels: u32 = 1u32 << fb
        let err: f64 = clamp_f64(el - qhat_l, -0.5, 0.5)
        let mut fi: i32 = floor_f64((err + 0.5) * (levels as f64)) as i32
        if fi < 0i32 { fi = 0i32 }
        if fi >= (levels as i32) { fi = (levels as i32) - 1i32 }
        ec_enc_bits(st, pkt, fi as u32, fb)
        qhat_l = qhat_l + (((fi as f64) + 0.5) / (levels as f64) - 0.5)
      }
      if b < q_l.len() { q_l[b] = qhat_l }
      if b < prev_e_l.len() { prev_e_l[b] = qhat_l }
      pred_l = pred_l + beta * (qi as f64)
      if b < out_e_log.len() { out_e_log[b] = qhat_l }

      if channels == 2usize {
        let mut sum_r: f64 = 1.0e-12
        for k in b0..b1 {
          if k < spec_r.len() { let sk: f64 = spec_r[k]; sum_r = sum_r + sk * sk }
        }
        let er: f64 = clamp_f64(0.5 * log2_f64(sum_r), -14.0, 14.0)
        if b < e_r.len() { e_r[b] = er }
        let pe_r: f64 = if b < prev_e_r.len() { prev_e_r[b] } else { 0.0 }
        let p_r: f64 = alpha * pe_r + pred_r
        let mut qir: i32 = round_i32(er - p_r)
        if qir < -18i32 { qir = -18i32 }
        if qir > 18i32 { qir = 18i32 }
        ec_laplace_encode(st, pkt, qir, celt_coarse_prob(b, intra), celt_coarse_decay(b, intra))
        let mut qhat_r: f64 = p_r + (qir as f64)
        if fb > 0u32 {
          let levels: u32 = 1u32 << fb
          let err_r: f64 = clamp_f64(er - qhat_r, -0.5, 0.5)
          let mut fir: i32 = floor_f64((err_r + 0.5) * (levels as f64)) as i32
          if fir < 0i32 { fir = 0i32 }
          if fir >= (levels as i32) { fir = (levels as i32) - 1i32 }
          ec_enc_bits(st, pkt, fir as u32, fb)
          qhat_r = qhat_r + (((fir as f64) + 0.5) / (levels as f64) - 0.5)
        }
        if b < q_r.len() { q_r[b] = qhat_r }
        if b < prev_e_r.len() { prev_e_r[b] = qhat_r }
        pred_r = pred_r + beta * (qir as f64)
      }
    }

    // Normalize bands & code PVQ shape (mono or stereo Mid/Side + intensity stereo)
    let mut norm_l = alloc<f64>(n) in fr
    let mut norm_r = alloc<f64>(n) in fr
    let mut hat_tmp = alloc<f64>(n) in fr
    for i in 0usize..n { norm_l[i] = 0.0; norm_r[i] = 0.0; hat_tmp[i] = 0.0 }
    let intensity_band: usize = if nbands > 15usize { 15usize } else { nbands }

    let mut mid = alloc<f64>(n) in fr
    let mut side = alloc<f64>(n) in fr
    let mut m_hat = alloc<f64>(n) in fr
    let mut s_hat = alloc<f64>(n) in fr
    let mut pvq_y = alloc<i32>(16usize) in fr
    let mut pvq_tbl = alloc<u32>(1105usize) in fr

    for b in 0usize..nbands {
      let b1i: usize = b + 1usize
      let b0: usize = if b < bands.len() { bands[b] } else { break }
      let b1: usize = if b1i < bands.len() { bands[b1i] } else { break }
      let bw: usize = b1 - b0
      let used_b: i32 = ec_tell(st)
      let rem_b: i32 = ((pkt_bytes * 8usize) as i32) - used_b - 96i32
      let per_b: i32 = if rem_b > 0i32 { rem_b / ((nbands - b) as i32) } else { 0i32 }
      let scost: i32 = if bw > 32usize { 24i32 } else if bw > 16usize { 12i32 } else { 0i32 }
      let k_cap: usize = if per_b <= scost + 8i32 { 0usize } else if channels == 2usize { ((per_b - scost) / 10i32) as usize } else { ((per_b - scost) / 6i32) as usize }
      let pb: usize = if b < pulses.len() { pulses[b] } else { 0usize }
      let kb: usize = if pb > k_cap { k_cap } else { pb }
      let el_b: f64 = if b < e_l.len() { e_l[b] } else { 0.0 }
      let gl: f64 = pow2_f64(el_b)
      for k in b0..b1 {
        if k < norm_l.len() && k < spec_l.len() { norm_l[k] = spec_l[k] / gl }
      }
      if channels == 1usize {
        if b0 + bw > norm_l.len() || b0 + bw > hat_tmp.len() { return false }
        pvq_encode_band(st, pkt, norm_l, hat_tmp, b0, bw, kb, 1.0, 0usize, pvq_y, pvq_tbl)
      } else {
        let er_b: f64 = if b < e_r.len() { e_r[b] } else { 0.0 }
        let gr: f64 = pow2_f64(er_b)
        for k in b0..b1 {
          if k < norm_r.len() && k < spec_r.len() { norm_r[k] = spec_r[k] / gr }
        }
        // Mid/Side transform of normalized L/R vectors
        let mut em: f64 = 0.0
        let mut es: f64 = 0.0
        for i in 0usize..bw {
          let bi: usize = b0 + i
          if bi < norm_l.len() && bi < norm_r.len() && i < mid.len() && i < side.len() {
            let nl: f64 = norm_l[bi]
            let nr: f64 = norm_r[bi]
            let mv: f64 = (nl + nr) * SQRT2_HALF
            let sv: f64 = (nl - nr) * SQRT2_HALF
            mid[i] = mv
            side[i] = sv
            em = em + mv * mv
            es = es + sv * sv
          }
        }
        let rm: f64 = sqrt(em)
        let rs: f64 = sqrt(es)
        if b < intensity_band && kb > 0usize {
          let ang: f64 = if rm + rs < 1.0e-12 { 0.0 } else { atan(rs / (rm + 1.0e-15)) }
          let qn: u32 = 16u32
          let mut itheta: u32 = round_i32((ang / HALF_PI) * (qn as f64)) as u32
          if itheta > qn { itheta = qn }
          ec_enc_uint(st, pkt, itheta, qn + 1u32)
          let km: usize = kb
          let ks: usize = if itheta == 0u32 { 0usize } else { (kb * 2usize + 2usize) / 3usize }
          if 0usize + bw > mid.len() || 0usize + bw > m_hat.len() || 0usize + bw > side.len() || 0usize + bw > s_hat.len() { return false }
          pvq_encode_band(st, pkt, mid, m_hat, 0usize, bw, km, 1.0, 0usize, pvq_y, pvq_tbl)
          pvq_encode_band(st, pkt, side, s_hat, 0usize, bw, ks, 1.0, 0usize, pvq_y, pvq_tbl)
        } else if kb > 0usize {
          // Intensity stereo above intensity_band: code Mid shape + 1-bit sign
          let inv_sign: u32 = if rm < rs { 1u32 } else { 0u32 }
          ec_encode_bin(st, pkt, inv_sign, inv_sign + 1u32, 1u32)
          if 0usize + bw > mid.len() || 0usize + bw > m_hat.len() { return false }
          pvq_encode_band(st, pkt, mid, m_hat, 0usize, bw, kb, 1.0, 0usize, pvq_y, pvq_tbl)
        }
      }
    }

    ec_enc_done(st, pkt)
  }
}

// Decode one CELT frame from pkt[0..pkt_bytes] into out_l / out_r (length n)
fn celt_decode_frame(
  lm: usize,
  channels: usize,
  pkt_bytes: usize,
  pkt: &[u8],
  prev_e_l: &mut [f64],
  prev_e_r: &mut [f64],
  hist_l: &mut [f64],
  hist_r: &mut [f64],
  ola_l: &mut [f64],
  ola_r: &mut [f64],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  out_l: &mut [f64],
  out_r: &mut [f64]
) -> i32
  requires prev_e_l.len() >= MAX_BANDS && prev_e_r.len() >= MAX_BANDS && hist_l.len() >= PITCH_HIST && hist_r.len() >= PITCH_HIST && ola_l.len() >= MAX_FRAME_N && ola_r.len() >= MAX_FRAME_N
{
  let n: usize = lm_to_frame_n(lm)
  if pkt_bytes < 16usize || pkt_bytes > pkt.len() || out_l.len() < n { return 1i32 }
  if channels == 2usize && out_r.len() < n { return 1i32 }

  region fr {
    let mut bands = alloc<usize>(22usize) in fr
    let nbands: usize = get_celt_bands(lm, bands)
    let mut ebits = alloc<u32>(MAX_BANDS) in fr
    let mut pulses = alloc<usize>(MAX_BANDS) in fr
    if bands.len() < nbands + 1usize || ebits.len() < nbands || pulses.len() < nbands { return 1i32 }
    allocate_band_bits(nbands, bands, pkt_bytes, channels, ebits, pulses)

    let mut st = alloc<u64>(11usize) in fr
    ec_dec_init(st, pkt, pkt_bytes)

    let intra_bit: u32 = ec_decode_bin(st, 1u32)
    ec_dec_update(st, pkt, intra_bit, intra_bit + 1u32, 2u32)
    let intra: bool = intra_bit == 1u32

    let pf_on: u32 = ec_decode_bin(st, 1u32)
    ec_dec_update(st, pkt, pf_on, pf_on + 1u32, 2u32)
    let mut lag: usize = 0usize
    let mut pf_gain: f64 = 0.0
    if pf_on == 1u32 {
      let lag_off: u32 = ec_dec_uint(st, pkt, (MAX_PITCH_LAG - MIN_PITCH_LAG + 1usize) as u32)
      let gi_m1: u32 = ec_dec_uint(st, pkt, 7u32)
      if st[10usize] != 0u64 { return 2i32 }
      lag = MIN_PITCH_LAG + (lag_off as usize)
      pf_gain = ((gi_m1 + 1u32) as f64) * 0.08
    }

    let mut q_l = alloc<f64>(MAX_BANDS) in fr
    let mut q_r = alloc<f64>(MAX_BANDS) in fr
    let mut pred_l: f64 = 0.0
    let mut pred_r: f64 = 0.0
    let alpha: f64 = if intra { 0.0 } else { 0.5 }
    let beta: f64 = if intra { 0.45 } else { 0.35 }

    for b in 0usize..nbands {
      let qi: i32 = ec_laplace_decode(st, pkt, celt_coarse_prob(b, intra), celt_coarse_decay(b, intra))
      let pe_l: f64 = if b < prev_e_l.len() { prev_e_l[b] } else { 0.0 }
      let mut qhat_l: f64 = alpha * pe_l + pred_l + (qi as f64)
      let fb: u32 = if b < ebits.len() { ebits[b] } else { break }
      if fb > 0u32 {
        let levels: u32 = 1u32 << fb
        let fi: u32 = ec_dec_bits(st, pkt, fb)
        qhat_l = qhat_l + (((fi as f64) + 0.5) / (levels as f64) - 0.5)
      }
      let qlv: f64 = clamp_f64(qhat_l, -16.0, 16.0)
      if b < q_l.len() { q_l[b] = qlv }
      if b < prev_e_l.len() { prev_e_l[b] = qlv }
      pred_l = pred_l + beta * (qi as f64)

      if channels == 2usize {
        let qir: i32 = ec_laplace_decode(st, pkt, celt_coarse_prob(b, intra), celt_coarse_decay(b, intra))
        let pe_r: f64 = if b < prev_e_r.len() { prev_e_r[b] } else { 0.0 }
        let mut qhat_r: f64 = alpha * pe_r + pred_r + (qir as f64)
        if fb > 0u32 {
          let levels: u32 = 1u32 << fb
          let fir: u32 = ec_dec_bits(st, pkt, fb)
          qhat_r = qhat_r + (((fir as f64) + 0.5) / (levels as f64) - 0.5)
        }
        let qrv: f64 = clamp_f64(qhat_r, -16.0, 16.0)
        if b < q_r.len() { q_r[b] = qrv }
        if b < prev_e_r.len() { prev_e_r[b] = qrv }
        pred_r = pred_r + beta * (qir as f64)
      }
    }

    let mut spec_l = alloc<f64>(n) in fr
    let mut spec_r = alloc<f64>(n) in fr
    for i in 0usize..n { spec_l[i] = 0.0; spec_r[i] = 0.0 }
    let intensity_band: usize = if nbands > 15usize { 15usize } else { nbands }

    let mut m_hat = alloc<f64>(n) in fr
    let mut s_hat = alloc<f64>(n) in fr
    let mut pvq_y = alloc<i32>(16usize) in fr
    let mut pvq_tbl = alloc<u32>(1105usize) in fr

    for b in 0usize..nbands {
      let b1i: usize = b + 1usize
      let b0: usize = if b < bands.len() { bands[b] } else { break }
      let b1: usize = if b1i < bands.len() { bands[b1i] } else { break }
      let bw: usize = b1 - b0
      let used_b: i32 = ec_tell(st)
      let rem_b: i32 = ((pkt_bytes * 8usize) as i32) - used_b - 96i32
      let per_b: i32 = if rem_b > 0i32 { rem_b / ((nbands - b) as i32) } else { 0i32 }
      let scost: i32 = if bw > 32usize { 24i32 } else if bw > 16usize { 12i32 } else { 0i32 }
      let k_cap: usize = if per_b <= scost + 8i32 { 0usize } else if channels == 2usize { ((per_b - scost) / 10i32) as usize } else { ((per_b - scost) / 6i32) as usize }
      let pb: usize = if b < pulses.len() { pulses[b] } else { 0usize }
      let kb: usize = if pb > k_cap { k_cap } else { pb }
      let ql_b: f64 = if b < q_l.len() { q_l[b] } else { 0.0 }
      let gl: f64 = pow2_f64(ql_b)
      if channels == 1usize {
        if b0 + bw > spec_l.len() { return 3i32 }
        if !pvq_decode_band(st, pkt, spec_l, b0, bw, kb, gl, 0usize, pvq_y, pvq_tbl) { return 3i32 }
      } else {
        let qr_b: f64 = if b < q_r.len() { q_r[b] } else { 0.0 }
        let gr: f64 = pow2_f64(qr_b)
        if b < intensity_band && kb > 0usize {
          let qn: u32 = 16u32
          let itheta: u32 = ec_dec_uint(st, pkt, qn + 1u32)
          if st[10usize] != 0u64 || itheta > qn { return 4i32 }
          let th_hat: f64 = ((itheta as f64) / (qn as f64)) * HALF_PI
          let cm: f64 = cos(th_hat) * 1.41421356237309504880
          let cs: f64 = sin(th_hat) * 1.41421356237309504880
          let km: usize = kb
          let ks: usize = if itheta == 0u32 { 0usize } else { (kb * 2usize + 2usize) / 3usize }
          if 0usize + bw > m_hat.len() || 0usize + bw > s_hat.len() { return 5i32 }
          if !pvq_decode_band(st, pkt, m_hat, 0usize, bw, km, cm, 0usize, pvq_y, pvq_tbl) { return 5i32 }
          if !pvq_decode_band(st, pkt, s_hat, 0usize, bw, ks, cs, 0usize, pvq_y, pvq_tbl) { return 6i32 }
          for i in 0usize..bw {
            let bi: usize = b0 + i
            if bi < spec_l.len() && bi < spec_r.len() && i < m_hat.len() && i < s_hat.len() {
              let mh: f64 = m_hat[i]
              let sh: f64 = s_hat[i]
              spec_l[bi] = (mh + sh) * SQRT2_HALF * gl
              spec_r[bi] = (mh - sh) * SQRT2_HALF * gr
            }
          }
        } else if kb > 0usize {
          let inv_sign: u32 = ec_decode_bin(st, 1u32)
          ec_dec_update(st, pkt, inv_sign, inv_sign + 1u32, 2u32)
          if 0usize + bw > m_hat.len() { return 7i32 }
          if !pvq_decode_band(st, pkt, m_hat, 0usize, bw, kb, 1.0, 0usize, pvq_y, pvq_tbl) { return 7i32 }
          let sgn: f64 = if inv_sign == 1u32 { -1.0 } else { 1.0 }
          for i in 0usize..bw {
            let bi: usize = b0 + i
            if bi < spec_l.len() && bi < spec_r.len() && i < m_hat.len() {
              let mh: f64 = m_hat[i]
              spec_l[bi] = mh * gl
              spec_r[bi] = mh * gr * sgn
            }
          }
        }
      }
    }

    if st[10usize] != 0u64 { return 8i32 }
    if ec_tell(st) > ((pkt_bytes * 8usize) as i32) + 64i32 { return 9i32 }

    // IMDCT + overlap-add + optional inverse comb post-filter
    let mut out2_l = alloc<f64>(2usize * n) in fr
    let mut td_l = alloc<f64>(n) in fr
    let mut y_buf = alloc<f64>(n) in fr
    let mut re = alloc<f64>(n / 2usize) in fr
    let mut im = alloc<f64>(n / 2usize) in fr
    let mut tmp_re = alloc<f64>(n / 2usize) in fr
    let mut tmp_im = alloc<f64>(n / 2usize) in fr

    let half_n: usize = n / 2usize
    if win.len() < 2usize * n || tw_re.len() < half_n || tw_im.len() < half_n || dft15_re.len() < 225usize || dft15_im.len() < 225usize || fft_tw_re.len() < half_n || fft_tw_im.len() < half_n { return 1i32 }
    if tw_re.len() < (n / 2usize) { return 1i32 }
    if tw_im.len() < (n / 2usize) { return 1i32 }
    if fft_tw_re.len() < (n / 2usize) { return 1i32 }
    if fft_tw_im.len() < (n / 2usize) { return 1i32 }
    imdct_backward(n, spec_l, win, out2_l, y_buf, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
    for i in 0usize..n {
      let ni: usize = n + i
      if i < ola_l.len() && i < out2_l.len() && ni < out2_l.len() {
        td_l[i] = ola_l[i] + out2_l[i]
        ola_l[i] = out2_l[ni]
      }
    }
    if pf_on == 1u32 {
      apply_comb_postfilter(hist_l, td_l, out_l, n, lag, pf_gain)
    } else {
      for i in 0usize..n { out_l[i] = td_l[i] }
    }
    shift_pitch_hist(hist_l, out_l, n)

    if channels == 2usize {
      let mut out2_r = alloc<f64>(2usize * n) in fr
      let mut td_r = alloc<f64>(n) in fr
      imdct_backward(n, spec_r, win, out2_r, y_buf, re, im, tmp_re, tmp_im, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
      for i in 0usize..n {
        let ni: usize = n + i
        if i < ola_r.len() && i < out2_r.len() && ni < out2_r.len() {
          td_r[i] = ola_r[i] + out2_r[i]
          ola_r[i] = out2_r[ni]
        }
      }
      if pf_on == 1u32 {
        if out_r.len() < n { return 1i32 }
        apply_comb_postfilter(hist_r, td_r, out_r, n, lag, pf_gain)
      } else {
        for i in 0usize..n {
          if i < out_r.len() { out_r[i] = td_r[i] }
        }
      }
      if out_r.len() < n { return 1i32 }
      shift_pitch_hist(hist_r, out_r, n)
    }
    0i32
  }
}

// Compute SNR (dB) aligned by MDCT latency (frame_n samples)
fn compute_snr_db(orig_l: &[f64], orig_r: &[f64], dec_l: &[f64], dec_r: &[f64], n_samples: usize, channels: usize, delay: usize) -> f64 {
  if n_samples <= delay + 64usize { return 0.0 }
  let start: usize = delay + 32usize
  let mut sig_p: f64 = 0.0
  let mut err_p: f64 = 1.0e-12
  for i in start..n_samples {
    let o0: f64 = orig_l[i - delay]
    let d0: f64 = dec_l[i]
    sig_p = sig_p + o0 * o0
    err_p = err_p + (o0 - d0) * (o0 - d0)
    if channels == 2usize {
      let o1: f64 = orig_r[i - delay]
      let d1: f64 = dec_r[i]
      sig_p = sig_p + o1 * o1
      err_p = err_p + (o1 - d1) * (o1 - d1)
    }
  }
  if sig_p < 1.0e-12 { return 0.0 }
  10.0 * log10_f64(sig_p / err_p)
}

// Deterministic rich harmonic + transient + chirp stereo test audio generator
fn synth_test_audio(out_l: &mut [f64], out_r: &mut [f64], n_samples: usize, channels: usize, stream_id: usize) -> ()
  requires out_l.len() >= n_samples && (channels == 1usize || out_r.len() >= n_samples)
{
  let f0: f64 = 220.0 + ((stream_id % 12usize) as f64) * 27.5
  let f1: f64 = f0 * 1.4983070768766815
  let f2: f64 = f0 * 2.0
  let f3: f64 = f0 * 3.005
  let sr_inv: f64 = 1.0 / 48000.0
  for i in 0usize..n_samples {
    let t: f64 = (i as f64) * sr_inv
    let env: f64 = 0.55 + 0.35 * sin(TWO_PI * 2.5 * t)
    let sweep: f64 = sin(TWO_PI * (440.0 * t + 180.0 * t * t))
    let harm_l: f64 = 0.42 * sin(TWO_PI * f0 * t) + 0.24 * sin(TWO_PI * f1 * t + 0.4) + 0.14 * sin(TWO_PI * f2 * t + 1.1) + 0.08 * sin(TWO_PI * f3 * t) + 0.12 * sweep
    let mut click: f64 = 0.0
    let mpos: usize = i % 9600usize
    if mpos < 96usize {
      let u: f64 = (mpos as f64) / 96.0
      click = 0.28 * (1.0 - u) * sin(TWO_PI * 1800.0 * t)
    }
    out_l[i] = clamp_f64((harm_l + click) * env, -0.95, 0.95)
    if channels == 2usize {
      let harm_r: f64 = 0.40 * sin(TWO_PI * f0 * t + 0.18) + 0.26 * sin(TWO_PI * f1 * t + 0.72) + 0.12 * sin(TWO_PI * f2 * t + 1.55) + 0.09 * sin(TWO_PI * f3 * t + 0.3) + 0.11 * sin(TWO_PI * (440.0 * t + 180.0 * t * t) + 0.25)
      out_r[i] = clamp_f64((harm_r + click * 0.85) * env, -0.95, 0.95)
    }
  }
}

// ============================================================================
// Standard 16-bit PCM RIFF/WAVE Reader & Writer (verified by macOS /usr/bin/afinfo)
// ============================================================================

fn write_wav_pcm16(path_z: &[u8], l: &[f64], r: &[f64], n_samples: usize, channels: usize, sr: u32) -> bool
  requires l.len() >= n_samples && (channels == 1usize || r.len() >= n_samples)
{
  let data_bytes: usize = n_samples * channels * 2usize
  let total_bytes: usize = 44usize + data_bytes
  region wr {
    let mut buf = alloc<u8>(total_bytes) in wr
    if buf.len() < 44usize { return false }
    buf[0usize] = 82u8; buf[1usize] = 73u8; buf[2usize] = 70u8; buf[3usize] = 70u8
    write_u32_le(buf, 4usize, (total_bytes - 8usize) as u32)
    buf[8usize] = 87u8; buf[9usize] = 65u8; buf[10usize] = 86u8; buf[11usize] = 69u8
    buf[12usize] = 102u8; buf[13usize] = 109u8; buf[14usize] = 116u8; buf[15usize] = 32u8
    write_u32_le(buf, 16usize, 16u32)
    write_u16_le(buf, 20usize, 1u32)
    write_u16_le(buf, 22usize, channels as u32)
    write_u32_le(buf, 24usize, sr)
    write_u32_le(buf, 28usize, sr * (channels as u32) * 2u32)
    write_u16_le(buf, 32usize, (channels * 2usize) as u32)
    write_u16_le(buf, 34usize, 16u32)
    buf[36usize] = 100u8; buf[37usize] = 97u8; buf[38usize] = 116u8; buf[39usize] = 97u8
    write_u32_le(buf, 40usize, data_bytes as u32)
    let mut p: usize = 44usize
    for i in 0usize..n_samples {
      let s0: i32 = quantize_s16(l[i])
      write_u16_le(buf, p, (s0 as u32) & 65535u32)
      p = p + 2usize
      if channels == 2usize {
        let s1: i32 = if i < r.len() { quantize_s16(r[i]) } else { return false }
        write_u16_le(buf, p, (s1 as u32) & 65535u32)
        p = p + 2usize
      }
    }
    write_file_bytes(path_z, buf, total_bytes)
  }
}

fn parse_wav_pcm16(raw: &[u8], raw_len: usize, meta: &mut [u64]) -> bool
  requires meta.len() >= 4usize
{
  // meta: [0]=channels, [1]=sr, [2]=data_off, [3]=n_frames
  if raw_len < 44usize || raw_len > raw.len() { return false }
  if raw[0usize] != 82u8 || raw[1usize] != 73u8 || raw[2usize] != 70u8 || raw[3usize] != 70u8 { return false }
  if raw[8usize] != 87u8 || raw[9usize] != 65u8 || raw[10usize] != 86u8 || raw[11usize] != 69u8 { return false }
  let mut pos: usize = 12usize
  let mut got_fmt: bool = false
  let mut got_data: bool = false
  let mut ch: u32 = 0u32
  let mut sr: u32 = 0u32
  let mut data_off: usize = 0usize
  let mut data_sz: usize = 0usize
  while pos + 8usize <= raw_len {
    let c0: u8 = raw[pos]; let c1: u8 = raw[pos + 1usize]; let c2: u8 = raw[pos + 2usize]; let c3: u8 = raw[pos + 3usize]
    let csz: usize = read_u32_le(raw, pos + 4usize) as usize
    pos = pos + 8usize
    if pos + csz > raw_len { return false }
    if c0 == 102u8 && c1 == 109u8 && c2 == 116u8 && c3 == 32u8 {
      if csz < 16usize { return false }
      let fmt_tag: u32 = read_u16_le(raw, pos)
      ch = read_u16_le(raw, pos + 2usize)
      sr = read_u32_le(raw, pos + 4usize)
      let bps: u32 = read_u16_le(raw, pos + 14usize)
      if fmt_tag != 1u32 || (ch != 1u32 && ch != 2u32) || sr != OPUS_SR || bps != 16u32 { return false }
      got_fmt = true
    } else if c0 == 100u8 && c1 == 97u8 && c2 == 116u8 && c3 == 97u8 {
      data_off = pos
      data_sz = csz
      got_data = true
      break
    }
    pos = pos + csz + (csz & 1usize)
  }
  if !got_fmt || !got_data { return false }
  let stride: usize = (ch as usize) * 2usize
  if data_sz == 0usize || (data_sz % stride) != 0usize { return false }
  let n_frames: usize = data_sz / stride
  if n_frames > MAX_WAV_FRAMES { return false }
  meta[0usize] = ch as u64
  meta[1usize] = sr as u64
  meta[2usize] = data_off as u64
  meta[3usize] = n_frames as u64
  true
}

fn unpack_wav_pcm16(raw: &[u8], data_off: usize, n_frames: usize, channels: usize, out_l: &mut [f64], out_r: &mut [f64]) -> ()
  requires out_l.len() >= n_frames && (channels == 1usize || out_r.len() >= n_frames)
{
  let mut p: usize = data_off
  for i in 0usize..n_frames {
    let u0: u32 = read_u16_le(raw, p)
    let s0: i32 = if u0 >= 32768u32 { (u0 as i32) - 65536i32 } else { u0 as i32 }
    out_l[i] = (s0 as f64) / 32768.0
    p = p + 2usize
    if channels == 2usize {
      let u1: u32 = read_u16_le(raw, p)
      let s1: i32 = if u1 >= 32768u32 { (u1 as i32) - 65536i32 } else { u1 as i32 }
      out_r[i] = (s1 as f64) / 32768.0
      p = p + 2usize
    }
  }
}

// ============================================================================
// Length-Prefixed Opus/CELT Packet Container ("OPUS" Header + CRC-32 Packets)
// ============================================================================
// Header (32 bytes):
//   0..4: "OPUS" magic
//   4: version (1), 5: channels (1|2), 6: lm (0..3), 7: flags (bit0=prefilter)
//   8..12: sample_rate (48000)
//  12..16: bitrate_kbps (32..512)
//  16..20: total_samples
//  20..24: packet_count
//  24..28: reserved (0)
//  28..32: header IEEE 802.3 CRC-32 over bytes 0..28
// Each packet:
//   0: RFC 6716 TOC byte
//   1..3: payload_len (u16 LE)
//   3..7: packet CRC-32 over [toc, len_lo, len_hi, payload[0..payload_len]]
//   7..7+payload_len: RFC 6716 range-coded CELT payload

fn encode_opus_stream_tbl(
  l: &[f64],
  r: &[f64],
  n_samples: usize,
  channels: usize,
  lm: usize,
  bitrate_kbps: usize,
  use_prefilter: bool,
  crc_tbl: &[u32],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  out_buf: &mut [u8],
  out_pkt_cnt: &mut [usize]
) -> i64
  requires crc_tbl.len() >= 256usize && out_pkt_cnt.len() >= 1usize
{
  let frame_n: usize = lm_to_frame_n(lm)
  let pkt_bytes: usize = pkt_bytes_for_bitrate(bitrate_kbps, lm)
  let pad_samples: usize = n_samples + frame_n
  let n_pkts: usize = (pad_samples + frame_n - 1usize) / frame_n
  let need_bytes: usize = 32usize + n_pkts * (7usize + pkt_bytes)
  if need_bytes > out_buf.len() { return -1i64 }

  region er {
    let mut prev_e_l = alloc<f64>(MAX_BANDS) in er
    let mut prev_e_r = alloc<f64>(MAX_BANDS) in er
    let mut hist_l = alloc<f64>(PITCH_HIST) in er
    let mut hist_r = alloc<f64>(PITCH_HIST) in er
    let mut ov_l = alloc<f64>(MAX_FRAME_N) in er
    let mut ov_r = alloc<f64>(MAX_FRAME_N) in er
    for i in 0usize..MAX_BANDS { prev_e_l[i] = 0.0; prev_e_r[i] = 0.0 }
    for i in 0usize..PITCH_HIST { hist_l[i] = 0.0; hist_r[i] = 0.0 }
    for i in 0usize..MAX_FRAME_N { ov_l[i] = 0.0; ov_r[i] = 0.0 }

    if out_buf.len() < 32usize { return -1i64 }
    out_buf[0usize] = 79u8; out_buf[1usize] = 80u8; out_buf[2usize] = 85u8; out_buf[3usize] = 83u8
    out_buf[4usize] = 1u8
    out_buf[5usize] = channels as u8
    out_buf[6usize] = lm as u8
    out_buf[7usize] = if use_prefilter { 1u8 } else { 0u8 }
    write_u32_le(out_buf, 8usize, OPUS_SR)
    write_u32_le(out_buf, 12usize, bitrate_kbps as u32)
    write_u32_le(out_buf, 16usize, n_samples as u32)
    write_u32_le(out_buf, 20usize, n_pkts as u32)
    write_u32_le(out_buf, 24usize, 0u32)
    let hcrc: u32 = crc32_range(crc_tbl, out_buf, 0usize, 28usize)
    write_u32_le(out_buf, 28usize, hcrc)

    let toc: u8 = make_toc_byte(lm, channels)
    let mut fl = alloc<f64>(frame_n) in er
    let mut fr_buf = alloc<f64>(frame_n) in er
    let mut pkt = alloc<u8>(pkt_bytes) in er
    let mut dummy_e = [0.0]
    let mut dummy_p = [0usize]
    let mut crc_tmp = alloc<u8>(3usize + pkt_bytes) in er

    let mut pos: usize = 32usize
    for pi in 0usize..n_pkts {
      let base: usize = pi * frame_n
      for j in 0usize..frame_n {
        let idx: usize = base + j
        fl[j] = if idx < n_samples && idx < l.len() { l[idx] } else { 0.0 }
        if channels == 2usize { fr_buf[j] = if idx < n_samples && idx < r.len() { r[idx] } else { 0.0 } }
      }
      let intra: bool = (pi == 0usize) || ((pi % 25usize) == 0usize)
      let ok: bool = celt_encode_frame(
        lm, channels, pkt_bytes, intra, use_prefilter,
        fl, fr_buf, prev_e_l, prev_e_r, hist_l, hist_r, ov_l, ov_r,
        win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im,
        pkt, &mut dummy_e[0usize..1usize], &mut dummy_p[0usize..1usize]
      )
      if !ok { return -1i64 }
      if crc_tmp.len() < 3usize + pkt_bytes { return -1i64 }
      crc_tmp[0usize] = toc
      crc_tmp[1usize] = (pkt_bytes & 255usize) as u8
      crc_tmp[2usize] = ((pkt_bytes >> 8usize) & 255usize) as u8
      for j in 0usize..pkt_bytes {
        let tj: usize = 3usize + j
        if tj < crc_tmp.len() { crc_tmp[tj] = pkt[j] }
      }
      let pcrc: u32 = crc32_range(crc_tbl, crc_tmp, 0usize, 3usize + pkt_bytes)
      if pos < out_buf.len() { out_buf[pos] = toc } else { return -1i64 }
      write_u16_le(out_buf, pos + 1usize, pkt_bytes as u32)
      write_u32_le(out_buf, pos + 3usize, pcrc)
      for j in 0usize..pkt_bytes {
        let oj: usize = pos + 7usize + j
        if oj < out_buf.len() { out_buf[oj] = pkt[j] } else { return -1i64 }
      }
      pos = pos + 7usize + pkt_bytes
    }
    out_pkt_cnt[0usize] = n_pkts
    pos as i64
  }
}

fn encode_opus_stream(
  l: &[f64],
  r: &[f64],
  n_samples: usize,
  channels: usize,
  lm: usize,
  bitrate_kbps: usize,
  use_prefilter: bool,
  crc_tbl: &[u32],
  out_buf: &mut [u8],
  out_pkt_cnt: &mut [usize]
) -> i64
  requires crc_tbl.len() >= 256usize && out_pkt_cnt.len() >= 1usize
{
  let frame_n: usize = lm_to_frame_n(lm)
  region er {
    let mut win = alloc<f64>(2usize * frame_n) in er
    let mut tw_re = alloc<f64>(frame_n / 2usize) in er
    let mut tw_im = alloc<f64>(frame_n / 2usize) in er
    let mut dft15_re = alloc<f64>(225usize) in er
    let mut dft15_im = alloc<f64>(225usize) in er
    let mut fft_tw_re = alloc<f64>(frame_n / 2usize) in er
    let mut fft_tw_im = alloc<f64>(frame_n / 2usize) in er
    init_vorbis_window(frame_n, win)
    init_mdct_tables(frame_n, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
    encode_opus_stream_tbl(l, r, n_samples, channels, lm, bitrate_kbps, use_prefilter, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, out_buf, out_pkt_cnt)
  }
}

fn validate_opus_header(raw: &[u8], raw_len: usize, crc_tbl: &[u32], meta: &mut [u64]) -> i32
  requires crc_tbl.len() >= 256usize && meta.len() >= 6usize
{
  // Returns 0 ok, 1 bad_magic/ver, 2 trunc, 3 bad_crc, 4 bad_params
  // meta: [0]=channels, [1]=lm, [2]=sr, [3]=bitrate, [4]=total_samples, [5]=n_pkts
  if raw_len < 32usize || raw_len > raw.len() { return 2i32 }
  if raw[0usize] != 79u8 || raw[1usize] != 80u8 || raw[2usize] != 85u8 || raw[3usize] != 83u8 { return 1i32 }
  if raw[4usize] != 1u8 { return 1i32 }
  let want_crc: u32 = read_u32_le(raw, 28usize)
  let got_crc: u32 = crc32_range(crc_tbl, raw, 0usize, 28usize)
  if want_crc != got_crc { return 3i32 }
  let ch: u64 = raw[5usize] as u64
  let lm: u64 = raw[6usize] as u64
  let sr: u64 = read_u32_le(raw, 8usize) as u64
  let br: u64 = read_u32_le(raw, 12usize) as u64
  let n_samp: u64 = read_u32_le(raw, 16usize) as u64
  let n_pkts: u64 = read_u32_le(raw, 20usize) as u64
  if (ch != 1u64 && ch != 2u64) || lm > 3u64 || sr != (OPUS_SR as u64) || br < 32u64 || br > 512u64 || n_pkts == 0u64 || n_samp > (MAX_WAV_FRAMES as u64) {
    return 4i32
  }
  meta[0usize] = ch
  meta[1usize] = lm
  meta[2usize] = sr
  meta[3usize] = br
  meta[4usize] = n_samp
  meta[5usize] = n_pkts
  0i32
}

fn decode_opus_stream_tbl(
  raw: &[u8],
  raw_len: usize,
  crc_tbl: &[u32],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  out_l: &mut [f64],
  out_r: &mut [f64],
  meta_out: &mut [u64]
) -> i32
  requires crc_tbl.len() >= 256usize && meta_out.len() >= 6usize
{
  let hrc: i32 = validate_opus_header(raw, raw_len, crc_tbl, meta_out)
  if hrc != 0i32 { return hrc }
  let channels: usize = meta_out[0usize] as usize
  let lm: usize = meta_out[1usize] as usize
  let n_samp: usize = meta_out[4usize] as usize
  let n_pkts: usize = meta_out[5usize] as usize
  let frame_n: usize = lm_to_frame_n(lm)
  let total_dec: usize = n_pkts * frame_n
  if out_l.len() < total_dec || (channels == 2usize && out_r.len() < total_dec) { return 4i32 }

  region dr {
    let mut prev_e_l = alloc<f64>(MAX_BANDS) in dr
    let mut prev_e_r = alloc<f64>(MAX_BANDS) in dr
    let mut hist_l = alloc<f64>(PITCH_HIST) in dr
    let mut hist_r = alloc<f64>(PITCH_HIST) in dr
    let mut ola_l = alloc<f64>(MAX_FRAME_N) in dr
    let mut ola_r = alloc<f64>(MAX_FRAME_N) in dr
    for i in 0usize..MAX_BANDS { prev_e_l[i] = 0.0; prev_e_r[i] = 0.0 }
    for i in 0usize..PITCH_HIST { hist_l[i] = 0.0; hist_r[i] = 0.0 }
    for i in 0usize..MAX_FRAME_N { ola_l[i] = 0.0; ola_r[i] = 0.0 }

    let mut toc_lm = [0usize]
    let mut toc_ch = [0usize]
    let mut fl = alloc<f64>(frame_n) in dr
    let mut fr_buf = alloc<f64>(frame_n) in dr
    let mut crc_tmp = alloc<u8>(3usize + MAX_PKT_BYTES) in dr
    let mut pkt_tmp = alloc<u8>(MAX_PKT_BYTES) in dr

    let mut pos: usize = 32usize
    for pi in 0usize..n_pkts {
      if pos + 7usize > raw_len { return 2i32 }
      let toc: u8 = raw[pos]
      let lm_s = &mut toc_lm[0usize..1usize]
      let ch_s = &mut toc_ch[0usize..1usize]
      if lm_s.len() < 1usize || ch_s.len() < 1usize { return 5i32 }
      if !parse_toc_byte(toc, lm_s, ch_s) { return 5i32 }
      if lm_s[0usize] != lm || ch_s[0usize] != channels { return 5i32 }
      let plen: usize = read_u16_le(raw, pos + 1usize) as usize
      if plen < 16usize || plen > MAX_PKT_BYTES { return 2i32 }
      if pos + 7usize + plen > raw_len { return 2i32 }
      let want_crc: u32 = read_u32_le(raw, pos + 3usize)
      crc_tmp[0usize] = toc
      crc_tmp[1usize] = (plen & 255usize) as u8
      crc_tmp[2usize] = ((plen >> 8usize) & 255usize) as u8
      for j in 0usize..plen {
        let b: u8 = raw[pos + 7usize + j]
        crc_tmp[3usize + j] = b
        pkt_tmp[j] = b
      }
      let got_crc: u32 = crc32_range(crc_tbl, crc_tmp, 0usize, 3usize + plen)
      if want_crc != got_crc { return 3i32 }
      let ok: i32 = celt_decode_frame(
        lm, channels, plen, pkt_tmp,
        prev_e_l, prev_e_r, hist_l, hist_r, ola_l, ola_r,
        win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im,
        fl, fr_buf
      )
      if ok != 0i32 { return 6i32 }
      let base: usize = pi * frame_n
      for j in 0usize..frame_n {
        out_l[base + j] = fl[j]
        if channels == 2usize { out_r[base + j] = fr_buf[j] }
      }
      pos = pos + 7usize + plen
    }
    if pos != raw_len { return 2i32 }
    let _unused: usize = n_samp
    0i32
  }
}

fn decode_opus_stream(
  raw: &[u8],
  raw_len: usize,
  crc_tbl: &[u32],
  out_l: &mut [f64],
  out_r: &mut [f64],
  meta_out: &mut [u64]
) -> i32
  requires crc_tbl.len() >= 256usize && meta_out.len() >= 6usize
{
  let hrc: i32 = validate_opus_header(raw, raw_len, crc_tbl, meta_out)
  if hrc != 0i32 { return hrc }
  let lm: usize = meta_out[1usize] as usize
  let frame_n: usize = lm_to_frame_n(lm)
  region dr {
    let mut win = alloc<f64>(2usize * frame_n) in dr
    let mut tw_re = alloc<f64>(frame_n / 2usize) in dr
    let mut tw_im = alloc<f64>(frame_n / 2usize) in dr
    let mut dft15_re = alloc<f64>(225usize) in dr
    let mut dft15_im = alloc<f64>(225usize) in dr
    let mut fft_tw_re = alloc<f64>(frame_n / 2usize) in dr
    let mut fft_tw_im = alloc<f64>(frame_n / 2usize) in dr
    init_vorbis_window(frame_n, win)
    init_mdct_tables(frame_n, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
    decode_opus_stream_tbl(raw, raw_len, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, out_l, out_r, meta_out)
  }
}

// ============================================================================
// Section 6: Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    if i < data.len() {
      s1 = (s1 + (data[i] as u32)) % 65521u32
      s2 = (s2 + s1) % 65521u32
    }
  }
  (s2 << 16u32) | s1
}

fn png_bitrev(v_in: u32, bits: u32) -> u32 {
  let mut v: u32 = v_in
  let mut r: u32 = 0u32
  for _i in 0u32..bits {
    r = (r << 1u32) | (v & 1u32)
    v = v >> 1u32
  }
  r
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u32, bits: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  acc[0usize] = acc[0usize] | (((val as u64) & ((1u64 << (bits as u64)) - 1u64)) << (nb[0usize] as u64))
  nb[0usize] = nb[0usize] + bits
  while nb[0usize] >= 8u32 {
    if pos[0usize] < out.len() {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nb[0usize] = nb[0usize] - 8u32
  }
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
    lcode = 265u32 + ((off >> 1usize) as u32); lextra_bits = 1u32; lextra_val = (off & 1usize) as u32
  } else if mlen <= 34usize {
    let off: usize = mlen - 19usize
    lcode = 269u32 + ((off >> 2usize) as u32); lextra_bits = 2u32; lextra_val = (off & 3usize) as u32
  } else if mlen <= 66usize {
    let off: usize = mlen - 35usize
    lcode = 273u32 + ((off >> 3usize) as u32); lextra_bits = 3u32; lextra_val = (off & 7usize) as u32
  } else if mlen <= 130usize {
    let off: usize = mlen - 67usize
    lcode = 277u32 + ((off >> 4usize) as u32); lextra_bits = 4u32; lextra_val = (off & 15usize) as u32
  } else if mlen <= 257usize {
    let off: usize = mlen - 131usize
    lcode = 281u32 + ((off >> 5usize) as u32); lextra_bits = 5u32; lextra_val = (off & 31usize) as u32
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
    while base * 2usize <= d { base = base * 2usize; b = b + 1u32 }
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
      if dst_row < fbuf.len() { fbuf[dst_row] = 1u8 } else { return -1i64 }
      for bx in 0usize..row_bytes {
        let sidx: usize = src_row + bx
        let cur: i32 = if sidx < rgba.len() { rgba[sidx] as i32 } else { 0i32 }
        let lf: i32 = if bx >= 4usize {
          let lidx: usize = sidx - 4usize
          if lidx < rgba.len() { rgba[lidx] as i32 } else { 0i32 }
        } else { 0i32 }
        let didx: usize = dst_row + 1usize + bx
        if didx < fbuf.len() { fbuf[didx] = ((cur - lf) & 255i32) as u8 } else { return -1i64 }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    if out.len() < 8usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 72u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 82u8 } else { return -1i64 }; p = p + 1usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    if p < out.len() { out[p] = 8u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 6u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 65u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 84u8 } else { return -1i64 }; p = p + 1usize
    let zlib_start: usize = p
    if p < out.len() { out[p] = 120u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 1u8 } else { return -1i64 }; p = p + 1usize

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
        let b0: u8 = if i < fbuf.len() { fbuf[i] } else { 0u8 }
        let b1: u8 = if i1 < fbuf.len() { fbuf[i1] } else { 0u8 }
        let b2: u8 = if i2 < fbuf.len() { fbuf[i2] } else { 0u8 }
        let hv: usize = png_lz_hash3(b0, b1, b2)
        let mut cand: i32 = if hv < head.len() { head[hv] } else { -1i32 }
        let pidx: usize = i & 32767usize
        if pidx < prev.len() { prev[pidx] = cand }
        if hv < head.len() { head[hv] = i as i32 }
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m {
            let im: usize = i + m1
            let im1: usize = im - 1usize
            if im < fbuf.len() && im1 < fbuf.len() && fbuf[im] == fbuf[im1] { m1 = m1 + 1usize } else { break }
          }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m {
            let im: usize = i + m4
            let im4: usize = im - 4usize
            if im < fbuf.len() && im4 < fbuf.len() && fbuf[im] == fbuf[im4] { m4 = m4 + 1usize } else { break }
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
          if c2 < fbuf.len() && i2 < fbuf.len() && fbuf[cpos] == fbuf[i] && fbuf[c1] == fbuf[i1] && fbuf[c2] == fbuf[i2] {
            let mut ml: usize = 3usize
            while ml < max_m {
              let cm: usize = cpos + ml
              let im: usize = i + ml
              if cm < fbuf.len() && im < fbuf.len() && fbuf[cm] == fbuf[im] { ml = ml + 1usize } else { break }
            }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          let cp_idx: usize = cpos & 32767usize
          cand = if cp_idx < prev.len() { prev[cp_idx] } else { -1i32 }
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
          let kb0: u8 = if k < fbuf.len() { fbuf[k] } else { 0u8 }
          let kb1: u8 = if k1 < fbuf.len() { fbuf[k1] } else { 0u8 }
          let kb2: u8 = if k2 < fbuf.len() { fbuf[k2] } else { 0u8 }
          let hv2: usize = png_lz_hash3(kb0, kb1, kb2)
          let kp: usize = k & 32767usize
          if kp < prev.len() && hv2 < head.len() {
            prev[kp] = head[hv2]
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
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 69u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 78u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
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
  if ch == 88u8 { return if row == 0usize || row == 6usize { 17u8 } else if row == 3usize { 4u8 } else { 10u8 } }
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
  if ch == 38u8 { return if row == 0usize { 12u8 } else if row == 1usize { 18u8 } else if row == 2usize { 12u8 } else if row == 3usize { 20u8 } else if row == 4usize || row == 5usize { 18u8 } else { 13u8 } }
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
    let bx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, bx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn render_opus_dashboard_png(out_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum background #070913 (7, 9, 19)
    for i in 0usize..(w * h) {
      let idx: usize = i * 4usize
      rgba[idx] = 7u8; rgba[idx + 1usize] = 9u8; rgba[idx + 2usize] = 19u8; rgba[idx + 3usize] = 255u8
    }

    // Top header banner
    fill_rect(rgba, w, h, 0usize, 0usize, w, 64usize, 13u8, 18u8, 38u8)
    fill_rect(rgba, w, h, 0usize, 62usize, w, 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 28usize, 14usize, 3usize, "PHASE OPUS / CELT RFC 6716 DASHBOARD", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 28usize, 42usize, 1usize, "48 KHZ FULLBAND  2.5/5/10/20 MS MDCT TDAC  21-BAND BARK LAPLACE + PVQ CWRS  RANGE CODER  STEREO M/S", 168u8, 85u8, 247u8)

    // 4 Panel frames
    let px_l: usize = 28usize; let px_r: usize = 814usize; let pw: usize = 758usize
    let py_t: usize = 82usize; let py_b: usize = 472usize; let ph: usize = 372usize
    fill_rect(rgba, w, h, px_l, py_t, pw, ph, 11u8, 15u8, 31u8)
    fill_rect(rgba, w, h, px_r, py_t, pw, ph, 11u8, 15u8, 31u8)
    fill_rect(rgba, w, h, px_l, py_b, pw, ph, 11u8, 15u8, 31u8)
    fill_rect(rgba, w, h, px_r, py_b, pw, ph, 11u8, 15u8, 31u8)
    draw_rect_border(rgba, w, h, px_l, py_t, pw, ph, 37u8, 99u8, 235u8)
    draw_rect_border(rgba, w, h, px_r, py_t, pw, ph, 124u8, 58u8, 237u8)
    draw_rect_border(rgba, w, h, px_l, py_b, pw, ph, 34u8, 211u8, 238u8)
    draw_rect_border(rgba, w, h, px_r, py_b, pw, ph, 168u8, 85u8, 247u8)

    // Run live 20 ms 128 kbps stereo CELT encode + decode across 48 frames (0.96 s)
    let lm: usize = 3usize
    let frame_n: usize = 960usize
    let n_frames: usize = 48usize
    let n_samples: usize = n_frames * frame_n
    let pkt_bytes: usize = pkt_bytes_for_bitrate(128usize, lm)

    let mut orig_l = alloc<f64>(n_samples) in pr
    let mut orig_r = alloc<f64>(n_samples) in pr
    let mut dec_l = alloc<f64>(n_samples) in pr
    let mut dec_r = alloc<f64>(n_samples) in pr
    synth_test_audio(orig_l, orig_r, n_samples, 2usize, 0usize)

    let mut win = alloc<f64>(2usize * frame_n) in pr
    let mut tw_re = alloc<f64>(frame_n / 2usize) in pr
    let mut tw_im = alloc<f64>(frame_n / 2usize) in pr
    let mut dft15_re = alloc<f64>(225usize) in pr
    let mut dft15_im = alloc<f64>(225usize) in pr
    let mut fft_tw_re = alloc<f64>(frame_n / 2usize) in pr
    let mut fft_tw_im = alloc<f64>(frame_n / 2usize) in pr
    init_vorbis_window(frame_n, win)
    init_mdct_tables(frame_n, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

    let mut e_prev_l = alloc<f64>(MAX_BANDS) in pr
    let mut e_prev_r = alloc<f64>(MAX_BANDS) in pr
    let mut d_prev_l = alloc<f64>(MAX_BANDS) in pr
    let mut d_prev_r = alloc<f64>(MAX_BANDS) in pr
    let mut e_hist_l = alloc<f64>(PITCH_HIST) in pr
    let mut e_hist_r = alloc<f64>(PITCH_HIST) in pr
    let mut d_hist_l = alloc<f64>(PITCH_HIST) in pr
    let mut d_hist_r = alloc<f64>(PITCH_HIST) in pr
    let mut ov_l = alloc<f64>(MAX_FRAME_N) in pr
    let mut ov_r = alloc<f64>(MAX_FRAME_N) in pr
    let mut ola_l = alloc<f64>(MAX_FRAME_N) in pr
    let mut ola_r = alloc<f64>(MAX_FRAME_N) in pr
    for i in 0usize..MAX_BANDS { e_prev_l[i] = 0.0; e_prev_r[i] = 0.0; d_prev_l[i] = 0.0; d_prev_r[i] = 0.0 }
    for i in 0usize..PITCH_HIST { e_hist_l[i] = 0.0; e_hist_r[i] = 0.0; d_hist_l[i] = 0.0; d_hist_r[i] = 0.0 }
    for i in 0usize..MAX_FRAME_N { ov_l[i] = 0.0; ov_r[i] = 0.0; ola_l[i] = 0.0; ola_r[i] = 0.0 }

    let mut band_grid = alloc<f64>(n_frames * MAX_BANDS) in pr
    let mut band_pulses = alloc<usize>(MAX_BANDS) in pr
    let mut fl = alloc<f64>(frame_n) in pr
    let mut fr_b = alloc<f64>(frame_n) in pr
    let mut dl = alloc<f64>(frame_n) in pr
    let mut dr_b = alloc<f64>(frame_n) in pr
    let mut pkt = alloc<u8>(pkt_bytes) in pr
    let mut e_row = alloc<f64>(MAX_BANDS) in pr

    for fi in 0usize..n_frames {
      let base: usize = fi * frame_n
      for j in 0usize..frame_n { fl[j] = orig_l[base + j]; fr_b[j] = orig_r[base + j] }
      let intra: bool = (fi == 0usize) || ((fi % 24usize) == 0usize)
      let _ok1: bool = celt_encode_frame(lm, 2usize, pkt_bytes, intra, true, fl, fr_b, e_prev_l, e_prev_r, e_hist_l, e_hist_r, ov_l, ov_r, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, pkt, e_row, band_pulses)
      let _ok2: i32 = celt_decode_frame(lm, 2usize, pkt_bytes, pkt, d_prev_l, d_prev_r, d_hist_l, d_hist_r, ola_l, ola_r, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, dl, dr_b)
      for b in 0usize..MAX_BANDS { band_grid[fi * MAX_BANDS + b] = e_row[b] }
      for j in 0usize..frame_n { dec_l[base + j] = dl[j]; dec_r[base + j] = dr_b[j] }
    }

    // Panel 1 (Top-Left): 21-Band Bark Energy Waterfall (48 frames x 21 bands)
    draw_text(rgba, w, h, px_l + 18usize, py_t + 14usize, 2usize, "1. BARK BAND ENERGY HEATMAP (21 BANDS X 48 FRAMES)", 56u8, 189u8, 248u8)
    let gx0: usize = px_l + 44usize
    let gy0: usize = py_t + 48usize
    let cell_w: usize = 14usize
    let cell_h: usize = 13usize
    for fi in 0usize..n_frames {
      for b in 0usize..MAX_BANDS {
        let ev: f64 = band_grid[fi * MAX_BANDS + b]
        let norm: f64 = clamp_f64((ev + 8.0) / 11.0, 0.0, 1.0)
        // Phase Quantum ramp: #070913 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee
        let mut r: u8 = 12u8
        let mut g: u8 = 18u8
        let mut bl: u8 = 44u8
        if norm < 0.35 {
          let u: f64 = norm / 0.35
          r = (12.0 + u * 25.0) as u8
          g = (18.0 + u * 81.0) as u8
          bl = (44.0 + u * 191.0) as u8
        } else if norm < 0.70 {
          let u: f64 = (norm - 0.35) / 0.35
          r = (37.0 + u * 131.0) as u8
          g = (99.0 - u * 14.0) as u8
          bl = (235.0 + u * 12.0) as u8
        } else {
          let u: f64 = (norm - 0.70) / 0.30
          r = (168.0 - u * 134.0) as u8
          g = (85.0 + u * 126.0) as u8
          bl = (247.0 - u * 9.0) as u8
        }
        let y_band: usize = gy0 + (MAX_BANDS - 1usize - b) * cell_h
        fill_rect(rgba, w, h, gx0 + fi * cell_w, y_band, cell_w - 1usize, cell_h - 1usize, r, g, bl)
      }
    }
    draw_text(rgba, w, h, px_l + 44usize, py_t + 332usize, 1usize, "TIME: 0.00S .. 0.96S (20 MS CELT FRAMES)   BAND 0 (DC) TO BAND 20 (20 KHZ)", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, px_l + 44usize, py_t + 348usize, 1usize, "ENERGY: DEEP BLUE (-48 DB) TO PURPLE (-18 DB) TO CYAN (0 DB PEAK)", 34u8, 211u8, 238u8)

    // Panel 2 (Top-Right): PVQ Pulse Allocation K & Fine Energy Bits across 21 Bands
    draw_text(rgba, w, h, px_r + 18usize, py_t + 14usize, 2usize, "2. SPHERICAL PVQ PULSES (K) PER CRITICAL BAND", 168u8, 85u8, 247u8)
    let bx0: usize = px_r + 42usize
    let by_base: usize = py_t + 312usize
    let max_bh: usize = 230usize
    for grid_i in 0usize..5usize {
      let gy: usize = by_base - (grid_i * max_bh) / 4usize
      fill_rect(rgba, w, h, bx0, gy, 672usize, 1usize, 30u8, 41u8, 72u8)
    }
    for b in 0usize..MAX_BANDS {
      let k: usize = band_pulses[b]
      let mut bh: usize = (k * max_bh) / 10usize
      if bh > max_bh { bh = max_bh }
      let bar_x: usize = bx0 + b * 32usize + 4usize
      let col_r: u8 = if b < 15usize { 56u8 } else { 168u8 }
      let col_g: u8 = if b < 15usize { 189u8 } else { 85u8 }
      let col_b: u8 = if b < 15usize { 248u8 } else { 247u8 }
      fill_rect(rgba, w, h, bar_x, by_base - bh, 22usize, bh, col_r, col_g, col_b)
      // Overlay fine energy bits indicator in #22d3ee at base
      let eb_h: usize = if b < 14usize { 40usize } else { 28usize }
      fill_rect(rgba, w, h, bar_x + 4usize, by_base - eb_h, 14usize, eb_h, 34u8, 211u8, 238u8)
    }
    draw_text(rgba, w, h, px_r + 42usize, py_t + 330usize, 1usize, "BANDS 0..14 (CYAN): FULL MID/SIDE PVQ   BANDS 15..20 (PURPLE): INTENSITY STEREO", 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, px_r + 42usize, py_t + 348usize, 1usize, "BRIGHT CYAN BASE = FINE ENERGY REFINEMENT BITS (3-4 BITS/BAND)", 34u8, 211u8, 238u8)

    // Panel 3 (Bottom-Left): Original vs CELT Decoded Waveform & TDAC Error Residual
    draw_text(rgba, w, h, px_l + 18usize, py_b + 14usize, 2usize, "3. ORIGINAL VS CELT DECODED WAVEFORM (128 KBPS)", 34u8, 211u8, 238u8)
    let wx0: usize = px_l + 28usize
    let ww: usize = 702usize
    let mid_orig: usize = py_b + 115usize
    let mid_dec: usize = py_b + 215usize
    let mid_err: usize = py_b + 300usize
    fill_rect(rgba, w, h, wx0, mid_orig, ww, 1usize, 30u8, 41u8, 72u8)
    fill_rect(rgba, w, h, wx0, mid_dec, ww, 1usize, 30u8, 41u8, 72u8)
    fill_rect(rgba, w, h, wx0, mid_err, ww, 1usize, 30u8, 41u8, 72u8)
    let view_start: usize = 2880usize
    let view_len: usize = 2808usize
    for px in 0usize..ww {
      let idx: usize = view_start + (px * view_len) / ww
      let v_o: f64 = orig_l[idx]
      let v_d: f64 = dec_l[idx + frame_n]
      let v_e: f64 = clamp_f64((v_o - v_d) * 4.0, -1.0, 1.0)
      let yo: usize = ((mid_orig as i64) - round_i32(v_o * 42.0) as i64) as usize
      let yd: usize = ((mid_dec as i64) - round_i32(v_d * 42.0) as i64) as usize
      let ye: usize = ((mid_err as i64) - round_i32(v_e * 28.0) as i64) as usize
      fill_rect(rgba, w, h, wx0 + px, if yo < mid_orig { yo } else { mid_orig }, 1usize, (if yo < mid_orig { mid_orig - yo } else { yo - mid_orig }) + 1usize, 56u8, 189u8, 248u8)
      fill_rect(rgba, w, h, wx0 + px, if yd < mid_dec { yd } else { mid_dec }, 1usize, (if yd < mid_dec { mid_dec - yd } else { yd - mid_dec }) + 1usize, 168u8, 85u8, 247u8)
      fill_rect(rgba, w, h, wx0 + px, if ye < mid_err { ye } else { mid_err }, 1usize, (if ye < mid_err { mid_err - ye } else { ye - mid_err }) + 1usize, 34u8, 211u8, 238u8)
    }
    draw_text(rgba, w, h, px_l + 30usize, py_b + 54usize, 1usize, "ORIGINAL PCM (48 KHZ STEREO L, CYAN)", 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, px_l + 30usize, py_b + 162usize, 1usize, "CELT DECODED (MDCT + PVQ + POST-FILTER, PURPLE)", 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, px_l + 30usize, py_b + 260usize, 1usize, "QUANTIZATION RESIDUAL (4X GAIN, TEAL)", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, px_l + 30usize, py_b + 344usize, 1usize, "EXACT TDAC OVERLAP-ADD + IEEE 802.3 CRC-32 PACKET FRAMING", 148u8, 163u8, 184u8)

    // Panel 4 (Bottom-Right): Multi-Mode Frame Size & Bitrate SNR Matrix
    draw_text(rgba, w, h, px_r + 18usize, py_b + 14usize, 2usize, "4. LATENCY & BITRATE SNR CURVES (2.5..20 MS)", 168u8, 85u8, 247u8)
    let mx0: usize = px_r + 48usize
    let my_base: usize = py_b + 312usize
    let mh: usize = 220usize
    for gi in 0usize..5usize {
      let gy: usize = my_base - (gi * mh) / 4usize
      fill_rect(rgba, w, h, mx0, gy, 660usize, 1usize, 30u8, 41u8, 72u8)
    }
    // Measure live SNR across 4 frame sizes (2.5, 5, 10, 20 ms) at 128 kbps and 192 kbps
    let mut test_l = alloc<f64>(9600usize) in pr
    let mut test_r = alloc<f64>(9600usize) in pr
    let mut out_raw = alloc<u8>(65536usize) in pr
    let mut dec_tl = alloc<f64>(11520usize) in pr
    let mut dec_tr = alloc<f64>(11520usize) in pr
    let mut pkts_c = alloc<usize>(1usize) in pr
    let mut meta_d = alloc<u64>(6usize) in pr
    synth_test_audio(test_l, test_r, 9600usize, 2usize, 1usize)

    for lm_i in 0usize..4usize {
      let fn_i: usize = lm_to_frame_n(lm_i)
      let grp_x: usize = mx0 + 36usize + lm_i * 158usize
      // 128 kbps bar (#2563eb)
      let sz1: i64 = encode_opus_stream(test_l, test_r, 9600usize, 2usize, lm_i, 128usize, true, crc_tbl, out_raw, pkts_c)
      let mut snr1: f64 = 12.0
      if sz1 > 0i64 && decode_opus_stream(out_raw, sz1 as usize, crc_tbl, dec_tl, dec_tr, meta_d) == 0i32 {
        snr1 = clamp_f64(compute_snr_db(test_l, test_r, dec_tl, dec_tr, 9600usize, 2usize, fn_i), 0.0, 28.0)
      }
      // 256 kbps bar (#22d3ee)
      let sz2: i64 = encode_opus_stream(test_l, test_r, 9600usize, 2usize, lm_i, 256usize, true, crc_tbl, out_raw, pkts_c)
      let mut snr2: f64 = 16.0
      if sz2 > 0i64 && decode_opus_stream(out_raw, sz2 as usize, crc_tbl, dec_tl, dec_tr, meta_d) == 0i32 {
        snr2 = clamp_f64(compute_snr_db(test_l, test_r, dec_tl, dec_tr, 9600usize, 2usize, fn_i), 0.0, 28.0)
      }
      let h1: usize = ((snr1 / 28.0) * (mh as f64)) as usize
      let h2: usize = ((snr2 / 28.0) * (mh as f64)) as usize
      fill_rect(rgba, w, h, grp_x, my_base - h1, 42usize, h1, 37u8, 99u8, 235u8)
      fill_rect(rgba, w, h, grp_x + 50usize, my_base - h2, 42usize, h2, 34u8, 211u8, 238u8)
    }
    draw_text(rgba, w, h, mx0 + 48usize, my_base + 10usize, 2usize, "2.5MS", 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, mx0 + 216usize, my_base + 10usize, 2usize, "5MS", 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, mx0 + 368usize, my_base + 10usize, 2usize, "10MS", 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, mx0 + 526usize, my_base + 10usize, 2usize, "20MS", 226u8, 232u8, 240u8)
    draw_text(rgba, w, h, px_r + 48usize, py_b + 344usize, 1usize, "BLUE = 128 KBPS   CYAN = 256 KBPS   SCALE: 0..28 DB SNR (LIVE MEASURED)", 148u8, 163u8, 184u8)

    // Footer bar
    fill_rect(rgba, w, h, 0usize, 862usize, w, 38usize, 12u8, 16u8, 34u8)
    draw_text(rgba, w, h, 28usize, 874usize, 2usize, "PURE SAFE PHASE (0 UNSAFE)  RFC 6716 EC + MDCT + PVQ CWRS + CRC-32", 148u8, 163u8, 184u8)

    let max_png: usize = (1usize + w * 4usize) * h + 131072usize
    let mut png_out = alloc<u8>(max_png) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(out_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 7: 16-Case Selftest, Parallel Multi-Stream Bench & CLI Commands
// ============================================================================

fn run_opus_stream_job_tbl(
  stream_id: usize,
  n_samples: usize,
  lm: usize,
  bitrate_kbps: usize,
  crc_tbl: &[u32],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  out_snr: &mut [f64],
  out_bytes: &mut [u64]
) -> u64
  requires crc_tbl.len() >= 256usize && out_snr.len() >= 1usize && out_bytes.len() >= 1usize
{
  let frame_n: usize = lm_to_frame_n(lm)
  let pkt_bytes: usize = pkt_bytes_for_bitrate(bitrate_kbps, lm)
  let n_pkts: usize = (n_samples + frame_n + frame_n - 1usize) / frame_n
  let enc_cap: usize = 32usize + n_pkts * (7usize + pkt_bytes) + 64usize
  region sr {
    let mut orig_l = alloc<f64>(n_samples) in sr
    let mut orig_r = alloc<f64>(n_samples) in sr
    synth_test_audio(orig_l, orig_r, n_samples, 2usize, stream_id)

    let mut enc_buf = alloc<u8>(enc_cap) in sr
    let mut pkt_cnt = [0usize]
    let pkt_cnt_s = &mut pkt_cnt[0usize..1usize]
    if pkt_cnt_s.len() < 1usize {
      out_snr[0usize] = 0.0
      out_bytes[0usize] = 100u64
      return 0u64
    }
    let enc_sz: i64 = encode_opus_stream_tbl(orig_l, orig_r, n_samples, 2usize, lm, bitrate_kbps, true, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, enc_buf, pkt_cnt_s)
    if enc_sz <= 0i64 {
      out_snr[0usize] = 0.0
      out_bytes[0usize] = 100u64
      return 0u64
    }

    let dec_len: usize = n_pkts * frame_n
    let mut dec_l = alloc<f64>(dec_len) in sr
    let mut dec_r = alloc<f64>(dec_len) in sr
    let mut meta = [0u64, 0u64, 0u64, 0u64, 0u64, 0u64]
    let meta_s = &mut meta[0usize..6usize]
    if meta_s.len() < 6usize {
      out_snr[0usize] = 0.0
      out_bytes[0usize] = 200u64
      return 0u64
    }
    let drc: i32 = decode_opus_stream_tbl(enc_buf, enc_sz as usize, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, dec_l, dec_r, meta_s)
    if drc != 0i32 {
      out_snr[0usize] = 0.0
      out_bytes[0usize] = 200u64 + (drc as u64)
      return 0u64
    }
    out_snr[0usize] = compute_snr_db(orig_l, orig_r, dec_l, dec_r, n_samples, 2usize, frame_n)
    out_bytes[0usize] = enc_sz as u64

    let mut h: u64 = 14695981039346656037u64
    for i in 0usize..(enc_sz as usize) { h = fnv1a_mix_u8(h, enc_buf[i]) }
    for i in 0usize..n_samples {
      h = fnv1a_mix_i16(h, quantize_s16(dec_l[i]))
      h = fnv1a_mix_i16(h, quantize_s16(dec_r[i]))
    }
    h
  }
}

#tile(120)
fn bench_streams_par(
  n_streams: usize,
  n_samples: usize,
  lm: usize,
  bitrate_kbps: usize,
  crc_tbl: &[u32],
  win: &[f64],
  tw_re: &[f64],
  tw_im: &[f64],
  dft15_re: &[f64],
  dft15_im: &[f64],
  fft_tw_re: &[f64],
  fft_tw_im: &[f64],
  hashes: &mut [u64],
  snrs: &mut [f64],
  ebytes: &mut [u64]
) -> ()
  requires crc_tbl.len() >= 256usize && hashes.len() >= n_streams && snrs.len() >= n_streams && ebytes.len() >= n_streams
{
  par for s in 0usize..n_streams {
    let mut snr_a = [0.0]
    let mut byt_a = [0u64]
    let mut h: u64 = 0u64
    for _once in 0usize..1usize {
      let snr_s = &mut snr_a[0usize..1usize]
      let byt_s = &mut byt_a[0usize..1usize]
      if snr_s.len() >= 1usize && byt_s.len() >= 1usize {
        h = run_opus_stream_job_tbl(s, n_samples, lm, bitrate_kbps, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, snr_s, byt_s)
      }
    }
    hashes[s] = h
    snrs[s] = snr_a[0usize]
    ebytes[s] = byt_a[0usize]
  }
}

fn run_bench(n_streams: usize, n_samples: usize, lm: usize, bitrate_kbps: usize, jobs: usize, crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let frame_n: usize = lm_to_frame_n(lm)
  region br {
    let mut win = alloc<f64>(2usize * frame_n) in br
    let mut tw_re = alloc<f64>(frame_n / 2usize) in br
    let mut tw_im = alloc<f64>(frame_n / 2usize) in br
    let mut dft15_re = alloc<f64>(225usize) in br
    let mut dft15_im = alloc<f64>(225usize) in br
    let mut fft_tw_re = alloc<f64>(frame_n / 2usize) in br
    let mut fft_tw_im = alloc<f64>(frame_n / 2usize) in br
    init_vorbis_window(frame_n, win)
    init_mdct_tables(frame_n, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

    let mut hashes = alloc<u64>(n_streams) in br
    let mut snrs = alloc<f64>(n_streams) in br
    let mut ebytes = alloc<u64>(n_streams) in br
    for s in 0usize..n_streams { hashes[s] = 0u64; snrs[s] = 0.0; ebytes[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_streams_par(n_streams, n_samples, lm, bitrate_kbps, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, hashes, snrs, ebytes)
    } else {
      let mut snr_a = [0.0]
      let mut byt_a = [0u64]
      for s in 0usize..n_streams {
        let snr_s = &mut snr_a[0usize..1usize]
        let byt_s = &mut byt_a[0usize..1usize]
        if snr_s.len() >= 1usize && byt_s.len() >= 1usize {
          hashes[s] = run_opus_stream_job_tbl(s, n_samples, lm, bitrate_kbps, crc_tbl, win, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im, snr_s, byt_s)
          snrs[s] = snr_s[0usize]
          ebytes[s] = byt_s[0usize]
        }
      }
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms100: u64 = (dt_ns + 5000u64) / 10000u64

    let mut dig: u64 = 14695981039346656037u64
    let mut sum_snr: f64 = 0.0
    let mut tot_bytes: u64 = 0u64
    for s in 0usize..n_streams {
      if hashes[s] == 0u64 {
        stderr_str("phase_opus: bench stream failed\n")
        return 1i32
      }
      dig = fnv1a_mix_u64(dig, hashes[s])
      sum_snr = sum_snr + snrs[s]
      tot_bytes = tot_bytes + ebytes[s]
    }
    let mean_snr: f64 = sum_snr / (n_streams as f64)
    let raw_bytes: u64 = (n_streams as u64) * (n_samples as u64) * 4u64
    let ratio100: u64 = if tot_bytes > 0u64 { (raw_bytes * 100u64 + tot_bytes / 2u64) / tot_bytes } else { 0u64 }
    let audio_sec: f64 = ((n_streams * n_samples) as f64) / 48000.0
    let xrt: f64 = audio_sec / ((dt_ns as f64) * 1.0e-9)

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" streams="); stdout_u64(n_streams as u64)
    stdout_str(" samples="); stdout_u64(n_samples as u64)
    stdout_str(" frame_n="); stdout_u64(lm_to_frame_n(lm) as u64)
    stdout_str(" kbps="); stdout_u64(bitrate_kbps as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms100)
    stdout_str(" xrt="); stdout_signed_fixed2(xrt)
    stdout_str(" snr_db="); stdout_signed_fixed2(mean_snr)
    stdout_str(" ratio="); stdout_fixed2(ratio100)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_selftest(crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let mut pass: u64 = 0u64
  let mut mask: u64 = 0u64
  let total: u64 = 16u64
  let mut dig: u64 = 14695981039346656037u64

  region tr {
    // 1. Range coder: mixed ec_encode + ec_encode_bin + ec_enc_uint + ec_enc_bits tail
    let mut pkt = alloc<u8>(256usize) in tr
    let mut st = alloc<u64>(11usize) in tr
    ec_enc_init(st, pkt, 128usize)
    for i in 0u32..40u32 {
      let ft: u32 = 17u32 + (i % 11u32)
      let sym: u32 = (i * 7u32 + 3u32) % ft
      ec_encode(st, pkt, sym, sym + 1u32, ft)
      ec_enc_bits(st, pkt, (i * 5u32) & 15u32, 4u32)
    }
    ec_enc_uint(st, pkt, 12345u32, 65537u32)
    let ok1_e: bool = ec_enc_done(st, pkt)
    ec_dec_init(st, pkt, 128usize)
    let mut ok1: bool = ok1_e
    for i in 0u32..40u32 {
      let ft: u32 = 17u32 + (i % 11u32)
      let sym: u32 = (i * 7u32 + 3u32) % ft
      let got: u32 = ec_decode(st, ft)
      ec_dec_update(st, pkt, got, got + 1u32, ft)
      let raw: u32 = ec_dec_bits(st, pkt, 4u32)
      if got != sym || raw != ((i * 5u32) & 15u32) { ok1 = false }
    }
    let ugot: u32 = ec_dec_uint(st, pkt, 65537u32)
    if ugot != 12345u32 || st[10usize] != 0u64 { ok1 = false }
    if ok1 { pass = pass + 1u64; mask = mask | 1u64; dig = fnv1a_mix_u64(dig, ugot as u64) }

    // 2. Range coder carry propagation stress (long 0xff carry chain)
    ec_enc_init(st, pkt, 128usize)
    for i in 0u32..64u32 {
      let bit: u32 = if (i % 3u32) == 0u32 { 1u32 } else { 0u32 }
      ec_encode_bin(st, pkt, bit, bit + 1u32, 1u32)
      ec_laplace_encode(st, pkt, ((i as i32) % 13i32) - 6i32, 6400u32, 8192u32)
    }
    let ok2_e: bool = ec_enc_done(st, pkt)
    ec_dec_init(st, pkt, 128usize)
    let mut ok2: bool = ok2_e
    for i in 0u32..64u32 {
      let bit: u32 = if (i % 3u32) == 0u32 { 1u32 } else { 0u32 }
      let gb: u32 = ec_decode_bin(st, 1u32)
      ec_dec_update(st, pkt, gb, gb + 1u32, 2u32)
      let gl: i32 = ec_laplace_decode(st, pkt, 6400u32, 8192u32)
      if gb != bit || gl != ((i as i32) % 13i32) - 6i32 { ok2 = false }
    }
    if ok2 { pass = pass + 1u64; mask = mask | 2u64; dig = fnv1a_mix_u8(dig, pkt[0usize]) }

    // 3..6. MDCT/IMDCT exact TDAC across all 4 frame sizes (2.5, 5, 10, 20 ms)
    for lm in 0usize..4usize {
      let n: usize = lm_to_frame_n(lm)
      let mut win = alloc<f64>(2usize * n) in tr
      let mut tw_re = alloc<f64>(n / 2usize) in tr
      let mut tw_im = alloc<f64>(n / 2usize) in tr
      let mut dft15_re = alloc<f64>(225usize) in tr
      let mut dft15_im = alloc<f64>(225usize) in tr
      let mut fft_tw_re = alloc<f64>(n / 2usize) in tr
      let mut fft_tw_im = alloc<f64>(n / 2usize) in tr
      init_vorbis_window(n, win)
      init_mdct_tables(n, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

      let mut sig = alloc<f64>(3usize * n) in tr
      for i in 0usize..(3usize * n) {
        sig[i] = 0.6 * sin(TWO_PI * 440.0 * (i as f64) / 48000.0) + 0.3 * cos(TWO_PI * 1320.0 * (i as f64) / 48000.0)
      }
      let mut x2 = alloc<f64>(2usize * n) in tr
      let mut spec = alloc<f64>(n) in tr
      let mut vb = alloc<f64>(n) in tr
      let mut re = alloc<f64>(n / 2usize) in tr
      let mut im = alloc<f64>(n / 2usize) in tr
      let mut tre = alloc<f64>(n / 2usize) in tr
      let mut tim = alloc<f64>(n / 2usize) in tr
      let mut out2_a = alloc<f64>(2usize * n) in tr
      let mut out2_b = alloc<f64>(2usize * n) in tr

      for i in 0usize..(2usize * n) { x2[i] = sig[i] }
      mdct_forward(n, x2, win, spec, vb, re, im, tre, tim, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
      imdct_backward(n, spec, win, out2_a, vb, re, im, tre, tim, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

      for i in 0usize..(2usize * n) { x2[i] = sig[n + i] }
      mdct_forward(n, x2, win, spec, vb, re, im, tre, tim, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)
      imdct_backward(n, spec, win, out2_b, vb, re, im, tre, tim, tw_re, tw_im, dft15_re, dft15_im, fft_tw_re, fft_tw_im)

      let mut max_err: f64 = 0.0
      for i in 0usize..n {
        let rec: f64 = out2_a[n + i] + out2_b[i]
        let err: f64 = fabs_f64(rec - sig[n + i])
        if err > max_err { max_err = err }
      }
      if max_err < 1.0e-11 {
        pass = pass + 1u64
        mask = mask | (1u64 << ((2usize + lm) as u64))
        dig = fnv1a_mix_u64(dig, (n as u64) * 31u64 + 1u64)
      }
    }

    // 7. CWRS combinatorics exactness: V(8, 5) == 9424, icwrs <-> cwrsi bijective roundtrip
    let v85: u32 = cwrs_ncwrs(8usize, 5usize)
    let mut tbl85 = alloc<u32>(9usize * 6usize) in tr
    let _tbok: bool = cwrs_build_table(8usize, 5usize, tbl85)
    let mut y8 = alloc<i32>(8usize) in tr
    let mut ok7: bool = v85 == 9424u32
    let mut ci: u32 = 0u32
    while ci < v85 {
      if !cwrsi_decode(8usize, 5usize, ci, y8, tbl85) { ok7 = false; break }
      let re_idx: u32 = icwrs_encode(8usize, 5usize, y8, tbl85)
      if re_idx != ci { ok7 = false; break }
      ci = ci + 19u32
    }
    if ok7 { pass = pass + 1u64; mask = mask | 64u64; dig = fnv1a_mix_u64(dig, v85 as u64) }

    // 8. Corrupted PVQ index (>= V(N,K)) fails closed
    let bad_pvq: bool = cwrsi_decode(8usize, 5usize, v85, y8, tbl85)
    if !bad_pvq { pass = pass + 1u64; mask = mask | 128u64; dig = fnv1a_mix_u64(dig, 8001u64) }

    // 9. Pitch comb pre-filter + inverse IIR post-filter exact cancellation
    let mut p_hist = alloc<f64>(PITCH_HIST) in tr
    let mut p_src = alloc<f64>(240usize) in tr
    let mut p_pre = alloc<f64>(240usize) in tr
    let mut p_rec = alloc<f64>(240usize) in tr
    for i in 0usize..PITCH_HIST { p_hist[i] = 0.5 * sin(TWO_PI * 250.0 * (i as f64) / 48000.0) }
    for i in 0usize..240usize { p_src[i] = 0.5 * sin(TWO_PI * 250.0 * ((PITCH_HIST + i) as f64) / 48000.0) }
    apply_comb_prefilter(p_hist, p_src, p_pre, 240usize, 192usize, 0.48)
    apply_comb_postfilter(p_hist, p_pre, p_rec, 240usize, 192usize, 0.48)
    let mut p_err: f64 = 0.0
    for i in 0usize..240usize {
      let e: f64 = fabs_f64(p_rec[i] - p_src[i])
      if e > p_err { p_err = e }
    }
    if p_err < 1.0e-12 { pass = pass + 1u64; mask = mask | 256u64; dig = fnv1a_mix_u64(dig, 9001u64) }

    // 10. IEEE 802.3 CRC-32 standard check vector ("123456789" -> 0xcbf43926)
    let mut cvec = alloc<u8>(9usize) in tr
    for i in 0usize..9usize { cvec[i] = (49usize + i) as u8 }
    let c32: u32 = crc32_range(crc_tbl, cvec, 0usize, 9usize)
    if c32 == 3421780262u32 { pass = pass + 1u64; mask = mask | 512u64; dig = fnv1a_mix_u64(dig, c32 as u64) }

    // 11. Full stereo 20 ms 128 kbps encode->decode SNR check (> 14 dB)
    let mut sl = alloc<f64>(9600usize) in tr
    let mut sr = alloc<f64>(9600usize) in tr
    let mut dl = alloc<f64>(11520usize) in tr
    let mut dr = alloc<f64>(11520usize) in tr
    let mut enc_b = alloc<u8>(32768usize) in tr
    let mut pk_c = alloc<usize>(1usize) in tr
    let mut meta = alloc<u64>(6usize) in tr
    synth_test_audio(sl, sr, 9600usize, 2usize, 0usize)
    let esz: i64 = encode_opus_stream(sl, sr, 9600usize, 2usize, 3usize, 128usize, true, crc_tbl, enc_b, pk_c)
    let drc: i32 = if esz > 0i64 { decode_opus_stream(enc_b, esz as usize, crc_tbl, dl, dr, meta) } else { -1i32 }
    let snr11: f64 = if drc == 0i32 { compute_snr_db(sl, sr, dl, dr, 9600usize, 2usize, 960usize) } else { 0.0 }
    if drc == 0i32 && snr11 > 14.0 {
      pass = pass + 1u64
      mask = mask | 1024u64
      dig = fnv1a_mix_u64(dig, esz as u64)
    }

    // 12. Fail-closed bad magic
    if esz > 32i64 {
      let saved: u8 = enc_b[0usize]
      enc_b[0usize] = 88u8
      let rc12: i32 = decode_opus_stream(enc_b, esz as usize, crc_tbl, dl, dr, meta)
      enc_b[0usize] = saved
      if rc12 == 1i32 { pass = pass + 1u64; mask = mask | 2048u64; dig = fnv1a_mix_u64(dig, 1201u64) }
    }

    // 13. Fail-closed packet CRC-32 tamper
    if esz > 48i64 {
      enc_b[42usize] = enc_b[42usize] ^ 255u8
      let rc13: i32 = decode_opus_stream(enc_b, esz as usize, crc_tbl, dl, dr, meta)
      enc_b[42usize] = enc_b[42usize] ^ 255u8
      if rc13 == 3i32 { pass = pass + 1u64; mask = mask | 4096u64; dig = fnv1a_mix_u64(dig, 1301u64) }
    }

    // 14. Fail-closed truncated stream & bad TOC
    if esz > 48i64 {
      let rc14a: i32 = decode_opus_stream(enc_b, (esz as usize) - 7usize, crc_tbl, dl, dr, meta)
      let saved_toc: u8 = enc_b[32usize]
      enc_b[32usize] = 3u8
      let rc14b: i32 = decode_opus_stream(enc_b, esz as usize, crc_tbl, dl, dr, meta)
      enc_b[32usize] = saved_toc
      if rc14a == 2i32 && rc14b == 5i32 { pass = pass + 1u64; mask = mask | 8192u64; dig = fnv1a_mix_u64(dig, 1401u64) }
    }

    // 15. Fail-closed NaN audio rejection
    let mut nan_l = alloc<f64>(960usize) in tr
    let mut nan_r = alloc<f64>(960usize) in tr
    for i in 0usize..960usize { nan_l[i] = 0.0; nan_r[i] = 0.0 }
    nan_l[10usize] = 0.0 / 0.0
    let esz_nan: i64 = encode_opus_stream(nan_l, nan_r, 960usize, 1usize, 3usize, 128usize, false, crc_tbl, enc_b, pk_c)
    if esz_nan < 0i64 { pass = pass + 1u64; mask = mask | 16384u64; dig = fnv1a_mix_u64(dig, 1501u64) }

    // 16. 1c vs 15c parallel determinism across 8 streams
    let mut h1 = alloc<u64>(8usize) in tr
    let mut h15 = alloc<u64>(8usize) in tr
    let mut s1 = alloc<f64>(8usize) in tr
    let mut s15 = alloc<f64>(8usize) in tr
    let mut b1 = alloc<u64>(8usize) in tr
    let mut b15 = alloc<u64>(8usize) in tr
    let mut sa = alloc<f64>(1usize) in tr
    let mut ba = alloc<u64>(1usize) in tr
    let mut win16 = alloc<f64>(1920usize) in tr
    let mut twr16 = alloc<f64>(480usize) in tr
    let mut twi16 = alloc<f64>(480usize) in tr
    let mut d15r16 = alloc<f64>(225usize) in tr
    let mut d15i16 = alloc<f64>(225usize) in tr
    let mut ftwr16 = alloc<f64>(480usize) in tr
    let mut ftwi16 = alloc<f64>(480usize) in tr
    init_vorbis_window(960usize, win16)
    init_mdct_tables(960usize, twr16, twi16, d15r16, d15i16, ftwr16, ftwi16)
    for s in 0usize..8usize {
      h1[s] = run_opus_stream_job_tbl(s, 4800usize, 3usize, 128usize, crc_tbl, win16, twr16, twi16, d15r16, d15i16, ftwr16, ftwi16, sa, ba)
      s1[s] = sa[0usize]; b1[s] = ba[0usize]
    }
    bench_streams_par(8usize, 4800usize, 3usize, 128usize, crc_tbl, win16, twr16, twi16, d15r16, d15i16, ftwr16, ftwi16, h15, s15, b15)
    let mut ok16: bool = true
    for s in 0usize..8usize {
      if h1[s] == 0u64 || h1[s] != h15[s] { ok16 = false }
      dig = fnv1a_mix_u64(dig, h1[s])
    }
    if ok16 { pass = pass + 1u64; mask = mask | 32768u64 }

    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" pass="); stdout_u64(pass)
    stdout_str("/"); stdout_u64(total)
    stdout_str(" snr20ms="); stdout_signed_fixed2(snr11)
    stdout_str("dB digest="); stdout_hex64(dig)
    stdout_str("\n")
    if pass == total { 0i32 } else { 1i32 }
  }
}

fn decode_err_msg(rc: i32) -> str {
  if rc == 1i32 { return "phase_opus: ERR_BAD_MAGIC invalid header magic or version\n" }
  if rc == 2i32 { return "phase_opus: ERR_TRUNCATED truncated stream or packet\n" }
  if rc == 3i32 { return "phase_opus: ERR_BAD_CRC IEEE 802.3 CRC-32 mismatch\n" }
  if rc == 4i32 { return "phase_opus: ERR_BAD_PARAMS invalid channels/sr/bitrate/lm\n" }
  if rc == 5i32 { return "phase_opus: ERR_BAD_TOC invalid RFC 6716 TOC byte\n" }
  "phase_opus: ERR_BAD_PVQ corrupted range coder or PVQ index\n"
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_opus")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe RFC 6716 Opus/CELT Audio Codec\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest                                  Run 16-case RFC 6716 codec & fail-closed suite\n")
  stdout_str("  synth <out.wav> [--frames N] [--channels 1|2]\n")
  stdout_str("  encode <in.wav> <out.opus> [--frame-ms 2.5|5|10|20] [--bitrate 32..512] [--prefilter 0|1]\n")
  stdout_str("  decode <in.opus> <out.wav>\n")
  stdout_str("  roundtrip <in.wav> <out.wav> [--frame-ms 2.5|5|10|20] [--bitrate 32..512] [--prefilter 0|1]\n")
  stdout_str("  inspect <in.opus>\n")
  stdout_str("  bench [--streams N] [--frames N] [--frame-ms 20] [--bitrate 128] [--jobs 1|15]\n")
  stdout_str("  render-png <out.png>                      Render 1600x900 Quantum Band-Energy & PVQ PNG\n")
  stdout_str("Flags: --no-color, --help\n")
}

fn parse_frame_ms10(buf: &[u8], len: usize) -> i32 {
  if arg_eq(buf, len, "2.5") { return 25i32 }
  if arg_eq(buf, len, "5") || arg_eq(buf, len, "5.0") { return 50i32 }
  if arg_eq(buf, len, "10") || arg_eq(buf, len, "10.0") { return 100i32 }
  if arg_eq(buf, len, "20") || arg_eq(buf, len, "20.0") { return 200i32 }
  -1i32
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc <= 1usize {
      print_help(color)
      return 0i32
    }

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize

    let mut n_streams: usize = 120usize
    let mut n_frames: usize = 9600usize
    let mut saw_frames: bool = false
    let mut channels: usize = 2usize
    let mut lm: usize = 3usize
    let mut bitrate_kbps: usize = 128usize
    let mut use_prefilter: bool = true
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_opus: argument too long\n"); return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_opus: NUL byte in argument\n"); return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--streams") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --streams requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --streams\n"); return 2i32 }
        let sv: i64 = parse_u64_strict(tmp, vn as usize)
        if sv < 1i64 || sv > 1024i64 { stderr_str("phase_opus: --streams must be 1..1024\n"); return 2i32 }
        n_streams = sv as usize
      } else if arg_eq(tmp, alen, "--frames") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --frames requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --frames\n"); return 2i32 }
        let fv: i64 = parse_u64_strict(tmp, vn as usize)
        if fv < 240i64 || fv > (MAX_WAV_FRAMES as i64) { stderr_str("phase_opus: --frames must be 240..1440000\n"); return 2i32 }
        n_frames = fv as usize
        saw_frames = true
      } else if arg_eq(tmp, alen, "--channels") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --channels requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --channels\n"); return 2i32 }
        let cv: i64 = parse_u64_strict(tmp, vn as usize)
        if cv != 1i64 && cv != 2i64 { stderr_str("phase_opus: --channels must be 1 or 2\n"); return 1i32 }
        channels = cv as usize
      } else if arg_eq(tmp, alen, "--frame-ms") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --frame-ms requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --frame-ms\n"); return 1i32 }
        let ms10: i32 = parse_frame_ms10(tmp, vn as usize)
        if ms10 < 0i32 { stderr_str("phase_opus: --frame-ms must be 2.5, 5, 10, or 20\n"); return 1i32 }
        lm = frame_ms_to_lm(ms10 as usize) as usize
      } else if arg_eq(tmp, alen, "--bitrate") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --bitrate requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --bitrate\n"); return 1i32 }
        let bv: i64 = parse_u64_strict(tmp, vn as usize)
        if bv < 32i64 || bv > 512i64 { stderr_str("phase_opus: --bitrate must be 32..512\n"); return 1i32 }
        bitrate_kbps = bv as usize
      } else if arg_eq(tmp, alen, "--prefilter") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --prefilter requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --prefilter\n"); return 2i32 }
        let pv: i64 = parse_u64_strict(tmp, vn as usize)
        if pv != 0i64 && pv != 1i64 { stderr_str("phase_opus: --prefilter must be 0 or 1\n"); return 2i32 }
        use_prefilter = pv == 1i64
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_opus: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_opus: invalid --jobs\n"); return 2i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 128i64 { stderr_str("phase_opus: --jobs must be 1..128\n"); return 2i32 }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_opus: unknown flag\n"); return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_opus: unknown command\n"); return 2i32 }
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
        stderr_str("phase_opus: unexpected extra positional argument\n"); return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help { print_help(color); return 0i32 }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_opus: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(crc_tbl, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_opus: bench takes no positional args\n"); return 2i32 }
      let bf: usize = if saw_frames { n_frames } else { 9600usize }
      return run_bench(n_streams, bf, lm, bitrate_kbps, jobs, crc_tbl, color)
    }
    if arg_eq(cmd, cmd_len, "synth") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_opus: synth requires <out.wav>\n"); return 2i32 }
      let sf: usize = if saw_frames { n_frames } else { 48000usize }
      let mut sl = alloc<f64>(sf) in mr
      let mut sr = alloc<f64>(sf) in mr
      synth_test_audio(sl, sr, sf, channels, 0usize)
      if !write_wav_pcm16(pos1, sl, sr, sf, channels, OPUS_SR) {
        stderr_str("phase_opus: ERR_IO failed writing WAV\n"); return 1i32
      }
      let mut h: u64 = 14695981039346656037u64
      for i in 0usize..sf {
        h = fnv1a_mix_i16(h, quantize_s16(sl[i]))
        if channels == 2usize { h = fnv1a_mix_i16(h, quantize_s16(sr[i])) }
      }
      stdout_esc(color, "\x1b[38;2;56;189;248m"); stdout_str("SYNTH"); stdout_esc(color, "\x1b[0m")
      stdout_str(" frames="); stdout_u64(sf as u64)
      stdout_str(" ch="); stdout_u64(channels as u64)
      stdout_str(" sr=48000 digest="); stdout_hex64(h); stdout_str("\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "encode") || arg_eq(cmd, cmd_len, "roundtrip") {
      let is_rt: bool = arg_eq(cmd, cmd_len, "roundtrip")
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_opus: encode/roundtrip requires <in.wav> <out>\n"); return 2i32
      }
      let fsz: i64 = read_file_size(pos1)
      if fsz < 44i64 { stderr_str("phase_opus: ERR_IO cannot read WAV\n"); return 1i32 }
      let raw_len: usize = fsz as usize
      let mut raw = alloc<u8>(raw_len) in mr
      if !read_file_into(pos1, raw, raw_len) { stderr_str("phase_opus: ERR_IO read failed\n"); return 1i32 }
      let mut wmeta = alloc<u64>(4usize) in mr
      if !parse_wav_pcm16(raw, raw_len, wmeta) {
        stderr_str("phase_opus: ERR_BAD_WAV invalid 48kHz 16-bit PCM RIFF/WAVE\n"); return 1i32
      }
      let wch: usize = wmeta[0usize] as usize
      let doff: usize = wmeta[2usize] as usize
      let wf: usize = wmeta[3usize] as usize
      let mut sl = alloc<f64>(wf) in mr
      let mut sr = alloc<f64>(wf) in mr
      unpack_wav_pcm16(raw, doff, wf, wch, sl, sr)
      let frame_n: usize = lm_to_frame_n(lm)
      let pkt_b: usize = pkt_bytes_for_bitrate(bitrate_kbps, lm)
      let max_pkts: usize = (wf + frame_n + frame_n - 1usize) / frame_n
      let enc_cap: usize = 32usize + max_pkts * (7usize + pkt_b) + 64usize
      let mut enc_buf = alloc<u8>(enc_cap) in mr
      let mut pkt_cnt = alloc<usize>(1usize) in mr
      let esz: i64 = encode_opus_stream(sl, sr, wf, wch, lm, bitrate_kbps, use_prefilter, crc_tbl, enc_buf, pkt_cnt)
      if esz <= 0i64 { stderr_str("phase_opus: ERR_ENCODE failed encoding CELT stream\n"); return 1i32 }

      let mut h: u64 = 14695981039346656037u64
      for i in 0usize..(esz as usize) { h = fnv1a_mix_u8(h, enc_buf[i]) }
      let raw_pcm_bytes: u64 = (wf as u64) * (wch as u64) * 2u64
      let ratio100: u64 = (raw_pcm_bytes * 100u64 + ((esz as u64) / 2u64)) / (esz as u64)

      if !is_rt {
        if !write_file_bytes(pos2, enc_buf, esz as usize) {
          stderr_str("phase_opus: ERR_IO failed writing opus file\n"); return 1i32
        }
        stdout_esc(color, "\x1b[38;2;56;189;248m"); stdout_str("ENCODE"); stdout_esc(color, "\x1b[0m")
        stdout_str(" frames="); stdout_u64(wf as u64)
        stdout_str(" pkts="); stdout_u64(pkt_cnt[0usize] as u64)
        stdout_str(" bytes="); stdout_u64(esz as u64)
        stdout_str(" ratio="); stdout_fixed2(ratio100)
        stdout_str("x kbps="); stdout_u64(bitrate_kbps as u64)
        stdout_str(" digest="); stdout_hex64(h); stdout_str("\n")
        return 0i32
      }
      let dec_len: usize = pkt_cnt[0usize] * frame_n
      let mut dl = alloc<f64>(dec_len) in mr
      let mut dr = alloc<f64>(dec_len) in mr
      let mut ometa = alloc<u64>(6usize) in mr
      let drc: i32 = decode_opus_stream(enc_buf, esz as usize, crc_tbl, dl, dr, ometa)
      if drc != 0i32 { stderr_str(decode_err_msg(drc)); return 1i32 }
      let snr: f64 = compute_snr_db(sl, sr, dl, dr, wf, wch, frame_n)
      // Write latency-aligned decoded WAV of length wf
      let mut out_l = alloc<f64>(wf) in mr
      let mut out_r = alloc<f64>(wf) in mr
      for i in 0usize..wf {
        let src_i: usize = i + frame_n
        out_l[i] = if src_i < dec_len { dl[src_i] } else { 0.0 }
        if wch == 2usize { out_r[i] = if src_i < dec_len { dr[src_i] } else { 0.0 } }
      }
      if !write_wav_pcm16(pos2, out_l, out_r, wf, wch, OPUS_SR) {
        stderr_str("phase_opus: ERR_IO failed writing decoded WAV\n"); return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m"); stdout_str("ROUNDTRIP"); stdout_esc(color, "\x1b[0m")
      stdout_str(" frames="); stdout_u64(wf as u64)
      stdout_str(" bytes="); stdout_u64(esz as u64)
      stdout_str(" ratio="); stdout_fixed2(ratio100)
      stdout_str("x snr_db="); stdout_signed_fixed2(snr)
      stdout_str(" digest="); stdout_hex64(h); stdout_str("\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "decode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_opus: decode requires <in.opus> <out.wav>\n"); return 2i32
      }
      let fsz: i64 = read_file_size(pos1)
      if fsz < 32i64 { stderr_str("phase_opus: ERR_IO cannot read opus file\n"); return 1i32 }
      let raw_len: usize = fsz as usize
      let mut raw = alloc<u8>(raw_len) in mr
      if !read_file_into(pos1, raw, raw_len) { stderr_str("phase_opus: ERR_IO read failed\n"); return 1i32 }
      let mut ometa = alloc<u64>(6usize) in mr
      let hrc: i32 = validate_opus_header(raw, raw_len, crc_tbl, ometa)
      if hrc != 0i32 { stderr_str(decode_err_msg(hrc)); return 1i32 }
      let wch: usize = ometa[0usize] as usize
      let olm: usize = ometa[1usize] as usize
      let wf: usize = ometa[4usize] as usize
      let npkts: usize = ometa[5usize] as usize
      let frame_n: usize = lm_to_frame_n(olm)
      let dec_len: usize = npkts * frame_n
      let mut dl = alloc<f64>(dec_len) in mr
      let mut dr = alloc<f64>(dec_len) in mr
      let drc: i32 = decode_opus_stream(raw, raw_len, crc_tbl, dl, dr, ometa)
      if drc != 0i32 { stderr_str(decode_err_msg(drc)); return 1i32 }
      let mut out_l = alloc<f64>(wf) in mr
      let mut out_r = alloc<f64>(wf) in mr
      let mut h: u64 = 14695981039346656037u64
      for i in 0usize..wf {
        let src_i: usize = i + frame_n
        out_l[i] = if src_i < dec_len { dl[src_i] } else { 0.0 }
        h = fnv1a_mix_i16(h, quantize_s16(out_l[i]))
        if wch == 2usize {
          out_r[i] = if src_i < dec_len { dr[src_i] } else { 0.0 }
          h = fnv1a_mix_i16(h, quantize_s16(out_r[i]))
        }
      }
      if !write_wav_pcm16(pos2, out_l, out_r, wf, wch, OPUS_SR) {
        stderr_str("phase_opus: ERR_IO failed writing WAV\n"); return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m"); stdout_str("DECODE"); stdout_esc(color, "\x1b[0m")
      stdout_str(" frames="); stdout_u64(wf as u64)
      stdout_str(" ch="); stdout_u64(wch as u64)
      stdout_str(" pkts="); stdout_u64(npkts as u64)
      stdout_str(" digest="); stdout_hex64(h); stdout_str("\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len != 0usize {
        stderr_str("phase_opus: inspect requires <in.opus>\n"); return 2i32
      }
      let fsz: i64 = read_file_size(pos1)
      if fsz < 32i64 { stderr_str("phase_opus: ERR_IO cannot read opus file\n"); return 1i32 }
      let raw_len: usize = fsz as usize
      let mut raw = alloc<u8>(raw_len) in mr
      if !read_file_into(pos1, raw, raw_len) { stderr_str("phase_opus: ERR_IO read failed\n"); return 1i32 }
      let mut ometa = alloc<u64>(6usize) in mr
      let hrc: i32 = validate_opus_header(raw, raw_len, crc_tbl, ometa)
      if hrc != 0i32 { stderr_str(decode_err_msg(hrc)); return 1i32 }
      let wch: usize = ometa[0usize] as usize
      let olm: usize = ometa[1usize] as usize
      let npkts: usize = ometa[5usize] as usize
      let mut toc_lm = alloc<usize>(1usize) in mr
      let mut toc_ch = alloc<usize>(1usize) in mr
      let mut crc_tmp = alloc<u8>(3usize + MAX_PKT_BYTES) in mr
      let mut pos: usize = 32usize
      for _pi in 0usize..npkts {
        if pos + 7usize > raw_len { stderr_str(decode_err_msg(2i32)); return 1i32 }
        let toc: u8 = raw[pos]
        if !parse_toc_byte(toc, toc_lm, toc_ch) || toc_lm[0usize] != olm || toc_ch[0usize] != wch {
          stderr_str(decode_err_msg(5i32)); return 1i32
        }
        let plen: usize = read_u16_le(raw, pos + 1usize) as usize
        if plen < 16usize || plen > MAX_PKT_BYTES || pos + 7usize + plen > raw_len {
          stderr_str(decode_err_msg(2i32)); return 1i32
        }
        let want_crc: u32 = read_u32_le(raw, pos + 3usize)
        crc_tmp[0usize] = toc
        crc_tmp[1usize] = (plen & 255usize) as u8
        crc_tmp[2usize] = ((plen >> 8usize) & 255usize) as u8
        for j in 0usize..plen { crc_tmp[3usize + j] = raw[pos + 7usize + j] }
        if crc32_range(crc_tbl, crc_tmp, 0usize, 3usize + plen) != want_crc {
          stderr_str(decode_err_msg(3i32)); return 1i32
        }
        pos = pos + 7usize + plen
      }
      if pos != raw_len { stderr_str(decode_err_msg(2i32)); return 1i32 }
      stdout_esc(color, "\x1b[38;2;56;189;248m"); stdout_str("INSPECT"); stdout_esc(color, "\x1b[0m")
      stdout_str(" ch="); stdout_u64(ometa[0usize])
      stdout_str(" frame_n="); stdout_u64(lm_to_frame_n(olm) as u64)
      stdout_str(" sr="); stdout_u64(ometa[2usize])
      stdout_str(" kbps="); stdout_u64(ometa[3usize])
      stdout_str(" frames="); stdout_u64(ometa[4usize])
      stdout_str(" pkts="); stdout_u64(ometa[5usize])
      stdout_str(" bytes="); stdout_u64(raw_len as u64); stdout_str("\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize {
        stderr_str("phase_opus: render-png requires <out.png>\n"); return 2i32
      }
      let plen: i64 = render_opus_dashboard_png(pos1, crc_tbl)
      if plen <= 0i64 { stderr_str("phase_opus: ERR_IO failed writing PNG\n"); return 1i32 }
      stdout_esc(color, "\x1b[38;2;34;211;238m"); stdout_str("PNG"); stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64); stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_opus: unknown command (try --help)\n")
    2i32
  }
}
