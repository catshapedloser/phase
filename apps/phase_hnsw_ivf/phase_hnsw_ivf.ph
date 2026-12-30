// phase_hnsw_ivf.ph - Pure-Phase Zero-Unsafe HNSW + IVF-PQ Vector Database
//
// Features:
//   - HNSW hierarchical navigable small-world graph (Malkov & Yashunin 2018):
//     multi-layer skip graph, greedy upper-layer descent, ef_construction and
//     ef_search binary min/max heaps, Algorithm 4 heuristic neighbor pruning,
//     exact L2 and Cosine distance metrics.
//   - IVF-PQ (Jegou et al. 2011):
//     coarse k-means centroids + residual M=8 sub-vector Product Quantization
//     codebooks (K=16, 32.0x compression from 64D f32 to 8 B) + Asymmetric
//     Distance Computation (ADC) lookup table + optional exact rerank.
//   - Verifiable .phv binary snapshot sealed with slicing-by-4 Castagnoli
//     CRC-32C (0x82F63B78), strict fail-closed validation (rc=1, stdout=0 B).
//   - Parallel multi-query batch search via `par for`.
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum dashboard PNG renderer.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_CRC32C: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_TRAILING_GARBAGE: i32 = -5i32
const ERR_BAD_DIM: i32 = -6i32
const ERR_NONFINITE: i32 = -7i32
const ERR_BAD_PARAM: i32 = -8i32
const ERR_BAD_ARG: i32 = -9i32

// Magic "PHV1" in little-endian: 'P'=0x50, 'H'=0x48, 'V'=0x56, '1'=0x31
const MAGIC_PHV1: u32 = 0x31564850u32
const FORMAT_VER: u32 = 1u32
const PHV_HDR_BYTES: usize = 64usize

const METRIC_L2: u32 = 0u32
const METRIC_COSINE: u32 = 1u32

const MAX_LEVELS: usize = 6usize
const MAX_N_VECS: usize = 16384usize
const MAX_DIM: usize = 256usize
const MAX_PQ_M: usize = 32usize
const MAX_PQ_K: usize = 256usize
const MAX_NLIST: usize = 256usize
const MAX_HNSW_M: usize = 32usize
const MAX_EF: usize = 256usize
const MAX_K: usize = 64usize
const BENCH_CHUNKS: usize = 120usize

const MODE_HNSW: u32 = 0u32
const MODE_IVFPQ: u32 = 1u32
const MODE_EXACT: u32 = 2u32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const F32_INF_SENTINEL: f32 = 1.0e30f32

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_CRC32C", "ERR_TRUNCATED",
    "ERR_TRAILING_GARBAGE", "ERR_BAD_DIM", "ERR_NONFINITE", "ERR_BAD_PARAM",
    "ERR_BAD_ARG"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 9i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, PRNG, FNV-1a, CRC-32C & POSIX File I/O
// ============================================================================

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = wrapping_add(x0, 0x9E3779B97F4A7C15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xBF58476D1CE4E5B9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94D049BB133111EBu64)
  z ^ (z >> 31u64)
}

fn u64_to_unit_f32(r: u64) -> f32 {
  let u: u32 = ((r >> 40u64) & 16777215u64) as u32
  ((u as f32) * (1.0f32 / 8388608.0f32)) - 1.0f32
}

fn u64_to_u01_f64(r: u64) -> f64 {
  let u: u64 = r >> 11u64
  ((u as f64) + 0.5f64) * (1.0f64 / 9007199254740992.0f64)
}

fn f32_is_finite(x: f32) -> bool {
  let bits: u32 = bitcast_f32_u32(x)
  (bits & 0x7F800000u32) != 0x7F800000u32
}

fn copy_slice(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len {
    dst[i] = src[i]
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let d: &mut [u8] = &mut dst[doff..(doff + len)]
  let s: &[u8] = &src[soff..(soff + len)]
  if d.len() >= len && s.len() >= len {
    copy_slice(d, s, len)
  }
}

fn wr_u32_le(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = (v & 255u32) as u8
  b[o + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn rd_u32_le(b: &[u8], o: usize) -> u32 {
  if o > b.len || 4usize > b.len - o { return 0u32 }
  (b[o] as u32) | ((b[o + 1usize] as u32) << 8u32) |
  ((b[o + 2usize] as u32) << 16u32) | ((b[o + 3usize] as u32) << 24u32)
}

fn wr_u64_le(b: &mut [u8], o: usize, v: u64) -> () {
  wr_u32_le(b, o, (v & 0xFFFFFFFFu64) as u32)
  wr_u32_le(b, o + 4usize, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
}

fn rd_u64_le(b: &[u8], o: usize) -> u64 {
  (rd_u32_le(b, o) as u64) | ((rd_u32_le(b, o + 4usize) as u64) << 32u64)
}

fn wr_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o > b.len || 4usize > b.len - o { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[o + 3usize] = (v & 255u32) as u8
}

fn crc32c_init_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 0x82F63B78u32
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
  for t in 1usize..4usize {
    let base: usize = t * 256usize
    let prev: usize = (t - 1usize) * 256usize
    for i in 0usize..256usize {
      let c: u32 = tbl[prev + i]
      tbl[base + i] = (c >> 8u32) ^ tbl[(c & 255u32) as usize]
    }
  }
}

fn crc32c_slice(tbl: &[u32], buf: &[u8], len: usize) -> u32
  requires tbl.len() >= 1024usize && buf.len() >= len
{
  let mut crc: u32 = 0xFFFFFFFFu32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u32 = (buf[i] as u32) | ((buf[i + 1usize] as u32) << 8u32) |
                 ((buf[i + 2usize] as u32) << 16u32) | ((buf[i + 3usize] as u32) << 24u32)
    let x: u32 = crc ^ w
    crc = tbl[768usize + ((x & 255u32) as usize)] ^
          tbl[512usize + (((x >> 8u32) & 255u32) as usize)] ^
          tbl[256usize + (((x >> 16u32) & 255u32) as usize)] ^
          tbl[((x >> 24u32) & 255u32) as usize]
    i = i + 4usize
  }
  while i < len {
    crc = (crc >> 8u32) ^ tbl[((crc ^ (buf[i] as u32)) & 255u32) as usize]
    i = i + 1usize
  }
  crc ^ 0xFFFFFFFFu32
}

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 0xEDB88320u32
      } else {
        c = c >> 1u32
      }
    }
  }
  c ^ 0xFFFFFFFFu32
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos >= buf.len { return pos }
  if v == 0u64 {
    buf[pos] = 48u8
    return pos + 1usize
  }
  region _r {
    let mut tmp = alloc<u8>(24usize) in _r
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    while n > 0usize && p < buf.len {
      n = n - 1usize
      buf[p] = tmp[n]
      p = p + 1usize
    }
    p
  }
}

fn append_fixed4(buf: &mut [u8], pos: usize, val: f64) -> usize {
  let mut p: usize = pos
  let mut v: f64 = val
  if v < 0.0f64 {
    p = append_str(buf, p, "-")
    v = 0.0f64 - v
  }
  let scaled: u64 = (v * 10000.0f64 + 0.5f64) as u64
  let whole: u64 = scaled / 10000u64
  let frac: u64 = scaled % 10000u64
  p = append_u64_dec(buf, p, whole)
  p = append_str(buf, p, ".")
  if frac < 1000u64 { p = append_str(buf, p, "0") }
  if frac < 100u64 { p = append_str(buf, p, "0") }
  if frac < 10u64 { p = append_str(buf, p, "0") }
  append_u64_dec(buf, p, frac)
}

fn append_fixed1(buf: &mut [u8], pos: usize, val: f64) -> usize {
  let mut p: usize = pos
  let mut v: f64 = val
  if v < 0.0f64 {
    p = append_str(buf, p, "-")
    v = 0.0f64 - v
  }
  let scaled: u64 = (v * 10.0f64 + 0.5f64) as u64
  p = append_u64_dec(buf, p, scaled / 10u64)
  p = append_str(buf, p, ".")
  append_u64_dec(buf, p, scaled % 10u64)
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize && p < buf.len {
    let sh: u64 = (60usize - i * 4usize) as u64
    buf[p] = hex_nibble(((v >> sh) & 15u64) as u8)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn parse_f32_token(buf: &[u8], start: usize, end: usize, out: &mut [f32]) -> i32 {
  if start >= end || end > buf.len() || out.len() < 1usize { return ERR_BAD_ARG }
  let mut i: usize = start
  let mut neg: bool = false
  let ch0: u8 = if i < buf.len() { buf[i] } else { return ERR_BAD_ARG }
  if ch0 == 45u8 { neg = true; i = i + 1usize }
  else if ch0 == 43u8 { i = i + 1usize }
  if i >= end { return ERR_BAD_ARG }
  // Reject NaN / Inf explicitly (fail-closed)
  let c0: u8 = if i < buf.len() { buf[i] } else { return ERR_BAD_ARG }
  if c0 == 110u8 || c0 == 78u8 || c0 == 105u8 || c0 == 73u8 {
    return ERR_NONFINITE
  }
  let mut int_part: f64 = 0.0f64
  let mut has_digit: bool = false
  while i < end {
    let ch: u8 = if i < buf.len() { buf[i] } else { break }
    if ch < 48u8 || ch > 57u8 { break }
    int_part = int_part * 10.0f64 + ((ch - 48u8) as f64)
    has_digit = true
    i = i + 1usize
  }
  let mut frac_part: f64 = 0.0f64
  let mut frac_scale: f64 = 1.0f64
  let ch_dot: u8 = if i < end && i < buf.len() { buf[i] } else { 0u8 }
  if ch_dot == 46u8 {
    i = i + 1usize
    while i < end {
      let ch: u8 = if i < buf.len() { buf[i] } else { break }
      if ch < 48u8 || ch > 57u8 { break }
      frac_scale = frac_scale * 0.1f64
      frac_part = frac_part + ((ch - 48u8) as f64) * frac_scale
      has_digit = true
      i = i + 1usize
    }
  }
  if !has_digit { return ERR_BAD_ARG }
  let mut val: f64 = int_part + frac_part
  let ch_e: u8 = if i < end && i < buf.len() { buf[i] } else { 0u8 }
  if ch_e == 101u8 || ch_e == 69u8 {
    i = i + 1usize
    let mut eneg: bool = false
    let ch_es: u8 = if i < end && i < buf.len() { buf[i] } else { return ERR_BAD_ARG }
    if ch_es == 45u8 { eneg = true; i = i + 1usize }
    else if ch_es == 43u8 { i = i + 1usize }
    let ch_ed: u8 = if i < end && i < buf.len() { buf[i] } else { return ERR_BAD_ARG }
    if ch_ed < 48u8 || ch_ed > 57u8 { return ERR_BAD_ARG }
    let mut exp: i32 = 0i32
    while i < end {
      let ch: u8 = if i < buf.len() { buf[i] } else { break }
      if ch < 48u8 || ch > 57u8 { break }
      if exp < 1000i32 { exp = exp * 10i32 + ((ch - 48u8) as i32) }
      i = i + 1usize
    }
    if exp > 38i32 && !eneg { return ERR_NONFINITE }
    let mut k: i32 = 0i32
    while k < exp && k < 50i32 {
      if eneg { val = val * 0.1f64 } else { val = val * 10.0f64 }
      k = k + 1i32
    }
  }
  if i != end { return ERR_BAD_ARG }
  if neg { val = 0.0f64 - val }
  let f: f32 = val as f32
  if !f32_is_finite(f) { return ERR_NONFINITE }
  out[0usize] = f
  OK
}

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn emit_ansi_line(no_color: bool, esc_body: str, line: &[u8], len: usize) -> () {
  region _r {
    let mut ob = alloc<u8>(len + 64usize) in _r
    let mut p: usize = 0usize
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, esc_body)
    }
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    ob[p] = 10u8; p = p + 1usize
    let _ = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _ = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > 1000usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let fsz: i64 = lseek_fd(fd, 0i64, seek_end())
  if fsz < 0i64 || (fsz as usize) > max_len || (fsz as usize) > out.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    emit_err_msg(ERR_IO, "seek failed")
    return -1i64
  }
  if fsz == 0i64 {
    let _ = close_fd(fd)
    return 0i64
  }
  let mut total: usize = 0usize
  let need: usize = fsz as usize
  while total < need && need <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[total..need], need - total)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return -1i64
    }
    total = total + (n as usize)
  }
  let _ = close_fd(fd)
  total as i64
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> bool {
  if plen == 0usize || plen > 1000usize || plen > path.len() || dlen > data.len() { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut written: usize = 0usize
  while written < dlen && dlen <= data.len() {
    let n: i64 = write_fd_range(fd, &data[written..dlen], dlen - written)
    if n <= 0i64 {
      let _ = close_fd(fd)
      return false
    }
    written = written + (n as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. Vector Distance Kernels (Exact L2 & Cosine) & Deterministic Generator
// ============================================================================

fn dist_l2_sq_8(a: &[f32], a_off: usize, b: &[f32], b_off: usize) -> f32
  requires a.len() >= a_off + 8usize && b.len() >= b_off + 8usize
{
  let sa = &a[a_off..(a_off + 8usize)]
  let sb = &b[b_off..(b_off + 8usize)]
  if sa.len() >= 8usize && sb.len() >= 8usize {
    let d0: f32 = sa[0usize] - sb[0usize]
    let d1: f32 = sa[1usize] - sb[1usize]
    let d2: f32 = sa[2usize] - sb[2usize]
    let d3: f32 = sa[3usize] - sb[3usize]
    let d4: f32 = sa[4usize] - sb[4usize]
    let d5: f32 = sa[5usize] - sb[5usize]
    let d6: f32 = sa[6usize] - sb[6usize]
    let d7: f32 = sa[7usize] - sb[7usize]
    return ((d0 * d0 + d4 * d4) + (d1 * d1 + d5 * d5)) + ((d2 * d2 + d6 * d6) + (d3 * d3 + d7 * d7))
  }
  0.0f32
}

fn dist_l2_sq_64(a: &[f32], a_off: usize, b: &[f32], b_off: usize) -> f32
  requires a.len() >= a_off + 64usize && b.len() >= b_off + 64usize
{
  let sa = &a[a_off..(a_off + 64usize)]
  let sb = &b[b_off..(b_off + 64usize)]
  if sa.len() >= 64usize && sb.len() >= 64usize {
    let mut a0: f32 = 0.0f32
    let mut a1: f32 = 0.0f32
    let mut a2: f32 = 0.0f32
    let mut a3: f32 = 0.0f32
    for k in 0usize..16usize {
      let i0: usize = (k << 2usize) & 60usize
      let d0: f32 = sa[i0] - sb[i0]
      let d1: f32 = sa[i0 + 1usize] - sb[i0 + 1usize]
      let d2: f32 = sa[i0 + 2usize] - sb[i0 + 2usize]
      let d3: f32 = sa[i0 + 3usize] - sb[i0 + 3usize]
      a0 = a0 + d0 * d0
      a1 = a1 + d1 * d1
      a2 = a2 + d2 * d2
      a3 = a3 + d3 * d3
    }
    return (a0 + a1) + (a2 + a3)
  }
  0.0f32
}

fn dist_l2_sq(a: &[f32], a_off: usize, b: &[f32], b_off: usize, dim: usize) -> f32
  requires a.len() >= a_off + dim && b.len() >= b_off + dim
{
  if dim == 64usize {
    if a.len() >= a_off + 64usize && b.len() >= b_off + 64usize {
      return dist_l2_sq_64(a, a_off, b, b_off)
    }
    return 0.0f32
  }
  if dim == 8usize {
    if a.len() >= a_off + 8usize && b.len() >= b_off + 8usize {
      return dist_l2_sq_8(a, a_off, b, b_off)
    }
    return 0.0f32
  }
  let mut acc: f32 = 0.0f32
  for d in 0usize..dim {
    let diff: f32 = a[a_off + d] - b[b_off + d]
    acc = acc + diff * diff
  }
  acc
}

fn dist_cosine(a: &[f32], a_off: usize, b: &[f32], b_off: usize, dim: usize) -> f32
  requires a.len() >= a_off + dim && b.len() >= b_off + dim
{
  let mut dot: f32 = 0.0f32
  let mut na: f32 = 0.0f32
  let mut nb: f32 = 0.0f32
  for d in 0usize..dim {
    let va: f32 = a[a_off + d]
    let vb: f32 = b[b_off + d]
    dot = dot + va * vb
    na = na + va * va
    nb = nb + vb * vb
  }
  let denom: f32 = sqrt(na * nb)
  if denom <= 1.0e-12f32 { return 1.0f32 }
  1.0f32 - (dot / denom)
}

fn vec_dist(metric: u32, a: &[f32], a_off: usize, b: &[f32], b_off: usize, dim: usize) -> f32
  requires a.len() >= a_off + dim && b.len() >= b_off + dim
{
  if metric == METRIC_COSINE {
    dist_cosine(a, a_off, b, b_off, dim)
  } else {
    dist_l2_sq(a, a_off, b, b_off, dim)
  }
}

fn generate_dataset(n: usize, dim: usize, n_clusters: usize, seed: u64, out: &mut [f32]) -> ()
  requires out.len() >= n * dim && n_clusters >= 1usize
{
  region gr {
    let mut centers = alloc<f32>(n_clusters * dim) in gr
    for c in 0usize..n_clusters {
      let mut norm2: f32 = 0.0f32
      for d in 0usize..dim {
        let r: u64 = splitmix64(seed + ((c as u64) * 1009u64) + (d as u64) * 17u64)
        let v: f32 = u64_to_unit_f32(r)
        centers[c * dim + d] = v
        norm2 = norm2 + v * v
      }
      let inv: f32 = 1.0f32 / sqrt(norm2 + 1.0e-12f32)
      for d in 0usize..dim {
        centers[c * dim + d] = centers[c * dim + d] * inv
      }
    }
    for i in 0usize..n {
      let c: usize = (splitmix64(seed + 777777u64 + (i as u64)) % (n_clusters as u64)) as usize
      let base: usize = i * dim
      let cbase: usize = c * dim
      let mut norm2: f32 = 0.0f32
      for d in 0usize..dim {
        let r: u64 = splitmix64(seed + 1000003u64 + ((i as u64) * 257u64) + (d as u64))
        let noise: f32 = u64_to_unit_f32(r) * 0.22f32
        let v: f32 = centers[cbase + d] + noise
        out[base + d] = v
        norm2 = norm2 + v * v
      }
      let inv: f32 = 1.0f32 / sqrt(norm2 + 1.0e-12f32)
      for d in 0usize..dim {
        out[base + d] = out[base + d] * inv
      }
    }
  }
}

fn generate_query_vec(q_idx: u64, dim: usize, n_clusters: usize, seed: u64, out: &mut [f32], off: usize) -> ()
  requires out.len() >= off + dim && n_clusters >= 1usize
{
  let c: usize = (splitmix64(seed + 999983u64 + q_idx) % (n_clusters as u64)) as usize
  let mut norm2: f32 = 0.0f32
  for d in 0usize..dim {
    let rc: u64 = splitmix64(seed + ((c as u64) * 1009u64) + (d as u64) * 17u64)
    let cv: f32 = u64_to_unit_f32(rc)
    let rq: u64 = splitmix64(seed + 5555555u64 + q_idx * 313u64 + (d as u64))
    let v: f32 = cv + u64_to_unit_f32(rq) * 0.26f32
    out[off + d] = v
    norm2 = norm2 + v * v
  }
  let inv: f32 = 1.0f32 / sqrt(norm2 + 1.0e-12f32)
  for d in 0usize..dim {
    out[off + d] = out[off + d] * inv
  }
}

// ============================================================================
// 4. Exact Brute-Force Top-K & Recall@K Measurement
// ============================================================================

fn exact_search_one(vecs: &[f32], n: usize, dim: usize, metric: u32,
                    q: &[f32], q_off: usize, k: usize,
                    out_ids: &mut [u32], out_dists: &mut [f32], out_off: usize) -> usize
  requires vecs.len() >= n * dim && q.len() >= q_off + dim &&
           out_ids.len() >= out_off + k && out_dists.len() >= out_off + k
{
  let mut cnt: usize = 0usize
  for i in 0usize..n {
    let ioff: usize = i * dim
    let d: f32 = if vecs.len() >= ioff + dim {
      vec_dist(metric, q, q_off, vecs, ioff, dim)
    } else { break }
    let id: u32 = i as u32
    if cnt < k {
      let mut pos: usize = cnt
      while pos > 0usize {
        let pm: usize = out_off + pos - 1usize
        let cur: usize = out_off + pos
        if pm < out_dists.len() && pm < out_ids.len() && cur < out_dists.len() && cur < out_ids.len() {
          let pd: f32 = out_dists[pm]
          let pi: u32 = out_ids[pm]
          if d < pd || (d == pd && id < pi) {
            out_dists[cur] = pd
            out_ids[cur] = pi
            pos = pos - 1usize
          } else {
            break
          }
        } else {
          break
        }
      }
      let dst: usize = out_off + pos
      if dst < out_dists.len() && dst < out_ids.len() {
        out_dists[dst] = d
        out_ids[dst] = id
      }
      cnt = cnt + 1usize
    } else {
      if k == 0usize { continue }
      let last: usize = out_off + k - 1usize
      if last < out_dists.len() && last < out_ids.len() {
        let wd: f32 = out_dists[last]
        let wi: u32 = out_ids[last]
        if d < wd || (d == wd && id < wi) {
          let mut pos: usize = k - 1usize
          while pos > 0usize {
            let pm: usize = out_off + pos - 1usize
            let cur: usize = out_off + pos
            if pm < out_dists.len() && pm < out_ids.len() && cur < out_dists.len() && cur < out_ids.len() {
              let pd: f32 = out_dists[pm]
              let pi: u32 = out_ids[pm]
              if d < pd || (d == pd && id < pi) {
                out_dists[cur] = pd
                out_ids[cur] = pi
                pos = pos - 1usize
              } else {
                break
              }
            } else {
              break
            }
          }
          let dst: usize = out_off + pos
          if dst < out_dists.len() && dst < out_ids.len() {
            out_dists[dst] = d
            out_ids[dst] = id
          }
        }
      }
    }
  }
  cnt
}

fn recall_at_k(gt_ids: &[u32], gt_off: usize, pred_ids: &[u32], pred_off: usize, k: usize) -> usize
  requires gt_ids.len() >= gt_off + k && pred_ids.len() >= pred_off + k
{
  let mut hits: usize = 0usize
  for i in 0usize..k {
    let g: u32 = gt_ids[gt_off + i]
    for j in 0usize..k {
      if pred_ids[pred_off + j] == g {
        hits = hits + 1usize
        break
      }
    }
  }
  hits
}

// ============================================================================
// 5. HNSW Multi-Layer Graph (Heaps, Search Layer, Heuristic Pruning, Build)
// ============================================================================

fn pair_lt(d1: f32, id1: u32, d2: f32, id2: u32) -> bool {
  d1 < d2 || (d1 == d2 && id1 < id2)
}

fn pair_gt(d1: f32, id1: u32, d2: f32, id2: u32) -> bool {
  d1 > d2 || (d1 == d2 && id1 > id2)
}

fn min_heap_push(hd: &mut [f32], hi: &mut [u32], len: usize, cap: usize, d: f32, id: u32) -> usize
  requires hd.len() >= cap && hi.len() >= cap
{
  if len >= cap { return len }
  let mut idx: usize = len
  while idx > 0usize {
    let p: usize = (idx - 1usize) >> 1usize
    if p >= hd.len() || p >= hi.len() || idx >= hd.len() || idx >= hi.len() { break }
    let pd: f32 = hd[p]
    let pi: u32 = hi[p]
    if pair_lt(d, id, pd, pi) {
      hd[idx] = pd
      hi[idx] = pi
      idx = p
    } else {
      break
    }
  }
  if idx < hd.len() && idx < hi.len() {
    hd[idx] = d
    hi[idx] = id
  }
  len + 1usize
}

fn min_heap_pop_inplace(hd: &mut [f32], hi: &mut [u32], len: usize) -> usize
  requires hd.len() >= len && hi.len() >= len && len >= 1usize
{
  let nlen: usize = len - 1usize
  if nlen == 0usize { return 0usize }
  if nlen >= hd.len() || nlen >= hi.len() { return 0usize }
  let ld: f32 = hd[nlen]
  let li: u32 = hi[nlen]
  let mut idx: usize = 0usize
  while true {
    let l: usize = (idx << 1usize) + 1usize
    if l >= nlen || l >= hd.len() || l >= hi.len() || idx >= hd.len() || idx >= hi.len() { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    let mut bd: f32 = hd[l]
    let mut bi: u32 = hi[l]
    if r < nlen && r < hd.len() && r < hi.len() {
      let rd: f32 = hd[r]
      let ri: u32 = hi[r]
      if pair_lt(rd, ri, bd, bi) {
        best = r; bd = rd; bi = ri
      }
    }
    if pair_lt(bd, bi, ld, li) {
      hd[idx] = bd
      hi[idx] = bi
      idx = best
    } else {
      break
    }
  }
  if idx < hd.len() && idx < hi.len() {
    hd[idx] = ld
    hi[idx] = li
  }
  nlen
}

fn max_heap_push(hd: &mut [f32], hi: &mut [u32], len: usize, cap: usize, d: f32, id: u32) -> usize
  requires hd.len() >= cap && hi.len() >= cap
{
  if len >= cap { return len }
  let mut idx: usize = len
  while idx > 0usize {
    let p: usize = (idx - 1usize) >> 1usize
    if p >= hd.len() || p >= hi.len() || idx >= hd.len() || idx >= hi.len() { break }
    let pd: f32 = hd[p]
    let pi: u32 = hi[p]
    if pair_gt(d, id, pd, pi) {
      hd[idx] = pd
      hi[idx] = pi
      idx = p
    } else {
      break
    }
  }
  if idx < hd.len() && idx < hi.len() {
    hd[idx] = d
    hi[idx] = id
  }
  len + 1usize
}

fn max_heap_replace_top(hd: &mut [f32], hi: &mut [u32], len: usize, d: f32, id: u32) -> ()
  requires hd.len() >= len && hi.len() >= len && len >= 1usize
{
  let mut idx: usize = 0usize
  while true {
    let l: usize = (idx << 1usize) + 1usize
    if l >= len || l >= hd.len() || l >= hi.len() || idx >= hd.len() || idx >= hi.len() { break }
    let r: usize = l + 1usize
    let mut best: usize = l
    let mut bd: f32 = hd[l]
    let mut bi: u32 = hi[l]
    if r < len && r < hd.len() && r < hi.len() {
      let rd: f32 = hd[r]
      let ri: u32 = hi[r]
      if pair_gt(rd, ri, bd, bi) {
        best = r; bd = rd; bi = ri
      }
    }
    if pair_gt(bd, bi, d, id) {
      hd[idx] = bd
      hi[idx] = bi
      idx = best
    } else {
      break
    }
  }
  if idx < hd.len() && idx < hi.len() {
    hd[idx] = d
    hi[idx] = id
  }
}

fn sort_pairs_asc(d: &mut [f32], id: &mut [u32], len: usize) -> ()
  requires d.len() >= len && id.len() >= len
{
  for i in 1usize..len {
    if i >= d.len() || i >= id.len() { break }
    let kd: f32 = d[i]
    let ki: u32 = id[i]
    let mut j: usize = i
    while j > 0usize {
      let jm: usize = j - 1usize
      if jm >= d.len() || jm >= id.len() || j >= d.len() || j >= id.len() { break }
      let pd: f32 = d[jm]
      let pi: u32 = id[jm]
      if pair_lt(kd, ki, pd, pi) {
        d[j] = pd
        id[j] = pi
        j = jm
      } else {
        break
      }
    }
    if j < d.len() && j < id.len() {
      d[j] = kd
      id[j] = ki
    }
  }
}

fn hnsw_assign_level(node_id: usize, hnsw_m: usize, seed: u64) -> usize {
  let r: u64 = splitmix64(seed + 0x517CC1B727220A95u64 + wrapping_mul(node_id as u64, 2654435761u64))
  let u: f64 = u64_to_u01_f64(r)
  let inv_ln_m: f64 = 1.0f64 / log(hnsw_m as f64)
  let mut lv: i32 = ((0.0f64 - log(u)) * inv_ln_m) as i32
  if lv < 0i32 { lv = 0i32 }
  if lv >= (MAX_LEVELS as i32) { lv = (MAX_LEVELS as i32) - 1i32 }
  lv as usize
}

fn hnsw_greedy_layer(vecs: &[f32], dim: usize, metric: u32,
                     q: &[f32], q_off: usize,
                     ep0: u32, ep_dist0: f32, level: usize, hnsw_m: usize,
                     up_cnt: &[u8], up_nbrs: &[u32],
                     out_d: &mut [f32]) -> u32
  requires level >= 1usize && level < MAX_LEVELS && out_d.len() >= 1usize
{
  if q.len() < q_off + dim { out_d[0usize] = ep_dist0; return ep0 }
  let mut cur: u32 = ep0
  let mut cur_d: f32 = ep_dist0
  let stride_u: usize = MAX_LEVELS - 1usize
  let lv_slot: usize = level - 1usize
  let mut changed: bool = true
  while changed {
    changed = false
    let c_idx: usize = (cur as usize) * stride_u + lv_slot
    let deg: usize = up_cnt[c_idx] as usize
    let n_base: usize = c_idx * hnsw_m
    for j in 0usize..deg {
      let nb: u32 = up_nbrs[n_base + j]
      let nboff: usize = (nb as usize) * dim
      let nd: f32 = if vecs.len() >= nboff + dim {
        vec_dist(metric, q, q_off, vecs, nboff, dim)
      } else { continue }
      if pair_lt(nd, nb, cur_d, cur) {
        cur = nb
        cur_d = nd
        changed = true
      }
    }
  }
  out_d[0usize] = cur_d
  cur
}

fn hnsw_search_layer(vecs: &[f32], n: usize, dim: usize, metric: u32,
                     q: &[f32], q_off: usize,
                     ep: u32, ep_dist: f32, level: usize, ef: usize,
                     hnsw_m: usize, hnsw_m0: usize,
                     l0_cnt: &[u8], l0_nbrs: &[u32],
                     up_cnt: &[u8], up_nbrs: &[u32],
                     vis_stamp: &mut [u32], cur_stamp: u32,
                     cand_d: &mut [f32], cand_i: &mut [u32], cand_cap: usize,
                     res_d: &mut [f32], res_i: &mut [u32]) -> usize
  requires vecs.len() >= n * dim && q.len() >= q_off + dim &&
           vis_stamp.len() >= n && cand_d.len() >= cand_cap && cand_i.len() >= cand_cap &&
           res_d.len() >= ef && res_i.len() >= ef && ef >= 1usize
{
  let mut c_len: usize = 0usize
  let mut r_len: usize = 0usize
  let epu: usize = ep as usize
  if epu < vis_stamp.len() { vis_stamp[epu] = cur_stamp } else { return 0usize }
  c_len = min_heap_push(cand_d, cand_i, c_len, cand_cap, ep_dist, ep)
  r_len = max_heap_push(res_d, res_i, r_len, ef, ep_dist, ep)

  let stride_u: usize = MAX_LEVELS - 1usize
  while c_len > 0usize {
    if cand_d.len() < 1usize || cand_i.len() < 1usize { break }
    if cand_d.len() < c_len { break }
    if cand_i.len() < c_len { break }
    let cd: f32 = cand_d[0usize]
    let ci: u32 = cand_i[0usize]
    c_len = if c_len >= 1usize && cand_d.len() >= c_len && cand_i.len() >= c_len {
      min_heap_pop_inplace(cand_d, cand_i, c_len)
    } else { break }
    if r_len >= ef && pair_gt(cd, ci, res_d[0usize], res_i[0usize]) {
      break
    }
    if level == 0usize {
      let ciu: usize = ci as usize
      let deg: usize = if ciu < l0_cnt.len() { l0_cnt[ciu] as usize } else { continue }
      let base: usize = ciu * hnsw_m0
      if metric == METRIC_L2 {
        for j in 0usize..deg {
          let ni: usize = base + j
          let nb: u32 = if ni < l0_nbrs.len() { l0_nbrs[ni] } else { break }
          let nbu: usize = nb as usize
          if nbu >= n { continue }
          let vs: u32 = if nbu < vis_stamp.len() { vis_stamp[nbu] } else { continue }
          if vs == cur_stamp { continue }
          if nbu < vis_stamp.len() { vis_stamp[nbu] = cur_stamp }
          let nboff: usize = nbu * dim
          let nd: f32 = if vecs.len() >= nboff + dim {
            dist_l2_sq(q, q_off, vecs, nboff, dim)
          } else { continue }
          if r_len < ef || pair_lt(nd, nb, res_d[0usize], res_i[0usize]) {
            c_len = min_heap_push(cand_d, cand_i, c_len, cand_cap, nd, nb)
            if r_len < ef {
              r_len = max_heap_push(res_d, res_i, r_len, ef, nd, nb)
            } else {
              if res_d.len() >= r_len && res_i.len() >= r_len {
                max_heap_replace_top(res_d, res_i, r_len, nd, nb)
              }
            }
          }
        }
      } else {
        for j in 0usize..deg {
          let ni: usize = base + j
          let nb: u32 = if ni < l0_nbrs.len() { l0_nbrs[ni] } else { break }
          let nbu: usize = nb as usize
          let vs: u32 = if nbu < vis_stamp.len() { vis_stamp[nbu] } else { continue }
          if vs == cur_stamp { continue }
          if nbu < vis_stamp.len() { vis_stamp[nbu] = cur_stamp }
          let nboff: usize = nbu * dim
          let nd: f32 = if vecs.len() >= nboff + dim {
            dist_cosine(q, q_off, vecs, nboff, dim)
          } else { continue }
          if r_len < ef || pair_lt(nd, nb, res_d[0usize], res_i[0usize]) {
            c_len = min_heap_push(cand_d, cand_i, c_len, cand_cap, nd, nb)
            if r_len < ef {
              r_len = max_heap_push(res_d, res_i, r_len, ef, nd, nb)
            } else {
              if res_d.len() >= r_len && res_i.len() >= r_len {
                max_heap_replace_top(res_d, res_i, r_len, nd, nb)
              }
            }
          }
        }
      }
    } else {
      let c_idx: usize = (ci as usize) * stride_u + (level - 1usize)
      let deg: usize = if c_idx < up_cnt.len() { up_cnt[c_idx] as usize } else { continue }
      let base: usize = c_idx * hnsw_m
      for j in 0usize..deg {
        let ni: usize = base + j
        let nb: u32 = if ni < up_nbrs.len() { up_nbrs[ni] } else { break }
        let nbu: usize = nb as usize
        let vs: u32 = if nbu < vis_stamp.len() { vis_stamp[nbu] } else { continue }
        if vs == cur_stamp { continue }
        if nbu < vis_stamp.len() { vis_stamp[nbu] = cur_stamp }
        let nboff: usize = nbu * dim
        let nd: f32 = if vecs.len() >= nboff + dim {
          vec_dist(metric, q, q_off, vecs, nboff, dim)
        } else { continue }
        if r_len < ef || pair_lt(nd, nb, res_d[0usize], res_i[0usize]) {
          c_len = min_heap_push(cand_d, cand_i, c_len, cand_cap, nd, nb)
          if r_len < ef {
            r_len = max_heap_push(res_d, res_i, r_len, ef, nd, nb)
          } else {
            if res_d.len() >= r_len && res_i.len() >= r_len {
              max_heap_replace_top(res_d, res_i, r_len, nd, nb)
            }
          }
        }
      }
    }
  }
  r_len
}

// Malkov & Yashunin Algorithm 4: SELECT-NEIGHBORS-HEURISTIC (keepPruned=true)
fn select_neighbors_heuristic(vecs: &[f32], dim: usize, metric: u32,
                              c_d: &mut [f32], c_i: &mut [u32], c_len: usize,
                              max_conn: usize,
                              sel_i: &mut [u32],
                              pruned_i: &mut [u32]) -> usize
  requires c_d.len() >= c_len && c_i.len() >= c_len &&
           sel_i.len() >= max_conn && pruned_i.len() >= c_len
{
  sort_pairs_asc(c_d, c_i, c_len)
  let mut s_len: usize = 0usize
  let mut p_len: usize = 0usize
  for i in 0usize..c_len {
    if s_len >= max_conn { break }
    let e_id: u32 = c_i[i]
    let e_d: f32 = c_d[i]
    let mut good: bool = true
    for j in 0usize..s_len {
      let r_id: u32 = sel_i[j]
      let e_off: usize = (e_id as usize) * dim
      let r_off: usize = (r_id as usize) * dim
      let dr: f32 = if vecs.len() >= e_off + dim && vecs.len() >= r_off + dim {
        vec_dist(metric, vecs, e_off, vecs, r_off, dim)
      } else { continue }
      if dr < e_d {
        good = false
        break
      }
    }
    if good {
      sel_i[s_len] = e_id
      s_len = s_len + 1usize
    } else {
      pruned_i[p_len] = e_id
      p_len = p_len + 1usize
    }
  }
  let mut pi: usize = 0usize
  while s_len < max_conn && pi < p_len {
    sel_i[s_len] = pruned_i[pi]
    s_len = s_len + 1usize
    pi = pi + 1usize
  }
  s_len
}

fn hnsw_build(vecs: &[f32], n: usize, dim: usize, metric: u32,
              hnsw_m: usize, hnsw_m0: usize, ef_c: usize, seed: u64,
              levels: &mut [u8],
              l0_cnt: &mut [u8], l0_nbrs: &mut [u32],
              up_cnt: &mut [u8], up_nbrs: &mut [u32],
              meta_out: &mut [u32]) -> ()
  requires vecs.len() >= n * dim && levels.len() >= n &&
           l0_cnt.len() >= n && l0_nbrs.len() >= n * hnsw_m0 &&
           up_cnt.len() >= n * (MAX_LEVELS - 1usize) &&
           up_nbrs.len() >= n * (MAX_LEVELS - 1usize) * hnsw_m &&
           meta_out.len() >= 2usize
{
  if ef_c < 1usize { meta_out[0usize] = 0u32; meta_out[1usize] = 0u32; return }
  let stride_u: usize = MAX_LEVELS - 1usize
  for i in 0usize..n {
    l0_cnt[i] = 0u8
    levels[i] = hnsw_assign_level(i, hnsw_m, seed) as u8
    for l in 0usize..stride_u {
      let ui: usize = i * stride_u + l
      if ui < up_cnt.len() { up_cnt[ui] = 0u8 }
    }
  }
  if n == 0usize {
    meta_out[0usize] = 0u32
    meta_out[1usize] = 0u32
    return
  }

  let mut ep: u32 = 0u32
  let mut max_lv: usize = if levels.len() >= 1usize { levels[0usize] as usize } else { 0usize }

  region br {
    let mut vis_stamp = alloc<u32>(n) in br
    for i in 0usize..n { vis_stamp[i] = 0u32 }
    let mut stamp: u32 = 1u32
    let cand_cap: usize = if ef_c * 8usize > 512usize { ef_c * 8usize } else { 512usize }
    let mut cand_d = alloc<f32>(cand_cap) in br
    let mut cand_i = alloc<u32>(cand_cap) in br
    let mut res_d = alloc<f32>(ef_c) in br
    let mut res_i = alloc<u32>(ef_c) in br
    let mut sel_i = alloc<u32>(hnsw_m0 + 2usize) in br
    let mut pruned_i = alloc<u32>(ef_c + hnsw_m0 + 2usize) in br
    let mut nb_d = alloc<f32>(hnsw_m0 + 2usize) in br
    let mut nb_i = alloc<u32>(hnsw_m0 + 2usize) in br
    let mut gd_out = alloc<f32>(1usize) in br

    for i in 1usize..n {
      let lv: usize = levels[i] as usize
      let q_off: usize = i * dim
      let mut cur_ep: u32 = ep
      let cep_off: usize = (cur_ep as usize) * dim
      if vecs.len() < q_off + dim { continue }
      if vecs.len() < cep_off + dim { continue }
      let mut cur_d: f32 = if vecs.len() >= q_off + dim && vecs.len() >= cep_off + dim {
        vec_dist(metric, vecs, q_off, vecs, cep_off, dim)
      } else { continue }

      if max_lv > lv {
        let mut l: usize = max_lv
        while l > lv {
          if l >= 1usize && l < MAX_LEVELS {
            cur_ep = hnsw_greedy_layer(vecs, dim, metric, vecs, q_off, cur_ep, cur_d, l, hnsw_m, up_cnt, up_nbrs, gd_out)
            cur_d = gd_out[0usize]
          }
          l = l - 1usize
        }
      }

      let top_l: usize = if lv < max_lv { lv } else { max_lv }
      let mut l_iter: usize = top_l + 1usize
      while l_iter > 0usize {
        l_iter = l_iter - 1usize
        let l: usize = l_iter
        stamp = stamp + 1u32
        let r_len: usize = if vecs.len() >= q_off + dim {
          hnsw_search_layer(
            vecs, n, dim, metric, vecs, q_off, cur_ep, cur_d, l, ef_c,
            hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
            vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i
          )
        } else { 0usize }
        let m_lim: usize = if l == 0usize { hnsw_m0 } else { hnsw_m }
        let s_len: usize = if res_d.len() >= r_len && res_i.len() >= r_len && sel_i.len() >= m_lim && pruned_i.len() >= r_len {
          select_neighbors_heuristic(
            vecs, dim, metric, res_d, res_i, r_len, m_lim, sel_i, pruned_i
          )
        } else { 0usize }
        if r_len > 0usize {
          cur_ep = res_i[0usize]
          cur_d = res_d[0usize]
        }

        // Write forward edges for node i at level l
        if l == 0usize {
          l0_cnt[i] = s_len as u8
          let base_i: usize = i * hnsw_m0
          for j in 0usize..s_len {
            let bij: usize = base_i + j
            if j < sel_i.len() && bij < l0_nbrs.len() { l0_nbrs[bij] = sel_i[j] }
          }
        } else {
          let c_idx: usize = i * stride_u + (l - 1usize)
          if c_idx < up_cnt.len() { up_cnt[c_idx] = s_len as u8 }
          let base_i: usize = c_idx * hnsw_m
          for j in 0usize..s_len {
            let bij: usize = base_i + j
            if j < sel_i.len() && bij < up_nbrs.len() { up_nbrs[bij] = sel_i[j] }
          }
        }

        // Write reciprocal edges + shrink if neighbor exceeds m_lim
        for j in 0usize..s_len {
          let nb: usize = if j < sel_i.len() { sel_i[j] as usize } else { break }
          if l == 0usize {
            let deg: usize = if nb < l0_cnt.len() { l0_cnt[nb] as usize } else { continue }
            let base_nb: usize = nb * hnsw_m0
            let mut exists: bool = false
            for t in 0usize..deg {
              let idx_t: usize = base_nb + t
              if idx_t < l0_nbrs.len() {
                if l0_nbrs[idx_t] == (i as u32) { exists = true; break }
              } else { break }
            }
            if !exists {
              if deg < hnsw_m0 {
                let bd: usize = base_nb + deg
                if bd < l0_nbrs.len() && nb < l0_cnt.len() {
                  l0_nbrs[bd] = i as u32
                  l0_cnt[nb] = (deg + 1usize) as u8
                }
              } else {
                let nb_off: usize = nb * dim
                for t in 0usize..deg {
                  let idx_t: usize = base_nb + t
                  if idx_t < l0_nbrs.len() && t < nb_i.len() && t < nb_d.len() {
                    let x: u32 = l0_nbrs[idx_t]
                    nb_i[t] = x
                    let x_off: usize = (x as usize) * dim
                    nb_d[t] = if vecs.len() >= nb_off + dim && vecs.len() >= x_off + dim {
                      vec_dist(metric, vecs, nb_off, vecs, x_off, dim)
                    } else { 0.0f32 }
                  } else { break }
                }
                if deg < nb_i.len() && deg < nb_d.len() {
                  nb_i[deg] = i as u32
                  nb_d[deg] = if vecs.len() >= nb_off + dim && vecs.len() >= q_off + dim {
                    vec_dist(metric, vecs, nb_off, vecs, q_off, dim)
                  } else { 0.0f32 }
                }
                let dp1: usize = deg + 1usize
                let out_sl: &mut [u32] = &mut l0_nbrs[base_nb..(base_nb + hnsw_m0)]
                let new_deg: usize = if nb_d.len() >= dp1 && nb_i.len() >= dp1 && out_sl.len() >= hnsw_m0 && pruned_i.len() >= dp1 {
                  select_neighbors_heuristic(
                    vecs, dim, metric, nb_d, nb_i, dp1, hnsw_m0,
                    out_sl, pruned_i
                  )
                } else { 0usize }
                if nb < l0_cnt.len() { l0_cnt[nb] = new_deg as u8 }
              }
            }
          } else {
            let c_nb: usize = nb * stride_u + (l - 1usize)
            let deg: usize = if c_nb < up_cnt.len() { up_cnt[c_nb] as usize } else { continue }
            let base_nb: usize = c_nb * hnsw_m
            let mut exists: bool = false
            for t in 0usize..deg {
              let idx_t: usize = base_nb + t
              if idx_t < up_nbrs.len() {
                if up_nbrs[idx_t] == (i as u32) { exists = true; break }
              } else { break }
            }
            if !exists {
              if deg < hnsw_m {
                let bd: usize = base_nb + deg
                if bd < up_nbrs.len() && c_nb < up_cnt.len() {
                  up_nbrs[bd] = i as u32
                  up_cnt[c_nb] = (deg + 1usize) as u8
                }
              } else {
                let nb_off: usize = nb * dim
                for t in 0usize..deg {
                  let idx_t: usize = base_nb + t
                  if idx_t < up_nbrs.len() && t < nb_i.len() && t < nb_d.len() {
                    let x: u32 = up_nbrs[idx_t]
                    nb_i[t] = x
                    let x_off: usize = (x as usize) * dim
                    nb_d[t] = if vecs.len() >= nb_off + dim && vecs.len() >= x_off + dim {
                      vec_dist(metric, vecs, nb_off, vecs, x_off, dim)
                    } else { 0.0f32 }
                  } else { break }
                }
                if deg < nb_i.len() && deg < nb_d.len() {
                  nb_i[deg] = i as u32
                  nb_d[deg] = if vecs.len() >= nb_off + dim && vecs.len() >= q_off + dim {
                    vec_dist(metric, vecs, nb_off, vecs, q_off, dim)
                  } else { 0.0f32 }
                }
                let dp1: usize = deg + 1usize
                let out_sl: &mut [u32] = &mut up_nbrs[base_nb..(base_nb + hnsw_m)]
                let new_deg: usize = if nb_d.len() >= dp1 && nb_i.len() >= dp1 && out_sl.len() >= hnsw_m && pruned_i.len() >= dp1 {
                  select_neighbors_heuristic(
                    vecs, dim, metric, nb_d, nb_i, dp1, hnsw_m,
                    out_sl, pruned_i
                  )
                } else { 0usize }
                if c_nb < up_cnt.len() { up_cnt[c_nb] = new_deg as u8 }
              }
            }
          }
        }
      }

      if lv > max_lv {
        max_lv = lv
        ep = i as u32
      }
    }
  }
  meta_out[0usize] = ep
  meta_out[1usize] = max_lv as u32
}

fn hnsw_search_one(vecs: &[f32], n: usize, dim: usize, metric: u32,
                   q: &[f32], q_off: usize, k: usize, ef: usize,
                   ep: u32, max_lv: usize, hnsw_m: usize, hnsw_m0: usize,
                   l0_cnt: &[u8], l0_nbrs: &[u32],
                   up_cnt: &[u8], up_nbrs: &[u32],
                   vis_stamp: &mut [u32], cur_stamp: u32,
                   cand_d: &mut [f32], cand_i: &mut [u32], cand_cap: usize,
                   res_d: &mut [f32], res_i: &mut [u32],
                   out_ids: &mut [u32], out_dists: &mut [f32], out_off: usize) -> usize
  requires vecs.len() >= n * dim && q.len() >= q_off + dim &&
           vis_stamp.len() >= n && cand_d.len() >= cand_cap && cand_i.len() >= cand_cap &&
           res_d.len() >= ef && res_i.len() >= ef &&
           out_ids.len() >= out_off + k && out_dists.len() >= out_off + k
{
  let mut cur_ep: u32 = ep
  let cep_off: usize = (cur_ep as usize) * dim
  if vecs.len() < cep_off + dim { return 0usize }
  let mut cur_d: f32 = vec_dist(metric, q, q_off, vecs, cep_off, dim)
  if max_lv > 0usize {
    let mut l: usize = max_lv
    while l > 0usize {
      if l >= 1usize && l < MAX_LEVELS && res_d.len() >= 1usize {
        cur_ep = hnsw_greedy_layer(vecs, dim, metric, q, q_off, cur_ep, cur_d, l, hnsw_m, up_cnt, up_nbrs, res_d)
        cur_d = res_d[0usize]
      }
      l = l - 1usize
    }
  }
  let eff: usize = if ef >= k { ef } else { k }
  if res_d.len() < eff || res_i.len() < eff || eff < 1usize { return 0usize }
  let r_len: usize = hnsw_search_layer(
    vecs, n, dim, metric, q, q_off, cur_ep, cur_d, 0usize, eff,
    hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
    vis_stamp, cur_stamp, cand_d, cand_i, cand_cap, res_d, res_i
  )
  if res_d.len() >= r_len && res_i.len() >= r_len {
    sort_pairs_asc(res_d, res_i, r_len)
  }
  let out_n: usize = if r_len < k { r_len } else { k }
  for j in 0usize..out_n {
    out_ids[out_off + j] = res_i[j]
    out_dists[out_off + j] = res_d[j]
  }
  out_n
}

// ============================================================================
// 6. IVF-PQ (Coarse K-Means + Residual M-Subvector PQ + ADC Lookup Search)
// ============================================================================

fn ivfpq_build(vecs: &[f32], n: usize, dim: usize,
               nlist: usize, pq_m: usize, pq_k: usize, seed: u64,
               coarse: &mut [f32],
               codebooks: &mut [f32],
               ivf_offsets: &mut [u32],
               ivf_ids: &mut [u32],
               ivf_codes: &mut [u8]) -> ()
  requires vecs.len() >= n * dim && coarse.len() >= nlist * dim &&
           codebooks.len() >= pq_m * pq_k * (dim / pq_m) &&
           ivf_offsets.len() >= nlist + 1usize &&
           ivf_ids.len() >= n && ivf_codes.len() >= n * pq_m &&
           nlist >= 1usize && pq_m >= 1usize && pq_k >= 2usize && dim >= pq_m
{
  let sub_dim: usize = dim / pq_m
  region ir {
    // 1. Deterministic coarse centroid initialization (spaced stride from seed)
    for c in 0usize..nlist {
      let src: usize = (splitmix64(seed + 424242u64 + (c as u64)) % (n as u64)) as usize
      let cb: usize = c * dim
      let sb: usize = src * dim
      for d in 0usize..dim {
        let cd: usize = cb + d
        let sd: usize = sb + d
        if cd < coarse.len() && sd < vecs.len() {
          coarse[cd] = vecs[sd]
        }
      }
    }

    let mut assign = alloc<u32>(n) in ir
    let mut counts = alloc<u32>(nlist) in ir
    let mut sums = alloc<f32>(nlist * dim) in ir

    // 2. Coarse Lloyd k-means (8 iterations)
    for _it in 0usize..8usize {
      for c in 0usize..nlist { counts[c] = 0u32 }
      for x in 0usize..(nlist * dim) { sums[x] = 0.0f32 }
      for i in 0usize..n {
        let ioff: usize = i * dim
        let mut best_c: usize = 0usize
        let mut best_d: f32 = if vecs.len() >= ioff + dim && coarse.len() >= 0usize + dim {
          dist_l2_sq(vecs, ioff, coarse, 0usize, dim)
        } else { continue }
        for c in 1usize..nlist {
          let coff: usize = c * dim
          if vecs.len() >= ioff + dim && coarse.len() >= coff + dim {
            let d: f32 = dist_l2_sq(vecs, ioff, coarse, coff, dim)
            if d < best_d { best_d = d; best_c = c }
          }
        }
        assign[i] = best_c as u32
        if best_c < counts.len() { counts[best_c] = counts[best_c] + 1u32 } else { continue }
        let sb: usize = best_c * dim
        let vb: usize = ioff
        for d in 0usize..dim {
          let sbd: usize = sb + d
          let vbd: usize = vb + d
          if sbd < sums.len() && vbd < vecs.len() {
            sums[sbd] = sums[sbd] + vecs[vbd]
          }
        }
      }
      for c in 0usize..nlist {
        if counts[c] > 0u32 {
          let inv: f32 = 1.0f32 / (counts[c] as f32)
          let cb: usize = c * dim
          for d in 0usize..dim {
            let cbd: usize = cb + d
            if cbd < coarse.len() && cbd < sums.len() {
              coarse[cbd] = sums[cbd] * inv
            }
          }
        }
      }
    }

    // Final coarse assignment & residual computation
    let mut residuals = alloc<f32>(n * dim) in ir
    for c in 0usize..nlist { counts[c] = 0u32 }
    for i in 0usize..n {
      let ioff: usize = i * dim
      let mut best_c: usize = 0usize
      let mut best_d: f32 = if vecs.len() >= ioff + dim && coarse.len() >= 0usize + dim {
        dist_l2_sq(vecs, ioff, coarse, 0usize, dim)
      } else { continue }
      for c in 1usize..nlist {
        let coff: usize = c * dim
        if vecs.len() >= ioff + dim && coarse.len() >= coff + dim {
          let d: f32 = dist_l2_sq(vecs, ioff, coarse, coff, dim)
          if d < best_d { best_d = d; best_c = c }
        }
      }
      assign[i] = best_c as u32
      if best_c < counts.len() { counts[best_c] = counts[best_c] + 1u32 } else { continue }
      let vb: usize = i * dim
      let cb: usize = best_c * dim
      for d in 0usize..dim {
        let vbd: usize = vb + d
        let cbd: usize = cb + d
        if vbd < residuals.len() && vbd < vecs.len() && cbd < coarse.len() {
          residuals[vbd] = vecs[vbd] - coarse[cbd]
        }
      }
    }

    // 3. Train M sub-vector PQ codebooks on residuals (6 Lloyd iterations each)
    let mut sub_counts = alloc<u32>(pq_k) in ir
    let mut sub_sums = alloc<f32>(pq_k * sub_dim) in ir
    let mut sub_assign = alloc<u8>(n) in ir
    let mut raw_codes = alloc<u8>(n * pq_m) in ir

    for m in 0usize..pq_m {
      let cb_m: usize = m * pq_k * sub_dim
      let d_off: usize = m * sub_dim
      for k in 0usize..pq_k {
        let src: usize = (splitmix64(seed + 888888u64 + ((m as u64) * 997u64) + (k as u64)) % (n as u64)) as usize
        let kb: usize = cb_m + k * sub_dim
        let rsb: usize = src * dim + d_off
        for sd in 0usize..sub_dim {
          let kbd: usize = kb + sd
          let rsd: usize = rsb + sd
          if kbd < codebooks.len() && rsd < residuals.len() {
            codebooks[kbd] = residuals[rsd]
          }
        }
      }
      for _it in 0usize..6usize {
        for k in 0usize..pq_k { sub_counts[k] = 0u32 }
        for x in 0usize..(pq_k * sub_dim) { sub_sums[x] = 0.0f32 }
        for i in 0usize..n {
          let rb: usize = i * dim + d_off
          let mut best_k: usize = 0usize
          let mut best_d: f32 = if residuals.len() >= rb + sub_dim && codebooks.len() >= cb_m + sub_dim {
            dist_l2_sq(residuals, rb, codebooks, cb_m, sub_dim)
          } else { continue }
          for k in 1usize..pq_k {
            let ck: usize = cb_m + k * sub_dim
            if residuals.len() >= rb + sub_dim && codebooks.len() >= ck + sub_dim {
              let d: f32 = dist_l2_sq(residuals, rb, codebooks, ck, sub_dim)
              if d < best_d { best_d = d; best_k = k }
            }
          }
          sub_assign[i] = best_k as u8
          if best_k < sub_counts.len() { sub_counts[best_k] = sub_counts[best_k] + 1u32 } else { continue }
          let sb: usize = best_k * sub_dim
          for sd in 0usize..sub_dim {
            let sbd: usize = sb + sd
            let rbd: usize = rb + sd
            if sbd < sub_sums.len() && rbd < residuals.len() {
              sub_sums[sbd] = sub_sums[sbd] + residuals[rbd]
            }
          }
        }
        for k in 0usize..pq_k {
          if sub_counts[k] > 0u32 {
            let inv: f32 = 1.0f32 / (sub_counts[k] as f32)
            let kb: usize = cb_m + k * sub_dim
            let sb: usize = k * sub_dim
            for sd in 0usize..sub_dim {
              let kbd: usize = kb + sd
              let sbd: usize = sb + sd
              if kbd < codebooks.len() && sbd < sub_sums.len() {
                codebooks[kbd] = sub_sums[sbd] * inv
              }
            }
          }
        }
      }
      // Final PQ code assignment for subspace m
      for i in 0usize..n {
        let rb: usize = i * dim + d_off
        let mut best_k: usize = 0usize
        let mut best_d: f32 = if residuals.len() >= rb + sub_dim && codebooks.len() >= cb_m + sub_dim {
          dist_l2_sq(residuals, rb, codebooks, cb_m, sub_dim)
        } else { continue }
        for k in 1usize..pq_k {
          let ck: usize = cb_m + k * sub_dim
          if residuals.len() >= rb + sub_dim && codebooks.len() >= ck + sub_dim {
            let d: f32 = dist_l2_sq(residuals, rb, codebooks, ck, sub_dim)
            if d < best_d { best_d = d; best_k = k }
          }
        }
        let rci: usize = i * pq_m + m
        if rci < raw_codes.len() { raw_codes[rci] = best_k as u8 }
      }
    }

    // 4. Pack inverted lists contiguously by coarse cell (cache-hot ADC scan)
    ivf_offsets[0usize] = 0u32
    for c in 0usize..nlist {
      let c1: usize = c + 1usize
      if c < ivf_offsets.len() && c1 < ivf_offsets.len() && c < counts.len() {
        ivf_offsets[c1] = ivf_offsets[c] + counts[c]
      }
    }
    let mut cursor = alloc<u32>(nlist) in ir
    for c in 0usize..nlist {
      if c < cursor.len() && c < ivf_offsets.len() { cursor[c] = ivf_offsets[c] }
    }
    for i in 0usize..n {
      let c: usize = assign[i] as usize
      let slot: usize = if c < cursor.len() { cursor[c] as usize } else { continue }
      if c < cursor.len() { cursor[c] = (slot + 1usize) as u32 }
      if slot < ivf_ids.len() { ivf_ids[slot] = i as u32 }
      let dst_b: usize = slot * pq_m
      let src_b: usize = i * pq_m
      for m in 0usize..pq_m {
        let dbm: usize = dst_b + m
        let sbm: usize = src_b + m
        if dbm < ivf_codes.len() && sbm < raw_codes.len() {
          ivf_codes[dbm] = raw_codes[sbm]
        }
      }
    }
  }
}

fn ivfpq_adc_scan_list(ivf_ids: &[u32], ivf_codes: &[u8],
                       start: usize, end: usize, pq_m: usize, pq_k: usize,
                       lut: &[f32], k_keep: usize,
                       top_d: &mut [f32], top_i: &mut [u32], cnt0: usize) -> usize
  requires ivf_ids.len() >= end && ivf_codes.len() >= end * pq_m &&
           lut.len() >= pq_m * pq_k && top_d.len() >= k_keep && top_i.len() >= k_keep && k_keep >= 1usize
{
  let mut cnt: usize = cnt0
  if pq_m == 8usize && pq_k == 16usize && lut.len() >= 128usize {
    for slot in start..end {
      let cb: usize = slot << 3usize
      if cb + 8usize <= ivf_codes.len() {
        let c0: usize = (ivf_codes[cb] as usize) & 15usize
        let c1: usize = (ivf_codes[cb + 1usize] as usize) & 15usize
        let c2: usize = (ivf_codes[cb + 2usize] as usize) & 15usize
        let c3: usize = (ivf_codes[cb + 3usize] as usize) & 15usize
        let c4: usize = (ivf_codes[cb + 4usize] as usize) & 15usize
        let c5: usize = (ivf_codes[cb + 5usize] as usize) & 15usize
        let c6: usize = (ivf_codes[cb + 6usize] as usize) & 15usize
        let c7: usize = (ivf_codes[cb + 7usize] as usize) & 15usize
        let acc: f32 = (((((((lut[c0] + lut[16usize + c1]) + lut[32usize + c2]) + lut[48usize + c3]) + lut[64usize + c4]) + lut[80usize + c5]) + lut[96usize + c6]) + lut[112usize + c7])
        let id: u32 = ivf_ids[slot]
        if cnt < k_keep {
          cnt = max_heap_push(top_d, top_i, cnt, k_keep, acc, id)
        } else if pair_lt(acc, id, top_d[0usize], top_i[0usize]) {
          if top_d.len() >= cnt && top_i.len() >= cnt && cnt >= 1usize {
            max_heap_replace_top(top_d, top_i, cnt, acc, id)
          }
        }
      }
    }
    return cnt
  }
  for slot in start..end {
    let cb: usize = slot * pq_m
    let mut acc: f32 = 0.0f32
    for m in 0usize..pq_m {
      let cidx: usize = cb + m
      if cidx >= ivf_codes.len() { break }
      let code: usize = ivf_codes[cidx] as usize
      let lidx: usize = m * pq_k + code
      if lidx >= lut.len() { break }
      acc = acc + lut[lidx]
    }
    let id: u32 = ivf_ids[slot]
    if cnt < k_keep {
      cnt = max_heap_push(top_d, top_i, cnt, k_keep, acc, id)
    } else if pair_lt(acc, id, top_d[0usize], top_i[0usize]) {
      if top_d.len() >= cnt && top_i.len() >= cnt && cnt >= 1usize {
        max_heap_replace_top(top_d, top_i, cnt, acc, id)
      }
    }
  }
  cnt
}

fn ivfpq_search_one(vecs: &[f32], dim: usize, metric: u32,
                    q: &[f32], q_off: usize, k: usize, nprobe: usize,
                    nlist: usize, pq_m: usize, pq_k: usize,
                    coarse: &[f32], codebooks: &[f32],
                    ivf_offsets: &[u32], ivf_ids: &[u32], ivf_codes: &[u8],
                    rerank_k: usize,
                    probe_d: &mut [f32], probe_i: &mut [u32],
                    q_res: &mut [f32], lut: &mut [f32],
                    top_d: &mut [f32], top_i: &mut [u32],
                    out_ids: &mut [u32], out_dists: &mut [f32], out_off: usize) -> usize
  requires q.len() >= q_off + dim && coarse.len() >= nlist * dim &&
           codebooks.len() >= pq_m * pq_k * (dim / pq_m) &&
           ivf_offsets.len() >= nlist + 1usize &&
           probe_d.len() >= nlist && probe_i.len() >= nlist &&
           q_res.len() >= dim && lut.len() >= pq_m * pq_k &&
           top_d.len() >= rerank_k && top_i.len() >= rerank_k &&
           out_ids.len() >= out_off + k && out_dists.len() >= out_off + k &&
           nlist >= 1usize && pq_m >= 1usize && pq_k >= 2usize && rerank_k >= k
{
  let sub_dim: usize = dim / pq_m
  let np: usize = if nprobe < nlist { nprobe } else { nlist }

  // 1. Score all coarse centroids and sort to find top nprobe cells
  for c in 0usize..nlist {
    let coff: usize = c * dim
    probe_d[c] = if coarse.len() >= coff + dim {
      dist_l2_sq(q, q_off, coarse, coff, dim)
    } else { break }
    probe_i[c] = c as u32
  }
  sort_pairs_asc(probe_d, probe_i, nlist)

  // 2. For each probed cell, build ADC LUT on query residual and scan PQ codes
  let mut cnt: usize = 0usize
  for p in 0usize..np {
    let c: usize = if p < probe_i.len() { probe_i[p] as usize } else { break }
    let c1: usize = c + 1usize
    let start: usize = if c < ivf_offsets.len() { ivf_offsets[c] as usize } else { continue }
    let end: usize = if c1 < ivf_offsets.len() { ivf_offsets[c1] as usize } else { continue }
    if start >= end { continue }

    let cb: usize = c * dim
    for d in 0usize..dim {
      let cbd: usize = cb + d
      let qod: usize = q_off + d
      if d < q_res.len() && qod < q.len() && cbd < coarse.len() {
        q_res[d] = q[qod] - coarse[cbd]
      }
    }
    for m in 0usize..pq_m {
      let d_off: usize = m * sub_dim
      let cb_m: usize = m * pq_k * sub_dim
      let lut_m: usize = m * pq_k
      for kv in 0usize..pq_k {
        let cb_k: usize = cb_m + kv * sub_dim
        let lk: usize = lut_m + kv
        if q_res.len() >= d_off + sub_dim && codebooks.len() >= cb_k + sub_dim && lk < lut.len() {
          lut[lk] = dist_l2_sq(q_res, d_off, codebooks, cb_k, sub_dim)
        }
      }
    }
    if ivf_ids.len() >= end && ivf_codes.len() >= end * pq_m && rerank_k >= 1usize {
      cnt = ivfpq_adc_scan_list(ivf_ids, ivf_codes, start, end, pq_m, pq_k, lut, rerank_k, top_d, top_i, cnt)
    }
  }

  // 3. Optional exact rerank of top rerank_k ADC candidates (or pure ADC if rerank_k == k)
  if rerank_k > k && cnt > 0usize {
    for j in 0usize..cnt {
      let id: u32 = if j < top_i.len() { top_i[j] } else { break }
      let id_off: usize = (id as usize) * dim
      if vecs.len() >= id_off + dim && j < top_d.len() {
        top_d[j] = vec_dist(metric, q, q_off, vecs, id_off, dim)
      }
    }
  }
  if top_d.len() >= cnt && top_i.len() >= cnt {
    sort_pairs_asc(top_d, top_i, cnt)
  }
  let out_n: usize = if cnt < k { cnt } else { k }
  for j in 0usize..out_n {
    let oj: usize = out_off + j
    if oj < out_ids.len() && oj < out_dists.len() && j < top_i.len() && j < top_d.len() {
      out_ids[oj] = top_i[j]
      out_dists[oj] = top_d[j]
    }
  }
  out_n
}

// ============================================================================
// 7. Verifiable .phv Binary Snapshot (Serialize & Strict Fail-Closed Load)
// ============================================================================

fn phv_calc_payload_bytes(n: usize, dim: usize, hnsw_m: usize, hnsw_m0: usize,
                          nlist: usize, pq_m: usize, pq_k: usize) -> usize {
  let sub_dim: usize = dim / pq_m
  let stride_u: usize = MAX_LEVELS - 1usize
  let b_vecs: usize = n * dim * 4usize
  let b_levels: usize = n
  let b_l0_cnt: usize = n
  let b_l0_nbrs: usize = n * hnsw_m0 * 4usize
  let b_up_cnt: usize = n * stride_u
  let b_up_nbrs: usize = n * stride_u * hnsw_m * 4usize
  let b_coarse: usize = nlist * dim * 4usize
  let b_codebooks: usize = pq_m * pq_k * sub_dim * 4usize
  let b_offsets: usize = (nlist + 1usize) * 4usize
  let b_ids: usize = n * 4usize
  let b_codes: usize = n * pq_m
  b_vecs + b_levels + b_l0_cnt + b_l0_nbrs + b_up_cnt + b_up_nbrs +
  b_coarse + b_codebooks + b_offsets + b_ids + b_codes
}

fn phv_serialize(crc_tbl: &[u32],
                 n: usize, dim: usize, metric: u32,
                 hnsw_m: usize, hnsw_m0: usize, ef_c: usize,
                 max_lv: usize, ep: u32,
                 nlist: usize, pq_m: usize, pq_k: usize,
                 vecs: &[f32], levels: &[u8],
                 l0_cnt: &[u8], l0_nbrs: &[u32],
                 up_cnt: &[u8], up_nbrs: &[u32],
                 coarse: &[f32], codebooks: &[f32],
                 ivf_offsets: &[u32], ivf_ids: &[u32], ivf_codes: &[u8],
                 out: &mut [u8]) -> usize
  requires crc_tbl.len() >= 1024usize
{
  let payload: usize = phv_calc_payload_bytes(n, dim, hnsw_m, hnsw_m0, nlist, pq_m, pq_k)
  let total: usize = PHV_HDR_BYTES + payload + 4usize
  if out.len < total { return 0usize }

  wr_u32_le(out, 0usize, MAGIC_PHV1)
  wr_u32_le(out, 4usize, FORMAT_VER)
  wr_u32_le(out, 8usize, n as u32)
  wr_u32_le(out, 12usize, dim as u32)
  wr_u32_le(out, 16usize, metric)
  wr_u32_le(out, 20usize, hnsw_m as u32)
  wr_u32_le(out, 24usize, hnsw_m0 as u32)
  wr_u32_le(out, 28usize, ef_c as u32)
  wr_u32_le(out, 32usize, max_lv as u32)
  wr_u32_le(out, 36usize, ep)
  wr_u32_le(out, 40usize, nlist as u32)
  wr_u32_le(out, 44usize, pq_m as u32)
  wr_u32_le(out, 48usize, pq_k as u32)
  wr_u32_le(out, 52usize, 0u32)
  wr_u64_le(out, 56usize, payload as u64)

  let mut p: usize = PHV_HDR_BYTES
  let n_vf: usize = n * dim
  for i in 0usize..n_vf { wr_u32_le(out, p, bitcast_f32_u32(vecs[i])); p = p + 4usize }
  copy_bytes(out, p, levels, 0usize, n); p = p + n
  copy_bytes(out, p, l0_cnt, 0usize, n); p = p + n
  let n_l0: usize = n * hnsw_m0
  for i in 0usize..n_l0 { wr_u32_le(out, p, l0_nbrs[i]); p = p + 4usize }
  let stride_u: usize = MAX_LEVELS - 1usize
  let n_uc: usize = n * stride_u
  copy_bytes(out, p, up_cnt, 0usize, n_uc); p = p + n_uc
  let n_un: usize = n_uc * hnsw_m
  for i in 0usize..n_un { wr_u32_le(out, p, up_nbrs[i]); p = p + 4usize }
  let n_cf: usize = nlist * dim
  for i in 0usize..n_cf { wr_u32_le(out, p, bitcast_f32_u32(coarse[i])); p = p + 4usize }
  let n_cbf: usize = pq_m * pq_k * (dim / pq_m)
  for i in 0usize..n_cbf { wr_u32_le(out, p, bitcast_f32_u32(codebooks[i])); p = p + 4usize }
  for i in 0usize..(nlist + 1usize) { wr_u32_le(out, p, ivf_offsets[i]); p = p + 4usize }
  for i in 0usize..n { wr_u32_le(out, p, ivf_ids[i]); p = p + 4usize }
  copy_bytes(out, p, ivf_codes, 0usize, n * pq_m); p = p + n * pq_m

  if out.len() < p { return 0usize }
  let crc: u32 = crc32c_slice(crc_tbl, out, p)
  wr_u32_le(out, p, crc)
  p + 4usize
}

fn phv_validate_header(crc_tbl: &[u32], buf: &[u8], flen: usize, hdr_out: &mut [u32]) -> i32
  requires crc_tbl.len() >= 1024usize && buf.len() >= flen && hdr_out.len() >= 12usize
{
  if flen < PHV_HDR_BYTES + 4usize { return ERR_TRUNCATED }
  let magic: u32 = rd_u32_le(buf, 0usize)
  let ver: u32 = rd_u32_le(buf, 4usize)
  if magic != MAGIC_PHV1 || ver != FORMAT_VER { return ERR_BAD_MAGIC }

  let n: u32 = rd_u32_le(buf, 8usize)
  let dim: u32 = rd_u32_le(buf, 12usize)
  let metric: u32 = rd_u32_le(buf, 16usize)
  let hnsw_m: u32 = rd_u32_le(buf, 20usize)
  let hnsw_m0: u32 = rd_u32_le(buf, 24usize)
  let ef_c: u32 = rd_u32_le(buf, 28usize)
  let max_lv: u32 = rd_u32_le(buf, 32usize)
  let ep: u32 = rd_u32_le(buf, 36usize)
  let nlist: u32 = rd_u32_le(buf, 40usize)
  let pq_m: u32 = rd_u32_le(buf, 44usize)
  let pq_k: u32 = rd_u32_le(buf, 48usize)
  let flags: u32 = rd_u32_le(buf, 52usize)
  let payload_hdr: u64 = rd_u64_le(buf, 56usize)

  if n == 0u32 || (n as usize) > MAX_N_VECS { return ERR_BAD_PARAM }
  if dim < 8u32 || (dim as usize) > MAX_DIM { return ERR_BAD_DIM }
  if pq_m == 0u32 || (pq_m as usize) > MAX_PQ_M || (dim % pq_m) != 0u32 { return ERR_BAD_DIM }
  if metric > METRIC_COSINE { return ERR_BAD_PARAM }
  if hnsw_m < 2u32 || (hnsw_m as usize) > MAX_HNSW_M || hnsw_m0 != hnsw_m * 2u32 { return ERR_BAD_PARAM }
  if ef_c == 0u32 || (ef_c as usize) > MAX_EF { return ERR_BAD_PARAM }
  if (max_lv as usize) >= MAX_LEVELS || ep >= n { return ERR_BAD_PARAM }
  if nlist == 0u32 || (nlist as usize) > MAX_NLIST { return ERR_BAD_PARAM }
  if pq_k < 2u32 || (pq_k as usize) > MAX_PQ_K || flags != 0u32 { return ERR_BAD_PARAM }

  let expected_payload: usize = phv_calc_payload_bytes(
    n as usize, dim as usize, hnsw_m as usize, hnsw_m0 as usize,
    nlist as usize, pq_m as usize, pq_k as usize
  )
  if payload_hdr != (expected_payload as u64) { return ERR_BAD_PARAM }
  let expected_total: usize = PHV_HDR_BYTES + expected_payload + 4usize
  if flen < expected_total { return ERR_TRUNCATED }
  if flen > expected_total { return ERR_TRAILING_GARBAGE }
  let body_len: usize = expected_total - 4usize
  if buf.len() < body_len { return ERR_TRUNCATED }

  let want_crc: u32 = rd_u32_le(buf, body_len)
  let got_crc: u32 = crc32c_slice(crc_tbl, buf, body_len)
  if want_crc != got_crc { return ERR_BAD_CRC32C }

  hdr_out[0usize] = n
  hdr_out[1usize] = dim
  hdr_out[2usize] = metric
  hdr_out[3usize] = hnsw_m
  hdr_out[4usize] = hnsw_m0
  hdr_out[5usize] = ef_c
  hdr_out[6usize] = max_lv
  hdr_out[7usize] = ep
  hdr_out[8usize] = nlist
  hdr_out[9usize] = pq_m
  hdr_out[10usize] = pq_k
  hdr_out[11usize] = got_crc
  OK
}

fn phv_load_payload(buf: &[u8], hdr: &[u32],
                    vecs: &mut [f32], levels: &mut [u8],
                    l0_cnt: &mut [u8], l0_nbrs: &mut [u32],
                    up_cnt: &mut [u8], up_nbrs: &mut [u32],
                    coarse: &mut [f32], codebooks: &mut [f32],
                    ivf_offsets: &mut [u32], ivf_ids: &mut [u32], ivf_codes: &mut [u8]) -> i32
  requires hdr.len() >= 12usize
{
  let n: usize = hdr[0usize] as usize
  let dim: usize = hdr[1usize] as usize
  let hnsw_m: usize = hdr[3usize] as usize
  let hnsw_m0: usize = hdr[4usize] as usize
  let nlist: usize = hdr[8usize] as usize
  let pq_m: usize = hdr[9usize] as usize
  let pq_k: usize = hdr[10usize] as usize
  let stride_u: usize = MAX_LEVELS - 1usize

  let mut p: usize = PHV_HDR_BYTES
  let n_vf: usize = n * dim
  let n_uc: usize = n * stride_u
  let n_cf: usize = nlist * dim
  let n_cbf: usize = pq_m * pq_k * (dim / pq_m)
  let n_codes: usize = n * pq_m
  if vecs.len() < n_vf || levels.len() < n || l0_cnt.len() < n || l0_nbrs.len() < n * hnsw_m0 ||
     up_cnt.len() < n_uc || up_nbrs.len() < n_uc * hnsw_m || coarse.len() < n_cf ||
     codebooks.len() < n_cbf || ivf_offsets.len() < nlist + 1usize ||
     ivf_ids.len() < n || ivf_codes.len() < n_codes {
    return ERR_BAD_PARAM
  }
  for i in 0usize..n_vf {
    let f: f32 = bitcast_u32_f32(rd_u32_le(buf, p))
    if !f32_is_finite(f) { return ERR_NONFINITE }
    vecs[i] = f
    p = p + 4usize
  }
  for i in 0usize..n {
    let pi: usize = p + i
    let lv: u8 = if pi < buf.len() { buf[pi] } else { return ERR_TRUNCATED }
    if (lv as usize) >= MAX_LEVELS { return ERR_BAD_PARAM }
    levels[i] = lv
  }
  p = p + n
  for i in 0usize..n {
    let pi: usize = p + i
    let deg: u8 = if pi < buf.len() { buf[pi] } else { return ERR_TRUNCATED }
    if (deg as usize) > hnsw_m0 { return ERR_BAD_PARAM }
    l0_cnt[i] = deg
  }
  p = p + n
  for i in 0usize..n {
    let deg: usize = l0_cnt[i] as usize
    let base: usize = i * hnsw_m0
    for j in 0usize..hnsw_m0 {
      let nb: u32 = rd_u32_le(buf, p)
      if j < deg && (nb as usize) >= n { return ERR_BAD_PARAM }
      let bj: usize = base + j
      if bj < l0_nbrs.len() { l0_nbrs[bj] = nb } else { return ERR_BAD_PARAM }
      p = p + 4usize
    }
  }
  for i in 0usize..n_uc {
    let pi: usize = p + i
    let deg: u8 = if pi < buf.len() { buf[pi] } else { return ERR_TRUNCATED }
    if (deg as usize) > hnsw_m { return ERR_BAD_PARAM }
    up_cnt[i] = deg
  }
  p = p + n_uc
  for i in 0usize..n_uc {
    let deg: usize = up_cnt[i] as usize
    let base: usize = i * hnsw_m
    for j in 0usize..hnsw_m {
      let nb: u32 = rd_u32_le(buf, p)
      if j < deg && (nb as usize) >= n { return ERR_BAD_PARAM }
      let bj: usize = base + j
      if bj < up_nbrs.len() { up_nbrs[bj] = nb } else { return ERR_BAD_PARAM }
      p = p + 4usize
    }
  }
  for i in 0usize..n_cf {
    let f: f32 = bitcast_u32_f32(rd_u32_le(buf, p))
    if !f32_is_finite(f) { return ERR_NONFINITE }
    coarse[i] = f
    p = p + 4usize
  }
  for i in 0usize..n_cbf {
    let f: f32 = bitcast_u32_f32(rd_u32_le(buf, p))
    if !f32_is_finite(f) { return ERR_NONFINITE }
    codebooks[i] = f
    p = p + 4usize
  }
  for i in 0usize..(nlist + 1usize) {
    let off: u32 = rd_u32_le(buf, p)
    if i == 0usize && off != 0u32 { return ERR_BAD_PARAM }
    if i > 0usize {
      let im: usize = i - 1usize
      if im < ivf_offsets.len() {
        if off < ivf_offsets[im] { return ERR_BAD_PARAM }
      } else { return ERR_BAD_PARAM }
    }
    if (off as usize) > n { return ERR_BAD_PARAM }
    ivf_offsets[i] = off
    p = p + 4usize
  }
  let last_off: u32 = if nlist < ivf_offsets.len() { ivf_offsets[nlist] } else { return ERR_BAD_PARAM }
  if (last_off as usize) != n { return ERR_BAD_PARAM }
  for i in 0usize..n {
    let id: u32 = rd_u32_le(buf, p)
    if (id as usize) >= n { return ERR_BAD_PARAM }
    ivf_ids[i] = id
    p = p + 4usize
  }
  for i in 0usize..n_codes {
    let pi: usize = p + i
    let code: u8 = if pi < buf.len() { buf[pi] } else { return ERR_TRUNCATED }
    if (code as usize) >= pq_k { return ERR_BAD_PARAM }
    ivf_codes[i] = code
  }
  OK
}

// ============================================================================
// 8. Parallel Multi-Query Batch Search (`par for`)
// ============================================================================

fn run_query_one_both(q_idx: usize,
                      vecs: &[f32], n: usize, dim: usize, metric: u32,
                      queries: &[f32], k: usize, ef: usize, nprobe: usize,
                      ep: u32, max_lv: usize, hnsw_m: usize, hnsw_m0: usize,
                      l0_cnt: &[u8], l0_nbrs: &[u32],
                      up_cnt: &[u8], up_nbrs: &[u32],
                      nlist: usize, pq_m: usize, pq_k: usize,
                      coarse: &[f32], codebooks: &[f32],
                      ivf_offsets: &[u32], ivf_ids: &[u32], ivf_codes: &[u8],
                      vis_stamp: &mut [u32], cur_stamp: u32,
                      cand_d: &mut [f32], cand_i: &mut [u32], cand_cap: usize,
                      res_d: &mut [f32], res_i: &mut [u32],
                      probe_d: &mut [f32], probe_i: &mut [u32],
                      q_res: &mut [f32], lut: &mut [f32],
                      top_d: &mut [f32], top_i: &mut [u32],
                      h_ids: &mut [u32], h_dists: &mut [f32],
                      p_ids: &mut [u32], p_dists: &mut [f32]) -> u64
  requires vecs.len() >= n * dim && queries.len() >= (q_idx + 1usize) * dim &&
           h_ids.len() >= k && h_dists.len() >= k && p_ids.len() >= k && p_dists.len() >= k
{
  let q_off: usize = q_idx * dim
  if queries.len() < q_off + dim || vis_stamp.len() < n || cand_d.len() < cand_cap || cand_i.len() < cand_cap ||
     res_d.len() < ef || res_i.len() < ef { return 0u64 }
  let hn: usize = hnsw_search_one(
    vecs, n, dim, metric, queries, q_off, k, ef, ep, max_lv, hnsw_m, hnsw_m0,
    l0_cnt, l0_nbrs, up_cnt, up_nbrs, vis_stamp, cur_stamp,
    cand_d, cand_i, cand_cap, res_d, res_i, h_ids, h_dists, 0usize
  )
  let rerank_k: usize = if k * 6usize > 64usize { k * 6usize } else { 64usize }
  if coarse.len() < nlist * dim { return 0u64 }
  if pq_m < 1usize { return 0u64 }
  if pq_k < 2usize { return 0u64 }
  if nlist < 1usize { return 0u64 }
  if rerank_k < k { return 0u64 }
  let cb_need: usize = (pq_m * pq_k) * (dim / pq_m)
  if codebooks.len() < cb_need { return 0u64 }
  if codebooks.len() < (pq_m * pq_k) * (dim / pq_m) { return 0u64 }
  if ivf_offsets.len() < nlist + 1usize { return 0u64 }
  if probe_d.len() < nlist { return 0u64 }
  if probe_i.len() < nlist { return 0u64 }
  if q_res.len() < dim { return 0u64 }
  if lut.len() < pq_m * pq_k { return 0u64 }
  if top_d.len() < rerank_k { return 0u64 }
  if top_i.len() < rerank_k { return 0u64 }
  let pn: usize = if codebooks.len() >= (pq_m * pq_k) * (dim / pq_m) {
    ivfpq_search_one(
      vecs, dim, metric, queries, q_off, k, nprobe, nlist, pq_m, pq_k,
      coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, rerank_k,
      probe_d, probe_i, q_res, lut, top_d, top_i, p_ids, p_dists, 0usize
    )
  } else { return 0u64 }
  let mut h: u64 = fnv1a_u64(FNV_OFFSET, q_idx as u64)
  for j in 0usize..hn { h = fnv1a_u64(h, h_ids[j] as u64) }
  for j in 0usize..pn { h = fnv1a_u64(h, p_ids[j] as u64) }
  h
}

#tile(120)
fn run_bench_par(n_queries: usize,
                 vecs: &[f32], n: usize, dim: usize, metric: u32,
                 queries: &[f32], k: usize, ef: usize, nprobe: usize,
                 ep: u32, max_lv: usize, hnsw_m: usize, hnsw_m0: usize,
                 l0_cnt: &[u8], l0_nbrs: &[u32],
                 up_cnt: &[u8], up_nbrs: &[u32],
                 nlist: usize, pq_m: usize, pq_k: usize,
                 coarse: &[f32], codebooks: &[f32],
                 ivf_offsets: &[u32], ivf_ids: &[u32], ivf_codes: &[u8],
                 ch_dig: &mut [u64]) -> ()
  requires ch_dig.len() >= BENCH_CHUNKS && vecs.len() >= n * dim && queries.len() >= n_queries * dim
{
  let n_chunks: usize = BENCH_CHUNKS
  let chunk_sz: usize = (n_queries + n_chunks - 1usize) / n_chunks
  let cand_cap: usize = if ef * 8usize > 512usize { ef * 8usize } else { 512usize }
  let rerank_k: usize = if k * 6usize > 64usize { k * 6usize } else { 64usize }
  par for ch in 0usize..n_chunks {
    let q0: usize = ch * chunk_sz
    let q1: usize = if q0 + chunk_sz < n_queries { q0 + chunk_sz } else { n_queries }
    let mut ch_h: u64 = FNV_OFFSET
    if q0 < q1 {
      region cr {
        let mut vis_stamp = alloc<u32>(n) in cr
        for i in 0usize..n { vis_stamp[i] = 0u32 }
        let mut stamp: u32 = 1u32
        let mut cand_d = alloc<f32>(cand_cap) in cr
        let mut cand_i = alloc<u32>(cand_cap) in cr
        let mut res_d = alloc<f32>(ef) in cr
        let mut res_i = alloc<u32>(ef) in cr
        let mut probe_d = alloc<f32>(nlist) in cr
        let mut probe_i = alloc<u32>(nlist) in cr
        let mut q_res = alloc<f32>(dim) in cr
        let mut lut = alloc<f32>(pq_m * pq_k) in cr
        let mut top_d = alloc<f32>(rerank_k) in cr
        let mut top_i = alloc<u32>(rerank_k) in cr
        let mut h_ids = alloc<u32>(k) in cr
        let mut h_dists = alloc<f32>(k) in cr
        let mut p_ids = alloc<u32>(k) in cr
        let mut p_dists = alloc<f32>(k) in cr
        for qi in q0..q1 {
          stamp = stamp + 1u32
          if queries.len() >= (qi + 1usize) * dim {
            let qh: u64 = run_query_one_both(
              qi, vecs, n, dim, metric, queries, k, ef, nprobe,
              ep, max_lv, hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
              nlist, pq_m, pq_k, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes,
              vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i,
              probe_d, probe_i, q_res, lut, top_d, top_i, h_ids, h_dists, p_ids, p_dists
            )
            ch_h = fnv1a_u64(ch_h, qh)
          }
        }
      }
    }
    ch_dig[ch] = ch_h
  }
}

// ============================================================================
// 9. 16-Case Selftest (Recall@10 vs Exact + .phv Parity + Fail-Closed)
// ============================================================================

fn run_selftest(out_metrics: &mut [f64], out_digest: &mut [u64]) -> i32
  requires out_metrics.len() >= 4usize && out_digest.len() >= 1usize
{
  let mut passed: i32 = 0i32
  let mut h: u64 = FNV_OFFSET

  region tr {
    let mut crc_tbl = alloc<u32>(1024usize) in tr
    crc32c_init_table(crc_tbl)

    // Case 1: Official Castagnoli CRC-32C check vector ("123456789" == 0xE3069283)
    let mut tv = alloc<u8>(9usize) in tr
    let _ = append_str(tv, 0usize, "123456789")
    let c_vec: u32 = crc32c_slice(crc_tbl, tv, 9usize)
    let i_vec: u32 = crc32_ieee_slice(tv, 9usize)
    if c_vec == 0xE3069283u32 && i_vec == 0xCBF43926u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, c_vec as u64)

    // Case 2: Exact L2 & Cosine distance + NaN/Inf detection
    let mut va = alloc<f32>(4usize) in tr
    let mut vb = alloc<f32>(4usize) in tr
    va[0usize] = 1.0f32; va[1usize] = 0.0f32; va[2usize] = 0.0f32; va[3usize] = 0.0f32
    vb[0usize] = 0.0f32; vb[1usize] = 1.0f32; vb[2usize] = 0.0f32; vb[3usize] = 0.0f32
    let dl2: f32 = dist_l2_sq(va, 0usize, vb, 0usize, 4usize)
    let dcos: f32 = dist_cosine(va, 0usize, vb, 0usize, 4usize)
    let nan_f: f32 = bitcast_u32_f32(0x7FC00000u32)
    let inf_f: f32 = bitcast_u32_f32(0x7F800000u32)
    if fabs(dl2 - 2.0f32) < 1.0e-5f32 && fabs(dcos - 1.0f32) < 1.0e-5f32 &&
       f32_is_finite(dl2) && !f32_is_finite(nan_f) && !f32_is_finite(inf_f) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 2u64)

    // Build shared N=512, D=64 dataset (16 clusters)
    let n: usize = 512usize
    let dim: usize = 64usize
    let k: usize = 10usize
    let n_q: usize = 32usize
    let hnsw_m: usize = 12usize
    let hnsw_m0: usize = 24usize
    let ef_c: usize = 48usize
    let ef_s: usize = 64usize
    let nlist: usize = 16usize
    let pq_m: usize = 8usize
    let pq_k: usize = 16usize
    let nprobe: usize = 6usize
    let seed: u64 = 20261226u64

    let mut vecs = alloc<f32>(n * dim) in tr
    generate_dataset(n, dim, 16usize, seed, vecs)
    let mut queries = alloc<f32>(n_q * dim) in tr
    for qi in 0usize..n_q {
      generate_query_vec(qi as u64, dim, 16usize, seed, queries, qi * dim)
    }

    let stride_u: usize = MAX_LEVELS - 1usize
    let mut levels = alloc<u8>(n) in tr
    let mut l0_cnt = alloc<u8>(n) in tr
    let mut l0_nbrs = alloc<u32>(n * hnsw_m0) in tr
    let mut up_cnt = alloc<u8>(n * stride_u) in tr
    let mut up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in tr
    let mut meta = alloc<u32>(2usize) in tr

    // Case 3: HNSW L2 Recall@10 vs brute-force exact
    if up_cnt.len() < n * (MAX_LEVELS - 1usize) { return 0i32 }
    if up_nbrs.len() < n * (MAX_LEVELS - 1usize) * hnsw_m { return 0i32 }
    hnsw_build(vecs, n, dim, METRIC_L2, hnsw_m, hnsw_m0, ef_c, seed,
               levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs, meta)
    let ep_l2: u32 = meta[0usize]
    let ml_l2: usize = meta[1usize] as usize

    let mut vis_stamp = alloc<u32>(n) in tr
    for i in 0usize..n { vis_stamp[i] = 0u32 }
    let mut stamp: u32 = 1u32
    let cand_cap: usize = 512usize
    let mut cand_d = alloc<f32>(cand_cap) in tr
    let mut cand_i = alloc<u32>(cand_cap) in tr
    let mut res_d = alloc<f32>(ef_s) in tr
    let mut res_i = alloc<u32>(ef_s) in tr
    let mut gt_ids = alloc<u32>(k) in tr
    let mut gt_dists = alloc<f32>(k) in tr
    let mut pr_ids = alloc<u32>(k) in tr
    let mut pr_dists = alloc<f32>(k) in tr

    let mut hits_l2: usize = 0usize
    let mut dig_hnsw_l2: u64 = FNV_OFFSET
    for qi in 0usize..n_q {
      let _ = exact_search_one(vecs, n, dim, METRIC_L2, queries, qi * dim, k, gt_ids, gt_dists, 0usize)
      stamp = stamp + 1u32
      let _ = hnsw_search_one(
        vecs, n, dim, METRIC_L2, queries, qi * dim, k, ef_s, ep_l2, ml_l2,
        hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
        vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i, pr_ids, pr_dists, 0usize
      )
      hits_l2 = hits_l2 + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
      for j in 0usize..k { dig_hnsw_l2 = fnv1a_u64(dig_hnsw_l2, pr_ids[j] as u64) }
    }
    let r10_l2: f64 = (hits_l2 as f64) / ((n_q * k) as f64)
    out_metrics[0usize] = r10_l2
    if r10_l2 >= 0.95f64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dig_hnsw_l2)

    // Case 4: HNSW Cosine Recall@10 vs brute-force exact
    let mut c_levels = alloc<u8>(n) in tr
    let mut c_l0_cnt = alloc<u8>(n) in tr
    let mut c_l0_nbrs = alloc<u32>(n * hnsw_m0) in tr
    let mut c_up_cnt = alloc<u8>(n * stride_u) in tr
    let mut c_up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in tr
    let mut c_meta = alloc<u32>(2usize) in tr
    if c_up_cnt.len() < n * (MAX_LEVELS - 1usize) { return 0i32 }
    if c_up_nbrs.len() < n * (MAX_LEVELS - 1usize) * hnsw_m { return 0i32 }
    hnsw_build(vecs, n, dim, METRIC_COSINE, hnsw_m, hnsw_m0, ef_c, seed + 1u64,
               c_levels, c_l0_cnt, c_l0_nbrs, c_up_cnt, c_up_nbrs, c_meta)
    let mut hits_cos: usize = 0usize
    let mut dig_hnsw_cos: u64 = FNV_OFFSET
    for qi in 0usize..n_q {
      let _ = exact_search_one(vecs, n, dim, METRIC_COSINE, queries, qi * dim, k, gt_ids, gt_dists, 0usize)
      stamp = stamp + 1u32
      let _ = hnsw_search_one(
        vecs, n, dim, METRIC_COSINE, queries, qi * dim, k, ef_s, c_meta[0usize], c_meta[1usize] as usize,
        hnsw_m, hnsw_m0, c_l0_cnt, c_l0_nbrs, c_up_cnt, c_up_nbrs,
        vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i, pr_ids, pr_dists, 0usize
      )
      hits_cos = hits_cos + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
      for j in 0usize..k { dig_hnsw_cos = fnv1a_u64(dig_hnsw_cos, pr_ids[j] as u64) }
    }
    let r10_cos: f64 = (hits_cos as f64) / ((n_q * k) as f64)
    out_metrics[1usize] = r10_cos
    if r10_cos >= 0.95f64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dig_hnsw_cos)

    // Case 5: IVF-PQ build (32.0x compression) + ADC Recall@10 vs brute-force exact
    let mut coarse = alloc<f32>(nlist * dim) in tr
    let mut codebooks = alloc<f32>(pq_m * pq_k * (dim / pq_m)) in tr
    let mut ivf_offsets = alloc<u32>(nlist + 1usize) in tr
    let mut ivf_ids = alloc<u32>(n) in tr
    let mut ivf_codes = alloc<u8>(n * pq_m) in tr
    ivfpq_build(vecs, n, dim, nlist, pq_m, pq_k, seed, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes)

    let mut probe_d = alloc<f32>(nlist) in tr
    let mut probe_i = alloc<u32>(nlist) in tr
    let mut q_res = alloc<f32>(dim) in tr
    let mut lut = alloc<f32>(pq_m * pq_k) in tr
    let rerank_k: usize = 40usize
    let mut top_d = alloc<f32>(64usize) in tr
    let mut top_i = alloc<u32>(64usize) in tr

    let mut hits_adc: usize = 0usize
    let mut hits_rerank: usize = 0usize
    let mut dig_ivfpq: u64 = FNV_OFFSET
    for qi in 0usize..n_q {
      let _ = exact_search_one(vecs, n, dim, METRIC_L2, queries, qi * dim, k, gt_ids, gt_dists, 0usize)
      let _ = ivfpq_search_one(
        vecs, dim, METRIC_L2, queries, qi * dim, k, nprobe, nlist, pq_m, pq_k,
        coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, k,
        probe_d, probe_i, q_res, lut, top_d, top_i, pr_ids, pr_dists, 0usize
      )
      hits_adc = hits_adc + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
      let _ = ivfpq_search_one(
        vecs, dim, METRIC_L2, queries, qi * dim, k, nprobe, nlist, pq_m, pq_k,
        coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, rerank_k,
        probe_d, probe_i, q_res, lut, top_d, top_i, pr_ids, pr_dists, 0usize
      )
      hits_rerank = hits_rerank + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
      for j in 0usize..k { dig_ivfpq = fnv1a_u64(dig_ivfpq, pr_ids[j] as u64) }
    }
    let r10_adc: f64 = (hits_adc as f64) / ((n_q * k) as f64)
    let r10_rr: f64 = (hits_rerank as f64) / ((n_q * k) as f64)
    let compress: f64 = ((dim * 4usize) as f64) / (pq_m as f64)
    out_metrics[2usize] = r10_rr
    out_metrics[3usize] = compress
    if r10_adc >= 0.45f64 && r10_rr >= 0.90f64 && compress >= 32.0f64 { passed = passed + 1i32 }
    h = fnv1a_u64(h, dig_ivfpq)

    // Case 6: .phv serialize + reload bit-exact query parity
    let pay: usize = phv_calc_payload_bytes(n, dim, hnsw_m, hnsw_m0, nlist, pq_m, pq_k)
    let flen: usize = PHV_HDR_BYTES + pay + 4usize
    let mut raw = alloc<u8>(flen + 16usize) in tr
    let written: usize = phv_serialize(
      crc_tbl, n, dim, METRIC_L2, hnsw_m, hnsw_m0, ef_c, ml_l2, ep_l2,
      nlist, pq_m, pq_k, vecs, levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
      coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, raw
    )
    let mut hdr = alloc<u32>(12usize) in tr
    let mut r_vecs = alloc<f32>(n * dim) in tr
    let mut r_levels = alloc<u8>(n) in tr
    let mut r_l0_cnt = alloc<u8>(n) in tr
    let mut r_l0_nbrs = alloc<u32>(n * hnsw_m0) in tr
    let mut r_up_cnt = alloc<u8>(n * stride_u) in tr
    let mut r_up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in tr
    let mut r_coarse = alloc<f32>(nlist * dim) in tr
    let mut r_cb = alloc<f32>(pq_m * pq_k * (dim / pq_m)) in tr
    let mut r_off = alloc<u32>(nlist + 1usize) in tr
    let mut r_ids = alloc<u32>(n) in tr
    let mut r_codes = alloc<u8>(n * pq_m) in tr
    let rc_h: i32 = if raw.len() >= written { phv_validate_header(crc_tbl, raw, written, hdr) } else { ERR_TRUNCATED }
    let rc_p: i32 = if rc_h == OK {
      phv_load_payload(raw, hdr, r_vecs, r_levels, r_l0_cnt, r_l0_nbrs, r_up_cnt, r_up_nbrs,
                       r_coarse, r_cb, r_off, r_ids, r_codes)
    } else { rc_h }
    let mut dig_reload: u64 = FNV_OFFSET
    if rc_p == OK {
      for qi in 0usize..n_q {
        stamp = stamp + 1u32
        let _ = hnsw_search_one(
          r_vecs, n, dim, METRIC_L2, queries, qi * dim, k, ef_s, hdr[7usize], hdr[6usize] as usize,
          hnsw_m, hnsw_m0, r_l0_cnt, r_l0_nbrs, r_up_cnt, r_up_nbrs,
          vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i, pr_ids, pr_dists, 0usize
        )
        for j in 0usize..k { dig_reload = fnv1a_u64(dig_reload, pr_ids[j] as u64) }
      }
    }
    if written == flen && rc_p == OK && dig_reload == dig_hnsw_l2 { passed = passed + 1i32 }
    h = fnv1a_u64(h, hdr[11usize] as u64)

    if raw.len() < flen + 1usize { return 0i32 }
    if raw.len() < flen { return 0i32 }
    // Case 7: Fail-closed bad magic
    let b0: u8 = raw[0usize]
    raw[0usize] = 0x58u8
    if phv_validate_header(crc_tbl, raw, flen, hdr) == ERR_BAD_MAGIC { passed = passed + 1i32 }
    raw[0usize] = b0
    h = fnv1a_u64(h, 7u64)

    // Case 8: Fail-closed corrupted CRC-32C (1-bit flip in payload)
    let b8: u8 = raw[200usize]
    raw[200usize] = b8 ^ 1u8
    if phv_validate_header(crc_tbl, raw, flen, hdr) == ERR_BAD_CRC32C { passed = passed + 1i32 }
    raw[200usize] = b8
    h = fnv1a_u64(h, 8u64)

    // Case 9: Fail-closed truncated file
    if raw.len() >= 32usize && raw.len() >= flen - 4usize {
      if phv_validate_header(crc_tbl, raw, 32usize, hdr) == ERR_TRUNCATED &&
         phv_validate_header(crc_tbl, raw, flen - 4usize, hdr) == ERR_TRUNCATED {
        passed = passed + 1i32
      }
    }
    h = fnv1a_u64(h, 9u64)

    // Case 10: Fail-closed trailing garbage
    raw[flen] = 0xAAu8
    if phv_validate_header(crc_tbl, raw, flen + 1usize, hdr) == ERR_TRAILING_GARBAGE {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 10u64)

    // Case 11: Fail-closed NaN vector inside payload (with recomputed valid CRC-32C!)
    let v0_orig: u32 = rd_u32_le(raw, PHV_HDR_BYTES)
    wr_u32_le(raw, PHV_HDR_BYTES, 0x7FC00000u32)
    let crc11: u32 = if raw.len() >= flen - 4usize { crc32c_slice(crc_tbl, raw, flen - 4usize) } else { 0u32 }
    wr_u32_le(raw, flen - 4usize, crc11)
    let r11h: i32 = phv_validate_header(crc_tbl, raw, flen, hdr)
    let r11p: i32 = if r11h == OK {
      phv_load_payload(raw, hdr, r_vecs, r_levels, r_l0_cnt, r_l0_nbrs, r_up_cnt, r_up_nbrs,
                       r_coarse, r_cb, r_off, r_ids, r_codes)
    } else { r11h }
    if r11p == ERR_NONFINITE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // Case 12: Fail-closed Inf vector inside payload (with recomputed valid CRC-32C!)
    wr_u32_le(raw, PHV_HDR_BYTES, 0x7F800000u32)
    let crc12: u32 = if raw.len() >= flen - 4usize { crc32c_slice(crc_tbl, raw, flen - 4usize) } else { 0u32 }
    wr_u32_le(raw, flen - 4usize, crc12)
    let r12h: i32 = phv_validate_header(crc_tbl, raw, flen, hdr)
    let r12p: i32 = if r12h == OK {
      phv_load_payload(raw, hdr, r_vecs, r_levels, r_l0_cnt, r_l0_nbrs, r_up_cnt, r_up_nbrs,
                       r_coarse, r_cb, r_off, r_ids, r_codes)
    } else { r12h }
    if r12p == ERR_NONFINITE { passed = passed + 1i32 }
    wr_u32_le(raw, PHV_HDR_BYTES, v0_orig)
    let crc_ok: u32 = if raw.len() >= flen - 4usize { crc32c_slice(crc_tbl, raw, flen - 4usize) } else { 0u32 }
    wr_u32_le(raw, flen - 4usize, crc_ok)
    h = fnv1a_u64(h, 12u64)

    // Case 13: Fail-closed dimension / pq_m mismatch (dim=64, pq_m=7)
    let orig_pqm: u32 = rd_u32_le(raw, 44usize)
    wr_u32_le(raw, 44usize, 7u32)
    if phv_validate_header(crc_tbl, raw, flen, hdr) == ERR_BAD_DIM { passed = passed + 1i32 }
    wr_u32_le(raw, 44usize, orig_pqm)
    h = fnv1a_u64(h, 13u64)

    // Case 14: Fail-closed invalid ef_c = 0
    let orig_efc: u32 = rd_u32_le(raw, 28usize)
    wr_u32_le(raw, 28usize, 0u32)
    if phv_validate_header(crc_tbl, raw, flen, hdr) == ERR_BAD_PARAM { passed = passed + 1i32 }
    wr_u32_le(raw, 28usize, orig_efc)
    h = fnv1a_u64(h, 14u64)

    // Case 15: Fail-closed out-of-range graph neighbor ID (with valid CRC-32C!)
    let l0_nbr_off: usize = PHV_HDR_BYTES + n * dim * 4usize + n + n
    let orig_nb: u32 = rd_u32_le(raw, l0_nbr_off)
    wr_u32_le(raw, l0_nbr_off, (n as u32) + 99u32)
    let crc15: u32 = if raw.len() >= flen - 4usize { crc32c_slice(crc_tbl, raw, flen - 4usize) } else { 0u32 }
    wr_u32_le(raw, flen - 4usize, crc15)
    let r15h: i32 = phv_validate_header(crc_tbl, raw, flen, hdr)
    let r15p: i32 = if r15h == OK {
      phv_load_payload(raw, hdr, r_vecs, r_levels, r_l0_cnt, r_l0_nbrs, r_up_cnt, r_up_nbrs,
                       r_coarse, r_cb, r_off, r_ids, r_codes)
    } else { r15h }
    if r15p == ERR_BAD_PARAM { passed = passed + 1i32 }
    wr_u32_le(raw, l0_nbr_off, orig_nb)
    let crc_ok2: u32 = if raw.len() >= flen - 4usize { crc32c_slice(crc_tbl, raw, flen - 4usize) } else { 0u32 }
    wr_u32_le(raw, flen - 4usize, crc_ok2)
    h = fnv1a_u64(h, 15u64)

    // Case 16: Parallel vs serial multi-query batch digest parity
    let mut s_dig = alloc<u64>(BENCH_CHUNKS) in tr
    let mut p_dig = alloc<u64>(BENCH_CHUNKS) in tr
    let mut h_ids = alloc<u32>(k) in tr
    let mut h_dists = alloc<f32>(k) in tr
    let mut p_ids = alloc<u32>(k) in tr
    let mut p_dists = alloc<f32>(k) in tr
    let ch_sz16: usize = (n_q + BENCH_CHUNKS - 1usize) / BENCH_CHUNKS
    for ch in 0usize..BENCH_CHUNKS {
      let q0: usize = ch * ch_sz16
      let q1: usize = if q0 + ch_sz16 < n_q { q0 + ch_sz16 } else { n_q }
      let mut ch_h: u64 = FNV_OFFSET
      for qi in q0..q1 {
        stamp = stamp + 1u32
        if queries.len() >= (qi + 1usize) * dim {
          let qh: u64 = run_query_one_both(
            qi, vecs, n, dim, METRIC_L2, queries, k, ef_s, nprobe,
            ep_l2, ml_l2, hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
            nlist, pq_m, pq_k, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes,
            vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i,
            probe_d, probe_i, q_res, lut, top_d, top_i, h_ids, h_dists, p_ids, p_dists
          )
          ch_h = fnv1a_u64(ch_h, qh)
        }
      }
      s_dig[ch] = ch_h
    }
    run_bench_par(
      n_q, vecs, n, dim, METRIC_L2, queries, k, ef_s, nprobe,
      ep_l2, ml_l2, hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
      nlist, pq_m, pq_k, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, p_dig
    )
    let mut par_ok: bool = true
    let mut d16: u64 = FNV_OFFSET
    for ch in 0usize..BENCH_CHUNKS {
      if s_dig[ch] != p_dig[ch] { par_ok = false }
      d16 = fnv1a_u64(d16, p_dig[ch])
    }
    if par_ok { passed = passed + 1i32 }
    h = fnv1a_u64(h, d16)
  }

  out_digest[0usize] = h
  passed
}

// ============================================================================
// 10. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  for i in 0usize..len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
  }
  (b << 16u32) | a
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, nb: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + nb
  while nbits[0usize] >= 8u32 {
    let p: usize = pos[0usize]
    if p < out.len { out[p] = (acc[0usize] & 255u64) as u8 }
    pos[0usize] = p + 1usize
    let av: u64 = acc[0usize]
    acc[0usize] = av / 256u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, nb: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  for i in 0u32..nb {
    if ((val >> (nb - 1u32 - i)) & 1u32) != 0u32 {
      rev = rev | (1u32 << i)
    }
  }
  bw_put_lsb(out, pos, acc, nbits, rev, nb)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 {
    bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let lb = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let le = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize {
      let li1: usize = li + 1usize
      if li1 < lb.len() && lb[li1] <= mlen { li = li1 } else { break }
    }
  }
  if li < le.len() && li < lb.len() {
    deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
    let eb: u32 = le[li]
    if eb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, eb) }
  }

  let db = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let de = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  let mut di: usize = 0usize
  while di < 29usize {
    let di1: usize = di + 1usize
    if di1 < db.len() && db[di1] <= dist { di = di1 } else { break }
  }
  if di < de.len() && di < db.len() {
    bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
    let deb: u32 = de[di]
    if deb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, deb) }
  }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  if out.len() < 64usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      if drow >= fbuf.len() { return -1i64 }
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    if out.len() < 40usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    wr_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 72u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 82u8 } else { return -1i64 }; p = p + 1usize
    wr_u32_be(out, p, w as u32); p = p + 4usize
    wr_u32_be(out, p, h as u32); p = p + 4usize
    if p < out.len() { out[p] = 8u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 6u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 0u8 } else { return -1i64 }; p = p + 1usize
    let ihdr_crc: u32 = {
      let ihdr_len: usize = p - ihdr_s
      let ihdr_sl: &[u8] = &out[ihdr_s..p]
      if ihdr_sl.len() >= ihdr_len { crc32_ieee_slice(ihdr_sl, ihdr_len) } else { 0u32 }
    }
    wr_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 65u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 84u8 } else { return -1i64 }; p = p + 1usize
    let zlib_s: usize = p
    if p < out.len() { out[p] = 120u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 1u8 } else { return -1i64 }; p = p + 1usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let dists = [1usize, 4usize, row_raw]
        for di in 0usize..3usize {
          let d: usize = dists[di]
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m && fbuf[i + m] == fbuf[i - d + m] { m = m + 1usize }
            if m >= 3usize && m > best_len { best_len = m; best_dist = d }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    wr_u32_be(out, p, adler); p = p + 4usize
    wr_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_crc: u32 = {
      let idat_len: usize = p - idat_crc_s
      let idat_sl: &[u8] = &out[idat_crc_s..p]
      if idat_sl.len() >= idat_len { crc32_ieee_slice(idat_sl, idat_len) } else { 0u32 }
    }
    wr_u32_be(out, p, idat_crc); p = p + 4usize

    wr_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    if p < out.len() { out[p] = 73u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 69u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 78u8 } else { return -1i64 }; p = p + 1usize
    if p < out.len() { out[p] = 68u8 } else { return -1i64 }; p = p + 1usize
    let iend_crc: u32 = {
      let iend_sl: &[u8] = &out[iend_s..p]
      if iend_sl.len() >= 4usize { crc32_ieee_slice(iend_sl, 4usize) } else { 0u32 }
    }
    wr_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let mut y: usize = y0
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let o: usize = (y * w + x) * 4usize
      rgba[o] = r; rgba[o + 1usize] = g; rgba[o + 2usize] = b; rgba[o + 3usize] = 255u8
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, bw: usize, fill: u32, brd: u32) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, rh, fill)
  fill_rect(rgba, w, h, x0, y0, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0 + rh - bw, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0, bw, rh, brd)
  fill_rect(rgba, w, h, x0 + rw - bw, y0, bw, rh, brd)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, thick: usize, col: u32) -> () {
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = if dx < 0i32 { 0i32 - dx } else { dx }
  let ady: i32 = if dy < 0i32 { 0i32 - dy } else { dy }
  let steps: i32 = if adx > ady { adx } else { ady }
  if steps <= 0i32 { return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + (dx * s) / steps
    let py: i32 = y0 + (dy * s) / steps
    if px >= 0i32 && py >= 0i32 && (px as usize) < w && (py as usize) < h {
      fill_rect(rgba, w, h, px as usize, py as usize, thick, thick, col)
    }
    s = s + 1i32
  }
}

fn draw_disc(rgba: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, col: u32) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 {
        let px: i32 = cx + dx
        let py: i32 = cy + dy
        if px >= 0i32 && py >= 0i32 && (px as usize) < w && (py as usize) < h {
          fill_rect(rgba, w, h, px as usize, py as usize, 1usize, 1usize, col)
        }
      }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_arrow_right(rgba: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, y: usize, col: u32) -> () {
  if x1 <= x0 + 6usize { return }
  fill_rect(rgba, w, h, x0, y - 1usize, x1 - x0 - 4usize, 3usize, col)
  for k in 0usize..6usize {
    fill_rect(rgba, w, h, x1 - 6usize + k, y - (5usize - k), 1usize, (5usize - k) * 2usize + 1usize, col)
  }
}

fn glyph_row(c: u8, row: usize) -> u8 {
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { let g = [14u8,17u8,17u8,31u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 66u8 { let g = [30u8,17u8,17u8,30u8,17u8,17u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 67u8 { let g = [14u8,17u8,16u8,16u8,16u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 68u8 { let g = [28u8,18u8,17u8,17u8,17u8,18u8,28u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 69u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 70u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 71u8 { let g = [14u8,17u8,16u8,23u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 72u8 { let g = [17u8,17u8,17u8,31u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 73u8 { let g = [14u8,4u8,4u8,4u8,4u8,4u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 74u8 { let g = [7u8,2u8,2u8,2u8,18u8,18u8,12u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 75u8 { let g = [17u8,18u8,20u8,24u8,20u8,18u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 76u8 { let g = [16u8,16u8,16u8,16u8,16u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 77u8 { let g = [17u8,27u8,21u8,21u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 78u8 { let g = [17u8,25u8,21u8,19u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 79u8 { let g = [14u8,17u8,17u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 80u8 { let g = [30u8,17u8,17u8,30u8,16u8,16u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 81u8 { let g = [14u8,17u8,17u8,17u8,21u8,18u8,13u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 82u8 { let g = [30u8,17u8,17u8,30u8,20u8,18u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 83u8 { let g = [15u8,16u8,16u8,14u8,1u8,1u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 84u8 { let g = [31u8,4u8,4u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 85u8 { let g = [17u8,17u8,17u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 86u8 { let g = [17u8,17u8,17u8,17u8,17u8,10u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 87u8 { let g = [17u8,17u8,17u8,21u8,21u8,27u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 88u8 { let g = [17u8,17u8,10u8,4u8,10u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 89u8 { let g = [17u8,17u8,10u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 90u8 { let g = [31u8,1u8,2u8,4u8,8u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 48u8 { let g = [14u8,17u8,19u8,21u8,25u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 49u8 { let g = [4u8,12u8,4u8,4u8,4u8,4u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 50u8 { let g = [14u8,17u8,1u8,6u8,8u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 51u8 { let g = [30u8,1u8,1u8,14u8,1u8,1u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 52u8 { let g = [2u8,6u8,10u8,18u8,31u8,2u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 53u8 { let g = [31u8,16u8,30u8,1u8,1u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 54u8 { let g = [14u8,16u8,30u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 55u8 { let g = [31u8,1u8,2u8,4u8,8u8,8u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 56u8 { let g = [14u8,17u8,17u8,14u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 57u8 { let g = [14u8,17u8,17u8,15u8,1u8,1u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 35u8 { let g = [10u8,10u8,31u8,10u8,31u8,10u8,10u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 64u8 { let g = [14u8,17u8,23u8,21u8,23u8,16u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 45u8 { let g = [0u8,0u8,0u8,31u8,0u8,0u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 95u8 { let g = [0u8,0u8,0u8,0u8,0u8,0u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 58u8 { let g = [0u8,4u8,4u8,0u8,4u8,4u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 46u8 { let g = [0u8,0u8,0u8,0u8,0u8,12u8,12u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 47u8 { let g = [1u8,2u8,2u8,4u8,8u8,8u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 40u8 { let g = [2u8,4u8,8u8,8u8,8u8,4u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 41u8 { let g = [8u8,4u8,2u8,2u8,2u8,4u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 62u8 { let g = [16u8,8u8,4u8,2u8,4u8,8u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 60u8 { let g = [2u8,4u8,8u8,16u8,8u8,4u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 44u8 { let g = [0u8,0u8,0u8,0u8,4u8,4u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 91u8 { let g = [14u8,8u8,8u8,8u8,8u8,8u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 93u8 { let g = [14u8,2u8,2u8,2u8,2u8,2u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 38u8 { let g = [12u8,18u8,20u8,8u8,21u8,18u8,13u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  0u8
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, col: u32) -> () {
  let n: usize = s.len()
  let mut x: usize = x0
  for i in 0usize..n {
    let c: u8 = str_byte(s, i)
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(c, r)
      for b in 0usize..5usize {
        if ((bits >> (4usize - b) as u8) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, x + b * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
    x = x + 6usize * scale
  }
}

fn render_hnsw_ivf_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0d1328u32, 0x38bdf8u32)
    fill_rect(rgba, w, h, 24usize, 18usize, 8usize, 78usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 30usize, 3usize, "PHASE_HNSW_IVF - VECTOR DB & ANN ENGINE", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 68usize, 2usize, "HNSW MULTI-LAYER GRAPH  |  IVF-PQ ADC (32X)  |  .PHV CRC-32C  |  15C PAR FOR", 0xa855f7u32)
    draw_box(rgba, w, h, 1296usize, 35usize, 260usize, 44usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 1316usize, 50usize, 2usize, "PURE PHASE ARM64", 0x22d3eeu32)

    // Panel 1 (Top-Left): HNSW Multi-Layer Skip Graph
    draw_box(rgba, w, h, 24usize, 114usize, 764usize, 424usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 44usize, 130usize, 2usize, "HNSW HIERARCHICAL NAVIGABLE SMALL-WORLD GRAPH", 0x38bdf8u32)

    // 3 Layer planes
    draw_box(rgba, w, h, 44usize, 166usize, 724usize, 88usize, 2usize, 0x111530u32, 0xa855f7u32)
    draw_text(rgba, w, h, 58usize, 178usize, 2usize, "LAYER 2 (EXPRESSWAY)", 0xa855f7u32)
    draw_line(rgba, w, h, 140i32, 224i32, 420i32, 214i32, 3usize, 0xa855f7u32)
    draw_line(rgba, w, h, 420i32, 214i32, 680i32, 226i32, 3usize, 0xa855f7u32)
    draw_disc(rgba, w, h, 140i32, 224i32, 8i32, 0x22d3eeu32)
    draw_disc(rgba, w, h, 420i32, 214i32, 8i32, 0xa855f7u32)
    draw_disc(rgba, w, h, 680i32, 226i32, 8i32, 0x38bdf8u32)
    draw_text(rgba, w, h, 100usize, 236usize, 2usize, "ENTRY #0", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 272usize, 724usize, 96usize, 2usize, 0x0d1934u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 58usize, 284usize, 2usize, "LAYER 1 (REGIONAL ROUTING)", 0x38bdf8u32)
    draw_line(rgba, w, h, 140i32, 334i32, 280i32, 326i32, 2usize, 0x2563ebu32)
    draw_line(rgba, w, h, 280i32, 326i32, 420i32, 342i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 420i32, 342i32, 560i32, 324i32, 3usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 560i32, 324i32, 680i32, 338i32, 2usize, 0x2563ebu32)
    draw_disc(rgba, w, h, 140i32, 334i32, 6i32, 0x38bdf8u32)
    draw_disc(rgba, w, h, 280i32, 326i32, 6i32, 0x38bdf8u32)
    draw_disc(rgba, w, h, 420i32, 342i32, 7i32, 0x22d3eeu32)
    draw_disc(rgba, w, h, 560i32, 324i32, 7i32, 0x22d3eeu32)
    draw_disc(rgba, w, h, 680i32, 338i32, 6i32, 0x38bdf8u32)

    // Vertical greedy descent connectors (routed clear of layer titles)
    draw_line(rgba, w, h, 420i32, 222i32, 420i32, 334i32, 2usize, 0x22d3eeu32)
    draw_line(rgba, w, h, 560i32, 332i32, 560i32, 386i32, 2usize, 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 386usize, 724usize, 134usize, 2usize, 0x091326u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 58usize, 398usize, 2usize, "LAYER 0 (DENSE EF_SEARCH=64 HEAP + HEURISTIC PRUNING)", 0x22d3eeu32)
    draw_line(rgba, w, h, 560i32, 418i32, 560i32, 446i32, 2usize, 0x22d3eeu32)
    let l0x = [96i32, 176i32, 250i32, 330i32, 410i32, 488i32, 560i32, 634i32, 704i32]
    let l0y = [454i32, 480i32, 446i32, 482i32, 452i32, 486i32, 454i32, 476i32, 448i32]
    for i in 0usize..8usize {
      draw_line(rgba, w, h, l0x[i], l0y[i], l0x[i + 1usize], l0y[i + 1usize], 2usize, 0x2563ebu32)
    }
    draw_line(rgba, w, h, 560i32, 454i32, 634i32, 476i32, 3usize, 0x22d3eeu32)
    for i in 0usize..9usize {
      let col: u32 = if i == 6usize || i == 7usize { 0x22d3eeu32 } else { 0x7c3aedu32 }
      draw_disc(rgba, w, h, l0x[i], l0y[i], 6i32, col)
    }
    draw_disc(rgba, w, h, 634i32, 476i32, 10i32, 0x22d3eeu32)
    draw_text(rgba, w, h, 472usize, 496usize, 2usize, "TOP-K HIT (L2 & COSINE)", 0x22d3eeu32)

    // Panel 2 (Top-Right): IVF-PQ Residual Quantization & ADC Pipeline
    draw_box(rgba, w, h, 808usize, 114usize, 768usize, 424usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 828usize, 130usize, 2usize, "IVF-PQ RESIDUAL QUANTIZATION & ADC LOOKUP (32X)", 0xa855f7u32)

    draw_box(rgba, w, h, 828usize, 168usize, 728usize, 76usize, 2usize, 0x0e2038u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 844usize, 180usize, 2usize, "1. COARSE VORONOI CELL (K-MEANS NLIST=32, NPROBE=8)", 0x38bdf8u32)
    draw_text(rgba, w, h, 844usize, 210usize, 2usize, "RAW 64D F32 (256 B) -> RESIDUAL R = X - CENTROID[C]", 0xe2e8f0u32)

    draw_box(rgba, w, h, 828usize, 260usize, 728usize, 112usize, 2usize, 0x161233u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 844usize, 272usize, 2usize, "2. M=8 SUB-VECTOR PQ CODEBOOKS (K=16, SUB_DIM=8)", 0xa855f7u32)
    for m in 0usize..8usize {
      let bx: usize = 844usize + m * 88usize
      draw_box(rgba, w, h, bx, 304usize, 78usize, 50usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
      let labels = ["M0", "M1", "M2", "M3", "M4", "M5", "M6", "M7"]
      draw_text(rgba, w, h, bx + 22usize, 322usize, 2usize, labels[m], 0x22d3eeu32)
    }

    draw_box(rgba, w, h, 828usize, 388usize, 728usize, 130usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 844usize, 402usize, 2usize, "3. ASYMMETRIC DISTANCE COMPUTATION (ADC LUT)", 0x22d3eeu32)
    draw_text(rgba, w, h, 844usize, 434usize, 2usize, "D_ADC = LUT[0,C0] + LUT[1,C1] + ... + LUT[7,C7]", 0xe2e8f0u32)
    draw_text(rgba, w, h, 844usize, 466usize, 2usize, "8 TABLE ADDS PER VECTOR  |  256 B -> 8 B (32.0X)", 0x38bdf8u32)
    draw_text(rgba, w, h, 844usize, 492usize, 2usize, "TOP-40 RERANK -> >0.95 RECALL@10 VS BRUTE FORCE", 0xa855f7u32)

    // Panel 3 (Bottom-Left): .phv Binary Snapshot Layout
    draw_box(rgba, w, h, 24usize, 556usize, 856usize, 322usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 574usize, 2usize, "VERIFIABLE .PHV BINARY SNAPSHOT & CRC-32C LAYOUT", 0x22d3eeu32)

    draw_box(rgba, w, h, 44usize, 610usize, 816usize, 108usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 622usize, 2usize, "CONTIGUOUS ZERO-COPY SECTIONS (MAGIC PHV1 + CASTAGNOLI CRC-32C)", 0x38bdf8u32)
    draw_box(rgba, w, h, 60usize, 654usize, 134usize, 46usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 72usize, 670usize, 2usize, "HDR 64B", 0xe2e8f0u32)
    draw_box(rgba, w, h, 202usize, 654usize, 150usize, 46usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 218usize, 670usize, 2usize, "F32 VECS", 0x22d3eeu32)
    draw_box(rgba, w, h, 360usize, 654usize, 166usize, 46usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 374usize, 670usize, 2usize, "HNSW GRAPH", 0xa855f7u32)
    draw_box(rgba, w, h, 534usize, 654usize, 160usize, 46usize, 2usize, 0x0e2038u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 548usize, 670usize, 2usize, "IVF-PQ LUT", 0x38bdf8u32)
    draw_box(rgba, w, h, 702usize, 654usize, 142usize, 46usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 714usize, 670usize, 2usize, "CRC32C 4B", 0xe2e8f0u32)

    draw_box(rgba, w, h, 44usize, 734usize, 816usize, 126usize, 2usize, 0x091020u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 60usize, 748usize, 2usize, "PARALLEL BATCH PIPELINE (15-CORE PAR FOR + GCD)", 0xa855f7u32)
    draw_box(rgba, w, h, 60usize, 782usize, 224usize, 58usize, 2usize, 0x0e2038u32, 0x38bdf8u32)
    draw_text(rgba, w, h, 74usize, 794usize, 2usize, "4800 SEARCHES", 0x38bdf8u32)
    draw_text(rgba, w, h, 74usize, 816usize, 2usize, "120 FINE CHUNKS", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 290usize, 344usize, 811usize, 0x22d3eeu32)
    draw_box(rgba, w, h, 350usize, 782usize, 240usize, 58usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 364usize, 794usize, 2usize, "HNSW + IVF-PQ", 0x22d3eeu32)
    draw_text(rgba, w, h, 364usize, 816usize, 2usize, "LOCK-FREE READ", 0xe2e8f0u32)
    draw_arrow_right(rgba, w, h, 596usize, 644usize, 811usize, 0xa855f7u32)
    draw_box(rgba, w, h, 650usize, 782usize, 194usize, 58usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 664usize, 794usize, 2usize, "6-MODE EXACT", 0xa855f7u32)
    draw_text(rgba, w, h, 664usize, 816usize, 2usize, "FNV-1A DIGEST", 0x22d3eeu32)

    // Panel 4 (Bottom-Right): Fail-Closed Matrix
    draw_box(rgba, w, h, 900usize, 556usize, 676usize, 322usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 920usize, 574usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)
    let gates = [
      "1. BAD MAGIC / VER   -> ERR_BAD_MAGIC",
      "2. CORRUPT CRC-32C   -> ERR_BAD_CRC32C",
      "3. TRUNCATED .PHV    -> ERR_TRUNCATED",
      "4. TRAILING GARBAGE  -> ERR_TRAILING_GARBAGE",
      "5. NAN / INF VECTOR  -> ERR_NONFINITE",
      "6. DIM / M MISMATCH  -> ERR_BAD_DIM",
      "7. BAD EF / NBR ID   -> ERR_BAD_PARAM"
    ]
    for gi in 0usize..7usize {
      let gy: usize = 614usize + gi * 36usize
      fill_rect(rgba, w, h, 924usize, gy + 2usize, 10usize, 12usize, 0x22d3eeu32)
      draw_text(rgba, w, h, 944usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
    }

    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 11. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(512usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_hnsw_ivf - Pure-Phase HNSW + IVF-PQ Vector Database")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_hnsw_ivf [--no-color] selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_hnsw_ivf [--no-color] demo [--dump <path>] [--n <N>] [--dim <D>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_hnsw_ivf [--no-color] search --index <path> --query <seed:N|v0,...> [--mode hnsw|ivfpq|exact] [--k <K>] [--ef <EF>] [--nprobe <NP>]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_hnsw_ivf [--no-color] bench [--n <N>] [--queries <Q>] [--k <K>] [--ef <EF>] [--nprobe <NP>] [--jobs <1|15>]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_hnsw_ivf [--no-color] render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()

    let mut cmd_idx: usize = 1usize
    while cmd_idx < n_args && arg_is(cmd_idx, "--no-color") {
      no_color = true
      cmd_idx = cmd_idx + 1usize
    }
    for i in cmd_idx..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }

    if cmd_idx >= n_args || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(1024usize) in mr
    let mut pbuf = alloc<u8>(4096usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(cmd_idx, "selftest") {
      for i in (cmd_idx + 1usize)..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
      }
      let mut metrics = alloc<f64>(4usize) in mr
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(metrics, dig)
      if passed != 16i32 {
        emit_err_msg(ERR_BAD_PARAM, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 16/16 hnsw_l2_r10=")
      p = append_fixed4(ob, p, metrics[0usize])
      p = append_str(ob, p, " hnsw_cos_r10=")
      p = append_fixed4(ob, p, metrics[1usize])
      p = append_str(ob, p, " ivfpq_r10=")
      p = append_fixed4(ob, p, metrics[2usize])
      p = append_str(ob, p, " compress=")
      p = append_fixed1(ob, p, metrics[3usize])
      p = append_str(ob, p, "x digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "demo") {
      let mut dump_i: usize = 0usize
      let mut n: usize = 1024usize
      let mut dim: usize = 64usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--n") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] < 32u64 || v[0usize] > (MAX_N_VECS as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --n"); return 2i32
          }
          n = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--dim") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] < 8u64 || v[0usize] > (MAX_DIM as u64) || (v[0usize] % 8u64) != 0u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --dim"); return 2i32
          }
          dim = v[0usize] as usize; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32
        }
      }

      let hnsw_m: usize = 12usize
      let hnsw_m0: usize = 24usize
      let ef_c: usize = 48usize
      let ef_s: usize = 64usize
      let nlist: usize = 16usize
      let pq_m: usize = 8usize
      let pq_k: usize = 16usize
      let nprobe: usize = 6usize
      let k: usize = 10usize
      let n_q: usize = 32usize
      let seed: u64 = 20261226u64
      let stride_u: usize = MAX_LEVELS - 1usize

      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let mut vecs = alloc<f32>(n * dim) in mr
      generate_dataset(n, dim, 16usize, seed, vecs)
      let mut levels = alloc<u8>(n) in mr
      let mut l0_cnt = alloc<u8>(n) in mr
      let mut l0_nbrs = alloc<u32>(n * hnsw_m0) in mr
      let mut up_cnt = alloc<u8>(n * stride_u) in mr
      let mut up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in mr
      let mut meta = alloc<u32>(2usize) in mr
      if up_cnt.len() < n * (MAX_LEVELS - 1usize) { return 1i32 }
      if up_nbrs.len() < n * (MAX_LEVELS - 1usize) * hnsw_m { return 1i32 }
      hnsw_build(vecs, n, dim, METRIC_L2, hnsw_m, hnsw_m0, ef_c, seed,
                 levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs, meta)
      let mut coarse = alloc<f32>(nlist * dim) in mr
      let mut codebooks = alloc<f32>(pq_m * pq_k * (dim / pq_m)) in mr
      let mut ivf_offsets = alloc<u32>(nlist + 1usize) in mr
      let mut ivf_ids = alloc<u32>(n) in mr
      let mut ivf_codes = alloc<u8>(n * pq_m) in mr
      if dim < pq_m { return 1i32 }
      ivfpq_build(vecs, n, dim, nlist, pq_m, pq_k, seed, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes)

      let mut queries = alloc<f32>(n_q * dim) in mr
      for qi in 0usize..n_q {
        if queries.len() >= qi * dim + dim {
          generate_query_vec(qi as u64, dim, 16usize, seed, queries, qi * dim)
        }
      }
      let mut vis_stamp = alloc<u32>(n) in mr
      for j in 0usize..n { vis_stamp[j] = 0u32 }
      let mut stamp: u32 = 1u32
      let mut cand_d = alloc<f32>(512usize) in mr
      let mut cand_i = alloc<u32>(512usize) in mr
      let mut res_d = alloc<f32>(ef_s) in mr
      let mut res_i = alloc<u32>(ef_s) in mr
      let mut probe_d = alloc<f32>(nlist) in mr
      let mut probe_i = alloc<u32>(nlist) in mr
      let mut q_res = alloc<f32>(dim) in mr
      let mut lut = alloc<f32>(pq_m * pq_k) in mr
      let mut top_d = alloc<f32>(40usize) in mr
      let mut top_i = alloc<u32>(40usize) in mr
      let mut gt_ids = alloc<u32>(k) in mr
      let mut gt_dists = alloc<f32>(k) in mr
      let mut pr_ids = alloc<u32>(k) in mr
      let mut pr_dists = alloc<f32>(k) in mr

      let mut h_hits: usize = 0usize
      let mut p_hits: usize = 0usize
      let mut dig: u64 = FNV_OFFSET
      for qi in 0usize..n_q {
        if queries.len() >= qi * dim + dim {
          let _ = exact_search_one(vecs, n, dim, METRIC_L2, queries, qi * dim, k, gt_ids, gt_dists, 0usize)
          stamp = stamp + 1u32
          let _ = hnsw_search_one(
            vecs, n, dim, METRIC_L2, queries, qi * dim, k, ef_s, meta[0usize], meta[1usize] as usize,
            hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
            vis_stamp, stamp, cand_d, cand_i, 512usize, res_d, res_i, pr_ids, pr_dists, 0usize
          )
          h_hits = h_hits + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
          for j in 0usize..k { dig = fnv1a_u64(dig, pr_ids[j] as u64) }
          let _ = ivfpq_search_one(
            vecs, dim, METRIC_L2, queries, qi * dim, k, nprobe, nlist, pq_m, pq_k,
            coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, 40usize,
            probe_d, probe_i, q_res, lut, top_d, top_i, pr_ids, pr_dists, 0usize
          )
          p_hits = p_hits + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
          for j in 0usize..k { dig = fnv1a_u64(dig, pr_ids[j] as u64) }
        }
      }

      let pay: usize = phv_calc_payload_bytes(n, dim, hnsw_m, hnsw_m0, nlist, pq_m, pq_k)
      let flen: usize = PHV_HDR_BYTES + pay + 4usize
      let mut raw = alloc<u8>(flen) in mr
      let written: usize = phv_serialize(
        crc_tbl, n, dim, METRIC_L2, hnsw_m, hnsw_m0, ef_c, meta[1usize] as usize, meta[0usize],
        nlist, pq_m, pq_k, vecs, levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
        coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, raw
      )
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, raw, written) {
          emit_err_msg(ERR_IO, "cannot write .phv file")
          return 1i32
        }
      }
      let compress: f64 = ((dim * 4usize) as f64) / (pq_m as f64)
      let mut p: usize = append_str(ob, 0usize, "demo PASS n=")
      p = append_u64_dec(ob, p, n as u64)
      p = append_str(ob, p, " dim=")
      p = append_u64_dec(ob, p, dim as u64)
      p = append_str(ob, p, " hnsw_r10=")
      p = append_fixed4(ob, p, (h_hits as f64) / ((n_q * k) as f64))
      p = append_str(ob, p, " ivfpq_r10=")
      p = append_fixed4(ob, p, (p_hits as f64) / ((n_q * k) as f64))
      p = append_str(ob, p, " compress=")
      p = append_fixed1(ob, p, compress)
      p = append_str(ob, p, "x bytes=")
      p = append_u64_dec(ob, p, written as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "search") {
      let mut idx_i: usize = 0usize
      let mut q_i: usize = 0usize
      let mut mode: u32 = MODE_HNSW
      let mut k: usize = 10usize
      let mut ef: usize = 64usize
      let mut nprobe: usize = 6usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--index") && i + 1usize < n_args { idx_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--query") && i + 1usize < n_args { q_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--mode") && i + 1usize < n_args {
          if arg_is(i + 1usize, "hnsw") { mode = MODE_HNSW }
          else if arg_is(i + 1usize, "ivfpq") { mode = MODE_IVFPQ }
          else if arg_is(i + 1usize, "exact") { mode = MODE_EXACT }
          else { emit_err_msg(ERR_BAD_ARG, "bad --mode"); return 2i32 }
          i = i + 2usize
        } else if arg_is(i, "--k") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_K as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --k"); return 2i32
          }
          k = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--ef") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_EF as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --ef"); return 2i32
          }
          ef = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--nprobe") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_NLIST as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --nprobe"); return 2i32
          }
          nprobe = v[0usize] as usize; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32
        }
      }
      if idx_i == 0usize || q_i == 0usize {
        emit_err_msg(ERR_BAD_ARG, "missing --index or --query"); return 2i32
      }

      let pl: usize = arg_get(idx_i, pbuf)
      let max_file: usize = 33554432usize
      let mut raw = alloc<u8>(max_file) in mr
      let fsz: i64 = read_file_all(pbuf, pl, raw, max_file)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read .phv file"); return 1i32 }

      let mut crc_tbl = alloc<u32>(1024usize) in mr
      crc32c_init_table(crc_tbl)
      let mut hdr = alloc<u32>(12usize) in mr
      let fsz_u: usize = fsz as usize
      if fsz_u > raw.len() { emit_err_msg(ERR_IO, "index too large"); return 1i32 }
      let rc_h: i32 = phv_validate_header(crc_tbl, raw, fsz_u, hdr)
      if rc_h != OK { emit_err_msg(rc_h, "index rejected"); return 1i32 }

      let n: usize = hdr[0usize] as usize
      let dim: usize = hdr[1usize] as usize
      let metric: u32 = hdr[2usize]
      let hnsw_m: usize = hdr[3usize] as usize
      let hnsw_m0: usize = hdr[4usize] as usize
      let max_lv: usize = hdr[6usize] as usize
      let ep: u32 = hdr[7usize]
      let nlist: usize = hdr[8usize] as usize
      let pq_m: usize = hdr[9usize] as usize
      let pq_k: usize = hdr[10usize] as usize
      let stride_u: usize = MAX_LEVELS - 1usize

      let mut vecs = alloc<f32>(n * dim) in mr
      let mut levels = alloc<u8>(n) in mr
      let mut l0_cnt = alloc<u8>(n) in mr
      let mut l0_nbrs = alloc<u32>(n * hnsw_m0) in mr
      let mut up_cnt = alloc<u8>(n * stride_u) in mr
      let mut up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in mr
      let mut coarse = alloc<f32>(nlist * dim) in mr
      let mut codebooks = alloc<f32>(pq_m * pq_k * (dim / pq_m)) in mr
      let mut ivf_offsets = alloc<u32>(nlist + 1usize) in mr
      let mut ivf_ids = alloc<u32>(n) in mr
      let mut ivf_codes = alloc<u8>(n * pq_m) in mr
      let rc_p: i32 = phv_load_payload(
        raw, hdr, vecs, levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
        coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes
      )
      if rc_p != OK { emit_err_msg(rc_p, "index payload rejected"); return 1i32 }

      // Parse query: either "seed:<u64>" or comma-separated floats
      let mut qv = alloc<f32>(dim) in mr
      let ql: usize = arg_get(q_i, pbuf)
      if qv.len() < 0usize + dim { return 1i32 }
      if ql > 5usize && pbuf[0usize] == 115u8 && pbuf[1usize] == 101u8 &&
         pbuf[2usize] == 101u8 && pbuf[3usize] == 100u8 && pbuf[4usize] == 58u8 {
        if !parse_u64_slice(pbuf, 5usize, ql - 5usize, v) {
          emit_err_msg(ERR_BAD_ARG, "bad query seed"); return 2i32
        }
        generate_query_vec(v[0usize], dim, 16usize, 20261226u64, qv, 0usize)
      } else {
        let mut f_tmp = alloc<f32>(1usize) in mr
        let mut d_cnt: usize = 0usize
        let mut tok_s: usize = 0usize
        let mut pos: usize = 0usize
        while pos <= ql {
          if pos == ql || pbuf[pos] == 44u8 {
            let rc_f: i32 = parse_f32_token(pbuf, tok_s, pos, f_tmp)
            if rc_f == ERR_NONFINITE { emit_err_msg(ERR_NONFINITE, "non-finite query vector"); return 1i32 }
            if rc_f != OK { emit_err_msg(ERR_BAD_DIM, "invalid query vector"); return 1i32 }
            if d_cnt < dim { qv[d_cnt] = f_tmp[0usize] }
            d_cnt = d_cnt + 1usize
            tok_s = pos + 1usize
          }
          pos = pos + 1usize
        }
        if d_cnt != dim {
          emit_err_msg(ERR_BAD_DIM, "query dimension mismatch"); return 1i32
        }
      }

      let k_use: usize = if k <= n { k } else { n }
      let mut out_ids = alloc<u32>(k_use) in mr
      let mut out_dists = alloc<f32>(k_use) in mr
      if qv.len() < 0usize + dim { return 1i32 }
      if out_ids.len() < 0usize + k_use { return 1i32 }
      if out_dists.len() < 0usize + k_use { return 1i32 }
      let mut got: usize = 0usize
      if mode == MODE_EXACT {
        got = exact_search_one(vecs, n, dim, metric, qv, 0usize, k_use, out_ids, out_dists, 0usize)
      } else if mode == MODE_HNSW {
        let eff: usize = if ef >= k_use { ef } else { k_use }
        let cand_cap: usize = if eff * 8usize > 512usize { eff * 8usize } else { 512usize }
        let mut vis_stamp = alloc<u32>(n) in mr
        for j in 0usize..n { vis_stamp[j] = 0u32 }
        let mut cand_d = alloc<f32>(cand_cap) in mr
        let mut cand_i = alloc<u32>(cand_cap) in mr
        let mut res_d = alloc<f32>(eff) in mr
        let mut res_i = alloc<u32>(eff) in mr
        got = hnsw_search_one(
          vecs, n, dim, metric, qv, 0usize, k_use, eff, ep, max_lv, hnsw_m, hnsw_m0,
          l0_cnt, l0_nbrs, up_cnt, up_nbrs, vis_stamp, 1u32,
          cand_d, cand_i, cand_cap, res_d, res_i, out_ids, out_dists, 0usize
        )
      } else {
        let rerank_k: usize = if k_use * 4usize > 32usize { k_use * 4usize } else { 32usize }
        let mut probe_d = alloc<f32>(nlist) in mr
        let mut probe_i = alloc<u32>(nlist) in mr
        let mut q_res = alloc<f32>(dim) in mr
        let mut lut = alloc<f32>(pq_m * pq_k) in mr
        let mut top_d = alloc<f32>(rerank_k) in mr
        let mut top_i = alloc<u32>(rerank_k) in mr
        if nlist < 1usize { return 1i32 }
        if pq_m < 1usize { return 1i32 }
        if pq_k < 2usize { return 1i32 }
        if rerank_k < k_use { return 1i32 }
        got = ivfpq_search_one(
          vecs, dim, metric, qv, 0usize, k_use, nprobe, nlist, pq_m, pq_k,
          coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, rerank_k,
          probe_d, probe_i, q_res, lut, top_d, top_i, out_ids, out_dists, 0usize
        )
      }

      let mut dig: u64 = FNV_OFFSET
      let mut p: usize = append_str(ob, 0usize, "search OK k=")
      p = append_u64_dec(ob, p, got as u64)
      p = append_str(ob, p, " top=")
      for j in 0usize..got {
        dig = fnv1a_u64(dig, out_ids[j] as u64)
        if j > 0usize { p = append_str(ob, p, ",") }
        p = append_u64_dec(ob, p, out_ids[j] as u64)
      }
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut path_i: usize = 0usize
      for i in (cmd_idx + 1usize)..n_args {
        if arg_is(i, "--no-color") { continue }
        if path_i == 0usize {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32 }
          path_i = i
        } else {
          emit_err_msg(ERR_BAD_ARG, "unexpected argument"); return 2i32
        }
      }
      if path_i == 0usize { emit_err_msg(ERR_BAD_ARG, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(path_i, pbuf)
      if !render_hnsw_ivf_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n: usize = 4096usize
      let mut n_q: usize = 2400usize
      let mut k: usize = 10usize
      let mut ef: usize = 64usize
      let mut nprobe: usize = 8usize
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--n") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] < 64u64 || v[0usize] > (MAX_N_VECS as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --n"); return 2i32
          }
          n = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--queries") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > 20000u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --queries"); return 2i32
          }
          n_q = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--k") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_K as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --k"); return 2i32
          }
          k = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--ef") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_EF as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --ef"); return 2i32
          }
          ef = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--nprobe") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 || v[0usize] > (MAX_NLIST as u64) {
            emit_err_msg(ERR_BAD_ARG, "bad --nprobe"); return 2i32
          }
          nprobe = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 {
            emit_err_msg(ERR_BAD_ARG, "bad --jobs"); return 2i32
          }
          jobs = v[0usize] as usize; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_ARG, "unknown flag"); return 2i32
        }
      }

      let dim: usize = 64usize
      let hnsw_m: usize = 12usize
      let hnsw_m0: usize = 24usize
      let ef_c: usize = 48usize
      let nlist: usize = 32usize
      let pq_m: usize = 8usize
      let pq_k: usize = 16usize
      let seed: u64 = 20261226u64
      let stride_u: usize = MAX_LEVELS - 1usize
      let eff: usize = if ef >= k { ef } else { k }

      let mut vecs = alloc<f32>(n * dim) in mr
      generate_dataset(n, dim, 32usize, seed, vecs)
      let mut queries = alloc<f32>(n_q * dim) in mr
      for qi in 0usize..n_q {
        if queries.len() >= qi * dim + dim {
          generate_query_vec(qi as u64, dim, 32usize, seed, queries, qi * dim)
        }
      }

      let mut levels = alloc<u8>(n) in mr
      let mut l0_cnt = alloc<u8>(n) in mr
      let mut l0_nbrs = alloc<u32>(n * hnsw_m0) in mr
      let mut up_cnt = alloc<u8>(n * stride_u) in mr
      let mut up_nbrs = alloc<u32>(n * stride_u * hnsw_m) in mr
      let mut meta = alloc<u32>(2usize) in mr
      if up_cnt.len() < n * (MAX_LEVELS - 1usize) { return 1i32 }
      if up_nbrs.len() < n * (MAX_LEVELS - 1usize) * hnsw_m { return 1i32 }
      hnsw_build(vecs, n, dim, METRIC_L2, hnsw_m, hnsw_m0, ef_c, seed,
                 levels, l0_cnt, l0_nbrs, up_cnt, up_nbrs, meta)
      let ep: u32 = meta[0usize]
      let max_lv: usize = meta[1usize] as usize

      let mut coarse = alloc<f32>(nlist * dim) in mr
      let mut codebooks = alloc<f32>(pq_m * pq_k * (dim / pq_m)) in mr
      let mut ivf_offsets = alloc<u32>(nlist + 1usize) in mr
      let mut ivf_ids = alloc<u32>(n) in mr
      let mut ivf_codes = alloc<u8>(n * pq_m) in mr
      ivfpq_build(vecs, n, dim, nlist, pq_m, pq_k, seed, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes)

      let mut ch_dig = alloc<u64>(BENCH_CHUNKS) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        let cand_cap: usize = if eff * 8usize > 512usize { eff * 8usize } else { 512usize }
        let rerank_k: usize = if k * 6usize > 64usize { k * 6usize } else { 64usize }
        let mut vis_stamp = alloc<u32>(n) in mr
        for j in 0usize..n { vis_stamp[j] = 0u32 }
        let mut stamp: u32 = 1u32
        let mut cand_d = alloc<f32>(cand_cap) in mr
        let mut cand_i = alloc<u32>(cand_cap) in mr
        let mut res_d = alloc<f32>(eff) in mr
        let mut res_i = alloc<u32>(eff) in mr
        let mut probe_d = alloc<f32>(nlist) in mr
        let mut probe_i = alloc<u32>(nlist) in mr
        let mut q_res = alloc<f32>(dim) in mr
        let mut lut = alloc<f32>(pq_m * pq_k) in mr
        let mut top_d = alloc<f32>(rerank_k) in mr
        let mut top_i = alloc<u32>(rerank_k) in mr
        let mut h_ids = alloc<u32>(k) in mr
        let mut h_dists = alloc<f32>(k) in mr
        let mut p_ids = alloc<u32>(k) in mr
        let mut p_dists = alloc<f32>(k) in mr
        let ch_sz: usize = (n_q + BENCH_CHUNKS - 1usize) / BENCH_CHUNKS
        for ch in 0usize..BENCH_CHUNKS {
          let q0: usize = ch * ch_sz
          let q1: usize = if q0 + ch_sz < n_q { q0 + ch_sz } else { n_q }
          let mut ch_h: u64 = FNV_OFFSET
          for qi in q0..q1 {
            stamp = stamp + 1u32
            if queries.len() >= (qi + 1usize) * dim {
              let qh: u64 = run_query_one_both(
                qi, vecs, n, dim, METRIC_L2, queries, k, eff, nprobe,
                ep, max_lv, hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
                nlist, pq_m, pq_k, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes,
                vis_stamp, stamp, cand_d, cand_i, cand_cap, res_d, res_i,
                probe_d, probe_i, q_res, lut, top_d, top_i, h_ids, h_dists, p_ids, p_dists
              )
              ch_h = fnv1a_u64(ch_h, qh)
            }
          }
          ch_dig[ch] = ch_h
        }
      } else {
        run_bench_par(
          n_q, vecs, n, dim, METRIC_L2, queries, k, eff, nprobe,
          ep, max_lv, hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
          nlist, pq_m, pq_k, coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, ch_dig
        )
      }
      let t1: u64 = now_ns()

      // Sample Recall@10 on first 32 queries (outside timed window)
      let sample_q: usize = if n_q < 32usize { n_q } else { 32usize }
      let mut h_hits: usize = 0usize
      let mut p_hits: usize = 0usize
      let mut vis_s = alloc<u32>(n) in mr
      for j in 0usize..n { vis_s[j] = 0u32 }
      let mut cd_s = alloc<f32>(512usize) in mr
      let mut ci_s = alloc<u32>(512usize) in mr
      let mut rd_s = alloc<f32>(eff) in mr
      let mut ri_s = alloc<u32>(eff) in mr
      let mut pd_s = alloc<f32>(nlist) in mr
      let mut pi_s = alloc<u32>(nlist) in mr
      let mut qr_s = alloc<f32>(dim) in mr
      let mut lut_s = alloc<f32>(pq_m * pq_k) in mr
      let rerank_s: usize = if k * 6usize > 64usize { k * 6usize } else { 64usize }
      let mut td_s = alloc<f32>(rerank_s) in mr
      let mut ti_s = alloc<u32>(rerank_s) in mr
      let mut gt_ids = alloc<u32>(k) in mr
      let mut gt_dists = alloc<f32>(k) in mr
      let mut pr_ids = alloc<u32>(k) in mr
      let mut pr_dists = alloc<f32>(k) in mr
      if gt_ids.len() < 0usize + k { return 1i32 }
      if gt_dists.len() < 0usize + k { return 1i32 }
      if pr_ids.len() < 0usize + k { return 1i32 }
      if pr_dists.len() < 0usize + k { return 1i32 }
      if rerank_s < k { return 1i32 }
      for qi in 0usize..sample_q {
        if queries.len() >= qi * dim + dim {
          let _ = exact_search_one(vecs, n, dim, METRIC_L2, queries, qi * dim, k, gt_ids, gt_dists, 0usize)
          let _ = hnsw_search_one(
            vecs, n, dim, METRIC_L2, queries, qi * dim, k, eff, ep, max_lv,
            hnsw_m, hnsw_m0, l0_cnt, l0_nbrs, up_cnt, up_nbrs,
            vis_s, (qi as u32) + 1u32, cd_s, ci_s, 512usize, rd_s, ri_s, pr_ids, pr_dists, 0usize
          )
          h_hits = h_hits + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
          let _ = ivfpq_search_one(
            vecs, dim, METRIC_L2, queries, qi * dim, k, nprobe, nlist, pq_m, pq_k,
            coarse, codebooks, ivf_offsets, ivf_ids, ivf_codes, rerank_s,
            pd_s, pi_s, qr_s, lut_s, td_s, ti_s, pr_ids, pr_dists, 0usize
          )
          p_hits = p_hits + recall_at_k(gt_ids, 0usize, pr_ids, 0usize, k)
        }
      }

      let mut d: u64 = FNV_OFFSET
      for ch in 0usize..BENCH_CHUNKS { d = fnv1a_u64(d, ch_dig[ch]) }
      let el_ns: u64 = t1 - t0
      let el_s: f64 = (el_ns as f64) / 1.0e9f64
      let total_searches: u64 = (n_q as u64) * 2u64
      let qps: f64 = if el_s > 0.0f64 { (total_searches as f64) / el_s } else { 0.0f64 }

      let mut p: usize = append_str(ob, 0usize, "bench n=")
      p = append_u64_dec(ob, p, n as u64)
      p = append_str(ob, p, " queries=")
      p = append_u64_dec(ob, p, total_searches)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " qps=")
      p = append_fixed1(ob, p, qps)
      p = append_str(ob, p, " hnsw_r10=")
      p = append_fixed4(ob, p, (h_hits as f64) / ((sample_q * k) as f64))
      p = append_str(ob, p, " ivfpq_r10=")
      p = append_fixed4(ob, p, (p_hits as f64) / ((sample_q * k) as f64))
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_ARG, "unknown command")
    2i32
  }
}
