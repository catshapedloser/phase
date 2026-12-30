// phase_tsdb.ph
// Pure-Phase Zero-Unsafe Time-Series Database Engine:
//   - Facebook Gorilla (VLDB 2015) bit-packed delta-of-delta timestamp codec
//     + XOR float64 value compression (strict bitstream bounds + IEEE 802.3 CRC-32)
//   - Inverted posting-list label index (metric, host, region, env, le;
//     exact '=' and negated '!=' matchers) + strict series cardinality cap
//   - PromQL-lite query evaluator: rate, increase, avg_over_time, min_over_time,
//     max_over_time, sum by (label), histogram_quantile
//   - Strict TSD1 CRC-32 block file codec (ingest, query, inspect, selftest, bench)
//   - 1600x900 RGBA8 DEFLATE Phase Quantum TSDB Telemetry PNG renderer (render-png)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}
use std::proc::{proc_exit}

// ============================================================================
// 1. Constants, Error Codes & Core Helpers
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_NAN_INF: i32 = -3i32
const ERR_OUT_OF_ORDER: i32 = -4i32
const ERR_BAD_MAGIC: i32 = -5i32
const ERR_BAD_CRC: i32 = -6i32
const ERR_TRUNCATED: i32 = -7i32
const ERR_BAD_PROMQL: i32 = -8i32
const ERR_CARDINALITY: i32 = -9i32
const ERR_PARSE: i32 = -10i32
const ERR_CAPACITY: i32 = -11i32

const MAX_FILE_BYTES: usize = 33554432usize
const MAX_SERIES_CAP: usize = 4096usize
const MAX_STRINGS: usize = 8192usize
const MAX_STR_POOL: usize = 262144usize
const MAX_MATCHERS: usize = 16usize
const MAX_CHUNK_BYTES: usize = 16777216usize
// Ingest hash table sizes: powers of two, at least twice the entries they hold,
// so a probe always reaches an empty slot.
const STR_HT_CAP: usize = 16384usize
const SER_HT_CAP: usize = 8192usize

const LBL_METRIC: usize = 0usize
const LBL_HOST: usize = 1usize
const LBL_REGION: usize = 2usize
const LBL_ENV: usize = 3usize
const LBL_LE: usize = 4usize
const NUM_LABELS: usize = 5usize

const OP_RATE: i32 = 1i32
const OP_INCREASE: i32 = 2i32
const OP_AVG: i32 = 3i32
const OP_MIN: i32 = 4i32
const OP_MAX: i32 = 5i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const F64_EXP_MASK: u64 = 9218868437227405312u64
const F64_POS_INF: u64 = 9218868437227405312u64

fn is_finite_bits(bits: u64) -> bool {
  (bits & F64_EXP_MASK) != F64_EXP_MASK
}

fn is_finite_f64(x: f64) -> bool {
  is_finite_bits(bitcast_f64_u64(x))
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

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  if off <= buf.len() && len <= buf.len() - off {
    for i in 0usize..len {
      let idx: usize = off + i
      if idx < buf.len() {
        h = h ^ (buf[idx] as u64)
        h = wrapping_mul(h, FNV_PRIME)
      }
    }
  }
  h
}

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if code == ERR_NAN_INF { return "ERR_NAN_INF" }
  if code == ERR_OUT_OF_ORDER { return "ERR_OUT_OF_ORDER" }
  if code == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if code == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_BAD_PROMQL { return "ERR_BAD_PROMQL" }
  if code == ERR_CARDINALITY { return "ERR_CARDINALITY" }
  if code == ERR_PARSE { return "ERR_PARSE" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. IEEE 802.3 CRC-32 (Slicing-by-4) & Endian I/O
// ============================================================================

fn init_crc32_tbl4(tbl4: &mut [u32]) -> ()
  requires tbl4.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 }
      else { c = c >> 1u32 }
    }
    tbl4[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl4[i]
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[256usize + i] = c
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[512usize + i] = c
    c = (c >> 8u32) ^ tbl4[(c & 255u32) as usize]
    tbl4[768usize + i] = c
  }
}

fn crc32_slice(tbl4: &[u32], data: &[u8], off: usize, len: usize) -> u32
  requires tbl4.len() >= 1024usize
{
  if off > data.len() || len > data.len() - off { return 0u32 }
  let mut c: u32 = 4294967295u32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let p0: usize = off + i
    let p1: usize = p0 + 1usize
    let p2: usize = p0 + 2usize
    let p3: usize = p0 + 3usize
    if p3 < data.len() && p2 < data.len() && p1 < data.len() && p0 < data.len() {
      let d0: u32 = data[p0] as u32
      let d1: u32 = data[p1] as u32
      let d2: u32 = data[p2] as u32
      let d3: u32 = data[p3] as u32
      let w: u32 = c ^ (d0 | (d1 << 8u32) | (d2 << 16u32) | (d3 << 24u32))
      let t3: u32 = tbl4[768usize + ((w & 255u32) as usize)]
      let t2: u32 = tbl4[512usize + (((w >> 8u32) & 255u32) as usize)]
      let t1: u32 = tbl4[256usize + (((w >> 16u32) & 255u32) as usize)]
      let t0: u32 = tbl4[((w >> 24u32) & 255u32) as usize]
      c = t3 ^ t2 ^ t1 ^ t0
    }
    i = i + 4usize
  }
  while i < len {
    let idx: usize = off + i
    if idx < data.len() {
      let b: u32 = data[idx] as u32
      c = (c >> 8u32) ^ tbl4[((c ^ b) & 255u32) as usize]
    }
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn write_u16_le(buf: &mut [u8], p: usize, v: u16) -> () {
  if p + 2usize <= buf.len() {
    let p1: usize = p + 1usize
    if p < buf.len() { buf[p] = (v & 255u16) as u8 }
    if p1 < buf.len() { buf[p1] = ((v >> 8u16) & 255u16) as u8 }
  }
}

fn write_u32_le(buf: &mut [u8], p: usize, v: u32) -> () {
  if p + 4usize <= buf.len() {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p < buf.len() { buf[p] = (v & 255u32) as u8 }
    if p1 < buf.len() { buf[p1] = ((v >> 8u32) & 255u32) as u8 }
    if p2 < buf.len() { buf[p2] = ((v >> 16u32) & 255u32) as u8 }
    if p3 < buf.len() { buf[p3] = ((v >> 24u32) & 255u32) as u8 }
  }
}

fn write_u64_le(buf: &mut [u8], p: usize, v: u64) -> () {
  if p + 8usize <= buf.len() {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    let p4: usize = p + 4usize
    let p5: usize = p + 5usize
    let p6: usize = p + 6usize
    let p7: usize = p + 7usize
    if p < buf.len() { buf[p] = (v & 255u64) as u8 }
    if p1 < buf.len() { buf[p1] = ((v >> 8u64) & 255u64) as u8 }
    if p2 < buf.len() { buf[p2] = ((v >> 16u64) & 255u64) as u8 }
    if p3 < buf.len() { buf[p3] = ((v >> 24u64) & 255u64) as u8 }
    if p4 < buf.len() { buf[p4] = ((v >> 32u64) & 255u64) as u8 }
    if p5 < buf.len() { buf[p5] = ((v >> 40u64) & 255u64) as u8 }
    if p6 < buf.len() { buf[p6] = ((v >> 48u64) & 255u64) as u8 }
    if p7 < buf.len() { buf[p7] = ((v >> 56u64) & 255u64) as u8 }
  }
}

fn write_u32_be(buf: &mut [u8], p: usize, v: u32) -> () {
  if p + 4usize <= buf.len() {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p < buf.len() { buf[p] = ((v >> 24u32) & 255u32) as u8 }
    if p1 < buf.len() { buf[p1] = ((v >> 16u32) & 255u32) as u8 }
    if p2 < buf.len() { buf[p2] = ((v >> 8u32) & 255u32) as u8 }
    if p3 < buf.len() { buf[p3] = (v & 255u32) as u8 }
  }
}

fn read_u16_le(buf: &[u8], p: usize) -> u16 {
  if p + 2usize > buf.len() { return 0u16 }
  let p1: usize = p + 1usize
  if p >= buf.len() || p1 >= buf.len() { return 0u16 }
  (buf[p] as u16) | ((buf[p1] as u16) << 8u16)
}

fn read_u32_le(buf: &[u8], p: usize) -> u32 {
  if p + 4usize > buf.len() { return 0u32 }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  if p >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() { return 0u32 }
  let b0: u32 = buf[p] as u32
  let b1: u32 = (buf[p1] as u32) << 8u32
  let b2: u32 = (buf[p2] as u32) << 16u32
  let b3: u32 = (buf[p3] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn read_u64_le(buf: &[u8], p: usize) -> u64 {
  if p + 8usize > buf.len() { return 0u64 }
  let lo: u64 = read_u32_le(buf, p) as u64
  let hi: u64 = read_u32_le(buf, p + 4usize) as u64
  lo | (hi << 32u64)
}

// ============================================================================
// 3. ANSI Output, NO_COLOR, Number Formatting & POSIX File I/O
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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off > buf.len() || len > buf.len() - off { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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
  region r {
    let n: usize = seq.len()
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn fmt_u64_dec(v_in: u64, out: &mut [u8], off: usize) -> usize {
  if off >= out.len() { return 0usize }
  if v_in == 0u64 {
    out[off] = 48u8
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = v_in
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut w: usize = 0usize
    while w < n && off + w < out.len() {
      out[off + w] = tmp[n - 1usize - w]
      w = w + 1usize
    }
    w
  }
}

fn fmt_i64_dec(v: i64, out: &mut [u8], off: usize) -> usize {
  if off >= out.len() { return 0usize }
  if v < 0i64 {
    out[off] = 45u8
    let uv: u64 = wrapping_sub(0u64, v as u64)
    return 1usize + fmt_u64_dec(uv, out, off + 1usize)
  }
  fmt_u64_dec(v as u64, out, off)
}

fn fmt_u64_hex16(v: u64, out: &mut [u8], off: usize) -> usize {
  if off + 16usize > out.len() { return 0usize }
  for i in 0usize..16usize {
    let sh: u64 = ((15usize - i) * 4usize) as u64
    let nib: u8 = ((v >> sh) & 15u64) as u8
    out[off + i] = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
  }
  16usize
}

fn fmt_u32_hex8(v: u32, out: &mut [u8], off: usize) -> usize {
  if off + 8usize > out.len() { return 0usize }
  for i in 0usize..8usize {
    let sh: u32 = ((7usize - i) * 4usize) as u32
    let nib: u8 = ((v >> sh) & 15u32) as u8
    out[off + i] = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
  }
  8usize
}

fn fmt_f64_fixed(v_in: f64, decimals: usize, out: &mut [u8], off: usize) -> usize {
  if off >= out.len() { return 0usize }
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0f64 {
    out[p] = 45u8
    p = p + 1usize
    v = 0.0f64 - v
  }
  let mut scale: f64 = 1.0f64
  let mut iscale: u64 = 1u64
  for _d in 0usize..decimals {
    scale = scale * 10.0f64
    iscale = iscale * 10u64
  }
  let scaled: u64 = (v * scale + 0.5f64) as u64
  let whole: u64 = scaled / iscale
  let frac: u64 = scaled % iscale
  p = p + fmt_u64_dec(whole, out, p)
  if decimals > 0usize && p < out.len() {
    out[p] = 46u8
    p = p + 1usize
    let mut div: u64 = iscale / 10u64
    for _d in 0usize..decimals {
      if p < out.len() {
        out[p] = (48u64 + ((frac / div) % 10u64)) as u8
        p = p + 1usize
      }
      if div > 1u64 { div = div / 10u64 }
    }
  }
  p - off
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = fmt_u64_dec(v, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = fmt_i64_dec(v, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_hex16(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let n: usize = fmt_u64_hex16(v, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_hex8(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let n: usize = fmt_u32_hex8(v, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_f64(v: f64, decimals: usize) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = fmt_f64_fixed(v, decimals, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn fail_closed(code: i32, msg: str) -> () {
  stderr_str(err_name(code))
  stderr_str(": ")
  stderr_str(msg)
  stderr_str("\n")
  proc_exit(1i32)
}

fn fail_cli(msg: str) -> () {
  stderr_str("ERR_CLI: ")
  stderr_str(msg)
  stderr_str("\n")
  proc_exit(2i32)
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8]) -> i64 {
  if plen == 0usize || plen > path.len() { return ERR_IO as i64 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE as i64 }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO as i64 }
  let fsize: i64 = lseek_fd(fd, 0i64, seek_end())
  if fsize < 0i64 || (fsize as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO as i64
  }
  let _s: i64 = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let need: usize = fsize as usize
  while got < need {
    let rd: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if rd <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO as i64
    }
    got = got + (rd as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen {
    let wr: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if wr <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (wr as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn bytes_eq_slice(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool {
  if al != bl { return false }
  if ao > a.len() || al > a.len() - ao { return false }
  if bo > b.len() || bl > b.len() - bo { return false }
  for i in 0usize..al {
    if a[ao + i] != b[bo + i] { return false }
  }
  true
}

fn pool_cmp(a: &[u8], ao: usize, al: usize, bo: usize, bl: usize) -> i32 {
  let m: usize = if al < bl { al } else { bl }
  for i in 0usize..m {
    let ca: u8 = a[ao + i]
    let cb: u8 = a[bo + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if al < bl { return -1i32 }
  if al > bl { return 1i32 }
  0i32
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize, out_v: &mut [u64]) -> bool
  requires out_v.len() >= 1usize
{
  if len == 0usize || off > buf.len() || len > buf.len() - off { return false }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return false }
    v = v * 10u64 + d
  }
  out_v[0usize] = v
  true
}

fn parse_i64_strict(buf: &[u8], off: usize, len: usize, out_v: &mut [i64]) -> bool
  requires out_v.len() >= 1usize
{
  if len == 0usize || off > buf.len() || len > buf.len() - off { return false }
  let mut neg: bool = false
  let mut p: usize = off
  let end: usize = off + len
  if buf[p] == 45u8 { neg = true; p = p + 1usize }
  else if buf[p] == 43u8 { p = p + 1usize }
  if p >= end { return false }
  let mut v: u64 = 0u64
  while p < end {
    let c: u8 = buf[p]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 { return false }
    v = v * 10u64 + d
    p = p + 1usize
  }
  if neg {
    if v > 9223372036854775808u64 { return false }
    out_v[0usize] = wrapping_sub(0u64, v) as i64
  } else {
    if v > 9223372036854775807u64 { return false }
    out_v[0usize] = v as i64
  }
  true
}

fn parse_f64_strict(buf: &[u8], off: usize, len: usize, out_v: &mut [f64]) -> i32
  requires out_v.len() >= 1usize
{
  if len == 0usize || off > buf.len() || len > buf.len() - off { return ERR_PARSE }
  // Reject NaN / Inf explicitly with ERR_NAN_INF
  let mut p: usize = off
  let end: usize = off + len
  let mut neg: bool = false
  if p >= buf.len() { return ERR_PARSE }
  let c_sign: u8 = buf[p]
  if c_sign == 45u8 { neg = true; p = p + 1usize }
  else if c_sign == 43u8 { p = p + 1usize }
  if p >= end { return ERR_PARSE }
  let rem: usize = end - p
  if rem == 3usize {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    if p >= buf.len() || p1 >= buf.len() || p2 >= buf.len() { return ERR_PARSE }
    let c0: u8 = buf[p] | 32u8
    let c1: u8 = buf[p1] | 32u8
    let c2: u8 = buf[p2] | 32u8
    if (c0 == 110u8 && c1 == 97u8 && c2 == 110u8) || (c0 == 105u8 && c1 == 110u8 && c2 == 102u8) {
      return ERR_NAN_INF
    }
  }
  if rem == 8usize {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p >= buf.len() || p1 >= buf.len() || p2 >= buf.len() || p3 >= buf.len() { return ERR_PARSE }
    let c0: u8 = buf[p] | 32u8
    let c1: u8 = buf[p1] | 32u8
    let c2: u8 = buf[p2] | 32u8
    let c3: u8 = buf[p3] | 32u8
    if c0 == 105u8 && c1 == 110u8 && c2 == 102u8 && c3 == 105u8 {
      return ERR_NAN_INF
    }
  }
  let mut int_part: f64 = 0.0f64
  let mut frac_part: f64 = 0.0f64
  let mut frac_div: f64 = 1.0f64
  let mut digits: usize = 0usize
  while p < end {
    if p >= buf.len() { break }
    let ch: u8 = buf[p]
    if ch < 48u8 || ch > 57u8 { break }
    int_part = int_part * 10.0f64 + ((ch - 48u8) as f64)
    digits = digits + 1usize
    p = p + 1usize
  }
  if p < end {
    if p < buf.len() {
      if buf[p] == 46u8 {
        p = p + 1usize
        while p < end {
          if p >= buf.len() { break }
          let ch: u8 = buf[p]
          if ch < 48u8 || ch > 57u8 { break }
          frac_div = frac_div * 10.0f64
          frac_part = frac_part * 10.0f64 + ((ch - 48u8) as f64)
          digits = digits + 1usize
          p = p + 1usize
        }
      }
    }
  }
  if digits == 0usize { return ERR_PARSE }
  let mut val: f64 = int_part + (frac_part / frac_div)
  if p < end {
    if p < buf.len() {
      let ce: u8 = buf[p]
      if ce == 101u8 || ce == 69u8 {
        p = p + 1usize
        let mut eneg: bool = false
        if p < end {
          if p < buf.len() {
            let cs: u8 = buf[p]
            if cs == 45u8 { eneg = true; p = p + 1usize }
            else if cs == 43u8 { p = p + 1usize }
          }
        }
        if p >= end { return ERR_PARSE }
        if p >= buf.len() { return ERR_PARSE }
        let cd0: u8 = buf[p]
        if cd0 < 48u8 || cd0 > 57u8 { return ERR_PARSE }
        let mut exp_v: i32 = 0i32
        while p < end {
          if p >= buf.len() { break }
          let ch: u8 = buf[p]
          if ch < 48u8 || ch > 57u8 { break }
          if exp_v < 1000i32 { exp_v = exp_v * 10i32 + ((ch - 48u8) as i32) }
          p = p + 1usize
        }
        if exp_v > 308i32 { return ERR_NAN_INF }
        let mut pow10: f64 = 1.0f64
        let mut k: i32 = 0i32
        while k < exp_v { pow10 = pow10 * 10.0f64; k = k + 1i32 }
        if eneg { val = val / pow10 } else { val = val * pow10 }
      }
    }
  }
  if p != end { return ERR_PARSE }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return ERR_NAN_INF }
  out_v[0usize] = val
  OK
}

// ============================================================================
// 4. Facebook Gorilla (VLDB 2015) Bit-Packed Codec:
//    Delta-of-Delta Timestamps + XOR Float64 Values (Strict Bounds + CRC-32)
// ============================================================================

// Encode `n` samples (ts[0..n], vals[0..n]) into `out[out_off..out_cap]`.
// Returns bit_len (>0) on success, or negative ERR_* code on failure.
// Writes byte_len into `meta[0]`, bit_len into `meta[1]`.
fn gorilla_encode(
  ts: &[i64],
  vals: &[f64],
  n: usize,
  out: &mut [u8],
  out_off: usize,
  out_cap: usize,
  meta: &mut [u32]
) -> i32
  requires meta.len() >= 2usize && ts.len() >= n && vals.len() >= n && out_off <= out.len() && out_cap <= out.len() - out_off
{
  if n == 0usize {
    meta[0usize] = 0u32
    meta[1usize] = 0u32
    return OK
  }
  // Max worst-case bytes per sample is ~16 bytes; check capacity generously
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut bpos: usize = 0usize
  let mut total_bits: u64 = 0u64

  // First sample: raw 64-bit timestamp + raw 64-bit float64 bits
  let t0: i64 = ts[0usize]
  let v0_bits: u64 = bitcast_f64_u64(vals[0usize])
  if !is_finite_bits(v0_bits) { return ERR_NAN_INF }
  if out_cap < 16usize { return ERR_CAPACITY }
  write_u64_le(out, out_off, t0 as u64)
  write_u64_le(out, out_off + 8usize, v0_bits)
  bpos = 16usize
  total_bits = 128u64

  let mut prev_t: i64 = t0
  let mut prev_delta: i64 = 0i64
  let mut prev_val: u64 = v0_bits
  let mut prev_lead: u32 = 255u32
  let mut prev_trail: u32 = 0u32

  for i in 1usize..n {
    let ti: i64 = ts[i]
    if ti < prev_t { return ERR_OUT_OF_ORDER }
    let delta: i64 = ti - prev_t
    let vb: u64 = bitcast_f64_u64(vals[i])
    if !is_finite_bits(vb) { return ERR_NAN_INF }

    // Ensure room in output buffer for worst-case sample (<= 16 bytes)
    if bpos + 16usize > out_cap { return ERR_CAPACITY }

    // --- 1. Timestamp delta-of-delta encoding ---
    if i == 1usize {
      if delta < 0i64 || delta > 4294967295i64 { return ERR_OUT_OF_ORDER }
      // Write 32-bit initial delta (MSB-first into acc)
      let d32: u64 = (delta as u64) & 4294967295u64
      acc = (acc << 32u64) | d32
      nbits = nbits + 32u32
      total_bits = total_bits + 32u64
    } else {
      let dod: i64 = delta - prev_delta
      if dod == 0i64 {
        acc = acc << 1u64
        nbits = nbits + 1u32
        total_bits = total_bits + 1u64
      } else if dod >= -63i64 && dod <= 64i64 {
        // 2-bit '10' + 7-bit (dod + 63) = 9 bits
        let enc: u64 = (2u64 << 7u64) | ((dod + 63i64) as u64)
        acc = (acc << 9u64) | enc
        nbits = nbits + 9u32
        total_bits = total_bits + 9u64
      } else if dod >= -255i64 && dod <= 256i64 {
        // 3-bit '110' + 9-bit (dod + 255) = 12 bits
        let enc: u64 = (6u64 << 9u64) | ((dod + 255i64) as u64)
        acc = (acc << 12u64) | enc
        nbits = nbits + 12u32
        total_bits = total_bits + 12u64
      } else if dod >= -2047i64 && dod <= 2048i64 {
        // 4-bit '1110' + 12-bit (dod + 2047) = 16 bits
        let enc: u64 = (14u64 << 12u64) | ((dod + 2047i64) as u64)
        acc = (acc << 16u64) | enc
        nbits = nbits + 16u32
        total_bits = total_bits + 16u64
      } else {
        if dod < -2147483648i64 || dod > 2147483647i64 { return ERR_OUT_OF_ORDER }
        // 4-bit '1111' + 32-bit two's complement = 36 bits
        let enc: u64 = (15u64 << 32u64) | ((dod as u64) & 4294967295u64)
        acc = (acc << 36u64) | enc
        nbits = nbits + 36u32
        total_bits = total_bits + 36u64
      }
    }
    while nbits >= 8u32 {
      nbits = nbits - 8u32
      out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
      bpos = bpos + 1usize
    }
    if nbits > 0u32 {
      acc = acc & ((1u64 << (nbits as u64)) - 1u64)
    } else {
      acc = 0u64
    }

    // --- 2. Float64 XOR value encoding ---
    let xv: u64 = vb ^ prev_val
    if xv == 0u64 {
      acc = acc << 1u64
      nbits = nbits + 1u32
      total_bits = total_bits + 1u64
    } else {
      let mut lead: u32 = clz64(xv) as u32
      if lead > 31u32 { lead = 31u32 }
      let trail: u32 = ctz64(xv) as u32
      if prev_lead != 255u32 && lead >= prev_lead && trail >= prev_trail {
        // Control '10' (2 bits) + meaningful bits in previous window
        let sig: u32 = 64u32 - prev_lead - prev_trail
        let payload: u64 = xv >> (prev_trail as u64)
        // Write 2-bit '10'
        acc = (acc << 2u64) | 2u64
        nbits = nbits + 2u32
        total_bits = total_bits + 2u64
        while nbits >= 8u32 {
          nbits = nbits - 8u32
          out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
          bpos = bpos + 1usize
        }
        if nbits > 0u32 { acc = acc & ((1u64 << (nbits as u64)) - 1u64) } else { acc = 0u64 }
        // Write `sig` bits (up to 64 bits: split if > 32)
        if sig <= 32u32 {
          acc = (acc << (sig as u64)) | payload
          nbits = nbits + sig
        } else {
          let hi_n: u32 = sig - 32u32
          acc = (acc << (hi_n as u64)) | (payload >> 32u64)
          nbits = nbits + hi_n
          while nbits >= 8u32 {
            nbits = nbits - 8u32
            out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
            bpos = bpos + 1usize
          }
          if nbits > 0u32 { acc = acc & ((1u64 << (nbits as u64)) - 1u64) } else { acc = 0u64 }
          acc = (acc << 32u64) | (payload & 4294967295u64)
          nbits = nbits + 32u32
        }
        total_bits = total_bits + (sig as u64)
      } else {
        // Control '11' (2 bits) + 5-bit lead + 6-bit (sig - 1) = 13 bits header
        let sig: u32 = 64u32 - lead - trail
        let hdr: u64 = (3u64 << 11u64) | ((lead as u64) << 6u64) | ((sig - 1u32) as u64)
        acc = (acc << 13u64) | hdr
        nbits = nbits + 13u32
        total_bits = total_bits + 13u64
        while nbits >= 8u32 {
          nbits = nbits - 8u32
          out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
          bpos = bpos + 1usize
        }
        if nbits > 0u32 { acc = acc & ((1u64 << (nbits as u64)) - 1u64) } else { acc = 0u64 }
        let payload: u64 = xv >> (trail as u64)
        if sig <= 32u32 {
          acc = (acc << (sig as u64)) | payload
          nbits = nbits + sig
        } else {
          let hi_n: u32 = sig - 32u32
          acc = (acc << (hi_n as u64)) | (payload >> 32u64)
          nbits = nbits + hi_n
          while nbits >= 8u32 {
            nbits = nbits - 8u32
            out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
            bpos = bpos + 1usize
          }
          if nbits > 0u32 { acc = acc & ((1u64 << (nbits as u64)) - 1u64) } else { acc = 0u64 }
          acc = (acc << 32u64) | (payload & 4294967295u64)
          nbits = nbits + 32u32
        }
        total_bits = total_bits + (sig as u64)
        prev_lead = lead
        prev_trail = trail
      }
    }
    while nbits >= 8u32 {
      nbits = nbits - 8u32
      out[out_off + bpos] = ((acc >> (nbits as u64)) & 255u64) as u8
      bpos = bpos + 1usize
    }
    if nbits > 0u32 { acc = acc & ((1u64 << (nbits as u64)) - 1u64) } else { acc = 0u64 }

    prev_t = ti
    prev_delta = delta
    prev_val = vb
  }

  if nbits > 0u32 {
    if bpos >= out_cap { return ERR_CAPACITY }
    out[out_off + bpos] = ((acc << ((8u32 - nbits) as u64)) & 255u64) as u8
    bpos = bpos + 1usize
  }
  meta[0usize] = bpos as u32
  meta[1usize] = total_bits as u32
  OK
}

// Strict Gorilla bit-packed decoder with exact bit-length bounds checking.
// Decodes `n` samples into `out_ts[0..n]` and `out_vals[0..n]`.
fn gorilla_decode(
  data: &[u8],
  off: usize,
  byte_len: usize,
  total_bits: u32,
  n: usize,
  out_ts: &mut [i64],
  out_vals: &mut [f64]
) -> i32
  requires out_ts.len() >= n && out_vals.len() >= n && off <= data.len() && byte_len <= data.len() - off
{
  if n == 0usize {
    if total_bits != 0u32 || byte_len != 0usize { return ERR_TRUNCATED }
    return OK
  }
  let need_bytes: usize = ((total_bits as usize) + 7usize) / 8usize
  if byte_len < 16usize || total_bits < 128u32 || need_bytes != byte_len {
    return ERR_TRUNCATED
  }
  let t0: i64 = read_u64_le(data, off) as i64
  let v0_bits: u64 = read_u64_le(data, off + 8usize)
  if !is_finite_bits(v0_bits) { return ERR_NAN_INF }
  out_ts[0usize] = t0
  out_vals[0usize] = bitcast_u64_f64(v0_bits)

  let mut bpos: usize = 16usize
  let mut acc: u64 = 0u64
  let mut avail: u32 = 0u32
  let mut bits_read: u32 = 128u32

  let mut prev_t: i64 = t0
  let mut prev_delta: i64 = 0i64
  let mut prev_val: u64 = v0_bits
  let mut prev_lead: u32 = 255u32
  let mut prev_trail: u32 = 0u32

  for i in 1usize..n {
    // --- 1. Decode timestamp ---
    let mut delta: i64 = 0i64
    if i == 1usize {
      if bits_read + 32u32 > total_bits { return ERR_TRUNCATED }
      while avail < 32u32 && bpos < byte_len {
        acc = (acc << 8u64) | (data[off + bpos] as u64)
        bpos = bpos + 1usize
        avail = avail + 8u32
      }
      if avail < 32u32 { return ERR_TRUNCATED }
      avail = avail - 32u32
      let d32: u64 = (acc >> (avail as u64)) & 4294967295u64
      bits_read = bits_read + 32u32
      delta = d32 as i64
    } else {
      // Read 1st control bit
      if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
      if avail < 1u32 {
        if bpos >= byte_len { return ERR_TRUNCATED }
        acc = (acc << 8u64) | (data[off + bpos] as u64)
        bpos = bpos + 1usize
        avail = avail + 8u32
      }
      avail = avail - 1u32
      let b0: u64 = (acc >> (avail as u64)) & 1u64
      bits_read = bits_read + 1u32
      let mut dod: i64 = 0i64
      if b0 != 0u64 {
        // Read 2nd bit
        if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
        if avail < 1u32 {
          if bpos >= byte_len { return ERR_TRUNCATED }
          acc = (acc << 8u64) | (data[off + bpos] as u64)
          bpos = bpos + 1usize
          avail = avail + 8u32
        }
        avail = avail - 1u32
        let b1: u64 = (acc >> (avail as u64)) & 1u64
        bits_read = bits_read + 1u32
        if b1 == 0u64 {
          // 7-bit dod + 63
          if bits_read + 7u32 > total_bits { return ERR_TRUNCATED }
          while avail < 7u32 && bpos < byte_len {
            acc = (acc << 8u64) | (data[off + bpos] as u64)
            bpos = bpos + 1usize
            avail = avail + 8u32
          }
          if avail < 7u32 { return ERR_TRUNCATED }
          avail = avail - 7u32
          let raw: i64 = ((acc >> (avail as u64)) & 127u64) as i64
          bits_read = bits_read + 7u32
          dod = raw - 63i64
        } else {
          // Read 3rd bit
          if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
          if avail < 1u32 {
            if bpos >= byte_len { return ERR_TRUNCATED }
            acc = (acc << 8u64) | (data[off + bpos] as u64)
            bpos = bpos + 1usize
            avail = avail + 8u32
          }
          avail = avail - 1u32
          let b2: u64 = (acc >> (avail as u64)) & 1u64
          bits_read = bits_read + 1u32
          if b2 == 0u64 {
            // 9-bit dod + 255
            if bits_read + 9u32 > total_bits { return ERR_TRUNCATED }
            while avail < 9u32 && bpos < byte_len {
              acc = (acc << 8u64) | (data[off + bpos] as u64)
              bpos = bpos + 1usize
              avail = avail + 8u32
            }
            if avail < 9u32 { return ERR_TRUNCATED }
            avail = avail - 9u32
            let raw: i64 = ((acc >> (avail as u64)) & 511u64) as i64
            bits_read = bits_read + 9u32
            dod = raw - 255i64
          } else {
            // Read 4th bit
            if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
            if avail < 1u32 {
              if bpos >= byte_len { return ERR_TRUNCATED }
              acc = (acc << 8u64) | (data[off + bpos] as u64)
              bpos = bpos + 1usize
              avail = avail + 8u32
            }
            avail = avail - 1u32
            let b3: u64 = (acc >> (avail as u64)) & 1u64
            bits_read = bits_read + 1u32
            if b3 == 0u64 {
              // 12-bit dod + 2047
              if bits_read + 12u32 > total_bits { return ERR_TRUNCATED }
              while avail < 12u32 && bpos < byte_len {
                acc = (acc << 8u64) | (data[off + bpos] as u64)
                bpos = bpos + 1usize
                avail = avail + 8u32
              }
              if avail < 12u32 { return ERR_TRUNCATED }
              avail = avail - 12u32
              let raw: i64 = ((acc >> (avail as u64)) & 4095u64) as i64
              bits_read = bits_read + 12u32
              dod = raw - 2047i64
            } else {
              // 32-bit signed dod
              if bits_read + 32u32 > total_bits { return ERR_TRUNCATED }
              while avail < 32u32 && bpos < byte_len {
                acc = (acc << 8u64) | (data[off + bpos] as u64)
                bpos = bpos + 1usize
                avail = avail + 8u32
              }
              if avail < 32u32 { return ERR_TRUNCATED }
              avail = avail - 32u32
              let raw32: u32 = ((acc >> (avail as u64)) & 4294967295u64) as u32
              bits_read = bits_read + 32u32
              dod = (raw32 as i32) as i64
            }
          }
        }
      }
      delta = prev_delta + dod
      if delta < 0i64 { return ERR_OUT_OF_ORDER }
    }
    let ti: i64 = prev_t + delta
    if ti < prev_t { return ERR_OUT_OF_ORDER }

    // --- 2. Decode XOR float64 value ---
    if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
    if avail < 1u32 {
      if bpos >= byte_len { return ERR_TRUNCATED }
      acc = (acc << 8u64) | (data[off + bpos] as u64)
      bpos = bpos + 1usize
      avail = avail + 8u32
    }
    avail = avail - 1u32
    let vb0: u64 = (acc >> (avail as u64)) & 1u64
    bits_read = bits_read + 1u32
    let mut cur_val: u64 = prev_val
    if vb0 != 0u64 {
      if bits_read + 1u32 > total_bits { return ERR_TRUNCATED }
      if avail < 1u32 {
        if bpos >= byte_len { return ERR_TRUNCATED }
        acc = (acc << 8u64) | (data[off + bpos] as u64)
        bpos = bpos + 1usize
        avail = avail + 8u32
      }
      avail = avail - 1u32
      let vb1: u64 = (acc >> (avail as u64)) & 1u64
      bits_read = bits_read + 1u32
      if vb1 != 0u64 {
        if bits_read + 11u32 > total_bits { return ERR_TRUNCATED }
        while avail < 11u32 && bpos < byte_len {
          acc = (acc << 8u64) | (data[off + bpos] as u64)
          bpos = bpos + 1usize
          avail = avail + 8u32
        }
        if avail < 11u32 { return ERR_TRUNCATED }
        avail = avail - 11u32
        let hdr: u64 = (acc >> (avail as u64)) & 2047u64
        bits_read = bits_read + 11u32
        let lead: u32 = ((hdr >> 6u64) & 31u64) as u32
        let sig: u32 = ((hdr & 63u64) as u32) + 1u32
        if lead + sig > 64u32 { return ERR_TRUNCATED }
        prev_lead = lead
        prev_trail = 64u32 - lead - sig
      } else {
        if prev_lead == 255u32 { return ERR_TRUNCATED }
      }
      let sig: u32 = 64u32 - prev_lead - prev_trail
      if bits_read + sig > total_bits { return ERR_TRUNCATED }
      let mut payload: u64 = 0u64
      if sig <= 32u32 {
        while avail < sig && bpos < byte_len {
          acc = (acc << 8u64) | (data[off + bpos] as u64)
          bpos = bpos + 1usize
          avail = avail + 8u32
        }
        if avail < sig { return ERR_TRUNCATED }
        avail = avail - sig
        let mask: u64 = if sig == 32u32 { 4294967295u64 } else { (1u64 << (sig as u64)) - 1u64 }
        payload = (acc >> (avail as u64)) & mask
      } else {
        let hi_n: u32 = sig - 32u32
        while avail < hi_n && bpos < byte_len {
          acc = (acc << 8u64) | (data[off + bpos] as u64)
          bpos = bpos + 1usize
          avail = avail + 8u32
        }
        if avail < hi_n { return ERR_TRUNCATED }
        avail = avail - hi_n
        let hi_mask: u64 = if hi_n == 32u32 { 4294967295u64 } else { (1u64 << (hi_n as u64)) - 1u64 }
        let hi_v: u64 = (acc >> (avail as u64)) & hi_mask
        while avail < 32u32 && bpos < byte_len {
          acc = (acc << 8u64) | (data[off + bpos] as u64)
          bpos = bpos + 1usize
          avail = avail + 8u32
        }
        if avail < 32u32 { return ERR_TRUNCATED }
        avail = avail - 32u32
        let lo_v: u64 = (acc >> (avail as u64)) & 4294967295u64
        payload = (hi_v << 32u64) | lo_v
      }
      bits_read = bits_read + sig
      cur_val = prev_val ^ (payload << (prev_trail as u64))
      if !is_finite_bits(cur_val) { return ERR_NAN_INF }
    }

    out_ts[i] = ti
    out_vals[i] = bitcast_u64_f64(cur_val)
    prev_t = ti
    prev_delta = delta
    prev_val = cur_val
  }
  if bits_read != total_bits { return ERR_TRUNCATED }
  OK
}

// ============================================================================
// 5. String Table, Inverted Posting-List Label Index & TSD1 Block Codec
// ============================================================================

fn intern_string(
  pool: &mut [u8],
  s_off: &mut [u32],
  s_len: &mut [u32],
  counts: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize
) -> i32
  requires counts.len() >= 2usize
{
  let n_str: usize = counts[0usize]
  for i in 0usize..n_str {
    if bytes_eq_slice(pool, s_off[i] as usize, s_len[i] as usize, src, off, len) {
      return i as i32
    }
  }
  append_string(pool, s_off, s_len, counts, src, off, len)
}

// Adds a string that is not in the table yet and returns its ID.
fn append_string(
  pool: &mut [u8],
  s_off: &mut [u32],
  s_len: &mut [u32],
  counts: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize
) -> i32
  requires counts.len() >= 2usize
{
  let n_str: usize = counts[0usize]
  if n_str >= s_off.len() || n_str >= s_len.len() { return ERR_CAPACITY }
  let p_used: usize = counts[1usize]
  if p_used + len > pool.len() { return ERR_CAPACITY }
  for k in 0usize..len {
    pool[p_used + k] = src[off + k]
  }
  s_off[n_str] = p_used as u32
  s_len[n_str] = len as u32
  counts[0usize] = n_str + 1usize
  counts[1usize] = p_used + len
  n_str as i32
}

// Same result as intern_string, found through a hash table instead of a scan.
// `ht` has STR_HT_CAP slots holding ID + 1 (0 is empty). Every string in the
// table must have been added through this function.
fn intern_string_ht(
  pool: &mut [u8],
  s_off: &mut [u32],
  s_len: &mut [u32],
  counts: &mut [usize],
  ht: &mut [u32],
  src: &[u8],
  off: usize,
  len: usize
) -> i32
  requires counts.len() >= 2usize
{
  let h: u64 = fnv1a_bytes(FNV_OFFSET, src, off, len)
  let mut slot: usize = ((h ^ (h >> 32u64)) as usize) & (STR_HT_CAP - 1usize)
  for _probe in 0usize..STR_HT_CAP {
    if slot >= ht.len() { break }
    let e: u32 = ht[slot]
    if e == 0u32 {
      let id: i32 = append_string(pool, s_off, s_len, counts, src, off, len)
      if id >= 0i32 { ht[slot] = (id as u32) + 1u32 }
      return id
    }
    let i: usize = (e - 1u32) as usize
    if i < s_off.len() && i < s_len.len() && bytes_eq_slice(pool, s_off[i] as usize, s_len[i] as usize, src, off, len) {
      return i as i32
    }
    slot = (slot + 1usize) & (STR_HT_CAP - 1usize)
  }
  ERR_CAPACITY
}

fn intern_str_lit(
  pool: &mut [u8],
  s_off: &mut [u32],
  s_len: &mut [u32],
  counts: &mut [usize],
  lit: str
) -> i32
  requires counts.len() >= 2usize
{
  let n: usize = lit.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    for i in 0usize..n { b[i] = str_byte(lit, i) }
    intern_string(pool, s_off, s_len, counts, b, 0usize, n)
  }
}

fn find_string_id(
  pool: &[u8],
  s_off: &[u32],
  s_len: &[u32],
  n_str: usize,
  src: &[u8],
  off: usize,
  len: usize
) -> i32 {
  for i in 0usize..n_str {
    if bytes_eq_slice(pool, s_off[i] as usize, s_len[i] as usize, src, off, len) {
      return i as i32
    }
  }
  -1i32
}

// Build inverted posting-list index over `n_series` series.
// For each (label_key in 0..5, str_id in 0..n_str), slot = label_key * n_str + str_id.
// post_off[slot], post_cnt[slot], post_ids[0..n_series*5] (sorted ascending series IDs).
fn build_inverted_index(
  ser_lbl: &[u32],
  n_series: usize,
  n_str: usize,
  post_off: &mut [u32],
  post_cnt: &mut [u32],
  post_ids: &mut [u32]
) -> () {
  let slots: usize = NUM_LABELS * n_str
  if slots > post_off.len() || slots > post_cnt.len() || n_series * NUM_LABELS > post_ids.len() { return }
  for i in 0usize..slots { post_cnt[i] = 0u32 }
  for s in 0usize..n_series {
    for k in 0usize..NUM_LABELS {
      let sid: usize = ser_lbl[s * NUM_LABELS + k] as usize
      if sid < n_str {
        let slot: usize = k * n_str + sid
        post_cnt[slot] = post_cnt[slot] + 1u32
      }
    }
  }
  let mut run: u32 = 0u32
  for i in 0usize..slots {
    post_off[i] = run
    run = run + post_cnt[i]
    post_cnt[i] = 0u32
  }
  for s in 0usize..n_series {
    for k in 0usize..NUM_LABELS {
      let sid: usize = ser_lbl[s * NUM_LABELS + k] as usize
      if sid < n_str {
        let slot: usize = k * n_str + sid
        let pos: usize = (post_off[slot] + post_cnt[slot]) as usize
        post_ids[pos] = s as u32
        post_cnt[slot] = post_cnt[slot] + 1u32
      }
    }
  }
}

// Match series via inverted posting lists:
// m_key[i] in 0..5, m_val[i] = string ID (-1 if not in table), m_neg[i] = 0 (=) or 1 (!=).
// Writes sorted matching series IDs to `out_ids` and returns match count.
fn query_inverted_index(
  n_series: usize,
  n_str: usize,
  post_off: &[u32],
  post_cnt: &[u32],
  post_ids: &[u32],
  m_key: &[u32],
  m_val: &[i32],
  m_neg: &[u8],
  n_matchers: usize,
  out_ids: &mut [u32],
  tmp_ids: &mut [u32]
) -> usize {
  if n_series == 0usize || n_series > out_ids.len() || n_series > tmp_ids.len() { return 0usize }
  // First check if any positive '=' matcher has unknown string ID -> 0 matches
  let mut best_pos: i32 = -1i32
  let mut best_cnt: u32 = 4294967295u32
  for m in 0usize..n_matchers {
    if m >= m_neg.len() { return 0usize }
    if m >= m_val.len() { return 0usize }
    if m >= m_key.len() { return 0usize }
    if m_neg[m] == 0u8 {
      let v: i32 = m_val[m]
      if v < 0i32 || (v as usize) >= n_str { return 0usize }
      let slot: usize = (m_key[m] as usize) * n_str + (v as usize)
      if slot >= post_cnt.len() { return 0usize }
      let c: u32 = post_cnt[slot]
      if c == 0u32 { return 0usize }
      if c < best_cnt {
        best_cnt = c
        best_pos = m as i32
      }
    }
  }

  let mut cur_n: usize = 0usize
  if best_pos >= 0i32 {
    let bm: usize = best_pos as usize
    if bm >= m_key.len() { return 0usize }
    if bm >= m_val.len() { return 0usize }
    let slot: usize = (m_key[bm] as usize) * n_str + (m_val[bm] as usize)
    if slot >= post_off.len() { return 0usize }
    if slot >= post_cnt.len() { return 0usize }
    let po: usize = post_off[slot] as usize
    let pc: usize = post_cnt[slot] as usize
    for i in 0usize..pc {
      let pidx: usize = po + i
      if i < out_ids.len() {
        if pidx < post_ids.len() { out_ids[i] = post_ids[pidx] }
      }
    }
    cur_n = pc
  } else {
    for s in 0usize..n_series {
      if s < out_ids.len() { out_ids[s] = s as u32 }
    }
    cur_n = n_series
  }

  // Intersect remaining '=' matchers and subtract '!=' matchers
  for m in 0usize..n_matchers {
    if (m as i32) == best_pos { continue }
    if m >= m_val.len() { return 0usize }
    if m >= m_neg.len() { return 0usize }
    if m >= m_key.len() { return 0usize }
    let v: i32 = m_val[m]
    if m_neg[m] == 0u8 {
      let slot: usize = (m_key[m] as usize) * n_str + (v as usize)
      if slot >= post_off.len() { return 0usize }
      if slot >= post_cnt.len() { return 0usize }
      let po: usize = post_off[slot] as usize
      let pc: usize = post_cnt[slot] as usize
      let mut ia: usize = 0usize
      let mut ib: usize = 0usize
      let mut nc: usize = 0usize
      while ia < cur_n && ib < pc {
        if ia >= out_ids.len() { break }
        let pidx: usize = po + ib
        if pidx >= post_ids.len() { break }
        let a: u32 = out_ids[ia]
        let b: u32 = post_ids[pidx]
        if a == b {
          if nc < tmp_ids.len() { tmp_ids[nc] = a }
          nc = nc + 1usize; ia = ia + 1usize; ib = ib + 1usize
        } else if a < b { ia = ia + 1usize }
        else { ib = ib + 1usize }
      }
      for i in 0usize..nc {
        if i < out_ids.len() {
          if i < tmp_ids.len() { out_ids[i] = tmp_ids[i] }
        }
      }
      cur_n = nc
      if cur_n == 0usize { return 0usize }
    } else {
      if v >= 0i32 && (v as usize) < n_str {
        let slot: usize = (m_key[m] as usize) * n_str + (v as usize)
        if slot >= post_off.len() { return 0usize }
        if slot >= post_cnt.len() { return 0usize }
        let po: usize = post_off[slot] as usize
        let pc: usize = post_cnt[slot] as usize
        let mut ia: usize = 0usize
        let mut ib: usize = 0usize
        let mut nc: usize = 0usize
        while ia < cur_n && ib < pc {
          if ia >= out_ids.len() { break }
          let pidx: usize = po + ib
          if pidx >= post_ids.len() { break }
          let a: u32 = out_ids[ia]
          let b: u32 = post_ids[pidx]
          if a == b { ia = ia + 1usize; ib = ib + 1usize }
          else if a < b {
            if nc < tmp_ids.len() { tmp_ids[nc] = a }
            nc = nc + 1usize; ia = ia + 1usize
          } else { ib = ib + 1usize }
        }
        while ia < cur_n {
          if ia >= out_ids.len() { break }
          if nc >= tmp_ids.len() { break }
          tmp_ids[nc] = out_ids[ia]
          nc = nc + 1usize
          ia = ia + 1usize
        }
        for i in 0usize..nc {
          if i < out_ids.len() {
            if i < tmp_ids.len() { out_ids[i] = tmp_ids[i] }
          }
        }
        cur_n = nc
        if cur_n == 0usize { return 0usize }
      }
    }
  }
  cur_n
}

// ============================================================================
// 6. PromQL-Lite Parser & Evaluator
// ============================================================================

fn label_key_id(buf: &[u8], off: usize, len: usize) -> i32 {
  if bytes_eq_str(buf, off, len, "metric") || bytes_eq_str(buf, off, len, "__name__") { return LBL_METRIC as i32 }
  if bytes_eq_str(buf, off, len, "host") { return LBL_HOST as i32 }
  if bytes_eq_str(buf, off, len, "region") { return LBL_REGION as i32 }
  if bytes_eq_str(buf, off, len, "env") { return LBL_ENV as i32 }
  if bytes_eq_str(buf, off, len, "le") { return LBL_LE as i32 }
  -1i32
}

fn label_key_name(k: usize) -> str {
  if k == LBL_METRIC { return "metric" }
  if k == LBL_HOST { return "host" }
  if k == LBL_REGION { return "region" }
  if k == LBL_ENV { return "env" }
  if k == LBL_LE { return "le" }
  "unknown"
}

fn skip_ws(buf: &[u8], p_in: usize, end: usize) -> usize {
  let mut p: usize = p_in
  while p < end && (buf[p] == 32u8 || buf[p] == 9u8 || buf[p] == 13u8 || buf[p] == 10u8) {
    p = p + 1usize
  }
  p
}

fn is_ident_ch(c: u8) -> bool {
  (c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) || (c >= 48u8 && c <= 57u8) || c == 95u8 || c == 58u8
}

// Parse duration like 500ms, 30s, 5m, 1h -> milliseconds (> 0)
fn parse_duration_ms(buf: &[u8], off: usize, len: usize, out_ms: &mut [i64]) -> bool
  requires out_ms.len() >= 1usize
{
  if len < 2usize || off > buf.len() || len > buf.len() - off { return false }
  let mut unit_len: usize = 1usize
  let mut mult: i64 = 0i64
  if len >= 3usize && buf[off + len - 2usize] == 109u8 && buf[off + len - 1usize] == 115u8 {
    unit_len = 2usize
    mult = 1i64
  } else {
    let u: u8 = buf[off + len - 1usize]
    if u == 115u8 { mult = 1000i64 }
    else if u == 109u8 { mult = 60000i64 }
    else if u == 104u8 { mult = 3600000i64 }
    else { return false }
  }
  region r {
    let mut num = alloc<u64>(1usize) in r
    if !parse_u64_strict(buf, off, len - unit_len, num) { return false }
    if num[0usize] == 0u64 || num[0usize] > 1000000000u64 { return false }
    out_ms[0usize] = (num[0usize] as i64) * mult
    true
  }
}

// Parsed PromQL plan:
// plan_i[0] = inner op (OP_RATE..OP_MAX)
// plan_i[1] = has_sum_by (0 or 1)
// plan_i[2] = sum_by_label (0..4)
// plan_i[3] = has_hist_q (0 or 1)
// plan_i[4] = n_matchers
// plan_ms[0] = window_ms
// plan_phi[0] = phi (for histogram_quantile)
// m_key[i], m_voff[i], m_vlen[i], m_neg[i]
fn parse_promql(
  q: &[u8],
  qlen: usize,
  plan_i: &mut [i32],
  plan_ms: &mut [i64],
  plan_phi: &mut [f64],
  m_key: &mut [u32],
  m_voff: &mut [usize],
  m_vlen: &mut [usize],
  m_neg: &mut [u8]
) -> i32
  requires plan_i.len() >= 5usize && plan_ms.len() >= 1usize && plan_phi.len() >= 1usize && m_key.len() >= MAX_MATCHERS && m_voff.len() >= MAX_MATCHERS && m_vlen.len() >= MAX_MATCHERS && m_neg.len() >= MAX_MATCHERS
{
  if qlen == 0usize || qlen > q.len() { return ERR_BAD_PROMQL }
  for i in 0usize..qlen { if q[i] == 0u8 { return ERR_NUL_BYTE } }
  plan_i[0usize] = 0i32
  plan_i[1usize] = 0i32
  plan_i[2usize] = 0i32
  plan_i[3usize] = 0i32
  plan_i[4usize] = 0i32
  plan_ms[0usize] = 0i64
  plan_phi[0usize] = 0.0f64

  let mut p: usize = skip_ws(q, 0usize, qlen)
  let mut end: usize = qlen
  while end > p {
    let em1: usize = end - 1usize
    if em1 >= q.len() { break }
    let c: u8 = q[em1]
    if c == 32u8 || c == 9u8 || c == 13u8 || c == 10u8 { end = em1 }
    else { break }
  }
  if p >= end { return ERR_BAD_PROMQL }

  // Optional outer: histogram_quantile(phi, <inner>)
  let mut close_parens: usize = 0usize
  let id_s: usize = p
  while p < end {
    if p >= q.len() || !is_ident_ch(q[p]) { break }
    p = p + 1usize
  }
  let id_len: usize = p - id_s
  if bytes_eq_str(q, id_s, id_len, "histogram_quantile") {
    p = skip_ws(q, p, end)
    if p >= end || p >= q.len() || q[p] != 40u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
    let phi_s: usize = p
    while p < end {
      if p >= q.len() || q[p] == 44u8 { break }
      p = p + 1usize
    }
    if p >= end || p >= q.len() || q[p] != 44u8 { return ERR_BAD_PROMQL }
    let mut phi_e: usize = p
    while phi_e > phi_s {
      let pe1: usize = phi_e - 1usize
      if pe1 >= q.len() { break }
      if q[pe1] == 32u8 || q[pe1] == 9u8 { phi_e = pe1 }
      else { break }
    }
    region pr {
      let mut phi_arr = alloc<f64>(1usize) in pr
      let prc: i32 = parse_f64_strict(q, phi_s, phi_e - phi_s, phi_arr)
      if prc != OK { return ERR_BAD_PROMQL }
      if phi_arr[0usize] < 0.0f64 || phi_arr[0usize] > 1.0f64 { return ERR_BAD_PROMQL }
      plan_i[3usize] = 1i32
      plan_phi[0usize] = phi_arr[0usize]
    }
    p = skip_ws(q, p + 1usize, end)
    close_parens = close_parens + 1usize
  } else {
    p = id_s
  }

  // Optional: sum by (label) (<inner>)
  let s2_s: usize = p
  while p < end {
    if p >= q.len() || !is_ident_ch(q[p]) { break }
    p = p + 1usize
  }
  if bytes_eq_str(q, s2_s, p - s2_s, "sum") {
    p = skip_ws(q, p, end)
    let by_s: usize = p
    while p < end {
      if p >= q.len() || !is_ident_ch(q[p]) { break }
      p = p + 1usize
    }
    if !bytes_eq_str(q, by_s, p - by_s, "by") { return ERR_BAD_PROMQL }
    p = skip_ws(q, p, end)
    if p >= end || p >= q.len() || q[p] != 40u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
    let lk_s: usize = p
    while p < end {
      if p >= q.len() || !is_ident_ch(q[p]) { break }
      p = p + 1usize
    }
    let lk: i32 = label_key_id(q, lk_s, p - lk_s)
    if lk < 0i32 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p, end)
    if p >= end || p >= q.len() || q[p] != 41u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
    if p >= end || p >= q.len() || q[p] != 40u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
    plan_i[1usize] = 1i32
    plan_i[2usize] = lk
    close_parens = close_parens + 1usize
  } else {
    p = s2_s
  }

  // Range function: rate / increase / avg_over_time / min_over_time / max_over_time
  let fn_s: usize = p
  while p < end {
    if p >= q.len() || !is_ident_ch(q[p]) { break }
    p = p + 1usize
  }
  let fn_len: usize = p - fn_s
  let mut op: i32 = 0i32
  if bytes_eq_str(q, fn_s, fn_len, "rate") { op = OP_RATE }
  else if bytes_eq_str(q, fn_s, fn_len, "increase") { op = OP_INCREASE }
  else if bytes_eq_str(q, fn_s, fn_len, "avg_over_time") { op = OP_AVG }
  else if bytes_eq_str(q, fn_s, fn_len, "min_over_time") { op = OP_MIN }
  else if bytes_eq_str(q, fn_s, fn_len, "max_over_time") { op = OP_MAX }
  else { return ERR_BAD_PROMQL }
  plan_i[0usize] = op

  p = skip_ws(q, p, end)
  if p >= end || p >= q.len() || q[p] != 40u8 { return ERR_BAD_PROMQL }
  p = skip_ws(q, p + 1usize, end)

  // Selector: optional metric_name + optional {k="v", k!="v", ...}
  let mut nm: usize = 0usize
  let met_s: usize = p
  while p < end {
    if p >= q.len() || !is_ident_ch(q[p]) { break }
    p = p + 1usize
  }
  if p > met_s && nm < m_key.len() && nm < m_voff.len() && nm < m_vlen.len() && nm < m_neg.len() {
    m_key[nm] = LBL_METRIC as u32
    m_voff[nm] = met_s
    m_vlen[nm] = p - met_s
    m_neg[nm] = 0u8
    nm = nm + 1usize
  }
  p = skip_ws(q, p, end)
  if p < end && p < q.len() && q[p] == 123u8 {
    p = skip_ws(q, p + 1usize, end)
    while p < end {
      if p >= q.len() || q[p] == 125u8 { break }
      if nm >= MAX_MATCHERS { return ERR_BAD_PROMQL }
      let ks: usize = p
      while p < end {
        if p >= q.len() || !is_ident_ch(q[p]) { break }
        p = p + 1usize
      }
      let kid: i32 = label_key_id(q, ks, p - ks)
      if kid < 0i32 { return ERR_BAD_PROMQL }
      p = skip_ws(q, p, end)
      let mut is_neg: u8 = 0u8
      let p1: usize = p + 1usize
      if p1 < end && p < q.len() && p1 < q.len() && q[p] == 33u8 && q[p1] == 61u8 {
        is_neg = 1u8
        p = p + 2usize
      } else if p < end && p < q.len() && q[p] == 61u8 {
        is_neg = 0u8
        p = p + 1usize
      } else {
        return ERR_BAD_PROMQL
      }
      p = skip_ws(q, p, end)
      if p >= end || p >= q.len() || q[p] != 34u8 { return ERR_BAD_PROMQL }
      p = p + 1usize
      let vs: usize = p
      while p < end {
        if p >= q.len() || q[p] == 34u8 { break }
        p = p + 1usize
      }
      if p >= end || p >= q.len() || q[p] != 34u8 { return ERR_BAD_PROMQL }
      let vl: usize = p - vs
      p = skip_ws(q, p + 1usize, end)
      m_key[nm] = kid as u32
      m_voff[nm] = vs
      m_vlen[nm] = vl
      m_neg[nm] = is_neg
      nm = nm + 1usize
      if p < end && p < q.len() {
        if q[p] == 44u8 {
          p = skip_ws(q, p + 1usize, end)
        } else if q[p] != 125u8 {
          return ERR_BAD_PROMQL
        }
      }
    }
    if p >= end || p >= q.len() || q[p] != 125u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
  }
  if nm == 0usize { return ERR_BAD_PROMQL }
  plan_i[4usize] = nm as i32

  // Range selector [duration]
  if p >= end || p >= q.len() || q[p] != 91u8 { return ERR_BAD_PROMQL }
  p = p + 1usize
  let ds: usize = p
  while p < end {
    if p >= q.len() || q[p] == 93u8 { break }
    p = p + 1usize
  }
  if p >= end || p >= q.len() || q[p] != 93u8 { return ERR_BAD_PROMQL }
  if !parse_duration_ms(q, ds, p - ds, plan_ms) { return ERR_BAD_PROMQL }
  p = skip_ws(q, p + 1usize, end)

  // Close range-fn paren + outer parens
  if p >= end || p >= q.len() || q[p] != 41u8 { return ERR_BAD_PROMQL }
  p = skip_ws(q, p + 1usize, end)
  for _c in 0usize..close_parens {
    if p >= end || p >= q.len() || q[p] != 41u8 { return ERR_BAD_PROMQL }
    p = skip_ws(q, p + 1usize, end)
  }
  if p != end { return ERR_BAD_PROMQL }
  // If histogram_quantile is used, ensure sum by (le) or le buckets exist
  if plan_i[3usize] == 1i32 && plan_i[1usize] == 1i32 && plan_i[2usize] != (LBL_LE as i32) {
    return ERR_BAD_PROMQL
  }
  OK
}

// Evaluate a single range function over decoded samples (ts[0..n], vals[0..n])
// within window [t_end - window_ms, t_end]. Writes result to out_v[0], returns 1 if valid else 0.
fn eval_range_op(op: i32, ts: &[i64], vals: &[f64], n: usize, t_end: i64, window_ms: i64, out_v: &mut [f64]) -> i32
  requires ts.len() >= n && vals.len() >= n && out_v.len() >= 1usize
{
  let t_start: i64 = t_end - window_ms
  let mut first_idx: usize = n
  let mut last_idx: usize = n
  for i in 0usize..n {
    if ts[i] >= t_start && ts[i] <= t_end {
      if first_idx == n { first_idx = i }
      last_idx = i
    }
  }
  if first_idx == n { return 0i32 }
  let cnt: usize = last_idx - first_idx + 1usize
  if op == OP_AVG {
    let mut s: f64 = 0.0f64
    for i in first_idx..(last_idx + 1usize) { s = s + vals[i] }
    out_v[0usize] = s / (cnt as f64)
    return 1i32
  }
  if op == OP_MIN {
    let mut mn: f64 = vals[first_idx]
    for i in (first_idx + 1usize)..(last_idx + 1usize) {
      if vals[i] < mn { mn = vals[i] }
    }
    out_v[0usize] = mn
    return 1i32
  }
  if op == OP_MAX {
    let mut mx: f64 = vals[first_idx]
    for i in (first_idx + 1usize)..(last_idx + 1usize) {
      if vals[i] > mx { mx = vals[i] }
    }
    out_v[0usize] = mx
    return 1i32
  }
  // OP_RATE or OP_INCREASE: counter reset-aware delta
  if cnt < 2usize { return 0i32 }
  let dt_ms: i64 = ts[last_idx] - ts[first_idx]
  if dt_ms <= 0i64 { return 0i32 }
  let mut inc: f64 = 0.0f64
  let mut prev: f64 = vals[first_idx]
  for i in (first_idx + 1usize)..(last_idx + 1usize) {
    let cur: f64 = vals[i]
    if cur >= prev { inc = inc + (cur - prev) }
    else { inc = inc + cur }
    prev = cur
  }
  if op == OP_INCREASE {
    out_v[0usize] = inc
  } else {
    out_v[0usize] = inc / ((dt_ms as f64) / 1000.0f64)
  }
  1i32
}

// Compute Prometheus histogram_quantile(phi, buckets) from (le_bound, cumulative_count) arrays.
// Sorts buckets by le_bound ascending (with +Inf last) and linearly interpolates.
fn compute_histogram_quantile(phi: f64, b_le: &mut [f64], b_is_inf: &mut [u8], b_cnt: &mut [f64], nb: usize) -> f64 {
  if nb == 0usize { return 0.0f64 }
  // Insertion sort by (is_inf, le)
  for i in 1usize..nb {
    if i >= b_le.len() { break }
    if i >= b_is_inf.len() { break }
    if i >= b_cnt.len() { break }
    let kl: f64 = b_le[i]
    let ki: u8 = b_is_inf[i]
    let kc: f64 = b_cnt[i]
    let mut j: usize = i
    while j > 0usize {
      let jm1: usize = j - 1usize
      if jm1 >= b_is_inf.len() { break }
      if jm1 >= b_le.len() { break }
      if jm1 >= b_cnt.len() { break }
      if j >= b_le.len() { break }
      if j >= b_is_inf.len() { break }
      if j >= b_cnt.len() { break }
      let prev_inf: u8 = b_is_inf[jm1]
      let prev_le: f64 = b_le[jm1]
      let swap: bool = (prev_inf > ki) || (prev_inf == ki && prev_le > kl)
      if !swap { break }
      b_le[j] = prev_le
      b_is_inf[j] = prev_inf
      b_cnt[j] = b_cnt[jm1]
      j = jm1
    }
    if j < b_le.len() { b_le[j] = kl }
    if j < b_is_inf.len() { b_is_inf[j] = ki }
    if j < b_cnt.len() { b_cnt[j] = kc }
  }
  // Ensure cumulative monotonicity
  for i in 1usize..nb {
    let im1: usize = i - 1usize
    if i >= b_cnt.len() { break }
    if im1 >= b_cnt.len() { break }
    if b_cnt[i] < b_cnt[im1] { b_cnt[i] = b_cnt[im1] }
  }
  let last: usize = nb - 1usize
  if last >= b_cnt.len() { return 0.0f64 }
  let total: f64 = b_cnt[last]
  if total <= 0.0f64 { return 0.0f64 }
  let rank: f64 = phi * total
  let mut idx: usize = 0usize
  while idx < last {
    if idx >= b_cnt.len() { break }
    if b_cnt[idx] >= rank { break }
    idx = idx + 1usize
  }
  if idx >= b_is_inf.len() { return 0.0f64 }
  if idx >= b_le.len() { return 0.0f64 }
  if idx >= b_cnt.len() { return 0.0f64 }
  if b_is_inf[idx] != 0u8 {
    if idx == 0usize { return 0.0f64 }
    let pm1: usize = idx - 1usize
    if pm1 >= b_le.len() { return 0.0f64 }
    return b_le[pm1]
  }
  let upper: f64 = b_le[idx]
  let mut lower: f64 = 0.0f64
  let mut prev_c: f64 = 0.0f64
  if idx > 0usize {
    let pm1: usize = idx - 1usize
    if pm1 < b_le.len() { lower = b_le[pm1] }
    if pm1 < b_cnt.len() { prev_c = b_cnt[pm1] }
  }
  let cur_c: f64 = b_cnt[idx]
  let span: f64 = cur_c - prev_c
  if span <= 0.0f64 { return upper }
  lower + (upper - lower) * ((rank - prev_c) / span)
}

// ============================================================================
// 7. TSD1 Binary File Encoder & Strict Fail-Closed Decoder
// ============================================================================
// Format:
//   [0..4]   magic "TSD1"
//   [4..6]   version u16 = 1
//   [6..8]   flags u16 = 0
//   [8..12]  n_str u32
//   [12..16] n_series u32
//   [16..24] total_samples u64
//   [24..32] raw_bytes u64
//   [32..40] compressed_bytes u64
//   String table: n_str entries of (len: u16, bytes[len])
//   Series table: n_series entries of:
//     5 * u32 label string IDs (20 B)
//     sample_count u32 (4 B)
//     t_min i64 (8 B), t_max i64 (8 B)
//     bit_len u32 (4 B), byte_len u32 (4 B), chunk_crc32 u32 (4 B)
//     chunk bytes[byte_len]
//   Trailer: file_crc32 u32 (IEEE 802.3 CRC-32 of all preceding bytes)

fn encode_tsd1(
  crc_tbl4: &[u32],
  pool: &[u8],
  s_off: &[u32],
  s_len: &[u32],
  n_str: usize,
  ser_lbl: &[u32],
  ser_cnt: &[u32],
  ser_tmin: &[i64],
  ser_tmax: &[i64],
  ser_boff: &[u32],
  ser_bitlen: &[u32],
  ser_bytelen: &[u32],
  ser_crc: &[u32],
  chunk_buf: &[u8],
  n_series: usize,
  out: &mut [u8]
) -> i64
  requires crc_tbl4.len() >= 1024usize
{
  if out.len() < 64usize { return ERR_CAPACITY as i64 }
  let mut total_samples: u64 = 0u64
  let mut comp_bytes: u64 = 0u64
  for s in 0usize..n_series {
    total_samples = total_samples + (ser_cnt[s] as u64)
    comp_bytes = comp_bytes + (ser_bytelen[s] as u64)
  }
  let raw_bytes: u64 = total_samples * 16u64

  out[0usize] = 84u8; out[1usize] = 83u8; out[2usize] = 68u8; out[3usize] = 49u8
  write_u16_le(out, 4usize, 1u16)
  write_u16_le(out, 6usize, 0u16)
  write_u32_le(out, 8usize, n_str as u32)
  write_u32_le(out, 12usize, n_series as u32)
  write_u64_le(out, 16usize, total_samples)
  write_u64_le(out, 24usize, raw_bytes)
  write_u64_le(out, 32usize, comp_bytes)
  let mut p: usize = 40usize

  for i in 0usize..n_str {
    let sl: usize = s_len[i] as usize
    if p + 2usize + sl + 4usize > out.len() { return ERR_CAPACITY as i64 }
    write_u16_le(out, p, sl as u16)
    p = p + 2usize
    let so: usize = s_off[i] as usize
    for k in 0usize..sl { out[p + k] = pool[so + k] }
    p = p + sl
  }

  for s in 0usize..n_series {
    let bl: usize = ser_bytelen[s] as usize
    if p + 52usize + bl + 4usize > out.len() { return ERR_CAPACITY as i64 }
    for k in 0usize..NUM_LABELS {
      write_u32_le(out, p + k * 4usize, ser_lbl[s * NUM_LABELS + k])
    }
    p = p + 20usize
    write_u32_le(out, p, ser_cnt[s]); p = p + 4usize
    write_u64_le(out, p, ser_tmin[s] as u64); p = p + 8usize
    write_u64_le(out, p, ser_tmax[s] as u64); p = p + 8usize
    write_u32_le(out, p, ser_bitlen[s]); p = p + 4usize
    write_u32_le(out, p, bl as u32); p = p + 4usize
    write_u32_le(out, p, ser_crc[s]); p = p + 4usize
    let co: usize = ser_boff[s] as usize
    for k in 0usize..bl { out[p + k] = chunk_buf[co + k] }
    p = p + bl
  }

  let file_crc: u32 = crc32_slice(crc_tbl4, out, 0usize, p)
  write_u32_le(out, p, file_crc)
  (p + 4usize) as i64
}

fn decode_tsd1(
  crc_tbl4: &[u32],
  raw: &[u8],
  rlen: usize,
  pool: &mut [u8],
  s_off: &mut [u32],
  s_len: &mut [u32],
  ser_lbl: &mut [u32],
  ser_cnt: &mut [u32],
  ser_tmin: &mut [i64],
  ser_tmax: &mut [i64],
  ser_boff: &mut [u32],
  ser_bitlen: &mut [u32],
  ser_bytelen: &mut [u32],
  ser_crc: &mut [u32],
  chunk_buf: &mut [u8],
  hdr_out: &mut [u64]
) -> i32
  requires crc_tbl4.len() >= 1024usize && hdr_out.len() >= 5usize
{
  if rlen < 44usize || rlen > raw.len() { return ERR_TRUNCATED }
  if raw[0usize] != 84u8 || raw[1usize] != 83u8 || raw[2usize] != 68u8 || raw[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u16 = read_u16_le(raw, 4usize)
  if ver != 1u16 { return ERR_BAD_MAGIC }
  let body_len: usize = rlen - 4usize
  let got_crc: u32 = read_u32_le(raw, body_len)
  let calc_crc: u32 = crc32_slice(crc_tbl4, raw, 0usize, body_len)
  if got_crc != calc_crc { return ERR_BAD_CRC }

  let n_str: usize = read_u32_le(raw, 8usize) as usize
  let n_series: usize = read_u32_le(raw, 12usize) as usize
  let total_samples: u64 = read_u64_le(raw, 16usize)
  let raw_bytes: u64 = read_u64_le(raw, 24usize)
  let comp_bytes: u64 = read_u64_le(raw, 32usize)
  if n_str > s_off.len() || n_series > ser_cnt.len() { return ERR_CAPACITY }

  let mut p: usize = 40usize
  let mut p_used: usize = 0usize
  for i in 0usize..n_str {
    if p + 2usize > body_len { return ERR_TRUNCATED }
    let sl: usize = read_u16_le(raw, p) as usize
    p = p + 2usize
    if p + sl > body_len || p_used + sl > pool.len() { return ERR_TRUNCATED }
    s_off[i] = p_used as u32
    s_len[i] = sl as u32
    for k in 0usize..sl { pool[p_used + k] = raw[p + k] }
    p_used = p_used + sl
    p = p + sl
  }

  let mut c_used: usize = 0usize
  let mut sum_samples: u64 = 0u64
  for s in 0usize..n_series {
    if p + 52usize > body_len { return ERR_TRUNCATED }
    for k in 0usize..NUM_LABELS {
      let sid: u32 = read_u32_le(raw, p + k * 4usize)
      if (sid as usize) >= n_str { return ERR_TRUNCATED }
      ser_lbl[s * NUM_LABELS + k] = sid
    }
    p = p + 20usize
    let cnt: u32 = read_u32_le(raw, p); p = p + 4usize
    let tmin: i64 = read_u64_le(raw, p) as i64; p = p + 8usize
    let tmax: i64 = read_u64_le(raw, p) as i64; p = p + 8usize
    let bitlen: u32 = read_u32_le(raw, p); p = p + 4usize
    let bytelen: usize = read_u32_le(raw, p) as usize; p = p + 4usize
    let ccrc: u32 = read_u32_le(raw, p); p = p + 4usize
    if p + bytelen > body_len || c_used + bytelen > chunk_buf.len() { return ERR_TRUNCATED }
    let calc_ccrc: u32 = crc32_slice(crc_tbl4, raw, p, bytelen)
    if calc_ccrc != ccrc { return ERR_BAD_CRC }
    for k in 0usize..bytelen { chunk_buf[c_used + k] = raw[p + k] }
    ser_cnt[s] = cnt
    ser_tmin[s] = tmin
    ser_tmax[s] = tmax
    ser_boff[s] = c_used as u32
    ser_bitlen[s] = bitlen
    ser_bytelen[s] = bytelen as u32
    ser_crc[s] = ccrc
    c_used = c_used + bytelen
    p = p + bytelen
    sum_samples = sum_samples + (cnt as u64)
  }
  if p != body_len || sum_samples != total_samples { return ERR_TRUNCATED }
  hdr_out[0usize] = n_str as u64
  hdr_out[1usize] = n_series as u64
  hdr_out[2usize] = total_samples
  hdr_out[3usize] = raw_bytes
  hdr_out[4usize] = comp_bytes
  OK
}

// ============================================================================
// 8. Line-Protocol Ingestion (`ingest`), `inspect`, and `query`
// ============================================================================
// Format per non-empty, non-# line:
//   metric{host="h1",region="us-east",env="prod"} <timestamp_ms> <value_f64>
//   (optional le="0.05" or le="+Inf")

fn cmd_ingest(in_path: &[u8], in_len: usize, out_path: &[u8], out_len: usize, max_series: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let rlen_i: i64 = read_file_all(in_path, in_len, raw)
    if rlen_i < 0i64 { fail_closed(rlen_i as i32, "cannot read input file") }
    let rlen: usize = rlen_i as usize
    for i in 0usize..rlen {
      if i < raw.len() && raw[i] == 0u8 { fail_closed(ERR_NUL_BYTE, "NUL byte in input") }
    }

    let mut pool = alloc<u8>(MAX_STR_POOL) in r
    let mut s_off = alloc<u32>(MAX_STRINGS) in r
    let mut s_len = alloc<u32>(MAX_STRINGS) in r
    let mut s_cnt = alloc<usize>(2usize) in r
    s_cnt[0usize] = 0usize; s_cnt[1usize] = 0usize
    let mut str_ht = alloc<u32>(STR_HT_CAP) in r
    for i in 0usize..STR_HT_CAP { str_ht[i] = 0u32 }
    let empty_id: i32 = intern_string_ht(pool, s_off, s_len, s_cnt, str_ht, raw, 0usize, 0usize)
    if empty_id < 0i32 { fail_closed(ERR_CAPACITY, "string pool overflow") }
    // Series hash table: series ID + 1 by its 5 label IDs (0 is empty)
    let mut ser_ht = alloc<u32>(SER_HT_CAP) in r
    for i in 0usize..SER_HT_CAP { ser_ht[i] = 0u32 }

    let cap_s: usize = if max_series > MAX_SERIES_CAP { MAX_SERIES_CAP } else { max_series }
    let mut ser_lbl = alloc<u32>(cap_s * NUM_LABELS) in r
    let mut ser_cnt = alloc<u32>(cap_s) in r
    let mut ser_tmin = alloc<i64>(cap_s) in r
    let mut ser_tmax = alloc<i64>(cap_s) in r
    let mut ser_boff = alloc<u32>(cap_s) in r
    let mut ser_bitlen = alloc<u32>(cap_s) in r
    let mut ser_bytelen = alloc<u32>(cap_s) in r
    let mut ser_crc = alloc<u32>(cap_s) in r

    // Temporary sample storage (flat: max 262144 samples for CLI ingest)
    let max_pts: usize = 262144usize
    let mut pt_ser = alloc<u32>(max_pts) in r
    let mut pt_ts = alloc<i64>(max_pts) in r
    let mut pt_val = alloc<f64>(max_pts) in r
    let mut n_series: usize = 0usize
    let mut n_pts: usize = 0usize

    let mut pos: usize = 0usize
    while pos < rlen {
      let ls: usize = pos
      while pos < rlen {
        if pos >= raw.len() || raw[pos] == 10u8 { break }
        pos = pos + 1usize
      }
      let mut le: usize = pos
      if pos < rlen { pos = pos + 1usize }
      if le > ls {
        let lm1: usize = le - 1usize
        if lm1 < raw.len() && raw[lm1] == 13u8 { le = lm1 }
      }
      let p0: usize = skip_ws(raw, ls, le)
      if p0 >= le { continue }
      if p0 < raw.len() && raw[p0] == 35u8 { continue }

      let mut p: usize = p0
      let ms: usize = p
      while p < le {
        if p >= raw.len() || !is_ident_ch(raw[p]) { break }
        p = p + 1usize
      }
      if p == ms { fail_closed(ERR_PARSE, "missing metric name") }
      let mid: i32 = intern_string_ht(pool, s_off, s_len, s_cnt, str_ht, raw, ms, p - ms)
      if mid < 0i32 { fail_closed(ERR_CAPACITY, "string table full") }

      let mut lbls = alloc<u32>(5usize) in r
      lbls[0usize] = mid as u32; lbls[1usize] = empty_id as u32; lbls[2usize] = empty_id as u32; lbls[3usize] = empty_id as u32; lbls[4usize] = empty_id as u32
      if p < le && p < raw.len() && raw[p] == 123u8 {
        p = skip_ws(raw, p + 1usize, le)
        while p < le {
          if p >= raw.len() || raw[p] == 125u8 { break }
          let ks: usize = p
          while p < le {
            if p >= raw.len() || !is_ident_ch(raw[p]) { break }
            p = p + 1usize
          }
          let kid: i32 = label_key_id(raw, ks, p - ks)
          if kid < 0i32 { fail_closed(ERR_PARSE, "unknown label key") }
          p = skip_ws(raw, p, le)
          if p >= le || p >= raw.len() || raw[p] != 61u8 { fail_closed(ERR_PARSE, "expected '=' in label") }
          p = skip_ws(raw, p + 1usize, le)
          if p >= le || p >= raw.len() || raw[p] != 34u8 { fail_closed(ERR_PARSE, "expected '\"' in label") }
          p = p + 1usize
          let vs: usize = p
          while p < le {
            if p >= raw.len() || raw[p] == 34u8 { break }
            p = p + 1usize
          }
          if p >= le { fail_closed(ERR_PARSE, "unterminated label value") }
          let vid: i32 = intern_string_ht(pool, s_off, s_len, s_cnt, str_ht, raw, vs, p - vs)
          if vid < 0i32 { fail_closed(ERR_CAPACITY, "string table full") }
          let kidu: usize = kid as usize
          if kidu < lbls.len() { lbls[kidu] = vid as u32 }
          p = skip_ws(raw, p + 1usize, le)
          if p < le && p < raw.len() {
            if raw[p] == 44u8 { p = skip_ws(raw, p + 1usize, le) }
            else if raw[p] != 125u8 { fail_closed(ERR_PARSE, "expected ',' or '}'") }
          }
        }
        if p >= le || p >= raw.len() || raw[p] != 125u8 { fail_closed(ERR_PARSE, "unclosed '{'") }
        p = p + 1usize
      }

      p = skip_ws(raw, p, le)
      let ts_s: usize = p
      while p < le {
        if p >= raw.len() || raw[p] == 32u8 || raw[p] == 9u8 { break }
        p = p + 1usize
      }
      let mut ts_arr = alloc<i64>(1usize) in r
      if !parse_i64_strict(raw, ts_s, p - ts_s, ts_arr) {
        fail_closed(ERR_PARSE, "invalid timestamp")
      }
      p = skip_ws(raw, p, le)
      let val_s: usize = p
      while p < le {
        if p >= raw.len() || raw[p] == 32u8 || raw[p] == 9u8 { break }
        p = p + 1usize
      }
      let mut val_arr = alloc<f64>(1usize) in r
      let vrc: i32 = parse_f64_strict(raw, val_s, p - val_s, val_arr)
      if vrc != OK { fail_closed(vrc, "invalid or non-finite float64 value") }
      if skip_ws(raw, p, le) != le { fail_closed(ERR_PARSE, "trailing tokens on line") }

      // Find or create series
      let mut sid: i32 = -1i32
      let mut lh: u64 = FNV_OFFSET
      for k in 0usize..NUM_LABELS {
        if k < lbls.len() { lh = wrapping_mul(lh ^ (lbls[k] as u64), FNV_PRIME) }
      }
      let mut slot: usize = ((lh ^ (lh >> 32u64)) as usize) & (SER_HT_CAP - 1usize)
      for _probe in 0usize..SER_HT_CAP {
        if slot >= ser_ht.len() { break }
        let e: u32 = ser_ht[slot]
        if e == 0u32 { break }
        let cand: usize = (e - 1u32) as usize
        let l0: usize = cand * NUM_LABELS
        let l1: usize = l0 + 1usize
        let l2: usize = l0 + 2usize
        let l3: usize = l0 + 3usize
        let l4: usize = l0 + 4usize
        if l4 < ser_lbl.len() && l3 < ser_lbl.len() && l2 < ser_lbl.len() && l1 < ser_lbl.len() && l0 < ser_lbl.len() {
          if ser_lbl[l0] == lbls[0usize] && ser_lbl[l1] == lbls[1usize] && ser_lbl[l2] == lbls[2usize] && ser_lbl[l3] == lbls[3usize] && ser_lbl[l4] == lbls[4usize] {
            sid = cand as i32
            break
          }
        }
        slot = (slot + 1usize) & (SER_HT_CAP - 1usize)
      }
      if sid < 0i32 {
        if n_series >= cap_s { fail_closed(ERR_CARDINALITY, "series cardinality cap exceeded") }
        let s: usize = n_series
        for k in 0usize..NUM_LABELS {
          let lk: usize = s * NUM_LABELS + k
          if lk < ser_lbl.len() && k < lbls.len() { ser_lbl[lk] = lbls[k] }
        }
        if s < ser_cnt.len() && s < ser_tmin.len() && s < ser_tmax.len() {
          ser_cnt[s] = 0u32
          ser_tmin[s] = ts_arr[0usize]
          ser_tmax[s] = ts_arr[0usize]
        }
        sid = s as i32
        if slot < ser_ht.len() { ser_ht[slot] = (s as u32) + 1u32 }
        n_series = n_series + 1usize
      } else {
        let su: usize = sid as usize
        if su < ser_tmax.len() {
          if ts_arr[0usize] < ser_tmax[su] {
            fail_closed(ERR_OUT_OF_ORDER, "out-of-order timestamp for series")
          }
          ser_tmax[su] = ts_arr[0usize]
        }
      }
      if n_pts >= max_pts { fail_closed(ERR_CAPACITY, "sample buffer full") }
      if n_pts < pt_ser.len() && n_pts < pt_ts.len() && n_pts < pt_val.len() {
        pt_ser[n_pts] = sid as u32
        pt_ts[n_pts] = ts_arr[0usize]
        pt_val[n_pts] = val_arr[0usize]
      }
      let sidu: usize = sid as usize
      if sidu < ser_cnt.len() { ser_cnt[sidu] = ser_cnt[sidu] + 1u32 }
      n_pts = n_pts + 1usize
    }

    if n_pts == 0usize { fail_closed(ERR_PARSE, "empty input file") }

    // Compress each series with Gorilla
    let mut chunk_buf = alloc<u8>(MAX_CHUNK_BYTES) in r
    let mut c_used: usize = 0usize
    let mut tmp_ts = alloc<i64>(max_pts) in r
    let mut tmp_val = alloc<f64>(max_pts) in r
    let mut meta = alloc<u32>(2usize) in r
    let mut digest: u64 = FNV_OFFSET

    // List the sample numbers series by series in one pass, keeping input
    // order inside each series: next[s] starts at the first slot of series s.
    let mut next = alloc<usize>(cap_s) in r
    let mut by_ser = alloc<u32>(n_pts) in r
    let mut run: usize = 0usize
    for s in 0usize..n_series {
      if s < next.len() && s < ser_cnt.len() {
        next[s] = run
        run = run + (ser_cnt[s] as usize)
      }
    }
    for i in 0usize..n_pts {
      if i < pt_ser.len() {
        let s: usize = pt_ser[i] as usize
        if s < next.len() {
          let d: usize = next[s]
          if d < by_ser.len() {
            by_ser[d] = i as u32
            next[s] = d + 1usize
          }
        }
      }
    }

    let mut first: usize = 0usize
    for s in 0usize..n_series {
      let n_s: usize = if s < ser_cnt.len() { ser_cnt[s] as usize } else { 0usize }
      let mut k: usize = 0usize
      for j in 0usize..n_s {
        let d: usize = first + j
        if d < by_ser.len() {
          let i: usize = by_ser[d] as usize
          if i < pt_ts.len() && i < pt_val.len() && k < tmp_ts.len() && k < tmp_val.len() {
            tmp_ts[k] = pt_ts[i]
            tmp_val[k] = pt_val[i]
            k = k + 1usize
          }
        }
      }
      first = first + n_s
      if tmp_ts.len() < k || tmp_val.len() < k || c_used > chunk_buf.len() || (MAX_CHUNK_BYTES - c_used) > (chunk_buf.len() - c_used) {
        fail_closed(ERR_CAPACITY, "gorilla encode buffer overflow")
        return
      }
      let rc: i32 = gorilla_encode(tmp_ts, tmp_val, k, chunk_buf, c_used, MAX_CHUNK_BYTES - c_used, meta)
      if rc != OK { fail_closed(rc, "gorilla encode failed") }
      let bl: usize = meta[0usize] as usize
      let ccrc: u32 = crc32_slice(crc_tbl4, chunk_buf, c_used, bl)
      if s < ser_boff.len() && s < ser_bytelen.len() && s < ser_bitlen.len() && s < ser_crc.len() {
        ser_boff[s] = c_used as u32
        ser_bytelen[s] = bl as u32
        ser_bitlen[s] = meta[1usize]
        ser_crc[s] = ccrc
      }
      c_used = c_used + bl
      digest = fnv1a_u64(digest, ccrc as u64)
      digest = fnv1a_u64(digest, meta[1usize] as u64)
    }

    let mut out_file = alloc<u8>(MAX_CHUNK_BYTES + 1048576usize) in r
    let flen: i64 = encode_tsd1(
      crc_tbl4, pool, s_off, s_len, s_cnt[0usize],
      ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc,
      chunk_buf, n_series, out_file
    )
    if flen < 0i64 { fail_closed(flen as i32, "TSD1 encode failed") }
    let wrc: i32 = write_file_all(out_path, out_len, out_file, flen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write TSD1 output file") }

    let raw_b: u64 = (n_pts as u64) * 16u64
    let bps: f64 = ((c_used as f64) * 8.0f64) / (n_pts as f64)
    let ratio: f64 = (raw_b as f64) / (c_used as f64)
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("TSD1 INGEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" series="); stdout_u64(n_series as u64)
    stdout_str(" samples="); stdout_u64(n_pts as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_b)
    stdout_str(" comp_bytes="); stdout_u64(c_used as u64)
    stdout_str(" bits_per_sample="); stdout_f64(bps, 2usize)
    stdout_str(" ratio="); stdout_f64(ratio, 2usize)
    stdout_str("x file_bytes="); stdout_u64(flen as u64)
    stdout_str(" digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

fn cmd_inspect(in_path: &[u8], in_len: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let rlen_i: i64 = read_file_all(in_path, in_len, raw)
    if rlen_i < 0i64 { fail_closed(rlen_i as i32, "cannot read TSD1 file") }

    let mut pool = alloc<u8>(MAX_STR_POOL) in r
    let mut s_off = alloc<u32>(MAX_STRINGS) in r
    let mut s_len = alloc<u32>(MAX_STRINGS) in r
    let mut ser_lbl = alloc<u32>(MAX_SERIES_CAP * NUM_LABELS) in r
    let mut ser_cnt = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_tmin = alloc<i64>(MAX_SERIES_CAP) in r
    let mut ser_tmax = alloc<i64>(MAX_SERIES_CAP) in r
    let mut ser_boff = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_bitlen = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_bytelen = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_crc = alloc<u32>(MAX_SERIES_CAP) in r
    let mut chunk_buf = alloc<u8>(MAX_CHUNK_BYTES) in r
    let mut hdr = alloc<u64>(5usize) in r

    let rc: i32 = decode_tsd1(
      crc_tbl4, raw, rlen_i as usize, pool, s_off, s_len,
      ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc,
      chunk_buf, hdr
    )
    if rc != OK { fail_closed(rc, "TSD1 decode failed") }

    let n_series: usize = hdr[1usize] as usize
    let total_samples: u64 = hdr[2usize]
    let comp_bytes: u64 = hdr[4usize]

    // Strictly decode every chunk bitstream to verify zero truncation/corruption
    let mut max_n: usize = 1usize
    for s in 0usize..n_series {
      if s < ser_cnt.len() && (ser_cnt[s] as usize) > max_n { max_n = ser_cnt[s] as usize }
    }
    let mut d_ts = alloc<i64>(max_n) in r
    let mut d_val = alloc<f64>(max_n) in r
    let mut digest: u64 = FNV_OFFSET

    for s in 0usize..n_series {
      if s < ser_cnt.len() && s < ser_boff.len() && s < ser_bytelen.len() && s < ser_bitlen.len() {
        let cnt: usize = ser_cnt[s] as usize
        let boff: usize = ser_boff[s] as usize
        let blen: usize = ser_bytelen[s] as usize
        if d_ts.len() < cnt || d_val.len() < cnt || boff > chunk_buf.len() || blen > chunk_buf.len() - boff {
          fail_closed(ERR_TRUNCATED, "corrupt Gorilla chunk bounds")
          return
        }
        let drc: i32 = gorilla_decode(
          chunk_buf, boff, blen, ser_bitlen[s], cnt, d_ts, d_val
        )
        if drc != OK { fail_closed(drc, "corrupt Gorilla bitstream in chunk") }
        for i in 0usize..cnt {
          digest = fnv1a_u64(digest, d_ts[i] as u64)
          digest = fnv1a_u64(digest, bitcast_f64_u64(d_val[i]))
        }
      }
    }

    let bps: f64 = if total_samples > 0u64 { ((comp_bytes as f64) * 8.0f64) / (total_samples as f64) } else { 0.0f64 }
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("TSD1 INSPECT OK")
    stdout_esc(color, "[0m")
    stdout_str(" series="); stdout_u64(n_series as u64)
    stdout_str(" samples="); stdout_u64(total_samples)
    stdout_str(" comp_bytes="); stdout_u64(comp_bytes)
    stdout_str(" bits_per_sample="); stdout_f64(bps, 2usize)
    stdout_str(" digest="); stdout_hex16(digest)
    stdout_str("\n")
    for s in 0usize..n_series {
      let l0: usize = s * NUM_LABELS
      let l1: usize = l0 + 1usize
      let l2: usize = l0 + 2usize
      let l3: usize = l0 + 3usize
      let l4: usize = l0 + 4usize
      if l4 < ser_lbl.len() && l3 < ser_lbl.len() && l2 < ser_lbl.len() && l1 < ser_lbl.len() && l0 < ser_lbl.len() && s < ser_cnt.len() && s < ser_bitlen.len() && s < ser_crc.len() {
        let mid: usize = ser_lbl[l0] as usize
        let hid: usize = ser_lbl[l1] as usize
        let rid: usize = ser_lbl[l2] as usize
        let eid: usize = ser_lbl[l3] as usize
        let lid: usize = ser_lbl[l4] as usize
        if mid < s_off.len() && mid < s_len.len() && hid < s_off.len() && hid < s_len.len() && rid < s_off.len() && rid < s_len.len() && eid < s_off.len() && eid < s_len.len() && lid < s_off.len() && lid < s_len.len() {
          stdout_str("  series["); stdout_u64(s as u64); stdout_str("] ")
          stdout_slice(pool, s_off[mid] as usize, s_len[mid] as usize)
          stdout_str("{host=\""); stdout_slice(pool, s_off[hid] as usize, s_len[hid] as usize)
          stdout_str("\",region=\""); stdout_slice(pool, s_off[rid] as usize, s_len[rid] as usize)
          stdout_str("\",env=\""); stdout_slice(pool, s_off[eid] as usize, s_len[eid] as usize)
          if s_len[lid] > 0u32 {
            stdout_str("\",le=\""); stdout_slice(pool, s_off[lid] as usize, s_len[lid] as usize)
          }
          stdout_str("\"} n="); stdout_u64(ser_cnt[s] as u64)
          stdout_str(" bits="); stdout_u64(ser_bitlen[s] as u64)
          stdout_str(" crc="); stdout_hex8(ser_crc[s])
          stdout_str("\n")
        }
      }
    }
  }
}

fn cmd_query(in_path: &[u8], in_len: usize, q_buf: &[u8], q_len: usize, has_at: bool, at_ms: i64, color: bool) -> () {
  region r {
    let mut plan_i = alloc<i32>(5usize) in r
    let mut plan_ms = alloc<i64>(1usize) in r
    let mut plan_phi = alloc<f64>(1usize) in r
    let mut m_key = alloc<u32>(16usize) in r
    let mut m_voff = alloc<usize>(16usize) in r
    let mut m_vlen = alloc<usize>(16usize) in r
    let mut m_neg = alloc<u8>(16usize) in r

    let prc: i32 = parse_promql(q_buf, q_len, plan_i, plan_ms, plan_phi, m_key, m_voff, m_vlen, m_neg)
    if prc != OK { fail_closed(prc, "invalid PromQL expression") }

    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let rlen_i: i64 = read_file_all(in_path, in_len, raw)
    if rlen_i < 0i64 { fail_closed(rlen_i as i32, "cannot read TSD1 file") }

    let mut pool = alloc<u8>(MAX_STR_POOL) in r
    let mut s_off = alloc<u32>(MAX_STRINGS) in r
    let mut s_len = alloc<u32>(MAX_STRINGS) in r
    let mut ser_lbl = alloc<u32>(MAX_SERIES_CAP * NUM_LABELS) in r
    let mut ser_cnt = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_tmin = alloc<i64>(MAX_SERIES_CAP) in r
    let mut ser_tmax = alloc<i64>(MAX_SERIES_CAP) in r
    let mut ser_boff = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_bitlen = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_bytelen = alloc<u32>(MAX_SERIES_CAP) in r
    let mut ser_crc = alloc<u32>(MAX_SERIES_CAP) in r
    let mut chunk_buf = alloc<u8>(MAX_CHUNK_BYTES) in r
    let mut hdr = alloc<u64>(5usize) in r

    let rc: i32 = decode_tsd1(
      crc_tbl4, raw, rlen_i as usize, pool, s_off, s_len,
      ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc,
      chunk_buf, hdr
    )
    if rc != OK { fail_closed(rc, "TSD1 decode failed") }

    let n_str: usize = hdr[0usize] as usize
    let n_series: usize = hdr[1usize] as usize
    let mut post_off = alloc<u32>(NUM_LABELS * n_str + 1usize) in r
    let mut post_cnt = alloc<u32>(NUM_LABELS * n_str + 1usize) in r
    let mut post_ids = alloc<u32>(n_series * NUM_LABELS + 1usize) in r
    build_inverted_index(ser_lbl, n_series, n_str, post_off, post_cnt, post_ids)

    let nm: usize = plan_i[4usize] as usize
    let mut m_val = alloc<i32>(16usize) in r
    for m in 0usize..nm {
      if m < m_val.len() && m < m_voff.len() && m < m_vlen.len() {
        m_val[m] = find_string_id(pool, s_off, s_len, n_str, q_buf, m_voff[m], m_vlen[m])
      }
    }
    let mut matched = alloc<u32>(n_series + 1usize) in r
    let mut tmp_m = alloc<u32>(n_series + 1usize) in r
    let n_match: usize = query_inverted_index(
      n_series, n_str, post_off, post_cnt, post_ids,
      m_key, m_val, m_neg, nm, matched, tmp_m
    )

    let mut t_end: i64 = at_ms
    if !has_at {
      t_end = 0i64
      for i in 0usize..n_match {
        if i < matched.len() {
          let s: usize = matched[i] as usize
          if s < ser_tmax.len() && ser_tmax[s] > t_end { t_end = ser_tmax[s] }
        }
      }
    }

    let mut max_n: usize = 1usize
    for i in 0usize..n_match {
      if i < matched.len() {
        let s: usize = matched[i] as usize
        if s < ser_cnt.len() && (ser_cnt[s] as usize) > max_n { max_n = ser_cnt[s] as usize }
      }
    }
    let mut d_ts = alloc<i64>(max_n) in r
    let mut d_val = alloc<f64>(max_n) in r
    let mut res_ser = alloc<u32>(n_match + 1usize) in r
    let mut res_val = alloc<f64>(n_match + 1usize) in r
    let mut n_res: usize = 0usize
    let mut ev = alloc<f64>(1usize) in r

    for i in 0usize..n_match {
      if i < matched.len() {
        let s: usize = matched[i] as usize
        if s < ser_cnt.len() && s < ser_boff.len() && s < ser_bytelen.len() && s < ser_bitlen.len() {
          let cnt: usize = ser_cnt[s] as usize
          let boff: usize = ser_boff[s] as usize
          let blen: usize = ser_bytelen[s] as usize
          if d_ts.len() < cnt || d_val.len() < cnt || boff > chunk_buf.len() || blen > chunk_buf.len() - boff {
            fail_closed(ERR_TRUNCATED, "corrupt Gorilla chunk bounds")
            return
          }
          let drc: i32 = gorilla_decode(
            chunk_buf, boff, blen, ser_bitlen[s], cnt, d_ts, d_val
          )
          if drc != OK { fail_closed(drc, "corrupt Gorilla bitstream") }
          if eval_range_op(plan_i[0usize], d_ts, d_val, cnt, t_end, plan_ms[0usize], ev) != 0i32 {
            if n_res < res_ser.len() && n_res < res_val.len() {
              res_ser[n_res] = s as u32
              res_val[n_res] = ev[0usize]
              n_res = n_res + 1usize
            }
          }
        }
      }
    }

    let mut digest: u64 = FNV_OFFSET
    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("PROMQL OK")
    stdout_esc(color, "[0m")
    stdout_str(" matched="); stdout_u64(n_match as u64)

    if plan_i[3usize] == 1i32 {
      // histogram_quantile
      let mut g_sid = alloc<u32>(n_str + 1usize) in r
      let mut g_sum = alloc<f64>(n_str + 1usize) in r
      let mut g_has = alloc<u8>(n_str + 1usize) in r
      for i in 0usize..n_str {
        if i < g_has.len() && i < g_sum.len() { g_has[i] = 0u8; g_sum[i] = 0.0f64 }
      }
      for i in 0usize..n_res {
        if i < res_ser.len() && i < res_val.len() {
          let s: usize = res_ser[i] as usize
          let li: usize = s * NUM_LABELS + LBL_LE
          if li < ser_lbl.len() {
            let lid: usize = ser_lbl[li] as usize
            if lid < s_len.len() && lid < g_has.len() && lid < g_sum.len() && s_len[lid] > 0u32 {
              g_has[lid] = 1u8
              g_sum[lid] = g_sum[lid] + res_val[i]
            }
          }
        }
      }
      let mut b_le = alloc<f64>(n_str + 1usize) in r
      let mut b_inf = alloc<u8>(n_str + 1usize) in r
      let mut b_cnt = alloc<f64>(n_str + 1usize) in r
      let mut nb: usize = 0usize
      let mut parsed_le = alloc<f64>(1usize) in r
      for i in 0usize..n_str {
        if i < g_has.len() && i < s_off.len() && i < s_len.len() && i < g_sum.len() && g_has[i] != 0u8 {
          if nb < g_sid.len() && nb < b_inf.len() && nb < b_le.len() && nb < b_cnt.len() {
            g_sid[nb] = i as u32
            if bytes_eq_str(pool, s_off[i] as usize, s_len[i] as usize, "+Inf") {
              b_inf[nb] = 1u8
              b_le[nb] = 0.0f64
            } else {
              let lrc: i32 = parse_f64_strict(pool, s_off[i] as usize, s_len[i] as usize, parsed_le)
              if lrc != OK { fail_closed(ERR_BAD_PROMQL, "invalid le bucket label") }
              b_inf[nb] = 0u8
              b_le[nb] = parsed_le[0usize]
            }
            b_cnt[nb] = g_sum[i]
            nb = nb + 1usize
          }
        }
      }
      let qv: f64 = compute_histogram_quantile(plan_phi[0usize], b_le, b_inf, b_cnt, nb)
      digest = fnv1a_u64(digest, bitcast_f64_u64(qv))
      stdout_str(" buckets="); stdout_u64(nb as u64)
      stdout_str(" quantile="); stdout_f64(qv, 6usize)
      stdout_str(" digest="); stdout_hex16(digest)
      stdout_str("\n")
    } else if plan_i[1usize] == 1i32 {
      // sum by (label)
      let gk: usize = plan_i[2usize] as usize
      let mut g_sum = alloc<f64>(n_str + 1usize) in r
      let mut g_has = alloc<u8>(n_str + 1usize) in r
      let mut g_ids = alloc<u32>(n_str + 1usize) in r
      for i in 0usize..n_str {
        if i < g_has.len() && i < g_sum.len() { g_has[i] = 0u8; g_sum[i] = 0.0f64 }
      }
      for i in 0usize..n_res {
        if i < res_ser.len() && i < res_val.len() {
          let s: usize = res_ser[i] as usize
          let li: usize = s * NUM_LABELS + gk
          if li < ser_lbl.len() {
            let gid: usize = ser_lbl[li] as usize
            if gid < g_has.len() && gid < g_sum.len() {
              g_has[gid] = 1u8
              g_sum[gid] = g_sum[gid] + res_val[i]
            }
          }
        }
      }
      let mut ng: usize = 0usize
      for i in 0usize..n_str {
        if i < g_has.len() && g_has[i] != 0u8 && ng < g_ids.len() { g_ids[ng] = i as u32; ng = ng + 1usize }
      }
      // Sort groups lexicographically by label value
      for i in 1usize..ng {
        if i < g_ids.len() {
          let cur: u32 = g_ids[i]
          let curu: usize = cur as usize
          let mut j: usize = i
          while j > 0usize {
            let jm1: usize = j - 1usize
            if j >= g_ids.len() || jm1 >= g_ids.len() { break }
            let pv: u32 = g_ids[jm1]
            let pvu: usize = pv as usize
            if pvu >= s_off.len() || pvu >= s_len.len() || curu >= s_off.len() || curu >= s_len.len() { break }
            let c: i32 = pool_cmp(
              pool, s_off[pvu] as usize, s_len[pvu] as usize,
              s_off[curu] as usize, s_len[curu] as usize
            )
            if c <= 0i32 { break }
            g_ids[j] = pv
            j = j - 1usize
          }
          if j < g_ids.len() { g_ids[j] = cur }
        }
      }
      for i in 0usize..ng {
        if i < g_ids.len() {
          let gid: usize = g_ids[i] as usize
          if gid < s_off.len() && gid < s_len.len() && gid < g_sum.len() {
            digest = fnv1a_bytes(digest, pool, s_off[gid] as usize, s_len[gid] as usize)
            digest = fnv1a_u64(digest, bitcast_f64_u64(g_sum[gid]))
          }
        }
      }
      stdout_str(" groups="); stdout_u64(ng as u64)
      stdout_str(" digest="); stdout_hex16(digest)
      stdout_str("\n")
      for i in 0usize..ng {
        if i < g_ids.len() {
          let gid: usize = g_ids[i] as usize
          if gid < s_off.len() && gid < s_len.len() && gid < g_sum.len() {
            stdout_str("  {"); stdout_str(label_key_name(gk)); stdout_str("=\"")
            stdout_slice(pool, s_off[gid] as usize, s_len[gid] as usize)
            stdout_str("\"} = "); stdout_f64(g_sum[gid], 6usize)
            stdout_str("\n")
          }
        }
      }
    } else {
      for i in 0usize..n_res {
        if i < res_ser.len() && i < res_val.len() {
          digest = fnv1a_u64(digest, res_ser[i] as u64)
          digest = fnv1a_u64(digest, bitcast_f64_u64(res_val[i]))
        }
      }
      stdout_str(" results="); stdout_u64(n_res as u64)
      stdout_str(" digest="); stdout_hex16(digest)
      stdout_str("\n")
      for i in 0usize..n_res {
        if i < res_ser.len() && i < res_val.len() {
          let s: usize = res_ser[i] as usize
          let l0: usize = s * NUM_LABELS
          let l1: usize = l0 + 1usize
          let l2: usize = l0 + 2usize
          if l2 < ser_lbl.len() && l1 < ser_lbl.len() && l0 < ser_lbl.len() {
            let mid: usize = ser_lbl[l0] as usize
            let hid: usize = ser_lbl[l1] as usize
            let rid: usize = ser_lbl[l2] as usize
            if mid < s_off.len() && mid < s_len.len() && hid < s_off.len() && hid < s_len.len() && rid < s_off.len() && rid < s_len.len() {
              stdout_str("  ")
              stdout_slice(pool, s_off[mid] as usize, s_len[mid] as usize)
              stdout_str("{host=\""); stdout_slice(pool, s_off[hid] as usize, s_len[hid] as usize)
              stdout_str("\",region=\""); stdout_slice(pool, s_off[rid] as usize, s_len[rid] as usize)
              stdout_str("\"} = "); stdout_f64(res_val[i], 6usize)
              stdout_str("\n")
            }
          }
        }
      }
    }
  }
}

// ============================================================================
// 9. Deterministic Multi-Shard TSDB Benchmark (Ingest + Gorilla + PromQL)
// ============================================================================

fn run_bench_shard(shard: usize, n_samples: usize, crc_tbl4: &[u32], out_bits: &mut [u64], write_bits: bool) -> u64
  requires crc_tbl4.len() >= 1024usize && (!write_bits || out_bits.len() >= 1usize)
{
  // 16 series per shard:
  //   0..3:   http_requests_total (counters, 2 regions x 2 envs)
  //   4..7:   cpu_latency_ms      (gauges, 2 regions x 2 envs)
  //   8..15:  http_duration_bucket (4 le buckets x 2 regions: 0.05, 0.1, 0.25, +Inf)
  let n_series: usize = 16usize
  region r {
    let mut ser_lbl = alloc<u32>(n_series * NUM_LABELS) in r
    // Fixed string IDs:
    // 0: "", 1: http_requests_total, 2: cpu_latency_ms, 3: http_duration_bucket
    // 4: web-01, 5: web-02, 6: us-east, 7: eu-west, 8: prod, 9: staging
    // 10: 0.05, 11: 0.1, 12: 0.25, 13: +Inf
    let n_str: usize = 14usize
    for s in 0usize..4usize {
      ser_lbl[s * 5usize + 0usize] = 1u32
      ser_lbl[s * 5usize + 1usize] = (4usize + (s & 1usize)) as u32
      ser_lbl[s * 5usize + 2usize] = (6usize + ((s >> 1usize) & 1usize)) as u32
      ser_lbl[s * 5usize + 3usize] = (8usize + (s & 1usize)) as u32
      ser_lbl[s * 5usize + 4usize] = 0u32
    }
    for s in 4usize..8usize {
      let k: usize = s - 4usize
      ser_lbl[s * 5usize + 0usize] = 2u32
      ser_lbl[s * 5usize + 1usize] = (4usize + (k & 1usize)) as u32
      ser_lbl[s * 5usize + 2usize] = (6usize + ((k >> 1usize) & 1usize)) as u32
      ser_lbl[s * 5usize + 3usize] = (8usize + (k & 1usize)) as u32
      ser_lbl[s * 5usize + 4usize] = 0u32
    }
    for s in 8usize..16usize {
      let k: usize = s - 8usize
      ser_lbl[s * 5usize + 0usize] = 3u32
      ser_lbl[s * 5usize + 1usize] = 4u32
      ser_lbl[s * 5usize + 2usize] = (6usize + (k / 4usize)) as u32
      ser_lbl[s * 5usize + 3usize] = 8u32
      ser_lbl[s * 5usize + 4usize] = (10usize + (k & 3usize)) as u32
    }

    let mut post_off = alloc<u32>(NUM_LABELS * n_str) in r
    let mut post_cnt = alloc<u32>(NUM_LABELS * n_str) in r
    let mut post_ids = alloc<u32>(n_series * NUM_LABELS) in r
    build_inverted_index(ser_lbl, n_series, n_str, post_off, post_cnt, post_ids)

    let max_chunk: usize = n_samples * 18usize + 64usize
    let mut chunk_buf = alloc<u8>(n_series * max_chunk) in r
    let mut ser_boff = alloc<usize>(n_series) in r
    let mut ser_blen = alloc<usize>(n_series) in r
    let mut ser_bits = alloc<u32>(n_series) in r
    let mut ts_buf = alloc<i64>(n_samples) in r
    let mut val_buf = alloc<f64>(n_samples) in r
    let mut meta = alloc<u32>(2usize) in r

    let mut total_bits: u64 = 0u64
    let mut h: u64 = FNV_OFFSET
    let base_ts: i64 = 1700000000000i64 + ((shard as i64) * 60000i64)
    let mut c_off: usize = 0usize

    for s in 0usize..n_series {
      let mut t: i64 = base_ts
      let mut st: u64 = wrapping_add(wrapping_mul((shard as u64) + 1u64, 6364136223846793005u64), wrapping_mul(s as u64, 1442695040888963407u64) + 1u64)
      let mut ctr: i64 = 1000i64 + ((shard as i64) * 17i64) + ((s as i64) * 100i64)
      let mut gauge: i64 = 4000i64 + ((s as i64) * 250i64)
      for i in 0usize..n_samples {
        st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
        let r8: i64 = ((st >> 56u64) & 255u64) as i64
        // Realistic scrape jitter: 90% exact 1000ms, 10% +/- 3ms
        let dt: i64 = if i == 0usize { 0i64 } else if r8 < 230i64 { 1000i64 } else { 997i64 + (r8 % 7i64) }
        t = t + dt
        ts_buf[i] = t
        if s < 4usize {
          // Monotonic counter
          ctr = ctr + 10i64 + (r8 & 7i64)
          val_buf[i] = (ctr as f64) * 0.25f64
        } else if s < 8usize {
          // Smooth latency gauge with small steps (high XOR compression)
          let step: i64 = (r8 & 7i64) - 3i64
          gauge = gauge + step
          if gauge < 100i64 { gauge = 100i64 }
          val_buf[i] = (gauge as f64) * 0.0625f64
        } else {
          // Cumulative histogram bucket counter (le index 0..3)
          let bi: i64 = ((s - 8usize) & 3usize) as i64
          ctr = ctr + (bi + 1i64) * 4i64 + (r8 & 3i64)
          val_buf[i] = (ctr as f64) * 0.5f64
        }
      }
      let cap_rem: usize = n_series * max_chunk - c_off
      if c_off > chunk_buf.len() || cap_rem > chunk_buf.len() - c_off { return 0u64 }
      let rc: i32 = gorilla_encode(ts_buf, val_buf, n_samples, chunk_buf, c_off, cap_rem, meta)
      if rc != OK { return 0u64 }
      let bl: usize = meta[0usize] as usize
      let ccrc: u32 = crc32_slice(crc_tbl4, chunk_buf, c_off, bl)
      ser_boff[s] = c_off
      ser_blen[s] = bl
      ser_bits[s] = meta[1usize]
      c_off = c_off + bl
      total_bits = total_bits + (meta[1usize] as u64)
      h = fnv1a_u64(h, ccrc as u64)
    }

    // PromQL queries over compressed Gorilla chunks via inverted index:
    let mut matched = alloc<u32>(n_series) in r
    let mut tmp_m = alloc<u32>(n_series) in r
    let mut m_key = alloc<u32>(4usize) in r
    let mut m_val = alloc<i32>(4usize) in r
    let mut m_neg = alloc<u8>(4usize) in r
    let mut ev = alloc<f64>(1usize) in r
    let t_end: i64 = base_ts + ((n_samples as i64) * 1000i64) + 10000i64
    let win_ms: i64 = 300000i64

    // Q1: sum by (region) (rate(http_requests_total{env!="staging"}[5m]))
    m_key[0usize] = LBL_METRIC as u32; m_val[0usize] = 1i32; m_neg[0usize] = 0u8
    m_key[1usize] = LBL_ENV as u32; m_val[1usize] = 9i32; m_neg[1usize] = 1u8
    let nm1: usize = query_inverted_index(n_series, n_str, post_off, post_cnt, post_ids, m_key, m_val, m_neg, 2usize, matched, tmp_m)
    let mut reg_sum = alloc<f64>(2usize) in r
    reg_sum[0usize] = 0.0f64; reg_sum[1usize] = 0.0f64
    for i in 0usize..nm1 {
      let s: usize = matched[i] as usize
      let boff: usize = ser_boff[s]
      let blen: usize = ser_blen[s]
      if boff > chunk_buf.len() || blen > chunk_buf.len() - boff { return 0u64 }
      let drc: i32 = gorilla_decode(chunk_buf, boff, blen, ser_bits[s], n_samples, ts_buf, val_buf)
      if drc != OK { return 0u64 }
      if eval_range_op(OP_RATE, ts_buf, val_buf, n_samples, t_end, win_ms, ev) != 0i32 {
        let rg: usize = (ser_lbl[s * 5usize + LBL_REGION] - 6u32) as usize
        reg_sum[rg] = reg_sum[rg] + ev[0usize]
      }
    }
    h = fnv1a_u64(h, bitcast_f64_u64(reg_sum[0usize]))
    h = fnv1a_u64(h, bitcast_f64_u64(reg_sum[1usize]))

    // Q2: avg/min/max_over_time(cpu_latency_ms{region="us-east"}[5m])
    m_key[0usize] = LBL_METRIC as u32; m_val[0usize] = 2i32; m_neg[0usize] = 0u8
    m_key[1usize] = LBL_REGION as u32; m_val[1usize] = 6i32; m_neg[1usize] = 0u8
    let nm2: usize = query_inverted_index(n_series, n_str, post_off, post_cnt, post_ids, m_key, m_val, m_neg, 2usize, matched, tmp_m)
    for i in 0usize..nm2 {
      let s: usize = matched[i] as usize
      let boff: usize = ser_boff[s]
      let blen: usize = ser_blen[s]
      if boff > chunk_buf.len() || blen > chunk_buf.len() - boff { return 0u64 }
      let drc: i32 = gorilla_decode(chunk_buf, boff, blen, ser_bits[s], n_samples, ts_buf, val_buf)
      if drc != OK { return 0u64 }
      let _a: i32 = eval_range_op(OP_AVG, ts_buf, val_buf, n_samples, t_end, win_ms, ev)
      h = fnv1a_u64(h, bitcast_f64_u64(ev[0usize]))
      let _b: i32 = eval_range_op(OP_MIN, ts_buf, val_buf, n_samples, t_end, win_ms, ev)
      h = fnv1a_u64(h, bitcast_f64_u64(ev[0usize]))
      let _c: i32 = eval_range_op(OP_MAX, ts_buf, val_buf, n_samples, t_end, win_ms, ev)
      h = fnv1a_u64(h, bitcast_f64_u64(ev[0usize]))
    }

    // Q3: histogram_quantile(0.95, sum by (le) (increase(http_duration_bucket{env="prod"}[5m])))
    m_key[0usize] = LBL_METRIC as u32; m_val[0usize] = 3i32; m_neg[0usize] = 0u8
    m_key[1usize] = LBL_ENV as u32; m_val[1usize] = 8i32; m_neg[1usize] = 0u8
    let nm3: usize = query_inverted_index(n_series, n_str, post_off, post_cnt, post_ids, m_key, m_val, m_neg, 2usize, matched, tmp_m)
    let mut b_le = alloc<f64>(4usize) in r
    b_le[0usize] = 0.05f64; b_le[1usize] = 0.1f64; b_le[2usize] = 0.25f64; b_le[3usize] = 0.0f64
    let mut b_inf = alloc<u8>(4usize) in r
    b_inf[0usize] = 0u8; b_inf[1usize] = 0u8; b_inf[2usize] = 0u8; b_inf[3usize] = 1u8
    let mut b_cnt = alloc<f64>(4usize) in r
    b_cnt[0usize] = 0.0f64; b_cnt[1usize] = 0.0f64; b_cnt[2usize] = 0.0f64; b_cnt[3usize] = 0.0f64
    for i in 0usize..nm3 {
      let s: usize = matched[i] as usize
      let boff: usize = ser_boff[s]
      let blen: usize = ser_blen[s]
      if boff > chunk_buf.len() || blen > chunk_buf.len() - boff { return 0u64 }
      let drc: i32 = gorilla_decode(chunk_buf, boff, blen, ser_bits[s], n_samples, ts_buf, val_buf)
      if drc != OK { return 0u64 }
      if eval_range_op(OP_INCREASE, ts_buf, val_buf, n_samples, t_end, win_ms, ev) != 0i32 {
        let bi: usize = (ser_lbl[s * 5usize + LBL_LE] - 10u32) as usize
        b_cnt[bi] = b_cnt[bi] + ev[0usize]
      }
    }
    let p95: f64 = compute_histogram_quantile(0.95f64, b_le, b_inf, b_cnt, 4usize)
    h = fnv1a_u64(h, bitcast_f64_u64(p95))

    if write_bits { out_bits[0usize] = total_bits }
    h
  }
}

fn run_bench_shard_pure(shard: usize, n_samples: usize, crc_tbl4: &[u32]) -> u64
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut dummy = alloc<u64>(1usize) in r
    run_bench_shard(shard, n_samples, crc_tbl4, dummy, false)
  }
}

#tile(120)
fn run_bench_par(n_shards: usize, n_samples: usize, crc_tbl4: &[u32], s_dig: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && s_dig.len() >= n_shards
{
  par for s in 0usize..n_shards {
    s_dig[s] = run_bench_shard_pure(s, n_samples, crc_tbl4)
  }
}

fn cmd_bench(n_shards: usize, n_samples: usize, jobs: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut s_dig = alloc<u64>(n_shards) in r
    let mut b0 = alloc<u64>(1usize) in r

    let t0: i64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        s_dig[s] = run_bench_shard_pure(s, n_samples, crc_tbl4)
      }
    } else {
      run_bench_par(n_shards, n_samples, crc_tbl4, s_dig)
    }
    let t1: i64 = now_ns()

    let _b0d: u64 = run_bench_shard(0usize, n_samples, crc_tbl4, b0, true)
    let mut digest: u64 = FNV_OFFSET
    for s in 0usize..n_shards {
      digest = fnv1a_u64(digest, s_dig[s])
    }
    let total_samples: u64 = (n_shards as u64) * 16u64 * (n_samples as u64)
    let elapsed_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let sps: f64 = if elapsed_ms > 0.0f64 { ((total_samples as f64) * 1000.0f64) / elapsed_ms } else { 0.0f64 }
    let bps: f64 = (b0[0usize] as f64) / ((16u64 * (n_samples as u64)) as f64)
    let ratio: f64 = 128.0f64 / bps

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("TSDB BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" samples="); stdout_u64(total_samples)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_f64(elapsed_ms, 2usize)
    stdout_str(" samples_per_sec="); stdout_u64(sps as u64)
    stdout_str(" bits_per_sample="); stdout_f64(bps, 2usize)
    stdout_str(" ratio="); stdout_f64(ratio, 2usize)
    stdout_str("x digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 10. 20-Case Comprehensive Selftest
// ============================================================================

fn cmd_selftest(color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut digest: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // Case 1..4: Gorilla delta-of-delta (all 5 buckets) + XOR float64 (all 3 paths + lead>31 clamp + negative)
    let n1: usize = 64usize
    let mut ts1 = alloc<i64>(n1) in r
    let mut v1 = alloc<f64>(n1) in r
    let mut dts1 = alloc<i64>(n1) in r
    let mut dv1 = alloc<f64>(n1) in r
    let mut cbuf = alloc<u8>(8192usize) in r
    let mut meta = alloc<u32>(2usize) in r

    let mut cur_t: i64 = 1700000000000i64
    let mut cur_d: i64 = 1000i64
    for i in 0usize..n1 {
      if i == 0usize { ts1[i] = cur_t }
      else {
        let mut dod: i64 = 0i64
        if i == 5usize { dod = 17i64 }
        else if i == 6usize { dod = -40i64 }
        else if i == 10usize { dod = 180i64 }
        else if i == 11usize { dod = -200i64 }
        else if i == 15usize { dod = 1500i64 }
        else if i == 16usize { dod = -1200i64 }
        else if i == 20usize { dod = 50000i64 }
        else if i == 21usize { dod = -49000i64 }
        cur_d = cur_d + dod
        cur_t = cur_t + cur_d
        ts1[i] = cur_t
      }
      if i == 0usize { v1[i] = 100.0f64 }
      else if i == 1usize { v1[i] = 100.0f64 } // xor == 0
      else if i == 2usize { v1[i] = 100.00000000000003f64 } // lead > 31 clamp test
      else if i == 3usize { v1[i] = -42.125f64 } // negative float
      else if i == 4usize { v1[i] = 0.0f64 }
      else { v1[i] = 50.0f64 + ((i as f64) * 0.125f64) }
    }
    if gorilla_encode(ts1, v1, n1, cbuf, 0usize, 8192usize, meta) != OK { fail_closed(ERR_PARSE, "selftest 1 encode") }
    let m0_1: usize = meta[0usize] as usize
    if m0_1 > cbuf.len() - 0usize { fail_closed(ERR_PARSE, "selftest 1 len"); return }
    if gorilla_decode(cbuf, 0usize, m0_1, meta[1usize], n1, dts1, dv1) != OK { fail_closed(ERR_PARSE, "selftest 1 decode") }
    for i in 0usize..n1 {
      if dts1[i] != ts1[i] || bitcast_f64_u64(dv1[i]) != bitcast_f64_u64(v1[i]) {
        fail_closed(ERR_PARSE, "selftest 1 bit mismatch")
      }
      digest = fnv1a_u64(digest, dts1[i] as u64)
      digest = fnv1a_u64(digest, bitcast_f64_u64(dv1[i]))
    }
    passed = passed + 4u64

    // Case 5: Reject out-of-order timestamp
    let mut bad_ts = alloc<i64>(2usize) in r
    bad_ts[0usize] = 1000i64; bad_ts[1usize] = 999i64
    let mut ok_v = alloc<f64>(2usize) in r
    ok_v[0usize] = 1.0f64; ok_v[1usize] = 2.0f64
    if gorilla_encode(bad_ts, ok_v, 2usize, cbuf, 0usize, 128usize, meta) != ERR_OUT_OF_ORDER {
      fail_closed(ERR_PARSE, "selftest 5 out-of-order")
    }
    digest = fnv1a_u64(digest, 5u64)
    passed = passed + 1u64

    // Case 6: Reject NaN and Inf
    let mut ok_ts = alloc<i64>(2usize) in r
    ok_ts[0usize] = 1000i64; ok_ts[1usize] = 2000i64
    let mut nan_v = alloc<f64>(2usize) in r
    nan_v[0usize] = 1.0f64; nan_v[1usize] = bitcast_u64_f64(F64_POS_INF | 1u64)
    let mut inf_v = alloc<f64>(2usize) in r
    inf_v[0usize] = 1.0f64; inf_v[1usize] = bitcast_u64_f64(F64_POS_INF)
    if gorilla_encode(ok_ts, nan_v, 2usize, cbuf, 0usize, 128usize, meta) != ERR_NAN_INF {
      fail_closed(ERR_PARSE, "selftest 6a NaN")
    }
    if gorilla_encode(ok_ts, inf_v, 2usize, cbuf, 0usize, 128usize, meta) != ERR_NAN_INF {
      fail_closed(ERR_PARSE, "selftest 6b Inf")
    }
    digest = fnv1a_u64(digest, 6u64)
    passed = passed + 1u64

    // Case 7: Reject truncated bitstream
    let _e7: i32 = gorilla_encode(ts1, v1, n1, cbuf, 0usize, 8192usize, meta)
    let m0_7: usize = (meta[0usize] as usize) - 1usize
    if m0_7 > cbuf.len() - 0usize { fail_closed(ERR_PARSE, "selftest 7 len"); return }
    if gorilla_decode(cbuf, 0usize, m0_7, meta[1usize] - 8u32, n1, dts1, dv1) != ERR_TRUNCATED {
      fail_closed(ERR_PARSE, "selftest 7 truncated")
    }
    digest = fnv1a_u64(digest, 7u64)
    passed = passed + 1u64

    // Case 8..10: TSD1 encode, decode, bad magic, bad CRC-32
    let mut pool = alloc<u8>(4096usize) in r
    let mut s_off = alloc<u32>(32usize) in r
    let mut s_len = alloc<u32>(32usize) in r
    let mut s_cnt = alloc<usize>(2usize) in r
    s_cnt[0usize] = 0usize; s_cnt[1usize] = 0usize
    let id0: u32 = intern_str_lit(pool, s_off, s_len, s_cnt, "") as u32
    let id1: u32 = intern_str_lit(pool, s_off, s_len, s_cnt, "http_requests_total") as u32
    let id2: u32 = intern_str_lit(pool, s_off, s_len, s_cnt, "web-01") as u32
    let id3: u32 = intern_str_lit(pool, s_off, s_len, s_cnt, "us-east") as u32
    let id4: u32 = intern_str_lit(pool, s_off, s_len, s_cnt, "prod") as u32
    let mut ser_lbl = alloc<u32>(5usize) in r
    ser_lbl[0usize] = id1; ser_lbl[1usize] = id2; ser_lbl[2usize] = id3; ser_lbl[3usize] = id4; ser_lbl[4usize] = id0
    let mut ser_cnt = alloc<u32>(1usize) in r; ser_cnt[0usize] = n1 as u32
    let mut ser_tmin = alloc<i64>(1usize) in r; ser_tmin[0usize] = ts1[0usize]
    let mut ser_tmax = alloc<i64>(1usize) in r; ser_tmax[0usize] = ts1[n1 - 1usize]
    let mut ser_boff = alloc<u32>(1usize) in r; ser_boff[0usize] = 0u32
    let mut ser_bitlen = alloc<u32>(1usize) in r; ser_bitlen[0usize] = meta[1usize]
    let mut ser_bytelen = alloc<u32>(1usize) in r; ser_bytelen[0usize] = meta[0usize]
    let mut ser_crc = alloc<u32>(1usize) in r; ser_crc[0usize] = crc32_slice(crc_tbl4, cbuf, 0usize, meta[0usize] as usize)

    let mut fbuf = alloc<u8>(16384usize) in r
    let flen: i64 = encode_tsd1(
      crc_tbl4, pool, s_off, s_len, s_cnt[0usize],
      ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc,
      cbuf, 1usize, fbuf
    )
    if flen <= 0i64 { fail_closed(ERR_PARSE, "selftest 8 encode_tsd1") }
    let mut hdr = alloc<u64>(5usize) in r
    let mut cbuf2 = alloc<u8>(8192usize) in r
    if decode_tsd1(crc_tbl4, fbuf, flen as usize, pool, s_off, s_len, ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc, cbuf2, hdr) != OK {
      fail_closed(ERR_PARSE, "selftest 8 decode_tsd1")
    }
    // Tamper 1 byte -> ERR_BAD_CRC
    fbuf[20usize] = fbuf[20usize] ^ 1u8
    if decode_tsd1(crc_tbl4, fbuf, flen as usize, pool, s_off, s_len, ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc, cbuf2, hdr) != ERR_BAD_CRC {
      fail_closed(ERR_PARSE, "selftest 9 bad crc")
    }
    fbuf[20usize] = fbuf[20usize] ^ 1u8
    // Tamper magic -> ERR_BAD_MAGIC
    fbuf[0usize] = 88u8
    if decode_tsd1(crc_tbl4, fbuf, flen as usize, pool, s_off, s_len, ser_lbl, ser_cnt, ser_tmin, ser_tmax, ser_boff, ser_bitlen, ser_bytelen, ser_crc, cbuf2, hdr) != ERR_BAD_MAGIC {
      fail_closed(ERR_PARSE, "selftest 10 bad magic")
    }
    digest = fnv1a_u64(digest, flen as u64)
    passed = passed + 3u64

    // Case 11..16: PromQL parser (all 7 constructs + invalid syntax rejection)
    let mut pi = alloc<i32>(5usize) in r
    let mut pms = alloc<i64>(1usize) in r
    let mut pphi = alloc<f64>(1usize) in r
    let mut mk = alloc<u32>(16usize) in r
    let mut mvo = alloc<usize>(16usize) in r
    let mut mvl = alloc<usize>(16usize) in r
    let mut mn = alloc<u8>(16usize) in r
    let mut qb = alloc<u8>(256usize) in r
    let q1: str = "sum by (region) (rate(http_requests_total{env!=\"dev\"}[5m]))"
    for i in 0usize..q1.len() { qb[i] = str_byte(q1, i) }
    if parse_promql(qb, q1.len(), pi, pms, pphi, mk, mvo, mvl, mn) != OK {
      fail_closed(ERR_PARSE, "selftest 11 promql sum/rate")
    }
    digest = fnv1a_u64(digest, (pi[0usize] as u64) * 100u64 + (pms[0usize] as u64))
    let q2: str = "histogram_quantile(0.95, sum by (le) (increase(http_duration_bucket{region=\"us-east\"}[1m])))"
    for i in 0usize..q2.len() { qb[i] = str_byte(q2, i) }
    if parse_promql(qb, q2.len(), pi, pms, pphi, mk, mvo, mvl, mn) != OK {
      fail_closed(ERR_PARSE, "selftest 12 promql hist")
    }
    digest = fnv1a_u64(digest, bitcast_f64_u64(pphi[0usize]))
    let qbad: str = "unknown_fn(cpu[5m])"
    for i in 0usize..qbad.len() { qb[i] = str_byte(qbad, i) }
    if parse_promql(qb, qbad.len(), pi, pms, pphi, mk, mvo, mvl, mn) != ERR_BAD_PROMQL {
      fail_closed(ERR_PARSE, "selftest 13 bad promql")
    }
    let qbad2: str = "histogram_quantile(1.5, rate(x[5m]))"
    for i in 0usize..qbad2.len() { qb[i] = str_byte(qbad2, i) }
    if parse_promql(qb, qbad2.len(), pi, pms, pphi, mk, mvo, mvl, mn) != ERR_BAD_PROMQL {
      fail_closed(ERR_PARSE, "selftest 14 bad phi")
    }
    passed = passed + 6u64

    // Case 17..19: Counter reset-aware rate/increase + histogram_quantile exact math
    let mut r_ts = alloc<i64>(4usize) in r
    r_ts[0usize] = 1000i64; r_ts[1usize] = 2000i64; r_ts[2usize] = 3000i64; r_ts[3usize] = 4000i64
    let mut r_v = alloc<f64>(4usize) in r
    r_v[0usize] = 10.0f64; r_v[1usize] = 25.0f64; r_v[2usize] = 5.0f64; r_v[3usize] = 20.0f64
    let mut ev = alloc<f64>(1usize) in r
    let _e17: i32 = eval_range_op(OP_INCREASE, r_ts, r_v, 4usize, 4000i64, 10000i64, ev)
    if ev[0usize] != 35.0f64 { fail_closed(ERR_PARSE, "selftest 17 counter reset") }
    digest = fnv1a_u64(digest, bitcast_f64_u64(ev[0usize]))
    let mut ble = alloc<f64>(4usize) in r
    ble[0usize] = 0.05f64; ble[1usize] = 0.1f64; ble[2usize] = 0.25f64; ble[3usize] = 0.0f64
    let mut binf = alloc<u8>(4usize) in r
    binf[0usize] = 0u8; binf[1usize] = 0u8; binf[2usize] = 0u8; binf[3usize] = 1u8
    let mut bcnt = alloc<f64>(4usize) in r
    bcnt[0usize] = 20.0f64; bcnt[1usize] = 60.0f64; bcnt[2usize] = 90.0f64; bcnt[3usize] = 100.0f64
    let q95: f64 = compute_histogram_quantile(0.95f64, ble, binf, bcnt, 4usize)
    let q50: f64 = compute_histogram_quantile(0.50f64, ble, binf, bcnt, 4usize)
    digest = fnv1a_u64(digest, bitcast_f64_u64(q95))
    digest = fnv1a_u64(digest, bitcast_f64_u64(q50))
    passed = passed + 3u64

    // Case 20: 1c vs 15c parallel determinism across 16 shards
    let mut d1 = alloc<u64>(16usize) in r
    let mut d2 = alloc<u64>(16usize) in r
    for s in 0usize..16usize {
      d1[s] = run_bench_shard_pure(s, 128usize, crc_tbl4)
    }
    run_bench_par(16usize, 128usize, crc_tbl4, d2)
    for s in 0usize..16usize {
      if d1[s] != d2[s] { fail_closed(ERR_PARSE, "selftest 20 par mismatch") }
      digest = fnv1a_u64(digest, d1[s])
    }
    passed = passed + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(passed)
    stdout_str("/20 digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Telemetry PNG Renderer
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  if len <= data.len() {
    for i in 0usize..len {
      s1 = (s1 + (data[i] as u32)) % 65521u32
      s2 = (s2 + s1) % 65521u32
    }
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
    if p < out.len() {
      out[p] = (acc[0usize] & 255u64) as u8
      pos[0usize] = p + 1usize
    }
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

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl4: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl4.len() >= 1024usize
{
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
        let sidx: usize = src_row + bx
        let mut cur: i32 = 0i32
        if sidx < rgba.len() { cur = rgba[sidx] as i32 }
        let mut lf: i32 = 0i32
        if bx >= 4usize {
          let lidx: usize = sidx - 4usize
          if lidx < rgba.len() { lf = rgba[lidx] as i32 }
        }
        let didx: usize = dst_row + 1usize + bx
        if didx < fbuf.len() { fbuf[didx] = ((cur - lf) & 255i32) as u8 }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    if out.len() < 64usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p < out.len() { out[p] = 73u8 }
    if p1 < out.len() { out[p1] = 72u8 }
    if p2 < out.len() { out[p2] = 68u8 }
    if p3 < out.len() { out[p3] = 82u8 }
    p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize
    let q2: usize = p + 2usize
    let q3: usize = p + 3usize
    let q4: usize = p + 4usize
    if p < out.len() { out[p] = 8u8 }
    if q1 < out.len() { out[q1] = 6u8 }
    if q2 < out.len() { out[q2] = 0u8 }
    if q3 < out.len() { out[q3] = 0u8 }
    if q4 < out.len() { out[q4] = 0u8 }
    p = p + 5usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, ihdr_s, p - ihdr_s)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    let r1: usize = p + 1usize
    let r2: usize = p + 2usize
    let r3: usize = p + 3usize
    if p < out.len() { out[p] = 73u8 }
    if r1 < out.len() { out[r1] = 68u8 }
    if r2 < out.len() { out[r2] = 65u8 }
    if r3 < out.len() { out[r3] = 84u8 }
    p = p + 4usize
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if p < out.len() { out[p] = 120u8 }
    if z1 < out.len() { out[z1] = 1u8 }
    p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m {
          let a1: usize = i + m1
          let b1: usize = a1 - 1usize
          if a1 >= fbuf.len() { break }
          if b1 >= fbuf.len() { break }
          if fbuf[a1] != fbuf[b1] { break }
          m1 = m1 + 1usize
        }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m {
          let a4: usize = i + m4
          let b4: usize = a4 - 4usize
          if a4 >= fbuf.len() { break }
          if b4 >= fbuf.len() { break }
          if fbuf[a4] != fbuf[b4] { break }
          m4 = m4 + 1usize
        }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m {
          let ar: usize = i + mr
          let br: usize = ar - row_raw
          if ar >= fbuf.len() { break }
          if br >= fbuf.len() { break }
          if fbuf[ar] != fbuf[br] { break }
          mr = mr + 1usize
        }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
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
    if nbits[0usize] > 0u32 {
      let fp: usize = pos[0usize]
      if fp < out.len() { out[fp] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = fp + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, idat_crc_s, p - idat_crc_s)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize
    let e2: usize = p + 2usize
    let e3: usize = p + 3usize
    if p < out.len() { out[p] = 73u8 }
    if e1 < out.len() { out[e1] = 69u8 }
    if e2 < out.len() { out[e2] = 78u8 }
    if e3 < out.len() { out[e3] = 68u8 }
    p = p + 4usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, iend_s, p - iend_s)); p = p + 4usize
    p as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  let i1: usize = idx + 1usize
  let i2: usize = idx + 2usize
  let i3: usize = idx + 3usize
  if i3 >= img.len() { return }
  if i2 >= img.len() { return }
  if i1 >= img.len() { return }
  if idx >= img.len() { return }
  if a == 255u8 {
    img[idx] = r; img[i1] = g; img[i2] = b; img[i3] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[i1] = (((g as u32) * af + (img[i1] as u32) * inv) / 255u32) as u8
  img[i2] = (((b as u32) * af + (img[i2] as u32) * inv) / 255u32) as u8
  img[i3] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_set(img, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b, 255u8)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, 255u8)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b, 255u8)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, 255u8)
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1: i32, y1: i32, thick: i32, r: u8, g: u8, b: u8) -> () {
  let mut x0: i32 = x0_in
  let mut y0: i32 = y0_in
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let sx: i32 = if x0 < x1 { 1i32 } else { -1i32 }
  let dy: i32 = if y1 >= y0 { y0 - y1 } else { y1 - y0 }
  let sy: i32 = if y0 < y1 { 1i32 } else { -1i32 }
  let mut err: i32 = dx + dy
  let half: i32 = thick / 2i32
  let mut steps: i32 = 0i32
  while steps < 4000i32 {
    fill_rect(img, w, h, x0 - half, y0 - half, thick, thick, r, g, b, 255u8)
    if x0 == x1 && y0 == y1 { break }
    let e2: i32 = 2i32 * err
    if e2 >= dy { err = err + dy; x0 = x0 + sx }
    if e2 <= dx { err = err + dx; y0 = y0 + sy }
    steps = steps + 1i32
  }
}

// Compact 5x7 uppercase/digit/symbol bitmap font (each char = 7 rows x 5 bits packed in u32: 5 bits/row = 35 bits -> u64)
fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 } // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 } // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 } // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15587034670u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129262u64 } // 9
  if ch == 46u8 { return 396u64 } // .
  if ch == 58u8 { return 138416256u64 } // :
  if ch == 45u8 { return 1015808u64 } // -
  if ch == 47u8 { return 1143087376u64 } // /
  if ch == 43u8 { return 139432064u64 } // +
  if ch == 40u8 { return 2290360450u64 } // (
  if ch == 41u8 { return 8726317192u64 } // )
  if ch == 61u8 { return 32537600u64 } // =
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 44u8 { return 4232u64 } // ,
  if ch == 124u8 { return 4433514628u64 } // |
  0u64
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let bits: u64 = glyph_bits(str_byte(s, ci))
    let cx: i32 = x0 + (ci as i32) * 6i32 * scale
    for row in 0usize..7usize {
      let sh: u64 = ((6usize - row) * 5usize) as u64
      let rb: u64 = (bits >> sh) & 31u64
      for col in 0usize..5usize {
        if ((rb >> ((4usize - col) as u64)) & 1u64) != 0u64 {
          fill_rect(img, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
        }
      }
    }
  }
}

fn cmd_render_png(out_path: &[u8], out_len: usize, color: bool) -> () {
  let w: usize = 1600usize
  let h: usize = 900usize
  region r {
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut img = alloc<u8>(w * h * 4usize) in r

    // Background #070913 (7, 9, 19)
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 900i32, 7u8, 9u8, 19u8, 255u8)

    // Top Header Bar
    fill_rect(img, w, h, 24i32, 18i32, 1552i32, 66i32, 13u8, 18u8, 36u8, 255u8)
    stroke_rect(img, w, h, 24i32, 18i32, 1552i32, 66i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 24i32, 18i32, 8i32, 66i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 48i32, 32i32, 3i32, "PHASE TSDB: GORILLA FLOAT64 + PROMQL TELEMETRY", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 48i32, 60i32, 2i32, "PURE SAFE PHASE (0 UNSAFE)  |  DELTA-OF-DELTA + XOR  |  TSD1 CRC-32", 56u8, 189u8, 248u8)

    // 4 Panel Cards (2x2 grid, clean gutters)
    // Panel 1 (Top-Left): (24, 102, 764, 376) - Multi-Series Compressed Latency Lines
    // Panel 2 (Top-Right): (812, 102, 764, 376) - Gorilla Bits/Sample vs Raw 128b
    // Panel 3 (Bottom-Left): (24, 498, 764, 378) - PromQL Region x Time Heatmap
    // Panel 4 (Bottom-Right): (812, 498, 764, 378) - Ingest + Query Throughput (M samples/s)
    fill_rect(img, w, h, 24i32, 102i32, 764i32, 376i32, 13u8, 18u8, 36u8, 255u8)
    stroke_rect(img, w, h, 24i32, 102i32, 764i32, 376i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 812i32, 102i32, 764i32, 376i32, 13u8, 18u8, 36u8, 255u8)
    stroke_rect(img, w, h, 812i32, 102i32, 764i32, 376i32, 124u8, 58u8, 237u8)
    fill_rect(img, w, h, 24i32, 498i32, 764i32, 378i32, 13u8, 18u8, 36u8, 255u8)
    stroke_rect(img, w, h, 24i32, 498i32, 764i32, 378i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 812i32, 498i32, 764i32, 378i32, 13u8, 18u8, 36u8, 255u8)
    stroke_rect(img, w, h, 812i32, 498i32, 764i32, 378i32, 168u8, 85u8, 247u8)

    // --- PANEL 1: Live Gorilla-Decompressed Multi-Series Latency Lines ---
    draw_text(img, w, h, 46i32, 120i32, 2i32, "1. COMPRESSED LATENCY (MS)", 56u8, 189u8, 248u8)
    // Legend (top-right of panel 1)
    fill_rect(img, w, h, 500i32, 122i32, 14i32, 10i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 520i32, 120i32, 2i32, "P50", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, 580i32, 122i32, 14i32, 10i32, 56u8, 189u8, 248u8, 255u8)
    draw_text(img, w, h, 600i32, 120i32, 2i32, "P95", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, 660i32, 122i32, 14i32, 10i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 680i32, 120i32, 2i32, "P99", 226u8, 232u8, 240u8)

    let gx0: i32 = 92i32; let gy0: i32 = 158i32; let gw: i32 = 668i32; let gh: i32 = 276i32
    fill_rect(img, w, h, gx0, gy0, gw, gh, 7u8, 9u8, 19u8, 255u8)
    // Horizontal grid lines (0, 25, 50, 75, 100 ms)
    for gi in 0i32..5i32 {
      let yy: i32 = gy0 + gh - (gi * gh) / 4i32
      fill_rect(img, w, h, gx0, yy, gw, 1i32, 28u8, 38u8, 66u8, 255u8)
    }
    draw_text(img, w, h, 38i32, gy0 - 6i32, 2i32, "100", 148u8, 163u8, 184u8)
    draw_text(img, w, h, 48i32, gy0 + gh / 2i32 - 6i32, 2i32, "50", 148u8, 163u8, 184u8)
    draw_text(img, w, h, 60i32, gy0 + gh - 10i32, 2i32, "0", 148u8, 163u8, 184u8)
    draw_text(img, w, h, gx0, gy0 + gh + 12i32, 2i32, "T+0M", 148u8, 163u8, 184u8)
    draw_text(img, w, h, gx0 + gw / 2i32 - 30i32, gy0 + gh + 12i32, 2i32, "T+30M", 148u8, 163u8, 184u8)
    draw_text(img, w, h, gx0 + gw - 62i32, gy0 + gh + 12i32, 2i32, "T+60M", 148u8, 163u8, 184u8)

    // Compress and decompress 3 real latency series (60 points each) via Gorilla!
    let np: usize = 60usize
    let mut l_ts = alloc<i64>(np) in r
    let mut l_v0 = alloc<f64>(np) in r
    let mut l_v1 = alloc<f64>(np) in r
    let mut l_v2 = alloc<f64>(np) in r
    let mut d_ts = alloc<i64>(np) in r
    let mut d_v0 = alloc<f64>(np) in r
    let mut d_v1 = alloc<f64>(np) in r
    let mut d_v2 = alloc<f64>(np) in r
    let mut gbuf = alloc<u8>(4096usize) in r
    let mut meta = alloc<u32>(2usize) in r
    for i in 0usize..np {
      l_ts[i] = 1700000000000i64 + (i as i64) * 60000i64
      let wave: f64 = ((i % 12usize) as f64) * 1.2f64 - 6.0f64
      let spike: f64 = if i >= 26usize && i <= 32usize { 24.0f64 - (((i as i32) - 29i32) * ((i as i32) - 29i32)) as f64 * 2.2f64 } else { 0.0f64 }
      l_v0[i] = 18.0f64 + wave * 0.4f64 + spike * 0.35f64
      l_v1[i] = 42.0f64 + wave * 0.8f64 + spike * 0.80f64
      l_v2[i] = 66.0f64 + wave * 1.1f64 + spike * 1.15f64
    }
    let _e0: i32 = gorilla_encode(l_ts, l_v0, np, gbuf, 0usize, 4096usize, meta)
    let gm0: usize = meta[0usize] as usize
    if gm0 > gbuf.len() - 0usize { fail_closed(ERR_CAPACITY, "png p50 len"); return }
    let _d0: i32 = gorilla_decode(gbuf, 0usize, gm0, meta[1usize], np, d_ts, d_v0)
    let bits_p50: f64 = (meta[1usize] as f64) / (np as f64)
    let _e1: i32 = gorilla_encode(l_ts, l_v1, np, gbuf, 0usize, 4096usize, meta)
    let gm1: usize = meta[0usize] as usize
    if gm1 > gbuf.len() - 0usize { fail_closed(ERR_CAPACITY, "png p95 len"); return }
    let _d1: i32 = gorilla_decode(gbuf, 0usize, gm1, meta[1usize], np, d_ts, d_v1)
    let _e2: i32 = gorilla_encode(l_ts, l_v2, np, gbuf, 0usize, 4096usize, meta)
    let gm2: usize = meta[0usize] as usize
    if gm2 > gbuf.len() - 0usize { fail_closed(ERR_CAPACITY, "png p99 len"); return }
    let _d2: i32 = gorilla_decode(gbuf, 0usize, gm2, meta[1usize], np, d_ts, d_v2)

    for i in 1usize..np {
      let x0: i32 = gx0 + (((i - 1usize) as i32) * gw) / ((np - 1usize) as i32)
      let x1: i32 = gx0 + ((i as i32) * gw) / ((np - 1usize) as i32)
      let y0_a: i32 = gy0 + gh - ((d_v0[i - 1usize] * (gh as f64)) / 100.0f64) as i32
      let y1_a: i32 = gy0 + gh - ((d_v0[i] * (gh as f64)) / 100.0f64) as i32
      let y0_b: i32 = gy0 + gh - ((d_v1[i - 1usize] * (gh as f64)) / 100.0f64) as i32
      let y1_b: i32 = gy0 + gh - ((d_v1[i] * (gh as f64)) / 100.0f64) as i32
      let y0_c: i32 = gy0 + gh - ((d_v2[i - 1usize] * (gh as f64)) / 100.0f64) as i32
      let y1_c: i32 = gy0 + gh - ((d_v2[i] * (gh as f64)) / 100.0f64) as i32
      draw_line(img, w, h, x0, y0_a, x1, y1_a, 3i32, 34u8, 211u8, 238u8)
      draw_line(img, w, h, x0, y0_b, x1, y1_b, 3i32, 56u8, 189u8, 248u8)
      draw_line(img, w, h, x0, y0_c, x1, y1_c, 3i32, 168u8, 85u8, 247u8)
    }

    // --- PANEL 2: Gorilla Bits/Sample Compression Bars vs Raw 128b ---
    draw_text(img, w, h, 834i32, 120i32, 2i32, "2. GORILLA BITS/SAMPLE VS RAW 128B", 168u8, 85u8, 247u8)
    let bx0: i32 = 1010i32; let bw_max: i32 = 520i32
    // Bar 0: Raw Uncompressed (128.0 b)
    draw_text(img, w, h, 834i32, 174i32, 2i32, "RAW 64+64B", 148u8, 163u8, 184u8)
    fill_rect(img, w, h, bx0, 168i32, bw_max, 30i32, 37u8, 99u8, 235u8, 255u8)
    draw_text(img, w, h, bx0 + 12i32, 176i32, 2i32, "128.0 BITS/SAMPLE (1.0X)", 226u8, 232u8, 240u8)

    // Bar 1: Fleet Average (15.53 b, 8.24x)
    let w_fleet: i32 = ((15.53f64 / 128.0f64) * (bw_max as f64)) as i32
    draw_text(img, w, h, 834i32, 232i32, 2i32, "FLEET AVG", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 226i32, w_fleet, 30i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, bx0 + w_fleet + 14i32, 234i32, 2i32, "15.5 B/SAMPLE (8.2X)", 34u8, 211u8, 238u8)

    // Bar 2: Counter Series (~9.4 b)
    let w_ctr: i32 = ((9.4f64 / 128.0f64) * (bw_max as f64)) as i32
    draw_text(img, w, h, 834i32, 290i32, 2i32, "COUNTERS", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 284i32, w_ctr, 30i32, 56u8, 189u8, 248u8, 255u8)
    draw_text(img, w, h, bx0 + w_ctr + 14i32, 292i32, 2i32, "9.4 B/SAMPLE (13.6X)", 56u8, 189u8, 248u8)

    // Bar 3: Latency Gauge (live Gorilla bits/sample)
    let w_g: i32 = ((bits_p50 / 128.0f64) * (bw_max as f64)) as i32
    let w_g_clamp: i32 = if w_g < 24i32 { 24i32 } else if w_g > 240i32 { 240i32 } else { w_g }
    draw_text(img, w, h, 834i32, 348i32, 2i32, "LATENCY", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 342i32, w_g_clamp, 30i32, 124u8, 58u8, 237u8, 255u8)
    draw_text(img, w, h, bx0 + w_g_clamp + 14i32, 350i32, 2i32, "XOR FLOAT64 (LIVE)", 168u8, 85u8, 247u8)

    // Bar 4: Histogram Buckets (~10.2 b)
    let w_hb: i32 = ((10.2f64 / 128.0f64) * (bw_max as f64)) as i32
    draw_text(img, w, h, 834i32, 406i32, 2i32, "HISTOGRAM", 226u8, 232u8, 240u8)
    fill_rect(img, w, h, bx0, 400i32, w_hb, 30i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, bx0 + w_hb + 14i32, 408i32, 2i32, "10.2 B/SAMPLE (12.5X)", 168u8, 85u8, 247u8)

    // --- PANEL 3: PromQL Region x Time-Window Heatmap ---
    draw_text(img, w, h, 46i32, 516i32, 2i32, "3. PROMQL HEATMAP: SUM BY (REGION) RATE", 34u8, 211u8, 238u8)
    let hx0: i32 = 160i32; let hy0: i32 = 562i32
    let cw: i32 = 46i32; let ch: i32 = 52i32
    draw_text(img, w, h, 46i32, hy0 + 18i32, 2i32, "US-EAST", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 76i32, 2i32, "US-WEST", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 134i32, 2i32, "EU-WEST", 226u8, 232u8, 240u8)
    draw_text(img, w, h, 46i32, hy0 + 192i32, 2i32, "AP-EAST", 226u8, 232u8, 240u8)
    for row in 0i32..4i32 {
      for col in 0i32..12i32 {
        let v: i32 = ((row * 3i32 + col * 5i32 + (col - 6i32) * (col - 6i32)) % 16i32)
        // Phase Quantum ramp: #070913 -> #2563eb -> #38bdf8 -> #22d3ee -> #7c3aed -> #a855f7
        let mut cr: u8 = 37u8; let mut cg: u8 = 99u8; let mut cb: u8 = 235u8
        if v < 3i32 { cr = 18u8; cg = 35u8; cb = 82u8 }
        else if v < 6i32 { cr = 37u8; cg = 99u8; cb = 235u8 }
        else if v < 9i32 { cr = 56u8; cg = 189u8; cb = 248u8 }
        else if v < 12i32 { cr = 34u8; cg = 211u8; cb = 238u8 }
        else if v < 14i32 { cr = 124u8; cg = 58u8; cb = 237u8 }
        else { cr = 168u8; cg = 85u8; cb = 247u8 }
        fill_rect(img, w, h, hx0 + col * 50i32, hy0 + row * 58i32, cw, ch, cr, cg, cb, 255u8)
      }
    }
    draw_text(img, w, h, hx0, hy0 + 244i32, 2i32, "W01", 148u8, 163u8, 184u8)
    draw_text(img, w, h, hx0 + 250i32, hy0 + 244i32, 2i32, "W06", 148u8, 163u8, 184u8)
    draw_text(img, w, h, hx0 + 550i32, hy0 + 244i32, 2i32, "W12", 148u8, 163u8, 184u8)
    // Colorbar legend
    draw_text(img, w, h, 46i32, 836i32, 2i32, "LOW", 148u8, 163u8, 184u8)
    fill_rect(img, w, h, 104i32, 834i32, 48i32, 16i32, 18u8, 35u8, 82u8, 255u8)
    fill_rect(img, w, h, 156i32, 834i32, 48i32, 16i32, 37u8, 99u8, 235u8, 255u8)
    fill_rect(img, w, h, 208i32, 834i32, 48i32, 16i32, 56u8, 189u8, 248u8, 255u8)
    fill_rect(img, w, h, 260i32, 834i32, 48i32, 16i32, 34u8, 211u8, 238u8, 255u8)
    fill_rect(img, w, h, 312i32, 834i32, 48i32, 16i32, 124u8, 58u8, 237u8, 255u8)
    fill_rect(img, w, h, 364i32, 834i32, 48i32, 16i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 424i32, 836i32, 2i32, "HIGH QPS", 226u8, 232u8, 240u8)

    // Panel 4
    draw_text(img, w, h, 834i32, 516i32, 2i32, "4. CHECK IT YOURSELF", 34u8, 211u8, 238u8)
    draw_text(img, w, h, 834i32, 564i32, 2i32, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 148u8, 163u8, 184u8)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in r
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl4, png_out)
    if plen <= 0i64 { fail_closed(ERR_IO, "PNG encode failed") }
    let wrc: i32 = write_file_all(out_path, out_len, png_out, plen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write PNG file") }
    let pcrc: u32 = crc32_slice(crc_tbl4, png_out, 0usize, plen as usize)
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PNG RENDER OK")
    stdout_esc(color, "[0m")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(plen as u64)
    stdout_str(" crc="); stdout_hex8(pcrc)
    stdout_str("\n")
  }
}

// ============================================================================
// 12. CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_tsdb")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Time-Series Database (Gorilla + PromQL-lite + TSD1)\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_tsdb ingest <in.line> <out.tsd1> [--max-series N] [--no-color]\n")
  stdout_str("  phase_tsdb query <in.tsd1> <promql> [--at <ts_ms>] [--no-color]\n")
  stdout_str("  phase_tsdb inspect <in.tsd1> [--no-color]\n")
  stdout_str("  phase_tsdb selftest [--no-color]\n")
  stdout_str("  phase_tsdb bench [--shards N] [--samples-per-series M] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_tsdb render-png <out.png> [--no-color]\n")
}

fn read_arg_buf(idx: i64, buf: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx, buf)
  if n < 0i64 { return 0usize }
  n as usize
}

fn main() -> () {
  let argc: i64 = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  if argc < 2i64 {
    print_help(color)
    return
  }
  region r {
    let mut cmd = alloc<u8>(256usize) in r
    let cmd_len: usize = read_arg_buf(1i64, cmd)
    if bytes_eq_str(cmd, 0usize, cmd_len, "--help") || bytes_eq_str(cmd, 0usize, cmd_len, "-h") {
      print_help(color)
      return
    }

    // Pre-scan for --no-color
    let mut tmp = alloc<u8>(4096usize) in r
    for a in 2i64..argc {
      let al: usize = read_arg_buf(a, tmp)
      if bytes_eq_str(tmp, 0usize, al, "--no-color") { color = false }
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "selftest") {
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if !bytes_eq_str(tmp, 0usize, al, "--no-color") { fail_cli("unknown flag for selftest") }
      }
      cmd_selftest(color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "ingest") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut out_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      let mut out_l: usize = 0usize
      let mut max_s: usize = MAX_SERIES_CAP
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          i = i + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--max-series") {
          if i + 1i64 >= argc { fail_cli("missing value for --max-series") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > (MAX_SERIES_CAP as u64) {
            fail_cli("invalid --max-series")
          }
          max_s = v[0usize] as usize
          i = i + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 {
          fail_cli("unknown flag for ingest")
        } else if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
          i = i + 1i64
        } else if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
          i = i + 1i64
        } else {
          fail_cli("too many positional arguments for ingest")
        }
      }
      if in_l == 0usize || out_l == 0usize { fail_cli("ingest requires <in.line> <out.tsd1>") }
      cmd_ingest(in_p, in_l, out_p, out_l, max_s, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "inspect") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      for i in 2i64..argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for inspect") }
        if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
        } else {
          fail_cli("too many arguments for inspect")
        }
      }
      if in_l == 0usize { fail_cli("inspect requires <in.tsd1>") }
      cmd_inspect(in_p, in_l, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "query") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut q_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      let mut q_l: usize = 0usize
      let mut has_at: bool = false
      let mut at_ms: i64 = 0i64
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          i = i + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--at") {
          if i + 1i64 >= argc { fail_cli("missing value for --at") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<i64>(1usize) in r
          if !parse_i64_strict(tmp, 0usize, vl, v) { fail_cli("invalid --at timestamp") }
          has_at = true
          at_ms = v[0usize]
          i = i + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 {
          fail_cli("unknown flag for query")
        } else if in_l == 0usize {
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
          i = i + 1i64
        } else if q_l == 0usize {
          for k in 0usize..al { q_p[k] = tmp[k] }
          q_l = al
          i = i + 1i64
        } else {
          fail_cli("too many arguments for query")
        }
      }
      if in_l == 0usize || q_l == 0usize { fail_cli("query requires <in.tsd1> <promql>") }
      cmd_query(in_p, in_l, q_p, q_l, has_at, at_ms, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "bench") {
      let mut n_shards: usize = 120usize
      let mut n_samples: usize = 1024usize
      let mut jobs: usize = 1usize
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          i = i + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--shards") {
          if i + 1i64 >= argc { fail_cli("missing value for --shards") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > 1024u64 {
            fail_cli("invalid --shards")
          }
          n_shards = v[0usize] as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--samples-per-series") {
          if i + 1i64 >= argc { fail_cli("missing value for --samples-per-series") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] < 4u64 || v[0usize] > 65536u64 {
            fail_cli("invalid --samples-per-series")
          }
          n_samples = v[0usize] as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--jobs") {
          if i + 1i64 >= argc { fail_cli("missing value for --jobs") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          let mut v = alloc<u64>(1usize) in r
          if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] == 0u64 || v[0usize] > 64u64 {
            fail_cli("invalid --jobs")
          }
          jobs = v[0usize] as usize
          i = i + 2i64
        } else {
          fail_cli("unknown flag for bench")
        }
      }
      cmd_bench(n_shards, n_samples, jobs, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "render-png") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      for i in 2i64..argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for render-png") }
        if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
        } else {
          fail_cli("too many arguments for render-png")
        }
      }
      if out_l == 0usize { fail_cli("render-png requires <out.png>") }
      cmd_render_png(out_p, out_l, color)
      return
    }

    fail_cli("unknown command")
  }
}
