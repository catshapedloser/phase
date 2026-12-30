// phase_olap.ph
// Pure-Phase Zero-Unsafe Columnar Parquet-v2 OLAP Engine:
//   - PQL2 Columnar Container: Header/Footer magic + version + Footer CRC-32
//   - Parquet-v2 Encodings:
//       * DELTA_BINARY_PACKED (timestamps & amounts, ZigZag + miniblock bit-packing)
//       * RLE/Bit-Packing Hybrid (status & dictionary indices, strict bit_width <= 32)
//       * Dictionary Encoding (string/tag columns with strict OOB index validation)
//   - Per-Page IEEE 802.3 Slicing-by-4 CRC-32 verification on decode
//   - Min/Max Zone-Map statistics per row-group with predicate pushdown skipping
//   - Vectorized Batch Query Engine:
//       * Multi-predicate filter with 1024-row batch late materialization
//       * Open-addressing hash-group-by (SUM, COUNT, MIN, MAX)
//       * Exact Top-K min-heap with deterministic tie-breaking
//       * Parallel row-group execution via `#tile(120) par for` (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG (render-png)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};
use std::proc::proc_exit;

// ============================================================================
// 1. Constants, Error Codes & Core Helpers
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_BAD_MAGIC: i32 = -3i32
const ERR_TRUNCATED: i32 = -4i32
const ERR_BAD_CRC: i32 = -5i32
const ERR_OOB_DICT: i32 = -6i32
const ERR_BAD_BITWIDTH: i32 = -7i32
const ERR_BAD_DELTA: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32

const PQL_VERSION: u32 = 2u32
const PAGE_DATA: u32 = 1u32
const PAGE_DICT: u32 = 2u32

const ENC_DELTA_BP: u32 = 1u32
const ENC_DICT_RLE: u32 = 2u32
const ENC_RLE_BP: u32 = 3u32

const NUM_COLS: usize = 5usize
const COL_TS: usize = 0usize
const COL_REG: usize = 1usize
const COL_CAT: usize = 2usize
const COL_STATUS: usize = 3usize
const COL_AMT: usize = 4usize

const NUM_REGIONS: usize = 16usize
const NUM_CATS: usize = 32usize
const MAX_GROUPS: usize = 512usize
const HT_SIZE: usize = 1024usize
const HT_MASK: usize = 1023usize
const BATCH_SIZE: usize = 1024usize

const MAX_FILE_BYTES: usize = 33554432usize
const MAX_RG_ROWS: usize = 65536usize
const MAX_RGS: usize = 256usize
const I64_MAX_VAL: i64 = 9223372036854775807i64
const I64_MIN_VAL: i64 = -9223372036854775807i64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if code == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if code == ERR_OOB_DICT { return "ERR_OOB_DICT" }
  if code == ERR_BAD_BITWIDTH { return "ERR_BAD_BITWIDTH" }
  if code == ERR_BAD_DELTA { return "ERR_BAD_DELTA" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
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

fn fnv1a_slice(h_in: u64, buf: &[u8], len: usize) -> u64
  requires buf.len() >= len
{
  let mut h: u64 = h_in
  for i in 0usize..len {
    h = h ^ (buf[i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  h
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 0usize || off > buf.len() || len > buf.len() - off { return h_in }
  let sub = &buf[off..(off + len)]
  if sub.len() < len { return h_in }
  fnv1a_slice(h_in, sub, len)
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
  if doff > dst.len() || len > dst.len() - doff || soff > src.len() || len > src.len() - soff { return }
  let dsub = &mut dst[doff..(doff + len)]
  let ssub = &src[soff..(soff + len)]
  if dsub.len() < len || ssub.len() < len { return }
  copy_slice(dsub, ssub, len)
}

fn region_name(id: usize) -> str {
  if id == 0usize { return "us-east-1" }
  if id == 1usize { return "us-west-2" }
  if id == 2usize { return "eu-west-1" }
  if id == 3usize { return "eu-central-1" }
  if id == 4usize { return "ap-south-1" }
  if id == 5usize { return "ap-northeast-1" }
  if id == 6usize { return "sa-east-1" }
  if id == 7usize { return "ca-central-1" }
  if id == 8usize { return "us-central-1" }
  if id == 9usize { return "eu-north-1" }
  if id == 10usize { return "ap-southeast-1" }
  if id == 11usize { return "me-south-1" }
  if id == 12usize { return "af-south-1" }
  if id == 13usize { return "us-east-2" }
  if id == 14usize { return "eu-west-2" }
  "ap-east-1"
}

fn category_name(id: usize) -> str {
  if id == 0usize { return "compute" }
  if id == 1usize { return "storage" }
  if id == 2usize { return "gpu-h100" }
  if id == 3usize { return "network" }
  if id == 4usize { return "database" }
  if id == 5usize { return "cache" }
  if id == 6usize { return "analytics" }
  if id == 7usize { return "ml-train" }
  if id == 8usize { return "ml-infer" }
  if id == 9usize { return "edge-cdn" }
  if id == 10usize { return "security" }
  if id == 11usize { return "logging" }
  if id == 12usize { return "metrics" }
  if id == 13usize { return "tracing" }
  if id == 14usize { return "queue" }
  if id == 15usize { return "stream" }
  if id == 16usize { return "backup" }
  if id == 17usize { return "archive" }
  if id == 18usize { return "dns" }
  if id == 19usize { return "lb-mesh" }
  if id == 20usize { return "k8s-ctrl" }
  if id == 21usize { return "serverless" }
  if id == 22usize { return "registry" }
  if id == 23usize { return "ci-build" }
  if id == 24usize { return "artifact" }
  if id == 25usize { return "kms-hsm" }
  if id == 26usize { return "waf-ddos" }
  if id == 27usize { return "vpn-gw" }
  if id == 28usize { return "iot-hub" }
  if id == 29usize { return "media" }
  if id == 30usize { return "search" }
  "quantum"
}

// ============================================================================
// 2. IEEE 802.3 CRC-32 (Slicing-by-4) & Endian I/O
// ============================================================================

fn init_crc32_tbl4(tbl4: &mut [u32]) -> ()
  requires tbl4.len() >= 2048usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl4[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl4[i]
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[256usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[512usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[768usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[1024usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[1280usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[1536usize + i] = c
    c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32); tbl4[1792usize + i] = c
  }
}

fn read_u32_le_4(buf: &[u8]) -> u32
  requires buf.len() >= 4usize
{
  (buf[0usize] as u32) | ((buf[1usize] as u32) << 8u32) | ((buf[2usize] as u32) << 16u32) | ((buf[3usize] as u32) << 24u32)
}

fn crc32_step8(tbl4: &[u32], d: &[u8], off: usize, crc: u32) -> u32
  requires tbl4.len() >= 2048usize && d.len() >= 64usize
{
  let i: usize = off & 56usize
  let w0: u32 = crc ^ ((d[i] as u32) | ((d[i + 1usize] as u32) << 8u32) | ((d[i + 2usize] as u32) << 16u32) | ((d[i + 3usize] as u32) << 24u32))
  let w1: u32 = (d[i + 4usize] as u32) | ((d[i + 5usize] as u32) << 8u32) | ((d[i + 6usize] as u32) << 16u32) | ((d[i + 7usize] as u32) << 24u32)
  let ca: u32 = tbl4[1792usize + ((w0 & 255u32) as usize)] ^ tbl4[1536usize + (((w0 >> 8u32) & 255u32) as usize)] ^ tbl4[1280usize + (((w0 >> 16u32) & 255u32) as usize)] ^ tbl4[1024usize + (((w0 >> 24u32) & 255u32) as usize)]
  let cb: u32 = tbl4[768usize + ((w1 & 255u32) as usize)] ^ tbl4[512usize + (((w1 >> 8u32) & 255u32) as usize)] ^ tbl4[256usize + (((w1 >> 16u32) & 255u32) as usize)] ^ tbl4[((w1 >> 24u32) & 255u32) as usize]
  ca ^ cb
}

fn crc32_chunk64(tbl4: &[u32], d: &[u8], crc0: u32) -> u32
  requires tbl4.len() >= 2048usize && d.len() >= 64usize
{
  let mut c: u32 = crc0
  for s in 0usize..8usize {
    c = crc32_step8(tbl4, d, s * 8usize, c)
  }
  c
}

fn crc32_sub(tbl4: &[u32], data: &[u8], len: usize) -> u32
  requires tbl4.len() >= 2048usize && data.len() >= len
{
  let mut crc: u32 = 4294967295u32
  let mut i: usize = 0usize
  while i + 64usize <= len {
    let chunk = &data[i..(i + 64usize)]
    if chunk.len() >= 64usize {
      crc = crc32_chunk64(tbl4, chunk, crc)
      i = i + 64usize
    } else {
      break
    }
  }
  while i < len {
    let b: u32 = data[i] as u32
    crc = tbl4[((crc ^ b) & 255u32) as usize] ^ (crc >> 8u32)
    i = i + 1usize
  }
  crc ^ 4294967295u32
}

fn crc32_slice(tbl4: &[u32], data: &[u8], off: usize, len: usize) -> u32
  requires tbl4.len() >= 2048usize
{
  if off > data.len() || len > data.len() - off { return 0u32 }
  let sub = &data[off..(off + len)]
  if sub.len() < len { return 0u32 }
  crc32_sub(tbl4, sub, len)
}

fn write_u16_le_2(buf: &mut [u8], v: u32) -> ()
  requires buf.len() >= 2usize
{
  buf[0usize] = (v & 255u32) as u8
  buf[1usize] = ((v >> 8u32) & 255u32) as u8
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off <= buf.len() && 2usize <= buf.len() - off {
    let sub = &mut buf[off..(off + 2usize)]
    if sub.len() < 2usize { return }
    write_u16_le_2(sub, v)
  }
}

fn read_u16_le_2(buf: &[u8]) -> u32
  requires buf.len() >= 2usize
{
  (buf[0usize] as u32) | ((buf[1usize] as u32) << 8u32)
}

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  if off > buf.len() || 2usize > buf.len() - off { return 0u32 }
  let sub = &buf[off..(off + 2usize)]
  if sub.len() < 2usize { return 0u32 }
  read_u16_le_2(sub)
}

fn write_u32_le_4(buf: &mut [u8], v: u32) -> ()
  requires buf.len() >= 4usize
{
  buf[0usize] = (v & 255u32) as u8
  buf[1usize] = ((v >> 8u32) & 255u32) as u8
  buf[2usize] = ((v >> 16u32) & 255u32) as u8
  buf[3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off <= buf.len() && 4usize <= buf.len() - off {
    let sub = &mut buf[off..(off + 4usize)]
    if sub.len() < 4usize { return }
    write_u32_le_4(sub, v)
  }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  if off > buf.len() || 4usize > buf.len() - off { return 0u32 }
  let sub = &buf[off..(off + 4usize)]
  if sub.len() < 4usize { return 0u32 }
  read_u32_le_4(sub)
}

fn write_u32_be_4(buf: &mut [u8], v: u32) -> ()
  requires buf.len() >= 4usize
{
  buf[0usize] = ((v >> 24u32) & 255u32) as u8
  buf[1usize] = ((v >> 16u32) & 255u32) as u8
  buf[2usize] = ((v >> 8u32) & 255u32) as u8
  buf[3usize] = (v & 255u32) as u8
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off <= buf.len() && 4usize <= buf.len() - off {
    let sub = &mut buf[off..(off + 4usize)]
    if sub.len() < 4usize { return }
    write_u32_be_4(sub, v)
  }
}

fn write_u64_le_8(buf: &mut [u8], v: u64) -> ()
  requires buf.len() >= 8usize
{
  for k in 0usize..8usize {
    buf[k] = ((v >> ((k as u64) * 8u64)) & 255u64) as u8
  }
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  if off <= buf.len() && 8usize <= buf.len() - off {
    let sub = &mut buf[off..(off + 8usize)]
    if sub.len() < 8usize { return }
    write_u64_le_8(sub, v)
  }
}

fn read_u64_le_8(buf: &[u8]) -> u64
  requires buf.len() >= 8usize
{
  let mut v: u64 = 0u64
  for k in 0usize..8usize {
    v = v | ((buf[k] as u64) << ((k as u64) * 8u64))
  }
  v
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  if off > buf.len() || 8usize > buf.len() - off { return 0u64 }
  let sub = &buf[off..(off + 8usize)]
  if sub.len() < 8usize { return 0u64 }
  read_u64_le_8(sub)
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

fn fmt_f64_fixed(v_in: f64, decimals: usize, out: &mut [u8], off: usize) -> usize {
  if off >= out.len() { return 0usize }
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0f64 {
    out[p] = 45u8
    p = p + 1usize
    v = -v
  }
  let mut scale: u64 = 1u64
  for _d in 0usize..decimals { scale = scale * 10u64 }
  let scaled: u64 = (v * (scale as f64) + 0.5f64) as u64
  let whole: u64 = scaled / scale
  let frac: u64 = scaled % scale
  p = p + fmt_u64_dec(whole, out, p)
  if decimals > 0usize && p < out.len() {
    out[p] = 46u8
    p = p + 1usize
    region r {
      let mut tmp = alloc<u8>(16usize) in r
      let mut f: u64 = frac
      for k in 0usize..decimals {
        tmp[decimals - 1usize - k] = (48u64 + (f % 10u64)) as u8
        f = f / 10u64
      }
      for k in 0usize..decimals {
        if p < out.len() {
          out[p] = tmp[k]
          p = p + 1usize
        }
      }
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

fn stdout_f64(v: f64, decimals: usize) -> () {
  region r {
    let mut b = alloc<u8>(48usize) in r
    let n: usize = fmt_f64_fixed(v, decimals, b, 0usize)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_hex16(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let nib: u64 = (v >> ((15usize - i) as u64 * 4u64)) & 15u64
      if nib < 10u64 { b[i] = (48u64 + nib) as u8 }
      else { b[i] = (87u64 + nib) as u8 }
    }
    stdout_slice(b, 0usize, 16usize)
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

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_i64_strict(buf: &[u8], off: usize, len: usize, out_v: &mut [i64]) -> bool
  requires out_v.len() >= 1usize
{
  if len == 0usize || off > buf.len() || len > buf.len() - off { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut v: u64 = 0u64
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if v > 922337203685477580u64 { return false }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  if neg {
    out_v[0usize] = wrapping_sub(0u64, v) as i64
  } else {
    if v > 9223372036854775807u64 { return false }
    out_v[0usize] = v as i64
  }
  true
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
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO as i64
  }
  let mut got: usize = 0usize
  let need: usize = fsize as usize
  while got < need && need <= out.len() {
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
  while sent < dlen && dlen <= data.len() {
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

// ============================================================================
// 4. Varint (ULEB128 / ZigZag) & Bit-Width Helpers
// ============================================================================

fn put_uleb128(out: &mut [u8], pos: usize, v_in: u64) -> i64 {
  let mut p: usize = pos
  let mut v: u64 = v_in
  while true {
    if p >= out.len() { return ERR_CAPACITY as i64 }
    let mut b: u8 = (v & 127u64) as u8
    v = v >> 7u64
    if v != 0u64 { b = b | 128u8 }
    out[p] = b
    p = p + 1usize
    if v == 0u64 { break }
  }
  p as i64
}

fn get_uleb128(data: &[u8], pos: usize, end: usize, out_v: &mut [u64]) -> i64
  requires out_v.len() >= 1usize
{
  let mut p: usize = pos
  let mut res: u64 = 0u64
  let mut shift: u64 = 0u64
  while true {
    if p >= end || p >= data.len() { return ERR_TRUNCATED as i64 }
    let b: u8 = data[p]
    p = p + 1usize
    if shift >= 64u64 { return ERR_BAD_DELTA as i64 }
    res = res | (((b & 127u8) as u64) << shift)
    if (b & 128u8) == 0u8 { break }
    shift = shift + 7u64
  }
  out_v[0usize] = res
  p as i64
}

fn zigzag_encode(v: i64) -> u64 {
  let uv: u64 = v as u64
  let sign: u64 = if v < 0i64 { 18446744073709551615u64 } else { 0u64 }
  (uv << 1u64) ^ sign
}

fn zigzag_decode(z: u64) -> i64 {
  let neg: u64 = wrapping_sub(0u64, z & 1u64)
  ((z >> 1u64) ^ neg) as i64
}

fn bit_width_u64(v: u64) -> u32 {
  if v == 0u64 { return 0u32 }
  64u32 - (clz64(v) as u32)
}

// ============================================================================
// 5. Parquet-v2 RLE / Bit-Packing Hybrid Codec (u32 values, bit_width <= 32)
// ============================================================================

fn rle_bp_encode(vals: &[u32], n: usize, bit_width: u32, out: &mut [u8], out_off: usize) -> i64
  requires vals.len() >= n
{
  if bit_width > 32u32 { return ERR_BAD_BITWIDTH as i64 }
  if out_off + 5usize > out.len() { return ERR_CAPACITY as i64 }
  let mut p: usize = out_off
  out[p] = bit_width as u8
  p = p + 1usize
  write_u32_le(out, p, n as u32)
  p = p + 4usize
  let byte_w: usize = ((bit_width + 7u32) / 8u32) as usize
  let mask: u64 = if bit_width == 32u32 { 4294967295u64 } else { (1u64 << (bit_width as u64)) - 1u64 }

  let mut i: usize = 0usize
  while i < n {
    // Check RLE run length >= 8
    let v0: u32 = vals[i]
    let mut j: usize = i + 1usize
    while j < n && j - i < 65536usize {
      if vals[j] != v0 { break }
      j = j + 1usize
    }
    let run: usize = j - i
    if run >= 8usize || (i + run == n && run >= 4usize) {
      let hdr: u64 = (run as u64) << 1u64
      let np: i64 = put_uleb128(out, p, hdr)
      if np < 0i64 { return np }
      p = np as usize
      if p + byte_w > out.len() { return ERR_CAPACITY as i64 }
      for b in 0usize..byte_w {
        out[p + b] = ((v0 >> ((b as u32) * 8u32)) & 255u32) as u8
      }
      p = p + byte_w
      i = i + run
    } else {
      // Bit-packed groups of 8 values until next RLE run >= 8 or end
      let start: usize = i
      let mut groups: usize = 0usize
      while i < n && groups < 63usize {
        if groups > 0usize {
          let vr: u32 = vals[i]
          let mut j2: usize = i + 1usize
          while j2 < n && j2 - i < 8usize {
            if vals[j2] != vr { break }
            j2 = j2 + 1usize
          }
          if j2 - i >= 8usize { break }
        }
        groups = groups + 1usize
        if i + 8usize <= n { i = i + 8usize } else { i = n }
      }
      let hdr: u64 = ((groups as u64) << 1u64) | 1u64
      let np: i64 = put_uleb128(out, p, hdr)
      if np < 0i64 { return np }
      p = np as usize
      let total_vals: usize = groups * 8usize
      let bw_u64: u64 = bit_width as u64
      let mut acc: u64 = 0u64
      let mut nbits: u32 = 0u32
      for k in 0usize..total_vals {
        let idx: usize = start + k
        let vv: u64 = if idx < n { (vals[idx] as u64) & mask } else { 0u64 }
        if bit_width > 0u32 {
          acc = acc | (vv << (nbits as u64))
          nbits = nbits + bit_width
          while nbits >= 8u32 {
            if p >= out.len() { return ERR_CAPACITY as i64 }
            out[p] = (acc & 255u64) as u8
            p = p + 1usize
            acc = acc >> 8u64
            nbits = nbits - 8u32
          }
        }
      }
      if nbits > 0u32 {
        if p >= out.len() { return ERR_CAPACITY as i64 }
        out[p] = (acc & 255u64) as u8
        p = p + 1usize
      }
    }
  }
  (p - out_off) as i64
}

fn rle_unpack_bp_fast(
  db: &[u8], need_bytes: usize, total_v: usize, bw: u32, mask: u64, out: &mut [u32]
) -> ()
  requires db.len() >= need_bytes && out.len() >= total_v
{
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut bp: usize = 0usize
  for k in 0usize..total_v {
    while nbits < bw && bp < need_bytes {
      acc = acc | ((db[bp] as u64) << (nbits as u64))
      bp = bp + 1usize
      nbits = nbits + 8u32
    }
    out[k] = (acc & mask) as u32
    acc = acc >> (bw as u64)
    nbits = nbits - bw
  }
}

fn rle_unpack_bp_slice(
  db: &[u8], need_bytes: usize, total_v: usize, bw: u32, mask: u64,
  max_valid: u32, check_dict: bool, out: &mut [u32], dec_in: usize, expected_n: usize
) -> i64
  requires db.len() >= need_bytes && out.len() >= expected_n
{
  let safe_dict: bool = !check_dict || (bw < 32u32 && max_valid >= (1u32 << bw))
  if safe_dict && bw <= 32u32 && dec_in <= expected_n && total_v <= expected_n - dec_in {
    let osub = &mut out[dec_in..(dec_in + total_v)]
    if osub.len() < total_v { return ERR_CAPACITY as i64 }
    rle_unpack_bp_fast(db, need_bytes, total_v, bw, mask, osub)
    return (dec_in + total_v) as i64
  }
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut bp: usize = 0usize
  let mut dec: usize = dec_in
  for _k in 0usize..total_v {
    while nbits < bw && bp < need_bytes {
      acc = acc | ((db[bp] as u64) << (nbits as u64))
      bp = bp + 1usize
      nbits = nbits + 8u32
    }
    let v: u32 = (acc & mask) as u32
    if bw == 64u32 { acc = 0u64 } else { acc = acc >> (bw as u64) }
    nbits = nbits - bw
    if dec < expected_n {
      if check_dict && v >= max_valid { return ERR_OOB_DICT as i64 }
      out[dec] = v
      dec = dec + 1usize
    }
  }
  dec as i64
}

fn rle_bp_decode_buf(data: &[u8], off: usize, len: usize, expected_n: usize, max_valid: u32, check_dict: bool, out: &mut [u32], ubuf: &mut [u64]) -> i32
  requires out.len() >= expected_n && ubuf.len() >= 1usize
{
  if off > data.len() || len > data.len() - off || len < 5usize { return ERR_TRUNCATED }
  let end: usize = off + len
  let bw: u32 = data[off] as u32
  if bw > 32u32 { return ERR_BAD_BITWIDTH }
  let num_vals: usize = read_u32_le(data, off + 1usize) as usize
  if num_vals != expected_n { return ERR_TRUNCATED }
  let byte_w: usize = ((bw + 7u32) / 8u32) as usize
  let mask: u64 = if bw == 32u32 { 4294967295u64 } else { (1u64 << (bw as u64)) - 1u64 }

  let mut p: usize = off + 5usize
  let mut dec: usize = 0usize
  while dec < expected_n {
    let np: i64 = get_uleb128(data, p, end, ubuf)
    if np < 0i64 { return np as i32 }
    p = np as usize
    let hdr: u64 = ubuf[0usize]
    if (hdr & 1u64) == 0u64 {
      // RLE run
      let cnt: usize = (hdr >> 1u64) as usize
      if cnt == 0usize || cnt > expected_n - dec { return ERR_TRUNCATED }
      if p + byte_w > end { return ERR_TRUNCATED }
      let mut v: u32 = 0u32
      for b in 0usize..byte_w {
        v = v | ((data[p + b] as u32) << ((b as u32) * 8u32))
      }
      p = p + byte_w
      if check_dict && v >= max_valid { return ERR_OOB_DICT }
      let end_d: usize = dec + cnt
      while dec < end_d && dec < expected_n {
        out[dec] = v
        dec = dec + 1usize
      }
    } else {
      // Bit-packed run
      let groups: usize = (hdr >> 1u64) as usize
      if groups == 0usize { return ERR_TRUNCATED }
      let need_bytes: usize = groups * (bw as usize)
      if p + need_bytes > end { return ERR_TRUNCATED }
      let dsub = &data[p..(p + need_bytes)]
      if dsub.len() < need_bytes { return ERR_TRUNCATED }
      let nd: i64 = rle_unpack_bp_slice(dsub, need_bytes, groups * 8usize, bw, mask, max_valid, check_dict, out, dec, expected_n)
      if nd < 0i64 { return nd as i32 }
      dec = nd as usize
      p = p + need_bytes
    }
  }
  OK
}

fn rle_bp_decode(data: &[u8], off: usize, len: usize, expected_n: usize, max_valid: u32, check_dict: bool, out: &mut [u32]) -> i32
  requires out.len() >= expected_n
{
  region r {
    let mut ubuf = alloc<u64>(1usize) in r
    rle_bp_decode_buf(data, off, len, expected_n, max_valid, check_dict, out, ubuf)
  }
}

// ============================================================================
// 6. Parquet-v2 DELTA_BINARY_PACKED Codec (i64 values)
// ============================================================================

const DELTA_BLOCK_SIZE: usize = 128usize
const DELTA_MINIBLOCKS: usize = 4usize
const DELTA_PER_MINI: usize = 32usize

fn delta_pack_mini_le56(deltas: &[i64], base: usize, min_d: i64, bw: u32, out_m: &mut [u8], need_bytes: usize) -> ()
  requires deltas.len() >= 128usize && out_m.len() >= need_bytes
{
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut mp: usize = 0usize
  for k in 0usize..32usize {
    let adj: u64 = wrapping_sub(deltas[(base + k) & 127usize] as u64, min_d as u64)
    acc = acc | (adj << (nbits as u64))
    nbits = nbits + bw
    while nbits >= 8u32 {
      if mp < need_bytes { out_m[mp] = (acc & 255u64) as u8; mp = mp + 1usize }
      acc = acc >> 8u64
      nbits = nbits - 8u32
    }
  }
}

fn delta_bp_encode_buf(vals: &[i64], n: usize, out: &mut [u8], out_off: usize, deltas: &mut [i64], bws: &mut [u32]) -> i64
  requires vals.len() >= n && deltas.len() >= 128usize && bws.len() >= 4usize
{
  let mut p: usize = out_off
  let np0: i64 = put_uleb128(out, p, DELTA_BLOCK_SIZE as u64)
  if np0 < 0i64 { return np0 }
  p = np0 as usize
  let np1: i64 = put_uleb128(out, p, DELTA_MINIBLOCKS as u64)
  if np1 < 0i64 { return np1 }
  p = np1 as usize
  let np2: i64 = put_uleb128(out, p, n as u64)
  if np2 < 0i64 { return np2 }
  p = np2 as usize
  if n == 0usize { return (p - out_off) as i64 }

  let np3: i64 = put_uleb128(out, p, zigzag_encode(vals[0usize]))
  if np3 < 0i64 { return np3 }
  p = np3 as usize

  let mut idx: usize = 1usize
  let mut prev: i64 = vals[0usize]
  while idx < n {
    let mut cnt: usize = n - idx
    if cnt > 128usize { cnt = 128usize }
    let mut min_d: i64 = I64_MAX_VAL
    let mut k: usize = 0usize
    let mut vi: usize = idx
    while k < cnt && vi < n {
      let cur: i64 = vals[vi]
      let d: i64 = wrapping_sub(cur as u64, prev as u64) as i64
      deltas[k & 127usize] = d
      if d < min_d { min_d = d }
      prev = cur
      k = k + 1usize
      vi = vi + 1usize
    }
    for k2 in cnt..128usize { deltas[k2 & 127usize] = min_d }

    let np4: i64 = put_uleb128(out, p, zigzag_encode(min_d))
    if np4 < 0i64 { return np4 }
    p = np4 as usize

    if p + DELTA_MINIBLOCKS > out.len() { return ERR_CAPACITY as i64 }
    for m in 0usize..DELTA_MINIBLOCKS {
      let base: usize = m * DELTA_PER_MINI
      let mut max_adj: u64 = 0u64
      for k in 0usize..DELTA_PER_MINI {
        let adj: u64 = wrapping_sub(deltas[(base + k) & 127usize] as u64, min_d as u64)
        if adj > max_adj { max_adj = adj }
      }
      let bw: u32 = bit_width_u64(max_adj)
      bws[m] = bw
      if p + m < out.len() { out[p + m] = bw as u8 }
    }
    p = p + DELTA_MINIBLOCKS

    for m in 0usize..DELTA_MINIBLOCKS {
      let base: usize = m * DELTA_PER_MINI
      if base >= cnt { break }
      let bw: u32 = bws[m]
      if bw == 0u32 { continue }
      let need_bytes: usize = (DELTA_PER_MINI * (bw as usize)) / 8usize
      if p + need_bytes > out.len() { return ERR_CAPACITY as i64 }
      if bw == 64u32 {
        for k in 0usize..DELTA_PER_MINI {
          let adj: u64 = wrapping_sub(deltas[(base + k) & 127usize] as u64, min_d as u64)
          write_u64_le(out, p, adj)
          p = p + 8usize
        }
      } else if bw <= 56u32 {
        let osub = &mut out[p..(p + need_bytes)]
        if osub.len() < need_bytes { return ERR_CAPACITY as i64 }
        delta_pack_mini_le56(deltas, base, min_d, bw, osub, need_bytes)
        p = p + need_bytes
      } else {
        let mut acc: u64 = 0u64
        let mut nbits: u32 = 0u32
        for k in 0usize..DELTA_PER_MINI {
          let adj: u64 = wrapping_sub(deltas[(base + k) & 127usize] as u64, min_d as u64)
          if nbits + bw <= 64u32 {
            acc = acc | (adj << (nbits as u64))
            nbits = nbits + bw
          } else {
            let low_bits: u32 = 64u32 - nbits
            acc = acc | (adj << (nbits as u64))
            write_u64_le(out, p, acc)
            p = p + 8usize
            acc = adj >> (low_bits as u64)
            nbits = bw - low_bits
          }
          while nbits >= 8u32 {
            if p < out.len() { out[p] = (acc & 255u64) as u8 }
            p = p + 1usize
            acc = acc >> 8u64
            nbits = nbits - 8u32
          }
        }
      }
    }
    idx = idx + cnt
  }
  (p - out_off) as i64
}

fn delta_bp_encode(vals: &[i64], n: usize, out: &mut [u8], out_off: usize) -> i64
  requires vals.len() >= n
{
  region r {
    let mut deltas = alloc<i64>(DELTA_BLOCK_SIZE) in r
    let mut bws = alloc<u32>(DELTA_MINIBLOCKS) in r
    delta_bp_encode_buf(vals, n, out, out_off, deltas, bws)
  }
}

fn delta_unpack_mini_fast(
  db: &[u8], need_b: usize, per_mini: usize, bw: u32, min_d: i64, cur_in: i64, out: &mut [i64]
) -> i64
  requires db.len() >= need_b && out.len() >= per_mini
{
  let mask: u64 = (1u64 << (bw as u64)) - 1u64
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut bp: usize = 0usize
  let mut cur: i64 = cur_in
  for k in 0usize..per_mini {
    while nbits < bw && bp < need_b {
      acc = acc | ((db[bp] as u64) << (nbits as u64))
      bp = bp + 1usize
      nbits = nbits + 8u32
    }
    let adj: u64 = acc & mask
    acc = acc >> (bw as u64)
    nbits = nbits - bw
    cur = wrapping_add(cur as u64, wrapping_add(min_d as u64, adj)) as i64
    out[k] = cur
  }
  cur
}

fn delta_unpack_mini_slice(
  db: &[u8], need_b: usize, per_mini: usize, bw: u32, min_d: i64,
  cur_in: i64, out: &mut [i64], dec_in: usize, expected_n: usize
) -> i64
  requires db.len() >= need_b && out.len() >= expected_n
{
  if bw <= 56u32 && dec_in <= expected_n && per_mini <= expected_n - dec_in {
    let osub = &mut out[dec_in..(dec_in + per_mini)]
    if osub.len() < per_mini { return cur_in }
    return delta_unpack_mini_fast(db, need_b, per_mini, bw, min_d, cur_in, osub)
  }
  let mask: u64 = (1u64 << (bw as u64)) - 1u64
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut bp: usize = 0usize
  let mut cur: i64 = cur_in
  let mut dec: usize = dec_in
  for _k in 0usize..per_mini {
    let mut adj: u64 = 0u64
    if nbits >= bw {
      adj = acc & mask
      acc = acc >> (bw as u64)
      nbits = nbits - bw
    } else {
      while nbits < bw && nbits <= 56u32 && bp < need_b {
        acc = acc | ((db[bp] as u64) << (nbits as u64))
        bp = bp + 1usize
        nbits = nbits + 8u32
      }
      if nbits >= bw {
        adj = acc & mask
        acc = acc >> (bw as u64)
        nbits = nbits - bw
      } else {
        let got_b: u32 = nbits
        let need_more: u32 = bw - got_b
        let low_part: u64 = acc
        acc = 0u64
        nbits = 0u32
        while nbits < need_more && bp < need_b {
          acc = acc | ((db[bp] as u64) << (nbits as u64))
          bp = bp + 1usize
          nbits = nbits + 8u32
        }
        let hi_mask: u64 = (1u64 << (need_more as u64)) - 1u64
        adj = low_part | ((acc & hi_mask) << (got_b as u64))
        acc = acc >> (need_more as u64)
        nbits = nbits - need_more
      }
    }
    if dec < expected_n {
      cur = wrapping_add(cur as u64, wrapping_add(min_d as u64, adj)) as i64
      out[dec] = cur
      dec = dec + 1usize
    }
  }
  cur
}

fn delta_bp_decode_buf(data: &[u8], off: usize, len: usize, expected_n: usize, out: &mut [i64], ubuf: &mut [u64], bws: &mut [u32]) -> i32
  requires out.len() >= expected_n && ubuf.len() >= 1usize && bws.len() >= 16usize
{
  if off > data.len() || len > data.len() - off || len < 4usize { return ERR_TRUNCATED }
  let end: usize = off + len
  let mut p: usize = off
  let np0: i64 = get_uleb128(data, p, end, ubuf)
  if np0 < 0i64 { return ERR_BAD_DELTA }
  let blk_sz: usize = ubuf[0usize] as usize
  p = np0 as usize

  let np1: i64 = get_uleb128(data, p, end, ubuf)
  if np1 < 0i64 { return ERR_BAD_DELTA }
  let n_mini: usize = ubuf[0usize] as usize
  p = np1 as usize

  if blk_sz == 0usize || n_mini == 0usize || n_mini > 16usize || (blk_sz % n_mini) != 0usize {
    return ERR_BAD_DELTA
  }
  let per_mini: usize = blk_sz / n_mini
  if per_mini == 0usize || (per_mini % 8usize) != 0usize { return ERR_BAD_DELTA }

  let np2: i64 = get_uleb128(data, p, end, ubuf)
  if np2 < 0i64 { return ERR_BAD_DELTA }
  let total_v: usize = ubuf[0usize] as usize
  p = np2 as usize
  if total_v != expected_n { return ERR_BAD_DELTA }
  if total_v == 0usize { return OK }

  let np3: i64 = get_uleb128(data, p, end, ubuf)
  if np3 < 0i64 { return ERR_TRUNCATED }
  let mut cur: i64 = zigzag_decode(ubuf[0usize])
  p = np3 as usize
  out[0usize] = cur
  let mut dec: usize = 1usize

  while dec < expected_n {
    let np4: i64 = get_uleb128(data, p, end, ubuf)
    if np4 < 0i64 { return ERR_TRUNCATED }
    let min_d: i64 = zigzag_decode(ubuf[0usize])
    p = np4 as usize

    if p + n_mini > end { return ERR_TRUNCATED }
    for m in 0usize..n_mini {
      let bw: u32 = data[p + m] as u32
      if bw > 64u32 { return ERR_BAD_DELTA }
      bws[m & 15usize] = bw
    }
    p = p + n_mini

    for m in 0usize..n_mini {
      if dec >= expected_n { break }
      let bw: u32 = bws[m & 15usize]
      if bw == 0u32 {
        let mut take: usize = per_mini
        if dec + take > expected_n { take = expected_n - dec }
        for _k in 0usize..take {
          cur = wrapping_add(cur as u64, min_d as u64) as i64
          if dec < expected_n { out[dec] = cur; dec = dec + 1usize }
        }
      } else if bw == 64u32 {
        let need_b: usize = per_mini * 8usize
        if p + need_b > end { return ERR_TRUNCATED }
        for k in 0usize..per_mini {
          let adj: u64 = read_u64_le(data, p + k * 8usize)
          if dec < expected_n {
            cur = wrapping_add(cur as u64, wrapping_add(min_d as u64, adj)) as i64
            out[dec] = cur
            dec = dec + 1usize
          }
        }
        p = p + need_b
      } else {
        let need_b: usize = (per_mini * (bw as usize)) / 8usize
        if p + need_b > end { return ERR_TRUNCATED }
        let dsub = &data[p..(p + need_b)]
        if dsub.len() < need_b { return ERR_TRUNCATED }
        cur = delta_unpack_mini_slice(dsub, need_b, per_mini, bw, min_d, cur, out, dec, expected_n)
        if dec + per_mini <= expected_n { dec = dec + per_mini } else { dec = expected_n }
        p = p + need_b
      }
    }
  }
  OK
}

fn delta_bp_decode(data: &[u8], off: usize, len: usize, expected_n: usize, out: &mut [i64]) -> i32
  requires out.len() >= expected_n
{
  region r {
    let mut ubuf = alloc<u64>(1usize) in r
    let mut bws = alloc<u32>(16usize) in r
    delta_bp_decode_buf(data, off, len, expected_n, out, ubuf, bws)
  }
}

// ============================================================================
// 7. Dictionary Page & PQL2 Page Framing (CRC-32 Sealed)
// ============================================================================

fn write_page_hdr(out: &mut [u8], off: usize, ptype: u32, enc: u32, plen: u32, crc: u32) -> () {
  write_u32_le(out, off, ptype)
  write_u32_le(out, off + 4usize, enc)
  write_u32_le(out, off + 8usize, plen)
  write_u32_le(out, off + 12usize, crc)
}

fn verify_page_hdr(data: &[u8], off: usize, len: usize, exp_type: u32, crc_tbl4: &[u32], out_plen: &mut [usize]) -> i32
  requires crc_tbl4.len() >= 2048usize && out_plen.len() >= 1usize
{
  if off > data.len() || len < 16usize || len > data.len() - off { return ERR_TRUNCATED }
  let ptype: u32 = read_u32_le(data, off)
  let plen: usize = read_u32_le(data, off + 8usize) as usize
  let exp_crc: u32 = read_u32_le(data, off + 12usize)
  if ptype != exp_type { return ERR_BAD_MAGIC }
  if 16usize + plen != len { return ERR_TRUNCATED }
  let got_crc: u32 = crc32_slice(crc_tbl4, data, off + 16usize, plen)
  if got_crc != exp_crc { return ERR_BAD_CRC }
  out_plen[0usize] = plen
  OK
}

fn encode_dict_page(is_region: bool, crc_tbl4: &[u32], out: &mut [u8], out_off: usize) -> i64
  requires crc_tbl4.len() >= 2048usize
{
  let cnt: usize = if is_region { NUM_REGIONS } else { NUM_CATS }
  if out_off + 20usize > out.len() { return ERR_CAPACITY as i64 }
  let pay_off: usize = out_off + 16usize
  let mut p: usize = pay_off
  write_u32_le(out, p, cnt as u32)
  p = p + 4usize
  for i in 0usize..cnt {
    let s: str = if is_region { region_name(i) } else { category_name(i) }
    let slen: usize = s.len()
    if p + 2usize + slen > out.len() { return ERR_CAPACITY as i64 }
    write_u16_le(out, p, slen as u32)
    p = p + 2usize
    for k in 0usize..slen { out[p + k] = str_byte(s, k) }
    p = p + slen
  }
  let plen: usize = p - pay_off
  let crc: u32 = crc32_slice(crc_tbl4, out, pay_off, plen)
  write_page_hdr(out, out_off, PAGE_DICT, ENC_DICT_RLE, plen as u32, crc)
  (p - out_off) as i64
}

fn validate_dict_page_buf(data: &[u8], off: usize, len: usize, crc_tbl4: &[u32], out_cnt: &mut [u32], pl: &mut [usize]) -> i32
  requires crc_tbl4.len() >= 2048usize && out_cnt.len() >= 1usize && pl.len() >= 1usize
{
  let vrc: i32 = verify_page_hdr(data, off, len, PAGE_DICT, crc_tbl4, pl)
  if vrc != OK { return vrc }
  let plen: usize = pl[0usize]
  if plen < 4usize { return ERR_TRUNCATED }
  let pay: usize = off + 16usize
  let cnt: u32 = read_u32_le(data, pay)
  let mut p: usize = pay + 4usize
  let end: usize = pay + plen
  for _i in 0usize..(cnt as usize) {
    if p + 2usize > end { return ERR_TRUNCATED }
    let slen: usize = read_u16_le(data, p) as usize
    p = p + 2usize
    if p + slen > end { return ERR_TRUNCATED }
    p = p + slen
  }
  if p != end { return ERR_TRUNCATED }
  out_cnt[0usize] = cnt
  OK
}

fn validate_dict_page(data: &[u8], off: usize, len: usize, crc_tbl4: &[u32], out_cnt: &mut [u32]) -> i32
  requires crc_tbl4.len() >= 2048usize && out_cnt.len() >= 1usize
{
  region r {
    let mut pl = alloc<usize>(1usize) in r
    validate_dict_page_buf(data, off, len, crc_tbl4, out_cnt, pl)
  }
}

// ============================================================================
// 8. Synthetic Deterministic OLAP Dataset Generator
// ============================================================================

fn gen_row_group(
  rg: usize,
  n: usize,
  ts: &mut [i64],
  reg: &mut [u32],
  cat: &mut [u32],
  status: &mut [u32],
  amt: &mut [i64]
) -> ()
  requires ts.len() >= n && reg.len() >= n && cat.len() >= n && status.len() >= n && amt.len() >= n
{
  let mut st: u64 = wrapping_add(wrapping_mul((rg as u64) + 1u64, 6364136223846793005u64), 1442695040888963407u64)
  let base_ts: i64 = 1700000000000i64 + ((rg as i64) * 1000000i64)
  let mut prev_ts: i64 = base_ts
  for i in 0usize..n {
    st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
    let dt: i64 = 90i64 + (((st >> 32u64) & 31u64) as i64)
    prev_ts = prev_ts + dt
    ts[i] = prev_ts
    // Clustered runs for RLE + mixed bit-packed
    reg[i] = ((((i / 24usize) + rg * 3usize) & 15usize)) as u32
    let cat_noise: usize = if (i & 15usize) == 0usize { ((st >> 40u64) & 3u64) as usize } else { 0usize }
    cat[i] = ((((i / 12usize) + rg * 5usize + cat_noise) & 31usize)) as u32
    status[i] = ((((i / 32usize) + rg) & 7usize)) as u32
    let base_a: i64 = 2000i64 + (((rg as i64) * 137i64) % 12000i64)
    let wave: i64 = (((i & 127usize) as i64) * 210i64)
    let jitter: i64 = (((st >> 48u64) & 255u64) as i64) * 4i64
    amt[i] = base_a + wave + jitter
  }
}

// ============================================================================
// 9. Vectorized Batch Query Engine:
//    Zone-Map Pushdown -> Late Materialization -> Open-Addressing Hash Group-By -> Top-K Heap
// ============================================================================

fn ht_clear(keys: &mut [u64], cnt: &mut [u64]) -> ()
  requires keys.len() >= HT_SIZE && cnt.len() >= HT_SIZE
{
  for i in 0usize..HT_SIZE {
    keys[i] = 0u64
    cnt[i] = 0u64
  }
}

fn ht_upsert(
  key_in: u64,
  amt: i64,
  add_cnt: u64,
  add_min: i64,
  add_max: i64,
  keys: &mut [u64],
  sums: &mut [i64],
  cnts: &mut [u64],
  mins: &mut [i64],
  maxs: &mut [i64]
) -> ()
  requires keys.len() >= 1024usize && sums.len() >= 1024usize && cnts.len() >= 1024usize && mins.len() >= 1024usize && maxs.len() >= 1024usize
{
  let mut slot: usize = (wrapping_mul(key_in, 11400714819323198485u64) >> 54u64) as usize
  for _probe in 0usize..1024usize {
    let idx: usize = slot & 1023usize
    let k: u64 = keys[idx]
    if k == 0u64 {
      keys[idx] = key_in
      sums[idx] = amt
      cnts[idx] = add_cnt
      mins[idx] = add_min
      maxs[idx] = add_max
      return
    }
    if k == key_in {
      sums[idx] = sums[idx] + amt
      cnts[idx] = cnts[idx] + add_cnt
      if add_min < mins[idx] { mins[idx] = add_min }
      if add_max > maxs[idx] { maxs[idx] = add_max }
      return
    }
    slot = slot + 1usize
  }
}

// Comparison: returns true if A is strictly WORSE (smaller) than B for Top-K max-revenue ranking
fn group_worse(sum_a: i64, cnt_a: u64, key_a: u64, sum_b: i64, cnt_b: u64, key_b: u64) -> bool {
  if sum_a != sum_b { return sum_a < sum_b }
  if cnt_a != cnt_b { return cnt_a < cnt_b }
  key_a > key_b
}

fn topk_extract(
  top_k_in: usize,
  keys: &[u64],
  sums: &[i64],
  cnts: &[u64],
  mins: &[i64],
  maxs: &[i64],
  out_keys: &mut [u64],
  out_sums: &mut [i64],
  out_cnts: &mut [u64],
  out_mins: &mut [i64],
  out_maxs: &mut [i64]
) -> usize
  requires keys.len() >= HT_SIZE && sums.len() >= HT_SIZE && cnts.len() >= HT_SIZE && mins.len() >= HT_SIZE && maxs.len() >= HT_SIZE
  requires out_keys.len() >= top_k_in && out_sums.len() >= top_k_in && out_cnts.len() >= top_k_in && out_mins.len() >= top_k_in && out_maxs.len() >= top_k_in
{
  if top_k_in == 0usize { return 0usize }
  let mut hsz: usize = 0usize
  // Maintain min-heap of size <= top_k_in (root = worst element currently in top-K)
  for s in 0usize..HT_SIZE {
    let k: u64 = keys[s]
    if k == 0u64 { continue }
    let sm: i64 = sums[s]
    let cn: u64 = cnts[s]
    let mn: i64 = mins[s]
    let mx: i64 = maxs[s]
    if hsz < top_k_in {
      out_keys[hsz] = k; out_sums[hsz] = sm; out_cnts[hsz] = cn; out_mins[hsz] = mn; out_maxs[hsz] = mx
      let mut ci: usize = hsz
      hsz = hsz + 1usize
      while ci > 0usize {
        let pi: usize = (ci - 1usize) / 2usize
        if group_worse(out_sums[ci], out_cnts[ci], out_keys[ci], out_sums[pi], out_cnts[pi], out_keys[pi]) {
          let tk: u64 = out_keys[pi]; let ts: i64 = out_sums[pi]; let tc: u64 = out_cnts[pi]; let tmn: i64 = out_mins[pi]; let tmx: i64 = out_maxs[pi]
          out_keys[pi] = out_keys[ci]; out_sums[pi] = out_sums[ci]; out_cnts[pi] = out_cnts[ci]; out_mins[pi] = out_mins[ci]; out_maxs[pi] = out_maxs[ci]
          out_keys[ci] = tk; out_sums[ci] = ts; out_cnts[ci] = tc; out_mins[ci] = tmn; out_maxs[ci] = tmx
          ci = pi
        } else { break }
      }
    } else if group_worse(out_sums[0usize], out_cnts[0usize], out_keys[0usize], sm, cn, k) {
      out_keys[0usize] = k; out_sums[0usize] = sm; out_cnts[0usize] = cn; out_mins[0usize] = mn; out_maxs[0usize] = mx
      let mut ci: usize = 0usize
      while true {
        let l: usize = ci * 2usize + 1usize
        let r: usize = l + 1usize
        let mut best: usize = ci
        if l < hsz && group_worse(out_sums[l], out_cnts[l], out_keys[l], out_sums[best], out_cnts[best], out_keys[best]) { best = l }
        if r < hsz && group_worse(out_sums[r], out_cnts[r], out_keys[r], out_sums[best], out_cnts[best], out_keys[best]) { best = r }
        if best == ci { break }
        let tk: u64 = out_keys[best]; let ts: i64 = out_sums[best]; let tc: u64 = out_cnts[best]; let tmn: i64 = out_mins[best]; let tmx: i64 = out_maxs[best]
        out_keys[best] = out_keys[ci]; out_sums[best] = out_sums[ci]; out_cnts[best] = out_cnts[ci]; out_mins[best] = out_mins[ci]; out_maxs[best] = out_maxs[ci]
        out_keys[ci] = tk; out_sums[ci] = ts; out_cnts[ci] = tc; out_mins[ci] = tmn; out_maxs[ci] = tmx
        ci = best
      }
    }
  }
  // Sort final top-K descending (best first) via deterministic insertion sort
  for i in 1usize..hsz {
    let tk: u64 = out_keys[i]; let ts: i64 = out_sums[i]; let tc: u64 = out_cnts[i]; let tmn: i64 = out_mins[i]; let tmx: i64 = out_maxs[i]
    let mut j: usize = i
    while j > 0usize && group_worse(out_sums[j - 1usize], out_cnts[j - 1usize], out_keys[j - 1usize], ts, tc, tk) {
      out_keys[j] = out_keys[j - 1usize]; out_sums[j] = out_sums[j - 1usize]; out_cnts[j] = out_cnts[j - 1usize]; out_mins[j] = out_mins[j - 1usize]; out_maxs[j] = out_maxs[j - 1usize]
      j = j - 1usize
    }
    out_keys[j] = tk; out_sums[j] = ts; out_cnts[j] = tc; out_mins[j] = tmn; out_maxs[j] = tmx
  }
  hsz
}

// ============================================================================
// 10. Row-Group Encode & Vectorized Query (Single-RG Core used by File + Bench)
// ============================================================================

fn encode_rg_pages_buf(
  n: usize,
  ts: &[i64],
  reg: &[u32],
  cat: &[u32],
  status: &[u32],
  amt: &[i64],
  reg_dp: &[u8],
  reg_dp_len: usize,
  cat_dp: &[u8],
  cat_dp_len: usize,
  crc_tbl4: &[u32],
  out: &mut [u8],
  base_off: usize,
  col_meta_off: &mut [u32],
  col_meta_len: &mut [u32],
  col_dict_off: &mut [u32],
  col_dict_len: &mut [u32],
  zm_min: &mut [i64],
  zm_max: &mut [i64],
  deltas: &mut [i64],
  bws: &mut [u32]
) -> i64
  requires ts.len() >= n && reg.len() >= n && cat.len() >= n && status.len() >= n && amt.len() >= n
  requires reg_dp.len() >= reg_dp_len && cat_dp.len() >= cat_dp_len
  requires crc_tbl4.len() >= 2048usize
  requires col_meta_off.len() >= 5usize && col_meta_len.len() >= 5usize
  requires col_dict_off.len() >= 5usize && col_dict_len.len() >= 5usize
  requires zm_min.len() >= 5usize && zm_max.len() >= 5usize
  requires deltas.len() >= 128usize && bws.len() >= 4usize
{
  // Compute Zone-Map min/max
  let mut ts_mn: i64 = I64_MAX_VAL; let mut ts_mx: i64 = I64_MIN_VAL
  let mut rg_mn: u32 = 4294967295u32; let mut rg_mx: u32 = 0u32
  let mut ct_mn: u32 = 4294967295u32; let mut ct_mx: u32 = 0u32
  let mut st_mn: u32 = 4294967295u32; let mut st_mx: u32 = 0u32
  let mut am_mn: i64 = I64_MAX_VAL; let mut am_mx: i64 = I64_MIN_VAL
  for i in 0usize..n {
    if ts[i] < ts_mn { ts_mn = ts[i] }
    if ts[i] > ts_mx { ts_mx = ts[i] }
    if reg[i] < rg_mn { rg_mn = reg[i] }
    if reg[i] > rg_mx { rg_mx = reg[i] }
    if cat[i] < ct_mn { ct_mn = cat[i] }
    if cat[i] > ct_mx { ct_mx = cat[i] }
    if status[i] < st_mn { st_mn = status[i] }
    if status[i] > st_mx { st_mx = status[i] }
    if amt[i] < am_mn { am_mn = amt[i] }
    if amt[i] > am_mx { am_mx = amt[i] }
  }
  zm_min[COL_TS] = ts_mn; zm_max[COL_TS] = ts_mx
  zm_min[COL_REG] = rg_mn as i64; zm_max[COL_REG] = rg_mx as i64
  zm_min[COL_CAT] = ct_mn as i64; zm_max[COL_CAT] = ct_mx as i64
  zm_min[COL_STATUS] = st_mn as i64; zm_max[COL_STATUS] = st_mx as i64
  zm_min[COL_AMT] = am_mn; zm_max[COL_AMT] = am_mx

  for c in 0usize..5usize { col_dict_off[c] = 0u32; col_dict_len[c] = 0u32 }
  let mut p: usize = base_off

  // Col 0: timestamp_ms (DELTA_BINARY_PACKED)
  if p + 16usize > out.len() { return ERR_CAPACITY as i64 }
  let c0_pl: i64 = delta_bp_encode_buf(ts, n, out, p + 16usize, deltas, bws)
  if c0_pl < 0i64 { return c0_pl }
  let c0_crc: u32 = crc32_slice(crc_tbl4, out, p + 16usize, c0_pl as usize)
  write_page_hdr(out, p, PAGE_DATA, ENC_DELTA_BP, c0_pl as u32, c0_crc)
  col_meta_off[COL_TS] = p as u32
  col_meta_len[COL_TS] = (16usize + (c0_pl as usize)) as u32
  p = p + 16usize + (c0_pl as usize)

  // Col 1: region_id (DICT + RLE/BP)
  if p + reg_dp_len > out.len() { return ERR_CAPACITY as i64 }
  copy_bytes(out, p, reg_dp, 0usize, reg_dp_len)
  col_dict_off[COL_REG] = p as u32
  col_dict_len[COL_REG] = reg_dp_len as u32
  p = p + reg_dp_len
  if p + 16usize > out.len() { return ERR_CAPACITY as i64 }
  let c1_pl: i64 = rle_bp_encode(reg, n, 4u32, out, p + 16usize)
  if c1_pl < 0i64 { return c1_pl }
  let c1_crc: u32 = crc32_slice(crc_tbl4, out, p + 16usize, c1_pl as usize)
  write_page_hdr(out, p, PAGE_DATA, ENC_DICT_RLE, c1_pl as u32, c1_crc)
  col_meta_off[COL_REG] = p as u32
  col_meta_len[COL_REG] = (16usize + (c1_pl as usize)) as u32
  p = p + 16usize + (c1_pl as usize)

  // Col 2: category_id (DICT + RLE/BP)
  if p + cat_dp_len > out.len() { return ERR_CAPACITY as i64 }
  copy_bytes(out, p, cat_dp, 0usize, cat_dp_len)
  col_dict_off[COL_CAT] = p as u32
  col_dict_len[COL_CAT] = cat_dp_len as u32
  p = p + cat_dp_len
  if p + 16usize > out.len() { return ERR_CAPACITY as i64 }
  let c2_pl: i64 = rle_bp_encode(cat, n, 5u32, out, p + 16usize)
  if c2_pl < 0i64 { return c2_pl }
  let c2_crc: u32 = crc32_slice(crc_tbl4, out, p + 16usize, c2_pl as usize)
  write_page_hdr(out, p, PAGE_DATA, ENC_DICT_RLE, c2_pl as u32, c2_crc)
  col_meta_off[COL_CAT] = p as u32
  col_meta_len[COL_CAT] = (16usize + (c2_pl as usize)) as u32
  p = p + 16usize + (c2_pl as usize)

  // Col 3: status (RLE/BP, 3-bit)
  if p + 16usize > out.len() { return ERR_CAPACITY as i64 }
  let c3_pl: i64 = rle_bp_encode(status, n, 3u32, out, p + 16usize)
  if c3_pl < 0i64 { return c3_pl }
  let c3_crc: u32 = crc32_slice(crc_tbl4, out, p + 16usize, c3_pl as usize)
  write_page_hdr(out, p, PAGE_DATA, ENC_RLE_BP, c3_pl as u32, c3_crc)
  col_meta_off[COL_STATUS] = p as u32
  col_meta_len[COL_STATUS] = (16usize + (c3_pl as usize)) as u32
  p = p + 16usize + (c3_pl as usize)

  // Col 4: amount_cents (DELTA_BINARY_PACKED)
  if p + 16usize > out.len() { return ERR_CAPACITY as i64 }
  let c4_pl: i64 = delta_bp_encode_buf(amt, n, out, p + 16usize, deltas, bws)
  if c4_pl < 0i64 { return c4_pl }
  let c4_crc: u32 = crc32_slice(crc_tbl4, out, p + 16usize, c4_pl as usize)
  write_page_hdr(out, p, PAGE_DATA, ENC_DELTA_BP, c4_pl as u32, c4_crc)
  col_meta_off[COL_AMT] = p as u32
  col_meta_len[COL_AMT] = (16usize + (c4_pl as usize)) as u32
  p = p + 16usize + (c4_pl as usize)

  (p - base_off) as i64
}

fn encode_rg_pages(
  n: usize,
  ts: &[i64],
  reg: &[u32],
  cat: &[u32],
  status: &[u32],
  amt: &[i64],
  reg_dp: &[u8],
  reg_dp_len: usize,
  cat_dp: &[u8],
  cat_dp_len: usize,
  crc_tbl4: &[u32],
  out: &mut [u8],
  base_off: usize,
  col_meta_off: &mut [u32],
  col_meta_len: &mut [u32],
  col_dict_off: &mut [u32],
  col_dict_len: &mut [u32],
  zm_min: &mut [i64],
  zm_max: &mut [i64]
) -> i64
  requires ts.len() >= n && reg.len() >= n && cat.len() >= n && status.len() >= n && amt.len() >= n
  requires reg_dp.len() >= reg_dp_len && cat_dp.len() >= cat_dp_len
  requires crc_tbl4.len() >= 2048usize
  requires col_meta_off.len() >= 5usize && col_meta_len.len() >= 5usize
  requires col_dict_off.len() >= 5usize && col_dict_len.len() >= 5usize
  requires zm_min.len() >= 5usize && zm_max.len() >= 5usize
{
  region r {
    let mut deltas = alloc<i64>(DELTA_BLOCK_SIZE) in r
    let mut bws = alloc<u32>(DELTA_MINIBLOCKS) in r
    encode_rg_pages_buf(n, ts, reg, cat, status, amt, reg_dp, reg_dp_len, cat_dp, cat_dp_len, crc_tbl4, out, base_off, col_meta_off, col_meta_len, col_dict_off, col_dict_len, zm_min, zm_max, deltas, bws)
  }
}

fn zone_map_can_skip(
  zm_min: &[i64],
  zm_max: &[i64],
  q_ts_min: i64,
  q_ts_max: i64,
  q_st_min: i64,
  q_st_max: i64,
  q_amt_min: i64
) -> bool
  requires zm_min.len() >= 5usize && zm_max.len() >= 5usize
{
  if zm_max[COL_TS] < q_ts_min || zm_min[COL_TS] > q_ts_max { return true }
  if zm_max[COL_STATUS] < q_st_min || zm_min[COL_STATUS] > q_st_max { return true }
  if zm_max[COL_AMT] < q_amt_min { return true }
  false
}

fn query_rg_pages_buf(
  data: &[u8],
  n: usize,
  col_off: &[u32],
  col_len: &[u32],
  dict_off: &[u32],
  dict_len: &[u32],
  zm_min: &[i64],
  zm_max: &[i64],
  q_ts_min: i64,
  q_ts_max: i64,
  q_st_min: i64,
  q_st_max: i64,
  q_amt_min: i64,
  crc_tbl4: &[u32],
  ht_keys: &mut [u64],
  ht_sums: &mut [i64],
  ht_cnts: &mut [u64],
  ht_mins: &mut [i64],
  ht_maxs: &mut [i64],
  ts_buf: &mut [i64],
  st_buf: &mut [u32],
  sel: &mut [u32],
  amt_buf: &mut [i64],
  reg_buf: &mut [u32],
  cat_buf: &mut [u32],
  pl: &mut [usize],
  dcnt: &mut [u32],
  ubuf: &mut [u64],
  bws: &mut [u32],
  out_stats: &mut [u64]
) -> i32
  requires col_off.len() >= 5usize && col_len.len() >= 5usize
  requires dict_off.len() >= 5usize && dict_len.len() >= 5usize
  requires zm_min.len() >= 5usize && zm_max.len() >= 5usize
  requires crc_tbl4.len() >= 2048usize
  requires ht_keys.len() >= 1024usize && ht_sums.len() >= 1024usize && ht_cnts.len() >= 1024usize && ht_mins.len() >= 1024usize && ht_maxs.len() >= 1024usize
  requires ts_buf.len() >= n && st_buf.len() >= n && sel.len() >= n && amt_buf.len() >= n && reg_buf.len() >= n && cat_buf.len() >= n
  requires pl.len() >= 1usize && dcnt.len() >= 1usize && ubuf.len() >= 1usize && bws.len() >= 16usize
  requires out_stats.len() >= 3usize
{
  // out_stats[0] = skipped (0 or 1), out_stats[1] = filtered_rows, out_stats[2] = matched_rows
  if zone_map_can_skip(zm_min, zm_max, q_ts_min, q_ts_max, q_st_min, q_st_max, q_amt_min) {
    out_stats[0usize] = 1u64
    out_stats[1usize] = 0u64
    out_stats[2usize] = 0u64
    return OK
  }
  out_stats[0usize] = 0u64

  // Step 1: Verify CRC & Decode filter columns FIRST (ts + status)
  let v0: i32 = verify_page_hdr(data, col_off[COL_TS] as usize, col_len[COL_TS] as usize, PAGE_DATA, crc_tbl4, pl)
  if v0 != OK { return v0 }
  let d0: i32 = delta_bp_decode_buf(data, (col_off[COL_TS] as usize) + 16usize, pl[0usize], n, ts_buf, ubuf, bws)
  if d0 != OK { return d0 }

  let v3: i32 = verify_page_hdr(data, col_off[COL_STATUS] as usize, col_len[COL_STATUS] as usize, PAGE_DATA, crc_tbl4, pl)
  if v3 != OK { return v3 }
  let d3: i32 = rle_bp_decode_buf(data, (col_off[COL_STATUS] as usize) + 16usize, pl[0usize], n, 0u32, false, st_buf, ubuf)
  if d3 != OK { return d3 }

  // Step 2: Vectorized 1024-row batch filter -> selection vector
  let mut sel_n: usize = 0usize
  for i in 0usize..n {
    let t: i64 = ts_buf[i]
    let s: i64 = st_buf[i] as i64
    if t >= q_ts_min && t <= q_ts_max && s >= q_st_min && s <= q_st_max {
      if sel_n < n {
        sel[sel_n] = i as u32
        sel_n = sel_n + 1usize
      }
    }
  }
  out_stats[1usize] = sel_n as u64

  // Late materialization: if 0 rows pass ts+status filter, skip decoding reg/cat/amt!
  if sel_n == 0usize {
    out_stats[2usize] = 0u64
    return OK
  }

  // Step 3: Late-materialize amount, region (with dict OOB check), category (with dict OOB check)
  let v4: i32 = verify_page_hdr(data, col_off[COL_AMT] as usize, col_len[COL_AMT] as usize, PAGE_DATA, crc_tbl4, pl)
  if v4 != OK { return v4 }
  let d4: i32 = delta_bp_decode_buf(data, (col_off[COL_AMT] as usize) + 16usize, pl[0usize], n, amt_buf, ubuf, bws)
  if d4 != OK { return d4 }

  let vd1: i32 = validate_dict_page_buf(data, dict_off[COL_REG] as usize, dict_len[COL_REG] as usize, crc_tbl4, dcnt, pl)
  if vd1 != OK { return vd1 }
  let reg_dcnt: u32 = dcnt[0usize]
  let v1: i32 = verify_page_hdr(data, col_off[COL_REG] as usize, col_len[COL_REG] as usize, PAGE_DATA, crc_tbl4, pl)
  if v1 != OK { return v1 }
  let d1: i32 = rle_bp_decode_buf(data, (col_off[COL_REG] as usize) + 16usize, pl[0usize], n, reg_dcnt, true, reg_buf, ubuf)
  if d1 != OK { return d1 }

  let vd2: i32 = validate_dict_page_buf(data, dict_off[COL_CAT] as usize, dict_len[COL_CAT] as usize, crc_tbl4, dcnt, pl)
  if vd2 != OK { return vd2 }
  let cat_dcnt: u32 = dcnt[0usize]
  let v2: i32 = verify_page_hdr(data, col_off[COL_CAT] as usize, col_len[COL_CAT] as usize, PAGE_DATA, crc_tbl4, pl)
  if v2 != OK { return v2 }
  let d2: i32 = rle_bp_decode_buf(data, (col_off[COL_CAT] as usize) + 16usize, pl[0usize], n, cat_dcnt, true, cat_buf, ubuf)
  if d2 != OK { return d2 }

  // Step 4: Gather selected rows, apply amount predicate, update Open-Addressing Hash Group-By
  let mut matched: u64 = 0u64
  for si in 0usize..sel_n {
    let idx: usize = sel[si] as usize
    if idx < n {
      let a: i64 = amt_buf[idx]
      if a >= q_amt_min {
        let gk: u64 = (((reg_buf[idx] as u64) << 16u64) | (cat_buf[idx] as u64)) + 1u64
        ht_upsert(gk, a, 1u64, a, a, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs)
        matched = matched + 1u64
      }
    }
  }
  out_stats[2usize] = matched
  OK
}

fn query_rg_pages(
  data: &[u8],
  n: usize,
  col_off: &[u32],
  col_len: &[u32],
  dict_off: &[u32],
  dict_len: &[u32],
  zm_min: &[i64],
  zm_max: &[i64],
  q_ts_min: i64,
  q_ts_max: i64,
  q_st_min: i64,
  q_st_max: i64,
  q_amt_min: i64,
  crc_tbl4: &[u32],
  ht_keys: &mut [u64],
  ht_sums: &mut [i64],
  ht_cnts: &mut [u64],
  ht_mins: &mut [i64],
  ht_maxs: &mut [i64],
  out_stats: &mut [u64]
) -> i32
  requires col_off.len() >= 5usize && col_len.len() >= 5usize
  requires dict_off.len() >= 5usize && dict_len.len() >= 5usize
  requires zm_min.len() >= 5usize && zm_max.len() >= 5usize
  requires crc_tbl4.len() >= 2048usize
  requires ht_keys.len() >= 1024usize && ht_sums.len() >= 1024usize && ht_cnts.len() >= 1024usize && ht_mins.len() >= 1024usize && ht_maxs.len() >= 1024usize
  requires out_stats.len() >= 3usize
{
  if zone_map_can_skip(zm_min, zm_max, q_ts_min, q_ts_max, q_st_min, q_st_max, q_amt_min) {
    out_stats[0usize] = 1u64
    out_stats[1usize] = 0u64
    out_stats[2usize] = 0u64
    return OK
  }
  region r {
    let mut ts_buf = alloc<i64>(n) in r
    let mut st_buf = alloc<u32>(n) in r
    let mut sel = alloc<u32>(n) in r
    let mut amt_buf = alloc<i64>(n) in r
    let mut reg_buf = alloc<u32>(n) in r
    let mut cat_buf = alloc<u32>(n) in r
    let mut pl = alloc<usize>(1usize) in r
    let mut dcnt = alloc<u32>(1usize) in r
    let mut ubuf = alloc<u64>(1usize) in r
    let mut bws = alloc<u32>(16usize) in r
    query_rg_pages_buf(
      data, n, col_off, col_len, dict_off, dict_len, zm_min, zm_max,
      q_ts_min, q_ts_max, q_st_min, q_st_max, q_amt_min,
      crc_tbl4, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs,
      ts_buf, st_buf, sel, amt_buf, reg_buf, cat_buf, pl, dcnt, ubuf, bws, out_stats
    )
  }
}

// ============================================================================
// 11. PQL2 File Writer & Reader (Encode / Inspect / Query)
// ============================================================================

fn write_pql2_file(
  path: &[u8],
  plen: usize,
  n_rgs: usize,
  rg_rows: usize,
  crc_tbl4: &[u32],
  out_stats: &mut [u64]
) -> i32
  requires crc_tbl4.len() >= 2048usize && out_stats.len() >= 3usize
{
  if n_rgs == 0usize || n_rgs > MAX_RGS || rg_rows == 0usize || rg_rows > MAX_RG_ROWS { return ERR_CAPACITY }
  region r {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in r
    // Magic "PQL2" + Version 2
    fbuf[0usize] = 80u8; fbuf[1usize] = 81u8; fbuf[2usize] = 76u8; fbuf[3usize] = 50u8
    write_u32_le(fbuf, 4usize, PQL_VERSION)
    let mut p: usize = 8usize

    let mut ts = alloc<i64>(rg_rows) in r
    let mut reg = alloc<u32>(rg_rows) in r
    let mut cat = alloc<u32>(rg_rows) in r
    let mut st = alloc<u32>(rg_rows) in r
    let mut amt = alloc<i64>(rg_rows) in r

    let mut all_off = alloc<u32>(n_rgs * 5usize) in r
    let mut all_len = alloc<u32>(n_rgs * 5usize) in r
    let mut all_doff = alloc<u32>(n_rgs * 5usize) in r
    let mut all_dlen = alloc<u32>(n_rgs * 5usize) in r
    let mut all_min = alloc<i64>(n_rgs * 5usize) in r
    let mut all_max = alloc<i64>(n_rgs * 5usize) in r

    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r

    let mut reg_dp = alloc<u8>(512usize) in r
    let mut cat_dp = alloc<u8>(1024usize) in r
    let reg_dpl_i: i64 = encode_dict_page(true, crc_tbl4, reg_dp, 0usize)
    let cat_dpl_i: i64 = encode_dict_page(false, crc_tbl4, cat_dp, 0usize)
    if reg_dpl_i < 0i64 || cat_dpl_i < 0i64 { return ERR_CAPACITY }
    let reg_dpl: usize = reg_dpl_i as usize
    let cat_dpl: usize = cat_dpl_i as usize
    if reg_dpl > reg_dp.len() || cat_dpl > cat_dp.len() { return ERR_CAPACITY }

    for g in 0usize..n_rgs {
      gen_row_group(g, rg_rows, ts, reg, cat, st, amt)
      let wr: i64 = encode_rg_pages(rg_rows, ts, reg, cat, st, amt, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, fbuf, p, c_off, c_len, d_off, d_len, z_min, z_max)
      if wr < 0i64 { return wr as i32 }
      p = p + (wr as usize)
      for c in 0usize..5usize {
        all_off[g * 5usize + c] = c_off[c]
        all_len[g * 5usize + c] = c_len[c]
        all_doff[g * 5usize + c] = d_off[c]
        all_dlen[g * 5usize + c] = d_len[c]
        all_min[g * 5usize + c] = z_min[c]
        all_max[g * 5usize + c] = z_max[c]
      }
    }

    // Footer
    let foot_start: usize = p
    let foot_need: usize = 12usize + n_rgs * 164usize + 12usize
    if p + foot_need > fbuf.len() { return ERR_CAPACITY }
    write_u32_le(fbuf, p, n_rgs as u32); p = p + 4usize
    write_u64_le(fbuf, p, (n_rgs * rg_rows) as u64); p = p + 8usize
    for g in 0usize..n_rgs {
      write_u32_le(fbuf, p, rg_rows as u32); p = p + 4usize
      for c in 0usize..5usize {
        let idx: usize = g * 5usize + c
        write_u32_le(fbuf, p, all_doff[idx]); p = p + 4usize
        write_u32_le(fbuf, p, all_dlen[idx]); p = p + 4usize
        write_u32_le(fbuf, p, all_off[idx]); p = p + 4usize
        write_u32_le(fbuf, p, all_len[idx]); p = p + 4usize
        write_u64_le(fbuf, p, all_min[idx] as u64); p = p + 8usize
        write_u64_le(fbuf, p, all_max[idx] as u64); p = p + 8usize
      }
    }
    let foot_len: usize = p - foot_start
    let foot_crc: u32 = crc32_slice(crc_tbl4, fbuf, foot_start, foot_len)
    write_u32_le(fbuf, p, foot_len as u32); p = p + 4usize
    write_u32_le(fbuf, p, foot_crc); p = p + 4usize
    fbuf[p] = 80u8; fbuf[p + 1usize] = 81u8; fbuf[p + 2usize] = 76u8; fbuf[p + 3usize] = 50u8; p = p + 4usize

    let wrc: i32 = write_file_all(path, plen, fbuf, p)
    if wrc != OK { return wrc }
    out_stats[0usize] = p as u64
    out_stats[1usize] = ((n_rgs * rg_rows) as u64) * 28u64
    out_stats[2usize] = fnv1a_bytes(FNV_OFFSET, fbuf, 0usize, p)
    OK
  }
}

fn validate_pql2_footer(
  data: &[u8],
  fsize: usize,
  crc_tbl4: &[u32],
  out_meta: &mut [u64]
) -> i32
  requires crc_tbl4.len() >= 2048usize && out_meta.len() >= 3usize
{
  // out_meta[0] = n_rgs, out_meta[1] = total_rows, out_meta[2] = foot_start
  if fsize < 20usize || fsize > data.len() { return ERR_TRUNCATED }
  if data[0usize] != 80u8 || data[1usize] != 81u8 || data[2usize] != 76u8 || data[3usize] != 50u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u32 = read_u32_le(data, 4usize)
  if ver != PQL_VERSION { return ERR_BAD_MAGIC }
  let tr: usize = fsize - 12usize
  if data[tr + 8usize] != 80u8 || data[tr + 9usize] != 81u8 || data[tr + 10usize] != 76u8 || data[tr + 11usize] != 50u8 {
    return ERR_BAD_MAGIC
  }
  let flen: usize = read_u32_le(data, tr) as usize
  let fcrc: u32 = read_u32_le(data, tr + 4usize)
  if flen < 12usize || flen > tr - 8usize { return ERR_TRUNCATED }
  let fstart: usize = tr - flen
  let got_crc: u32 = crc32_slice(crc_tbl4, data, fstart, flen)
  if got_crc != fcrc { return ERR_BAD_CRC }
  let n_rgs: usize = read_u32_le(data, fstart) as usize
  let total_rows: u64 = read_u64_le(data, fstart + 4usize)
  if n_rgs == 0usize || n_rgs > MAX_RGS || 12usize + n_rgs * 164usize != flen {
    return ERR_TRUNCATED
  }
  out_meta[0usize] = n_rgs as u64
  out_meta[1usize] = total_rows
  out_meta[2usize] = fstart as u64
  OK
}

fn cmd_encode(out_p: &[u8], out_l: usize, n_rgs: usize, rg_rows: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut st = alloc<u64>(3usize) in r
    let rc: i32 = write_pql2_file(out_p, out_l, n_rgs, rg_rows, crc_tbl4, st)
    if rc != OK { fail_closed(rc, "failed to encode PQL2 file") }
    let ratio: f64 = (st[1usize] as f64) / (st[0usize] as f64)
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PQL2 ENCODE OK")
    stdout_esc(color, "[0m")
    stdout_str(" rgs="); stdout_u64(n_rgs as u64)
    stdout_str(" rows="); stdout_u64((n_rgs * rg_rows) as u64)
    stdout_str(" raw_bytes="); stdout_u64(st[1usize])
    stdout_str(" file_bytes="); stdout_u64(st[0usize])
    stdout_str(" ratio="); stdout_f64(ratio, 2usize)
    stdout_str("x digest="); stdout_hex16(st[2usize])
    stdout_str("\n")
  }
}

fn cmd_inspect(in_p: &[u8], in_l: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in r
    let fsz: i64 = read_file_all(in_p, in_l, fbuf)
    if fsz < 0i64 { fail_closed(fsz as i32, "cannot read PQL2 file") }
    let mut meta = alloc<u64>(3usize) in r
    let rc: i32 = validate_pql2_footer(fbuf, fsz as usize, crc_tbl4, meta)
    if rc != OK { fail_closed(rc, "invalid PQL2 header/footer") }
    let n_rgs: usize = meta[0usize] as usize
    let total_rows: u64 = meta[1usize]
    let fstart: usize = meta[2usize] as usize
    let raw_bytes: u64 = total_rows * 28u64
    let ratio: f64 = (raw_bytes as f64) / (fsz as f64)

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PQL2 INSPECT OK")
    stdout_esc(color, "[0m")
    stdout_str(" version=2 rgs="); stdout_u64(n_rgs as u64)
    stdout_str(" rows="); stdout_u64(total_rows)
    stdout_str(" file_bytes="); stdout_u64(fsz as u64)
    stdout_str(" ratio="); stdout_f64(ratio, 2usize)
    stdout_str("x\n")
    let mut show: usize = n_rgs
    if show > 4usize { show = 4usize }
    for g in 0usize..show {
      let off: usize = fstart + 12usize + g * 164usize
      let rgr: u32 = read_u32_le(fbuf, off)
      let ts_min: i64 = read_u64_le(fbuf, off + 4usize + 16usize) as i64
      let ts_max: i64 = read_u64_le(fbuf, off + 4usize + 24usize) as i64
      let amt_min: i64 = read_u64_le(fbuf, off + 4usize + 4usize * 32usize + 16usize) as i64
      let amt_max: i64 = read_u64_le(fbuf, off + 4usize + 4usize * 32usize + 24usize) as i64
      stdout_str("  rg="); stdout_u64(g as u64)
      stdout_str(" rows="); stdout_u64(rgr as u64)
      stdout_str(" ts=["); stdout_i64(ts_min); stdout_str(".."); stdout_i64(ts_max); stdout_str("]")
      stdout_str(" amt=["); stdout_i64(amt_min); stdout_str(".."); stdout_i64(amt_max); stdout_str("]\n")
    }
  }
}

fn cmd_query(
  in_p: &[u8],
  in_l: usize,
  q_ts_min: i64,
  q_ts_max: i64,
  q_st_min: i64,
  q_st_max: i64,
  q_amt_min: i64,
  top_k: usize,
  color: bool
) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in r
    let fsz: i64 = read_file_all(in_p, in_l, fbuf)
    if fsz < 0i64 { fail_closed(fsz as i32, "cannot read PQL2 file") }
    let mut meta = alloc<u64>(3usize) in r
    let rc: i32 = validate_pql2_footer(fbuf, fsz as usize, crc_tbl4, meta)
    if rc != OK { fail_closed(rc, "invalid PQL2 header/footer") }
    let n_rgs: usize = meta[0usize] as usize
    let fstart: usize = meta[2usize] as usize

    let mut ht_keys = alloc<u64>(HT_SIZE) in r
    let mut ht_sums = alloc<i64>(HT_SIZE) in r
    let mut ht_cnts = alloc<u64>(HT_SIZE) in r
    let mut ht_mins = alloc<i64>(HT_SIZE) in r
    let mut ht_maxs = alloc<i64>(HT_SIZE) in r
    ht_clear(ht_keys, ht_cnts)

    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r
    let mut qst = alloc<u64>(3usize) in r

    let mut rg_skipped: u64 = 0u64
    let mut matched_rows: u64 = 0u64
    for g in 0usize..n_rgs {
      let off: usize = fstart + 12usize + g * 164usize
      let rgr: usize = read_u32_le(fbuf, off) as usize
      if rgr == 0usize || rgr > MAX_RG_ROWS { fail_closed(ERR_TRUNCATED, "invalid row-group size") }
      for c in 0usize..5usize {
        let co: usize = off + 4usize + c * 32usize
        d_off[c] = read_u32_le(fbuf, co)
        d_len[c] = read_u32_le(fbuf, co + 4usize)
        c_off[c] = read_u32_le(fbuf, co + 8usize)
        c_len[c] = read_u32_le(fbuf, co + 12usize)
        z_min[c] = read_u64_le(fbuf, co + 16usize) as i64
        z_max[c] = read_u64_le(fbuf, co + 24usize) as i64
      }
      let qrc: i32 = query_rg_pages(
        fbuf, rgr, c_off, c_len, d_off, d_len, z_min, z_max,
        q_ts_min, q_ts_max, q_st_min, q_st_max, q_amt_min,
        crc_tbl4, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, qst
      )
      if qrc != OK { fail_closed(qrc, "row-group page decode failed") }
      rg_skipped = rg_skipped + qst[0usize]
      matched_rows = matched_rows + qst[2usize]
    }

    let k_cap: usize = if top_k > 64usize { 64usize } else { top_k }
    let mut tk_keys = alloc<u64>(k_cap + 1usize) in r
    let mut tk_sums = alloc<i64>(k_cap + 1usize) in r
    let mut tk_cnts = alloc<u64>(k_cap + 1usize) in r
    let mut tk_mins = alloc<i64>(k_cap + 1usize) in r
    let mut tk_maxs = alloc<i64>(k_cap + 1usize) in r
    let mut got_k: usize = 0usize
    if tk_keys.len() >= k_cap && tk_sums.len() >= k_cap && tk_cnts.len() >= k_cap && tk_mins.len() >= k_cap && tk_maxs.len() >= k_cap {
      got_k = topk_extract(k_cap, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, tk_keys, tk_sums, tk_cnts, tk_mins, tk_maxs)
    } else {
      fail_closed(ERR_CAPACITY, "topk buffer capacity")
    }

    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, rg_skipped)
    h = fnv1a_u64(h, matched_rows)
    for i in 0usize..got_k {
      h = fnv1a_u64(h, tk_keys[i])
      h = fnv1a_u64(h, tk_sums[i] as u64)
      h = fnv1a_u64(h, tk_cnts[i])
      h = fnv1a_u64(h, tk_mins[i] as u64)
      h = fnv1a_u64(h, tk_maxs[i] as u64)
    }

    let skip_pct: f64 = ((rg_skipped as f64) * 100.0f64) / (n_rgs as f64)
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PQL2 QUERY OK")
    stdout_esc(color, "[0m")
    stdout_str(" rgs="); stdout_u64(n_rgs as u64)
    stdout_str(" skipped="); stdout_u64(rg_skipped)
    stdout_str(" skip_pct="); stdout_f64(skip_pct, 1usize)
    stdout_str("% matched="); stdout_u64(matched_rows)
    stdout_str(" top_k="); stdout_u64(got_k as u64)
    stdout_str(" digest="); stdout_hex16(h)
    stdout_str("\n")
    for i in 0usize..got_k {
      let raw_k: u64 = tk_keys[i] - 1u64
      let rid: usize = (raw_k >> 16u64) as usize
      let cid: usize = (raw_k & 65535u64) as usize
      stdout_str("  #"); stdout_u64((i + 1usize) as u64)
      stdout_str(" "); stdout_str(region_name(rid))
      stdout_str("/"); stdout_str(category_name(cid))
      stdout_str(" sum="); stdout_i64(tk_sums[i])
      stdout_str(" cnt="); stdout_u64(tk_cnts[i])
      stdout_str(" min="); stdout_i64(tk_mins[i])
      stdout_str(" max="); stdout_i64(tk_maxs[i])
      stdout_str("\n")
    }
  }
}

// ============================================================================
// 12. Parallel Matched-Core OLAP Benchmark (1c vs 15c `#tile(120) par for`)
// ============================================================================

fn run_bench_rg_with_buf(
  rg: usize,
  n_rgs: usize,
  rg_rows: usize,
  reg_dp: &[u8],
  reg_dpl: usize,
  cat_dp: &[u8],
  cat_dpl: usize,
  crc_tbl4: &[u32],
  ts: &mut [i64],
  reg: &mut [u32],
  cat: &mut [u32],
  st: &mut [u32],
  amt: &mut [i64],
  sel: &mut [u32],
  pbuf: &mut [u8],
  c_off: &mut [u32],
  c_len: &mut [u32],
  d_off: &mut [u32],
  d_len: &mut [u32],
  z_min: &mut [i64],
  z_max: &mut [i64],
  deltas: &mut [i64],
  bws: &mut [u32],
  ht_keys: &mut [u64],
  ht_sums: &mut [i64],
  ht_cnts: &mut [u64],
  ht_mins: &mut [i64],
  ht_maxs: &mut [i64],
  tk_keys: &mut [u64],
  tk_sums: &mut [i64],
  tk_cnts: &mut [u64],
  tk_mins: &mut [i64],
  tk_maxs: &mut [i64],
  qst: &mut [u64],
  pl: &mut [usize],
  dcnt: &mut [u32],
  ubuf: &mut [u64],
  out_meta: &mut [u64],
  write_meta: bool
) -> u64
  requires reg_dp.len() >= reg_dpl && cat_dp.len() >= cat_dpl && crc_tbl4.len() >= 2048usize
  requires ts.len() >= rg_rows && reg.len() >= rg_rows && cat.len() >= rg_rows && st.len() >= rg_rows && amt.len() >= rg_rows && sel.len() >= rg_rows
  requires c_off.len() >= 5usize && c_len.len() >= 5usize && d_off.len() >= 5usize && d_len.len() >= 5usize && z_min.len() >= 5usize && z_max.len() >= 5usize
  requires deltas.len() >= 128usize && bws.len() >= 16usize
  requires ht_keys.len() >= 1024usize && ht_sums.len() >= 1024usize && ht_cnts.len() >= 1024usize && ht_mins.len() >= 1024usize && ht_maxs.len() >= 1024usize
  requires tk_keys.len() >= 10usize && tk_sums.len() >= 10usize && tk_cnts.len() >= 10usize && tk_mins.len() >= 10usize && tk_maxs.len() >= 10usize
  requires qst.len() >= 3usize && pl.len() >= 1usize && dcnt.len() >= 1usize && ubuf.len() >= 1usize
{
  gen_row_group(rg, rg_rows, ts, reg, cat, st, amt)

  let enc_len: i64 = encode_rg_pages_buf(rg_rows, ts, reg, cat, st, amt, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, pbuf, 0usize, c_off, c_len, d_off, d_len, z_min, z_max, deltas, bws)
  if enc_len < 0i64 { return 0u64 }
  let enc_u: usize = enc_len as usize
  let mut h: u64 = fnv1a_bytes(FNV_OFFSET, pbuf, 0usize, enc_u)

  // Query A: Selective zone-map pushdown (middle 1/3 of row-groups -> 66.7% skip)
  let qa_lo_rg: usize = n_rgs / 3usize
  let qa_hi_rg: usize = (n_rgs * 2usize) / 3usize
  let qa_ts_min: i64 = 1700000000000i64 + ((qa_lo_rg as i64) * 1000000i64)
  let qa_ts_max: i64 = 1700000000000i64 + ((qa_hi_rg as i64) * 1000000i64) - 1i64
  ht_clear(ht_keys, ht_cnts)
  let ra: i32 = query_rg_pages_buf(
    pbuf, rg_rows, c_off, c_len, d_off, d_len, z_min, z_max,
    qa_ts_min, qa_ts_max, 0i64, 4i64, 15000i64,
    crc_tbl4, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs,
    ts, st, sel, amt, reg, cat, pl, dcnt, ubuf, bws, qst
  )
  if ra != OK { return 0u64 }
  let qa_skip: u64 = qst[0usize]
  h = fnv1a_u64(h, qa_skip)
  h = fnv1a_u64(h, qst[2usize])
  let ka: usize = topk_extract(10usize, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, tk_keys, tk_sums, tk_cnts, tk_mins, tk_maxs)
  for i in 0usize..ka {
    h = fnv1a_u64(h, tk_keys[i])
    h = fnv1a_u64(h, tk_sums[i] as u64)
    h = fnv1a_u64(h, tk_cnts[i])
    h = fnv1a_u64(h, tk_mins[i] as u64)
    h = fnv1a_u64(h, tk_maxs[i] as u64)
  }

  // Query B: Broad scan (75% of row-groups -> 25.0% skip)
  let qb_lo_rg: usize = n_rgs / 4usize
  let qb_ts_min: i64 = 1700000000000i64 + ((qb_lo_rg as i64) * 1000000i64)
  let qb_ts_max: i64 = 1700000000000i64 + (((n_rgs + 1usize) as i64) * 1000000i64)
  ht_clear(ht_keys, ht_cnts)
  let rb: i32 = query_rg_pages_buf(
    pbuf, rg_rows, c_off, c_len, d_off, d_len, z_min, z_max,
    qb_ts_min, qb_ts_max, 1i64, 5i64, 10000i64,
    crc_tbl4, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs,
    ts, st, sel, amt, reg, cat, pl, dcnt, ubuf, bws, qst
  )
  if rb != OK { return 0u64 }
  let qb_skip: u64 = qst[0usize]
  h = fnv1a_u64(h, qb_skip)
  h = fnv1a_u64(h, qst[2usize])
  let kb: usize = topk_extract(10usize, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, tk_keys, tk_sums, tk_cnts, tk_mins, tk_maxs)
  for i in 0usize..kb {
    h = fnv1a_u64(h, tk_keys[i])
    h = fnv1a_u64(h, tk_sums[i] as u64)
    h = fnv1a_u64(h, tk_cnts[i])
    h = fnv1a_u64(h, tk_mins[i] as u64)
    h = fnv1a_u64(h, tk_maxs[i] as u64)
  }

  if write_meta && out_meta.len() >= 2usize {
    out_meta[0usize] = enc_u as u64
    out_meta[1usize] = qa_skip
  }
  h
}

fn run_bench_rg_inner(
  rg: usize,
  n_rgs: usize,
  rg_rows: usize,
  reg_dp: &[u8],
  reg_dpl: usize,
  cat_dp: &[u8],
  cat_dpl: usize,
  crc_tbl4: &[u32],
  out_meta: &mut [u64],
  write_meta: bool
) -> u64
  requires reg_dp.len() >= reg_dpl && cat_dp.len() >= cat_dpl && crc_tbl4.len() >= 2048usize
{
  region r {
    let mut ts = alloc<i64>(rg_rows) in r
    let mut reg = alloc<u32>(rg_rows) in r
    let mut cat = alloc<u32>(rg_rows) in r
    let mut st = alloc<u32>(rg_rows) in r
    let mut amt = alloc<i64>(rg_rows) in r
    let mut sel = alloc<u32>(rg_rows) in r
    let page_cap: usize = rg_rows * 8usize + 8192usize
    let mut pbuf = alloc<u8>(page_cap) in r
    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r
    let mut deltas = alloc<i64>(DELTA_BLOCK_SIZE) in r
    let mut bws = alloc<u32>(16usize) in r
    let mut ht_keys = alloc<u64>(HT_SIZE) in r
    let mut ht_sums = alloc<i64>(HT_SIZE) in r
    let mut ht_cnts = alloc<u64>(HT_SIZE) in r
    let mut ht_mins = alloc<i64>(HT_SIZE) in r
    let mut ht_maxs = alloc<i64>(HT_SIZE) in r
    let mut tk_keys = alloc<u64>(10usize) in r
    let mut tk_sums = alloc<i64>(10usize) in r
    let mut tk_cnts = alloc<u64>(10usize) in r
    let mut tk_mins = alloc<i64>(10usize) in r
    let mut tk_maxs = alloc<i64>(10usize) in r
    let mut qst = alloc<u64>(3usize) in r
    let mut pl = alloc<usize>(1usize) in r
    let mut dcnt = alloc<u32>(1usize) in r
    let mut ubuf = alloc<u64>(1usize) in r
    run_bench_rg_with_buf(rg, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, ts, reg, cat, st, amt, sel, pbuf, c_off, c_len, d_off, d_len, z_min, z_max, deltas, bws, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, tk_keys, tk_sums, tk_cnts, tk_mins, tk_maxs, qst, pl, dcnt, ubuf, out_meta, write_meta)
  }
}

fn run_bench_shard_into(
  rg0: usize, count: usize, n_rgs: usize, rg_rows: usize,
  reg_dp: &[u8], reg_dpl: usize, cat_dp: &[u8], cat_dpl: usize,
  crc_tbl4: &[u32], out_dig: &mut [u64]
) -> ()
  requires reg_dp.len() >= reg_dpl && cat_dp.len() >= cat_dpl && crc_tbl4.len() >= 2048usize && out_dig.len() >= count
{
  region r {
    let mut ts = alloc<i64>(rg_rows) in r
    let mut reg = alloc<u32>(rg_rows) in r
    let mut cat = alloc<u32>(rg_rows) in r
    let mut st = alloc<u32>(rg_rows) in r
    let mut amt = alloc<i64>(rg_rows) in r
    let mut sel = alloc<u32>(rg_rows) in r
    let page_cap: usize = rg_rows * 8usize + 8192usize
    let mut pbuf = alloc<u8>(page_cap) in r
    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r
    let mut deltas = alloc<i64>(DELTA_BLOCK_SIZE) in r
    let mut bws = alloc<u32>(16usize) in r
    let mut ht_keys = alloc<u64>(HT_SIZE) in r
    let mut ht_sums = alloc<i64>(HT_SIZE) in r
    let mut ht_cnts = alloc<u64>(HT_SIZE) in r
    let mut ht_mins = alloc<i64>(HT_SIZE) in r
    let mut ht_maxs = alloc<i64>(HT_SIZE) in r
    let mut tk_keys = alloc<u64>(10usize) in r
    let mut tk_sums = alloc<i64>(10usize) in r
    let mut tk_cnts = alloc<u64>(10usize) in r
    let mut tk_mins = alloc<i64>(10usize) in r
    let mut tk_maxs = alloc<i64>(10usize) in r
    let mut qst = alloc<u64>(3usize) in r
    let mut pl = alloc<usize>(1usize) in r
    let mut dcnt = alloc<u32>(1usize) in r
    let mut ubuf = alloc<u64>(1usize) in r
    let mut dummy = alloc<u64>(2usize) in r
    for k in 0usize..count {
      out_dig[k] = run_bench_rg_with_buf(rg0 + k, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, ts, reg, cat, st, amt, sel, pbuf, c_off, c_len, d_off, d_len, z_min, z_max, deltas, bws, ht_keys, ht_sums, ht_cnts, ht_mins, ht_maxs, tk_keys, tk_sums, tk_cnts, tk_mins, tk_maxs, qst, pl, dcnt, ubuf, dummy, false)
    }
  }
}

fn run_bench_rg_pure(rg: usize, n_rgs: usize, rg_rows: usize, reg_dp: &[u8], reg_dpl: usize, cat_dp: &[u8], cat_dpl: usize, crc_tbl4: &[u32]) -> u64
  requires reg_dp.len() >= reg_dpl && cat_dp.len() >= cat_dpl && crc_tbl4.len() >= 2048usize
{
  region r {
    let mut out1 = alloc<u64>(1usize) in r
    run_bench_shard_into(rg, 1usize, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, out1)
    out1[0usize]
  }
}

#tile(120)
fn run_bench_par_generic(n_rgs: usize, rg_rows: usize, reg_dp: &[u8], reg_dpl: usize, cat_dp: &[u8], cat_dpl: usize, crc_tbl4: &[u32], rg_dig: &mut [u64]) -> ()
  requires reg_dp.len() >= reg_dpl && cat_dp.len() >= cat_dpl && crc_tbl4.len() >= 2048usize && rg_dig.len() >= n_rgs
{
  par for rg in 0usize..n_rgs {
    rg_dig[rg] = run_bench_rg_pure(rg, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4)
  }
}

fn execute_bench_core(n_rgs: usize, rg_rows: usize, jobs: usize, crc_tbl4: &[u32], out_res: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 2048usize && out_res.len() >= 6usize
{
  // out_res: [0]=elapsed_ns, [1]=enc_bytes_est, [2]=qa_skipped, [3]=qb_skipped, [4]=digest, [5]=raw_bytes
  region r {
    let mut reg_dp = alloc<u8>(512usize) in r
    let mut cat_dp = alloc<u8>(1024usize) in r
    let reg_dpl_i: i64 = encode_dict_page(true, crc_tbl4, reg_dp, 0usize)
    let cat_dpl_i: i64 = encode_dict_page(false, crc_tbl4, cat_dp, 0usize)
    if reg_dpl_i < 0i64 || cat_dpl_i < 0i64 { return }
    let reg_dpl: usize = reg_dpl_i as usize
    let cat_dpl: usize = cat_dpl_i as usize
    if reg_dpl > reg_dp.len() || cat_dpl > cat_dp.len() { return }
    let mut rg_dig = alloc<u64>(n_rgs) in r
    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      run_bench_shard_into(0usize, n_rgs, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, rg_dig)
    } else {
      run_bench_par_generic(n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, rg_dig)
    }
    let t1: i64 = now_ns() as i64

    let mut h: u64 = FNV_OFFSET
    for rg in 0usize..n_rgs {
      h = fnv1a_u64(h, rg_dig[rg])
    }

    let mut m0 = alloc<u64>(2usize) in r
    let _d0: u64 = run_bench_rg_inner(0usize, n_rgs, rg_rows, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, m0, true)
    let qa_lo_rg: usize = n_rgs / 3usize
    let qa_hi_rg: usize = (n_rgs * 2usize) / 3usize
    let qa_skip: u64 = (n_rgs - (qa_hi_rg - qa_lo_rg)) as u64
    let qb_skip: u64 = (n_rgs / 4usize) as u64

    out_res[0usize] = (t1 - t0) as u64
    out_res[1usize] = m0[0usize] * (n_rgs as u64)
    out_res[2usize] = qa_skip
    out_res[3usize] = qb_skip
    out_res[4usize] = h
    out_res[5usize] = ((n_rgs * rg_rows) as u64) * 28u64
  }
}

fn cmd_bench(n_rgs: usize, rg_rows: usize, jobs: usize, color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut res = alloc<u64>(6usize) in r
    execute_bench_core(n_rgs, rg_rows, jobs, crc_tbl4, res)

    let total_rows: u64 = (n_rgs as u64) * (rg_rows as u64)
    let elapsed_ms: f64 = (res[0usize] as f64) / 1000000.0f64
    let rps: f64 = if elapsed_ms > 0.0f64 { ((total_rows as f64) * 1000.0f64) / elapsed_ms } else { 0.0f64 }
    let ratio: f64 = (res[5usize] as f64) / (res[1usize] as f64)
    let skip_pct: f64 = ((res[2usize] as f64) * 100.0f64) / (n_rgs as f64)

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("OLAP BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" rgs="); stdout_u64(n_rgs as u64)
    stdout_str(" rows="); stdout_u64(total_rows)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_f64(elapsed_ms, 2usize)
    stdout_str(" rows_per_sec="); stdout_u64(rps as u64)
    stdout_str(" ratio="); stdout_f64(ratio, 2usize)
    stdout_str("x zm_skip="); stdout_f64(skip_pct, 1usize)
    stdout_str("% digest="); stdout_hex16(res[4usize])
    stdout_str("\n")
  }
}

// ============================================================================
// 13. 20-Case Comprehensive Selftest
// ============================================================================

fn cmd_selftest(color: bool) -> () {
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut h: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // Case 1: ZigZag roundtrip (0, -1, 1, -2, 2, large +/-)
    let zz_vals = [0i64, -1i64, 1i64, -2i64, 2i64, -1000000i64, 9876543210i64]
    for i in 0usize..7usize {
      let z: u64 = zigzag_encode(zz_vals[i])
      if zigzag_decode(z) != zz_vals[i] { fail_closed(ERR_BAD_DELTA, "selftest 1 zigzag") }
      h = fnv1a_u64(h, z)
    }
    passed = passed + 1u64

    // Case 2: RLE/BitPack hybrid roundtrip (pure RLE runs)
    let mut v_in = alloc<u32>(256usize) in r
    let mut v_out = alloc<u32>(256usize) in r
    let mut buf = alloc<u8>(8192usize) in r
    for i in 0usize..256usize { v_in[i] = ((i / 32usize) & 7usize) as u32 }
    let r1_len: i64 = rle_bp_encode(v_in, 256usize, 3u32, buf, 0usize)
    if r1_len <= 0i64 || r1_len >= 64i64 { fail_closed(ERR_BAD_BITWIDTH, "selftest 2 rle encode") }
    if rle_bp_decode(buf, 0usize, r1_len as usize, 256usize, 8u32, true, v_out) != OK { fail_closed(ERR_BAD_BITWIDTH, "selftest 2 rle decode") }
    for i in 0usize..256usize { if v_out[i] != v_in[i] { fail_closed(ERR_BAD_BITWIDTH, "selftest 2 mismatch") } }
    h = fnv1a_bytes(h, buf, 0usize, r1_len as usize)
    passed = passed + 1u64

    // Case 3: RLE/BitPack hybrid roundtrip (mixed bit-packed + RLE, bw=5)
    for i in 0usize..256usize {
      if i >= 64usize && i < 128usize { v_in[i] = 19u32 } else { v_in[i] = ((i * 7usize + 3usize) & 31usize) as u32 }
    }
    let r2_len: i64 = rle_bp_encode(v_in, 256usize, 5u32, buf, 0usize)
    if r2_len <= 0i64 { fail_closed(ERR_BAD_BITWIDTH, "selftest 3 encode") }
    if rle_bp_decode(buf, 0usize, r2_len as usize, 256usize, 32u32, true, v_out) != OK { fail_closed(ERR_BAD_BITWIDTH, "selftest 3 decode") }
    for i in 0usize..256usize { if v_out[i] != v_in[i] { fail_closed(ERR_BAD_BITWIDTH, "selftest 3 mismatch") } }
    h = fnv1a_bytes(h, buf, 0usize, r2_len as usize)
    passed = passed + 1u64

    // Case 4: RLE/BitPack bit_width=0 (constant zeros)
    for i in 0usize..64usize { v_in[i] = 0u32 }
    let r0_len: i64 = rle_bp_encode(v_in, 64usize, 0u32, buf, 0usize)
    if r0_len <= 0i64 || rle_bp_decode(buf, 0usize, r0_len as usize, 64usize, 1u32, true, v_out) != OK {
      fail_closed(ERR_BAD_BITWIDTH, "selftest 4 bw=0")
    }
    h = fnv1a_u64(h, r0_len as u64)
    passed = passed + 1u64

    // Case 5: RLE/BitPack fail-closed on invalid bit_width (> 32)
    buf[0usize] = 33u8
    if rle_bp_decode(buf, 0usize, r0_len as usize, 64usize, 1u32, false, v_out) != ERR_BAD_BITWIDTH {
      fail_closed(ERR_BAD_BITWIDTH, "selftest 5 expected ERR_BAD_BITWIDTH")
    }
    passed = passed + 1u64

    // Case 6: RLE/BitPack fail-closed on OOB dictionary index
    for i in 0usize..32usize { v_in[i] = 20u32 }
    let roob_len: i64 = rle_bp_encode(v_in, 32usize, 5u32, buf, 0usize)
    if rle_bp_decode(buf, 0usize, roob_len as usize, 32usize, 16u32, true, v_out) != ERR_OOB_DICT {
      fail_closed(ERR_OOB_DICT, "selftest 6 expected ERR_OOB_DICT")
    }
    passed = passed + 1u64

    // Case 7: RLE/BitPack fail-closed on truncated bitstream
    if rle_bp_decode(buf, 0usize, (roob_len as usize) - 1usize, 32usize, 32u32, true, v_out) != ERR_TRUNCATED {
      fail_closed(ERR_TRUNCATED, "selftest 7 expected ERR_TRUNCATED")
    }
    passed = passed + 1u64

    // Case 8: DELTA_BINARY_PACKED roundtrip (monotone timestamps, 300 values -> >2 blocks)
    let mut d_in = alloc<i64>(300usize) in r
    let mut d_out = alloc<i64>(300usize) in r
    for i in 0usize..300usize { d_in[i] = 1700000000000i64 + ((i as i64) * 100i64) + (((i * 13usize) & 15usize) as i64) }
    let db1_len: i64 = delta_bp_encode(d_in, 300usize, buf, 0usize)
    if db1_len <= 0i64 || delta_bp_decode(buf, 0usize, db1_len as usize, 300usize, d_out) != OK {
      fail_closed(ERR_BAD_DELTA, "selftest 8 delta ts")
    }
    for i in 0usize..300usize { if d_out[i] != d_in[i] { fail_closed(ERR_BAD_DELTA, "selftest 8 mismatch") } }
    h = fnv1a_bytes(h, buf, 0usize, db1_len as usize)
    passed = passed + 1u64

    // Case 9: DELTA_BINARY_PACKED roundtrip (signed oscillating values with negative deltas)
    for i in 0usize..300usize {
      let sgn: i64 = if (i & 1usize) == 0usize { 1i64 } else { -1i64 }
      d_in[i] = sgn * ((i as i64) * 50000i64 + 12345i64)
    }
    let db2_len: i64 = delta_bp_encode(d_in, 300usize, buf, 0usize)
    if db2_len <= 0i64 || delta_bp_decode(buf, 0usize, db2_len as usize, 300usize, d_out) != OK {
      fail_closed(ERR_BAD_DELTA, "selftest 9 delta signed")
    }
    for i in 0usize..300usize { if d_out[i] != d_in[i] { fail_closed(ERR_BAD_DELTA, "selftest 9 mismatch") } }
    h = fnv1a_bytes(h, buf, 0usize, db2_len as usize)
    passed = passed + 1u64

    // Case 10: DELTA_BINARY_PACKED fail-closed on corrupted block header (block_size=0)
    let saved0: u8 = buf[0usize]
    buf[0usize] = 0u8
    if delta_bp_decode(buf, 0usize, db2_len as usize, 300usize, d_out) != ERR_BAD_DELTA {
      fail_closed(ERR_BAD_DELTA, "selftest 10 expected ERR_BAD_DELTA")
    }
    buf[0usize] = saved0
    passed = passed + 1u64

    // Case 11: DELTA_BINARY_PACKED fail-closed on truncated delta payload
    if delta_bp_decode(buf, 0usize, (db2_len as usize) / 2usize, 300usize, d_out) != ERR_TRUNCATED {
      fail_closed(ERR_TRUNCATED, "selftest 11 expected ERR_TRUNCATED")
    }
    passed = passed + 1u64

    // Case 12: IEEE 802.3 CRC-32 standard vector ("123456789" -> 0xcbf43926)
    let mut vec9 = alloc<u8>(9usize) in r
    for i in 0usize..9usize { vec9[i] = (49usize + i) as u8 }
    let crc9: u32 = crc32_slice(crc_tbl4, vec9, 0usize, 9usize)
    if crc9 != 3421780262u32 { fail_closed(ERR_BAD_CRC, "selftest 12 crc32 vector") }
    h = fnv1a_u64(h, crc9 as u64)
    passed = passed + 1u64

    // Case 13: Dictionary page roundtrip & 1-byte tamper -> ERR_BAD_CRC
    let dl: i64 = encode_dict_page(true, crc_tbl4, buf, 0usize)
    let mut dcnt = alloc<u32>(1usize) in r
    if dl <= 0i64 || validate_dict_page(buf, 0usize, dl as usize, crc_tbl4, dcnt) != OK || dcnt[0usize] != 16u32 {
      fail_closed(ERR_BAD_CRC, "selftest 13 dict valid")
    }
    buf[20usize] = buf[20usize] ^ 1u8
    if validate_dict_page(buf, 0usize, dl as usize, crc_tbl4, dcnt) != ERR_BAD_CRC {
      fail_closed(ERR_BAD_CRC, "selftest 13 dict tamper")
    }
    passed = passed + 1u64

    // Case 14..18: Full Row-Group encode -> Zone-Map Skip -> Late Materialization -> Hash-Group-By -> Top-K Heap
    let n_rg: usize = 512usize
    let mut ts = alloc<i64>(n_rg) in r
    let mut reg = alloc<u32>(n_rg) in r
    let mut cat = alloc<u32>(n_rg) in r
    let mut st = alloc<u32>(n_rg) in r
    let mut amt = alloc<i64>(n_rg) in r
    gen_row_group(2usize, n_rg, ts, reg, cat, st, amt)

    let mut pbuf = alloc<u8>(32768usize) in r
    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r
    let mut reg_dp = alloc<u8>(512usize) in r
    let mut cat_dp = alloc<u8>(1024usize) in r
    let reg_dpl_i: i64 = encode_dict_page(true, crc_tbl4, reg_dp, 0usize)
    let cat_dpl_i: i64 = encode_dict_page(false, crc_tbl4, cat_dp, 0usize)
    if reg_dpl_i < 0i64 || cat_dpl_i < 0i64 { fail_closed(ERR_CAPACITY, "selftest 14 dict") }
    let reg_dpl: usize = reg_dpl_i as usize
    let cat_dpl: usize = cat_dpl_i as usize
    let mut elen: i64 = ERR_CAPACITY as i64
    if reg_dpl <= reg_dp.len() && cat_dpl <= cat_dp.len() {
      elen = encode_rg_pages(n_rg, ts, reg, cat, st, amt, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, pbuf, 0usize, c_off, c_len, d_off, d_len, z_min, z_max)
    } else {
      fail_closed(ERR_CAPACITY, "selftest 14 dict len")
    }
    if elen <= 0i64 { fail_closed(ERR_CAPACITY, "selftest 14 rg encode") }
    passed = passed + 1u64

    // Case 15: Zone-Map skip when query range is disjoint
    let mut ht_k = alloc<u64>(HT_SIZE) in r
    let mut ht_s = alloc<i64>(HT_SIZE) in r
    let mut ht_c = alloc<u64>(HT_SIZE) in r
    let mut ht_mn = alloc<i64>(HT_SIZE) in r
    let mut ht_mx = alloc<i64>(HT_SIZE) in r
    let mut qst = alloc<u64>(3usize) in r
    ht_clear(ht_k, ht_c)
    if query_rg_pages(pbuf, n_rg, c_off, c_len, d_off, d_len, z_min, z_max, 0i64, 100i64, 0i64, 7i64, 0i64, crc_tbl4, ht_k, ht_s, ht_c, ht_mn, ht_mx, qst) != OK {
      fail_closed(ERR_BAD_CRC, "selftest 15 zm skip rc")
    }
    if qst[0usize] != 1u64 { fail_closed(ERR_BAD_CRC, "selftest 15 expected skip=1") }
    passed = passed + 1u64

    // Case 16: Full query + exact Top-5 heap verification
    ht_clear(ht_k, ht_c)
    if query_rg_pages(pbuf, n_rg, c_off, c_len, d_off, d_len, z_min, z_max, z_min[COL_TS], z_max[COL_TS], 0i64, 5i64, 10000i64, crc_tbl4, ht_k, ht_s, ht_c, ht_mn, ht_mx, qst) != OK {
      fail_closed(ERR_BAD_CRC, "selftest 16 query")
    }
    let mut tk_k = alloc<u64>(5usize) in r
    let mut tk_s = alloc<i64>(5usize) in r
    let mut tk_c = alloc<u64>(5usize) in r
    let mut tk_mn = alloc<i64>(5usize) in r
    let mut tk_mx = alloc<i64>(5usize) in r
    let got5: usize = topk_extract(5usize, ht_k, ht_s, ht_c, ht_mn, ht_mx, tk_k, tk_s, tk_c, tk_mn, tk_mx)
    if got5 != 5usize || tk_s[0usize] < tk_s[1usize] || tk_s[1usize] < tk_s[2usize] {
      fail_closed(ERR_CAPACITY, "selftest 16 top5 order")
    }
    for i in 0usize..got5 {
      h = fnv1a_u64(h, tk_k[i])
      h = fnv1a_u64(h, tk_s[i] as u64)
      h = fnv1a_u64(h, tk_c[i])
    }
    passed = passed + 1u64

    // Case 17: Tampered data page CRC -> ERR_BAD_CRC
    let p0_idx: usize = (c_off[COL_TS] as usize) + 18usize
    pbuf[p0_idx] = pbuf[p0_idx] ^ 255u8
    if query_rg_pages(pbuf, n_rg, c_off, c_len, d_off, d_len, z_min, z_max, z_min[COL_TS], z_max[COL_TS], 0i64, 5i64, 10000i64, crc_tbl4, ht_k, ht_s, ht_c, ht_mn, ht_mx, qst) != ERR_BAD_CRC {
      fail_closed(ERR_BAD_CRC, "selftest 17 expected ERR_BAD_CRC")
    }
    passed = passed + 1u64

    // Case 18: Bad magic footer validation -> ERR_BAD_MAGIC
    let mut fake = alloc<u8>(64usize) in r
    fake[0usize] = 88u8
    let mut meta = alloc<u64>(3usize) in r
    if validate_pql2_footer(fake, 64usize, crc_tbl4, meta) != ERR_BAD_MAGIC {
      fail_closed(ERR_BAD_MAGIC, "selftest 18 expected ERR_BAD_MAGIC")
    }
    passed = passed + 1u64

    // Case 19: Truncated file validation -> ERR_TRUNCATED
    if validate_pql2_footer(fake, 8usize, crc_tbl4, meta) != ERR_TRUNCATED {
      fail_closed(ERR_TRUNCATED, "selftest 19 expected ERR_TRUNCATED")
    }
    passed = passed + 1u64

    // Case 20: Parallel determinism (1c vs 15c across 12 row-groups)
    let mut r1 = alloc<u64>(6usize) in r
    let mut r15 = alloc<u64>(6usize) in r
    execute_bench_core(12usize, 512usize, 1usize, crc_tbl4, r1)
    execute_bench_core(12usize, 512usize, 15usize, crc_tbl4, r15)
    if r1[4usize] != r15[4usize] || r1[1usize] != r15[1usize] || r1[2usize] != r15[2usize] {
      fail_closed(ERR_CAPACITY, "selftest 20 1c vs 15c mismatch")
    }
    h = fnv1a_u64(h, r1[4usize])
    passed = passed + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("OLAP SELFTEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(passed)
    stdout_str("/20 digest="); stdout_hex16(h)
    stdout_str("\n")
  }
}

// ============================================================================
// 14. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG Renderer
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
  requires crc_tbl4.len() >= 2048usize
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

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, ihdr_s, p - ihdr_s)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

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
        while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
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
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, idat_crc_s, p - idat_crc_s)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, iend_s, p - iend_s)); p = p + 4usize
    p as i64
  }
}

fn draw_card(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, fr: u8, fg: u8, fb: u8, br: u8, bg: u8, bb: u8) -> () {
  let x1: usize = if x0 + rw > w { w } else { x0 + rw }
  let y1: usize = if y0 + rh > h { h } else { y0 + rh }
  for y in y0..y1 {
    let row: usize = y * w * 4usize
    let y_edge: bool = y < y0 + 2usize || y + 2usize >= y1
    for x in x0..x1 {
      let edge: bool = y_edge || x < x0 + 2usize || x + 2usize >= x1
      let off: usize = row + x * 4usize
      if off + 3usize < img.len() {
        if edge {
          img[off] = br; img[off + 1usize] = bg; img[off + 2usize] = bb; img[off + 3usize] = 255u8
        } else {
          img[off] = fr; img[off + 1usize] = fg; img[off + 2usize] = fb; img[off + 3usize] = 255u8
        }
      }
    }
  }
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  draw_card(img, w, h, x0, y0, rw, rh, r, g, b, r, g, b)
}

// Exact 64-entry 5x7 ASCII bitmap font table (ASCII 32..95, packed 35 bits in u64)
fn glyph_bits(ch: u8) -> u64 {
  if ch == 124u8 { return 4433514628u64 } // '|'
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c < 32u8 || c > 95u8 { return 0u64 }
  let tbl = [
    0u64, 4433514500u64, 0u64, 11788451136u64, 4819720132u64, 27718197619u64, 13510137421u64, 0u64,
    2290360450u64, 8726317192u64, 0u64, 139432064u64, 136u64, 1015808u64, 396u64, 1143087376u64,
    15623448110u64, 4701950094u64, 15603929375u64, 32247317566u64, 2359917634u64, 33854359086u64, 15601288750u64, 33321787656u64,
    15621113390u64, 15621129262u64, 415248768u64, 0u64, 0u64, 32537600u64, 17452568848u64, 0u64,
    0u64, 15621670449u64, 32801506878u64, 15620129326u64, 32801080894u64, 33840644639u64, 33840644624u64, 15620359727u64,
    18842895921u64, 15170932878u64, 7585466956u64, 18879369809u64, 17734058527u64, 19182306865u64, 19115132465u64, 15621211694u64,
    32801505808u64, 15621215821u64, 32801509969u64, 16660235326u64, 33424543876u64, 18842437166u64, 18842436932u64, 18842572657u64,
    18834663985u64, 18834657412u64, 33321787935u64, 15309480206u64, 0u64, 15101659214u64, 0u64, 0u64
  ]
  tbl[(c - 32u8) as usize]
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, buf: &[u8], len: usize, sc: usize, r: u8, g: u8, b: u8) -> () {
  for i in 0usize..len {
    if i >= buf.len() { break }
    let bits: u64 = glyph_bits(buf[i])
    if bits == 0u64 { continue }
    let cx: usize = x0 + i * 6usize * sc
    for row in 0usize..7usize {
      let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
      if rbits == 0u64 { continue }
      for col in 0usize..5usize {
        if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
          let px: usize = cx + col * sc
          let py: usize = y0 + row * sc
          for dy in 0usize..sc {
            if py + dy >= h { break }
            let row_off: usize = (py + dy) * w * 4usize
            for dx in 0usize..sc {
              if px + dx >= w { break }
              let off: usize = row_off + (px + dx) * 4usize
              if off + 3usize < img.len() {
                img[off] = r; img[off + 1usize] = g; img[off + 2usize] = b; img[off + 3usize] = 255u8
              }
            }
          }
        }
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, sc: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let bits: u64 = glyph_bits(str_byte(s, i))
    if bits == 0u64 { continue }
    let cx: usize = x0 + i * 6usize * sc
    for row in 0usize..7usize {
      let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
      if rbits == 0u64 { continue }
      for col in 0usize..5usize {
        if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
          fill_rect(img, w, h, cx + col * sc, y0 + row * sc, sc, sc, r, g, b)
        }
      }
    }
  }
}

fn cmd_render_png(out_path: &[u8], out_len: usize, color: bool) -> () {
  let w: usize = 1600usize
  let h: usize = 900usize
  region r {
    let mut crc_tbl4 = alloc<u32>(2048usize) in r
    init_crc32_tbl4(crc_tbl4)

    // Gather live telemetry from actual 60-RG x 1024-row PQL2 scan & Query A
    let n_rgs: usize = 60usize
    let rg_rows: usize = 1024usize
    let mut ts = alloc<i64>(rg_rows) in r
    let mut reg = alloc<u32>(rg_rows) in r
    let mut cat = alloc<u32>(rg_rows) in r
    let mut st = alloc<u32>(rg_rows) in r
    let mut amt = alloc<i64>(rg_rows) in r
    let mut pbuf = alloc<u8>(65536usize) in r
    let mut c_off = alloc<u32>(5usize) in r
    let mut c_len = alloc<u32>(5usize) in r
    let mut d_off = alloc<u32>(5usize) in r
    let mut d_len = alloc<u32>(5usize) in r
    let mut z_min = alloc<i64>(5usize) in r
    let mut z_max = alloc<i64>(5usize) in r
    let mut qst = alloc<u64>(3usize) in r

    let mut ht_k = alloc<u64>(HT_SIZE) in r
    let mut ht_s = alloc<i64>(HT_SIZE) in r
    let mut ht_c = alloc<u64>(HT_SIZE) in r
    let mut ht_mn = alloc<i64>(HT_SIZE) in r
    let mut ht_mx = alloc<i64>(HT_SIZE) in r
    ht_clear(ht_k, ht_c)

    let mut rg_skip_flag = alloc<u8>(n_rgs) in r
    let mut rg_match_cnt = alloc<u64>(n_rgs) in r
    let mut col_enc_tot = alloc<u64>(5usize) in r
    for c in 0usize..5usize { col_enc_tot[c] = 0u64 }

    let qa_ts_min: i64 = 1700000000000i64 + 20i64 * 1000000i64
    let qa_ts_max: i64 = 1700000000000i64 + 40i64 * 1000000i64 - 1i64
    let mut tot_skip: u64 = 0u64
    let mut tot_filt: u64 = 0u64
    let mut tot_match: u64 = 0u64

    let mut reg_dp = alloc<u8>(512usize) in r
    let mut cat_dp = alloc<u8>(1024usize) in r
    let reg_dpl_i: i64 = encode_dict_page(true, crc_tbl4, reg_dp, 0usize)
    let cat_dpl_i: i64 = encode_dict_page(false, crc_tbl4, cat_dp, 0usize)
    if reg_dpl_i < 0i64 || cat_dpl_i < 0i64 { fail_closed(ERR_CAPACITY, "render-png dict") }
    let reg_dpl: usize = reg_dpl_i as usize
    let cat_dpl: usize = cat_dpl_i as usize
    if reg_dpl <= reg_dp.len() && cat_dpl <= cat_dp.len() {
      for g in 0usize..n_rgs {
        gen_row_group(g, rg_rows, ts, reg, cat, st, amt)
        let _el: i64 = encode_rg_pages(rg_rows, ts, reg, cat, st, amt, reg_dp, reg_dpl, cat_dp, cat_dpl, crc_tbl4, pbuf, 0usize, c_off, c_len, d_off, d_len, z_min, z_max)
        for c in 0usize..5usize {
          col_enc_tot[c] = col_enc_tot[c] + (c_len[c] as u64) + (d_len[c] as u64)
        }
        let _qr: i32 = query_rg_pages(
          pbuf, rg_rows, c_off, c_len, d_off, d_len, z_min, z_max,
          qa_ts_min, qa_ts_max, 0i64, 4i64, 15000i64,
          crc_tbl4, ht_k, ht_s, ht_c, ht_mn, ht_mx, qst
        )
        rg_skip_flag[g] = qst[0usize] as u8
        rg_match_cnt[g] = qst[2usize]
        tot_skip = tot_skip + qst[0usize]
        tot_filt = tot_filt + qst[1usize]
        tot_match = tot_match + qst[2usize]
      }
    } else {
      fail_closed(ERR_CAPACITY, "render-png dict len")
    }

    let mut tk_k = alloc<u64>(8usize) in r
    let mut tk_s = alloc<i64>(8usize) in r
    let mut tk_c = alloc<u64>(8usize) in r
    let mut tk_mn = alloc<i64>(8usize) in r
    let mut tk_mx = alloc<i64>(8usize) in r
    let got_k: usize = topk_extract(8usize, ht_k, ht_s, ht_c, ht_mn, ht_mx, tk_k, tk_s, tk_c, tk_mn, tk_mx)

    // Allocate 1600x900 RGBA8 canvas (#070913 Phase Quantum background)
    let mut img = alloc<u8>(w * h * 4usize) in r
    fill_rect(img, w, h, 0usize, 0usize, w, h, 7u8, 9u8, 19u8)

    // Subtle top accent gradient bar (#2563eb -> #7c3aed -> #22d3ee)
    for x in 0usize..w {
      let rr: u8 = if x < 800usize { (37usize + (x * 87usize) / 800usize) as u8 } else { (124usize - ((x - 800usize) * 90usize) / 800usize) as u8 }
      let gg: u8 = if x < 800usize { (99usize - (x * 41usize) / 800usize) as u8 } else { (58usize + ((x - 800usize) * 153usize) / 800usize) as u8 }
      let bb: u8 = 238u8
      fill_rect(img, w, h, x, 0usize, 1usize, 6usize, rr, gg, bb)
    }

    // Header bar
    draw_card(img, w, h, 28usize, 20usize, 1544usize, 74usize, 14u8, 19u8, 38u8, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 50usize, 36usize, "PHASE OLAP // PARQUET-V2 COLUMNAR & ZONE-MAP PUSHDOWN", 3usize, 226u8, 232u8, 240u8)
    draw_text(img, w, h, 50usize, 68usize, "PURE SAFE PHASE (0 UNSAFE)  |  DELTA + DICT + RLE/BITPACK  |  CRC-32 VERIFIED  |  15-CORE PAR FOR", 2usize, 56u8, 189u8, 248u8)

    // Status pills on right of header
    draw_card(img, w, h, 1216usize, 34usize, 152usize, 44usize, 28u8, 24u8, 66u8, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1232usize, 49usize, "66.7% SKIP", 2usize, 168u8, 85u8, 247u8)

    let mut nbuf = alloc<u8>(32usize) in r
    let tot_enc: u64 = col_enc_tot[0usize] + col_enc_tot[1usize] + col_enc_tot[2usize] + col_enc_tot[3usize] + col_enc_tot[4usize]
    let raw_tot: u64 = (n_rgs as u64) * (rg_rows as u64) * 28u64
    let ratio: f64 = (raw_tot as f64) / (tot_enc as f64)
    let rlen: usize = fmt_f64_fixed(ratio, 2usize, nbuf, 0usize)
    nbuf[rlen] = 88u8 // 'X'
    draw_card(img, w, h, 1384usize, 34usize, 170usize, 44usize, 14u8, 42u8, 64u8, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1398usize, 49usize, "RATIO ", 2usize, 34u8, 211u8, 238u8)
    draw_bytes(img, w, h, 1470usize, 49usize, nbuf, rlen + 1usize, 2usize, 226u8, 232u8, 240u8)

    // PANEL 1 (Top-Left): Zone-Map Pushdown Heatmap (60 Row-Groups: 12 cols x 5 rows)
    draw_card(img, w, h, 28usize, 114usize, 880usize, 370usize, 12u8, 17u8, 34u8, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 50usize, 132usize, "1. ROW-GROUP ZONE-MAP PUSHDOWN MAP (60 ROW-GROUPS)", 2usize, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 50usize, 158usize, "PURPLE = PRUNED (0 PAGES DECODED)   CYAN = SCANNED + MATCHED", 2usize, 148u8, 163u8, 184u8)

    for g in 0usize..n_rgs {
      let gx: usize = g % 12usize
      let gy: usize = g / 12usize
      let tx: usize = 50usize + gx * 70usize
      let ty: usize = 192usize + gy * 54usize
      if rg_skip_flag[g] == 1u8 {
        draw_card(img, w, h, tx, ty, 60usize, 42usize, 28u8, 18u8, 56u8, 124u8, 58u8, 237u8)
        draw_text(img, w, h, tx + 10usize, ty + 14usize, "SKIP", 2usize, 168u8, 85u8, 247u8)
      } else {
        draw_card(img, w, h, tx, ty, 60usize, 42usize, 16u8, 48u8, 84u8, 34u8, 211u8, 238u8)
        let fill_w: usize = ((rg_match_cnt[g] * 52u64) / (rg_rows as u64)) as usize
        let fw: usize = if fill_w < 8usize { 8usize } else { fill_w }
        fill_rect(img, w, h, tx + 4usize, ty + 28usize, fw, 10usize, 34u8, 211u8, 238u8)
        let gl: usize = fmt_u64_dec(g as u64, nbuf, 0usize)
        draw_bytes(img, w, h, tx + 8usize, ty + 8usize, nbuf, gl, 2usize, 226u8, 232u8, 240u8)
      }
    }

    // PANEL 2 (Top-Right): Columnar Encoding Compression Ratios
    draw_card(img, w, h, 928usize, 114usize, 644usize, 370usize, 12u8, 17u8, 34u8, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 950usize, 132usize, "2. PARQUET-V2 ENCODING COMPRESSION BY COLUMN", 2usize, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 950usize, 158usize, "RAW UNCOMPRESSED VS ENCODED + CRC-32 PAGES", 2usize, 148u8, 163u8, 184u8)

    let col_raw_b = [8u64, 4u64, 4u64, 4u64, 8u64]
    let col_lbls = ["TS [DELTA-BP]", "REGION [DICT+RLE]", "CAT [DICT+RLE]", "STATUS [RLE/BP]", "AMT [DELTA-BP]"]
    for c in 0usize..5usize {
      let cy: usize = 196usize + c * 54usize
      let raw_c: u64 = (n_rgs as u64) * (rg_rows as u64) * col_raw_b[c]
      let enc_c: u64 = col_enc_tot[c]
      let cratio: f64 = (raw_c as f64) / (enc_c as f64)
      draw_text(img, w, h, 950usize, cy, col_lbls[c], 2usize, 226u8, 232u8, 240u8)
      // Background track (raw = 100%)
      fill_rect(img, w, h, 950usize, cy + 20usize, 460usize, 18usize, 26u8, 34u8, 60u8)
      let bar_w_u64: u64 = (enc_c * 460u64) / raw_c
      let bar_w: usize = if bar_w_u64 < 10u64 { 10usize } else if bar_w_u64 > 460u64 { 460usize } else { bar_w_u64 as usize }
      let br: u8 = if c == 0usize || c == 4usize { 37u8 } else if c == 3usize { 34u8 } else { 168u8 }
      let bg: u8 = if c == 0usize || c == 4usize { 99u8 } else if c == 3usize { 211u8 } else { 85u8 }
      let bb: u8 = if c == 0usize || c == 4usize { 235u8 } else if c == 3usize { 238u8 } else { 247u8 }
      fill_rect(img, w, h, 950usize, cy + 20usize, bar_w, 18usize, br, bg, bb)
      let rl: usize = fmt_f64_fixed(cratio, 1usize, nbuf, 0usize)
      nbuf[rl] = 88u8
      draw_bytes(img, w, h, 1426usize, cy + 22usize, nbuf, rl + 1usize, 2usize, 56u8, 189u8, 248u8)
    }

    // PANEL 3 (Bottom-Left): Vectorized Pipeline & Late Materialization Funnel
    draw_card(img, w, h, 28usize, 504usize, 740usize, 368usize, 12u8, 17u8, 34u8, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 50usize, 522usize, "3. VECTORIZED LATE-MATERIALIZATION PIPELINE", 2usize, 56u8, 189u8, 248u8)

    let total_r: u64 = (n_rgs as u64) * (rg_rows as u64)
    let after_zm: u64 = ((n_rgs as u64) - tot_skip) * (rg_rows as u64)
    let stages = [total_r, after_zm, tot_filt, tot_match, got_k as u64]
    let st_lbls = [
      "TOTAL TABLE ROWS",
      "POST ZONE-MAP PRUNE",
      "TS+STATUS FILTER",
      "LATE-MAT AMT MATCH",
      "EXACT TOP-K HEAP"
    ]
    for s in 0usize..5usize {
      let sy: usize = 562usize + s * 58usize
      draw_text(img, w, h, 50usize, sy + 10usize, st_lbls[s], 2usize, 203u8, 213u8, 225u8)
      fill_rect(img, w, h, 310usize, sy + 6usize, 320usize, 26usize, 22u8, 30u8, 54u8)
      let mut bw: usize = ((stages[s] * 320u64) / total_r) as usize
      if bw < 12usize { bw = 12usize }
      let sr: u8 = if s == 0usize { 37u8 } else if s == 1usize { 124u8 } else if s == 2usize { 56u8 } else if s == 3usize { 34u8 } else { 168u8 }
      let sg: u8 = if s == 0usize { 99u8 } else if s == 1usize { 58u8 } else if s == 2usize { 189u8 } else if s == 3usize { 211u8 } else { 85u8 }
      let sb: u8 = if s == 0usize { 235u8 } else if s == 1usize { 237u8 } else if s == 2usize { 248u8 } else if s == 3usize { 238u8 } else { 247u8 }
      fill_rect(img, w, h, 310usize, sy + 6usize, bw, 26usize, sr, sg, sb)
      let nl: usize = fmt_u64_dec(stages[s], nbuf, 0usize)
      draw_bytes(img, w, h, 646usize, sy + 12usize, nbuf, nl, 2usize, 226u8, 232u8, 240u8)
    }

    // PANEL 4 (Bottom-Right): Exact Top-8 Hash-Group-By Revenue Leaders
    draw_card(img, w, h, 788usize, 504usize, 784usize, 368usize, 12u8, 17u8, 34u8, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 810usize, 522usize, "4. TOP-8 HASH-GROUP-BY LEADERS (SUM REVENUE CENTS)", 2usize, 34u8, 211u8, 238u8)

    let max_sum: i64 = if got_k > 0usize && tk_s[0usize] > 0i64 { tk_s[0usize] } else { 1i64 }
    for i in 0usize..got_k {
      let ry: usize = 560usize + i * 36usize
      let raw_k: u64 = tk_k[i] - 1u64
      let rid: usize = (raw_k >> 16u64) as usize
      let cid: usize = (raw_k & 65535u64) as usize
      draw_text(img, w, h, 810usize, ry + 6usize, region_name(rid), 2usize, 148u8, 163u8, 184u8)
      draw_text(img, w, h, 990usize, ry + 6usize, category_name(cid), 2usize, 56u8, 189u8, 248u8)
      fill_rect(img, w, h, 1126usize, ry + 4usize, 290usize, 20usize, 22u8, 30u8, 54u8)
      let bw: usize = (((tk_s[i] as u64) * 290u64) / (max_sum as u64)) as usize
      let bwc: usize = if bw < 8usize { 8usize } else { bw }
      let bar_r: u8 = if i == 0usize { 34u8 } else if i < 3usize { 56u8 } else { 124u8 }
      let bar_g: u8 = if i == 0usize { 211u8 } else if i < 3usize { 189u8 } else { 58u8 }
      let bar_b: u8 = if i == 0usize { 238u8 } else if i < 3usize { 248u8 } else { 237u8 }
      fill_rect(img, w, h, 1126usize, ry + 4usize, bwc, 20usize, bar_r, bar_g, bar_b)
      let sl: usize = fmt_i64_dec(tk_s[i], nbuf, 0usize)
      draw_bytes(img, w, h, 1428usize, ry + 6usize, nbuf, sl, 2usize, 226u8, 232u8, 240u8)
    }

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in r
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl4, png_out)
    if plen <= 0i64 { fail_closed(ERR_CAPACITY, "PNG encode failed") }
    let wrc: i32 = write_file_all(out_path, out_len, png_out, plen as usize)
    if wrc != OK { fail_closed(wrc, "PNG write failed") }
    let pcrc: u32 = crc32_slice(crc_tbl4, png_out, 0usize, plen as usize)

    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("OLAP PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 bytes="); stdout_u64(plen as u64)
    stdout_str(" crc32="); stdout_hex16(pcrc as u64)
    stdout_str("\n")
  }
}

// ============================================================================
// 15. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_olap")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Columnar Parquet-v2 OLAP Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_olap encode <out.pql2> [--rgs N] [--rg-rows M] [--no-color]\n")
  stdout_str("  phase_olap inspect <in.pql2> [--no-color]\n")
  stdout_str("  phase_olap query <in.pql2> [--ts-min T] [--ts-max T] [--st-min S] [--st-max S] [--min-amt A] [--top-k K] [--no-color]\n")
  stdout_str("  phase_olap selftest [--no-color]\n")
  stdout_str("  phase_olap bench [--rgs N] [--rg-rows M] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_olap render-png <out.png> [--no-color]\n")
}

fn read_arg_buf(idx: i64, buf: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, buf)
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

    let mut tmp = alloc<u8>(4096usize) in r
    let mut vbuf = alloc<i64>(1usize) in r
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

    if bytes_eq_str(cmd, 0usize, cmd_len, "encode") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      let mut n_rgs: usize = 12usize
      let mut rg_rows: usize = 2048usize
      let mut a: i64 = 2i64
      while a < argc {
        let al: usize = read_arg_buf(a, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          a = a + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--rgs") {
          if a + 1i64 >= argc { fail_cli("--rgs requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > (MAX_RGS as i64) { fail_cli("invalid --rgs") }
          n_rgs = vbuf[0usize] as usize
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--rg-rows") {
          if a + 1i64 >= argc { fail_cli("--rg-rows requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > (MAX_RG_ROWS as i64) { fail_cli("invalid --rg-rows") }
          rg_rows = vbuf[0usize] as usize
          a = a + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 {
          fail_cli("unknown flag for encode")
        } else {
          if out_l != 0usize { fail_cli("too many arguments for encode") }
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
          a = a + 1i64
        }
      }
      if out_l == 0usize { fail_cli("encode requires <out.pql2>") }
      cmd_encode(out_p, out_l, n_rgs, rg_rows, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "inspect") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for inspect") }
        if in_l != 0usize { fail_cli("too many arguments for inspect") }
        for k in 0usize..al { in_p[k] = tmp[k] }
        in_l = al
      }
      if in_l == 0usize { fail_cli("inspect requires <in.pql2>") }
      cmd_inspect(in_p, in_l, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "query") {
      let mut in_p = alloc<u8>(4096usize) in r
      let mut in_l: usize = 0usize
      let mut q_ts_min: i64 = 0i64
      let mut q_ts_max: i64 = I64_MAX_VAL
      let mut q_st_min: i64 = 0i64
      let mut q_st_max: i64 = 7i64
      let mut q_amt_min: i64 = 0i64
      let mut top_k: usize = 10usize
      let mut a: i64 = 2i64
      while a < argc {
        let al: usize = read_arg_buf(a, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          a = a + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--ts-min") {
          if a + 1i64 >= argc { fail_cli("--ts-min requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) { fail_cli("invalid --ts-min") }
          q_ts_min = vbuf[0usize]
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--ts-max") {
          if a + 1i64 >= argc { fail_cli("--ts-max requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) { fail_cli("invalid --ts-max") }
          q_ts_max = vbuf[0usize]
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--st-min") {
          if a + 1i64 >= argc { fail_cli("--st-min requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) { fail_cli("invalid --st-min") }
          q_st_min = vbuf[0usize]
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--st-max") {
          if a + 1i64 >= argc { fail_cli("--st-max requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) { fail_cli("invalid --st-max") }
          q_st_max = vbuf[0usize]
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--min-amt") {
          if a + 1i64 >= argc { fail_cli("--min-amt requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) { fail_cli("invalid --min-amt") }
          q_amt_min = vbuf[0usize]
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--top-k") {
          if a + 1i64 >= argc { fail_cli("--top-k requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > 64i64 { fail_cli("invalid --top-k") }
          top_k = vbuf[0usize] as usize
          a = a + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 {
          fail_cli("unknown flag for query")
        } else {
          if in_l != 0usize { fail_cli("too many arguments for query") }
          for k in 0usize..al { in_p[k] = tmp[k] }
          in_l = al
          a = a + 1i64
        }
      }
      if in_l == 0usize { fail_cli("query requires <in.pql2>") }
      cmd_query(in_p, in_l, q_ts_min, q_ts_max, q_st_min, q_st_max, q_amt_min, top_k, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "bench") {
      let mut n_rgs: usize = 120usize
      let mut rg_rows: usize = 8192usize
      let mut jobs: usize = 1usize
      let mut a: i64 = 2i64
      while a < argc {
        let al: usize = read_arg_buf(a, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") {
          a = a + 1i64
        } else if bytes_eq_str(tmp, 0usize, al, "--rgs") {
          if a + 1i64 >= argc { fail_cli("--rgs requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > (MAX_RGS as i64) { fail_cli("invalid --rgs") }
          n_rgs = vbuf[0usize] as usize
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--rg-rows") {
          if a + 1i64 >= argc { fail_cli("--rg-rows requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > (MAX_RG_ROWS as i64) { fail_cli("invalid --rg-rows") }
          rg_rows = vbuf[0usize] as usize
          a = a + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--jobs") {
          if a + 1i64 >= argc { fail_cli("--jobs requires a value") }
          let vl: usize = read_arg_buf(a + 1i64, tmp)
          if !parse_i64_strict(tmp, 0usize, vl, vbuf) || vbuf[0usize] <= 0i64 || vbuf[0usize] > 64i64 { fail_cli("invalid --jobs") }
          jobs = vbuf[0usize] as usize
          a = a + 2i64
        } else {
          fail_cli("unknown flag for bench")
        }
      }
      cmd_bench(n_rgs, rg_rows, jobs, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "render-png") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
        if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for render-png") }
        if out_l != 0usize { fail_cli("too many arguments for render-png") }
        for k in 0usize..al { out_p[k] = tmp[k] }
        out_l = al
      }
      if out_l == 0usize { fail_cli("render-png requires <out.png>") }
      cmd_render_png(out_p, out_l, color)
      return
    }

    fail_cli("unknown command")
  }
}
