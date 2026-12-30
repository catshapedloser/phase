// phase_arrow.ph - Pure-Phase Zero-Unsafe Apache Arrow IPC File & Stream Format
// Reader/Writer (FlatBuffers V5 Schema + DictionaryBatch + RecordBatch + Footer,
// 64-byte aligned buffers, validity bitmaps, Int64/Float64/Utf8/Bool/Dictionary)
// and Vectorized Filter, Hash-Join, and Group-By Aggregate Engine.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen, memcpy) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{
  open_ro,
  creat_file,
  lseek_fd,
  seek_end,
  read_fd_range,
  write_fd_range,
  close_fd
};

fn cstr_len(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 {
    n = n + 1usize
  }
  n
}

// ============================================================================
// 1. Constants, Error Codes, and Arrow FlatBuffers Schema Constants
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_TRUNCATED: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_FOOTER: i32 = -3i32
const ERR_FB_BOUNDS: i32 = -4i32
const ERR_FB_VTABLE: i32 = -5i32
const ERR_FB_OFFSET: i32 = -6i32
const ERR_BAD_VERSION: i32 = -7i32
const ERR_BAD_ENDIAN: i32 = -8i32
const ERR_BAD_CONTINUATION: i32 = -9i32
const ERR_BAD_META_LEN: i32 = -10i32
const ERR_UNSUPPORTED_COMP: i32 = -11i32
const ERR_BAD_BLOCK: i32 = -12i32
const ERR_BAD_NODE_COUNT: i32 = -13i32
const ERR_BAD_BUF_COUNT: i32 = -14i32
const ERR_BUF_ALIGN: i32 = -15i32
const ERR_BUF_BOUNDS: i32 = -16i32
const ERR_BUF_OVERFLOW: i32 = -17i32
const ERR_BAD_NULL_COUNT: i32 = -18i32
const ERR_NULL_NON_NULLABLE: i32 = -19i32
const ERR_BAD_UTF8_OFFSET: i32 = -20i32
const ERR_MISSING_DICT: i32 = -21i32
const ERR_BAD_DICT_INDEX: i32 = -22i32
const ERR_TRAILING_GARBAGE: i32 = -23i32
const ERR_UNSUPPORTED_TYPE: i32 = -24i32
const ERR_SCHEMA_MISMATCH: i32 = -25i32
const ERR_CAPACITY: i32 = -26i32
const ERR_BAD_HEADER: i32 = -27i32

// Arrow FlatBuffers MetadataVersion & MessageHeader & Type union tags
const ARROW_META_V4: i32 = 3i32
const ARROW_META_V5: i32 = 4i32

const MSG_NONE: u8 = 0u8
const MSG_SCHEMA: u8 = 1u8
const MSG_DICT_BATCH: u8 = 2u8
const MSG_RECORD_BATCH: u8 = 3u8

const FB_TYPE_INT: u8 = 2u8
const FB_TYPE_FLOAT: u8 = 3u8
const FB_TYPE_UTF8: u8 = 5u8
const FB_TYPE_BOOL: u8 = 6u8
const FB_PREC_DOUBLE: i32 = 2i32

// Internal logical column kinds
const COL_INT64: u8 = 1u8
const COL_FLOAT64: u8 = 2u8
const COL_UTF8: u8 = 3u8
const COL_BOOL: u8 = 4u8
const COL_DICT_UTF8: u8 = 5u8

// Format hints
const FMT_AUTO: i32 = 0i32
const FMT_FILE: i32 = 1i32
const FMT_STREAM: i32 = 2i32

// Fixed upper bounds (generous, fail-closed ERR_CAPACITY if exceeded)
const MAX_COLS: usize = 32usize
const MAX_DICTS: usize = 32usize
const MAX_BATCHES: usize = 2048usize
const MAX_NAME_POOL: usize = 8192usize
const ORDERS_RB_META_SZ: usize = 512usize

// Flat per-column batch descriptor stride (8 usize fields per (batch, col))
// [0]=null_count, [1]=b0_off (val), [2]=b0_len, [3]=b1_off, [4]=b1_len,
// [5]=b2_off, [6]=b2_len, [7]=flags (bit0 = all buffers 64-byte aligned)
const BCD_STRIDE: usize = 8usize

// Flat per-dictionary descriptor stride (8 usize fields per dict slot)
// [0]=used, [1]=dict_id, [2]=dict_len, [3]=val_off, [4]=val_len,
// [5]=off_off, [6]=off_len, [7]=data_off
// plus separate dict_data_len array
const DICT_STRIDE: usize = 8usize

// Summary meta indices for parsed Arrow IPC (16 u64 slots)
const PM_FMT: usize = 0usize
const PM_VERSION: usize = 1usize
const PM_NCOLS: usize = 2usize
const PM_NDICTS: usize = 3usize
const PM_NBATCHES: usize = 4usize
const PM_TOTAL_ROWS: usize = 5usize
const PM_ALIGN64: usize = 6usize
const PM_DIGEST: usize = 7usize
const PM_LEN: usize = 16usize

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_FOOTER { return "ERR_BAD_FOOTER" }
  if rc == ERR_FB_BOUNDS { return "ERR_FB_BOUNDS" }
  if rc == ERR_FB_VTABLE { return "ERR_FB_VTABLE" }
  if rc == ERR_FB_OFFSET { return "ERR_FB_OFFSET" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_ENDIAN { return "ERR_BAD_ENDIAN" }
  if rc == ERR_BAD_CONTINUATION { return "ERR_BAD_CONTINUATION" }
  if rc == ERR_BAD_META_LEN { return "ERR_BAD_META_LEN" }
  if rc == ERR_UNSUPPORTED_COMP { return "ERR_UNSUPPORTED_COMP" }
  if rc == ERR_BAD_BLOCK { return "ERR_BAD_BLOCK" }
  if rc == ERR_BAD_NODE_COUNT { return "ERR_BAD_NODE_COUNT" }
  if rc == ERR_BAD_BUF_COUNT { return "ERR_BAD_BUF_COUNT" }
  if rc == ERR_BUF_ALIGN { return "ERR_BUF_ALIGN" }
  if rc == ERR_BUF_BOUNDS { return "ERR_BUF_BOUNDS" }
  if rc == ERR_BUF_OVERFLOW { return "ERR_BUF_OVERFLOW" }
  if rc == ERR_BAD_NULL_COUNT { return "ERR_BAD_NULL_COUNT" }
  if rc == ERR_NULL_NON_NULLABLE { return "ERR_NULL_NON_NULLABLE" }
  if rc == ERR_BAD_UTF8_OFFSET { return "ERR_BAD_UTF8_OFFSET" }
  if rc == ERR_MISSING_DICT { return "ERR_MISSING_DICT" }
  if rc == ERR_BAD_DICT_INDEX { return "ERR_BAD_DICT_INDEX" }
  if rc == ERR_TRAILING_GARBAGE { return "ERR_TRAILING_GARBAGE" }
  if rc == ERR_UNSUPPORTED_TYPE { return "ERR_UNSUPPORTED_TYPE" }
  if rc == ERR_SCHEMA_MISMATCH { return "ERR_SCHEMA_MISMATCH" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_HEADER { return "ERR_BAD_HEADER" }
  "ERR_UNKNOWN"
}

fn col_type_name(ct: u8) -> str {
  if ct == COL_INT64 { return "Int64" }
  if ct == COL_FLOAT64 { return "Float64" }
  if ct == COL_UTF8 { return "Utf8" }
  if ct == COL_BOOL { return "Bool" }
  if ct == COL_DICT_UTF8 { return "Dict<Int32,Utf8>" }
  "Unknown"
}

// ============================================================================
// 2. Pure Low-Level Byte, Bit, Hash, and Formatting Helpers (par-for safe)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  let s = &buf[off..(off + 2usize)]
  (s[0usize] as u32) | ((s[1usize] as u32) << 8u32)
}

fn read_i16_le(buf: &[u8], off: usize) -> i32 {
  let u: u32 = read_u16_le(buf, off)
  if u >= 32768u32 { return (u as i32) - 65536i32 }
  u as i32
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  let s = &buf[off..(off + 4usize)]
  let b3: u32 = (s[3usize] as u32) << 24u32
  let b2: u32 = (s[2usize] as u32) << 16u32
  let b1: u32 = (s[1usize] as u32) << 8u32
  let b0: u32 = s[0usize] as u32
  b0 | b1 | b2 | b3
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
  read_u32_le(buf, off) as i32
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let s = &buf[off..(off + 8usize)]
  let b7: u64 = (s[7usize] as u64) << 56u64
  let b6: u64 = (s[6usize] as u64) << 48u64
  let b5: u64 = (s[5usize] as u64) << 40u64
  let b4: u64 = (s[4usize] as u64) << 32u64
  let b3: u64 = (s[3usize] as u64) << 24u64
  let b2: u64 = (s[2usize] as u64) << 16u64
  let b1: u64 = (s[1usize] as u64) << 8u64
  let b0: u64 = s[0usize] as u64
  b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
  read_u64_le(buf, off) as i64
}

fn read_f64_le(buf: &[u8], off: usize) -> f64 {
  bitcast_u64_f64(read_u64_le(buf, off))
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u32) -> () {
  let mut s = &mut buf[off..(off + 2usize)]
  s[0usize] = (v & 255u32) as u8
  s[1usize] = ((v >> 8u32) & 255u32) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  let mut s = &mut buf[off..(off + 4usize)]
  s[0usize] = (v & 255u32) as u8
  s[1usize] = ((v >> 8u32) & 255u32) as u8
  s[2usize] = ((v >> 16u32) & 255u32) as u8
  s[3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_i32_le(buf: &mut [u8], off: usize, v: i32) -> () {
  write_u32_le(buf, off, v as u32)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  let mut s = &mut buf[off..(off + 8usize)]
  s[0usize] = (v & 255u64) as u8
  s[1usize] = ((v >> 8u64) & 255u64) as u8
  s[2usize] = ((v >> 16u64) & 255u64) as u8
  s[3usize] = ((v >> 24u64) & 255u64) as u8
  s[4usize] = ((v >> 32u64) & 255u64) as u8
  s[5usize] = ((v >> 40u64) & 255u64) as u8
  s[6usize] = ((v >> 48u64) & 255u64) as u8
  s[7usize] = ((v >> 56u64) & 255u64) as u8
}

fn write_i64_le(buf: &mut [u8], off: usize, v: i64) -> () {
  write_u64_le(buf, off, v as u64)
}

fn write_f64_le(buf: &mut [u8], off: usize, v: f64) -> () {
  write_u64_le(buf, off, bitcast_f64_u64(v))
}

fn align_up(v: usize, a: usize) -> usize {
  let rem: usize = v & (a - 1usize)
  if rem == 0usize { return v }
  v + (a - rem)
}

fn copy_pure(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= n {
    let w: u64 = read_u64_le(src, soff + i)
    write_u64_le(dst, doff + i, w)
    i = i + 8usize
  }
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn zero_pure(dst: &mut [u8], off: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= n {
    write_u64_le(dst, off + i, 0u64)
    i = i + 8usize
  }
  while i < n {
    dst[off + i] = 0u8
    i = i + 1usize
  }
}

fn popcount_u64(x_in: u64) -> usize {
  let mut x: u64 = x_in
  x = x - ((x >> 1u64) & 6148914691236517205u64)
  x = (x & 3689348814741910323u64) + ((x >> 2u64) & 3689348814741910323u64)
  x = (x + (x >> 4u64)) & 1085102592571150095u64
  (wrapping_mul(x, 72340172838076673u64) >> 56u64) as usize
}

fn count_valid_bits(buf: &[u8], off: usize, n_rows: usize) -> usize {
  let full_words: usize = n_rows / 64usize
  let mut total: usize = 0usize
  if full_words > 0usize {
    let bm = &buf[off..(off + (full_words << 3usize))]
    let mut w: usize = 0usize
    while w < full_words {
      total = total + popcount_u64(read_u64_le(bm, w << 3usize))
      w = w + 1usize
    }
  }
  let rem_bits: usize = n_rows & 63usize
  if rem_bits > 0usize {
    let rem_bytes: usize = (rem_bits + 7usize) >> 3usize
    let base: usize = off + (full_words << 3usize)
    let mut tail: u64 = 0u64
    let mut b: usize = 0usize
    while b < rem_bytes {
      tail = tail | ((buf[base + b] as u64) << ((b << 3usize) as u64))
      b = b + 1usize
    }
    let mask: u64 = (1u64 << (rem_bits as u64)) - 1u64
    total = total + popcount_u64(tail & mask)
  }
  total
}

fn ctz_u64_tbl(x_in: u64, _lut: &[u8]) -> usize {
  if x_in == 0u64 { return 64usize }
  let mut x: u64 = x_in
  let mut n: usize = 0usize
  if (x & 0xFFFFFFFFu64) == 0u64 { n = n + 32usize; x = x >> 32u64 }
  if (x & 0xFFFFu64) == 0u64 { n = n + 16usize; x = x >> 16u64 }
  if (x & 0xFFu64) == 0u64 { n = n + 8usize; x = x >> 8u64 }
  if (x & 0xFu64) == 0u64 { n = n + 4usize; x = x >> 4u64 }
  if (x & 0x3u64) == 0u64 { n = n + 2usize; x = x >> 2u64 }
  if (x & 0x1u64) == 0u64 { n = n + 1usize }
  n
}

fn init_ctz_lut(lut: &mut [u8]) -> () {
  // De Bruijn 0x03f79d71b4cb0a89 = 285870213051353865u64
  for i in 0usize..64usize {
    let idx: usize = (wrapping_mul(1u64 << (i as u64), 285870213051353865u64) >> 58u64) as usize
    lut[idx] = i as u8
  }
}

fn read_bitmap_word64(buf: &[u8], off: usize, word_idx: usize, n_rows: usize) -> u64 {
  let bit_start: usize = word_idx << 6usize
  if bit_start + 64usize <= n_rows {
    return read_u64_le(buf, off + (word_idx << 3usize))
  }
  let rem_bits: usize = n_rows - bit_start
  let rem_bytes: usize = (rem_bits + 7usize) >> 3usize
  let base: usize = off + (word_idx << 3usize)
  let mut w: u64 = 0u64
  let mut b: usize = 0usize
  while b < rem_bytes {
    w = w | ((buf[base + b] as u64) << ((b << 3usize) as u64))
    b = b + 1usize
  }
  let mask: u64 = (1u64 << (rem_bits as u64)) - 1u64
  w & mask
}

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = wrapping_add(x_in, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  wrapping_mul(h ^ v, FNV_PRIME)
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize, seed: u64) -> u64 {
  let mut h: u64 = seed
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn row_mix32(r: u64, seed: u64) -> u32 {
  let a: u32 = wrapping_mul(r as u32, 2654435761u32)
  let b: u32 = wrapping_mul(seed as u32, 2246822519u32)
  let mut x: u32 = a ^ b
  x = wrapping_mul(x ^ (x >> 15u32), 2246822519u32)
  x ^ (x >> 13u32)
}

fn lcg32(x: u32) -> u32 {
  wrapping_add(wrapping_mul(x, 1664525u32), 1013904223u32)
}

// ============================================================================
// 3. Stdout/Stderr, ANSI Color, and File I/O Helpers
// ============================================================================

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < buf.len() { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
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
  }
}

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    if v > 1000000000000u64 { return -1i64 }
    v = v * 10u64 + ((b - 48u8) as u64)
  }
  v as i64
}

fn file_size_of(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let chunk: usize = if (need - got) > 67108864usize { 67108864usize } else { need - got }
    let n: i64 = read_fd_range(fd, &mut out[got..(got + chunk)], chunk)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -2i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || len > data.len() { return -1i32 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i32 }
  let mut sent: usize = 0usize
  while sent < len {
    let chunk: usize = if (len - sent) > 67108864usize { 67108864usize } else { len - sent }
    let w: i64 = write_fd_range(fd, &data[sent..(sent + chunk)], chunk)
    if w <= 0i64 { let _c: i32 = close_fd(fd); return -2i32 }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  0i32
}

// ============================================================================
// 4. Strict Fail-Closed FlatBuffers Reader (Schema.fbs, Message.fbs, File.fbs)
// ============================================================================

// Reads root table offset relative to `base`. Returns -1 on error.
fn fb_root(buf: &[u8], base: usize, len: usize) -> i64 {
  if len < 8usize || base + len > buf.len() { return -1i64 }
  let ro: u32 = read_u32_le(buf, base)
  if ro < 4u32 || ((ro as usize) + 4usize) > len { return -1i64 }
  ro as i64
}

// Validates table at relative offset `tpos` inside [base, base+len).
// Writes out_vt[0]=vpos, out_vt[1]=vsize, out_vt[2]=tsize (all relative to base).
fn fb_table_vtable(buf: &[u8], base: usize, len: usize, tpos: usize, out_vt: &mut [usize]) -> i32 {
  if tpos + 4usize > len { return ERR_FB_BOUNDS }
  let soff: i32 = read_i32_le(buf, base + tpos)
  let vpos_i: i64 = (tpos as i64) - (soff as i64)
  if vpos_i < 0i64 || ((vpos_i as usize) + 4usize) > len { return ERR_FB_VTABLE }
  let vpos: usize = vpos_i as usize
  let vsize: usize = read_u16_le(buf, base + vpos) as usize
  let tsize: usize = read_u16_le(buf, base + vpos + 2usize) as usize
  if vsize < 4usize || (vsize & 1usize) != 0usize || (vpos + vsize) > len {
    return ERR_FB_VTABLE
  }
  if tsize < 4usize || (tpos + tsize) > len {
    return ERR_FB_VTABLE
  }
  out_vt[0usize] = vpos
  out_vt[1usize] = vsize
  out_vt[2usize] = tsize
  OK
}

// Looks up field `slot` (0-based) of size `elem_sz`.
// Returns: >=0 relative byte offset in [0, len), -1 if absent, -2 if corrupt/OOB.
fn fb_field_pos(
  buf: &[u8], base: usize, len: usize,
  tpos: usize, vpos: usize, vsize: usize, tsize: usize,
  slot: usize, elem_sz: usize
) -> i64 {
  let voff: usize = 4usize + (slot * 2usize)
  if voff + 2usize > vsize { return -1i64 }
  let foff: usize = read_u16_le(buf, base + vpos + voff) as usize
  if foff == 0usize { return -1i64 }
  if foff < 4usize || (foff + elem_sz) > tsize || (tpos + foff + elem_sz) > len {
    return -2i64
  }
  (tpos + foff) as i64
}

// Follows a uoffset_t at relative `fpos`. Returns relative target offset >=0 or -1 on error.
fn fb_follow_uoff(buf: &[u8], base: usize, len: usize, fpos: usize, min_target_sz: usize) -> i64 {
  if fpos + 4usize > len { return -1i64 }
  let uo: u32 = read_u32_le(buf, base + fpos)
  if uo < 4u32 { return -1i64 }
  let target: usize = fpos + (uo as usize)
  if target < fpos || target + min_target_sz > len { return -1i64 }
  target as i64
}

// Reads a FlatBuffers string at relative `spos` (pointing to u32 len + bytes).
// Writes out_str[0]=abs_off (base+spos+4), out_str[1]=slen.
fn fb_read_string(buf: &[u8], base: usize, len: usize, spos: usize, out_str: &mut [usize]) -> i32 {
  if spos + 4usize > len { return ERR_FB_BOUNDS }
  let slen: usize = read_u32_le(buf, base + spos) as usize
  if slen > len || (spos + 4usize + slen) > len { return ERR_FB_BOUNDS }
  out_str[0usize] = base + spos + 4usize
  out_str[1usize] = slen
  OK
}

// Reads a FlatBuffers vector header at relative `vpos`.
// Writes out_vec[0]=count, out_vec[1]=data_rel_pos (vpos+4).
fn fb_read_vec(buf: &[u8], base: usize, len: usize, vpos: usize, elem_sz: usize, out_vec: &mut [usize]) -> i32 {
  if vpos + 4usize > len { return ERR_FB_BOUNDS }
  let cnt: usize = read_u32_le(buf, base + vpos) as usize
  if elem_sz > 0usize && cnt > (len / elem_sz) { return ERR_FB_BOUNDS }
  let bytes_need: usize = cnt * elem_sz
  if (vpos + 4usize + bytes_need) > len { return ERR_FB_BOUNDS }
  out_vec[0usize] = cnt
  out_vec[1usize] = vpos + 4usize
  OK
}

// ============================================================================
// 5. Forward FlatBuffers Builder (100% Spec-Compliant Arrow V5 Metadata)
// ============================================================================

fn fb_pad(dst: &mut [u8], base: usize, pos: usize, align: usize) -> usize {
  let target: usize = align_up(pos, align)
  let mut p: usize = pos
  while p < target {
    dst[base + p] = 0u8
    p = p + 1usize
  }
  target
}

// Writes a FlatBuffers string (4-byte aligned) and returns its relative offset.
fn fb_write_string(dst: &mut [u8], base: usize, pos_in: usize, s: &[u8], soff: usize, slen: usize, out_pos: &mut [usize]) -> usize {
  let start: usize = fb_pad(dst, base, pos_in, 4usize)
  write_u32_le(dst, base + start, slen as u32)
  copy_pure(dst, base + start + 4usize, s, soff, slen)
  dst[base + start + 4usize + slen] = 0u8
  out_pos[0usize] = start + 4usize + slen + 1usize
  start
}

// Writes an empty table (e.g. Utf8{}, Bool{}): vtable=[4,4], table=[soffset=4].
fn fb_write_empty_table(dst: &mut [u8], base: usize, pos_in: usize, out_pos: &mut [usize]) -> usize {
  let vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  write_u16_le(dst, base + vpos, 4u32)
  write_u16_le(dst, base + vpos + 2usize, 4u32)
  let tpos: usize = vpos + 4usize
  write_i32_le(dst, base + tpos, 4i32)
  out_pos[0usize] = tpos + 4usize
  tpos
}

// Writes table Int { bitWidth: i32 (slot 0), is_signed: bool (slot 1) }
fn fb_write_int_table(dst: &mut [u8], base: usize, pos_in: usize, bit_width: i32, is_signed: u8, out_pos: &mut [usize]) -> usize
  requires out_pos.len() >= 1usize
{
  let vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  // vtable: size=8, tsize=12, slot0=4, slot1=8
  write_u16_le(dst, base + vpos, 8u32)
  write_u16_le(dst, base + vpos + 2usize, 12u32)
  write_u16_le(dst, base + vpos + 4usize, 4u32)
  write_u16_le(dst, base + vpos + 6usize, 8u32)
  let tpos: usize = vpos + 8usize
  write_i32_le(dst, base + tpos, 8i32)
  write_i32_le(dst, base + tpos + 4usize, bit_width)
  dst[base + tpos + 8usize] = is_signed
  dst[base + tpos + 9usize] = 0u8
  dst[base + tpos + 10usize] = 0u8
  dst[base + tpos + 11usize] = 0u8
  out_pos[0usize] = tpos + 12usize
  tpos
}

// Writes table FloatingPoint { precision: i16 (slot 0) }
fn fb_write_float_table(dst: &mut [u8], base: usize, pos_in: usize, prec: i32, out_pos: &mut [usize]) -> usize {
  let vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  // vtable: size=6 (+2 pad -> tpos at vpos+8), tsize=8, slot0=4
  write_u16_le(dst, base + vpos, 6u32)
  write_u16_le(dst, base + vpos + 2usize, 8u32)
  write_u16_le(dst, base + vpos + 4usize, 4u32)
  write_u16_le(dst, base + vpos + 6usize, 0u32)
  let tpos: usize = vpos + 8usize
  write_i32_le(dst, base + tpos, 8i32)
  write_u16_le(dst, base + tpos + 4usize, prec as u32)
  write_u16_le(dst, base + tpos + 6usize, 0u32)
  out_pos[0usize] = tpos + 8usize
  tpos
}

// Writes table DictionaryEncoding { [0] id: i64, [1] indexType: Int(32,true), [2] isOrdered: u8, [3] kind: i16 }
fn fb_write_dict_enc(dst: &mut [u8], base: usize, pos_in: usize, dict_id: i64, out_pos: &mut [usize]) -> usize
  requires out_pos.len() >= 1usize
{
  // Align so tpos is 8-byte aligned: vtable size=12 -> place vpos at 8k+4 so tpos=vpos+12 is 8-byte aligned
  let mut vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  if (vpos & 7usize) == 0usize {
    write_u32_le(dst, base + vpos, 0u32)
    vpos = vpos + 4usize
  }
  // vtable: size=12, tsize=24, slot0(id)=8, slot1(indexType)=4, slot2(isOrdered)=16, slot3(kind)=18
  write_u16_le(dst, base + vpos, 12u32)
  write_u16_le(dst, base + vpos + 2usize, 24u32)
  write_u16_le(dst, base + vpos + 4usize, 8u32)
  write_u16_le(dst, base + vpos + 6usize, 4u32)
  write_u16_le(dst, base + vpos + 8usize, 16u32)
  write_u16_le(dst, base + vpos + 10usize, 18u32)
  let tpos: usize = vpos + 12usize
  write_i32_le(dst, base + tpos, 12i32)
  // tpos+4: indexType uoffset (backpatched)
  write_u32_le(dst, base + tpos + 4usize, 0u32)
  write_i64_le(dst, base + tpos + 8usize, dict_id)
  dst[base + tpos + 16usize] = 0u8
  dst[base + tpos + 17usize] = 0u8
  write_u16_le(dst, base + tpos + 18usize, 0u32)
  write_u32_le(dst, base + tpos + 20usize, 0u32)
  let cur: usize = tpos + 24usize
  let int_tpos: usize = fb_write_int_table(dst, base, cur, 32i32, 1u8, out_pos)
  write_u32_le(dst, base + tpos + 4usize, (int_tpos - (tpos + 4usize)) as u32)
  tpos
}

// Writes table Field { [0] name, [1] nullable, [2] type_type, [3] type, [4] dictionary, [5] children }
fn fb_write_field(
  dst: &mut [u8], base: usize, pos_in: usize,
  name_pool: &[u8], name_off: usize, name_len: usize,
  col_type: u8, nullable: u8, dict_id: i64,
  out_pos: &mut [usize]
) -> usize
  requires out_pos.len() >= 1usize
{
  let vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  // vtable: 6 slots -> size = 4 + 12 = 16, tsize = 24
  // tpos+0: soffset (16)
  // tpos+4: name uoff (slot 0)
  // tpos+8: type uoff (slot 3)
  // tpos+12: dict uoff (slot 4, 0 if not dict)
  // tpos+16: children uoff (slot 5)
  // tpos+20: nullable u8 (slot 1)
  // tpos+21: type_type u8 (slot 2)
  write_u16_le(dst, base + vpos, 16u32)
  write_u16_le(dst, base + vpos + 2usize, 24u32)
  write_u16_le(dst, base + vpos + 4usize, 4u32)
  write_u16_le(dst, base + vpos + 6usize, 20u32)
  write_u16_le(dst, base + vpos + 8usize, 21u32)
  write_u16_le(dst, base + vpos + 10usize, 8u32)
  write_u16_le(dst, base + vpos + 12usize, if col_type == COL_DICT_UTF8 { 12u32 } else { 0u32 })
  write_u16_le(dst, base + vpos + 14usize, 16u32)
  let tpos: usize = vpos + 16usize
  write_i32_le(dst, base + tpos, 16i32)
  write_u32_le(dst, base + tpos + 4usize, 0u32)
  write_u32_le(dst, base + tpos + 8usize, 0u32)
  write_u32_le(dst, base + tpos + 12usize, 0u32)
  write_u32_le(dst, base + tpos + 16usize, 0u32)
  dst[base + tpos + 20usize] = nullable
  let fb_tt: u8 = if col_type == COL_INT64 { FB_TYPE_INT }
    else if col_type == COL_FLOAT64 { FB_TYPE_FLOAT }
    else if col_type == COL_BOOL { FB_TYPE_BOOL }
    else { FB_TYPE_UTF8 }
  dst[base + tpos + 21usize] = fb_tt
  dst[base + tpos + 22usize] = 0u8
  dst[base + tpos + 23usize] = 0u8
  let mut cur: usize = tpos + 24usize

  // Write name string
  let name_pos: usize = fb_write_string(dst, base, cur, name_pool, name_off, name_len, out_pos)
  cur = out_pos[0usize]
  write_u32_le(dst, base + tpos + 4usize, (name_pos - (tpos + 4usize)) as u32)

  // Write Type table
  let type_pos: usize = if col_type == COL_INT64 {
    fb_write_int_table(dst, base, cur, 64i32, 1u8, out_pos)
  } else if col_type == COL_FLOAT64 {
    fb_write_float_table(dst, base, cur, FB_PREC_DOUBLE, out_pos)
  } else {
    fb_write_empty_table(dst, base, cur, out_pos)
  }
  cur = out_pos[0usize]
  write_u32_le(dst, base + tpos + 8usize, (type_pos - (tpos + 8usize)) as u32)

  // Write DictionaryEncoding if COL_DICT_UTF8
  if col_type == COL_DICT_UTF8 {
    let dict_pos: usize = fb_write_dict_enc(dst, base, cur, dict_id, out_pos)
    cur = out_pos[0usize]
    write_u32_le(dst, base + tpos + 12usize, (dict_pos - (tpos + 12usize)) as u32)
  }

  // Write empty children vector [Field]
  let ch_pos: usize = fb_pad(dst, base, cur, 4usize)
  write_u32_le(dst, base + ch_pos, 0u32)
  cur = ch_pos + 4usize
  write_u32_le(dst, base + tpos + 16usize, (ch_pos - (tpos + 16usize)) as u32)

  out_pos[0usize] = cur
  tpos
}

// Writes table Schema { [0] endianness: i16 = Little(0), [1] fields: [Field] }
fn fb_write_schema_table(
  dst: &mut [u8], base: usize, pos_in: usize,
  n_cols: usize,
  col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  name_pool: &[u8], name_off: &[usize], name_len: &[usize],
  out_pos: &mut [usize]
) -> usize
  requires name_off.len() >= n_cols && name_len.len() >= n_cols && col_type.len() >= n_cols && col_null.len() >= n_cols && col_dict_id.len() >= n_cols && out_pos.len() >= 1usize
{
  let vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  // vtable: 2 slots -> size=8, tsize=12, slot0(endianness)=8, slot1(fields)=4
  write_u16_le(dst, base + vpos, 8u32)
  write_u16_le(dst, base + vpos + 2usize, 12u32)
  write_u16_le(dst, base + vpos + 4usize, 8u32)
  write_u16_le(dst, base + vpos + 6usize, 4u32)
  let tpos: usize = vpos + 8usize
  write_i32_le(dst, base + tpos, 8i32)
  write_u32_le(dst, base + tpos + 4usize, 0u32)
  write_u16_le(dst, base + tpos + 8usize, 0u32)
  write_u16_le(dst, base + tpos + 10usize, 0u32)

  let vec_pos: usize = tpos + 12usize
  write_u32_le(dst, base + tpos + 4usize, (vec_pos - (tpos + 4usize)) as u32)
  write_u32_le(dst, base + vec_pos, n_cols as u32)
  let elem_base: usize = vec_pos + 4usize
  let mut cur: usize = elem_base + (n_cols * 4usize)
  for i in 0usize..n_cols {
    write_u32_le(dst, base + elem_base + (i * 4usize), 0u32)
  }
  for i in 0usize..n_cols {
    let f_tpos: usize = fb_write_field(
      dst, base, cur,
      name_pool, name_off[i], name_len[i],
      col_type[i], col_null[i], col_dict_id[i],
      out_pos
    )
    cur = out_pos[0usize]
    let epos: usize = elem_base + (i * 4usize)
    write_u32_le(dst, base + epos, (f_tpos - epos) as u32)
  }
  out_pos[0usize] = cur
  tpos
}

// Writes table RecordBatch { [0] length: i64, [1] nodes: [FieldNode], [2] buffers: [Buffer] }
fn fb_write_record_batch_table(
  dst: &mut [u8], base: usize, pos_in: usize,
  n_rows: i64,
  n_nodes: usize, node_len: &[i64], node_nulls: &[i64],
  n_bufs: usize, buf_off: &[i64], buf_len: &[i64],
  out_pos: &mut [usize]
) -> usize {
  // vtable size=10 (+2 pad -> 12 bytes). Make tpos 8-byte aligned -> vpos at 8k+4.
  let mut vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  if (vpos & 7usize) == 0usize {
    write_u32_le(dst, base + vpos, 0u32)
    vpos = vpos + 4usize
  }
  // vtable: size=10, tsize=24, slot0(length)=8, slot1(nodes)=16, slot2(buffers)=20
  write_u16_le(dst, base + vpos, 10u32)
  write_u16_le(dst, base + vpos + 2usize, 24u32)
  write_u16_le(dst, base + vpos + 4usize, 8u32)
  write_u16_le(dst, base + vpos + 6usize, 16u32)
  write_u16_le(dst, base + vpos + 8usize, 20u32)
  write_u16_le(dst, base + vpos + 10usize, 0u32)
  let tpos: usize = vpos + 12usize
  write_i32_le(dst, base + tpos, 12i32)
  write_u32_le(dst, base + tpos + 4usize, 0u32)
  write_i64_le(dst, base + tpos + 8usize, n_rows)
  write_u32_le(dst, base + tpos + 16usize, 0u32)
  write_u32_le(dst, base + tpos + 20usize, 0u32)
  let mut cur: usize = tpos + 24usize

  // Write nodes vector [FieldNode] (each 16B, elements 8B-aligned => count at 8k+4)
  if (cur & 7usize) == 0usize {
    write_u32_le(dst, base + cur, 0u32)
    cur = cur + 4usize
  }
  let nodes_pos: usize = cur
  write_u32_le(dst, base + tpos + 16usize, (nodes_pos - (tpos + 16usize)) as u32)
  write_u32_le(dst, base + nodes_pos, n_nodes as u32)
  cur = nodes_pos + 4usize
  for i in 0usize..n_nodes {
    write_i64_le(dst, base + cur, node_len[i])
    write_i64_le(dst, base + cur + 8usize, node_nulls[i])
    cur = cur + 16usize
  }

  // Write buffers vector [Buffer] (each 16B, elements 8B-aligned => count at 8k+4)
  if (cur & 7usize) == 0usize {
    write_u32_le(dst, base + cur, 0u32)
    cur = cur + 4usize
  }
  let bufs_pos: usize = cur
  write_u32_le(dst, base + tpos + 20usize, (bufs_pos - (tpos + 20usize)) as u32)
  write_u32_le(dst, base + bufs_pos, n_bufs as u32)
  cur = bufs_pos + 4usize
  for i in 0usize..n_bufs {
    write_i64_le(dst, base + cur, buf_off[i])
    write_i64_le(dst, base + cur + 8usize, buf_len[i])
    cur = cur + 16usize
  }

  out_pos[0usize] = cur
  tpos
}

// Writes table DictionaryBatch { [0] id: i64, [1] data: RecordBatch, [2] isDelta: bool=0 }
fn fb_write_dict_batch_table(
  dst: &mut [u8], base: usize, pos_in: usize,
  dict_id: i64, n_rows: i64,
  node_len: &[i64], node_nulls: &[i64],
  n_bufs: usize, buf_off: &[i64], buf_len: &[i64],
  out_pos: &mut [usize]
) -> usize {
  let mut vpos: usize = fb_pad(dst, base, pos_in, 4usize)
  if (vpos & 7usize) == 0usize {
    write_u32_le(dst, base + vpos, 0u32)
    vpos = vpos + 4usize
  }
  // vtable: size=10, tsize=24, slot0(id)=8, slot1(data)=16, slot2(isDelta)=20
  write_u16_le(dst, base + vpos, 10u32)
  write_u16_le(dst, base + vpos + 2usize, 24u32)
  write_u16_le(dst, base + vpos + 4usize, 8u32)
  write_u16_le(dst, base + vpos + 6usize, 16u32)
  write_u16_le(dst, base + vpos + 8usize, 20u32)
  write_u16_le(dst, base + vpos + 10usize, 0u32)
  let tpos: usize = vpos + 12usize
  write_i32_le(dst, base + tpos, 12i32)
  write_u32_le(dst, base + tpos + 4usize, 0u32)
  write_i64_le(dst, base + tpos + 8usize, dict_id)
  write_u32_le(dst, base + tpos + 16usize, 0u32)
  dst[base + tpos + 20usize] = 0u8
  dst[base + tpos + 21usize] = 0u8
  dst[base + tpos + 22usize] = 0u8
  dst[base + tpos + 23usize] = 0u8

  let rb_tpos: usize = fb_write_record_batch_table(
    dst, base, tpos + 24usize,
    n_rows, 1usize, node_len, node_nulls, n_bufs, buf_off, buf_len, out_pos
  )
  write_u32_le(dst, base + tpos + 16usize, (rb_tpos - (tpos + 16usize)) as u32)
  tpos
}

// Writes an encapsulated Message header:
//   0xFFFFFFFF + i32 metadata_size + Message FlatBuffer (padded so msg_start+8+meta_size is 64B aligned if pad64 else 8B aligned).
// Returns total bytes written (8 + metadata_size).
fn fb_init_msg_hdr(dst: &mut [u8], msg_start: usize, htype: u8, body_len: i64) -> usize {
  write_u32_le(dst, msg_start, 4294967295u32)
  let fb_base: usize = msg_start + 8usize
  write_u32_le(dst, fb_base, 16u32)
  write_u16_le(dst, fb_base + 4usize, 12u32)
  write_u16_le(dst, fb_base + 6usize, 24u32)
  write_u16_le(dst, fb_base + 8usize, 4u32)
  write_u16_le(dst, fb_base + 10usize, 6u32)
  write_u16_le(dst, fb_base + 12usize, 16u32)
  write_u16_le(dst, fb_base + 14usize, 8u32)
  let mt: usize = 16usize
  write_i32_le(dst, fb_base + mt, 12i32)
  write_u16_le(dst, fb_base + mt + 4usize, ARROW_META_V5 as u32)
  dst[fb_base + mt + 6usize] = htype
  dst[fb_base + mt + 7usize] = 0u8
  write_i64_le(dst, fb_base + mt + 8usize, body_len)
  write_u32_le(dst, fb_base + mt + 16usize, 0u32)
  write_u32_le(dst, fb_base + mt + 20usize, 0u32)
  fb_base
}

fn fb_finish_msg(dst: &mut [u8], msg_start: usize, fb_base: usize, pad64: bool, tpos: usize, raw_len: usize) -> usize {
  write_u32_le(dst, fb_base + 32usize, (tpos - 32usize) as u32)
  let end_raw: usize = fb_base + raw_len
  let end_aligned: usize = if pad64 { align_up(end_raw, 64usize) } else { align_up(end_raw, 8usize) }
  let pad_n: usize = end_aligned - end_raw
  if pad_n > 0usize { zero_pure(dst, end_raw, pad_n) }
  let meta_sz: usize = end_aligned - fb_base
  write_i32_le(dst, msg_start + 4usize, meta_sz as i32)
  8usize + meta_sz
}

fn write_encap_schema_msg(
  dst: &mut [u8], msg_start: usize, pad64: bool,
  n_cols: usize,
  col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  name_pool: &[u8], name_off: &[usize], name_len: &[usize]
) -> usize
  requires name_off.len() >= n_cols && name_len.len() >= n_cols && col_type.len() >= n_cols && col_null.len() >= n_cols && col_dict_id.len() >= n_cols
{
  let fb_base: usize = fb_init_msg_hdr(dst, msg_start, MSG_SCHEMA, 0i64)
  region r {
    let mut cur_arr = alloc<usize>(1usize) in r
    let sch_tpos: usize = fb_write_schema_table(
      dst, fb_base, 40usize,
      n_cols, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
      cur_arr
    )
    fb_finish_msg(dst, msg_start, fb_base, pad64, sch_tpos, cur_arr[0usize])
  }
}

fn write_encap_rb_msg(
  dst: &mut [u8], msg_start: usize, pad64: bool,
  body_len: i64, n_rows: i64,
  n_nodes: usize, node_len: &[i64], node_nulls: &[i64],
  n_bufs: usize, buf_off: &[i64], buf_len: &[i64]
) -> usize {
  let fb_base: usize = fb_init_msg_hdr(dst, msg_start, MSG_RECORD_BATCH, body_len)
  region r {
    let mut cur_arr = alloc<usize>(1usize) in r
    let rb_tpos: usize = fb_write_record_batch_table(
      dst, fb_base, 40usize,
      n_rows, n_nodes, node_len, node_nulls, n_bufs, buf_off, buf_len,
      cur_arr
    )
    fb_finish_msg(dst, msg_start, fb_base, pad64, rb_tpos, cur_arr[0usize])
  }
}

fn write_encap_dict_msg(
  dst: &mut [u8], msg_start: usize, pad64: bool,
  dict_id: i64, body_len: i64, n_rows: i64,
  node_len: &[i64], node_nulls: &[i64],
  n_bufs: usize, buf_off: &[i64], buf_len: &[i64]
) -> usize {
  let fb_base: usize = fb_init_msg_hdr(dst, msg_start, MSG_DICT_BATCH, body_len)
  region r {
    let mut cur_arr = alloc<usize>(1usize) in r
    let db_tpos: usize = fb_write_dict_batch_table(
      dst, fb_base, 40usize,
      dict_id, n_rows, node_len, node_nulls, n_bufs, buf_off, buf_len,
      cur_arr
    )
    fb_finish_msg(dst, msg_start, fb_base, pad64, db_tpos, cur_arr[0usize])
  }
}

// Writes Footer FlatBuffer + i32 footer_size + trailing "ARROW1".
// Returns total bytes written from footer_start.
fn write_arrow_footer(
  dst: &mut [u8], footer_start: usize,
  n_cols: usize, col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  name_pool: &[u8], name_off: &[usize], name_len: &[usize],
  n_dicts: usize, d_blk_off: &[i64], d_blk_meta: &[i32], d_blk_body: &[i64],
  n_rbs: usize, r_blk_off: &[i64], r_blk_meta: &[i32], r_blk_body: &[i64]
) -> usize
  requires col_type.len() >= n_cols && col_null.len() >= n_cols && col_dict_id.len() >= n_cols && name_off.len() >= n_cols && name_len.len() >= n_cols && d_blk_off.len() >= n_dicts && d_blk_meta.len() >= n_dicts && d_blk_body.len() >= n_dicts && r_blk_off.len() >= n_rbs && r_blk_meta.len() >= n_rbs && r_blk_body.len() >= n_rbs
{
  let fb_base: usize = footer_start
  // root uoffset at 0 -> Footer table at 16 (vtable at 4..16, size 12)
  write_u32_le(dst, fb_base, 16u32)
  // Footer vtable: 4 slots -> size=12, tsize=24
  // slot0(version)=4, slot1(schema)=8, slot2(dictionaries)=12, slot3(recordBatches)=16
  write_u16_le(dst, fb_base + 4usize, 12u32)
  write_u16_le(dst, fb_base + 6usize, 24u32)
  write_u16_le(dst, fb_base + 8usize, 4u32)
  write_u16_le(dst, fb_base + 10usize, 8u32)
  write_u16_le(dst, fb_base + 12usize, 12u32)
  write_u16_le(dst, fb_base + 14usize, 16u32)
  let ft: usize = 16usize
  write_i32_le(dst, fb_base + ft, 12i32)
  write_u16_le(dst, fb_base + ft + 4usize, ARROW_META_V5 as u32)
  write_u16_le(dst, fb_base + ft + 6usize, 0u32)
  write_u32_le(dst, fb_base + ft + 8usize, 0u32)
  write_u32_le(dst, fb_base + ft + 12usize, 0u32)
  write_u32_le(dst, fb_base + ft + 16usize, 0u32)
  write_u32_le(dst, fb_base + ft + 20usize, 0u32)

  let mut cur: usize = 0usize
  region r {
    let mut cur_arr = alloc<usize>(1usize) in r
    let sch_tpos: usize = fb_write_schema_table(
      dst, fb_base, ft + 24usize,
      n_cols, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
      cur_arr
    )
    write_u32_le(dst, fb_base + ft + 8usize, (sch_tpos - (ft + 8usize)) as u32)
    cur = fb_pad(dst, fb_base, cur_arr[0usize], 4usize)
  }

  // dictionaries: [Block] (each 24B, 8B aligned => count at 8k+4)
  if (cur & 7usize) == 0usize {
    write_u32_le(dst, fb_base + cur, 0u32)
    cur = cur + 4usize
  }
  let dv_pos: usize = cur
  write_u32_le(dst, fb_base + ft + 12usize, (dv_pos - (ft + 12usize)) as u32)
  write_u32_le(dst, fb_base + dv_pos, n_dicts as u32)
  cur = dv_pos + 4usize
  for i in 0usize..n_dicts {
    write_i64_le(dst, fb_base + cur, d_blk_off[i])
    write_i32_le(dst, fb_base + cur + 8usize, d_blk_meta[i])
    write_u32_le(dst, fb_base + cur + 12usize, 0u32)
    write_i64_le(dst, fb_base + cur + 16usize, d_blk_body[i])
    cur = cur + 24usize
  }

  // recordBatches: [Block] (each 24B, 8B aligned => count at 8k+4)
  if (cur & 7usize) == 0usize {
    write_u32_le(dst, fb_base + cur, 0u32)
    cur = cur + 4usize
  }
  let rv_pos: usize = cur
  write_u32_le(dst, fb_base + ft + 16usize, (rv_pos - (ft + 16usize)) as u32)
  write_u32_le(dst, fb_base + rv_pos, n_rbs as u32)
  cur = rv_pos + 4usize
  for i in 0usize..n_rbs {
    write_i64_le(dst, fb_base + cur, r_blk_off[i])
    write_i32_le(dst, fb_base + cur + 8usize, r_blk_meta[i])
    write_u32_le(dst, fb_base + cur + 12usize, 0u32)
    write_i64_le(dst, fb_base + cur + 16usize, r_blk_body[i])
    cur = cur + 24usize
  }

  let foot_sz: usize = align_up(cur, 8usize)
  if foot_sz > cur { zero_pure(dst, fb_base + cur, foot_sz - cur) }
  write_i32_le(dst, fb_base + foot_sz, foot_sz as i32)
  // Trailing magic "ARROW1"
  dst[fb_base + foot_sz + 4usize] = 65u8
  dst[fb_base + foot_sz + 5usize] = 82u8
  dst[fb_base + foot_sz + 6usize] = 82u8
  dst[fb_base + foot_sz + 7usize] = 79u8
  dst[fb_base + foot_sz + 8usize] = 87u8
  dst[fb_base + foot_sz + 9usize] = 49u8
  foot_sz + 10usize
}

fn write_arrow_magic_hdr(dst: &mut [u8]) -> usize
  requires dst.len() >= 8usize
{
  dst[0usize] = 65u8
  dst[1usize] = 82u8
  dst[2usize] = 82u8
  dst[3usize] = 79u8
  dst[4usize] = 87u8
  dst[5usize] = 49u8
  dst[6usize] = 0u8
  dst[7usize] = 0u8
  8usize
}

fn write_arrow_eos(dst: &mut [u8], pos: usize) -> usize {
  write_u32_le(dst, pos, 4294967295u32)
  write_u32_le(dst, pos + 4usize, 0u32)
  8usize
}

// ============================================================================
// 6. Strict Arrow IPC Schema, DictionaryBatch, and RecordBatch Parser/Validator
// ============================================================================

fn parse_schema_table(
  buf: &[u8], base: usize, len: usize, sch_tpos: usize,
  out_ncols: &mut [usize],
  col_type: &mut [u8], col_null: &mut [u8], col_dict_id: &mut [i64],
  name_pool: &mut [u8], name_off: &mut [usize], name_len: &mut [usize]
) -> i32
  requires out_ncols.len() >= 1usize && col_type.len() >= 32usize && col_null.len() >= 32usize && col_dict_id.len() >= 32usize && name_off.len() >= 32usize && name_len.len() >= 32usize
{
  region sr {
    let mut vt = alloc<usize>(3usize) in sr
    let rc0: i32 = fb_table_vtable(buf, base, len, sch_tpos, vt)
    if rc0 != OK { return rc0 }

    let ep: i64 = fb_field_pos(buf, base, len, sch_tpos, vt[0usize], vt[1usize], vt[2usize], 0usize, 2usize)
    if ep == -2i64 { return ERR_FB_BOUNDS }
    if ep >= 0i64 {
      let endi: i32 = read_i16_le(buf, base + (ep as usize))
      if endi != 0i32 { return ERR_BAD_ENDIAN }
    }

    let fp: i64 = fb_field_pos(buf, base, len, sch_tpos, vt[0usize], vt[1usize], vt[2usize], 1usize, 4usize)
    if fp < 0i64 { return ERR_FB_BOUNDS }
    let fvec_pos: i64 = fb_follow_uoff(buf, base, len, fp as usize, 4usize)
    if fvec_pos < 0i64 { return ERR_FB_OFFSET }
    let mut vinfo = alloc<usize>(2usize) in sr
    let rc1: i32 = fb_read_vec(buf, base, len, fvec_pos as usize, 4usize, vinfo)
    if rc1 != OK { return rc1 }
    let ncols: usize = vinfo[0usize]
    let fdata: usize = vinfo[1usize]
    if ncols == 0usize || ncols > 32usize { return ERR_CAPACITY }

    let mut np_cur: usize = 0usize
    let mut fvt = alloc<usize>(3usize) in sr
    let mut tvt = alloc<usize>(3usize) in sr
    let mut dvt = alloc<usize>(3usize) in sr
    let mut ivt = alloc<usize>(3usize) in sr
    let mut sinfo = alloc<usize>(2usize) in sr

    for ci in 0usize..ncols {
      let epos: usize = fdata + (ci * 4usize)
      let ft_i: i64 = fb_follow_uoff(buf, base, len, epos, 4usize)
      if ft_i < 0i64 { return ERR_FB_OFFSET }
      let ft: usize = ft_i as usize
      let rcf: i32 = fb_table_vtable(buf, base, len, ft, fvt)
      if rcf != OK { return rcf }

      let np: i64 = fb_field_pos(buf, base, len, ft, fvt[0usize], fvt[1usize], fvt[2usize], 0usize, 4usize)
      if np == -2i64 { return ERR_FB_BOUNDS }
      if np >= 0i64 {
        let sp: i64 = fb_follow_uoff(buf, base, len, np as usize, 4usize)
        if sp < 0i64 { return ERR_FB_OFFSET }
        let rcs: i32 = fb_read_string(buf, base, len, sp as usize, sinfo)
        if rcs != OK { return rcs }
        if np_cur + sinfo[1usize] > MAX_NAME_POOL { return ERR_CAPACITY }
        copy_pure(name_pool, np_cur, buf, sinfo[0usize], sinfo[1usize])
        name_off[ci] = np_cur
        name_len[ci] = sinfo[1usize]
        np_cur = np_cur + sinfo[1usize]
      } else {
        name_off[ci] = np_cur
        name_len[ci] = 0usize
      }

      let nullp: i64 = fb_field_pos(buf, base, len, ft, fvt[0usize], fvt[1usize], fvt[2usize], 1usize, 1usize)
      if nullp == -2i64 { return ERR_FB_BOUNDS }
      col_null[ci] = if nullp >= 0i64 { buf[base + (nullp as usize)] } else { 0u8 }

      let ttp: i64 = fb_field_pos(buf, base, len, ft, fvt[0usize], fvt[1usize], fvt[2usize], 2usize, 1usize)
      let tp: i64 = fb_field_pos(buf, base, len, ft, fvt[0usize], fvt[1usize], fvt[2usize], 3usize, 4usize)
      if ttp < 0i64 || tp < 0i64 { return ERR_UNSUPPORTED_TYPE }
      let ttag: u8 = buf[base + (ttp as usize)]
      let tt_i: i64 = fb_follow_uoff(buf, base, len, tp as usize, 4usize)
      if tt_i < 0i64 { return ERR_FB_OFFSET }
      let tt: usize = tt_i as usize
      let rct: i32 = fb_table_vtable(buf, base, len, tt, tvt)
      if rct != OK { return rct }

      let dp: i64 = fb_field_pos(buf, base, len, ft, fvt[0usize], fvt[1usize], fvt[2usize], 4usize, 4usize)
      if dp == -2i64 { return ERR_FB_BOUNDS }
      let mut is_dict: bool = false
      let mut did: i64 = -1i64
      if dp >= 0i64 {
        let dt_i: i64 = fb_follow_uoff(buf, base, len, dp as usize, 4usize)
        if dt_i < 0i64 { return ERR_FB_OFFSET }
        let dt: usize = dt_i as usize
        let rcd: i32 = fb_table_vtable(buf, base, len, dt, dvt)
        if rcd != OK { return rcd }
        let idp: i64 = fb_field_pos(buf, base, len, dt, dvt[0usize], dvt[1usize], dvt[2usize], 0usize, 8usize)
        if idp == -2i64 { return ERR_FB_BOUNDS }
        did = if idp >= 0i64 { read_i64_le(buf, base + (idp as usize)) } else { 0i64 }
        let itp: i64 = fb_field_pos(buf, base, len, dt, dvt[0usize], dvt[1usize], dvt[2usize], 1usize, 4usize)
        if itp == -2i64 { return ERR_FB_BOUNDS }
        if itp >= 0i64 {
          let it_i: i64 = fb_follow_uoff(buf, base, len, itp as usize, 4usize)
          if it_i < 0i64 { return ERR_FB_OFFSET }
          let rci: i32 = fb_table_vtable(buf, base, len, it_i as usize, ivt)
          if rci != OK { return rci }
          let bwp: i64 = fb_field_pos(buf, base, len, it_i as usize, ivt[0usize], ivt[1usize], ivt[2usize], 0usize, 4usize)
          if bwp >= 0i64 {
            let bw: i32 = read_i32_le(buf, base + (bwp as usize))
            if bw != 32i32 { return ERR_UNSUPPORTED_TYPE }
          }
        }
        is_dict = true
      }

      if is_dict {
        if ttag != FB_TYPE_UTF8 { return ERR_UNSUPPORTED_TYPE }
        col_type[ci] = COL_DICT_UTF8
        col_dict_id[ci] = did
      } else if ttag == FB_TYPE_INT {
        let bwp: i64 = fb_field_pos(buf, base, len, tt, tvt[0usize], tvt[1usize], tvt[2usize], 0usize, 4usize)
        let sgp: i64 = fb_field_pos(buf, base, len, tt, tvt[0usize], tvt[1usize], tvt[2usize], 1usize, 1usize)
        if bwp < 0i64 { return ERR_UNSUPPORTED_TYPE }
        let bw: i32 = read_i32_le(buf, base + (bwp as usize))
        let sg: u8 = if sgp >= 0i64 { buf[base + (sgp as usize)] } else { 0u8 }
        if bw != 64i32 || sg == 0u8 { return ERR_UNSUPPORTED_TYPE }
        col_type[ci] = COL_INT64
        col_dict_id[ci] = -1i64
      } else if ttag == FB_TYPE_FLOAT {
        let prp: i64 = fb_field_pos(buf, base, len, tt, tvt[0usize], tvt[1usize], tvt[2usize], 0usize, 2usize)
        if prp < 0i64 { return ERR_UNSUPPORTED_TYPE }
        let pr: i32 = read_i16_le(buf, base + (prp as usize))
        if pr != FB_PREC_DOUBLE { return ERR_UNSUPPORTED_TYPE }
        col_type[ci] = COL_FLOAT64
        col_dict_id[ci] = -1i64
      } else if ttag == FB_TYPE_UTF8 {
        col_type[ci] = COL_UTF8
        col_dict_id[ci] = -1i64
      } else if ttag == FB_TYPE_BOOL {
        col_type[ci] = COL_BOOL
        col_dict_id[ci] = -1i64
      } else {
        return ERR_UNSUPPORTED_TYPE
      }
    }

    out_ncols[0usize] = ncols
    OK
  }
}

// Helper: validates a Buffer struct (offset, length) against body_len, alignment % 8 == 0, no overflow.
// Writes out_b[0] = body_start + offset, out_b[1] = length, out_b[2] = is_64B_aligned (1 or 0).
fn validate_arrow_buf(
  buf: &[u8], fb_base: usize, buf_struct_rel: usize,
  body_start: usize, body_len: usize, file_len: usize,
  out_b: &mut [usize]
) -> i32 {
  let boff_i: i64 = read_i64_le(buf, fb_base + buf_struct_rel)
  let blen_i: i64 = read_i64_le(buf, fb_base + buf_struct_rel + 8usize)
  if boff_i < 0i64 || blen_i < 0i64 { return ERR_BUF_BOUNDS }
  let boff: usize = boff_i as usize
  let blen: usize = blen_i as usize
  if (boff & 7usize) != 0usize { return ERR_BUF_ALIGN }
  if boff > body_len || blen > body_len - boff { return ERR_BUF_OVERFLOW }
  let abs_off: usize = body_start + boff
  if abs_off < body_start || abs_off > file_len || blen > file_len - abs_off {
    return ERR_BUF_BOUNDS
  }
  out_b[0usize] = abs_off
  out_b[1usize] = blen
  out_b[2usize] = if (boff & 63usize) == 0usize && (abs_off & 63usize) == 0usize { 1usize } else { 0usize }
  OK
}

// Parses and strictly validates a DictionaryBatch (Utf8 values) at Message header `db_tpos`.
fn parse_dict_batch_strict(
  buf: &[u8], fb_base: usize, fb_len: usize, db_tpos: usize,
  body_start: usize, body_len: usize, file_len: usize,
  n_dicts: &mut [usize], dicts: &mut [usize], dict_data_len: &mut [usize]
) -> i32
  requires n_dicts.len() >= 1usize && dicts.len() >= 256usize && dict_data_len.len() >= 32usize
{
  region dr {
    let mut dvt = alloc<usize>(3usize) in dr
    let rc0: i32 = fb_table_vtable(buf, fb_base, fb_len, db_tpos, dvt)
    if rc0 != OK { return rc0 }

    let idp: i64 = fb_field_pos(buf, fb_base, fb_len, db_tpos, dvt[0usize], dvt[1usize], dvt[2usize], 0usize, 8usize)
    if idp == -2i64 { return ERR_FB_BOUNDS }
    let did: i64 = if idp >= 0i64 { read_i64_le(buf, fb_base + (idp as usize)) } else { 0i64 }
    if did < 0i64 { return ERR_MISSING_DICT }

    let datap: i64 = fb_field_pos(buf, fb_base, fb_len, db_tpos, dvt[0usize], dvt[1usize], dvt[2usize], 1usize, 4usize)
    if datap < 0i64 { return ERR_FB_BOUNDS }
    let rb_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, datap as usize, 4usize)
    if rb_i < 0i64 { return ERR_FB_OFFSET }
    let rb_tpos: usize = rb_i as usize

    let mut rvt = alloc<usize>(3usize) in dr
    let rc1: i32 = fb_table_vtable(buf, fb_base, fb_len, rb_tpos, rvt)
    if rc1 != OK { return rc1 }

    let compp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 3usize, 4usize)
    if compp == -2i64 { return ERR_FB_BOUNDS }
    if compp >= 0i64 { return ERR_UNSUPPORTED_COMP }

    let lenp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 0usize, 8usize)
    if lenp == -2i64 { return ERR_FB_BOUNDS }
    let n_rows_i: i64 = if lenp >= 0i64 { read_i64_le(buf, fb_base + (lenp as usize)) } else { 0i64 }
    if n_rows_i < 0i64 { return ERR_BAD_NODE_COUNT }
    let n_rows: usize = n_rows_i as usize

    let np: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 1usize, 4usize)
    let bp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 2usize, 4usize)
    if np < 0i64 || bp < 0i64 { return ERR_FB_BOUNDS }
    let nv_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, np as usize, 4usize)
    let bv_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, bp as usize, 4usize)
    if nv_i < 0i64 || bv_i < 0i64 { return ERR_FB_OFFSET }
    let mut nv = alloc<usize>(2usize) in dr
    let mut bv = alloc<usize>(2usize) in dr
    if fb_read_vec(buf, fb_base, fb_len, nv_i as usize, 16usize, nv) != OK { return ERR_FB_BOUNDS }
    if fb_read_vec(buf, fb_base, fb_len, bv_i as usize, 16usize, bv) != OK { return ERR_FB_BOUNDS }
    if nv[0usize] != 1usize { return ERR_BAD_NODE_COUNT }
    if bv[0usize] != 3usize { return ERR_BAD_BUF_COUNT }

    let node_l: i64 = read_i64_le(buf, fb_base + nv[1usize])
    let node_n: i64 = read_i64_le(buf, fb_base + nv[1usize] + 8usize)
    if node_l != n_rows_i || node_n < -1i64 || node_n > n_rows_i { return ERR_BAD_NULL_COUNT }

    let mut b0 = alloc<usize>(3usize) in dr
    let mut b1 = alloc<usize>(3usize) in dr
    let mut b2 = alloc<usize>(3usize) in dr
    let rc_b0: i32 = validate_arrow_buf(buf, fb_base, bv[1usize], body_start, body_len, file_len, b0)
    if rc_b0 != OK { return rc_b0 }
    let rc_b1: i32 = validate_arrow_buf(buf, fb_base, bv[1usize] + 16usize, body_start, body_len, file_len, b1)
    if rc_b1 != OK { return rc_b1 }
    let rc_b2: i32 = validate_arrow_buf(buf, fb_base, bv[1usize] + 32usize, body_start, body_len, file_len, b2)
    if rc_b2 != OK { return rc_b2 }

    if b0[1usize] == 0usize {
      if node_n > 0i64 { return ERR_BAD_NULL_COUNT }
    } else {
      let need_bm: usize = (n_rows + 7usize) >> 3usize
      if b0[1usize] < need_bm { return ERR_BUF_BOUNDS }
      let actual_nulls: usize = n_rows - count_valid_bits(buf, b0[0usize], n_rows)
      if node_n >= 0i64 && actual_nulls != (node_n as usize) { return ERR_BAD_NULL_COUNT }
    }

    if n_rows > 0usize {
      if b1[1usize] < (n_rows + 1usize) * 4usize { return ERR_BAD_UTF8_OFFSET }
      let mut prev: i32 = read_i32_le(buf, b1[0usize])
      if prev < 0i32 || (prev as usize) > b2[1usize] { return ERR_BAD_UTF8_OFFSET }
      for ri in 1usize..(n_rows + 1usize) {
        let cur_o: i32 = read_i32_le(buf, b1[0usize] + (ri * 4usize))
        if cur_o < prev || (cur_o as usize) > b2[1usize] { return ERR_BAD_UTF8_OFFSET }
        prev = cur_o
      }
    }

    let mut slot: usize = 32usize
    let nd: usize = n_dicts[0usize]
    if nd > 32usize { return ERR_CAPACITY }
    for di in 0usize..nd {
      let di_off: usize = (di * 8usize) + 1usize
      if di_off >= 256usize { return ERR_CAPACITY }
      if dicts[di_off] == (did as usize) {
        slot = di
        break
      }
    }
    if slot == 32usize {
      if nd >= 32usize { return ERR_CAPACITY }
      slot = nd
      n_dicts[0usize] = nd + 1usize
    }
    let base_d: usize = slot * 8usize
    if base_d + 7usize >= 256usize { return ERR_CAPACITY }
    dicts[base_d] = 1usize
    dicts[base_d + 1usize] = did as usize
    dicts[base_d + 2usize] = n_rows
    dicts[base_d + 3usize] = b0[0usize]
    dicts[base_d + 4usize] = b0[1usize]
    dicts[base_d + 5usize] = b1[0usize]
    dicts[base_d + 6usize] = b1[1usize]
    dicts[base_d + 7usize] = b2[0usize]
    dict_data_len[slot] = b2[1usize]
    OK
  }
}

fn find_dict_slot(n_dicts: usize, dicts: &[usize], did: i64) -> i32 {
  if did < 0i64 { return -1i32 }
  for di in 0usize..n_dicts {
    if dicts[di * 8usize] != 0usize && dicts[di * 8usize + 1usize] == (did as usize) {
      return di as i32
    }
  }
  -1i32
}

// Strictly parses & validates one RecordBatch (100% par-for safe!).
// Writes batch_rows[bi] and bcd[(bi*32usize + ci)*8usize .. +8].
fn parse_record_batch_strict(
  buf: &[u8], file_len: usize,
  fb_base: usize, fb_len: usize, rb_tpos: usize,
  body_start: usize, body_len: usize,
  ncols: usize, col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  n_dicts: usize, dicts: &[usize],
  bi: usize, batch_rows: &mut [usize], bcd: &mut [usize]
) -> i32
  requires col_type.len() >= ncols && col_null.len() >= ncols && col_dict_id.len() >= ncols && dicts.len() >= 256usize && batch_rows.len() > bi && bcd.len() >= 256usize
{
  region rr {
    let mut rvt = alloc<usize>(3usize) in rr
    let rc0: i32 = fb_table_vtable(buf, fb_base, fb_len, rb_tpos, rvt)
    if rc0 != OK { return rc0 }

    let compp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 3usize, 4usize)
    if compp == -2i64 { return ERR_FB_BOUNDS }
    if compp >= 0i64 { return ERR_UNSUPPORTED_COMP }

    let lenp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 0usize, 8usize)
    if lenp == -2i64 { return ERR_FB_BOUNDS }
    let n_rows_i: i64 = if lenp >= 0i64 { read_i64_le(buf, fb_base + (lenp as usize)) } else { 0i64 }
    if n_rows_i < 0i64 { return ERR_BAD_NODE_COUNT }
    let n_rows: usize = n_rows_i as usize

    let np: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 1usize, 4usize)
    let bp: i64 = fb_field_pos(buf, fb_base, fb_len, rb_tpos, rvt[0usize], rvt[1usize], rvt[2usize], 2usize, 4usize)
    if np < 0i64 || bp < 0i64 { return ERR_FB_BOUNDS }
    let nv_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, np as usize, 4usize)
    let bv_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, bp as usize, 4usize)
    if nv_i < 0i64 || bv_i < 0i64 { return ERR_FB_OFFSET }
    let mut nv = alloc<usize>(2usize) in rr
    let mut bv = alloc<usize>(2usize) in rr
    if fb_read_vec(buf, fb_base, fb_len, nv_i as usize, 16usize, nv) != OK { return ERR_FB_BOUNDS }
    if fb_read_vec(buf, fb_base, fb_len, bv_i as usize, 16usize, bv) != OK { return ERR_FB_BOUNDS }
    if nv[0usize] != ncols { return ERR_BAD_NODE_COUNT }

    let mut exp_bufs: usize = 0usize
    for ci in 0usize..ncols {
      exp_bufs = exp_bufs + (if col_type[ci] == COL_UTF8 { 3usize } else { 2usize })
    }
    if bv[0usize] != exp_bufs { return ERR_BAD_BUF_COUNT }

    batch_rows[bi] = n_rows
    let mut buf_cursor: usize = 0usize
    let mut b0 = alloc<usize>(3usize) in rr
    let mut b1 = alloc<usize>(3usize) in rr
    let mut b2 = alloc<usize>(3usize) in rr

    for ci in 0usize..ncols {
      let ct: u8 = col_type[ci]
      let nullable: bool = col_null[ci] != 0u8
      let node_rel: usize = nv[1usize] + (ci * 16usize)
      let nl: i64 = read_i64_le(buf, fb_base + node_rel)
      let nn: i64 = read_i64_le(buf, fb_base + node_rel + 8usize)
      if nl != n_rows_i { return ERR_BAD_NODE_COUNT }
      if nn < -1i64 || nn > n_rows_i { return ERR_BAD_NULL_COUNT }
      if !nullable && nn > 0i64 { return ERR_NULL_NON_NULLABLE }

      let r0: i32 = validate_arrow_buf(buf, fb_base, bv[1usize] + (buf_cursor * 16usize), body_start, body_len, file_len, b0)
      if r0 != OK { return r0 }
      let r1: i32 = validate_arrow_buf(buf, fb_base, bv[1usize] + ((buf_cursor + 1usize) * 16usize), body_start, body_len, file_len, b1)
      if r1 != OK { return r1 }
      let mut a64: usize = b0[2usize] & b1[2usize]
      b2[0usize] = 0usize; b2[1usize] = 0usize; b2[2usize] = 1usize
      if ct == COL_UTF8 {
        let r2: i32 = validate_arrow_buf(buf, fb_base, bv[1usize] + ((buf_cursor + 2usize) * 16usize), body_start, body_len, file_len, b2)
        if r2 != OK { return r2 }
        a64 = a64 & b2[2usize]
        buf_cursor = buf_cursor + 3usize
      } else {
        buf_cursor = buf_cursor + 2usize
      }

      let mut eff_nulls: usize = 0usize
      if b0[1usize] == 0usize {
        if nn > 0i64 { return ERR_BAD_NULL_COUNT }
        eff_nulls = 0usize
      } else {
        let need_bm: usize = (n_rows + 7usize) >> 3usize
        if b0[1usize] < need_bm { return ERR_BUF_BOUNDS }
        let valid_cnt: usize = count_valid_bits(buf, b0[0usize], n_rows)
        eff_nulls = n_rows - valid_cnt
        if nn >= 0i64 && eff_nulls != (nn as usize) { return ERR_BAD_NULL_COUNT }
        if !nullable && eff_nulls > 0usize { return ERR_NULL_NON_NULLABLE }
      }

      if ct == COL_INT64 || ct == COL_FLOAT64 {
        if n_rows > (file_len >> 3usize) || b1[1usize] < (n_rows << 3usize) { return ERR_BUF_BOUNDS }
      } else if ct == COL_BOOL {
        let need_bits: usize = (n_rows + 7usize) >> 3usize
        if b1[1usize] < need_bits { return ERR_BUF_BOUNDS }
      } else if ct == COL_UTF8 {
        if n_rows == 0usize {
          if b1[1usize] > 0usize && b1[1usize] < 4usize { return ERR_BAD_UTF8_OFFSET }
        } else {
          if b1[1usize] < (n_rows + 1usize) * 4usize { return ERR_BAD_UTF8_OFFSET }
          let off_sl = &buf[b1[0usize]..(b1[0usize] + ((n_rows + 1usize) << 2usize))]
          let mut prev: i32 = read_i32_le(off_sl, 0usize)
          if prev < 0i32 || (prev as usize) > b2[1usize] { return ERR_BAD_UTF8_OFFSET }
          let dlen_i: i32 = if b2[1usize] > 2147483647usize { 2147483647i32 } else { b2[1usize] as i32 }
          let mut ri: usize = 1usize
          while ri <= n_rows {
            let cur_o: i32 = read_i32_le(off_sl, ri << 2usize)
            if cur_o < prev || cur_o > dlen_i { return ERR_BAD_UTF8_OFFSET }
            prev = cur_o
            ri = ri + 1usize
          }
        }
      } else if ct == COL_DICT_UTF8 {
        let dslot: i32 = find_dict_slot(n_dicts, dicts, col_dict_id[ci])
        if dslot < 0i32 { return ERR_MISSING_DICT }
        let dlen: i32 = dicts[(dslot as usize) * 8usize + 2usize] as i32
        if n_rows > (file_len >> 2usize) || b1[1usize] < (n_rows << 2usize) { return ERR_BUF_BOUNDS }
        let idx_base: usize = b1[0usize]
        let dlen_u: u32 = dlen as u32
        let idx_sl = &buf[idx_base..(idx_base + (n_rows << 2usize))]
        if b0[1usize] == 0usize || eff_nulls == 0usize {
          let mut ri: usize = 0usize
          while ri < n_rows {
            let iv: u32 = read_u32_le(idx_sl, ri << 2usize)
            if iv >= dlen_u { return ERR_BAD_DICT_INDEX }
            ri = ri + 1usize
          }
        } else {
          let bm_base: usize = b0[0usize]
          let full_by: usize = n_rows / 8usize
          let bm_sl = &buf[bm_base..(bm_base + ((n_rows + 7usize) / 8usize))]
          let mut by: usize = 0usize
          while by < full_by {
            let m: u8 = bm_sl[by]
            let rb: usize = by << 3usize
            if m == 255u8 {
              let mut k: usize = 0usize
              while k < 8usize {
                if read_u32_le(idx_sl, (rb + k) << 2usize) >= dlen_u { return ERR_BAD_DICT_INDEX }
                k = k + 1usize
              }
            } else if m != 0u8 {
              let mut k: usize = 0usize
              while k < 8usize {
                if ((m >> (k as u8)) & 1u8) != 0u8 {
                  if read_u32_le(idx_sl, (rb + k) << 2usize) >= dlen_u { return ERR_BAD_DICT_INDEX }
                }
                k = k + 1usize
              }
            }
            by = by + 1usize
          }
          let mut ri: usize = full_by << 3usize
          while ri < n_rows {
            let vb: u8 = (bm_sl[ri >> 3usize] >> ((ri & 7usize) as u8)) & 1u8
            if vb != 0u8 {
              if read_u32_le(idx_sl, ri << 2usize) >= dlen_u { return ERR_BAD_DICT_INDEX }
            }
            ri = ri + 1usize
          }
        }
      }

      let d_off: usize = ((bi * 32usize) + ci) * 8usize
      bcd[d_off] = eff_nulls
      bcd[d_off + 1usize] = b0[0usize]
      bcd[d_off + 2usize] = b0[1usize]
      bcd[d_off + 3usize] = b1[0usize]
      bcd[d_off + 4usize] = b1[1usize]
      bcd[d_off + 5usize] = b2[0usize]
      bcd[d_off + 6usize] = b2[1usize]
      bcd[d_off + 7usize] = a64
    }
    OK
  }
}

// Parses a Message FlatBuffer at [fb_base, fb_base+fb_len).
// Writes out_m[0]=version, out_m[1]=header_type, out_m[2]=header_tpos, out_m[3]=bodyLength.
fn parse_message_header(buf: &[u8], fb_base: usize, fb_len: usize, out_m: &mut [i64]) -> i32 {
  let rt: i64 = fb_root(buf, fb_base, fb_len)
  if rt < 0i64 { return ERR_FB_BOUNDS }
  let mt: usize = rt as usize
  region mr {
    let mut mvt = alloc<usize>(3usize) in mr
    let rc0: i32 = fb_table_vtable(buf, fb_base, fb_len, mt, mvt)
    if rc0 != OK { return rc0 }

    let vp: i64 = fb_field_pos(buf, fb_base, fb_len, mt, mvt[0usize], mvt[1usize], mvt[2usize], 0usize, 2usize)
    if vp == -2i64 { return ERR_FB_BOUNDS }
    let ver: i32 = if vp >= 0i64 { read_i16_le(buf, fb_base + (vp as usize)) } else { 0i32 }
    if ver < 0i32 || ver > ARROW_META_V5 { return ERR_BAD_VERSION }

    let htp: i64 = fb_field_pos(buf, fb_base, fb_len, mt, mvt[0usize], mvt[1usize], mvt[2usize], 1usize, 1usize)
    let hp: i64 = fb_field_pos(buf, fb_base, fb_len, mt, mvt[0usize], mvt[1usize], mvt[2usize], 2usize, 4usize)
    if htp < 0i64 || hp < 0i64 { return ERR_BAD_HEADER }
    let htype: u8 = buf[fb_base + (htp as usize)]
    let ht_i: i64 = fb_follow_uoff(buf, fb_base, fb_len, hp as usize, 4usize)
    if ht_i < 0i64 { return ERR_FB_OFFSET }

    let blp: i64 = fb_field_pos(buf, fb_base, fb_len, mt, mvt[0usize], mvt[1usize], mvt[2usize], 3usize, 8usize)
    if blp == -2i64 { return ERR_FB_BOUNDS }
    let blen: i64 = if blp >= 0i64 { read_i64_le(buf, fb_base + (blp as usize)) } else { 0i64 }
    if blen < 0i64 || ((blen as usize) & 7usize) != 0usize { return ERR_BAD_META_LEN }

    out_m[0usize] = ver as i64
    out_m[1usize] = htype as i64
    out_m[2usize] = ht_i
    out_m[3usize] = blen
    OK
  }
}

fn check_magic_at(buf: &[u8], off: usize) -> bool {
  if off + 6usize > buf.len() { return false }
  buf[off] == 65u8 && buf[off + 1usize] == 82u8 && buf[off + 2usize] == 82u8 &&
  buf[off + 3usize] == 79u8 && buf[off + 4usize] == 87u8 && buf[off + 5usize] == 49u8
}

// Top-level strict Arrow IPC File & Stream reader/validator (supports 1c and 15c par for!).
fn arrow_read_ipc(
  buf: &[u8], file_len: usize, fmt_hint: i32, jobs: usize,
  out_pm: &mut [u64],
  col_type: &mut [u8], col_null: &mut [u8], col_dict_id: &mut [i64],
  name_pool: &mut [u8], name_off: &mut [usize], name_len: &mut [usize],
  dicts: &mut [usize], dict_data_len: &mut [usize],
  batch_rows: &mut [usize], bcd: &mut [usize]
) -> i32
  requires out_pm.len() >= 16usize && col_type.len() >= 32usize && col_null.len() >= 32usize && col_dict_id.len() >= 32usize && name_off.len() >= 32usize && name_len.len() >= 32usize && dicts.len() >= 256usize && dict_data_len.len() >= 32usize && batch_rows.len() >= 2048usize && bcd.len() >= 524288usize
{
  if file_len < 8usize || file_len > buf.len() { return ERR_TRUNCATED }

  let is_file: bool = if fmt_hint == FMT_FILE { true }
    else if fmt_hint == FMT_STREAM { false }
    else { check_magic_at(buf, 0usize) }

  for i in 0usize..(32usize * 8usize) { dicts[i] = 0usize }
  for i in 0usize..32usize { dict_data_len[i] = 0usize }

  let mut version_out: u64 = 0u64
  let mut n_batches: usize = 0usize

  region pr {
    let mut n_dicts_a = alloc<usize>(1usize) in pr
    n_dicts_a[0usize] = 0usize
    let mut ncols_a = alloc<usize>(1usize) in pr
    ncols_a[0usize] = 0usize
    let mut fvt = alloc<usize>(3usize) in pr
    let mut mh = alloc<i64>(4usize) in pr
    let mut dv = alloc<usize>(2usize) in pr
    let mut rv = alloc<usize>(2usize) in pr
    let mut rb_fb_base = alloc<usize>(2048usize) in pr
    let mut rb_fb_len = alloc<usize>(2048usize) in pr
    let mut rb_tpos = alloc<usize>(2048usize) in pr
    let mut rb_bstart = alloc<usize>(2048usize) in pr
    let mut rb_blen = alloc<usize>(2048usize) in pr
    let mut rb_err = alloc<i32>(2048usize) in pr

    if is_file {
      // Arrow IPC File Format: ARROW1\0\0 ... Footer + i32 footer_size + ARROW1
      if file_len < 24usize { return ERR_TRUNCATED }
      if !check_magic_at(buf, 0usize) || !check_magic_at(buf, file_len - 6usize) {
        return ERR_BAD_MAGIC
      }
      let foot_sz_i: i32 = read_i32_le(buf, file_len - 10usize)
      if foot_sz_i <= 0i32 { return ERR_BAD_FOOTER }
      let foot_sz: usize = foot_sz_i as usize
      if foot_sz > file_len - 18usize { return ERR_BAD_FOOTER }
      let foot_base: usize = file_len - 10usize - foot_sz

      let f_rt: i64 = fb_root(buf, foot_base, foot_sz)
      if f_rt < 0i64 { return ERR_BAD_FOOTER }
      let ft: usize = f_rt as usize
      let rcfv: i32 = fb_table_vtable(buf, foot_base, foot_sz, ft, fvt)
      if rcfv != OK { return rcfv }

      let vp: i64 = fb_field_pos(buf, foot_base, foot_sz, ft, fvt[0usize], fvt[1usize], fvt[2usize], 0usize, 2usize)
      if vp == -2i64 { return ERR_BAD_FOOTER }
      let fver: i32 = if vp >= 0i64 { read_i16_le(buf, foot_base + (vp as usize)) } else { 0i32 }
      if fver < 0i32 || fver > ARROW_META_V5 { return ERR_BAD_VERSION }
      version_out = fver as u64

      let sp: i64 = fb_field_pos(buf, foot_base, foot_sz, ft, fvt[0usize], fvt[1usize], fvt[2usize], 1usize, 4usize)
      if sp < 0i64 { return ERR_BAD_FOOTER }
      let sch_i: i64 = fb_follow_uoff(buf, foot_base, foot_sz, sp as usize, 4usize)
      if sch_i < 0i64 { return ERR_FB_OFFSET }
      let rcs: i32 = parse_schema_table(
        buf, foot_base, foot_sz, sch_i as usize,
        ncols_a, col_type, col_null, col_dict_id, name_pool, name_off, name_len
      )
      if rcs != OK { return rcs }

      // Validate leading encapsulated Schema message at offset 8
      if foot_base < 16usize { return ERR_TRUNCATED }
      if read_u32_le(buf, 8usize) != 4294967295u32 { return ERR_BAD_CONTINUATION }
      let sm_len_i: i32 = read_i32_le(buf, 12usize)
      if sm_len_i <= 0i32 || ((sm_len_i as usize) & 7usize) != 0usize { return ERR_BAD_META_LEN }
      let sm_len: usize = sm_len_i as usize
      if 16usize + sm_len > foot_base { return ERR_TRUNCATED }
      let rcm0: i32 = parse_message_header(buf, 16usize, sm_len, mh)
      if rcm0 != OK { return rcm0 }
      if mh[1usize] != (MSG_SCHEMA as i64) || mh[3usize] != 0i64 { return ERR_BAD_HEADER }

      // Parse dictionaries: [Block] (slot 2, optional)
      let dp: i64 = fb_field_pos(buf, foot_base, foot_sz, ft, fvt[0usize], fvt[1usize], fvt[2usize], 2usize, 4usize)
      if dp == -2i64 { return ERR_BAD_FOOTER }
      if dp >= 0i64 {
        let dv_i: i64 = fb_follow_uoff(buf, foot_base, foot_sz, dp as usize, 4usize)
        if dv_i < 0i64 { return ERR_FB_OFFSET }
        if fb_read_vec(buf, foot_base, foot_sz, dv_i as usize, 24usize, dv) != OK { return ERR_BAD_BLOCK }
        for di in 0usize..dv[0usize] {
          let blk_off_i: i64 = read_i64_le(buf, foot_base + dv[1usize] + (di * 24usize))
          let blk_meta_i: i32 = read_i32_le(buf, foot_base + dv[1usize] + (di * 24usize) + 8usize)
          let blk_body_i: i64 = read_i64_le(buf, foot_base + dv[1usize] + (di * 24usize) + 16usize)
          if blk_off_i < 8i64 || blk_meta_i < 8i32 || blk_body_i < 0i64 { return ERR_BAD_BLOCK }
          let bo: usize = blk_off_i as usize
          let bm: usize = blk_meta_i as usize
          let bb: usize = blk_body_i as usize
          if (bo & 7usize) != 0usize || (bm & 7usize) != 0usize || (bb & 7usize) != 0usize { return ERR_BAD_BLOCK }
          if bo > foot_base || bm > foot_base - bo || bb > foot_base - bo - bm { return ERR_BAD_BLOCK }
          if read_u32_le(buf, bo) != 4294967295u32 { return ERR_BAD_CONTINUATION }
          let mlen_i: i32 = read_i32_le(buf, bo + 4usize)
          if mlen_i <= 0i32 || (8usize + (mlen_i as usize)) != bm { return ERR_BAD_META_LEN }
          let rcdm: i32 = parse_message_header(buf, bo + 8usize, mlen_i as usize, mh)
          if rcdm != OK { return rcdm }
          if mh[1usize] != (MSG_DICT_BATCH as i64) || mh[3usize] != blk_body_i { return ERR_BAD_BLOCK }
          let rcdb: i32 = parse_dict_batch_strict(
            buf, bo + 8usize, mlen_i as usize, mh[2usize] as usize,
            bo + bm, bb, file_len, n_dicts_a, dicts, dict_data_len
          )
          if rcdb != OK { return rcdb }
        }
      }

      // Collect recordBatches: [Block] (slot 3, optional)
      let rp: i64 = fb_field_pos(buf, foot_base, foot_sz, ft, fvt[0usize], fvt[1usize], fvt[2usize], 3usize, 4usize)
      if rp == -2i64 { return ERR_BAD_FOOTER }
      if rp >= 0i64 {
        let rv_i: i64 = fb_follow_uoff(buf, foot_base, foot_sz, rp as usize, 4usize)
        if rv_i < 0i64 { return ERR_FB_OFFSET }
        if fb_read_vec(buf, foot_base, foot_sz, rv_i as usize, 24usize, rv) != OK { return ERR_BAD_BLOCK }
        if rv[0usize] > 2048usize { return ERR_CAPACITY }
        n_batches = rv[0usize]
        for bi in 0usize..n_batches {
          let blk_off_i: i64 = read_i64_le(buf, foot_base + rv[1usize] + (bi * 24usize))
          let blk_meta_i: i32 = read_i32_le(buf, foot_base + rv[1usize] + (bi * 24usize) + 8usize)
          let blk_body_i: i64 = read_i64_le(buf, foot_base + rv[1usize] + (bi * 24usize) + 16usize)
          if blk_off_i < 8i64 || blk_meta_i < 8i32 || blk_body_i < 0i64 { return ERR_BAD_BLOCK }
          let bo: usize = blk_off_i as usize
          let bm: usize = blk_meta_i as usize
          let bb: usize = blk_body_i as usize
          if (bo & 7usize) != 0usize || (bm & 7usize) != 0usize || (bb & 7usize) != 0usize { return ERR_BAD_BLOCK }
          if bo > foot_base || bm > foot_base - bo || bb > foot_base - bo - bm { return ERR_BAD_BLOCK }
          if read_u32_le(buf, bo) != 4294967295u32 { return ERR_BAD_CONTINUATION }
          let mlen_i: i32 = read_i32_le(buf, bo + 4usize)
          if mlen_i <= 0i32 || (8usize + (mlen_i as usize)) != bm { return ERR_BAD_META_LEN }
          let rcrm: i32 = parse_message_header(buf, bo + 8usize, mlen_i as usize, mh)
          if rcrm != OK { return rcrm }
          if mh[1usize] != (MSG_RECORD_BATCH as i64) || mh[3usize] != blk_body_i { return ERR_BAD_BLOCK }
          rb_fb_base[bi] = bo + 8usize
          rb_fb_len[bi] = mlen_i as usize
          rb_tpos[bi] = mh[2usize] as usize
          rb_bstart[bi] = bo + bm
          rb_blen[bi] = bb
        }
      }
    } else {
      // Arrow IPC Stream Format: sequence of 0xFFFFFFFF + i32 meta_len + Message + body, ending in EOS (meta_len == 0)
      let mut pos: usize = 0usize
      let mut saw_schema: bool = false
      let mut saw_eos: bool = false
      while pos < file_len {
        if pos + 8usize > file_len { return ERR_TRUNCATED }
        if read_u32_le(buf, pos) != 4294967295u32 { return ERR_BAD_CONTINUATION }
        let mlen_i: i32 = read_i32_le(buf, pos + 4usize)
        if mlen_i < 0i32 { return ERR_BAD_META_LEN }
        if mlen_i == 0i32 {
          pos = pos + 8usize
          saw_eos = true
          break
        }
        let mlen: usize = mlen_i as usize
        if (mlen & 7usize) != 0usize { return ERR_BAD_META_LEN }
        if mlen > file_len - pos - 8usize { return ERR_TRUNCATED }
        let rcsm: i32 = parse_message_header(buf, pos + 8usize, mlen, mh)
        if rcsm != OK { return rcsm }
        let bstart: usize = pos + 8usize + mlen
        let blen: usize = mh[3usize] as usize
        if blen > file_len - bstart { return ERR_TRUNCATED }

        if !saw_schema {
          if mh[1usize] != (MSG_SCHEMA as i64) || blen != 0usize { return ERR_BAD_HEADER }
          version_out = mh[0usize] as u64
          let rcs: i32 = parse_schema_table(
            buf, pos + 8usize, mlen, mh[2usize] as usize,
            ncols_a, col_type, col_null, col_dict_id, name_pool, name_off, name_len
          )
          if rcs != OK { return rcs }
          saw_schema = true
        } else if mh[1usize] == (MSG_DICT_BATCH as i64) {
          let rcdb: i32 = parse_dict_batch_strict(
            buf, pos + 8usize, mlen, mh[2usize] as usize,
            bstart, blen, file_len, n_dicts_a, dicts, dict_data_len
          )
          if rcdb != OK { return rcdb }
        } else if mh[1usize] == (MSG_RECORD_BATCH as i64) {
          if n_batches >= 2048usize { return ERR_CAPACITY }
          rb_fb_base[n_batches] = pos + 8usize
          rb_fb_len[n_batches] = mlen
          rb_tpos[n_batches] = mh[2usize] as usize
          rb_bstart[n_batches] = bstart
          rb_blen[n_batches] = blen
          n_batches = n_batches + 1usize
        } else {
          return ERR_BAD_HEADER
        }
        pos = bstart + blen
      }
      if !saw_schema { return ERR_TRUNCATED }
      if saw_eos && pos != file_len { return ERR_TRAILING_GARBAGE }
    }

    // Validate all RecordBatches (sequential in 1c, parallel `par for` in 15c!)
    if n_batches > 2048usize { return ERR_CAPACITY }
    let ncols: usize = ncols_a[0usize]
    if ncols > 32usize { return ERR_CAPACITY }
    let ndicts: usize = n_dicts_a[0usize]
    if ndicts > 32usize { return ERR_CAPACITY }
    if jobs <= 1usize || n_batches <= 1usize {
      for bi in 0usize..n_batches {
        rb_err[bi] = parse_record_batch_strict(
          buf, file_len,
          rb_fb_base[bi], rb_fb_len[bi], rb_tpos[bi],
          rb_bstart[bi], rb_blen[bi],
          ncols, col_type, col_null, col_dict_id,
          ndicts, dicts, bi, batch_rows, bcd
        )
      }
    } else {
      #tile(120)
      par for bi in 0usize..n_batches {
        region loc {
          let mut loc_br = alloc<usize>(1usize) in loc
          let mut loc_bc = alloc<usize>(32usize * 8usize) in loc
          rb_err[bi] = parse_record_batch_strict(
            buf, file_len,
            rb_fb_base[bi], rb_fb_len[bi], rb_tpos[bi],
            rb_bstart[bi], rb_blen[bi],
            ncols, col_type, col_null, col_dict_id,
            ndicts, dicts, 0usize, loc_br, loc_bc
          )
          batch_rows[bi] = loc_br[0usize]
          let bbase: usize = bi * 256usize
          for k in 0usize..256usize {
            bcd[bbase + k] = loc_bc[k]
          }
        }
      }
    }

    let mut total_rows: u64 = 0u64
    let mut all_a64: u64 = 1u64
    for bi in 0usize..n_batches {
      if rb_err[bi] != OK { return rb_err[bi] }
      total_rows = total_rows + (batch_rows[bi] as u64)
      for ci in 0usize..ncols {
        let d_off: usize = ((bi * 32usize) + ci) * 8usize
        if bcd[d_off + 7usize] == 0usize { all_a64 = 0u64 }
      }
    }

    out_pm[0usize] = if is_file { 1u64 } else { 2u64 }
    out_pm[1usize] = version_out
    out_pm[2usize] = ncols as u64
    out_pm[3usize] = ndicts as u64
    out_pm[4usize] = n_batches as u64
    out_pm[5usize] = total_rows
    out_pm[6usize] = all_a64
    OK
  }
}

// Computes canonical logical data digest over any parsed Arrow IPC table (format-independent:
// File and Stream representing identical logical data produce the EXACT SAME digest!).
fn arrow_logical_digest(
  buf: &[u8],
  ncols: usize, col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  name_pool: &[u8], name_off: &[usize], name_len: &[usize],
  n_dicts: usize, dicts: &[usize],
  n_batches: usize, batch_rows: &[usize], bcd: &[usize]
) -> u64
  requires col_type.len() >= ncols && col_null.len() >= ncols && col_dict_id.len() >= ncols && name_off.len() >= ncols && name_len.len() >= ncols && batch_rows.len() >= n_batches && dicts.len() >= 256usize && bcd.len() >= n_batches * 256usize
{
  let mut h: u64 = fnv1a_u64(FNV_OFFSET, ncols as u64)
  for ci in 0usize..ncols {
    h = fnv1a_bytes(name_pool, name_off[ci], name_len[ci], h)
    h = fnv1a_u64(h, (col_type[ci] as u64) | ((col_null[ci] as u64) << 8u64))
  }
  let mut total_rows: u64 = 0u64
  for bi in 0usize..n_batches { total_rows = total_rows + (batch_rows[bi] as u64) }
  h = fnv1a_u64(h, total_rows)

  for ci in 0usize..ncols {
    let ct: u8 = col_type[ci]
    let dslot: i32 = if ct == COL_DICT_UTF8 { find_dict_slot(n_dicts, dicts, col_dict_id[ci]) } else { -1i32 }
    let d_off_base: usize = if dslot >= 0i32 { dicts[(dslot as usize) * 8usize + 5usize] } else { 0usize }
    let d_dat_base: usize = if dslot >= 0i32 { dicts[(dslot as usize) * 8usize + 7usize] } else { 0usize }

    for bi in 0usize..n_batches {
      let nr: usize = batch_rows[bi]
      let d_off: usize = ((bi * 32usize) + ci) * 8usize
      let b0_off: usize = bcd[d_off + 1usize]
      let b0_len: usize = bcd[d_off + 2usize]
      let b1_off: usize = bcd[d_off + 3usize]
      let b2_off: usize = bcd[d_off + 5usize]
      let has_bm: bool = b0_len > 0usize

      for ri in 0usize..nr {
        let is_val: bool = if !has_bm { true } else {
          ((buf[b0_off + (ri >> 3usize)] >> ((ri & 7usize) as u8)) & 1u8) != 0u8
        }
        if !is_val {
          h = fnv1a_u64(h, 11400714819323198485u64)
        } else if ct == COL_INT64 || ct == COL_FLOAT64 {
          h = fnv1a_u64(h, 1u64)
          h = fnv1a_u64(h, read_u64_le(buf, b1_off + (ri << 3usize)))
        } else if ct == COL_BOOL {
          let bv: u64 = ((buf[b1_off + (ri >> 3usize)] >> ((ri & 7usize) as u8)) & 1u8) as u64
          h = fnv1a_u64(h, 2u64 + bv)
        } else if ct == COL_UTF8 {
          let s0: usize = read_i32_le(buf, b1_off + (ri << 2usize)) as usize
          let s1: usize = read_i32_le(buf, b1_off + ((ri + 1usize) << 2usize)) as usize
          h = fnv1a_u64(h, (s1 - s0) as u64)
          h = fnv1a_bytes(buf, b2_off + s0, s1 - s0, h)
        } else if ct == COL_DICT_UTF8 {
          let idx: usize = read_i32_le(buf, b1_off + (ri << 2usize)) as usize
          let s0: usize = read_i32_le(buf, d_off_base + (idx << 2usize)) as usize
          let s1: usize = read_i32_le(buf, d_off_base + ((idx + 1usize) << 2usize)) as usize
          h = fnv1a_u64(h, (s1 - s0) as u64)
          h = fnv1a_bytes(buf, d_dat_base + s0, s1 - s0, h)
        }
      }
    }
  }
  splitmix64(h)
}

// ============================================================================
// 7. Generic Arrow IPC File <-> Stream Converter (Zero-Copy Buffer Copy)
// ============================================================================

fn arrow_convert_ipc(
  src: &[u8], src_len: usize, to_file: bool,
  ncols: usize, col_type: &[u8], col_null: &[u8], col_dict_id: &[i64],
  name_pool: &[u8], name_off: &[usize], name_len: &[usize],
  n_dicts: usize, dicts: &[usize], dict_data_len: &[usize],
  n_batches: usize, batch_rows: &[usize], bcd: &[usize],
  dst: &mut [u8]
) -> usize
  requires dst.len() >= 8usize && ncols <= 32usize && n_dicts <= 32usize && n_batches <= 2048usize && col_type.len() >= ncols && col_null.len() >= ncols && col_dict_id.len() >= ncols && name_off.len() >= ncols && name_len.len() >= ncols && dicts.len() >= n_dicts * 8usize && dict_data_len.len() >= n_dicts && batch_rows.len() >= n_batches
{
  let mut pos: usize = 0usize
  if to_file {
    pos = write_arrow_magic_hdr(dst)
  }
  pos = pos + write_encap_schema_msg(
    dst, pos, true, ncols, col_type, col_null, col_dict_id, name_pool, name_off, name_len
  )

  region cr {
    let mut d_blk_off = alloc<i64>(32usize) in cr
    let mut d_blk_meta = alloc<i32>(32usize) in cr
    let mut d_blk_body = alloc<i64>(32usize) in cr
    let mut r_blk_off = alloc<i64>(2048usize) in cr
    let mut r_blk_meta = alloc<i32>(2048usize) in cr
    let mut r_blk_body = alloc<i64>(2048usize) in cr
    let mut node_len = alloc<i64>(32usize) in cr
    let mut node_null = alloc<i64>(32usize) in cr
    let mut buf_off = alloc<i64>(96usize) in cr
    let mut buf_len = alloc<i64>(96usize) in cr

    // Write DictionaryBatches
    for di in 0usize..n_dicts {
      let db: usize = di * 8usize
      if db + 7usize >= dicts.len() { return 0usize }
      let did: i64 = dicts[db + 1usize] as i64
      let dlen: usize = dicts[db + 2usize]
      let b0_off: usize = dicts[db + 3usize]
      let b0_len: usize = dicts[db + 4usize]
      let b1_off: usize = dicts[db + 5usize]
      let b1_len: usize = dicts[db + 6usize]
      let b2_off: usize = dicts[db + 7usize]
      let b2_len: usize = dict_data_len[di]

      let mut cur_b: usize = 0usize
      buf_off[0usize] = cur_b as i64; buf_len[0usize] = b0_len as i64
      cur_b = align_up(cur_b + b0_len, 64usize)
      buf_off[1usize] = cur_b as i64; buf_len[1usize] = b1_len as i64
      cur_b = align_up(cur_b + b1_len, 64usize)
      buf_off[2usize] = cur_b as i64; buf_len[2usize] = b2_len as i64
      cur_b = align_up(cur_b + b2_len, 64usize)

      node_len[0usize] = dlen as i64
      node_null[0usize] = if b0_len == 0usize { 0i64 } else { (dlen - count_valid_bits(src, b0_off, dlen)) as i64 }

      let msg_start: usize = pos
      let meta_tot: usize = write_encap_dict_msg(
        dst, msg_start, true, did, cur_b as i64, dlen as i64,
        node_len, node_null, 3usize, buf_off, buf_len
      )
      let body_start: usize = msg_start + meta_tot
      zero_pure(dst, body_start, cur_b)
      if b0_len > 0usize { copy_pure(dst, body_start + (buf_off[0usize] as usize), src, b0_off, b0_len) }
      if b1_len > 0usize { copy_pure(dst, body_start + (buf_off[1usize] as usize), src, b1_off, b1_len) }
      if b2_len > 0usize { copy_pure(dst, body_start + (buf_off[2usize] as usize), src, b2_off, b2_len) }

      d_blk_off[di] = msg_start as i64
      d_blk_meta[di] = meta_tot as i32
      d_blk_body[di] = cur_b as i64
      pos = body_start + cur_b
    }

    // Write RecordBatches
    for bi in 0usize..n_batches {
      let nr: usize = batch_rows[bi]
      let mut cur_b: usize = 0usize
      let mut nbufs: usize = 0usize
      for ci in 0usize..ncols {
        let doff: usize = ((bi * 32usize) + ci) * 8usize
        if doff + 7usize >= bcd.len() { return 0usize }
        if nbufs + 2usize >= 96usize { return 0usize }
        node_len[ci] = nr as i64
        node_null[ci] = bcd[doff] as i64
        let l0: usize = bcd[doff + 2usize]
        let l1: usize = bcd[doff + 4usize]
        let l2: usize = bcd[doff + 6usize]
        buf_off[nbufs] = cur_b as i64; buf_len[nbufs] = l0 as i64; cur_b = align_up(cur_b + l0, 64usize); nbufs = nbufs + 1usize
        if nbufs >= 96usize { return 0usize }
        buf_off[nbufs] = cur_b as i64; buf_len[nbufs] = l1 as i64; cur_b = align_up(cur_b + l1, 64usize); nbufs = nbufs + 1usize
        if col_type[ci] == COL_UTF8 {
          if nbufs >= 96usize { return 0usize }
          buf_off[nbufs] = cur_b as i64; buf_len[nbufs] = l2 as i64; cur_b = align_up(cur_b + l2, 64usize); nbufs = nbufs + 1usize
        }
      }
      let msg_start: usize = pos
      let meta_tot: usize = write_encap_rb_msg(
        dst, msg_start, true, cur_b as i64, nr as i64,
        ncols, node_len, node_null, nbufs, buf_off, buf_len
      )
      let body_start: usize = msg_start + meta_tot
      zero_pure(dst, body_start, cur_b)
      let mut k: usize = 0usize
      for ci in 0usize..ncols {
        let doff: usize = ((bi * 32usize) + ci) * 8usize
        if doff + 7usize >= bcd.len() { return 0usize }
        if k + 2usize >= 96usize { return 0usize }
        let o0: usize = bcd[doff + 1usize]; let l0: usize = bcd[doff + 2usize]
        let o1: usize = bcd[doff + 3usize]; let l1: usize = bcd[doff + 4usize]
        let o2: usize = bcd[doff + 5usize]; let l2: usize = bcd[doff + 6usize]
        if l0 > 0usize { copy_pure(dst, body_start + (buf_off[k] as usize), src, o0, l0) }
        k = k + 1usize
        if k >= 96usize { return 0usize }
        if l1 > 0usize { copy_pure(dst, body_start + (buf_off[k] as usize), src, o1, l1) }
        k = k + 1usize
        if col_type[ci] == COL_UTF8 {
          if k >= 96usize { return 0usize }
          if l2 > 0usize { copy_pure(dst, body_start + (buf_off[k] as usize), src, o2, l2) }
          k = k + 1usize
        }
      }
      r_blk_off[bi] = msg_start as i64
      r_blk_meta[bi] = meta_tot as i32
      r_blk_body[bi] = cur_b as i64
      pos = body_start + cur_b
    }

    pos = pos + write_arrow_eos(dst, pos)
    if to_file {
      pos = pos + write_arrow_footer(
        dst, pos, ncols, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
        n_dicts, d_blk_off, d_blk_meta, d_blk_body,
        n_batches, r_blk_off, r_blk_meta, r_blk_body
      )
    }
    let _unused: usize = src_len
    pos
  }
}

// ============================================================================
// 8. Deterministic Dataset Generators (Orders & Customers) -> Arrow IPC File/Stream
// ============================================================================

fn append_name(pool: &mut [u8], cur: usize, s: str, noff: &mut [usize], nlen: &mut [usize], ci: usize) -> usize {
  let l: usize = s.len()
  for i in 0usize..l { pool[cur + i] = str_byte(s, i) }
  noff[ci] = cur
  nlen[ci] = l
  cur + l
}

fn setup_orders_schema(
  col_type: &mut [u8], col_null: &mut [u8], col_dict_id: &mut [i64],
  name_pool: &mut [u8], name_off: &mut [usize], name_len: &mut [usize]
) -> usize
  requires col_type.len() >= 6usize && col_null.len() >= 6usize && col_dict_id.len() >= 6usize && name_off.len() >= 6usize && name_len.len() >= 6usize
{
  let mut p: usize = 0usize
  p = append_name(name_pool, p, "order_id", name_off, name_len, 0usize)
  col_type[0usize] = COL_INT64; col_null[0usize] = 1u8; col_dict_id[0usize] = -1i64
  p = append_name(name_pool, p, "cust_id", name_off, name_len, 1usize)
  col_type[1usize] = COL_INT64; col_null[1usize] = 1u8; col_dict_id[1usize] = -1i64
  p = append_name(name_pool, p, "amount", name_off, name_len, 2usize)
  col_type[2usize] = COL_FLOAT64; col_null[2usize] = 1u8; col_dict_id[2usize] = -1i64
  p = append_name(name_pool, p, "priority", name_off, name_len, 3usize)
  col_type[3usize] = COL_BOOL; col_null[3usize] = 1u8; col_dict_id[3usize] = -1i64
  p = append_name(name_pool, p, "category", name_off, name_len, 4usize)
  col_type[4usize] = COL_DICT_UTF8; col_null[4usize] = 1u8; col_dict_id[4usize] = 0i64
  let _p2: usize = append_name(name_pool, p, "note", name_off, name_len, 5usize)
  col_type[5usize] = COL_UTF8; col_null[5usize] = 1u8; col_dict_id[5usize] = -1i64
  6usize
}

fn setup_customers_schema(
  col_type: &mut [u8], col_null: &mut [u8], col_dict_id: &mut [i64],
  name_pool: &mut [u8], name_off: &mut [usize], name_len: &mut [usize]
) -> usize
  requires col_type.len() >= 5usize && col_null.len() >= 5usize && col_dict_id.len() >= 5usize && name_off.len() >= 5usize && name_len.len() >= 5usize
{
  let mut p: usize = 0usize
  p = append_name(name_pool, p, "cust_id", name_off, name_len, 0usize)
  col_type[0usize] = COL_INT64; col_null[0usize] = 1u8; col_dict_id[0usize] = -1i64
  p = append_name(name_pool, p, "region", name_off, name_len, 1usize)
  col_type[1usize] = COL_DICT_UTF8; col_null[1usize] = 1u8; col_dict_id[1usize] = 1i64
  p = append_name(name_pool, p, "tier", name_off, name_len, 2usize)
  col_type[2usize] = COL_UTF8; col_null[2usize] = 1u8; col_dict_id[2usize] = -1i64
  p = append_name(name_pool, p, "active", name_off, name_len, 3usize)
  col_type[3usize] = COL_BOOL; col_null[3usize] = 1u8; col_dict_id[3usize] = -1i64
  let _p2: usize = append_name(name_pool, p, "discount", name_off, name_len, 4usize)
  col_type[4usize] = COL_FLOAT64; col_null[4usize] = 1u8; col_dict_id[4usize] = -1i64
  5usize
}

fn note_str_len(k: usize) -> usize {
  // Packed 3-bit lengths for codes 0..7: 2,4,3,4,3,3,0,3
  ((6404322u32 >> (((k & 7usize) * 3usize) as u32)) & 7u32) as usize
}

fn write_note_str(dst: &mut [u8], off: usize, k: usize) -> usize
  requires dst.len() >= off + 4usize
{
  if k == 0usize { dst[off] = 111u8; dst[off + 1usize] = 107u8; return 2usize }
  if k == 1usize { dst[off] = 114u8; dst[off + 1usize] = 117u8; dst[off + 2usize] = 115u8; dst[off + 3usize] = 104u8; return 4usize }
  if k == 2usize { dst[off] = 118u8; dst[off + 1usize] = 105u8; dst[off + 2usize] = 112u8; return 3usize }
  if k == 3usize { dst[off] = 104u8; dst[off + 1usize] = 111u8; dst[off + 2usize] = 108u8; dst[off + 3usize] = 100u8; return 4usize }
  if k == 4usize { dst[off] = 119u8; dst[off + 1usize] = 101u8; dst[off + 2usize] = 98u8; return 3usize }
  if k == 5usize { dst[off] = 97u8; dst[off + 1usize] = 112u8; dst[off + 2usize] = 112u8; return 3usize }
  if k == 6usize { return 0usize }
  dst[off] = 98u8; dst[off + 1usize] = 50u8; dst[off + 2usize] = 98u8; 3usize
}

fn write_std_dict_msg(
  dst: &mut [u8], msg_start: usize, dict_id: i64, n_ent: usize,
  p0: u8, p1: u8, p2: u8,
  out_meta: &mut [usize], out_body: &mut [usize]
) -> usize
  requires out_meta.len() >= 1usize && out_body.len() >= 1usize
{
  region dr {
    let off_len: usize = (n_ent + 1usize) * 4usize
    let dat_len: usize = n_ent * 6usize
    let mut buf_off = alloc<i64>(3usize) in dr
    let mut buf_len = alloc<i64>(3usize) in dr
    let mut cur: usize = 0usize
    buf_off[0usize] = 0i64; buf_len[0usize] = 0i64
    buf_off[1usize] = cur as i64; buf_len[1usize] = off_len as i64
    cur = align_up(cur + off_len, 64usize)
    buf_off[2usize] = cur as i64; buf_len[2usize] = dat_len as i64
    cur = align_up(cur + dat_len, 64usize)
    let mut nl = alloc<i64>(1usize) in dr; nl[0usize] = n_ent as i64
    let mut nn = alloc<i64>(1usize) in dr; nn[0usize] = 0i64
    let meta_tot: usize = write_encap_dict_msg(
      dst, msg_start, true, dict_id, cur as i64, n_ent as i64, nl, nn, 3usize, buf_off, buf_len
    )
    let bs: usize = msg_start + meta_tot
    zero_pure(dst, bs, cur)
    let o_base: usize = bs + (buf_off[1usize] as usize)
    let d_base: usize = bs + (buf_off[2usize] as usize)
    for i in 0usize..n_ent {
      write_i32_le(dst, o_base + (i * 4usize), (i * 6usize) as i32)
      let p: usize = d_base + (i * 6usize)
      dst[p] = p0; dst[p + 1usize] = p1; dst[p + 2usize] = p2; dst[p + 3usize] = 95u8
      dst[p + 4usize] = (48usize + (i / 10usize)) as u8
      dst[p + 5usize] = (48usize + (i % 10usize)) as u8
    }
    write_i32_le(dst, o_base + (n_ent * 4usize), dat_len as i32)
    out_meta[0usize] = meta_tot
    out_body[0usize] = cur
    meta_tot + cur
  }
}

fn orders_batch_body_size(n_rows: usize, note_bytes: usize) -> usize {
  let bm_len: usize = (n_rows + 7usize) / 8usize
  let bm_al: usize = align_up(bm_len, 64usize)
  let i64_al: usize = align_up(n_rows << 3usize, 64usize)
  let i32_al: usize = align_up(n_rows << 2usize, 64usize)
  let off_al: usize = align_up((n_rows + 1usize) << 2usize, 64usize)
  let dat_al: usize = align_up(note_bytes, 64usize)
  // 6 columns:
  // 0: order_id (bm + i64)
  // 1: cust_id  (bm + i64)
  // 2: amount   (bm + f64)
  // 3: priority (bm + bool_bm)
  // 4: category (bm + i32)
  // 5: note     (bm + off + dat)
  (bm_al * 7usize) + (i64_al * 3usize) + i32_al + off_al + dat_al
}

fn pack_bitmap_branchless(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n_rows: usize) -> usize {
  let full_bytes: usize = n_rows / 8usize
  let mut by: usize = 0usize
  let mut valid: usize = 0usize
  if full_bytes > 0usize {
    let mut db = &mut dst[doff..(doff + full_bytes)]
    let sb = &src[soff..(soff + (full_bytes << 3usize))]
    while by < full_bytes {
      let rb: usize = by << 3usize
      let s = &sb[rb..(rb + 8usize)]
      let b0: u8 = s[0usize]
      let b1: u8 = s[1usize]
      let b2: u8 = s[2usize]
      let b3: u8 = s[3usize]
      let b4: u8 = s[4usize]
      let b5: u8 = s[5usize]
      let b6: u8 = s[6usize]
      let b7: u8 = s[7usize]
      valid = valid + ((b0 + b1 + b2 + b3 + b4 + b5 + b6 + b7) as usize)
      db[by] = b0 | (b1 << 1u8) | (b2 << 2u8) | (b3 << 3u8) |
               (b4 << 4u8) | (b5 << 5u8) | (b6 << 6u8) | (b7 << 7u8)
      by = by + 1usize
    }
  }
  let rem: usize = n_rows & 7usize
  if rem > 0usize {
    let rb: usize = soff + (full_bytes << 3usize)
    let mut m: u8 = 0u8
    let mut k: usize = 0usize
    while k < rem {
      let v: u8 = src[rb + k]
      valid = valid + (v as usize)
      m = m | (v << (k as u8))
      k = k + 1usize
    }
    dst[doff + full_bytes] = m
  }
  n_rows - valid
}

// Writes one orders RecordBatch from pre-generated columnar source slices (100% par-for safe!).
fn copy_i64_col_le(dst: &mut [u8], doff: usize, src: &[i64], soff: usize, n: usize) -> () {
  if n == 0usize { return }
  let mut d = &mut dst[doff..(doff + (n << 3usize))]
  let s = &src[soff..(soff + n)]
  for li in 0usize..n { write_i64_le(d, li << 3usize, s[li]) }
}

fn copy_f64_col_le(dst: &mut [u8], doff: usize, src: &[f64], soff: usize, n: usize) -> () {
  if n == 0usize { return }
  let mut d = &mut dst[doff..(doff + (n << 3usize))]
  let s = &src[soff..(soff + n)]
  for li in 0usize..n { write_f64_le(d, li << 3usize, s[li]) }
}

fn copy_i32_col_le(dst: &mut [u8], doff: usize, src: &[i32], soff: usize, n: usize) -> () {
  if n == 0usize { return }
  let mut d = &mut dst[doff..(doff + (n << 2usize))]
  let s = &src[soff..(soff + n)]
  for li in 0usize..n { write_i32_le(d, li << 2usize, s[li]) }
}

fn encode_orders_batch_from_src(
  dst: &mut [u8], msg_start: usize,
  row_start: usize, n_rows: usize,
  src_oid: &[i64], src_cid: &[i64], src_amt: &[f64],
  src_prio_bits: &[u8], src_cat: &[i32],
  src_note_code: &[u8],
  src_v_oid: &[u8], src_v_cid: &[u8], src_v_amt: &[u8],
  src_v_prio: &[u8], src_v_cat: &[u8], src_v_note: &[u8],
  note_bytes: usize, uniform_body_sz: usize, copy_typed: bool,
  out_meta: &mut [i32], out_body: &mut [i64], bi: usize
) -> () {
  let bm_len: usize = (n_rows + 7usize) / 8usize
  let bm_al: usize = align_up(bm_len, 64usize)
  let i64_len: usize = n_rows * 8usize
  let i64_al: usize = align_up(i64_len, 64usize)
  let i32_len: usize = n_rows << 2usize
  let i32_al: usize = align_up(i32_len, 64usize)
  let off_len: usize = if n_rows == 0usize { 0usize } else { (n_rows + 1usize) << 2usize }
  let off_al: usize = align_up(off_len, 64usize)
  let dat_al: usize = align_up(note_bytes, 64usize)

  region er {
    let mut buf_off = alloc<i64>(13usize) in er
    let mut buf_len = alloc<i64>(13usize) in er
    let mut cur: usize = 0usize
    buf_off[0usize] = cur as i64; buf_len[0usize] = bm_len as i64; cur = cur + bm_al
    buf_off[1usize] = cur as i64; buf_len[1usize] = i64_len as i64; cur = cur + i64_al
    buf_off[2usize] = cur as i64; buf_len[2usize] = bm_len as i64; cur = cur + bm_al
    buf_off[3usize] = cur as i64; buf_len[3usize] = i64_len as i64; cur = cur + i64_al
    buf_off[4usize] = cur as i64; buf_len[4usize] = bm_len as i64; cur = cur + bm_al
    buf_off[5usize] = cur as i64; buf_len[5usize] = i64_len as i64; cur = cur + i64_al
    buf_off[6usize] = cur as i64; buf_len[6usize] = bm_len as i64; cur = cur + bm_al
    buf_off[7usize] = cur as i64; buf_len[7usize] = bm_len as i64; cur = cur + bm_al
    buf_off[8usize] = cur as i64; buf_len[8usize] = bm_len as i64; cur = cur + bm_al
    buf_off[9usize] = cur as i64; buf_len[9usize] = i32_len as i64; cur = cur + i32_al
    buf_off[10usize] = cur as i64; buf_len[10usize] = bm_len as i64; cur = cur + bm_al
    buf_off[11usize] = cur as i64; buf_len[11usize] = off_len as i64; cur = cur + off_al
    buf_off[12usize] = cur as i64; buf_len[12usize] = note_bytes as i64; cur = cur + dat_al

    let bs: usize = msg_start + ORDERS_RB_META_SZ
    let o_v0: usize = bs + (buf_off[0usize] as usize)
    let o_d0: usize = bs + (buf_off[1usize] as usize)
    let o_v1: usize = bs + (buf_off[2usize] as usize)
    let o_d1: usize = bs + (buf_off[3usize] as usize)
    let o_v2: usize = bs + (buf_off[4usize] as usize)
    let o_d2: usize = bs + (buf_off[5usize] as usize)
    let o_v3: usize = bs + (buf_off[6usize] as usize)
    let o_d3: usize = bs + (buf_off[7usize] as usize)
    let o_v4: usize = bs + (buf_off[8usize] as usize)
    let o_d4: usize = bs + (buf_off[9usize] as usize)
    let o_v5: usize = bs + (buf_off[10usize] as usize)
    let o_of5: usize = bs + (buf_off[11usize] as usize)
    let o_dt5: usize = bs + (buf_off[12usize] as usize)

    if bm_al > bm_len {
      zero_pure(dst, o_v0 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_v1 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_v2 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_v3 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_d3 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_v4 + bm_len, bm_al - bm_len)
      zero_pure(dst, o_v5 + bm_len, bm_al - bm_len)
    }
    if i64_al > i64_len {
      zero_pure(dst, o_d0 + i64_len, i64_al - i64_len)
      zero_pure(dst, o_d1 + i64_len, i64_al - i64_len)
      zero_pure(dst, o_d2 + i64_len, i64_al - i64_len)
    }
    if i32_al > i32_len { zero_pure(dst, o_d4 + i32_len, i32_al - i32_len) }
    if off_al > off_len { zero_pure(dst, o_of5 + off_len, off_al - off_len) }
    if dat_al > note_bytes { zero_pure(dst, o_dt5 + note_bytes, dat_al - note_bytes) }

    // Pass 1: Branchless per-column bitmap packing + SWAR null counts (1 stream at a time, 0 branch mispredictions!)
    let n0: usize = pack_bitmap_branchless(dst, o_v0, src_v_oid, row_start, n_rows)
    let n1: usize = pack_bitmap_branchless(dst, o_v1, src_v_cid, row_start, n_rows)
    let n2: usize = pack_bitmap_branchless(dst, o_v2, src_v_amt, row_start, n_rows)
    let n3: usize = pack_bitmap_branchless(dst, o_v3, src_v_prio, row_start, n_rows)
    let _np: usize = pack_bitmap_branchless(dst, o_d3, src_prio_bits, row_start, n_rows)
    let n4: usize = pack_bitmap_branchless(dst, o_v4, src_v_cat, row_start, n_rows)
    let n5: usize = pack_bitmap_branchless(dst, o_v5, src_v_note, row_start, n_rows)

    // Pass 2..6: Dedicated contiguous column-by-column payload loops (1 stream at a time!)
    if copy_typed {
      copy_i64_col_le(dst, o_d0, src_oid, row_start, n_rows)
      copy_i64_col_le(dst, o_d1, src_cid, row_start, n_rows)
      copy_f64_col_le(dst, o_d2, src_amt, row_start, n_rows)
      copy_i32_col_le(dst, o_d4, src_cat, row_start, n_rows)
    }
    let mut str_p: usize = 0usize
    for li in 0usize..n_rows {
      let ri: usize = row_start + li
      write_i32_le(dst, o_of5 + (li << 2usize), str_p as i32)
      if src_v_note[ri] != 0u8 {
        let k: usize = src_note_code[ri] as usize
        let sl: usize = note_str_len(k)
        if sl > 0usize && str_p + 4usize <= dat_al {
          let w: u32 =
            if k == 0usize { 27503u32 }
            else if k == 1usize { 1752397170u32 }
            else if k == 2usize { 7367030u32 }
            else if k == 3usize { 1684828008u32 }
            else if k == 4usize { 6448503u32 }
            else if k == 5usize { 7368801u32 }
            else { 6435426u32 }
          write_u32_le(dst, o_dt5 + str_p, w)
          str_p = str_p + sl
        } else if o_dt5 + str_p + 4usize <= dst.len() {
          str_p = str_p + write_note_str(dst, o_dt5 + str_p, k)
        }
      }
    }
    if n_rows > 0usize {
      write_i32_le(dst, o_of5 + (n_rows << 2usize), str_p as i32)
    }

    let pad_body_sz: usize = if uniform_body_sz > cur { uniform_body_sz } else { cur }
    if pad_body_sz > cur {
      zero_pure(dst, bs + cur, pad_body_sz - cur)
    }

    let mut node_len = alloc<i64>(6usize) in er
    let mut node_null = alloc<i64>(6usize) in er
    for c in 0usize..6usize { node_len[c] = n_rows as i64 }
    node_null[0usize] = n0 as i64; node_null[1usize] = n1 as i64; node_null[2usize] = n2 as i64
    node_null[3usize] = n3 as i64; node_null[4usize] = n4 as i64; node_null[5usize] = n5 as i64

    let written_meta: usize = write_encap_rb_msg(
      dst, msg_start, true, pad_body_sz as i64, n_rows as i64,
      6usize, node_len, node_null, 13usize, buf_off, buf_len
    )
    if written_meta < ORDERS_RB_META_SZ {
      zero_pure(dst, msg_start + written_meta, ORDERS_RB_META_SZ - written_meta)
      write_i32_le(dst, msg_start + 4usize, (ORDERS_RB_META_SZ - 8usize) as i32)
    }
    out_meta[bi] = ORDERS_RB_META_SZ as i32
    out_body[bi] = pad_body_sz as i64
  }
}

// Populates deterministic source columnar arrays for orders (parallelizable in 15c or fast in 1c).
fn fill_orders_source(
  n_rows: usize, n_cust: usize, seed: u64,
  oid: &mut [i64], cid: &mut [i64], amt: &mut [f64],
  prio_bits: &mut [u8], cat: &mut [i32], note_code: &mut [u8],
  v_oid: &mut [u8], v_cid: &mut [u8], v_amt: &mut [u8],
  v_prio: &mut [u8], v_cat: &mut [u8], v_note: &mut [u8],
  r_start: usize, r_end: usize
) -> () {
  let cid_mod: u32 = (n_cust + (n_cust >> 4usize) + 1usize) as u32
  let mut r: usize = r_start
  while r < r_end {
    let x: u32 = row_mix32(r as u64, seed)
    let x2: u32 = lcg32(x)
    oid[r] = (r + 1usize) as i64
    v_oid[r] = if (x & 63u32) != 0u32 { 1u8 } else { 0u8 }
    cid[r] = (((x >> 6u32) % cid_mod) + 1u32) as i64
    v_cid[r] = if ((x >> 2u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
    amt[r] = (((x2 & 4095u32) + 1u32) as f64) * 0.25f64
    v_amt[r] = if ((x2 >> 12u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
    prio_bits[r] = ((x2 >> 17u32) & 1u32) as u8
    v_prio[r] = if ((x2 >> 18u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
    cat[r] = ((x2 >> 23u32) & 31u32) as i32
    v_cat[r] = if ((x2 >> 28u32) & 15u32) != 0u32 { 1u8 } else { 0u8 }
    note_code[r] = ((x >> 24u32) & 7u32) as u8
    v_note[r] = if ((x >> 27u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
    r = r + 1usize
  }
  let _u: usize = n_rows
}

// Writes customers Arrow IPC File or Stream into dst. Returns total bytes written.
fn write_customers_ipc(dst: &mut [u8], n_cust: usize, to_file: bool, seed: u64) -> usize
  requires dst.len() >= 8usize
{
  region cr {
    let mut col_type = alloc<u8>(32usize) in cr
    let mut col_null = alloc<u8>(32usize) in cr
    let mut col_dict_id = alloc<i64>(32usize) in cr
    let mut name_pool = alloc<u8>(256usize) in cr
    let mut name_off = alloc<usize>(32usize) in cr
    let mut name_len = alloc<usize>(32usize) in cr
    let _ncols: usize = setup_customers_schema(col_type, col_null, col_dict_id, name_pool, name_off, name_len)

    let mut pos: usize = 0usize
    if to_file { pos = write_arrow_magic_hdr(dst) }
    pos = pos + write_encap_schema_msg(
      dst, pos, true, 5usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len
    )

    let mut d_meta = alloc<usize>(1usize) in cr
    let mut d_body = alloc<usize>(1usize) in cr
    let d_start: usize = pos
    pos = pos + write_std_dict_msg(dst, d_start, 1i64, 16usize, 114u8, 101u8, 103u8, d_meta, d_body)

    let mut d_blk_off = alloc<i64>(1usize) in cr; d_blk_off[0usize] = d_start as i64
    let mut d_blk_meta = alloc<i32>(1usize) in cr; d_blk_meta[0usize] = d_meta[0usize] as i32
    let mut d_blk_body = alloc<i64>(1usize) in cr; d_blk_body[0usize] = d_body[0usize] as i64

    // Precompute tier total string bytes
    let mut tier_bytes: usize = 0usize
    for c in 0usize..n_cust {
      let cx: u32 = row_mix32(c as u64, seed ^ 999983u64)
      if ((cx >> 16u32) & 31u32) != 0u32 {
        let tk: u32 = (cx >> 14u32) & 3u32
        tier_bytes = tier_bytes + (if tk == 0u32 { 6usize } else if tk == 1u32 { 6usize } else if tk == 2u32 { 4usize } else { 8usize })
      }
    }

    let bm_len: usize = (n_cust + 7usize) / 8usize
    let bm_al: usize = align_up(bm_len, 64usize)
    let i64_len: usize = n_cust << 3usize
    let i64_al: usize = align_up(i64_len, 64usize)
    let i32_len: usize = n_cust << 2usize
    let i32_al: usize = align_up(i32_len, 64usize)
    let off_len: usize = if n_cust == 0usize { 0usize } else { (n_cust + 1usize) << 2usize }
    let off_al: usize = align_up(off_len, 64usize)
    let dat_al: usize = align_up(tier_bytes, 64usize)

    let mut buf_off = alloc<i64>(11usize) in cr
    let mut buf_len = alloc<i64>(11usize) in cr
    let mut cur: usize = 0usize
    // 0: cust_id (bm + i64)
    buf_off[0usize] = cur as i64; buf_len[0usize] = bm_len as i64; cur = cur + bm_al
    buf_off[1usize] = cur as i64; buf_len[1usize] = i64_len as i64; cur = cur + i64_al
    // 1: region (bm + i32)
    buf_off[2usize] = cur as i64; buf_len[2usize] = bm_len as i64; cur = cur + bm_al
    buf_off[3usize] = cur as i64; buf_len[3usize] = i32_len as i64; cur = cur + i32_al
    // 2: tier (bm + off + dat)
    buf_off[4usize] = cur as i64; buf_len[4usize] = bm_len as i64; cur = cur + bm_al
    buf_off[5usize] = cur as i64; buf_len[5usize] = off_len as i64; cur = cur + off_al
    buf_off[6usize] = cur as i64; buf_len[6usize] = tier_bytes as i64; cur = cur + dat_al
    // 3: active (bm + bool_bm)
    buf_off[7usize] = cur as i64; buf_len[7usize] = bm_len as i64; cur = cur + bm_al
    buf_off[8usize] = cur as i64; buf_len[8usize] = bm_len as i64; cur = cur + bm_al
    // 4: discount (bm + f64)
    buf_off[9usize] = cur as i64; buf_len[9usize] = bm_len as i64; cur = cur + bm_al
    buf_off[10usize] = cur as i64; buf_len[10usize] = i64_len as i64; cur = cur + i64_al

    let rb_start: usize = pos
    // Reserve 384 bytes for header then fill exact null counts
    let rb_meta_sz: usize = 384usize
    let bs: usize = rb_start + rb_meta_sz
    zero_pure(dst, bs, cur)

    let o_v0: usize = bs + (buf_off[0usize] as usize)
    let o_d0: usize = bs + (buf_off[1usize] as usize)
    let o_v1: usize = bs + (buf_off[2usize] as usize)
    let o_d1: usize = bs + (buf_off[3usize] as usize)
    let o_v2: usize = bs + (buf_off[4usize] as usize)
    let o_of2: usize = bs + (buf_off[5usize] as usize)
    let o_dt2: usize = bs + (buf_off[6usize] as usize)
    let o_v3: usize = bs + (buf_off[7usize] as usize)
    let o_d3: usize = bs + (buf_off[8usize] as usize)
    let o_v4: usize = bs + (buf_off[9usize] as usize)
    let o_d4: usize = bs + (buf_off[10usize] as usize)

    let mut n0: usize = 0usize; let mut n1: usize = 0usize; let mut n2: usize = 0usize
    let mut n3: usize = 0usize; let mut n4: usize = 0usize
    let mut sp: usize = 0usize
    for c in 0usize..n_cust {
      let cx: u32 = row_mix32(c as u64, seed ^ 999983u64)
      let bi: usize = c / 8usize
      let bit: u8 = (1u32 << ((c & 7usize) as u32)) as u8

      write_i64_le(dst, o_d0 + (c << 3usize), (c + 1usize) as i64)
      if (cx & 63u32) != 0u32 { dst[o_v0 + bi] = dst[o_v0 + bi] | bit } else { n0 = n0 + 1usize }

      write_i32_le(dst, o_d1 + (c << 2usize), ((cx >> 6u32) & 15u32) as i32)
      if ((cx >> 10u32) & 15u32) != 0u32 { dst[o_v1 + bi] = dst[o_v1 + bi] | bit } else { n1 = n1 + 1usize }

      write_i32_le(dst, o_of2 + (c << 2usize), sp as i32)
      if ((cx >> 16u32) & 31u32) != 0u32 {
        dst[o_v2 + bi] = dst[o_v2 + bi] | bit
        let tk: u32 = (cx >> 14u32) & 3u32
        let ts: str = if tk == 0u32 { "BRONZE" } else if tk == 1u32 { "SILVER" } else if tk == 2u32 { "GOLD" } else { "PLATINUM" }
        for k in 0usize..ts.len() { dst[o_dt2 + sp + k] = str_byte(ts, k) }
        sp = sp + ts.len()
      } else {
        n2 = n2 + 1usize
      }

      if ((cx >> 21u32) & 3u32) != 0u32 { dst[o_d3 + bi] = dst[o_d3 + bi] | bit }
      if ((cx >> 23u32) & 31u32) != 0u32 { dst[o_v3 + bi] = dst[o_v3 + bi] | bit } else { n3 = n3 + 1usize }

      let disc: f64 = (((cx >> 28u32) & 3u32) as f64) * 0.0625f64
      write_f64_le(dst, o_d4 + (c << 3usize), disc)
      if ((cx >> 19u32) & 15u32) != 0u32 { dst[o_v4 + bi] = dst[o_v4 + bi] | bit } else { n4 = n4 + 1usize }
    }
    if n_cust > 0usize {
      write_i32_le(dst, o_of2 + (n_cust << 2usize), sp as i32)
    }

    let mut nl = alloc<i64>(5usize) in cr
    for c in 0usize..5usize { nl[c] = n_cust as i64 }
    let mut nn = alloc<i64>(5usize) in cr
    nn[0usize] = n0 as i64; nn[1usize] = n1 as i64; nn[2usize] = n2 as i64; nn[3usize] = n3 as i64; nn[4usize] = n4 as i64
    let wmeta: usize = write_encap_rb_msg(
      dst, rb_start, true, cur as i64, n_cust as i64,
      5usize, nl, nn, 11usize, buf_off, buf_len
    )
    if wmeta < rb_meta_sz {
      zero_pure(dst, rb_start + wmeta, rb_meta_sz - wmeta)
      write_i32_le(dst, rb_start + 4usize, (rb_meta_sz - 8usize) as i32)
    }
    let mut r_blk_off = alloc<i64>(1usize) in cr; r_blk_off[0usize] = rb_start as i64
    let mut r_blk_meta = alloc<i32>(1usize) in cr; r_blk_meta[0usize] = rb_meta_sz as i32
    let mut r_blk_body = alloc<i64>(1usize) in cr; r_blk_body[0usize] = cur as i64

    pos = bs + cur
    pos = pos + write_arrow_eos(dst, pos)
    if to_file {
      pos = pos + write_arrow_footer(
        dst, pos, 5usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
        1usize, d_blk_off, d_blk_meta, d_blk_body,
        1usize, r_blk_off, r_blk_meta, r_blk_body
      )
    }
    pos
  }
}

// Writes multi-batch orders Arrow IPC File or Stream from pre-generated source arrays (1c or 15c!).
fn write_orders_ipc_from_src(
  dst: &mut [u8],
  n_rows: usize, n_batches: usize, to_file: bool, jobs: usize,
  src_oid: &[i64], src_cid: &[i64], src_amt: &[f64],
  src_prio_bits: &[u8], src_cat: &[i32], src_note_code: &[u8],
  src_v_oid: &[u8], src_v_cid: &[u8], src_v_amt: &[u8],
  src_v_prio: &[u8], src_v_cat: &[u8], src_v_note: &[u8]
) -> usize
  requires dst.len() >= 8usize
{
  region wr {
    let mut col_type = alloc<u8>(32usize) in wr
    let mut col_null = alloc<u8>(32usize) in wr
    let mut col_dict_id = alloc<i64>(32usize) in wr
    let mut name_pool = alloc<u8>(256usize) in wr
    let mut name_off = alloc<usize>(32usize) in wr
    let mut name_len = alloc<usize>(32usize) in wr
    let _ncols: usize = setup_orders_schema(col_type, col_null, col_dict_id, name_pool, name_off, name_len)

    let mut pos: usize = 0usize
    if to_file { pos = write_arrow_magic_hdr(dst) }
    pos = pos + write_encap_schema_msg(
      dst, pos, true, 6usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len
    )

    let mut d_meta = alloc<usize>(1usize) in wr
    let mut d_body = alloc<usize>(1usize) in wr
    let d_start: usize = pos
    pos = pos + write_std_dict_msg(dst, d_start, 0i64, 32usize, 99u8, 97u8, 116u8, d_meta, d_body)
    let mut d_blk_off = alloc<i64>(1usize) in wr; d_blk_off[0usize] = d_start as i64
    let mut d_blk_meta = alloc<i32>(1usize) in wr; d_blk_meta[0usize] = d_meta[0usize] as i32
    let mut d_blk_body = alloc<i64>(1usize) in wr; d_blk_body[0usize] = d_body[0usize] as i64

    let mut b_rstart = alloc<usize>(n_batches) in wr
    let mut b_rcnt = alloc<usize>(n_batches) in wr
    let mut b_nbytes = alloc<usize>(n_batches) in wr
    let mut b_mstart = alloc<usize>(n_batches) in wr
    let mut r_blk_off = alloc<i64>(n_batches) in wr
    let mut r_blk_meta = alloc<i32>(n_batches) in wr
    let mut r_blk_body = alloc<i64>(n_batches) in wr

    for bi in 0usize..n_batches {
      let rs: usize = (bi * n_rows) / n_batches
      let re: usize = ((bi + 1usize) * n_rows) / n_batches
      b_rstart[bi] = rs
      b_rcnt[bi] = re - rs
    }

    // Count note string bytes per batch (parallel in 15c!)
    if jobs <= 1usize || n_batches <= 1usize {
      for bi in 0usize..n_batches {
        let rs: usize = b_rstart[bi]
        let nr: usize = b_rcnt[bi]
        let mut tot: usize = 0usize
        for k in 0usize..nr {
          let ri: usize = rs + k
          if src_v_note[ri] != 0u8 { tot = tot + note_str_len(src_note_code[ri] as usize) }
        }
        b_nbytes[bi] = tot
      }
    } else {
      #tile(120)
      par for bi in 0usize..n_batches {
        let rs: usize = b_rstart[bi]
        let nr: usize = b_rcnt[bi]
        let mut tot: usize = 0usize
        for k in 0usize..nr {
          let ri: usize = rs + k
          if src_v_note[ri] != 0u8 { tot = tot + note_str_len(src_note_code[ri] as usize) }
        }
        b_nbytes[bi] = tot
      }
    }

    let mut max_body: usize = 0usize
    for bi in 0usize..n_batches {
      let bsz: usize = orders_batch_body_size(b_rcnt[bi], b_nbytes[bi])
      if bsz > max_body { max_body = bsz }
    }
    let uniform_body: usize = align_up(max_body, 64usize)
    let stride_rb: usize = ORDERS_RB_META_SZ + uniform_body
    let rb_start_all: usize = pos
    for bi in 0usize..n_batches {
      b_mstart[bi] = pos
      r_blk_off[bi] = pos as i64
      r_blk_meta[bi] = ORDERS_RB_META_SZ as i32
      r_blk_body[bi] = uniform_body as i64
      pos = pos + stride_rb
    }

    if jobs <= 1usize || n_batches <= 1usize {
      for bi in 0usize..n_batches {
        let nr: usize = b_rcnt[bi]
        let rs: usize = b_rstart[bi]
        let ms: usize = b_mstart[bi]
        encode_orders_batch_from_src(
          dst, ms, rs, nr,
          src_oid, src_cid, src_amt, src_prio_bits, src_cat, src_note_code,
          src_v_oid, src_v_cid, src_v_amt, src_v_prio, src_v_cat, src_v_note,
          b_nbytes[bi], uniform_body, false, r_blk_meta, r_blk_body, bi
        )
        if nr > 0usize {
          let bm_al: usize = align_up((nr + 7usize) / 8usize, 64usize)
          let i64_len: usize = nr * 8usize
          let i64_al: usize = align_up(i64_len, 64usize)
          let i32_len: usize = nr * 4usize
          let bs: usize = ms + ORDERS_RB_META_SZ
          let o_d0: usize = bs + bm_al
          let o_d1: usize = bs + (bm_al * 2usize) + i64_al
          let o_d2: usize = bs + (bm_al * 3usize) + (i64_al * 2usize)
          let o_d4: usize = bs + (bm_al * 6usize) + (i64_al * 3usize)
          for ri in 0usize..nr {
            write_i64_le(dst, o_d0 + ri * 8usize, src_oid[rs + ri])
            write_i64_le(dst, o_d1 + ri * 8usize, src_cid[rs + ri])
            write_f64_le(dst, o_d2 + ri * 8usize, src_amt[rs + ri])
            write_i32_le(dst, o_d4 + ri * 4usize, src_cat[rs + ri])
          }
        }
      }
    } else {
      let mut rb_area = &mut dst[rb_start_all..(rb_start_all + (n_batches * stride_rb))]
      #tile(120)
      #tile(120)
      par for bi in 0usize..n_batches {
        region loc {
          let mut loc_m = alloc<i32>(1usize) in loc
          let mut loc_b = alloc<i64>(1usize) in loc
          let base: usize = bi * stride_rb
          let mut chunk = &mut rb_area[base..(base + stride_rb)]
          encode_orders_batch_from_src(
            chunk, 0usize, b_rstart[bi], b_rcnt[bi],
            src_oid, src_cid, src_amt, src_prio_bits, src_cat, src_note_code,
            src_v_oid, src_v_cid, src_v_amt, src_v_prio, src_v_cat, src_v_note,
            b_nbytes[bi], uniform_body, true, loc_m, loc_b, 0usize
          )
        }
      }
    }

    pos = pos + write_arrow_eos(dst, pos)
    if to_file {
      pos = pos + write_arrow_footer(
        dst, pos, 6usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
        1usize, d_blk_off, d_blk_meta, d_blk_body,
        n_batches, r_blk_off, r_blk_meta, r_blk_body
      )
    }
    pos
  }
}

// ============================================================================
// 9. Vectorized Query Engine: Validity-Aware Filter + Hash-Join + Group-By
// ============================================================================

const F64_POS_INF_BITS: u64 = 9218868437227405312u64
const F64_NEG_INF_BITS: u64 = 18442240474082181120u64

fn ht_hash_i64(k: i64, shift: u64) -> usize {
  (wrapping_mul(k as u64, 11400714819323198485u64) >> shift) as usize
}

// Finds column index by name & expected type. Returns -1 if not found.
fn find_col(
  ncols: usize, col_type: &[u8], name_pool: &[u8], name_off: &[usize], name_len: &[usize],
  want_name: str, want_type: u8
) -> i32 {
  for ci in 0usize..ncols {
    if col_type[ci] == want_type && slice_eq_str(name_pool, name_off[ci], name_len[ci], want_name) {
      return ci as i32
    }
  }
  -1i32
}

// Per-batch vectorized Filter + Hash-Join probe + Local Group-By (100% par-for safe!)
fn query_orders_batch_worker(
  o_buf: &[u8],
  bi: usize, n_rows: usize, bcd: &[usize],
  c_cid: usize, c_amt: usize, c_prio: usize, c_cat: usize,
  min_amount: f64,
  ht_keys: &[i64], ht_vals: &[i32], ht_mask: usize, ht_shift: u64,
  cust_reg: &[i32], cust_disc: &[f64], cust_dval: &[u8],
  n_reg_slots: usize, n_cat_slots: usize,
  g_rcnt: &mut [u64], g_vcnt: &mut [u64], g_sum: &mut [f64],
  g_min: &mut [f64], g_max: &mut [f64],
  g_base: usize,
  ctz_lut: &[u8],
  out_stats: &mut [u64], stat_idx: usize
) -> () {
  let ngroups: usize = n_reg_slots * n_cat_slots
  let pos_inf: f64 = bitcast_u64_f64(F64_POS_INF_BITS)
  let neg_inf: f64 = bitcast_u64_f64(F64_NEG_INF_BITS)
  for g in 0usize..ngroups {
    g_rcnt[g_base + g] = 0u64
    g_vcnt[g_base + g] = 0u64
    g_sum[g_base + g] = 0.0f64
    g_min[g_base + g] = pos_inf
    g_max[g_base + g] = neg_inf
  }
  if n_rows == 0usize {
    out_stats[stat_idx * 2usize] = 0u64
    out_stats[stat_idx * 2usize + 1usize] = 0u64
    return
  }

  let d_cid: usize = ((bi * 32usize) + c_cid) * 8usize
  let d_amt: usize = ((bi * 32usize) + c_amt) * 8usize
  let d_pri: usize = ((bi * 32usize) + c_prio) * 8usize
  let d_cat: usize = ((bi * 32usize) + c_cat) * 8usize

  let cid_voff: usize = bcd[d_cid + 1usize]; let cid_vlen: usize = bcd[d_cid + 2usize]; let cid_doff: usize = bcd[d_cid + 3usize]
  let amt_voff: usize = bcd[d_amt + 1usize]; let amt_vlen: usize = bcd[d_amt + 2usize]; let amt_doff: usize = bcd[d_amt + 3usize]
  let pri_voff: usize = bcd[d_pri + 1usize]; let pri_vlen: usize = bcd[d_pri + 2usize]; let pri_doff: usize = bcd[d_pri + 3usize]
  let cat_voff: usize = bcd[d_cat + 1usize]; let cat_vlen: usize = bcd[d_cat + 2usize]; let cat_doff: usize = bcd[d_cat + 3usize]

  let null_cat: usize = n_cat_slots - 1usize
  let null_reg: usize = n_reg_slots - 1usize
  let n_words: usize = (n_rows + 63usize) / 64usize
  let mut filtered: u64 = 0u64
  let mut joined: u64 = 0u64

  let amt_sl = &o_buf[amt_doff..(amt_doff + (n_rows << 3usize))]
  let cid_sl = &o_buf[cid_doff..(cid_doff + (n_rows << 3usize))]
  let cat_sl = &o_buf[cat_doff..(cat_doff + (n_rows << 2usize))]
  let full_words: usize = n_rows / 64usize
  let mut wi: usize = 0usize
  while wi < n_words {
    let bit_base: usize = wi << 6usize
    let is_full: bool = wi < full_words
    let full_mask: u64 = if is_full {
      18446744073709551615u64
    } else {
      (1u64 << ((n_rows - bit_base) as u64)) - 1u64
    }
    let w_av: u64 = if amt_vlen > 0usize {
      if is_full { read_u64_le(o_buf, amt_voff + (wi << 3usize)) } else { read_bitmap_word64(o_buf, amt_voff, wi, n_rows) }
    } else { full_mask }
    let w_pv: u64 = if pri_vlen > 0usize {
      if is_full { read_u64_le(o_buf, pri_voff + (wi << 3usize)) } else { read_bitmap_word64(o_buf, pri_voff, wi, n_rows) }
    } else { full_mask }
    let w_pb: u64 = if is_full { read_u64_le(o_buf, pri_doff + (wi << 3usize)) } else { read_bitmap_word64(o_buf, pri_doff, wi, n_rows) }
    // Validity-aware vectorized filter bitmask: amount IS NOT NULL AND priority == true
    let mut fmask: u64 = w_av & w_pv & w_pb
    if fmask != 0u64 {
      let w_cv: u64 = if cid_vlen > 0usize {
        if is_full { read_u64_le(o_buf, cid_voff + (wi << 3usize)) } else { read_bitmap_word64(o_buf, cid_voff, wi, n_rows) }
      } else { full_mask }
      let w_kv: u64 = if cat_vlen > 0usize {
        if is_full { read_u64_le(o_buf, cat_voff + (wi << 3usize)) } else { read_bitmap_word64(o_buf, cat_voff, wi, n_rows) }
      } else { full_mask }
      while fmask != 0u64 {
        let b: usize = ctz_u64_tbl(fmask, ctz_lut)
        fmask = fmask & (fmask - 1u64)
        let ri: usize = bit_base + b
        let av: f64 = read_f64_le(amt_sl, ri << 3usize)
        if av >= min_amount {
          filtered = filtered + 1u64
          // Hash-join probe only if orders.cust_id IS NOT NULL
          if ((w_cv >> (b as u64)) & 1u64) != 0u64 {
            let ck: i64 = read_i64_le(cid_sl, ri << 3usize)
            let mut slot: usize = ht_hash_i64(ck, ht_shift)
            let mut found_row: i32 = -1i32
            while true {
              let rv: i32 = ht_vals[slot]
              if rv < 0i32 { break }
              if ht_keys[slot] == ck {
                found_row = rv
                break
              }
              slot = (slot + 1usize) & ht_mask
            }
            if found_row >= 0i32 {
              joined = joined + 1u64
              let cr: usize = found_row as usize
              let r_id: i32 = cust_reg[cr]
              let reg_slot: usize = if r_id < 0i32 { null_reg } else { r_id as usize }
              let cat_slot: usize = if ((w_kv >> (b as u64)) & 1u64) != 0u64 {
                read_i32_le(cat_sl, ri << 2usize) as usize
              } else {
                null_cat
              }
              let gi: usize = g_base + (reg_slot * n_cat_slots) + cat_slot
              g_rcnt[gi] = g_rcnt[gi] + 1u64
              if cust_dval[cr] != 0u8 {
                let net: f64 = av * (1.0f64 - cust_disc[cr])
                g_vcnt[gi] = g_vcnt[gi] + 1u64
                g_sum[gi] = g_sum[gi] + net
                if net < g_min[gi] { g_min[gi] = net }
                if net > g_max[gi] { g_max[gi] = net }
              }
            }
          }
        }
      }
    }
    wi = wi + 1usize
  }
  out_stats[stat_idx * 2usize] = filtered
  out_stats[stat_idx * 2usize + 1usize] = joined
}

// Writes the Group-By query result table as a real Arrow IPC Stream (64-byte aligned buffers)
// and validates it back with arrow_read_ipc! Returns total stream bytes written.
fn write_result_ipc_stream(
  dst: &mut [u8],
  n_groups_out: usize,
  out_reg_id: &[i32], out_cat_id: &[i32],
  out_rcnt: &[i64], out_vcnt: &[i64],
  out_sum: &[f64], out_avg: &[f64], out_min: &[f64], out_max: &[f64],
  c_buf: &[u8], reg_off_base: usize, reg_dat_base: usize,
  o_buf: &[u8], cat_off_base: usize, cat_dat_base: usize
) -> usize
  requires out_reg_id.len() >= n_groups_out && out_cat_id.len() >= n_groups_out && out_rcnt.len() >= n_groups_out && out_vcnt.len() >= n_groups_out && out_sum.len() >= n_groups_out && out_avg.len() >= n_groups_out && out_min.len() >= n_groups_out && out_max.len() >= n_groups_out
{
  region sr {
    let mut col_type = alloc<u8>(32usize) in sr
    let mut col_null = alloc<u8>(32usize) in sr
    let mut col_dict_id = alloc<i64>(32usize) in sr
    let mut name_pool = alloc<u8>(256usize) in sr
    let mut name_off = alloc<usize>(32usize) in sr
    let mut name_len = alloc<usize>(32usize) in sr

    let mut p: usize = 0usize
    p = append_name(name_pool, p, "region", name_off, name_len, 0usize); col_type[0usize] = COL_UTF8; col_null[0usize] = 1u8; col_dict_id[0usize] = -1i64
    p = append_name(name_pool, p, "category", name_off, name_len, 1usize); col_type[1usize] = COL_UTF8; col_null[1usize] = 1u8; col_dict_id[1usize] = -1i64
    p = append_name(name_pool, p, "row_count", name_off, name_len, 2usize); col_type[2usize] = COL_INT64; col_null[2usize] = 0u8; col_dict_id[2usize] = -1i64
    p = append_name(name_pool, p, "val_count", name_off, name_len, 3usize); col_type[3usize] = COL_INT64; col_null[3usize] = 0u8; col_dict_id[3usize] = -1i64
    p = append_name(name_pool, p, "sum_net", name_off, name_len, 4usize); col_type[4usize] = COL_FLOAT64; col_null[4usize] = 1u8; col_dict_id[4usize] = -1i64
    p = append_name(name_pool, p, "avg_net", name_off, name_len, 5usize); col_type[5usize] = COL_FLOAT64; col_null[5usize] = 1u8; col_dict_id[5usize] = -1i64
    p = append_name(name_pool, p, "min_net", name_off, name_len, 6usize); col_type[6usize] = COL_FLOAT64; col_null[6usize] = 1u8; col_dict_id[6usize] = -1i64
    let _p2: usize = append_name(name_pool, p, "max_net", name_off, name_len, 7usize); col_type[7usize] = COL_FLOAT64; col_null[7usize] = 1u8; col_dict_id[7usize] = -1i64

    let mut pos: usize = write_encap_schema_msg(
      dst, 0usize, true, 8usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len
    )

    // Measure Utf8 byte sizes for region & category
    let mut reg_bytes: usize = 0usize
    let mut cat_bytes: usize = 0usize
    for i in 0usize..n_groups_out {
      let rid: i32 = out_reg_id[i]
      if rid >= 0i32 {
        let s0: usize = read_i32_le(c_buf, reg_off_base + ((rid as usize) << 2usize)) as usize
        let s1: usize = read_i32_le(c_buf, reg_off_base + (((rid as usize) + 1usize) << 2usize)) as usize
        reg_bytes = reg_bytes + (s1 - s0)
      }
      let cid: i32 = out_cat_id[i]
      if cid >= 0i32 {
        let s0: usize = read_i32_le(o_buf, cat_off_base + ((cid as usize) << 2usize)) as usize
        let s1: usize = read_i32_le(o_buf, cat_off_base + (((cid as usize) + 1usize) << 2usize)) as usize
        cat_bytes = cat_bytes + (s1 - s0)
      }
    }

    let bm_len: usize = (n_groups_out + 7usize) / 8usize
    let bm_al: usize = align_up(bm_len, 64usize)
    let off_len: usize = if n_groups_out == 0usize { 0usize } else { (n_groups_out + 1usize) << 2usize }
    let off_al: usize = align_up(off_len, 64usize)
    let i64_len: usize = n_groups_out << 3usize
    let i64_al: usize = align_up(i64_len, 64usize)
    let reg_al: usize = align_up(reg_bytes, 64usize)
    let cat_al: usize = align_up(cat_bytes, 64usize)

    // 8 columns -> 3 + 3 + 2 + 2 + 2 + 2 + 2 + 2 = 18 buffers
    let mut buf_off = alloc<i64>(18usize) in sr
    let mut buf_len = alloc<i64>(18usize) in sr
    let mut cur: usize = 0usize
    // 0: region
    buf_off[0usize] = cur as i64; buf_len[0usize] = bm_len as i64; cur = cur + bm_al
    buf_off[1usize] = cur as i64; buf_len[1usize] = off_len as i64; cur = cur + off_al
    buf_off[2usize] = cur as i64; buf_len[2usize] = reg_bytes as i64; cur = cur + reg_al
    // 1: category
    buf_off[3usize] = cur as i64; buf_len[3usize] = bm_len as i64; cur = cur + bm_al
    buf_off[4usize] = cur as i64; buf_len[4usize] = off_len as i64; cur = cur + off_al
    buf_off[5usize] = cur as i64; buf_len[5usize] = cat_bytes as i64; cur = cur + cat_al
    // 2: row_count (non-nullable -> omitted validity bitmap!)
    buf_off[6usize] = cur as i64; buf_len[6usize] = 0i64
    buf_off[7usize] = cur as i64; buf_len[7usize] = i64_len as i64; cur = cur + i64_al
    // 3: val_count (non-nullable -> omitted validity bitmap!)
    buf_off[8usize] = cur as i64; buf_len[8usize] = 0i64
    buf_off[9usize] = cur as i64; buf_len[9usize] = i64_len as i64; cur = cur + i64_al
    // 4..7: sum_net, avg_net, min_net, max_net
    for k in 0usize..4usize {
      let bi: usize = 10usize + (k * 2usize)
      buf_off[bi] = cur as i64; buf_len[bi] = bm_len as i64; cur = cur + bm_al
      buf_off[bi + 1usize] = cur as i64; buf_len[bi + 1usize] = i64_len as i64; cur = cur + i64_al
    }

    let rb_start: usize = pos
    let rb_meta_sz: usize = 576usize
    let bs: usize = rb_start + rb_meta_sz
    zero_pure(dst, bs, cur)

    let mut reg_nulls: usize = 0usize
    let mut cat_nulls: usize = 0usize
    let mut agg_nulls: usize = 0usize
    let mut rp: usize = 0usize
    let mut cp: usize = 0usize
    let o_rbm: usize = bs + (buf_off[0usize] as usize)
    let o_roff: usize = bs + (buf_off[1usize] as usize)
    let o_rdat: usize = bs + (buf_off[2usize] as usize)
    let o_cbm: usize = bs + (buf_off[3usize] as usize)
    let o_coff: usize = bs + (buf_off[4usize] as usize)
    let o_cdat: usize = bs + (buf_off[5usize] as usize)
    let o_rcnt: usize = bs + (buf_off[7usize] as usize)
    let o_vcnt: usize = bs + (buf_off[9usize] as usize)
    let o_sbm: usize = bs + (buf_off[10usize] as usize)
    let o_sdat: usize = bs + (buf_off[11usize] as usize)
    let o_abm: usize = bs + (buf_off[12usize] as usize)
    let o_adat: usize = bs + (buf_off[13usize] as usize)
    let o_nbm: usize = bs + (buf_off[14usize] as usize)
    let o_ndat: usize = bs + (buf_off[15usize] as usize)
    let o_xbm: usize = bs + (buf_off[16usize] as usize)
    let o_xdat: usize = bs + (buf_off[17usize] as usize)

    for i in 0usize..n_groups_out {
      let bi: usize = i >> 3usize
      let bit: u8 = (1u32 << ((i & 7usize) as u32)) as u8

      write_i32_le(dst, o_roff + (i << 2usize), rp as i32)
      let rid: i32 = out_reg_id[i]
      if rid >= 0i32 {
        dst[o_rbm + bi] = dst[o_rbm + bi] | bit
        let s0: usize = read_i32_le(c_buf, reg_off_base + ((rid as usize) << 2usize)) as usize
        let s1: usize = read_i32_le(c_buf, reg_off_base + (((rid as usize) + 1usize) << 2usize)) as usize
        copy_pure(dst, o_rdat + rp, c_buf, reg_dat_base + s0, s1 - s0)
        rp = rp + (s1 - s0)
      } else {
        reg_nulls = reg_nulls + 1usize
      }

      write_i32_le(dst, o_coff + (i << 2usize), cp as i32)
      let cid: i32 = out_cat_id[i]
      if cid >= 0i32 {
        dst[o_cbm + bi] = dst[o_cbm + bi] | bit
        let s0: usize = read_i32_le(o_buf, cat_off_base + ((cid as usize) << 2usize)) as usize
        let s1: usize = read_i32_le(o_buf, cat_off_base + (((cid as usize) + 1usize) << 2usize)) as usize
        copy_pure(dst, o_cdat + cp, o_buf, cat_dat_base + s0, s1 - s0)
        cp = cp + (s1 - s0)
      } else {
        cat_nulls = cat_nulls + 1usize
      }

      write_i64_le(dst, o_rcnt + (i << 3usize), out_rcnt[i])
      write_i64_le(dst, o_vcnt + (i << 3usize), out_vcnt[i])

      if out_vcnt[i] > 0i64 {
        dst[o_sbm + bi] = dst[o_sbm + bi] | bit
        dst[o_abm + bi] = dst[o_abm + bi] | bit
        dst[o_nbm + bi] = dst[o_nbm + bi] | bit
        dst[o_xbm + bi] = dst[o_xbm + bi] | bit
        write_f64_le(dst, o_sdat + (i << 3usize), out_sum[i])
        write_f64_le(dst, o_adat + (i << 3usize), out_avg[i])
        write_f64_le(dst, o_ndat + (i << 3usize), out_min[i])
        write_f64_le(dst, o_xdat + (i << 3usize), out_max[i])
      } else {
        agg_nulls = agg_nulls + 1usize
      }
    }
    if n_groups_out > 0usize {
      write_i32_le(dst, o_roff + (n_groups_out << 2usize), rp as i32)
      write_i32_le(dst, o_coff + (n_groups_out << 2usize), cp as i32)
    }

    let mut nl = alloc<i64>(8usize) in sr
    for c in 0usize..8usize { nl[c] = n_groups_out as i64 }
    let mut nn = alloc<i64>(8usize) in sr
    nn[0usize] = reg_nulls as i64; nn[1usize] = cat_nulls as i64
    nn[2usize] = 0i64; nn[3usize] = 0i64
    nn[4usize] = agg_nulls as i64; nn[5usize] = agg_nulls as i64
    nn[6usize] = agg_nulls as i64; nn[7usize] = agg_nulls as i64
    let wmeta: usize = write_encap_rb_msg(
      dst, rb_start, true, cur as i64, n_groups_out as i64,
      8usize, nl, nn, 18usize, buf_off, buf_len
    )
    if wmeta < rb_meta_sz {
      zero_pure(dst, rb_start + wmeta, rb_meta_sz - wmeta)
      write_i32_le(dst, rb_start + 4usize, (rb_meta_sz - 8usize) as i32)
    }
    pos = bs + cur
    pos = pos + write_arrow_eos(dst, pos)
    pos
  }
}

// Runs the complete Filter + Hash-Join + Group-By pipeline on already-validated Arrow IPC buffers.
// Writes out_q[0]=filtered, out_q[1]=joined, out_q[2]=groups, out_q[3]=result_stream_len, out_q[4]=query_digest.
fn run_query_pipeline(
  o_buf: &[u8], o_ncols: usize, o_ctype: &[u8], o_cdict: &[i64],
  o_npool: &[u8], o_noff: &[usize], o_nlen: &[usize],
  o_ndicts: usize, o_dicts: &[usize],
  o_nbatches: usize, o_brows: &[usize], o_bcd: &[usize],
  c_buf: &[u8], c_ncols: usize, c_ctype: &[u8], c_cdict: &[i64],
  c_npool: &[u8], c_noff: &[usize], c_nlen: &[usize],
  c_ndicts: usize, c_dicts: &[usize],
  c_nbatches: usize, c_brows: &[usize], c_bcd: &[usize],
  min_amount: f64, jobs: usize,
  res_stream_buf: &mut [u8],
  out_q: &mut [u64]
) -> i32
  requires o_cdict.len() >= o_ncols && c_cdict.len() >= c_ncols && o_dicts.len() >= 256usize && c_dicts.len() >= 256usize && o_brows.len() >= o_nbatches && c_brows.len() >= c_nbatches && out_q.len() >= 5usize
{
  let c_cid_i: i32 = find_col(o_ncols, o_ctype, o_npool, o_noff, o_nlen, "cust_id", COL_INT64)
  let c_amt_i: i32 = find_col(o_ncols, o_ctype, o_npool, o_noff, o_nlen, "amount", COL_FLOAT64)
  let c_pri_i: i32 = find_col(o_ncols, o_ctype, o_npool, o_noff, o_nlen, "priority", COL_BOOL)
  let c_cat_i: i32 = find_col(o_ncols, o_ctype, o_npool, o_noff, o_nlen, "category", COL_DICT_UTF8)
  if c_cid_i < 0i32 || c_amt_i < 0i32 || c_pri_i < 0i32 || c_cat_i < 0i32 { return ERR_SCHEMA_MISMATCH }

  let k_cid_i: i32 = find_col(c_ncols, c_ctype, c_npool, c_noff, c_nlen, "cust_id", COL_INT64)
  let k_reg_i: i32 = find_col(c_ncols, c_ctype, c_npool, c_noff, c_nlen, "region", COL_DICT_UTF8)
  let k_dsc_i: i32 = find_col(c_ncols, c_ctype, c_npool, c_noff, c_nlen, "discount", COL_FLOAT64)
  if k_cid_i < 0i32 || k_reg_i < 0i32 || k_dsc_i < 0i32 { return ERR_SCHEMA_MISMATCH }

  let c_cid: usize = c_cid_i as usize
  let c_amt: usize = c_amt_i as usize
  let c_pri: usize = c_pri_i as usize
  let c_cat: usize = c_cat_i as usize
  let k_cid: usize = k_cid_i as usize
  let k_reg: usize = k_reg_i as usize
  let k_dsc: usize = k_dsc_i as usize
  if c_cat >= o_ncols { return ERR_SCHEMA_MISMATCH }
  if k_reg >= c_ncols { return ERR_SCHEMA_MISMATCH }

  let cat_dslot: i32 = find_dict_slot(o_ndicts, o_dicts, o_cdict[c_cat])
  let reg_dslot: i32 = find_dict_slot(c_ndicts, c_dicts, c_cdict[k_reg])
  if cat_dslot < 0i32 || reg_dslot < 0i32 { return ERR_MISSING_DICT }
  let dslot_cat: usize = cat_dslot as usize
  let dslot_reg: usize = reg_dslot as usize
  if dslot_cat >= 32usize || dslot_reg >= 32usize { return ERR_MISSING_DICT }
  let n_cat_dict: usize = o_dicts[(dslot_cat * 8usize) + 2usize]
  let n_reg_dict: usize = c_dicts[(dslot_reg * 8usize) + 2usize]
  let n_cat_slots: usize = n_cat_dict + 1usize
  let n_reg_slots: usize = n_reg_dict + 1usize
  let ngroups: usize = n_reg_slots * n_cat_slots
  if ngroups > 16384usize { return ERR_CAPACITY }

  let mut total_cust: usize = 0usize
  for bi in 0usize..c_nbatches { total_cust = total_cust + c_brows[bi] }

  // Power-of-two hash table capacity >= 2 * total_cust (min 16)
  let mut ht_cap: usize = 16usize
  let mut ht_bits: u64 = 4u64
  while ht_cap < (total_cust * 2usize) + 8usize {
    ht_cap = ht_cap << 1usize
    ht_bits = ht_bits + 1u64
  }
  let ht_mask: usize = ht_cap - 1usize
  let ht_shift: u64 = 64u64 - ht_bits

  region qr {
    let mut ht_keys = alloc<i64>(ht_cap) in qr
    let mut ht_vals = alloc<i32>(ht_cap) in qr
    for i in 0usize..ht_cap { ht_vals[i] = -1i32 }

    let cust_alloc: usize = if total_cust == 0usize { 1usize } else { total_cust }
    let mut cust_reg = alloc<i32>(cust_alloc) in qr
    let mut cust_disc = alloc<f64>(cust_alloc) in qr
    let mut cust_dval = alloc<u8>(cust_alloc) in qr

    // Build phase: load customers into flat probe arrays + open-addressing hash table
    let mut crow: usize = 0usize
    for bi in 0usize..c_nbatches {
      let nr: usize = c_brows[bi]
      let d_kc: usize = ((bi * 32usize) + k_cid) * 8usize
      let d_kr: usize = ((bi * 32usize) + k_reg) * 8usize
      let d_kd: usize = ((bi * 32usize) + k_dsc) * 8usize
      if d_kc + 3usize >= c_bcd.len() { return ERR_CAPACITY }
      if d_kr + 3usize >= c_bcd.len() { return ERR_CAPACITY }
      if d_kd + 3usize >= c_bcd.len() { return ERR_CAPACITY }
      let kc_voff: usize = c_bcd[d_kc + 1usize]; let kc_vlen: usize = c_bcd[d_kc + 2usize]; let kc_doff: usize = c_bcd[d_kc + 3usize]
      let kr_voff: usize = c_bcd[d_kr + 1usize]; let kr_vlen: usize = c_bcd[d_kr + 2usize]; let kr_doff: usize = c_bcd[d_kr + 3usize]
      let kd_voff: usize = c_bcd[d_kd + 1usize]; let kd_vlen: usize = c_bcd[d_kd + 2usize]; let kd_doff: usize = c_bcd[d_kd + 3usize]

      for ri in 0usize..nr {
        if crow >= cust_alloc { return ERR_CAPACITY }
        let kc_b: usize = kc_voff + (ri >> 3usize)
        let kr_b: usize = kr_voff + (ri >> 3usize)
        let kd_b: usize = kd_voff + (ri >> 3usize)
        let cid_ok: bool = if kc_vlen == 0usize { true } else {
          if kc_b >= c_buf.len() { return ERR_BUF_BOUNDS }
          ((c_buf[kc_b] >> ((ri & 7usize) as u8)) & 1u8) != 0u8
        }
        let reg_ok: bool = if kr_vlen == 0usize { true } else {
          if kr_b >= c_buf.len() { return ERR_BUF_BOUNDS }
          ((c_buf[kr_b] >> ((ri & 7usize) as u8)) & 1u8) != 0u8
        }
        let dsc_ok: bool = if kd_vlen == 0usize { true } else {
          if kd_b >= c_buf.len() { return ERR_BUF_BOUNDS }
          ((c_buf[kd_b] >> ((ri & 7usize) as u8)) & 1u8) != 0u8
        }
        cust_reg[crow] = if reg_ok { read_i32_le(c_buf, kr_doff + (ri << 2usize)) } else { -1i32 }
        cust_disc[crow] = if dsc_ok { read_f64_le(c_buf, kd_doff + (ri << 3usize)) } else { 0.0f64 }
        cust_dval[crow] = if dsc_ok { 1u8 } else { 0u8 }

        if cid_ok {
          let ck: i64 = read_i64_le(c_buf, kc_doff + (ri << 3usize))
          let mut slot: usize = ht_hash_i64(ck, ht_shift)
          while true {
            if slot >= ht_cap { return ERR_CAPACITY }
            if ht_vals[slot] < 0i32 || ht_keys[slot] == ck {
              ht_keys[slot] = ck
              ht_vals[slot] = crow as i32
              break
            }
            slot = (slot + 1usize) & ht_mask
          }
        }
        crow = crow + 1usize
      }
    }

    // Probe + Vectorized Filter + Local Group-By phase
    let nb_alloc: usize = if o_nbatches == 0usize { 1usize } else { o_nbatches }
    let tot_g_slots: usize = nb_alloc * ngroups
    let mut g_rcnt = alloc<u64>(tot_g_slots) in qr
    let mut g_vcnt = alloc<u64>(tot_g_slots) in qr
    let mut g_sum = alloc<f64>(tot_g_slots) in qr
    let mut g_min = alloc<f64>(tot_g_slots) in qr
    let mut g_max = alloc<f64>(tot_g_slots) in qr
    let mut b_stats = alloc<u64>(nb_alloc * 2usize) in qr
    let mut ctz_lut = alloc<u8>(64usize) in qr
    init_ctz_lut(ctz_lut)

    if jobs <= 1usize || o_nbatches <= 1usize {
      for bi in 0usize..o_nbatches {
        query_orders_batch_worker(
          o_buf, bi, o_brows[bi], o_bcd,
          c_cid, c_amt, c_pri, c_cat, min_amount,
          ht_keys, ht_vals, ht_mask, ht_shift,
          cust_reg, cust_disc, cust_dval,
          n_reg_slots, n_cat_slots,
          g_rcnt, g_vcnt, g_sum, g_min, g_max,
          bi * ngroups, ctz_lut, b_stats, bi
        )
      }
    } else {
      #tile(120)
      par for bi in 0usize..o_nbatches {
        region loc {
          let mut l_rcnt = alloc<u64>(ngroups) in loc
          let mut l_vcnt = alloc<u64>(ngroups) in loc
          let mut l_sum = alloc<f64>(ngroups) in loc
          let mut l_min = alloc<f64>(ngroups) in loc
          let mut l_max = alloc<f64>(ngroups) in loc
          let mut l_st = alloc<u64>(2usize) in loc
          query_orders_batch_worker(
            o_buf, bi, o_brows[bi], o_bcd,
            c_cid, c_amt, c_pri, c_cat, min_amount,
            ht_keys, ht_vals, ht_mask, ht_shift,
            cust_reg, cust_disc, cust_dval,
            n_reg_slots, n_cat_slots,
            l_rcnt, l_vcnt, l_sum, l_min, l_max,
            0usize, ctz_lut, l_st, 0usize
          )
          let gb: usize = bi * ngroups
          for g in 0usize..ngroups {
            g_rcnt[gb + g] = l_rcnt[g]
            g_vcnt[gb + g] = l_vcnt[g]
            g_sum[gb + g] = l_sum[g]
            g_min[gb + g] = l_min[g]
            g_max[gb + g] = l_max[g]
          }
          let sb: usize = bi * 2usize
          b_stats[sb] = l_st[0usize]
          b_stats[sb + 1usize] = l_st[1usize]
        }
      }
    }

    // Deterministic merge of batch-local group states
    let pos_inf: f64 = bitcast_u64_f64(F64_POS_INF_BITS)
    let neg_inf: f64 = bitcast_u64_f64(F64_NEG_INF_BITS)
    let mut m_rcnt = alloc<u64>(ngroups) in qr
    let mut m_vcnt = alloc<u64>(ngroups) in qr
    let mut m_sum = alloc<f64>(ngroups) in qr
    let mut m_min = alloc<f64>(ngroups) in qr
    let mut m_max = alloc<f64>(ngroups) in qr
    for g in 0usize..ngroups {
      m_rcnt[g] = 0u64; m_vcnt[g] = 0u64; m_sum[g] = 0.0f64
      m_min[g] = pos_inf; m_max[g] = neg_inf
    }

    let mut tot_filt: u64 = 0u64
    let mut tot_join: u64 = 0u64
    for bi in 0usize..o_nbatches {
      let sb_m: usize = bi * 2usize
      if sb_m + 1usize >= nb_alloc * 2usize { return ERR_CAPACITY }
      tot_filt = tot_filt + b_stats[sb_m]
      tot_join = tot_join + b_stats[sb_m + 1usize]
      let gb: usize = bi * ngroups
      if gb + ngroups > tot_g_slots { return ERR_CAPACITY }
      for g in 0usize..ngroups {
        if g >= m_rcnt.len() { return ERR_CAPACITY }
        if g >= m_vcnt.len() { return ERR_CAPACITY }
        if g >= m_sum.len() { return ERR_CAPACITY }
        if g >= m_min.len() { return ERR_CAPACITY }
        if g >= m_max.len() { return ERR_CAPACITY }
        let gi: usize = gb + g
        if gi >= tot_g_slots { return ERR_CAPACITY }
        let rc_g: u64 = g_rcnt[gi]
        if rc_g > 0u64 {
          m_rcnt[g] = m_rcnt[g] + rc_g
          let vc_g: u64 = g_vcnt[gi]
          if vc_g > 0u64 {
            m_vcnt[g] = m_vcnt[g] + vc_g
            m_sum[g] = m_sum[g] + g_sum[gi]
            if g_min[gi] < m_min[g] { m_min[g] = g_min[gi] }
            if g_max[gi] > m_max[g] { m_max[g] = g_max[gi] }
          }
        }
      }
    }

    // Compact non-empty groups in deterministic (region_id, category_id) order (NULLs last)
    let mut out_reg_id = alloc<i32>(ngroups) in qr
    let mut out_cat_id = alloc<i32>(ngroups) in qr
    let mut out_rcnt = alloc<i64>(ngroups) in qr
    let mut out_vcnt = alloc<i64>(ngroups) in qr
    let mut out_sum = alloc<f64>(ngroups) in qr
    let mut out_avg = alloc<f64>(ngroups) in qr
    let mut out_min = alloc<f64>(ngroups) in qr
    let mut out_max = alloc<f64>(ngroups) in qr

    let mut n_out: usize = 0usize
    let mut qh: u64 = fnv1a_u64(FNV_OFFSET, tot_filt)
    qh = fnv1a_u64(qh, tot_join)
    for rs in 0usize..n_reg_slots {
      let rid_out: i32 = if rs == n_reg_dict { -1i32 } else { rs as i32 }
      for cs in 0usize..n_cat_slots {
        let cid_out: i32 = if cs == n_cat_dict { -1i32 } else { cs as i32 }
        let g: usize = (rs * n_cat_slots) + cs
        if g >= ngroups { return ERR_CAPACITY }
        if g >= m_rcnt.len() { return ERR_CAPACITY }
        if g >= m_vcnt.len() { return ERR_CAPACITY }
        if g >= m_sum.len() { return ERR_CAPACITY }
        if g >= m_min.len() { return ERR_CAPACITY }
        if g >= m_max.len() { return ERR_CAPACITY }
        if n_out >= ngroups { return ERR_CAPACITY }
        if n_out >= out_sum.len() { return ERR_CAPACITY }
        if n_out >= out_avg.len() { return ERR_CAPACITY }
        if n_out >= out_min.len() { return ERR_CAPACITY }
        if n_out >= out_max.len() { return ERR_CAPACITY }
        if m_rcnt[g] > 0u64 {
          out_reg_id[n_out] = rid_out
          out_cat_id[n_out] = cid_out
          out_rcnt[n_out] = m_rcnt[g] as i64
          out_vcnt[n_out] = m_vcnt[g] as i64
          qh = fnv1a_u64(qh, (rid_out as i64) as u64)
          qh = fnv1a_u64(qh, (cid_out as i64) as u64)
          qh = fnv1a_u64(qh, m_rcnt[g])
          qh = fnv1a_u64(qh, m_vcnt[g])
          if m_vcnt[g] > 0u64 {
            let avg_v: f64 = m_sum[g] / (m_vcnt[g] as f64)
            out_sum[n_out] = m_sum[g]
            out_avg[n_out] = avg_v
            out_min[n_out] = m_min[g]
            out_max[n_out] = m_max[g]
            qh = fnv1a_u64(qh, bitcast_f64_u64(m_sum[g]))
            qh = fnv1a_u64(qh, bitcast_f64_u64(avg_v))
            qh = fnv1a_u64(qh, bitcast_f64_u64(m_min[g]))
            qh = fnv1a_u64(qh, bitcast_f64_u64(m_max[g]))
          } else {
            out_sum[n_out] = 0.0f64; out_avg[n_out] = 0.0f64
            out_min[n_out] = 0.0f64; out_max[n_out] = 0.0f64
            qh = fnv1a_u64(qh, 11400714819323198485u64)
          }
          n_out = n_out + 1usize
        }
      }
    }

    // Encode result table as real Arrow IPC Stream + validate roundtrip
    let reg_off_base: usize = c_dicts[(dslot_reg * 8usize) + 5usize]
    let reg_dat_base: usize = c_dicts[(dslot_reg * 8usize) + 7usize]
    let cat_off_base: usize = o_dicts[(dslot_cat * 8usize) + 5usize]
    let cat_dat_base: usize = o_dicts[(dslot_cat * 8usize) + 7usize]

    if n_out > ngroups { return ERR_CAPACITY }
    if n_out > out_reg_id.len() { return ERR_CAPACITY }
    if n_out > out_cat_id.len() { return ERR_CAPACITY }
    if n_out > out_rcnt.len() { return ERR_CAPACITY }
    if n_out > out_vcnt.len() { return ERR_CAPACITY }
    if n_out > out_sum.len() { return ERR_CAPACITY }
    if n_out > out_avg.len() { return ERR_CAPACITY }
    if n_out > out_min.len() { return ERR_CAPACITY }
    if n_out > out_max.len() { return ERR_CAPACITY }
    let slen: usize = write_result_ipc_stream(
      res_stream_buf, n_out,
      out_reg_id, out_cat_id, out_rcnt, out_vcnt,
      out_sum, out_avg, out_min, out_max,
      c_buf, reg_off_base, reg_dat_base,
      o_buf, cat_off_base, cat_dat_base
    )

    // Strictly validate the emitted result IPC Stream
    let mut r_pm = alloc<u64>(16usize) in qr
    let mut r_ct = alloc<u8>(32usize) in qr
    let mut r_cn = alloc<u8>(32usize) in qr
    let mut r_cd = alloc<i64>(32usize) in qr
    let mut r_np = alloc<u8>(MAX_NAME_POOL) in qr
    let mut r_no = alloc<usize>(32usize) in qr
    let mut r_nl = alloc<usize>(32usize) in qr
    let mut r_di = alloc<usize>(32usize * 8usize) in qr
    let mut r_dl = alloc<usize>(32usize) in qr
    let mut r_br = alloc<usize>(2048usize) in qr
    let mut r_bc = alloc<usize>(2048usize * 32usize * 8usize) in qr
    let rc_v: i32 = arrow_read_ipc(
      res_stream_buf, slen, FMT_STREAM, 1usize,
      r_pm, r_ct, r_cn, r_cd, r_np, r_no, r_nl, r_di, r_dl, r_br, r_bc
    )
    if rc_v != OK { return rc_v }
    let r_nc: usize = r_pm[2usize] as usize
    let r_nd: usize = r_pm[3usize] as usize
    let r_nb: usize = r_pm[4usize] as usize
    if r_nc > 32usize { return ERR_CAPACITY }
    if r_nd > 32usize { return ERR_CAPACITY }
    if r_nb > 2048usize { return ERR_CAPACITY }
    let sdig: u64 = arrow_logical_digest(
      res_stream_buf, r_nc, r_ct, r_cn, r_cd, r_np, r_no, r_nl,
      r_nd, r_di, r_nb, r_br, r_bc
    )
    qh = fnv1a_u64(qh, sdig)

    out_q[0usize] = tot_filt
    out_q[1usize] = tot_join
    out_q[2usize] = n_out as u64
    out_q[3usize] = slen as u64
    out_q[4usize] = splitmix64(qh)
    OK
  }
}

// ============================================================================
// 10. Built-In Parity, Edge-Case & Adversarial Fail-Closed Suite
// ============================================================================

// Helper: builds a small custom 5-type IPC file (mode: 0=normal, 1=empty-0row, 2=all-null, 3=single-row, 4=non-aligned-65, 5=no-nulls-omitted-bm)
fn build_edge_ipc_case(dst: &mut [u8], mode: i32, to_file: bool) -> usize
  requires dst.len() >= 8usize
{
  region er {
    let mut col_type = alloc<u8>(32usize) in er
    let mut col_null = alloc<u8>(32usize) in er
    let mut col_dict_id = alloc<i64>(32usize) in er
    let mut name_pool = alloc<u8>(256usize) in er
    let mut name_off = alloc<usize>(32usize) in er
    let mut name_len = alloc<usize>(32usize) in er

    let omit_bm: bool = mode == 5i32
    let nn_flag: u8 = if omit_bm { 0u8 } else { 1u8 }
    let mut p: usize = 0usize
    p = append_name(name_pool, p, "id", name_off, name_len, 0usize); col_type[0usize] = COL_INT64; col_dict_id[0usize] = -1i64
    p = append_name(name_pool, p, "val", name_off, name_len, 1usize); col_type[1usize] = COL_FLOAT64; col_dict_id[1usize] = -1i64
    p = append_name(name_pool, p, "flag", name_off, name_len, 2usize); col_type[2usize] = COL_BOOL; col_dict_id[2usize] = -1i64
    p = append_name(name_pool, p, "tag", name_off, name_len, 3usize); col_type[3usize] = COL_DICT_UTF8; col_dict_id[3usize] = 7i64
    let _p2: usize = append_name(name_pool, p, "txt", name_off, name_len, 4usize); col_type[4usize] = COL_UTF8; col_dict_id[4usize] = -1i64
    for c in 0usize..5usize { col_null[c] = nn_flag }

    let mut pos: usize = 0usize
    if to_file { pos = write_arrow_magic_hdr(dst) }
    pos = pos + write_encap_schema_msg(dst, pos, true, 5usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len)

    // Write 3-entry dictionary id=7: ["alpha", "beta", "gamma"]
    let d_start: usize = pos
    let mut db_off = alloc<i64>(3usize) in er; db_off[0usize] = 0i64; db_off[1usize] = 0i64; db_off[2usize] = 64i64
    let mut db_len = alloc<i64>(3usize) in er; db_len[0usize] = 0i64; db_len[1usize] = 16i64; db_len[2usize] = 14i64
    let mut d_nl = alloc<i64>(1usize) in er; d_nl[0usize] = 3i64
    let mut d_nn = alloc<i64>(1usize) in er; d_nn[0usize] = 0i64
    let d_meta: usize = write_encap_dict_msg(dst, d_start, true, 7i64, 128i64, 3i64, d_nl, d_nn, 3usize, db_off, db_len)
    let d_bs: usize = d_start + d_meta
    zero_pure(dst, d_bs, 128usize)
    write_i32_le(dst, d_bs + 0usize, 0i32)
    write_i32_le(dst, d_bs + 4usize, 5i32)
    write_i32_le(dst, d_bs + 8usize, 9i32)
    write_i32_le(dst, d_bs + 12usize, 14i32)
    let ds: str = "alphabetagamma"
    for k in 0usize..14usize { dst[d_bs + 64usize + k] = str_byte(ds, k) }
    pos = d_bs + 128usize
    let mut d_blk_off = alloc<i64>(1usize) in er; d_blk_off[0usize] = d_start as i64
    let mut d_blk_meta = alloc<i32>(1usize) in er; d_blk_meta[0usize] = d_meta as i32
    let mut d_blk_body = alloc<i64>(1usize) in er; d_blk_body[0usize] = 128i64

    let n_rows: usize = if mode == 1i32 { 0usize }
      else if mode == 2i32 { 13usize }
      else if mode == 3i32 { 1usize }
      else if mode == 4i32 { 65usize }
      else if mode == 5i32 { 9usize }
      else { 17usize }

    let omit_bm: bool = mode == 5i32
    let bm_len: usize = if omit_bm { 0usize } else { (n_rows + 7usize) / 8usize }
    let bm_al: usize = align_up(bm_len, 64usize)
    let bool_len: usize = (n_rows + 7usize) / 8usize
    let bool_al: usize = align_up(bool_len, 64usize)
    let i64_len: usize = n_rows << 3usize
    let i64_al: usize = align_up(i64_len, 64usize)
    let i32_len: usize = n_rows << 2usize
    let i32_al: usize = align_up(i32_len, 64usize)
    let off_len: usize = if n_rows == 0usize { 0usize } else { (n_rows + 1usize) << 2usize }
    let off_al: usize = align_up(off_len, 64usize)
    let max_dat: usize = (n_rows * 4usize) + 64usize
    let mut txt_tmp = alloc<u8>(max_dat) in er
    let mut txt_offs = alloc<i32>(n_rows + 1usize) in er
    let mut tp: usize = 0usize
    for r in 0usize..n_rows {
      txt_offs[r] = tp as i32
      let is_v: bool = if mode == 2i32 { false } else if mode == 5i32 || mode == 3i32 { true } else { (r % 3usize) != 1usize }
      if is_v {
        if tp + 4usize <= txt_tmp.len() {
          tp = tp + write_note_str(txt_tmp, tp, r & 7usize)
        }
      }
    }
    txt_offs[n_rows] = tp as i32
    let dat_al: usize = align_up(tp, 64usize)

    let mut buf_off = alloc<i64>(11usize) in er
    let mut buf_len = alloc<i64>(11usize) in er
    let mut cur: usize = 0usize
    // 0: id
    buf_off[0usize] = cur as i64; buf_len[0usize] = bm_len as i64; cur = cur + bm_al
    buf_off[1usize] = cur as i64; buf_len[1usize] = i64_len as i64; cur = cur + i64_al
    // 1: val
    buf_off[2usize] = cur as i64; buf_len[2usize] = bm_len as i64; cur = cur + bm_al
    buf_off[3usize] = cur as i64; buf_len[3usize] = i64_len as i64; cur = cur + i64_al
    // 2: flag
    buf_off[4usize] = cur as i64; buf_len[4usize] = bm_len as i64; cur = cur + bm_al
    buf_off[5usize] = cur as i64; buf_len[5usize] = bool_len as i64; cur = cur + bool_al
    // 3: tag
    buf_off[6usize] = cur as i64; buf_len[6usize] = bm_len as i64; cur = cur + bm_al
    buf_off[7usize] = cur as i64; buf_len[7usize] = i32_len as i64; cur = cur + i32_al
    // 4: txt
    buf_off[8usize] = cur as i64; buf_len[8usize] = bm_len as i64; cur = cur + bm_al
    buf_off[9usize] = cur as i64; buf_len[9usize] = off_len as i64; cur = cur + off_al
    buf_off[10usize] = cur as i64; buf_len[10usize] = tp as i64; cur = cur + dat_al

    let rb_start: usize = pos
    let rb_meta_sz: usize = 384usize
    let bs: usize = rb_start + rb_meta_sz
    zero_pure(dst, bs, cur)

    let mut nulls = alloc<i64>(5usize) in er
    for c in 0usize..5usize { nulls[c] = 0i64 }
    let o_v0: usize = bs + (buf_off[0usize] as usize)
    let o_d0: usize = bs + (buf_off[1usize] as usize)
    let o_v1: usize = bs + (buf_off[2usize] as usize)
    let o_d1: usize = bs + (buf_off[3usize] as usize)
    let o_v2: usize = bs + (buf_off[4usize] as usize)
    let o_d2: usize = bs + (buf_off[5usize] as usize)
    let o_v3: usize = bs + (buf_off[6usize] as usize)
    let o_d3: usize = bs + (buf_off[7usize] as usize)
    let o_v4: usize = bs + (buf_off[8usize] as usize)
    let o_of4: usize = bs + (buf_off[9usize] as usize)
    let o_dt4: usize = bs + (buf_off[10usize] as usize)
    for r in 0usize..n_rows {
      let by: usize = r >> 3usize
      let bit: u8 = (1u32 << ((r & 7usize) as u32)) as u8
      let is_v: bool = if mode == 2i32 { false } else if mode == 5i32 || mode == 3i32 { true } else { (r % 3usize) != 1usize }
      if is_v {
        if !omit_bm {
          dst[o_v0 + by] = dst[o_v0 + by] | bit
          dst[o_v1 + by] = dst[o_v1 + by] | bit
          dst[o_v2 + by] = dst[o_v2 + by] | bit
          dst[o_v3 + by] = dst[o_v3 + by] | bit
          dst[o_v4 + by] = dst[o_v4 + by] | bit
        }
        write_i64_le(dst, o_d0 + (r << 3usize), ((r as i64) * 100i64) - 500i64)
        let fv: f64 = if r == 0usize { -3.141592653589793f64 } else { ((r as f64) - 4.0f64) * 1.5f64 }
        write_f64_le(dst, o_d1 + (r << 3usize), fv)
        if (r & 1usize) == 0usize {
          dst[o_d2 + by] = dst[o_d2 + by] | bit
        }
        write_i32_le(dst, o_d3 + (r << 2usize), (r % 3usize) as i32)
      } else {
        for c in 0usize..5usize { nulls[c] = nulls[c] + 1i64 }
      }
      if n_rows > 0usize {
        write_i32_le(dst, o_of4 + (r << 2usize), txt_offs[r])
      }
    }
    if n_rows > 0usize {
      write_i32_le(dst, o_of4 + (n_rows << 2usize), txt_offs[n_rows])
    }
    if tp > 0usize {
      copy_pure(dst, o_dt4, txt_tmp, 0usize, tp)
    }

    let mut nl = alloc<i64>(5usize) in er
    for c in 0usize..5usize { nl[c] = n_rows as i64 }
    let wmeta: usize = write_encap_rb_msg(dst, rb_start, true, cur as i64, n_rows as i64, 5usize, nl, nulls, 11usize, buf_off, buf_len)
    if wmeta < rb_meta_sz {
      zero_pure(dst, rb_start + wmeta, rb_meta_sz - wmeta)
      write_i32_le(dst, rb_start + 4usize, (rb_meta_sz - 8usize) as i32)
    }
    let mut r_blk_off = alloc<i64>(1usize) in er; r_blk_off[0usize] = rb_start as i64
    let mut r_blk_meta = alloc<i32>(1usize) in er; r_blk_meta[0usize] = rb_meta_sz as i32
    let mut r_blk_body = alloc<i64>(1usize) in er; r_blk_body[0usize] = cur as i64
    pos = bs + cur
    pos = pos + write_arrow_eos(dst, pos)
    if to_file {
      pos = pos + write_arrow_footer(
        dst, pos, 5usize, col_type, col_null, col_dict_id, name_pool, name_off, name_len,
        1usize, d_blk_off, d_blk_meta, d_blk_body,
        1usize, r_blk_off, r_blk_meta, r_blk_body
      )
    }
    pos
  }
}

fn run_parity(color: bool) -> i32 {
  region pr {
    let mut buf1 = alloc<u8>(65536usize) in pr
    let mut buf2 = alloc<u8>(65536usize) in pr
    let mut pm = alloc<u64>(16usize) in pr
    let mut ct = alloc<u8>(32usize) in pr
    let mut cn = alloc<u8>(32usize) in pr
    let mut cd = alloc<i64>(32usize) in pr
    let mut np = alloc<u8>(MAX_NAME_POOL) in pr
    let mut no = alloc<usize>(32usize) in pr
    let mut nl = alloc<usize>(32usize) in pr
    let mut di = alloc<usize>(32usize * 8usize) in pr
    let mut dl = alloc<usize>(32usize) in pr
    let mut br = alloc<usize>(2048usize) in pr
    let mut bc = alloc<usize>(2048usize * 32usize * 8usize) in pr

    let mut master_h: u64 = FNV_OFFSET
    let mut passed_valid: usize = 0usize

    // 1. Test 6 edge modes in File Format, Stream Format, and File -> Stream conversion
    for mode in 0i32..6i32 {
      let flen: usize = build_edge_ipc_case(buf1, mode, true)
      let rcf: i32 = arrow_read_ipc(buf1, flen, FMT_FILE, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc)
      if rcf != OK || pm[6usize] != 1u64 {
        stderr_str("phase_arrow parity FAIL on valid file mode\n"); return 1i32
      }
      let p_nc: usize = pm[2usize] as usize
      let p_nd: usize = pm[3usize] as usize
      let p_nb: usize = pm[4usize] as usize
      if p_nc > 32usize || p_nd > 32usize || p_nb > 2048usize {
        stderr_str("phase_arrow parity FAIL: invalid meta bounds\n"); return 1i32
      }
      let df: u64 = arrow_logical_digest(buf1, p_nc, ct, cn, cd, np, no, nl, p_nd, di, p_nb, br, bc)

      // Convert File -> Stream and verify exact logical digest match
      let slen: usize = arrow_convert_ipc(buf1, flen, false, p_nc, ct, cn, cd, np, no, nl, p_nd, di, dl, p_nb, br, bc, buf2)
      let rcs: i32 = arrow_read_ipc(buf2, slen, FMT_STREAM, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc)
      if rcs != OK || pm[6usize] != 1u64 {
        stderr_str("phase_arrow parity FAIL on converted stream mode\n"); return 1i32
      }
      let p_nc2: usize = pm[2usize] as usize
      let p_nd2: usize = pm[3usize] as usize
      let p_nb2: usize = pm[4usize] as usize
      if p_nc2 > 32usize || p_nd2 > 32usize || p_nb2 > 2048usize {
        stderr_str("phase_arrow parity FAIL: invalid meta bounds\n"); return 1i32
      }
      let ds: u64 = arrow_logical_digest(buf2, p_nc2, ct, cn, cd, np, no, nl, p_nd2, di, p_nb2, br, bc)
      if df != ds {
        stderr_str("phase_arrow parity FAIL: File vs Stream digest mismatch\n"); return 1i32
      }

      // Direct Stream write must also match
      let slen2: usize = build_edge_ipc_case(buf2, mode, false)
      let rcs2: i32 = arrow_read_ipc(buf2, slen2, FMT_STREAM, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc)
      if rcs2 != OK { stderr_str("phase_arrow parity FAIL on direct stream\n"); return 1i32 }
      let p_nc3: usize = pm[2usize] as usize
      let p_nd3: usize = pm[3usize] as usize
      let p_nb3: usize = pm[4usize] as usize
      if p_nc3 > 32usize || p_nd3 > 32usize || p_nb3 > 2048usize {
        stderr_str("phase_arrow parity FAIL: invalid meta bounds\n"); return 1i32
      }
      let ds2: u64 = arrow_logical_digest(buf2, p_nc3, ct, cn, cd, np, no, nl, p_nd3, di, p_nb3, br, bc)
      if df != ds2 { stderr_str("phase_arrow parity FAIL: direct stream mismatch\n"); return 1i32 }

      master_h = fnv1a_u64(master_h, df)
      passed_valid = passed_valid + 1usize
    }

    // 2. Test Query parity on 3 datasets: (a) 2,048 orders x 128 customers (7 batches),
    //    (b) 0-row empty orders, (c) single-row & non-aligned 19 rows
    let mut q_rows_arr = alloc<usize>(3usize) in pr
    q_rows_arr[0usize] = 2048usize; q_rows_arr[1usize] = 0usize; q_rows_arr[2usize] = 19usize
    let mut q_cust_arr = alloc<usize>(3usize) in pr
    q_cust_arr[0usize] = 128usize; q_cust_arr[1usize] = 16usize; q_cust_arr[2usize] = 11usize
    let mut q_bat_arr = alloc<usize>(3usize) in pr
    q_bat_arr[0usize] = 7usize; q_bat_arr[1usize] = 1usize; q_bat_arr[2usize] = 3usize
    let mut o_buf = alloc<u8>(524288usize) in pr
    let mut c_buf = alloc<u8>(131072usize) in pr
    let mut rs_buf = alloc<u8>(262144usize) in pr
    let mut o_pm = alloc<u64>(16usize) in pr
    let mut o_ct = alloc<u8>(32usize) in pr
    let mut o_cn = alloc<u8>(32usize) in pr
    let mut o_cd = alloc<i64>(32usize) in pr
    let mut o_np = alloc<u8>(MAX_NAME_POOL) in pr
    let mut o_no = alloc<usize>(32usize) in pr
    let mut o_nl = alloc<usize>(32usize) in pr
    let mut o_di = alloc<usize>(32usize * 8usize) in pr
    let mut o_dl = alloc<usize>(32usize) in pr
    let mut o_br = alloc<usize>(2048usize) in pr
    let mut o_bc = alloc<usize>(2048usize * 32usize * 8usize) in pr

    let mut q_out = alloc<u64>(8usize) in pr
    for qi in 0usize..3usize {
      let nr: usize = q_rows_arr[qi]
      let nc: usize = q_cust_arr[qi]
      let nb: usize = q_bat_arr[qi]
      let nr_a: usize = if nr == 0usize { 1usize } else { nr }
      let mut s_oid = alloc<i64>(nr_a) in pr
      let mut s_cid = alloc<i64>(nr_a) in pr
      let mut s_amt = alloc<f64>(nr_a) in pr
      let mut s_pri = alloc<u8>(nr_a) in pr
      let mut s_cat = alloc<i32>(nr_a) in pr
      let mut s_nc = alloc<u8>(nr_a) in pr
      let mut sv0 = alloc<u8>(nr_a) in pr
      let mut sv1 = alloc<u8>(nr_a) in pr
      let mut sv2 = alloc<u8>(nr_a) in pr
      let mut sv3 = alloc<u8>(nr_a) in pr
      let mut sv4 = alloc<u8>(nr_a) in pr
      let mut sv5 = alloc<u8>(nr_a) in pr
      if nr > 0usize && nr <= nr_a {
        fill_orders_source(nr, nc, 42u64 + (qi as u64), s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5, 0usize, nr)
      }
      let olen: usize = write_orders_ipc_from_src(o_buf, nr, nb, true, 1usize, s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5)
      let clen: usize = write_customers_ipc(c_buf, nc, true, 42u64 + (qi as u64))
      let rco: i32 = arrow_read_ipc(o_buf, olen, FMT_FILE, 1usize, o_pm, o_ct, o_cn, o_cd, o_np, o_no, o_nl, o_di, o_dl, o_br, o_bc)
      let rcc: i32 = arrow_read_ipc(c_buf, clen, FMT_FILE, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc)
      if rco != OK || rcc != OK { stderr_str("phase_arrow parity FAIL on query IPC\n"); return 1i32 }
      let qo_nc: usize = o_pm[2usize] as usize
      let qo_nb: usize = o_pm[4usize] as usize
      let qc_nc: usize = pm[2usize] as usize
      let qc_nb: usize = pm[4usize] as usize
      if qo_nc > 32usize || qo_nb > 2048usize || qc_nc > 32usize || qc_nb > 2048usize {
        stderr_str("phase_arrow parity FAIL: invalid meta bounds\n"); return 1i32
      }
      let rcq: i32 = run_query_pipeline(
        o_buf, qo_nc, o_ct, o_cd, o_np, o_no, o_nl, o_pm[3usize] as usize, o_di, qo_nb, o_br, o_bc,
        c_buf, qc_nc, ct, cd, np, no, nl, pm[3usize] as usize, di, qc_nb, br, bc,
        250.0f64, 1usize, rs_buf, q_out
      )
      if rcq != OK { stderr_str("phase_arrow parity FAIL on query exec\n"); return 1i32 }
      master_h = fnv1a_u64(master_h, q_out[4usize])
      passed_valid = passed_valid + 1usize
    }

    // 3. Adversarial Fail-Closed Reject Suite (12 distinct corruptions -> ALL MUST FAIL CLOSED)
    let base_flen: usize = build_edge_ipc_case(buf1, 0i32, true)
    let base_slen: usize = build_edge_ipc_case(buf2, 0i32, false)
    let _ok8: i32 = arrow_read_ipc(buf1, base_flen, FMT_FILE, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc)
    let c0_voff: usize = bc[1usize]
    let c3_idx: usize = bc[(3usize * 8usize) + 3usize]
    let c4_off: usize = bc[(4usize * 8usize) + 3usize]
    let fsz: usize = read_i32_le(buf1, base_flen - 10usize) as usize
    let rb_off_pos: usize = 8usize + (read_i32_le(buf1, 12usize) as usize) + 8usize
    let db_meta: usize = 8usize + (read_i32_le(buf1, rb_off_pos + 4usize) as usize)
    let rb_msg: usize = rb_off_pos + db_meta + 128usize
    let rb_mlen: usize = read_i32_le(buf1, rb_msg + 4usize) as usize
    let mut mut_buf = alloc<u8>(65536usize) in pr
    let mut passed_adv: usize = 0usize

    for adv in 0i32..12i32 {
      let mut mlen: usize = base_flen
      let mut mfmt: i32 = FMT_FILE
      if adv == 0i32 {
        copy_pure(mut_buf, 0usize, buf1, 0usize, 12usize); mlen = 12usize
      } else if adv == 6i32 || adv == 7i32 {
        copy_pure(mut_buf, 0usize, buf2, 0usize, base_slen); mfmt = FMT_STREAM
        if adv == 6i32 {
          write_u32_le(mut_buf, 0usize, 12345678u32); mlen = base_slen
        } else {
          mut_buf[base_slen] = 99u8; mlen = base_slen + 1usize
        }
      } else {
        copy_pure(mut_buf, 0usize, buf1, 0usize, base_flen)
        if adv == 1i32 { mut_buf[4usize] = 88u8 }
        else if adv == 2i32 { mut_buf[base_flen - 1usize] = 50u8 }
        else if adv == 3i32 { write_i32_le(mut_buf, base_flen - 10usize, 999999i32) }
        else if adv == 4i32 { write_i32_le(mut_buf, base_flen - 10usize, -4i32) }
        else if adv == 5i32 { write_u32_le(mut_buf, base_flen - 10usize - fsz, 999999u32) }
        else if adv == 8i32 { mut_buf[c0_voff] = mut_buf[c0_voff] ^ 1u8 }
        else if adv == 9i32 { write_i32_le(mut_buf, c4_off + 8usize, 99999i32) }
        else if adv == 10i32 { write_i32_le(mut_buf, c3_idx, 99i32) }
        else { write_i32_le(mut_buf, rb_msg + 4usize, (rb_mlen + 3usize) as i32) }
      }
      if arrow_read_ipc(mut_buf, mlen, mfmt, 1usize, pm, ct, cn, cd, np, no, nl, di, dl, br, bc) == OK {
        return 1i32
      }
      passed_adv = passed_adv + 1usize
    }

    let final_dig: u64 = splitmix64(fnv1a_u64(master_h, (passed_valid as u64) * 1000u64 + (passed_adv as u64)))
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PARITY OK"); stdout_esc(color, "[0m")
    stdout_str(" valid="); stdout_u64(passed_valid as u64)
    stdout_str(" adversarial_rejected="); stdout_u64(passed_adv as u64)
    stdout_str(" digest="); stdout_hex_u64(final_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 11. 5,000,000-Row Matched-Core Benchmark (1c and 15c)
// ============================================================================

fn run_bench(n_rows: usize, n_cust: usize, n_batches_in: usize, jobs: usize, color: bool) -> i32 {
  let n_batches: usize = if n_batches_in < 1usize { 1usize } else if n_batches_in > 2048usize { 2048usize } else { n_batches_in }
  region br {
    let nr_a: usize = if n_rows == 0usize { 1usize } else { n_rows }
    let mut s_oid = alloc<i64>(nr_a) in br
    let mut s_cid = alloc<i64>(nr_a) in br
    let mut s_amt = alloc<f64>(nr_a) in br
    let mut s_pri = alloc<u8>(nr_a) in br
    let mut s_cat = alloc<i32>(nr_a) in br
    let mut s_nc = alloc<u8>(nr_a) in br
    let mut sv0 = alloc<u8>(nr_a) in br
    let mut sv1 = alloc<u8>(nr_a) in br
    let mut sv2 = alloc<u8>(nr_a) in br
    let mut sv3 = alloc<u8>(nr_a) in br
    let mut sv4 = alloc<u8>(nr_a) in br
    let mut sv5 = alloc<u8>(nr_a) in br

    // Pre-generate deterministic input columns outside benchmark timer (parallelized in 15c for fast wall time)
    if jobs <= 1usize || n_batches <= 1usize {
      if n_rows > 0usize && n_rows <= nr_a {
        fill_orders_source(n_rows, n_cust, 20261225u64, s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5, 0usize, n_rows)
      }
    } else {
      let chunk_st: usize = (n_rows + n_batches - 1usize) / n_batches
      let cid_mod: u32 = (n_cust + (n_cust / 16usize) + 1usize) as u32
      #tile(120)
      par for bi in 0usize..n_batches {
        let base: usize = bi * chunk_st
        for k in 0usize..chunk_st {
          let r: usize = base + k
          if r >= n_rows { break }
          if r >= nr_a { break }
          let x: u32 = row_mix32(r as u64, 20261225u64)
          let x2: u32 = lcg32(x)
          s_oid[r] = (r + 1usize) as i64
          sv0[r] = if (x & 63u32) != 0u32 { 1u8 } else { 0u8 }
          s_cid[r] = (((x >> 6u32) % cid_mod) + 1u32) as i64
          sv1[r] = if ((x >> 2u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
          s_amt[r] = (((x2 & 4095u32) + 1u32) as f64) * 0.25f64
          sv2[r] = if ((x2 >> 12u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
          s_pri[r] = ((x2 >> 17u32) & 1u32) as u8
          sv3[r] = if ((x2 >> 18u32) & 31u32) != 0u32 { 1u8 } else { 0u8 }
          s_cat[r] = ((x2 >> 23u32) & 31u32) as i32
          sv4[r] = if ((x2 >> 28u32) & 15u32) != 0u32 { 1u8 } else { 0u8 }
          s_nc[r] = ((x >> 24u32) & 7u32) as u8
          sv5[r] = if ((x >> 27u32) & 31u32) != 0u8 { 1u8 } else { 0u8 }
        }
      }
    }

    // Worst-case IPC buffer capacities (generous headroom for 64B alignment + metadata)
    let o_cap: usize = (n_rows * 44usize) + (n_batches * 2048usize) + 131072usize
    let c_cap: usize = (n_cust * 48usize) + 131072usize
    if o_cap < 8usize || c_cap < 8usize { return 1i32 }
    let mut o_ipc = alloc<u8>(o_cap) in br
    let mut c_ipc = alloc<u8>(c_cap) in br
    let mut res_stream = alloc<u8>(262144usize) in br

    let mut o_pm = alloc<u64>(16usize) in br
    let mut o_ct = alloc<u8>(32usize) in br
    let mut o_cn = alloc<u8>(32usize) in br
    let mut o_cd = alloc<i64>(32usize) in br
    let mut o_np = alloc<u8>(MAX_NAME_POOL) in br
    let mut o_no = alloc<usize>(32usize) in br
    let mut o_nl = alloc<usize>(32usize) in br
    let mut o_di = alloc<usize>(32usize * 8usize) in br
    let mut o_dl = alloc<usize>(32usize) in br
    let mut o_br = alloc<usize>(2048usize) in br
    let mut o_bc = alloc<usize>(2048usize * 32usize * 8usize) in br

    let mut c_pm = alloc<u64>(16usize) in br
    let mut c_ct = alloc<u8>(32usize) in br
    let mut c_cn = alloc<u8>(32usize) in br
    let mut c_cd = alloc<i64>(32usize) in br
    let mut c_np = alloc<u8>(MAX_NAME_POOL) in br
    let mut c_no = alloc<usize>(32usize) in br
    let mut c_nl = alloc<usize>(32usize) in br
    let mut c_di = alloc<usize>(32usize * 8usize) in br
    let mut c_dl = alloc<usize>(32usize) in br
    let mut c_br = alloc<usize>(2048usize) in br
    let mut c_bc = alloc<usize>(2048usize * 32usize * 8usize) in br
    let mut q_out = alloc<u64>(8usize) in br

    // Match arrow_ref.cpp std::vector<uint8_t>(o_cap) / (c_cap) zero-init before timer
    zero_pure(o_ipc, 0usize, o_cap)
    zero_pure(c_ipc, 0usize, c_cap)

    // === TIMED BENCHMARK: Arrow IPC File Write + Strict Read/Validate + Vectorized Filter/Join/GroupBy + Result Stream ===
    let t0: u64 = now_ns()
    let olen: usize = write_orders_ipc_from_src(
      o_ipc, n_rows, n_batches, true, jobs,
      s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5
    )
    let clen: usize = write_customers_ipc(c_ipc, n_cust, true, 20261225u64)
    let t1: u64 = now_ns()

    let rco: i32 = arrow_read_ipc(o_ipc, olen, FMT_FILE, jobs, o_pm, o_ct, o_cn, o_cd, o_np, o_no, o_nl, o_di, o_dl, o_br, o_bc)
    let rcc: i32 = arrow_read_ipc(c_ipc, clen, FMT_FILE, 1usize, c_pm, c_ct, c_cn, c_cd, c_np, c_no, c_nl, c_di, c_dl, c_br, c_bc)
    if rco != OK || rcc != OK {
      stderr_str("phase_arrow bench: IPC validation failed ")
      stderr_str(err_name(if rco != OK { rco } else { rcc }))
      stderr_str("\n")
      return 3i32
    }
    let t2: u64 = now_ns()

    let bo_nc: usize = o_pm[2usize] as usize
    let bo_nb: usize = o_pm[4usize] as usize
    let bc_nc: usize = c_pm[2usize] as usize
    let bc_nb: usize = c_pm[4usize] as usize
    if bo_nc > 32usize || bo_nb > 2048usize || bc_nc > 32usize || bc_nb > 2048usize {
      stderr_str("phase_arrow bench: invalid meta bounds\n"); return 3i32
    }
    let rcq: i32 = run_query_pipeline(
      o_ipc, bo_nc, o_ct, o_cd, o_np, o_no, o_nl, o_pm[3usize] as usize, o_di, bo_nb, o_br, o_bc,
      c_ipc, bc_nc, c_ct, c_cd, c_np, c_no, c_nl, c_pm[3usize] as usize, c_di, bc_nb, c_br, c_bc,
      250.0f64, jobs, res_stream, q_out
    )
    if rcq != OK {
      stderr_str("phase_arrow bench: query failed\n")
      return 1i32
    }
    let t3: u64 = now_ns()

    let tot_ns: u64 = if t3 > t0 { t3 - t0 } else { 1u64 }
    let w_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let r_ns: u64 = if t2 > t1 { t2 - t1 } else { 1u64 }
    let q_ns: u64 = if t3 > t2 { t3 - t2 } else { 1u64 }
    let rows_s: u64 = ((n_rows as u64) * 1000000000u64) / tot_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" rows="); stdout_u64(n_rows as u64)
    stdout_str(" batches="); stdout_u64(n_batches as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ipc_bytes="); stdout_u64((olen + clen) as u64)
    stdout_str(" align64="); stdout_u64(o_pm[6usize] & c_pm[6usize])
    stdout_str(" filtered="); stdout_u64(q_out[0usize])
    stdout_str(" joined="); stdout_u64(q_out[1usize])
    stdout_str(" groups="); stdout_u64(q_out[2usize])
    stdout_str(" ms="); stdout_fixed2((tot_ns + 5000u64) / 10000u64)
    stdout_str(" write_ms="); stdout_fixed2((w_ns + 5000u64) / 10000u64)
    stdout_str(" read_ms="); stdout_fixed2((r_ns + 5000u64) / 10000u64)
    stdout_str(" query_ms="); stdout_fixed2((q_ns + 5000u64) / 10000u64)
    stdout_str(" rows_s="); stdout_u64(rows_s)
    stdout_str(" digest="); stdout_hex_u64(q_out[4usize])
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 12. CLI Entrypoint (0=ok, 1=I/O or parity fail, 2=CLI error, 3=corrupt Arrow IPC)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_arrow"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Apache Arrow IPC File & Stream Reader/Writer + Vectorized Query Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_arrow gen      <out_orders> <out_customers> [--rows N] [--customers M] [--batches B] [--format file|stream] [--seed S] [--no-color]\n")
  stdout_str("  phase_arrow inspect  <path> [--format auto|file|stream] [--no-color]\n")
  stdout_str("  phase_arrow validate <path> [--format auto|file|stream] [--no-color]\n")
  stdout_str("  phase_arrow convert  <in_path> <out_path> [--to file|stream] [--no-color]\n")
  stdout_str("  phase_arrow query    <orders_path> <customers_path> [--out <res.arrows>] [--min-amount N] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_arrow parity   [--no-color]\n")
  stdout_str("  phase_arrow bench    [--rows 5000000] [--customers 65536] [--batches 120] [--jobs 1|15] [--no-color]\n")
}

fn stdout_badge(color: bool, label: str) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str(label); stdout_esc(color, "[0m")
}

fn stdout_kv_u64(k: str, v: u64) -> () {
  stdout_str(k); stdout_u64(v)
}

fn stderr_code(tag: str, rc: i32) -> i32 {
  stderr_str(tag); stderr_str(err_name(rc)); stderr_str("\n")
  3i32
}

fn parse_u64_flag(ai: usize, argc: usize, tmp: &mut [u8], min_v: i64, max_v: i64, label: str) -> i64 {
  if ai + 1usize >= argc {
    stderr_str("phase_arrow: missing value for "); stderr_str(label); stderr_str("\n")
    return -1i64
  }
  let vn: usize = cli_arg_bytes(ai + 1usize, tmp) as usize
  let pv: i64 = parse_u64_arg(tmp, vn)
  if pv < min_v || pv > max_v {
    stderr_str("phase_arrow: invalid "); stderr_str(label); stderr_str("\n")
    return -1i64
  }
  pv
}

fn copy_cstr_arg(dst: &mut [u8], src: &[u8], n: usize) -> i32 {
  if n == 0usize || n >= 4095usize {
    stderr_str("phase_arrow: invalid path length\n")
    return 2i32
  }
  copy_pure(dst, 0usize, src, 0usize, n)
  dst[n] = 0u8
  0i32
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_path_len: usize = 0usize

    let mut n_rows: usize = 5000000usize
    let mut n_cust: usize = 65536usize
    let mut n_batches: usize = 120usize
    let mut jobs: usize = 1usize
    let mut fmt_hint: i32 = FMT_AUTO
    let mut to_file: bool = true
    let mut has_to: bool = false
    let mut seed: u64 = 20261225u64
    let mut min_amount: f64 = 250.0f64
    let mut want_help: bool = false
    let i64_max: i64 = 9223372036854775807i64

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--rows") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 0i64, i64_max, "--rows")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; n_rows = pv as usize
      } else if arg_eq(tmp, n, "--customers") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 0i64, i64_max, "--customers")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; n_cust = pv as usize
      } else if arg_eq(tmp, n, "--batches") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 1i64, 2048usize as i64, "--batches")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; n_batches = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 1i64, i64_max, "--jobs")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; jobs = pv as usize
      } else if arg_eq(tmp, n, "--seed") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 0i64, i64_max, "--seed")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; seed = pv as u64
      } else if arg_eq(tmp, n, "--min-amount") {
        let pv: i64 = parse_u64_flag(ai, argc, tmp, 0i64, i64_max, "--min-amount")
        if pv < 0i64 { return 2i32 }
        ai = ai + 1usize; min_amount = pv as f64
      } else if arg_eq(tmp, n, "--format") {
        if ai + 1usize >= argc { stderr_str("phase_arrow: --format requires auto|file|stream\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if arg_eq(tmp, vn, "auto") { fmt_hint = FMT_AUTO }
        else if arg_eq(tmp, vn, "file") { fmt_hint = FMT_FILE; to_file = true }
        else if arg_eq(tmp, vn, "stream") { fmt_hint = FMT_STREAM; to_file = false }
        else { stderr_str("phase_arrow: invalid --format\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--to") {
        if ai + 1usize >= argc { stderr_str("phase_arrow: --to requires file|stream\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if arg_eq(tmp, vn, "file") { to_file = true; has_to = true }
        else if arg_eq(tmp, vn, "stream") { to_file = false; has_to = true }
        else { stderr_str("phase_arrow: invalid --to\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_arrow: --out requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if copy_cstr_arg(out_path, tmp, vn) != 0i32 { return 2i32 }
        out_path_len = vn
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_arrow: unknown flag\n"); return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_arrow: unknown command\n"); return 2i32 }
        copy_pure(cmd, 0usize, tmp, 0usize, n); cmd_len = n
      } else if pos1_len == 0usize {
        if copy_cstr_arg(pos1, tmp, n) != 0i32 { return 2i32 }
        pos1_len = n
      } else if pos2_len == 0usize {
        if copy_cstr_arg(pos2, tmp, n) != 0i32 { return 2i32 }
        pos2_len = n
      } else {
        stderr_str("phase_arrow: unexpected positional argument\n"); return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize { print_help(color); return 0i32 }
    if arg_eq(cmd, cmd_len, "parity") || arg_eq(cmd, cmd_len, "selftest") { return run_parity(color) }
    if arg_eq(cmd, cmd_len, "bench") { return run_bench(n_rows, n_cust, n_batches, jobs, color) }

    if arg_eq(cmd, cmd_len, "gen") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_arrow: gen requires <out_orders> <out_customers>\n"); return 2i32
      }
      let use_file: bool = if fmt_hint == FMT_STREAM { false } else { true }
      let nr_a: usize = if n_rows == 0usize { 1usize } else { n_rows }
      let mut s_oid = alloc<i64>(nr_a) in mr
      let mut s_cid = alloc<i64>(nr_a) in mr
      let mut s_amt = alloc<f64>(nr_a) in mr
      let mut s_pri = alloc<u8>(nr_a) in mr
      let mut s_cat = alloc<i32>(nr_a) in mr
      let mut s_nc = alloc<u8>(nr_a) in mr
      let mut sv0 = alloc<u8>(nr_a) in mr
      let mut sv1 = alloc<u8>(nr_a) in mr
      let mut sv2 = alloc<u8>(nr_a) in mr
      let mut sv3 = alloc<u8>(nr_a) in mr
      let mut sv4 = alloc<u8>(nr_a) in mr
      let mut sv5 = alloc<u8>(nr_a) in mr
      if n_rows > 0usize && n_rows <= nr_a {
        fill_orders_source(n_rows, n_cust, seed, s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5, 0usize, n_rows)
      }

      let o_cap: usize = (n_rows * 44usize) + (n_batches * 2048usize) + 131072usize
      let c_cap: usize = (n_cust * 48usize) + 131072usize
      if o_cap < 8usize || c_cap < 8usize { return 1i32 }
      let mut o_ipc = alloc<u8>(o_cap) in mr
      let mut c_ipc = alloc<u8>(c_cap) in mr
      let olen: usize = write_orders_ipc_from_src(o_ipc, n_rows, n_batches, use_file, jobs, s_oid, s_cid, s_amt, s_pri, s_cat, s_nc, sv0, sv1, sv2, sv3, sv4, sv5)
      let clen: usize = write_customers_ipc(c_ipc, n_cust, use_file, seed)
      if write_file_all(pos1, o_ipc, olen) != 0i32 || write_file_all(pos2, c_ipc, clen) != 0i32 {
        stderr_str("phase_arrow: failed to write output file\n"); return 1i32
      }
      stdout_badge(color, "GEN OK")
      stdout_str(" format="); stdout_str(if use_file { "file" } else { "stream" })
      stdout_kv_u64(" orders_rows=", n_rows as u64)
      stdout_kv_u64(" orders_bytes=", olen as u64)
      stdout_kv_u64(" customers_rows=", n_cust as u64)
      stdout_kv_u64(" customers_bytes=", clen as u64); stdout_str("\n")
      return 0i32
    }

    let is_val: bool = arg_eq(cmd, cmd_len, "validate")
    let is_ins: bool = arg_eq(cmd, cmd_len, "inspect")
    let is_cvt: bool = arg_eq(cmd, cmd_len, "convert")
    let is_qry: bool = arg_eq(cmd, cmd_len, "query")
    if is_val || is_ins || is_cvt || is_qry {
      if pos1_len == 0usize || ((is_cvt || is_qry) && pos2_len == 0usize) || (is_cvt && !has_to) {
        stderr_str("phase_arrow: missing required path or --to file|stream\n"); return 2i32
      }
      let osz_i: i64 = file_size_of(pos1)
      if osz_i < 0i64 { stderr_str("phase_arrow: cannot open input file\n"); return 1i32 }
      let osz: usize = osz_i as usize
      let mut o_buf = alloc<u8>(if osz == 0usize { 1usize } else { osz }) in mr
      if osz > 0usize && read_file_exact(pos1, o_buf, osz) < 0i64 { stderr_str("phase_arrow: read failed\n"); return 1i32 }
      let mut o_pm = alloc<u64>(16usize) in mr
      let mut o_ct = alloc<u8>(32usize) in mr
      let mut o_cn = alloc<u8>(32usize) in mr
      let mut o_cd = alloc<i64>(32usize) in mr
      let mut o_np = alloc<u8>(MAX_NAME_POOL) in mr
      let mut o_no = alloc<usize>(32usize) in mr
      let mut o_nl = alloc<usize>(32usize) in mr
      let mut o_di = alloc<usize>(32usize * 8usize) in mr
      let mut o_dl = alloc<usize>(32usize) in mr
      let mut o_br = alloc<usize>(2048usize) in mr
      let mut o_bc = alloc<usize>(2048usize * 32usize * 8usize) in mr
      let use_hint: i32 = if is_cvt || is_qry { FMT_AUTO } else { fmt_hint }
      let rco: i32 = arrow_read_ipc(o_buf, osz, use_hint, jobs, o_pm, o_ct, o_cn, o_cd, o_np, o_no, o_nl, o_di, o_dl, o_br, o_bc)
      if rco != OK { return stderr_code("phase_arrow: INVALID_ARROW_IPC ", rco) }
      if is_val || is_ins {
        let v_nc: usize = o_pm[2usize] as usize
        let v_nd: usize = o_pm[3usize] as usize
        let v_nb: usize = o_pm[4usize] as usize
        if v_nc > 32usize || v_nd > 32usize || v_nb > 2048usize {
          return stderr_code("phase_arrow: INVALID_ARROW_IPC ", ERR_CAPACITY)
        }
        let dig: u64 = arrow_logical_digest(
          o_buf, v_nc, o_ct, o_cn, o_cd, o_np, o_no, o_nl,
          v_nd, o_di, v_nb, o_br, o_bc
        )
        stdout_badge(color, "ARROW OK")
        stdout_str(" format="); stdout_str(if o_pm[0usize] == 1u64 { "file" } else { "stream" })
        stdout_kv_u64(" version=V", o_pm[1usize] + 1u64)
        stdout_kv_u64(" cols=", o_pm[2usize])
        stdout_kv_u64(" dicts=", o_pm[3usize])
        stdout_kv_u64(" batches=", o_pm[4usize])
        stdout_kv_u64(" rows=", o_pm[5usize])
        stdout_kv_u64(" align64=", o_pm[6usize])
        stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
        if is_ins {
          let ncols: usize = o_pm[2usize] as usize
          let nb: usize = o_pm[4usize] as usize
          for ci in 0usize..ncols {
            let mut tot_n: u64 = 0u64
            for bi in 0usize..nb { tot_n = tot_n + (o_bc[((bi * 32usize) + ci) * 8usize] as u64) }
            stdout_kv_u64("  col[", ci as u64); stdout_str("] ")
            stdout_slice(o_np, o_no[ci], o_nl[ci])
            stdout_str(": "); stdout_str(col_type_name(o_ct[ci]))
            stdout_kv_u64(" nullable=", o_cn[ci] as u64)
            stdout_kv_u64(" nulls=", tot_n); stdout_str("\n")
          }
        }
        return 0i32
      }
      if is_cvt {
        let out_cap: usize = (osz * 2usize) + 262144usize
        if out_cap < 8usize { return stderr_code("phase_arrow: INVALID_ARROW_IPC ", ERR_CAPACITY) }
        let mut out_buf = alloc<u8>(out_cap) in mr
        let p_nc: usize = o_pm[2usize] as usize
        let p_nd: usize = o_pm[3usize] as usize
        let p_nb: usize = o_pm[4usize] as usize
        if p_nc > 32usize || p_nd > 32usize || p_nb > 2048usize {
          return stderr_code("phase_arrow: INVALID_ARROW_IPC ", ERR_CAPACITY)
        }
        let olen: usize = arrow_convert_ipc(
          o_buf, osz, to_file, p_nc, o_ct, o_cn, o_cd, o_np, o_no, o_nl,
          p_nd, o_di, o_dl, p_nb, o_br, o_bc, out_buf
        )
        if write_file_all(pos2, out_buf, olen) != 0i32 { stderr_str("phase_arrow: write failed\n"); return 1i32 }
        stdout_badge(color, "CONVERT OK")
        stdout_str(" to="); stdout_str(if to_file { "file" } else { "stream" })
        stdout_kv_u64(" bytes=", olen as u64)
        stdout_kv_u64(" rows=", o_pm[5usize]); stdout_str("\n")
        return 0i32
      }
      let csz_i: i64 = file_size_of(pos2)
      if csz_i < 0i64 { stderr_str("phase_arrow: cannot open input file\n"); return 1i32 }
      let csz: usize = csz_i as usize
      let mut c_buf = alloc<u8>(if csz == 0usize { 1usize } else { csz }) in mr
      if csz > 0usize && read_file_exact(pos2, c_buf, csz) < 0i64 { stderr_str("phase_arrow: read customers failed\n"); return 1i32 }
      let mut c_pm = alloc<u64>(16usize) in mr
      let mut c_ct = alloc<u8>(32usize) in mr
      let mut c_cn = alloc<u8>(32usize) in mr
      let mut c_cd = alloc<i64>(32usize) in mr
      let mut c_np = alloc<u8>(MAX_NAME_POOL) in mr
      let mut c_no = alloc<usize>(32usize) in mr
      let mut c_nl = alloc<usize>(32usize) in mr
      let mut c_di = alloc<usize>(32usize * 8usize) in mr
      let mut c_dl = alloc<usize>(32usize) in mr
      let mut c_br = alloc<usize>(2048usize) in mr
      let mut c_bc = alloc<usize>(2048usize * 32usize * 8usize) in mr
      let rcc: i32 = arrow_read_ipc(c_buf, csz, FMT_AUTO, 1usize, c_pm, c_ct, c_cn, c_cd, c_np, c_no, c_nl, c_di, c_dl, c_br, c_bc)
      if rcc != OK { return stderr_code("phase_arrow: INVALID_ARROW_IPC ", rcc) }
      let mut res_stream = alloc<u8>(1048576usize) in mr
      let mut q_out = alloc<u64>(8usize) in mr
      let mo_nc: usize = o_pm[2usize] as usize
      let mo_nb: usize = o_pm[4usize] as usize
      let mc_nc: usize = c_pm[2usize] as usize
      let mc_nb: usize = c_pm[4usize] as usize
      if mo_nc > 32usize || mo_nb > 2048usize || mc_nc > 32usize || mc_nb > 2048usize {
        return stderr_code("phase_arrow: INVALID_ARROW_IPC ", ERR_CAPACITY)
      }
      let rcq: i32 = run_query_pipeline(
        o_buf, mo_nc, o_ct, o_cd, o_np, o_no, o_nl, o_pm[3usize] as usize, o_di, mo_nb, o_br, o_bc,
        c_buf, mc_nc, c_ct, c_cd, c_np, c_no, c_nl, c_pm[3usize] as usize, c_di, mc_nb, c_br, c_bc,
        min_amount, jobs, res_stream, q_out
      )
      if rcq != OK { return stderr_code("phase_arrow: QUERY_ERROR ", rcq) }
      if out_path_len > 0usize && write_file_all(out_path, res_stream, q_out[3usize] as usize) != 0i32 {
        stderr_str("phase_arrow: failed to write --out stream\n"); return 1i32
      }
      stdout_badge(color, "QUERY OK")
      stdout_kv_u64(" rows=", o_pm[5usize])
      stdout_kv_u64(" filtered=", q_out[0usize])
      stdout_kv_u64(" joined=", q_out[1usize])
      stdout_kv_u64(" groups=", q_out[2usize])
      stdout_kv_u64(" stream_bytes=", q_out[3usize])
      stdout_str(" digest="); stdout_hex_u64(q_out[4usize]); stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_arrow: unknown command (try --help)\n")
    2i32
  }
}
