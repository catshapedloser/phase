// phase_proto.ph -- Pure-Phase Zero-Unsafe Protocol Buffers proto3 Wire Engine,
// .proto Schema Parser, Schema-less Wire Inspector, and Protobuf<->JSON Transcoder.
//
// Zero external dependencies. Zero `unsafe`. Pure ASCII source.
// Uses POSIX `getenv`/`strlen` only for `NO_COLOR` detection.

use std::env::{env_get_bytes};
use std::fs::{stat_fields};
// Zero extern "C", zero unsafe: pure safe Phase via std::env.
//
// Architecture:
//   1. .proto Schema Compiler: parses proto3 schemas (nested messages, enums,
//      repeated, optional, oneof, map<K,V>, field options, reserved) into flat
//      cache-resident tables with O(1) direct-index field lookup (field_num 1..64)
//      and ascending field-number canonical ordering.
//   2. Strict Wire Decoder/Encoder: full proto3 wire types (0=varint, 1=i64,
//      2=len, 5=i32), zigzag sint32/sint64, fixed/sfixed, IEEE-754 float/double
//      (preserving -0.0), strict RFC 3629 UTF-8 validation, packed & unpacked
//      repeated mixing, nested message merge, map<K,V>, oneof mutual exclusion,
//      unknown-field preservation on roundtrip, nesting depth guard (<=64), and
//      fail-closed rejection of truncated wire, overlong varints (>10B or bit64+),
//      and invalid wire types (zero silent drops).
//   3. Schema-less Wire Inspector & Proto3<->JSON Transcoder: RFC 4648 Base64,
//      64-bit quoted integers, camelCase json_name, sorted map keys, enum names.
//   4. Multi-Core Benchmark Engine: `par for` chunked processing across 15 cores
//      producing exact 64-bit FNV-1a + SplitMix64 parity digests.

// ============================================================================
// 1. Constants: Wire Types, Field Types, Error Codes, Capacities
// ============================================================================

const WT_VARINT: u32 = 0u32
const WT_I64: u32 = 1u32
const WT_LEN: u32 = 2u32
const WT_I32: u32 = 5u32

const FT_DOUBLE: u8 = 1u8
const FT_FLOAT: u8 = 2u8
const FT_INT64: u8 = 3u8
const FT_UINT64: u8 = 4u8
const FT_INT32: u8 = 5u8
const FT_FIXED64: u8 = 6u8
const FT_FIXED32: u8 = 7u8
const FT_BOOL: u8 = 8u8
const FT_STRING: u8 = 9u8
const FT_BYTES: u8 = 10u8
const FT_UINT32: u8 = 11u8
const FT_ENUM: u8 = 12u8
const FT_SFIXED32: u8 = 13u8
const FT_SFIXED64: u8 = 14u8
const FT_SINT32: u8 = 15u8
const FT_SINT64: u8 = 16u8
const FT_MESSAGE: u8 = 17u8

// Error codes
const ERR_OK: i32 = 0i32
const ERR_TRUNCATED: i32 = 1i32
const ERR_OVERLONG_VARINT: i32 = 2i32
const ERR_BAD_FIELD_NUM: i32 = 3i32
const ERR_BAD_WIRE_TYPE: i32 = 4i32
const ERR_INVALID_UTF8: i32 = 5i32
const ERR_MAX_DEPTH: i32 = 6i32
const ERR_WIRE_MISMATCH: i32 = 7i32
const ERR_CAPACITY: i32 = 8i32
const ERR_JSON_SYNTAX: i32 = 9i32
const ERR_JSON_VALUE: i32 = 10i32
const ERR_BASE64: i32 = 11i32
const ERR_SCHEMA: i32 = 12i32

const MAX_DEPTH: usize = 64usize
const NO_U32: u32 = 4294967295u32
const MAX_FIELD_NUM: u64 = 536870911u64

// Schema table capacities
const MAX_MSGS: usize = 256usize
const MAX_FIELDS: usize = 2048usize
const MAX_ENUMS: usize = 128usize
const MAX_EVALUES: usize = 1024usize
const MAX_SSTR: usize = 131072usize
const LUT_SIZE: usize = 65usize

// Schema packed u32 offsets (s_u32)
// Messages: [0..MAX_MSGS) name_off, name_len, field_start, field_count, is_map_entry, oneof_count
const SM_NAME_OFF: usize = 0usize
const SM_NAME_LEN: usize = 256usize
const SM_FSTART: usize = 512usize
const SM_FCOUNT: usize = 768usize
const SM_IS_MAP: usize = 1024usize
const SM_ONEOF_CNT: usize = 1280usize
// Fields: [1536..)
const SF_NUM: usize = 1536usize
const SF_NAME_OFF: usize = 3584usize
const SF_NAME_LEN: usize = 5632usize
const SF_JNAME_OFF: usize = 7680usize
const SF_JNAME_LEN: usize = 9728usize
const SF_SUB_IDX: usize = 11776usize
const SF_TNAME_OFF: usize = 13824usize
const SF_TNAME_LEN: usize = 15872usize
const SF_ONEOF_ID: usize = 17920usize
// Enums: [19968..)
const SE_NAME_OFF: usize = 19968usize
const SE_NAME_LEN: usize = 20096usize
const SE_VSTART: usize = 20224usize
const SE_VCOUNT: usize = 20352usize
// Enum values: [20480..)
const SEV_NAME_OFF: usize = 20480usize
const SEV_NAME_LEN: usize = 21504usize
const SEV_NUM: usize = 22528usize
// Counts: [23552..23560)
const S_CNT_MSGS: usize = 23552usize
const S_CNT_FIELDS: usize = 23553usize
const S_CNT_ENUMS: usize = 23554usize
const S_CNT_EVALUES: usize = 23555usize
const S_CNT_SSTR: usize = 23556usize
// Direct field LUT: MAX_MSGS * LUT_SIZE = 256 * 65 = 16640
const S_LUT_BASE: usize = 23568usize
const S_U32_TOTAL: usize = 40256usize

// Schema packed u8 offsets (s_u8)
const SU8_STR: usize = 0usize
const SU8_FTYPE: usize = 131072usize
const SU8_FREP: usize = 133120usize
const SU8_FPACKED: usize = 135168usize
const SU8_FMAP: usize = 137216usize
const SU8_TOTAL: usize = 139264usize

// Per-worker / single-message decode arena state indices (da_st)
const DA_MSG_TOP: usize = 0usize
const DA_ENT_TOP: usize = 1usize
const DA_UNK_TOP: usize = 2usize
const DA_STR_TOP: usize = 3usize
const DA_MSG_CAP: usize = 4usize
const DA_ENT_CAP: usize = 5usize
const DA_UNK_CAP: usize = 6usize
const DA_STR_CAP: usize = 7usize
const DA_ST_TOTAL: usize = 8usize

const N_PAR_CHUNKS: usize = 512usize
const SLOT_CAP: usize = 32usize
const SLOT_STRIDE: usize = 64usize

// ============================================================================
// 2. Output Buffer, ANSI Colors, Hashing, Varint, ZigZag, UTF-8, Base64
// ============================================================================

fn out_flush(buf: &mut [u8], pos: &mut [usize]) {
  if pos.len() < 1usize { return }
  let n: usize = pos[0usize]
  if n > 0usize && n <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[0usize..n])
    pos[0usize] = 0usize
  }
}

fn out_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  if pos.len() < 1usize { return }
  let p: usize = pos[0usize]
  if p >= buf.len() { out_flush(buf, pos) }
  let p2: usize = pos[0usize]
  if p2 < buf.len() {
    buf[p2] = b
    pos[0usize] = p2 + 1usize
  }
}

fn out_str(buf: &mut [u8], pos: &mut [usize], s: str) {
  let n: usize = s.len()
  for i in 0usize..n { out_byte(buf, pos, str_byte(s, i)) }
}

fn out_slice(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) {
  if len == 0usize || off >= src.len() { return }
  let avail: usize = src.len() - off
  let lim: usize = if len <= avail { len } else { avail }
  for i in 0usize..lim { out_byte(buf, pos, src[off + i]) }
}

fn out_u64(buf: &mut [u8], pos: &mut [usize], v_in: u64) {
  if v_in == 0u64 { out_byte(buf, pos, 48u8); return }
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  while v > 0u64 && n < 24usize && n < tmp.len() {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  while n > 0usize {
    n = n - 1usize
    if n < tmp.len() { out_byte(buf, pos, tmp[n]) }
  }
}

fn out_i64(buf: &mut [u8], pos: &mut [usize], v: i64) {
  if v < 0i64 {
    out_byte(buf, pos, 45u8)
    let mag: u64 = wrapping_sub(0u64, v as u64)
    out_u64(buf, pos, mag)
  } else {
    out_u64(buf, pos, v as u64)
  }
}

fn out_hex64(buf: &mut [u8], pos: &mut [usize], v: u64) {
  let mut shift: u64 = 60u64
  for _k in 0usize..16usize {
    let nib: u8 = ((v >> shift) & 15u64) as u8
    let ch: u8 = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
    out_byte(buf, pos, ch)
    if shift >= 4u64 { shift = shift - 4u64 }
  }
}

fn out_hex_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  let hi: u8 = (b >> 4u8) & 15u8
  let lo: u8 = b & 15u8
  out_byte(buf, pos, if hi < 10u8 { 48u8 + hi } else { 87u8 + hi })
  out_byte(buf, pos, if lo < 10u8 { 48u8 + lo } else { 87u8 + lo })
}

fn out_ms2(buf: &mut [u8], pos: &mut [usize], ns: u64) {
  let h_ms: u64 = (ns + 5000u64) / 10000u64
  let whole: u64 = h_ms / 100u64
  let frac: u64 = h_ms % 100u64
  out_u64(buf, pos, whole)
  out_byte(buf, pos, 46u8)
  out_byte(buf, pos, (48u64 + (frac / 10u64)) as u8)
  out_byte(buf, pos, (48u64 + (frac % 10u64)) as u8)
}

fn out_ansi_rgb(buf: &mut [u8], pos: &mut [usize], color_on: i32, r: u64, g: u64, b: u64, bold: i32) {
  if color_on == 0i32 { return }
  out_byte(buf, pos, 27u8)
  if bold != 0i32 { out_str(buf, pos, "[1;38;2;") } else { out_str(buf, pos, "[38;2;") }
  out_u64(buf, pos, r); out_byte(buf, pos, 59u8)
  out_u64(buf, pos, g); out_byte(buf, pos, 59u8)
  out_u64(buf, pos, b); out_byte(buf, pos, 109u8)
}

fn out_ansi_reset(buf: &mut [u8], pos: &mut [usize], color_on: i32) {
  if color_on == 0i32 { return }
  out_byte(buf, pos, 27u8); out_str(buf, pos, "[0m")
}

fn c_purple(buf: &mut [u8], pos: &mut [usize], on: i32) { out_ansi_rgb(buf, pos, on, 168u64, 85u64, 247u64, 1i32) }
fn c_blue(buf: &mut [u8], pos: &mut [usize], on: i32) { out_ansi_rgb(buf, pos, on, 37u64, 99u64, 235u64, 1i32) }
fn c_cyan(buf: &mut [u8], pos: &mut [usize], on: i32) { out_ansi_rgb(buf, pos, on, 34u64, 211u64, 238u64, 0i32) }
fn c_amber(buf: &mut [u8], pos: &mut [usize], on: i32) { out_ansi_rgb(buf, pos, on, 245u64, 158u64, 11u64, 1i32) }
fn c_dim(buf: &mut [u8], pos: &mut [usize], on: i32) { out_ansi_rgb(buf, pos, on, 148u64, 163u64, 184u64, 0i32) }

fn stderr_str(s: str) {
  region r {
    let n: usize = s.len()
    let cap: usize = if n == 0usize { 1usize } else { n }
    let mut b = alloc<u8>(cap) in r
    if b.len() < n { return }
    for i in 0usize..n { b[i] = str_byte(s, i) }
    if n > 0usize { let _w: i64 = write_stderr_bytes(&b[0usize..n]) }
  }
}

fn err_name(code: i32) -> str {
  if code == ERR_OK { return "OK" }
  if code == ERR_TRUNCATED { return "TRUNCATED_WIRE" }
  if code == ERR_OVERLONG_VARINT { return "OVERLONG_VARINT" }
  if code == ERR_BAD_FIELD_NUM { return "INVALID_FIELD_NUMBER" }
  if code == ERR_BAD_WIRE_TYPE { return "INVALID_WIRE_TYPE" }
  if code == ERR_INVALID_UTF8 { return "INVALID_UTF8" }
  if code == ERR_MAX_DEPTH { return "MAX_NESTING_DEPTH" }
  if code == ERR_WIRE_MISMATCH { return "WIRE_TYPE_MISMATCH" }
  if code == ERR_CAPACITY { return "ARENA_CAPACITY_EXCEEDED" }
  if code == ERR_JSON_SYNTAX { return "JSON_SYNTAX_ERROR" }
  if code == ERR_JSON_VALUE { return "JSON_VALUE_ERROR" }
  if code == ERR_BASE64 { return "INVALID_BASE64" }
  if code == ERR_SCHEMA { return "SCHEMA_ERROR" }
  return "UNKNOWN_ERROR"
}

// Pure buffer append helpers (zero I/O, safe inside `par for` workers)
#inline
fn j_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  if pos.len() < 1usize { return }
  let p: usize = pos[0usize]
  if p < buf.len() {
    buf[p] = b
    pos[0usize] = p + 1usize
  }
}

fn j_str(buf: &mut [u8], pos: &mut [usize], s: str) {
  let n: usize = s.len()
  for i in 0usize..n { j_byte(buf, pos, str_byte(s, i)) }
}

fn j_slice(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) {
  if len == 0usize || off >= src.len() { return }
  let avail: usize = src.len() - off
  let lim: usize = if len <= avail { len } else { avail }
  for i in 0usize..lim { j_byte(buf, pos, src[off + i]) }
}

fn j_u64(buf: &mut [u8], pos: &mut [usize], v_in: u64) {
  if v_in == 0u64 { j_byte(buf, pos, 48u8); return }
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  while v > 0u64 && n < 24usize && n < tmp.len() {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  while n > 0usize {
    n = n - 1usize
    if n < tmp.len() { j_byte(buf, pos, tmp[n]) }
  }
}

fn j_i64(buf: &mut [u8], pos: &mut [usize], v: i64) {
  if v < 0i64 {
    j_byte(buf, pos, 45u8)
    j_u64(buf, pos, wrapping_sub(0u64, v as u64))
  } else {
    j_u64(buf, pos, v as u64)
  }
}

fn j_hex_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  let hi: u8 = (b >> 4u8) & 15u8
  let lo: u8 = b & 15u8
  j_byte(buf, pos, if hi < 10u8 { 48u8 + hi } else { 87u8 + hi })
  j_byte(buf, pos, if lo < 10u8 { 48u8 + lo } else { 87u8 + lo })
}

fn j_base64(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) {
  if off > src.len() || len > src.len() - off { return }
  let mut i: usize = 0usize
  while i + 3usize <= len {
    let idx: usize = off + i
    if idx + 2usize >= src.len() { return }
    let b0: u32 = src[idx] as u32
    let b1: u32 = src[idx + 1usize] as u32
    let b2: u32 = src[idx + 2usize] as u32
    let t: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    j_byte(buf, pos, b64_enc_char(((t >> 18u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char(((t >> 12u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char(((t >> 6u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char((t & 63u32) as u8))
    i = i + 3usize
  }
  let rem: usize = len - i
  if rem == 1usize {
    let idx: usize = off + i
    if idx >= src.len() { return }
    let b0: u32 = src[idx] as u32
    j_byte(buf, pos, b64_enc_char(((b0 >> 2u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char(((b0 << 4u32) & 63u32) as u8))
    j_byte(buf, pos, 61u8); j_byte(buf, pos, 61u8)
  } else if rem == 2usize {
    let idx: usize = off + i
    if idx + 1usize >= src.len() { return }
    let b0: u32 = src[idx] as u32
    let b1: u32 = src[idx + 1usize] as u32
    let t: u32 = (b0 << 10u32) | (b1 << 2u32)
    j_byte(buf, pos, b64_enc_char(((t >> 12u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char(((t >> 6u32) & 63u32) as u8))
    j_byte(buf, pos, b64_enc_char((t & 63u32) as u8))
    j_byte(buf, pos, 61u8)
  }
}

fn safe_file_size(path: str) -> i64 {
  let mut st_f: [u64; 8] = [0u64; 8]
  if stat_fields(path.as_bytes(), &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    return -1i64
  }
  return st_f[4usize] as i64
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

// Byte comparison helpers
fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if off + len > buf.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  return true
}

fn bytes_eq(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool
  requires a_off <= a.len() && a_len <= a.len() - a_off && b_off <= b.len() && b_len <= b.len() - b_off
{
  if a_len != b_len { return false }
  for i in 0usize..a_len {
    if a[a_off + i] != b[b_off + i] { return false }
  }
  return true
}

fn bytes_cmp(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> i32 {
  let n: usize = if a_len < b_len { a_len } else { b_len }
  for i in 0usize..n {
    let ca: u8 = a[a_off + i]
    let cb: u8 = b[b_off + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  return 0i32
}

// FNV-1a + SplitMix64 for exact 3-way parity digests
#inline
fn fnv1a_byte(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

#inline
fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  h = fnv1a_byte(h, (v & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 8u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 16u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 24u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 32u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 40u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 48u64) & 255u64) as u8)
  h = fnv1a_byte(h, ((v >> 56u64) & 255u64) as u8)
  return h
}

#inline
fn fnv1a_slice(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let end: usize = off + len
  if end > buf.len() { return h }
  let mut p: usize = off
  let lim8: usize = off + (len & (!7usize))
  while p < lim8 {
    let w0: u32 = load_le32(buf, p)
    let w1: u32 = load_le32(buf, p + 4usize)
    h = wrapping_mul(h ^ ((w0 & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w0 >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w0 >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ ((w0 >> 24u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ ((w1 & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w1 >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w1 >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ ((w1 >> 24u32) as u64), 1099511628211u64)
    p = p + 8usize
  }
  while p < end {
    h = fnv1a_byte(h, buf[p])
    p = p + 1usize
  }
  return h
}

#inline
fn copy_bytes_fast(dst: &mut [u8], dp: usize, src: &[u8], sp: usize, len: usize) {
  if len == 0usize { return }
  if dp + len > dst.len() || sp + len > src.len() { return }
  let mut i: usize = 0usize
  let lim4: usize = len & (!3usize)
  while i < lim4 {
    store_le32(dst, dp + i, load_le32(src, sp + i))
    i = i + 4usize
  }
  while i < len {
    dst[dp + i] = src[sp + i]
    i = i + 1usize
  }
}

#inline
fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = wrapping_add(x_in, 0x9e3779b97f4a7c15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  return z ^ (z >> 31u64)
}

// ZigZag codecs
#inline
fn zigzag32_enc(v: i32) -> u32 {
  let u: u32 = v as u32
  let mask: u32 = if v < 0i32 { 0xFFFFFFFFu32 } else { 0u32 }
  return (u << 1u32) ^ mask
}

#inline
fn zigzag32_dec(u: u32) -> i32 {
  return ((u >> 1u32) ^ wrapping_sub(0u32, u & 1u32)) as i32
}

#inline
fn zigzag64_enc(v: i64) -> u64 {
  let u: u64 = v as u64
  let mask: u64 = if v < 0i64 { 0xFFFFFFFFFFFFFFFFu64 } else { 0u64 }
  return (u << 1u64) ^ mask
}

#inline
fn zigzag64_dec(u: u64) -> i64 {
  return ((u >> 1u64) ^ wrapping_sub(0u64, u & 1u64)) as i64
}

// Little-endian fixed32/fixed64 loads & stores via native load_le32/store_le32
#inline
fn read_u32_le(buf: &[u8], p: usize) -> u32 {
  if p + 4usize > buf.len() { return 0u32 }
  return load_le32(buf, p)
}

#inline
fn read_u64_le(buf: &[u8], p: usize) -> u64 {
  if p + 8usize > buf.len() { return 0u64 }
  let lo: u64 = load_le32(buf, p) as u64
  let hi: u64 = load_le32(buf, p + 4usize) as u64
  return lo | (hi << 32u64)
}

#inline
fn write_u32_le(dst: &mut [u8], p: usize, v: u32) {
  if p + 4usize > dst.len() { return }
  store_le32(dst, p, v)
}

#inline
fn write_u64_le(dst: &mut [u8], p: usize, v: u64) {
  if p + 8usize > dst.len() { return }
  store_le32(dst, p, (v & 0xFFFFFFFFu64) as u32)
  store_le32(dst, p + 4usize, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
}

// Strict varint decoder: fast 1-byte inline path + cold multi-byte slow path
fn decode_varint_slow(buf: &[u8], pos: &mut [usize], end: usize, b0: u8, out_v: &mut [u64]) -> i32 {
  if pos.len() < 1usize || out_v.len() < 1usize { return ERR_CAPACITY }
  let lim: usize = if end <= buf.len() { end } else { return ERR_TRUNCATED }
  let p: usize = pos[0usize]
  let mut val: u64 = (b0 & 127u8) as u64
  let mut shift: u64 = 7u64
  let mut cur: usize = p + 1usize
  for _i in 1usize..9usize {
    if cur >= lim { return ERR_TRUNCATED }
    let b: u8 = buf[cur]
    cur = cur + 1usize
    val = val | (((b & 127u8) as u64) << (shift & 63u64))
    if b < 128u8 {
      out_v[0usize] = val
      pos[0usize] = cur
      return ERR_OK
    }
    shift = shift + 7u64
  }
  // 10th byte (bit 63 only; must have continuation bit 0 and value <= 1)
  if cur >= lim { return ERR_TRUNCATED }
  let b9: u8 = buf[cur]
  if b9 > 1u8 { return ERR_OVERLONG_VARINT }
  val = val | ((b9 as u64) << 63u64)
  out_v[0usize] = val
  pos[0usize] = cur + 1usize
  return ERR_OK
}

#inline
fn decode_varint(buf: &[u8], pos: &mut [usize], end: usize, out_v: &mut [u64]) -> i32 {
  if pos.len() < 1usize || out_v.len() < 1usize { return ERR_CAPACITY }
  let lim: usize = if end <= buf.len() { end } else { return ERR_TRUNCATED }
  let p: usize = pos[0usize]
  if p >= lim { return ERR_TRUNCATED }
  let b0: u8 = buf[p]
  if b0 < 128u8 {
    out_v[0usize] = b0 as u64
    pos[0usize] = p + 1usize
    return ERR_OK
  }
  let p1: usize = p + 1usize
  if p1 < lim {
    let b1: u8 = buf[p1]
    if b1 < 128u8 {
      out_v[0usize] = ((b0 & 127u8) as u64) | ((b1 as u64) << 7u64)
      pos[0usize] = p + 2usize
      return ERR_OK
    }
  }
  return decode_varint_slow(buf, pos, lim, b0, out_v)
}

// Varint encoder: fast 1-byte inline path + cold multi-byte slow path
fn encode_varint_slow(dst: &mut [u8], pos: &mut [usize], v_in: u64) -> i32 {
  if pos.len() < 1usize { return ERR_CAPACITY }
  let mut p: usize = pos[0usize]
  let cap: usize = dst.len()
  let mut v: u64 = v_in
  while v >= 128u64 {
    if p >= cap { return ERR_CAPACITY }
    dst[p] = ((v & 127u64) | 128u64) as u8
    p = p + 1usize
    v = v >> 7u64
  }
  if p >= cap { return ERR_CAPACITY }
  dst[p] = v as u8
  pos[0usize] = p + 1usize
  return ERR_OK
}

#inline
fn encode_varint(dst: &mut [u8], pos: &mut [usize], v_in: u64) -> i32 {
  if pos.len() < 1usize { return ERR_CAPACITY }
  let p: usize = pos[0usize]
  if v_in < 128u64 {
    if p >= dst.len() { return ERR_CAPACITY }
    dst[p] = v_in as u8
    pos[0usize] = p + 1usize
    return ERR_OK
  }
  if v_in < 16384u64 {
    let p1: usize = p + 1usize
    if p1 >= dst.len() { return ERR_CAPACITY }
    dst[p] = ((v_in & 127u64) | 128u64) as u8
    dst[p1] = (v_in >> 7u64) as u8
    pos[0usize] = p + 2usize
    return ERR_OK
  }
  return encode_varint_slow(dst, pos, v_in)
}

// Strict RFC 3629 UTF-8 validator with 8-byte/4-byte SWAR ASCII fast path
fn validate_utf8(buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off { return false }
  let end: usize = off + len
  let mut i: usize = off
  while i + 8usize <= end {
    let w0: u32 = load_le32(buf, i)
    let w1: u32 = load_le32(buf, i + 4usize)
    if ((w0 | w1) & 0x80808080u32) == 0u32 {
      i = i + 8usize
    } else {
      break
    }
  }
  while i + 4usize <= end {
    if (load_le32(buf, i) & 0x80808080u32) == 0u32 {
      i = i + 4usize
    } else {
      break
    }
  }
  while i < end {
    let b0: u8 = buf[i]
    if b0 < 0x80u8 {
      i = i + 1usize
    } else if b0 >= 0xC2u8 && b0 <= 0xDFu8 {
      let i1: usize = i + 1usize
      if i1 >= end { return false }
      let b1: u8 = buf[i1]
      if (b1 & 0xC0u8) != 0x80u8 { return false }
      i = i + 2usize
    } else if b0 == 0xE0u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i2 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      if b1 < 0xA0u8 || b1 > 0xBFu8 || (b2 & 0xC0u8) != 0x80u8 { return false }
      i = i + 3usize
    } else if (b0 >= 0xE1u8 && b0 <= 0xECu8) || (b0 >= 0xEEu8 && b0 <= 0xEFu8) {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i2 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      if (b1 & 0xC0u8) != 0x80u8 || (b2 & 0xC0u8) != 0x80u8 { return false }
      i = i + 3usize
    } else if b0 == 0xEDu8 {
      // Reject UTF-16 surrogates U+D800..U+DFFF (b1 must be 0x80..0x9F)
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i2 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      if b1 < 0x80u8 || b1 > 0x9Fu8 || (b2 & 0xC0u8) != 0x80u8 { return false }
      i = i + 3usize
    } else if b0 == 0xF0u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      let i3: usize = i + 3usize
      if i3 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      let b3: u8 = buf[i3]
      if b1 < 0x90u8 || b1 > 0xBFu8 || (b2 & 0xC0u8) != 0x80u8 || (b3 & 0xC0u8) != 0x80u8 { return false }
      i = i + 4usize
    } else if b0 >= 0xF1u8 && b0 <= 0xF3u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      let i3: usize = i + 3usize
      if i3 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      let b3: u8 = buf[i3]
      if (b1 & 0xC0u8) != 0x80u8 || (b2 & 0xC0u8) != 0x80u8 || (b3 & 0xC0u8) != 0x80u8 { return false }
      i = i + 4usize
    } else if b0 == 0xF4u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      let i3: usize = i + 3usize
      if i3 >= end { return false }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      let b3: u8 = buf[i3]
      if b1 < 0x80u8 || b1 > 0x8Fu8 || (b2 & 0xC0u8) != 0x80u8 || (b3 & 0xC0u8) != 0x80u8 { return false }
      i = i + 4usize
    } else {
      return false
    }
  }
  return true
}

// Base64 encode/decode (RFC 4648 standard + URL-safe decode)
fn b64_enc_char(v: u8) -> u8 {
  if v < 26u8 { return 65u8 + v }
  if v < 52u8 { return 97u8 + (v - 26u8) }
  if v < 62u8 { return 48u8 + (v - 52u8) }
  if v == 62u8 { return 43u8 }
  return 47u8
}

fn b64_dec_char(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8 + 26u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c - 48u8 + 52u8) as i32 }
  if c == 43u8 || c == 45u8 { return 62i32 }
  if c == 47u8 || c == 95u8 { return 63i32 }
  return -1i32
}

fn out_base64(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) {
  if pos.len() < 1usize { return }
  let need: usize = ((len + 2usize) / 3usize) * 4usize
  if pos[0usize] + need <= buf.len() {
    j_base64(buf, pos, src, off, len)
    return
  }
  let mut cur: usize = 0usize
  while cur < len {
    out_flush(buf, pos)
    let avail: usize = (buf.len() / 4usize) * 3usize
    let chunk: usize = if len - cur < avail { len - cur } else { avail }
    if chunk == 0usize { return }
    j_base64(buf, pos, src, off + cur, chunk)
    cur = cur + chunk
  }
}

fn decode_base64(src: &[u8], off: usize, len: usize, dst: &mut [u8], dst_off: usize, out_len: &mut [usize]) -> i32 {
  if out_len.len() < 1usize { return ERR_CAPACITY }
  if len == 0usize { out_len[0usize] = 0usize; return ERR_OK }
  if off > src.len() || len > src.len() - off { return ERR_BASE64 }
  let mut pad: usize = 0usize
  let mut eff: usize = len
  while eff > 0usize {
    let pi: usize = off + eff - 1usize
    if pi >= src.len() || src[pi] != 61u8 { break }
    pad = pad + 1usize
    eff = eff - 1usize
  }
  if pad > 2usize { return ERR_BASE64 }
  if (eff % 4usize) == 1usize { return ERR_BASE64 }
  let mut op: usize = dst_off
  let cap: usize = dst.len()
  let mut i: usize = 0usize
  while i + 4usize <= eff {
    let si: usize = off + i
    if si + 3usize >= src.len() { return ERR_BASE64 }
    let v0: i32 = b64_dec_char(src[si])
    let v1: i32 = b64_dec_char(src[si + 1usize])
    let v2: i32 = b64_dec_char(src[si + 2usize])
    let v3: i32 = b64_dec_char(src[si + 3usize])
    if v0 < 0i32 || v1 < 0i32 || v2 < 0i32 || v3 < 0i32 { return ERR_BASE64 }
    if op + 3usize > cap { return ERR_CAPACITY }
    let t: u32 = ((v0 as u32) << 18u32) | ((v1 as u32) << 12u32) | ((v2 as u32) << 6u32) | (v3 as u32)
    dst[op] = ((t >> 16u32) & 255u32) as u8
    dst[op + 1usize] = ((t >> 8u32) & 255u32) as u8
    dst[op + 2usize] = (t & 255u32) as u8
    op = op + 3usize
    i = i + 4usize
  }
  let rem: usize = eff - i
  if rem == 2usize {
    let si: usize = off + i
    if si + 1usize >= src.len() { return ERR_BASE64 }
    let v0: i32 = b64_dec_char(src[si])
    let v1: i32 = b64_dec_char(src[si + 1usize])
    if v0 < 0i32 || v1 < 0i32 { return ERR_BASE64 }
    if op + 1usize > cap { return ERR_CAPACITY }
    dst[op] = ((((v0 as u32) << 2u32) | ((v1 as u32) >> 4u32)) & 255u32) as u8
    op = op + 1usize
  } else if rem == 3usize {
    let si: usize = off + i
    if si + 2usize >= src.len() { return ERR_BASE64 }
    let v0: i32 = b64_dec_char(src[si])
    let v1: i32 = b64_dec_char(src[si + 1usize])
    let v2: i32 = b64_dec_char(src[si + 2usize])
    if v0 < 0i32 || v1 < 0i32 || v2 < 0i32 { return ERR_BASE64 }
    if op + 2usize > cap { return ERR_CAPACITY }
    let t: u32 = ((v0 as u32) << 10u32) | ((v1 as u32) << 4u32) | ((v2 as u32) >> 2u32)
    dst[op] = ((t >> 8u32) & 255u32) as u8
    dst[op + 1usize] = (t & 255u32) as u8
    op = op + 2usize
  }
  out_len[0usize] = op - dst_off
  return ERR_OK
}

// ============================================================================
// 3. .proto Schema Lexer & Parser
// ============================================================================

fn is_ident_start(c: u8) -> bool {
  return (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_ident_char(c: u8) -> bool {
  return is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn is_type_char(c: u8) -> bool {
  return is_ident_char(c) || c == 46u8
}

fn proto_skip_ws(src: &[u8], pos: &mut [usize], end: usize) -> i32 {
  if pos.len() < 1usize { return ERR_CAPACITY }
  if end > src.len() { return ERR_SCHEMA }
  let lim: usize = end
  let mut p: usize = pos[0usize]
  while p < lim {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p = p + 1usize
    } else if c == 47u8 && p + 1usize < lim && src[p + 1usize] == 47u8 {
      p = p + 2usize
      while p < lim && src[p] != 10u8 { p = p + 1usize }
    } else if c == 47u8 && p + 1usize < lim && src[p + 1usize] == 42u8 {
      p = p + 2usize
      let mut closed: bool = false
      while p + 1usize < lim {
        if src[p] == 42u8 && src[p + 1usize] == 47u8 {
          p = p + 2usize
          closed = true
          break
        }
        p = p + 1usize
      }
      if !closed { return ERR_SCHEMA }
    } else {
      break
    }
  }
  pos[0usize] = p
  return ERR_OK
}

fn s_intern(s_u8: &mut [u8], s_u32: &mut [u32], src: &[u8], off: usize, len: usize, out_off: &mut [u32]) -> i32 {
  if out_off.len() < 1usize || s_u32.len() <= S_CNT_SSTR { return ERR_CAPACITY }
  let top: usize = s_u32[S_CNT_SSTR] as usize
  if top + len > MAX_SSTR || SU8_STR + top + len > s_u8.len() { return ERR_CAPACITY }
  if off > src.len() || len > src.len() - off { return ERR_CAPACITY }
  for i in 0usize..len {
    s_u8[SU8_STR + top + i] = src[off + i]
  }
  out_off[0usize] = top as u32
  s_u32[S_CNT_SSTR] = (top + len) as u32
  return ERR_OK
}

fn s_intern_str(s_u8: &mut [u8], s_u32: &mut [u32], s: str, out_off: &mut [u32]) -> i32 {
  if out_off.len() < 1usize || s_u32.len() <= S_CNT_SSTR { return ERR_CAPACITY }
  let len: usize = s.len()
  let top: usize = s_u32[S_CNT_SSTR] as usize
  if top + len > MAX_SSTR || SU8_STR + top + len > s_u8.len() { return ERR_CAPACITY }
  for i in 0usize..len {
    s_u8[SU8_STR + top + i] = str_byte(s, i)
  }
  out_off[0usize] = top as u32
  s_u32[S_CNT_SSTR] = (top + len) as u32
  return ERR_OK
}

// Convert snake_case to camelCase for Proto3 json_name
fn s_intern_camel(s_u8: &mut [u8], s_u32: &mut [u32], src: &[u8], off: usize, len: usize, out_off: &mut [u32], out_len: &mut [u32]) -> i32 {
  if out_off.len() < 1usize || out_len.len() < 1usize || s_u32.len() <= S_CNT_SSTR { return ERR_CAPACITY }
  let top: usize = s_u32[S_CNT_SSTR] as usize
  if top + len > MAX_SSTR || SU8_STR + top + len > s_u8.len() { return ERR_CAPACITY }
  if off > src.len() || len > src.len() - off { return ERR_CAPACITY }
  let mut dst_i: usize = 0usize
  let mut cap_next: bool = false
  for i in 0usize..len {
    let c: u8 = src[off + i]
    if c == 95u8 {
      cap_next = true
    } else {
      let mut oc: u8 = c
      if cap_next && c >= 97u8 && c <= 122u8 {
        oc = c - 32u8
      }
      cap_next = false
      let di: usize = SU8_STR + top + dst_i
      if di >= s_u8.len() { return ERR_CAPACITY }
      s_u8[di] = oc
      dst_i = dst_i + 1usize
    }
  }
  out_off[0usize] = top as u32
  out_len[0usize] = dst_i as u32
  s_u32[S_CNT_SSTR] = (top + dst_i) as u32
  return ERR_OK
}

fn proto_read_ident(src: &[u8], pos: &mut [usize], end: usize, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pos.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize && end <= src.len()
{
  let lim: usize = end
  let p: usize = pos[0usize]
  if p >= lim || !is_ident_start(src[p]) { return false }
  let mut cur: usize = p + 1usize
  while cur < lim && is_ident_char(src[cur]) { cur = cur + 1usize }
  out_off[0usize] = p
  out_len[0usize] = cur - p
  pos[0usize] = cur
  return true
}

fn proto_read_type_ident(src: &[u8], pos: &mut [usize], end: usize, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pos.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize && end <= src.len()
{
  let lim: usize = end
  let p: usize = pos[0usize]
  if p >= lim || !(is_ident_start(src[p]) || src[p] == 46u8) { return false }
  let mut cur: usize = p + 1usize
  while cur < lim && is_type_char(src[cur]) { cur = cur + 1usize }
  out_off[0usize] = p
  out_len[0usize] = cur - p
  pos[0usize] = cur
  return true
}

fn proto_read_int(src: &[u8], pos: &mut [usize], end: usize, out_val: &mut [i64]) -> bool
  requires pos.len() >= 1usize && out_val.len() >= 1usize && end <= src.len()
{
  let lim: usize = end
  let mut p: usize = pos[0usize]
  let mut neg: bool = false
  if p < lim && src[p] == 45u8 { neg = true; p = p + 1usize }
  if p >= lim || src[p] < 48u8 || src[p] > 57u8 { return false }
  let mut v: u64 = 0u64
  while p < lim && src[p] >= 48u8 && src[p] <= 57u8 {
    v = v * 10u64 + ((src[p] - 48u8) as u64)
    p = p + 1usize
  }
  pos[0usize] = p
  out_val[0usize] = if neg { wrapping_sub(0u64, v) as i64 } else { v as i64 }
  return true
}

fn proto_read_quoted_str(src: &[u8], pos: &mut [usize], end: usize, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pos.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize && end <= src.len()
{
  let lim: usize = end
  let mut p: usize = pos[0usize]
  if p >= lim { return false }
  let q: u8 = src[p]
  if q != 34u8 && q != 39u8 { return false }
  p = p + 1usize
  let start: usize = p
  while p < lim && src[p] != q {
    if src[p] == 92u8 && p + 1usize < lim { p = p + 2usize } else { p = p + 1usize }
  }
  if p >= lim { return false }
  out_off[0usize] = start
  out_len[0usize] = p - start
  pos[0usize] = p + 1usize
  return true
}

fn proto_skip_stmt(src: &[u8], pos: &mut [usize], end: usize) -> i32 {
  if pos.len() < 1usize { return ERR_CAPACITY }
  if end > src.len() { return ERR_SCHEMA }
  let lim: usize = end
  let mut p: usize = pos[0usize]
  while p < lim {
    if src[p] == 59u8 {
      pos[0usize] = p + 1usize
      return ERR_OK
    }
    if src[p] == 34u8 || src[p] == 39u8 {
      let q: u8 = src[p]
      p = p + 1usize
      while p < lim && src[p] != q {
        if src[p] == 92u8 && p + 1usize < lim { p = p + 2usize } else { p = p + 1usize }
      }
      if p >= lim { return ERR_SCHEMA }
      p = p + 1usize
    } else {
      p = p + 1usize
    }
  }
  return ERR_SCHEMA
}

fn scalar_type_from_name(buf: &[u8], off: usize, len: usize) -> u8 {
  if bytes_eq_str(buf, off, len, "double") { return FT_DOUBLE }
  if bytes_eq_str(buf, off, len, "float") { return FT_FLOAT }
  if bytes_eq_str(buf, off, len, "int64") { return FT_INT64 }
  if bytes_eq_str(buf, off, len, "uint64") { return FT_UINT64 }
  if bytes_eq_str(buf, off, len, "int32") { return FT_INT32 }
  if bytes_eq_str(buf, off, len, "fixed64") { return FT_FIXED64 }
  if bytes_eq_str(buf, off, len, "fixed32") { return FT_FIXED32 }
  if bytes_eq_str(buf, off, len, "bool") { return FT_BOOL }
  if bytes_eq_str(buf, off, len, "string") { return FT_STRING }
  if bytes_eq_str(buf, off, len, "bytes") { return FT_BYTES }
  if bytes_eq_str(buf, off, len, "uint32") { return FT_UINT32 }
  if bytes_eq_str(buf, off, len, "sfixed32") { return FT_SFIXED32 }
  if bytes_eq_str(buf, off, len, "sfixed64") { return FT_SFIXED64 }
  if bytes_eq_str(buf, off, len, "sint32") { return FT_SINT32 }
  if bytes_eq_str(buf, off, len, "sint64") { return FT_SINT64 }
  return 0u8
}

#inline
fn is_packable_type(ft: u8) -> bool {
  return ft != FT_STRING && ft != FT_BYTES && ft != FT_MESSAGE && ft != 0u8
}

fn is_valid_map_key_type(ft: u8) -> bool {
  return ft == FT_INT32 || ft == FT_INT64 || ft == FT_UINT32 || ft == FT_UINT64 || ft == FT_SINT32 || ft == FT_SINT64 || ft == FT_FIXED32 || ft == FT_FIXED64 || ft == FT_SFIXED32 || ft == FT_SFIXED64 || ft == FT_BOOL || ft == FT_STRING
}

#inline
fn wire_type_for_field(ft: u8) -> u32 {
  if ft == FT_DOUBLE || ft == FT_FIXED64 || ft == FT_SFIXED64 { return WT_I64 }
  if ft == FT_FLOAT || ft == FT_FIXED32 || ft == FT_SFIXED32 { return WT_I32 }
  if ft == FT_STRING || ft == FT_BYTES || ft == FT_MESSAGE { return WT_LEN }
  return WT_VARINT
}

fn parse_enum_block(src: &[u8], pos: &mut [usize], end: usize, s_u8: &mut [u8], s_u32: &mut [u32]) -> i32 {
  if pos.len() < 1usize || s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  if end > src.len() { return ERR_SCHEMA }
  let lim: usize = end
  let eidx: usize = s_u32[S_CNT_ENUMS] as usize
  if eidx >= MAX_ENUMS { return ERR_CAPACITY }
  let mut noff: [usize; 1] = [0usize]
  let mut nlen: [usize; 1] = [0usize]
  if noff.len() < 1usize || nlen.len() < 1usize { return ERR_CAPACITY }
  if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
  if !proto_read_ident(src, pos, lim, &mut noff, &mut nlen) { return ERR_SCHEMA }
  let mut soff: [u32; 1] = [0u32]
  if soff.len() < 1usize { return ERR_CAPACITY }
  let rc_i: i32 = s_intern(s_u8, s_u32, src, noff[0usize], nlen[0usize], &mut soff)
  if rc_i != ERR_OK { return rc_i }
  s_u32[SE_NAME_OFF + eidx] = soff[0usize]
  s_u32[SE_NAME_LEN + eidx] = nlen[0usize] as u32
  s_u32[SE_VSTART + eidx] = s_u32[S_CNT_EVALUES]
  s_u32[SE_VCOUNT + eidx] = 0u32
  s_u32[S_CNT_ENUMS] = (eidx + 1usize) as u32

  if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
  let p0: usize = pos[0usize]
  if p0 >= lim || src[p0] != 123u8 { return ERR_SCHEMA }
  pos[0usize] = p0 + 1usize

  while true {
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pc: usize = pos[0usize]
    if pc >= lim { return ERR_SCHEMA }
    let ch: u8 = src[pc]
    if ch == 125u8 {
      pos[0usize] = pc + 1usize
      return ERR_OK
    }
    if ch == 59u8 { pos[0usize] = pc + 1usize; continue }
    let mut voff: [usize; 1] = [0usize]
    let mut vlen: [usize; 1] = [0usize]
    if voff.len() < 1usize || vlen.len() < 1usize { return ERR_CAPACITY }
    if !proto_read_ident(src, pos, lim, &mut voff, &mut vlen) { return ERR_SCHEMA }
    if bytes_eq_str(src, voff[0usize], vlen[0usize], "option") || bytes_eq_str(src, voff[0usize], vlen[0usize], "reserved") {
      if proto_skip_stmt(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      continue
    }
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pe: usize = pos[0usize]
    if pe >= lim || src[pe] != 61u8 { return ERR_SCHEMA }
    pos[0usize] = pe + 1usize
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let mut num_v: [i64; 1] = [0i64]
    if num_v.len() < 1usize { return ERR_CAPACITY }
    if !proto_read_int(src, pos, lim, &mut num_v) { return ERR_SCHEMA }
    if proto_skip_stmt(src, pos, lim) != ERR_OK { return ERR_SCHEMA }

    let vidx: usize = s_u32[S_CNT_EVALUES] as usize
    if vidx >= MAX_EVALUES { return ERR_CAPACITY }
    let rc_vi: i32 = s_intern(s_u8, s_u32, src, voff[0usize], vlen[0usize], &mut soff)
    if rc_vi != ERR_OK { return rc_vi }
    s_u32[SEV_NAME_OFF + vidx] = soff[0usize]
    s_u32[SEV_NAME_LEN + vidx] = vlen[0usize] as u32
    s_u32[SEV_NUM + vidx] = (num_v[0usize] as i32) as u32
    s_u32[S_CNT_EVALUES] = (vidx + 1usize) as u32
    s_u32[SE_VCOUNT + eidx] = s_u32[SE_VCOUNT + eidx] + 1u32
  }
  return ERR_OK
}

fn parse_field_options(
  src: &[u8],
  pos: &mut [usize],
  end: usize,
  s_u8: &mut [u8],
  s_u32: &mut [u32],
  fidx: usize
) -> i32 {
  if pos.len() < 1usize || s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL || fidx >= MAX_FIELDS { return ERR_CAPACITY }
  if end > src.len() { return ERR_SCHEMA }
  let lim: usize = end
  let p0: usize = pos[0usize]
  if p0 >= lim || src[p0] != 91u8 { return ERR_OK }
  pos[0usize] = p0 + 1usize
  while true {
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pc: usize = pos[0usize]
    if pc >= lim { return ERR_SCHEMA }
    if src[pc] == 93u8 {
      pos[0usize] = pc + 1usize
      return ERR_OK
    }
    let mut ko: [usize; 1] = [0usize]
    let mut kl: [usize; 1] = [0usize]
    if ko.len() < 1usize || kl.len() < 1usize { return ERR_CAPACITY }
    if !proto_read_type_ident(src, pos, lim, &mut ko, &mut kl) { return ERR_SCHEMA }
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pe: usize = pos[0usize]
    if pe >= lim || src[pe] != 61u8 { return ERR_SCHEMA }
    pos[0usize] = pe + 1usize
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pv: usize = pos[0usize]
    if pv >= lim { return ERR_SCHEMA }

    let qch: u8 = src[pv]
    if qch == 34u8 || qch == 39u8 {
      let mut vo: [usize; 1] = [0usize]
      let mut vl: [usize; 1] = [0usize]
      if vo.len() < 1usize || vl.len() < 1usize { return ERR_CAPACITY }
      if !proto_read_quoted_str(src, pos, lim, &mut vo, &mut vl) { return ERR_SCHEMA }
      if bytes_eq_str(src, ko[0usize], kl[0usize], "json_name") {
        let mut soff: [u32; 1] = [0u32]
        if soff.len() < 1usize { return ERR_CAPACITY }
        let rc_i: i32 = s_intern(s_u8, s_u32, src, vo[0usize], vl[0usize], &mut soff)
        if rc_i != ERR_OK { return rc_i }
        s_u32[SF_JNAME_OFF + fidx] = soff[0usize]
        s_u32[SF_JNAME_LEN + fidx] = vl[0usize] as u32
      }
    } else {
      let mut vo: [usize; 1] = [0usize]
      let mut vl: [usize; 1] = [0usize]
      if vo.len() < 1usize || vl.len() < 1usize { return ERR_CAPACITY }
      if !proto_read_ident(src, pos, lim, &mut vo, &mut vl) {
        let mut iv: [i64; 1] = [0i64]
        if !proto_read_int(src, pos, lim, &mut iv) { return ERR_SCHEMA }
      } else if bytes_eq_str(src, ko[0usize], kl[0usize], "packed") {
        if bytes_eq_str(src, vo[0usize], vl[0usize], "true") {
          s_u8[SU8_FPACKED + fidx] = 1u8
        } else if bytes_eq_str(src, vo[0usize], vl[0usize], "false") {
          s_u8[SU8_FPACKED + fidx] = 0u8
        } else {
          return ERR_SCHEMA
        }
      }
    }
    if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
    let pm: usize = pos[0usize]
    if pm < lim && src[pm] == 44u8 {
      pos[0usize] = pm + 1usize
    }
  }
  return ERR_OK
}

// Parse message block (collects fields in temp arrays, then commits contiguously after nested messages)
fn parse_message_block(
  src: &[u8],
  pos: &mut [usize],
  end: usize,
  s_u8: &mut [u8],
  s_u32: &mut [u32],
  depth: usize
) -> i32 {
  if depth > 16usize { return ERR_MAX_DEPTH }
  if pos.len() < 1usize || s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  if end > src.len() { return ERR_SCHEMA }
  let lim: usize = end
  let midx: usize = s_u32[S_CNT_MSGS] as usize
  if midx >= MAX_MSGS { return ERR_CAPACITY }
  let mut noff: [usize; 1] = [0usize]
  let mut nlen: [usize; 1] = [0usize]
  if noff.len() < 1usize || nlen.len() < 1usize { return ERR_CAPACITY }
  if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
  if !proto_read_ident(src, pos, lim, &mut noff, &mut nlen) { return ERR_SCHEMA }
  let mut soff: [u32; 1] = [0u32]
  if soff.len() < 1usize { return ERR_CAPACITY }
  let rc_i: i32 = s_intern(s_u8, s_u32, src, noff[0usize], nlen[0usize], &mut soff)
  if rc_i != ERR_OK { return rc_i }
  s_u32[SM_NAME_OFF + midx] = soff[0usize]
  s_u32[SM_NAME_LEN + midx] = nlen[0usize] as u32
  s_u32[SM_FSTART + midx] = 0u32
  s_u32[SM_FCOUNT + midx] = 0u32
  s_u32[SM_IS_MAP + midx] = 0u32
  s_u32[SM_ONEOF_CNT + midx] = 0u32
  s_u32[S_CNT_MSGS] = (midx + 1usize) as u32

  if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
  let p0: usize = pos[0usize]
  if p0 >= lim || src[p0] != 123u8 { return ERR_SCHEMA }
  pos[0usize] = p0 + 1usize

  // Local temporary staging for this message's fields (up to 128 fields per message)
  region mr {
    let lf_cap: usize = 128usize
    let mut lf_num = alloc<u32>(lf_cap) in mr
    let mut lf_noff = alloc<u32>(lf_cap) in mr
    let mut lf_nlen = alloc<u32>(lf_cap) in mr
    let mut lf_joff = alloc<u32>(lf_cap) in mr
    let mut lf_jlen = alloc<u32>(lf_cap) in mr
    let mut lf_toff = alloc<u32>(lf_cap) in mr
    let mut lf_tlen = alloc<u32>(lf_cap) in mr
    let mut lf_sub = alloc<u32>(lf_cap) in mr
    let mut lf_oneof = alloc<u32>(lf_cap) in mr
    let mut lf_ft = alloc<u8>(lf_cap) in mr
    let mut lf_rep = alloc<u8>(lf_cap) in mr
    let mut lf_pack = alloc<u8>(lf_cap) in mr
    let mut lf_map = alloc<u8>(lf_cap) in mr
    if lf_num.len() < lf_cap || lf_noff.len() < lf_cap || lf_nlen.len() < lf_cap || lf_joff.len() < lf_cap || lf_jlen.len() < lf_cap || lf_toff.len() < lf_cap || lf_tlen.len() < lf_cap || lf_sub.len() < lf_cap || lf_oneof.len() < lf_cap || lf_ft.len() < lf_cap || lf_rep.len() < lf_cap || lf_pack.len() < lf_cap || lf_map.len() < lf_cap {
      return ERR_CAPACITY
    }
    let mut lf_cnt: usize = 0usize
    let mut cur_oneof_id: u32 = 0u32
    let mut in_oneof: bool = false

    while true {
      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let pc: usize = pos[0usize]
      if pc >= lim { return ERR_SCHEMA }
      let ch: u8 = src[pc]
      if ch == 125u8 {
        pos[0usize] = pc + 1usize
        if in_oneof {
          in_oneof = false
          continue
        }
        break
      }
      if ch == 59u8 { pos[0usize] = pc + 1usize; continue }

      let mut tok_o: [usize; 1] = [0usize]
      let mut tok_l: [usize; 1] = [0usize]
      if tok_o.len() < 1usize || tok_l.len() < 1usize { return ERR_CAPACITY }
      if !proto_read_type_ident(src, pos, lim, &mut tok_o, &mut tok_l) { return ERR_SCHEMA }

      if !in_oneof && bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "message") {
        let rc_nm: i32 = parse_message_block(src, pos, lim, s_u8, s_u32, depth + 1usize)
        if rc_nm != ERR_OK { return rc_nm }
        continue
      }
      if !in_oneof && bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "enum") {
        let rc_ne: i32 = parse_enum_block(src, pos, lim, s_u8, s_u32)
        if rc_ne != ERR_OK { return rc_ne }
        continue
      }
      if bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "reserved") || bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "option") {
        if proto_skip_stmt(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        continue
      }
      if !in_oneof && bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "oneof") {
        let mut oo: [usize; 1] = [0usize]
        let mut ol: [usize; 1] = [0usize]
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        if !proto_read_ident(src, pos, lim, &mut oo, &mut ol) { return ERR_SCHEMA }
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let po: usize = pos[0usize]
        if po >= lim || src[po] != 123u8 { return ERR_SCHEMA }
        pos[0usize] = po + 1usize
        cur_oneof_id = cur_oneof_id + 1u32
        s_u32[SM_ONEOF_CNT + midx] = cur_oneof_id
        in_oneof = true
        continue
      }

      // Check map<K, V> field
      if !in_oneof && bytes_eq_str(src, tok_o[0usize], tok_l[0usize], "map") {
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let pm1: usize = pos[0usize]
        if pm1 >= lim || src[pm1] != 60u8 { return ERR_SCHEMA }
        pos[0usize] = pm1 + 1usize
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let mut ko: [usize; 1] = [0usize]
        let mut kl: [usize; 1] = [0usize]
        if ko.len() < 1usize || kl.len() < 1usize { return ERR_CAPACITY }
        if !proto_read_type_ident(src, pos, lim, &mut ko, &mut kl) { return ERR_SCHEMA }
        let kft: u8 = scalar_type_from_name(src, ko[0usize], kl[0usize])
        if !is_valid_map_key_type(kft) { return ERR_SCHEMA }
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let pm2: usize = pos[0usize]
        if pm2 >= lim || src[pm2] != 44u8 { return ERR_SCHEMA }
        pos[0usize] = pm2 + 1usize
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let mut vo: [usize; 1] = [0usize]
        let mut vl: [usize; 1] = [0usize]
        if vo.len() < 1usize || vl.len() < 1usize { return ERR_CAPACITY }
        if !proto_read_type_ident(src, pos, lim, &mut vo, &mut vl) { return ERR_SCHEMA }
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let pm3: usize = pos[0usize]
        if pm3 >= lim || src[pm3] != 62u8 { return ERR_SCHEMA }
        pos[0usize] = pm3 + 1usize
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }

        let mut fno: [usize; 1] = [0usize]
        let mut fnl: [usize; 1] = [0usize]
        if fno.len() < 1usize || fnl.len() < 1usize { return ERR_CAPACITY }
        if !proto_read_ident(src, pos, lim, &mut fno, &mut fnl) { return ERR_SCHEMA }
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let pm4: usize = pos[0usize]
        if pm4 >= lim || src[pm4] != 61u8 { return ERR_SCHEMA }
        pos[0usize] = pm4 + 1usize
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        let mut fnum_v: [i64; 1] = [0i64]
        if fnum_v.len() < 1usize { return ERR_CAPACITY }
        if !proto_read_int(src, pos, lim, &mut fnum_v) { return ERR_SCHEMA }
        let fnum_i: i64 = fnum_v[0usize]
        if fnum_i <= 0i64 || (fnum_i as u64) > MAX_FIELD_NUM { return ERR_SCHEMA }
        if fnum_i >= 19000i64 && fnum_i <= 19999i64 { return ERR_SCHEMA }

        // Create synthetic map entry message with fields key=1, value=2
        let entry_midx: usize = s_u32[S_CNT_MSGS] as usize
        let entry_fstart: usize = s_u32[S_CNT_FIELDS] as usize
        if entry_midx >= MAX_MSGS || entry_fstart + 2usize > MAX_FIELDS { return ERR_CAPACITY }
        let mut es_off: [u32; 1] = [0u32]
        if es_off.len() < 1usize { return ERR_CAPACITY }
        let rc_es: i32 = s_intern_str(s_u8, s_u32, "__map_entry", &mut es_off)
        if rc_es != ERR_OK { return rc_es }
        s_u32[SM_NAME_OFF + entry_midx] = es_off[0usize]
        s_u32[SM_NAME_LEN + entry_midx] = 11u32
        s_u32[SM_FSTART + entry_midx] = entry_fstart as u32
        s_u32[SM_FCOUNT + entry_midx] = 2u32
        s_u32[SM_IS_MAP + entry_midx] = 1u32
        s_u32[SM_ONEOF_CNT + entry_midx] = 0u32
        s_u32[S_CNT_MSGS] = (entry_midx + 1usize) as u32

        // Field 0: key = 1
        let mut k_off: [u32; 1] = [0u32]
        if k_off.len() < 1usize { return ERR_CAPACITY }
        let _rck: i32 = s_intern_str(s_u8, s_u32, "key", &mut k_off)
        let k_off_v: u32 = k_off[0usize]
        s_u32[SF_NUM + entry_fstart] = 1u32
        s_u32[SF_NAME_OFF + entry_fstart] = k_off_v
        s_u32[SF_NAME_LEN + entry_fstart] = 3u32
        s_u32[SF_JNAME_OFF + entry_fstart] = k_off_v
        s_u32[SF_JNAME_LEN + entry_fstart] = 3u32
        s_u32[SF_SUB_IDX + entry_fstart] = NO_U32
        s_u32[SF_TNAME_OFF + entry_fstart] = 0u32
        s_u32[SF_TNAME_LEN + entry_fstart] = 0u32
        s_u32[SF_ONEOF_ID + entry_fstart] = 0u32
        s_u8[SU8_FTYPE + entry_fstart] = kft
        s_u8[SU8_FREP + entry_fstart] = 0u8
        s_u8[SU8_FPACKED + entry_fstart] = 0u8
        s_u8[SU8_FMAP + entry_fstart] = 0u8

        // Field 1: value = 2
        let mut v_off: [u32; 1] = [0u32]
        if v_off.len() < 1usize { return ERR_CAPACITY }
        let _rcv: i32 = s_intern_str(s_u8, s_u32, "value", &mut v_off)
        let v_off_v: u32 = v_off[0usize]
        let vf_i: usize = entry_fstart + 1usize
        let vo_v: usize = vo[0usize]
        let vl_v: usize = vl[0usize]
        let vft: u8 = scalar_type_from_name(src, vo_v, vl_v)
        s_u32[SF_NUM + vf_i] = 2u32
        s_u32[SF_NAME_OFF + vf_i] = v_off_v
        s_u32[SF_NAME_LEN + vf_i] = 5u32
        s_u32[SF_JNAME_OFF + vf_i] = v_off_v
        s_u32[SF_JNAME_LEN + vf_i] = 5u32
        s_u32[SF_SUB_IDX + vf_i] = NO_U32
        if vft == 0u8 {
          let mut vt_off: [u32; 1] = [0u32]
          if vt_off.len() < 1usize { return ERR_CAPACITY }
          let rc_vt: i32 = s_intern(s_u8, s_u32, src, vo_v, vl_v, &mut vt_off)
          if rc_vt != ERR_OK { return rc_vt }
          s_u32[SF_TNAME_OFF + vf_i] = vt_off[0usize]
          s_u32[SF_TNAME_LEN + vf_i] = vl_v as u32
        } else {
          s_u32[SF_TNAME_OFF + vf_i] = 0u32
          s_u32[SF_TNAME_LEN + vf_i] = 0u32
        }
        s_u32[SF_ONEOF_ID + vf_i] = 0u32
        s_u8[SU8_FTYPE + vf_i] = vft
        s_u8[SU8_FREP + vf_i] = 0u8
        s_u8[SU8_FPACKED + vf_i] = 0u8
        s_u8[SU8_FMAP + vf_i] = 0u8
        s_u32[S_CNT_FIELDS] = (entry_fstart + 2usize) as u32

        if lf_cnt >= lf_cap { return ERR_CAPACITY }
        let mut fn_off: [u32; 1] = [0u32]
        let mut jn_off: [u32; 1] = [0u32]
        let mut jn_len: [u32; 1] = [0u32]
        if fn_off.len() < 1usize || jn_off.len() < 1usize || jn_len.len() < 1usize { return ERR_CAPACITY }
        let fno_v: usize = fno[0usize]
        let fnl_v: usize = fnl[0usize]
        let rc_fn: i32 = s_intern(s_u8, s_u32, src, fno_v, fnl_v, &mut fn_off)
        if rc_fn != ERR_OK { return rc_fn }
        let rc_jn: i32 = s_intern_camel(s_u8, s_u32, src, fno_v, fnl_v, &mut jn_off, &mut jn_len)
        if rc_jn != ERR_OK { return rc_jn }
        lf_num[lf_cnt] = fnum_i as u32
        lf_noff[lf_cnt] = fn_off[0usize]
        lf_nlen[lf_cnt] = fnl_v as u32
        lf_joff[lf_cnt] = jn_off[0usize]
        lf_jlen[lf_cnt] = jn_len[0usize]
        lf_toff[lf_cnt] = 0u32
        lf_tlen[lf_cnt] = 0u32
        lf_sub[lf_cnt] = entry_midx as u32
        lf_oneof[lf_cnt] = 0u32
        lf_ft[lf_cnt] = FT_MESSAGE
        lf_rep[lf_cnt] = 1u8
        lf_pack[lf_cnt] = 0u8
        lf_map[lf_cnt] = 1u8
        lf_cnt = lf_cnt + 1usize
        if proto_skip_stmt(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        continue
      }

      // Normal field: optional / repeated / type
      let mut is_rep: u8 = 0u8
      let mut to: usize = tok_o[0usize]
      let mut tl: usize = tok_l[0usize]
      if !in_oneof && bytes_eq_str(src, to, tl, "repeated") {
        is_rep = 1u8
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        if !proto_read_type_ident(src, pos, lim, &mut tok_o, &mut tok_l) { return ERR_SCHEMA }
        to = tok_o[0usize]; tl = tok_l[0usize]
      } else if !in_oneof && bytes_eq_str(src, to, tl, "optional") {
        if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
        if !proto_read_type_ident(src, pos, lim, &mut tok_o, &mut tok_l) { return ERR_SCHEMA }
        to = tok_o[0usize]; tl = tok_l[0usize]
      }

      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let mut fno: [usize; 1] = [0usize]
      let mut fnl: [usize; 1] = [0usize]
      if fno.len() < 1usize || fnl.len() < 1usize { return ERR_CAPACITY }
      if !proto_read_ident(src, pos, lim, &mut fno, &mut fnl) { return ERR_SCHEMA }
      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let pf1: usize = pos[0usize]
      if pf1 >= lim || src[pf1] != 61u8 { return ERR_SCHEMA }
      pos[0usize] = pf1 + 1usize
      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let mut fnum_v: [i64; 1] = [0i64]
      if fnum_v.len() < 1usize { return ERR_CAPACITY }
      if !proto_read_int(src, pos, lim, &mut fnum_v) { return ERR_SCHEMA }
      let fnum_i: i64 = fnum_v[0usize]
      if fnum_i <= 0i64 || (fnum_i as u64) > MAX_FIELD_NUM { return ERR_SCHEMA }
      if fnum_i >= 19000i64 && fnum_i <= 19999i64 { return ERR_SCHEMA }

      if lf_cnt >= lf_cap { return ERR_CAPACITY }
      let ft: u8 = scalar_type_from_name(src, to, tl)
      let mut fn_off: [u32; 1] = [0u32]
      let mut jn_off: [u32; 1] = [0u32]
      let mut jn_len: [u32; 1] = [0u32]
      if fn_off.len() < 1usize || jn_off.len() < 1usize || jn_len.len() < 1usize { return ERR_CAPACITY }
      let fno_v: usize = fno[0usize]
      let fnl_v: usize = fnl[0usize]
      let rc_fn: i32 = s_intern(s_u8, s_u32, src, fno_v, fnl_v, &mut fn_off)
      if rc_fn != ERR_OK { return rc_fn }
      let rc_jn: i32 = s_intern_camel(s_u8, s_u32, src, fno_v, fnl_v, &mut jn_off, &mut jn_len)
      if rc_jn != ERR_OK { return rc_jn }
      let mut tn_off: [u32; 1] = [0u32]
      if tn_off.len() < 1usize { return ERR_CAPACITY }
      let mut tn_len: u32 = 0u32
      if ft == 0u8 {
        let rc_tn: i32 = s_intern(s_u8, s_u32, src, to, tl, &mut tn_off)
        if rc_tn != ERR_OK { return rc_tn }
        tn_len = tl as u32
      }
      lf_num[lf_cnt] = fnum_i as u32
      lf_noff[lf_cnt] = fn_off[0usize]
      lf_nlen[lf_cnt] = fnl_v as u32
      lf_joff[lf_cnt] = jn_off[0usize]
      lf_jlen[lf_cnt] = jn_len[0usize]
      lf_toff[lf_cnt] = tn_off[0usize]
      lf_tlen[lf_cnt] = tn_len
      lf_sub[lf_cnt] = NO_U32
      lf_oneof[lf_cnt] = if in_oneof { cur_oneof_id } else { 0u32 }
      lf_ft[lf_cnt] = ft
      lf_rep[lf_cnt] = is_rep
      lf_pack[lf_cnt] = if is_rep == 1u8 && (ft == 0u8 || is_packable_type(ft)) { 1u8 } else { 0u8 }
      lf_map[lf_cnt] = 0u8

      // Parse optional [...] field options using a temporary slot at MAX_FIELDS-1
      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let pf2: usize = pos[0usize]
      if pf2 < lim && src[pf2] == 91u8 {
        let tmp_f: usize = MAX_FIELDS - 1usize
        s_u32[SF_JNAME_OFF + tmp_f] = lf_joff[lf_cnt]
        s_u32[SF_JNAME_LEN + tmp_f] = lf_jlen[lf_cnt]
        s_u8[SU8_FPACKED + tmp_f] = lf_pack[lf_cnt]
        let rc_opt: i32 = parse_field_options(src, pos, lim, s_u8, s_u32, tmp_f)
        if rc_opt != ERR_OK { return rc_opt }
        lf_joff[lf_cnt] = s_u32[SF_JNAME_OFF + tmp_f]
        lf_jlen[lf_cnt] = s_u32[SF_JNAME_LEN + tmp_f]
        lf_pack[lf_cnt] = s_u8[SU8_FPACKED + tmp_f]
      }
      if proto_skip_ws(src, pos, lim) != ERR_OK { return ERR_SCHEMA }
      let pf3: usize = pos[0usize]
      if pf3 >= lim || src[pf3] != 59u8 { return ERR_SCHEMA }
      pos[0usize] = pf3 + 1usize
      lf_cnt = lf_cnt + 1usize
    }

    // Sort local fields by ascending field number (insertion sort) & reject duplicates
    for i in 1usize..lf_cnt {
      let mut j: usize = i
      while j > 0usize && j < lf_cap && lf_num[j - 1usize] > lf_num[j] {
        let jm1: usize = j - 1usize
        let t_u32: u32 = lf_num[jm1]; lf_num[jm1] = lf_num[j]; lf_num[j] = t_u32
        let t2: u32 = lf_noff[jm1]; lf_noff[jm1] = lf_noff[j]; lf_noff[j] = t2
        let t3: u32 = lf_nlen[jm1]; lf_nlen[jm1] = lf_nlen[j]; lf_nlen[j] = t3
        let t4: u32 = lf_joff[jm1]; lf_joff[jm1] = lf_joff[j]; lf_joff[j] = t4
        let t5: u32 = lf_jlen[jm1]; lf_jlen[jm1] = lf_jlen[j]; lf_jlen[j] = t5
        let t6: u32 = lf_toff[jm1]; lf_toff[jm1] = lf_toff[j]; lf_toff[j] = t6
        let t7: u32 = lf_tlen[jm1]; lf_tlen[jm1] = lf_tlen[j]; lf_tlen[j] = t7
        let t8: u32 = lf_sub[jm1]; lf_sub[jm1] = lf_sub[j]; lf_sub[j] = t8
        let t9: u32 = lf_oneof[jm1]; lf_oneof[jm1] = lf_oneof[j]; lf_oneof[j] = t9
        let b1: u8 = lf_ft[jm1]; lf_ft[jm1] = lf_ft[j]; lf_ft[j] = b1
        let b2: u8 = lf_rep[jm1]; lf_rep[jm1] = lf_rep[j]; lf_rep[j] = b2
        let b3: u8 = lf_pack[jm1]; lf_pack[jm1] = lf_pack[j]; lf_pack[j] = b3
        let b4: u8 = lf_map[jm1]; lf_map[jm1] = lf_map[j]; lf_map[j] = b4
        j = jm1
      }
    }
    for i in 1usize..lf_cnt {
      if i < lf_cap && lf_num[i - 1usize] == lf_num[i] { return ERR_SCHEMA }
    }

    // Commit fields contiguously to global schema tables
    let fstart: usize = s_u32[S_CNT_FIELDS] as usize
    if fstart + lf_cnt + 1usize > MAX_FIELDS { return ERR_CAPACITY }
    s_u32[SM_FSTART + midx] = fstart as u32
    s_u32[SM_FCOUNT + midx] = lf_cnt as u32
    for i in 0usize..lf_cnt {
      let fi: usize = fstart + i
      s_u32[SF_NUM + fi] = lf_num[i]
      s_u32[SF_NAME_OFF + fi] = lf_noff[i]
      s_u32[SF_NAME_LEN + fi] = lf_nlen[i]
      s_u32[SF_JNAME_OFF + fi] = lf_joff[i]
      s_u32[SF_JNAME_LEN + fi] = lf_jlen[i]
      s_u32[SF_TNAME_OFF + fi] = lf_toff[i]
      s_u32[SF_TNAME_LEN + fi] = lf_tlen[i]
      s_u32[SF_SUB_IDX + fi] = lf_sub[i]
      s_u32[SF_ONEOF_ID + fi] = lf_oneof[i]
      s_u8[SU8_FTYPE + fi] = lf_ft[i]
      s_u8[SU8_FREP + fi] = lf_rep[i]
      s_u8[SU8_FPACKED + fi] = lf_pack[i]
      s_u8[SU8_FMAP + fi] = lf_map[i]
    }
    s_u32[S_CNT_FIELDS] = (fstart + lf_cnt) as u32
  }
  return ERR_OK
}

fn find_message_by_name(s_u8: &[u8], s_u32: &[u32], name_buf: &[u8], off: usize, len: usize) -> u32 {
  // Match either full name or last dot-separated segment
  let mut seg_off: usize = off
  let mut seg_len: usize = len
  for i in 0usize..len {
    if name_buf[off + i] == 46u8 {
      seg_off = off + i + 1usize
      seg_len = len - i - 1usize
    }
  }
  let n: usize = s_u32[S_CNT_MSGS] as usize
  for i in 0usize..n {
    if s_u32[SM_IS_MAP + i] == 0u32 {
      let mo: usize = SU8_STR + (s_u32[SM_NAME_OFF + i] as usize)
      let ml: usize = s_u32[SM_NAME_LEN + i] as usize
      if mo <= s_u8.len() && ml <= s_u8.len() - mo && seg_off <= name_buf.len() && seg_len <= name_buf.len() - seg_off {
        if bytes_eq(s_u8, mo, ml, name_buf, seg_off, seg_len) { return i as u32 }
      }
    }
  }
  return NO_U32
}

fn find_enum_by_name(s_u8: &[u8], s_u32: &[u32], name_buf: &[u8], off: usize, len: usize) -> u32 {
  let mut seg_off: usize = off
  let mut seg_len: usize = len
  for i in 0usize..len {
    if name_buf[off + i] == 46u8 {
      seg_off = off + i + 1usize
      seg_len = len - i - 1usize
    }
  }
  let n: usize = s_u32[S_CNT_ENUMS] as usize
  for i in 0usize..n {
    let eo: usize = SU8_STR + (s_u32[SE_NAME_OFF + i] as usize)
    let el: usize = s_u32[SE_NAME_LEN + i] as usize
    if eo <= s_u8.len() && el <= s_u8.len() - eo && seg_off <= name_buf.len() && seg_len <= name_buf.len() - seg_off {
      if bytes_eq(s_u8, eo, el, name_buf, seg_off, seg_len) { return i as u32 }
    }
  }
  return NO_U32
}

fn parse_proto_schema(src: &[u8], src_len: usize, s_u8: &mut [u8], s_u32: &mut [u32]) -> i32 {
  if s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  if src_len > src.len() { return ERR_SCHEMA }
  let lim: usize = src_len
  s_u32[S_CNT_MSGS] = 0u32
  s_u32[S_CNT_FIELDS] = 0u32
  s_u32[S_CNT_ENUMS] = 0u32
  s_u32[S_CNT_EVALUES] = 0u32
  s_u32[S_CNT_SSTR] = 0u32

  let mut pos: [usize; 1] = [0usize]
  if pos.len() < 1usize { return ERR_CAPACITY }
  while true {
    if proto_skip_ws(src, &mut pos, lim) != ERR_OK { return ERR_SCHEMA }
    let p0: usize = pos[0usize]
    if p0 >= lim { break }
    if src[p0] == 59u8 { pos[0usize] = p0 + 1usize; continue }
    let mut to: [usize; 1] = [0usize]
    let mut tl: [usize; 1] = [0usize]
    if to.len() < 1usize || tl.len() < 1usize { return ERR_CAPACITY }
    if !proto_read_ident(src, &mut pos, lim, &mut to, &mut tl) { return ERR_SCHEMA }
    let to_v: usize = to[0usize]
    let tl_v: usize = tl[0usize]
    if bytes_eq_str(src, to_v, tl_v, "syntax") || bytes_eq_str(src, to_v, tl_v, "package") || bytes_eq_str(src, to_v, tl_v, "option") || bytes_eq_str(src, to_v, tl_v, "import") {
      if proto_skip_stmt(src, &mut pos, lim) != ERR_OK { return ERR_SCHEMA }
    } else if bytes_eq_str(src, to_v, tl_v, "message") {
      let rc_m: i32 = parse_message_block(src, &mut pos, lim, s_u8, s_u32, 0usize)
      if rc_m != ERR_OK { return rc_m }
    } else if bytes_eq_str(src, to_v, tl_v, "enum") {
      let rc_e: i32 = parse_enum_block(src, &mut pos, lim, s_u8, s_u32)
      if rc_e != ERR_OK { return rc_e }
    } else {
      return ERR_SCHEMA
    }
  }

  // Resolve message and enum type references
  let nf: usize = s_u32[S_CNT_FIELDS] as usize
  if nf > MAX_FIELDS { return ERR_CAPACITY }
  region rr {
    let mut ttmp = alloc<u8>(256usize) in rr
    for fi in 0usize..nf {
      if s_u8[SU8_FTYPE + fi] == 0u8 {
        let toff: usize = SU8_STR + (s_u32[SF_TNAME_OFF + fi] as usize)
        let tlen: usize = s_u32[SF_TNAME_LEN + fi] as usize
        if tlen > 256usize || toff > s_u8.len() || tlen > s_u8.len() - toff { return ERR_CAPACITY }
        for k in 0usize..tlen { ttmp[k] = s_u8[toff + k] }
        let mref: u32 = find_message_by_name(s_u8, s_u32, ttmp, 0usize, tlen)
        if mref != NO_U32 {
          s_u8[SU8_FTYPE + fi] = FT_MESSAGE
          s_u32[SF_SUB_IDX + fi] = mref
          s_u8[SU8_FPACKED + fi] = 0u8
        } else {
          let eref: u32 = find_enum_by_name(s_u8, s_u32, ttmp, 0usize, tlen)
          if eref != NO_U32 {
            s_u8[SU8_FTYPE + fi] = FT_ENUM
            s_u32[SF_SUB_IDX + fi] = eref
          } else {
            return ERR_SCHEMA
          }
        }
      }
    }
  }

  // Build O(1) direct field lookup table for field_num 1..64 per message
  let nm: usize = s_u32[S_CNT_MSGS] as usize
  if nm > MAX_MSGS { return ERR_CAPACITY }
  for mi in 0usize..nm {
    let lbase: usize = S_LUT_BASE + mi * LUT_SIZE
    for k in 0usize..LUT_SIZE {
      let li: usize = lbase + k
      if li < s_u32.len() { s_u32[li] = NO_U32 }
    }
    let fs: usize = s_u32[SM_FSTART + mi] as usize
    let fc: usize = s_u32[SM_FCOUNT + mi] as usize
    if fs + fc > MAX_FIELDS { return ERR_CAPACITY }
    for i in 0usize..fc {
      let fnum: usize = s_u32[SF_NUM + fs + i] as usize
      if fnum < LUT_SIZE {
        let li: usize = lbase + fnum
        if li < s_u32.len() { s_u32[li] = (fs + i) as u32 }
      }
    }
  }
  return ERR_OK
}

#inline
fn lookup_field(s_u32: &[u32], midx: usize, fnum: u32) -> u32 {
  if (fnum as usize) < LUT_SIZE {
    return s_u32[S_LUT_BASE + midx * LUT_SIZE + (fnum as usize)]
  }
  let fs: usize = s_u32[SM_FSTART + midx] as usize
  let fc: usize = s_u32[SM_FCOUNT + midx] as usize
  for i in 0usize..fc {
    if s_u32[SF_NUM + fs + i] == fnum { return (fs + i) as u32 }
  }
  return NO_U32
}

// ============================================================================
// 4. Flat Decode Arena & Strict Proto3 Wire Decoder
// ============================================================================

fn da_reset(da_st: &mut [usize]) {
  if da_st.len() < 4usize { return }
  da_st[DA_MSG_TOP] = 0usize
  da_st[DA_ENT_TOP] = 0usize
  da_st[DA_UNK_TOP] = 0usize
  da_st[DA_STR_TOP] = 0usize
}

fn da_alloc_msg(
  da_st: &mut [usize],
  m_type: &mut [u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_fu: &mut [u32],
  m_lu: &mut [u32],
  m_seen: &mut [u64],
  schema_midx: u32,
  out_mid: &mut [u32]
) -> i32 {
  if da_st.len() < DA_ST_TOTAL || out_mid.len() < 1usize { return ERR_CAPACITY }
  let id: usize = da_st[DA_MSG_TOP]
  if id >= da_st[DA_MSG_CAP] { return ERR_CAPACITY }
  if id >= m_type.len() || id >= m_fe.len() || id >= m_le.len() || id >= m_fu.len() || id >= m_lu.len() || id >= m_seen.len() { return ERR_CAPACITY }
  da_st[DA_MSG_TOP] = id + 1usize
  m_type[id] = schema_midx
  m_fe[id] = NO_U32
  m_le[id] = NO_U32
  m_fu[id] = NO_U32
  m_lu[id] = NO_U32
  m_seen[id] = 0u64
  out_mid[0usize] = id as u32
  return ERR_OK
}

fn da_alloc_str(da_st: &mut [usize], d_str: &mut [u8], src: &[u8], off: usize, len: usize, out_off: &mut [u64]) -> i32 {
  if da_st.len() < DA_ST_TOTAL || out_off.len() < 1usize { return ERR_CAPACITY }
  let top: usize = da_st[DA_STR_TOP]
  if top + len > da_st[DA_STR_CAP] { return ERR_CAPACITY }
  copy_bytes_fast(d_str, top, src, off, len)
  da_st[DA_STR_TOP] = top + len
  out_off[0usize] = top as u64
  return ERR_OK
}

fn da_append_ent(
  s_u32: &[u32],
  da_st: &mut [usize],
  m_type: &[u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  mid: usize,
  fidx: u32,
  val: u64,
  len: u32
) -> i32 {
  if da_st.len() < DA_ST_TOTAL || s_u32.len() < S_U32_TOTAL { return ERR_CAPACITY }
  if mid >= m_type.len() || mid >= m_fe.len() || mid >= m_le.len() || mid >= m_seen.len() { return ERR_CAPACITY }
  let eid: usize = da_st[DA_ENT_TOP]
  if eid >= da_st[DA_ENT_CAP] { return ERR_CAPACITY }
  if eid >= e_fidx.len() || eid >= e_val.len() || eid >= e_len.len() || eid >= e_next.len() || eid >= e_fnext.len() { return ERR_CAPACITY }
  da_st[DA_ENT_TOP] = eid + 1usize
  e_fidx[eid] = fidx
  e_val[eid] = val
  e_len[eid] = len
  e_next[eid] = NO_U32
  e_fnext[eid] = NO_U32
  let last: u32 = m_le[mid]
  if last == NO_U32 {
    m_fe[mid] = eid as u32
    m_le[mid] = eid as u32
  } else {
    let lu: usize = last as usize
    if lu >= e_next.len() { return ERR_CAPACITY }
    e_next[lu] = eid as u32
    m_le[mid] = eid as u32
  }
  let sm: usize = m_type[mid] as usize
  if sm >= MAX_MSGS { return ERR_CAPACITY }
  let fc: usize = s_u32[SM_FCOUNT + sm] as usize
  if fc <= SLOT_CAP {
    let fs: usize = s_u32[SM_FSTART + sm] as usize
    let li: usize = (fidx as usize) - fs
    if li < SLOT_CAP {
      let bit: u64 = 1u64 << ((li as u64) & 63u64)
      let sb: usize = mid * SLOT_STRIDE
      let s_hi: usize = sb + SLOT_CAP + li
      if s_hi >= m_slots.len() { return ERR_CAPACITY }
      let seen: u64 = m_seen[mid]
      if (seen & bit) == 0u64 {
        m_slots[sb + li] = eid as u32
        m_slots[s_hi] = eid as u32
        m_seen[mid] = seen | bit
      } else {
        let tl: usize = m_slots[s_hi] as usize
        if tl >= e_fnext.len() { return ERR_CAPACITY }
        e_fnext[tl] = eid as u32
        m_slots[s_hi] = eid as u32
      }
    }
  }
  return ERR_OK
}

fn da_append_unk(
  da_st: &mut [usize],
  m_fu: &mut [u32],
  m_lu: &mut [u32],
  u_tag: &mut [u32],
  u_val: &mut [u64],
  u_len: &mut [u32],
  u_next: &mut [u32],
  mid: usize,
  tag: u32,
  val: u64,
  len: u32
) -> i32 {
  if da_st.len() < DA_ST_TOTAL || mid >= m_fu.len() || mid >= m_lu.len() { return ERR_CAPACITY }
  let uid: usize = da_st[DA_UNK_TOP]
  if uid >= da_st[DA_UNK_CAP] { return ERR_CAPACITY }
  if uid >= u_tag.len() || uid >= u_val.len() || uid >= u_len.len() || uid >= u_next.len() { return ERR_CAPACITY }
  da_st[DA_UNK_TOP] = uid + 1usize
  u_tag[uid] = tag
  u_val[uid] = val
  u_len[uid] = len
  u_next[uid] = NO_U32
  let last: u32 = m_lu[mid]
  if last == NO_U32 {
    m_fu[mid] = uid as u32
    m_lu[mid] = uid as u32
  } else {
    let lu: usize = last as usize
    if lu >= u_next.len() { return ERR_CAPACITY }
    u_next[lu] = uid as u32
    m_lu[mid] = uid as u32
  }
  return ERR_OK
}

fn da_clear_oneof(
  s_u32: &[u32],
  m_type: &[u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_seen: &mut [u64],
  e_fidx: &mut [u32],
  e_next: &mut [u32],
  mid: usize,
  oneof_id: u32
) {
  if oneof_id == 0u32 { return }
  if s_u32.len() < S_U32_TOTAL || mid >= m_type.len() || mid >= m_fe.len() || mid >= m_le.len() || mid >= m_seen.len() { return }
  let sm: usize = m_type[mid] as usize
  if sm >= MAX_MSGS { return }
  let fs: usize = s_u32[SM_FSTART + sm] as usize
  let fc: usize = s_u32[SM_FCOUNT + sm] as usize
  let mut cur: u32 = m_fe[mid]
  let mut prev: u32 = NO_U32
  while cur != NO_U32 {
    let cu: usize = cur as usize
    if cu >= e_next.len() || cu >= e_fidx.len() { return }
    let nxt: u32 = e_next[cu]
    let fi: usize = e_fidx[cu] as usize
    if fi >= MAX_FIELDS { return }
    if s_u32[SF_ONEOF_ID + fi] == oneof_id {
      if prev == NO_U32 { m_fe[mid] = nxt } else {
        let pu: usize = prev as usize
        if pu >= e_next.len() { return }
        e_next[pu] = nxt
      }
      if nxt == NO_U32 { m_le[mid] = prev }
      if fc <= SLOT_CAP && fi >= fs && (fi - fs) < SLOT_CAP {
        let li: usize = fi - fs
        m_seen[mid] = m_seen[mid] & (0xFFFFFFFFFFFFFFFFu64 ^ (1u64 << ((li as u64) & 63u64)))
      }
    } else {
      prev = cur
    }
    cur = nxt
  }
}

fn da_set_singular(
  s_u32: &[u32],
  da_st: &mut [usize],
  m_type: &[u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  mid: usize,
  fidx: u32,
  val: u64,
  len: u32
) -> i32 {
  if s_u32.len() < S_U32_TOTAL || (fidx as usize) >= MAX_FIELDS { return ERR_CAPACITY }
  if mid >= m_type.len() || mid >= m_fe.len() || mid >= m_seen.len() { return ERR_CAPACITY }
  let oid: u32 = s_u32[SF_ONEOF_ID + (fidx as usize)]
  if oid != 0u32 {
    da_clear_oneof(s_u32, m_type, m_fe, m_le, m_seen, e_fidx, e_next, mid, oid)
  } else {
    let sm: usize = m_type[mid] as usize
    if sm >= MAX_MSGS { return ERR_CAPACITY }
    let fc: usize = s_u32[SM_FCOUNT + sm] as usize
    if fc <= SLOT_CAP {
      let fs: usize = s_u32[SM_FSTART + sm] as usize
      let li: usize = (fidx as usize) - fs
      if li < SLOT_CAP {
        let bit: u64 = 1u64 << ((li as u64) & 63u64)
        if (m_seen[mid] & bit) != 0u64 {
          let si: usize = mid * SLOT_STRIDE + li
          if si >= m_slots.len() { return ERR_CAPACITY }
          let eid: usize = m_slots[si] as usize
          if eid >= e_val.len() || eid >= e_len.len() { return ERR_CAPACITY }
          e_val[eid] = val
          e_len[eid] = len
          return ERR_OK
        }
        return da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx, val, len)
      }
    }
    let mut cur: u32 = m_fe[mid]
    while cur != NO_U32 {
      let cu: usize = cur as usize
      if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_len.len() || cu >= e_next.len() { return ERR_CAPACITY }
      if e_fidx[cu] == fidx {
        e_val[cu] = val
        e_len[cu] = len
        return ERR_OK
      }
      cur = e_next[cu]
    }
  }
  return da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx, val, len)
}

#inline
fn da_put_singular_fast(
  da_st: &mut [usize],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  mid: usize,
  sb: usize,
  li: usize,
  fidx_u: u32,
  val: u64,
  len: u32
) -> i32 {
  if da_st.len() < DA_ST_TOTAL || mid >= m_fe.len() || mid >= m_le.len() || mid >= m_seen.len() { return ERR_CAPACITY }
  if sb + SLOT_CAP + li >= m_slots.len() { return ERR_CAPACITY }
  let bit: u64 = 1u64 << ((li as u64) & 63u64)
  let seen: u64 = m_seen[mid]
  if (seen & bit) != 0u64 {
    let eid: usize = m_slots[sb + li] as usize
    if eid >= e_val.len() || eid >= e_len.len() { return ERR_CAPACITY }
    e_val[eid] = val
    e_len[eid] = len
    return ERR_OK
  }
  let eid: usize = da_st[DA_ENT_TOP]
  if eid >= da_st[DA_ENT_CAP] { return ERR_CAPACITY }
  if eid >= e_fidx.len() || eid >= e_val.len() || eid >= e_len.len() || eid >= e_next.len() || eid >= e_fnext.len() { return ERR_CAPACITY }
  da_st[DA_ENT_TOP] = eid + 1usize
  e_fidx[eid] = fidx_u
  e_val[eid] = val
  e_len[eid] = len
  e_next[eid] = NO_U32
  e_fnext[eid] = NO_U32
  let last: u32 = m_le[mid]
  if last == NO_U32 {
    m_fe[mid] = eid as u32
  } else {
    let lu: usize = last as usize
    if lu >= e_next.len() { return ERR_CAPACITY }
    e_next[lu] = eid as u32
  }
  m_le[mid] = eid as u32
  m_slots[sb + li] = eid as u32
  m_slots[sb + SLOT_CAP + li] = eid as u32
  m_seen[mid] = seen | bit
  return ERR_OK
}

#inline
fn da_put_rep_fast(
  da_st: &mut [usize],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  mid: usize,
  sb: usize,
  li: usize,
  fidx_u: u32,
  val: u64,
  len: u32
) -> i32 {
  if da_st.len() < DA_ST_TOTAL || mid >= m_fe.len() || mid >= m_le.len() || mid >= m_seen.len() { return ERR_CAPACITY }
  let s_hi: usize = sb + SLOT_CAP + li
  if s_hi >= m_slots.len() { return ERR_CAPACITY }
  let eid: usize = da_st[DA_ENT_TOP]
  if eid >= da_st[DA_ENT_CAP] { return ERR_CAPACITY }
  if eid >= e_fidx.len() || eid >= e_val.len() || eid >= e_len.len() || eid >= e_next.len() || eid >= e_fnext.len() { return ERR_CAPACITY }
  da_st[DA_ENT_TOP] = eid + 1usize
  e_fidx[eid] = fidx_u
  e_val[eid] = val
  e_len[eid] = len
  e_next[eid] = NO_U32
  e_fnext[eid] = NO_U32
  let last: u32 = m_le[mid]
  if last == NO_U32 {
    m_fe[mid] = eid as u32
  } else {
    let lu: usize = last as usize
    if lu >= e_next.len() { return ERR_CAPACITY }
    e_next[lu] = eid as u32
  }
  m_le[mid] = eid as u32
  let bit: u64 = 1u64 << ((li as u64) & 63u64)
  let seen: u64 = m_seen[mid]
  if (seen & bit) == 0u64 {
    m_slots[sb + li] = eid as u32
    m_slots[s_hi] = eid as u32
    m_seen[mid] = seen | bit
  } else {
    let tl: usize = m_slots[s_hi] as usize
    if tl >= e_fnext.len() { return ERR_CAPACITY }
    e_fnext[tl] = eid as u32
    m_slots[s_hi] = eid as u32
  }
  return ERR_OK
}

fn da_find_ent(m_fe: &[u32], e_fidx: &[u32], e_next: &[u32], mid: usize, fidx: u32) -> u32 {
  let mut cur: u32 = m_fe[mid]
  while cur != NO_U32 {
    if e_fidx[cur as usize] == fidx { return cur }
    cur = e_next[cur as usize]
  }
  return NO_U32
}

// Compare map entry keys (field 0 of synthetic map entry message)
fn map_keys_equal(
  kft: u8,
  m_fe: &[u32],
  e_fidx: &[u32],
  e_val: &[u64],
  e_len: &[u32],
  e_next: &[u32],
  d_str: &[u8],
  key_fidx: u32,
  mid_a: usize,
  mid_b: usize
) -> bool {
  let ea: u32 = da_find_ent(m_fe, e_fidx, e_next, mid_a, key_fidx)
  let eb: u32 = da_find_ent(m_fe, e_fidx, e_next, mid_b, key_fidx)
  let va: u64 = if ea != NO_U32 { e_val[ea as usize] } else { 0u64 }
  let vb: u64 = if eb != NO_U32 { e_val[eb as usize] } else { 0u64 }
  let la: u32 = if ea != NO_U32 { e_len[ea as usize] } else { 0u32 }
  let lb: u32 = if eb != NO_U32 { e_len[eb as usize] } else { 0u32 }
  if kft == FT_STRING {
    let va_u: usize = va as usize
    let la_u: usize = la as usize
    let vb_u: usize = vb as usize
    let lb_u: usize = lb as usize
    if va_u > d_str.len() || la_u > d_str.len() - va_u || vb_u > d_str.len() || lb_u > d_str.len() - vb_u { return false }
    return bytes_eq(d_str, va_u, la_u, d_str, vb_u, lb_u)
  }
  return va == vb
}

// Normalize scalar varint value by field type
#inline
#inline
fn normalize_varint_val(ft: u8, raw: u64) -> u64 {
  if ft == FT_BOOL { return if raw != 0u64 { 1u64 } else { 0u64 } }
  if ft == FT_INT32 || ft == FT_UINT32 || ft == FT_ENUM { return raw & 0xFFFFFFFFu64 }
  if ft == FT_SINT32 { return (zigzag32_dec((raw & 0xFFFFFFFFu64) as u32) as u32) as u64 }
  if ft == FT_SINT64 { return zigzag64_dec(raw) as u64 }
  return raw
}

fn decode_wire_into(
  s_u8: &[u8],
  s_u32: &[u32],
  wire: &[u8],
  w_start: usize,
  w_end: usize,
  mid: usize,
  depth: usize,
  da_st: &mut [usize],
  m_type: &mut [u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_fu: &mut [u32],
  m_lu: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  u_tag: &mut [u32],
  u_val: &mut [u64],
  u_len: &mut [u32],
  u_next: &mut [u32],
  d_str: &mut [u8]
) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if w_end > wire.len() { return ERR_TRUNCATED }
  if da_st.len() < DA_ST_TOTAL || mid >= m_type.len() || mid >= m_fe.len() || mid >= m_le.len() || mid >= m_seen.len() { return ERR_CAPACITY }
  if s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  let schema_midx: usize = m_type[mid] as usize
  if schema_midx >= MAX_MSGS { return ERR_CAPACITY }
  let fc_cur: usize = s_u32[SM_FCOUNT + schema_midx] as usize
  let fs_cur: usize = s_u32[SM_FSTART + schema_midx] as usize
  let fast_cur: bool = fc_cur <= SLOT_CAP
  let sb_cur: usize = mid * SLOT_STRIDE
  let mut pos: [usize; 1] = [w_start]
  let mut v_out: [u64; 1] = [0u64]
  if pos.len() < 1usize || v_out.len() < 1usize { return ERR_CAPACITY }

  while pos[0usize] < w_end {
    let tp0: usize = pos[0usize]
    if tp0 >= wire.len() { return ERR_TRUNCATED }
    let tb0: u8 = wire[tp0]
    let mut tag64: u64 = 0u64
    if tb0 < 128u8 {
      tag64 = tb0 as u64
      pos[0usize] = tp0 + 1usize
    } else {
      let rc_t: i32 = decode_varint_slow(wire, &mut pos, w_end, tb0, &mut v_out)
      if rc_t != ERR_OK { return rc_t }
      tag64 = v_out[0usize]
    }
    if tag64 == 0u64 || tag64 > 0xFFFFFFFFu64 { return ERR_BAD_FIELD_NUM }
    let fnum: u64 = tag64 >> 3u64
    let wtype: u32 = (tag64 & 7u64) as u32
    if fnum == 0u64 || fnum > MAX_FIELD_NUM { return ERR_BAD_FIELD_NUM }
    if wtype != WT_VARINT && wtype != WT_I64 && wtype != WT_LEN && wtype != WT_I32 {
      return ERR_BAD_WIRE_TYPE
    }

    let fidx_u: u32 = lookup_field(s_u32, schema_midx, fnum as u32)
    if fidx_u == NO_U32 {
      // Unknown field: validate framing strictly and preserve verbatim for roundtrip
      if wtype == WT_VARINT {
        let rc_v: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
        if rc_v != ERR_OK { return rc_v }
        let rc_u: i32 = da_append_unk(da_st, m_fu, m_lu, u_tag, u_val, u_len, u_next, mid, tag64 as u32, v_out[0usize], 0u32)
        if rc_u != ERR_OK { return rc_u }
      } else if wtype == WT_I64 {
        let pu: usize = pos[0usize]
        if pu + 8usize > w_end { return ERR_TRUNCATED }
        let v64: u64 = read_u64_le(wire, pu)
        pos[0usize] = pu + 8usize
        let rc_u: i32 = da_append_unk(da_st, m_fu, m_lu, u_tag, u_val, u_len, u_next, mid, tag64 as u32, v64, 0u32)
        if rc_u != ERR_OK { return rc_u }
      } else if wtype == WT_I32 {
        let pu: usize = pos[0usize]
        if pu + 4usize > w_end { return ERR_TRUNCATED }
        let v32: u32 = read_u32_le(wire, pu)
        pos[0usize] = pu + 4usize
        let rc_u: i32 = da_append_unk(da_st, m_fu, m_lu, u_tag, u_val, u_len, u_next, mid, tag64 as u32, v32 as u64, 0u32)
        if rc_u != ERR_OK { return rc_u }
      } else {
        let rc_l: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
        if rc_l != ERR_OK { return rc_l }
        let blen64: u64 = v_out[0usize]
        let pu: usize = pos[0usize]
        if blen64 > ((w_end - pu) as u64) { return ERR_TRUNCATED }
        let blen: usize = blen64 as usize
        let mut soff: [u64; 1] = [0u64]
        if soff.len() < 1usize { return ERR_CAPACITY }
        let rc_s: i32 = da_alloc_str(da_st, d_str, wire, pu, blen, &mut soff)
        if rc_s != ERR_OK { return rc_s }
        pos[0usize] = pu + blen
        let rc_u: i32 = da_append_unk(da_st, m_fu, m_lu, u_tag, u_val, u_len, u_next, mid, tag64 as u32, soff[0usize], blen as u32)
        if rc_u != ERR_OK { return rc_u }
      }
      continue
    }

    let fidx: usize = fidx_u as usize
    if fidx >= MAX_FIELDS { return ERR_CAPACITY }
    let ft: u8 = s_u8[SU8_FTYPE + fidx]
    let is_rep: bool = s_u8[SU8_FREP + fidx] != 0u8
    let is_map: bool = s_u8[SU8_FMAP + fidx] != 0u8
    let exp_wt: u32 = wire_type_for_field(ft)

    // Packed repeated scalar (WT_LEN on a repeated packable scalar)
    if is_rep && is_packable_type(ft) && wtype == WT_LEN {
      let rc_l: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
      if rc_l != ERR_OK { return rc_l }
      let plen64: u64 = v_out[0usize]
      let p_start: usize = pos[0usize]
      if plen64 > ((w_end - p_start) as u64) { return ERR_TRUNCATED }
      let mut pp: usize = p_start
      let pend: usize = pp + (plen64 as usize)
      if fast_cur {
        let li_p: usize = fidx - fs_cur
        let bit_p: u64 = 1u64 << ((li_p as u64) & 63u64)
        let mut eid: usize = da_st[DA_ENT_TOP]
        let ecap: usize = da_st[DA_ENT_CAP]
        let mut last_e: u32 = m_le[mid]
        let mut seen_p: u64 = m_seen[mid]
        let mut slot_tl: u32 = if (seen_p & bit_p) != 0u64 { m_slots[sb_cur + SLOT_CAP + li_p] } else { NO_U32 }
        if exp_wt == WT_I64 {
          while pp < pend {
            if pp + 8usize > pend { return ERR_TRUNCATED }
            if eid >= ecap { return ERR_CAPACITY }
            let v64: u64 = (load_le32(wire, pp) as u64) | ((load_le32(wire, pp + 4usize) as u64) << 32u64)
            pp = pp + 8usize
            e_fidx[eid] = fidx_u; e_val[eid] = v64; e_len[eid] = 0u32
            e_next[eid] = NO_U32; e_fnext[eid] = NO_U32
            if last_e == NO_U32 { m_fe[mid] = eid as u32 } else { e_next[last_e as usize] = eid as u32 }
            last_e = eid as u32
            if slot_tl == NO_U32 { m_slots[sb_cur + li_p] = eid as u32; seen_p = seen_p | bit_p } else { e_fnext[slot_tl as usize] = eid as u32 }
            slot_tl = eid as u32
            eid = eid + 1usize
          }
          pos[0usize] = pp
        } else if exp_wt == WT_I32 {
          while pp < pend {
            if pp + 4usize > pend { return ERR_TRUNCATED }
            if eid >= ecap { return ERR_CAPACITY }
            let v32: u32 = load_le32(wire, pp)
            pp = pp + 4usize
            e_fidx[eid] = fidx_u; e_val[eid] = v32 as u64; e_len[eid] = 0u32
            e_next[eid] = NO_U32; e_fnext[eid] = NO_U32
            if last_e == NO_U32 { m_fe[mid] = eid as u32 } else { e_next[last_e as usize] = eid as u32 }
            last_e = eid as u32
            if slot_tl == NO_U32 { m_slots[sb_cur + li_p] = eid as u32; seen_p = seen_p | bit_p } else { e_fnext[slot_tl as usize] = eid as u32 }
            slot_tl = eid as u32
            eid = eid + 1usize
          }
          pos[0usize] = pp
        } else {
          while pp < pend {
            if eid >= ecap { return ERR_CAPACITY }
            if pp >= wire.len() { return ERR_TRUNCATED }
            let b0: u8 = wire[pp]
            let mut nv: u64 = 0u64
            if b0 < 128u8 {
              pp = pp + 1usize
              nv = normalize_varint_val(ft, b0 as u64)
            } else {
              pos[0usize] = pp
              let rc_v: i32 = decode_varint_slow(wire, &mut pos, pend, b0, &mut v_out)
              if rc_v != ERR_OK { return rc_v }
              pp = pos[0usize]
              nv = normalize_varint_val(ft, v_out[0usize])
            }
            e_fidx[eid] = fidx_u; e_val[eid] = nv; e_len[eid] = 0u32
            e_next[eid] = NO_U32; e_fnext[eid] = NO_U32
            if last_e == NO_U32 { m_fe[mid] = eid as u32 } else { e_next[last_e as usize] = eid as u32 }
            last_e = eid as u32
            if slot_tl == NO_U32 { m_slots[sb_cur + li_p] = eid as u32; seen_p = seen_p | bit_p } else { e_fnext[slot_tl as usize] = eid as u32 }
            slot_tl = eid as u32
            eid = eid + 1usize
          }
          pos[0usize] = pp
        }
        da_st[DA_ENT_TOP] = eid
        m_le[mid] = last_e
        m_seen[mid] = seen_p
        if slot_tl != NO_U32 { m_slots[sb_cur + SLOT_CAP + li_p] = slot_tl }
      } else {
        while pos[0usize] < pend {
          if exp_wt == WT_VARINT {
            let rc_v: i32 = decode_varint(wire, &mut pos, pend, &mut v_out)
            if rc_v != ERR_OK { return rc_v }
            let nv: u64 = normalize_varint_val(ft, v_out[0usize])
            let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, nv, 0u32)
            if rc_a != ERR_OK { return rc_a }
          } else if exp_wt == WT_I64 {
            let pu: usize = pos[0usize]
            if pu + 8usize > pend { return ERR_TRUNCATED }
            let v64: u64 = read_u64_le(wire, pu)
            pos[0usize] = pu + 8usize
            let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, v64, 0u32)
            if rc_a != ERR_OK { return rc_a }
          } else {
            let pu: usize = pos[0usize]
            if pu + 4usize > pend { return ERR_TRUNCATED }
            let v32: u32 = read_u32_le(wire, pu)
            pos[0usize] = pu + 4usize
            let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, v32 as u64, 0u32)
            if rc_a != ERR_OK { return rc_a }
          }
        }
      }
      continue
    }

    if wtype != exp_wt { return ERR_WIRE_MISMATCH }

    if exp_wt != WT_LEN {
      let mut scalar_v: u64 = 0u64
      if exp_wt == WT_VARINT {
        let rc_v: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
        if rc_v != ERR_OK { return rc_v }
        scalar_v = normalize_varint_val(ft, v_out[0usize])
      } else if exp_wt == WT_I64 {
        let p64: usize = pos[0usize]
        if p64 + 8usize > w_end { return ERR_TRUNCATED }
        scalar_v = read_u64_le(wire, p64)
        pos[0usize] = p64 + 8usize
      } else {
        let p32: usize = pos[0usize]
        if p32 + 4usize > w_end { return ERR_TRUNCATED }
        scalar_v = read_u32_le(wire, p32) as u64
        pos[0usize] = p32 + 4usize
      }
      if fast_cur {
        let li_f: usize = fidx - fs_cur
        if is_rep {
          let rc_a: i32 = da_put_rep_fast(da_st, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, sb_cur, li_f, fidx_u, scalar_v, 0u32)
          if rc_a != ERR_OK { return rc_a }
        } else if s_u32[SF_ONEOF_ID + fidx] == 0u32 {
          let rc_s: i32 = da_put_singular_fast(da_st, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, sb_cur, li_f, fidx_u, scalar_v, 0u32)
          if rc_s != ERR_OK { return rc_s }
        } else {
          let rc_s: i32 = da_set_singular(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, scalar_v, 0u32)
          if rc_s != ERR_OK { return rc_s }
        }
      } else if is_rep {
        let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, scalar_v, 0u32)
        if rc_a != ERR_OK { return rc_a }
      } else {
        let rc_s: i32 = da_set_singular(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, scalar_v, 0u32)
        if rc_s != ERR_OK { return rc_s }
      }
    } else {
      // WT_LEN: string, bytes, or message (including map entry)
      let lp0: usize = pos[0usize]
      if lp0 >= w_end { return ERR_TRUNCATED }
      let lb0: u8 = wire[lp0]
      let mut blen64: u64 = 0u64
      if lb0 < 128u8 {
        blen64 = lb0 as u64
        pos[0usize] = lp0 + 1usize
      } else {
        let rc_l: i32 = decode_varint_slow(wire, &mut pos, w_end, lb0, &mut v_out)
        if rc_l != ERR_OK { return rc_l }
        blen64 = v_out[0usize]
      }
      let bstart: usize = pos[0usize]
      if blen64 > ((w_end - bstart) as u64) { return ERR_TRUNCATED }
      let blen: usize = blen64 as usize
      pos[0usize] = bstart + blen

      if ft == FT_STRING || ft == FT_BYTES {
        if ft == FT_STRING && !validate_utf8(wire, bstart, blen) { return ERR_INVALID_UTF8 }
        let mut soff: [u64; 1] = [0u64]
        if soff.len() < 1usize { return ERR_CAPACITY }
        let rc_st: i32 = da_alloc_str(da_st, d_str, wire, bstart, blen, &mut soff)
        if rc_st != ERR_OK { return rc_st }
        if fast_cur && !is_rep && s_u32[SF_ONEOF_ID + fidx] == 0u32 {
          let rc_s: i32 = da_put_singular_fast(da_st, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, sb_cur, fidx - fs_cur, fidx_u, soff[0usize], blen as u32)
          if rc_s != ERR_OK { return rc_s }
        } else if is_rep {
          let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, soff[0usize], blen as u32)
          if rc_a != ERR_OK { return rc_a }
        } else {
          let rc_s: i32 = da_set_singular(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, soff[0usize], blen as u32)
          if rc_s != ERR_OK { return rc_s }
        }
      } else {
        // FT_MESSAGE (singular merge, repeated, or map entry)
        let sub_schema: u32 = s_u32[SF_SUB_IDX + fidx]
        if is_map {
          let mut emid: [u32; 1] = [0u32]
          if emid.len() < 1usize { return ERR_CAPACITY }
          let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, sub_schema, &mut emid)
          if rc_am != ERR_OK { return rc_am }
          let emid_v: u32 = emid[0usize]
          let rc_dm: i32 = decode_wire_into(
            s_u8, s_u32, wire, bstart, bstart + blen, emid_v as usize, depth + 1usize,
            da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
            u_tag, u_val, u_len, u_next, d_str
          )
          if rc_dm != ERR_OK { return rc_dm }
          // Deduplicate map key (last-key-wins)
          let key_fidx: u32 = s_u32[SM_FSTART + (sub_schema as usize)]
          let kft: u8 = s_u8[SU8_FTYPE + (key_fidx as usize)]
          let sm_m: usize = m_type[mid] as usize
          let fc_m: usize = s_u32[SM_FCOUNT + sm_m] as usize
          let fs_m: usize = s_u32[SM_FSTART + sm_m] as usize
          let fast_m: bool = fc_m <= SLOT_CAP
          let li_m: usize = fidx - fs_m
          let has_slot_m: bool = fast_m && li_m < SLOT_CAP && (m_seen[mid] & (1u64 << ((li_m as u64) & 63u64))) != 0u64
          let mut cur: u32 = if fast_m { if has_slot_m { m_slots[mid * SLOT_STRIDE + li_m] } else { NO_U32 } } else { m_fe[mid] }
          let mut replaced: bool = false
          while cur != NO_U32 {
            let cu: usize = cur as usize
            if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_next.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
            if fast_m || e_fidx[cu] == fidx_u {
              if map_keys_equal(kft, m_fe, e_fidx, e_val, e_len, e_next, d_str, key_fidx, e_val[cu] as usize, emid_v as usize) {
                e_val[cu] = emid_v as u64
                replaced = true
                break
              }
            }
            cur = if fast_m { e_fnext[cu] } else { e_next[cu] }
          }
          if !replaced {
            if fast_cur {
              let rc_a: i32 = da_put_rep_fast(da_st, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, sb_cur, fidx - fs_cur, fidx_u, emid_v as u64, 0u32)
              if rc_a != ERR_OK { return rc_a }
            } else {
              let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, emid_v as u64, 0u32)
              if rc_a != ERR_OK { return rc_a }
            }
          }
        } else if is_rep {
          let mut smid: [u32; 1] = [0u32]
          if smid.len() < 1usize { return ERR_CAPACITY }
          let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, sub_schema, &mut smid)
          if rc_am != ERR_OK { return rc_am }
          let smid_v: u32 = smid[0usize]
          let rc_dm: i32 = decode_wire_into(
            s_u8, s_u32, wire, bstart, bstart + blen, smid_v as usize, depth + 1usize,
            da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
            u_tag, u_val, u_len, u_next, d_str
          )
          if rc_dm != ERR_OK { return rc_dm }
          if fast_cur {
            let rc_a: i32 = da_put_rep_fast(da_st, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, sb_cur, fidx - fs_cur, fidx_u, smid_v as u64, 0u32)
            if rc_a != ERR_OK { return rc_a }
          } else {
            let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, smid_v as u64, 0u32)
            if rc_a != ERR_OK { return rc_a }
          }
        } else {
          // Singular message: merge if already present (and clear other oneof members if in oneof)
          let oid: u32 = s_u32[SF_ONEOF_ID + fidx]
          let li_sg: usize = fidx - fs_cur
          let mut existing: u32 = if fast_cur { if (m_seen[mid] & (1u64 << ((li_sg as u64) & 63u64))) != 0u64 { m_slots[sb_cur + li_sg] } else { NO_U32 } } else { da_find_ent(m_fe, e_fidx, e_next, mid, fidx_u) }
          let mut target_mid: usize = 0usize
          if existing != NO_U32 {
            target_mid = e_val[existing as usize] as usize
          } else {
            if oid != 0u32 { da_clear_oneof(s_u32, m_type, m_fe, m_le, m_seen, e_fidx, e_next, mid, oid) }
            let mut smid: [u32; 1] = [0u32]
            if smid.len() < 1usize { return ERR_CAPACITY }
            let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, sub_schema, &mut smid)
            if rc_am != ERR_OK { return rc_am }
            target_mid = smid[0usize] as usize
            let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, target_mid as u64, 0u32)
            if rc_a != ERR_OK { return rc_a }
          }
          let rc_dm: i32 = decode_wire_into(
            s_u8, s_u32, wire, bstart, bstart + blen, target_mid, depth + 1usize,
            da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
            u_tag, u_val, u_len, u_next, d_str
          )
          if rc_dm != ERR_OK { return rc_dm }
        }
      }
    }
  }
  return ERR_OK
}

// ============================================================================
// 5. Canonical Proto3 Wire Encoder (Preserves Unknown Fields & -0.0)
// ============================================================================

#inline
fn encode_scalar_payload(ft: u8, val: u64, dst: &mut [u8], pos: &mut [usize]) -> i32 {
  let wt: u32 = wire_type_for_field(ft)
  if wt == WT_I64 {
    if pos.len() < 1usize { return ERR_CAPACITY }
    let p64: usize = pos[0usize]
    if p64 + 8usize > dst.len() { return ERR_CAPACITY }
    store_le32(dst, p64, (val & 0xFFFFFFFFu64) as u32)
    store_le32(dst, p64 + 4usize, ((val >> 32u64) & 0xFFFFFFFFu64) as u32)
    pos[0usize] = p64 + 8usize
    return ERR_OK
  }
  if wt == WT_I32 {
    if pos.len() < 1usize { return ERR_CAPACITY }
    let p32: usize = pos[0usize]
    if p32 + 4usize > dst.len() { return ERR_CAPACITY }
    store_le32(dst, p32, (val & 0xFFFFFFFFu64) as u32)
    pos[0usize] = p32 + 4usize
    return ERR_OK
  }
  // Varint
  let mut enc_v: u64 = val
  if ft == FT_INT32 || ft == FT_ENUM {
    // Proto3 negative int32/enum are sign-extended to 64-bit two's complement (10-byte varint)
    let sv: i32 = (val & 0xFFFFFFFFu64) as i32
    enc_v = (sv as i64) as u64
  } else if ft == FT_UINT32 {
    enc_v = val & 0xFFFFFFFFu64
  } else if ft == FT_BOOL {
    enc_v = if val != 0u64 { 1u64 } else { 0u64 }
  } else if ft == FT_SINT32 {
    enc_v = zigzag32_enc((val & 0xFFFFFFFFu64) as i32) as u64
  } else if ft == FT_SINT64 {
    enc_v = zigzag64_enc(val as i64)
  }
  return encode_varint(dst, pos, enc_v)
}

#inline
fn is_scalar_default(ft: u8, val: u64, len: u32) -> bool {
  if ft == FT_STRING || ft == FT_BYTES { return len == 0u32 }
  if ft == FT_FLOAT { return (val & 0xFFFFFFFFu64) == 0u64 } // -0.0 has 0x80000000 != 0 -> preserved!
  if ft == FT_DOUBLE { return val == 0u64 } // -0.0 has 0x8000000000000000 != 0 -> preserved!
  if ft == FT_INT32 || ft == FT_UINT32 || ft == FT_SINT32 || ft == FT_FIXED32 || ft == FT_SFIXED32 || ft == FT_ENUM {
    return (val & 0xFFFFFFFFu64) == 0u64
  }
  return val == 0u64
}

#inline
fn varint_size(v_in: u64) -> usize {
  let mut v: u64 = v_in
  let mut n: usize = 1usize
  while v >= 128u64 {
    v = v >> 7u64
    n = n + 1usize
  }
  return n
}

fn patch_len_prefix(dst: &mut [u8], pos: &mut [usize], len_pos: usize) -> i32 {
  if pos.len() < 1usize { return ERR_CAPACITY }
  let cur_p: usize = pos[0usize]
  if cur_p <= len_pos || len_pos >= dst.len() { return ERR_CAPACITY }
  let sub_len: usize = cur_p - (len_pos + 1usize)
  if sub_len < 128usize {
    dst[len_pos] = sub_len as u8
    return ERR_OK
  }
  let vlen: usize = varint_size(sub_len as u64)
  let shift: usize = vlen - 1usize
  if cur_p + shift > dst.len() { return ERR_CAPACITY }
  let mut i: usize = sub_len
  while i > 0usize {
    i = i - 1usize
    let d_i: usize = len_pos + vlen + i
    let s_i: usize = len_pos + 1usize + i
    if d_i < dst.len() && s_i < dst.len() { dst[d_i] = dst[s_i] }
  }
  let mut lp: [usize; 1] = [len_pos]
  let rc: i32 = encode_varint(dst, &mut lp, sub_len as u64)
  if rc != ERR_OK { return rc }
  pos[0usize] = len_pos + vlen + sub_len
  return ERR_OK
}

fn encode_message_wire(
  s_u8: &[u8],
  s_u32: &[u32],
  mid: usize,
  depth: usize,
  m_type: &[u32],
  m_fe: &[u32],
  m_fu: &[u32],
  m_seen: &[u64],
  m_slots: &[u32],
  e_fidx: &[u32],
  e_val: &[u64],
  e_len: &[u32],
  e_next: &[u32],
  e_fnext: &[u32],
  u_tag: &[u32],
  u_val: &[u64],
  u_len: &[u32],
  u_next: &[u32],
  d_str: &[u8],
  dst: &mut [u8],
  pos: &mut [usize]
) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if pos.len() < 1usize || s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  if mid >= m_type.len() || mid >= m_seen.len() || mid >= m_fu.len() { return ERR_CAPACITY }
  let schema_midx: usize = m_type[mid] as usize
  if schema_midx >= MAX_MSGS { return ERR_CAPACITY }
  let fs: usize = s_u32[SM_FSTART + schema_midx] as usize
  let fc: usize = s_u32[SM_FCOUNT + schema_midx] as usize
  if fs + fc > MAX_FIELDS { return ERR_CAPACITY }
  let fast_slot: bool = fc <= SLOT_CAP
  let seen: u64 = m_seen[mid]
  let sb: usize = mid * SLOT_STRIDE
  if fast_slot && seen == 0u64 && m_fu[mid] == NO_U32 { return ERR_OK }

  for i in 0usize..fc {
    if fast_slot && (seen & (1u64 << ((i as u64) & 63u64))) == 0u64 { continue }
    let fidx: usize = fs + i
    let fidx_u: u32 = fidx as u32
    let fnum: u32 = s_u32[SF_NUM + fidx]
    let ft: u8 = s_u8[SU8_FTYPE + fidx]
    let is_rep: bool = s_u8[SU8_FREP + fidx] != 0u8
    let is_packed: bool = s_u8[SU8_FPACKED + fidx] != 0u8
    let is_oneof: bool = s_u32[SF_ONEOF_ID + fidx] != 0u32
    let wt: u32 = wire_type_for_field(ft)

    if !is_rep {
      let e: u32 = if fast_slot { m_slots[sb + i] } else { da_find_ent(m_fe, e_fidx, e_next, mid, fidx_u) }
      if e == NO_U32 { continue }
      let val: u64 = e_val[e as usize]
      let blen: u32 = e_len[e as usize]
      if ft == FT_MESSAGE {
        let tag: u64 = ((fnum as u64) << 3u64) | (WT_LEN as u64)
        let rc_t: i32 = encode_varint(dst, pos, tag)
        if rc_t != ERR_OK { return rc_t }
        let len_pos: usize = pos[0usize]
        if len_pos + 1usize > dst.len() { return ERR_CAPACITY }
        pos[0usize] = len_pos + 1usize
        let rc_sub: i32 = encode_message_wire(
          s_u8, s_u32, val as usize, depth + 1usize,
          m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
          u_tag, u_val, u_len, u_next, d_str, dst, pos
        )
        if rc_sub != ERR_OK { return rc_sub }
        let rc_p: i32 = patch_len_prefix(dst, pos, len_pos)
        if rc_p != ERR_OK { return rc_p }
      } else {
        if !is_oneof && is_scalar_default(ft, val, blen) { continue }
        let tag: u64 = ((fnum as u64) << 3u64) | (wt as u64)
        let cap_d: usize = dst.len()
        let mut p_s: usize = pos[0usize]
        if tag < 128u64 {
          if p_s >= cap_d { return ERR_CAPACITY }
          dst[p_s] = tag as u8
          p_s = p_s + 1usize
          pos[0usize] = p_s
        } else {
          let rc_t: i32 = encode_varint_slow(dst, pos, tag)
          if rc_t != ERR_OK { return rc_t }
          p_s = pos[0usize]
        }
        if ft == FT_STRING || ft == FT_BYTES {
          if blen < 128u32 {
            if p_s >= cap_d { return ERR_CAPACITY }
            dst[p_s] = blen as u8
            p_s = p_s + 1usize
          } else {
            let rc_l: i32 = encode_varint_slow(dst, pos, blen as u64)
            if rc_l != ERR_OK { return rc_l }
            p_s = pos[0usize]
          }
          let bl: usize = blen as usize
          if p_s + bl > cap_d { return ERR_CAPACITY }
          let off: usize = val as usize
          copy_bytes_fast(dst, p_s, d_str, off, bl)
          pos[0usize] = p_s + bl
        } else if wt == WT_I64 {
          if p_s + 8usize > cap_d { return ERR_CAPACITY }
          store_le32(dst, p_s, (val & 0xFFFFFFFFu64) as u32)
          store_le32(dst, p_s + 4usize, ((val >> 32u64) & 0xFFFFFFFFu64) as u32)
          pos[0usize] = p_s + 8usize
        } else if wt == WT_I32 {
          if p_s + 4usize > cap_d { return ERR_CAPACITY }
          store_le32(dst, p_s, (val & 0xFFFFFFFFu64) as u32)
          pos[0usize] = p_s + 4usize
        } else {
          let rc_p: i32 = encode_scalar_payload(ft, val, dst, pos)
          if rc_p != ERR_OK { return rc_p }
        }
      }
    } else if is_packed && is_packable_type(ft) {
      let mut cur: u32 = if fast_slot { m_slots[sb + i] } else { m_fe[mid] }
      if !fast_slot {
        let mut has_any: bool = false
        while cur != NO_U32 {
          let cu: usize = cur as usize
          if cu >= e_fidx.len() || cu >= e_next.len() { return ERR_CAPACITY }
          if e_fidx[cu] == fidx_u { has_any = true; break }
          cur = e_next[cu]
        }
        if !has_any { continue }
      }
      let tag: u64 = ((fnum as u64) << 3u64) | (WT_LEN as u64)
      let rc_t: i32 = encode_varint(dst, pos, tag)
      if rc_t != ERR_OK { return rc_t }
      let len_pos: usize = pos[0usize]
      if len_pos + 1usize > dst.len() { return ERR_CAPACITY }
      pos[0usize] = len_pos + 1usize
      if fast_slot {
        let cap_d: usize = dst.len()
        let mut pp: usize = pos[0usize]
        if wt == WT_I64 {
          while cur != NO_U32 {
            let cu: usize = cur as usize
            if cu >= e_val.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
            if pp + 8usize > cap_d { return ERR_CAPACITY }
            let ev64: u64 = e_val[cu]
            store_le32(dst, pp, (ev64 & 0xFFFFFFFFu64) as u32)
            store_le32(dst, pp + 4usize, ((ev64 >> 32u64) & 0xFFFFFFFFu64) as u32)
            pp = pp + 8usize
            cur = e_fnext[cu]
          }
          pos[0usize] = pp
        } else if wt == WT_I32 {
          while cur != NO_U32 {
            let cu: usize = cur as usize
            if cu >= e_val.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
            if pp + 4usize > cap_d { return ERR_CAPACITY }
            store_le32(dst, pp, (e_val[cu] & 0xFFFFFFFFu64) as u32)
            pp = pp + 4usize
            cur = e_fnext[cu]
          }
          pos[0usize] = pp
        } else if ft == FT_SINT32 {
          while cur != NO_U32 {
            let cu: usize = cur as usize
            if cu >= e_val.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
            let ev: u64 = zigzag32_enc((e_val[cu] & 0xFFFFFFFFu64) as i32) as u64
            if ev < 128u64 {
              if pp >= cap_d { return ERR_CAPACITY }
              dst[pp] = ev as u8
              pp = pp + 1usize
            } else {
              pos[0usize] = pp
              let rc_p: i32 = encode_varint_slow(dst, pos, ev)
              if rc_p != ERR_OK { return rc_p }
              pp = pos[0usize]
            }
            cur = e_fnext[cu]
          }
          pos[0usize] = pp
        } else {
          while cur != NO_U32 {
            let cu: usize = cur as usize
            if cu >= e_val.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
            let rc_p: i32 = encode_scalar_payload(ft, e_val[cu], dst, pos)
            if rc_p != ERR_OK { return rc_p }
            cur = e_fnext[cu]
          }
        }
      } else {
        while cur != NO_U32 {
          let cu: usize = cur as usize
          if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_next.len() { return ERR_CAPACITY }
          if e_fidx[cu] == fidx_u {
            let rc_p: i32 = encode_scalar_payload(ft, e_val[cu], dst, pos)
            if rc_p != ERR_OK { return rc_p }
          }
          cur = e_next[cu]
        }
      }
      let rc_lp: i32 = patch_len_prefix(dst, pos, len_pos)
      if rc_lp != ERR_OK { return rc_lp }
    } else {
      // Unpacked repeated (scalars, string, bytes, message, or map entry)
      let mut cur: u32 = if fast_slot { m_slots[sb + i] } else { m_fe[mid] }
      while cur != NO_U32 {
        let cu: usize = cur as usize
        if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_len.len() || cu >= e_next.len() || cu >= e_fnext.len() { return ERR_CAPACITY }
        if fast_slot || e_fidx[cu] == fidx_u {
          let val: u64 = e_val[cu]
          let blen: u32 = e_len[cu]
          let tag: u64 = ((fnum as u64) << 3u64) | (wt as u64)
          let rc_t: i32 = encode_varint(dst, pos, tag)
          if rc_t != ERR_OK { return rc_t }
          if ft == FT_MESSAGE {
            let len_pos: usize = pos[0usize]
            if len_pos + 1usize > dst.len() { return ERR_CAPACITY }
            pos[0usize] = len_pos + 1usize
            let rc_sub: i32 = encode_message_wire(
              s_u8, s_u32, val as usize, depth + 1usize,
              m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
              u_tag, u_val, u_len, u_next, d_str, dst, pos
            )
            if rc_sub != ERR_OK { return rc_sub }
            let rc_lp: i32 = patch_len_prefix(dst, pos, len_pos)
            if rc_lp != ERR_OK { return rc_lp }
          } else if ft == FT_STRING || ft == FT_BYTES {
            let rc_l: i32 = encode_varint(dst, pos, blen as u64)
            if rc_l != ERR_OK { return rc_l }
            let bl: usize = blen as usize
            let p: usize = pos[0usize]
            if p + bl > dst.len() { return ERR_CAPACITY }
            let off: usize = val as usize
            copy_bytes_fast(dst, p, d_str, off, bl)
            pos[0usize] = p + bl
          } else {
            let rc_p: i32 = encode_scalar_payload(ft, val, dst, pos)
            if rc_p != ERR_OK { return rc_p }
          }
        }
        cur = if fast_slot { e_fnext[cu] } else { e_next[cu] }
      }
    }
  }

  // Re-emit preserved unknown fields verbatim in wire order
  let mut ucur: u32 = m_fu[mid]
  while ucur != NO_U32 {
    let uu: usize = ucur as usize
    if uu >= u_tag.len() || uu >= u_val.len() || uu >= u_len.len() || uu >= u_next.len() { return ERR_CAPACITY }
    let tag: u32 = u_tag[uu]
    let uv: u64 = u_val[uu]
    let wt: u32 = tag & 7u32
    let rc_t: i32 = encode_varint(dst, pos, tag as u64)
    if rc_t != ERR_OK { return rc_t }
    if wt == WT_VARINT {
      let rc_v: i32 = encode_varint(dst, pos, uv)
      if rc_v != ERR_OK { return rc_v }
    } else if wt == WT_I64 {
      let pu: usize = pos[0usize]
      if pu + 8usize > dst.len() { return ERR_CAPACITY }
      write_u64_le(dst, pu, uv)
      pos[0usize] = pu + 8usize
    } else if wt == WT_I32 {
      let pu: usize = pos[0usize]
      if pu + 4usize > dst.len() { return ERR_CAPACITY }
      write_u32_le(dst, pu, (uv & 0xFFFFFFFFu64) as u32)
      pos[0usize] = pu + 4usize
    } else {
      let bl: usize = u_len[uu] as usize
      let rc_l: i32 = encode_varint(dst, pos, bl as u64)
      if rc_l != ERR_OK { return rc_l }
      let pu: usize = pos[0usize]
      if pu + bl > dst.len() { return ERR_CAPACITY }
      let off: usize = uv as usize
      copy_bytes_fast(dst, pu, d_str, off, bl)
      pos[0usize] = pu + bl
    }
    ucur = u_next[uu]
  }
  return ERR_OK
}

// Canonical hash of a decoded message (fields in schema order + unknown fields)
fn hash_decoded_message(
  h_in: u64,
  s_u8: &[u8],
  s_u32: &[u32],
  mid: usize,
  m_type: &[u32],
  m_fe: &[u32],
  m_fu: &[u32],
  m_seen: &[u64],
  m_slots: &[u32],
  e_fidx: &[u32],
  e_val: &[u64],
  e_len: &[u32],
  e_next: &[u32],
  e_fnext: &[u32],
  u_tag: &[u32],
  u_val: &[u64],
  u_len: &[u32],
  u_next: &[u32],
  d_str: &[u8]
) -> u64 {
  let mut h: u64 = h_in
  let schema_midx: usize = m_type[mid] as usize
  let fs: usize = s_u32[SM_FSTART + schema_midx] as usize
  let fc: usize = s_u32[SM_FCOUNT + schema_midx] as usize
  let fast_slot: bool = fc <= SLOT_CAP
  let seen: u64 = m_seen[mid]
  let sb: usize = mid * SLOT_STRIDE
  for i in 0usize..fc {
    if fast_slot && (seen & (1u64 << ((i as u64) & 63u64))) == 0u64 { continue }
    let fidx: usize = fs + i
    let fidx_u: u32 = fidx as u32
    let fnum: u32 = s_u32[SF_NUM + fidx]
    let ft: u8 = s_u8[SU8_FTYPE + fidx]
    let is_rep: bool = s_u8[SU8_FREP + fidx] != 0u8
    let is_oneof: bool = s_u32[SF_ONEOF_ID + fidx] != 0u32
    let mut cur: u32 = if fast_slot { m_slots[sb + i] } else { m_fe[mid] }
    while cur != NO_U32 {
      if fast_slot || e_fidx[cur as usize] == fidx_u {
        let val: u64 = e_val[cur as usize]
        let blen: u32 = e_len[cur as usize]
        if !is_rep && !is_oneof && ft != FT_MESSAGE && is_scalar_default(ft, val, blen) {
          cur = if fast_slot { e_fnext[cur as usize] } else { e_next[cur as usize] }
          continue
        }
        h = fnv1a_u64(h, fnum as u64)
        if ft == FT_MESSAGE {
          h = hash_decoded_message(
            h, s_u8, s_u32, val as usize, m_type, m_fe, m_fu, m_seen, m_slots,
            e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str
          )
        } else if ft == FT_STRING || ft == FT_BYTES {
          h = fnv1a_u64(h, blen as u64)
          h = fnv1a_slice(h, d_str, val as usize, blen as usize)
        } else {
          h = fnv1a_u64(h, val)
        }
      }
      cur = if fast_slot { e_fnext[cur as usize] } else { e_next[cur as usize] }
    }
  }
  let mut ucur: u32 = m_fu[mid]
  while ucur != NO_U32 {
    let tag: u32 = u_tag[ucur as usize]
    let wt: u32 = tag & 7u32
    h = fnv1a_u64(h, (tag as u64) | 0x8000000000000000u64)
    if wt == WT_LEN {
      let bl: usize = u_len[ucur as usize] as usize
      h = fnv1a_u64(h, bl as u64)
      h = fnv1a_slice(h, d_str, u_val[ucur as usize] as usize, bl)
    } else {
      h = fnv1a_u64(h, u_val[ucur as usize])
    }
    ucur = u_next[ucur as usize]
  }
  return h
}

// ============================================================================
// 6. Schema-less Wire Inspector
// ============================================================================

fn validate_wire_schemaless(wire: &[u8], w_start: usize, w_end: usize, depth: usize) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if w_end > wire.len() { return ERR_TRUNCATED }
  let mut pos: [usize; 1] = [w_start]
  let mut v_out: [u64; 1] = [0u64]
  if pos.len() < 1usize || v_out.len() < 1usize { return ERR_CAPACITY }
  while pos[0usize] < w_end {
    let rc_t: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
    if rc_t != ERR_OK { return rc_t }
    let tag64: u64 = v_out[0usize]
    if tag64 == 0u64 || tag64 > 0xFFFFFFFFu64 { return ERR_BAD_FIELD_NUM }
    let fnum: u64 = tag64 >> 3u64
    let wt: u32 = (tag64 & 7u64) as u32
    if fnum == 0u64 || fnum > MAX_FIELD_NUM { return ERR_BAD_FIELD_NUM }
    if wt == WT_VARINT {
      let rc_v: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
      if rc_v != ERR_OK { return rc_v }
    } else if wt == WT_I64 {
      let p64: usize = pos[0usize]
      if p64 + 8usize > w_end { return ERR_TRUNCATED }
      pos[0usize] = p64 + 8usize
    } else if wt == WT_I32 {
      let p32: usize = pos[0usize]
      if p32 + 4usize > w_end { return ERR_TRUNCATED }
      pos[0usize] = p32 + 4usize
    } else if wt == WT_LEN {
      let rc_l: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
      if rc_l != ERR_OK { return rc_l }
      let bl: u64 = v_out[0usize]
      let pl: usize = pos[0usize]
      if bl > ((w_end - pl) as u64) { return ERR_TRUNCATED }
      pos[0usize] = pl + (bl as usize)
    } else {
      return ERR_BAD_WIRE_TYPE
    }
  }
  return ERR_OK
}

fn is_printable_utf8(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if !validate_utf8(buf, off, len) { return false }
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 32u8 && c != 9u8 && c != 10u8 && c != 13u8 { return false }
    if c == 127u8 { return false }
  }
  return true
}

fn out_indent(obuf: &mut [u8], opos: &mut [usize], depth: usize) {
  for _i in 0usize..depth { out_str(obuf, opos, "  ") }
}

fn inspect_wire_dump(
  wire: &[u8],
  w_start: usize,
  w_end: usize,
  depth: usize,
  obuf: &mut [u8],
  opos: &mut [usize],
  color_on: i32
) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  let mut pos: [usize; 1] = [w_start]
  let mut v_out: [u64; 1] = [0u64]
  while pos[0usize] < w_end {
    let rc_t: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
    if rc_t != ERR_OK { return rc_t }
    let tag64: u64 = v_out[0usize]
    if tag64 == 0u64 || tag64 > 0xFFFFFFFFu64 { return ERR_BAD_FIELD_NUM }
    let fnum: u64 = tag64 >> 3u64
    let wt: u32 = (tag64 & 7u64) as u32
    if fnum == 0u64 || fnum > MAX_FIELD_NUM { return ERR_BAD_FIELD_NUM }
    if wt != WT_VARINT && wt != WT_I64 && wt != WT_LEN && wt != WT_I32 { return ERR_BAD_WIRE_TYPE }

    out_indent(obuf, opos, depth)
    c_cyan(obuf, opos, color_on)
    out_u64(obuf, opos, fnum)
    out_ansi_reset(obuf, opos, color_on)

    if wt == WT_VARINT {
      let rc_v: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
      if rc_v != ERR_OK { return rc_v }
      out_str(obuf, opos, " (varint): ")
      out_u64(obuf, opos, v_out[0usize])
      out_byte(obuf, opos, 10u8)
    } else if wt == WT_I64 {
      if pos[0usize] + 8usize > w_end { return ERR_TRUNCATED }
      let v64: u64 = read_u64_le(wire, pos[0usize])
      pos[0usize] = pos[0usize] + 8usize
      out_str(obuf, opos, " (fixed64): 0x")
      out_hex64(obuf, opos, v64)
      out_byte(obuf, opos, 10u8)
    } else if wt == WT_I32 {
      if pos[0usize] + 4usize > w_end { return ERR_TRUNCATED }
      let v32: u32 = read_u32_le(wire, pos[0usize])
      pos[0usize] = pos[0usize] + 4usize
      out_str(obuf, opos, " (fixed32): 0x")
      out_hex_byte(obuf, opos, ((v32 >> 24u32) & 255u32) as u8)
      out_hex_byte(obuf, opos, ((v32 >> 16u32) & 255u32) as u8)
      out_hex_byte(obuf, opos, ((v32 >> 8u32) & 255u32) as u8)
      out_hex_byte(obuf, opos, (v32 & 255u32) as u8)
      out_byte(obuf, opos, 10u8)
    } else {
      let rc_l: i32 = decode_varint(wire, &mut pos, w_end, &mut v_out)
      if rc_l != ERR_OK { return rc_l }
      let bl64: u64 = v_out[0usize]
      if bl64 > ((w_end - pos[0usize]) as u64) { return ERR_TRUNCATED }
      let bl: usize = bl64 as usize
      let bstart: usize = pos[0usize]
      pos[0usize] = bstart + bl
      if bl > 0usize && !is_printable_utf8(wire, bstart, bl) && depth < MAX_DEPTH && validate_wire_schemaless(wire, bstart, bstart + bl, depth + 1usize) == ERR_OK {
        out_str(obuf, opos, " (len=")
        out_u64(obuf, opos, bl as u64)
        out_str(obuf, opos, ") {\n")
        let rc_sub: i32 = inspect_wire_dump(wire, bstart, bstart + bl, depth + 1usize, obuf, opos, color_on)
        if rc_sub != ERR_OK { return rc_sub }
        out_indent(obuf, opos, depth)
        out_str(obuf, opos, "}\n")
      } else if is_printable_utf8(wire, bstart, bl) {
        out_str(obuf, opos, " (len=")
        out_u64(obuf, opos, bl as u64)
        out_str(obuf, opos, "): \"")
        out_slice(obuf, opos, wire, bstart, bl)
        out_str(obuf, opos, "\"\n")
      } else {
        out_str(obuf, opos, " (len=")
        out_u64(obuf, opos, bl as u64)
        out_str(obuf, opos, "): 0x")
        for k in 0usize..bl { out_hex_byte(obuf, opos, wire[bstart + k]) }
        out_byte(obuf, opos, 10u8)
      }
    }
  }
  return ERR_OK
}

// ============================================================================
// 7. Proto3 <-> JSON Transcoder (Canonical JSON, -0.0, Base64, 64-bit Strings)
// ============================================================================

fn j_two(buf: &mut [u8], pos: &mut [usize], a: u8, b: u8) {
  j_byte(buf, pos, a); j_byte(buf, pos, b)
}

fn j_three(buf: &mut [u8], pos: &mut [usize], a: u8, b: u8, c: u8) {
  j_byte(buf, pos, a); j_byte(buf, pos, b); j_byte(buf, pos, c)
}

fn out_json_escaped_str(obuf: &mut [u8], opos: &mut [usize], src: &[u8], off: usize, len: usize) {
  j_byte(obuf, opos, 34u8)
  for i in 0usize..len {
    let c: u8 = src[off + i]
    if c == 34u8 { j_two(obuf, opos, 92u8, 34u8) }
    else if c == 92u8 { j_two(obuf, opos, 92u8, 92u8) }
    else if c == 8u8 { j_two(obuf, opos, 92u8, 98u8) }
    else if c == 12u8 { j_two(obuf, opos, 92u8, 102u8) }
    else if c == 10u8 { j_two(obuf, opos, 92u8, 110u8) }
    else if c == 13u8 { j_two(obuf, opos, 92u8, 114u8) }
    else if c == 9u8 { j_two(obuf, opos, 92u8, 116u8) }
    else if c < 32u8 {
      j_two(obuf, opos, 92u8, 117u8)
      j_two(obuf, opos, 48u8, 48u8)
      j_hex_byte(obuf, opos, c)
    } else {
      j_byte(obuf, opos, c)
    }
  }
  j_byte(obuf, opos, 34u8)
}

// Deterministic canonical IEEE-754 float/double JSON formatter
// Preserves -0.0, NaN, Infinity, -Infinity; formats finite values cleanly
fn out_json_float_val(obuf: &mut [u8], opos: &mut [usize], val_f64: f64, is_neg_zero: bool, is_nan: bool, is_inf: bool, is_neg: bool, sig_digits: usize) {
  if is_nan { j_three(obuf, opos, 34u8, 78u8, 97u8); j_two(obuf, opos, 78u8, 34u8); return }
  if is_inf {
    j_byte(obuf, opos, 34u8)
    if is_neg { j_byte(obuf, opos, 45u8) }
    j_three(obuf, opos, 73u8, 110u8, 102u8)
    j_three(obuf, opos, 105u8, 110u8, 105u8)
    j_three(obuf, opos, 116u8, 121u8, 34u8)
    return
  }
  if is_neg_zero { j_two(obuf, opos, 45u8, 48u8); j_two(obuf, opos, 46u8, 48u8); return }
  if val_f64 == 0.0f64 { j_byte(obuf, opos, 48u8); return }

  let mut v: f64 = val_f64
  if v < 0.0f64 {
    j_byte(obuf, opos, 45u8)
    v = -v
  }

  // Exact integer fast path for |v| < 1e15
  if v < 1000000000000000.0f64 {
    let iv: u64 = v as u64
    if (iv as f64) == v {
      j_u64(obuf, opos, iv)
      return
    }
  }

  // Scale into [1.0, 10.0) to compute base-10 exponent
  let mut exp10: i32 = 0i32
  let mut m: f64 = v
  while m >= 10.0f64 { m = m / 10.0f64; exp10 = exp10 + 1i32 }
  while m < 1.0f64 { m = m * 10.0f64; exp10 = exp10 - 1i32 }

  // Extract `sig_digits` rounded significant digits
  let mut scale: f64 = 1.0f64
  for _k in 1usize..sig_digits { scale = scale * 10.0f64 }
  let mut digits_u: u64 = (m * scale + 0.5f64) as u64
  let max_d: u64 = (scale * 10.0f64) as u64
  if digits_u >= max_d {
    digits_u = digits_u / 10u64
    exp10 = exp10 + 1i32
  }

  let mut digs: [u8; 20] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut idx: usize = sig_digits
  while idx > 0usize {
    idx = idx - 1usize
    digs[idx] = (48u64 + (digits_u % 10u64)) as u8
    digits_u = digits_u / 10u64
  }
  let mut nd: usize = sig_digits
  while nd > 1usize && digs[nd - 1usize] == 48u8 { nd = nd - 1usize }

  if exp10 >= -4i32 && exp10 < 15i32 {
    if exp10 < 0i32 {
      j_two(obuf, opos, 48u8, 46u8)
      let zeros: usize = ((-exp10) - 1i32) as usize
      for _z in 0usize..zeros { j_byte(obuf, opos, 48u8) }
      for k in 0usize..nd { j_byte(obuf, opos, digs[k]) }
    } else {
      let int_digs: usize = (exp10 + 1i32) as usize
      if int_digs >= nd {
        for k in 0usize..nd { j_byte(obuf, opos, digs[k]) }
        for _z in 0usize..(int_digs - nd) { j_byte(obuf, opos, 48u8) }
      } else {
        for k in 0usize..int_digs { j_byte(obuf, opos, digs[k]) }
        j_byte(obuf, opos, 46u8)
        for k in int_digs..nd { j_byte(obuf, opos, digs[k]) }
      }
    }
  } else {
    j_byte(obuf, opos, digs[0usize])
    if nd > 1usize {
      j_byte(obuf, opos, 46u8)
      for k in 1usize..nd { j_byte(obuf, opos, digs[k]) }
    }
    j_byte(obuf, opos, 101u8)
    if exp10 >= 0i32 {
      j_byte(obuf, opos, 43u8)
      j_u64(obuf, opos, exp10 as u64)
    } else {
      j_byte(obuf, opos, 45u8)
      j_u64(obuf, opos, (-exp10) as u64)
    }
  }
}

fn pow2_f64(exp_in: i32) -> f64 {
  let mut r: f64 = 1.0f64
  if exp_in >= 0i32 {
    let mut e: i32 = exp_in
    let mut b: f64 = 2.0f64
    while e > 0i32 {
      if (e & 1i32) != 0i32 { r = r * b }
      b = b * b
      e = e >> 1i32
    }
  } else {
    let mut e: i32 = -exp_in
    let mut b: f64 = 0.5f64
    while e > 0i32 {
      if (e & 1i32) != 0i32 { r = r * b }
      b = b * b
      e = e >> 1i32
    }
  }
  return r
}

fn out_json_f32(obuf: &mut [u8], opos: &mut [usize], bits: u32) {
  let sign: bool = (bits & 0x80000000u32) != 0u32
  let exp: u32 = (bits >> 23u32) & 0xFFu32
  let frac: u32 = bits & 0x7FFFFFu32
  let is_nan: bool = exp == 0xFFu32 && frac != 0u32
  let is_inf: bool = exp == 0xFFu32 && frac == 0u32
  let is_nz: bool = bits == 0x80000000u32
  let mut fval: f64 = 0.0f64
  if !is_nan && !is_inf && (exp != 0u32 || frac != 0u32) {
    if exp == 0u32 {
      fval = (frac as f64) * pow2_f64(-149i32)
    } else {
      fval = ((frac | 0x800000u32) as f64) * pow2_f64((exp as i32) - 150i32)
    }
    if sign { fval = -fval }
  }
  out_json_float_val(obuf, opos, fval, is_nz, is_nan, is_inf, sign, 7usize)
}

fn out_json_f64(obuf: &mut [u8], opos: &mut [usize], bits: u64) {
  let sign: bool = (bits & 0x8000000000000000u64) != 0u64
  let exp: u64 = (bits >> 52u64) & 0x7FFu64
  let frac: u64 = bits & 0xFFFFFFFFFFFFFu64
  let is_nan: bool = exp == 0x7FFu64 && frac != 0u64
  let is_inf: bool = exp == 0x7FFu64 && frac == 0u64
  let is_nz: bool = bits == 0x8000000000000000u64
  let mut fval: f64 = 0.0f64
  if !is_nan && !is_inf && (exp != 0u64 || frac != 0u64) {
    if exp == 0u64 {
      fval = (frac as f64) * pow2_f64(-1074i32)
    } else {
      fval = ((frac | 0x10000000000000u64) as f64) * pow2_f64((exp as i32) - 1075i32)
    }
    if sign { fval = -fval }
  }
  out_json_float_val(obuf, opos, fval, is_nz, is_nan, is_inf, sign, 15usize)
}

fn out_json_scalar(
  s_u8: &[u8],
  s_u32: &[u32],
  fidx: usize,
  ft: u8,
  val: u64,
  blen: u32,
  d_str: &[u8],
  obuf: &mut [u8],
  opos: &mut [usize]
) {
  if ft == FT_DOUBLE { out_json_f64(obuf, opos, val) }
  else if ft == FT_FLOAT { out_json_f32(obuf, opos, (val & 0xFFFFFFFFu64) as u32) }
  else if ft == FT_INT64 || ft == FT_SINT64 || ft == FT_SFIXED64 {
    j_byte(obuf, opos, 34u8)
    j_i64(obuf, opos, val as i64)
    j_byte(obuf, opos, 34u8)
  } else if ft == FT_UINT64 || ft == FT_FIXED64 {
    j_byte(obuf, opos, 34u8)
    j_u64(obuf, opos, val)
    j_byte(obuf, opos, 34u8)
  } else if ft == FT_INT32 || ft == FT_SINT32 || ft == FT_SFIXED32 {
    let sv: i32 = (val & 0xFFFFFFFFu64) as i32
    j_i64(obuf, opos, sv as i64)
  } else if ft == FT_UINT32 || ft == FT_FIXED32 {
    j_u64(obuf, opos, val & 0xFFFFFFFFu64)
  } else if ft == FT_BOOL {
    if val != 0u64 { j_two(obuf, opos, 116u8, 114u8); j_two(obuf, opos, 117u8, 101u8) }
    else { j_three(obuf, opos, 102u8, 97u8, 108u8); j_two(obuf, opos, 115u8, 101u8) }
  } else if ft == FT_STRING {
    out_json_escaped_str(obuf, opos, d_str, val as usize, blen as usize)
  } else if ft == FT_BYTES {
    j_byte(obuf, opos, 34u8)
    j_base64(obuf, opos, d_str, val as usize, blen as usize)
    j_byte(obuf, opos, 34u8)
  } else if ft == FT_ENUM {
    let eidx: usize = s_u32[SF_SUB_IDX + fidx] as usize
    let vs: usize = s_u32[SE_VSTART + eidx] as usize
    let vc: usize = s_u32[SE_VCOUNT + eidx] as usize
    let num: u32 = (val & 0xFFFFFFFFu64) as u32
    let mut found: bool = false
    for k in 0usize..vc {
      if s_u32[SEV_NUM + vs + k] == num {
        j_byte(obuf, opos, 34u8)
        let vo: usize = SU8_STR + (s_u32[SEV_NAME_OFF + vs + k] as usize)
        let vl: usize = s_u32[SEV_NAME_LEN + vs + k] as usize
        j_slice(obuf, opos, s_u8, vo, vl)
        j_byte(obuf, opos, 34u8)
        found = true
        break
      }
    }
    if !found {
      j_i64(obuf, opos, (num as i32) as i64)
    }
  }
}

// Format a map key as a JSON string key
fn format_map_key_to_buf(
  kft: u8,
  val: u64,
  blen: u32,
  d_str: &[u8],
  dst: &mut [u8],
  out_len: &mut [usize]
) {
  let mut p: [usize; 1] = [0usize]
  if kft == FT_STRING {
    let n: usize = if (blen as usize) < dst.len() { blen as usize } else { dst.len() }
    for i in 0usize..n { dst[i] = d_str[(val as usize) + i] }
    out_len[0usize] = n
    return
  }
  if kft == FT_BOOL {
    if val != 0u64 { j_two(dst, &mut p, 116u8, 114u8); j_two(dst, &mut p, 117u8, 101u8) }
    else { j_three(dst, &mut p, 102u8, 97u8, 108u8); j_two(dst, &mut p, 115u8, 101u8) }
  } else if kft == FT_INT32 || kft == FT_SINT32 || kft == FT_SFIXED32 {
    j_i64(dst, &mut p, ((val & 0xFFFFFFFFu64) as i32) as i64)
  } else if kft == FT_UINT32 || kft == FT_FIXED32 {
    j_u64(dst, &mut p, val & 0xFFFFFFFFu64)
  } else if kft == FT_INT64 || kft == FT_SINT64 || kft == FT_SFIXED64 {
    j_i64(dst, &mut p, val as i64)
  } else {
    j_u64(dst, &mut p, val)
  }
  out_len[0usize] = p[0usize]
}

fn encode_message_json(
  s_u8: &[u8],
  s_u32: &[u32],
  mid: usize,
  depth: usize,
  m_type: &[u32],
  m_fe: &[u32],
  e_fidx: &[u32],
  e_val: &[u64],
  e_len: &[u32],
  e_next: &[u32],
  d_str: &[u8],
  obuf: &mut [u8],
  opos: &mut [usize]
) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL || mid >= m_type.len() || mid >= m_fe.len() { return ERR_CAPACITY }
  j_byte(obuf, opos, 123u8)
  let schema_midx: usize = m_type[mid] as usize
  if schema_midx >= MAX_MSGS { return ERR_CAPACITY }
  let fs: usize = s_u32[SM_FSTART + schema_midx] as usize
  let fc: usize = s_u32[SM_FCOUNT + schema_midx] as usize
  if fs + fc > MAX_FIELDS { return ERR_CAPACITY }
  let mut first_field: bool = true

  for i in 0usize..fc {
    let fidx: usize = fs + i
    let fidx_u: u32 = fidx as u32
    let ft: u8 = s_u8[SU8_FTYPE + fidx]
    let is_rep: bool = s_u8[SU8_FREP + fidx] != 0u8
    let is_map: bool = s_u8[SU8_FMAP + fidx] != 0u8
    let is_oneof: bool = s_u32[SF_ONEOF_ID + fidx] != 0u32
    let jno: usize = SU8_STR + (s_u32[SF_JNAME_OFF + fidx] as usize)
    let jnl: usize = s_u32[SF_JNAME_LEN + fidx] as usize

    if !is_rep {
      let e: u32 = da_find_ent(m_fe, e_fidx, e_next, mid, fidx_u)
      if e == NO_U32 { continue }
      let eu: usize = e as usize
      if eu >= e_val.len() || eu >= e_len.len() { return ERR_CAPACITY }
      let val: u64 = e_val[eu]
      let blen: u32 = e_len[eu]
      if ft != FT_MESSAGE && !is_oneof && is_scalar_default(ft, val, blen) { continue }
      if !first_field { j_byte(obuf, opos, 44u8) }
      first_field = false
      j_byte(obuf, opos, 34u8)
      j_slice(obuf, opos, s_u8, jno, jnl)
      j_two(obuf, opos, 34u8, 58u8)
      if ft == FT_MESSAGE {
        let rc_s: i32 = encode_message_json(
          s_u8, s_u32, val as usize, depth + 1usize,
          m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, obuf, opos
        )
        if rc_s != ERR_OK { return rc_s }
      } else {
        out_json_scalar(s_u8, s_u32, fidx, ft, val, blen, d_str, obuf, opos)
      }
    } else if is_map {
      // Collect map entries and sort lexicographically by JSON key for canonical 3-way parity
      let mut emids: [usize; 64] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
      let mut cnt: usize = 0usize
      let mut cur: u32 = m_fe[mid]
      while cur != NO_U32 {
        let cu: usize = cur as usize
        if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_next.len() { return ERR_CAPACITY }
        if e_fidx[cu] == fidx_u {
          if cnt >= 64usize || cnt >= emids.len() { return ERR_CAPACITY }
          emids[cnt] = e_val[cu] as usize
          cnt = cnt + 1usize
        }
        cur = e_next[cu]
      }
      if cnt == 0usize { continue }
      let entry_schema: usize = s_u32[SF_SUB_IDX + fidx] as usize
      if entry_schema >= MAX_MSGS { return ERR_CAPACITY }
      let key_fidx: usize = s_u32[SM_FSTART + entry_schema] as usize
      let val_fidx: usize = key_fidx + 1usize
      if val_fidx >= MAX_FIELDS { return ERR_CAPACITY }
      let kft: u8 = s_u8[SU8_FTYPE + key_fidx]
      let vft: u8 = s_u8[SU8_FTYPE + val_fidx]

      let mut ka: [u8; 128] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
      let mut kb: [u8; 128] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
      let mut la: [usize; 1] = [0usize]
      let mut lb: [usize; 1] = [0usize]
      if la.len() < 1usize || lb.len() < 1usize { return ERR_CAPACITY }
      for a in 1usize..cnt {
        let mut b: usize = a
        while b > 0usize && b < emids.len() {
          let bm1: usize = b - 1usize
          let ea: u32 = da_find_ent(m_fe, e_fidx, e_next, emids[bm1], key_fidx as u32)
          let eb: u32 = da_find_ent(m_fe, e_fidx, e_next, emids[b], key_fidx as u32)
          if ea != NO_U32 && ((ea as usize) >= e_val.len() || (ea as usize) >= e_len.len()) { return ERR_CAPACITY }
          if eb != NO_U32 && ((eb as usize) >= e_val.len() || (eb as usize) >= e_len.len()) { return ERR_CAPACITY }
          let va: u64 = if ea != NO_U32 { e_val[ea as usize] } else { 0u64 }
          let vb: u64 = if eb != NO_U32 { e_val[eb as usize] } else { 0u64 }
          let lna: u32 = if ea != NO_U32 { e_len[ea as usize] } else { 0u32 }
          let lnb: u32 = if eb != NO_U32 { e_len[eb as usize] } else { 0u32 }
          format_map_key_to_buf(kft, va, lna, d_str, &mut ka, &mut la)
          format_map_key_to_buf(kft, vb, lnb, d_str, &mut kb, &mut lb)
          if bytes_cmp(&ka, 0usize, la[0usize], &kb, 0usize, lb[0usize]) > 0i32 {
            let tmp: usize = emids[bm1]
            emids[bm1] = emids[b]
            emids[b] = tmp
            b = bm1
          } else {
            break
          }
        }
      }

      if !first_field { j_byte(obuf, opos, 44u8) }
      first_field = false
      j_byte(obuf, opos, 34u8)
      j_slice(obuf, opos, s_u8, jno, jnl)
      j_three(obuf, opos, 34u8, 58u8, 123u8)
      for k in 0usize..cnt {
        if k >= emids.len() { return ERR_CAPACITY }
        if k > 0usize { j_byte(obuf, opos, 44u8) }
        let em: usize = emids[k]
        let ke: u32 = da_find_ent(m_fe, e_fidx, e_next, em, key_fidx as u32)
        if ke != NO_U32 && ((ke as usize) >= e_val.len() || (ke as usize) >= e_len.len()) { return ERR_CAPACITY }
        let kv: u64 = if ke != NO_U32 { e_val[ke as usize] } else { 0u64 }
        let kl: u32 = if ke != NO_U32 { e_len[ke as usize] } else { 0u32 }
        format_map_key_to_buf(kft, kv, kl, d_str, &mut ka, &mut la)
        out_json_escaped_str(obuf, opos, &ka, 0usize, la[0usize])
        j_byte(obuf, opos, 58u8)
        let ve: u32 = da_find_ent(m_fe, e_fidx, e_next, em, val_fidx as u32)
        if vft == FT_MESSAGE {
          if ve == NO_U32 { j_two(obuf, opos, 123u8, 125u8) }
          else {
            let veu: usize = ve as usize
            if veu >= e_val.len() { return ERR_CAPACITY }
            let rc_mv: i32 = encode_message_json(
              s_u8, s_u32, e_val[veu] as usize, depth + 1usize,
              m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, obuf, opos
            )
            if rc_mv != ERR_OK { return rc_mv }
          }
        } else {
          if ve != NO_U32 && ((ve as usize) >= e_val.len() || (ve as usize) >= e_len.len()) { return ERR_CAPACITY }
          let vv: u64 = if ve != NO_U32 { e_val[ve as usize] } else { 0u64 }
          let vl: u32 = if ve != NO_U32 { e_len[ve as usize] } else { 0u32 }
          out_json_scalar(s_u8, s_u32, val_fidx, vft, vv, vl, d_str, obuf, opos)
        }
      }
      j_byte(obuf, opos, 125u8)
    } else {
      // Repeated field
      let mut cur: u32 = m_fe[mid]
      let mut has_any: bool = false
      while cur != NO_U32 {
        let cu: usize = cur as usize
        if cu >= e_fidx.len() || cu >= e_next.len() { return ERR_CAPACITY }
        if e_fidx[cu] == fidx_u { has_any = true; break }
        cur = e_next[cu]
      }
      if !has_any { continue }
      if !first_field { j_byte(obuf, opos, 44u8) }
      first_field = false
      j_byte(obuf, opos, 34u8)
      j_slice(obuf, opos, s_u8, jno, jnl)
      j_three(obuf, opos, 34u8, 58u8, 91u8)
      let mut first_el: bool = true
      while cur != NO_U32 {
        let cu: usize = cur as usize
        if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_len.len() || cu >= e_next.len() { return ERR_CAPACITY }
        if e_fidx[cu] == fidx_u {
          if !first_el { j_byte(obuf, opos, 44u8) }
          first_el = false
          if ft == FT_MESSAGE {
            let rc_s: i32 = encode_message_json(
              s_u8, s_u32, e_val[cu] as usize, depth + 1usize,
              m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, obuf, opos
            )
            if rc_s != ERR_OK { return rc_s }
          } else {
            out_json_scalar(s_u8, s_u32, fidx, ft, e_val[cu], e_len[cu], d_str, obuf, opos)
          }
        }
        cur = e_next[cu]
      }
      j_byte(obuf, opos, 93u8)
    }
  }
  j_byte(obuf, opos, 125u8)
  return ERR_OK
}


// ============================================================================
// 7b. Strict Proto3 JSON Decoder (from-json)
// ============================================================================

fn json_skip_ws(src: &[u8], pos: &mut [usize], end: usize) {
  if pos.len() < 1usize { return }
  let lim: usize = if end <= src.len() { end } else { src.len() }
  let mut p: usize = pos[0usize]
  while p < lim {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  pos[0usize] = p
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 65u8 + 10u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 97u8 + 10u8) as i32 }
  return -1i32
}

fn append_utf8_cp(dst: &mut [u8], op: &mut [usize], cp: u32) -> i32 {
  if op.len() < 1usize { return ERR_CAPACITY }
  let p: usize = op[0usize]
  let cap: usize = dst.len()
  if cp <= 0x7Fu32 {
    if p + 1usize > cap { return ERR_CAPACITY }
    dst[p] = cp as u8
    op[0usize] = p + 1usize
  } else if cp <= 0x7FFu32 {
    if p + 2usize > cap { return ERR_CAPACITY }
    dst[p] = (0xC0u32 | (cp >> 6u32)) as u8
    dst[p + 1usize] = (0x80u32 | (cp & 0x3Fu32)) as u8
    op[0usize] = p + 2usize
  } else if cp <= 0xFFFFu32 {
    if p + 3usize > cap { return ERR_CAPACITY }
    dst[p] = (0xE0u32 | (cp >> 12u32)) as u8
    dst[p + 1usize] = (0x80u32 | ((cp >> 6u32) & 0x3Fu32)) as u8
    dst[p + 2usize] = (0x80u32 | (cp & 0x3Fu32)) as u8
    op[0usize] = p + 3usize
  } else if cp <= 0x10FFFFu32 {
    if p + 4usize > cap { return ERR_CAPACITY }
    dst[p] = (0xF0u32 | (cp >> 18u32)) as u8
    dst[p + 1usize] = (0x80u32 | ((cp >> 12u32) & 0x3Fu32)) as u8
    dst[p + 2usize] = (0x80u32 | ((cp >> 6u32) & 0x3Fu32)) as u8
    dst[p + 3usize] = (0x80u32 | (cp & 0x3Fu32)) as u8
    op[0usize] = p + 4usize
  } else {
    return ERR_INVALID_UTF8
  }
  return ERR_OK
}

fn json_parse_string(src: &[u8], pos: &mut [usize], end: usize, dst: &mut [u8], dst_off: usize, out_len: &mut [usize]) -> i32 {
  if pos.len() < 1usize || out_len.len() < 1usize { return ERR_CAPACITY }
  if end > src.len() { return ERR_JSON_SYNTAX }
  let lim: usize = end
  let mut p: usize = pos[0usize]
  if p >= lim || src[p] != 34u8 { return ERR_JSON_SYNTAX }
  p = p + 1usize
  let mut wp: usize = dst_off
  let dcap: usize = dst.len()
  while p < lim {
    let c: u8 = src[p]
    if c == 34u8 {
      pos[0usize] = p + 1usize
      let n: usize = wp - dst_off
      if !validate_utf8(dst, dst_off, n) { return ERR_INVALID_UTF8 }
      out_len[0usize] = n
      return ERR_OK
    }
    if c < 32u8 { return ERR_JSON_SYNTAX }
    if c == 92u8 {
      p = p + 1usize
      if p >= lim { return ERR_JSON_SYNTAX }
      let e: u8 = src[p]
      p = p + 1usize
      if e == 34u8 || e == 92u8 || e == 47u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = e; wp = wp + 1usize
      } else if e == 98u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = 8u8; wp = wp + 1usize
      } else if e == 102u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = 12u8; wp = wp + 1usize
      } else if e == 110u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = 10u8; wp = wp + 1usize
      } else if e == 114u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = 13u8; wp = wp + 1usize
      } else if e == 116u8 {
        if wp >= dcap { return ERR_CAPACITY }
        dst[wp] = 9u8; wp = wp + 1usize
      } else if e == 117u8 {
        let p3: usize = p + 3usize
        if p3 >= lim { return ERR_JSON_SYNTAX }
        let h0: i32 = hex_val(src[p])
        let h1: i32 = hex_val(src[p + 1usize])
        let h2: i32 = hex_val(src[p + 2usize])
        let h3: i32 = hex_val(src[p3])
        if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return ERR_JSON_SYNTAX }
        let mut cp: u32 = ((h0 as u32) << 12u32) | ((h1 as u32) << 8u32) | ((h2 as u32) << 4u32) | (h3 as u32)
        p = p + 4usize
        if cp >= 0xD800u32 && cp <= 0xDBFFu32 {
          let p5: usize = p + 5usize
          if p5 >= lim || src[p] != 92u8 || src[p + 1usize] != 117u8 { return ERR_INVALID_UTF8 }
          let l0: i32 = hex_val(src[p + 2usize])
          let l1: i32 = hex_val(src[p + 3usize])
          let l2: i32 = hex_val(src[p + 4usize])
          let l3: i32 = hex_val(src[p5])
          if l0 < 0i32 || l1 < 0i32 || l2 < 0i32 || l3 < 0i32 { return ERR_JSON_SYNTAX }
          let lo: u32 = ((l0 as u32) << 12u32) | ((l1 as u32) << 8u32) | ((l2 as u32) << 4u32) | (l3 as u32)
          if lo < 0xDC00u32 || lo > 0xDFFFu32 { return ERR_INVALID_UTF8 }
          cp = 0x10000u32 + (((cp - 0xD800u32) << 10u32) | (lo - 0xDC00u32))
          p = p + 6usize
        } else if cp >= 0xDC00u32 && cp <= 0xDFFFu32 {
          return ERR_INVALID_UTF8
        }
        let mut op_tmp: [usize; 1] = [wp]
        if op_tmp.len() < 1usize { return ERR_CAPACITY }
        let rc_u: i32 = append_utf8_cp(dst, &mut op_tmp, cp)
        if rc_u != ERR_OK { return rc_u }
        wp = op_tmp[0usize]
      } else {
        return ERR_JSON_SYNTAX
      }
    } else {
      if wp >= dcap { return ERR_CAPACITY }
      dst[wp] = c
      wp = wp + 1usize
      p = p + 1usize
    }
  }
  return ERR_JSON_SYNTAX
}

fn parse_i64_exact(buf: &[u8], off: usize, len: usize, out_v: &mut [i64]) -> bool
  requires out_v.len() >= 1usize
{
  if len == 0usize { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 { neg = true; i = 1usize }
  if i >= len { return false }
  let mut acc: u64 = 0u64
  let lim: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > (lim - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out_v[0usize] = if neg { wrapping_sub(0u64, acc) as i64 } else { acc as i64 }
  return true
}

fn parse_u64_exact(buf: &[u8], off: usize, len: usize, out_v: &mut [u64]) -> bool
  requires out_v.len() >= 1usize
{
  if len == 0usize { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  let mut acc: u64 = 0u64
  let lim: u64 = 18446744073709551615u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > (lim - d) / 10u64 { return false }
    acc = acc * 10u64 + d
  }
  out_v[0usize] = acc
  return true
}

fn parse_f64_decimal(buf: &[u8], off: usize, len: usize, out_bits: &mut [u64]) -> bool
  requires out_bits.len() >= 1usize
{
  if len == 0usize { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  if bytes_eq_str(buf, off, len, "NaN") { out_bits[0usize] = 0x7FF8000000000000u64; return true }
  if bytes_eq_str(buf, off, len, "Infinity") { out_bits[0usize] = 0x7FF0000000000000u64; return true }
  if bytes_eq_str(buf, off, len, "-Infinity") { out_bits[0usize] = 0xFFF0000000000000u64; return true }

  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 { neg = true; i = 1usize }
  if i >= len { return false }
  let mut int_part: f64 = 0.0f64
  let mut has_dig: bool = false
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { break }
    int_part = int_part * 10.0f64 + ((c - 48u8) as f64)
    has_dig = true
    i = i + 1usize
  }
  let mut frac_part: f64 = 0.0f64
  let mut frac_div: f64 = 1.0f64
  if i < len && buf[off + i] == 46u8 {
    i = i + 1usize
    let mut frac_dig: bool = false
    while i < len {
      let c: u8 = buf[off + i]
      if c < 48u8 || c > 57u8 { break }
      frac_part = frac_part * 10.0f64 + ((c - 48u8) as f64)
      frac_div = frac_div * 10.0f64
      frac_dig = true
      i = i + 1usize
    }
    if !frac_dig { return false }
    has_dig = true
  }
  if !has_dig { return false }
  let mut val: f64 = int_part + (frac_part / frac_div)

  if i < len && (buf[off + i] == 101u8 || buf[off + i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < len {
      let ec: u8 = buf[off + i]
      if ec == 45u8 || ec == 43u8 {
        eneg = ec == 45u8
        i = i + 1usize
      }
    }
    if i >= len || buf[off + i] < 48u8 || buf[off + i] > 57u8 { return false }
    let mut exp_v: i32 = 0i32
    while i < len {
      let c: u8 = buf[off + i]
      if c < 48u8 || c > 57u8 { break }
      if exp_v < 1000i32 { exp_v = exp_v * 10i32 + ((c - 48u8) as i32) }
      i = i + 1usize
    }
    if exp_v > 0i32 {
      let mut p10: f64 = 1.0f64
      let mut base: f64 = 10.0f64
      let mut e: i32 = exp_v
      while e > 0i32 {
        if (e & 1i32) != 0i32 { p10 = p10 * base }
        base = base * base
        e = e >> 1i32
      }
      if eneg { val = val / p10 } else { val = val * p10 }
    }
  }
  if i != len { return false }
  if val == 0.0f64 {
    out_bits[0usize] = if neg { 0x8000000000000000u64 } else { 0u64 }
    return true
  }
  if neg { val = -val }
  out_bits[0usize] = bitcast_f64_u64(val)
  return true
}

fn json_read_num_token(src: &[u8], pos: &mut [usize], end: usize, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pos.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize && end <= src.len()
{
  let lim: usize = end
  let p: usize = pos[0usize]
  if p >= lim { return false }
  let mut cur: usize = p
  if src[cur] == 45u8 { cur = cur + 1usize }
  if cur >= lim || src[cur] < 48u8 || src[cur] > 57u8 { return false }
  while cur < lim {
    let c: u8 = src[cur]
    if (c >= 48u8 && c <= 57u8) || c == 46u8 || c == 101u8 || c == 69u8 || c == 43u8 || c == 45u8 {
      cur = cur + 1usize
    } else {
      break
    }
  }
  out_off[0usize] = p
  out_len[0usize] = cur - p
  pos[0usize] = cur
  return true
}

fn lookup_field_by_json_name(s_u8: &[u8], s_u32: &[u32], midx: usize, name: &[u8], off: usize, len: usize) -> u32 {
  let fs: usize = s_u32[SM_FSTART + midx] as usize
  let fc: usize = s_u32[SM_FCOUNT + midx] as usize
  for i in 0usize..fc {
    let fi: usize = fs + i
    let jno: usize = SU8_STR + (s_u32[SF_JNAME_OFF + fi] as usize)
    let jnl: usize = s_u32[SF_JNAME_LEN + fi] as usize
    if jno <= s_u8.len() && jnl <= s_u8.len() - jno && off <= name.len() && len <= name.len() - off {
      if bytes_eq(s_u8, jno, jnl, name, off, len) { return fi as u32 }
    }
    let fno: usize = SU8_STR + (s_u32[SF_NAME_OFF + fi] as usize)
    let fnl: usize = s_u32[SF_NAME_LEN + fi] as usize
    if fno <= s_u8.len() && fnl <= s_u8.len() - fno && off <= name.len() && len <= name.len() - off {
      if bytes_eq(s_u8, fno, fnl, name, off, len) { return fi as u32 }
    }
  }
  return NO_U32
}

fn parse_json_scalar(
  s_u8: &[u8],
  s_u32: &[u32],
  fidx: usize,
  ft: u8,
  src: &[u8],
  pos: &mut [usize],
  end: usize,
  da_st: &mut [usize],
  d_str: &mut [u8],
  out_val: &mut [u64],
  out_len: &mut [u32]
) -> i32 {
  if pos.len() < 1usize || out_val.len() < 1usize || out_len.len() < 1usize || da_st.len() < DA_ST_TOTAL { return ERR_CAPACITY }
  if s_u32.len() < S_U32_TOTAL || fidx >= MAX_FIELDS { return ERR_CAPACITY }
  if end > src.len() { return ERR_JSON_SYNTAX }
  let lim: usize = end
  json_skip_ws(src, pos, lim)
  let p0: usize = pos[0usize]
  if p0 >= lim { return ERR_JSON_SYNTAX }
  out_val[0usize] = 0u64
  out_len[0usize] = 0u32

  if ft == FT_BOOL {
    if p0 + 4usize <= lim && bytes_eq_str(src, p0, 4usize, "true") {
      pos[0usize] = p0 + 4usize; out_val[0usize] = 1u64; return ERR_OK
    }
    if p0 + 5usize <= lim && bytes_eq_str(src, p0, 5usize, "false") {
      pos[0usize] = p0 + 5usize; out_val[0usize] = 0u64; return ERR_OK
    }
    return ERR_JSON_VALUE
  }
  if ft == FT_STRING {
    let top: usize = da_st[DA_STR_TOP]
    let mut slen: [usize; 1] = [0usize]
    if slen.len() < 1usize { return ERR_CAPACITY }
    let rc: i32 = json_parse_string(src, pos, lim, d_str, top, &mut slen)
    if rc != ERR_OK { return rc }
    let sn: usize = slen[0usize]
    da_st[DA_STR_TOP] = top + sn
    out_val[0usize] = top as u64
    out_len[0usize] = sn as u32
    return ERR_OK
  }
  if ft == FT_BYTES {
    region br {
      let mut tmp = alloc<u8>(65536usize) in br
      let mut slen: [usize; 1] = [0usize]
      if slen.len() < 1usize { return ERR_CAPACITY }
      let rc: i32 = json_parse_string(src, pos, lim, tmp, 0usize, &mut slen)
      if rc != ERR_OK { return rc }
      let top: usize = da_st[DA_STR_TOP]
      let mut blen: [usize; 1] = [0usize]
      if blen.len() < 1usize { return ERR_CAPACITY }
      let rc_b: i32 = decode_base64(tmp, 0usize, slen[0usize], d_str, top, &mut blen)
      if rc_b != ERR_OK { return rc_b }
      let bn: usize = blen[0usize]
      da_st[DA_STR_TOP] = top + bn
      out_val[0usize] = top as u64
      out_len[0usize] = bn as u32
      return ERR_OK
    }
  }
  if ft == FT_ENUM {
    let eidx: usize = s_u32[SF_SUB_IDX + fidx] as usize
    if eidx >= MAX_ENUMS { return ERR_CAPACITY }
    if src[p0] == 34u8 {
      region er {
        let mut tmp = alloc<u8>(256usize) in er
        let mut slen: [usize; 1] = [0usize]
        if slen.len() < 1usize { return ERR_CAPACITY }
        let rc: i32 = json_parse_string(src, pos, lim, tmp, 0usize, &mut slen)
        if rc != ERR_OK { return rc }
        let sn: usize = slen[0usize]
        let vs: usize = s_u32[SE_VSTART + eidx] as usize
        let vc: usize = s_u32[SE_VCOUNT + eidx] as usize
        if vs + vc > MAX_EVALUES { return ERR_CAPACITY }
        for k in 0usize..vc {
          let vo: usize = SU8_STR + (s_u32[SEV_NAME_OFF + vs + k] as usize)
          let vl: usize = s_u32[SEV_NAME_LEN + vs + k] as usize
          if vo <= s_u8.len() && vl <= s_u8.len() - vo && sn <= tmp.len() && bytes_eq(s_u8, vo, vl, tmp, 0usize, sn) {
            out_val[0usize] = s_u32[SEV_NUM + vs + k] as u64
            return ERR_OK
          }
        }
        return ERR_JSON_VALUE
      }
    }
    let mut no: [usize; 1] = [0usize]
    let mut nl: [usize; 1] = [0usize]
    if no.len() < 1usize || nl.len() < 1usize { return ERR_CAPACITY }
    if !json_read_num_token(src, pos, lim, &mut no, &mut nl) { return ERR_JSON_VALUE }
    let mut iv: [i64; 1] = [0i64]
    if iv.len() < 1usize { return ERR_CAPACITY }
    if !parse_i64_exact(src, no[0usize], nl[0usize], &mut iv) { return ERR_JSON_VALUE }
    let iv_v: i64 = iv[0usize]
    if iv_v < -2147483648i64 || iv_v > 2147483647i64 { return ERR_JSON_VALUE }
    out_val[0usize] = ((iv_v as i32) as u32) as u64
    return ERR_OK
  }

  // Numeric types (accepts JSON number or quoted string per Proto3 JSON spec)
  region nr {
    let mut nbuf = alloc<u8>(128usize) in nr
    let mut nlen: usize = 0usize
    if src[p0] == 34u8 {
      let mut sl: [usize; 1] = [0usize]
      if sl.len() < 1usize { return ERR_CAPACITY }
      let rc: i32 = json_parse_string(src, pos, lim, nbuf, 0usize, &mut sl)
      if rc != ERR_OK { return rc }
      nlen = sl[0usize]
    } else {
      let mut no: [usize; 1] = [0usize]
      let mut nl: [usize; 1] = [0usize]
      if no.len() < 1usize || nl.len() < 1usize { return ERR_CAPACITY }
      if !json_read_num_token(src, pos, lim, &mut no, &mut nl) { return ERR_JSON_VALUE }
      let no_v: usize = no[0usize]
      let nl_v: usize = nl[0usize]
      if nl_v > 128usize || no_v > src.len() || nl_v > src.len() - no_v { return ERR_JSON_VALUE }
      for i in 0usize..nl_v { nbuf[i] = src[no_v + i] }
      nlen = nl_v
    }

    if ft == FT_DOUBLE {
      let mut db: [u64; 1] = [0u64]
      if db.len() < 1usize { return ERR_CAPACITY }
      if !parse_f64_decimal(nbuf, 0usize, nlen, &mut db) { return ERR_JSON_VALUE }
      out_val[0usize] = db[0usize]
      return ERR_OK
    }
    if ft == FT_FLOAT {
      let mut db: [u64; 1] = [0u64]
      if db.len() < 1usize { return ERR_CAPACITY }
      if !parse_f64_decimal(nbuf, 0usize, nlen, &mut db) { return ERR_JSON_VALUE }
      let db_v: u64 = db[0usize]
      if db_v == 0x8000000000000000u64 {
        out_val[0usize] = 0x80000000u64
      } else if db_v == 0x7FF8000000000000u64 {
        out_val[0usize] = 0x7FC00000u64
      } else if db_v == 0x7FF0000000000000u64 {
        out_val[0usize] = 0x7F800000u64
      } else if db_v == 0xFFF0000000000000u64 {
        out_val[0usize] = 0xFF800000u64
      } else {
        let f32v: f32 = bitcast_u64_f64(db_v) as f32
        out_val[0usize] = bitcast_f32_u32(f32v) as u64
      }
      return ERR_OK
    }
    if ft == FT_INT64 || ft == FT_SINT64 || ft == FT_SFIXED64 {
      let mut iv: [i64; 1] = [0i64]
      if iv.len() < 1usize { return ERR_CAPACITY }
      if !parse_i64_exact(nbuf, 0usize, nlen, &mut iv) { return ERR_JSON_VALUE }
      out_val[0usize] = iv[0usize] as u64
      return ERR_OK
    }
    if ft == FT_UINT64 || ft == FT_FIXED64 {
      let mut uv: [u64; 1] = [0u64]
      if uv.len() < 1usize { return ERR_CAPACITY }
      if !parse_u64_exact(nbuf, 0usize, nlen, &mut uv) { return ERR_JSON_VALUE }
      out_val[0usize] = uv[0usize]
      return ERR_OK
    }
    if ft == FT_INT32 || ft == FT_SINT32 || ft == FT_SFIXED32 {
      let mut iv: [i64; 1] = [0i64]
      if iv.len() < 1usize { return ERR_CAPACITY }
      if !parse_i64_exact(nbuf, 0usize, nlen, &mut iv) { return ERR_JSON_VALUE }
      let iv_v: i64 = iv[0usize]
      if iv_v < -2147483648i64 || iv_v > 2147483647i64 { return ERR_JSON_VALUE }
      out_val[0usize] = ((iv_v as i32) as u32) as u64
      return ERR_OK
    }
    if ft == FT_UINT32 || ft == FT_FIXED32 {
      let mut uv: [u64; 1] = [0u64]
      if uv.len() < 1usize { return ERR_CAPACITY }
      if !parse_u64_exact(nbuf, 0usize, nlen, &mut uv) { return ERR_JSON_VALUE }
      let uv_v: u64 = uv[0usize]
      if uv_v > 4294967295u64 { return ERR_JSON_VALUE }
      out_val[0usize] = uv_v
      return ERR_OK
    }
  }
  return ERR_JSON_VALUE
}

fn decode_json_into(
  s_u8: &[u8],
  s_u32: &[u32],
  src: &[u8],
  pos: &mut [usize],
  end: usize,
  mid: usize,
  depth: usize,
  da_st: &mut [usize],
  m_type: &mut [u32],
  m_fe: &mut [u32],
  m_le: &mut [u32],
  m_fu: &mut [u32],
  m_lu: &mut [u32],
  m_seen: &mut [u64],
  m_slots: &mut [u32],
  e_fidx: &mut [u32],
  e_val: &mut [u64],
  e_len: &mut [u32],
  e_next: &mut [u32],
  e_fnext: &mut [u32],
  d_str: &mut [u8]
) -> i32 {
  if depth > MAX_DEPTH { return ERR_MAX_DEPTH }
  if pos.len() < 1usize || s_u32.len() < S_U32_TOTAL || s_u8.len() < SU8_TOTAL { return ERR_CAPACITY }
  if mid >= m_type.len() || mid >= m_fe.len() { return ERR_CAPACITY }
  if end > src.len() { return ERR_JSON_SYNTAX }
  let lim: usize = end
  json_skip_ws(src, pos, lim)
  let p0: usize = pos[0usize]
  if p0 >= lim || src[p0] != 123u8 { return ERR_JSON_SYNTAX }
  pos[0usize] = p0 + 1usize
  json_skip_ws(src, pos, lim)
  let p1: usize = pos[0usize]
  if p1 < lim && src[p1] == 125u8 {
    pos[0usize] = p1 + 1usize
    return ERR_OK
  }

  let schema_midx: usize = m_type[mid] as usize
  region jr {
    let mut kbuf = alloc<u8>(512usize) in jr
    let mut klen: [usize; 1] = [0usize]
    let mut v_out: [u64; 1] = [0u64]
    let mut l_out: [u32; 1] = [0u32]
    if klen.len() < 1usize || v_out.len() < 1usize || l_out.len() < 1usize { return ERR_CAPACITY }

    while true {
      json_skip_ws(src, pos, lim)
      let rc_k: i32 = json_parse_string(src, pos, lim, kbuf, 0usize, &mut klen)
      if rc_k != ERR_OK { return rc_k }
      json_skip_ws(src, pos, lim)
      let pk: usize = pos[0usize]
      if pk >= lim || src[pk] != 58u8 { return ERR_JSON_SYNTAX }
      pos[0usize] = pk + 1usize
      json_skip_ws(src, pos, lim)

      let fidx_u: u32 = lookup_field_by_json_name(s_u8, s_u32, schema_midx, kbuf, 0usize, klen[0usize])
      if fidx_u == NO_U32 { return ERR_JSON_VALUE }
      let fidx: usize = fidx_u as usize
      if fidx >= MAX_FIELDS { return ERR_CAPACITY }
      let ft: u8 = s_u8[SU8_FTYPE + fidx]
      let is_rep: bool = s_u8[SU8_FREP + fidx] != 0u8
      let is_map: bool = s_u8[SU8_FMAP + fidx] != 0u8

      // Proto3 JSON: null means default (skip)
      let pv: usize = pos[0usize]
      if pv + 4usize <= lim && bytes_eq_str(src, pv, 4usize, "null") {
        pos[0usize] = pv + 4usize
      } else if is_map {
        if pv >= lim || src[pv] != 123u8 { return ERR_JSON_SYNTAX }
        pos[0usize] = pv + 1usize
        json_skip_ws(src, pos, lim)
        let entry_schema: u32 = s_u32[SF_SUB_IDX + fidx]
        if (entry_schema as usize) >= MAX_MSGS { return ERR_CAPACITY }
        let key_fidx: usize = s_u32[SM_FSTART + (entry_schema as usize)] as usize
        let val_fidx: usize = key_fidx + 1usize
        if val_fidx >= MAX_FIELDS { return ERR_CAPACITY }
        let kft: u8 = s_u8[SU8_FTYPE + key_fidx]
        let vft: u8 = s_u8[SU8_FTYPE + val_fidx]
        let pm0: usize = pos[0usize]
        if pm0 < lim && src[pm0] == 125u8 {
          pos[0usize] = pm0 + 1usize
        } else {
          while true {
            json_skip_ws(src, pos, lim)
            let mut mk_len: [usize; 1] = [0usize]
            if mk_len.len() < 1usize { return ERR_CAPACITY }
            let rc_mk: i32 = json_parse_string(src, pos, lim, kbuf, 0usize, &mut mk_len)
            if rc_mk != ERR_OK { return rc_mk }
            let mk_n: usize = mk_len[0usize]
            json_skip_ws(src, pos, lim)
            let pm1: usize = pos[0usize]
            if pm1 >= lim || src[pm1] != 58u8 { return ERR_JSON_SYNTAX }
            pos[0usize] = pm1 + 1usize
            json_skip_ws(src, pos, lim)

            let mut emid: [u32; 1] = [0u32]
            if emid.len() < 1usize { return ERR_CAPACITY }
            let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, entry_schema, &mut emid)
            if rc_am != ERR_OK { return rc_am }
            let emid_v: u32 = emid[0usize]
            // Store map key
            let mut kval: u64 = 0u64
            let mut kblen: u32 = 0u32
            if kft == FT_STRING {
              let mut soff: [u64; 1] = [0u64]
              if soff.len() < 1usize { return ERR_CAPACITY }
              let rc_s: i32 = da_alloc_str(da_st, d_str, kbuf, 0usize, mk_n, &mut soff)
              if rc_s != ERR_OK { return rc_s }
              kval = soff[0usize]; kblen = mk_n as u32
            } else if kft == FT_BOOL {
              if bytes_eq_str(kbuf, 0usize, mk_n, "true") { kval = 1u64 }
              else if bytes_eq_str(kbuf, 0usize, mk_n, "false") { kval = 0u64 }
              else { return ERR_JSON_VALUE }
            } else if kft == FT_INT64 || kft == FT_SINT64 || kft == FT_SFIXED64 || kft == FT_INT32 || kft == FT_SINT32 || kft == FT_SFIXED32 {
              let mut iv: [i64; 1] = [0i64]
              if iv.len() < 1usize { return ERR_CAPACITY }
              if !parse_i64_exact(kbuf, 0usize, mk_n, &mut iv) { return ERR_JSON_VALUE }
              let iv_v: i64 = iv[0usize]
              kval = if kft == FT_INT32 || kft == FT_SINT32 || kft == FT_SFIXED32 { ((iv_v as i32) as u32) as u64 } else { iv_v as u64 }
            } else {
              let mut uv: [u64; 1] = [0u64]
              if uv.len() < 1usize { return ERR_CAPACITY }
              if !parse_u64_exact(kbuf, 0usize, mk_n, &mut uv) { return ERR_JSON_VALUE }
              kval = uv[0usize]
            }
            let rc_ak: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, emid_v as usize, key_fidx as u32, kval, kblen)
            if rc_ak != ERR_OK { return rc_ak }

            // Parse map value
            if vft == FT_MESSAGE {
              let mut vmid: [u32; 1] = [0u32]
              if vmid.len() < 1usize { return ERR_CAPACITY }
              let rc_vm: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, s_u32[SF_SUB_IDX + val_fidx], &mut vmid)
              if rc_vm != ERR_OK { return rc_vm }
              let vmid_v: u32 = vmid[0usize]
              let rc_dj: i32 = decode_json_into(
                s_u8, s_u32, src, pos, lim, vmid_v as usize, depth + 1usize,
                da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, d_str
              )
              if rc_dj != ERR_OK { return rc_dj }
              let rc_av: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, emid_v as usize, val_fidx as u32, vmid_v as u64, 0u32)
              if rc_av != ERR_OK { return rc_av }
            } else {
              let rc_sv: i32 = parse_json_scalar(s_u8, s_u32, val_fidx, vft, src, pos, lim, da_st, d_str, &mut v_out, &mut l_out)
              if rc_sv != ERR_OK { return rc_sv }
              let rc_av: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, emid_v as usize, val_fidx as u32, v_out[0usize], l_out[0usize])
              if rc_av != ERR_OK { return rc_av }
            }

            // Last-key-wins deduplication
            let mut cur: u32 = m_fe[mid]
            let mut rep_flag: bool = false
            while cur != NO_U32 {
              let cu: usize = cur as usize
              if cu >= e_fidx.len() || cu >= e_val.len() || cu >= e_next.len() { return ERR_CAPACITY }
              if e_fidx[cu] == fidx_u {
                if map_keys_equal(kft, m_fe, e_fidx, e_val, e_len, e_next, d_str, key_fidx as u32, e_val[cu] as usize, emid_v as usize) {
                  e_val[cu] = emid_v as u64
                  rep_flag = true
                  break
                }
              }
              cur = e_next[cu]
            }
            if !rep_flag {
              let rc_ae: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, emid_v as u64, 0u32)
              if rc_ae != ERR_OK { return rc_ae }
            }

            json_skip_ws(src, pos, lim)
            let pm2: usize = pos[0usize]
            if pm2 >= lim { return ERR_JSON_SYNTAX }
            let mc2: u8 = src[pm2]
            if mc2 == 44u8 { pos[0usize] = pm2 + 1usize }
            else if mc2 == 125u8 { pos[0usize] = pm2 + 1usize; break }
            else { return ERR_JSON_SYNTAX }
          }
        }
      } else if is_rep {
        if pv >= lim || src[pv] != 91u8 { return ERR_JSON_SYNTAX }
        pos[0usize] = pv + 1usize
        json_skip_ws(src, pos, lim)
        let pr0: usize = pos[0usize]
        if pr0 < lim && src[pr0] == 93u8 {
          pos[0usize] = pr0 + 1usize
        } else {
          while true {
            json_skip_ws(src, pos, lim)
            if ft == FT_MESSAGE {
              let mut smid: [u32; 1] = [0u32]
              if smid.len() < 1usize { return ERR_CAPACITY }
              let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, s_u32[SF_SUB_IDX + fidx], &mut smid)
              if rc_am != ERR_OK { return rc_am }
              let smid_v: u32 = smid[0usize]
              let rc_dj: i32 = decode_json_into(
                s_u8, s_u32, src, pos, lim, smid_v as usize, depth + 1usize,
                da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, d_str
              )
              if rc_dj != ERR_OK { return rc_dj }
              let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, smid_v as u64, 0u32)
              if rc_a != ERR_OK { return rc_a }
            } else {
              let rc_sv: i32 = parse_json_scalar(s_u8, s_u32, fidx, ft, src, pos, lim, da_st, d_str, &mut v_out, &mut l_out)
              if rc_sv != ERR_OK { return rc_sv }
              let rc_a: i32 = da_append_ent(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, v_out[0usize], l_out[0usize])
              if rc_a != ERR_OK { return rc_a }
            }
            json_skip_ws(src, pos, lim)
            let pr1: usize = pos[0usize]
            if pr1 >= lim { return ERR_JSON_SYNTAX }
            let rc1: u8 = src[pr1]
            if rc1 == 44u8 { pos[0usize] = pr1 + 1usize }
            else if rc1 == 93u8 { pos[0usize] = pr1 + 1usize; break }
            else { return ERR_JSON_SYNTAX }
          }
        }
      } else if ft == FT_MESSAGE {
        let oid: u32 = s_u32[SF_ONEOF_ID + fidx]
        if oid != 0u32 { da_clear_oneof(s_u32, m_type, m_fe, m_le, m_seen, e_fidx, e_next, mid, oid) }
        let mut smid: [u32; 1] = [0u32]
        if smid.len() < 1usize { return ERR_CAPACITY }
        let rc_am: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, s_u32[SF_SUB_IDX + fidx], &mut smid)
        if rc_am != ERR_OK { return rc_am }
        let smid_v: u32 = smid[0usize]
        let rc_dj: i32 = decode_json_into(
          s_u8, s_u32, src, pos, lim, smid_v as usize, depth + 1usize,
          da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, d_str
        )
        if rc_dj != ERR_OK { return rc_dj }
        let rc_s: i32 = da_set_singular(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, smid_v as u64, 0u32)
        if rc_s != ERR_OK { return rc_s }
      } else {
        let rc_sv: i32 = parse_json_scalar(s_u8, s_u32, fidx, ft, src, pos, lim, da_st, d_str, &mut v_out, &mut l_out)
        if rc_sv != ERR_OK { return rc_sv }
        let rc_s: i32 = da_set_singular(s_u32, da_st, m_type, m_fe, m_le, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, mid, fidx_u, v_out[0usize], l_out[0usize])
        if rc_s != ERR_OK { return rc_s }
      }

      json_skip_ws(src, pos, lim)
      let pe: usize = pos[0usize]
      if pe >= lim { return ERR_JSON_SYNTAX }
      let ec: u8 = src[pe]
      if ec == 44u8 { pos[0usize] = pe + 1usize }
      else if ec == 125u8 { pos[0usize] = pe + 1usize; break }
      else { return ERR_JSON_SYNTAX }
    }
  }
  return ERR_OK
}

// ============================================================================
// 8. Realistic RPC Corpus Generator (1M Messages, All Proto3 Features)
// ============================================================================

fn rpc_schema_str() -> str {
  return "syntax = \"proto3\";\npackage phase.rpc.v1;\n\nenum RpcStatus {\n  STATUS_UNSPECIFIED = 0;\n  STATUS_OK = 1;\n  STATUS_RETRY = 2;\n  STATUS_ERR = 3;\n}\n\nmessage TraceSpan {\n  fixed64 trace_id = 1;\n  fixed64 span_id = 2;\n  sint64 offset_us = 3;\n  float sample_rate = 4;\n  string service = 5;\n}\n\nmessage MetricPoint {\n  string name = 1;\n  double value = 2;\n  repeated sint32 buckets = 3;\n  bool is_delta = 4;\n}\n\nmessage RpcEnvelope {\n  uint64 request_id = 1;\n  int64 timestamp_ns = 2;\n  sint32 priority = 3;\n  sint64 delta_seq = 4;\n  fixed32 client_crc = 5;\n  sfixed32 shard_offset = 6;\n  sfixed64 ledger_balance = 7;\n  float cpu_load = 8;\n  double latency_ms = 9;\n  bool compressed = 10;\n  RpcStatus status = 11;\n  string method = 12;\n  bytes payload = 13;\n  TraceSpan trace = 14;\n  repeated MetricPoint metrics = 15;\n  repeated int32 tags = 16;\n  repeated fixed64 hashes = 17;\n  map<string, string> headers = 18;\n  oneof auth {\n    string bearer_token = 19;\n    uint64 api_key_id = 20;\n    bytes mtls_cert = 21;\n  }\n}\n"
}

fn rng_next(st: &mut [u64]) -> u64 {
  let x: u64 = splitmix64(st[0usize])
  st[0usize] = wrapping_add(st[0usize], 0x9e3779b97f4a7c15u64)
  return x
}

fn w_tag(dst: &mut [u8], pos: &mut [usize], fnum: u64, wt: u32) {
  let _r: i32 = encode_varint(dst, pos, (fnum << 3u64) | (wt as u64))
}

fn w_varint_f(dst: &mut [u8], pos: &mut [usize], fnum: u64, v: u64) {
  w_tag(dst, pos, fnum, WT_VARINT)
  let _r: i32 = encode_varint(dst, pos, v)
}

fn w_i32_f(dst: &mut [u8], pos: &mut [usize], fnum: u64, v: u32) {
  if pos.len() < 1usize { return }
  w_tag(dst, pos, fnum, WT_I32)
  let p: usize = pos[0usize]
  write_u32_le(dst, p, v)
  pos[0usize] = p + 4usize
}

fn w_i64_f(dst: &mut [u8], pos: &mut [usize], fnum: u64, v: u64) {
  if pos.len() < 1usize { return }
  w_tag(dst, pos, fnum, WT_I64)
  let p: usize = pos[0usize]
  write_u64_le(dst, p, v)
  pos[0usize] = p + 8usize
}

fn w_str_field(dst: &mut [u8], pos: &mut [usize], fnum: u64, s: str) {
  if pos.len() < 1usize { return }
  w_tag(dst, pos, fnum, WT_LEN)
  let n: usize = s.len()
  let _r: i32 = encode_varint(dst, pos, n as u64)
  let p: usize = pos[0usize]
  if p > dst.len() || n > dst.len() - p { return }
  for i in 0usize..n { dst[p + i] = str_byte(s, i) }
  pos[0usize] = p + n
}

fn gen_one_rpc_msg(rng: &mut [u64], idx: usize, dst: &mut [u8]) -> usize {
  let mut p: [usize; 1] = [0usize]
  let r0: u64 = rng_next(rng)
  let r1: u64 = rng_next(rng)
  let r2: u64 = rng_next(rng)

  // 1: request_id (uint64)
  w_varint_f(dst, &mut p, 1u64, (idx as u64) + 1u64 + (r0 & 0xFFFFu64))

  // 2: timestamp_ns (int64) - includes INT64_MIN/MAX on edge indices
  let ts: u64 = if idx == 0usize { 9223372036854775807u64 }
    else if idx == 1usize { 0x8000000000000000u64 }
    else { 1735132800000000000u64 + (r0 & 0xFFFFFFFu64) }
  w_varint_f(dst, &mut p, 2u64, ts)

  // 3: priority (sint32)
  let prio: i32 = ((r0 % 200u64) as i32) - 100i32
  if prio != 0i32 { w_varint_f(dst, &mut p, 3u64, zigzag32_enc(prio) as u64) }

  // 4: delta_seq (sint64)
  let dseq: i64 = ((r1 & 0xFFFFFu64) as i64) - 524288i64
  if dseq != 0i64 { w_varint_f(dst, &mut p, 4u64, zigzag64_enc(dseq)) }

  // 5: client_crc (fixed32)
  let crc: u32 = (r1 & 0xFFFFFFFFu64) as u32
  if crc != 0u32 { w_i32_f(dst, &mut p, 5u64, crc) }

  // 6: shard_offset (sfixed32)
  let sh: i32 = ((r1 >> 32u64) & 0xFFFFu64) as i32 - 32768i32
  if sh != 0i32 { w_i32_f(dst, &mut p, 6u64, sh as u32) }

  // 7: ledger_balance (sfixed64)
  let lb: i64 = (r2 as i64) - 1000000i64
  if lb != 0i64 { w_i64_f(dst, &mut p, 7u64, lb as u64) }

  // 8: cpu_load (float) - includes -0.0 on idx == 2
  let fbits: u32 = if idx == 2usize { 0x80000000u32 }
    else { bitcast_f32_u32((((r0 & 1023u64) as f32) + 1.0f32) * 0.125f32) }
  w_i32_f(dst, &mut p, 8u64, fbits)

  // 9: latency_ms (double) - includes -0.0 on idx == 3
  let dbits: u64 = if idx == 3usize { 0x8000000000000000u64 }
    else { bitcast_f64_u64((((r2 & 4095u64) as f64) + 1.0f64) * 0.25f64) }
  w_i64_f(dst, &mut p, 9u64, dbits)

  // 10: compressed (bool)
  if (r0 & 1u64) != 0u64 { w_varint_f(dst, &mut p, 10u64, 1u64) }

  // 11: status (enum 1..3)
  w_varint_f(dst, &mut p, 11u64, 1u64 + (r0 % 3u64))

  // 12: method (string)
  let m_sel: u64 = r0 % 4u64
  if m_sel == 0u64 { w_str_field(dst, &mut p, 12u64, "/rpc.v1.Ledger/Commit") }
  else if m_sel == 1u64 { w_str_field(dst, &mut p, 12u64, "/rpc.v1.Search/Query") }
  else if m_sel == 2u64 { w_str_field(dst, &mut p, 12u64, "/rpc.v1.Auth/Verify") }
  else { w_str_field(dst, &mut p, 12u64, "/rpc.v1.Stream/Push") }

  // 13: payload (bytes, 12 bytes)
  w_tag(dst, &mut p, 13u64, WT_LEN)
  let _e13: i32 = encode_varint(dst, &mut p, 12u64)
  for k in 0usize..12usize {
    dst[p[0usize] + k] = (((r2 >> ((k % 8usize) * 8usize)) + (k as u64) * 31u64) & 255u64) as u8
  }
  p[0usize] = p[0usize] + 12usize

  // 14: trace (nested TraceSpan)
  w_tag(dst, &mut p, 14u64, WT_LEN)
  let tr_lp: usize = p[0usize]
  p[0usize] = tr_lp + 1usize
  w_i64_f(dst, &mut p, 1u64, r0 | 1u64)
  w_i64_f(dst, &mut p, 2u64, r1 | 1u64)
  w_varint_f(dst, &mut p, 3u64, zigzag64_enc(-42i64))
  w_i32_f(dst, &mut p, 4u64, bitcast_f32_u32(0.5f32))
  w_str_field(dst, &mut p, 5u64, "edge-gw")
  let _pt: i32 = patch_len_prefix(dst, &mut p, tr_lp)

  // 15: metrics (repeated nested MetricPoint, 1 or 2 items)
  let n_met: usize = 1usize + ((r1 & 1u64) as usize)
  for mi in 0usize..n_met {
    w_tag(dst, &mut p, 15u64, WT_LEN)
    let mp_lp: usize = p[0usize]
    p[0usize] = mp_lp + 1usize
    w_str_field(dst, &mut p, 1u64, if mi == 0usize { "qps" } else { "p99_ms" })
    w_i64_f(dst, &mut p, 2u64, bitcast_f64_u64(((mi + 1usize) as f64) * 12.5f64))
    // packed sint32 buckets = [-5, 0, 7]
    w_tag(dst, &mut p, 3u64, WT_LEN)
    let bk_lp: usize = p[0usize]; p[0usize] = bk_lp + 1usize
    let _eb1: i32 = encode_varint(dst, &mut p, zigzag32_enc(-5i32) as u64)
    let _eb2: i32 = encode_varint(dst, &mut p, zigzag32_enc(0i32) as u64)
    let _eb3: i32 = encode_varint(dst, &mut p, zigzag32_enc(7i32) as u64)
    let _pbk: i32 = patch_len_prefix(dst, &mut p, bk_lp)
    if mi == 1usize { w_varint_f(dst, &mut p, 4u64, 1u64) }
    let _pm: i32 = patch_len_prefix(dst, &mut p, mp_lp)
  }

  // 16: tags (repeated int32 - mix packed & unpacked on every 8th message!)
  if (idx & 7usize) == 0usize {
    w_varint_f(dst, &mut p, 16u64, 10u64)
    w_tag(dst, &mut p, 16u64, WT_LEN)
    let tl: usize = p[0usize]; p[0usize] = tl + 1usize
    let _u2: i32 = encode_varint(dst, &mut p, ((-3i32) as i64) as u64)
    let _u3: i32 = encode_varint(dst, &mut p, 42u64)
    let _ptl: i32 = patch_len_prefix(dst, &mut p, tl)
  } else {
    w_tag(dst, &mut p, 16u64, WT_LEN)
    let tl: usize = p[0usize]; p[0usize] = tl + 1usize
    let _t1: i32 = encode_varint(dst, &mut p, r0 & 127u64)
    let _t2: i32 = encode_varint(dst, &mut p, (r0 >> 8u64) & 127u64)
    let _t3: i32 = encode_varint(dst, &mut p, (r0 >> 16u64) & 127u64)
    let _ptl: i32 = patch_len_prefix(dst, &mut p, tl)
  }

  // 17: hashes (packed fixed64, 2 items)
  w_tag(dst, &mut p, 17u64, WT_LEN)
  let _eh: i32 = encode_varint(dst, &mut p, 16u64)
  write_u64_le(dst, p[0usize], r0); p[0usize] = p[0usize] + 8usize
  write_u64_le(dst, p[0usize], r2); p[0usize] = p[0usize] + 8usize

  // 18: headers (map<string, string>, 2 entries)
  w_tag(dst, &mut p, 18u64, WT_LEN)
  let h1_lp: usize = p[0usize]; p[0usize] = h1_lp + 1usize
  w_str_field(dst, &mut p, 1u64, "region")
  w_str_field(dst, &mut p, 2u64, if (r0 & 2u64) == 0u64 { "us-west" } else { "eu-central" })
  let _ph1: i32 = patch_len_prefix(dst, &mut p, h1_lp)

  w_tag(dst, &mut p, 18u64, WT_LEN)
  let h2_lp: usize = p[0usize]; p[0usize] = h2_lp + 1usize
  w_str_field(dst, &mut p, 1u64, "env")
  w_str_field(dst, &mut p, 2u64, "prod")
  let _ph2: i32 = patch_len_prefix(dst, &mut p, h2_lp)

  // 19..21: oneof auth
  let auth_sel: u64 = r2 % 3u64
  if auth_sel == 0u64 {
    w_str_field(dst, &mut p, 19u64, "tok_phase_v1")
  } else if auth_sel == 1u64 {
    w_varint_f(dst, &mut p, 20u64, 100000u64 + (r2 & 0xFFFFu64))
  } else {
    w_tag(dst, &mut p, 21u64, WT_LEN)
    let _ec: i32 = encode_varint(dst, &mut p, 4u64)
    write_u32_le(dst, p[0usize], 0xCAFEBABEu32); p[0usize] = p[0usize] + 4usize
  }

  // Unknown fields on every 5th message (proves unknown-field preservation on roundtrip!)
  if (idx % 5usize) == 0usize {
    w_tag(dst, &mut p, 99u64, WT_VARINT)
    let _eu1: i32 = encode_varint(dst, &mut p, 777u64 + (idx as u64))
    w_str_field(dst, &mut p, 100u64, "ext-v2")
    w_tag(dst, &mut p, 101u64, WT_I32)
    write_u32_le(dst, p[0usize], 0x12345678u32); p[0usize] = p[0usize] + 4usize
  }

  return p[0usize]
}

fn gen_corpus_files(dir_buf: &[u8], dir_len: usize, count: usize, seed: u64, color_on: i32) -> i32 {
  region gr {
    // Write rpc_envelope.proto
    let schema_s: str = rpc_schema_str()
    let mut spath = alloc<u8>(1024usize) in gr
    let mut sp: usize = 0usize
    for i in 0usize..dir_len { spath[sp] = dir_buf[i]; sp = sp + 1usize }
    let sf: str = "/rpc_envelope.proto"
    for i in 0usize..sf.len() { spath[sp] = str_byte(sf, i); sp = sp + 1usize }
    let mut sbytes = alloc<u8>(schema_s.len()) in gr
    for i in 0usize..schema_s.len() { sbytes[i] = str_byte(schema_s, i) }
    let w1: i64 = write_bytes(bytes_to_str(spath, sp), &sbytes[0usize..schema_s.len()])
    if w1 < 0i64 { stderr_str("error: failed to write rpc_envelope.proto\n"); return 2i32 }

    // Estimate buffer size (~320 bytes max per message)
    let cap: usize = count * 340usize + 4096usize
    let mut cbuf = alloc<u8>(cap) in gr
    let mut msg_tmp = alloc<u8>(1024usize) in gr
    let mut rng: [u64; 1] = [seed]
    let mut pos: usize = 0usize
    for idx in 0usize..count {
      let mlen: usize = gen_one_rpc_msg(&mut rng, idx, msg_tmp)
      if pos + 4usize + mlen > cap { stderr_str("error: gen buffer overflow\n"); return 2i32 }
      write_u32_le(cbuf, pos, mlen as u32)
      pos = pos + 4usize
      for k in 0usize..mlen { cbuf[pos + k] = msg_tmp[k] }
      pos = pos + mlen
    }

    let mut cpath = alloc<u8>(1024usize) in gr
    let mut cp: usize = 0usize
    for i in 0usize..dir_len { cpath[cp] = dir_buf[i]; cp = cp + 1usize }
    let cf: str = "/corpus.pbstream"
    for i in 0usize..cf.len() { cpath[cp] = str_byte(cf, i); cp = cp + 1usize }
    let w2: i64 = write_bytes(bytes_to_str(cpath, cp), &cbuf[0usize..pos])
    if w2 < 0i64 { stderr_str("error: failed to write corpus.pbstream\n"); return 2i32 }

    let mut obuf = alloc<u8>(1024usize) in gr
    let mut opos: [usize; 1] = [0usize]
    c_purple(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, "generated ")
    out_u64(obuf, &mut opos, count as u64)
    out_str(obuf, &mut opos, " RPC messages (")
    out_u64(obuf, &mut opos, pos as u64)
    out_str(obuf, &mut opos, " bytes, seed=")
    out_u64(obuf, &mut opos, seed)
    out_str(obuf, &mut opos, ")\n")
    out_ansi_reset(obuf, &mut opos, color_on)
    out_flush(obuf, &mut opos)
    return 0i32
  }
}

// ============================================================================
// 9. Multi-Core Benchmark Engine (--jobs 1 | --jobs par, decode / roundtrip / json)
// ============================================================================

fn bench_worker_range(
  s_u8: &[u8],
  s_u32: &[u32],
  root_midx: u32,
  stream: &[u8],
  offs: &[u32],
  lens: &[u32],
  m_start: usize,
  m_end: usize,
  mode: i32,
  out_digest: &mut [u64],
  out_bytes: &mut [u64],
  out_err: &mut [i32]
) {
  region wr {
    let mc: usize = 64usize
    let ec: usize = 512usize
    let uc: usize = 64usize
    let sc: usize = 16384usize
    let mut da_st = alloc<usize>(DA_ST_TOTAL) in wr
    da_st[DA_MSG_CAP] = mc; da_st[DA_ENT_CAP] = ec; da_st[DA_UNK_CAP] = uc; da_st[DA_STR_CAP] = sc
    let mut m_type = alloc<u32>(mc) in wr
    let mut m_fe = alloc<u32>(mc) in wr
    let mut m_le = alloc<u32>(mc) in wr
    let mut m_fu = alloc<u32>(mc) in wr
    let mut m_lu = alloc<u32>(mc) in wr
    let mut m_seen = alloc<u64>(mc) in wr
    let mut m_slots = alloc<u32>(mc * SLOT_STRIDE) in wr
    let mut e_fidx = alloc<u32>(ec) in wr
    let mut e_val = alloc<u64>(ec) in wr
    let mut e_len = alloc<u32>(ec) in wr
    let mut e_next = alloc<u32>(ec) in wr
    let mut e_fnext = alloc<u32>(ec) in wr
    let mut u_tag = alloc<u32>(uc) in wr
    let mut u_val = alloc<u64>(uc) in wr
    let mut u_len = alloc<u32>(uc) in wr
    let mut u_next = alloc<u32>(uc) in wr
    let mut d_str = alloc<u8>(sc) in wr
    let mut enc_buf = alloc<u8>(8192usize) in wr

    let mut acc_digest: u64 = 0u64
    let mut acc_bytes: u64 = 0u64
    let mut first_err: i32 = ERR_OK
    let mut rmid: [u32; 1] = [0u32]

    for idx in m_start..m_end {
      da_reset(da_st)
      let _ra: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
      let off: usize = offs[idx] as usize
      let mlen: usize = lens[idx] as usize
      let rc_d: i32 = decode_wire_into(
        s_u8, s_u32, stream, off, off + mlen, 0usize, 0usize,
        da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots,
        e_fidx, e_val, e_len, e_next, e_fnext,
        u_tag, u_val, u_len, u_next, d_str
      )
      if rc_d != ERR_OK {
        first_err = rc_d
        break
      }

      if mode == 0i32 {
        // decode mode: canonical decoded hash
        let h: u64 = hash_decoded_message(
          14695981039346656037u64, s_u8, s_u32, 0usize,
          m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
          u_tag, u_val, u_len, u_next, d_str
        )
        acc_digest = wrapping_add(acc_digest, splitmix64(h ^ (idx as u64)))
        acc_bytes = acc_bytes + (mlen as u64)
      } else if mode == 1i32 {
        // roundtrip mode: re-encode to wire (preserving unknown fields!) and hash wire bytes
        let mut ep: [usize; 1] = [0usize]
        let rc_e: i32 = encode_message_wire(
          s_u8, s_u32, 0usize, 0usize,
          m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
          u_tag, u_val, u_len, u_next, d_str, enc_buf, &mut ep
        )
        if rc_e != ERR_OK { first_err = rc_e; break }
        let h: u64 = fnv1a_slice(14695981039346656037u64, enc_buf, 0usize, ep[0usize])
        acc_digest = wrapping_add(acc_digest, splitmix64(h ^ (idx as u64)))
        acc_bytes = acc_bytes + (ep[0usize] as u64)
      } else {
        // json mode: encode to canonical Proto3 JSON and hash JSON bytes
        let mut jp: [usize; 1] = [0usize]
        let rc_j: i32 = encode_message_json(
          s_u8, s_u32, 0usize, 0usize,
          m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, enc_buf, &mut jp
        )
        if rc_j != ERR_OK { first_err = rc_j; break }
        let h: u64 = fnv1a_slice(14695981039346656037u64, enc_buf, 0usize, jp[0usize])
        acc_digest = wrapping_add(acc_digest, splitmix64(h ^ (idx as u64)))
        acc_bytes = acc_bytes + (jp[0usize] as u64)
      }
    }

    out_digest[0usize] = acc_digest
    out_bytes[0usize] = acc_bytes
    out_err[0usize] = first_err
  }
}

// ============================================================================
// 10. Built-in Self-Test, Demo, and Main CLI
// ============================================================================

fn run_selftest(color_on: i32) -> i32 {
  region tr {
    let mut s_u8 = alloc<u8>(SU8_TOTAL) in tr
    let mut s_u32 = alloc<u32>(S_U32_TOTAL) in tr
    let schema_s: str = rpc_schema_str()
    let mut ssrc = alloc<u8>(schema_s.len()) in tr
    for i in 0usize..schema_s.len() { ssrc[i] = str_byte(schema_s, i) }
    let rc_s: i32 = parse_proto_schema(ssrc, schema_s.len(), s_u8, s_u32)
    if rc_s != ERR_OK { stderr_str("selftest FAIL: schema parse\n"); return 1i32 }

    let mut nm_b = alloc<u8>(32usize) in tr
    let rname: str = "RpcEnvelope"
    for i in 0usize..rname.len() { nm_b[i] = str_byte(rname, i) }
    let root_midx: u32 = find_message_by_name(s_u8, s_u32, nm_b, 0usize, rname.len())
    if root_midx == NO_U32 { stderr_str("selftest FAIL: RpcEnvelope not found\n"); return 1i32 }

    let mc: usize = 256usize
    let ec: usize = 1024usize
    let uc: usize = 128usize
    let sc: usize = 32768usize
    let mut da_st = alloc<usize>(DA_ST_TOTAL) in tr
    da_st[DA_MSG_CAP] = mc; da_st[DA_ENT_CAP] = ec; da_st[DA_UNK_CAP] = uc; da_st[DA_STR_CAP] = sc
    let mut m_type = alloc<u32>(mc) in tr
    let mut m_fe = alloc<u32>(mc) in tr
    let mut m_le = alloc<u32>(mc) in tr
    let mut m_fu = alloc<u32>(mc) in tr
    let mut m_lu = alloc<u32>(mc) in tr
    let mut m_seen = alloc<u64>(mc) in tr
    let mut m_slots = alloc<u32>(mc * SLOT_STRIDE) in tr
    let mut e_fidx = alloc<u32>(ec) in tr
    let mut e_val = alloc<u64>(ec) in tr
    let mut e_len = alloc<u32>(ec) in tr
    let mut e_next = alloc<u32>(ec) in tr
    let mut e_fnext = alloc<u32>(ec) in tr
    let mut u_tag = alloc<u32>(uc) in tr
    let mut u_val = alloc<u64>(uc) in tr
    let mut u_len = alloc<u32>(uc) in tr
    let mut u_next = alloc<u32>(uc) in tr
    let mut d_str = alloc<u8>(sc) in tr

    let mut passed: u64 = 0u64

    // Test 1: ZigZag 32 & 64 roundtrip
    if zigzag32_dec(zigzag32_enc(-2147483648i32)) != -2147483648i32 { stderr_str("selftest FAIL: zigzag32 min\n"); return 1i32 }
    if zigzag32_dec(zigzag32_enc(2147483647i32)) != 2147483647i32 { stderr_str("selftest FAIL: zigzag32 max\n"); return 1i32 }
    if zigzag64_dec(zigzag64_enc(-9223372036854775807i64 - 1i64)) != (-9223372036854775807i64 - 1i64) { stderr_str("selftest FAIL: zigzag64 min\n"); return 1i32 }
    if zigzag64_dec(zigzag64_enc(9223372036854775807i64)) != 9223372036854775807i64 { stderr_str("selftest FAIL: zigzag64 max\n"); return 1i32 }
    passed = passed + 1u64

    // Test 2: Full RPC message wire roundtrip + unknown field preservation + -0.0 + INT64_MIN/MAX
    let mut rng: [u64; 1] = [42u64]
    let mut w1 = alloc<u8>(2048usize) in tr
    let mut w2 = alloc<u8>(2048usize) in tr
    let mut w3 = alloc<u8>(2048usize) in tr
    let mut jbuf = alloc<u8>(8192usize) in tr
    let mut jbuf2 = alloc<u8>(8192usize) in tr
    let mut rmid: [u32; 1] = [0u32]
    for idx in 0usize..10usize {
      let l1: usize = gen_one_rpc_msg(&mut rng, idx, w1)
      da_reset(da_st)
      let _ra1: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
      let rc1: i32 = decode_wire_into(s_u8, s_u32, w1, 0usize, l1, 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str)
      if rc1 != ERR_OK { stderr_str("selftest FAIL: rpc decode\n"); return 1i32 }
      let mut p2: [usize; 1] = [0usize]
      let rc2: i32 = encode_message_wire(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str, w2, &mut p2)
      if rc2 != ERR_OK { stderr_str("selftest FAIL: rpc re-encode\n"); return 1i32 }
      // Second decode -> re-encode must be byte-for-byte identical (canonical + unknown fields preserved!)
      da_reset(da_st)
      let _ra2: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
      let rc3: i32 = decode_wire_into(s_u8, s_u32, w2, 0usize, p2[0usize], 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str)
      if rc3 != ERR_OK { stderr_str("selftest FAIL: rpc decode2\n"); return 1i32 }
      let mut p3: [usize; 1] = [0usize]
      let rc4: i32 = encode_message_wire(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str, w3, &mut p3)
      let p2n: usize = p2[0usize]
      let p3n: usize = p3[0usize]
      if rc4 != ERR_OK || p2n != p3n || p2n > w2.len() || p3n > w3.len() {
        stderr_str("selftest FAIL: wire roundtrip mismatch\n"); return 1i32
      }
      if !bytes_eq(w2, 0usize, p2n, w3, 0usize, p3n) {
        stderr_str("selftest FAIL: wire roundtrip mismatch\n"); return 1i32
      }
      // Also test JSON roundtrip: wire -> json -> wire -> json must be byte-for-byte identical
      if (idx % 5usize) != 0usize {
        let mut jp: [usize; 1] = [0usize]
        let rcj: i32 = encode_message_json(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, jbuf, &mut jp)
        if rcj != ERR_OK { stderr_str("selftest FAIL: json encode\n"); return 1i32 }
        da_reset(da_st)
        let _ra3: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
        let mut jpos: [usize; 1] = [0usize]
        let rcdj: i32 = decode_json_into(s_u8, s_u32, jbuf, &mut jpos, jp[0usize], 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, d_str)
        if rcdj != ERR_OK { stderr_str("selftest FAIL: json decode\n"); return 1i32 }
        let mut p4: [usize; 1] = [0usize]
        let rce4: i32 = encode_message_wire(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str, w3, &mut p4)
        if rce4 != ERR_OK { stderr_str("selftest FAIL: json->wire encode\n"); return 1i32 }
        da_reset(da_st)
        let _ra4: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
        let rcd4: i32 = decode_wire_into(s_u8, s_u32, w3, 0usize, p4[0usize], 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str)
        if rcd4 != ERR_OK { stderr_str("selftest FAIL: json->wire decode\n"); return 1i32 }
        let mut jp2: [usize; 1] = [0usize]
        let rcj2: i32 = encode_message_json(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, jbuf2, &mut jp2)
        let jpn: usize = jp[0usize]
        let jp2n: usize = jp2[0usize]
        if rcj2 != ERR_OK || jpn != jp2n || jpn > jbuf.len() || jp2n > jbuf2.len() {
          stderr_str("selftest FAIL: json->wire->json roundtrip mismatch\n"); return 1i32
        }
        if !bytes_eq(jbuf, 0usize, jpn, jbuf2, 0usize, jp2n) {
          stderr_str("selftest FAIL: json->wire->json roundtrip mismatch\n"); return 1i32
        }
      }
    }
    passed = passed + 1u64

    // Test 3: Strict rejection of truncated wire
    let mut bad_trunc = alloc<u8>(4usize) in tr
    bad_trunc[0usize] = 0x62u8 // field 12 (string), WT_LEN
    bad_trunc[1usize] = 0x05u8 // len = 5
    bad_trunc[2usize] = 65u8   // only 1 byte
    da_reset(da_st)
    let _rat: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
    if decode_wire_into(s_u8, s_u32, bad_trunc, 0usize, 3usize, 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str) != ERR_TRUNCATED {
      stderr_str("selftest FAIL: truncated wire not rejected\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 4: Strict rejection of overlong varint (>10 bytes)
    let mut bad_ov = alloc<u8>(16usize) in tr
    bad_ov[0usize] = 0x08u8 // field 1 (uint64), WT_VARINT
    for k in 1usize..11usize { bad_ov[k] = 0x80u8 }
    bad_ov[11usize] = 0x01u8
    da_reset(da_st)
    let _rao: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
    if decode_wire_into(s_u8, s_u32, bad_ov, 0usize, 12usize, 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str) != ERR_OVERLONG_VARINT {
      stderr_str("selftest FAIL: overlong varint not rejected\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 5: Strict rejection of invalid UTF-8 string
    let mut bad_utf8 = alloc<u8>(6usize) in tr
    bad_utf8[0usize] = 0x62u8 // field 12 (string), WT_LEN
    bad_utf8[1usize] = 0x02u8
    bad_utf8[2usize] = 0xFFu8
    bad_utf8[3usize] = 0xFEu8
    da_reset(da_st)
    let _rau: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)
    if decode_wire_into(s_u8, s_u32, bad_utf8, 0usize, 4usize, 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str) != ERR_INVALID_UTF8 {
      stderr_str("selftest FAIL: invalid UTF-8 not rejected\n"); return 1i32
    }
    passed = passed + 1u64

    // Test 6: Strict rejection of nesting depth bomb (>64)
    let rec_s: str = "syntax = \"proto3\"; message Node { Node child = 1; }"
    let mut rsrc = alloc<u8>(rec_s.len()) in tr
    for i in 0usize..rec_s.len() { rsrc[i] = str_byte(rec_s, i) }
    let rc_rs: i32 = parse_proto_schema(rsrc, rec_s.len(), s_u8, s_u32)
    if rc_rs != ERR_OK { stderr_str("selftest FAIL: recursive schema parse\n"); return 1i32 }
    // Build 66 nested Node messages validly using varint length prefixes (inside-out)
    let mut bomb_a = alloc<u8>(512usize) in tr
    let mut bomb_b = alloc<u8>(512usize) in tr
    let mut blen: usize = 0usize
    for _k in 0usize..66usize {
      let mut bp: [usize; 1] = [0usize]
      let _bt: i32 = encode_varint(bomb_b, &mut bp, 0x0Au64)
      let _bl: i32 = encode_varint(bomb_b, &mut bp, blen as u64)
      for j in 0usize..blen { bomb_b[bp[0usize] + j] = bomb_a[j] }
      blen = bp[0usize] + blen
      for j in 0usize..blen { bomb_a[j] = bomb_b[j] }
    }
    da_reset(da_st)
    let _rab: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, 0u32, &mut rmid)
    if decode_wire_into(s_u8, s_u32, bomb_a, 0usize, blen, 0usize, 0usize, da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext, u_tag, u_val, u_len, u_next, d_str) != ERR_MAX_DEPTH {
      stderr_str("selftest FAIL: depth bomb >64 not rejected\n"); return 1i32
    }
    passed = passed + 1u64

    let mut obuf = alloc<u8>(512usize) in tr
    let mut opos: [usize; 1] = [0usize]
    c_cyan(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, "selftest PASS (")
    out_u64(obuf, &mut opos, passed)
    out_str(obuf, &mut opos, "/6 suites: zigzag, rpc+unknown+json roundtrip, truncated, overlong-varint, invalid-utf8, depth-bomb>64)\n")
    out_ansi_reset(obuf, &mut opos, color_on)
    out_flush(obuf, &mut opos)
    return 0i32
  }
}

fn run_demo(color_on: i32) -> i32 {
  region dr {
    let mut obuf = alloc<u8>(4096usize) in dr
    let mut opos: [usize; 1] = [0usize]
    c_purple(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, "phase_proto")
    out_ansi_reset(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, " -- ")
    c_blue(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, "Pure-Phase Zero-Unsafe Protobuf proto3 Wire & JSON Engine\n")
    out_ansi_reset(obuf, &mut opos, color_on)

    let mut s_u8 = alloc<u8>(SU8_TOTAL) in dr
    let mut s_u32 = alloc<u32>(S_U32_TOTAL) in dr
    let schema_s: str = rpc_schema_str()
    let mut ssrc = alloc<u8>(schema_s.len()) in dr
    for i in 0usize..schema_s.len() { ssrc[i] = str_byte(schema_s, i) }
    let _rs: i32 = parse_proto_schema(ssrc, schema_s.len(), s_u8, s_u32)

    let mut rng: [u64; 1] = [42u64]
    let mut wire = alloc<u8>(1024usize) in dr
    let wlen: usize = gen_one_rpc_msg(&mut rng, 0usize, wire)

    c_cyan(obuf, &mut opos, color_on)
    out_str(obuf, &mut opos, "Sample RPC Wire Message (")
    out_u64(obuf, &mut opos, wlen as u64)
    out_str(obuf, &mut opos, " bytes, includes INT64_MAX + mixed packed/unpacked + unknown fields):\n")
    out_ansi_reset(obuf, &mut opos, color_on)
    let _ri: i32 = inspect_wire_dump(wire, 0usize, wlen, 1usize, obuf, &mut opos, color_on)
    out_flush(obuf, &mut opos)
    return 0i32
  }
}

fn fail_err(rc: i32) -> i32 {
  stderr_str("error: ")
  stderr_str(err_name(rc))
  stderr_str("\n")
  return 1i32
}

fn write_out_buf(out_path: &[u8], out_path_len: usize, buf: &[u8], len: usize) -> i32 {
  if out_path_len > 0usize {
    let w: i64 = write_bytes(bytes_to_str(out_path, out_path_len), &buf[0usize..len])
    if w < 0i64 { stderr_str("error: failed to write output file\n"); return 2i32 }
  } else {
    let _ws: i64 = write_stdout_bytes(&buf[0usize..len])
  }
  return 0i32
}

fn print_usage() {
  stderr_str("Usage: phase_proto <command> [args] [--no-color]\n")
  stderr_str("Commands:\n")
  stderr_str("  parse-schema <schema.proto>\n")
  stderr_str("  inspect <input.pb>\n")
  stderr_str("  to-json <schema.proto> <Message> <input.pb> [--out <file>]\n")
  stderr_str("  from-json <schema.proto> <Message> <input.json> [--out <file>]\n")
  stderr_str("  roundtrip <schema.proto> <Message> <input.pb> [--out <file>]\n")
  stderr_str("  gen <out_dir> [--count N] [--seed S]\n")
  stderr_str("  bench <schema.proto> <Message> <corpus.pbstream> [--jobs 1|par] [--mode decode|roundtrip|json]\n")
  stderr_str("  selftest | demo\n")
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    if argc < 2i64 { print_usage(); return 2i32 }

    let mut cmd_buf = alloc<u8>(64usize) in r
    let cmd_len_i: i64 = cli_arg_bytes(1usize, cmd_buf)
    if cmd_len_i <= 0i64 { print_usage(); return 2i32 }
    let cmd_len: usize = cmd_len_i as usize

    let mut color_on: i32 = if has_no_color_env() { 0i32 } else { 1i32 }
    let mut jobs_par: bool = false
    let mut bench_mode: i32 = 0i32 // 0=decode, 1=roundtrip, 2=json
    let mut gen_count: usize = 1000000usize
    let mut gen_seed: u64 = 42u64

    let mut pos_args = alloc<u8>(4096usize) in r
    let mut pa_off: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
    let mut pa_len: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
    let mut pa_cnt: usize = 0usize
    let mut pa_top: usize = 0usize

    let mut out_path = alloc<u8>(1024usize) in r
    let mut out_path_len: usize = 0usize

    let mut arg_buf = alloc<u8>(1024usize) in r
    let mut ai: usize = 2usize
    while (ai as i64) < argc {
      let al_i: i64 = cli_arg_bytes(ai, arg_buf)
      if al_i < 0i64 { stderr_str("error: invalid argument\n"); return 2i32 }
      let al: usize = al_i as usize
      if al >= 2usize && arg_buf[0usize] == 45u8 && arg_buf[1usize] == 45u8 {
        if bytes_eq_str(arg_buf, 0usize, al, "--no-color") {
          color_on = 0i32
        } else if bytes_eq_str(arg_buf, 0usize, al, "--jobs") {
          ai = ai + 1usize
          if (ai as i64) >= argc { stderr_str("error: --jobs requires a value\n"); return 2i32 }
          let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
          if bytes_eq_str(arg_buf, 0usize, vl, "1") { jobs_par = false }
          else if bytes_eq_str(arg_buf, 0usize, vl, "par") || bytes_eq_str(arg_buf, 0usize, vl, "15") { jobs_par = true }
          else { stderr_str("error: --jobs must be 1, 15, or par\n"); return 2i32 }
        } else if bytes_eq_str(arg_buf, 0usize, al, "--mode") {
          ai = ai + 1usize
          if (ai as i64) >= argc { stderr_str("error: --mode requires a value\n"); return 2i32 }
          let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
          if bytes_eq_str(arg_buf, 0usize, vl, "decode") { bench_mode = 0i32 }
          else if bytes_eq_str(arg_buf, 0usize, vl, "roundtrip") { bench_mode = 1i32 }
          else if bytes_eq_str(arg_buf, 0usize, vl, "json") { bench_mode = 2i32 }
          else { stderr_str("error: --mode must be decode, roundtrip, or json\n"); return 2i32 }
        } else if bytes_eq_str(arg_buf, 0usize, al, "--count") {
          ai = ai + 1usize
          if (ai as i64) >= argc { stderr_str("error: --count requires a value\n"); return 2i32 }
          let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
          let mut uv: [u64; 1] = [0u64]
          if !parse_u64_exact(arg_buf, 0usize, vl, &mut uv) { stderr_str("error: invalid --count\n"); return 2i32 }
          gen_count = uv[0usize] as usize
        } else if bytes_eq_str(arg_buf, 0usize, al, "--seed") {
          ai = ai + 1usize
          if (ai as i64) >= argc { stderr_str("error: --seed requires a value\n"); return 2i32 }
          let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
          let mut uv: [u64; 1] = [0u64]
          if !parse_u64_exact(arg_buf, 0usize, vl, &mut uv) { stderr_str("error: invalid --seed\n"); return 2i32 }
          gen_seed = uv[0usize]
        } else if bytes_eq_str(arg_buf, 0usize, al, "--out") {
          ai = ai + 1usize
          if (ai as i64) >= argc { stderr_str("error: --out requires a value\n"); return 2i32 }
          let vl: usize = cli_arg_bytes(ai, out_path) as usize
          out_path_len = vl
        } else {
          stderr_str("error: unknown flag\n")
          return 2i32
        }
      } else if al >= 1usize && arg_buf[0usize] == 45u8 {
        stderr_str("error: unknown flag\n")
        return 2i32
      } else {
        if pa_cnt >= 4usize || pa_top + al > 4096usize { stderr_str("error: too many positional arguments\n"); return 2i32 }
        pa_off[pa_cnt] = pa_top
        pa_len[pa_cnt] = al
        for k in 0usize..al { pos_args[pa_top + k] = arg_buf[k] }
        pa_top = pa_top + al
        pa_cnt = pa_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "selftest") { return run_selftest(color_on) }
    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "demo") { return run_demo(color_on) }
    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "gen") {
      if pa_cnt < 1usize { stderr_str("error: gen requires <out_dir>\n"); return 2i32 }
      return gen_corpus_files(&pos_args[pa_off[0usize]..(pa_off[0usize] + pa_len[0usize])], pa_len[0usize], gen_count, gen_seed, color_on)
    }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "inspect") {
      if pa_cnt < 1usize { stderr_str("error: inspect requires <input.pb>\n"); return 2i32 }
      let p_str: str = bytes_to_str(&pos_args[pa_off[0usize]..(pa_off[0usize] + pa_len[0usize])], pa_len[0usize])
      let sz_i: i64 = safe_file_size(p_str)
      if sz_i < 0i64 { stderr_str("error: cannot read input file\n"); return 2i32 }
      let sz: usize = sz_i as usize
      let mut wbuf = alloc<u8>(if sz == 0usize { 1usize } else { sz }) in r
      if sz > 0usize { let _rb: i64 = read_bytes(p_str, &mut wbuf[0usize..sz]) }
      let mut obuf = alloc<u8>(65536usize) in r
      let mut opos: [usize; 1] = [0usize]
      let rc: i32 = inspect_wire_dump(wbuf, 0usize, sz, 0usize, obuf, &mut opos, color_on)
      if rc != ERR_OK {
        stderr_str("error: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      out_flush(obuf, &mut opos)
      return 0i32
    }

    // All remaining commands take <schema.proto> as arg 0
    if pa_cnt < 1usize { print_usage(); return 2i32 }
    let s_path: str = bytes_to_str(&pos_args[pa_off[0usize]..(pa_off[0usize] + pa_len[0usize])], pa_len[0usize])
    let s_sz_i: i64 = safe_file_size(s_path)
    if s_sz_i <= 0i64 { stderr_str("error: cannot read schema file\n"); return 2i32 }
    let s_sz: usize = s_sz_i as usize
    let mut s_src = alloc<u8>(s_sz) in r
    let _rs: i64 = read_bytes(s_path, &mut s_src[0usize..s_sz])

    let mut s_u8 = alloc<u8>(SU8_TOTAL) in r
    let mut s_u32 = alloc<u32>(S_U32_TOTAL) in r
    let rc_sp: i32 = parse_proto_schema(s_src, s_sz, s_u8, s_u32)
    if rc_sp != ERR_OK {
      stderr_str("error: "); stderr_str(err_name(rc_sp)); stderr_str("\n")
      return 2i32
    }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "parse-schema") {
      let mut obuf = alloc<u8>(4096usize) in r
      let mut opos: [usize; 1] = [0usize]
      let mut user_msgs: u64 = 0u64
      let nm: usize = s_u32[S_CNT_MSGS] as usize
      for i in 0usize..nm { if s_u32[SM_IS_MAP + i] == 0u32 { user_msgs = user_msgs + 1u64 } }
      c_purple(obuf, &mut opos, color_on)
      out_str(obuf, &mut opos, "schema OK: messages=")
      out_u64(obuf, &mut opos, user_msgs)
      out_str(obuf, &mut opos, " enums=")
      out_u64(obuf, &mut opos, s_u32[S_CNT_ENUMS] as u64)
      out_str(obuf, &mut opos, " fields=")
      out_u64(obuf, &mut opos, s_u32[S_CNT_FIELDS] as u64)
      out_ansi_reset(obuf, &mut opos, color_on)
      out_byte(obuf, &mut opos, 10u8)
      out_flush(obuf, &mut opos)
      return 0i32
    }

    if pa_cnt < 3usize { print_usage(); return 2i32 }
    let root_midx: u32 = find_message_by_name(s_u8, s_u32, pos_args, pa_off[1usize], pa_len[1usize])
    if root_midx == NO_U32 { stderr_str("error: message not found in schema\n"); return 2i32 }
    let in_path: str = bytes_to_str(&pos_args[pa_off[2usize]..(pa_off[2usize] + pa_len[2usize])], pa_len[2usize])
    let in_sz_i: i64 = safe_file_size(in_path)
    if in_sz_i < 0i64 { stderr_str("error: cannot read input file\n"); return 2i32 }
    let in_sz: usize = in_sz_i as usize
    let mut in_buf = alloc<u8>(if in_sz == 0usize { 1usize } else { in_sz }) in r
    if in_sz > 0usize { let _ri: i64 = read_bytes(in_path, &mut in_buf[0usize..in_sz]) }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "bench") {
      if in_sz > 0xFFFFFFFFusize { stderr_str("error: ARENA_CAPACITY_EXCEEDED\n"); return 1i32 }
      // Pre-scan length-prefixed stream: [u32 LE len][payload]...
      let mut msg_cnt: usize = 0usize
      let mut scan_p: usize = 0usize
      while scan_p < in_sz {
        if scan_p + 4usize > in_sz { stderr_str("error: TRUNCATED_STREAM_HEADER\n"); return 1i32 }
        let mlen: usize = load_le32(in_buf, scan_p) as usize
        scan_p = scan_p + 4usize
        if scan_p + mlen > in_sz { stderr_str("error: TRUNCATED_STREAM_BODY\n"); return 1i32 }
        scan_p = scan_p + mlen
        msg_cnt = msg_cnt + 1usize
      }
      let mut offs = alloc<u32>(if msg_cnt == 0usize { 1usize } else { msg_cnt }) in r
      let mut lens = alloc<u32>(if msg_cnt == 0usize { 1usize } else { msg_cnt }) in r
      scan_p = 0usize
      for i in 0usize..msg_cnt {
        let mlen: u32 = load_le32(in_buf, scan_p)
        scan_p = scan_p + 4usize
        offs[i] = scan_p as u32
        lens[i] = mlen
        scan_p = scan_p + (mlen as usize)
      }

      let t0: u64 = now_ns()
      let mut total_digest: u64 = 0u64
      let mut total_bytes: u64 = 0u64
      let mut any_err: i32 = ERR_OK

      if !jobs_par {
        let mut d_out: [u64; 1] = [0u64]
        let mut b_out: [u64; 1] = [0u64]
        let mut e_out: [i32; 1] = [ERR_OK]
        bench_worker_range(s_u8, s_u32, root_midx, in_buf, offs, lens, 0usize, msg_cnt, bench_mode, &mut d_out, &mut b_out, &mut e_out)
        total_digest = d_out[0usize]
        total_bytes = b_out[0usize]
        any_err = e_out[0usize]
      } else {
        let mut w_dig = alloc<u64>(N_PAR_CHUNKS) in r
        let mut w_byt = alloc<u64>(N_PAR_CHUNKS) in r
        let mut w_err = alloc<i32>(N_PAR_CHUNKS) in r
        par for w in 0usize..N_PAR_CHUNKS {
          let ms: usize = (w * msg_cnt) / N_PAR_CHUNKS
          let me: usize = ((w + 1usize) * msg_cnt) / N_PAR_CHUNKS
          let mut d_out: [u64; 1] = [0u64]
          let mut b_out: [u64; 1] = [0u64]
          let mut e_out: [i32; 1] = [ERR_OK]
          bench_worker_range(
            s_u8, s_u32, root_midx, in_buf, offs, lens, ms, me, bench_mode,
            &mut d_out, &mut b_out, &mut e_out
          )
          w_dig[w] = d_out[0usize]
          w_byt[w] = b_out[0usize]
          w_err[w] = e_out[0usize]
        }
        for w in 0usize..N_PAR_CHUNKS {
          if w_err[w] != ERR_OK && any_err == ERR_OK { any_err = w_err[w] }
          total_digest = wrapping_add(total_digest, w_dig[w])
          total_bytes = total_bytes + w_byt[w]
        }
      }
      let t1: u64 = now_ns()
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }

      if any_err != ERR_OK {
        stderr_str("error: "); stderr_str(err_name(any_err)); stderr_str("\n")
        return 1i32
      }
      let mut obuf = alloc<u8>(1024usize) in r
      let mut opos: [usize; 1] = [0usize]
      c_purple(obuf, &mut opos, color_on)
      out_str(obuf, &mut opos, "msgs="); out_u64(obuf, &mut opos, msg_cnt as u64)
      out_str(obuf, &mut opos, " bytes="); out_u64(obuf, &mut opos, total_bytes)
      out_str(obuf, &mut opos, " digest="); out_hex64(obuf, &mut opos, total_digest)
      out_str(obuf, &mut opos, " time_ms="); out_ms2(obuf, &mut opos, dt_ns)
      out_ansi_reset(obuf, &mut opos, color_on)
      out_byte(obuf, &mut opos, 10u8)
      out_flush(obuf, &mut opos)
      return 0i32
    }

    // Single-message commands: to-json, from-json, roundtrip
    let mc: usize = 4096usize
    let ec: usize = 32768usize
    let uc: usize = 4096usize
    let sc: usize = if in_sz * 4usize + 65536usize > 1048576usize { in_sz * 4usize + 65536usize } else { 1048576usize }
    let mut da_st = alloc<usize>(DA_ST_TOTAL) in r
    da_st[DA_MSG_CAP] = mc; da_st[DA_ENT_CAP] = ec; da_st[DA_UNK_CAP] = uc; da_st[DA_STR_CAP] = sc
    let mut m_type = alloc<u32>(mc) in r
    let mut m_fe = alloc<u32>(mc) in r
    let mut m_le = alloc<u32>(mc) in r
    let mut m_fu = alloc<u32>(mc) in r
    let mut m_lu = alloc<u32>(mc) in r
    let mut m_seen = alloc<u64>(mc) in r
    let mut m_slots = alloc<u32>(mc * SLOT_STRIDE) in r
    let mut e_fidx = alloc<u32>(ec) in r
    let mut e_val = alloc<u64>(ec) in r
    let mut e_len = alloc<u32>(ec) in r
    let mut e_next = alloc<u32>(ec) in r
    let mut e_fnext = alloc<u32>(ec) in r
    let mut u_tag = alloc<u32>(uc) in r
    let mut u_val = alloc<u64>(uc) in r
    let mut u_len = alloc<u32>(uc) in r
    let mut u_next = alloc<u32>(uc) in r
    let mut d_str = alloc<u8>(sc) in r
    da_reset(da_st)
    let mut rmid: [u32; 1] = [0u32]
    let _ra: i32 = da_alloc_msg(da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, root_midx, &mut rmid)

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "to-json") {
      let rc_d: i32 = decode_wire_into(
        s_u8, s_u32, in_buf, 0usize, in_sz, 0usize, 0usize,
        da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots,
        e_fidx, e_val, e_len, e_next, e_fnext,
        u_tag, u_val, u_len, u_next, d_str
      )
      if rc_d != ERR_OK { return fail_err(rc_d) }
      let mut obuf = alloc<u8>(sc) in r
      let mut opos: [usize; 1] = [0usize]
      let rc_j: i32 = encode_message_json(s_u8, s_u32, 0usize, 0usize, m_type, m_fe, e_fidx, e_val, e_len, e_next, d_str, obuf, &mut opos)
      if rc_j != ERR_OK { return fail_err(rc_j) }
      out_byte(obuf, &mut opos, 10u8)
      return write_out_buf(out_path, out_path_len, obuf, opos[0usize])
    }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "from-json") {
      let mut jpos: [usize; 1] = [0usize]
      let rc_j: i32 = decode_json_into(
        s_u8, s_u32, in_buf, &mut jpos, in_sz, 0usize, 0usize,
        da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots,
        e_fidx, e_val, e_len, e_next, e_fnext, d_str
      )
      if rc_j != ERR_OK { return fail_err(rc_j) }
      json_skip_ws(in_buf, &mut jpos, in_sz)
      if jpos[0usize] != in_sz { return fail_err(ERR_JSON_SYNTAX) }

      let mut wout = alloc<u8>(sc) in r
      let mut wpos: [usize; 1] = [0usize]
      let rc_e: i32 = encode_message_wire(
        s_u8, s_u32, 0usize, 0usize,
        m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
        u_tag, u_val, u_len, u_next, d_str, wout, &mut wpos
      )
      if rc_e != ERR_OK { return fail_err(rc_e) }
      return write_out_buf(out_path, out_path_len, wout, wpos[0usize])
    }

    if bytes_eq_str(cmd_buf, 0usize, cmd_len, "roundtrip") {
      let rc_d: i32 = decode_wire_into(
        s_u8, s_u32, in_buf, 0usize, in_sz, 0usize, 0usize,
        da_st, m_type, m_fe, m_le, m_fu, m_lu, m_seen, m_slots,
        e_fidx, e_val, e_len, e_next, e_fnext,
        u_tag, u_val, u_len, u_next, d_str
      )
      if rc_d != ERR_OK { return fail_err(rc_d) }
      let mut wout = alloc<u8>(sc) in r
      let mut wpos: [usize; 1] = [0usize]
      let rc_e: i32 = encode_message_wire(
        s_u8, s_u32, 0usize, 0usize,
        m_type, m_fe, m_fu, m_seen, m_slots, e_fidx, e_val, e_len, e_next, e_fnext,
        u_tag, u_val, u_len, u_next, d_str, wout, &mut wpos
      )
      if rc_e != ERR_OK { return fail_err(rc_e) }
      return write_out_buf(out_path, out_path_len, wout, wpos[0usize])
    }

    stderr_str("error: unknown command\n")
    return 2i32
  }
}
