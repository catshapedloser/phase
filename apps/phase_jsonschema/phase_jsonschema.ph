// phase_jsonschema.ph -- Pure-Phase Zero-Unsafe JSON Schema Draft 2020-12
// Flat-Bytecode Compiler & SWAR On-Demand Streaming Validator for AI Agent Tool Calls.
//
// Zero external dependencies. Zero `unsafe`. Single `extern "C"` for NO_COLOR (getenv/strlen). Pure ASCII source.
//
// Architecture:
//   1. Schema Compiler: parses Draft 2020-12 JSON Schema once into a flat arena DOM,
//      resolves internal JSON Pointer `$ref` / `$defs` with compile-time cycle detection,
//      and lowers every reachable subschema into 4 compact cache-resident flat pools
//      (bytecode ops + power-of-2 open-addressing property hash tables + 64-bit required masks).
//   2. SWAR On-Demand Validator: validates raw UTF-8 JSON payload bytes directly in a
//      single pass without allocating a DOM, using 8-byte SWAR string scanning with
//      sub-word quote isolation, strict RFC 8259 syntax checking, runtime `(node, offset)`
//      `$ref` cycle guarding, and exact RFC 6901 JSON Pointer error paths.
//   3. Multi-Core Batch Engine: `par for` chunked NDJSON validation producing bit-for-bit
//      identical per-line FNV-1a + SplitMix64 parity digests across `--jobs 1` and `--jobs par`.

use std::env::{env_get_bytes};
use std::fs::{stat_fields};
// Zero extern "C", zero unsafe: pure safe Phase via std::env.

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

// ============================================================================
// Constants: Error Codes, Bytecode Opcodes, Type Masks, Packed Pool Offsets
// ============================================================================

const ERR_OK: i32 = 0i32
const ERR_PARSE: i32 = 1i32
const ERR_REF_CYCLE: i32 = 2i32
const ERR_FALSE_SCHEMA: i32 = 3i32
const ERR_TYPE: i32 = 4i32
const ERR_CONST: i32 = 5i32
const ERR_ENUM: i32 = 6i32
const ERR_MINIMUM: i32 = 7i32
const ERR_EX_MINIMUM: i32 = 8i32
const ERR_MAXIMUM: i32 = 9i32
const ERR_EX_MAXIMUM: i32 = 10i32
const ERR_MIN_LENGTH: i32 = 11i32
const ERR_MAX_LENGTH: i32 = 12i32
const ERR_MIN_ITEMS: i32 = 13i32
const ERR_MAX_ITEMS: i32 = 14i32
const ERR_REQUIRED: i32 = 15i32
const ERR_ADDL_PROPS: i32 = 16i32
const ERR_ANY_OF: i32 = 17i32
const ERR_ONE_OF: i32 = 18i32
const ERR_NOT: i32 = 19i32
const ERR_NUM_CODES: usize = 20usize

// Compile error codes (negative)
const CERR_SYNTAX: i32 = -1i32
const CERR_SCHEMA: i32 = -2i32
const CERR_REF_NOT_FOUND: i32 = -3i32
const CERR_REF_CYCLE: i32 = -4i32
const CERR_LIMIT: i32 = -5i32

// Bytecode opcodes
const OP_FALSE: u8 = 0u8
const OP_REF: u8 = 1u8
const OP_TYPE: u8 = 2u8
const OP_CONST: u8 = 3u8
const OP_ENUM: u8 = 4u8
const OP_NUM_BOUNDS: u8 = 5u8
const OP_STR_BOUNDS: u8 = 6u8
const OP_ARR_CHECK: u8 = 7u8
const OP_OBJ_CHECK: u8 = 8u8
const OP_ALL_OF: u8 = 9u8
const OP_ANY_OF: u8 = 10u8
const OP_ONE_OF: u8 = 11u8
const OP_NOT: u8 = 12u8

// JSON Schema type bitmask
const TM_NULL: u32 = 1u32
const TM_BOOL: u32 = 2u32
const TM_INT: u32 = 4u32
const TM_NUM: u32 = 8u32
const TM_STR: u32 = 16u32
const TM_ARR: u32 = 32u32
const TM_OBJ: u32 = 64u32

// JSON DOM value kinds
const DK_NULL: u8 = 0u8
const DK_BOOL: u8 = 1u8
const DK_NUM: u8 = 2u8
const DK_STR: u8 = 3u8
const DK_ARR: u8 = 4u8
const DK_OBJ: u8 = 5u8

const NO_U32: u32 = 4294967295u32
const MODE_TRUE: u32 = 0u32
const MODE_FALSE: u32 = 1u32
const MODE_SCHEMA: u32 = 2u32
const NF_MIN: u32 = 1u32
const NF_EXMIN: u32 = 2u32
const NF_MAX: u32 = 4u32
const NF_EXMAX: u32 = 8u32

// Table capacities
const MAX_DOM: usize = 8192usize
const MAX_DOM_CH: usize = 16384usize
const MAX_STR_POOL: usize = 262144usize
const MAX_NODES: usize = 1024usize
const MAX_BC: usize = 4096usize
const MAX_PROPS: usize = 2048usize
const MAX_PROP_HT: usize = 8192usize
const MAX_OBJ_RECS: usize = 512usize
const MAX_ARR_RECS: usize = 512usize
const MAX_NUM_RECS: usize = 512usize
const MAX_SUBS: usize = 4096usize
const MAX_ENUMS: usize = 4096usize

// Packed schema pool 1: su8
const U8_STR: usize = 0usize
const U8_DOM_KIND: usize = 262144usize
const U8_BC_OP: usize = 270336usize
const SU8_TOTAL: usize = 274432usize

// Packed schema pool 2: su32
const U32_DOM_A: usize = 0usize
const U32_DOM_B: usize = 8192usize
const U32_DOM_CH: usize = 16384usize
const U32_DOM_NODE: usize = 32768usize
const U32_NODE_BCS: usize = 40960usize
const U32_NODE_BCE: usize = 41984usize
const U32_NODE_REF: usize = 43008usize
const U32_BC_A: usize = 44032usize
const U32_BC_B: usize = 48128usize
const U32_PROP_KOFF: usize = 52224usize
const U32_PROP_KLEN: usize = 54272usize
const U32_PROP_CHILD: usize = 56320usize
const U32_PROP_ORDER: usize = 58368usize
const U32_PROP_REQ: usize = 60416usize
const U32_PROP_HT: usize = 62464usize
const U32_OBJ_HTS: usize = 70656usize
const U32_OBJ_HTM: usize = 71168usize
const U32_OBJ_REQC: usize = 71680usize
const U32_OBJ_ADDLM: usize = 72192usize
const U32_OBJ_ADDLN: usize = 72704usize
const U32_ARR_MIN: usize = 73216usize
const U32_ARR_MAX: usize = 73728usize
const U32_ARR_PREFS: usize = 74240usize
const U32_ARR_PREFC: usize = 74752usize
const U32_ARR_IMODE: usize = 75264usize
const U32_ARR_INID: usize = 75776usize
const U32_NUM_FLAGS: usize = 76288usize
const U32_SUB_LIST: usize = 76800usize
const U32_ENUM_LIST: usize = 80896usize
const SU32_TOTAL: usize = 84992usize

// Packed schema pool 3: su64
const U64_DOM_HASH: usize = 0usize
const U64_PROP_HASH: usize = 8192usize
const U64_OBJ_REQM: usize = 10240usize
const SU64_TOTAL: usize = 10752usize

// Packed schema pool 4: sf64
const F64_DOM_NUM: usize = 0usize
const F64_NUM_MIN: usize = 8192usize
const F64_NUM_EXMIN: usize = 8704usize
const F64_NUM_MAX: usize = 9216usize
const F64_NUM_EXMAX: usize = 9728usize
const SF64_TOTAL: usize = 10240usize

// Packed per-worker scratch pools: wu8 & wus
const PTR_CAP: usize = 1024usize
const WU8_PTR: usize = 0usize
const WU8_EPTR: usize = 1024usize
const WU8_UNESC: usize = 2048usize
const WU8_AKEY: usize = 6144usize
const WU8_TOTAL: usize = 10240usize

const MAX_FRAMES: usize = 96usize
const MAX_JSON_DEPTH: i32 = 64i32
const WUS_ELEN: usize = 0usize
const WUS_OUT_END: usize = 1usize
const WUS_ANODE: usize = 2usize
const WUS_APOS: usize = 98usize
const WUS_TOTAL: usize = 194usize

const N_PAR_WORKERS: usize = 256usize

// Hashing & SWAR constants
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const SWAR_ONES: u64 = 72340172838076673u64
const SWAR_HIGHS: u64 = 9259542123273814144u64
const SWAR_QUOTE: u64 = 2459565876494606882u64
const SWAR_BSLASH: u64 = 6655295901103053916u64
const SWAR_CTRL20: u64 = 2314885530818453536u64
const SWAR_LF: u64 = 723401728380766730u64
const U64_ALL_ONES: u64 = 18446744073709551615u64

// ============================================================================
// 1. Output, Formatting, ANSI Quantum Palette & Hash Helpers
// ============================================================================

fn out_flush(buf: &mut [u8], pos: &mut [usize])
requires pos.len() >= 1usize
{
  let n: usize = pos[0usize]
  if n > 0usize && n <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[0usize..n])
    pos[0usize] = 0usize
  }
}

fn out_byte(buf: &mut [u8], pos: &mut [usize], b: u8)
requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p >= buf.len() { out_flush(buf, pos) }
  let p2: usize = pos[0usize]
  if p2 < buf.len() {
    buf[p2] = b
    pos[0usize] = p2 + 1usize
  }
}

fn out_str(buf: &mut [u8], pos: &mut [usize], s: str) {
  if pos.len() < 1usize { return }
  let n: usize = s.len()
  for i in 0usize..n { out_byte(buf, pos, str_byte(s, i)) }
}

fn out_slice(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) {
  if pos.len() < 1usize || len == 0usize { return }
  let lim: usize = if off + len <= src.len() { len } else if off < src.len() { src.len() - off } else { 0usize }
  for i in 0usize..lim { out_byte(buf, pos, src[off + i]) }
}

fn out_u64(buf: &mut [u8], pos: &mut [usize], v_in: u64) {
  if pos.len() < 1usize { return }
  if v_in == 0u64 { out_byte(buf, pos, 48u8); return }
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  while v > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  while n > 0usize {
    n = n - 1usize
    out_byte(buf, pos, tmp[n])
  }
}

fn out_hex64(buf: &mut [u8], pos: &mut [usize], v: u64) {
  if pos.len() < 1usize { return }
  let mut shift: u64 = 60u64
  for _k in 0usize..16usize {
    let nib: u8 = ((v >> shift) & 15u64) as u8
    let ch: u8 = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
    out_byte(buf, pos, ch)
    if shift >= 4u64 { shift = shift - 4u64 }
  }
}

fn out_ms2(buf: &mut [u8], pos: &mut [usize], ns: u64) {
  if pos.len() < 1usize { return }
  let h_ms: u64 = (ns + 5000u64) / 10000u64
  let whole: u64 = h_ms / 100u64
  let frac: u64 = h_ms % 100u64
  out_u64(buf, pos, whole)
  out_byte(buf, pos, 46u8)
  out_byte(buf, pos, (48u64 + (frac / 10u64)) as u8)
  out_byte(buf, pos, (48u64 + (frac % 10u64)) as u8)
}

fn out_ansi_rgb(buf: &mut [u8], pos: &mut [usize], color_on: i32, r: u64, g: u64, b: u64, bold: i32) {
  if pos.len() < 1usize || color_on == 0i32 { return }
  out_byte(buf, pos, 27u8)
  if bold != 0i32 { out_str(buf, pos, "[1;38;2;") } else { out_str(buf, pos, "[38;2;") }
  out_u64(buf, pos, r); out_byte(buf, pos, 59u8)
  out_u64(buf, pos, g); out_byte(buf, pos, 59u8)
  out_u64(buf, pos, b); out_byte(buf, pos, 109u8)
}

fn out_ansi_reset(buf: &mut [u8], pos: &mut [usize], color_on: i32) {
  if pos.len() < 1usize || color_on == 0i32 { return }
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
    for i in 0usize..n { b[i] = str_byte(s, i) }
    if n > 0usize { let _w: i64 = write_stderr_bytes(&b[0usize..n]) }
  }
}

fn err_code_name(code: i32) -> str {
  if code == ERR_OK { return "OK" }
  if code == ERR_PARSE { return "PARSE_ERROR" }
  if code == ERR_REF_CYCLE { return "REF_CYCLE" }
  if code == ERR_FALSE_SCHEMA { return "FALSE_SCHEMA" }
  if code == ERR_TYPE { return "TYPE" }
  if code == ERR_CONST { return "CONST" }
  if code == ERR_ENUM { return "ENUM" }
  if code == ERR_MINIMUM { return "MINIMUM" }
  if code == ERR_EX_MINIMUM { return "EXCLUSIVE_MINIMUM" }
  if code == ERR_MAXIMUM { return "MAXIMUM" }
  if code == ERR_EX_MAXIMUM { return "EXCLUSIVE_MAXIMUM" }
  if code == ERR_MIN_LENGTH { return "MIN_LENGTH" }
  if code == ERR_MAX_LENGTH { return "MAX_LENGTH" }
  if code == ERR_MIN_ITEMS { return "MIN_ITEMS" }
  if code == ERR_MAX_ITEMS { return "MAX_ITEMS" }
  if code == ERR_REQUIRED { return "REQUIRED" }
  if code == ERR_ADDL_PROPS { return "ADDITIONAL_PROPERTIES" }
  if code == ERR_ANY_OF { return "ANY_OF" }
  if code == ERR_ONE_OF { return "ONE_OF" }
  if code == ERR_NOT { return "NOT" }
  return "UNKNOWN"
}

#inline
fn fnv1a_byte(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

#inline
fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  return h
}

fn fnv1a_slice(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

#inline
fn mix64(x_in: u64) -> u64 {
  let mut x: u64 = x_in ^ (x_in >> 30u64)
  x = wrapping_mul(x, 13787848793156543929u64)
  x = x ^ (x >> 27u64)
  x = wrapping_mul(x, 10723151780598845931u64)
  return x ^ (x >> 31u64)
}

fn line_result_hash(line_idx: u64, code: i32, wu8: &[u8], ptr_len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, line_idx)
  h = fnv1a_byte(h, (code & 255i32) as u8)
  if code != ERR_OK {
    h = fnv1a_u64(h, ptr_len as u64)
    h = fnv1a_slice(h, wu8, WU8_EPTR, ptr_len)
  }
  return mix64(h)
}

fn bytes_eq(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  if a_off > a.len() || a_len > a.len() - a_off { return false }
  if b_off > b.len() || b_len > b.len() - b_off { return false }
  let sa: &[u8] = &a[a_off..(a_off + a_len)]
  let sb: &[u8] = &b[b_off..(b_off + b_len)]
  let mut i: usize = 0usize
  while i < a_len {
    if sa[i] != sb[i] { return false }
    i = i + 1usize
  }
  return true
}

fn bytes_eq_self(a: &[u8], a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  let mut i: usize = 0usize
  while i < a_len {
    if a[a_off + i] != a[b_off + i] { return false }
    i = i + 1usize
  }
  return true
}

fn bytes_cmp(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> i32 {
  let m: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i < m {
    let ca: u8 = a[a_off + i]
    let cb: u8 = b[b_off + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  return 0i32
}

fn bytes_cmp_self(a: &[u8], a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> i32 {
  let m: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i < m {
    let ca: u8 = a[a_off + i]
    let cb: u8 = a[b_off + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  return 0i32
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  return true
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  return slice_eq_str(buf, 0usize, len, s)
}

fn parse_u64_arg(buf: &[u8], len: usize, ok_out: &mut [i32]) -> u64 {
  if len == 0usize { ok_out[0usize] = 0i32; return 0u64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { ok_out[0usize] = 0i32; return 0u64 }
    let d: u64 = (c - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { ok_out[0usize] = 0i32; return 0u64 }
    acc = acc * 10u64 + d
  }
  ok_out[0usize] = 1i32
  return acc
}

// ============================================================================
// 2. SWAR & Strict RFC 8259 JSON Primitive Scanners (Zero Unsafe)
// ============================================================================

#inline
fn load_u64_le_8(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len() { return 0u64 }
  let s: &[u8] = &buf[off..(off + 8usize)]
  if s.len() >= 8usize {
    let b0: u64 = s[0usize] as u64
    let b1: u64 = (s[1usize] as u64) << 8u64
    let b2: u64 = (s[2usize] as u64) << 16u64
    let b3: u64 = (s[3usize] as u64) << 24u64
    let b4: u64 = (s[4usize] as u64) << 32u64
    let b5: u64 = (s[5usize] as u64) << 40u64
    let b6: u64 = (s[6usize] as u64) << 48u64
    let b7: u64 = (s[7usize] as u64) << 56u64
    return b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
  }
  return 0u64
}

#inline
fn hash_slice(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET ^ (len as u64)
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let w: u64 = load_u64_le_8(buf, off + i)
    h = wrapping_mul(h ^ w, 11400714785074694791u64)
    i = i + 8usize
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h ^ (h >> 32u64)
}

#inline
fn swar_eq_mask(w: u64, splat: u64) -> u64 {
  let x: u64 = w ^ splat
  return (wrapping_sub(x, SWAR_ONES) & (x ^ U64_ALL_ONES)) & SWAR_HIGHS
}

#inline
fn find_newline_swar(buf: &[u8], pos_in: usize, end: usize) -> usize {
  let lim: usize = if end <= buf.len() { end } else { buf.len() }
  let mut p: usize = pos_in
  while p + 8usize <= lim {
    let w: u64 = load_u64_le_8(buf, p)
    let m: u64 = swar_eq_mask(w, SWAR_LF)
    if m != 0u64 {
      let lsb: u64 = m & wrapping_sub(0u64, m)
      return p + (((63u64 - clz64(lsb)) >> 3u64) as usize)
    }
    p = p + 8usize
  }
  while p < lim && buf[p] != 10u8 { p = p + 1usize }
  return p
}

#inline
fn skip_ws(buf: &[u8], pos_in: usize, end: usize) -> usize {
  let lim: usize = if end <= buf.len() { end } else { buf.len() }
  let mut p: usize = pos_in
  if p < lim && buf[p] > 32u8 { return p }
  while p < lim {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  return p
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  return -1i32
}

fn parse_hex4(buf: &[u8], p: usize, end: usize) -> i32 {
  if p + 4usize > end { return -1i32 }
  let h0: i32 = hex_val(buf[p])
  let h1: i32 = hex_val(buf[p + 1usize])
  let h2: i32 = hex_val(buf[p + 2usize])
  let h3: i32 = hex_val(buf[p + 3usize])
  if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return -1i32 }
  return (h0 << 12i32) | (h1 << 8i32) | (h2 << 4i32) | h3
}

fn validate_utf8_seq(buf: &[u8], p: usize, end: usize) -> usize {
  let b0: u8 = buf[p]
  if b0 >= 194u8 && b0 <= 223u8 {
    if p + 2usize > end { return 0usize }
    if (buf[p + 1usize] & 192u8) != 128u8 { return 0usize }
    return 2usize
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if p + 3usize > end { return 0usize }
    let b1: u8 = buf[p + 1usize]
    if (b1 & 192u8) != 128u8 || (buf[p + 2usize] & 192u8) != 128u8 { return 0usize }
    if b0 == 224u8 && b1 < 160u8 { return 0usize }
    if b0 == 237u8 && b1 >= 160u8 { return 0usize }
    return 3usize
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if p + 4usize > end { return 0usize }
    let b1: u8 = buf[p + 1usize]
    if (b1 & 192u8) != 128u8 || (buf[p + 2usize] & 192u8) != 128u8 || (buf[p + 3usize] & 192u8) != 128u8 { return 0usize }
    if b0 == 240u8 && b1 < 144u8 { return 0usize }
    if b0 == 244u8 && b1 > 143u8 { return 0usize }
    return 4usize
  }
  return 0usize
}

// SWAR JSON string scanner with sub-word quote isolation:
// Checks 8 bytes in parallel; if a closing quote appears before any control/backslash/UTF-8
// byte in the 8-byte word, completes immediately in O(1) via clz64!
fn scan_json_string_swar(buf: &[u8], pos_in: usize, end: usize, out: &mut [usize]) -> i32
requires out.len() >= 3usize
{
  let lim: usize = if end <= buf.len() { end } else { buf.len() }
  if pos_in >= lim || buf[pos_in] != 34u8 { return 0i32 }
  let mut p: usize = pos_in + 1usize
  let mut cp_len: usize = 0usize
  let mut has_esc: usize = 0usize

  while p < lim {
    while p + 8usize <= lim {
      let w: u64 = load_u64_le_8(buf, p)
      let hi: u64 = w & SWAR_HIGHS
      let ctrl: u64 = wrapping_sub(w, SWAR_CTRL20) & (w ^ U64_ALL_ONES) & SWAR_HIGHS
      let qm: u64 = swar_eq_mask(w, SWAR_QUOTE)
      let bm: u64 = swar_eq_mask(w, SWAR_BSLASH)
      let bad: u64 = hi | ctrl | bm
      if (bad | qm) == 0u64 {
        p = p + 8usize
        cp_len = cp_len + 8usize
      } else {
        if qm != 0u64 {
          let lsb: u64 = qm & wrapping_sub(0u64, qm)
          if (bad & (lsb - 1u64)) == 0u64 {
            let qidx: usize = ((63u64 - clz64(lsb)) >> 3u64) as usize
            out[0usize] = p + qidx + 1usize
            out[1usize] = cp_len + qidx
            out[2usize] = has_esc
            return 1i32
          }
        }
        break
      }
    }
    if p >= lim { return 0i32 }
    let c: u8 = buf[p]
    if c == 34u8 {
      out[0usize] = p + 1usize
      out[1usize] = cp_len
      out[2usize] = has_esc
      return 1i32
    }
    if c == 92u8 {
      has_esc = 1usize
      if p + 1usize >= lim { return 0i32 }
      let esc: u8 = buf[p + 1usize]
      if esc == 34u8 || esc == 92u8 || esc == 47u8 || esc == 98u8 || esc == 102u8 || esc == 110u8 || esc == 114u8 || esc == 116u8 {
        p = p + 2usize
        cp_len = cp_len + 1usize
      } else if esc == 117u8 {
        let u1: i32 = parse_hex4(buf, p + 2usize, lim)
        if u1 < 0i32 { return 0i32 }
        p = p + 6usize
        if u1 >= 55296i32 && u1 <= 56319i32 && p + 6usize <= lim && buf[p] == 92u8 && buf[p + 1usize] == 117u8 {
          let u2: i32 = parse_hex4(buf, p + 2usize, lim)
          if u2 >= 56320i32 && u2 <= 57343i32 { p = p + 6usize }
        }
        cp_len = cp_len + 1usize
      } else {
        return 0i32
      }
    } else if c < 32u8 {
      return 0i32
    } else if c >= 128u8 {
      let ulen: usize = validate_utf8_seq(buf, p, lim)
      if ulen == 0usize { return 0i32 }
      p = p + ulen
      cp_len = cp_len + 1usize
    } else {
      p = p + 1usize
      cp_len = cp_len + 1usize
    }
  }
  return 0i32
}

fn push_utf8_cp(dst: &mut [u8], pos_in: usize, cap: usize, cp: i32) -> usize
requires cap <= dst.len()
{
  let mut p: usize = pos_in
  if cp < 128i32 {
    if p < cap { dst[p] = cp as u8; p = p + 1usize }
  } else if cp < 2048i32 {
    if p + 2usize <= cap {
      dst[p] = (192i32 | (cp >> 6i32)) as u8
      dst[p + 1usize] = (128i32 | (cp & 63i32)) as u8
      p = p + 2usize
    }
  } else if cp < 65536i32 {
    if p + 3usize <= cap {
      dst[p] = (224i32 | (cp >> 12i32)) as u8
      dst[p + 1usize] = (128i32 | ((cp >> 6i32) & 63i32)) as u8
      dst[p + 2usize] = (128i32 | (cp & 63i32)) as u8
      p = p + 3usize
    }
  } else {
    if p + 4usize <= cap {
      dst[p] = (240i32 | (cp >> 18i32)) as u8
      dst[p + 1usize] = (128i32 | ((cp >> 12i32) & 63i32)) as u8
      dst[p + 2usize] = (128i32 | ((cp >> 6i32) & 63i32)) as u8
      dst[p + 3usize] = (128i32 | (cp & 63i32)) as u8
      p = p + 4usize
    }
  }
  return p
}

fn unescape_json_string(buf: &[u8], s_start: usize, s_end: usize, dst: &mut [u8], dst_off: usize, dst_cap: usize) -> i32 {
  if dst_cap > dst.len() || s_end < s_start + 2usize { return -1i32 }
  let mut p: usize = s_start + 1usize
  let lim: usize = s_end - 1usize
  let mut out_p: usize = dst_off
  while p < lim {
    let c: u8 = buf[p]
    if c == 92u8 {
      if p + 1usize >= lim { return -1i32 }
      let e: u8 = buf[p + 1usize]
      if e == 34u8 || e == 92u8 || e == 47u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = e; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 98u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = 8u8; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 102u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = 12u8; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 110u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = 10u8; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 114u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = 13u8; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 116u8 {
        if out_p >= dst_cap { return -1i32 }
        dst[out_p] = 9u8; out_p = out_p + 1usize; p = p + 2usize
      } else if e == 117u8 {
        let u1: i32 = parse_hex4(buf, p + 2usize, lim)
        if u1 < 0i32 { return -1i32 }
        p = p + 6usize
        let mut cp: i32 = u1
        if u1 >= 55296i32 && u1 <= 56319i32 && p + 6usize <= lim && buf[p] == 92u8 && buf[p + 1usize] == 117u8 {
          let u2: i32 = parse_hex4(buf, p + 2usize, lim)
          if u2 >= 56320i32 && u2 <= 57343i32 {
            cp = 65536i32 + ((u1 - 55296i32) << 10i32) + (u2 - 56320i32)
            p = p + 6usize
          }
        }
        let next_p: usize = push_utf8_cp(dst, out_p, dst_cap, cp)
        if next_p == out_p { return -1i32 }
        out_p = next_p
      } else {
        return -1i32
      }
    } else {
      if out_p >= dst_cap { return -1i32 }
      dst[out_p] = c; out_p = out_p + 1usize; p = p + 1usize
    }
  }
  return (out_p - dst_off) as i32
}

fn pow10_small(e: i32) -> f64 {
  if e == 0i32 { return 1.0 }
  if e == 1i32 { return 10.0 }
  if e == 2i32 { return 100.0 }
  if e == 3i32 { return 1000.0 }
  if e == 4i32 { return 10000.0 }
  if e == 5i32 { return 100000.0 }
  if e == 6i32 { return 1000000.0 }
  if e == 7i32 { return 10000000.0 }
  if e == 8i32 { return 100000000.0 }
  if e == 9i32 { return 1000000000.0 }
  if e == 10i32 { return 10000000000.0 }
  if e == 11i32 { return 100000000000.0 }
  if e == 12i32 { return 1000000000000.0 }
  if e == 13i32 { return 10000000000000.0 }
  if e == 14i32 { return 100000000000000.0 }
  if e == 15i32 { return 1000000000000000.0 }
  if e == 16i32 { return 10000000000000000.0 }
  if e == 17i32 { return 100000000000000000.0 }
  if e == 18i32 { return 1000000000000000000.0 }
  if e == 19i32 { return 10000000000000000000.0 }
  if e == 20i32 { return 1.0e20 }
  if e == 21i32 { return 1.0e21 }
  return 1.0e22
}

fn parse_json_number(buf: &[u8], pos_in: usize, end: usize, out_pos: &mut [usize], out_f64: &mut [f64]) -> i32
requires out_pos.len() >= 2usize && out_f64.len() >= 1usize && end <= buf.len()
{
  let mut p: usize = pos_in
  if p >= end { return 0i32 }
  let mut neg: bool = false
  if buf[p] == 45u8 {
    neg = true
    p = p + 1usize
    if p >= end { return 0i32 }
  }
  let mut mant: u64 = 0u64
  let mut sig_digits: i32 = 0i32
  let mut exp10: i32 = 0i32
  let mut has_frac_or_exp: bool = false

  let d0: u8 = buf[p]
  if d0 == 48u8 {
    p = p + 1usize
    if p < end && buf[p] >= 48u8 && buf[p] <= 57u8 { return 0i32 }
  } else if d0 >= 49u8 && d0 <= 57u8 {
    while p < end {
      let c: u8 = buf[p]
      if c < 48u8 || c > 57u8 { break }
      if sig_digits < 18i32 {
        mant = mant * 10u64 + ((c - 48u8) as u64)
        sig_digits = sig_digits + 1i32
      } else {
        exp10 = exp10 + 1i32
      }
      p = p + 1usize
    }
  } else {
    return 0i32
  }

  if p >= end || (buf[p] != 46u8 && buf[p] != 101u8 && buf[p] != 69u8) {
    let mut val: f64 = mant as f64
    if exp10 > 0i32 {
      let mut e: i32 = exp10
      while e > 22i32 { val = val * 1.0e22; e = e - 22i32 }
      val = val * pow10_small(e)
    }
    if val != val || val > 1.7976931348623157e308 { return 0i32 }
    if neg { val = 0.0 - val }
    out_pos[0usize] = p; out_pos[1usize] = 1usize; out_f64[0usize] = val
    return 1i32
  }

  if p < end && buf[p] == 46u8 {
    has_frac_or_exp = true
    p = p + 1usize
    let mut fdigits: i32 = 0i32
    while p < end {
      let c: u8 = buf[p]
      if c < 48u8 || c > 57u8 { break }
      fdigits = fdigits + 1i32
      if sig_digits < 18i32 {
        if mant != 0u64 || c != 48u8 {
          mant = mant * 10u64 + ((c - 48u8) as u64)
          sig_digits = sig_digits + 1i32
        }
        exp10 = exp10 - 1i32
      }
      p = p + 1usize
    }
    if fdigits == 0i32 { return 0i32 }
  }

  if p < end && (buf[p] == 101u8 || buf[p] == 69u8) {
    has_frac_or_exp = true
    p = p + 1usize
    let mut eneg: bool = false
    if p < end {
      if buf[p] == 45u8 { eneg = true; p = p + 1usize }
      else if buf[p] == 43u8 { p = p + 1usize }
    }
    let mut edig: i32 = 0i32
    let mut ev: i32 = 0i32
    while p < end {
      let c: u8 = buf[p]
      if c < 48u8 || c > 57u8 { break }
      edig = edig + 1i32
      if ev < 10000i32 { ev = ev * 10i32 + ((c - 48u8) as i32) }
      p = p + 1usize
    }
    if edig == 0i32 { return 0i32 }
    if eneg { exp10 = exp10 - ev } else { exp10 = exp10 + ev }
  }

  if mant == 0u64 {
    out_pos[0usize] = p; out_pos[1usize] = 1usize; out_f64[0usize] = if neg { -0.0 } else { 0.0 }
    return 1i32
  }
  if exp10 > 309i32 { return 0i32 }
  if exp10 < -340i32 {
    out_pos[0usize] = p; out_pos[1usize] = 1usize; out_f64[0usize] = if neg { -0.0 } else { 0.0 }
    return 1i32
  }
  let mut val: f64 = mant as f64
  if exp10 > 0i32 {
    let mut e: i32 = exp10
    while e > 22i32 { val = val * 1.0e22; e = e - 22i32 }
    val = val * pow10_small(e)
  } else if exp10 < 0i32 {
    let mut e: i32 = 0i32 - exp10
    while e > 22i32 { val = val / 1.0e22; e = e - 22i32 }
    val = val / pow10_small(e)
  }
  if val != val || val > 1.7976931348623157e308 { return 0i32 }
  if neg { val = 0.0 - val }
  out_pos[0usize] = p
  out_pos[1usize] = if !has_frac_or_exp || floor(val) == val { 1usize } else { 0usize }
  out_f64[0usize] = val
  return 1i32
}

#inline
fn match_null_lit(buf: &[u8], p0: usize, end: usize) -> bool {
  if p0 + 4usize > end || p0 + 4usize > buf.len() { return false }
  let s: &[u8] = &buf[p0..(p0 + 4usize)]
  return s[1usize] == 117u8 && s[2usize] == 108u8 && s[3usize] == 108u8
}

#inline
fn match_true_lit(buf: &[u8], p0: usize, end: usize) -> bool {
  if p0 + 4usize > end || p0 + 4usize > buf.len() { return false }
  let s: &[u8] = &buf[p0..(p0 + 4usize)]
  return s[1usize] == 114u8 && s[2usize] == 117u8 && s[3usize] == 101u8
}

#inline
fn match_false_lit(buf: &[u8], p0: usize, end: usize) -> bool {
  if p0 + 5usize > end || p0 + 5usize > buf.len() { return false }
  let s: &[u8] = &buf[p0..(p0 + 5usize)]
  return s[1usize] == 97u8 && s[2usize] == 108u8 && s[3usize] == 115u8 && s[4usize] == 101u8
}

fn skip_validate_json(buf: &[u8], pos_in: usize, end: usize, depth: i32) -> usize
requires end <= buf.len()
{
  if depth > MAX_JSON_DEPTH { return end + 1usize }
  let p0: usize = skip_ws(buf, pos_in, end)
  if p0 >= end { return end + 1usize }
  let c: u8 = buf[p0]
  if c == 34u8 {
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return end + 1usize }
    if scan_json_string_swar(buf, p0, end, sout_s) == 0i32 { return end + 1usize }
    return sout_s[0usize]
  }
  if c == 123u8 {
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return end + 1usize }
    if buf[p] == 125u8 { return p + 1usize }
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return end + 1usize }
    while p < end {
      if buf[p] != 34u8 { return end + 1usize }
      if scan_json_string_swar(buf, p, end, sout_s) == 0i32 { return end + 1usize }
      p = skip_ws(buf, sout_s[0usize], end)
      if p >= end || buf[p] != 58u8 { return end + 1usize }
      p = skip_validate_json(buf, p + 1usize, end, depth + 1i32)
      if p > end { return end + 1usize }
      p = skip_ws(buf, p, end)
      if p >= end { return end + 1usize }
      if buf[p] == 125u8 { return p + 1usize }
      if buf[p] != 44u8 { return end + 1usize }
      p = skip_ws(buf, p + 1usize, end)
    }
    return end + 1usize
  }
  if c == 91u8 {
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return end + 1usize }
    if buf[p] == 93u8 { return p + 1usize }
    while p < end {
      p = skip_validate_json(buf, p, end, depth + 1i32)
      if p > end { return end + 1usize }
      p = skip_ws(buf, p, end)
      if p >= end { return end + 1usize }
      if buf[p] == 93u8 { return p + 1usize }
      if buf[p] != 44u8 { return end + 1usize }
      p = skip_ws(buf, p + 1usize, end)
    }
    return end + 1usize
  }
  if c == 116u8 {
    if match_true_lit(buf, p0, end) { return p0 + 4usize }
    return end + 1usize
  }
  if c == 102u8 {
    if match_false_lit(buf, p0, end) { return p0 + 5usize }
    return end + 1usize
  }
  if c == 110u8 {
    if match_null_lit(buf, p0, end) { return p0 + 4usize }
    return end + 1usize
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    let mut np: [usize; 2] = [0usize, 0usize]
    let mut nf: [f64; 1] = [0.0]
    let np_s: &mut [usize] = &mut np[0..2]
    let nf_s: &mut [f64] = &mut nf[0..1]
    if np_s.len() < 2usize || nf_s.len() < 1usize { return end + 1usize }
    if parse_json_number(buf, p0, end, np_s, nf_s) == 0i32 { return end + 1usize }
    return np_s[0usize]
  }
  return end + 1usize
}

fn verify_valid_json_doc(buf: &[u8], start: usize, end: usize) -> bool {
  if end > buf.len() { return false }
  let ve: usize = skip_validate_json(buf, start, end, 0i32)
  if ve > end { return false }
  return skip_ws(buf, ve, end) == end
}

// ============================================================================
// 3. Schema Arena DOM Parser & RFC 6901 JSON Pointer Resolver (4 Packed Pools)
// ============================================================================

fn parse_schema_dom(
  buf: &[u8], pos_in: usize, end: usize, depth: i32,
  su8: &mut [u8], su32: &mut [u32], su64: &mut [u64], sf64: &mut [f64],
  dom_meta: &mut [usize], out_end: &mut [usize],
) -> i32
requires end <= buf.len() && su8.len() >= 274432usize && su32.len() >= 84992usize && su64.len() >= 10752usize && sf64.len() >= 10240usize && dom_meta.len() >= 3usize && out_end.len() >= 1usize
{
  if depth > MAX_JSON_DEPTH { return -1i32 }
  let p0: usize = skip_ws(buf, pos_in, end)
  if p0 >= end { return -1i32 }
  let id: usize = dom_meta[0usize]
  if id >= 8192usize { return -2i32 }
  if id < 8192usize {
  dom_meta[0usize] = id + 1usize
  let c: u8 = buf[p0]

  if c == 110u8 {
    if match_null_lit(buf, p0, end) {
      su8[262144usize + id] = DK_NULL
      su32[0usize + id] = 0u32; su32[8192usize + id] = 0u32
      out_end[0usize] = p0 + 4usize
      return id as i32
    }
    return -1i32
  }
  if c == 116u8 {
    if match_true_lit(buf, p0, end) {
      su8[262144usize + id] = DK_BOOL
      su32[0usize + id] = 1u32; su32[8192usize + id] = 0u32
      out_end[0usize] = p0 + 4usize
      return id as i32
    }
    return -1i32
  }
  if c == 102u8 {
    if match_false_lit(buf, p0, end) {
      su8[262144usize + id] = DK_BOOL
      su32[0usize + id] = 0u32; su32[8192usize + id] = 0u32
      out_end[0usize] = p0 + 5usize
      return id as i32
    }
    return -1i32
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    let mut np: [usize; 2] = [0usize, 0usize]
    let mut nf: [f64; 1] = [0.0]
    let np_s: &mut [usize] = &mut np[0..2]
    let nf_s: &mut [f64] = &mut nf[0..1]
    if np_s.len() < 2usize || nf_s.len() < 1usize { return -1i32 }
    if parse_json_number(buf, p0, end, np_s, nf_s) == 0i32 { return -1i32 }
    su8[262144usize + id] = DK_NUM
    su32[0usize + id] = np_s[1usize] as u32; su32[8192usize + id] = 0u32
    sf64[0usize + id] = nf_s[0usize]
    out_end[0usize] = np_s[0usize]
    return id as i32
  }
  if c == 34u8 {
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return -1i32 }
    if scan_json_string_swar(buf, p0, end, sout_s) == 0i32 { return -1i32 }
    let se: usize = sout_s[0usize]
    let soff: usize = dom_meta[2usize]
    let mut slen: usize = 0usize
    if sout_s[2usize] == 0usize {
      slen = se - p0 - 2usize
      if soff + slen > 262144usize { return -2i32 }
      for i in 0usize..slen { su8[0usize + soff + i] = buf[p0 + 1usize + i] }
    } else {
      let ulen: i32 = unescape_json_string(buf, p0, se, su8, U8_STR + soff, U8_STR + 262144usize)
      if ulen < 0i32 { return -2i32 }
      slen = ulen as usize
    }
    dom_meta[2usize] = soff + slen
    su8[262144usize + id] = DK_STR
    su32[0usize + id] = soff as u32; su32[8192usize + id] = slen as u32
    su64[0usize + id] = hash_slice(su8, U8_STR + soff, slen)
    out_end[0usize] = se
    return id as i32
  }
  if c == 91u8 {
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return -1i32 }
    region lr {
      let mut local_ids = alloc<u32>(256usize) in lr
      let mut cnt: usize = 0usize
      if buf[p] == 93u8 {
        p = p + 1usize
      } else {
        while p < end {
          let mut cend: [usize; 1] = [0usize]
          let cend_s: &mut [usize] = &mut cend[0..1]
          if cend_s.len() < 1usize { return -1i32 }
          let cid: i32 = parse_schema_dom(buf, p, end, depth + 1i32, su8, su32, su64, sf64, dom_meta, cend_s)
          if cid < 0i32 { return cid }
          if cnt >= 256usize { return -2i32 }
          local_ids[cnt] = cid as u32; cnt = cnt + 1usize
          p = skip_ws(buf, cend_s[0usize], end)
          if p >= end { return -1i32 }
          if buf[p] == 93u8 { p = p + 1usize; break }
          if buf[p] != 44u8 { return -1i32 }
          p = skip_ws(buf, p + 1usize, end)
        }
      }
      let ch_s: usize = dom_meta[1usize]
      if ch_s + cnt > 16384usize { return -2i32 }
      for i in 0usize..cnt { su32[16384usize + ch_s + i] = local_ids[i] }
      dom_meta[1usize] = ch_s + cnt
      su8[262144usize + id] = DK_ARR
      su32[0usize + id] = ch_s as u32; su32[8192usize + id] = cnt as u32
      out_end[0usize] = p
      return id as i32
    }
  }
  if c == 123u8 {
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return -1i32 }
    region lr {
      let mut local_kv = alloc<u32>(512usize) in lr
      let mut pairs: usize = 0usize
      if buf[p] == 125u8 {
        p = p + 1usize
      } else {
        while p < end {
          if buf[p] != 34u8 { return -1i32 }
          let mut kend: [usize; 1] = [0usize]
          let kend_s: &mut [usize] = &mut kend[0..1]
          if kend_s.len() < 1usize { return -1i32 }
          let kid: i32 = parse_schema_dom(buf, p, end, depth + 1i32, su8, su32, su64, sf64, dom_meta, kend_s)
          if kid < 0i32 { return kid }
          p = skip_ws(buf, kend_s[0usize], end)
          if p >= end || buf[p] != 58u8 { return -1i32 }
          let mut vend: [usize; 1] = [0usize]
          let vend_s: &mut [usize] = &mut vend[0..1]
          if vend_s.len() < 1usize { return -1i32 }
          let vid: i32 = parse_schema_dom(buf, p + 1usize, end, depth + 1i32, su8, su32, su64, sf64, dom_meta, vend_s)
          if vid < 0i32 { return vid }
          let k_off: usize = su32[0usize + (kid as usize)] as usize
          let k_len: usize = su32[8192usize + (kid as usize)] as usize
          let mut replaced: bool = false
          for pi in 0usize..pairs {
            let ek: usize = local_kv[pi * 2usize] as usize
            if bytes_eq_self(su8, U8_STR + (su32[0usize + ek] as usize), su32[8192usize + ek] as usize, U8_STR + k_off, k_len) {
              local_kv[pi * 2usize + 1usize] = vid as u32
              replaced = true; break
            }
          }
          if !replaced {
            if pairs >= 256usize { return -2i32 }
            local_kv[pairs * 2usize] = kid as u32
            local_kv[pairs * 2usize + 1usize] = vid as u32
            pairs = pairs + 1usize
          }
          p = skip_ws(buf, vend_s[0usize], end)
          if p >= end { return -1i32 }
          if buf[p] == 125u8 { p = p + 1usize; break }
          if buf[p] != 44u8 { return -1i32 }
          p = skip_ws(buf, p + 1usize, end)
        }
      }
      let ch_s: usize = dom_meta[1usize]
      if ch_s + pairs * 2usize > 16384usize { return -2i32 }
      for i in 0usize..(pairs * 2usize) { su32[16384usize + ch_s + i] = local_kv[i] }
      dom_meta[1usize] = ch_s + pairs * 2usize
      su8[262144usize + id] = DK_OBJ
      su32[0usize + id] = ch_s as u32; su32[8192usize + id] = pairs as u32
      out_end[0usize] = p
      return id as i32
    }
  }
  return -1i32
  }
  return -2i32
}

fn dom_obj_find(obj_id: usize, key: str, su8: &[u8], su32: &[u32]) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize && obj_id < 8192usize
{
  if su8[262144usize + obj_id] != DK_OBJ { return -1i32 }
  let s: usize = su32[0usize + obj_id] as usize
  let cnt: usize = su32[8192usize + obj_id] as usize
  for i in 0usize..cnt {
    let kid: usize = su32[16384usize + s + i * 2usize] as usize
    if slice_eq_str(su8, U8_STR + (su32[0usize + kid] as usize), su32[8192usize + kid] as usize, key) {
      return su32[16384usize + s + i * 2usize + 1usize] as i32
    }
  }
  return -1i32
}

fn dom_obj_find_bytes(obj_id: usize, kbuf: &[u8], klen: usize, su8: &[u8], su32: &[u32]) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize && obj_id < 8192usize
{
  if su8[262144usize + obj_id] != DK_OBJ { return -1i32 }
  let s: usize = su32[0usize + obj_id] as usize
  let cnt: usize = su32[8192usize + obj_id] as usize
  for i in 0usize..cnt {
    let kid: usize = su32[16384usize + s + i * 2usize] as usize
    if bytes_eq(su8, U8_STR + (su32[0usize + kid] as usize), su32[8192usize + kid] as usize, kbuf, 0usize, klen) {
      return su32[16384usize + s + i * 2usize + 1usize] as i32
    }
  }
  return -1i32
}

fn resolve_ref_pointer(ref_off: usize, ref_len: usize, su8: &[u8], su32: &[u32]) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize
{
  if ref_len == 0usize || su8[0usize + ref_off] != 35u8 { return -1i32 }
  if ref_len == 1usize { return 0i32 }
  if su8[0usize + ref_off + 1usize] != 47u8 { return -1i32 }
  let mut cur: usize = 0usize
  let mut p: usize = ref_off + 2usize
  let lim: usize = ref_off + ref_len
  region tr {
    let mut tok = alloc<u8>(256usize) in tr
    while p <= lim {
      let mut tlen: usize = 0usize
      while p < lim && su8[0usize + p] != 47u8 {
        let ch: u8 = su8[0usize + p]
        if ch == 126u8 {
          if p + 1usize >= lim { return -1i32 }
          let nx: u8 = su8[0usize + p + 1usize]
          if nx == 48u8 {
            if tlen >= 256usize { return -1i32 }
            tok[tlen] = 126u8; tlen = tlen + 1usize; p = p + 2usize
          } else if nx == 49u8 {
            if tlen >= 256usize { return -1i32 }
            tok[tlen] = 47u8; tlen = tlen + 1usize; p = p + 2usize
          } else { return -1i32 }
        } else {
          if tlen >= 256usize { return -1i32 }
          tok[tlen] = ch; tlen = tlen + 1usize; p = p + 1usize
        }
      }
      if cur >= 8192usize { return -1i32 }
      if su8[262144usize + cur] == DK_OBJ {
        let nxt: i32 = dom_obj_find_bytes(cur, tok, tlen, su8, su32)
        if nxt < 0i32 { return -1i32 }
        cur = nxt as usize
      } else if su8[262144usize + cur] == DK_ARR {
        let mut ok_idx: [i32; 1] = [0i32]
        let idx: u64 = parse_u64_arg(tok, tlen, &mut ok_idx[0..1])
        if ok_idx[0usize] == 0i32 { return -1i32 }
        if (idx as usize) >= (su32[8192usize + cur] as usize) { return -1i32 }
        cur = su32[16384usize + (su32[0usize + cur] as usize) + (idx as usize)] as usize
      } else { return -1i32 }
      if p >= lim { break }
      p = p + 1usize
    }
    return cur as i32
  }
}

// ============================================================================
// 4. Schema Bytecode Compiler (Draft 2020-12 -> 4 Compact Flat Pools)
// ============================================================================

fn type_name_to_bit(buf: &[u8], off: usize, len: usize) -> u32 {
  if slice_eq_str(buf, off, len, "null") { return TM_NULL }
  if slice_eq_str(buf, off, len, "boolean") { return TM_BOOL }
  if slice_eq_str(buf, off, len, "integer") { return TM_INT }
  if slice_eq_str(buf, off, len, "number") { return TM_NUM }
  if slice_eq_str(buf, off, len, "string") { return TM_STR }
  if slice_eq_str(buf, off, len, "array") { return TM_ARR }
  if slice_eq_str(buf, off, len, "object") { return TM_OBJ }
  return 0u32
}

#inline
fn emit_bc(l_op: &mut [u8], l_a: &mut [u32], l_b: &mut [u32], cnt: usize, op: u8, a: u32, b: u32) -> usize
requires l_op.len() >= 16usize && l_a.len() >= 16usize && l_b.len() >= 16usize
{
  if cnt < 16usize {
    l_op[cnt] = op
    l_a[cnt] = a
    l_b[cnt] = b
    return cnt + 1usize
  }
  return cnt
}

fn compile_dom_node(
  dom_id: usize,
  su8: &mut [u8],
  su32: &mut [u32],
  su64: &mut [u64],
  sf64: &mut [f64],
  comp_meta: &mut [usize],
) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize && su64.len() >= 10752usize && sf64.len() >= 10240usize && comp_meta.len() >= 10usize && dom_id < 8192usize
{
  if su32[32768usize + dom_id] != NO_U32 {
    return su32[32768usize + dom_id] as i32
  }
  let nid: usize = comp_meta[0usize]
  if nid >= 1024usize { return CERR_LIMIT }
  if nid < 1024usize {
  comp_meta[0usize] = nid + 1usize
  su32[32768usize + dom_id] = nid as u32
  su32[43008usize + nid] = NO_U32

  region cr {
    let mut l_op = alloc<u8>(16usize) in cr
    let mut l_a = alloc<u32>(16usize) in cr
    let mut l_b = alloc<u32>(16usize) in cr
    let mut l_cnt: usize = 0usize

    let dk: u8 = su8[262144usize + dom_id]
    if dk == DK_BOOL {
      if su32[0usize + dom_id] == 0u32 {
        l_op[0usize] = OP_FALSE; l_cnt = 1usize
      }
      let bs: usize = comp_meta[1usize]
      if bs + l_cnt > 4096usize { return CERR_LIMIT }
      for i in 0usize..l_cnt {
        su8[270336usize + bs + i] = l_op[i]
        su32[44032usize + bs + i] = l_a[i]
        su32[48128usize + bs + i] = l_b[i]
      }
      su32[40960usize + nid] = bs as u32
      su32[41984usize + nid] = (bs + l_cnt) as u32
      comp_meta[1usize] = bs + l_cnt
      return nid as i32
    }
    if dk != DK_OBJ { return CERR_SCHEMA }

    // 1. $ref
    let ref_did: i32 = dom_obj_find(dom_id, "$ref", su8, su32)
    if ref_did >= 0i32 {
      let rd: usize = ref_did as usize
      if su8[262144usize + rd] != DK_STR { return CERR_SCHEMA }
      let target_dom: i32 = resolve_ref_pointer(su32[0usize + rd] as usize, su32[8192usize + rd] as usize, su8, su32)
      if target_dom < 0i32 { return CERR_REF_NOT_FOUND }
      let tdom_u: usize = target_dom as usize
      if tdom_u >= 8192usize { return CERR_LIMIT }
      let tnid: i32 = compile_dom_node(tdom_u, su8, su32, su64, sf64, comp_meta)
      if tnid < 0i32 { return tnid }
      su32[43008usize + nid] = tnid as u32
      comp_meta[9usize] = comp_meta[9usize] + 1usize
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_REF, tnid as u32, 0u32)
    }

    // 2. type
    let type_did: i32 = dom_obj_find(dom_id, "type", su8, su32)
    if type_did >= 0i32 {
      let td: usize = type_did as usize
      if td >= 8192usize { return CERR_LIMIT }
      if td < 8192usize {
      let mut mask: u32 = 0u32
      if su8[262144usize + td] == DK_STR {
        mask = type_name_to_bit(su8, U8_STR + (su32[0usize + td] as usize), su32[8192usize + td] as usize)
        if mask == 0u32 { return CERR_SCHEMA }
      } else if su8[262144usize + td] == DK_ARR {
        let ts: usize = su32[0usize + td] as usize
        let tc: usize = su32[8192usize + td] as usize
        if tc == 0usize { return CERR_SCHEMA }
        for i in 0usize..tc {
          let ed: usize = su32[16384usize + ts + i] as usize
          if su8[262144usize + ed] != DK_STR { return CERR_SCHEMA }
          let bit: u32 = type_name_to_bit(su8, U8_STR + (su32[0usize + ed] as usize), su32[8192usize + ed] as usize)
          if bit == 0u32 { return CERR_SCHEMA }
          mask = mask | bit
        }
      } else { return CERR_SCHEMA }
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_TYPE, mask, 0u32)
      }
    }

    // 3. const
    let const_did: i32 = dom_obj_find(dom_id, "const", su8, su32)
    if const_did >= 0i32 {
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_CONST, const_did as u32, 0u32)
    }

    // 4. enum
    let enum_did: i32 = dom_obj_find(dom_id, "enum", su8, su32)
    if enum_did >= 0i32 {
      let ed: usize = enum_did as usize
      if ed < 8192usize {
      if su8[262144usize + ed] != DK_ARR { return CERR_SCHEMA }
      let es: usize = su32[0usize + ed] as usize
      let ec: usize = su32[8192usize + ed] as usize
      let out_es: usize = comp_meta[8usize]
      if out_es + ec > 4096usize { return CERR_LIMIT }
      for i in 0usize..ec { su32[80896usize + out_es + i] = su32[16384usize + es + i] }
      comp_meta[8usize] = out_es + ec
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_ENUM, out_es as u32, ec as u32)
      }
    }

    // 5. Numeric bounds
    let min_did: i32 = dom_obj_find(dom_id, "minimum", su8, su32)
    let exmin_did: i32 = dom_obj_find(dom_id, "exclusiveMinimum", su8, su32)
    let max_did: i32 = dom_obj_find(dom_id, "maximum", su8, su32)
    let exmax_did: i32 = dom_obj_find(dom_id, "exclusiveMaximum", su8, su32)
    if min_did >= 0i32 || exmin_did >= 0i32 || max_did >= 0i32 || exmax_did >= 0i32 {
      let nr: usize = comp_meta[6usize]
      if nr >= 512usize { return CERR_LIMIT }
      if nr < 512usize {
      comp_meta[6usize] = nr + 1usize
      let mut nf: u32 = 0u32
      if min_did >= 0i32 {
        if su8[262144usize + (min_did as usize)] != DK_NUM { return CERR_SCHEMA }
        nf = nf | NF_MIN; sf64[8192usize + nr] = sf64[0usize + (min_did as usize)]
      }
      if exmin_did >= 0i32 {
        if su8[262144usize + (exmin_did as usize)] != DK_NUM { return CERR_SCHEMA }
        nf = nf | NF_EXMIN; sf64[8704usize + nr] = sf64[0usize + (exmin_did as usize)]
      }
      if max_did >= 0i32 {
        if su8[262144usize + (max_did as usize)] != DK_NUM { return CERR_SCHEMA }
        nf = nf | NF_MAX; sf64[9216usize + nr] = sf64[0usize + (max_did as usize)]
      }
      if exmax_did >= 0i32 {
        if su8[262144usize + (exmax_did as usize)] != DK_NUM { return CERR_SCHEMA }
        nf = nf | NF_EXMAX; sf64[9728usize + nr] = sf64[0usize + (exmax_did as usize)]
      }
      su32[76288usize + nr] = nf
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_NUM_BOUNDS, nr as u32, 0u32)
      }
    }

    // 6. String bounds
    let minl_did: i32 = dom_obj_find(dom_id, "minLength", su8, su32)
    let maxl_did: i32 = dom_obj_find(dom_id, "maxLength", su8, su32)
    if minl_did >= 0i32 || maxl_did >= 0i32 {
      let mut mn: u32 = 0u32
      let mut mx: u32 = NO_U32
      if minl_did >= 0i32 {
        let d: usize = minl_did as usize
        if su8[262144usize + d] != DK_NUM || su32[0usize + d] == 0u32 || sf64[0usize + d] < 0.0 { return CERR_SCHEMA }
        mn = sf64[0usize + d] as u32
      }
      if maxl_did >= 0i32 {
        let d: usize = maxl_did as usize
        if su8[262144usize + d] != DK_NUM || su32[0usize + d] == 0u32 || sf64[0usize + d] < 0.0 { return CERR_SCHEMA }
        mx = sf64[0usize + d] as u32
      }
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_STR_BOUNDS, mn, mx)
    }

    // 7. Array keywords
    let mini_did: i32 = dom_obj_find(dom_id, "minItems", su8, su32)
    let maxi_did: i32 = dom_obj_find(dom_id, "maxItems", su8, su32)
    let pref_did: i32 = dom_obj_find(dom_id, "prefixItems", su8, su32)
    let items_did: i32 = dom_obj_find(dom_id, "items", su8, su32)
    if mini_did >= 0i32 || maxi_did >= 0i32 || pref_did >= 0i32 || items_did >= 0i32 {
      let ar: usize = comp_meta[5usize]
      if ar >= 512usize { return CERR_LIMIT }
      if ar < 512usize {
      comp_meta[5usize] = ar + 1usize
      su32[73216usize + ar] = 0u32
      su32[73728usize + ar] = NO_U32
      su32[74240usize + ar] = 0u32
      su32[74752usize + ar] = 0u32
      su32[75264usize + ar] = MODE_TRUE
      su32[75776usize + ar] = NO_U32
      if mini_did >= 0i32 {
        let d: usize = mini_did as usize
        if su8[262144usize + d] != DK_NUM || su32[0usize + d] == 0u32 || sf64[0usize + d] < 0.0 { return CERR_SCHEMA }
        su32[73216usize + ar] = sf64[0usize + d] as u32
      }
      if maxi_did >= 0i32 {
        let d: usize = maxi_did as usize
        if su8[262144usize + d] != DK_NUM || su32[0usize + d] == 0u32 || sf64[0usize + d] < 0.0 { return CERR_SCHEMA }
        su32[73728usize + ar] = sf64[0usize + d] as u32
      }
      if pref_did >= 0i32 {
        let pd: usize = pref_did as usize
        if su8[262144usize + pd] != DK_ARR { return CERR_SCHEMA }
        let ps: usize = su32[0usize + pd] as usize
        let pc: usize = su32[8192usize + pd] as usize
        if pc > 64usize { return CERR_LIMIT }
        let mut tmp_p = alloc<u32>(64usize) in cr
        for i in 0usize..pc {
          let pd_ch: usize = su32[16384usize + ps + i] as usize
          if pd_ch >= 8192usize { return CERR_LIMIT }
          let cn: i32 = compile_dom_node(pd_ch, su8, su32, su64, sf64, comp_meta)
          if cn < 0i32 { return cn }
          tmp_p[i] = cn as u32
        }
        let ss: usize = comp_meta[7usize]
        if ss + pc > 4096usize { return CERR_LIMIT }
        for i in 0usize..pc { su32[76800usize + ss + i] = tmp_p[i] }
        comp_meta[7usize] = ss + pc
        su32[74240usize + ar] = ss as u32
        su32[74752usize + ar] = pc as u32
      }
      if items_did >= 0i32 {
        let idd: usize = items_did as usize
        if idd >= 8192usize { return CERR_LIMIT }
        if su8[262144usize + idd] == DK_BOOL {
          su32[75264usize + ar] = if su32[0usize + idd] == 0u32 { MODE_FALSE } else { MODE_TRUE }
        } else {
          let inid: i32 = compile_dom_node(idd, su8, su32, su64, sf64, comp_meta)
          if inid < 0i32 { return inid }
          su32[75264usize + ar] = MODE_SCHEMA
          su32[75776usize + ar] = inid as u32
        }
      }
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_ARR_CHECK, ar as u32, 0u32)
      }
    }

    // 8. Object keywords
    let req_did: i32 = dom_obj_find(dom_id, "required", su8, su32)
    let props_did: i32 = dom_obj_find(dom_id, "properties", su8, su32)
    let addl_did: i32 = dom_obj_find(dom_id, "additionalProperties", su8, su32)
    if req_did >= 0i32 || props_did >= 0i32 || addl_did >= 0i32 {
      let or: usize = comp_meta[4usize]
      if or >= 512usize { return CERR_LIMIT }
      if or < 512usize {
      comp_meta[4usize] = or + 1usize

      let mut e_kdom = alloc<u32>(128usize) in cr
      let mut e_child = alloc<u32>(128usize) in cr
      let mut e_order = alloc<u32>(128usize) in cr
      let mut e_req = alloc<u32>(128usize) in cr
      let mut ecnt: usize = 0usize

      if props_did >= 0i32 {
        let pd: usize = props_did as usize
        if su8[262144usize + pd] != DK_OBJ { return CERR_SCHEMA }
        let ps: usize = su32[0usize + pd] as usize
        let pc: usize = su32[8192usize + pd] as usize
        for i in 0usize..pc {
          let kid: u32 = su32[16384usize + ps + i * 2usize]
          let vid: usize = su32[16384usize + ps + i * 2usize + 1usize] as usize
          if vid >= 8192usize { return CERR_LIMIT }
          let cn: i32 = compile_dom_node(vid, su8, su32, su64, sf64, comp_meta)
          if cn < 0i32 { return cn }
          if ecnt >= 128usize { return CERR_LIMIT }
          e_kdom[ecnt] = kid; e_child[ecnt] = cn as u32; e_order[ecnt] = i as u32; e_req[ecnt] = NO_U32
          ecnt = ecnt + 1usize
        }
      }

      let mut req_cnt: usize = 0usize
      if req_did >= 0i32 {
        let rd: usize = req_did as usize
        if su8[262144usize + rd] != DK_ARR { return CERR_SCHEMA }
        let rs: usize = su32[0usize + rd] as usize
        let rc: usize = su32[8192usize + rd] as usize
        if rc > 64usize { return CERR_LIMIT }
        for i in 0usize..rc {
          let kdid: usize = su32[16384usize + rs + i] as usize
          if su8[262144usize + kdid] != DK_STR { return CERR_SCHEMA }
          let koff: usize = su32[0usize + kdid] as usize
          let klen: usize = su32[8192usize + kdid] as usize
          let mut found_idx: i32 = -1i32
          for j in 0usize..ecnt {
            let ek: usize = e_kdom[j] as usize
            if bytes_eq_self(su8, U8_STR + (su32[0usize + ek] as usize), su32[8192usize + ek] as usize, U8_STR + koff, klen) {
              found_idx = j as i32; break
            }
          }
          if found_idx >= 0i32 {
            if e_req[found_idx as usize] == NO_U32 {
              e_req[found_idx as usize] = req_cnt as u32
              req_cnt = req_cnt + 1usize
            }
          } else {
            if ecnt >= 128usize { return CERR_LIMIT }
            e_kdom[ecnt] = kdid as u32; e_child[ecnt] = NO_U32; e_order[ecnt] = NO_U32; e_req[ecnt] = req_cnt as u32
            ecnt = ecnt + 1usize; req_cnt = req_cnt + 1usize
          }
        }
      }

      let mut ht_cap: usize = 4usize
      while ht_cap < ecnt * 2usize + 1usize { ht_cap = ht_cap * 2usize }
      let ht_s: usize = comp_meta[3usize]
      let p_base: usize = comp_meta[2usize]
      if ht_s + ht_cap > 8192usize || p_base + ecnt > 2048usize { return CERR_LIMIT }
      for i in 0usize..ht_cap { su32[62464usize + ht_s + i] = NO_U32 }
      let mask: usize = ht_cap - 1usize
      for i in 0usize..ecnt {
        let kd: usize = e_kdom[i] as usize
        let pi: usize = p_base + i
        let kh: u64 = su64[0usize + kd]
        su64[8192usize + pi] = kh
        su32[52224usize + pi] = su32[0usize + kd]
        su32[54272usize + pi] = su32[8192usize + kd]
        su32[56320usize + pi] = e_child[i]
        su32[58368usize + pi] = e_order[i]
        su32[60416usize + pi] = e_req[i]
        let mut slot: usize = (kh as usize) & mask
        while su32[62464usize + ht_s + slot] != NO_U32 { slot = (slot + 1usize) & mask }
        su32[62464usize + ht_s + slot] = pi as u32
      }
      comp_meta[2usize] = p_base + ecnt
      comp_meta[3usize] = ht_s + ht_cap

      su32[70656usize + or] = ht_s as u32
      su32[71168usize + or] = mask as u32
      su32[71680usize + or] = req_cnt as u32
      su64[10240usize + or] = if req_cnt == 0usize { 0u64 } else if req_cnt == 64usize { U64_ALL_ONES } else { (1u64 << (req_cnt as u64)) - 1u64 }
      su32[72192usize + or] = MODE_TRUE
      su32[72704usize + or] = NO_U32

      if addl_did >= 0i32 {
        let ad: usize = addl_did as usize
        if ad >= 8192usize { return CERR_LIMIT }
        if su8[262144usize + ad] == DK_BOOL {
          su32[72192usize + or] = if su32[0usize + ad] == 0u32 { MODE_FALSE } else { MODE_TRUE }
        } else {
          let anid: i32 = compile_dom_node(ad, su8, su32, su64, sf64, comp_meta)
          if anid < 0i32 { return anid }
          su32[72192usize + or] = MODE_SCHEMA
          su32[72704usize + or] = anid as u32
        }
      }
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_OBJ_CHECK, or as u32, 0u32)
      }
    }

    // 9. Combinators: allOf, anyOf, oneOf, not
    let mut tmp = alloc<u32>(64usize) in cr
    for ck in 0usize..3usize {
      let c_did: i32 = if ck == 0usize { dom_obj_find(dom_id, "allOf", su8, su32) }
                       else if ck == 1usize { dom_obj_find(dom_id, "anyOf", su8, su32) }
                       else { dom_obj_find(dom_id, "oneOf", su8, su32) }
      if c_did >= 0i32 {
        let ad: usize = c_did as usize
        if su8[262144usize + ad] != DK_ARR || su32[8192usize + ad] == 0u32 { return CERR_SCHEMA }
        let as_i: usize = su32[0usize + ad] as usize
        let ac: usize = su32[8192usize + ad] as usize
        if ac > 64usize { return CERR_LIMIT }
        for i in 0usize..ac {
          let cd_ch: usize = su32[16384usize + as_i + i] as usize
          if cd_ch >= 8192usize { return CERR_LIMIT }
          let cn: i32 = compile_dom_node(cd_ch, su8, su32, su64, sf64, comp_meta)
          if cn < 0i32 { return cn }
          tmp[i] = cn as u32
        }
        let ss: usize = comp_meta[7usize]
        if ss + ac > 4096usize { return CERR_LIMIT }
        for i in 0usize..ac { su32[76800usize + ss + i] = tmp[i] }
        comp_meta[7usize] = ss + ac
        let comb_op: u8 = if ck == 0usize { OP_ALL_OF } else if ck == 1usize { OP_ANY_OF } else { OP_ONE_OF }
        l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, comb_op, ss as u32, ac as u32)
      }
    }

    let not_did: i32 = dom_obj_find(dom_id, "not", su8, su32)
    if not_did >= 0i32 {
      let nd_u: usize = not_did as usize
      if nd_u >= 8192usize { return CERR_LIMIT }
      let cn: i32 = compile_dom_node(nd_u, su8, su32, su64, sf64, comp_meta)
      if cn < 0i32 { return cn }
      l_cnt = emit_bc(l_op, l_a, l_b, l_cnt, OP_NOT, cn as u32, 0u32)
    }

    let bs: usize = comp_meta[1usize]
    if bs + l_cnt > 4096usize { return CERR_LIMIT }
    for i in 0usize..l_cnt {
      su8[270336usize + bs + i] = l_op[i]
      su32[44032usize + bs + i] = l_a[i]
      su32[48128usize + bs + i] = l_b[i]
    }
    su32[40960usize + nid] = bs as u32
    su32[41984usize + nid] = (bs + l_cnt) as u32
    comp_meta[1usize] = bs + l_cnt
    return nid as i32
  }
  }
  return CERR_LIMIT
}

fn has_direct_ref_cycle(n_nodes: usize, su32: &[u32]) -> bool {
  for start in 0usize..n_nodes {
    let mut cur: u32 = su32[U32_NODE_REF + start]
    let mut steps: usize = 0usize
    while cur != NO_U32 {
      if (cur as usize) == start { return true }
      steps = steps + 1usize
      if steps > n_nodes { return true }
      cur = su32[U32_NODE_REF + (cur as usize)]
    }
  }
  return false
}

fn compile_schema_bytes(
  sbuf: &[u8], slen: usize,
  su8: &mut [u8], su32: &mut [u32], su64: &mut [u64], sf64: &mut [f64],
  comp_meta: &mut [usize],
) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize && su64.len() >= 10752usize && sf64.len() >= 10240usize && comp_meta.len() >= 10usize
{
  if slen > sbuf.len() { return CERR_SYNTAX }
  let mut dom_meta: [usize; 3] = [0usize, 0usize, 0usize]
  let mut dend: [usize; 1] = [0usize]
  let dm_s: &mut [usize] = &mut dom_meta[0..3]
  let de_s: &mut [usize] = &mut dend[0..1]
  if dm_s.len() < 3usize || de_s.len() < 1usize { return CERR_SYNTAX }
  let root_dom: i32 = parse_schema_dom(sbuf, 0usize, slen, 0i32, su8, su32, su64, sf64, dm_s, de_s)
  if root_dom < 0i32 { return CERR_SYNTAX }
  let rdom_u: usize = root_dom as usize
  if rdom_u >= 8192usize { return CERR_LIMIT }
  if skip_ws(sbuf, de_s[0usize], slen) != slen { return CERR_SYNTAX }

  for i in 0usize..dm_s[0usize] { su32[U32_DOM_NODE + i] = NO_U32 }
  for i in 0usize..10usize { comp_meta[i] = 0usize }

  let rn: i32 = compile_dom_node(rdom_u, su8, su32, su64, sf64, comp_meta)
  if rn < 0i32 { return rn }
  if has_direct_ref_cycle(comp_meta[0usize], su32) { return CERR_REF_CYCLE }
  return rn
}

// ============================================================================
// 5. Deep JSON Equality (Live JSON Bytes vs Compiled Schema DOM)
// ============================================================================

fn json_bytes_eq_dom(
  buf: &[u8], pos_in: usize, end: usize, dom_id: usize, depth: i32,
  su8: &[u8], su32: &[u32], sf64: &[f64],
  wu8: &mut [u8], out_end: &mut [usize],
) -> i32
requires end <= buf.len() && su8.len() >= 274432usize && su32.len() >= 84992usize && sf64.len() >= 10240usize && wu8.len() >= 10240usize && out_end.len() >= 1usize && dom_id < 8192usize
{
  if depth > MAX_JSON_DEPTH { return -1i32 }
  let p0: usize = skip_ws(buf, pos_in, end)
  if p0 >= end { return -1i32 }
  let c: u8 = buf[p0]
  let dk: u8 = su8[262144usize + dom_id]

  if c == 110u8 {
    if match_null_lit(buf, p0, end) {
      out_end[0usize] = p0 + 4usize
      return if dk == DK_NULL { 1i32 } else { 0i32 }
    }
    return -1i32
  }
  if c == 116u8 {
    if match_true_lit(buf, p0, end) {
      out_end[0usize] = p0 + 4usize
      return if dk == DK_BOOL && su32[0usize + dom_id] == 1u32 { 1i32 } else { 0i32 }
    }
    return -1i32
  }
  if c == 102u8 {
    if match_false_lit(buf, p0, end) {
      out_end[0usize] = p0 + 5usize
      return if dk == DK_BOOL && su32[0usize + dom_id] == 0u32 { 1i32 } else { 0i32 }
    }
    return -1i32
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    let mut np: [usize; 2] = [0usize, 0usize]
    let mut nf: [f64; 1] = [0.0]
    let np_s: &mut [usize] = &mut np[0..2]
    let nf_s: &mut [f64] = &mut nf[0..1]
    if np_s.len() < 2usize || nf_s.len() < 1usize { return -1i32 }
    if parse_json_number(buf, p0, end, np_s, nf_s) == 0i32 { return -1i32 }
    out_end[0usize] = np_s[0usize]
    if dk != DK_NUM { return 0i32 }
    return if nf_s[0usize] == sf64[0usize + dom_id] { 1i32 } else { 0i32 }
  }
  if c == 34u8 {
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return -1i32 }
    if scan_json_string_swar(buf, p0, end, sout_s) == 0i32 { return -1i32 }
    out_end[0usize] = sout_s[0usize]
    if dk != DK_STR { return 0i32 }
    let d_off: usize = U8_STR + (su32[0usize + dom_id] as usize)
    let d_len: usize = su32[8192usize + dom_id] as usize
    if sout_s[2usize] == 0usize {
      return if bytes_eq(buf, p0 + 1usize, sout_s[0usize] - p0 - 2usize, su8, d_off, d_len) { 1i32 } else { 0i32 }
    }
    let ulen: i32 = unescape_json_string(buf, p0, sout_s[0usize], wu8, WU8_UNESC, WU8_UNESC + 4096usize)
    if ulen < 0i32 { return 0i32 }
    return if bytes_eq(wu8, WU8_UNESC, ulen as usize, su8, d_off, d_len) { 1i32 } else { 0i32 }
  }
  if c == 91u8 {
    if dk != DK_ARR {
      let ve: usize = skip_validate_json(buf, p0, end, depth)
      if ve > end { return -1i32 }
      out_end[0usize] = ve; return 0i32
    }
    let cs: usize = su32[0usize + dom_id] as usize
    let cc: usize = su32[8192usize + dom_id] as usize
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return -1i32 }
    if buf[p] == 93u8 { out_end[0usize] = p + 1usize; return if cc == 0usize { 1i32 } else { 0i32 } }
    let mut idx: usize = 0usize
    let mut eq: i32 = 1i32
    while p < end {
      if eq == 1i32 && idx < cc {
        let mut ce: [usize; 1] = [0usize]
        let ce_s: &mut [usize] = &mut ce[0..1]
        let ch_dom: usize = su32[16384usize + cs + idx] as usize
        if ce_s.len() < 1usize || ch_dom >= 8192usize { return -1i32 }
        let r: i32 = json_bytes_eq_dom(buf, p, end, ch_dom, depth + 1i32, su8, su32, sf64, wu8, ce_s)
        if r < 0i32 { return -1i32 }
        if r == 0i32 { eq = 0i32 }
        p = ce_s[0usize]
      } else {
        eq = 0i32
        p = skip_validate_json(buf, p, end, depth + 1i32)
        if p > end { return -1i32 }
      }
      idx = idx + 1usize
      p = skip_ws(buf, p, end)
      if p >= end { return -1i32 }
      if buf[p] == 93u8 { out_end[0usize] = p + 1usize; return if eq == 1i32 && idx == cc { 1i32 } else { 0i32 } }
      if buf[p] != 44u8 { return -1i32 }
      p = skip_ws(buf, p + 1usize, end)
    }
    return -1i32
  }
  if c == 123u8 {
    if dk != DK_OBJ {
      let ve: usize = skip_validate_json(buf, p0, end, depth)
      if ve > end { return -1i32 }
      out_end[0usize] = ve; return 0i32
    }
    let cs: usize = su32[0usize + dom_id] as usize
    let cc: usize = su32[8192usize + dom_id] as usize
    let mut p: usize = skip_ws(buf, p0 + 1usize, end)
    if p >= end { return -1i32 }
    if buf[p] == 125u8 { out_end[0usize] = p + 1usize; return if cc == 0usize { 1i32 } else { 0i32 } }
    let mut matched_mask: u64 = 0u64
    let mut matched_cnt: usize = 0usize
    let mut eq: i32 = if cc <= 64usize { 1i32 } else { 0i32 }
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return -1i32 }
    while p < end {
      if buf[p] != 34u8 { return -1i32 }
      if scan_json_string_swar(buf, p, end, sout_s) == 0i32 { return -1i32 }
      let ks: usize = p; let ke: usize = sout_s[0usize]; let has_esc: usize = sout_s[2usize]
      p = skip_ws(buf, ke, end)
      if p >= end || buf[p] != 58u8 { return -1i32 }
      let vp: usize = skip_ws(buf, p + 1usize, end)
      if eq == 1i32 {
        let mut found: i32 = -1i32
        if has_esc == 0usize {
          let klen: usize = ke - ks - 2usize
          for j in 0usize..cc {
            let ek: usize = su32[16384usize + cs + j * 2usize] as usize
            if bytes_eq(buf, ks + 1usize, klen, su8, U8_STR + (su32[0usize + ek] as usize), su32[8192usize + ek] as usize) {
              found = j as i32; break
            }
          }
        } else {
          let ulen: i32 = unescape_json_string(buf, ks, ke, wu8, WU8_UNESC, WU8_UNESC + 4096usize)
          if ulen >= 0i32 {
            for j in 0usize..cc {
              let ek: usize = su32[16384usize + cs + j * 2usize] as usize
              if bytes_eq(wu8, WU8_UNESC, ulen as usize, su8, U8_STR + (su32[0usize + ek] as usize), su32[8192usize + ek] as usize) {
                found = j as i32; break
              }
            }
          }
        }
        if found < 0i32 {
          eq = 0i32
          p = skip_validate_json(buf, vp, end, depth + 1i32)
          if p > end { return -1i32 }
        } else {
          let bit: u64 = 1u64 << (found as u64)
          if (matched_mask & bit) == 0u64 { matched_mask = matched_mask | bit; matched_cnt = matched_cnt + 1usize }
          let mut ve: [usize; 1] = [0usize]
          let ve_s: &mut [usize] = &mut ve[0..1]
          let v_dom: usize = su32[16384usize + cs + (found as usize) * 2usize + 1usize] as usize
          if ve_s.len() < 1usize || v_dom >= 8192usize { return -1i32 }
          let r: i32 = json_bytes_eq_dom(buf, vp, end, v_dom, depth + 1i32, su8, su32, sf64, wu8, ve_s)
          if r < 0i32 { return -1i32 }
          if r == 0i32 { eq = 0i32 }
          p = ve_s[0usize]
        }
      } else {
        p = skip_validate_json(buf, vp, end, depth + 1i32)
        if p > end { return -1i32 }
      }
      p = skip_ws(buf, p, end)
      if p >= end { return -1i32 }
      if buf[p] == 125u8 { out_end[0usize] = p + 1usize; return if eq == 1i32 && matched_cnt == cc { 1i32 } else { 0i32 } }
      if buf[p] != 44u8 { return -1i32 }
      p = skip_ws(buf, p + 1usize, end)
    }
    return -1i32
  }
  return -1i32
}

// ============================================================================
// 6. RFC 6901 JSON Pointer Helpers (Inside wu8 Scratch Pool)
// ============================================================================

fn ptr_push_key(wu8: &mut [u8], ptr_len: usize, key_buf: &[u8], k_off: usize, k_len: usize) -> usize
requires wu8.len() >= 10240usize
{
  let mut p: usize = ptr_len
  if p < PTR_CAP { wu8[0usize + p] = 47u8; p = p + 1usize }
  for i in 0usize..k_len {
    let ch: u8 = key_buf[k_off + i]
    if ch == 126u8 {
      if p + 2usize <= PTR_CAP { wu8[0usize + p] = 126u8; wu8[0usize + p + 1usize] = 48u8; p = p + 2usize }
    } else if ch == 47u8 {
      if p + 2usize <= PTR_CAP { wu8[0usize + p] = 126u8; wu8[0usize + p + 1usize] = 49u8; p = p + 2usize }
    } else {
      if p < PTR_CAP { wu8[0usize + p] = ch; p = p + 1usize }
    }
  }
  return p
}

fn ptr_push_key_unesc(wu8: &mut [u8], ptr_len: usize, k_len: usize) -> usize
requires wu8.len() >= 10240usize
{
  let mut p: usize = ptr_len
  if p < PTR_CAP { wu8[0usize + p] = 47u8; p = p + 1usize }
  for i in 0usize..k_len {
    let ch: u8 = wu8[2048usize + i]
    if ch == 126u8 {
      if p + 2usize <= PTR_CAP { wu8[0usize + p] = 126u8; wu8[0usize + p + 1usize] = 48u8; p = p + 2usize }
    } else if ch == 47u8 {
      if p + 2usize <= PTR_CAP { wu8[0usize + p] = 126u8; wu8[0usize + p + 1usize] = 49u8; p = p + 2usize }
    } else {
      if p < PTR_CAP { wu8[0usize + p] = ch; p = p + 1usize }
    }
  }
  return p
}

fn ptr_push_idx(wu8: &mut [u8], ptr_len: usize, idx: usize) -> usize
requires wu8.len() >= 10240usize
{
  let mut p: usize = ptr_len
  if p < PTR_CAP { wu8[0usize + p] = 47u8; p = p + 1usize }
  if idx == 0usize {
    if p < PTR_CAP { wu8[0usize + p] = 48u8; p = p + 1usize }
    return p
  }
  let mut tmp: [u8; 20] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: usize = idx
  while v > 0usize && n < 20usize {
    tmp[n] = (48usize + (v % 10usize)) as u8
    v = v / 10usize; n = n + 1usize
  }
  while n > 0usize {
    n = n - 1usize
    if p < PTR_CAP { wu8[0usize + p] = tmp[n]; p = p + 1usize }
  }
  return p
}

fn save_err_ptr(wu8: &mut [u8], len: usize, wus: &mut [usize])
requires wu8.len() >= 10240usize && wus.len() >= 194usize
{
  let mut n: usize = len
  if n > PTR_CAP { n = PTR_CAP }
  for i in 0usize..n { wu8[1024usize + i] = wu8[0usize + i] }
  wus[0usize] = n
}

// ============================================================================
// 7. Flat Bytecode On-Demand Streaming Validator (11-Arg Register-Friendly Hot Path)
// ============================================================================
// ctx packs: (record_err:1) | (ptr_len:12 << 1) | (active_len:8 << 13) | (json_depth:8 << 21)

#inline
fn pack_ctx(rec: i32, ptr_len: usize, active_len: usize, jdepth: i32) -> u64 {
  return ((rec & 1i32) as u64) | ((ptr_len as u64) << 1u64) | ((active_len as u64) << 13u64) | ((jdepth as u64) << 21u64)
}

fn validate_node(
  nid: usize,
  buf: &[u8],
  pos_in: usize,
  end: usize,
  ctx: u64,
  su8: &[u8],
  su32: &[u32],
  su64: &[u64],
  sf64: &[f64],
  wu8: &mut [u8],
  wus: &mut [usize],
) -> i32
requires end <= buf.len() && su8.len() >= 274432usize && su32.len() >= 84992usize && su64.len() >= 10752usize && sf64.len() >= 10240usize && wu8.len() >= 10240usize && wus.len() >= 194usize && nid < 1024usize
{
  let record_err: i32 = (ctx & 1u64) as i32
  let ptr_len: usize = ((ctx >> 1u64) & 4095u64) as usize
  let active_len: usize = ((ctx >> 13u64) & 255u64) as usize
  let json_depth: i32 = ((ctx >> 21u64) & 255u64) as i32

  if json_depth > MAX_JSON_DEPTH { return ERR_PARSE }
  if end > buf.len() || su8.len() < SU8_TOTAL || su32.len() < SU32_TOTAL || su64.len() < SU64_TOTAL || sf64.len() < SF64_TOTAL || wu8.len() < WU8_TOTAL || wus.len() < WUS_TOTAL {
    return ERR_PARSE
  }
  let p0: usize = skip_ws(buf, pos_in, end)
  if p0 >= end { return ERR_PARSE }

  let bc_s: usize = su32[40960usize + nid] as usize
  let bc_e: usize = su32[41984usize + nid] as usize

  // Identify JSON token class at p0
  let ch0: u8 = buf[p0]
  let mut val_kind: u8 = 255u8
  let mut val_end: usize = end + 1usize
  let mut str_cp_len: usize = 0usize
  let mut str_has_esc: usize = 0usize
  let mut num_val: f64 = 0.0
  let mut num_is_int: usize = 0usize
  let mut bool_val: u32 = 0u32

  if ch0 == 123u8 {
    val_kind = DK_OBJ
  } else if ch0 == 91u8 {
    val_kind = DK_ARR
  } else if ch0 == 34u8 {
    let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
    let sout_s: &mut [usize] = &mut sout[0..3]
    if sout_s.len() < 3usize { return ERR_PARSE }
    if scan_json_string_swar(buf, p0, end, sout_s) == 0i32 { return ERR_PARSE }
    val_kind = DK_STR; val_end = sout_s[0usize]; str_cp_len = sout_s[1usize]; str_has_esc = sout_s[2usize]
  } else if ch0 == 116u8 {
    if match_true_lit(buf, p0, end) {
      val_kind = DK_BOOL; bool_val = 1u32; val_end = p0 + 4usize
    } else { return ERR_PARSE }
  } else if ch0 == 102u8 {
    if match_false_lit(buf, p0, end) {
      val_kind = DK_BOOL; bool_val = 0u32; val_end = p0 + 5usize
    } else { return ERR_PARSE }
  } else if ch0 == 110u8 {
    if match_null_lit(buf, p0, end) {
      val_kind = DK_NULL; val_end = p0 + 4usize
    } else { return ERR_PARSE }
  } else if ch0 == 45u8 || (ch0 >= 48u8 && ch0 <= 57u8) {
    let mut np: [usize; 2] = [0usize, 0usize]
    let mut nf: [f64; 1] = [0.0]
    let np_s: &mut [usize] = &mut np[0..2]
    let nf_s: &mut [f64] = &mut nf[0..1]
    if np_s.len() < 2usize || nf_s.len() < 1usize { return ERR_PARSE }
    if parse_json_number(buf, p0, end, np_s, nf_s) == 0i32 { return ERR_PARSE }
    val_kind = DK_NUM; val_end = np_s[0usize]; num_is_int = np_s[1usize]; num_val = nf_s[0usize]
  } else {
    return ERR_PARSE
  }

  let mut pc: usize = bc_s
  while pc < bc_e {
    let op: u8 = su8[270336usize + pc]
    let a: u32 = su32[44032usize + pc]
    let b: u32 = su32[48128usize + pc]

    if op == OP_FALSE {
      if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
      return ERR_FALSE_SCHEMA
    } else if op == OP_REF {
      // Runtime (target_node, offset) cycle guard only on $ref transitions
      let tnid: usize = a as usize
      if active_len >= MAX_FRAMES {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_REF_CYCLE
      }
      let mut k: usize = active_len
      while k > 0usize {
        k = k - 1usize
        if wus[98usize + k] != p0 { break }
        if wus[2usize + k] == tnid {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_REF_CYCLE
        }
      }
      wus[2usize + active_len] = tnid
      wus[98usize + active_len] = p0
      if tnid >= 1024usize { return ERR_PARSE }
      let rc: i32 = validate_node(
        tnid, buf, p0, end, pack_ctx(record_err, ptr_len, active_len + 1usize, json_depth),
        su8, su32, su64, sf64, wu8, wus
      )
      if rc != ERR_OK { return rc }
      if wus[1usize] <= end { val_end = wus[1usize] }
    } else if op == OP_TYPE {
      let mut ok_t: bool = false
      if val_kind == DK_STR { ok_t = (a & TM_STR) != 0u32 }
      else if val_kind == DK_OBJ { ok_t = (a & TM_OBJ) != 0u32 }
      else if val_kind == DK_NUM { ok_t = ((a & TM_NUM) != 0u32) || (((a & TM_INT) != 0u32) && num_is_int != 0usize) }
      else if val_kind == DK_ARR { ok_t = (a & TM_ARR) != 0u32 }
      else if val_kind == DK_BOOL { ok_t = (a & TM_BOOL) != 0u32 }
      else if val_kind == DK_NULL { ok_t = (a & TM_NULL) != 0u32 }
      if !ok_t {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_TYPE
      }
    } else if op == OP_CONST {
      let did: usize = a as usize
      let dk: u8 = su8[262144usize + did]
      let mut eq_r: i32 = 0i32
      if val_kind == DK_STR && dk == DK_STR && str_has_esc == 0usize {
        eq_r = if bytes_eq(buf, p0 + 1usize, val_end - p0 - 2usize, su8, U8_STR + (su32[0usize + did] as usize), su32[8192usize + did] as usize) { 1i32 } else { 0i32 }
      } else if val_kind == DK_BOOL && dk == DK_BOOL {
        eq_r = if bool_val == su32[0usize + did] { 1i32 } else { 0i32 }
      } else if val_kind == DK_NUM && dk == DK_NUM {
        eq_r = if num_val == sf64[0usize + did] { 1i32 } else { 0i32 }
      } else if val_kind == DK_NULL && dk == DK_NULL {
        eq_r = 1i32
      } else if val_kind == dk || val_kind == DK_OBJ || val_kind == DK_ARR {
        let mut ce: [usize; 1] = [0usize]
        let ce_s: &mut [usize] = &mut ce[0..1]
        if ce_s.len() < 1usize || did >= 8192usize { return ERR_PARSE }
        eq_r = json_bytes_eq_dom(buf, p0, end, did, json_depth, su8, su32, sf64, wu8, ce_s)
        if eq_r < 0i32 { return ERR_PARSE }
        val_end = ce_s[0usize]
      }
      if eq_r == 0i32 {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_CONST
      }
    } else if op == OP_ENUM {
      let es: usize = a as usize
      let ec: usize = b as usize
      let mut matched: bool = false
      let mut shash: u64 = 0u64
      let mut slen_raw: usize = 0usize
      if val_kind == DK_STR && str_has_esc == 0usize {
        slen_raw = val_end - p0 - 2usize
        shash = hash_slice(buf, p0 + 1usize, slen_raw)
      }
      for ei in 0usize..ec {
        let did: usize = su32[80896usize + es + ei] as usize
        let dk: u8 = su8[262144usize + did]
        if dk != val_kind {
          // continue
        } else if val_kind == DK_STR && str_has_esc == 0usize {
          if su64[0usize + did] == shash && bytes_eq(buf, p0 + 1usize, slen_raw, su8, U8_STR + (su32[0usize + did] as usize), su32[8192usize + did] as usize) {
            matched = true; break
          }
        } else if val_kind == DK_BOOL {
          if bool_val == su32[0usize + did] { matched = true; break }
        } else if val_kind == DK_NUM {
          if num_val == sf64[0usize + did] { matched = true; break }
        } else if val_kind == DK_NULL {
          matched = true; break
        } else {
          let mut ce: [usize; 1] = [0usize]
          let ce_s: &mut [usize] = &mut ce[0..1]
          if ce_s.len() < 1usize || did >= 8192usize { return ERR_PARSE }
          let eq_r: i32 = json_bytes_eq_dom(buf, p0, end, did, json_depth, su8, su32, sf64, wu8, ce_s)
          if eq_r < 0i32 { return ERR_PARSE }
          val_end = ce_s[0usize]
          if eq_r == 1i32 { matched = true; break }
        }
      }
      if !matched {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_ENUM
      }
    } else if op == OP_NUM_BOUNDS {
      if val_kind == DK_NUM {
        let nr: usize = a as usize
        let nf: u32 = su32[76288usize + nr]
        if (nf & NF_MIN) != 0u32 && num_val < sf64[8192usize + nr] {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MINIMUM
        }
        if (nf & NF_EXMIN) != 0u32 && num_val <= sf64[8704usize + nr] {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_EX_MINIMUM
        }
        if (nf & NF_MAX) != 0u32 && num_val > sf64[9216usize + nr] {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MAXIMUM
        }
        if (nf & NF_EXMAX) != 0u32 && num_val >= sf64[9728usize + nr] {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_EX_MAXIMUM
        }
      }
    } else if op == OP_STR_BOUNDS {
      if val_kind == DK_STR {
        if str_cp_len < (a as usize) {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MIN_LENGTH
        }
        if b != NO_U32 && str_cp_len > (b as usize) {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MAX_LENGTH
        }
      }
    } else if op == OP_ARR_CHECK {
      if val_kind == DK_ARR {
        let ar: usize = a as usize
        let amin: usize = su32[73216usize + ar] as usize
        let amax: u32 = su32[73728usize + ar]
        let pref_s: usize = su32[74240usize + ar] as usize
        let pref_c: usize = su32[74752usize + ar] as usize
        let imode: u32 = su32[75264usize + ar]
        let inid: usize = su32[75776usize + ar] as usize

        let mut p: usize = skip_ws(buf, p0 + 1usize, end)
        if p >= end { return ERR_PARSE }
        let mut cnt: usize = 0usize
        let mut first_err: i32 = ERR_OK

        if buf[p] == 93u8 {
          val_end = p + 1usize
        } else {
          while p < end {
            if record_err == 0i32 && amax != NO_U32 && cnt >= (amax as usize) { return ERR_MAX_ITEMS }
            let mut has_child: bool = false
            let mut cnid: usize = 0usize
            let mut item_false: bool = false
            if cnt < pref_c { has_child = true; cnid = su32[76800usize + pref_s + cnt] as usize }
            else if imode == MODE_SCHEMA { has_child = true; cnid = inid }
            else if imode == MODE_FALSE { item_false = true }

            if item_false {
              let ve: usize = skip_validate_json(buf, p, end, json_depth + 1i32)
              if ve > end { return ERR_PARSE }
              if record_err == 0i32 { return ERR_FALSE_SCHEMA }
              if first_err == ERR_OK {
                first_err = ERR_FALSE_SCHEMA
                let np_len: usize = ptr_push_idx(wu8, ptr_len, cnt)
                save_err_ptr(wu8, np_len, wus)
              }
              p = ve
            } else if has_child {
              if cnid >= 1024usize { return ERR_PARSE }
              let rec_c: i32 = if record_err != 0i32 && first_err == ERR_OK { 1i32 } else { 0i32 }
              let cptr_len: usize = if rec_c != 0i32 { ptr_push_idx(wu8, ptr_len, cnt) } else { ptr_len }
              let rc: i32 = validate_node(
                cnid, buf, p, end, pack_ctx(rec_c, cptr_len, active_len, json_depth + 1i32),
                su8, su32, su64, sf64, wu8, wus
              )
              if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
              if rc != ERR_OK {
                if record_err == 0i32 { return rc }
                if first_err == ERR_OK { first_err = rc }
                let ve: usize = skip_validate_json(buf, p, end, json_depth + 1i32)
                if ve > end { return ERR_PARSE }
                p = ve
              } else {
                let ce: usize = wus[1usize]
                if ce <= end { p = ce } else {
                  let ve: usize = skip_validate_json(buf, p, end, json_depth + 1i32)
                  if ve > end { return ERR_PARSE }
                  p = ve
                }
              }
            } else {
              let ve: usize = skip_validate_json(buf, p, end, json_depth + 1i32)
              if ve > end { return ERR_PARSE }
              p = ve
            }

            cnt = cnt + 1usize
            p = skip_ws(buf, p, end)
            if p >= end { return ERR_PARSE }
            if buf[p] == 93u8 { val_end = p + 1usize; break }
            if buf[p] != 44u8 { return ERR_PARSE }
            p = skip_ws(buf, p + 1usize, end)
            if p >= end { return ERR_PARSE }
          }
        }
        if cnt < amin {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MIN_ITEMS
        }
        if amax != NO_U32 && cnt > (amax as usize) {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_MAX_ITEMS
        }
        if first_err != ERR_OK { return first_err }
      }
    } else if op == OP_OBJ_CHECK {
      if val_kind == DK_OBJ {
        let or: usize = a as usize
        let ht_s: usize = su32[70656usize + or] as usize
        let ht_m: usize = su32[71168usize + or] as usize
        let req_mask: u64 = su64[10240usize + or]
        let amode: u32 = su32[72192usize + or]
        let anid: usize = su32[72704usize + or] as usize

        let mut p: usize = skip_ws(buf, p0 + 1usize, end)
        if p >= end { return ERR_PARSE }
        let mut seen_req: u64 = 0u64

        let mut best_perr: i32 = ERR_OK
        let mut best_pord: u32 = NO_U32
        let mut best_aerr: i32 = ERR_OK
        let mut best_aklen: usize = 0usize
        let akey_base: usize = WU8_AKEY + ((json_depth as usize) * 64usize)

        if buf[p] == 125u8 {
          val_end = p + 1usize
        } else {
          let mut sout: [usize; 3] = [0usize, 0usize, 0usize]
          let sout_s: &mut [usize] = &mut sout[0..3]
          if sout_s.len() < 3usize { return ERR_PARSE }
          while p < end {
            if buf[p] != 34u8 { return ERR_PARSE }
            if scan_json_string_swar(buf, p, end, sout_s) == 0i32 { return ERR_PARSE }
            let ks: usize = p; let ke: usize = sout_s[0usize]; let khas_esc: usize = sout_s[2usize]
            p = skip_ws(buf, ke, end)
            if p >= end || buf[p] != 58u8 { return ERR_PARSE }
            let vp: usize = skip_ws(buf, p + 1usize, end)

            let mut k_off: usize = ks + 1usize
            let mut k_len: usize = ke - ks - 2usize
            let mut k_in_unesc: bool = false
            let mut kh: u64 = 0u64
            if khas_esc == 0usize {
              kh = hash_slice(buf, k_off, k_len)
            } else {
              let ulen: i32 = unescape_json_string(buf, ks, ke, wu8, WU8_UNESC, WU8_UNESC + 4096usize)
              if ulen < 0i32 { return ERR_PARSE }
              k_off = WU8_UNESC; k_len = ulen as usize; k_in_unesc = true
              kh = hash_slice(wu8, WU8_UNESC, k_len)
            }

            let mut slot: usize = (kh as usize) & ht_m
            let mut found_pi: u32 = NO_U32
            while true {
              let cand: u32 = su32[62464usize + ht_s + slot]
              if cand == NO_U32 { break }
              let ci: usize = cand as usize
              if su64[8192usize + ci] == kh {
                let po: usize = U8_STR + (su32[52224usize + ci] as usize)
                let pl: usize = su32[54272usize + ci] as usize
                let eq_k: bool = if k_in_unesc { bytes_eq(wu8, WU8_UNESC, k_len, su8, po, pl) }
                                 else { bytes_eq(buf, k_off, k_len, su8, po, pl) }
                if eq_k { found_pi = cand; break }
              }
              slot = (slot + 1usize) & ht_m
            }

            let mut prop_cnid: u32 = NO_U32
            let mut pord: u32 = NO_U32
            if found_pi != NO_U32 {
              let fi: usize = found_pi as usize
              let ridx: u32 = su32[60416usize + fi]
              if ridx != NO_U32 { seen_req = seen_req | (1u64 << (ridx as u64)) }
              prop_cnid = su32[56320usize + fi]
              pord = su32[58368usize + fi]
            }

            if prop_cnid != NO_U32 {
              let p_cnid_u: usize = prop_cnid as usize
              if p_cnid_u >= 1024usize { return ERR_PARSE }
              let rec_c: i32 = if record_err != 0i32 && (best_perr == ERR_OK || pord < best_pord) { 1i32 } else { 0i32 }
              let cptr_len: usize = if rec_c != 0i32 {
                if k_in_unesc { ptr_push_key_unesc(wu8, ptr_len, k_len) }
                else { ptr_push_key(wu8, ptr_len, buf, k_off, k_len) }
              } else { ptr_len }
              let rc: i32 = validate_node(
                p_cnid_u, buf, vp, end, pack_ctx(rec_c, cptr_len, active_len, json_depth + 1i32),
                su8, su32, su64, sf64, wu8, wus
              )
              if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
              if rc != ERR_OK {
                if record_err == 0i32 { return rc }
                if best_perr == ERR_OK || pord < best_pord { best_perr = rc; best_pord = pord }
                let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                if ve > end { return ERR_PARSE }
                p = ve
              } else {
                let ce: usize = wus[1usize]
                if ce <= end { p = ce } else {
                  let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                  if ve > end { return ERR_PARSE }
                  p = ve
                }
              }
            } else {
              if amode == MODE_FALSE {
                let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                if ve > end { return ERR_PARSE }
                if record_err == 0i32 { return ERR_ADDL_PROPS }
                if best_perr == ERR_OK {
                  let kcmp: i32 = if best_aerr == ERR_OK { -1i32 } else if k_in_unesc {
                    bytes_cmp_self(wu8, WU8_UNESC, k_len, akey_base, best_aklen)
                  } else {
                    bytes_cmp(buf, k_off, k_len, wu8, akey_base, best_aklen)
                  }
                  if kcmp < 0i32 {
                    best_aerr = ERR_ADDL_PROPS
                    best_aklen = if k_len <= 64usize { k_len } else { 64usize }
                    for bi in 0usize..best_aklen {
                      wu8[akey_base + bi] = if k_in_unesc { wu8[2048usize + bi] } else { buf[k_off + bi] }
                    }
                    let np_len: usize = if k_in_unesc { ptr_push_key_unesc(wu8, ptr_len, k_len) }
                                        else { ptr_push_key(wu8, ptr_len, buf, k_off, k_len) }
                    save_err_ptr(wu8, np_len, wus)
                  }
                }
                p = ve
              } else if amode == MODE_SCHEMA {
                if anid >= 1024usize { return ERR_PARSE }
                let kcmp: i32 = if best_perr != ERR_OK { 1i32 } else if best_aerr == ERR_OK { -1i32 } else if k_in_unesc {
                  bytes_cmp_self(wu8, WU8_UNESC, k_len, akey_base, best_aklen)
                } else {
                  bytes_cmp(buf, k_off, k_len, wu8, akey_base, best_aklen)
                }
                let rec_a: i32 = if record_err != 0i32 && best_perr == ERR_OK && kcmp < 0i32 { 1i32 } else { 0i32 }
                let cptr_len: usize = if rec_a != 0i32 {
                  if k_in_unesc { ptr_push_key_unesc(wu8, ptr_len, k_len) }
                  else { ptr_push_key(wu8, ptr_len, buf, k_off, k_len) }
                } else { ptr_len }
                let rc: i32 = validate_node(
                  anid, buf, vp, end, pack_ctx(rec_a, cptr_len, active_len, json_depth + 1i32),
                  su8, su32, su64, sf64, wu8, wus
                )
                if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
                if rc != ERR_OK {
                  if record_err == 0i32 { return rc }
                  if rec_a != 0i32 {
                    best_aerr = rc
                    best_aklen = if k_len <= 64usize { k_len } else { 64usize }
                    for bi in 0usize..best_aklen {
                      wu8[akey_base + bi] = if k_in_unesc { wu8[2048usize + bi] } else { buf[k_off + bi] }
                    }
                  }
                  let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                  if ve > end { return ERR_PARSE }
                  p = ve
                } else {
                  let ce: usize = wus[1usize]
                  if ce <= end { p = ce } else {
                    let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                    if ve > end { return ERR_PARSE }
                    p = ve
                  }
                }
              } else {
                // Fast inline skip for string values when amode == MODE_TRUE
                if vp < end && buf[vp] == 34u8 {
                  if scan_json_string_swar(buf, vp, end, sout_s) == 0i32 { return ERR_PARSE }
                  p = sout_s[0usize]
                } else {
                  let ve: usize = skip_validate_json(buf, vp, end, json_depth + 1i32)
                  if ve > end { return ERR_PARSE }
                  p = ve
                }
              }
            }

            p = skip_ws(buf, p, end)
            if p >= end { return ERR_PARSE }
            if buf[p] == 125u8 { val_end = p + 1usize; break }
            if buf[p] != 44u8 { return ERR_PARSE }
            p = skip_ws(buf, p + 1usize, end)
            if p >= end { return ERR_PARSE }
          }
        }

        if (seen_req & req_mask) != req_mask {
          if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
          return ERR_REQUIRED
        }
        if best_perr != ERR_OK { return best_perr }
        if best_aerr != ERR_OK { return best_aerr }
      }
    } else if op == OP_ALL_OF {
      let ss: usize = a as usize; let sc: usize = b as usize
      for si in 0usize..sc {
        let snid: usize = su32[76800usize + ss + si] as usize
        if snid >= 1024usize { return ERR_PARSE }
        let rc: i32 = validate_node(snid, buf, p0, end, ctx, su8, su32, su64, sf64, wu8, wus)
        if rc != ERR_OK { return rc }
        if wus[1usize] <= end { val_end = wus[1usize] }
      }
    } else if op == OP_ANY_OF {
      let ss: usize = a as usize; let sc: usize = b as usize
      let mut any_ok: bool = false
      let spec_ctx: u64 = pack_ctx(0i32, ptr_len, active_len, json_depth)
      for si in 0usize..sc {
        let snid: usize = su32[76800usize + ss + si] as usize
        if snid >= 1024usize { return ERR_PARSE }
        let rc: i32 = validate_node(snid, buf, p0, end, spec_ctx, su8, su32, su64, sf64, wu8, wus)
        if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
        if rc == ERR_OK {
          any_ok = true
          if wus[1usize] <= end { val_end = wus[1usize] }
          break
        }
      }
      if !any_ok {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_ANY_OF
      }
    } else if op == OP_ONE_OF {
      let ss: usize = a as usize; let sc: usize = b as usize
      let mut hits: i32 = 0i32
      let spec_ctx: u64 = pack_ctx(0i32, ptr_len, active_len, json_depth)
      for si in 0usize..sc {
        let snid: usize = su32[76800usize + ss + si] as usize
        if snid >= 1024usize { return ERR_PARSE }
        let rc: i32 = validate_node(snid, buf, p0, end, spec_ctx, su8, su32, su64, sf64, wu8, wus)
        if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
        if rc == ERR_OK {
          hits = hits + 1i32
          if wus[1usize] <= end { val_end = wus[1usize] }
          if hits >= 2i32 { break }
        }
      }
      if hits != 1i32 {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_ONE_OF
      }
    } else if op == OP_NOT {
      let spec_ctx: u64 = pack_ctx(0i32, ptr_len, active_len, json_depth)
      let nnid: usize = a as usize
      if nnid >= 1024usize { return ERR_PARSE }
      let rc: i32 = validate_node(nnid, buf, p0, end, spec_ctx, su8, su32, su64, sf64, wu8, wus)
      if rc == ERR_PARSE || rc == ERR_REF_CYCLE { return rc }
      if rc == ERR_OK {
        if record_err != 0i32 { save_err_ptr(wu8, ptr_len, wus) }
        return ERR_NOT
      }
    }
    pc = pc + 1usize
  }

  wus[1usize] = val_end
  return ERR_OK
}

fn validate_document(
  root_nid: usize, buf: &[u8], start: usize, end: usize,
  su8: &[u8], su32: &[u32], su64: &[u64], sf64: &[f64],
  wu8: &mut [u8], wus: &mut [usize],
) -> i32
requires su8.len() >= 274432usize && su32.len() >= 84992usize && su64.len() >= 10752usize && sf64.len() >= 10240usize && wu8.len() >= 10240usize && wus.len() >= 194usize && root_nid < 1024usize
{
  if end > buf.len() { return ERR_PARSE }
  wus[0usize] = 0usize
  wus[1usize] = end + 1usize
  let p0: usize = skip_ws(buf, start, end)
  if p0 >= end { return ERR_PARSE }
  let rc: i32 = validate_node(root_nid, buf, p0, end, pack_ctx(1i32, 0usize, 0usize, 0i32), su8, su32, su64, sf64, wu8, wus)
  if rc == ERR_OK {
    let mut final_end: usize = wus[1usize]
    if final_end > end {
      final_end = skip_validate_json(buf, p0, end, 0i32)
      if final_end > end { wus[0usize] = 0usize; return ERR_PARSE }
    }
    if skip_ws(buf, final_end, end) != end { wus[0usize] = 0usize; return ERR_PARSE }
    return ERR_OK
  }
  if rc == ERR_PARSE { wus[0usize] = 0usize; return ERR_PARSE }
  if rc == ERR_REF_CYCLE { return ERR_REF_CYCLE }
  if !verify_valid_json_doc(buf, start, end) { wus[0usize] = 0usize; return ERR_PARSE }
  return rc
}

// ============================================================================
// 8. Realistic AI Agent Tool-Call Corpus Generator (Pure Phase, Deterministic)
// ============================================================================

fn xorshift64(st: &mut [u64]) -> u64 {
  let mut x: u64 = st[0usize]
  x = x ^ (x << 13u64); x = x ^ (x >> 7u64); x = x ^ (x << 17u64)
  st[0usize] = x
  return wrapping_mul(x, 2685821657736338717u64)
}

fn buf_push_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..n {
    if p < dst.len() { dst[p] = str_byte(s, i); p = p + 1usize }
  }
  return p
}

fn buf_push_u64(dst: &mut [u8], pos: usize, v_in: u64) -> usize {
  if v_in == 0u64 {
    if pos < dst.len() { dst[pos] = 48u8; return pos + 1usize }
    return pos
  }
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  while v > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (v % 10u64)) as u8; v = v / 10u64; n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize {
    n = n - 1usize
    if p < dst.len() { dst[p] = tmp[n]; p = p + 1usize }
  }
  return p
}

fn get_tool_call_schema_str() -> str {
  return "{\"$defs\":{\"NonEmptyId\":{\"type\":\"string\",\"minLength\":4,\"maxLength\":64},\"Meta\":{\"type\":\"object\",\"properties\":{\"priority\":{\"enum\":[\"low\",\"normal\",\"high\",\"urgent\"]},\"retries\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":5},\"timeout_ms\":{\"type\":\"number\",\"exclusiveMinimum\":0,\"exclusiveMaximum\":60000}},\"additionalProperties\":false},\"CoordPair\":{\"type\":\"array\",\"prefixItems\":[{\"type\":\"number\",\"minimum\":-90,\"maximum\":90},{\"type\":\"number\",\"minimum\":-180,\"maximum\":180}],\"items\":{\"type\":\"string\",\"maxLength\":32},\"minItems\":2,\"maxItems\":4},\"SearchArgs\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":200},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":100},\"filters\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":48},\"minItems\":0,\"maxItems\":8},\"safe_mode\":{\"type\":\"boolean\"},\"location\":{\"$ref\":\"#/$defs/CoordPair\"}},\"required\":[\"query\"],\"additionalProperties\":false},\"SqlArgs\":{\"type\":\"object\",\"properties\":{\"sql\":{\"type\":\"string\",\"minLength\":6,\"maxLength\":500},\"read_only\":{\"const\":true},\"params\":{\"type\":\"array\",\"maxItems\":16,\"items\":{\"anyOf\":[{\"type\":\"string\"},{\"type\":\"number\"},{\"type\":\"boolean\"},{\"type\":\"null\"}]}}},\"required\":[\"sql\",\"read_only\"],\"additionalProperties\":false},\"FileWriteArgs\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":256,\"not\":{\"enum\":[\"/etc/passwd\",\"/etc/shadow\",\"/root/.ssh/id_rsa\"]}},\"content\":{\"type\":\"string\",\"maxLength\":4096},\"mode\":{\"enum\":[\"create\",\"overwrite\",\"append\"]}},\"required\":[\"path\",\"content\"],\"additionalProperties\":false},\"TreeNode\":{\"type\":\"object\",\"properties\":{\"label\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":32},\"children\":{\"type\":\"array\",\"maxItems\":4,\"items\":{\"$ref\":\"#/$defs/TreeNode\"}}},\"required\":[\"label\"],\"additionalProperties\":false}},\"type\":\"object\",\"properties\":{\"id\":{\"$ref\":\"#/$defs/NonEmptyId\"},\"tool\":{\"enum\":[\"web_search\",\"sql_query\",\"file_write\",\"plan_tree\"]},\"arguments\":{\"type\":\"object\"},\"meta\":{\"$ref\":\"#/$defs/Meta\"}},\"required\":[\"id\",\"tool\",\"arguments\"],\"additionalProperties\":false,\"oneOf\":[{\"properties\":{\"tool\":{\"const\":\"web_search\"},\"arguments\":{\"$ref\":\"#/$defs/SearchArgs\"}}},{\"properties\":{\"tool\":{\"const\":\"sql_query\"},\"arguments\":{\"$ref\":\"#/$defs/SqlArgs\"}}},{\"properties\":{\"tool\":{\"const\":\"file_write\"},\"arguments\":{\"$ref\":\"#/$defs/FileWriteArgs\"}}},{\"properties\":{\"tool\":{\"const\":\"plan_tree\"},\"arguments\":{\"$ref\":\"#/$defs/TreeNode\"}}}]}"
}

fn gen_corpus_files(out_dir_buf: &[u8], out_dir_len: usize, count: usize, seed: u64, color_on: i32) -> i32 {
  region r {
    let mut obuf = alloc<u8>(4096usize) in r
    let mut opos = alloc<usize>(1usize) in r
    opos[0usize] = 0usize

    let mut spath = alloc<u8>(out_dir_len + 64usize) in r
    for i in 0usize..out_dir_len { spath[i] = out_dir_buf[i] }
    let sp_len: usize = buf_push_str(spath, out_dir_len, "/tool_call_schema.json")
    let schema_s: str = get_tool_call_schema_str()
    let mut sbytes = alloc<u8>(schema_s.len()) in r
    for i in 0usize..schema_s.len() { sbytes[i] = str_byte(schema_s, i) }
    let w1: i64 = write_bytes(bytes_to_str(spath, sp_len), &sbytes[0..schema_s.len()])
    if w1 < 0i64 { stderr_str("ERR: cannot write tool_call_schema.json\n"); return 2i32 }

    let mut cpath = alloc<u8>(out_dir_len + 64usize) in r
    for i in 0usize..out_dir_len { cpath[i] = out_dir_buf[i] }
    let cp_len: usize = buf_push_str(cpath, out_dir_len, "/corpus.ndjson")

    let cap: usize = count * 300usize + 65536usize
    let mut cbuf = alloc<u8>(cap) in r
    let mut pos: usize = 0usize
    let mut rng: [u64; 1] = [if seed == 0u64 { 88172645463325252u64 } else { seed }]

    for i in 0usize..count {
      let r0: u64 = xorshift64(&mut rng[0..1])
      let r1: u64 = xorshift64(&mut rng[0..1])
      let roll: u64 = r0 % 100u64
      let tool_k: u64 = r1 & 3u64
      let prio_k: u64 = (r1 >> 2u64) & 3u64
      let prio_s: str = if prio_k == 0u64 { "low" } else if prio_k == 1u64 { "normal" } else if prio_k == 2u64 { "high" } else { "urgent" }
      let retries: u64 = (r1 >> 4u64) % 6u64
      let timeout: u64 = 100u64 + ((r1 >> 8u64) % 50000u64)

      if roll < 70u64 {
        pos = buf_push_str(cbuf, pos, "{\"id\":\"call_")
        pos = buf_push_u64(cbuf, pos, i as u64)
        if tool_k == 0u64 {
          pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"phase compiler bench ")
          pos = buf_push_u64(cbuf, pos, (r0 >> 8u64) % 1000u64)
          pos = buf_push_str(cbuf, pos, "\",\"limit\":")
          pos = buf_push_u64(cbuf, pos, 1u64 + ((r0 >> 16u64) % 100u64))
          pos = buf_push_str(cbuf, pos, ",\"filters\":[\"docs\",\"2026\"],\"safe_mode\":true,\"location\":[37.77,-122.41,\"us-west\"]},\"meta\":{\"priority\":\"")
          pos = buf_push_str(cbuf, pos, prio_s)
          pos = buf_push_str(cbuf, pos, "\",\"retries\":")
          pos = buf_push_u64(cbuf, pos, retries)
          pos = buf_push_str(cbuf, pos, ",\"timeout_ms\":")
          pos = buf_push_u64(cbuf, pos, timeout)
          pos = buf_push_str(cbuf, pos, "}}\n")
        } else if tool_k == 1u64 {
          pos = buf_push_str(cbuf, pos, "\",\"tool\":\"sql_query\",\"arguments\":{\"sql\":\"SELECT id,score FROM runs WHERE seed = ? LIMIT 10\",\"read_only\":true,\"params\":[\"run_")
          pos = buf_push_u64(cbuf, pos, i as u64)
          pos = buf_push_str(cbuf, pos, "\",42,true,null]},\"meta\":{\"priority\":\"")
          pos = buf_push_str(cbuf, pos, prio_s)
          pos = buf_push_str(cbuf, pos, "\",\"retries\":")
          pos = buf_push_u64(cbuf, pos, retries)
          pos = buf_push_str(cbuf, pos, ",\"timeout_ms\":")
          pos = buf_push_u64(cbuf, pos, timeout)
          pos = buf_push_str(cbuf, pos, ".5}}\n")
        } else if tool_k == 2u64 {
          pos = buf_push_str(cbuf, pos, "\",\"tool\":\"file_write\",\"arguments\":{\"path\":\"/workspace/out_")
          pos = buf_push_u64(cbuf, pos, i as u64)
          pos = buf_push_str(cbuf, pos, ".txt\",\"content\":\"hello\\nworld\\t")
          pos = buf_push_u64(cbuf, pos, (r0 >> 12u64) % 9999u64)
          pos = buf_push_str(cbuf, pos, "\",\"mode\":\"overwrite\"},\"meta\":{\"priority\":\"")
          pos = buf_push_str(cbuf, pos, prio_s)
          pos = buf_push_str(cbuf, pos, "\",\"retries\":")
          pos = buf_push_u64(cbuf, pos, retries)
          pos = buf_push_str(cbuf, pos, ",\"timeout_ms\":")
          pos = buf_push_u64(cbuf, pos, timeout)
          pos = buf_push_str(cbuf, pos, "}}\n")
        } else {
          pos = buf_push_str(cbuf, pos, "\",\"tool\":\"plan_tree\",\"arguments\":{\"label\":\"root\",\"children\":[{\"label\":\"compile\",\"children\":[{\"label\":\"ir\"},{\"label\":\"opt\"}]},{\"label\":\"verify\"}]}}\n")
        }
      } else {
        let bad_k: u64 = (roll - 70u64) % 15u64
        if bad_k == 0u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\"}\n")
        } else if bad_k == 1u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"x1\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"}}\n")
        } else if bad_k == 2u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"shell_exec\",\"arguments\":{\"cmd\":\"rm\"}}\n")
        } else if bad_k == 3u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"},\"rogue\":1}\n")
        } else if bad_k == 4u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"},\"meta\":{\"priority\":\"high\",\"timeout_ms\":0}}\n")
        } else if bad_k == 5u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"},\"meta\":{\"retries\":6}}\n")
        } else if bad_k == 6u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"},\"meta\":{\"retries\":true}}\n")
        } else if bad_k == 7u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"sql_query\",\"arguments\":{\"sql\":\"DROP TABLE users\",\"read_only\":false}}\n")
        } else if bad_k == 8u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"file_write\",\"arguments\":{\"path\":\"/etc/passwd\",\"content\":\"x\"}}\n")
        } else if bad_k == 9u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"map\",\"location\":[95.0,10.0]}}\n")
        } else if bad_k == 10u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"fast\",\"limit\":1.5}}\n")
        } else if bad_k == 11u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"plan_tree\",\"arguments\":{\"label\":\"r\",\"children\":[{\"label\":\"\"}]}}\n")
        } else if bad_k == 12u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"cut\n")
        } else if bad_k == 13u64 {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\",}}\n")
        } else {
          pos = buf_push_str(cbuf, pos, "{\"id\":\"call_"); pos = buf_push_u64(cbuf, pos, i as u64); pos = buf_push_str(cbuf, pos, "\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\",\"limit\":01}}\n")
        }
      }
    }

    let w2: i64 = write_bytes(bytes_to_str(cpath, cp_len), &cbuf[0..pos])
    if w2 < 0i64 { stderr_str("ERR: cannot write corpus.ndjson\n"); return 2i32 }

    c_purple(obuf, opos, color_on)
    out_str(obuf, opos, "phase_jsonschema gen: ")
    out_ansi_reset(obuf, opos, color_on)
    out_str(obuf, opos, "wrote ")
    out_u64(obuf, opos, count as u64)
    out_str(obuf, opos, " payloads (")
    out_u64(obuf, opos, pos as u64)
    out_str(obuf, opos, " bytes, seed=")
    out_u64(obuf, opos, seed)
    out_str(obuf, opos, ") -> ")
    out_slice(obuf, opos, cpath, 0usize, cp_len)
    out_byte(obuf, opos, 10u8)
    out_flush(obuf, opos)
    return 0i32
  }
}

// ============================================================================
// 9. Self-Test Suite & Demo
// ============================================================================

fn check_case(
  schema_s: str, payload_s: str, expect_compile: i32, expect_err: i32, expect_ptr: str,
  su8: &mut [u8], su32: &mut [u32], su64: &mut [u64], sf64: &mut [f64],
  comp_meta: &mut [usize], wu8: &mut [u8], wus: &mut [usize],
  sbuf: &mut [u8], pbuf: &mut [u8],
) -> i32 {
  if su8.len() < 274432usize || su32.len() < 84992usize || su64.len() < 10752usize || sf64.len() < 10240usize || comp_meta.len() < 10usize || wu8.len() < 10240usize || wus.len() < 194usize {
    return 0i32
  }
  let slen: usize = schema_s.len()
  for i in 0usize..slen { sbuf[i] = str_byte(schema_s, i) }
  let rn: i32 = compile_schema_bytes(sbuf, slen, su8, su32, su64, sf64, comp_meta)
  if expect_compile < 0i32 { return if rn == expect_compile { 1i32 } else { 0i32 } }
  if rn < 0i32 { return 0i32 }
  let rn_u: usize = rn as usize
  if rn_u >= 1024usize { return 0i32 }
  let plen: usize = payload_s.len()
  for i in 0usize..plen { pbuf[i] = str_byte(payload_s, i) }
  let rc: i32 = validate_document(rn_u, pbuf, 0usize, plen, su8, su32, su64, sf64, wu8, wus)
  if rc != expect_err { return 0i32 }
  if expect_err != ERR_OK {
    if !slice_eq_str(wu8, WU8_EPTR, wus[0usize], expect_ptr) { return 0i32 }
  }
  return 1i32
}

fn run_selftest(color_on: i32) -> i32 {
  region r {
    let mut su8 = alloc<u8>(SU8_TOTAL) in r
    let mut su32 = alloc<u32>(SU32_TOTAL) in r
    let mut su64 = alloc<u64>(SU64_TOTAL) in r
    let mut sf64 = alloc<f64>(SF64_TOTAL) in r
    let mut comp_meta = alloc<usize>(10usize) in r
    let mut wu8 = alloc<u8>(WU8_TOTAL) in r
    let mut wus = alloc<usize>(WUS_TOTAL) in r
    let mut sbuf = alloc<u8>(8192usize) in r
    let mut pbuf = alloc<u8>(8192usize) in r
    let mut obuf = alloc<u8>(4096usize) in r
    let mut opos = alloc<usize>(1usize) in r
    opos[0usize] = 0usize

    let mut pass: i32 = 0i32
    let mut total: i32 = 0i32

    total = total + 1i32; pass = pass + check_case("true", "{\"a\":1}", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("false", "123", 0i32, ERR_FALSE_SCHEMA, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"integer\"}", "1.0", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"integer\"}", "true", 0i32, ERR_TYPE, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":[\"string\",\"null\"]}", "null", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"$ref\":\"#\"}", "{}", CERR_REF_CYCLE, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"$defs\":{\"A\":{\"$ref\":\"#/$defs/B\"},\"B\":{\"$ref\":\"#/$defs/A\"}},\"$ref\":\"#/$defs/A\"}", "1", CERR_REF_CYCLE, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"$defs\":{\"Loop\":{\"allOf\":[{\"$ref\":\"#/$defs/Loop\"}]}},\"$ref\":\"#/$defs/Loop\"}", "{}", 0i32, ERR_REF_CYCLE, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"$defs\":{\"N\":{\"type\":\"object\",\"properties\":{\"v\":{\"type\":\"integer\"},\"c\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/N\"}}},\"required\":[\"v\"]}},\"$ref\":\"#/$defs/N\"}", "{\"v\":1,\"c\":[{\"v\":2,\"c\":[{\"v\":\"bad\"}]}]}", 0i32, ERR_TYPE, "/c/0/c/0/v", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"object\",\"properties\":{\"a/b~c\":{\"type\":\"integer\"}}}", "{\"a/b~c\":\"nope\"}", 0i32, ERR_TYPE, "/a~1b~0c", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"string\",\"minLength\":1,\"maxLength\":1}", "\"\\uD83D\\uDE80\"", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"const\":{\"a\":1,\"b\":[true,null]}}", "{\"b\":[true,null],\"a\":1.0}", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"enum\":[1,2]}", "true", 0i32, ERR_ENUM, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"array\",\"prefixItems\":[{\"type\":\"string\"},{\"type\":\"integer\"}],\"items\":false}", "[\"ok\",7,\"extra\"]", 0i32, ERR_FALSE_SCHEMA, "/2", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"integer\"}}}", "{\"a\":\"bad\",\"b\":[1,2", 0i32, ERR_PARSE, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"oneOf\":[{\"type\":\"number\",\"minimum\":0},{\"type\":\"integer\"}]}", "5", 0i32, ERR_ONE_OF, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"integer\"}},\"additionalProperties\":{\"type\":\"string\",\"minLength\":2}}", "{\"x\":1,\"y\":\"a\"}", 0i32, ERR_MIN_LENGTH, "/y", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)
    total = total + 1i32; pass = pass + check_case("{\"type\":\"string\",\"minLength\":36,\"maxLength\":36}", "\"abcdefghijklmnopqrstuvwxyz0123456789\"", 0i32, ERR_OK, "", su8, su32, su64, sf64, comp_meta, wu8, wus, sbuf, pbuf)

    c_purple(obuf, opos, color_on)
    out_str(obuf, opos, "phase_jsonschema selftest: ")
    out_ansi_reset(obuf, opos, color_on)
    out_u64(obuf, opos, pass as u64)
    out_str(obuf, opos, "/")
    out_u64(obuf, opos, total as u64)
    out_str(obuf, opos, " passed\n")
    out_flush(obuf, opos)
    return if pass == total { 0i32 } else { 1i32 }
  }
}

fn run_demo(color_on: i32) -> i32 {
  region r {
    let mut obuf = alloc<u8>(8192usize) in r
    let mut opos = alloc<usize>(1usize) in r
    opos[0usize] = 0usize

    c_purple(obuf, opos, color_on)
    out_str(obuf, opos, "=== phase_jsonschema: Fast AI Tool-Call Gatekeeper (Pure Phase) ===\n")
    out_ansi_reset(obuf, opos, color_on)
    out_str(obuf, opos, "\nThree plain ideas:\n")
    c_blue(obuf, opos, color_on)
    out_str(obuf, opos, "  1. Compile the rulebook once: ")
    out_ansi_reset(obuf, opos, color_on)
    out_str(obuf, opos, "turns a JSON Schema Draft 2020-12 file into flat bytecode + hashed key tables.\n")
    c_cyan(obuf, opos, color_on)
    out_str(obuf, opos, "  2. Scan raw bytes directly: ")
    out_ansi_reset(obuf, opos, color_on)
    out_str(obuf, opos, "checks 8 string bytes at a time (SWAR) with zero throwaway objects.\n")
    c_purple(obuf, opos, color_on)
    out_str(obuf, opos, "  3. Catch every bad tool call: ")
    out_ansi_reset(obuf, opos, color_on)
    out_str(obuf, opos, "blocks missing fields, wrong types, sneaky paths, broken JSON, and $ref loops.\n\n")

    let mut su8 = alloc<u8>(SU8_TOTAL) in r
    let mut su32 = alloc<u32>(SU32_TOTAL) in r
    let mut su64 = alloc<u64>(SU64_TOTAL) in r
    let mut sf64 = alloc<f64>(SF64_TOTAL) in r
    let mut comp_meta = alloc<usize>(10usize) in r
    let mut wu8 = alloc<u8>(WU8_TOTAL) in r
    let mut wus = alloc<usize>(WUS_TOTAL) in r
    let mut sbuf = alloc<u8>(8192usize) in r
    let mut pbuf = alloc<u8>(4096usize) in r

    let sc: str = get_tool_call_schema_str()
    for i in 0usize..sc.len() { sbuf[i] = str_byte(sc, i) }
    let t0: u64 = now_ns()
    let rn: i32 = compile_schema_bytes(sbuf, sc.len(), su8, su32, su64, sf64, comp_meta)
    let t1: u64 = now_ns()
    if rn < 0i32 { return 2i32 }
    let rn_u: usize = rn as usize
    if rn_u >= 1024usize { return 2i32 }

    c_blue(obuf, opos, color_on)
    out_str(obuf, opos, "Compiled AI tool-call schema: ")
    out_ansi_reset(obuf, opos, color_on)
    out_u64(obuf, opos, comp_meta[0usize] as u64)
    out_str(obuf, opos, " nodes, ")
    out_u64(obuf, opos, comp_meta[1usize] as u64)
    out_str(obuf, opos, " bytecode ops, ")
    out_u64(obuf, opos, comp_meta[2usize] as u64)
    out_str(obuf, opos, " hashed props, ")
    out_u64(obuf, opos, comp_meta[9usize] as u64)
    out_str(obuf, opos, " $refs in ")
    out_ms2(obuf, opos, t1 - t0)
    out_str(obuf, opos, " ms\n\n")

    let ex1: str = "{\"id\":\"call_001\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"phase compiler\",\"limit\":10,\"location\":[37.77,-122.41,\"sf\"]}}"
    let ex2: str = "{\"id\":\"call_002\",\"tool\":\"file_write\",\"arguments\":{\"path\":\"/etc/passwd\",\"content\":\"oops\"}}"
    let ex3: str = "{\"id\":\"call_003\",\"tool\":\"web_search\",\"arguments\":{\"query\":\"ok\"},\"meta\":{\"timeout_ms\":0}}"

    for k in 0usize..3usize {
      let cur_s: str = if k == 0usize { ex1 } else if k == 1usize { ex2 } else { ex3 }
      for i in 0usize..cur_s.len() { pbuf[i] = str_byte(cur_s, i) }
      let rc: i32 = validate_document(rn_u, pbuf, 0usize, cur_s.len(), su8, su32, su64, sf64, wu8, wus)
      if rc == ERR_OK {
        c_cyan(obuf, opos, color_on); out_str(obuf, opos, "  [VALID]   ")
      } else {
        c_amber(obuf, opos, color_on); out_str(obuf, opos, "  [BLOCKED] ")
      }
      out_ansi_reset(obuf, opos, color_on)
      out_str(obuf, opos, err_code_name(rc))
      out_str(obuf, opos, " ptr=\"")
      out_slice(obuf, opos, wu8, WU8_EPTR, wus[0usize])
      out_str(obuf, opos, "\"\n")
    }
    out_flush(obuf, opos)
    return 0i32
  }
}

fn print_usage() {
  print_str("phase_jsonschema -- Pure-Phase JSON Schema Draft 2020-12 compiler & SWAR validator")
  print_str("")
  print_str("Three plain ideas:")
  print_str("  1. Compiles JSON Schema 2020-12 into flat bytecode + hashed property tables once.")
  print_str("  2. Scans raw JSON bytes 8 at a time (SWAR) with zero DOM allocations per call.")
  print_str("  3. Enforces exact RFC 6901 JSON Pointer error paths and $ref cycle guards.")
  print_str("")
  print_str("Usage:")
  print_str("  phase_jsonschema validate <schema.json> <payload.json> [--no-color]")
  print_str("  phase_jsonschema batch <schema.json> <corpus.ndjson> [--jobs 1|par] [--errors N] [--no-color]")
  print_str("  phase_jsonschema compile <schema.json> [--no-color]")
  print_str("  phase_jsonschema gen <out_dir> [--count N] [--seed S] [--no-color]")
  print_str("  phase_jsonschema selftest [--no-color]")
  print_str("  phase_jsonschema demo [--no-color]")
}

// ============================================================================
// 10. Main CLI Entrypoint (Zero Unsafe, Zero extern "C", Single Phase Region)
// ============================================================================

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    if argc < 2i64 { print_usage(); return 0i32 }

    let mut cmd_buf = alloc<u8>(64usize) in r
    let mut arg_buf = alloc<u8>(4096usize) in r
    let mut path1_buf = alloc<u8>(4096usize) in r
    let mut path2_buf = alloc<u8>(4096usize) in r
    let mut obuf = alloc<u8>(65536usize) in r
    let mut opos = alloc<usize>(1usize) in r
    opos[0usize] = 0usize

    let cmd_n_i: i64 = cli_arg_bytes(1usize, cmd_buf)
    if cmd_n_i <= 0i64 { print_usage(); return 1i32 }
    let cmd_n: usize = cmd_n_i as usize

    if arg_eq(cmd_buf, cmd_n, "--help") || arg_eq(cmd_buf, cmd_n, "-h") {
      print_usage(); return 0i32
    }

    let mut cmd_id: i32 = -1i32
    if arg_eq(cmd_buf, cmd_n, "validate") { cmd_id = 0i32 }
    else if arg_eq(cmd_buf, cmd_n, "batch") { cmd_id = 1i32 }
    else if arg_eq(cmd_buf, cmd_n, "compile") { cmd_id = 2i32 }
    else if arg_eq(cmd_buf, cmd_n, "gen") { cmd_id = 3i32 }
    else if arg_eq(cmd_buf, cmd_n, "selftest") { cmd_id = 4i32 }
    else if arg_eq(cmd_buf, cmd_n, "demo") { cmd_id = 5i32 }
    else { stderr_str("ERR: unknown command (use --help)\n"); return 2i32 }

    let mut color_on: i32 = 1i32
    if has_no_color_env() { color_on = 0i32 }
    let mut use_par: i32 = 0i32
    let mut show_errors: usize = 0usize
    let mut gen_count: usize = 100000usize
    let mut gen_seed: u64 = 42u64
    let mut p1_len: usize = 0usize
    let mut p2_len: usize = 0usize
    let mut pos_idx: i32 = 0i32

    let mut ai: usize = 2usize
    while (ai as i64) < argc {
      let an_i: i64 = cli_arg_bytes(ai, arg_buf)
      let an: usize = if an_i > 0i64 { an_i as usize } else { 0usize }
      if an >= 2usize && arg_buf[0usize] == 45u8 {
        if arg_eq(arg_buf, an, "--no-color") {
          color_on = 0i32
        } else if arg_eq(arg_buf, an, "--jobs") && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i > 0i64 { vn_i as usize } else { 0usize }
          if arg_eq(arg_buf, vn, "par") { use_par = 1i32 }
          else if arg_eq(arg_buf, vn, "1") { use_par = 0i32 }
          else { stderr_str("ERR: --jobs must be 1 or par\n"); return 2i32 }
        } else if arg_eq(arg_buf, an, "--errors") && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i > 0i64 { vn_i as usize } else { 0usize }
          let mut ok_b = alloc<i32>(1usize) in r
          ok_b[0usize] = 0i32
          show_errors = parse_u64_arg(arg_buf, vn, ok_b) as usize
          if ok_b[0usize] == 0i32 { stderr_str("ERR: invalid --errors\n"); return 2i32 }
        } else if arg_eq(arg_buf, an, "--count") && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i > 0i64 { vn_i as usize } else { 0usize }
          let mut ok_b = alloc<i32>(1usize) in r
          ok_b[0usize] = 0i32
          gen_count = parse_u64_arg(arg_buf, vn, ok_b) as usize
          if ok_b[0usize] == 0i32 || gen_count == 0usize { stderr_str("ERR: invalid --count\n"); return 2i32 }
        } else if arg_eq(arg_buf, an, "--seed") && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i > 0i64 { vn_i as usize } else { 0usize }
          let mut ok_b = alloc<i32>(1usize) in r
          ok_b[0usize] = 0i32
          gen_seed = parse_u64_arg(arg_buf, vn, ok_b)
          if ok_b[0usize] == 0i32 { stderr_str("ERR: invalid --seed\n"); return 2i32 }
        } else {
          stderr_str("ERR: unknown flag\n"); return 2i32
        }
      } else {
        if pos_idx == 0i32 {
          for i in 0usize..an { path1_buf[i] = arg_buf[i] }
          p1_len = an
        } else if pos_idx == 1i32 {
          for i in 0usize..an { path2_buf[i] = arg_buf[i] }
          p2_len = an
        } else { stderr_str("ERR: too many positional arguments\n"); return 2i32 }
        pos_idx = pos_idx + 1i32
      }
      ai = ai + 1usize
    }

    if cmd_id == 4i32 { return run_selftest(color_on) }
    if cmd_id == 5i32 { return run_demo(color_on) }
    if cmd_id == 3i32 {
      if p1_len == 0usize { stderr_str("ERR: gen requires <out_dir>\n"); return 2i32 }
      return gen_corpus_files(path1_buf, p1_len, gen_count, gen_seed, color_on)
    }

    if p1_len == 0usize || ((cmd_id == 0i32 || cmd_id == 1i32) && p2_len == 0usize) {
      stderr_str("ERR: missing required file path argument\n"); return 2i32
    }

    let s_path: str = bytes_to_str(path1_buf, p1_len)
    let s_sz_i: i64 = safe_file_size(s_path)
    if s_sz_i <= 0i64 { stderr_str("ERR: cannot read schema file\n"); return 2i32 }
    let s_sz: usize = s_sz_i as usize
    let mut s_buf = alloc<u8>(s_sz + 1usize) in r
    let _rs: i64 = read_bytes(s_path, &mut s_buf[0..s_sz])

    let mut su8 = alloc<u8>(SU8_TOTAL) in r
    let mut su32 = alloc<u32>(SU32_TOTAL) in r
    let mut su64 = alloc<u64>(SU64_TOTAL) in r
    let mut sf64 = alloc<f64>(SF64_TOTAL) in r
    let mut comp_meta = alloc<usize>(10usize) in r

    let tc0: u64 = now_ns()
    let root_nid_i: i32 = compile_schema_bytes(s_buf, s_sz, su8, su32, su64, sf64, comp_meta)
    let tc1: u64 = now_ns()

    if root_nid_i < 0i32 {
      if root_nid_i == CERR_REF_CYCLE { stderr_str("SCHEMA_ERROR REF_CYCLE direct $ref cycle detected\n") }
      else if root_nid_i == CERR_REF_NOT_FOUND { stderr_str("SCHEMA_ERROR REF_NOT_FOUND unresolved $ref pointer\n") }
      else if root_nid_i == CERR_SYNTAX { stderr_str("SCHEMA_ERROR SYNTAX invalid schema JSON\n") }
      else if root_nid_i == CERR_LIMIT { stderr_str("SCHEMA_ERROR LIMIT schema exceeds static table capacity\n") }
      else { stderr_str("SCHEMA_ERROR INVALID malformed schema keyword\n") }
      return 2i32
    }
    let root_nid: usize = root_nid_i as usize
    if root_nid >= 1024usize { return 2i32 }

    if cmd_id == 2i32 {
      c_purple(obuf, opos, color_on)
      out_str(obuf, opos, "COMPILED ")
      out_ansi_reset(obuf, opos, color_on)
      out_str(obuf, opos, "nodes="); out_u64(obuf, opos, comp_meta[0usize] as u64)
      out_str(obuf, opos, " ops="); out_u64(obuf, opos, comp_meta[1usize] as u64)
      out_str(obuf, opos, " props="); out_u64(obuf, opos, comp_meta[2usize] as u64)
      out_str(obuf, opos, " refs="); out_u64(obuf, opos, comp_meta[9usize] as u64)
      out_str(obuf, opos, " compile_ms="); out_ms2(obuf, opos, tc1 - tc0)
      out_byte(obuf, opos, 10u8)
      out_flush(obuf, opos)
      return 0i32
    }

    let p_path: str = bytes_to_str(path2_buf, p2_len)
    let p_sz_i: i64 = safe_file_size(p_path)
    if p_sz_i < 0i64 { stderr_str("ERR: cannot read payload/corpus file\n"); return 2i32 }
    let p_sz: usize = p_sz_i as usize
    let mut p_buf = alloc<u8>(p_sz + 1usize) in r
    if p_sz > 0usize { let _rp: i64 = read_bytes(p_path, &mut p_buf[0..p_sz]) }

    if cmd_id == 0i32 {
      let mut wu8 = alloc<u8>(WU8_TOTAL) in r
      let mut wus = alloc<usize>(WUS_TOTAL) in r
      let rc: i32 = validate_document(root_nid, p_buf, 0usize, p_sz, su8, su32, su64, sf64, wu8, wus)
      if rc == ERR_OK {
        c_cyan(obuf, opos, color_on); out_str(obuf, opos, "VALID\n")
        out_ansi_reset(obuf, opos, color_on); out_flush(obuf, opos)
        return 0i32
      }
      c_amber(obuf, opos, color_on); out_str(obuf, opos, "INVALID ")
      out_ansi_reset(obuf, opos, color_on)
      out_str(obuf, opos, err_code_name(rc))
      out_str(obuf, opos, " ptr=\"")
      out_slice(obuf, opos, wu8, WU8_EPTR, wus[0usize])
      out_str(obuf, opos, "\"\n")
      out_flush(obuf, opos)
      return 1i32
    }

    // Batch NDJSON validation
    let t_start: u64 = now_ns()
    let mut total_cnt: u64 = 0u64
    let mut valid_cnt: u64 = 0u64
    let mut invalid_cnt: u64 = 0u64
    let mut digest: u64 = 0u64
    let mut err_counts = alloc<u64>(ERR_NUM_CODES) in r
    for ei in 0usize..ERR_NUM_CODES { err_counts[ei] = 0u64 }

    if use_par == 0i32 {
      let mut wu8 = alloc<u8>(WU8_TOTAL) in r
      let mut wus = alloc<usize>(WUS_TOTAL) in r
      let mut ls: usize = 0usize
      let mut printed_errs: usize = 0usize
      while ls < p_sz {
        let le: usize = find_newline_swar(p_buf, ls, p_sz)
        let mut trim_e: usize = le
        if trim_e > ls && p_buf[trim_e - 1usize] == 13u8 { trim_e = trim_e - 1usize }
        let s0: usize = skip_ws(p_buf, ls, trim_e)
        if s0 < trim_e {
          let rc: i32 = validate_document(root_nid, p_buf, s0, trim_e, su8, su32, su64, sf64, wu8, wus)
          let lh: u64 = line_result_hash(total_cnt, rc, wu8, wus[0usize])
          digest = wrapping_add(digest, lh)
          if rc == ERR_OK {
            valid_cnt = valid_cnt + 1u64
          } else {
            invalid_cnt = invalid_cnt + 1u64
            if rc >= 0i32 && (rc as usize) < ERR_NUM_CODES {
              err_counts[rc as usize] = err_counts[rc as usize] + 1u64
            }
            if printed_errs < show_errors {
              c_amber(obuf, opos, color_on)
              out_str(obuf, opos, "line "); out_u64(obuf, opos, total_cnt); out_str(obuf, opos, ": ")
              out_ansi_reset(obuf, opos, color_on)
              out_str(obuf, opos, err_code_name(rc))
              out_str(obuf, opos, " ptr=\"")
              out_slice(obuf, opos, wu8, WU8_EPTR, wus[0usize])
              out_str(obuf, opos, "\"\n")
              printed_errs = printed_errs + 1usize
            }
          }
          total_cnt = total_cnt + 1u64
        }
        if le < p_sz { ls = le + 1usize } else { break }
      }
    } else {
      let mut c_start = alloc<usize>(N_PAR_WORKERS) in r
      let mut c_end = alloc<usize>(N_PAR_WORKERS) in r
      let mut c_base_idx = alloc<u64>(N_PAR_WORKERS) in r

      let mut prev: usize = 0usize
      for w in 0usize..N_PAR_WORKERS {
        c_start[w] = prev
        if w + 1usize == N_PAR_WORKERS || prev >= p_sz {
          c_end[w] = p_sz; prev = p_sz
        } else {
          let mut target: usize = ((w + 1usize) * p_sz) / N_PAR_WORKERS
          if target < prev { target = prev }
          while target < p_sz && p_buf[target] != 10u8 { target = target + 1usize }
          if target < p_sz { target = target + 1usize }
          c_end[w] = target; prev = target
        }
      }

      par for w in 0usize..N_PAR_WORKERS {
        let mut ls: usize = c_start[w]
        let ce: usize = c_end[w]
        let mut n: u64 = 0u64
        while ls < ce {
          let le: usize = find_newline_swar(p_buf, ls, ce)
          let mut te: usize = le
          if te > ls && p_buf[te - 1usize] == 13u8 { te = te - 1usize }
          if skip_ws(p_buf, ls, te) < te { n = n + 1u64 }
          if le < ce { ls = le + 1usize } else { break }
        }
        c_base_idx[w] = n
      }
      let mut running: u64 = 0u64
      for w in 0usize..N_PAR_WORKERS {
        let cnt_w: u64 = c_base_idx[w]
        c_base_idx[w] = running
        running = running + cnt_w
      }
      total_cnt = running

      let mut w_valid = alloc<u32>(N_PAR_WORKERS) in r
      let mut w_invalid = alloc<u32>(N_PAR_WORKERS) in r
      let mut w_digest = alloc<u64>(N_PAR_WORKERS) in r
      let mut w_ecnt = alloc<u32>(N_PAR_WORKERS * ERR_NUM_CODES) in r
      for i in 0usize..(N_PAR_WORKERS * ERR_NUM_CODES) { w_ecnt[i] = 0u32 }

      par for w in 0usize..N_PAR_WORKERS {
        region wr {
          let mut ls: usize = c_start[w]
          let ce: usize = c_end[w]
          let mut lidx: u64 = c_base_idx[w]
          let mut lv: u32 = 0u32
          let mut li: u32 = 0u32
          let mut ld: u64 = 0u64
          let mut l_wu8 = alloc<u8>(WU8_TOTAL) in wr
          let mut l_wus = alloc<usize>(WUS_TOTAL) in wr
          let mut l_ecnt = alloc<u32>(ERR_NUM_CODES) in wr
          for ei in 0usize..ERR_NUM_CODES { l_ecnt[ei] = 0u32 }

          while ls < ce {
            let le: usize = find_newline_swar(p_buf, ls, ce)
            let mut te: usize = le
            if te > ls && p_buf[te - 1usize] == 13u8 { te = te - 1usize }
            let s0: usize = skip_ws(p_buf, ls, te)
            if s0 < te {
              let rc: i32 = validate_document(root_nid, p_buf, s0, te, su8, su32, su64, sf64, l_wu8, l_wus)
              let lh: u64 = line_result_hash(lidx, rc, l_wu8, l_wus[0usize])
              ld = wrapping_add(ld, lh)
              if rc == ERR_OK { lv = lv + 1u32 }
              else {
                li = li + 1u32
                if rc >= 0i32 && (rc as usize) < ERR_NUM_CODES {
                  l_ecnt[rc as usize] = l_ecnt[rc as usize] + 1u32
                }
              }
              lidx = lidx + 1u64
            }
            if le < ce { ls = le + 1usize } else { break }
          }
          let ec_base: usize = w * ERR_NUM_CODES
          for k in 0usize..ERR_NUM_CODES { w_ecnt[ec_base + k] = l_ecnt[k] }
          w_valid[w] = lv; w_invalid[w] = li; w_digest[w] = ld
        }
      }

      for w in 0usize..N_PAR_WORKERS {
        valid_cnt = valid_cnt + (w_valid[w] as u64)
        invalid_cnt = invalid_cnt + (w_invalid[w] as u64)
        digest = wrapping_add(digest, w_digest[w])
        let ec_s: usize = w * ERR_NUM_CODES
        for ei in 0usize..ERR_NUM_CODES { err_counts[ei] = err_counts[ei] + (w_ecnt[ec_s + ei] as u64) }
      }
    }

    let t_end: u64 = now_ns()
    let dt_ns: u64 = if t_end > t_start { t_end - t_start } else { 1u64 }

    c_purple(obuf, opos, color_on)
    out_str(obuf, opos, "total="); out_u64(obuf, opos, total_cnt)
    out_str(obuf, opos, " valid="); out_u64(obuf, opos, valid_cnt)
    out_str(obuf, opos, " invalid="); out_u64(obuf, opos, invalid_cnt)
    out_str(obuf, opos, " digest="); out_hex64(obuf, opos, digest)
    out_str(obuf, opos, " time_ms="); out_ms2(obuf, opos, dt_ns)
    out_ansi_reset(obuf, opos, color_on)
    out_byte(obuf, opos, 10u8)

    let mut first_e: bool = true
    for ei in 1usize..ERR_NUM_CODES {
      if err_counts[ei] > 0u64 {
        if first_e {
          c_dim(obuf, opos, color_on); out_str(obuf, opos, "errors:")
          first_e = false
        }
        out_byte(obuf, opos, 32u8)
        out_str(obuf, opos, err_code_name(ei as i32))
        out_byte(obuf, opos, 61u8)
        out_u64(obuf, opos, err_counts[ei])
      }
    }
    if !first_e { out_ansi_reset(obuf, opos, color_on); out_byte(obuf, opos, 10u8) }
    out_flush(obuf, opos)
    return 0i32
  }
}
