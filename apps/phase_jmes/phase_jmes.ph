// phase_jmes.ph
// Pure-Phase zero-unsafe JMESPath + RFC 9535 JSONPath query compiler & evaluator
// for AI agents and DevOps.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (open, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// JSON DOM value kinds
const V_NULL: u8 = 0u8
const V_FALSE: u8 = 1u8
const V_TRUE: u8 = 2u8
const V_NUM: u8 = 3u8
const V_STR: u8 = 4u8
const V_ARR: u8 = 5u8
const V_OBJ: u8 = 6u8
const V_EXPREF: u8 = 7u8

// AST node kinds (JMESPath: 1..31, RFC 9535 JSONPath: 40..63)
const J_IDENT: u8 = 1u8
const J_CURRENT: u8 = 2u8
const J_LITERAL: u8 = 3u8
const J_RAWSTR: u8 = 4u8
const J_SUBEXPR: u8 = 5u8
const J_INDEX: u8 = 6u8
const J_SLICE: u8 = 7u8
const J_LIST_WILD: u8 = 8u8
const J_OBJ_WILD: u8 = 9u8
const J_FLATTEN: u8 = 10u8
const J_FILTER: u8 = 11u8
const J_PROJECT: u8 = 12u8
const J_PIPE: u8 = 13u8
const J_OR: u8 = 14u8
const J_AND: u8 = 15u8
const J_NOT: u8 = 16u8
const J_CMP: u8 = 17u8
const J_MULTI_LIST: u8 = 18u8
const J_MULTI_HASH: u8 = 19u8
const J_PAIR: u8 = 20u8
const J_FUNC: u8 = 21u8
const J_EXPREF: u8 = 22u8

const P_ROOT: u8 = 40u8
const P_SEG: u8 = 41u8
const P_SEL_NAME: u8 = 42u8
const P_SEL_INDEX: u8 = 43u8
const P_SEL_WILD: u8 = 44u8
const P_SEL_SLICE: u8 = 45u8
const P_SEL_FILTER: u8 = 46u8
const P_F_OR: u8 = 47u8
const P_F_AND: u8 = 48u8
const P_F_NOT: u8 = 49u8
const P_F_CMP: u8 = 50u8
const P_F_EXIST: u8 = 51u8
const P_F_LIT_NULL: u8 = 52u8
const P_F_LIT_BOOL: u8 = 53u8
const P_F_LIT_NUM: u8 = 54u8
const P_F_LIT_STR: u8 = 55u8
const P_F_QUERY: u8 = 56u8
const P_F_FUNC: u8 = 57u8

// Comparison operators
const CMP_EQ: usize = 0usize
const CMP_NE: usize = 1usize
const CMP_LT: usize = 2usize
const CMP_LE: usize = 3usize
const CMP_GT: usize = 4usize
const CMP_GE: usize = 5usize

// JMESPath built-in function IDs (21 functions)
const FN_LENGTH: usize = 1usize
const FN_KEYS: usize = 2usize
const FN_VALUES: usize = 3usize
const FN_SORT: usize = 4usize
const FN_SORT_BY: usize = 5usize
const FN_REVERSE: usize = 6usize
const FN_MIN: usize = 7usize
const FN_MAX: usize = 8usize
const FN_SUM: usize = 9usize
const FN_AVG: usize = 10usize
const FN_CONTAINS: usize = 11usize
const FN_STARTS_WITH: usize = 12usize
const FN_ENDS_WITH: usize = 13usize
const FN_JOIN: usize = 14usize
const FN_TYPE: usize = 15usize
const FN_TO_STRING: usize = 16usize
const FN_TO_NUMBER: usize = 17usize
const FN_ABS: usize = 18usize
const FN_CEIL: usize = 19usize
const FN_FLOOR: usize = 20usize
const FN_NOT_NULL: usize = 21usize

// RFC 9535 filter function IDs
const PFN_LENGTH: usize = 1usize
const PFN_COUNT: usize = 2usize

// Language modes
const LANG_AUTO: usize = 0usize
const LANG_JMES: usize = 1usize
const LANG_JSONPATH: usize = 2usize

const NONE_IDX: usize = 4294967295usize
const MAX_DEPTH: usize = 64usize

// Error codes (negative = failure)
const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_TYPE: i32 = -2i32
const ERR_ARITY: i32 = -3i32
const ERR_UNKNOWN_FUNC: i32 = -4i32
const ERR_DEPTH: i32 = -5i32
const ERR_BAD_JSON: i32 = -6i32
const ERR_BAD_UTF8: i32 = -7i32
const ERR_CAPACITY: i32 = -8i32
const ERR_SLICE_STEP: i32 = -9i32

// ============================================================================
// 1. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, and Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_TYPE { return "ERR_TYPE" }
  if rc == ERR_ARITY { return "ERR_ARITY" }
  if rc == ERR_UNKNOWN_FUNC { return "ERR_UNKNOWN_FUNC" }
  if rc == ERR_DEPTH { return "ERR_DEPTH" }
  if rc == ERR_BAD_JSON { return "ERR_BAD_JSON" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_SLICE_STEP { return "ERR_SLICE_STEP" }
  "ERR_UNKNOWN"
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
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

fn stdout_bytes(buf: &[u8], len: usize) -> () {
  if len > 0usize && len <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[0usize..len])
  }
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
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if off + i < buf.len() { buf[off + i] = d }
    v = v / 10u64
  }
  n
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn slice_eq_fast(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool
  requires aoff + len <= a.len() && boff + len <= b.len()
{
  for i in 0usize..len {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if off + len > buf.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  true
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  slice_eq_str(buf, 0usize, len, lit)
}

fn slice_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  if aoff + alen > a.len() || boff + alen > b.len() { return false }
  if alen == 0usize { return true }
  if a[aoff] != b[boff] { return false }
  slice_eq_fast(a, aoff, b, boff, alen)
}

fn slice_cmp_fast(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> i32
  requires aoff + n <= a.len() && boff + n <= b.len()
{
  for i in 0usize..n {
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  0i32
}

fn slice_cmp(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> i32 {
  let n: usize = if alen < blen { alen } else { blen }
  let c: i32 = if aoff + n <= a.len() && boff + n <= b.len() {
    slice_cmp_fast(a, aoff, b, boff, n)
  } else {
    let mut r: i32 = 0i32
    for i in 0usize..n {
      let ca: u8 = if aoff + i < a.len() { a[aoff + i] } else { 0u8 }
      let cb: u8 = if boff + i < b.len() { b[boff + i] } else { 0u8 }
      if ca < cb { r = -1i32; break }
      if ca > cb { r = 1i32; break }
    }
    r
  }
  if c != 0i32 { return c }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn pool_eq_fast(buf: &[u8], aoff: usize, boff: usize, len: usize) -> bool
  requires aoff + len <= buf.len() && boff + len <= buf.len()
{
  for i in 0usize..len {
    if buf[aoff + i] != buf[boff + i] { return false }
  }
  true
}

fn pool_eq(buf: &[u8], aoff: usize, alen: usize, boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  if aoff + alen > buf.len() || boff + alen > buf.len() { return false }
  if alen == 0usize { return true }
  if buf[aoff] != buf[boff] { return false }
  pool_eq_fast(buf, aoff, boff, alen)
}

fn pool_cmp_fast(buf: &[u8], aoff: usize, boff: usize, n: usize) -> i32
  requires aoff + n <= buf.len() && boff + n <= buf.len()
{
  for i in 0usize..n {
    let ca: u8 = buf[aoff + i]
    let cb: u8 = buf[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  0i32
}

fn pool_cmp(buf: &[u8], aoff: usize, alen: usize, boff: usize, blen: usize) -> i32 {
  let n: usize = if alen < blen { alen } else { blen }
  let c: i32 = if aoff + n <= buf.len() && boff + n <= buf.len() {
    pool_cmp_fast(buf, aoff, boff, n)
  } else {
    let mut r: i32 = 0i32
    for i in 0usize..n {
      let ca: u8 = if aoff + i < buf.len() { buf[aoff + i] } else { 0u8 }
      let cb: u8 = if boff + i < buf.len() { buf[boff + i] } else { 0u8 }
      if ca < cb { r = -1i32; break }
      if ca > cb { r = 1i32; break }
    }
    r
  }
  if c != 0i32 { return c }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> ()
  requires doff + len <= dst.len() && soff + len <= src.len()
{
  for i in 0usize..len { dst[doff + i] = src[soff + i] }
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  acc as i64
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_fast(seed: u64, buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len()
{
  let mut h: u64 = seed
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), 1099511628211u64)
  }
  h
}

fn fnv1a_slice(seed: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if off <= buf.len() && len <= buf.len() - off && off + len <= buf.len() {
    return fnv1a_fast(seed, buf, off, len)
  }
  let avail: usize = if off < buf.len() { buf.len() - off } else { 0usize }
  if avail > 0usize && off + avail <= buf.len() { return fnv1a_fast(seed, buf, off, avail) }
  seed
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = x0 + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn read_file_all(path_z: &[u8], dst: &mut [u8], max_cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let sz_u: u64 = st_f[4usize]
  if sz_u > (max_cap as u64) || sz_u > (dst.len() as u64) {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let mut total: usize = 0usize
  let target: usize = sz_u as usize
  while total < target {
    let rem: usize = target - total
    let n: i64 = read_fd_range(fd, &mut dst[total..target], rem)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -3i64
    }
    total = total + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  total as i64
}

fn f64_abs(x: f64) -> f64 {
  if x < 0.0 { 0.0 - x } else { x }
}

fn f64_floor(x: f64) -> f64 {
  if x != x { return x }
  if x >= 4503599627370496.0 || x <= -4503599627370496.0 { return x }
  let t: f64 = (x as i64) as f64
  if x < t { return t - 1.0 }
  t
}

fn f64_ceil(x: f64) -> f64 {
  let fl: f64 = f64_floor(x)
  if x == fl { fl } else { fl + 1.0 }
}

fn validate_utf8(buf: &[u8], off: usize, len: usize) -> bool {
  if off + len > buf.len() { return false }
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    let b0: u8 = buf[i]
    if b0 < 128u8 {
      i = i + 1usize
    } else if b0 >= 194u8 && b0 <= 223u8 {
      if i + 1usize >= end { return false }
      let b1: u8 = buf[i + 1usize]
      if (b1 & 192u8) != 128u8 { return false }
      i = i + 2usize
    } else if b0 >= 224u8 && b0 <= 239u8 {
      if i + 2usize >= end { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return false }
      if b0 == 224u8 && b1 < 160u8 { return false }
      if b0 == 237u8 && b1 >= 160u8 { return false }
      i = i + 3usize
    } else if b0 >= 240u8 && b0 <= 244u8 {
      if i + 3usize >= end { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      let b3: u8 = buf[i + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return false }
      if b0 == 240u8 && b1 < 144u8 { return false }
      if b0 == 244u8 && b1 >= 144u8 { return false }
      i = i + 4usize
    } else {
      return false
    }
  }
  true
}

fn utf8_char_count(buf: &[u8], off: usize, len: usize) -> usize {
  let mut cnt: usize = 0usize
  let mut i: usize = 0usize
  while i < len && off + i < buf.len() {
    let b: u8 = buf[off + i]
    if (b & 192u8) != 128u8 { cnt = cnt + 1usize }
    i = i + 1usize
  }
  cnt
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn push_utf8_cp(dst: &mut [u8], pos: usize, cp: u32) -> i64 {
  let cap: usize = dst.len()
  if cp < 128u32 {
    if pos + 1usize > cap { return ERR_CAPACITY as i64 }
    dst[pos] = cp as u8
    return (pos + 1usize) as i64
  }
  if cp < 2048u32 {
    if pos + 2usize > cap { return ERR_CAPACITY as i64 }
    dst[pos] = (192u32 | (cp >> 6u32)) as u8
    dst[pos + 1usize] = (128u32 | (cp & 63u32)) as u8
    return (pos + 2usize) as i64
  }
  if cp < 65536u32 {
    if pos + 3usize > cap { return ERR_CAPACITY as i64 }
    dst[pos] = (224u32 | (cp >> 12u32)) as u8
    dst[pos + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    dst[pos + 2usize] = (128u32 | (cp & 63u32)) as u8
    return (pos + 3usize) as i64
  }
  if pos + 4usize > cap { return ERR_CAPACITY as i64 }
  dst[pos] = (240u32 | (cp >> 18u32)) as u8
  dst[pos + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
  dst[pos + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
  dst[pos + 3usize] = (128u32 | (cp & 63u32)) as u8
  (pos + 4usize) as i64
}

// ============================================================================
// 2. JSON DOM Arena, Strict RFC 8259 Parser (Depth <= 64) & Canonical Emitter
// ============================================================================

fn dom_alloc_at(
  idx: usize,
  kind_val: u8,
  num_val: f64,
  a_val: usize,
  b_val: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize]
) -> ()
  requires idx < v_kind.len() && idx < v_num.len() && idx < v_a.len() && idx < v_b.len() && idx < v_next.len()
{
  v_kind[idx] = kind_val
  v_num[idx] = num_val
  v_a[idx] = a_val
  v_b[idx] = b_val
  v_next[idx] = NONE_IDX
}

fn dom_alloc(
  kind_val: u8,
  num_val: f64,
  a_val: usize,
  b_val: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  let idx: usize = v_state[0usize]
  if idx >= v_kind.len() || idx >= v_num.len() || idx >= v_a.len() || idx >= v_b.len() || idx >= v_next.len() {
    return ERR_CAPACITY
  }
  dom_alloc_at(idx, kind_val, num_val, a_val, b_val, v_kind, v_num, v_a, v_b, v_next)
  v_state[0usize] = idx + 1usize
  idx as i32
}

fn dom_alloc_str_bytes(
  src: &[u8],
  off: usize,
  len: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  let poff: usize = v_state[1usize]
  if poff > v_pool.len() || len > v_pool.len() - poff || off > src.len() || len > src.len() - off {
    return ERR_CAPACITY
  }
  if poff + len > v_pool.len() || off + len > src.len() {
    return ERR_CAPACITY
  }
  copy_bytes_fast(v_pool, poff, src, off, len)
  v_state[1usize] = poff + len
  dom_alloc(V_STR, 0.0, poff, len, v_kind, v_num, v_a, v_b, v_next, v_state)
}

fn dom_alloc_str_lit(
  lit: str,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  let len: usize = lit.len()
  let poff: usize = v_state[1usize]
  if poff + len > v_pool.len() { return ERR_CAPACITY }
  for i in 0usize..len { v_pool[poff + i] = str_byte(lit, i) }
  v_state[1usize] = poff + len
  dom_alloc(V_STR, 0.0, poff, len, v_kind, v_num, v_a, v_b, v_next, v_state)
}

fn dom_clone_node(
  src_idx: usize,
  depth: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if src_idx >= v_kind.len() { return ERR_CAPACITY }
  let k: u8 = v_kind[src_idx]
  if k == V_NULL || k == V_FALSE || k == V_TRUE || k == V_NUM || k == V_STR || k == V_EXPREF {
    return dom_alloc(k, v_num[src_idx], v_a[src_idx], v_b[src_idx], v_kind, v_num, v_a, v_b, v_next, v_state)
  }
  if k == V_ARR {
    let head_orig: usize = v_a[src_idx]
    let cnt: usize = v_b[src_idx]
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, cnt, v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let mut cur: usize = head_orig
    let mut tail: usize = NONE_IDX
    while cur != NONE_IDX {
      if cur >= v_kind.len() { break }
      let cn: i32 = dom_clone_node(cur, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      if cn < 0i32 { return cn }
      let cnu: usize = cn as usize
      let arru: usize = arr as usize
      if cnu >= v_kind.len() || arru >= v_kind.len() { return ERR_CAPACITY }
      if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
      tail = cnu
      cur = v_next[cur]
    }
    return arr
  }
  // V_OBJ
  let head_orig: usize = v_a[src_idx]
  let cnt: usize = v_b[src_idx]
  let obj: i32 = dom_alloc(V_OBJ, 0.0, NONE_IDX, cnt, v_kind, v_num, v_a, v_b, v_next, v_state)
  if obj < 0i32 { return obj }
  let obju: usize = obj as usize
  if obju >= v_kind.len() { return ERR_CAPACITY }
  let mut cur: usize = head_orig
  let mut tail: usize = NONE_IDX
  while cur != NONE_IDX {
    if cur >= v_kind.len() { break }
    let ck: i32 = dom_alloc(v_kind[cur], v_num[cur], v_a[cur], v_b[cur], v_kind, v_num, v_a, v_b, v_next, v_state)
    if ck < 0i32 { return ck }
    let cku: usize = ck as usize
    let v_orig: usize = v_next[cur]
    if v_orig == NONE_IDX || v_orig >= v_kind.len() { return ERR_BAD_JSON }
    let vk: u8 = v_kind[v_orig]
    let cv: i32 = if vk != V_ARR && vk != V_OBJ {
      dom_alloc(vk, v_num[v_orig], v_a[v_orig], v_b[v_orig], v_kind, v_num, v_a, v_b, v_next, v_state)
    } else {
      dom_clone_node(v_orig, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    if cv < 0i32 { return cv }
    let cvu: usize = cv as usize
    if cku >= v_kind.len() || cvu >= v_kind.len() { return ERR_CAPACITY }
    v_next[cku] = cvu
    if tail == NONE_IDX { v_a[obju] = cku } else if tail < v_kind.len() { v_next[tail] = cku }
    tail = cvu
    cur = v_next[v_orig]
  }
  obj
}

fn json_skip_ws(src: &[u8], len: usize, pos0: usize) -> usize {
  let slim: usize = if len < src.len() { len } else { src.len() }
  let mut p: usize = pos0
  while p < slim {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  p
}

fn parse_json_string_into(
  src: &[u8],
  len: usize,
  pos0: usize,
  quote: u8,
  dst: &mut [u8],
  dpos0: usize,
  out_meta: &mut [usize]
) -> i32 {
  // pos0 points at opening quote
  let slim: usize = if len < src.len() { len } else { src.len() }
  let dcap: usize = dst.len()
  if pos0 >= slim || src[pos0] != quote { return ERR_BAD_JSON }
  let mut p: usize = pos0 + 1usize
  let mut dp: usize = dpos0
  let mut hi: u8 = 0u8
  while p < slim && dp < dcap {
    let c: u8 = src[p]
    if c == quote {
      if out_meta.len() >= 5usize {
        out_meta[3usize] = p + 1usize
        out_meta[4usize] = dp
      } else {
        out_meta[0usize] = p + 1usize
        out_meta[1usize] = dp
      }
      return OK
    }
    if c < 32u8 || c == 92u8 || c >= 128u8 { break }
    dst[dp] = c
    dp = dp + 1usize
    p = p + 1usize
  }
  while p < slim {
    let c: u8 = src[p]
    if c == quote {
      if hi >= 128u8 {
        if !validate_utf8(dst, dpos0, dp - dpos0) { return ERR_BAD_UTF8 }
      }
      if out_meta.len() >= 5usize {
        out_meta[3usize] = p + 1usize
        out_meta[4usize] = dp
      } else {
        out_meta[0usize] = p + 1usize
        out_meta[1usize] = dp
      }
      return OK
    }
    if c < 32u8 { return ERR_BAD_JSON }
    if c != 92u8 {
      if dp >= dcap { return ERR_CAPACITY }
      dst[dp] = c
      hi = hi | c
      dp = dp + 1usize
      p = p + 1usize
    } else {
      p = p + 1usize
      if p >= slim { return ERR_BAD_JSON }
      let e: u8 = src[p]
      if e == 34u8 || e == 39u8 || e == 92u8 || e == 47u8 || e == 98u8 || e == 102u8 || e == 110u8 || e == 114u8 || e == 116u8 {
        if quote == 34u8 && e == 39u8 { return ERR_BAD_JSON }
        if quote == 39u8 && e == 34u8 { return ERR_BAD_JSON }
        let out_b: u8 =
          if e == 98u8 { 8u8 }
          else if e == 102u8 { 12u8 }
          else if e == 110u8 { 10u8 }
          else if e == 114u8 { 13u8 }
          else if e == 116u8 { 9u8 }
          else { e }
        if dp >= dcap { return ERR_CAPACITY }
        dst[dp] = out_b
        dp = dp + 1usize
        p = p + 1usize
      } else if e == 117u8 {
        if p + 4usize >= slim { return ERR_BAD_JSON }
        let h0: i32 = hex_val(src[p + 1usize])
        let h1: i32 = hex_val(src[p + 2usize])
        let h2: i32 = hex_val(src[p + 3usize])
        let h3: i32 = hex_val(src[p + 4usize])
        if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return ERR_BAD_JSON }
        let mut cp: u32 = ((h0 as u32) << 12u32) | ((h1 as u32) << 8u32) | ((h2 as u32) << 4u32) | (h3 as u32)
        p = p + 5usize
        if cp >= 55296u32 && cp <= 56319u32 {
          if p + 5usize >= slim || src[p] != 92u8 || src[p + 1usize] != 117u8 {
            return ERR_BAD_UTF8
          }
          let l0: i32 = hex_val(src[p + 2usize])
          let l1: i32 = hex_val(src[p + 3usize])
          let l2: i32 = hex_val(src[p + 4usize])
          let l3: i32 = hex_val(src[p + 5usize])
          if l0 < 0i32 || l1 < 0i32 || l2 < 0i32 || l3 < 0i32 { return ERR_BAD_UTF8 }
          let lo: u32 = ((l0 as u32) << 12u32) | ((l1 as u32) << 8u32) | ((l2 as u32) << 4u32) | (l3 as u32)
          if lo < 56320u32 || lo > 57343u32 { return ERR_BAD_UTF8 }
          cp = 65536u32 + (((cp - 55296u32) << 10u32) | (lo - 56320u32))
          p = p + 6usize
        } else if cp >= 56320u32 && cp <= 57343u32 {
          return ERR_BAD_UTF8
        }
        let np: i64 = push_utf8_cp(dst, dp, cp)
        if np < 0i64 { return np as i32 }
        dp = np as usize
      } else {
        return ERR_BAD_JSON
      }
    }
  }
  ERR_BAD_JSON
}

fn parse_json_number_at(src: &[u8], len: usize, pos0: usize, out_num: &mut [f64], out_idx: usize, v_state: &mut [usize]) -> i32
  requires v_state.len >= 3usize
{
  let slim: usize = if len < src.len() { len } else { src.len() }
  let mut p: usize = pos0
  let mut neg: bool = false
  if p < slim && src[p] == 45u8 {
    neg = true
    p = p + 1usize
  }
  if p >= slim { return ERR_BAD_JSON }
  let d0: u8 = src[p]
  if d0 < 48u8 || d0 > 57u8 { return ERR_BAD_JSON }
  let mut val: f64 = 0.0
  if d0 == 48u8 {
    p = p + 1usize
    if p < slim {
      let c1: u8 = src[p]
      if c1 >= 48u8 && c1 <= 57u8 { return ERR_BAD_JSON }
    }
  } else {
    let mut iv: u64 = (d0 - 48u8) as u64
    let mut nd: usize = 1usize
    p = p + 1usize
    while p < slim {
      let c: u8 = src[p]
      if c < 48u8 || c > 57u8 { break }
      let d: u64 = (c - 48u8) as u64
      if nd < 18usize {
        iv = iv * 10u64 + d
      } else if nd == 18usize {
        val = (iv as f64) * 10.0 + (d as f64)
      } else {
        val = val * 10.0 + (d as f64)
      }
      nd = nd + 1usize
      p = p + 1usize
    }
    if nd <= 18usize { val = iv as f64 }
  }
  if p < slim && src[p] == 46u8 {
    p = p + 1usize
    if p >= slim { return ERR_BAD_JSON }
    let cf: u8 = src[p]
    if cf < 48u8 || cf > 57u8 { return ERR_BAD_JSON }
    let mut scale: f64 = 0.1
    while p < slim {
      let c: u8 = src[p]
      if c < 48u8 || c > 57u8 { break }
      val = val + ((c - 48u8) as f64) * scale
      scale = scale * 0.1
      p = p + 1usize
    }
  }
  if p < slim {
    let ce: u8 = src[p]
    if ce == 101u8 || ce == 69u8 {
      p = p + 1usize
      let mut eneg: bool = false
      if p < slim {
        let cs: u8 = src[p]
        if cs == 43u8 || cs == 45u8 {
          if cs == 45u8 { eneg = true }
          p = p + 1usize
        }
      }
      if p >= slim { return ERR_BAD_JSON }
      let cd: u8 = src[p]
      if cd < 48u8 || cd > 57u8 { return ERR_BAD_JSON }
      let mut exp: i32 = 0i32
      while p < slim {
        let c: u8 = src[p]
        if c < 48u8 || c > 57u8 { break }
        if exp < 1000i32 { exp = exp * 10i32 + ((c - 48u8) as i32) }
        p = p + 1usize
      }
      let mut e: i32 = exp
      while e > 0i32 {
        if eneg { val = val / 10.0 } else { val = val * 10.0 }
        e = e - 1i32
      }
    }
  }
  if neg { val = 0.0 - val }
  if out_idx >= out_num.len() { return ERR_CAPACITY }
  out_num[out_idx] = val
  v_state[2usize] = p
  OK
}

fn json_parse_val(
  src: &[u8],
  len: usize,
  depth: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let slim: usize = if len < src.len() { len } else { src.len() }
  let p0: usize = v_state[2usize]
  let p: usize = if p0 < slim && src[p0] <= 32u8 { json_skip_ws(src, slim, p0) } else { p0 }
  v_state[2usize] = p
  if p >= slim { return ERR_BAD_JSON }
  let c: u8 = src[p]

  if c == 110u8 { // null
    if p + 4usize <= slim && slim <= src.len() {
      let s: &[u8] = &src[p..(p + 4usize)]
      if s.len() >= 4usize && s[1usize] == 117u8 && s[2usize] == 108u8 && s[3usize] == 108u8 {
        v_state[2usize] = p + 4usize
        return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
    }
    return ERR_BAD_JSON
  }
  if c == 116u8 { // true
    if p + 4usize <= slim && slim <= src.len() {
      let s: &[u8] = &src[p..(p + 4usize)]
      if s.len() >= 4usize && s[1usize] == 114u8 && s[2usize] == 117u8 && s[3usize] == 101u8 {
        v_state[2usize] = p + 4usize
        return dom_alloc(V_TRUE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
    }
    return ERR_BAD_JSON
  }
  if c == 102u8 { // false
    if p + 5usize <= slim && slim <= src.len() {
      let s: &[u8] = &src[p..(p + 5usize)]
      if s.len() >= 5usize && s[1usize] == 97u8 && s[2usize] == 108u8 && s[3usize] == 115u8 && s[4usize] == 101u8 {
        v_state[2usize] = p + 5usize
        return dom_alloc(V_FALSE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
    }
    return ERR_BAD_JSON
  }
  if c == 34u8 { // string
    let dstart: usize = v_state[1usize]
    let rc: i32 = parse_json_string_into(src, slim, p, 34u8, v_pool, dstart, v_state)
    if rc != OK { return rc }
    let dend: usize = v_state[4usize]
    v_state[2usize] = v_state[3usize]
    v_state[1usize] = dend
    return dom_alloc(V_STR, 0.0, dstart, dend - dstart, v_kind, v_num, v_a, v_b, v_next, v_state)
  }
  if c == 91u8 { // array
    v_state[2usize] = p + 1usize
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let p20: usize = v_state[2usize]
    let p2: usize = if p20 < slim && src[p20] <= 32u8 { json_skip_ws(src, slim, p20) } else { p20 }
    v_state[2usize] = p2
    if p2 < slim && src[p2] == 93u8 {
      v_state[2usize] = p2 + 1usize
      return arr
    }
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    let arru: usize = arr as usize
    if arru >= v_kind.len() { return ERR_CAPACITY }
    while true {
      let elem: i32 = json_parse_val(src, slim, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if elem < 0i32 { return elem }
      let elu: usize = elem as usize
      if tail == NONE_IDX { v_a[arru] = elu } else if tail < v_kind.len() { v_next[tail] = elu }
      tail = elu
      cnt = cnt + 1usize
      let p30: usize = v_state[2usize]
      let p3: usize = if p30 < slim && src[p30] <= 32u8 { json_skip_ws(src, slim, p30) } else { p30 }
      v_state[2usize] = p3
      if p3 >= slim || p3 >= src.len() { return ERR_BAD_JSON }
      if src[p3] == 93u8 {
        v_state[2usize] = p3 + 1usize
        v_b[arru] = cnt
        return arr
      }
      if src[p3] != 44u8 { return ERR_BAD_JSON }
      v_state[2usize] = p3 + 1usize
    }
    return ERR_BAD_JSON
  }
  if c == 123u8 { // object
    v_state[2usize] = p + 1usize
    let obj: i32 = dom_alloc(V_OBJ, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    if obj < 0i32 { return obj }
    let p20: usize = v_state[2usize]
    let p2: usize = if p20 < slim && src[p20] <= 32u8 { json_skip_ws(src, slim, p20) } else { p20 }
    v_state[2usize] = p2
    if p2 < slim && src[p2] == 125u8 {
      v_state[2usize] = p2 + 1usize
      return obj
    }
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    while true {
      let pk0: usize = v_state[2usize]
      let pk: usize = if pk0 < slim && src[pk0] <= 32u8 { json_skip_ws(src, slim, pk0) } else { pk0 }
      v_state[2usize] = pk
      if pk >= slim || src[pk] != 34u8 { return ERR_BAD_JSON }
      if depth + 1usize > MAX_DEPTH { return ERR_DEPTH }
      let kstart: usize = v_state[1usize]
      let krc: i32 = parse_json_string_into(src, slim, pk, 34u8, v_pool, kstart, v_state)
      if krc != OK { return krc }
      let kend: usize = v_state[4usize]
      v_state[2usize] = v_state[3usize]
      v_state[1usize] = kend
      let knode: i32 = dom_alloc(V_STR, 0.0, kstart, kend - kstart, v_kind, v_num, v_a, v_b, v_next, v_state)
      if knode < 0i32 { return knode }
      let pc0: usize = v_state[2usize]
      let pc: usize = if pc0 < slim && src[pc0] <= 32u8 { json_skip_ws(src, slim, pc0) } else { pc0 }
      v_state[2usize] = pc
      if pc >= slim || src[pc] != 58u8 { return ERR_BAD_JSON }
      v_state[2usize] = pc + 1usize
      let vnode: i32 = json_parse_val(src, slim, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if vnode < 0i32 { return vnode }
      v_next[knode as usize] = vnode as usize
      if tail == NONE_IDX { v_a[obj as usize] = knode as usize } else { v_next[tail] = knode as usize }
      tail = vnode as usize
      cnt = cnt + 1usize
      let p30: usize = v_state[2usize]
      let p3: usize = if p30 < slim && src[p30] <= 32u8 { json_skip_ws(src, slim, p30) } else { p30 }
      v_state[2usize] = p3
      if p3 >= slim { return ERR_BAD_JSON }
      if src[p3] == 125u8 {
        v_state[2usize] = p3 + 1usize
        v_b[obj as usize] = cnt
        return obj
      }
      if src[p3] != 44u8 { return ERR_BAD_JSON }
      v_state[2usize] = p3 + 1usize
    }
    return ERR_BAD_JSON
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    let idx: usize = v_state[0usize]
    if idx >= v_kind.len() || idx >= v_num.len() || idx >= v_a.len() || idx >= v_b.len() || idx >= v_next.len() {
      return ERR_CAPACITY
    }
    let rc: i32 = parse_json_number_at(src, slim, p, v_num, idx, v_state)
    if rc != OK { return rc }
    dom_alloc_at(idx, V_NUM, v_num[idx], 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next)
    v_state[0usize] = idx + 1usize
    return idx as i32
  }
  ERR_BAD_JSON
}

fn json_decode_slice(
  src: &[u8],
  start: usize,
  end: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  v_state[2usize] = start
  let root: i32 = json_parse_val(src, end, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  if root < 0i32 { return root }
  let tail: usize = json_skip_ws(src, end, v_state[2usize])
  if tail != end { return ERR_BAD_JSON }
  root
}

fn json_decode(
  src: &[u8],
  len: usize,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  v_state[2usize] = 0usize
  let root: i32 = json_parse_val(src, len, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  if root < 0i32 { return root }
  let tail: usize = json_skip_ws(src, len, v_state[2usize])
  if tail != len { return ERR_BAD_JSON }
  root
}

fn emit_byte(dst: &mut [u8], dcap: usize, pos: usize, b: u8) -> i64 {
  if pos >= dcap || pos >= dst.len() { return ERR_CAPACITY as i64 }
  dst[pos] = b
  (pos + 1usize) as i64
}

fn emit_tag(dst: &mut [u8], dcap: usize, pos: usize, tag: u8) -> i64 {
  let lim: usize = if dcap < dst.len() { dcap } else { dst.len() }
  if tag == 0u8 { // null
    if pos + 4usize > lim || lim > dst.len() { return ERR_CAPACITY as i64 }
    let s: &mut [u8] = &mut dst[pos..(pos + 4usize)]
    if s.len() < 4usize { return ERR_CAPACITY as i64 }
    s[0usize] = 110u8; s[1usize] = 117u8; s[2usize] = 108u8; s[3usize] = 108u8
    return (pos + 4usize) as i64
  }
  if tag == 1u8 { // true
    if pos + 4usize > lim || lim > dst.len() { return ERR_CAPACITY as i64 }
    let s: &mut [u8] = &mut dst[pos..(pos + 4usize)]
    if s.len() < 4usize { return ERR_CAPACITY as i64 }
    s[0usize] = 116u8; s[1usize] = 114u8; s[2usize] = 117u8; s[3usize] = 101u8
    return (pos + 4usize) as i64
  }
  if tag == 2u8 { // false
    if pos + 5usize > lim || lim > dst.len() { return ERR_CAPACITY as i64 }
    let s: &mut [u8] = &mut dst[pos..(pos + 5usize)]
    if s.len() < 5usize { return ERR_CAPACITY as i64 }
    s[0usize] = 102u8; s[1usize] = 97u8; s[2usize] = 108u8; s[3usize] = 115u8; s[4usize] = 101u8
    return (pos + 5usize) as i64
  }
  if pos + 4usize > lim || lim > dst.len() { return ERR_CAPACITY as i64 }
  let s: &mut [u8] = &mut dst[pos..(pos + 4usize)]
  if s.len() < 4usize { return ERR_CAPACITY as i64 }
  s[0usize] = 92u8; s[1usize] = 117u8; s[2usize] = 48u8; s[3usize] = 48u8
  (pos + 4usize) as i64
}

fn emit_esc2(dst: &mut [u8], dcap: usize, pos: usize, b1: u8) -> i64 {
  let lim: usize = if dcap < dst.len() { dcap } else { dst.len() }
  if pos + 2usize > lim { return ERR_CAPACITY as i64 }
  dst[pos] = 92u8; dst[pos + 1usize] = b1
  (pos + 2usize) as i64
}

fn emit_u64_json(dst: &mut [u8], dcap: usize, pos: usize, val: u64) -> i64 {
  let lim: usize = if dcap < dst.len() { dcap } else { dst.len() }
  if val < 10u64 {
    if pos + 1usize > lim { return ERR_CAPACITY as i64 }
    dst[pos] = (48u64 + val) as u8
    return (pos + 1usize) as i64
  }
  if val < 100u64 {
    if pos + 2usize > lim { return ERR_CAPACITY as i64 }
    dst[pos] = (48u64 + (val / 10u64)) as u8
    dst[pos + 1usize] = (48u64 + (val % 10u64)) as u8
    return (pos + 2usize) as i64
  }
  if val < 1000u64 {
    if pos + 3usize > lim { return ERR_CAPACITY as i64 }
    let q: u64 = val / 10u64
    dst[pos] = (48u64 + (q / 10u64)) as u8
    dst[pos + 1usize] = (48u64 + (q % 10u64)) as u8
    dst[pos + 2usize] = (48u64 + (val % 10u64)) as u8
    return (pos + 3usize) as i64
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  if pos + n > lim { return ERR_CAPACITY as i64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    dst[pos + i] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
  }
  (pos + n) as i64
}

fn emit_frac9(dst: &mut [u8], dcap: usize, pos: usize, frac: u64) -> i64 {
  let mut p: i64 = emit_byte(dst, dcap, pos, 46u8)
  if p < 0i64 { return p }
  let mut dig = [48u8, 48u8, 48u8, 48u8, 48u8, 48u8, 48u8, 48u8, 48u8]
  let mut tmp: u64 = frac
  for i in 0usize..9usize {
    dig[8usize - i] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
  }
  let mut last: usize = 9usize
  while last > 1usize && dig[last - 1usize] == 48u8 { last = last - 1usize }
  let pu: usize = p as usize
  let lim: usize = if dcap < dst.len() { dcap } else { dst.len() }
  if pu + last > lim { return ERR_CAPACITY as i64 }
  for i in 0usize..last { dst[pu + i] = dig[i] }
  (pu + last) as i64
}

fn emit_num_json(dst: &mut [u8], dcap: usize, pos: usize, val: f64) -> i64 {
  if val != val { return emit_tag(dst, dcap, pos, 0u8) }
  if val == 0.0 { return emit_byte(dst, dcap, pos, 48u8) }
  let mut p: i64 = pos as i64
  let neg: bool = val < 0.0
  let x: f64 = if neg { 0.0 - val } else { val }
  if neg {
    p = emit_byte(dst, dcap, p as usize, 45u8)
    if p < 0i64 { return p }
  }
  if x >= 1.0 && x <= 9007199254740991.0 {
    let xi: u64 = x as u64
    if (xi as f64) == x {
      return emit_u64_json(dst, dcap, p as usize, xi)
    }
  }
  if x >= 0.0001 && x < 1000000000000.0 {
    let whole_f: f64 = f64_floor(x)
    let mut whole: u64 = whole_f as u64
    let frac_f: f64 = (x - whole_f) * 1000000000.0 + 0.5
    let mut frac: u64 = f64_floor(frac_f) as u64
    if frac >= 1000000000u64 {
      whole = whole + 1u64
      frac = frac - 1000000000u64
    }
    p = emit_u64_json(dst, dcap, p as usize, whole)
    if p < 0i64 { return p }
    if frac == 0u64 { return p }
    return emit_frac9(dst, dcap, p as usize, frac)
  }
  let mut m: f64 = x
  let mut exp10: i32 = 0i32
  while m >= 10.0 {
    if m >= 1.0e16 { m = m / 1.0e16; exp10 = exp10 + 16i32 }
    else if m >= 1.0e4 { m = m / 1.0e4; exp10 = exp10 + 4i32 }
    else { m = m / 10.0; exp10 = exp10 + 1i32 }
  }
  while m < 1.0 {
    if m < 1.0e-15 { m = m * 1.0e16; exp10 = exp10 - 16i32 }
    else if m < 1.0e-3 { m = m * 1.0e4; exp10 = exp10 - 4i32 }
    else { m = m * 10.0; exp10 = exp10 - 1i32 }
  }
  let mut scaled: u64 = f64_floor(m * 1000000000.0 + 0.5) as u64
  if scaled >= 10000000000u64 { scaled = scaled / 10u64; exp10 = exp10 + 1i32 }
  let lead: u64 = scaled / 1000000000u64
  let rem: u64 = scaled % 1000000000u64
  p = emit_byte(dst, dcap, p as usize, (48u64 + lead) as u8)
  if p < 0i64 { return p }
  if rem > 0u64 {
    p = emit_frac9(dst, dcap, p as usize, rem)
    if p < 0i64 { return p }
  }
  p = emit_byte(dst, dcap, p as usize, 101u8)
  if p < 0i64 { return p }
  if exp10 < 0i32 {
    p = emit_byte(dst, dcap, p as usize, 45u8)
    if p < 0i64 { return p }
    return emit_u64_json(dst, dcap, p as usize, (0i32 - exp10) as u64)
  }
  p = emit_byte(dst, dcap, p as usize, 43u8)
  if p < 0i64 { return p }
  emit_u64_json(dst, dcap, p as usize, exp10 as u64)
}

fn emit_str_ascii_fast(dst: &mut [u8], pos: usize, pool: &[u8], off: usize, len: usize) -> bool
  requires pos + len <= dst.len() && off + len <= pool.len()
{
  for i in 0usize..len {
    let c: u8 = pool[off + i]
    if c < 32u8 || c == 34u8 || c == 92u8 { return false }
    dst[pos + i] = c
  }
  true
}

fn emit_str_json(dst: &mut [u8], dcap: usize, pos: usize, pool: &[u8], off: usize, len: usize) -> i64 {
  let lim: usize = if dcap < dst.len() { dcap } else { dst.len() }
  if pos >= lim { return ERR_CAPACITY as i64 }
  dst[pos] = 34u8
  let mut p: usize = pos + 1usize
  let plen: usize = pool.len()
  if off <= plen && len <= plen - off && p + len < lim && p + len <= dst.len() && off + len <= pool.len() {
    if emit_str_ascii_fast(dst, p, pool, off, len) {
      dst[p + len] = 34u8
      return (p + len + 1usize) as i64
    }
  }
  let mut i: usize = 0usize
  while i < len && off + i < plen {
    let c: u8 = pool[off + i]
    if c >= 32u8 && c != 34u8 && c != 92u8 {
      if p >= lim { return ERR_CAPACITY as i64 }
      dst[p] = c
      p = p + 1usize
    } else {
      let mut np: i64 = 0i64
      if c == 34u8 { np = emit_esc2(dst, lim, p, 34u8) }
      else if c == 92u8 { np = emit_esc2(dst, lim, p, 92u8) }
      else if c == 8u8 { np = emit_esc2(dst, lim, p, 98u8) }
      else if c == 12u8 { np = emit_esc2(dst, lim, p, 102u8) }
      else if c == 10u8 { np = emit_esc2(dst, lim, p, 110u8) }
      else if c == 13u8 { np = emit_esc2(dst, lim, p, 114u8) }
      else if c == 9u8 { np = emit_esc2(dst, lim, p, 116u8) }
      else {
        np = emit_tag(dst, lim, p, 3u8)
        if np < 0i64 { return np }
        let hi: u8 = (c >> 4u8) & 15u8
        let lo: u8 = c & 15u8
        let pu: usize = np as usize
        if pu + 2usize > lim { return ERR_CAPACITY as i64 }
        dst[pu] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
        dst[pu + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
        np = (pu + 2usize) as i64
      }
      if np < 0i64 { return np }
      p = np as usize
    }
    i = i + 1usize
  }
  if p >= lim { return ERR_CAPACITY as i64 }
  dst[p] = 34u8
  (p + 1usize) as i64
}

fn json_encode_node(
  idx: usize,
  depth: usize,
  v_kind: &[u8],
  v_num: &[f64],
  v_a: &[usize],
  v_b: &[usize],
  v_next: &[usize],
  v_pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize
) -> i64
  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH as i64 }
  if idx >= v_kind.len() { return ERR_CAPACITY as i64 }
  let k: u8 = v_kind[idx]
  if k == V_NULL { return emit_tag(dst, dcap, pos, 0u8) }
  if k == V_FALSE { return emit_tag(dst, dcap, pos, 2u8) }
  if k == V_TRUE { return emit_tag(dst, dcap, pos, 1u8) }
  if k == V_NUM { return emit_num_json(dst, dcap, pos, v_num[idx]) }
  if k == V_STR { return emit_str_json(dst, dcap, pos, v_pool, v_a[idx], v_b[idx]) }
  if k == V_ARR {
    let mut p: i64 = emit_byte(dst, dcap, pos, 91u8)
    if p < 0i64 { return p }
    let mut cur: usize = v_a[idx]
    let mut first: bool = true
    while cur != NONE_IDX {
      if !first {
        p = emit_byte(dst, dcap, p as usize, 44u8)
        if p < 0i64 { return p }
      }
      first = false
      p = json_encode_node(cur, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool, dst, dcap, p as usize)
      if p < 0i64 { return p }
      cur = v_next[cur]
    }
    return emit_byte(dst, dcap, p as usize, 93u8)
  }
  if k == V_OBJ {
    let mut p: i64 = emit_byte(dst, dcap, pos, 123u8)
    if p < 0i64 { return p }
    let mut cur: usize = v_a[idx]
    let mut first: bool = true
    while cur != NONE_IDX {
      if !first {
        p = emit_byte(dst, dcap, p as usize, 44u8)
        if p < 0i64 { return p }
      }
      first = false
      p = emit_str_json(dst, dcap, p as usize, v_pool, v_a[cur], v_b[cur])
      if p < 0i64 { return p }
      p = emit_byte(dst, dcap, p as usize, 58u8)
      if p < 0i64 { return p }
      let vnode: usize = v_next[cur]
      if vnode == NONE_IDX { return ERR_BAD_JSON as i64 }
      p = json_encode_node(vnode, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool, dst, dcap, p as usize)
      if p < 0i64 { return p }
      cur = v_next[vnode]
    }
    return emit_byte(dst, dcap, p as usize, 125u8)
  }
  ERR_TYPE as i64
}

// ============================================================================
// 3. Query AST Arena & JMESPath Pratt Compiler (Depth <= 64)
// ============================================================================
// AST state:
//   a_state[0] = node_count
//   a_state[1] = pool_used
//   a_state[2] = svals_used (i64 array for indices/slices)
//   a_state[3] = tok_pos (cursor in token stream)
//   a_state[4] = tok_count

// Token kinds for JMESPath lexer
const T_EOF: u8 = 0u8
const T_IDENT: u8 = 1u8
const T_QIDENT: u8 = 2u8
const T_RAWSTR: u8 = 3u8
const T_LITERAL: u8 = 4u8
const T_NUM: u8 = 5u8
const T_DOT: u8 = 6u8
const T_STAR: u8 = 7u8
const T_AT: u8 = 8u8
const T_AMP: u8 = 9u8
const T_PIPE: u8 = 10u8
const T_OR: u8 = 11u8
const T_AND: u8 = 12u8
const T_NOT: u8 = 13u8
const T_EQ: u8 = 14u8
const T_NE: u8 = 15u8
const T_LT: u8 = 16u8
const T_LE: u8 = 17u8
const T_GT: u8 = 18u8
const T_GE: u8 = 19u8
const T_LBRACKET: u8 = 20u8
const T_RBRACKET: u8 = 21u8
const T_LBRACE: u8 = 22u8
const T_RBRACE: u8 = 23u8
const T_LPAREN: u8 = 24u8
const T_RPAREN: u8 = 25u8
const T_COMMA: u8 = 26u8
const T_COLON: u8 = 27u8
const T_FLATTEN: u8 = 28u8
const T_FILTER: u8 = 29u8

fn ast_alloc(
  kind: u8,
  a: usize,
  b: usize,
  c: usize,
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  let idx: usize = a_state[0usize]
  if idx >= a_kind.len() { return ERR_CAPACITY }
  a_kind[idx] = kind
  a_a[idx] = a
  a_b[idx] = b
  a_c[idx] = c
  a_next[idx] = NONE_IDX
  a_num[idx] = 0.0
  a_state[0usize] = idx + 1usize
  idx as i32
}

fn ast_push_sval(v: i64, a_svals: &mut [i64], a_state: &mut [usize]) -> i32
  requires a_state.len >= 5usize
{
  let idx: usize = a_state[2usize]
  if idx >= a_svals.len() { return ERR_CAPACITY }
  a_svals[idx] = v
  a_state[2usize] = idx + 1usize
  idx as i32
}

fn jmes_func_id(pool: &[u8], off: usize, len: usize) -> usize {
  if slice_eq_str(pool, off, len, "length") { return FN_LENGTH }
  if slice_eq_str(pool, off, len, "keys") { return FN_KEYS }
  if slice_eq_str(pool, off, len, "values") { return FN_VALUES }
  if slice_eq_str(pool, off, len, "sort") { return FN_SORT }
  if slice_eq_str(pool, off, len, "sort_by") { return FN_SORT_BY }
  if slice_eq_str(pool, off, len, "reverse") { return FN_REVERSE }
  if slice_eq_str(pool, off, len, "min") { return FN_MIN }
  if slice_eq_str(pool, off, len, "max") { return FN_MAX }
  if slice_eq_str(pool, off, len, "sum") { return FN_SUM }
  if slice_eq_str(pool, off, len, "avg") { return FN_AVG }
  if slice_eq_str(pool, off, len, "contains") { return FN_CONTAINS }
  if slice_eq_str(pool, off, len, "starts_with") { return FN_STARTS_WITH }
  if slice_eq_str(pool, off, len, "ends_with") { return FN_ENDS_WITH }
  if slice_eq_str(pool, off, len, "join") { return FN_JOIN }
  if slice_eq_str(pool, off, len, "type") { return FN_TYPE }
  if slice_eq_str(pool, off, len, "to_string") { return FN_TO_STRING }
  if slice_eq_str(pool, off, len, "to_number") { return FN_TO_NUMBER }
  if slice_eq_str(pool, off, len, "abs") { return FN_ABS }
  if slice_eq_str(pool, off, len, "ceil") { return FN_CEIL }
  if slice_eq_str(pool, off, len, "floor") { return FN_FLOOR }
  if slice_eq_str(pool, off, len, "not_null") { return FN_NOT_NULL }
  0usize
}

fn is_ident_start(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_ident_cont(c: u8) -> bool {
  is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn jmes_lex(
  src: &[u8],
  len: usize,
  t_kind: &mut [u8],
  t_off: &mut [usize],
  t_len: &mut [usize],
  t_ival: &mut [i64],
  a_pool: &mut [u8],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  let mut p: usize = 0usize
  let mut tc: usize = 0usize
  let max_tok: usize = t_kind.len()
  while p < len && p < src.len() {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p = p + 1usize
      continue
    }
    if tc + 1usize >= max_tok { return ERR_CAPACITY }
    if tc >= t_kind.len() { return ERR_CAPACITY }
    if is_ident_start(c) {
      let s0: usize = p
      p = p + 1usize
      while p < len && p < src.len() && is_ident_cont(src[p]) { p = p + 1usize }
      let slen: usize = p - s0
      let poff: usize = a_state[1usize]
      if poff + slen > a_pool.len() { return ERR_CAPACITY }
      for i in 0usize..slen { a_pool[poff + i] = src[s0 + i] }
      a_state[1usize] = poff + slen
      t_kind[tc] = T_IDENT
      t_off[tc] = poff
      t_len[tc] = slen
      t_ival[tc] = 0i64
      tc = tc + 1usize
    } else if c == 34u8 { // quoted identifier "..."
      region qr {
        let mut meta = alloc<usize>(2usize) in qr
        let dstart: usize = a_state[1usize]
        let rc: i32 = parse_json_string_into(src, len, p, 34u8, a_pool, dstart, meta)
        if rc != OK { return ERR_SYNTAX }
        p = meta[0usize]
        a_state[1usize] = meta[1usize]
        t_kind[tc] = T_QIDENT
        t_off[tc] = dstart
        t_len[tc] = meta[1usize] - dstart
        t_ival[tc] = 0i64
        tc = tc + 1usize
      }
    } else if c == 39u8 { // raw string '...'
      p = p + 1usize
      let dstart: usize = a_state[1usize]
      let mut dp: usize = dstart
      let mut closed: bool = false
      while p < len && p < src.len() {
        let ch: u8 = src[p]
        if ch == 39u8 {
          p = p + 1usize
          closed = true
          break
        }
        if ch == 92u8 && p + 1usize < len && p + 1usize < src.len() {
          let nx: u8 = src[p + 1usize]
          if nx == 39u8 || nx == 92u8 {
            if dp >= a_pool.len() { return ERR_CAPACITY }
            a_pool[dp] = nx
            dp = dp + 1usize
            p = p + 2usize
            continue
          }
        }
        if dp >= a_pool.len() { return ERR_CAPACITY }
        a_pool[dp] = ch
        dp = dp + 1usize
        p = p + 1usize
      }
      if !closed { return ERR_SYNTAX }
      a_state[1usize] = dp
      t_kind[tc] = T_RAWSTR
      t_off[tc] = dstart
      t_len[tc] = dp - dstart
      t_ival[tc] = 0i64
      tc = tc + 1usize
    } else if c == 96u8 { // JSON literal `...`
      p = p + 1usize
      let dstart: usize = a_state[1usize]
      let mut dp: usize = dstart
      let mut closed: bool = false
      while p < len && p < src.len() {
        let ch: u8 = src[p]
        if ch == 96u8 {
          p = p + 1usize
          closed = true
          break
        }
        if ch == 92u8 && p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 96u8 {
          if dp >= a_pool.len() { return ERR_CAPACITY }
          a_pool[dp] = 96u8
          dp = dp + 1usize
          p = p + 2usize
          continue
        }
        if dp >= a_pool.len() { return ERR_CAPACITY }
        a_pool[dp] = ch
        dp = dp + 1usize
        p = p + 1usize
      }
      if !closed { return ERR_SYNTAX }
      // Validate literal JSON at compile time (fail-closed!)
      region lr {
        let mut vk = alloc<u8>(256usize) in lr
        let mut vn = alloc<f64>(256usize) in lr
        let mut va = alloc<usize>(256usize) in lr
        let mut vb = alloc<usize>(256usize) in lr
        let mut vx = alloc<usize>(256usize) in lr
        let mut vp = alloc<u8>(2048usize) in lr
        let mut vs = alloc<usize>(5usize) in lr
        vs[0usize] = 0usize; vs[1usize] = 0usize; vs[2usize] = 0usize
        let lslice_len: usize = dp - dstart
        let mut lbuf = alloc<u8>(if lslice_len == 0usize { 1usize } else { lslice_len }) in lr
        for i in 0usize..lslice_len { lbuf[i] = a_pool[dstart + i] }
        let lrc: i32 = json_decode(lbuf, lslice_len, vk, vn, va, vb, vx, vp, vs)
        if lrc < 0i32 { return if lrc == ERR_DEPTH { ERR_DEPTH } else { ERR_SYNTAX } }
      }
      a_state[1usize] = dp
      t_kind[tc] = T_LITERAL
      t_off[tc] = dstart
      t_len[tc] = dp - dstart
      t_ival[tc] = 0i64
      tc = tc + 1usize
    } else if c == 45u8 || (c >= 48u8 && c <= 57u8) { // signed integer token
      let mut neg: bool = false
      if c == 45u8 {
        neg = true
        p = p + 1usize
        if p >= len || p >= src.len() || src[p] < 48u8 || src[p] > 57u8 { return ERR_SYNTAX }
      }
      let mut acc: i64 = 0i64
      while p < len && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 {
        acc = acc * 10i64 + ((src[p] - 48u8) as i64)
        p = p + 1usize
      }
      if neg { acc = 0i64 - acc }
      t_kind[tc] = T_NUM
      t_off[tc] = 0usize
      t_len[tc] = 0usize
      t_ival[tc] = acc
      tc = tc + 1usize
    } else if c == 46u8 {
      t_kind[tc] = T_DOT; tc = tc + 1usize; p = p + 1usize
    } else if c == 42u8 {
      t_kind[tc] = T_STAR; tc = tc + 1usize; p = p + 1usize
    } else if c == 64u8 {
      t_kind[tc] = T_AT; tc = tc + 1usize; p = p + 1usize
    } else if c == 44u8 {
      t_kind[tc] = T_COMMA; tc = tc + 1usize; p = p + 1usize
    } else if c == 58u8 {
      t_kind[tc] = T_COLON; tc = tc + 1usize; p = p + 1usize
    } else if c == 40u8 {
      t_kind[tc] = T_LPAREN; tc = tc + 1usize; p = p + 1usize
    } else if c == 41u8 {
      t_kind[tc] = T_RPAREN; tc = tc + 1usize; p = p + 1usize
    } else if c == 123u8 {
      t_kind[tc] = T_LBRACE; tc = tc + 1usize; p = p + 1usize
    } else if c == 125u8 {
      t_kind[tc] = T_RBRACE; tc = tc + 1usize; p = p + 1usize
    } else if c == 93u8 {
      t_kind[tc] = T_RBRACKET; tc = tc + 1usize; p = p + 1usize
    } else if c == 91u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 93u8 {
        t_kind[tc] = T_FLATTEN; tc = tc + 1usize; p = p + 2usize
      } else if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 63u8 {
        t_kind[tc] = T_FILTER; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_LBRACKET; tc = tc + 1usize; p = p + 1usize
      }
    } else if c == 124u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 124u8 {
        t_kind[tc] = T_OR; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_PIPE; tc = tc + 1usize; p = p + 1usize
      }
    } else if c == 38u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 38u8 {
        t_kind[tc] = T_AND; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_AMP; tc = tc + 1usize; p = p + 1usize
      }
    } else if c == 33u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 61u8 {
        t_kind[tc] = T_NE; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_NOT; tc = tc + 1usize; p = p + 1usize
      }
    } else if c == 61u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 61u8 {
        t_kind[tc] = T_EQ; tc = tc + 1usize; p = p + 2usize
      } else {
        return ERR_SYNTAX
      }
    } else if c == 60u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 61u8 {
        t_kind[tc] = T_LE; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_LT; tc = tc + 1usize; p = p + 1usize
      }
    } else if c == 62u8 {
      if p + 1usize < len && p + 1usize < src.len() && src[p + 1usize] == 61u8 {
        t_kind[tc] = T_GE; tc = tc + 1usize; p = p + 2usize
      } else {
        t_kind[tc] = T_GT; tc = tc + 1usize; p = p + 1usize
      }
    } else {
      return ERR_SYNTAX
    }
  }
  t_kind[tc] = T_EOF
  t_off[tc] = 0usize
  t_len[tc] = 0usize
  t_ival[tc] = 0i64
  a_state[3usize] = 0usize
  a_state[4usize] = tc
  OK
}

fn jmes_bp(tk: u8) -> i32 {
  if tk == T_PIPE { return 1i32 }
  if tk == T_OR { return 2i32 }
  if tk == T_AND { return 3i32 }
  if tk == T_EQ || tk == T_NE || tk == T_LT || tk == T_LE || tk == T_GT || tk == T_GE { return 5i32 }
  if tk == T_FLATTEN { return 9i32 }
  if tk == T_STAR { return 20i32 }
  if tk == T_FILTER { return 21i32 }
  if tk == T_DOT { return 40i32 }
  if tk == T_NOT { return 45i32 }
  if tk == T_LBRACKET { return 55i32 }
  if tk == T_LPAREN { return 60i32 }
  0i32
}

fn jmes_cur_tok(t_kind: &[u8], a_state: &[usize]) -> u8
  requires a_state.len >= 5usize
{
  let p: usize = a_state[3usize]
  if p < t_kind.len() { t_kind[p] } else { T_EOF }
}

fn jmes_parse_slice_or_index(
  lhs: usize,
  t_kind: &[u8],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_ival.len >= t_kind.len
{
  // Called right after consuming '[' when next token is T_NUM or T_COLON
  let mut parts_has = [false, false, false]
  let mut parts_val = [0i64, 0i64, 0i64]
  let mut is_slice: bool = false
  let mut part_i: usize = 0usize

  while true {
    let tk: u8 = jmes_cur_tok(t_kind, a_state)
    if tk == T_RBRACKET {
      a_state[3usize] = a_state[3usize] + 1usize
      break
    }
    if tk == T_NUM {
      if parts_has[part_i] { return ERR_SYNTAX }
      parts_has[part_i] = true
      parts_val[part_i] = t_ival[a_state[3usize]]
      a_state[3usize] = a_state[3usize] + 1usize
    } else if tk == T_COLON {
      is_slice = true
      part_i = part_i + 1usize
      if part_i > 2usize { return ERR_SYNTAX }
      a_state[3usize] = a_state[3usize] + 1usize
    } else {
      return ERR_SYNTAX
    }
  }

  if !is_slice {
    if !parts_has[0usize] { return ERR_SYNTAX }
    let sv: i32 = ast_push_sval(parts_val[0usize], a_svals, a_state)
    if sv < 0i32 { return sv }
    return ast_alloc(J_INDEX, lhs, sv as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }

  if parts_has[2usize] && parts_val[2usize] == 0i64 {
    return ERR_SLICE_STEP
  }
  let mut flags: usize = 0usize
  if parts_has[0usize] { flags = flags | 1usize }
  if parts_has[1usize] { flags = flags | 2usize }
  if parts_has[2usize] { flags = flags | 4usize }
  let s0: i32 = ast_push_sval(parts_val[0usize], a_svals, a_state)
  let s1: i32 = ast_push_sval(parts_val[1usize], a_svals, a_state)
  let s2: i32 = ast_push_sval(if parts_has[2usize] { parts_val[2usize] } else { 1i64 }, a_svals, a_state)
  if s0 < 0i32 || s1 < 0i32 || s2 < 0i32 { return ERR_CAPACITY }
  ast_alloc(J_SLICE, lhs, flags, s0 as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
}

fn jmes_parse_proj_rhs(
  rbp: i32,
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let tk: u8 = jmes_cur_tok(t_kind, a_state)
  if tk == T_DOT {
    a_state[3usize] = a_state[3usize] + 1usize
    let rhs0: i32 = jmes_parse_dot_rhs(rbp, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    return rhs0
  }
  if tk == T_LBRACKET || tk == T_FILTER {
    let cur_n: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if cur_n < 0i32 { return cur_n }
    return jmes_parse_led_loop(cur_n as usize, rbp, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  }
  if jmes_bp(tk) < 10i32 {
    return ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  ERR_SYNTAX
}

fn jmes_parse_dot_rhs(
  rbp: i32,
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let tk: u8 = jmes_cur_tok(t_kind, a_state)
  if tk == T_IDENT || tk == T_QIDENT || tk == T_LBRACKET || tk == T_LBRACE || tk == T_STAR {
    return jmes_parse_expr(rbp, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  }
  ERR_SYNTAX
}

fn jmes_parse_multi_list(
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if jmes_cur_tok(t_kind, a_state) == T_RBRACKET { return ERR_SYNTAX }
  let mut head: usize = NONE_IDX
  let mut tail: usize = NONE_IDX
  let mut cnt: usize = 0usize
  while true {
    let item: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if item < 0i32 { return item }
    if head == NONE_IDX { head = item as usize } else { a_next[tail] = item as usize }
    tail = item as usize
    cnt = cnt + 1usize
    let tk: u8 = jmes_cur_tok(t_kind, a_state)
    if tk == T_RBRACKET {
      a_state[3usize] = a_state[3usize] + 1usize
      break
    }
    if tk != T_COMMA { return ERR_SYNTAX }
    a_state[3usize] = a_state[3usize] + 1usize
  }
  ast_alloc(J_MULTI_LIST, head, cnt, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
}

fn jmes_parse_multi_hash(
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if jmes_cur_tok(t_kind, a_state) == T_RBRACE { return ERR_SYNTAX }
  let mut head: usize = NONE_IDX
  let mut tail: usize = NONE_IDX
  let mut cnt: usize = 0usize
  while true {
    let tk: u8 = jmes_cur_tok(t_kind, a_state)
    if tk != T_IDENT && tk != T_QIDENT { return ERR_SYNTAX }
    let p: usize = a_state[3usize]
    let koff: usize = t_off[p]
    let klen: usize = t_len[p]
    a_state[3usize] = p + 1usize
    if jmes_cur_tok(t_kind, a_state) != T_COLON { return ERR_SYNTAX }
    a_state[3usize] = a_state[3usize] + 1usize
    let val: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if val < 0i32 { return val }
    let pair: i32 = ast_alloc(J_PAIR, koff, klen, val as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if pair < 0i32 { return pair }
    if head == NONE_IDX { head = pair as usize } else { a_next[tail] = pair as usize }
    tail = pair as usize
    cnt = cnt + 1usize
    let tk2: u8 = jmes_cur_tok(t_kind, a_state)
    if tk2 == T_RBRACE {
      a_state[3usize] = a_state[3usize] + 1usize
      break
    }
    if tk2 != T_COMMA { return ERR_SYNTAX }
    a_state[3usize] = a_state[3usize] + 1usize
  }
  ast_alloc(J_MULTI_HASH, head, cnt, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
}

fn jmes_parse_nud(
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let p: usize = a_state[3usize]
  let tk: u8 = jmes_cur_tok(t_kind, a_state)
  a_state[3usize] = p + 1usize

  if tk == T_IDENT {
    if jmes_cur_tok(t_kind, a_state) == T_LPAREN {
      a_state[3usize] = a_state[3usize] + 1usize
      let fid: usize = jmes_func_id(a_pool, t_off[p], t_len[p])
      if fid == 0usize { return ERR_UNKNOWN_FUNC }
      let mut head: usize = NONE_IDX
      let mut tail: usize = NONE_IDX
      let mut argc: usize = 0usize
      if jmes_cur_tok(t_kind, a_state) == T_RPAREN {
        a_state[3usize] = a_state[3usize] + 1usize
      } else {
        while true {
          let arg: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
          if arg < 0i32 { return arg }
          if head == NONE_IDX { head = arg as usize } else { a_next[tail] = arg as usize }
          tail = arg as usize
          argc = argc + 1usize
          let ntk: u8 = jmes_cur_tok(t_kind, a_state)
          if ntk == T_RPAREN { a_state[3usize] = a_state[3usize] + 1usize; break }
          if ntk != T_COMMA { return ERR_SYNTAX }
          a_state[3usize] = a_state[3usize] + 1usize
        }
      }
      return ast_alloc(J_FUNC, fid, head, argc, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    }
    return ast_alloc(J_IDENT, t_off[p], t_len[p], 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_QIDENT {
    return ast_alloc(J_IDENT, t_off[p], t_len[p], 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_RAWSTR {
    return ast_alloc(J_RAWSTR, t_off[p], t_len[p], 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_LITERAL {
    let loff: usize = t_off[p]
    let llen: usize = t_len[p]
    let mut cache_c: usize = 0usize
    if llen > 0usize && llen <= 18usize && loff + llen <= a_pool.len() {
      let mut ok_int: bool = true
      let mut neg_lit: bool = false
      let mut p_lit: usize = loff
      let pend_lit: usize = loff + llen
      if a_pool[p_lit] == 45u8 {
        neg_lit = true
        p_lit = p_lit + 1usize
        if p_lit >= pend_lit { ok_int = false }
      }
      let mut iv_lit: u64 = 0u64
      if ok_int {
        let d0: u8 = a_pool[p_lit]
        if d0 < 48u8 || d0 > 57u8 { ok_int = false }
        else if d0 == 48u8 && p_lit + 1usize < pend_lit { ok_int = false }
        else {
          while p_lit < pend_lit {
            let c: u8 = a_pool[p_lit]
            if c < 48u8 || c > 57u8 { ok_int = false; break }
            iv_lit = iv_lit * 10u64 + ((c - 48u8) as u64)
            p_lit = p_lit + 1usize
          }
        }
      }
      if ok_int {
        let sv: i64 = if neg_lit { 0i64 - (iv_lit as i64) } else { iv_lit as i64 }
        let sidx: i32 = ast_push_sval(sv, a_svals, a_state)
        if sidx >= 0i32 { cache_c = (sidx as usize) + 1usize }
      }
    }
    return ast_alloc(J_LITERAL, loff, llen, cache_c, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_AT {
    return ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_NOT {
    let inner: i32 = jmes_parse_expr(45i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if inner < 0i32 { return inner }
    return ast_alloc(J_NOT, inner as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_AMP {
    let inner: i32 = jmes_parse_expr(2i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if inner < 0i32 { return inner }
    return ast_alloc(J_EXPREF, inner as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_LPAREN {
    let inner: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if inner < 0i32 { return inner }
    if jmes_cur_tok(t_kind, a_state) != T_RPAREN { return ERR_SYNTAX }
    a_state[3usize] = a_state[3usize] + 1usize
    return inner
  }
  if tk == T_STAR {
    let cur: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if cur < 0i32 { return cur }
    let ow: i32 = ast_alloc(J_OBJ_WILD, cur as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if ow < 0i32 { return ow }
    let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if rhs < 0i32 { return rhs }
    return ast_alloc(J_PROJECT, ow as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_FLATTEN {
    let cur: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if cur < 0i32 { return cur }
    let fl: i32 = ast_alloc(J_FLATTEN, cur as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if fl < 0i32 { return fl }
    let rhs: i32 = jmes_parse_proj_rhs(9i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if rhs < 0i32 { return rhs }
    return ast_alloc(J_PROJECT, fl as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_FILTER {
    let cond: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if cond < 0i32 { return cond }
    if jmes_cur_tok(t_kind, a_state) != T_RBRACKET { return ERR_SYNTAX }
    a_state[3usize] = a_state[3usize] + 1usize
    let cur: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if cur < 0i32 { return cur }
    let flt: i32 = ast_alloc(J_FILTER, cur as usize, cond as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    if flt < 0i32 { return flt }
    let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if rhs < 0i32 { return rhs }
    return ast_alloc(J_PROJECT, flt as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if tk == T_LBRACKET {
    let nxt: u8 = jmes_cur_tok(t_kind, a_state)
    if nxt == T_STAR {
      a_state[3usize] = a_state[3usize] + 1usize
      if jmes_cur_tok(t_kind, a_state) != T_RBRACKET { return ERR_SYNTAX }
      a_state[3usize] = a_state[3usize] + 1usize
      let cur: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if cur < 0i32 { return cur }
      let lw: i32 = ast_alloc(J_LIST_WILD, cur as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if lw < 0i32 { return lw }
      let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      return ast_alloc(J_PROJECT, lw as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    }
    if nxt == T_NUM || nxt == T_COLON {
      let cur: i32 = ast_alloc(J_CURRENT, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if cur < 0i32 { return cur }
      let idx_or_sl: i32 = jmes_parse_slice_or_index(cur as usize, t_kind, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_svals, a_state)
      if idx_or_sl < 0i32 { return idx_or_sl }
      if a_kind[idx_or_sl as usize] == J_SLICE {
        let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
        if rhs < 0i32 { return rhs }
        return ast_alloc(J_PROJECT, idx_or_sl as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      }
      return idx_or_sl
    }
    return jmes_parse_multi_list(depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  }
  if tk == T_LBRACE {
    return jmes_parse_multi_hash(depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  }
  ERR_SYNTAX
}

fn jmes_parse_led_loop(
  left0: usize,
  rbp: i32,
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut left: usize = left0
  while true {
    let tk: u8 = jmes_cur_tok(t_kind, a_state)
    let lbp: i32 = jmes_bp(tk)
    if rbp >= lbp { break }
    a_state[3usize] = a_state[3usize] + 1usize

    if tk == T_DOT {
      if jmes_cur_tok(t_kind, a_state) == T_STAR {
        a_state[3usize] = a_state[3usize] + 1usize
        let ow: i32 = ast_alloc(J_OBJ_WILD, left, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if ow < 0i32 { return ow }
        let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
        if rhs < 0i32 { return rhs }
        let pr: i32 = ast_alloc(J_PROJECT, ow as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if pr < 0i32 { return pr }
        left = pr as usize
      } else {
        let rhs: i32 = jmes_parse_dot_rhs(40i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
        if rhs < 0i32 { return rhs }
        let se: i32 = ast_alloc(J_SUBEXPR, left, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if se < 0i32 { return se }
        left = se as usize
      }
    } else if tk == T_LBRACKET {
      let nxt: u8 = jmes_cur_tok(t_kind, a_state)
      if nxt == T_STAR {
        a_state[3usize] = a_state[3usize] + 1usize
        if jmes_cur_tok(t_kind, a_state) != T_RBRACKET { return ERR_SYNTAX }
        a_state[3usize] = a_state[3usize] + 1usize
        let lw: i32 = ast_alloc(J_LIST_WILD, left, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if lw < 0i32 { return lw }
        let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
        if rhs < 0i32 { return rhs }
        let pr: i32 = ast_alloc(J_PROJECT, lw as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if pr < 0i32 { return pr }
        left = pr as usize
      } else if nxt == T_NUM || nxt == T_COLON {
        let idx_or_sl: i32 = jmes_parse_slice_or_index(left, t_kind, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_svals, a_state)
        if idx_or_sl < 0i32 { return idx_or_sl }
        if a_kind[idx_or_sl as usize] == J_SLICE {
          let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
          if rhs < 0i32 { return rhs }
          let pr: i32 = ast_alloc(J_PROJECT, idx_or_sl as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
          if pr < 0i32 { return pr }
          left = pr as usize
        } else {
          left = idx_or_sl as usize
        }
      } else {
        return ERR_SYNTAX
      }
    } else if tk == T_FLATTEN {
      let fl: i32 = ast_alloc(J_FLATTEN, left, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if fl < 0i32 { return fl }
      let rhs: i32 = jmes_parse_proj_rhs(9i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let pr: i32 = ast_alloc(J_PROJECT, fl as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if pr < 0i32 { return pr }
      left = pr as usize
    } else if tk == T_FILTER {
      let cond: i32 = jmes_parse_expr(0i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if cond < 0i32 { return cond }
      if jmes_cur_tok(t_kind, a_state) != T_RBRACKET { return ERR_SYNTAX }
      a_state[3usize] = a_state[3usize] + 1usize
      let flt: i32 = ast_alloc(J_FILTER, left, cond as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if flt < 0i32 { return flt }
      let rhs: i32 = jmes_parse_proj_rhs(20i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let pr: i32 = ast_alloc(J_PROJECT, flt as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if pr < 0i32 { return pr }
      left = pr as usize
    } else if tk == T_PIPE {
      let rhs: i32 = jmes_parse_expr(1i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let pn: i32 = ast_alloc(J_PIPE, left, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if pn < 0i32 { return pn }
      left = pn as usize
    } else if tk == T_OR {
      let rhs: i32 = jmes_parse_expr(2i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let on: i32 = ast_alloc(J_OR, left, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if on < 0i32 { return on }
      left = on as usize
    } else if tk == T_AND {
      let rhs: i32 = jmes_parse_expr(3i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let an: i32 = ast_alloc(J_AND, left, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if an < 0i32 { return an }
      left = an as usize
    } else if tk == T_EQ || tk == T_NE || tk == T_LT || tk == T_LE || tk == T_GT || tk == T_GE {
      let op: usize =
        if tk == T_EQ { CMP_EQ }
        else if tk == T_NE { CMP_NE }
        else if tk == T_LT { CMP_LT }
        else if tk == T_LE { CMP_LE }
        else if tk == T_GT { CMP_GT }
        else { CMP_GE }
      let rhs: i32 = jmes_parse_expr(5i32, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      let cn: i32 = ast_alloc(J_CMP, left, rhs as usize, op, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if cn < 0i32 { return cn }
      left = cn as usize
    } else {
      return ERR_SYNTAX
    }
  }
  left as i32
}

fn jmes_parse_expr(
  rbp: i32,
  depth: usize,
  t_kind: &[u8],
  t_off: &[usize],
  t_len: &[usize],
  t_ival: &[i64],
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &[u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
  requires t_off.len >= t_kind.len
  requires t_len.len >= t_kind.len
  requires t_ival.len >= t_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let left: i32 = jmes_parse_nud(depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  if left < 0i32 { return left }
  jmes_parse_led_loop(left as usize, rbp, depth + 1usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
}

fn jmes_compile(
  src: &[u8],
  len: usize,
  a_kind: &mut [u8],
  a_a: &mut [usize],
  a_b: &mut [usize],
  a_c: &mut [usize],
  a_next: &mut [usize],
  a_num: &mut [f64],
  a_pool: &mut [u8],
  a_svals: &mut [i64],
  a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  region lr {
    let mut t_kind = alloc<u8>(4096usize) in lr
    let mut t_off = alloc<usize>(4096usize) in lr
    let mut t_len = alloc<usize>(4096usize) in lr
    let mut t_ival = alloc<i64>(4096usize) in lr
    let lrc: i32 = jmes_lex(src, len, t_kind, t_off, t_len, t_ival, a_pool, a_state)
    if lrc != OK { return lrc }
    if a_state[4usize] == 0usize { return ERR_SYNTAX }
    let root: i32 = jmes_parse_expr(0i32, 0usize, t_kind, t_off, t_len, t_ival, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if root < 0i32 { return root }
    if jmes_cur_tok(t_kind, a_state) != T_EOF { return ERR_SYNTAX }
    root
  }
}

// ============================================================================
// 4. JMESPath Evaluator & 21 Built-In Functions (Strict Fail-Closed)
// ============================================================================

fn dom_is_truthy(
  idx: usize,
  v_kind: &[u8],
  v_b: &[usize]
) -> bool
  requires v_b.len >= v_kind.len
{
  if idx >= v_kind.len() { return false }
  let k: u8 = v_kind[idx]
  if k == V_NULL || k == V_FALSE { return false }
  if k == V_TRUE || k == V_NUM { return true }
  if k == V_STR || k == V_ARR || k == V_OBJ { return v_b[idx] > 0usize }
  false
}

fn dom_obj_get(
  obj_idx: usize,
  key_buf: &[u8],
  koff: usize,
  klen: usize,
  v_kind: &[u8],
  v_a: &[usize],
  v_b: &[usize],
  v_next: &[usize],
  v_pool: &[u8]
) -> usize
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if obj_idx >= v_kind.len() || v_kind[obj_idx] != V_OBJ { return NONE_IDX }
  let vplen: usize = v_pool.len()
  let koff_ok: bool = koff <= key_buf.len() && klen <= key_buf.len() - koff
  let mut cur: usize = v_a[obj_idx]
  let mut found: usize = NONE_IDX
  while cur != NONE_IDX {
    let vnode: usize = v_next[cur]
    if vnode == NONE_IDX { break }
    if v_b[cur] == klen {
      let voff: usize = v_a[cur]
      if klen == 0usize {
        found = vnode
      } else if koff_ok && voff <= vplen && klen <= vplen - voff && voff + klen <= v_pool.len() && koff + klen <= key_buf.len() {
        if v_pool[voff] == key_buf[koff] && slice_eq_fast(v_pool, voff, key_buf, koff, klen) {
          found = vnode
        }
      }
    }
    cur = v_next[vnode]
  }
  found
}

fn dom_deep_eq(
  ia: usize,
  ib: usize,
  depth: usize,
  v_kind: &[u8],
  v_num: &[f64],
  v_a: &[usize],
  v_b: &[usize],
  v_next: &[usize],
  v_pool: &[u8]
) -> bool
  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return false }
  if ia >= v_kind.len() || ib >= v_kind.len() { return false }
  let ka: u8 = v_kind[ia]
  let kb: u8 = v_kind[ib]
  if ka != kb { return false }
  if ka == V_NULL || ka == V_FALSE || ka == V_TRUE { return true }
  if ka == V_NUM { return v_num[ia] == v_num[ib] }
  if ka == V_STR { return slice_eq(v_pool, v_a[ia], v_b[ia], v_pool, v_a[ib], v_b[ib]) }
  if ka == V_ARR {
    if v_b[ia] != v_b[ib] { return false }
    let mut ca: usize = v_a[ia]
    let mut cb: usize = v_a[ib]
    while ca != NONE_IDX && cb != NONE_IDX {
      if !dom_deep_eq(ca, cb, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool) { return false }
      ca = v_next[ca]
      cb = v_next[cb]
    }
    return ca == NONE_IDX && cb == NONE_IDX
  }
  if ka == V_OBJ {
    if v_b[ia] != v_b[ib] { return false }
    let mut ca: usize = v_a[ia]
    while ca != NONE_IDX {
      let va: usize = v_next[ca]
      if va == NONE_IDX { return false }
      let vb: usize = dom_obj_get(ib, v_pool, v_a[ca], v_b[ca], v_kind, v_a, v_b, v_next, v_pool)
      if vb == NONE_IDX { return false }
      if !dom_deep_eq(va, vb, depth + 1usize, v_kind, v_num, v_a, v_b, v_next, v_pool) { return false }
      ca = v_next[va]
    }
    return true
  }
  false
}

fn clamp_slice_bound(v: i64, len: i64, step: i64) -> i64 {
  let mut x: i64 = if v < 0i64 { v + len } else { v }
  if step > 0i64 {
    if x < 0i64 { x = 0i64 }
    if x > len { x = len }
  } else {
    if x < -1i64 { x = -1i64 }
    if x >= len { x = len - 1i64 }
  }
  x
}

fn eval_slice_array(
  arr_idx: usize,
  flags: usize,
  s_start: i64,
  s_stop: i64,
  step: i64,
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if arr_idx >= v_kind.len() { return ERR_CAPACITY }
  let n: usize = v_b[arr_idx]
  let n_i: i64 = n as i64
  let start: i64 = if (flags & 1usize) != 0usize {
    clamp_slice_bound(s_start, n_i, step)
  } else if step > 0i64 { 0i64 } else { n_i - 1i64 }
  let stop: i64 = if (flags & 2usize) != 0usize {
    clamp_slice_bound(s_stop, n_i, step)
  } else if step > 0i64 { n_i } else { -1i64 }

  let out_arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  if out_arr < 0i32 { return out_arr }
  if n == 0usize || step == 0i64 { return out_arr }

  region sr {
    let mut elems = alloc<usize>(n) in sr
    let mut cur: usize = v_a[arr_idx]
    let mut k: usize = 0usize
    while cur != NONE_IDX && k < n {
      elems[k] = cur
      k = k + 1usize
      cur = v_next[cur]
    }
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    let mut i: i64 = start
    while (step > 0i64 && i < stop) || (step < 0i64 && i > stop) {
      if i >= 0i64 && (i as usize) < n {
        let cn: i32 = dom_clone_node(elems[i as usize], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        if cn < 0i32 { return cn }
        if tail == NONE_IDX { v_a[out_arr as usize] = cn as usize } else { v_next[tail] = cn as usize }
        tail = cn as usize
        cnt = cnt + 1usize
      }
      i = i + step
    }
    v_b[out_arr as usize] = cnt
    out_arr
  }
}

fn stable_sort_indices(
  order: &mut [usize],
  keys: &[usize],
  n: usize,
  is_str: bool,
  v_num: &[f64],
  v_a: &[usize],
  v_b: &[usize],
  v_pool: &[u8]
) -> () {
  if n <= 1usize { return }
  if n > order.len() || n > keys.len() { return }
  if n <= 64usize {
    for i in 1usize..n {
      if i >= order.len() { break }
      let cur: usize = order[i]
      if cur >= keys.len() { break }
      let kc: usize = keys[cur]
      let mut j: usize = i
      while j > 0usize {
        if j >= order.len() { break }
        let oj1: usize = order[j - 1usize]
        if oj1 >= keys.len() { break }
        let kp: usize = keys[oj1]
        if kp >= v_num.len() || kc >= v_num.len() || kp >= v_a.len() || kc >= v_a.len() || kp >= v_b.len() || kc >= v_b.len() { break }
        let gt: bool = if is_str {
          slice_cmp(v_pool, v_a[kp], v_b[kp], v_pool, v_a[kc], v_b[kc]) > 0i32
        } else {
          v_num[kp] > v_num[kc]
        }
        if gt { order[j] = oj1; j = j - 1usize } else { break }
      }
      order[j] = cur
    }
    return
  }
  region mr {
    let mut tmp = alloc<usize>(n) in mr
    let mut width: usize = 1usize
    while width < n {
      let mut left: usize = 0usize
      while left < n {
        let mid: usize = if left + width < n { left + width } else { n }
        let right: usize = if left + 2usize * width < n { left + 2usize * width } else { n }
        let mut i: usize = left
        let mut j: usize = mid
        let mut k: usize = left
        while i < mid && j < right {
          if i >= order.len() || j >= order.len() || k >= tmp.len() { break }
          let oi: usize = order[i]
          let oj: usize = order[j]
          if oi >= keys.len() || oj >= keys.len() { break }
          let ki: usize = keys[oi]
          let kj: usize = keys[oj]
          if ki >= v_num.len() || kj >= v_num.len() || ki >= v_a.len() || kj >= v_a.len() || ki >= v_b.len() || kj >= v_b.len() { break }
          let le: bool = if is_str {
            slice_cmp(v_pool, v_a[ki], v_b[ki], v_pool, v_a[kj], v_b[kj]) <= 0i32
          } else {
            v_num[ki] <= v_num[kj]
          }
          if le { tmp[k] = oi; i = i + 1usize } else { tmp[k] = oj; j = j + 1usize }
          k = k + 1usize
        }
        while i < mid { if k >= tmp.len() || i >= order.len() { break }; tmp[k] = order[i]; i = i + 1usize; k = k + 1usize }
        while j < right { if k >= tmp.len() || j >= order.len() { break }; tmp[k] = order[j]; j = j + 1usize; k = k + 1usize }
        for t in left..right { if t >= order.len() || t >= tmp.len() { break }; order[t] = tmp[t] }
        left = left + 2usize * width
      }
      width = width * 2usize
    }
  }
}

fn jmes_eval_func(
  fid: usize,
  args_head: usize,
  argc: usize,
  cur_val: usize,
  depth: usize,
  a_kind: &[u8],
  a_a: &[usize],
  a_b: &[usize],
  a_c: &[usize],
  a_next: &[usize],
  a_pool: &[u8],
  a_svals: &[i64],
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  // Arity validation (fail-closed!)
  if fid == FN_NOT_NULL {
    if argc < 1usize { return ERR_ARITY }
  } else if fid == FN_SORT_BY || fid == FN_CONTAINS || fid == FN_STARTS_WITH || fid == FN_ENDS_WITH || fid == FN_JOIN {
    if argc != 2usize { return ERR_ARITY }
  } else {
    if argc != 1usize { return ERR_ARITY }
  }

  // Fast path: <= 16 arguments use stack array (zero heap alloc!)
  let mut vals = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  if argc > 16usize { return ERR_CAPACITY }
  let mut an: usize = args_head
  let mut ai: usize = 0usize
  while an != NONE_IDX && ai < argc {
    let ev: i32 = jmes_eval(an, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if ev < 0i32 { return ev }
    vals[ai] = ev as usize
    ai = ai + 1usize
    an = a_next[an]
  }

  if fid == FN_NOT_NULL {
    for i in 0usize..argc {
      if v_kind[vals[i]] != V_NULL { return vals[i] as i32 }
    }
    return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }

  let a0: usize = vals[0usize]
  if a0 >= v_kind.len() { return ERR_CAPACITY }
  let k0: u8 = v_kind[a0]

    if fid == FN_TYPE {
      let poff: usize = v_state[1usize]
      if poff + 8usize > v_pool.len() { return ERR_CAPACITY }
      let s: &mut [u8] = &mut v_pool[poff..(poff + 8usize)]
      if s.len() < 8usize { return ERR_CAPACITY }
      if k0 == V_NUM {
        s[0usize] = 110u8; s[1usize] = 117u8; s[2usize] = 109u8
        s[3usize] = 98u8; s[4usize] = 101u8; s[5usize] = 114u8
        v_state[1usize] = poff + 6usize
        return dom_alloc(V_STR, 0.0, poff, 6usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_STR {
        s[0usize] = 115u8; s[1usize] = 116u8; s[2usize] = 114u8
        s[3usize] = 105u8; s[4usize] = 110u8; s[5usize] = 103u8
        v_state[1usize] = poff + 6usize
        return dom_alloc(V_STR, 0.0, poff, 6usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_TRUE || k0 == V_FALSE {
        s[0usize] = 98u8; s[1usize] = 111u8; s[2usize] = 111u8
        s[3usize] = 108u8; s[4usize] = 101u8; s[5usize] = 97u8; s[6usize] = 110u8
        v_state[1usize] = poff + 7usize
        return dom_alloc(V_STR, 0.0, poff, 7usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_ARR {
        s[0usize] = 97u8; s[1usize] = 114u8; s[2usize] = 114u8
        s[3usize] = 97u8; s[4usize] = 121u8
        v_state[1usize] = poff + 5usize
        return dom_alloc(V_STR, 0.0, poff, 5usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_OBJ {
        s[0usize] = 111u8; s[1usize] = 98u8; s[2usize] = 106u8
        s[3usize] = 101u8; s[4usize] = 99u8; s[5usize] = 116u8
        v_state[1usize] = poff + 6usize
        return dom_alloc(V_STR, 0.0, poff, 6usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_NULL {
        s[0usize] = 110u8; s[1usize] = 117u8; s[2usize] = 108u8; s[3usize] = 108u8
        v_state[1usize] = poff + 4usize
        return dom_alloc(V_STR, 0.0, poff, 4usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      return ERR_TYPE
    }

    if fid == FN_LENGTH {
      if k0 == V_STR {
        let cc: usize = utf8_char_count(v_pool, v_a[a0], v_b[a0])
        return dom_alloc(V_NUM, cc as f64, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_ARR || k0 == V_OBJ {
        return dom_alloc(V_NUM, v_b[a0] as f64, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      return ERR_TYPE
    }

    if fid == FN_KEYS {
      if k0 != V_OBJ { return ERR_TYPE }
      let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, v_b[a0], v_kind, v_num, v_a, v_b, v_next, v_state)
      if arr < 0i32 { return arr }
      let arru: usize = arr as usize
      if arru >= v_kind.len() { return ERR_CAPACITY }
      let mut cur: usize = v_a[a0]
      let mut tail: usize = NONE_IDX
      while cur != NONE_IDX {
        if cur >= v_kind.len() { break }
        let vn: usize = v_next[cur]
        let ck: i32 = dom_clone_node(cur, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        if ck < 0i32 { return ck }
        let cku: usize = ck as usize
        if tail == NONE_IDX { v_a[arru] = cku } else if tail < v_kind.len() { v_next[tail] = cku }
        tail = cku
        if vn == NONE_IDX || vn >= v_kind.len() { break }
        cur = v_next[vn]
      }
      return arr
    }

    if fid == FN_VALUES {
      if k0 != V_OBJ { return ERR_TYPE }
      let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, v_b[a0], v_kind, v_num, v_a, v_b, v_next, v_state)
      if arr < 0i32 { return arr }
      let arru: usize = arr as usize
      if arru >= v_kind.len() { return ERR_CAPACITY }
      let mut cur: usize = v_a[a0]
      let mut tail: usize = NONE_IDX
      while cur != NONE_IDX {
        if cur >= v_kind.len() { break }
        let vn: usize = v_next[cur]
        if vn == NONE_IDX || vn >= v_kind.len() { break }
        let cv: i32 = dom_clone_node(vn, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        if cv < 0i32 { return cv }
        let cvu: usize = cv as usize
        if tail == NONE_IDX { v_a[arru] = cvu } else if tail < v_kind.len() { v_next[tail] = cvu }
        tail = cvu
        cur = v_next[vn]
      }
      return arr
    }

    if fid == FN_ABS {
      if k0 != V_NUM { return ERR_TYPE }
      return dom_alloc(V_NUM, f64_abs(v_num[a0]), 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_CEIL {
      if k0 != V_NUM { return ERR_TYPE }
      return dom_alloc(V_NUM, f64_ceil(v_num[a0]), 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_FLOOR {
      if k0 != V_NUM { return ERR_TYPE }
      return dom_alloc(V_NUM, f64_floor(v_num[a0]), 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_TO_STRING {
      if k0 == V_STR { return a0 as i32 }
      if k0 == V_EXPREF { return ERR_TYPE }
      region tsr {
        let mut sbuf = alloc<u8>(65536usize) in tsr
        let slen: i64 = json_encode_node(a0, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, sbuf, 65536usize, 0usize)
        if slen < 0i64 { return slen as i32 }
        return dom_alloc_str_bytes(sbuf, 0usize, slen as usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      }
    }

    if fid == FN_TO_NUMBER {
      if k0 == V_NUM { return a0 as i32 }
      if k0 == V_STR {
        let off: usize = v_a[a0]
        let slen: usize = v_b[a0]
        if slen == 0usize { return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
        region tnr {
          let mut nv = alloc<f64>(1usize) in tnr
          let mut vs = alloc<usize>(3usize) in tnr
          let rc: i32 = parse_json_number_at(v_pool, off + slen, off, nv, 0usize, vs)
          if rc == OK && vs[2usize] == off + slen {
            return dom_alloc(V_NUM, nv[0usize], 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          }
          return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        }
      }
      if k0 == V_EXPREF { return ERR_TYPE }
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_REVERSE {
      if k0 == V_ARR {
        let n: usize = v_b[a0]
        let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, n, v_kind, v_num, v_a, v_b, v_next, v_state)
        if arr < 0i32 || n == 0usize { return arr }
        region rr {
          let mut elems = alloc<usize>(n) in rr
          let mut cur: usize = v_a[a0]
          let mut i: usize = 0usize
          while cur != NONE_IDX && i < n {
            if cur >= v_kind.len() { break }
            elems[i] = cur; i = i + 1usize; cur = v_next[cur]
          }
          let mut tail: usize = NONE_IDX
          let mut j: usize = n
          let arru: usize = arr as usize
          if arru >= v_kind.len() { return ERR_CAPACITY }
          while j > 0usize {
            j = j - 1usize
            let cn: i32 = dom_clone_node(elems[j], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
            if cn < 0i32 { return cn }
            let cnu: usize = cn as usize
            if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
            tail = cnu
          }
          return arr
        }
      }
      if k0 == V_STR {
        let off: usize = v_a[a0]
        let slen: usize = v_b[a0]
        let poff: usize = v_state[1usize]
        if poff + slen > v_pool.len() { return ERR_CAPACITY }
        // Reverse by UTF-8 codepoints
        let mut p: usize = slen
        let mut wp: usize = poff
        while p > 0usize {
          let mut s: usize = p - 1usize
          while s > 0usize && (v_pool[off + s] & 192u8) == 128u8 { s = s - 1usize }
          for k in s..p { v_pool[wp] = v_pool[off + k]; wp = wp + 1usize }
          p = s
        }
        v_state[1usize] = poff + slen
        return dom_alloc(V_STR, 0.0, poff, slen, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      return ERR_TYPE
    }

    if fid == FN_SUM || fid == FN_AVG {
      if k0 != V_ARR { return ERR_TYPE }
      let n: usize = v_b[a0]
      if n == 0usize {
        if fid == FN_SUM { return dom_alloc(V_NUM, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
        return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      let mut total: f64 = 0.0
      let mut cur: usize = v_a[a0]
      while cur != NONE_IDX {
        if cur >= v_kind.len() { break }
        if v_kind[cur] != V_NUM { return ERR_TYPE }
        total = total + v_num[cur]
        cur = v_next[cur]
      }
      let res_v: f64 = if fid == FN_AVG { total / (n as f64) } else { total }
      return dom_alloc(V_NUM, res_v, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_MIN || fid == FN_MAX {
      if k0 != V_ARR { return ERR_TYPE }
      let n: usize = v_b[a0]
      if n == 0usize { return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
      let first: usize = v_a[a0]
      if first >= v_kind.len() { return ERR_CAPACITY }
      let fk: u8 = v_kind[first]
      if fk != V_NUM && fk != V_STR { return ERR_TYPE }
      let mut best: usize = first
      let mut cur: usize = v_next[first]
      while cur != NONE_IDX {
        if cur >= v_kind.len() || best >= v_kind.len() { break }
        if v_kind[cur] != fk { return ERR_TYPE }
        let better: bool = if fk == V_NUM {
          if fid == FN_MIN { v_num[cur] < v_num[best] } else { v_num[cur] > v_num[best] }
        } else {
          let c: i32 = pool_cmp(v_pool, v_a[cur], v_b[cur], v_a[best], v_b[best])
          if fid == FN_MIN { c < 0i32 } else { c > 0i32 }
        }
        if better { best = cur }
        cur = v_next[cur]
      }
      if best >= v_kind.len() { return ERR_CAPACITY }
      return dom_alloc(fk, v_num[best], v_a[best], v_b[best], v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_SORT {
      if k0 != V_ARR { return ERR_TYPE }
      let n: usize = v_b[a0]
      let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, n, v_kind, v_num, v_a, v_b, v_next, v_state)
      if arr < 0i32 || n == 0usize { return arr }
      let first: usize = v_a[a0]
      let fk: u8 = v_kind[first]
      if fk != V_NUM && fk != V_STR { return ERR_TYPE }
      region sr {
        let mut elems = alloc<usize>(n) in sr
        let mut order = alloc<usize>(n) in sr
        let mut cur: usize = first
        let mut i: usize = 0usize
        while cur != NONE_IDX && i < n {
          if cur >= v_kind.len() { break }
          if v_kind[cur] != fk { return ERR_TYPE }
          elems[i] = cur
          order[i] = i
          i = i + 1usize
          cur = v_next[cur]
        }
        stable_sort_indices(order, elems, n, fk == V_STR, v_num, v_a, v_b, v_pool)
        let mut tail: usize = NONE_IDX
        let arru: usize = arr as usize
        if arru >= v_kind.len() { return ERR_CAPACITY }
        for k in 0usize..n {
          let cn: i32 = dom_clone_node(elems[order[k]], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          if cn < 0i32 { return cn }
          let cnu: usize = cn as usize
          if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
          tail = cnu
        }
        return arr
      }
    }

    if fid == FN_SORT_BY {
      let a1: usize = vals[1usize]
      if a1 >= v_kind.len() || k0 != V_ARR || v_kind[a1] != V_EXPREF { return ERR_TYPE }
      let n: usize = v_b[a0]
      let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, n, v_kind, v_num, v_a, v_b, v_next, v_state)
      if arr < 0i32 || n == 0usize { return arr }
      let key_ast: usize = v_a[a1]
      if n <= 32usize {
        let mut elems = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
        let mut keys = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
        let mut order = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
        let mut cur: usize = v_a[a0]
        let mut i: usize = 0usize
        let mut fk: u8 = 0u8
        while cur != NONE_IDX && i < n {
          if cur >= v_kind.len() { break }
          elems[i] = cur
          let kv: i32 = jmes_eval(key_ast, cur, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
          if kv < 0i32 { return kv }
          let kvu: usize = kv as usize
          if kvu >= v_kind.len() { return ERR_CAPACITY }
          let kk: u8 = v_kind[kvu]
          if kk != V_NUM && kk != V_STR { return ERR_TYPE }
          if i == 0usize { fk = kk } else if kk != fk { return ERR_TYPE }
          keys[i] = kvu
          order[i] = i
          i = i + 1usize
          cur = v_next[cur]
        }
        // Insertion sort in-place (zero alloc!)
        if n > order.len() || n > keys.len() { return ERR_CAPACITY }
        for ii in 1usize..n {
          let co: usize = order[ii]
          if co >= keys.len() { break }
          let kc: usize = keys[co]
          let mut jj: usize = ii
          while jj > 0usize {
            let oj1: usize = order[jj - 1usize]
            if oj1 >= keys.len() { break }
            let kp: usize = keys[oj1]
            if kp >= v_num.len() || kc >= v_num.len() || kp >= v_a.len() || kc >= v_a.len() || kp >= v_b.len() || kc >= v_b.len() { break }
            let gt: bool = if fk == V_STR {
              pool_cmp(v_pool, v_a[kp], v_b[kp], v_a[kc], v_b[kc]) > 0i32
            } else {
              v_num[kp] > v_num[kc]
            }
            if gt { order[jj] = oj1; jj = jj - 1usize } else { break }
          }
          order[jj] = co
        }
        let mut tail: usize = NONE_IDX
        let arru: usize = arr as usize
        if arru >= v_kind.len() { return ERR_CAPACITY }
        for k in 0usize..n {
          let cn: i32 = dom_clone_node(elems[order[k]], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          if cn < 0i32 { return cn }
          let cnu: usize = cn as usize
          if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
          tail = cnu
        }
        return arr
      }
      region sr {
        let mut elems = alloc<usize>(n) in sr
        let mut keys = alloc<usize>(n) in sr
        let mut order = alloc<usize>(n) in sr
        let mut cur: usize = v_a[a0]
        let mut i: usize = 0usize
        let mut fk: u8 = 0u8
        while cur != NONE_IDX && i < n {
          if cur >= v_kind.len() { break }
          elems[i] = cur
          let kv: i32 = jmes_eval(key_ast, cur, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
          if kv < 0i32 { return kv }
          let kvu: usize = kv as usize
          if kvu >= v_kind.len() { return ERR_CAPACITY }
          let kk: u8 = v_kind[kvu]
          if kk != V_NUM && kk != V_STR { return ERR_TYPE }
          if i == 0usize { fk = kk } else if kk != fk { return ERR_TYPE }
          keys[i] = kvu
          order[i] = i
          i = i + 1usize
          cur = v_next[cur]
        }
        stable_sort_indices(order, keys, n, fk == V_STR, v_num, v_a, v_b, v_pool)
        let mut tail: usize = NONE_IDX
        let arru: usize = arr as usize
        if arru >= v_kind.len() { return ERR_CAPACITY }
        for k in 0usize..n {
          let cn: i32 = dom_clone_node(elems[order[k]], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          if cn < 0i32 { return cn }
          let cnu: usize = cn as usize
          if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
          tail = cnu
        }
        return arr
      }
    }

    if fid == FN_CONTAINS {
      let a1: usize = vals[1usize]
      if a1 >= v_kind.len() { return ERR_CAPACITY }
      if k0 == V_ARR {
        let mut cur: usize = v_a[a0]
        while cur != NONE_IDX {
          if cur >= v_kind.len() { break }
          if dom_deep_eq(cur, a1, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool) {
            return dom_alloc(V_TRUE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          }
          cur = v_next[cur]
        }
        return dom_alloc(V_FALSE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k0 == V_STR {
        if v_kind[a1] != V_STR { return ERR_TYPE }
        let h_off: usize = v_a[a0]
        let h_len: usize = v_b[a0]
        let n_off: usize = v_a[a1]
        let n_len: usize = v_b[a1]
        if n_len == 0usize { return dom_alloc(V_TRUE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
        if n_len <= h_len {
          let lim: usize = h_len - n_len + 1usize
          for i in 0usize..lim {
            if pool_eq(v_pool, h_off + i, n_len, n_off, n_len) {
              return dom_alloc(V_TRUE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
            }
          }
        }
        return dom_alloc(V_FALSE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      return ERR_TYPE
    }

    if fid == FN_STARTS_WITH || fid == FN_ENDS_WITH {
      let a1: usize = vals[1usize]
      if a1 >= v_kind.len() || k0 != V_STR || v_kind[a1] != V_STR { return ERR_TYPE }
      let s_off: usize = v_a[a0]
      let s_len: usize = v_b[a0]
      let p_off: usize = v_a[a1]
      let p_len: usize = v_b[a1]
      let ok: bool = if p_len > s_len { false }
        else if fid == FN_STARTS_WITH { pool_eq(v_pool, s_off, p_len, p_off, p_len) }
        else { pool_eq(v_pool, s_off + (s_len - p_len), p_len, p_off, p_len) }
      return dom_alloc(if ok { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    if fid == FN_JOIN {
      let a1: usize = vals[1usize]
      if k0 != V_STR || v_kind[a1] != V_ARR { return ERR_TYPE }
      let g_off: usize = v_a[a0]
      let g_len: usize = v_b[a0]
      let mut total_len: usize = 0usize
      let mut cur: usize = v_a[a1]
      let mut cnt: usize = 0usize
      while cur != NONE_IDX {
        if v_kind[cur] != V_STR { return ERR_TYPE }
        if cnt > 0usize { total_len = total_len + g_len }
        total_len = total_len + v_b[cur]
        cnt = cnt + 1usize
        cur = v_next[cur]
      }
      let poff: usize = v_state[1usize]
      if poff + total_len > v_pool.len() { return ERR_CAPACITY }
      let mut wp: usize = poff
      cur = v_a[a1]
      let mut idx: usize = 0usize
      while cur != NONE_IDX {
        if idx > 0usize {
          for k in 0usize..g_len { v_pool[wp] = v_pool[g_off + k]; wp = wp + 1usize }
        }
        let eo: usize = v_a[cur]
        let el: usize = v_b[cur]
        for k in 0usize..el { v_pool[wp] = v_pool[eo + k]; wp = wp + 1usize }
        idx = idx + 1usize
        cur = v_next[cur]
      }
      v_state[1usize] = poff + total_len
      return dom_alloc(V_STR, 0.0, poff, total_len, v_kind, v_num, v_a, v_b, v_next, v_state)
    }

    ERR_UNKNOWN_FUNC
}

fn jmes_eval(
  ast_idx: usize,
  cur_val: usize,
  depth: usize,
  a_kind: &[u8],
  a_a: &[usize],
  a_b: &[usize],
  a_c: &[usize],
  a_next: &[usize],
  a_pool: &[u8],
  a_svals: &[i64],
  v_kind: &mut [u8],
  v_num: &mut [f64],
  v_a: &mut [usize],
  v_b: &mut [usize],
  v_next: &mut [usize],
  v_pool: &mut [u8],
  v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if ast_idx >= a_kind.len() { return ERR_CAPACITY }
  let ak: u8 = a_kind[ast_idx]

  if ak == J_CURRENT { return cur_val as i32 }

  if ak == J_IDENT {
    if v_kind[cur_val] != V_OBJ {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let found: usize = dom_obj_get(cur_val, a_pool, a_a[ast_idx], a_b[ast_idx], v_kind, v_a, v_b, v_next, v_pool)
    if found == NONE_IDX {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    return found as i32
  }

  if ak == J_RAWSTR {
    return dom_alloc_str_bytes(a_pool, a_a[ast_idx], a_b[ast_idx], v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }

  if ak == J_LITERAL {
    let loff: usize = a_a[ast_idx]
    let llen: usize = a_b[ast_idx]
    let saved_p: usize = v_state[2usize]
    let root: i32 = json_decode_slice(a_pool, loff, loff + llen, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    v_state[2usize] = saved_p
    return root
  }

  if ak == J_EXPREF {
    return dom_alloc(V_EXPREF, 0.0, a_a[ast_idx], 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }

  if ak == J_SUBEXPR || ak == J_PIPE {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    if ak == J_SUBEXPR && v_kind[lv as usize] == V_NULL { return lv }
    return jmes_eval(a_b[ast_idx], lv as usize, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }

  if ak == J_INDEX {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let n: usize = v_b[lvu]
    let raw_i: i64 = a_svals[a_b[ast_idx]]
    let idx_i: i64 = if raw_i < 0i64 { raw_i + (n as i64) } else { raw_i }
    if idx_i < 0i64 || (idx_i as usize) >= n {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let mut cur: usize = v_a[lvu]
    let mut k: usize = 0usize
    while cur != NONE_IDX && k < (idx_i as usize) {
      if cur >= v_kind.len() { break }
      cur = v_next[cur]
      k = k + 1usize
    }
    if cur == NONE_IDX { return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
    return cur as i32
  }

  if ak == J_SLICE {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let si: usize = a_c[ast_idx]
    return eval_slice_array(lvu, a_b[ast_idx], a_svals[si], a_svals[si + 1usize], a_svals[si + 2usize], v_kind, v_num, v_a, v_b, v_next, v_state)
  }

  if ak == J_LIST_WILD {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    return lv
  }

  if ak == J_OBJ_WILD {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_OBJ {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, v_b[lvu], v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let arru: usize = arr as usize
    if arru >= v_kind.len() { return ERR_CAPACITY }
    let mut cur: usize = v_a[lvu]
    let mut tail: usize = NONE_IDX
    while cur != NONE_IDX {
      if cur >= v_kind.len() { break }
      let vn: usize = v_next[cur]
      if vn == NONE_IDX || vn >= v_kind.len() { break }
      let cv: i32 = dom_clone_node(vn, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      if cv < 0i32 { return cv }
      let cvu: usize = cv as usize
      if tail == NONE_IDX { v_a[arru] = cvu } else if tail < v_kind.len() { v_next[tail] = cvu }
      tail = cvu
      cur = v_next[vn]
    }
    return arr
  }

  if ak == J_FLATTEN {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let arru: usize = arr as usize
    if arru >= v_kind.len() { return ERR_CAPACITY }
    let mut cur: usize = v_a[lvu]
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    while cur != NONE_IDX {
      if cur >= v_kind.len() { break }
      if v_kind[cur] == V_ARR {
        let mut sub: usize = v_a[cur]
        while sub != NONE_IDX {
          if sub >= v_kind.len() { break }
          let cn: i32 = dom_clone_node(sub, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
          if cn < 0i32 { return cn }
          let cnu: usize = cn as usize
          if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
          tail = cnu
          cnt = cnt + 1usize
          sub = v_next[sub]
        }
      } else {
        let cn: i32 = dom_clone_node(cur, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        if cn < 0i32 { return cn }
        let cnu: usize = cn as usize
        if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
        tail = cnu
        cnt = cnt + 1usize
      }
      cur = v_next[cur]
    }
    v_b[arru] = cnt
    return arr
  }

  if ak == J_FILTER {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let arru: usize = arr as usize
    if arru >= v_kind.len() { return ERR_CAPACITY }
    let mut cur: usize = v_a[lvu]
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    while cur != NONE_IDX {
      if cur >= v_kind.len() { break }
      let cv: i32 = jmes_eval(a_b[ast_idx], cur, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if cv < 0i32 { return cv }
      if dom_is_truthy(cv as usize, v_kind, v_b) {
        let cn: i32 = dom_clone_node(cur, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        if cn < 0i32 { return cn }
        let cnu: usize = cn as usize
        if tail == NONE_IDX { v_a[arru] = cnu } else if tail < v_kind.len() { v_next[tail] = cnu }
        tail = cnu
        cnt = cnt + 1usize
      }
      cur = v_next[cur]
    }
    v_b[arru] = cnt
    return arr
  }

  if ak == J_PROJECT {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let lvu: usize = lv as usize
    if lvu >= v_kind.len() { return ERR_CAPACITY }
    if v_kind[lvu] != V_ARR { return lv }
    let rhs: usize = a_b[ast_idx]
    if rhs >= a_kind.len() { return ERR_CAPACITY }
    if a_kind[rhs] == J_CURRENT { return lv }
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let arru: usize = arr as usize
    if arru >= v_kind.len() { return ERR_CAPACITY }
    let mut cur: usize = v_a[lvu]
    let mut tail: usize = NONE_IDX
    let mut cnt: usize = 0usize
    while cur != NONE_IDX {
      if cur >= v_kind.len() { break }
      let rv: i32 = jmes_eval(rhs, cur, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if rv < 0i32 { return rv }
      let ru: usize = rv as usize
      let rk_v: u8 = v_kind[ru]
      if rk_v != V_NULL {
        let r_kind: u8 = a_kind[rhs]
        let cn: i32 = if r_kind == J_MULTI_HASH || r_kind == J_MULTI_LIST {
          rv
        } else if rk_v != V_ARR && rk_v != V_OBJ {
          dom_alloc(rk_v, v_num[ru], v_a[ru], v_b[ru], v_kind, v_num, v_a, v_b, v_next, v_state)
        } else {
          dom_clone_node(ru, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        }
        if cn < 0i32 { return cn }
        if tail == NONE_IDX { v_a[arr as usize] = cn as usize } else { v_next[tail] = cn as usize }
        tail = cn as usize
        cnt = cnt + 1usize
      }
      cur = v_next[cur]
    }
    v_b[arr as usize] = cnt
    return arr
  }

  if ak == J_OR {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    if dom_is_truthy(lv as usize, v_kind, v_b) { return lv }
    return jmes_eval(a_b[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }

  if ak == J_AND {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    if !dom_is_truthy(lv as usize, v_kind, v_b) { return lv }
    return jmes_eval(a_b[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }

  if ak == J_NOT {
    let lv: i32 = jmes_eval(a_a[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let t: bool = !dom_is_truthy(lv as usize, v_kind, v_b)
    return dom_alloc(if t { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }

  if ak == J_CMP {
    let op: usize = a_c[ast_idx]
    let la: usize = a_a[ast_idx]
    let ra: usize = a_b[ast_idx]
    let rk_ast: u8 = a_kind[ra]
    if rk_ast == J_RAWSTR && (op == CMP_EQ || op == CMP_NE) {
      let lv: i32 = jmes_eval(la, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if lv < 0i32 { return lv }
      let lu: usize = lv as usize
      let eq: bool = v_kind[lu] == V_STR && slice_eq(v_pool, v_a[lu], v_b[lu], a_pool, a_a[ra], a_b[ra])
      let res: bool = if op == CMP_EQ { eq } else { !eq }
      return dom_alloc(if res { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    if rk_ast == J_LITERAL {
      let cc: usize = a_c[ra]
      if cc > 0usize {
        let lv: i32 = jmes_eval(la, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
        if lv < 0i32 { return lv }
        let lu: usize = lv as usize
        if v_kind[lu] != V_NUM {
          if op == CMP_EQ { return dom_alloc(V_FALSE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
          if op == CMP_NE { return dom_alloc(V_TRUE, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
          return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
        }
        let x: f64 = v_num[lu]
        let y: f64 = a_svals[cc - 1usize] as f64
        let ok: bool =
          if op == CMP_EQ { x == y }
          else if op == CMP_NE { x != y }
          else if op == CMP_LT { x < y }
          else if op == CMP_LE { x <= y }
          else if op == CMP_GT { x > y }
          else { x >= y }
        return dom_alloc(if ok { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
    }
    let lv: i32 = jmes_eval(la, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if lv < 0i32 { return lv }
    let rv: i32 = jmes_eval(ra, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if rv < 0i32 { return rv }
    if op == CMP_EQ || op == CMP_NE {
      let eq: bool = dom_deep_eq(lv as usize, rv as usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool)
      let res: bool = if op == CMP_EQ { eq } else { !eq }
      return dom_alloc(if res { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    if v_kind[lv as usize] != V_NUM || v_kind[rv as usize] != V_NUM {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let x: f64 = v_num[lv as usize]
    let y: f64 = v_num[rv as usize]
    let ok: bool =
      if op == CMP_LT { x < y }
      else if op == CMP_LE { x <= y }
      else if op == CMP_GT { x > y }
      else { x >= y }
    return dom_alloc(if ok { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }

  if ak == J_MULTI_LIST {
    if v_kind[cur_val] == V_NULL {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, a_b[ast_idx], v_kind, v_num, v_a, v_b, v_next, v_state)
    if arr < 0i32 { return arr }
    let mut item: usize = a_a[ast_idx]
    let mut tail: usize = NONE_IDX
    while item != NONE_IDX {
      let ev: i32 = jmes_eval(item, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if ev < 0i32 { return ev }
      let cn: i32 = dom_clone_node(ev as usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      if cn < 0i32 { return cn }
      if tail == NONE_IDX { v_a[arr as usize] = cn as usize } else { v_next[tail] = cn as usize }
      tail = cn as usize
      item = a_next[item]
    }
    return arr
  }

  if ak == J_MULTI_HASH {
    if v_kind[cur_val] == V_NULL {
      return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    let obj: i32 = dom_alloc(V_OBJ, 0.0, NONE_IDX, a_b[ast_idx], v_kind, v_num, v_a, v_b, v_next, v_state)
    if obj < 0i32 { return obj }
    let mut pair: usize = a_a[ast_idx]
    let mut tail: usize = NONE_IDX
    while pair != NONE_IDX {
      let kn: i32 = dom_alloc_str_bytes(a_pool, a_a[pair], a_b[pair], v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if kn < 0i32 { return kn }
      let ev: i32 = jmes_eval(a_c[pair], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if ev < 0i32 { return ev }
      let eu: usize = ev as usize
      let ek: u8 = v_kind[eu]
      let cv: i32 = if ek != V_ARR && ek != V_OBJ {
        dom_alloc(ek, v_num[eu], v_a[eu], v_b[eu], v_kind, v_num, v_a, v_b, v_next, v_state)
      } else {
        dom_clone_node(eu, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if cv < 0i32 { return cv }
      v_next[kn as usize] = cv as usize
      if tail == NONE_IDX { v_a[obj as usize] = kn as usize } else { v_next[tail] = kn as usize }
      tail = cv as usize
      pair = a_next[pair]
    }
    return obj
  }

  if ak == J_FUNC {
    return jmes_eval_func(a_a[ast_idx], a_b[ast_idx], a_c[ast_idx], cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }

  ERR_SYNTAX
}

// ============================================================================
// 5. RFC 9535 JSONPath Compiler & Evaluator (Strict Fail-Closed, Depth <= 64)
// ============================================================================

fn jp_is_name_first(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8 || c >= 128u8
}

fn jp_is_name_char(c: u8) -> bool {
  jp_is_name_first(c) || (c >= 48u8 && c <= 57u8)
}

fn jp_parse_int(src: &[u8], len: usize, pos0: usize, out_val: &mut [i64], out_end: &mut [usize]) -> i32 {
  let mut p: usize = pos0
  if p >= len || p >= src.len() { return ERR_SYNTAX }
  if src[p] == 48u8 {
    p = p + 1usize
    if p < len && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 { return ERR_SYNTAX }
    out_val[0usize] = 0i64
    out_end[0usize] = p
    return OK
  }
  let mut neg: bool = false
  if src[p] == 45u8 {
    neg = true
    p = p + 1usize
    if p >= len || p >= src.len() || src[p] < 49u8 || src[p] > 57u8 { return ERR_SYNTAX }
  } else {
    if src[p] < 49u8 || src[p] > 57u8 { return ERR_SYNTAX }
  }
  let mut acc: i64 = 0i64
  while p < len && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 {
    if acc > 900719925474099i64 { return ERR_SYNTAX }
    acc = acc * 10i64 + ((src[p] - 48u8) as i64)
    p = p + 1usize
  }
  if neg { acc = 0i64 - acc }
  out_val[0usize] = acc
  out_end[0usize] = p
  OK
}

fn jp_parse_filter_or(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut left: i32 = jp_parse_filter_and(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  if left < 0i32 { return left }
  while true {
    let p: usize = json_skip_ws(src, len, pos_box[0usize])
    pos_box[0usize] = p
    if p + 1usize < len && src[p] == 124u8 && src[p + 1usize] == 124u8 {
      pos_box[0usize] = p + 2usize
      let rhs: i32 = jp_parse_filter_and(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      left = ast_alloc(P_F_OR, left as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if left < 0i32 { return left }
    } else { break }
  }
  left
}

fn jp_parse_filter_and(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut left: i32 = jp_parse_filter_basic(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  if left < 0i32 { return left }
  while true {
    let p: usize = json_skip_ws(src, len, pos_box[0usize])
    pos_box[0usize] = p
    if p + 1usize < len && src[p] == 38u8 && src[p + 1usize] == 38u8 {
      pos_box[0usize] = p + 2usize
      let rhs: i32 = jp_parse_filter_basic(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if rhs < 0i32 { return rhs }
      left = ast_alloc(P_F_AND, left as usize, rhs as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if left < 0i32 { return left }
    } else { break }
  }
  left
}

fn jp_parse_comparable(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let p: usize = json_skip_ws(src, len, pos_box[0usize])
  pos_box[0usize] = p
  if p >= len || p >= src.len() { return ERR_SYNTAX }
  let c: u8 = src[p]

  if c == 64u8 || c == 36u8 { // @ or $ query
    let is_root: usize = if c == 36u8 { 1usize } else { 0usize }
    pos_box[0usize] = p + 1usize
    let qn: i32 = jp_parse_segments(src, len, pos_box, depth + 1usize, is_root, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if qn < 0i32 { return qn }
    return ast_alloc(P_F_QUERY, qn as usize, is_root, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if c == 34u8 || c == 39u8 { // string literal
    region sr {
      let mut meta = alloc<usize>(2usize) in sr
      let dstart: usize = a_state[1usize]
      let rc: i32 = parse_json_string_into(src, len, p, c, a_pool, dstart, meta)
      if rc != OK { return ERR_SYNTAX }
      pos_box[0usize] = meta[0usize]
      a_state[1usize] = meta[1usize]
      return ast_alloc(P_F_LIT_STR, dstart, meta[1usize] - dstart, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    }
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) { // number literal
    region nr {
      let mut nv = alloc<f64>(1usize) in nr
      let mut vs = alloc<usize>(3usize) in nr
      let rc: i32 = parse_json_number_at(src, len, p, nv, 0usize, vs)
      if rc != OK { return ERR_SYNTAX }
      pos_box[0usize] = vs[2usize]
      let nd: i32 = ast_alloc(P_F_LIT_NUM, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if nd < 0i32 { return nd }
      a_num[nd as usize] = nv[0usize]
      return nd
    }
  }
  if c == 116u8 && p + 4usize <= len && slice_eq_str(src, p, 4usize, "true") && (p + 4usize == len || !jp_is_name_char(src[p + 4usize])) {
    pos_box[0usize] = p + 4usize
    return ast_alloc(P_F_LIT_BOOL, 1usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if c == 102u8 && p + 5usize <= len && slice_eq_str(src, p, 5usize, "false") && (p + 5usize == len || !jp_is_name_char(src[p + 5usize])) {
    pos_box[0usize] = p + 5usize
    return ast_alloc(P_F_LIT_BOOL, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if c == 110u8 && p + 4usize <= len && slice_eq_str(src, p, 4usize, "null") && (p + 4usize == len || !jp_is_name_char(src[p + 4usize])) {
    pos_box[0usize] = p + 4usize
    return ast_alloc(P_F_LIT_NULL, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  // RFC 9535 filter functions: length(x), count(x)
  if jp_is_name_first(c) {
    let s0: usize = p
    let mut q: usize = p + 1usize
    while q < len && q < src.len() && jp_is_name_char(src[q]) { q = q + 1usize }
    let flen: usize = q - s0
    if q < len && src[q] == 40u8 {
      let pfid: usize =
        if slice_eq_str(src, s0, flen, "length") { PFN_LENGTH }
        else if slice_eq_str(src, s0, flen, "count") { PFN_COUNT }
        else { 0usize }
      if pfid == 0usize { return ERR_UNKNOWN_FUNC }
      pos_box[0usize] = q + 1usize
      let arg: i32 = jp_parse_comparable(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if arg < 0i32 { return arg }
      let p2: usize = json_skip_ws(src, len, pos_box[0usize])
      if p2 >= len || src[p2] != 41u8 { return ERR_SYNTAX }
      pos_box[0usize] = p2 + 1usize
      return ast_alloc(P_F_FUNC, pfid, arg as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    }
  }
  ERR_SYNTAX
}

fn jp_parse_filter_basic(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let p: usize = json_skip_ws(src, len, pos_box[0usize])
  pos_box[0usize] = p
  if p >= len || p >= src.len() { return ERR_SYNTAX }
  if src[p] == 33u8 { // !
    pos_box[0usize] = p + 1usize
    let inner: i32 = jp_parse_filter_basic(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if inner < 0i32 { return inner }
    return ast_alloc(P_F_NOT, inner as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  if src[p] == 40u8 { // (logical-expr)
    pos_box[0usize] = p + 1usize
    let inner: i32 = jp_parse_filter_or(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if inner < 0i32 { return inner }
    let p2: usize = json_skip_ws(src, len, pos_box[0usize])
    if p2 >= len || src[p2] != 41u8 { return ERR_SYNTAX }
    pos_box[0usize] = p2 + 1usize
    return inner
  }
  let lhs: i32 = jp_parse_comparable(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  if lhs < 0i32 { return lhs }
  let p2: usize = json_skip_ws(src, len, pos_box[0usize])
  pos_box[0usize] = p2
  let mut has_cmp: bool = false
  let mut op: usize = CMP_EQ
  if p2 + 1usize < len {
    let c0: u8 = src[p2]
    let c1: u8 = src[p2 + 1usize]
    if c0 == 61u8 && c1 == 61u8 { has_cmp = true; op = CMP_EQ; pos_box[0usize] = p2 + 2usize }
    else if c0 == 33u8 && c1 == 61u8 { has_cmp = true; op = CMP_NE; pos_box[0usize] = p2 + 2usize }
    else if c0 == 60u8 && c1 == 61u8 { has_cmp = true; op = CMP_LE; pos_box[0usize] = p2 + 2usize }
    else if c0 == 62u8 && c1 == 61u8 { has_cmp = true; op = CMP_GE; pos_box[0usize] = p2 + 2usize }
    else if c0 == 60u8 { has_cmp = true; op = CMP_LT; pos_box[0usize] = p2 + 1usize }
    else if c0 == 62u8 { has_cmp = true; op = CMP_GT; pos_box[0usize] = p2 + 1usize }
  } else if p2 < len {
    if src[p2] == 60u8 { has_cmp = true; op = CMP_LT; pos_box[0usize] = p2 + 1usize }
    else if src[p2] == 62u8 { has_cmp = true; op = CMP_GT; pos_box[0usize] = p2 + 1usize }
  }
  if has_cmp {
    let rhs: i32 = jp_parse_comparable(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if rhs < 0i32 { return rhs }
    return ast_alloc(P_F_CMP, lhs as usize, rhs as usize, op, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  // Existence test: must be a query (@... or $...)
  if a_kind[lhs as usize] == P_F_QUERY {
    return ast_alloc(P_F_EXIST, lhs as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  }
  ERR_SYNTAX
}

fn jp_parse_bracket_selectors(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut head: usize = NONE_IDX
  let mut tail: usize = NONE_IDX
  while true {
    let p: usize = json_skip_ws(src, len, pos_box[0usize])
    pos_box[0usize] = p
    if p >= len || p >= src.len() { return ERR_SYNTAX }
    let c: u8 = src[p]
    let mut sel: i32 = ERR_SYNTAX

    if c == 42u8 { // *
      pos_box[0usize] = p + 1usize
      sel = ast_alloc(P_SEL_WILD, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    } else if c == 34u8 || c == 39u8 { // 'name' or "name"
      region sr {
        let mut meta = alloc<usize>(2usize) in sr
        let dstart: usize = a_state[1usize]
        let rc: i32 = parse_json_string_into(src, len, p, c, a_pool, dstart, meta)
        if rc != OK { return ERR_SYNTAX }
        pos_box[0usize] = meta[0usize]
        a_state[1usize] = meta[1usize]
        sel = ast_alloc(P_SEL_NAME, dstart, meta[1usize] - dstart, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      }
    } else if c == 63u8 { // ?filter
      pos_box[0usize] = p + 1usize
      let expr: i32 = jp_parse_filter_or(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if expr < 0i32 { return expr }
      sel = ast_alloc(P_SEL_FILTER, expr as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
    } else if c == 58u8 || c == 45u8 || (c >= 48u8 && c <= 57u8) { // index or slice
      let mut has_p = [false, false, false]
      let mut val_p = [0i64, 0i64, 0i64]
      let mut is_sl: bool = false
      let mut pi: usize = 0usize
      region ir {
        let mut iv = alloc<i64>(1usize) in ir
        let mut ie = alloc<usize>(1usize) in ir
        while true {
          let q: usize = json_skip_ws(src, len, pos_box[0usize])
          pos_box[0usize] = q
          if q >= len || q >= src.len() { return ERR_SYNTAX }
          let ch: u8 = src[q]
          if ch == 44u8 || ch == 93u8 { break }
          if ch == 58u8 {
            is_sl = true
            pi = pi + 1usize
            if pi > 2usize { return ERR_SYNTAX }
            pos_box[0usize] = q + 1usize
          } else {
            if has_p[pi] { return ERR_SYNTAX }
            let rc: i32 = jp_parse_int(src, len, q, iv, ie)
            if rc != OK { return ERR_SYNTAX }
            has_p[pi] = true
            val_p[pi] = iv[0usize]
            pos_box[0usize] = ie[0usize]
          }
        }
      }
      if !is_sl {
        if !has_p[0usize] { return ERR_SYNTAX }
        let sv: i32 = ast_push_sval(val_p[0usize], a_svals, a_state)
        if sv < 0i32 { return sv }
        sel = ast_alloc(P_SEL_INDEX, sv as usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      } else {
        let mut flags: usize = 0usize
        if has_p[0usize] { flags = flags | 1usize }
        if has_p[1usize] { flags = flags | 2usize }
        if has_p[2usize] { flags = flags | 4usize }
        let s0: i32 = ast_push_sval(val_p[0usize], a_svals, a_state)
        let s1: i32 = ast_push_sval(val_p[1usize], a_svals, a_state)
        let s2: i32 = ast_push_sval(if has_p[2usize] { val_p[2usize] } else { 1i64 }, a_svals, a_state)
        if s0 < 0i32 || s1 < 0i32 || s2 < 0i32 { return ERR_CAPACITY }
        sel = ast_alloc(P_SEL_SLICE, 0usize, flags, s0 as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      }
    } else {
      return ERR_SYNTAX
    }

    if sel < 0i32 { return sel }
    if head == NONE_IDX { head = sel as usize } else { a_next[tail] = sel as usize }
    tail = sel as usize

    let p2: usize = json_skip_ws(src, len, pos_box[0usize])
    pos_box[0usize] = p2
    if p2 >= len || p2 >= src.len() { return ERR_SYNTAX }
    if src[p2] == 93u8 {
      pos_box[0usize] = p2 + 1usize
      return head as i32
    }
    if src[p2] != 44u8 { return ERR_SYNTAX }
    pos_box[0usize] = p2 + 1usize
  }
  ERR_SYNTAX
}

fn jp_parse_segments(
  src: &[u8], len: usize, pos_box: &mut [usize], depth: usize, is_root: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize
  requires pos_box.len >= 1usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut cur: i32 = ast_alloc(P_ROOT, is_root, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
  if cur < 0i32 { return cur }
  let mut seg_cnt: usize = 0usize

  while true {
    let p: usize = json_skip_ws(src, len, pos_box[0usize])
    if p >= len || p >= src.len() { break }
    let c: u8 = src[p]
    if c != 46u8 && c != 91u8 { break }
    seg_cnt = seg_cnt + 1usize
    if seg_cnt > MAX_DEPTH { return ERR_DEPTH }

    let mut is_desc: usize = 0usize
    let mut q: usize = p
    if c == 46u8 {
      if p + 1usize < len && src[p + 1usize] == 46u8 {
        is_desc = 1usize
        q = p + 2usize
      } else {
        q = p + 1usize
      }
      if q >= len || q >= src.len() { return ERR_SYNTAX }
      let nc: u8 = src[q]
      if nc == 91u8 && is_desc == 1usize {
        pos_box[0usize] = q + 1usize
        let sels: i32 = jp_parse_bracket_selectors(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
        if sels < 0i32 { return sels }
        cur = ast_alloc(P_SEG, cur as usize, sels as usize, 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if cur < 0i32 { return cur }
      } else if nc == 42u8 {
        pos_box[0usize] = q + 1usize
        let sel: i32 = ast_alloc(P_SEL_WILD, 0usize, 0usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if sel < 0i32 { return sel }
        cur = ast_alloc(P_SEG, cur as usize, sel as usize, is_desc, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if cur < 0i32 { return cur }
      } else if jp_is_name_first(nc) {
        let s0: usize = q
        let mut e: usize = q + 1usize
        while e < len && e < src.len() && jp_is_name_char(src[e]) { e = e + 1usize }
        let nlen: usize = e - s0
        let poff: usize = a_state[1usize]
        if poff + nlen > a_pool.len() { return ERR_CAPACITY }
        for i in 0usize..nlen { a_pool[poff + i] = src[s0 + i] }
        a_state[1usize] = poff + nlen
        pos_box[0usize] = e
        let sel: i32 = ast_alloc(P_SEL_NAME, poff, nlen, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if sel < 0i32 { return sel }
        cur = ast_alloc(P_SEG, cur as usize, sel as usize, is_desc, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
        if cur < 0i32 { return cur }
      } else {
        return ERR_SYNTAX
      }
    } else {
      // '[' child bracketed segment
      pos_box[0usize] = p + 1usize
      let sels: i32 = jp_parse_bracket_selectors(src, len, pos_box, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
      if sels < 0i32 { return sels }
      cur = ast_alloc(P_SEG, cur as usize, sels as usize, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_state)
      if cur < 0i32 { return cur }
    }
  }
  cur
}

fn jp_compile(
  src: &[u8], len: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  region pr {
    let mut pos_box = alloc<usize>(1usize) in pr
    let p0: usize = json_skip_ws(src, len, 0usize)
    if p0 >= len || p0 >= src.len() || src[p0] != 36u8 { return ERR_SYNTAX }
    pos_box[0usize] = p0 + 1usize
    let root: i32 = jp_parse_segments(src, len, pos_box, 0usize, 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
    if root < 0i32 { return root }
    let tail: usize = json_skip_ws(src, len, pos_box[0usize])
    if tail != len { return ERR_SYNTAX }
    root
  }
}

// RFC 9535 Evaluation (zero-alloc arena stack `jp_stk`)
fn jp_stk_push(stk: &mut [usize], sp: usize, node: usize) -> i32 {
  if sp >= stk.len() { return ERR_CAPACITY }
  stk[sp] = node
  (sp + 1usize) as i32
}

fn jp_collect_descendants(
  node: usize,
  depth: usize,
  v_kind: &[u8],
  v_a: &[usize],
  v_next: &[usize],
  stk: &mut [usize],
  sp0: usize
) -> i32
  requires v_a.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut sp: i32 = jp_stk_push(stk, sp0, node)
  if sp < 0i32 { return sp }
  let k: u8 = v_kind[node]
  if k == V_ARR {
    let mut cur: usize = v_a[node]
    while cur != NONE_IDX {
      sp = jp_collect_descendants(cur, depth + 1usize, v_kind, v_a, v_next, stk, sp as usize)
      if sp < 0i32 { return sp }
      cur = v_next[cur]
    }
  } else if k == V_OBJ {
    let mut cur: usize = v_a[node]
    while cur != NONE_IDX {
      let vn: usize = v_next[cur]
      if vn == NONE_IDX { break }
      sp = jp_collect_descendants(vn, depth + 1usize, v_kind, v_a, v_next, stk, sp as usize)
      if sp < 0i32 { return sp }
      cur = v_next[vn]
    }
  }
  sp
}

fn jp_collect_desc_by_name(
  node: usize,
  depth: usize,
  key_buf: &[u8],
  koff: usize,
  klen: usize,
  v_kind: &[u8],
  v_a: &[usize],
  v_b: &[usize],
  v_next: &[usize],
  v_pool: &[u8],
  stk: &mut [usize],
  sp0: usize
) -> i32
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let mut sp: i32 = sp0 as i32
  let k: u8 = v_kind[node]
  if k == V_OBJ {
    let found: usize = dom_obj_get(node, key_buf, koff, klen, v_kind, v_a, v_b, v_next, v_pool)
    if found != NONE_IDX {
      sp = jp_stk_push(stk, sp as usize, found)
      if sp < 0i32 { return sp }
    }
    let mut cur: usize = v_a[node]
    while cur != NONE_IDX {
      let vn: usize = v_next[cur]
      if vn == NONE_IDX { break }
      let vk: u8 = v_kind[vn]
      if vk == V_ARR || vk == V_OBJ {
        sp = jp_collect_desc_by_name(vn, depth + 1usize, key_buf, koff, klen, v_kind, v_a, v_b, v_next, v_pool, stk, sp as usize)
        if sp < 0i32 { return sp }
      }
      cur = v_next[vn]
    }
  } else if k == V_ARR {
    let mut cur: usize = v_a[node]
    while cur != NONE_IDX {
      let ck: u8 = v_kind[cur]
      if ck == V_ARR || ck == V_OBJ {
        sp = jp_collect_desc_by_name(cur, depth + 1usize, key_buf, koff, klen, v_kind, v_a, v_b, v_next, v_pool, stk, sp as usize)
        if sp < 0i32 { return sp }
      }
      cur = v_next[cur]
    }
  }
  sp
}

fn jp_eval_comparable(
  ast_idx: usize,
  root_val: usize,
  cur_val: usize,
  depth: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  stk: &mut [usize], sp0: usize
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if ast_idx >= a_kind.len() { return ERR_CAPACITY }
  let ak: u8 = a_kind[ast_idx]
  if ak == P_F_LIT_NULL { return dom_alloc(V_NULL, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state) }
  if ak == P_F_LIT_BOOL {
    return dom_alloc(if a_a[ast_idx] != 0usize { V_TRUE } else { V_FALSE }, 0.0, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }
  if ak == P_F_LIT_NUM {
    return dom_alloc(V_NUM, a_num[ast_idx], 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
  }
  if ak == P_F_LIT_STR {
    return dom_alloc_str_bytes(a_pool, a_a[ast_idx], a_b[ast_idx], v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }
  if ak == P_F_QUERY {
    let base: usize = if a_b[ast_idx] != 0usize { root_val } else { cur_val }
    let qn: usize = a_a[ast_idx]
    if qn < a_kind.len() && a_kind[qn] == P_SEG && a_c[qn] == 0usize && a_a[qn] < a_kind.len() && a_kind[a_a[qn]] == P_ROOT {
      let sel0: usize = a_b[qn]
      if sel0 != NONE_IDX && sel0 < a_kind.len() && a_next[sel0] == NONE_IDX && a_kind[sel0] == P_SEL_NAME {
        if base >= v_kind.len() || v_kind[base] != V_OBJ { return -1000i32 }
        let found: usize = dom_obj_get(base, a_pool, a_a[sel0], a_b[sel0], v_kind, v_a, v_b, v_next, v_pool)
        if found == NONE_IDX { return -1000i32 }
        return found as i32
      }
    }
    let sp1: i32 = jp_eval_query_nl(qn, root_val, base, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if sp1 < 0i32 { return sp1 }
    if (sp1 as usize) == sp0 + 1usize { return stk[sp0] as i32 }
    return -1000i32
  }
  if ak == P_F_FUNC {
    let pfid: usize = a_a[ast_idx]
    let arg_ast: usize = a_b[ast_idx]
    if pfid == PFN_COUNT {
      if a_kind[arg_ast] != P_F_QUERY { return ERR_TYPE }
      let base: usize = if a_b[arg_ast] != 0usize { root_val } else { cur_val }
      let sp1: i32 = jp_eval_query_nl(a_a[arg_ast], root_val, base, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
      if sp1 < 0i32 { return sp1 }
      let cnt: usize = (sp1 as usize) - sp0
      return dom_alloc(V_NUM, cnt as f64, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    if pfid == PFN_LENGTH {
      let av: i32 = jp_eval_comparable(arg_ast, root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
      if av == -1000i32 { return -1000i32 }
      if av < 0i32 { return av }
      let avu: usize = av as usize
      if avu >= v_kind.len() { return ERR_CAPACITY }
      let k: u8 = v_kind[avu]
      if k == V_STR {
        let cc: usize = utf8_char_count(v_pool, v_a[avu], v_b[avu])
        return dom_alloc(V_NUM, cc as f64, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      if k == V_ARR || k == V_OBJ {
        return dom_alloc(V_NUM, v_b[av as usize] as f64, 0usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
      }
      return -1000i32
    }
  }
  ERR_SYNTAX
}

fn jp_eval_filter(
  ast_idx: usize,
  root_val: usize,
  cur_val: usize,
  depth: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  stk: &mut [usize], sp0: usize
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if ast_idx >= a_kind.len() { return ERR_CAPACITY }
  let ak: u8 = a_kind[ast_idx]
  if ak == P_F_OR {
    let l: i32 = jp_eval_filter(a_a[ast_idx], root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if l < 0i32 { return l }
    if l != 0i32 { return 1i32 }
    return jp_eval_filter(a_b[ast_idx], root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
  }
  if ak == P_F_AND {
    let l: i32 = jp_eval_filter(a_a[ast_idx], root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if l <= 0i32 { return l }
    return jp_eval_filter(a_b[ast_idx], root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
  }
  if ak == P_F_NOT {
    let l: i32 = jp_eval_filter(a_a[ast_idx], root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if l < 0i32 { return l }
    return if l == 0i32 { 1i32 } else { 0i32 }
  }
  if ak == P_F_EXIST {
    let qn: usize = a_a[ast_idx]
    let base: usize = if a_b[qn] != 0usize { root_val } else { cur_val }
    let sp1: i32 = jp_eval_query_nl(a_a[qn], root_val, base, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if sp1 < 0i32 { return sp1 }
    return if (sp1 as usize) > sp0 { 1i32 } else { 0i32 }
  }
  if ak == P_F_CMP {
    let op: usize = a_c[ast_idx]
    let la: usize = a_a[ast_idx]
    let ra: usize = a_b[ast_idx]
    if ra >= a_kind.len() { return ERR_CAPACITY }
    let rk_ast: u8 = a_kind[ra]
    if rk_ast == P_F_LIT_STR || rk_ast == P_F_LIT_NUM {
      let lv: i32 = jp_eval_comparable(la, root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
      if lv < 0i32 && lv != -1000i32 { return lv }
      if lv == -1000i32 {
        return if op == CMP_NE { 1i32 } else { 0i32 }
      }
      let lu: usize = lv as usize
      if lu >= v_kind.len() { return ERR_CAPACITY }
      let lvk: u8 = v_kind[lu]
      if rk_ast == P_F_LIT_NUM {
        if lvk != V_NUM { return if op == CMP_NE { 1i32 } else { 0i32 } }
        let x: f64 = v_num[lu]
        let y: f64 = a_num[ra]
        let ok: bool =
          if op == CMP_EQ { x == y }
          else if op == CMP_NE { x != y }
          else if op == CMP_LT { x < y }
          else if op == CMP_LE { x <= y }
          else if op == CMP_GT { x > y }
          else { x >= y }
        return if ok { 1i32 } else { 0i32 }
      }
      if lvk != V_STR { return if op == CMP_NE { 1i32 } else { 0i32 } }
      if op == CMP_EQ || op == CMP_NE {
        let eq: bool = slice_eq(v_pool, v_a[lu], v_b[lu], a_pool, a_a[ra], a_b[ra])
        return if (op == CMP_EQ && eq) || (op == CMP_NE && !eq) { 1i32 } else { 0i32 }
      }
      let c: i32 = slice_cmp(v_pool, v_a[lu], v_b[lu], a_pool, a_a[ra], a_b[ra])
      let ok: bool =
        if op == CMP_LT { c < 0i32 }
        else if op == CMP_LE { c <= 0i32 }
        else if op == CMP_GT { c > 0i32 }
        else { c >= 0i32 }
      return if ok { 1i32 } else { 0i32 }
    }
    let lv: i32 = jp_eval_comparable(la, root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if lv < 0i32 && lv != -1000i32 { return lv }
    let rv: i32 = jp_eval_comparable(ra, root_val, cur_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if rv < 0i32 && rv != -1000i32 { return rv }
    if lv == -1000i32 || rv == -1000i32 {
      if op == CMP_EQ { return if lv == rv { 1i32 } else { 0i32 } }
      if op == CMP_NE { return if lv != rv { 1i32 } else { 0i32 } }
      if op == CMP_LE || op == CMP_GE { return if lv == rv { 1i32 } else { 0i32 } }
      return 0i32
    }
    let lu: usize = lv as usize
    let ru: usize = rv as usize
    if lu >= v_kind.len() || ru >= v_kind.len() { return ERR_CAPACITY }
    if op == CMP_EQ || op == CMP_NE {
      let eq: bool = dom_deep_eq(lu, ru, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool)
      return if (op == CMP_EQ && eq) || (op == CMP_NE && !eq) { 1i32 } else { 0i32 }
    }
    if v_kind[lu] == V_NUM && v_kind[ru] == V_NUM {
      let x: f64 = v_num[lu]
      let y: f64 = v_num[ru]
      let ok: bool =
        if op == CMP_LT { x < y }
        else if op == CMP_LE { x <= y }
        else if op == CMP_GT { x > y }
        else { x >= y }
      return if ok { 1i32 } else { 0i32 }
    }
    if v_kind[lu] == V_STR && v_kind[ru] == V_STR {
      let c: i32 = pool_cmp(v_pool, v_a[lu], v_b[lu], v_a[ru], v_b[ru])
      let ok: bool =
        if op == CMP_LT { c < 0i32 }
        else if op == CMP_LE { c <= 0i32 }
        else if op == CMP_GT { c > 0i32 }
        else { c >= 0i32 }
      return if ok { 1i32 } else { 0i32 }
    }
    if op == CMP_LE || op == CMP_GE {
      return if dom_deep_eq(lu, ru, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool) { 1i32 } else { 0i32 }
    }
    return 0i32
  }
  ERR_SYNTAX
}

fn jp_apply_selector(
  sel_idx: usize,
  node: usize,
  root_val: usize,
  depth: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  stk: &mut [usize], sp0: usize
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if sel_idx >= a_kind.len() || node >= v_kind.len() { return ERR_CAPACITY }
  let sk: u8 = a_kind[sel_idx]
  let nk: u8 = v_kind[node]
  let mut sp: i32 = sp0 as i32
  if sk == P_SEL_NAME {
    if nk == V_OBJ {
      let found: usize = dom_obj_get(node, a_pool, a_a[sel_idx], a_b[sel_idx], v_kind, v_a, v_b, v_next, v_pool)
      if found != NONE_IDX { return jp_stk_push(stk, sp0, found) }
    }
    return sp
  }
  if sk == P_SEL_INDEX {
    if nk == V_ARR {
      let n: usize = v_b[node]
      let raw: i64 = a_svals[a_a[sel_idx]]
      let idx: i64 = if raw < 0i64 { raw + (n as i64) } else { raw }
      if idx >= 0i64 && (idx as usize) < n {
        let mut cur: usize = v_a[node]
        let mut k: usize = 0usize
        while cur != NONE_IDX && k < (idx as usize) {
          if cur >= v_kind.len() { break }
          cur = v_next[cur]
          k = k + 1usize
        }
        if cur != NONE_IDX { return jp_stk_push(stk, sp0, cur) }
      }
    }
    return sp
  }
  if sk == P_SEL_WILD {
    if nk == V_ARR {
      let mut cur: usize = v_a[node]
      while cur != NONE_IDX {
        if cur >= v_kind.len() { break }
        sp = jp_stk_push(stk, sp as usize, cur)
        if sp < 0i32 { return sp }
        cur = v_next[cur]
      }
    } else if nk == V_OBJ {
      let mut cur: usize = v_a[node]
      while cur != NONE_IDX {
        if cur >= v_kind.len() { break }
        let vn: usize = v_next[cur]
        if vn == NONE_IDX || vn >= v_kind.len() { break }
        sp = jp_stk_push(stk, sp as usize, vn)
        if sp < 0i32 { return sp }
        cur = v_next[vn]
      }
    }
    return sp
  }
  if sk == P_SEL_SLICE {
    if nk == V_ARR {
      let n: usize = v_b[node]
      let si: usize = a_c[sel_idx]
      let step: i64 = a_svals[si + 2usize]
      if n == 0usize || step == 0i64 { return sp }
      let flags: usize = a_b[sel_idx]
      let n_i: i64 = n as i64
      let start: i64 = if (flags & 1usize) != 0usize { clamp_slice_bound(a_svals[si], n_i, step) }
        else if step > 0i64 { 0i64 } else { n_i - 1i64 }
      let stop: i64 = if (flags & 2usize) != 0usize { clamp_slice_bound(a_svals[si + 1usize], n_i, step) }
        else if step > 0i64 { n_i } else { -1i64 }
      region sr {
        let mut elems = alloc<usize>(n) in sr
        let mut cur: usize = v_a[node]
        let mut k: usize = 0usize
        while cur != NONE_IDX && k < n { elems[k] = cur; k = k + 1usize; cur = v_next[cur] }
        let mut i: i64 = start
        while (step > 0i64 && i < stop) || (step < 0i64 && i > stop) {
          if i >= 0i64 && (i as usize) < n {
            sp = jp_stk_push(stk, sp as usize, elems[i as usize])
            if sp < 0i32 { return sp }
          }
          i = i + step
        }
      }
    }
    return sp
  }
  if sk == P_SEL_FILTER {
    let fexpr: usize = a_a[sel_idx]
    if nk == V_ARR {
      let mut cur: usize = v_a[node]
      while cur != NONE_IDX {
        let ok: i32 = jp_eval_filter(fexpr, root_val, cur, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp as usize)
        if ok < 0i32 { return ok }
        if ok != 0i32 {
          sp = jp_stk_push(stk, sp as usize, cur)
          if sp < 0i32 { return sp }
        }
        cur = v_next[cur]
      }
    } else if nk == V_OBJ {
      let mut cur: usize = v_a[node]
      while cur != NONE_IDX {
        let vn: usize = v_next[cur]
        if vn == NONE_IDX { break }
        let ok: i32 = jp_eval_filter(fexpr, root_val, vn, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp as usize)
        if ok < 0i32 { return ok }
        if ok != 0i32 {
          sp = jp_stk_push(stk, sp as usize, vn)
          if sp < 0i32 { return sp }
        }
        cur = v_next[vn]
      }
    }
    return sp
  }
  ERR_SYNTAX
}

fn jp_eval_query_nl(
  ast_idx: usize,
  root_val: usize,
  base_val: usize,
  depth: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  stk: &mut [usize], sp0: usize
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  if ast_idx >= a_kind.len() { return ERR_CAPACITY }
  let ak: u8 = a_kind[ast_idx]
  if ak == P_ROOT {
    return jp_stk_push(stk, sp0, base_val)
  }
  if ak == P_SEG {
    let sp_prev_end: i32 = jp_eval_query_nl(a_a[ast_idx], root_val, base_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, sp0)
    if sp_prev_end < 0i32 { return sp_prev_end }
    let prev_end: usize = sp_prev_end as usize
    let out_start: usize = prev_end
    let mut out_sp: usize = out_start
    let is_desc: bool = a_c[ast_idx] != 0usize
    for i in sp0..prev_end {
      let node_i: usize = stk[i]
      if is_desc {
        let sel0: usize = a_b[ast_idx]
        if sel0 != NONE_IDX && a_next[sel0] == NONE_IDX && a_kind[sel0] == P_SEL_NAME {
          let nsp: i32 = jp_collect_desc_by_name(node_i, 0usize, a_pool, a_a[sel0], a_b[sel0], v_kind, v_a, v_b, v_next, v_pool, stk, out_sp)
          if nsp < 0i32 { return nsp }
          out_sp = nsp as usize
        } else {
        let d_start: usize = out_sp
        let d_end_i: i32 = jp_collect_descendants(node_i, 0usize, v_kind, v_a, v_next, stk, d_start)
        if d_end_i < 0i32 { return d_end_i }
        let d_end: usize = d_end_i as usize
        let mut w_sp: usize = d_end
        if true {
          for d in d_start..d_end {
            let mut sel: usize = sel0
            while sel != NONE_IDX {
              let nsp: i32 = jp_apply_selector(sel, stk[d], root_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, w_sp)
              if nsp < 0i32 { return nsp }
              w_sp = nsp as usize
              sel = a_next[sel]
            }
          }
        }
        let added: usize = w_sp - d_end
        for k in 0usize..added { stk[d_start + k] = stk[d_end + k] }
        out_sp = d_start + added
        }
      } else {
        let mut sel: usize = a_b[ast_idx]
        while sel != NONE_IDX {
          let nsp: i32 = jp_apply_selector(sel, node_i, root_val, depth + 1usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, out_sp)
          if nsp < 0i32 { return nsp }
          out_sp = nsp as usize
          sel = a_next[sel]
        }
      }
    }
    let total_out: usize = out_sp - out_start
    for k in 0usize..total_out { stk[sp0 + k] = stk[out_start + k] }
    return (sp0 + total_out) as i32
  }
  ERR_SYNTAX
}

fn jp_eval_to_dom_scratch(
  ast_idx: usize,
  root_val: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  stk: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  let sp1: i32 = jp_eval_query_nl(ast_idx, root_val, root_val, 0usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk, 0usize)
  if sp1 < 0i32 { return sp1 }
  let cnt: usize = sp1 as usize
  let arr: i32 = dom_alloc(V_ARR, 0.0, NONE_IDX, cnt, v_kind, v_num, v_a, v_b, v_next, v_state)
  if arr < 0i32 { return arr }
  let mut tail: usize = NONE_IDX
  for i in 0usize..cnt {
    let si: usize = stk[i]
    let sk: u8 = v_kind[si]
    let cn: i32 = if sk != V_ARR && sk != V_OBJ {
      dom_alloc(sk, v_num[si], v_a[si], v_b[si], v_kind, v_num, v_a, v_b, v_next, v_state)
    } else {
      dom_clone_node(si, 0usize, v_kind, v_num, v_a, v_b, v_next, v_state)
    }
    if cn < 0i32 { return cn }
    if tail == NONE_IDX { v_a[arr as usize] = cn as usize } else { v_next[tail] = cn as usize }
    tail = cn as usize
  }
  arr
}

fn jp_eval_to_dom(
  ast_idx: usize,
  root_val: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  region er {
    let mut stk = alloc<usize>(16384usize) in er
    return jp_eval_to_dom_scratch(ast_idx, root_val, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, stk)
  }
}

// ============================================================================
// 6. Unified Query Compiler & Evaluator (Auto / JMESPath / RFC 9535 JSONPath)
// ============================================================================

fn detect_lang(src: &[u8], len: usize, lang_mode: usize) -> usize {
  if lang_mode == LANG_JMES { return LANG_JMES }
  if lang_mode == LANG_JSONPATH { return LANG_JSONPATH }
  let p: usize = json_skip_ws(src, len, 0usize)
  if p < len && p < src.len() && src[p] == 36u8 { return LANG_JSONPATH }
  LANG_JMES
}

fn compile_query(
  src: &[u8], len: usize, lang_mode: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize],
  out_lang: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  let lang: usize = detect_lang(src, len, lang_mode)
  out_lang[0usize] = lang
  if lang == LANG_JSONPATH {
    return jp_compile(src, len, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
  }
  jmes_compile(src, len, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state)
}

fn eval_query_scratch(
  ast_root: usize, lang: usize, dom_root: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize],
  jp_stk: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if lang == LANG_JSONPATH {
    return jp_eval_to_dom_scratch(ast_root, dom_root, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, jp_stk)
  }
  jmes_eval(ast_root, dom_root, 0usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
}

fn eval_query(
  ast_root: usize, lang: usize, dom_root: usize,
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  v_kind: &mut [u8], v_num: &mut [f64], v_a: &mut [usize], v_b: &mut [usize], v_next: &mut [usize], v_pool: &mut [u8], v_state: &mut [usize]
) -> i32
  requires v_state.len >= 5usize

  requires v_num.len >= v_kind.len
  requires v_a.len >= v_kind.len
  requires v_b.len >= v_kind.len
  requires v_next.len >= v_kind.len
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  if lang == LANG_JSONPATH {
    return jp_eval_to_dom(ast_root, dom_root, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
  }
  jmes_eval(ast_root, dom_root, 0usize, a_kind, a_a, a_b, a_c, a_next, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
}

// ============================================================================
// 7. 100k AI/DevOps JSON Batch Query Benchmark (Matched 1c & 15c par for)
// ============================================================================

fn copy_str_to_buf(s: str, dst: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[off + i] = str_byte(s, i) }
  n
}

fn add_tpl(idx: usize, s: str, corpus: &mut [u8], off: usize, tpl_off: &mut [usize], tpl_len: &mut [usize], patch_off: &mut [usize]) -> usize
  requires idx < tpl_off.len() && idx < tpl_len.len() && idx < patch_off.len()
{
  let n: usize = copy_str_to_buf(s, corpus, off)
  tpl_off[idx] = off
  tpl_len[idx] = n
  patch_off[idx] = 16usize
  off + n
}

fn build_bench_corpus(corpus: &mut [u8], tpl_off: &mut [usize], tpl_len: &mut [usize], patch_off: &mut [usize]) -> () {
  if tpl_off.len() < 8usize || tpl_len.len() < 8usize || patch_off.len() < 8usize { return }
  let mut off: usize = 0usize
  off = add_tpl(0usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":\"us-east\",\"cluster\":\"ai-prod\"},\"steps\":[{\"tool\":\"search\",\"status\":\"ok\",\"latency_ms\":42,\"tokens\":120},{\"tool\":\"rank\",\"status\":\"ok\",\"latency_ms\":18,\"tokens\":64},{\"tool\":\"synth\",\"status\":\"ok\",\"latency_ms\":95,\"tokens\":310}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(1usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":null,\"cluster\":\"eu-west-k8s\"},\"steps\":[{\"tool\":\"kubectl\",\"status\":\"ok\",\"latency_ms\":61,\"tokens\":150},{\"tool\":\"helm\",\"status\":\"err\",\"latency_ms\":110,\"tokens\":40},{\"tool\":\"verify\",\"status\":\"ok\",\"latency_ms\":55,\"tokens\":180}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(2usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":null,\"cluster\":null},\"steps\":[{\"tool\":\"embed\",\"status\":\"ok\",\"latency_ms\":28,\"tokens\":512},{\"tool\":\"rerank\",\"status\":\"ok\",\"latency_ms\":74,\"tokens\":220},{\"tool\":\"emit\",\"status\":\"ok\",\"latency_ms\":49,\"tokens\":95}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(3usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":\"ap-south\",\"cluster\":\"edge-01\"},\"steps\":[{\"tool\":\"sql\",\"status\":\"ok\",\"latency_ms\":83,\"tokens\":105},{\"tool\":\"cache\",\"status\":\"ok\",\"latency_ms\":12,\"tokens\":30},{\"tool\":\"diff\",\"status\":\"ok\",\"latency_ms\":64,\"tokens\":140},{\"tool\":\"audit\",\"status\":\"ok\",\"latency_ms\":45,\"tokens\":110}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(4usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":\"us-west\",\"cluster\":\"gpu-h100\"},\"steps\":[{\"tool\":\"plan\",\"status\":\"ok\",\"latency_ms\":52,\"tokens\":240},{\"tool\":\"codegen\",\"status\":\"ok\",\"latency_ms\":134,\"tokens\":680},{\"tool\":\"test\",\"status\":\"err\",\"latency_ms\":88,\"tokens\":90}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(5usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":\"eu-central\",\"cluster\":\"ci-arm64\"},\"steps\":[{\"tool\":\"lint\",\"status\":\"ok\",\"latency_ms\":22,\"tokens\":50},{\"tool\":\"build\",\"status\":\"ok\",\"latency_ms\":140,\"tokens\":410},{\"tool\":\"sign\",\"status\":\"ok\",\"latency_ms\":41,\"tokens\":100}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(6usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":null,\"cluster\":\"staging-2\"},\"steps\":[{\"tool\":\"fetch\",\"status\":\"ok\",\"latency_ms\":39,\"tokens\":130},{\"tool\":\"parse\",\"status\":\"ok\",\"latency_ms\":47,\"tokens\":160},{\"tool\":\"index\",\"status\":\"ok\",\"latency_ms\":66,\"tokens\":275}]}", corpus, off, tpl_off, tpl_len, patch_off)
  off = add_tpl(7usize, "{\"trace_id\":\"tr-000000\",\"meta\":{\"region\":\"us-east-2\",\"cluster\":\"prod-mesh\"},\"steps\":[{\"tool\":\"route\",\"status\":\"ok\",\"latency_ms\":15,\"tokens\":45},{\"tool\":\"guard\",\"status\":\"ok\",\"latency_ms\":58,\"tokens\":115},{\"tool\":\"reply\",\"status\":\"ok\",\"latency_ms\":79,\"tokens\":340}]}", corpus, off, tpl_off, tpl_len, patch_off)
  let _ = off
}

fn bench_worker_range(
  start_i: usize,
  end_i: usize,
  corpus: &[u8],
  tpl_off: &[usize],
  tpl_len: &[usize],
  patch_off: &[usize],
  a_kind: &[u8], a_a: &[usize], a_b: &[usize], a_c: &[usize], a_next: &[usize], a_num: &[f64], a_pool: &[u8], a_svals: &[i64],
  q_roots: &[usize], q_langs: &[usize],
  res: &mut [u64]
) -> i32
  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  region wr {
    let mut doc = alloc<u8>(512usize) in wr
    let mut obuf = alloc<u8>(1024usize) in wr
    let mut v_kind = alloc<u8>(512usize) in wr
    let mut v_num = alloc<f64>(512usize) in wr
    let mut v_a = alloc<usize>(512usize) in wr
    let mut v_b = alloc<usize>(512usize) in wr
    let mut v_next = alloc<usize>(512usize) in wr
    let mut v_pool = alloc<u8>(4096usize) in wr
    let mut v_state = alloc<usize>(5usize) in wr
    let mut jp_stk = alloc<usize>(16384usize) in wr

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut acc_bytes: u64 = 0u64

    for i in start_i..end_i {
      let t: usize = i & 7usize
      let toff: usize = tpl_off[t]
      let tlen: usize = tpl_len[t]
      let poff: usize = patch_off[t]
      if tlen <= doc.len() && toff <= corpus.len() && tlen <= corpus.len() - toff && toff + tlen <= corpus.len() {
        copy_bytes_fast(doc, 0usize, corpus, toff, tlen)
      } else {
        for k in 0usize..tlen { doc[k] = corpus[toff + k] }
      }
      let mut seq: usize = i
      for d in 0usize..6usize {
        doc[poff + (5usize - d)] = (48usize + (seq % 10usize)) as u8
        seq = seq / 10usize
      }

      v_state[0usize] = 0usize
      v_state[1usize] = 0usize
      v_state[2usize] = 0usize
      let dom_root: i32 = json_decode(doc, tlen, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
      if dom_root < 0i32 { return dom_root }

      let base_nodes: usize = v_state[0usize]
      let base_pool: usize = v_state[1usize]
      let mut h: u64 = fnv1a_init()

      for qi in 0usize..4usize {
        v_state[0usize] = base_nodes
        v_state[1usize] = base_pool
        let ev: i32 = eval_query_scratch(q_roots[qi], q_langs[qi], dom_root as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state, jp_stk)
        if ev < 0i32 { return ev }
        let olen: i64 = json_encode_node(ev as usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, obuf, 1024usize, 0usize)
        if olen < 0i64 { return olen as i32 }
        h = fnv1a_slice(h, obuf, 0usize, olen as usize)
        acc_bytes = acc_bytes + (olen as u64)
      }
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }

    res[0usize] = acc_sum
    res[1usize] = acc_xor
    res[2usize] = acc_bytes
    0i32
  }
}

fn compile_str_query(
  q: str, lang_mode: usize,
  a_kind: &mut [u8], a_a: &mut [usize], a_b: &mut [usize], a_c: &mut [usize],
  a_next: &mut [usize], a_num: &mut [f64], a_pool: &mut [u8], a_svals: &mut [i64], a_state: &mut [usize],
  out_lang: &mut [usize]
) -> i32
  requires a_state.len >= 5usize

  requires a_a.len >= a_kind.len
  requires a_b.len >= a_kind.len
  requires a_c.len >= a_kind.len
  requires a_next.len >= a_kind.len
{
  region cr {
    let n: usize = q.len()
    let mut qb = alloc<u8>(if n == 0usize { 1usize } else { n }) in cr
    for i in 0usize..n { qb[i] = str_byte(q, i) }
    compile_query(qb, n, lang_mode, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, out_lang)
  }
}

fn run_bench(count: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut corpus = alloc<u8>(4096usize) in br
    let mut tpl_off = alloc<usize>(8usize) in br
    let mut tpl_len = alloc<usize>(8usize) in br
    let mut patch_off = alloc<usize>(8usize) in br
    build_bench_corpus(corpus, tpl_off, tpl_len, patch_off)

    let mut a_kind = alloc<u8>(1024usize) in br
    let mut a_a = alloc<usize>(1024usize) in br
    let mut a_b = alloc<usize>(1024usize) in br
    let mut a_c = alloc<usize>(1024usize) in br
    let mut a_next = alloc<usize>(1024usize) in br
    let mut a_num = alloc<f64>(1024usize) in br
    let mut a_pool = alloc<u8>(4096usize) in br
    let mut a_svals = alloc<i64>(256usize) in br
    let mut a_state = alloc<usize>(5usize) in br
    for i in 0usize..5usize { a_state[i] = 0usize }

    let mut q_roots = alloc<usize>(4usize) in br
    let mut q_langs = alloc<usize>(4usize) in br
    let mut olang = alloc<usize>(1usize) in br

    let r0: i32 = compile_str_query("steps[?latency_ms > `40` && status == 'ok'].{tool: tool, ms: latency_ms} | sort_by(@, &ms)", LANG_JMES, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if r0 < 0i32 { stderr_str("bench compile q0 failed\n"); return 1i32 }
    q_roots[0usize] = r0 as usize; q_langs[0usize] = olang[0usize]

    let r1: i32 = compile_str_query("{id: trace_id, total: sum(steps[*].tokens), avg_ms: avg(steps[*].latency_ms), top: max(steps[*].latency_ms), env: not_null(meta.region, meta.cluster, 'local')}", LANG_JMES, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if r1 < 0i32 { stderr_str("bench compile q1 failed\n"); return 1i32 }
    q_roots[1usize] = r1 as usize; q_langs[1usize] = olang[0usize]

    let r2: i32 = compile_str_query("$.steps[?@.status == 'ok' && @.tokens >= 100].tool", LANG_JSONPATH, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if r2 < 0i32 { stderr_str("bench compile q2 failed\n"); return 1i32 }
    q_roots[2usize] = r2 as usize; q_langs[2usize] = olang[0usize]

    let r3: i32 = compile_str_query("$..latency_ms", LANG_JSONPATH, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if r3 < 0i32 { stderr_str("bench compile q3 failed\n"); return 1i32 }
    q_roots[3usize] = r3 as usize; q_langs[3usize] = olang[0usize]

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 96usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_bytes = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(3usize) in br
      let er: i32 = bench_worker_range(0usize, count, corpus, tpl_off, tpl_len, patch_off, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, q_roots, q_langs, res)
      c_sum[0usize] = res[0usize]; c_xor[0usize] = res[1usize]; c_bytes[0usize] = res[2usize]; c_err[0usize] = er
    } else {
      #tile(96)
      par for c in 0usize..n_chunks {
        let s: usize = (c * count) / n_chunks
        let e: usize = ((c + 1usize) * count) / n_chunks
        region cr {
          let mut res = alloc<u64>(3usize) in cr
          let er: i32 = bench_worker_range(s, e, corpus, tpl_off, tpl_len, patch_off, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, q_roots, q_langs, res)
          c_sum[c] = res[0usize]; c_xor[c] = res[1usize]; c_bytes[c] = res[2usize]; c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != 0i32 {
        stderr_str("phase_jmes bench: internal error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      tot_sum = tot_sum + c_sum[c]
      tot_xor = tot_xor ^ c_xor[c]
      tot_bytes = tot_bytes + c_bytes[c]
    }

    let final_digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let rps: u64 = ((count as u64) * 1000000000u64) / dt_ns
    let qps: u64 = rps * 4u64

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_JMES BENCH"); stdout_esc(color, "[0m")
    stdout_str(" records="); stdout_u64(count as u64)
    stdout_str(" queries="); stdout_u64((count as u64) * 4u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" recs_per_sec="); stdout_u64(rps)
    stdout_str(" qps="); stdout_u64(qps)
    stdout_str(" out_bytes="); stdout_u64(tot_bytes)
    stdout_str(" digest="); stdout_hex_u64(final_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. Official JMESPath & RFC 9535 Compliance + Adversarial Selftest (>= 70)
// ============================================================================

fn check_q_ok(q: str, jdoc: str, expect: str, lang_mode: usize) -> bool {
  region tr {
    let mut a_kind = alloc<u8>(512usize) in tr
    let mut a_a = alloc<usize>(512usize) in tr
    let mut a_b = alloc<usize>(512usize) in tr
    let mut a_c = alloc<usize>(512usize) in tr
    let mut a_next = alloc<usize>(512usize) in tr
    let mut a_num = alloc<f64>(512usize) in tr
    let mut a_pool = alloc<u8>(4096usize) in tr
    let mut a_svals = alloc<i64>(256usize) in tr
    let mut a_state = alloc<usize>(5usize) in tr
    let mut olang = alloc<usize>(1usize) in tr
    for i in 0usize..5usize { a_state[i] = 0usize }

    let qroot: i32 = compile_str_query(q, lang_mode, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if qroot < 0i32 { return false }

    let jlen: usize = jdoc.len()
    let mut jbuf = alloc<u8>(if jlen == 0usize { 1usize } else { jlen }) in tr
    for i in 0usize..jlen { jbuf[i] = str_byte(jdoc, i) }

    let mut v_kind = alloc<u8>(1024usize) in tr
    let mut v_num = alloc<f64>(1024usize) in tr
    let mut v_a = alloc<usize>(1024usize) in tr
    let mut v_b = alloc<usize>(1024usize) in tr
    let mut v_next = alloc<usize>(1024usize) in tr
    let mut v_pool = alloc<u8>(8192usize) in tr
    let mut v_state = alloc<usize>(5usize) in tr
    v_state[0usize] = 0usize; v_state[1usize] = 0usize; v_state[2usize] = 0usize

    let droot: i32 = json_decode(jbuf, jlen, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if droot < 0i32 { return false }

    let ev: i32 = eval_query(qroot as usize, olang[0usize], droot as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if ev < 0i32 { return false }

    let mut obuf = alloc<u8>(8192usize) in tr
    let olen: i64 = json_encode_node(ev as usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, obuf, 8192usize, 0usize)
    if olen < 0i64 { return false }
    slice_eq_str(obuf, 0usize, olen as usize, expect)
  }
}

fn check_q_err(q: str, jdoc: str, lang_mode: usize) -> bool {
  region tr {
    let mut a_kind = alloc<u8>(512usize) in tr
    let mut a_a = alloc<usize>(512usize) in tr
    let mut a_b = alloc<usize>(512usize) in tr
    let mut a_c = alloc<usize>(512usize) in tr
    let mut a_next = alloc<usize>(512usize) in tr
    let mut a_num = alloc<f64>(512usize) in tr
    let mut a_pool = alloc<u8>(4096usize) in tr
    let mut a_svals = alloc<i64>(256usize) in tr
    let mut a_state = alloc<usize>(5usize) in tr
    let mut olang = alloc<usize>(1usize) in tr
    for i in 0usize..5usize { a_state[i] = 0usize }

    let qroot: i32 = compile_str_query(q, lang_mode, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if qroot < 0i32 { return true }

    let jlen: usize = jdoc.len()
    let mut jbuf = alloc<u8>(if jlen == 0usize { 1usize } else { jlen }) in tr
    for i in 0usize..jlen { jbuf[i] = str_byte(jdoc, i) }

    let mut v_kind = alloc<u8>(1024usize) in tr
    let mut v_num = alloc<f64>(1024usize) in tr
    let mut v_a = alloc<usize>(1024usize) in tr
    let mut v_b = alloc<usize>(1024usize) in tr
    let mut v_next = alloc<usize>(1024usize) in tr
    let mut v_pool = alloc<u8>(8192usize) in tr
    let mut v_state = alloc<usize>(5usize) in tr
    v_state[0usize] = 0usize; v_state[1usize] = 0usize; v_state[2usize] = 0usize

    let droot: i32 = json_decode(jbuf, jlen, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if droot < 0i32 { return true }

    let ev: i32 = eval_query(qroot as usize, olang[0usize], droot as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    ev < 0i32
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut pass: usize = 0usize
  let mut fail: usize = 0usize

  // A. JMESPath basic identifiers, quoted identifiers, subexpressions, indices, slices
  if check_q_ok("a", "{\"a\":\"foo\",\"b\":\"bar\"}", "\"foo\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("a.b.c.d", "{\"a\":{\"b\":{\"c\":{\"d\":\"value\"}}}}", "\"value\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("\"foo.bar\"", "{\"foo.bar\":42}", "42", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("a.missing", "{\"a\":{\"b\":1}}", "null", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[1]", "[\"a\",\"b\",\"c\"]", "\"b\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[-1]", "[\"a\",\"b\",\"c\"]", "\"c\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[10]", "[\"a\",\"b\"]", "null", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[0:5]", "[0,1,2,3,4,5,6,7,8,9]", "[0,1,2,3,4]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[::2]", "[0,1,2,3,4,5]", "[0,2,4]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[::-1]", "[0,1,2,3]", "[3,2,1,0]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[-3:-1]", "[0,1,2,3,4]", "[2,3]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }

  // B. JMESPath wildcards, flatten, projections, pipes, filters
  if check_q_ok("people[*].first", "{\"people\":[{\"first\":\"James\",\"last\":\"d\"},{\"first\":\"Jacob\",\"last\":\"e\"},{\"first\":\"Jayden\",\"last\":\"f\"},{\"missing\":\"diff\"}]}", "[\"James\",\"Jacob\",\"Jayden\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("ops.*.numArgs", "{\"ops\":{\"fA\":{\"numArgs\":2},\"fB\":{\"numArgs\":3},\"fC\":{\"variadic\":true}}}", "[2,3]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("reservations[*].instances[*].state", "{\"reservations\":[{\"instances\":[{\"state\":\"running\"},{\"state\":\"stopped\"}]},{\"instances\":[{\"state\":\"terminated\"},{\"state\":\"running\"}]}]}", "[[\"running\",\"stopped\"],[\"terminated\",\"running\"]]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[]", "[[0,1],2,[3],4,[5,[6,7]]]", "[0,1,2,3,4,5,[6,7]]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("a[].b[]", "{\"a\":[{\"b\":[1,2]},{\"b\":[3,4]}]}", "[1,2,3,4]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("people[*].first | [0]", "{\"people\":[{\"first\":\"James\"},{\"first\":\"Jacob\"}]}", "\"James\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("machines[?state=='running'].name", "{\"machines\":[{\"name\":\"a\",\"state\":\"running\"},{\"name\":\"b\",\"state\":\"stopped\"},{\"name\":\"c\",\"state\":\"running\"}]}", "[\"a\",\"c\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("items[?price >= `10` && price < `30`].id", "{\"items\":[{\"id\":1,\"price\":5},{\"id\":2,\"price\":10},{\"id\":3,\"price\":25},{\"id\":4,\"price\":30}]}", "[2,3]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("items[?!(active)].id", "{\"items\":[{\"id\":1,\"active\":true},{\"id\":2,\"active\":false}]}", "[2]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }

  // C. JMESPath boolean, comparisons, multiselect list/hash, raw/literal
  if check_q_ok("a || b || c", "{\"a\":null,\"b\":\"\",\"c\":\"found\"}", "\"found\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("a && b", "{\"a\":\"ok\",\"b\":123}", "123", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("a && b", "{\"a\":[],\"b\":123}", "[]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("`1` == `1.0`", "{}", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("`1` != `true`", "{}", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("'a' < `2`", "{}", "null", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("people[].[name, state.name]", "{\"people\":[{\"name\":\"a\",\"state\":{\"name\":\"up\"}},{\"name\":\"b\",\"state\":{\"name\":\"down\"}}]}", "[[\"a\",\"up\"],[\"b\",\"down\"]]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("people[].{Name: name, State: state.name}", "{\"people\":[{\"name\":\"a\",\"state\":{\"name\":\"up\"}}]}", "[{\"Name\":\"a\",\"State\":\"up\"}]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("missing.[a, b]", "{\"a\":1}", "null", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("`{\"k\":[1,2]}`.k[1]", "{}", "2", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("'raw\\'str'", "{}", "\"raw'str\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }

  // D. All 21 JMESPath built-in functions
  if check_q_ok("length(@)", "\"hello\"", "5", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("length(@)", "[1,2,3,4]", "4", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("keys(@)", "{\"a\":1,\"b\":2}", "[\"a\",\"b\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("values(@)", "{\"a\":1,\"b\":2}", "[1,2]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("sort(@)", "[3,1,4,1,5,9,2]", "[1,1,2,3,4,5,9]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("sort(@)", "[\"b\",\"a\",\"c\"]", "[\"a\",\"b\",\"c\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("sort_by(people, &age)[*].name", "{\"people\":[{\"name\":\"c\",\"age\":30},{\"name\":\"a\",\"age\":10},{\"name\":\"b\",\"age\":20}]}", "[\"a\",\"b\",\"c\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("reverse(@)", "[1,2,3]", "[3,2,1]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("reverse(@)", "\"abcd\"", "\"dcba\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("min(@)", "[10,4,2,8]", "2", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("max(@)", "[\"a\",\"z\",\"m\"]", "\"z\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("sum(@)", "[10,20,30]", "60", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("avg(@)", "[10,15,20]", "15", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("contains(@, 'bar')", "\"foobarbaz\"", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("contains(@, `2`)", "[1,2,3]", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("starts_with(@, 'pre')", "\"prefix\"", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("ends_with(@, 'fix')", "\"suffix\"", "true", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("join(', ', @)", "[\"a\",\"b\",\"c\"]", "\"a, b, c\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[type(`1`), type('s'), type(`true`), type(`[]`), type(`{}`), type(`null`)]", "{}", "[\"number\",\"string\",\"boolean\",\"array\",\"object\",\"null\"]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("to_string(`42`)", "{}", "\"42\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[to_number('4.5'), to_number('bad'), to_number(`true`)]", "{}", "[4.5,null,null]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("[abs(`-7`), ceil(`1.2`), floor(`1.9`), floor(`-1.2`)]", "{}", "[7,2,1,-2]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("not_null(a, b, c, 'fallback')", "{\"a\":null,\"b\":null,\"c\":\"hit\"}", "\"hit\"", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }

  // E. RFC 9535 JSONPath compliance vectors ($, .name, ['name'], [idx], [*], .., [?@...], union, slices)
  if check_q_ok("$", "{\"a\":1}", "[{\"a\":1}]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$.store.book[0].title", "{\"store\":{\"book\":[{\"title\":\"Sayings\"},{\"title\":\"Sword\"}]}}", "[\"Sayings\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$['store']['book'][-1]['title']", "{\"store\":{\"book\":[{\"title\":\"Sayings\"},{\"title\":\"Sword\"}]}}", "[\"Sword\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$.a[*]", "{\"a\":[1,2,3]}", "[1,2,3]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$..author", "{\"store\":{\"book\":[{\"author\":\"Nigel\"},{\"author\":\"Evelyn\"}],\"mag\":{\"author\":\"Ada\"}}}", "[\"Nigel\",\"Evelyn\",\"Ada\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[?@.price < 10].title", "[{\"title\":\"a\",\"price\":8.95},{\"title\":\"b\",\"price\":12.99},{\"title\":\"c\",\"price\":5}]", "[\"a\",\"c\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[?@.isbn].title", "[{\"title\":\"a\"},{\"title\":\"b\",\"isbn\":\"0-553\"}]", "[\"b\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[0, 2, -1]", "[\"a\",\"b\",\"c\",\"d\"]", "[\"a\",\"c\",\"d\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[1:5:2]", "[0,1,2,3,4,5]", "[1,3]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[::-1]", "[1,2,3]", "[3,2,1]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[0:3:0]", "[1,2,3]", "[]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_ok("$[?length(@.name) == 3].name", "[{\"name\":\"ab\"},{\"name\":\"abc\"},{\"name\":\"abcd\"}]", "[\"abc\"]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }

  // F. Strict Fail-Closed Error Rejection (syntax, type, arity, unknown func, slice step=0, depth>64)
  if check_q_err("", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("foo[0:5:0]", "[1,2,3]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("unknown_fn(@)", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("length()", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("not_null()", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("sum(['a', 'b'])", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("sort([`1`, 'a'])", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("sort_by(@, age)", "[{\"age\":1}]", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("keys(`[1,2]`)", "{}", LANG_JMES) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("$.", "{}", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("$[01]", "[1,2]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("$[-0]", "[1,2]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("$[]", "[1,2]", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_q_err("foo", "{}", LANG_JSONPATH) { pass = pass + 1usize } else { fail = fail + 1usize }

  // Depth > 64 bomb in JSON input AND in query AST
  region dr {
    let mut jbomb = alloc<u8>(140usize) in dr
    for i in 0usize..66usize { jbomb[i] = 91u8 }
    jbomb[66usize] = 49u8
    for i in 0usize..66usize { jbomb[67usize + i] = 93u8 }
    let mut v_kind = alloc<u8>(256usize) in dr
    let mut v_num = alloc<f64>(256usize) in dr
    let mut v_a = alloc<usize>(256usize) in dr
    let mut v_b = alloc<usize>(256usize) in dr
    let mut v_next = alloc<usize>(256usize) in dr
    let mut v_pool = alloc<u8>(256usize) in dr
    let mut v_state = alloc<usize>(5usize) in dr
    v_state[0usize] = 0usize; v_state[1usize] = 0usize; v_state[2usize] = 0usize
    let drc: i32 = json_decode(jbomb, 133usize, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if drc == ERR_DEPTH { pass = pass + 1usize } else { fail = fail + 1usize }

    let mut qbomb = alloc<u8>(140usize) in dr
    for i in 0usize..66usize { qbomb[i] = 40u8 }
    qbomb[66usize] = 97u8
    for i in 0usize..66usize { qbomb[67usize + i] = 41u8 }
    let mut a_kind = alloc<u8>(512usize) in dr
    let mut a_a = alloc<usize>(512usize) in dr
    let mut a_b = alloc<usize>(512usize) in dr
    let mut a_c = alloc<usize>(512usize) in dr
    let mut a_next = alloc<usize>(512usize) in dr
    let mut a_num = alloc<f64>(512usize) in dr
    let mut a_pool = alloc<u8>(512usize) in dr
    let mut a_svals = alloc<i64>(64usize) in dr
    let mut a_state = alloc<usize>(5usize) in dr
    let mut olang = alloc<usize>(1usize) in dr
    for i in 0usize..5usize { a_state[i] = 0usize }
    let qrc: i32 = compile_query(qbomb, 133usize, LANG_JMES, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if qrc == ERR_DEPTH { pass = pass + 1usize } else { fail = fail + 1usize }
  }

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("PHASE_JMES SELFTEST"); stdout_esc(color, "[0m")
  stdout_str(" pass="); stdout_u64(pass as u64)
  stdout_str(" fail="); stdout_u64(fail as u64)
  stdout_str("\n")
  if fail == 0usize { 0i32 } else { 1i32 }
}

// ============================================================================
// 9. CLI Entrypoint (0=ok, 1=query/json/io error, 2=usage/unknown flag)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_jmes"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase JMESPath + RFC 9535 JSONPath Query Compiler & Evaluator\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_jmes query <expr> (<file> | --json <str>) [--lang auto|jmespath|jsonpath] [--no-color]\n")
  stdout_str("  phase_jmes selftest [--no-color]\n")
  stdout_str("  phase_jmes bench [--count 100000] [--jobs 1|15|par] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut expr_buf = alloc<u8>(65536usize) in mr
    let mut expr_len: usize = 0usize
    let mut has_expr: bool = false
    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut json_in = alloc<u8>(65536usize) in mr
    let mut json_in_len: usize = 0usize
    let mut has_json: bool = false
    let mut lang_mode: usize = LANG_AUTO
    let mut count: usize = 100000usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--lang") {
        if ai + 1usize >= argc { stderr_str("phase_jmes: --lang requires auto, jmespath, or jsonpath\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "auto") { lang_mode = LANG_AUTO }
        else if arg_eq(tmp, vnu, "jmespath") { lang_mode = LANG_JMES }
        else if arg_eq(tmp, vnu, "jsonpath") { lang_mode = LANG_JSONPATH }
        else { stderr_str("phase_jmes: --lang must be auto, jmespath, or jsonpath\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--json") {
        if ai + 1usize >= argc { stderr_str("phase_jmes: --json requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, json_in)
        if vn < 0i64 { stderr_str("phase_jmes: invalid --json value\n"); return 2i32 }
        json_in_len = vn as usize
        has_json = true
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_jmes: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_jmes: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_jmes: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_jmes: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 && cmd_len == 0usize {
        stderr_str("phase_jmes: unknown flag\n")
        return 2i32
      } else if n > 1usize && tmp[0usize] == 45u8 && tmp[1usize] == 45u8 {
        stderr_str("phase_jmes: unknown flag\n")
        return 2i32
      } else if n > 0usize && tmp[0usize] == 45u8 && has_expr {
        stderr_str("phase_jmes: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_jmes: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if !has_expr {
        for k in 0usize..n { expr_buf[k] = tmp[k] }
        expr_len = n
        has_expr = true
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_jmes: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n
        in_path[in_len] = 0u8
      } else {
        stderr_str("phase_jmes: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(count, jobs, color)
    }
    if !arg_eq(cmd, cmd_len, "query") {
      stderr_str("phase_jmes: unknown command (try --help)\n")
      return 2i32
    }
    if !has_expr {
      stderr_str("phase_jmes: query requires <expr>\n")
      return 2i32
    }

    let max_buf: usize = 262144usize
    let mut raw = alloc<u8>(max_buf) in mr
    let mut raw_len: usize = 0usize
    if has_json {
      for k in 0usize..json_in_len { raw[k] = json_in[k] }
      raw_len = json_in_len
    } else if in_len > 0usize {
      let rl: i64 = read_file_all(in_path, raw, max_buf)
      if rl < 0i64 { stderr_str("phase_jmes: failed to read input file\n"); return 1i32 }
      raw_len = rl as usize
    } else {
      stderr_str("phase_jmes: query requires <file> or --json <str>\n")
      return 2i32
    }

    let mut a_kind = alloc<u8>(4096usize) in mr
    let mut a_a = alloc<usize>(4096usize) in mr
    let mut a_b = alloc<usize>(4096usize) in mr
    let mut a_c = alloc<usize>(4096usize) in mr
    let mut a_next = alloc<usize>(4096usize) in mr
    let mut a_num = alloc<f64>(4096usize) in mr
    let mut a_pool = alloc<u8>(65536usize) in mr
    let mut a_svals = alloc<i64>(1024usize) in mr
    let mut a_state = alloc<usize>(5usize) in mr
    let mut olang = alloc<usize>(1usize) in mr
    for i in 0usize..5usize { a_state[i] = 0usize }

    let qroot: i32 = compile_query(expr_buf, expr_len, lang_mode, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, a_state, olang)
    if qroot < 0i32 {
      stderr_str("phase_jmes: REJECTED ")
      stderr_str(err_name(qroot))
      stderr_str("\n")
      return 1i32
    }

    let max_nodes: usize = 32768usize
    let mut v_kind = alloc<u8>(max_nodes) in mr
    let mut v_num = alloc<f64>(max_nodes) in mr
    let mut v_a = alloc<usize>(max_nodes) in mr
    let mut v_b = alloc<usize>(max_nodes) in mr
    let mut v_next = alloc<usize>(max_nodes) in mr
    let mut v_pool = alloc<u8>(max_buf) in mr
    let mut v_state = alloc<usize>(5usize) in mr
    v_state[0usize] = 0usize; v_state[1usize] = 0usize; v_state[2usize] = 0usize

    let droot: i32 = json_decode(raw, raw_len, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if droot < 0i32 {
      stderr_str("phase_jmes: REJECTED ")
      stderr_str(err_name(droot))
      stderr_str("\n")
      return 1i32
    }

    let ev: i32 = eval_query(qroot as usize, olang[0usize], droot as usize, a_kind, a_a, a_b, a_c, a_next, a_num, a_pool, a_svals, v_kind, v_num, v_a, v_b, v_next, v_pool, v_state)
    if ev < 0i32 {
      stderr_str("phase_jmes: REJECTED ")
      stderr_str(err_name(ev))
      stderr_str("\n")
      return 1i32
    }

    let mut obuf = alloc<u8>(max_buf) in mr
    let olen: i64 = json_encode_node(ev as usize, 0usize, v_kind, v_num, v_a, v_b, v_next, v_pool, obuf, max_buf, 0usize)
    if olen < 0i64 {
      stderr_str("phase_jmes: REJECTED ")
      stderr_str(err_name(olen as i32))
      stderr_str("\n")
      return 1i32
    }

    stdout_bytes(obuf, olen as usize)
    stdout_str("\n")
    0i32
  }
}
