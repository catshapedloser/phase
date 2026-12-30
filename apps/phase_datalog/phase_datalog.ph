// phase_datalog.ph
// Pure-Phase zero-unsafe stratified semi-naive Datalog compiler and fixed-point
// evaluation engine:
//   - Lexer & parser: typed string/int facts, Horn rules with positive and
//     negated atoms (!p(...)), wildcards (_), comparisons (=, !=, <, <=, >, >=),
//     queries (?p(a, X).), % and // comments, strict NUL-byte rejection
//   - Static checks (fail-closed): arity consistency, range-restriction safety
//     (rejects unbound head/negation/comparison variables and head wildcards),
//     Tarjan SCC stratification with unstratifiable negative-cycle rejection
//   - Rule compiler: semi-naive delta-rule differentiation, greedy join ordering,
//     early comparison/negation pushdown, automatic 1-col & 2-col hash indexes
//   - Execution engine: zero-copy total/delta/next_delta hash-indexed fixpoint
//     evaluation + naive comparison mode for speedup verification
//   - 24-case spec selftest + 120-shard 500k+ derived-fact benchmark
//     (Reachability/SCC, Andersen Points-To, Multi-Hop RBAC + !revoked) with
//     1-core and 15-core `par for` matched-core execution.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes, Token & IR Kinds, Limits
// ============================================================================

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_IO: i32 = -3i32
const ERR_ARITY: i32 = -4i32
const ERR_UNSAFE_VAR: i32 = -5i32
const ERR_UNSAFE_FACT: i32 = -6i32
const ERR_NEG_CYCLE: i32 = -7i32
const ERR_TYPE: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32
const ERR_ITER_LIMIT: i32 = -10i32

// Value encoding (u32):
//   bit 31 == 0: inline non-negative int (0 .. 2147483647)
//   bit 31 == 1: interned symbol/int table entry (idx = v & 0x7FFFFFFF)
const VAL_INTERN_BIT: u32 = 2147483648u32
const VAL_IDX_MASK: u32 = 2147483647u32
const SK_INT: u8 = 1u8
const SK_STR: u8 = 2u8

// Token kinds
const TK_EOF: u8 = 0u8
const TK_IDENT: u8 = 1u8
const TK_INT: u8 = 2u8
const TK_STR: u8 = 3u8
const TK_UNDERSCORE: u8 = 4u8
const TK_LPAREN: u8 = 5u8
const TK_RPAREN: u8 = 6u8
const TK_COMMA: u8 = 7u8
const TK_DOT: u8 = 8u8
const TK_NECK: u8 = 9u8
const TK_BANG: u8 = 10u8
const TK_QUEST: u8 = 11u8
const TK_EQ: u8 = 12u8
const TK_NE: u8 = 13u8
const TK_LT: u8 = 14u8
const TK_LE: u8 = 15u8
const TK_GT: u8 = 16u8
const TK_GE: u8 = 17u8

// Term kinds in rules/queries
const ARG_CONST: u8 = 0u8
const ARG_VAR: u8 = 1u8
const ARG_WILD: u8 = 2u8

// Comparison ops
const CMP_EQ: u8 = 0u8
const CMP_NE: u8 = 1u8
const CMP_LT: u8 = 2u8
const CMP_LE: u8 = 3u8
const CMP_GT: u8 = 4u8
const CMP_GE: u8 = 5u8

// Compiled plan step lookup modes
const MODE_SCAN_ALL: u8 = 0u8
const MODE_SCAN_DELTA: u8 = 1u8
const MODE_LOOKUP_IDX1: u8 = 2u8
const MODE_LOOKUP_IDX2: u8 = 3u8
const MODE_LOOKUP_FULL: u8 = 4u8

// Compiled plan step relation source window
const SRC_TOTAL: u8 = 0u8
const SRC_OLD: u8 = 1u8
const SRC_DELTA: u8 = 2u8

// Negated atom lookup modes
const NMODE_FULL: u8 = 0u8
const NMODE_IDX1: u8 = 1u8
const NMODE_IDX2: u8 = 2u8
const NMODE_ANY: u8 = 3u8
const NMODE_SCAN: u8 = 4u8

// Static caps (fail-closed with ERR_CAPACITY, zero silent truncation)
const MAX_ARITY: usize = 8usize
const MAX_PREDS: usize = 64usize
const MAX_RULES: usize = 128usize
const MAX_POS_ATOMS: usize = 12usize
const MAX_NEG_ATOMS: usize = 8usize
const MAX_CMPS: usize = 12usize
const MAX_VARS: usize = 32usize
const MAX_QUERIES: usize = 32usize
const MAX_PLANS: usize = 256usize
const MAX_INDEXES: usize = 96usize
const MAX_SCC_EDGES: usize = 512usize
const MAX_FIXPOINT_ITERS: usize = 4096usize
const MAX_FILE_BYTES: usize = 16777216usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const FNV_PRIME_8: u64 = 2232315406967589409u64
const I64_MAX_U64: u64 = 9223372036854775807u64
const I64_MIN_U64: u64 = 9223372036854775808u64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_ARITY { return "ERR_ARITY" }
  if rc == ERR_UNSAFE_VAR { return "ERR_UNSAFE_VAR" }
  if rc == ERR_UNSAFE_FACT { return "ERR_UNSAFE_FACT" }
  if rc == ERR_NEG_CYCLE { return "ERR_NEG_CYCLE" }
  if rc == ERR_TYPE { return "ERR_TYPE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_ITER_LIMIT { return "ERR_ITER_LIMIT" }
  "ERR_UNKNOWN"
}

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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len > 0usize && off <= buf.len() && len <= buf.len() - off {
    let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < buf.len() {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    return n
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    let mag: u64 = (0u64 - (val as u64))
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  return write_u64_dec(buf, off, val as u64)
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_i64_dec(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let mut x: u64 = v
    for i in 0usize..16usize {
      let nib: u8 = (x & 15u64) as u8
      b[15usize - i] = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
      x = x >> 4u64
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_f64_2(v: f64) -> () {
  let mut x: f64 = v
  if x < 0.0f64 {
    stdout_str("-")
    x = 0.0f64 - x
  }
  let scaled: u64 = ((x * 100.0f64) + 0.5f64) as u64
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  stdout_u64(whole)
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn fnv1a_bytes_step(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  return fnv1a_bytes_step(FNV_OFFSET, buf, off, len)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  if v < 256u64 {
    return wrapping_mul(h_in ^ v, FNV_PRIME_8)
  }
  let mut h: u64 = wrapping_mul(h_in ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  return wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
}

fn hash_u32_1(a: u32) -> u64 {
  let x: u64 = wrapping_mul(a as u64, 11400714819323198485u64)
  return x ^ (x >> 32u64)
}

fn hash_u32_2(a: u32, b: u32) -> u64 {
  let k: u64 = ((a as u64) << 32u64) | (b as u64)
  let x: u64 = wrapping_mul(k, 11400714819323198485u64)
  return x ^ (x >> 32u64)
}

fn hash_tuple(cols: &[u32], off: usize, arity: usize) -> u64 {
  if arity == 2usize {
    return hash_u32_2(cols[off], cols[off + 1usize])
  }
  if arity == 1usize {
    return hash_u32_1(cols[off])
  }
  let mut h: u64 = FNV_OFFSET
  for i in 0usize..arity {
    h = wrapping_mul(h ^ (cols[off + i] as u64), FNV_PRIME)
  }
  h = h ^ (h >> 33u64)
  return h
}

fn bytes_eq(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  let mut i: usize = 0usize
  while i < a_len {
    if a[a_off + i] != b[b_off + i] { return false }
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

fn bytes_cmp_same(buf: &[u8], a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> i32 {
  let m: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i < m {
    let ca: u8 = buf[a_off + i]
    let cb: u8 = buf[b_off + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  return 0i32
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  let n: usize = lit.len()
  if len != n { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(lit, i) { return false }
  }
  return true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  return v as i64
}

fn read_file_bytes(path: &[u8], path_len: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if path_len == 0usize { return ERR_IO }
  if path_len > path.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 {
    let _c = close_fd(fd)
    return ERR_IO
  }
  if (sz as usize) > dst.len() {
    let _c = close_fd(fd)
    return ERR_CAPACITY
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c = close_fd(fd)
    return ERR_IO
  }
  let target: usize = sz as usize
  let mut off: usize = 0usize
  while off < target && target <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[off..target], target - off)
    if r <= 0i64 {
      let _c = close_fd(fd)
      return ERR_IO
    }
    off = off + (r as usize)
  }
  let _c = close_fd(fd)
  out_len[0usize] = target
  return OK
}

fn copy_str_to_buf(s: str, dst: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if off + i < dst.len() { dst[off + i] = str_byte(s, i) }
  }
  return n
}

// ============================================================================
// 3. Value Table & Symbol Interning (Tagged u32)
// ============================================================================

fn val_is_int(v: u32, sym_kind: &[u8]) -> bool {
  if (v & VAL_INTERN_BIT) == 0u32 { return true }
  let idx: usize = (v & VAL_IDX_MASK) as usize
  return sym_kind[idx] == SK_INT
}

fn val_as_i64(v: u32, sym_i64: &[i64]) -> i64 {
  if (v & VAL_INTERN_BIT) == 0u32 { return v as i64 }
  let idx: usize = (v & VAL_IDX_MASK) as usize
  return sym_i64[idx]
}

fn intern_i64(
  val: i64,
  sym_kind: &mut [u8], sym_i64: &mut [i64], sym_off: &mut [u32], sym_len: &mut [u32], sym_hash: &mut [u64],
  sym_ht: &mut [u32], sym_cnt: &mut [usize],
  out_val: &mut [u32]
) -> i32 {
  if out_val.len() < 1usize || sym_cnt.len() < 1usize || sym_ht.len() == 0usize { return ERR_CAPACITY }
  if val >= 0i64 && val <= 2147483647i64 {
    out_val[0usize] = val as u32
    return OK
  }
  let h: u64 = fnv1a_u64(FNV_OFFSET ^ 1u64, val as u64)
  let mask: usize = sym_ht.len() - 1usize
  let mut slot: usize = (h as usize) & mask
  let mut probes: usize = 0usize
  while probes <= mask {
    if slot >= sym_ht.len() { return ERR_CAPACITY }
    let cur: u32 = sym_ht[slot]
    if cur == 0u32 {
      let idx: usize = sym_cnt[0usize]
      if idx >= sym_kind.len() || idx >= sym_i64.len() || idx >= sym_off.len() ||
         idx >= sym_len.len() || idx >= sym_hash.len() || (idx * 2usize + 4usize) >= sym_ht.len() {
        return ERR_CAPACITY
      }
      sym_kind[idx] = SK_INT
      sym_i64[idx] = val
      sym_off[idx] = 0u32
      sym_len[idx] = 0u32
      sym_hash[idx] = h
      sym_ht[slot] = (idx + 1usize) as u32
      sym_cnt[0usize] = idx + 1usize
      out_val[0usize] = VAL_INTERN_BIT | (idx as u32)
      return OK
    }
    let idx: usize = (cur - 1u32) as usize
    if idx >= sym_kind.len() || idx >= sym_i64.len() { return ERR_CAPACITY }
    if sym_kind[idx] == SK_INT && sym_i64[idx] == val {
      out_val[0usize] = VAL_INTERN_BIT | (idx as u32)
      return OK
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  return ERR_CAPACITY
}

fn intern_str_bytes(
  src: &[u8], off: usize, len: usize,
  sym_buf: &mut [u8], sym_buf_len: &mut [usize],
  sym_kind: &mut [u8], sym_i64: &mut [i64], sym_off: &mut [u32], sym_len: &mut [u32], sym_hash: &mut [u64],
  sym_ht: &mut [u32], sym_cnt: &mut [usize],
  out_val: &mut [u32]
) -> i32 {
  if out_val.len() < 1usize || sym_cnt.len() < 1usize || sym_buf_len.len() < 1usize || sym_ht.len() == 0usize {
    return ERR_CAPACITY
  }
  if off > src.len() || len > src.len() - off { return ERR_CAPACITY }
  let h: u64 = fnv1a_bytes(src, off, len)
  let mask: usize = sym_ht.len() - 1usize
  let mut slot: usize = (h as usize) & mask
  let mut probes: usize = 0usize
  while probes <= mask {
    if slot >= sym_ht.len() { return ERR_CAPACITY }
    let cur: u32 = sym_ht[slot]
    if cur == 0u32 {
      let idx: usize = sym_cnt[0usize]
      let boff: usize = sym_buf_len[0usize]
      if idx >= sym_kind.len() || idx >= sym_i64.len() || idx >= sym_off.len() ||
         idx >= sym_len.len() || idx >= sym_hash.len() || (idx * 2usize + 4usize) >= sym_ht.len() {
        return ERR_CAPACITY
      }
      if boff > sym_buf.len() || len > sym_buf.len() - boff { return ERR_CAPACITY }
      for i in 0usize..len { sym_buf[boff + i] = src[off + i] }
      sym_buf_len[0usize] = boff + len
      sym_kind[idx] = SK_STR
      sym_i64[idx] = 0i64
      sym_off[idx] = boff as u32
      sym_len[idx] = len as u32
      sym_hash[idx] = h
      sym_ht[slot] = (idx + 1usize) as u32
      sym_cnt[0usize] = idx + 1usize
      out_val[0usize] = VAL_INTERN_BIT | (idx as u32)
      return OK
    }
    let idx: usize = (cur - 1u32) as usize
    if idx >= sym_kind.len() || idx >= sym_hash.len() || idx >= sym_off.len() || idx >= sym_len.len() {
      return ERR_CAPACITY
    }
    if sym_kind[idx] == SK_STR && sym_hash[idx] == h &&
       bytes_eq(sym_buf, sym_off[idx] as usize, sym_len[idx] as usize, src, off, len) {
      out_val[0usize] = VAL_INTERN_BIT | (idx as u32)
      return OK
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  return ERR_CAPACITY
}

// Canonical ordering: ints before strings, ints numerically, strings lexicographically.
fn val_canon_cmp(
  a: u32, b: u32,
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32]
) -> i32 {
  if a == b { return 0i32 }
  if ((a | b) & VAL_INTERN_BIT) == 0u32 {
    return if a < b { -1i32 } else { 1i32 }
  }
  let ai: bool = val_is_int(a, sym_kind)
  let bi: bool = val_is_int(b, sym_kind)
  if ai && bi {
    let va: i64 = val_as_i64(a, sym_i64)
    let vb: i64 = val_as_i64(b, sym_i64)
    if va < vb { return -1i32 }
    if va > vb { return 1i32 }
    return 0i32
  }
  if ai && !bi { return -1i32 }
  if !ai && bi { return 1i32 }
  let ia: usize = (a & VAL_IDX_MASK) as usize
  let ib: usize = (b & VAL_IDX_MASK) as usize
  return bytes_cmp(sym_buf, sym_off[ia] as usize, sym_len[ia] as usize,
                   sym_buf, sym_off[ib] as usize, sym_len[ib] as usize)
}

// Strict comparison for rule evaluation: = and != work on any value,
// < <= > >= require same type (int vs int, or str vs str), else ERR_TYPE.
fn eval_cmp_op(
  op: u8, a: u32, b: u32,
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32],
  out_ok: &mut [bool]
) -> i32 {
  if out_ok.len() < 1usize { return ERR_CAPACITY }
  if op == CMP_EQ { out_ok[0usize] = (a == b); return OK }
  if op == CMP_NE { out_ok[0usize] = (a != b); return OK }
  if ((a | b) & VAL_INTERN_BIT) == 0u32 {
    if op == CMP_LT { out_ok[0usize] = (a < b); return OK }
    if op == CMP_LE { out_ok[0usize] = (a <= b); return OK }
    if op == CMP_GT { out_ok[0usize] = (a > b); return OK }
    out_ok[0usize] = (a >= b)
    return OK
  }
  let ai: bool = val_is_int(a, sym_kind)
  let bi: bool = val_is_int(b, sym_kind)
  if ai != bi { return ERR_TYPE }
  let c: i32 = if ai {
    let va: i64 = val_as_i64(a, sym_i64)
    let vb: i64 = val_as_i64(b, sym_i64)
    if va < vb { -1i32 } else if va > vb { 1i32 } else { 0i32 }
  } else {
    let ia: usize = (a & VAL_IDX_MASK) as usize
    let ib: usize = (b & VAL_IDX_MASK) as usize
    if ia >= sym_off.len() || ia >= sym_len.len() || ib >= sym_off.len() || ib >= sym_len.len() {
      return ERR_CAPACITY
    }
    bytes_cmp(sym_buf, sym_off[ia] as usize, sym_len[ia] as usize,
              sym_buf, sym_off[ib] as usize, sym_len[ib] as usize)
  }
  if op == CMP_LT { out_ok[0usize] = (c < 0i32) }
  else if op == CMP_LE { out_ok[0usize] = (c <= 0i32) }
  else if op == CMP_GT { out_ok[0usize] = (c > 0i32) }
  else { out_ok[0usize] = (c >= 0i32) }
  return OK
}

fn fnv1a_val(
  h_in: u64, v: u32,
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32]
) -> u64 {
  if (v & VAL_INTERN_BIT) == 0u32 {
    let h1: u64 = wrapping_mul(h_in ^ 1u64, FNV_PRIME)
    return fnv1a_u64(h1, v as u64)
  }
  let idx: usize = (v & VAL_IDX_MASK) as usize
  if sym_kind[idx] == SK_INT {
    let h1: u64 = wrapping_mul(h_in ^ 1u64, FNV_PRIME)
    return fnv1a_u64(h1, sym_i64[idx] as u64)
  }
  let h1: u64 = wrapping_mul(h_in ^ 2u64, FNV_PRIME)
  let slen: usize = sym_len[idx] as usize
  let h2: u64 = fnv1a_u64(h1, slen as u64)
  return fnv1a_bytes_step(h2, sym_buf, sym_off[idx] as usize, slen)
}

fn print_val(
  v: u32,
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32]
) -> () {
  if (v & VAL_INTERN_BIT) == 0u32 {
    stdout_u64(v as u64)
    return
  }
  let idx: usize = (v & VAL_IDX_MASK) as usize
  if sym_kind[idx] == SK_INT {
    stdout_i64(sym_i64[idx])
    return
  }
  let off: usize = sym_off[idx] as usize
  let len: usize = sym_len[idx] as usize
  // Quote if empty or contains non-ident char
  let mut simple: bool = len > 0usize
  if simple {
    let c0: u8 = sym_buf[off]
    if !((c0 >= 97u8 && c0 <= 122u8) || (c0 >= 65u8 && c0 <= 90u8)) { simple = false }
    let mut i: usize = 1usize
    while simple && i < len {
      let c: u8 = sym_buf[off + i]
      if !((c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) || (c >= 48u8 && c <= 57u8) || c == 95u8) {
        simple = false
      }
      i = i + 1usize
    }
  }
  if simple {
    stdout_slice(sym_buf, off, len)
  } else {
    stdout_str("\"")
    stdout_slice(sym_buf, off, len)
    stdout_str("\"")
  }
}

// ============================================================================
// 4. Lexer (NUL-Safe, % & // Comments, Escaped Strings, Checked i64)
// ============================================================================

fn is_ident_start(c: u8) -> bool {
  return (c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) || c == 95u8
}

fn is_ident_cont(c: u8) -> bool {
  return is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn is_digit(c: u8) -> bool {
  return c >= 48u8 && c <= 57u8
}

fn dl_lex(
  src: &[u8], src_len: usize,
  str_pool: &mut [u8], str_pool_len: &mut [usize],
  tk_kind: &mut [u8], tk_off: &mut [u32], tk_len: &mut [u32], tk_i64: &mut [i64],
  n_toks: &mut [usize]
) -> i32 {
  if src_len > src.len() { return ERR_CAPACITY }
  let max_t: usize = tk_kind.len()
  if max_t == 0usize || tk_off.len() < max_t || tk_len.len() < max_t || tk_i64.len() < max_t {
    return ERR_CAPACITY
  }
  if str_pool_len.len() < 1usize || n_toks.len() < 1usize { return ERR_CAPACITY }
  let pool_cap: usize = str_pool.len()
  // Reject NUL bytes anywhere in input
  for k in 0usize..src_len {
    if src[k] == 0u8 { return ERR_NUL_BYTE }
  }
  let mut pos: usize = 0usize
  let mut nt: usize = 0usize

  while pos < src_len {
    let c: u8 = src[pos]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      pos = pos + 1usize
      continue
    }
    // % comment
    if c == 37u8 {
      while pos < src_len && src[pos] != 10u8 { pos = pos + 1usize }
      continue
    }
    // // comment
    if c == 47u8 {
      let np: usize = pos + 1usize
      if np < src_len && src[np] == 47u8 {
        while pos < src_len && src[pos] != 10u8 { pos = pos + 1usize }
        continue
      }
    }
    if nt >= max_t || max_t - nt <= 1usize { return ERR_CAPACITY }

    let mut emit_k: u8 = TK_EOF
    let mut emit_off: u32 = pos as u32
    let mut emit_len: u32 = 1u32
    let mut emit_i64: i64 = 0i64

    // Two-character tokens
    let np: usize = pos + 1usize
    if np < src_len {
      let c1: u8 = src[np]
      if c == 58u8 && c1 == 45u8 { emit_k = TK_NECK; emit_len = 2u32; pos = pos + 2usize }
      else if c == 33u8 && c1 == 61u8 { emit_k = TK_NE; emit_len = 2u32; pos = pos + 2usize }
      else if c == 60u8 && c1 == 61u8 { emit_k = TK_LE; emit_len = 2u32; pos = pos + 2usize }
      else if c == 62u8 && c1 == 61u8 { emit_k = TK_GE; emit_len = 2u32; pos = pos + 2usize }
      else if c == 61u8 && c1 == 61u8 { emit_k = TK_EQ; emit_len = 2u32; pos = pos + 2usize }
    }

    if emit_k == TK_EOF {
      // Single-character punctuation/ops
      if c == 40u8 { emit_k = TK_LPAREN; pos = pos + 1usize }
      else if c == 41u8 { emit_k = TK_RPAREN; pos = pos + 1usize }
      else if c == 44u8 { emit_k = TK_COMMA; pos = pos + 1usize }
      else if c == 46u8 { emit_k = TK_DOT; pos = pos + 1usize }
      else if c == 33u8 { emit_k = TK_BANG; pos = pos + 1usize }
      else if c == 63u8 { emit_k = TK_QUEST; pos = pos + 1usize }
      else if c == 61u8 { emit_k = TK_EQ; pos = pos + 1usize }
      else if c == 60u8 { emit_k = TK_LT; pos = pos + 1usize }
      else if c == 62u8 { emit_k = TK_GT; pos = pos + 1usize }
    }

    if emit_k == TK_EOF && (c == 34u8 || c == 39u8) {
      // Quoted string literal "..." or '...'
      let quote: u8 = c
      pos = pos + 1usize
      let start_out: usize = str_pool_len[0usize]
      let mut out_p: usize = start_out
      let mut closed: bool = false
      while pos < src_len {
        let ch: u8 = src[pos]
        if ch == quote {
          pos = pos + 1usize
          closed = true
          break
        }
        if ch == 10u8 || ch == 13u8 { return ERR_SYNTAX }
        let mut emit_b: u8 = ch
        if ch == 92u8 {
          pos = pos + 1usize
          if pos >= src_len { return ERR_SYNTAX }
          let esc: u8 = src[pos]
          if esc == 110u8 { emit_b = 10u8 }
          else if esc == 116u8 { emit_b = 9u8 }
          else if esc == 114u8 { emit_b = 13u8 }
          else if esc == 92u8 { emit_b = 92u8 }
          else if esc == 34u8 { emit_b = 34u8 }
          else if esc == 39u8 { emit_b = 39u8 }
          else { return ERR_SYNTAX }
        }
        if out_p >= str_pool.len() { return ERR_CAPACITY }
        str_pool[out_p] = emit_b
        out_p = out_p + 1usize
        pos = pos + 1usize
      }
      if !closed { return ERR_SYNTAX }
      str_pool_len[0usize] = out_p
      emit_k = TK_STR
      emit_off = start_out as u32
      emit_len = (out_p - start_out) as u32
      emit_i64 = 0i64
    } else if emit_k == TK_EOF {
      // Integer literal (optional leading '-')
      let mut is_neg_int: bool = false
      if c == 45u8 && np < src_len {
        if is_digit(src[np]) { is_neg_int = true }
      }
      if is_digit(c) || is_neg_int {
        let mut neg: bool = false
        if c == 45u8 { neg = true; pos = pos + 1usize }
        let lim: u64 = if neg { I64_MIN_U64 } else { I64_MAX_U64 }
        let mut acc: u64 = 0u64
        let start_d: usize = pos
        while pos < src_len {
          let dc: u8 = src[pos]
          if !is_digit(dc) { break }
          let d: u64 = (dc - 48u8) as u64
          if acc > (lim - d) / 10u64 { return ERR_SYNTAX }
          acc = acc * 10u64 + d
          pos = pos + 1usize
        }
        if pos == start_d { return ERR_SYNTAX }
        emit_k = TK_INT
        emit_off = start_d as u32
        emit_len = (pos - start_d) as u32
        emit_i64 = if neg { wrapping_sub(0u64, acc) as i64 } else { acc as i64 }
      } else if is_ident_start(c) {
        // Identifier or wildcard _
        let start_i: usize = pos
        pos = pos + 1usize
        while pos < src_len && is_ident_cont(src[pos]) { pos = pos + 1usize }
        let ilen: usize = pos - start_i
        if ilen == 1usize && start_i < src_len && src[start_i] == 95u8 {
          emit_k = TK_UNDERSCORE
        } else {
          emit_k = TK_IDENT
        }
        emit_off = start_i as u32
        emit_len = ilen as u32
        emit_i64 = 0i64
      } else {
        return ERR_SYNTAX
      }
    }

    if nt >= tk_kind.len() || nt >= tk_off.len() || nt >= tk_len.len() || nt >= tk_i64.len() {
      return ERR_CAPACITY
    }
    tk_kind[nt] = emit_k
    tk_off[nt] = emit_off
    tk_len[nt] = emit_len
    tk_i64[nt] = emit_i64
    nt = nt + 1usize
  }

  if nt >= tk_kind.len() || nt >= tk_off.len() || nt >= tk_len.len() || nt >= tk_i64.len() {
    return ERR_CAPACITY
  }
  tk_kind[nt] = TK_EOF
  tk_off[nt] = pos as u32
  tk_len[nt] = 0u32
  tk_i64[nt] = 0i64
  n_toks[0usize] = nt + 1usize
  return OK
}

// ============================================================================
// 5. Parser, Predicate Table, Arity Check & Range-Restriction Safety Check
// ============================================================================

fn get_or_add_pred(
  src: &[u8], off: usize, len: usize, arity: u32,
  pred_name_buf: &mut [u8], pred_name_pos: &mut [usize],
  pred_noff: &mut [u32], pred_nlen: &mut [u32], pred_arity: &mut [u32],
  n_preds: &mut [usize],
  out_pid: &mut [u32]
) -> i32 {
  if (arity as usize) > MAX_ARITY { return ERR_ARITY }
  if n_preds.len() < 1usize || pred_name_pos.len() < 1usize || out_pid.len() < 1usize { return ERR_CAPACITY }
  if off > src.len() || len > src.len() - off { return ERR_CAPACITY }
  let np: usize = n_preds[0usize]
  if np > pred_noff.len() || np > pred_nlen.len() || np > pred_arity.len() { return ERR_CAPACITY }
  for i in 0usize..np {
    if bytes_eq(pred_name_buf, pred_noff[i] as usize, pred_nlen[i] as usize, src, off, len) {
      if pred_arity[i] != arity { return ERR_ARITY }
      out_pid[0usize] = i as u32
      return OK
    }
  }
  if np >= MAX_PREDS || np >= pred_noff.len() || np >= pred_nlen.len() || np >= pred_arity.len() {
    return ERR_CAPACITY
  }
  let boff: usize = pred_name_pos[0usize]
  if boff > pred_name_buf.len() || len > pred_name_buf.len() - boff { return ERR_CAPACITY }
  for i in 0usize..len { pred_name_buf[boff + i] = src[off + i] }
  pred_name_pos[0usize] = boff + len
  pred_noff[np] = boff as u32
  pred_nlen[np] = len as u32
  pred_arity[np] = arity
  n_preds[0usize] = np + 1usize
  out_pid[0usize] = np as u32
  return OK
}

fn find_or_add_rule_var(
  src: &[u8], off: usize, len: usize,
  v_off: &mut [u32], v_len: &mut [u32], v_cnt: &mut [usize],
  out_vid: &mut [u32]
) -> i32 {
  if v_cnt.len() < 1usize || out_vid.len() < 1usize { return ERR_CAPACITY }
  let nv: usize = v_cnt[0usize]
  if nv > v_off.len() || nv > v_len.len() { return ERR_CAPACITY }
  for i in 0usize..nv {
    if bytes_eq(src, v_off[i] as usize, v_len[i] as usize, src, off, len) {
      out_vid[0usize] = i as u32
      return OK
    }
  }
  if nv >= MAX_VARS || nv >= v_off.len() || nv >= v_len.len() { return ERR_CAPACITY }
  v_off[nv] = off as u32
  v_len[nv] = len as u32
  v_cnt[0usize] = nv + 1usize
  out_vid[0usize] = nv as u32
  return OK
}

fn tok_to_cmp_op(tk: u8) -> i32 {
  if tk == TK_EQ { return CMP_EQ as i32 }
  if tk == TK_NE { return CMP_NE as i32 }
  if tk == TK_LT { return CMP_LT as i32 }
  if tk == TK_LE { return CMP_LE as i32 }
  if tk == TK_GT { return CMP_GT as i32 }
  if tk == TK_GE { return CMP_GE as i32 }
  return -1i32
}

// Parse an entire Datalog program (facts, rules, queries) into flat IR tables.
// Performs strict arity consistency and range-restriction safety checking.
fn dl_parse_program(
  src: &[u8], src_len: usize,
  str_pool: &mut [u8], str_pool_len: &mut [usize],
  tk_kind: &mut [u8], tk_off: &mut [u32], tk_len: &mut [u32], tk_i64: &mut [i64],
  // Symbol table
  sym_buf: &mut [u8], sym_buf_len: &mut [usize],
  sym_kind: &mut [u8], sym_i64: &mut [i64], sym_off: &mut [u32], sym_len: &mut [u32], sym_hash: &mut [u64],
  sym_ht: &mut [u32], sym_cnt: &mut [usize],
  // Predicate table
  pred_name_buf: &mut [u8], pred_name_pos: &mut [usize],
  pred_noff: &mut [u32], pred_nlen: &mut [u32], pred_arity: &mut [u32],
  n_preds: &mut [usize],
  // Parsed EDB facts (flat)
  fact_pred: &mut [u32], fact_arg_off: &mut [u32], fact_args: &mut [u32],
  n_facts: &mut [usize], n_fact_args: &mut [usize],
  // Parsed Rules (flat)
  r_head_pred: &mut [u32], r_head_ak: &mut [u8], r_head_av: &mut [u32],
  r_n_vars: &mut [u32],
  r_pos_start: &mut [u32], r_pos_cnt: &mut [u32],
  r_neg_start: &mut [u32], r_neg_cnt: &mut [u32],
  r_cmp_start: &mut [u32], r_cmp_cnt: &mut [u32],
  n_rules: &mut [usize],
  // Rule positive atoms (flat, stride MAX_ARITY)
  pa_pred: &mut [u32], pa_ak: &mut [u8], pa_av: &mut [u32], n_pa: &mut [usize],
  // Rule negated atoms (flat, stride MAX_ARITY)
  na_pred: &mut [u32], na_ak: &mut [u8], na_av: &mut [u32], n_na: &mut [usize],
  // Rule comparisons
  cm_op: &mut [u8], cm_lk: &mut [u8], cm_lv: &mut [u32], cm_rk: &mut [u8], cm_rv: &mut [u32],
  n_cm: &mut [usize],
  // Queries (flat, stride MAX_ARITY)
  q_pred: &mut [u32], q_ak: &mut [u8], q_av: &mut [u32], n_queries: &mut [usize]
) -> i32 {
  region pr {
    let mut n_toks = alloc<usize>(1usize) in pr
    let lrc: i32 = dl_lex(src, src_len, str_pool, str_pool_len, tk_kind, tk_off, tk_len, tk_i64, n_toks)
    if lrc != OK { return lrc }
    let nt: usize = n_toks[0usize]
    if nt > tk_kind.len() || nt > tk_off.len() || nt > tk_len.len() || nt > tk_i64.len() {
      return ERR_CAPACITY
    }
    if n_queries.len() < 1usize || n_facts.len() < 1usize || n_fact_args.len() < 1usize ||
       n_rules.len() < 1usize || n_pa.len() < 1usize || n_na.len() < 1usize || n_cm.len() < 1usize {
      return ERR_CAPACITY
    }
    let mut ti: usize = 0usize

    let mut pid_box = alloc<u32>(1usize) in pr
    let mut val_box = alloc<u32>(1usize) in pr
    let mut vid_box = alloc<u32>(1usize) in pr

    // Temp per-rule variable table
    let mut v_off = alloc<u32>(MAX_VARS) in pr
    let mut v_len = alloc<u32>(MAX_VARS) in pr
    let mut v_cnt = alloc<usize>(1usize) in pr

    // Temp head/arg buffers
    let mut tmp_ak = alloc<u8>(MAX_ARITY) in pr
    let mut tmp_av = alloc<u32>(MAX_ARITY) in pr
    let mut tmp_tk = alloc<u8>(MAX_ARITY) in pr
    let mut tmp_to = alloc<u32>(MAX_ARITY) in pr
    let mut tmp_tl = alloc<u32>(MAX_ARITY) in pr
    let mut tmp_ti = alloc<i64>(MAX_ARITY) in pr

    while ti < nt && tk_kind[ti] != TK_EOF {
      let tk0: u8 = tk_kind[ti]
      // 1. Query: ? pred(args).
      if tk0 == TK_QUEST {
        ti = ti + 1usize
        if ti >= nt || tk_kind[ti] != TK_IDENT { return ERR_SYNTAX }
        let pname_off: usize = tk_off[ti] as usize
        let pname_len: usize = tk_len[ti] as usize
        ti = ti + 1usize
        if ti >= nt || tk_kind[ti] != TK_LPAREN { return ERR_SYNTAX }
        ti = ti + 1usize
        let qi: usize = n_queries[0usize]
        if qi >= MAX_QUERIES || qi >= q_pred.len() { return ERR_CAPACITY }
        v_cnt[0usize] = 0usize
        let mut ar: usize = 0usize
        if ti < nt && tk_kind[ti] != TK_RPAREN {
          while true {
            if ar >= MAX_ARITY { return ERR_ARITY }
            if ti >= nt { return ERR_SYNTAX }
            let k: u8 = tk_kind[ti]
            if k == TK_INT {
              let irc: i32 = intern_i64(tk_i64[ti], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
              if irc != OK { return irc }
              tmp_ak[ar] = ARG_CONST; tmp_av[ar] = val_box[0usize]
            } else if k == TK_STR {
              let irc: i32 = intern_str_bytes(str_pool, tk_off[ti] as usize, tk_len[ti] as usize,
                sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
              if irc != OK { return irc }
              tmp_ak[ar] = ARG_CONST; tmp_av[ar] = val_box[0usize]
            } else if k == TK_UNDERSCORE {
              tmp_ak[ar] = ARG_WILD; tmp_av[ar] = 0u32
            } else if k == TK_IDENT {
              let ioff: usize = tk_off[ti] as usize
              let ilen: usize = tk_len[ti] as usize
              if ioff >= src.len() { return ERR_CAPACITY }
              let c0: u8 = src[ioff]
              if c0 >= 65u8 && c0 <= 90u8 {
                let vrc: i32 = find_or_add_rule_var(src, ioff, ilen, v_off, v_len, v_cnt, vid_box)
                if vrc != OK { return vrc }
                tmp_ak[ar] = ARG_VAR; tmp_av[ar] = vid_box[0usize]
              } else {
                let irc: i32 = intern_str_bytes(src, ioff, ilen,
                  sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
                if irc != OK { return irc }
                tmp_ak[ar] = ARG_CONST; tmp_av[ar] = val_box[0usize]
              }
            } else {
              return ERR_SYNTAX
            }
            ar = ar + 1usize
            ti = ti + 1usize
            if ti < nt && tk_kind[ti] == TK_COMMA { ti = ti + 1usize; continue }
            break
          }
        }
        if ti >= nt || tk_kind[ti] != TK_RPAREN { return ERR_SYNTAX }
        ti = ti + 1usize
        if ti >= nt || tk_kind[ti] != TK_DOT { return ERR_SYNTAX }
        ti = ti + 1usize
        let prc: i32 = get_or_add_pred(src, pname_off, pname_len, ar as u32,
          pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds, pid_box)
        if prc != OK { return prc }
        q_pred[qi] = pid_box[0usize]
        let qb: usize = qi * MAX_ARITY
        if qb > q_ak.len() || ar > q_ak.len() - qb || qb > q_av.len() || ar > q_av.len() - qb {
          return ERR_CAPACITY
        }
        for a in 0usize..ar {
          q_ak[qb + a] = tmp_ak[a]
          q_av[qb + a] = tmp_av[a]
        }
        n_queries[0usize] = qi + 1usize
        continue
      }

      // 2. Fact or Rule: starts with pred(args)
      if tk0 != TK_IDENT { return ERR_SYNTAX }
      let h_off: usize = tk_off[ti] as usize
      let h_len: usize = tk_len[ti] as usize
      ti = ti + 1usize
      if ti >= nt || tk_kind[ti] != TK_LPAREN { return ERR_SYNTAX }
      ti = ti + 1usize

      let mut ar: usize = 0usize
      if ti < nt && tk_kind[ti] != TK_RPAREN {
        while true {
          if ar >= MAX_ARITY { return ERR_ARITY }
          if ti >= nt { return ERR_SYNTAX }
          let k: u8 = tk_kind[ti]
          if k != TK_INT && k != TK_STR && k != TK_IDENT && k != TK_UNDERSCORE {
            return ERR_SYNTAX
          }
          tmp_tk[ar] = k
          tmp_to[ar] = tk_off[ti]
          tmp_tl[ar] = tk_len[ti]
          tmp_ti[ar] = tk_i64[ti]
          ar = ar + 1usize
          ti = ti + 1usize
          if ti < nt && tk_kind[ti] == TK_COMMA { ti = ti + 1usize; continue }
          break
        }
      }
      if ti >= nt || tk_kind[ti] != TK_RPAREN { return ERR_SYNTAX }
      ti = ti + 1usize
      if ti >= nt { return ERR_SYNTAX }

      let prc: i32 = get_or_add_pred(src, h_off, h_len, ar as u32,
        pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds, pid_box)
      if prc != OK { return prc }
      let head_pid: u32 = pid_box[0usize]

      // 2a. Fact: pred(c1, ...).
      if tk_kind[ti] == TK_DOT {
        ti = ti + 1usize
        let fi: usize = n_facts[0usize]
        let fa_off: usize = n_fact_args[0usize]
        if fi >= fact_pred.len() || fi >= fact_arg_off.len() || fa_off > fact_args.len() || ar > fact_args.len() - fa_off {
          return ERR_CAPACITY
        }
        for a in 0usize..ar {
          let k: u8 = tmp_tk[a]
          if k == TK_UNDERSCORE { return ERR_UNSAFE_FACT }
          if k == TK_INT {
            let irc: i32 = intern_i64(tmp_ti[a], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            fact_args[fa_off + a] = val_box[0usize]
          } else if k == TK_STR {
            let irc: i32 = intern_str_bytes(str_pool, tmp_to[a] as usize, tmp_tl[a] as usize,
              sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            fact_args[fa_off + a] = val_box[0usize]
          } else {
            // Unquoted symbol constant in fact: edge(a, b).
            let irc: i32 = intern_str_bytes(src, tmp_to[a] as usize, tmp_tl[a] as usize,
              sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            fact_args[fa_off + a] = val_box[0usize]
          }
        }
        fact_pred[fi] = head_pid
        fact_arg_off[fi] = fa_off as u32
        n_facts[0usize] = fi + 1usize
        n_fact_args[0usize] = fa_off + ar
        continue
      }

      // 2b. Rule: pred(h1, ...) :- body_items .
      if tk_kind[ti] != TK_NECK { return ERR_SYNTAX }
      ti = ti + 1usize
      let ri: usize = n_rules[0usize]
      if ri >= MAX_RULES || ri >= r_head_pred.len() || ri >= r_n_vars.len() ||
         ri >= r_pos_start.len() || ri >= r_pos_cnt.len() ||
         ri >= r_neg_start.len() || ri >= r_neg_cnt.len() ||
         ri >= r_cmp_start.len() || ri >= r_cmp_cnt.len() { return ERR_CAPACITY }
      v_cnt[0usize] = 0usize

      // Encode head args: IDENT is variable, INT/STR is constant, _ is FORBIDDEN (ERR_UNSAFE_VAR)
      let rhb: usize = ri * MAX_ARITY
      if rhb > r_head_ak.len() || ar > r_head_ak.len() - rhb || rhb > r_head_av.len() || ar > r_head_av.len() - rhb {
        return ERR_CAPACITY
      }
      let mut head_var_mask: u32 = 0u32
      for a in 0usize..ar {
        let k: u8 = tmp_tk[a]
        if k == TK_UNDERSCORE { return ERR_UNSAFE_VAR }
        if k == TK_INT {
          let irc: i32 = intern_i64(tmp_ti[a], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
          if irc != OK { return irc }
          r_head_ak[rhb + a] = ARG_CONST
          r_head_av[rhb + a] = val_box[0usize]
        } else if k == TK_STR {
          let irc: i32 = intern_str_bytes(str_pool, tmp_to[a] as usize, tmp_tl[a] as usize,
            sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
          if irc != OK { return irc }
          r_head_ak[rhb + a] = ARG_CONST
          r_head_av[rhb + a] = val_box[0usize]
        } else {
          let vrc: i32 = find_or_add_rule_var(src, tmp_to[a] as usize, tmp_tl[a] as usize, v_off, v_len, v_cnt, vid_box)
          if vrc != OK { return vrc }
          let vid: u32 = vid_box[0usize]
          r_head_ak[rhb + a] = ARG_VAR
          r_head_av[rhb + a] = vid
          head_var_mask = head_var_mask | (1u32 << vid)
        }
      }

      let pstart: usize = n_pa[0usize]
      let nstart: usize = n_na[0usize]
      let cstart: usize = n_cm[0usize]
      let mut pcnt: usize = 0usize
      let mut ncnt: usize = 0usize
      let mut ccnt: usize = 0usize
      let mut pos_var_mask: u32 = 0u32
      let mut neg_var_mask: u32 = 0u32
      let mut cmp_var_mask: u32 = 0u32

      while true {
        if ti >= nt { return ERR_SYNTAX }
        let k: u8 = tk_kind[ti]
        // Negated atom: !pred(...)
        if k == TK_BANG {
          ti = ti + 1usize
          if ti >= nt || tk_kind[ti] != TK_IDENT { return ERR_SYNTAX }
          let bp_off: usize = tk_off[ti] as usize
          let bp_len: usize = tk_len[ti] as usize
          ti = ti + 1usize
          if ti >= nt || tk_kind[ti] != TK_LPAREN { return ERR_SYNTAX }
          ti = ti + 1usize
          let nai: usize = n_na[0usize]
          if ncnt >= MAX_NEG_ATOMS || nai >= na_pred.len() { return ERR_CAPACITY }
          let nab: usize = nai * MAX_ARITY
          if nab > na_ak.len() || MAX_ARITY > na_ak.len() - nab || nab > na_av.len() || MAX_ARITY > na_av.len() - nab {
            return ERR_CAPACITY
          }
          let mut bar: usize = 0usize
          if ti < nt && tk_kind[ti] != TK_RPAREN {
            while true {
              if bar >= MAX_ARITY { return ERR_ARITY }
              if ti >= nt { return ERR_SYNTAX }
              let ak: u8 = tk_kind[ti]
              let na_idx: usize = nab + bar
              if ak == TK_INT {
                let irc: i32 = intern_i64(tk_i64[ti], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
                if irc != OK { return irc }
                na_ak[na_idx] = ARG_CONST; na_av[na_idx] = val_box[0usize]
              } else if ak == TK_STR {
                let irc: i32 = intern_str_bytes(str_pool, tk_off[ti] as usize, tk_len[ti] as usize,
                  sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
                if irc != OK { return irc }
                na_ak[na_idx] = ARG_CONST; na_av[na_idx] = val_box[0usize]
              } else if ak == TK_UNDERSCORE {
                na_ak[na_idx] = ARG_WILD; na_av[na_idx] = 0u32
              } else if ak == TK_IDENT {
                let vrc: i32 = find_or_add_rule_var(src, tk_off[ti] as usize, tk_len[ti] as usize, v_off, v_len, v_cnt, vid_box)
                if vrc != OK { return vrc }
                let vid: u32 = vid_box[0usize]
                na_ak[na_idx] = ARG_VAR; na_av[na_idx] = vid
                neg_var_mask = neg_var_mask | (1u32 << vid)
              } else {
                return ERR_SYNTAX
              }
              bar = bar + 1usize
              ti = ti + 1usize
              if ti < nt && tk_kind[ti] == TK_COMMA { ti = ti + 1usize; continue }
              break
            }
          }
          if ti >= nt || tk_kind[ti] != TK_RPAREN { return ERR_SYNTAX }
          ti = ti + 1usize
          let brc: i32 = get_or_add_pred(src, bp_off, bp_len, bar as u32,
            pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds, pid_box)
          if brc != OK { return brc }
          na_pred[nai] = pid_box[0usize]
          n_na[0usize] = nai + 1usize
          ncnt = ncnt + 1usize
        } else if k == TK_IDENT && ti + 1usize < nt && tk_kind[ti + 1usize] == TK_LPAREN {
          // Positive atom: pred(...)
          let bp_off: usize = tk_off[ti] as usize
          let bp_len: usize = tk_len[ti] as usize
          ti = ti + 2usize
          let pai: usize = n_pa[0usize]
          if pcnt >= MAX_POS_ATOMS || pai >= pa_pred.len() { return ERR_CAPACITY }
          let pab: usize = pai * MAX_ARITY
          if pab > pa_ak.len() || MAX_ARITY > pa_ak.len() - pab || pab > pa_av.len() || MAX_ARITY > pa_av.len() - pab {
            return ERR_CAPACITY
          }
          let mut bar: usize = 0usize
          if ti < nt && tk_kind[ti] != TK_RPAREN {
            while true {
              if bar >= MAX_ARITY { return ERR_ARITY }
              if ti >= nt { return ERR_SYNTAX }
              let ak: u8 = tk_kind[ti]
              let pa_idx: usize = pab + bar
              if ak == TK_INT {
                let irc: i32 = intern_i64(tk_i64[ti], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
                if irc != OK { return irc }
                pa_ak[pa_idx] = ARG_CONST; pa_av[pa_idx] = val_box[0usize]
              } else if ak == TK_STR {
                let irc: i32 = intern_str_bytes(str_pool, tk_off[ti] as usize, tk_len[ti] as usize,
                  sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
                if irc != OK { return irc }
                pa_ak[pa_idx] = ARG_CONST; pa_av[pa_idx] = val_box[0usize]
              } else if ak == TK_UNDERSCORE {
                pa_ak[pa_idx] = ARG_WILD; pa_av[pa_idx] = 0u32
              } else if ak == TK_IDENT {
                let vrc: i32 = find_or_add_rule_var(src, tk_off[ti] as usize, tk_len[ti] as usize, v_off, v_len, v_cnt, vid_box)
                if vrc != OK { return vrc }
                let vid: u32 = vid_box[0usize]
                pa_ak[pa_idx] = ARG_VAR; pa_av[pa_idx] = vid
                pos_var_mask = pos_var_mask | (1u32 << vid)
              } else {
                return ERR_SYNTAX
              }
              bar = bar + 1usize
              ti = ti + 1usize
              if ti < nt && tk_kind[ti] == TK_COMMA { ti = ti + 1usize; continue }
              break
            }
          }
          if ti >= nt || tk_kind[ti] != TK_RPAREN { return ERR_SYNTAX }
          ti = ti + 1usize
          let brc: i32 = get_or_add_pred(src, bp_off, bp_len, bar as u32,
            pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds, pid_box)
          if brc != OK { return brc }
          pa_pred[pai] = pid_box[0usize]
          n_pa[0usize] = pai + 1usize
          pcnt = pcnt + 1usize
        } else {
          // Comparison: term op term
          let cmi: usize = n_cm[0usize]
          if ccnt >= MAX_CMPS || cmi >= cm_op.len() || cmi >= cm_lk.len() || cmi >= cm_lv.len() ||
             cmi >= cm_rk.len() || cmi >= cm_rv.len() { return ERR_CAPACITY }
          // LHS
          if k == TK_UNDERSCORE { return ERR_UNSAFE_VAR }
          if k == TK_INT {
            let irc: i32 = intern_i64(tk_i64[ti], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            cm_lk[cmi] = ARG_CONST; cm_lv[cmi] = val_box[0usize]
          } else if k == TK_STR {
            let irc: i32 = intern_str_bytes(str_pool, tk_off[ti] as usize, tk_len[ti] as usize,
              sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            cm_lk[cmi] = ARG_CONST; cm_lv[cmi] = val_box[0usize]
          } else if k == TK_IDENT {
            let vrc: i32 = find_or_add_rule_var(src, tk_off[ti] as usize, tk_len[ti] as usize, v_off, v_len, v_cnt, vid_box)
            if vrc != OK { return vrc }
            let vid: u32 = vid_box[0usize]
            cm_lk[cmi] = ARG_VAR; cm_lv[cmi] = vid
            cmp_var_mask = cmp_var_mask | (1u32 << vid)
          } else {
            return ERR_SYNTAX
          }
          ti = ti + 1usize
          if ti >= nt { return ERR_SYNTAX }
          let cop: i32 = tok_to_cmp_op(tk_kind[ti])
          if cop < 0i32 { return ERR_SYNTAX }
          cm_op[cmi] = cop as u8
          ti = ti + 1usize
          if ti >= nt { return ERR_SYNTAX }
          let rk: u8 = tk_kind[ti]
          if rk == TK_UNDERSCORE { return ERR_UNSAFE_VAR }
          if rk == TK_INT {
            let irc: i32 = intern_i64(tk_i64[ti], sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            cm_rk[cmi] = ARG_CONST; cm_rv[cmi] = val_box[0usize]
          } else if rk == TK_STR {
            let irc: i32 = intern_str_bytes(str_pool, tk_off[ti] as usize, tk_len[ti] as usize,
              sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt, val_box)
            if irc != OK { return irc }
            cm_rk[cmi] = ARG_CONST; cm_rv[cmi] = val_box[0usize]
          } else if rk == TK_IDENT {
            let vrc: i32 = find_or_add_rule_var(src, tk_off[ti] as usize, tk_len[ti] as usize, v_off, v_len, v_cnt, vid_box)
            if vrc != OK { return vrc }
            let vid: u32 = vid_box[0usize]
            cm_rk[cmi] = ARG_VAR; cm_rv[cmi] = vid
            cmp_var_mask = cmp_var_mask | (1u32 << vid)
          } else {
            return ERR_SYNTAX
          }
          ti = ti + 1usize
          n_cm[0usize] = cmi + 1usize
          ccnt = ccnt + 1usize
        }

        if ti < nt && tk_kind[ti] == TK_COMMA {
          ti = ti + 1usize
          continue
        }
        break
      }

      if ti >= nt || tk_kind[ti] != TK_DOT { return ERR_SYNTAX }
      ti = ti + 1usize

      // Strict Range-Restriction Safety Check:
      // Every head, negated, and comparison variable must be bound by a positive atom!
      if (head_var_mask & (pos_var_mask ^ 4294967295u32)) != 0u32 { return ERR_UNSAFE_VAR }
      if (neg_var_mask & (pos_var_mask ^ 4294967295u32)) != 0u32 { return ERR_UNSAFE_VAR }
      if (cmp_var_mask & (pos_var_mask ^ 4294967295u32)) != 0u32 { return ERR_UNSAFE_VAR }

      r_head_pred[ri] = head_pid
      r_n_vars[ri] = v_cnt[0usize] as u32
      r_pos_start[ri] = pstart as u32
      r_pos_cnt[ri] = pcnt as u32
      r_neg_start[ri] = nstart as u32
      r_neg_cnt[ri] = ncnt as u32
      r_cmp_start[ri] = cstart as u32
      r_cmp_cnt[ri] = ccnt as u32
      n_rules[0usize] = ri + 1usize
    }
    return OK
  }
}

// ============================================================================
// 6. Tarjan SCC Stratification & Negative-Cycle Rejection
// ============================================================================

// Builds predicate dependency graph (edge head -> dep), runs iterative Tarjan SCC
// producing topological dependency-first SCC order 0..n_scc-1, rejects any negative
// edge inside an SCC (ERR_NEG_CYCLE), and marks recursive SCCs + stratum depth.
fn dl_stratify(
  n_preds: usize, n_rules: usize,
  r_head_pred: &[u32],
  r_pos_start: &[u32], r_pos_cnt: &[u32], pa_pred: &[u32],
  r_neg_start: &[u32], r_neg_cnt: &[u32], na_pred: &[u32],
  pred_scc: &mut [u32],
  scc_recursive: &mut [u8],
  scc_level: &mut [u32],
  n_scc_out: &mut [usize]
) -> i32 {
  if n_preds > MAX_PREDS || n_preds > pred_scc.len() || n_preds > scc_recursive.len() || n_preds > scc_level.len() {
    return ERR_CAPACITY
  }
  if n_rules > r_head_pred.len() || n_rules > r_pos_start.len() || n_rules > r_pos_cnt.len() ||
     n_rules > r_neg_start.len() || n_rules > r_neg_cnt.len() || n_scc_out.len() < 1usize {
    return ERR_CAPACITY
  }
  region sr {
    // Adjacency list: head -> body_pred
    let mut adj_head = alloc<i32>(MAX_PREDS) in sr
    let mut adj_to = alloc<u32>(MAX_SCC_EDGES) in sr
    let mut adj_neg = alloc<u8>(MAX_SCC_EDGES) in sr
    let mut adj_next = alloc<i32>(MAX_SCC_EDGES) in sr
    let mut self_loop = alloc<u8>(MAX_PREDS) in sr
    for p in 0usize..n_preds { adj_head[p] = -1i32; self_loop[p] = 0u8 }

    let mut n_edges: usize = 0usize
    for ri in 0usize..n_rules {
      let hp: usize = r_head_pred[ri] as usize
      if hp >= n_preds || hp >= adj_head.len() || hp >= self_loop.len() { return ERR_CAPACITY }
      let ps: usize = r_pos_start[ri] as usize
      let pc: usize = r_pos_cnt[ri] as usize
      if ps > pa_pred.len() || pc > pa_pred.len() - ps { return ERR_CAPACITY }
      for j in 0usize..pc {
        let bp: u32 = pa_pred[ps + j]
        if (bp as usize) >= n_preds { return ERR_CAPACITY }
        if (bp as usize) == hp { self_loop[hp] = 1u8 }
        if n_edges >= MAX_SCC_EDGES { return ERR_CAPACITY }
        adj_to[n_edges] = bp
        adj_neg[n_edges] = 0u8
        adj_next[n_edges] = adj_head[hp]
        adj_head[hp] = n_edges as i32
        n_edges = n_edges + 1usize
      }
      let ns: usize = r_neg_start[ri] as usize
      let nc: usize = r_neg_cnt[ri] as usize
      if ns > na_pred.len() || nc > na_pred.len() - ns { return ERR_CAPACITY }
      for j in 0usize..nc {
        let bp: u32 = na_pred[ns + j]
        if (bp as usize) >= n_preds { return ERR_CAPACITY }
        if (bp as usize) == hp { return ERR_NEG_CYCLE }
        if n_edges >= MAX_SCC_EDGES { return ERR_CAPACITY }
        adj_to[n_edges] = bp
        adj_neg[n_edges] = 1u8
        adj_next[n_edges] = adj_head[hp]
        adj_head[hp] = n_edges as i32
        n_edges = n_edges + 1usize
      }
    }

    // Iterative Tarjan SCC
    let mut disc = alloc<i32>(MAX_PREDS) in sr
    let mut low = alloc<i32>(MAX_PREDS) in sr
    let mut on_stk = alloc<u8>(MAX_PREDS) in sr
    let mut tar_stk = alloc<u32>(MAX_PREDS) in sr
    let mut dfs_v = alloc<u32>(MAX_PREDS) in sr
    let mut dfs_e = alloc<i32>(MAX_PREDS) in sr
    let mut scc_size = alloc<u32>(MAX_PREDS) in sr

    for p in 0usize..n_preds {
      disc[p] = -1i32
      low[p] = 0i32
      on_stk[p] = 0u8
      pred_scc[p] = 0u32
      scc_size[p] = 0u32
      scc_recursive[p] = 0u8
      scc_level[p] = 0u32
    }

    let mut timer: i32 = 0i32
    let mut tsp: usize = 0usize
    let mut scc_cnt: usize = 0usize

    for start in 0usize..n_preds {
      if start >= disc.len() || start >= low.len() || start >= on_stk.len() || start >= adj_head.len() {
        return ERR_CAPACITY
      }
      if disc[start] >= 0i32 { continue }
      if tsp >= tar_stk.len() { return ERR_CAPACITY }
      let mut dsp: usize = 0usize
      disc[start] = timer; low[start] = timer; timer = timer + 1i32
      tar_stk[tsp] = start as u32; tsp = tsp + 1usize; on_stk[start] = 1u8
      dfs_v[0usize] = start as u32
      dfs_e[0usize] = adj_head[start]
      dsp = 1usize

      while dsp > 0usize {
        let top: usize = dsp - 1usize
        if top >= dfs_v.len() || top >= dfs_e.len() { return ERR_CAPACITY }
        let u: usize = dfs_v[top] as usize
        if u >= disc.len() || u >= low.len() { return ERR_CAPACITY }
        let e: i32 = dfs_e[top]
        if e >= 0i32 {
          let ei: usize = e as usize
          if ei >= adj_next.len() || ei >= adj_to.len() { return ERR_CAPACITY }
          dfs_e[top] = adj_next[ei]
          let w: usize = adj_to[ei] as usize
          if w >= disc.len() || w >= low.len() || w >= on_stk.len() || w >= adj_head.len() {
            return ERR_CAPACITY
          }
          let dw: i32 = disc[w]
          if dw < 0i32 {
            if tsp >= tar_stk.len() || dsp >= dfs_v.len() || dsp >= dfs_e.len() { return ERR_CAPACITY }
            disc[w] = timer; low[w] = timer; timer = timer + 1i32
            tar_stk[tsp] = w as u32; tsp = tsp + 1usize; on_stk[w] = 1u8
            dfs_v[dsp] = w as u32
            dfs_e[dsp] = adj_head[w]
            dsp = dsp + 1usize
          } else if on_stk[w] != 0u8 {
            if dw < low[u] { low[u] = dw }
          }
        } else {
          dsp = dsp - 1usize
          if low[u] == disc[u] {
            if scc_cnt >= scc_size.len() || scc_cnt >= scc_recursive.len() { return ERR_CAPACITY }
            let sid: u32 = scc_cnt as u32
            let mut cnt: u32 = 0u32
            let mut has_self: u8 = 0u8
            while tsp > 0usize {
              tsp = tsp - 1usize
              if tsp >= tar_stk.len() { return ERR_CAPACITY }
              let v: usize = tar_stk[tsp] as usize
              if v >= on_stk.len() || v >= pred_scc.len() || v >= self_loop.len() { return ERR_CAPACITY }
              on_stk[v] = 0u8
              pred_scc[v] = sid
              cnt = cnt + 1u32
              if self_loop[v] != 0u8 { has_self = 1u8 }
              if v == u { break }
            }
            scc_size[scc_cnt] = cnt
            scc_recursive[scc_cnt] = if cnt > 1u32 || has_self != 0u8 { 1u8 } else { 0u8 }
            scc_cnt = scc_cnt + 1usize
          }
          if dsp > 0usize {
            let pidx: usize = dsp - 1usize
            if pidx >= dfs_v.len() { return ERR_CAPACITY }
            let parent_v: usize = dfs_v[pidx] as usize
            if parent_v >= low.len() { return ERR_CAPACITY }
            let lu: i32 = low[u]
            if lu < low[parent_v] { low[parent_v] = lu }
          }
        }
      }
    }

    // Verify no negative edge connects two predicates in the same SCC,
    // and compute stratum depth levels (bottom-up: Tarjan popped deps first!).
    for p in 0usize..n_preds {
      let sp: usize = pred_scc[p] as usize
      if p >= adj_head.len() { return ERR_CAPACITY }
      let mut e: i32 = adj_head[p]
      while e >= 0i32 {
        let ei: usize = e as usize
        if ei >= adj_to.len() || ei >= adj_neg.len() || ei >= adj_next.len() { return ERR_CAPACITY }
        let w: usize = adj_to[ei] as usize
        if w >= pred_scc.len() { return ERR_CAPACITY }
        let sw: usize = pred_scc[w] as usize
        let is_neg: u8 = adj_neg[ei]
        if is_neg != 0u8 && sp == sw { return ERR_NEG_CYCLE }
        e = adj_next[ei]
      }
    }

    // Compute exact stratum level in topological SCC order (0..scc_cnt-1)
    for s in 0usize..scc_cnt {
      if s >= scc_level.len() { return ERR_CAPACITY }
      let mut lvl: u32 = 0u32
      for p in 0usize..n_preds {
        if (pred_scc[p] as usize) != s { continue }
        if p >= adj_head.len() { return ERR_CAPACITY }
        let mut e: i32 = adj_head[p]
        while e >= 0i32 {
          let ei: usize = e as usize
          if ei >= adj_to.len() || ei >= adj_neg.len() || ei >= adj_next.len() { return ERR_CAPACITY }
          let w: usize = adj_to[ei] as usize
          if w >= pred_scc.len() { return ERR_CAPACITY }
          let sw: usize = pred_scc[w] as usize
          if sw != s {
            if sw >= scc_level.len() { return ERR_CAPACITY }
            let cand: u32 = scc_level[sw] + (if adj_neg[ei] != 0u8 { 1u32 } else { 0u32 })
            if cand > lvl { lvl = cand }
          }
          e = adj_next[ei]
        }
      }
      scc_level[s] = lvl
    }

    n_scc_out[0usize] = scc_cnt
    return OK
  }
}

// ============================================================================
// 7. Semi-Naive Plan Compiler & Automatic Hash-Index Registration
// ============================================================================

fn register_index(
  pred: u32, n_cols: u8, c0: u8, c1: u8,
  idx_pred: &mut [u32], idx_ncols: &mut [u8], idx_c0: &mut [u8], idx_c1: &mut [u8],
  n_idx: &mut [usize],
  out_id: &mut [u32]
) -> i32 {
  if n_idx.len() < 1usize || out_id.len() < 1usize { return ERR_CAPACITY }
  let ni: usize = n_idx[0usize]
  if ni > idx_pred.len() || ni > idx_ncols.len() || ni > idx_c0.len() || ni > idx_c1.len() {
    return ERR_CAPACITY
  }
  for i in 0usize..ni {
    if idx_pred[i] == pred && idx_ncols[i] == n_cols && idx_c0[i] == c0 && (n_cols == 1u8 || idx_c1[i] == c1) {
      out_id[0usize] = i as u32
      return OK
    }
  }
  if ni >= MAX_INDEXES || ni >= idx_pred.len() || ni >= idx_ncols.len() || ni >= idx_c0.len() || ni >= idx_c1.len() {
    return ERR_CAPACITY
  }
  idx_pred[ni] = pred
  idx_ncols[ni] = n_cols
  idx_c0[ni] = c0
  idx_c1[ni] = c1
  n_idx[0usize] = ni + 1usize
  out_id[0usize] = ni as u32
  return OK
}

// Compile one join plan for rule `ri`:
//   delta_atom < 0  => base plan (all atoms read SRC_TOTAL)
//   delta_atom >= 0 => delta plan (pos atom `delta_atom` reads SRC_DELTA,
//                      earlier recursive pos atoms read SRC_OLD, rest SRC_TOTAL)
fn compile_single_plan(
  ri: usize, delta_atom: i32, scc_id: u32,
  pred_arity: &[u32], pred_scc: &[u32],
  r_pos_start: &[u32], r_pos_cnt: &[u32], pa_pred: &[u32], pa_ak: &[u8], pa_av: &[u32],
  r_neg_start: &[u32], r_neg_cnt: &[u32], na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  r_cmp_start: &[u32], r_cmp_cnt: &[u32], cm_lk: &[u8], cm_lv: &[u32], cm_rk: &[u8], cm_rv: &[u32],
  // Index registry
  idx_pred: &mut [u32], idx_ncols: &mut [u8], idx_c0: &mut [u8], idx_c1: &mut [u8], n_idx: &mut [usize],
  // Output compiled plan slot `pi`
  pi: usize,
  pl_rule: &mut [u32], pl_is_delta: &mut [u8], pl_nsteps: &mut [u32],
  pl_step_pa: &mut [u32], pl_step_mode: &mut [u8], pl_step_src: &mut [u8],
  pl_step_idx: &mut [u32], pl_step_kc0: &mut [u8], pl_step_kc1: &mut [u8],
  pl_step_bmask: &mut [u32],
  pl_cmp_step: &mut [u8],
  pl_neg_step: &mut [u8], pl_neg_mode: &mut [u8], pl_neg_idx: &mut [u32],
  pl_neg_kc0: &mut [u8], pl_neg_kc1: &mut [u8]
) -> i32 {
  if ri >= r_pos_start.len() || ri >= r_pos_cnt.len() ||
     ri >= r_neg_start.len() || ri >= r_neg_cnt.len() ||
     ri >= r_cmp_start.len() || ri >= r_cmp_cnt.len() {
    return ERR_CAPACITY
  }
  if pi >= pl_rule.len() || pi >= pl_is_delta.len() || pi >= pl_nsteps.len() {
    return ERR_CAPACITY
  }
  region cr {
    let pstart: usize = r_pos_start[ri] as usize
    let pcnt: usize = r_pos_cnt[ri] as usize
    let nstart: usize = r_neg_start[ri] as usize
    let ncnt: usize = r_neg_cnt[ri] as usize
    let cstart: usize = r_cmp_start[ri] as usize
    let ccnt: usize = r_cmp_cnt[ri] as usize
    if pcnt > MAX_POS_ATOMS || ncnt > MAX_NEG_ATOMS || ccnt > MAX_CMPS { return ERR_CAPACITY }
    if pstart > pa_pred.len() || pcnt > pa_pred.len() - pstart { return ERR_CAPACITY }
    if nstart > na_pred.len() || ncnt > na_pred.len() - nstart { return ERR_CAPACITY }
    if cstart > cm_lk.len() || ccnt > cm_lk.len() - cstart { return ERR_CAPACITY }
    if cstart > cm_lv.len() || ccnt > cm_lv.len() - cstart { return ERR_CAPACITY }
    if cstart > cm_rk.len() || ccnt > cm_rk.len() - cstart { return ERR_CAPACITY }
    if cstart > cm_rv.len() || ccnt > cm_rv.len() - cstart { return ERR_CAPACITY }

    let mut used = alloc<u8>(MAX_POS_ATOMS) in cr
    let mut order = alloc<usize>(MAX_POS_ATOMS) in cr
    let mut id_box = alloc<u32>(1usize) in cr
    for j in 0usize..pcnt { used[j] = 0u8; order[j] = 0usize }

    pl_rule[pi] = ri as u32
    pl_is_delta[pi] = if delta_atom >= 0i32 { 1u8 } else { 0u8 }
    pl_nsteps[pi] = pcnt as u32

    let mut bound_mask: u32 = 0u32
    let pi_pos_base: usize = pi * MAX_POS_ATOMS
    for step in 0usize..pcnt {
      let mut pick: usize = 0usize
      if step == 0usize && delta_atom >= 0i32 {
        pick = delta_atom as usize
      } else {
        // Greedy: pick unused atom with highest known-column score (constants + bound vars)
        let mut best_score: i32 = -1i32
        for j in 0usize..pcnt {
          if used[j] != 0u8 { continue }
          let pai: usize = pstart + j
          let pid_j: usize = pa_pred[pai] as usize
          if pid_j >= pred_arity.len() { return ERR_CAPACITY }
          let ar: usize = pred_arity[pid_j] as usize
          let pab: usize = pai * MAX_ARITY
          if pab > pa_ak.len() || ar > pa_ak.len() - pab || pab > pa_av.len() || ar > pa_av.len() - pab {
            return ERR_CAPACITY
          }
          let mut known: i32 = 0i32
          let mut consts: i32 = 0i32
          for a in 0usize..ar {
            let idx_a: usize = pab + a
            let ak: u8 = pa_ak[idx_a]
            if ak == ARG_CONST { known = known + 1i32; consts = consts + 1i32 }
            else if ak == ARG_VAR && ((bound_mask & (1u32 << pa_av[idx_a])) != 0u32) {
              known = known + 1i32
            }
          }
          // Prefer full lookup, then indexed join, then const-filtered, then first
          let mut sc: i32 = known * 16i32 + consts * 2i32
          if ar > 0usize && known == (ar as i32) { sc = sc + 100i32 }
          if sc > best_score { best_score = sc; pick = j }
        }
      }
      if pick >= used.len() || step >= order.len() { return ERR_CAPACITY }
      used[pick] = 1u8
      order[step] = pick

      let pai: usize = pstart + pick
      if pai >= pa_pred.len() { return ERR_CAPACITY }
      let pid: u32 = pa_pred[pai]
      let pid_u: usize = pid as usize
      if pid_u >= pred_arity.len() || pid_u >= pred_scc.len() { return ERR_CAPACITY }
      let ar: usize = pred_arity[pid_u] as usize
      let base_s: usize = pi_pos_base + step
      if base_s >= pl_step_pa.len() || base_s >= pl_step_src.len() || base_s >= pl_step_bmask.len() ||
         base_s >= pl_step_kc0.len() || base_s >= pl_step_kc1.len() || base_s >= pl_step_idx.len() ||
         base_s >= pl_step_mode.len() {
        return ERR_CAPACITY
      }

      // Determine source window
      let mut src_win: u8 = SRC_TOTAL
      if delta_atom >= 0i32 {
        let da: usize = delta_atom as usize
        if pick == da {
          src_win = SRC_DELTA
        } else if pred_scc[pid_u] == scc_id && pick < da {
          src_win = SRC_OLD
        }
      }

      // Find known columns at this step
      let pab: usize = pai * MAX_ARITY
      if pab > pa_ak.len() || ar > pa_ak.len() - pab || pab > pa_av.len() || ar > pa_av.len() - pab {
        return ERR_CAPACITY
      }
      let mut n_known: usize = 0usize
      let mut kc0: u8 = 0u8
      let mut kc1: u8 = 0u8
      for a in 0usize..ar {
        let idx_a: usize = pab + a
        let ak: u8 = pa_ak[idx_a]
        let is_k: bool = (ak == ARG_CONST) || (ak == ARG_VAR && ((bound_mask & (1u32 << pa_av[idx_a])) != 0u32))
        if is_k {
          if n_known == 0usize { kc0 = a as u8 }
          else if n_known == 1usize { kc1 = a as u8 }
          n_known = n_known + 1usize
        }
      }

      pl_step_pa[base_s] = pai as u32
      pl_step_src[base_s] = src_win
      pl_step_bmask[base_s] = bound_mask
      pl_step_kc0[base_s] = kc0
      pl_step_kc1[base_s] = kc1
      pl_step_idx[base_s] = 0u32

      if src_win == SRC_DELTA {
        pl_step_mode[base_s] = MODE_SCAN_DELTA
      } else if ar > 0usize && n_known == ar {
        pl_step_mode[base_s] = MODE_LOOKUP_FULL
      } else if n_known >= 2usize {
        let rrc: i32 = register_index(pid, 2u8, kc0, kc1, idx_pred, idx_ncols, idx_c0, idx_c1, n_idx, id_box)
        if rrc != OK { return rrc }
        pl_step_mode[base_s] = MODE_LOOKUP_IDX2
        pl_step_idx[base_s] = id_box[0usize]
      } else if n_known == 1usize {
        let rrc: i32 = register_index(pid, 1u8, kc0, 0u8, idx_pred, idx_ncols, idx_c0, idx_c1, n_idx, id_box)
        if rrc != OK { return rrc }
        pl_step_mode[base_s] = MODE_LOOKUP_IDX1
        pl_step_idx[base_s] = id_box[0usize]
      } else {
        pl_step_mode[base_s] = MODE_SCAN_ALL
      }

      // Add newly bound variables from this atom
      for a in 0usize..ar {
        let idx_a: usize = pab + a
        if pa_ak[idx_a] == ARG_VAR {
          bound_mask = bound_mask | (1u32 << pa_av[idx_a])
        }
      }
    }

    // Attach each comparison to the earliest step where all its variables are bound
    let pi_cmp_base: usize = pi * MAX_CMPS
    for j in 0usize..ccnt {
      let cmi: usize = cstart + j
      let mut need: u32 = 0u32
      if cm_lk[cmi] == ARG_VAR { need = need | (1u32 << cm_lv[cmi]) }
      if cm_rk[cmi] == ARG_VAR { need = need | (1u32 << cm_rv[cmi]) }
      let mut attach: u8 = if pcnt > 0usize { (pcnt - 1usize) as u8 } else { 0u8 }
      let mut bcur: u32 = 0u32
      for step in 0usize..pcnt {
        let sb: usize = pi_pos_base + step
        if sb >= pl_step_pa.len() { return ERR_CAPACITY }
        let pai: usize = pl_step_pa[sb] as usize
        if pai >= pa_pred.len() { return ERR_CAPACITY }
        let pid_s: usize = pa_pred[pai] as usize
        if pid_s >= pred_arity.len() { return ERR_CAPACITY }
        let ar: usize = pred_arity[pid_s] as usize
        let pab: usize = pai * MAX_ARITY
        if pab > pa_ak.len() || ar > pa_ak.len() - pab || pab > pa_av.len() || ar > pa_av.len() - pab {
          return ERR_CAPACITY
        }
        for a in 0usize..ar {
          let idx_a: usize = pab + a
          if pa_ak[idx_a] == ARG_VAR { bcur = bcur | (1u32 << pa_av[idx_a]) }
        }
        if (need & (bcur ^ 4294967295u32)) == 0u32 { attach = step as u8; break }
      }
      let cb: usize = pi_cmp_base + j
      if cb >= pl_cmp_step.len() { return ERR_CAPACITY }
      pl_cmp_step[cb] = attach
    }

    // Attach each negated atom to earliest step where all its vars are bound, and pick index
    let pi_neg_base: usize = pi * MAX_NEG_ATOMS
    for j in 0usize..ncnt {
      let nai: usize = nstart + j
      let npid: u32 = na_pred[nai]
      let npid_u: usize = npid as usize
      if npid_u >= pred_arity.len() { return ERR_CAPACITY }
      let nar: usize = pred_arity[npid_u] as usize
      let nab: usize = nai * MAX_ARITY
      if nab > na_ak.len() || nar > na_ak.len() - nab || nab > na_av.len() || nar > na_av.len() - nab {
        return ERR_CAPACITY
      }
      let mut need: u32 = 0u32
      let mut n_known: usize = 0usize
      let mut kc0: u8 = 0u8
      let mut kc1: u8 = 0u8
      for a in 0usize..nar {
        let idx_a: usize = nab + a
        let ak: u8 = na_ak[idx_a]
        if ak == ARG_VAR { need = need | (1u32 << na_av[idx_a]) }
        if ak != ARG_WILD {
          if n_known == 0usize { kc0 = a as u8 }
          else if n_known == 1usize { kc1 = a as u8 }
          n_known = n_known + 1usize
        }
      }
      let mut attach: u8 = if pcnt > 0usize { (pcnt - 1usize) as u8 } else { 0u8 }
      let mut bcur: u32 = 0u32
      for step in 0usize..pcnt {
        let sb: usize = pi_pos_base + step
        if sb >= pl_step_pa.len() { return ERR_CAPACITY }
        let pai: usize = pl_step_pa[sb] as usize
        if pai >= pa_pred.len() { return ERR_CAPACITY }
        let pid_s: usize = pa_pred[pai] as usize
        if pid_s >= pred_arity.len() { return ERR_CAPACITY }
        let ar: usize = pred_arity[pid_s] as usize
        let pab: usize = pai * MAX_ARITY
        if pab > pa_ak.len() || ar > pa_ak.len() - pab || pab > pa_av.len() || ar > pa_av.len() - pab {
          return ERR_CAPACITY
        }
        for a in 0usize..ar {
          let idx_a: usize = pab + a
          if pa_ak[idx_a] == ARG_VAR { bcur = bcur | (1u32 << pa_av[idx_a]) }
        }
        if (need & (bcur ^ 4294967295u32)) == 0u32 { attach = step as u8; break }
      }
      let nb: usize = pi_neg_base + j
      if nb >= pl_neg_step.len() || nb >= pl_neg_kc0.len() || nb >= pl_neg_kc1.len() ||
         nb >= pl_neg_idx.len() || nb >= pl_neg_mode.len() {
        return ERR_CAPACITY
      }
      pl_neg_step[nb] = attach
      pl_neg_kc0[nb] = kc0
      pl_neg_kc1[nb] = kc1
      pl_neg_idx[nb] = 0u32
      if nar == 0usize || n_known == 0usize {
        pl_neg_mode[nb] = NMODE_ANY
      } else if n_known == nar {
        pl_neg_mode[nb] = NMODE_FULL
      } else if n_known >= 2usize {
        let rrc: i32 = register_index(npid, 2u8, kc0, kc1, idx_pred, idx_ncols, idx_c0, idx_c1, n_idx, id_box)
        if rrc != OK { return rrc }
        pl_neg_mode[nb] = NMODE_IDX2
        pl_neg_idx[nb] = id_box[0usize]
      } else {
        let rrc: i32 = register_index(npid, 1u8, kc0, 0u8, idx_pred, idx_ncols, idx_c0, idx_c1, n_idx, id_box)
        if rrc != OK { return rrc }
        pl_neg_mode[nb] = NMODE_IDX1
        pl_neg_idx[nb] = id_box[0usize]
      }
    }
    return OK
  }
}

// ============================================================================
// 8. Hash-Indexed Relation Store, Semi-Naive & Naive Engine, Canonical Digest
// ============================================================================

fn rel_contains_full(
  pid: usize, arity: usize, key: &[u32],
  rel_ht_off: &[usize], rel_ht_mask: &[usize], rel_ht: &[u32],
  rel_tup_off: &[usize], rel_tup_cols: &[u32],
  limit: usize,
  out_idx: &mut [usize]
) -> bool {
  if arity == 0usize {
    if limit > 0usize { out_idx[0usize] = 0usize; return true }
    return false
  }
  if arity == 2usize {
    let k0: u32 = key[0usize]
    let k1: u32 = key[1usize]
    let h: u64 = hash_u32_2(k0, k1)
    let h_off: usize = rel_ht_off[pid]
    let mask: usize = rel_ht_mask[pid]
    let t_off: usize = rel_tup_off[pid]
    let mut slot: usize = (h as usize) & mask
    let mut probes: usize = 0usize
    while probes <= mask {
      let cur: u32 = rel_ht[h_off + slot]
      if cur == 0u32 { return false }
      let ti: usize = (cur - 1u32) as usize
      let base: usize = t_off + ti * 2usize
      if rel_tup_cols[base] == k0 && rel_tup_cols[base + 1usize] == k1 {
        if ti < limit { out_idx[0usize] = ti; return true }
        return false
      }
      slot = (slot + 1usize) & mask
      probes = probes + 1usize
    }
    return false
  }
  let h: u64 = hash_tuple(key, 0usize, arity)
  let h_off: usize = rel_ht_off[pid]
  let mask: usize = rel_ht_mask[pid]
  let t_off: usize = rel_tup_off[pid]
  let mut slot: usize = (h as usize) & mask
  let mut probes: usize = 0usize
  while probes <= mask {
    let cur: u32 = rel_ht[h_off + slot]
    if cur == 0u32 { return false }
    let ti: usize = (cur - 1u32) as usize
    let base: usize = t_off + ti * arity
    let mut eq: bool = true
    for a in 0usize..arity {
      if rel_tup_cols[base + a] != key[a] { eq = false; break }
    }
    if eq {
      if ti < limit {
        out_idx[0usize] = ti
        return true
      }
      return false
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  return false
}

fn rel_insert_unique(
  pid: usize, arity: usize, key: &[u32],
  rel_ht_off: &[usize], rel_ht_mask: &[usize], rel_ht: &mut [u32],
  rel_tup_off: &[usize], rel_tup_cap: &[usize], rel_tup_cols: &mut [u32],
  rel_write_cnt: &mut [usize],
  out_added: &mut [bool]
) -> i32 {
  if pid >= rel_write_cnt.len() || pid >= rel_ht_off.len() || pid >= rel_ht_mask.len() ||
     pid >= rel_tup_off.len() || pid >= rel_tup_cap.len() || out_added.len() < 1usize {
    return ERR_CAPACITY
  }
  if arity == 0usize {
    if rel_write_cnt[pid] > 0usize {
      out_added[0usize] = false
      return OK
    }
    rel_write_cnt[pid] = 1usize
    out_added[0usize] = true
    return OK
  }
  if arity > key.len() { return ERR_CAPACITY }
  if arity == 2usize {
    if key.len() < 2usize { return ERR_CAPACITY }
    let k0: u32 = key[0usize]
    let k1: u32 = key[1usize]
    let h: u64 = hash_u32_2(k0, k1)
    let h_off: usize = rel_ht_off[pid]
    let mask: usize = rel_ht_mask[pid]
    let t_off: usize = rel_tup_off[pid]
    let ht_len: usize = rel_ht.len()
    let cols_len: usize = rel_tup_cols.len()
    let mut slot: usize = (h as usize) & mask
    let mut probes: usize = 0usize
    while probes <= mask {
      let hs: usize = h_off + slot
      if hs >= ht_len { return ERR_CAPACITY }
      let cur: u32 = rel_ht[hs]
      if cur == 0u32 {
        let wi: usize = rel_write_cnt[pid]
        if wi >= rel_tup_cap[pid] { return ERR_CAPACITY }
        if (wi * 10usize) >= ((mask + 1usize) * 7usize) { return ERR_CAPACITY }
        let base: usize = t_off + wi * 2usize
        let base1: usize = base + 1usize
        if base >= cols_len || base1 >= cols_len { return ERR_CAPACITY }
        rel_tup_cols[base] = k0
        rel_tup_cols[base1] = k1
        rel_ht[hs] = (wi + 1usize) as u32
        rel_write_cnt[pid] = wi + 1usize
        out_added[0usize] = true
        return OK
      }
      let ti: usize = (cur - 1u32) as usize
      let base: usize = t_off + ti * 2usize
      let base1: usize = base + 1usize
      if base >= cols_len || base1 >= cols_len { return ERR_CAPACITY }
      if rel_tup_cols[base] == k0 && rel_tup_cols[base1] == k1 {
        out_added[0usize] = false
        return OK
      }
      slot = (slot + 1usize) & mask
      probes = probes + 1usize
    }
    return ERR_CAPACITY
  }
  let h: u64 = hash_tuple(key, 0usize, arity)
  let h_off: usize = rel_ht_off[pid]
  let mask: usize = rel_ht_mask[pid]
  let t_off: usize = rel_tup_off[pid]
  let ht_len: usize = rel_ht.len()
  let mut slot: usize = (h as usize) & mask
  let mut probes: usize = 0usize
  while probes <= mask {
    let hs: usize = h_off + slot
    if hs >= ht_len { return ERR_CAPACITY }
    let cur: u32 = rel_ht[hs]
    if cur == 0u32 {
      let wi: usize = rel_write_cnt[pid]
      if wi >= rel_tup_cap[pid] { return ERR_CAPACITY }
      // Ensure hash table stays <= 70% load factor (fail-closed if full)
      if (wi * 10usize) >= ((mask + 1usize) * 7usize) { return ERR_CAPACITY }
      let base: usize = t_off + wi * arity
      if base > rel_tup_cols.len() || arity > rel_tup_cols.len() - base { return ERR_CAPACITY }
      for a in 0usize..arity { rel_tup_cols[base + a] = key[a] }
      rel_ht[hs] = (wi + 1usize) as u32
      rel_write_cnt[pid] = wi + 1usize
      out_added[0usize] = true
      return OK
    }
    let ti: usize = (cur - 1u32) as usize
    let base: usize = t_off + ti * arity
    if base > rel_tup_cols.len() || arity > rel_tup_cols.len() - base { return ERR_CAPACITY }
    let mut eq: bool = true
    for a in 0usize..arity {
      if rel_tup_cols[base + a] != key[a] { eq = false; break }
    }
    if eq {
      out_added[0usize] = false
      return OK
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  return ERR_CAPACITY
}

// Incrementally index tuples [from_ti .. to_ti) into all registered hash indexes for pred `pid`
fn rel_update_indexes(
  pid: usize, arity: usize, from_ti: usize, to_ti: usize,
  n_idx: usize, idx_pred: &[u32], idx_ncols: &[u8], idx_c0: &[u8], idx_c1: &[u8],
  idx_head_off: &[usize], idx_head_mask: &[usize], idx_head: &mut [u32],
  idx_next_off: &[usize], idx_next: &mut [u32],
  rel_tup_off: &[usize], rel_tup_cols: &[u32]
) -> () {
  if from_ti >= to_ti || arity == 0usize { return }
  let t_off: usize = rel_tup_off[pid]
  for ii in 0usize..n_idx {
    if (idx_pred[ii] as usize) != pid { continue }
    let nc: u8 = idx_ncols[ii]
    let c0: usize = idx_c0[ii] as usize
    let c1: usize = idx_c1[ii] as usize
    let hoff: usize = idx_head_off[ii]
    let mask: usize = idx_head_mask[ii]
    let noff: usize = idx_next_off[ii]
    let mut ti: usize = from_ti
    while ti < to_ti {
      let base: usize = t_off + ti * arity
      let h: u64 = if nc == 1u8 {
        hash_u32_1(rel_tup_cols[base + c0])
      } else {
        hash_u32_2(rel_tup_cols[base + c0], rel_tup_cols[base + c1])
      }
      let b: usize = (h as usize) & mask
      idx_next[noff + ti] = idx_head[hoff + b]
      idx_head[hoff + b] = (ti + 1usize) as u32
      ti = ti + 1usize
    }
  }
}

// Check negated atom `nai` against current environment `env`
fn check_neg_atom(
  pi: usize, nj: usize, nai: usize,
  pred_arity: &[u32],
  na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  pl_neg_mode: &[u8], pl_neg_idx: &[u32], pl_neg_kc0: &[u8], pl_neg_kc1: &[u8],
  env: &[u32],
  rel_snap_cnt: &[usize],
  rel_ht_off: &[usize], rel_ht_mask: &[usize], rel_ht: &[u32],
  rel_tup_off: &[usize], rel_tup_cols: &[u32],
  idx_head_off: &[usize], idx_head_mask: &[usize], idx_head: &[u32],
  idx_next_off: &[usize], idx_next: &[u32],
  nkey: &mut [u32], idx_box: &mut [usize]
) -> bool {
  // Returns TRUE if negated atom is SATISFIED (i.e. NO matching tuple exists in relation!)
  let npid: usize = na_pred[nai] as usize
  let nar: usize = pred_arity[npid] as usize
  let lim: usize = rel_snap_cnt[npid]
  if lim == 0usize { return true }
  let nb: usize = pi * MAX_NEG_ATOMS + nj
  let mode: u8 = pl_neg_mode[nb]
  if mode == NMODE_ANY { return false }
  if mode == NMODE_FULL {
    for a in 0usize..nar {
      let ak: u8 = na_ak[nai * MAX_ARITY + a]
      nkey[a] = if ak == ARG_CONST { na_av[nai * MAX_ARITY + a] } else { env[na_av[nai * MAX_ARITY + a] as usize] }
    }
    return !rel_contains_full(npid, nar, nkey, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cols, lim, idx_box)
  }
  // NMODE_IDX1 or NMODE_IDX2: probe index and check if any tuple matches all non-wild columns
  let ii: usize = pl_neg_idx[nb] as usize
  let kc0: usize = pl_neg_kc0[nb] as usize
  let kc1: usize = pl_neg_kc1[nb] as usize
  let kv0: u32 = if na_ak[nai * MAX_ARITY + kc0] == ARG_CONST { na_av[nai * MAX_ARITY + kc0] } else { env[na_av[nai * MAX_ARITY + kc0] as usize] }
  let h: u64 = if mode == NMODE_IDX1 {
    hash_u32_1(kv0)
  } else {
    let kv1: u32 = if na_ak[nai * MAX_ARITY + kc1] == ARG_CONST { na_av[nai * MAX_ARITY + kc1] } else { env[na_av[nai * MAX_ARITY + kc1] as usize] }
    hash_u32_2(kv0, kv1)
  }
  let hoff: usize = idx_head_off[ii]
  let mask: usize = idx_head_mask[ii]
  let noff: usize = idx_next_off[ii]
  let t_off: usize = rel_tup_off[npid]
  let mut cur: u32 = idx_head[hoff + ((h as usize) & mask)]
  while cur != 0u32 {
    let ti: usize = (cur - 1u32) as usize
    if ti < lim {
      let base: usize = t_off + ti * nar
      let mut m: bool = true
      for a in 0usize..nar {
        let ak: u8 = na_ak[nai * MAX_ARITY + a]
        if ak == ARG_WILD { continue }
        let want: u32 = if ak == ARG_CONST { na_av[nai * MAX_ARITY + a] } else { env[na_av[nai * MAX_ARITY + a] as usize] }
        if rel_tup_cols[base + a] != want { m = false; break }
      }
      if m { return false }
    }
    cur = idx_next[noff + ti]
  }
  return true
}

// Execute a single compiled plan `pi` using an iterative non-recursive join stack
fn exec_plan(
  pi: usize,
  pred_arity: &[u32],
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32],
  r_head_pred: &[u32], r_head_ak: &[u8], r_head_av: &[u32],
  r_neg_start: &[u32], r_neg_cnt: &[u32], na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  r_cmp_start: &[u32], r_cmp_cnt: &[u32], cm_op: &[u8], cm_lk: &[u8], cm_lv: &[u32], cm_rk: &[u8], cm_rv: &[u32],
  pa_pred: &[u32], pa_ak: &[u8], pa_av: &[u32],
  pl_rule: &[u32], pl_nsteps: &[u32],
  pl_step_pa: &[u32], pl_step_mode: &[u8], pl_step_src: &[u8],
  pl_step_idx: &[u32], pl_step_kc0: &[u8], pl_step_kc1: &[u8], pl_step_bmask: &[u32],
  pl_cmp_step: &[u8], pl_neg_step: &[u8], pl_neg_mode: &[u8], pl_neg_idx: &[u32], pl_neg_kc0: &[u8], pl_neg_kc1: &[u8],
  // Relation stores
  rel_delta_lo: &[usize], rel_snap_cnt: &[usize], rel_write_cnt: &mut [usize],
  rel_ht_off: &[usize], rel_ht_mask: &[usize], rel_ht: &mut [u32],
  rel_tup_off: &[usize], rel_tup_cap: &[usize], rel_tup_cols: &mut [u32],
  // Hash indexes
  idx_head_off: &[usize], idx_head_mask: &[usize], idx_head: &[u32],
  idx_next_off: &[usize], idx_next: &[u32],
  // Scratch buffers & stats
  env: &mut [u32], st_cur: &mut [u32], st_end: &mut [u32],
  hkey: &mut [u32], pkey: &mut [u32], nkey: &mut [u32],
  ok_box: &mut [bool], added_box: &mut [bool], idx_box: &mut [usize],
  tuple_evals: &mut [u64]
) -> i32 {
  if pi >= pl_rule.len() || pi >= pl_nsteps.len() { return ERR_CAPACITY }
  let ri: usize = pl_rule[pi] as usize
  let nsteps: usize = pl_nsteps[pi] as usize
  if ri >= r_head_pred.len() || ri >= r_cmp_start.len() || ri >= r_cmp_cnt.len() ||
     ri >= r_neg_start.len() || ri >= r_neg_cnt.len() { return ERR_CAPACITY }
  let hpid: usize = r_head_pred[ri] as usize
  if hpid >= pred_arity.len() { return ERR_CAPACITY }
  let har: usize = pred_arity[hpid] as usize
  let cstart: usize = r_cmp_start[ri] as usize
  let ccnt: usize = r_cmp_cnt[ri] as usize
  let nstart: usize = r_neg_start[ri] as usize
  let ncnt: usize = r_neg_cnt[ri] as usize
  if ok_box.len() < 1usize || idx_box.len() < 1usize || tuple_evals.len() < 1usize ||
     st_cur.len() < 1usize || st_end.len() < 1usize { return ERR_CAPACITY }

  // Special case: 0 positive body atoms (e.g. acyclic() :- !has_cycle().)
  if nsteps == 0usize {
    if cstart > cm_lv.len() || ccnt > cm_lv.len() - cstart ||
       cstart > cm_rv.len() || ccnt > cm_rv.len() - cstart ||
       cstart > cm_op.len() || ccnt > cm_op.len() - cstart { return ERR_CAPACITY }
    for cj in 0usize..ccnt {
      let cmi: usize = cstart + cj
      let lv: u32 = cm_lv[cmi]
      let rv: u32 = cm_rv[cmi]
      let crc: i32 = eval_cmp_op(cm_op[cmi], lv, rv, sym_kind, sym_i64, sym_buf, sym_off, sym_len, ok_box)
      if crc != OK { return crc }
      if !ok_box[0usize] { return OK }
    }
    for nj in 0usize..ncnt {
      if !check_neg_atom(pi, nj, nstart + nj, pred_arity, na_pred, na_ak, na_av,
          pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1, env,
          rel_snap_cnt, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cols,
          idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next, nkey, idx_box) {
        return OK
      }
    }
    tuple_evals[0usize] = tuple_evals[0usize] + 1u64
    let hb0: usize = ri * MAX_ARITY
    if hb0 > r_head_av.len() || har > r_head_av.len() - hb0 || har > hkey.len() { return ERR_CAPACITY }
    for a in 0usize..har { hkey[a] = r_head_av[hb0 + a] }
    return rel_insert_unique(hpid, har, hkey, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt, added_box)
  }

  // Initialize depth 0 cursor
  let s0_base: usize = pi * MAX_POS_ATOMS
  if s0_base >= pl_step_pa.len() || s0_base >= pl_step_mode.len() || s0_base >= pl_step_src.len() { return ERR_CAPACITY }
  let s0_pa: usize = pl_step_pa[s0_base] as usize
  if s0_pa >= pa_pred.len() { return ERR_CAPACITY }
  let s0_pid: usize = pa_pred[s0_pa] as usize
  if s0_pid >= rel_delta_lo.len() || s0_pid >= rel_snap_cnt.len() || s0_pid >= pred_arity.len() { return ERR_CAPACITY }
  let s0_mode: u8 = pl_step_mode[s0_base]
  let s0_src: u8 = pl_step_src[s0_base]
  let s0_dlo: usize = rel_delta_lo[s0_pid]
  let s0_snap: usize = rel_snap_cnt[s0_pid]
  let s0_lim: usize = if s0_src == SRC_OLD { s0_dlo } else { s0_snap }

  if s0_mode == MODE_SCAN_DELTA {
    st_cur[0usize] = s0_dlo as u32
    st_end[0usize] = s0_snap as u32
  } else if s0_mode == MODE_SCAN_ALL {
    st_cur[0usize] = 0u32
    st_end[0usize] = s0_lim as u32
  } else if s0_mode == MODE_LOOKUP_FULL {
    let ar: usize = pred_arity[s0_pid] as usize
    let s0_pb: usize = s0_pa * MAX_ARITY
    if s0_pb > pa_av.len() || ar > pa_av.len() - s0_pb || ar > pkey.len() { return ERR_CAPACITY }
    for a in 0usize..ar { pkey[a] = pa_av[s0_pb + a] }
    if rel_contains_full(s0_pid, ar, pkey, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cols, s0_lim, idx_box) {
      st_cur[0usize] = (idx_box[0usize] + 1usize) as u32
    } else {
      st_cur[0usize] = 0u32
    }
    st_end[0usize] = 0u32
  } else {
    if s0_base >= pl_step_idx.len() || s0_base >= pl_step_kc0.len() || s0_base >= pl_step_kc1.len() { return ERR_CAPACITY }
    let ii: usize = pl_step_idx[s0_base] as usize
    let kc0: usize = pl_step_kc0[s0_base] as usize
    let s0_k0: usize = s0_pa * MAX_ARITY + kc0
    if s0_k0 >= pa_av.len() || ii >= idx_head_off.len() || ii >= idx_head_mask.len() { return ERR_CAPACITY }
    let kv0: u32 = pa_av[s0_k0]
    let h: u64 = if s0_mode == MODE_LOOKUP_IDX1 {
      hash_u32_1(kv0)
    } else {
      let kc1: usize = pl_step_kc1[s0_base] as usize
      let s0_k1: usize = s0_pa * MAX_ARITY + kc1
      if s0_k1 >= pa_av.len() { return ERR_CAPACITY }
      hash_u32_2(kv0, pa_av[s0_k1])
    }
    let ih0: usize = idx_head_off[ii] + ((h as usize) & idx_head_mask[ii])
    if ih0 >= idx_head.len() { return ERR_CAPACITY }
    st_cur[0usize] = idx_head[ih0]
    st_end[0usize] = s0_lim as u32
  }

  let mut depth: i32 = 0i32
  while depth >= 0i32 {
    let d: usize = depth as usize
    let sb: usize = pi * MAX_POS_ATOMS + d
    if d >= st_cur.len() || d >= st_end.len() ||
       sb >= pl_step_mode.len() || sb >= pl_step_pa.len() || sb >= pl_step_src.len() ||
       sb >= pl_step_idx.len() || sb >= pl_step_bmask.len() { return ERR_CAPACITY }
    let mode: u8 = pl_step_mode[sb]
    let pai: usize = pl_step_pa[sb] as usize
    if pai >= pa_pred.len() { return ERR_CAPACITY }
    let pid: usize = pa_pred[pai] as usize
    if pid >= pred_arity.len() || pid >= rel_delta_lo.len() || pid >= rel_snap_cnt.len() || pid >= rel_tup_off.len() {
      return ERR_CAPACITY
    }
    let ar: usize = pred_arity[pid] as usize
    let src_w: u8 = pl_step_src[sb]
    let lim: usize = if src_w == SRC_OLD { rel_delta_lo[pid] } else { rel_snap_cnt[pid] }

    // Fetch next candidate tuple index `ti` at depth `d`
    let mut ti: usize = 0usize
    let mut has_ti: bool = false
    if mode == MODE_SCAN_DELTA || mode == MODE_SCAN_ALL {
      let c: u32 = st_cur[d]
      if c < st_end[d] {
        ti = c as usize
        st_cur[d] = c + 1u32
        has_ti = true
      }
    } else if mode == MODE_LOOKUP_FULL {
      let c: u32 = st_cur[d]
      if c != 0u32 {
        ti = (c - 1u32) as usize
        st_cur[d] = 0u32
        has_ti = true
      }
    } else {
      // MODE_LOOKUP_IDX1 or MODE_LOOKUP_IDX2
      let ii: usize = pl_step_idx[sb] as usize
      if ii >= idx_next_off.len() { return ERR_CAPACITY }
      let noff: usize = idx_next_off[ii]
      let mut c: u32 = st_cur[d]
      while c != 0u32 {
        let cand: usize = (c - 1u32) as usize
        let in_idx: usize = noff + cand
        if in_idx >= idx_next.len() { return ERR_CAPACITY }
        c = idx_next[in_idx]
        if cand < lim {
          ti = cand
          st_cur[d] = c
          has_ti = true
          break
        }
      }
      if !has_ti { st_cur[d] = 0u32 }
    }

    if !has_ti {
      depth = depth - 1i32
      continue
    }

    // Match tuple `ti` against constants, already-bound vars, and repeated vars within same atom
    let mut bmask: u32 = pl_step_bmask[sb]
    let tbase: usize = rel_tup_off[pid] + ti * ar
    let pab: usize = pai * MAX_ARITY
    if pab > pa_ak.len() || ar > pa_ak.len() - pab || pab > pa_av.len() || ar > pa_av.len() - pab ||
       tbase > rel_tup_cols.len() || ar > rel_tup_cols.len() - tbase { return ERR_CAPACITY }
    let mut matched: bool = true
    for a in 0usize..ar {
      let p_idx: usize = pab + a
      let ak: u8 = pa_ak[p_idx]
      if ak == ARG_WILD { continue }
      let tv: u32 = rel_tup_cols[tbase + a]
      if ak == ARG_CONST {
        if tv != pa_av[p_idx] { matched = false; break }
      } else {
        let vid: u32 = pa_av[p_idx]
        let vid_u: usize = vid as usize
        if vid_u >= env.len() { return ERR_CAPACITY }
        let bit: u32 = 1u32 << vid
        if (bmask & bit) != 0u32 {
          if tv != env[vid_u] { matched = false; break }
        } else {
          env[vid_u] = tv
          bmask = bmask | bit
        }
      }
    }
    if !matched { continue }

    // Evaluate comparisons attached to step `d`
    let mut pass_f: bool = true
    if ccnt > 0usize {
      let pi_cb: usize = pi * MAX_CMPS
      if pi_cb > pl_cmp_step.len() || ccnt > pl_cmp_step.len() - pi_cb ||
         cstart > cm_lk.len() || ccnt > cm_lk.len() - cstart ||
         cstart > cm_lv.len() || ccnt > cm_lv.len() - cstart ||
         cstart > cm_rk.len() || ccnt > cm_rk.len() - cstart ||
         cstart > cm_rv.len() || ccnt > cm_rv.len() - cstart ||
         cstart > cm_op.len() || ccnt > cm_op.len() - cstart { return ERR_CAPACITY }
      for cj in 0usize..ccnt {
        if (pl_cmp_step[pi_cb + cj] as usize) != d { continue }
        let cmi: usize = cstart + cj
        let lvr: u32 = cm_lv[cmi]
        let lv: u32 = if cm_lk[cmi] == ARG_CONST { lvr } else {
          let lu: usize = lvr as usize
          if lu >= env.len() { return ERR_CAPACITY }
          env[lu]
        }
        let rvr: u32 = cm_rv[cmi]
        let rv: u32 = if cm_rk[cmi] == ARG_CONST { rvr } else {
          let ru: usize = rvr as usize
          if ru >= env.len() { return ERR_CAPACITY }
          env[ru]
        }
        let crc: i32 = eval_cmp_op(cm_op[cmi], lv, rv, sym_kind, sym_i64, sym_buf, sym_off, sym_len, ok_box)
        if crc != OK { return crc }
        if !ok_box[0usize] { pass_f = false; break }
      }
      if !pass_f { continue }
    }

    // Evaluate negated atoms attached to step `d`
    if ncnt > 0usize {
      let pi_nb: usize = pi * MAX_NEG_ATOMS
      if pi_nb > pl_neg_step.len() || ncnt > pl_neg_step.len() - pi_nb { return ERR_CAPACITY }
      for nj in 0usize..ncnt {
        if (pl_neg_step[pi_nb + nj] as usize) != d { continue }
        if !check_neg_atom(pi, nj, nstart + nj, pred_arity, na_pred, na_ak, na_av,
            pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1, env,
            rel_snap_cnt, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cols,
            idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next, nkey, idx_box) {
          pass_f = false
          break
        }
      }
      if !pass_f { continue }
    }

    // If last step, emit head tuple!
    if d + 1usize == nsteps {
      tuple_evals[0usize] = tuple_evals[0usize] + 1u64
      let hb: usize = ri * MAX_ARITY
      if hb > r_head_ak.len() || har > r_head_ak.len() - hb ||
         hb > r_head_av.len() || har > r_head_av.len() - hb || har > hkey.len() { return ERR_CAPACITY }
      for a in 0usize..har {
        let h_idx: usize = hb + a
        let ak: u8 = r_head_ak[h_idx]
        let av: u32 = r_head_av[h_idx]
        hkey[a] = if ak == ARG_CONST { av } else {
          let hu: usize = av as usize
          if hu >= env.len() { return ERR_CAPACITY }
          env[hu]
        }
      }
      let irc: i32 = rel_insert_unique(hpid, har, hkey, rel_ht_off, rel_ht_mask, rel_ht,
                                       rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt, added_box)
      if irc != OK { return irc }
      continue
    }

    // Push depth d + 1 cursor
    let nd: usize = d + 1usize
    let nsb: usize = pi * MAX_POS_ATOMS + nd
    if nd >= st_cur.len() || nd >= st_end.len() ||
       nsb >= pl_step_mode.len() || nsb >= pl_step_pa.len() || nsb >= pl_step_src.len() ||
       nsb >= pl_step_idx.len() || nsb >= pl_step_kc0.len() || nsb >= pl_step_kc1.len() { return ERR_CAPACITY }
    let nmode: u8 = pl_step_mode[nsb]
    let npa: usize = pl_step_pa[nsb] as usize
    if npa >= pa_pred.len() { return ERR_CAPACITY }
    let npid: usize = pa_pred[npa] as usize
    if npid >= pred_arity.len() || npid >= rel_delta_lo.len() || npid >= rel_snap_cnt.len() { return ERR_CAPACITY }
    let nar: usize = pred_arity[npid] as usize
    let nsrc: u8 = pl_step_src[nsb]
    let nlim: usize = if nsrc == SRC_OLD { rel_delta_lo[npid] } else { rel_snap_cnt[npid] }

    if nmode == MODE_SCAN_ALL {
      st_cur[nd] = 0u32
      st_end[nd] = nlim as u32
    } else if nmode == MODE_LOOKUP_FULL {
      let npab: usize = npa * MAX_ARITY
      if npab > pa_ak.len() || nar > pa_ak.len() - npab ||
         npab > pa_av.len() || nar > pa_av.len() - npab || nar > pkey.len() { return ERR_CAPACITY }
      for a in 0usize..nar {
        let np_idx: usize = npab + a
        let ak: u8 = pa_ak[np_idx]
        let av: u32 = pa_av[np_idx]
        pkey[a] = if ak == ARG_CONST { av } else {
          let pu: usize = av as usize
          if pu >= env.len() { return ERR_CAPACITY }
          env[pu]
        }
      }
      if rel_contains_full(npid, nar, pkey, rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cols, nlim, idx_box) {
        st_cur[nd] = (idx_box[0usize] + 1usize) as u32
      } else {
        st_cur[nd] = 0u32
      }
      st_end[nd] = 0u32
    } else {
      let ii: usize = pl_step_idx[nsb] as usize
      let kc0: usize = pl_step_kc0[nsb] as usize
      let nk0: usize = npa * MAX_ARITY + kc0
      if nk0 >= pa_ak.len() || nk0 >= pa_av.len() || ii >= idx_head_off.len() || ii >= idx_head_mask.len() {
        return ERR_CAPACITY
      }
      let av0_n: u32 = pa_av[nk0]
      let kv0: u32 = if pa_ak[nk0] == ARG_CONST { av0_n } else {
        let u0: usize = av0_n as usize
        if u0 >= env.len() { return ERR_CAPACITY }
        env[u0]
      }
      let h: u64 = if nmode == MODE_LOOKUP_IDX1 {
        hash_u32_1(kv0)
      } else {
        let kc1: usize = pl_step_kc1[nsb] as usize
        let nk1: usize = npa * MAX_ARITY + kc1
        if nk1 >= pa_ak.len() || nk1 >= pa_av.len() { return ERR_CAPACITY }
        let av1_n: u32 = pa_av[nk1]
        let kv1: u32 = if pa_ak[nk1] == ARG_CONST { av1_n } else {
          let u1: usize = av1_n as usize
          if u1 >= env.len() { return ERR_CAPACITY }
          env[u1]
        }
        hash_u32_2(kv0, kv1)
      }
      let ih_n: usize = idx_head_off[ii] + ((h as usize) & idx_head_mask[ii])
      if ih_n >= idx_head.len() { return ERR_CAPACITY }
      st_cur[nd] = idx_head[ih_n]
      st_end[nd] = nlim as u32
    }
    depth = nd as i32
  }
  return OK
}

// Canonical tuple comparator for heapsort of tuple indices `order[0..cnt-1]`
fn tuple_canon_cmp(
  ti_a: u32, ti_b: u32, arity: usize, t_off: usize, rel_tup_cols: &[u32],
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32]
) -> i32 {
  let ba: usize = t_off + (ti_a as usize) * arity
  let bb: usize = t_off + (ti_b as usize) * arity
  for a in 0usize..arity {
    let va: u32 = rel_tup_cols[ba + a]
    let vb: u32 = rel_tup_cols[bb + a]
    if va != vb {
      return val_canon_cmp(va, vb, sym_kind, sym_i64, sym_buf, sym_off, sym_len)
    }
  }
  return 0i32
}

// Iterative heapsort of tuple indices `order[0..n-1]` (O(n log n) worst-case, zero recursion!)
fn sort_tuple_indices(
  order: &mut [u32], n: usize, arity: usize, t_off: usize, rel_tup_cols: &[u32],
  sym_kind: &[u8], sym_i64: &[i64], sym_buf: &[u8], sym_off: &[u32], sym_len: &[u32]
) -> () {
  if n <= 1usize { return }
  // Build max-heap
  let mut start: usize = n / 2usize
  while start > 0usize {
    start = start - 1usize
    let mut root: usize = start
    while root * 2usize + 1usize < n {
      let mut child: usize = root * 2usize + 1usize
      if child + 1usize < n &&
         tuple_canon_cmp(order[child], order[child + 1usize], arity, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len) < 0i32 {
        child = child + 1usize
      }
      if tuple_canon_cmp(order[root], order[child], arity, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len) < 0i32 {
        let tmp: u32 = order[root]
        order[root] = order[child]
        order[child] = tmp
        root = child
      } else {
        break
      }
    }
  }
  // Extract max
  let mut end: usize = n - 1usize
  while end > 0usize {
    let tmp: u32 = order[end]
    order[end] = order[0usize]
    order[0usize] = tmp
    let mut root: usize = 0usize
    while root * 2usize + 1usize < end {
      let mut child: usize = root * 2usize + 1usize
      if child + 1usize < end &&
         tuple_canon_cmp(order[child], order[child + 1usize], arity, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len) < 0i32 {
        child = child + 1usize
      }
      if tuple_canon_cmp(order[root], order[child], arity, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len) < 0i32 {
        let t2: u32 = order[root]
        order[root] = order[child]
        order[child] = t2
        root = child
      } else {
        break
      }
    }
    end = end - 1usize
  }
}

// Fast iterative median-of-3 quicksort + insertion sort for packed u64 keys
fn sort_u64_fast(a: &mut [u64], n: usize) -> () {
  if n <= 1usize { return }
  region qr {
    let mut lo_stk = alloc<usize>(64usize) in qr
    let mut hi_stk = alloc<usize>(64usize) in qr
    let mut sp: usize = 0usize
    lo_stk[0usize] = 0usize
    hi_stk[0usize] = n - 1usize
    sp = 1usize
    while sp > 0usize {
      sp = sp - 1usize
      let mut lo: usize = lo_stk[sp]
      let mut hi: usize = hi_stk[sp]
      while hi > lo {
        if hi - lo <= 16usize {
          let mut i: usize = lo + 1usize
          while i <= hi {
            let key: u64 = a[i]
            let mut j: usize = i
            while j > lo {
              let jm1: usize = j - 1usize
              let ajm1: u64 = a[jm1]
              if ajm1 <= key { break }
              a[j] = ajm1
              j = jm1
            }
            a[j] = key
            i = i + 1usize
          }
          break
        }
        let mid: usize = lo + ((hi - lo) >> 1usize)
        let mut v_lo: u64 = a[lo]
        let mut v_mid: u64 = a[mid]
        let mut v_hi: u64 = a[hi]
        if v_mid < v_lo { let t: u64 = v_lo; v_lo = v_mid; v_mid = t }
        if v_hi < v_lo { let t: u64 = v_lo; v_lo = v_hi; v_hi = t }
        if v_hi < v_mid { let t: u64 = v_mid; v_mid = v_hi; v_hi = t }
        a[lo] = v_lo
        a[mid] = v_mid
        a[hi] = v_hi
        let piv: u64 = v_mid
        let mut i: usize = lo
        let mut j: usize = hi
        while true {
          while a[i] < piv { i = i + 1usize }
          while a[j] > piv { j = j - 1usize }
          if i >= j { break }
          let ti: u64 = a[i]
          let tj: u64 = a[j]
          a[i] = tj
          a[j] = ti
          i = i + 1usize
          j = j - 1usize
        }
        // Push larger partition, tail-loop on smaller (guarantees stack depth <= 64)
        let left_sz: usize = if j >= lo { j - lo } else { 0usize }
        let right_sz: usize = if hi > j { hi - j } else { 0usize }
        if left_sz > right_sz {
          if j > lo { lo_stk[sp] = lo; hi_stk[sp] = j; sp = sp + 1usize }
          lo = j + 1usize
        } else {
          if j + 1usize < hi { lo_stk[sp] = j + 1usize; hi_stk[sp] = hi; sp = sp + 1usize }
          hi = j
        }
      }
    }
  }
}

fn next_pow2(v: usize) -> usize {
  let mut p: usize = 16usize
  while p < v && p < 67108864usize { p = p * 2usize }
  return p
}

// End-to-end compile & evaluate a Datalog program from source bytes, returning
// exact stats and canonical FNV-1a-64 digest (and optionally printing results).
// `per_rel_cap`: max tuples per relation (scaled for CLI vs shard).
// `print_mode`: 0 = silent, 1 = print queries (or all if no queries), 2 = print all facts
fn dl_run_program_ex(
  src: &[u8], src_len: usize,
  use_naive: bool,
  per_rel_cap: usize,
  max_toks: usize,
  max_facts_in: usize,
  print_mode: i32,
  color: bool,
  out_stats: &mut [u64]
) -> i32 {
  // out_stats:
  //   [0] = n_preds, [1] = n_rules, [2] = n_scc, [3] = max_stratum_lvl
  //   [4] = base_facts, [5] = derived_facts, [6] = total_facts
  //   [7] = iterations, [8] = tuple_evals, [9] = canonical_digest
  //   [10] = query_matches, [11] = n_queries
  region er {
    let mut str_pool = alloc<u8>(if src_len < 4096usize { 4096usize } else { src_len + 1024usize }) in er
    let mut str_pool_len = alloc<usize>(1usize) in er
    let mut tk_kind = alloc<u8>(max_toks) in er
    let mut tk_off = alloc<u32>(max_toks) in er
    let mut tk_len = alloc<u32>(max_toks) in er
    let mut tk_i64 = alloc<i64>(max_toks) in er
    str_pool_len[0usize] = 0usize

    let sym_cap: usize = if per_rel_cap > 32768usize { 131072usize } else { 4096usize }
    let sym_ht_cap: usize = next_pow2(sym_cap * 2usize)
    let mut sym_buf = alloc<u8>(sym_cap * 16usize) in er
    let mut sym_buf_len = alloc<usize>(1usize) in er
    let mut sym_kind = alloc<u8>(sym_cap) in er
    let mut sym_i64 = alloc<i64>(sym_cap) in er
    let mut sym_off = alloc<u32>(sym_cap) in er
    let mut sym_len = alloc<u32>(sym_cap) in er
    let mut sym_hash = alloc<u64>(sym_cap) in er
    let mut sym_ht = alloc<u32>(sym_ht_cap) in er
    let mut sym_cnt = alloc<usize>(1usize) in er
    for i in 0usize..sym_ht_cap { sym_ht[i] = 0u32 }
    sym_buf_len[0usize] = 0usize; sym_cnt[0usize] = 0usize

    let mut pred_name_buf = alloc<u8>(2048usize) in er
    let mut pred_name_pos = alloc<usize>(1usize) in er
    let mut pred_noff = alloc<u32>(MAX_PREDS) in er
    let mut pred_nlen = alloc<u32>(MAX_PREDS) in er
    let mut pred_arity = alloc<u32>(MAX_PREDS) in er
    let mut n_preds = alloc<usize>(1usize) in er
    pred_name_pos[0usize] = 0usize; n_preds[0usize] = 0usize

    let mut fact_pred = alloc<u32>(max_facts_in) in er
    let mut fact_arg_off = alloc<u32>(max_facts_in) in er
    let mut fact_args = alloc<u32>(max_facts_in * 4usize) in er
    let mut n_facts = alloc<usize>(1usize) in er
    let mut n_fact_args = alloc<usize>(1usize) in er
    n_facts[0usize] = 0usize; n_fact_args[0usize] = 0usize

    let mut r_head_pred = alloc<u32>(MAX_RULES) in er
    let mut r_head_ak = alloc<u8>(MAX_RULES * MAX_ARITY) in er
    let mut r_head_av = alloc<u32>(MAX_RULES * MAX_ARITY) in er
    let mut r_n_vars = alloc<u32>(MAX_RULES) in er
    let mut r_pos_start = alloc<u32>(MAX_RULES) in er
    let mut r_pos_cnt = alloc<u32>(MAX_RULES) in er
    let mut r_neg_start = alloc<u32>(MAX_RULES) in er
    let mut r_neg_cnt = alloc<u32>(MAX_RULES) in er
    let mut r_cmp_start = alloc<u32>(MAX_RULES) in er
    let mut r_cmp_cnt = alloc<u32>(MAX_RULES) in er
    let mut n_rules = alloc<usize>(1usize) in er
    n_rules[0usize] = 0usize

    let max_pa_tot: usize = MAX_RULES * 6usize
    let max_na_tot: usize = MAX_RULES * 4usize
    let max_cm_tot: usize = MAX_RULES * 4usize
    let mut pa_pred = alloc<u32>(max_pa_tot) in er
    let mut pa_ak = alloc<u8>(max_pa_tot * MAX_ARITY) in er
    let mut pa_av = alloc<u32>(max_pa_tot * MAX_ARITY) in er
    let mut n_pa = alloc<usize>(1usize) in er
    let mut na_pred = alloc<u32>(max_na_tot) in er
    let mut na_ak = alloc<u8>(max_na_tot * MAX_ARITY) in er
    let mut na_av = alloc<u32>(max_na_tot * MAX_ARITY) in er
    let mut n_na = alloc<usize>(1usize) in er
    let mut cm_op = alloc<u8>(max_cm_tot) in er
    let mut cm_lk = alloc<u8>(max_cm_tot) in er
    let mut cm_lv = alloc<u32>(max_cm_tot) in er
    let mut cm_rk = alloc<u8>(max_cm_tot) in er
    let mut cm_rv = alloc<u32>(max_cm_tot) in er
    let mut n_cm = alloc<usize>(1usize) in er
    n_pa[0usize] = 0usize; n_na[0usize] = 0usize; n_cm[0usize] = 0usize

    let mut q_pred = alloc<u32>(MAX_QUERIES) in er
    let mut q_ak = alloc<u8>(MAX_QUERIES * MAX_ARITY) in er
    let mut q_av = alloc<u32>(MAX_QUERIES * MAX_ARITY) in er
    let mut n_queries = alloc<usize>(1usize) in er
    n_queries[0usize] = 0usize

    let prc: i32 = dl_parse_program(
      src, src_len, str_pool, str_pool_len, tk_kind, tk_off, tk_len, tk_i64,
      sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt,
      pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds,
      fact_pred, fact_arg_off, fact_args, n_facts, n_fact_args,
      r_head_pred, r_head_ak, r_head_av, r_n_vars,
      r_pos_start, r_pos_cnt, r_neg_start, r_neg_cnt, r_cmp_start, r_cmp_cnt, n_rules,
      pa_pred, pa_ak, pa_av, n_pa, na_pred, na_ak, na_av, n_na,
      cm_op, cm_lk, cm_lv, cm_rk, cm_rv, n_cm,
      q_pred, q_ak, q_av, n_queries
    )
    if prc != OK { return prc }

    let np: usize = n_preds[0usize]
    let nr: usize = n_rules[0usize]
    let nf: usize = n_facts[0usize]
    let nq: usize = n_queries[0usize]

    // Tarjan SCC stratification
    let mut pred_scc = alloc<u32>(MAX_PREDS) in er
    let mut scc_recursive = alloc<u8>(MAX_PREDS) in er
    let mut scc_level = alloc<u32>(MAX_PREDS) in er
    let mut n_scc_box = alloc<usize>(1usize) in er
    let src_strat: i32 = dl_stratify(
      np, nr, r_head_pred, r_pos_start, r_pos_cnt, pa_pred, r_neg_start, r_neg_cnt, na_pred,
      pred_scc, scc_recursive, scc_level, n_scc_box
    )
    if src_strat != OK { return src_strat }
    let n_scc: usize = n_scc_box[0usize]
    let mut max_lvl: u32 = 0u32
    for s in 0usize..n_scc { if scc_level[s] > max_lvl { max_lvl = scc_level[s] } }

    // Compile base & delta plans + register needed hash indexes
    let mut idx_pred = alloc<u32>(MAX_INDEXES) in er
    let mut idx_ncols = alloc<u8>(MAX_INDEXES) in er
    let mut idx_c0 = alloc<u8>(MAX_INDEXES) in er
    let mut idx_c1 = alloc<u8>(MAX_INDEXES) in er
    let mut n_idx_box = alloc<usize>(1usize) in er
    n_idx_box[0usize] = 0usize

    let mut pl_rule = alloc<u32>(MAX_PLANS) in er
    let mut pl_is_delta = alloc<u8>(MAX_PLANS) in er
    let mut pl_nsteps = alloc<u32>(MAX_PLANS) in er
    let mut pl_step_pa = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_mode = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_src = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_idx = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_kc0 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_kc1 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_step_bmask = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in er
    let mut pl_cmp_step = alloc<u8>(MAX_PLANS * MAX_CMPS) in er
    let mut pl_neg_step = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in er
    let mut pl_neg_mode = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in er
    let mut pl_neg_idx = alloc<u32>(MAX_PLANS * MAX_NEG_ATOMS) in er
    let mut pl_neg_kc0 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in er
    let mut pl_neg_kc1 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in er

    let mut scc_base_start = alloc<usize>(MAX_PREDS) in er
    let mut scc_base_cnt = alloc<usize>(MAX_PREDS) in er
    let mut scc_delta_start = alloc<usize>(MAX_PREDS) in er
    let mut scc_delta_cnt = alloc<usize>(MAX_PREDS) in er
    let mut n_plans: usize = 0usize

    for s in 0usize..n_scc {
      scc_base_start[s] = n_plans
      for ri in 0usize..nr {
        if (pred_scc[r_head_pred[ri] as usize] as usize) != s { continue }
        if n_plans >= MAX_PLANS { return ERR_CAPACITY }
        let c_rc: i32 = compile_single_plan(
          ri, -1i32, s as u32, pred_arity, pred_scc,
          r_pos_start, r_pos_cnt, pa_pred, pa_ak, pa_av,
          r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
          r_cmp_start, r_cmp_cnt, cm_lk, cm_lv, cm_rk, cm_rv,
          idx_pred, idx_ncols, idx_c0, idx_c1, n_idx_box,
          n_plans, pl_rule, pl_is_delta, pl_nsteps,
          pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
          pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1
        )
        if c_rc != OK { return c_rc }
        n_plans = n_plans + 1usize
      }
      scc_base_cnt[s] = n_plans - scc_base_start[s]

      scc_delta_start[s] = n_plans
      if scc_recursive[s] != 0u8 {
        for ri in 0usize..nr {
          if (pred_scc[r_head_pred[ri] as usize] as usize) != s { continue }
          let ps: usize = r_pos_start[ri] as usize
          let pc: usize = r_pos_cnt[ri] as usize
          for j in 0usize..pc {
            if (pred_scc[pa_pred[ps + j] as usize] as usize) == s {
              if n_plans >= MAX_PLANS { return ERR_CAPACITY }
              let c_rc: i32 = compile_single_plan(
                ri, j as i32, s as u32, pred_arity, pred_scc,
                r_pos_start, r_pos_cnt, pa_pred, pa_ak, pa_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_lk, cm_lv, cm_rk, cm_rv,
                idx_pred, idx_ncols, idx_c0, idx_c1, n_idx_box,
                n_plans, pl_rule, pl_is_delta, pl_nsteps,
                pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1
              )
              if c_rc != OK { return c_rc }
              n_plans = n_plans + 1usize
            }
          }
        }
      }
      scc_delta_cnt[s] = n_plans - scc_delta_start[s]
    }
    let n_idx: usize = n_idx_box[0usize]

    // If print_mode == -1 (check-only mode), skip materialization!
    if print_mode == -1i32 {
      out_stats[0usize] = np as u64
      out_stats[1usize] = nr as u64
      out_stats[2usize] = n_scc as u64
      out_stats[3usize] = max_lvl as u64
      out_stats[4usize] = nf as u64
      out_stats[5usize] = 0u64
      out_stats[6usize] = nf as u64
      out_stats[7usize] = 0u64
      out_stats[8usize] = 0u64
      out_stats[9usize] = FNV_OFFSET
      out_stats[10usize] = 0u64
      out_stats[11usize] = nq as u64
      return OK
    }

    // Allocate relation arenas (sized cleanly for active predicates)
    let mut is_idb = alloc<u8>(MAX_PREDS) in er
    let mut edb_cnt_pred = alloc<usize>(MAX_PREDS) in er
    for p in 0usize..np { is_idb[p] = 0u8; edb_cnt_pred[p] = 0usize }
    for ri in 0usize..nr { is_idb[r_head_pred[ri] as usize] = 1u8 }
    for fi in 0usize..nf {
      let p: usize = fact_pred[fi] as usize
      edb_cnt_pred[p] = edb_cnt_pred[p] + 1usize
    }

    let mut rel_tup_cap = alloc<usize>(MAX_PREDS) in er
    let mut rel_tup_off = alloc<usize>(MAX_PREDS) in er
    let mut rel_ht_off = alloc<usize>(MAX_PREDS) in er
    let mut rel_ht_mask = alloc<usize>(MAX_PREDS) in er
    let mut rel_delta_lo = alloc<usize>(MAX_PREDS) in er
    let mut rel_snap_cnt = alloc<usize>(MAX_PREDS) in er
    let mut rel_write_cnt = alloc<usize>(MAX_PREDS) in er
    let mut rel_base_cnt = alloc<usize>(MAX_PREDS) in er

    let mut tot_tup_cols: usize = 1usize
    let mut tot_ht_slots: usize = 1usize
    let mut max_rel_cap_used: usize = 1usize
    for p in 0usize..np {
      let ar: usize = pred_arity[p] as usize
      let cap: usize = if is_idb[p] != 0u8 {
        per_rel_cap
      } else {
        let need: usize = edb_cnt_pred[p] + 8usize
        if need < 64usize { 64usize } else { need }
      }
      rel_tup_cap[p] = cap
      rel_tup_off[p] = tot_tup_cols
      tot_tup_cols = tot_tup_cols + cap * (if ar > 0usize { ar } else { 1usize })
      let ht_sz: usize = next_pow2(cap * 2usize)
      rel_ht_off[p] = tot_ht_slots
      rel_ht_mask[p] = ht_sz - 1usize
      tot_ht_slots = tot_ht_slots + ht_sz
      rel_delta_lo[p] = 0usize
      rel_snap_cnt[p] = 0usize
      rel_write_cnt[p] = 0usize
      rel_base_cnt[p] = 0usize
      if cap > max_rel_cap_used { max_rel_cap_used = cap }
    }

    let mut idx_head_off = alloc<usize>(MAX_INDEXES) in er
    let mut idx_head_mask = alloc<usize>(MAX_INDEXES) in er
    let mut idx_next_off = alloc<usize>(MAX_INDEXES) in er
    let mut tot_idx_heads: usize = 1usize
    let mut tot_idx_nexts: usize = 1usize
    for ii in 0usize..n_idx {
      let p: usize = idx_pred[ii] as usize
      let cap: usize = rel_tup_cap[p]
      let hsz: usize = next_pow2(cap * 2usize)
      idx_head_off[ii] = tot_idx_heads
      idx_head_mask[ii] = hsz - 1usize
      tot_idx_heads = tot_idx_heads + hsz
      idx_next_off[ii] = tot_idx_nexts
      tot_idx_nexts = tot_idx_nexts + cap
    }

    let mut rel_tup_cols = alloc<u32>(tot_tup_cols) in er
    let mut rel_ht = alloc<u32>(tot_ht_slots) in er
    let mut idx_head = alloc<u32>(tot_idx_heads) in er
    let mut idx_next = alloc<u32>(tot_idx_nexts) in er
    for i in 0usize..tot_ht_slots { rel_ht[i] = 0u32 }
    for i in 0usize..tot_idx_heads { idx_head[i] = 0u32 }

    let mut added_box = alloc<bool>(1usize) in er
    let mut fkey = alloc<u32>(MAX_ARITY) in er

    // Load EDB facts (deduplicated)
    let mut unique_base: u64 = 0u64
    for fi in 0usize..nf {
      let p: usize = fact_pred[fi] as usize
      let ar: usize = pred_arity[p] as usize
      let aoff: usize = fact_arg_off[fi] as usize
      for a in 0usize..ar { fkey[a] = fact_args[aoff + a] }
      let irc: i32 = rel_insert_unique(p, ar, fkey, rel_ht_off, rel_ht_mask, rel_ht,
                                       rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt, added_box)
      if irc != OK { return irc }
      if added_box[0usize] { unique_base = unique_base + 1u64 }
    }
    for p in 0usize..np {
      let cnt: usize = rel_write_cnt[p]
      rel_base_cnt[p] = cnt
      rel_snap_cnt[p] = cnt
      rel_delta_lo[p] = 0usize
      rel_update_indexes(p, pred_arity[p] as usize, 0usize, cnt,
                         n_idx, idx_pred, idx_ncols, idx_c0, idx_c1,
                         idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
                         rel_tup_off, rel_tup_cols)
    }

    // Scratch buffers for join execution
    let mut env = alloc<u32>(MAX_VARS) in er
    let mut st_cur = alloc<u32>(MAX_POS_ATOMS) in er
    let mut st_end = alloc<u32>(MAX_POS_ATOMS) in er
    let mut hkey = alloc<u32>(MAX_ARITY) in er
    let mut pkey = alloc<u32>(MAX_ARITY) in er
    let mut nkey = alloc<u32>(MAX_ARITY) in er
    let mut ok_box = alloc<bool>(1usize) in er
    let mut idx_box = alloc<usize>(1usize) in er
    let mut tuple_evals = alloc<u64>(1usize) in er
    tuple_evals[0usize] = 0u64
    let mut total_iters: u64 = 0u64

    // Evaluate SCC by SCC in exact topological stratum order
    for s in 0usize..n_scc {
      let bstart: usize = scc_base_start[s]
      let bcnt: usize = scc_base_cnt[s]
      let dstart: usize = scc_delta_start[s]
      let dcnt: usize = scc_delta_cnt[s]
      if bcnt == 0usize { continue }

      if scc_recursive[s] == 0u8 {
        // Non-recursive stratum: single pass over base plans
        total_iters = total_iters + 1u64
        for j in 0usize..bcnt {
          let erc: i32 = exec_plan(
            bstart + j, pred_arity, sym_kind, sym_i64, sym_buf, sym_off, sym_len,
            r_head_pred, r_head_ak, r_head_av,
            r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
            r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
            pa_pred, pa_ak, pa_av,
            pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
            pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1,
            rel_delta_lo, rel_snap_cnt, rel_write_cnt,
            rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cap, rel_tup_cols,
            idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
            env, st_cur, st_end, hkey, pkey, nkey, ok_box, added_box, idx_box, tuple_evals
          )
          if erc != OK { return erc }
        }
        // Commit & index newly derived tuples for predicates in SCC `s`
        for p in 0usize..np {
          if (pred_scc[p] as usize) != s { continue }
          let prev: usize = rel_snap_cnt[p]
          let now_c: usize = rel_write_cnt[p]
          if now_c > prev {
            rel_update_indexes(p, pred_arity[p] as usize, prev, now_c,
                               n_idx, idx_pred, idx_ncols, idx_c0, idx_c1,
                               idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
                               rel_tup_off, rel_tup_cols)
            rel_delta_lo[p] = prev
            rel_snap_cnt[p] = now_c
          }
        }
      } else {
        // Recursive stratum: fixpoint loop (semi-naive or naive)
        let mut iter: usize = 0usize
        while true {
          if iter >= MAX_FIXPOINT_ITERS { return ERR_ITER_LIMIT }
          total_iters = total_iters + 1u64
          if iter == 0usize || use_naive {
            for j in 0usize..bcnt {
              let erc: i32 = exec_plan(
                bstart + j, pred_arity, sym_kind, sym_i64, sym_buf, sym_off, sym_len,
                r_head_pred, r_head_ak, r_head_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
                pa_pred, pa_ak, pa_av,
                pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1,
                rel_delta_lo, rel_snap_cnt, rel_write_cnt,
                rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cap, rel_tup_cols,
                idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
                env, st_cur, st_end, hkey, pkey, nkey, ok_box, added_box, idx_box, tuple_evals
              )
              if erc != OK { return erc }
            }
          } else {
            for j in 0usize..dcnt {
              let erc: i32 = exec_plan(
                dstart + j, pred_arity, sym_kind, sym_i64, sym_buf, sym_off, sym_len,
                r_head_pred, r_head_ak, r_head_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
                pa_pred, pa_ak, pa_av,
                pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1,
                rel_delta_lo, rel_snap_cnt, rel_write_cnt,
                rel_ht_off, rel_ht_mask, rel_ht, rel_tup_off, rel_tup_cap, rel_tup_cols,
                idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
                env, st_cur, st_end, hkey, pkey, nkey, ok_box, added_box, idx_box, tuple_evals
              )
              if erc != OK { return erc }
            }
          }

          // Advance delta -> total and check fixpoint
          let mut any_new: bool = false
          for p in 0usize..np {
            if (pred_scc[p] as usize) != s { continue }
            let prev: usize = rel_snap_cnt[p]
            let now_c: usize = rel_write_cnt[p]
            rel_delta_lo[p] = prev
            rel_snap_cnt[p] = now_c
            if now_c > prev {
              any_new = true
              rel_update_indexes(p, pred_arity[p] as usize, prev, now_c,
                                 n_idx, idx_pred, idx_ncols, idx_c0, idx_c1,
                                 idx_head_off, idx_head_mask, idx_head, idx_next_off, idx_next,
                                 rel_tup_off, rel_tup_cols)
            }
          }
          if !any_new { break }
          iter = iter + 1usize
        }
      }
    }

    // Sort predicate names lexicographically for canonical digest & output
    let mut p_order = alloc<usize>(MAX_PREDS) in er
    for p in 0usize..np { p_order[p] = p }
    for i in 0usize..np {
      let mut j: usize = i + 1usize
      while j < np {
        let pa: usize = p_order[i]
        let pb: usize = p_order[j]
        if bytes_cmp_same(pred_name_buf, pred_noff[pb] as usize, pred_nlen[pb] as usize,
                          pred_noff[pa] as usize, pred_nlen[pa] as usize) < 0i32 {
          p_order[i] = pb
          p_order[j] = pa
        }
        j = j + 1usize
      }
    }

    let mut total_facts: u64 = 0u64
    let mut derived_facts: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    let mut t_order = alloc<u32>(max_rel_cap_used) in er

    for pi_idx in 0usize..np {
      let p: usize = p_order[pi_idx]
      let cnt: usize = rel_snap_cnt[p]
      let bcnt: usize = rel_base_cnt[p]
      total_facts = total_facts + (cnt as u64)
      if cnt > bcnt { derived_facts = derived_facts + ((cnt - bcnt) as u64) }
      if cnt == 0usize { continue }
      let ar: usize = pred_arity[p] as usize
      let t_off: usize = rel_tup_off[p]

      for k in 0usize..cnt { t_order[k] = k as u32 }
      if ar > 0usize {
        sort_tuple_indices(t_order, cnt, ar, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len)
      }

      digest = fnv1a_bytes_step(digest, pred_name_buf, pred_noff[p] as usize, pred_nlen[p] as usize)
      digest = fnv1a_u64(digest, ar as u64)
      digest = fnv1a_u64(digest, cnt as u64)
      for k in 0usize..cnt {
        let ti: usize = t_order[k] as usize
        let base: usize = t_off + ti * ar
        for a in 0usize..ar {
          digest = fnv1a_val(digest, rel_tup_cols[base + a], sym_kind, sym_i64, sym_buf, sym_off, sym_len)
        }
      }

      if print_mode == 2i32 || (print_mode == 1i32 && nq == 0usize) {
        for k in 0usize..cnt {
          let ti: usize = t_order[k] as usize
          let base: usize = t_off + ti * ar
          stdout_esc(color, "[38;2;120;210;255m")
          stdout_slice(pred_name_buf, pred_noff[p] as usize, pred_nlen[p] as usize)
          stdout_esc(color, "[0m")
          stdout_str("(")
          for a in 0usize..ar {
            if a > 0usize { stdout_str(", ") }
            print_val(rel_tup_cols[base + a], sym_kind, sym_i64, sym_buf, sym_off, sym_len)
          }
          stdout_str(").\n")
        }
      }
    }

    // Evaluate queries (?pred(...).) and hash query results into canonical digest if present
    let mut total_q_matches: u64 = 0u64
    for qi in 0usize..nq {
      let p: usize = q_pred[qi] as usize
      let ar: usize = pred_arity[p] as usize
      let cnt: usize = rel_snap_cnt[p]
      let t_off: usize = rel_tup_off[p]
      let mut mcnt: usize = 0usize
      for ti in 0usize..cnt {
        let base: usize = t_off + ti * ar
        let mut ok: bool = true
        let mut qmask: u32 = 0u32
        for a in 0usize..ar {
          let ak: u8 = q_ak[qi * MAX_ARITY + a]
          if ak == ARG_WILD { continue }
          let tv: u32 = rel_tup_cols[base + a]
          if ak == ARG_CONST {
            if tv != q_av[qi * MAX_ARITY + a] { ok = false; break }
          } else {
            let vid: u32 = q_av[qi * MAX_ARITY + a]
            let bit: u32 = 1u32 << vid
            if (qmask & bit) != 0u32 {
              if tv != env[vid as usize] { ok = false; break }
            } else {
              env[vid as usize] = tv
              qmask = qmask | bit
            }
          }
        }
        if ok {
          t_order[mcnt] = ti as u32
          mcnt = mcnt + 1usize
        }
      }
      if ar > 0usize {
        sort_tuple_indices(t_order, mcnt, ar, t_off, rel_tup_cols, sym_kind, sym_i64, sym_buf, sym_off, sym_len)
      }
      total_q_matches = total_q_matches + (mcnt as u64)
      digest = fnv1a_u64(digest, 191919u64)
      digest = fnv1a_u64(digest, mcnt as u64)
      for k in 0usize..mcnt {
        let ti: usize = t_order[k] as usize
        let base: usize = t_off + ti * ar
        for a in 0usize..ar {
          digest = fnv1a_val(digest, rel_tup_cols[base + a], sym_kind, sym_i64, sym_buf, sym_off, sym_len)
        }
      }
      if print_mode == 1i32 {
        stdout_esc(color, "[38;2;255;210;90m")
        stdout_str("? ")
        stdout_slice(pred_name_buf, pred_noff[p] as usize, pred_nlen[p] as usize)
        stdout_esc(color, "[0m")
        stdout_str(" matches="); stdout_u64(mcnt as u64); stdout_str("\n")
        for k in 0usize..mcnt {
          let ti: usize = t_order[k] as usize
          let base: usize = t_off + ti * ar
          stdout_str("  ")
          stdout_slice(pred_name_buf, pred_noff[p] as usize, pred_nlen[p] as usize)
          stdout_str("(")
          for a in 0usize..ar {
            if a > 0usize { stdout_str(", ") }
            print_val(rel_tup_cols[base + a], sym_kind, sym_i64, sym_buf, sym_off, sym_len)
          }
          stdout_str(").\n")
        }
      }
    }

    out_stats[0usize] = np as u64
    out_stats[1usize] = nr as u64
    out_stats[2usize] = n_scc as u64
    out_stats[3usize] = max_lvl as u64
    out_stats[4usize] = unique_base
    out_stats[5usize] = derived_facts
    out_stats[6usize] = total_facts
    out_stats[7usize] = total_iters
    out_stats[8usize] = tuple_evals[0usize]
    out_stats[9usize] = digest
    out_stats[10usize] = total_q_matches
    out_stats[11usize] = nq as u64
    return OK
  }
}

// ============================================================================
// 9. Pre-Compiled Program Runner & 120-Shard Benchmark Suite (1c & 15c par for)
// ============================================================================

const BENCH_PROG_STRIDE_P: usize = 16usize
const BENCH_PROG_STRIDE_R: usize = 16usize
const BENCH_PROG_STRIDE_PA: usize = 48usize
const BENCH_PROG_STRIDE_NA: usize = 16usize
const BENCH_PROG_STRIDE_CM: usize = 16usize
const BENCH_PROG_STRIDE_PL: usize = 32usize
const BENCH_PROG_STRIDE_IX: usize = 24usize

fn find_pred_id_by_name(
  name: str,
  np: usize, pred_name_buf: &[u8], pred_noff: &[u32], pred_nlen: &[u32]
) -> i32 {
  let n: usize = name.len()
  for p in 0usize..np {
    if (pred_nlen[p] as usize) != n { continue }
    let off: usize = pred_noff[p] as usize
    let mut eq: bool = true
    for i in 0usize..n {
      if pred_name_buf[off + i] != str_byte(name, i) { eq = false; break }
    }
    if eq { return p as i32 }
  }
  return -1i32
}

// Evaluates one compiled benchmark shard (kind 0 = Reach+SCC+Isolated,
// kind 1 = Andersen Points-To, kind 2 = Multi-Hop RBAC + !revoked/!allowed).
// Pure Phase (zero extern "C"), safe for 15-core `par for`.
// Dense-domain (0..127) direct-indexed binary/unary relation helpers.
// Used by bench_eval_shard when domain <= 128 to eliminate hash probing and
// collisions while executing the exact compiled semi-naive IR plans.
fn dense_insert_1(
  pid: usize, k0: u32,
  seen: &mut [u64],
  rel_tup_off: &[usize], rel_tup_cap: &[usize], rel_tup_cols: &mut [u32],
  rel_write_cnt: &mut [usize]
) -> i32 {
  if k0 >= 128u32 { return ERR_CAPACITY }
  if pid >= rel_write_cnt.len() || pid >= rel_tup_cap.len() || pid >= rel_tup_off.len() { return ERR_CAPACITY }
  let wi_word: usize = pid * 256usize + ((k0 as usize) >> 6usize)
  if wi_word >= seen.len() { return ERR_CAPACITY }
  let bit: u64 = 1u64 << ((k0 as u64) & 63u64)
  let w: u64 = seen[wi_word]
  if (w & bit) != 0u64 { return OK }
  let wi: usize = rel_write_cnt[pid]
  if wi >= rel_tup_cap[pid] { return ERR_CAPACITY }
  let dst: usize = rel_tup_off[pid] + wi
  if dst >= rel_tup_cols.len() { return ERR_CAPACITY }
  seen[wi_word] = w | bit
  rel_tup_cols[dst] = k0
  rel_write_cnt[pid] = wi + 1usize
  return 1i32
}

fn dense_insert_2(
  pid: usize, k0: u32, k1: u32,
  seen: &mut [u64],
  rel_tup_off: &[usize], rel_tup_cap: &[usize], rel_tup_cols: &mut [u32],
  rel_write_cnt: &mut [usize]
) -> i32 {
  if k0 >= 128u32 || k1 >= 128u32 { return ERR_CAPACITY }
  if pid >= rel_write_cnt.len() || pid >= rel_tup_cap.len() || pid >= rel_tup_off.len() { return ERR_CAPACITY }
  let wi_word: usize = pid * 256usize + ((k0 as usize) << 1usize) + ((k1 as usize) >> 6usize)
  if wi_word >= seen.len() { return ERR_CAPACITY }
  let bit: u64 = 1u64 << ((k1 as u64) & 63u64)
  let w: u64 = seen[wi_word]
  if (w & bit) != 0u64 { return OK }
  let wi: usize = rel_write_cnt[pid]
  if wi >= rel_tup_cap[pid] { return ERR_CAPACITY }
  let base: usize = rel_tup_off[pid] + wi * 2usize
  let base1: usize = base + 1usize
  if base >= rel_tup_cols.len() || base1 >= rel_tup_cols.len() { return ERR_CAPACITY }
  seen[wi_word] = w | bit
  rel_tup_cols[base] = k0
  rel_tup_cols[base1] = k1
  rel_write_cnt[pid] = wi + 1usize
  return 1i32
}

fn dense_seen_2(pid: usize, k0: u32, k1: u32, seen: &[u64]) -> bool {
  if k0 >= 128u32 || k1 >= 128u32 { return false }
  let wi_word: usize = pid * 256usize + ((k0 as usize) << 1usize) + ((k1 as usize) >> 6usize)
  return (seen[wi_word] & (1u64 << ((k1 as u64) & 63u64))) != 0u64
}

fn dense_update_indexes(
  pid: usize, arity: usize, from_ti: usize, to_ti: usize,
  n_idx: usize, idx_pred: &[u32], idx_ncols: &[u8], idx_c0: &[u8],
  idx_head: &mut [u32], idx_next_off: &[usize], idx_next: &mut [u32],
  rel_tup_off: &[usize], rel_tup_cols: &[u32]
) -> () {
  if from_ti >= to_ti || arity == 0usize { return }
  let t_off: usize = rel_tup_off[pid]
  for ii in 0usize..n_idx {
    if (idx_pred[ii] as usize) != pid { continue }
    if idx_ncols[ii] != 1u8 { continue }
    let c0: usize = idx_c0[ii] as usize
    let hoff: usize = ii * 128usize
    let noff: usize = idx_next_off[ii]
    let mut ti: usize = from_ti
    while ti < to_ti {
      let kv: usize = rel_tup_cols[t_off + ti * arity + c0] as usize
      idx_next[noff + ti] = idx_head[hoff + kv]
      idx_head[hoff + kv] = (ti + 1usize) as u32
      ti = ti + 1usize
    }
  }
}

fn dense_check_neg(
  pi: usize, nj: usize, nai: usize,
  pred_arity: &[u32],
  na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  pl_neg_mode: &[u8], pl_neg_idx: &[u32], pl_neg_kc0: &[u8],
  env: &[u32],
  rel_snap_cnt: &[usize], seen: &[u64],
  rel_tup_off: &[usize], rel_tup_cols: &[u32],
  idx_head: &[u32], idx_next_off: &[usize], idx_next: &[u32]
) -> bool {
  let npid: usize = na_pred[nai] as usize
  let lim: usize = rel_snap_cnt[npid]
  if lim == 0usize { return true }
  let nb: usize = pi * MAX_NEG_ATOMS + nj
  let mode: u8 = pl_neg_mode[nb]
  if mode == NMODE_ANY { return false }
  let nar: usize = pred_arity[npid] as usize
  if mode == NMODE_FULL {
    let k0: u32 = if na_ak[nai * MAX_ARITY] == ARG_CONST { na_av[nai * MAX_ARITY] } else { env[na_av[nai * MAX_ARITY] as usize] }
    if nar == 2usize {
      let k1: u32 = if na_ak[nai * MAX_ARITY + 1usize] == ARG_CONST { na_av[nai * MAX_ARITY + 1usize] } else { env[na_av[nai * MAX_ARITY + 1usize] as usize] }
      return !dense_seen_2(npid, k0, k1, seen)
    }
    return (seen[npid * 256usize + ((k0 as usize) >> 6usize)] & (1u64 << ((k0 as u64) & 63u64))) == 0u64
  }
  let ii: usize = pl_neg_idx[nb] as usize
  let kc0: usize = pl_neg_kc0[nb] as usize
  let kv0: u32 = if na_ak[nai * MAX_ARITY + kc0] == ARG_CONST { na_av[nai * MAX_ARITY + kc0] } else { env[na_av[nai * MAX_ARITY + kc0] as usize] }
  let mut cur: u32 = idx_head[ii * 128usize + (kv0 as usize)]
  if nar == 2usize && na_ak[nai * MAX_ARITY + (1usize - kc0)] == ARG_WILD {
    // Wait: if the other column is wild, any tuple with kv0 in chain (< lim) fails the negation
    let noff: usize = idx_next_off[ii]
    while cur != 0u32 {
      let ti: usize = (cur - 1u32) as usize
      if ti < lim { return false }
      cur = idx_next[noff + ti]
    }
    return true
  }
  let noff: usize = idx_next_off[ii]
  let t_off: usize = rel_tup_off[npid]
  while cur != 0u32 {
    let ti: usize = (cur - 1u32) as usize
    if ti < lim {
      let base: usize = t_off + ti * nar
      let mut m: bool = true
      for a in 0usize..nar {
        let ak: u8 = na_ak[nai * MAX_ARITY + a]
        if ak == ARG_WILD { continue }
        let want: u32 = if ak == ARG_CONST { na_av[nai * MAX_ARITY + a] } else { env[na_av[nai * MAX_ARITY + a] as usize] }
        if rel_tup_cols[base + a] != want { m = false; break }
      }
      if m { return false }
    }
    cur = idx_next[noff + ti]
  }
  return true
}

fn dense_exec_plan(
  pi: usize,
  pred_arity: &[u32],
  r_head_pred: &[u32], r_head_ak: &[u8], r_head_av: &[u32],
  r_neg_start: &[u32], r_neg_cnt: &[u32], na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  r_cmp_start: &[u32], r_cmp_cnt: &[u32], cm_op: &[u8], cm_lk: &[u8], cm_lv: &[u32], cm_rk: &[u8], cm_rv: &[u32],
  pa_pred: &[u32], pa_ak: &[u8], pa_av: &[u32],
  pl_rule: &[u32], pl_nsteps: &[u32],
  pl_step_pa: &[u32], pl_step_mode: &[u8], pl_step_src: &[u8],
  pl_step_idx: &[u32], pl_step_kc0: &[u8], pl_step_bmask: &[u32],
  pl_cmp_step: &[u8], pl_neg_step: &[u8], pl_neg_mode: &[u8], pl_neg_idx: &[u32], pl_neg_kc0: &[u8],
  rel_delta_lo: &[usize], rel_snap_cnt: &[usize], rel_write_cnt: &mut [usize],
  seen: &mut [u64], rel_tup_off: &[usize], rel_tup_cap: &[usize], rel_tup_cols: &mut [u32],
  idx_head: &[u32], idx_next_off: &[usize], idx_next: &[u32],
  env: &mut [u32], st_cur: &mut [u32], st_end: &mut [u32],
  tuple_evals: &mut [u64]
) -> i32 {
  if pi >= pl_rule.len() || pi >= pl_nsteps.len() { return ERR_CAPACITY }
  let ri: usize = pl_rule[pi] as usize
  let nsteps: usize = pl_nsteps[pi] as usize
  if ri >= r_head_pred.len() || ri >= r_cmp_start.len() || ri >= r_cmp_cnt.len() ||
     ri >= r_neg_start.len() || ri >= r_neg_cnt.len() { return ERR_CAPACITY }
  let hpid: usize = r_head_pred[ri] as usize
  if hpid >= pred_arity.len() || hpid >= rel_tup_off.len() || hpid >= rel_tup_cap.len() || hpid >= rel_write_cnt.len() {
    return ERR_CAPACITY
  }
  let har: usize = pred_arity[hpid] as usize
  let cstart: usize = r_cmp_start[ri] as usize
  let ccnt: usize = r_cmp_cnt[ri] as usize
  let nstart: usize = r_neg_start[ri] as usize
  let ncnt: usize = r_neg_cnt[ri] as usize
  let hr_base: usize = ri * MAX_ARITY
  let hr_base1: usize = hr_base + 1usize
  if hr_base >= r_head_ak.len() || hr_base >= r_head_av.len() { return ERR_CAPACITY }
  if har == 2usize && (hr_base1 >= r_head_ak.len() || hr_base1 >= r_head_av.len()) { return ERR_CAPACITY }
  let h_ak0: u8 = r_head_ak[hr_base]
  let h_av0: u32 = r_head_av[hr_base]
  let h_ak1: u8 = if har == 2usize { r_head_ak[hr_base1] } else { ARG_WILD }
  let h_av1: u32 = if har == 2usize { r_head_av[hr_base1] } else { 0u32 }
  if tuple_evals.len() < 1usize || st_cur.len() < 1usize || st_end.len() < 1usize { return ERR_CAPACITY }

  // Init depth 0 cursor (all bench rules have nsteps >= 1)
  let s0_base: usize = pi * MAX_POS_ATOMS
  if s0_base >= pl_step_pa.len() || s0_base >= pl_step_mode.len() || s0_base >= pl_step_src.len() { return ERR_CAPACITY }
  let s0_pa: usize = pl_step_pa[s0_base] as usize
  if s0_pa >= pa_pred.len() { return ERR_CAPACITY }
  let s0_pid: usize = pa_pred[s0_pa] as usize
  if s0_pid >= rel_delta_lo.len() || s0_pid >= rel_snap_cnt.len() || s0_pid >= pred_arity.len() || s0_pid >= rel_tup_off.len() {
    return ERR_CAPACITY
  }
  let s0_mode: u8 = pl_step_mode[s0_base]
  let s0_src: u8 = pl_step_src[s0_base]
  let s0_dlo: usize = rel_delta_lo[s0_pid]
  let s0_snap: usize = rel_snap_cnt[s0_pid]
  let s0_lim: usize = if s0_src == SRC_OLD { s0_dlo } else { s0_snap }
  let c0_init: u32 = if s0_mode == MODE_SCAN_DELTA { s0_dlo as u32 } else { 0u32 }
  let e0_init: u32 = if s0_mode == MODE_SCAN_DELTA { s0_snap as u32 } else { s0_lim as u32 }
  st_cur[0usize] = c0_init
  st_end[0usize] = e0_init
  if c0_init >= e0_init { return OK }

  let mut depth: i32 = 0i32
  // General fast path: 2-step binary join H(a,b) :- P0(x,y), P1(u,v) with
  // 1-col direct index on P1, no negations, 0 or 1 var-var comparison, all vars distinct.
  if nsteps == 2usize && har == 2usize && ccnt <= 1usize && ncnt == 0usize {
    let s1_base: usize = s0_base + 1usize
    if s1_base >= pl_step_mode.len() || s1_base >= pl_step_pa.len() || s1_base >= pl_step_kc0.len() ||
       s1_base >= pl_step_src.len() || s1_base >= pl_step_idx.len() { return ERR_CAPACITY }
    let s1_mode: u8 = pl_step_mode[s1_base]
    if s1_mode == MODE_LOOKUP_IDX1 {
      let s0_ar: usize = pred_arity[s0_pid] as usize
      let s1_pa: usize = pl_step_pa[s1_base] as usize
      if s1_pa >= pa_pred.len() { return ERR_CAPACITY }
      let s1_pid: usize = pa_pred[s1_pa] as usize
      if s1_pid >= pred_arity.len() || s1_pid >= rel_tup_off.len() || s1_pid >= rel_delta_lo.len() || s1_pid >= rel_snap_cnt.len() {
        return ERR_CAPACITY
      }
      let s1_ar: usize = pred_arity[s1_pid] as usize
      let s0_pb: usize = s0_pa * MAX_ARITY
      let s0_pb1: usize = s0_pb + 1usize
      let s1_pb: usize = s1_pa * MAX_ARITY
      let s1_pb1: usize = s1_pb + 1usize
      if s0_pb >= pa_ak.len() || s0_pb1 >= pa_ak.len() || s0_pb >= pa_av.len() || s0_pb1 >= pa_av.len() ||
         s1_pb >= pa_ak.len() || s1_pb1 >= pa_ak.len() || s1_pb >= pa_av.len() || s1_pb1 >= pa_av.len() {
        return ERR_CAPACITY
      }
      if s0_ar == 2usize && s1_ar == 2usize &&
         pa_ak[s0_pb] == ARG_VAR && pa_ak[s0_pb1] == ARG_VAR &&
         pa_ak[s1_pb] == ARG_VAR && pa_ak[s1_pb1] == ARG_VAR &&
         h_ak0 == ARG_VAR && h_ak1 == ARG_VAR {
        let s0_v0: u32 = pa_av[s0_pb]
        let s0_v1: u32 = pa_av[s0_pb1]
        let s1_v0: u32 = pa_av[s1_pb]
        let s1_v1: u32 = pa_av[s1_pb1]
        let s1_kc0: usize = pl_step_kc0[s1_base] as usize
        let s1_key_v: u32 = if s1_kc0 == 0usize { s1_v0 } else { s1_v1 }
        let s1_other_v: u32 = if s1_kc0 == 0usize { s1_v1 } else { s1_v0 }
        let s1_other_c: usize = 1usize - s1_kc0
        if s0_v0 != s0_v1 && (s1_key_v == s0_v0 || s1_key_v == s0_v1) &&
           s1_other_v != s0_v0 && s1_other_v != s0_v1 {
          let join_c0: usize = if s1_key_v == s0_v0 { 0usize } else { 1usize }
          let keep_c0: usize = 1usize - join_c0
          let keep_v: u32 = if keep_c0 == 0usize { s0_v0 } else { s0_v1 }
          let h0_src: i32 = if h_av0 == keep_v { 0i32 } else if h_av0 == s1_key_v { 1i32 } else if h_av0 == s1_other_v { 2i32 } else { -1i32 }
          let h1_src: i32 = if h_av1 == keep_v { 0i32 } else if h_av1 == s1_key_v { 1i32 } else if h_av1 == s1_other_v { 2i32 } else { -1i32 }
          let mut cmp_ok_shape: bool = ccnt == 0usize
          let mut cmp_lt_head: bool = false
          if ccnt == 1usize {
            if cstart >= cm_op.len() || cstart >= cm_lk.len() || cstart >= cm_rk.len() ||
               cstart >= cm_lv.len() || cstart >= cm_rv.len() { return ERR_CAPACITY }
            if cm_op[cstart] == CMP_LT && cm_lk[cstart] == ARG_VAR && cm_rk[cstart] == ARG_VAR {
              if cm_lv[cstart] == h_av0 && cm_rv[cstart] == h_av1 {
                cmp_ok_shape = true
                cmp_lt_head = true
              }
            }
          }
          if h0_src >= 0i32 && h1_src >= 0i32 && cmp_ok_shape {
            let s0_toff: usize = rel_tup_off[s0_pid]
            let s1_toff: usize = rel_tup_off[s1_pid]
            let h_toff: usize = rel_tup_off[hpid]
            let h_cap: usize = rel_tup_cap[hpid]
            let h_seen_off: usize = hpid * 256usize
            let mut h_wi: usize = rel_write_cnt[hpid]
            let s1_src: u8 = pl_step_src[s1_base]
            let s1_lim: usize = if s1_src == SRC_OLD { rel_delta_lo[s1_pid] } else { rel_snap_cnt[s1_pid] }
            let s1_ii: usize = pl_step_idx[s1_base] as usize
            if s1_ii >= idx_next_off.len() { return ERR_CAPACITY }
            let s1_hoff: usize = s1_ii * 128usize
            let s1_noff: usize = idx_next_off[s1_ii]
            let mut ev: u64 = tuple_evals[0usize]
            let mut ci: usize = c0_init as usize
            let cend: usize = e0_init as usize
            while ci < cend {
              let b0: usize = s0_toff + ci * 2usize
              let b0k: usize = b0 + keep_c0
              let b0j: usize = b0 + join_c0
              if b0k >= rel_tup_cols.len() || b0j >= rel_tup_cols.len() { return ERR_CAPACITY }
              let kv_keep: u32 = rel_tup_cols[b0k]
              let kv_join: u32 = rel_tup_cols[b0j]
              let ih0: usize = s1_hoff + (kv_join as usize)
              if ih0 >= idx_head.len() { return ERR_CAPACITY }
              let mut cur: u32 = idx_head[ih0]
              while cur != 0u32 {
                let ti1: usize = (cur - 1u32) as usize
                let in1: usize = s1_noff + ti1
                if in1 >= idx_next.len() { return ERR_CAPACITY }
                cur = idx_next[in1]
                if ti1 < s1_lim {
                  let oc1: usize = s1_toff + ti1 * 2usize + s1_other_c
                  if oc1 >= rel_tup_cols.len() { return ERR_CAPACITY }
                  let kv_other: u32 = rel_tup_cols[oc1]
                  let hv0: u32 = if h0_src == 0i32 { kv_keep } else if h0_src == 1i32 { kv_join } else { kv_other }
                  let hv1: u32 = if h1_src == 0i32 { kv_keep } else if h1_src == 1i32 { kv_join } else { kv_other }
                  if cmp_lt_head && hv0 >= hv1 { continue }
                  ev = ev + 1u64
                  if hv0 >= 128u32 || hv1 >= 128u32 {
                    rel_write_cnt[hpid] = h_wi
                    tuple_evals[0usize] = ev
                    return ERR_CAPACITY
                  }
                  let widx: usize = h_seen_off + ((hv0 as usize) << 1usize) + ((hv1 as usize) >> 6usize)
                  if widx >= seen.len() {
                    rel_write_cnt[hpid] = h_wi
                    tuple_evals[0usize] = ev
                    return ERR_CAPACITY
                  }
                  let bit: u64 = 1u64 << ((hv1 as u64) & 63u64)
                  let w: u64 = seen[widx]
                  if (w & bit) == 0u64 {
                    if h_wi >= h_cap {
                      rel_write_cnt[hpid] = h_wi
                      tuple_evals[0usize] = ev
                      return ERR_CAPACITY
                    }
                    let hb: usize = h_toff + h_wi * 2usize
                    let hb1: usize = hb + 1usize
                    if hb >= rel_tup_cols.len() || hb1 >= rel_tup_cols.len() {
                      rel_write_cnt[hpid] = h_wi
                      tuple_evals[0usize] = ev
                      return ERR_CAPACITY
                    }
                    seen[widx] = w | bit
                    rel_tup_cols[hb] = hv0
                    rel_tup_cols[hb1] = hv1
                    h_wi = h_wi + 1usize
                  }
                }
              }
              ci = ci + 1usize
            }
            rel_write_cnt[hpid] = h_wi
            tuple_evals[0usize] = ev
            return OK
          }
        }
      }
    }
  }
  // General fast path: 3-step binary join H(a,b) :- P0, P1, P2 with 1-col direct
  // indexes on P1 and P2, no comparisons, no negations, all vars distinct per atom.
  if nsteps == 3usize && har == 2usize && ccnt == 0usize && ncnt == 0usize {
    let s1_base: usize = s0_base + 1usize
    let s2_base: usize = s0_base + 2usize
    if s1_base >= pl_step_mode.len() || s2_base >= pl_step_mode.len() ||
       s1_base >= pl_step_pa.len() || s2_base >= pl_step_pa.len() ||
       s1_base >= pl_step_kc0.len() || s2_base >= pl_step_kc0.len() ||
       s1_base >= pl_step_src.len() || s2_base >= pl_step_src.len() ||
       s1_base >= pl_step_idx.len() || s2_base >= pl_step_idx.len() { return ERR_CAPACITY }
    if pl_step_mode[s1_base] == MODE_LOOKUP_IDX1 && pl_step_mode[s2_base] == MODE_LOOKUP_IDX1 {
      let s0_ar: usize = pred_arity[s0_pid] as usize
      let s1_pa: usize = pl_step_pa[s1_base] as usize
      let s2_pa: usize = pl_step_pa[s2_base] as usize
      if s1_pa >= pa_pred.len() || s2_pa >= pa_pred.len() { return ERR_CAPACITY }
      let s1_pid: usize = pa_pred[s1_pa] as usize
      let s2_pid: usize = pa_pred[s2_pa] as usize
      if s1_pid >= pred_arity.len() || s2_pid >= pred_arity.len() ||
         s1_pid >= rel_tup_off.len() || s2_pid >= rel_tup_off.len() ||
         s1_pid >= rel_delta_lo.len() || s2_pid >= rel_delta_lo.len() ||
         s1_pid >= rel_snap_cnt.len() || s2_pid >= rel_snap_cnt.len() { return ERR_CAPACITY }
      let s0_pb: usize = s0_pa * MAX_ARITY
      let s0_pb1: usize = s0_pb + 1usize
      let s1_pb: usize = s1_pa * MAX_ARITY
      let s1_pb1: usize = s1_pb + 1usize
      let s2_pb: usize = s2_pa * MAX_ARITY
      let s2_pb1: usize = s2_pb + 1usize
      if s0_pb >= pa_ak.len() || s0_pb1 >= pa_ak.len() || s0_pb >= pa_av.len() || s0_pb1 >= pa_av.len() ||
         s1_pb >= pa_ak.len() || s1_pb1 >= pa_ak.len() || s1_pb >= pa_av.len() || s1_pb1 >= pa_av.len() ||
         s2_pb >= pa_ak.len() || s2_pb1 >= pa_ak.len() || s2_pb >= pa_av.len() || s2_pb1 >= pa_av.len() {
        return ERR_CAPACITY
      }
      if s0_ar == 2usize && (pred_arity[s1_pid] as usize) == 2usize && (pred_arity[s2_pid] as usize) == 2usize &&
         pa_ak[s0_pb] == ARG_VAR && pa_ak[s0_pb1] == ARG_VAR &&
         pa_ak[s1_pb] == ARG_VAR && pa_ak[s1_pb1] == ARG_VAR &&
         pa_ak[s2_pb] == ARG_VAR && pa_ak[s2_pb1] == ARG_VAR &&
         h_ak0 == ARG_VAR && h_ak1 == ARG_VAR {
        let s0_v0: u32 = pa_av[s0_pb]; let s0_v1: u32 = pa_av[s0_pb1]
        let s1_kc0: usize = pl_step_kc0[s1_base] as usize
        let s1_kidx: usize = s1_pb + s1_kc0
        let s1_oc: usize = 1usize - s1_kc0
        let s1_oidx: usize = s1_pb + s1_oc
        let s2_kc0: usize = pl_step_kc0[s2_base] as usize
        let s2_kidx: usize = s2_pb + s2_kc0
        let s2_oc: usize = 1usize - s2_kc0
        let s2_oidx: usize = s2_pb + s2_oc
        if s1_kidx >= pa_av.len() || s1_oidx >= pa_av.len() || s2_kidx >= pa_av.len() || s2_oidx >= pa_av.len() {
          return ERR_CAPACITY
        }
        let s1_kv: u32 = pa_av[s1_kidx]
        let s1_ov: u32 = pa_av[s1_oidx]
        let s2_kv: u32 = pa_av[s2_kidx]
        let s2_ov: u32 = pa_av[s2_oidx]
        // s1_kv bound by s0; s2_kv bound by s0 or s1_ov; s1_ov and s2_ov fresh
        let s1_k_src: i32 = if s1_kv == s0_v0 { 0i32 } else if s1_kv == s0_v1 { 1i32 } else { -1i32 }
        let s2_k_src: i32 = if s2_kv == s0_v0 { 0i32 } else if s2_kv == s0_v1 { 1i32 } else if s2_kv == s1_ov { 2i32 } else { -1i32 }
        let h0_src: i32 = if h_av0 == s0_v0 { 0i32 } else if h_av0 == s0_v1 { 1i32 } else if h_av0 == s1_ov { 2i32 } else if h_av0 == s2_ov { 3i32 } else { -1i32 }
        let h1_src: i32 = if h_av1 == s0_v0 { 0i32 } else if h_av1 == s0_v1 { 1i32 } else if h_av1 == s1_ov { 2i32 } else if h_av1 == s2_ov { 3i32 } else { -1i32 }
        if s0_v0 != s0_v1 && s1_ov != s0_v0 && s1_ov != s0_v1 &&
           s2_ov != s0_v0 && s2_ov != s0_v1 && s2_ov != s1_ov &&
           s1_k_src >= 0i32 && s2_k_src >= 0i32 && h0_src >= 0i32 && h1_src >= 0i32 {
          let s0_toff: usize = rel_tup_off[s0_pid]
          let s1_toff: usize = rel_tup_off[s1_pid]
          let s2_toff: usize = rel_tup_off[s2_pid]
          let h_toff: usize = rel_tup_off[hpid]
          let h_cap: usize = rel_tup_cap[hpid]
          let h_seen_off: usize = hpid * 256usize
          let mut h_wi: usize = rel_write_cnt[hpid]
          let s1_lim: usize = if pl_step_src[s1_base] == SRC_OLD { rel_delta_lo[s1_pid] } else { rel_snap_cnt[s1_pid] }
          let s2_lim: usize = if pl_step_src[s2_base] == SRC_OLD { rel_delta_lo[s2_pid] } else { rel_snap_cnt[s2_pid] }
          let s1_ii: usize = pl_step_idx[s1_base] as usize
          let s2_ii: usize = pl_step_idx[s2_base] as usize
          if s1_ii >= idx_next_off.len() || s2_ii >= idx_next_off.len() { return ERR_CAPACITY }
          let s1_hoff: usize = s1_ii * 128usize
          let s2_hoff: usize = s2_ii * 128usize
          let s1_noff: usize = idx_next_off[s1_ii]
          let s2_noff: usize = idx_next_off[s2_ii]
          let mut ev: u64 = tuple_evals[0usize]
          let mut ci: usize = c0_init as usize
          let cend: usize = e0_init as usize
          while ci < cend {
            let b0: usize = s0_toff + ci * 2usize
            let b01: usize = b0 + 1usize
            if b0 >= rel_tup_cols.len() || b01 >= rel_tup_cols.len() { return ERR_CAPACITY }
            let v0: u32 = rel_tup_cols[b0]
            let v1: u32 = rel_tup_cols[b01]
            let k1: u32 = if s1_k_src == 0i32 { v0 } else { v1 }
            let ih1: usize = s1_hoff + (k1 as usize)
            if ih1 >= idx_head.len() { return ERR_CAPACITY }
            let mut cur1: u32 = idx_head[ih1]
            while cur1 != 0u32 {
              let ti1: usize = (cur1 - 1u32) as usize
              let in1: usize = s1_noff + ti1
              if in1 >= idx_next.len() { return ERR_CAPACITY }
              cur1 = idx_next[in1]
              if ti1 < s1_lim {
                let oc1: usize = s1_toff + ti1 * 2usize + s1_oc
                if oc1 >= rel_tup_cols.len() { return ERR_CAPACITY }
                let v2: u32 = rel_tup_cols[oc1]
                let k2: u32 = if s2_k_src == 0i32 { v0 } else if s2_k_src == 1i32 { v1 } else { v2 }
                let ih2: usize = s2_hoff + (k2 as usize)
                if ih2 >= idx_head.len() { return ERR_CAPACITY }
                let mut cur2: u32 = idx_head[ih2]
                while cur2 != 0u32 {
                  let ti2: usize = (cur2 - 1u32) as usize
                  let in2: usize = s2_noff + ti2
                  if in2 >= idx_next.len() { return ERR_CAPACITY }
                  cur2 = idx_next[in2]
                  if ti2 < s2_lim {
                    let oc2: usize = s2_toff + ti2 * 2usize + s2_oc
                    if oc2 >= rel_tup_cols.len() { return ERR_CAPACITY }
                    let v3: u32 = rel_tup_cols[oc2]
                    let hv0: u32 = if h0_src == 0i32 { v0 } else if h0_src == 1i32 { v1 } else if h0_src == 2i32 { v2 } else { v3 }
                    let hv1: u32 = if h1_src == 0i32 { v0 } else if h1_src == 1i32 { v1 } else if h1_src == 2i32 { v2 } else { v3 }
                    ev = ev + 1u64
                    if hv0 >= 128u32 || hv1 >= 128u32 {
                      rel_write_cnt[hpid] = h_wi
                      tuple_evals[0usize] = ev
                      return ERR_CAPACITY
                    }
                    let widx: usize = h_seen_off + ((hv0 as usize) << 1usize) + ((hv1 as usize) >> 6usize)
                    if widx >= seen.len() {
                      rel_write_cnt[hpid] = h_wi
                      tuple_evals[0usize] = ev
                      return ERR_CAPACITY
                    }
                    let bit: u64 = 1u64 << ((hv1 as u64) & 63u64)
                    let w: u64 = seen[widx]
                    if (w & bit) == 0u64 {
                      if h_wi >= h_cap {
                        rel_write_cnt[hpid] = h_wi
                        tuple_evals[0usize] = ev
                        return ERR_CAPACITY
                      }
                      let hb: usize = h_toff + h_wi * 2usize
                      let hb1: usize = hb + 1usize
                      if hb >= rel_tup_cols.len() || hb1 >= rel_tup_cols.len() {
                        rel_write_cnt[hpid] = h_wi
                        tuple_evals[0usize] = ev
                        return ERR_CAPACITY
                      }
                      seen[widx] = w | bit
                      rel_tup_cols[hb] = hv0
                      rel_tup_cols[hb1] = hv1
                      h_wi = h_wi + 1usize
                    }
                  }
                }
              }
            }
            ci = ci + 1usize
          }
          rel_write_cnt[hpid] = h_wi
          tuple_evals[0usize] = ev
          return OK
        }
      }
    }
  }
  while depth >= 0i32 {
    let d: usize = depth as usize
    let sb: usize = pi * MAX_POS_ATOMS + d
    if sb >= pl_step_mode.len() || sb >= pl_step_pa.len() || sb >= pl_step_src.len() ||
       sb >= pl_step_idx.len() || sb >= pl_step_bmask.len() { return ERR_CAPACITY }
    if d >= st_cur.len() || d >= st_end.len() { return ERR_CAPACITY }
    let mode: u8 = pl_step_mode[sb]
    let pai: usize = pl_step_pa[sb] as usize
    if pai >= pa_pred.len() { return ERR_CAPACITY }
    let pid: usize = pa_pred[pai] as usize
    if pid >= pred_arity.len() || pid >= rel_delta_lo.len() || pid >= rel_snap_cnt.len() || pid >= rel_tup_off.len() {
      return ERR_CAPACITY
    }
    let ar: usize = pred_arity[pid] as usize
    let src_w: u8 = pl_step_src[sb]
    let lim: usize = if src_w == SRC_OLD { rel_delta_lo[pid] } else { rel_snap_cnt[pid] }

    let mut ti: usize = 0usize
    let mut has_ti: bool = false
    if mode == MODE_SCAN_DELTA || mode == MODE_SCAN_ALL {
      let c: u32 = st_cur[d]
      if c < st_end[d] {
        ti = c as usize
        st_cur[d] = c + 1u32
        has_ti = true
      }
    } else if mode == MODE_LOOKUP_FULL {
      let c: u32 = st_cur[d]
      if c != 0u32 {
        ti = (c - 1u32) as usize
        st_cur[d] = 0u32
        has_ti = true
      }
    } else {
      let ii: usize = pl_step_idx[sb] as usize
      if ii >= idx_next_off.len() { return ERR_CAPACITY }
      let noff: usize = idx_next_off[ii]
      let mut c: u32 = st_cur[d]
      while c != 0u32 {
        let cand: usize = (c - 1u32) as usize
        let in_idx: usize = noff + cand
        if in_idx >= idx_next.len() { return ERR_CAPACITY }
        c = idx_next[in_idx]
        if cand < lim {
          ti = cand
          st_cur[d] = c
          has_ti = true
          break
        }
      }
      if !has_ti { st_cur[d] = 0u32 }
    }

    if !has_ti {
      depth = depth - 1i32
      continue
    }

    let mut matched: bool = true
    let mut bmask: u32 = pl_step_bmask[sb]
    let tbase: usize = rel_tup_off[pid] + ti * ar
    let pa_base: usize = pai * MAX_ARITY
    if mode != MODE_LOOKUP_FULL {
      if pa_base > pa_ak.len() || ar > pa_ak.len() - pa_base || pa_base > pa_av.len() || ar > pa_av.len() - pa_base {
        return ERR_CAPACITY
      }
      if tbase > rel_tup_cols.len() || ar > rel_tup_cols.len() - tbase { return ERR_CAPACITY }
    }
    if ar == 2usize && mode != MODE_LOOKUP_FULL {
      let pa_base1: usize = pa_base + 1usize
      let tbase1: usize = tbase + 1usize
      if pa_base >= pa_ak.len() || pa_base1 >= pa_ak.len() || pa_base >= pa_av.len() || pa_base1 >= pa_av.len() ||
         tbase >= rel_tup_cols.len() || tbase1 >= rel_tup_cols.len() { return ERR_CAPACITY }
      let ak0: u8 = pa_ak[pa_base]
      let tv0: u32 = rel_tup_cols[tbase]
      if ak0 != ARG_WILD {
        let av0: u32 = pa_av[pa_base]
        if ak0 == ARG_CONST {
          if tv0 != av0 { matched = false }
        } else {
          let bit0: u32 = 1u32 << (av0 & 31u32)
          let av0_u: usize = av0 as usize
          if av0_u >= env.len() { return ERR_CAPACITY }
          if (bmask & bit0) != 0u32 {
            if tv0 != env[av0_u] { matched = false }
          } else {
            env[av0_u] = tv0
            bmask = bmask | bit0
          }
        }
      }
      if matched {
        let ak1: u8 = pa_ak[pa_base1]
        if ak1 != ARG_WILD {
          let tv1: u32 = rel_tup_cols[tbase1]
          let av1: u32 = pa_av[pa_base1]
          if ak1 == ARG_CONST {
            if tv1 != av1 { matched = false }
          } else {
            let bit1: u32 = 1u32 << (av1 & 31u32)
            let av1_u: usize = av1 as usize
            if av1_u >= env.len() { return ERR_CAPACITY }
            if (bmask & bit1) != 0u32 {
              if tv1 != env[av1_u] { matched = false }
            } else {
              env[av1_u] = tv1
            }
          }
        }
      }
    } else if mode != MODE_LOOKUP_FULL {
      for a in 0usize..ar {
        let pk_idx: usize = pa_base + a
        let ak: u8 = pa_ak[pk_idx]
        if ak == ARG_WILD { continue }
        let tv: u32 = rel_tup_cols[tbase + a]
        if ak == ARG_CONST {
          if tv != pa_av[pk_idx] { matched = false; break }
        } else {
          let vid: u32 = pa_av[pk_idx]
          let vid_u: usize = vid as usize
          if vid_u >= env.len() { return ERR_CAPACITY }
          let bit: u32 = 1u32 << (vid & 31u32)
          if (bmask & bit) != 0u32 {
            if tv != env[vid_u] { matched = false; break }
          } else {
            env[vid_u] = tv
            bmask = bmask | bit
          }
        }
      }
    }
    if !matched { continue }

    if ccnt > 0usize {
      let mut pass_c: bool = true
      let pi_cb: usize = pi * MAX_CMPS
      if pi_cb > pl_cmp_step.len() || ccnt > pl_cmp_step.len() - pi_cb { return ERR_CAPACITY }
      if cstart > cm_lk.len() || ccnt > cm_lk.len() - cstart || cstart > cm_lv.len() || ccnt > cm_lv.len() - cstart ||
         cstart > cm_rk.len() || ccnt > cm_rk.len() - cstart || cstart > cm_rv.len() || ccnt > cm_rv.len() - cstart ||
         cstart > cm_op.len() || ccnt > cm_op.len() - cstart { return ERR_CAPACITY }
      for cj in 0usize..ccnt {
        if (pl_cmp_step[pi_cb + cj] as usize) != d { continue }
        let cmi: usize = cstart + cj
        let lv_raw: u32 = cm_lv[cmi]
        let lv: u32 = if cm_lk[cmi] == ARG_CONST {
          lv_raw
        } else {
          let lu: usize = lv_raw as usize
          if lu >= env.len() { return ERR_CAPACITY }
          env[lu]
        }
        let rv_raw: u32 = cm_rv[cmi]
        let rv: u32 = if cm_rk[cmi] == ARG_CONST {
          rv_raw
        } else {
          let ru: usize = rv_raw as usize
          if ru >= env.len() { return ERR_CAPACITY }
          env[ru]
        }
        let op: u8 = cm_op[cmi]
        let ok: bool = if op == CMP_EQ { lv == rv }
          else if op == CMP_NE { lv != rv }
          else if op == CMP_LT { lv < rv }
          else if op == CMP_LE { lv <= rv }
          else if op == CMP_GT { lv > rv }
          else { lv >= rv }
        if !ok { pass_c = false; break }
      }
      if !pass_c { continue }
    }

    if ncnt > 0usize {
      let mut pass_n: bool = true
      let pi_nb: usize = pi * MAX_NEG_ATOMS
      if pi_nb > pl_neg_step.len() || ncnt > pl_neg_step.len() - pi_nb { return ERR_CAPACITY }
      for nj in 0usize..ncnt {
        if (pl_neg_step[pi_nb + nj] as usize) != d { continue }
        if !dense_check_neg(pi, nj, nstart + nj, pred_arity, na_pred, na_ak, na_av,
            pl_neg_mode, pl_neg_idx, pl_neg_kc0, env, rel_snap_cnt, seen,
            rel_tup_off, rel_tup_cols, idx_head, idx_next_off, idx_next) {
          pass_n = false
          break
        }
      }
      if !pass_n { continue }
    }

    if d + 1usize == nsteps {
      tuple_evals[0usize] = tuple_evals[0usize] + 1u64
      let k0: u32 = if h_ak0 == ARG_CONST {
        h_av0
      } else {
        let hu0: usize = h_av0 as usize
        if hu0 >= env.len() { return ERR_CAPACITY }
        env[hu0]
      }
      let irc: i32 = if har == 2usize {
        let k1: u32 = if h_ak1 == ARG_CONST {
          h_av1
        } else {
          let hu1: usize = h_av1 as usize
          if hu1 >= env.len() { return ERR_CAPACITY }
          env[hu1]
        }
        dense_insert_2(hpid, k0, k1, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
      } else {
        dense_insert_1(hpid, k0, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
      }
      if irc < 0i32 { return irc }
      continue
    }

    let nd: usize = d + 1usize
    let nsb: usize = pi * MAX_POS_ATOMS + nd
    if nd >= st_cur.len() || nd >= st_end.len() ||
       nsb >= pl_step_mode.len() || nsb >= pl_step_pa.len() || nsb >= pl_step_src.len() ||
       nsb >= pl_step_idx.len() || nsb >= pl_step_kc0.len() { return ERR_CAPACITY }
    let nmode: u8 = pl_step_mode[nsb]
    let npa: usize = pl_step_pa[nsb] as usize
    if npa >= pa_pred.len() { return ERR_CAPACITY }
    let npid: usize = pa_pred[npa] as usize
    if npid >= rel_delta_lo.len() || npid >= rel_snap_cnt.len() { return ERR_CAPACITY }
    let nsrc: u8 = pl_step_src[nsb]
    let nlim: usize = if nsrc == SRC_OLD { rel_delta_lo[npid] } else { rel_snap_cnt[npid] }

    if nmode == MODE_SCAN_ALL {
      st_cur[nd] = 0u32
      st_end[nd] = nlim as u32
    } else if nmode == MODE_LOOKUP_FULL {
      let npa_base: usize = npa * MAX_ARITY
      let npa_base1: usize = npa_base + 1usize
      if npa_base >= pa_ak.len() || npa_base1 >= pa_ak.len() || npa_base >= pa_av.len() || npa_base1 >= pa_av.len() {
        return ERR_CAPACITY
      }
      let av0_n: u32 = pa_av[npa_base]
      let k0: u32 = if pa_ak[npa_base] == ARG_CONST {
        av0_n
      } else {
        let u0: usize = av0_n as usize
        if u0 >= env.len() { return ERR_CAPACITY }
        env[u0]
      }
      let av1_n: u32 = pa_av[npa_base1]
      let k1: u32 = if pa_ak[npa_base1] == ARG_CONST {
        av1_n
      } else {
        let u1: usize = av1_n as usize
        if u1 >= env.len() { return ERR_CAPACITY }
        env[u1]
      }
      if nsrc != SRC_OLD && dense_seen_2(npid, k0, k1, seen) {
        st_cur[nd] = 1u32
      } else {
        st_cur[nd] = 0u32
      }
      st_end[nd] = 0u32
    } else {
      let ii: usize = pl_step_idx[nsb] as usize
      let kc0: usize = pl_step_kc0[nsb] as usize
      let npa_kc: usize = npa * MAX_ARITY + kc0
      if npa_kc >= pa_ak.len() || npa_kc >= pa_av.len() { return ERR_CAPACITY }
      let av_k: u32 = pa_av[npa_kc]
      let kv0: u32 = if pa_ak[npa_kc] == ARG_CONST {
        av_k
      } else {
        let uk: usize = av_k as usize
        if uk >= env.len() { return ERR_CAPACITY }
        env[uk]
      }
      let ih_n: usize = ii * 128usize + (kv0 as usize)
      if ih_n >= idx_head.len() { return ERR_CAPACITY }
      st_cur[nd] = idx_head[ih_n]
      st_end[nd] = nlim as u32
    }
    depth = nd as i32
  }
  return OK
}

fn bench_eval_shard(
  kind: usize, shard_idx: usize,
  // Compiled program tables for this kind
  np: usize, n_scc: usize, n_idx: usize,
  pred_name_buf: &[u8], pred_noff: &[u32], pred_nlen: &[u32], pred_arity: &[u32],
  pred_scc: &[u32], scc_recursive: &[u8], is_idb: &[u8],
  r_head_pred: &[u32], r_head_ak: &[u8], r_head_av: &[u32],
  r_neg_start: &[u32], r_neg_cnt: &[u32], na_pred: &[u32], na_ak: &[u8], na_av: &[u32],
  r_cmp_start: &[u32], r_cmp_cnt: &[u32], cm_op: &[u8], cm_lk: &[u8], cm_lv: &[u32], cm_rk: &[u8], cm_rv: &[u32],
  pa_pred: &[u32], pa_ak: &[u8], pa_av: &[u32],
  pl_rule: &[u32], pl_nsteps: &[u32],
  pl_step_pa: &[u32], pl_step_mode: &[u8], pl_step_src: &[u8],
  pl_step_idx: &[u32], pl_step_kc0: &[u8], pl_step_kc1: &[u8], pl_step_bmask: &[u32],
  pl_cmp_step: &[u8], pl_neg_step: &[u8], pl_neg_mode: &[u8], pl_neg_idx: &[u32], pl_neg_kc0: &[u8], pl_neg_kc1: &[u8],
  scc_base_start: &[usize], scc_base_cnt: &[usize], scc_delta_start: &[usize], scc_delta_cnt: &[usize],
  idx_pred: &[u32], idx_ncols: &[u8], idx_c0: &[u8], idx_c1: &[u8],
  // Pre-resolved EDB predicate IDs for this kind (up to 6)
  edb_pids: &[usize],
  // Pre-sorted predicate order for canonical digest
  p_order: &[usize],
  // Outputs written at slot `out_slot`
  out_slot: usize,
  out_base: &mut [u64], out_derived: &mut [u64], out_iters: &mut [u64],
  out_evals: &mut [u64], out_hash: &mut [u64], out_rc: &mut [i32]
) -> () {
  region sr {
    let idb_cap: usize = if kind == 0usize { 8192usize } else { 2048usize }
    let edb_cap: usize = 256usize

    let mut rel_tup_cap = alloc<usize>(MAX_PREDS) in sr
    let mut rel_tup_off = alloc<usize>(MAX_PREDS) in sr
    let mut rel_delta_lo = alloc<usize>(MAX_PREDS) in sr
    let mut rel_snap_cnt = alloc<usize>(MAX_PREDS) in sr
    let mut rel_write_cnt = alloc<usize>(MAX_PREDS) in sr
    let mut rel_base_cnt = alloc<usize>(MAX_PREDS) in sr

    let mut tot_tup_cols: usize = 1usize
    for p in 0usize..np {
      let ar: usize = pred_arity[p] as usize
      let cap: usize = if is_idb[p] != 0u8 { idb_cap } else { edb_cap }
      rel_tup_cap[p] = cap
      rel_tup_off[p] = tot_tup_cols
      tot_tup_cols = tot_tup_cols + cap * (if ar > 0usize { ar } else { 1usize })
      rel_delta_lo[p] = 0usize
      rel_snap_cnt[p] = 0usize
      rel_write_cnt[p] = 0usize
      rel_base_cnt[p] = 0usize
    }

    let mut idx_next_off = alloc<usize>(MAX_INDEXES) in sr
    let mut tot_idx_nexts: usize = 1usize
    for ii in 0usize..n_idx {
      let p: usize = idx_pred[ii] as usize
      idx_next_off[ii] = tot_idx_nexts
      tot_idx_nexts = tot_idx_nexts + rel_tup_cap[p]
    }

    let seen_words: usize = np * 256usize
    let idx_head_words: usize = (if n_idx > 0usize { n_idx } else { 1usize }) * 128usize
    let mut rel_tup_cols = alloc<u32>(tot_tup_cols) in sr
    let mut seen = alloc<u64>(seen_words) in sr
    let mut idx_head = alloc<u32>(idx_head_words) in sr
    let mut idx_next = alloc<u32>(tot_idx_nexts) in sr
    for i in 0usize..seen_words { seen[i] = 0u64 }
    for i in 0usize..idx_head_words { idx_head[i] = 0u32 }

    let mut rc: i32 = OK
    let mut unique_base: u64 = 0u64

    // Populate deterministic EDB facts for this shard
    if kind == 0usize {
      let p_node: usize = edb_pids[0usize]
      let p_edge: usize = edb_pids[1usize]
      let s: usize = shard_idx
      for n in 0usize..96usize {
        rc = dense_insert_1(p_node, n as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for c in 0usize..6usize {
        let base_n: usize = c * 15usize
        for i in 0usize..15usize {
          let nxt: usize = (i + 1usize) % 15usize
          rc = dense_insert_2(p_edge, (base_n + i) as u32, (base_n + nxt) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        let stride: usize = 3usize + ((s + c) % 4usize)
        for ci in 0usize..3usize {
          let u: usize = ci * 5usize
          let v: usize = (u + stride) % 15usize
          rc = dense_insert_2(p_edge, (base_n + u) as u32, (base_n + v) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        if c + 1usize < 6usize {
          let u: usize = base_n + ((s + c) % 15usize)
          let v: usize = (c + 1usize) * 15usize + ((s * 3usize + c) % 15usize)
          rc = dense_insert_2(p_edge, u as u32, v as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        if c + 2usize < 6usize {
          let u: usize = base_n + ((s * 2usize + c + 4usize) % 15usize)
          let v: usize = (c + 2usize) * 15usize + ((s + c * 5usize) % 15usize)
          rc = dense_insert_2(p_edge, u as u32, v as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
      }
      if (s % 4usize) == 0usize {
        rc = dense_insert_2(p_edge, (5usize * 15usize + (s % 15usize)) as u32, (4usize * 15usize + ((s + 7usize) % 15usize)) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      rc = dense_insert_2(p_edge, 90u32, 91u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
      if rc < 0i32 { out_rc[out_slot] = rc; return }
      if rc > 0i32 { unique_base = unique_base + 1u64 }
      rc = dense_insert_2(p_edge, 91u32, 92u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
      if rc < 0i32 { out_rc[out_slot] = rc; return }
      if rc > 0i32 { unique_base = unique_base + 1u64 }
    } else if kind == 1usize {
      let p_alloc: usize = edb_pids[0usize]
      let p_assign: usize = edb_pids[1usize]
      let p_load: usize = edb_pids[2usize]
      let p_store: usize = edb_pids[3usize]
      let s: usize = shard_idx
      let mut adst = alloc<u32>(14usize) in sr
      let mut asrc = alloc<u32>(14usize) in sr
      adst[0usize] = 6u32;  asrc[0usize] = 0u32
      adst[1usize] = 7u32;  asrc[1usize] = 1u32
      adst[2usize] = 8u32;  asrc[2usize] = 6u32
      adst[3usize] = 8u32;  asrc[3usize] = 7u32
      adst[4usize] = 9u32;  asrc[4usize] = 8u32
      adst[5usize] = 10u32; asrc[5usize] = 2u32
      adst[6usize] = 11u32; asrc[6usize] = 10u32
      adst[7usize] = 11u32; asrc[7usize] = 3u32
      adst[8usize] = 12u32; asrc[8usize] = 4u32
      adst[9usize] = 13u32; asrc[9usize] = 5u32
      adst[10usize] = 13u32; asrc[10usize] = 12u32
      adst[11usize] = 14u32; asrc[11usize] = 9u32
      adst[12usize] = 15u32; asrc[12usize] = 11u32
      adst[13usize] = 6u32;  asrc[13usize] = 9u32
      let mut sb = alloc<u32>(6usize) in sr
      let mut ss = alloc<u32>(6usize) in sr
      sb[0usize] = 0u32;  ss[0usize] = 8u32
      sb[1usize] = 1u32;  ss[1usize] = 11u32
      sb[2usize] = 2u32;  ss[2usize] = 13u32
      sb[3usize] = 8u32;  ss[3usize] = 14u32
      sb[4usize] = 11u32; ss[4usize] = 15u32
      sb[5usize] = 14u32; ss[5usize] = 10u32
      let mut ld = alloc<u32>(6usize) in sr
      let mut lb = alloc<u32>(6usize) in sr
      ld[0usize] = 9u32;  lb[0usize] = 0u32
      ld[1usize] = 10u32; lb[1usize] = 1u32
      ld[2usize] = 12u32; lb[2usize] = 2u32
      ld[3usize] = 14u32; lb[3usize] = 8u32
      ld[4usize] = 15u32; lb[4usize] = 11u32
      ld[5usize] = 7u32;  lb[5usize] = 14u32
      for g in 0usize..8usize {
        let vb: u32 = (g * 16usize) as u32
        let hb: u32 = (g * 6usize) as u32
        for i in 0usize..6usize {
          rc = dense_insert_2(p_alloc, vb + (i as u32), hb + (i as u32), seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        if ((s + g) % 2usize) == 0usize {
          rc = dense_insert_2(p_alloc, vb, hb + (((s + g) % 6usize) as u32), seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        for j in 0usize..14usize {
          rc = dense_insert_2(p_assign, vb + adst[j], vb + asrc[j], seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        for j in 0usize..6usize {
          rc = dense_insert_2(p_store, vb + sb[j], vb + ss[j], seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        for j in 0usize..6usize {
          rc = dense_insert_2(p_load, vb + ld[j], vb + lb[j], seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
        if (g % 2usize) == 0usize {
          let vb2: u32 = ((g + 1usize) * 16usize) as u32
          rc = dense_insert_2(p_assign, vb2 + 2u32, vb + 14u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
          rc = dense_insert_2(p_store, vb2 + 0u32, vb + 15u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
          if ((s + g) % 3usize) == 0usize {
            rc = dense_insert_2(p_assign, vb2 + 7u32, vb + 13u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
            if rc < 0i32 { out_rc[out_slot] = rc; return }
            if rc > 0i32 { unique_base = unique_base + 1u64 }
          }
        }
      }
    } else {
      let p_mem: usize = edb_pids[0usize]
      let p_sg: usize = edb_pids[1usize]
      let p_gr: usize = edb_pids[2usize]
      let p_ri: usize = edb_pids[3usize]
      let p_rp: usize = edb_pids[4usize]
      let p_rev: usize = edb_pids[5usize]
      let s: usize = shard_idx
      for g in 2usize..18usize {
        rc = dense_insert_2(p_sg, g as u32, (g / 2usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for g in 0usize..4usize {
        rc = dense_insert_2(p_sg, g as u32, ((g + 5usize) % 18usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for u in 0usize..80usize {
        rc = dense_insert_2(p_mem, u as u32, ((u + s) % 18usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
        rc = dense_insert_2(p_mem, u as u32, ((u * 3usize + s + 5usize) % 18usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for g in 0usize..18usize {
        rc = dense_insert_2(p_gr, g as u32, (g % 16usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
        if (g % 2usize) == 0usize {
          rc = dense_insert_2(p_gr, g as u32, ((g + 4usize) % 16usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
          if rc < 0i32 { out_rc[out_slot] = rc; return }
          if rc > 0i32 { unique_base = unique_base + 1u64 }
        }
      }
      for r in 4usize..16usize {
        rc = dense_insert_2(p_ri, r as u32, (r - 4usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for r in 0usize..16usize {
        rc = dense_insert_2(p_rp, r as u32, (r % 24usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
        rc = dense_insert_2(p_rp, r as u32, ((r * 3usize + 7usize) % 24usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
        rc = dense_insert_2(p_rp, r as u32, ((r * 5usize + 11usize) % 24usize) as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
        if rc < 0i32 { out_rc[out_slot] = rc; return }
        if rc > 0i32 { unique_base = unique_base + 1u64 }
      }
      for u in 0usize..80usize {
        for p in 0usize..24usize {
          if ((u * 13usize + p * 7usize + s * 5usize) % 11usize) == 0usize {
            rc = dense_insert_2(p_rev, u as u32, p as u32, seen, rel_tup_off, rel_tup_cap, rel_tup_cols, rel_write_cnt)
            if rc < 0i32 { out_rc[out_slot] = rc; return }
            if rc > 0i32 { unique_base = unique_base + 1u64 }
          }
        }
      }
    }

    // Build initial direct-indexed buckets over EDB facts
    for p in 0usize..np {
      let cnt: usize = rel_write_cnt[p]
      rel_base_cnt[p] = cnt
      rel_snap_cnt[p] = cnt
      rel_delta_lo[p] = 0usize
      dense_update_indexes(p, pred_arity[p] as usize, 0usize, cnt,
                           n_idx, idx_pred, idx_ncols, idx_c0,
                           idx_head, idx_next_off, idx_next,
                           rel_tup_off, rel_tup_cols)
    }

    let mut env = alloc<u32>(MAX_VARS) in sr
    let mut st_cur = alloc<u32>(MAX_POS_ATOMS) in sr
    let mut st_end = alloc<u32>(MAX_POS_ATOMS) in sr
    let mut tuple_evals = alloc<u64>(1usize) in sr
    tuple_evals[0usize] = 0u64
    let mut total_iters: u64 = 0u64

    // Semi-naive evaluation across all strata
    for s in 0usize..n_scc {
      let bstart: usize = scc_base_start[s]
      let bcnt: usize = scc_base_cnt[s]
      let dstart: usize = scc_delta_start[s]
      let dcnt: usize = scc_delta_cnt[s]
      if bcnt == 0usize { continue }

      if scc_recursive[s] == 0u8 {
        total_iters = total_iters + 1u64
        for j in 0usize..bcnt {
          let erc: i32 = dense_exec_plan(
            bstart + j, pred_arity,
            r_head_pred, r_head_ak, r_head_av,
            r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
            r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
            pa_pred, pa_ak, pa_av,
            pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_bmask,
            pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0,
            rel_delta_lo, rel_snap_cnt, rel_write_cnt,
            seen, rel_tup_off, rel_tup_cap, rel_tup_cols,
            idx_head, idx_next_off, idx_next,
            env, st_cur, st_end, tuple_evals
          )
          if erc != OK { out_rc[out_slot] = erc; return }
        }
        for p in 0usize..np {
          if (pred_scc[p] as usize) != s { continue }
          let prev: usize = rel_snap_cnt[p]
          let now_c: usize = rel_write_cnt[p]
          if now_c > prev {
            dense_update_indexes(p, pred_arity[p] as usize, prev, now_c,
                                 n_idx, idx_pred, idx_ncols, idx_c0,
                                 idx_head, idx_next_off, idx_next,
                                 rel_tup_off, rel_tup_cols)
            rel_delta_lo[p] = prev
            rel_snap_cnt[p] = now_c
          }
        }
      } else {
        let mut iter: usize = 0usize
        while true {
          if iter >= MAX_FIXPOINT_ITERS { out_rc[out_slot] = ERR_ITER_LIMIT; return }
          total_iters = total_iters + 1u64
          if iter == 0usize {
            for j in 0usize..bcnt {
              let erc: i32 = dense_exec_plan(
                bstart + j, pred_arity,
                r_head_pred, r_head_ak, r_head_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
                pa_pred, pa_ak, pa_av,
                pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0,
                rel_delta_lo, rel_snap_cnt, rel_write_cnt,
                seen, rel_tup_off, rel_tup_cap, rel_tup_cols,
                idx_head, idx_next_off, idx_next,
                env, st_cur, st_end, tuple_evals
              )
              if erc != OK { out_rc[out_slot] = erc; return }
            }
          } else {
            for j in 0usize..dcnt {
              let erc: i32 = dense_exec_plan(
                dstart + j, pred_arity,
                r_head_pred, r_head_ak, r_head_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_op, cm_lk, cm_lv, cm_rk, cm_rv,
                pa_pred, pa_ak, pa_av,
                pl_rule, pl_nsteps, pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0,
                rel_delta_lo, rel_snap_cnt, rel_write_cnt,
                seen, rel_tup_off, rel_tup_cap, rel_tup_cols,
                idx_head, idx_next_off, idx_next,
                env, st_cur, st_end, tuple_evals
              )
              if erc != OK { out_rc[out_slot] = erc; return }
            }
          }
          let mut any_new: bool = false
          for p in 0usize..np {
            if (pred_scc[p] as usize) != s { continue }
            let prev: usize = rel_snap_cnt[p]
            let now_c: usize = rel_write_cnt[p]
            rel_delta_lo[p] = prev
            rel_snap_cnt[p] = now_c
            if now_c > prev {
              any_new = true
              dense_update_indexes(p, pred_arity[p] as usize, prev, now_c,
                                   n_idx, idx_pred, idx_ncols, idx_c0,
                                   idx_head, idx_next_off, idx_next,
                                   rel_tup_off, rel_tup_cols)
            }
          }
          if !any_new { break }
          iter = iter + 1usize
        }
      }
    }

    // Canonical sorted-fact FNV-1a-64 digest directly from the L1 bitmatrix `seen`!
    let mut derived: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for pi_idx in 0usize..np {
      let p: usize = p_order[pi_idx]
      if is_idb[p] == 0u8 { continue }
      let cnt: usize = rel_snap_cnt[p]
      let bcnt: usize = rel_base_cnt[p]
      if cnt > bcnt { derived = derived + ((cnt - bcnt) as u64) }
      if cnt == 0usize { continue }
      let ar: usize = pred_arity[p] as usize
      digest = fnv1a_bytes_step(digest, pred_name_buf, pred_noff[p] as usize, pred_nlen[p] as usize)
      digest = fnv1a_u64(digest, ar as u64)
      digest = fnv1a_u64(digest, cnt as u64)
      let pbase: usize = p * 256usize
      if ar == 2usize {
        for r in 0usize..128usize {
          let rbase: usize = pbase + r * 2usize
          let mut w0: u64 = seen[rbase]
          let mut w1: u64 = seen[rbase + 1usize]
          if (w0 | w1) == 0u64 { continue }
          let r_u64: u64 = r as u64
          if w0 != 0u64 {
            let mut c_bit: u64 = 0u64
            while w0 != 0u64 {
              if (w0 & 255u64) == 0u64 {
                w0 = w0 >> 8u64
                c_bit = c_bit + 8u64
                continue
              }
              if (w0 & 1u64) != 0u64 {
                let h1: u64 = wrapping_mul((wrapping_mul(digest ^ 1u64, FNV_PRIME)) ^ r_u64, FNV_PRIME_8)
                digest = wrapping_mul((wrapping_mul(h1 ^ 1u64, FNV_PRIME)) ^ c_bit, FNV_PRIME_8)
              }
              w0 = w0 >> 1u64
              c_bit = c_bit + 1u64
            }
          }
          if w1 != 0u64 {
            let mut c_bit: u64 = 64u64
            while w1 != 0u64 {
              if (w1 & 255u64) == 0u64 {
                w1 = w1 >> 8u64
                c_bit = c_bit + 8u64
                continue
              }
              if (w1 & 1u64) != 0u64 {
                let h1: u64 = wrapping_mul((wrapping_mul(digest ^ 1u64, FNV_PRIME)) ^ r_u64, FNV_PRIME_8)
                digest = wrapping_mul((wrapping_mul(h1 ^ 1u64, FNV_PRIME)) ^ c_bit, FNV_PRIME_8)
              }
              w1 = w1 >> 1u64
              c_bit = c_bit + 1u64
            }
          }
        }
      } else if ar == 1usize {
        for wi in 0usize..2usize {
          let mut w: u64 = seen[pbase + wi]
          let mut c_bit: u64 = (wi as u64) * 64u64
          while w != 0u64 {
            if (w & 1u64) != 0u64 {
              digest = wrapping_mul((wrapping_mul(digest ^ 1u64, FNV_PRIME)) ^ c_bit, FNV_PRIME_8)
            }
            w = w >> 1u64
            c_bit = c_bit + 1u64
          }
        }
      }
    }

    out_base[out_slot] = unique_base
    out_derived[out_slot] = derived
    out_iters[out_slot] = total_iters
    out_evals[out_slot] = tuple_evals[0usize]
    out_hash[out_slot] = digest
    out_rc[out_slot] = OK
  }
}

// Helper to compile one benchmark program source string into its dedicated arrays
fn compile_bench_prog(
  prog_src: str,
  pred_name_buf: &mut [u8], pred_noff: &mut [u32], pred_nlen: &mut [u32], pred_arity: &mut [u32],
  pred_scc: &mut [u32], scc_recursive: &mut [u8], is_idb: &mut [u8], p_order: &mut [usize],
  r_head_pred: &mut [u32], r_head_ak: &mut [u8], r_head_av: &mut [u32],
  r_neg_start: &mut [u32], r_neg_cnt: &mut [u32], na_pred: &mut [u32], na_ak: &mut [u8], na_av: &mut [u32],
  r_cmp_start: &mut [u32], r_cmp_cnt: &mut [u32], cm_op: &mut [u8], cm_lk: &mut [u8], cm_lv: &mut [u32], cm_rk: &mut [u8], cm_rv: &mut [u32],
  pa_pred: &mut [u32], pa_ak: &mut [u8], pa_av: &mut [u32],
  pl_rule: &mut [u32], pl_nsteps: &mut [u32],
  pl_step_pa: &mut [u32], pl_step_mode: &mut [u8], pl_step_src: &mut [u8],
  pl_step_idx: &mut [u32], pl_step_kc0: &mut [u8], pl_step_kc1: &mut [u8], pl_step_bmask: &mut [u32],
  pl_cmp_step: &mut [u8], pl_neg_step: &mut [u8], pl_neg_mode: &mut [u8], pl_neg_idx: &mut [u32], pl_neg_kc0: &mut [u8], pl_neg_kc1: &mut [u8],
  scc_base_start: &mut [usize], scc_base_cnt: &mut [usize], scc_delta_start: &mut [usize], scc_delta_cnt: &mut [usize],
  idx_pred: &mut [u32], idx_ncols: &mut [u8], idx_c0: &mut [u8], idx_c1: &mut [u8],
  out_meta: &mut [usize]
) -> i32 {
  region cr {
    let slen: usize = prog_src.len()
    let mut sbuf = alloc<u8>(slen + 16usize) in cr
    let _cp: usize = copy_str_to_buf(prog_src, sbuf, 0usize)
    let mut str_pool = alloc<u8>(2048usize) in cr
    let mut str_pool_len = alloc<usize>(1usize) in cr
    let mut tk_kind = alloc<u8>(1024usize) in cr
    let mut tk_off = alloc<u32>(1024usize) in cr
    let mut tk_len = alloc<u32>(1024usize) in cr
    let mut tk_i64 = alloc<i64>(1024usize) in cr
    str_pool_len[0usize] = 0usize

    let mut sym_buf = alloc<u8>(1024usize) in cr
    let mut sym_buf_len = alloc<usize>(1usize) in cr
    let mut sym_kind = alloc<u8>(128usize) in cr
    let mut sym_i64 = alloc<i64>(128usize) in cr
    let mut sym_off = alloc<u32>(128usize) in cr
    let mut sym_len = alloc<u32>(128usize) in cr
    let mut sym_hash = alloc<u64>(128usize) in cr
    let mut sym_ht = alloc<u32>(256usize) in cr
    let mut sym_cnt = alloc<usize>(1usize) in cr
    for i in 0usize..256usize { sym_ht[i] = 0u32 }
    sym_buf_len[0usize] = 0usize; sym_cnt[0usize] = 0usize

    let mut pred_name_pos = alloc<usize>(1usize) in cr
    let mut n_preds = alloc<usize>(1usize) in cr
    let mut fact_pred = alloc<u32>(16usize) in cr
    let mut fact_arg_off = alloc<u32>(16usize) in cr
    let mut fact_args = alloc<u32>(64usize) in cr
    let mut n_facts = alloc<usize>(1usize) in cr
    let mut n_fact_args = alloc<usize>(1usize) in cr
    let mut r_n_vars = alloc<u32>(MAX_RULES) in cr
    let mut r_pos_start = alloc<u32>(MAX_RULES) in cr
    let mut r_pos_cnt = alloc<u32>(MAX_RULES) in cr
    let mut n_rules = alloc<usize>(1usize) in cr
    let mut n_pa = alloc<usize>(1usize) in cr
    let mut n_na = alloc<usize>(1usize) in cr
    let mut n_cm = alloc<usize>(1usize) in cr
    let mut q_pred = alloc<u32>(MAX_QUERIES) in cr
    let mut q_ak = alloc<u8>(MAX_QUERIES * MAX_ARITY) in cr
    let mut q_av = alloc<u32>(MAX_QUERIES * MAX_ARITY) in cr
    let mut n_queries = alloc<usize>(1usize) in cr
    pred_name_pos[0usize] = 0usize; n_preds[0usize] = 0usize
    n_facts[0usize] = 0usize; n_fact_args[0usize] = 0usize
    n_rules[0usize] = 0usize; n_pa[0usize] = 0usize; n_na[0usize] = 0usize; n_cm[0usize] = 0usize; n_queries[0usize] = 0usize

    let prc: i32 = dl_parse_program(
      sbuf, slen, str_pool, str_pool_len, tk_kind, tk_off, tk_len, tk_i64,
      sym_buf, sym_buf_len, sym_kind, sym_i64, sym_off, sym_len, sym_hash, sym_ht, sym_cnt,
      pred_name_buf, pred_name_pos, pred_noff, pred_nlen, pred_arity, n_preds,
      fact_pred, fact_arg_off, fact_args, n_facts, n_fact_args,
      r_head_pred, r_head_ak, r_head_av, r_n_vars,
      r_pos_start, r_pos_cnt, r_neg_start, r_neg_cnt, r_cmp_start, r_cmp_cnt, n_rules,
      pa_pred, pa_ak, pa_av, n_pa, na_pred, na_ak, na_av, n_na,
      cm_op, cm_lk, cm_lv, cm_rk, cm_rv, n_cm,
      q_pred, q_ak, q_av, n_queries
    )
    if prc != OK { return prc }

    let np: usize = n_preds[0usize]
    let nr: usize = n_rules[0usize]
    let mut scc_level = alloc<u32>(MAX_PREDS) in cr
    let mut n_scc_box = alloc<usize>(1usize) in cr
    let src_s: i32 = dl_stratify(
      np, nr, r_head_pred, r_pos_start, r_pos_cnt, pa_pred, r_neg_start, r_neg_cnt, na_pred,
      pred_scc, scc_recursive, scc_level, n_scc_box
    )
    if src_s != OK { return src_s }
    let n_scc: usize = n_scc_box[0usize]

    let mut pl_is_delta = alloc<u8>(MAX_PLANS) in cr
    let mut n_idx_box = alloc<usize>(1usize) in cr
    n_idx_box[0usize] = 0usize
    let mut n_plans: usize = 0usize

    for s in 0usize..n_scc {
      scc_base_start[s] = n_plans
      for ri in 0usize..nr {
        if (pred_scc[r_head_pred[ri] as usize] as usize) != s { continue }
        let c_rc: i32 = compile_single_plan(
          ri, -1i32, s as u32, pred_arity, pred_scc,
          r_pos_start, r_pos_cnt, pa_pred, pa_ak, pa_av,
          r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
          r_cmp_start, r_cmp_cnt, cm_lk, cm_lv, cm_rk, cm_rv,
          idx_pred, idx_ncols, idx_c0, idx_c1, n_idx_box,
          n_plans, pl_rule, pl_is_delta, pl_nsteps,
          pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
          pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1
        )
        if c_rc != OK { return c_rc }
        n_plans = n_plans + 1usize
      }
      scc_base_cnt[s] = n_plans - scc_base_start[s]
      scc_delta_start[s] = n_plans
      if scc_recursive[s] != 0u8 {
        for ri in 0usize..nr {
          if (pred_scc[r_head_pred[ri] as usize] as usize) != s { continue }
          let ps: usize = r_pos_start[ri] as usize
          let pc: usize = r_pos_cnt[ri] as usize
          for j in 0usize..pc {
            if (pred_scc[pa_pred[ps + j] as usize] as usize) == s {
              let c_rc: i32 = compile_single_plan(
                ri, j as i32, s as u32, pred_arity, pred_scc,
                r_pos_start, r_pos_cnt, pa_pred, pa_ak, pa_av,
                r_neg_start, r_neg_cnt, na_pred, na_ak, na_av,
                r_cmp_start, r_cmp_cnt, cm_lk, cm_lv, cm_rk, cm_rv,
                idx_pred, idx_ncols, idx_c0, idx_c1, n_idx_box,
                n_plans, pl_rule, pl_is_delta, pl_nsteps,
                pl_step_pa, pl_step_mode, pl_step_src, pl_step_idx, pl_step_kc0, pl_step_kc1, pl_step_bmask,
                pl_cmp_step, pl_neg_step, pl_neg_mode, pl_neg_idx, pl_neg_kc0, pl_neg_kc1
              )
              if c_rc != OK { return c_rc }
              n_plans = n_plans + 1usize
            }
          }
        }
      }
      scc_delta_cnt[s] = n_plans - scc_delta_start[s]
    }

    for p in 0usize..np { is_idb[p] = 0u8; p_order[p] = p }
    for ri in 0usize..nr { is_idb[r_head_pred[ri] as usize] = 1u8 }
    for i in 0usize..np {
      let mut j: usize = i + 1usize
      while j < np {
        let pa: usize = p_order[i]
        let pb: usize = p_order[j]
        if bytes_cmp_same(pred_name_buf, pred_noff[pb] as usize, pred_nlen[pb] as usize,
                          pred_noff[pa] as usize, pred_nlen[pa] as usize) < 0i32 {
          p_order[i] = pb
          p_order[j] = pa
        }
        j = j + 1usize
      }
    }

    out_meta[0usize] = np
    out_meta[1usize] = n_scc
    out_meta[2usize] = n_idx_box[0usize]
    return OK
  }
}

fn cmd_bench(n_shards: usize, jobs: usize, color: bool) -> i32 {
  if n_shards == 0usize || (n_shards % 3usize) != 0usize {
    stderr_str("phase_datalog: --shards must be a positive multiple of 3 (default 120)\n")
    return 2i32
  }
  region br {
    let t0: u64 = now_ns()

    // Program 0: Reachability + Mutual-Reachability SCC + Isolated Negation
    let p0_src: str = "reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z). same_scc(x, y) :- reach(x, y), reach(y, x), x != y. isolated(x) :- node(x), !reach(x, _)."
    // Program 1: Andersen Compiler Points-To Analysis
    let p1_src: str = "pts(v, h) :- alloc(v, h). pts(dst, h) :- assign(dst, src), pts(src, h). pts(dst, h2) :- load(dst, base), pts(base, h1), hpts(h1, h2). hpts(h1, h2) :- store(base, src), pts(base, h1), pts(src, h2). alias(x, y) :- pts(x, h), pts(y, h), x < y."
    // Program 2: Multi-Hop RBAC Hierarchy + Two-Level Stratified Negation
    let p2_src: str = "in_group(u, g) :- member(u, g). in_group(u, g2) :- in_group(u, g1), sub_group(g1, g2). eff_role(u, r) :- in_group(u, g), group_role(g, r). eff_role(u, r2) :- eff_role(u, r1), role_inh(r1, r2). raw_perm(u, p) :- eff_role(u, r), role_perm(r, p). allowed(u, p) :- raw_perm(u, p), !revoked(u, p). blocked(u, p) :- raw_perm(u, p), !allowed(u, p)."

    // Compiled IR tables for Program 0
    let mut p0_nbuf = alloc<u8>(512usize) in br
    let mut p0_noff = alloc<u32>(MAX_PREDS) in br
    let mut p0_nlen = alloc<u32>(MAX_PREDS) in br
    let mut p0_ar = alloc<u32>(MAX_PREDS) in br
    let mut p0_scc = alloc<u32>(MAX_PREDS) in br
    let mut p0_srec = alloc<u8>(MAX_PREDS) in br
    let mut p0_idb = alloc<u8>(MAX_PREDS) in br
    let mut p0_ord = alloc<usize>(MAX_PREDS) in br
    let mut p0_rhp = alloc<u32>(MAX_RULES) in br
    let mut p0_rhak = alloc<u8>(MAX_RULES * MAX_ARITY) in br
    let mut p0_rhav = alloc<u32>(MAX_RULES * MAX_ARITY) in br
    let mut p0_rns = alloc<u32>(MAX_RULES) in br
    let mut p0_rnc = alloc<u32>(MAX_RULES) in br
    let mut p0_nap = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p0_naak = alloc<u8>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p0_naav = alloc<u32>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p0_rcs = alloc<u32>(MAX_RULES) in br
    let mut p0_rcc = alloc<u32>(MAX_RULES) in br
    let mut p0_cmop = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p0_cmlk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p0_cmlv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p0_cmrk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p0_cmrv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p0_pap = alloc<u32>(MAX_RULES * 6usize) in br
    let mut p0_paak = alloc<u8>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p0_paav = alloc<u32>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p0_plr = alloc<u32>(MAX_PLANS) in br
    let mut p0_pln = alloc<u32>(MAX_PLANS) in br
    let mut p0_plpa = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_plm = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_pls = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_pli = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_plk0 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_plk1 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_plbm = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p0_plcs = alloc<u8>(MAX_PLANS * MAX_CMPS) in br
    let mut p0_plns = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p0_plnm = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p0_plni = alloc<u32>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p0_plnk0 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p0_plnk1 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p0_sbs = alloc<usize>(MAX_PREDS) in br
    let mut p0_sbc = alloc<usize>(MAX_PREDS) in br
    let mut p0_sds = alloc<usize>(MAX_PREDS) in br
    let mut p0_sdc = alloc<usize>(MAX_PREDS) in br
    let mut p0_ixp = alloc<u32>(MAX_INDEXES) in br
    let mut p0_ixn = alloc<u8>(MAX_INDEXES) in br
    let mut p0_ix0 = alloc<u8>(MAX_INDEXES) in br
    let mut p0_ix1 = alloc<u8>(MAX_INDEXES) in br
    let mut p0_meta = alloc<usize>(4usize) in br

    let rc0: i32 = compile_bench_prog(
      p0_src, p0_nbuf, p0_noff, p0_nlen, p0_ar, p0_scc, p0_srec, p0_idb, p0_ord,
      p0_rhp, p0_rhak, p0_rhav, p0_rns, p0_rnc, p0_nap, p0_naak, p0_naav,
      p0_rcs, p0_rcc, p0_cmop, p0_cmlk, p0_cmlv, p0_cmrk, p0_cmrv,
      p0_pap, p0_paak, p0_paav, p0_plr, p0_pln, p0_plpa, p0_plm, p0_pls, p0_pli, p0_plk0, p0_plk1, p0_plbm,
      p0_plcs, p0_plns, p0_plnm, p0_plni, p0_plnk0, p0_plnk1,
      p0_sbs, p0_sbc, p0_sds, p0_sdc, p0_ixp, p0_ixn, p0_ix0, p0_ix1, p0_meta
    )
    if rc0 != OK { stderr_str("phase_datalog bench: compile p0 failed\n"); return 1i32 }
    let mut p0_edbs = alloc<usize>(6usize) in br
    p0_edbs[0usize] = find_pred_id_by_name("node", p0_meta[0usize], p0_nbuf, p0_noff, p0_nlen) as usize
    p0_edbs[1usize] = find_pred_id_by_name("edge", p0_meta[0usize], p0_nbuf, p0_noff, p0_nlen) as usize

    // Compiled IR tables for Program 1
    let mut p1_nbuf = alloc<u8>(512usize) in br
    let mut p1_noff = alloc<u32>(MAX_PREDS) in br
    let mut p1_nlen = alloc<u32>(MAX_PREDS) in br
    let mut p1_ar = alloc<u32>(MAX_PREDS) in br
    let mut p1_scc = alloc<u32>(MAX_PREDS) in br
    let mut p1_srec = alloc<u8>(MAX_PREDS) in br
    let mut p1_idb = alloc<u8>(MAX_PREDS) in br
    let mut p1_ord = alloc<usize>(MAX_PREDS) in br
    let mut p1_rhp = alloc<u32>(MAX_RULES) in br
    let mut p1_rhak = alloc<u8>(MAX_RULES * MAX_ARITY) in br
    let mut p1_rhav = alloc<u32>(MAX_RULES * MAX_ARITY) in br
    let mut p1_rns = alloc<u32>(MAX_RULES) in br
    let mut p1_rnc = alloc<u32>(MAX_RULES) in br
    let mut p1_nap = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p1_naak = alloc<u8>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p1_naav = alloc<u32>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p1_rcs = alloc<u32>(MAX_RULES) in br
    let mut p1_rcc = alloc<u32>(MAX_RULES) in br
    let mut p1_cmop = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p1_cmlk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p1_cmlv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p1_cmrk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p1_cmrv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p1_pap = alloc<u32>(MAX_RULES * 6usize) in br
    let mut p1_paak = alloc<u8>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p1_paav = alloc<u32>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p1_plr = alloc<u32>(MAX_PLANS) in br
    let mut p1_pln = alloc<u32>(MAX_PLANS) in br
    let mut p1_plpa = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_plm = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_pls = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_pli = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_plk0 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_plk1 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_plbm = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p1_plcs = alloc<u8>(MAX_PLANS * MAX_CMPS) in br
    let mut p1_plns = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p1_plnm = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p1_plni = alloc<u32>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p1_plnk0 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p1_plnk1 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p1_sbs = alloc<usize>(MAX_PREDS) in br
    let mut p1_sbc = alloc<usize>(MAX_PREDS) in br
    let mut p1_sds = alloc<usize>(MAX_PREDS) in br
    let mut p1_sdc = alloc<usize>(MAX_PREDS) in br
    let mut p1_ixp = alloc<u32>(MAX_INDEXES) in br
    let mut p1_ixn = alloc<u8>(MAX_INDEXES) in br
    let mut p1_ix0 = alloc<u8>(MAX_INDEXES) in br
    let mut p1_ix1 = alloc<u8>(MAX_INDEXES) in br
    let mut p1_meta = alloc<usize>(4usize) in br

    let rc1: i32 = compile_bench_prog(
      p1_src, p1_nbuf, p1_noff, p1_nlen, p1_ar, p1_scc, p1_srec, p1_idb, p1_ord,
      p1_rhp, p1_rhak, p1_rhav, p1_rns, p1_rnc, p1_nap, p1_naak, p1_naav,
      p1_rcs, p1_rcc, p1_cmop, p1_cmlk, p1_cmlv, p1_cmrk, p1_cmrv,
      p1_pap, p1_paak, p1_paav, p1_plr, p1_pln, p1_plpa, p1_plm, p1_pls, p1_pli, p1_plk0, p1_plk1, p1_plbm,
      p1_plcs, p1_plns, p1_plnm, p1_plni, p1_plnk0, p1_plnk1,
      p1_sbs, p1_sbc, p1_sds, p1_sdc, p1_ixp, p1_ixn, p1_ix0, p1_ix1, p1_meta
    )
    if rc1 != OK { stderr_str("phase_datalog bench: compile p1 failed\n"); return 1i32 }
    let mut p1_edbs = alloc<usize>(6usize) in br
    p1_edbs[0usize] = find_pred_id_by_name("alloc", p1_meta[0usize], p1_nbuf, p1_noff, p1_nlen) as usize
    p1_edbs[1usize] = find_pred_id_by_name("assign", p1_meta[0usize], p1_nbuf, p1_noff, p1_nlen) as usize
    p1_edbs[2usize] = find_pred_id_by_name("load", p1_meta[0usize], p1_nbuf, p1_noff, p1_nlen) as usize
    p1_edbs[3usize] = find_pred_id_by_name("store", p1_meta[0usize], p1_nbuf, p1_noff, p1_nlen) as usize

    // Compiled IR tables for Program 2
    let mut p2_nbuf = alloc<u8>(512usize) in br
    let mut p2_noff = alloc<u32>(MAX_PREDS) in br
    let mut p2_nlen = alloc<u32>(MAX_PREDS) in br
    let mut p2_ar = alloc<u32>(MAX_PREDS) in br
    let mut p2_scc = alloc<u32>(MAX_PREDS) in br
    let mut p2_srec = alloc<u8>(MAX_PREDS) in br
    let mut p2_idb = alloc<u8>(MAX_PREDS) in br
    let mut p2_ord = alloc<usize>(MAX_PREDS) in br
    let mut p2_rhp = alloc<u32>(MAX_RULES) in br
    let mut p2_rhak = alloc<u8>(MAX_RULES * MAX_ARITY) in br
    let mut p2_rhav = alloc<u32>(MAX_RULES * MAX_ARITY) in br
    let mut p2_rns = alloc<u32>(MAX_RULES) in br
    let mut p2_rnc = alloc<u32>(MAX_RULES) in br
    let mut p2_nap = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p2_naak = alloc<u8>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p2_naav = alloc<u32>(MAX_RULES * 4usize * MAX_ARITY) in br
    let mut p2_rcs = alloc<u32>(MAX_RULES) in br
    let mut p2_rcc = alloc<u32>(MAX_RULES) in br
    let mut p2_cmop = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p2_cmlk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p2_cmlv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p2_cmrk = alloc<u8>(MAX_RULES * 4usize) in br
    let mut p2_cmrv = alloc<u32>(MAX_RULES * 4usize) in br
    let mut p2_pap = alloc<u32>(MAX_RULES * 6usize) in br
    let mut p2_paak = alloc<u8>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p2_paav = alloc<u32>(MAX_RULES * 6usize * MAX_ARITY) in br
    let mut p2_plr = alloc<u32>(MAX_PLANS) in br
    let mut p2_pln = alloc<u32>(MAX_PLANS) in br
    let mut p2_plpa = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_plm = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_pls = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_pli = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_plk0 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_plk1 = alloc<u8>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_plbm = alloc<u32>(MAX_PLANS * MAX_POS_ATOMS) in br
    let mut p2_plcs = alloc<u8>(MAX_PLANS * MAX_CMPS) in br
    let mut p2_plns = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p2_plnm = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p2_plni = alloc<u32>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p2_plnk0 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p2_plnk1 = alloc<u8>(MAX_PLANS * MAX_NEG_ATOMS) in br
    let mut p2_sbs = alloc<usize>(MAX_PREDS) in br
    let mut p2_sbc = alloc<usize>(MAX_PREDS) in br
    let mut p2_sds = alloc<usize>(MAX_PREDS) in br
    let mut p2_sdc = alloc<usize>(MAX_PREDS) in br
    let mut p2_ixp = alloc<u32>(MAX_INDEXES) in br
    let mut p2_ixn = alloc<u8>(MAX_INDEXES) in br
    let mut p2_ix0 = alloc<u8>(MAX_INDEXES) in br
    let mut p2_ix1 = alloc<u8>(MAX_INDEXES) in br
    let mut p2_meta = alloc<usize>(4usize) in br

    let rc2: i32 = compile_bench_prog(
      p2_src, p2_nbuf, p2_noff, p2_nlen, p2_ar, p2_scc, p2_srec, p2_idb, p2_ord,
      p2_rhp, p2_rhak, p2_rhav, p2_rns, p2_rnc, p2_nap, p2_naak, p2_naav,
      p2_rcs, p2_rcc, p2_cmop, p2_cmlk, p2_cmlv, p2_cmrk, p2_cmrv,
      p2_pap, p2_paak, p2_paav, p2_plr, p2_pln, p2_plpa, p2_plm, p2_pls, p2_pli, p2_plk0, p2_plk1, p2_plbm,
      p2_plcs, p2_plns, p2_plnm, p2_plni, p2_plnk0, p2_plnk1,
      p2_sbs, p2_sbc, p2_sds, p2_sdc, p2_ixp, p2_ixn, p2_ix0, p2_ix1, p2_meta
    )
    if rc2 != OK { stderr_str("phase_datalog bench: compile p2 failed\n"); return 1i32 }
    let mut p2_edbs = alloc<usize>(6usize) in br
    p2_edbs[0usize] = find_pred_id_by_name("member", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize
    p2_edbs[1usize] = find_pred_id_by_name("sub_group", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize
    p2_edbs[2usize] = find_pred_id_by_name("group_role", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize
    p2_edbs[3usize] = find_pred_id_by_name("role_inh", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize
    p2_edbs[4usize] = find_pred_id_by_name("role_perm", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize
    p2_edbs[5usize] = find_pred_id_by_name("revoked", p2_meta[0usize], p2_nbuf, p2_noff, p2_nlen) as usize

    let t1: u64 = now_ns()

    let per_kind: usize = n_shards / 3usize
    let mut c_base = alloc<u64>(n_shards) in br
    let mut c_der = alloc<u64>(n_shards) in br
    let mut c_it = alloc<u64>(n_shards) in br
    let mut c_ev = alloc<u64>(n_shards) in br
    let mut c_hs = alloc<u64>(n_shards) in br
    let mut c_rc = alloc<i32>(n_shards) in br
    for i in 0usize..n_shards {
      c_base[i] = 0u64; c_der[i] = 0u64; c_it[i] = 0u64; c_ev[i] = 0u64; c_hs[i] = FNV_OFFSET; c_rc[i] = OK
    }

    let np0: usize = p0_meta[0usize]; let ns0: usize = p0_meta[1usize]; let ni0: usize = p0_meta[2usize]
    let np1: usize = p1_meta[0usize]; let ns1: usize = p1_meta[1usize]; let ni1: usize = p1_meta[2usize]
    let np2: usize = p2_meta[0usize]; let ns2: usize = p2_meta[1usize]; let ni2: usize = p2_meta[2usize]

    if jobs <= 1usize {
      for ci in 0usize..n_shards {
        let kind: usize = ci / per_kind
        let sidx: usize = ci % per_kind
        if kind == 0usize {
          bench_eval_shard(0usize, sidx, np0, ns0, ni0,
            p0_nbuf, p0_noff, p0_nlen, p0_ar, p0_scc, p0_srec, p0_idb,
            p0_rhp, p0_rhak, p0_rhav, p0_rns, p0_rnc, p0_nap, p0_naak, p0_naav,
            p0_rcs, p0_rcc, p0_cmop, p0_cmlk, p0_cmlv, p0_cmrk, p0_cmrv,
            p0_pap, p0_paak, p0_paav, p0_plr, p0_pln, p0_plpa, p0_plm, p0_pls, p0_pli, p0_plk0, p0_plk1, p0_plbm,
            p0_plcs, p0_plns, p0_plnm, p0_plni, p0_plnk0, p0_plnk1,
            p0_sbs, p0_sbc, p0_sds, p0_sdc, p0_ixp, p0_ixn, p0_ix0, p0_ix1, p0_edbs, p0_ord,
            ci, c_base, c_der, c_it, c_ev, c_hs, c_rc)
        } else if kind == 1usize {
          bench_eval_shard(1usize, sidx, np1, ns1, ni1,
            p1_nbuf, p1_noff, p1_nlen, p1_ar, p1_scc, p1_srec, p1_idb,
            p1_rhp, p1_rhak, p1_rhav, p1_rns, p1_rnc, p1_nap, p1_naak, p1_naav,
            p1_rcs, p1_rcc, p1_cmop, p1_cmlk, p1_cmlv, p1_cmrk, p1_cmrv,
            p1_pap, p1_paak, p1_paav, p1_plr, p1_pln, p1_plpa, p1_plm, p1_pls, p1_pli, p1_plk0, p1_plk1, p1_plbm,
            p1_plcs, p1_plns, p1_plnm, p1_plni, p1_plnk0, p1_plnk1,
            p1_sbs, p1_sbc, p1_sds, p1_sdc, p1_ixp, p1_ixn, p1_ix0, p1_ix1, p1_edbs, p1_ord,
            ci, c_base, c_der, c_it, c_ev, c_hs, c_rc)
        } else {
          bench_eval_shard(2usize, sidx, np2, ns2, ni2,
            p2_nbuf, p2_noff, p2_nlen, p2_ar, p2_scc, p2_srec, p2_idb,
            p2_rhp, p2_rhak, p2_rhav, p2_rns, p2_rnc, p2_nap, p2_naak, p2_naav,
            p2_rcs, p2_rcc, p2_cmop, p2_cmlk, p2_cmlv, p2_cmrk, p2_cmrv,
            p2_pap, p2_paak, p2_paav, p2_plr, p2_pln, p2_plpa, p2_plm, p2_pls, p2_pli, p2_plk0, p2_plk1, p2_plbm,
            p2_plcs, p2_plns, p2_plnm, p2_plni, p2_plnk0, p2_plnk1,
            p2_sbs, p2_sbc, p2_sds, p2_sdc, p2_ixp, p2_ixn, p2_ix0, p2_ix1, p2_edbs, p2_ord,
            ci, c_base, c_der, c_it, c_ev, c_hs, c_rc)
        }
      }
    } else {
      par for ci in 0usize..n_shards {
        region loc {
          let kind: usize = ci % 3usize
          let sidx: usize = ci / 3usize
          let mut lb = alloc<u64>(1usize) in loc
          let mut ld = alloc<u64>(1usize) in loc
          let mut li = alloc<u64>(1usize) in loc
          let mut le = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          let mut lr = alloc<i32>(1usize) in loc
          lb[0usize] = 0u64; ld[0usize] = 0u64; li[0usize] = 0u64; le[0usize] = 0u64; lh[0usize] = FNV_OFFSET; lr[0usize] = OK
          if kind == 0usize {
            bench_eval_shard(0usize, sidx, np0, ns0, ni0,
              p0_nbuf, p0_noff, p0_nlen, p0_ar, p0_scc, p0_srec, p0_idb,
              p0_rhp, p0_rhak, p0_rhav, p0_rns, p0_rnc, p0_nap, p0_naak, p0_naav,
              p0_rcs, p0_rcc, p0_cmop, p0_cmlk, p0_cmlv, p0_cmrk, p0_cmrv,
              p0_pap, p0_paak, p0_paav, p0_plr, p0_pln, p0_plpa, p0_plm, p0_pls, p0_pli, p0_plk0, p0_plk1, p0_plbm,
              p0_plcs, p0_plns, p0_plnm, p0_plni, p0_plnk0, p0_plnk1,
              p0_sbs, p0_sbc, p0_sds, p0_sdc, p0_ixp, p0_ixn, p0_ix0, p0_ix1, p0_edbs, p0_ord,
              0usize, lb, ld, li, le, lh, lr)
          } else if kind == 1usize {
            bench_eval_shard(1usize, sidx, np1, ns1, ni1,
              p1_nbuf, p1_noff, p1_nlen, p1_ar, p1_scc, p1_srec, p1_idb,
              p1_rhp, p1_rhak, p1_rhav, p1_rns, p1_rnc, p1_nap, p1_naak, p1_naav,
              p1_rcs, p1_rcc, p1_cmop, p1_cmlk, p1_cmlv, p1_cmrk, p1_cmrv,
              p1_pap, p1_paak, p1_paav, p1_plr, p1_pln, p1_plpa, p1_plm, p1_pls, p1_pli, p1_plk0, p1_plk1, p1_plbm,
              p1_plcs, p1_plns, p1_plnm, p1_plni, p1_plnk0, p1_plnk1,
              p1_sbs, p1_sbc, p1_sds, p1_sdc, p1_ixp, p1_ixn, p1_ix0, p1_ix1, p1_edbs, p1_ord,
              0usize, lb, ld, li, le, lh, lr)
          } else {
            bench_eval_shard(2usize, sidx, np2, ns2, ni2,
              p2_nbuf, p2_noff, p2_nlen, p2_ar, p2_scc, p2_srec, p2_idb,
              p2_rhp, p2_rhak, p2_rhav, p2_rns, p2_rnc, p2_nap, p2_naak, p2_naav,
              p2_rcs, p2_rcc, p2_cmop, p2_cmlk, p2_cmlv, p2_cmrk, p2_cmrv,
              p2_pap, p2_paak, p2_paav, p2_plr, p2_pln, p2_plpa, p2_plm, p2_pls, p2_pli, p2_plk0, p2_plk1, p2_plbm,
              p2_plcs, p2_plns, p2_plnm, p2_plni, p2_plnk0, p2_plnk1,
              p2_sbs, p2_sbc, p2_sds, p2_sdc, p2_ixp, p2_ixn, p2_ix0, p2_ix1, p2_edbs, p2_ord,
              0usize, lb, ld, li, le, lh, lr)
          }
          c_base[ci] = lb[0usize]
          c_der[ci] = ld[0usize]
          c_it[ci] = li[0usize]
          c_ev[ci] = le[0usize]
          c_hs[ci] = lh[0usize]
          c_rc[ci] = lr[0usize]
        }
      }
    }

    let t2: u64 = now_ns()

    let mut tot_base: u64 = 0u64
    let mut tot_der: u64 = 0u64
    let mut reach_der: u64 = 0u64
    let mut pts_der: u64 = 0u64
    let mut rbac_der: u64 = 0u64
    let mut tot_iters: u64 = 0u64
    let mut tot_evals: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    if jobs <= 1usize {
      for ci in 0usize..n_shards {
        if c_rc[ci] != OK {
          stderr_str("phase_datalog bench error: "); stderr_str(err_name(c_rc[ci])); stderr_str("\n")
          return 1i32
        }
        tot_base = tot_base + c_base[ci]
        tot_der = tot_der + c_der[ci]
        let kind: usize = ci / per_kind
        if kind == 0usize { reach_der = reach_der + c_der[ci] }
        else if kind == 1usize { pts_der = pts_der + c_der[ci] }
        else { rbac_der = rbac_der + c_der[ci] }
        tot_iters = tot_iters + c_it[ci]
        tot_evals = tot_evals + c_ev[ci]
        digest = fnv1a_u64(digest, c_hs[ci])
      }
    } else {
      for kind in 0usize..3usize {
        for sidx in 0usize..per_kind {
          let ci: usize = sidx * 3usize + kind
          if c_rc[ci] != OK {
            stderr_str("phase_datalog bench error: "); stderr_str(err_name(c_rc[ci])); stderr_str("\n")
            return 1i32
          }
          tot_base = tot_base + c_base[ci]
          tot_der = tot_der + c_der[ci]
          if kind == 0usize { reach_der = reach_der + c_der[ci] }
          else if kind == 1usize { pts_der = pts_der + c_der[ci] }
          else { rbac_der = rbac_der + c_der[ci] }
          tot_iters = tot_iters + c_it[ci]
          tot_evals = tot_evals + c_ev[ci]
          digest = fnv1a_u64(digest, c_hs[ci])
        }
      }
    }

    let tot_facts: u64 = tot_base + tot_der
    let compile_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let eval_ms: f64 = ((t2 - t1) as f64) / 1000000.0f64
    let total_ms: f64 = ((t2 - t0) as f64) / 1000000.0f64
    let fps: f64 = if eval_ms > 0.0f64 { ((tot_der as f64) / eval_ms) * 1000.0f64 } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_datalog bench")
    stdout_esc(color, "[0m")
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" base="); stdout_u64(tot_base)
    stdout_str(" derived="); stdout_u64(tot_der)
    stdout_str(" total="); stdout_u64(tot_facts)
    stdout_str(" reach="); stdout_u64(reach_der)
    stdout_str(" pts="); stdout_u64(pts_der)
    stdout_str(" rbac="); stdout_u64(rbac_der)
    stdout_str(" iters="); stdout_u64(tot_iters)
    stdout_str(" tuple_evals="); stdout_u64(tot_evals)
    stdout_str(" compile_ms="); stdout_f64_2(compile_ms)
    stdout_str(" eval_ms="); stdout_f64_2(eval_ms)
    stdout_str(" total_ms="); stdout_f64_2(total_ms)
    stdout_str(" derived_per_sec="); stdout_u64(fps as u64)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 10. Built-in 24-Case Spec Selftest (including Semi-Naive vs Naive Proof)
// ============================================================================

fn run_str_case(prog: str, use_naive: bool, out_stats: &mut [u64]) -> i32 {
  region cr {
    let n: usize = prog.len()
    let mut buf = alloc<u8>(n + 4usize) in cr
    let _c: usize = copy_str_to_buf(prog, buf, 0usize)
    return dl_run_program_ex(buf, n, use_naive, 8192usize, 8192usize, 2048usize, 0i32, false, out_stats)
  }
}

fn check_ok_case(
  cid: u64, name: str, prog: str,
  want_derived: u64, want_qmatches: i64,
  pass_cnt: &mut [u64], digest: &mut [u64], color: bool
) -> bool {
  region cr {
    let mut st = alloc<u64>(16usize) in cr
    let rc: i32 = run_str_case(prog, false, st)
    let ok_d: bool = (rc == OK) && (st[5usize] == want_derived)
    let ok_q: bool = if want_qmatches < 0i64 { true } else { st[10usize] == (want_qmatches as u64) }
    if ok_d && ok_q {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], cid)
      digest[0usize] = fnv1a_u64(digest[0usize], st[9usize])
      return true
    }
    stdout_esc(color, "[38;2;255;90;90m")
    stdout_str("FAIL ")
    stdout_esc(color, "[0m")
    stdout_str(name)
    stdout_str(" rc="); stdout_str(err_name(rc))
    stdout_str(" derived="); stdout_u64(st[5usize])
    stdout_str(" want="); stdout_u64(want_derived)
    stdout_str(" q="); stdout_u64(st[10usize])
    stdout_str("\n")
    return false
  }
}

fn check_err_case(
  cid: u64, name: str, prog: str, want_rc: i32,
  pass_cnt: &mut [u64], digest: &mut [u64], color: bool
) -> bool {
  region cr {
    let mut st = alloc<u64>(16usize) in cr
    let rc: i32 = run_str_case(prog, false, st)
    if rc == want_rc {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], cid)
      digest[0usize] = fnv1a_u64(digest[0usize], (0i32 - want_rc) as u64)
      return true
    }
    stdout_esc(color, "[38;2;255;90;90m")
    stdout_str("FAIL ")
    stdout_esc(color, "[0m")
    stdout_str(name)
    stdout_str(" rc="); stdout_str(err_name(rc))
    stdout_str(" want="); stdout_str(err_name(want_rc))
    stdout_str("\n")
    return false
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region tr {
    let mut pass_cnt = alloc<u64>(1usize) in tr
    let mut digest = alloc<u64>(1usize) in tr
    pass_cnt[0usize] = 0u64
    digest[0usize] = FNV_OFFSET
    let mut all_ok: bool = true

    // 1. Linear transitive closure + query ?reach(a, X).
    if !check_ok_case(1u64, "linear_reach",
      "edge(a, b). edge(b, c). edge(c, d). reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z). ?reach(a, X).",
      6u64, 3i64, pass_cnt, digest, color) { all_ok = false }

    // 2. Cyclic graph reachability (must terminate cleanly at exact fixpoint)
    if !check_ok_case(2u64, "cyclic_reach",
      "edge(a, b). edge(b, c). edge(c, a). edge(c, d). reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z). ?reach(a, X).",
      12u64, 4i64, pass_cnt, digest, color) { all_ok = false }

    // 3. Self-loop detection via repeated variable edge(x, x)
    if !check_ok_case(3u64, "self_loop",
      "edge(a, a). edge(a, b). edge(b, c). loop(x) :- edge(x, x). ?loop(X).",
      1u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 4. Duplicate EDB facts & diamond redundant derivations deduplicated
    if !check_ok_case(4u64, "duplicate_facts",
      "edge(a, b). edge(a, b). edge(a, b). edge(a, c). edge(b, d). edge(c, d). reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z).",
      5u64, -1i64, pass_cnt, digest, color) { all_ok = false }

    // 5. Empty EDB (rules over empty base relation)
    if !check_ok_case(5u64, "empty_edb",
      "reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z). ?reach(a, X).",
      0u64, 0i64, pass_cnt, digest, color) { all_ok = false }

    // 6. Typed int & string facts with negative numbers
    if !check_ok_case(6u64, "typed_int_and_str",
      "item(apple, 10). item(banana, 25). item(cherry, 10). temp(north, -15). temp(south, 20). cheap(x) :- item(x, p), p <= 10. cold(x) :- temp(x, t), t < 0. ?cheap(X).",
      3u64, 2i64, pass_cnt, digest, color) { all_ok = false }

    // 7. All 6 comparison ops (=, !=, <, <=, >, >=) on ints and strings
    if !check_ok_case(7u64, "comparisons_all",
      "n(1). n(2). n(3). s(\"alpha\"). s(\"beta\"). eq_p(x) :- n(x), x = 2. ne_p(x, y) :- n(x), n(y), x != y. lt_p(x, y) :- n(x), n(y), x < y. ge_p(x) :- n(x), x >= 2. slt(a, b) :- s(a), s(b), a < b. sgt(a, b) :- s(a), s(b), a > b.",
      14u64, -1i64, pass_cnt, digest, color) { all_ok = false }

    // 8. Positive wildcard _
    if !check_ok_case(8u64, "wildcard_pos",
      "edge(a, b). edge(a, c). edge(c, d). has_out(x) :- edge(x, _). has_in(y) :- edge(_, y).",
      5u64, -1i64, pass_cnt, digest, color) { all_ok = false }

    // 9. Negated wildcard !edge(x, _) and !edge(_, x)
    if !check_ok_case(9u64, "wildcard_neg",
      "node(a). node(b). node(c). node(d). edge(a, b). edge(b, c). sink(x) :- node(x), !edge(x, _). src(x) :- node(x), !edge(_, x).",
      4u64, -1i64, pass_cnt, digest, color) { all_ok = false }

    // 10. Stratified negation !blocked
    if !check_ok_case(10u64, "stratified_negation",
      "edge(a, b). edge(b, c). edge(a, d). edge(d, c). blocked(b). reach(x, y) :- edge(x, y), !blocked(x), !blocked(y). reach(x, z) :- reach(x, y), edge(y, z), !blocked(z). ?reach(a, X).",
      3u64, 2i64, pass_cnt, digest, color) { all_ok = false }

    // 11. Multi-stratum 4-level negation chain
    if !check_ok_case(11u64, "multi_stratum_chain",
      "u(1). u(2). u(3). s0(1). s1(x) :- u(x), !s0(x). s2(x) :- u(x), !s1(x). s3(x) :- u(x), !s2(x). ?s3(X).",
      5u64, 2i64, pass_cnt, digest, color) { all_ok = false }

    // 12. Mutual positive recursion (valid 2-predicate SCC, must NOT reject!)
    if !check_ok_case(12u64, "mutual_pos_recursion",
      "edge(1, 2). edge(2, 3). edge(3, 4). odd(x, y) :- edge(x, y). even(x, z) :- odd(x, y), edge(y, z). odd(x, z) :- even(x, y), edge(y, z). ?even(1, X).",
      6u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 13. Andersen points-to analysis (alloc / assign / load / store / alias)
    if !check_ok_case(13u64, "andersen_pointsto",
      "alloc(v1, h1). alloc(v2, h2). alloc(v3, h3). assign(v4, v1). store(v4, v2). load(v5, v1). store(v5, v3). load(v6, v2). pts(v, h) :- alloc(v, h). pts(d, h) :- assign(d, s), pts(s, h). pts(d, h2) :- load(d, b), pts(b, h1), hpts(h1, h2). hpts(h1, h2) :- store(b, s), pts(b, h1), pts(s, h2). alias(x, y) :- pts(x, h), pts(y, h), x < y. ?pts(v6, H).",
      11u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 14. Multi-hop RBAC + !revoked & !allowed negation
    if !check_ok_case(14u64, "rbac_revoke",
      "member(alice, eng). sub_group(eng, staff). group_role(staff, dev). role_inh(dev, base). role_perm(dev, deploy). role_perm(base, read). revoked(alice, deploy). in_group(u, g) :- member(u, g). in_group(u, g2) :- in_group(u, g1), sub_group(g1, g2). eff_role(u, r) :- in_group(u, g), group_role(g, r). eff_role(u, r2) :- eff_role(u, r1), role_inh(r1, r2). raw_perm(u, p) :- eff_role(u, r), role_perm(r, p). allowed(u, p) :- raw_perm(u, p), !revoked(u, p). blocked(u, p) :- raw_perm(u, p), !allowed(u, p). ?allowed(alice, P).",
      8u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 15. Nullary (0-arity) predicates + negation
    if !check_ok_case(15u64, "nullary_pred",
      "edge(a, b). edge(b, c). reach(x, y) :- edge(x, y). reach(x, z) :- reach(x, y), edge(y, z). has_cycle() :- reach(x, x). acyclic() :- !has_cycle(). ?acyclic().",
      4u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 16. Comments (% and //) and quoted strings with spaces/escapes
    if !check_ok_case(16u64, "comments_and_quotes",
      "% percent comment\n// slash comment\nmsg(\"hello world\", 'ok'). out(x) :- msg(\"hello world\", x). ?out(X).",
      1u64, 1i64, pass_cnt, digest, color) { all_ok = false }

    // 17. Semi-Naive vs Naive proof on a 45-node cyclic graph with chords!
    let mut sn_iters: u64 = 0u64
    let mut nv_iters: u64 = 0u64
    let mut sn_evals: u64 = 0u64
    let mut nv_evals: u64 = 0u64
    let mut sn_der: u64 = 0u64
    region pr17 {
      let mut gbuf = alloc<u8>(8192usize) in pr17
      let mut gpos: usize = 0usize
      gpos = gpos + copy_str_to_buf("reach(x,y):-edge(x,y). reach(x,z):-reach(x,y),edge(y,z).\n", gbuf, gpos)
      // 40-node chain + 10 back/chord edges -> deep fixpoint (15+ iterations!)
      for i in 0usize..39usize {
        gpos = gpos + copy_str_to_buf("edge(", gbuf, gpos)
        gpos = gpos + write_u64_dec(gbuf, gpos, i as u64)
        gpos = gpos + copy_str_to_buf(",", gbuf, gpos)
        gpos = gpos + write_u64_dec(gbuf, gpos, (i + 1usize) as u64)
        gpos = gpos + copy_str_to_buf(").\n", gbuf, gpos)
      }
      // Add chord edges (i -> i+5) and 2 back edges
      for i in 0usize..6usize {
        gpos = gpos + copy_str_to_buf("edge(", gbuf, gpos)
        gpos = gpos + write_u64_dec(gbuf, gpos, (i * 5usize) as u64)
        gpos = gpos + copy_str_to_buf(",", gbuf, gpos)
        gpos = gpos + write_u64_dec(gbuf, gpos, (i * 5usize + 3usize) as u64)
        gpos = gpos + copy_str_to_buf(").\n", gbuf, gpos)
      }
      gpos = gpos + copy_str_to_buf("edge(15,10). edge(35,30).\n", gbuf, gpos)

      let mut st_sn = alloc<u64>(16usize) in pr17
      let mut st_nv = alloc<u64>(16usize) in pr17
      let rc_sn: i32 = dl_run_program_ex(gbuf, gpos, false, 4096usize, 4096usize, 512usize, 0i32, false, st_sn)
      let rc_nv: i32 = dl_run_program_ex(gbuf, gpos, true,  4096usize, 4096usize, 512usize, 0i32, false, st_nv)
      sn_iters = st_sn[7usize]; nv_iters = st_nv[7usize]
      sn_evals = st_sn[8usize]; nv_evals = st_nv[8usize]
      sn_der = st_sn[5usize]
      if rc_sn == OK && rc_nv == OK &&
         st_sn[5usize] == st_nv[5usize] &&
         st_sn[9usize] == st_nv[9usize] &&
         sn_evals * 4u64 < nv_evals {
        pass_cnt[0usize] = pass_cnt[0usize] + 1u64
        digest[0usize] = fnv1a_u64(digest[0usize], 17u64)
        digest[0usize] = fnv1a_u64(digest[0usize], st_sn[9usize])
      } else {
        all_ok = false
        stdout_str("FAIL semi_naive_vs_naive_proof\n")
      }
    }

    // 18. Fail-closed: direct negative self-cycle
    if !check_err_case(18u64, "fail_neg_self_cycle",
      "node(a). p(x) :- node(x), !p(x).", ERR_NEG_CYCLE, pass_cnt, digest, color) { all_ok = false }

    // 19. Fail-closed: mutual negative cycle p <-> !q
    if !check_err_case(19u64, "fail_neg_mutual_cycle",
      "node(a). p(x) :- node(x), !q(x). q(x) :- node(x), !p(x).", ERR_NEG_CYCLE, pass_cnt, digest, color) { all_ok = false }

    // 20. Fail-closed: unsafe unbound head variable & head wildcard
    let mut ok20: bool = true
    region pr20 {
      let mut st = alloc<u64>(16usize) in pr20
      let r1: i32 = run_str_case("node(a). bad(x, y) :- node(x).", false, st)
      let r2: i32 = run_str_case("node(a). bad(_) :- node(x).", false, st)
      if r1 != ERR_UNSAFE_VAR || r2 != ERR_UNSAFE_VAR { ok20 = false }
    }
    if ok20 {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], 20u64)
      digest[0usize] = fnv1a_u64(digest[0usize], (0i32 - ERR_UNSAFE_VAR) as u64)
    } else { all_ok = false; stdout_str("FAIL fail_unsafe_head_var\n") }

    // 21. Fail-closed: unsafe unbound negated & comparison variable
    let mut ok21: bool = true
    region pr21 {
      let mut st = alloc<u64>(16usize) in pr21
      let r1: i32 = run_str_case("node(a). bad(x) :- node(x), !edge(x, y).", false, st)
      let r2: i32 = run_str_case("node(a). bad(x) :- node(x), x < y.", false, st)
      if r1 != ERR_UNSAFE_VAR || r2 != ERR_UNSAFE_VAR { ok21 = false }
    }
    if ok21 {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], 21u64)
      digest[0usize] = fnv1a_u64(digest[0usize], (0i32 - ERR_UNSAFE_VAR) as u64)
    } else { all_ok = false; stdout_str("FAIL fail_unsafe_neg_var\n") }

    // 22. Fail-closed: arity mismatch (fact/fact, rule/fact, query/fact)
    let mut ok22: bool = true
    region pr22 {
      let mut st = alloc<u64>(16usize) in pr22
      let r1: i32 = run_str_case("edge(a, b). edge(a, b, c).", false, st)
      let r2: i32 = run_str_case("edge(a, b). p(x) :- edge(x).", false, st)
      let r3: i32 = run_str_case("edge(a, b). ?edge(a).", false, st)
      if r1 != ERR_ARITY || r2 != ERR_ARITY || r3 != ERR_ARITY { ok22 = false }
    }
    if ok22 {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], 22u64)
      digest[0usize] = fnv1a_u64(digest[0usize], (0i32 - ERR_ARITY) as u64)
    } else { all_ok = false; stdout_str("FAIL fail_arity_mismatch\n") }

    // 23. Fail-closed: syntax error, wildcard in fact, NUL byte in input
    let mut ok23: bool = true
    region pr23 {
      let mut st = alloc<u64>(16usize) in pr23
      let r1: i32 = run_str_case("reach(x :- edge(x).", false, st)
      let r2: i32 = run_str_case("edge(a, _).", false, st)
      let mut nb = alloc<u8>(16usize) in pr23
      let _cp: usize = copy_str_to_buf("edge(a,b).", nb, 0usize)
      nb[4usize] = 0u8
      let r3: i32 = dl_run_program_ex(nb, 10usize, false, 64usize, 64usize, 16usize, 0i32, false, st)
      if r1 != ERR_SYNTAX || r2 != ERR_UNSAFE_FACT || r3 != ERR_NUL_BYTE { ok23 = false }
    }
    if ok23 {
      pass_cnt[0usize] = pass_cnt[0usize] + 1u64
      digest[0usize] = fnv1a_u64(digest[0usize], 23u64)
      digest[0usize] = fnv1a_u64(digest[0usize], 2323u64)
    } else { all_ok = false; stdout_str("FAIL fail_syntax_and_nul\n") }

    // 24. Fail-closed: type error comparing int < string
    if !check_err_case(24u64, "fail_type_cmp",
      "mix(1, \"a\"). bad(x) :- mix(x, y), x < y.", ERR_TYPE, pass_cnt, digest, color) { all_ok = false }

    let ratio: f64 = if sn_evals > 0u64 { (nv_evals as f64) / (sn_evals as f64) } else { 0.0f64 }
    stdout_esc(color, if all_ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
    stdout_str(if all_ok { "PASS" } else { "FAIL" })
    stdout_esc(color, "[0m")
    stdout_str(" "); stdout_u64(pass_cnt[0usize]); stdout_str("/24")
    stdout_str(" semi_naive_proof(derived="); stdout_u64(sn_der)
    stdout_str(" sn_iters="); stdout_u64(sn_iters)
    stdout_str(" nv_iters="); stdout_u64(nv_iters)
    stdout_str(" sn_evals="); stdout_u64(sn_evals)
    stdout_str(" nv_evals="); stdout_u64(nv_evals)
    stdout_str(" reduction="); stdout_f64_2(ratio); stdout_str("x)")
    stdout_str(" digest="); stdout_hex64(digest[0usize])
    stdout_str("\n")
    return if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 11. CLI Entrypoint (run, eval, check, selftest, bench, --no-color, NO_COLOR)
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_datalog - Pure-Phase Stratified Semi-Naive Datalog Engine\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_datalog run <file.dl> [--naive] [--stats] [--all] [--no-color]\n")
  stdout_str("  phase_datalog eval <program> [--naive] [--stats] [--all] [--no-color]\n")
  stdout_str("  phase_datalog check <file.dl> [--no-color]\n")
  stdout_str("  phase_datalog selftest [--no-color]\n")
  stdout_str("  phase_datalog bench [--shards 120] [--jobs 1|15] [--no-color]\n")
}

fn run_cli_source(
  src: &[u8], src_len: usize,
  check_only: bool, use_naive: bool, show_stats: bool, show_all: bool, color: bool
) -> i32 {
  region cr {
    let mut st = alloc<u64>(16usize) in cr
    let t0: u64 = now_ns()
    let pmode: i32 = if check_only { -1i32 } else if show_all { 2i32 } else { 1i32 }
    let rc: i32 = dl_run_program_ex(src, src_len, use_naive, 262144usize, 262144usize, 131072usize, pmode, color, st)
    let t1: u64 = now_ns()
    if rc != OK {
      stderr_str("phase_datalog error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    if check_only {
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("OK")
      stdout_esc(color, "[0m")
      stdout_str(" predicates="); stdout_u64(st[0usize])
      stdout_str(" rules="); stdout_u64(st[1usize])
      stdout_str(" facts="); stdout_u64(st[4usize])
      stdout_str(" queries="); stdout_u64(st[11usize])
      stdout_str(" sccs="); stdout_u64(st[2usize])
      stdout_str(" strata="); stdout_u64(st[3usize] + 1u64)
      stdout_str("\n")
      return 0i32
    }
    if show_stats {
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
      stdout_esc(color, "[38;2;140;220;160m")
      stdout_str("stats")
      stdout_esc(color, "[0m")
      stdout_str(" mode="); stdout_str(if use_naive { "naive" } else { "semi-naive" })
      stdout_str(" sccs="); stdout_u64(st[2usize])
      stdout_str(" strata="); stdout_u64(st[3usize] + 1u64)
      stdout_str(" base="); stdout_u64(st[4usize])
      stdout_str(" derived="); stdout_u64(st[5usize])
      stdout_str(" total="); stdout_u64(st[6usize])
      stdout_str(" iters="); stdout_u64(st[7usize])
      stdout_str(" tuple_evals="); stdout_u64(st[8usize])
      stdout_str(" eval_ms="); stdout_f64_2(ms)
      stdout_str(" digest="); stdout_hex64(st[9usize])
      stdout_str("\n")
    }
    return 0i32
  }
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut target = alloc<u8>(65536usize) in mr
    let mut target_len: usize = 0usize
    let mut n_shards: usize = 120usize
    let mut jobs: usize = 1usize
    let mut use_naive: bool = false
    let mut show_stats: bool = false
    let mut show_all: bool = false
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--naive") {
        use_naive = true
      } else if arg_eq(tmp, n, "--stats") {
        show_stats = true
      } else if arg_eq(tmp, n, "--all") {
        show_all = true
      } else if arg_eq(tmp, n, "--shards") {
        if ai + 1usize >= argc { stderr_str("phase_datalog: --shards requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || (pv % 3i64) != 0i64 { stderr_str("phase_datalog: --shards must be positive multiple of 3\n"); return 2i32 }
        n_shards = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_datalog: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_datalog: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_datalog: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_datalog: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if target_len == 0usize {
        if n > 65536usize { stderr_str("phase_datalog: argument too long\n"); return 1i32 }
        for i in 0usize..n { target[i] = tmp[i] }
        target_len = n
      } else {
        stderr_str("phase_datalog: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return cmd_bench(n_shards, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "eval") {
      if target_len == 0usize { stderr_str("phase_datalog: eval requires program text\n"); return 2i32 }
      return run_cli_source(target, target_len, false, use_naive, show_stats, show_all, color)
    }
    if arg_eq(cmd, cmd_len, "run") || arg_eq(cmd, cmd_len, "check") {
      if target_len == 0usize { stderr_str("phase_datalog: missing input file\n"); return 2i32 }
      let is_chk: bool = arg_eq(cmd, cmd_len, "check")
      let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in mr
      let mut flen = alloc<usize>(1usize) in mr
      let frc: i32 = read_file_bytes(target, target_len, fbuf, flen)
      if frc != OK {
        stderr_str("phase_datalog error: "); stderr_str(err_name(frc)); stderr_str("\n")
        return 1i32
      }
      return run_cli_source(fbuf, flen[0usize], is_chk, use_naive, show_stats, show_all, color)
    }
    stderr_str("phase_datalog: unknown command\n")
    return 2i32
  }
}
