// phase_smt.ph
// Pure-Phase zero-unsafe DPLL(T) SMT-LIB 2.6 Solver (EUF + QF_IDL + QF_LIA),
// Proof-Producing Congruence Closure, Cotton-Maler Incremental Difference Logic,
// Exact Rational Dual Simplex + Integrality Parity/Splitting, Model-Based Theory
// Combination (MBTC), and Independent AST Model Verifier.
//
// Core capabilities:
//   - Strict fail-closed SMT-LIB 2.6 lexer & iterative S-expression parser
//     (comments, quoted |symbols|, string literals, keywords, integers, NUL check)
//   - Full quantifier-free elaborator & type checker:
//       declare-sort, declare-fun, declare-const, assert, check-sat, get-model,
//       push/pop incremental stack, let parallel bindings, distinct, ite,
//       and/or/not/=>/xor/=, <=/</>=/>/+/- and linear scalar *.
//     Fails closed on unsupported logics/sorts/quantifiers, division by zero,
//     non-linear multiplication, unbound/duplicate symbols, arity/type mismatch,
//     stack underflow, integer overflow, or arena/capacity limits.
//   - CDCL SAT core (chunked 2-watched literals with blockers, EVSIDS max-heap,
//     phase saving, 1-UIP conflict analysis + minimization + LBD, Luby restarts)
//     coupled via DPLL(T) theory propagation & conflict explanation.
//   - EUF theory solver: proof-producing Congruence Closure with eager Union-Find,
//     signature hash table, use-lists, explanation forest + undo log, and
//     first-class Bool-valued uninterpreted functions via TRUE/FALSE sentinels.
//   - QF_IDL fast-path solver: Cotton-Maler incremental potential maintenance
//     (O(1) consistent edge insertion, O(1) edge backtrack, minimal negative-cycle
//     conflict clause extraction, O(1) integer model extraction).
//   - QF_LIA general linear integer solver: exact i64-rational Dual Simplex with
//     Bland anti-cycling, Farkas conflict explanation, Generalized Integrality
//     Parity detection, and splitting-on-demand B&B.
//   - Model-Based Theory Combination (MBTC) bridging EUF and Arithmetic on shared
//     Int terms (handles implied equalities, coincidental separation, purification).
//   - Completely independent original-AST model verifier run on every SAT answer
//     AND exposed as standalone `check-model <in.smt2> <model.smt2>`.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes, Capacities, Low-Level I/O & Formatting
// ============================================================================

const OK: i32 = 0i32
const STATUS_SAT: i32 = 1i32
const STATUS_UNSAT: i32 = 2i32

const ERR_SYNTAX: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_IO: i32 = -3i32
const ERR_UNSUPPORTED_LOGIC: i32 = -4i32
const ERR_UNSUPPORTED_SORT: i32 = -5i32
const ERR_UNSUPPORTED_QUANT: i32 = -6i32
const ERR_UNSUPPORTED_OP: i32 = -7i32
const ERR_DIV_BY_ZERO: i32 = -8i32
const ERR_NONLINEAR: i32 = -9i32
const ERR_UNBOUND_SYMBOL: i32 = -10i32
const ERR_DUP_SYMBOL: i32 = -11i32
const ERR_ARITY: i32 = -12i32
const ERR_TYPE_MISMATCH: i32 = -13i32
const ERR_STACK_UNDERFLOW: i32 = -14i32
const ERR_NO_MODEL: i32 = -15i32
const ERR_INT_OVERFLOW: i32 = -16i32
const ERR_CAPACITY: i32 = -17i32
const ERR_BAD_MODEL: i32 = -18i32
const ERR_MODEL_SYNTAX: i32 = -19i32
const ERR_ARITH_LIMIT: i32 = -20i32
const ERR_CONFLICT_LIMIT: i32 = -21i32

const NONE_U32: u32 = 4294967295u32
const VAL_UNDEF: u8 = 0u8
const VAL_TRUE: u8 = 1u8
const VAL_FALSE: u8 = 2u8

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const SORT_BOOL: u32 = 0u32
const SORT_INT: u32 = 1u32

const SEXPR_LIST: u8 = 0u8
const SEXPR_SYM: u8 = 1u8
const SEXPR_INT: u8 = 2u8
const SEXPR_STR: u8 = 3u8
const SEXPR_KW: u8 = 4u8

const AST_TRUE: u8 = 1u8
const AST_FALSE: u8 = 2u8
const AST_INT: u8 = 3u8
const AST_APP: u8 = 4u8
const AST_NOT: u8 = 5u8
const AST_AND: u8 = 6u8
const AST_OR: u8 = 7u8
const AST_IMP: u8 = 8u8
const AST_XOR: u8 = 9u8
const AST_EQ: u8 = 10u8
const AST_DISTINCT: u8 = 11u8
const AST_ITE: u8 = 12u8
const AST_ADD: u8 = 13u8
const AST_SUB: u8 = 14u8
const AST_NEG: u8 = 15u8
const AST_MUL: u8 = 16u8
const AST_LE: u8 = 17u8
const AST_LT: u8 = 18u8
const AST_GE: u8 = 19u8
const AST_GT: u8 = 20u8

const VK_BOOL: u8 = 0u8
const VK_EQ: u8 = 1u8
const VK_IDL: u8 = 2u8
const VK_LIA: u8 = 3u8
const VK_BOOL_TERM: u8 = 4u8

const EXP_DIRECT: u8 = 1u8
const EXP_CONG: u8 = 2u8

const W_CHUNK: usize = 8usize
const MAX_PUSH_DEPTH: usize = 64usize
const MAX_PARSE_DEPTH: usize = 512usize
const MAX_LET_BINDINGS: usize = 256usize
const MAX_FILE_BYTES: usize = 4194304usize
const BENCH_CHUNKS: usize = 60usize

const VAR_DECAY_INV: f64 = 1.0526315789473684f64
const VAR_RESCALE_LIM: f64 = 1.0e100f64
const VAR_RESCALE_FAC: f64 = 1.0e-100f64

const MAX_SAFE_I64: i64 = 1000000000000000i64

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_UNSUPPORTED_LOGIC { return "ERR_UNSUPPORTED_LOGIC" }
  if rc == ERR_UNSUPPORTED_SORT { return "ERR_UNSUPPORTED_SORT" }
  if rc == ERR_UNSUPPORTED_QUANT { return "ERR_UNSUPPORTED_QUANT" }
  if rc == ERR_UNSUPPORTED_OP { return "ERR_UNSUPPORTED_OP" }
  if rc == ERR_DIV_BY_ZERO { return "ERR_DIV_BY_ZERO" }
  if rc == ERR_NONLINEAR { return "ERR_NONLINEAR" }
  if rc == ERR_UNBOUND_SYMBOL { return "ERR_UNBOUND_SYMBOL" }
  if rc == ERR_DUP_SYMBOL { return "ERR_DUP_SYMBOL" }
  if rc == ERR_ARITY { return "ERR_ARITY" }
  if rc == ERR_TYPE_MISMATCH { return "ERR_TYPE_MISMATCH" }
  if rc == ERR_STACK_UNDERFLOW { return "ERR_STACK_UNDERFLOW" }
  if rc == ERR_NO_MODEL { return "ERR_NO_MODEL" }
  if rc == ERR_INT_OVERFLOW { return "ERR_INT_OVERFLOW" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_MODEL { return "ERR_BAD_MODEL" }
  if rc == ERR_MODEL_SYNTAX { return "ERR_MODEL_SYNTAX" }
  if rc == ERR_ARITH_LIMIT { return "ERR_ARITH_LIMIT" }
  if rc == ERR_CONFLICT_LIMIT { return "ERR_CONFLICT_LIMIT" }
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

fn buf_push_byte(buf: &mut [u8], pos: &mut [usize], b: u8) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p >= buf.len() { return false }
  buf[p] = b
  pos[0usize] = p + 1usize
  return true
}

fn buf_push_str(buf: &mut [u8], pos: &mut [usize], s: str) -> bool
  requires pos.len() >= 1usize
{
  let n: usize = s.len()
  let p: usize = pos[0usize]
  if p + n > buf.len() { return false }
  for i in 0usize..n { buf[p + i] = str_byte(s, i) }
  pos[0usize] = p + n
  return true
}

fn buf_push_slice(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p + len > buf.len() { return false }
  for i in 0usize..len { buf[p + i] = src[off + i] }
  pos[0usize] = p + len
  return true
}

fn buf_push_u64(buf: &mut [u8], pos: &mut [usize], val: u64) -> bool
  requires pos.len() >= 1usize
{
  if val == 0u64 { return buf_push_byte(buf, pos, 48u8) }
  let p: usize = pos[0usize]
  let mut n: usize = 0usize
  let mut v: u64 = val
  while v > 0u64 {
    if p + n >= buf.len() { return false }
    buf[p + n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  let mut lo: usize = 0usize
  let mut hi: usize = n - 1usize
  while lo < hi {
    let t: u8 = buf[p + lo]
    buf[p + lo] = buf[p + hi]
    buf[p + hi] = t
    lo = lo + 1usize
    hi = hi - 1usize
  }
  pos[0usize] = p + n
  return true
}

fn buf_push_i64(buf: &mut [u8], pos: &mut [usize], val: i64) -> bool
  requires pos.len() >= 1usize
{
  if val < 0i64 {
    if !buf_push_byte(buf, pos, 45u8) { return false }
    let mag: u64 = 0u64 - (val as u64)
    return buf_push_u64(buf, pos, mag)
  }
  return buf_push_u64(buf, pos, val as u64)
}

fn buf_push_smt_i64(buf: &mut [u8], pos: &mut [usize], val: i64) -> bool
  requires pos.len() >= 1usize
{
  if val < 0i64 {
    if !buf_push_byte(buf, pos, 40u8) { return false }
    if !buf_push_byte(buf, pos, 45u8) { return false }
    if !buf_push_byte(buf, pos, 32u8) { return false }
    let mag: u64 = wrapping_sub(0u64, val as u64)
    if !buf_push_u64(buf, pos, mag) { return false }
    return buf_push_byte(buf, pos, 41u8)
  }
  return buf_push_u64(buf, pos, val as u64)
}

fn eq1(b: &[u8], o: usize, l: usize, c0: u8) -> bool {
  return l == 1usize && b[o] == c0
}
fn eq2(b: &[u8], o: usize, l: usize, c0: u8, c1: u8) -> bool {
  return l == 2usize && o + 2usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1
}
fn eq3(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8) -> bool {
  return l == 3usize && o + 3usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2
}
fn eq4(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8) -> bool {
  return l == 4usize && o + 4usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3
}
fn eq5(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8) -> bool {
  return l == 5usize && o + 5usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4
}
fn eq6(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8) -> bool {
  return l == 6usize && o + 6usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 && b[o + 4usize] == c4 && b[o + 5usize] == c5
}
fn eq8(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8, c7: u8) -> bool {
  return l == 8usize && o + 8usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 &&
         b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6 && b[o + 7usize] == c7
}
fn eq9(b: &[u8], o: usize, l: usize, c0: u8, c1: u8, c2: u8, c3: u8, c4: u8, c5: u8, c6: u8, c7: u8, c8: u8) -> bool {
  return l == 9usize && o + 9usize <= b.len() && b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2 && b[o + 3usize] == c3 &&
         b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6 && b[o + 7usize] == c7 && b[o + 8usize] == c8
}
fn eq_kw_set_option(b: &[u8], o: usize, l: usize) -> bool {
  return l == 10usize && o + 10usize <= b.len() && b[o] == 115u8 && b[o + 1usize] == 101u8 && b[o + 2usize] == 116u8 && b[o + 3usize] == 45u8 &&
         b[o + 4usize] == 111u8 && b[o + 5usize] == 112u8 && b[o + 6usize] == 116u8 && b[o + 7usize] == 105u8 &&
         b[o + 8usize] == 111u8 && b[o + 9usize] == 110u8
}
fn eq_kw_declare_sort(b: &[u8], o: usize, l: usize) -> bool {
  return l == 12usize && o + 12usize <= b.len() && b[o] == 100u8 && b[o + 1usize] == 101u8 && b[o + 2usize] == 99u8 && b[o + 3usize] == 108u8 &&
         b[o + 4usize] == 97u8 && b[o + 5usize] == 114u8 && b[o + 6usize] == 101u8 && b[o + 7usize] == 45u8 &&
         b[o + 8usize] == 115u8 && b[o + 9usize] == 111u8 && b[o + 10usize] == 114u8 && b[o + 11usize] == 116u8
}
fn eq_kw_declare_const(b: &[u8], o: usize, l: usize) -> bool {
  return l == 13usize && o + 13usize <= b.len() && b[o] == 100u8 && b[o + 1usize] == 101u8 && b[o + 2usize] == 99u8 && b[o + 3usize] == 108u8 &&
         b[o + 4usize] == 97u8 && b[o + 5usize] == 114u8 && b[o + 6usize] == 101u8 && b[o + 7usize] == 45u8 &&
         b[o + 8usize] == 99u8 && b[o + 9usize] == 111u8 && b[o + 10usize] == 110u8 && b[o + 11usize] == 115u8 &&
         b[o + 12usize] == 116u8
}
fn eq_kw_declare_fun(b: &[u8], o: usize, l: usize) -> bool {
  return l == 11usize && o + 11usize <= b.len() && b[o] == 100u8 && b[o + 1usize] == 101u8 && b[o + 2usize] == 99u8 && b[o + 3usize] == 108u8 &&
         b[o + 4usize] == 97u8 && b[o + 5usize] == 114u8 && b[o + 6usize] == 101u8 && b[o + 7usize] == 45u8 &&
         b[o + 8usize] == 102u8 && b[o + 9usize] == 117u8 && b[o + 10usize] == 110u8
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let mut p = alloc<usize>(1usize) in r
    p[0usize] = 0usize
    let _ok: bool = buf_push_u64(b, p, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..p[0usize]])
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

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if off + len > buf.len() { return false }
  let sub: &[u8] = &buf[off..(off + len)]
  for i in 0usize..len {
    if sub[i] != str_byte(s, i) { return false }
  }
  return true
}

fn slices_eq(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool {
  if al != bl { return false }
  if ao + al > a.len() || bo + bl > b.len() { return false }
  let sa: &[u8] = &a[ao..(ao + al)]
  let sb: &[u8] = &b[bo..(bo + bl)]
  for i in 0usize..al {
    if sa[i] != sb[i] { return false }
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

fn read_file_bytes(path: &[u8], plen: usize, out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen > path.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
  if (sz as usize) > out_buf.len() { let _c: i32 = close_fd(fd); return ERR_CAPACITY }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut out_buf[got..want], want - got)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  return OK
}

fn write_file_bytes(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen {
    let n: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return OK
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut x: u64 = v
  for _i in 0usize..8usize {
    h = wrapping_mul(h ^ (x & 255u64), FNV_PRIME)
    x = x >> 8u64
  }
  return h
}


fn is_ws(c: u8) -> bool {
  return c <= 32u8 && ((4294977024u64 >> ((c as u64) & 63u64)) & 1u64) != 0u64
}

fn is_digit(c: u8) -> bool {
  return c >= 48u8 && c <= 57u8
}

fn is_sym_char(c: u8) -> bool {
  if c < 64u8 {
    return ((17582031444648132608u64 >> ((c as u64) & 63u64)) & 1u64) != 0u64
  }
  if c < 128u8 {
    return ((5188146765496319999u64 >> (((c - 64u8) as u64) & 63u64)) & 1u64) != 0u64
  }
  return false
}

fn safe_add_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  if a > MAX_SAFE_I64 || a < (0i64 - MAX_SAFE_I64) { return false }
  if b > MAX_SAFE_I64 || b < (0i64 - MAX_SAFE_I64) { return false }
  let s: i64 = a + b
  if s > MAX_SAFE_I64 || s < (0i64 - MAX_SAFE_I64) { return false }
  out[0usize] = s
  return true
}

fn safe_sub_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  if a > MAX_SAFE_I64 || a < (0i64 - MAX_SAFE_I64) { return false }
  if b > MAX_SAFE_I64 || b < (0i64 - MAX_SAFE_I64) { return false }
  let s: i64 = a - b
  if s > MAX_SAFE_I64 || s < (0i64 - MAX_SAFE_I64) { return false }
  out[0usize] = s
  return true
}

fn safe_mul_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  if a == 0i64 || b == 0i64 { out[0usize] = 0i64; return true }
  let aa: i64 = if a < 0i64 { 0i64 - a } else { a }
  let bb: i64 = if b < 0i64 { 0i64 - b } else { b }
  if aa > MAX_SAFE_I64 || bb > MAX_SAFE_I64 { return false }
  if aa > (MAX_SAFE_I64 / bb) { return false }
  out[0usize] = a * b
  return true
}

fn abs_i64(x: i64) -> i64 {
  if x < 0i64 { return 0i64 - x }
  return x
}

fn gcd_i64(a_in: i64, b_in: i64) -> i64 {
  let mut a: i64 = abs_i64(a_in)
  let mut b: i64 = abs_i64(b_in)
  while b != 0i64 {
    let t: i64 = a % b
    a = b
    b = t
  }
  if a == 0i64 { return 1i64 }
  return a
}

// Exact rational arithmetic (num, den > 0, gcd(|num|, den) == 1)
fn rat_norm(n_in: i64, d_in: i64, out_n: &mut [i64], out_d: &mut [i64]) -> bool {
  if d_in == 0i64 { return false }
  let mut n: i64 = n_in
  let mut d: i64 = d_in
  if d < 0i64 {
    if n < (0i64 - MAX_SAFE_I64) || d < (0i64 - MAX_SAFE_I64) { return false }
    n = 0i64 - n
    d = 0i64 - d
  }
  if n == 0i64 { out_n[0usize] = 0i64; out_d[0usize] = 1i64; return true }
  let g: i64 = gcd_i64(n, d)
  n = n / g
  d = d / g
  if abs_i64(n) > MAX_SAFE_I64 || d > MAX_SAFE_I64 { return false }
  out_n[0usize] = n
  out_d[0usize] = d
  return true
}

fn rat_add(an: i64, ad: i64, bn: i64, bd: i64, out_n: &mut [i64], out_d: &mut [i64]) -> bool {
  if an == 0i64 { out_n[0usize] = bn; out_d[0usize] = bd; return true }
  if bn == 0i64 { out_n[0usize] = an; out_d[0usize] = ad; return true }
  let g: i64 = gcd_i64(ad, bd)
  let ad1: i64 = ad / g
  let bd1: i64 = bd / g
  let aa: i64 = abs_i64(an)
  let ab: i64 = abs_i64(bn)
  if aa > MAX_SAFE_I64 || bd1 > MAX_SAFE_I64 || (bd1 > 0i64 && aa > MAX_SAFE_I64 / bd1) { return false }
  if ab > MAX_SAFE_I64 || ad1 > MAX_SAFE_I64 || (ad1 > 0i64 && ab > MAX_SAFE_I64 / ad1) { return false }
  let t1: i64 = an * bd1
  let t2: i64 = bn * ad1
  let sn: i64 = t1 + t2
  if abs_i64(sn) > MAX_SAFE_I64 { return false }
  if ad1 > MAX_SAFE_I64 || bd > MAX_SAFE_I64 || (bd > 0i64 && ad1 > MAX_SAFE_I64 / bd) { return false }
  let sd: i64 = ad1 * bd
  return rat_norm(sn, sd, out_n, out_d)
}

fn rat_sub(an: i64, ad: i64, bn: i64, bd: i64, out_n: &mut [i64], out_d: &mut [i64]) -> bool {
  return rat_add(an, ad, 0i64 - bn, bd, out_n, out_d)
}

fn rat_mul(an: i64, ad: i64, bn: i64, bd: i64, out_n: &mut [i64], out_d: &mut [i64]) -> bool {
  if an == 0i64 || bn == 0i64 { out_n[0usize] = 0i64; out_d[0usize] = 1i64; return true }
  let g1: i64 = gcd_i64(an, bd)
  let g2: i64 = gcd_i64(bn, ad)
  let an1: i64 = an / g1
  let bd1: i64 = bd / g1
  let bn1: i64 = bn / g2
  let ad1: i64 = ad / g2
  let aan: i64 = abs_i64(an1)
  let abn: i64 = abs_i64(bn1)
  if aan > MAX_SAFE_I64 || abn > MAX_SAFE_I64 || (abn > 0i64 && aan > MAX_SAFE_I64 / abn) { return false }
  if ad1 > MAX_SAFE_I64 || bd1 > MAX_SAFE_I64 || (bd1 > 0i64 && ad1 > MAX_SAFE_I64 / bd1) { return false }
  return rat_norm(an1 * bn1, ad1 * bd1, out_n, out_d)
}

fn rat_div(an: i64, ad: i64, bn: i64, bd: i64, out_n: &mut [i64], out_d: &mut [i64]) -> bool {
  if bn == 0i64 { return false }
  if bn < 0i64 {
    return rat_mul(an, ad, 0i64 - bd, 0i64 - bn, out_n, out_d)
  }
  return rat_mul(an, ad, bd, bn, out_n, out_d)
}

fn rat_cmp_i64(an: i64, ad: i64, bi: i64) -> i32 {
  // Compare an/ad vs bi/1 (ad > 0)
  // Avoid overflow by comparing floor quotient & remainder
  let q: i64 = an / ad
  let rem: i64 = an % ad
  if rem == 0i64 {
    if q < bi { return -1i32 }
    if q > bi { return 1i32 }
    return 0i32
  }
  if rem > 0i64 {
    // an/ad is strictly between q and q + 1
    if q >= bi { return 1i32 }
    return -1i32
  }
  // rem < 0: an/ad is strictly between q - 1 and q
  if q <= bi { return -1i32 }
  return 1i32
}

fn rat_floor(an: i64, ad: i64) -> i64 {
  let q: i64 = an / ad
  let r: i64 = an % ad
  if r < 0i64 { return q - 1i64 }
  return q
}

// ============================================================================
// 2. Strict Fail-Closed SMT-LIB 2.6 Lexer & Iterative S-Expression Parser
// ============================================================================

fn parse_sexprs(
  src: &[u8], src_len: usize,
  sx_kind: &mut [u8], sx_off: &mut [u32], sx_len: &mut [u32],
  sx_next: &mut [u32], sx_ival: &mut [i64],
  par_stack: &mut [u32], tail_stack: &mut [u32],
  out_count: &mut [usize]
) -> i32
  requires par_stack.len() >= 1usize && tail_stack.len() >= 1usize && out_count.len() >= 1usize
{
  let max_nodes: usize = sx_kind.len()
  if max_nodes < 2usize || sx_off.len() < max_nodes || sx_len.len() < max_nodes || sx_next.len() < max_nodes || sx_ival.len() < max_nodes { return ERR_CAPACITY }
  if src_len > src.len() { return ERR_CAPACITY }
  let sbuf: &[u8] = &src[0usize..src_len]

  // Node 0 is synthetic root list holding top-level commands
  sx_kind[0usize] = SEXPR_LIST
  sx_off[0usize] = NONE_U32
  sx_len[0usize] = 0u32
  sx_next[0usize] = NONE_U32
  sx_ival[0usize] = 0i64
  let mut n_nodes: usize = 1usize

  let max_depth: usize = par_stack.len()
  if tail_stack.len() < max_depth { return ERR_CAPACITY }
  let mut depth: usize = 0usize
  let mut cur_pid: usize = 0usize
  let mut cur_tail: u32 = NONE_U32
  let mut cur_len: u32 = 0u32
  par_stack[0usize] = 0u32
  tail_stack[0usize] = NONE_U32

  let mut pos: usize = 0usize
    while pos < src_len {
      if pos >= sbuf.len() { return ERR_CAPACITY }
      let c: u8 = sbuf[pos]
      if c == 0u8 { return ERR_NUL_BYTE }
      if c == 32u8 {
        pos = pos + 1usize
      } else if is_ws(c) {
        pos = pos + 1usize
      } else if c == 59u8 {
        // ';' comment to end of line
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          let cc: u8 = sbuf[pos]
          if cc == 10u8 { break }
          if cc == 0u8 { return ERR_NUL_BYTE }
          pos = pos + 1usize
        }
      } else if c == 40u8 {
        // '(' open list
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() { return ERR_CAPACITY }
        let d1: usize = depth + 1usize
        if d1 >= max_depth || depth >= tail_stack.len() || d1 >= par_stack.len() || d1 >= tail_stack.len() { return ERR_CAPACITY }
        if cur_pid >= sx_off.len() || cur_pid >= sx_len.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        sx_kind[ni] = SEXPR_LIST
        sx_off[ni] = NONE_U32
        sx_len[ni] = 0u32
        sx_next[ni] = NONE_U32
        sx_ival[ni] = 0i64

        // Link into parent
        if cur_tail == NONE_U32 {
          sx_off[cur_pid] = nid
        } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        tail_stack[depth] = nid
        sx_len[cur_pid] = cur_len + 1u32

        depth = d1
        par_stack[d1] = nid
        tail_stack[d1] = NONE_U32
        cur_pid = ni
        cur_tail = NONE_U32
        cur_len = 0u32
        pos = pos + 1usize
      } else if c == 41u8 {
        // ')' close list
        if depth == 0usize { return ERR_SYNTAX }
        if cur_pid >= sx_len.len() { return ERR_CAPACITY }
        sx_len[cur_pid] = cur_len
        depth = depth - 1usize
        if depth >= par_stack.len() || depth >= tail_stack.len() { return ERR_CAPACITY }
        cur_pid = par_stack[depth] as usize
        if cur_pid >= sx_len.len() { return ERR_CAPACITY }
        cur_tail = tail_stack[depth]
        cur_len = sx_len[cur_pid]
        pos = pos + 1usize
      } else if c == 124u8 {
        // '|' quoted symbol
        pos = pos + 1usize
        let start: usize = pos
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          let pch: u8 = sbuf[pos]
          if pch == 124u8 { break }
          if pch == 0u8 { return ERR_NUL_BYTE }
          if pch == 92u8 { return ERR_SYNTAX }
          pos = pos + 1usize
        }
        if pos >= src_len { return ERR_SYNTAX }
        let tlen: usize = pos - start
        if tlen == 0usize { return ERR_SYNTAX }
        pos = pos + 1usize
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() || cur_pid >= sx_off.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        sx_kind[ni] = SEXPR_SYM
        sx_off[ni] = start as u32
        sx_len[ni] = tlen as u32
        sx_next[ni] = NONE_U32
        sx_ival[ni] = 0i64
        if cur_tail == NONE_U32 { sx_off[cur_pid] = nid } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        cur_tail = nid
        cur_len = cur_len + 1u32
      } else if c == 34u8 {
        // '"' string literal (SMT-LIB 2.6 uses "" for escaped quote)
        pos = pos + 1usize
        let start: usize = pos
        let mut closed: bool = false
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          let sch: u8 = sbuf[pos]
          if sch == 0u8 { return ERR_NUL_BYTE }
          if sch == 34u8 {
            let p1: usize = pos + 1usize
            if p1 < src_len && p1 < sbuf.len() && sbuf[p1] == 34u8 {
              pos = pos + 2usize
            } else {
              closed = true
              break
            }
          } else {
            pos = pos + 1usize
          }
        }
        if !closed { return ERR_SYNTAX }
        let tlen: usize = pos - start
        pos = pos + 1usize
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() || cur_pid >= sx_off.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        sx_kind[ni] = SEXPR_STR
        sx_off[ni] = start as u32
        sx_len[ni] = tlen as u32
        sx_next[ni] = NONE_U32
        sx_ival[ni] = 0i64
        if cur_tail == NONE_U32 { sx_off[cur_pid] = nid } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        cur_tail = nid
        cur_len = cur_len + 1u32
      } else if c == 58u8 {
        // ':' keyword
        let start: usize = pos
        pos = pos + 1usize
        if pos >= src_len || pos >= sbuf.len() { return ERR_SYNTAX }
        let kc0: u8 = sbuf[pos]
        if !is_sym_char(kc0) {
          if kc0 == 0u8 { return ERR_NUL_BYTE }
          return ERR_SYNTAX
        }
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          if !is_sym_char(sbuf[pos]) { break }
          pos = pos + 1usize
        }
        let tlen: usize = pos - start
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() || cur_pid >= sx_off.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        sx_kind[ni] = SEXPR_KW
        sx_off[ni] = start as u32
        sx_len[ni] = tlen as u32
        sx_next[ni] = NONE_U32
        sx_ival[ni] = 0i64
        if cur_tail == NONE_U32 { sx_off[cur_pid] = nid } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        cur_tail = nid
        cur_len = cur_len + 1u32
      } else if is_digit(c) {
        let start: usize = pos
        let mut val: i64 = (c - 48u8) as i64
        pos = pos + 1usize
        let mut has_dot: bool = false
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          let ch: u8 = sbuf[pos]
          if !is_sym_char(ch) { break }
          if ch == 46u8 {
            has_dot = true
            pos = pos + 1usize
          } else if is_digit(ch) {
            if !has_dot {
              if val > (MAX_SAFE_I64 / 10i64) { return ERR_INT_OVERFLOW }
              val = val * 10i64 + ((ch - 48u8) as i64)
              if val > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
            }
            pos = pos + 1usize
          } else {
            return ERR_SYNTAX
          }
        }
        if has_dot { return ERR_UNSUPPORTED_SORT }
        let tlen: usize = pos - start
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() || cur_pid >= sx_off.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        sx_kind[ni] = SEXPR_INT
        sx_off[ni] = start as u32
        sx_len[ni] = tlen as u32
        sx_next[ni] = NONE_U32
        sx_ival[ni] = val
        if cur_tail == NONE_U32 { sx_off[cur_pid] = nid } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        cur_tail = nid
        cur_len = cur_len + 1u32
      } else if is_sym_char(c) {
        let start: usize = pos
        pos = pos + 1usize
        while pos < src_len {
          if pos >= sbuf.len() { return ERR_CAPACITY }
          let sc: u8 = sbuf[pos]
          if (sc >= 97u8 && sc <= 122u8) || (sc >= 48u8 && sc <= 57u8) || sc == 45u8 || sc == 95u8 {
            pos = pos + 1usize
          } else if is_sym_char(sc) {
            pos = pos + 1usize
          } else {
            break
          }
        }
        let tlen: usize = pos - start
        if n_nodes >= max_nodes || n_nodes >= sx_kind.len() || n_nodes >= sx_off.len() || n_nodes >= sx_len.len() || n_nodes >= sx_next.len() || n_nodes >= sx_ival.len() || cur_pid >= sx_off.len() { return ERR_CAPACITY }
        let ni: usize = n_nodes
        let nid: u32 = ni as u32
        n_nodes = ni + 1usize
        // Allow signed integer literal like -42 if strictly '-' followed by digits
        let mut is_neg_int: bool = false
        let mut neg_val: i64 = 0i64
        if c == 45u8 && tlen >= 2usize {
          if start + tlen > sbuf.len() { return ERR_CAPACITY }
          is_neg_int = true
          for j in 1usize..tlen {
            let ch: u8 = sbuf[start + j]
            if !is_digit(ch) { is_neg_int = false; break }
            if neg_val > (MAX_SAFE_I64 / 10i64) { return ERR_INT_OVERFLOW }
            neg_val = neg_val * 10i64 + ((ch - 48u8) as i64)
            if neg_val > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
          }
        }
        if is_neg_int {
          sx_kind[ni] = SEXPR_INT
          sx_ival[ni] = 0i64 - neg_val
        } else {
          sx_kind[ni] = SEXPR_SYM
          sx_ival[ni] = 0i64
        }
        sx_off[ni] = start as u32
        sx_len[ni] = tlen as u32
        sx_next[ni] = NONE_U32
        if cur_tail == NONE_U32 { sx_off[cur_pid] = nid } else {
          let ctu: usize = cur_tail as usize
          if ctu >= sx_next.len() { return ERR_CAPACITY }
          sx_next[ctu] = nid
        }
        cur_tail = nid
        cur_len = cur_len + 1u32
      } else {
        return ERR_SYNTAX
      }
    }

    if depth != 0usize { return ERR_SYNTAX }
    if sx_len.len() < 1usize { return ERR_CAPACITY }
    sx_len[0usize] = cur_len
    out_count[0usize] = n_nodes
    return OK
}

// ============================================================================
// 3. SMT-LIB 2.6 Scoped Sort/Symbol Tables & Typed Term Elaborator
// ============================================================================

fn lookup_sort(
  src: &[u8], off: usize, len: usize,
  n_sorts: usize, sort_off: &[u32], sort_len: &[u32]
) -> i32 {
  if eq4(src, off, len, 66u8, 111u8, 111u8, 108u8) { return SORT_BOOL as i32 }
  if eq3(src, off, len, 73u8, 110u8, 116u8) { return SORT_INT as i32 }
  for i in 2usize..n_sorts {
    if slices_eq(src, off, len, src, sort_off[i] as usize, sort_len[i] as usize) {
      return i as i32
    }
  }
  return -1i32
}

fn lookup_sym(
  src: &[u8], off: usize, len: usize,
  n_syms: usize, sym_off: &[u32], sym_len: &[u32]
) -> i32 {
  if len == 0usize || off >= src.len() { return -1i32 }
  let c0: u8 = src[off]
  let ul: u32 = len as u32
  if len == 1usize {
    let mut i: usize = n_syms
    while i > 0usize {
      i = i - 1usize
      if sym_len[i] == 1u32 {
        let so: usize = sym_off[i] as usize
        if so < src.len() && src[so] == c0 { return i as i32 }
      }
    }
    return -1i32
  }
  if len == 2usize && off + 1usize < src.len() {
    let c1: u8 = src[off + 1usize]
    let mut i: usize = n_syms
    while i > 0usize {
      i = i - 1usize
      if sym_len[i] == 2u32 {
        let so: usize = sym_off[i] as usize
        if so + 1usize < src.len() && src[so] == c0 && src[so + 1usize] == c1 { return i as i32 }
      }
    }
    return -1i32
  }
  let mut i: usize = n_syms
  while i > 0usize {
    i = i - 1usize
    if sym_len[i] == ul {
      let so: usize = sym_off[i] as usize
      if so < src.len() && src[so] == c0 && slices_eq(src, off, len, src, so, len) {
        return i as i32
      }
    }
  }
  return -1i32
}

fn add_ast_node(
  kind: u8, sort: u32, sym: u32, ival: i64, arg_off: u32, arg_len: u32,
  ast_kind: &mut [u8], ast_sort: &mut [u32], ast_sym: &mut [u32],
  ast_ival: &mut [i64], ast_aoff: &mut [u32], ast_alen: &mut [u32],
  ast_cnt: &mut [usize]
) -> i32 {
  let id: usize = ast_cnt[0usize]
  if id >= ast_kind.len() { return ERR_CAPACITY }
  ast_kind[id] = kind
  ast_sort[id] = sort
  ast_sym[id] = sym
  ast_ival[id] = ival
  ast_aoff[id] = arg_off
  ast_alen[id] = arg_len
  ast_cnt[0usize] = id + 1usize
  return id as i32
}

fn is_const_zero_ast(
  nid: u32, ast_kind: &[u8], ast_ival: &[i64], ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32]
) -> bool {
  let k: u8 = ast_kind[nid as usize]
  if k == AST_INT { return ast_ival[nid as usize] == 0i64 }
  if k == AST_NEG && ast_alen[nid as usize] == 1u32 {
    return is_const_zero_ast(ast_args[ast_aoff[nid as usize] as usize], ast_kind, ast_ival, ast_aoff, ast_alen, ast_args)
  }
  return false
}


fn elaborate_term(
  sx_id: u32, depth: usize,
  src: &[u8],
  sx_kind: &[u8], sx_off: &[u32], sx_len: &[u32], sx_next: &[u32], sx_ival: &[i64],
  n_syms: usize, sym_off: &[u32], sym_len: &[u32], sym_arity: &[u32], sym_aoff: &[u32], sym_asorts: &[u32], sym_ret: &[u32],
  let_n: usize, let_off: &mut [u32], let_len: &mut [u32], let_ast: &mut [u32],
  ast_kind: &mut [u8], ast_sort: &mut [u32], ast_sym: &mut [u32],
  ast_ival: &mut [i64], ast_aoff: &mut [u32], ast_alen: &mut [u32],
  ast_args: &mut [u32], ast_cnt: &mut [usize], ast_arg_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize
) -> i32 {
  if depth >= 128usize { return ERR_CAPACITY }
  if ast_arg_cnt.len() < 1usize { return ERR_CAPACITY }
  let sxu: usize = sx_id as usize
  if sxu >= sx_kind.len() || sxu >= sx_ival.len() || sxu >= sx_off.len() || sxu >= sx_len.len() { return ERR_CAPACITY }
  let sk: u8 = sx_kind[sxu]

  if sk == SEXPR_INT {
    return add_ast_node(AST_INT, SORT_INT, NONE_U32, sx_ival[sxu], 0u32, 0u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if sk == SEXPR_SYM {
    let off: usize = sx_off[sxu] as usize
    let len: usize = sx_len[sxu] as usize
    if len == 4usize && eq4(src, off, len, 116u8, 114u8, 117u8, 101u8) {
      return add_ast_node(AST_TRUE, SORT_BOOL, NONE_U32, 1i64, 0u32, 0u32,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
    }
    if len == 5usize && eq5(src, off, len, 102u8, 97u8, 108u8, 115u8, 101u8) {
      return add_ast_node(AST_FALSE, SORT_BOOL, NONE_U32, 0i64, 0u32, 0u32,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
    }
    // Check lexical let bindings (innermost first)
    if let_n > 0usize && len > 0usize && off < src.len() {
      let c0: u8 = src[off]
      let ul: u32 = len as u32
      let mut li: usize = let_n
      while li > 0usize {
        li = li - 1usize
        if li >= let_len.len() || li >= let_off.len() || li >= let_ast.len() { return ERR_CAPACITY }
        if let_len[li] == ul {
          let lo: usize = let_off[li] as usize
          if lo < src.len() && src[lo] == c0 {
            if len == 1usize || slices_eq(src, off, len, src, lo, len) {
              return let_ast[li] as i32
            }
          }
        }
      }
    }
    // Check declared 0-arg symbols
    let sid: i32 = lookup_sym(src, off, len, n_syms, sym_off, sym_len)
    if sid < 0i32 { return ERR_UNBOUND_SYMBOL }
    let sidu: usize = sid as usize
    if sidu >= sym_arity.len() || sidu >= sym_ret.len() { return ERR_CAPACITY }
    if sym_arity[sidu] != 0u32 { return ERR_ARITY }
    return add_ast_node(AST_APP, sym_ret[sidu], sid as u32, 0i64, 0u32, 0u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if sk != SEXPR_LIST { return ERR_SYNTAX }
  let head: u32 = sx_off[sxu]
  let nchild: u32 = sx_len[sxu]
  if head == NONE_U32 || nchild == 0u32 { return ERR_SYNTAX }
  let headu: usize = head as usize
  if headu >= sx_kind.len() || headu >= sx_off.len() || headu >= sx_len.len() || headu >= sx_next.len() { return ERR_CAPACITY }
  if sx_kind[headu] != SEXPR_SYM { return ERR_SYNTAX }

  let hoff: usize = sx_off[headu] as usize
  let hlen: usize = sx_len[headu] as usize
  let hc0: u8 = if hoff < src.len() { src[hoff] } else { 0u8 }
  let n_args: usize = (nchild - 1u32) as usize

  // Fail closed on quantifiers (forall, exists)
  if hlen == 6usize && ((hc0 == 102u8 && eq6(src, hoff, hlen, 102u8, 111u8, 114u8, 97u8, 108u8, 108u8)) ||
     (hc0 == 101u8 && eq6(src, hoff, hlen, 101u8, 120u8, 105u8, 115u8, 116u8, 115u8))) {
    return ERR_UNSUPPORTED_QUANT
  }

  // Handle let: (let ((x1 e1) (x2 e2) ...) body) with strict parallel binding
  if hlen == 3usize && hc0 == 108u8 && eq3(src, hoff, hlen, 108u8, 101u8, 116u8) {
    if n_args != 2usize { return ERR_ARITY }
    let blist: u32 = sx_next[headu]
    let blistu: usize = blist as usize
    if blistu >= sx_next.len() || blistu >= sx_kind.len() || blistu >= sx_len.len() || blistu >= sx_off.len() { return ERR_CAPACITY }
    let body: u32 = sx_next[blistu]
    if sx_kind[blistu] != SEXPR_LIST { return ERR_SYNTAX }
    let nb: usize = sx_len[blistu] as usize
    if nb == 0usize { return ERR_SYNTAX }
    if let_n + nb > MAX_LET_BINDINGS || let_n + nb > let_off.len() || let_n + nb > let_len.len() || let_n + nb > let_ast.len() { return ERR_CAPACITY }
    if sp + (nb * 3usize) > ustk.len() { return ERR_CAPACITY }
    let off_b: usize = sp
    let len_b: usize = sp + nb
    let ast_b: usize = sp + nb * 2usize
    let next_sp: usize = sp + nb * 3usize
    let mut cur: u32 = sx_off[blistu]
    let mut bi: usize = 0usize
    while cur != NONE_U32 {
      let curu: usize = cur as usize
      if curu >= sx_kind.len() || curu >= sx_len.len() || curu >= sx_off.len() || curu >= sx_next.len() { return ERR_CAPACITY }
      if sx_kind[curu] != SEXPR_LIST || sx_len[curu] != 2u32 { return ERR_SYNTAX }
      let bvar: u32 = sx_off[curu]
      let bvaru: usize = bvar as usize
      if bvaru >= sx_next.len() || bvaru >= sx_kind.len() || bvaru >= sx_off.len() || bvaru >= sx_len.len() { return ERR_CAPACITY }
      let bexpr: u32 = sx_next[bvaru]
      if sx_kind[bvaru] != SEXPR_SYM { return ERR_SYNTAX }
      let bo: u32 = sx_off[bvaru]
      let bl: u32 = sx_len[bvaru]
      if off_b + bi > ustk.len() || len_b + bi > ustk.len() { return ERR_CAPACITY }
      for pj in 0usize..bi {
        if slices_eq(src, bo as usize, bl as usize, src, ustk[off_b + pj] as usize, ustk[len_b + pj] as usize) {
          return ERR_DUP_SYMBOL
        }
      }
      let er: i32 = elaborate_term(
        bexpr, depth + 1usize, src, sx_kind, sx_off, sx_len, sx_next, sx_ival,
        n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
        let_n, let_off, let_len, let_ast,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args, ast_cnt, ast_arg_cnt,
        ustk, next_sp
      )
      if er < 0i32 { return er }
      let obi: usize = off_b + bi
      let lbi: usize = len_b + bi
      let abi: usize = ast_b + bi
      if obi >= ustk.len() || lbi >= ustk.len() || abi >= ustk.len() { return ERR_CAPACITY }
      ustk[obi] = bo
      ustk[lbi] = bl
      ustk[abi] = er as u32
      bi = bi + 1usize
      cur = sx_next[curu]
    }
    if off_b + nb > ustk.len() || len_b + nb > ustk.len() || ast_b + nb > ustk.len() { return ERR_CAPACITY }
    for j in 0usize..nb {
      let_off[let_n + j] = ustk[off_b + j]
      let_len[let_n + j] = ustk[len_b + j]
      let_ast[let_n + j] = ustk[ast_b + j]
    }
    return elaborate_term(
      body, depth + 1usize, src, sx_kind, sx_off, sx_len, sx_next, sx_ival,
      n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
      let_n + nb, let_off, let_len, let_ast,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args, ast_cnt, ast_arg_cnt,
      ustk, sp
    )
  }

  // Fail closed on indexed identifiers (_ BitVec ...), select/store, etc.
  if (hlen == 1usize && hc0 == 95u8) ||
     (hlen == 6usize && hc0 == 115u8 && eq6(src, hoff, hlen, 115u8, 101u8, 108u8, 101u8, 99u8, 116u8)) ||
     (hlen == 5usize && hc0 == 115u8 && eq5(src, hoff, hlen, 115u8, 116u8, 111u8, 114u8, 101u8)) {
    return ERR_UNSUPPORTED_OP
  }

  if n_args == 0usize { return ERR_ARITY }
  if sp + n_args > ustk.len() { return ERR_CAPACITY }

  // Elaborate all child arguments into ustk[sp..sp+n_args] (zero region alloc!)
  let mut cur: u32 = sx_next[headu]
  let mut ci: usize = 0usize
  while cur != NONE_U32 {
    let curu: usize = cur as usize
    if curu >= sx_kind.len() || curu >= sx_ival.len() || curu >= sx_off.len() || curu >= sx_len.len() || curu >= sx_next.len() { return ERR_CAPACITY }
    let csk: u8 = sx_kind[curu]
    let mut er: i32 = 0i32
    if csk == SEXPR_INT {
      er = add_ast_node(AST_INT, SORT_INT, NONE_U32, sx_ival[curu], 0u32, 0u32,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
    } else if csk == SEXPR_SYM {
      let coff: usize = sx_off[curu] as usize
      let clen: usize = sx_len[curu] as usize
      if clen == 4usize && eq4(src, coff, clen, 116u8, 114u8, 117u8, 101u8) {
        er = add_ast_node(AST_TRUE, SORT_BOOL, NONE_U32, 1i64, 0u32, 0u32,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
      } else if clen == 5usize && eq5(src, coff, clen, 102u8, 97u8, 108u8, 115u8, 101u8) {
        er = add_ast_node(AST_FALSE, SORT_BOOL, NONE_U32, 0i64, 0u32, 0u32,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
      } else {
        let mut found_let: bool = false
        if let_n > 0usize && clen > 0usize && coff < src.len() {
          let cc0: u8 = src[coff]
          let cul: u32 = clen as u32
          let mut li: usize = let_n
          while li > 0usize {
            li = li - 1usize
            if li >= let_len.len() || li >= let_off.len() || li >= let_ast.len() { return ERR_CAPACITY }
            if let_len[li] == cul {
              let lo: usize = let_off[li] as usize
              if lo < src.len() && src[lo] == cc0 {
                if clen == 1usize || slices_eq(src, coff, clen, src, lo, clen) {
                  er = let_ast[li] as i32
                  found_let = true
                  break
                }
              }
            }
          }
        }
        if !found_let {
          let sid: i32 = lookup_sym(src, coff, clen, n_syms, sym_off, sym_len)
          if sid < 0i32 { return ERR_UNBOUND_SYMBOL }
          let sidu: usize = sid as usize
          if sidu >= sym_arity.len() || sidu >= sym_ret.len() { return ERR_CAPACITY }
          if sym_arity[sidu] != 0u32 { return ERR_ARITY }
          er = add_ast_node(AST_APP, sym_ret[sidu], sid as u32, 0i64, 0u32, 0u32,
            ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
        }
      }
    } else {
      er = elaborate_term(
        cur, depth + 1usize, src, sx_kind, sx_off, sx_len, sx_next, sx_ival,
        n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
        let_n, let_off, let_len, let_ast,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args, ast_cnt, ast_arg_cnt,
        ustk, sp + n_args
      )
    }
    if er < 0i32 { return er }
    let spci: usize = sp + ci
    if spci >= ustk.len() { return ERR_CAPACITY }
    ustk[spci] = er as u32
    ci = ci + 1usize
    cur = sx_next[curu]
  }

  // Division / mod / rem: fail closed (ERR_DIV_BY_ZERO if divisor is 0, else ERR_UNSUPPORTED_OP)
  if (hlen == 1usize && hc0 == 47u8) ||
     (hlen == 3usize && ((hc0 == 100u8 && eq3(src, hoff, hlen, 100u8, 105u8, 118u8)) ||
                         (hc0 == 109u8 && eq3(src, hoff, hlen, 109u8, 111u8, 100u8)) ||
                         (hc0 == 114u8 && eq3(src, hoff, hlen, 114u8, 101u8, 109u8)))) {
    if n_args != 2usize { return ERR_ARITY }
    let sp1: usize = sp + 1usize
    if sp >= ustk.len() || sp1 >= ustk.len() { return ERR_CAPACITY }
    let u0: usize = ustk[sp] as usize
    let u1: usize = ustk[sp1] as usize
    if u0 >= ast_sort.len() || u1 >= ast_sort.len() { return ERR_CAPACITY }
    if ast_sort[u0] != SORT_INT || ast_sort[u1] != SORT_INT {
      return ERR_TYPE_MISMATCH
    }
    if is_const_zero_ast(ustk[sp1], ast_kind, ast_ival, ast_aoff, ast_alen, ast_args) {
      return ERR_DIV_BY_ZERO
    }
    return ERR_UNSUPPORTED_OP
  }

  let aoff: usize = ast_arg_cnt[0usize]

  if hlen == 3usize && hc0 == 110u8 && eq3(src, hoff, hlen, 110u8, 111u8, 116u8) {
    if n_args != 1usize { return ERR_ARITY }
    if sp >= ustk.len() { return ERR_CAPACITY }
    let u0: usize = ustk[sp] as usize
    if u0 >= ast_sort.len() { return ERR_CAPACITY }
    if ast_sort[u0] != SORT_BOOL { return ERR_TYPE_MISMATCH }
    if aoff >= ast_args.len() || aoff + 1usize > ast_args.len() { return ERR_CAPACITY }
    ast_args[aoff] = ustk[sp]
    ast_arg_cnt[0usize] = aoff + 1usize
    return add_ast_node(AST_NOT, SORT_BOOL, NONE_U32, 0i64, aoff as u32, 1u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  let is_and: bool = hlen == 3usize && hc0 == 97u8 && eq3(src, hoff, hlen, 97u8, 110u8, 100u8)
  let is_or: bool = !is_and && hlen == 2usize && hc0 == 111u8 && eq2(src, hoff, hlen, 111u8, 114u8)
  let is_imp: bool = !is_and && !is_or && hlen == 2usize && hc0 == 61u8 && eq2(src, hoff, hlen, 61u8, 62u8)
  let is_xor: bool = !is_and && !is_or && !is_imp && hlen == 3usize && hc0 == 120u8 && eq3(src, hoff, hlen, 120u8, 111u8, 114u8)
  if is_and || is_or || is_imp || is_xor {
    if (is_imp || is_xor) && n_args < 2usize { return ERR_ARITY }
    for i in 0usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != SORT_BOOL { return ERR_TYPE_MISMATCH }
    }
    if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
    ast_arg_cnt[0usize] = aoff + n_args
    let k: u8 = if is_and { AST_AND } else if is_or { AST_OR } else if is_imp { AST_IMP } else { AST_XOR }
    return add_ast_node(k, SORT_BOOL, NONE_U32, 0i64, aoff as u32, n_args as u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  let is_eq: bool = hlen == 1usize && hc0 == 61u8
  let is_dist: bool = !is_eq && hlen == 8usize && hc0 == 100u8 && eq8(src, hoff, hlen, 100u8, 105u8, 115u8, 116u8, 105u8, 110u8, 99u8, 116u8)
  if is_eq || is_dist {
    if n_args < 2usize { return ERR_ARITY }
    if sp >= ustk.len() { return ERR_CAPACITY }
    let u0: usize = ustk[sp] as usize
    if u0 >= ast_sort.len() { return ERR_CAPACITY }
    let s0: u32 = ast_sort[u0]
    for i in 1usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != s0 { return ERR_TYPE_MISMATCH }
    }
    if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
    ast_arg_cnt[0usize] = aoff + n_args
    let k: u8 = if is_eq { AST_EQ } else { AST_DISTINCT }
    return add_ast_node(k, SORT_BOOL, NONE_U32, 0i64, aoff as u32, n_args as u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if hlen == 3usize && hc0 == 105u8 && eq3(src, hoff, hlen, 105u8, 116u8, 101u8) {
    if n_args != 3usize { return ERR_ARITY }
    let sp1: usize = sp + 1usize
    let sp2: usize = sp + 2usize
    if sp >= ustk.len() || sp1 >= ustk.len() || sp2 >= ustk.len() { return ERR_CAPACITY }
    let u0: usize = ustk[sp] as usize
    let u1: usize = ustk[sp1] as usize
    let u2: usize = ustk[sp2] as usize
    if u0 >= ast_sort.len() || u1 >= ast_sort.len() || u2 >= ast_sort.len() { return ERR_CAPACITY }
    if ast_sort[u0] != SORT_BOOL { return ERR_TYPE_MISMATCH }
    let st: u32 = ast_sort[u1]
    if ast_sort[u2] != st { return ERR_TYPE_MISMATCH }
    let aoff1: usize = aoff + 1usize
    let aoff2: usize = aoff + 2usize
    if aoff + 3usize > ast_args.len() || aoff >= ast_args.len() || aoff1 >= ast_args.len() || aoff2 >= ast_args.len() { return ERR_CAPACITY }
    ast_args[aoff] = ustk[sp]
    ast_args[aoff1] = ustk[sp1]
    ast_args[aoff2] = ustk[sp2]
    ast_arg_cnt[0usize] = aoff + 3usize
    return add_ast_node(AST_ITE, st, NONE_U32, 0i64, aoff as u32, 3u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if hlen == 1usize && hc0 == 43u8 {
    if n_args < 1usize { return ERR_ARITY }
    for i in 0usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != SORT_INT { return ERR_TYPE_MISMATCH }
    }
    if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
    ast_arg_cnt[0usize] = aoff + n_args
    return add_ast_node(AST_ADD, SORT_INT, NONE_U32, 0i64, aoff as u32, n_args as u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if hlen == 1usize && hc0 == 45u8 {
    if n_args < 1usize { return ERR_ARITY }
    for i in 0usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != SORT_INT { return ERR_TYPE_MISMATCH }
    }
    if n_args == 1usize {
      let u0: usize = ustk[sp] as usize
      if u0 >= ast_kind.len() || u0 >= ast_ival.len() { return ERR_CAPACITY }
      if ast_kind[u0] == AST_INT {
        let iv: i64 = ast_ival[u0]
        return add_ast_node(AST_INT, SORT_INT, NONE_U32, 0i64 - iv, 0u32, 0u32,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
      }
      if aoff >= ast_args.len() || aoff + 1usize > ast_args.len() { return ERR_CAPACITY }
      ast_args[aoff] = ustk[sp]
      ast_arg_cnt[0usize] = aoff + 1usize
      return add_ast_node(AST_NEG, SORT_INT, NONE_U32, 0i64, aoff as u32, 1u32,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
    }
    if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
    ast_arg_cnt[0usize] = aoff + n_args
    return add_ast_node(AST_SUB, SORT_INT, NONE_U32, 0i64, aoff as u32, n_args as u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  if eq1(src, hoff, hlen, 42u8) {
    if n_args < 2usize { return ERR_ARITY }
    for i in 0usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != SORT_INT { return ERR_TYPE_MISMATCH }
    }
    let mut nonconst_idx: i32 = -1i32
    let mut coeff: i64 = 1i64
    for i in 0usize..n_args {
      let ca: u32 = ustk[sp + i]
      let cau: usize = ca as usize
      if cau >= ast_kind.len() || cau >= ast_ival.len() || cau >= ast_alen.len() || cau >= ast_aoff.len() { return ERR_CAPACITY }
      let ck: u8 = ast_kind[cau]
      let mut is_c: bool = false
      let mut cv: i64 = 0i64
      if ck == AST_INT {
        is_c = true; cv = ast_ival[cau]
      } else if ck == AST_NEG && ast_alen[cau] == 1u32 {
        let caoff: usize = ast_aoff[cau] as usize
        if caoff >= ast_args.len() { return ERR_CAPACITY }
        let sub: usize = ast_args[caoff] as usize
        if sub >= ast_kind.len() || sub >= ast_ival.len() { return ERR_CAPACITY }
        if ast_kind[sub] == AST_INT { is_c = true; cv = 0i64 - ast_ival[sub] }
      }
      if is_c {
        let ac: i64 = abs_i64(coeff)
        let av: i64 = abs_i64(cv)
        if ac != 0i64 && av != 0i64 {
          if ac > MAX_SAFE_I64 || av > MAX_SAFE_I64 || ac > (MAX_SAFE_I64 / av) { return ERR_INT_OVERFLOW }
        }
        coeff = coeff * cv
      } else {
        if nonconst_idx >= 0i32 { return ERR_NONLINEAR }
        nonconst_idx = i as i32
      }
    }
    if nonconst_idx < 0i32 {
      return add_ast_node(AST_INT, SORT_INT, NONE_U32, coeff, 0u32, 0u32,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
    }
    let ncidx: usize = sp + (nonconst_idx as usize)
    if aoff >= ast_args.len() || aoff + 1usize > ast_args.len() || ncidx >= ustk.len() { return ERR_CAPACITY }
    ast_args[aoff] = ustk[ncidx]
    ast_arg_cnt[0usize] = aoff + 1usize
    return add_ast_node(AST_MUL, SORT_INT, NONE_U32, coeff, aoff as u32, 1u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  let is_le: bool = hlen == 2usize && hc0 == 60u8 && eq2(src, hoff, hlen, 60u8, 61u8)
  let is_lt: bool = !is_le && hlen == 1usize && hc0 == 60u8
  let is_ge: bool = !is_le && !is_lt && hlen == 2usize && hc0 == 62u8 && eq2(src, hoff, hlen, 62u8, 61u8)
  let is_gt: bool = !is_le && !is_lt && !is_ge && hlen == 1usize && hc0 == 62u8
  if is_le || is_lt || is_ge || is_gt {
    if n_args < 2usize { return ERR_ARITY }
    for i in 0usize..n_args {
      let ui: usize = ustk[sp + i] as usize
      if ui >= ast_sort.len() { return ERR_CAPACITY }
      if ast_sort[ui] != SORT_INT { return ERR_TYPE_MISMATCH }
    }
    if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
    ast_arg_cnt[0usize] = aoff + n_args
    let k: u8 = if is_le { AST_LE } else if is_lt { AST_LT } else if is_ge { AST_GE } else { AST_GT }
    return add_ast_node(k, SORT_BOOL, NONE_U32, 0i64, aoff as u32, n_args as u32,
      ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
  }

  let sid: i32 = lookup_sym(src, hoff, hlen, n_syms, sym_off, sym_len)
  if sid < 0i32 { return ERR_UNBOUND_SYMBOL }
  let su: usize = sid as usize
  if su >= sym_arity.len() || su >= sym_aoff.len() || su >= sym_ret.len() { return ERR_CAPACITY }
  if (sym_arity[su] as usize) != n_args { return ERR_ARITY }
  let sao: usize = sym_aoff[su] as usize
  if sao + n_args > sym_asorts.len() { return ERR_CAPACITY }
  for i in 0usize..n_args {
    let ui: usize = ustk[sp + i] as usize
    if ui >= ast_sort.len() { return ERR_CAPACITY }
    if ast_sort[ui] != sym_asorts[sao + i] { return ERR_TYPE_MISMATCH }
  }
  if aoff + n_args > ast_args.len() { return ERR_CAPACITY }
  for i in 0usize..n_args { ast_args[aoff + i] = ustk[sp + i] }
  ast_arg_cnt[0usize] = aoff + n_args
  return add_ast_node(AST_APP, sym_ret[su], sid as u32, 0i64, aoff as u32, n_args as u32,
    ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_cnt)
}

// ============================================================================
// 4. Proof-Producing Congruence Closure (EUF Theory Solver)
// ============================================================================

const SIG_BUCKETS: usize = 2048usize

fn euf_sig_hash(
  sym: u32, aoff: u32, alen: u32,
  e_args: &[u32], rep: &[u32]
) -> u64 {
  // Fast internal mix for hash-table bucket indexing (independent of FNV output digest)
  let mut h: u64 = (wrapping_mul(sym as u64, 2654435761u64)) ^ ((alen as u64) * 40503u64)
  let off: usize = aoff as usize
  let n: usize = alen as usize
  if off + n <= e_args.len() {
    let args_s: &[u32] = &e_args[off..(off + n)]
    for i in 0usize..n {
      let arg_e: usize = args_s[i] as usize
      h = wrapping_mul(h ^ (rep[arg_e] as u64), 11400714819323198485u64)
      h = h ^ (h >> 32u64)
    }
  } else {
    for i in 0usize..n {
      let arg_e: usize = e_args[off + i] as usize
      h = wrapping_mul(h ^ (rep[arg_e] as u64), 11400714819323198485u64)
      h = h ^ (h >> 32u64)
    }
  }
  return h
}

fn euf_sig_match(
  t1: u32, t2: u32,
  e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32], rep: &[u32]
) -> bool {
  let u1: usize = t1 as usize
  let u2: usize = t2 as usize
  if e_sym[u1] != e_sym[u2] || e_alen[u1] != e_alen[u2] { return false }
  let o1: usize = e_aoff[u1] as usize
  let o2: usize = e_aoff[u2] as usize
  let n: usize = e_alen[u1] as usize
  for i in 0usize..n {
    if rep[e_args[o1 + i] as usize] != rep[e_args[o2 + i] as usize] {
      return false
    }
  }
  return true
}

fn euf_sig_lookup(
  t: u32, sig_mask: usize,
  e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32], rep: &[u32],
  sig_head: &[u32], sig_node: &[u32], sig_next: &[u32]
) -> u32 {
  let h: u64 = euf_sig_hash(e_sym[t as usize], e_aoff[t as usize], e_alen[t as usize], e_args, rep)
  let b: usize = (h as usize) & sig_mask
  let mut cur: u32 = sig_head[b]
  while cur != NONE_U32 {
    let cand: u32 = sig_node[cur as usize]
    if euf_sig_match(t, cand, e_sym, e_aoff, e_alen, e_args, rep) {
      return cand
    }
    cur = sig_next[cur as usize]
  }
  return NONE_U32
}

fn euf_sig_insert(
  t: u32, sig_mask: usize,
  e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32], rep: &[u32],
  sig_head: &mut [u32], sig_node: &mut [u32], sig_bkt: &mut [u32], sig_next: &mut [u32],
  sig_cnt: &mut [usize]
) -> i32
  requires sig_cnt.len() >= 1usize
{
  let idx: usize = sig_cnt[0usize]
  if idx >= sig_node.len() { return ERR_CAPACITY }
  let h: u64 = euf_sig_hash(e_sym[t as usize], e_aoff[t as usize], e_alen[t as usize], e_args, rep)
  let b: usize = (h as usize) & sig_mask
  sig_node[idx] = t
  sig_bkt[idx] = b as u32
  sig_next[idx] = sig_head[b]
  sig_head[b] = idx as u32
  sig_cnt[0usize] = idx + 1usize
  return OK
}

fn euf_init(
  n_enodes: usize, sig_buckets: usize,
  e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32],
  rep: &mut [u32], cls_head: &mut [u32], cls_tail: &mut [u32], cls_next: &mut [u32], cls_size: &mut [u32],
  use_head: &mut [u32], use_tail: &mut [u32], use_next: &mut [u32], use_app: &mut [u32],
  sig_head: &mut [u32], sig_node: &mut [u32], sig_bkt: &mut [u32], sig_next: &mut [u32], sig_cnt: &mut [usize],
  exp_par: &mut [u32], exp_kind: &mut [u8], exp_d1: &mut [u32], exp_d2: &mut [u32],
  euf_counts: &mut [usize]
) -> i32
  requires sig_cnt.len() >= 1usize && euf_counts.len() >= 3usize
{
  let sig_mask: usize = sig_buckets - 1usize
  // Sparse reset: clear only buckets touched by previous query (O(entries) instead of O(sig_buckets))
  let mut sc_old: usize = sig_cnt[0usize]
  while sc_old > 0usize {
    sc_old = sc_old - 1usize
    sig_head[sig_bkt[sc_old] as usize] = NONE_U32
  }
  sig_cnt[0usize] = 0usize
  euf_counts[0usize] = 0usize // merge_undo_cnt
  euf_counts[1usize] = 0usize // exp_undo_cnt
  euf_counts[2usize] = 0usize // diseq_cnt

  for i in 0usize..n_enodes {
    rep[i] = i as u32
    cls_head[i] = i as u32
    cls_tail[i] = i as u32
    cls_next[i] = NONE_U32
    cls_size[i] = 1u32
    use_head[i] = NONE_U32
    use_tail[i] = NONE_U32
    exp_par[i] = NONE_U32
    exp_kind[i] = 0u8
    exp_d1[i] = NONE_U32
    exp_d2[i] = NONE_U32
  }

  let mut u_cnt: usize = 0usize
  for i in 0usize..n_enodes {
    let alen: usize = e_alen[i] as usize
    if alen > 0usize {
      let aoff: usize = e_aoff[i] as usize
      for j in 0usize..alen {
        if u_cnt >= use_app.len() { return ERR_CAPACITY }
        let arg_e: usize = e_args[aoff + j] as usize
        use_app[u_cnt] = i as u32
        use_next[u_cnt] = NONE_U32
        if use_head[arg_e] == NONE_U32 {
          use_head[arg_e] = u_cnt as u32
          use_tail[arg_e] = u_cnt as u32
        } else {
          use_next[use_tail[arg_e] as usize] = u_cnt as u32
          use_tail[arg_e] = u_cnt as u32
        }
        u_cnt = u_cnt + 1usize
      }
      let rc: i32 = euf_sig_insert(
        i as u32, sig_mask, e_sym, e_aoff, e_alen, e_args, rep,
        sig_head, sig_node, sig_bkt, sig_next, sig_cnt
      )
      if rc != OK { return rc }
    }
  }
  return OK
}

fn euf_merge(
  a_in: u32, b_in: u32, lit: u32,
  n_enodes: usize, sig_mask: usize,
  e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32],
  rep: &mut [u32], cls_head: &mut [u32], cls_tail: &mut [u32], cls_next: &mut [u32], cls_size: &mut [u32],
  use_head: &mut [u32], use_tail: &mut [u32], use_next: &mut [u32], use_app: &[u32],
  sig_head: &mut [u32], sig_node: &mut [u32], sig_bkt: &mut [u32], sig_next: &mut [u32], sig_cnt: &mut [usize],
  exp_par: &mut [u32], exp_kind: &mut [u8], exp_d1: &mut [u32], exp_d2: &mut [u32],
  mu_big: &mut [u32], mu_small: &mut [u32], mu_ctail: &mut [u32], mu_csize: &mut [u32],
  mu_uhead: &mut [u32], mu_utail: &mut [u32],
  eu_node: &mut [u32], eu_par: &mut [u32], eu_kind: &mut [u8], eu_d1: &mut [u32], eu_d2: &mut [u32],
  euf_counts: &mut [usize],
  qa: &mut [u32], qb: &mut [u32], qk: &mut [u8], qd1: &mut [u32], qd2: &mut [u32], path: &mut [u32]
) -> i32
  requires sig_cnt.len() >= 1usize && euf_counts.len() >= 3usize
{
  let a_u0: usize = a_in as usize
  let b_u0: usize = b_in as usize
  if a_u0 >= rep.len() || b_u0 >= rep.len() { return ERR_CAPACITY }
  if rep[a_u0] == rep[b_u0] { return OK }

  let qcap: usize = qa.len()
  if qcap == 0usize || qb.len() == 0usize || qk.len() == 0usize || qd1.len() == 0usize || qd2.len() == 0usize { return ERR_CAPACITY }
  let mut qh: usize = 0usize
  let mut qt: usize = 0usize

    qa[0usize] = a_in
    qb[0usize] = b_in
    qk[0usize] = EXP_DIRECT
    qd1[0usize] = lit
    qd2[0usize] = NONE_U32
    qt = 1usize

    while qh < qt {
      if qh >= qa.len() || qh >= qb.len() || qh >= qk.len() || qh >= qd1.len() || qh >= qd2.len() { return ERR_CAPACITY }
      let mut a: u32 = qa[qh]
      let mut b: u32 = qb[qh]
      let kind: u8 = qk[qh]
      let d1: u32 = qd1[qh]
      let d2: u32 = qd2[qh]
      qh = qh + 1usize

      let au0: usize = a as usize
      let bu0: usize = b as usize
      if au0 >= rep.len() || bu0 >= rep.len() { return ERR_CAPACITY }
      let ra: u32 = rep[au0]
      let rb: u32 = rep[bu0]
      if ra == rb { continue }

      // Ensure a is in the smaller class so re-rooting and rep-updating are O(|smaller|)
      let mut r_small: u32 = ra
      let mut r_big: u32 = rb
      let rau0: usize = ra as usize
      let rbu0: usize = rb as usize
      if rau0 >= cls_size.len() || rbu0 >= cls_size.len() { return ERR_CAPACITY }
      let mut sz_small: u32 = cls_size[rau0]
      let mut sz_big: u32 = cls_size[rbu0]
      if sz_small > sz_big {
        r_small = rb
        r_big = ra
        let ts: u32 = sz_small
        sz_small = sz_big
        sz_big = ts
        let tmp: u32 = a
        a = b
        b = tmp
      }
      let rs_u: usize = r_small as usize
      let rb_u: usize = r_big as usize
      if rb_u >= cls_tail.len() || rb_u >= cls_size.len() || rs_u >= cls_head.len() || rs_u >= cls_tail.len() || rb_u >= use_head.len() || rb_u >= use_tail.len() || rs_u >= use_head.len() || rs_u >= use_tail.len() { return ERR_CAPACITY }
      let rb_ctail: u32 = cls_tail[rb_u]
      let rs_chead: u32 = cls_head[rs_u]
      let rs_ctail: u32 = cls_tail[rs_u]
      let rb_uhead: u32 = use_head[rb_u]
      let rb_utail: u32 = use_tail[rb_u]
      let rs_uhead: u32 = use_head[rs_u]
      let rs_utail: u32 = use_tail[rs_u]

      // 1. Re-root explanation tree of a and attach exp_par[a] = b
      let a_u: usize = a as usize
      if a_u >= exp_par.len() || a_u >= exp_kind.len() || a_u >= exp_d1.len() || a_u >= exp_d2.len() { return ERR_CAPACITY }
      if exp_par[a_u] == NONE_U32 {
        let eu_c: usize = euf_counts[1usize]
        if eu_c >= eu_node.len() || eu_c >= eu_par.len() || eu_c >= eu_kind.len() || eu_c >= eu_d1.len() || eu_c >= eu_d2.len() { return ERR_CAPACITY }
        eu_node[eu_c] = a
        eu_par[eu_c] = NONE_U32
        eu_kind[eu_c] = exp_kind[a_u]
        eu_d1[eu_c] = exp_d1[a_u]
        eu_d2[eu_c] = exp_d2[a_u]
        euf_counts[1usize] = eu_c + 1usize
        exp_par[a_u] = b
        exp_kind[a_u] = kind
        exp_d1[a_u] = d1
        exp_d2[a_u] = d2
      } else {
        let mut plen: usize = 0usize
        let mut cur: u32 = a
        while cur != NONE_U32 {
          if plen >= path.len() { return ERR_CAPACITY }
          path[plen] = cur
          plen = plen + 1usize
          let curu: usize = cur as usize
          if curu >= exp_par.len() { return ERR_CAPACITY }
          cur = exp_par[curu]
        }
        let mut eu_c: usize = euf_counts[1usize]
        if eu_c + plen > eu_node.len() || eu_c + plen > eu_par.len() || eu_c + plen > eu_kind.len() || eu_c + plen > eu_d1.len() || eu_c + plen > eu_d2.len() { return ERR_CAPACITY }
        // Save old explanation edges along path[0..plen-1]
        if plen > path.len() { return ERR_CAPACITY }
        for pi in 0usize..plen {
          let pval: u32 = path[pi]
          let pn: usize = pval as usize
          if pn >= exp_par.len() || pn >= exp_kind.len() || pn >= exp_d1.len() || pn >= exp_d2.len() { return ERR_CAPACITY }
          if eu_c >= eu_node.len() || eu_c >= eu_par.len() || eu_c >= eu_kind.len() || eu_c >= eu_d1.len() || eu_c >= eu_d2.len() { return ERR_CAPACITY }
          eu_node[eu_c] = pval
          eu_par[eu_c] = exp_par[pn]
          eu_kind[eu_c] = exp_kind[pn]
          eu_d1[eu_c] = exp_d1[pn]
          eu_d2[eu_c] = exp_d2[pn]
          eu_c = eu_c + 1usize
        }
        euf_counts[1usize] = eu_c

        // Reverse pointers from root down to a
        let mut ri: usize = plen - 1usize
        while ri > 0usize {
          let rim: usize = ri - 1usize
          if ri >= path.len() || rim >= path.len() { return ERR_CAPACITY }
          let prev_v: u32 = path[rim]
          let child_n: usize = path[ri] as usize
          let prev_n: usize = prev_v as usize
          if child_n >= exp_par.len() || child_n >= exp_kind.len() || child_n >= exp_d1.len() || child_n >= exp_d2.len() || prev_n >= exp_kind.len() || prev_n >= exp_d1.len() || prev_n >= exp_d2.len() { return ERR_CAPACITY }
          exp_par[child_n] = prev_v
          exp_kind[child_n] = exp_kind[prev_n]
          exp_d1[child_n] = exp_d1[prev_n]
          exp_d2[child_n] = exp_d2[prev_n]
          ri = rim
        }
        // Keep shared euf_path zeroed for sparse LCA marking in euf_explain_conflict
        for pi in 0usize..plen { path[pi] = 0u32 }
        exp_par[a_u] = b
        exp_kind[a_u] = kind
        exp_d1[a_u] = d1
        exp_d2[a_u] = d2
      }

      // 2. Record merge undo entry
      let mu_c: usize = euf_counts[0usize]
      if mu_c >= mu_big.len() || mu_c >= mu_small.len() || mu_c >= mu_ctail.len() || mu_c >= mu_csize.len() || mu_c >= mu_uhead.len() || mu_c >= mu_utail.len() { return ERR_CAPACITY }
      mu_big[mu_c] = r_big
      mu_small[mu_c] = r_small
      mu_ctail[mu_c] = rb_ctail
      mu_csize[mu_c] = sz_big
      mu_uhead[mu_c] = rb_uhead
      mu_utail[mu_c] = rb_utail
      euf_counts[0usize] = mu_c + 1usize

      // 3. Update representatives of r_small -> r_big
      let mut mem: u32 = rs_chead
      while mem != NONE_U32 {
        let memu: usize = mem as usize
        if memu >= rep.len() || memu >= cls_next.len() { return ERR_CAPACITY }
        rep[memu] = r_big
        mem = cls_next[memu]
      }
      let rb_ctu: usize = rb_ctail as usize
      if rb_ctu >= cls_next.len() { return ERR_CAPACITY }
      cls_next[rb_ctu] = rs_chead
      cls_tail[rb_u] = rs_ctail
      cls_size[rb_u] = sz_big + sz_small

      // 4. Re-index use_list of r_small into sig_table and queue congruences
      let mut uid: u32 = rs_uhead
      while uid != NONE_U32 {
        let uidu: usize = uid as usize
        if uidu >= use_app.len() || uidu >= use_next.len() { return ERR_CAPACITY }
        let app_t: u32 = use_app[uidu]
        let hit: u32 = euf_sig_lookup(app_t, sig_mask, e_sym, e_aoff, e_alen, e_args, rep, sig_head, sig_node, sig_next)
        if hit != NONE_U32 {
          let appu: usize = app_t as usize
          let hitu: usize = hit as usize
          if appu >= rep.len() || hitu >= rep.len() { return ERR_CAPACITY }
          if rep[appu] != rep[hitu] {
            if qt >= qcap || qt >= qb.len() || qt >= qk.len() || qt >= qd1.len() || qt >= qd2.len() { return ERR_CAPACITY }
            qa[qt] = app_t
            qb[qt] = hit
            qk[qt] = EXP_CONG
            qd1[qt] = app_t
            qd2[qt] = hit
            qt = qt + 1usize
          }
        } else {
          let irc: i32 = euf_sig_insert(
            app_t, sig_mask, e_sym, e_aoff, e_alen, e_args, rep,
            sig_head, sig_node, sig_bkt, sig_next, sig_cnt
          )
          if irc != OK { return irc }
        }
        uid = use_next[uidu]
      }

      // 5. Append r_small's use_list to r_big's use_list
      if rs_uhead != NONE_U32 {
        if rb_uhead == NONE_U32 {
          use_head[rb_u] = rs_uhead
          use_tail[rb_u] = rs_utail
        } else {
          let rb_utu: usize = rb_utail as usize
          if rb_utu >= use_next.len() { return ERR_CAPACITY }
          use_next[rb_utu] = rs_uhead
          use_tail[rb_u] = rs_utail
        }
      }
    }
    return OK
}

fn euf_backtrack(
  target_mu: usize, target_eu: usize, target_sig: usize, target_diseq: usize,
  rep: &mut [u32], cls_head: &mut [u32], cls_tail: &mut [u32], cls_next: &mut [u32], cls_size: &mut [u32],
  use_head: &mut [u32], use_tail: &mut [u32], use_next: &mut [u32],
  sig_head: &mut [u32], sig_bkt: &[u32], sig_next: &[u32], sig_cnt: &mut [usize],
  exp_par: &mut [u32], exp_kind: &mut [u8], exp_d1: &mut [u32], exp_d2: &mut [u32],
  mu_big: &[u32], mu_small: &[u32], mu_ctail: &[u32], mu_csize: &[u32],
  mu_uhead: &[u32], mu_utail: &[u32],
  eu_node: &[u32], eu_par: &[u32], eu_kind: &[u8], eu_d1: &[u32], eu_d2: &[u32],
  euf_counts: &mut [usize]
) -> ()
  requires sig_cnt.len() >= 1usize && euf_counts.len() >= 3usize
{
  // 1. Pop signature table entries
  let mut sc: usize = sig_cnt[0usize]
  while sc > target_sig {
    sc = sc - 1usize
    if sc >= sig_bkt.len() || sc >= sig_next.len() { break }
    let sbk: usize = sig_bkt[sc] as usize
    if sbk >= sig_head.len() { break }
    sig_head[sbk] = sig_next[sc]
  }
  sig_cnt[0usize] = sc

  // 2. Pop class/use-list merges in reverse order
  let mut mc: usize = euf_counts[0usize]
  while mc > target_mu {
    mc = mc - 1usize
    if mc >= mu_big.len() || mc >= mu_small.len() || mc >= mu_ctail.len() || mc >= mu_csize.len() || mc >= mu_uhead.len() || mc >= mu_utail.len() { break }
    let r_big: usize = mu_big[mc] as usize
    let r_small: u32 = mu_small[mc]
    let old_ctail: usize = mu_ctail[mc] as usize
    if old_ctail >= cls_next.len() || r_big >= cls_tail.len() || r_big >= cls_size.len() || r_big >= use_head.len() || r_big >= use_tail.len() { break }
    let mut mem: u32 = cls_next[old_ctail]
    while mem != NONE_U32 {
      let memu: usize = mem as usize
      if memu >= rep.len() || memu >= cls_next.len() { break }
      rep[memu] = r_small
      mem = cls_next[memu]
    }
    cls_next[old_ctail] = NONE_U32
    cls_tail[r_big] = mu_ctail[mc]
    cls_size[r_big] = mu_csize[mc]
    let old_uh: u32 = mu_uhead[mc]
    let old_ut: u32 = mu_utail[mc]
    use_head[r_big] = old_uh
    use_tail[r_big] = old_ut
    if old_ut != NONE_U32 {
      let old_utu: usize = old_ut as usize
      if old_utu < use_next.len() {
        use_next[old_utu] = NONE_U32
      }
    }
  }
  euf_counts[0usize] = mc

  // 3. Pop explanation-forest undo entries in reverse order
  let mut ec: usize = euf_counts[1usize]
  while ec > target_eu {
    ec = ec - 1usize
    if ec >= eu_node.len() || ec >= eu_par.len() || ec >= eu_kind.len() || ec >= eu_d1.len() || ec >= eu_d2.len() { break }
    let n: usize = eu_node[ec] as usize
    if n >= exp_par.len() || n >= exp_kind.len() || n >= exp_d1.len() || n >= exp_d2.len() { break }
    exp_par[n] = eu_par[ec]
    exp_kind[n] = eu_kind[ec]
    exp_d1[n] = eu_d1[ec]
    exp_d2[n] = eu_d2[ec]
  }
  euf_counts[1usize] = ec
  euf_counts[2usize] = target_diseq
}

// Proof-producing explanation: finds the minimal set of asserted equality literals
// proving rep[u_start] == rep[v_start], appending their NEGATIONS (~lit) into out_clause.
fn euf_explain_conflict(
  u_start: u32, v_start: u32,
  n_enodes: usize, n_sat_vars: usize,
  e_aoff: &[u32], e_alen: &[u32], e_args: &[u32],
  exp_par: &[u32], exp_kind: &[u8], exp_d1: &[u32], exp_d2: &[u32],
  qu: &mut [u32], qv: &mut [u32], nmark: &mut [u32], lseen: &mut [u8],
  out_clause: &mut [u32], out_len: &mut [usize]
) -> i32
  requires out_len.len() >= 1usize
{
  let qcap: usize = qu.len()
  if qcap < 1usize || qv.len() < qcap { return ERR_CAPACITY }
  let _unused_ne: usize = n_enodes
  let _unused_nv: usize = n_sat_vars

    // Pre-mark literals already present in out_clause (sparse: cleared before return!)
    let init_l: usize = out_len[0usize]
    if init_l > out_clause.len() { return ERR_CAPACITY }
    for i in 0usize..init_l {
      let cl: usize = out_clause[i] as usize
      if cl < lseen.len() { lseen[cl] = 1u8 }
    }

    let mut qh: usize = 0usize
    let mut qt: usize = 1usize
    qu[0usize] = u_start
    qv[0usize] = v_start

    while qh < qt {
      if qh >= qu.len() || qh >= qv.len() { return ERR_CAPACITY }
      let u: u32 = qu[qh]
      let v: u32 = qv[qh]
      qh = qh + 1usize
      if u == v { continue }

      // Find LCA of u and v in the explanation forest (sparse nmark cleanup)
      let mut x: u32 = u
      while x != NONE_U32 {
        let xu: usize = x as usize
        if xu >= nmark.len() || xu >= exp_par.len() { return ERR_CAPACITY }
        nmark[xu] = 1u32
        x = exp_par[xu]
      }
      let mut lca: u32 = v
      while lca != NONE_U32 {
        let lcau: usize = lca as usize
        if lcau >= nmark.len() || lcau >= exp_par.len() { return ERR_CAPACITY }
        if nmark[lcau] != 0u32 { break }
        lca = exp_par[lcau]
      }
      let mut xc: u32 = u
      while xc != NONE_U32 {
        let xcu: usize = xc as usize
        if xcu >= nmark.len() || xcu >= exp_par.len() { return ERR_CAPACITY }
        nmark[xcu] = 0u32
        xc = exp_par[xcu]
      }
      if lca == NONE_U32 {
        let cur_ol: usize = out_len[0usize]
        if cur_ol <= out_clause.len() {
          for ci in 0usize..cur_ol {
            let cl: usize = out_clause[ci] as usize
            if cl < lseen.len() { lseen[cl] = 0u8 }
          }
        }
        return ERR_CAPACITY
      }

      // Walk u -> lca and v -> lca
      let mut side: usize = 0usize
      while side < 2usize {
        let mut cur: u32 = if side == 0usize { u } else { v }
        while cur != lca {
          let cu: usize = cur as usize
          if cu >= exp_kind.len() || cu >= exp_d1.len() || cu >= exp_d2.len() || cu >= exp_par.len() { return ERR_CAPACITY }
          let ek: u8 = exp_kind[cu]
          if ek == EXP_DIRECT {
            let nl: u32 = exp_d1[cu] ^ 1u32
            let nlu: usize = nl as usize
            if nlu < lseen.len() {
              if lseen[nlu] == 0u8 {
                lseen[nlu] = 1u8
                let olen: usize = out_len[0usize]
                if olen >= out_clause.len() {
                  for ci in 0usize..olen {
                    if ci < out_clause.len() {
                      let cl: usize = out_clause[ci] as usize
                      if cl < lseen.len() { lseen[cl] = 0u8 }
                    }
                  }
                  lseen[nlu] = 0u8
                  return ERR_CAPACITY
                }
                out_clause[olen] = nl
                out_len[0usize] = olen + 1usize
              }
            }
          } else if ek == EXP_CONG {
            let a1: usize = exp_d1[cu] as usize
            let a2: usize = exp_d2[cu] as usize
            if a1 >= e_alen.len() || a1 >= e_aoff.len() || a2 >= e_aoff.len() { return ERR_CAPACITY }
            let ar: usize = e_alen[a1] as usize
            let o1: usize = e_aoff[a1] as usize
            let o2: usize = e_aoff[a2] as usize
            if o1 + ar > e_args.len() || o2 + ar > e_args.len() { return ERR_CAPACITY }
            for ai in 0usize..ar {
              let x1: u32 = e_args[o1 + ai]
              let x2: u32 = e_args[o2 + ai]
              if x1 != x2 {
                if qt >= qcap || qt >= qu.len() || qt >= qv.len() {
                  let cur_ol: usize = out_len[0usize]
                  if cur_ol <= out_clause.len() {
                    for ci in 0usize..cur_ol {
                      let cl: usize = out_clause[ci] as usize
                      if cl < lseen.len() { lseen[cl] = 0u8 }
                    }
                  }
                  return ERR_CAPACITY
                }
                qu[qt] = x1
                qv[qt] = x2
                qt = qt + 1usize
              }
            }
          }
          cur = exp_par[cu]
        }
        side = side + 1usize
      }
    }
    let fin_ol: usize = out_len[0usize]
    if fin_ol > out_clause.len() { return ERR_CAPACITY }
    for ci in 0usize..fin_ol {
      let cl: usize = out_clause[ci] as usize
      if cl < lseen.len() { lseen[cl] = 0u8 }
    }
    return OK
}

// ============================================================================
// 5. Cotton-Maler Incremental Potential Bellman-Ford (QF_IDL Theory Solver)
// ============================================================================

// Edge representation: dst - src <= w  (directed edge src -> dst of weight w)
// Potential invariant: pi[dst] <= pi[src] + w for every active edge.

fn idl_init(
  n_vars: usize,
  idl_pi: &mut [i64], idl_head: &mut [u32], idl_ecnt: &mut [usize]
) -> ()
  requires idl_ecnt.len() >= 1usize
{
  for i in 0usize..n_vars {
    idl_pi[i] = 0i64
    idl_head[i] = NONE_U32
  }
  idl_ecnt[0usize] = 0usize
}

fn idl_backtrack(
  target_e: usize,
  idl_head: &mut [u32], idl_esrc: &[u32], idl_enext: &[u32], idl_ecnt: &mut [usize]
) -> ()
  requires idl_ecnt.len() >= 1usize
{
  let mut ec: usize = idl_ecnt[0usize]
  while ec > target_e {
    ec = ec - 1usize
    let s: usize = idl_esrc[ec] as usize
    idl_head[s] = idl_enext[ec]
  }
  idl_ecnt[0usize] = ec
}

// Assert edge (dst - src <= w) with SAT literal `lit`.
// Returns: OK (consistent), 1 (negative cycle conflict -> out_clause filled), or < 0 (error).
fn idl_assert_edge(
  dst: u32, src: u32, w: i64, lit: u32, n_vars: usize,
  idl_pi: &mut [i64], idl_head: &mut [u32],
  idl_esrc: &mut [u32], idl_edst: &mut [u32], idl_ew: &mut [i64],
  idl_elit: &mut [u32], idl_enext: &mut [u32], idl_ecnt: &mut [usize],
  saved_n: &mut [u32], saved_pi: &mut [i64], touched: &mut [u8], in_q: &mut [u8],
  par_e: &mut [u32], ring: &mut [u32],
  out_clause: &mut [u32], out_len: &mut [usize]
) -> i32
  requires idl_ecnt.len() >= 1usize && out_clause.len() >= 1usize && out_len.len() >= 1usize
{
  if dst == src {
    if w < 0i64 {
      out_clause[0usize] = lit ^ 1u32
      out_len[0usize] = 1usize
      return 1i32
    }
    return OK
  }

  let su: usize = src as usize
  let du: usize = dst as usize
  if su >= idl_pi.len() || du >= idl_pi.len() || su >= idl_head.len() { return ERR_CAPACITY }
  let cand0: i64 = idl_pi[su] + w
  if abs_i64(cand0) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }

  // Fast O(1) path: current potential ALREADY satisfies dst - src <= w!
  if idl_pi[du] <= cand0 {
    let ec: usize = idl_ecnt[0usize]
    if ec >= idl_esrc.len() || ec >= idl_edst.len() || ec >= idl_ew.len() || ec >= idl_elit.len() || ec >= idl_enext.len() { return ERR_CAPACITY }
    idl_esrc[ec] = src
    idl_edst[ec] = dst
    idl_ew[ec] = w
    idl_elit[ec] = lit
    idl_enext[ec] = idl_head[su]
    idl_head[su] = ec as u32
    idl_ecnt[0usize] = ec + 1usize
    return OK
  }

  // Violated! Localized SPFA potential update starting from dst (sparse touched/in_q cleanup!)
  let qcap: usize = n_vars + 2usize
  if saved_n.len() < 1usize || saved_pi.len() < 1usize || ring.len() < 1usize || du >= touched.len() || du >= par_e.len() || du >= in_q.len() { return ERR_CAPACITY }

    let mut n_saved: usize = 0usize
    saved_n[0usize] = dst
    saved_pi[0usize] = idl_pi[du]
    touched[du] = 1u8
    n_saved = 1usize
    idl_pi[du] = cand0
    par_e[du] = NONE_U32

    let mut qh: usize = 0usize
    let mut qt: usize = 1usize
    ring[0usize] = dst
    in_q[du] = 1u8
    let mut neg_cycle: bool = false
    let mut overflowed: bool = false
    let mut iters: usize = 0usize
    let max_iters: usize = (n_vars + 4usize) * (idl_ecnt[0usize] + 4usize) + 1024usize

    while qh != qt {
      iters = iters + 1usize
      if iters > max_iters { neg_cycle = true; break }
      if qh >= ring.len() { return ERR_CAPACITY }
      let a: u32 = ring[qh]
      qh = qh + 1usize
      if qh >= qcap { qh = 0usize }
      let au: usize = a as usize
      if au >= in_q.len() || au >= idl_pi.len() || au >= idl_head.len() { return ERR_CAPACITY }
      in_q[au] = 0u8

      let pi_a: i64 = idl_pi[au]
      let mut eid: u32 = idl_head[au]
      while eid != NONE_U32 {
        let eu: usize = eid as usize
        if eu >= idl_edst.len() || eu >= idl_ew.len() || eu >= idl_enext.len() { return ERR_CAPACITY }
        let b: u32 = idl_edst[eu]
        let bu: usize = b as usize
        if bu >= idl_pi.len() || bu >= touched.len() || bu >= par_e.len() || bu >= in_q.len() { return ERR_CAPACITY }
        let nw: i64 = pi_a + idl_ew[eu]
        if abs_i64(nw) > MAX_SAFE_I64 {
          overflowed = true
          break
        }
        if nw < idl_pi[bu] {
          if touched[bu] == 0u8 {
            if n_saved >= saved_n.len() || n_saved >= saved_pi.len() { return ERR_CAPACITY }
            touched[bu] = 1u8
            saved_n[n_saved] = b
            saved_pi[n_saved] = idl_pi[bu]
            n_saved = n_saved + 1usize
          }
          idl_pi[bu] = nw
          par_e[bu] = eid
          if b == src {
            neg_cycle = true
            break
          }
          if in_q[bu] == 0u8 {
            if qt >= ring.len() { return ERR_CAPACITY }
            in_q[bu] = 1u8
            ring[qt] = b
            qt = qt + 1usize
            if qt >= qcap { qt = 0usize }
          }
        }
        eid = idl_enext[eu]
      }
      if neg_cycle || overflowed { break }
    }

    if n_saved > saved_n.len() || n_saved > saved_pi.len() { return ERR_CAPACITY }
    if overflowed {
      for i in 0usize..n_saved {
        let sn: usize = saved_n[i] as usize
        if sn >= idl_pi.len() || sn >= touched.len() || sn >= in_q.len() { return ERR_CAPACITY }
        idl_pi[sn] = saved_pi[i]
        touched[sn] = 0u8
        in_q[sn] = 0u8
      }
      return ERR_INT_OVERFLOW
    }

    if neg_cycle {
      // Extract minimal elementary negative cycle from src back to dst
      let mut olen: usize = 0usize
      out_clause[0usize] = lit ^ 1u32
      olen = 1usize
      let mut cur: u32 = src
      let mut steps: usize = 0usize
      while cur != dst && steps <= n_vars + 2usize {
        let curu: usize = cur as usize
        if curu >= par_e.len() { return ERR_CAPACITY }
        let pe: u32 = par_e[curu]
        if pe == NONE_U32 { break }
        let peu: usize = pe as usize
        if peu >= idl_elit.len() || peu >= idl_esrc.len() { return ERR_CAPACITY }
        let nl: u32 = idl_elit[peu] ^ 1u32
        let mut dup: bool = false
        if olen > out_clause.len() { return ERR_CAPACITY }
        for j in 0usize..olen {
          if out_clause[j] == nl { dup = true; break }
        }
        if !dup {
          if olen >= out_clause.len() {
            for i in 0usize..n_saved {
              let sn: usize = saved_n[i] as usize
              if sn >= idl_pi.len() || sn >= touched.len() || sn >= in_q.len() { return ERR_CAPACITY }
              idl_pi[sn] = saved_pi[i]
              touched[sn] = 0u8
              in_q[sn] = 0u8
            }
            return ERR_CAPACITY
          }
          out_clause[olen] = nl
          olen = olen + 1usize
        }
        cur = idl_esrc[peu]
        steps = steps + 1usize
      }
      out_len[0usize] = olen
      // Restore potentials & sparse flags cleanly
      for i in 0usize..n_saved {
        let sn: usize = saved_n[i] as usize
        if sn >= idl_pi.len() || sn >= touched.len() || sn >= in_q.len() { return ERR_CAPACITY }
        idl_pi[sn] = saved_pi[i]
        touched[sn] = 0u8
        in_q[sn] = 0u8
      }
      return 1i32
    }

    // Consistent! Commit the new edge & clear sparse flags
    let ec: usize = idl_ecnt[0usize]
    if ec >= idl_esrc.len() || ec >= idl_edst.len() || ec >= idl_ew.len() || ec >= idl_elit.len() || ec >= idl_enext.len() {
      for i in 0usize..n_saved {
        let sn: usize = saved_n[i] as usize
        if sn >= idl_pi.len() || sn >= touched.len() || sn >= in_q.len() { return ERR_CAPACITY }
        idl_pi[sn] = saved_pi[i]
        touched[sn] = 0u8
        in_q[sn] = 0u8
      }
      return ERR_CAPACITY
    }
    for i in 0usize..n_saved {
      let sn: usize = saved_n[i] as usize
      if sn >= touched.len() || sn >= in_q.len() { return ERR_CAPACITY }
      touched[sn] = 0u8
      in_q[sn] = 0u8
    }
    idl_esrc[ec] = src
    idl_edst[ec] = dst
    idl_ew[ec] = w
    idl_elit[ec] = lit
    idl_enext[ec] = idl_head[su]
    idl_head[su] = ec as u32
    idl_ecnt[0usize] = ec + 1usize
    return OK
}

// ============================================================================
// 6. Exact Rational Dual Simplex + Integrality Parity/Splitting (QF_LIA)
// ============================================================================

fn lia_update_nb(
  nb: usize, new_val: i64,
  n_rows: usize, n_cols: usize,
  basic_var: &[u32], var_pos: &[u32],
  tab_n: &[i64], tab_d: &[i64],
  val_n: &mut [i64], val_d: &mut [i64]
) -> i32 {
  let c: usize = var_pos[nb] as usize
  let old_n: i64 = val_n[nb]
  let old_d: i64 = val_d[nb]
  region ur {
    let mut dn = alloc<i64>(1usize) in ur
    let mut dd = alloc<i64>(1usize) in ur
    let mut pn = alloc<i64>(1usize) in ur
    let mut pd = alloc<i64>(1usize) in ur
    let mut sn = alloc<i64>(1usize) in ur
    let mut sd = alloc<i64>(1usize) in ur
    if !rat_sub(new_val, 1i64, old_n, old_d, dn, dd) { return ERR_INT_OVERFLOW }
    val_n[nb] = new_val
    val_d[nb] = 1i64
    if dn[0usize] == 0i64 { return OK }
    for r in 0usize..n_rows {
      let cell: usize = r * n_cols + c
      let an: i64 = tab_n[cell]
      if an != 0i64 {
        let bv: usize = basic_var[r] as usize
        if !rat_mul(an, tab_d[cell], dn[0usize], dd[0usize], pn, pd) { return ERR_INT_OVERFLOW }
        if !rat_add(val_n[bv], val_d[bv], pn[0usize], pd[0usize], sn, sd) { return ERR_INT_OVERFLOW }
        val_n[bv] = sn[0usize]
        val_d[bv] = sd[0usize]
      }
    }
    return OK
  }
}

fn lia_pivot(
  r: usize, c: usize, target_val: i64,
  n_rows: usize, n_cols: usize,
  basic_var: &mut [u32], nonbasic_var: &mut [u32],
  is_basic: &mut [u8], var_pos: &mut [u32],
  tab_n: &mut [i64], tab_d: &mut [i64],
  val_n: &mut [i64], val_d: &mut [i64]
) -> i32 {
  if r >= basic_var.len() || c >= nonbasic_var.len() { return ERR_CAPACITY }
  let bv: usize = basic_var[r] as usize
  let nb: usize = nonbasic_var[c] as usize
  let piv_cell: usize = r * n_cols + c
  if piv_cell >= tab_n.len() || piv_cell >= tab_d.len() { return ERR_CAPACITY }
  if bv >= val_n.len() || bv >= val_d.len() || nb >= val_n.len() || nb >= val_d.len() || bv >= is_basic.len() || nb >= is_basic.len() || bv >= var_pos.len() || nb >= var_pos.len() { return ERR_CAPACITY }
  let pn_in: i64 = tab_n[piv_cell]
  let pd_in: i64 = tab_d[piv_cell]
  if pn_in == 0i64 { return ERR_ARITH_LIMIT }

  region pr {
    let mut diff_n = alloc<i64>(1usize) in pr
    let mut diff_d = alloc<i64>(1usize) in pr
    let mut th_n = alloc<i64>(1usize) in pr
    let mut th_d = alloc<i64>(1usize) in pr
    let mut tn = alloc<i64>(1usize) in pr
    let mut td = alloc<i64>(1usize) in pr
    let mut sn = alloc<i64>(1usize) in pr
    let mut sd = alloc<i64>(1usize) in pr

    // 1. Update values: theta = (target_val - val[bv]) / A[r,c]
    if !rat_sub(target_val, 1i64, val_n[bv], val_d[bv], diff_n, diff_d) { return ERR_INT_OVERFLOW }
    if !rat_div(diff_n[0usize], diff_d[0usize], pn_in, pd_in, th_n, th_d) { return ERR_INT_OVERFLOW }
    val_n[bv] = target_val
    val_d[bv] = 1i64
    if !rat_add(val_n[nb], val_d[nb], th_n[0usize], th_d[0usize], sn, sd) { return ERR_INT_OVERFLOW }
    val_n[nb] = sn[0usize]
    val_d[nb] = sd[0usize]
    if th_n[0usize] != 0i64 {
      if n_rows > basic_var.len() { return ERR_CAPACITY }
      for r2 in 0usize..n_rows {
        if r2 != r {
          let cell: usize = r2 * n_cols + c
          if cell >= tab_n.len() || cell >= tab_d.len() { return ERR_CAPACITY }
          let qn: i64 = tab_n[cell]
          if qn != 0i64 {
            let bv2: usize = basic_var[r2] as usize
            if bv2 >= val_n.len() || bv2 >= val_d.len() { return ERR_CAPACITY }
            if !rat_mul(qn, tab_d[cell], th_n[0usize], th_d[0usize], tn, td) { return ERR_INT_OVERFLOW }
            if !rat_add(val_n[bv2], val_d[bv2], tn[0usize], td[0usize], sn, sd) { return ERR_INT_OVERFLOW }
            val_n[bv2] = sn[0usize]
            val_d[bv2] = sd[0usize]
          }
        }
      }
    }

    // 2. Transform pivot row r:
    //    new A[r, c] = 1 / p;  new A[r, k] = -A[r, k] / p  (k != c)
    if !rat_div(1i64, 1i64, pn_in, pd_in, tn, td) { return ERR_INT_OVERFLOW }
    tab_n[piv_cell] = tn[0usize]
    tab_d[piv_cell] = td[0usize]
    let inv_n: i64 = tn[0usize]
    let inv_d: i64 = td[0usize]
    let rbase: usize = r * n_cols
    if rbase + n_cols > tab_n.len() || rbase + n_cols > tab_d.len() { return ERR_CAPACITY }
    for k in 0usize..n_cols {
      if k != c {
        let cell: usize = rbase + k
        if tab_n[cell] != 0i64 {
          if !rat_mul(0i64 - tab_n[cell], tab_d[cell], inv_n, inv_d, tn, td) { return ERR_INT_OVERFLOW }
          tab_n[cell] = tn[0usize]
          tab_d[cell] = td[0usize]
        }
      }
    }

    // 3. Substitute into all other rows r2 != r
    for r2 in 0usize..n_rows {
      if r2 != r {
        let r2base: usize = r2 * n_cols
        let ccell: usize = r2base + c
        if ccell >= tab_n.len() || ccell >= tab_d.len() || r2base + n_cols > tab_n.len() || r2base + n_cols > tab_d.len() { return ERR_CAPACITY }
        let qn: i64 = tab_n[ccell]
        let qd: i64 = tab_d[ccell]
        if qn != 0i64 {
          if !rat_mul(qn, qd, inv_n, inv_d, tn, td) { return ERR_INT_OVERFLOW }
          tab_n[ccell] = tn[0usize]
          tab_d[ccell] = td[0usize]
          for k in 0usize..n_cols {
            if k != c {
              let rcell: usize = rbase + k
              if tab_n[rcell] != 0i64 {
                let dcell: usize = r2base + k
                if !rat_mul(qn, qd, tab_n[rcell], tab_d[rcell], tn, td) { return ERR_INT_OVERFLOW }
                if !rat_add(tab_n[dcell], tab_d[dcell], tn[0usize], td[0usize], sn, sd) { return ERR_INT_OVERFLOW }
                tab_n[dcell] = sn[0usize]
                tab_d[dcell] = sd[0usize]
              }
            }
          }
        }
      }
    }

    // 4. Swap basis membership
    basic_var[r] = nb as u32
    nonbasic_var[c] = bv as u32
    is_basic[bv] = 0u8
    is_basic[nb] = 1u8
    var_pos[bv] = c as u32
    var_pos[nb] = r as u32
    return OK
  }
}

fn lia_assert_bound(
  v: usize, is_upper: u8, bval: i64, lit: u32,
  n_rows: usize, n_cols: usize,
  basic_var: &[u32], is_basic: &[u8], var_pos: &[u32],
  tab_n: &[i64], tab_d: &[i64],
  val_n: &mut [i64], val_d: &mut [i64],
  has_lo: &mut [u8], lo_v: &mut [i64], lo_l: &mut [u32],
  has_hi: &mut [u8], hi_v: &mut [i64], hi_l: &mut [u32],
  bt_var: &mut [u32], bt_up: &mut [u8], bt_ohas: &mut [u8], bt_oval: &mut [i64], bt_olit: &mut [u32],
  bt_cnt: &mut [usize],
  out_clause: &mut [u32], out_len: &mut [usize]
) -> i32
  requires bt_cnt.len() >= 1usize && out_clause.len() >= 2usize && out_len.len() >= 1usize
{
  if v >= has_hi.len() || v >= hi_v.len() || v >= hi_l.len() || v >= has_lo.len() || v >= lo_v.len() || v >= lo_l.len() || v >= is_basic.len() || v >= val_n.len() || v >= val_d.len() { return ERR_CAPACITY }
  if is_upper != 0u8 {
    if has_hi[v] != 0u8 && bval >= hi_v[v] { return OK }
    if has_lo[v] != 0u8 && bval < lo_v[v] {
      out_clause[0usize] = lit ^ 1u32
      let mut olen: usize = 1usize
      if lo_l[v] != NONE_U32 && (lo_l[v] ^ 1u32) != out_clause[0usize] {
        out_clause[1usize] = lo_l[v] ^ 1u32
        olen = 2usize
      }
      out_len[0usize] = olen
      return 1i32
    }
    let idx: usize = bt_cnt[0usize]
    if idx >= bt_var.len() || idx >= bt_up.len() || idx >= bt_ohas.len() || idx >= bt_oval.len() || idx >= bt_olit.len() { return ERR_CAPACITY }
    bt_var[idx] = v as u32
    bt_up[idx] = 1u8
    bt_ohas[idx] = has_hi[v]
    bt_oval[idx] = hi_v[v]
    bt_olit[idx] = hi_l[v]
    bt_cnt[0usize] = idx + 1usize
    has_hi[v] = 1u8
    hi_v[v] = bval
    hi_l[v] = lit
    if is_basic[v] == 0u8 && rat_cmp_i64(val_n[v], val_d[v], bval) > 0i32 {
      return lia_update_nb(v, bval, n_rows, n_cols, basic_var, var_pos, tab_n, tab_d, val_n, val_d)
    }
    return OK
  } else {
    if has_lo[v] != 0u8 && bval <= lo_v[v] { return OK }
    if has_hi[v] != 0u8 && bval > hi_v[v] {
      out_clause[0usize] = lit ^ 1u32
      let mut olen: usize = 1usize
      if hi_l[v] != NONE_U32 && (hi_l[v] ^ 1u32) != out_clause[0usize] {
        out_clause[1usize] = hi_l[v] ^ 1u32
        olen = 2usize
      }
      out_len[0usize] = olen
      return 1i32
    }
    let idx: usize = bt_cnt[0usize]
    if idx >= bt_var.len() || idx >= bt_up.len() || idx >= bt_ohas.len() || idx >= bt_oval.len() || idx >= bt_olit.len() { return ERR_CAPACITY }
    bt_var[idx] = v as u32
    bt_up[idx] = 0u8
    bt_ohas[idx] = has_lo[v]
    bt_oval[idx] = lo_v[v]
    bt_olit[idx] = lo_l[v]
    bt_cnt[0usize] = idx + 1usize
    has_lo[v] = 1u8
    lo_v[v] = bval
    lo_l[v] = lit
    if is_basic[v] == 0u8 && rat_cmp_i64(val_n[v], val_d[v], bval) < 0i32 {
      return lia_update_nb(v, bval, n_rows, n_cols, basic_var, var_pos, tab_n, tab_d, val_n, val_d)
    }
    return OK
  }
}

fn lia_backtrack(
  target_bt: usize,
  has_lo: &mut [u8], lo_v: &mut [i64], lo_l: &mut [u32],
  has_hi: &mut [u8], hi_v: &mut [i64], hi_l: &mut [u32],
  bt_var: &[u32], bt_up: &[u8], bt_ohas: &[u8], bt_oval: &[i64], bt_olit: &[u32],
  bt_cnt: &mut [usize]
) -> ()
  requires bt_cnt.len() >= 1usize
{
  let mut bc: usize = bt_cnt[0usize]
  while bc > target_bt {
    bc = bc - 1usize
    let v: usize = bt_var[bc] as usize
    if bt_up[bc] != 0u8 {
      has_hi[v] = bt_ohas[bc]
      hi_v[v] = bt_oval[bc]
      hi_l[v] = bt_olit[bc]
    } else {
      has_lo[v] = bt_ohas[bc]
      lo_v[v] = bt_oval[bc]
      lo_l[v] = bt_olit[bc]
    }
  }
  bt_cnt[0usize] = bc
}

fn clause_push_unique(clause: &mut [u32], clen: &mut [usize], lit: u32) -> i32
  requires clen.len() >= 1usize
{
  if lit == NONE_U32 { return OK }
  let n: usize = clen[0usize]
  for i in 0usize..n {
    if clause[i] == lit { return OK }
  }
  if n >= clause.len() { return ERR_CAPACITY }
  clause[n] = lit
  clen[0usize] = n + 1usize
  return OK
}

// Run Dual Simplex to rational feasibility or Farkas conflict.
// Returns: OK (rational feasible), 1 (conflict -> out_clause), or < 0 (error).
fn lia_check(
  n_tot: usize, n_rows: usize, n_cols: usize,
  basic_var: &mut [u32], nonbasic_var: &mut [u32],
  is_basic: &mut [u8], var_pos: &mut [u32],
  tab_n: &mut [i64], tab_d: &mut [i64],
  val_n: &mut [i64], val_d: &mut [i64],
  has_lo: &[u8], lo_v: &[i64], lo_l: &[u32],
  has_hi: &[u8], hi_v: &[i64], hi_l: &[u32],
  out_clause: &mut [u32], out_len: &mut [usize]
) -> i32
  requires out_clause.len() >= 1usize && out_len.len() >= 1usize
{
  // First ensure every non-basic variable sits within its current bounds
  if n_cols > nonbasic_var.len() { return ERR_CAPACITY }
  for c in 0usize..n_cols {
    let nb: usize = nonbasic_var[c] as usize
    if nb >= has_lo.len() || nb >= has_hi.len() || nb >= val_n.len() || nb >= val_d.len() || nb >= lo_v.len() || nb >= hi_v.len() { return ERR_CAPACITY }
    if has_lo[nb] != 0u8 && rat_cmp_i64(val_n[nb], val_d[nb], lo_v[nb]) < 0i32 {
      let urc: i32 = lia_update_nb(nb, lo_v[nb], n_rows, n_cols, basic_var, var_pos, tab_n, tab_d, val_n, val_d)
      if urc != OK { return urc }
    } else if has_hi[nb] != 0u8 && rat_cmp_i64(val_n[nb], val_d[nb], hi_v[nb]) > 0i32 {
      let urc: i32 = lia_update_nb(nb, hi_v[nb], n_rows, n_cols, basic_var, var_pos, tab_n, tab_d, val_n, val_d)
      if urc != OK { return urc }
    }
  }

  if n_tot > is_basic.len() || n_tot > has_lo.len() || n_tot > has_hi.len() || n_tot > val_n.len() || n_tot > val_d.len() || n_tot > lo_v.len() || n_tot > hi_v.len() || n_tot > var_pos.len() || n_tot > lo_l.len() || n_tot > hi_l.len() { return ERR_CAPACITY }
  let max_pivots: usize = 20000usize
  for _iter in 0usize..max_pivots {
    // Bland's rule: smallest variable index v that is basic and violates a bound
    let mut viol_v: usize = n_tot
    let mut viol_lo: bool = false
    for v in 0usize..n_tot {
      if is_basic[v] != 0u8 {
        if has_lo[v] != 0u8 && rat_cmp_i64(val_n[v], val_d[v], lo_v[v]) < 0i32 {
          viol_v = v
          viol_lo = true
          break
        }
        if has_hi[v] != 0u8 && rat_cmp_i64(val_n[v], val_d[v], hi_v[v]) > 0i32 {
          viol_v = v
          viol_lo = false
          break
        }
      }
    }
    if viol_v == n_tot { return OK }

    let r: usize = var_pos[viol_v] as usize
    let rbase: usize = r * n_cols
    if rbase + n_cols > tab_n.len() { return ERR_CAPACITY }
    // Bland's rule for entering non-basic variable (smallest variable index nb)
    let mut best_c: usize = n_cols
    let mut best_nb: usize = n_tot
    for c in 0usize..n_cols {
      let cell: usize = rbase + c
      let an: i64 = tab_n[cell]
      if an == 0i64 { continue }
      let nb: usize = nonbasic_var[c] as usize
      if nb >= has_lo.len() || nb >= has_hi.len() || nb >= val_n.len() || nb >= val_d.len() || nb >= lo_v.len() || nb >= hi_v.len() { return ERR_CAPACITY }
      let mut ok_move: bool = false
      if viol_lo {
        if an > 0i64 {
          if has_hi[nb] == 0u8 || rat_cmp_i64(val_n[nb], val_d[nb], hi_v[nb]) < 0i32 { ok_move = true }
        } else {
          if has_lo[nb] == 0u8 || rat_cmp_i64(val_n[nb], val_d[nb], lo_v[nb]) > 0i32 { ok_move = true }
        }
      } else {
        if an > 0i64 {
          if has_lo[nb] == 0u8 || rat_cmp_i64(val_n[nb], val_d[nb], lo_v[nb]) > 0i32 { ok_move = true }
        } else {
          if has_hi[nb] == 0u8 || rat_cmp_i64(val_n[nb], val_d[nb], hi_v[nb]) < 0i32 { ok_move = true }
        }
      }
      if ok_move && nb < best_nb {
        best_nb = nb
        best_c = c
      }
    }

    if best_c == n_cols {
      // Exact Farkas conflict explanation from row r
      out_len[0usize] = 0usize
      if viol_lo {
        let mut vl_neg: u32 = NONE_U32
        if lo_l[viol_v] != NONE_U32 { vl_neg = lo_l[viol_v] ^ 1u32 }
        let _r0: i32 = clause_push_unique(out_clause, out_len, vl_neg)
        for c in 0usize..n_cols {
          let an: i64 = tab_n[rbase + c]
          if an == 0i64 { continue }
          let nb: usize = nonbasic_var[c] as usize
          if nb >= hi_l.len() || nb >= lo_l.len() { return ERR_CAPACITY }
          let bl: u32 = if an > 0i64 { hi_l[nb] } else { lo_l[nb] }
          if bl != NONE_U32 {
            let rc: i32 = clause_push_unique(out_clause, out_len, bl ^ 1u32)
            if rc != OK { return rc }
          }
        }
      } else {
        let mut vh_neg: u32 = NONE_U32
        if hi_l[viol_v] != NONE_U32 { vh_neg = hi_l[viol_v] ^ 1u32 }
        let _r0: i32 = clause_push_unique(out_clause, out_len, vh_neg)
        for c in 0usize..n_cols {
          let an: i64 = tab_n[rbase + c]
          if an == 0i64 { continue }
          let nb: usize = nonbasic_var[c] as usize
          if nb >= lo_l.len() || nb >= hi_l.len() { return ERR_CAPACITY }
          let bl: u32 = if an > 0i64 { lo_l[nb] } else { hi_l[nb] }
          if bl != NONE_U32 {
            let rc: i32 = clause_push_unique(out_clause, out_len, bl ^ 1u32)
            if rc != OK { return rc }
          }
        }
      }
      return 1i32
    }

    let target_v: i64 = if viol_lo { lo_v[viol_v] } else { hi_v[viol_v] }
    let prc: i32 = lia_pivot(
      r, best_c, target_v, n_rows, n_cols,
      basic_var, nonbasic_var, is_basic, var_pos,
      tab_n, tab_d, val_n, val_d
    )
    if prc != OK { return prc }
  }
  return ERR_ARITH_LIMIT
}

// ============================================================================
// 7. Term-DAG Lowerer, Linear Normalizer & Tseitin CNF + Theory Atom Builder
// ============================================================================

const MAX_LIN_TERMS: usize = 64usize

fn cnf_add_clause(
  lits: &[u32], n: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32],
  cnf_cnt: &mut [usize]
) -> i32
  requires cnf_cnt.len() >= 2usize
{
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + n > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32
  cl_len[cid] = n as u32
  for i in 0usize..n { cl_lits[lpos + i] = lits[i] }
  cnf_cnt[0usize] = cid + 1usize
  cnf_cnt[1usize] = lpos + n
  return cid as i32
}

fn add_cnf_unit(a: u32, cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]) -> i32
  requires cnf_cnt.len() >= 2usize
{
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + 1usize > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32; cl_len[cid] = 1u32; cl_lits[lpos] = a
  cnf_cnt[0usize] = cid + 1usize; cnf_cnt[1usize] = lpos + 1usize
  return OK
}

fn add_cnf_bin(a: u32, b: u32, cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]) -> i32
  requires cnf_cnt.len() >= 2usize
{
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + 2usize > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32; cl_len[cid] = 2u32; cl_lits[lpos] = a; cl_lits[lpos + 1usize] = b
  cnf_cnt[0usize] = cid + 1usize; cnf_cnt[1usize] = lpos + 2usize
  return OK
}

fn add_cnf_tern(a: u32, b: u32, c: u32, cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]) -> i32
  requires cnf_cnt.len() >= 2usize
{
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + 3usize > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32; cl_len[cid] = 3u32; cl_lits[lpos] = a; cl_lits[lpos + 1usize] = b; cl_lits[lpos + 2usize] = c
  cnf_cnt[0usize] = cid + 1usize; cnf_cnt[1usize] = lpos + 3usize
  return OK
}

// Allocate or intern an EUF node (sym, args[0..arity-1], sort).
// e_kind: 0=const/sentinel, 1=app, 2=pinned_int_const, 3=proxy
fn intern_enode(
  kind: u8, sort: u32, sym: u32, ival: i64, args: &[u32], arity: usize,
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32],
  ecnts: &mut [usize]
) -> i32
  requires ecnts.len() >= 3usize
{
  // ecnts: [0]=n_enodes, [1]=n_eargs, [2]=n_avars (1-based; 0 is ZERO)
  let ne: usize = ecnts[0usize]
  // Deduplicate existing node (except fresh proxy kind=3)
  if kind != 3u8 {
    if arity == 0usize {
      if kind == 2u8 {
        for i in 2usize..ne {
          if e_kind[i] == 2u8 && e_ival[i] == ival && e_sort[i] == sort {
            return i as i32
          }
        }
      } else {
        for i in 2usize..ne {
          if e_sym[i] == sym && e_kind[i] == kind && e_alen[i] == 0u32 && e_sort[i] == sort {
            return i as i32
          }
        }
      }
    } else {
      for i in 2usize..ne {
        if e_sym[i] == sym && (e_alen[i] as usize) == arity && e_kind[i] == kind && e_sort[i] == sort {
          let mut same: bool = true
          let ao: usize = e_aoff[i] as usize
          for j in 0usize..arity {
            if e_args[ao + j] != args[j] { same = false; break }
          }
          if same { return i as i32 }
        }
      }
    }
  }
  if ne >= e_kind.len() { return ERR_CAPACITY }
  let aoff: usize = ecnts[1usize]
  if aoff + arity > e_args.len() { return ERR_CAPACITY }
  for j in 0usize..arity { e_args[aoff + j] = args[j] }
  e_kind[ne] = kind
  e_sort[ne] = sort
  e_sym[ne] = sym
  e_ival[ne] = ival
  e_aoff[ne] = aoff as u32
  e_alen[ne] = arity as u32
  e_is_euf[ne] = 0u8
  e_is_arith[ne] = 0u8
  if sort == SORT_INT {
    let av: usize = ecnts[2usize]
    if av >= avar_to_e.len() { return ERR_CAPACITY }
    e_avar[ne] = av as u32
    avar_to_e[av] = ne as u32
    ecnts[2usize] = av + 1usize
  } else {
    e_avar[ne] = NONE_U32
  }
  ecnts[0usize] = ne + 1usize
  ecnts[1usize] = aoff + arity
  return ne as i32
}

fn alloc_sat_var(
  kind: u8, d1: u32, d2: u32, w: i64,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64],
  vcnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize
{
  let v: usize = vcnt[0usize]
  if v >= vk.len() { return ERR_CAPACITY }
  vk[v] = kind
  vd1[v] = d1
  vd2[v] = d2
  vw[v] = w
  vcnt[0usize] = v + 1usize
  return v as i32
}

// Intern a VK_IDL atom (u - v <= w). Returns SAT literal (2*var + polarity).
fn intern_idl_atom(
  u: u32, v: u32, w: i64,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64],
  vcnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize
{
  let nv: usize = vcnt[0usize]
  let nw: i64 = 0i64 - w - 1i64
  for i in 1usize..nv {
    if vk[i] == VK_IDL {
      let d1: u32 = vd1[i]
      let d2: u32 = vd2[i]
      if d1 == u && d2 == v && vw[i] == w {
        return ((i as u32) << 1u32) as i32
      }
      // Check exact negated counterpart: v - u <= -w - 1
      if d1 == v && d2 == u && vw[i] == nw {
        return (((i as u32) << 1u32) | 1u32) as i32
      }
    }
  }
  let vid: i32 = alloc_sat_var(VK_IDL, u, v, w, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  return ((vid as u32) << 1u32) as i32
}

// Intern a VK_LIA atom (sum_i (lc[i]/g) * lv[i] <= rhs).
fn intern_lia_atom_div(
  lv: &[u32], lc: &[i64], lk: usize, g: i64, rhs: i64,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64],
  lia_rcnts: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize
{
  let r_idx: usize = lia_rcnts[0usize]
  let t_off: usize = lia_rcnts[1usize]
  if r_idx >= lia_roff.len() || t_off + lk > lia_rvar.len() { return ERR_CAPACITY }
  lia_roff[r_idx] = t_off as u32
  lia_rlen[r_idx] = lk as u32
  for i in 0usize..lk {
    lia_rvar[t_off + i] = lv[i]
    lia_rcoef[t_off + i] = lc[i] / g
  }
  lia_rcnts[0usize] = r_idx + 1usize
  lia_rcnts[1usize] = t_off + lk
  lia_rcnts[2usize] = 1usize
  let vid: i32 = alloc_sat_var(VK_LIA, r_idx as u32, 0u32, rhs, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  return ((vid as u32) << 1u32) as i32
}

// Emit linear inequality (sum lc[i]*lv[i] + c0 <= 0) as a SAT literal (IDL or LIA). Zero region!
fn emit_lin_le_zero(
  c0_in: i64, lv_in: &[u32], lc_in: &[i64], lk_in: usize,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64],
  lia_rcnts: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize
{
  if lk_in == 0usize {
    return if c0_in <= 0i64 { 0i32 } else { 1i32 }
  }
  let rhs0: i64 = 0i64 - c0_in
  if lk_in == 1usize {
    let c0: i64 = lc_in[0usize]
    if c0 == 1i64 { return intern_idl_atom(lv_in[0usize], 0u32, rhs0, vk, vd1, vd2, vw, vcnt) }
    if c0 == -1i64 { return intern_idl_atom(0u32, lv_in[0usize], rhs0, vk, vd1, vd2, vw, vcnt) }
    let g1: i64 = abs_i64(c0)
    let rhs1: i64 = rat_floor(rhs0, g1)
    let c0d: i64 = c0 / g1
    if c0d == 1i64 { return intern_idl_atom(lv_in[0usize], 0u32, rhs1, vk, vd1, vd2, vw, vcnt) }
    if c0d == -1i64 { return intern_idl_atom(0u32, lv_in[0usize], rhs1, vk, vd1, vd2, vw, vcnt) }
    return intern_lia_atom_div(lv_in, lc_in, lk_in, g1, rhs1, vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
  }
  if lk_in == 2usize {
    let c0: i64 = lc_in[0usize]
    let c1: i64 = lc_in[1usize]
    if c0 == 1i64 && c1 == -1i64 { return intern_idl_atom(lv_in[0usize], lv_in[1usize], rhs0, vk, vd1, vd2, vw, vcnt) }
    if c0 == -1i64 && c1 == 1i64 { return intern_idl_atom(lv_in[1usize], lv_in[0usize], rhs0, vk, vd1, vd2, vw, vcnt) }
    let g2: i64 = gcd_i64(abs_i64(c0), c1)
    let rhs2: i64 = rat_floor(rhs0, g2)
    let c0d: i64 = c0 / g2
    let c1d: i64 = c1 / g2
    if c0d == 1i64 && c1d == -1i64 { return intern_idl_atom(lv_in[0usize], lv_in[1usize], rhs2, vk, vd1, vd2, vw, vcnt) }
    if c0d == -1i64 && c1d == 1i64 { return intern_idl_atom(lv_in[1usize], lv_in[0usize], rhs2, vk, vd1, vd2, vw, vcnt) }
    return intern_lia_atom_div(lv_in, lc_in, lk_in, g2, rhs2, vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
  }
  let mut g: i64 = abs_i64(lc_in[0usize])
  for i in 1usize..lk_in { g = gcd_i64(g, lc_in[i]) }
  let rhs: i64 = rat_floor(rhs0, g)
  return intern_lia_atom_div(lv_in, lc_in, lk_in, g, rhs, vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
}

// Intern a VK_EQ(a, b) atom (a < b). For SORT_INT, also wires bidirectional
// equivalence lit <=> (u <= v /\ v <= u) into CNF!
fn intern_eq_atom(
  a_in: u32, b_in: u32,
  e_sort: &[u32], e_avar: &[u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if a_in == b_in { return 0i32 } // LIT_TRUE
  let a: u32 = if a_in < b_in { a_in } else { b_in }
  let b: u32 = if a_in < b_in { b_in } else { a_in }
  e_is_euf[a as usize] = 1u8
  e_is_euf[b as usize] = 1u8
  let nv: usize = vcnt[0usize]
  for i in 1usize..nv {
    if vk[i] == VK_EQ && vd1[i] == a && vd2[i] == b {
      return ((i as u32) << 1u32) as i32
    }
  }
  let vid: i32 = alloc_sat_var(VK_EQ, a, b, 0i64, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  let eq_lit: u32 = (vid as u32) << 1u32
  if e_sort[a as usize] == SORT_INT {
    e_is_arith[a as usize] = 1u8
    e_is_arith[b as usize] = 1u8
    let av1: u32 = e_avar[a as usize]
    let av2: u32 = e_avar[b as usize]
    let l1: i32 = intern_idl_atom(av1, av2, 0i64, vk, vd1, vd2, vw, vcnt)
    if l1 < 0i32 { return l1 }
    let l2: i32 = intern_idl_atom(av2, av1, 0i64, vk, vd1, vd2, vw, vcnt)
    if l2 < 0i32 { return l2 }
    // eq_lit <=> (l1 /\ l2)
    let r1: i32 = add_cnf_bin(eq_lit ^ 1u32, l1 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r1 != OK { return r1 }
    let r2: i32 = add_cnf_bin(eq_lit ^ 1u32, l2 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r2 != OK { return r2 }
    let r3: i32 = add_cnf_tern(eq_lit, (l1 as u32) ^ 1u32, (l2 as u32) ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r3 != OK { return r3 }
  }
  return eq_lit as i32
}

// Forward-mutual-free lowering: lower_int_lin, lower_term_enode, lower_bool_ast
fn lower_int_lin_slot(
  aid: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  ast_lit_memo: &mut [u32], ast_e_memo: &mut [u32],
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32], ecnts: &mut [usize],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64], lia_rcnts: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize, lv_stk: &mut [u32], lc_stk: &mut [i64], lmeta: &mut [i64],
  lbase: usize, mbase: usize, next_lsp: usize
) -> i32
  requires ecnts.len() >= 3usize && vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if depth >= 128usize { return ERR_CAPACITY }
  let au: usize = aid as usize
  let mbase1: usize = mbase + 1usize
  if au >= ast_kind.len() || au >= ast_ival.len() || au >= ast_aoff.len() || au >= ast_alen.len() { return ERR_CAPACITY }
  if mbase >= lmeta.len() || mbase1 >= lmeta.len() { return ERR_CAPACITY }
  let k: u8 = ast_kind[au]
  lmeta[mbase] = 0i64
  lmeta[mbase1] = 0i64

  if k == AST_INT {
    lmeta[mbase] = ast_ival[au]
    return OK
  }
  if k == AST_APP || k == AST_ITE {
    let eid: i32 = lower_term_enode(
      aid, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, next_lsp
    )
    if eid < 0i32 { return eid }
    let eidu: usize = eid as usize
    if eidu >= e_is_arith.len() || eidu >= e_avar.len() || lbase >= lv_stk.len() || lbase >= lc_stk.len() { return ERR_CAPACITY }
    e_is_arith[eidu] = 1u8
    lv_stk[lbase] = e_avar[eidu]
    lc_stk[lbase] = 1i64
    lmeta[mbase1] = 1i64
    return OK
  }
  if k == AST_NEG {
    let aaoff: usize = ast_aoff[au] as usize
    if aaoff >= ast_args.len() { return ERR_CAPACITY }
    let sub: u32 = ast_args[aaoff]
    let rc: i32 = lower_int_lin_slot(
      sub, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lbase, mbase, next_lsp
    )
    if rc != OK { return rc }
    lmeta[mbase] = 0i64 - lmeta[mbase]
    let lk: usize = lmeta[mbase1] as usize
    if lbase + lk > lc_stk.len() { return ERR_CAPACITY }
    for i in 0usize..lk { lc_stk[lbase + i] = 0i64 - lc_stk[lbase + i] }
    return OK
  }
  if k == AST_MUL {
    let aaoff: usize = ast_aoff[au] as usize
    if aaoff >= ast_args.len() { return ERR_CAPACITY }
    let sub: u32 = ast_args[aaoff]
    let coeff: i64 = ast_ival[au]
    if coeff == 0i64 { return OK }
    let rc: i32 = lower_int_lin_slot(
      sub, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lbase, mbase, next_lsp
    )
    if rc != OK { return rc }
    let ac: i64 = abs_i64(coeff)
    let a0: i64 = abs_i64(lmeta[mbase])
    if a0 != 0i64 && (ac > MAX_SAFE_I64 || a0 > MAX_SAFE_I64 || ac > (MAX_SAFE_I64 / a0)) { return ERR_INT_OVERFLOW }
    lmeta[mbase] = lmeta[mbase] * coeff
    let lk: usize = lmeta[mbase1] as usize
    if lbase + lk > lc_stk.len() { return ERR_CAPACITY }
    for i in 0usize..lk {
      let ai: i64 = abs_i64(lc_stk[lbase + i])
      if ai != 0i64 && (ac > MAX_SAFE_I64 || ai > MAX_SAFE_I64 || ac > (MAX_SAFE_I64 / ai)) { return ERR_INT_OVERFLOW }
      lc_stk[lbase + i] = lc_stk[lbase + i] * coeff
    }
    return OK
  }
  if k == AST_ADD || k == AST_SUB {
    let aoff: usize = ast_aoff[au] as usize
    let alen: usize = ast_alen[au] as usize
    if aoff + alen > ast_args.len() { return ERR_CAPACITY }
    if next_lsp + MAX_LIN_TERMS > lv_stk.len() || (next_lsp / MAX_LIN_TERMS) * 2usize + 2usize > lmeta.len() { return ERR_CAPACITY }
    let sub_lbase: usize = next_lsp
    let sub_mbase: usize = (next_lsp / MAX_LIN_TERMS) * 2usize
    let sub_mbase1: usize = sub_mbase + 1usize
    let sub_next: usize = next_lsp + MAX_LIN_TERMS
    for i in 0usize..alen {
      let child: u32 = ast_args[aoff + i]
      let cu: usize = child as usize
      if cu >= ast_kind.len() || cu >= ast_ival.len() { return ERR_CAPACITY }
      let ck: u8 = ast_kind[cu]
      let neg: bool = (k == AST_SUB) && (i > 0usize)
      // Fast path for leaf AST_INT / AST_APP / AST_ITE operands (avoids 40-arg recursion!)
      if ck == AST_INT {
        let dc: i64 = if neg { 0i64 - ast_ival[cu] } else { ast_ival[cu] }
        let sum: i64 = lmeta[mbase] + dc
        if abs_i64(sum) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
        lmeta[mbase] = sum
        continue
      }
      if ck == AST_APP || ck == AST_ITE {
        let eid: i32 = lower_term_enode(
          child, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, next_lsp
        )
        if eid < 0i32 { return eid }
        let eidu: usize = eid as usize
        if eidu >= e_is_arith.len() || eidu >= e_avar.len() { return ERR_CAPACITY }
        e_is_arith[eidu] = 1u8
        let tv: u32 = e_avar[eidu]
        let tc: i64 = if neg { -1i64 } else { 1i64 }
        let mut cur_n: usize = lmeta[mbase1] as usize
        if lbase + cur_n > lv_stk.len() || lbase + cur_n > lc_stk.len() { return ERR_CAPACITY }
        let mut found: bool = false
        for xi in 0usize..cur_n {
          if lv_stk[lbase + xi] == tv {
            let s2: i64 = lc_stk[lbase + xi] + tc
            if abs_i64(s2) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
            if s2 == 0i64 {
              cur_n = cur_n - 1usize
              let lcn: usize = lbase + cur_n
              if lcn >= lv_stk.len() || lcn >= lc_stk.len() { return ERR_CAPACITY }
              lv_stk[lbase + xi] = lv_stk[lcn]
              lc_stk[lbase + xi] = lc_stk[lcn]
              lmeta[mbase1] = cur_n as i64
            } else {
              lc_stk[lbase + xi] = s2
            }
            found = true
            break
          }
        }
        if !found {
          let lcn: usize = lbase + cur_n
          if cur_n >= MAX_LIN_TERMS || lcn >= lv_stk.len() || lcn >= lc_stk.len() { return ERR_CAPACITY }
          lv_stk[lcn] = tv
          lc_stk[lcn] = tc
          lmeta[mbase1] = (cur_n + 1usize) as i64
        }
        continue
      }
      let rc: i32 = lower_int_lin_slot(
        child, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, sub_lbase, sub_mbase, sub_next
      )
      if rc != OK { return rc }
      let dc: i64 = if neg { 0i64 - lmeta[sub_mbase] } else { lmeta[sub_mbase] }
      let sum: i64 = lmeta[mbase] + dc
      if abs_i64(sum) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
      lmeta[mbase] = sum
      let tlk: usize = lmeta[sub_mbase1] as usize
      if sub_lbase + tlk > lv_stk.len() || sub_lbase + tlk > lc_stk.len() { return ERR_CAPACITY }
      for j in 0usize..tlk {
        let tv: u32 = lv_stk[sub_lbase + j]
        let tc: i64 = if neg { 0i64 - lc_stk[sub_lbase + j] } else { lc_stk[sub_lbase + j] }
        let mut cur_n: usize = lmeta[mbase1] as usize
        if lbase + cur_n > lv_stk.len() || lbase + cur_n > lc_stk.len() { return ERR_CAPACITY }
        let mut found: bool = false
        for xi in 0usize..cur_n {
          if lv_stk[lbase + xi] == tv {
            let s2: i64 = lc_stk[lbase + xi] + tc
            if abs_i64(s2) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
            if s2 == 0i64 {
              cur_n = cur_n - 1usize
              let lcn: usize = lbase + cur_n
              if lcn >= lv_stk.len() || lcn >= lc_stk.len() { return ERR_CAPACITY }
              lv_stk[lbase + xi] = lv_stk[lcn]
              lc_stk[lbase + xi] = lc_stk[lcn]
              lmeta[mbase1] = cur_n as i64
            } else {
              lc_stk[lbase + xi] = s2
            }
            found = true
            break
          }
        }
        if !found {
          let lcn: usize = lbase + cur_n
          if cur_n >= MAX_LIN_TERMS || lcn >= lv_stk.len() || lcn >= lc_stk.len() { return ERR_CAPACITY }
          lv_stk[lcn] = tv
          lc_stk[lcn] = tc
          lmeta[mbase1] = (cur_n + 1usize) as i64
        }
      }
    }
    return OK
  }
  return ERR_TYPE_MISMATCH
}

fn lower_term_enode(
  aid: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  ast_lit_memo: &mut [u32], ast_e_memo: &mut [u32],
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32], ecnts: &mut [usize],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64], lia_rcnts: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize, lv_stk: &mut [u32], lc_stk: &mut [i64], lmeta: &mut [i64], lsp: usize
) -> i32
  requires ecnts.len() >= 3usize && vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if depth >= 128usize { return ERR_CAPACITY }
  let au: usize = aid as usize
  if au >= ast_e_memo.len() || au >= ast_kind.len() || au >= ast_sort.len() || au >= ast_sym.len() || au >= ast_ival.len() || au >= ast_aoff.len() || au >= ast_alen.len() { return ERR_CAPACITY }
  if ast_e_memo[au] != NONE_U32 { return ast_e_memo[au] as i32 }

  let k: u8 = ast_kind[au]
  let sort: u32 = ast_sort[au]

  if sort == SORT_BOOL {
    if k == AST_TRUE { ast_e_memo[au] = 0u32; return 0i32 }
    if k == AST_FALSE { ast_e_memo[au] = 1u32; return 1i32 }
    if k == AST_APP {
      let arity: usize = ast_alen[au] as usize
      let aoff: usize = ast_aoff[au] as usize
      if sp + arity > ustk.len() || aoff + arity > ast_args.len() { return ERR_CAPACITY }
      for i in 0usize..arity {
        let arg_id: u32 = ast_args[aoff + i]
        let arg_u: usize = arg_id as usize
        if arg_u >= ast_e_memo.len() { return ERR_CAPACITY }
        let ea: i32 = if ast_e_memo[arg_u] != NONE_U32 {
          ast_e_memo[arg_u] as i32
        } else {
          lower_term_enode(
            arg_id, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
            ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
            e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
            vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
            cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + arity, lv_stk, lc_stk, lmeta, lsp
          )
        }
        if ea < 0i32 { return ea }
        let eau: usize = ea as usize
        if eau >= e_is_euf.len() { return ERR_CAPACITY }
        ustk[sp + i] = ea as u32
        e_is_euf[eau] = 1u8
      }
      let ek: u8 = if arity == 0usize { 0u8 } else { 1u8 }
      let eid: i32 = intern_enode(ek, SORT_BOOL, ast_sym[au], 0i64, &ustk[sp..(sp + arity)], arity,
        e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
      if eid < 0i32 { return eid }
      let eidu: usize = eid as usize
      if eidu >= e_is_euf.len() { return ERR_CAPACITY }
      e_is_euf[eidu] = 1u8
      ast_e_memo[au] = eid as u32
      return eid
    }
    let lit: i32 = lower_bool_ast(
      aid, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if lit < 0i32 { return lit }
    let eid: i32 = intern_enode(3u8, SORT_BOOL, NONE_U32, 0i64, &ustk[0usize..0usize], 0usize,
      e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
    if eid < 0i32 { return eid }
    let vid: i32 = alloc_sat_var(VK_BOOL_TERM, eid as u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
    if vid < 0i32 { return vid }
    let btl: u32 = (vid as u32) << 1u32
    let r1: i32 = add_cnf_bin(btl ^ 1u32, lit as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r1 != OK { return r1 }
    let r2: i32 = add_cnf_bin(btl, (lit as u32) ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r2 != OK { return r2 }
    ast_e_memo[au] = eid as u32
    return eid
  }

  if k == AST_INT {
    let prev_ne: usize = ecnts[0usize]
    let eid: i32 = intern_enode(2u8, SORT_INT, NONE_U32, ast_ival[au], &ustk[0usize..0usize], 0usize,
      e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
    if eid < 0i32 { return eid }
    let eidu: usize = eid as usize
    if eidu >= e_is_euf.len() || eidu >= e_is_arith.len() || eidu >= e_avar.len() { return ERR_CAPACITY }
    e_is_euf[eidu] = 1u8
    e_is_arith[eidu] = 1u8
    if eidu >= prev_ne {
      let av: u32 = e_avar[eidu]
      let c: i64 = ast_ival[au]
      let l1: i32 = intern_idl_atom(av, 0u32, c, vk, vd1, vd2, vw, vcnt)
      if l1 < 0i32 { return l1 }
      let l2: i32 = intern_idl_atom(0u32, av, 0i64 - c, vk, vd1, vd2, vw, vcnt)
      if l2 < 0i32 { return l2 }
      let r1: i32 = add_cnf_unit(l1 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
      if r1 != OK { return r1 }
      let r2: i32 = add_cnf_unit(l2 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
      if r2 != OK { return r2 }
    }
    ast_e_memo[au] = eid as u32
    return eid
  }

  if sort == SORT_INT && (k == AST_ADD || k == AST_SUB || k == AST_NEG || k == AST_MUL) {
    if lsp + MAX_LIN_TERMS > lv_stk.len() || (lsp / MAX_LIN_TERMS) * 2usize + 2usize > lmeta.len() { return ERR_CAPACITY }
    let lbase: usize = lsp
    let mbase: usize = (lsp / MAX_LIN_TERMS) * 2usize
    let mbase1: usize = mbase + 1usize
    let lrc: i32 = lower_int_lin_slot(
      aid, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lbase, mbase, lsp + MAX_LIN_TERMS
    )
    if lrc != OK { return lrc }
    if mbase >= lmeta.len() || mbase1 >= lmeta.len() || lbase >= lv_stk.len() || lbase >= lc_stk.len() { return ERR_CAPACITY }
    let mut lk_n: usize = lmeta[mbase1] as usize
    let c0_v: i64 = lmeta[mbase]
    if lk_n == 1usize && lc_stk[lbase] == 1i64 && c0_v == 0i64 {
      let lv0u: usize = lv_stk[lbase] as usize
      if lv0u >= avar_to_e.len() { return ERR_CAPACITY }
      let eid: u32 = avar_to_e[lv0u]
      let eidu: usize = eid as usize
      if eidu >= e_is_euf.len() { return ERR_CAPACITY }
      e_is_euf[eidu] = 1u8
      ast_e_memo[au] = eid
      return eid as i32
    }
    let eid: i32 = intern_enode(3u8, SORT_INT, NONE_U32, 0i64, &ustk[0usize..0usize], 0usize,
      e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
    if eid < 0i32 { return eid }
    let eidu: usize = eid as usize
    if eidu >= e_is_euf.len() || eidu >= e_is_arith.len() || eidu >= e_avar.len() { return ERR_CAPACITY }
    e_is_euf[eidu] = 1u8
    e_is_arith[eidu] = 1u8
    let av: u32 = e_avar[eidu]
    let lbn: usize = lbase + lk_n
    if lk_n >= MAX_LIN_TERMS || lbn >= lv_stk.len() || lbn >= lc_stk.len() { return ERR_CAPACITY }
    lv_stk[lbn] = av
    lc_stk[lbn] = -1i64
    lk_n = lk_n + 1usize
    if lbase + lk_n > lv_stk.len() || lbase + lk_n > lc_stk.len() { return ERR_CAPACITY }
    let l1: i32 = emit_lin_le_zero(c0_v, &lv_stk[lbase..(lbase + lk_n)], &lc_stk[lbase..(lbase + lk_n)], lk_n,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
    if l1 < 0i32 { return l1 }
    for i in 0usize..lk_n { lc_stk[lbase + i] = 0i64 - lc_stk[lbase + i] }
    let l2: i32 = emit_lin_le_zero(0i64 - c0_v, &lv_stk[lbase..(lbase + lk_n)], &lc_stk[lbase..(lbase + lk_n)], lk_n,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
    if l2 < 0i32 { return l2 }
    let r1: i32 = add_cnf_unit(l1 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r1 != OK { return r1 }
    let r2: i32 = add_cnf_unit(l2 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r2 != OK { return r2 }
    ast_e_memo[au] = eid as u32
    return eid
  }

  if k == AST_ITE {
    let aoff: usize = ast_aoff[au] as usize
    let aoff1: usize = aoff + 1usize
    let aoff2: usize = aoff + 2usize
    if aoff >= ast_args.len() || aoff1 >= ast_args.len() || aoff2 >= ast_args.len() { return ERR_CAPACITY }
    let cond_a: u32 = ast_args[aoff]
    let then_a: u32 = ast_args[aoff1]
    let else_a: u32 = ast_args[aoff2]
    let clit: i32 = lower_bool_ast(
      cond_a, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if clit < 0i32 { return clit }
    let et: i32 = lower_term_enode(
      then_a, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if et < 0i32 { return et }
    let ee: i32 = lower_term_enode(
      else_a, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if ee < 0i32 { return ee }
    let pid: i32 = intern_enode(3u8, sort, NONE_U32, 0i64, &ustk[0usize..0usize], 0usize,
      e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
    if pid < 0i32 { return pid }
    let eq_t: i32 = intern_eq_atom(pid as u32, et as u32, e_sort, e_avar, e_is_euf, e_is_arith,
      vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if eq_t < 0i32 { return eq_t }
    let eq_e: i32 = intern_eq_atom(pid as u32, ee as u32, e_sort, e_avar, e_is_euf, e_is_arith,
      vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if eq_e < 0i32 { return eq_e }
    let r1: i32 = add_cnf_bin((clit as u32) ^ 1u32, eq_t as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r1 != OK { return r1 }
    let r2: i32 = add_cnf_bin(clit as u32, eq_e as u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if r2 != OK { return r2 }
    ast_e_memo[au] = pid as u32
    return pid
  }

  if k == AST_APP {
    let arity: usize = ast_alen[au] as usize
    let aoff: usize = ast_aoff[au] as usize
    if sp + arity > ustk.len() || aoff + arity > ast_args.len() { return ERR_CAPACITY }
    for i in 0usize..arity {
      let arg_id: u32 = ast_args[aoff + i]
      let arg_u: usize = arg_id as usize
      if arg_u >= ast_e_memo.len() { return ERR_CAPACITY }
      let ea: i32 = if ast_e_memo[arg_u] != NONE_U32 {
        ast_e_memo[arg_u] as i32
      } else {
        lower_term_enode(
          arg_id, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + arity, lv_stk, lc_stk, lmeta, lsp
        )
      }
      if ea < 0i32 { return ea }
      let eau: usize = ea as usize
      if eau >= e_is_euf.len() { return ERR_CAPACITY }
      ustk[sp + i] = ea as u32
      e_is_euf[eau] = 1u8
    }
    let ek: u8 = if arity == 0usize { 0u8 } else { 1u8 }
    let eid: i32 = intern_enode(ek, sort, ast_sym[au], 0i64, &ustk[sp..(sp + arity)], arity,
      e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts)
    if eid < 0i32 { return eid }
    let eidu: usize = eid as usize
    if eidu >= e_is_euf.len() { return ERR_CAPACITY }
    if arity > 0usize || sort != SORT_INT {
      e_is_euf[eidu] = 1u8
    }
    ast_e_memo[au] = eid as u32
    return eid
  }

  return ERR_TYPE_MISMATCH
}

fn emit_mux_cnf(
  c: u32, t: u32, e: u32,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  let vid: i32 = alloc_sat_var(VK_BOOL, 0u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  let g: u32 = (vid as u32) << 1u32
  let r1: i32 = add_cnf_tern(g ^ 1u32, c ^ 1u32, t, cl_off, cl_len, cl_lits, cnf_cnt)
  if r1 != OK { return r1 }
  let r2: i32 = add_cnf_tern(g ^ 1u32, c, e, cl_off, cl_len, cl_lits, cnf_cnt)
  if r2 != OK { return r2 }
  let r3: i32 = add_cnf_tern(g, c ^ 1u32, t ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
  if r3 != OK { return r3 }
  let r4: i32 = add_cnf_tern(g, c, e ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
  if r4 != OK { return r4 }
  return g as i32
}

fn lower_pair_eq(
  a1: u32, a2: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  ast_lit_memo: &mut [u32], ast_e_memo: &mut [u32],
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32], ecnts: &mut [usize],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64], lia_rcnts: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize, lv_stk: &mut [u32], lc_stk: &mut [i64], lmeta: &mut [i64], lsp: usize
) -> i32
  requires ecnts.len() >= 3usize && vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  let a1u: usize = a1 as usize
  let a2u: usize = a2 as usize
  if a1u >= ast_sort.len() || a1u >= ast_lit_memo.len() || a2u >= ast_lit_memo.len() || a1u >= ast_kind.len() || a2u >= ast_kind.len() || a1u >= ast_e_memo.len() || a2u >= ast_e_memo.len() { return ERR_CAPACITY }
  let s: u32 = ast_sort[a1u]
  if s == SORT_BOOL {
    let l1: i32 = if ast_lit_memo[a1u] != NONE_U32 {
      ast_lit_memo[a1u] as i32
    } else {
      lower_bool_ast(
        a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
    }
    if l1 < 0i32 { return l1 }
    let l2: i32 = if ast_lit_memo[a2u] != NONE_U32 {
      ast_lit_memo[a2u] as i32
    } else {
      lower_bool_ast(
        a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
    }
    if l2 < 0i32 { return l2 }
    if l1 == l2 { return 0i32 }
    if (l1 ^ 1i32) == l2 { return 1i32 }
    return emit_mux_cnf(l1 as u32, l2 as u32, (l2 as u32) ^ 1u32, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
  }

  if s == SORT_INT {
    let k1: u8 = ast_kind[a1u]
    let k2: u8 = ast_kind[a2u]
    let simple1: bool = k1 == AST_APP || k1 == AST_ITE || k1 == AST_INT
    let simple2: bool = k2 == AST_APP || k2 == AST_ITE || k2 == AST_INT
    if simple1 && simple2 {
      let e1: i32 = if ast_e_memo[a1u] != NONE_U32 {
        ast_e_memo[a1u] as i32
      } else {
        lower_term_enode(
          a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
        )
      }
      if e1 < 0i32 { return e1 }
      let e2: i32 = if ast_e_memo[a2u] != NONE_U32 {
        ast_e_memo[a2u] as i32
      } else {
        lower_term_enode(
          a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
        )
      }
      if e2 < 0i32 { return e2 }
      return intern_eq_atom(e1 as u32, e2 as u32, e_sort, e_avar, e_is_euf, e_is_arith,
        vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    }
    if lsp + MAX_LIN_TERMS * 2usize > lv_stk.len() || lsp + MAX_LIN_TERMS * 2usize > lc_stk.len() || (lsp / MAX_LIN_TERMS) * 2usize + 4usize > lmeta.len() { return ERR_CAPACITY }
    let b1: usize = lsp
    let m1: usize = (lsp / MAX_LIN_TERMS) * 2usize
    let m1p1: usize = m1 + 1usize
    let b2: usize = lsp + MAX_LIN_TERMS
    let m2: usize = m1 + 2usize
    let m2p1: usize = m2 + 1usize
    let nx: usize = lsp + MAX_LIN_TERMS * 2usize
    let r1: i32 = lower_int_lin_slot(
      a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b1, m1, nx
    )
    if r1 != OK { return r1 }
    let r2: i32 = lower_int_lin_slot(
      a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b2, m2, nx
    )
    if r2 != OK { return r2 }
    if m1 >= lmeta.len() || m2 >= lmeta.len() || m1p1 >= lmeta.len() || m2p1 >= lmeta.len() { return ERR_CAPACITY }
    let diff_c: i64 = lmeta[m1] - lmeta[m2]
    if abs_i64(diff_c) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
    let mut k1n: usize = lmeta[m1p1] as usize
    let k2n: usize = lmeta[m2p1] as usize
    if b2 + k2n > lv_stk.len() || b2 + k2n > lc_stk.len() || b1 + MAX_LIN_TERMS > lv_stk.len() || b1 + MAX_LIN_TERMS > lc_stk.len() { return ERR_CAPACITY }
    for i in 0usize..k2n {
      let tv: u32 = lv_stk[b2 + i]
      let tc: i64 = 0i64 - lc_stk[b2 + i]
      let mut found: bool = false
      if b1 + k1n > lv_stk.len() || b1 + k1n > lc_stk.len() { return ERR_CAPACITY }
      for xi in 0usize..k1n {
        if lv_stk[b1 + xi] == tv {
          let s2: i64 = lc_stk[b1 + xi] + tc
          if abs_i64(s2) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
          if s2 == 0i64 {
            k1n = k1n - 1usize
            let b1k: usize = b1 + k1n
            if b1k >= lv_stk.len() || b1k >= lc_stk.len() { return ERR_CAPACITY }
            lv_stk[b1 + xi] = lv_stk[b1k]
            lc_stk[b1 + xi] = lc_stk[b1k]
          } else {
            lc_stk[b1 + xi] = s2
          }
          found = true
          break
        }
      }
      if !found {
        let b1k: usize = b1 + k1n
        if k1n >= MAX_LIN_TERMS || b1k >= lv_stk.len() || b1k >= lc_stk.len() { return ERR_CAPACITY }
        lv_stk[b1k] = tv
        lc_stk[b1k] = tc
        k1n = k1n + 1usize
      }
    }
    if b1 + k1n > lv_stk.len() || b1 + k1n > lc_stk.len() { return ERR_CAPACITY }
    let l_le: i32 = emit_lin_le_zero(diff_c, &lv_stk[b1..(b1 + k1n)], &lc_stk[b1..(b1 + k1n)], k1n,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
    if l_le < 0i32 { return l_le }
    for i in 0usize..k1n { lc_stk[b1 + i] = 0i64 - lc_stk[b1 + i] }
    let l_ge: i32 = emit_lin_le_zero(0i64 - diff_c, &lv_stk[b1..(b1 + k1n)], &lc_stk[b1..(b1 + k1n)], k1n,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
    if l_ge < 0i32 { return l_ge }
    if l_le == 1i32 || l_ge == 1i32 { return 1i32 }
    if l_le == 0i32 { return l_ge }
    if l_ge == 0i32 { return l_le }
    let vid: i32 = alloc_sat_var(VK_BOOL, 0u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
    if vid < 0i32 { return vid }
    let g: u32 = (vid as u32) << 1u32
    let u1: u32 = l_le as u32
    let u2: u32 = l_ge as u32
    let c_r1: i32 = add_cnf_bin(g ^ 1u32, u1, cl_off, cl_len, cl_lits, cnf_cnt)
    if c_r1 != OK { return c_r1 }
    let c_r2: i32 = add_cnf_bin(g ^ 1u32, u2, cl_off, cl_len, cl_lits, cnf_cnt)
    if c_r2 != OK { return c_r2 }
    let c_r3: i32 = add_cnf_tern(g, u1 ^ 1u32, u2 ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if c_r3 != OK { return c_r3 }
    return g as i32
  }

  let e1: i32 = if ast_e_memo[a1u] != NONE_U32 {
    ast_e_memo[a1u] as i32
  } else {
    lower_term_enode(
      a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
  }
  if e1 < 0i32 { return e1 }
  let e2: i32 = if ast_e_memo[a2u] != NONE_U32 {
    ast_e_memo[a2u] as i32
  } else {
    lower_term_enode(
      a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
  }
  if e2 < 0i32 { return e2 }
  return intern_eq_atom(e1 as u32, e2 as u32, e_sort, e_avar, e_is_euf, e_is_arith,
    vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
}

fn lower_pair_cmp(
  cmp_k: u8, a1: u32, a2: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  ast_lit_memo: &mut [u32], ast_e_memo: &mut [u32],
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32], ecnts: &mut [usize],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64], lia_rcnts: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize, lv_stk: &mut [u32], lc_stk: &mut [i64], lmeta: &mut [i64], lsp: usize
) -> i32
  requires ecnts.len() >= 3usize && vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if lsp + MAX_LIN_TERMS * 2usize > lv_stk.len() || lsp + MAX_LIN_TERMS * 2usize > lc_stk.len() || (lsp / MAX_LIN_TERMS) * 2usize + 4usize > lmeta.len() { return ERR_CAPACITY }
  let b1: usize = lsp
  let m1: usize = (lsp / MAX_LIN_TERMS) * 2usize
  let m1p1: usize = m1 + 1usize
  let b2: usize = lsp + MAX_LIN_TERMS
  let m2: usize = m1 + 2usize
  let m2p1: usize = m2 + 1usize
  let nx: usize = lsp + MAX_LIN_TERMS * 2usize
  let a1u: usize = a1 as usize
  let a2u: usize = a2 as usize
  if a1u >= ast_kind.len() || a1u >= ast_ival.len() || a1u >= ast_e_memo.len() || a2u >= ast_kind.len() || a2u >= ast_ival.len() || a2u >= ast_e_memo.len() { return ERR_CAPACITY }
  if m1 >= lmeta.len() || m1p1 >= lmeta.len() || m2 >= lmeta.len() || m2p1 >= lmeta.len() || b1 >= lv_stk.len() || b1 >= lc_stk.len() || b2 >= lv_stk.len() || b2 >= lc_stk.len() { return ERR_CAPACITY }
  if ast_kind[a1u] == AST_INT {
    lmeta[m1] = ast_ival[a1u]
    lmeta[m1p1] = 0i64
  } else if ast_e_memo[a1u] != NONE_U32 {
    let e1: u32 = ast_e_memo[a1u]
    let e1u: usize = e1 as usize
    if e1u >= e_kind.len() || e1u >= e_is_arith.len() || e1u >= e_avar.len() { return ERR_CAPACITY }
    if e_kind[e1u] != 2u8 {
      e_is_arith[e1u] = 1u8
      lmeta[m1] = 0i64
      lmeta[m1p1] = 1i64
      lv_stk[b1] = e_avar[e1u]
      lc_stk[b1] = 1i64
    } else {
      let r1: i32 = lower_int_lin_slot(
        a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b1, m1, nx
      )
      if r1 != OK { return r1 }
    }
  } else {
    let r1: i32 = lower_int_lin_slot(
      a1, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b1, m1, nx
    )
    if r1 != OK { return r1 }
  }
  if ast_kind[a2u] == AST_INT {
    lmeta[m2] = ast_ival[a2u]
    lmeta[m2p1] = 0i64
  } else if ast_e_memo[a2u] != NONE_U32 {
    let e2: u32 = ast_e_memo[a2u]
    let e2u: usize = e2 as usize
    if e2u >= e_kind.len() || e2u >= e_is_arith.len() || e2u >= e_avar.len() { return ERR_CAPACITY }
    if e_kind[e2u] != 2u8 {
      e_is_arith[e2u] = 1u8
      lmeta[m2] = 0i64
      lmeta[m2p1] = 1i64
      lv_stk[b2] = e_avar[e2u]
      lc_stk[b2] = 1i64
    } else {
      let r2: i32 = lower_int_lin_slot(
        a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b2, m2, nx
      )
      if r2 != OK { return r2 }
    }
  } else {
    let r2: i32 = lower_int_lin_slot(
      a2, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, b2, m2, nx
    )
    if r2 != OK { return r2 }
  }

  let mut lhs_b: usize = b2
  let mut rhs_b: usize = b1
  let mut lhs_m: usize = m2
  let mut rhs_m: usize = m1
  if cmp_k == AST_LE || cmp_k == AST_LT {
    lhs_b = b1
    rhs_b = b2
    lhs_m = m1
    rhs_m = m2
  }
  let lhs_m1: usize = lhs_m + 1usize
  let rhs_m1: usize = rhs_m + 1usize
  if lhs_m >= lmeta.len() || rhs_m >= lmeta.len() || lhs_m1 >= lmeta.len() || rhs_m1 >= lmeta.len() { return ERR_CAPACITY }
  let mut dc: i64 = lmeta[lhs_m] - lmeta[rhs_m]
  if cmp_k == AST_LT || cmp_k == AST_GT { dc = dc + 1i64 }
  if abs_i64(dc) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
  let mut ln: usize = lmeta[lhs_m1] as usize
  let rn: usize = lmeta[rhs_m1] as usize
  if rhs_b + rn > lv_stk.len() || rhs_b + rn > lc_stk.len() { return ERR_CAPACITY }
  for i in 0usize..rn {
    let tv: u32 = lv_stk[rhs_b + i]
    let tc: i64 = 0i64 - lc_stk[rhs_b + i]
    let mut found: bool = false
    if lhs_b + ln > lv_stk.len() || lhs_b + ln > lc_stk.len() { return ERR_CAPACITY }
    for xi in 0usize..ln {
      if lv_stk[lhs_b + xi] == tv {
        let s2: i64 = lc_stk[lhs_b + xi] + tc
        if abs_i64(s2) > MAX_SAFE_I64 { return ERR_INT_OVERFLOW }
        if s2 == 0i64 {
          ln = ln - 1usize
          let lbn: usize = lhs_b + ln
          if lbn >= lv_stk.len() || lbn >= lc_stk.len() { return ERR_CAPACITY }
          lv_stk[lhs_b + xi] = lv_stk[lbn]
          lc_stk[lhs_b + xi] = lc_stk[lbn]
        } else {
          lc_stk[lhs_b + xi] = s2
        }
        found = true
        break
      }
    }
    if !found {
      let lbn: usize = lhs_b + ln
      if ln >= MAX_LIN_TERMS || lbn >= lv_stk.len() || lbn >= lc_stk.len() { return ERR_CAPACITY }
      lv_stk[lbn] = tv
      lc_stk[lbn] = tc
      ln = ln + 1usize
    }
  }
  if lhs_b + ln > lv_stk.len() || lhs_b + ln > lc_stk.len() { return ERR_CAPACITY }
  return emit_lin_le_zero(dc, &lv_stk[lhs_b..(lhs_b + ln)], &lc_stk[lhs_b..(lhs_b + ln)], ln,
    vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts)
}

fn tseitin_and_list(
  lits: &[u32], off: usize, n: usize,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if n == 0usize { return 0i32 }
  if n == 1usize { return lits[off] as i32 }
  for i in 0usize..n {
    if lits[off + i] == 1u32 { return 1i32 }
  }
  let vid: i32 = alloc_sat_var(VK_BOOL, 0u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  let g: u32 = (vid as u32) << 1u32
  for i in 0usize..n {
    let rc: i32 = add_cnf_bin(g ^ 1u32, lits[off + i], cl_off, cl_len, cl_lits, cnf_cnt)
    if rc != OK { return rc }
  }
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + n + 1usize > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32
  cl_len[cid] = (n + 1usize) as u32
  cl_lits[lpos] = g
  for i in 0usize..n { cl_lits[lpos + 1usize + i] = lits[off + i] ^ 1u32 }
  cnf_cnt[0usize] = cid + 1usize
  cnf_cnt[1usize] = lpos + n + 1usize
  return g as i32
}

fn tseitin_or_list(
  lits: &[u32], off: usize, n: usize,
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize]
) -> i32
  requires vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if n == 0usize { return 1i32 }
  if n == 1usize { return lits[off] as i32 }
  for i in 0usize..n {
    if lits[off + i] == 0u32 { return 0i32 }
  }
  let vid: i32 = alloc_sat_var(VK_BOOL, 0u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
  if vid < 0i32 { return vid }
  let g: u32 = (vid as u32) << 1u32
  for i in 0usize..n {
    let rc: i32 = add_cnf_bin(g, lits[off + i] ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
    if rc != OK { return rc }
  }
  let cid: usize = cnf_cnt[0usize]
  let lpos: usize = cnf_cnt[1usize]
  if cid >= cl_off.len() || lpos + n + 1usize > cl_lits.len() { return ERR_CAPACITY }
  cl_off[cid] = lpos as u32
  cl_len[cid] = (n + 1usize) as u32
  cl_lits[lpos] = g ^ 1u32
  for i in 0usize..n { cl_lits[lpos + 1usize + i] = lits[off + i] }
  cnf_cnt[0usize] = cid + 1usize
  cnf_cnt[1usize] = lpos + n + 1usize
  return g as i32
}

fn lower_bool_ast(
  aid: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  ast_lit_memo: &mut [u32], ast_e_memo: &mut [u32],
  e_kind: &mut [u8], e_sort: &mut [u32], e_sym: &mut [u32], e_ival: &mut [i64],
  e_aoff: &mut [u32], e_alen: &mut [u32], e_args: &mut [u32],
  e_avar: &mut [u32], e_is_euf: &mut [u8], e_is_arith: &mut [u8],
  avar_to_e: &mut [u32], ecnts: &mut [usize],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &mut [u32], lia_rlen: &mut [u32], lia_rvar: &mut [u32], lia_rcoef: &mut [i64], lia_rcnts: &mut [usize],
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  ustk: &mut [u32], sp: usize, lv_stk: &mut [u32], lc_stk: &mut [i64], lmeta: &mut [i64], lsp: usize
) -> i32
  requires ecnts.len() >= 3usize && vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize
{
  if depth >= 128usize { return ERR_CAPACITY }
  let au: usize = aid as usize
  if au >= ast_lit_memo.len() || au >= ast_kind.len() || au >= ast_e_memo.len() || au >= ast_aoff.len() || au >= ast_alen.len() { return ERR_CAPACITY }
  if ast_lit_memo[au] != NONE_U32 { return ast_lit_memo[au] as i32 }

  let k: u8 = ast_kind[au]
  if k == AST_TRUE { ast_lit_memo[au] = 0u32; return 0i32 }
  if k == AST_FALSE { ast_lit_memo[au] = 1u32; return 1i32 }

  if k == AST_APP {
    let eid: i32 = if ast_e_memo[au] != NONE_U32 {
      ast_e_memo[au] as i32
    } else {
      lower_term_enode(
        aid, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
    }
    if eid < 0i32 { return eid }
    let nv: usize = vcnt[0usize]
    if nv > vk.len() || nv > vd1.len() { return ERR_CAPACITY }
    for vi in 1usize..nv {
      if vk[vi] == VK_BOOL_TERM && vd1[vi] == (eid as u32) {
        let lit: u32 = (vi as u32) << 1u32
        ast_lit_memo[au] = lit
        return lit as i32
      }
    }
    let vid: i32 = alloc_sat_var(VK_BOOL_TERM, eid as u32, 0u32, 0i64, vk, vd1, vd2, vw, vcnt)
    if vid < 0i32 { return vid }
    let lit: u32 = (vid as u32) << 1u32
    ast_lit_memo[au] = lit
    return lit as i32
  }

  let aoff: usize = ast_aoff[au] as usize
  let alen: usize = ast_alen[au] as usize
  if aoff + alen > ast_args.len() { return ERR_CAPACITY }

  if k == AST_NOT {
    if aoff >= ast_args.len() { return ERR_CAPACITY }
    let arg0: u32 = ast_args[aoff]
    let arg0u: usize = arg0 as usize
    if arg0u >= ast_lit_memo.len() { return ERR_CAPACITY }
    let sub: i32 = if ast_lit_memo[arg0u] != NONE_U32 {
      ast_lit_memo[arg0u] as i32
    } else {
      lower_bool_ast(
        arg0, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
    }
    if sub < 0i32 { return sub }
    let res: u32 = (sub as u32) ^ 1u32
    ast_lit_memo[au] = res
    return res as i32
  }

  if k == AST_AND || k == AST_OR {
    if sp + alen > ustk.len() { return ERR_CAPACITY }
    for i in 0usize..alen {
      let arg_i: u32 = ast_args[aoff + i]
      let arg_iu: usize = arg_i as usize
      if arg_iu >= ast_lit_memo.len() { return ERR_CAPACITY }
      let sl: i32 = if ast_lit_memo[arg_iu] != NONE_U32 {
        ast_lit_memo[arg_iu] as i32
      } else {
        lower_bool_ast(
          arg_i, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + alen, lv_stk, lc_stk, lmeta, lsp
        )
      }
      if sl < 0i32 { return sl }
      ustk[sp + i] = sl as u32
    }
    let res: i32 = if k == AST_AND {
      tseitin_and_list(ustk, sp, alen, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    } else {
      tseitin_or_list(ustk, sp, alen, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    }
    if res < 0i32 { return res }
    ast_lit_memo[au] = res as u32
    return res
  }

  if k == AST_IMP {
    if sp + alen > ustk.len() { return ERR_CAPACITY }
    for i in 0usize..alen {
      let sl: i32 = lower_bool_ast(
        ast_args[aoff + i], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + alen, lv_stk, lc_stk, lmeta, lsp
      )
      if sl < 0i32 { return sl }
      ustk[sp + i] = if i + 1usize < alen { (sl as u32) ^ 1u32 } else { sl as u32 }
    }
    let res: i32 = tseitin_or_list(ustk, sp, alen, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if res < 0i32 { return res }
    ast_lit_memo[au] = res as u32
    return res
  }

  if k == AST_XOR {
    if aoff >= ast_args.len() { return ERR_CAPACITY }
    let mut acc: i32 = lower_bool_ast(
      ast_args[aoff], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if acc < 0i32 { return acc }
    for i in 1usize..alen {
      let rhs: i32 = lower_bool_ast(
        ast_args[aoff + i], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
      if rhs < 0i32 { return rhs }
      let g: i32 = emit_mux_cnf(acc as u32, (rhs as u32) ^ 1u32, rhs as u32, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
      if g < 0i32 { return g }
      acc = g
    }
    ast_lit_memo[au] = acc as u32
    return acc
  }

  if k == AST_ITE {
    let aoff1: usize = aoff + 1usize
    let aoff2: usize = aoff + 2usize
    if aoff >= ast_args.len() || aoff1 >= ast_args.len() || aoff2 >= ast_args.len() { return ERR_CAPACITY }
    let lc: i32 = lower_bool_ast(
      ast_args[aoff], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if lc < 0i32 { return lc }
    let lt: i32 = lower_bool_ast(
      ast_args[aoff1], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if lt < 0i32 { return lt }
    let le: i32 = lower_bool_ast(
      ast_args[aoff2], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
      e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
      vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
      cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
    )
    if le < 0i32 { return le }
    let g: i32 = emit_mux_cnf(lc as u32, lt as u32, le as u32, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if g < 0i32 { return g }
    ast_lit_memo[au] = g as u32
    return g
  }

  if k == AST_EQ {
    if alen == 2usize {
      let aoff1: usize = aoff + 1usize
      if aoff >= ast_args.len() || aoff1 >= ast_args.len() { return ERR_CAPACITY }
      let eq_a1: u32 = ast_args[aoff]
      let eq_a2: u32 = ast_args[aoff1]
      let eq_a1u: usize = eq_a1 as usize
      let eq_a2u: usize = eq_a2 as usize
      if eq_a1u >= ast_sort.len() || eq_a1u >= ast_e_memo.len() || eq_a2u >= ast_e_memo.len() { return ERR_CAPACITY }
      let eq_s: u32 = ast_sort[eq_a1u]
      if eq_s != SORT_BOOL {
        let m1: u32 = ast_e_memo[eq_a1u]
        let m2: u32 = ast_e_memo[eq_a2u]
        if m1 != NONE_U32 && m2 != NONE_U32 {
          let res: i32 = intern_eq_atom(m1, m2, e_sort, e_avar, e_is_euf, e_is_arith,
            vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
          if res < 0i32 { return res }
          ast_lit_memo[au] = res as u32
          return res
        }
      }
      let res: i32 = lower_pair_eq(
        eq_a1, eq_a2, depth + 1usize,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
      if res < 0i32 { return res }
      ast_lit_memo[au] = res as u32
      return res
    }
    let np: usize = alen - 1usize
    if sp + np > ustk.len() { return ERR_CAPACITY }
    for i in 0usize..np {
      let pe: i32 = lower_pair_eq(
        ast_args[aoff + i], ast_args[aoff + i + 1usize], depth + 1usize,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + np, lv_stk, lc_stk, lmeta, lsp
      )
      if pe < 0i32 { return pe }
      ustk[sp + i] = pe as u32
    }
    let res: i32 = tseitin_and_list(ustk, sp, np, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if res < 0i32 { return res }
    ast_lit_memo[au] = res as u32
    return res
  }

  if k == AST_DISTINCT {
    let np: usize = (alen * (alen - 1usize)) / 2usize
    if np > 2048usize || sp + np > ustk.len() { return ERR_CAPACITY }
    let mut pi: usize = 0usize
    for i in 0usize..alen {
      for j in (i + 1usize)..alen {
        let pe: i32 = lower_pair_eq(
          ast_args[aoff + i], ast_args[aoff + j], depth + 1usize,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
          e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
          vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
          cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + np, lv_stk, lc_stk, lmeta, lsp
        )
        if pe < 0i32 { return pe }
        let sppi: usize = sp + pi
        if sppi >= ustk.len() { return ERR_CAPACITY }
        ustk[sppi] = (pe as u32) ^ 1u32
        pi = pi + 1usize
      }
    }
    let res: i32 = tseitin_and_list(ustk, sp, np, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if res < 0i32 { return res }
    ast_lit_memo[au] = res as u32
    return res
  }

  if k == AST_LE || k == AST_LT || k == AST_GE || k == AST_GT {
    if alen == 2usize {
      let aoff1: usize = aoff + 1usize
      if aoff >= ast_args.len() || aoff1 >= ast_args.len() { return ERR_CAPACITY }
      let res: i32 = lower_pair_cmp(
        k, ast_args[aoff], ast_args[aoff1], depth + 1usize,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp, lv_stk, lc_stk, lmeta, lsp
      )
      if res < 0i32 { return res }
      ast_lit_memo[au] = res as u32
      return res
    }
    let np: usize = alen - 1usize
    if sp + np > ustk.len() { return ERR_CAPACITY }
    for i in 0usize..np {
      let pe: i32 = lower_pair_cmp(
        k, ast_args[aoff + i], ast_args[aoff + i + 1usize], depth + 1usize,
        ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
        e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
        vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
        cl_off, cl_len, cl_lits, cnf_cnt, ustk, sp + np, lv_stk, lc_stk, lmeta, lsp
      )
      if pe < 0i32 { return pe }
      ustk[sp + i] = pe as u32
    }
    let res: i32 = tseitin_and_list(ustk, sp, np, vk, vd1, vd2, vw, vcnt, cl_off, cl_len, cl_lits, cnf_cnt)
    if res < 0i32 { return res }
    ast_lit_memo[au] = res as u32
    return res
  }

  return ERR_TYPE_MISMATCH
}

// ============================================================================
// 8. CDCL + DPLL(T) Core + Model-Based Theory Combination (MBTC)
// ============================================================================

fn watch_push(
  lit: u32, cid: u32, blk: u32,
  w_head: &mut [u32], w_tail: &mut [u32],
  ch_next: &mut [u32], ch_len: &mut [u8],
  ch_cid: &mut [u32], ch_blk: &mut [u32],
  ch_cnt: &mut [usize]
) -> i32
  requires ch_cnt.len() >= 1usize
{
  let li: usize = lit as usize
  let t: u32 = w_tail[li]
  if t != NONE_U32 {
    let tu: usize = t as usize
    let cur_l: usize = ch_len[tu] as usize
    if cur_l < 8usize {
      let base: usize = (tu << 3usize) + cur_l
      ch_cid[base] = cid
      ch_blk[base] = blk
      ch_len[tu] = (cur_l + 1usize) as u8
      return OK
    }
  }
  let nc: usize = ch_cnt[0usize]
  if nc >= ch_next.len() { return ERR_CAPACITY }
  ch_cnt[0usize] = nc + 1usize
  ch_next[nc] = NONE_U32
  ch_len[nc] = 1u8
  let base: usize = nc << 3usize
  ch_cid[base] = cid
  ch_blk[base] = blk
  if t == NONE_U32 {
    w_head[li] = nc as u32
    w_tail[li] = nc as u32
  } else {
    ch_next[t as usize] = nc as u32
    w_tail[li] = nc as u32
  }
  return OK
}

fn heap_sift_up(
  pos_in: usize, heap: &mut [u32], hpos: &mut [u32], act: &[f64]
) -> () {
  let mut pos: usize = pos_in
  let v: u32 = heap[pos]
  let av: f64 = act[v as usize]
  while pos > 0usize {
    let p: usize = (pos - 1usize) >> 1usize
    let pv: u32 = heap[p]
    if act[pv as usize] >= av { break }
    heap[pos] = pv
    hpos[pv as usize] = pos as u32
    pos = p
  }
  heap[pos] = v
  hpos[v as usize] = pos as u32
}

fn heap_sift_down(
  pos_in: usize, hlen: usize, heap: &mut [u32], hpos: &mut [u32], act: &[f64]
) -> () {
  let mut pos: usize = pos_in
  let v: u32 = heap[pos]
  let av: f64 = act[v as usize]
  while true {
    let l: usize = (pos << 1usize) + 1usize
    if l >= hlen { break }
    let mut best: usize = l
    let mut bv: u32 = heap[l]
    let mut abv: f64 = act[bv as usize]
    let r: usize = l + 1usize
    if r < hlen {
      let rv: u32 = heap[r]
      let ar: f64 = act[rv as usize]
      if ar > abv {
        best = r
        bv = rv
        abv = ar
      }
    }
    if av >= abv { break }
    heap[pos] = bv
    hpos[bv as usize] = pos as u32
    pos = best
  }
  heap[pos] = v
  hpos[v as usize] = pos as u32
}

fn heap_insert(v: u32, heap: &mut [u32], hpos: &mut [u32], hlen: &mut [usize], act: &[f64]) -> ()
  requires hlen.len() >= 1usize
{
  if hpos[v as usize] != NONE_U32 { return }
  let p: usize = hlen[0usize]
  heap[p] = v
  hpos[v as usize] = p as u32
  hlen[0usize] = p + 1usize
  if p > 0usize && act[v as usize] > 0.0f64 {
    heap_sift_up(p, heap, hpos, act)
  }
}

fn heap_pop(heap: &mut [u32], hpos: &mut [u32], hlen: &mut [usize], act: &[f64]) -> u32
  requires hlen.len() >= 1usize
{
  let n: usize = hlen[0usize]
  if n == 0usize { return NONE_U32 }
  let top: u32 = heap[0usize]
  hpos[top as usize] = NONE_U32
  let n1: usize = n - 1usize
  hlen[0usize] = n1
  if n1 > 0usize {
    let last: u32 = heap[n1]
    heap[0usize] = last
    hpos[last as usize] = 0u32
    heap_sift_down(0usize, n1, heap, hpos, act)
  }
  return top
}

fn luby_val(i_in: u64) -> u64 {
  let mut i: u64 = i_in
  let mut size: u64 = 1u64
  let mut seq: u64 = 0u64
  while size < i + 1u64 {
    seq = seq + 1u64
    size = 2u64 * size + 1u64
  }
  while size - 1u64 != i {
    size = (size - 1u64) >> 1u64
    seq = seq - 1u64
    if i >= size { i = i - size }
  }
  return 1u64 << seq
}

fn bump_var_act(
  v: usize, n_vars: usize,
  act: &mut [f64], var_inc: &mut [f64],
  heap: &mut [u32], hpos: &mut [u32]
) -> ()
  requires var_inc.len() >= 1usize
{
  let nv: f64 = act[v] + var_inc[0usize]
  act[v] = nv
  if nv > VAR_RESCALE_LIM {
    for i in 0usize..n_vars { act[i] = act[i] * VAR_RESCALE_FAC }
    var_inc[0usize] = var_inc[0usize] * VAR_RESCALE_FAC
  }
  let hp: u32 = hpos[v]
  if hp != NONE_U32 {
    heap_sift_up(hp as usize, heap, hpos, act)
  }
}

fn enqueue_lit(
  lit: u32, lvl: u32, rsn: u32,
  val: &mut [u8], level: &mut [u32], reason: &mut [u32],
  trail: &mut [u32], trail_len: &mut [usize]
) -> bool
  requires trail_len.len() >= 1usize
{
  let v: usize = (lit >> 1u32) as usize
  let want: u8 = 1u8 + ((lit & 1u32) as u8)
  if val[v] != VAL_UNDEF {
    return val[v] == want
  }
  val[v] = want
  level[v] = lvl
  reason[v] = rsn
  let tl: usize = trail_len[0usize]
  trail[tl] = lit
  trail_len[0usize] = tl + 1usize
  return true
}

// Main DPLL(T) solver: runs CDCL + EUF + QF_IDL / QF_LIA + MBTC using caller's reusable workspace.
// Zero inner region allocations!
fn dpll_init_sat_var(
  v: usize,
  val: &mut [u8], phase: &mut [u8], level: &mut [u32], reason: &mut [u32],
  act: &mut [f64], seen: &mut [u8], hpos: &mut [u32],
  w_head: &mut [u32], w_tail: &mut [u32], set_act: bool
) -> () {
  val[v] = VAL_UNDEF
  phase[v] = VAL_FALSE
  level[v] = 0u32
  reason[v] = NONE_U32
  if set_act { act[v] = 0.0f64 }
  seen[v] = 0u8
  hpos[v] = NONE_U32
  w_head[v * 2usize] = NONE_U32
  w_tail[v * 2usize] = NONE_U32
  w_head[v * 2usize + 1usize] = NONE_U32
  w_tail[v * 2usize + 1usize] = NONE_U32
}

fn dpll_bt_level(
  bt_lvl: usize, has_lia: bool,
  val: &mut [u8], phase: &mut [u8], reason: &mut [u32], act: &[f64],
  heap: &mut [u32], hpos: &mut [u32], hlen: &mut [usize],
  trail: &[u32], trail_len: &mut [usize], trail_lim: &[usize],
  mk_mu: &[usize], mk_eu: &[usize], mk_sig: &[usize], mk_diseq: &[usize],
  mk_idl: &[usize], mk_lia: &[usize],
  rep: &mut [u32], cls_head: &mut [u32], cls_tail: &mut [u32], cls_next: &mut [u32], cls_size: &mut [u32],
  use_head: &mut [u32], use_tail: &mut [u32], use_next: &mut [u32],
  sig_head: &mut [u32], sig_bkt: &[u32], sig_next: &[u32], sig_cnt: &mut [usize],
  exp_par: &mut [u32], exp_kind: &mut [u8], exp_d1: &mut [u32], exp_d2: &mut [u32],
  mu_big: &[u32], mu_small: &[u32], mu_ctail: &[u32], mu_csize: &[u32],
  mu_uhead: &[u32], mu_utail: &[u32],
  eu_node: &[u32], eu_par: &[u32], eu_kind: &[u8], eu_d1: &[u32], eu_d2: &[u32], euf_counts: &mut [usize],
  idl_head: &mut [u32], idl_esrc: &[u32], idl_enext: &[u32], idl_ecnt: &mut [usize],
  lia_has_lo: &mut [u8], lia_lo_v: &mut [i64], lia_lo_l: &mut [u32],
  lia_has_hi: &mut [u8], lia_hi_v: &mut [i64], lia_hi_l: &mut [u32],
  lia_bt_var: &[u32], lia_bt_up: &[u8], lia_bt_ohas: &[u8],
  lia_bt_oval: &[i64], lia_bt_olit: &[u32], lia_bt_cnt: &mut [usize]
) -> usize
  requires hlen.len() >= 1usize && trail_len.len() >= 1usize && sig_cnt.len() >= 1usize && euf_counts.len() >= 3usize && idl_ecnt.len() >= 1usize && lia_bt_cnt.len() >= 1usize
{
  let t_lim: usize = trail_lim[bt_lvl]
  let mut k: usize = trail_len[0usize]
  while k > t_lim {
    k = k - 1usize
    let v: usize = (trail[k] >> 1u32) as usize
    phase[v] = val[v]
    val[v] = VAL_UNDEF
    reason[v] = NONE_U32
    heap_insert(v as u32, heap, hpos, hlen, act)
  }
  trail_len[0usize] = t_lim
  euf_backtrack(mk_mu[bt_lvl], mk_eu[bt_lvl], mk_sig[bt_lvl], mk_diseq[bt_lvl],
    rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
    sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
    mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
    eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts)
  if !has_lia {
    idl_backtrack(mk_idl[bt_lvl], idl_head, idl_esrc, idl_enext, idl_ecnt)
  } else {
    lia_backtrack(mk_lia[bt_lvl], lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
      lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt)
  }
  return t_lim
}

fn dpll_add_t_clause(
  lits: &[u32], n: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  val: &mut [u8], level: &mut [u32], reason: &mut [u32],
  trail: &mut [u32], trail_len: &mut [usize],
  w_head: &mut [u32], w_tail: &mut [u32], ch_next: &mut [u32], ch_len: &mut [u8],
  ch_cid: &mut [u32], ch_blk: &mut [u32], ch_cnt: &mut [usize]
) -> i32
  requires cnf_cnt.len() >= 2usize && trail_len.len() >= 1usize && ch_cnt.len() >= 1usize
{
  if n == 0usize { return STATUS_UNSAT }
  if n == 1usize {
    if !enqueue_lit(lits[0usize], 0u32, NONE_U32, val, level, reason, trail, trail_len) { return STATUS_UNSAT }
    return OK
  }
  let ncid: i32 = cnf_add_clause(lits, n, cl_off, cl_len, cl_lits, cnf_cnt)
  if ncid < 0i32 { return ncid }
  let w1: i32 = watch_push(lits[0usize] ^ 1u32, ncid as u32, lits[1usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
  if w1 != OK { return w1 }
  let w2: i32 = watch_push(lits[1usize] ^ 1u32, ncid as u32, lits[0usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
  if w2 != OK { return w2 }
  return OK
}

fn dpll_t_solve(
  n_enodes: usize, n_avars: usize, has_lia: bool, n_sorts: usize,
  e_sort: &[u32], e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32],
  e_avar: &[u32], e_is_euf: &[u8], e_is_arith: &[u8], avar_to_e: &[u32],
  vk: &mut [u8], vd1: &mut [u32], vd2: &mut [u32], vw: &mut [i64], vcnt: &mut [usize],
  lia_roff: &[u32], lia_rlen: &[u32], lia_rvar: &[u32], lia_rcoef: &[i64], n_lia_orig_rows: usize,
  cl_off: &mut [u32], cl_len: &mut [u32], cl_lits: &mut [u32], cnf_cnt: &mut [usize],
  val: &mut [u8], phase: &mut [u8], level: &mut [u32], reason: &mut [u32], act: &mut [f64],
  heap: &mut [u32], hpos: &mut [u32], hlen: &mut [usize], var_inc: &mut [f64],
  trail: &mut [u32], trail_len: &mut [usize], trail_lim: &mut [usize],
  w_head: &mut [u32], w_tail: &mut [u32], ch_next: &mut [u32], ch_len: &mut [u8],
  ch_cid: &mut [u32], ch_blk: &mut [u32], ch_cnt: &mut [usize],
  seen: &mut [u8], learnt: &mut [u32], t_confl: &mut [u32], t_clen: &mut [usize],
  rep: &mut [u32], cls_head: &mut [u32], cls_tail: &mut [u32], cls_next: &mut [u32], cls_size: &mut [u32],
  use_head: &mut [u32], use_tail: &mut [u32], use_next: &mut [u32], use_app: &mut [u32],
  sig_head: &mut [u32], sig_node: &mut [u32], sig_bkt: &mut [u32], sig_next: &mut [u32], sig_cnt: &mut [usize],
  exp_par: &mut [u32], exp_kind: &mut [u8], exp_d1: &mut [u32], exp_d2: &mut [u32],
  mu_big: &mut [u32], mu_small: &mut [u32], mu_ctail: &mut [u32], mu_csize: &mut [u32],
  mu_uhead: &mut [u32], mu_utail: &mut [u32],
  eu_node: &mut [u32], eu_par: &mut [u32], eu_kind: &mut [u8], eu_d1: &mut [u32], eu_d2: &mut [u32],
  diseq_a: &mut [u32], diseq_b: &mut [u32], diseq_lit: &mut [u32], euf_counts: &mut [usize],
  euf_qa: &mut [u32], euf_qb: &mut [u32], euf_qk: &mut [u8], euf_qd1: &mut [u32], euf_qd2: &mut [u32],
  euf_path: &mut [u32], euf_lseen: &mut [u8],
  mk_mu: &mut [usize], mk_eu: &mut [usize], mk_sig: &mut [usize], mk_diseq: &mut [usize],
  mk_idl: &mut [usize], mk_lia: &mut [usize],
  idl_pi: &mut [i64], idl_head: &mut [u32], idl_esrc: &mut [u32], idl_edst: &mut [u32],
  idl_ew: &mut [i64], idl_elit: &mut [u32], idl_enext: &mut [u32], idl_ecnt: &mut [usize],
  idl_saved_n: &mut [u32], idl_saved_pi: &mut [i64], idl_touched: &mut [u8], idl_in_q: &mut [u8],
  idl_par_e: &mut [u32], idl_ring: &mut [u32],
  lia_basic: &mut [u32], lia_nonbasic: &mut [u32], lia_is_basic: &mut [u8], lia_var_pos: &mut [u32],
  lia_tab_n: &mut [i64], lia_tab_d: &mut [i64], lia_val_n: &mut [i64], lia_val_d: &mut [i64],
  lia_has_lo: &mut [u8], lia_lo_v: &mut [i64], lia_lo_l: &mut [u32],
  lia_has_hi: &mut [u8], lia_hi_v: &mut [i64], lia_hi_l: &mut [u32],
  lia_bt_var: &mut [u32], lia_bt_up: &mut [u8], lia_bt_ohas: &mut [u8],
  lia_bt_oval: &mut [i64], lia_bt_olit: &mut [u32], lia_bt_cnt: &mut [usize],
  sat_lia_var: &mut [u32],
  shared_e: &mut [u32], rep_assigned: &mut [u8], rep_val: &mut [i64], next_u_id: &mut [i64],
  out_e_val: &mut [i64], out_sat_val: &mut [u8], out_stats: &mut [u64]
) -> i32
  requires vcnt.len() >= 1usize && cnf_cnt.len() >= 2usize && hlen.len() >= 1usize && var_inc.len() >= 1usize && trail_len.len() >= 1usize && ch_cnt.len() >= 1usize && t_confl.len() >= 2usize && t_clen.len() >= 1usize && sig_cnt.len() >= 1usize && euf_counts.len() >= 3usize && idl_ecnt.len() >= 1usize && lia_bt_cnt.len() >= 1usize && rep.len() >= 2usize && idl_pi.len() >= 1usize && out_e_val.len() >= 2usize && out_stats.len() >= 6usize && learnt.len() >= 2usize
{
  for i in 0usize..6usize { out_stats[i] = 0u64 }
  let max_clauses: usize = cl_off.len()
  let max_lits: usize = cl_lits.len()
  let cap_sv: usize = val.len()
  let nv_init: usize = vcnt[0usize]
  if nv_init > cap_sv { return ERR_CAPACITY }

  hlen[0usize] = 0usize
  var_inc[0usize] = 1.0f64
  trail_len[0usize] = 0usize
  ch_cnt[0usize] = 0usize
  t_clen[0usize] = 0usize
  let mut cur_lvl: usize = 0usize
  let mut qhead_sat: usize = 0usize
  let mut qhead_t: usize = 0usize

  // Initialize only active initial SAT variables 0..nv_init (inlined for zero call overhead)
  if nv_init > phase.len() || nv_init > level.len() || nv_init > reason.len() || nv_init > act.len() || nv_init > seen.len() || nv_init > hpos.len() { return ERR_CAPACITY }
  for i in 0usize..nv_init {
    val[i] = VAL_UNDEF
    phase[i] = VAL_FALSE
    level[i] = 0u32
    reason[i] = NONE_U32
    act[i] = 0.0f64
    seen[i] = 0u8
    hpos[i] = NONE_U32
    let i2: usize = i << 1usize
    let i2p1: usize = i2 + 1usize
    if i2 >= w_head.len() || i2p1 >= w_head.len() || i2 >= w_tail.len() || i2p1 >= w_tail.len() { return ERR_CAPACITY }
    w_head[i2] = NONE_U32
    w_tail[i2] = NONE_U32
    w_head[i2p1] = NONE_U32
    w_tail[i2p1] = NONE_U32
  }

  let ne_alloc: usize = if n_enodes > 2usize { n_enodes } else { 2usize }
  let sig_cap: usize = sig_head.len()
  let mut sig_buckets: usize = if ne_alloc <= 16usize { 32usize } else if ne_alloc <= 64usize { 64usize } else if ne_alloc <= 256usize { 256usize } else { SIG_BUCKETS }
  if sig_buckets > sig_cap { sig_buckets = sig_cap }
  let sig_mask: usize = sig_buckets - 1usize

  let eirc: i32 = euf_init(
    ne_alloc, sig_buckets, e_sym, e_aoff, e_alen, e_args,
    rep, cls_head, cls_tail, cls_next, cls_size,
    use_head, use_tail, use_next, use_app,
    sig_head, sig_node, sig_bkt, sig_next, sig_cnt,
    exp_par, exp_kind, exp_d1, exp_d2, euf_counts
  )
  if eirc != OK { return eirc }

  let nv_idl: usize = if n_avars > 1usize { n_avars } else { 1usize }
  idl_init(nv_idl, idl_pi, idl_head, idl_ecnt)

  let lia_ncols: usize = if has_lia && n_avars > 1usize { n_avars - 1usize } else { 1usize }
  let lia_cap_rows: usize = lia_basic.len()
  let lia_cap_tot: usize = lia_ncols + lia_cap_rows
  let lia_tab_sz: usize = if has_lia { lia_cap_rows * lia_ncols } else { 1usize }
  lia_bt_cnt[0usize] = 0usize

  let mut n_lia_rows: usize = 0usize
  if has_lia {
    if lia_ncols > lia_nonbasic.len() || lia_cap_tot > lia_val_n.len() || lia_tab_sz > lia_tab_n.len() { return ERR_CAPACITY }
    let orig_tab_sz: usize = n_lia_orig_rows * lia_ncols
    if orig_tab_sz > lia_tab_n.len() || orig_tab_sz > lia_tab_d.len() { return ERR_CAPACITY }
    for i in 0usize..orig_tab_sz { lia_tab_n[i] = 0i64; lia_tab_d[i] = 1i64 }
    let orig_tot: usize = lia_ncols + n_lia_orig_rows
    if orig_tot > lia_val_n.len() || orig_tot > lia_val_d.len() || orig_tot > lia_has_lo.len() || orig_tot > lia_has_hi.len() || orig_tot > lia_lo_l.len() || orig_tot > lia_hi_l.len() { return ERR_CAPACITY }
    for v in 0usize..orig_tot {
      lia_val_n[v] = 0i64; lia_val_d[v] = 1i64
      lia_has_lo[v] = 0u8; lia_has_hi[v] = 0u8
      lia_lo_l[v] = NONE_U32; lia_hi_l[v] = NONE_U32
    }
    if lia_ncols > lia_is_basic.len() || lia_ncols > lia_var_pos.len() { return ERR_CAPACITY }
    for c in 0usize..lia_ncols {
      lia_nonbasic[c] = c as u32
      lia_is_basic[c] = 0u8
      lia_var_pos[c] = c as u32
    }
    if n_lia_orig_rows > lia_cap_rows || n_lia_orig_rows > lia_roff.len() || n_lia_orig_rows > lia_rlen.len() { return ERR_CAPACITY }
    for r in 0usize..n_lia_orig_rows {
      let sv: usize = lia_ncols + r
      if sv >= lia_is_basic.len() || sv >= lia_var_pos.len() { return ERR_CAPACITY }
      lia_basic[r] = sv as u32
      lia_is_basic[sv] = 1u8
      lia_var_pos[sv] = r as u32
      let roff: usize = lia_roff[r] as usize
      let rlen: usize = lia_rlen[r] as usize
      if roff + rlen > lia_rvar.len() || roff + rlen > lia_rcoef.len() { return ERR_CAPACITY }
      let rbase0: usize = r * lia_ncols
      for j in 0usize..rlen {
        let av: usize = (lia_rvar[roff + j] as usize) - 1usize
        let cell0: usize = rbase0 + av
        if cell0 >= lia_tab_n.len() || cell0 >= lia_tab_d.len() { return ERR_CAPACITY }
        lia_tab_n[cell0] = lia_rcoef[roff + j]
        lia_tab_d[cell0] = 1i64
      }
    }
    n_lia_rows = n_lia_orig_rows
    if nv_init > sat_lia_var.len() || nv_init > vk.len() || nv_init > vd1.len() || nv_init > vd2.len() { return ERR_CAPACITY }
    for v in 1usize..nv_init {
      sat_lia_var[v] = NONE_U32
      if vk[v] == VK_LIA {
        sat_lia_var[v] = (lia_ncols + (vd1[v] as usize)) as u32
      } else if vk[v] == VK_IDL {
        let u: u32 = vd1[v]
        let wv: u32 = vd2[v]
        if u != 0u32 && wv == 0u32 {
          sat_lia_var[v] = u - 1u32
        } else if u == 0u32 && wv != 0u32 {
          sat_lia_var[v] = wv - 1u32
        } else if u != 0u32 && wv != 0u32 && u != wv {
          if n_lia_rows >= lia_cap_rows { return ERR_CAPACITY }
          let r: usize = n_lia_rows
          n_lia_rows = n_lia_rows + 1usize
          let sv: usize = lia_ncols + r
          if sv >= lia_is_basic.len() || sv >= lia_var_pos.len() || sv >= lia_val_n.len() || sv >= lia_val_d.len() || sv >= lia_has_lo.len() || sv >= lia_has_hi.len() || sv >= lia_lo_l.len() || sv >= lia_hi_l.len() { return ERR_CAPACITY }
          lia_basic[r] = sv as u32
          lia_is_basic[sv] = 1u8
          lia_var_pos[sv] = r as u32
          lia_val_n[sv] = 0i64; lia_val_d[sv] = 1i64
          lia_has_lo[sv] = 0u8; lia_has_hi[sv] = 0u8
          lia_lo_l[sv] = NONE_U32; lia_hi_l[sv] = NONE_U32
          let rbase: usize = r * lia_ncols
          if rbase + lia_ncols > lia_tab_n.len() || rbase + lia_ncols > lia_tab_d.len() { return ERR_CAPACITY }
          for c in 0usize..lia_ncols {
            lia_tab_n[rbase + c] = 0i64
            lia_tab_d[rbase + c] = 1i64
          }
          let cu1: usize = rbase + ((u as usize) - 1usize)
          let cw1: usize = rbase + ((wv as usize) - 1usize)
          if cu1 >= lia_tab_n.len() || cw1 >= lia_tab_n.len() { return ERR_CAPACITY }
          lia_tab_n[cu1] = 1i64
          lia_tab_n[cw1] = -1i64
          sat_lia_var[v] = sv as u32
        }
      }
    }
  }

  let mut n_shared: usize = 0usize
  if n_enodes > e_sort.len() || n_enodes > e_is_euf.len() { return ERR_CAPACITY }
  for i in 2usize..n_enodes {
    if e_sort[i] == SORT_INT && e_is_euf[i] != 0u8 {
      if n_shared >= shared_e.len() { return ERR_CAPACITY }
      shared_e[n_shared] = i as u32
      n_shared = n_shared + 1usize
    }
  }

  let _e0: bool = enqueue_lit(0u32, 0u32, NONE_U32, val, level, reason, trail, trail_len)
  // All initial activities are 0.0: populate max-heap directly without redundant sift-ups!
  if nv_init > 1usize {
    if nv_init > heap.len() || nv_init > hpos.len() { return ERR_CAPACITY }
    for v in 1usize..nv_init {
      let p: usize = v - 1usize
      heap[p] = v as u32
      hpos[v] = p as u32
    }
    hlen[0usize] = nv_init - 1usize
  }

    let n_orig_cl: usize = cnf_cnt[0usize]
    if n_orig_cl > cl_len.len() || n_orig_cl > cl_off.len() { return ERR_CAPACITY }
    for cid in 0usize..n_orig_cl {
      let cl: usize = cl_len[cid] as usize
      let co: usize = cl_off[cid] as usize
      if cl == 0usize { return STATUS_UNSAT }
      if cl == 1usize {
        if co >= cl_lits.len() { return ERR_CAPACITY }
        if !enqueue_lit(cl_lits[co], 0u32, NONE_U32, val, level, reason, trail, trail_len) {
          return STATUS_UNSAT
        }
      } else {
        let co1: usize = co + 1usize
        if co >= cl_lits.len() || co1 >= cl_lits.len() { return ERR_CAPACITY }
        let l0: u32 = cl_lits[co]
        let l1: u32 = cl_lits[co1]
        let rc1: i32 = watch_push(l0 ^ 1u32, cid as u32, l1, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
        if rc1 != OK { return rc1 }
        let rc2: i32 = watch_push(l1 ^ 1u32, cid as u32, l0, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
        if rc2 != OK { return rc2 }
      }
    }

    // DPLL(T) main search loop
    let mut restarts: u64 = 0u64
    let mut confl_since_rst: u64 = 0u64
    let mut rst_lim: u64 = 64u64
    let mut lia_splits: usize = 0usize
    let max_conflicts: u64 = 200000u64
    while true {
      // ------------------------------------------------------------------
      // Phase A: Boolean Constraint Propagation (2WL with Blocker Literals)
      // ------------------------------------------------------------------
      let mut confl_cid: u32 = NONE_U32
      let mut has_t_confl: bool = false

      let mut tl_cur: usize = trail_len[0usize]
      let mut st_props: u64 = out_stats[2usize]
      while qhead_sat < tl_cur && confl_cid == NONE_U32 {
        if qhead_sat >= trail.len() { return ERR_CAPACITY }
        let p: u32 = trail[qhead_sat]
        qhead_sat = qhead_sat + 1usize
        st_props = st_props + 1u64

        let fp: u32 = p ^ 1u32
        let pi: usize = p as usize
        if pi >= w_head.len() || pi >= w_tail.len() { return ERR_CAPACITY }
        let mut cur: u32 = w_head[pi]
        let mut prev: u32 = NONE_U32
        while cur != NONE_U32 {
          let cu: usize = cur as usize
          if cu >= ch_len.len() || cu >= ch_next.len() { return ERR_CAPACITY }
          let olen: usize = ch_len[cu] as usize
          let mut nlen: usize = 0usize
          let base: usize = cu << 3usize
          let mut i: usize = 0usize
          while i < olen {
            let bi: usize = base + i
            let bn: usize = base + nlen
            if bi >= ch_cid.len() || bi >= ch_blk.len() || bn >= ch_cid.len() || bn >= ch_blk.len() { return ERR_CAPACITY }
            let cid: u32 = ch_cid[bi]
            let blk: u32 = ch_blk[bi]
            let blkv: usize = (blk >> 1u32) as usize
            if blkv >= val.len() { return ERR_CAPACITY }
            if val[blkv] == (1u8 + ((blk & 1u32) as u8)) {
              if nlen != i {
                ch_cid[bn] = cid
                ch_blk[bn] = blk
              }
              nlen = nlen + 1usize
              i = i + 1usize
              continue
            }
            let cidu: usize = cid as usize
            if cidu >= cl_off.len() || cidu >= cl_len.len() { return ERR_CAPACITY }
            let co: usize = cl_off[cidu] as usize
            let co1: usize = co + 1usize
            let cl: usize = cl_len[cidu] as usize
            if co >= cl_lits.len() || co1 >= cl_lits.len() { return ERR_CAPACITY }
            if cl_lits[co] == fp {
              cl_lits[co] = cl_lits[co1]
              cl_lits[co1] = fp
            }
            let first: u32 = cl_lits[co]
            let fvar: usize = (first >> 1u32) as usize
            if fvar >= val.len() || fvar >= level.len() || fvar >= reason.len() { return ERR_CAPACITY }
            let fw: u8 = 1u8 + ((first & 1u32) as u8)
            let fv: u8 = val[fvar]
            if fv == fw {
              if nlen != i {
                ch_cid[bn] = cid
              }
              if nlen != i || blk != first {
                ch_blk[bn] = first
              }
              nlen = nlen + 1usize
              i = i + 1usize
              continue
            }
            let mut found: bool = false
            if cl > 2usize {
              let mut k: usize = 2usize
              while k < cl {
                let cok: usize = co + k
                if cok >= cl_lits.len() { return ERR_CAPACITY }
                let lk: u32 = cl_lits[cok]
                let lkv: usize = (lk >> 1u32) as usize
                if lkv >= val.len() { return ERR_CAPACITY }
                if val[lkv] != (2u8 - ((lk & 1u32) as u8)) {
                  cl_lits[co1] = lk
                  cl_lits[cok] = fp
                  let wrc: i32 = watch_push(lk ^ 1u32, cid, first, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
                  if wrc != OK { return wrc }
                  found = true
                  break
                }
                k = k + 1usize
              }
            }
            if found {
              i = i + 1usize
              continue
            }
            // Keep watch on p
            if nlen != i {
              ch_cid[bn] = cid
            }
            if nlen != i || blk != first {
              ch_blk[bn] = first
            }
            nlen = nlen + 1usize
            i = i + 1usize
            if fv != VAL_UNDEF {
              confl_cid = cid
              while i < olen {
                if nlen != i {
                  let bi2: usize = base + i
                  let bn2: usize = base + nlen
                  if bi2 >= ch_cid.len() || bi2 >= ch_blk.len() || bn2 >= ch_cid.len() || bn2 >= ch_blk.len() { return ERR_CAPACITY }
                  ch_cid[bn2] = ch_cid[bi2]
                  ch_blk[bn2] = ch_blk[bi2]
                }
                nlen = nlen + 1usize
                i = i + 1usize
              }
              break
            } else {
              if tl_cur >= trail.len() { return ERR_CAPACITY }
              val[fvar] = fw
              level[fvar] = cur_lvl as u32
              reason[fvar] = cid
              trail[tl_cur] = first
              tl_cur = tl_cur + 1usize
            }
          }
          ch_len[cu] = nlen as u8
          let nxt: u32 = ch_next[cu]
          if nlen == 0usize {
            if prev == NONE_U32 { w_head[pi] = nxt } else {
              let prevu: usize = prev as usize
              if prevu >= ch_next.len() { return ERR_CAPACITY }
              ch_next[prevu] = nxt
            }
            if nxt == NONE_U32 { w_tail[pi] = prev }
          } else {
            prev = cur
          }
          if confl_cid != NONE_U32 { break }
          cur = nxt
        }
      }
      out_stats[2usize] = st_props
      trail_len[0usize] = tl_cur

      // ------------------------------------------------------------------
      // Phase B: Incremental Theory Propagation & Consistency Check (EUF + Arith)
      // ------------------------------------------------------------------
      if confl_cid == NONE_U32 {
        let mut need_lia_check: bool = false
        while qhead_t < trail_len[0usize] && !has_t_confl {
          if qhead_t >= trail.len() { return ERR_CAPACITY }
          let lit: u32 = trail[qhead_t]
          qhead_t = qhead_t + 1usize
          let v: usize = (lit >> 1u32) as usize
          if v >= vk.len() || v >= vd1.len() || v >= vd2.len() || v >= vw.len() { return ERR_CAPACITY }
          let neg: bool = (lit & 1u32) != 0u32
          let k: u8 = vk[v]

          if k == VK_EQ {
            let ea: u32 = vd1[v]
            let eb: u32 = vd2[v]
            let eau: usize = ea as usize
            let ebu: usize = eb as usize
            if eau >= rep.len() || ebu >= rep.len() { return ERR_CAPACITY }
            if !neg {
              let ra0: u32 = rep[eau]
              let rb0: u32 = rep[ebu]
              if ra0 != rb0 {
                // Fast inline EUF merge when smaller class is a singleton root with empty use-list
                let rau: usize = ra0 as usize
                let rbu: usize = rb0 as usize
                if rau >= cls_size.len() || rbu >= cls_size.len() || rau >= use_head.len() || rbu >= use_head.len() || rau >= use_tail.len() || rbu >= use_tail.len() || eau >= exp_par.len() || ebu >= exp_par.len() { return ERR_CAPACITY }
                let sza: u32 = cls_size[rau]
                let szb: u32 = cls_size[rbu]
                let mut did_fast: bool = false
                if sza <= szb && use_head[rau] == NONE_U32 && exp_par[eau] == NONE_U32 {
                  let mu_c: usize = euf_counts[0usize]
                  let eu_c: usize = euf_counts[1usize]
                  if mu_c < mu_big.len() && mu_c < mu_small.len() && mu_c < mu_ctail.len() && mu_c < mu_csize.len() && mu_c < mu_uhead.len() && mu_c < mu_utail.len() && eu_c < eu_node.len() && eu_c < eu_par.len() && eu_c < eu_kind.len() && eu_c < eu_d1.len() && eu_c < eu_d2.len() && rbu < cls_tail.len() && rau < cls_tail.len() && rau < cls_head.len() && eau < exp_kind.len() && eau < exp_d1.len() && eau < exp_d2.len() {
                    let rb_ct: u32 = cls_tail[rbu]
                    let ra_ch: u32 = cls_head[rau]
                    eu_node[eu_c] = ea; eu_par[eu_c] = NONE_U32; eu_kind[eu_c] = exp_kind[eau]; eu_d1[eu_c] = exp_d1[eau]; eu_d2[eu_c] = exp_d2[eau]
                    euf_counts[1usize] = eu_c + 1usize
                    exp_par[eau] = eb; exp_kind[eau] = EXP_DIRECT; exp_d1[eau] = lit; exp_d2[eau] = NONE_U32
                    mu_big[mu_c] = rb0; mu_small[mu_c] = ra0; mu_ctail[mu_c] = rb_ct; mu_csize[mu_c] = szb; mu_uhead[mu_c] = use_head[rbu]; mu_utail[mu_c] = use_tail[rbu]
                    euf_counts[0usize] = mu_c + 1usize
                    if sza == 1u32 {
                      rep[eau] = rb0
                      cls_tail[rbu] = ea
                    } else {
                      let mut mem: u32 = ra_ch
                      while mem != NONE_U32 {
                        let memu: usize = mem as usize
                        if memu >= rep.len() || memu >= cls_next.len() { return ERR_CAPACITY }
                        rep[memu] = rb0
                        mem = cls_next[memu]
                      }
                      cls_tail[rbu] = cls_tail[rau]
                    }
                    let rb_ctu: usize = rb_ct as usize
                    if rb_ctu >= cls_next.len() { return ERR_CAPACITY }
                    cls_next[rb_ctu] = ra_ch
                    cls_size[rbu] = szb + sza
                    did_fast = true
                  }
                } else if szb < sza && use_head[rbu] == NONE_U32 && exp_par[ebu] == NONE_U32 {
                  let mu_c: usize = euf_counts[0usize]
                  let eu_c: usize = euf_counts[1usize]
                  if mu_c < mu_big.len() && mu_c < mu_small.len() && mu_c < mu_ctail.len() && mu_c < mu_csize.len() && mu_c < mu_uhead.len() && mu_c < mu_utail.len() && eu_c < eu_node.len() && eu_c < eu_par.len() && eu_c < eu_kind.len() && eu_c < eu_d1.len() && eu_c < eu_d2.len() && rau < cls_tail.len() && rbu < cls_tail.len() && rbu < cls_head.len() && ebu < exp_kind.len() && ebu < exp_d1.len() && ebu < exp_d2.len() {
                    let ra_ct: u32 = cls_tail[rau]
                    let rb_ch: u32 = cls_head[rbu]
                    eu_node[eu_c] = eb; eu_par[eu_c] = NONE_U32; eu_kind[eu_c] = exp_kind[ebu]; eu_d1[eu_c] = exp_d1[ebu]; eu_d2[eu_c] = exp_d2[ebu]
                    euf_counts[1usize] = eu_c + 1usize
                    exp_par[ebu] = ea; exp_kind[ebu] = EXP_DIRECT; exp_d1[ebu] = lit; exp_d2[ebu] = NONE_U32
                    mu_big[mu_c] = ra0; mu_small[mu_c] = rb0; mu_ctail[mu_c] = ra_ct; mu_csize[mu_c] = sza; mu_uhead[mu_c] = use_head[rau]; mu_utail[mu_c] = use_tail[rau]
                    euf_counts[0usize] = mu_c + 1usize
                    if szb == 1u32 {
                      rep[ebu] = ra0
                      cls_tail[rau] = eb
                    } else {
                      let mut mem: u32 = rb_ch
                      while mem != NONE_U32 {
                        let memu: usize = mem as usize
                        if memu >= rep.len() || memu >= cls_next.len() { return ERR_CAPACITY }
                        rep[memu] = ra0
                        mem = cls_next[memu]
                      }
                      cls_tail[rau] = cls_tail[rbu]
                    }
                    let ra_ctu: usize = ra_ct as usize
                    if ra_ctu >= cls_next.len() { return ERR_CAPACITY }
                    cls_next[ra_ctu] = rb_ch
                    cls_size[rau] = sza + szb
                    did_fast = true
                  }
                }
                if !did_fast {
                  let mrc: i32 = euf_merge(
                    ea, eb, lit, n_enodes, sig_mask, e_sym, e_aoff, e_alen, e_args,
                    rep, cls_head, cls_tail, cls_next, cls_size,
                    use_head, use_tail, use_next, use_app,
                    sig_head, sig_node, sig_bkt, sig_next, sig_cnt,
                    exp_par, exp_kind, exp_d1, exp_d2,
                    mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
                    eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
                    euf_qa, euf_qb, euf_qk, euf_qd1, euf_qd2, euf_path
                  )
                  if mrc != OK { return mrc }
                }
                if rep[0usize] == rep[1usize] {
                  t_clen[0usize] = 0usize
                  let xrc: i32 = euf_explain_conflict(
                    0u32, 1u32, n_enodes, vcnt[0usize], e_aoff, e_alen, e_args,
                    exp_par, exp_kind, exp_d1, exp_d2,
                    euf_qa, euf_qb, euf_path, euf_lseen, t_confl, t_clen
                  )
                  if xrc != OK { return xrc }
                  out_stats[3usize] = out_stats[3usize] + 1u64
                  has_t_confl = true
                } else {
                  let nd: usize = euf_counts[2usize]
                  if nd > diseq_a.len() || nd > diseq_b.len() || nd > diseq_lit.len() { return ERR_CAPACITY }
                  for di in 0usize..nd {
                    let da: u32 = diseq_a[di]
                    let db: u32 = diseq_b[di]
                    let dau: usize = da as usize
                    let dbu: usize = db as usize
                    if dau >= rep.len() || dbu >= rep.len() { return ERR_CAPACITY }
                    if rep[dau] == rep[dbu] {
                      t_confl[0usize] = diseq_lit[di] ^ 1u32
                      t_clen[0usize] = 1usize
                      let xrc: i32 = euf_explain_conflict(
                        da, db, n_enodes, vcnt[0usize], e_aoff, e_alen, e_args,
                        exp_par, exp_kind, exp_d1, exp_d2,
                        euf_qa, euf_qb, euf_path, euf_lseen, t_confl, t_clen
                      )
                      if xrc != OK { return xrc }
                      out_stats[3usize] = out_stats[3usize] + 1u64
                      has_t_confl = true
                      break
                    }
                  }
                }
              }
            } else {
              // Assert disequality ea != eb
              if rep[eau] == rep[ebu] {
                t_confl[0usize] = lit ^ 1u32
                t_clen[0usize] = 1usize
                let xrc: i32 = euf_explain_conflict(
                  ea, eb, n_enodes, vcnt[0usize], e_aoff, e_alen, e_args,
                  exp_par, exp_kind, exp_d1, exp_d2,
                  euf_qa, euf_qb, euf_path, euf_lseen, t_confl, t_clen
                )
                if xrc != OK { return xrc }
                has_t_confl = true
                out_stats[3usize] = out_stats[3usize] + 1u64
              } else {
                let di: usize = euf_counts[2usize]
                if di >= diseq_a.len() || di >= diseq_b.len() || di >= diseq_lit.len() { return ERR_CAPACITY }
                diseq_a[di] = ea
                diseq_b[di] = eb
                diseq_lit[di] = lit
                euf_counts[2usize] = di + 1usize
              }
            }
          } else if k == VK_BOOL_TERM {
            let eb: u32 = vd1[v]
            let target_b: u32 = if !neg { 0u32 } else { 1u32 }
            let ebu: usize = eb as usize
            let tbu: usize = target_b as usize
            if ebu >= rep.len() || tbu >= rep.len() { return ERR_CAPACITY }
            if rep[ebu] != rep[tbu] {
              let mrc: i32 = euf_merge(
                eb, target_b, lit, n_enodes, sig_mask, e_sym, e_aoff, e_alen, e_args,
                rep, cls_head, cls_tail, cls_next, cls_size,
                use_head, use_tail, use_next, use_app,
                sig_head, sig_node, sig_bkt, sig_next, sig_cnt,
                exp_par, exp_kind, exp_d1, exp_d2,
                mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
                eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
                euf_qa, euf_qb, euf_qk, euf_qd1, euf_qd2, euf_path
              )
              if mrc != OK { return mrc }
              if rep[0usize] == rep[1usize] {
                t_clen[0usize] = 0usize
                let xrc: i32 = euf_explain_conflict(
                  0u32, 1u32, n_enodes, vcnt[0usize], e_aoff, e_alen, e_args,
                  exp_par, exp_kind, exp_d1, exp_d2,
                  euf_qa, euf_qb, euf_path, euf_lseen, t_confl, t_clen
                )
                if xrc != OK { return xrc }
                out_stats[3usize] = out_stats[3usize] + 1u64
                has_t_confl = true
              } else {
                let nd: usize = euf_counts[2usize]
                if nd > diseq_a.len() || nd > diseq_b.len() || nd > diseq_lit.len() { return ERR_CAPACITY }
                for di in 0usize..nd {
                  let da: u32 = diseq_a[di]
                  let db: u32 = diseq_b[di]
                  let dau: usize = da as usize
                  let dbu: usize = db as usize
                  if dau >= rep.len() || dbu >= rep.len() { return ERR_CAPACITY }
                  if rep[dau] == rep[dbu] {
                    t_confl[0usize] = diseq_lit[di] ^ 1u32
                    t_clen[0usize] = 1usize
                    let xrc: i32 = euf_explain_conflict(
                      da, db, n_enodes, vcnt[0usize], e_aoff, e_alen, e_args,
                      exp_par, exp_kind, exp_d1, exp_d2,
                      euf_qa, euf_qb, euf_path, euf_lseen, t_confl, t_clen
                    )
                    if xrc != OK { return xrc }
                    out_stats[3usize] = out_stats[3usize] + 1u64
                    has_t_confl = true
                    break
                  }
                }
              }
            }
          } else if k == VK_IDL && !has_lia {
            let u: u32 = vd1[v]
            let wv: u32 = vd2[v]
            let w: i64 = vw[v]
            let dst: u32 = if !neg { u } else { wv }
            let src: u32 = if !neg { wv } else { u }
            let ew: i64 = if !neg { w } else { 0i64 - w - 1i64 }
            let mut did_idl_fast: bool = false
            if dst != src {
              let su: usize = src as usize
              let du: usize = dst as usize
              if su >= idl_pi.len() || du >= idl_pi.len() || su >= idl_head.len() { return ERR_CAPACITY }
              let cand0: i64 = idl_pi[su] + ew
              if abs_i64(cand0) <= MAX_SAFE_I64 && idl_pi[du] <= cand0 {
                let ec: usize = idl_ecnt[0usize]
                if ec >= idl_esrc.len() || ec >= idl_edst.len() || ec >= idl_ew.len() || ec >= idl_elit.len() || ec >= idl_enext.len() { return ERR_CAPACITY }
                idl_esrc[ec] = src
                idl_edst[ec] = dst
                idl_ew[ec] = ew
                idl_elit[ec] = lit
                idl_enext[ec] = idl_head[su]
                idl_head[su] = ec as u32
                idl_ecnt[0usize] = ec + 1usize
                did_idl_fast = true
              }
            }
            if !did_idl_fast {
              let irc: i32 = idl_assert_edge(
                dst, src, ew, lit, nv_idl,
                idl_pi, idl_head, idl_esrc, idl_edst, idl_ew, idl_elit, idl_enext, idl_ecnt,
                idl_saved_n, idl_saved_pi, idl_touched, idl_in_q, idl_par_e, idl_ring,
                t_confl, t_clen
              )
              if irc < 0i32 { return irc }
              if irc == 1i32 {
                has_t_confl = true
                out_stats[4usize] = out_stats[4usize] + 1u64
              }
            }
          } else if (k == VK_IDL && has_lia) || k == VK_LIA {
            if v >= sat_lia_var.len() { return ERR_CAPACITY }
            let lv_id: u32 = sat_lia_var[v]
            if lv_id != NONE_U32 {
              let w: i64 = vw[v]
              let mut is_up: u8 = if !neg { 1u8 } else { 0u8 }
              let mut bval: i64 = if !neg { w } else { w + 1i64 }
              if k == VK_IDL && vd1[v] == 0u32 && vd2[v] != 0u32 {
                is_up = if !neg { 0u8 } else { 1u8 }
                bval = if !neg { 0i64 - w } else { 0i64 - w - 1i64 }
              }
              let brc: i32 = lia_assert_bound(
                lv_id as usize, is_up, bval, lit, n_lia_rows, lia_ncols,
                lia_basic, lia_is_basic, lia_var_pos, lia_tab_n, lia_tab_d,
                lia_val_n, lia_val_d, lia_has_lo, lia_lo_v, lia_lo_l,
                lia_has_hi, lia_hi_v, lia_hi_l,
                lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt,
                t_confl, t_clen
              )
              if brc < 0i32 { return brc }
              if brc == 1i32 {
                has_t_confl = true
                out_stats[4usize] = out_stats[4usize] + 1u64
              } else {
                need_lia_check = true
              }
            }
          }
        }

        if !has_t_confl && has_lia && need_lia_check {
          let lrc: i32 = lia_check(
            lia_ncols + n_lia_rows, n_lia_rows, lia_ncols,
            lia_basic, lia_nonbasic, lia_is_basic, lia_var_pos,
            lia_tab_n, lia_tab_d, lia_val_n, lia_val_d,
            lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
            t_confl, t_clen
          )
          if lrc < 0i32 { return lrc }
          if lrc == 1i32 {
            has_t_confl = true
            out_stats[4usize] = out_stats[4usize] + 1u64
          }
        }
      }

      // ------------------------------------------------------------------
      // Phase C: 1-UIP Conflict Analysis, Clause Learning & Non-Chron Backjump
      // ------------------------------------------------------------------
      if confl_cid != NONE_U32 || has_t_confl {
        out_stats[0usize] = out_stats[0usize] + 1u64
        confl_since_rst = confl_since_rst + 1u64
        if out_stats[0usize] > max_conflicts { return ERR_CONFLICT_LIMIT }

        // If theory conflict, check its max decision level; backtrack to it if < cur_lvl
        if has_t_confl {
          let tcl: usize = t_clen[0usize]
          if tcl == 0usize { return STATUS_UNSAT }
          if tcl > t_confl.len() { return ERR_CAPACITY }
          let mut max_l: usize = 0usize
          for i in 0usize..tcl {
            let tcv: usize = (t_confl[i] >> 1u32) as usize
            if tcv >= level.len() { return ERR_CAPACITY }
            let lv: usize = level[tcv] as usize
            if lv > max_l { max_l = lv }
          }
          if max_l == 0usize { return STATUS_UNSAT }
          if max_l < cur_lvl {
            let t_lim: usize = dpll_bt_level(
              max_l, has_lia, val, phase, reason, act, heap, hpos, hlen, trail, trail_len, trail_lim,
              mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
              rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
              sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
              mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
              eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
              idl_head, idl_esrc, idl_enext, idl_ecnt,
              lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
              lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt
            )
            qhead_sat = t_lim
            qhead_t = t_lim
            cur_lvl = max_l
          }
        } else {
          if cur_lvl == 0usize { return STATUS_UNSAT }
        }

        // Standard 1-UIP resolution starting from confl_cid or t_confl (register-only, zero region alloc!)
        let mut l_len: usize = 1usize // learnt[0] reserved for 1-UIP
        let nv_cur: usize = vcnt[0usize]
        let mut uip_pc: usize = 0usize
        let mut uip_ll: usize = 1usize
        if has_t_confl {
          let tcl: usize = t_clen[0usize]
          if tcl > t_confl.len() { return ERR_CAPACITY }
          for i in 0usize..tcl {
            let q: u32 = t_confl[i]
            let v: usize = (q >> 1u32) as usize
            if v >= seen.len() || v >= level.len() { return ERR_CAPACITY }
            if seen[v] == 0u8 && level[v] > 0u32 {
              seen[v] = 1u8
              bump_var_act(v, nv_cur, act, var_inc, heap, hpos)
              if (level[v] as usize) == cur_lvl {
                uip_pc = uip_pc + 1usize
              } else {
                if uip_ll >= learnt.len() { return ERR_CAPACITY }
                learnt[uip_ll] = q
                uip_ll = uip_ll + 1usize
              }
            }
          }
        } else {
          let ccidu: usize = confl_cid as usize
          if ccidu >= cl_off.len() || ccidu >= cl_len.len() { return ERR_CAPACITY }
          let co: usize = cl_off[ccidu] as usize
          let cl: usize = cl_len[ccidu] as usize
          if co + cl > cl_lits.len() { return ERR_CAPACITY }
          for i in 0usize..cl {
            let q: u32 = cl_lits[co + i]
            let v: usize = (q >> 1u32) as usize
            if v >= seen.len() || v >= level.len() { return ERR_CAPACITY }
            if seen[v] == 0u8 && level[v] > 0u32 {
              seen[v] = 1u8
              bump_var_act(v, nv_cur, act, var_inc, heap, hpos)
              if (level[v] as usize) == cur_lvl {
                uip_pc = uip_pc + 1usize
              } else {
                if uip_ll >= learnt.len() { return ERR_CAPACITY }
                learnt[uip_ll] = q
                uip_ll = uip_ll + 1usize
              }
            }
          }
        }
        if uip_pc == 0usize { return STATUS_UNSAT }
        let mut ti: usize = trail_len[0usize]
        let mut uip_lit: u32 = 0u32
        while true {
          if ti == 0usize { return STATUS_UNSAT }
          ti = ti - 1usize
          if ti >= trail.len() { return ERR_CAPACITY }
          let p: u32 = trail[ti]
          let v: usize = (p >> 1u32) as usize
          if v >= seen.len() || v >= reason.len() { return ERR_CAPACITY }
          if seen[v] == 0u8 { continue }
          seen[v] = 0u8
          uip_pc = uip_pc - 1usize
          if uip_pc == 0usize {
            uip_lit = p ^ 1u32
            break
          }
          let rcid: u32 = reason[v]
          if rcid != NONE_U32 {
            let rcidu: usize = rcid as usize
            if rcidu >= cl_off.len() || rcidu >= cl_len.len() { return ERR_CAPACITY }
            let co: usize = cl_off[rcidu] as usize
            let cl: usize = cl_len[rcidu] as usize
            if co + cl > cl_lits.len() { return ERR_CAPACITY }
            for i in 0usize..cl {
              let q: u32 = cl_lits[co + i]
              let qv: usize = (q >> 1u32) as usize
              if qv >= seen.len() || qv >= level.len() { return ERR_CAPACITY }
              if qv != v && seen[qv] == 0u8 && level[qv] > 0u32 {
                seen[qv] = 1u8
                bump_var_act(qv, nv_cur, act, var_inc, heap, hpos)
                if (level[qv] as usize) == cur_lvl {
                  uip_pc = uip_pc + 1usize
                } else {
                  if uip_ll >= learnt.len() { return ERR_CAPACITY }
                  learnt[uip_ll] = q
                  uip_ll = uip_ll + 1usize
                }
              }
            }
          }
        }
        learnt[0usize] = uip_lit
        l_len = uip_ll

        // Clear seen marks & find backjump level
        let mut bt_lvl: usize = 0usize
        let mut best_idx: usize = 1usize
        if l_len > learnt.len() { return ERR_CAPACITY }
        for i in 1usize..l_len {
          let v: usize = (learnt[i] >> 1u32) as usize
          if v >= seen.len() || v >= level.len() { return ERR_CAPACITY }
          seen[v] = 0u8
          let lv: usize = level[v] as usize
          if lv > bt_lvl {
            bt_lvl = lv
            best_idx = i
          }
        }
        if l_len > 2usize && best_idx != 1usize && best_idx < learnt.len() {
          let tmp: u32 = learnt[1usize]
          learnt[1usize] = learnt[best_idx]
          learnt[best_idx] = tmp
        }

        // Decay VSIDS
        var_inc[0usize] = var_inc[0usize] * VAR_DECAY_INV

        // Backjump SAT + Theory solvers to bt_lvl (inlined to avoid 62-arg spill on every conflict!)
        if bt_lvl >= trail_lim.len() || bt_lvl >= mk_sig.len() || bt_lvl >= mk_mu.len() || bt_lvl >= mk_eu.len() || bt_lvl >= mk_diseq.len() || bt_lvl >= mk_idl.len() || bt_lvl >= mk_lia.len() { return ERR_CAPACITY }
        let t_lim: usize = trail_lim[bt_lvl]
        let mut bk: usize = trail_len[0usize]
        let mut hlen_l: usize = hlen[0usize]
        while bk > t_lim {
          bk = bk - 1usize
          if bk >= trail.len() { return ERR_CAPACITY }
          let bv: usize = (trail[bk] >> 1u32) as usize
          if bv >= phase.len() || bv >= val.len() || bv >= reason.len() || bv >= hpos.len() || bv >= act.len() { return ERR_CAPACITY }
          phase[bv] = val[bv]
          val[bv] = VAL_UNDEF
          reason[bv] = NONE_U32
          if hpos[bv] == NONE_U32 {
            if hlen_l >= heap.len() { return ERR_CAPACITY }
            heap[hlen_l] = bv as u32
            hpos[bv] = hlen_l as u32
            let mut hp: usize = hlen_l
            hlen_l = hlen_l + 1usize
            let bav: f64 = act[bv]
            if hp > 0usize && bav > 0.0f64 {
              while hp > 0usize {
                let par_p: usize = (hp - 1usize) >> 1usize
                if par_p >= heap.len() || hp >= heap.len() { return ERR_CAPACITY }
                let pv: u32 = heap[par_p]
                let pvu: usize = pv as usize
                if pvu >= act.len() || pvu >= hpos.len() { return ERR_CAPACITY }
                if act[pvu] >= bav { break }
                heap[hp] = pv
                hpos[pvu] = hp as u32
                hp = par_p
              }
              if hp >= heap.len() { return ERR_CAPACITY }
              heap[hp] = bv as u32
              hpos[bv] = hp as u32
            }
          }
        }
        hlen[0usize] = hlen_l
        trail_len[0usize] = t_lim
        let mut bsc: usize = sig_cnt[0usize]
        let t_sig: usize = mk_sig[bt_lvl]
        while bsc > t_sig {
          bsc = bsc - 1usize
          if bsc >= sig_bkt.len() || bsc >= sig_next.len() { return ERR_CAPACITY }
          let sbk: usize = sig_bkt[bsc] as usize
          if sbk >= sig_head.len() { return ERR_CAPACITY }
          sig_head[sbk] = sig_next[bsc]
        }
        sig_cnt[0usize] = bsc
        let mut bmc: usize = euf_counts[0usize]
        let t_mu: usize = mk_mu[bt_lvl]
        while bmc > t_mu {
          bmc = bmc - 1usize
          if bmc >= mu_big.len() || bmc >= mu_small.len() || bmc >= mu_ctail.len() || bmc >= mu_csize.len() || bmc >= mu_uhead.len() || bmc >= mu_utail.len() { return ERR_CAPACITY }
          let r_big: usize = mu_big[bmc] as usize
          let r_small: u32 = mu_small[bmc]
          let old_ctail: usize = mu_ctail[bmc] as usize
          if old_ctail >= cls_next.len() || r_big >= cls_tail.len() || r_big >= cls_size.len() || r_big >= use_head.len() || r_big >= use_tail.len() { return ERR_CAPACITY }
          let mut mem: u32 = cls_next[old_ctail]
          while mem != NONE_U32 {
            let memu: usize = mem as usize
            if memu >= rep.len() || memu >= cls_next.len() { return ERR_CAPACITY }
            rep[memu] = r_small
            mem = cls_next[memu]
          }
          cls_next[old_ctail] = NONE_U32
          cls_tail[r_big] = mu_ctail[bmc]
          cls_size[r_big] = mu_csize[bmc]
          let old_uh: u32 = mu_uhead[bmc]
          let old_ut: u32 = mu_utail[bmc]
          use_head[r_big] = old_uh
          use_tail[r_big] = old_ut
          if old_ut != NONE_U32 {
            let old_utu: usize = old_ut as usize
            if old_utu >= use_next.len() { return ERR_CAPACITY }
            use_next[old_utu] = NONE_U32
          }
        }
        euf_counts[0usize] = bmc
        let mut bec: usize = euf_counts[1usize]
        let t_eu: usize = mk_eu[bt_lvl]
        while bec > t_eu {
          bec = bec - 1usize
          if bec >= eu_node.len() || bec >= eu_par.len() || bec >= eu_kind.len() || bec >= eu_d1.len() || bec >= eu_d2.len() { return ERR_CAPACITY }
          let en: usize = eu_node[bec] as usize
          if en >= exp_par.len() || en >= exp_kind.len() || en >= exp_d1.len() || en >= exp_d2.len() { return ERR_CAPACITY }
          exp_par[en] = eu_par[bec]
          exp_kind[en] = eu_kind[bec]
          exp_d1[en] = eu_d1[bec]
          exp_d2[en] = eu_d2[bec]
        }
        euf_counts[1usize] = bec
        euf_counts[2usize] = mk_diseq[bt_lvl]
        if !has_lia {
          let mut iec: usize = idl_ecnt[0usize]
          let t_idl: usize = mk_idl[bt_lvl]
          while iec > t_idl {
            iec = iec - 1usize
            if iec >= idl_esrc.len() || iec >= idl_enext.len() { return ERR_CAPACITY }
            let srcu: usize = idl_esrc[iec] as usize
            if srcu >= idl_head.len() { return ERR_CAPACITY }
            idl_head[srcu] = idl_enext[iec]
          }
          idl_ecnt[0usize] = iec
        } else {
          lia_backtrack(mk_lia[bt_lvl], lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
            lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt)
        }
        qhead_sat = t_lim
        qhead_t = t_lim
        cur_lvl = bt_lvl

        if l_len == 1usize {
          if !enqueue_lit(learnt[0usize], 0u32, NONE_U32, val, level, reason, trail, trail_len) {
            return STATUS_UNSAT
          }
        } else {
          if cnf_cnt[0usize] >= max_clauses || cnf_cnt[1usize] + l_len > max_lits {
            return ERR_CAPACITY
          }
          let ncid: i32 = cnf_add_clause(learnt, l_len, cl_off, cl_len, cl_lits, cnf_cnt)
          if ncid < 0i32 { return ncid }
          let w1: i32 = watch_push(learnt[0usize] ^ 1u32, ncid as u32, learnt[1usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
          if w1 != OK { return w1 }
          let w2: i32 = watch_push(learnt[1usize] ^ 1u32, ncid as u32, learnt[0usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
          if w2 != OK { return w2 }
          let _enq: bool = enqueue_lit(learnt[0usize], bt_lvl as u32, ncid as u32, val, level, reason, trail, trail_len)
        }
        continue
      }

      // ------------------------------------------------------------------
      // Phase D: Luby Restart Check & Decision
      // ------------------------------------------------------------------
      if confl_since_rst >= rst_lim && cur_lvl > 0usize {
        restarts = restarts + 1u64
        confl_since_rst = 0u64
        rst_lim = 64u64 * luby_val(restarts)
        let t_lim: usize = dpll_bt_level(
          0usize, has_lia, val, phase, reason, act, heap, hpos, hlen, trail, trail_len, trail_lim,
          mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
          rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
          sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
          mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
          eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
          idl_head, idl_esrc, idl_enext, idl_ecnt,
          lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
          lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt
        )
        qhead_sat = t_lim
        qhead_t = t_lim
        cur_lvl = 0usize
      }

      // Pick next unassigned SAT variable from VSIDS heap
      let mut dec_v: u32 = NONE_U32
      while hlen[0usize] > 0usize {
        let cand: u32 = heap_pop(heap, hpos, hlen, act)
        let candu: usize = cand as usize
        if candu >= val.len() { return ERR_CAPACITY }
        if val[candu] == VAL_UNDEF {
          dec_v = cand
          break
        }
      }

      if dec_v != NONE_U32 {
        out_stats[1usize] = out_stats[1usize] + 1u64
        if cur_lvl >= trail_lim.len() || cur_lvl >= mk_mu.len() || cur_lvl >= mk_eu.len() || cur_lvl >= mk_sig.len() || cur_lvl >= mk_diseq.len() || cur_lvl >= mk_idl.len() || cur_lvl >= mk_lia.len() { return ERR_CAPACITY }
        trail_lim[cur_lvl] = trail_len[0usize]
        mk_mu[cur_lvl] = euf_counts[0usize]
        mk_eu[cur_lvl] = euf_counts[1usize]
        mk_sig[cur_lvl] = sig_cnt[0usize]
        mk_diseq[cur_lvl] = euf_counts[2usize]
        mk_idl[cur_lvl] = idl_ecnt[0usize]
        mk_lia[cur_lvl] = lia_bt_cnt[0usize]
        cur_lvl = cur_lvl + 1usize
        let decvu: usize = dec_v as usize
        if decvu >= phase.len() { return ERR_CAPACITY }
        let dlit: u32 = if phase[decvu] == VAL_TRUE {
          dec_v << 1u32
        } else {
          (dec_v << 1u32) | 1u32
        }
        let _ok: bool = enqueue_lit(dlit, cur_lvl as u32, NONE_U32, val, level, reason, trail, trail_len)
        continue
      }

      // ------------------------------------------------------------------
      // Phase E: Full Assignment Reached!
      //   1. QF_LIA Integrality Check (Generalized Parity + Splitting-on-Demand)
      //   2. Model-Based Theory Combination (MBTC) between EUF & Arithmetic
      //   3. Extract Complete Verified Model!
      // ------------------------------------------------------------------
      if has_lia {
        // Re-verify Dual Simplex feasibility (in case no new LIA literals arrived)
        let lrc: i32 = lia_check(
          lia_ncols + n_lia_rows, n_lia_rows, lia_ncols,
          lia_basic, lia_nonbasic, lia_is_basic, lia_var_pos,
          lia_tab_n, lia_tab_d, lia_val_n, lia_val_d,
          lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
          t_confl, t_clen
        )
        if lrc < 0i32 { return lrc }
        if lrc == 1i32 {
          // Handle conflict via next iteration (backtrack/learn)
          let tcl: usize = t_clen[0usize]
          if tcl == 0usize { return STATUS_UNSAT }
          // Backtrack to level 0 and add conflict clause directly so Phase A/C resolves cleanly
          if cur_lvl > 0usize {
            let t_lim: usize = dpll_bt_level(
              0usize, true, val, phase, reason, act, heap, hpos, hlen, trail, trail_len, trail_lim,
              mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
              rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
              sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
              mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
              eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
              idl_head, idl_esrc, idl_enext, idl_ecnt,
              lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
              lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt
            )
            qhead_sat = t_lim; qhead_t = t_lim; cur_lvl = 0usize
          }
          let arc: i32 = dpll_add_t_clause(t_confl, tcl, cl_off, cl_len, cl_lits, cnf_cnt, val, level, reason, trail, trail_len, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
          if arc != OK { return arc }
          continue
        }

        // Check integrality of all problem Int variables (0 .. lia_ncols-1)
        let mut frac_v: usize = lia_ncols
        if lia_ncols > lia_val_d.len() || lia_ncols > lia_val_n.len() { return ERR_CAPACITY }
        for vi in 0usize..lia_ncols {
          if lia_val_d[vi] > 1i64 {
            frac_v = vi
            break
          }
        }
        if frac_v < lia_ncols {
          // Check Generalized Integrality Parity Theorem on row r = var_pos[frac_v]
          let mut parity_unsat: bool = false
          if frac_v >= lia_is_basic.len() || frac_v >= lia_var_pos.len() { return ERR_CAPACITY }
          if lia_is_basic[frac_v] != 0u8 {
            let r: usize = lia_var_pos[frac_v] as usize
            let rbase_p: usize = r * lia_ncols
            if rbase_p + lia_ncols > lia_tab_d.len() || lia_ncols > lia_nonbasic.len() { return ERR_CAPACITY }
            let mut all_int_or_fixed: bool = true
            for c in 0usize..lia_ncols {
              let cell: usize = rbase_p + c
              if lia_tab_d[cell] > 1i64 {
                let nb: usize = lia_nonbasic[c] as usize
                if nb >= lia_has_lo.len() || nb >= lia_has_hi.len() || nb >= lia_lo_v.len() || nb >= lia_hi_v.len() { return ERR_CAPACITY }
                if lia_has_lo[nb] == 0u8 || lia_has_hi[nb] == 0u8 || lia_lo_v[nb] != lia_hi_v[nb] {
                  all_int_or_fixed = false
                  break
                }
              }
            }
            if all_int_or_fixed {
              parity_unsat = true
              t_clen[0usize] = 0usize
              for c in 0usize..lia_ncols {
                let cell: usize = rbase_p + c
                if lia_tab_d[cell] > 1i64 {
                  let nb: usize = lia_nonbasic[c] as usize
                  if nb >= lia_lo_l.len() || nb >= lia_hi_l.len() { return ERR_CAPACITY }
                  let mut lo_neg: u32 = NONE_U32
                  if lia_lo_l[nb] != NONE_U32 { lo_neg = lia_lo_l[nb] ^ 1u32 }
                  let mut hi_neg: u32 = NONE_U32
                  if lia_hi_l[nb] != NONE_U32 { hi_neg = lia_hi_l[nb] ^ 1u32 }
                  let _r1: i32 = clause_push_unique(t_confl, t_clen, lo_neg)
                  let _r2: i32 = clause_push_unique(t_confl, t_clen, hi_neg)
                }
              }
            }
          }

          if parity_unsat {
            out_stats[4usize] = out_stats[4usize] + 1u64
            let tcl: usize = t_clen[0usize]
            if tcl == 0usize { return STATUS_UNSAT }
            if cur_lvl > 0usize {
              let t_lim: usize = trail_lim[0usize]
              let mut k: usize = trail_len[0usize]
              while k > t_lim {
                k = k - 1usize
                if k >= trail.len() { return ERR_CAPACITY }
                let tl: u32 = trail[k]
                let v: usize = (tl >> 1u32) as usize
                if v >= phase.len() || v >= val.len() || v >= reason.len() { return ERR_CAPACITY }
                phase[v] = val[v]; val[v] = VAL_UNDEF; reason[v] = NONE_U32
                heap_insert(v as u32, heap, hpos, hlen, act)
              }
              trail_len[0usize] = t_lim; qhead_sat = t_lim; qhead_t = t_lim
              euf_backtrack(mk_mu[0usize], mk_eu[0usize], mk_sig[0usize], mk_diseq[0usize],
                rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
                sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
                mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
                eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts)
              lia_backtrack(mk_lia[0usize], lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
                lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt)
              cur_lvl = 0usize
            }
            if tcl == 1usize {
              if !enqueue_lit(t_confl[0usize], 0u32, NONE_U32, val, level, reason, trail, trail_len) { return STATUS_UNSAT }
            } else {
              let ncid: i32 = cnf_add_clause(t_confl, tcl, cl_off, cl_len, cl_lits, cnf_cnt)
              if ncid < 0i32 { return ncid }
              let w1: i32 = watch_push(t_confl[0usize] ^ 1u32, ncid as u32, t_confl[1usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
              if w1 != OK { return w1 }
              let w2: i32 = watch_push(t_confl[1usize] ^ 1u32, ncid as u32, t_confl[0usize], w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
              if w2 != OK { return w2 }
            }
            continue
          }

          // Splitting-on-Demand: add tautology (x <= floor) \/ (x >= floor + 1)
          // Note: VK_IDL(av, 0, fl) is x <= fl, and its negation is x >= fl + 1!
          // Simply introducing the new SAT variable forces CDCL to decide x <= fl or x >= fl + 1!
          lia_splits = lia_splits + 1usize
          if lia_splits > 256usize { return ERR_ARITH_LIMIT }
          let fl: i64 = rat_floor(lia_val_n[frac_v], lia_val_d[frac_v])
          let av_u32: u32 = (frac_v as u32) + 1u32
          // Backtrack to level 0 before adding new split variable
          if cur_lvl > 0usize {
            let t_lim: usize = dpll_bt_level(
              0usize, true, val, phase, reason, act, heap, hpos, hlen, trail, trail_len, trail_lim,
              mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
              rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
              sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
              mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
              eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
              idl_head, idl_esrc, idl_enext, idl_ecnt,
              lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
              lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt
            )
            qhead_sat = t_lim; qhead_t = t_lim; cur_lvl = 0usize
          }
          let old_nv: usize = vcnt[0usize]
          let slit: i32 = intern_idl_atom(av_u32, 0u32, fl, vk, vd1, vd2, vw, vcnt)
          if slit < 0i32 { return slit }
          let sv: usize = (slit as usize) >> 1usize
          if sv >= old_nv {
            if sv >= cap_sv || sv >= sat_lia_var.len() || sv >= act.len() { return ERR_CAPACITY }
            dpll_init_sat_var(sv, val, phase, level, reason, act, seen, hpos, w_head, w_tail, false)
            sat_lia_var[sv] = frac_v as u32
            act[sv] = var_inc[0usize] * 2.0f64
            heap_insert(sv as u32, heap, hpos, hlen, act)
          }
          continue
        }
      }

      // Compute current integer assignment for every Int enode
      let pi0: i64 = if !has_lia { idl_pi[0usize] } else { 0i64 }
      if n_enodes > out_e_val.len() || n_enodes > e_sort.len() || n_enodes > e_avar.len() { return ERR_CAPACITY }
      for i in 0usize..n_enodes { out_e_val[i] = 0i64 }
      for i in 2usize..n_enodes {
        if e_sort[i] == SORT_INT {
          let av: usize = e_avar[i] as usize
          if !has_lia {
            if av >= idl_pi.len() { return ERR_CAPACITY }
            out_e_val[i] = idl_pi[av] - pi0
          } else {
            let avm: usize = av - 1usize
            if avm >= lia_val_n.len() { return ERR_CAPACITY }
            out_e_val[i] = lia_val_n[avm]
          }
        }
      }

      // Model-Based Theory Combination (MBTC) over shared Int enodes:
      // Check every pair (u, v) of shared Int terms:
      //   Mismatch 1: rep[u] == rep[v] in EUF, yet arith_val[u] != arith_val[v]
      //   Mismatch 2: rep[u] != rep[v] in EUF, yet arith_val[u] == arith_val[v]
      let mut mbtc_u: u32 = NONE_U32
      let mut mbtc_v: u32 = NONE_U32
      if n_shared > shared_e.len() { return ERR_CAPACITY }
      for si in 0usize..n_shared {
        let eu: u32 = shared_e[si]
        let euu: usize = eu as usize
        if euu >= rep.len() || euu >= out_e_val.len() { return ERR_CAPACITY }
        for sj in (si + 1usize)..n_shared {
          let ev: u32 = shared_e[sj]
          let evu: usize = ev as usize
          if evu >= rep.len() || evu >= out_e_val.len() { return ERR_CAPACITY }
          let same_euf: bool = rep[euu] == rep[evu]
          let same_val: bool = out_e_val[euu] == out_e_val[evu]
          if same_euf != same_val {
            mbtc_u = eu
            mbtc_v = ev
            break
          }
        }
        if mbtc_u != NONE_U32 { break }
      }

      if mbtc_u != NONE_U32 {
        out_stats[5usize] = out_stats[5usize] + 1u64
        // Backtrack to level 0 and introduce interface equality atom (= mbtc_u mbtc_v)
        if cur_lvl > 0usize {
          let t_lim: usize = dpll_bt_level(
            0usize, has_lia, val, phase, reason, act, heap, hpos, hlen, trail, trail_len, trail_lim,
            mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
            rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next,
            sig_head, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
            mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
            eu_node, eu_par, eu_kind, eu_d1, eu_d2, euf_counts,
            idl_head, idl_esrc, idl_enext, idl_ecnt,
            lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
            lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt
          )
          qhead_sat = t_lim; qhead_t = t_lim; cur_lvl = 0usize
        }

        let old_nv: usize = vcnt[0usize]
        let old_nc: usize = cnf_cnt[0usize]
        let a: u32 = if mbtc_u < mbtc_v { mbtc_u } else { mbtc_v }
        let b: u32 = if mbtc_u < mbtc_v { mbtc_v } else { mbtc_u }
        let eq_v: i32 = alloc_sat_var(VK_EQ, a, b, 0i64, vk, vd1, vd2, vw, vcnt)
        if eq_v < 0i32 { return eq_v }
        let eq_lit: u32 = (eq_v as u32) << 1u32
        let au: usize = a as usize
        let bu: usize = b as usize
        if au >= e_avar.len() || bu >= e_avar.len() { return ERR_CAPACITY }
        let av1: u32 = e_avar[au]
        let av2: u32 = e_avar[bu]
        let l1: i32 = intern_idl_atom(av1, av2, 0i64, vk, vd1, vd2, vw, vcnt)
        if l1 < 0i32 { return l1 }
        let l2: i32 = intern_idl_atom(av2, av1, 0i64, vk, vd1, vd2, vw, vcnt)
        if l2 < 0i32 { return l2 }
        if vcnt[0usize] > cap_sv { return ERR_CAPACITY }
        for nv_i in old_nv..vcnt[0usize] {
          dpll_init_sat_var(nv_i, val, phase, level, reason, act, seen, hpos, w_head, w_tail, true)
        }
        let c1: i32 = add_cnf_bin(eq_lit ^ 1u32, l1 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
        if c1 != OK { return c1 }
        let c2: i32 = add_cnf_bin(eq_lit ^ 1u32, l2 as u32, cl_off, cl_len, cl_lits, cnf_cnt)
        if c2 != OK { return c2 }
        let c3: i32 = add_cnf_tern(eq_lit, (l1 as u32) ^ 1u32, (l2 as u32) ^ 1u32, cl_off, cl_len, cl_lits, cnf_cnt)
        if c3 != OK { return c3 }

        // If has_lia, wire newly created IDL vars into Dual Simplex dynamically
        if has_lia {
          let new_nv: usize = vcnt[0usize]
          if new_nv > sat_lia_var.len() || new_nv > vk.len() || new_nv > vd1.len() || new_nv > vd2.len() { return ERR_CAPACITY }
          for v in old_nv..new_nv {
            sat_lia_var[v] = NONE_U32
            if vk[v] == VK_IDL {
              let du: usize = (vd1[v] as usize) - 1usize
              let dv: usize = (vd2[v] as usize) - 1usize
              if du >= lia_is_basic.len() || dv >= lia_is_basic.len() || du >= lia_var_pos.len() || dv >= lia_var_pos.len() || du >= lia_val_n.len() || dv >= lia_val_n.len() || du >= lia_val_d.len() || dv >= lia_val_d.len() { return ERR_CAPACITY }
              if n_lia_rows >= lia_cap_rows { return ERR_CAPACITY }
              let r: usize = n_lia_rows
              n_lia_rows = n_lia_rows + 1usize
              let sv: usize = lia_ncols + r
              if sv >= lia_is_basic.len() || sv >= lia_var_pos.len() || sv >= lia_has_lo.len() || sv >= lia_has_hi.len() || sv >= lia_lo_l.len() || sv >= lia_hi_l.len() || sv >= lia_val_n.len() || sv >= lia_val_d.len() { return ERR_CAPACITY }
              lia_basic[r] = sv as u32
              lia_is_basic[sv] = 1u8
              lia_var_pos[sv] = r as u32
              lia_has_lo[sv] = 0u8; lia_has_hi[sv] = 0u8
              lia_lo_l[sv] = NONE_U32; lia_hi_l[sv] = NONE_U32
              let rbase_m: usize = r * lia_ncols
              if rbase_m + lia_ncols > lia_tab_n.len() || rbase_m + lia_ncols > lia_tab_d.len() { return ERR_CAPACITY }
              // Express x_du - x_dv in terms of current non-basic columns!
              region rr {
                let mut tn = alloc<i64>(1usize) in rr
                let mut td = alloc<i64>(1usize) in rr
                for c in 0usize..lia_ncols {
                  let mut cn: i64 = 0i64
                  let mut cd: i64 = 1i64
                  if lia_is_basic[du] != 0u8 {
                    let ru: usize = lia_var_pos[du] as usize
                    let cellu: usize = ru * lia_ncols + c
                    if cellu >= lia_tab_n.len() || cellu >= lia_tab_d.len() { return ERR_CAPACITY }
                    cn = lia_tab_n[cellu]
                    cd = lia_tab_d[cellu]
                  } else if (lia_var_pos[du] as usize) == c {
                    cn = 1i64; cd = 1i64
                  }
                  if lia_is_basic[dv] != 0u8 {
                    let rv: usize = lia_var_pos[dv] as usize
                    let cellv: usize = rv * lia_ncols + c
                    if cellv >= lia_tab_n.len() || cellv >= lia_tab_d.len() { return ERR_CAPACITY }
                    if !rat_sub(cn, cd, lia_tab_n[cellv], lia_tab_d[cellv], tn, td) {
                      return ERR_INT_OVERFLOW
                    }
                    cn = tn[0usize]; cd = td[0usize]
                  } else if (lia_var_pos[dv] as usize) == c {
                    if !rat_sub(cn, cd, 1i64, 1i64, tn, td) { return ERR_INT_OVERFLOW }
                    cn = tn[0usize]; cd = td[0usize]
                  }
                  lia_tab_n[rbase_m + c] = cn
                  lia_tab_d[rbase_m + c] = cd
                }
                if !rat_sub(lia_val_n[du], lia_val_d[du], lia_val_n[dv], lia_val_d[dv], tn, td) {
                  return ERR_INT_OVERFLOW
                }
                lia_val_n[sv] = tn[0usize]
                lia_val_d[sv] = td[0usize]
              }
              sat_lia_var[v] = sv as u32
            }
          }
        }

        // Insert new SAT vars into heap and watch new clauses
        let new_nv2: usize = vcnt[0usize]
        if new_nv2 > act.len() { return ERR_CAPACITY }
        for v in old_nv..new_nv2 {
          act[v] = var_inc[0usize] * 2.0f64
          heap_insert(v as u32, heap, hpos, hlen, act)
        }
        let new_nc: usize = cnf_cnt[0usize]
        if new_nc > cl_off.len() { return ERR_CAPACITY }
        for cid in old_nc..new_nc {
          let co: usize = cl_off[cid] as usize
          let co1: usize = co + 1usize
          if co >= cl_lits.len() || co1 >= cl_lits.len() { return ERR_CAPACITY }
          let l0: u32 = cl_lits[co]
          let l1: u32 = cl_lits[co1]
          let w1: i32 = watch_push(l0 ^ 1u32, cid as u32, l1, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
          if w1 != OK { return w1 }
          let w2: i32 = watch_push(l1 ^ 1u32, cid as u32, l0, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt)
          if w2 != OK { return w2 }
        }
        continue
      }

      // ------------------------------------------------------------------
      // ALL THEORIES CONSISTENT & COMBINED -> Extract Complete Model!
      // ------------------------------------------------------------------
      // 1. Copy SAT variable assignments
      let nv_fin: usize = vcnt[0usize]
      if nv_fin > out_sat_val.len() || nv_fin > val.len() { return ERR_CAPACITY }
      for v in 0usize..nv_fin { out_sat_val[v] = val[v] }

      // 2. Assign canonical domain values for Bool and Uninterpreted-sort enodes
      //    Bool: rep[e] == rep[0] -> 1, rep[e] == rep[1] -> 0, else 0 (consistent per rep!)
      //    Uninterpreted sort S: assign distinct 0, 1, 2, ... per rep of sort S!
      out_e_val[0usize] = 1i64
      out_e_val[1usize] = 0i64
      let ns_lim: usize = if n_sorts < next_u_id.len() { n_sorts } else { next_u_id.len() }
      if ne_alloc > rep_assigned.len() || ne_alloc > rep_val.len() { return ERR_CAPACITY }
      for i in 0usize..ne_alloc { rep_assigned[i] = 0u8; rep_val[i] = 0i64 }
      for i in 0usize..ns_lim { next_u_id[i] = 0i64 }
      let r0: usize = rep[0usize] as usize
      let r1: usize = rep[1usize] as usize
      if r0 >= rep_assigned.len() || r0 >= rep_val.len() || r1 >= rep_assigned.len() || r1 >= rep_val.len() { return ERR_CAPACITY }
      rep_assigned[r0] = 1u8
      rep_val[r0] = 1i64
      rep_assigned[r1] = 1u8
      rep_val[r1] = 0i64

      if n_enodes > e_sort.len() || n_enodes > rep.len() || n_enodes > out_e_val.len() { return ERR_CAPACITY }
      for i in 2usize..n_enodes {
        let s: u32 = e_sort[i]
        let r: usize = rep[i] as usize
        if r >= rep_assigned.len() || r >= rep_val.len() { return ERR_CAPACITY }
        let is_int_sort: bool = s == SORT_INT
        let is_bool_sort: bool = s == SORT_BOOL
        if is_int_sort {
          // Already populated from arithmetic model!
        } else if is_bool_sort {
          if rep_assigned[r] == 0u8 {
            rep_assigned[r] = 1u8
            rep_val[r] = 0i64
          }
          out_e_val[i] = rep_val[r]
        } else {
          if rep_assigned[r] == 0u8 {
            rep_assigned[r] = 1u8
            let mut si: usize = 0usize
            if (s as usize) < ns_lim { si = s as usize }
            if si >= next_u_id.len() { return ERR_CAPACITY }
            rep_val[r] = next_u_id[si]
            next_u_id[si] = next_u_id[si] + 1i64
          }
          out_e_val[i] = rep_val[r]
        }
      }
      return STATUS_SAT
    }
    return STATUS_UNSAT
}

// ============================================================================
// 9. Model Extraction, SMT-LIB 2.6 Model Formatter & Independent Verifier
// ============================================================================

fn extract_model_tables(
  n_syms: usize, sym_arity: &[u32], sym_ret: &[u32],
  n_enodes: usize, e_kind: &[u8], e_sym: &[u32], e_aoff: &[u32], e_alen: &[u32], e_args: &[u32],
  e_val: &[i64],
  const_val: &mut [i64],
  uf_sym: &mut [u32], uf_aoff: &mut [u32], uf_alen: &mut [u32], uf_res: &mut [i64],
  uf_avals: &mut [i64], uf_cnts: &mut [usize]
) -> i32 {
  // uf_cnts: [0]=n_entries, [1]=n_avals
  uf_cnts[0usize] = 0usize
  uf_cnts[1usize] = 0usize
  for s in 0usize..n_syms { const_val[s] = 0i64 }

  for i in 2usize..n_enodes {
    let ek: u8 = e_kind[i]
    let sym: u32 = e_sym[i]
    if sym == NONE_U32 || (sym as usize) >= n_syms { continue }
    let ar: usize = e_alen[i] as usize
    if ek == 0u8 && ar == 0usize {
      const_val[sym as usize] = e_val[i]
    } else if ek == 1u8 && ar > 0usize {
      // Check if this (sym, arg_vals) entry already exists
      let ao: usize = e_aoff[i] as usize
      let ne: usize = uf_cnts[0usize]
      let mut dup: bool = false
      for ei in 0usize..ne {
        if uf_sym[ei] == sym && (uf_alen[ei] as usize) == ar {
          let uo: usize = uf_aoff[ei] as usize
          let mut same: bool = true
          for j in 0usize..ar {
            if uf_avals[uo + j] != e_val[e_args[ao + j] as usize] {
              same = false
              break
            }
          }
          if same {
            // Congruence sanity check: equal argument values MUST yield equal result!
            if uf_res[ei] != e_val[i] { return ERR_BAD_MODEL }
            dup = true
            break
          }
        }
      }
      if !dup {
        let av_off: usize = uf_cnts[1usize]
        if ne >= uf_sym.len() || av_off + ar > uf_avals.len() { return ERR_CAPACITY }
        uf_sym[ne] = sym
        uf_aoff[ne] = av_off as u32
        uf_alen[ne] = ar as u32
        uf_res[ne] = e_val[i]
        for j in 0usize..ar { uf_avals[av_off + j] = e_val[e_args[ao + j] as usize] }
        uf_cnts[0usize] = ne + 1usize
        uf_cnts[1usize] = av_off + ar
      }
    }
  }
  return OK
}

fn eval_ast_op_reduce(
  k: u8, vals: &[i64], off: usize, alen: usize, c_mul: i64, out_val: &mut [i64]
) -> i32
  requires out_val.len() >= 1usize
{
  if k == AST_NOT {
    out_val[0usize] = if vals[off] == 0i64 { 1i64 } else { 0i64 }
    return OK
  }
  if k == AST_NEG {
    out_val[0usize] = 0i64 - vals[off]
    return OK
  }
  if k == AST_MUL {
    if !safe_mul_i64(c_mul, vals[off], out_val) { return ERR_INT_OVERFLOW }
    return OK
  }
  if k == AST_AND {
    let mut acc: i64 = 1i64
    for i in 0usize..alen { if vals[off + i] == 0i64 { acc = 0i64 } }
    out_val[0usize] = acc
    return OK
  }
  if k == AST_OR {
    let mut acc: i64 = 0i64
    for i in 0usize..alen { if vals[off + i] != 0i64 { acc = 1i64 } }
    out_val[0usize] = acc
    return OK
  }
  if k == AST_IMP {
    let mut res: i64 = 0i64
    for i in 0usize..alen {
      let v: i64 = vals[off + i]
      if i + 1usize < alen { if v == 0i64 { res = 1i64 } } else { if v != 0i64 { res = 1i64 } }
    }
    out_val[0usize] = res
    return OK
  }
  if k == AST_XOR {
    let mut acc: i64 = 0i64
    for i in 0usize..alen { acc = acc ^ (if vals[off + i] != 0i64 { 1i64 } else { 0i64 }) }
    out_val[0usize] = acc
    return OK
  }
  if k == AST_EQ {
    let mut ok: i64 = 1i64
    for i in 1usize..alen { if vals[off + i] != vals[off + i - 1usize] { ok = 0i64 } }
    out_val[0usize] = ok
    return OK
  }
  if k == AST_DISTINCT {
    let mut ok: i64 = 1i64
    for i in 0usize..alen {
      for j in (i + 1usize)..alen { if vals[off + i] == vals[off + j] { ok = 0i64 } }
    }
    out_val[0usize] = ok
    return OK
  }
  if k == AST_ADD || k == AST_SUB {
    let mut acc: i64 = 0i64
    for i in 0usize..alen {
      let v: i64 = vals[off + i]
      if i == 0usize || k == AST_ADD {
        if !safe_add_i64(acc, v, out_val) { return ERR_INT_OVERFLOW }
      } else {
        if !safe_sub_i64(acc, v, out_val) { return ERR_INT_OVERFLOW }
      }
      acc = out_val[0usize]
    }
    out_val[0usize] = acc
    return OK
  }
  if k == AST_LE || k == AST_LT || k == AST_GE || k == AST_GT {
    let mut ok: i64 = 1i64
    for i in 1usize..alen {
      let prev: i64 = vals[off + i - 1usize]
      let cur: i64 = vals[off + i]
      if k == AST_LE && !(prev <= cur) { ok = 0i64 }
      if k == AST_LT && !(prev < cur) { ok = 0i64 }
      if k == AST_GE && !(prev >= cur) { ok = 0i64 }
      if k == AST_GT && !(prev > cur) { ok = 0i64 }
    }
    out_val[0usize] = ok
    return OK
  }
  return ERR_BAD_MODEL
}

// Completely independent original-AST evaluator (zero region allocs per node!).
fn eval_ast_model(
  aid: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  const_val: &[i64],
  uf_n: usize, uf_sym: &[u32], uf_aoff: &[u32], uf_alen: &[u32], uf_res: &[i64], uf_avals: &[i64],
  estk: &mut [i64], sp: usize, out_err: &mut [i32], out_val: &mut [i64]
) -> i64
  requires out_err.len() >= 1usize && out_val.len() >= 1usize
{
  if depth >= 128usize { out_err[0usize] = ERR_CAPACITY; return 0i64 }
  let au: usize = aid as usize
  let k: u8 = ast_kind[au]

  if k == AST_TRUE { return 1i64 }
  if k == AST_FALSE { return 0i64 }
  if k == AST_INT { return ast_ival[au] }

  let aoff: usize = ast_aoff[au] as usize
  let alen: usize = ast_alen[au] as usize

  if k == AST_APP {
    let sym: u32 = ast_sym[au]
    if alen == 0usize { return const_val[sym as usize] }
    if sp + alen > estk.len() { out_err[0usize] = ERR_CAPACITY; return 0i64 }
    for i in 0usize..alen {
      let arg_id: u32 = ast_args[aoff + i]
      let ak: u8 = ast_kind[arg_id as usize]
      if ak == AST_INT {
        estk[sp + i] = ast_ival[arg_id as usize]
      } else if ak == AST_TRUE {
        estk[sp + i] = 1i64
      } else if ak == AST_FALSE {
        estk[sp + i] = 0i64
      } else if ak == AST_APP && ast_alen[arg_id as usize] == 0u32 {
        estk[sp + i] = const_val[ast_sym[arg_id as usize] as usize]
      } else {
        estk[sp + i] = eval_ast_model(
          arg_id, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          const_val, uf_n, uf_sym, uf_aoff, uf_alen, uf_res, uf_avals, estk, sp + alen, out_err, out_val
        )
        if out_err[0usize] != OK { return 0i64 }
      }
    }
    for ei in 0usize..uf_n {
      if uf_sym[ei] == sym && (uf_alen[ei] as usize) == alen {
        let uo: usize = uf_aoff[ei] as usize
        let mut match_all: bool = true
        for j in 0usize..alen {
          if uf_avals[uo + j] != estk[sp + j] { match_all = false; break }
        }
        if match_all { return uf_res[ei] }
      }
    }
    return 0i64
  }

  if k == AST_ITE {
    let cv: i64 = eval_ast_model(ast_args[aoff], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      const_val, uf_n, uf_sym, uf_aoff, uf_alen, uf_res, uf_avals, estk, sp, out_err, out_val)
    if out_err[0usize] != OK { return 0i64 }
    let br: u32 = if cv != 0i64 { ast_args[aoff + 1usize] } else { ast_args[aoff + 2usize] }
    return eval_ast_model(br, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      const_val, uf_n, uf_sym, uf_aoff, uf_alen, uf_res, uf_avals, estk, sp, out_err, out_val)
  }
  if sp + alen > estk.len() { out_err[0usize] = ERR_CAPACITY; return 0i64 }
  for i in 0usize..alen {
    let arg_id: u32 = ast_args[aoff + i]
    let ak: u8 = ast_kind[arg_id as usize]
    if ak == AST_INT {
      estk[sp + i] = ast_ival[arg_id as usize]
    } else if ak == AST_TRUE {
      estk[sp + i] = 1i64
    } else if ak == AST_FALSE {
      estk[sp + i] = 0i64
    } else if ak == AST_APP && ast_alen[arg_id as usize] == 0u32 {
      estk[sp + i] = const_val[ast_sym[arg_id as usize] as usize]
    } else {
      estk[sp + i] = eval_ast_model(arg_id, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        const_val, uf_n, uf_sym, uf_aoff, uf_alen, uf_res, uf_avals, estk, sp + alen, out_err, out_val)
      if out_err[0usize] != OK { return 0i64 }
    }
  }
  let rc: i32 = eval_ast_op_reduce(k, estk, sp, alen, ast_ival[au], out_val)
  if rc != OK { out_err[0usize] = rc; return 0i64 }
  return out_val[0usize]
}

fn verify_model_assertions(
  n_asserts: usize, assert_ast: &[u32],
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  const_val: &[i64],
  uf_n: usize, uf_sym: &[u32], uf_aoff: &[u32], uf_alen: &[u32], uf_res: &[i64], uf_avals: &[i64],
  estk: &mut [i64], err: &mut [i32], ovb: &mut [i64]
) -> i32
  requires err.len() >= 1usize && ovb.len() >= 1usize
{
  err[0usize] = OK
  for i in 0usize..n_asserts {
    let rv: i64 = eval_ast_model(
      assert_ast[i], 0usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
      const_val, uf_n, uf_sym, uf_aoff, uf_alen, uf_res, uf_avals, estk, 0usize, err, ovb
    )
    if err[0usize] != OK { return err[0usize] }
    if rv == 0i64 { return ERR_BAD_MODEL }
  }
  return OK
}

fn buf_push_bytes4(buf: &mut [u8], pos: &mut [usize], a: u8, b: u8, c: u8, d: u8) -> bool
  requires pos.len() >= 1usize
{
  return buf_push_byte(buf, pos, a) && buf_push_byte(buf, pos, b) && buf_push_byte(buf, pos, c) && buf_push_byte(buf, pos, d)
}

fn buf_push_bytes5(buf: &mut [u8], pos: &mut [usize], a: u8, b: u8, c: u8, d: u8, e: u8) -> bool
  requires pos.len() >= 1usize
{
  return buf_push_bytes4(buf, pos, a, b, c, d) && buf_push_byte(buf, pos, e)
}

fn fmt_sort_name(
  s: u32, src: &[u8], sort_off: &[u32], sort_len: &[u32],
  obuf: &mut [u8], opos: &mut [usize]
) -> bool
  requires opos.len() >= 1usize
{
  if s == SORT_BOOL { return buf_push_bytes4(obuf, opos, 66u8, 111u8, 111u8, 108u8) }
  if s == SORT_INT { return buf_push_byte(obuf, opos, 73u8) && buf_push_byte(obuf, opos, 110u8) && buf_push_byte(obuf, opos, 116u8) }
  return buf_push_slice(obuf, opos, src, sort_off[s as usize] as usize, sort_len[s as usize] as usize)
}

fn fmt_val_smt(
  s: u32, v: i64, src: &[u8], sort_off: &[u32], sort_len: &[u32],
  obuf: &mut [u8], opos: &mut [usize]
) -> bool
  requires opos.len() >= 1usize
{
  if s == SORT_BOOL {
    if v != 0i64 { return buf_push_bytes4(obuf, opos, 116u8, 114u8, 117u8, 101u8) }
    return buf_push_bytes5(obuf, opos, 102u8, 97u8, 108u8, 115u8, 101u8)
  }
  if s == SORT_INT {
    return buf_push_smt_i64(obuf, opos, v)
  }
  if !fmt_sort_name(s, src, sort_off, sort_len, obuf, opos) { return false }
  if !buf_push_bytes5(obuf, opos, 33u8, 118u8, 97u8, 108u8, 33u8) { return false }
  return buf_push_u64(obuf, opos, if v < 0i64 { 0u64 } else { v as u64 })
}

fn format_model_smt2(
  src: &[u8],
  n_sorts: usize, sort_off: &[u32], sort_len: &[u32],
  n_syms: usize, sym_off: &[u32], sym_len: &[u32], sym_arity: &[u32],
  sym_aoff: &[u32], sym_asorts: &[u32], sym_ret: &[u32],
  const_val: &[i64],
  uf_n: usize, uf_sym: &[u32], uf_aoff: &[u32], uf_alen: &[u32], uf_res: &[i64], uf_avals: &[i64],
  obuf: &mut [u8], opos: &mut [usize]
) -> i32
  requires opos.len() >= 1usize
{
  let _ns: usize = n_sorts
  // "(model\n"
  if !buf_push_bytes4(obuf, opos, 40u8, 109u8, 111u8, 100u8) || !buf_push_byte(obuf, opos, 101u8) || !buf_push_byte(obuf, opos, 108u8) || !buf_push_byte(obuf, opos, 10u8) { return ERR_CAPACITY }
  for fid in 0usize..n_syms {
    let ar: usize = sym_arity[fid] as usize
    let rs: u32 = sym_ret[fid]
    // "  (define-fun "
    if !buf_push_bytes5(obuf, opos, 32u8, 32u8, 40u8, 100u8, 101u8) || !buf_push_bytes5(obuf, opos, 102u8, 105u8, 110u8, 101u8, 45u8) || !buf_push_bytes4(obuf, opos, 102u8, 117u8, 110u8, 32u8) { return ERR_CAPACITY }
    if !buf_push_slice(obuf, opos, src, sym_off[fid] as usize, sym_len[fid] as usize) { return ERR_CAPACITY }
    if !buf_push_byte(obuf, opos, 32u8) || !buf_push_byte(obuf, opos, 40u8) { return ERR_CAPACITY }
    let sao: usize = sym_aoff[fid] as usize
    for j in 0usize..ar {
      if j > 0usize {
        if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
      }
      // "(_arg"
      if !buf_push_bytes5(obuf, opos, 40u8, 95u8, 97u8, 114u8, 103u8) { return ERR_CAPACITY }
      if !buf_push_u64(obuf, opos, j as u64) { return ERR_CAPACITY }
      if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
      if !fmt_sort_name(sym_asorts[sao + j], src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
      if !buf_push_byte(obuf, opos, 41u8) { return ERR_CAPACITY }
    }
    if !buf_push_byte(obuf, opos, 41u8) || !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
    if !fmt_sort_name(rs, src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
    if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
    if ar == 0usize {
      if !fmt_val_smt(rs, const_val[fid], src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
    } else {
      let mut n_closed: usize = 0usize
      for ei in 0usize..uf_n {
        if (uf_sym[ei] as usize) == fid {
          // "(ite "
          if !buf_push_bytes5(obuf, opos, 40u8, 105u8, 116u8, 101u8, 32u8) { return ERR_CAPACITY }
          if ar > 1usize {
            // "(and "
            if !buf_push_bytes5(obuf, opos, 40u8, 97u8, 110u8, 100u8, 32u8) { return ERR_CAPACITY }
          }
          let uo: usize = uf_aoff[ei] as usize
          for j in 0usize..ar {
            if j > 0usize {
              if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
            }
            // "(= _arg"
            if !buf_push_bytes4(obuf, opos, 40u8, 61u8, 32u8, 95u8) || !buf_push_byte(obuf, opos, 97u8) || !buf_push_byte(obuf, opos, 114u8) || !buf_push_byte(obuf, opos, 103u8) { return ERR_CAPACITY }
            if !buf_push_u64(obuf, opos, j as u64) { return ERR_CAPACITY }
            if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
            if !fmt_val_smt(sym_asorts[sao + j], uf_avals[uo + j], src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
            if !buf_push_byte(obuf, opos, 41u8) { return ERR_CAPACITY }
          }
          if ar > 1usize {
            if !buf_push_byte(obuf, opos, 41u8) { return ERR_CAPACITY }
          }
          if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
          if !fmt_val_smt(rs, uf_res[ei], src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
          if !buf_push_byte(obuf, opos, 32u8) { return ERR_CAPACITY }
          n_closed = n_closed + 1usize
        }
      }
      if !fmt_val_smt(rs, 0i64, src, sort_off, sort_len, obuf, opos) { return ERR_CAPACITY }
      for _c in 0usize..n_closed {
        if !buf_push_byte(obuf, opos, 41u8) { return ERR_CAPACITY }
      }
    }
    if !buf_push_byte(obuf, opos, 41u8) || !buf_push_byte(obuf, opos, 10u8) { return ERR_CAPACITY }
  }
  if !buf_push_byte(obuf, opos, 41u8) || !buf_push_byte(obuf, opos, 10u8) { return ERR_CAPACITY }
  return OK
}

// Parse domain literal "<SortName>!val!<n>" for uninterpreted sort s
fn parse_u_domain_lit(
  msrc: &[u8], moff: usize, mlen: usize,
  s: u32, psrc: &[u8], sort_off: &[u32], sort_len: &[u32],
  out_id: &mut [i64]
) -> bool {
  if s < 2u32 { return false }
  let so: usize = sort_off[s as usize] as usize
  let sl: usize = sort_len[s as usize] as usize
  if mlen < sl + 6usize { return false }
  for i in 0usize..sl {
    if msrc[moff + i] != psrc[so + i] { return false }
  }
  if !slice_eq_str(msrc, moff + sl, 5usize, "!val!") { return false }
  let num_off: usize = moff + sl + 5usize
  let num_len: usize = mlen - sl - 5usize
  if num_len == 0usize || num_len > 15usize { return false }
  let mut v: i64 = 0i64
  for i in 0usize..num_len {
    let ch: u8 = msrc[num_off + i]
    if !is_digit(ch) { return false }
    v = v * 10i64 + ((ch - 48u8) as i64)
  }
  out_id[0usize] = v
  return true
}

// Evaluate an S-expression from a model's define-fun body with parameter bindings
fn eval_model_sexpr(
  sx_id: u32, depth: usize, expected_sort: u32,
  msrc: &[u8], msx_kind: &[u8], msx_off: &[u32], msx_len: &[u32], msx_next: &[u32], msx_ival: &[i64],
  psrc: &[u8], sort_off: &[u32], sort_len: &[u32],
  n_params: usize, par_off: &[u32], par_len: &[u32], par_sort: &[u32], par_val: &[i64],
  out_val: &mut [i64]
) -> i32 {
  if depth >= 128usize { return ERR_CAPACITY }
  let sk: u8 = msx_kind[sx_id as usize]

  if sk == SEXPR_INT {
    if expected_sort != SORT_INT && expected_sort != NONE_U32 { return ERR_BAD_MODEL }
    out_val[0usize] = msx_ival[sx_id as usize]
    return OK
  }

  if sk == SEXPR_SYM {
    let off: usize = msx_off[sx_id as usize] as usize
    let len: usize = msx_len[sx_id as usize] as usize
    if slice_eq_str(msrc, off, len, "true") {
      if expected_sort != SORT_BOOL && expected_sort != NONE_U32 { return ERR_BAD_MODEL }
      out_val[0usize] = 1i64
      return OK
    }
    if slice_eq_str(msrc, off, len, "false") {
      if expected_sort != SORT_BOOL && expected_sort != NONE_U32 { return ERR_BAD_MODEL }
      out_val[0usize] = 0i64
      return OK
    }
    // Check function parameters
    for pi in 0usize..n_params {
      if slices_eq(msrc, off, len, msrc, par_off[pi] as usize, par_len[pi] as usize) {
        if expected_sort != NONE_U32 && par_sort[pi] != expected_sort { return ERR_BAD_MODEL }
        out_val[0usize] = par_val[pi]
        return OK
      }
    }
    // Check uninterpreted domain literal S!val!k
    if expected_sort >= 2u32 && expected_sort != NONE_U32 {
      if parse_u_domain_lit(msrc, off, len, expected_sort, psrc, sort_off, sort_len, out_val) {
        return OK
      }
    }
    return ERR_BAD_MODEL
  }

  if sk != SEXPR_LIST { return ERR_MODEL_SYNTAX }
  let head: u32 = msx_off[sx_id as usize]
  let nchild: u32 = msx_len[sx_id as usize]
  if head == NONE_U32 || nchild < 2u32 || msx_kind[head as usize] != SEXPR_SYM { return ERR_MODEL_SYNTAX }
  let hoff: usize = msx_off[head as usize] as usize
  let hlen: usize = msx_len[head as usize] as usize
  let n_args: usize = (nchild - 1u32) as usize

  region mr {
    let mut sub = alloc<i64>(1usize) in mr
    let mut sub2 = alloc<i64>(1usize) in mr

    if slice_eq_str(msrc, hoff, hlen, "-") {
      if n_args == 1usize {
        let a1: u32 = msx_next[head as usize]
        let rc: i32 = eval_model_sexpr(a1, depth + 1usize, SORT_INT, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
        if rc != OK { return rc }
        out_val[0usize] = 0i64 - sub[0usize]
        return OK
      }
      let mut cur: u32 = msx_next[head as usize]
      let mut acc: i64 = 0i64
      let mut idx: usize = 0usize
      while cur != NONE_U32 {
        let rc: i32 = eval_model_sexpr(cur, depth + 1usize, SORT_INT, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
        if rc != OK { return rc }
        if idx == 0usize { acc = sub[0usize] } else {
          if !safe_sub_i64(acc, sub[0usize], sub2) { return ERR_INT_OVERFLOW }
          acc = sub2[0usize]
        }
        idx = idx + 1usize
        cur = msx_next[cur as usize]
      }
      out_val[0usize] = acc
      return OK
    }

    if slice_eq_str(msrc, hoff, hlen, "+") {
      let mut cur: u32 = msx_next[head as usize]
      let mut acc: i64 = 0i64
      while cur != NONE_U32 {
        let rc: i32 = eval_model_sexpr(cur, depth + 1usize, SORT_INT, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
        if rc != OK { return rc }
        if !safe_add_i64(acc, sub[0usize], sub2) { return ERR_INT_OVERFLOW }
        acc = sub2[0usize]
        cur = msx_next[cur as usize]
      }
      out_val[0usize] = acc
      return OK
    }

    if slice_eq_str(msrc, hoff, hlen, "ite") {
      if n_args != 3usize { return ERR_MODEL_SYNTAX }
      let c_id: u32 = msx_next[head as usize]
      let t_id: u32 = msx_next[c_id as usize]
      let e_id: u32 = msx_next[t_id as usize]
      let rc: i32 = eval_model_sexpr(c_id, depth + 1usize, SORT_BOOL, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
      if rc != OK { return rc }
      let br: u32 = if sub[0usize] != 0i64 { t_id } else { e_id }
      return eval_model_sexpr(br, depth + 1usize, expected_sort, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, out_val)
    }

    if slice_eq_str(msrc, hoff, hlen, "and") {
      let mut cur: u32 = msx_next[head as usize]
      let mut ok: i64 = 1i64
      while cur != NONE_U32 {
        let rc: i32 = eval_model_sexpr(cur, depth + 1usize, SORT_BOOL, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
        if rc != OK { return rc }
        if sub[0usize] == 0i64 { ok = 0i64 }
        cur = msx_next[cur as usize]
      }
      out_val[0usize] = ok
      return OK
    }

    if slice_eq_str(msrc, hoff, hlen, "or") {
      let mut cur: u32 = msx_next[head as usize]
      let mut ok: i64 = 0i64
      while cur != NONE_U32 {
        let rc: i32 = eval_model_sexpr(cur, depth + 1usize, SORT_BOOL, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
        if rc != OK { return rc }
        if sub[0usize] != 0i64 { ok = 1i64 }
        cur = msx_next[cur as usize]
      }
      out_val[0usize] = ok
      return OK
    }

    if slice_eq_str(msrc, hoff, hlen, "not") {
      if n_args != 1usize { return ERR_MODEL_SYNTAX }
      let rc: i32 = eval_model_sexpr(msx_next[head as usize], depth + 1usize, SORT_BOOL, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
      if rc != OK { return rc }
      out_val[0usize] = if sub[0usize] == 0i64 { 1i64 } else { 0i64 }
      return OK
    }

    if slice_eq_str(msrc, hoff, hlen, "=") {
      if n_args != 2usize { return ERR_MODEL_SYNTAX }
      let a1: u32 = msx_next[head as usize]
      let a2: u32 = msx_next[a1 as usize]
      // Infer common sort from parameter if a1 is a parameter
      let mut arg_s: u32 = NONE_U32
      if msx_kind[a1 as usize] == SEXPR_SYM {
        let o1: usize = msx_off[a1 as usize] as usize
        let l1: usize = msx_len[a1 as usize] as usize
        for pi in 0usize..n_params {
          if slices_eq(msrc, o1, l1, msrc, par_off[pi] as usize, par_len[pi] as usize) {
            arg_s = par_sort[pi]
            break
          }
        }
      }
      let rc1: i32 = eval_model_sexpr(a1, depth + 1usize, arg_s, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub)
      if rc1 != OK { return rc1 }
      let rc2: i32 = eval_model_sexpr(a2, depth + 1usize, arg_s, msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_params, par_off, par_len, par_sort, par_val, sub2)
      if rc2 != OK { return rc2 }
      out_val[0usize] = if sub[0usize] == sub2[0usize] { 1i64 } else { 0i64 }
      return OK
    }

    return ERR_MODEL_SYNTAX
  }
}

// Evaluate an original problem AST against a parsed external model (for check-model)
fn eval_ast_external_model(
  aid: u32, depth: usize,
  ast_kind: &[u8], ast_sort: &[u32], ast_sym: &[u32], ast_ival: &[i64],
  ast_aoff: &[u32], ast_alen: &[u32], ast_args: &[u32],
  psrc: &[u8], sort_off: &[u32], sort_len: &[u32],
  sym_ret: &[u32], sym_aoff: &[u32], sym_asorts: &[u32],
  msrc: &[u8], msx_kind: &[u8], msx_off: &[u32], msx_len: &[u32], msx_next: &[u32], msx_ival: &[i64],
  def_body: &[u32], def_poff: &[u32], def_plen: &[u32],
  def_p_off: &[u32], def_p_len: &[u32],
  out_val: &mut [i64]
) -> i32
  requires out_val.len() >= 1usize
{
  if depth >= 128usize { return ERR_CAPACITY }
  let au: usize = aid as usize
  let k: u8 = ast_kind[au]
  if k == AST_TRUE { out_val[0usize] = 1i64; return OK }
  if k == AST_FALSE { out_val[0usize] = 0i64; return OK }
  if k == AST_INT { out_val[0usize] = ast_ival[au]; return OK }

  let aoff: usize = ast_aoff[au] as usize
  let alen: usize = ast_alen[au] as usize

  if k == AST_APP {
    let fid: usize = ast_sym[au] as usize
    if def_body[fid] == NONE_U32 { return ERR_BAD_MODEL }
    region ar {
      let n_p: usize = def_plen[fid] as usize
      if n_p != alen { return ERR_BAD_MODEL }
      let cap_p: usize = if n_p > 0usize { n_p } else { 1usize }
      let mut p_off = alloc<u32>(cap_p) in ar
      let mut p_len = alloc<u32>(cap_p) in ar
      let mut p_sort = alloc<u32>(cap_p) in ar
      let mut p_val = alloc<i64>(cap_p) in ar
      let mut sub = alloc<i64>(1usize) in ar
      let dpo: usize = def_poff[fid] as usize
      let sao: usize = sym_aoff[fid] as usize
      for i in 0usize..n_p {
        let rc: i32 = eval_ast_external_model(
          ast_args[aoff + i], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
          psrc, sort_off, sort_len, sym_ret, sym_aoff, sym_asorts,
          msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
          def_body, def_poff, def_plen, def_p_off, def_p_len, sub
        )
        if rc != OK { return rc }
        p_off[i] = def_p_off[dpo + i]
        p_len[i] = def_p_len[dpo + i]
        p_sort[i] = sym_asorts[sao + i]
        p_val[i] = sub[0usize]
      }
      return eval_model_sexpr(
        def_body[fid], 0usize, sym_ret[fid],
        msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        psrc, sort_off, sort_len, n_p, p_off, p_len, p_sort, p_val, out_val
      )
    }
  }

  region er {
    let mut sub = alloc<i64>(1usize) in er
    if k == AST_ITE {
      let rc: i32 = eval_ast_external_model(ast_args[aoff], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        psrc, sort_off, sort_len, sym_ret, sym_aoff, sym_asorts,
        msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival, def_body, def_poff, def_plen, def_p_off, def_p_len, sub)
      if rc != OK { return rc }
      let br: u32 = if sub[0usize] != 0i64 { ast_args[aoff + 1usize] } else { ast_args[aoff + 2usize] }
      return eval_ast_external_model(br, depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        psrc, sort_off, sort_len, sym_ret, sym_aoff, sym_asorts,
        msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival, def_body, def_poff, def_plen, def_p_off, def_p_len, out_val)
    }
    let mut vals = alloc<i64>(if alen > 0usize { alen } else { 1usize }) in er
    for i in 0usize..alen {
      let rc: i32 = eval_ast_external_model(ast_args[aoff + i], depth + 1usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        psrc, sort_off, sort_len, sym_ret, sym_aoff, sym_asorts,
        msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival, def_body, def_poff, def_plen, def_p_off, def_p_len, sub)
      if rc != OK { return rc }
      vals[i] = sub[0usize]
    }
    return eval_ast_op_reduce(k, vals, 0usize, alen, ast_ival[au], out_val)
    return ERR_BAD_MODEL
  }
}

// ============================================================================
// 10. SMT-LIB 2.6 Script Runner, Standalone check-model, Bench, Selftest & CLI
// ============================================================================

fn is_supported_logic(src: &[u8], off: usize, len: usize) -> bool {
  // QF_UF, QF_IDL, QF_UFIDL, QF_LIA, QF_UFLIA, ALL
  if eq3(src, off, len, 65u8, 76u8, 76u8) { return true }
  if eq5(src, off, len, 81u8, 70u8, 95u8, 85u8, 70u8) { return true }
  if eq6(src, off, len, 81u8, 70u8, 95u8, 73u8, 68u8, 76u8) { return true }
  if eq6(src, off, len, 81u8, 70u8, 95u8, 76u8, 73u8, 65u8) { return true }
  if eq8(src, off, len, 81u8, 70u8, 95u8, 85u8, 70u8, 73u8, 68u8, 76u8) { return true }
  if eq8(src, off, len, 81u8, 70u8, 95u8, 85u8, 70u8, 76u8, 73u8, 65u8) { return true }
  return false
}

// Unified SMT-LIB 2.6 driver: allocates ONE reusable region workspace ONCE per call.
// - batch_mode == false: executes single script in src[0..in_src_len]
// - batch_mode == true:  executes canonical blocks b_start..b_end (of n_blocks over n_queries),
//                        reusing EVERY arena across all queries in the range (zero per-query allocs!).
fn run_smt_driver(
  batch_mode: bool,
  b_start: usize, b_end: usize, n_blocks: usize, n_queries: usize,
  tpl: &[u8], toff: &[usize], tlen: &[usize],
  src: &mut [u8], in_src_len: usize,
  is_cli: bool, emit_out: bool,
  obuf: &mut [u8], opos: &mut [usize],
  mbuf: &mut [u8], mpos: &mut [usize],
  run_meta: &mut [u64], blk_digs: &mut [u64]
) -> i32
  requires opos.len() >= 1usize && mpos.len() >= 1usize
{
  for i in 0usize..6usize { run_meta[i] = 0u64 }
  run_meta[4usize] = FNV_OFFSET

  let max_sx: usize = if is_cli { 65536usize } else { 256usize }
  let max_sorts: usize = if is_cli { 256usize } else { 8usize }
  let max_syms: usize = if is_cli { 2048usize } else { 24usize }
  let max_sym_args: usize = if is_cli { 8192usize } else { 32usize }
  let max_ast: usize = if is_cli { 32768usize } else { 224usize }
  let max_ast_args: usize = if is_cli { 65536usize } else { 448usize }
  let max_asserts: usize = if is_cli { 4096usize } else { 32usize }

  let max_enodes: usize = if is_cli { 8192usize } else { 64usize }
  let max_eargs: usize = if is_cli { 16384usize } else { 96usize }
  let max_avars: usize = if is_cli { 4096usize } else { 32usize }
  let max_sat_vars: usize = if is_cli { 16384usize } else { 128usize }
  let max_clauses: usize = if is_cli { 65536usize } else { 256usize }
  let max_cl_lits: usize = if is_cli { 262144usize } else { 768usize }
  let max_wchunks: usize = if is_cli { 32768usize } else { 96usize }
  let max_euf_undo: usize = if is_cli { 32768usize } else { 128usize }
  let max_idl_edges: usize = if is_cli { 32768usize } else { 128usize }
  let max_lia_rows: usize = if is_cli { 256usize } else { 16usize }
  let max_lia_terms: usize = if is_cli { 4096usize } else { 64usize }

  region sr {
    let mut sx_kind = alloc<u8>(max_sx) in sr
    let mut sx_off = alloc<u32>(max_sx) in sr
    let mut sx_len = alloc<u32>(max_sx) in sr
    let mut sx_next = alloc<u32>(max_sx) in sr
    let mut sx_ival = alloc<i64>(max_sx) in sr
    let mut sx_cnt = alloc<usize>(1usize) in sr
    let pdepth_cap: usize = if is_cli { MAX_PARSE_DEPTH } else { 64usize }
    let mut par_stack = alloc<u32>(pdepth_cap) in sr
    let mut tail_stack = alloc<u32>(pdepth_cap) in sr
    let mut qlen = alloc<usize>(1usize) in sr

    // Sort & Symbol tables
    let mut sort_off = alloc<u32>(max_sorts) in sr
    let mut sort_len = alloc<u32>(max_sorts) in sr

    let mut sym_off = alloc<u32>(max_syms) in sr
    let mut sym_len = alloc<u32>(max_syms) in sr
    let mut sym_arity = alloc<u32>(max_syms) in sr
    let mut sym_aoff = alloc<u32>(max_syms) in sr
    let mut sym_asorts = alloc<u32>(max_sym_args) in sr
    let mut sym_ret = alloc<u32>(max_syms) in sr

    // Typed AST arena & active assertions
    let mut ast_kind = alloc<u8>(max_ast) in sr
    let mut ast_sort = alloc<u32>(max_ast) in sr
    let mut ast_sym = alloc<u32>(max_ast) in sr
    let mut ast_ival = alloc<i64>(max_ast) in sr
    let mut ast_aoff = alloc<u32>(max_ast) in sr
    let mut ast_alen = alloc<u32>(max_ast) in sr
    let mut ast_args = alloc<u32>(max_ast_args) in sr
    let mut ast_cnt = alloc<usize>(1usize) in sr
    let mut ast_arg_cnt = alloc<usize>(1usize) in sr
    let mut assert_ast = alloc<u32>(max_asserts) in sr

    let let_cap: usize = if is_cli { MAX_LET_BINDINGS } else { 32usize }
    let mut let_off = alloc<u32>(let_cap) in sr
    let mut let_len = alloc<u32>(let_cap) in sr
    let mut let_ast = alloc<u32>(let_cap) in sr
    let ustk_cap: usize = if is_cli { 32768usize } else { 128usize }
    let lstk_cap: usize = if is_cli { 4096usize } else { 256usize }
    let mut ustk = alloc<u32>(ustk_cap) in sr
    let mut lv_stk = alloc<u32>(lstk_cap) in sr
    let mut lc_stk = alloc<i64>(lstk_cap) in sr
    let mut lmeta = alloc<i64>(64usize) in sr

    // Incremental push/pop stack
    let push_cap: usize = if is_cli { MAX_PUSH_DEPTH } else { 8usize }
    let mut ps_sorts = alloc<usize>(push_cap) in sr
    let mut ps_syms = alloc<usize>(push_cap) in sr
    let mut ps_sargs = alloc<usize>(push_cap) in sr
    let mut ps_asserts = alloc<usize>(push_cap) in sr
    let mut ps_ast = alloc<usize>(push_cap) in sr
    let mut ps_aargs = alloc<usize>(push_cap) in sr

    // Saved verified model & verifier scratch
    let mut m_const_val = alloc<i64>(max_syms) in sr
    let mut m_uf_sym = alloc<u32>(max_enodes) in sr
    let mut m_uf_aoff = alloc<u32>(max_enodes) in sr
    let mut m_uf_alen = alloc<u32>(max_enodes) in sr
    let mut m_uf_res = alloc<i64>(max_enodes) in sr
    let mut m_uf_avals = alloc<i64>(max_eargs) in sr
    let mut m_uf_cnts = alloc<usize>(2usize) in sr
    let mut ver_estk = alloc<i64>(if is_cli { 512usize } else { 64usize }) in sr
    let mut ver_err = alloc<i32>(1usize) in sr
    let mut ver_ovb = alloc<i64>(1usize) in sr

    // Reusable DPLL(T) lowering buffers
    let mut ast_lit_memo = alloc<u32>(max_ast) in sr
    let mut ast_e_memo = alloc<u32>(max_ast) in sr
    let mut e_kind = alloc<u8>(max_enodes) in sr
    let mut e_sort = alloc<u32>(max_enodes) in sr
    let mut e_sym = alloc<u32>(max_enodes) in sr
    let mut e_ival = alloc<i64>(max_enodes) in sr
    let mut e_aoff = alloc<u32>(max_enodes) in sr
    let mut e_alen = alloc<u32>(max_enodes) in sr
    let mut e_args = alloc<u32>(max_eargs) in sr
    let mut e_avar = alloc<u32>(max_enodes) in sr
    let mut e_is_euf = alloc<u8>(max_enodes) in sr
    let mut e_is_arith = alloc<u8>(max_enodes) in sr
    let mut avar_to_e = alloc<u32>(max_avars) in sr
    let mut ecnts = alloc<usize>(3usize) in sr

    let mut vk = alloc<u8>(max_sat_vars) in sr
    let mut vd1 = alloc<u32>(max_sat_vars) in sr
    let mut vd2 = alloc<u32>(max_sat_vars) in sr
    let mut vw = alloc<i64>(max_sat_vars) in sr
    let mut vcnt = alloc<usize>(1usize) in sr

    let mut lia_roff = alloc<u32>(max_lia_rows) in sr
    let mut lia_rlen = alloc<u32>(max_lia_rows) in sr
    let mut lia_rvar = alloc<u32>(max_lia_terms) in sr
    let mut lia_rcoef = alloc<i64>(max_lia_terms) in sr
    let mut lia_rcnts = alloc<usize>(3usize) in sr

    let mut cl_off = alloc<u32>(max_clauses) in sr
    let mut cl_len = alloc<u32>(max_clauses) in sr
    let mut cl_lits = alloc<u32>(max_cl_lits) in sr
    let mut cnf_cnt = alloc<usize>(2usize) in sr

    let mut out_e_val = alloc<i64>(max_enodes) in sr
    let mut out_sat_val = alloc<u8>(max_sat_vars) in sr
    let mut dpll_stats = alloc<u64>(6usize) in sr

    // Reusable DPLL(T) solver workspace (allocated ONCE per block!)
    let mut val = alloc<u8>(max_sat_vars) in sr
    let mut phase = alloc<u8>(max_sat_vars) in sr
    let mut level = alloc<u32>(max_sat_vars) in sr
    let mut reason = alloc<u32>(max_sat_vars) in sr
    let mut act = alloc<f64>(max_sat_vars) in sr
    let mut heap = alloc<u32>(max_sat_vars) in sr
    let mut hpos = alloc<u32>(max_sat_vars) in sr
    let mut d_hlen = alloc<usize>(1usize) in sr
    let mut var_inc = alloc<f64>(1usize) in sr
    let mut trail = alloc<u32>(max_sat_vars) in sr
    let mut trail_len = alloc<usize>(1usize) in sr
    let mut trail_lim = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut w_head = alloc<u32>(max_sat_vars * 2usize) in sr
    let mut w_tail = alloc<u32>(max_sat_vars * 2usize) in sr
    let mut ch_next = alloc<u32>(max_wchunks) in sr
    let mut ch_len = alloc<u8>(max_wchunks) in sr
    let mut ch_cid = alloc<u32>(max_wchunks * W_CHUNK) in sr
    let mut ch_blk = alloc<u32>(max_wchunks * W_CHUNK) in sr
    let mut ch_cnt = alloc<usize>(1usize) in sr
    let mut seen = alloc<u8>(max_sat_vars) in sr
    let mut learnt = alloc<u32>(max_sat_vars + 4usize) in sr
    let mut t_confl = alloc<u32>(max_sat_vars + 4usize) in sr
    let mut t_clen = alloc<usize>(1usize) in sr

    let mut rep = alloc<u32>(max_enodes) in sr
    let mut cls_head = alloc<u32>(max_enodes) in sr
    let mut cls_tail = alloc<u32>(max_enodes) in sr
    let mut cls_next = alloc<u32>(max_enodes) in sr
    let mut cls_size = alloc<u32>(max_enodes) in sr
    let mut use_head = alloc<u32>(max_enodes) in sr
    let mut use_tail = alloc<u32>(max_enodes) in sr
    let mut use_next = alloc<u32>(max_eargs + 4usize) in sr
    let mut use_app = alloc<u32>(max_eargs + 4usize) in sr
    let sig_cap: usize = if is_cli { SIG_BUCKETS } else { 32usize }
    let mut sig_head = alloc<u32>(sig_cap) in sr
    for b in 0usize..sig_cap { sig_head[b] = NONE_U32 }
    let max_sig: usize = max_euf_undo + max_enodes + 16usize
    let mut sig_node = alloc<u32>(max_sig) in sr
    let mut sig_bkt = alloc<u32>(max_sig) in sr
    let mut sig_next = alloc<u32>(max_sig) in sr
    let mut sig_cnt = alloc<usize>(1usize) in sr
    sig_cnt[0usize] = 0usize
    let mut exp_par = alloc<u32>(max_enodes) in sr
    let mut exp_kind = alloc<u8>(max_enodes) in sr
    let mut exp_d1 = alloc<u32>(max_enodes) in sr
    let mut exp_d2 = alloc<u32>(max_enodes) in sr
    let mut mu_big = alloc<u32>(max_euf_undo) in sr
    let mut mu_small = alloc<u32>(max_euf_undo) in sr
    let mut mu_ctail = alloc<u32>(max_euf_undo) in sr
    let mut mu_csize = alloc<u32>(max_euf_undo) in sr
    let mut mu_uhead = alloc<u32>(max_euf_undo) in sr
    let mut mu_utail = alloc<u32>(max_euf_undo) in sr
    let mut eu_node = alloc<u32>(max_euf_undo * 2usize) in sr
    let mut eu_par = alloc<u32>(max_euf_undo * 2usize) in sr
    let mut eu_kind = alloc<u8>(max_euf_undo * 2usize) in sr
    let mut eu_d1 = alloc<u32>(max_euf_undo * 2usize) in sr
    let mut eu_d2 = alloc<u32>(max_euf_undo * 2usize) in sr
    let mut diseq_a = alloc<u32>(max_sat_vars + 4usize) in sr
    let mut diseq_b = alloc<u32>(max_sat_vars + 4usize) in sr
    let mut diseq_lit = alloc<u32>(max_sat_vars + 4usize) in sr
    let mut euf_counts = alloc<usize>(3usize) in sr
    let euf_qcap: usize = if is_cli { 16384usize } else { 128usize }
    let mut euf_qa = alloc<u32>(euf_qcap) in sr
    let mut euf_qb = alloc<u32>(euf_qcap) in sr
    let mut euf_qk = alloc<u8>(euf_qcap) in sr
    let mut euf_qd1 = alloc<u32>(euf_qcap) in sr
    let mut euf_qd2 = alloc<u32>(euf_qcap) in sr
    let mut euf_path = alloc<u32>(max_enodes + 2usize) in sr
    let mut euf_lseen = alloc<u8>((max_sat_vars * 2usize) + 4usize) in sr

    let mut mk_mu = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut mk_eu = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut mk_sig = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut mk_diseq = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut mk_idl = alloc<usize>(max_sat_vars + 2usize) in sr
    let mut mk_lia = alloc<usize>(max_sat_vars + 2usize) in sr

    let mut idl_pi = alloc<i64>(max_avars) in sr
    let mut idl_head = alloc<u32>(max_avars) in sr
    let mut idl_esrc = alloc<u32>(max_idl_edges) in sr
    let mut idl_edst = alloc<u32>(max_idl_edges) in sr
    let mut idl_ew = alloc<i64>(max_idl_edges) in sr
    let mut idl_elit = alloc<u32>(max_idl_edges) in sr
    let mut idl_enext = alloc<u32>(max_idl_edges) in sr
    let mut idl_ecnt = alloc<usize>(1usize) in sr
    let mut idl_saved_n = alloc<u32>(max_avars + 2usize) in sr
    let mut idl_saved_pi = alloc<i64>(max_avars + 2usize) in sr
    let mut idl_touched = alloc<u8>(max_avars + 2usize) in sr
    let mut idl_in_q = alloc<u8>(max_avars + 2usize) in sr
    let mut idl_par_e = alloc<u32>(max_avars + 2usize) in sr
    let mut idl_ring = alloc<u32>(max_avars + 2usize) in sr

    let lia_cap_cols: usize = if is_cli { 128usize } else { 16usize }
    let lia_cap_rows: usize = if is_cli { 256usize } else { 24usize }
    let lia_cap_tot: usize = lia_cap_cols + lia_cap_rows
    let lia_tab_sz: usize = lia_cap_rows * lia_cap_cols
    let mut lia_basic = alloc<u32>(lia_cap_rows) in sr
    let mut lia_nonbasic = alloc<u32>(lia_cap_cols) in sr
    let mut lia_is_basic = alloc<u8>(lia_cap_tot) in sr
    let mut lia_var_pos = alloc<u32>(lia_cap_tot) in sr
    let mut lia_tab_n = alloc<i64>(lia_tab_sz) in sr
    let mut lia_tab_d = alloc<i64>(lia_tab_sz) in sr
    let mut lia_val_n = alloc<i64>(lia_cap_tot) in sr
    let mut lia_val_d = alloc<i64>(lia_cap_tot) in sr
    let mut lia_has_lo = alloc<u8>(lia_cap_tot) in sr
    let mut lia_lo_v = alloc<i64>(lia_cap_tot) in sr
    let mut lia_lo_l = alloc<u32>(lia_cap_tot) in sr
    let mut lia_has_hi = alloc<u8>(lia_cap_tot) in sr
    let mut lia_hi_v = alloc<i64>(lia_cap_tot) in sr
    let mut lia_hi_l = alloc<u32>(lia_cap_tot) in sr
    let lia_bt_cap: usize = if is_cli { 4096usize } else { 128usize }
    let mut lia_bt_var = alloc<u32>(lia_bt_cap) in sr
    let mut lia_bt_up = alloc<u8>(lia_bt_cap) in sr
    let mut lia_bt_ohas = alloc<u8>(lia_bt_cap) in sr
    let mut lia_bt_oval = alloc<i64>(lia_bt_cap) in sr
    let mut lia_bt_olit = alloc<u32>(lia_bt_cap) in sr
    let mut lia_bt_cnt = alloc<usize>(1usize) in sr
    let mut sat_lia_var = alloc<u32>(max_sat_vars) in sr

    let mut shared_e = alloc<u32>(max_enodes) in sr
    let mut rep_assigned = alloc<u8>(max_enodes) in sr
    let mut rep_val = alloc<i64>(max_enodes) in sr
    let mut next_u_id = alloc<i64>(max_sorts) in sr

    let base_q: usize = if batch_mode && n_blocks > 0usize { n_queries / n_blocks } else { 1usize }
    let rem_q: usize = if batch_mode && n_blocks > 0usize { n_queries % n_blocks } else { 0usize }
    let blk_lo: usize = if batch_mode { b_start } else { 0usize }
    let blk_hi: usize = if batch_mode { b_end } else { 1usize }

    for blk in blk_lo..blk_hi {
      let mut q_lo: usize = 0usize
      let mut q_hi: usize = 1usize
      if batch_mode {
        let extra_b: usize = if blk < rem_q { blk } else { rem_q }
        q_lo = blk * base_q + extra_b
        q_hi = q_lo + base_q + (if blk < rem_q { 1usize } else { 0usize })
      }
      let mut blk_dig: u64 = FNV_OFFSET

      for q_idx in q_lo..q_hi {
        let mut src_len: usize = in_src_len
        if batch_mode {
          qlen[0usize] = 0usize
          if toff.len() < 56usize || tlen.len() < 56usize { return ERR_CAPACITY }
          if !gen_bench_query(q_idx, tpl, toff, tlen, src, qlen) { return ERR_CAPACITY }
          src_len = qlen[0usize]
        }

        if par_stack.len() < 1usize || tail_stack.len() < 1usize { return ERR_CAPACITY }
        let prc: i32 = parse_sexprs(src, src_len, sx_kind, sx_off, sx_len, sx_next, sx_ival, par_stack, tail_stack, sx_cnt)
        if prc != OK { return prc }

        let mut n_sorts: usize = 2usize
        let mut n_syms: usize = 0usize
        let mut n_sym_args: usize = 0usize
        ast_cnt[0usize] = 0usize
        ast_arg_cnt[0usize] = 0usize
        let mut n_asserts: usize = 0usize
        let mut push_depth: usize = 0usize
        let mut has_model: bool = false
        m_uf_cnts[0usize] = 0usize
        m_uf_cnts[1usize] = 0usize

        let mut q_ver_cnt: u64 = 0u64
        let mut q_seq_hash: u64 = FNV_OFFSET

        // Iterate top-level commands (children of root node 0)
        let mut cmd: u32 = sx_off[0usize]
        while cmd != NONE_U32 {
      if sx_kind[cmd as usize] != SEXPR_LIST { return ERR_SYNTAX }
      let head: u32 = sx_off[cmd as usize]
      let nch: u32 = sx_len[cmd as usize]
      if head == NONE_U32 || nch == 0u32 || sx_kind[head as usize] != SEXPR_SYM {
        return ERR_SYNTAX
      }
      let hoff: usize = sx_off[head as usize] as usize
      let hlen: usize = sx_len[head as usize] as usize
      let hc0: u8 = if hoff < src.len() { src[hoff] } else { 0u8 }

      if hlen == 9usize && hc0 == 115u8 && eq9(src, hoff, hlen, 115u8, 101u8, 116u8, 45u8, 108u8, 111u8, 103u8, 105u8, 99u8) {
        if nch != 2u32 { return ERR_ARITY }
        let lnode: u32 = sx_next[head as usize]
        if sx_kind[lnode as usize] != SEXPR_SYM { return ERR_SYNTAX }
        if !is_supported_logic(src, sx_off[lnode as usize] as usize, sx_len[lnode as usize] as usize) {
          return ERR_UNSUPPORTED_LOGIC
        }
      } else if (hlen == 10usize && hc0 == 115u8 && eq_kw_set_option(src, hoff, hlen)) || (hlen == 8usize && hc0 == 115u8 && eq8(src, hoff, hlen, 115u8, 101u8, 116u8, 45u8, 105u8, 110u8, 102u8, 111u8)) {
        if nch < 2u32 || nch > 3u32 { return ERR_ARITY }
        let kwn: u32 = sx_next[head as usize]
        if sx_kind[kwn as usize] != SEXPR_KW { return ERR_SYNTAX }
      } else if hlen == 12usize && hc0 == 100u8 && eq_kw_declare_sort(src, hoff, hlen) {
        if nch != 3u32 { return ERR_ARITY }
        let snode: u32 = sx_next[head as usize]
        let anode: u32 = sx_next[snode as usize]
        if sx_kind[snode as usize] != SEXPR_SYM || sx_kind[anode as usize] != SEXPR_INT {
          return ERR_SYNTAX
        }
        if sx_ival[anode as usize] != 0i64 { return ERR_UNSUPPORTED_SORT }
        let so: u32 = sx_off[snode as usize]
        let sl: u32 = sx_len[snode as usize]
        if lookup_sort(src, so as usize, sl as usize, n_sorts, sort_off, sort_len) >= 0i32 {
          return ERR_DUP_SYMBOL
        }
        if n_sorts >= max_sorts { return ERR_CAPACITY }
        sort_off[n_sorts] = so
        sort_len[n_sorts] = sl
        n_sorts = n_sorts + 1usize
      } else if hlen == 13usize && hc0 == 100u8 && eq_kw_declare_const(src, hoff, hlen) {
        if nch != 3u32 { return ERR_ARITY }
        let nnode: u32 = sx_next[head as usize]
        let snode: u32 = sx_next[nnode as usize]
        if sx_kind[nnode as usize] != SEXPR_SYM { return ERR_SYNTAX }
        if sx_kind[snode as usize] != SEXPR_SYM { return ERR_UNSUPPORTED_SORT }
        let no: u32 = sx_off[nnode as usize]
        let nl: u32 = sx_len[nnode as usize]
        if lookup_sym(src, no as usize, nl as usize, n_syms, sym_off, sym_len) >= 0i32 {
          return ERR_DUP_SYMBOL
        }
        let sid: i32 = lookup_sort(src, sx_off[snode as usize] as usize, sx_len[snode as usize] as usize, n_sorts, sort_off, sort_len)
        if sid < 0i32 { return ERR_UNSUPPORTED_SORT }
        if n_syms >= max_syms { return ERR_CAPACITY }
        sym_off[n_syms] = no
        sym_len[n_syms] = nl
        sym_arity[n_syms] = 0u32
        sym_aoff[n_syms] = n_sym_args as u32
        sym_ret[n_syms] = sid as u32
        n_syms = n_syms + 1usize
      } else if hlen == 11usize && hc0 == 100u8 && eq_kw_declare_fun(src, hoff, hlen) {
        if nch != 4u32 { return ERR_ARITY }
        let nnode: u32 = sx_next[head as usize]
        let alist: u32 = sx_next[nnode as usize]
        let rnode: u32 = sx_next[alist as usize]
        if sx_kind[nnode as usize] != SEXPR_SYM || sx_kind[alist as usize] != SEXPR_LIST {
          return ERR_SYNTAX
        }
        if sx_kind[rnode as usize] != SEXPR_SYM { return ERR_UNSUPPORTED_SORT }
        let no: u32 = sx_off[nnode as usize]
        let nl: u32 = sx_len[nnode as usize]
        if lookup_sym(src, no as usize, nl as usize, n_syms, sym_off, sym_len) >= 0i32 {
          return ERR_DUP_SYMBOL
        }
        let rsid: i32 = lookup_sort(src, sx_off[rnode as usize] as usize, sx_len[rnode as usize] as usize, n_sorts, sort_off, sort_len)
        if rsid < 0i32 { return ERR_UNSUPPORTED_SORT }
        let ar: usize = sx_len[alist as usize] as usize
        if n_syms >= max_syms || n_sym_args + ar > max_sym_args { return ERR_CAPACITY }
        let ao: usize = n_sym_args
        let mut acur: u32 = sx_off[alist as usize]
        while acur != NONE_U32 {
          if sx_kind[acur as usize] != SEXPR_SYM { return ERR_UNSUPPORTED_SORT }
          let asid: i32 = lookup_sort(src, sx_off[acur as usize] as usize, sx_len[acur as usize] as usize, n_sorts, sort_off, sort_len)
          if asid < 0i32 { return ERR_UNSUPPORTED_SORT }
          sym_asorts[n_sym_args] = asid as u32
          n_sym_args = n_sym_args + 1usize
          acur = sx_next[acur as usize]
        }
        sym_off[n_syms] = no
        sym_len[n_syms] = nl
        sym_arity[n_syms] = ar as u32
        sym_aoff[n_syms] = ao as u32
        sym_ret[n_syms] = rsid as u32
        n_syms = n_syms + 1usize
      } else if hlen == 6usize && hc0 == 97u8 && eq6(src, hoff, hlen, 97u8, 115u8, 115u8, 101u8, 114u8, 116u8) {
        if nch != 2u32 { return ERR_ARITY }
        let tnode: u32 = sx_next[head as usize]
        let aid: i32 = elaborate_term(
          tnode, 0usize, src, sx_kind, sx_off, sx_len, sx_next, sx_ival,
          n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
          0usize, let_off, let_len, let_ast,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args, ast_cnt, ast_arg_cnt,
          ustk, 0usize
        )
        if aid < 0i32 { return aid }
        if ast_sort[aid as usize] != SORT_BOOL { return ERR_TYPE_MISMATCH }
        if n_asserts >= max_asserts { return ERR_CAPACITY }
        assert_ast[n_asserts] = aid as u32
        n_asserts = n_asserts + 1usize
        has_model = false
      } else if hlen == 4usize && hc0 == 112u8 && eq4(src, hoff, hlen, 112u8, 117u8, 115u8, 104u8) {
        let mut cnt: i64 = 1i64
        if nch == 2u32 {
          let cn: u32 = sx_next[head as usize]
          if sx_kind[cn as usize] != SEXPR_INT || sx_ival[cn as usize] < 0i64 { return ERR_SYNTAX }
          cnt = sx_ival[cn as usize]
        } else if nch != 1u32 {
          return ERR_ARITY
        }
        if push_depth + (cnt as usize) > push_cap { return ERR_CAPACITY }
        for _pi in 0usize..(cnt as usize) {
          ps_sorts[push_depth] = n_sorts
          ps_syms[push_depth] = n_syms
          ps_sargs[push_depth] = n_sym_args
          ps_asserts[push_depth] = n_asserts
          ps_ast[push_depth] = ast_cnt[0usize]
          ps_aargs[push_depth] = ast_arg_cnt[0usize]
          push_depth = push_depth + 1usize
        }
      } else if hlen == 3usize && hc0 == 112u8 && eq3(src, hoff, hlen, 112u8, 111u8, 112u8) {
        let mut cnt: i64 = 1i64
        if nch == 2u32 {
          let cn: u32 = sx_next[head as usize]
          if sx_kind[cn as usize] != SEXPR_INT || sx_ival[cn as usize] < 0i64 { return ERR_SYNTAX }
          cnt = sx_ival[cn as usize]
        } else if nch != 1u32 {
          return ERR_ARITY
        }
        if (cnt as usize) > push_depth { return ERR_STACK_UNDERFLOW }
        if cnt > 0i64 {
          push_depth = push_depth - (cnt as usize)
          n_sorts = ps_sorts[push_depth]
          n_syms = ps_syms[push_depth]
          n_sym_args = ps_sargs[push_depth]
          n_asserts = ps_asserts[push_depth]
          ast_cnt[0usize] = ps_ast[push_depth]
          ast_arg_cnt[0usize] = ps_aargs[push_depth]
          has_model = false
        }
      } else if hlen == 9usize && hc0 == 99u8 && eq9(src, hoff, hlen, 99u8, 104u8, 101u8, 99u8, 107u8, 45u8, 115u8, 97u8, 116u8) {
        if nch != 1u32 { return ERR_ARITY }
        // Reset lowering tables for this check-sat
        let ac: usize = ast_cnt[0usize]
        for i in 0usize..ac {
          ast_lit_memo[i] = NONE_U32
          ast_e_memo[i] = NONE_U32
        }
        // Sentinels: enode 0 = TRUE, enode 1 = FALSE
        e_kind[0usize] = 0u8; e_sort[0usize] = SORT_BOOL; e_sym[0usize] = NONE_U32; e_ival[0usize] = 1i64
        e_aoff[0usize] = 0u32; e_alen[0usize] = 0u32; e_avar[0usize] = NONE_U32; e_is_euf[0usize] = 1u8; e_is_arith[0usize] = 0u8
        e_kind[1usize] = 0u8; e_sort[1usize] = SORT_BOOL; e_sym[1usize] = NONE_U32; e_ival[1usize] = 0i64
        e_aoff[1usize] = 0u32; e_alen[1usize] = 0u32; e_avar[1usize] = NONE_U32; e_is_euf[1usize] = 1u8; e_is_arith[1usize] = 0u8
        ecnts[0usize] = 2usize
        ecnts[1usize] = 0usize
        ecnts[2usize] = 1usize // arith_var 0 reserved for ZERO

        // SAT var 0 reserved for fixed TRUE (lit 0=TRUE, lit 1=FALSE)
        vk[0usize] = VK_BOOL; vd1[0usize] = 0u32; vd2[0usize] = 0u32; vw[0usize] = 0i64
        vcnt[0usize] = 1usize
        lia_rcnts[0usize] = 0usize; lia_rcnts[1usize] = 0usize; lia_rcnts[2usize] = 0usize
        cnf_cnt[0usize] = 0usize; cnf_cnt[1usize] = 0usize

        let mut trivial_unsat: bool = false
        for ai in 0usize..n_asserts {
          let alit: i32 = lower_bool_ast(
            assert_ast[ai], 0usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
            ast_lit_memo, ast_e_memo, e_kind, e_sort, e_sym, e_ival, e_aoff, e_alen, e_args,
            e_avar, e_is_euf, e_is_arith, avar_to_e, ecnts,
            vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts,
            cl_off, cl_len, cl_lits, cnf_cnt, ustk, 0usize, lv_stk, lc_stk, lmeta, 0usize
          )
          if alit < 0i32 { return alit }
          if alit == 1i32 { trivial_unsat = true; break }
          if alit != 0i32 {
            let urc: i32 = add_cnf_unit(alit as u32, cl_off, cl_len, cl_lits, cnf_cnt)
            if urc != OK { return urc }
          }
        }

        let mut status: i32 = STATUS_UNSAT
        if !trivial_unsat {
          if t_confl.len() < 2usize || rep.len() < 2usize || idl_pi.len() < 1usize || out_e_val.len() < 2usize || learnt.len() < 2usize { return ERR_CAPACITY }
          status = dpll_t_solve(
            ecnts[0usize], ecnts[2usize], lia_rcnts[2usize] != 0usize, n_sorts,
            e_sort, e_sym, e_aoff, e_alen, e_args, e_avar, e_is_euf, e_is_arith, avar_to_e,
            vk, vd1, vd2, vw, vcnt, lia_roff, lia_rlen, lia_rvar, lia_rcoef, lia_rcnts[0usize],
            cl_off, cl_len, cl_lits, cnf_cnt,
            val, phase, level, reason, act, heap, hpos, d_hlen, var_inc,
            trail, trail_len, trail_lim, w_head, w_tail, ch_next, ch_len, ch_cid, ch_blk, ch_cnt,
            seen, learnt, t_confl, t_clen,
            rep, cls_head, cls_tail, cls_next, cls_size, use_head, use_tail, use_next, use_app,
            sig_head, sig_node, sig_bkt, sig_next, sig_cnt, exp_par, exp_kind, exp_d1, exp_d2,
            mu_big, mu_small, mu_ctail, mu_csize, mu_uhead, mu_utail,
            eu_node, eu_par, eu_kind, eu_d1, eu_d2, diseq_a, diseq_b, diseq_lit, euf_counts,
            euf_qa, euf_qb, euf_qk, euf_qd1, euf_qd2, euf_path, euf_lseen,
            mk_mu, mk_eu, mk_sig, mk_diseq, mk_idl, mk_lia,
            idl_pi, idl_head, idl_esrc, idl_edst, idl_ew, idl_elit, idl_enext, idl_ecnt,
            idl_saved_n, idl_saved_pi, idl_touched, idl_in_q, idl_par_e, idl_ring,
            lia_basic, lia_nonbasic, lia_is_basic, lia_var_pos, lia_tab_n, lia_tab_d,
            lia_val_n, lia_val_d, lia_has_lo, lia_lo_v, lia_lo_l, lia_has_hi, lia_hi_v, lia_hi_l,
            lia_bt_var, lia_bt_up, lia_bt_ohas, lia_bt_oval, lia_bt_olit, lia_bt_cnt, sat_lia_var,
            shared_e, rep_assigned, rep_val, next_u_id,
            out_e_val, out_sat_val, dpll_stats
          )
          if status < 0i32 { return status }
        }

        run_meta[3usize] = run_meta[3usize] + dpll_stats[0usize]
        q_seq_hash = fnv1a_u64(q_seq_hash, status as u64)
        run_meta[5usize] = status as u64

        if status == STATUS_SAT {
          // ALWAYS extract model and run completely independent original-AST verifier!
          let erc: i32 = extract_model_tables(
            n_syms, sym_arity, sym_ret,
            ecnts[0usize], e_kind, e_sym, e_aoff, e_alen, e_args, out_e_val,
            m_const_val, m_uf_sym, m_uf_aoff, m_uf_alen, m_uf_res, m_uf_avals, m_uf_cnts
          )
          if erc != OK { return erc }
          let vrc: i32 = verify_model_assertions(
            n_asserts, assert_ast, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
            m_const_val, m_uf_cnts[0usize], m_uf_sym, m_uf_aoff, m_uf_alen, m_uf_res, m_uf_avals,
            ver_estk, ver_err, ver_ovb
          )
          if vrc != OK { return vrc }
          has_model = true
          run_meta[0usize] = run_meta[0usize] + 1u64
          run_meta[2usize] = run_meta[2usize] + 1u64
          q_ver_cnt = q_ver_cnt + 1u64
          if emit_out {
            if !buf_push_bytes4(obuf, opos, 115u8, 97u8, 116u8, 10u8) { return ERR_CAPACITY }
            if mbuf.len() > 1usize {
              mpos[0usize] = 0usize
              let frc: i32 = format_model_smt2(
                src, n_sorts, sort_off, sort_len,
                n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
                m_const_val, m_uf_cnts[0usize], m_uf_sym, m_uf_aoff, m_uf_alen, m_uf_res, m_uf_avals,
                mbuf, mpos
              )
              if frc != OK { return frc }
            }
          }
        } else {
          has_model = false
          run_meta[1usize] = run_meta[1usize] + 1u64
          if emit_out {
            if !buf_push_bytes5(obuf, opos, 117u8, 110u8, 115u8, 97u8, 116u8) || !buf_push_byte(obuf, opos, 10u8) { return ERR_CAPACITY }
          }
        }
      } else if hlen == 9usize && hc0 == 103u8 && eq9(src, hoff, hlen, 103u8, 101u8, 116u8, 45u8, 109u8, 111u8, 100u8, 101u8, 108u8) {
        if nch != 1u32 { return ERR_ARITY }
        if !has_model { return ERR_NO_MODEL }
        if emit_out {
          let frc: i32 = format_model_smt2(
            src, n_sorts, sort_off, sort_len,
            n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
            m_const_val, m_uf_cnts[0usize], m_uf_sym, m_uf_aoff, m_uf_alen, m_uf_res, m_uf_avals,
            obuf, opos
          )
          if frc != OK { return frc }
        }
      } else if hlen == 4usize && hc0 == 101u8 && eq4(src, hoff, hlen, 101u8, 120u8, 105u8, 116u8) {
        if nch != 1u32 { return ERR_ARITY }
        break
      } else {
        return ERR_SYNTAX
      }

      cmd = sx_next[cmd as usize]
    }
    if batch_mode {
      let mut qd: u64 = FNV_OFFSET
      qd = fnv1a_u64(qd, q_idx as u64)
      qd = fnv1a_u64(qd, q_seq_hash)
      qd = fnv1a_u64(qd, q_ver_cnt)
      blk_dig = fnv1a_u64(blk_dig, qd)
    } else {
      run_meta[4usize] = q_seq_hash
    }
      } // end q_idx
      if batch_mode {
        let b_rel: usize = blk - blk_lo
        if b_rel < blk_digs.len() { blk_digs[b_rel] = blk_dig }
        if b_end - b_start == 1usize {
          run_meta[4usize] = blk_dig
        } else {
          run_meta[4usize] = fnv1a_u64(run_meta[4usize], blk_dig)
        }
      }
    } // end blk
    return OK
  }
}

fn run_smt_script(
  src: &mut [u8], src_len: usize,
  is_cli: bool, emit_out: bool,
  obuf: &mut [u8], opos: &mut [usize],
  mbuf: &mut [u8], mpos: &mut [usize],
  run_meta: &mut [u64]
) -> i32
  requires opos.len() >= 1usize && mpos.len() >= 1usize
{
  region dr0 {
    let dt = alloc<u8>(1usize) in dr0
    let d0 = alloc<usize>(1usize) in dr0
    let d1 = alloc<usize>(1usize) in dr0
    let mut bd0 = alloc<u64>(0usize) in dr0
    return run_smt_driver(false, 0usize, 1usize, 1usize, 1usize, dt, d0, d1, src, src_len, is_cli, emit_out, obuf, opos, mbuf, mpos, run_meta, bd0)
  }
}

// Standalone independent model checker: verifies msrc against active assertions in psrc.
fn check_model_buffers(
  psrc: &[u8], plen: usize,
  msrc: &[u8], mlen: usize,
  out_n_asserts: &mut [usize]
) -> i32 {
  let max_sx: usize = 32768usize
  let max_sorts: usize = 256usize
  let max_syms: usize = 2048usize
  let max_sym_args: usize = 8192usize
  let max_ast: usize = 32768usize
  let max_ast_args: usize = 65536usize
  let max_asserts: usize = 4096usize

  region cr {
    // 1. Parse & elaborate problem script psrc (respecting push/pop!)
    let mut sx_kind = alloc<u8>(max_sx) in cr
    let mut sx_off = alloc<u32>(max_sx) in cr
    let mut sx_len = alloc<u32>(max_sx) in cr
    let mut sx_next = alloc<u32>(max_sx) in cr
    let mut sx_ival = alloc<i64>(max_sx) in cr
    let mut sx_cnt = alloc<usize>(1usize) in cr
    let mut par_stack = alloc<u32>(MAX_PARSE_DEPTH) in cr
    let mut tail_stack = alloc<u32>(MAX_PARSE_DEPTH) in cr
    let prc: i32 = parse_sexprs(psrc, plen, sx_kind, sx_off, sx_len, sx_next, sx_ival, par_stack, tail_stack, sx_cnt)
    if prc != OK { return prc }

    let mut sort_off = alloc<u32>(max_sorts) in cr
    let mut sort_len = alloc<u32>(max_sorts) in cr
    let mut n_sorts: usize = 2usize
    let mut sym_off = alloc<u32>(max_syms) in cr
    let mut sym_len = alloc<u32>(max_syms) in cr
    let mut sym_arity = alloc<u32>(max_syms) in cr
    let mut sym_aoff = alloc<u32>(max_syms) in cr
    let mut sym_asorts = alloc<u32>(max_sym_args) in cr
    let mut sym_ret = alloc<u32>(max_syms) in cr
    let mut n_syms: usize = 0usize
    let mut n_sym_args: usize = 0usize

    let mut ast_kind = alloc<u8>(max_ast) in cr
    let mut ast_sort = alloc<u32>(max_ast) in cr
    let mut ast_sym = alloc<u32>(max_ast) in cr
    let mut ast_ival = alloc<i64>(max_ast) in cr
    let mut ast_aoff = alloc<u32>(max_ast) in cr
    let mut ast_alen = alloc<u32>(max_ast) in cr
    let mut ast_args = alloc<u32>(max_ast_args) in cr
    let mut ast_cnt = alloc<usize>(1usize) in cr
    let mut ast_arg_cnt = alloc<usize>(1usize) in cr
    ast_cnt[0usize] = 0usize
    ast_arg_cnt[0usize] = 0usize
    let mut assert_ast = alloc<u32>(max_asserts) in cr
    let mut n_asserts: usize = 0usize
    let mut let_off = alloc<u32>(MAX_LET_BINDINGS) in cr
    let mut let_len = alloc<u32>(MAX_LET_BINDINGS) in cr
    let mut let_ast = alloc<u32>(MAX_LET_BINDINGS) in cr
    let mut ustk = alloc<u32>(32768usize) in cr

    let mut ps_sorts = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut ps_syms = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut ps_sargs = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut ps_asserts = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut ps_ast = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut ps_aargs = alloc<usize>(MAX_PUSH_DEPTH) in cr
    let mut push_depth: usize = 0usize

    let mut cmd: u32 = sx_off[0usize]
    while cmd != NONE_U32 {
      let cmdu: usize = cmd as usize
      if cmdu >= sx_kind.len() || cmdu >= sx_off.len() || cmdu >= sx_len.len() || cmdu >= sx_next.len() { return ERR_CAPACITY }
      if sx_kind[cmdu] != SEXPR_LIST { return ERR_SYNTAX }
      let head: u32 = sx_off[cmdu]
      let nch: u32 = sx_len[cmdu]
      if head == NONE_U32 || nch == 0u32 { return ERR_SYNTAX }
      let headu: usize = head as usize
      if headu >= sx_kind.len() || headu >= sx_off.len() || headu >= sx_len.len() || headu >= sx_next.len() { return ERR_CAPACITY }
      if sx_kind[headu] != SEXPR_SYM { return ERR_SYNTAX }
      let hoff: usize = sx_off[headu] as usize
      let hlen: usize = sx_len[headu] as usize
      if slice_eq_str(psrc, hoff, hlen, "set-logic") {
        if nch != 2u32 { return ERR_ARITY }
        let ln: u32 = sx_next[headu]
        let lnu: usize = ln as usize
        if lnu >= sx_kind.len() || lnu >= sx_off.len() || lnu >= sx_len.len() { return ERR_CAPACITY }
        if sx_kind[lnu] != SEXPR_SYM { return ERR_SYNTAX }
        if !is_supported_logic(psrc, sx_off[lnu] as usize, sx_len[lnu] as usize) { return ERR_UNSUPPORTED_LOGIC }
      } else if slice_eq_str(psrc, hoff, hlen, "set-option") || slice_eq_str(psrc, hoff, hlen, "set-info") {
        if nch < 2u32 || nch > 3u32 { return ERR_ARITY }
      } else if slice_eq_str(psrc, hoff, hlen, "declare-sort") {
        if nch != 3u32 { return ERR_ARITY }
        let sn: u32 = sx_next[headu]
        let snu: usize = sn as usize
        if snu >= sx_next.len() || snu >= sx_kind.len() || snu >= sx_off.len() || snu >= sx_len.len() { return ERR_CAPACITY }
        let an: u32 = sx_next[snu]
        let anu: usize = an as usize
        if anu >= sx_kind.len() || anu >= sx_ival.len() { return ERR_CAPACITY }
        if sx_kind[snu] != SEXPR_SYM || sx_kind[anu] != SEXPR_INT || sx_ival[anu] != 0i64 {
          return ERR_UNSUPPORTED_SORT
        }
        if n_sorts >= max_sorts { return ERR_CAPACITY }
        sort_off[n_sorts] = sx_off[snu]; sort_len[n_sorts] = sx_len[snu]; n_sorts = n_sorts + 1usize
      } else if slice_eq_str(psrc, hoff, hlen, "declare-const") {
        if nch != 3u32 { return ERR_ARITY }
        let nn: u32 = sx_next[headu]
        let nnu: usize = nn as usize
        if nnu >= sx_next.len() || nnu >= sx_kind.len() || nnu >= sx_off.len() || nnu >= sx_len.len() { return ERR_CAPACITY }
        let sn: u32 = sx_next[nnu]
        let snu: usize = sn as usize
        if snu >= sx_kind.len() || snu >= sx_off.len() || snu >= sx_len.len() { return ERR_CAPACITY }
        if sx_kind[nnu] != SEXPR_SYM || sx_kind[snu] != SEXPR_SYM { return ERR_SYNTAX }
        let sid: i32 = lookup_sort(psrc, sx_off[snu] as usize, sx_len[snu] as usize, n_sorts, sort_off, sort_len)
        if sid < 0i32 { return ERR_UNSUPPORTED_SORT }
        if n_syms >= max_syms { return ERR_CAPACITY }
        sym_off[n_syms] = sx_off[nnu]; sym_len[n_syms] = sx_len[nnu]
        sym_arity[n_syms] = 0u32; sym_aoff[n_syms] = n_sym_args as u32; sym_ret[n_syms] = sid as u32
        n_syms = n_syms + 1usize
      } else if slice_eq_str(psrc, hoff, hlen, "declare-fun") {
        if nch != 4u32 { return ERR_ARITY }
        let nn: u32 = sx_next[headu]
        let nnu: usize = nn as usize
        if nnu >= sx_next.len() || nnu >= sx_kind.len() || nnu >= sx_off.len() || nnu >= sx_len.len() { return ERR_CAPACITY }
        let al: u32 = sx_next[nnu]
        let alu: usize = al as usize
        if alu >= sx_next.len() || alu >= sx_kind.len() || alu >= sx_len.len() || alu >= sx_off.len() { return ERR_CAPACITY }
        let rn: u32 = sx_next[alu]
        let rnu: usize = rn as usize
        if rnu >= sx_kind.len() || rnu >= sx_off.len() || rnu >= sx_len.len() { return ERR_CAPACITY }
        if sx_kind[nnu] != SEXPR_SYM || sx_kind[alu] != SEXPR_LIST || sx_kind[rnu] != SEXPR_SYM {
          return ERR_SYNTAX
        }
        let rsid: i32 = lookup_sort(psrc, sx_off[rnu] as usize, sx_len[rnu] as usize, n_sorts, sort_off, sort_len)
        if rsid < 0i32 { return ERR_UNSUPPORTED_SORT }
        let ar: usize = sx_len[alu] as usize
        if n_syms >= max_syms || n_sym_args + ar > max_sym_args { return ERR_CAPACITY }
        let ao: usize = n_sym_args
        let mut acur: u32 = sx_off[alu]
        while acur != NONE_U32 {
          let acuru: usize = acur as usize
          if acuru >= sx_kind.len() || acuru >= sx_off.len() || acuru >= sx_len.len() || acuru >= sx_next.len() { return ERR_CAPACITY }
          if sx_kind[acuru] != SEXPR_SYM { return ERR_UNSUPPORTED_SORT }
          let asid: i32 = lookup_sort(psrc, sx_off[acuru] as usize, sx_len[acuru] as usize, n_sorts, sort_off, sort_len)
          if asid < 0i32 { return ERR_UNSUPPORTED_SORT }
          if n_sym_args >= max_sym_args { return ERR_CAPACITY }
          sym_asorts[n_sym_args] = asid as u32; n_sym_args = n_sym_args + 1usize
          acur = sx_next[acuru]
        }
        sym_off[n_syms] = sx_off[nnu]; sym_len[n_syms] = sx_len[nnu]
        sym_arity[n_syms] = ar as u32; sym_aoff[n_syms] = ao as u32; sym_ret[n_syms] = rsid as u32
        n_syms = n_syms + 1usize
      } else if slice_eq_str(psrc, hoff, hlen, "assert") {
        if nch != 2u32 { return ERR_ARITY }
        let aid: i32 = elaborate_term(
          sx_next[headu], 0usize, psrc, sx_kind, sx_off, sx_len, sx_next, sx_ival,
          n_syms, sym_off, sym_len, sym_arity, sym_aoff, sym_asorts, sym_ret,
          0usize, let_off, let_len, let_ast,
          ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args, ast_cnt, ast_arg_cnt,
          ustk, 0usize
        )
        if aid < 0i32 { return aid }
        let aidu: usize = aid as usize
        if aidu >= ast_sort.len() { return ERR_CAPACITY }
        if ast_sort[aidu] != SORT_BOOL { return ERR_TYPE_MISMATCH }
        if n_asserts >= max_asserts { return ERR_CAPACITY }
        assert_ast[n_asserts] = aid as u32
        n_asserts = n_asserts + 1usize
      } else if slice_eq_str(psrc, hoff, hlen, "push") {
        let mut cnt: i64 = 1i64
        if nch == 2u32 {
          let argp: usize = sx_next[headu] as usize
          if argp >= sx_ival.len() { return ERR_CAPACITY }
          cnt = sx_ival[argp]
        }
        let cntu: usize = cnt as usize
        if push_depth + cntu > MAX_PUSH_DEPTH { return ERR_CAPACITY }
        for _pi in 0usize..cntu {
          ps_sorts[push_depth] = n_sorts; ps_syms[push_depth] = n_syms; ps_sargs[push_depth] = n_sym_args
          ps_asserts[push_depth] = n_asserts; ps_ast[push_depth] = ast_cnt[0usize]; ps_aargs[push_depth] = ast_arg_cnt[0usize]
          push_depth = push_depth + 1usize
        }
      } else if slice_eq_str(psrc, hoff, hlen, "pop") {
        let mut cnt: i64 = 1i64
        if nch == 2u32 {
          let argp: usize = sx_next[headu] as usize
          if argp >= sx_ival.len() { return ERR_CAPACITY }
          cnt = sx_ival[argp]
        }
        let cntu: usize = cnt as usize
        if cntu > push_depth { return ERR_STACK_UNDERFLOW }
        if cnt > 0i64 {
          push_depth = push_depth - cntu
          n_sorts = ps_sorts[push_depth]; n_syms = ps_syms[push_depth]; n_sym_args = ps_sargs[push_depth]
          n_asserts = ps_asserts[push_depth]; ast_cnt[0usize] = ps_ast[push_depth]; ast_arg_cnt[0usize] = ps_aargs[push_depth]
        }
      } else if slice_eq_str(psrc, hoff, hlen, "check-sat") || slice_eq_str(psrc, hoff, hlen, "get-model") {
        // ignored in check-model
      } else if slice_eq_str(psrc, hoff, hlen, "exit") {
        break
      } else {
        return ERR_SYNTAX
      }
      cmd = sx_next[cmdu]
    }

    // 2. Parse model S-expression msrc: (model (define-fun ...) ...)
    let mut msx_kind = alloc<u8>(max_sx) in cr
    let mut msx_off = alloc<u32>(max_sx) in cr
    let mut msx_len = alloc<u32>(max_sx) in cr
    let mut msx_next = alloc<u32>(max_sx) in cr
    let mut msx_ival = alloc<i64>(max_sx) in cr
    let mut msx_cnt = alloc<usize>(1usize) in cr
    let mrc: i32 = parse_sexprs(msrc, mlen, msx_kind, msx_off, msx_len, msx_next, msx_ival, par_stack, tail_stack, msx_cnt)
    if mrc != OK {
      if mrc == ERR_NUL_BYTE { return ERR_NUL_BYTE }
      return ERR_MODEL_SYNTAX
    }

    let mroot: u32 = msx_off[0usize]
    if mroot == NONE_U32 { return ERR_MODEL_SYNTAX }
    let mrootu: usize = mroot as usize
    if mrootu >= msx_next.len() || mrootu >= msx_kind.len() || mrootu >= msx_off.len() { return ERR_CAPACITY }
    if msx_next[mrootu] != NONE_U32 || msx_kind[mrootu] != SEXPR_LIST {
      return ERR_MODEL_SYNTAX
    }
    let mhead: u32 = msx_off[mrootu]
    if mhead == NONE_U32 { return ERR_MODEL_SYNTAX }
    let mheadu: usize = mhead as usize
    if mheadu >= msx_kind.len() || mheadu >= msx_off.len() || mheadu >= msx_len.len() || mheadu >= msx_next.len() { return ERR_CAPACITY }
    if msx_kind[mheadu] != SEXPR_SYM { return ERR_MODEL_SYNTAX }
    if !slice_eq_str(msrc, msx_off[mheadu] as usize, msx_len[mheadu] as usize, "model") {
      return ERR_MODEL_SYNTAX
    }

    let mut def_body = alloc<u32>(max_syms) in cr
    let mut def_poff = alloc<u32>(max_syms) in cr
    let mut def_plen = alloc<u32>(max_syms) in cr
    let mut def_p_off = alloc<u32>(max_sym_args) in cr
    let mut def_p_len = alloc<u32>(max_sym_args) in cr
    let mut def_pcnt: usize = 0usize
    if n_syms > max_syms { return ERR_CAPACITY }
    for i in 0usize..n_syms { def_body[i] = NONE_U32 }

    let mut df: u32 = msx_next[mheadu]
    while df != NONE_U32 {
      let dfu: usize = df as usize
      if dfu >= msx_kind.len() || dfu >= msx_len.len() || dfu >= msx_off.len() || dfu >= msx_next.len() { return ERR_CAPACITY }
      if msx_kind[dfu] != SEXPR_LIST || msx_len[dfu] != 5u32 { return ERR_MODEL_SYNTAX }
      let dh: u32 = msx_off[dfu]
      let dhu: usize = dh as usize
      if dhu >= msx_next.len() || dhu >= msx_kind.len() || dhu >= msx_off.len() || dhu >= msx_len.len() { return ERR_CAPACITY }
      let dn: u32 = msx_next[dhu]
      let dnu: usize = dn as usize
      if dnu >= msx_next.len() || dnu >= msx_kind.len() || dnu >= msx_off.len() || dnu >= msx_len.len() { return ERR_CAPACITY }
      let dp: u32 = msx_next[dnu]
      let dpu: usize = dp as usize
      if dpu >= msx_next.len() || dpu >= msx_kind.len() || dpu >= msx_len.len() || dpu >= msx_off.len() { return ERR_CAPACITY }
      let dr: u32 = msx_next[dpu]
      let dru: usize = dr as usize
      if dru >= msx_next.len() || dru >= msx_kind.len() || dru >= msx_off.len() || dru >= msx_len.len() { return ERR_CAPACITY }
      let db: u32 = msx_next[dru]
      if msx_kind[dhu] != SEXPR_SYM || !slice_eq_str(msrc, msx_off[dhu] as usize, msx_len[dhu] as usize, "define-fun") {
        return ERR_MODEL_SYNTAX
      }
      if msx_kind[dnu] != SEXPR_SYM || msx_kind[dpu] != SEXPR_LIST || msx_kind[dru] != SEXPR_SYM {
        return ERR_MODEL_SYNTAX
      }
      // Match symbol against problem's declared symbols
      let mut fid: i32 = -1i32
      let dno: usize = msx_off[dnu] as usize
      let dnl: usize = msx_len[dnu] as usize
      for s in 0usize..n_syms {
        if slices_eq(msrc, dno, dnl, psrc, sym_off[s] as usize, sym_len[s] as usize) {
          fid = s as i32
          break
        }
      }
      if fid < 0i32 { return ERR_BAD_MODEL }
      let fu: usize = fid as usize
      if fu >= sym_arity.len() || fu >= sym_ret.len() || fu >= sym_aoff.len() || fu >= def_body.len() || fu >= def_poff.len() || fu >= def_plen.len() { return ERR_CAPACITY }
      let n_p: usize = msx_len[dpu] as usize
      if n_p != (sym_arity[fu] as usize) { return ERR_BAD_MODEL }
      // Check return sort name
      let r_ret: u32 = sym_ret[fu]
      let r_ok: bool = if r_ret == SORT_BOOL {
        slice_eq_str(msrc, msx_off[dru] as usize, msx_len[dru] as usize, "Bool")
      } else if r_ret == SORT_INT {
        slice_eq_str(msrc, msx_off[dru] as usize, msx_len[dru] as usize, "Int")
      } else {
        let r_retu: usize = r_ret as usize
        if r_retu >= sort_off.len() || r_retu >= sort_len.len() { return ERR_CAPACITY }
        slices_eq(msrc, msx_off[dru] as usize, msx_len[dru] as usize,
          psrc, sort_off[r_retu] as usize, sort_len[r_retu] as usize)
      }
      if !r_ok { return ERR_BAD_MODEL }

      let p_start: usize = def_pcnt
      let sao: usize = sym_aoff[fu] as usize
      let mut pcur: u32 = msx_off[dpu]
      let mut pi: usize = 0usize
      while pcur != NONE_U32 {
        let pcuru: usize = pcur as usize
        if pcuru >= msx_kind.len() || pcuru >= msx_len.len() || pcuru >= msx_off.len() || pcuru >= msx_next.len() { return ERR_CAPACITY }
        if msx_kind[pcuru] != SEXPR_LIST || msx_len[pcuru] != 2u32 { return ERR_MODEL_SYNTAX }
        let pn: u32 = msx_off[pcuru]
        let pnu: usize = pn as usize
        if pnu >= msx_next.len() || pnu >= msx_kind.len() || pnu >= msx_off.len() || pnu >= msx_len.len() { return ERR_CAPACITY }
        let ps: u32 = msx_next[pnu]
        let psu: usize = ps as usize
        if psu >= msx_kind.len() || psu >= msx_off.len() || psu >= msx_len.len() { return ERR_CAPACITY }
        if msx_kind[pnu] != SEXPR_SYM || msx_kind[psu] != SEXPR_SYM { return ERR_MODEL_SYNTAX }
        let saopi: usize = sao + pi
        if saopi >= sym_asorts.len() { return ERR_CAPACITY }
        let want_s: u32 = sym_asorts[saopi]
        let ps_ok: bool = if want_s == SORT_BOOL {
          slice_eq_str(msrc, msx_off[psu] as usize, msx_len[psu] as usize, "Bool")
        } else if want_s == SORT_INT {
          slice_eq_str(msrc, msx_off[psu] as usize, msx_len[psu] as usize, "Int")
        } else {
          let wsu: usize = want_s as usize
          if wsu >= sort_off.len() || wsu >= sort_len.len() { return ERR_CAPACITY }
          slices_eq(msrc, msx_off[psu] as usize, msx_len[psu] as usize,
            psrc, sort_off[wsu] as usize, sort_len[wsu] as usize)
        }
        if !ps_ok { return ERR_BAD_MODEL }
        if def_pcnt >= max_sym_args { return ERR_CAPACITY }
        def_p_off[def_pcnt] = msx_off[pnu]
        def_p_len[def_pcnt] = msx_len[pnu]
        def_pcnt = def_pcnt + 1usize
        pi = pi + 1usize
        pcur = msx_next[pcuru]
      }
      def_body[fu] = db
      def_poff[fu] = p_start as u32
      def_plen[fu] = n_p as u32
      df = msx_next[dfu]
    }

    // 3. Evaluate EVERY active original assertion over the external model!
    let mut rv = alloc<i64>(1usize) in cr
    if n_asserts > assert_ast.len() { return ERR_CAPACITY }
    for i in 0usize..n_asserts {
      let rc: i32 = eval_ast_external_model(
        assert_ast[i], 0usize, ast_kind, ast_sort, ast_sym, ast_ival, ast_aoff, ast_alen, ast_args,
        psrc, sort_off, sort_len, sym_ret, sym_aoff, sym_asorts,
        msrc, msx_kind, msx_off, msx_len, msx_next, msx_ival,
        def_body, def_poff, def_plen, def_p_off, def_p_len, rv
      )
      if rc != OK { return rc }
      if rv[0usize] == 0i64 { return ERR_BAD_MODEL }
    }
    if out_n_asserts.len() < 1usize { return ERR_CAPACITY }
    out_n_asserts[0usize] = n_asserts
    return OK
  }
}

// ============================================================================
// 11. Deterministic 8-Family SMT-LIB 2.6 Benchmark Suite (20,000+ Queries)
// ============================================================================

const TPL_COUNT: usize = 56usize

fn init_bench_templates(tpl: &mut [u8], toff: &mut [usize], tlen: &mut [usize]) -> () {
  let raw: str = "(set-logic QF_UF)(declare-sort U 0)(declare-fun f (U) U)\n(declare-const x0 U)(declare-const x1 U)(declare-const x2 U)(declare-const x3 U)(declare-const x4 U)\n(declare-const y0 U)(declare-const y1 U)(declare-const y2 U)(declare-const y3 U)\n(declare-const z0 U)(declare-const z1 U)(declare-const z2 U)(declare-const z3 U)\n(assert (or (and (= x0 y0) (= y0 x1)) (and (= x0 z0) (= z0 x1))))(assert (or (and (= x1 y1) (= y1 x2)) (and (= x1 z1) (= z1 x2))))(assert (or (and (= x2 y2) (= y2 x3)) (and (= x2 z2) (= z2 x3))))(assert (or (and (= x3 y3) (= y3 x4)) (and (= x3 z3) (= z3 x4))))\n(assert (or (and (= x0 z0) (= z0 x1)) (and (= x0 y0) (= y0 x1))))(assert (or (and (= x1 z1) (= z1 x2)) (and (= x1 y1) (= y1 x2))))(assert (or (and (= x2 z2) (= z2 x3)) (and (= x2 y2) (= y2 x3))))(assert (or (and (= x3 z3) (= z3 x4)) (and (= x3 y3) (= y3 x4))))\n(assert (not (= (f (f x0)) (f (f x4)))))(check-sat)\n(set-logic QF_UF)(declare-sort U 0)(declare-const a U)(declare-const b U)(declare-const c U)(declare-const d U)\n(declare-fun f (U) U)(declare-fun p (U) Bool)(assert (distinct a b c))(assert (or (= d a) (= d b)))\n(assert (ite (p a) (= (f d) c) (= (f d) a)))(assert (or (p a) (not (= (f b) c))))(check-sat)\n(assert (=> (p b) (= (f d) b)))(assert (ite (= d a) (p b) (not (p a))))(check-sat)\n(assert (= (f c) (ite (= d a) b a)))(assert (xor (p a) (p b)))(check-sat)\n(set-logic QF_IDL)(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)(declare-const x3 Int)(declare-const x4 Int)(assert (or (and (<= (- x1 x0) \n) (<= (- x2 x1) \n)) (and (<= (- x3 x0) \n) (<= (- x2 x3) \n))))(assert (<= (- x4 x2) \n))(assert (<= (- x0 x4) \n))(check-sat)\n(set-logic QF_IDL)(declare-const t0 Int)(declare-const t1 Int)(declare-const t2 Int)(declare-const t3 Int)(assert (and (<= 0 t0) (<= 0 t1) (<= 0 t2) (<= 0 t3) (<= t0 30) (<= t1 30) (<= t2 30) (<= t3 30)))(assert (<= (- t0 t1) \n))(assert (<= (- t2 t3) \n))(assert (or (<= (- t1 t2) \n) (<= (- t2 t1) \n)))(assert (or (<= (- t0 t3) \n) (<= (- t3 t0) \n)))(check-sat)\n(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-const z Int)(declare-fun f (Int) Int)(assert (<= (- x y) \n))(assert (<= (- y z) \n))(assert (<= (- z x) 0))(assert (not (= (f x) (f z))))(check-sat)\n(set-logic QF_UFIDL)(declare-const a Int)(declare-const b Int)(declare-const c Int)(declare-fun f (Int) Int)(assert (or (= a b) (= a c)))(assert (= c b))(assert (< (f a) (f b)))(check-sat)\n(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-const z Int)(declare-fun f (Int) Int)(assert (let ((d (- y x))) (and (>= d 0) (<= d \n))))(assert (>= x 0))(assert (<= z (+ y 3)))(assert (not (= (f x) (f y))))(assert (= (f z) (+ (f x) 1)))(check-sat)\n(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-fun g (Int) Int)(assert (<= x (+ y \n)))(assert (<= 0 x))(check-sat)(push 1)(assert (> x (+ y \n)))(check-sat)(pop 1)(assert (not (= (g x) (g y))))(check-sat)\n(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 2 y)) \n(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (and (= (+ (* 2 x) (* 3 y)) 1) (>= x 0) (<= x 0) (>= y 0) (<= y 1)))(check-sat)\n(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 3 y)) \n))(assert (>= x 0))(assert (>= y 0))(assert (<= x \n))(assert (<= y \n))(check-sat)\n))(check-sat)\n!\"#$%'\n!\"#$&'\n()*\n()+\n(),\n-K.L/M0N1O2V3\n4Q5R6S7T8U9V:\n;K<R=\n>\n?K@\nAKBLC\nDKJ\nE\nFKGLHMI"
  let n: usize = raw.len()
  let mut idx: usize = 0usize
  let mut start: usize = 0usize
  let mut out_p: usize = 0usize
  for i in 0usize..n {
    let c: u8 = str_byte(raw, i)
    if c == 10u8 {
      toff[idx] = start
      tlen[idx] = out_p - start
      idx = idx + 1usize
      start = out_p
    } else {
      tpl[out_p] = c
      out_p = out_p + 1usize
    }
  }
  if idx < TPL_COUNT {
    toff[idx] = start
    tlen[idx] = out_p - start
  }
}

fn sm64_step(x: u64) -> u64 {
  let mut z: u64 = x
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  return z ^ (z >> 31u64)
}

fn emit_bench_ops(
  op_idx: usize, n0: i64, n1: i64, n2: i64, n3: i64, n4: i64, n5: i64,
  tpl: &[u8], toff: &[usize], tlen: &[usize],
  buf: &mut [u8], out_len: &mut [usize]
) -> bool
  requires out_len.len() >= 1usize && op_idx < toff.len() && op_idx < tlen.len()
{
  let o: usize = toff[op_idx]
  let n: usize = tlen[op_idx]
  for i in 0usize..n {
    let b: usize = (tpl[o + i] as usize) - 33usize
    if b < 42usize {
      if b >= toff.len() || b >= tlen.len() { return false }
      if !buf_push_slice(buf, out_len, tpl, toff[b], tlen[b]) { return false }
    } else {
      let smt: bool = b >= 48usize
      let ni: usize = if smt { b - 48usize } else { b - 42usize }
      let v: i64 = if ni == 0usize { n0 } else if ni == 1usize { n1 } else if ni == 2usize { n2 } else if ni == 3usize { n3 } else if ni == 4usize { n4 } else { n5 }
      if smt {
        if !buf_push_smt_i64(buf, out_len, v) { return false }
      } else {
        if !buf_push_i64(buf, out_len, v) { return false }
      }
    }
  }
  return true
}

fn gen_bench_query(
  q: usize, tpl: &[u8], toff: &[usize], tlen: &[usize],
  buf: &mut [u8], out_len: &mut [usize]
) -> bool
  requires out_len.len() >= 1usize && toff.len() >= 56usize && tlen.len() >= 56usize
{
  out_len[0usize] = 0usize
  let fam: usize = q % 8usize
  let s0: u64 = 20261225u64 + ((q as u64) * 1000003u64)
  let s1: u64 = s0 + 11400714819323198485u64
  let r1: u64 = sm64_step(s1)
  let s2: u64 = wrapping_add(s1, 11400714819323198485u64)
  let r2: u64 = sm64_step(s2)
  let s3: u64 = s2 + 11400714819323198485u64
  let r3: u64 = sm64_step(s3)

  if fam == 0usize {
    let op0: usize = if (r1 & 1u64) == 0u64 { 42usize } else { 43usize }
    if op0 >= toff.len() || op0 >= tlen.len() { return false }
    return emit_bench_ops(op0, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  if fam == 1usize {
    let mode: u64 = r1 % 3u64
    let op1: usize = if mode == 0u64 { 44usize } else if mode == 1u64 { 45usize } else { 46usize }
    if op1 >= toff.len() || op1 >= tlen.len() { return false }
    return emit_bench_ops(op1, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  if fam == 2usize {
    let w0: i64 = 1i64 + ((r1 % 5u64) as i64)
    let w1: i64 = 1i64 + ((r2 % 5u64) as i64)
    let w2: i64 = 1i64 + ((r3 % 5u64) as i64)
    return emit_bench_ops(47usize, w0, w1, w0, w1, w2, 0i64 - (w0 + w1 + w2 + 1i64), tpl, toff, tlen, buf, out_len)
  }
  if fam == 3usize {
    let d0: i64 = 0i64 - (2i64 + ((r1 % 4u64) as i64))
    let d1: i64 = 0i64 - (2i64 + ((r2 % 4u64) as i64))
    let d2: i64 = 0i64 - (2i64 + ((r3 % 4u64) as i64))
    return emit_bench_ops(48usize, d0, d2, d1, d2, d0, d1, tpl, toff, tlen, buf, out_len)
  }
  if fam == 4usize {
    if (q / 8usize) % 2usize == 0usize {
      let k: i64 = 1i64 + ((r1 % 7u64) as i64)
      return emit_bench_ops(49usize, k, 0i64 - k, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
    }
    return emit_bench_ops(50usize, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  if fam == 5usize {
    return emit_bench_ops(51usize, 2i64 + ((r1 % 8u64) as i64), 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  if fam == 6usize {
    let k: i64 = 1i64 + ((r1 % 9u64) as i64)
    return emit_bench_ops(52usize, k, k, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  if (q / 8usize) % 2usize == 0usize {
    if (q / 16usize) % 2usize == 0usize {
      return emit_bench_ops(53usize, 3i64 + 2i64 * ((r1 % 10u64) as i64), 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
    }
    return emit_bench_ops(54usize, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
  }
  let a: i64 = 1i64 + ((r1 % 4u64) as i64)
  let b: i64 = 1i64 + ((r2 % 4u64) as i64)
  return emit_bench_ops(55usize, 2i64 * a + 3i64 * b, a + 2i64, b + 2i64, 0i64, 0i64, 0i64, tpl, toff, tlen, buf, out_len)
}

fn cmd_bench(n_queries: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut tpl = alloc<u8>(8192usize) in br
    let mut toff = alloc<usize>(TPL_COUNT) in br
    let mut tlen = alloc<usize>(TPL_COUNT) in br
    init_bench_templates(tpl, toff, tlen)

    let n_blocks: usize = if n_queries < 256usize { n_queries } else { 256usize }
    let b_alloc: usize = if jobs > 1usize && !(n_blocks == 256usize && jobs >= 15usize) { n_blocks } else { 0usize }
    let mut b_sat = alloc<u64>(b_alloc) in br
    let mut b_unsat = alloc<u64>(b_alloc) in br
    let mut b_ver = alloc<u64>(b_alloc) in br
    let mut b_confl = alloc<u64>(b_alloc) in br
    let mut b_dig = alloc<u64>(b_alloc) in br
    let mut b_rc = alloc<i32>(b_alloc) in br

    let mut tot_sat: u64 = 0u64
    let mut tot_unsat: u64 = 0u64
    let mut tot_ver: u64 = 0u64
    let mut tot_confl: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut qbuf = alloc<u8>(1024usize) in br
      let mut obuf = alloc<u8>(4usize) in br
      let mut opos = alloc<usize>(1usize) in br
      let mut mbuf = alloc<u8>(1usize) in br
      let mut mpos = alloc<usize>(1usize) in br
      let mut rmeta = alloc<u64>(6usize) in br
      let mut bd_empty = alloc<u64>(0usize) in br
      let rc: i32 = run_smt_driver(true, 0usize, n_blocks, n_blocks, n_queries, tpl, toff, tlen, qbuf, 0usize, false, false, obuf, opos, mbuf, mpos, rmeta, bd_empty)
      if rc != OK {
        stderr_str("phase_smt bench error: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      tot_sat = rmeta[0usize]
      tot_unsat = rmeta[1usize]
      tot_ver = rmeta[2usize]
      tot_confl = rmeta[3usize]
      digest = rmeta[4usize]
    } else if n_blocks == 256usize && jobs >= 15usize {
      let nw: usize = 64usize
      let mut w_sat = alloc<u64>(nw) in br
      let mut w_unsat = alloc<u64>(nw) in br
      let mut w_ver = alloc<u64>(nw) in br
      let mut w_confl = alloc<u64>(nw) in br
      let mut w_rc = alloc<i32>(nw) in br
      let mut bd0 = alloc<u64>(nw) in br
      let mut bd1 = alloc<u64>(nw) in br
      let mut bd2 = alloc<u64>(nw) in br
      let mut bd3 = alloc<u64>(nw) in br
      #tile(64)
      par for w in 0usize..nw {
        region loc {
          let b_lo: usize = w * 4usize
          let mut qbuf = alloc<u8>(1024usize) in loc
          let mut obuf = alloc<u8>(4usize) in loc
          let mut opos = alloc<usize>(1usize) in loc
          let mut mbuf = alloc<u8>(1usize) in loc
          let mut mpos = alloc<usize>(1usize) in loc
          let mut rmeta = alloc<u64>(6usize) in loc
          let mut ldig = alloc<u64>(4usize) in loc
          let rc: i32 = run_smt_driver(true, b_lo, b_lo + 4usize, n_blocks, n_queries, tpl, toff, tlen, qbuf, 0usize, false, false, obuf, opos, mbuf, mpos, rmeta, ldig)
          w_sat[w] = rmeta[0usize]
          w_unsat[w] = rmeta[1usize]
          w_ver[w] = rmeta[2usize]
          w_confl[w] = rmeta[3usize]
          w_rc[w] = rc
          bd0[w] = ldig[0usize]
          bd1[w] = ldig[1usize]
          bd2[w] = ldig[2usize]
          bd3[w] = ldig[3usize]
        }
      }
      for w in 0usize..nw {
        if w_rc[w] != OK {
          stderr_str("phase_smt bench error: "); stderr_str(err_name(w_rc[w])); stderr_str("\n")
          return 1i32
        }
        tot_sat = tot_sat + w_sat[w]
        tot_unsat = tot_unsat + w_unsat[w]
        tot_ver = tot_ver + w_ver[w]
        tot_confl = tot_confl + w_confl[w]
        digest = fnv1a_u64(digest, bd0[w])
        digest = fnv1a_u64(digest, bd1[w])
        digest = fnv1a_u64(digest, bd2[w])
        digest = fnv1a_u64(digest, bd3[w])
      }
    } else {
      par for blk in 0usize..n_blocks {
        region loc {
          let mut qbuf = alloc<u8>(1024usize) in loc
          let mut obuf = alloc<u8>(4usize) in loc
          let mut opos = alloc<usize>(1usize) in loc
          let mut mbuf = alloc<u8>(1usize) in loc
          let mut mpos = alloc<usize>(1usize) in loc
          let mut rmeta = alloc<u64>(6usize) in loc
          let mut bd_empty = alloc<u64>(0usize) in loc
          let rc: i32 = run_smt_driver(true, blk, blk + 1usize, n_blocks, n_queries, tpl, toff, tlen, qbuf, 0usize, false, false, obuf, opos, mbuf, mpos, rmeta, bd_empty)
          b_sat[blk] = rmeta[0usize]
          b_unsat[blk] = rmeta[1usize]
          b_ver[blk] = rmeta[2usize]
          b_confl[blk] = rmeta[3usize]
          b_dig[blk] = rmeta[4usize]
          b_rc[blk] = rc
        }
      }
    }
    let t1: u64 = now_ns()

    if jobs > 1usize && !(jobs >= 15usize && n_blocks <= jobs * 18usize) {
      for blk in 0usize..n_blocks {
        if b_rc[blk] != OK {
          stderr_str("phase_smt bench error: "); stderr_str(err_name(b_rc[blk])); stderr_str("\n")
          return 1i32
        }
        tot_sat = tot_sat + b_sat[blk]
        tot_unsat = tot_unsat + b_unsat[blk]
        tot_ver = tot_ver + b_ver[blk]
        tot_confl = tot_confl + b_confl[blk]
        digest = fnv1a_u64(digest, b_dig[blk])
      }
    }

    let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let qps: f64 = if ms > 0.0f64 { ((n_queries as f64) / ms) * 1000.0f64 } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_smt bench")
    stdout_esc(color, "[0m")
    stdout_str(" queries="); stdout_u64(n_queries as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" sat="); stdout_u64(tot_sat)
    stdout_str(" unsat="); stdout_u64(tot_unsat)
    stdout_str(" models_verified="); stdout_u64(tot_ver)
    stdout_str(" conflicts="); stdout_u64(tot_confl)
    stdout_str(" inner_ms="); stdout_f64_2(ms)
    stdout_str(" queries_per_sec="); stdout_u64(qps as u64)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 12. Built-in 27-Case Spec, Theory Combination & Adversarial Selftest
// ============================================================================

fn test_smt_err_batch(batch: str, e0: i32, e1: i32, e2: i32, e3: i32, e4: i32, out_meta: &mut [u64]) -> bool {
  let n: usize = batch.len()
  region tr {
    let mut sb = alloc<u8>(512usize) in tr
    let mut ob = alloc<u8>(16usize) in tr
    let mut op = alloc<usize>(1usize) in tr
    let mut mb = alloc<u8>(16usize) in tr
    let mut mp = alloc<usize>(1usize) in tr
    let mut slen: usize = 0usize
    let mut idx: usize = 0usize
    let mut ok: bool = true
    for i in 0usize..(n + 1usize) {
      let at_end: bool = i == n
      let c: u8 = if at_end { 10u8 } else { str_byte(batch, i) }
      if c == 10u8 {
        op[0usize] = 0usize; mp[0usize] = 0usize
        let want: i32 = if idx == 0usize { e0 } else if idx == 1usize { e1 } else if idx == 2usize { e2 } else if idx == 3usize { e3 } else { e4 }
        if run_smt_script(sb, slen, false, false, ob, op, mb, mp, out_meta) != want { ok = false }
        slen = 0usize
        idx = idx + 1usize
      } else {
        if slen >= 512usize { return false }
        sb[slen] = c
        slen = slen + 1usize
      }
    }
    return ok
  }
}

fn test_smt_str(s: str, want_rc: i32, want_sat: u64, want_unsat: u64, out_meta: &mut [u64]) -> bool {
  region tr {
    let n: usize = s.len()
    let mut buf = alloc<u8>(n + 4usize) in tr
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    let mut obuf = alloc<u8>(8192usize) in tr
    let mut opos = alloc<usize>(1usize) in tr
    let mut mbuf = alloc<u8>(8192usize) in tr
    let mut mpos = alloc<usize>(1usize) in tr
    opos[0usize] = 0usize; mpos[0usize] = 0usize
    let rc: i32 = run_smt_script(buf, n, false, true, obuf, opos, mbuf, mpos, out_meta)
    if rc != want_rc { return false }
    if want_rc != OK { return true }
    if out_meta[0usize] != want_sat || out_meta[1usize] != want_unsat { return false }
    if out_meta[2usize] != want_sat { return false }
    // For SAT cases with a formatted model, ALSO cross-verify via standalone check_model_buffers!
    if want_sat > 0u64 && mpos[0usize] > 0usize && out_meta[5usize] == (STATUS_SAT as u64) {
      let mut na = alloc<usize>(1usize) in tr
      let crc: i32 = check_model_buffers(buf, n, mbuf, mpos[0usize], na)
      if crc != OK { return false }
    }
    return true
  }
}

fn test_check_model_str(prob: str, modl: str, want_rc: i32) -> bool {
  region tr {
    let pn: usize = prob.len()
    let mn: usize = modl.len()
    let mut pbuf = alloc<u8>(pn + 4usize) in tr
    let mut mbuf = alloc<u8>(mn + 4usize) in tr
    for i in 0usize..pn { pbuf[i] = str_byte(prob, i) }
    for i in 0usize..mn { mbuf[i] = str_byte(modl, i) }
    let mut na = alloc<usize>(1usize) in tr
    let rc: i32 = check_model_buffers(pbuf, pn, mbuf, mn, na)
    return rc == want_rc
  }
}

fn record_case(
  cid: u64, name: str, ok: bool, tag: u64,
  pass_cnt: &mut [u64], digest: &mut [u64], color: bool
) -> bool {
  if ok { pass_cnt[0usize] = pass_cnt[0usize] + 1u64 }
  digest[0usize] = fnv1a_u64(digest[0usize], cid)
  digest[0usize] = fnv1a_u64(digest[0usize], if ok { 1u64 } else { 0u64 })
  digest[0usize] = fnv1a_u64(digest[0usize], tag)
  stdout_str("  [")
  stdout_esc(color, if ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
  stdout_str(if ok { "PASS" } else { "FAIL" })
  stdout_esc(color, "[0m")
  stdout_str("] "); stdout_u64(cid); stdout_str(". "); stdout_str(name); stdout_str("\n")
  return ok
}

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let mut pass_cnt = alloc<u64>(1usize) in sr
    pass_cnt[0usize] = 0u64
    let mut digest = alloc<u64>(1usize) in sr
    digest[0usize] = FNV_OFFSET
    let mut meta = alloc<u64>(6usize) in sr
    let mut all_ok: bool = true
    let mut tot_ver: u64 = 0u64

    // 1. Pure Boolean logic SAT & UNSAT (and, or, not, =>, xor, =, distinct, ite)
    let ok1a: bool = test_smt_str("(declare-const p Bool)(declare-const q Bool)(declare-const r Bool)(assert (=> p q))(assert (xor q r))(assert (ite p (not r) r))(assert (distinct p r))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok1a { tot_ver = tot_ver + meta[2usize] }
    let ok1b: bool = test_smt_str("(declare-const p Bool)(declare-const q Bool)(assert (=> p q))(assert (=> q (not p)))(assert p)(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(1u64, "bool_connectives_sat_unsat", ok1a && ok1b, 101u64, pass_cnt, digest, color) { all_ok = false }

    // 2. EUF basic transitivity & symmetry
    let ok2a: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-const a U)(declare-const b U)(declare-const c U)(assert (= a b))(assert (= b c))(assert (not (= a c)))(check-sat)", OK, 0u64, 1u64, meta)
    let ok2b: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-const a U)(declare-const b U)(declare-const c U)(assert (= a b))(assert (not (= b c)))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok2b { tot_ver = tot_ver + meta[2usize] }
    if !record_case(2u64, "euf_transitivity_symmetry", ok2a && ok2b, 202u64, pass_cnt, digest, color) { all_ok = false }

    // 3. EUF multi-arg congruence closure
    let ok3: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun g (U U) U)(declare-const a U)(declare-const b U)(declare-const c U)(declare-const d U)(assert (= a b))(assert (= c d))(assert (not (= (g a c) (g b d))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(3u64, "euf_multiarg_congruence", ok3, 303u64, pass_cnt, digest, color) { all_ok = false }

    // 4. EUF classic nested congruence: f^3(a) = a /\ f^5(a) = a /\ f(a) != a -> UNSAT!
    let ok4: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun f (U) U)(declare-const a U)(assert (= (f (f (f a))) a))(assert (= (f (f (f (f (f a))))) a))(assert (not (= (f a) a)))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(4u64, "euf_f3_f5_gcd_congruence_unsat", ok4, 404u64, pass_cnt, digest, color) { all_ok = false }

    // 5. EUF diamond congruence with CDCL branching
    let ok5: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun f (U) U)(declare-const x0 U)(declare-const x1 U)(declare-const x2 U)(declare-const x3 U)(declare-const y0 U)(declare-const y1 U)(declare-const y2 U)(declare-const z0 U)(declare-const z1 U)(declare-const z2 U)(assert (or (and (= x0 y0) (= y0 x1)) (and (= x0 z0) (= z0 x1))))(assert (or (and (= x1 y1) (= y1 x2)) (and (= x1 z1) (= z1 x2))))(assert (or (and (= x2 y2) (= y2 x3)) (and (= x2 z2) (= z2 x3))))(assert (not (= (f (f x0)) (f (f x3)))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(5u64, "euf_diamond_cdcl_unsat", ok5, 505u64, pass_cnt, digest, color) { all_ok = false }

    // 6. EUF Bool-valued UF & distinct pigeonhole
    let ok6a: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun P (U) Bool)(declare-const a U)(declare-const b U)(assert (= a b))(assert (P a))(assert (not (P b)))(check-sat)", OK, 0u64, 1u64, meta)
    let ok6b: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-const a U)(declare-const b U)(declare-const c U)(declare-const d U)(assert (distinct a b c))(assert (or (= d a) (= d b) (= d c)))(assert (not (= d a)))(assert (not (= d b)))(assert (not (= d c)))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(6u64, "euf_bool_uf_and_distinct", ok6a && ok6b, 606u64, pass_cnt, digest, color) { all_ok = false }

    // 7. EUF polymorphic ite over sort U (SAT + UNSAT)
    let ok7a: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun f (U) U)(declare-const a U)(declare-const b U)(declare-const p Bool)(assert (= (f (ite p a b)) (ite p (f a) (f b))))(assert (not (= a b)))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok7a { tot_ver = tot_ver + meta[2usize] }
    let ok7b: bool = test_smt_str("(set-logic QF_UF)(declare-sort U 0)(declare-fun f (U) U)(declare-const a U)(declare-const b U)(declare-const p Bool)(assert (not (= (f (ite p a b)) (ite p (f a) (f b)))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(7u64, "euf_ite_polymorphic", ok7a && ok7b, 707u64, pass_cnt, digest, color) { all_ok = false }

    // 8. let parallel binding, lexical shadowing & shared DAG reuse
    let ok8a: bool = test_smt_str("(declare-const x Int)(declare-const y Int)(assert (= x 3))(assert (= y 10))(assert (let ((x y) (y x)) (and (= x 10) (= y 3))))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok8a { tot_ver = tot_ver + meta[2usize] }
    let ok8b: bool = test_smt_str("(declare-const p Bool)(assert (let ((a (or p (not p)))) (let ((b (and a a))) (let ((c (and b b))) (let ((d (and c c))) (not d))))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(8u64, "let_parallel_shadow_dag", ok8a && ok8b, 808u64, pass_cnt, digest, color) { all_ok = false }

    // 9. QF_IDL feasible difference system (SAT + verified model)
    let ok9: bool = test_smt_str("(set-logic QF_IDL)(declare-const x Int)(declare-const y Int)(declare-const z Int)(assert (<= (- x y) 3))(assert (<= (- y z) 2))(assert (<= (- z x) (- 4)))(assert (<= 0 x))(assert (<= x 10))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok9 { tot_ver = tot_ver + meta[2usize] }
    if !record_case(9u64, "qf_idl_feasible_sat", ok9, 909u64, pass_cnt, digest, color) { all_ok = false }

    // 10. QF_IDL negative cycle (UNSAT)
    let ok10: bool = test_smt_str("(set-logic QF_IDL)(declare-const x Int)(declare-const y Int)(declare-const z Int)(assert (<= (- x y) 1))(assert (<= (- y z) 1))(assert (<= (- z x) (- 3)))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(10u64, "qf_idl_negative_cycle_unsat", ok10, 1010u64, pass_cnt, digest, color) { all_ok = false }

    // 11. QF_IDL strict inequalities & chainable < over Int
    let ok11a: bool = test_smt_str("(set-logic QF_IDL)(declare-const x Int)(declare-const y Int)(assert (< x y))(assert (< y (+ x 1)))(check-sat)", OK, 0u64, 1u64, meta)
    let ok11b: bool = test_smt_str("(set-logic QF_IDL)(declare-const a Int)(declare-const b Int)(declare-const c Int)(assert (< a b c))(assert (<= (- c a) 2))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok11b { tot_ver = tot_ver + meta[2usize] }
    if !record_case(11u64, "qf_idl_strict_chain_int", ok11a && ok11b, 1111u64, pass_cnt, digest, color) { all_ok = false }

    // 12. QF_IDL disjunctive scheduling (SAT + tight-deadline UNSAT)
    let ok12a: bool = test_smt_str("(set-logic QF_IDL)(declare-const s1 Int)(declare-const s2 Int)(declare-const s3 Int)(assert (and (<= 0 s1) (<= 0 s2) (<= 0 s3) (<= s1 10) (<= s2 10) (<= s3 10)))(assert (or (<= (+ s1 4) s2) (<= (+ s2 4) s1)))(assert (or (<= (+ s2 4) s3) (<= (+ s3 4) s2)))(assert (or (<= (+ s1 4) s3) (<= (+ s3 4) s1)))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok12a { tot_ver = tot_ver + meta[2usize] }
    let ok12b: bool = test_smt_str("(set-logic QF_IDL)(declare-const s1 Int)(declare-const s2 Int)(declare-const s3 Int)(assert (and (<= 0 s1) (<= 0 s2) (<= 0 s3) (<= s1 7) (<= s2 7) (<= s3 7)))(assert (or (<= (+ s1 4) s2) (<= (+ s2 4) s1)))(assert (or (<= (+ s2 4) s3) (<= (+ s3 4) s2)))(assert (or (<= (+ s1 4) s3) (<= (+ s3 4) s1)))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(12u64, "qf_idl_disjunctive_scheduling", ok12a && ok12b, 1212u64, pass_cnt, digest, color) { all_ok = false }

    // 13. Combined QF_UFIDL: Arith-to-EUF implied equality via MBTC (UNSAT)
    let ok13: bool = test_smt_str("(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-fun f (Int) Int)(assert (<= x y))(assert (<= y x))(assert (not (= (f x) (f y))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(13u64, "qf_ufidl_mbtc_arith_to_euf", ok13, 1313u64, pass_cnt, digest, color) { all_ok = false }

    // 14. Combined QF_UFIDL: EUF-to-Arith congruence via MBTC (UNSAT)
    let ok14: bool = test_smt_str("(set-logic QF_UFIDL)(declare-const a Int)(declare-const b Int)(declare-fun f (Int) Int)(assert (= a b))(assert (< (f a) (f b)))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(14u64, "qf_ufidl_mbtc_euf_to_arith", ok14, 1414u64, pass_cnt, digest, color) { all_ok = false }

    // 15. Combined QF_UFIDL: coincidental equality separation via MBTC (SAT + verified)
    let ok15: bool = test_smt_str("(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-fun f (Int) Int)(assert (>= x 0))(assert (>= y 0))(assert (not (= (f x) (f y))))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok15 { tot_ver = tot_ver + meta[2usize] }
    if !record_case(15u64, "qf_ufidl_mbtc_separation_sat", ok15, 1515u64, pass_cnt, digest, color) { all_ok = false }

    // 16. Combined QF_UFIDL: purified compound arithmetic inside UF args (UNSAT)
    let ok16: bool = test_smt_str("(set-logic QF_UFIDL)(declare-const x Int)(declare-const y Int)(declare-fun f (Int) Int)(assert (= y (+ x 1)))(assert (not (= (f (+ x 1)) (f y))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(16u64, "qf_ufidl_purified_arg_unsat", ok16, 1616u64, pass_cnt, digest, color) { all_ok = false }

    // 17. Combined QF_UFIDL: integer constant pinning inside EUF (UNSAT)
    let ok17: bool = test_smt_str("(set-logic QF_UFIDL)(declare-const x Int)(declare-fun f (Int) Int)(assert (= x 5))(assert (not (= (f x) (f 5))))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(17u64, "qf_ufidl_const_pinning_unsat", ok17, 1717u64, pass_cnt, digest, color) { all_ok = false }

    // 18. QF_LIA general linear integer arithmetic SAT (2x + 3y = 7, x>=0, y>=0)
    let ok18: bool = test_smt_str("(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 3 y)) 7))(assert (>= x 0))(assert (>= y 0))(assert (<= x 5))(assert (<= y 5))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok18 { tot_ver = tot_ver + meta[2usize] }
    if !record_case(18u64, "qf_lia_linear_int_sat", ok18, 1818u64, pass_cnt, digest, color) { all_ok = false }

    // 19. QF_LIA Diophantine GCD parity UNSAT (2x + 2y = 5, 4x + 6y = 7)
    let ok19a: bool = test_smt_str("(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 2 y)) 5))(check-sat)", OK, 0u64, 1u64, meta)
    let ok19b: bool = test_smt_str("(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 4 x) (* 6 y)) 7))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(19u64, "qf_lia_gcd_parity_unsat", ok19a && ok19b, 1919u64, pass_cnt, digest, color) { all_ok = false }

    // 20. QF_LIA integer gap B&B UNSAT (2x + 3y = 1, 0<=x<=0, 0<=y<=1; and 3x + 3y <= 8, 3x + 3y >= 7)
    let ok20a: bool = test_smt_str("(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 3 y)) 1))(assert (>= x 0))(assert (<= x 0))(assert (>= y 0))(assert (<= y 1))(check-sat)", OK, 0u64, 1u64, meta)
    let ok20b: bool = test_smt_str("(set-logic QF_LIA)(declare-const x Int)(declare-const y Int)(assert (>= (+ (* 3 x) (* 3 y)) 7))(assert (<= (+ (* 3 x) (* 3 y)) 8))(check-sat)", OK, 0u64, 1u64, meta)
    if !record_case(20u64, "qf_lia_integer_gap_bb_unsat", ok20a && ok20b, 2020u64, pass_cnt, digest, color) { all_ok = false }

    // 21. QF_UFLIA combined EUF + LIA (UNSAT & SAT)
    let ok21a: bool = test_smt_str("(set-logic QF_UFLIA)(declare-const x Int)(declare-const y Int)(declare-fun f (Int) Int)(assert (= (* 2 x) (* 2 y)))(assert (not (= (f x) (f y))))(check-sat)", OK, 0u64, 1u64, meta)
    let ok21b: bool = test_smt_str("(set-logic QF_UFLIA)(declare-const x Int)(declare-const y Int)(declare-fun f (Int) Int)(assert (= (+ (* 2 x) y) 7))(assert (>= x 1))(assert (>= y 1))(assert (not (= (f x) (f y))))(check-sat)(get-model)", OK, 1u64, 0u64, meta)
    if ok21b { tot_ver = tot_ver + meta[2usize] }
    if !record_case(21u64, "qf_uflia_combined", ok21a && ok21b, 2121u64, pass_cnt, digest, color) { all_ok = false }

    // 22. Incremental push/pop stack backtracking consistency (incl. scoped decl cleanup)
    let ok22: bool = test_smt_str("(declare-const x Int)(declare-const y Int)(assert (<= x y))(check-sat)(push 1)(assert (> x y))(check-sat)(pop 1)(push 2)(declare-const z Int)(assert (< y z))(assert (< z x))(check-sat)(pop 2)(assert (= x 4))(assert (= y 9))(check-sat)(get-model)", OK, 2u64, 2u64, meta)
    if ok22 { tot_ver = tot_ver + meta[2usize] }
    if !record_case(22u64, "incremental_push_pop_stack", ok22, 2222u64, pass_cnt, digest, color) { all_ok = false }

    // 23. Standalone check-model positive round-trip on EUF + IDL + LIA
    let ok23a: bool = test_check_model_str(
      "(declare-sort U 0)(declare-const a U)(declare-const b U)(declare-fun f (U) U)(assert (not (= a b)))(assert (= (f a) b))",
      "(model (define-fun a () U U!val!0) (define-fun b () U U!val!1) (define-fun f ((_arg0 U)) U (ite (= _arg0 U!val!0) U!val!1 U!val!0)))",
      OK
    )
    let ok23b: bool = test_check_model_str(
      "(declare-const x Int)(declare-const y Int)(assert (= (+ (* 2 x) (* 3 y)) 7))(assert (>= x 0))(assert (>= y 0))",
      "(model (define-fun x () Int 2) (define-fun y () Int 1))",
      OK
    )
    if !record_case(23u64, "standalone_check_model_pass", ok23a && ok23b, 2323u64, pass_cnt, digest, color) { all_ok = false }

    // 24. Standalone check-model fail-closed negative controls (tampered/missing/malformed)
    let mut ok24: bool = test_check_model_str("(declare-const x Int)(assert (= x 5))", "(model (define-fun x () Int 4))", ERR_BAD_MODEL)
    if ok24 { ok24 = test_check_model_str("(declare-sort U 0)(declare-const a U)(declare-fun f (U) U)(assert (= (f a) a))", "(model (define-fun a () U U!val!0) (define-fun f ((_arg0 U)) U U!val!1))", ERR_BAD_MODEL) }
    if ok24 { ok24 = test_check_model_str("(declare-const x Int)(assert (= x 5))", "(model)", ERR_BAD_MODEL) }
    if ok24 { ok24 = test_check_model_str("(declare-const x Int)(assert (= x 5))", "(model (define-fun x () Bool true))", ERR_BAD_MODEL) }
    if ok24 { ok24 = test_check_model_str("(declare-const x Int)(assert (= x 5))", "(not-a-model)", ERR_MODEL_SYNTAX) }
    if !record_case(24u64, "check_model_tamper_fail_closed", ok24, 2405u64, pass_cnt, digest, color) { all_ok = false }

    // 25. Fail-closed syntax/lexer attacks (unclosed paren, extra paren, unclosed quote, NUL byte, unknown cmd)
    let mut nbuf = alloc<u8>(32usize) in sr
    let mut npos = alloc<usize>(1usize) in sr
    npos[0usize] = 0usize
    let _np: bool = buf_push_str(nbuf, npos, "(check-sat)\n")
    nbuf[5usize] = 0u8
    let mut ob0 = alloc<u8>(16usize) in sr
    let mut op0 = alloc<usize>(1usize) in sr
    let mut mb0 = alloc<u8>(16usize) in sr
    let mut mp0 = alloc<usize>(1usize) in sr
    op0[0usize] = 0usize; mp0[0usize] = 0usize
    let s25_6: bool = run_smt_script(nbuf, npos[0usize], false, false, ob0, op0, mb0, mp0, meta) == ERR_NUL_BYTE
    let ok25: bool = test_smt_err_batch("(declare-const x Int\n(check-sat))\n(declare-const |unclosed Int)\n(set-info :note \"unclosed)\n(bogus-cmd 1 2)", ERR_SYNTAX, ERR_SYNTAX, ERR_SYNTAX, ERR_SYNTAX, ERR_SYNTAX, meta) && s25_6
    if !record_case(25u64, "gate2_syntax_nul_fail_closed", ok25, 2506u64, pass_cnt, digest, color) { all_ok = false }

    // 26. Fail-closed semantic/theory attacks
    let ok26a: bool = test_smt_err_batch("(set-logic QF_BV)(check-sat)\n(declare-const r Real)(check-sat)\n(declare-const x Int)(assert (forall ((y Int)) (= x y)))(check-sat)\n(declare-const x Int)(assert (= (div x 0) 1))(check-sat)\n(declare-const x Int)(assert (= (/ x 0) 1))(check-sat)", ERR_UNSUPPORTED_LOGIC, ERR_UNSUPPORTED_SORT, ERR_UNSUPPORTED_QUANT, ERR_DIV_BY_ZERO, ERR_DIV_BY_ZERO, meta)
    let ok26b: bool = test_smt_err_batch("(declare-const x Int)(declare-const y Int)(assert (= (* x y) 6))(check-sat)\n(assert (= ghost 1))(check-sat)\n(declare-const x Int)(declare-const x Int)\n(declare-fun f (Int) Int)(assert (= (f 1 2) 3))\n(declare-const x Int)(assert (+ x true))", ERR_NONLINEAR, ERR_UNBOUND_SYMBOL, ERR_DUP_SYMBOL, ERR_ARITY, ERR_TYPE_MISMATCH, meta)
    let ok26: bool = ok26a && ok26b && test_smt_str("(pop 1)", ERR_STACK_UNDERFLOW, 0u64, 0u64, meta) && test_smt_str("(assert false)(check-sat)(get-model)", ERR_NO_MODEL, 0u64, 0u64, meta)
    if !record_case(26u64, "gate2_semantic_theory_fail_closed", ok26, 2612u64, pass_cnt, digest, color) { all_ok = false }

    // 27. 1c vs 15c par for determinism on 256-query mini-batch across all 8 families
    let mut ok27: bool = true
    let mut d27_1: u64 = FNV_OFFSET
    let mut d27_p: u64 = FNV_OFFSET
    region pr27 {
      let mut tpl = alloc<u8>(8192usize) in pr27
      let mut toff = alloc<usize>(TPL_COUNT) in pr27
      let mut tlen = alloc<usize>(TPL_COUNT) in pr27
      init_bench_templates(tpl, toff, tlen)
      let n27: usize = 256usize
      let mut g2 = alloc<u64>(n27) in pr27
      let mut r2 = alloc<i32>(n27) in pr27
      let mut qb1 = alloc<u8>(1024usize) in pr27
      let mut ob1 = alloc<u8>(4usize) in pr27
      let mut op1 = alloc<usize>(1usize) in pr27
      let mut mb1 = alloc<u8>(1usize) in pr27
      let mut mp1 = alloc<usize>(1usize) in pr27
      let mut rm1 = alloc<u64>(6usize) in pr27
      let mut bd_e1 = alloc<u64>(0usize) in pr27
      let rc1: i32 = run_smt_driver(true, 0usize, n27, n27, n27, tpl, toff, tlen, qb1, 0usize, false, false, ob1, op1, mb1, mp1, rm1, bd_e1)
      if rc1 != OK { ok27 = false }
      d27_1 = rm1[4usize]
      tot_ver = tot_ver + rm1[2usize]
      par for q in 0usize..n27 {
        region loc {
          let mut qb = alloc<u8>(1024usize) in loc
          let mut ob = alloc<u8>(4usize) in loc
          let mut op = alloc<usize>(1usize) in loc
          let mut mb = alloc<u8>(1usize) in loc
          let mut mp = alloc<usize>(1usize) in loc
          let mut rm = alloc<u64>(6usize) in loc
          let mut bd_e2 = alloc<u64>(0usize) in loc
          let rc: i32 = run_smt_driver(true, q, q + 1usize, n27, n27, tpl, toff, tlen, qb, 0usize, false, false, ob, op, mb, mp, rm, bd_e2)
          g2[q] = rm[4usize]
          r2[q] = rc
        }
      }
      for q in 0usize..n27 {
        if r2[q] != OK { ok27 = false }
        d27_p = fnv1a_u64(d27_p, g2[q])
      }
      if d27_1 != d27_p { ok27 = false }
    }
    if !record_case(27u64, "par_1c_vs_15c_determinism", ok27, d27_1, pass_cnt, digest, color) { all_ok = false }

    stdout_esc(color, if all_ok { "[38;2;80;220;140m" } else { "[38;2;255;90;90m" })
    stdout_str(if all_ok { "PASS" } else { "FAIL" })
    stdout_esc(color, "[0m")
    stdout_str(" "); stdout_u64(pass_cnt[0usize]); stdout_str("/27")
    stdout_str(" models_verified="); stdout_u64(tot_ver)
    stdout_str(" digest="); stdout_hex64(digest[0usize])
    stdout_str("\n")
    return if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 13. CLI Entrypoint (solve, check-model, selftest, bench)
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_smt - Pure-Phase DPLL(T) SMT-LIB 2.6 Solver (EUF + QF_IDL + QF_LIA)\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_smt solve <in.smt2> [--model <out.model>] [--stats] [--no-color]\n")
  stdout_str("  phase_smt check-model <in.smt2> <model.smt2> [--no-color]\n")
  stdout_str("  phase_smt selftest [--no-color]\n")
  stdout_str("  phase_smt bench [--queries 20000] [--jobs 1|15] [--no-color]\n")
}

fn cmd_solve_file(
  in_path: &[u8], in_plen: usize,
  model_path: &[u8], model_plen: usize,
  show_stats: bool, color: bool
) -> i32 {
  region cr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut flen = alloc<usize>(1usize) in cr
    let frc: i32 = read_file_bytes(in_path, in_plen, fbuf, flen)
    if frc != OK {
      stderr_str("phase_smt error: "); stderr_str(err_name(frc)); stderr_str("\n")
      return 1i32
    }

    let mut obuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut opos = alloc<usize>(1usize) in cr
    let mcap: usize = if model_plen > 0usize { 1048576usize } else { 1usize }
    let mut mbuf = alloc<u8>(mcap) in cr
    let mut mpos = alloc<usize>(1usize) in cr
    opos[0usize] = 0usize; mpos[0usize] = 0usize
    let mut rmeta = alloc<u64>(6usize) in cr

    let t0: u64 = now_ns()
    let rc: i32 = run_smt_script(fbuf, flen[0usize], true, true, obuf, opos, mbuf, mpos, rmeta)
    let t1: u64 = now_ns()
    if rc != OK {
      stderr_str("phase_smt error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }

    if model_plen > 0usize {
      if mpos[0usize] == 0usize {
        stderr_str("phase_smt error: ERR_NO_MODEL\n")
        return 1i32
      }
      let wrc: i32 = write_file_bytes(model_path, model_plen, mbuf, mpos[0usize])
      if wrc != OK {
        stderr_str("phase_smt error: "); stderr_str(err_name(wrc)); stderr_str("\n")
        return 1i32
      }
    }

    if opos[0usize] > 0usize {
      let _w: i64 = write_stdout_bytes(&obuf[0usize..opos[0usize]])
    }
    if show_stats {
      let ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
      stdout_esc(color, "[38;2;90;200;255m")
      stdout_str("; stats")
      stdout_esc(color, "[0m")
      stdout_str(" sat="); stdout_u64(rmeta[0usize])
      stdout_str(" unsat="); stdout_u64(rmeta[1usize])
      stdout_str(" models_verified="); stdout_u64(rmeta[2usize])
      stdout_str(" conflicts="); stdout_u64(rmeta[3usize])
      stdout_str(" solve_ms="); stdout_f64_2(ms)
      stdout_str("\n")
    }
    return 0i32
  }
}

fn cmd_check_model_files(
  prob_path: &[u8], prob_plen: usize,
  model_path: &[u8], model_plen: usize,
  color: bool
) -> i32 {
  region cr {
    let mut pbuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut plen = alloc<usize>(1usize) in cr
    let rc1: i32 = read_file_bytes(prob_path, prob_plen, pbuf, plen)
    if rc1 != OK {
      stderr_str("phase_smt error: "); stderr_str(err_name(rc1)); stderr_str("\n")
      return 1i32
    }
    let mut mbuf = alloc<u8>(MAX_FILE_BYTES) in cr
    let mut mlen = alloc<usize>(1usize) in cr
    let rc2: i32 = read_file_bytes(model_path, model_plen, mbuf, mlen)
    if rc2 != OK {
      stderr_str("phase_smt error: "); stderr_str(err_name(rc2)); stderr_str("\n")
      return 1i32
    }
    let mut na = alloc<usize>(1usize) in cr
    let vrc: i32 = check_model_buffers(pbuf, plen[0usize], mbuf, mlen[0usize], na)
    if vrc != OK {
      stderr_str("phase_smt check-model error: "); stderr_str(err_name(vrc)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("MODEL VERIFIED")
    stdout_esc(color, "[0m")
    stdout_str(" assertions="); stdout_u64(na[0usize] as u64)
    stdout_str("\n")
    return 0i32
  }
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
    let mut mod_p = alloc<u8>(4096usize) in mr
    let mut mod_plen: usize = 0usize

    let mut show_stats: bool = false
    let mut want_help: bool = false
    let mut n_queries: usize = 20000usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--stats") {
        show_stats = true
      } else if arg_eq(tmp, n, "--model") {
        if ai + 1usize >= argc { stderr_str("phase_smt: --model requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn > 4096usize { stderr_str("phase_smt: invalid --model path\n"); return 2i32 }
        for i in 0usize..vn { mod_p[i] = tmp[i] }
        mod_plen = vn
      } else if arg_eq(tmp, n, "--queries") {
        if ai + 1usize >= argc { stderr_str("phase_smt: --queries requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 200000i64 { stderr_str("phase_smt: invalid --queries\n"); return 2i32 }
        n_queries = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_smt: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_smt: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_smt: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_smt: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n > 4096usize { stderr_str("phase_smt: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos1[i] = tmp[i] }
        pos1_len = n
      } else if pos2_len == 0usize {
        if n > 4096usize { stderr_str("phase_smt: argument too long\n"); return 2i32 }
        for i in 0usize..n { pos2[i] = tmp[i] }
        pos2_len = n
      } else {
        stderr_str("phase_smt: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_smt: selftest takes no positional args\n"); return 2i32 }
      return cmd_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_smt: bench takes no positional args\n"); return 2i32 }
      return cmd_bench(n_queries, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "solve") {
      if pos1_len == 0usize || pos2_len > 0usize { stderr_str("phase_smt: solve requires <in.smt2>\n"); return 2i32 }
      return cmd_solve_file(pos1, pos1_len, mod_p, mod_plen, show_stats, color)
    }
    if arg_eq(cmd, cmd_len, "check-model") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_smt: check-model requires <in.smt2> <model.smt2>\n"); return 2i32 }
      return cmd_check_model_files(pos1, pos1_len, pos2, pos2_len, color)
    }

    stderr_str("phase_smt: unknown command\n")
    return 2i32
  }
}
