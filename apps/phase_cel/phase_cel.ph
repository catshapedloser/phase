// phase_cel.ph
// Pure-Phase zero-unsafe Google CEL (Common Expression Language) lexer,
// recursive-descent parser, static type checker, bytecode compiler, and
// deterministic stack VM with short-circuit error absorption, checked int64
// arithmetic, macros (has, all, exists, exists_one, filter, map), linear-time
// Thompson NFA matches(), and 15-core `par for` policy evaluation.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (getenv, strlen) and GCD
// dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;

// ============================================================================
// 1. Constants, Error Codes, Value Tags, Types, AST Kinds, Opcodes
// ============================================================================

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_TYPE: i32 = -2i32
const ERR_ARITY: i32 = -3i32
const ERR_UNKNOWN_IDENT: i32 = -4i32
const ERR_NO_FIELD: i32 = -5i32
const ERR_OOB: i32 = -6i32
const ERR_DIV_ZERO: i32 = -7i32
const ERR_OVERFLOW: i32 = -8i32
const ERR_DEPTH: i32 = -9i32
const ERR_GAS: i32 = -10i32
const ERR_STACK: i32 = -11i32
const ERR_CAPACITY: i32 = -12i32
const ERR_REGEX: i32 = -13i32
const ERR_BAD_JSON: i32 = -14i32
const ERR_CONVERSION: i32 = -15i32

// Value tags
const V_NULL: u8 = 0u8
const V_BOOL: u8 = 1u8
const V_INT: u8 = 2u8
const V_DOUBLE: u8 = 3u8
const V_STR: u8 = 4u8
const V_BYTES: u8 = 5u8
const V_LIST: u8 = 6u8
const V_MAP: u8 = 7u8
const V_ERR: u8 = 8u8

// Static types
const T_DYN: u8 = 0u8
const T_NULL: u8 = 1u8
const T_BOOL: u8 = 2u8
const T_INT: u8 = 3u8
const T_DOUBLE: u8 = 4u8
const T_STRING: u8 = 5u8
const T_BYTES: u8 = 6u8
const T_LIST: u8 = 7u8
const T_MAP: u8 = 8u8

// Token kinds
const TK_EOF: u8 = 0u8
const TK_INT: u8 = 1u8
const TK_DOUBLE: u8 = 2u8
const TK_STR: u8 = 3u8
const TK_BYTES: u8 = 4u8
const TK_IDENT: u8 = 5u8
const TK_TRUE: u8 = 6u8
const TK_FALSE: u8 = 7u8
const TK_NULL: u8 = 8u8
const TK_IN: u8 = 9u8
const TK_LPAREN: u8 = 10u8
const TK_RPAREN: u8 = 11u8
const TK_LBRACK: u8 = 12u8
const TK_RBRACK: u8 = 13u8
const TK_LBRACE: u8 = 14u8
const TK_RBRACE: u8 = 15u8
const TK_DOT: u8 = 16u8
const TK_COMMA: u8 = 17u8
const TK_COLON: u8 = 18u8
const TK_QUEST: u8 = 19u8
const TK_OR: u8 = 20u8
const TK_AND: u8 = 21u8
const TK_EQ: u8 = 22u8
const TK_NE: u8 = 23u8
const TK_LT: u8 = 24u8
const TK_LE: u8 = 25u8
const TK_GT: u8 = 26u8
const TK_GE: u8 = 27u8
const TK_PLUS: u8 = 28u8
const TK_MINUS: u8 = 29u8
const TK_STAR: u8 = 30u8
const TK_SLASH: u8 = 31u8
const TK_PERCENT: u8 = 32u8
const TK_BANG: u8 = 33u8

// AST node kinds
const AST_NULL: u8 = 1u8
const AST_BOOL: u8 = 2u8
const AST_INT: u8 = 3u8
const AST_DOUBLE: u8 = 4u8
const AST_STR: u8 = 5u8
const AST_BYTES: u8 = 6u8
const AST_IDENT: u8 = 7u8
const AST_LIST: u8 = 8u8
const AST_MAP: u8 = 9u8
const AST_SELECT: u8 = 10u8
const AST_INDEX: u8 = 11u8
const AST_CALL: u8 = 12u8
const AST_METHOD: u8 = 13u8
const AST_UNARY: u8 = 14u8
const AST_BINARY: u8 = 15u8
const AST_TERNARY: u8 = 16u8

// Unary ops
const UOP_NEG: u32 = 1u32
const UOP_NOT: u32 = 2u32

// Binary ops
const BOP_OR: u32 = 1u32
const BOP_AND: u32 = 2u32
const BOP_EQ: u32 = 3u32
const BOP_NE: u32 = 4u32
const BOP_LT: u32 = 5u32
const BOP_LE: u32 = 6u32
const BOP_GT: u32 = 7u32
const BOP_GE: u32 = 8u32
const BOP_IN: u32 = 9u32
const BOP_ADD: u32 = 10u32
const BOP_SUB: u32 = 11u32
const BOP_MUL: u32 = 12u32
const BOP_DIV: u32 = 13u32
const BOP_MOD: u32 = 14u32

// Bytecode opcodes
const OP_HALT: u8 = 0u8
const OP_CONST_NULL: u8 = 1u8
const OP_CONST_BOOL: u8 = 2u8
const OP_CONST_INT: u8 = 3u8
const OP_CONST_DOUBLE: u8 = 4u8
const OP_CONST_STR: u8 = 5u8
const OP_CONST_BYTES: u8 = 6u8
const OP_LOAD_VAR: u8 = 7u8
const OP_LOAD_LOCAL: u8 = 8u8
const OP_MAKE_LIST: u8 = 9u8
const OP_MAKE_MAP: u8 = 10u8
const OP_SELECT: u8 = 11u8
const OP_HAS: u8 = 12u8
const OP_INDEX: u8 = 13u8
const OP_NEG: u8 = 14u8
const OP_NOT: u8 = 15u8
const OP_ADD: u8 = 16u8
const OP_SUB: u8 = 17u8
const OP_MUL: u8 = 18u8
const OP_DIV: u8 = 19u8
const OP_MOD: u8 = 20u8
const OP_EQ: u8 = 21u8
const OP_NE: u8 = 22u8
const OP_LT: u8 = 23u8
const OP_LE: u8 = 24u8
const OP_GT: u8 = 25u8
const OP_GE: u8 = 26u8
const OP_IN: u8 = 27u8
const OP_AND_LHS: u8 = 28u8
const OP_AND_MERGE: u8 = 29u8
const OP_OR_LHS: u8 = 30u8
const OP_OR_MERGE: u8 = 31u8
const OP_JMP_IF_FALSE: u8 = 32u8
const OP_JMP: u8 = 33u8
const OP_CALL_BUILTIN: u8 = 34u8
const OP_COMP_INIT: u8 = 35u8
const OP_COMP_NEXT: u8 = 36u8
const OP_COMP_STEP: u8 = 37u8
const OP_COMP_FILTER_STEP: u8 = 38u8
const OP_LOAD_FIELD: u8 = 39u8

// Built-in IDs
const BI_SIZE: u32 = 1u32
const BI_CONTAINS: u32 = 2u32
const BI_STARTS_WITH: u32 = 3u32
const BI_ENDS_WITH: u32 = 4u32
const BI_MATCHES: u32 = 5u32
const BI_INT: u32 = 6u32
const BI_DOUBLE: u32 = 7u32
const BI_STRING: u32 = 8u32
const BI_TYPE: u32 = 9u32

// Comprehension modes
const COMP_ALL: u32 = 0u32
const COMP_EXISTS: u32 = 1u32
const COMP_EXISTS_ONE: u32 = 2u32
const COMP_FILTER: u32 = 3u32
const COMP_MAP2: u32 = 4u32
const COMP_MAP3: u32 = 5u32

// Limits
const MAX_DEPTH: usize = 64usize
const MAX_TOKS: usize = 4096usize
const MAX_NODES: usize = 4096usize
const MAX_ARGS: usize = 4096usize
const MAX_BC: usize = 4096usize
const MAX_CONSTS: usize = 1024usize
const MAX_STR_POOL: usize = 65536usize
const MAX_STACK: usize = 256usize
const MAX_LOCALS: usize = 32usize
const MAX_COMP_DEPTH: usize = 16usize
const DEFAULT_GAS: u64 = 10000u64

const I64_MIN_U64: u64 = 9223372036854775808u64
const I64_MAX_U64: u64 = 9223372036854775807u64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_TYPE { return "ERR_TYPE" }
  if rc == ERR_ARITY { return "ERR_ARITY" }
  if rc == ERR_UNKNOWN_IDENT { return "ERR_UNKNOWN_IDENT" }
  if rc == ERR_NO_FIELD { return "ERR_NO_FIELD" }
  if rc == ERR_OOB { return "ERR_OOB" }
  if rc == ERR_DIV_ZERO { return "ERR_DIV_ZERO" }
  if rc == ERR_OVERFLOW { return "ERR_OVERFLOW" }
  if rc == ERR_DEPTH { return "ERR_DEPTH" }
  if rc == ERR_GAS { return "ERR_GAS" }
  if rc == ERR_STACK { return "ERR_STACK" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_REGEX { return "ERR_REGEX" }
  if rc == ERR_BAD_JSON { return "ERR_BAD_JSON" }
  if rc == ERR_CONVERSION { return "ERR_CONVERSION" }
  "ERR_UNKNOWN"
}

fn type_name(t: u8) -> str {
  if t == T_DYN { return "dyn" }
  if t == T_NULL { return "null_type" }
  if t == T_BOOL { return "bool" }
  if t == T_INT { return "int" }
  if t == T_DOUBLE { return "double" }
  if t == T_STRING { return "string" }
  if t == T_BYTES { return "bytes" }
  if t == T_LIST { return "list" }
  if t == T_MAP { return "map" }
  "dyn"
}

fn val_type_name(tag: u8) -> str {
  if tag == V_NULL { return "null_type" }
  if tag == V_BOOL { return "bool" }
  if tag == V_INT { return "int" }
  if tag == V_DOUBLE { return "double" }
  if tag == V_STR { return "string" }
  if tag == V_BYTES { return "bytes" }
  if tag == V_LIST { return "list" }
  if tag == V_MAP { return "map" }
  "error"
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
    let mut w: usize = 0usize
    while w < n && off + w < buf.len() {
      buf[off + w] = tmp[n - 1usize - w]
      w = w + 1usize
    }
    return w
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off >= buf.len() { return 0usize }
    buf[off] = 45u8
    let mag: u64 = (0u64 - (val as u64))
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  return write_u64_dec(buf, off, val as u64)
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_i64_dec(b, 0usize, v)
    stdout_slice(b, 0usize, n)
  }
}

fn stdout_hex64(v: u64) -> () {
  let hex: str = "0123456789abcdef"
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: usize = ((v >> sh) & 15u64) as usize
      b[i] = str_byte(hex, nib)
    }
    stdout_slice(b, 0usize, 16usize)
  }
}

fn stdout_f64_2(v: f64) -> () {
  let mut x: f64 = v
  if x < 0.0f64 { stdout_str("-"); x = -x }
  let scaled: u64 = ((x * 100.0f64) + 0.5f64) as u64
  stdout_u64(scaled / 100u64)
  stdout_str(".")
  let frac: u64 = scaled % 100u64
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let mut i: usize = 0usize
  while i < len && off + i < buf.len() {
    h = h ^ (buf[off + i] as u64)
    h = wrapping_mul(h, FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_str(s: str) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let n: usize = s.len()
  for i in 0usize..n {
    h = h ^ (str_byte(s, i) as u64)
    h = wrapping_mul(h, FNV_PRIME)
  }
  return h
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    let b: u64 = (v >> ((i * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, FNV_PRIME)
  }
  return h
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  return true
}

fn bytes_eq(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  if a_len == 0usize { return true }
  if a_off > a.len() || a_len > a.len() - a_off { return false }
  if b_off > b.len() || b_len > b.len() - b_off { return false }
  if a[a_off] != b[b_off] { return false }
  let mut i: usize = 1usize
  while i < a_len {
    if a[a_off + i] != b[b_off + i] { return false }
    i = i + 1usize
  }
  return true
}

fn bytes_cmp(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> i32 {
  let m: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i < m && a_off + i < a.len() && b_off + i < b.len() {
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

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  return bytes_eq_str(buf, 0usize, len, lit)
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

// ============================================================================
// 3. Checked Int64 Arithmetic (Zero Overflow UB, Exact Fail-Closed Semantics)
// ============================================================================

fn checked_add_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  let r: i64 = ((a as u64) + (b as u64)) as i64
  let ov: i64 = (a ^ r) & (b ^ r)
  if ov < 0i64 { return false }
  out[0usize] = r
  return true
}

fn checked_sub_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  let r: i64 = ((a as u64) - (b as u64)) as i64
  let ov: i64 = (a ^ b) & (a ^ r)
  if ov < 0i64 { return false }
  out[0usize] = r
  return true
}

fn checked_mul_i64(a: i64, b: i64, out: &mut [i64]) -> bool {
  if a == 0i64 || b == 0i64 {
    out[0usize] = 0i64
    return true
  }
  let neg: bool = (a < 0i64) != (b < 0i64)
  let ua: u64 = if a < 0i64 { 0u64 - (a as u64) } else { a as u64 }
  let ub: u64 = if b < 0i64 { 0u64 - (b as u64) } else { b as u64 }
  let lim: u64 = if neg { I64_MIN_U64 } else { I64_MAX_U64 }
  if ua > lim / ub { return false }
  let prod: u64 = ua * ub
  if neg {
    out[0usize] = (0u64 - prod) as i64
  } else {
    out[0usize] = prod as i64
  }
  return true
}

fn checked_div_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if b == 0i64 { return ERR_DIV_ZERO }
  if (a as u64) == I64_MIN_U64 && b == -1i64 { return ERR_OVERFLOW }
  out[0usize] = a / b
  return OK
}

fn checked_mod_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if b == 0i64 { return ERR_DIV_ZERO }
  if (a as u64) == I64_MIN_U64 && b == -1i64 { return ERR_OVERFLOW }
  out[0usize] = a % b
  return OK
}

fn checked_neg_i64(a: i64, out: &mut [i64]) -> bool {
  if (a as u64) == I64_MIN_U64 { return false }
  out[0usize] = 0i64 - a
  return true
}

// Parse signed/unsigned decimal i64 from bytes
fn parse_i64_bytes(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || off >= buf.len() || len > buf.len() - off { return false }
  let s: &[u8] = &buf[off..(off + len)]
  let mut p: usize = 0usize
  let mut neg: bool = false
  if s[0usize] == 45u8 {
    neg = true
    p = 1usize
  } else if s[0usize] == 43u8 {
    p = 1usize
  }
  if p >= len { return false }
  let lim: u64 = if neg { I64_MIN_U64 } else { I64_MAX_U64 }
  let mut acc: u64 = 0u64
  while p < s.len() {
    let c: u8 = s[p]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > (lim - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    p = p + 1usize
  }
  if neg {
    out[0usize] = (0u64 - acc) as i64
  } else {
    out[0usize] = acc as i64
  }
  return true
}

fn parse_f64_bytes(buf: &[u8], off: usize, len: usize, out: &mut [f64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || off >= buf.len() || len > buf.len() - off { return false }
  let s: &[u8] = &buf[off..(off + len)]
  let mut p: usize = 0usize
  let mut neg: bool = false
  if s[0usize] == 45u8 { neg = true; p = 1usize }
  else if s[0usize] == 43u8 { p = 1usize }
  if p >= len { return false }
  let mut val: f64 = 0.0f64
  let mut saw_digit: bool = false
  while p < s.len() {
    let c: u8 = s[p]
    if c >= 48u8 && c <= 57u8 {
      val = val * 10.0f64 + ((c - 48u8) as f64)
      saw_digit = true
      p = p + 1usize
    } else {
      break
    }
  }
  if p < s.len() {
    if s[p] == 46u8 {
      p = p + 1usize
      let mut scale: f64 = 0.1f64
      while p < s.len() {
        let c: u8 = s[p]
        if c >= 48u8 && c <= 57u8 {
          val = val + ((c - 48u8) as f64) * scale
          scale = scale * 0.1f64
          saw_digit = true
          p = p + 1usize
        } else {
          break
        }
      }
    }
  }
  if !saw_digit { return false }
  if p < s.len() {
    let ec: u8 = s[p]
    if ec == 101u8 || ec == 69u8 {
      p = p + 1usize
      let mut eneg: bool = false
      if p < s.len() {
        let sc: u8 = s[p]
        if sc == 45u8 { eneg = true; p = p + 1usize }
        else if sc == 43u8 { p = p + 1usize }
      }
      if p >= len { return false }
      let mut exp: i32 = 0i32
      let mut edig: bool = false
      while p < s.len() {
        let c: u8 = s[p]
        if c >= 48u8 && c <= 57u8 {
          if exp < 1000i32 { exp = exp * 10i32 + ((c - 48u8) as i32) }
          edig = true
          p = p + 1usize
        } else {
          break
        }
      }
      if !edig { return false }
      let mut pow10: f64 = 1.0f64
      let mut e: i32 = exp
      let mut base: f64 = 10.0f64
      while e > 0i32 {
        if (e & 1i32) != 0i32 { pow10 = pow10 * base }
        base = base * base
        e = e >> 1i32
      }
      if eneg { val = val / pow10 } else { val = val * pow10 }
    }
  }
  if p != len { return false }
  if neg { val = -val }
  out[0usize] = val
  return true
}

// ============================================================================
// 4. Safe Linear-Time Thompson NFA for CEL matches() (Zero Backtracking/ReDoS)
// ============================================================================

const NFA_MATCH: u8 = 0u8
const NFA_SPLIT: u8 = 1u8
const NFA_LIT: u8 = 2u8
const NFA_ANY: u8 = 3u8
const NFA_CLASS: u8 = 4u8
const NFA_BOL: u8 = 5u8
const NFA_EOL: u8 = 6u8
const NFA_NONE: u32 = 65535u32
const NFA_MAX_STATES: usize = 256usize
const NFA_MAX_CLASSES: usize = 32usize

fn nfa_is_word(c: u8) -> bool {
  return (c >= 48u8 && c <= 57u8) || (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn nfa_is_space(c: u8) -> bool {
  return c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 12u8 || c == 11u8
}

fn nfa_class_set(cls: &mut [u64], cid: usize, c: u8) -> () {
  let word: usize = cid * 4usize + ((c as usize) >> 6usize)
  let bit: u64 = 1u64 << ((c & 63u8) as u64)
  if word < cls.len() { cls[word] = cls[word] | bit }
}

fn nfa_class_test(cls: &[u64], cid: usize, c: u8) -> bool {
  let word: usize = cid * 4usize + ((c as usize) >> 6usize)
  let bit: u64 = 1u64 << ((c & 63u8) as u64)
  if word >= cls.len() { return false }
  return (cls[word] & bit) != 0u64
}

fn nfa_add_state(
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  n_states: &mut [usize], k: u8, c: u8, o1: u32, o2: u32
) -> i32
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
  requires n_states.len() >= 1usize
{
  let idx: usize = n_states[0usize]
  if idx >= 256usize { return -1i32 }
  let im: usize = idx & 255usize
  kind[im] = k
  ch[im] = c
  out1[im] = o1
  out2[im] = o2
  n_states[0usize] = idx + 1usize
  return idx as i32
}

fn nfa_patch(out1: &mut [u32], out2: &mut [u32], start: usize, end: usize, target: u32) -> ()
  requires out1.len() == 256usize && out2.len() == 256usize
{
  let mut i: usize = start
  while i < end && i < 256usize {
    let im: usize = i & 255usize
    if out1[im] == NFA_NONE { out1[im] = target }
    if out2[im] == NFA_NONE { out2[im] = target }
    i = i + 1usize
  }
}

fn nfa_parse_alt(
  pat: &[u8], poff: usize, plen: usize, pos: &mut [usize], depth: usize,
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  n_states: &mut [usize], cls: &mut [u64], n_cls: &mut [usize],
  frag_start: &mut [u32], frag_lo: &mut [usize], frag_hi: &mut [usize]
) -> i32
  requires pos.len() >= 1usize && n_states.len() >= 1usize && n_cls.len() >= 1usize
  requires frag_start.len() >= 1usize && frag_lo.len() >= 1usize && frag_hi.len() >= 1usize
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
{
  if depth > 32usize { return ERR_REGEX }
  let rc1: i32 = nfa_parse_cat(
    pat, poff, plen, pos, depth + 1usize,
    kind, ch, out1, out2, n_states, cls, n_cls,
    frag_start, frag_lo, frag_hi
  )
  if rc1 != OK { return rc1 }
  while pos[0usize] < plen && pat[poff + pos[0usize]] == 124u8 {
    pos[0usize] = pos[0usize] + 1usize
    let s1: u32 = frag_start[0usize]
    let lo1: usize = frag_lo[0usize]
    let hi1: usize = frag_hi[0usize]
    let rc2: i32 = nfa_parse_cat(
      pat, poff, plen, pos, depth + 1usize,
      kind, ch, out1, out2, n_states, cls, n_cls,
      frag_start, frag_lo, frag_hi
    )
    if rc2 != OK { return rc2 }
    let s2: u32 = frag_start[0usize]
    let hi2: usize = frag_hi[0usize]
    let sp: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_SPLIT, 0u8, s1, s2)
    if sp < 0i32 { return ERR_REGEX }
    frag_start[0usize] = sp as u32
    frag_lo[0usize] = lo1
    frag_hi[0usize] = n_states[0usize]
    let _u: usize = hi1 + hi2
  }
  return OK
}

fn nfa_parse_cat(
  pat: &[u8], poff: usize, plen: usize, pos: &mut [usize], depth: usize,
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  n_states: &mut [usize], cls: &mut [u64], n_cls: &mut [usize],
  frag_start: &mut [u32], frag_lo: &mut [usize], frag_hi: &mut [usize]
) -> i32
  requires pos.len() >= 1usize && n_states.len() >= 1usize && n_cls.len() >= 1usize
  requires frag_start.len() >= 1usize && frag_lo.len() >= 1usize && frag_hi.len() >= 1usize
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
{
  let mut have: bool = false
  let mut cur_start: u32 = 0u32
  let mut cur_lo: usize = n_states[0usize]
  let mut cur_hi: usize = n_states[0usize]
  while pos[0usize] < plen {
    let c: u8 = pat[poff + pos[0usize]]
    if c == 124u8 || c == 41u8 { break }
    let rc: i32 = nfa_parse_quant(
      pat, poff, plen, pos, depth + 1usize,
      kind, ch, out1, out2, n_states, cls, n_cls,
      frag_start, frag_lo, frag_hi
    )
    if rc != OK { return rc }
    let ns: u32 = frag_start[0usize]
    let nlo: usize = frag_lo[0usize]
    let nhi: usize = frag_hi[0usize]
    if !have {
      cur_start = ns
      cur_lo = nlo
      cur_hi = nhi
      have = true
    } else {
      nfa_patch(out1, out2, cur_lo, cur_hi, ns)
      cur_lo = nlo
      cur_hi = nhi
    }
  }
  if !have {
    // Empty branch: epsilon split to dangling
    let sp: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_SPLIT, 0u8, NFA_NONE, NFA_NONE)
    if sp < 0i32 { return ERR_REGEX }
    frag_start[0usize] = sp as u32
    frag_lo[0usize] = sp as usize
    frag_hi[0usize] = (sp as usize) + 1usize
    return OK
  }
  frag_start[0usize] = cur_start
  frag_lo[0usize] = cur_lo
  frag_hi[0usize] = cur_hi
  return OK
}

fn nfa_parse_quant(
  pat: &[u8], poff: usize, plen: usize, pos: &mut [usize], depth: usize,
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  n_states: &mut [usize], cls: &mut [u64], n_cls: &mut [usize],
  frag_start: &mut [u32], frag_lo: &mut [usize], frag_hi: &mut [usize]
) -> i32
  requires pos.len() >= 1usize && n_states.len() >= 1usize && n_cls.len() >= 1usize
  requires frag_start.len() >= 1usize && frag_lo.len() >= 1usize && frag_hi.len() >= 1usize
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
{
  let rc: i32 = nfa_parse_atom(
    pat, poff, plen, pos, depth + 1usize,
    kind, ch, out1, out2, n_states, cls, n_cls,
    frag_start, frag_lo, frag_hi
  )
  if rc != OK { return rc }
  while pos[0usize] < plen {
    let q: u8 = pat[poff + pos[0usize]]
    if q != 42u8 && q != 43u8 && q != 63u8 { break }
    pos[0usize] = pos[0usize] + 1usize
    let s: u32 = frag_start[0usize]
    let lo: usize = frag_lo[0usize]
    let hi: usize = frag_hi[0usize]
    if q == 42u8 {
      // e*
      let sp: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_SPLIT, 0u8, s, NFA_NONE)
      if sp < 0i32 { return ERR_REGEX }
      nfa_patch(out1, out2, lo, hi, sp as u32)
      frag_start[0usize] = sp as u32
      frag_lo[0usize] = sp as usize
      frag_hi[0usize] = (sp as usize) + 1usize
    } else if q == 43u8 {
      // e+
      let sp: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_SPLIT, 0u8, s, NFA_NONE)
      if sp < 0i32 { return ERR_REGEX }
      nfa_patch(out1, out2, lo, hi, sp as u32)
      frag_start[0usize] = s
      frag_lo[0usize] = sp as usize
      frag_hi[0usize] = (sp as usize) + 1usize
    } else {
      // e?
      let sp: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_SPLIT, 0u8, s, NFA_NONE)
      if sp < 0i32 { return ERR_REGEX }
      frag_start[0usize] = sp as u32
      frag_lo[0usize] = lo
      frag_hi[0usize] = (sp as usize) + 1usize
    }
  }
  return OK
}

fn nfa_parse_atom(
  pat: &[u8], poff: usize, plen: usize, pos: &mut [usize], depth: usize,
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  n_states: &mut [usize], cls: &mut [u64], n_cls: &mut [usize],
  frag_start: &mut [u32], frag_lo: &mut [usize], frag_hi: &mut [usize]
) -> i32
  requires pos.len() >= 1usize && n_states.len() >= 1usize && n_cls.len() >= 1usize
  requires frag_start.len() >= 1usize && frag_lo.len() >= 1usize && frag_hi.len() >= 1usize
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
{
  if pos[0usize] >= plen { return ERR_REGEX }
  let c: u8 = pat[poff + pos[0usize]]
  if c == 40u8 {
    pos[0usize] = pos[0usize] + 1usize
    let rc: i32 = nfa_parse_alt(
      pat, poff, plen, pos, depth + 1usize,
      kind, ch, out1, out2, n_states, cls, n_cls,
      frag_start, frag_lo, frag_hi
    )
    if rc != OK { return rc }
    if pos[0usize] >= plen || pat[poff + pos[0usize]] != 41u8 { return ERR_REGEX }
    pos[0usize] = pos[0usize] + 1usize
    return OK
  }
  if c == 46u8 {
    pos[0usize] = pos[0usize] + 1usize
    let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_ANY, 0u8, NFA_NONE, 0u32)
    if st < 0i32 { return ERR_REGEX }
    frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
    return OK
  }
  if c == 94u8 {
    pos[0usize] = pos[0usize] + 1usize
    let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_BOL, 0u8, NFA_NONE, 0u32)
    if st < 0i32 { return ERR_REGEX }
    frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
    return OK
  }
  if c == 36u8 {
    pos[0usize] = pos[0usize] + 1usize
    let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_EOL, 0u8, NFA_NONE, 0u32)
    if st < 0i32 { return ERR_REGEX }
    frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
    return OK
  }
  if c == 91u8 {
    pos[0usize] = pos[0usize] + 1usize
    let cid: usize = n_cls[0usize]
    if cid >= NFA_MAX_CLASSES { return ERR_REGEX }
    n_cls[0usize] = cid + 1usize
    for w in 0usize..4usize { cls[cid * 4usize + w] = 0u64 }
    let mut neg: bool = false
    if pos[0usize] < plen && pat[poff + pos[0usize]] == 94u8 {
      neg = true
      pos[0usize] = pos[0usize] + 1usize
    }
    let mut first: bool = true
    let mut closed: bool = false
    while pos[0usize] < plen {
      let cc: u8 = pat[poff + pos[0usize]]
      if cc == 93u8 && !first {
        pos[0usize] = pos[0usize] + 1usize
        closed = true
        break
      }
      first = false
      let mut lo_c: u8 = cc
      pos[0usize] = pos[0usize] + 1usize
      if cc == 92u8 && pos[0usize] < plen {
        lo_c = pat[poff + pos[0usize]]
        pos[0usize] = pos[0usize] + 1usize
      }
      if pos[0usize] + 1usize < plen && pat[poff + pos[0usize]] == 45u8 && pat[poff + pos[0usize] + 1usize] != 93u8 {
        pos[0usize] = pos[0usize] + 1usize
        let mut hi_c: u8 = pat[poff + pos[0usize]]
        pos[0usize] = pos[0usize] + 1usize
        if hi_c == 92u8 && pos[0usize] < plen {
          hi_c = pat[poff + pos[0usize]]
          pos[0usize] = pos[0usize] + 1usize
        }
        if lo_c > hi_c { return ERR_REGEX }
        let mut x: usize = lo_c as usize
        while x <= (hi_c as usize) {
          nfa_class_set(cls, cid, x as u8)
          x = x + 1usize
        }
      } else {
        nfa_class_set(cls, cid, lo_c)
      }
    }
    if !closed { return ERR_REGEX }
    if neg {
      for w in 0usize..4usize { cls[cid * 4usize + w] = !cls[cid * 4usize + w] }
    }
    let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_CLASS, cid as u8, NFA_NONE, 0u32)
    if st < 0i32 { return ERR_REGEX }
    frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
    return OK
  }
  if c == 92u8 {
    pos[0usize] = pos[0usize] + 1usize
    if pos[0usize] >= plen { return ERR_REGEX }
    let ec: u8 = pat[poff + pos[0usize]]
    pos[0usize] = pos[0usize] + 1usize
    if ec == 100u8 || ec == 68u8 || ec == 119u8 || ec == 87u8 || ec == 115u8 || ec == 83u8 {
      let cid: usize = n_cls[0usize]
      if cid >= NFA_MAX_CLASSES { return ERR_REGEX }
      n_cls[0usize] = cid + 1usize
      for w in 0usize..4usize { cls[cid * 4usize + w] = 0u64 }
      for x in 0usize..256usize {
        let xb: u8 = x as u8
        let mut m: bool = false
        if ec == 100u8 { m = xb >= 48u8 && xb <= 57u8 }
        else if ec == 68u8 { m = !(xb >= 48u8 && xb <= 57u8) }
        else if ec == 119u8 { m = nfa_is_word(xb) }
        else if ec == 87u8 { m = !nfa_is_word(xb) }
        else if ec == 115u8 { m = nfa_is_space(xb) }
        else { m = !nfa_is_space(xb) }
        if m { nfa_class_set(cls, cid, xb) }
      }
      let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_CLASS, cid as u8, NFA_NONE, 0u32)
      if st < 0i32 { return ERR_REGEX }
      frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
      return OK
    }
    let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_LIT, ec, NFA_NONE, 0u32)
    if st < 0i32 { return ERR_REGEX }
    frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
    return OK
  }
  if c == 42u8 || c == 43u8 || c == 63u8 { return ERR_REGEX }
  pos[0usize] = pos[0usize] + 1usize
  let st: i32 = nfa_add_state(kind, ch, out1, out2, n_states, NFA_LIT, c, NFA_NONE, 0u32)
  if st < 0i32 { return ERR_REGEX }
  frag_start[0usize] = st as u32; frag_lo[0usize] = st as usize; frag_hi[0usize] = (st as usize) + 1usize
  return OK
}

fn nfa_add_closure(
  sid: u32, at_bol: bool, at_eol: bool,
  kind: &[u8], out1: &[u32], out2: &[u32],
  vis: &mut [u32], gen: u32,
  list: &mut [u32], list_len: &mut [usize],
  stk: &mut [u32]
) -> bool
  requires kind.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
  requires vis.len() == 256usize && list.len() == 256usize && stk.len() == 256usize
  requires list_len.len() >= 1usize
{
  let mut sp: usize = 0usize
  stk[0usize] = sid
  sp = 1usize
  let mut matched: bool = false
  while sp > 0usize {
    sp = sp - 1usize
    let s: usize = stk[sp & 255usize] as usize
    if s >= 256usize { continue }
    let sm: usize = s & 255usize
    if vis[sm] == gen { continue }
    vis[sm] = gen
    let k: u8 = kind[sm]
    if k == NFA_MATCH {
      matched = true
    } else if k == NFA_SPLIT {
      if out2[sm] < 256u32 && sp < 256usize {
        stk[sp & 255usize] = out2[sm]; sp = sp + 1usize
      }
      if out1[sm] < 256u32 && sp < 256usize {
        stk[sp & 255usize] = out1[sm]; sp = sp + 1usize
      }
    } else if k == NFA_BOL {
      if at_bol && out1[sm] < 256u32 && sp < 256usize {
        stk[sp & 255usize] = out1[sm]; sp = sp + 1usize
      }
    } else if k == NFA_EOL {
      if at_eol && out1[sm] < 256u32 && sp < 256usize {
        stk[sp & 255usize] = out1[sm]; sp = sp + 1usize
      }
    } else {
      let n: usize = list_len[0usize]
      if n < 256usize {
        list[n & 255usize] = s as u32
        list_len[0usize] = n + 1usize
      }
    }
  }
  return matched
}

fn cel_regex_matches_buf(
  s_buf: &[u8], s_off: usize, s_len: usize,
  p_buf: &[u8], p_off: usize, p_len: usize,
  p_is_const: bool,
  out_matched: &mut [bool],
  kind: &mut [u8], ch: &mut [u8], out1: &mut [u32], out2: &mut [u32],
  cls: &mut [u64], cur: &mut [u32], nxt: &mut [u32], vis: &mut [u32], stk: &mut [u32],
  n_us: &mut [usize],
  f_start: &mut [u32]
) -> i32
  requires kind.len() == 256usize && ch.len() == 256usize && out1.len() == 256usize && out2.len() == 256usize
  requires cur.len() == 256usize && nxt.len() == 256usize && vis.len() == 256usize && stk.len() == 256usize
  requires out_matched.len() >= 1usize && n_us.len() >= 12usize && f_start.len() >= 2usize
{
  let mut ns: usize = 0usize
  let mut start_s: u32 = 0u32
  let mut gen: u32 = f_start[1usize]
  region rr {
    let mut b_nst = alloc<usize>(1usize) in rr
    let mut b_ncls = alloc<usize>(1usize) in rr
    let mut b_pos = alloc<usize>(1usize) in rr
    let mut b_flo = alloc<usize>(1usize) in rr
    let mut b_fhi = alloc<usize>(1usize) in rr
    let mut b_cl = alloc<usize>(1usize) in rr
    let mut b_nl = alloc<usize>(1usize) in rr
    if p_is_const && n_us[7usize] == 1usize && n_us[8usize] == p_off && n_us[9usize] == p_len {
      ns = n_us[10usize]
      start_s = n_us[11usize] as u32
      if gen == 0u32 || gen >= 4000000000u32 {
        for i in 0usize..ns { vis[i & 255usize] = 0u32 }
        gen = 1u32
      } else {
        gen = gen + 1u32
      }
    } else {
      n_us[7usize] = 0usize
      b_nst[0usize] = 0usize; b_ncls[0usize] = 0usize; b_pos[0usize] = 0usize
      b_flo[0usize] = n_us[3usize]; b_fhi[0usize] = n_us[4usize]

      let rc: i32 = nfa_parse_alt(
        p_buf, p_off, p_len, b_pos, 0usize,
        kind, ch, out1, out2, b_nst, cls, b_ncls,
        f_start, b_flo, b_fhi
      )
      n_us[0usize] = b_nst[0usize]; n_us[1usize] = b_ncls[0usize]; n_us[2usize] = b_pos[0usize]
      n_us[3usize] = b_flo[0usize]; n_us[4usize] = b_fhi[0usize]
      if rc != OK || n_us[2usize] != p_len { return ERR_REGEX }
      let mst: i32 = nfa_add_state(kind, ch, out1, out2, b_nst, NFA_MATCH, 0u8, 0u32, 0u32)
      n_us[0usize] = b_nst[0usize]
      if mst < 0i32 { return ERR_REGEX }
      nfa_patch(out1, out2, n_us[3usize], n_us[4usize], mst as u32)

      ns = n_us[0usize]
      start_s = f_start[0usize]
      for i in 0usize..ns { vis[i & 255usize] = 0u32 }
      gen = 1u32
      if p_is_const {
        n_us[7usize] = 1usize
        n_us[8usize] = p_off
        n_us[9usize] = p_len
        n_us[10usize] = ns
        n_us[11usize] = start_s as usize
      }
    }
    let anchored_bol: bool = (start_s < 256u32) && (kind[(start_s as usize) & 255usize] == NFA_BOL)

    b_cl[0usize] = 0usize
    n_us[5usize] = 0usize
    if nfa_add_closure(start_s, true, s_len == 0usize, kind, out1, out2, vis, gen, cur, b_cl, stk) {
      n_us[5usize] = b_cl[0usize]
      f_start[1usize] = gen
      out_matched[0usize] = true
      return OK
    }
    n_us[5usize] = b_cl[0usize]
    let mut i: usize = 0usize
    while i < s_len && s_off + i < s_buf.len() {
      let c: u8 = s_buf[s_off + i]
      gen = gen + 1u32
      b_nl[0usize] = 0usize
      n_us[6usize] = 0usize
      let at_eol: bool = (i + 1usize) == s_len
      let mut j: usize = 0usize
      let clen: usize = n_us[5usize]
      while j < clen {
        let s: usize = (cur[j & 255usize] as usize) & 255usize
        let k: u8 = kind[s]
        let mut ok: bool = false
        if k == NFA_LIT { ok = ch[s] == c }
        else if k == NFA_ANY { ok = c != 10u8 }
        else if k == NFA_CLASS { ok = nfa_class_test(cls, ch[s] as usize, c) }
        if ok {
          if nfa_add_closure(out1[s], false, at_eol, kind, out1, out2, vis, gen, nxt, b_nl, stk) {
            n_us[6usize] = b_nl[0usize]
            f_start[1usize] = gen
            out_matched[0usize] = true
            return OK
          }
        }
        j = j + 1usize
      }
      if !anchored_bol {
        if nfa_add_closure(start_s, false, at_eol, kind, out1, out2, vis, gen, nxt, b_nl, stk) {
          n_us[6usize] = b_nl[0usize]
          f_start[1usize] = gen
          out_matched[0usize] = true
          return OK
        }
      }
      let nlen: usize = b_nl[0usize]
      n_us[6usize] = nlen
      if nlen == 0usize && anchored_bol {
        f_start[1usize] = gen
        out_matched[0usize] = false
        return OK
      }
      for t in 0usize..nlen { cur[t & 255usize] = nxt[t & 255usize] }
      n_us[5usize] = nlen
      i = i + 1usize
    }
  }
  f_start[1usize] = gen
  out_matched[0usize] = false
  return OK
}

// ============================================================================
// 5. CEL Lexer (Literals, Escapes, Raw r"", Bytes b"", Comments, Operators)
// ============================================================================

fn is_ident_start(c: u8) -> bool {
  return (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_ident_cont(c: u8) -> bool {
  return is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 65u8 + 10u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 97u8 + 10u8) as i32 }
  return -1i32
}

fn lex_string(
  src: &[u8], n: usize, pos: &mut [usize], quote: u8, is_raw: bool, is_bytes: bool,
  pool: &mut [u8], pool_len: &mut [usize], out_off: &mut [u32], out_len: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && pool_len.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize
{
  let start: usize = pool_len[0usize]
  let mut p: usize = pos[0usize]
  let mut closed: bool = false
  while p < n {
    let c: u8 = src[p]
    if c == quote {
      p = p + 1usize
      closed = true
      break
    }
    if c == 10u8 || c == 13u8 { return ERR_SYNTAX }
    if c == 92u8 && !is_raw {
      p = p + 1usize
      if p >= n { return ERR_SYNTAX }
      let e: u8 = src[p]
      p = p + 1usize
      let mut out_b: u8 = 0u8
      if e == 97u8 { out_b = 7u8 }
      else if e == 98u8 { out_b = 8u8 }
      else if e == 102u8 { out_b = 12u8 }
      else if e == 110u8 { out_b = 10u8 }
      else if e == 114u8 { out_b = 13u8 }
      else if e == 116u8 { out_b = 9u8 }
      else if e == 118u8 { out_b = 11u8 }
      else if e == 92u8 { out_b = 92u8 }
      else if e == 34u8 { out_b = 34u8 }
      else if e == 39u8 { out_b = 39u8 }
      else if e == 63u8 { out_b = 63u8 }
      else if e == 96u8 { out_b = 96u8 }
      else if e == 120u8 || e == 88u8 {
        if p + 1usize >= n { return ERR_SYNTAX }
        let h1: i32 = hex_val(src[p])
        let h2: i32 = hex_val(src[p + 1usize])
        if h1 < 0i32 || h2 < 0i32 { return ERR_SYNTAX }
        out_b = ((h1 * 16i32) + h2) as u8
        p = p + 2usize
      } else if e >= 48u8 && e <= 51u8 {
        if p + 1usize >= n { return ERR_SYNTAX }
        let o2: u8 = src[p]
        let o3: u8 = src[p + 1usize]
        if o2 < 48u8 || o2 > 55u8 || o3 < 48u8 || o3 > 55u8 { return ERR_SYNTAX }
        let v: i32 = ((e - 48u8) as i32) * 64i32 + ((o2 - 48u8) as i32) * 8i32 + ((o3 - 48u8) as i32)
        if v > 255i32 { return ERR_SYNTAX }
        out_b = v as u8
        p = p + 2usize
      } else {
        return ERR_SYNTAX
      }
      let cur: usize = pool_len[0usize]
      if cur >= pool.len() { return ERR_CAPACITY }
      pool[cur] = out_b
      pool_len[0usize] = cur + 1usize
    } else {
      let cur: usize = pool_len[0usize]
      if cur >= pool.len() { return ERR_CAPACITY }
      pool[cur] = c
      pool_len[0usize] = cur + 1usize
      p = p + 1usize
    }
  }
  if !closed { return ERR_SYNTAX }
  let _b: bool = is_bytes
  pos[0usize] = p
  out_off[0usize] = start as u32
  out_len[0usize] = (pool_len[0usize] - start) as u32
  return OK
}

fn cel_lex(
  src: &[u8], n: usize,
  tk_kind: &mut [u8], tk_a: &mut [u32], tk_b: &mut [u32],
  tk_i64: &mut [u64], tk_f64: &mut [f64],
  pool: &mut [u8], pool_len: &mut [usize],
  n_toks: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize && n_toks.len() >= 1usize
  requires pool_len.len() >= 1usize
{
  if n > src.len() { return ERR_SYNTAX }
  let mut p: usize = 0usize
  let mut nt: usize = 0usize
  region lr {
    let mut pbox = alloc<usize>(1usize) in lr
    let mut obox = alloc<u32>(1usize) in lr
    let mut lbox = alloc<u32>(1usize) in lr
    let mut fbox = alloc<f64>(1usize) in lr
    while p < n && p < src.len() {
      let c: u8 = src[p]
      if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 12u8 {
        p = p + 1usize
        continue
      }
      // Line comment //
      let p1: usize = p + 1usize
      if c == 47u8 && p1 < n && p1 < src.len() && src[p1] == 47u8 {
        p = p + 2usize
        while p < n && p < src.len() {
          if src[p] == 10u8 { break }
          p = p + 1usize
        }
        continue
      }
      if nt + 1usize >= 4096usize { return ERR_CAPACITY }
      let ntm: usize = nt & 4095usize
      // Raw or bytes string prefixes: r"...", R'...', b"...", B'...', rb"...", br"..."
      let mut str_handled: bool = false
      let mut is_raw: bool = false
      let mut is_bytes: bool = false
      let mut qpos: usize = p
      let p2: usize = p + 2usize
      if (c == 114u8 || c == 82u8) && p1 < n && p1 < src.len() {
        let c1: u8 = src[p1]
        if c1 == 34u8 || c1 == 39u8 {
          is_raw = true; qpos = p1; str_handled = true
        } else if (c1 == 98u8 || c1 == 66u8) && p2 < n && p2 < src.len() {
          let c2s: u8 = src[p2]
          if c2s == 34u8 || c2s == 39u8 {
            is_raw = true; is_bytes = true; qpos = p2; str_handled = true
          }
        }
      } else if (c == 98u8 || c == 66u8) && p1 < n && p1 < src.len() {
        let c1: u8 = src[p1]
        if c1 == 34u8 || c1 == 39u8 {
          is_bytes = true; qpos = p1; str_handled = true
        } else if (c1 == 114u8 || c1 == 82u8) && p2 < n && p2 < src.len() {
          let c2s: u8 = src[p2]
          if c2s == 34u8 || c2s == 39u8 {
            is_raw = true; is_bytes = true; qpos = p2; str_handled = true
          }
        }
      } else if c == 34u8 || c == 39u8 {
        qpos = p; str_handled = true
      }

      if str_handled {
        if qpos >= src.len() { return ERR_SYNTAX }
        let q: u8 = src[qpos]
        pbox[0usize] = qpos + 1usize
        let rc: i32 = lex_string(src, n, pbox, q, is_raw, is_bytes, pool, pool_len, obox, lbox)
        if rc != OK { return rc }
        p = pbox[0usize]
        tk_kind[ntm] = if is_bytes { TK_BYTES } else { TK_STR }
        tk_a[ntm] = obox[0usize]
        tk_b[ntm] = lbox[0usize]
        tk_i64[ntm] = 0u64
        tk_f64[ntm] = 0.0f64
        nt = nt + 1usize
        continue
      }

      // Numbers: int (dec/hex) or double
      let dot_num: bool = c == 46u8 && p1 < n && p1 < src.len() && src[p1] >= 48u8 && src[p1] <= 57u8
      if (c >= 48u8 && c <= 57u8) || dot_num {
        let start: usize = p
        if c == 48u8 && p1 < n && p1 < src.len() {
          let xch: u8 = src[p1]
          if xch == 120u8 || xch == 88u8 {
            p = p + 2usize
            if p >= n || p >= src.len() || hex_val(src[p]) < 0i32 { return ERR_SYNTAX }
            let mut acc: u64 = 0u64
            while p < n && p < src.len() {
              let hv: i32 = hex_val(src[p])
              if hv < 0i32 { break }
              if acc > (I64_MIN_U64 - (hv as u64)) / 16u64 { return ERR_OVERFLOW }
              acc = acc * 16u64 + (hv as u64)
              p = p + 1usize
            }
            tk_kind[ntm] = TK_INT
            tk_a[ntm] = 0u32; tk_b[ntm] = 0u32; tk_i64[ntm] = acc; tk_f64[ntm] = 0.0f64
            nt = nt + 1usize
            continue
          }
        }
        let mut is_flt: bool = false
        while p < n && p < src.len() {
          let dc: u8 = src[p]
          if dc < 48u8 || dc > 57u8 { break }
          p = p + 1usize
        }
        if p < n && p < src.len() && src[p] == 46u8 {
          let pf1: usize = p + 1usize
          if pf1 < n && pf1 < src.len() && src[pf1] >= 48u8 && src[pf1] <= 57u8 {
            is_flt = true
            p = pf1
            while p < n && p < src.len() {
              let dc: u8 = src[p]
              if dc < 48u8 || dc > 57u8 { break }
              p = p + 1usize
            }
          }
        }
        if p < n && p < src.len() {
          let ec: u8 = src[p]
          if ec == 101u8 || ec == 69u8 {
            is_flt = true
            p = p + 1usize
            if p < n && p < src.len() {
              let sc: u8 = src[p]
              if sc == 43u8 || sc == 45u8 { p = p + 1usize }
            }
            if p >= n || p >= src.len() { return ERR_SYNTAX }
            let ec0: u8 = src[p]
            if ec0 < 48u8 || ec0 > 57u8 { return ERR_SYNTAX }
            while p < n && p < src.len() {
              let dc: u8 = src[p]
              if dc < 48u8 || dc > 57u8 { break }
              p = p + 1usize
            }
          }
        }
        if is_flt {
          if !parse_f64_bytes(src, start, p - start, fbox) { return ERR_SYNTAX }
          tk_kind[ntm] = TK_DOUBLE
          tk_a[ntm] = 0u32; tk_b[ntm] = 0u32; tk_i64[ntm] = 0u64; tk_f64[ntm] = fbox[0usize]
          nt = nt + 1usize
        } else {
          let mut acc: u64 = 0u64
          let mut q: usize = start
          while q < p && q < src.len() {
            let d: u64 = (src[q] - 48u8) as u64
            if acc > (I64_MIN_U64 - d) / 10u64 { return ERR_OVERFLOW }
            acc = acc * 10u64 + d
            q = q + 1usize
          }
          tk_kind[ntm] = TK_INT
          tk_a[ntm] = 0u32; tk_b[ntm] = 0u32; tk_i64[ntm] = acc; tk_f64[ntm] = 0.0f64
          nt = nt + 1usize
        }
        continue
      }

      // Identifiers & keywords
      if is_ident_start(c) {
        let start: usize = p
        while p < n && p < src.len() {
          if !is_ident_cont(src[p]) { break }
          p = p + 1usize
        }
        let ilen: usize = p - start
        if bytes_eq_str(src, start, ilen, "true") {
          tk_kind[ntm] = TK_TRUE; tk_a[ntm] = 0u32; tk_b[ntm] = 0u32
        } else if bytes_eq_str(src, start, ilen, "false") {
          tk_kind[ntm] = TK_FALSE; tk_a[ntm] = 0u32; tk_b[ntm] = 0u32
        } else if bytes_eq_str(src, start, ilen, "null") {
          tk_kind[ntm] = TK_NULL; tk_a[ntm] = 0u32; tk_b[ntm] = 0u32
        } else if bytes_eq_str(src, start, ilen, "in") {
          tk_kind[ntm] = TK_IN; tk_a[ntm] = 0u32; tk_b[ntm] = 0u32
        } else {
          let cur: usize = pool_len[0usize]
          if cur + ilen > pool.len() { return ERR_CAPACITY }
          for i in 0usize..ilen {
            let si: usize = start + i
            if si >= src.len() { return ERR_SYNTAX }
            pool[cur + i] = src[si]
          }
          pool_len[0usize] = cur + ilen
          tk_kind[ntm] = TK_IDENT
          tk_a[ntm] = cur as u32
          tk_b[ntm] = ilen as u32
        }
        tk_i64[ntm] = 0u64; tk_f64[ntm] = 0.0f64
        nt = nt + 1usize
        continue
      }

      // Two-char operators
      if p1 < n && p1 < src.len() {
        let c2: u8 = src[p1]
        if c == 124u8 && c2 == 124u8 { tk_kind[ntm] = TK_OR; nt = nt + 1usize; p = p + 2usize; continue }
        if c == 38u8 && c2 == 38u8 { tk_kind[ntm] = TK_AND; nt = nt + 1usize; p = p + 2usize; continue }
        if c == 61u8 && c2 == 61u8 { tk_kind[ntm] = TK_EQ; nt = nt + 1usize; p = p + 2usize; continue }
        if c == 33u8 && c2 == 61u8 { tk_kind[ntm] = TK_NE; nt = nt + 1usize; p = p + 2usize; continue }
        if c == 60u8 && c2 == 61u8 { tk_kind[ntm] = TK_LE; nt = nt + 1usize; p = p + 2usize; continue }
        if c == 62u8 && c2 == 61u8 { tk_kind[ntm] = TK_GE; nt = nt + 1usize; p = p + 2usize; continue }
      }

      // Single-char tokens
      let mut k: u8 = 255u8
      if c == 40u8 { k = TK_LPAREN }
      else if c == 41u8 { k = TK_RPAREN }
      else if c == 91u8 { k = TK_LBRACK }
      else if c == 93u8 { k = TK_RBRACK }
      else if c == 123u8 { k = TK_LBRACE }
      else if c == 125u8 { k = TK_RBRACE }
      else if c == 46u8 { k = TK_DOT }
      else if c == 44u8 { k = TK_COMMA }
      else if c == 58u8 { k = TK_COLON }
      else if c == 63u8 { k = TK_QUEST }
      else if c == 60u8 { k = TK_LT }
      else if c == 62u8 { k = TK_GT }
      else if c == 43u8 { k = TK_PLUS }
      else if c == 45u8 { k = TK_MINUS }
      else if c == 42u8 { k = TK_STAR }
      else if c == 47u8 { k = TK_SLASH }
      else if c == 37u8 { k = TK_PERCENT }
      else if c == 33u8 { k = TK_BANG }
      if k == 255u8 { return ERR_SYNTAX }
      tk_kind[ntm] = k; tk_a[ntm] = 0u32; tk_b[ntm] = 0u32; tk_i64[ntm] = 0u64; tk_f64[ntm] = 0.0f64
      nt = nt + 1usize
      p = p + 1usize
    }
    let nte: usize = nt & 4095usize
    tk_kind[nte] = TK_EOF; tk_a[nte] = 0u32; tk_b[nte] = 0u32; tk_i64[nte] = 0u64; tk_f64[nte] = 0.0f64
    n_toks[0usize] = nt + 1usize
    return OK
  }
}

// ============================================================================
// 6. Recursive-Descent CEL Parser (Exact CEL Precedence + Depth Guard)
// ============================================================================

fn ast_add(
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  k: u8, a: u32, b: u32, c: u32, d: u32, iv: i64, fv: f64
) -> i32
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires n_nodes.len() >= 1usize
{
  let idx: usize = n_nodes[0usize]
  if idx >= 4096usize { return ERR_CAPACITY }
  let im: usize = idx & 4095usize
  nd_kind[im] = k; nd_a[im] = a; nd_b[im] = b; nd_c[im] = c; nd_d[im] = d
  nd_i64[im] = iv; nd_f64[im] = fv
  n_nodes[0usize] = idx + 1usize
  return idx as i32
}

fn parse_cond(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let c_id: i32 = parse_or(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if c_id < 0i32 { return c_id }
  if tk_kind[ti[0usize]] == TK_QUEST {
    ti[0usize] = ti[0usize] + 1usize
    let t_id: i32 = parse_cond(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if t_id < 0i32 { return t_id }
    if tk_kind[ti[0usize]] != TK_COLON { return ERR_SYNTAX }
    ti[0usize] = ti[0usize] + 1usize
    let e_id: i32 = parse_cond(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if e_id < 0i32 { return e_id }
    return ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_TERNARY, c_id as u32, t_id as u32, e_id as u32, 0u32, 0i64, 0.0f64
    )
  }
  return c_id
}

fn parse_or(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut lhs: i32 = parse_and(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if lhs < 0i32 { return lhs }
  while tk_kind[ti[0usize]] == TK_OR {
    ti[0usize] = ti[0usize] + 1usize
    let rhs: i32 = parse_and(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if rhs < 0i32 { return rhs }
    lhs = ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_BINARY, BOP_OR, lhs as u32, rhs as u32, 0u32, 0i64, 0.0f64
    )
    if lhs < 0i32 { return lhs }
  }
  return lhs
}

fn parse_and(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut lhs: i32 = parse_rel(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if lhs < 0i32 { return lhs }
  while tk_kind[ti[0usize]] == TK_AND {
    ti[0usize] = ti[0usize] + 1usize
    let rhs: i32 = parse_rel(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if rhs < 0i32 { return rhs }
    lhs = ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_BINARY, BOP_AND, lhs as u32, rhs as u32, 0u32, 0i64, 0.0f64
    )
    if lhs < 0i32 { return lhs }
  }
  return lhs
}

fn parse_rel(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut lhs: i32 = parse_add(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if lhs < 0i32 { return lhs }
  while true {
    let k: u8 = tk_kind[ti[0usize]]
    let mut op: u32 = 0u32
    if k == TK_EQ { op = BOP_EQ }
    else if k == TK_NE { op = BOP_NE }
    else if k == TK_LT { op = BOP_LT }
    else if k == TK_LE { op = BOP_LE }
    else if k == TK_GT { op = BOP_GT }
    else if k == TK_GE { op = BOP_GE }
    else if k == TK_IN { op = BOP_IN }
    else { break }
    ti[0usize] = ti[0usize] + 1usize
    let rhs: i32 = parse_add(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if rhs < 0i32 { return rhs }
    lhs = ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_BINARY, op, lhs as u32, rhs as u32, 0u32, 0i64, 0.0f64
    )
    if lhs < 0i32 { return lhs }
  }
  return lhs
}

fn parse_add(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut lhs: i32 = parse_mul(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if lhs < 0i32 { return lhs }
  while true {
    let k: u8 = tk_kind[ti[0usize]]
    let mut op: u32 = 0u32
    if k == TK_PLUS { op = BOP_ADD }
    else if k == TK_MINUS { op = BOP_SUB }
    else { break }
    ti[0usize] = ti[0usize] + 1usize
    let rhs: i32 = parse_mul(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if rhs < 0i32 { return rhs }
    lhs = ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_BINARY, op, lhs as u32, rhs as u32, 0u32, 0i64, 0.0f64
    )
    if lhs < 0i32 { return lhs }
  }
  return lhs
}

fn parse_mul(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut lhs: i32 = parse_unary(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if lhs < 0i32 { return lhs }
  while true {
    let k: u8 = tk_kind[ti[0usize]]
    let mut op: u32 = 0u32
    if k == TK_STAR { op = BOP_MUL }
    else if k == TK_SLASH { op = BOP_DIV }
    else if k == TK_PERCENT { op = BOP_MOD }
    else { break }
    ti[0usize] = ti[0usize] + 1usize
    let rhs: i32 = parse_unary(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if rhs < 0i32 { return rhs }
    lhs = ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_BINARY, op, lhs as u32, rhs as u32, 0u32, 0i64, 0.0f64
    )
    if lhs < 0i32 { return lhs }
  }
  return lhs
}

fn parse_unary(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let k: u8 = tk_kind[ti[0usize]]
  if k == TK_BANG {
    ti[0usize] = ti[0usize] + 1usize
    let sub: i32 = parse_unary(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if sub < 0i32 { return sub }
    return ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_UNARY, UOP_NOT, sub as u32, 0u32, 0u32, 0i64, 0.0f64
    )
  }
  if k == TK_MINUS {
    // Special case: -9223372036854775808 -> INT64_MIN literal directly
    if tk_kind[ti[0usize] + 1usize] == TK_INT && tk_i64[ti[0usize] + 1usize] == I64_MIN_U64 {
      ti[0usize] = ti[0usize] + 2usize
      let min_v: i64 = I64_MIN_U64 as i64
      return ast_add(
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
        AST_INT, 0u32, 0u32, 0u32, 0u32, min_v, 0.0f64
      )
    }
    ti[0usize] = ti[0usize] + 1usize
    let sub: i32 = parse_unary(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if sub < 0i32 { return sub }
    return ast_add(
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
      AST_UNARY, UOP_NEG, sub as u32, 0u32, 0u32, 0i64, 0.0f64
    )
  }
  return parse_postfix(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
}

fn parse_arg_list(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize, end_tok: u8,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize],
  out_start: &mut [u32], out_count: &mut [u32]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires out_start.len() >= 1usize && out_count.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  region ar {
    let mut tmp = alloc<u32>(128usize) in ar
    let mut cnt: usize = 0usize
    if tk_kind[ti[0usize]] != end_tok {
      while true {
        let e: i32 = parse_cond(
          tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
        )
        if e < 0i32 { return e }
        if cnt >= 128usize { return ERR_CAPACITY }
        tmp[cnt] = e as u32
        cnt = cnt + 1usize
        if tk_kind[ti[0usize]] == TK_COMMA {
          ti[0usize] = ti[0usize] + 1usize
          if tk_kind[ti[0usize]] == end_tok { break }
        } else {
          break
        }
      }
    }
    if tk_kind[ti[0usize]] != end_tok { return ERR_SYNTAX }
    ti[0usize] = ti[0usize] + 1usize
    let base: usize = n_args[0usize]
    if base + cnt > MAX_ARGS { return ERR_CAPACITY }
    for i in 0usize..cnt { args[base + i] = tmp[i] }
    n_args[0usize] = base + cnt
    out_start[0usize] = base as u32
    out_count[0usize] = cnt as u32
    return OK
  }
}

fn parse_postfix(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  let mut expr: i32 = parse_primary(
    tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
    nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
  )
  if expr < 0i32 { return expr }
  region pr {
    let mut astart = alloc<u32>(1usize) in pr
    let mut acnt = alloc<u32>(1usize) in pr
    while true {
      let k: u8 = tk_kind[ti[0usize]]
      if k == TK_DOT {
        ti[0usize] = ti[0usize] + 1usize
        if tk_kind[ti[0usize]] != TK_IDENT { return ERR_SYNTAX }
        let foff: u32 = tk_a[ti[0usize]]
        let flen: u32 = tk_b[ti[0usize]]
        ti[0usize] = ti[0usize] + 1usize
        if tk_kind[ti[0usize]] == TK_LPAREN {
          ti[0usize] = ti[0usize] + 1usize
          let rc: i32 = parse_arg_list(
            tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize, TK_RPAREN,
            nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args,
            astart, acnt
          )
          if rc != OK { return rc }
          // AST_METHOD: a = recv, b = foff, c = flen, d = (astart | (acnt << 16))
          let packed: u32 = (astart[0usize] & 65535u32) | (acnt[0usize] << 16u32)
          expr = ast_add(
            nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
            AST_METHOD, expr as u32, foff, flen, packed, 0i64, 0.0f64
          )
          if expr < 0i32 { return expr }
        } else {
          expr = ast_add(
            nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
            AST_SELECT, expr as u32, foff, flen, 0u32, 0i64, 0.0f64
          )
          if expr < 0i32 { return expr }
        }
      } else if k == TK_LBRACK {
        ti[0usize] = ti[0usize] + 1usize
        let idx_e: i32 = parse_cond(
          tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
        )
        if idx_e < 0i32 { return idx_e }
        if tk_kind[ti[0usize]] != TK_RBRACK { return ERR_SYNTAX }
        ti[0usize] = ti[0usize] + 1usize
        expr = ast_add(
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
          AST_INDEX, expr as u32, idx_e as u32, 0u32, 0u32, 0i64, 0.0f64
        )
        if expr < 0i32 { return expr }
      } else {
        break
      }
    }
    return expr
  }
}

fn parse_primary(
  tk_kind: &[u8], tk_a: &[u32], tk_b: &[u32], tk_i64: &[u64], tk_f64: &[f64],
  ti: &mut [usize], depth: usize,
  nd_kind: &mut [u8], nd_a: &mut [u32], nd_b: &mut [u32], nd_c: &mut [u32], nd_d: &mut [u32],
  nd_i64: &mut [i64], nd_f64: &mut [f64], n_nodes: &mut [usize],
  args: &mut [u32], n_args: &mut [usize]
) -> i32
  requires tk_kind.len() == 4096usize && tk_a.len() == 4096usize && tk_b.len() == 4096usize
  requires tk_i64.len() == 4096usize && tk_f64.len() == 4096usize
  requires ti.len() >= 1usize && n_nodes.len() >= 1usize && n_args.len() >= 1usize
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let cur: usize = ti[0usize] & 4095usize
  let k: u8 = tk_kind[cur]
  if k == TK_NULL {
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_NULL, 0u32, 0u32, 0u32, 0u32, 0i64, 0.0f64)
  }
  if k == TK_TRUE {
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_BOOL, 1u32, 0u32, 0u32, 0u32, 1i64, 0.0f64)
  }
  if k == TK_FALSE {
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_BOOL, 0u32, 0u32, 0u32, 0u32, 0i64, 0.0f64)
  }
  if k == TK_INT {
    let v: u64 = tk_i64[cur]
    if v > I64_MAX_U64 { return ERR_OVERFLOW }
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_INT, 0u32, 0u32, 0u32, 0u32, v as i64, 0.0f64)
  }
  if k == TK_DOUBLE {
    let fv: f64 = tk_f64[cur]
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_DOUBLE, 0u32, 0u32, 0u32, 0u32, 0i64, fv)
  }
  if k == TK_STR {
    let off: u32 = tk_a[cur]; let len: u32 = tk_b[cur]
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_STR, off, len, 0u32, 0u32, 0i64, 0.0f64)
  }
  if k == TK_BYTES {
    let off: u32 = tk_a[cur]; let len: u32 = tk_b[cur]
    ti[0usize] = cur + 1usize
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_BYTES, off, len, 0u32, 0u32, 0i64, 0.0f64)
  }
  if k == TK_IDENT {
    let off: u32 = tk_a[cur]; let len: u32 = tk_b[cur]
    ti[0usize] = cur + 1usize
    if tk_kind[ti[0usize] & 4095usize] == TK_LPAREN {
      ti[0usize] = ti[0usize] + 1usize
      region cr {
        let mut astart = alloc<u32>(1usize) in cr
        let mut acnt = alloc<u32>(1usize) in cr
        let rc: i32 = parse_arg_list(
          tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize, TK_RPAREN,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args,
          astart, acnt
        )
        if rc != OK { return rc }
        return ast_add(
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
          AST_CALL, off, len, astart[0usize], acnt[0usize], 0i64, 0.0f64
        )
      }
    }
    return ast_add(nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, AST_IDENT, off, len, 0u32, 0u32, 0i64, 0.0f64)
  }
  if k == TK_LPAREN {
    ti[0usize] = cur + 1usize
    let e: i32 = parse_cond(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if e < 0i32 { return e }
    if tk_kind[ti[0usize] & 4095usize] != TK_RPAREN { return ERR_SYNTAX }
    ti[0usize] = ti[0usize] + 1usize
    return e
  }
  if k == TK_LBRACK {
    ti[0usize] = cur + 1usize
    region lr {
      let mut astart = alloc<u32>(1usize) in lr
      let mut acnt = alloc<u32>(1usize) in lr
      let rc: i32 = parse_arg_list(
        tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize, TK_RBRACK,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args,
        astart, acnt
      )
      if rc != OK { return rc }
      return ast_add(
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
        AST_LIST, astart[0usize], acnt[0usize], 0u32, 0u32, 0i64, 0.0f64
      )
    }
  }
  if k == TK_LBRACE {
    ti[0usize] = cur + 1usize
    region mr {
      let mut tmp = alloc<u32>(256usize) in mr
      let mut pairs: usize = 0usize
      if tk_kind[ti[0usize] & 4095usize] != TK_RBRACE {
        while true {
          let ke: i32 = parse_cond(
            tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
            nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
          )
          if ke < 0i32 { return ke }
          if tk_kind[ti[0usize] & 4095usize] != TK_COLON { return ERR_SYNTAX }
          ti[0usize] = ti[0usize] + 1usize
          let ve: i32 = parse_cond(
            tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, depth + 1usize,
            nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
          )
          if ve < 0i32 { return ve }
          if pairs >= 128usize { return ERR_CAPACITY }
          tmp[(pairs * 2usize) & 255usize] = ke as u32
          tmp[(pairs * 2usize + 1usize) & 255usize] = ve as u32
          pairs = pairs + 1usize
          if tk_kind[ti[0usize] & 4095usize] == TK_COMMA {
            ti[0usize] = ti[0usize] + 1usize
            if tk_kind[ti[0usize] & 4095usize] == TK_RBRACE { break }
          } else {
            break
          }
        }
      }
      if tk_kind[ti[0usize]] != TK_RBRACE { return ERR_SYNTAX }
      ti[0usize] = ti[0usize] + 1usize
      let base: usize = n_args[0usize]
      if base + pairs * 2usize > MAX_ARGS { return ERR_CAPACITY }
      for i in 0usize..(pairs * 2usize) { args[base + i] = tmp[i] }
      n_args[0usize] = base + pairs * 2usize
      return ast_add(
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes,
        AST_MAP, base as u32, pairs as u32, 0u32, 0u32, 0i64, 0.0f64
      )
    }
  }
  return ERR_SYNTAX
}

// ============================================================================
// 7. Static Type Checker (AST Pass: Operators, Built-ins, Macros, Local Scope)
// ============================================================================

fn type_compat(actual: u8, expected: u8) -> bool {
  return actual == T_DYN || expected == T_DYN || actual == expected
}

fn tc_node(
  nid: usize, depth: usize,
  nd_kind: &[u8], nd_a: &[u32], nd_b: &[u32], nd_c: &[u32], nd_d: &[u32],
  args: &[u32], pool: &[u8],
  nd_type: &mut [u8],
  loc_off: &mut [u32], loc_len: &mut [u32], n_loc: usize
) -> i32
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_type.len() == 4096usize
  requires args.len() == 4096usize && loc_off.len() == 32usize && loc_len.len() == 32usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let nm: usize = nid & 4095usize
  let k: u8 = nd_kind[nm]
  if k == AST_NULL { nd_type[nm] = T_NULL; return OK }
  if k == AST_BOOL { nd_type[nm] = T_BOOL; return OK }
  if k == AST_INT { nd_type[nm] = T_INT; return OK }
  if k == AST_DOUBLE { nd_type[nm] = T_DOUBLE; return OK }
  if k == AST_STR { nd_type[nm] = T_STRING; return OK }
  if k == AST_BYTES { nd_type[nm] = T_BYTES; return OK }
  if k == AST_IDENT {
    nd_type[nm] = T_DYN
    return OK
  }
  if k == AST_LIST {
    let base: usize = nd_a[nm] as usize
    let cnt: usize = nd_b[nm] as usize
    for i in 0usize..cnt {
      let rc: i32 = tc_node(args[(base + i) & 4095usize] as usize, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc != OK { return rc }
    }
    nd_type[nm] = T_LIST
    return OK
  }
  if k == AST_MAP {
    let base: usize = nd_a[nm] as usize
    let pairs: usize = nd_b[nm] as usize
    for i in 0usize..pairs {
      let kn: usize = (args[(base + i * 2usize) & 4095usize] as usize) & 4095usize
      let vn: usize = (args[(base + i * 2usize + 1usize) & 4095usize] as usize) & 4095usize
      let rc1: i32 = tc_node(kn, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc1 != OK { return rc1 }
      let kt: u8 = nd_type[kn]
      if kt != T_DYN && kt != T_INT && kt != T_BOOL && kt != T_STRING { return ERR_TYPE }
      let rc2: i32 = tc_node(vn, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc2 != OK { return rc2 }
    }
    nd_type[nm] = T_MAP
    return OK
  }
  if k == AST_SELECT {
    let recv: usize = (nd_a[nm] as usize) & 4095usize
    let rc: i32 = tc_node(recv, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc != OK { return rc }
    if !type_compat(nd_type[recv], T_MAP) { return ERR_TYPE }
    nd_type[nm] = T_DYN
    return OK
  }
  if k == AST_INDEX {
    let recv: usize = (nd_a[nm] as usize) & 4095usize
    let idx: usize = (nd_b[nm] as usize) & 4095usize
    let rc1: i32 = tc_node(recv, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc1 != OK { return rc1 }
    let rc2: i32 = tc_node(idx, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc2 != OK { return rc2 }
    let rt: u8 = nd_type[recv]
    let it: u8 = nd_type[idx]
    if rt != T_DYN && rt != T_LIST && rt != T_MAP { return ERR_TYPE }
    if rt == T_LIST && !type_compat(it, T_INT) { return ERR_TYPE }
    nd_type[nm] = T_DYN
    return OK
  }
  if k == AST_UNARY {
    let op: u32 = nd_a[nm]
    let sub: usize = (nd_b[nm] as usize) & 4095usize
    let rc: i32 = tc_node(sub, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc != OK { return rc }
    let st: u8 = nd_type[sub]
    if op == UOP_NOT {
      if !type_compat(st, T_BOOL) { return ERR_TYPE }
      nd_type[nm] = T_BOOL
      return OK
    }
    if op == UOP_NEG {
      if st != T_DYN && st != T_INT && st != T_DOUBLE { return ERR_TYPE }
      nd_type[nm] = st
      return OK
    }
    return ERR_SYNTAX
  }
  if k == AST_BINARY {
    let op: u32 = nd_a[nm]
    let lhs: usize = (nd_b[nm] as usize) & 4095usize
    let rhs: usize = (nd_c[nm] as usize) & 4095usize
    let rc1: i32 = tc_node(lhs, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc1 != OK { return rc1 }
    let rc2: i32 = tc_node(rhs, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc2 != OK { return rc2 }
    let lt: u8 = nd_type[lhs]
    let rt: u8 = nd_type[rhs]
    if op == BOP_AND || op == BOP_OR {
      if !type_compat(lt, T_BOOL) || !type_compat(rt, T_BOOL) { return ERR_TYPE }
      nd_type[nm] = T_BOOL
      return OK
    }
    if op == BOP_EQ || op == BOP_NE {
      nd_type[nm] = T_BOOL
      return OK
    }
    if op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE {
      if lt != T_DYN && rt != T_DYN && lt != rt { return ERR_TYPE }
      if lt == T_LIST || lt == T_MAP || lt == T_NULL || rt == T_LIST || rt == T_MAP || rt == T_NULL { return ERR_TYPE }
      nd_type[nm] = T_BOOL
      return OK
    }
    if op == BOP_IN {
      if rt != T_DYN && rt != T_LIST && rt != T_MAP { return ERR_TYPE }
      nd_type[nm] = T_BOOL
      return OK
    }
    if op == BOP_ADD {
      if lt != T_DYN && rt != T_DYN && lt != rt { return ERR_TYPE }
      let mut t: u8 = rt
      if lt != T_DYN { t = lt }
      if t != T_DYN && t != T_INT && t != T_DOUBLE && t != T_STRING && t != T_BYTES && t != T_LIST { return ERR_TYPE }
      nd_type[nm] = t
      return OK
    }
    if op == BOP_SUB || op == BOP_MUL || op == BOP_DIV {
      if lt != T_DYN && rt != T_DYN && lt != rt { return ERR_TYPE }
      let mut t: u8 = rt
      if lt != T_DYN { t = lt }
      if t != T_DYN && t != T_INT && t != T_DOUBLE { return ERR_TYPE }
      nd_type[nm] = t
      return OK
    }
    if op == BOP_MOD {
      if !type_compat(lt, T_INT) || !type_compat(rt, T_INT) { return ERR_TYPE }
      nd_type[nm] = T_INT
      return OK
    }
    return ERR_SYNTAX
  }
  if k == AST_TERNARY {
    let cn: usize = (nd_a[nm] as usize) & 4095usize
    let tn: usize = (nd_b[nm] as usize) & 4095usize
    let en: usize = (nd_c[nm] as usize) & 4095usize
    let rc1: i32 = tc_node(cn, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc1 != OK { return rc1 }
    if !type_compat(nd_type[cn], T_BOOL) { return ERR_TYPE }
    let rc2: i32 = tc_node(tn, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc2 != OK { return rc2 }
    let rc3: i32 = tc_node(en, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rc3 != OK { return rc3 }
    let tt: u8 = nd_type[tn]
    let et: u8 = nd_type[en]
    nd_type[nm] = if tt == et { tt } else { T_DYN }
    return OK
  }
  if k == AST_CALL {
    let foff: usize = nd_a[nm] as usize
    let flen: usize = nd_b[nm] as usize
    let abase: usize = nd_c[nm] as usize
    let acnt: usize = nd_d[nm] as usize
    if bytes_eq_str(pool, foff, flen, "has") {
      if acnt != 1usize { return ERR_ARITY }
      let arg0: usize = (args[abase & 4095usize] as usize) & 4095usize
      if nd_kind[arg0] != AST_SELECT { return ERR_SYNTAX }
      let target0: usize = (nd_a[arg0] as usize) & 4095usize
      let rc: i32 = tc_node(target0, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc != OK { return rc }
      if !type_compat(nd_type[target0], T_MAP) { return ERR_TYPE }
      nd_type[nm] = T_BOOL
      return OK
    }
    for i in 0usize..acnt {
      let rc: i32 = tc_node(args[(abase + i) & 4095usize] as usize, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc != OK { return rc }
    }
    if bytes_eq_str(pool, foff, flen, "size") {
      if acnt != 1usize { return ERR_ARITY }
      let at: u8 = nd_type[(args[abase & 4095usize] as usize) & 4095usize]
      if at != T_DYN && at != T_STRING && at != T_BYTES && at != T_LIST && at != T_MAP { return ERR_TYPE }
      nd_type[nm] = T_INT; return OK
    }
    if bytes_eq_str(pool, foff, flen, "matches") {
      if acnt != 2usize { return ERR_ARITY }
      if !type_compat(nd_type[(args[abase & 4095usize] as usize) & 4095usize], T_STRING) || !type_compat(nd_type[(args[(abase + 1usize) & 4095usize] as usize) & 4095usize], T_STRING) { return ERR_TYPE }
      nd_type[nm] = T_BOOL; return OK
    }
    if bytes_eq_str(pool, foff, flen, "contains") || bytes_eq_str(pool, foff, flen, "startsWith") || bytes_eq_str(pool, foff, flen, "endsWith") {
      if acnt != 2usize { return ERR_ARITY }
      if !type_compat(nd_type[(args[abase & 4095usize] as usize) & 4095usize], T_STRING) || !type_compat(nd_type[(args[(abase + 1usize) & 4095usize] as usize) & 4095usize], T_STRING) { return ERR_TYPE }
      nd_type[nm] = T_BOOL; return OK
    }
    if bytes_eq_str(pool, foff, flen, "int") {
      if acnt != 1usize { return ERR_ARITY }
      nd_type[nm] = T_INT; return OK
    }
    if bytes_eq_str(pool, foff, flen, "double") {
      if acnt != 1usize { return ERR_ARITY }
      nd_type[nm] = T_DOUBLE; return OK
    }
    if bytes_eq_str(pool, foff, flen, "string") {
      if acnt != 1usize { return ERR_ARITY }
      nd_type[nm] = T_STRING; return OK
    }
    if bytes_eq_str(pool, foff, flen, "type") {
      if acnt != 1usize { return ERR_ARITY }
      nd_type[nm] = T_STRING; return OK
    }
    return ERR_UNKNOWN_IDENT
  }
  if k == AST_METHOD {
    let recv: usize = (nd_a[nm] as usize) & 4095usize
    let foff: usize = nd_b[nm] as usize
    let flen: usize = nd_c[nm] as usize
    let abase: usize = (nd_d[nm] & 65535u32) as usize
    let acnt: usize = (nd_d[nm] >> 16u32) as usize
    let rcr: i32 = tc_node(recv, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
    if rcr != OK { return rcr }
    let rt: u8 = nd_type[recv]

    // Macros: all, exists, exists_one, filter, map
    let is_all: bool = bytes_eq_str(pool, foff, flen, "all")
    let is_exists: bool = bytes_eq_str(pool, foff, flen, "exists")
    let is_ex1: bool = bytes_eq_str(pool, foff, flen, "exists_one")
    let is_filt: bool = bytes_eq_str(pool, foff, flen, "filter")
    let is_map: bool = bytes_eq_str(pool, foff, flen, "map")
    if is_all || is_exists || is_ex1 || is_filt || is_map {
      if rt != T_DYN && rt != T_LIST && rt != T_MAP { return ERR_TYPE }
      if is_map {
        if acnt != 2usize && acnt != 3usize { return ERR_ARITY }
      } else {
        if acnt != 2usize { return ERR_ARITY }
      }
      let vnode: usize = (args[abase & 4095usize] as usize) & 4095usize
      if nd_kind[vnode] != AST_IDENT { return ERR_SYNTAX }
      if n_loc >= 32usize { return ERR_CAPACITY }
      let lm: usize = n_loc & 31usize
      loc_off[lm] = nd_a[vnode]
      loc_len[lm] = nd_b[vnode]
      let pnode: usize = (args[(abase + 1usize) & 4095usize] as usize) & 4095usize
      let rcp: i32 = tc_node(pnode, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc + 1usize)
      if rcp != OK { return rcp }
      if !is_map || acnt == 3usize {
        if !type_compat(nd_type[pnode], T_BOOL) { return ERR_TYPE }
      }
      if is_map && acnt == 3usize {
        let tnode: usize = (args[(abase + 2usize) & 4095usize] as usize) & 4095usize
        let rct: i32 = tc_node(tnode, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc + 1usize)
        if rct != OK { return rct }
      }
      if is_all || is_exists || is_ex1 { nd_type[nm] = T_BOOL } else { nd_type[nm] = T_LIST }
      return OK
    }

    // Method built-ins
    for i in 0usize..acnt {
      let rc: i32 = tc_node(args[(abase + i) & 4095usize] as usize, depth + 1usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool, nd_type, loc_off, loc_len, n_loc)
      if rc != OK { return rc }
    }
    if bytes_eq_str(pool, foff, flen, "size") {
      if acnt != 0usize { return ERR_ARITY }
      if rt != T_DYN && rt != T_STRING && rt != T_BYTES && rt != T_LIST && rt != T_MAP { return ERR_TYPE }
      nd_type[nm] = T_INT; return OK
    }
    if bytes_eq_str(pool, foff, flen, "contains") || bytes_eq_str(pool, foff, flen, "startsWith") || bytes_eq_str(pool, foff, flen, "endsWith") || bytes_eq_str(pool, foff, flen, "matches") {
      if acnt != 1usize { return ERR_ARITY }
      if !type_compat(rt, T_STRING) || !type_compat(nd_type[(args[abase & 4095usize] as usize) & 4095usize], T_STRING) { return ERR_TYPE }
      nd_type[nm] = T_BOOL; return OK
    }
    return ERR_UNKNOWN_IDENT
  }
  return ERR_SYNTAX
}

// ============================================================================
// 8. Bytecode Compiler (Typed AST -> Compact Flat Bytecode + Pre-Hashed Pool)
// ============================================================================

fn emit_bc(bc_op: &mut [u8], bc_a: &mut [u32], bc_b: &mut [u32], n_bc: &mut [usize], op: u8, a: u32, b: u32) -> i32 {
  let idx: usize = n_bc[0usize]
  if idx >= MAX_BC { return ERR_CAPACITY }
  bc_op[idx] = op; bc_a[idx] = a; bc_b[idx] = b
  n_bc[0usize] = idx + 1usize
  return idx as i32
}

fn add_const_i64(c_i64: &mut [i64], n_ci: &mut [usize], v: i64) -> i32 {
  let idx: usize = n_ci[0usize]
  if idx >= MAX_CONSTS { return ERR_CAPACITY }
  c_i64[idx] = v
  n_ci[0usize] = idx + 1usize
  return idx as i32
}

fn add_const_f64(c_f64: &mut [f64], n_cf: &mut [usize], v: f64) -> i32 {
  let idx: usize = n_cf[0usize]
  if idx >= MAX_CONSTS { return ERR_CAPACITY }
  c_f64[idx] = v
  n_cf[0usize] = idx + 1usize
  return idx as i32
}

fn add_const_str(
  pool: &[u8], off: u32, len: u32,
  c_soff: &mut [u32], c_slen: &mut [u32], c_shash: &mut [u64], n_cs: &mut [usize]
) -> i32 {
  let h: u64 = fnv1a_bytes(pool, off as usize, len as usize)
  let n: usize = n_cs[0usize]
  for i in 0usize..n {
    if c_shash[i] == h && c_slen[i] == len && bytes_eq(pool, c_soff[i] as usize, len as usize, pool, off as usize, len as usize) {
      return i as i32
    }
  }
  if n >= MAX_CONSTS { return ERR_CAPACITY }
  c_soff[n] = off; c_slen[n] = len; c_shash[n] = h
  n_cs[0usize] = n + 1usize
  return n as i32
}

fn find_local(pool: &[u8], off: u32, len: u32, loc_off: &[u32], loc_len: &[u32], n_loc: usize) -> i32 {
  let mut i: usize = n_loc
  while i > 0usize {
    i = i - 1usize
    if loc_len[i] == len && bytes_eq(pool, loc_off[i] as usize, len as usize, pool, off as usize, len as usize) {
      return i as i32
    }
  }
  return -1i32
}

fn compile_node(
  nid: usize, depth: usize,
  nd_kind: &[u8], nd_a: &[u32], nd_b: &[u32], nd_c: &[u32], nd_d: &[u32],
  nd_i64: &[i64], nd_f64: &[f64], args: &[u32], pool: &[u8],
  bc_op: &mut [u8], bc_a: &mut [u32], bc_b: &mut [u32], n_bc: &mut [usize],
  c_i64: &mut [i64], n_ci: &mut [usize],
  c_f64: &mut [f64], n_cf: &mut [usize],
  c_soff: &mut [u32], c_slen: &mut [u32], c_shash: &mut [u64], n_cs: &mut [usize],
  loc_off: &mut [u32], loc_len: &mut [u32], n_loc: usize
) -> i32
  requires nd_kind.len() == 4096usize && nd_a.len() == 4096usize && nd_b.len() == 4096usize
  requires nd_c.len() == 4096usize && nd_d.len() == 4096usize && nd_i64.len() == 4096usize && nd_f64.len() == 4096usize
  requires args.len() == 4096usize && loc_off.len() == 32usize && loc_len.len() == 32usize
  requires n_bc.len() >= 1usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let nm: usize = nid & 4095usize
  let k: u8 = nd_kind[nm]
  if k == AST_NULL {
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_NULL, 0u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_BOOL {
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_BOOL, nd_a[nm], 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_INT {
    let ci: i32 = add_const_i64(c_i64, n_ci, nd_i64[nm])
    if ci < 0i32 { return ci }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_INT, ci as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_DOUBLE {
    let cf: i32 = add_const_f64(c_f64, n_cf, nd_f64[nm])
    if cf < 0i32 { return cf }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_DOUBLE, cf as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_STR {
    let cs: i32 = add_const_str(pool, nd_a[nm], nd_b[nm], c_soff, c_slen, c_shash, n_cs)
    if cs < 0i32 { return cs }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_STR, cs as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_BYTES {
    let cs: i32 = add_const_str(pool, nd_a[nm], nd_b[nm], c_soff, c_slen, c_shash, n_cs)
    if cs < 0i32 { return cs }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CONST_BYTES, cs as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_IDENT {
    let lslot: i32 = find_local(pool, nd_a[nm], nd_b[nm], loc_off, loc_len, n_loc)
    if lslot >= 0i32 {
      let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_LOAD_LOCAL, lslot as u32, 0u32)
      return if rc < 0i32 { rc } else { OK }
    }
    let cs: i32 = add_const_str(pool, nd_a[nm], nd_b[nm], c_soff, c_slen, c_shash, n_cs)
    if cs < 0i32 { return cs }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_LOAD_VAR, cs as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_LIST {
    let base: usize = nd_a[nm] as usize
    let cnt: usize = nd_b[nm] as usize
    for i in 0usize..cnt {
      let rc: i32 = compile_node(
        args[(base + i) & 4095usize] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc != OK { return rc }
    }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_MAKE_LIST, cnt as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_MAP {
    let base: usize = nd_a[nm] as usize
    let pairs: usize = nd_b[nm] as usize
    for i in 0usize..(pairs * 2usize) {
      let rc: i32 = compile_node(
        args[(base + i) & 4095usize] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc != OK { return rc }
    }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_MAKE_MAP, pairs as u32, 0u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_SELECT {
    let tgt: usize = (nd_a[nm] as usize) & 4095usize
    if nd_kind[tgt] == AST_IDENT {
      let lslot: i32 = find_local(pool, nd_a[tgt], nd_b[tgt], loc_off, loc_len, n_loc)
      if lslot < 0i32 {
        let cs_var: i32 = add_const_str(pool, nd_a[tgt], nd_b[tgt], c_soff, c_slen, c_shash, n_cs)
        if cs_var < 0i32 { return cs_var }
        let cs_fld: i32 = add_const_str(pool, nd_b[nm], nd_c[nm], c_soff, c_slen, c_shash, n_cs)
        if cs_fld < 0i32 { return cs_fld }
        let rc_f: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_LOAD_FIELD, cs_var as u32, cs_fld as u32)
        return if rc_f < 0i32 { rc_f } else { OK }
      }
    }
    let rc1: i32 = compile_node(
      tgt, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc1 != OK { return rc1 }
    let cs: i32 = add_const_str(pool, nd_b[nm], nd_c[nm], c_soff, c_slen, c_shash, n_cs)
    if cs < 0i32 { return cs }
    let rc2: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_SELECT, cs as u32, 0u32)
    return if rc2 < 0i32 { rc2 } else { OK }
  }
  if k == AST_INDEX {
    let rc1: i32 = compile_node(
      nd_a[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc1 != OK { return rc1 }
    let rc2: i32 = compile_node(
      nd_b[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc2 != OK { return rc2 }
    let rc3: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_INDEX, 0u32, 0u32)
    return if rc3 < 0i32 { rc3 } else { OK }
  }
  if k == AST_UNARY {
    let rc1: i32 = compile_node(
      nd_b[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc1 != OK { return rc1 }
    let mut op: u8 = OP_NOT
    if nd_a[nm] == UOP_NEG { op = OP_NEG }
    let rc2: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, op, 0u32, 0u32)
    return if rc2 < 0i32 { rc2 } else { OK }
  }
  if k == AST_BINARY {
    let bop: u32 = nd_a[nm]
    let rc1: i32 = compile_node(
      nd_b[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc1 != OK { return rc1 }
    if bop == BOP_AND || bop == BOP_OR {
      let mut lhs_op: u8 = OP_OR_LHS
      let mut mrg_op: u8 = OP_OR_MERGE
      if bop == BOP_AND { lhs_op = OP_AND_LHS; mrg_op = OP_AND_MERGE }
      let j_idx: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, lhs_op, 0u32, 0u32)
      if j_idx < 0i32 { return j_idx }
      let rc2: i32 = compile_node(
        nd_c[nm] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc2 != OK { return rc2 }
      let rc3: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, mrg_op, 0u32, 0u32)
      if rc3 < 0i32 { return rc3 }
      bc_a[j_idx as usize] = n_bc[0usize] as u32
      return OK
    }
    let rc2: i32 = compile_node(
      nd_c[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc2 != OK { return rc2 }
    let mut op: u8 = OP_ADD
    if bop == BOP_ADD { op = OP_ADD }
    else if bop == BOP_SUB { op = OP_SUB }
    else if bop == BOP_MUL { op = OP_MUL }
    else if bop == BOP_DIV { op = OP_DIV }
    else if bop == BOP_MOD { op = OP_MOD }
    else if bop == BOP_EQ { op = OP_EQ }
    else if bop == BOP_NE { op = OP_NE }
    else if bop == BOP_LT { op = OP_LT }
    else if bop == BOP_LE { op = OP_LE }
    else if bop == BOP_GT { op = OP_GT }
    else if bop == BOP_GE { op = OP_GE }
    else if bop == BOP_IN { op = OP_IN }
    let rc3: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, op, 0u32, 0u32)
    return if rc3 < 0i32 { rc3 } else { OK }
  }
  if k == AST_TERNARY {
    let rc1: i32 = compile_node(
      nd_a[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc1 != OK { return rc1 }
    let jf: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_JMP_IF_FALSE, 0u32, 0u32)
    if jf < 0i32 { return jf }
    let rc2: i32 = compile_node(
      nd_b[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc2 != OK { return rc2 }
    let je: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_JMP, 0u32, 0u32)
    if je < 0i32 { return je }
    bc_a[jf as usize] = n_bc[0usize] as u32
    let rc3: i32 = compile_node(
      nd_c[nm] as usize, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rc3 != OK { return rc3 }
    let end_pc: u32 = n_bc[0usize] as u32
    bc_a[je as usize] = end_pc
    bc_b[jf as usize] = end_pc
    return OK
  }
  if k == AST_CALL {
    let foff: usize = nd_a[nm] as usize
    let flen: usize = nd_b[nm] as usize
    let abase: usize = nd_c[nm] as usize
    let acnt: usize = nd_d[nm] as usize
    if bytes_eq_str(pool, foff, flen, "has") {
      let sel: usize = (args[abase & 4095usize] as usize) & 4095usize
      let rc1: i32 = compile_node(
        nd_a[sel] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc1 != OK { return rc1 }
      let cs: i32 = add_const_str(pool, nd_b[sel], nd_c[sel], c_soff, c_slen, c_shash, n_cs)
      if cs < 0i32 { return cs }
      let rc2: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_HAS, cs as u32, 0u32)
      return if rc2 < 0i32 { rc2 } else { OK }
    }
    for i in 0usize..acnt {
      let rc: i32 = compile_node(
        args[(abase + i) & 4095usize] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc != OK { return rc }
    }
    let mut bi: u32 = 0u32
    if bytes_eq_str(pool, foff, flen, "size") { bi = BI_SIZE }
    else if bytes_eq_str(pool, foff, flen, "contains") { bi = BI_CONTAINS }
    else if bytes_eq_str(pool, foff, flen, "startsWith") { bi = BI_STARTS_WITH }
    else if bytes_eq_str(pool, foff, flen, "endsWith") { bi = BI_ENDS_WITH }
    else if bytes_eq_str(pool, foff, flen, "matches") { bi = BI_MATCHES }
    else if bytes_eq_str(pool, foff, flen, "int") { bi = BI_INT }
    else if bytes_eq_str(pool, foff, flen, "double") { bi = BI_DOUBLE }
    else if bytes_eq_str(pool, foff, flen, "string") { bi = BI_STRING }
    else if bytes_eq_str(pool, foff, flen, "type") { bi = BI_TYPE }
    else { return ERR_UNKNOWN_IDENT }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CALL_BUILTIN, bi, acnt as u32)
    return if rc < 0i32 { rc } else { OK }
  }
  if k == AST_METHOD {
    let recv: usize = nd_a[nm] as usize
    let foff: usize = nd_b[nm] as usize
    let flen: usize = nd_c[nm] as usize
    let abase: usize = (nd_d[nm] & 65535u32) as usize
    let acnt: usize = (nd_d[nm] >> 16u32) as usize
    let rcr: i32 = compile_node(
      recv, depth + 1usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, n_loc
    )
    if rcr != OK { return rcr }

    let mut cmode: u32 = 99u32
    if bytes_eq_str(pool, foff, flen, "all") { cmode = COMP_ALL }
    else if bytes_eq_str(pool, foff, flen, "exists") { cmode = COMP_EXISTS }
    else if bytes_eq_str(pool, foff, flen, "exists_one") { cmode = COMP_EXISTS_ONE }
    else if bytes_eq_str(pool, foff, flen, "filter") { cmode = COMP_FILTER }
    else if bytes_eq_str(pool, foff, flen, "map") { cmode = if acnt == 3usize { COMP_MAP3 } else { COMP_MAP2 } }

    if cmode != 99u32 {
      let vnode: usize = (args[abase & 4095usize] as usize) & 4095usize
      if n_loc >= 32usize { return ERR_CAPACITY }
      let lm: usize = n_loc & 31usize
      loc_off[lm] = nd_a[vnode]
      loc_len[lm] = nd_b[vnode]
      let packed_init: u32 = cmode | ((n_loc as u32) << 8u32)
      let init_pc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_COMP_INIT, packed_init, 0u32)
      if init_pc < 0i32 { return init_pc }
      let loop_pc: u32 = n_bc[0usize] as u32
      let next_pc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_COMP_NEXT, 0u32, 0u32)
      if next_pc < 0i32 { return next_pc }

      if cmode == COMP_MAP3 {
        let rc_p: i32 = compile_node(
          args[(abase + 1usize) & 4095usize] as usize, depth + 1usize,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
          bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
          loc_off, loc_len, n_loc + 1usize
        )
        if rc_p != OK { return rc_p }
        let fstep_pc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_COMP_FILTER_STEP, loop_pc, 0u32)
        if fstep_pc < 0i32 { return fstep_pc }
        let rc_t: i32 = compile_node(
          args[(abase + 2usize) & 4095usize] as usize, depth + 1usize,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
          bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
          loc_off, loc_len, n_loc + 1usize
        )
        if rc_t != OK { return rc_t }
        let step_pc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_COMP_STEP, loop_pc, 0u32)
        if step_pc < 0i32 { return step_pc }
        let end_pc: u32 = n_bc[0usize] as u32
        bc_b[init_pc as usize] = end_pc
        bc_a[next_pc as usize] = end_pc
        bc_b[fstep_pc as usize] = end_pc
        bc_b[step_pc as usize] = end_pc
        return OK
      } else {
        let rc_b: i32 = compile_node(
          args[(abase + 1usize) & 4095usize] as usize, depth + 1usize,
          nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
          bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
          loc_off, loc_len, n_loc + 1usize
        )
        if rc_b != OK { return rc_b }
        let step_pc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_COMP_STEP, loop_pc, 0u32)
        if step_pc < 0i32 { return step_pc }
        let end_pc: u32 = n_bc[0usize] as u32
        bc_b[init_pc as usize] = end_pc
        bc_a[next_pc as usize] = end_pc
        bc_b[step_pc as usize] = end_pc
        return OK
      }
    }

    // Method built-ins
    for i in 0usize..acnt {
      let rc: i32 = compile_node(
        args[(abase + i) & 4095usize] as usize, depth + 1usize,
        nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
        bc_op, bc_a, bc_b, n_bc, c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
        loc_off, loc_len, n_loc
      )
      if rc != OK { return rc }
    }
    let mut bi: u32 = 0u32
    if bytes_eq_str(pool, foff, flen, "size") { bi = BI_SIZE }
    else if bytes_eq_str(pool, foff, flen, "contains") { bi = BI_CONTAINS }
    else if bytes_eq_str(pool, foff, flen, "startsWith") { bi = BI_STARTS_WITH }
    else if bytes_eq_str(pool, foff, flen, "endsWith") { bi = BI_ENDS_WITH }
    else if bytes_eq_str(pool, foff, flen, "matches") { bi = BI_MATCHES }
    else { return ERR_UNKNOWN_IDENT }
    let rc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_CALL_BUILTIN, bi, (acnt + 1usize) as u32)
    return if rc < 0i32 { rc } else { OK }
  }
  return ERR_SYNTAX
}

fn cel_compile(
  src: &[u8], src_len: usize,
  pool: &mut [u8], pool_len: &mut [usize],
  bc_op: &mut [u8], bc_a: &mut [u32], bc_b: &mut [u32], n_bc: &mut [usize],
  c_i64: &mut [i64], n_ci: &mut [usize],
  c_f64: &mut [f64], n_cf: &mut [usize],
  c_soff: &mut [u32], c_slen: &mut [u32], c_shash: &mut [u64], n_cs: &mut [usize],
  out_type: &mut [u8]
) -> i32
  requires n_bc.len() >= 1usize && pool_len.len() >= 1usize
{
  region cr {
    let mut tk_kind = alloc<u8>(MAX_TOKS) in cr
    let mut tk_a = alloc<u32>(MAX_TOKS) in cr
    let mut tk_b = alloc<u32>(MAX_TOKS) in cr
    let mut tk_i64 = alloc<u64>(MAX_TOKS) in cr
    let mut tk_f64 = alloc<f64>(MAX_TOKS) in cr
    let mut n_toks = alloc<usize>(1usize) in cr
    n_toks[0usize] = 0usize

    let lrc: i32 = cel_lex(src, src_len, tk_kind, tk_a, tk_b, tk_i64, tk_f64, pool, pool_len, n_toks)
    if lrc != OK { return lrc }

    let mut nd_kind = alloc<u8>(MAX_NODES) in cr
    let mut nd_a = alloc<u32>(MAX_NODES) in cr
    let mut nd_b = alloc<u32>(MAX_NODES) in cr
    let mut nd_c = alloc<u32>(MAX_NODES) in cr
    let mut nd_d = alloc<u32>(MAX_NODES) in cr
    let mut nd_i64 = alloc<i64>(MAX_NODES) in cr
    let mut nd_f64 = alloc<f64>(MAX_NODES) in cr
    let mut nd_type = alloc<u8>(MAX_NODES) in cr
    let mut args = alloc<u32>(MAX_ARGS) in cr
    let mut n_nodes = alloc<usize>(1usize) in cr
    let mut n_args = alloc<usize>(1usize) in cr
    let mut ti = alloc<usize>(1usize) in cr
    n_nodes[0usize] = 0usize; n_args[0usize] = 0usize; ti[0usize] = 0usize

    let root: i32 = parse_cond(
      tk_kind, tk_a, tk_b, tk_i64, tk_f64, ti, 0usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, n_nodes, args, n_args
    )
    if root < 0i32 { return root }
    if tk_kind[ti[0usize]] != TK_EOF { return ERR_SYNTAX }

    let mut loc_off = alloc<u32>(MAX_LOCALS) in cr
    let mut loc_len = alloc<u32>(MAX_LOCALS) in cr
    let trc: i32 = tc_node(
      root as usize, 0usize, nd_kind, nd_a, nd_b, nd_c, nd_d, args, pool,
      nd_type, loc_off, loc_len, 0usize
    )
    if trc != OK { return trc }
    out_type[0usize] = nd_type[root as usize]

    let crc: i32 = compile_node(
      root as usize, 0usize,
      nd_kind, nd_a, nd_b, nd_c, nd_d, nd_i64, nd_f64, args, pool,
      bc_op, bc_a, bc_b, n_bc,
      c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs,
      loc_off, loc_len, 0usize
    )
    if crc != OK { return crc }
    let hrc: i32 = emit_bc(bc_op, bc_a, bc_b, n_bc, OP_HALT, 0u32, 0u32)
    if hrc < 0i32 { return hrc }
    return OK
  }
}

// ============================================================================
// 9. Deterministic Stack VM (Flat-Arena, Error Absorption, Gas Budget)
// ============================================================================

fn vm_str_slice_buf_is_const(aux: u32) -> bool {
  return (aux & 2147483648u32) != 0u32
}

fn vm_str_len(aux: u32) -> usize {
  return (aux & 2147483647u32) as usize
}

fn vm_str_eq(
  a_val: i64, a_aux: u32, b_val: i64, b_aux: u32,
  cpool: &[u8], rpool: &[u8]
) -> bool {
  let al: usize = vm_str_len(a_aux)
  let bl: usize = vm_str_len(b_aux)
  if al != bl { return false }
  let ao: usize = a_val as usize
  let bo: usize = b_val as usize
  let ac: bool = vm_str_slice_buf_is_const(a_aux)
  let bc: bool = vm_str_slice_buf_is_const(b_aux)
  if ac && bc { return bytes_eq(cpool, ao, al, cpool, bo, bl) }
  if ac && !bc { return bytes_eq(cpool, ao, al, rpool, bo, bl) }
  if !ac && bc { return bytes_eq(rpool, ao, al, cpool, bo, bl) }
  return bytes_eq(rpool, ao, al, rpool, bo, bl)
}

fn vm_str_cmp(
  a_val: i64, a_aux: u32, b_val: i64, b_aux: u32,
  cpool: &[u8], rpool: &[u8]
) -> i32 {
  let al: usize = vm_str_len(a_aux)
  let bl: usize = vm_str_len(b_aux)
  let ao: usize = a_val as usize
  let bo: usize = b_val as usize
  let ac: bool = vm_str_slice_buf_is_const(a_aux)
  let bc: bool = vm_str_slice_buf_is_const(b_aux)
  if ac && bc { return bytes_cmp(cpool, ao, al, cpool, bo, bl) }
  if ac && !bc { return bytes_cmp(cpool, ao, al, rpool, bo, bl) }
  if !ac && bc { return bytes_cmp(rpool, ao, al, cpool, bo, bl) }
  return bytes_cmp(rpool, ao, al, rpool, bo, bl)
}

fn buf_contains(h: &[u8], ho: usize, hl: usize, n: &[u8], no: usize, nl: usize) -> bool {
  if ho > h.len() || hl > h.len() - ho { return false }
  if no > n.len() || nl > n.len() - no { return false }
  let lim: usize = hl - nl + 1usize
  let nb0: u8 = n[no]
  let mut i: usize = 0usize
  while i < lim {
    if h[ho + i] == nb0 {
      let mut ok: bool = true
      let mut j: usize = 1usize
      while j < nl {
        if h[ho + i + j] != n[no + j] { ok = false; break }
        j = j + 1usize
      }
      if ok { return true }
    }
    i = i + 1usize
  }
  return false
}

fn vm_str_contains(
  h_val: i64, h_aux: u32, n_val: i64, n_aux: u32,
  cpool: &[u8], rpool: &[u8]
) -> bool {
  let hl: usize = vm_str_len(h_aux)
  let nl: usize = vm_str_len(n_aux)
  if nl == 0usize { return true }
  if nl > hl { return false }
  let ho: usize = h_val as usize
  let no: usize = n_val as usize
  let hc: bool = vm_str_slice_buf_is_const(h_aux)
  let nc: bool = vm_str_slice_buf_is_const(n_aux)
  if hc && nc { return buf_contains(cpool, ho, hl, cpool, no, nl) }
  if hc && !nc { return buf_contains(cpool, ho, hl, rpool, no, nl) }
  if !hc && nc { return buf_contains(rpool, ho, hl, cpool, no, nl) }
  return buf_contains(rpool, ho, hl, rpool, no, nl)
}

fn buf_starts(h: &[u8], ho: usize, hl: usize, p: &[u8], po: usize, pl: usize) -> bool {
  if ho > h.len() || hl > h.len() - ho { return false }
  if po > p.len() || pl > p.len() - po { return false }
  let mut j: usize = 0usize
  while j < pl {
    if h[ho + j] != p[po + j] { return false }
    j = j + 1usize
  }
  return true
}

fn vm_str_starts(
  h_val: i64, h_aux: u32, p_val: i64, p_aux: u32,
  cpool: &[u8], rpool: &[u8]
) -> bool {
  let hl: usize = vm_str_len(h_aux)
  let pl: usize = vm_str_len(p_aux)
  if pl > hl { return false }
  let ho: usize = h_val as usize
  let po: usize = p_val as usize
  let hc: bool = vm_str_slice_buf_is_const(h_aux)
  let pc: bool = vm_str_slice_buf_is_const(p_aux)
  if hc && pc { return buf_starts(cpool, ho, hl, cpool, po, pl) }
  if hc && !pc { return buf_starts(cpool, ho, hl, rpool, po, pl) }
  if !hc && pc { return buf_starts(rpool, ho, hl, cpool, po, pl) }
  return buf_starts(rpool, ho, hl, rpool, po, pl)
}

fn vm_str_ends(
  h_val: i64, h_aux: u32, s_val: i64, s_aux: u32,
  cpool: &[u8], rpool: &[u8]
) -> bool {
  let hl: usize = vm_str_len(h_aux)
  let sl: usize = vm_str_len(s_aux)
  if sl > hl { return false }
  let ho: usize = (h_val as usize) + (hl - sl)
  let so: usize = s_val as usize
  let hc: bool = vm_str_slice_buf_is_const(h_aux)
  let sc: bool = vm_str_slice_buf_is_const(s_aux)
  if hc && sc { return buf_starts(cpool, ho, sl, cpool, so, sl) }
  if hc && !sc { return buf_starts(cpool, ho, sl, rpool, so, sl) }
  if !hc && sc { return buf_starts(rpool, ho, sl, cpool, so, sl) }
  return buf_starts(rpool, ho, sl, rpool, so, sl)
}

fn vm_val_hash(tag: u8, val: i64, aux: u32, cpool: &[u8], rpool: &[u8]) -> u64 {
  if tag == V_STR {
    let l: usize = vm_str_len(aux)
    if vm_str_slice_buf_is_const(aux) { return fnv1a_bytes(cpool, val as usize, l) }
    return fnv1a_bytes(rpool, val as usize, l)
  }
  if tag == V_INT { return fnv1a_u64(FNV_OFFSET ^ 2u64, val as u64) }
  if tag == V_BOOL { return fnv1a_u64(FNV_OFFSET ^ 1u64, val as u64) }
  return 0u64
}

fn vm_val_eq(
  at: u8, av: i64, aa: u32, bt: u8, bv: i64, ba: u32, depth: usize,
  cpool: &[u8], rpool: &[u8],
  l_tag: &[u8], l_val: &[i64], l_aux: &[u32],
  m_kt: &[u8], m_kv: &[i64], m_ka: &[u32], m_kh: &[u64],
  m_vt: &[u8], m_vv: &[i64], m_va: &[u32]
) -> bool {
  if depth > 32usize { return false }
  if at != bt { return false }
  if at == V_NULL { return true }
  if at == V_BOOL || at == V_INT { return av == bv }
  if at == V_DOUBLE {
    let da: f64 = bitcast_u64_f64(av as u64)
    let db: f64 = bitcast_u64_f64(bv as u64)
    return da == db
  }
  if at == V_STR || at == V_BYTES {
    return vm_str_eq(av, aa, bv, ba, cpool, rpool)
  }
  if at == V_LIST {
    if aa != ba { return false }
    let n: usize = aa as usize
    let ao: usize = av as usize
    let bo: usize = bv as usize
    for i in 0usize..n {
      let ai: usize = ao + i
      let bi: usize = bo + i
      if ai >= l_tag.len() || ai >= l_val.len() || ai >= l_aux.len()
         || bi >= l_tag.len() || bi >= l_val.len() || bi >= l_aux.len() {
        return false
      }
      if !vm_val_eq(
        l_tag[ai], l_val[ai], l_aux[ai],
        l_tag[bi], l_val[bi], l_aux[bi],
        depth + 1usize, cpool, rpool, l_tag, l_val, l_aux,
        m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
      ) { return false }
    }
    return true
  }
  if at == V_MAP {
    if aa != ba { return false }
    let n: usize = aa as usize
    let ao: usize = av as usize
    let bo: usize = bv as usize
    for i in 0usize..n {
      let ai: usize = ao + i
      if ai >= m_kh.len() || ai >= m_kt.len() || ai >= m_kv.len() || ai >= m_ka.len()
         || ai >= m_vt.len() || ai >= m_vv.len() || ai >= m_va.len() {
        return false
      }
      let kh: u64 = m_kh[ai]
      let mut found: bool = false
      for j in 0usize..n {
        let bj: usize = bo + j
        if bj >= m_kh.len() || bj >= m_kt.len() || bj >= m_kv.len() || bj >= m_ka.len()
           || bj >= m_vt.len() || bj >= m_vv.len() || bj >= m_va.len() {
          return false
        }
        if m_kh[bj] == kh && vm_val_eq(
          m_kt[ai], m_kv[ai], m_ka[ai],
          m_kt[bj], m_kv[bj], m_ka[bj],
          depth + 1usize, cpool, rpool, l_tag, l_val, l_aux,
          m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
        ) {
          if vm_val_eq(
            m_vt[ai], m_vv[ai], m_va[ai],
            m_vt[bj], m_vv[bj], m_va[bj],
            depth + 1usize, cpool, rpool, l_tag, l_val, l_aux,
            m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
          ) { found = true }
          break
        }
      }
      if !found { return false }
    }
    return true
  }
  return false
}

fn vm_map_find_str(
  m_off: usize, m_len: usize,
  f_off: usize, f_len: usize, f_hash: u64,
  cpool: &[u8], rpool: &[u8],
  m_kt: &[u8], m_kv: &[i64], m_ka: &[u32], m_kh: &[u64]
) -> i32 {
  if m_off > m_kh.len() || m_len > m_kh.len() - m_off { return -1i32 }
  if m_off > m_kt.len() || m_len > m_kt.len() - m_off { return -1i32 }
  if m_off > m_ka.len() || m_len > m_ka.len() - m_off { return -1i32 }
  if m_off > m_kv.len() || m_len > m_kv.len() - m_off { return -1i32 }
  let end: usize = m_off + m_len
  let mut idx: usize = m_off
  while idx < end {
    if m_kh[idx] == f_hash && m_kt[idx] == V_STR {
      let ka: u32 = m_ka[idx]
      let kl: usize = vm_str_len(ka)
      if kl == f_len {
        let ko: usize = m_kv[idx] as usize
        let eq: bool = if vm_str_slice_buf_is_const(ka) {
          bytes_eq(cpool, ko, kl, cpool, f_off, f_len)
        } else {
          bytes_eq(rpool, ko, kl, cpool, f_off, f_len)
        }
        if eq { return idx as i32 }
      }
    }
    idx = idx + 1usize
  }
  return -1i32
}

fn vm_map_find_key(
  m_off: usize, m_len: usize,
  kt: u8, kv: i64, ka: u32, kh: u64,
  cpool: &[u8], rpool: &[u8],
  l_tag: &[u8], l_val: &[i64], l_aux: &[u32],
  m_kt: &[u8], m_kv: &[i64], m_ka: &[u32], m_kh: &[u64],
  m_vt: &[u8], m_vv: &[i64], m_va: &[u32]
) -> i32 {
  let mut i: usize = 0usize
  while i < m_len {
    let idx: usize = m_off + i
    if m_kh[idx] == kh && m_kt[idx] == kt {
      if vm_val_eq(
        m_kt[idx], m_kv[idx], m_ka[idx], kt, kv, ka, 0usize,
        cpool, rpool, l_tag, l_val, l_aux,
        m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
      ) {
        return idx as i32
      }
    }
    i = i + 1usize
  }
  return -1i32
}

fn vm_put_ascii_tag(rpool: &mut [u8], rpool_len: &mut [usize], code: u8, out_off: &mut [i64], out_aux: &mut [u32]) -> bool
  requires rpool_len.len() >= 1usize && out_off.len() >= 1usize && out_aux.len() >= 1usize
{
  let cur: usize = rpool_len[0usize]
  if cur + 12usize > rpool.len() { return false }
  let mut w: u64 = 491496043109u64 // "error"
  let mut n: usize = 5usize
  if code == 1u8 { w = 1702195828u64; n = 4usize } // "true"
  else if code == 2u8 { w = 435728179558u64; n = 5usize } // "false"
  else if code == 3u8 { w = 1819047278u64; n = 4usize } // "null"
  else if code == 10u8 { w = 8104636957619680622u64; n = 9usize } // "null_typ" + "e"
  else if code == 11u8 { w = 1819242338u64; n = 4usize } // "bool"
  else if code == 12u8 { w = 7630441u64; n = 3usize } // "int"
  else if code == 13u8 { w = 111516182736740u64; n = 6usize } // "double"
  else if code == 14u8 { w = 113723913172083u64; n = 6usize } // "string"
  else if code == 15u8 { w = 495623371106u64; n = 5usize } // "bytes"
  else if code == 16u8 { w = 1953720684u64; n = 4usize } // "list"
  else if code == 17u8 { w = 7364973u64; n = 3usize } // "map"
  let mut i: usize = 0usize
  let lim: usize = if n == 9usize { 8usize } else { n }
  while i < lim {
    rpool[cur + i] = (w & 255u64) as u8
    w = w >> 8u64
    i = i + 1usize
  }
  if n == 9usize { rpool[cur + 8usize] = 101u8 }
  rpool_len[0usize] = cur + n
  out_off[0usize] = cur as i64
  out_aux[0usize] = n as u32
  return true
}

fn cel_vm_exec(
  bc_op: &[u8], bc_a: &[u32], bc_b: &[u32], bc_start: usize, bc_end: usize,
  c_i64: &[i64], c_f64: &[f64],
  c_soff: &[u32], c_slen: &[u32], c_shash: &[u64],
  cpool: &[u8],
  env_off: usize, env_len: usize, gas_limit: u64,
  rpool: &mut [u8], rpool_len: &mut [usize],
  l_tag: &mut [u8], l_val: &mut [i64], l_aux: &mut [u32], l_len: &mut [usize],
  m_kt: &mut [u8], m_kv: &mut [i64], m_ka: &mut [u32], m_kh: &mut [u64],
  m_vt: &mut [u8], m_vv: &mut [i64], m_va: &mut [u32], m_len: &mut [usize],
  stk_t: &mut [u8], stk_v: &mut [i64], stk_a: &mut [u32],
  loc_t: &mut [u8], loc_v: &mut [i64], loc_a: &mut [u32],
  c_mode: &mut [u32], c_slot: &mut [usize], c_ismap: &mut [u8],
  c_istart: &mut [usize], c_ilen: &mut [usize], c_idx: &mut [usize],
  c_cnt: &mut [u32], c_err: &mut [i32], c_obase: &mut [usize], c_olen: &mut [usize],
  co_t: &mut [u8], co_v: &mut [i64], co_a: &mut [u32],
  ibox: &mut [i64], fbox: &mut [f64], mbox: &mut [bool], obox: &mut [i64], abox: &mut [u32],
  n_kind: &mut [u8], n_ch: &mut [u8], n_out1: &mut [u32], n_out2: &mut [u32],
  n_cls: &mut [u64], n_cur: &mut [u32], n_nxt: &mut [u32], n_vis: &mut [u32], n_stk: &mut [u32],
  n_us: &mut [usize], n_u32: &mut [u32], ptmp: &mut [u8],
  ic_slot: &mut [u32], ic_key: &mut [u64],
  out_t: &mut [u8], out_v: &mut [i64], out_a: &mut [u32]
) -> i32
  requires bc_op.len() == 4096usize && bc_a.len() == 4096usize && bc_b.len() == 4096usize
  requires c_i64.len() == 1024usize && c_f64.len() == 1024usize
  requires c_soff.len() == 1024usize && c_slen.len() == 1024usize && c_shash.len() == 1024usize
  requires stk_t.len() == 256usize && stk_v.len() == 256usize && stk_a.len() == 256usize
  requires loc_t.len() == 32usize && loc_v.len() == 32usize && loc_a.len() == 32usize
  requires c_mode.len() == 16usize && c_slot.len() == 16usize && c_ismap.len() == 16usize
  requires c_istart.len() == 16usize && c_ilen.len() == 16usize && c_idx.len() == 16usize
  requires c_cnt.len() == 16usize && c_err.len() == 16usize && c_obase.len() == 16usize && c_olen.len() == 16usize
  requires rpool_len.len() >= 1usize && l_len.len() >= 1usize && m_len.len() >= 1usize
  requires rpool.len() >= 4096usize && ptmp.len() >= 256usize && n_cls.len() == 128usize
  requires l_tag.len() >= 256usize && l_val.len() >= 256usize && l_aux.len() >= 256usize
  requires m_kt.len() >= 128usize && m_kv.len() >= 128usize && m_ka.len() >= 128usize && m_kh.len() >= 128usize
  requires m_vt.len() >= 128usize && m_vv.len() >= 128usize && m_va.len() >= 128usize
  requires co_t.len() >= 128usize && co_v.len() >= 128usize && co_a.len() >= 128usize
  requires ibox.len() >= 1usize && fbox.len() >= 1usize && mbox.len() >= 1usize && obox.len() >= 1usize && abox.len() >= 1usize
  requires out_t.len() >= 1usize && out_v.len() >= 1usize && out_a.len() >= 1usize
  requires n_kind.len() == 256usize && n_ch.len() == 256usize && n_out1.len() == 256usize && n_out2.len() == 256usize
  requires n_cur.len() == 256usize && n_nxt.len() == 256usize && n_vis.len() == 256usize && n_stk.len() == 256usize
  requires n_us.len() >= 12usize && n_u32.len() >= 2usize
  requires ic_slot.len() == 1024usize && ic_key.len() == 1024usize
{
  let mut pc: usize = bc_start
  let mut sp: usize = 0usize
  let mut csp: usize = 0usize
  let mut co_len: usize = 0usize
  let mut steps: u64 = 0u64

    while pc < bc_end {
      steps = steps + 1u64
      if steps > gas_limit { return ERR_GAS }
      let pcm: usize = pc & 4095usize
      let op: u8 = bc_op[pcm]
      let a: u32 = bc_a[pcm]
      let b: u32 = bc_b[pcm]
      pc = pc + 1usize

      if op == OP_LOAD_FIELD {
        if sp >= 256usize { return ERR_STACK }
        let spm: usize = sp & 255usize
        let cv: usize = (a as usize) & 1023usize
        let vh: u64 = c_shash[cv]
        let mut vidx: i32 = -1i32
        let vcand: u32 = ic_slot[cv]
        if vcand != 0u32 {
          let vui: usize = (vcand - 1u32) as usize
          if vui >= env_off && vui < env_off + env_len && vui < m_kh.len() && vui < m_kt.len() && vui < m_ka.len() && vui < m_kv.len() {
            let vsig: u64 = ((m_kv[vui] as u64) << 32u64) | (m_ka[vui] as u64)
            if m_kh[vui] == vh && m_kt[vui] == V_STR && ic_key[cv] == vsig {
              vidx = vui as i32
            }
          }
        }
        if vidx < 0i32 {
          let voff: usize = c_soff[cv] as usize
          let vlen: usize = c_slen[cv] as usize
          vidx = vm_map_find_str(env_off, env_len, voff, vlen, vh, cpool, rpool, m_kt, m_kv, m_ka, m_kh)
          if vidx >= 0i32 {
            let vui_w: usize = vidx as usize
            if vui_w >= m_kv.len() || vui_w >= m_ka.len() { return ERR_OOB }
            ic_slot[cv] = (vidx as u32) + 1u32
            ic_key[cv] = ((m_kv[vui_w] as u64) << 32u64) | (m_ka[vui_w] as u64)
          }
        }
        if vidx < 0i32 {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_UNKNOWN_IDENT as i64; stk_a[spm] = 0u32
          sp = sp + 1usize
          continue
        }
        steps = steps + 1u64
        if steps > gas_limit { return ERR_GAS }
        let vui2: usize = vidx as usize
        if vui2 >= m_vt.len() || vui2 >= m_vv.len() || vui2 >= m_va.len() { return ERR_OOB }
        if m_vt[vui2] != V_MAP {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_TYPE as i64; stk_a[spm] = 0u32
          sp = sp + 1usize
          continue
        }
        let mo: usize = m_vv[vui2] as usize
        let ml: usize = m_va[vui2] as usize
        let cf: usize = (b as usize) & 1023usize
        let fh: u64 = c_shash[cf]
        let mut fidx: i32 = -1i32
        let fcand: u32 = ic_slot[cf]
        if fcand != 0u32 {
          let fui: usize = (fcand - 1u32) as usize
          if fui >= mo && fui < mo + ml && fui < m_kh.len() && fui < m_kt.len() && fui < m_ka.len() && fui < m_kv.len() {
            let fsig: u64 = ((m_kv[fui] as u64) << 32u64) | (m_ka[fui] as u64)
            if m_kh[fui] == fh && m_kt[fui] == V_STR && ic_key[cf] == fsig {
              fidx = fui as i32
            }
          }
        }
        if fidx < 0i32 {
          let foff: usize = c_soff[cf] as usize
          let flen: usize = c_slen[cf] as usize
          fidx = vm_map_find_str(mo, ml, foff, flen, fh, cpool, rpool, m_kt, m_kv, m_ka, m_kh)
          if fidx >= 0i32 {
            let fui_w: usize = fidx as usize
            if fui_w >= m_kv.len() || fui_w >= m_ka.len() { return ERR_OOB }
            ic_slot[cf] = (fidx as u32) + 1u32
            ic_key[cf] = ((m_kv[fui_w] as u64) << 32u64) | (m_ka[fui_w] as u64)
          }
        }
        if fidx < 0i32 {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_NO_FIELD as i64; stk_a[spm] = 0u32
        } else {
          let fui2: usize = fidx as usize
          if fui2 >= m_vt.len() || fui2 >= m_vv.len() || fui2 >= m_va.len() { return ERR_OOB }
          stk_t[spm] = m_vt[fui2]; stk_v[spm] = m_vv[fui2]; stk_a[spm] = m_va[fui2]
        }
        sp = sp + 1usize
        continue
      }
      if op == OP_HALT {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        let rt: u8 = stk_t[top]
        let rv: i64 = stk_v[top]
        let ra: u32 = stk_a[top]
        if rt == V_ERR { return rv as i32 }
        out_t[0usize] = rt; out_v[0usize] = rv; out_a[0usize] = ra
        return OK
      }
      if op == OP_CONST_NULL {
        if sp >= 256usize { return ERR_STACK }
        let spm: usize = sp & 255usize
        stk_t[spm] = V_NULL; stk_v[spm] = 0i64; stk_a[spm] = 0u32; sp = sp + 1usize
        continue
      }
      if op == OP_CONST_BOOL {
        if sp >= 256usize { return ERR_STACK }
        let spm: usize = sp & 255usize
        stk_t[spm] = V_BOOL; stk_v[spm] = a as i64; stk_a[spm] = 0u32; sp = sp + 1usize
        continue
      }
      if op == OP_CONST_INT {
        if sp >= 256usize { return ERR_STACK }
        let spm: usize = sp & 255usize
        stk_t[spm] = V_INT; stk_v[spm] = c_i64[(a as usize) & 1023usize]; stk_a[spm] = 0u32; sp = sp + 1usize
        continue
      }
      if op == OP_CONST_DOUBLE {
        if sp >= 256usize { return ERR_STACK }
        let spm: usize = sp & 255usize
        stk_t[spm] = V_DOUBLE
        stk_v[spm] = bitcast_f64_u64(c_f64[(a as usize) & 1023usize]) as i64
        stk_a[spm] = 0u32
        sp = sp + 1usize
        continue
      }
      if op == OP_CONST_STR {
        if sp >= 256usize { return ERR_STACK }
        let ci: usize = (a as usize) & 1023usize
        let spm: usize = sp & 255usize
        stk_t[spm] = V_STR; stk_v[spm] = c_soff[ci] as i64; stk_a[spm] = c_slen[ci] | 2147483648u32
        sp = sp + 1usize
        continue
      }
      if op == OP_CONST_BYTES {
        if sp >= 256usize { return ERR_STACK }
        let ci: usize = (a as usize) & 1023usize
        let spm: usize = sp & 255usize
        stk_t[spm] = V_BYTES; stk_v[spm] = c_soff[ci] as i64; stk_a[spm] = c_slen[ci] | 2147483648u32
        sp = sp + 1usize
        continue
      }
      if op == OP_LOAD_LOCAL {
        if sp >= 256usize { return ERR_STACK }
        let ls: usize = (a as usize) & 31usize
        let spm: usize = sp & 255usize
        stk_t[spm] = loc_t[ls]; stk_v[spm] = loc_v[ls]; stk_a[spm] = loc_a[ls]
        sp = sp + 1usize
        continue
      }
      if op == OP_LOAD_VAR {
        if sp >= 256usize { return ERR_STACK }
        let ci: usize = (a as usize) & 1023usize
        let spm: usize = sp & 255usize
        let foff: usize = c_soff[ci] as usize
        let flen: usize = c_slen[ci] as usize
        let fh: u64 = c_shash[ci]
        let mut idx: i32 = -1i32
        let cand: u32 = ic_slot[ci]
        if cand != 0u32 {
          let cui: usize = (cand - 1u32) as usize
          if cui >= env_off && cui < env_off + env_len && cui < m_kh.len() && cui < m_kt.len() && cui < m_ka.len() && cui < m_kv.len() {
            let ksig: u64 = ((m_kv[cui] as u64) << 32u64) | (m_ka[cui] as u64)
            if m_kh[cui] == fh && m_kt[cui] == V_STR && ic_key[ci] == ksig {
              idx = cui as i32
            }
          }
        }
        if idx < 0i32 {
          idx = vm_map_find_str(env_off, env_len, foff, flen, fh, cpool, rpool, m_kt, m_kv, m_ka, m_kh)
          if idx >= 0i32 {
            let iw: usize = idx as usize
            if iw >= m_kv.len() || iw >= m_ka.len() { return ERR_OOB }
            ic_slot[ci] = (idx as u32) + 1u32
            ic_key[ci] = ((m_kv[iw] as u64) << 32u64) | (m_ka[iw] as u64)
          }
        }
        if idx < 0i32 {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_UNKNOWN_IDENT as i64; stk_a[spm] = 0u32
        } else {
          let ui: usize = idx as usize
          if ui >= m_vt.len() || ui >= m_vv.len() || ui >= m_va.len() { return ERR_OOB }
          stk_t[spm] = m_vt[ui]; stk_v[spm] = m_vv[ui]; stk_a[spm] = m_va[ui]
        }
        sp = sp + 1usize
        continue
      }
      if op == OP_SELECT {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        let rt: u8 = stk_t[top]
        if rt == V_ERR { continue }
        if rt != V_MAP {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
          continue
        }
        let ci: usize = (a as usize) & 1023usize
        let mo: usize = stk_v[top] as usize
        let ml: usize = stk_a[top] as usize
        let foff: usize = c_soff[ci] as usize
        let flen: usize = c_slen[ci] as usize
        let fh: u64 = c_shash[ci]
        let mut idx: i32 = -1i32
        let cand: u32 = ic_slot[ci]
        if cand != 0u32 {
          let cui: usize = (cand - 1u32) as usize
          if cui >= mo && cui < mo + ml && cui < m_kh.len() && cui < m_kt.len() && cui < m_ka.len() && cui < m_kv.len() {
            let ksig: u64 = ((m_kv[cui] as u64) << 32u64) | (m_ka[cui] as u64)
            if m_kh[cui] == fh && m_kt[cui] == V_STR && ic_key[ci] == ksig {
              idx = cui as i32
            }
          }
        }
        if idx < 0i32 {
          idx = vm_map_find_str(mo, ml, foff, flen, fh, cpool, rpool, m_kt, m_kv, m_ka, m_kh)
          if idx >= 0i32 {
            let iw: usize = idx as usize
            if iw >= m_kv.len() || iw >= m_ka.len() { return ERR_OOB }
            ic_slot[ci] = (idx as u32) + 1u32
            ic_key[ci] = ((m_kv[iw] as u64) << 32u64) | (m_ka[iw] as u64)
          }
        }
        if idx < 0i32 {
          stk_t[top] = V_ERR; stk_v[top] = ERR_NO_FIELD as i64; stk_a[top] = 0u32
        } else {
          let ui: usize = idx as usize
          if ui >= m_vt.len() || ui >= m_vv.len() || ui >= m_va.len() { return ERR_OOB }
          stk_t[top] = m_vt[ui]; stk_v[top] = m_vv[ui]; stk_a[top] = m_va[ui]
        }
        continue
      }
      if op == OP_HAS {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        let rt: u8 = stk_t[top]
        if rt == V_ERR { continue }
        if rt != V_MAP {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
          continue
        }
        let ci: usize = (a as usize) & 1023usize
        let mo: usize = stk_v[top] as usize
        let ml: usize = stk_a[top] as usize
        let foff: usize = c_soff[ci] as usize
        let flen: usize = c_slen[ci] as usize
        let fh: u64 = c_shash[ci]
        let mut idx: i32 = -1i32
        let cand: u32 = ic_slot[ci]
        if cand != 0u32 {
          let cui: usize = (cand - 1u32) as usize
          if cui >= mo && cui < mo + ml && cui < m_kh.len() && cui < m_kt.len() && cui < m_ka.len() && cui < m_kv.len() {
            let ksig: u64 = ((m_kv[cui] as u64) << 32u64) | (m_ka[cui] as u64)
            if m_kh[cui] == fh && m_kt[cui] == V_STR && ic_key[ci] == ksig {
              idx = cui as i32
            }
          }
        }
        if idx < 0i32 {
          idx = vm_map_find_str(mo, ml, foff, flen, fh, cpool, rpool, m_kt, m_kv, m_ka, m_kh)
          if idx >= 0i32 {
            let iw: usize = idx as usize
            if iw >= m_kv.len() || iw >= m_ka.len() { return ERR_OOB }
            ic_slot[ci] = (idx as u32) + 1u32
            ic_key[ci] = ((m_kv[iw] as u64) << 32u64) | (m_ka[iw] as u64)
          }
        }
        stk_t[top] = V_BOOL; stk_v[top] = if idx >= 0i32 { 1i64 } else { 0i64 }; stk_a[top] = 0u32
        continue
      }
      if op == OP_MAKE_LIST {
        let cnt: usize = a as usize
        if sp < cnt { return ERR_STACK }
        let base_s: usize = sp - cnt
        let mut err_c: i32 = 0i32
        for i in 0usize..cnt {
          if stk_t[(base_s + i) & 255usize] == V_ERR { err_c = stk_v[(base_s + i) & 255usize] as i32; break }
        }
        sp = base_s
        if err_c != 0i32 {
          let spm: usize = sp & 255usize
          stk_t[spm] = V_ERR; stk_v[spm] = err_c as i64; stk_a[spm] = 0u32; sp = sp + 1usize
          continue
        }
        let lb: usize = l_len[0usize]
        if lb + cnt > l_tag.len() || lb + cnt > l_val.len() || lb + cnt > l_aux.len() { return ERR_CAPACITY }
        for i in 0usize..cnt {
          let si: usize = (base_s + i) & 255usize
          let li: usize = lb + i
          if li >= l_tag.len() || li >= l_val.len() || li >= l_aux.len() { return ERR_CAPACITY }
          l_tag[li] = stk_t[si]
          l_val[li] = stk_v[si]
          l_aux[li] = stk_a[si]
        }
        l_len[0usize] = lb + cnt
        let spm: usize = sp & 255usize
        stk_t[spm] = V_LIST; stk_v[spm] = lb as i64; stk_a[spm] = cnt as u32; sp = sp + 1usize
        continue
      }
      if op == OP_MAKE_MAP {
        let pairs: usize = a as usize
        let need: usize = pairs * 2usize
        if sp < need { return ERR_STACK }
        let base_s: usize = sp - need
        let mut err_c: i32 = 0i32
        for i in 0usize..need {
          if stk_t[(base_s + i) & 255usize] == V_ERR { err_c = stk_v[(base_s + i) & 255usize] as i32; break }
        }
        if err_c == 0i32 {
          for i in 0usize..pairs {
            let kt: u8 = stk_t[(base_s + i * 2usize) & 255usize]
            if kt != V_INT && kt != V_BOOL && kt != V_STR { err_c = ERR_TYPE; break }
          }
        }
        sp = base_s
        if err_c != 0i32 {
          let spm: usize = sp & 255usize
          stk_t[spm] = V_ERR; stk_v[spm] = err_c as i64; stk_a[spm] = 0u32; sp = sp + 1usize
          continue
        }
        let mb: usize = m_len[0usize]
        if mb + pairs > m_kt.len() || mb + pairs > m_kv.len() || mb + pairs > m_ka.len() || mb + pairs > m_kh.len()
           || mb + pairs > m_vt.len() || mb + pairs > m_vv.len() || mb + pairs > m_va.len() {
          return ERR_CAPACITY
        }
        for i in 0usize..pairs {
          let ks: usize = (base_s + i * 2usize) & 255usize
          let vs: usize = (ks + 1usize) & 255usize
          let mi: usize = mb + i
          if mi >= m_kt.len() || mi >= m_kv.len() || mi >= m_ka.len() || mi >= m_kh.len()
             || mi >= m_vt.len() || mi >= m_vv.len() || mi >= m_va.len() {
            return ERR_CAPACITY
          }
          m_kt[mi] = stk_t[ks]; m_kv[mi] = stk_v[ks]; m_ka[mi] = stk_a[ks]
          m_kh[mi] = vm_val_hash(stk_t[ks], stk_v[ks], stk_a[ks], cpool, rpool)
          m_vt[mi] = stk_t[vs]; m_vv[mi] = stk_v[vs]; m_va[mi] = stk_a[vs]
        }
        m_len[0usize] = mb + pairs
        let spm: usize = sp & 255usize
        stk_t[spm] = V_MAP; stk_v[spm] = mb as i64; stk_a[spm] = pairs as u32; sp = sp + 1usize
        continue
      }
      if op == OP_INDEX {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let it: u8 = stk_t[spm]; let iv: i64 = stk_v[spm]; let ia: u32 = stk_a[spm]
        let top: usize = (sp - 1usize) & 255usize
        let ct: u8 = stk_t[top]; let cv: i64 = stk_v[top]; let ca: u32 = stk_a[top]
        if ct == V_ERR { continue }
        if it == V_ERR { stk_t[top] = V_ERR; stk_v[top] = iv; stk_a[top] = 0u32; continue }
        if ct == V_LIST {
          if it != V_INT { stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32; continue }
          if iv < 0i64 || (iv as u64) >= (ca as u64) {
            stk_t[top] = V_ERR; stk_v[top] = ERR_OOB as i64; stk_a[top] = 0u32; continue
          }
          let ei: usize = (cv as usize) + (iv as usize)
          if ei >= l_tag.len() || ei >= l_val.len() || ei >= l_aux.len() { return ERR_OOB }
          stk_t[top] = l_tag[ei]; stk_v[top] = l_val[ei]; stk_a[top] = l_aux[ei]
          continue
        }
        if ct == V_MAP {
          let kh: u64 = vm_val_hash(it, iv, ia, cpool, rpool)
          let idx: i32 = vm_map_find_key(
            cv as usize, ca as usize, it, iv, ia, kh,
            cpool, rpool, l_tag, l_val, l_aux,
            m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
          )
          if idx < 0i32 {
            stk_t[top] = V_ERR; stk_v[top] = ERR_NO_FIELD as i64; stk_a[top] = 0u32
          } else {
            let ui: usize = idx as usize
            if ui >= m_vt.len() || ui >= m_vv.len() || ui >= m_va.len() { return ERR_OOB }
            stk_t[top] = m_vt[ui]; stk_v[top] = m_vv[ui]; stk_a[top] = m_va[ui]
          }
          continue
        }
        stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        continue
      }
      if op == OP_NOT {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        if stk_t[top] == V_ERR { continue }
        if stk_t[top] != V_BOOL {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32; continue
        }
        stk_v[top] = if stk_v[top] == 0i64 { 1i64 } else { 0i64 }
        continue
      }
      if op == OP_NEG {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        if stk_t[top] == V_ERR { continue }
        if stk_t[top] == V_INT {
          if !checked_neg_i64(stk_v[top], ibox) {
            stk_t[top] = V_ERR; stk_v[top] = ERR_OVERFLOW as i64; stk_a[top] = 0u32
          } else {
            stk_v[top] = ibox[0usize]
          }
          continue
        }
        if stk_t[top] == V_DOUBLE {
          let d: f64 = -bitcast_u64_f64(stk_v[top] as u64)
          stk_v[top] = bitcast_f64_u64(d) as i64
          continue
        }
        stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        continue
      }
      if op == OP_AND_LHS {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        if stk_t[top] == V_BOOL && stk_v[top] == 0i64 {
          pc = bc_start + (a as usize)
        } else if stk_t[top] != V_BOOL && stk_t[top] != V_ERR {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        }
        continue
      }
      if op == OP_AND_MERGE {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let rt: u8 = stk_t[spm]; let rv: i64 = stk_v[spm]
        let top: usize = (sp - 1usize) & 255usize
        let lt: u8 = stk_t[top]
        if rt == V_BOOL && rv == 0i64 {
          stk_t[top] = V_BOOL; stk_v[top] = 0i64; stk_a[top] = 0u32
        } else if lt == V_ERR {
          let _keep_lhs_err: u8 = lt
        } else if rt == V_ERR {
          stk_t[top] = V_ERR; stk_v[top] = rv; stk_a[top] = 0u32
        } else if rt == V_BOOL {
          stk_t[top] = V_BOOL; stk_v[top] = rv; stk_a[top] = 0u32
        } else {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        }
        continue
      }
      if op == OP_OR_LHS {
        if sp == 0usize { return ERR_STACK }
        let top: usize = (sp - 1usize) & 255usize
        if stk_t[top] == V_BOOL && stk_v[top] != 0i64 {
          pc = bc_start + (a as usize)
        } else if stk_t[top] != V_BOOL && stk_t[top] != V_ERR {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        }
        continue
      }
      if op == OP_OR_MERGE {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let rt: u8 = stk_t[spm]; let rv: i64 = stk_v[spm]
        let top: usize = (sp - 1usize) & 255usize
        let lt: u8 = stk_t[top]
        if rt == V_BOOL && rv != 0i64 {
          stk_t[top] = V_BOOL; stk_v[top] = 1i64; stk_a[top] = 0u32
        } else if lt == V_ERR {
          let _keep_lhs_err: u8 = lt
        } else if rt == V_ERR {
          stk_t[top] = V_ERR; stk_v[top] = rv; stk_a[top] = 0u32
        } else if rt == V_BOOL {
          stk_t[top] = V_BOOL; stk_v[top] = rv; stk_a[top] = 0u32
        } else {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        }
        continue
      }
      if op == OP_JMP_IF_FALSE {
        if sp == 0usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let ct: u8 = stk_t[spm]; let cv: i64 = stk_v[spm]
        if ct == V_BOOL {
          if cv == 0i64 { pc = bc_start + (a as usize) }
        } else if ct == V_ERR {
          stk_t[spm] = V_ERR; stk_v[spm] = cv; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
        } else {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_TYPE as i64; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
        }
        continue
      }
      if op == OP_JMP {
        pc = bc_start + (a as usize)
        continue
      }
      if op == OP_ADD || op == OP_SUB || op == OP_MUL || op == OP_DIV || op == OP_MOD {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let rt: u8 = stk_t[spm]; let rv: i64 = stk_v[spm]; let ra: u32 = stk_a[spm]
        let top: usize = (sp - 1usize) & 255usize
        let lt: u8 = stk_t[top]; let lv: i64 = stk_v[top]; let la: u32 = stk_a[top]
        if lt == V_ERR { continue }
        if rt == V_ERR { stk_t[top] = V_ERR; stk_v[top] = rv; stk_a[top] = 0u32; continue }
        if lt == V_INT && rt == V_INT {
          if op == OP_ADD {
            if !checked_add_i64(lv, rv, ibox) { stk_t[top] = V_ERR; stk_v[top] = ERR_OVERFLOW as i64 }
            else { stk_v[top] = ibox[0usize] }
          } else if op == OP_SUB {
            if !checked_sub_i64(lv, rv, ibox) { stk_t[top] = V_ERR; stk_v[top] = ERR_OVERFLOW as i64 }
            else { stk_v[top] = ibox[0usize] }
          } else if op == OP_MUL {
            if !checked_mul_i64(lv, rv, ibox) { stk_t[top] = V_ERR; stk_v[top] = ERR_OVERFLOW as i64 }
            else { stk_v[top] = ibox[0usize] }
          } else if op == OP_DIV {
            let drc: i32 = checked_div_i64(lv, rv, ibox)
            if drc != OK { stk_t[top] = V_ERR; stk_v[top] = drc as i64 }
            else { stk_v[top] = ibox[0usize] }
          } else {
            let mrc: i32 = checked_mod_i64(lv, rv, ibox)
            if mrc != OK { stk_t[top] = V_ERR; stk_v[top] = mrc as i64 }
            else { stk_v[top] = ibox[0usize] }
          }
          continue
        }
        if lt == V_DOUBLE && rt == V_DOUBLE && op != OP_MOD {
          let da: f64 = bitcast_u64_f64(lv as u64)
          let db: f64 = bitcast_u64_f64(rv as u64)
          let mut dr: f64 = 0.0f64
          if op == OP_ADD { dr = da + db }
          else if op == OP_SUB { dr = da - db }
          else if op == OP_MUL { dr = da * db }
          else { dr = da / db }
          stk_v[top] = bitcast_f64_u64(dr) as i64
          continue
        }
        if op == OP_ADD && ((lt == V_STR && rt == V_STR) || (lt == V_BYTES && rt == V_BYTES)) {
          let al: usize = vm_str_len(la)
          let bl: usize = vm_str_len(ra)
          let cur: usize = rpool_len[0usize]
          if cur + al + bl > rpool.len() { return ERR_CAPACITY }
          let ao: usize = lv as usize
          let bo: usize = rv as usize
          if vm_str_slice_buf_is_const(la) {
            for i in 0usize..al {
              let di: usize = cur + i
              let si: usize = ao + i
              if di >= rpool.len() || si >= cpool.len() { return ERR_CAPACITY }
              rpool[di] = cpool[si]
            }
          } else {
            for i in 0usize..al {
              let di: usize = cur + i
              let si: usize = ao + i
              if di >= rpool.len() || si >= rpool.len() { return ERR_CAPACITY }
              rpool[di] = rpool[si]
            }
          }
          if vm_str_slice_buf_is_const(ra) {
            for i in 0usize..bl {
              let di: usize = cur + al + i
              let si: usize = bo + i
              if di >= rpool.len() || si >= cpool.len() { return ERR_CAPACITY }
              rpool[di] = cpool[si]
            }
          } else {
            for i in 0usize..bl {
              let di: usize = cur + al + i
              let si: usize = bo + i
              if di >= rpool.len() || si >= rpool.len() { return ERR_CAPACITY }
              rpool[di] = rpool[si]
            }
          }
          rpool_len[0usize] = cur + al + bl
          stk_t[top] = lt; stk_v[top] = cur as i64; stk_a[top] = (al + bl) as u32
          continue
        }
        if op == OP_ADD && lt == V_LIST && rt == V_LIST {
          let al: usize = la as usize
          let bl: usize = ra as usize
          let lb: usize = l_len[0usize]
          if lb + al + bl > l_tag.len() || lb + al + bl > l_val.len() || lb + al + bl > l_aux.len() { return ERR_CAPACITY }
          let ao: usize = lv as usize
          let bo: usize = rv as usize
          for i in 0usize..al {
            let di: usize = lb + i
            let si: usize = ao + i
            if di >= l_tag.len() || di >= l_val.len() || di >= l_aux.len() || si >= l_tag.len() || si >= l_val.len() || si >= l_aux.len() { return ERR_CAPACITY }
            l_tag[di] = l_tag[si]; l_val[di] = l_val[si]; l_aux[di] = l_aux[si]
          }
          for i in 0usize..bl {
            let di: usize = lb + al + i
            let si: usize = bo + i
            if di >= l_tag.len() || di >= l_val.len() || di >= l_aux.len() || si >= l_tag.len() || si >= l_val.len() || si >= l_aux.len() { return ERR_CAPACITY }
            l_tag[di] = l_tag[si]; l_val[di] = l_val[si]; l_aux[di] = l_aux[si]
          }
          l_len[0usize] = lb + al + bl
          stk_t[top] = V_LIST; stk_v[top] = lb as i64; stk_a[top] = (al + bl) as u32
          continue
        }
        stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        continue
      }
      if op == OP_EQ || op == OP_NE {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let rt: u8 = stk_t[spm]; let rv: i64 = stk_v[spm]; let ra: u32 = stk_a[spm]
        let top: usize = (sp - 1usize) & 255usize
        let lt: u8 = stk_t[top]; let lv: i64 = stk_v[top]; let la: u32 = stk_a[top]
        if lt == V_ERR { continue }
        if rt == V_ERR { stk_t[top] = V_ERR; stk_v[top] = rv; stk_a[top] = 0u32; continue }
        let mut eq: bool = false
        if lt == rt {
          if lt == V_INT || lt == V_BOOL {
            eq = lv == rv
          } else if lt == V_STR || lt == V_BYTES {
            let al: usize = vm_str_len(la)
            let bl: usize = vm_str_len(ra)
            if al == bl {
              let ao: usize = lv as usize
              let bo: usize = rv as usize
              let ac: bool = vm_str_slice_buf_is_const(la)
              let bc: bool = vm_str_slice_buf_is_const(ra)
              if ac && bc {
                if ao < cpool.len() && al <= cpool.len() - ao && bo < cpool.len() && al <= cpool.len() - bo {
                  if al == 0usize {
                    eq = true
                  } else if cpool[ao] == cpool[bo] {
                    eq = true
                    let mut bi_q: usize = 1usize
                    while bi_q < al {
                      let ia1: usize = ao + bi_q
                      let ib1: usize = bo + bi_q
                      if ia1 >= cpool.len() || ib1 >= cpool.len() { return ERR_OOB }
                      if cpool[ia1] != cpool[ib1] { eq = false; break }
                      bi_q = bi_q + 1usize
                    }
                  }
                }
              } else if ac && !bc {
                if ao < cpool.len() && al <= cpool.len() - ao && bo < rpool.len() && al <= rpool.len() - bo {
                  if al == 0usize {
                    eq = true
                  } else if cpool[ao] == rpool[bo] {
                    eq = true
                    let mut bi_q: usize = 1usize
                    while bi_q < al {
                      let ia1: usize = ao + bi_q
                      let ib1: usize = bo + bi_q
                      if ia1 >= cpool.len() || ib1 >= rpool.len() { return ERR_OOB }
                      if cpool[ia1] != rpool[ib1] { eq = false; break }
                      bi_q = bi_q + 1usize
                    }
                  }
                }
              } else if !ac && bc {
                if ao < rpool.len() && al <= rpool.len() - ao && bo < cpool.len() && al <= cpool.len() - bo {
                  if al == 0usize {
                    eq = true
                  } else if rpool[ao] == cpool[bo] {
                    eq = true
                    let mut bi_q: usize = 1usize
                    while bi_q < al {
                      let ia1: usize = ao + bi_q
                      let ib1: usize = bo + bi_q
                      if ia1 >= rpool.len() || ib1 >= cpool.len() { return ERR_OOB }
                      if rpool[ia1] != cpool[ib1] { eq = false; break }
                      bi_q = bi_q + 1usize
                    }
                  }
                }
              } else {
                if ao < rpool.len() && al <= rpool.len() - ao && bo < rpool.len() && al <= rpool.len() - bo {
                  if al == 0usize {
                    eq = true
                  } else if rpool[ao] == rpool[bo] {
                    eq = true
                    let mut bi_q: usize = 1usize
                    while bi_q < al {
                      let ia1: usize = ao + bi_q
                      let ib1: usize = bo + bi_q
                      if ia1 >= rpool.len() || ib1 >= rpool.len() { return ERR_OOB }
                      if rpool[ia1] != rpool[ib1] { eq = false; break }
                      bi_q = bi_q + 1usize
                    }
                  }
                }
              }
            }
          } else if lt == V_NULL {
            eq = true
          } else if lt == V_DOUBLE {
            eq = bitcast_u64_f64(lv as u64) == bitcast_u64_f64(rv as u64)
          } else {
            eq = vm_val_eq(
              lt, lv, la, rt, rv, ra, 0usize,
              cpool, rpool, l_tag, l_val, l_aux,
              m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
            )
          }
        }
        let mut res: bool = !eq
        if op == OP_EQ { res = eq }
        stk_t[top] = V_BOOL; stk_v[top] = if res { 1i64 } else { 0i64 }; stk_a[top] = 0u32
        continue
      }
      if op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let rt: u8 = stk_t[spm]; let rv: i64 = stk_v[spm]; let ra: u32 = stk_a[spm]
        let top: usize = (sp - 1usize) & 255usize
        let lt: u8 = stk_t[top]; let lv: i64 = stk_v[top]; let la: u32 = stk_a[top]
        if lt == V_ERR { continue }
        if rt == V_ERR { stk_t[top] = V_ERR; stk_v[top] = rv; stk_a[top] = 0u32; continue }
        if lt != rt {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32; continue
        }
        let mut res: bool = false
        if lt == V_INT || lt == V_BOOL {
          if op == OP_LT { res = lv < rv }
          else if op == OP_LE { res = lv <= rv }
          else if op == OP_GT { res = lv > rv }
          else { res = lv >= rv }
        } else if lt == V_DOUBLE {
          let da: f64 = bitcast_u64_f64(lv as u64)
          let db: f64 = bitcast_u64_f64(rv as u64)
          if op == OP_LT { res = da < db }
          else if op == OP_LE { res = da <= db }
          else if op == OP_GT { res = da > db }
          else { res = da >= db }
        } else if lt == V_STR || lt == V_BYTES {
          let c: i32 = vm_str_cmp(lv, la, rv, ra, cpool, rpool)
          if op == OP_LT { res = c < 0i32 }
          else if op == OP_LE { res = c <= 0i32 }
          else if op == OP_GT { res = c > 0i32 }
          else { res = c >= 0i32 }
        } else {
          stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32; continue
        }
        stk_t[top] = V_BOOL; stk_v[top] = if res { 1i64 } else { 0i64 }; stk_a[top] = 0u32
        continue
      }
      if op == OP_IN {
        if sp < 2usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let ct: u8 = stk_t[spm]; let cv: i64 = stk_v[spm]; let ca: u32 = stk_a[spm]
        let top: usize = (sp - 1usize) & 255usize
        let et: u8 = stk_t[top]; let ev: i64 = stk_v[top]; let ea: u32 = stk_a[top]
        if et == V_ERR { continue }
        if ct == V_ERR { stk_t[top] = V_ERR; stk_v[top] = cv; stk_a[top] = 0u32; continue }
        if ct == V_LIST {
          let n: usize = ca as usize
          let base: usize = cv as usize
          let mut found: bool = false
          if et == V_STR {
            let el: usize = vm_str_len(ea)
            for i in 0usize..n {
              let li: usize = base + i
              if li >= l_tag.len() || li >= l_val.len() || li >= l_aux.len() { return ERR_OOB }
              if l_tag[li] == V_STR {
                let la2: u32 = l_aux[li]
                if vm_str_len(la2) == el {
                  let m_ok: bool = vm_str_eq(ev, ea, l_val[li], la2, cpool, rpool)
                  if m_ok { found = true; break }
                }
              }
            }
          } else if et == V_INT || et == V_BOOL {
            for i in 0usize..n {
              let li: usize = base + i
              if li >= l_tag.len() || li >= l_val.len() { return ERR_OOB }
              if l_tag[li] == et && l_val[li] == ev { found = true; break }
            }
          } else {
            for i in 0usize..n {
              let li: usize = base + i
              if li >= l_tag.len() || li >= l_val.len() || li >= l_aux.len() { return ERR_OOB }
              if vm_val_eq(
                et, ev, ea, l_tag[li], l_val[li], l_aux[li], 0usize,
                cpool, rpool, l_tag, l_val, l_aux,
                m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
              ) { found = true; break }
            }
          }
          stk_t[top] = V_BOOL; stk_v[top] = if found { 1i64 } else { 0i64 }; stk_a[top] = 0u32
          continue
        }
        if ct == V_MAP {
          let kh: u64 = vm_val_hash(et, ev, ea, cpool, rpool)
          let idx: i32 = vm_map_find_key(
            cv as usize, ca as usize, et, ev, ea, kh,
            cpool, rpool, l_tag, l_val, l_aux,
            m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va
          )
          stk_t[top] = V_BOOL; stk_v[top] = if idx >= 0i32 { 1i64 } else { 0i64 }; stk_a[top] = 0u32
          continue
        }
        stk_t[top] = V_ERR; stk_v[top] = ERR_TYPE as i64; stk_a[top] = 0u32
        continue
      }
      if op == OP_CALL_BUILTIN {
        let bi: u32 = a
        let ac: usize = b as usize
        if sp < ac { return ERR_STACK }
        let base_s: usize = (sp - ac) & 255usize
        let base_s1: usize = (base_s + 1usize) & 255usize
        let mut err_c: i32 = 0i32
        for i in 0usize..ac {
          let si: usize = (base_s + i) & 255usize
          if stk_t[si] == V_ERR { err_c = stk_v[si] as i32; break }
        }
        if err_c != 0i32 {
          sp = (sp - ac) + 1usize
          stk_t[base_s] = V_ERR; stk_v[base_s] = err_c as i64; stk_a[base_s] = 0u32
          continue
        }
        if bi == BI_SIZE {
          let t: u8 = stk_t[base_s]
          let ax: u32 = stk_a[base_s]
          sp = (sp - ac) + 1usize
          if t == V_STR || t == V_BYTES {
            stk_t[base_s] = V_INT; stk_v[base_s] = vm_str_len(ax) as i64; stk_a[base_s] = 0u32
          } else if t == V_LIST || t == V_MAP {
            stk_t[base_s] = V_INT; stk_v[base_s] = ax as i64; stk_a[base_s] = 0u32
          } else {
            stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_TYPE as i64; stk_a[base_s] = 0u32
          }
          continue
        }
        if bi == BI_CONTAINS || bi == BI_STARTS_WITH || bi == BI_ENDS_WITH || bi == BI_MATCHES {
          let t0: u8 = stk_t[base_s]; let v0: i64 = stk_v[base_s]; let a0: u32 = stk_a[base_s]
          let t1: u8 = stk_t[base_s1]; let v1: i64 = stk_v[base_s1]; let a1: u32 = stk_a[base_s1]
          sp = (sp - ac) + 1usize
          if t0 != V_STR || t1 != V_STR {
            stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_TYPE as i64; stk_a[base_s] = 0u32; continue
          }
          if bi == BI_CONTAINS {
            let hl: usize = vm_str_len(a0)
            let nl: usize = vm_str_len(a1)
            let mut m: bool = false
            if nl == 0usize {
              m = true
            } else if nl <= hl && !vm_str_slice_buf_is_const(a0) && vm_str_slice_buf_is_const(a1) {
              let ho: usize = v0 as usize
              let no: usize = v1 as usize
              if ho <= rpool.len() && hl <= rpool.len() - ho && no < cpool.len() && nl <= cpool.len() - no {
                let lim: usize = hl - nl + 1usize
                let nb0: u8 = cpool[no]
                let mut hi: usize = 0usize
                while hi < lim {
                  let h_idx: usize = ho + hi
                  if h_idx >= rpool.len() { return ERR_OOB }
                  if rpool[h_idx] == nb0 {
                    let mut ok: bool = true
                    let mut hj: usize = 1usize
                    while hj < nl {
                      let h2: usize = h_idx + hj
                      let n2: usize = no + hj
                      if h2 >= rpool.len() || n2 >= cpool.len() { return ERR_OOB }
                      if rpool[h2] != cpool[n2] { ok = false; break }
                      hj = hj + 1usize
                    }
                    if ok { m = true; break }
                  }
                  hi = hi + 1usize
                }
              }
            } else {
              m = vm_str_contains(v0, a0, v1, a1, cpool, rpool)
            }
            stk_t[base_s] = V_BOOL; stk_v[base_s] = if m { 1i64 } else { 0i64 }; stk_a[base_s] = 0u32
          } else if bi == BI_STARTS_WITH {
            let hl: usize = vm_str_len(a0)
            let pl: usize = vm_str_len(a1)
            let mut m: bool = false
            if pl == 0usize {
              m = true
            } else if pl <= hl && !vm_str_slice_buf_is_const(a0) && vm_str_slice_buf_is_const(a1) {
              let ho: usize = v0 as usize
              let po: usize = v1 as usize
              if ho < rpool.len() && pl <= rpool.len() - ho && po < cpool.len() && pl <= cpool.len() - po {
                if rpool[ho] == cpool[po] {
                  m = true
                  let mut pj: usize = 1usize
                  while pj < pl {
                    let h2: usize = ho + pj
                    let p2: usize = po + pj
                    if h2 >= rpool.len() || p2 >= cpool.len() { return ERR_OOB }
                    if rpool[h2] != cpool[p2] { m = false; break }
                    pj = pj + 1usize
                  }
                }
              }
            } else {
              m = vm_str_starts(v0, a0, v1, a1, cpool, rpool)
            }
            stk_t[base_s] = V_BOOL; stk_v[base_s] = if m { 1i64 } else { 0i64 }; stk_a[base_s] = 0u32
          } else if bi == BI_ENDS_WITH {
            let hl: usize = vm_str_len(a0)
            let sl: usize = vm_str_len(a1)
            let mut m: bool = false
            if sl == 0usize {
              m = true
            } else if sl <= hl && !vm_str_slice_buf_is_const(a0) && vm_str_slice_buf_is_const(a1) {
              let ho: usize = (v0 as usize) + (hl - sl)
              let so: usize = v1 as usize
              if ho < rpool.len() && sl <= rpool.len() - ho && so < cpool.len() && sl <= cpool.len() - so {
                if rpool[ho] == cpool[so] {
                  m = true
                  let mut sj: usize = 1usize
                  while sj < sl {
                    let h2: usize = ho + sj
                    let s2: usize = so + sj
                    if h2 >= rpool.len() || s2 >= cpool.len() { return ERR_OOB }
                    if rpool[h2] != cpool[s2] { m = false; break }
                    sj = sj + 1usize
                  }
                }
              }
            } else {
              m = vm_str_ends(v0, a0, v1, a1, cpool, rpool)
            }
            stk_t[base_s] = V_BOOL; stk_v[base_s] = if m { 1i64 } else { 0i64 }; stk_a[base_s] = 0u32
          } else {
            let sl: usize = vm_str_len(a0)
            let pl: usize = vm_str_len(a1)
            let sc: bool = vm_str_slice_buf_is_const(a0)
            let pc_flag: bool = vm_str_slice_buf_is_const(a1)
            let mut rrc: i32 = OK
            if sc && pc_flag {
              rrc = cel_regex_matches_buf(
                cpool, v0 as usize, sl, cpool, v1 as usize, pl, true, mbox,
                n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk,
                n_us, n_u32
              )
            } else if sc && !pc_flag {
              rrc = cel_regex_matches_buf(
                cpool, v0 as usize, sl, rpool, v1 as usize, pl, false, mbox,
                n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk,
                n_us, n_u32
              )
            } else if !sc && pc_flag {
              rrc = cel_regex_matches_buf(
                rpool, v0 as usize, sl, cpool, v1 as usize, pl, true, mbox,
                n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk,
                n_us, n_u32
              )
            } else {
              if pl > ptmp.len() { return ERR_REGEX }
              let po: usize = v1 as usize
              for pi in 0usize..pl { ptmp[pi] = rpool[po + pi] }
              rrc = cel_regex_matches_buf(
                rpool, v0 as usize, sl, ptmp, 0usize, pl, false, mbox,
                n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk,
                n_us, n_u32
              )
            }
            if rrc != OK {
              stk_t[base_s] = V_ERR; stk_v[base_s] = rrc as i64; stk_a[base_s] = 0u32
            } else {
              stk_t[base_s] = V_BOOL; stk_v[base_s] = if mbox[0usize] { 1i64 } else { 0i64 }; stk_a[base_s] = 0u32
            }
          }
          continue
        }
        if bi == BI_INT {
          let t0: u8 = stk_t[base_s]; let v0: i64 = stk_v[base_s]; let a0: u32 = stk_a[base_s]
          sp = base_s + 1usize
          if t0 == V_INT { continue }
          if t0 == V_BOOL { stk_t[base_s] = V_INT; continue }
          if t0 == V_DOUBLE {
            let d: f64 = bitcast_u64_f64(v0 as u64)
            if d != d || d < -9223372036854775808.0f64 || d >= 9223372036854775808.0f64 {
              stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_OVERFLOW as i64; stk_a[base_s] = 0u32
            } else {
              stk_t[base_s] = V_INT; stk_v[base_s] = d as i64; stk_a[base_s] = 0u32
            }
            continue
          }
          if t0 == V_STR {
            let sl: usize = vm_str_len(a0)
            let ok: bool = if vm_str_slice_buf_is_const(a0) {
              parse_i64_bytes(cpool, v0 as usize, sl, ibox)
            } else {
              parse_i64_bytes(rpool, v0 as usize, sl, ibox)
            }
            if !ok { stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_CONVERSION as i64; stk_a[base_s] = 0u32 }
            else { stk_t[base_s] = V_INT; stk_v[base_s] = ibox[0usize]; stk_a[base_s] = 0u32 }
            continue
          }
          stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_TYPE as i64; stk_a[base_s] = 0u32
          continue
        }
        if bi == BI_DOUBLE {
          let t0: u8 = stk_t[base_s]; let v0: i64 = stk_v[base_s]; let a0: u32 = stk_a[base_s]
          sp = base_s + 1usize
          if t0 == V_DOUBLE { continue }
          if t0 == V_INT {
            stk_t[base_s] = V_DOUBLE; stk_v[base_s] = bitcast_f64_u64(v0 as f64) as i64; stk_a[base_s] = 0u32
            continue
          }
          if t0 == V_STR {
            let sl: usize = vm_str_len(a0)
            let ok: bool = if vm_str_slice_buf_is_const(a0) {
              parse_f64_bytes(cpool, v0 as usize, sl, fbox)
            } else {
              parse_f64_bytes(rpool, v0 as usize, sl, fbox)
            }
            if !ok { stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_CONVERSION as i64; stk_a[base_s] = 0u32 }
            else { stk_t[base_s] = V_DOUBLE; stk_v[base_s] = bitcast_f64_u64(fbox[0usize]) as i64; stk_a[base_s] = 0u32 }
            continue
          }
          stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_TYPE as i64; stk_a[base_s] = 0u32
          continue
        }
        if bi == BI_STRING {
          let t0: u8 = stk_t[base_s]; let v0: i64 = stk_v[base_s]; let a0: u32 = stk_a[base_s]
          sp = base_s + 1usize
          if t0 == V_STR { continue }
          if t0 == V_BYTES { stk_t[base_s] = V_STR; continue }
          if t0 == V_BOOL {
            let code: u8 = if v0 != 0i64 { 1u8 } else { 2u8 }
            if !vm_put_ascii_tag(rpool, rpool_len, code, obox, abox) { return ERR_CAPACITY }
            stk_t[base_s] = V_STR; stk_v[base_s] = obox[0usize]; stk_a[base_s] = abox[0usize]
            continue
          }
          if t0 == V_NULL {
            if !vm_put_ascii_tag(rpool, rpool_len, 3u8, obox, abox) { return ERR_CAPACITY }
            stk_t[base_s] = V_STR; stk_v[base_s] = obox[0usize]; stk_a[base_s] = abox[0usize]
            continue
          }
          if t0 == V_INT {
            let cur: usize = rpool_len[0usize]
            if cur + 24usize > rpool.len() { return ERR_CAPACITY }
            let n: usize = write_i64_dec(rpool, cur, v0)
            rpool_len[0usize] = cur + n
            stk_t[base_s] = V_STR; stk_v[base_s] = cur as i64; stk_a[base_s] = n as u32
            continue
          }
          if t0 == V_DOUBLE {
            let mut d: f64 = bitcast_u64_f64(v0 as u64)
            let cur: usize = rpool_len[0usize]
            if cur + 32usize > rpool.len() { return ERR_CAPACITY }
            let mut off: usize = cur
            if d < 0.0f64 {
              if off >= rpool.len() { return ERR_CAPACITY }
              rpool[off] = 45u8; off = off + 1usize; d = -d
            }
            let scaled: u64 = ((d * 100.0f64) + 0.5f64) as u64
            off = off + write_u64_dec(rpool, off, scaled / 100u64)
            if off >= rpool.len() { return ERR_CAPACITY }
            rpool[off] = 46u8; off = off + 1usize
            let frac: u64 = scaled % 100u64
            if frac < 10u64 {
              if off >= rpool.len() { return ERR_CAPACITY }
              rpool[off] = 48u8; off = off + 1usize
            }
            off = off + write_u64_dec(rpool, off, frac)
            rpool_len[0usize] = off
            stk_t[base_s] = V_STR; stk_v[base_s] = cur as i64; stk_a[base_s] = (off - cur) as u32
            continue
          }
          stk_t[base_s] = V_ERR; stk_v[base_s] = ERR_TYPE as i64; stk_a[base_s] = 0u32
          continue
        }
        if bi == BI_TYPE {
          let t0: u8 = stk_t[base_s]
          sp = base_s + 1usize
          let code: u8 = 10u8 + t0
          if !vm_put_ascii_tag(rpool, rpool_len, code, obox, abox) { return ERR_CAPACITY }
          stk_t[base_s] = V_STR; stk_v[base_s] = obox[0usize]; stk_a[base_s] = abox[0usize]
          continue
        }
        return ERR_UNKNOWN_IDENT
      }
      if op == OP_COMP_INIT {
        if sp == 0usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let it: u8 = stk_t[spm]; let iv: i64 = stk_v[spm]; let ia: u32 = stk_a[spm]
        if it == V_ERR {
          stk_t[spm] = V_ERR; stk_v[spm] = iv; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
          continue
        }
        if it != V_LIST && it != V_MAP {
          stk_t[spm] = V_ERR; stk_v[spm] = ERR_TYPE as i64; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
          continue
        }
        if csp >= 16usize { return ERR_DEPTH }
        let cspm: usize = csp & 15usize
        c_mode[cspm] = a & 255u32
        c_slot[cspm] = (a >> 8u32) as usize
        let mut is_map_f: u8 = 0u8
        if it == V_MAP { is_map_f = 1u8 }
        c_ismap[cspm] = is_map_f
        c_istart[cspm] = iv as usize
        c_ilen[cspm] = ia as usize
        c_idx[cspm] = 0usize
        c_cnt[cspm] = 0u32
        c_err[cspm] = 0i32
        c_obase[cspm] = co_len
        c_olen[cspm] = 0usize
        csp = csp + 1usize
        continue
      }
      if op == OP_COMP_NEXT {
        if csp == 0usize { return ERR_STACK }
        let f: usize = (csp - 1usize) & 15usize
        if c_idx[f] >= c_ilen[f] {
          let mode: u32 = c_mode[f]
          let cerr: i32 = c_err[f]
          let cnt: u32 = c_cnt[f]
          let obase: usize = c_obase[f]
          let olen: usize = c_olen[f]
          csp = csp - 1usize
          co_len = obase
          if sp >= 256usize { return ERR_STACK }
          let spm: usize = sp & 255usize
          if mode == COMP_ALL {
            if cerr != 0i32 { stk_t[spm] = V_ERR; stk_v[spm] = cerr as i64; stk_a[spm] = 0u32 }
            else { stk_t[spm] = V_BOOL; stk_v[spm] = 1i64; stk_a[spm] = 0u32 }
          } else if mode == COMP_EXISTS {
            if cerr != 0i32 { stk_t[spm] = V_ERR; stk_v[spm] = cerr as i64; stk_a[spm] = 0u32 }
            else { stk_t[spm] = V_BOOL; stk_v[spm] = 0i64; stk_a[spm] = 0u32 }
          } else if mode == COMP_EXISTS_ONE {
            if cerr != 0i32 { stk_t[spm] = V_ERR; stk_v[spm] = cerr as i64; stk_a[spm] = 0u32 }
            else { stk_t[spm] = V_BOOL; stk_v[spm] = if cnt == 1u32 { 1i64 } else { 0i64 }; stk_a[spm] = 0u32 }
          } else {
            let lb: usize = l_len[0usize]
            if lb + olen > l_tag.len() || lb + olen > l_val.len() || lb + olen > l_aux.len() { return ERR_CAPACITY }
            for i in 0usize..olen {
              let di: usize = lb + i
              let si: usize = obase + i
              if di >= l_tag.len() || di >= l_val.len() || di >= l_aux.len()
                 || si >= co_t.len() || si >= co_v.len() || si >= co_a.len() {
                return ERR_CAPACITY
              }
              l_tag[di] = co_t[si]
              l_val[di] = co_v[si]
              l_aux[di] = co_a[si]
            }
            l_len[0usize] = lb + olen
            stk_t[spm] = V_LIST; stk_v[spm] = lb as i64; stk_a[spm] = olen as u32
          }
          sp = sp + 1usize
          pc = bc_start + (a as usize)
          continue
        }
        let ei: usize = c_istart[f] + c_idx[f]
        let ls: usize = c_slot[f] & 31usize
        if c_ismap[f] != 0u8 {
          if ei >= m_kt.len() || ei >= m_kv.len() || ei >= m_ka.len() { return ERR_OOB }
          loc_t[ls] = m_kt[ei]; loc_v[ls] = m_kv[ei]; loc_a[ls] = m_ka[ei]
        } else {
          if ei >= l_tag.len() || ei >= l_val.len() || ei >= l_aux.len() { return ERR_OOB }
          loc_t[ls] = l_tag[ei]; loc_v[ls] = l_val[ei]; loc_a[ls] = l_aux[ei]
        }
        c_idx[f] = c_idx[f] + 1usize
        continue
      }
      if op == OP_COMP_FILTER_STEP {
        if csp == 0usize || sp == 0usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let pt: u8 = stk_t[spm]; let pv: i64 = stk_v[spm]
        let f: usize = (csp - 1usize) & 15usize
        if pt == V_BOOL {
          if pv == 0i64 { pc = bc_start + (a as usize) }
          continue
        }
        let mut ec: i32 = ERR_TYPE
        if pt == V_ERR { ec = pv as i32 }
        co_len = c_obase[f]
        csp = csp - 1usize
        stk_t[spm] = V_ERR; stk_v[spm] = ec as i64; stk_a[spm] = 0u32; sp = sp + 1usize
        pc = bc_start + (b as usize)
        continue
      }
      if op == OP_COMP_STEP {
        if csp == 0usize || sp == 0usize { return ERR_STACK }
        sp = sp - 1usize
        let spm: usize = sp & 255usize
        let vt: u8 = stk_t[spm]; let vv: i64 = stk_v[spm]; let va: u32 = stk_a[spm]
        let f: usize = (csp - 1usize) & 15usize
        let mode: u32 = c_mode[f]
        if mode == COMP_ALL {
          if vt == V_BOOL && vv == 0i64 {
            co_len = c_obase[f]; csp = csp - 1usize
            stk_t[spm] = V_BOOL; stk_v[spm] = 0i64; stk_a[spm] = 0u32; sp = sp + 1usize
            pc = bc_start + (b as usize)
            continue
          }
          if vt == V_ERR { if c_err[f] == 0i32 { c_err[f] = vv as i32 } }
          else if vt != V_BOOL { if c_err[f] == 0i32 { c_err[f] = ERR_TYPE } }
          pc = bc_start + (a as usize)
          continue
        }
        if mode == COMP_EXISTS {
          if vt == V_BOOL && vv != 0i64 {
            co_len = c_obase[f]; csp = csp - 1usize
            stk_t[spm] = V_BOOL; stk_v[spm] = 1i64; stk_a[spm] = 0u32; sp = sp + 1usize
            pc = bc_start + (b as usize)
            continue
          }
          if vt == V_ERR { if c_err[f] == 0i32 { c_err[f] = vv as i32 } }
          else if vt != V_BOOL { if c_err[f] == 0i32 { c_err[f] = ERR_TYPE } }
          pc = bc_start + (a as usize)
          continue
        }
        if mode == COMP_EXISTS_ONE {
          if vt == V_BOOL {
            if vv != 0i64 { c_cnt[f] = c_cnt[f] + 1u32 }
          } else if vt == V_ERR {
            if c_err[f] == 0i32 { c_err[f] = vv as i32 }
          } else {
            if c_err[f] == 0i32 { c_err[f] = ERR_TYPE }
          }
          pc = bc_start + (a as usize)
          continue
        }
        if mode == COMP_FILTER {
          if vt == V_BOOL {
            if vv != 0i64 {
              if co_len >= co_t.len() { return ERR_CAPACITY }
              let ls: usize = c_slot[f] & 31usize
              co_t[co_len] = loc_t[ls]; co_v[co_len] = loc_v[ls]; co_a[co_len] = loc_a[ls]
              co_len = co_len + 1usize
              c_olen[f] = c_olen[f] + 1usize
            }
            pc = bc_start + (a as usize)
            continue
          }
          let mut ec: i32 = ERR_TYPE
          if vt == V_ERR { ec = vv as i32 }
          co_len = c_obase[f]; csp = csp - 1usize
          stk_t[spm] = V_ERR; stk_v[spm] = ec as i64; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
          continue
        }
        // COMP_MAP2 or COMP_MAP3
        if vt == V_ERR {
          co_len = c_obase[f]; csp = csp - 1usize
          stk_t[spm] = V_ERR; stk_v[spm] = vv; stk_a[spm] = 0u32; sp = sp + 1usize
          pc = bc_start + (b as usize)
          continue
        }
        if co_len >= co_t.len() { return ERR_CAPACITY }
        co_t[co_len] = vt; co_v[co_len] = vv; co_a[co_len] = va
        co_len = co_len + 1usize
        c_olen[f] = c_olen[f] + 1usize
        pc = bc_start + (a as usize)
        continue
      }
      return ERR_SYNTAX
    }
    return ERR_SYNTAX
}

// ============================================================================
// 10. JSON Env Parser + Value Printer & Canonical Hasher
// ============================================================================

fn json_skip_ws(src: &[u8], n: usize, pos: &mut [usize]) -> ()
  requires pos.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  while p < n && p < src.len() {
    let c: u8 = src[p]
    if c != 32u8 && c != 9u8 && c != 10u8 && c != 13u8 { break }
    p = p + 1usize
  }
  pos[0usize] = p
}

fn json_parse_str(
  src: &[u8], n: usize, pos: &mut [usize],
  rpool: &mut [u8], rpool_len: &mut [usize],
  out_off: &mut [i64], out_len: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && rpool_len.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  if p >= n || src[p] != 34u8 { return ERR_BAD_JSON }
  p = p + 1usize
  let start: usize = rpool_len[0usize]
  while p < n {
    let c: u8 = src[p]
    if c == 34u8 {
      p = p + 1usize
      pos[0usize] = p
      out_off[0usize] = start as i64
      out_len[0usize] = (rpool_len[0usize] - start) as u32
      return OK
    }
    let mut out_b: u8 = c
    if c == 92u8 {
      p = p + 1usize
      if p >= n { return ERR_BAD_JSON }
      let e: u8 = src[p]
      if e == 34u8 { out_b = 34u8 }
      else if e == 92u8 { out_b = 92u8 }
      else if e == 47u8 { out_b = 47u8 }
      else if e == 98u8 { out_b = 8u8 }
      else if e == 102u8 { out_b = 12u8 }
      else if e == 110u8 { out_b = 10u8 }
      else if e == 114u8 { out_b = 13u8 }
      else if e == 116u8 { out_b = 9u8 }
      else { return ERR_BAD_JSON }
    }
    let cur: usize = rpool_len[0usize]
    if cur >= rpool.len() { return ERR_CAPACITY }
    rpool[cur] = out_b
    rpool_len[0usize] = cur + 1usize
    p = p + 1usize
  }
  return ERR_BAD_JSON
}

fn json_parse_val(
  src: &[u8], n: usize, pos: &mut [usize], depth: usize,
  rpool: &mut [u8], rpool_len: &mut [usize],
  l_tag: &mut [u8], l_val: &mut [i64], l_aux: &mut [u32], l_len: &mut [usize],
  m_kt: &mut [u8], m_kv: &mut [i64], m_ka: &mut [u32], m_kh: &mut [u64],
  m_vt: &mut [u8], m_vv: &mut [i64], m_va: &mut [u32], m_len: &mut [usize],
  out_t: &mut [u8], out_v: &mut [i64], out_a: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && rpool_len.len() >= 1usize && l_len.len() >= 1usize && m_len.len() >= 1usize
  requires out_t.len() >= 1usize && out_v.len() >= 1usize && out_a.len() >= 1usize
{
  if depth > 32usize { return ERR_DEPTH }
  if n > src.len() { return ERR_BAD_JSON }
  json_skip_ws(src, n, pos)
  let p: usize = pos[0usize]
  if p >= n || p >= src.len() { return ERR_BAD_JSON }
  let c: u8 = src[p]
  if c == 34u8 {
    region jr {
      let mut obox = alloc<i64>(1usize) in jr
      let mut lbox = alloc<u32>(1usize) in jr
      let rc: i32 = json_parse_str(src, n, pos, rpool, rpool_len, obox, lbox)
      if rc != OK { return rc }
      out_t[0usize] = V_STR; out_v[0usize] = obox[0usize]; out_a[0usize] = lbox[0usize]
      return OK
    }
  }
  if c == 116u8 && p + 4usize <= n && bytes_eq_str(src, p, 4usize, "true") {
    pos[0usize] = p + 4usize
    out_t[0usize] = V_BOOL; out_v[0usize] = 1i64; out_a[0usize] = 0u32
    return OK
  }
  if c == 102u8 && p + 5usize <= n && bytes_eq_str(src, p, 5usize, "false") {
    pos[0usize] = p + 5usize
    out_t[0usize] = V_BOOL; out_v[0usize] = 0i64; out_a[0usize] = 0u32
    return OK
  }
  if c == 110u8 && p + 4usize <= n && bytes_eq_str(src, p, 4usize, "null") {
    pos[0usize] = p + 4usize
    out_t[0usize] = V_NULL; out_v[0usize] = 0i64; out_a[0usize] = 0u32
    return OK
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    let start: usize = p
    let mut q: usize = p
    let mut is_flt: bool = false
    if src[q] == 45u8 { q = q + 1usize }
    while q < n && q < src.len() {
      let ch: u8 = src[q]
      if ch < 48u8 || ch > 57u8 { break }
      q = q + 1usize
    }
    if q < n && q < src.len() && src[q] == 46u8 {
      is_flt = true; q = q + 1usize
      while q < n && q < src.len() {
        let ch: u8 = src[q]
        if ch < 48u8 || ch > 57u8 { break }
        q = q + 1usize
      }
    }
    if q < n && q < src.len() {
      let ce: u8 = src[q]
      if ce == 101u8 || ce == 69u8 {
        is_flt = true; q = q + 1usize
        if q < n && q < src.len() {
          let cs: u8 = src[q]
          if cs == 43u8 || cs == 45u8 { q = q + 1usize }
        }
        while q < n && q < src.len() {
          let ch: u8 = src[q]
          if ch < 48u8 || ch > 57u8 { break }
          q = q + 1usize
        }
      }
    }
    pos[0usize] = q
    region nr {
      let mut ibox = alloc<i64>(1usize) in nr
      let mut fbox = alloc<f64>(1usize) in nr
      if is_flt {
        if !parse_f64_bytes(src, start, q - start, fbox) { return ERR_BAD_JSON }
        out_t[0usize] = V_DOUBLE; out_v[0usize] = bitcast_f64_u64(fbox[0usize]) as i64; out_a[0usize] = 0u32
      } else {
        if !parse_i64_bytes(src, start, q - start, ibox) { return ERR_BAD_JSON }
        out_t[0usize] = V_INT; out_v[0usize] = ibox[0usize]; out_a[0usize] = 0u32
      }
      return OK
    }
  }
  if c == 91u8 {
    pos[0usize] = p + 1usize
    json_skip_ws(src, n, pos)
    region lr {
      let mut tt = alloc<u8>(256usize) in lr
      let mut tv = alloc<i64>(256usize) in lr
      let mut ta = alloc<u32>(256usize) in lr
      let mut et = alloc<u8>(1usize) in lr
      let mut ev = alloc<i64>(1usize) in lr
      let mut ea = alloc<u32>(1usize) in lr
      let mut cnt: usize = 0usize
      let p_arr0: usize = pos[0usize]
      if p_arr0 < n && p_arr0 < src.len() && src[p_arr0] != 93u8 {
        while true {
          let rc: i32 = json_parse_val(
            src, n, pos, depth + 1usize, rpool, rpool_len,
            l_tag, l_val, l_aux, l_len,
            m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, m_len,
            et, ev, ea
          )
          if rc != OK { return rc }
          if cnt >= 256usize { return ERR_CAPACITY }
          tt[cnt] = et[0usize]; tv[cnt] = ev[0usize]; ta[cnt] = ea[0usize]
          cnt = cnt + 1usize
          json_skip_ws(src, n, pos)
          let p_arr: usize = pos[0usize]
          if p_arr < n && p_arr < src.len() && src[p_arr] == 44u8 { pos[0usize] = p_arr + 1usize }
          else { break }
        }
      }
      let p_end: usize = pos[0usize]
      if p_end >= n || p_end >= src.len() || src[p_end] != 93u8 { return ERR_BAD_JSON }
      pos[0usize] = p_end + 1usize
      let lb: usize = l_len[0usize]
      if lb + cnt > l_tag.len() || lb + cnt > l_val.len() || lb + cnt > l_aux.len() || cnt > 256usize { return ERR_CAPACITY }
      for i in 0usize..cnt {
        let li: usize = lb + i
        if li >= l_tag.len() || li >= l_val.len() || li >= l_aux.len() || i >= tt.len() || i >= tv.len() || i >= ta.len() {
          return ERR_CAPACITY
        }
        l_tag[li] = tt[i]; l_val[li] = tv[i]; l_aux[li] = ta[i]
      }
      l_len[0usize] = lb + cnt
      out_t[0usize] = V_LIST; out_v[0usize] = lb as i64; out_a[0usize] = cnt as u32
      return OK
    }
  }
  if c == 123u8 {
    pos[0usize] = p + 1usize
    json_skip_ws(src, n, pos)
    region mr {
      let mut ko = alloc<i64>(256usize) in mr
      let mut kl = alloc<u32>(256usize) in mr
      let mut vt = alloc<u8>(256usize) in mr
      let mut vv = alloc<i64>(256usize) in mr
      let mut va = alloc<u32>(256usize) in mr
      let mut obox = alloc<i64>(1usize) in mr
      let mut lbox = alloc<u32>(1usize) in mr
      let mut et = alloc<u8>(1usize) in mr
      let mut ev = alloc<i64>(1usize) in mr
      let mut ea = alloc<u32>(1usize) in mr
      let mut cnt: usize = 0usize
      let p_obj0: usize = pos[0usize]
      if p_obj0 < n && p_obj0 < src.len() && src[p_obj0] != 125u8 {
        while true {
          json_skip_ws(src, n, pos)
          let rck: i32 = json_parse_str(src, n, pos, rpool, rpool_len, obox, lbox)
          if rck != OK { return rck }
          json_skip_ws(src, n, pos)
          let p_col: usize = pos[0usize]
          if p_col >= n || p_col >= src.len() || src[p_col] != 58u8 { return ERR_BAD_JSON }
          pos[0usize] = p_col + 1usize
          let rcv: i32 = json_parse_val(
            src, n, pos, depth + 1usize, rpool, rpool_len,
            l_tag, l_val, l_aux, l_len,
            m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, m_len,
            et, ev, ea
          )
          if rcv != OK { return rcv }
          if cnt >= 256usize { return ERR_CAPACITY }
          ko[cnt] = obox[0usize]; kl[cnt] = lbox[0usize]
          vt[cnt] = et[0usize]; vv[cnt] = ev[0usize]; va[cnt] = ea[0usize]
          cnt = cnt + 1usize
          json_skip_ws(src, n, pos)
          let p_com: usize = pos[0usize]
          if p_com < n && p_com < src.len() && src[p_com] == 44u8 { pos[0usize] = p_com + 1usize }
          else { break }
        }
      }
      let p_mend: usize = pos[0usize]
      if p_mend >= n || p_mend >= src.len() || src[p_mend] != 125u8 { return ERR_BAD_JSON }
      pos[0usize] = p_mend + 1usize
      let mb: usize = m_len[0usize]
      if mb + cnt > m_kt.len() || mb + cnt > m_kv.len() || mb + cnt > m_ka.len() || mb + cnt > m_kh.len()
         || mb + cnt > m_vt.len() || mb + cnt > m_vv.len() || mb + cnt > m_va.len() || cnt > 256usize {
        return ERR_CAPACITY
      }
      for i in 0usize..cnt {
        let mi: usize = mb + i
        if mi >= m_kt.len() || mi >= m_kv.len() || mi >= m_ka.len() || mi >= m_kh.len()
           || mi >= m_vt.len() || mi >= m_vv.len() || mi >= m_va.len()
           || i >= ko.len() || i >= kl.len() || i >= vt.len() || i >= vv.len() || i >= va.len() {
          return ERR_CAPACITY
        }
        m_kt[mi] = V_STR; m_kv[mi] = ko[i]; m_ka[mi] = kl[i]
        m_kh[mi] = fnv1a_bytes(rpool, ko[i] as usize, kl[i] as usize)
        m_vt[mi] = vt[i]; m_vv[mi] = vv[i]; m_va[mi] = va[i]
      }
      m_len[0usize] = mb + cnt
      out_t[0usize] = V_MAP; out_v[0usize] = mb as i64; out_a[0usize] = cnt as u32
      return OK
    }
  }
  return ERR_BAD_JSON
}

fn print_cel_val(
  tag: u8, val: i64, aux: u32, depth: usize,
  cpool: &[u8], rpool: &[u8],
  l_tag: &[u8], l_val: &[i64], l_aux: &[u32],
  m_kt: &[u8], m_kv: &[i64], m_ka: &[u32],
  m_vt: &[u8], m_vv: &[i64], m_va: &[u32]
) -> () {
  if depth > 16usize { stdout_str("..."); return }
  if tag == V_NULL { stdout_str("null"); return }
  if tag == V_BOOL { if val != 0i64 { stdout_str("true") } else { stdout_str("false") }; return }
  if tag == V_INT { stdout_i64(val); return }
  if tag == V_DOUBLE { stdout_f64_2(bitcast_u64_f64(val as u64)); return }
  if tag == V_STR {
    stdout_str("\"")
    let l: usize = vm_str_len(aux)
    if vm_str_slice_buf_is_const(aux) { stdout_slice(cpool, val as usize, l) }
    else { stdout_slice(rpool, val as usize, l) }
    stdout_str("\"")
    return
  }
  if tag == V_BYTES {
    stdout_str("b\"")
    let l: usize = vm_str_len(aux)
    if vm_str_slice_buf_is_const(aux) { stdout_slice(cpool, val as usize, l) }
    else { stdout_slice(rpool, val as usize, l) }
    stdout_str("\"")
    return
  }
  if tag == V_LIST {
    stdout_str("[")
    let n: usize = aux as usize
    let base: usize = val as usize
    for i in 0usize..n {
      if i > 0usize { stdout_str(", ") }
      let li: usize = base + i
      if li >= l_tag.len() || li >= l_val.len() || li >= l_aux.len() { return }
      print_cel_val(l_tag[li], l_val[li], l_aux[li], depth + 1usize, cpool, rpool, l_tag, l_val, l_aux, m_kt, m_kv, m_ka, m_vt, m_vv, m_va)
    }
    stdout_str("]")
    return
  }
  if tag == V_MAP {
    stdout_str("{")
    let n: usize = aux as usize
    let base: usize = val as usize
    for i in 0usize..n {
      if i > 0usize { stdout_str(", ") }
      let mi: usize = base + i
      if mi >= m_kt.len() || mi >= m_kv.len() || mi >= m_ka.len()
         || mi >= m_vt.len() || mi >= m_vv.len() || mi >= m_va.len() { return }
      print_cel_val(m_kt[mi], m_kv[mi], m_ka[mi], depth + 1usize, cpool, rpool, l_tag, l_val, l_aux, m_kt, m_kv, m_ka, m_vt, m_vv, m_va)
      stdout_str(": ")
      print_cel_val(m_vt[mi], m_vv[mi], m_va[mi], depth + 1usize, cpool, rpool, l_tag, l_val, l_aux, m_kt, m_kv, m_ka, m_vt, m_vv, m_va)
    }
    stdout_str("}")
    return
  }
}

fn hash_cel_val(
  h_in: u64, tag: u8, val: i64, aux: u32, depth: usize,
  cpool: &[u8], rpool: &[u8],
  l_tag: &[u8], l_val: &[i64], l_aux: &[u32]
) -> u64 {
  let mut h: u64 = fnv1a_u64(h_in, tag as u64)
  if depth > 16usize { return h }
  if tag == V_NULL { return h }
  if tag == V_BOOL || tag == V_INT { return fnv1a_u64(h, val as u64) }
  if tag == V_DOUBLE { return fnv1a_u64(h, val as u64) }
  if tag == V_STR || tag == V_BYTES {
    let l: usize = vm_str_len(aux)
    h = fnv1a_u64(h, l as u64)
    let sh: u64 = if vm_str_slice_buf_is_const(aux) { fnv1a_bytes(cpool, val as usize, l) } else { fnv1a_bytes(rpool, val as usize, l) }
    return fnv1a_u64(h, sh)
  }
  if tag == V_LIST {
    let n: usize = aux as usize
    let base: usize = val as usize
    h = fnv1a_u64(h, n as u64)
    for i in 0usize..n {
      h = hash_cel_val(h, l_tag[base + i], l_val[base + i], l_aux[base + i], depth + 1usize, cpool, rpool, l_tag, l_val, l_aux)
    }
    return h
  }
  return h
}

// ============================================================================
// 11. Built-in Spec Selftest Suite (36 Cases, Canonical 64-bit Digest)
// ============================================================================

fn eval_bytes_core(
  esrc: &[u8], en: usize, env: &[u8], jn: usize, gas: u64,
  want_print: bool, color: bool,
  out_tag: &mut [u8], out_val: &mut [i64], out_aux: &mut [u32],
  out_hash: &mut [u64]
) -> i32
  requires out_tag.len() >= 1usize && out_val.len() >= 1usize && out_aux.len() >= 1usize
{
  region sr {
    let mut cpool = alloc<u8>(MAX_STR_POOL) in sr
    let mut cpool_len = alloc<usize>(1usize) in sr
    let mut bc_op = alloc<u8>(MAX_BC) in sr
    let mut bc_a = alloc<u32>(MAX_BC) in sr
    let mut bc_b = alloc<u32>(MAX_BC) in sr
    let mut n_bc = alloc<usize>(1usize) in sr
    let mut c_i64 = alloc<i64>(MAX_CONSTS) in sr
    let mut n_ci = alloc<usize>(1usize) in sr
    let mut c_f64 = alloc<f64>(MAX_CONSTS) in sr
    let mut n_cf = alloc<usize>(1usize) in sr
    let mut c_soff = alloc<u32>(MAX_CONSTS) in sr
    let mut c_slen = alloc<u32>(MAX_CONSTS) in sr
    let mut c_shash = alloc<u64>(MAX_CONSTS) in sr
    let mut n_cs = alloc<usize>(1usize) in sr
    let mut otype = alloc<u8>(1usize) in sr
    cpool_len[0usize] = 0usize; n_bc[0usize] = 0usize; n_ci[0usize] = 0usize; n_cf[0usize] = 0usize; n_cs[0usize] = 0usize

    let crc: i32 = cel_compile(
      esrc, en, cpool, cpool_len, bc_op, bc_a, bc_b, n_bc,
      c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs, otype
    )
    if crc != OK { return crc }

    let mut rpool = alloc<u8>(65536usize) in sr
    let mut rpool_len = alloc<usize>(1usize) in sr
    let mut l_tag = alloc<u8>(4096usize) in sr
    let mut l_val = alloc<i64>(4096usize) in sr
    let mut l_aux = alloc<u32>(4096usize) in sr
    let mut l_len = alloc<usize>(1usize) in sr
    let mut m_kt = alloc<u8>(2048usize) in sr
    let mut m_kv = alloc<i64>(2048usize) in sr
    let mut m_ka = alloc<u32>(2048usize) in sr
    let mut m_kh = alloc<u64>(2048usize) in sr
    let mut m_vt = alloc<u8>(2048usize) in sr
    let mut m_vv = alloc<i64>(2048usize) in sr
    let mut m_va = alloc<u32>(2048usize) in sr
    let mut m_len = alloc<usize>(1usize) in sr
    rpool_len[0usize] = 0usize; l_len[0usize] = 0usize; m_len[0usize] = 0usize

    let mut env_off: usize = 0usize
    let mut env_len: usize = 0usize
    if jn > 0usize {
      let mut jpos = alloc<usize>(1usize) in sr
      let mut jt = alloc<u8>(1usize) in sr
      let mut jv = alloc<i64>(1usize) in sr
      let mut ja = alloc<u32>(1usize) in sr
      jpos[0usize] = 0usize
      let jrc: i32 = json_parse_val(
        env, jn, jpos, 0usize, rpool, rpool_len,
        l_tag, l_val, l_aux, l_len,
        m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, m_len,
        jt, jv, ja
      )
      if jrc != OK || jt[0usize] != V_MAP { return ERR_BAD_JSON }
      env_off = jv[0usize] as usize
      env_len = ja[0usize] as usize
    }

    let mut stk_t = alloc<u8>(MAX_STACK) in sr
    let mut stk_v = alloc<i64>(MAX_STACK) in sr
    let mut stk_a = alloc<u32>(MAX_STACK) in sr
    let mut loc_t = alloc<u8>(MAX_LOCALS) in sr
    let mut loc_v = alloc<i64>(MAX_LOCALS) in sr
    let mut loc_a = alloc<u32>(MAX_LOCALS) in sr
    let mut c_mode = alloc<u32>(MAX_COMP_DEPTH) in sr
    let mut c_slot = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut c_ismap = alloc<u8>(MAX_COMP_DEPTH) in sr
    let mut c_istart = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut c_ilen = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut c_idx = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut c_cnt = alloc<u32>(MAX_COMP_DEPTH) in sr
    let mut c_err = alloc<i32>(MAX_COMP_DEPTH) in sr
    let mut c_obase = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut c_olen = alloc<usize>(MAX_COMP_DEPTH) in sr
    let mut co_t = alloc<u8>(1024usize) in sr
    let mut co_v = alloc<i64>(1024usize) in sr
    let mut co_a = alloc<u32>(1024usize) in sr
    let mut ibox = alloc<i64>(1usize) in sr
    let mut fbox = alloc<f64>(1usize) in sr
    let mut mbox = alloc<bool>(1usize) in sr
    let mut obox = alloc<i64>(1usize) in sr
    let mut abox = alloc<u32>(1usize) in sr
    let mut n_kind = alloc<u8>(NFA_MAX_STATES) in sr
    let mut n_ch = alloc<u8>(NFA_MAX_STATES) in sr
    let mut n_out1 = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_out2 = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_cls = alloc<u64>(NFA_MAX_CLASSES * 4usize) in sr
    let mut n_cur = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_nxt = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_vis = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_stk = alloc<u32>(NFA_MAX_STATES) in sr
    let mut n_us = alloc<usize>(12usize) in sr
    n_us[7usize] = 0usize
    let mut n_u32 = alloc<u32>(2usize) in sr
    n_u32[1usize] = 0u32
    let mut ptmp = alloc<u8>(512usize) in sr
    let mut ic_slot = alloc<u32>(MAX_CONSTS) in sr
    let mut ic_key = alloc<u64>(MAX_CONSTS) in sr
    for i in 0usize..MAX_CONSTS { ic_slot[i] = 0u32; ic_key[i] = 0u64 }

    let erc: i32 = cel_vm_exec(
      bc_op, bc_a, bc_b, 0usize, n_bc[0usize],
      c_i64, c_f64, c_soff, c_slen, c_shash, cpool,
      env_off, env_len, gas,
      rpool, rpool_len, l_tag, l_val, l_aux, l_len,
      m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, m_len,
      stk_t, stk_v, stk_a, loc_t, loc_v, loc_a,
      c_mode, c_slot, c_ismap, c_istart, c_ilen, c_idx, c_cnt, c_err, c_obase, c_olen,
      co_t, co_v, co_a,
      ibox, fbox, mbox, obox, abox,
      n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk, n_us, n_u32, ptmp,
      ic_slot, ic_key,
      out_tag, out_val, out_aux
    )
    if erc == OK {
      if want_print {
        stdout_esc(color, "[38;2;240;240;255m")
        print_cel_val(
          out_tag[0usize], out_val[0usize], out_aux[0usize], 0usize,
          cpool, rpool, l_tag, l_val, l_aux, m_kt, m_kv, m_ka, m_vt, m_vv, m_va
        )
        stdout_esc(color, "[0m")
        stdout_str("\n")
      } else {
        out_hash[0usize] = hash_cel_val(FNV_OFFSET, out_tag[0usize], out_val[0usize], out_aux[0usize], 0usize, cpool, rpool, l_tag, l_val, l_aux)
      }
    }
    return erc
  }
}

fn run_single_eval(
  expr_s: str, env_json_s: str, gas: u64,
  out_tag: &mut [u8], out_val: &mut [i64], out_aux: &mut [u32],
  out_hash: &mut [u64]
) -> i32
  requires out_tag.len() >= 1usize && out_val.len() >= 1usize && out_aux.len() >= 1usize
{
  region sr {
    let en: usize = expr_s.len()
    let mut esrc = alloc<u8>(en + 1usize) in sr
    for i in 0usize..en { esrc[i] = str_byte(expr_s, i) }
    let jn: usize = env_json_s.len()
    let mut jsrc = alloc<u8>(jn + 1usize) in sr
    for i in 0usize..jn { jsrc[i] = str_byte(env_json_s, i) }
    return eval_bytes_core(esrc, en, jsrc, jn, gas, false, false, out_tag, out_val, out_aux, out_hash)
  }
}

fn st_check_bool(name: str, expr: str, env: str, want: bool, pass: &mut [usize], total: &mut [usize], digest: &mut [u64]) -> () {
  total[0usize] = total[0usize] + 1usize
  region tr {
    let mut ot = alloc<u8>(1usize) in tr
    let mut ov = alloc<i64>(1usize) in tr
    let mut oa = alloc<u32>(1usize) in tr
    let mut oh = alloc<u64>(1usize) in tr
    let rc: i32 = run_single_eval(expr, env, DEFAULT_GAS, ot, ov, oa, oh)
    let want_v: i64 = if want { 1i64 } else { 0i64 }
    if rc == OK && ot[0usize] == V_BOOL && ov[0usize] == want_v {
      pass[0usize] = pass[0usize] + 1usize
      digest[0usize] = fnv1a_u64(digest[0usize], oh[0usize])
    } else {
      stderr_str("FAIL "); stderr_str(name); stderr_str(" rc="); stderr_str(err_name(rc)); stderr_str("\n")
    }
  }
}

fn st_check_err(name: str, expr: str, env: str, gas: u64, want_rc: i32, pass: &mut [usize], total: &mut [usize], digest: &mut [u64]) -> () {
  total[0usize] = total[0usize] + 1usize
  region tr {
    let mut ot = alloc<u8>(1usize) in tr
    let mut ov = alloc<i64>(1usize) in tr
    let mut oa = alloc<u32>(1usize) in tr
    let mut oh = alloc<u64>(1usize) in tr
    let rc: i32 = run_single_eval(expr, env, gas, ot, ov, oa, oh)
    if rc == want_rc {
      pass[0usize] = pass[0usize] + 1usize
      digest[0usize] = fnv1a_u64(digest[0usize], (want_rc as i64) as u64)
    } else {
      stderr_str("FAIL "); stderr_str(name); stderr_str(" got="); stderr_str(err_name(rc)); stderr_str(" want="); stderr_str(err_name(want_rc)); stderr_str("\n")
    }
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region str_r {
    let mut pass = alloc<usize>(1usize) in str_r
    let mut total = alloc<usize>(1usize) in str_r
    let mut digest = alloc<u64>(1usize) in str_r
    pass[0usize] = 0usize; total[0usize] = 0usize; digest[0usize] = FNV_OFFSET

    let uenv: str = "{\"user\":{\"name\":\"eva\",\"age\":30}}"

    // 1-6: Short-circuit & commutative error absorption
    st_check_bool("sc_and_lhs_false", "false && (1 / 0 == 0)", "", false, pass, total, digest)
    st_check_bool("sc_and_rhs_false", "(1 / 0 == 0) && false", "", false, pass, total, digest)
    st_check_bool("sc_or_lhs_true", "true || unknown_var", "", true, pass, total, digest)
    st_check_bool("sc_or_rhs_true", "unknown_var || true", "", true, pass, total, digest)
    st_check_err("sc_and_err_prop", "true && (1 / 0 == 0)", "", DEFAULT_GAS, ERR_DIV_ZERO, pass, total, digest)
    st_check_err("sc_or_err_prop", "false || unknown_var", "", DEFAULT_GAS, ERR_UNKNOWN_IDENT, pass, total, digest)

    // 7-9: exists_one with 0, 1, 2 matches
    st_check_bool("exists_one_0", "[1, 2, 3].exists_one(x, x > 10)", "", false, pass, total, digest)
    st_check_bool("exists_one_1", "[1, 2, 3].exists_one(x, x == 2)", "", true, pass, total, digest)
    st_check_bool("exists_one_2", "[1, 2, 3].exists_one(x, x >= 2)", "", false, pass, total, digest)

    // 10-14: Nested map, filter, 3-arg map, all/exists error absorption
    st_check_bool("chain_filter_map", "[1, 2, 3, 4].filter(x, x % 2 == 0).map(x, x * 10) == [20, 40]", "", true, pass, total, digest)
    st_check_bool("nested_exists_all", "[[1, 2], [3, 4]].exists(r, r.all(v, v > 2))", "", true, pass, total, digest)
    st_check_bool("map_3arg", "[1, 2, 3, 4, 5].map(x, x % 2 == 1, x * x) == [1, 9, 25]", "", true, pass, total, digest)
    st_check_bool("all_err_absorb", "[0, 1, 2].all(x, (10 / x > 0) && false)", "", false, pass, total, digest)
    st_check_bool("exists_err_absorb", "[0, 2].exists(x, 10 / x == 5)", "", true, pass, total, digest)

    // 15-22: Checked int64 overflow & div/mod by zero
    st_check_err("ov_min_div_neg1", "-9223372036854775808 / -1", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("ov_min_mod_neg1", "-9223372036854775808 % -1", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("ov_max_add_1", "9223372036854775807 + 1", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("ov_min_sub_1", "-9223372036854775808 - 1", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("ov_max_mul_2", "9223372036854775807 * 2", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("ov_neg_min", "-(-9223372036854775808)", "", DEFAULT_GAS, ERR_OVERFLOW, pass, total, digest)
    st_check_err("div_zero", "10 / 0", "", DEFAULT_GAS, ERR_DIV_ZERO, pass, total, digest)
    st_check_err("mod_zero", "10 % 0", "", DEFAULT_GAS, ERR_DIV_ZERO, pass, total, digest)

    // 23-24: has() vs missing field
    st_check_bool("has_present_absent", "has(user.name) && !has(user.missing) && user.age == 30", uenv, true, pass, total, digest)
    st_check_err("missing_field", "user.missing", uenv, DEFAULT_GAS, ERR_NO_FIELD, pass, total, digest)

    // 25-30: Escapes, raw strings, bytes, precedence, in, string built-ins, NFA regex, conversions
    st_check_bool("str_raw_bytes", "\"a\\nb\\t\\\\\\\"\\x41\" == \"a\\nb\\t\\\\\\\"A\" && r\"a\\nb\" == \"a\\\\nb\" && size(b\"\\x01\\x02\\x03\") == 3", "", true, pass, total, digest)
    st_check_bool("precedence_ternary", "1 + 2 * 3 == 7 && (1 + 2) * 3 == 9 && (true ? 10 : 20) + 5 == 15 && !!true", "", true, pass, total, digest)
    st_check_bool("in_list_map", "\"admin\" in [\"user\", \"admin\"] && \"k\" in {\"k\": 1, \"m\": 2} && !(\"z\" in {\"k\": 1})", "", true, pass, total, digest)
    st_check_bool("str_builtins", "\"hello world\".startsWith(\"hello\") && \"hello world\".endsWith(\"world\") && \"hello world\".contains(\"lo wo\")", "", true, pass, total, digest)
    st_check_bool("nfa_regex_redos", "\"CHG-4829\".matches(\"^CHG-[0-9]+$\") && !\"aaaaaaaaaaaaaaaaaaaaaaaaaaaa\".matches(\"(a+)+b\")", "", true, pass, total, digest)
    st_check_bool("conversions_type", "int(\"42\") == 42 && double(7) == 7.0 && string(123) == \"123\" && type([1]) == \"list\" && type(null) == \"null_type\"", "", true, pass, total, digest)

    // 31-36: OOB index, static type error, bad has(), depth bomb, bad syntax, gas limit
    st_check_err("oob_index", "[10, 20][5]", "", DEFAULT_GAS, ERR_OOB, pass, total, digest)
    st_check_err("static_type_err", "\"hello\" - \"world\"", "", DEFAULT_GAS, ERR_TYPE, pass, total, digest)
    st_check_err("bad_has_syntax", "has(user)", uenv, DEFAULT_GAS, ERR_SYNTAX, pass, total, digest)
    let depth_bomb: str = "((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((1))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))"
    st_check_err("depth_bomb", depth_bomb, "", DEFAULT_GAS, ERR_DEPTH, pass, total, digest)
    st_check_err("bad_syntax", "1 + * 2", "", DEFAULT_GAS, ERR_SYNTAX, pass, total, digest)
    st_check_err("gas_exhausted", "[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, a + b > 0))", "", 50u64, ERR_GAS, pass, total, digest)

    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("phase_cel selftest: ")
    stdout_esc(color, "[0m")
    stdout_u64(pass[0usize] as u64)
    stdout_str("/")
    stdout_u64(total[0usize] as u64)
    stdout_str(" PASS digest=")
    stdout_hex64(digest[0usize])
    stdout_str("\n")
    return if pass[0usize] == total[0usize] { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 12. 1,000,000-Evaluation Multi-Rule RBAC/Quota/Feature-Flag Benchmark
// ============================================================================

const BENCH_N_RULES: usize = 8usize
const BENCH_N_CHUNKS: usize = 120usize

fn bench_rule_str(rid: usize) -> str {
  if rid == 0usize {
    return "(user.role == \"admin\" && !user.suspended) || (user.role == \"editor\" && resource.owner == user.id && request.method in [\"GET\", \"POST\", \"PUT\"])"
  }
  if rid == 1usize {
    return "request.path.startsWith(\"/api/v2/\") && !request.path.contains(\"..\") && (request.method == \"GET\" || (has(user.scopes) && user.scopes.exists(s, s == \"write:api\" || s == \"admin:*\")))"
  }
  if rid == 2usize {
    return "(user.tier == \"enterprise\" && request.cost <= 10000) || (user.quota_used + request.cost <= user.quota_limit && request.burst * 2 <= user.quota_limit - user.quota_used)"
  }
  if rid == 3usize {
    return "env.region in [\"us-east\", \"us-west\", \"eu-west\"] && ((user.id % 100) < flags.rollout_pct || user.tags.exists(t, t == \"beta\" || t == \"staff\"))"
  }
  if rid == 4usize {
    return "user.verified && resource.labels.all(l, !l.startsWith(\"restricted:\")) && (user.email.endsWith(\"@corp.io\") || resource.public)"
  }
  if rid == 5usize {
    return "size(user.roles.filter(r, r == \"auditor\" || r == \"secops\")) >= 1 && resource.ports.map(p, p > 0 ? p : 0).all(p, p <= 65535)"
  }
  if rid == 6usize {
    return "request.approvals.exists_one(a, a.startsWith(\"vp:\") || a.startsWith(\"dir:\")) && request.ticket.matches(\"^CHG-[0-9]+$\")"
  }
  return "(request.divisor == 0 ? false : (request.amount / request.divisor >= 10)) || (user.role == \"admin\" && (false && (1 / 0 == 0) || true))"
}

fn map_set_dict(
  m_kt: &mut [u8], m_kv: &mut [i64], m_ka: &mut [u32], m_kh: &mut [u64],
  m_vt: &mut [u8], m_vv: &mut [i64], m_va: &mut [u32], idx: usize,
  d_off: &[i64], d_len: &[u32], d_hash: &[u64], kid: usize,
  vt: u8, vv: i64, va: u32
) -> ()
  requires m_kt.len() == 128usize && m_kv.len() == 128usize && m_ka.len() == 128usize && m_kh.len() == 128usize
  requires m_vt.len() == 128usize && m_vv.len() == 128usize && m_va.len() == 128usize
  requires d_off.len() == 80usize && d_len.len() == 80usize && d_hash.len() == 80usize
{
  let im: usize = idx & 127usize
  let km: usize = if kid < 80usize { kid } else { 0usize }
  m_kt[im] = V_STR; m_kv[im] = d_off[km]; m_ka[im] = d_len[km]; m_kh[im] = d_hash[km]
  m_vt[im] = vt; m_vv[im] = vv; m_va[im] = va
}

fn bench_range_worker(
  c_start: usize, c_end: usize, n_evals: usize,
  bc_op: &[u8], bc_a: &[u32], bc_b: &[u32],
  rule_start: &[usize], rule_end: &[usize],
  c_i64: &[i64], c_f64: &[f64],
  c_soff: &[u32], c_slen: &[u32], c_shash: &[u64],
  cpool: &[u8],
  dict_buf: &[u8], dict_len: usize,
  d_off: &[i64], d_len: &[u32], d_hash: &[u64],
  out_allow: &mut [u64], out_deny: &mut [u64], out_hash: &mut [u64]
) -> ()
  requires bc_op.len() == 4096usize && bc_a.len() == 4096usize && bc_b.len() == 4096usize
  requires rule_start.len() == 8usize && rule_end.len() == 8usize
  requires c_i64.len() == 1024usize && c_f64.len() == 1024usize
  requires c_soff.len() == 1024usize && c_slen.len() == 1024usize && c_shash.len() == 1024usize
  requires d_off.len() == 80usize && d_len.len() == 80usize && d_hash.len() == 80usize
{
  region wr {
    let mut rpool = alloc<u8>(4096usize) in wr
    let mut rpool_len = alloc<usize>(1usize) in wr
    if dict_len > rpool.len() || dict_len > dict_buf.len() { return }
    for i in 0usize..dict_len { rpool[i] = dict_buf[i] }
    rpool_len[0usize] = dict_len
    let base_rpool_len: usize = dict_len

    let mut l_tag = alloc<u8>(256usize) in wr
    let mut l_val = alloc<i64>(256usize) in wr
    let mut l_aux = alloc<u32>(256usize) in wr
    let mut l_len = alloc<usize>(1usize) in wr
    let mut m_kt = alloc<u8>(128usize) in wr
    let mut m_kv = alloc<i64>(128usize) in wr
    let mut m_ka = alloc<u32>(128usize) in wr
    let mut m_kh = alloc<u64>(128usize) in wr
    let mut m_vt = alloc<u8>(128usize) in wr
    let mut m_vv = alloc<i64>(128usize) in wr
    let mut m_va = alloc<u32>(128usize) in wr
    let mut m_len = alloc<usize>(1usize) in wr

    let mut stk_t = alloc<u8>(MAX_STACK) in wr
    let mut stk_v = alloc<i64>(MAX_STACK) in wr
    let mut stk_a = alloc<u32>(MAX_STACK) in wr
    let mut loc_t = alloc<u8>(MAX_LOCALS) in wr
    let mut loc_v = alloc<i64>(MAX_LOCALS) in wr
    let mut loc_a = alloc<u32>(MAX_LOCALS) in wr
    let mut c_mode = alloc<u32>(MAX_COMP_DEPTH) in wr
    let mut c_slot = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut c_ismap = alloc<u8>(MAX_COMP_DEPTH) in wr
    let mut c_istart = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut c_ilen = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut c_idx = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut c_cnt = alloc<u32>(MAX_COMP_DEPTH) in wr
    let mut c_err = alloc<i32>(MAX_COMP_DEPTH) in wr
    let mut c_obase = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut c_olen = alloc<usize>(MAX_COMP_DEPTH) in wr
    let mut co_t = alloc<u8>(128usize) in wr
    let mut co_v = alloc<i64>(128usize) in wr
    let mut co_a = alloc<u32>(128usize) in wr
    let mut ibox = alloc<i64>(1usize) in wr
    let mut fbox = alloc<f64>(1usize) in wr
    let mut mbox = alloc<bool>(1usize) in wr
    let mut obox = alloc<i64>(1usize) in wr
    let mut abox = alloc<u32>(1usize) in wr
    let mut n_kind = alloc<u8>(NFA_MAX_STATES) in wr
    let mut n_ch = alloc<u8>(NFA_MAX_STATES) in wr
    let mut n_out1 = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_out2 = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_cls = alloc<u64>(NFA_MAX_CLASSES * 4usize) in wr
    let mut n_cur = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_nxt = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_vis = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_stk = alloc<u32>(NFA_MAX_STATES) in wr
    let mut n_us = alloc<usize>(12usize) in wr
    n_us[7usize] = 0usize
    let mut n_u32 = alloc<u32>(2usize) in wr
    n_u32[1usize] = 0u32
    let mut ptmp = alloc<u8>(256usize) in wr
    let mut ic_slot = alloc<u32>(MAX_CONSTS) in wr
    let mut ic_key = alloc<u64>(MAX_CONSTS) in wr
    for i in 0usize..MAX_CONSTS { ic_slot[i] = 0u32; ic_key[i] = 0u64 }
    let mut out_t = alloc<u8>(1usize) in wr
    let mut out_v = alloc<i64>(1usize) in wr
    let mut out_a = alloc<u32>(1usize) in wr

    // Hoist invariant list tags, static list slots, and all map keys/static slots once per worker
    l_tag[0usize] = V_STR; l_val[0usize] = d_off[45usize]; l_aux[0usize] = d_len[45usize]
    l_tag[1usize] = V_STR
    l_tag[2usize] = V_STR
    l_tag[3usize] = V_STR
    l_tag[4usize] = V_STR
    l_tag[5usize] = V_STR
    l_tag[6usize] = V_STR; l_val[6usize] = d_off[55usize]; l_aux[6usize] = d_len[55usize]
    l_tag[7usize] = V_STR
    l_tag[8usize] = V_INT; l_val[8usize] = 80i64; l_aux[8usize] = 0u32
    l_tag[9usize] = V_INT; l_aux[9usize] = 0u32
    l_tag[10usize] = V_INT; l_aux[10usize] = 0u32
    l_tag[11usize] = V_STR
    l_tag[12usize] = V_STR

    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 0usize, d_off, d_len, d_hash, 0usize, V_MAP, 5i64, 11u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 1usize, d_off, d_len, d_hash, 1usize, V_MAP, 16i64, 4u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 2usize, d_off, d_len, d_hash, 2usize, V_MAP, 20i64, 8u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 3usize, d_off, d_len, d_hash, 3usize, V_MAP, 28i64, 1u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 4usize, d_off, d_len, d_hash, 4usize, V_MAP, 29i64, 1u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 5usize, d_off, d_len, d_hash, 5usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 6usize, d_off, d_len, d_hash, 6usize, V_BOOL, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 7usize, d_off, d_len, d_hash, 7usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 8usize, d_off, d_len, d_hash, 9usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 9usize, d_off, d_len, d_hash, 10usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 10usize, d_off, d_len, d_hash, 11usize, V_INT, 10000i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 11usize, d_off, d_len, d_hash, 12usize, V_LIST, 2i64, 2u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 12usize, d_off, d_len, d_hash, 13usize, V_BOOL, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 13usize, d_off, d_len, d_hash, 14usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 14usize, d_off, d_len, d_hash, 15usize, V_LIST, 4i64, 2u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 15usize, d_off, d_len, d_hash, 8usize, V_LIST, 0i64, 2u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 16usize, d_off, d_len, d_hash, 16usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 17usize, d_off, d_len, d_hash, 17usize, V_LIST, 6i64, 2u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 18usize, d_off, d_len, d_hash, 18usize, V_BOOL, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 19usize, d_off, d_len, d_hash, 19usize, V_LIST, 8i64, 3u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 20usize, d_off, d_len, d_hash, 20usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 21usize, d_off, d_len, d_hash, 21usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 22usize, d_off, d_len, d_hash, 22usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 23usize, d_off, d_len, d_hash, 23usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 24usize, d_off, d_len, d_hash, 24usize, V_LIST, 11i64, 2u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 25usize, d_off, d_len, d_hash, 25usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 26usize, d_off, d_len, d_hash, 26usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 27usize, d_off, d_len, d_hash, 27usize, V_INT, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 28usize, d_off, d_len, d_hash, 28usize, V_STR, 0i64, 0u32)
    map_set_dict(m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, 29usize, d_off, d_len, d_hash, 29usize, V_INT, 35i64, 0u32)

    let mut ci: usize = c_start
    while ci < c_end {
    let start_id: usize = (ci * n_evals) / BENCH_N_CHUNKS
    let end_id: usize = ((ci + 1usize) * n_evals) / BENCH_N_CHUNKS
    let mut allows: u64 = 0u64
    let mut denies: u64 = 0u64
    let mut h: u64 = FNV_OFFSET
    let mut req_id: usize = start_id
    while req_id < end_id {
      let rid: usize = req_id & 7usize
      // Deterministic SplitMix64 mixing from req_id
      let mut z: u64 = (req_id as u64) + 11400714819323198485u64
      z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
      z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
      z = z ^ (z >> 31u64)

      rpool_len[0usize] = base_rpool_len
      l_len[0usize] = 13usize
      m_len[0usize] = 30usize

      // Update only dynamic list slots
      let sc2: usize = if (z & 3u64) == 0u64 { 47usize } else if (z & 3u64) == 1u64 { 46usize } else { 45usize }
      if sc2 >= d_off.len() || sc2 >= d_len.len() { return }
      l_val[1usize] = d_off[sc2]; l_aux[1usize] = d_len[sc2]

      let tg1: usize = if ((z >> 4u64) & 3u64) == 0u64 { 52usize } else { 54usize }
      let tg2: usize = if ((z >> 6u64) & 3u64) == 0u64 { 53usize } else { 55usize }
      if tg1 >= d_off.len() || tg1 >= d_len.len() || tg2 >= d_off.len() || tg2 >= d_len.len() { return }
      l_val[2usize] = d_off[tg1]; l_aux[2usize] = d_len[tg1]
      l_val[3usize] = d_off[tg2]; l_aux[3usize] = d_len[tg2]

      let rl1: usize = if ((z >> 8u64) & 3u64) == 0u64 { 59usize } else { 61usize }
      let rl2: usize = if ((z >> 10u64) & 3u64) == 0u64 { 60usize } else { 61usize }
      if rl1 >= d_off.len() || rl1 >= d_len.len() || rl2 >= d_off.len() || rl2 >= d_len.len() { return }
      l_val[4usize] = d_off[rl1]; l_aux[4usize] = d_len[rl1]
      l_val[5usize] = d_off[rl2]; l_aux[5usize] = d_len[rl2]

      let lb2: usize = if ((z >> 12u64) & 3u64) == 0u64 { 56usize } else { 54usize }
      if lb2 >= d_off.len() || lb2 >= d_len.len() { return }
      l_val[7usize] = d_off[lb2]; l_aux[7usize] = d_len[lb2]

      l_val[9usize] = if ((z >> 14u64) & 3u64) == 0u64 { -1i64 } else { 443i64 }
      l_val[10usize] = if ((z >> 16u64) & 7u64) == 0u64 { 70000i64 } else { 8080i64 }

      let ap1: usize = if ((z >> 19u64) & 1u64) == 0u64 { 62usize } else { 64usize }
      let ap2: usize = if ((z >> 20u64) & 1u64) == 0u64 { 63usize } else { 64usize }
      if ap1 >= d_off.len() || ap1 >= d_len.len() || ap2 >= d_off.len() || ap2 >= d_len.len() { return }
      l_val[11usize] = d_off[ap1]; l_aux[11usize] = d_len[ap1]
      l_val[12usize] = d_off[ap2]; l_aux[12usize] = d_len[ap2]

      // Update only dynamic map value slots
      let role_id: usize = 30usize + (((z >> 21u64) & 3u64) as usize)
      let susp: i64 = if ((z >> 23u64) & 7u64) == 0u64 { 1i64 } else { 0i64 }
      let uid: i64 = ((z >> 26u64) % 200u64) as i64
      let tier_id: usize = 34usize + (((z >> 34u64) % 3u64) as usize)
      let qused: i64 = ((z >> 36u64) % 8000u64) as i64
      let verif: i64 = if ((z >> 44u64) & 3u64) != 0u64 { 1i64 } else { 0i64 }
      let email_id: usize = if ((z >> 46u64) & 1u64) == 0u64 { 57usize } else { 58usize }
      let has_scopes: bool = ((z >> 47u64) & 3u64) != 0u64

      if email_id >= d_off.len() || email_id >= d_len.len() { return }
      m_va[0usize] = if has_scopes { 11u32 } else { 10u32 }
      m_vv[5usize] = d_off[role_id]; m_va[5usize] = d_len[role_id]
      m_vv[6usize] = susp
      m_vv[7usize] = uid
      m_vv[8usize] = d_off[tier_id]; m_va[8usize] = d_len[tier_id]
      m_vv[9usize] = qused
      m_vv[12usize] = verif
      m_vv[13usize] = d_off[email_id]; m_va[13usize] = d_len[email_id]

      let owner_id: i64 = if ((z >> 49u64) & 1u64) == 0u64 { uid } else { uid + 1i64 }
      let pub_b: i64 = if ((z >> 50u64) & 3u64) == 0u64 { 1i64 } else { 0i64 }
      m_vv[16usize] = owner_id
      m_vv[18usize] = pub_b

      let meth_id: usize = 37usize + (((z >> 52u64) & 3u64) as usize)
      let path_id: usize = 41usize + (((z >> 54u64) & 3u64) as usize)
      let cost_v: i64 = (100u64 + ((z >> 56u64) % 4000u64)) as i64
      let burst_v: i64 = (50u64 + ((z >> 3u64) % 1500u64)) as i64
      let tkt_id: usize = if ((z >> 58u64) & 3u64) != 0u64 { 65usize } else { 66usize }
      let amt_v: i64 = (10u64 + ((z >> 11u64) % 500u64)) as i64
      let div_v: i64 = ((z >> 15u64) % 20u64) as i64
      if tkt_id >= d_off.len() || tkt_id >= d_len.len() { return }
      m_vv[20usize] = d_off[meth_id]; m_va[20usize] = d_len[meth_id]
      m_vv[21usize] = d_off[path_id]; m_va[21usize] = d_len[path_id]
      m_vv[22usize] = cost_v
      m_vv[23usize] = burst_v
      m_vv[25usize] = d_off[tkt_id]; m_va[25usize] = d_len[tkt_id]
      m_vv[26usize] = amt_v
      m_vv[27usize] = div_v

      let reg_id: usize = 48usize + (((z >> 60u64) & 3u64) as usize)
      m_vv[28usize] = d_off[reg_id]; m_va[28usize] = d_len[reg_id]

      let erc: i32 = cel_vm_exec(
        bc_op, bc_a, bc_b, rule_start[rid], rule_end[rid],
        c_i64, c_f64, c_soff, c_slen, c_shash, cpool,
        0usize, 5usize, DEFAULT_GAS,
        rpool, rpool_len, l_tag, l_val, l_aux, l_len,
        m_kt, m_kv, m_ka, m_kh, m_vt, m_vv, m_va, m_len,
        stk_t, stk_v, stk_a, loc_t, loc_v, loc_a,
        c_mode, c_slot, c_ismap, c_istart, c_ilen, c_idx, c_cnt, c_err, c_obase, c_olen,
        co_t, co_v, co_a,
        ibox, fbox, mbox, obox, abox,
        n_kind, n_ch, n_out1, n_out2, n_cls, n_cur, n_nxt, n_vis, n_stk, n_us, n_u32, ptmp,
        ic_slot, ic_key,
        out_t, out_v, out_a
      )
      let bit: u64 = if erc == OK && out_t[0usize] == V_BOOL && out_v[0usize] != 0i64 { 1u64 } else { 0u64 }
      if bit == 1u64 { allows = allows + 1u64 } else { denies = denies + 1u64 }
      h = wrapping_mul(h ^ (((req_id as u64) << 1u64) | bit), FNV_PRIME)
      req_id = req_id + 1usize
    }
    let oi: usize = ci - c_start
    if oi < out_allow.len() && oi < out_deny.len() && oi < out_hash.len() {
      out_allow[oi] = allows
      out_deny[oi] = denies
      out_hash[oi] = h
    }
    ci = ci + 1usize
    }
  }
}

fn cmd_bench(n_evals: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let t0: u64 = now_ns()
    let mut cpool = alloc<u8>(MAX_STR_POOL) in br
    let mut cpool_len = alloc<usize>(1usize) in br
    let mut bc_op = alloc<u8>(MAX_BC) in br
    let mut bc_a = alloc<u32>(MAX_BC) in br
    let mut bc_b = alloc<u32>(MAX_BC) in br
    let mut n_bc = alloc<usize>(1usize) in br
    let mut c_i64 = alloc<i64>(MAX_CONSTS) in br
    let mut n_ci = alloc<usize>(1usize) in br
    let mut c_f64 = alloc<f64>(MAX_CONSTS) in br
    let mut n_cf = alloc<usize>(1usize) in br
    let mut c_soff = alloc<u32>(MAX_CONSTS) in br
    let mut c_slen = alloc<u32>(MAX_CONSTS) in br
    let mut c_shash = alloc<u64>(MAX_CONSTS) in br
    let mut n_cs = alloc<usize>(1usize) in br
    let mut otype = alloc<u8>(1usize) in br
    let mut rule_start = alloc<usize>(BENCH_N_RULES) in br
    let mut rule_end = alloc<usize>(BENCH_N_RULES) in br
    cpool_len[0usize] = 0usize; n_bc[0usize] = 0usize; n_ci[0usize] = 0usize; n_cf[0usize] = 0usize; n_cs[0usize] = 0usize

    let mut rbuf = alloc<u8>(512usize) in br
    let mut loc_op = alloc<u8>(512usize) in br
    let mut loc_a = alloc<u32>(512usize) in br
    let mut loc_b = alloc<u32>(512usize) in br
    let mut loc_n = alloc<usize>(1usize) in br
    for r in 0usize..BENCH_N_RULES {
      let rs: str = bench_rule_str(r)
      let rn: usize = rs.len()
      for i in 0usize..rn { rbuf[i] = str_byte(rs, i) }
      let prev_bc: usize = n_bc[0usize]
      loc_n[0usize] = 0usize
      let crc: i32 = cel_compile(
        rbuf, rn, cpool, cpool_len, loc_op, loc_a, loc_b, loc_n,
        c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs, otype
      )
      if crc != OK {
        stderr_str("phase_cel bench: rule compile failed rc="); stderr_str(err_name(crc)); stderr_str("\n")
        return 1i32
      }
      let ln: usize = loc_n[0usize]
      if prev_bc + ln > MAX_BC { stderr_str("phase_cel bench: bc capacity\n"); return 1i32 }
      for i in 0usize..ln {
        bc_op[prev_bc + i] = loc_op[i]
        bc_a[prev_bc + i] = loc_a[i]
        bc_b[prev_bc + i] = loc_b[i]
      }
      rule_start[r] = prev_bc
      rule_end[r] = prev_bc + ln
      n_bc[0usize] = prev_bc + ln
    }
    let t1: u64 = now_ns()

    let mut dict_buf = alloc<u8>(2048usize) in br
    let mut dict_len_box = alloc<usize>(1usize) in br
    let mut d_off = alloc<i64>(80usize) in br
    let mut d_len = alloc<u32>(80usize) in br
    let mut d_hash = alloc<u64>(80usize) in br
    dict_len_box[0usize] = 0usize
    let dstr: str = "user|resource|request|env|flags|role|suspended|id|scopes|tier|quota_used|quota_limit|tags|verified|email|roles|owner|labels|public|ports|method|path|cost|burst|approvals|ticket|amount|divisor|region|rollout_pct|admin|editor|viewer|guest|enterprise|pro|free|GET|POST|PUT|DELETE|/api/v2/orders|/api/v2/users|/api/v2/../secret|/public/health|read:api|write:api|admin:*|us-east|us-west|eu-west|ap-south|beta|staff|canary|prod|restricted:pii|alice@corp.io|bob@ext.net|auditor|secops|dev|vp:alice|dir:bob|eng:carol|CHG-4829|BAD-99|"
    let dstr_n: usize = dstr.len()
    let mut dpos: usize = 0usize
    let mut did: usize = 0usize
    let mut dh: u64 = FNV_OFFSET
    let mut dst: usize = 0usize
    while dpos < dstr_n && did < 67usize {
      let cb: u8 = str_byte(dstr, dpos)
      if cb == 124u8 {
        d_off[did] = dst as i64
        d_len[did] = (dict_len_box[0usize] - dst) as u32
        d_hash[did] = dh
        did = did + 1usize
        dst = dict_len_box[0usize]
        dh = FNV_OFFSET
      } else {
        let cur: usize = dict_len_box[0usize]
        if cur < dict_buf.len() {
          dict_buf[cur] = cb
          dict_len_box[0usize] = cur + 1usize
          dh = wrapping_mul(dh ^ (cb as u64), FNV_PRIME)
        }
      }
      dpos = dpos + 1usize
    }
    let dict_len: usize = dict_len_box[0usize]

    let mut c_allow = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_deny = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_hash = alloc<u64>(BENCH_N_CHUNKS) in br
    for i in 0usize..BENCH_N_CHUNKS { c_allow[i] = 0u64; c_deny[i] = 0u64; c_hash[i] = FNV_OFFSET }

    if jobs <= 1usize {
      bench_range_worker(
        0usize, BENCH_N_CHUNKS, n_evals, bc_op, bc_a, bc_b, rule_start, rule_end,
        c_i64, c_f64, c_soff, c_slen, c_shash, cpool,
        dict_buf, dict_len, d_off, d_len, d_hash,
        c_allow, c_deny, c_hash
      )
    } else {
      #tile(15)
      par for ci in 0usize..BENCH_N_CHUNKS {
        region loc {
          let mut la = alloc<u64>(1usize) in loc
          let mut ld = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          for _rep in 0usize..1usize {
            bench_range_worker(
              ci, ci + 1usize, n_evals, bc_op, bc_a, bc_b, rule_start, rule_end,
              c_i64, c_f64, c_soff, c_slen, c_shash, cpool,
              dict_buf, dict_len, d_off, d_len, d_hash,
              la, ld, lh
            )
          }
          c_allow[ci] = la[0usize]
          c_deny[ci] = ld[0usize]
          c_hash[ci] = lh[0usize]
        }
      }
    }
    let t2: u64 = now_ns()

    let mut tot_allow: u64 = 0u64
    let mut tot_deny: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for ci in 0usize..BENCH_N_CHUNKS {
      tot_allow = tot_allow + c_allow[ci]
      tot_deny = tot_deny + c_deny[ci]
      digest = fnv1a_u64(digest, c_hash[ci])
    }
    let compile_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let eval_ms: f64 = ((t2 - t1) as f64) / 1000000.0f64
    let total_ms: f64 = ((t2 - t0) as f64) / 1000000.0f64
    let eps: f64 = if eval_ms > 0.0f64 { ((n_evals as f64) / eval_ms) * 1000.0f64 } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_cel bench")
    stdout_esc(color, "[0m")
    stdout_str(" evals="); stdout_u64(n_evals as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" rules="); stdout_u64(BENCH_N_RULES as u64)
    stdout_str(" allow="); stdout_u64(tot_allow)
    stdout_str(" deny="); stdout_u64(tot_deny)
    stdout_str(" compile_ms="); stdout_f64_2(compile_ms)
    stdout_str(" eval_ms="); stdout_f64_2(eval_ms)
    stdout_str(" total_ms="); stdout_f64_2(total_ms)
    stdout_str(" evals_per_sec="); stdout_u64(eps as u64)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 13. CLI Entrypoint (eval, check, selftest, bench, --no-color, NO_COLOR)
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_cel - Pure-Phase Google CEL Compiler & Deterministic Stack VM\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_cel eval <expr> [--env <json>] [--gas <N>] [--no-color]\n")
  stdout_str("  phase_cel check <expr> [--no-color]\n")
  stdout_str("  phase_cel selftest [--no-color]\n")
  stdout_str("  phase_cel bench [--evals 1000000] [--jobs 1|15] [--no-color]\n")
}

fn cmd_check_bytes(expr: &[u8], expr_len: usize, color: bool) -> i32 {
  region cr {
    let mut cpool = alloc<u8>(MAX_STR_POOL) in cr
    let mut cpool_len = alloc<usize>(1usize) in cr
    let mut bc_op = alloc<u8>(MAX_BC) in cr
    let mut bc_a = alloc<u32>(MAX_BC) in cr
    let mut bc_b = alloc<u32>(MAX_BC) in cr
    let mut n_bc = alloc<usize>(1usize) in cr
    let mut c_i64 = alloc<i64>(MAX_CONSTS) in cr
    let mut n_ci = alloc<usize>(1usize) in cr
    let mut c_f64 = alloc<f64>(MAX_CONSTS) in cr
    let mut n_cf = alloc<usize>(1usize) in cr
    let mut c_soff = alloc<u32>(MAX_CONSTS) in cr
    let mut c_slen = alloc<u32>(MAX_CONSTS) in cr
    let mut c_shash = alloc<u64>(MAX_CONSTS) in cr
    let mut n_cs = alloc<usize>(1usize) in cr
    let mut otype = alloc<u8>(1usize) in cr
    cpool_len[0usize] = 0usize; n_bc[0usize] = 0usize; n_ci[0usize] = 0usize; n_cf[0usize] = 0usize; n_cs[0usize] = 0usize

    let crc: i32 = cel_compile(
      expr, expr_len, cpool, cpool_len, bc_op, bc_a, bc_b, n_bc,
      c_i64, n_ci, c_f64, n_cf, c_soff, c_slen, c_shash, n_cs, otype
    )
    if crc != OK {
      stderr_str("phase_cel error: "); stderr_str(err_name(crc)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("OK")
    stdout_esc(color, "[0m")
    stdout_str(" type="); stdout_str(type_name(otype[0usize]))
    stdout_str(" insns="); stdout_u64(n_bc[0usize] as u64)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_eval_bytes(expr: &[u8], expr_len: usize, env: &[u8], env_len: usize, gas: u64, color: bool) -> i32 {
  region er {
    let mut ot = alloc<u8>(1usize) in er
    let mut ov = alloc<i64>(1usize) in er
    let mut oa = alloc<u32>(1usize) in er
    let mut oh = alloc<u64>(1usize) in er
    let rc: i32 = eval_bytes_core(expr, expr_len, env, env_len, gas, true, color, ot, ov, oa, oh)
    if rc != OK {
      stderr_str("phase_cel error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    return 0i32
  }
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(8192usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut expr_buf = alloc<u8>(8192usize) in mr
    let mut expr_len: usize = 0usize
    let mut env_buf = alloc<u8>(8192usize) in mr
    let mut env_len: usize = 0usize
    let mut n_evals: usize = 1000000usize
    let mut jobs: usize = 1usize
    let mut gas: u64 = DEFAULT_GAS
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--env") {
        if ai + 1usize >= argc { stderr_str("phase_cel: --env requires JSON\n"); return 2i32 }
        ai = ai + 1usize
        let eni: i64 = cli_arg_bytes(ai, env_buf)
        env_len = if eni < 0i64 { 0usize } else { eni as usize }
      } else if arg_eq(tmp, n, "--evals") {
        if ai + 1usize >= argc { stderr_str("phase_cel: --evals requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_cel: invalid --evals\n"); return 2i32 }
        n_evals = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_cel: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_cel: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--gas") {
        if ai + 1usize >= argc { stderr_str("phase_cel: --gas requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_cel: invalid --gas\n"); return 2i32 }
        gas = pv as u64
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_cel: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_cel: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if expr_len == 0usize {
        if n > 8192usize { stderr_str("phase_cel: expression too long\n"); return 1i32 }
        for i in 0usize..n { expr_buf[i] = tmp[i] }
        expr_len = n
      } else {
        stderr_str("phase_cel: unexpected argument\n")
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
      return cmd_bench(n_evals, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "check") {
      if expr_len == 0usize { stderr_str("phase_cel: check requires an expression\n"); return 2i32 }
      return cmd_check_bytes(expr_buf, expr_len, color)
    }
    if arg_eq(cmd, cmd_len, "eval") {
      if expr_len == 0usize { stderr_str("phase_cel: eval requires an expression\n"); return 2i32 }
      return cmd_eval_bytes(expr_buf, expr_len, env_buf, env_len, gas, color)
    }
    stderr_str("phase_cel: unknown command\n")
    return 2i32
  }
}
