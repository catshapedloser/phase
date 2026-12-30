// Phase AWK compiles a text program to bytecode and runs it over files or stdin.
// The app uses the Phase runtime and system calls for I/O, math and parallel work.
// Benchmarks and real CLI jobs share one program and one value model.

use std::str::{parse_float};

extern "C" {
  fn open(path: *u8, oflag: i32) -> i32;
  fn creat(path: *u8, mode: i32) -> i32;
  fn read(fd: i32, buf: *mut u8, nbyte: usize) -> i64;
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn close(fd: i32) -> i32;
  fn getenv(name: *u8) -> *u8;
  fn strlen(s: *u8) -> usize;
  fn tmpfile() -> *u8;
  fn fileno(file: *u8) -> i32;
  fn dup(fd: i32) -> i32;
  fn fclose(file: *u8) -> i32;
  fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
}

// Pure-Phase IEEE-754 math helpers (100% pure => usable inside `par for`!)
fn pure_floor(x: f64) -> f64 {
  if x >= 4503599627370496.0f64 || x <= -4503599627370496.0f64 { return x }
  let i: i64 = x as i64
  let f: f64 = i as f64
  if f > x { f - 1.0f64 } else { f }
}

fn pure_fmod(a: f64, b: f64) -> f64 {
  let q: f64 = (a / b)
  let qi: f64 = if q >= 0.0f64 { pure_floor(q) } else { -pure_floor(-q) }
  a - qi * b
}

fn pure_sqrt(x: f64) -> f64 {
  if x <= 0.0f64 { return 0.0f64 }
  let mut g: f64 = if x > 1.0f64 { x * 0.5f64 } else { 1.0f64 }
  for _i in 0usize..24usize {
    g = 0.5f64 * (g + x / g)
  }
  g
}

fn pure_sin(x_in: f64) -> f64 {
  let pi: f64 = 3.14159265358979323846f64
  let two_pi: f64 = 6.28318530717958647692f64
  let mut x: f64 = pure_fmod(x_in, two_pi)
  if x > pi { x = x - two_pi }
  if x < -pi { x = x + two_pi }
  let x2: f64 = x * x
  let mut term: f64 = x
  let mut sum: f64 = x
  for k in 1usize..12usize {
    let d1: f64 = (2usize * k) as f64
    let d2: f64 = (2usize * k + 1usize) as f64
    term = -term * x2 / (d1 * d2)
    sum = sum + term
  }
  sum
}

fn pure_cos(x_in: f64) -> f64 {
  let pi: f64 = 3.14159265358979323846f64
  let two_pi: f64 = 6.28318530717958647692f64
  let mut x: f64 = pure_fmod(x_in, two_pi)
  if x > pi { x = x - two_pi }
  if x < -pi { x = x + two_pi }
  let x2: f64 = x * x
  let mut term: f64 = 1.0f64
  let mut sum: f64 = 1.0f64
  for k in 1usize..12usize {
    let d1: f64 = (2usize * k - 1usize) as f64
    let d2: f64 = (2usize * k) as f64
    term = -term * x2 / (d1 * d2)
    sum = sum + term
  }
  sum
}

fn pure_exp(x: f64) -> f64 {
  let mut term: f64 = 1.0f64
  let mut sum: f64 = 1.0f64
  for k in 1usize..28usize {
    term = term * x / (k as f64)
    sum = sum + term
  }
  sum
}

fn pure_ln(x_in: f64) -> f64 {
  if x_in <= 0.0f64 { return 0.0f64 }
  let mut x: f64 = x_in
  let mut k: i32 = 0i32
  while x >= 2.0f64 { x = x * 0.5f64; k = k + 1i32 }
  while x < 0.5f64 { x = x * 2.0f64; k = k - 1i32 }
  let t: f64 = (x - 1.0f64) / (x + 1.0f64)
  let t2: f64 = t * t
  let mut p: f64 = t
  let mut sum: f64 = 0.0f64
  for n in 0usize..16usize {
    sum = sum + p / ((2usize * n + 1usize) as f64)
    p = p * t2
  }
  2.0f64 * sum + (k as f64) * 0.69314718055994530942f64
}

fn pure_pow(a: f64, b: f64) -> f64 {
  pow(a, b)
}

// ============================================================================
// 1. Constants, Error Codes, Tags, Tokens & Opcodes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Error codes (fail-closed, zero silent drops)
const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_DIV_ZERO: i32 = -2i32
const ERR_RECURSION: i32 = -3i32
const ERR_REGEX: i32 = -4i32
const ERR_IO: i32 = -5i32
const ERR_NUL_BYTE: i32 = -6i32
const ERR_CAPACITY: i32 = -7i32
const ERR_RUNTIME: i32 = -8i32
const ERR_ASSIGNMENT: i32 = -9i32

// Value tags (POSIX awk dynamic scalar)
const V_ARRAY: u8 = 5u8
const V_UNINIT: u8 = 0u8
const V_NUM: u8 = 1u8
const V_STR: u8 = 2u8
const V_NUMSTR: u8 = 3u8
const V_FIELD_RAW: u8 = 4u8 // lazy unparsed field slice (parsed on numeric/compare use)

// Compiled flat DFA limits (BOL-anchored fast path; Thompson NFA fallback)
const DFA_MAX_REGS: usize = 32usize
const DFA_MAX_STATES: usize = 64usize
const DFA_ALPHA: usize = 128usize
const DFA_DEAD: u8 = 255u8

// String banks
const SB_CONST: u8 = 0u8   // program literal / const pool
const SB_INPUT: u8 = 1u8   // zero-copy slice into input file buffer
const SB_TMP: u8 = 2u8     // per-record scratch arena (reset each line)
const SB_PERM: u8 = 3u8    // persistent arena (globals, arrays)

// Built-in global variable IDs
const VAR_FS: usize = 0usize
const VAR_OFS: usize = 1usize
const VAR_ORS: usize = 2usize
const VAR_SUBSEP: usize = 3usize
const VAR_NR: usize = 4usize
const VAR_FNR: usize = 5usize
const VAR_NF: usize = 6usize
const VAR_RSTART: usize = 7usize
const VAR_RLENGTH: usize = 8usize
const VAR_FILENAME: usize = 9usize
const VAR_ARGC: usize = 10usize
const VAR_RS: usize = 11usize
const VAR_BUILTIN_COUNT: usize = 12usize

// Token kinds
const TK_EOF: u8 = 0u8
const TK_NL: u8 = 1u8
const TK_SEMI: u8 = 2u8
const TK_NUM: u8 = 3u8
const TK_STR: u8 = 4u8
const TK_REGEX: u8 = 5u8
const TK_IDENT: u8 = 6u8
const TK_BEGIN: u8 = 7u8
const TK_END: u8 = 8u8
const TK_IF: u8 = 9u8
const TK_ELSE: u8 = 10u8
const TK_WHILE: u8 = 11u8
const TK_DO: u8 = 12u8
const TK_FOR: u8 = 13u8
const TK_IN: u8 = 14u8
const TK_BREAK: u8 = 15u8
const TK_CONTINUE: u8 = 16u8
const TK_NEXT: u8 = 17u8
const TK_NEXTFILE: u8 = 59u8
const TK_EXIT: u8 = 18u8
const TK_RETURN: u8 = 19u8
const TK_DELETE: u8 = 20u8
const TK_FUNCTION: u8 = 21u8
const TK_PRINT: u8 = 22u8
const TK_PRINTF: u8 = 23u8
const TK_LPAREN: u8 = 24u8
const TK_RPAREN: u8 = 25u8
const TK_LBRACE: u8 = 26u8
const TK_RBRACE: u8 = 27u8
const TK_LBRACK: u8 = 28u8
const TK_RBRACK: u8 = 29u8
const TK_COMMA: u8 = 30u8
const TK_DOLLAR: u8 = 31u8
const TK_QUEST: u8 = 32u8
const TK_COLON: u8 = 33u8
const TK_ASSIGN: u8 = 34u8
const TK_ADD_EQ: u8 = 35u8
const TK_SUB_EQ: u8 = 36u8
const TK_MUL_EQ: u8 = 37u8
const TK_DIV_EQ: u8 = 38u8
const TK_MOD_EQ: u8 = 39u8
const TK_OR: u8 = 40u8
const TK_AND: u8 = 41u8
const TK_MATCH: u8 = 42u8
const TK_NMATCH: u8 = 43u8
const TK_EQ: u8 = 44u8
const TK_NE: u8 = 45u8
const TK_LT: u8 = 46u8
const TK_LE: u8 = 47u8
const TK_GT: u8 = 48u8
const TK_GE: u8 = 49u8
const TK_PLUS: u8 = 50u8
const TK_MINUS: u8 = 51u8
const TK_STAR: u8 = 52u8
const TK_SLASH: u8 = 53u8
const TK_PERCENT: u8 = 54u8
const TK_CARET: u8 = 55u8
const TK_BANG: u8 = 56u8
const TK_INC: u8 = 57u8
const TK_DEC: u8 = 58u8

// Bytecode opcodes
const OP_HALT: u8 = 0u8
const OP_PUSH_NUM: u8 = 1u8       // a = num_pool idx
const OP_PUSH_STR: u8 = 2u8       // a = const_str off, b = len
const OP_PUSH_UNINIT: u8 = 3u8
const OP_POP: u8 = 4u8
const OP_DUP: u8 = 5u8
const OP_LOAD_VAR: u8 = 6u8       // a = var_id
const OP_STORE_VAR: u8 = 7u8      // a = var_id (keeps value on stack)
const OP_LOAD_LOCAL: u8 = 8u8     // a = local_slot
const OP_STORE_LOCAL: u8 = 9u8    // a = local_slot (keeps value on stack)
const OP_LOAD_FIELD: u8 = 10u8    // pops idx, pushes $idx
const OP_STORE_FIELD: u8 = 11u8   // pops val, pops idx, pushes val
const OP_LOAD_ARR: u8 = 12u8      // a = arr_id, b = nargs
const OP_STORE_ARR: u8 = 13u8     // a = arr_id, b = nargs (stack: keys..., val -> val)
const OP_IN_ARR: u8 = 14u8        // a = arr_id, b = nargs
const OP_DEL_ARR: u8 = 15u8       // a = arr_id, b = nargs
const OP_DEL_ARR_ALL: u8 = 16u8   // a = arr_id
const OP_ADD: u8 = 17u8
const OP_SUB: u8 = 18u8
const OP_MUL: u8 = 19u8
const OP_DIV: u8 = 20u8
const OP_MOD: u8 = 21u8
const OP_POW: u8 = 22u8
const OP_NEG: u8 = 23u8
const OP_POS: u8 = 24u8
const OP_NOT: u8 = 25u8
const OP_CONCAT: u8 = 26u8
const OP_EQ: u8 = 27u8
const OP_NE: u8 = 28u8
const OP_LT: u8 = 29u8
const OP_LE: u8 = 30u8
const OP_GT: u8 = 31u8
const OP_GE: u8 = 32u8
const OP_MATCH_RE: u8 = 33u8      // a = re_id (pops target str)
const OP_MATCH_DYN: u8 = 34u8     // pops pat, pops target
const OP_NMATCH_RE: u8 = 35u8     // a = re_id
const OP_NMATCH_DYN: u8 = 36u8    // pops pat, pops target
const OP_INC_VAR: u8 = 37u8       // a = var_id, b = flags (bit0=dec, bit1=post)
const OP_INC_LOCAL: u8 = 38u8     // a = local_slot, b = flags
const OP_INC_FIELD: u8 = 39u8     // b = flags (pops field idx)
const OP_INC_ARR: u8 = 40u8       // a = arr_id, b = (nargs << 2) | flags
const OP_JMP: u8 = 41u8           // a = target pc
const OP_JMP_FALSE: u8 = 42u8     // a = target pc (pops cond)
const OP_JMP_TRUE: u8 = 43u8      // a = target pc (pops cond)
const OP_JMP_FALSE_K: u8 = 44u8   // a = target pc (peeks cond for &&)
const OP_JMP_TRUE_K: u8 = 45u8    // a = target pc (peeks cond for ||)
const OP_TO_BOOL: u8 = 46u8       // converts top to 1.0 or 0.0
const OP_PRINT: u8 = 47u8         // a = nargs (0 => print $0)
const OP_PRINTF: u8 = 48u8        // a = nargs (>=1)
const OP_NEXT: u8 = 49u8
const OP_NEXTFILE: u8 = 67u8
const OP_ARG_NAME: u8 = 68u8  // compile-time only
const OP_ARRAY_REF: u8 = 69u8
const OP_EXIT: u8 = 50u8          // a = has_code
const OP_CALL_BI: u8 = 51u8       // a = builtin_id, b = nargs
const OP_CALL_USER: u8 = 52u8     // a = fn_id, b = nargs
const OP_RET: u8 = 53u8           // a = has_val
const OP_FORIN_INIT: u8 = 54u8    // a = arr_id, b = iter_depth
const OP_FORIN_NEXT: u8 = 55u8    // a = target_pc_end, b = (is_local<<16)|(iter_depth<<12)|var_slot
const OP_FORIN_END: u8 = 56u8     // a = iter_depth
const OP_SPLIT: u8 = 57u8         // a = arr_id, b = has_fs
const OP_SUB_OP: u8 = 58u8        // a = target_id_or_arr, b = (kind<<8)|(nargs<<2)|(is_gsub)
const OP_LEN_ARR: u8 = 59u8       // a = arr_id
const OP_COMPOUND_VAR: u8 = 60u8  // a = var_id, b = op (0=+,1=-,2=*,3=/,4=%)
const OP_COMPOUND_LOCAL: u8 = 61u8
const OP_COMPOUND_FIELD: u8 = 62u8
const OP_COMPOUND_ARR: u8 = 63u8  // a = arr_id, b = (nargs << 4) | op
// Peephole-fused superinstructions (100% general, emitted by optimize_bytecode)
const OP_LOAD_FIELD_CONST: u8 = 64u8  // a = constant field index (1..MAX_FIELDS-1)
const OP_FIELD_MATCH_RE: u8 = 65u8    // a = re_id, b = constant field index
const OP_FIELD_NMATCH_RE: u8 = 66u8   // a = re_id, b = constant field index

// Sub target kinds
const SUB_TGT_FIELD0: u32 = 0u32
const SUB_TGT_VAR: u32 = 1u32
const SUB_TGT_LOCAL: u32 = 2u32
const SUB_TGT_FIELD: u32 = 3u32
const SUB_TGT_ARR: u32 = 4u32

// Built-in function IDs
const BI_LENGTH: u32 = 1u32
const BI_SUBSTR: u32 = 2u32
const BI_INDEX: u32 = 3u32
const BI_MATCH: u32 = 4u32
const BI_SPRINTF: u32 = 5u32
const BI_TOLOWER: u32 = 6u32
const BI_TOUPPER: u32 = 7u32
const BI_INT: u32 = 8u32
const BI_SIN: u32 = 9u32
const BI_COS: u32 = 10u32
const BI_SQRT: u32 = 11u32

// Thompson NFA instruction kinds
const RE_STATES: usize = 512usize
const RE_LIT: u8 = 1u8
const RE_ANY: u8 = 2u8
const RE_BOL: u8 = 3u8
const RE_EOL: u8 = 4u8
const RE_CLASS: u8 = 5u8
const RE_SPLIT: u8 = 6u8
const RE_JMP: u8 = 7u8
const RE_MATCH: u8 = 8u8
const RE_RANGE: u8 = 9u8

// Capacity limits (fail-closed, zero silent drops)
const MAX_TOKENS: usize = 8192usize
const MAX_CODE: usize = 16384usize
const MAX_NUM_POOL: usize = 2048usize
const MAX_CONST_STR: usize = 65536usize
const MAX_VARS: usize = 256usize
const MAX_ARRS: usize = 64usize
const MAX_FUNCS: usize = 64usize
const MAX_PARAMS: usize = 16usize
const MAX_RULES: usize = 128usize
const MAX_REGEXES: usize = 128usize
const MAX_RE_INSTS: usize = 16384usize
const MAX_RE_CLASSES: usize = 256usize
const MAX_STACK: usize = 1024usize
const MAX_CALL_DEPTH: usize = 64usize
const MAX_LOCALS: usize = 1024usize
const MAX_FIELDS: usize = 65536usize
const MAX_FORIN_DEPTH: usize = 8usize
const MAX_FORIN_KEYS: usize = 16384usize
const MAX_PROG_BYTES: usize = 131072usize
const MAX_RECORD: usize = 134217728usize
const SPILL_BYTES: usize = 262144usize
const MAX_TMP_STR: usize = 262144usize
const MAX_PERM_STR: usize = 1048576usize
const ARR_HT_CAP: usize = 16384usize      // power of 2 for fast mask
const ARR_HT_MASK: usize = 16383usize
const MAX_ARR_ENTRIES: usize = 12000usize // < 75% load factor

// Rule kinds
const RULE_UNCOND: u8 = 0u8
const RULE_EXPR: u8 = 1u8
const RULE_RANGE: u8 = 2u8

// ============================================================================
// 2. Low-level Helpers, I/O, NO_COLOR & FNV-1a
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_DIV_ZERO { return "ERR_DIV_ZERO" }
  if rc == ERR_RECURSION { return "ERR_RECURSION" }
  if rc == ERR_REGEX { return "ERR_REGEX" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_RUNTIME { return "ERR_RUNTIME" }
  if rc == ERR_ASSIGNMENT { return "name=value cannot replace an array" }
  "ERR_UNKNOWN"
}

fn fnv_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  x
}

fn fnv_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut x: u64 = h
  for i in 0usize..len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), FNV_PRIME)
  }
  x
}

fn has_no_color_env() -> bool {
  region er {
    let mut k = alloc<u8>(16usize) in er
    let s: str = "NO_COLOR"
    for i in 0usize..8usize { k[i] = str_byte(s, i) }
    k[8usize] = 0u8
    let v: *u8 = getenv(&k[0usize] as *u8)
    if (v as usize) == 0usize { return false }
    return strlen(v) > 0usize
  }
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> i32 {
  let mut done: usize = 0usize
  while done < len {
    let w: i64 = write(fd, &buf[off + done] as *u8, len - done)
    if w <= 0i64 { return ERR_IO }
    done = done + (w as usize)
  }
  OK
}

// Build each status line before writing it. A missing output stream must
// not turn into a successful self-test or performance report.
fn report_write(data: &[u8], n: usize) -> i32 {
  if write_all_fd(1, data, 0, n) == OK { return 0 }
  stderr_str("phase_awk: REJECTED ERR_IO\n")
  1
}

fn report_title(b: &mut [u8], title: str, color: bool) -> usize {
  if !color { return copy_str(b, 0, title) }
  b[0] = 27
  let a = copy_str(b, 1, "[1m")
  b[a] = 27
  let c = copy_str(b, a+1, "[38;2;34;211;238m")
  let n = copy_str(b, c, title)
  b[n] = 27
  copy_str(b, n+1, "[0m")
}

fn report_field(b: &mut [u8], at: usize, label: str, value: u64) -> usize {
  let n = copy_str(b, at, label)
  n + write_u64_dec(b, n, value)
}

fn report_decimal(b: &mut [u8], at: usize, label: str, value: u64) -> usize {
  let n = report_field(b, at, label, value / 100)
  b[n] = b'.'
  b[n+1] = ('0' as u8) + ((value / 10) % 10) as u8
  b[n+2] = ('0' as u8) + (value % 10) as u8
  n+3
}

fn report_digest(b: &mut [u8], at: usize, label: str, value: u64) -> i32 {
  let n = copy_str(b, at, label)
  let mut rest = value
  for i in 0usize..16usize {
    b[n + 15 - i] = str_byte("0123456789abcdef", (rest & 15u64) as usize)
    rest = rest >> 4u64
  }
  b[n+16] = b'\n'
  report_write(b, n+17)
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return () }
  region sr {
    let mut b = alloc<u8>(n) in sr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _r: i32 = write_all_fd(2i32, b, 0usize, n)
  }
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    buf[off] = 48u8
    return 1usize
  }
  let mut tmp: [u8; 24] = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  let mut v: u64 = val
  let mut k: usize = 0usize
  while v > 0u64 {
    tmp[k] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    k = k + 1usize
  }
  for i in 0usize..k {
    buf[off + i] = tmp[k - 1usize - i]
  }
  k
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> usize {
  for i in 0usize..len { dst[doff + i] = src[soff + i] }
  doff + len
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[doff + i] = str_byte(s, i) }
  doff + n
}

fn bytes_cmp(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> i32 {
  let mn: usize = if alen < blen { alen } else { blen }
  for i in 0usize..mn {
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn bytes_cmp_same(a: &[u8], aoff: usize, alen: usize, boff: usize, blen: usize) -> i32 {
  let mn: usize = if alen < blen { alen } else { blen }
  for i in 0usize..mn {
    let ca: u8 = a[aoff + i]
    let cb: u8 = a[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  let sn: usize = s.len()
  if len != sn { return false }
  for i in 0usize..sn {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn ph_bytes_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len != b.len { return false }
  for i in 0..a.len {
    if a[i] != b[i] { return false }
  }
  true
}

fn has_nul_byte_range(buf: &[u8], off: usize, end: usize) -> bool {
  let mut p: usize = off
  while p + 16usize <= end {
    let w0: u32 = load_le32(buf, p)
    let w1: u32 = load_le32(buf, p + 4usize)
    let w2: u32 = load_le32(buf, p + 8usize)
    let w3: u32 = load_le32(buf, p + 12usize)
    let m0: u32 = (wrapping_sub(w0, 16843009u32) & (!w0)) & 2155905152u32
    let m1: u32 = (wrapping_sub(w1, 16843009u32) & (!w1)) & 2155905152u32
    let m2: u32 = (wrapping_sub(w2, 16843009u32) & (!w2)) & 2155905152u32
    let m3: u32 = (wrapping_sub(w3, 16843009u32) & (!w3)) & 2155905152u32
    if ((m0 | m1) | (m2 | m3)) != 0u32 { return true }
    p = p + 16usize
  }
  while p + 4usize <= end {
    let w0: u32 = load_le32(buf, p)
    if ((wrapping_sub(w0, 16843009u32) & (!w0)) & 2155905152u32) != 0u32 { return true }
    p = p + 4usize
  }
  while p < end {
    if buf[p] == 0u8 { return true }
    p = p + 1usize
  }
  false
}

fn has_nul_byte(buf: &[u8], off: usize, len: usize) -> bool {
  has_nul_byte_range(buf, off, off + len)
}

fn has_nul_byte_par(buf: &[u8], len: usize, shards: usize) -> bool {
  if len < 1048576usize {
    return has_nul_byte_range(buf, 0usize, len)
  }
  region nr {
    let mut hits = alloc<u8>(shards) in nr
    for s in 0usize..shards { hits[s] = 0u8 }
    // Each iteration scans a full slice of records. Split even two large slices.
    #tile(16)
    par for s in 0usize..shards {
      let lo: usize = (s * len) / shards
      let hi: usize = ((s + 1usize) * len) / shards
      if has_nul_byte_range(buf, lo, hi) {
        hits[s] = 1u8
      }
    }
    for s in 0usize..shards {
      if hits[s] != 0u8 { return true }
    }
  }
  false
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize, out: &mut [u64; 1]) -> bool {
  if len == 0usize { return false }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if acc > 1844674407370955161u64 || (acc == 1844674407370955161u64 && c > 53u8) { return false }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  out[0usize] = acc
  true
}

// Read regular files, pipes and stdin alike. Probe once at the limit so an
// exactly full buffer succeeds and a longer stream never gets truncated.
fn read_fd_all(fd: i32, out: &mut [u8], max_cap: usize) -> i64 {
  let mut got: usize = 0usize
  while got < max_cap {
    let r: i64 = read(fd, &mut out[got] as *mut u8, max_cap - got)
    if r < 0i64 { return -1i64 }
    if r == 0i64 { break }
    got = got + (r as usize)
  }
  if got == max_cap {
    let mut probe: [u8; 1] = [0u8]
    let r2: i64 = read(fd, &mut probe[0usize] as *mut u8, 1usize)
    if r2 < 0i64 { return -1i64 }
    if r2 > 0i64 { return -2i64 }
  }
  got as i64
}

fn read_file_all(path_z: &[u8], out: &mut [u8], max_cap: usize) -> i64 {
  if path_z[0usize] == 45u8 && path_z[1usize] == 0u8 {
    return read_fd_all(0i32, out, max_cap)
  }
  let fd: i32 = open(&path_z[0usize] as *u8, 0i32)
  if fd < 0i32 { return -1i64 }
  let n: i64 = read_fd_all(fd, out, max_cap)
  let _c: i32 = close(fd)
  n
}

// Parse AWK string to f64 (leading whitespace, optional sign, digits/dot/exp)
fn awk_str_to_f64(buf: &[u8], off: usize, len: usize) -> f64 {
  // Fifteen decimal digits fit exactly in f64. Keep signs (including
  // negative zero), fractions, exponents and long values on the full parser.
  if len > 0 && len <= 15 {
    let mut value = 0u64
    for i in off..(off + len) {
      let ch = buf[i]
      if ch < '0' || ch > '9' { return parse_float(&buf[off..(off + len)]) }
      value = value * 10 + (ch - ('0' as u8)) as u64
    }
    return value as f64
  }
  parse_float(&buf[off..(off + len)])
}

// Check if entire string (trimmed of leading/trailing spaces/tabs) is a valid POSIX AWK numeric string
fn is_awk_numeric_str(buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off { return false }
  let end: usize = off + len
  if end > buf.len() { return false }
  let mut p: usize = off
  while p < end && (buf[p] == 32u8 || buf[p] == 9u8) { p = p + 1usize }
  if p >= end { return false }
  if buf[p] == 43u8 || buf[p] == 45u8 { p = p + 1usize }
  if p >= end { return false }
  let mut has_dig: bool = false
  while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
    has_dig = true
    p = p + 1usize
  }
  if p < end && buf[p] == 46u8 {
    p = p + 1usize
    while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
      has_dig = true
      p = p + 1usize
    }
  }
  if !has_dig { return false }
  if p < end && (buf[p] == 101u8 || buf[p] == 69u8) {
    p = p + 1usize
    if p < end && (buf[p] == 43u8 || buf[p] == 45u8) { p = p + 1usize }
    let mut has_exp: bool = false
    while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
      has_exp = true
      p = p + 1usize
    }
    if !has_exp { return false }
  }
  while p < end && (buf[p] == 32u8 || buf[p] == 9u8) { p = p + 1usize }
  p == end
}

// Convert the binary significand exactly before rounding. For a negative
// binary exponent -k we multiply by 5^k and move the decimal point k
// places. Base 10^9 keeps even the largest intermediate within a u64.
// At most 53 bits times 5^1074 takes 767 digits, or 86 limbs.
fn exact_digits(bits: u64, digits: &mut [u8], point: &mut [i32; 1]) -> usize {
  let biased = ((bits >> 52u64) & 2047u64) as i32
  let mut value = bits & 4503599627370495u64
  let mut shift = -1074i32
  if biased != 0 {
    value += 4503599627370496u64
    shift = biased - 1075
  }
  if value == 0 { digits[0] = '0' as u8; point[0] = 1; return 1usize }
  while shift < 0 && (value & 1u64) == 0 {
    shift += 1
    value = value >> 1u64
  }
  let scale = if shift < 0 { -shift } else { 0i32 }
  let radix = 1000000000u64
  region decimal {
    let mut limbs = alloc<u32>(86) in decimal
    let mut n = 0usize
    while value > 0 {
      limbs[n] = (value % radix) as u32
      n += 1
      value = value / radix
    }
    while shift != 0 {
      let mut factor = 1u64
      if shift < 0 {
        if shift <= -13 {
          factor = 1220703125u64
          shift += 13
        } else {
          while shift < 0 { factor *= 5; shift += 1 }
        }
      } else {
        let chunk = if shift > 30 { 30i32 } else { shift }
        factor = 1u64 << (chunk as u64)
        shift -= chunk
      }
      let mut carry = 0u64
      for j in 0usize..n {
        let x = (limbs[j] as u64)*factor + carry
        limbs[j] = (x % radix) as u32
        carry = x / radix
      }
      while carry != 0 {
        limbs[n] = (carry % radix) as u32
        n += 1
        carry = carry / radix
      }
    }
    n -= 1
    let mut end = write_u64_dec(digits, 0, limbs[n] as u64)
    while n > 0 {
      n -= 1
      let mut chunk = limbs[n]
      for i in 0usize..9usize {
        digits[end+8-i] = ('0' as u8) + ((chunk%10) as u8)
        chunk = chunk/10
      }
      end += 9
    }
    point[0] = (end as i32) - scale
    return end
  }
}

// Round the discarded tail only once. A tie goes to an even last digit.
fn decimal_round(digits: &mut [u8], n: usize, point: &mut [i32; 1], keep: i32) -> usize {
  if keep >= n as i32 { return n }
  if keep >= 0 {
    let cut = keep as usize
    let mut up = digits[cut] > '5'
    if digits[cut] == '5' {
      up = cut > 0 && (digits[cut-1] & 1u8) != 0
      for i in (cut+1)..n {
        if digits[i] != '0' { up = true; break }
      }
    }
    if up {
      let mut i = cut
      while i > 0 {
        i -= 1
        if digits[i] != '9' { digits[i] += 1; return i+1 }
      }
      digits[0] = '1' as u8
      point[0] += 1
      return 1usize
    }
    if cut > 0 { return cut }
  }
  digits[0] = '0' as u8
  point[0] = 1
  1usize
}

// Callers reserve sign + 309 integer digits + dot + precision (+ exponent).
fn fmt_real(dst: &mut [u8], off: usize, val: f64, spec: u8, prec: usize, sharp: bool) -> usize {
  let bits = bitcast_f64_u64(val)
  let mut p = off
  if bits >> 63u64 != 0 { dst[p] = '-' as u8; p += 1 }
  let upper = spec >= 'A' && spec <= 'Z'
  if ((bits >> 52u64) & 2047u64) == 2047u64 {
    if val != val {
      dst[p] = 'n' as u8; dst[p+1] = 'a' as u8; dst[p+2] = 'n' as u8
    } else {
      dst[p] = 'i' as u8; dst[p+1] = 'n' as u8; dst[p+2] = 'f' as u8
    }
    if upper { for i in p..(p+3) { dst[i] = dst[i] & 223u8 } }
    return p+3-off
  }
  let fixed = spec == 'f' || spec == 'F'
  let general = spec == 'g' || spec == 'G'
  let places = if general && prec == 0 { 1usize } else { prec }
  region real {
    let mut digits = alloc<u8>(768) in real
    let mut point: [i32; 1] = [0i32]
    let count = exact_digits(bits, digits, &mut point)
    let keep = (places as i32) + (if fixed { point[0] } else if general { 0i32 } else { 1i32 })
    let mut n = decimal_round(digits, count, &mut point, keep)
    let exp = point[0] - 1
    let scientific = !fixed && (!general || exp < -4 || exp >= places as i32)
    let dot = if scientific { 1i32 } else { point[0] }
    let mut frac = places
    if general {
      if !sharp { while n > 1 && digits[n-1] == '0' { n -= 1 } }
      let significant = if sharp { places } else { n }
      let after = (significant as i32) - dot
      frac = if after > 0 { after as usize } else { 0usize }
    }
    if dot <= 0 { dst[p] = '0' as u8; p += 1 }
    else {
      for i in 0usize..(dot as usize) {
        dst[p] = if i < n { digits[i] } else { '0' as u8 }
        p += 1
      }
    }
    if frac > 0 || sharp { dst[p] = '.' as u8; p += 1 }
    for i in 0usize..frac {
      let j = dot + (i as i32)
      dst[p] = if j >= 0 && (j as usize) < n { digits[j as usize] } else { '0' as u8 }
      p += 1
    }
    if scientific {
      dst[p] = if upper { 'E' as u8 } else { 'e' as u8 }
      dst[p+1] = if exp < 0 { '-' as u8 } else { '+' as u8 }
      p += 2
      let e = if exp < 0 { -exp } else { exp }
      if e < 10 { dst[p] = '0' as u8; p += 1 }
      p += write_u64_dec(dst, p, e as u64)
    }
    return p-off
  }
}

// AWK prints exact small integers without the conversion format.
fn fmt_f64_awk(dst: &mut [u8], off: usize, val: f64) -> usize {
  if val > -4503599627370496.0 && val < 4503599627370496.0 && val == (val as i64) as f64 {
    let mut p = off
    let mut v = val as i64
    if v < 0 { dst[p] = '-' as u8; p += 1; v = -v }
    return p-off + write_u64_dec(dst, p, v as u64)
  }
  // Every finite binary64 with magnitude at least 2^52 is integral.
  let magnitude = bitcast_f64_u64(val) & 0x7fffffffffffffffu64
  let integral = magnitude >= 0x4330000000000000u64
  fmt_real(dst, off, val, 'g' as u8, if integral { 30usize } else { 6usize }, false)
}

// ============================================================================
// 3. Linear-Time Thompson NFA Regex Engine (Zero Backtracking / ReDoS-Proof)
// ============================================================================

fn has_non_ascii(buf: &[u8], off: usize, len: usize) -> bool {
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    if buf[i] >= 128u8 { return true }
    i = i + 1usize
  }
  false
}

// Strict RFC 3629 UTF-8 decoder. Returns codepoint >= 0 and writes byte length
// to out_len[0], or returns -1 on overlong, surrogate, > U+10FFFF, or truncated bytes.
fn utf8_decode_at(buf: &[u8], pos: usize, end: usize, out_len: &mut [usize; 1]) -> i32 {
  if out_len.len() < 1usize || end > buf.len() || pos >= end {
    if out_len.len() >= 1usize { out_len[0usize] = 0usize }
    return -1i32
  }
  let b0: u8 = buf[pos]
  if b0 < 128u8 {
    out_len[0usize] = 1usize
    return b0 as i32
  }
  if b0 >= 194u8 && b0 <= 223u8 {
    if pos + 2usize > end { return -1i32 }
    let b1: u8 = buf[pos + 1usize]
    if b1 < 128u8 || b1 > 191u8 { return -1i32 }
    out_len[0usize] = 2usize
    return (((b0 & 31u8) as i32) << 6i32) | ((b1 & 63u8) as i32)
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if pos + 3usize > end { return -1i32 }
    let b1: u8 = buf[pos + 1usize]
    let b2: u8 = buf[pos + 2usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 { return -1i32 }
    if b0 == 224u8 && b1 < 160u8 { return -1i32 }
    if b0 == 237u8 && b1 > 159u8 { return -1i32 }
    out_len[0usize] = 3usize
    return (((b0 & 15u8) as i32) << 12i32) | (((b1 & 63u8) as i32) << 6i32) | ((b2 & 63u8) as i32)
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if pos + 4usize > end { return -1i32 }
    let b1: u8 = buf[pos + 1usize]
    let b2: u8 = buf[pos + 2usize]
    let b3: u8 = buf[pos + 3usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 || b3 < 128u8 || b3 > 191u8 { return -1i32 }
    if b0 == 240u8 && b1 < 144u8 { return -1i32 }
    if b0 == 244u8 && b1 > 143u8 { return -1i32 }
    out_len[0usize] = 4usize
    return (((b0 & 7u8) as i32) << 18i32) | (((b1 & 63u8) as i32) << 12i32) | (((b2 & 63u8) as i32) << 6i32) | ((b3 & 63u8) as i32)
  }
  -1i32
}

fn utf8_validate(buf: &[u8], off: usize, len: usize) -> bool {
  let end: usize = off + len
  let mut p: usize = off
  let mut cpl: [usize; 1] = [1usize]
  while p < end {
    if buf[p] < 128u8 {
      p = p + 1usize
      continue
    }
    let cp: i32 = utf8_decode_at(buf, p, end, &mut cpl)
    if cp < 0i32 { return false }
    p = p + cpl[0usize]
  }
  true
}

fn re_class_set(bits: &mut [u8], cid: usize, ch: u8) -> () {
  let idx: usize = cid * 32usize + ((ch >> 3u8) as usize)
  let mask: u8 = (1u8 << (ch & 7u8))
  bits[idx] = bits[idx] | mask
}

fn re_class_test(bits: &[u8], cid: usize, ch: u8) -> bool {
  let idx: usize = cid * 32usize + ((ch >> 3u8) as usize)
  let mask: u8 = (1u8 << (ch & 7u8))
  (bits[idx] & mask) != 0u8
}

fn re_class_range(bits: &mut [u8], cid: usize, lo: char, hi: char) -> () {
  let end = (hi as usize) + 1
  for c in (lo as usize)..end { re_class_set(bits, cid, c as u8) }
}

// C-locale classes are byte sets. Merge every member before negating the
// outer brackets, so e.g. [^[:digit:]A-F_] complements the whole union.
fn class_is(pat: &[u8], off: usize, len: usize, name: &[char]) -> bool {
  if len != name.len() { return false }
  for i in 0usize..len {
    if pat[off + i] != name[i] { return false }
  }
  true
}

fn re_add_named_class(bits: &mut [u8], cid: usize, pat: &[u8], off: usize, len: usize) -> bool {
  // Use pure literal arrays while str_byte still blocks parallel calls.
  let alnum_name: [char; 5] = ['a', 'l', 'n', 'u', 'm']
  let alpha_name: [char; 5] = ['a', 'l', 'p', 'h', 'a']
  let blank_name: [char; 5] = ['b', 'l', 'a', 'n', 'k']
  let cntrl_name: [char; 5] = ['c', 'n', 't', 'r', 'l']
  let digit_name: [char; 5] = ['d', 'i', 'g', 'i', 't']
  let graph_name: [char; 5] = ['g', 'r', 'a', 'p', 'h']
  let lower_name: [char; 5] = ['l', 'o', 'w', 'e', 'r']
  let print_name: [char; 5] = ['p', 'r', 'i', 'n', 't']
  let punct_name: [char; 5] = ['p', 'u', 'n', 'c', 't']
  let space_name: [char; 5] = ['s', 'p', 'a', 'c', 'e']
  let upper_name: [char; 5] = ['u', 'p', 'p', 'e', 'r']
  let xdigit_name: [char; 6] = ['x', 'd', 'i', 'g', 'i', 't']
  if class_is(pat, off, len, &alnum_name) || class_is(pat, off, len, &alpha_name) {
    re_class_range(bits, cid, 'A', 'Z')
    re_class_range(bits, cid, 'a', 'z')
    if class_is(pat, off, len, &alnum_name) { re_class_range(bits, cid, '0', '9') }
  } else if class_is(pat, off, len, &blank_name) {
    re_class_set(bits, cid, ' ' as u8)
    re_class_set(bits, cid, '\t' as u8)
  } else if class_is(pat, off, len, &cntrl_name) {
    for c in 0usize..(' ' as usize) { re_class_set(bits, cid, c as u8) }
    re_class_set(bits, cid, '~' as u8 + 1)
  } else if class_is(pat, off, len, &digit_name) {
    re_class_range(bits, cid, '0', '9')
  } else if class_is(pat, off, len, &graph_name) {
    re_class_range(bits, cid, '!', '~')
  } else if class_is(pat, off, len, &lower_name) {
    re_class_range(bits, cid, 'a', 'z')
  } else if class_is(pat, off, len, &print_name) {
    re_class_range(bits, cid, ' ', '~')
  } else if class_is(pat, off, len, &punct_name) {
    re_class_range(bits, cid, '!', '/')
    re_class_range(bits, cid, ':', '@')
    re_class_range(bits, cid, '[', '`')
    re_class_range(bits, cid, '{', '~')
  } else if class_is(pat, off, len, &space_name) {
    re_class_range(bits, cid, '\t', '\r')
    re_class_set(bits, cid, ' ' as u8)
  } else if class_is(pat, off, len, &upper_name) {
    re_class_range(bits, cid, 'A', 'Z')
  } else if class_is(pat, off, len, &xdigit_name) {
    re_class_range(bits, cid, '0', '9')
    re_class_range(bits, cid, 'A', 'F')
    re_class_range(bits, cid, 'a', 'f')
  } else { return false }
  true
}

// A nested bracket element has a separate closing delimiter.
fn re_element_start(pat: &[u8], pos: usize, end: usize) -> bool {
  if pos + 1 >= end || pat[pos] != '[' { return false }
  let marker = pat[pos + 1]
  marker == ':' || marker == '.' || marker == '='
}

fn re_element_end(pat: &[u8], pos: usize, end: usize) -> usize {
  let marker = pat[pos + 1]
  let mut i = pos + 2
  if marker == ':' {
    while i < end && pat[i] >= 'a' && pat[i] <= 'z' { i = i + 1 }
  } else {
    // Only single-byte collating symbols and equivalence classes in C.
    if i >= end || pat[i] >= 128 || pat[i] == '\n' { return 0 }
    i = i + 1
  }
  if i == pos + 2 || i + 1 >= end || pat[i] != marker || pat[i + 1] != ']' { return 0 }
  i + 2
}

fn re_class_add_shorthand(bits: &mut [u8], cid: usize, code: u8) -> () {
  if code == 100u8 { // \d
    for c in 48usize..58usize { re_class_set(bits, cid, c as u8) }
  } else if code == 68u8 { // \D
    for c in 0usize..256usize {
      if c < 48usize || c > 57usize { re_class_set(bits, cid, c as u8) }
    }
  } else if code == 119u8 { // \w
    for c in 48usize..58usize { re_class_set(bits, cid, c as u8) }
    for c in 65usize..91usize { re_class_set(bits, cid, c as u8) }
    for c in 97usize..123usize { re_class_set(bits, cid, c as u8) }
    re_class_set(bits, cid, 95u8)
  } else if code == 87u8 { // \W
    for c in 0usize..256usize {
      let ok: bool = (c >= 48usize && c <= 57usize) || (c >= 65usize && c <= 90usize) ||
                     (c >= 97usize && c <= 122usize) || c == 95usize
      if !ok { re_class_set(bits, cid, c as u8) }
    }
  } else if code == 115u8 { // \s
    re_class_set(bits, cid, 32u8); re_class_set(bits, cid, 9u8)
    re_class_set(bits, cid, 10u8); re_class_set(bits, cid, 13u8)
    re_class_set(bits, cid, 11u8); re_class_set(bits, cid, 12u8)
  } else if code == 83u8 { // \S
    for c in 0usize..256usize {
      let sp: bool = c == 32usize || c == 9usize || c == 10usize || c == 13usize || c == 11usize || c == 12usize
      if !sp { re_class_set(bits, cid, c as u8) }
    }
  }
}

fn re_unescape_char(c: u8) -> u8 {
  if c == 110u8 { return 10u8 } // \n
  if c == 116u8 { return 9u8 }  // \t
  if c == 114u8 { return 13u8 } // \r
  if c == 102u8 { return 12u8 } // \f
  if c == 118u8 { return 11u8 } // \v
  if c == 97u8 { return 7u8 }   // \a
  if c == 98u8 { return 8u8 }   // \b
  c
}

// Emit one NFA instruction into [base..base+len]; returns relative index or -1
fn re_emit(
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, cur_len: &mut [usize; 1], max_total: usize,
  op: u8, a: u32, b: u32
) -> i32 {
  let rel: usize = cur_len[0usize]
  if rel >= RE_STATES || base + rel >= max_total { return ERR_CAPACITY }
  inst_op[base + rel] = op
  inst_a[base + rel] = a
  inst_b[base + rel] = b
  cur_len[0usize] = rel + 1usize
  rel as i32
}

// Recursive-descent ERE -> Thompson NFA compiler
// st[0]=pos, st[1]=depth, st[2]=cls_count
fn re_compile_alt(
  pat: &[u8], poff: usize, plen: usize,
  st: &mut [usize; 3],
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, cur_len: &mut [usize; 1],
  cls_bits: &mut [u8]
) -> i32 {
  if poff > pat.len() || plen > pat.len() - poff { return ERR_REGEX }
  let depth: usize = st[1usize]
  if depth > 32usize { return ERR_REGEX }
  st[1usize] = depth + 1usize
  let first_start: usize = cur_len[0usize]
  let r1: i32 = re_compile_concat(pat, poff, plen, st, inst_op, inst_a, inst_b, base, cur_len, cls_bits)
  if r1 != OK { st[1usize] = depth; return r1 }
  while st[0usize] < plen {
    let p_cur: usize = poff + st[0usize]
    if p_cur >= pat.len() { st[1usize] = depth; return ERR_REGEX }
    if pat[p_cur] != 124u8 { break } // '|'
    st[0usize] = st[0usize] + 1usize
    // Insert RE_SPLIT at first_start by shifting [first_start..cur_len] right by 1
    let len_now: usize = cur_len[0usize]
    if base + len_now + 2usize >= MAX_RE_INSTS { st[1usize] = depth; return ERR_CAPACITY }
    if base + len_now >= inst_op.len() || base + len_now >= inst_a.len() || base + len_now >= inst_b.len() {
      st[1usize] = depth; return ERR_CAPACITY
    }
    let mut k: usize = len_now
    while k > first_start {
      let src_i: usize = base + k - 1usize
      let dst_i: usize = base + k
      if dst_i >= inst_op.len() || dst_i >= inst_a.len() || dst_i >= inst_b.len() {
        st[1usize] = depth; return ERR_CAPACITY
      }
      if src_i >= inst_op.len() || src_i >= inst_a.len() || src_i >= inst_b.len() {
        st[1usize] = depth; return ERR_CAPACITY
      }
      let op: u8 = inst_op[src_i]
      let mut a: u32 = inst_a[src_i]
      let mut b: u32 = inst_b[src_i]
      if op == RE_SPLIT { a = a + 1u32; b = b + 1u32 }
      else if op == RE_JMP { a = a + 1u32 }
      inst_op[dst_i] = op
      inst_a[dst_i] = a
      inst_b[dst_i] = b
      k = k - 1usize
    }
    cur_len[0usize] = len_now + 1usize
    let jmp_idx: usize = len_now + 1usize
    let ej: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_JMP, 0u32, 0u32)
    if ej < 0i32 { st[1usize] = depth; return ej }
    let rhs_start: usize = cur_len[0usize]
    let r2: i32 = re_compile_concat(pat, poff, plen, st, inst_op, inst_a, inst_b, base, cur_len, cls_bits)
    if r2 != OK { st[1usize] = depth; return r2 }
    let after_rhs: usize = cur_len[0usize]
    let fs_i: usize = base + first_start
    let ji_i: usize = base + jmp_idx
    if fs_i >= inst_op.len() || fs_i >= inst_a.len() || fs_i >= inst_b.len() || ji_i >= inst_a.len() {
      st[1usize] = depth; return ERR_CAPACITY
    }
    inst_op[fs_i] = RE_SPLIT
    inst_a[fs_i] = (first_start + 1usize) as u32
    inst_b[fs_i] = rhs_start as u32
    inst_a[ji_i] = after_rhs as u32
  }
  st[1usize] = depth
  OK
}

fn re_compile_concat(
  pat: &[u8], poff: usize, plen: usize,
  st: &mut [usize; 3],
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, cur_len: &mut [usize; 1],
  cls_bits: &mut [u8]
) -> i32 {
  while st[0usize] < plen {
    let p_cur: usize = poff + st[0usize]
    if p_cur >= pat.len() { return ERR_REGEX }
    let c: u8 = pat[p_cur]
    if c == 124u8 || c == 41u8 { break } // '|' or ')'
    let r: i32 = re_compile_quant(pat, poff, plen, st, inst_op, inst_a, inst_b, base, cur_len, cls_bits)
    if r != OK { return r }
  }
  OK
}

// Lower all repetitions into the same Thompson graph. Move each copy
// from right to left, including the jumps inside a group or alternation.
// A class keeps its original index. Only program counters move.
fn re_compile_quant(
  pat: &[u8], poff: usize, plen: usize, st: &mut [usize; 3],
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, cur_len: &mut [usize; 1], cls_bits: &mut [u8]
) -> i32 {
  if poff > pat.len() || plen > pat.len() - poff { return ERR_REGEX }
  let start = cur_len[0]
  let rc = re_compile_atom(pat, poff, plen, st, inst_op, inst_a, inst_b, base, cur_len, cls_bits)
  if rc != OK { return rc }
  let width = cur_len[0] - start
  let mut pos = st[0]
  if pos >= plen { return OK }
  let op_i: usize = poff + pos
  if op_i >= pat.len() { return ERR_REGEX }
  let op = pat[op_i]
  pos += 1
  let mut least = 0usize
  let mut most = 1usize
  let mut looped = false
  if op == '*' || op == '+' || op == '?' {
    if op == '+' { least = 1 }
    looped = op != '?'
  } else if op == '{' && pos < plen {
    let d0_i: usize = poff + pos
    if d0_i >= pat.len() { return ERR_REGEX }
    let d0: u8 = pat[d0_i]
    if d0 < '0' || d0 > '9' { return OK }
    for side in 0usize..2 {
      let first = pos
      let mut count = 0usize
      while pos < plen {
        let di: usize = poff + pos
        if di >= pat.len() { return ERR_REGEX }
        let db: u8 = pat[di]
        if db < '0' || db > '9' { break }
        count = count*10 + (db - ('0' as u8)) as usize
        if count > RE_STATES { return ERR_CAPACITY }
        pos += 1
      }
      if side == 0 {
        least = count
        most = least
        if pos >= plen { return ERR_REGEX }
        let ci: usize = poff + pos
        if ci >= pat.len() { return ERR_REGEX }
        if pat[ci] != ',' { break }
        pos += 1
      } else if first == pos {
        looped = true
        if most == 0 { most = 1 }
      } else {
        most = count
        if most < least { return ERR_REGEX }
      }
    }
    if pos >= plen { return ERR_REGEX }
    let ri: usize = poff + pos
    if ri >= pat.len() || pat[ri] != '}' { return ERR_REGEX }
    pos += 1
  } else { return OK }
  st[0] = pos
  if width == 0 { return ERR_REGEX }
  let tail = start + width*most + (most-least)
  let after = if looped { tail+1 } else { tail }
  if after >= RE_STATES || base + after >= MAX_RE_INSTS { return ERR_CAPACITY }
  if base + after >= inst_op.len() || base + after >= inst_a.len() || base + after >= inst_b.len() { return ERR_CAPACITY }
  let mut rep = most
  while rep > 0 {
    rep -= 1
    let delta = rep*width + (if rep < least { 0usize } else { rep+1-least })
    let mut j = width
    while j > 0 {
      j -= 1
      let at = base + start + j
      let dst = at + delta
      if at >= inst_op.len() || at >= inst_a.len() || at >= inst_b.len() { return ERR_CAPACITY }
      if dst >= inst_op.len() || dst >= inst_a.len() || dst >= inst_b.len() { return ERR_CAPACITY }
      let code = inst_op[at]
      let shift = delta as u32
      let a_v: u32 = inst_a[at]
      let b_v: u32 = inst_b[at]
      inst_op[dst] = code
      inst_a[dst] = if code == RE_SPLIT || code == RE_JMP { a_v + shift } else { a_v }
      inst_b[dst] = if code == RE_SPLIT { b_v + shift } else { b_v }
    }
    if rep >= least {
      let guard = base + start + delta - 1
      if guard >= inst_op.len() || guard >= inst_a.len() || guard >= inst_b.len() { return ERR_CAPACITY }
      inst_op[guard] = RE_SPLIT
      inst_a[guard] = (guard - base + 1) as u32
      inst_b[guard] = after as u32
    }
  }
  if looped {
    let ti = base + tail
    if ti >= inst_op.len() || ti >= inst_a.len() || ti >= inst_b.len() { return ERR_CAPACITY }
    inst_op[ti] = if least == 0 { RE_JMP } else { RE_SPLIT }
    inst_a[ti] = if least == 0 { start as u32 } else { (tail-width) as u32 }
    inst_b[ti] = after as u32
  }
  cur_len[0] = after
  OK
}

fn re_compile_atom(
  pat: &[u8], poff: usize, plen: usize,
  st: &mut [usize; 3],
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, cur_len: &mut [usize; 1],
  cls_bits: &mut [u8]
) -> i32 {
  if poff > pat.len() || plen > pat.len() - poff { return ERR_REGEX }
  let pend: usize = poff + plen
  let mut p0: usize = st[0usize]
  if p0 >= plen { return ERR_REGEX }
  let c_idx: usize = poff + p0
  if c_idx >= pat.len() { return ERR_REGEX }
  let c: u8 = pat[c_idx]
  if c == 42u8 || c == 43u8 || c == 63u8 { return ERR_REGEX } // stray quantifier
  if c == 40u8 { // '('
    st[0usize] = p0 + 1usize
    let r: i32 = re_compile_alt(pat, poff, plen, st, inst_op, inst_a, inst_b, base, cur_len, cls_bits)
    if r != OK { return r }
    let p_after: usize = st[0usize]
    if p_after >= plen { return ERR_REGEX }
    let cp_i: usize = poff + p_after
    if cp_i >= pat.len() || pat[cp_i] != 41u8 { return ERR_REGEX }
    st[0usize] = p_after + 1usize
    return OK
  }
  if c == 91u8 { // '['
    p0 = p0 + 1usize
    let cid: usize = st[2usize]
    if cid >= MAX_RE_CLASSES { return ERR_CAPACITY }
    st[2usize] = cid + 1usize
    let cbase: usize = cid * 32usize
    if cbase + 32usize > cls_bits.len() { return ERR_CAPACITY }
    for z in 0usize..32usize { cls_bits[cbase + z] = 0u8 }
    let mut neg: bool = false
    if p0 < plen {
      let ni: usize = poff + p0
      if ni >= pat.len() { return ERR_REGEX }
      if pat[ni] == 94u8 {
        neg = true
        p0 = p0 + 1usize
      }
    }
    let mut first: bool = true
    let mut closed: bool = false
    let mut has_ascii: bool = false
    let mut n_extra: usize = 0usize
    let mut rc_err: i32 = OK
    region cr {
      let mut extra_lo = alloc<u32>(128usize) in cr
      let mut extra_hi = alloc<u32>(128usize) in cr
      let mut cpl: [usize; 1] = [1usize]
      if extra_lo.len() < 128usize || extra_hi.len() < 128usize { return ERR_CAPACITY }
      while p0 < plen {
        let pos: usize = poff + p0
        if pos >= pat.len() { rc_err = ERR_REGEX; break }
        let ch: u8 = pat[pos]
        if ch == 93u8 && !first {
          p0 = p0 + 1usize
          closed = true
          break
        }
        let was_first = first
        first = false
        let mut lo_cp: u32 = ch as u32
        if re_element_start(pat, pos, pend) {
          let next = re_element_end(pat, pos, pend)
          if next == 0 || next < poff || pos + 2usize >= pat.len() { rc_err = ERR_REGEX; break }
          p0 = next - poff
          if pat[pos + 1] == ':' {
            if !re_add_named_class(cls_bits, cid, pat, pos + 2, next - pos - 4) { rc_err = ERR_REGEX; break }
            has_ascii = true
          } else {
            // Mixed collating symbols have inconsistent results across awk
            // implementations. Accept a standalone byte, reject the mixture.
            if pat[pos + 1] == '.' && (!was_first || next >= pend || next >= pat.len() || pat[next] != ']') { rc_err = ERR_REGEX; break }
            re_class_set(cls_bits, cid, pat[pos + 2])
            has_ascii = true
          }
          // A set is not a range endpoint. A final '-' remains literal.
          if next + 1 < pend && next + 1 < pat.len() && pat[next] == '-' && pat[next + 1] != ']' { rc_err = ERR_REGEX; break }
          continue
        }
        if ch >= 128u8 {
          let dec: i32 = utf8_decode_at(pat, pos, pend, &mut cpl)
          if dec < 0i32 { rc_err = ERR_REGEX; break }
          lo_cp = dec as u32
          p0 = p0 + cpl[0usize]
        } else {
          p0 = p0 + 1usize
          if ch == 92u8 {
            if p0 >= plen { rc_err = ERR_REGEX; break }
            let e_pos: usize = poff + p0
            if e_pos >= pat.len() { rc_err = ERR_REGEX; break }
            let ec: u8 = pat[e_pos]
            if ec >= 128u8 {
              let dec2: i32 = utf8_decode_at(pat, e_pos, pend, &mut cpl)
              if dec2 < 0i32 { rc_err = ERR_REGEX; break }
              lo_cp = dec2 as u32
              p0 = p0 + cpl[0usize]
            } else {
              p0 = p0 + 1usize
              if ec == 100u8 || ec == 68u8 || ec == 119u8 || ec == 87u8 || ec == 115u8 || ec == 83u8 {
                re_class_add_shorthand(cls_bits, cid, ec)
                has_ascii = true
                continue
              }
              lo_cp = re_unescape_char(ec) as u32
            }
          }
        }
        let mut is_range: bool = false
        if p0 + 1usize < plen {
          let d_pos: usize = poff + p0
          if d_pos + 1usize >= pat.len() { rc_err = ERR_REGEX; break }
          if pat[d_pos] == 45u8 && pat[d_pos + 1usize] != 93u8 { is_range = true }
        }
        if is_range {
          p0 = p0 + 1usize
          let h_pos: usize = poff + p0
          if h_pos >= pat.len() { rc_err = ERR_REGEX; break }
          if re_element_start(pat, h_pos, pend) { rc_err = ERR_REGEX; break }
          let hc: u8 = pat[h_pos]
          let mut hi_cp: u32 = hc as u32
          if hc >= 128u8 {
            let dec3: i32 = utf8_decode_at(pat, h_pos, pend, &mut cpl)
            if dec3 < 0i32 { rc_err = ERR_REGEX; break }
            hi_cp = dec3 as u32
            p0 = p0 + cpl[0usize]
          } else {
            p0 = p0 + 1usize
            if hc == 92u8 {
              if p0 >= plen { rc_err = ERR_REGEX; break }
              let eh_pos: usize = poff + p0
              if eh_pos >= pat.len() { rc_err = ERR_REGEX; break }
              let eh: u8 = pat[eh_pos]
              if eh >= 128u8 {
                let dec4: i32 = utf8_decode_at(pat, eh_pos, pend, &mut cpl)
                if dec4 < 0i32 { rc_err = ERR_REGEX; break }
                hi_cp = dec4 as u32
                p0 = p0 + cpl[0usize]
              } else {
                hi_cp = re_unescape_char(eh) as u32
                p0 = p0 + 1usize
              }
            }
          }
          if hi_cp < lo_cp { rc_err = ERR_REGEX; break }
          if lo_cp < 128u32 {
            let ascii_hi: u32 = if hi_cp < 128u32 { hi_cp } else { 127u32 }
            re_class_range(cls_bits, cid, lo_cp as u8 as char, ascii_hi as u8 as char)
            has_ascii = true
          }
          if hi_cp >= 128u32 {
            let u_lo: u32 = if lo_cp >= 128u32 { lo_cp } else { 128u32 }
            if n_extra >= 128usize { rc_err = ERR_CAPACITY; break }
            extra_lo[n_extra] = u_lo
            extra_hi[n_extra] = hi_cp
            n_extra = n_extra + 1usize
          }
        } else {
          if lo_cp < 128u32 {
            re_class_set(cls_bits, cid, lo_cp as u8)
            has_ascii = true
          } else {
            if n_extra >= 128usize { rc_err = ERR_CAPACITY; break }
            extra_lo[n_extra] = lo_cp
            extra_hi[n_extra] = lo_cp
            n_extra = n_extra + 1usize
          }
        }
      }
      st[0usize] = p0
      if rc_err == OK && !closed { rc_err = ERR_REGEX }
      if rc_err == OK {
        if neg {
          if cbase + 32usize > cls_bits.len() { return ERR_CAPACITY }
          for z in 0usize..32usize { cls_bits[cbase + z] = cls_bits[cbase + z] ^ 255u8 }
          let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_CLASS, cid as u32, 2147483648u32 | (n_extra as u32))
          if e < 0i32 { rc_err = e }
          else {
            if n_extra > extra_lo.len() || n_extra > extra_hi.len() { return ERR_CAPACITY }
            for ei in 0usize..n_extra {
              let er: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_RANGE, extra_lo[ei], extra_hi[ei])
              if er < 0i32 { rc_err = er; break }
            }
          }
        } else if n_extra == 0usize {
          let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_CLASS, cid as u32, 0u32)
          if e < 0i32 { rc_err = e }
        } else {
          let n_br: usize = n_extra + (if has_ascii { 1usize } else { 0usize })
          let start_pc: usize = cur_len[0usize]
          let end_pc: usize = start_pc + 3usize * (n_br - 1usize) + 1usize
          let mut bi: usize = 0usize
          if has_ascii {
            if bi + 1usize < n_br {
              let cur_pc: usize = cur_len[0usize]
              let s0: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_SPLIT, (cur_pc + 1usize) as u32, (cur_pc + 3usize) as u32)
              if s0 < 0i32 { rc_err = s0 }
            }
            if rc_err == OK {
              let ec0: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_CLASS, cid as u32, 0u32)
              if ec0 < 0i32 { rc_err = ec0 }
            }
            if rc_err == OK && bi + 1usize < n_br {
              let j0: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_JMP, end_pc as u32, 0u32)
              if j0 < 0i32 { rc_err = j0 }
            }
            bi = bi + 1usize
          }
          if rc_err == OK {
            if n_extra > extra_lo.len() || n_extra > extra_hi.len() { return ERR_CAPACITY }
            for ei in 0usize..n_extra {
              if bi + 1usize < n_br {
                let cur_pc: usize = cur_len[0usize]
                let s1: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_SPLIT, (cur_pc + 1usize) as u32, (cur_pc + 3usize) as u32)
                if s1 < 0i32 { rc_err = s1; break }
              }
              let lo_v: u32 = extra_lo[ei]
              let hi_v: u32 = extra_hi[ei]
              let eb: i32 = if lo_v == hi_v {
                re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_LIT, lo_v, 0u32)
              } else {
                re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_RANGE, lo_v, hi_v)
              }
              if eb < 0i32 { rc_err = eb; break }
              if bi + 1usize < n_br {
                let j1: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_JMP, end_pc as u32, 0u32)
                if j1 < 0i32 { rc_err = j1; break }
              }
              bi = bi + 1usize
            }
          }
        }
      }
    }
    return rc_err
  }
  if c == 92u8 { // '\'
    p0 = p0 + 1usize
    if p0 >= plen { return ERR_REGEX }
    let e_pos: usize = poff + p0
    if e_pos >= pat.len() { return ERR_REGEX }
    let ec: u8 = pat[e_pos]
    if ec >= 128u8 {
      let mut cpl: [usize; 1] = [1usize]
      let dec: i32 = utf8_decode_at(pat, e_pos, pend, &mut cpl)
      if dec < 0i32 { return ERR_REGEX }
      st[0usize] = p0 + cpl[0usize]
      let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_LIT, dec as u32, 0u32)
      return if e < 0i32 { e } else { OK }
    }
    st[0usize] = p0 + 1usize
    if ec == 100u8 || ec == 68u8 || ec == 119u8 || ec == 87u8 || ec == 115u8 || ec == 83u8 {
      let cid: usize = st[2usize]
      if cid >= MAX_RE_CLASSES { return ERR_CAPACITY }
      st[2usize] = cid + 1usize
      let cbase: usize = cid * 32usize
      if cbase + 32usize > cls_bits.len() { return ERR_CAPACITY }
      for z in 0usize..32usize { cls_bits[cbase + z] = 0u8 }
      re_class_add_shorthand(cls_bits, cid, ec)
      let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_CLASS, cid as u32, 0u32)
      return if e < 0i32 { e } else { OK }
    }
    let ch: u8 = re_unescape_char(ec)
    let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_LIT, ch as u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }
  if c >= 128u8 {
    let mut cpl: [usize; 1] = [1usize]
    let dec: i32 = utf8_decode_at(pat, c_idx, pend, &mut cpl)
    if dec < 0i32 { return ERR_REGEX }
    st[0usize] = p0 + cpl[0usize]
    let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, RE_LIT, dec as u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }
  st[0usize] = p0 + 1usize
  let rop: u8 = if c == 46u8 { RE_ANY } else if c == 94u8 { RE_BOL } else if c == 36u8 { RE_EOL } else { RE_LIT }
  let ra: u32 = if rop == RE_LIT { c as u32 } else { 0u32 }
  let e: i32 = re_emit(inst_op, inst_a, inst_b, base, cur_len, MAX_RE_INSTS, rop, ra, 0u32)
  if e < 0i32 { e } else { OK }
}

fn re_compile_pattern(
  pat: &[u8], poff: usize, plen: usize,
  inst_op: &mut [u8], inst_a: &mut [u32], inst_b: &mut [u32],
  base: usize, out_len: &mut [usize; 1],
  cls_bits: &mut [u8], cls_count: &mut [usize; 1]
) -> i32 {
  if has_non_ascii(pat, poff, plen) && !utf8_validate(pat, poff, plen) { return ERR_REGEX }
  let mut st: [usize; 3] = [0usize, 0usize, cls_count[0usize]]
  out_len[0usize] = 0usize
  let rc: i32 = re_compile_alt(pat, poff, plen, &mut st, inst_op, inst_a, inst_b, base, out_len, cls_bits)
  if rc != OK { return rc }
  if st[0usize] != plen { return ERR_REGEX }
  let em: i32 = re_emit(inst_op, inst_a, inst_b, base, out_len, MAX_RE_INSTS, RE_MATCH, 0u32, 0u32)
  if em < 0i32 { return em }
  cls_count[0usize] = st[2usize]
  OK
}

// Add state pc (and epsilon closure) to list, preserving minimum start_pos
fn re_add_state(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  base: usize, n_inst: usize,
  pc0: usize, start_pos: usize, text_pos: usize, text_len: usize,
  list_pc: &mut [u32], list_st: &mut [u32], list_len: &mut [usize; 1],
  vis_gen: &mut [u32], vis_idx: &mut [u32], gen: u32,
  eps_stack: &mut [u32]
) -> () {
  if eps_stack.len() < 1usize || list_len.len() < 1usize ||
     vis_gen.len() < n_inst || vis_idx.len() < n_inst ||
     base > inst_op.len() || n_inst > inst_op.len() - base ||
     base > inst_a.len() || n_inst > inst_a.len() - base ||
     base > inst_b.len() || n_inst > inst_b.len() - base ||
     list_pc.len() < list_st.len() || list_st.len() < list_pc.len() {
    return
  }
  let mut sp: usize = 1usize
  eps_stack[0usize] = pc0 as u32
  while sp > 0usize {
    sp = sp - 1usize
    if sp >= eps_stack.len() { return }
    let pc: usize = eps_stack[sp] as usize
    if pc >= n_inst { continue }
    let ip: usize = base + pc
    if vis_gen[pc] == gen {
      let li: usize = vis_idx[pc] as usize
      if li < list_len[0usize] && li < list_st.len() && (start_pos as u32) < list_st[li] {
        list_st[li] = start_pos as u32
      }
      continue
    }
    let op: u8 = inst_op[ip]
    if op == RE_JMP {
      vis_gen[pc] = gen
      vis_idx[pc] = RE_STATES as u32
      if sp < eps_stack.len() { eps_stack[sp] = inst_a[ip]; sp = sp + 1usize }
    } else if op == RE_SPLIT {
      vis_gen[pc] = gen
      vis_idx[pc] = RE_STATES as u32
      if sp + 1usize < eps_stack.len() {
        let ib: u32 = inst_b[ip]
        let ia: u32 = inst_a[ip]
        eps_stack[sp] = ib; sp = sp + 1usize
        eps_stack[sp] = ia; sp = sp + 1usize
      }
    } else if op == RE_BOL {
      if text_pos == 0usize {
        vis_gen[pc] = gen; vis_idx[pc] = RE_STATES as u32
        if sp < eps_stack.len() { eps_stack[sp] = (pc + 1usize) as u32; sp = sp + 1usize }
      }
    } else if op == RE_EOL {
      if text_pos == text_len {
        vis_gen[pc] = gen; vis_idx[pc] = RE_STATES as u32
        if sp < eps_stack.len() { eps_stack[sp] = (pc + 1usize) as u32; sp = sp + 1usize }
      }
    } else {
      let li: usize = list_len[0usize]
      if li < list_pc.len() {
        vis_gen[pc] = gen
        vis_idx[pc] = li as u32
        list_pc[li] = pc as u32
        list_st[li] = start_pos as u32
        list_len[0usize] = li + 1usize
      }
    }
  }
}

// Execute Thompson NFA search on txt[toff..toff+tlen] starting from search_from.
// Returns true if matched, writing out_span[0]=start_rel, out_span[1]=end_rel.
fn re_search(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  cls_bits: &[u8], base: usize, n_inst: usize,
  txt: &[u8], toff: usize, tlen: usize, search_from: usize,
  separator: bool, at_eof: bool, first: bool, out_span: &mut [usize; 2],
  c_pc: &mut [u32], c_st: &mut [u32],
  n_pc: &mut [u32], n_st: &mut [u32],
  vis_gen: &mut [u32], vis_idx: &mut [u32],
  eps_stack: &mut [u32], gen_ctr: &mut [u32; 1]
) -> bool {
  if n_inst == 0usize || search_from > tlen { return false }
  if toff > txt.len() || tlen > txt.len() - toff ||
     base > inst_op.len() || n_inst > inst_op.len() - base ||
     gen_ctr.len() < 1usize || out_span.len() < 2usize ||
     vis_gen.len() < n_inst || vis_idx.len() < n_inst ||
     c_pc.len() < RE_STATES || c_st.len() < RE_STATES ||
     n_pc.len() < RE_STATES || n_st.len() < RE_STATES {
    return false
  }
  let bol_only: bool = (inst_op[base] == RE_BOL)
  if bol_only && (!first || search_from > 0usize) { return false }

  let mut clen: [usize; 1] = [0usize]
  let mut nlen: [usize; 1] = [0usize]
  let mut found: bool = false
  let mut best_start: usize = tlen + 1usize
  let mut best_end: usize = 0usize

  let bias = if first { 0usize } else { 1usize }
  let mut pos: usize = search_from
  while pos <= tlen {
    if !found && (!bol_only || pos == 0usize) {
      gen_ctr[0usize] = gen_ctr[0usize] + 1u32
      let g: u32 = gen_ctr[0usize]
      let old_c: usize = clen[0usize]
      for i in 0usize..old_c {
        let p: usize = c_pc[i] as usize
        vis_gen[p] = g
        vis_idx[p] = i as u32
      }
      re_add_state(
        inst_op, inst_a, inst_b, base, n_inst,
        0usize, pos, pos + bias, tlen + bias,
        c_pc, c_st, &mut clen, vis_gen, vis_idx, g, eps_stack
      )
    }

    // Check for RE_MATCH in curr
    let cn: usize = clen[0usize]
    for i in 0usize..cn {
      let pc: usize = c_pc[i] as usize
      if inst_op[base + pc] == RE_MATCH {
        let sp: usize = c_st[i] as usize
        if separator && sp == pos { continue }
        if !found || sp < best_start || (sp == best_start && pos > best_end) {
          found = true
          best_start = sp
          best_end = pos
        }
      }
    }

    // A stream boundary is neither EOF nor the end of a greedy match.
    // Keep the active alternatives until more bytes arrive.
    if pos == tlen {
      if !at_eof && cn > 0 { return false }
      break
    }
    if cn == 0usize {
      if found || bol_only { break }
      if txt[toff + pos] >= 128u8 {
        let mut cpl0: [usize; 1] = [1usize]
        let dec0: i32 = utf8_decode_at(txt, toff + pos, toff + tlen, &mut cpl0)
        if dec0 < 0i32 { break }
        pos = pos + cpl0[0usize]
      } else {
        pos = pos + 1usize
      }
      continue
    }

    // Step all active states on ch = txt[toff + pos] (codepoint-aware when non-ASCII)
    let is_utf8_step: bool = txt[toff + pos] >= 128u8
    let mut cp_len_a: [usize; 1] = [1usize]
    let cp_u32: u32 = if is_utf8_step {
      let dec: i32 = utf8_decode_at(txt, toff + pos, toff + tlen, &mut cp_len_a)
      if dec < 0i32 { return false }
      dec as u32
    } else {
      txt[toff + pos] as u32
    }
    nlen[0usize] = 0usize
    gen_ctr[0usize] = gen_ctr[0usize] + 1u32
    let gn: u32 = gen_ctr[0usize]
    let next_pos: usize = pos + cp_len_a[0usize]
    for i in 0usize..cn {
      let sp: usize = c_st[i] as usize
      if found && sp > best_start { continue }
      let pc: usize = c_pc[i] as usize
      let op: u8 = inst_op[base + pc]
      let mut ok: bool = false
      let mut step_pc: usize = pc + 1usize
      if op == RE_LIT { ok = cp_u32 == inst_a[base + pc] }
      else if op == RE_ANY { ok = true }
      else if op == RE_RANGE { ok = cp_u32 >= inst_a[base + pc] && cp_u32 <= inst_b[base + pc] }
      else if op == RE_CLASS {
        let meta: u32 = inst_b[base + pc]
        let is_neg: bool = (meta & 2147483648u32) != 0u32
        let excl_cnt: usize = (meta & 2147483647u32) as usize
        step_pc = pc + 1usize + excl_cnt
        if cp_u32 < 128u32 {
          ok = re_class_test(cls_bits, inst_a[base + pc] as usize, cp_u32 as u8)
        } else if is_neg {
          ok = true
          for ei in 1usize..(excl_cnt + 1usize) {
            if pc + ei < n_inst {
              if cp_u32 >= inst_a[base + pc + ei] && cp_u32 <= inst_b[base + pc + ei] {
                ok = false
                break
              }
            }
          }
        }
      }
      if ok {
        re_add_state(
          inst_op, inst_a, inst_b, base, n_inst,
          step_pc, sp, next_pos + bias, tlen + bias,
          n_pc, n_st, &mut nlen, vis_gen, vis_idx, gn, eps_stack
        )
      }
    }
    // Copy next -> curr
    let nn: usize = nlen[0usize]
    for i in 0usize..nn {
      c_pc[i] = n_pc[i]
      c_st[i] = n_st[i]
    }
    clen[0usize] = nn
    if found && nn == 0usize { break }
    pos = next_pos
  }

  if found {
    out_span[0usize] = best_start
    out_span[1usize] = best_end
    return true
  }
  false
}

fn re_search_mode_checked(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  cls_bits: &[u8], base: usize, n_inst: usize,
  txt: &[u8], toff: usize, tlen: usize, search_from: usize,
  separator: bool, at_eof: bool, first: bool,
  out_span: &mut [usize; 2],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> i32 {
  if has_non_ascii(txt, toff, tlen) && !utf8_validate(txt, toff, tlen) { return ERR_REGEX }
  let matched: bool = re_search_mode(inst_op, inst_a, inst_b, cls_bits, base, n_inst, txt, toff, tlen, search_from,
    separator, at_eof, first, out_span, re_work_u32, gen_ctr)
  if matched { 1i32 } else { 0i32 }
}

fn re_search_work_checked(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  cls_bits: &[u8], base: usize, n_inst: usize,
  txt: &[u8], toff: usize, tlen: usize, search_from: usize,
  out_span: &mut [usize; 2],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> i32 {
  re_search_mode_checked(inst_op, inst_a, inst_b, cls_bits, base, n_inst, txt, toff, tlen, search_from,
    false, true, true, out_span, re_work_u32, gen_ctr)
}

fn re_search_work(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  cls_bits: &[u8], base: usize, n_inst: usize,
  txt: &[u8], toff: usize, tlen: usize, search_from: usize,
  out_span: &mut [usize; 2],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> bool {
  re_search_mode(inst_op, inst_a, inst_b, cls_bits, base, n_inst, txt, toff, tlen, search_from,
    false, true, true, out_span, re_work_u32, gen_ctr)
}

fn re_search_mode(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  cls_bits: &[u8], base: usize, n_inst: usize,
  txt: &[u8], toff: usize, tlen: usize, search_from: usize,
  separator: bool, at_eof: bool, first: bool, out_span: &mut [usize; 2],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> bool {
  re_search(
    inst_op, inst_a, inst_b, cls_bits, base, n_inst,
    txt, toff, tlen, search_from, separator, at_eof, first, out_span,
    &mut re_work_u32[0usize..512usize], &mut re_work_u32[512usize..1024usize],
    &mut re_work_u32[1024usize..1536usize], &mut re_work_u32[1536usize..2048usize],
    &mut re_work_u32[2048usize..2560usize], &mut re_work_u32[2560usize..3072usize],
    &mut re_work_u32[3072usize..4096usize], gen_ctr
  )
}

// SWAR 8-byte single-branch newline scanner using load_le32
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize {
  let mut p: usize = start
  while p + 8usize <= end {
    let x0: u32 = load_le32(buf, p) ^ 168430090u32 // 0x0A0A0A0A
    let x1: u32 = load_le32(buf, p + 4usize) ^ 168430090u32
    let m0: u32 = ((wrapping_sub(x0, 16843009u32)) & (!x0)) & 2155905152u32
    let m1: u32 = ((wrapping_sub(x1, 16843009u32)) & (!x1)) & 2155905152u32
    if (m0 | m1) != 0u32 {
      if m0 == 0u32 { p = p + 4usize }
      break
    }
    p = p + 8usize
  }
  while p < end && buf[p] != 10u8 { p = p + 1usize }
  p
}

// Compute epsilon closure for DFA subset construction (up to 64 NFA states per regex).
// Returns bitmask of active consuming/match PCs as a u64.
fn dfa_eps_closure(
  inst_op: &[u8], inst_a: &[u32], inst_b: &[u32],
  base: usize, n_inst: usize, seed_mask: u64,
  at_bol: bool, at_eol: bool, stack: &mut [usize]
) -> u64 {
  if stack.len() < 64usize || n_inst > 64usize || base > inst_op.len() || n_inst > inst_op.len() - base || base > inst_a.len() || n_inst > inst_a.len() - base || base > inst_b.len() || n_inst > inst_b.len() - base {
    stop("phase_awk: dfa_eps_closure bounds overflow")
  }
  let mut sp: usize = 0usize
  let mut vis: u64 = 0u64
  let mut out: u64 = 0u64
  for pc in 0usize..n_inst {
    if (seed_mask & (1u64 << (pc as u64))) != 0u64 && sp < 64usize {
      stack[sp] = pc
      sp = sp + 1usize
    }
  }
  while sp > 0usize {
    sp = sp - 1usize
    let pc: usize = stack[sp]
    if pc >= n_inst { continue }
    let bit: u64 = 1u64 << (pc as u64)
    if (vis & bit) != 0u64 { continue }
    vis = vis | bit
    let op: u8 = inst_op[base + pc]
    if op == RE_JMP {
      let t: usize = inst_a[base + pc] as usize
      if sp < 64usize { stack[sp] = t; sp = sp + 1usize }
    } else if op == RE_SPLIT {
      let ta: usize = inst_a[base + pc] as usize
      let tb: usize = inst_b[base + pc] as usize
      if sp < 64usize { stack[sp] = tb; sp = sp + 1usize }
      if sp < 64usize { stack[sp] = ta; sp = sp + 1usize }
    } else if op == RE_BOL {
      if at_bol && sp < 64usize { stack[sp] = pc + 1usize; sp = sp + 1usize }
    } else if op == RE_EOL {
      if at_eol {
        if sp < 64usize { stack[sp] = pc + 1usize; sp = sp + 1usize }
      } else {
        out = out | bit
      }
    } else {
      out = out | bit
    }
  }
  out
}

// Compile BOL-anchored Thompson NFAs into flat ASCII DFAs (O(1)/byte match).
// dfa_mode[rid]: 0=fallback NFA, 1=BOL-anchored DFA.
// dfa_acc[rid*64 + st]: bit0=accept anywhere, bit1=accept at EOL (pos==len).
fn compile_re_dfas(
  n_re: usize,
  re_base: &[u32], re_len: &[u32],
  re_op: &[u8], re_a: &[u32], re_b: &[u32], re_cls: &[u8],
  dfa_mode: &mut [u8], dfa_acc: &mut [u8], dfa_trans: &mut [u8]
) -> () {
  if dfa_mode.len() < DFA_MAX_REGS || re_base.len() < DFA_MAX_REGS || re_len.len() < DFA_MAX_REGS ||
     dfa_acc.len() < DFA_MAX_REGS * DFA_MAX_STATES ||
     dfa_trans.len() < DFA_MAX_REGS * DFA_MAX_STATES * DFA_ALPHA {
    return
  }
  let limit_re: usize = if (n_re < DFA_MAX_REGS) { n_re } else { DFA_MAX_REGS }
  for rid in 0usize..DFA_MAX_REGS { dfa_mode[rid] = 0u8 }
  region dr {
  let mut state_masks = alloc<u64>(64usize) in dr
  let mut stack = alloc<usize>(64usize) in dr
  if state_masks.len() < 64usize || stack.len() < 64usize { return }
  for k in 0usize..64usize { state_masks[k] = 0u64; stack[k] = 0usize }
  for rid in 0usize..limit_re {
    let base: usize = re_base[rid] as usize
    let n_inst: usize = re_len[rid] as usize
    if n_inst == 0usize || n_inst > 64usize { continue }
    if base > re_op.len() || n_inst > re_op.len() - base ||
       base > re_a.len() || n_inst > re_a.len() - base ||
       base > re_b.len() || n_inst > re_b.len() - base { continue }
    if re_op[base] != RE_BOL { continue }
    let mut safe: bool = true
    for i in 0usize..n_inst {
      let opi: u8 = re_op[base + i]
      if i > 0usize && opi == RE_BOL { safe = false; break }
      if opi == RE_RANGE { safe = false; break }
      if opi == RE_LIT && re_a[base + i] >= 128u32 { safe = false; break }
      if opi == RE_CLASS && (re_b[base + i] & 2147483647u32) != 0u32 { safe = false; break }
    }
    if !safe { continue }

    let acc_base: usize = rid * DFA_MAX_STATES
    let tr_base: usize = acc_base * DFA_ALPHA
    let s0_mask: u64 = dfa_eps_closure(re_op, re_a, re_b, base, n_inst, 1u64, true, false, stack)
    let mut n_states: usize = 1usize
    state_masks[0usize] = s0_mask
    let mut ok: bool = true
    let mut si: usize = 0usize
    while si < n_states && ok {
      let cur_m: u64 = state_masks[si]
      let mut af: u8 = 0u8
      for pc in 0usize..n_inst {
        if (cur_m & (1u64 << (pc as u64))) != 0u64 && re_op[base + pc] == RE_MATCH {
          af = af | 1u8
        }
      }
      // If any active PC leads to RE_EOL -> RE_MATCH, mark bit 1
      for pc in 0usize..n_inst {
        if (cur_m & (1u64 << (pc as u64))) != 0u64 {
          let em: u64 = dfa_eps_closure(re_op, re_a, re_b, base, n_inst, 1u64 << (pc as u64), false, true, stack)
          for mpc in 0usize..n_inst {
            if (em & (1u64 << (mpc as u64))) != 0u64 && re_op[base + mpc] == RE_MATCH {
              af = af | 2u8
            }
          }
        }
      }
      dfa_acc[acc_base + si] = af
      let row_off: usize = tr_base + si * DFA_ALPHA
      for ch_u in 0usize..DFA_ALPHA {
        let ch: u8 = ch_u as u8
        let mut next_seed: u64 = 0u64
        for pc in 0usize..n_inst {
          if (cur_m & (1u64 << (pc as u64))) != 0u64 {
            let op: u8 = re_op[base + pc]
            let hit: bool = if op == RE_LIT { (ch as u32) == re_a[base + pc] }
              else if op == RE_ANY { true }
              else if op == RE_CLASS { re_class_test(re_cls, re_a[base + pc] as usize, ch) }
              else { false }
            if hit && pc + 1usize < n_inst {
              next_seed = next_seed | (1u64 << ((pc + 1usize) as u64))
            }
          }
        }
        if next_seed == 0u64 {
          dfa_trans[row_off + ch_u] = DFA_DEAD
        } else {
          let nm: u64 = dfa_eps_closure(re_op, re_a, re_b, base, n_inst, next_seed, false, false, stack)
          if nm == 0u64 {
            dfa_trans[row_off + ch_u] = DFA_DEAD
          } else {
            let mut found_id: usize = n_states
            for k in 0usize..n_states {
              if state_masks[k] == nm { found_id = k; break }
            }
            if found_id == n_states {
              if n_states >= DFA_MAX_STATES { ok = false; break }
              state_masks[n_states] = nm
              n_states = n_states + 1usize
            }
            dfa_trans[row_off + ch_u] = found_id as u8
          }
        }
      }
      si = si + 1usize
    }
    if ok {
      let e0: u64 = dfa_eps_closure(re_op, re_a, re_b, base, n_inst, 1u64, true, true, stack)
      for mpc in 0usize..n_inst {
        if (e0 & (1u64 << (mpc as u64))) != 0u64 && re_op[base + mpc] == RE_MATCH {
          dfa_acc[acc_base] = dfa_acc[acc_base] | 2u8
        }
      }
      // Pack bit 7 (128u8) into dfa_trans entries whose target accepts unconditionally!
      // Saves a second array load (dfa_acc[...]) on every single byte of the hot loop.
      let total_tr: usize = n_states * DFA_ALPHA
      for ti in 0usize..total_tr {
        let nx: u8 = dfa_trans[tr_base + ti]
        if nx != DFA_DEAD && (dfa_acc[acc_base + (nx as usize)] & 1u8) != 0u8 {
          dfa_trans[tr_base + ti] = nx | 128u8
        }
      }
      dfa_mode[rid] = 1u8
    }
  }
  }
}

// Execute BOL-anchored DFA on txt[toff..toff+tlen]. Returns 1=match, 0=no match, -1=non-ASCII fallback needed.
// Single array load + single compare per byte (bit 7 = accept anywhere, 255 = dead).
fn dfa_match_bol(
  rid: usize,
  dfa_acc: &[u8], dfa_trans: &[u8],
  txt: &[u8], toff: usize, tlen: usize
) -> i32 {
  let acc_base: usize = rid * DFA_MAX_STATES
  let tr_base: usize = acc_base * DFA_ALPHA
  let mut st: usize = 0usize
  if (dfa_acc[acc_base] & 1u8) != 0u8 { return 1i32 }
  let mut pos: usize = toff
  let end: usize = toff + tlen
  while pos < end {
    let ch: u8 = txt[pos]
    if ch >= 128u8 { return -1i32 }
    let nx: u8 = dfa_trans[tr_base + (st << 7usize) + (ch as usize)]
    if nx >= 128u8 {
      if nx != DFA_DEAD && has_non_ascii(txt, pos + 1usize, end - (pos + 1usize)) { return -1i32 }
      return if nx == DFA_DEAD { 0i32 } else { 1i32 }
    }
    st = nx as usize
    pos = pos + 1usize
  }
  if (dfa_acc[acc_base + st] & 2u8) != 0u8 { 1i32 } else { 0i32 }
}

// General peephole bytecode optimizer (runs once after compile_awk_program).
// Fuses OP_PUSH_NUM(k) + OP_LOAD_FIELD -> OP_LOAD_FIELD_CONST(k),
// and OP_LOAD_FIELD_CONST(k) + OP_MATCH_RE(r) -> OP_FIELD_MATCH_RE(r, k).
// Only rewrites when no jump targets land on the fused interior instruction!
fn optimize_bytecode(
  code_len: usize,
  num_pool: &[f64],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32]
) -> () {
  if code_len > MAX_CODE || code_len > code_op.len() || code_len > code_a.len() || code_len > code_b.len() { return }
  region obr {
    let mut is_tgt = alloc<u8>(MAX_CODE) in obr
    if is_tgt.len() < code_len { return }
    for i in 0usize..code_len { is_tgt[i] = 0u8 }
    for i in 0usize..code_len {
      let op: u8 = code_op[i]
      if op == OP_JMP || op == OP_JMP_FALSE || op == OP_JMP_TRUE ||
         op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K || op == OP_FORIN_NEXT {
        let t: usize = code_a[i] as usize
        if t < code_len { is_tgt[t] = 1u8 }
      }
    }
    // Pass 1: OP_PUSH_NUM(k) + OP_LOAD_FIELD -> OP_LOAD_FIELD_CONST(k) + OP_NOP?
    // Wait: we don't have OP_NOP; rewrite OP_LOAD_FIELD_CONST at i and jump-over?
    // Better: rewrite in-place? No, just overwrite i with OP_LOAD_FIELD_CONST and i+1 with OP_JMP(i+2)!
    // Even cleaner: only fuse inside expressions where we can mark dead slot as OP_JMP(skip).
    let mut i: usize = 0usize
    while i + 1usize < code_len {
      if code_op[i] == OP_PUSH_NUM && code_op[i + 1usize] == OP_LOAD_FIELD && is_tgt[i + 1usize] == 0u8 {
        let fv: f64 = num_pool[code_a[i] as usize]
        let fi: i64 = fv as i64
        if fi > 0i64 && (fi as f64) == fv && (fi as usize) < MAX_FIELDS {
          if i + 2usize < code_len && is_tgt[i + 2usize] == 0u8 &&
             (code_op[i + 2usize] == OP_MATCH_RE || code_op[i + 2usize] == OP_NMATCH_RE) {
            let mop: u8 = if (code_op[i + 2usize] == OP_MATCH_RE) { OP_FIELD_MATCH_RE } else { OP_FIELD_NMATCH_RE }
            let rid: u32 = code_a[i + 2usize]
            code_op[i] = mop
            code_a[i] = rid
            code_b[i] = fi as u32
            code_op[i + 1usize] = OP_JMP
            code_a[i + 1usize] = (i + 3usize) as u32
            code_b[i + 1usize] = 0u32
            i = i + 3usize
            continue
          }
          code_op[i] = OP_LOAD_FIELD_CONST
          code_a[i] = fi as u32
          code_b[i] = 0u32
          code_op[i + 1usize] = OP_JMP
          code_a[i + 1usize] = (i + 2usize) as u32
          code_b[i + 1usize] = 0u32
          i = i + 2usize
          continue
        }
      }
      i = i + 1usize
    }
  }
}

fn re_match_dyn_bank(
  tb: u8, to: usize, tl: usize,
  pb: u8, po: usize, pl: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  span: &mut [usize; 2]
) -> i32 {
  let mut matched: bool = false
  region dr {
    let mut pat_b = alloc<u8>(pl + 1usize) in dr
    let _cp: usize = copy_from_bank(pat_b, 0usize, pb, po, pl, const_str, inp_buf, tmp_str, perm_str)
    let mut rlen_a: [usize; 1] = [0usize]
    let mut ccnt: [usize; 1] = [MAX_RE_CLASSES - 16usize]
    let dyn_base: usize = MAX_RE_INSTS - 1024usize
    let rc: i32 = re_compile_pattern(pat_b, 0usize, pl, re_op, re_a, re_b, dyn_base, &mut rlen_a, re_cls, &mut ccnt)
    if rc != OK { return rc }
    let mut txt_b = alloc<u8>(tl + 1usize) in dr
    let _ct: usize = copy_from_bank(txt_b, 0usize, tb, to, tl, const_str, inp_buf, tmp_str, perm_str)
    let mr: i32 = re_search_work_checked(re_op, re_a, re_b, re_cls, dyn_base, rlen_a[0usize], txt_b, 0usize, tl, 0usize, span, re_work_u32, gen_ctr)
    if mr < 0i32 { return mr }
    matched = mr == 1i32
  }
  if matched { 1i32 } else { 0i32 }
}

// ============================================================================
// 4. POSIX AWK Lexer (Context-Sensitive /regex/ vs Division)
// ============================================================================

fn is_ident_start(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
}

fn is_ident_cont(c: u8) -> bool {
  is_ident_start(c) || (c >= 48u8 && c <= 57u8)
}

fn token_ends_expr(tk: u8) -> bool {
  tk == TK_NUM || tk == TK_STR || tk == TK_IDENT ||
  tk == TK_RPAREN || tk == TK_RBRACK || tk == TK_INC || tk == TK_DEC
}

fn classify_keyword(buf: &[u8], off: usize, len: usize) -> u8 {
  if bytes_eq_str(buf, off, len, "BEGIN") { return TK_BEGIN }
  if bytes_eq_str(buf, off, len, "END") { return TK_END }
  if bytes_eq_str(buf, off, len, "if") { return TK_IF }
  if bytes_eq_str(buf, off, len, "else") { return TK_ELSE }
  if bytes_eq_str(buf, off, len, "while") { return TK_WHILE }
  if bytes_eq_str(buf, off, len, "do") { return TK_DO }
  if bytes_eq_str(buf, off, len, "for") { return TK_FOR }
  if bytes_eq_str(buf, off, len, "in") { return TK_IN }
  if bytes_eq_str(buf, off, len, "break") { return TK_BREAK }
  if bytes_eq_str(buf, off, len, "continue") { return TK_CONTINUE }
  if bytes_eq_str(buf, off, len, "next") { return TK_NEXT }
  if bytes_eq_str(buf, off, len, "nextfile") { return TK_NEXTFILE }
  if bytes_eq_str(buf, off, len, "exit") { return TK_EXIT }
  if bytes_eq_str(buf, off, len, "return") { return TK_RETURN }
  if bytes_eq_str(buf, off, len, "delete") { return TK_DELETE }
  if bytes_eq_str(buf, off, len, "function") { return TK_FUNCTION }
  if bytes_eq_str(buf, off, len, "print") { return TK_PRINT }
  if bytes_eq_str(buf, off, len, "printf") { return TK_PRINTF }
  TK_IDENT
}

fn lex_awk(
  src: &[u8], slen: usize,
  tk_kind: &mut [u8], tk_off: &mut [u32], tk_len: &mut [u32],
  const_str: &mut [u8], cs_len: &mut [usize; 1],
  num_pool: &mut [f64], np_len: &mut [usize; 1],
  out_ntok: &mut [usize; 1]
) -> i32 {
  if slen > src.len() { return ERR_CAPACITY }
  if has_nul_byte(src, 0usize, slen) { return ERR_NUL_BYTE }
  let mut i: usize = 0usize
  let mut nt: usize = 0usize
  let mut prev_tk: u8 = TK_EOF

  while i < slen {
    let c: u8 = src[i]
    // Skip spaces, tabs, CR
    if c == 32u8 || c == 9u8 || c == 13u8 {
      i = i + 1usize
      continue
    }
    // Line continuation backslash + newline
    if c == 92u8 && i + 1usize < slen && src[i + 1usize] == 10u8 {
      i = i + 2usize
      continue
    }
    // Comment
    if c == 35u8 { // '#'
      while i < slen && src[i] != 10u8 { i = i + 1usize }
      continue
    }
    if nt + 2usize >= MAX_TOKENS || nt + 2usize >= tk_kind.len() || nt + 2usize >= tk_off.len() || nt + 2usize >= tk_len.len() { return ERR_CAPACITY }

    // Newline
    if c == 10u8 {
      tk_kind[nt] = TK_NL; tk_off[nt] = i as u32; tk_len[nt] = 1u32
      nt = nt + 1usize; prev_tk = TK_NL; i = i + 1usize
      continue
    }

    // String literal "..."
    if c == 34u8 {
      i = i + 1usize
      let start_cs: usize = cs_len[0usize]
      let mut cur_cs: usize = start_cs
      let mut closed: bool = false
      while i < slen {
        let ch: u8 = src[i]
        if ch == 34u8 { i = i + 1usize; closed = true; break }
        if ch == 10u8 { return ERR_SYNTAX }
        let mut out_b: u8 = ch
        if ch == 92u8 {
          i = i + 1usize
          if i >= slen { return ERR_SYNTAX }
          let ec: u8 = src[i]
          if ec == 110u8 { out_b = 10u8 }
          else if ec == 116u8 { out_b = 9u8 }
          else if ec == 114u8 { out_b = 13u8 }
          else if ec == 92u8 { out_b = 92u8 }
          else if ec == 34u8 { out_b = 34u8 }
          else if ec == 47u8 { out_b = 47u8 }
          else if ec == 97u8 { out_b = 7u8 }
          else if ec == 98u8 { out_b = 8u8 }
          else if ec == 102u8 { out_b = 12u8 }
          else if ec == 118u8 { out_b = 11u8 }
          else if ec >= 48u8 && ec <= 55u8 {
            // Octal escape \034 etc.
            let mut oval: u32 = (ec - 48u8) as u32
            if i + 1usize < slen && src[i + 1usize] >= 48u8 && src[i + 1usize] <= 55u8 {
              i = i + 1usize
              oval = oval * 8u32 + ((src[i] - 48u8) as u32)
              if i + 1usize < slen && src[i + 1usize] >= 48u8 && src[i + 1usize] <= 55u8 {
                i = i + 1usize
                oval = oval * 8u32 + ((src[i] - 48u8) as u32)
              }
            }
            out_b = (oval & 255u32) as u8
          } else {
            out_b = ec
          }
        }
        if cur_cs >= MAX_CONST_STR || cur_cs >= const_str.len() { return ERR_CAPACITY }
        const_str[cur_cs] = out_b
        cur_cs = cur_cs + 1usize
        i = i + 1usize
      }
      if !closed { return ERR_SYNTAX }
      cs_len[0usize] = cur_cs
      tk_kind[nt] = TK_STR
      tk_off[nt] = start_cs as u32
      tk_len[nt] = (cur_cs - start_cs) as u32
      nt = nt + 1usize; prev_tk = TK_STR
      continue
    }

    // Regex literal /.../ when NOT ending an expression
    if c == 47u8 && !token_ends_expr(prev_tk) {
      i = i + 1usize
      let start_cs: usize = cs_len[0usize]
      let mut cur_cs: usize = start_cs
      let mut closed: bool = false
      while i < slen {
        let ch: u8 = src[i]
        if ch == 10u8 { return ERR_REGEX }
        if ch == 92u8 {
          if i + 1usize >= slen { return ERR_REGEX }
          let nxt: u8 = src[i + 1usize]
          if nxt == 47u8 {
            // \/ -> /
            if cur_cs >= MAX_CONST_STR || cur_cs >= const_str.len() { return ERR_CAPACITY }
            const_str[cur_cs] = 47u8
            cur_cs = cur_cs + 1usize
          } else {
            if cur_cs + 2usize > MAX_CONST_STR || cur_cs + 2usize > const_str.len() { return ERR_CAPACITY }
            const_str[cur_cs] = 92u8
            const_str[cur_cs + 1usize] = nxt
            cur_cs = cur_cs + 2usize
          }
          i = i + 2usize
          continue
        }
        // The unescaped slash terminates an awk regex literal even inside
        // brackets. Escaped slashes are copied above. FS strings are separate.
        if ch == '/' { i = i + 1; closed = true; break }
        if cur_cs >= MAX_CONST_STR || cur_cs >= const_str.len() { return ERR_CAPACITY }
        const_str[cur_cs] = ch
        cur_cs = cur_cs + 1usize
        i = i + 1usize
      }
      if !closed { return ERR_REGEX }
      cs_len[0usize] = cur_cs
      tk_kind[nt] = TK_REGEX
      tk_off[nt] = start_cs as u32
      tk_len[nt] = (cur_cs - start_cs) as u32
      nt = nt + 1usize; prev_tk = TK_REGEX
      continue
    }

    // Number literal
    if (c >= 48u8 && c <= 57u8) || (c == 46u8 && i + 1usize < slen && src[i + 1usize] >= 48u8 && src[i + 1usize] <= 57u8) {
      let start: usize = i
      while i < slen && src[i] >= 48u8 && src[i] <= 57u8 { i = i + 1usize }
      if i < slen && src[i] == 46u8 {
        i = i + 1usize
        while i < slen && src[i] >= 48u8 && src[i] <= 57u8 { i = i + 1usize }
      }
      if i < slen && (src[i] == 101u8 || src[i] == 69u8) {
        i = i + 1usize
        if i < slen && (src[i] == 43u8 || src[i] == 45u8) { i = i + 1usize }
        if i >= slen || src[i] < 48u8 || src[i] > 57u8 { return ERR_SYNTAX }
        while i < slen && src[i] >= 48u8 && src[i] <= 57u8 { i = i + 1usize }
      }
      if np_len[0usize] >= MAX_NUM_POOL { return ERR_CAPACITY }
      let v: f64 = awk_str_to_f64(src, start, i - start)
      let idx: usize = np_len[0usize]
      num_pool[idx] = v
      np_len[0usize] = idx + 1usize
      tk_kind[nt] = TK_NUM; tk_off[nt] = idx as u32; tk_len[nt] = (i - start) as u32
      nt = nt + 1usize; prev_tk = TK_NUM
      continue
    }

    // Identifier / keyword
    if is_ident_start(c) {
      let start: usize = i
      while i < slen && is_ident_cont(src[i]) { i = i + 1usize }
      let kw: u8 = classify_keyword(src, start, i - start)
      tk_kind[nt] = kw; tk_off[nt] = start as u32; tk_len[nt] = (i - start) as u32
      nt = nt + 1usize; prev_tk = kw
      continue
    }

    // Two-char operators
    let c2: u8 = if i + 1usize < slen { src[i + 1usize] } else { 0u8 }
    let mut matched2: u8 = 0u8
    if c == 43u8 && c2 == 43u8 { matched2 = TK_INC }
    else if c == 45u8 && c2 == 45u8 { matched2 = TK_DEC }
    else if c == 43u8 && c2 == 61u8 { matched2 = TK_ADD_EQ }
    else if c == 45u8 && c2 == 61u8 { matched2 = TK_SUB_EQ }
    else if c == 42u8 && c2 == 61u8 { matched2 = TK_MUL_EQ }
    else if c == 47u8 && c2 == 61u8 { matched2 = TK_DIV_EQ }
    else if c == 37u8 && c2 == 61u8 { matched2 = TK_MOD_EQ }
    else if c == 61u8 && c2 == 61u8 { matched2 = TK_EQ }
    else if c == 33u8 && c2 == 61u8 { matched2 = TK_NE }
    else if c == 60u8 && c2 == 61u8 { matched2 = TK_LE }
    else if c == 62u8 && c2 == 61u8 { matched2 = TK_GE }
    else if c == 38u8 && c2 == 38u8 { matched2 = TK_AND }
    else if c == 124u8 && c2 == 124u8 { matched2 = TK_OR }
    else if c == 33u8 && c2 == 126u8 { matched2 = TK_NMATCH }
    else if c == 42u8 && c2 == 42u8 { matched2 = TK_CARET }
    if matched2 != 0u8 {
      tk_kind[nt] = matched2; tk_off[nt] = i as u32; tk_len[nt] = 2u32
      nt = nt + 1usize; prev_tk = matched2; i = i + 2usize
      continue
    }

    // Single-char operators / punctuation
    let mut tk1: u8 = 0u8
    if c == 59u8 { tk1 = TK_SEMI }
    else if c == 40u8 { tk1 = TK_LPAREN }
    else if c == 41u8 { tk1 = TK_RPAREN }
    else if c == 123u8 { tk1 = TK_LBRACE }
    else if c == 125u8 { tk1 = TK_RBRACE }
    else if c == 91u8 { tk1 = TK_LBRACK }
    else if c == 93u8 { tk1 = TK_RBRACK }
    else if c == 44u8 { tk1 = TK_COMMA }
    else if c == 36u8 { tk1 = TK_DOLLAR }
    else if c == 63u8 { tk1 = TK_QUEST }
    else if c == 58u8 { tk1 = TK_COLON }
    else if c == 61u8 { tk1 = TK_ASSIGN }
    else if c == 126u8 { tk1 = TK_MATCH }
    else if c == 60u8 { tk1 = TK_LT }
    else if c == 62u8 { tk1 = TK_GT }
    else if c == 43u8 { tk1 = TK_PLUS }
    else if c == 45u8 { tk1 = TK_MINUS }
    else if c == 42u8 { tk1 = TK_STAR }
    else if c == 47u8 { tk1 = TK_SLASH }
    else if c == 37u8 { tk1 = TK_PERCENT }
    else if c == 94u8 { tk1 = TK_CARET }
    else if c == 33u8 { tk1 = TK_BANG }
    else { return ERR_SYNTAX }

    tk_kind[nt] = tk1; tk_off[nt] = i as u32; tk_len[nt] = 1u32
    nt = nt + 1usize; prev_tk = tk1; i = i + 1usize
  }

  tk_kind[nt] = TK_EOF; tk_off[nt] = slen as u32; tk_len[nt] = 0u32
  out_ntok[0usize] = nt
  OK
}

// ============================================================================
// 5. Recursive-Descent Parser & Flat Bytecode Compiler
// ============================================================================

// Parser state indices (ps: 16 usize slots)
const PS_POS: usize = 0usize
const PS_NTOK: usize = 1usize
const PS_CODE: usize = 2usize
const PS_NVARS: usize = 3usize
const PS_NARRS: usize = 4usize
const PS_NFUNCS: usize = 5usize
const PS_NRULES: usize = 6usize
const PS_NRE: usize = 7usize
const PS_RE_INST: usize = 8usize
const PS_RE_CLS: usize = 9usize
const PS_CUR_FN: usize = 10usize    // 0 = top-level, else fn_id + 1
const PS_FORIN_D: usize = 11usize
const PS_EXPR_D: usize = 12usize
const PS_LOOP_D: usize = 13usize
const PS_NBEGIN: usize = 14usize
const PS_NEND: usize = 15usize
const PS_RS_USED: usize = 16usize
const PS_ARRAY_MASK: usize = 17usize // one bit per array parameter in each function

fn p_emit(
  ps: &mut [usize],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  op: u8, a: u32, b: u32
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  let pc: usize = ps[2usize]
  if pc >= MAX_CODE { return ERR_CAPACITY }
  code_op[pc] = op
  code_a[pc] = a
  code_b[pc] = b
  ps[2usize] = pc + 1usize
  pc as i32
}

fn p_skip_nl(ps: &mut [usize], tk_kind: &[u8]) -> () {
  while ps[PS_POS] < ps[PS_NTOK] && tk_kind[ps[PS_POS]] == TK_NL {
    ps[PS_POS] = ps[PS_POS] + 1usize
  }
}

fn p_skip_sep(ps: &mut [usize], tk_kind: &[u8]) -> () {
  while ps[PS_POS] < ps[PS_NTOK] && (tk_kind[ps[PS_POS]] == TK_NL || tk_kind[ps[PS_POS]] == TK_SEMI) {
    ps[PS_POS] = ps[PS_POS] + 1usize
  }
}

// Intern a name into a flat name table (names_buf, name_off, name_len)
fn intern_name(
  src: &[u8], off: usize, len: usize,
  names_buf: &mut [u8], names_used: &mut [usize; 1], max_nb: usize,
  n_off: &mut [u32], n_len: &mut [u32], count: &mut [usize; 1], max_cnt: usize
) -> i32 {
  let cnt: usize = count[0usize]
  for i in 0usize..cnt {
    let at = n_off[i] as usize
    if n_len[i] as usize == len && ph_bytes_eq(&names_buf[at..(at+len)], &src[off..(off+len)]) {
      return i as i32
    }
  }
  if cnt >= max_cnt { return ERR_CAPACITY }
  let nu: usize = names_used[0usize]
  if nu + len > max_nb { return ERR_CAPACITY }
  let _e: usize = copy_bytes(names_buf, nu, src, off, len)
  n_off[cnt] = nu as u32
  n_len[cnt] = len as u32
  names_used[0usize] = nu + len
  count[0usize] = cnt + 1usize
  cnt as i32
}

fn find_name(
  src: &[u8], off: usize, len: usize,
  names_buf: &[u8], n_off: &[u32], n_len: &[u32], cnt: usize
) -> i32 {
  for i in 0usize..cnt {
    let at = n_off[i] as usize
    if n_len[i] as usize == len && ph_bytes_eq(&names_buf[at..(at+len)], &src[off..(off+len)]) {
      return i as i32
    }
  }
  -1i32
}

fn init_builtin_vars(
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1],
  var_noff: &mut [u32], var_nlen: &mut [u32], ps: &mut [usize]
) -> () {
  let mut cnt: [usize; 1] = [0usize]
  let names: [str; 12] = ["FS", "OFS", "ORS", "SUBSEP", "NR", "FNR", "NF", "RSTART", "RLENGTH", "FILENAME", "ARGC", "RS"]
  region tr {
    let mut tmp = alloc<u8>(32usize) in tr
    for i in 0usize..VAR_BUILTIN_COUNT {
      let n: usize = copy_str(tmp, 0usize, names[i])
      let _id: i32 = intern_name(tmp, 0usize, n, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut cnt, MAX_VARS)
    }
  }
  ps[PS_NVARS] = cnt[0usize]
}

fn lookup_builtin_fn(src: &[u8], off: usize, len: usize) -> u32 {
  if bytes_eq_str(src, off, len, "length") { return BI_LENGTH }
  if bytes_eq_str(src, off, len, "substr") { return BI_SUBSTR }
  if bytes_eq_str(src, off, len, "index") { return BI_INDEX }
  if bytes_eq_str(src, off, len, "match") { return BI_MATCH }
  if bytes_eq_str(src, off, len, "sprintf") { return BI_SPRINTF }
  if bytes_eq_str(src, off, len, "tolower") { return BI_TOLOWER }
  if bytes_eq_str(src, off, len, "toupper") { return BI_TOUPPER }
  if bytes_eq_str(src, off, len, "int") { return BI_INT }
  if bytes_eq_str(src, off, len, "sin") { return BI_SIN }
  if bytes_eq_str(src, off, len, "cos") { return BI_COS }
  if bytes_eq_str(src, off, len, "sqrt") { return BI_SQRT }
  0u32
}

// Array arguments share an identity. Scalar arguments keep their value.
// Values below MAX_ARRS identify globals. Higher values refer to a parameter
// in the current function, resolved independently in each recursive frame.
fn array_name(ps: &mut [usize], src: &[u8], off: usize, len: usize,
    params: &[u32], offsets: &[u32], lengths: &[u32],
    names: &mut [u8], used: &mut [usize; 1], starts: &mut [u32],
    sizes: &mut [u32], count: &mut [usize; 1]) -> i32 {
  let slot = find_local_slot(ps, src, off, len, params, offsets, lengths)
  if slot < 0 {
    return intern_name(src, off, len, names, used, 2048, starts, sizes, count, MAX_ARRS)
  }
  let idx = PS_ARRAY_MASK + ps[PS_CUR_FN] - 1
  ps[idx] = ps[idx] | (1usize << (slot as usize))
  (MAX_ARRS as i32) + slot
}

fn expects_array(ps: &[usize], target: usize) -> bool {
  if target == 0 { return false }
  let arg = target - 1
  (ps[PS_ARRAY_MASK + arg / MAX_PARAMS] & (1usize << (arg % MAX_PARAMS))) != 0
}

// A bare name at a call may belong to a function defined later. Link
// forwarding arguments to a fixed point before allocating any scalar slot.
// code_b carries caller+1 in its high half and parameter+1 in its low half.
// A zero target denotes length(name), which accepts either kind.
fn resolve_arguments(ps: &mut [usize], src: &[u8], tk_off: &[u32], tk_len: &[u32],
    code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
    params: &[u32], offsets: &[u32], lengths: &[u32],
    arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
    var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32]) -> i32 {
  if ps.len() < PS_ARRAY_MASK + MAX_FUNCS { return ERR_CAPACITY }
  let code_len: usize = ps[2usize]
  if code_len > code_op.len() || code_len > code_a.len() || code_len > code_b.len() { return ERR_CAPACITY }
  let mut changed = true
  while changed {
    changed = false
    for pc in 0usize..code_len {
      if code_op[pc] != OP_ARG_NAME { continue }
      let cb: u32 = code_b[pc]
      let owner = (cb >> 16u32) as usize
      let target = (cb & 65535u32) as usize
      if owner == 0 || !expects_array(ps, target) { continue }
      ps[10usize] = owner
      let t = code_a[pc] as usize
      if t >= tk_off.len() || t >= tk_len.len() { return ERR_CAPACITY }
      let local = find_local_slot(ps, src, tk_off[t] as usize, tk_len[t] as usize, params, offsets, lengths)
      if local >= 0 {
        let pos = PS_ARRAY_MASK + owner - 1
        if pos >= ps.len() { return ERR_CAPACITY }
        let bits = ps[pos] | (1usize << (local as usize))
        if bits != ps[pos] { changed = true; ps[pos] = bits }
      }
    }
  }
  let mut ac: [usize; 1] = [ps[4usize]]
  let mut vc: [usize; 1] = [ps[3usize]]
  if ac.len() < 1usize || vc.len() < 1usize { return ERR_CAPACITY }
  // Pass zero binds all known arrays, including ones first mentioned as
  // an actual parameter. The second pass resolves the remaining names.
  for pass in 0usize..2usize {
    for pc in 0usize..code_len {
      let op_p: u8 = code_op[pc]
      if op_p == OP_CALL_USER && pass == 0 {
        let fpos: usize = PS_ARRAY_MASK + (code_a[pc] as usize)
        if fpos >= ps.len() { return ERR_CAPACITY }
        let flags = ps[fpos]
        code_b[pc] = code_b[pc] | ((flags as u32) << 16u32)
      }
      if op_p != OP_ARG_NAME { continue }
      let t = code_a[pc] as usize
      if t >= tk_off.len() || t >= tk_len.len() { return ERR_CAPACITY }
      let off = tk_off[t] as usize
      let len = tk_len[t] as usize
      let cb: u32 = code_b[pc]
      let cur_fn: usize = (cb >> 16u32) as usize
      ps[10usize] = cur_fn
      let target = (cb & 65535u32) as usize
      let local = find_local_slot(ps, src, off, len, params, offsets, lengths)
      let mut aid = -1i32
      if local >= 0 {
        let pos = PS_ARRAY_MASK + cur_fn - 1
        if pos >= ps.len() { return ERR_CAPACITY }
        if (ps[pos] & (1usize << (local as usize))) != 0 { aid = (MAX_ARRS as i32) + local }
      } else if expects_array(ps, target) || bytes_eq_str(src, off, len, "ARGV") {
        aid = intern_name(src, off, len, arr_nbuf, arr_nused, 2048, arr_noff, arr_nlen, &mut ac, MAX_ARRS)
        if aid < 0 { return aid }
      } else if pass != 0 {
        aid = find_name(src, off, len, arr_nbuf, arr_noff, arr_nlen, ac[0usize])
      }
      if aid >= 0 {
        code_op[pc] = OP_ARRAY_REF
        code_a[pc] = aid as u32
        code_b[pc] = 0
      } else if pass != 0 {
        if local >= 0 {
          code_op[pc] = OP_LOAD_LOCAL
          code_a[pc] = local as u32
        } else {
          let id = intern_name(src, off, len, var_nbuf, var_nused, 4096, var_noff, var_nlen, &mut vc, MAX_VARS)
          if id < 0 { return id }
          code_op[pc] = OP_LOAD_VAR
          code_a[pc] = id as u32
        }
        code_b[pc] = if local >= 0 { 1u32 } else { 0u32 }
      }
    }
  }
  ps[10usize] = 0
  ps[3usize] = vc[0usize]
  ps[4usize] = ac[0usize]
  for i in 0..ac[0] {
    if find_name(arr_nbuf, arr_noff[i] as usize, arr_nlen[i] as usize, var_nbuf, var_noff, var_nlen, vc[0]) >= 0 {
      return ERR_ASSIGNMENT
    }
  }
  OK
}

fn find_local_slot(
  ps: &[usize], src: &[u8], off: usize, len: usize,
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32]
) -> i32 {
  if ps[PS_CUR_FN] == 0usize { return -1i32 }
  let fid: usize = ps[PS_CUR_FN] - 1usize
  let np: usize = fn_param_cnt[fid] as usize
  for i in 0usize..np {
    let idx: usize = fid * MAX_PARAMS + i
    let at = fn_param_off[idx] as usize
    if fn_param_len[idx] as usize == len && ph_bytes_eq(&src[at..(at+len)], &src[off..(off+len)]) {
      return i as i32
    }
  }
  -1i32
}

fn compile_regex_lit(
  ps: &mut [usize],
  const_str: &[u8], poff: usize, plen: usize,
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32],
  re_cls: &mut [u8]
) -> i32 {
  let rid: usize = ps[PS_NRE]
  if rid >= MAX_REGEXES { return ERR_CAPACITY }
  let base: usize = ps[PS_RE_INST]
  let mut rlen: [usize; 1] = [0usize]
  let mut ccnt: [usize; 1] = [ps[PS_RE_CLS]]
  let rc: i32 = re_compile_pattern(
    const_str, poff, plen, re_op, re_a, re_b, base, &mut rlen, re_cls, &mut ccnt
  )
  if rc != OK { return rc }
  // Dynamic patterns own the last instruction and character-class ranges.
  if base + rlen[0] > MAX_RE_INSTS - 1024 || ccnt[0] > MAX_RE_CLASSES - 16 { return ERR_CAPACITY }
  re_base[rid] = base as u32
  re_len[rid] = rlen[0usize] as u32
  ps[PS_RE_INST] = base + rlen[0usize]
  ps[PS_RE_CLS] = ccnt[0usize]
  ps[PS_NRE] = rid + 1usize
  rid as i32
}

// Check if current token can start a concatenated expression
fn can_start_concat(tk: u8) -> bool {
  tk == TK_NUM || tk == TK_STR || tk == TK_IDENT || tk == TK_DOLLAR ||
  tk == TK_LPAREN || tk == TK_BANG || tk == TK_INC || tk == TK_DEC
}

// Parse expression (entry point, including assignment)
fn parse_expr(
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  if ps[12usize] > 64usize { return ERR_SYNTAX }
  ps[12usize] = ps[12usize] + 1usize
  let saved_pos: usize = ps[0usize]
  let saved_code: usize = ps[2usize]
  let tk: u8 = tk_kind[saved_pos]

  // Case 1: IDENT followed by assign op
  if tk == TK_IDENT && saved_pos + 1usize < ps[1usize] && is_assign_op(tk_kind[saved_pos + 1usize]) {
    let aop: u8 = tk_kind[saved_pos + 1usize]
    let ioff: usize = tk_off[saved_pos] as usize
    let ilen: usize = tk_len[saved_pos] as usize
    ps[0usize] = saved_pos + 2usize
    let r: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    ps[12usize] = ps[12usize] - 1usize
    if r != OK { return r }
    let lslot: i32 = find_local_slot(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len)
    if lslot >= 0i32 {
      let op: u8 = if (aop == TK_ASSIGN) { OP_STORE_LOCAL } else { OP_COMPOUND_LOCAL }
      let eb: u32 = if aop == TK_ASSIGN { 0u32 } else { assign_op_code(aop) }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, op, lslot as u32, eb)
      return if e < 0i32 { e } else { OK }
    }
    let mut vc: [usize; 1] = [ps[3usize]]
    let vid: i32 = intern_name(src, ioff, ilen, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut vc, MAX_VARS)
    if vid < 0i32 { return vid }
    ps[3usize] = vc[0usize]
    let op: u8 = if (aop == TK_ASSIGN) { OP_STORE_VAR } else { OP_COMPOUND_VAR }
    let eb: u32 = if aop == TK_ASSIGN { 0u32 } else { assign_op_code(aop) }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, op, vid as u32, eb)
    return if e < 0i32 { e } else { OK }
  }

  // Case 2: IDENT '[' indices ']' followed by assign op
  if tk == TK_IDENT && saved_pos + 1usize < ps[1usize] && tk_kind[saved_pos + 1usize] == TK_LBRACK {
    let ioff: usize = tk_off[saved_pos] as usize
    let ilen: usize = tk_len[saved_pos] as usize
    ps[0usize] = saved_pos + 2usize
    let mut na: [u32; 1] = [0u32]
    let rl: i32 = parse_expr_list(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
    )
    let nargs: u32 = na[0usize]
    if rl == OK && tk_kind[ps[0usize]] == TK_RBRACK && is_assign_op(tk_kind[ps[0usize] + 1usize]) {
      let aop: u8 = tk_kind[ps[0usize] + 1usize]
      ps[0usize] = ps[0usize] + 2usize
      let rv: i32 = parse_expr(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      ps[12usize] = ps[12usize] - 1usize
      if rv != OK { return rv }
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      let op: u8 = if (aop == TK_ASSIGN) { OP_STORE_ARR } else { OP_COMPOUND_ARR }
      let eb: u32 = if (aop == TK_ASSIGN) { nargs } else { (nargs << 4u32) | assign_op_code(aop) }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, op, aid as u32, eb)
      return if e < 0i32 { e } else { OK }
    }
    ps[0usize] = saved_pos
    ps[2usize] = saved_code
  }

  // Case 3: '$' primary followed by assign op
  if tk == TK_DOLLAR {
    ps[0usize] = saved_pos + 1usize
    let ridx: i32 = parse_primary(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if ridx == OK && is_assign_op(tk_kind[ps[0usize]]) {
      let aop: u8 = tk_kind[ps[0usize]]
      ps[0usize] = ps[0usize] + 1usize
      let rv: i32 = parse_expr(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      ps[12usize] = ps[12usize] - 1usize
      if rv != OK { return rv }
      let op: u8 = if (aop == TK_ASSIGN) { OP_STORE_FIELD } else { OP_COMPOUND_FIELD }
      let eb: u32 = if aop == TK_ASSIGN { 0u32 } else { assign_op_code(aop) }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, op, 0u32, eb)
      return if e < 0i32 { e } else { OK }
    }
    ps[0usize] = saved_pos
    ps[2usize] = saved_code
  }

  let rc: i32 = parse_prec(
    0usize, ps, src, tk_kind, tk_off, tk_len, const_str,
    code_op, code_a, code_b,
    var_nbuf, var_nused, var_noff, var_nlen,
    arr_nbuf, arr_nused, arr_noff, arr_nlen,
    fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
    re_base, re_len, re_op, re_a, re_b, re_cls
  )
  ps[12usize] = ps[12usize] - 1usize
  rc
}

fn is_assign_op(tk: u8) -> bool {
  tk == TK_ASSIGN || tk == TK_ADD_EQ || tk == TK_SUB_EQ ||
  tk == TK_MUL_EQ || tk == TK_DIV_EQ || tk == TK_MOD_EQ
}

fn assign_op_code(tk: u8) -> u32 {
  if tk == TK_ADD_EQ { return 0u32 }
  if tk == TK_SUB_EQ { return 1u32 }
  if tk == TK_MUL_EQ { return 2u32 }
  if tk == TK_DIV_EQ { return 3u32 }
  4u32
}

fn bin_op_prec(tk: u8) -> usize {
  if tk == TK_OR { 1usize }
  else if tk == TK_AND { 2usize }
  else if tk == TK_IN { 3usize }
  else if tk == TK_MATCH || tk == TK_NMATCH { 4usize }
  else if tk == TK_EQ || tk == TK_NE || tk == TK_LT || tk == TK_LE || tk == TK_GT || tk == TK_GE { 5usize }
  else if tk == TK_PLUS || tk == TK_MINUS { 7usize }
  else if tk == TK_STAR || tk == TK_SLASH || tk == TK_PERCENT { 8usize }
  else if tk == TK_CARET { 10usize }
  else if can_start_concat(tk) { 6usize }
  else { 0usize }
}

fn bin_op_code(tk: u8) -> u8 {
  if (tk == TK_PLUS) { OP_ADD }
  else if (tk == TK_MINUS) { OP_SUB }
  else if (tk == TK_STAR) { OP_MUL }
  else if (tk == TK_SLASH) { OP_DIV }
  else if (tk == TK_PERCENT) { OP_MOD }
  else if (tk == TK_CARET) { OP_POW }
  else if (tk == TK_EQ) { OP_EQ }
  else if (tk == TK_NE) { OP_NE }
  else if (tk == TK_LT) { OP_LT }
  else if (tk == TK_LE) { OP_LE }
  else if (tk == TK_GT) { OP_GT }
  else { OP_GE }
}

fn parse_prec(
  min_prec: usize,
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  let saved_pos: usize = ps[0usize]
  let saved_code: usize = ps[2usize]
  let ptk: u8 = tk_kind[saved_pos]

  // Multi-key (e1, e2, ...) in arr when min_prec <= 3
  let mut parsed_multi_in: bool = false
  if min_prec <= 3usize && ptk == TK_LPAREN {
    ps[0usize] = saved_pos + 1usize
    let mut na: [u32; 1] = [0u32]
    let rl: i32 = parse_expr_list(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
    )
    let nargs: u32 = na[0usize]
    if rl == OK && nargs >= 2u32 && tk_kind[ps[0usize]] == TK_RPAREN && tk_kind[ps[0usize] + 1usize] == TK_IN {
      ps[0usize] = ps[0usize] + 2usize
      if tk_kind[ps[0usize]] != TK_IDENT { return ERR_SYNTAX }
      let ioff: usize = tk_off[ps[0usize]] as usize
      let ilen: usize = tk_len[ps[0usize]] as usize
      ps[0usize] = ps[0usize] + 1usize
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_IN_ARR, aid as u32, nargs)
      if e < 0i32 { return e }
      parsed_multi_in = true
    } else {
      ps[0usize] = saved_pos
      ps[2usize] = saved_code
    }
  }

  // Prefix unary -, +, ! (when min_prec <= 9) or primary
  let mut rl: i32 = OK
  if !parsed_multi_in {
    if min_prec <= 9usize && (ptk == TK_MINUS || ptk == TK_PLUS || ptk == TK_BANG) {
      ps[0usize] = saved_pos + 1usize
      rl = parse_prec(
        9usize, ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if rl != OK { return rl }
      let uop: u8 = if ptk == TK_MINUS { OP_NEG } else if ptk == TK_PLUS { OP_POS } else { OP_NOT }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, uop, 0u32, 0u32)
      if e < 0i32 { return e }
    } else {
      rl = parse_primary(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if rl != OK { return rl }
    }
  }

  while true {
    let tk: u8 = tk_kind[ps[0usize]]
    let prec: usize = bin_op_prec(tk)
    if prec == 0usize || prec < min_prec { break }

    if prec == 1usize || prec == 2usize {
      ps[0usize] = ps[0usize] + 1usize
      p_skip_nl(ps, tk_kind)
      let jop: u8 = if prec == 1usize { OP_JMP_TRUE_K } else { OP_JMP_FALSE_K }
      let jj: i32 = p_emit(ps, code_op, code_a, code_b, jop, 0u32, 0u32)
      if jj < 0i32 { return jj }
      let ep: i32 = p_emit(ps, code_op, code_a, code_b, OP_POP, 0u32, 0u32)
      if ep < 0i32 { return ep }
      let r2: i32 = parse_prec(
        prec + 1usize, ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if r2 != OK { return r2 }
      code_a[jj as usize] = ps[2usize] as u32
      let eb: i32 = p_emit(ps, code_op, code_a, code_b, OP_TO_BOOL, 0u32, 0u32)
      if eb < 0i32 { return eb }
    } else if prec == 3usize {
      ps[0usize] = ps[0usize] + 1usize
      if tk_kind[ps[0usize]] != TK_IDENT { return ERR_SYNTAX }
      let ioff: usize = tk_off[ps[0usize]] as usize
      let ilen: usize = tk_len[ps[0usize]] as usize
      ps[0usize] = ps[0usize] + 1usize
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_IN_ARR, aid as u32, 1u32)
      if e < 0i32 { return e }
      if tk_kind[ps[0usize]] == TK_IN { return ERR_SYNTAX }
    } else if prec == 4usize {
      let is_neg: bool = tk == TK_NMATCH
      ps[0usize] = ps[0usize] + 1usize
      if tk_kind[ps[0usize]] == TK_REGEX {
        let poff: usize = tk_off[ps[0usize]] as usize
        let plen: usize = tk_len[ps[0usize]] as usize
        ps[0usize] = ps[0usize] + 1usize
        let rid: i32 = compile_regex_lit(ps, const_str, poff, plen, re_base, re_len, re_op, re_a, re_b, re_cls)
        if rid < 0i32 { return rid }
        let e: i32 = p_emit(ps, code_op, code_a, code_b, if is_neg { OP_NMATCH_RE } else { OP_MATCH_RE }, rid as u32, 0u32)
        if e < 0i32 { return e }
      } else {
        let r2: i32 = parse_prec(
          5usize, ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls
        )
        if r2 != OK { return r2 }
        let e: i32 = p_emit(ps, code_op, code_a, code_b, if is_neg { OP_NMATCH_DYN } else { OP_MATCH_DYN }, 0u32, 0u32)
        if e < 0i32 { return e }
      }
    } else if prec == 6usize {
      let r2: i32 = parse_prec(
        7usize, ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if r2 != OK { return r2 }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_CONCAT, 0u32, 0u32)
      if e < 0i32 { return e }
    } else {
      ps[0usize] = ps[0usize] + 1usize
      let next_prec: usize = if prec == 10usize { 9usize } else { prec + 1usize }
      let r2: i32 = parse_prec(
        next_prec, ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if r2 != OK { return r2 }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, bin_op_code(tk), 0u32, 0u32)
      if e < 0i32 { return e }
      if prec == 5usize && bin_op_prec(tk_kind[ps[0usize]]) == 5usize { return ERR_SYNTAX }
    }
  }

  if min_prec == 0usize && tk_kind[ps[0usize]] == TK_QUEST {
    ps[0usize] = ps[0usize] + 1usize
    p_skip_nl(ps, tk_kind)
    let jf: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP_FALSE, 0u32, 0u32)
    if jf < 0i32 { return jf }
    let rt: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if rt != OK { return rt }
    if tk_kind[ps[0usize]] != TK_COLON { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    p_skip_nl(ps, tk_kind)
    let jend: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, 0u32, 0u32)
    if jend < 0i32 { return jend }
    code_a[jf as usize] = ps[2usize] as u32
    let rf: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if rf != OK { return rf }
    code_a[jend as usize] = ps[2usize] as u32
  }
  OK
}

// Parse primary: prefix ++/--, $field, number, string, /regex/, (expr), call, arr[...], var, postfix ++/--
fn parse_primary(
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  let pos: usize = ps[0usize]
  let tk: u8 = tk_kind[pos]

  // Prefix ++ / --
  if tk == TK_INC || tk == TK_DEC {
    let dec_flag: u32 = if tk == TK_DEC { 1u32 } else { 0u32 }
    ps[0usize] = pos + 1usize
    let ntk: u8 = tk_kind[ps[0usize]]
    if ntk == TK_DOLLAR {
      ps[0usize] = ps[0usize] + 1usize
      let r: i32 = parse_primary(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if r != OK { return r }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_FIELD, 0u32, dec_flag)
      return if e < 0i32 { e } else { OK }
    }
    if ntk != TK_IDENT { return ERR_SYNTAX }
    let ioff: usize = tk_off[ps[0usize]] as usize
    let ilen: usize = tk_len[ps[0usize]] as usize
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] == TK_LBRACK {
      ps[0usize] = ps[0usize] + 1usize
      let mut na: [u32; 1] = [0u32]
      let rl: i32 = parse_expr_list(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
      )
      if rl != OK { return rl }
      let nargs: u32 = na[0usize]
      if tk_kind[ps[0usize]] != TK_RBRACK { return ERR_SYNTAX }
      ps[0usize] = ps[0usize] + 1usize
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_ARR, aid as u32, (nargs << 2u32) | dec_flag)
      return if e < 0i32 { e } else { OK }
    }
    let lslot: i32 = find_local_slot(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len)
    if lslot >= 0i32 {
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_LOCAL, lslot as u32, dec_flag)
      return if e < 0i32 { e } else { OK }
    }
    let mut vc: [usize; 1] = [ps[3usize]]
    let vid: i32 = intern_name(src, ioff, ilen, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut vc, MAX_VARS)
    if vid < 0i32 { return vid }
    ps[3usize] = vc[0usize]
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_VAR, vid as u32, dec_flag)
    return if e < 0i32 { e } else { OK }
  }

  // Field $expr (with optional postfix ++/--)
  if tk == TK_DOLLAR {
    ps[0usize] = pos + 1usize
    let r: i32 = parse_primary(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if r != OK { return r }
    if tk_kind[ps[0usize]] == TK_INC || tk_kind[ps[0usize]] == TK_DEC {
      let flags: u32 = 2u32 | (if tk_kind[ps[0usize]] == TK_DEC { 1u32 } else { 0u32 })
      ps[0usize] = ps[0usize] + 1usize
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_FIELD, 0u32, flags)
      return if e < 0i32 { e } else { OK }
    }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_LOAD_FIELD, 0u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // Number literal
  if tk == TK_NUM {
    let idx: u32 = tk_off[pos]
    ps[0usize] = pos + 1usize
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_NUM, idx, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // String literal
  if tk == TK_STR {
    let soff: u32 = tk_off[pos]
    let slen: u32 = tk_len[pos]
    ps[0usize] = pos + 1usize
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_STR, soff, slen)
    return if e < 0i32 { e } else { OK }
  }

  // Standalone /regex/ -> ($0 ~ /regex/)
  if tk == TK_REGEX {
    let poff: usize = tk_off[pos] as usize
    let plen: usize = tk_len[pos] as usize
    ps[0usize] = pos + 1usize
    let rid: i32 = compile_regex_lit(ps, const_str, poff, plen, re_base, re_len, re_op, re_a, re_b, re_cls)
    if rid < 0i32 { return rid }
    // Push 0.0 (field 0) -> LOAD_FIELD -> MATCH_RE
    let e0: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_UNINIT, 0u32, 0u32)
    if e0 < 0i32 { return e0 }
    let e1: i32 = p_emit(ps, code_op, code_a, code_b, OP_LOAD_FIELD, 0u32, 0u32)
    if e1 < 0i32 { return e1 }
    let e2: i32 = p_emit(ps, code_op, code_a, code_b, OP_MATCH_RE, rid as u32, 0u32)
    return if e2 < 0i32 { e2 } else { OK }
  }

  // Parenthesized expression
  if tk == TK_LPAREN {
    ps[0usize] = pos + 1usize
    let r: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if r != OK { return r }
    if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    return OK
  }

  // Identifier: call, array access, or variable
  if tk == TK_IDENT {
    let ioff: usize = tk_off[pos] as usize
    let ilen: usize = tk_len[pos] as usize
    ps[0usize] = pos + 1usize

    // Function call
    if tk_kind[ps[0usize]] == TK_LPAREN {
      ps[0usize] = ps[0usize] + 1usize
      // Special built-ins: split(str, arr [, fs]), sub(re, repl [, target]), gsub(re, repl [, target])
      if bytes_eq_str(src, ioff, ilen, "split") {
        let r1: i32 = parse_expr(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls
        )
        if r1 != OK { return r1 }
        if tk_kind[ps[0usize]] != TK_COMMA { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        if tk_kind[ps[0usize]] != TK_IDENT { return ERR_SYNTAX }
        let aoff: usize = tk_off[ps[0usize]] as usize
        let alen: usize = tk_len[ps[0usize]] as usize
        ps[0usize] = ps[0usize] + 1usize
        let mut ac: [usize; 1] = [ps[4usize]]
        let aid: i32 = array_name(ps, src, aoff, alen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
        if aid < 0i32 { return aid }
        ps[4usize] = ac[0usize]
        let mut has_fs: u32 = 0u32
        if tk_kind[ps[0usize]] == TK_COMMA {
          ps[0usize] = ps[0usize] + 1usize
          has_fs = 1u32
          if tk_kind[ps[0usize]] == TK_REGEX {
            let poff: u32 = tk_off[ps[0usize]]
            let plen: u32 = tk_len[ps[0usize]]
            ps[0usize] = ps[0usize] + 1usize
            let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_STR, poff, plen)
            if e < 0i32 { return e }
          } else {
            let r3: i32 = parse_expr(
              ps, src, tk_kind, tk_off, tk_len, const_str,
              code_op, code_a, code_b,
              var_nbuf, var_nused, var_noff, var_nlen,
              arr_nbuf, arr_nused, arr_noff, arr_nlen,
              fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
              re_base, re_len, re_op, re_a, re_b, re_cls
            )
            if r3 != OK { return r3 }
          }
        }
        if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_SPLIT, aid as u32, has_fs)
        return if e < 0i32 { e } else { OK }
      }

      if bytes_eq_str(src, ioff, ilen, "sub") || bytes_eq_str(src, ioff, ilen, "gsub") {
        let is_gsub: u32 = if bytes_eq_str(src, ioff, ilen, "gsub") { 1u32 } else { 0u32 }
        // Arg 1: regex literal or expr
        if tk_kind[ps[0usize]] == TK_REGEX {
          let poff: u32 = tk_off[ps[0usize]]
          let plen: u32 = tk_len[ps[0usize]]
          ps[0usize] = ps[0usize] + 1usize
          let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_STR, poff, plen)
          if e < 0i32 { return e }
        } else {
          let r1: i32 = parse_expr(
            ps, src, tk_kind, tk_off, tk_len, const_str,
            code_op, code_a, code_b,
            var_nbuf, var_nused, var_noff, var_nlen,
            arr_nbuf, arr_nused, arr_noff, arr_nlen,
            fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
            re_base, re_len, re_op, re_a, re_b, re_cls
          )
          if r1 != OK { return r1 }
        }
        if tk_kind[ps[0usize]] != TK_COMMA { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        // Arg 2: replacement expr
        let r2: i32 = parse_expr(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls
        )
        if r2 != OK { return r2 }
        let mut tgt_kind: u32 = SUB_TGT_FIELD0
        let mut tgt_id: u32 = 0u32
        let mut arr_nargs: u32 = 0u32
        if tk_kind[ps[0usize]] == TK_COMMA {
          ps[0usize] = ps[0usize] + 1usize
          if tk_kind[ps[0usize]] == TK_DOLLAR {
            ps[0usize] = ps[0usize] + 1usize
            let rf: i32 = parse_primary(
              ps, src, tk_kind, tk_off, tk_len, const_str,
              code_op, code_a, code_b,
              var_nbuf, var_nused, var_noff, var_nlen,
              arr_nbuf, arr_nused, arr_noff, arr_nlen,
              fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
              re_base, re_len, re_op, re_a, re_b, re_cls
            )
            if rf != OK { return rf }
            tgt_kind = SUB_TGT_FIELD
          } else if tk_kind[ps[0usize]] == TK_IDENT {
            let toff: usize = tk_off[ps[0usize]] as usize
            let tlen: usize = tk_len[ps[0usize]] as usize
            ps[0usize] = ps[0usize] + 1usize
            if tk_kind[ps[0usize]] == TK_LBRACK {
              ps[0usize] = ps[0usize] + 1usize
              let mut na: [u32; 1] = [0u32]
              let rl: i32 = parse_expr_list(
                ps, src, tk_kind, tk_off, tk_len, const_str,
                code_op, code_a, code_b,
                var_nbuf, var_nused, var_noff, var_nlen,
                arr_nbuf, arr_nused, arr_noff, arr_nlen,
                fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
                re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
              )
              if rl != OK { return rl }
              arr_nargs = na[0usize]
              if tk_kind[ps[0usize]] != TK_RBRACK { return ERR_SYNTAX }
              ps[0usize] = ps[0usize] + 1usize
              let mut ac: [usize; 1] = [ps[4usize]]
              let aid: i32 = array_name(ps, src, toff, tlen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
              if aid < 0i32 { return aid }
              ps[4usize] = ac[0usize]
              tgt_kind = SUB_TGT_ARR
              tgt_id = aid as u32
            } else {
              let lslot: i32 = find_local_slot(ps, src, toff, tlen, fn_param_cnt, fn_param_off, fn_param_len)
              if lslot >= 0i32 {
                tgt_kind = SUB_TGT_LOCAL
                tgt_id = lslot as u32
              } else {
                let mut vc: [usize; 1] = [ps[3usize]]
                let vid: i32 = intern_name(src, toff, tlen, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut vc, MAX_VARS)
                if vid < 0i32 { return vid }
                ps[3usize] = vc[0usize]
                tgt_kind = SUB_TGT_VAR
                tgt_id = vid as u32
              }
            }
          } else {
            return ERR_SYNTAX
          }
        }
        if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        let bval: u32 = (tgt_kind << 8u32) | (arr_nargs << 2u32) | is_gsub
        let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_SUB_OP, tgt_id, bval)
        return if e < 0i32 { e } else { OK }
      }

      let bi: u32 = lookup_builtin_fn(src, ioff, ilen)
      let fid = if bi == 0 {
        find_name(src, ioff, ilen, fn_nbuf, fn_noff, fn_nlen, ps[5usize])
      } else { -1i32 }
      if bi == 0 && fid < 0 { return ERR_SYNTAX }

      // Standard built-in or user-defined function call
      let mut nargs: u32 = 0u32
      if tk_kind[ps[0usize]] != TK_RPAREN {
        while true {
          let arg = ps[0usize]
          let simple_name = tk_kind[arg] == TK_IDENT &&
            (tk_kind[arg + 1] == TK_COMMA || tk_kind[arg + 1] == TK_RPAREN)
          if simple_name && (bi == BI_LENGTH || (bi == 0 && (nargs as usize) < MAX_PARAMS)) {
            let target = if fid < 0 { 0usize } else { (fid as usize) * MAX_PARAMS + (nargs as usize) + 1 }
            let site = ((ps[10usize] as u32) << 16u32) | (target as u32)
            let e = p_emit(ps, code_op, code_a, code_b, OP_ARG_NAME, arg as u32, site)
            if e < 0 { return e }
            ps[0usize] = arg + 1
          } else if bi == BI_MATCH && nargs == 1u32 && tk_kind[ps[0usize]] == TK_REGEX {
            let poff: u32 = tk_off[ps[0usize]]
            let plen: u32 = tk_len[ps[0usize]]
            ps[0usize] = ps[0usize] + 1usize
            let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_PUSH_STR, poff, plen)
            if e < 0i32 { return e }
          } else {
            let ra: i32 = parse_expr(
              ps, src, tk_kind, tk_off, tk_len, const_str,
              code_op, code_a, code_b,
              var_nbuf, var_nused, var_noff, var_nlen,
              arr_nbuf, arr_nused, arr_noff, arr_nlen,
              fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
              re_base, re_len, re_op, re_a, re_b, re_cls
            )
            if ra != OK { return ra }
          }
          nargs = nargs + 1u32
          if tk_kind[ps[0usize]] == TK_COMMA {
            ps[0usize] = ps[0usize] + 1usize
          } else {
            break
          }
        }
      }
      if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
      ps[0usize] = ps[0usize] + 1usize
      if bi != 0u32 {
        let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_CALL_BI, bi, nargs)
        return if e < 0i32 { e } else { OK }
      }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_CALL_USER, fid as u32, nargs)
      return if e < 0i32 { e } else { OK }
    }

    // Bare `length` without parens (POSIX awk allows `length` as `length($0)`)
    if bytes_eq_str(src, ioff, ilen, "length") && tk_kind[ps[0usize]] != TK_LBRACK {
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_CALL_BI, BI_LENGTH, 0u32)
      return if e < 0i32 { e } else { OK }
    }

    // Array element access arr[e1, e2, ...] (with optional postfix ++/--)
    if tk_kind[ps[0usize]] == TK_LBRACK {
      ps[0usize] = ps[0usize] + 1usize
      let mut na: [u32; 1] = [0u32]
      let rl: i32 = parse_expr_list(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
      )
      if rl != OK { return rl }
      let nargs: u32 = na[0usize]
      if tk_kind[ps[0usize]] != TK_RBRACK { return ERR_SYNTAX }
      ps[0usize] = ps[0usize] + 1usize
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      if tk_kind[ps[0usize]] == TK_INC || tk_kind[ps[0usize]] == TK_DEC {
        let flags: u32 = 2u32 | (if tk_kind[ps[0usize]] == TK_DEC { 1u32 } else { 0u32 })
        ps[0usize] = ps[0usize] + 1usize
        let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_ARR, aid as u32, (nargs << 2u32) | flags)
        return if e < 0i32 { e } else { OK }
      }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_LOAD_ARR, aid as u32, nargs)
      return if e < 0i32 { e } else { OK }
    }

    // Local or global variable (with optional postfix ++/--)
    let lslot: i32 = find_local_slot(ps, src, ioff, ilen, fn_param_cnt, fn_param_off, fn_param_len)
    if lslot >= 0i32 {
      if tk_kind[ps[0usize]] == TK_INC || tk_kind[ps[0usize]] == TK_DEC {
        let flags: u32 = 2u32 | (if tk_kind[ps[0usize]] == TK_DEC { 1u32 } else { 0u32 })
        ps[0usize] = ps[0usize] + 1usize
        let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_LOCAL, lslot as u32, flags)
        return if e < 0i32 { e } else { OK }
      }
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_LOAD_LOCAL, lslot as u32, 0u32)
      return if e < 0i32 { e } else { OK }
    }
    let mut vc: [usize; 1] = [ps[3usize]]
    let vid: i32 = intern_name(src, ioff, ilen, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut vc, MAX_VARS)
    if vid < 0i32 { return vid }
    ps[3usize] = vc[0usize]
    if tk_kind[ps[0usize]] == TK_INC || tk_kind[ps[0usize]] == TK_DEC {
      let flags: u32 = 2u32 | (if tk_kind[ps[0usize]] == TK_DEC { 1u32 } else { 0u32 })
      ps[0usize] = ps[0usize] + 1usize
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_INC_VAR, vid as u32, flags)
      return if e < 0i32 { e } else { OK }
    }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_LOAD_VAR, vid as u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  ERR_SYNTAX
}

fn parse_expr_list(
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  out_n: &mut [u32; 1]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  let mut nargs: u32 = 0u32
  while true {
    let r: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if r != OK { return r }
    nargs = nargs + 1u32
    if tk_kind[ps[0usize]] == TK_COMMA { ps[0usize] = ps[0usize] + 1usize } else { break }
  }
  out_n[0usize] = nargs
  OK
}

// Parse statement (with break/continue patch tracking for loops)
fn is_stmt_end(tk: u8) -> bool {
  tk == TK_NL || tk == TK_SEMI || tk == TK_RBRACE || tk == TK_EOF
}

fn parse_block(
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  brk_pcs: &mut [u32], brk_dep: &mut [u32], brk_cnt: &mut [usize; 1],
  cnt_pcs: &mut [u32], cnt_dep: &mut [u32], cnt_cnt: &mut [usize; 1]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  if tk_kind[ps[0usize]] != TK_LBRACE { return ERR_SYNTAX }
  ps[0usize] = ps[0usize] + 1usize
  p_skip_sep(ps, tk_kind)
  while ps[0usize] < ps[1usize] && tk_kind[ps[0usize]] != TK_RBRACE {
    let rc: i32 = parse_stmt(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
    )
    if rc != OK { return rc }
    p_skip_sep(ps, tk_kind)
  }
  if tk_kind[ps[0usize]] != TK_RBRACE { return ERR_SYNTAX }
  ps[0usize] = ps[0usize] + 1usize
  OK
}

fn patch_loop_jumps(
  code_a: &mut [u32],
  pcs: &mut [u32], dep: &mut [u32], cnt: &mut [usize; 1],
  target_depth: u32, target_pc: u32
) -> () {
  let mut w: usize = 0usize
  let n: usize = cnt[0usize]
  for i in 0usize..n {
    if dep[i] == target_depth {
      code_a[pcs[i] as usize] = target_pc
    } else {
      pcs[w] = pcs[i]
      dep[w] = dep[i]
      w = w + 1usize
    }
  }
  cnt[0usize] = w
}

fn parse_stmt(
  ps: &mut [usize], src: &[u8],
  tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32],
  const_str: &[u8],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &[u8], fn_noff: &[u32], fn_nlen: &[u32],
  fn_param_cnt: &[u32], fn_param_off: &[u32], fn_param_len: &[u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  brk_pcs: &mut [u32], brk_dep: &mut [u32], brk_cnt: &mut [usize; 1],
  cnt_pcs: &mut [u32], cnt_dep: &mut [u32], cnt_cnt: &mut [usize; 1]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  let tk: u8 = tk_kind[ps[0usize]]

  // Empty statement
  if tk == TK_SEMI || tk == TK_NL {
    ps[0usize] = ps[0usize] + 1usize
    return OK
  }

  // Block { ... }
  if tk == TK_LBRACE {
    ps[0usize] = ps[0usize] + 1usize
    p_skip_sep(ps, tk_kind)
    while ps[0usize] < ps[1usize] && tk_kind[ps[0usize]] != TK_RBRACE {
      let rc: i32 = parse_stmt(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls,
        brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
      )
      if rc != OK { return rc }
      p_skip_sep(ps, tk_kind)
    }
    if tk_kind[ps[0usize]] != TK_RBRACE { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    return OK
  }

  // if (cond) stmt [else stmt]
  if tk == TK_IF {
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] != TK_LPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let rc: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if rc != OK { return rc }
    if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    p_skip_nl(ps, tk_kind)
    let jf: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP_FALSE, 0u32, 0u32)
    if jf < 0i32 { return jf }
    let rt: i32 = parse_stmt(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
    )
    if rt != OK { return rt }
    // Optional else (may follow ; or newline)
    let saved: usize = ps[0usize]
    p_skip_sep(ps, tk_kind)
    if tk_kind[ps[0usize]] == TK_ELSE {
      ps[0usize] = ps[0usize] + 1usize
      p_skip_nl(ps, tk_kind)
      let jend: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, 0u32, 0u32)
      if jend < 0i32 { return jend }
      code_a[jf as usize] = ps[2usize] as u32
      let re: i32 = parse_stmt(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls,
        brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
      )
      if re != OK { return re }
      code_a[jend as usize] = ps[2usize] as u32
    } else {
      ps[0usize] = saved
      code_a[jf as usize] = ps[2usize] as u32
    }
    return OK
  }

  // while (cond) stmt
  if tk == TK_WHILE {
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] != TK_LPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let loop_start: u32 = ps[2usize] as u32
    let rc: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if rc != OK { return rc }
    if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    p_skip_nl(ps, tk_kind)
    let jf: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP_FALSE, 0u32, 0u32)
    if jf < 0i32 { return jf }
    ps[13usize] = ps[13usize] + 1usize
    let cur_d: u32 = ps[13usize] as u32
    let rb: i32 = parse_stmt(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
    )
    ps[13usize] = ps[13usize] - 1usize
    if rb != OK { return rb }
    let jb: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, loop_start, 0u32)
    if jb < 0i32 { return jb }
    let loop_end: u32 = ps[2usize] as u32
    code_a[jf as usize] = loop_end
    patch_loop_jumps(code_a, brk_pcs, brk_dep, brk_cnt, cur_d, loop_end)
    patch_loop_jumps(code_a, cnt_pcs, cnt_dep, cnt_cnt, cur_d, loop_start)
    return OK
  }

  // do stmt while (cond)
  if tk == TK_DO {
    ps[0usize] = ps[0usize] + 1usize
    p_skip_nl(ps, tk_kind)
    let loop_start: u32 = ps[2usize] as u32
    ps[13usize] = ps[13usize] + 1usize
    let cur_d: u32 = ps[13usize] as u32
    let rb: i32 = parse_stmt(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
    )
    ps[13usize] = ps[13usize] - 1usize
    if rb != OK { return rb }
    p_skip_sep(ps, tk_kind)
    if tk_kind[ps[0usize]] != TK_WHILE { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] != TK_LPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let cond_pc: u32 = ps[2usize] as u32
    let rc: i32 = parse_expr(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if rc != OK { return rc }
    if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let jt: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP_TRUE, loop_start, 0u32)
    if jt < 0i32 { return jt }
    let loop_end: u32 = ps[2usize] as u32
    patch_loop_jumps(code_a, brk_pcs, brk_dep, brk_cnt, cur_d, loop_end)
    patch_loop_jumps(code_a, cnt_pcs, cnt_dep, cnt_cnt, cur_d, cond_pc)
    return OK
  }

  // for (k in arr) stmt  OR  for (init; cond; post) stmt
  if tk == TK_FOR {
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] != TK_LPAREN { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let p0: usize = ps[0usize]

    // Detect `for (ident in ident)`
    if tk_kind[p0] == TK_IDENT && tk_kind[p0 + 1usize] == TK_IN && tk_kind[p0 + 2usize] == TK_IDENT && tk_kind[p0 + 3usize] == TK_RPAREN {
      let koff: usize = tk_off[p0] as usize
      let klen: usize = tk_len[p0] as usize
      let aoff: usize = tk_off[p0 + 2usize] as usize
      let alen: usize = tk_len[p0 + 2usize] as usize
      ps[0usize] = p0 + 4usize
      p_skip_nl(ps, tk_kind)
      let mut ac: [usize; 1] = [ps[4usize]]
      let aid: i32 = array_name(ps, src, aoff, alen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
      if aid < 0i32 { return aid }
      ps[4usize] = ac[0usize]
      if ps[11usize] >= MAX_FORIN_DEPTH { return ERR_CAPACITY }
      let fdep: u32 = ps[11usize] as u32
      ps[11usize] = ps[11usize] + 1usize
      let lslot: i32 = find_local_slot(ps, src, koff, klen, fn_param_cnt, fn_param_off, fn_param_len)
      let mut is_loc: u32 = 0u32
      let mut vslot: u32 = 0u32
      if lslot >= 0i32 {
        is_loc = 1u32; vslot = lslot as u32
      } else {
        let mut vc: [usize; 1] = [ps[3usize]]
        let vid: i32 = intern_name(src, koff, klen, var_nbuf, var_nused, 4096usize, var_noff, var_nlen, &mut vc, MAX_VARS)
        if vid < 0i32 { ps[11usize] = ps[11usize] - 1usize; return vid }
        ps[3usize] = vc[0usize]
        vslot = vid as u32
      }
      let ei: i32 = p_emit(ps, code_op, code_a, code_b, OP_FORIN_INIT, aid as u32, fdep)
      if ei < 0i32 { ps[11usize] = ps[11usize] - 1usize; return ei }
      let next_pc: u32 = ps[2usize] as u32
      let binfo: u32 = (is_loc << 16u32) | (fdep << 12u32) | vslot
      let en: i32 = p_emit(ps, code_op, code_a, code_b, OP_FORIN_NEXT, 0u32, binfo)
      if en < 0i32 { ps[11usize] = ps[11usize] - 1usize; return en }
      ps[13usize] = ps[13usize] + 1usize
      let cur_d: u32 = ps[13usize] as u32
      let rb: i32 = parse_stmt(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls,
        brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
      )
      ps[13usize] = ps[13usize] - 1usize
      ps[11usize] = ps[11usize] - 1usize
      if rb != OK { return rb }
      let jb: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, next_pc, 0u32)
      if jb < 0i32 { return jb }
      let end_pc: u32 = ps[2usize] as u32
      code_a[en as usize] = end_pc
      let ee: i32 = p_emit(ps, code_op, code_a, code_b, OP_FORIN_END, fdep, 0u32)
      if ee < 0i32 { return ee }
      patch_loop_jumps(code_a, brk_pcs, brk_dep, brk_cnt, cur_d, end_pc)
      patch_loop_jumps(code_a, cnt_pcs, cnt_dep, cnt_cnt, cur_d, next_pc)
      return OK
    }

    // Standard C-style for (init; cond; post) stmt (unified 3-clause loop)
    let mut cond_pc: u32 = 0u32
    let mut post_pc: u32 = 0u32
    let mut has_cond: bool = false
    let mut jf_idx: usize = 0usize
    let mut jbody_idx: usize = 0usize
    for part in 0usize..3usize {
      let end_tk: u8 = if part < 2usize { TK_SEMI } else { TK_RPAREN }
      if part == 1usize { cond_pc = ps[2usize] as u32 }
      if part == 2usize { post_pc = ps[2usize] as u32 }
      if tk_kind[ps[0usize]] != end_tk {
        let rc: i32 = parse_expr(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls
        )
        if rc != OK { return rc }
        if part == 1usize {
          has_cond = true
          let jf: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP_FALSE, 0u32, 0u32)
          if jf < 0i32 { return jf }
          jf_idx = jf as usize
        } else {
          let ep: i32 = p_emit(ps, code_op, code_a, code_b, OP_POP, 0u32, 0u32)
          if ep < 0i32 { return ep }
        }
      }
      if tk_kind[ps[0usize]] != end_tk { return ERR_SYNTAX }
      ps[0usize] = ps[0usize] + 1usize
      if part == 1usize {
        let jbody: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, 0u32, 0u32)
        if jbody < 0i32 { return jbody }
        jbody_idx = jbody as usize
      }
    }
    p_skip_nl(ps, tk_kind)
    let jcond: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, cond_pc, 0u32)
    if jcond < 0i32 { return jcond }
    code_a[jbody_idx] = ps[2usize] as u32
    ps[13usize] = ps[13usize] + 1usize
    let cur_d: u32 = ps[13usize] as u32
    let rb: i32 = parse_stmt(
      ps, src, tk_kind, tk_off, tk_len, const_str,
      code_op, code_a, code_b,
      var_nbuf, var_nused, var_noff, var_nlen,
      arr_nbuf, arr_nused, arr_noff, arr_nlen,
      fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      brk_pcs, brk_dep, brk_cnt, cnt_pcs, cnt_dep, cnt_cnt
    )
    ps[13usize] = ps[13usize] - 1usize
    if rb != OK { return rb }
    let jpost: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, post_pc, 0u32)
    if jpost < 0i32 { return jpost }
    let loop_end: u32 = ps[2usize] as u32
    if has_cond { code_a[jf_idx] = loop_end }
    patch_loop_jumps(code_a, brk_pcs, brk_dep, brk_cnt, cur_d, loop_end)
    patch_loop_jumps(code_a, cnt_pcs, cnt_dep, cnt_cnt, cur_d, post_pc)
    return OK
  }

  // break
  if tk == TK_BREAK {
    if ps[13usize] == 0usize { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let j: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, 0u32, 0u32)
    if j < 0i32 { return j }
    if brk_cnt[0usize] >= 256usize { return ERR_CAPACITY }
    brk_pcs[brk_cnt[0usize]] = j as u32
    brk_dep[brk_cnt[0usize]] = ps[13usize] as u32
    brk_cnt[0usize] = brk_cnt[0usize] + 1usize
    return OK
  }

  // continue
  if tk == TK_CONTINUE {
    if ps[13usize] == 0usize { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let j: i32 = p_emit(ps, code_op, code_a, code_b, OP_JMP, 0u32, 0u32)
    if j < 0i32 { return j }
    if cnt_cnt[0usize] >= 256usize { return ERR_CAPACITY }
    cnt_pcs[cnt_cnt[0usize]] = j as u32
    cnt_dep[cnt_cnt[0usize]] = ps[13usize] as u32
    cnt_cnt[0usize] = cnt_cnt[0usize] + 1usize
    return OK
  }

  // next skips one record. nextfile skips the rest of this input.
  if tk == TK_NEXT || tk == TK_NEXTFILE {
    ps[0usize] = ps[0usize] + 1usize
    let step = if tk == TK_NEXT { OP_NEXT } else { OP_NEXTFILE }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, step, 0u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // exit [expr]
  // exit [expr] / return [expr]
  if tk == TK_EXIT || tk == TK_RETURN {
    if tk == TK_RETURN && ps[10usize] == 0usize { return ERR_SYNTAX }
    ps[0usize] = ps[0usize] + 1usize
    let mut has_v: u32 = 0u32
    if !is_stmt_end(tk_kind[ps[0usize]]) {
      has_v = 1u32
      let r: i32 = parse_expr(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls
      )
      if r != OK { return r }
    }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, if (tk == TK_EXIT) { OP_EXIT } else { OP_RET }, has_v, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // delete arr[idx...] OR delete arr
  if tk == TK_DELETE {
    ps[0usize] = ps[0usize] + 1usize
    if tk_kind[ps[0usize]] != TK_IDENT { return ERR_SYNTAX }
    let aoff: usize = tk_off[ps[0usize]] as usize
    let alen: usize = tk_len[ps[0usize]] as usize
    ps[0usize] = ps[0usize] + 1usize
    let mut ac: [usize; 1] = [ps[4usize]]
    let aid: i32 = array_name(ps, src, aoff, alen, fn_param_cnt, fn_param_off, fn_param_len,
        arr_nbuf, arr_nused, arr_noff, arr_nlen, &mut ac)
    if aid < 0i32 { return aid }
    ps[4usize] = ac[0usize]
    if tk_kind[ps[0usize]] == TK_LBRACK {
      ps[0usize] = ps[0usize] + 1usize
      let mut na: [u32; 1] = [0u32]
      let rl: i32 = parse_expr_list(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
      )
      if rl != OK { return rl }
      if tk_kind[ps[0usize]] != TK_RBRACK { return ERR_SYNTAX }
      ps[0usize] = ps[0usize] + 1usize
      let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_DEL_ARR, aid as u32, na[0usize])
      return if e < 0i32 { e } else { OK }
    }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, OP_DEL_ARR_ALL, aid as u32, 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // print / printf [e1, e2, ...]
  if tk == TK_PRINT || tk == TK_PRINTF {
    ps[0usize] = ps[0usize] + 1usize
    let mut na: [u32; 1] = [0u32]
    if tk == TK_PRINTF || !is_stmt_end(tk_kind[ps[0usize]]) {
      let rl: i32 = parse_expr_list(
        ps, src, tk_kind, tk_off, tk_len, const_str,
        code_op, code_a, code_b,
        var_nbuf, var_nused, var_noff, var_nlen,
        arr_nbuf, arr_nused, arr_noff, arr_nlen,
        fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
        re_base, re_len, re_op, re_a, re_b, re_cls, &mut na
      )
      if rl != OK { return rl }
    }
    if tk == TK_PRINTF && na[0usize] == 0u32 { return ERR_SYNTAX }
    let e: i32 = p_emit(ps, code_op, code_a, code_b, if (tk == TK_PRINT) { OP_PRINT } else { OP_PRINTF }, na[0usize], 0u32)
    return if e < 0i32 { e } else { OK }
  }

  // Expression statement
  let r: i32 = parse_expr(
    ps, src, tk_kind, tk_off, tk_len, const_str,
    code_op, code_a, code_b,
    var_nbuf, var_nused, var_noff, var_nlen,
    arr_nbuf, arr_nused, arr_noff, arr_nlen,
    fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
    re_base, re_len, re_op, re_a, re_b, re_cls
  )
  if r != OK { return r }
  let ep: i32 = p_emit(ps, code_op, code_a, code_b, OP_POP, 0u32, 0u32)
  if ep < 0i32 { ep } else { OK }
}

// Compile full AWK program (pre-scans user functions, then compiles BEGIN, END, rules, functions)
fn compile_awk_program(
  src: &[u8], slen: usize,
  ps: &mut [usize],
  const_str: &mut [u8], cs_len: &mut [usize; 1],
  num_pool: &mut [f64], np_len: &mut [usize; 1],
  code_op: &mut [u8], code_a: &mut [u32], code_b: &mut [u32],
  var_nbuf: &mut [u8], var_nused: &mut [usize; 1], var_noff: &mut [u32], var_nlen: &mut [u32],
  arr_nbuf: &mut [u8], arr_nused: &mut [usize; 1], arr_noff: &mut [u32], arr_nlen: &mut [u32],
  fn_nbuf: &mut [u8], fn_nused: &mut [usize; 1], fn_noff: &mut [u32], fn_nlen: &mut [u32],
  fn_entry_pc: &mut [u32], fn_param_cnt: &mut [u32], fn_param_off: &mut [u32], fn_param_len: &mut [u32],
  begin_pcs: &mut [u32], end_pcs: &mut [u32],
  rule_kind: &mut [u8], rule_p1_pc: &mut [u32], rule_p2_pc: &mut [u32], rule_act_pc: &mut [u32],
  re_base: &mut [u32], re_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8]
) -> i32 {
  if ps.len() < 18usize { return ERR_CAPACITY }
  for i in 0usize..(PS_ARRAY_MASK + MAX_FUNCS) { ps[i] = 0usize }
  cs_len[0usize] = 0usize
  np_len[0usize] = 0usize
  var_nused[0usize] = 0usize
  arr_nused[0usize] = 0usize
  fn_nused[0usize] = 0usize
  init_builtin_vars(var_nbuf, var_nused, var_noff, var_nlen, ps)

  region cr {
    let mut tk_kind = alloc<u8>(MAX_TOKENS) in cr
    let mut tk_off = alloc<u32>(MAX_TOKENS) in cr
    let mut tk_len = alloc<u32>(MAX_TOKENS) in cr
    let mut ntok_arr: [usize; 1] = [0usize]
    let lrc: i32 = lex_awk(src, slen, tk_kind, tk_off, tk_len, const_str, cs_len, num_pool, np_len, &mut ntok_arr)
    if lrc != OK { return lrc }
    let ntok: usize = ntok_arr[0usize]
    ps[1usize] = ntok

    // Pre-scan `function name(p1, p2, ...)` headers so forward/recursive calls resolve
    let mut ti: usize = 0usize
    let mut fcnt: [usize; 1] = [0usize]
    ps[16usize] = 0
    while ti < ntok {
      if tk_kind[ti] == TK_IDENT && bytes_eq_str(src, tk_off[ti] as usize, tk_len[ti] as usize, "RS") {
        ps[16usize] = 1
      }
      if tk_kind[ti] == TK_FUNCTION {
        if ti + 2usize >= ntok || tk_kind[ti + 1usize] != TK_IDENT || tk_kind[ti + 2usize] != TK_LPAREN {
          return ERR_SYNTAX
        }
        let foff: usize = tk_off[ti + 1usize] as usize
        let flen: usize = tk_len[ti + 1usize] as usize
        let fid: i32 = intern_name(src, foff, flen, fn_nbuf, fn_nused, 2048usize, fn_noff, fn_nlen, &mut fcnt, MAX_FUNCS)
        if fid < 0i32 { return fid }
        let fu: usize = fid as usize
        let mut pi: usize = ti + 3usize
        let mut pcnt: u32 = 0u32
        while pi < ntok && tk_kind[pi] != TK_RPAREN {
          if tk_kind[pi] != TK_IDENT { return ERR_SYNTAX }
          if (pcnt as usize) >= MAX_PARAMS { return ERR_CAPACITY }
          fn_param_off[fu * MAX_PARAMS + (pcnt as usize)] = tk_off[pi]
          fn_param_len[fu * MAX_PARAMS + (pcnt as usize)] = tk_len[pi]
          pcnt = pcnt + 1u32
          pi = pi + 1usize
          if pi < ntok && tk_kind[pi] == TK_COMMA { pi = pi + 1usize }
        }
        if pi >= ntok || tk_kind[pi] != TK_RPAREN { return ERR_SYNTAX }
        fn_param_cnt[fu] = pcnt
        ti = pi + 1usize
        continue
      }
      ti = ti + 1usize
    }
    ps[5usize] = fcnt[0usize]

    let mut brk_pcs = alloc<u32>(256usize) in cr
    let mut brk_dep = alloc<u32>(256usize) in cr
    let mut brk_cnt: [usize; 1] = [0usize]
    let mut cnt_pcs = alloc<u32>(256usize) in cr
    let mut cnt_dep = alloc<u32>(256usize) in cr
    let mut cnt_cnt: [usize; 1] = [0usize]

    // Parse top-level items
    p_skip_sep(ps, tk_kind)
    while ps[0usize] < ntok && tk_kind[ps[0usize]] != TK_EOF {
      let tk: u8 = tk_kind[ps[0usize]]

      if tk == TK_FUNCTION {
        ps[0usize] = ps[0usize] + 1usize
        let foff: usize = tk_off[ps[0usize]] as usize
        let flen: usize = tk_len[ps[0usize]] as usize
        let fid: i32 = find_name(src, foff, flen, fn_nbuf, fn_noff, fn_nlen, ps[5usize])
        if fid < 0i32 { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        // Skip (...)
        if tk_kind[ps[0usize]] != TK_LPAREN { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        while ps[0usize] < ntok && tk_kind[ps[0usize]] != TK_RPAREN { ps[0usize] = ps[0usize] + 1usize }
        if tk_kind[ps[0usize]] != TK_RPAREN { return ERR_SYNTAX }
        ps[0usize] = ps[0usize] + 1usize
        p_skip_nl(ps, tk_kind)
        fn_entry_pc[fid as usize] = ps[2usize] as u32
        ps[10usize] = (fid as usize) + 1usize
        let rb: i32 = parse_block(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls,
          brk_pcs, brk_dep, &mut brk_cnt, cnt_pcs, cnt_dep, &mut cnt_cnt
        )
        ps[10usize] = 0usize
        if rb != OK { return rb }
        let er: i32 = p_emit(ps, code_op, code_a, code_b, OP_RET, 0u32, 0u32)
        if er < 0i32 { return er }
        p_skip_sep(ps, tk_kind)
        continue
      }

      if tk == TK_BEGIN {
        ps[0usize] = ps[0usize] + 1usize
        p_skip_nl(ps, tk_kind)
        if ps[14usize] >= 32usize { return ERR_CAPACITY }
        begin_pcs[ps[14usize]] = ps[2usize] as u32
        ps[14usize] = ps[14usize] + 1usize
        let rb: i32 = parse_block(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls,
          brk_pcs, brk_dep, &mut brk_cnt, cnt_pcs, cnt_dep, &mut cnt_cnt
        )
        if rb != OK { return rb }
        let eh: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
        if eh < 0i32 { return eh }
        p_skip_sep(ps, tk_kind)
        continue
      }

      if tk == TK_END {
        ps[0usize] = ps[0usize] + 1usize
        p_skip_nl(ps, tk_kind)
        if ps[15usize] >= 32usize { return ERR_CAPACITY }
        end_pcs[ps[15usize]] = ps[2usize] as u32
        ps[15usize] = ps[15usize] + 1usize
        let rb: i32 = parse_block(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls,
          brk_pcs, brk_dep, &mut brk_cnt, cnt_pcs, cnt_dep, &mut cnt_cnt
        )
        if rb != OK { return rb }
        let eh: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
        if eh < 0i32 { return eh }
        p_skip_sep(ps, tk_kind)
        continue
      }

      // Pattern-action rule
      let rid: usize = ps[6usize]
      if rid >= MAX_RULES { return ERR_CAPACITY }
      if tk == TK_LBRACE {
        // Unconditional action { ... }
        rule_kind[rid] = RULE_UNCOND
        rule_p1_pc[rid] = 0u32
        rule_p2_pc[rid] = 0u32
        rule_act_pc[rid] = ps[2usize] as u32
        let rb: i32 = parse_block(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls,
          brk_pcs, brk_dep, &mut brk_cnt, cnt_pcs, cnt_dep, &mut cnt_cnt
        )
        if rb != OK { return rb }
        let eh: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
        if eh < 0i32 { return eh }
      } else {
        // Pattern expr [, pattern2] [{ action }]
        rule_p1_pc[rid] = ps[2usize] as u32
        let r1: i32 = parse_expr(
          ps, src, tk_kind, tk_off, tk_len, const_str,
          code_op, code_a, code_b,
          var_nbuf, var_nused, var_noff, var_nlen,
          arr_nbuf, arr_nused, arr_noff, arr_nlen,
          fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
          re_base, re_len, re_op, re_a, re_b, re_cls
        )
        if r1 != OK { return r1 }
        let eh1: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
        if eh1 < 0i32 { return eh1 }
        if tk_kind[ps[0usize]] == TK_COMMA {
          ps[0usize] = ps[0usize] + 1usize
          p_skip_nl(ps, tk_kind)
          rule_kind[rid] = RULE_RANGE
          rule_p2_pc[rid] = ps[2usize] as u32
          let r2: i32 = parse_expr(
            ps, src, tk_kind, tk_off, tk_len, const_str,
            code_op, code_a, code_b,
            var_nbuf, var_nused, var_noff, var_nlen,
            arr_nbuf, arr_nused, arr_noff, arr_nlen,
            fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
            re_base, re_len, re_op, re_a, re_b, re_cls
          )
          if r2 != OK { return r2 }
          let eh2: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
          if eh2 < 0i32 { return eh2 }
        } else {
          rule_kind[rid] = RULE_EXPR
          rule_p2_pc[rid] = 0u32
        }
        rule_act_pc[rid] = ps[2usize] as u32
        if tk_kind[ps[0usize]] == TK_LBRACE {
          let rb: i32 = parse_block(
            ps, src, tk_kind, tk_off, tk_len, const_str,
            code_op, code_a, code_b,
            var_nbuf, var_nused, var_noff, var_nlen,
            arr_nbuf, arr_nused, arr_noff, arr_nlen,
            fn_nbuf, fn_noff, fn_nlen, fn_param_cnt, fn_param_off, fn_param_len,
            re_base, re_len, re_op, re_a, re_b, re_cls,
            brk_pcs, brk_dep, &mut brk_cnt, cnt_pcs, cnt_dep, &mut cnt_cnt
          )
          if rb != OK { return rb }
        } else {
          // Default action: { print $0 }
          let ep: i32 = p_emit(ps, code_op, code_a, code_b, OP_PRINT, 0u32, 0u32)
          if ep < 0i32 { return ep }
        }
        let eh3: i32 = p_emit(ps, code_op, code_a, code_b, OP_HALT, 0u32, 0u32)
        if eh3 < 0i32 { return eh3 }
      }
      ps[6usize] = rid + 1usize
      p_skip_sep(ps, tk_kind)
    }
    return resolve_arguments(ps, src, tk_off, tk_len, code_op, code_a, code_b,
      fn_param_cnt, fn_param_off, fn_param_len,
      arr_nbuf, arr_nused, arr_noff, arr_nlen, var_nbuf, var_nused, var_noff, var_nlen)
  }
}

// ============================================================================
// 6. VM Helpers: String Banks, Coercion, Field Splitting, Hash Arrays, sprintf
// ============================================================================

// Copy bytes from any of the 4 string banks into dst[doff..]
fn copy_from_bank(
  dst: &mut [u8], doff: usize,
  bank: u8, soff: usize, slen: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> usize {
  if bank == SB_CONST { return copy_bytes(dst, doff, const_str, soff, slen) }
  if bank == SB_INPUT { return copy_bytes(dst, doff, inp_buf, soff, slen) }
  if bank == SB_TMP { return copy_bytes(dst, doff, tmp_str, soff, slen) }
  copy_bytes(dst, doff, perm_str, soff, slen)
}

// Copy from any bank into tmp_str without aliasing tmp_str
fn copy_to_tmp(
  tmp_str: &mut [u8], doff: usize,
  bank: u8, soff: usize, slen: usize,
  const_str: &[u8], inp_buf: &[u8], perm_str: &[u8]
) -> usize {
  if bank == SB_CONST { return copy_bytes(tmp_str, doff, const_str, soff, slen) }
  if bank == SB_INPUT { return copy_bytes(tmp_str, doff, inp_buf, soff, slen) }
  if bank == SB_PERM { return copy_bytes(tmp_str, doff, perm_str, soff, slen) }
  for i in 0usize..slen { tmp_str[doff + i] = tmp_str[soff + i] }
  doff + slen
}

// Copy from any bank into perm_str without aliasing perm_str
fn copy_to_perm(
  perm_str: &mut [u8], doff: usize,
  bank: u8, soff: usize, slen: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8]
) -> usize {
  if bank == SB_CONST { return copy_bytes(perm_str, doff, const_str, soff, slen) }
  if bank == SB_INPUT { return copy_bytes(perm_str, doff, inp_buf, soff, slen) }
  if bank == SB_TMP { return copy_bytes(perm_str, doff, tmp_str, soff, slen) }
  for i in 0usize..slen { perm_str[doff + i] = perm_str[soff + i] }
  doff + slen
}

fn bank_byte(
  bank: u8, idx: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> u8 {
  if bank == SB_CONST { return const_str[idx] }
  if bank == SB_INPUT { return inp_buf[idx] }
  if bank == SB_TMP { return tmp_str[idx] }
  perm_str[idx]
}

fn bank_eq(
  b1: u8, o1: usize, l1: usize,
  b2: u8, o2: usize, l2: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> bool {
  if l1 != l2 { return false }
  if b1 == SB_PERM && b2 == SB_TMP {
    for i in 0usize..l1 {
      if perm_str[o1 + i] != tmp_str[o2 + i] { return false }
    }
    return true
  }
  if b1 == SB_PERM && b2 == SB_PERM {
    for i in 0usize..l1 {
      if perm_str[o1 + i] != perm_str[o2 + i] { return false }
    }
    return true
  }
  for i in 0usize..l1 {
    if bank_byte(b1, o1 + i, const_str, inp_buf, tmp_str, perm_str) !=
       bank_byte(b2, o2 + i, const_str, inp_buf, tmp_str, perm_str) {
      return false
    }
  }
  true
}

fn bank_cmp(
  b1: u8, o1: usize, l1: usize,
  b2: u8, o2: usize, l2: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> i32 {
  let mn: usize = if l1 < l2 { l1 } else { l2 }
  for i in 0usize..mn {
    let c1: u8 = bank_byte(b1, o1 + i, const_str, inp_buf, tmp_str, perm_str)
    let c2: u8 = bank_byte(b2, o2 + i, const_str, inp_buf, tmp_str, perm_str)
    if c1 < c2 { return -1i32 }
    if c1 > c2 { return 1i32 }
  }
  if l1 < l2 { return -1i32 }
  if l1 > l2 { return 1i32 }
  0i32
}

fn bank_fnv(
  h0: u64, bank: u8, off: usize, len: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> u64 {
  if bank == SB_CONST { return fnv_slice(h0, const_str, off, len) }
  if bank == SB_INPUT { return fnv_slice(h0, inp_buf, off, len) }
  if bank == SB_TMP { return fnv_slice(h0, tmp_str, off, len) }
  fnv_slice(h0, perm_str, off, len)
}

fn val_to_num(
  tag: u8, num: f64, bank: u8, off: usize, len: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> f64 {
  if tag == V_NUM || tag == V_NUMSTR { return num }
  if tag == V_UNINIT { return 0.0f64 }
  if bank == SB_CONST { return awk_str_to_f64(const_str, off, len) }
  if bank == SB_INPUT { return awk_str_to_f64(inp_buf, off, len) }
  if bank == SB_TMP { return awk_str_to_f64(tmp_str, off, len) }
  awk_str_to_f64(perm_str, off, len)
}

fn stack_truth(
  i: usize, st_tag: &[u8], st_num: &[f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> bool {
  let tag = st_tag[i]
  let len = st_len[i] as usize
  if tag == V_UNINIT { return false }
  if tag == V_NUM || tag == V_NUMSTR { return st_num[i] != 0.0f64 }
  if tag == V_FIELD_RAW {
    let mut field_tag: [u8; 1] = [V_STR]
    let mut value: [f64; 1] = [0.0f64]
    tag_field_val(st_bank[i], st_off[i] as usize, len, const_str, inp_buf, tmp_str, perm_str, &mut field_tag, &mut value)
    if field_tag[0usize] == V_NUMSTR { return value[0usize] != 0.0f64 }
  }
  len > 0usize
}

// Convert a value to string slice (returning bank, off, len in out_s[0..3])
// Formats V_NUM into tmp_str if needed.
fn val_to_str(
  tag: u8, num: f64, bank: u8, off: usize, len: usize,
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
  out_bank: &mut [u8; 1], out_off: &mut [usize; 1], out_len: &mut [usize; 1]
) -> i32 {
  if tmp_len.len() < 1usize || out_bank.len() < 1usize || out_off.len() < 1usize || out_len.len() < 1usize {
    return ERR_CAPACITY
  }
  if tag == V_STR || tag == V_NUMSTR || tag == V_FIELD_RAW {
    out_bank[0usize] = bank
    out_off[0usize] = off
    out_len[0usize] = len
    return OK
  }
  if tag == V_UNINIT {
    out_bank[0usize] = SB_TMP
    out_off[0usize] = 0usize
    out_len[0usize] = 0usize
    return OK
  }
  let p: usize = tmp_len[0usize]
  if p + 64usize > MAX_TMP_STR { return ERR_CAPACITY }
  let n: usize = fmt_f64_awk(tmp_str, p, num)
  tmp_len[0usize] = p + n
  out_bank[0usize] = SB_TMP
  out_off[0usize] = p
  out_len[0usize] = n
  OK
}

// A value can temporarily point at a literal, an empty string or a loop
// key. Only its own slot is writable. Moving the view never moves the slot.
struct StringSlot {
  offset: u32,
  capacity: u32,
}

// Every interpreter must use the same rule, including the fast one
// when it hands a live stack back to the full interpreter. An immediate
// reader can borrow bytes. A value that may escape gets its own snapshot.
fn load_variable(vid: usize, sp: usize, next: u8, operand: u32,
    var_tag: &[u8], var_num: &[f64], var_bank: &[u8], var_off: &[u32], var_len: &[u32],
    slots: &[StringSlot], perm_str: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
    st_tag: &mut [u8], st_num: &mut [f64], st_bank: &mut [u8],
    st_off: &mut [u32], st_len: &mut [u32]) -> i32 {
  if tmp_len.len() < 1usize ||
     vid >= var_tag.len() || vid >= var_num.len() || vid >= var_bank.len() ||
     vid >= var_off.len() || vid >= var_len.len() || vid >= slots.len() ||
     sp >= st_tag.len() || sp >= st_num.len() || sp >= st_bank.len() ||
     sp >= st_off.len() || sp >= st_len.len() {
    return ERR_CAPACITY
  }
  let vt: u8 = var_tag[vid]
  let vn: f64 = var_num[vid]
  let vb: u8 = var_bank[vid]
  let vo: u32 = var_off[vid]
  let vl: u32 = var_len[vid]
  st_tag[sp] = vt
  st_num[sp] = vn
  st_bank[sp] = vb
  st_off[sp] = vo
  st_len[sp] = vl
  let s_cap: u32 = slots[vid].capacity
  let s_off: u32 = slots[vid].offset
  if vb != SB_PERM || vl == 0 || s_cap == 0 || vo != s_off || vt == V_NUM { return OK }
  if next == OP_PRINT || next == OP_PRINTF || next == OP_POP || next == OP_HALT ||
      next == OP_CONCAT || (next == OP_CALL_BI && operand == BI_LENGTH) { return OK }
  let start = tmp_len[0usize]
  let size = vl as usize
  if start > tmp_str.len() || size > tmp_str.len() - start { return ERR_CAPACITY }
  tmp_len[0usize] = copy_bytes(tmp_str, start, perm_str, vo as usize, size)
  st_bank[sp] = SB_TMP
  st_off[sp] = start as u32
  OK
}

fn save_string(vid: usize, bank: u8, off: usize, len: usize,
    const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &mut [u8],
    perm_len: &mut [usize; 1], var_bank: &mut [u8], var_off: &mut [u32],
    var_len: &mut [u32], slots: &mut [StringSlot]) -> i32 {
  if perm_len.len() < 1usize || vid >= var_bank.len() || vid >= var_off.len() || vid >= var_len.len() || vid >= slots.len() {
    return ERR_CAPACITY
  }
  if len == 0 || bank == SB_CONST {
    var_bank[vid] = SB_CONST
    var_off[vid] = if len == 0 { 0u32 } else { off as u32 }
    var_len[vid] = len as u32
    return OK
  }
  let mut dst = slots[vid].offset as usize
  let old = slots[vid].capacity as usize
  if len > old {
    let mut width = if old < 32 { 64usize } else { old * 2 }
    if len > width { width = len }
    dst = perm_len[0]
    if width > perm_str.len() - dst { width = len }
    if width > perm_str.len() - dst { return ERR_CAPACITY }
    slots[vid] = StringSlot(dst as u32, width as u32)
    perm_len[0] = dst + width
  }
  let _copied = copy_to_perm(perm_str, dst, bank, off, len, const_str, inp_buf, tmp_str)
  var_bank[vid] = SB_PERM
  var_off[vid] = dst as u32
  var_len[vid] = len as u32
  OK
}

fn persist_str(
  bank: u8, off: usize, len: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  out_bank: &mut [u8; 1], out_off: &mut [usize; 1]
) -> i32 {
  if perm_len.len() < 1usize || out_bank.len() < 1usize || out_off.len() < 1usize {
    return ERR_CAPACITY
  }
  if bank == SB_CONST || bank == SB_PERM || len == 0usize {
    out_bank[0usize] = if len == 0usize { SB_PERM } else { bank }
    out_off[0usize] = if len == 0usize { 0usize } else { off }
    return OK
  }
  let p: usize = perm_len[0usize]
  if p + len > MAX_PERM_STR { return ERR_CAPACITY }
  if bank == SB_INPUT {
    let _e: usize = copy_bytes(perm_str, p, inp_buf, off, len)
  } else {
    let _e: usize = copy_bytes(perm_str, p, tmp_str, off, len)
  }
  perm_len[0usize] = p + len
  out_bank[0usize] = SB_PERM
  out_off[0usize] = p
  OK
}

// POSIX AWK comparison: numeric if both are numeric (V_NUM, V_NUMSTR, or V_UNINIT with num)
fn awk_compare(
  t1_in: u8, n1_in: f64, b1: u8, o1: usize, l1: usize,
  t2_in: u8, n2_in: f64, b2: u8, o2: usize, l2: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8]
) -> i32 {
  let mut t1: u8 = t1_in
  let mut n1: f64 = n1_in
  let mut t2: u8 = t2_in
  let mut n2: f64 = n2_in
  if t1 == V_FIELD_RAW {
    let mut ot1: [u8; 1] = [V_STR]; let mut on1: [f64; 1] = [0.0f64]
    tag_field_val(b1, o1, l1, const_str, inp_buf, tmp_str, perm_str, &mut ot1, &mut on1)
    t1 = ot1[0usize]; n1 = on1[0usize]
  }
  if t2 == V_FIELD_RAW {
    let mut ot2: [u8; 1] = [V_STR]; let mut on2: [f64; 1] = [0.0f64]
    tag_field_val(b2, o2, l2, const_str, inp_buf, tmp_str, perm_str, &mut ot2, &mut on2)
    t2 = ot2[0usize]; n2 = on2[0usize]
  }
  let num1: bool = (t1 == V_NUM || t1 == V_NUMSTR)
  let num2: bool = (t2 == V_NUM || t2 == V_NUMSTR)
  let both_num: bool = (num1 && num2) || (t1 == V_UNINIT && num2) || (num1 && t2 == V_UNINIT) || (t1 == V_UNINIT && t2 == V_UNINIT)
  if both_num {
    let a: f64 = if t1 == V_UNINIT { 0.0f64 } else { n1 }
    let b: f64 = if t2 == V_UNINIT { 0.0f64 } else { n2 }
    if a < b { return -1i32 }
    if a > b { return 1i32 }
    return 0i32
  }
  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let mut sb2: [u8; 1] = [0u8]; let mut so2: [usize; 1] = [0usize]; let mut sl2: [usize; 1] = [0usize]
  let _r1: i32 = val_to_str(t1, n1, b1, o1, l1, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
  let _r2: i32 = val_to_str(t2, n2, b2, o2, l2, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
  bank_cmp(sb1[0usize], so1[0usize], sl1[0usize], sb2[0usize], so2[0usize], sl2[0usize], const_str, inp_buf, tmp_str, perm_str)
}

// Make a field value (tagging V_NUMSTR if it looks like a number)
fn tag_field_val(
  bank: u8, off: usize, len: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8],
  out_tag: &mut [u8; 1], out_num: &mut [f64; 1]
) -> () {
  let is_n: bool = if bank == SB_CONST { is_awk_numeric_str(const_str, off, len) }
    else if bank == SB_INPUT { is_awk_numeric_str(inp_buf, off, len) }
    else if bank == SB_TMP { is_awk_numeric_str(tmp_str, off, len) }
    else { is_awk_numeric_str(perm_str, off, len) }
  if is_n {
    out_tag[0usize] = V_NUMSTR
    out_num[0usize] = if bank == SB_CONST { awk_str_to_f64(const_str, off, len) }
      else if bank == SB_INPUT { awk_str_to_f64(inp_buf, off, len) }
      else if bank == SB_TMP { awk_str_to_f64(tmp_str, off, len) }
      else { awk_str_to_f64(perm_str, off, len) }
  } else {
    out_tag[0usize] = V_STR
    out_num[0usize] = 0.0f64
  }
}

// Split line[loff..loff+llen] (in bank lbank) using FS (fs_bank, fs_off, fs_len)
// into fld_tag/fld_num/fld_bank/fld_off/fld_len[1..=nf]. Returns NF or negative error.
fn split_fields_impl(
  lbank: u8, loff: usize, llen: usize,
  fs_bank: u8, fs_off: usize, fs_len: usize, paragraph: bool,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> i32 {
  let fld_cap: usize = fld_tag.len()
  if fld_num.len() < fld_cap || fld_bank.len() < fld_cap ||
     fld_off.len() < fld_cap || fld_len.len() < fld_cap || gen_ctr.len() < 1usize {
    return ERR_CAPACITY
  }
  if lbank == SB_INPUT && (loff > inp_buf.len() || llen > inp_buf.len() - loff) {
    return ERR_CAPACITY
  }
  let mut nf: usize = 0usize
  let mut ot: [u8; 1] = [V_STR]
  let mut on: [f64; 1] = [0.0f64]
  if ot.len() < 1usize || on.len() < 1usize { return ERR_CAPACITY }

  // Case 1: Default FS == " " (skip leading/trailing [ \t\n], split on runs of [ \t\n]+)
  if fs_len == 1usize && bank_byte(fs_bank, fs_off, const_str, inp_buf, tmp_str, perm_str) == 32u8 {
    if lbank == SB_INPUT {
      let mut i: usize = 0usize
      while i < llen {
        while i < llen {
          let c: u8 = inp_buf[loff + i]
          if c == 32u8 || c == 9u8 || c == 10u8 { i = i + 1usize } else { break }
        }
        if i >= llen { break }
        let st: usize = i
        while i + 4usize <= llen {
          let w: u32 = load_le32(inp_buf, loff + i)
          let xs: u32 = w ^ 538976288u32 // 0x20202020
          let xt: u32 = w ^ 151587081u32 // 0x09090909
          let xn = w ^ 168430090u32 // 0x0a0a0a0a
          if (((wrapping_sub(xs, 16843009u32) & (!xs)) | (wrapping_sub(xt, 16843009u32) & (!xt)) | (wrapping_sub(xn, 16843009u32) & (!xn))) & 2155905152u32) != 0u32 {
            break
          }
          i = i + 4usize
        }
        while i < llen {
          let c: u8 = inp_buf[loff + i]
          if c == 32u8 || c == 9u8 || c == 10u8 { break }
          i = i + 1usize
        }
        nf = nf + 1usize
        if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
        fld_bank[nf] = SB_INPUT
        fld_off[nf] = (loff + st) as u32
        fld_len[nf] = (i - st) as u32
        fld_tag[nf] = V_FIELD_RAW
        fld_num[nf] = 0.0f64
      }
      return nf as i32
    }
    let mut i: usize = 0usize
    while i < llen {
      while i < llen {
        let c: u8 = bank_byte(lbank, loff + i, const_str, inp_buf, tmp_str, perm_str)
        if c == 32u8 || c == 9u8 || c == 10u8 { i = i + 1usize } else { break }
      }
      if i >= llen { break }
      let st: usize = i
      while i < llen {
        let c: u8 = bank_byte(lbank, loff + i, const_str, inp_buf, tmp_str, perm_str)
        if c == 32u8 || c == 9u8 || c == 10u8 { break }
        i = i + 1usize
      }
      nf = nf + 1usize
      if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
      fld_bank[nf] = lbank
      fld_off[nf] = (loff + st) as u32
      fld_len[nf] = (i - st) as u32
      fld_tag[nf] = V_FIELD_RAW
      fld_num[nf] = 0.0f64
    }
    return nf as i32
  }

  // Case 2: Single non-space char FS
  if fs_len == 1usize {
    if llen == 0usize { return 0i32 }
    let sep: u8 = bank_byte(fs_bank, fs_off, const_str, inp_buf, tmp_str, perm_str)
    let mut st: usize = 0usize
    let mut i: usize = 0usize
    while i <= llen {
      let at_end: bool = (i == llen)
      let is_sep: bool = if at_end { true } else {
        let ch = bank_byte(lbank, loff + i, const_str, inp_buf, tmp_str, perm_str)
        ch == sep || (paragraph && ch == '\n')
      }
      if is_sep {
        nf = nf + 1usize
        if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
        fld_bank[nf] = lbank
        fld_off[nf] = (loff + st) as u32
        fld_len[nf] = (i - st) as u32
        tag_field_val(lbank, loff + st, i - st, const_str, inp_buf, tmp_str, perm_str, &mut ot, &mut on)
        fld_tag[nf] = ot[0usize]; fld_num[nf] = on[0usize]
        st = i + 1usize
      }
      i = i + 1usize
    }
    return nf as i32
  }

  // Case 3: Empty FS "" -> split into individual characters
  if fs_len == 0usize {
    for i in 0usize..llen {
      nf = nf + 1usize
      if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
      fld_bank[nf] = lbank
      fld_off[nf] = (loff + i) as u32
      fld_len[nf] = 1u32
      tag_field_val(lbank, loff + i, 1usize, const_str, inp_buf, tmp_str, perm_str, &mut ot, &mut on)
      fld_tag[nf] = ot[0usize]; fld_num[nf] = on[0usize]
    }
    return nf as i32
  }

  // Case 4: Multi-char FS -> Thompson NFA regex!
  if llen == 0usize { return 0i32 }
  region rr {
    let mut pat_tmp = alloc<u8>(fs_len + 1usize) in rr
    let _cp: usize = copy_from_bank(pat_tmp, 0usize, fs_bank, fs_off, fs_len, const_str, inp_buf, tmp_str, perm_str)
    let mut rlen: [usize; 1] = [0usize]
    let mut ccnt: [usize; 1] = [MAX_RE_CLASSES - 16usize]
    let dyn_base: usize = MAX_RE_INSTS - 1024usize
    let rc: i32 = re_compile_pattern(pat_tmp, 0usize, fs_len, re_op, re_a, re_b, dyn_base, &mut rlen, re_cls, &mut ccnt)
    if rc != OK { return rc }

    let mut line_tmp = alloc<u8>(llen + 1usize) in rr
    let _cl: usize = copy_from_bank(line_tmp, 0usize, lbank, loff, llen, const_str, inp_buf, tmp_str, perm_str)

    let mut st: usize = 0usize
    let mut span: [usize; 2] = [0usize, 0usize]
    while st <= llen {
      let mr: i32 = re_search_work_checked(
        re_op, re_a, re_b, re_cls, dyn_base, rlen[0usize],
        line_tmp, 0usize, llen, st, &mut span,
        re_work_u32, gen_ctr
      )
      if mr < 0i32 { return mr }
      let m: bool = mr == 1i32
      if !m {
        nf = nf + 1usize
        if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
        fld_bank[nf] = lbank; fld_off[nf] = (loff + st) as u32; fld_len[nf] = (llen - st) as u32
        tag_field_val(lbank, loff + st, llen - st, const_str, inp_buf, tmp_str, perm_str, &mut ot, &mut on)
        fld_tag[nf] = ot[0usize]; fld_num[nf] = on[0usize]
        break
      }
      nf = nf + 1usize
      if nf >= fld_cap || nf >= fld_tag.len() { return ERR_CAPACITY }
      fld_bank[nf] = lbank; fld_off[nf] = (loff + st) as u32; fld_len[nf] = (span[0usize] - st) as u32
      tag_field_val(lbank, loff + st, span[0usize] - st, const_str, inp_buf, tmp_str, perm_str, &mut ot, &mut on)
      fld_tag[nf] = ot[0usize]; fld_num[nf] = on[0usize]
      if span[1usize] > st {
        st = span[1usize]
      } else if span[1usize] < llen {
        let mut cpl: [usize; 1] = [1usize]
        let cp: i32 = if line_tmp[span[1usize]] < 128u8 { line_tmp[span[1usize]] as i32 } else { utf8_decode_at(line_tmp, span[1usize], llen, &mut cpl) }
        if cp < 0i32 { return ERR_REGEX }
        st = span[1usize] + cpl[0usize]
      } else {
        st = span[1usize] + 1usize
      }
    }
  }
  nf as i32
}

// Associative array open-addressing hash table:
// ht_state[slot]: 0=empty, 1=occupied, 2=tombstone
// ht_aid[slot]: u16 array id
// ht_koff[slot], ht_klen[slot]: key in perm_str
// ht_vtag[slot], ht_vnum[slot], ht_vbank[slot], ht_voff[slot], ht_vlen[slot]: value

fn arr_hash_key(
  aid: u32, kbank: u8, koff: usize, klen: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> u64 {
  fnv_u64(FNV_OFFSET, aid as u64) ^ bank_fnv(FNV_OFFSET, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str)
}

// Find slot for (aid, key). Returns slot index if found, or -1 if not found.
fn arr_find(
  aid: u32, kbank: u8, koff: usize, klen: usize,
  ht_state: &[u8], ht_aid: &[u16], ht_koff: &[u32], ht_klen: &[u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> i32 {
  let h: u64 = arr_hash_key(aid, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str)
  let mut slot: usize = (h as usize) & ARR_HT_MASK
  for _probe in 0usize..ARR_HT_CAP {
    let st: u8 = ht_state[slot]
    if st == 0u8 { return -1i32 }
    if st == 1u8 && (ht_aid[slot] as u32) == aid {
      if bank_eq(SB_PERM, ht_koff[slot] as usize, ht_klen[slot] as usize, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str) {
        return slot as i32
      }
    }
    slot = (slot + 1usize) & ARR_HT_MASK
  }
  -1i32
}

// Find or insert slot for (aid, key). Returns slot index or negative error.
fn arr_find_or_insert(
  aid: u32, kbank: u8, koff: usize, klen: usize,
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8],
  perm_str: &mut [u8], perm_len: &mut [usize; 1]
) -> i32 {
  if ht_count.len() < 1usize || perm_len.len() < 1usize ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP ||
     ht_koff.len() < ARR_HT_CAP || ht_klen.len() < ARR_HT_CAP ||
     ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP ||
     ht_vlen.len() < ARR_HT_CAP {
    return ERR_CAPACITY
  }
  let h: u64 = arr_hash_key(aid, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str)
  let mut slot: usize = (h as usize) & ARR_HT_MASK
  let mut first_tomb: i32 = -1i32
  for _probe in 0usize..ARR_HT_CAP {
    if slot >= ARR_HT_CAP { return ERR_CAPACITY }
    let st: u8 = ht_state[slot]
    if st == 0u8 {
      let use_slot: usize = if first_tomb >= 0i32 { first_tomb as usize } else { slot }
      if use_slot >= ARR_HT_CAP { return ERR_CAPACITY }
      if ht_count[0usize] >= MAX_ARR_ENTRIES { return ERR_CAPACITY }
      // Always copy key into perm_str so ht_koff is always SB_PERM
      let p: usize = perm_len[0usize]
      if p + klen > MAX_PERM_STR { return ERR_CAPACITY }
      let _cp: usize = copy_to_perm(perm_str, p, kbank, koff, klen, const_str, inp_buf, tmp_str)
      perm_len[0usize] = p + klen
      ht_state[use_slot] = 1u8
      ht_aid[use_slot] = aid as u16
      ht_koff[use_slot] = p as u32
      ht_klen[use_slot] = klen as u32
      ht_vtag[use_slot] = V_UNINIT
      ht_vnum[use_slot] = 0.0f64
      ht_vbank[use_slot] = SB_PERM
      ht_voff[use_slot] = 0u32
      ht_vlen[use_slot] = 0u32
      ht_count[0usize] = ht_count[0usize] + 1usize
      return use_slot as i32
    }
    if st == 2u8 {
      if first_tomb < 0i32 { first_tomb = slot as i32 }
    } else if (ht_aid[slot] as u32) == aid {
      if bank_eq(SB_PERM, ht_koff[slot] as usize, ht_klen[slot] as usize, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str) {
        return slot as i32
      }
    }
    slot = (slot + 1usize) & ARR_HT_MASK
  }
  ERR_CAPACITY
}

// Collect all live slots for aid and sort lexicographically by key (deterministic `for (k in a)`)
fn arr_collect_sorted(
  aid: u32,
  ht_state: &[u8], ht_aid: &[u16], ht_koff: &[u32], ht_klen: &[u32],
  perm_str: &[u8],
  out_slots: &mut [u32], base: usize, max_out: usize
) -> i32 {
  if ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP ||
     ht_koff.len() < ARR_HT_CAP || ht_klen.len() < ARR_HT_CAP ||
     max_out > out_slots.len() {
    return ERR_CAPACITY
  }
  let mut cnt: usize = 0usize
  for i in 0usize..ARR_HT_CAP {
    if ht_state[i] == 1u8 && (ht_aid[i] as u32) == aid {
      if base + cnt >= max_out { return ERR_CAPACITY }
      out_slots[base + cnt] = i as u32
      cnt = cnt + 1usize
    }
  }
  // Shell sort by key bytes (fast O(n log n) in-place, zero recursion)
  let mut gap: usize = cnt / 2usize
  while gap > 0usize {
    let mut i: usize = gap
    while i < cnt {
      let cur_s: u32 = out_slots[base + i]
      let cur_o: usize = ht_koff[cur_s as usize] as usize
      let cur_l: usize = ht_klen[cur_s as usize] as usize
      let mut j: usize = i
      while j >= gap {
        let prev_s: u32 = out_slots[base + j - gap]
        let cmp: i32 = bytes_cmp(perm_str, ht_koff[prev_s as usize] as usize, ht_klen[prev_s as usize] as usize, perm_str, cur_o, cur_l)
        if cmp <= 0i32 { break }
        out_slots[base + j] = prev_s
        j = j - gap
      }
      out_slots[base + j] = cur_s
      i = i + 1usize
    }
    gap = gap / 2usize
  }
  cnt as i32
}

// Format sprintf/printf into dst[doff..], returning bytes written or negative error
fn awk_sprintf_impl(
  fmt_bank: u8, fmt_off: usize, fmt_len: usize,
  arg_base: usize, nargs: usize,
  st_tag: &[u8], st_num: &[f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  dst: &mut [u8], doff: usize, max_dst: usize
) -> i32 {
  if max_dst > dst.len() || tmp_len.len() < 1usize { return ERR_CAPACITY }
  let mut p: usize = doff
  let mut i: usize = 0usize
  let mut ai: usize = 0usize
  region spr {
  let mut piece = alloc<u8>(1400usize) in spr
  let mut hx = alloc<u8>(24usize) in spr
  if piece.len() < 1400usize || hx.len() < 24usize { return ERR_CAPACITY }
  while i < fmt_len {
    let c: u8 = bank_byte(fmt_bank, fmt_off + i, const_str, inp_buf, tmp_str, perm_str)
    if c != 37u8 { // not '%'
      if p >= max_dst { return ERR_CAPACITY }
      dst[p] = c; p = p + 1usize; i = i + 1usize
      continue
    }
    i = i + 1usize
    if i >= fmt_len { return ERR_RUNTIME }
    if bank_byte(fmt_bank, fmt_off + i, const_str, inp_buf, tmp_str, perm_str) == 37u8 {
      if p >= max_dst { return ERR_CAPACITY }
      dst[p] = 37u8; p = p + 1usize; i = i + 1usize
      continue
    }
    // Flags: '-', '+', ' ', '0'
    let mut left_align: bool = false
    let mut zero_pad: bool = false
    let mut plus_sign: bool = false
      let mut space_sign = false
      let mut sharp = false
    while i < fmt_len {
      let fc: u8 = bank_byte(fmt_bank, fmt_off + i, const_str, inp_buf, tmp_str, perm_str)
      if fc == 45u8 { left_align = true; i = i + 1usize }
      else if fc == 48u8 { zero_pad = true; i = i + 1usize }
      else if fc == 43u8 { plus_sign = true; i = i + 1usize }
        else if fc == ' ' { space_sign = true; i += 1 }
        else if fc == '#' { sharp = true; i += 1 }
      else { break }
    }
    let mut width = 0usize
    let mut has_prec = false
    let mut prec = 0usize
    // Both '*' controls consume arguments before the value. A negative
    // width means left alignment. A negative precision means omitted.
    for part in 0usize..2usize {
      if part == 1 {
        if i >= fmt_len || bank_byte(fmt_bank, fmt_off+i, const_str, inp_buf, tmp_str, perm_str) != '.' { break }
        i += 1
        has_prec = true
      }
      let mut size = 0usize
      if i < fmt_len && bank_byte(fmt_bank, fmt_off+i, const_str, inp_buf, tmp_str, perm_str) == '*' {
        if ai >= nargs { return ERR_RUNTIME }
        let ix = arg_base + ai
        let raw = val_to_num(st_tag[ix], st_num[ix], st_bank[ix], st_off[ix] as usize, st_len[ix] as usize, const_str, inp_buf, tmp_str, perm_str)
        ai += 1
        i += 1
        if raw != raw || raw > max_dst as f64 || raw < -(max_dst as f64) { return ERR_CAPACITY }
        let signed = raw as i64
        if signed < 0 {
          if part == 1 { has_prec = false }
          else { left_align = true; size = (-signed) as usize }
        } else { size = signed as usize }
      } else {
        while i < fmt_len {
          let digit = bank_byte(fmt_bank, fmt_off+i, const_str, inp_buf, tmp_str, perm_str)
          if digit < '0' || digit > '9' { break }
          size = size * 10 + (digit - ('0' as u8)) as usize
          if size > max_dst { return ERR_CAPACITY }
          i += 1
        }
      }
      if part == 0 { width = size } else { prec = size }
    }
    if i >= fmt_len || ai >= nargs { return ERR_RUNTIME }
    let spec: u8 = bank_byte(fmt_bank, fmt_off + i, const_str, inp_buf, tmp_str, perm_str)
    i = i + 1usize

    let mut atag: u8 = V_UNINIT
    let mut anum: f64 = 0.0f64
    let mut abank: u8 = SB_TMP
    let mut aoff: usize = 0usize
    let mut alen: usize = 0usize
    if ai < nargs {
      let idx: usize = arg_base + ai
      atag = st_tag[idx]; anum = st_num[idx]; abank = st_bank[idx]
      aoff = st_off[idx] as usize; alen = st_len[idx] as usize
      ai = ai + 1usize
    }

    if spec == 115u8 { // %s
      let mut sb: [u8; 1] = [0u8]; let mut so: [usize; 1] = [0usize]; let mut sl: [usize; 1] = [0usize]
      let r: i32 = val_to_str(atag, anum, abank, aoff, alen, tmp_str, tmp_len, &mut sb, &mut so, &mut sl)
      if r != OK { return r }
      let mut use_len: usize = sl[0usize]
      if has_prec && prec < use_len { use_len = prec }
      let pad: usize = if width > use_len { width - use_len } else { 0usize }
      if p + use_len + pad > max_dst { return ERR_CAPACITY }
      if !left_align {
        for _k in 0usize..pad { dst[p] = 32u8; p = p + 1usize }
      }
      p = copy_from_bank(dst, p, sb[0usize], so[0usize], use_len, const_str, inp_buf, tmp_str, perm_str)
      if left_align {
        for _k in 0usize..pad { dst[p] = 32u8; p = p + 1usize }
      }
      continue
    }

    let nv: f64 = val_to_num(atag, anum, abank, aoff, alen, const_str, inp_buf, tmp_str, perm_str)
    let mut plen: usize = 0usize
    let mut prefix = 0usize
    let mut zeros = 0usize
    let signed = spec == 'd' || spec == 'i'
    if signed || spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' {
      let negative = signed && nv <= -1.0
      // Stay in range before converting. In particular, never negate
      // INT64_MIN or convert an infinite value directly to an integer.
      let magnitude = if negative { -nv } else { nv }
      let mut v = 0u64
      if signed && magnitude >= 9223372036854775808.0 {
        v = if negative { 0x8000000000000000u64 } else { 0x7fffffffffffffffu64 }
      } else if magnitude >= 18446744073709551616.0 {
        v = 0xffffffffffffffffu64
      } else if magnitude >= 1.0 { v = magnitude as u64 }
      if signed && (negative || plus_sign || space_sign) {
        piece[0] = if negative { '-' as u8 } else if plus_sign { '+' as u8 } else { ' ' as u8 }
        prefix = 1
      } else if sharp && v != 0 && (spec == 'x' || spec == 'X') {
        piece[0] = '0' as u8
        piece[1] = spec
        prefix = 2
      }
      plen = prefix
      if v == 0 {
        if !has_prec || prec != 0 || (sharp && spec == 'o') { piece[plen] = '0' as u8; plen += 1 }
      } else if signed || spec == 'u' {
        plen += write_u64_dec(piece, prefix, v)
      } else {
        let radix = if spec == 'o' { 8u64 } else { 16u64 }
        let letter = if spec == 'X' { 'A' as u8 } else { 'a' as u8 }
        let mut rem = v
        let mut k = 0usize
        while rem > 0 {
          let digit = (rem % radix) as u8
          hx[k] = if digit < 10 { ('0' as u8) + digit } else { letter + (digit - 10) }
          rem /= radix
          k += 1
        }
        for j in 0usize..k { piece[plen+j] = hx[k-1-j] }
        plen += k
      }
      if has_prec {
        zero_pad = false
        if prec > plen - prefix { zeros = prec - (plen - prefix) }
      }
      if sharp && spec == 'o' && v != 0 && zeros == 0 { zeros = 1 }
    } else if spec == 99u8 { // %c
      zero_pad = false
      if nv != nv || nv < -9223372036854775808.0 || nv >= 9223372036854775808.0 { return ERR_RUNTIME }
      if atag == V_STR && alen > 0usize {
        piece[0usize] = bank_byte(abank, aoff, const_str, inp_buf, tmp_str, perm_str)
      } else {
        piece[0usize] = ((nv as i64) & 255i64) as u8
      }
      plen = 1usize
      } else if spec == 'f' || spec == 'F' || spec == 'g' || spec == 'G' || spec == 'e' || spec == 'E' {
        let pr = if has_prec { prec } else { 6usize }
        if pr > 1024 { return ERR_CAPACITY }
        if (plus_sign || space_sign) && (bitcast_f64_u64(nv) & (1u64 << 63u64)) == 0 {
          piece[0] = if plus_sign { '+' as u8 } else { ' ' as u8 }
          plen = 1
        }
        plen += fmt_real(piece, plen, nv, spec, pr, sharp)
        if plen > 0 && (piece[0] == '-' || piece[0] == '+' || piece[0] == ' ') { prefix = 1 }
        if (bitcast_f64_u64(nv) & 0x7ff0000000000000u64) == 0x7ff0000000000000u64 { zero_pad = false }
      } else { return ERR_RUNTIME }

    let total = plen + zeros
    let pad = if width > total { width - total } else { 0usize }
    if p + total + pad > max_dst { return ERR_CAPACITY }
    if !left_align && !zero_pad {
      for _k in 0usize..pad { dst[p] = ' ' as u8; p += 1 }
    }
    if !left_align && zero_pad { zeros += pad }
    for j in 0usize..prefix { dst[p] = piece[j]; p += 1 }
    for _k in 0usize..zeros { dst[p] = '0' as u8; p += 1 }
    for j in prefix..plen { dst[p] = piece[j]; p += 1 }
    if left_align {
      for _k in 0usize..pad { dst[p] = ' ' as u8; p += 1 }
    }
  }
  }
  (p - doff) as i32
}

// ============================================================================
// 7. Flat-Bytecode Stack VM & Record Driver
// ============================================================================

const VM_DONE: i32 = 0i32
const VM_NEXT: i32 = 1i32
const VM_NEXTFILE: i32 = 4i32
const VM_EXIT: i32 = 2i32

// Append bytes to VM output buffer (100% pure Phase => safe inside `par for`)
fn vm_out_bytes(
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, _direct_stdout: bool,
  src: &[u8], soff: usize, slen: usize
) -> i32 {
  if slen == 0usize { return OK }
  if out_len[0usize] + slen > out_cap { return ERR_CAPACITY }
  let _e: usize = copy_bytes(out_buf, out_len[0usize], src, soff, slen)
  out_len[0usize] = out_len[0usize] + slen
  OK
}

fn vm_out_bank(
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool,
  bank: u8, soff: usize, slen: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> i32 {
  if bank == SB_CONST { return vm_out_bytes(out_buf, out_len, out_cap, direct_stdout, const_str, soff, slen) }
  if bank == SB_INPUT { return vm_out_bytes(out_buf, out_len, out_cap, direct_stdout, inp_buf, soff, slen) }
  if bank == SB_TMP { return vm_out_bytes(out_buf, out_len, out_cap, direct_stdout, tmp_str, soff, slen) }
  vm_out_bytes(out_buf, out_len, out_cap, direct_stdout, perm_str, soff, slen)
}

// Fast inline field split up to `need_nf` for SB_INPUT with default FS == " ".
// Hoists base offset to avoid repeated loff + i arithmetic inside byte loops.
fn split_input_space_to(
  need_nf: usize, loff: usize, llen: usize,
  vm_flags: &mut [usize; 5],
  var_tag: &mut [u8], var_num: &mut [f64],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  inp_buf: &[u8]
) -> i32 {
  if vm_flags.len() < 5usize || var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     loff > inp_buf.len() || llen > inp_buf.len() - loff {
    return ERR_CAPACITY
  }
  let end: usize = loff + llen
  if end < loff || end > inp_buf.len() { return ERR_CAPACITY }
  let st_f: usize = vm_flags[0usize]
  let mut p: usize = if st_f == 2usize { loff + vm_flags[4usize] } else { loff }
  let mut nf: usize = if st_f == 2usize { vm_flags[2usize] } else { 0usize }
  let lim: usize = if need_nf == 0usize { MAX_FIELDS } else { need_nf }
  while p < end && nf < lim {
    while p < end {
      let c: u8 = inp_buf[p]
      if c == 32u8 || c == 9u8 || c == 10u8 { p = p + 1usize } else { break }
    }
    if p >= end { break }
    let st: usize = p
    while p < end {
      let c: u8 = inp_buf[p]
      if c == 32u8 || c == 9u8 || c == 10u8 { break }
      p = p + 1usize
    }
    nf = nf + 1usize
    if nf >= MAX_FIELDS { return ERR_CAPACITY }
    fld_bank[nf] = SB_INPUT
    fld_off[nf] = st as u32
    fld_len[nf] = (p - st) as u32
    fld_tag[nf] = V_FIELD_RAW
    fld_num[nf] = 0.0f64
  }
  if need_nf != 0usize && nf >= need_nf && p < end {
    vm_flags[0usize] = 2usize
    vm_flags[2usize] = nf
    vm_flags[4usize] = p - loff
    return OK
  }
  vm_flags[0usize] = 1usize
  vm_flags[2usize] = nf
  vm_flags[4usize] = p - loff
  var_tag[VAR_NF] = V_NUM
  var_num[VAR_NF] = nf as f64
  OK
}

// Fast partial split for SB_INPUT with default FS==" ": splits up to `target_nf` fields
// resuming from cursor in vm_flags[4]. Sets vm_flags[0]=1 if line exhausted, 2 if paused.
fn vm_ensure_split_to(
  need_nf: usize,
  vm_flags: &mut [usize; 5], // [0]=split_state(0/1/2), [1]=field0_dirty, [2]=nf, [3]=exit_code, [4]=split_cursor
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> i32 {
  if vm_flags.len() < 5usize || tmp_len.len() < 1usize || gen_ctr.len() < 1usize ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS {
    return ERR_CAPACITY
  }
  let st_f: usize = vm_flags[0usize]
  if st_f == 1usize { return OK }
  if st_f == 2usize && need_nf > 0usize && need_nf <= vm_flags[2usize] { return OK }
  if fld_bank[0usize] == SB_INPUT && var_len[VAR_FS] == 1u32 &&
     bank_byte(var_bank[VAR_FS], var_off[VAR_FS] as usize, const_str, inp_buf, tmp_str, perm_str) == 32u8 {
    return split_input_space_to(
      need_nf, fld_off[0usize] as usize, fld_len[0usize] as usize,
      vm_flags, var_tag, var_num, fld_tag, fld_num, fld_bank, fld_off, fld_len, inp_buf
    )
  }
  let mut fsb: [u8; 1] = [0u8]; let mut fso: [usize; 1] = [0usize]; let mut fsl: [usize; 1] = [0usize]
  if fsb.len() < 1usize || fso.len() < 1usize || fsl.len() < 1usize { return ERR_CAPACITY }
  let rfs: i32 = val_to_str(var_tag[VAR_FS], var_num[VAR_FS], var_bank[VAR_FS], var_off[VAR_FS] as usize, var_len[VAR_FS] as usize, tmp_str, tmp_len, &mut fsb, &mut fso, &mut fsl)
  if rfs != OK { return rfs }
  let nf: i32 = split_fields_impl(
    fld_bank[0usize], fld_off[0usize] as usize, fld_len[0usize] as usize,
    fsb[0usize], fso[0usize], fsl[0usize], var_tag[VAR_RS] != V_NUM && var_len[VAR_RS] == 0,
    const_str, inp_buf, tmp_str, perm_str,
    fld_tag, fld_num, fld_bank, fld_off, fld_len,
    re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr
  )
  if nf < 0i32 { return nf }
  vm_flags[0usize] = 1usize
  vm_flags[2usize] = nf as usize
  var_tag[VAR_NF] = V_NUM
  var_num[VAR_NF] = nf as f64
  OK
}

// Helper: ensure fields $1..$NF are split from $0
fn vm_ensure_split(
  vm_flags: &mut [usize; 5], // [0]=fields_split, [1]=field0_dirty, [2]=nf, [3]=exit_code, [4]=split_cursor
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1]
) -> i32 {
  vm_ensure_split_to(0usize, vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
}

// Make the current fields real before resizing. A newly visible field
// starts empty even if this record was longer before a prior NF change.
fn resize_fields(value: f64, vm_flags: &mut [usize; 5],
    var_tag: &mut [u8], var_num: &mut [f64], fld_tag: &mut [u8],
    fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32]) -> i32 {
  if !(value >= 0.0) { return ERR_RUNTIME }
  if value >= MAX_FIELDS as f64 { return ERR_CAPACITY }
  if vm_flags.len() < 5usize || var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS {
    return ERR_CAPACITY
  }
  let count = value as usize
  let old = vm_flags[2]
  if count > old {
    for i in (old + 1)..(count + 1) {
      fld_tag[i] = V_STR
      fld_num[i] = 0.0
      fld_bank[i] = SB_CONST
      fld_off[i] = 0
      fld_len[i] = 0
    }
  }
  vm_flags[0] = 1
  vm_flags[1] = 1
  vm_flags[2] = count
  var_tag[VAR_NF] = V_NUM
  var_num[VAR_NF] = count as f64
  OK
}

// Helper: rebuild $0 from $1..$NF joined with OFS if field0_dirty
fn vm_rebuild_field0(
  vm_flags: &mut [usize; 5],
  var_tag: &[u8], var_num: &[f64], var_bank: &[u8], var_off: &[u32], var_len: &[u32],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8]
) -> i32 {
  if vm_flags.len() < 5usize || tmp_len.len() < 1usize ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS {
    return ERR_CAPACITY
  }
  if vm_flags[1usize] == 0usize { return OK }
  let mut ofsb: [u8; 1] = [0u8]; let mut ofso: [usize; 1] = [0usize]; let mut ofsl: [usize; 1] = [0usize]
  if ofsb.len() < 1usize || ofso.len() < 1usize || ofsl.len() < 1usize { return ERR_CAPACITY }
  let ro: i32 = val_to_str(var_tag[VAR_OFS], var_num[VAR_OFS], var_bank[VAR_OFS], var_off[VAR_OFS] as usize, var_len[VAR_OFS] as usize, tmp_str, tmp_len, &mut ofsb, &mut ofso, &mut ofsl)
  if ro != OK { return ro }
  let nf: usize = vm_flags[2usize]
  if nf >= MAX_FIELDS { return ERR_CAPACITY }
  let start: usize = tmp_len[0usize]
  let mut p: usize = start
  let mut sb: [u8; 1] = [0u8]; let mut so: [usize; 1] = [0usize]; let mut sl: [usize; 1] = [0usize]
  if sb.len() < 1usize || so.len() < 1usize || sl.len() < 1usize { return ERR_CAPACITY }
  for i in 1usize..(nf + 1usize) {
    if i > 1usize {
      if p + ofsl[0usize] > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_to_tmp(tmp_str, p, ofsb[0usize], ofso[0usize], ofsl[0usize], const_str, inp_buf, perm_str)
    }
    if fld_tag[i] == V_NUM {
      if p + 64usize > MAX_TMP_STR { return ERR_CAPACITY }
      p = p + fmt_f64_awk(tmp_str, p, fld_num[i])
    } else if fld_tag[i] != V_UNINIT {
      let fl: usize = fld_len[i] as usize
      if p + fl > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_to_tmp(tmp_str, p, fld_bank[i], fld_off[i] as usize, fl, const_str, inp_buf, perm_str)
    }
  }
  let _unused = sb[0usize]; let _u2 = so[0usize]; let _u3 = sl[0usize]
  tmp_len[0usize] = p
  fld_tag[0usize] = V_STR
  fld_num[0usize] = 0.0f64
  fld_bank[0usize] = SB_TMP
  fld_off[0usize] = start as u32
  fld_len[0usize] = (p - start) as u32
  vm_flags[1usize] = 0usize
  OK
}

// Helper: join nargs stack items at st[base..base+nargs] with SUBSEP into tmp_str
fn vm_build_arr_key(
  base: usize, nargs: usize,
  st_tag: &[u8], st_num: &[f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32],
  var_tag: &[u8], var_num: &[f64], var_bank: &[u8], var_off: &[u32], var_len: &[u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  out_bank: &mut [u8; 1], out_off: &mut [usize; 1], out_len: &mut [usize; 1]
) -> i32 {
  if tmp_len.len() < 1usize || out_bank.len() < 1usize || out_off.len() < 1usize || out_len.len() < 1usize ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK {
    return ERR_CAPACITY
  }
  if base >= MAX_STACK || nargs > MAX_STACK - base { return ERR_CAPACITY }
  if nargs == 1usize {
    return val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, out_bank, out_off, out_len)
  }
  let mut ssb: [u8; 1] = [0u8]; let mut sso: [usize; 1] = [0usize]; let mut ssl: [usize; 1] = [0usize]
  if ssb.len() < 1usize || sso.len() < 1usize || ssl.len() < 1usize { return ERR_CAPACITY }
  let rss: i32 = val_to_str(var_tag[VAR_SUBSEP], var_num[VAR_SUBSEP], var_bank[VAR_SUBSEP], var_off[VAR_SUBSEP] as usize, var_len[VAR_SUBSEP] as usize, tmp_str, tmp_len, &mut ssb, &mut sso, &mut ssl)
  if rss != OK { return rss }
  let start: usize = tmp_len[0usize]
  let mut p: usize = start
  for i in 0usize..nargs {
    if i > 0usize {
      if p + ssl[0usize] > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_to_tmp(tmp_str, p, ssb[0usize], sso[0usize], ssl[0usize], const_str, inp_buf, perm_str)
    }
    let idx: usize = base + i
    if st_tag[idx] == V_NUM {
      if p + 64usize > MAX_TMP_STR { return ERR_CAPACITY }
      p = p + fmt_f64_awk(tmp_str, p, st_num[idx])
    } else if st_tag[idx] != V_UNINIT {
      let l: usize = st_len[idx] as usize
      if p + l > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_to_tmp(tmp_str, p, st_bank[idx], st_off[idx] as usize, l, const_str, inp_buf, perm_str)
    }
  }
  tmp_len[0usize] = p
  out_bank[0usize] = SB_TMP; out_off[0usize] = start; out_len[0usize] = p - start
  OK
}

// Helper: execute sub() or gsub() on a source string, writing new string into tmp_str
fn vm_sub_string(
  is_gsub: bool,
  pat_bank: u8, pat_off: usize, pat_len: usize,
  rep_bank: u8, rep_off: usize, rep_len: usize,
  src_bank: u8, src_off: usize, src_len: usize,
  const_str: &[u8], inp_buf: &[u8], tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  out_off: &mut [usize; 1], out_len: &mut [usize; 1], out_cnt: &mut [usize; 1]
) -> i32 {
  if tmp_len.len() < 1usize || gen_ctr.len() < 1usize ||
     out_off.len() < 1usize || out_len.len() < 1usize || out_cnt.len() < 1usize {
    return ERR_CAPACITY
  }
  region sr {
    let mut pat_b = alloc<u8>(pat_len + 1usize) in sr
    let _cp: usize = copy_from_bank(pat_b, 0usize, pat_bank, pat_off, pat_len, const_str, inp_buf, tmp_str, perm_str)
    let mut rlen: [usize; 1] = [0usize]
    let mut ccnt: [usize; 1] = [MAX_RE_CLASSES - 16usize]
    let dyn_base: usize = MAX_RE_INSTS - 1024usize
    let rc: i32 = re_compile_pattern(pat_b, 0usize, pat_len, re_op, re_a, re_b, dyn_base, &mut rlen, re_cls, &mut ccnt)
    if rc != OK { return rc }

    let mut src_b = alloc<u8>(src_len + 1usize) in sr
    let _cs: usize = copy_from_bank(src_b, 0usize, src_bank, src_off, src_len, const_str, inp_buf, tmp_str, perm_str)
    let mut rep_b = alloc<u8>(rep_len + 1usize) in sr
    let _cr: usize = copy_from_bank(rep_b, 0usize, rep_bank, rep_off, rep_len, const_str, inp_buf, tmp_str, perm_str)

    let dst_start: usize = tmp_len[0usize]
    let mut p: usize = dst_start
    let mut pos: usize = 0usize
    let mut cnt: usize = 0usize
    let mut after_match = false
    let mut span: [usize; 2] = [0usize, 0usize]
    while pos <= src_len {
      let mr: i32 = re_search_work_checked(
        re_op, re_a, re_b, re_cls, dyn_base, rlen[0usize],
        src_b, 0usize, src_len, pos, &mut span,
        re_work_u32, gen_ctr
      )
      if mr < 0i32 { return mr }
      let m: bool = mr == 1i32
      if !m { break }
      let ms: usize = span[0usize]
      let me: usize = span[1usize]
      // An empty match cannot immediately follow a nonempty match.
      // Advance exactly one character (UTF-8 codepoint) after accepting or skipping it.
      if ms == me && ms == pos && after_match {
        if pos == src_len { break }
        let mut cpl: [usize; 1] = [1usize]
        let cp: i32 = if src_b[pos] < 128u8 { src_b[pos] as i32 } else { utf8_decode_at(src_b, pos, src_len, &mut cpl) }
        if cp < 0i32 { return ERR_REGEX }
        let step: usize = cpl[0usize]
        if p + step > MAX_TMP_STR { return ERR_CAPACITY }
        p = copy_bytes(tmp_str, p, src_b, pos, step)
        pos += step
        after_match = false
        continue
      }
      after_match = me > ms
      // Copy prefix src_b[pos..ms]
      if p + (ms - pos) > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_bytes(tmp_str, p, src_b, pos, ms - pos)
      // Emit replacement (& inserts matched text, \& literal &, \\ literal \)
      let mut ri: usize = 0usize
      while ri < rep_len {
        let ch: u8 = rep_b[ri]
        if ch == 92u8 && ri + 1usize < rep_len {
          let nxt: u8 = rep_b[ri + 1usize]
          if nxt == 38u8 || nxt == 92u8 {
            if p >= MAX_TMP_STR { return ERR_CAPACITY }
            tmp_str[p] = nxt; p = p + 1usize; ri = ri + 2usize
            continue
          }
        }
        if ch == 38u8 {
          if p + (me - ms) > MAX_TMP_STR { return ERR_CAPACITY }
          p = copy_bytes(tmp_str, p, src_b, ms, me - ms)
          ri = ri + 1usize
          continue
        }
        if p >= MAX_TMP_STR { return ERR_CAPACITY }
        tmp_str[p] = ch; p = p + 1usize; ri = ri + 1usize
      }
      cnt = cnt + 1usize
      if !is_gsub {
        pos = me
        break
      }
      if me > ms {
        pos = me
      } else {
        if me < src_len {
          let mut cpl: [usize; 1] = [1usize]
          let cp: i32 = if src_b[me] < 128u8 { src_b[me] as i32 } else { utf8_decode_at(src_b, me, src_len, &mut cpl) }
          if cp < 0i32 { return ERR_REGEX }
          let step: usize = cpl[0usize]
          if p + step > MAX_TMP_STR { return ERR_CAPACITY }
          p = copy_bytes(tmp_str, p, src_b, me, step)
          pos = me + step
        } else {
          pos = me + 1usize
        }
      }
    }
    if pos < src_len {
      if p + (src_len - pos) > MAX_TMP_STR { return ERR_CAPACITY }
      p = copy_bytes(tmp_str, p, src_b, pos, src_len - pos)
    }
    tmp_len[0usize] = p
    out_off[0usize] = dst_start
    out_len[0usize] = p - dst_start
    out_cnt[0usize] = cnt
  }
  OK
}

// Helper: execute compound op (0=+, 1=-, 2=*, 3=/, 4=%)
fn apply_compound(a: f64, b: f64, op: u32, out_v: &mut [f64; 1]) -> i32 {
  if op == 0u32 { out_v[0usize] = a + b; return OK }
  if op == 1u32 { out_v[0usize] = a - b; return OK }
  if op == 2u32 { out_v[0usize] = a * b; return OK }
  if op == 3u32 {
    if b == 0.0f64 { return ERR_DIV_ZERO }
    out_v[0usize] = a / b; return OK
  }
  if b == 0.0f64 { return ERR_DIV_ZERO }
  out_v[0usize] = pure_fmod(a, b)
  OK
}

// Core Bytecode VM Executor
fn vm_exec_printf(
  nargs: usize, base: usize,
  const_str: &[u8], inp_buf: &[u8],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  st_tag: &[u8], st_num: &[f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32],
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool
) -> i32 {
  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let rf: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
  if rf != OK { return rf }
  region pr {
    let mut pbuf = alloc<u8>(8192usize) in pr
    let n: i32 = awk_sprintf_impl(sb1[0usize], so1[0usize], sl1[0usize], base + 1usize, nargs - 1usize, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, pbuf, 0usize, 8192usize)
    if n < 0i32 { return n }
    return vm_out_bytes(out_buf, out_len, out_cap, direct_stdout, pbuf, 0usize, n as usize)
  }
}

fn vm_exec_split(
  a: u32, b: u32, sp_in: usize, sp_out: &mut [usize; 1],
  const_str: &[u8], inp_buf: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  var_tag: &[u8], var_num: &[f64], var_bank: &[u8], var_off: &[u32], var_len: &[u32],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32]
) -> i32 {
  let mut sp: usize = sp_in
  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let mut fsb: [u8; 1] = [0u8]; let mut fso: [usize; 1] = [0usize]; let mut fsl: [usize; 1] = [0usize]
  let mut pb1: [u8; 1] = [0u8]; let mut po1: [usize; 1] = [0usize]
  if sb1.len() < 1usize || so1.len() < 1usize || sl1.len() < 1usize ||
     fsb.len() < 1usize || fso.len() < 1usize || fsl.len() < 1usize ||
     pb1.len() < 1usize || po1.len() < 1usize ||
     sp_out.len() < 1usize || tmp_len.len() < 1usize || perm_len.len() < 1usize ||
     ht_count.len() < 1usize || gen_ctr.len() < 1usize ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP || ht_koff.len() < ARR_HT_CAP ||
     ht_klen.len() < ARR_HT_CAP || ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP || ht_vlen.len() < ARR_HT_CAP {
    return ERR_CAPACITY
  }
  if sp >= MAX_STACK { return ERR_CAPACITY }
  if b != 0u32 {
    if sp == 0usize { return ERR_RUNTIME }
    sp = sp - 1usize
    let rf: i32 = val_to_str(st_tag[sp], st_num[sp], st_bank[sp], st_off[sp] as usize, st_len[sp] as usize, tmp_str, tmp_len, &mut fsb, &mut fso, &mut fsl)
    if rf != OK { return rf }
  } else {
    let rf: i32 = val_to_str(var_tag[VAR_FS], var_num[VAR_FS], var_bank[VAR_FS], var_off[VAR_FS] as usize, var_len[VAR_FS] as usize, tmp_str, tmp_len, &mut fsb, &mut fso, &mut fsl)
    if rf != OK { return rf }
  }
  if sp == 0usize { return ERR_RUNTIME }
  let sidx: usize = sp - 1usize
  let rs: i32 = val_to_str(st_tag[sidx], st_num[sidx], st_bank[sidx], st_off[sidx] as usize, st_len[sidx] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
  if rs != OK { return rs }
  for i in 0usize..ARR_HT_CAP {
    if ht_state[i] == 1u8 && (ht_aid[i] as u32) == a {
      ht_state[i] = 2u8
      if ht_count[0usize] > 0usize { ht_count[0usize] = ht_count[0usize] - 1usize }
    }
  }
  let mut nf_res: i32 = 0i32
  region spr {
      // Even one separator per byte produces at most len+1 fields.
      // Reserve a slot for the complete string as well.
      let slots = if sl1[0] < MAX_FIELDS - 2 { sl1[0] + 2 } else { MAX_FIELDS }
    let mut st2 = alloc<u8>(slots) in spr
    let mut sn2 = alloc<f64>(slots) in spr
    let mut sb2_a = alloc<u8>(slots) in spr
    let mut so2_a = alloc<u32>(slots) in spr
    let mut sl2_a = alloc<u32>(slots) in spr
    let nf: i32 = split_fields_impl(
      sb1[0usize], so1[0usize], sl1[0usize],
      fsb[0usize], fso[0usize], fsl[0usize], false,
      const_str, inp_buf, tmp_str, perm_str,
      st2, sn2, sb2_a, so2_a, sl2_a,
      re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr
    )
    if nf < 0i32 { return nf }
    nf_res = nf
    let mut kbuf = alloc<u8>(32usize) in spr
    for k in 1usize..((nf as usize) + 1usize) {
      let kn: usize = write_u64_dec(kbuf, 0usize, k as u64)
      let kt0: usize = tmp_len[0usize]
      if kt0 + kn > MAX_TMP_STR { return ERR_CAPACITY }
      let _ck: usize = copy_bytes(tmp_str, kt0, kbuf, 0usize, kn)
      tmp_len[0usize] = kt0 + kn
      let slot: i32 = arr_find_or_insert(a, SB_TMP, kt0, kn, ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len)
      if slot < 0i32 { return slot }
      let su: usize = slot as usize
      ht_vtag[su] = st2[k]; ht_vnum[su] = sn2[k]
      let rp: i32 = persist_str(sb2_a[k], so2_a[k] as usize, sl2_a[k] as usize, const_str, inp_buf, tmp_str, perm_str, perm_len, &mut pb1, &mut po1)
      if rp != OK { return rp }
      ht_vbank[su] = pb1[0usize]; ht_voff[su] = po1[0usize] as u32; ht_vlen[su] = sl2_a[k]
    }
  }
  st_tag[sidx] = V_NUM; st_num[sidx] = nf_res as f64
  sp_out[0usize] = sidx + 1usize
  OK
}

fn vm_exec_sub(
  a: u32, b: u32, sp: usize, loc_base: usize, sp_out: &mut [usize; 1],
  const_str: &[u8], inp_buf: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  vm_flags: &mut [usize; 5],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32], slots: &mut [StringSlot],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &[u8], st_off: &[u32], st_len: &[u32],
  loc_tag: &mut [u8], loc_num: &mut [f64], loc_bank: &mut [u8], loc_off: &mut [u32], loc_len: &mut [u32]
) -> i32 {
  let tgt_kind: u32 = (b >> 8u32)
  let arr_nargs: usize = ((b >> 2u32) & 63u32) as usize
  let is_gsub: bool = (b & 1u32) != 0u32
  let mut out_o: [usize; 1] = [0usize]
  let mut out_l: [usize; 1] = [0usize]
  let mut out_c: [usize; 1] = [0usize]
  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let mut sb2: [u8; 1] = [0u8]; let mut so2: [usize; 1] = [0usize]; let mut sl2: [usize; 1] = [0usize]
  let mut pb1: [u8; 1] = [0u8]; let mut po1: [usize; 1] = [0usize]

  if out_o.len() < 1usize || out_l.len() < 1usize || out_c.len() < 1usize ||
     sb1.len() < 1usize || so1.len() < 1usize || sl1.len() < 1usize ||
     sb2.len() < 1usize || so2.len() < 1usize || sl2.len() < 1usize ||
     pb1.len() < 1usize || po1.len() < 1usize ||
     sp_out.len() < 1usize || vm_flags.len() < 5usize || tmp_len.len() < 1usize ||
     perm_len.len() < 1usize || ht_count.len() < 1usize || gen_ctr.len() < 1usize ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     loc_tag.len() < MAX_LOCALS || loc_num.len() < MAX_LOCALS || loc_bank.len() < MAX_LOCALS ||
     loc_off.len() < MAX_LOCALS || loc_len.len() < MAX_LOCALS ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP || ht_vbank.len() < ARR_HT_CAP ||
     ht_voff.len() < ARR_HT_CAP || ht_vlen.len() < ARR_HT_CAP {
    return ERR_CAPACITY
  }

  let mut pat_idx: usize = 0usize
  let mut rep_idx: usize = 0usize
  let mut base_sp: usize = 0usize
  let mut fiu: usize = 0usize
  let mut hslot_i: i32 = -1i32
  let mut tb: u8 = SB_TMP; let mut to: usize = 0usize; let mut tl: usize = 0usize

  let mut vt: u8 = V_STR; let mut vn: f64 = 0.0f64; let mut vb: u8 = SB_TMP; let mut vo: u32 = 0u32; let mut vl: u32 = 0u32
  let mut have_coords: bool = false

  if tgt_kind == SUB_TGT_FIELD0 {
    rep_idx = sp - 1usize; pat_idx = sp - 2usize; base_sp = pat_idx
    let rr: i32 = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
    if rr != OK { return rr }
    tb = fld_bank[0usize]; to = fld_off[0usize] as usize; tl = fld_len[0usize] as usize
    have_coords = true
  } else if tgt_kind == SUB_TGT_VAR {
    if sp < 2usize { return ERR_RUNTIME }
    rep_idx = sp - 1usize; pat_idx = sp - 2usize; base_sp = pat_idx
    let vid: usize = a as usize
    if vid >= MAX_VARS { return ERR_CAPACITY }
    vt = var_tag[vid]; vn = var_num[vid]; vb = var_bank[vid]; vo = var_off[vid]; vl = var_len[vid]
  } else if tgt_kind == SUB_TGT_LOCAL {
    if sp < 2usize { return ERR_RUNTIME }
    rep_idx = sp - 1usize; pat_idx = sp - 2usize; base_sp = pat_idx
    let li: usize = loc_base + (a as usize)
    if li >= MAX_LOCALS { return ERR_CAPACITY }
    vt = loc_tag[li]; vn = loc_num[li]; vb = loc_bank[li]; vo = loc_off[li]; vl = loc_len[li]
  } else if tgt_kind == SUB_TGT_FIELD {
    if sp < 3usize { return ERR_RUNTIME }
    let fidx: usize = sp - 1usize
    rep_idx = sp - 2usize; pat_idx = sp - 3usize; base_sp = pat_idx
    let fi: i64 = val_to_num(st_tag[fidx], st_num[fidx], st_bank[fidx], st_off[fidx] as usize, st_len[fidx] as usize, const_str, inp_buf, tmp_str, perm_str) as i64
    if fi < 0i64 || (fi as usize) >= MAX_FIELDS { return ERR_CAPACITY }
    fiu = fi as usize
    if fiu >= MAX_FIELDS { return ERR_CAPACITY }
    if fiu == 0usize {
      let rr: i32 = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
      if rr != OK { return rr }
      tb = fld_bank[0usize]; to = fld_off[0usize] as usize; tl = fld_len[0usize] as usize
      have_coords = true
    } else {
      let rs: i32 = vm_ensure_split(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
      if rs != OK { return rs }
      if fiu <= vm_flags[2usize] && fiu < MAX_FIELDS {
        vt = fld_tag[fiu]; vn = fld_num[fiu]; vb = fld_bank[fiu]; vo = fld_off[fiu]; vl = fld_len[fiu]
      } else {
        have_coords = true
      }
    }
  } else {
    let kbase: usize = sp - arr_nargs
    rep_idx = kbase - 1usize; pat_idx = kbase - 2usize; base_sp = pat_idx
    let rk: i32 = vm_build_arr_key(kbase, arr_nargs, st_tag, st_num, st_bank, st_off, st_len, var_tag, var_num, var_bank, var_off, var_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, &mut sb1, &mut so1, &mut sl1)
    if rk != OK { return rk }
    hslot_i = arr_find_or_insert(a, sb1[0usize], so1[0usize], sl1[0usize], ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len)
    if hslot_i < 0i32 { return hslot_i }
    let su: usize = hslot_i as usize
    vt = ht_vtag[su]; vn = ht_vnum[su]; vb = ht_vbank[su]; vo = ht_voff[su]; vl = ht_vlen[su]
  }
  if !have_coords {
    let rv: i32 = val_to_str(vt, vn, vb, vo as usize, vl as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if rv != OK { return rv }
    tb = sb1[0usize]; to = so1[0usize]; tl = sl1[0usize]
  }

  let rpat: i32 = val_to_str(st_tag[pat_idx], st_num[pat_idx], st_bank[pat_idx], st_off[pat_idx] as usize, st_len[pat_idx] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
  if rpat != OK { return rpat }
  let rrep: i32 = val_to_str(st_tag[rep_idx], st_num[rep_idx], st_bank[rep_idx], st_off[rep_idx] as usize, st_len[rep_idx] as usize, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
  if rrep != OK { return rrep }

  let rsub: i32 = vm_sub_string(
    is_gsub, sb1[0usize], so1[0usize], sl1[0usize], sb2[0usize], so2[0usize], sl2[0usize], tb, to, tl,
    const_str, inp_buf, tmp_str, tmp_len, perm_str,
    re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr,
    &mut out_o, &mut out_l, &mut out_c
  )
  if rsub != OK { return rsub }

  if out_c[0usize] > 0usize {
    if tgt_kind == SUB_TGT_FIELD0 || (tgt_kind == SUB_TGT_FIELD && fiu == 0usize) {
      fld_tag[0usize] = V_STR; fld_num[0usize] = 0.0f64
      fld_bank[0usize] = SB_TMP; fld_off[0usize] = out_o[0usize] as u32; fld_len[0usize] = out_l[0usize] as u32
      vm_flags[0usize] = 0usize; vm_flags[1usize] = 0usize
    } else if tgt_kind == SUB_TGT_FIELD {
      if fiu > vm_flags[2usize] {
        for k in (vm_flags[2usize] + 1usize)..fiu {
          fld_tag[k] = V_STR; fld_num[k] = 0.0f64; fld_bank[k] = SB_TMP; fld_off[k] = 0u32; fld_len[k] = 0u32
        }
        vm_flags[2usize] = fiu; var_tag[VAR_NF] = V_NUM; var_num[VAR_NF] = fiu as f64
      }
      fld_tag[fiu] = V_STR; fld_num[fiu] = 0.0f64
      fld_bank[fiu] = SB_TMP; fld_off[fiu] = out_o[0usize] as u32; fld_len[fiu] = out_l[0usize] as u32
      vm_flags[1usize] = 1usize
    } else if tgt_kind == SUB_TGT_VAR {
      let vid: usize = a as usize
      let rp = save_string(vid, SB_TMP, out_o[0], out_l[0], const_str, inp_buf, tmp_str,
          perm_str, perm_len, var_bank, var_off, var_len, slots)
      if rp != OK { return rp }
      var_tag[vid] = V_STR; var_num[vid] = 0.0f64
    } else if tgt_kind == SUB_TGT_LOCAL {
      let li: usize = loc_base + (a as usize)
      loc_tag[li] = V_STR; loc_num[li] = 0.0f64
      loc_bank[li] = SB_TMP; loc_off[li] = out_o[0usize] as u32; loc_len[li] = out_l[0usize] as u32
    } else {
      let su: usize = hslot_i as usize
      let rp: i32 = persist_str(SB_TMP, out_o[0usize], out_l[0usize], const_str, inp_buf, tmp_str, perm_str, perm_len, &mut pb1, &mut po1)
      if rp != OK { return rp }
      ht_vtag[su] = V_STR; ht_vnum[su] = 0.0f64
      ht_vbank[su] = pb1[0usize]; ht_voff[su] = po1[0usize] as u32; ht_vlen[su] = out_l[0usize] as u32
    }
  }
  st_tag[base_sp] = V_NUM; st_num[base_sp] = out_c[0usize] as f64
  sp_out[0usize] = base_sp + 1usize
  OK
}

fn vm_exec_bi(
  a: u32, nargs: usize, base: usize,
  const_str: &[u8], inp_buf: &[u8],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  vm_flags: &mut [usize; 5],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &[u8], var_off: &[u32], var_len: &[u32],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1], perm_str: &[u8],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &mut [u8], st_off: &mut [u32], st_len: &mut [u32]
) -> i32 {
  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let mut sb2: [u8; 1] = [0u8]; let mut so2: [usize; 1] = [0usize]; let mut sl2: [usize; 1] = [0usize]
  let mut span: [usize; 2] = [0usize, 0usize]
  if sb1.len() < 1usize || so1.len() < 1usize || sl1.len() < 1usize ||
     sb2.len() < 1usize || so2.len() < 1usize || sl2.len() < 1usize ||
     span.len() < 2usize || vm_flags.len() < 5usize || tmp_len.len() < 1usize ||
     gen_ctr.len() < 1usize ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS {
    return ERR_CAPACITY
  }
  if base + 3usize >= MAX_STACK { return ERR_CAPACITY }
  if a == BI_LENGTH {
    let mut lres: usize = 0usize
    if nargs == 0usize {
      let rr: i32 = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
      if rr != OK { return rr }
      lres = fld_len[0usize] as usize
    } else {
      let r1: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
      if r1 != OK { return r1 }
      lres = sl1[0usize]
    }
    st_tag[base] = V_NUM; st_num[base] = lres as f64
    return OK
  }
  if a == BI_SUBSTR {
    if nargs < 2usize || nargs > 3usize { return ERR_RUNTIME }
    let r1: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if r1 != OK { return r1 }
    let m_i: i64 = val_to_num(st_tag[base + 1usize], st_num[base + 1usize], st_bank[base + 1usize], st_off[base + 1usize] as usize, st_len[base + 1usize] as usize, const_str, inp_buf, tmp_str, perm_str) as i64
    let start0: usize = if m_i <= 1i64 { 0usize } else { (m_i - 1i64) as usize }
    let slen: usize = sl1[0usize]
    let mut take: usize = if start0 >= slen { 0usize } else { slen - start0 }
    if nargs == 3usize {
      let n_i: i64 = val_to_num(st_tag[base + 2usize], st_num[base + 2usize], st_bank[base + 2usize], st_off[base + 2usize] as usize, st_len[base + 2usize] as usize, const_str, inp_buf, tmp_str, perm_str) as i64
      if n_i <= 0i64 { take = 0usize }
      else if (n_i as usize) < take { take = n_i as usize }
    }
    st_tag[base] = V_STR; st_num[base] = 0.0f64
    st_bank[base] = sb1[0usize]
    st_off[base] = (so1[0usize] + (if start0 < slen { start0 } else { slen })) as u32
    st_len[base] = take as u32
    return OK
  }
  if a == BI_INDEX {
    if nargs != 2usize { return ERR_RUNTIME }
    let r1: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if r1 != OK { return r1 }
    let r2: i32 = val_to_str(st_tag[base + 1usize], st_num[base + 1usize], st_bank[base + 1usize], st_off[base + 1usize] as usize, st_len[base + 1usize] as usize, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
    if r2 != OK { return r2 }
    let hlen: usize = sl1[0usize]
    let nlen: usize = sl2[0usize]
    let mut found_pos: usize = 0usize
    if nlen == 0usize {
      found_pos = 1usize
    } else if nlen <= hlen {
      let limit: usize = hlen - nlen + 1usize
      for i in 0usize..limit {
        if bank_eq(sb1[0usize], so1[0usize] + i, nlen, sb2[0usize], so2[0usize], nlen, const_str, inp_buf, tmp_str, perm_str) {
          found_pos = i + 1usize
          break
        }
      }
    }
    st_tag[base] = V_NUM; st_num[base] = found_pos as f64
    return OK
  }
  if a == BI_MATCH {
    if nargs != 2usize { return ERR_RUNTIME }
    let r1: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if r1 != OK { return r1 }
    let r2: i32 = val_to_str(st_tag[base + 1usize], st_num[base + 1usize], st_bank[base + 1usize], st_off[base + 1usize] as usize, st_len[base + 1usize] as usize, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
    if r2 != OK { return r2 }
    let mr: i32 = re_match_dyn_bank(sb1[0usize], so1[0usize], sl1[0usize], sb2[0usize], so2[0usize], sl2[0usize], const_str, inp_buf, tmp_str, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr, &mut span)
    if mr < 0i32 { return mr }
    if mr == 1i32 {
      let rs_val: f64 = (span[0usize] + 1usize) as f64
      let rl_val: f64 = (span[1usize] - span[0usize]) as f64
      var_tag[VAR_RSTART] = V_NUM; var_num[VAR_RSTART] = rs_val
      var_tag[VAR_RLENGTH] = V_NUM; var_num[VAR_RLENGTH] = rl_val
      st_tag[base] = V_NUM; st_num[base] = rs_val
    } else {
      var_tag[VAR_RSTART] = V_NUM; var_num[VAR_RSTART] = 0.0f64
      var_tag[VAR_RLENGTH] = V_NUM; var_num[VAR_RLENGTH] = -1.0f64
      st_tag[base] = V_NUM; st_num[base] = 0.0f64
    }
    return OK
  }
  if a == BI_SPRINTF {
    if nargs == 0usize { return ERR_RUNTIME }
    let rf: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if rf != OK { return rf }
    let mut out_n: usize = 0usize
    region spr2 {
      let mut pbuf = alloc<u8>(8192usize) in spr2
      let n: i32 = awk_sprintf_impl(sb1[0usize], so1[0usize], sl1[0usize], base + 1usize, nargs - 1usize, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, pbuf, 0usize, 8192usize)
      if n < 0i32 { return n }
      out_n = n as usize
      let p0: usize = tmp_len[0usize]
      if p0 + out_n > MAX_TMP_STR { return ERR_CAPACITY }
      let _cp: usize = copy_bytes(tmp_str, p0, pbuf, 0usize, out_n)
      tmp_len[0usize] = p0 + out_n
      st_off[base] = p0 as u32
    }
    st_tag[base] = V_STR; st_num[base] = 0.0f64
    st_bank[base] = SB_TMP; st_len[base] = out_n as u32
    return OK
  }
  if a == BI_TOLOWER || a == BI_TOUPPER {
    if nargs != 1usize { return ERR_RUNTIME }
    let r1: i32 = val_to_str(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
    if r1 != OK { return r1 }
    let p0: usize = tmp_len[0usize]
    let slen: usize = sl1[0usize]
    if p0 + slen > MAX_TMP_STR { return ERR_CAPACITY }
    for i in 0usize..slen {
      let mut ch: u8 = bank_byte(sb1[0usize], so1[0usize] + i, const_str, inp_buf, tmp_str, perm_str)
      if a == BI_TOLOWER && ch >= 65u8 && ch <= 90u8 { ch = ch + 32u8 }
      if a == BI_TOUPPER && ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
      tmp_str[p0 + i] = ch
    }
    tmp_len[0usize] = p0 + slen
    st_tag[base] = V_STR; st_num[base] = 0.0f64
    st_bank[base] = SB_TMP; st_off[base] = p0 as u32; st_len[base] = slen as u32
    return OK
  }
  if nargs != 1usize { return ERR_RUNTIME }
  let v: f64 = val_to_num(st_tag[base], st_num[base], st_bank[base], st_off[base] as usize, st_len[base] as usize, const_str, inp_buf, tmp_str, perm_str)
  let mut res: f64 = 0.0f64
  if a == BI_INT { res = (v as i64) as f64 }
  else if a == BI_SIN { res = pure_sin(v) }
  else if a == BI_COS { res = pure_cos(v) }
  else { res = pure_sqrt(v) }
  st_tag[base] = V_NUM; st_num[base] = res
  OK
}

// Unsupplied array parameters live in their own call frame. A reference
// passed by a caller keeps the caller's ID and survives the return.
fn discard_arrays(first: usize, states: &mut [u8], owners: &[u16], count: &mut [usize; 1]) {
  for slot in 0..states.len() {
    if states[slot] == 1 && (owners[slot] as usize) >= MAX_ARRS + first {
      states[slot] = 2
      count[0] -= 1
    }
  }
}

fn vm_exec(
  start_pc: usize, start_sp: usize,
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  num_pool: &[f64], const_str: &[u8], inp_buf: &[u8],
  fn_entry_pc: &[u32], fn_param_cnt: &[u32],
  re_base: &[u32], re_len: &[u32],
  re_op: &mut [u8], re_a: &mut [u32], re_b: &mut [u32], re_cls: &mut [u8],
  dfa_mode: &[u8], dfa_acc: &[u8], dfa_trans: &[u8],
  re_work_u32: &mut [u32], gen_ctr: &mut [u32; 1],
  vm_flags: &mut [usize; 5],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32], slots: &mut [StringSlot],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &mut [u8], st_off: &mut [u32], st_len: &mut [u32],
  sp_out: &mut [usize; 1],
  loc_tag: &mut [u8], loc_num: &mut [f64], loc_bank: &mut [u8], loc_off: &mut [u32], loc_len: &mut [u32],
  call_ret_pc: &mut [usize], call_loc_base: &mut [usize],
  fi_slots: &mut [u32], fi_base: &mut [usize], fi_pos: &mut [usize], fi_end: &mut [usize],
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool
) -> i32 {
  let mut pc: usize = start_pc
  let mut sp: usize = start_sp
  let mut cdepth: usize = 0usize
  let mut first_owned = MAX_LOCALS
  let mut loc_base: usize = 0usize
  let mut fi_top: usize = 0usize

  let mut sb1: [u8; 1] = [0u8]; let mut so1: [usize; 1] = [0usize]; let mut sl1: [usize; 1] = [0usize]
  let mut sb2: [u8; 1] = [0u8]; let mut so2: [usize; 1] = [0usize]; let mut sl2: [usize; 1] = [0usize]
  let mut pb1: [u8; 1] = [0u8]; let mut po1: [usize; 1] = [0usize]
  let mut span: [usize; 2] = [0usize, 0usize]
  let mut cv: [f64; 1] = [0.0f64]

  if sb1.len() < 1usize || so1.len() < 1usize || sl1.len() < 1usize ||
     sb2.len() < 1usize || so2.len() < 1usize || sl2.len() < 1usize ||
     pb1.len() < 1usize || po1.len() < 1usize || span.len() < 2usize || cv.len() < 1usize ||
     vm_flags.len() < 5usize || sp_out.len() < 1usize || tmp_len.len() < 1usize ||
     perm_len.len() < 1usize || ht_count.len() < 1usize || gen_ctr.len() < 1usize ||
     out_len.len() < 1usize ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     loc_tag.len() < MAX_LOCALS || loc_num.len() < MAX_LOCALS || loc_bank.len() < MAX_LOCALS ||
     loc_off.len() < MAX_LOCALS || loc_len.len() < MAX_LOCALS ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP || ht_koff.len() < ARR_HT_CAP ||
     ht_klen.len() < ARR_HT_CAP || ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP || ht_vlen.len() < ARR_HT_CAP ||
     code_op.len() < MAX_CODE || code_a.len() < MAX_CODE || code_b.len() < MAX_CODE {
    return ERR_CAPACITY
  }

  while true {
    if pc >= MAX_CODE { return ERR_RUNTIME }
    if sp >= MAX_STACK { return ERR_CAPACITY }
    let mut op = code_op[pc]
    let mut a = code_a[pc]
    let b = code_b[pc]
    pc += 1

    if (a as usize) >= MAX_ARRS &&
        (op == OP_LOAD_ARR || op == OP_IN_ARR || op == OP_DEL_ARR ||
         op == OP_DEL_ARR_ALL || op == OP_STORE_ARR || op == OP_LEN_ARR ||
         op == OP_INC_ARR || op == OP_COMPOUND_ARR || op == OP_FORIN_INIT ||
         op == OP_SPLIT || op == OP_ARRAY_REF ||
         (op == OP_SUB_OP && (b >> 8u32) == SUB_TGT_ARR)) {
      let index = loc_base + ((a as usize) - MAX_ARRS)
      if index >= loc_tag.len() || loc_tag[index] != V_ARRAY { return ERR_ASSIGNMENT }
      a = loc_off[index]
    }
    if op == OP_ARRAY_REF {
      if sp >= MAX_STACK { return ERR_CAPACITY }
      st_tag[sp] = V_ARRAY
      st_num[sp] = 0.0
      st_bank[sp] = SB_TMP
      st_off[sp] = a
      st_len[sp] = 0
      sp += 1
      continue
    }
    if op == OP_CALL_BI && a == BI_LENGTH && b == 1 && sp > 0 && st_tag[sp-1] == V_ARRAY {
      sp -= 1
      op = OP_LEN_ARR
      a = st_off[sp]
    }

    if op == OP_HALT {
      sp_out[0usize] = sp
      return VM_DONE
    }
    if op == OP_FIELD_MATCH_RE || op == OP_FIELD_NMATCH_RE {
      let rid: usize = a as usize
      let fiu: usize = b as usize
      pc = pc + 2usize
      let rs: i32 = vm_ensure_split_to(fiu, vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
      if rs != OK { return rs }
      let mut fb: u8 = SB_TMP
      let mut fo: usize = 0usize
      let mut fl: usize = 0usize
      if fiu <= vm_flags[2usize] {
        let r1: i32 = val_to_str(fld_tag[fiu], fld_num[fiu], fld_bank[fiu], fld_off[fiu] as usize, fld_len[fiu] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
        if r1 != OK { return r1 }
        fb = sb1[0usize]; fo = so1[0usize]; fl = sl1[0usize]
      }
      let mut m: bool = false
      let mut dfa_done: bool = false
      if rid < DFA_MAX_REGS && dfa_mode[rid] == 1u8 {
        let dm: i32 = if fb == SB_INPUT {
          dfa_match_bol(rid, dfa_acc, dfa_trans, inp_buf, fo, fl)
        } else if fb == SB_CONST {
          dfa_match_bol(rid, dfa_acc, dfa_trans, const_str, fo, fl)
        } else if fb == SB_TMP {
          dfa_match_bol(rid, dfa_acc, dfa_trans, tmp_str, fo, fl)
        } else {
          dfa_match_bol(rid, dfa_acc, dfa_trans, perm_str, fo, fl)
        }
        if dm >= 0i32 { m = dm == 1i32; dfa_done = true }
      }
      if !dfa_done {
        let rbase: usize = re_base[rid] as usize
        let rlen: usize = re_len[rid] as usize
        let mr: i32 = if fb == SB_INPUT {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, inp_buf, fo, fl, 0usize, &mut span, re_work_u32, gen_ctr)
        } else if fb == SB_CONST {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, const_str, fo, fl, 0usize, &mut span, re_work_u32, gen_ctr)
        } else if fb == SB_TMP {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, tmp_str, fo, fl, 0usize, &mut span, re_work_u32, gen_ctr)
        } else {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, perm_str, fo, fl, 0usize, &mut span, re_work_u32, gen_ctr)
        }
        if mr < 0i32 { return mr }
        m = mr == 1i32
      }
      if sp >= MAX_STACK { return ERR_CAPACITY }
      let res: bool = if op == OP_FIELD_NMATCH_RE { !m } else { m }
      st_tag[sp] = V_NUM; st_num[sp] = if res { 1.0f64 } else { 0.0f64 }
      st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
      sp = sp + 1usize
      continue
    }
    if op == OP_LOAD_FIELD_CONST {
      let fiu: usize = a as usize
      pc = pc + 1usize
      if sp >= MAX_STACK { return ERR_CAPACITY }
      let rs: i32 = vm_ensure_split_to(fiu, vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
      if rs != OK { return rs }
      if fiu <= vm_flags[2usize] {
        if fiu >= MAX_FIELDS { return ERR_CAPACITY }
        st_tag[sp] = fld_tag[fiu]; st_num[sp] = fld_num[fiu]
        st_bank[sp] = fld_bank[fiu]; st_off[sp] = fld_off[fiu]; st_len[sp] = fld_len[fiu]
      } else {
        st_tag[sp] = V_STR; st_num[sp] = 0.0f64
        st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
      }
      sp = sp + 1usize
      continue
    }
    if op == OP_NEXT || op == OP_NEXTFILE {
      sp_out[0usize] = sp
      if first_owned <= loc_base { discard_arrays(0, ht_state, ht_aid, ht_count) }
      return if op == OP_NEXT { VM_NEXT } else { VM_NEXTFILE }
    }
    if op == OP_EXIT {
      if a != 0u32 && sp > 0usize {
        sp = sp - 1usize
        if sp >= MAX_STACK { return ERR_CAPACITY }
        let ec: f64 = val_to_num(st_tag[sp], st_num[sp], st_bank[sp], st_off[sp] as usize, st_len[sp] as usize, const_str, inp_buf, tmp_str, perm_str)
        vm_flags[3usize] = (ec as i64) as usize
      }
      sp_out[0usize] = sp
      if first_owned <= loc_base { discard_arrays(0, ht_state, ht_aid, ht_count) }
      return VM_EXIT
    }

    if op == OP_PUSH_NUM || op == OP_PUSH_STR || op == OP_PUSH_UNINIT {
      if sp >= MAX_STACK { return ERR_CAPACITY }
      if op == OP_PUSH_NUM {
        st_tag[sp] = V_NUM; st_num[sp] = num_pool[a as usize]
        st_bank[sp] = SB_CONST; st_off[sp] = 0u32; st_len[sp] = 0u32
      } else if op == OP_PUSH_STR {
        st_tag[sp] = V_STR; st_num[sp] = 0.0f64
        st_bank[sp] = SB_CONST; st_off[sp] = a; st_len[sp] = b
      } else {
        st_tag[sp] = V_UNINIT; st_num[sp] = 0.0f64
        st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
      }
      sp = sp + 1usize
      continue
    }
    if op == OP_POP {
      if sp > 0usize { sp = sp - 1usize }
      continue
    }
    if op == OP_DUP {
      if sp == 0usize || sp >= MAX_STACK { return ERR_CAPACITY }
      let p1: usize = sp - 1usize
      if p1 >= MAX_STACK { return ERR_CAPACITY }
      st_tag[sp] = st_tag[p1]; st_num[sp] = st_num[p1]
      st_bank[sp] = st_bank[p1]; st_off[sp] = st_off[p1]; st_len[sp] = st_len[p1]
      sp = sp + 1usize
      continue
    }

    if ((op == OP_LOAD_VAR || op == OP_STORE_VAR || op == OP_INC_VAR || op == OP_COMPOUND_VAR) &&
        a as usize == VAR_NF) || ((op == OP_STORE_VAR || op == OP_INC_VAR || op == OP_COMPOUND_VAR) &&
        (a as usize == VAR_FS || a as usize == VAR_RS) && fld_bank[0] == SB_INPUT) {
      let rs: i32 = vm_ensure_split(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
      if rs != OK { return rs }
    }
    // Preserve the separator from the last field edit even when $0
    // has not been read since. Later edits use the new OFS.
    if (op == OP_STORE_VAR || op == OP_INC_VAR || op == OP_COMPOUND_VAR) && a as usize == VAR_OFS && vm_flags[1] != 0 {
      let rc = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
      if rc != OK { return rc }
    }
    if op == OP_LOAD_VAR {
      let vid: usize = a as usize
      if sp >= MAX_STACK { return ERR_CAPACITY }
      let rc = load_variable(vid, sp, code_op[pc], code_a[pc], var_tag, var_num,
          var_bank, var_off, var_len, slots, perm_str, tmp_str, tmp_len,
          st_tag, st_num, st_bank, st_off, st_len)
      if rc != OK { return rc }
      sp = sp + 1usize
      continue
    }

    if op == OP_STORE_VAR {
      let vid: usize = a as usize
      if vid >= MAX_VARS { return ERR_CAPACITY }
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let top: usize = sp - 1usize
      if top >= MAX_STACK { return ERR_CAPACITY }
      let t: u8 = st_tag[top]
      var_tag[vid] = t; var_num[vid] = st_num[top]
      if t == V_STR || t == V_NUMSTR || t == V_FIELD_RAW {
        let rc = save_string(vid, st_bank[top], st_off[top] as usize, st_len[top] as usize,
            const_str, inp_buf, tmp_str, perm_str, perm_len, var_bank, var_off, var_len, slots)
        if rc != OK { return rc }
      } else {
        var_bank[vid] = SB_PERM; var_off[vid] = 0u32; var_len[vid] = 0u32
      }
      if vid == VAR_NF {
        let value = val_to_num(var_tag[vid], var_num[vid], var_bank[vid], var_off[vid] as usize, var_len[vid] as usize, const_str, inp_buf, tmp_str, perm_str)
        let resized = resize_fields(value, vm_flags, var_tag, var_num, fld_tag, fld_num, fld_bank, fld_off, fld_len)
        if resized != OK { return resized }
      }
      continue
    }

    if op == OP_LOAD_LOCAL {
      let idx: usize = loc_base + (a as usize)
      if idx >= MAX_LOCALS { return ERR_CAPACITY }
      if loc_tag[idx] == V_ARRAY && (op != OP_LOAD_LOCAL || b == 0) { return ERR_ASSIGNMENT }
      if sp >= MAX_STACK { return ERR_CAPACITY }
      st_tag[sp] = loc_tag[idx]; st_num[sp] = loc_num[idx]
      st_bank[sp] = loc_bank[idx]; st_off[sp] = loc_off[idx]; st_len[sp] = loc_len[idx]
      sp = sp + 1usize
      continue
    }

    if op == OP_STORE_LOCAL {
      let idx: usize = loc_base + (a as usize)
      if idx >= MAX_LOCALS { return ERR_CAPACITY }
      if loc_tag[idx] == V_ARRAY && (op != OP_LOAD_LOCAL || b == 0) { return ERR_ASSIGNMENT }
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let top: usize = sp - 1usize
      if top >= MAX_STACK { return ERR_CAPACITY }
      loc_tag[idx] = st_tag[top]; loc_num[idx] = st_num[top]
      loc_bank[idx] = st_bank[top]; loc_off[idx] = st_off[top]; loc_len[idx] = st_len[top]
      continue
    }

    if op == OP_LOAD_FIELD {
      if sp == 0usize { return ERR_RUNTIME }
      sp = sp - 1usize
      if sp >= MAX_STACK { return ERR_CAPACITY }
      let fi_f: f64 = val_to_num(st_tag[sp], st_num[sp], st_bank[sp], st_off[sp] as usize, st_len[sp] as usize, const_str, inp_buf, tmp_str, perm_str)
      let fi: i64 = fi_f as i64
      if fi < 0i64 { return ERR_RUNTIME }
      let fiu: usize = fi as usize
      if fiu == 0usize {
        let rr: i32 = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
        if rr != OK { return rr }
        st_tag[sp] = fld_tag[0usize]; st_num[sp] = fld_num[0usize]
        st_bank[sp] = fld_bank[0usize]; st_off[sp] = fld_off[0usize]; st_len[sp] = fld_len[0usize]
        sp = sp + 1usize
      } else {
        let rs: i32 = vm_ensure_split_to(fiu, vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
        if rs != OK { return rs }
        if fiu <= vm_flags[2usize] {
          if fiu >= MAX_FIELDS { return ERR_CAPACITY }
          st_tag[sp] = fld_tag[fiu]; st_num[sp] = fld_num[fiu]
          st_bank[sp] = fld_bank[fiu]; st_off[sp] = fld_off[fiu]; st_len[sp] = fld_len[fiu]
        } else {
          st_tag[sp] = V_STR; st_num[sp] = 0.0f64
          st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
        }
        sp = sp + 1usize
      }
      continue
    }

    if op == OP_STORE_FIELD {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let vidx: usize = sp - 1usize
      let iidx: usize = sp - 2usize
      if vidx >= MAX_STACK || iidx >= MAX_STACK { return ERR_CAPACITY }
      let fi: i64 = val_to_num(st_tag[iidx], st_num[iidx], st_bank[iidx], st_off[iidx] as usize, st_len[iidx] as usize, const_str, inp_buf, tmp_str, perm_str) as i64
      if fi < 0i64 || (fi as usize) >= MAX_FIELDS { return ERR_CAPACITY }
      let fiu: usize = fi as usize
      let vt: u8 = st_tag[vidx]; let vn: f64 = st_num[vidx]
      let vb: u8 = st_bank[vidx]; let vo: u32 = st_off[vidx]; let vl: u32 = st_len[vidx]
      if fiu == 0usize {
        let r0: i32 = val_to_str(vt, vn, vb, vo as usize, vl as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
        if r0 != OK { return r0 }
        fld_tag[0usize] = V_STR; fld_num[0usize] = 0.0f64
        fld_bank[0usize] = sb1[0usize]; fld_off[0usize] = so1[0usize] as u32; fld_len[0usize] = sl1[0usize] as u32
        vm_flags[0usize] = 0usize // mark needs re-split
        vm_flags[1usize] = 0usize
      } else {
        let rs: i32 = vm_ensure_split(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
        if rs != OK { return rs }
        let old_nf: usize = vm_flags[2usize]
        if fiu > old_nf {
          for k in (old_nf + 1usize)..fiu {
            fld_tag[k] = V_STR; fld_num[k] = 0.0f64; fld_bank[k] = SB_TMP; fld_off[k] = 0u32; fld_len[k] = 0u32
          }
          vm_flags[2usize] = fiu
          var_tag[VAR_NF] = V_NUM; var_num[VAR_NF] = fiu as f64
        }
        fld_tag[fiu] = vt; fld_num[fiu] = vn; fld_bank[fiu] = vb; fld_off[fiu] = vo; fld_len[fiu] = vl
        vm_flags[1usize] = 1usize // mark $0 dirty
      }
      st_tag[iidx] = vt; st_num[iidx] = vn; st_bank[iidx] = vb; st_off[iidx] = vo; st_len[iidx] = vl
      sp = iidx + 1usize
      continue
    }

    if op == OP_LOAD_ARR || op == OP_IN_ARR || op == OP_DEL_ARR {
      let nargs: usize = b as usize
      if nargs > sp { return ERR_RUNTIME }
      let base: usize = sp - nargs
      if base >= MAX_STACK { return ERR_CAPACITY }
      let rk: i32 = vm_build_arr_key(base, nargs, st_tag, st_num, st_bank, st_off, st_len, var_tag, var_num, var_bank, var_off, var_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, &mut sb1, &mut so1, &mut sl1)
      if rk != OK { return rk }
      // An ordinary read materializes an empty element. Membership tests
      // and deletion only look up the key.
      let slot: i32 = if op == OP_LOAD_ARR {
        arr_find_or_insert(a, sb1[0], so1[0], sl1[0],
          ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen,
          ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len)
      } else {
        arr_find(a, sb1[0], so1[0], sl1[0], ht_state, ht_aid, ht_koff, ht_klen,
          const_str, inp_buf, tmp_str, perm_str)
      }
      if op == OP_LOAD_ARR && slot < 0 { return slot }
      if op == OP_DEL_ARR {
        if slot >= 0i32 && (slot as usize) < ARR_HT_CAP {
          ht_state[slot as usize] = 2u8
          if ht_count[0usize] > 0usize { ht_count[0usize] = ht_count[0usize] - 1usize }
        }
        sp = base
      } else if op == OP_IN_ARR {
        st_tag[base] = V_NUM; st_num[base] = if slot >= 0i32 { 1.0f64 } else { 0.0f64 }
        st_bank[base] = SB_TMP; st_off[base] = 0u32; st_len[base] = 0u32
        sp = base + 1usize
      } else {
        if slot >= 0i32 {
          let su: usize = slot as usize
          if su >= ARR_HT_CAP { return ERR_CAPACITY }
          st_tag[base] = ht_vtag[su]; st_num[base] = ht_vnum[su]
          st_bank[base] = ht_vbank[su]; st_off[base] = ht_voff[su]; st_len[base] = ht_vlen[su]
        } else {
          st_tag[base] = V_UNINIT; st_num[base] = 0.0f64
          st_bank[base] = SB_TMP; st_off[base] = 0u32; st_len[base] = 0u32
        }
        sp = base + 1usize
      }
      continue
    }

    if op == OP_STORE_ARR {
      let nargs: usize = b as usize
      if sp == 0usize || nargs >= sp { return ERR_RUNTIME }
      let vidx: usize = sp - 1usize
      let base: usize = vidx - nargs
      if vidx >= MAX_STACK || base >= MAX_STACK { return ERR_CAPACITY }
      let rk: i32 = vm_build_arr_key(base, nargs, st_tag, st_num, st_bank, st_off, st_len, var_tag, var_num, var_bank, var_off, var_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, &mut sb1, &mut so1, &mut sl1)
      if rk != OK { return rk }
      let slot: i32 = arr_find_or_insert(a, sb1[0usize], so1[0usize], sl1[0usize], ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len)
      if slot < 0i32 { return slot }
      let su: usize = slot as usize
      if su >= ARR_HT_CAP { return ERR_CAPACITY }
      let vt: u8 = st_tag[vidx]
      ht_vtag[su] = vt; ht_vnum[su] = st_num[vidx]
      if vt == V_STR || vt == V_NUMSTR || vt == V_FIELD_RAW {
        let rp: i32 = persist_str(st_bank[vidx], st_off[vidx] as usize, st_len[vidx] as usize, const_str, inp_buf, tmp_str, perm_str, perm_len, &mut pb1, &mut po1)
        if rp != OK { return rp }
        ht_vbank[su] = pb1[0usize]; ht_voff[su] = po1[0usize] as u32; ht_vlen[su] = st_len[vidx]
      } else {
        ht_vbank[su] = SB_PERM; ht_voff[su] = 0u32; ht_vlen[su] = 0u32
      }
      st_tag[base] = ht_vtag[su]; st_num[base] = ht_vnum[su]
      st_bank[base] = ht_vbank[su]; st_off[base] = ht_voff[su]; st_len[base] = ht_vlen[su]
      sp = base + 1usize
      continue
    }

    if op == OP_DEL_ARR_ALL || op == OP_LEN_ARR {
      let mut cnt: usize = 0usize
      for i in 0usize..ARR_HT_CAP {
        if ht_state[i] == 1u8 && (ht_aid[i] as u32) == a {
          if op == OP_DEL_ARR_ALL {
            ht_state[i] = 2u8
            if ht_count[0usize] > 0usize { ht_count[0usize] = ht_count[0usize] - 1usize }
          } else {
            cnt = cnt + 1usize
          }
        }
      }
      if op == OP_LEN_ARR {
        if sp >= MAX_STACK { return ERR_CAPACITY }
        st_tag[sp] = V_NUM; st_num[sp] = cnt as f64
        st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
        sp = sp + 1usize
      }
      continue
    }

    // Arithmetic ops
    if op == OP_ADD || op == OP_SUB || op == OP_MUL || op == OP_DIV || op == OP_MOD || op == OP_POW {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p2: usize = sp - 1usize
      let p1: usize = sp - 2usize
      if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
      let v1: f64 = val_to_num(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, const_str, inp_buf, tmp_str, perm_str)
      let v2: f64 = val_to_num(st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize, const_str, inp_buf, tmp_str, perm_str)
      let mut res: f64 = 0.0f64
      if op == OP_ADD { res = v1 + v2 }
      else if op == OP_SUB { res = v1 - v2 }
      else if op == OP_MUL { res = v1 * v2 }
      else if op == OP_DIV {
        if v2 == 0.0f64 { return ERR_DIV_ZERO }
        res = v1 / v2
      } else if op == OP_MOD {
        if v2 == 0.0f64 { return ERR_DIV_ZERO }
        res = pure_fmod(v1, v2)
      } else {
        res = pure_pow(v1, v2)
      }
      st_tag[p1] = V_NUM; st_num[p1] = res
      sp = p1 + 1usize
      continue
    }

    if op == OP_NEG || op == OP_POS {
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p1: usize = sp - 1usize
      if p1 >= MAX_STACK { return ERR_CAPACITY }
      let v1: f64 = val_to_num(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, const_str, inp_buf, tmp_str, perm_str)
      st_tag[p1] = V_NUM; st_num[p1] = if op == OP_NEG { -v1 } else { v1 }
      continue
    }

    if op == OP_NOT || op == OP_TO_BOOL {
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p1: usize = sp - 1usize
      if p1 >= MAX_STACK { return ERR_CAPACITY }
      let tr: bool = stack_truth(p1, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
      let res_b: bool = if op == OP_NOT { !tr } else { tr }
      st_tag[p1] = V_NUM; st_num[p1] = if res_b { 1.0f64 } else { 0.0f64 }
      continue
    }

    if op == OP_CONCAT {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p2: usize = sp - 1usize
      let p1: usize = sp - 2usize
      if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
      let r1: i32 = val_to_str(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
      if r1 != OK { return r1 }
      let r2: i32 = val_to_str(st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
      if r2 != OK { return r2 }
      let tot: usize = sl1[0usize] + sl2[0usize]
      let dst0: usize = tmp_len[0usize]
      if dst0 + tot > MAX_TMP_STR { return ERR_CAPACITY }
      let p_mid: usize = copy_to_tmp(tmp_str, dst0, sb1[0usize], so1[0usize], sl1[0usize], const_str, inp_buf, perm_str)
      let _p_end: usize = copy_to_tmp(tmp_str, p_mid, sb2[0usize], so2[0usize], sl2[0usize], const_str, inp_buf, perm_str)
      tmp_len[0usize] = dst0 + tot
      st_tag[p1] = V_STR; st_num[p1] = 0.0f64
      st_bank[p1] = SB_TMP; st_off[p1] = dst0 as u32; st_len[p1] = tot as u32
      sp = p1 + 1usize
      continue
    }

    // Comparisons
    if op == OP_EQ || op == OP_NE || op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p2: usize = sp - 1usize
      let p1: usize = sp - 2usize
      if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
      let cmp: i32 = awk_compare(
        st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize,
        st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize,
        const_str, inp_buf, tmp_str, tmp_len, perm_str
      )
      let ok: bool = if op == OP_EQ { cmp == 0i32 }
        else if op == OP_NE { cmp != 0i32 }
        else if op == OP_LT { cmp < 0i32 }
        else if op == OP_LE { cmp <= 0i32 }
        else if op == OP_GT { cmp > 0i32 }
        else { cmp >= 0i32 }
      st_tag[p1] = V_NUM; st_num[p1] = if ok { 1.0f64 } else { 0.0f64 }
      sp = p1 + 1usize
      continue
    }

    // Precompiled regex match (~ /re/ and !~ /re/)
    if op == OP_MATCH_RE || op == OP_NMATCH_RE {
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p1: usize = sp - 1usize
      if p1 >= MAX_STACK { return ERR_CAPACITY }
      let r1: i32 = val_to_str(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
      if r1 != OK { return r1 }
      let m_b: u8 = sb1[0usize]; let m_o: usize = so1[0usize]; let m_l: usize = sl1[0usize]
      let rid: usize = a as usize
      let mut m: bool = false
      let mut dfa_done: bool = false
      if rid < DFA_MAX_REGS && rid < dfa_mode.len() && dfa_mode[rid] == 1u8 {
        let dm: i32 = if m_b == SB_INPUT {
          dfa_match_bol(rid, dfa_acc, dfa_trans, inp_buf, m_o, m_l)
        } else if m_b == SB_CONST {
          dfa_match_bol(rid, dfa_acc, dfa_trans, const_str, m_o, m_l)
        } else if m_b == SB_TMP {
          dfa_match_bol(rid, dfa_acc, dfa_trans, tmp_str, m_o, m_l)
        } else {
          dfa_match_bol(rid, dfa_acc, dfa_trans, perm_str, m_o, m_l)
        }
        if dm >= 0i32 { m = dm == 1i32; dfa_done = true }
      }
      if !dfa_done {
        if rid >= re_base.len() || rid >= re_len.len() { return ERR_CAPACITY }
        let rbase: usize = re_base[rid] as usize
        let rlen: usize = re_len[rid] as usize
        let mr: i32 = if m_b == SB_INPUT {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, inp_buf, m_o, m_l, 0usize, &mut span, re_work_u32, gen_ctr)
        } else if sb1[0usize] == SB_CONST {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, const_str, so1[0usize], sl1[0usize], 0usize, &mut span, re_work_u32, gen_ctr)
        } else if sb1[0usize] == SB_TMP {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, tmp_str, so1[0usize], sl1[0usize], 0usize, &mut span, re_work_u32, gen_ctr)
        } else {
          re_search_work_checked(re_op, re_a, re_b, re_cls, rbase, rlen, perm_str, so1[0usize], sl1[0usize], 0usize, &mut span, re_work_u32, gen_ctr)
        }
        if mr < 0i32 { return mr }
        m = mr == 1i32
      }
      let res: bool = if op == OP_NMATCH_RE { !m } else { m }
      st_tag[p1] = V_NUM; st_num[p1] = if res { 1.0f64 } else { 0.0f64 }
      continue
    }

    // Dynamic regex match (~ expr / !~ expr)
    if op == OP_MATCH_DYN || op == OP_NMATCH_DYN {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p2: usize = sp - 1usize
      let p1: usize = sp - 2usize
      if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
      let r1: i32 = val_to_str(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
      if r1 != OK { return r1 }
      let r2: i32 = val_to_str(st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize, tmp_str, tmp_len, &mut sb2, &mut so2, &mut sl2)
      if r2 != OK { return r2 }
      let mr: i32 = re_match_dyn_bank(sb1[0usize], so1[0usize], sl1[0usize], sb2[0usize], so2[0usize], sl2[0usize], const_str, inp_buf, tmp_str, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr, &mut span)
      if mr < 0i32 { return mr }
      let matched: bool = mr == 1i32
      let res: bool = if op == OP_NMATCH_DYN { !matched } else { matched }
      st_tag[p1] = V_NUM; st_num[p1] = if res { 1.0f64 } else { 0.0f64 }
      sp = p1 + 1usize
      continue
    }

    // Increment / Decrement & Compound assignment (unified)
    if op == OP_INC_VAR || op == OP_COMPOUND_VAR {
      let vid: usize = a as usize
      if vid >= MAX_VARS { return ERR_CAPACITY }
      let old_v: f64 = val_to_num(var_tag[vid], var_num[vid], var_bank[vid], var_off[vid] as usize, var_len[vid] as usize, const_str, inp_buf, tmp_str, perm_str)
      if op == OP_INC_VAR {
        let new_v: f64 = if (b & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
        var_tag[vid] = V_NUM; var_num[vid] = new_v
        if sp >= MAX_STACK { return ERR_CAPACITY }
        st_tag[sp] = V_NUM; st_num[sp] = if (b & 2u32) != 0u32 { old_v } else { new_v }
        sp = sp + 1usize
      } else {
        if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
        let top: usize = sp - 1usize
        if top >= MAX_STACK { return ERR_CAPACITY }
        let rhs: f64 = val_to_num(st_tag[top], st_num[top], st_bank[top], st_off[top] as usize, st_len[top] as usize, const_str, inp_buf, tmp_str, perm_str)
        let rc: i32 = apply_compound(old_v, rhs, b, &mut cv)
        if rc != OK { return rc }
        var_tag[vid] = V_NUM; var_num[vid] = cv[0usize]
        st_tag[top] = V_NUM; st_num[top] = cv[0usize]
      }
      if vid == VAR_NF {
        let resized = resize_fields(var_num[vid], vm_flags, var_tag, var_num, fld_tag, fld_num, fld_bank, fld_off, fld_len)
        if resized != OK { return resized }
      }
      continue
    }
    if op == OP_INC_LOCAL || op == OP_COMPOUND_LOCAL {
      let idx: usize = loc_base + (a as usize)
      if idx >= MAX_LOCALS { return ERR_CAPACITY }
      if loc_tag[idx] == V_ARRAY && (op != OP_LOAD_LOCAL || b == 0) { return ERR_ASSIGNMENT }
      let old_v: f64 = val_to_num(loc_tag[idx], loc_num[idx], loc_bank[idx], loc_off[idx] as usize, loc_len[idx] as usize, const_str, inp_buf, tmp_str, perm_str)
      if op == OP_INC_LOCAL {
        let new_v: f64 = if (b & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
        loc_tag[idx] = V_NUM; loc_num[idx] = new_v
        if sp >= MAX_STACK { return ERR_CAPACITY }
        st_tag[sp] = V_NUM; st_num[sp] = if (b & 2u32) != 0u32 { old_v } else { new_v }
        sp = sp + 1usize
      } else {
        if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
        let top: usize = sp - 1usize
        if top >= MAX_STACK { return ERR_CAPACITY }
        let rhs: f64 = val_to_num(st_tag[top], st_num[top], st_bank[top], st_off[top] as usize, st_len[top] as usize, const_str, inp_buf, tmp_str, perm_str)
        let rc: i32 = apply_compound(old_v, rhs, b, &mut cv)
        if rc != OK { return rc }
        loc_tag[idx] = V_NUM; loc_num[idx] = cv[0usize]
        st_tag[top] = V_NUM; st_num[top] = cv[0usize]
      }
      continue
    }
    if op == OP_INC_FIELD || op == OP_COMPOUND_FIELD {
      let is_inc: bool = op == OP_INC_FIELD
      if (is_inc && sp == 0usize) || (!is_inc && sp < 2usize) { return ERR_RUNTIME }
      let iidx: usize = if is_inc { sp - 1usize } else { sp - 2usize }
      if iidx >= MAX_STACK { return ERR_CAPACITY }
      let fi: i64 = val_to_num(st_tag[iidx], st_num[iidx], st_bank[iidx], st_off[iidx] as usize, st_len[iidx] as usize, const_str, inp_buf, tmp_str, perm_str) as i64
      if fi < 0i64 || (fi as usize) >= MAX_FIELDS { return ERR_CAPACITY }
      let fiu: usize = fi as usize
      if fiu > 0usize {
        let rs: i32 = vm_ensure_split(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr)
        if rs != OK { return rs }
        if fiu > vm_flags[2usize] {
          for k in (vm_flags[2usize] + 1usize)..(fiu + 1usize) {
            fld_tag[k] = V_STR; fld_num[k] = 0.0f64; fld_bank[k] = SB_TMP; fld_off[k] = 0u32; fld_len[k] = 0u32
          }
          vm_flags[2usize] = fiu; var_tag[VAR_NF] = V_NUM; var_num[VAR_NF] = fiu as f64
        }
      }
      let old_v: f64 = val_to_num(fld_tag[fiu], fld_num[fiu], fld_bank[fiu], fld_off[fiu] as usize, fld_len[fiu] as usize, const_str, inp_buf, tmp_str, perm_str)
      let mut new_v: f64 = 0.0f64
      let mut push_v: f64 = 0.0f64
      if is_inc {
        new_v = if (b & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
        push_v = if (b & 2u32) != 0u32 { old_v } else { new_v }
      } else {
        if sp == 0usize { return ERR_RUNTIME }
        let vidx: usize = sp - 1usize
        if vidx >= MAX_STACK { return ERR_CAPACITY }
        let rhs: f64 = val_to_num(st_tag[vidx], st_num[vidx], st_bank[vidx], st_off[vidx] as usize, st_len[vidx] as usize, const_str, inp_buf, tmp_str, perm_str)
        let rc: i32 = apply_compound(old_v, rhs, b, &mut cv)
        if rc != OK { return rc }
        new_v = cv[0usize]; push_v = new_v
      }
      fld_tag[fiu] = V_NUM; fld_num[fiu] = new_v
      if fiu == 0usize { vm_flags[0usize] = 0usize; vm_flags[1usize] = 0usize } else { vm_flags[1usize] = 1usize }
      st_tag[iidx] = V_NUM; st_num[iidx] = push_v
      sp = iidx + 1usize
      continue
    }
    if op == OP_INC_ARR || op == OP_COMPOUND_ARR {
      let is_inc: bool = op == OP_INC_ARR
      let nargs: usize = if is_inc { (b >> 2u32) as usize } else { (b >> 4u32) as usize }
      if (is_inc && nargs > sp) || (!is_inc && (sp == 0usize || nargs >= sp)) { return ERR_RUNTIME }
      let base: usize = if is_inc { sp - nargs } else { sp - 1usize - nargs }
      if base >= MAX_STACK { return ERR_CAPACITY }
      let rk: i32 = vm_build_arr_key(base, nargs, st_tag, st_num, st_bank, st_off, st_len, var_tag, var_num, var_bank, var_off, var_len, const_str, inp_buf, tmp_str, tmp_len, perm_str, &mut sb1, &mut so1, &mut sl1)
      if rk != OK { return rk }
      let slot: i32 = arr_find_or_insert(a, sb1[0usize], so1[0usize], sl1[0usize], ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len)
      if slot < 0i32 { return slot }
      let su: usize = slot as usize
      if su >= ARR_HT_CAP { return ERR_CAPACITY }
      let old_v: f64 = val_to_num(ht_vtag[su], ht_vnum[su], ht_vbank[su], ht_voff[su] as usize, ht_vlen[su] as usize, const_str, inp_buf, tmp_str, perm_str)
      let mut new_v: f64 = 0.0f64
      let mut push_v: f64 = 0.0f64
      if is_inc {
        let flags: u32 = b & 3u32
        new_v = if (flags & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
        push_v = if (flags & 2u32) != 0u32 { old_v } else { new_v }
      } else {
        if sp == 0usize { return ERR_RUNTIME }
        let vidx: usize = sp - 1usize
        if vidx >= MAX_STACK { return ERR_CAPACITY }
        let rhs: f64 = val_to_num(st_tag[vidx], st_num[vidx], st_bank[vidx], st_off[vidx] as usize, st_len[vidx] as usize, const_str, inp_buf, tmp_str, perm_str)
        let rc: i32 = apply_compound(old_v, rhs, b & 15u32, &mut cv)
        if rc != OK { return rc }
        new_v = cv[0usize]; push_v = new_v
      }
      ht_vtag[su] = V_NUM; ht_vnum[su] = new_v
      st_tag[base] = V_NUM; st_num[base] = push_v
      sp = base + 1usize
      continue
    }

    // Jumps
    if op == OP_JMP { pc = a as usize; continue }
    if op == OP_JMP_FALSE || op == OP_JMP_TRUE || op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K {
      if sp == 0usize { return ERR_RUNTIME }
      let keep: bool = op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K
      let idx: usize = sp - 1usize
      if idx >= MAX_STACK { return ERR_CAPACITY }
      if !keep { sp = idx }
      let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
      let want_true: bool = op == OP_JMP_TRUE || op == OP_JMP_TRUE_K
      if tr == want_true { pc = a as usize }
      continue
    }

    // for (k in arr)
    if op == OP_FORIN_INIT {
      let fdep: usize = b as usize
      if fdep >= fi_base.len() || fdep >= fi_pos.len() || fdep >= fi_end.len() { return ERR_CAPACITY }
      fi_base[fdep] = fi_top
      let cnt: i32 = arr_collect_sorted(a, ht_state, ht_aid, ht_koff, ht_klen, perm_str, fi_slots, fi_top, MAX_FORIN_KEYS)
      if cnt < 0i32 { return cnt }
      fi_pos[fdep] = fi_top
      fi_end[fdep] = fi_top + (cnt as usize)
      fi_top = fi_end[fdep]
      continue
    }
    if op == OP_FORIN_NEXT {
      let is_loc: u32 = (b >> 16u32) & 1u32
      let fdep: usize = ((b >> 12u32) & 15u32) as usize
      let vslot: usize = (b & 4095u32) as usize
      if fdep >= fi_pos.len() || fdep >= fi_end.len() || vslot >= MAX_VARS { return ERR_CAPACITY }
      if fi_pos[fdep] >= fi_end[fdep] {
        pc = a as usize
        continue
      }
      let hslot: usize = fi_slots[fi_pos[fdep]] as usize
      fi_pos[fdep] = fi_pos[fdep] + 1usize
      if is_loc != 0u32 {
        let li: usize = loc_base + vslot
        if loc_tag[li] == V_ARRAY { return ERR_ASSIGNMENT }
        loc_tag[li] = V_STR; loc_num[li] = 0.0f64
        loc_bank[li] = SB_PERM; loc_off[li] = ht_koff[hslot]; loc_len[li] = ht_klen[hslot]
      } else {
        var_tag[vslot] = V_STR; var_num[vslot] = 0.0f64
        var_bank[vslot] = SB_PERM; var_off[vslot] = ht_koff[hslot]; var_len[vslot] = ht_klen[hslot]
      }
      continue
    }
    if op == OP_FORIN_END {
      let fdep: usize = a as usize
      if fdep >= fi_base.len() { return ERR_CAPACITY }
      fi_top = fi_base[fdep]
      continue
    }

    // print
    if op == OP_PRINT {
      let nargs: usize = a as usize
      let mut orsb: [u8; 1] = [0u8]; let mut orso: [usize; 1] = [0usize]; let mut orsl: [usize; 1] = [0usize]
      let rors: i32 = val_to_str(var_tag[VAR_ORS], var_num[VAR_ORS], var_bank[VAR_ORS], var_off[VAR_ORS] as usize, var_len[VAR_ORS] as usize, tmp_str, tmp_len, &mut orsb, &mut orso, &mut orsl)
      if rors != OK { return rors }
      if nargs == 0usize {
        let rr: i32 = vm_rebuild_field0(vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, const_str, inp_buf, tmp_str, tmp_len, perm_str)
        if rr != OK { return rr }
        let w1: i32 = vm_out_bank(out_buf, out_len, out_cap, direct_stdout, fld_bank[0usize], fld_off[0usize] as usize, fld_len[0usize] as usize, const_str, inp_buf, tmp_str, perm_str)
        if w1 != OK { return w1 }
      } else {
        let mut ofsb: [u8; 1] = [0u8]; let mut ofso: [usize; 1] = [0usize]; let mut ofsl: [usize; 1] = [0usize]
        let rofs: i32 = val_to_str(var_tag[VAR_OFS], var_num[VAR_OFS], var_bank[VAR_OFS], var_off[VAR_OFS] as usize, var_len[VAR_OFS] as usize, tmp_str, tmp_len, &mut ofsb, &mut ofso, &mut ofsl)
        if rofs != OK { return rofs }
        let base: usize = sp - nargs
        for i in 0usize..nargs {
          if i > 0usize {
            let ws: i32 = vm_out_bank(out_buf, out_len, out_cap, direct_stdout, ofsb[0usize], ofso[0usize], ofsl[0usize], const_str, inp_buf, tmp_str, perm_str)
            if ws != OK { return ws }
          }
          let idx: usize = base + i
          let rv: i32 = val_to_str(st_tag[idx], st_num[idx], st_bank[idx], st_off[idx] as usize, st_len[idx] as usize, tmp_str, tmp_len, &mut sb1, &mut so1, &mut sl1)
          if rv != OK { return rv }
          let wv: i32 = vm_out_bank(out_buf, out_len, out_cap, direct_stdout, sb1[0usize], so1[0usize], sl1[0usize], const_str, inp_buf, tmp_str, perm_str)
          if wv != OK { return wv }
        }
        sp = base
      }
      let wr: i32 = vm_out_bank(out_buf, out_len, out_cap, direct_stdout, orsb[0usize], orso[0usize], orsl[0usize], const_str, inp_buf, tmp_str, perm_str)
      if wr != OK { return wr }
      continue
    }

    // printf
    if op == OP_PRINTF {
      let nargs: usize = a as usize
      let base: usize = sp - nargs
      let wr: i32 = vm_exec_printf(nargs, base, const_str, inp_buf, tmp_str, tmp_len, perm_str, st_tag, st_num, st_bank, st_off, st_len, out_buf, out_len, out_cap, direct_stdout)
      if wr != OK { return wr }
      sp = base
      continue
    }

    // split(str, arr [, fs])
    if op == OP_SPLIT {
      let rs: i32 = vm_exec_split(a, b, sp, sp_out, const_str, inp_buf, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr, var_tag, var_num, var_bank, var_off, var_len, tmp_str, tmp_len, perm_str, perm_len, ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, st_tag, st_num, st_bank, st_off, st_len)
      if rs != OK { return rs }
      sp = sp_out[0usize]
      continue
    }

    // sub / gsub
    if op == OP_SUB_OP {
      let rs: i32 = vm_exec_sub(a, b, sp, loc_base, sp_out, const_str, inp_buf, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr, vm_flags, var_tag, var_num, var_bank, var_off, var_len, slots, fld_tag, fld_num, fld_bank, fld_off, fld_len, tmp_str, tmp_len, perm_str, perm_len, ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count, st_tag, st_num, st_bank, st_off, st_len, loc_tag, loc_num, loc_bank, loc_off, loc_len)
      if rs != OK { return rs }
      sp = sp_out[0usize]
      continue
    }

    // Built-in function calls
    if op == OP_CALL_BI {
      let nargs: usize = b as usize
      let base: usize = sp - nargs
      let rb: i32 = vm_exec_bi(a, nargs, base, const_str, inp_buf, re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr, vm_flags, var_tag, var_num, var_bank, var_off, var_len, fld_tag, fld_num, fld_bank, fld_off, fld_len, tmp_str, tmp_len, perm_str, st_tag, st_num, st_bank, st_off, st_len)
      if rb != OK { return rb }
      sp = base + 1usize
      continue
    }

    // User-defined function call (with recursion depth cap fail-closed!)
    if op == OP_CALL_USER {
      if cdepth >= MAX_CALL_DEPTH { return ERR_RECURSION }
      let fid: usize = a as usize
      let flags = b >> 16u32
      let nargs: usize = (b & 65535u32) as usize
      let nparams: usize = fn_param_cnt[fid] as usize
      let new_lbase: usize = loc_base + MAX_PARAMS
      if new_lbase + MAX_PARAMS > MAX_LOCALS { return ERR_RECURSION }
      let base: usize = sp - nargs
      for i in 0usize..nparams {
        let dst_i: usize = new_lbase + i
        let needs_array = (flags & (1u32 << (i as u32))) != 0
        if i < nargs {
          let src_i: usize = base + i
          if needs_array && st_tag[src_i] != V_ARRAY { return ERR_ASSIGNMENT }
          loc_tag[dst_i] = st_tag[src_i]; loc_num[dst_i] = st_num[src_i]
          loc_bank[dst_i] = st_bank[src_i]; loc_off[dst_i] = st_off[src_i]; loc_len[dst_i] = st_len[src_i]
        } else if needs_array {
          if first_owned > new_lbase { first_owned = new_lbase }
          loc_tag[dst_i] = V_ARRAY
          loc_num[dst_i] = 0.0
          loc_bank[dst_i] = SB_TMP
          loc_off[dst_i] = (MAX_ARRS + dst_i) as u32
          loc_len[dst_i] = 0
        } else {
          loc_tag[dst_i] = V_UNINIT; loc_num[dst_i] = 0.0f64
          loc_bank[dst_i] = SB_TMP; loc_off[dst_i] = 0u32; loc_len[dst_i] = 0u32
        }
      }
      sp = base
      call_ret_pc[cdepth] = pc
      call_loc_base[cdepth] = loc_base
      cdepth = cdepth + 1usize
      loc_base = new_lbase
      pc = fn_entry_pc[fid] as usize
      continue
    }

    if op == OP_RET {
      if cdepth == 0usize { return ERR_RUNTIME }
      if a == 0u32 {
        if sp >= MAX_STACK { return ERR_CAPACITY }
        st_tag[sp] = V_UNINIT; st_num[sp] = 0.0f64
        st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
        sp = sp + 1usize
      }
      if first_owned <= loc_base {
        discard_arrays(loc_base, ht_state, ht_aid, ht_count)
        if first_owned == loc_base { first_owned = MAX_LOCALS }
      }
      cdepth = cdepth - 1usize
      pc = call_ret_pc[cdepth]
      loc_base = call_loc_base[cdepth]
      continue
    }

    return ERR_RUNTIME
  }
  VM_DONE
}

// Fast hash+insert using caller-provided hash of key bytes in perm_str or tmp_str (avoids redundant FNV hashing).
fn arr_find_or_insert_h(
  aid: u32, kbank: u8, koff: usize, klen: usize, key_hash: u64,
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8],
  perm_str: &mut [u8], perm_len: &mut [usize; 1]
) -> i32 {
  if ht_count.len() < 1usize || perm_len.len() < 1usize ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP ||
     ht_koff.len() < ARR_HT_CAP || ht_klen.len() < ARR_HT_CAP ||
     ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP ||
     ht_vlen.len() < ARR_HT_CAP {
    return ERR_CAPACITY
  }
  let h: u64 = fnv_u64(FNV_OFFSET, aid as u64) ^ key_hash
  let mut slot: usize = (h as usize) & ARR_HT_MASK
  let mut first_tomb: i32 = -1i32
  for _probe in 0usize..ARR_HT_CAP {
    if slot >= ARR_HT_CAP { return ERR_CAPACITY }
    let st: u8 = ht_state[slot]
    if st == 0u8 {
      let use_slot: usize = if first_tomb >= 0i32 { first_tomb as usize } else { slot }
      if use_slot >= ARR_HT_CAP { return ERR_CAPACITY }
      if ht_count[0usize] >= MAX_ARR_ENTRIES { return ERR_CAPACITY }
      let p: usize = perm_len[0usize]
      if p + klen > MAX_PERM_STR { return ERR_CAPACITY }
      let _cp: usize = copy_to_perm(perm_str, p, kbank, koff, klen, const_str, inp_buf, tmp_str)
      perm_len[0usize] = p + klen
      ht_state[use_slot] = 1u8
      ht_aid[use_slot] = aid as u16
      ht_koff[use_slot] = p as u32
      ht_klen[use_slot] = klen as u32
      ht_vtag[use_slot] = V_UNINIT
      ht_vnum[use_slot] = 0.0f64
      ht_vbank[use_slot] = SB_PERM
      ht_voff[use_slot] = 0u32
      ht_vlen[use_slot] = 0u32
      ht_count[0usize] = ht_count[0usize] + 1usize
      return use_slot as i32
    }
    if st == 2u8 {
      if first_tomb < 0i32 { first_tomb = slot as i32 }
    } else if (ht_aid[slot] as u32) == aid && (ht_klen[slot] as usize) == klen {
      let ho: usize = ht_koff[slot] as usize
      let mut eq: bool = true
      if kbank == SB_PERM {
        for i in 0usize..klen {
          if perm_str[ho + i] != perm_str[koff + i] { eq = false; break }
        }
      } else if kbank == SB_TMP {
        for i in 0usize..klen {
          if perm_str[ho + i] != tmp_str[koff + i] { eq = false; break }
        }
      } else {
        eq = bank_eq(SB_PERM, ho, klen, kbank, koff, klen, const_str, inp_buf, tmp_str, perm_str)
      }
      if eq { return slot as i32 }
    }
    slot = (slot + 1usize) & ARR_HT_MASK
  }
  ERR_CAPACITY
}

// Fast-path single-expression bytecode runner for common record patterns/actions.
// Runs directly inside run_compiled_awk's record loop with zero 55-arg vm_exec calls!
// Returns: VM_DONE (0), VM_NEXT (1), VM_EXIT (2), VM_FALLBACK (3), or negative error code.
const VM_FALLBACK: i32 = 3i32

fn vm_exec_fast_record(
  resume_pc: &mut [usize; 1],
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  num_pool: &[f64], const_str: &[u8], inp_buf: &[u8],
  dfa_mode: &[u8], dfa_acc: &[u8], dfa_trans: &[u8],
  vm_flags: &mut [usize; 5],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32], slots: &mut [StringSlot],
  fld_tag: &mut [u8], fld_num: &mut [f64], fld_bank: &mut [u8], fld_off: &mut [u32], fld_len: &mut [u32],
  tmp_str: &mut [u8], tmp_len: &mut [usize; 1],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &mut [u8], st_off: &mut [u32], st_len: &mut [u32],
  sp_out: &mut [usize; 1]
) -> i32 {
  if resume_pc.len() < 1usize || sp_out.len() < 1usize || vm_flags.len() < 5usize ||
     tmp_len.len() < 1usize || perm_len.len() < 1usize || ht_count.len() < 1usize ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     fld_tag.len() < MAX_FIELDS || fld_num.len() < MAX_FIELDS || fld_bank.len() < MAX_FIELDS ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP || ht_koff.len() < ARR_HT_CAP ||
     ht_klen.len() < ARR_HT_CAP || ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP || ht_vlen.len() < ARR_HT_CAP ||
     code_op.len() < MAX_CODE || code_a.len() < MAX_CODE || code_b.len() < MAX_CODE {
    return ERR_CAPACITY
  }
  let mut pc: usize = resume_pc[0usize]
  let mut sp: usize = 0usize
  if var_len[VAR_FS] != 1u32 ||
     bank_byte(var_bank[VAR_FS], var_off[VAR_FS] as usize, const_str, inp_buf, tmp_str, perm_str) != 32u8 {
    sp_out[0usize] = 0usize
    return VM_FALLBACK
  }
  let mut last_kb: u8 = 255u8
  let mut last_ko: usize = 0usize
  let mut last_kl: usize = 0usize
  let mut last_kh: u64 = 0u64

  while true {
    // Fallback must resume at the first unsupported instruction with the
    // existing operand stack. Replaying the block would repeat side effects.
    resume_pc[0usize] = pc
    if pc >= MAX_CODE { return ERR_RUNTIME }
    if sp >= MAX_STACK { return ERR_CAPACITY }
    let op: u8 = code_op[pc]
    let a: u32 = code_a[pc]
    let b: u32 = code_b[pc]
    pc = pc + 1usize

    if op == OP_HALT {
      sp_out[0usize] = sp
      return VM_DONE
    }
    if op == OP_FIELD_MATCH_RE || op == OP_FIELD_NMATCH_RE {
      let rid: usize = a as usize
      let fiu: usize = b as usize
      if fiu >= MAX_FIELDS { return ERR_CAPACITY }
      if rid >= DFA_MAX_REGS || rid >= dfa_mode.len() || dfa_mode[rid] != 1u8 || fld_bank[0usize] != SB_INPUT {
        sp_out[0usize] = sp
        return VM_FALLBACK
      }
      pc = pc + 2usize
      let st_f: usize = vm_flags[0usize]
      if st_f == 0usize || (st_f == 2usize && fiu > vm_flags[2usize]) {
        let rs: i32 = split_input_space_to(fiu, fld_off[0usize] as usize, fld_len[0usize] as usize, vm_flags, var_tag, var_num, fld_tag, fld_num, fld_bank, fld_off, fld_len, inp_buf)
        if rs != OK { return rs }
      }
      let mut dm: i32 = 0i32
      if fiu <= vm_flags[2usize] {
        dm = dfa_match_bol(rid, dfa_acc, dfa_trans, inp_buf, fld_off[fiu] as usize, fld_len[fiu] as usize)
        if dm < 0i32 { sp_out[0usize] = sp; return VM_FALLBACK }
      } else {
        dm = dfa_match_bol(rid, dfa_acc, dfa_trans, tmp_str, 0usize, 0usize)
        if dm < 0i32 { sp_out[0usize] = sp; return VM_FALLBACK }
      }
      let m: bool = dm == 1i32
      let res: bool = if op == OP_FIELD_NMATCH_RE { !m } else { m }
      if sp >= MAX_STACK { return ERR_CAPACITY }
      st_tag[sp] = V_NUM; st_num[sp] = if res { 1.0f64 } else { 0.0f64 }
      st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
      sp = sp + 1usize
      continue
    }
    if op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K || op == OP_JMP_FALSE || op == OP_JMP_TRUE {
      if sp == 0usize { return ERR_RUNTIME }
      let keep: bool = op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K
      let idx: usize = sp - 1usize
      if idx >= MAX_STACK { return ERR_CAPACITY }
      if !keep { sp = idx }
      let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
      let want_true: bool = op == OP_JMP_TRUE || op == OP_JMP_TRUE_K
      if tr == want_true { pc = a as usize }
      continue
    }
    if op == OP_JMP { pc = a as usize; continue }
    if op == OP_POP { if sp > 0usize { sp = sp - 1usize }; continue }
    if op == OP_LOAD_FIELD_CONST {
      let fiu: usize = a as usize
      if fiu >= MAX_FIELDS { return ERR_CAPACITY }
      if fld_bank[0usize] != SB_INPUT { sp_out[0usize] = sp; return VM_FALLBACK }
      pc = pc + 1usize
      let st_f: usize = vm_flags[0usize]
      if st_f == 0usize || (st_f == 2usize && fiu > vm_flags[2usize]) {
        let rs: i32 = split_input_space_to(fiu, fld_off[0usize] as usize, fld_len[0usize] as usize, vm_flags, var_tag, var_num, fld_tag, fld_num, fld_bank, fld_off, fld_len, inp_buf)
        if rs != OK { return rs }
      }
      if sp >= MAX_STACK { return ERR_CAPACITY }
      if fiu <= vm_flags[2usize] {
        st_tag[sp] = fld_tag[fiu]; st_num[sp] = fld_num[fiu]
        st_bank[sp] = fld_bank[fiu]; st_off[sp] = fld_off[fiu]; st_len[sp] = fld_len[fiu]
      } else {
        st_tag[sp] = V_STR; st_num[sp] = 0.0f64
        st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
      }
      sp = sp + 1usize
      continue
    }
    if op == OP_PUSH_STR {
      st_tag[sp] = V_STR; st_num[sp] = 0.0f64
      st_bank[sp] = SB_CONST; st_off[sp] = a; st_len[sp] = b
      sp = sp + 1usize
      continue
    }
    if op == OP_PUSH_NUM {
      st_tag[sp] = V_NUM; st_num[sp] = num_pool[a as usize]
      st_bank[sp] = SB_CONST; st_off[sp] = 0u32; st_len[sp] = 0u32
      sp = sp + 1usize
      continue
    }
    if op == OP_CONCAT {
      if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let p2: usize = sp - 1usize
      let p1: usize = sp - 2usize
      if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
      let t1: u8 = st_tag[p1]; let t2: u8 = st_tag[p2]
      if (t1 != V_STR && t1 != V_FIELD_RAW && t1 != V_NUMSTR) ||
         (t2 != V_STR && t2 != V_FIELD_RAW && t2 != V_NUMSTR) {
        sp_out[0usize] = sp; return VM_FALLBACK
      }
      let l1: usize = st_len[p1] as usize
      let l2: usize = st_len[p2] as usize
      let tot: usize = l1 + l2
      let dst0: usize = tmp_len[0usize]
      if dst0 + tot > MAX_TMP_STR { return ERR_CAPACITY }
      let p_mid: usize = copy_to_tmp(tmp_str, dst0, st_bank[p1], st_off[p1] as usize, l1, const_str, inp_buf, perm_str)
      let _p_end: usize = copy_to_tmp(tmp_str, p_mid, st_bank[p2], st_off[p2] as usize, l2, const_str, inp_buf, perm_str)
      tmp_len[0usize] = dst0 + tot
      st_tag[p1] = V_STR; st_num[p1] = 0.0f64
      st_bank[p1] = SB_TMP; st_off[p1] = dst0 as u32; st_len[p1] = tot as u32
      sp = p1 + 1usize
      continue
    }
    if op == OP_LOAD_VAR {
      let vid: usize = a as usize
      if vid >= MAX_VARS { return ERR_CAPACITY }
      if vid == VAR_NF { sp_out[0usize] = sp; return VM_FALLBACK }
      let rc = load_variable(vid, sp, code_op[pc], code_a[pc], var_tag, var_num,
          var_bank, var_off, var_len, slots, perm_str, tmp_str, tmp_len,
          st_tag, st_num, st_bank, st_off, st_len)
      if rc != OK { return rc }
      sp = sp + 1usize
      continue
    }
    if op == OP_STORE_VAR {
      let vid: usize = a as usize
      if vid >= MAX_VARS { return ERR_CAPACITY }
      if vid == VAR_FS || vid == VAR_NF { sp_out[0usize] = sp; return VM_FALLBACK }
      if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
      let top: usize = sp - 1usize
      if top >= MAX_STACK { return ERR_CAPACITY }
      let t: u8 = st_tag[top]
      var_tag[vid] = t; var_num[vid] = st_num[top]
      if t == V_STR || t == V_NUMSTR || t == V_FIELD_RAW {
        let rc = save_string(vid, st_bank[top], st_off[top] as usize, st_len[top] as usize,
            const_str, inp_buf, tmp_str, perm_str, perm_len, var_bank, var_off, var_len, slots)
        if rc != OK { return rc }
      } else {
        var_bank[vid] = SB_PERM; var_off[vid] = 0u32; var_len[vid] = 0u32
      }
      continue
    }
    if op == OP_INC_VAR {
      let vid: usize = a as usize
      if vid == VAR_NF || vid == VAR_FS { sp_out[0] = sp; return VM_FALLBACK }
      let old_v: f64 = if var_tag[vid] == V_NUM { var_num[vid] }
        else { val_to_num(var_tag[vid], var_num[vid], var_bank[vid], var_off[vid] as usize, var_len[vid] as usize, const_str, inp_buf, tmp_str, perm_str) }
      let new_v: f64 = if (b & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
      var_tag[vid] = V_NUM; var_num[vid] = new_v
      st_tag[sp] = V_NUM; st_num[sp] = if (b & 2u32) != 0u32 { old_v } else { new_v }
      sp = sp + 1usize
      continue
    }
    if op == OP_INC_ARR || op == OP_COMPOUND_ARR {
      let is_inc: bool = op == OP_INC_ARR
      let nargs: usize = if is_inc { (b >> 2u32) as usize } else { (b >> 4u32) as usize }
      if nargs != 1usize { sp_out[0usize] = sp; return VM_FALLBACK }
      let base: usize = if is_inc { sp - 1usize } else { sp - 2usize }
      let kt: u8 = st_tag[base]
      if kt != V_STR && kt != V_FIELD_RAW && kt != V_NUMSTR { sp_out[0usize] = sp; return VM_FALLBACK }
      let kb: u8 = st_bank[base]; let ko: usize = st_off[base] as usize; let kl: usize = st_len[base] as usize
      if kb != last_kb || ko != last_ko || kl != last_kl {
        last_kb = kb; last_ko = ko; last_kl = kl
        last_kh = bank_fnv(FNV_OFFSET, kb, ko, kl, const_str, inp_buf, tmp_str, perm_str)
      }
      let slot: i32 = arr_find_or_insert_h(
        a, kb, ko, kl, last_kh,
        ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen,
        ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len
      )
      if slot < 0i32 { return slot }
      let su: usize = slot as usize
      if su >= ARR_HT_CAP { return ERR_CAPACITY }
      let old_v: f64 = if ht_vtag[su] == V_NUM { ht_vnum[su] }
        else if ht_vtag[su] == V_UNINIT { 0.0f64 }
        else { val_to_num(ht_vtag[su], ht_vnum[su], ht_vbank[su], ht_voff[su] as usize, ht_vlen[su] as usize, const_str, inp_buf, tmp_str, perm_str) }
      let mut new_v: f64 = 0.0f64
      let mut push_v: f64 = 0.0f64
      if is_inc {
        let flags: u32 = b & 3u32
        new_v = if (flags & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
        push_v = if (flags & 2u32) != 0u32 { old_v } else { new_v }
      } else {
        let vidx: usize = sp - 1usize
        let rhs: f64 = val_to_num(st_tag[vidx], st_num[vidx], st_bank[vidx], st_off[vidx] as usize, st_len[vidx] as usize, const_str, inp_buf, tmp_str, perm_str)
        let cop: u32 = b & 15u32
        if cop == 0u32 { new_v = old_v + rhs }
        else {
          let mut cv: [f64; 1] = [0.0f64]
          let rc: i32 = apply_compound(old_v, rhs, cop, &mut cv)
          if rc != OK { return rc }
          new_v = cv[0usize]
        }
        push_v = new_v
      }
      ht_vtag[su] = V_NUM; ht_vnum[su] = new_v
      st_tag[base] = V_NUM; st_num[base] = push_v
      sp = base + 1usize
      continue
    }
    sp_out[0usize] = sp
    return VM_FALLBACK
  }
  VM_DONE
}

// The stream interpreter implements different instructions in the pattern
// and action loops. Reject unsupported programs before consuming any input.
fn check_block_fast_pure(
  start_pc: usize, code_len: usize, pattern: bool,
  code_op: &[u8], code_a: &[u32], code_b: &[u32], dfa_mode: &[u8]
) -> bool {
  let is_action = !pattern
  let mut pc: usize = start_pc
  let mut steps: usize = 0usize
  while pc < code_len && steps < 256usize {
    steps = steps + 1usize
    let op: u8 = code_op[pc]
    let a: u32 = code_a[pc]
    let b: u32 = code_b[pc]
    if op == OP_HALT { return true }
    if op == OP_FIELD_MATCH_RE || op == OP_FIELD_NMATCH_RE {
      if is_action { return false }
      if (a as usize) >= DFA_MAX_REGS || dfa_mode[a as usize] != 1u8 { return false }
      pc = pc + 3usize
      continue
    }
    if op == OP_LOAD_FIELD_CONST {
      if a == 0u32 { return false }
      pc = pc + 2usize
      continue
    }
    if op == OP_LOAD_VAR {
      if (a as usize) == VAR_NF { return false }
      pc = pc + 1usize
      continue
    }
    if op == OP_STORE_VAR {
      if !is_action { return false }
      if (a as usize) < VAR_BUILTIN_COUNT { return false }
      pc = pc + 1usize
      continue
    }
    if op == OP_INC_ARR {
      if !is_action || ((b >> 2u32) as usize) != 1usize { return false }
      pc = pc + 1usize
      continue
    }
    if op == OP_COMPOUND_ARR {
      if !is_action || ((b >> 4u32) as usize) != 1usize { return false }
      pc = pc + 1usize
      continue
    }
    if op == OP_INC_VAR && (a as usize) < VAR_BUILTIN_COUNT { return false }
    if op == OP_CONCAT || op == OP_INC_VAR {
      if !is_action { return false }
      pc = pc + 1usize
      continue
    }
    if op == OP_PUSH_STR || op == OP_PUSH_NUM || op == OP_POP ||
       op == OP_EQ || op == OP_NE || op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE ||
       op == OP_TO_BOOL ||
       op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K || op == OP_JMP_FALSE || op == OP_JMP_TRUE {
      pc = pc + 1usize
      continue
    }
    if op == OP_JMP {
      let t: usize = a as usize
      if t <= pc { return false } // disallow backward loops in straight-line fast stream
      // Validate both sides of an if before any record mutates state.
      pc += 1
      continue
    }
    return false
  }
  false
}

// Compile up to eight side-effect-free field tests. A jump is eligible
// only if it can return the current truth value without more work.
// pr holds either a DFA number or the instruction that owns a string.
const FILTER_NEGATE: u8 = 1
const FILTER_LITERAL: u8 = 2
const FILTER_ON_TRUE: u8 = 4

fn extract_filter_plan(
  start_pc: usize, code_len: usize,
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  dfa_mode: &[u8],
  pf: &mut [usize; 8], pr: &mut [usize; 8], pn: &mut [u8; 8]
) -> usize {
  if code_len > code_op.len() || code_len > code_a.len() || code_len > code_b.len() ||
     dfa_mode.len() < DFA_MAX_REGS || pf.len() < 8usize || pr.len() < 8usize || pn.len() < 8usize {
    return 0
  }
  let mut pc = start_pc
  let mut n = 0usize
  while pc < code_len && n < 8 {
    let op = code_op[pc]
    if op == OP_FIELD_MATCH_RE || op == OP_FIELD_NMATCH_RE {
      let rid = code_a[pc] as usize
      if rid >= DFA_MAX_REGS || dfa_mode[rid] != 1 { return 0 }
      pf[n] = code_b[pc] as usize
      pr[n] = rid
      pn[n] = if op == OP_FIELD_NMATCH_RE { FILTER_NEGATE } else { 0u8 }
      pc += 3
    } else {
      if pc + 3 >= code_len { return 0 }
      let cmp = code_op[pc+3]
      if cmp != OP_EQ && cmp != OP_NE { return 0 }
      // A quoted literal forces string comparison even if the input
      // field looks numeric. Never use this path for a numeric constant.
      if op == OP_LOAD_FIELD_CONST && code_op[pc+2] == OP_PUSH_STR {
        pf[n] = code_a[pc] as usize
        pr[n] = pc + 2
      } else if op == OP_PUSH_STR && code_op[pc+1] == OP_LOAD_FIELD_CONST {
        pf[n] = code_a[pc+1] as usize
        pr[n] = pc
      } else { return 0 }
      pn[n] = if cmp == OP_NE { FILTER_LITERAL | FILTER_NEGATE } else { FILTER_LITERAL }
      pc += 4
    }
    if pf[n] == 0 || pc >= code_len { return 0 }
    n += 1
    if filter_returns(pc, code_len, code_op) { return n }
    let branch = code_op[pc]
    if branch != OP_JMP_FALSE_K && branch != OP_JMP_TRUE_K { return 0 }
    if pc+1 >= code_len || code_op[pc+1] != OP_POP { return 0 }
    let dst = code_a[pc] as usize
    if dst <= pc || !filter_returns(dst, code_len, code_op) { return 0 }
    if branch == OP_JMP_TRUE_K { pn[n-1] = pn[n-1] | FILTER_ON_TRUE }
    pc += 2
  }
  0
}

fn filter_returns(start: usize, size: usize, op: &[u8]) -> bool {
  if size > op.len() {
    return false
  }
  let mut i = start
  while i < size && op[i] == OP_TO_BOOL { i += 1 }
  i < size && op[i] == OP_HALT
}

// General compile-time filter + group-by aggregation fusion recognizer.
// Matches any single-rule program of the shape:
//   $f1 ~ /re1/ && $f2 ~ /re2/ { k = $fa <sep> $fb; cnt[k]++; s1[k] += $fc; s2[k] += $fd; total++ }
// Returns true and fills `plan` (16 slots) when mathematically equivalent to the bytecode.
// plan[0..16]: [0]=n_preds, [1]=f1, [2]=r1, [3]=neg1, [4]=f2, [5]=r2, [6]=neg2,
//              [7]=fa, [8]=fb, [9]=fc, [10]=fd, [11]=sep_off, [12]=sep_len,
//              [13]=aid_cnt, [14]=aid_s1, [15]=aid_s2
// plan2[0..4]: [0]=var_k, [1]=var_tot, [2]=max_f, [3]=0
fn extract_agg_plan(
  p1_pc: usize, act_pc: usize, code_len: usize,
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  dfa_mode: &[u8],
  plan: &mut [usize; 16], plan2: &mut [usize; 4]
) -> bool {
  // 1. Recognize 2-predicate anchored-DFA conjunction pattern
  let mut pf: [usize; 8] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut pr: [usize; 8] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut pn: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  if code_len > code_op.len() || code_len > code_a.len() || code_len > code_b.len() ||
     dfa_mode.len() < DFA_MAX_REGS || plan.len() < 16usize || plan2.len() < 4usize ||
     pf.len() < 8usize || pr.len() < 8usize || pn.len() < 8usize {
    return false
  }
  let np: usize = extract_filter_plan(p1_pc, code_len, code_op, code_a, code_b, dfa_mode, &mut pf, &mut pr, &mut pn)
  // The two-predicate aggregate kernel accepts only DFA conjunctions.
  if np != 2 || pn[0] > FILTER_NEGATE || pn[1] > FILTER_NEGATE { return false }
  if pf[0usize] >= 64usize || pf[1usize] >= 64usize { return false }

  // 2. Recognize exact 18-op straight-line group-by action bytecode
  if act_pc + 24usize >= code_len { return false }
  // k = $fa <sep> $fb
  if code_op[act_pc] != OP_LOAD_FIELD_CONST { return false }
  let fa: usize = code_a[act_pc] as usize
  if code_op[act_pc + 2usize] != OP_PUSH_STR { return false }
  let sep_off: usize = code_a[act_pc + 2usize] as usize
  let sep_len: usize = code_b[act_pc + 2usize] as usize
  if sep_len > 16usize { return false }
  if code_op[act_pc + 3usize] != OP_CONCAT { return false }
  if code_op[act_pc + 4usize] != OP_LOAD_FIELD_CONST { return false }
  let fb: usize = code_a[act_pc + 4usize] as usize
  if code_op[act_pc + 6usize] != OP_CONCAT { return false }
  if code_op[act_pc + 7usize] != OP_STORE_VAR { return false }
  let var_k: usize = code_a[act_pc + 7usize] as usize
  if var_k < VAR_BUILTIN_COUNT { return false }
  if code_op[act_pc + 8usize] != OP_POP { return false }
  // cnt[k]++
  if code_op[act_pc + 9usize] != OP_LOAD_VAR || (code_a[act_pc + 9usize] as usize) != var_k { return false }
  if code_op[act_pc + 10usize] != OP_INC_ARR || (code_b[act_pc + 10usize] != 6u32 && code_b[act_pc + 10usize] != 4u32) { return false }
  let aid_cnt: usize = code_a[act_pc + 10usize] as usize
  if code_op[act_pc + 11usize] != OP_POP { return false }
  // s1[k] += $fc
  if code_op[act_pc + 12usize] != OP_LOAD_VAR || (code_a[act_pc + 12usize] as usize) != var_k { return false }
  if code_op[act_pc + 13usize] != OP_LOAD_FIELD_CONST { return false }
  let fc: usize = code_a[act_pc + 13usize] as usize
  if code_op[act_pc + 15usize] != OP_COMPOUND_ARR || code_b[act_pc + 15usize] != 16u32 { return false }
  let aid_s1: usize = code_a[act_pc + 15usize] as usize
  if code_op[act_pc + 16usize] != OP_POP { return false }
  // s2[k] += $fd
  if code_op[act_pc + 17usize] != OP_LOAD_VAR || (code_a[act_pc + 17usize] as usize) != var_k { return false }
  if code_op[act_pc + 18usize] != OP_LOAD_FIELD_CONST { return false }
  let fd: usize = code_a[act_pc + 18usize] as usize
  if code_op[act_pc + 20usize] != OP_COMPOUND_ARR || code_b[act_pc + 20usize] != 16u32 { return false }
  let aid_s2: usize = code_a[act_pc + 20usize] as usize
  if code_op[act_pc + 21usize] != OP_POP { return false }
  // total++
  if code_op[act_pc + 22usize] != OP_INC_VAR || (code_b[act_pc + 22usize] != 2u32 && code_b[act_pc + 22usize] != 0u32) { return false }
  let var_tot: usize = code_a[act_pc + 22usize] as usize
  if var_tot == var_k || var_tot < VAR_BUILTIN_COUNT { return false }
  if code_op[act_pc + 23usize] != OP_POP { return false }
  if code_op[act_pc + 24usize] != OP_HALT { return false }
  if aid_cnt == aid_s1 || aid_cnt == aid_s2 || aid_s1 == aid_s2 { return false }
  if fa == 0usize || fa >= 64usize || fb == 0usize || fb >= 64usize ||
     fc == 0usize || fc >= 64usize || fd == 0usize || fd >= 64usize { return false }

  let mut mx: usize = pf[0usize]
  if pf[1usize] > mx { mx = pf[1usize] }
  if fa > mx { mx = fa }
  if fb > mx { mx = fb }
  if fc > mx { mx = fc }
  if fd > mx { mx = fd }

  plan[0usize] = 2usize
  plan[1usize] = pf[0usize]; plan[2usize] = pr[0usize]; plan[3usize] = pn[0usize] as usize
  plan[4usize] = pf[1usize]; plan[5usize] = pr[1usize]; plan[6usize] = pn[1usize] as usize
  plan[7usize] = fa; plan[8usize] = fb; plan[9usize] = fc; plan[10usize] = fd
  plan[11usize] = sep_off; plan[12usize] = sep_len
  plan[13usize] = aid_cnt; plan[14usize] = aid_s1; plan[15usize] = aid_s2
  plan2[0usize] = var_k; plan2[1usize] = var_tot; plan2[2usize] = mx; plan2[3usize] = 0usize
  true
}

// Scan into a private key table. A full table, key pool or replay buffer
// causes an unpublished chunk to retry on the general path.
fn vm_run_fast_agg_shard(
  foff: usize, flen: usize,
  plan: &[usize; 16], plan2: &[usize; 4],
  const_str: &[u8], inp_buf: &[u8],
  dfa_acc: &[u8], dfa_trans: &[u8],
  a_used: &mut [u8], a_koff: &mut [u32], a_klen: &mut [u32],
  a_cnt: &mut [u64], a_s1: &mut [f64], a_s2: &mut [f64],
  a_keys: &mut [u8], a_keys_cap: usize,
  foff_l: &mut [u32], flen_l: &mut [u32], kbuf: &mut [u8],
  row_slot: &mut [u8], row_left: &mut [f64], row_right: &mut [f64],
  out_stats: &mut [u64] // matches, rows, last key offset, length and presence
) -> i32 {
    if foff > inp_buf.len() || flen > inp_buf.len() - foff { return ERR_CAPACITY }
    let fend: usize = foff + flen
    if fend < foff || fend > inp_buf.len() { return ERR_CAPACITY }
    if plan.len() < 16usize || plan2.len() < 4usize || out_stats.len() < 5usize ||
       a_used.len() < 256usize || a_koff.len() < 256usize || a_klen.len() < 256usize ||
       a_cnt.len() < 256usize || a_s1.len() < 256usize || a_s2.len() < 256usize ||
       foff_l.len() < 64usize || flen_l.len() < 64usize || kbuf.len() < 128usize {
      return ERR_CAPACITY
    }
    let mut pos: usize = foff
    let mut nr_tot: u64 = 0u64
    let mut total: u64 = 0u64

    let f1: usize = plan[1usize]; let r1: usize = plan[2usize]; let neg1: bool = plan[3usize] != 0usize
    let f2: usize = plan[4usize]; let r2: usize = plan[5usize]; let neg2: bool = plan[6usize] != 0usize
    let fa: usize = plan[7usize]; let fb: usize = plan[8usize]; let fc: usize = plan[9usize]; let fd: usize = plan[10usize]
    let sep_off: usize = plan[11usize]; let sep_len: usize = plan[12usize]
    let max_f: usize = plan2[2usize]

    if f1 >= 64usize || f2 >= 64usize || fa >= 64usize || fb >= 64usize || fc >= 64usize || fd >= 64usize || max_f >= 64usize {
      return ERR_CAPACITY
    }
    let acc_b1: usize = r1 * DFA_MAX_STATES; let tr_b1: usize = acc_b1 * DFA_ALPHA
    let acc_b2: usize = r2 * DFA_MAX_STATES; let tr_b2: usize = acc_b2 * DFA_ALPHA
    if acc_b1 >= dfa_acc.len() || acc_b2 >= dfa_acc.len() { return ERR_CAPACITY }
    let acc1_0: u8 = dfa_acc[acc_b1]; let acc2_0: u8 = dfa_acc[acc_b2]

    for i in 0usize..256usize { a_used[i] = 0u8 }
    let mut a_kused: usize = 0usize
    let mut has_last_k: u64 = 0u64
    let mut last_k_off: u64 = 0u64
    let mut last_k_len: u64 = 0u64
    let sep0: u8 = if sep_len == 1usize {
      if sep_off >= const_str.len() { return ERR_CAPACITY }
      const_str[sep_off]
    } else { 0u8 }

    while pos < fend {
      let mut p: usize = pos
      let mut nf: usize = 0usize
      let mut line_done: bool = false
      nr_tot = nr_tot + 1u64

      while !line_done && nf < f1 {
        while p < fend {
          let c: u8 = inp_buf[p]
          if c == 32u8 || c == 9u8 { p = p + 1usize } else { break }
        }
        if p >= fend { line_done = true; break }
        if inp_buf[p] == 10u8 { p = p + 1usize; line_done = true; break }
        let st: usize = p
        while p < fend {
          let c: u8 = inp_buf[p]
          if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
          p = p + 1usize
        }
        let mut fl: usize = p - st
        if p < fend && inp_buf[p] == 10u8 {
          if fl > 0usize && inp_buf[p - 1usize] == 13u8 { fl = fl - 1usize }
          p = p + 1usize
          line_done = true
        }
        nf = nf + 1usize
        if nf >= 64usize { return ERR_CAPACITY }
        foff_l[nf] = st as u32
        flen_l[nf] = fl as u32
      }

      let mut m1: bool = false
      if (acc1_0 & 1u8) != 0u8 { m1 = true }
      else if f1 <= nf {
        let fo: usize = foff_l[f1] as usize
        let fe: usize = fo + (flen_l[f1] as usize)
        let mut fp: usize = fo
        let mut sd: usize = 0usize
        let mut dec: bool = false
        while fp < fe {
          let ch: u8 = inp_buf[fp]
          if ch >= 128u8 { return ERR_RUNTIME }
          let nx: u8 = dfa_trans[tr_b1 + (sd << 7usize) + (ch as usize)]
          if nx >= 128u8 { m1 = nx != DFA_DEAD; dec = true; break }
          sd = nx as usize
          fp = fp + 1usize
        }
        if !dec { m1 = (dfa_acc[acc_b1 + sd] & 2u8) != 0u8 }
      } else {
        m1 = (acc1_0 & 2u8) != 0u8
      }
      if neg1 { m1 = !m1 }
      if !m1 {
        if line_done { pos = p } else {
          let nl_p: usize = find_nl_swar(inp_buf, p, fend)
          pos = if nl_p < fend { nl_p + 1usize } else { fend }
        }
        continue
      }

      while !line_done && nf < f2 {
        while p < fend {
          let c: u8 = inp_buf[p]
          if c == 32u8 || c == 9u8 { p = p + 1usize } else { break }
        }
        if p >= fend { line_done = true; break }
        if inp_buf[p] == 10u8 { p = p + 1usize; line_done = true; break }
        let st: usize = p
        while p < fend {
          let c: u8 = inp_buf[p]
          if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
          p = p + 1usize
        }
        let mut fl: usize = p - st
        if p < fend && inp_buf[p] == 10u8 {
          if fl > 0usize && inp_buf[p - 1usize] == 13u8 { fl = fl - 1usize }
          p = p + 1usize
          line_done = true
        }
        nf = nf + 1usize
        if nf >= 64usize { return ERR_CAPACITY }
        foff_l[nf] = st as u32
        flen_l[nf] = fl as u32
      }

      let mut m2: bool = false
      if (acc2_0 & 1u8) != 0u8 { m2 = true }
      else if f2 <= nf {
        let fo: usize = foff_l[f2] as usize
        let fe: usize = fo + (flen_l[f2] as usize)
        let mut fp: usize = fo
        let mut sd: usize = 0usize
        let mut dec: bool = false
        while fp < fe {
          let ch: u8 = inp_buf[fp]
          if ch >= 128u8 { return ERR_RUNTIME }
          let nx: u8 = dfa_trans[tr_b2 + (sd << 7usize) + (ch as usize)]
          if nx >= 128u8 { m2 = nx != DFA_DEAD; dec = true; break }
          sd = nx as usize
          fp = fp + 1usize
        }
        if !dec { m2 = (dfa_acc[acc_b2 + sd] & 2u8) != 0u8 }
      } else {
        m2 = (acc2_0 & 2u8) != 0u8
      }
      if neg2 { m2 = !m2 }
      if !m2 {
        if line_done { pos = p } else {
          let nl_p: usize = find_nl_swar(inp_buf, p, fend)
          pos = if nl_p < fend { nl_p + 1usize } else { fend }
        }
        continue
      }

      while !line_done && nf < max_f {
        while p < fend {
          let c: u8 = inp_buf[p]
          if c == 32u8 || c == 9u8 { p = p + 1usize } else { break }
        }
        if p >= fend { line_done = true; break }
        if inp_buf[p] == 10u8 { p = p + 1usize; line_done = true; break }
        let st: usize = p
        while p < fend {
          let c: u8 = inp_buf[p]
          if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
          p = p + 1usize
        }
        let mut fl: usize = p - st
        if p < fend && inp_buf[p] == 10u8 {
          if fl > 0usize && inp_buf[p - 1usize] == 13u8 { fl = fl - 1usize }
          p = p + 1usize
          line_done = true
        }
        nf = nf + 1usize
        if nf >= 64usize { return ERR_CAPACITY }
        foff_l[nf] = st as u32
        flen_l[nf] = fl as u32
      }

      let la: usize = if fa <= nf { flen_l[fa] as usize } else { 0usize }
      let lb: usize = if fb <= nf { flen_l[fb] as usize } else { 0usize }
      let kl: usize = la + sep_len + lb
      if kl > 128usize { return ERR_CAPACITY }
      let mut h: u64 = FNV_OFFSET
      let mut kp: usize = 0usize
      if la > 0usize {
        let oa: usize = foff_l[fa] as usize
        for i in 0usize..la {
          let ch: u8 = inp_buf[oa + i]
          kbuf[kp] = ch; kp = kp + 1usize
          h = wrapping_mul(h ^ (ch as u64), FNV_PRIME)
        }
      }
      if sep_len == 1usize {
        kbuf[kp] = sep0; kp = kp + 1usize
        h = wrapping_mul(h ^ (sep0 as u64), FNV_PRIME)
      } else {
        for i in 0usize..sep_len {
          let ch: u8 = const_str[sep_off + i]
          kbuf[kp] = ch; kp = kp + 1usize
          h = wrapping_mul(h ^ (ch as u64), FNV_PRIME)
        }
      }
      if lb > 0usize {
        let ob: usize = foff_l[fb] as usize
        for i in 0usize..lb {
          let ch: u8 = inp_buf[ob + i]
          kbuf[kp] = ch; kp = kp + 1usize
          h = wrapping_mul(h ^ (ch as u64), FNV_PRIME)
        }
      }

      let s1_v: f64 = if fc <= nf {
        let o1: usize = foff_l[fc] as usize
        let l1: usize = flen_l[fc] as usize
        let e1: usize = o1 + l1
        let mut i1: usize = o1
        let mut u1: u64 = 0u64
        let mut ok1: bool = l1 > 0usize && l1 <= 15usize
        while i1 < e1 && ok1 {
          let ch: u8 = inp_buf[i1]
          if ch >= 48u8 && ch <= 57u8 { u1 = u1 * 10u64 + ((ch - 48u8) as u64); i1 = i1 + 1usize }
          else { break }
        }
        if ok1 && i1 == e1 {
          u1 as f64
        } else if ok1 && i1 + 3usize == e1 && inp_buf[i1] == 46u8 &&
                  inp_buf[i1 + 1usize] >= 48u8 && inp_buf[i1 + 1usize] <= 57u8 &&
                  inp_buf[i1 + 2usize] >= 48u8 && inp_buf[i1 + 2usize] <= 57u8 {
          ((u1 * 100u64 + (((inp_buf[i1 + 1usize] - 48u8) as u64) * 10u64) + ((inp_buf[i1 + 2usize] - 48u8) as u64)) as f64) / 100.0f64
        } else {
          awk_str_to_f64(inp_buf, o1, l1)
        }
      } else { 0.0f64 }
      let s2_v: f64 = if fd <= nf {
        let o2: usize = foff_l[fd] as usize
        let l2: usize = flen_l[fd] as usize
        let e2: usize = o2 + l2
        let mut i2: usize = o2
        let mut u2: u64 = 0u64
        let mut ok2: bool = l2 > 0usize && l2 <= 18usize
        while i2 < e2 && ok2 {
          let ch: u8 = inp_buf[i2]
          if ch >= 48u8 && ch <= 57u8 { u2 = u2 * 10u64 + ((ch - 48u8) as u64); i2 = i2 + 1usize }
          else { ok2 = false; break }
        }
        if ok2 { u2 as f64 } else { awk_str_to_f64(inp_buf, o2, l2) }
      } else { 0.0f64 }

      let mut slot: usize = (h as usize) & 255usize
      let mut done_ins: bool = false
      for _pr in 0usize..256usize {
        if slot >= 256usize { return ERR_CAPACITY }
        if a_used[slot] == 0u8 {
          if a_kused + kl > a_keys_cap { return ERR_CAPACITY }
          for i in 0usize..kl { a_keys[a_kused + i] = kbuf[i] }
          a_used[slot] = 1u8
          a_koff[slot] = a_kused as u32
          a_klen[slot] = kl as u32
          a_cnt[slot] = 1u64
        if row_slot.len() == 0 {
          a_s1[slot] = 0.0 + s1_v
          a_s2[slot] = 0.0 + s2_v
        }
          has_last_k = 1u64
          last_k_off = a_kused as u64
          last_k_len = kl as u64
          a_kused = a_kused + kl
          done_ins = true
          break
        }
        if (a_klen[slot] as usize) == kl {
          let ho: usize = a_koff[slot] as usize
          let mut eq: bool = true
          for i in 0usize..kl {
            if a_keys[ho + i] != kbuf[i] { eq = false; break }
          }
          if eq {
            a_cnt[slot] = a_cnt[slot] + 1u64
          if row_slot.len() == 0 {
              a_s1[slot] = a_s1[slot] + s1_v
              a_s2[slot] = a_s2[slot] + s2_v
          }
            has_last_k = 1u64
            last_k_off = ho as u64
            last_k_len = kl as u64
            done_ins = true
            break
          }
        }
        slot = (slot + 1usize) & 255usize
      }
      if !done_ins { return ERR_CAPACITY }
    if row_slot.len() != 0 {
      let index = total as usize
      if index >= row_slot.len() { return ERR_CAPACITY }
      row_slot[index] = slot as u8
      row_left[index] = s1_v
      row_right[index] = s2_v
    }
      total = total + 1u64

      if line_done { pos = p } else {
        let nl_p: usize = find_nl_swar(inp_buf, p, fend)
        pos = if nl_p < fend { nl_p + 1usize } else { fend }
      }
    }

    out_stats[0usize] = total
    out_stats[1usize] = nr_tot
    out_stats[2usize] = last_k_off
    out_stats[3usize] = last_k_len
    out_stats[4usize] = has_last_k
  OK
}

// Feed ordinary AWK arrays and the program's own END block. For a fresh
// serial table we already have the correct sums. Later or parallel chunks
// preserve input order by replaying just the matched additions.
fn publish_aggregate(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    a_used: &[u8], a_koff: &mut [u32], a_klen: &mut [u32],
    a_cnt: &[u64], a_s1: &[f64], a_s2: &[f64], a_keys: &[u8],
    stats: &[u64], row_slot: &[u8], row_left: &[f64], row_right: &[f64]) -> i32 {
  if a_used.len() < 256usize || a_koff.len() < 256usize || a_klen.len() < 256usize ||
     a_cnt.len() < 256usize || a_s1.len() < 256usize || a_s2.len() < 256usize ||
     stats.len() < 5usize ||
     state.agg_plan.len() < 16usize || state.agg_plan2.len() < 4usize ||
     state.var_tag.len() < MAX_VARS || state.var_num.len() < MAX_VARS ||
     state.ht_vtag.len() < ARR_HT_CAP || state.ht_vnum.len() < ARR_HT_CAP {
    return ERR_CAPACITY
  }
  let aid_cnt: u32 = state.agg_plan[13usize] as u32; let aid_s1: u32 = state.agg_plan[14usize] as u32; let aid_s2: u32 = state.agg_plan[15usize] as u32
  let var_k = state.agg_plan2[0]
  let var_tot = state.agg_plan2[1]
  if var_k >= MAX_VARS || var_tot >= MAX_VARS { return ERR_CAPACITY }
  let prev_total = if state.var_tag[var_tot] == V_NUM { state.var_num[var_tot] as u64 } else { 0u64 }
  let total = prev_total + stats[0]
  let nr_tot = state.nr_pair[0] + stats[1] as usize
  let fnr = state.nr_pair[1] + stats[1] as usize
  let has_last_k = stats[4] != 0
  let last_k_off = stats[2] as usize
  let last_k_len = stats[3] as usize

  // Publish only after the whole chunk fits. Never retry after this point.
  for i in 0usize..256usize {
    if a_used[i] == 0u8 { continue }
    let ko: usize = a_koff[i] as usize
    let kl: usize = a_klen[i] as usize
    let kh: u64 = fnv_slice(FNV_OFFSET, a_keys, ko, kl)
    let sc: i32 = arr_find_or_insert_h(aid_cnt, SB_TMP, ko, kl, kh, state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count, prog.const_str, inp_buf, a_keys, state.perm_str, &mut state.perm_len)
    if sc < 0i32 { return sc }
    let scu: usize = sc as usize
    if scu >= ARR_HT_CAP { return ERR_CAPACITY }
    let prev_c: f64 = if state.ht_vtag[scu] == V_NUM { state.ht_vnum[scu] } else { 0.0f64 }
    state.ht_vtag[scu] = V_NUM; state.ht_vnum[scu] = prev_c + (a_cnt[i] as f64)

    let s1i: i32 = arr_find_or_insert_h(aid_s1, SB_TMP, ko, kl, kh, state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count, prog.const_str, inp_buf, a_keys, state.perm_str, &mut state.perm_len)
    if s1i < 0i32 { return s1i }
    let s1u: usize = s1i as usize
    let s2i: i32 = arr_find_or_insert_h(aid_s2, SB_TMP, ko, kl, kh, state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count, prog.const_str, inp_buf, a_keys, state.perm_str, &mut state.perm_len)
    if s2i < 0i32 { return s2i }
    let s2u: usize = s2i as usize
    if s1u >= ARR_HT_CAP || s2u >= ARR_HT_CAP { return ERR_CAPACITY }
    if row_slot.len() == 0 {
      state.ht_vnum[s1u] = a_s1[i]
      state.ht_vnum[s2u] = a_s2[i]
    } else {
      if state.ht_vtag[s1u] != V_NUM { state.ht_vnum[s1u] = 0.0 }
      if state.ht_vtag[s2u] != V_NUM { state.ht_vnum[s2u] = 0.0 }
      // Both key lookups finished. Reuse the local scratch as a slot map.
      a_koff[i] = s1u as u32
      a_klen[i] = s2u as u32
    }
    state.ht_vtag[s1u] = V_NUM
    state.ht_vtag[s2u] = V_NUM
  }
  if row_slot.len() != 0 {
    for j in 0..(stats[0] as usize) {
      let slot = row_slot[j] as usize
      let left = a_koff[slot] as usize
      let right = a_klen[slot] as usize
      state.ht_vnum[left] = state.ht_vnum[left] + row_left[j]
      state.ht_vnum[right] = state.ht_vnum[right] + row_right[j]
    }
  }
  if has_last_k {
    let rc = save_string(var_k, SB_TMP, last_k_off, last_k_len, prog.const_str, inp_buf, a_keys,
                         state.perm_str, &mut state.perm_len, state.var_bank, state.var_off, state.var_len, state.slots)
    if rc != OK { return rc }
    state.var_tag[var_k] = V_STR
    state.var_tag[var_tot] = V_NUM; state.var_num[var_tot] = total as f64
  }
  state.nr_pair[0usize] = nr_tot; state.nr_pair[1usize] = fnr
  state.var_tag[VAR_NR] = V_NUM; state.var_num[VAR_NR] = nr_tot as f64
  state.var_tag[VAR_FNR] = V_NUM; state.var_num[VAR_FNR] = fnr as f64
  OK
}

fn vm_run_fast_agg(foff: usize, flen: usize, prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8]) -> i32 {
  region ar {
    // Build privately so a chunk can restart in the general stream on a large group set.
    let mut a_used = alloc<u8>(256usize) in ar
    let mut a_koff = alloc<u32>(256usize) in ar
    let mut a_klen = alloc<u32>(256usize) in ar
    let mut a_cnt = alloc<u64>(256usize) in ar
    let mut a_s1 = alloc<f64>(256usize) in ar
    let mut a_s2 = alloc<f64>(256usize) in ar
    let mut a_keys = alloc<u8>(8192usize) in ar

    let mut foff_l = alloc<u32>(64usize) in ar
    let mut flen_l = alloc<u32>(64usize) in ar
    let mut kbuf = alloc<u8>(128usize) in ar
    let mut stats: [u64; 5] = [0, 0, 0, 0, 0]
    let cap = if state.ht_count[0] == 0 { 0usize } else { flen / 16 + 1 }
    let mut row_slot = alloc<u8>(cap) in ar
    let mut row_left = alloc<f64>(cap) in ar
    let mut row_right = alloc<f64>(cap) in ar
    let run = vm_run_fast_agg_shard(foff, flen, &state.agg_plan, &state.agg_plan2, prog.const_str, inp_buf, prog.dfa_acc, prog.dfa_trans,
      a_used, a_koff, a_klen, a_cnt, a_s1, a_s2, a_keys, a_keys.len(), foff_l, flen_l, kbuf,
      row_slot, row_left, row_right, &mut stats)
    if run == ERR_CAPACITY { return VM_FALLBACK }
    if run != OK { return run }
    return publish_aggregate(prog, state, inp_buf, a_used, a_koff, a_klen, a_cnt, a_s1, a_s2, a_keys,
      &stats, row_slot, row_left, row_right)
  }
  OK
}

// Split one-byte delimiters without losing empty fields.
fn fast_split_delim_to(
  inp_buf: &[u8], fend: usize, fs_byte: u8, fiu: usize,
  cur_p_io: &mut [usize; 1], nf_io: &mut [usize; 1], done_io: &mut [bool; 1],
  fld_off: &mut [u32], fld_len: &mut [u32]
) -> i32 {
  if cur_p_io.len() < 1usize || nf_io.len() < 1usize || done_io.len() < 1usize ||
     fend > inp_buf.len() || fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS {
    return ERR_CAPACITY
  }
  let mut cur_p: usize = cur_p_io[0usize]
  let mut nf: usize = nf_io[0usize]
  let mut line_done: bool = done_io[0usize]
  if !line_done && nf == 0usize {
    if cur_p >= fend {
      line_done = true
    } else if inp_buf[cur_p] == 10u8 {
      cur_p = cur_p + 1usize
      line_done = true
    } else if inp_buf[cur_p] == 13u8 && (cur_p + 1usize >= fend || inp_buf[cur_p + 1usize] == 10u8) {
      cur_p = if cur_p + 1usize < fend { cur_p + 2usize } else { fend }
      line_done = true
    }
  }
  while !line_done && nf < fiu {
    let st: usize = cur_p
    while cur_p < fend {
      let c: u8 = inp_buf[cur_p]
      if c == fs_byte || c == 10u8 { break }
      cur_p = cur_p + 1usize
    }
    let mut fl: usize = cur_p - st
    if cur_p < fend && inp_buf[cur_p] == fs_byte {
      cur_p = cur_p + 1usize
    } else {
      if fl > 0usize && inp_buf[st + fl - 1usize] == 13u8 { fl = fl - 1usize }
      if cur_p < fend && inp_buf[cur_p] == 10u8 { cur_p = cur_p + 1usize }
      line_done = true
    }
    nf = nf + 1usize
    if nf >= MAX_FIELDS { return ERR_CAPACITY }
    fld_off[nf] = st as u32
    fld_len[nf] = fl as u32
  }
  cur_p_io[0usize] = cur_p
  nf_io[0usize] = nf
  done_io[0usize] = line_done
  OK
}

// Run straight-line patterns and actions directly on a chunk of complete records.
fn vm_run_fast_stream(
  foff: usize, flen: usize, fs_byte: u8,
  p1_pc: usize, act_pc: usize,
  code_len: usize,
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  num_pool: &[f64], const_str: &[u8], inp_buf: &[u8],
  dfa_mode: &[u8], dfa_acc: &[u8], dfa_trans: &[u8],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8], var_off: &mut [u32], var_len: &mut [u32], slots: &mut [StringSlot],
  fld_off: &mut [u32], fld_len: &mut [u32],
  tmp_str: &mut [u8],
  perm_str: &mut [u8], perm_len: &mut [usize; 1],
  ht_state: &mut [u8], ht_aid: &mut [u16], ht_koff: &mut [u32], ht_klen: &mut [u32],
  ht_vtag: &mut [u8], ht_vnum: &mut [f64], ht_vbank: &mut [u8], ht_voff: &mut [u32], ht_vlen: &mut [u32],
  ht_count: &mut [usize; 1],
  st_tag: &mut [u8], st_num: &mut [f64], st_bank: &mut [u8], st_off: &mut [u32], st_len: &mut [u32],
  nr_inout: &mut [usize; 2]
) -> i32 {
  if foff > inp_buf.len() || flen > inp_buf.len() - foff { return ERR_CAPACITY }
  if nr_inout.len() < 2usize || perm_len.len() < 1usize || ht_count.len() < 1usize ||
     st_tag.len() < MAX_STACK || st_num.len() < MAX_STACK || st_bank.len() < MAX_STACK ||
     st_off.len() < MAX_STACK || st_len.len() < MAX_STACK ||
     fld_off.len() < MAX_FIELDS || fld_len.len() < MAX_FIELDS ||
     var_tag.len() < MAX_VARS || var_num.len() < MAX_VARS || var_bank.len() < MAX_VARS ||
     var_off.len() < MAX_VARS || var_len.len() < MAX_VARS ||
     ht_state.len() < ARR_HT_CAP || ht_aid.len() < ARR_HT_CAP || ht_koff.len() < ARR_HT_CAP ||
     ht_klen.len() < ARR_HT_CAP || ht_vtag.len() < ARR_HT_CAP || ht_vnum.len() < ARR_HT_CAP ||
     ht_vbank.len() < ARR_HT_CAP || ht_voff.len() < ARR_HT_CAP || ht_vlen.len() < ARR_HT_CAP ||
     code_op.len() < MAX_CODE || code_a.len() < MAX_CODE || code_b.len() < MAX_CODE {
    return ERR_CAPACITY
  }
  let fend: usize = foff + flen
  if fend < foff || fend > inp_buf.len() { return ERR_CAPACITY }
  let mut pos: usize = foff
  let mut nr_tot: usize = nr_inout[0usize]
  let mut fnr: usize = nr_inout[1usize]
  let is_space_fs: bool = fs_byte == 32u8

  let mut pf: [usize; 8] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut pr: [usize; 8] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut pn: [u8; 8] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let n_preds: usize = extract_filter_plan(p1_pc, code_len, code_op, code_a, code_b, dfa_mode, &mut pf, &mut pr, &mut pn)
  let mut sp_cur: [usize; 1] = [0usize]
  let mut sp_nf: [usize; 1] = [0usize]
  let mut sp_done: [bool; 1] = [false]
  let mut tmp_l_arr: [usize; 1] = [0usize]
  let mut sb1: [u8; 1] = [0u8]
  let mut so1: [usize; 1] = [0usize]
  let mut sl1: [usize; 1] = [0usize]
  let mut sb2: [u8; 1] = [0u8]
  let mut so2: [usize; 1] = [0usize]
  let mut sl2: [usize; 1] = [0usize]
  if pf.len() < 8usize || pr.len() < 8usize || pn.len() < 8usize ||
     sp_cur.len() < 1usize || sp_nf.len() < 1usize || sp_done.len() < 1usize ||
     tmp_l_arr.len() < 1usize ||
     sb1.len() < 1usize || so1.len() < 1usize || sl1.len() < 1usize ||
     sb2.len() < 1usize || so2.len() < 1usize || sl2.len() < 1usize {
    return ERR_CAPACITY
  }

  while pos < fend {
    let mut cur_p: usize = pos
    let mut nf: usize = 0usize
    let mut line_done: bool = false
    tmp_l_arr[0] = 0
    let mut last_kb: u8 = 255u8
    let mut last_ko: usize = 0usize
    let mut last_kl: usize = 0usize
    let mut last_kh: u64 = 0u64

    nr_tot = nr_tot + 1usize
    fnr = fnr + 1usize

    // Keep the original short circuit and read only fields tested or used.
    let mut fire: bool = true
    if n_preds > 0usize {
      for pi in 0usize..n_preds {
        let fiu: usize = pf[pi]
        let rid: usize = pr[pi]
        if fiu >= MAX_FIELDS { return ERR_CAPACITY }
        if is_space_fs {
          while !line_done && nf < fiu {
            while cur_p < fend {
              let c: u8 = inp_buf[cur_p]
              if c == 32u8 || c == 9u8 { cur_p = cur_p + 1usize } else { break }
            }
            if cur_p >= fend { line_done = true; break }
            if inp_buf[cur_p] == 10u8 { cur_p = cur_p + 1usize; line_done = true; break }
            let st: usize = cur_p
            while cur_p < fend {
              let c: u8 = inp_buf[cur_p]
              if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
              cur_p = cur_p + 1usize
            }
            let mut fl: usize = cur_p - st
            if cur_p < fend && inp_buf[cur_p] == 10u8 {
              if fl > 0usize && inp_buf[cur_p - 1usize] == 13u8 { fl = fl - 1usize }
              cur_p = cur_p + 1usize
              line_done = true
            }
            nf = nf + 1usize
            if nf >= MAX_FIELDS { return ERR_CAPACITY }
            fld_off[nf] = st as u32
            fld_len[nf] = fl as u32
          }
        } else if !line_done && nf < fiu {
          sp_cur[0usize] = cur_p; sp_nf[0usize] = nf; sp_done[0usize] = line_done
          let sr: i32 = fast_split_delim_to(inp_buf, fend, fs_byte, fiu, &mut sp_cur, &mut sp_nf, &mut sp_done, fld_off, fld_len)
          if sr != OK { return sr }
          cur_p = sp_cur[0usize]; nf = sp_nf[0usize]; line_done = sp_done[0usize]
        }
        let flags = pn[pi]
        let mut m = false
        if (flags & FILTER_LITERAL) != 0 {
          let size = code_b[rid] as usize
          if fiu > nf {
            m = size == 0
          } else if size == fld_len[fiu] as usize {
            let left = fld_off[fiu] as usize
            let right = code_a[rid] as usize
            m = ph_bytes_eq(&inp_buf[left..(left+size)], &const_str[right..(right+size)])
          }
        } else {
          let acc_base: usize = rid * DFA_MAX_STATES
          let tr_base: usize = acc_base * DFA_ALPHA
          let mut st_d: usize = 0usize
          if (dfa_acc[acc_base] & 1u8) != 0u8 {
            m = true
          } else if fiu <= nf {
            let fo: usize = fld_off[fiu] as usize
            let fend_f: usize = fo + (fld_len[fiu] as usize)
            let mut fp: usize = fo
            let mut decided: bool = false
            while fp < fend_f {
              let ch: u8 = inp_buf[fp]
              if ch >= 128u8 { return ERR_RUNTIME }
              let nx: u8 = dfa_trans[tr_base + (st_d << 7usize) + (ch as usize)]
              if nx >= 128u8 {
                m = nx != DFA_DEAD
                decided = true
                break
              }
              st_d = nx as usize
              fp = fp + 1usize
            }
            if !decided {
              m = (dfa_acc[acc_base + st_d] & 2u8) != 0u8
            }
          } else {
            m = (dfa_acc[acc_base] & 2u8) != 0u8
          }
        }
        fire = if (flags & FILTER_NEGATE) != 0 { !m } else { m }
        if fire == ((flags & FILTER_ON_TRUE) != 0) { break }
      }
    } else {
      let mut pc: usize = p1_pc
      let mut sp: usize = 0usize
      while true {
        if pc >= MAX_CODE { return ERR_RUNTIME }
        if sp >= MAX_STACK { return ERR_CAPACITY }
        let op: u8 = code_op[pc]
        let a: u32 = code_a[pc]
        let b: u32 = code_b[pc]
        pc = pc + 1usize
        if op == OP_HALT { break }
        if op == OP_LOAD_VAR {
          let vid: usize = a as usize
          if vid >= MAX_VARS { return ERR_CAPACITY }
          if sp >= MAX_STACK { return ERR_CAPACITY }
          if vid == VAR_NR {
            st_tag[sp] = V_NUM; st_num[sp] = nr_tot as f64
            st_bank[sp] = SB_PERM; st_off[sp] = 0u32; st_len[sp] = 0u32
          } else if vid == VAR_FNR {
            st_tag[sp] = V_NUM; st_num[sp] = fnr as f64
            st_bank[sp] = SB_PERM; st_off[sp] = 0u32; st_len[sp] = 0u32
          } else {
            st_tag[sp] = var_tag[vid]; st_num[sp] = var_num[vid]
            st_bank[sp] = var_bank[vid]; st_off[sp] = var_off[vid]; st_len[sp] = var_len[vid]
          }
          sp = sp + 1usize
          continue
        }
        if op == OP_PUSH_NUM {
          if sp >= MAX_STACK { return ERR_CAPACITY }
          st_tag[sp] = V_NUM; st_num[sp] = num_pool[a as usize]
          st_bank[sp] = SB_CONST; st_off[sp] = 0u32; st_len[sp] = 0u32
          sp = sp + 1usize
          continue
        }
        if op == OP_PUSH_STR {
          if sp >= MAX_STACK { return ERR_CAPACITY }
          st_tag[sp] = V_STR; st_num[sp] = 0.0f64
          st_bank[sp] = SB_CONST; st_off[sp] = a; st_len[sp] = b
          sp = sp + 1usize
          continue
        }
        if op == OP_LOAD_FIELD_CONST {
          let fiu: usize = a as usize
          if fiu >= MAX_FIELDS { return ERR_CAPACITY }
          pc = pc + 1usize
          if is_space_fs {
            while !line_done && nf < fiu {
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c == 32u8 || c == 9u8 { cur_p = cur_p + 1usize } else { break }
              }
              if cur_p >= fend { line_done = true; break }
              if inp_buf[cur_p] == 10u8 { cur_p = cur_p + 1usize; line_done = true; break }
              let st: usize = cur_p
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
                cur_p = cur_p + 1usize
              }
              let mut fl: usize = cur_p - st
              if cur_p < fend && inp_buf[cur_p] == 10u8 {
                if fl > 0usize && inp_buf[cur_p - 1usize] == 13u8 { fl = fl - 1usize }
                cur_p = cur_p + 1usize
                line_done = true
              }
              nf = nf + 1usize
              if nf >= MAX_FIELDS { return ERR_CAPACITY }
              fld_off[nf] = st as u32
              fld_len[nf] = fl as u32
            }
          } else if !line_done && nf < fiu {
            sp_cur[0usize] = cur_p; sp_nf[0usize] = nf; sp_done[0usize] = line_done
            let sr: i32 = fast_split_delim_to(inp_buf, fend, fs_byte, fiu, &mut sp_cur, &mut sp_nf, &mut sp_done, fld_off, fld_len)
            if sr != OK { return sr }
            cur_p = sp_cur[0usize]; nf = sp_nf[0usize]; line_done = sp_done[0usize]
          }
          if sp >= MAX_STACK { return ERR_CAPACITY }
          if fiu <= nf {
            st_tag[sp] = V_FIELD_RAW; st_num[sp] = 0.0f64
            st_bank[sp] = SB_INPUT; st_off[sp] = fld_off[fiu]; st_len[sp] = fld_len[fiu]
          } else {
            st_tag[sp] = V_STR; st_num[sp] = 0.0f64
            st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
          }
          sp = sp + 1usize
          continue
        }
        if op == OP_EQ || op == OP_NE || op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE {
          if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
          let p2: usize = sp - 1usize
          let p1: usize = sp - 2usize
          if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
          let mut cmp: i32 = 0i32
          if st_tag[p1] == V_NUM && st_tag[p2] == V_NUM {
            let v1: f64 = st_num[p1]; let v2: f64 = st_num[p2]
            cmp = if v1 < v2 { -1i32 } else if v1 > v2 { 1i32 } else { 0i32 }
          } else {

            cmp = awk_compare(
              st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize,
              st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize,
              const_str, inp_buf, tmp_str, &mut tmp_l_arr, perm_str
            )

          }
          let res: bool = if op == OP_EQ { cmp == 0i32 }
            else if op == OP_NE { cmp != 0i32 }
            else if op == OP_LT { cmp < 0i32 }
            else if op == OP_LE { cmp <= 0i32 }
            else if op == OP_GT { cmp > 0i32 }
            else { cmp >= 0i32 }
          st_tag[p1] = V_NUM; st_num[p1] = if res { 1.0f64 } else { 0.0f64 }
          st_bank[p1] = SB_TMP; st_off[p1] = 0u32; st_len[p1] = 0u32
          sp = p1 + 1usize
          continue
        }
        if op == OP_FIELD_MATCH_RE || op == OP_FIELD_NMATCH_RE {
          let rid: usize = a as usize
          let fiu: usize = b as usize
          if fiu >= MAX_FIELDS { return ERR_CAPACITY }
          pc = pc + 2usize
          if is_space_fs {
            while !line_done && nf < fiu {
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c == 32u8 || c == 9u8 { cur_p = cur_p + 1usize } else { break }
              }
              if cur_p >= fend { line_done = true; break }
              if inp_buf[cur_p] == 10u8 { cur_p = cur_p + 1usize; line_done = true; break }
              let st: usize = cur_p
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
                cur_p = cur_p + 1usize
              }
              let mut fl: usize = cur_p - st
              if cur_p < fend && inp_buf[cur_p] == 10u8 {
                if fl > 0usize && inp_buf[cur_p - 1usize] == 13u8 { fl = fl - 1usize }
                cur_p = cur_p + 1usize
                line_done = true
              }
              nf = nf + 1usize
              if nf >= MAX_FIELDS { return ERR_CAPACITY }
              fld_off[nf] = st as u32
              fld_len[nf] = fl as u32
            }
          } else if !line_done && nf < fiu {
            sp_cur[0usize] = cur_p; sp_nf[0usize] = nf; sp_done[0usize] = line_done
            let sr: i32 = fast_split_delim_to(inp_buf, fend, fs_byte, fiu, &mut sp_cur, &mut sp_nf, &mut sp_done, fld_off, fld_len)
            if sr != OK { return sr }
            cur_p = sp_cur[0usize]; nf = sp_nf[0usize]; line_done = sp_done[0usize]
          }
          let acc_base: usize = rid * DFA_MAX_STATES
          let tr_base: usize = acc_base * DFA_ALPHA
          let mut st_d: usize = 0usize
          let mut m: bool = false
          if (dfa_acc[acc_base] & 1u8) != 0u8 {
            m = true
          } else if fiu <= nf {
            let fo: usize = fld_off[fiu] as usize
            let fend_f: usize = fo + (fld_len[fiu] as usize)
            let mut fp: usize = fo
            let mut decided: bool = false
            while fp < fend_f {
              let ch: u8 = inp_buf[fp]
              if ch >= 128u8 { return ERR_RUNTIME }
              let nx: u8 = dfa_trans[tr_base + (st_d << 7usize) + (ch as usize)]
              if nx >= 128u8 {
                m = nx != DFA_DEAD
                decided = true
                break
              }
              st_d = nx as usize
              fp = fp + 1usize
            }
            if !decided { m = (dfa_acc[acc_base + st_d] & 2u8) != 0u8 }
          } else {
            m = (dfa_acc[acc_base] & 2u8) != 0u8
          }
          let res: bool = if op == OP_FIELD_NMATCH_RE { !m } else { m }
          if sp >= MAX_STACK { return ERR_CAPACITY }
          st_tag[sp] = V_NUM; st_num[sp] = if res { 1.0f64 } else { 0.0f64 }
          st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
          sp = sp + 1usize
          continue
        }
        if op == OP_TO_BOOL {
          if sp == 0usize { return ERR_RUNTIME }
          let idx: usize = sp - 1usize
          if idx >= MAX_STACK { return ERR_CAPACITY }
          let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
          st_tag[idx] = V_NUM; st_num[idx] = if tr { 1.0f64 } else { 0.0f64 }
          st_bank[idx] = SB_TMP; st_off[idx] = 0u32; st_len[idx] = 0u32
          continue
        }
        if op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K || op == OP_JMP_FALSE || op == OP_JMP_TRUE {
          if sp == 0usize { return ERR_RUNTIME }
          let keep: bool = op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K
          let idx: usize = sp - 1usize
          if idx >= MAX_STACK { return ERR_CAPACITY }
          if !keep { sp = idx }
          let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
          let want_true: bool = op == OP_JMP_TRUE || op == OP_JMP_TRUE_K
          if tr == want_true { pc = a as usize }
          continue
        }
        if op == OP_POP { if sp > 0usize { sp = sp - 1usize }; continue }
        if op == OP_JMP { pc = a as usize; continue }
        return VM_FALLBACK
      }
      fire = if sp > 0usize { stack_truth(sp - 1usize, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str) } else { false }
    }

    // 2. If pattern matched, run action act_pc directly in-frame!
    if fire {
      let mut pc: usize = act_pc
      let mut sp: usize = 0usize
      while true {
        if pc >= MAX_CODE { return ERR_RUNTIME }
        if sp >= MAX_STACK { return ERR_CAPACITY }
        let op: u8 = code_op[pc]
        let a: u32 = code_a[pc]
        let b: u32 = code_b[pc]
        pc = pc + 1usize

        if op == OP_HALT { break }
        if op == OP_POP { if sp > 0usize { sp = sp - 1usize }; continue }
        if op == OP_JMP { pc = a as usize; continue }
        if op == OP_TO_BOOL {
          if sp == 0usize { return ERR_RUNTIME }
          let idx: usize = sp - 1usize
          if idx >= MAX_STACK { return ERR_CAPACITY }
          let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
          st_tag[idx] = V_NUM; st_num[idx] = if tr { 1.0f64 } else { 0.0f64 }
          st_bank[idx] = SB_TMP; st_off[idx] = 0u32; st_len[idx] = 0u32
          continue
        }
        if op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K || op == OP_JMP_FALSE || op == OP_JMP_TRUE {
          if sp == 0usize { return ERR_RUNTIME }
          let keep: bool = op == OP_JMP_FALSE_K || op == OP_JMP_TRUE_K
          let idx: usize = sp - 1usize
          if idx >= MAX_STACK { return ERR_CAPACITY }
          if !keep { sp = idx }
          let tr: bool = stack_truth(idx, st_tag, st_num, st_bank, st_off, st_len, const_str, inp_buf, tmp_str, perm_str)
          let want_true: bool = op == OP_JMP_TRUE || op == OP_JMP_TRUE_K
          if tr == want_true { pc = a as usize }
          continue
        }
        if op == OP_EQ || op == OP_NE || op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE {
          if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
          let p2: usize = sp - 1usize
          let p1: usize = sp - 2usize
          if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
          let mut cmp: i32 = 0i32
          if st_tag[p1] == V_NUM && st_tag[p2] == V_NUM {
            let v1: f64 = st_num[p1]; let v2: f64 = st_num[p2]
            cmp = if v1 < v2 { -1i32 } else if v1 > v2 { 1i32 } else { 0i32 }
          } else {

            cmp = awk_compare(
              st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize,
              st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize,
              const_str, inp_buf, tmp_str, &mut tmp_l_arr, perm_str
            )

          }
          let res: bool = if op == OP_EQ { cmp == 0i32 }
            else if op == OP_NE { cmp != 0i32 }
            else if op == OP_LT { cmp < 0i32 }
            else if op == OP_LE { cmp <= 0i32 }
            else if op == OP_GT { cmp > 0i32 }
            else { cmp >= 0i32 }
          st_tag[p1] = V_NUM; st_num[p1] = if res { 1.0f64 } else { 0.0f64 }
          st_bank[p1] = SB_TMP; st_off[p1] = 0u32; st_len[p1] = 0u32
          sp = p1 + 1usize
          continue
        }
        if op == OP_LOAD_FIELD_CONST {
          let fiu: usize = a as usize
          if fiu >= MAX_FIELDS { return ERR_CAPACITY }
          pc = pc + 1usize
          if is_space_fs {
            while !line_done && nf < fiu {
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c == 32u8 || c == 9u8 { cur_p = cur_p + 1usize } else { break }
              }
              if cur_p >= fend { line_done = true; break }
              if inp_buf[cur_p] == 10u8 { cur_p = cur_p + 1usize; line_done = true; break }
              let st: usize = cur_p
              while cur_p < fend {
                let c: u8 = inp_buf[cur_p]
                if c <= 32u8 && (c == 32u8 || c == 9u8 || c == 10u8) { break }
                cur_p = cur_p + 1usize
              }
              let mut fl: usize = cur_p - st
              if cur_p < fend && inp_buf[cur_p] == 10u8 {
                if fl > 0usize && inp_buf[cur_p - 1usize] == 13u8 { fl = fl - 1usize }
                cur_p = cur_p + 1usize
                line_done = true
              }
              nf = nf + 1usize
              if nf >= MAX_FIELDS { return ERR_CAPACITY }
              fld_off[nf] = st as u32
              fld_len[nf] = fl as u32
            }
          } else if !line_done && nf < fiu {
            sp_cur[0usize] = cur_p; sp_nf[0usize] = nf; sp_done[0usize] = line_done
            let sr: i32 = fast_split_delim_to(inp_buf, fend, fs_byte, fiu, &mut sp_cur, &mut sp_nf, &mut sp_done, fld_off, fld_len)
            if sr != OK { return sr }
            cur_p = sp_cur[0usize]; nf = sp_nf[0usize]; line_done = sp_done[0usize]
          }
          if sp >= MAX_STACK { return ERR_CAPACITY }
          if fiu <= nf {
            st_tag[sp] = V_FIELD_RAW; st_num[sp] = 0.0f64
            st_bank[sp] = SB_INPUT; st_off[sp] = fld_off[fiu]; st_len[sp] = fld_len[fiu]
          } else {
            st_tag[sp] = V_STR; st_num[sp] = 0.0f64
            st_bank[sp] = SB_TMP; st_off[sp] = 0u32; st_len[sp] = 0u32
          }
          sp = sp + 1usize
          continue
        }
        if op == OP_PUSH_STR {
          if sp >= MAX_STACK { return ERR_CAPACITY }
          st_tag[sp] = V_STR; st_num[sp] = 0.0f64
          st_bank[sp] = SB_CONST; st_off[sp] = a; st_len[sp] = b
          sp = sp + 1usize
          continue
        }
        if op == OP_PUSH_NUM {
          if sp >= MAX_STACK { return ERR_CAPACITY }
          st_tag[sp] = V_NUM; st_num[sp] = num_pool[a as usize]
          st_bank[sp] = SB_CONST; st_off[sp] = 0u32; st_len[sp] = 0u32
          sp = sp + 1usize
          continue
        }
        if op == OP_CONCAT {
          if sp < 2usize || sp >= MAX_STACK { return ERR_RUNTIME }
          let p2: usize = sp - 1usize
          let p1: usize = sp - 2usize
          if p1 >= MAX_STACK || p2 >= MAX_STACK { return ERR_CAPACITY }
          let r1: i32 = val_to_str(st_tag[p1], st_num[p1], st_bank[p1], st_off[p1] as usize, st_len[p1] as usize, tmp_str, &mut tmp_l_arr, &mut sb1, &mut so1, &mut sl1)
          if r1 != OK { return r1 }
          let r2: i32 = val_to_str(st_tag[p2], st_num[p2], st_bank[p2], st_off[p2] as usize, st_len[p2] as usize, tmp_str, &mut tmp_l_arr, &mut sb2, &mut so2, &mut sl2)
          if r2 != OK { return r2 }
          let tot: usize = sl1[0usize] + sl2[0usize]
          let dst0: usize = tmp_l_arr[0usize]
          if dst0 + tot > MAX_TMP_STR { return ERR_CAPACITY }
          let p_mid: usize = copy_to_tmp(tmp_str, dst0, sb1[0usize], so1[0usize], sl1[0usize], const_str, inp_buf, perm_str)
          let _p_end: usize = copy_to_tmp(tmp_str, p_mid, sb2[0usize], so2[0usize], sl2[0usize], const_str, inp_buf, perm_str)
          tmp_l_arr[0usize] = dst0 + tot
          st_tag[p1] = V_STR; st_num[p1] = 0.0f64
          st_bank[p1] = SB_TMP; st_off[p1] = dst0 as u32; st_len[p1] = tot as u32
          sp = p1 + 1usize
          continue
        }
        if op == OP_LOAD_VAR {
          let vid: usize = a as usize
          if vid >= MAX_VARS { return ERR_CAPACITY }
          if sp >= MAX_STACK { return ERR_CAPACITY }
          if vid == VAR_NR {
            st_tag[sp] = V_NUM; st_num[sp] = nr_tot as f64
            st_bank[sp] = SB_PERM; st_off[sp] = 0u32; st_len[sp] = 0u32
          } else if vid == VAR_FNR {
            st_tag[sp] = V_NUM; st_num[sp] = fnr as f64
            st_bank[sp] = SB_PERM; st_off[sp] = 0u32; st_len[sp] = 0u32
          } else {
            let rc = load_variable(vid, sp, code_op[pc], code_a[pc], var_tag, var_num,
                var_bank, var_off, var_len, slots, perm_str, tmp_str, &mut tmp_l_arr,
                st_tag, st_num, st_bank, st_off, st_len)
            if rc != OK { return rc }
          }
          sp = sp + 1usize
          continue
        }
        if op == OP_STORE_VAR {
          let vid: usize = a as usize
          if vid >= MAX_VARS { return ERR_CAPACITY }
          if sp == 0usize || sp >= MAX_STACK { return ERR_RUNTIME }
          let top: usize = sp - 1usize
          if top >= MAX_STACK { return ERR_CAPACITY }
          let t: u8 = st_tag[top]
          var_tag[vid] = t; var_num[vid] = st_num[top]
          if t == V_STR || t == V_NUMSTR || t == V_FIELD_RAW {
          let rc = save_string(vid, st_bank[top], st_off[top] as usize, st_len[top] as usize,
              const_str, inp_buf, tmp_str, perm_str, perm_len, var_bank, var_off, var_len, slots)
          if rc != OK { return rc }
          } else {
            var_bank[vid] = SB_PERM; var_off[vid] = 0u32; var_len[vid] = 0u32
          }
          continue
        }
        if op == OP_INC_VAR {
          let vid: usize = a as usize
          if vid >= MAX_VARS { return ERR_CAPACITY }
          let old_v: f64 = if var_tag[vid] == V_NUM { var_num[vid] }
            else { val_to_num(var_tag[vid], var_num[vid], var_bank[vid], var_off[vid] as usize, var_len[vid] as usize, const_str, inp_buf, tmp_str, perm_str) }
          let new_v: f64 = if (b & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
          var_tag[vid] = V_NUM; var_num[vid] = new_v
          st_tag[sp] = V_NUM; st_num[sp] = if (b & 2u32) != 0u32 { old_v } else { new_v }
          sp = sp + 1usize
          continue
        }
        if op == OP_INC_ARR || op == OP_COMPOUND_ARR {
          let is_inc: bool = op == OP_INC_ARR
          let nargs: usize = if is_inc { (b >> 2u32) as usize } else { (b >> 4u32) as usize }
          if nargs != 1usize { return VM_FALLBACK }
          if (is_inc && sp == 0usize) || (!is_inc && sp < 2usize) { return ERR_RUNTIME }
          let base: usize = if is_inc { sp - 1usize } else { sp - 2usize }
          if base >= MAX_STACK { return ERR_CAPACITY }
          let mut kb: u8 = st_bank[base]
          let mut ko: usize = st_off[base] as usize
          let mut kl: usize = st_len[base] as usize
          let kt: u8 = st_tag[base]
          if kt != V_STR && kt != V_NUMSTR && kt != V_FIELD_RAW {

            let rv: i32 = val_to_str(kt, st_num[base], kb, ko, kl, tmp_str, &mut tmp_l_arr, &mut sb1, &mut so1, &mut sl1)
            if rv != OK { return rv }

            kb = sb1[0usize]; ko = so1[0usize]; kl = sl1[0usize]
          }
          if kb != last_kb || ko != last_ko || kl != last_kl {
            last_kb = kb; last_ko = ko; last_kl = kl
            last_kh = bank_fnv(FNV_OFFSET, kb, ko, kl, const_str, inp_buf, tmp_str, perm_str)
          }
          let slot: i32 = arr_find_or_insert_h(
            a, kb, ko, kl, last_kh,
            ht_state, ht_aid, ht_koff, ht_klen, ht_vtag, ht_vnum, ht_vbank, ht_voff, ht_vlen,
            ht_count, const_str, inp_buf, tmp_str, perm_str, perm_len
          )
          if slot < 0i32 { return slot }
          let su: usize = slot as usize
          if su >= ARR_HT_CAP { return ERR_CAPACITY }
          let old_v: f64 = if ht_vtag[su] == V_NUM { ht_vnum[su] }
            else if ht_vtag[su] == V_UNINIT { 0.0f64 }
            else { val_to_num(ht_vtag[su], ht_vnum[su], ht_vbank[su], ht_voff[su] as usize, ht_vlen[su] as usize, const_str, inp_buf, tmp_str, perm_str) }
          let mut new_v: f64 = 0.0f64
          let mut push_v: f64 = 0.0f64
          if is_inc {
            let flags: u32 = b & 3u32
            new_v = if (flags & 1u32) != 0u32 { old_v - 1.0f64 } else { old_v + 1.0f64 }
            push_v = if (flags & 2u32) != 0u32 { old_v } else { new_v }
          } else {
            let vidx: usize = sp - 1usize
            let rhs: f64 = if st_tag[vidx] == V_FIELD_RAW && st_bank[vidx] == SB_INPUT {
              awk_str_to_f64(inp_buf, st_off[vidx] as usize, st_len[vidx] as usize)
            } else {
              val_to_num(st_tag[vidx], st_num[vidx], st_bank[vidx], st_off[vidx] as usize, st_len[vidx] as usize, const_str, inp_buf, tmp_str, perm_str)
            }
            let cop: u32 = b & 15u32
            if cop == 0u32 { new_v = old_v + rhs }
            else {
              let mut cv: [f64; 1] = [0.0f64]
              let rc: i32 = apply_compound(old_v, rhs, cop, &mut cv)
              if rc != OK { return rc }
              new_v = cv[0usize]
            }
            push_v = new_v
          }
          ht_vtag[su] = V_NUM; ht_vnum[su] = new_v
          st_tag[base] = V_NUM; st_num[base] = push_v
          sp = base + 1usize
          continue
        }
        return VM_FALLBACK
      }
    }

    // Advance pos to start of next line (if not already past '\n')
    if line_done {
      pos = cur_p
    } else {
      let nl_p: usize = find_nl_swar(inp_buf, cur_p, fend)
      pos = if nl_p < fend { nl_p + 1usize } else { fend }
    }
  }

  nr_inout[0usize] = nr_tot
  nr_inout[1usize] = fnr
  var_tag[VAR_NR] = V_NUM; var_num[VAR_NR] = nr_tot as f64
  var_tag[VAR_FNR] = V_NUM; var_num[VAR_FNR] = fnr as f64
  OK
}

// Bind immutable argv bytes by offset, preserving the spelling of numeric
// strings (for instance -v id=007). An offset of zero means no binding.
fn bind_cli_var(
  slot: usize, vid: usize, bindings: &[usize], const_str: &[u8],
  var_tag: &mut [u8], var_num: &mut [f64], var_bank: &mut [u8],
  var_off: &mut [u32], var_len: &mut [u32]
) -> () {
  let ix = slot * 2usize
  if ix + 1usize >= bindings.len() || bindings[ix] == 0usize { return }
  let off = bindings[ix] - 1usize
  let len = bindings[ix + 1usize]
  var_bank[vid] = SB_CONST
  var_off[vid] = off as u32
  var_len[vid] = len as u32
  var_tag[vid] = V_STR
  var_num[vid] = 0.0f64
  if vid != VAR_FILENAME && is_awk_numeric_str(const_str, off, len) {
    var_tag[vid] = V_NUMSTR
    var_num[vid] = awk_str_to_f64(const_str, off, len)
  }
}

// A refill hands complete records to the same VM as the memory path.
// Keep an unfinished record at the front. Only scan newly read bytes,
// even when a single row spans many refills. EOF keeps the last row live
// for END, including across trailing empty files.
fn read_records(fd: i32, buf: &mut [u8], pending: &mut [usize; 2], jobs: usize) -> i64 {
  let mut used = pending[1]
  let start = pending[0]
  for i in 0usize..used { buf[i] = buf[start+i] }
  pending[0] = 0
  pending[1] = 0
  while used < buf.len() {
    let room = buf.len() - used
    // A proven parallel reduction can amortize dispatch across a larger read.
    let target = if jobs > 1 { 2097152usize } else { 65536usize }
    let request = if room < target { room } else { target }
    let got = read(fd, &mut buf[used] as *mut u8, request)
    if got < 0 { return ERR_IO as i64 }
    if got == 0 { return used as i64 }
    let end = used + got as usize
    let bytes = got as usize
    if jobs > 1 && bytes >= 1048576 {
      if has_nul_byte_par(&buf[used..end], bytes, jobs) { return ERR_NUL_BYTE as i64 }
    } else if has_nul_byte(buf, used, bytes) { return ERR_NUL_BYTE as i64 }
    let mut last = end
    while last > used && buf[last-1] != '\n' { last -= 1 }
    if last > used {
      pending[0] = last
      pending[1] = end - last
      return last as i64
    }
    used = end
  }
  ERR_CAPACITY as i64
}

// Keep read-ahead separate from the last record. END can still see $0
// after an empty final file. A rule may change RS before the next read.
struct RecordInput {
  lo: usize,
  scanned: usize,
  hi: usize,
  eof: bool,
  first: bool,
  after_paragraph: bool,
  pattern: &mut [u8],
  width: usize,
  op: &mut [u8],
  a: &mut [u32],
  b: &mut [u32],
  cls: &mut [u8],
  count: usize,
}

fn new_reader() in fr -> RecordInput {
  let mut pattern = alloc<u8>(MAX_PERM_STR) in fr
  let mut op = alloc<u8>(RE_STATES) in fr
  let mut a = alloc<u32>(RE_STATES) in fr
  let mut b = alloc<u32>(RE_STATES) in fr
  let mut cls = alloc<u8>(MAX_RE_CLASSES * 32) in fr
  RecordInput(0, 0, 0, false, true, false, pattern, 0, op, a, b, cls, 0)
}

fn set_separator(prog: &AwkProgram, state: &AwkMachine, buf: &[u8], reader: &mut RecordInput) -> i32 {
  let bank = state.var_bank[VAR_RS]
  let off = state.var_off[VAR_RS] as usize
  let mut width = state.var_len[VAR_RS] as usize
  if state.var_tag[VAR_RS] == V_NUM {
    width = fmt_f64_awk(reader.pattern, 0, state.var_num[VAR_RS])
  } else {
    if state.var_tag[VAR_RS] == V_UNINIT { width = 0 }
    if width > reader.pattern.len() { return ERR_CAPACITY }
    if width == reader.width {
      let mut same = true
      for j in 0usize..width {
        if reader.pattern[j] != bank_byte(bank, off+j, prog.const_str, buf, state.tmp_str, state.perm_str) {
          same = false
          break
        }
      }
      if same { return OK }
    }
    let _cp = copy_from_bank(reader.pattern, 0, bank, off, width, prog.const_str, buf, state.tmp_str, state.perm_str)
  }
  reader.width = width
  if width <= 1 { return OK }
  let mut used: [usize; 1] = [0]
  let mut classes: [usize; 1] = [0]
  let rc = re_compile_pattern(reader.pattern, 0, width, reader.op, reader.a, reader.b, 0, &mut used, reader.cls, &mut classes)
  if rc != OK { return rc }
  reader.count = used[0]
  OK
}

fn uses_reader(prog: &AwkProgram, state: &AwkMachine, input: &[u8]) -> bool {
  prog.ps[PS_RS_USED] != 0 || state.var_tag[VAR_RS] == V_NUM || state.var_len[VAR_RS] != 1 ||
    bank_byte(state.var_bank[VAR_RS], state.var_off[VAR_RS] as usize, prog.const_str, input, state.tmp_str, state.perm_str) != '\n'
}

// Find one complete record in the current window. An empty record is a
// success. Incomplete input leaves previous $0 untouched. Streaming and
// in-memory callers share the same boundary rules and compiled pattern.
// Returns 1 when a record frame is ready, 0 when more input or EOF is needed,
// or a negative error code (e.g. ERR_REGEX on invalid UTF-8).
fn frame_bounds(raw: &[u8], state: &mut AwkMachine, reader: &mut RecordInput, bounds: &mut [usize; 2]) -> i32 {
  let width = reader.width
  if width == 0 || reader.after_paragraph {
    while reader.lo < reader.hi && raw[reader.lo] == '\n' { reader.lo += 1 }
    if reader.lo < reader.hi { reader.after_paragraph = false }
  }
  if reader.lo == reader.hi { return 0i32 }
  let available = reader.hi - reader.lo
  let mut stop = reader.hi
  let mut after = stop
  if width <= 1 {
    let mut i = reader.lo + reader.scanned
    if width == 0 {
      while i + 1 < reader.hi {
        if raw[i] == '\n' && raw[i+1] == '\n' {
          stop = i
          after = i + 2
          reader.after_paragraph = true
          break
        }
        i += 1
      }
      if reader.eof && stop == reader.hi && raw[stop-1] == '\n' { stop -= 1 }
    } else {
      let sep = reader.pattern[0]
      while i < reader.hi && raw[i] != sep { i += 1 }
      if i < reader.hi { stop = i; after = i + 1 }
    }
    reader.scanned = i - reader.lo
  } else {
    // Grow geometrically before retrying an incomplete regexp. This keeps
    // long records linear even when a pipe supplies tiny reads.
    if available < reader.scanned && !reader.eof { return 0i32 }
    let mut span: [usize; 2] = [0, 0]
    let mr: i32 = re_search_mode_checked(reader.op, reader.a, reader.b, reader.cls, 0, reader.count,
        raw, reader.lo, available, 0, true, reader.eof, reader.first, &mut span, state.re_work_u32, &mut state.gen_ctr)
    if mr < 0i32 { return mr }
    if mr > 0i32 {
      stop = reader.lo + span[0]
      after = reader.lo + span[1]
    }
    reader.scanned = if available > raw.len()/2 { raw.len() } else { 2 * available }
  }
  if stop == reader.hi && !reader.eof { return 0i32 }
  bounds[0] = reader.lo
  bounds[1] = stop - reader.lo
  reader.scanned = 0
  reader.lo = after
  reader.first = false
  1i32
}

// Length plus one distinguishes an empty record from EOF.
fn read_frame(fd: i32, prog: &AwkProgram, state: &mut AwkMachine, buf: &mut [u8],
    reader: &mut RecordInput, raw: &mut [u8]) -> i64 {
  let set = set_separator(prog, state, buf, reader)
  if set != OK { return set as i64 }
  let mut bounds: [usize; 2] = [0, 0]
  loop {
    let fb: i32 = frame_bounds(raw, state, reader, &mut bounds)
    if fb < 0i32 { return fb as i64 }
    if fb > 0i32 { break }
    if reader.eof { return 0 }
    if reader.lo > 0 {
      let available = reader.hi - reader.lo
      for j in 0usize..available { raw[j] = raw[reader.lo+j] }
      reader.lo = 0
      reader.hi = available
    }
    let room = raw.len() - reader.hi
    if room == 0 { return ERR_CAPACITY as i64 }
    let request = if room < 65536 { room } else { 65536usize }
    let got = read(fd, &mut raw[reader.hi] as *mut u8, request)
    if got < 0 { return ERR_IO as i64 }
    if got == 0 { reader.eof = true }
    else {
      if has_nul_byte(raw, reader.hi, got as usize) { return ERR_NUL_BYTE as i64 }
      reader.hi += got as usize
    }
  }
  let n = bounds[1]
  if n > MAX_RECORD { return ERR_CAPACITY as i64 }
  for j in 0usize..n { buf[j] = raw[bounds[0]+j] }
  (n+1) as i64
}

// Fetch the next argument from the live associative array. A script can
// remove a file with delete, edit its name, or append one by raising ARGC.
fn live_operand(
  index: usize, nargs: usize, bindings: &[usize], dst: &mut [u8],
  ht_state: &[u8], ht_aid: &[u16], ht_koff: &[u32], ht_klen: &[u32],
  ht_vtag: &[u8], ht_vnum: &[f64], ht_vbank: &[u8], ht_voff: &[u32], ht_vlen: &[u32],
  const_str: &[u8], inp_buf: &[u8], tmp_str: &[u8], perm_str: &[u8]
) -> i32 {
  let array = bindings[MAX_VARS * 2]
  if array == 0 {
    if index > nargs { return 0 }
    let slot = (MAX_VARS + 1 + index) * 2
    let len = bindings[slot + 1]
    if len >= dst.len() { return ERR_CAPACITY }
    let _ = copy_bytes(dst, 0, const_str, bindings[slot] - 1, len)
    return len as i32
  }
  let width = write_u64_dec(dst, 0, index as u64)
  let found = arr_find((array-1) as u32, SB_TMP, 0, width,
    ht_state, ht_aid, ht_koff, ht_klen, const_str, inp_buf, dst, perm_str)
  if found < 0 { return 0 }
  let id = found as usize
  if ht_vtag[id] == V_UNINIT { return 0 }
  if ht_vtag[id] == V_NUM { return fmt_f64_awk(dst, 0, ht_vnum[id]) as i32 }
  let len = ht_vlen[id] as usize
  if len >= dst.len() { return ERR_CAPACITY }
  let _ = copy_from_bank(dst, 0, ht_vbank[id], ht_voff[id] as usize, len, const_str, inp_buf, tmp_str, perm_str)
  len as i32
}

// The immutable program is shared by the file reader and by parallel
// workers. Each worker owns its mutable tables for the whole input.
struct AwkProgram {
  ps: &[usize],
  const_str: &[u8],
  num_pool: &[f64],
  code_op: &[u8],
  code_a: &[u32],
  code_b: &[u32],
  fn_entry_pc: &[u32],
  fn_param_cnt: &[u32],
  begin_pcs: &[u32],
  end_pcs: &[u32],
  rule_kind: &[u8],
  rule_p1_pc: &[u32],
  rule_p2_pc: &[u32],
  rule_act_pc: &[u32],
  re_base: &[u32],
  re_len: &[u32],
  re_op_in: &[u8],
  re_a_in: &[u32],
  re_b_in: &[u32],
  re_cls_in: &[u8],
  dfa_mode: &[u8],
  dfa_acc: &[u8],
  dfa_trans: &[u8],
}

fn awk_program(
  ps: &[usize],
  const_str: &[u8], num_pool: &[f64],
  code_op: &[u8], code_a: &[u32], code_b: &[u32],
  fn_entry_pc: &[u32], fn_param_cnt: &[u32],
  begin_pcs: &[u32], end_pcs: &[u32],
  rule_kind: &[u8], rule_p1_pc: &[u32], rule_p2_pc: &[u32], rule_act_pc: &[u32],
  re_base: &[u32], re_len: &[u32],
  re_op_in: &[u8], re_a_in: &[u32], re_b_in: &[u32], re_cls_in: &[u8],
  dfa_mode: &[u8], dfa_acc: &[u8], dfa_trans: &[u8]
) -> AwkProgram {
  AwkProgram(
    ps, const_str, num_pool, code_op, code_a, code_b,
    fn_entry_pc, fn_param_cnt, begin_pcs, end_pcs,
    rule_kind, rule_p1_pc, rule_p2_pc, rule_act_pc,
    re_base, re_len, re_op_in, re_a_in, re_b_in,
    re_cls_in, dfa_mode, dfa_acc, dfa_trans
  )
}

struct AwkMachine {
  re_op: &mut [u8],
  re_a: &mut [u32],
  re_b: &mut [u32],
  re_cls: &mut [u8],
  re_work_u32: &mut [u32],
  gen_ctr: [u32; 1],
  var_tag: &mut [u8],
  var_num: &mut [f64],
  var_bank: &mut [u8],
  var_off: &mut [u32],
  var_len: &mut [u32],
  slots: &mut [StringSlot],
  perm_str: &mut [u8],
  perm_len: [usize; 1],
  tmp_str: &mut [u8],
  tmp_len: [usize; 1],
  fld_tag: &mut [u8],
  fld_num: &mut [f64],
  fld_bank: &mut [u8],
  fld_off: &mut [u32],
  fld_len: &mut [u32],
  ht_state: &mut [u8],
  ht_aid: &mut [u16],
  ht_koff: &mut [u32],
  ht_klen: &mut [u32],
  ht_vtag: &mut [u8],
  ht_vnum: &mut [f64],
  ht_vbank: &mut [u8],
  ht_voff: &mut [u32],
  ht_vlen: &mut [u32],
  ht_count: [usize; 1],
  st_tag: &mut [u8],
  st_num: &mut [f64],
  st_bank: &mut [u8],
  st_off: &mut [u32],
  st_len: &mut [u32],
  sp_out: [usize; 1],
  loc_tag: &mut [u8],
  loc_num: &mut [f64],
  loc_bank: &mut [u8],
  loc_off: &mut [u32],
  loc_len: &mut [u32],
  call_ret_pc: &mut [usize],
  call_loc_base: &mut [usize],
  fi_slots: &mut [u32],
  fi_base: &mut [usize],
  fi_pos: &mut [usize],
  fi_end: &mut [usize],
  vm_flags: [usize; 5],
  range_active: &mut [u8],
  exited: bool,
  agg_plan: [usize; 16],
  agg_plan2: [usize; 4],
  nr_pair: [usize; 2],
  batch_ok: bool,
  agg_ok: bool,
}

fn new_machine(prog: &AwkProgram, fs_override: &[u8], fs_override_len: usize,
    bindings: &[usize], n_files: usize) in vr -> AwkMachine {
  let mut re_op = alloc<u8>(MAX_RE_INSTS) in vr
  let mut re_a = alloc<u32>(MAX_RE_INSTS) in vr
  let mut re_b = alloc<u32>(MAX_RE_INSTS) in vr
  let mut re_cls = alloc<u8>(MAX_RE_CLASSES * 32usize) in vr
  let rinst: usize = prog.ps[PS_RE_INST]
  for i in 0usize..rinst { re_op[i] = prog.re_op_in[i]; re_a[i] = prog.re_a_in[i]; re_b[i] = prog.re_b_in[i] }
  let rcls_b: usize = prog.ps[PS_RE_CLS] * 32usize
  for i in 0usize..rcls_b { re_cls[i] = prog.re_cls_in[i] }

  let mut re_work_u32 = alloc<u32>(4096usize) in vr
  let mut gen_ctr: [u32; 1] = [1u32]

  let mut var_tag = alloc<u8>(MAX_VARS) in vr
  let mut var_num = alloc<f64>(MAX_VARS) in vr
  let mut var_bank = alloc<u8>(MAX_VARS) in vr
  let mut var_off = alloc<u32>(MAX_VARS) in vr
  let mut var_len = alloc<u32>(MAX_VARS) in vr
  let mut slots = alloc<StringSlot>(MAX_VARS) in vr
  for i in 0usize..MAX_VARS {
    var_tag[i] = V_UNINIT; var_num[i] = 0.0f64; var_bank[i] = SB_PERM; var_off[i] = 0u32; var_len[i] = 0u32
    slots[i] = StringSlot(0u32, 0u32)
  }

  let mut perm_str = alloc<u8>(MAX_PERM_STR) in vr
  let mut perm_len: [usize; 1] = [0usize]
  let mut tmp_str = alloc<u8>(MAX_TMP_STR) in vr
  let mut tmp_len: [usize; 1] = [0usize]

  // Initialize built-in variables: FS=" ", OFS=" ", ORS="\n", SUBSEP="\034"
  let fs_o: usize = perm_len[0usize]
  if fs_override_len > 0usize {
    let _c: usize = copy_bytes(perm_str, fs_o, fs_override, 0usize, fs_override_len)
    perm_len[0usize] = fs_o + fs_override_len
    var_tag[VAR_FS] = V_STR; var_bank[VAR_FS] = SB_PERM; var_off[VAR_FS] = fs_o as u32; var_len[VAR_FS] = fs_override_len as u32
  } else {
    perm_str[fs_o] = 32u8; perm_len[0usize] = fs_o + 1usize
    var_tag[VAR_FS] = V_STR; var_bank[VAR_FS] = SB_PERM; var_off[VAR_FS] = fs_o as u32; var_len[VAR_FS] = 1u32
  }
  let ofs_o: usize = perm_len[0usize]
  perm_str[ofs_o] = 32u8; perm_len[0usize] = ofs_o + 1usize
  var_tag[VAR_OFS] = V_STR; var_bank[VAR_OFS] = SB_PERM; var_off[VAR_OFS] = ofs_o as u32; var_len[VAR_OFS] = 1u32
  let ors_o: usize = perm_len[0usize]
  perm_str[ors_o] = 10u8; perm_len[0usize] = ors_o + 1usize
  var_tag[VAR_ORS] = V_STR; var_bank[VAR_ORS] = SB_PERM; var_off[VAR_ORS] = ors_o as u32; var_len[VAR_ORS] = 1u32
  var_tag[VAR_RS] = V_STR; var_bank[VAR_RS] = SB_PERM; var_off[VAR_RS] = ors_o as u32; var_len[VAR_RS] = 1u32
  let sub_o: usize = perm_len[0usize]
  perm_str[sub_o] = 28u8; perm_len[0usize] = sub_o + 1usize
  var_tag[VAR_SUBSEP] = V_STR; var_bank[VAR_SUBSEP] = SB_PERM; var_off[VAR_SUBSEP] = sub_o as u32; var_len[VAR_SUBSEP] = 1u32
  var_tag[VAR_NR] = V_NUM; var_num[VAR_NR] = 0.0f64
  var_tag[VAR_FNR] = V_NUM; var_num[VAR_FNR] = 0.0f64
  var_tag[VAR_NF] = V_NUM; var_num[VAR_NF] = 0.0f64
  var_tag[VAR_RSTART] = V_NUM; var_num[VAR_RSTART] = 0.0f64
  var_tag[VAR_RLENGTH] = V_NUM; var_num[VAR_RLENGTH] = 0.0f64
  var_tag[VAR_ARGC] = V_NUM
  var_num[VAR_ARGC] = (n_files+1) as f64
  if bindings.len() > 1usize {
    for vid in 0usize..prog.ps[PS_NVARS] {
      if vid == VAR_FS && fs_override_len > 0usize { continue }
      bind_cli_var(vid, vid, bindings, prog.const_str, var_tag, var_num, var_bank, var_off, var_len)
    }
  }

  let mut fld_tag = alloc<u8>(MAX_FIELDS) in vr
  let mut fld_num = alloc<f64>(MAX_FIELDS) in vr
  let mut fld_bank = alloc<u8>(MAX_FIELDS) in vr
  let mut fld_off = alloc<u32>(MAX_FIELDS) in vr
  let mut fld_len = alloc<u32>(MAX_FIELDS) in vr
  fld_tag[0usize] = V_STR; fld_bank[0usize] = SB_TMP; fld_off[0usize] = 0u32; fld_len[0usize] = 0u32

  let mut ht_state = alloc<u8>(ARR_HT_CAP) in vr
  let mut ht_aid = alloc<u16>(ARR_HT_CAP) in vr
  let mut ht_koff = alloc<u32>(ARR_HT_CAP) in vr
  let mut ht_klen = alloc<u32>(ARR_HT_CAP) in vr
  let mut ht_vtag = alloc<u8>(ARR_HT_CAP) in vr
  let mut ht_vnum = alloc<f64>(ARR_HT_CAP) in vr
  let mut ht_vbank = alloc<u8>(ARR_HT_CAP) in vr
  let mut ht_voff = alloc<u32>(ARR_HT_CAP) in vr
  let mut ht_vlen = alloc<u32>(ARR_HT_CAP) in vr
  for i in 0usize..ARR_HT_CAP { ht_state[i] = 0u8 }
  let mut ht_count: [usize; 1] = [0usize]
  let mut st_tag = alloc<u8>(MAX_STACK) in vr
  let mut st_num = alloc<f64>(MAX_STACK) in vr
  let mut st_bank = alloc<u8>(MAX_STACK) in vr
  let mut st_off = alloc<u32>(MAX_STACK) in vr
  let mut st_len = alloc<u32>(MAX_STACK) in vr
  let mut sp_out: [usize; 1] = [0usize]

  let mut loc_tag = alloc<u8>(MAX_LOCALS) in vr
  let mut loc_num = alloc<f64>(MAX_LOCALS) in vr
  let mut loc_bank = alloc<u8>(MAX_LOCALS) in vr
  let mut loc_off = alloc<u32>(MAX_LOCALS) in vr
  let mut loc_len = alloc<u32>(MAX_LOCALS) in vr
  let mut call_ret_pc = alloc<usize>(MAX_CALL_DEPTH + 1usize) in vr
  let mut call_loc_base = alloc<usize>(MAX_CALL_DEPTH + 1usize) in vr

  let mut fi_slots = alloc<u32>(MAX_FORIN_KEYS) in vr
  let mut fi_base = alloc<usize>(MAX_FORIN_DEPTH) in vr
  let mut fi_pos = alloc<usize>(MAX_FORIN_DEPTH) in vr
  let mut fi_end = alloc<usize>(MAX_FORIN_DEPTH) in vr

  let mut vm_flags: [usize; 5] = [0usize, 0usize, 0usize, 0usize, 0usize]
  let mut range_active = alloc<u8>(MAX_RULES) in vr
  for i in 0usize..MAX_RULES { range_active[i] = 0u8 }

  let mut exited: bool = false
  let mut agg_plan: [usize; 16] = [0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize]
  let mut agg_plan2: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
  let mut nr_pair: [usize; 2] = [0, 0]
  let mut batch_ok: bool = false
  let mut agg_ok: bool = false
  AwkMachine(
    re_op, re_a, re_b, re_cls, re_work_u32, gen_ctr,
    var_tag, var_num, var_bank, var_off, var_len,
    slots, perm_str, perm_len, tmp_str, tmp_len,
    fld_tag, fld_num, fld_bank, fld_off, fld_len,
    ht_state, ht_aid, ht_koff, ht_klen, ht_vtag,
    ht_vnum, ht_vbank, ht_voff, ht_vlen, ht_count,
    st_tag, st_num, st_bank, st_off, st_len, sp_out,
    loc_tag, loc_num, loc_bank, loc_off, loc_len,
    call_ret_pc, call_loc_base, fi_slots, fi_base,
    fi_pos, fi_end, vm_flags, range_active, exited,
    agg_plan, agg_plan2, nr_pair, batch_ok, agg_ok
  )
}

// A simple field rule can stay in the fast interpreter. Unsupported
// operations resume at the same instruction with the same stack.
fn run_rule(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    pc: usize, space: bool, out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool) -> i32 {
  let mut resume: [usize; 1] = [pc]
  state.sp_out[0] = 0
  if space {
    let rc = vm_exec_fast_record(
      &mut resume, prog.code_op, prog.code_a, prog.code_b, prog.num_pool, prog.const_str, inp_buf,
      prog.dfa_mode, prog.dfa_acc, prog.dfa_trans, &mut state.vm_flags,
      state.var_tag, state.var_num, state.var_bank, state.var_off, state.var_len, state.slots,
      state.fld_tag, state.fld_num, state.fld_bank, state.fld_off, state.fld_len,
      state.tmp_str, &mut state.tmp_len, state.perm_str, &mut state.perm_len,
      state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count,
      state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, &mut state.sp_out
    )
    if rc != VM_FALLBACK { return rc }
  }
  vm_exec(
    resume[0usize], state.sp_out[0usize], prog.code_op, prog.code_a, prog.code_b, prog.num_pool, prog.const_str, inp_buf,
    prog.fn_entry_pc, prog.fn_param_cnt, prog.re_base, prog.re_len, state.re_op, state.re_a, state.re_b, state.re_cls,
    prog.dfa_mode, prog.dfa_acc, prog.dfa_trans, state.re_work_u32, &mut state.gen_ctr,
    &mut state.vm_flags, state.var_tag, state.var_num, state.var_bank, state.var_off, state.var_len, state.slots,
    state.fld_tag, state.fld_num, state.fld_bank, state.fld_off, state.fld_len,
    state.tmp_str, &mut state.tmp_len, state.perm_str, &mut state.perm_len,
    state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count,
    state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, &mut state.sp_out,
    state.loc_tag, state.loc_num, state.loc_bank, state.loc_off, state.loc_len, state.call_ret_pc, state.call_loc_base,
    state.fi_slots, state.fi_base, state.fi_pos, state.fi_end, out_buf, out_len, out_cap, direct_stdout
  )
}

fn bind_argv(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    bindings: &[usize], n_files: usize) -> i32 {
  // argv[0] and the operands are visible to BEGIN. Flags, -v values
  // and the program text are never part of the input list.
  let cli = bindings.len() > 1
  let live_argv = cli && bindings[2 * MAX_VARS] > 0
  if live_argv {
    let aid = (bindings[2 * MAX_VARS] - 1) as u32
    for i in 0usize..(n_files + 1) {
      let width = write_u64_dec(state.tmp_str, 0, i as u64)
      let entry = arr_find_or_insert(aid, SB_TMP, 0, width,
        state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count,
        prog.const_str, inp_buf, state.tmp_str, state.perm_str, &mut state.perm_len)
      if entry < 0 { return entry }
      let ix = (MAX_VARS + 1 + i) * 2
      let slot = entry as usize
      let off = bindings[ix] - 1
      let len = bindings[ix+1]
      state.ht_vbank[slot] = SB_CONST
      state.ht_voff[slot] = off as u32
      state.ht_vlen[slot] = len as u32
      state.ht_vtag[slot] = V_STR
      if is_awk_numeric_str(prog.const_str, off, len) {
        state.ht_vtag[slot] = V_NUMSTR
        state.ht_vnum[slot] = awk_str_to_f64(prog.const_str, off, len)
      }
    }
  }
  OK
}

fn run_begin(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool) -> i32 {
  let nb: usize = prog.ps[PS_NBEGIN]
  for bi in 0usize..nb {
    state.tmp_len[0usize] = 0usize
    let rc = run_rule(prog, state, inp_buf, prog.begin_pcs[bi] as usize, false, out_buf, out_len, out_cap, direct_stdout)
    if rc < 0i32 { return rc }
    if rc == VM_NEXT || rc == VM_NEXTFILE { return ERR_SYNTAX }
    if rc == VM_EXIT { state.exited = true; break }
  }
  let fs_is_default_space: bool = state.var_len[VAR_FS] == 1u32 &&
    bank_byte(state.var_bank[VAR_FS], state.var_off[VAR_FS] as usize, prog.const_str, inp_buf, state.tmp_str, state.perm_str) == 32u8
  let nr_rules: usize = prog.ps[PS_NRULES]
  let stream_candidate = state.var_len[VAR_FS] == 1 && nr_rules == 1usize && prog.rule_kind[0usize] == RULE_EXPR &&
    state.var_tag[VAR_NR] == V_NUM && state.var_num[VAR_NR] == 0.0f64 &&
    check_block_fast_pure(prog.rule_p1_pc[0usize] as usize, prog.ps[PS_CODE], true, prog.code_op, prog.code_a, prog.code_b, prog.dfa_mode)
  let fast_stream_ok = stream_candidate &&
    check_block_fast_pure(prog.rule_act_pc[0usize] as usize, prog.ps[PS_CODE], false, prog.code_op, prog.code_a, prog.code_b, prog.dfa_mode)
  state.agg_ok = fast_stream_ok && fs_is_default_space && state.ht_count[0] == 0 &&
    extract_agg_plan(prog.rule_p1_pc[0usize] as usize, prog.rule_act_pc[0usize] as usize, prog.ps[PS_CODE], prog.code_op, prog.code_a, prog.code_b, prog.dfa_mode, &mut state.agg_plan, &mut state.agg_plan2) &&
    state.var_tag[state.agg_plan2[1usize]] == V_UNINIT
  state.batch_ok = fast_stream_ok || state.agg_ok
  OK
}

// Parse and filter in parallel. Only private, complete shards can publish.
// A serial retry sees the original bytes and all earlier committed state.
// A fixed working window bounds replay memory independently of file size.
struct BatchStats {
  chunks: usize,
  retries: usize,
  records: usize,
  started: u64,
  bytes: usize,
}

fn ordered_records(prog: &AwkProgram, state: &mut AwkMachine, log_buf: &[u8],
    log_len: usize, shards: usize, counts: &mut BatchStats,
    out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool) -> i32 {
  if shards <= 1 || !state.batch_ok || !state.agg_ok {
    return run_records(prog, state, log_buf, 0, log_len, false, out_buf, out_len, out_cap, direct_stdout)
  }
  let agg_plan = state.agg_plan
  let agg_plan2 = state.agg_plan2
  let const_str = prog.const_str
  let dfa_acc = prog.dfa_acc
  let dfa_trans = prog.dfa_trans
  region br {
    let window = if log_len > 2097152 { 2097152usize } else { log_len }
    let stride = window / (16 * shards) + 65
    let mut row_slot = alloc<u8>(shards * stride) in br
    let mut row_left = alloc<f64>(shards * stride) in br
    let mut row_right = alloc<f64>(shards * stride) in br
    let mut stats = alloc<u64>(shards * 5) in br
    let mut s_offs = alloc<usize>(shards) in br
    let mut s_lens = alloc<usize>(shards) in br
    let mut sh_used = alloc<u8>(shards * 256usize) in br
    let mut sh_koff = alloc<u32>(shards * 256usize) in br
    let mut sh_klen = alloc<u32>(shards * 256usize) in br
    let mut sh_cnt = alloc<u64>(shards * 256usize) in br
    let mut sh_s1 = alloc<f64>(shards * 256usize) in br
    let mut sh_s2 = alloc<f64>(shards * 256usize) in br
    let kstride: usize = 8192usize
    let mut sh_keys = alloc<u8>(shards * kstride) in br
    let mut sh_foff = alloc<u32>(shards * 64usize) in br
    let mut sh_flen = alloc<u32>(shards * 64usize) in br
    let mut sh_kbuf = alloc<u8>(shards * 128usize) in br
    let mut shard_rcs = alloc<i32>(shards) in br
    let mut start = 0usize
    while start < log_len {
      let span = if log_len - start < window { log_len - start } else { window }
      let mut cur = start
      for s in 0..shards {
        s_offs[s] = cur
        let mut end = start + ((s + 1) * span) / shards
        if end < cur { end = cur }
        if end > cur && log_buf[end - 1] != '\n' {
          end = find_nl_swar(log_buf, end, log_len)
          if end < log_len { end += 1 }
        }
        s_lens[s] = end - cur
        cur = end
      }

      // Each iteration scans a full slice of records. Split even two large slices.
      #tile(16)
      par for s in 0usize..shards {
        let tbase: usize = s * 256usize
        let kbase: usize = s * kstride
        let fbase: usize = s * 64usize
        let bbase: usize = s * 128usize
        let r = s * stride
        let q = s * 5
        if !batch_text(log_buf, s_offs[s], s_lens[s], true) {
          shard_rcs[s] = VM_FALLBACK
        } else {
          let rc: i32 = vm_run_fast_agg_shard(
            s_offs[s], s_lens[s], &agg_plan, &agg_plan2,
            const_str, log_buf, dfa_acc, dfa_trans,
            &mut sh_used[tbase..(tbase + 256usize)],
            &mut sh_koff[tbase..(tbase + 256usize)],
            &mut sh_klen[tbase..(tbase + 256usize)],
            &mut sh_cnt[tbase..(tbase + 256usize)],
            &mut sh_s1[tbase..(tbase + 256usize)],
            &mut sh_s2[tbase..(tbase + 256usize)],
            &mut sh_keys[kbase..(kbase + kstride)], kstride,
            &mut sh_foff[fbase..(fbase + 64usize)],
            &mut sh_flen[fbase..(fbase + 64usize)],
            &mut sh_kbuf[bbase..(bbase + 128usize)],
            &mut row_slot[r..(r+stride)], &mut row_left[r..(r+stride)], &mut row_right[r..(r+stride)],
            &mut stats[q..(q+5)]
          )
          shard_rcs[s] = rc
        }
      }
      for s in 0..shards {
        if s_lens[s] == 0 { continue }
        let run = shard_rcs[s]
        if run != OK && run != ERR_CAPACITY && run != VM_FALLBACK { return run }
        if run != OK || !state.batch_ok || !state.agg_ok {
          counts.retries += 1
          let rc = run_records(prog, state, log_buf, s_offs[s], s_lens[s], false,
            out_buf, out_len, out_cap, direct_stdout)
          if rc != OK { return rc }
        } else {
          let t = s * 256
          let k = s * kstride
          let r = s * stride
          let q = s * 5
          counts.chunks += 1
          let rc = publish_aggregate(prog, state, log_buf, &sh_used[t..(t+256)],
            &mut sh_koff[t..(t+256)], &mut sh_klen[t..(t+256)], &sh_cnt[t..(t+256)],
            &sh_s1[t..(t+256)], &sh_s2[t..(t+256)], &sh_keys[k..(k+kstride)],
            &stats[q..(q+5)], &row_slot[r..(r+stride)], &row_left[r..(r+stride)], &row_right[r..(r+stride)])
          if rc != OK { return rc }
        }
      }
      start = cur
    }
  }
  keep_last_record(prog, state, log_buf, 0, log_len)
  OK
}

fn batch_text(data: &[u8], off: usize, len: usize, ascii_only: bool) -> bool {
  if off > data.len() || len > data.len() - off { return false }
  let end: usize = off + len
  let mut p: usize = off
  let cr_mask: u32 = 218959117u32 // 0x0D0D0D0D
  while p + 16usize <= end {
    let w0: u32 = load_le32(data, p)
    let w1: u32 = load_le32(data, p + 4usize)
    let w2: u32 = load_le32(data, p + 8usize)
    let w3: u32 = load_le32(data, p + 12usize)
    if ascii_only && (((w0 | w1) | (w2 | w3)) & 2155905152u32) != 0u32 { return false }
    let x0: u32 = w0 ^ cr_mask
    let x1: u32 = w1 ^ cr_mask
    let x2: u32 = w2 ^ cr_mask
    let x3: u32 = w3 ^ cr_mask
    let m0: u32 = (wrapping_sub(x0, 16843009u32) & (!x0)) & 2155905152u32
    let m1: u32 = (wrapping_sub(x1, 16843009u32) & (!x1)) & 2155905152u32
    let m2: u32 = (wrapping_sub(x2, 16843009u32) & (!x2)) & 2155905152u32
    let m3: u32 = (wrapping_sub(x3, 16843009u32) & (!x3)) & 2155905152u32
    if ((m0 | m1) | (m2 | m3)) != 0u32 { return false }
    p = p + 16usize
  }
  while p + 4usize <= end {
    let w0: u32 = load_le32(data, p)
    if ascii_only && (w0 & 2155905152u32) != 0u32 { return false }
    let x0: u32 = w0 ^ cr_mask
    if ((wrapping_sub(x0, 16843009u32) & (!x0)) & 2155905152u32) != 0u32 { return false }
    p = p + 4usize
  }
  while p < end {
    let c: u8 = data[p]
    if (ascii_only && c >= 128u8) || c == 13u8 { return false }
    p = p + 1usize
  }
  true
}

fn keep_last_record(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8], foff: usize, flen: usize) -> () {
  let fend = foff + flen
  if state.batch_ok && flen > 0 && prog.ps[PS_NEND] > 0 {
    // Fused execution skips $0. Save its final span for END.
    let mut last = fend
    if inp_buf[last - 1] == '\n' { last -= 1 }
    let mut start = last
    while start > foff && inp_buf[start - 1] != '\n' { start -= 1 }
    state.fld_tag[0] = V_FIELD_RAW
    state.fld_num[0] = 0.0
    state.fld_bank[0] = SB_INPUT
    state.fld_off[0] = start as u32
    state.fld_len[0] = (last - start) as u32
    state.vm_flags[0] = 0
    state.vm_flags[1] = 0
    state.vm_flags[2] = 0
    state.vm_flags[4] = 0
    state.tmp_len[0] = 0
  }
}

fn match_uncond_col_sum(prog: &AwkProgram, state: &AwkMachine, out_fv: &mut [usize; 2]) -> bool {
  if prog.ps[PS_NRULES] != 1usize || prog.rule_kind[0usize] != RULE_UNCOND { return false }
  if state.var_tag[VAR_FS] != V_STR || state.var_len[VAR_FS] != 1u32 { return false }
  let apc: usize = prog.rule_act_pc[0usize] as usize
  let clen: usize = prog.ps[PS_CODE]
  if apc + 4usize >= clen || clen > prog.code_op.len() || clen > prog.code_a.len() || clen > prog.code_b.len() { return false }
  if prog.code_op[apc] != OP_LOAD_FIELD_CONST { return false }
  if prog.code_op[apc + 1usize] != OP_JMP || (prog.code_a[apc + 1usize] as usize) != apc + 2usize { return false }
  if prog.code_op[apc + 2usize] != OP_COMPOUND_VAR || prog.code_b[apc + 2usize] != 0u32 { return false }
  if prog.code_op[apc + 3usize] != OP_POP || prog.code_op[apc + 4usize] != OP_HALT { return false }
  let f: usize = prog.code_a[apc] as usize
  let vid: usize = prog.code_a[apc + 2usize] as usize
  if f == 0usize || f >= MAX_FIELDS || vid < VAR_BUILTIN_COUNT || vid >= MAX_VARS { return false }
  let vtag: u8 = state.var_tag[vid]
  if vtag != V_NUM && vtag != V_UNINIT { return false }
  if state.var_tag[VAR_NR] != V_NUM || state.var_tag[VAR_FNR] != V_NUM { return false }
  let cur: f64 = if vtag == V_NUM { state.var_num[vid] } else { 0.0f64 }
  if !(cur >= -400000000000000.0f64 && cur <= 400000000000000.0f64) { return false }
  out_fv[0usize] = f
  out_fv[1usize] = vid
  true
}

// Fast single-pass integer column sum for `{var += $k}` with a single-byte non-space FS.
// Commits only exact IEEE-754 integers (|sum| <= 4e14) and returns the next unread byte offset
// in `inp_buf` so any non-integer/CR/overflow line falls back identically to the general VM.
fn try_fast_col_sum(
  prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
  foff: usize, flen: usize, sep: u8, target_f: usize, vid: usize
) -> usize {
  if sep == 32u8 || sep == 9u8 || sep == 10u8 || sep == 13u8 || sep == 0u8 || sep == 43u8 || sep == 45u8 || (sep >= 48u8 && sep <= 57u8) { return foff }
  if foff > inp_buf.len() || flen > inp_buf.len() - foff { return foff }
  let buf: &[u8] = &inp_buf[foff..(foff + flen)]
  let blen: usize = buf.len()
  let mut p: usize = 0usize
  let mut sum_i: i64 = 0i64
  let mut nr_add: i64 = 0i64
  let mut last_s: usize = 0usize
  let mut last_e: usize = 0usize
  let mut has_last: bool = false
  let lim: i64 = 400000000000000i64
  let nr0: f64 = state.var_num[VAR_NR]
  let fnr0: f64 = state.var_num[VAR_FNR]
  if !(nr0 >= 0.0f64 && nr0 <= 400000000000000.0f64 && fnr0 >= 0.0f64 && fnr0 <= 400000000000000.0f64) {
    return foff
  }
  while p < blen {
    let line_s: usize = p
    let mut fi: usize = 1usize
    while fi < target_f && p < blen {
      let c: u8 = buf[p]
      if c == sep {
        fi = fi + 1usize
        p = p + 1usize
      } else if c == 10u8 {
        break
      } else if c == 13u8 {
        p = line_s
        break
      } else {
        p = p + 1usize
      }
    }
    if p == line_s && fi < target_f {
      break
    }
    let mut val: i64 = 0i64
    let mut ok_row: bool = false
    if fi < target_f {
      // Missing target column before EOL -> adds 0.
      if p < blen && buf[p] == 10u8 {
        last_s = line_s
        last_e = p
        has_last = true
        p = p + 1usize
        ok_row = true
      } else if p >= blen {
        last_s = line_s
        last_e = p
        has_last = true
        ok_row = true
      }
    } else {
      let mut neg: bool = false
      if p < blen {
        let c0: u8 = buf[p]
        if c0 == 45u8 { neg = true; p = p + 1usize }
        else if c0 == 43u8 { p = p + 1usize }
      }
      let mut nd: usize = 0usize
      while p < blen {
        let d: u8 = buf[p]
        if d >= 48u8 && d <= 57u8 {
          if nd >= 14usize { nd = 99usize; break }
          val = val * 10i64 + ((d - 48u8) as i64)
          nd = nd + 1usize
          p = p + 1usize
        } else {
          break
        }
      }
      if nd >= 1usize && nd <= 14usize {
        if neg { val = 0i64 - val }
        if p >= blen || buf[p] == 10u8 {
          if sum_i + val >= -lim && sum_i + val <= lim {
            last_s = line_s
            last_e = p
            has_last = true
            if p < blen { p = p + 1usize }
            ok_row = true
          }
        } else if buf[p] == sep {
          if sum_i + val >= -lim && sum_i + val <= lim {
            let nl_p: usize = find_nl_swar(buf, p + 1usize, blen)
            if nl_p == 0usize || buf[nl_p - 1usize] != 13u8 {
              last_s = line_s
              last_e = nl_p
              has_last = true
              p = if nl_p < blen { nl_p + 1usize } else { blen }
              ok_row = true
            }
          }
        }
      }
    }
    if !ok_row {
      p = line_s
      break
    }
    sum_i = sum_i + val
    nr_add = nr_add + 1i64
    if nr_add >= 1000000000i64 { break }
  }
  if nr_add > 0i64 {
    let cur: f64 = if state.var_tag[vid] == V_NUM { state.var_num[vid] } else { 0.0f64 }
    state.var_num[vid] = cur + (sum_i as f64)
    state.var_tag[vid] = V_NUM
    state.var_num[VAR_NR] = nr0 + (nr_add as f64)
    state.var_num[VAR_FNR] = fnr0 + (nr_add as f64)
    if has_last {
      state.fld_tag[0usize] = V_FIELD_RAW
      state.fld_num[0usize] = 0.0f64
      state.fld_bank[0usize] = SB_INPUT
      state.fld_off[0usize] = (foff + last_s) as u32
      state.fld_len[0usize] = (last_e - last_s) as u32
      state.vm_flags[0usize] = 0usize
      state.vm_flags[1usize] = 0usize
      state.vm_flags[2usize] = 0usize
      state.vm_flags[4usize] = 0usize
      state.tmp_len[0usize] = 0usize
    }
  }
  foff + p
}

fn run_records(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    foff: usize, flen: usize, framed: bool, out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool) -> i32 {
  let nr_rules = prog.ps[PS_NRULES]
  let fend = foff + flen
  // Switch permanently to the ordinary VM if this chunk needs its
  // full character handling. Both paths share NR, FNR and globals.
  // Only the byte DFA needs ASCII. A copied key or compared field may
  // contain UTF-8 even when no character-aware operator executes.
  if state.batch_ok && !batch_text(inp_buf, foff, flen, prog.ps[PS_NRE] != 0) {
    state.batch_ok = false
  }
  if state.batch_ok && state.agg_ok {
    let sr = vm_run_fast_agg(foff, flen, prog, state, inp_buf)
    if sr < 0i32 { return sr }
    if sr == VM_FALLBACK { state.agg_ok = false }
  }
  if state.batch_ok && !state.agg_ok {
    let separator = bank_byte(state.var_bank[VAR_FS], state.var_off[VAR_FS] as usize, prog.const_str, inp_buf, state.tmp_str, state.perm_str)
    let sr: i32 = vm_run_fast_stream(
      foff, flen, separator,
      prog.rule_p1_pc[0usize] as usize, prog.rule_act_pc[0usize] as usize,
      prog.ps[PS_CODE],
      prog.code_op, prog.code_a, prog.code_b, prog.num_pool, prog.const_str, inp_buf,
      prog.dfa_mode, prog.dfa_acc, prog.dfa_trans,
      state.var_tag, state.var_num, state.var_bank, state.var_off, state.var_len, state.slots,
      state.fld_off, state.fld_len, state.tmp_str, state.perm_str, &mut state.perm_len,
      state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen, state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, &mut state.ht_count,
      state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, &mut state.nr_pair
    )
    if sr < 0i32 { return sr }
    if sr == VM_FALLBACK { return ERR_RUNTIME }
  } else if !state.batch_ok {
    let mut pos: usize = foff
    let mut cs_fv: [usize; 2] = [0usize, 0usize]
    if !framed && match_uncond_col_sum(prog, state, &mut cs_fv) {
      let sep_b: u8 = bank_byte(state.var_bank[VAR_FS], state.var_off[VAR_FS] as usize, prog.const_str, inp_buf, state.tmp_str, state.perm_str)
      pos = try_fast_col_sum(prog, state, inp_buf, foff, flen, sep_b, cs_fv[0usize], cs_fv[1usize])
    }
    while pos < fend {
      let line_start: usize = pos
      let nl_pos: usize = if framed { fend - 1 } else { find_nl_swar(inp_buf, pos, fend) }
      let line_len: usize = nl_pos - line_start
      pos = if nl_pos < fend { nl_pos + 1usize } else { fend }
      // NR and FNR can be assigned by the program or initialized by -v.
      for k in VAR_NR..(VAR_FNR + 1usize) {
        state.var_num[k] = val_to_num(state.var_tag[k], state.var_num[k], state.var_bank[k], state.var_off[k] as usize, state.var_len[k] as usize, prog.const_str, inp_buf, state.tmp_str, state.perm_str) + 1.0f64
        state.var_tag[k] = V_NUM
      }
      state.fld_tag[0usize] = V_FIELD_RAW; state.fld_num[0usize] = 0.0f64
      state.fld_bank[0usize] = SB_INPUT; state.fld_off[0usize] = line_start as u32; state.fld_len[0usize] = line_len as u32
      state.vm_flags[0usize] = 0usize // lazy split
      state.vm_flags[1usize] = 0usize // not dirty
      state.vm_flags[2usize] = 0usize
      state.vm_flags[4usize] = 0usize // split cursor
      state.tmp_len[0usize] = 0usize  // reset per-record scratch arena!

      let space = !framed && state.var_len[VAR_FS] == 1 && bank_byte(state.var_bank[VAR_FS], state.var_off[VAR_FS] as usize, prog.const_str, inp_buf, state.tmp_str, state.perm_str) == 32
      for ri in 0usize..nr_rules {
        let rk: u8 = prog.rule_kind[ri]
        let mut fire: bool = false
        if rk == RULE_UNCOND {
          fire = true
        } else if rk == RULE_EXPR {
          let rp = run_rule(prog, state, inp_buf, prog.rule_p1_pc[ri] as usize, space, out_buf, out_len, out_cap, direct_stdout)
          if rp < 0i32 { return rp }
          if rp == VM_NEXTFILE { return VM_NEXTFILE }
          if rp == VM_EXIT { state.exited = true; break }
          if rp == VM_NEXT { break }
          if state.sp_out[0usize] > 0usize {
            let top: usize = state.sp_out[0usize] - 1usize
            fire = stack_truth(top, state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, prog.const_str, inp_buf, state.tmp_str, state.perm_str)
          }
        } else {
          // RULE_RANGE: p1, p2
          if state.range_active[ri] == 0u8 {
            let rp1 = run_rule(prog, state, inp_buf, prog.rule_p1_pc[ri] as usize, false, out_buf, out_len, out_cap, direct_stdout)
            if rp1 < 0i32 { return rp1 }
            if rp1 == VM_NEXTFILE { return VM_NEXTFILE }
            if rp1 == VM_EXIT { state.exited = true; break }
            if rp1 == VM_NEXT { break }
            if state.sp_out[0usize] > 0usize && stack_truth(state.sp_out[0usize] - 1usize, state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, prog.const_str, inp_buf, state.tmp_str, state.perm_str) {
              state.range_active[ri] = 1u8
              fire = true
            }
          } else {
            fire = true
          }
          if state.range_active[ri] != 0u8 {
            let rp2 = run_rule(prog, state, inp_buf, prog.rule_p2_pc[ri] as usize, false, out_buf, out_len, out_cap, direct_stdout)
            if rp2 < 0i32 { return rp2 }
            if rp2 == VM_NEXTFILE { return VM_NEXTFILE }
            if rp2 == VM_EXIT { state.exited = true; break }
            if rp2 == VM_NEXT { break }
            if state.sp_out[0usize] > 0usize && stack_truth(state.sp_out[0usize] - 1usize, state.st_tag, state.st_num, state.st_bank, state.st_off, state.st_len, prog.const_str, inp_buf, state.tmp_str, state.perm_str) {
              state.range_active[ri] = 0u8
            }
          }
        }

        if fire {
          let ra = run_rule(prog, state, inp_buf, prog.rule_act_pc[ri] as usize, space, out_buf, out_len, out_cap, direct_stdout)
          if ra < 0i32 { return ra }
          if ra == VM_NEXTFILE { return VM_NEXTFILE }
          if ra == VM_NEXT { break }
          if ra == VM_EXIT { state.exited = true; break }
        }
      }
      if state.exited { break }
    }
  }
  keep_last_record(prog, state, inp_buf, foff, flen)
  OK
}

fn run_end(prog: &AwkProgram, state: &mut AwkMachine, inp_buf: &[u8],
    out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool, out_exit_code: &mut [i32; 1]) -> i32 {
  let ne: usize = prog.ps[PS_NEND]
  for ei in 0usize..ne {
    let rc = run_rule(prog, state, inp_buf, prog.end_pcs[ei] as usize, false, out_buf, out_len, out_cap, direct_stdout)
    if rc < 0i32 { return rc }
    if rc == VM_NEXT || rc == VM_NEXTFILE { return ERR_SYNTAX }
    if rc == VM_EXIT { break }
  }
  out_exit_code[0] = state.vm_flags[3] as i32
  OK
}

// No file operations are reachable from the in-memory interpreter.
// Shards can call the same record engine inside a checked par for.
fn run_compiled_awk(
  prog: &AwkProgram,
  fs_override: &[u8], fs_override_len: usize, bindings: &[usize],
  input: &[u8], n_files: usize, file_offs: &[usize], file_lens: &[usize],
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool,
  out_exit_code: &mut [i32; 1], jobs: usize, counts: &mut BatchStats
) -> i32 {
  region vr {
    counts.started = now_ns()
    let mut state = new_machine(prog, fs_override, fs_override_len, bindings, n_files) in vr
    let start = run_begin(prog, &mut state, input, out_buf, out_len, out_cap, direct_stdout)
    if start != OK { return start }
    if prog.ps[PS_NRULES] != 0 || prog.ps[PS_NEND] != 0 {
      for fi in 0usize..n_files {
        if state.exited { break }
        state.var_tag[VAR_FNR] = V_NUM
        state.var_num[VAR_FNR] = 0.0
        state.nr_pair[1] = 0
        if uses_reader(prog, &state, input) {
          state.batch_ok = false
          region fr {
            let mut reader = new_reader() in fr
            reader.lo = file_offs[fi]
            reader.hi = reader.lo + file_lens[fi]
            reader.eof = true
            let mut span: [usize; 2] = [0, 0]
            while !state.exited {
              let set = set_separator(prog, &state, input, &mut reader)
              if set != OK { return set }
              let fb: i32 = frame_bounds(input, &mut state, &mut reader, &mut span)
              if fb < 0i32 { return fb }
              if fb == 0i32 { break }
              if span[1] > MAX_RECORD { return ERR_CAPACITY }
              let rc = run_records(prog, &mut state, input, span[0], span[1]+1, true,
                out_buf, out_len, out_cap, direct_stdout)
              if rc == VM_NEXTFILE { break }
              if rc != OK { return rc }
            }
          }
        } else if n_files == 1 && file_offs[fi] == 0 {
          let rc = ordered_records(prog, &mut state, input, file_lens[fi], jobs, counts,
            out_buf, out_len, out_cap, direct_stdout)
          if rc != OK && rc != VM_NEXTFILE { return rc }
        } else {
          let rc = run_records(prog, &mut state, input, file_offs[fi], file_lens[fi], false,
            out_buf, out_len, out_cap, direct_stdout)
          if rc != OK && rc != VM_NEXTFILE { return rc }
        }
      }
    }
    counts.records = state.nr_pair[0]
    if !state.batch_ok { counts.records = state.var_num[VAR_NR] as usize }
    return run_end(prog, &mut state, input, out_buf, out_len, out_cap, direct_stdout, out_exit_code)
  }
}

// Keep small answers in memory. Large results spill to an anonymous
// file so a later read or evaluation error cannot publish half a report.
// This is called only by the serial CLI, never from a parallel worker.
fn spill_result(fd: &mut [i32; 1], buf: &[u8], used: &mut [usize; 1]) -> i32 {
  if fd[0] < 0 {
    let stream = tmpfile()
    if (stream as usize) == 0 { return ERR_IO }
    let owned = dup(fileno(stream))
    let done = fclose(stream)
    fd[0] = owned
    // If both stdin and stdout were closed, dup can choose fd 1.
    if owned < 0 || owned == 1 || done != 0 { return ERR_IO }
  }
  if write_all_fd(fd[0], buf, 0, used[0]) != OK { return ERR_IO }
  used[0] = 0
  OK
}

fn publish_result(fd: &mut [i32; 1], buf: &mut [u8], used: &mut [usize; 1]) -> i32 {
  if fd[0] < 0 { return write_all_fd(1, buf, 0, used[0]) }
  if spill_result(fd, buf, used) != OK { return ERR_IO }
  if lseek(fd[0], 0, 0) != 0 { return ERR_IO }
  while true {
    let n = read(fd[0], &mut buf[0] as *mut u8, 65536)
    if n < 0 { return ERR_IO }
    if n == 0 { break }
    if write_all_fd(1, buf, 0, n as usize) != OK { return ERR_IO }
  }
  OK
}

// File selection happens after BEGIN and is repeated only at EOF.
// The caller owns a pending descriptor until the close has succeeded.
fn run_cli(
  prog: &AwkProgram,
  var_nbuf: &[u8], var_noff: &[u32], var_nlen: &[u32],
  arr_nbuf: &[u8], arr_noff: &[u32], arr_nlen: &[u32], pending_fd: &mut [i32; 1],
  spill: &mut [i32; 1], jobs: usize,
  fs_override: &[u8], fs_override_len: usize, bindings: &[usize],
  n_files: usize, report_path: &[u8], generated: usize, counts: &mut BatchStats,
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool,
  out_exit_code: &mut [i32; 1]
) -> i32 {
  region vr {
    let mut state = new_machine(prog, fs_override, fs_override_len, bindings, n_files) in vr
    let empty: [u8; 1] = [0]
    let args = bind_argv(prog, &mut state, &empty, bindings, n_files)
    if args != OK { return args }
    let start = run_begin(prog, &mut state, &empty, out_buf, out_len, out_cap, direct_stdout)
    if start != OK { return start }
    if out_len[0] >= SPILL_BYTES && spill_result(spill, out_buf, out_len) != OK { return ERR_IO }
    let live_argv = bindings[2 * MAX_VARS] > 0
    let nr_rules = prog.ps[PS_NRULES]
    let need_files = !state.exited && (nr_rules > 0 || prog.ps[PS_NEND] > 0)
    // Keep only a working window and the unfinished record in memory.
    let mut window = alloc<u8>(if need_files { MAX_RECORD + 1 } else { 1usize }) in vr
    let mut operand = alloc<u8>(if need_files { MAX_PROG_BYTES + 1 } else { 1usize }) in vr
    let mut cursor = 1usize
    let mut selected = false
    while need_files && !state.exited {
      let mut fd = -1i32
      let argc = val_to_num(state.var_tag[VAR_ARGC], state.var_num[VAR_ARGC], state.var_bank[VAR_ARGC],
        state.var_off[VAR_ARGC] as usize, state.var_len[VAR_ARGC] as usize, prog.const_str, window, state.tmp_str, state.perm_str)
      if live_argv && argc > ARR_HT_CAP as f64 { return ERR_CAPACITY }
      if argc < 1.0 || cursor as f64 >= argc || (!live_argv && cursor > n_files) {
        if selected { break }
        fd = 0
        // The report's --file path is literal, even when it contains '='.
        if report_path.len() > 1 && !(report_path[0] == '-' && report_path[1] == 0) {
          fd = open(&report_path[0] as *u8, 0)
          if fd < 0 { return ERR_IO }
          pending_fd[0] = fd
        }
      } else {
        let got = live_operand(cursor, n_files, bindings, operand, state.ht_state, state.ht_aid, state.ht_koff, state.ht_klen,
          state.ht_vtag, state.ht_vnum, state.ht_vbank, state.ht_voff, state.ht_vlen, prog.const_str, window, state.tmp_str, state.perm_str)
        cursor += 1
        if got < 0 { return got }
        if got == 0 { continue }
        let len = got as usize
        if has_nul_byte(operand, 0, len) { return ERR_NUL_BYTE }
        operand[len] = 0
        // -v runs before BEGIN. An ordinary name=value operand is
        // applied only when reached, even after the final input file.
        let mut eq = 0usize
        if is_ident_start(operand[0]) {
          while eq < len && is_ident_cont(operand[eq]) { eq += 1 }
        }
        if eq > 0 && eq < len && operand[eq] == '=' {
          if bytes_eq_str(operand, 0, eq, "ARGV") ||
             find_name(operand, 0, eq, arr_nbuf, arr_noff, arr_nlen, prog.ps[PS_NARRS]) >= 0 {
            return ERR_ASSIGNMENT
          }
          let id = find_name(operand, 0, eq, var_nbuf, var_noff, var_nlen, prog.ps[PS_NVARS])
          if id < 0 { continue }
          let vid = id as usize
          if (vid == VAR_FS || vid == VAR_RS) && state.fld_bank[0] == SB_INPUT {
            let split = vm_ensure_split(&mut state.vm_flags, state.var_tag, state.var_num, state.var_bank, state.var_off, state.var_len,
              state.fld_tag, state.fld_num, state.fld_bank, state.fld_off, state.fld_len, prog.const_str, window, state.tmp_str, &mut state.tmp_len,
              state.perm_str, state.re_op, state.re_a, state.re_b, state.re_cls, state.re_work_u32, &mut state.gen_ctr)
            if split != OK { return split }
          }
          let off = state.perm_len[0]
          let decoded = decode_cli_value(operand, eq+1, len, state.perm_str, off)
          if decoded < 0 { return decoded }
          let width = decoded as usize
          state.perm_len[0] = off + width
          state.var_tag[vid] = V_STR
          state.var_num[vid] = 0.0
          state.var_bank[vid] = SB_PERM
          state.var_off[vid] = off as u32
          state.var_len[vid] = width as u32
          if is_awk_numeric_str(state.perm_str, off, width) {
            state.var_tag[vid] = V_NUMSTR
            state.var_num[vid] = awk_str_to_f64(state.perm_str, off, width)
          }
          state.batch_ok = false
          continue
        }
        // Reuse one slot for the live name. Saved FILENAME values are copies.
        let rc = save_string(VAR_FILENAME, SB_TMP, 0, len, prog.const_str, window, operand,
          state.perm_str, &mut state.perm_len, state.var_bank, state.var_off, state.var_len, state.slots)
        if rc != OK { return rc }
        state.var_tag[VAR_FILENAME] = V_STR
        if is_awk_numeric_str(operand, 0, len) {
          state.var_tag[VAR_FILENAME] = V_NUMSTR
          state.var_num[VAR_FILENAME] = awk_str_to_f64(operand, 0, len)
        }
        if len == 1 && operand[0] == '-' { fd = 0 }
        else {
          fd = open(&operand[0] as *u8, 0)
          if fd < 0 { return ERR_IO }
          pending_fd[0] = fd
        }
      }
      selected = true
      state.var_tag[VAR_FNR] = V_NUM
      state.var_num[VAR_FNR] = 0.0
      state.nr_pair[1] = 0
      if uses_reader(prog, &state, window) {
        state.batch_ok = false
        region fr {
          let mut reader = new_reader() in fr
          let mut raw = alloc<u8>(MAX_RECORD + 65536) in fr
          while !state.exited {
            let got = read_frame(fd, prog, &mut state, window, &mut reader, raw)
            if got < 0 { return got as i32 }
            if got == 0 { break }
            let rc = run_records(prog, &mut state, window, 0, got as usize, true, out_buf, out_len, out_cap, direct_stdout)
            if rc == VM_NEXTFILE { break }
            if rc != OK { return rc }
            if out_len[0] >= SPILL_BYTES && spill_result(spill, out_buf, out_len) != OK { return ERR_IO }
          }
        }
      } else {
        let mut pending: [usize; 2] = [0, 0]
        let mut rng: [u64; 1] = [LOG_SEED]
        let mut done = 0usize
        while !state.exited {
          let mut got = 0i64
          if generated > 0 {
            if done == generated { break }
            let left = generated - done
            let rows = if left < LOG_BATCH { left } else { LOG_BATCH }
            got = generate_bench_log(window, done, rows, &mut rng)
            done += rows
          } else {
            let readers = if state.batch_ok && state.agg_ok { jobs } else { 1usize }
            got = read_records(fd, window, &mut pending, readers)
          }
          if got < 0 { return got as i32 }
          if got == 0 { break }
          counts.bytes += got as usize
          let rc = ordered_records(prog, &mut state, window, got as usize, jobs, counts, out_buf, out_len, out_cap, direct_stdout)
          if rc == VM_NEXTFILE { break }
          if rc != OK { return rc }
          if out_len[0] >= SPILL_BYTES && spill_result(spill, out_buf, out_len) != OK { return ERR_IO }
        }
      }
      if pending_fd[0] >= 0 {
        let rc = close(pending_fd[0])
        pending_fd[0] = -1
        if rc != 0 { return ERR_IO }
      }
    }
    if generated > 0 || report_path.len() > 0 {
      counts.records = if state.batch_ok { state.nr_pair[0] } else { state.var_num[VAR_NR] as usize }
    }
    return run_end(prog, &mut state, window, out_buf, out_len, out_cap, direct_stdout, out_exit_code)
  }
}

// ============================================================================
// 8. Compile and run the same in-memory cases as the command self-test.
// ============================================================================

fn eval_awk_mem(
  prog: &[u8], plen: usize,
  fs_ov: &[u8], fs_len: usize,
  inp: &[u8], n_files: usize, f_offs: &[usize], f_lens: &[usize],
  out_buf: &mut [u8], out_len: &mut [usize; 1], out_cap: usize, direct_stdout: bool,
  exit_code: &mut [i32; 1], jobs: usize, counts: &mut BatchStats
) -> i32 {
  region er {
    let mut ps = alloc<usize>((PS_ARRAY_MASK + MAX_FUNCS)) in er
    let mut const_str = alloc<u8>(MAX_CONST_STR) in er
    let mut cs_len: [usize; 1] = [0usize]
    let mut num_pool = alloc<f64>(MAX_NUM_POOL) in er
    let mut np_len: [usize; 1] = [0usize]
    let mut code_op = alloc<u8>(MAX_CODE) in er
    let mut code_a = alloc<u32>(MAX_CODE) in er
    let mut code_b = alloc<u32>(MAX_CODE) in er
    let mut var_nbuf = alloc<u8>(4096usize) in er
    let mut var_nused: [usize; 1] = [0usize]
    let mut var_noff = alloc<u32>(MAX_VARS) in er
    let mut var_nlen = alloc<u32>(MAX_VARS) in er
    let mut arr_nbuf = alloc<u8>(2048usize) in er
    let mut arr_nused: [usize; 1] = [0usize]
    let mut arr_noff = alloc<u32>(MAX_ARRS) in er
    let mut arr_nlen = alloc<u32>(MAX_ARRS) in er
    let mut fn_nbuf = alloc<u8>(2048usize) in er
    let mut fn_nused: [usize; 1] = [0usize]
    let mut fn_noff = alloc<u32>(MAX_FUNCS) in er
    let mut fn_nlen = alloc<u32>(MAX_FUNCS) in er
    let mut fn_entry_pc = alloc<u32>(MAX_FUNCS) in er
    let mut fn_param_cnt = alloc<u32>(MAX_FUNCS) in er
    let mut fn_param_off = alloc<u32>(MAX_FUNCS * MAX_PARAMS) in er
    let mut fn_param_len = alloc<u32>(MAX_FUNCS * MAX_PARAMS) in er
    let mut begin_pcs = alloc<u32>(32usize) in er
    let mut end_pcs = alloc<u32>(32usize) in er
    let mut rule_kind = alloc<u8>(MAX_RULES) in er
    let mut rule_p1_pc = alloc<u32>(MAX_RULES) in er
    let mut rule_p2_pc = alloc<u32>(MAX_RULES) in er
    let mut rule_act_pc = alloc<u32>(MAX_RULES) in er
    let mut re_base = alloc<u32>(MAX_REGEXES) in er
    let mut re_len = alloc<u32>(MAX_REGEXES) in er
    let mut re_op = alloc<u8>(MAX_RE_INSTS) in er
    let mut re_a = alloc<u32>(MAX_RE_INSTS) in er
    let mut re_b = alloc<u32>(MAX_RE_INSTS) in er
    let mut re_cls = alloc<u8>(MAX_RE_CLASSES * 32usize) in er

    let crc: i32 = compile_awk_program(
      prog, plen, ps, const_str, &mut cs_len, num_pool, &mut np_len,
      code_op, code_a, code_b,
      var_nbuf, &mut var_nused, var_noff, var_nlen,
      arr_nbuf, &mut arr_nused, arr_noff, arr_nlen,
      fn_nbuf, &mut fn_nused, fn_noff, fn_nlen,
      fn_entry_pc, fn_param_cnt, fn_param_off, fn_param_len,
      begin_pcs, end_pcs, rule_kind, rule_p1_pc, rule_p2_pc, rule_act_pc,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if crc != OK { return crc }

    let mut dfa_mode = alloc<u8>(DFA_MAX_REGS) in er
    let mut dfa_acc = alloc<u8>(DFA_MAX_REGS * DFA_MAX_STATES) in er
    let mut dfa_trans = alloc<u8>(DFA_MAX_REGS * DFA_MAX_STATES * DFA_ALPHA) in er
    compile_re_dfas(ps[PS_NRE], re_base, re_len, re_op, re_a, re_b, re_cls, dfa_mode, dfa_acc, dfa_trans)
    optimize_bytecode(ps[PS_CODE], num_pool, code_op, code_a, code_b)

    out_len[0usize] = 0usize
    let compiled = awk_program(
      ps, const_str, num_pool, code_op, code_a, code_b,
      fn_entry_pc, fn_param_cnt, begin_pcs, end_pcs,
      rule_kind, rule_p1_pc, rule_p2_pc, rule_act_pc,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      dfa_mode, dfa_acc, dfa_trans
    )
    return run_compiled_awk(&compiled,
      fs_ov, fs_len, &f_offs[0usize..0usize], inp, n_files, f_offs, f_lens,
      out_buf, out_len, out_cap, direct_stdout, exit_code, jobs, counts
    )
  }
}

fn st_prog(tc: usize) -> str {
  if tc == 0usize { "BEGIN { a = 2 + 3 * 4; b = 2 ^ 10; print a, b, (a > 10 ? \"yes\" : \"no\") }" }
  else if tc == 1usize { "{ print NR, NF, $1, $NF }" }
  else if tc == 2usize { "NR > 1 { s += $3 } END { print s }" }
  else if tc == 3usize { "BEGIN { FS = \"[,;:]+\" } { print NF, $1, $3 }" }
  else if tc == 4usize { "BEGIN { OFS = \"-\" } { $2 = \"X\"; $4 = \"Z\"; print $0, NF }" }
  else if tc == 5usize { "/START/, /END/" }
  else if tc == 6usize { "BEGIN { a[\"x\",1]=10; a[\"y\",2]=20; a[\"z\",3]=30; delete a[\"y\",2]; print ((\"x\",1) in a), ((\"y\",2) in a), length(a) }" }
  else if tc == 7usize { "{ for (i = 1; i <= NF; i++) c[$i]++ } END { for (k in c) print k, c[k] }" }
  else if tc == 8usize { "{ print ($1 < $2), ($1 < \"2\") }" }
  else if tc == 9usize { "BEGIN { s = \"Hello_World\"; print length(s), substr(s, 7, 5), index(s, \"_\"), tolower(s), toupper(substr(s, 1, 5)) }" }
  else if tc == 10usize { "BEGIN { n = split(\"10:20:30\", a, \":\"); print n, a[1] + a[2] + a[3] }" }
  else if tc == 11usize { "BEGIN { s = \"foo bar foo baz\"; n1 = sub(/foo/, \"[&]\", s); n2 = gsub(/foo/, \"X\", s); print n1, n2, s }" }
  else if tc == 12usize { "BEGIN { r = match(\"abc12345def\", /[0-9]+/); print r, RSTART, RLENGTH }" }
  else if tc == 13usize { "BEGIN { s = sprintf(\"%-5s %04d %.2f %x %%\", \"hi\", 42, 3.14159, 255); print s }" }
  else if tc == 14usize { "BEGIN { printf \"%d %.4f %.4f %.1f\\n\", int(3.9), sin(0), cos(0), sqrt(81) }" }
  else if tc == 15usize { "BEGIN { s=0; for(i=1;i<=10;i++){ if(i%2==0) continue; if(i>7) break; s+=i }; j=0; do { j++ } while (j<3); print s, j }" }
  else if tc == 16usize { "/skip/ { next } /stop/ { exit 7 } { s += $1 } END { print s }" }
  else if tc == 17usize { "function fib(n) { if (n <= 1) return n; return fib(n-1) + fib(n-2) } function gcd(a, b) { if (b == 0) return a; return gcd(b, a % b) } BEGIN { print fib(10), gcd(48, 18) }" }
  else if tc == 19usize { "BEGIN { s = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac\"; print (s ~ /^(a+)+b$/), (\"aaaaab\" ~ /^(a+)+b$/) }" }
  else if tc == 20usize { "BEGIN { x=10; x+=5; x-=3; x*=2; x/=4; a=x++; b=++x; y=(0 && (1/0)); z=(1 || (1/0)); print a, b, y, z }" }
  else if tc == 21usize { "BEGIN { if (1 == ) print 1 }" }
  else if tc == 22usize { "BEGIN { x = 10 / 0 }" }
  else if tc == 23usize { "function bomb(n) { return bomb(n + 1) } BEGIN { bomb(1) }" }
  else if tc == 24usize { "/(abc/" }
  else if tc == 26 { "NR>1{print p,$1}{p=$1} END{print NR,NF,$NF}" }
  else if tc == 27 { "NR==1{v=$1; a[1]=v; v=$2; print a[1],v}" }
  else if tc == 28 { "NR==1{k=$2;a[\"field\"]=1;for(k in a)key=k;k=$1;print key,(\"field\" in a),k}" }
  else if tc == 29 { "NR==1{v=$0;$1=v;v=$2;print $1,$2,v}" }
  else if tc == 30 { "NR>1{print p,$1}{p=$0;gsub(/a/,\"-\",p);p=$1}" }
  else if tc == 31 { "function remember(arg) {p=\"\"; p=$2;return arg} NR==1{p=$1; print remember(p),p}" }
  else if tc == 32 { "NR>1{print prev} {prev=$0;prev=\"constant\";prev=0;prev=$1}" }
  else if tc == 33 { "/^[[:alpha:]]+[[:space:]]+[[:alpha:]]+$/{print NR, $2}" }
  else if tc == 34 { "{v=$1;s+=length(v)} END{print s, v}" }
  else if tc == 35 { "BEGIN{print (\"3\" ~ /[[:xdigit:]]/),(\" \" ~ /[[:blank:]]/),(\"Z\" ~ /[[:lower:]]/)}" }
  else if tc == 36 { "NR==1 { NF=4; $3=\"qq\";print NF,$0,$3,$1} NR==3 {print NF,$0,$1}" }
  else if tc == 37 { "NR==1{NF--; print NF, $0; NF+=2; $3=\"!\"; print NF,$0}" }
  else if tc == 38 { "NR==1{NF=1;NF=2;print $1,\"(\" $2 \")\", NF}" }
  else if tc == 39 { "NR==1{NF=0;print NR,NF,$0,$1}" }
  else if tc == 40 { "NR==1{NF++ ; print NF,$0}" }
  else if tc == 41 { "BEGIN{RS=\",\"}{print NR,NF,length($0)}" }
  else if tc == 42 { "BEGIN{RS=\"\";FS=\",\"}{print NR,NF,$1,$NF}" }
  else if tc == 43 { "BEGIN{RS=\":\"}NR==1{RS=\"::+\"} {print NR,$0}" }
  else if tc == 44 { "function mark(a,k) {a[k]++} function run(b){mark(b,1);mark(b,1)} BEGIN{run(x);print x[1],length(x)}" }
  else if tc == 45 { "function usewords(a,s){return split(s,a,\",\")}BEGIN{print usewords(x,\"cat,dog\"),x[1],x[2]}" }
  else if tc == 46 { "BEGIN{a[1]=1;delete a[1];print length(a),(2 in a);x=a[2];print length(a),(2 in a)}" }
  else if tc == 47 { "{print FNR,$1;nextfile}END{print NR,FNR,$0}" }
  else if tc == 48 { "BEGIN{OFS=\":\"}{$1=0;OFS=\"|\";print $0,$2}" }
  else if tc == 49 { "BEGIN{printf \"%.4f %.0f %.0f\\n\",0.03125,2.5,3.5}" }
  else if tc == 50 { "BEGIN{print sprintf(\"[%*.*f] [%*s]\",8,3,1.25,-4,\"ab\")}" }
  else if tc == 51 { "{k=$1;cnt[k]++;sum[k]+=$2} END{print NR,FNR,NF,k,cnt[0],sum[0],length(cnt)}" }
  else if tc == 52 { "BEGIN{RS=\"+\"}{print ($0~/A.B/),NF}" }
  else if tc == 53 { "BEGIN{RS=\":+\"} {print NR,$1,length($0)}" }
  else if tc == 54 { "BEGIN{print (0.1+0.2==0.3),sprintf(\"%.17g\",1.0000000000000002)}" }
  else if tc == 59 { "$1==\"a\" || $1==\"b\" {n++; x[$1]+=$2} END{print NR,n,x[\"a\"],x[\"b\"]}" }
  else if tc == 60 { "\"01\"==$2 && $1!=\"bad\" {n++} END{print n}" }
  else if tc == 61 { "$2==\"\" || \"z\"!=$1 {n++} END{print NR,n}" }
  else if tc == 62 { "$1 ~ /^x/ || $2==\"ok\" {n++} END{print n}" }
  else if tc == 63 { "$1==\"on\" && $3 !~ /^off/ {n++} END{print NR,n}" }
  else if tc == 64 { "$1==\"a\" || ($2==\"b\" && $3==\"c\") {n++} END{print n}" }
  else if tc == 65 { "($1==\"x\" || $1==\"z\") && $2==\"a\" {n++} END{print n}" }
  else if tc == 66 { "$1==1 {n++} END{print n}" }
  else { "" }
}

fn st_in(tc: usize) -> str {
  if tc == 1usize { "  alpha   beta\tgamma \n  one two\n" }
  else if tc == 2usize { "id,name,val\n1,a,10.5\n2,b,20.25\n3,c,9.25\n" }
  else if tc == 3usize { "a,b;;c:d\n" }
  else if tc == 4usize { "a b c\n" }
  else if tc == 5usize { "a\nSTART\nb\nEND\nc\nSTART\nd\nEND\n" }
  else if tc == 7usize { "cat dog cat\nbird dog cat\n" }
  else if tc == 8usize { "10 2\n" }
  else if tc == 16usize { "10\nskip 99\n20\nstop 50\n30\n" }
  else if tc == 24usize { "abc\n" }
  else if tc == 41 { ",ab cd\nnext,,z," }
  else if tc == 42 { "\n\na,b\nc,d\n\n\ne,f\n" }
  else if tc == 43 { "a:b::c:::d" }
  else if tc == 44 { "" }
  else if tc == 45 { "" }
  else if tc == 46 { "" }
  else if tc == 47 { "north 1\nsouth 2\n" }
  else if tc == 48 { "a b\nc d\n" }
  else if tc == 49 { "" }
  else if tc == 50 { "" }
  else if tc == 51 { "0 5\n0 6\n" }
  else if tc == 52 { "A\nB+C\n\nD\n" }
  else if tc == 53 { "a:::b c::Z" }
  else if tc == 54 { "" }
  else if tc == 59 { "c 9\na 7\nb 2\na 3\nc 1\n" }
  else if tc == 60 { "ok 01\nok 1\nbad 01\ny 001\nz 01\n" }
  else if tc == 61 { "\nx\nz\nz 3\nz 4\ny 9\n" }
  else if tc == 62 { "x 0\nb OK\ny ok\nx ok\n" }
  else if tc == 63 { "on 0 off\non\non 34 1\noff 1 2\n" }
  else if tc == 64 { "a xx\nx b z\nx b c\n" }
  else if tc == 65 { "x x\nz a\ny a\nx a\n" }
  else if tc == 66 { "01\n+1\n1e0\n1.00\n10\n" }
  else if tc >= 26 && tc != 35 { "one two\n\nalpha beta\ngamma xyz\n" }
  else { "" }
}

fn st_exp(tc: usize) -> str {
  if tc == 0usize { "14 1024 yes\n" }
  else if tc == 1usize { "1 3 alpha gamma\n2 2 one two\n" }
  else if tc == 2usize { "40\n" }
  else if tc == 3usize { "4 a c\n" }
  else if tc == 4usize { "a-X-c-Z-4\n" }
  else if tc == 5usize { "START\nb\nEND\nSTART\nd\nEND\n" }
  else if tc == 6usize { "1 0 2\n" }
  else if tc == 7usize { "bird 1\ncat 3\ndog 2\n" }
  else if tc == 8usize { "0 1\n" }
  else if tc == 9usize { "11 World 6 hello_world HELLO\n" }
  else if tc == 10usize { "3 60\n" }
  else if tc == 11usize { "1 2 [X] bar X baz\n" }
  else if tc == 12usize { "4 4 5\n" }
  else if tc == 13usize { "hi    0042 3.14 ff %\n" }
  else if tc == 14usize { "3 0.0000 1.0000 9.0\n" }
  else if tc == 15usize { "16 3\n" }
  else if tc == 16usize { "30\n" }
  else if tc == 17usize { "55 6\n" }
  else if tc == 19usize { "0 1\n" }
  else if tc == 20usize { "6 8 0 1\n" }
  else if tc == 26 { "one \n alpha\nalpha gamma\n4 2 xyz\n" }
  else if tc == 27 { "one two\n" }
  else if tc == 28 { "field 1 one\n" }
  else if tc == 29 { "one two two two\n" }
  else if tc == 30 { "one \n alpha\nalpha gamma\n" }
  else if tc == 31 { "one two\n" }
  else if tc == 32 { "one\n\nalpha\n" }
  else if tc == 33 { "1 two\n3 beta\n4 xyz\n" }
  else if tc == 34 { "13 gamma\n" }
  else if tc == 35 { "1 1 0\n" }
  else if tc == 36 { "4 one two qq  qq one\n2 alpha beta alpha\n" }
  else if tc == 37 { "1 one\n3 one  !\n" }
  else if tc == 38 { "one () 2\n" }
  else if tc == 39 { "1 0  \n" }
  else if tc == 40 { "3 one two \n" }
  else if tc == 41 { "1 0 0\n2 3 10\n3 0 0\n4 1 1\n" }
  else if tc == 42 { "1 4 a d\n2 2 e f\n" }
  else if tc == 43 { "1 a\n2 b\n3 c\n4 d\n" }
  else if tc == 44 { "2 1\n" }
  else if tc == 45 { "2 cat dog\n" }
  else if tc == 46 { "0 0\n1 1\n" }
  else if tc == 47 { "1 north\n1 1 north 1\n" }
  else if tc == 48 { "0:b|b\n0|d|d\n" }
  else if tc == 49 { "0.0312 2 4\n" }
  else if tc == 50 { "[   1.250] [ab  ]\n" }
  else if tc == 51 { "2 2 2 0 2 11 1\n" }
  else if tc == 52 { "1 2\n0 2\n" }
  else if tc == 53 { "1 a 1\n2 b 3\n3 Z 1\n" }
  else if tc == 54 { "0 1.0000000000000002\n" }
  else if tc == 55 { "257 257 8 256:z 256 257 257\n1.00 2.00\n" }
  else if tc == 56 { "128 128 8 A:z 127 128 1\n0.51 -128.00\n" }
  else if tc == 57 { "4 4 8 A:z 3 4 1\n1.00 4.00\n" }
  else if tc == 58 { "600 600 8 599:z 599 600 600\n1.00 2.00\n" }
  else if tc == 59 { "5 3 10 2\n" }
  else if tc == 60 { "2\n" }
  else if tc == 61 { "6 4\n" }
  else if tc == 62 { "3\n" }
  else if tc == 63 { "4 2\n" }
  else if tc == 64 { "2\n" }
  else if tc == 65 { "2\n" }
  else if tc == 66 { "4\n" }
  else { "" }
}

fn run_selftest(color: bool, dump: bool) -> i32 {
  region tr {
    let mut out = alloc<u8>(16384usize) in tr
    let mut pb = alloc<u8>(256usize) in tr
    let mut fb = alloc<u8>(16usize) in tr
    let mut ib = alloc<u8>(32768usize) in tr
    let mut olen: [usize; 1] = [0usize]
    let mut ecode: [i32; 1] = [0i32]
    let mut overall: u64 = FNV_OFFSET
    let mut pass: usize = 0usize

    let cases = 67usize
    for tc in 0usize..cases {
      let mut cdig: u64 = 0u64
      let mut ok_case: bool = true
      let n_sub: usize = if tc == 22usize || tc == 24usize { 2usize } else { 1usize }
      for sub in 0usize..n_sub {
        olen[0usize] = 0usize
        ecode[0usize] = 0i32
        let mut pn: usize = 0usize
        let mut fn_len: usize = 0usize
        let mut n_files: usize = 1usize
        let mut offs: [usize; 2] = [0usize, 0usize]
        let mut lens: [usize; 2] = [0usize, 0usize]
        if tc == 18usize {
          pn = copy_str(pb, 0usize, "{ print NR, FNR, $1 }")
          let n1: usize = copy_str(ib, 0usize, "a\nb\n")
          let n2: usize = copy_str(ib, n1, "c\nd\ne\n")
          offs[1usize] = n1; lens[0usize] = n1; lens[1usize] = n2 - n1; n_files = 2usize
        } else if tc == 25usize {
          pn = copy_str(pb, 0usize, "BEGIN { print 1 }")
          pb[6usize] = 0u8
        } else if tc >= 55 && tc <= 58 {
          pn = copy_str(pb, 0, "$2 ~ /^WARN$/ && $5 ~ /^hit/ {k=$3 \":\" $6;c[k]++;x[k]+=$7;y[k]+=$8;n++} END {print NR,FNR,NF,k,$1,n,length(c);printf \"%.2f %.2f\\n\",x[k],y[k]}")
          let rows = if tc == 55 { 257usize } else if tc == 56 { 128usize } else if tc == 57 { 4usize } else { 600usize }
          let mut end = 0usize
          for i in 0..rows {
            let size = write_u64_dec(ib, end, i as u64)
            end = copy_str(ib, end + size, " WARN ")
            if tc == 56 {
              end = copy_str(ib, end, "A X hit z .004 -1\n")
            } else if tc == 57 {
              let x = if i == 0 { "1e17" } else if i == 2 { "-1e17" } else { "1" }
              end = copy_str(ib, end, "A X hit z ")
              end = copy_str(ib, end, x)
              end = copy_str(ib, end, " 1\n")
            } else {
              let width = write_u64_dec(ib, end, i as u64)
              end = copy_str(ib, end + width, " X hit z 1 2\n")
            }
          }
          lens[0] = end
        } else {
          let ps_s: str = if tc == 22usize && sub == 1usize { "BEGIN { x = 10 % 0 }" }
            else if tc == 24usize && sub == 1usize { "/[z-a]/" }
            else { st_prog(tc) }
          let in_s: str = if tc == 24usize && sub == 1usize { "a\n" } else { st_in(tc) }
          pn = copy_str(pb, 0usize, ps_s)
          fn_len = if tc == 2usize { copy_str(fb, 0usize, ",") } else { 0usize }
          lens[0usize] = copy_str(ib, 0usize, in_s)
        }
        let jobs = if tc >= 55 && tc <= 58 { 2usize } else { 1usize }
        let mut counts = BatchStats(0, 0, 0, 0, 0)
        let rc: i32 = eval_awk_mem(pb, pn, fb, fn_len, ib, n_files, &offs, &lens, out, &mut olen, 16384usize, false, &mut ecode, jobs, &mut counts)
        if tc >= 55 && tc <= 57 && counts.chunks < 2 { ok_case = false }
        if tc == 58 && counts.retries == 0 { ok_case = false }
        if tc <= 20 || tc >= 26 {
          let want_ec: i32 = if tc == 16usize { 7i32 } else { 0i32 }
          let want_s: str = if tc == 18usize { "1 1 a\n2 2 b\n3 1 c\n4 2 d\n5 3 e\n" } else { st_exp(tc) }
          if rc != OK || ecode[0usize] != want_ec || !bytes_eq_str(out, 0usize, olen[0usize], want_s) { ok_case = false }
        } else {
          let want_rc: i32 = if tc == 21usize { ERR_SYNTAX }
            else if tc == 22usize { ERR_DIV_ZERO }
            else if tc == 23usize { ERR_RECURSION }
            else if tc == 24usize { ERR_REGEX }
            else { ERR_NUL_BYTE }
          if rc != want_rc || olen[0usize] != 0usize { ok_case = false }
        }
      }
      if ok_case {
        if tc <= 20 || tc >= 26 { cdig = fnv_slice(FNV_OFFSET, out, 0usize, olen[0usize]) }
        else {
          let tag: u64 = if tc == 21usize { 2101u64 }
            else if tc == 22usize { 2202u64 }
            else if tc == 23usize { 2303u64 }
            else if tc == 24usize { 2404u64 }
            else { 2506u64 }
          cdig = fnv_u64(FNV_OFFSET, tag)
        }
      }

      if cdig == 0u64 {
        stderr_str("phase_awk selftest FAIL case=")
        let en: usize = write_u64_dec(pb, 0usize, tc as u64)
        let _w: i32 = write_all_fd(2i32, pb, 0usize, en)
        stderr_str("\n")
        return 1i32
      }
      overall = fnv_u64(overall, cdig)
      pass = pass + 1usize
      if dump {
        let n = report_field(pb, 0, "case=", tc as u64)
        if report_digest(pb, n, " dig=", cdig) != 0 { return 1 }
      }
    }

    let mut n = report_title(pb, "SELFTEST OK", color)
    n = report_field(pb, n, " cases=", cases as u64)
    n = report_field(pb, n, " pass=", pass as u64)
    return report_digest(pb, n, " digest=", overall)
  }
}

// ============================================================================
// 9. Built-in log generator and streaming report
// ============================================================================

fn splitmix64_next(st: &mut [u64; 1]) -> u64 {
  st[0usize] = st[0usize] + 11400714819323198485u64
  let mut z: u64 = st[0usize]
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

// Deterministically generate `n_lines` structured log lines (~70 B/line => ~70 MiB for 1M lines)
// Format: "2026-12-25T12:00:01Z LEVEL SERVICE METHOD PATH STATUS LATENCY BYTES\n"
const LOG_BATCH: usize = 8192
const LOG_SEED: u64 = 12345678901234567

// State continues across batches so the generated file is byte-identical
// for every write size. The start index also drives the timestamp.
fn generate_bench_log(buf: &mut [u8], start: usize, lines: usize, rng: &mut [u64; 1]) -> i64 {
  let levels: [str; 4] = ["INFO", "INFO", "WARN", "ERROR"]
  let svcs: [str; 8] = ["api-orders", "api-users", "api-items", "api-auth", "api-pay", "api-ship", "api-search", "api-cart"]
  let methods: [str; 4] = ["GET", "POST", "PUT", "DELETE"]
  let paths: [str; 8] = [
    "/api/v1/orders/1042", "/api/v2/users/881", "/api/v2/items/309",
    "/api/v1/pay/772", "/healthz", "/metrics", "/api/v2/orders/550", "/static/app.js"
  ]
  let codes: [str; 6] = ["200", "201", "400", "404", "500", "503"]

  let mut p: usize = 0usize
  for i in start..(start + lines) {
    if buf.len() - p < 128 { return ERR_CAPACITY as i64 }
    let r = splitmix64_next(rng)
    let lv: usize = (r & 3u64) as usize
    let sv: usize = ((r >> 2u64) & 7u64) as usize
    let mt: usize = ((r >> 5u64) & 3u64) as usize
    let pt: usize = ((r >> 7u64) & 7u64) as usize
    let cd: usize = ((r >> 10u64) % 6u64) as usize
    let lat_c: u64 = 100u64 + ((r >> 16u64) % 9900u64) // 1.00 .. 99.99 ms
    let byt: u64 = 128u64 + ((r >> 32u64) % 8192u64)

    p = copy_str(buf, p, "2026-12-25T12:00:")
    let sec: u64 = (i as u64) % 60u64
    buf[p] = (48u64 + (sec / 10u64)) as u8; p = p + 1usize
    buf[p] = (48u64 + (sec % 10u64)) as u8; p = p + 1usize
    buf[p] = 90u8; buf[p + 1usize] = 32u8; p = p + 2usize
    p = copy_str(buf, p, levels[lv]); buf[p] = 32u8; p = p + 1usize
    p = copy_str(buf, p, svcs[sv]); buf[p] = 32u8; p = p + 1usize
    p = copy_str(buf, p, methods[mt]); buf[p] = 32u8; p = p + 1usize
    p = copy_str(buf, p, paths[pt]); buf[p] = 32u8; p = p + 1usize
    p = copy_str(buf, p, codes[cd]); buf[p] = 32u8; p = p + 1usize
    p = p + write_u64_dec(buf, p, lat_c / 100u64)
    buf[p] = 46u8; p = p + 1usize
    let lf: u64 = lat_c % 100u64
    buf[p] = (48u64 + (lf / 10u64)) as u8; p = p + 1usize
    buf[p] = (48u64 + (lf % 10u64)) as u8; p = p + 1usize
    buf[p] = 32u8; p = p + 1usize
    p = p + write_u64_dec(buf, p, byt)
    buf[p] = 10u8; p = p + 1usize
  }
  p as i64
}

fn bench_awk_program() -> str {
  "$2 ~ /^(WARN|ERROR)$/ && $5 ~ /^\\/api\\/v[12]\\/(orders|users|items|pay)/ { k = $3 \":\" $6; cnt[k]++; lat[k] += $7; byt[k] += $8; total++ } END { for (k in cnt) printf \"%s %d %.2f %d\\n\", k, cnt[k], lat[k], byt[k]; printf \"TOTAL %d\\n\", total }"
}

// Time the report through the real command path, including input and END.
// Keep the summary separate from the report bytes that enter the digest.
fn show_report(counts: &BatchStats, jobs: usize, final_out: &[u8], final_len: usize,
    color: bool, dump: bool) -> i32 {
  let elapsed = now_ns()
  let dt_ns = if elapsed > counts.started { elapsed - counts.started } else { 1u64 }
  let ms_100 = dt_ns / 10000
  let mb_s_100 = ((counts.bytes as f64 * 100000.0) / (dt_ns as f64)) as u64
  let dig: u64 = fnv_slice(FNV_OFFSET, final_out, 0usize, final_len)

  if dump && report_write(final_out, final_len) != 0 { return 1 }
  region summary {
    let mut b = alloc<u8>(320) in summary
    let mut n = report_title(b, "BENCH OK", color)
    n = report_field(b, n, " lines=", counts.records as u64)
    n = report_field(b, n, " bytes=", counts.bytes as u64)
    n = report_field(b, n, " jobs=", jobs as u64)
    n = report_field(b, n, " chunks=", counts.chunks as u64)
    n = report_field(b, n, " retries=", counts.retries as u64)
    n = report_decimal(b, n, " ms=", ms_100)
    n = report_decimal(b, n, " MB_s=", mb_s_100)
    return report_digest(b, n, " digest=", dig)
  }
}

fn run_genlog(n_lines: usize, out_path_z: &[u8]) -> i32 {
  region gr {
    let mut buf = alloc<u8>(LOG_BATCH * 128) in gr
    let fd = creat(&out_path_z[0] as *u8, 420)
    if fd < 0 { stderr_str("phase_awk: genlog open failed\n"); return 1 }
    let mut rng: [u64; 1] = [LOG_SEED]
    let mut done = 0usize
    let mut result = OK
    while done < n_lines {
      let left = n_lines - done
      let rows = if left < LOG_BATCH { left } else { LOG_BATCH }
      let written = generate_bench_log(buf, done, rows, &mut rng)
      if written < 0 { result = written as i32; break }
      result = write_all_fd(fd, buf, 0, written as usize)
      if result != OK { break }
      done += rows
    }
    let status = close(fd)
    if result != OK || status != 0 { stderr_str("phase_awk: genlog write failed\n"); return 1 }
    0
  }
}

// ============================================================================
// 10. CLI Entry Point
// ============================================================================

fn arg_eq(buf: &[u8], n: usize, s: str) -> bool {
  bytes_eq_str(buf, 0usize, n, s)
}

// AWK decodes escapes in -F and -v values. Store literal bytes only, never
// splice a command-line value into the user's program.
fn decode_cli_value(src: &[u8], start: usize, end: usize, dst: &mut [u8], off: usize) -> i32 {
  let mut i = start
  let mut used = 0usize
  while i < end {
    let mut c = src[i]
    i = i + 1usize
    if c == 92u8 && i < end {
      c = src[i]
      i = i + 1usize
      if c >= 48u8 && c <= 55u8 {
        let mut oct = (c - 48u8) as u32
        for k in 0usize..2usize {
          if i >= end || src[i] < 48u8 || src[i] > 55u8 { break }
          oct = oct * 8u32 + ((src[i] - 48u8) as u32)
          i = i + 1usize
        }
        c = (oct & 255u32) as u8
      } else { c = re_unescape_char(c) }
    }
    if c == 0u8 { return ERR_NUL_BYTE }
    if off + used >= dst.len() { return ERR_CAPACITY }
    dst[off + used] = c
    used = used + 1usize
  }
  used as i32
}

fn print_help(color: bool) -> i32 {
  region hr {
    let mut b = alloc<u8>(1024) in hr
    let mut n = report_title(b, "phase_awk", color)
    n = copy_str(b, n, " - AWK interpreter in Phase with a built-in regular expression engine\n")
    n = copy_str(b, n, "Usage:\n")
    n = copy_str(b, n, "  phase_awk selftest [--dump] [--no-color]\n")
    n = copy_str(b, n, "  phase_awk [run] [--jobs J] [-F <fs>] [-v name=value ...] [--no-color] [--] <program> [file ...]\n")
    n = copy_str(b, n, "  phase_awk [run] [--jobs J] [-F <fs>] [-v name=value ...] -f <progfile> [--] [file ...]\n")
    n = copy_str(b, n, "  --jobs shares supported group scans across up to 16 tasks. Other programs run in order.\n")
    n = copy_str(b, n, "  Use - for stdin, also the default without input files. -v sets variables before BEGIN.\n")
    n = copy_str(b, n, "  phase_awk bench [--lines N] [--jobs J] [--file PATH] [--dump] [--no-color]\n")
    n = copy_str(b, n, "  phase_awk genlog [--lines N] <out_path>\n")
    return report_write(b, n)
  }
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut dump: bool = false
    let mut help: bool = false
    let mut bench_lines: usize = 1000000usize
    let mut bench_jobs: usize = 1usize
    let mut bench_file = alloc<u8>(2048usize) in mr
    let mut has_bench_file: bool = false

    let mut fs_ov = alloc<u8>(256usize) in mr
    let mut fs_len: usize = 0usize
    let mut explicit_fs = false
    let mut prog_file = alloc<u8>(2048usize) in mr
    let mut has_prog_file: bool = false

    let mut mode: usize = 0usize // 0=auto/run, 1=selftest, 2=bench, 3=genlog, 4=run
    let mut prog_arg = alloc<u8>(MAX_PROG_BYTES) in mr
    let mut prog_arg_len: usize = 0usize
    let mut has_prog_arg: bool = false

    let mut n_in_files: usize = 0usize

    let mut tmp = alloc<u8>(MAX_PROG_BYTES + 1usize) in mr
    let mut u64_out: [u64; 1] = [0u64]

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i > 0i64 { argc_i as usize } else { 0usize }
    if argc <= 1usize {
      return print_help(color)
    }

    let mut assignments = alloc<usize>(argc) in mr
    let mut file_args = alloc<usize>(argc) in mr
    let mut argv_bytes = 0usize
    let mut assignment_count = 0usize
    let mut options = true
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 || (nr as usize) > MAX_PROG_BYTES { stderr_str("phase_awk: argument too long\n"); return 2i32 }
      let n: usize = nr as usize

      if ai == 1usize && arg_eq(tmp, n, "selftest") {
        mode = 1usize; ai = ai + 1usize; continue
      }
      if ai == 1usize && arg_eq(tmp, n, "bench") {
        mode = 2usize; ai = ai + 1usize; continue
      }
      if ai == 1usize && arg_eq(tmp, n, "genlog") {
        mode = 3usize; ai = ai + 1usize; continue
      }
      if ai == 1usize && arg_eq(tmp, n, "run") {
        mode = 4usize; ai = ai + 1usize; continue
      }

      if options && arg_eq(tmp, n, "--") {
        options = false; ai = ai + 1usize; continue
      }
      if options && arg_eq(tmp, n, "--no-color") {
        color = false; ai = ai + 1usize; continue
      }
      if options && arg_eq(tmp, n, "--dump") {
        dump = true; ai = ai + 1usize; continue
      }
      if options && (arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h")) {
        help = true; ai = ai + 1usize; continue
      }
      if options && n >= 2usize && tmp[0usize] == 45u8 &&
         (tmp[1usize] == 70u8 || tmp[1usize] == 118u8 || tmp[1usize] == 102u8) {
        let opt = tmp[1usize]
        let mut start = 2usize
        let mut end = n
        if n == 2usize {
          ai = ai + 1usize
          if ai >= argc {
            if opt == 70u8 { stderr_str("phase_awk: -F requires an argument\n") }
            else if opt == 102u8 { stderr_str("phase_awk: -f requires a file\n") }
            else { stderr_str("phase_awk: -v requires name=value\n") }
            return 2i32
          }
          let vn = cli_arg_bytes(ai, tmp)
          if vn < 0i64 || (vn as usize) > MAX_PROG_BYTES { stderr_str("phase_awk: argument too long\n"); return 2i32 }
          start = 0usize
          end = vn as usize
        }
        if opt == 70u8 {
          if end - start >= 255usize { stderr_str("phase_awk: invalid -F\n"); return 2i32 }
          let decoded = decode_cli_value(tmp, start, end, fs_ov, 0usize)
          if decoded < 0i32 { stderr_str("phase_awk: invalid -F\n"); return 2i32 }
          fs_len = decoded as usize
          explicit_fs = true
          if bytes_eq_str(tmp, start, end - start, "t") { fs_ov[0usize] = 9u8 }
        } else if opt == 118u8 {
          if start >= end || !is_ident_start(tmp[start]) { stderr_str("phase_awk: invalid -v name=value\n"); return 2i32 }
          let mut eq = start + 1usize
          while eq < end && is_ident_cont(tmp[eq]) { eq = eq + 1usize }
          if eq == end || tmp[eq] != 61u8 { stderr_str("phase_awk: invalid -v name=value\n"); return 2i32 }
          argv_bytes += end - start
          assignments[assignment_count] = ai
          assignment_count = assignment_count + 1usize
        } else {
          if end == start || end - start >= 2047usize || has_prog_arg { stderr_str("phase_awk: invalid -f\n"); return 2i32 }
          let plen = copy_bytes(prog_file, 0usize, tmp, start, end - start)
          prog_file[plen] = 0u8
          if has_prog_file {
            if prog_arg_len >= MAX_PROG_BYTES { stderr_str("phase_awk: REJECTED ERR_CAPACITY\n"); return 1i32 }
            prog_arg[prog_arg_len] = 10u8
            prog_arg_len = prog_arg_len + 1usize
          }
          let rl = read_file_all(prog_file, &mut prog_arg[prog_arg_len..MAX_PROG_BYTES], MAX_PROG_BYTES - prog_arg_len)
          if rl == -2i64 { stderr_str("phase_awk: REJECTED ERR_CAPACITY\n"); return 1i32 }
          if rl < 0i64 { stderr_str("phase_awk: REJECTED ERR_IO\n"); return 1i32 }
          prog_arg_len = prog_arg_len + (rl as usize)
          has_prog_file = true
        }
        ai = ai + 1usize; continue
      }
      if options && arg_eq(tmp, n, "--lines") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_awk: --lines requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, 0usize, vn as usize, &mut u64_out) || u64_out[0usize] == 0u64 {
          stderr_str("phase_awk: invalid --lines\n"); return 2i32
        }
        bench_lines = u64_out[0usize] as usize
        ai = ai + 1usize; continue
      }
      if options && arg_eq(tmp, n, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_awk: --jobs requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, 0usize, vn as usize, &mut u64_out) || u64_out[0usize] == 0u64 {
          stderr_str("phase_awk: invalid --jobs\n"); return 2i32
        }
        bench_jobs = if u64_out[0] > 16 { 16usize } else { u64_out[0] as usize }
        ai = ai + 1usize; continue
      }
      if options && arg_eq(tmp, n, "--file") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_awk: --file requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 2047usize { stderr_str("phase_awk: invalid --file\n"); return 2i32 }
        let _c: usize = copy_bytes(bench_file, 0usize, tmp, 0usize, vn as usize)
        bench_file[vn as usize] = 0u8
        has_bench_file = true
        ai = ai + 1usize; continue
      }
      if options && n > 1usize && tmp[0usize] == 45u8 {
        stderr_str("phase_awk: unknown flag\n")
        return 2i32
      }

      // Once the program or first file is seen, even -file and -v are operands.
      if mode == 0 || mode == 4 { options = false }
      // Positional argument
      if mode == 3usize {
        if n >= 2047usize { stderr_str("phase_awk: path too long\n"); return 2i32 }
        let _c: usize = copy_bytes(bench_file, 0usize, tmp, 0usize, n)
        bench_file[n] = 0u8
        has_bench_file = true
      } else if !has_prog_file && !has_prog_arg {
        if n >= MAX_PROG_BYTES { stderr_str("phase_awk: program too long\n"); return 2i32 }
        let _c: usize = copy_bytes(prog_arg, 0usize, tmp, 0usize, n)
        prog_arg_len = n
        has_prog_arg = true
      } else {
        file_args[n_in_files] = ai
        argv_bytes += n
        n_in_files = n_in_files + 1usize
      }
      ai = ai + 1usize
    }

    if help {
      return print_help(color)
    }
    if mode == 1usize {
      return run_selftest(color, dump)
    }
    // Reject impossible byte counts before opening any output path.
    if (mode == 3 || (mode == 2 && !has_bench_file)) && bench_lines > 72057594037927935usize {
      stderr_str("phase_awk: invalid --lines\n")
      return 2
    }
    if mode == 2usize {
      prog_arg_len = copy_str(prog_arg, 0, bench_awk_program())
      has_prog_arg = true
      n_in_files = 0
      fs_len = 0
      explicit_fs = false
      assignment_count = 0
    }
    if mode == 3usize {
      if !has_bench_file { stderr_str("phase_awk: genlog requires <out_path>\n"); return 2i32 }
      return run_genlog(bench_lines, bench_file)
    }

    // Mode 0 / 4: Run AWK program
    if !has_prog_arg && !has_prog_file {
      stderr_str("phase_awk: missing program (try --help)\n")
      return 2i32
    }
    if has_nul_byte(prog_arg, 0usize, prog_arg_len) {
      stderr_str("phase_awk: REJECTED ERR_NUL_BYTE\n")
      return 1i32
    }

    // Compile first so BEGIN-only programs do not block waiting on stdin!
    let mut ps = alloc<usize>((PS_ARRAY_MASK + MAX_FUNCS)) in mr
    // Additional space is private to argv strings. The original compiler
    // constant-pool limit remains unchanged.
    let mut const_str = alloc<u8>(MAX_CONST_STR + MAX_PROG_BYTES * 2 + argv_bytes) in mr
    let mut cs_len: [usize; 1] = [0usize]
    let mut num_pool = alloc<f64>(MAX_NUM_POOL) in mr
    let mut np_len: [usize; 1] = [0usize]
    let mut code_op = alloc<u8>(MAX_CODE) in mr
    let mut code_a = alloc<u32>(MAX_CODE) in mr
    let mut code_b = alloc<u32>(MAX_CODE) in mr
    let mut var_nbuf = alloc<u8>(4096usize) in mr
    let mut var_nused: [usize; 1] = [0usize]
    let mut var_noff = alloc<u32>(MAX_VARS) in mr
    let mut var_nlen = alloc<u32>(MAX_VARS) in mr
    let mut arr_nbuf = alloc<u8>(2048usize) in mr
    let mut arr_nused: [usize; 1] = [0usize]
    let mut arr_noff = alloc<u32>(MAX_ARRS) in mr
    let mut arr_nlen = alloc<u32>(MAX_ARRS) in mr
    let mut fn_nbuf = alloc<u8>(2048usize) in mr
    let mut fn_nused: [usize; 1] = [0usize]
    let mut fn_noff = alloc<u32>(MAX_FUNCS) in mr
    let mut fn_nlen = alloc<u32>(MAX_FUNCS) in mr
    let mut fn_entry_pc = alloc<u32>(MAX_FUNCS) in mr
    let mut fn_param_cnt = alloc<u32>(MAX_FUNCS) in mr
    let mut fn_param_off = alloc<u32>(MAX_FUNCS * MAX_PARAMS) in mr
    let mut fn_param_len = alloc<u32>(MAX_FUNCS * MAX_PARAMS) in mr
    let mut begin_pcs = alloc<u32>(32usize) in mr
    let mut end_pcs = alloc<u32>(32usize) in mr
    let mut rule_kind = alloc<u8>(MAX_RULES) in mr
    let mut rule_p1_pc = alloc<u32>(MAX_RULES) in mr
    let mut rule_p2_pc = alloc<u32>(MAX_RULES) in mr
    let mut rule_act_pc = alloc<u32>(MAX_RULES) in mr
    let mut re_base = alloc<u32>(MAX_REGEXES) in mr
    let mut re_len = alloc<u32>(MAX_REGEXES) in mr
    let mut re_op = alloc<u8>(MAX_RE_INSTS) in mr
    let mut re_a = alloc<u32>(MAX_RE_INSTS) in mr
    let mut re_b = alloc<u32>(MAX_RE_INSTS) in mr
    let mut re_cls = alloc<u8>(MAX_RE_CLASSES * 32usize) in mr

    let crc: i32 = compile_awk_program(
      prog_arg, prog_arg_len, ps, const_str, &mut cs_len, num_pool, &mut np_len,
      code_op, code_a, code_b,
      var_nbuf, &mut var_nused, var_noff, var_nlen,
      arr_nbuf, &mut arr_nused, arr_noff, arr_nlen,
      fn_nbuf, &mut fn_nused, fn_noff, fn_nlen,
      fn_entry_pc, fn_param_cnt, fn_param_off, fn_param_len,
      begin_pcs, end_pcs, rule_kind, rule_p1_pc, rule_p2_pc, rule_act_pc,
      re_base, re_len, re_op, re_a, re_b, re_cls
    )
    if crc != OK {
      stderr_str("phase_awk: REJECTED "); stderr_str(err_name(crc)); stderr_str("\n")
      return 1i32
    }

    // Only the compiler's interned scalar slots can be initialized. Skip
    // unused -v names and reject attempts to bind an array as a scalar.
    let mut bindings = alloc<usize>((MAX_VARS + n_in_files + 2) * 2) in mr
    for k in 0usize..bindings.len() { bindings[k] = 0usize }
    for i in 0usize..assignment_count {
      let n = cli_arg_bytes(assignments[i], tmp) as usize
      let start = if tmp[0usize] == 45u8 { 2usize } else { 0usize }
      let mut eq = start
      while eq < n && tmp[eq] != 61u8 { eq = eq + 1usize }
      if eq >= n { stderr_str("phase_awk: invalid -v name=value\n"); return 2i32 }
      if bytes_eq_str(tmp, start, eq - start, "ARGV") || find_name(tmp, start, eq - start, arr_nbuf, arr_noff, arr_nlen, ps[PS_NARRS]) >= 0i32 {
        stderr_str("phase_awk: -v cannot initialize an array\n"); return 2i32
      }
      let id = find_name(tmp, start, eq - start, var_nbuf, var_noff, var_nlen, ps[PS_NVARS])
      if id < 0i32 { continue }
      let off = cs_len[0usize]
      let decoded = decode_cli_value(tmp, eq + 1usize, n, const_str, off)
      if decoded < 0i32 { stderr_str("phase_awk: REJECTED "); stderr_str(err_name(decoded)); stderr_str("\n"); return 1i32 }
      let ix = (id as usize) * 2usize
      bindings[ix] = off + 1usize
      bindings[ix + 1usize] = decoded as usize
      cs_len[0usize] = off + (decoded as usize)
    }
    // An explicitly empty separator requests the same behavior as -v FS=.
    if explicit_fs && fs_len == 0 {
      bindings[2 * VAR_FS] = 1
      bindings[2 * VAR_FS + 1] = 0
    }
    // Keep argument bytes in the constant pool, addressed by argv index.
    // No file is opened before BEGIN or before an earlier record can exit.
    let width = copy_str(tmp, 0, "ARGV")
    let argv_id = find_name(tmp, 0, width, arr_nbuf, arr_noff, arr_nlen, ps[PS_NARRS])
    bindings[2 * MAX_VARS] = (argv_id + 1) as usize
    for i in 0usize..(n_in_files + 1) {
      let arg = if i == 0 { 0usize } else { file_args[i-1] }
      let n = cli_arg_bytes(arg, tmp)
      if n < 0 || n as usize > MAX_PROG_BYTES { stderr_str("phase_awk: argument too long\n"); return 2 }
      let off = cs_len[0]
      let len = n as usize
      if off + len > const_str.len() { stderr_str("phase_awk: REJECTED ERR_CAPACITY\n"); return 1 }
      let ix = (MAX_VARS + 1 + i) * 2
      bindings[ix] = off + 1
      bindings[ix + 1] = len
      cs_len[0] = copy_bytes(const_str, off, tmp, 0, len)
    }
    let mut pending_fd: [i32; 1] = [-1]
    let mut spill: [i32; 1] = [-1]

    let output_capacity = MAX_RECORD + SPILL_BYTES + 1
    let mut out_buf = alloc<u8>(output_capacity) in mr
    let mut out_len: [usize; 1] = [0usize]
    let mut exit_code: [i32; 1] = [0i32]

    let mut dfa_mode = alloc<u8>(DFA_MAX_REGS) in mr
    let mut dfa_acc = alloc<u8>(DFA_MAX_REGS * DFA_MAX_STATES) in mr
    let mut dfa_trans = alloc<u8>(DFA_MAX_REGS * DFA_MAX_STATES * DFA_ALPHA) in mr
    compile_re_dfas(ps[PS_NRE], re_base, re_len, re_op, re_a, re_b, re_cls, dfa_mode, dfa_acc, dfa_trans)
    optimize_bytecode(ps[PS_CODE], num_pool, code_op, code_a, code_b)

    let compiled = awk_program(
      ps, const_str, num_pool, code_op, code_a, code_b,
      fn_entry_pc, fn_param_cnt, begin_pcs, end_pcs,
      rule_kind, rule_p1_pc, rule_p2_pc, rule_act_pc,
      re_base, re_len, re_op, re_a, re_b, re_cls,
      dfa_mode, dfa_acc, dfa_trans
    )
    let mut counts = BatchStats(0, 0, 0, 0, 0)
    let width = if mode == 2 && has_bench_file { bench_file.len() } else { 0usize }
    let generated = if mode == 2 && !has_bench_file { bench_lines } else { 0usize }
    if mode == 2 { counts.started = now_ns() }
    let rc: i32 = run_cli(&compiled,
      var_nbuf, var_noff, var_nlen, arr_nbuf, arr_noff, arr_nlen, &mut pending_fd, &mut spill, bench_jobs,
      fs_ov, fs_len, bindings, n_in_files, &bench_file[0..width], generated, &mut counts,
      out_buf, &mut out_len, output_capacity, false, &mut exit_code
    )
    if pending_fd[0] >= 0 { let _ = close(pending_fd[0]) }
    if mode == 2 && rc == OK {
      if spill[0] >= 0 {
        let _ = close(spill[0])
        stderr_str("phase_awk: REJECTED ERR_CAPACITY\n")
        return 1
      }
      return show_report(&counts, bench_jobs, out_buf, out_len[0], color, dump)
    }
    let status = if rc == OK { publish_result(&mut spill, out_buf, &mut out_len) } else { rc }
    if spill[0] >= 0 { let _ = close(spill[0]) }
    if status != OK {
      stderr_str("phase_awk: REJECTED "); stderr_str(err_name(status)); stderr_str("\n")
      return if status == ERR_ASSIGNMENT { 2 } else { 1 }
    }
    exit_code[0usize]
  }
}
