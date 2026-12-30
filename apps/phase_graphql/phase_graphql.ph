// phase_graphql.ph
// Pure-Phase zero-unsafe GraphQL (October 2021 Spec) lexer, SDL schema parser,
// executable query parser, static validator (fragment cycles, unknown fields,
// missing required args, type mismatches, alias-conflict, unused vars/frags,
// query-depth / alias-bomb / complexity-budget DoS fail-closed), deterministic
// in-memory relational executor with non-null bubbling, canonical JSON emitter,
// and 15-core `par for` 500,000-query benchmark.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (open, lseek, read, close, getenv,
// strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes, Token/AST/Type Tags, and Limits
// ============================================================================

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_BAD_ESCAPE: i32 = -2i32
const ERR_NUL_BYTE: i32 = -3i32
const ERR_TOKEN_CAP: i32 = -4i32
const ERR_AST_CAP: i32 = -5i32
const ERR_NO_OPERATION: i32 = -6i32
const ERR_DUP_OPERATION: i32 = -7i32
const ERR_LONE_ANON_OP: i32 = -8i32
const ERR_UNKNOWN_OP: i32 = -9i32
const ERR_DUP_FRAGMENT: i32 = -10i32
const ERR_UNKNOWN_FRAGMENT: i32 = -11i32
const ERR_UNUSED_FRAGMENT: i32 = -12i32
const ERR_FRAGMENT_CYCLE: i32 = -13i32
const ERR_UNKNOWN_TYPE: i32 = -14i32
const ERR_UNKNOWN_FIELD: i32 = -15i32
const ERR_LEAF_SELECTION: i32 = -16i32
const ERR_MISSING_SUBSELECTION: i32 = -17i32
const ERR_DUP_ARG: i32 = -18i32
const ERR_UNKNOWN_ARG: i32 = -19i32
const ERR_MISSING_ARG: i32 = -20i32
const ERR_TYPE_MISMATCH: i32 = -21i32
const ERR_DUP_VAR: i32 = -22i32
const ERR_UNKNOWN_VAR: i32 = -23i32
const ERR_UNUSED_VAR: i32 = -24i32
const ERR_UNKNOWN_DIRECTIVE: i32 = -25i32
const ERR_DUP_DIRECTIVE: i32 = -26i32
const ERR_FIELD_CONFLICT: i32 = -27i32
const ERR_MAX_DEPTH: i32 = -28i32
const ERR_MAX_ALIASES: i32 = -29i32
const ERR_MAX_COST: i32 = -30i32
const ERR_BAD_JSON: i32 = -31i32
const ERR_IO: i32 = -32i32
const ERR_SCHEMA_CAP: i32 = -33i32
const ERR_DUP_SCHEMA: i32 = -34i32
const ERR_OUT_CAP: i32 = -35i32

// Token kinds
const TK_EOF: u8 = 0u8
const TK_NAME: u8 = 1u8
const TK_INT: u8 = 2u8
const TK_FLOAT: u8 = 3u8
const TK_STRING: u8 = 4u8
const TK_BANG: u8 = 5u8
const TK_DOLLAR: u8 = 6u8
const TK_AMP: u8 = 7u8
const TK_LPAREN: u8 = 8u8
const TK_RPAREN: u8 = 9u8
const TK_SPREAD: u8 = 10u8
const TK_COLON: u8 = 11u8
const TK_EQ: u8 = 12u8
const TK_AT: u8 = 13u8
const TK_LBRACK: u8 = 14u8
const TK_RBRACK: u8 = 15u8
const TK_LBRACE: u8 = 16u8
const TK_PIPE: u8 = 17u8
const TK_RBRACE: u8 = 18u8

// Schema type kinds
const TY_SCALAR: u8 = 1u8
const TY_ENUM: u8 = 2u8
const TY_OBJECT: u8 = 3u8
const TY_INTERFACE: u8 = 4u8
const TY_INPUT: u8 = 5u8

// Built-in scalar IDs (always indices 0..4 in schema)
const TID_INT: u32 = 0u32
const TID_FLOAT: u32 = 1u32
const TID_STRING: u32 = 2u32
const TID_BOOLEAN: u32 = 3u32
const TID_ID: u32 = 4u32
const NONE_U32: u32 = 4294967295u32

// TypeRef packing:
// base_type_idx: u32 (0..MAX_TYPES-1)
// flags: u8: bit 0 = outer non-null, bit 1 = is list, bit 2 = inner non-null
const TF_NON_NULL: u8 = 1u8
const TF_LIST: u8 = 2u8
const TF_ITEM_NON_NULL: u8 = 4u8

// Value kinds (GraphQL AST values & JSON variable values)
const VK_NULL: u8 = 0u8
const VK_INT: u8 = 1u8
const VK_FLOAT: u8 = 2u8
const VK_STRING: u8 = 3u8
const VK_BOOL: u8 = 4u8
const VK_ENUM: u8 = 5u8
const VK_LIST: u8 = 6u8
const VK_OBJECT: u8 = 7u8
const VK_VAR: u8 = 8u8

// Selection kinds
const SEL_FIELD: u8 = 1u8
const SEL_INLINE_FRAG: u8 = 2u8
const SEL_FRAG_SPREAD: u8 = 3u8

// Operation kinds
const OP_QUERY: u8 = 1u8
const OP_MUTATION: u8 = 2u8

// Default DoS / Arena capacities
const DEFAULT_MAX_DEPTH: u32 = 16u32
const DEFAULT_MAX_ALIASES: u32 = 64u32
const DEFAULT_MAX_COST: u32 = 500u32
const DEFAULT_MAX_TOKENS: usize = 4096usize

const Q_TOK_CAP: usize = 4096usize
const Q_STR_CAP: usize = 16384usize
const Q_OP_CAP: usize = 32usize
const Q_FRAG_CAP: usize = 64usize
const Q_VAR_CAP: usize = 128usize
const Q_SEL_CAP: usize = 1024usize
const Q_ARG_CAP: usize = 512usize
const Q_DIR_CAP: usize = 256usize
const Q_VAL_CAP: usize = 1024usize
const Q_OFIELD_CAP: usize = 512usize

const S_TOK_CAP: usize = 4096usize
const S_STR_CAP: usize = 16384usize
const S_TYPE_CAP: usize = 64usize
const S_FIELD_CAP: usize = 256usize
const S_ARG_CAP: usize = 256usize
const S_ENUM_CAP: usize = 128usize
const S_IMPL_CAP: usize = 128usize
const S_VAL_CAP: usize = 256usize
const S_OFIELD_CAP: usize = 128usize

const JSON_OUT_CAP: usize = 32768usize
const BENCH_N_CHUNKS: usize = 120usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// 2. I/O, ANSI, Hashing, and Byte-Slice Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_BAD_ESCAPE { return "ERR_BAD_ESCAPE" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_TOKEN_CAP { return "ERR_TOKEN_CAP" }
  if rc == ERR_AST_CAP { return "ERR_AST_CAP" }
  if rc == ERR_NO_OPERATION { return "ERR_NO_OPERATION" }
  if rc == ERR_DUP_OPERATION { return "ERR_DUP_OPERATION" }
  if rc == ERR_LONE_ANON_OP { return "ERR_LONE_ANON_OP" }
  if rc == ERR_UNKNOWN_OP { return "ERR_UNKNOWN_OP" }
  if rc == ERR_DUP_FRAGMENT { return "ERR_DUP_FRAGMENT" }
  if rc == ERR_UNKNOWN_FRAGMENT { return "ERR_UNKNOWN_FRAGMENT" }
  if rc == ERR_UNUSED_FRAGMENT { return "ERR_UNUSED_FRAGMENT" }
  if rc == ERR_FRAGMENT_CYCLE { return "ERR_FRAGMENT_CYCLE" }
  if rc == ERR_UNKNOWN_TYPE { return "ERR_UNKNOWN_TYPE" }
  if rc == ERR_UNKNOWN_FIELD { return "ERR_UNKNOWN_FIELD" }
  if rc == ERR_LEAF_SELECTION { return "ERR_LEAF_SELECTION" }
  if rc == ERR_MISSING_SUBSELECTION { return "ERR_MISSING_SUBSELECTION" }
  if rc == ERR_DUP_ARG { return "ERR_DUP_ARG" }
  if rc == ERR_UNKNOWN_ARG { return "ERR_UNKNOWN_ARG" }
  if rc == ERR_MISSING_ARG { return "ERR_MISSING_ARG" }
  if rc == ERR_TYPE_MISMATCH { return "ERR_TYPE_MISMATCH" }
  if rc == ERR_DUP_VAR { return "ERR_DUP_VAR" }
  if rc == ERR_UNKNOWN_VAR { return "ERR_UNKNOWN_VAR" }
  if rc == ERR_UNUSED_VAR { return "ERR_UNUSED_VAR" }
  if rc == ERR_UNKNOWN_DIRECTIVE { return "ERR_UNKNOWN_DIRECTIVE" }
  if rc == ERR_DUP_DIRECTIVE { return "ERR_DUP_DIRECTIVE" }
  if rc == ERR_FIELD_CONFLICT { return "ERR_FIELD_CONFLICT" }
  if rc == ERR_MAX_DEPTH { return "ERR_MAX_DEPTH" }
  if rc == ERR_MAX_ALIASES { return "ERR_MAX_ALIASES" }
  if rc == ERR_MAX_COST { return "ERR_MAX_COST" }
  if rc == ERR_BAD_JSON { return "ERR_BAD_JSON" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_SCHEMA_CAP { return "ERR_SCHEMA_CAP" }
  if rc == ERR_DUP_SCHEMA { return "ERR_DUP_SCHEMA" }
  if rc == ERR_OUT_CAP { return "ERR_OUT_CAP" }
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

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val < 10u64 {
    if off < buf.len() { buf[off] = (48u64 + val) as u8 }
    return 1usize
  }
  if val < 100u64 {
    if off + 1usize < buf.len() {
      buf[off] = (48u64 + (val / 10u64)) as u8
      buf[off + 1usize] = (48u64 + (val % 10u64)) as u8
    }
    return 2usize
  }
  if val < 1000u64 {
    if off + 2usize < buf.len() {
      let q: u64 = val / 10u64
      buf[off] = (48u64 + (q / 10u64)) as u8
      buf[off + 1usize] = (48u64 + (q % 10u64)) as u8
      buf[off + 2usize] = (48u64 + (val % 10u64)) as u8
    }
    return 3usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < buf.len() { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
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

fn stdout_f64_2(v: f64) -> () {
  let mut x: f64 = v
  if x < 0.0f64 { stdout_str("-"); x = 0.0f64 - x }
  let scaled: u64 = ((x * 100.0f64) + 0.5f64) as u64
  stdout_u64(scaled / 100u64)
  let frac: u64 = scaled % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u64 = (v >> shift) & 15u64
      b[i] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len > buf.len() || off > buf.len() - len { return h0 }
  let s: &[u8] = &buf[off..(off + len)]
  let mut h: u64 = h0
  let mut i: usize = 0usize
  while i + 8usize <= len {
    h = wrapping_mul(h ^ (s[i] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 1usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 2usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 3usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 4usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 5usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 6usize] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (s[i + 7usize] as u64), FNV_PRIME)
    i = i + 8usize
  }
  while i < len {
    h = wrapping_mul(h ^ (s[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let b: u64 = (v >> ((i * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, FNV_PRIME)
  }
  h
}

fn bytes_eq(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  if a_len == 0usize { return true }
  if a_off + a_len > a.len() || b_off + b_len > b.len() { return false }
  if a[a_off] != b[b_off] { return false }
  for i in 1usize..a_len {
    if a[a_off + i] != b[b_off + i] { return false }
  }
  true
}

fn bytes_eq_str(a: &[u8], a_off: usize, a_len: usize, s: str) -> bool {
  if a_len != s.len() { return false }
  if a_off + a_len > a.len() { return false }
  for i in 0usize..a_len {
    if a[a_off + i] != str_byte(s, i) { return false }
  }
  true
}

fn copy_str_to_buf(s: str, dst: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if off + i < dst.len() { dst[off + i] = str_byte(s, i) }
  }
  n
}

fn parse_u64_arg(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    if v > 1844674407370955160u64 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  if v > 9223372036854775807u64 { return -1i64 }
  v as i64
}

fn read_file_bytes(path: &[u8], plen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len() || out_len.len() < 1usize { return ERR_IO }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target && target <= out.len() {
    let nr: i64 = read_fd_range(fd, &mut out[got..target], target - got)
    if nr <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (nr as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

// ============================================================================
// 3. GraphQL October 2021 Spec Lexer
// ============================================================================

fn is_name_start(c: u8) -> bool {
  let lc: u8 = c | 32u8
  (lc >= 97u8 && lc <= 122u8) || c == 95u8
}

fn is_name_cont(c: u8) -> bool {
  let lc: u8 = c | 32u8
  (lc >= 97u8 && lc <= 122u8) || (c >= 48u8 && c <= 57u8) || c == 95u8
}

fn is_digit(c: u8) -> bool {
  c >= 48u8 && c <= 57u8
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn str_pool_push(pool: &mut [u8], pool_len: &mut [usize], b: u8) -> i32
  requires pool_len.len >= 1usize
{
  let pos: usize = pool_len[0usize]
  if pos >= pool.len() { return ERR_AST_CAP }
  pool[pos] = b
  pool_len[0usize] = pos + 1usize
  OK
}

fn decode_block_string(
  src: &[u8], start: usize, end: usize,
  pool: &mut [u8], pool_len: &mut [usize],
  out_off: &mut [u32], out_len: &mut [u32]
) -> i32
  requires pool_len.len >= 1usize
  requires out_off.len >= 1usize
  requires out_len.len >= 1usize
{
  // GraphQL Oct 2021 BlockStringValue algorithm:
  // 1. Unescape \"\"\" -> """ and normalize CRLF / CR -> LF into temp buffer
  region br {
    let raw_cap: usize = (end - start) + 4usize
    let mut raw = alloc<u8>(raw_cap) in br
    let mut rlen: usize = 0usize
    let mut p: usize = start
    while p < end {
      if p >= src.len() { break }
      let c: u8 = src[p]
      if c == 92u8 && p + 3usize < end && p + 3usize < src.len() && src[p + 1usize] == 34u8 && src[p + 2usize] == 34u8 && src[p + 3usize] == 34u8 {
        if rlen + 3usize > raw.len() { return ERR_AST_CAP }
        raw[rlen] = 34u8; raw[rlen + 1usize] = 34u8; raw[rlen + 2usize] = 34u8
        rlen = rlen + 3usize
        p = p + 4usize
      } else if c == 13u8 {
        if rlen >= raw.len() { return ERR_AST_CAP }
        raw[rlen] = 10u8; rlen = rlen + 1usize
        if p + 1usize < end && p + 1usize < src.len() && src[p + 1usize] == 10u8 { p = p + 2usize } else { p = p + 1usize }
      } else {
        if rlen >= raw.len() { return ERR_AST_CAP }
        raw[rlen] = c; rlen = rlen + 1usize; p = p + 1usize
      }
    }
    // 2. Split into line ranges
    let mut l_start = alloc<usize>(256usize) in br
    let mut l_end = alloc<usize>(256usize) in br
    let mut n_lines: usize = 0usize
    let mut lp: usize = 0usize
    while lp <= rlen && n_lines < 256usize {
      let ls: usize = lp
      while lp < rlen && lp < raw.len() && raw[lp] != 10u8 { lp = lp + 1usize }
      l_start[n_lines] = ls
      l_end[n_lines] = lp
      n_lines = n_lines + 1usize
      if lp < rlen { lp = lp + 1usize } else { lp = rlen + 1usize }
    }
    // 3. Compute commonIndent across lines 1..n_lines-1
    let mut common_indent: usize = 1000000usize
    for li in 1usize..n_lines {
      if li >= 256usize { break }
      let ls: usize = l_start[li]
      let le: usize = l_end[li]
      let mut ind: usize = 0usize
      while ls + ind < le && ls + ind < raw.len() && (raw[ls + ind] == 32u8 || raw[ls + ind] == 9u8) {
        ind = ind + 1usize
      }
      if ls + ind < le {
        if ind < common_indent { common_indent = ind }
      }
    }
    if common_indent == 1000000usize { common_indent = 0usize }
    // 4. Trim leading & trailing whitespace-only lines
    let mut first_l: usize = 0usize
    while first_l < n_lines && first_l < 256usize {
      let ls: usize = l_start[first_l]
      let le: usize = l_end[first_l]
      let mut k: usize = ls
      while k < le && k < raw.len() && (raw[k] == 32u8 || raw[k] == 9u8) { k = k + 1usize }
      if k < le { break }
      first_l = first_l + 1usize
    }
    let mut last_l: usize = n_lines
    while last_l > first_l && last_l <= 256usize {
      let ls: usize = l_start[last_l - 1usize]
      let le: usize = l_end[last_l - 1usize]
      let mut k: usize = ls
      while k < le && k < raw.len() && (raw[k] == 32u8 || raw[k] == 9u8) { k = k + 1usize }
      if k < le { break }
      last_l = last_l - 1usize
    }
    // 5. Emit to string pool
    let dst_off: usize = pool_len[0usize]
    for li in first_l..last_l {
      if li >= 256usize { break }
      if li > first_l {
        let rc: i32 = str_pool_push(pool, pool_len, 10u8)
        if rc != OK { return rc }
      }
      let mut ls: usize = l_start[li]
      let le: usize = l_end[li]
      if li > 0usize && common_indent > 0usize {
        let skip: usize = if le - ls < common_indent { le - ls } else { common_indent }
        ls = ls + skip
      }
      for k in ls..le {
        if k >= raw.len() { break }
        let rc: i32 = str_pool_push(pool, pool_len, raw[k])
        if rc != OK { return rc }
      }
    }
    out_off[0usize] = dst_off as u32
    out_len[0usize] = (pool_len[0usize] - dst_off) as u32
    OK
  }
}

fn lex_graphql(
  src: &[u8], src_len: usize, max_tokens: usize, pre_seeded: bool,
  tok_kind: &mut [u8], tok_off: &mut [u32], tok_len: &mut [u32],
  tok_in_pool: &mut [u8], n_tok: &mut [usize],
  pool: &mut [u8], pool_len: &mut [usize]
) -> i32
  requires n_tok.len >= 1usize
  requires pool_len.len >= 1usize
  requires tok_off.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_in_pool.len >= tok_kind.len
{
  let mut pos: usize = 0usize
  let mut cnt: usize = 0usize
  let mut tok_cap: usize = if max_tokens < tok_kind.len() { max_tokens } else { tok_kind.len() }
  if tok_off.len() < tok_cap { tok_cap = tok_off.len() }
  if tok_len.len() < tok_cap { tok_cap = tok_len.len() }
  if tok_in_pool.len() < tok_cap { tok_cap = tok_in_pool.len() }
  let flag_in_pool: u8 = if pre_seeded { 1u8 } else { 0u8 }
  let limit: usize = if src_len < src.len() { src_len } else { src.len() }
  if limit > src.len() { return ERR_SYNTAX }

  // UTF-8 BOM (EF BB BF) skipped if at start
  if limit >= 3usize && src.len() >= 3usize && src[0usize] == 239u8 && src[1usize] == 187u8 && src[2usize] == 191u8 {
    pos = 3usize
  }

  while pos < limit {
    if pos >= src.len() { break }
    let c: u8 = src[pos]
    if c == 0u8 { return ERR_NUL_BYTE }
    // Ignored: space, tab, LF, CR, comma
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 44u8 {
      pos = pos + 1usize
      continue
    }
    // Comment: # until LF/CR
    if c == 35u8 {
      pos = pos + 1usize
      while pos < limit {
        if pos >= src.len() { break }
        let cc: u8 = src[pos]
        if cc == 0u8 { return ERR_NUL_BYTE }
        if cc == 10u8 || cc == 13u8 { break }
        pos = pos + 1usize
      }
      continue
    }
    if cnt >= tok_cap || cnt + 1usize >= tok_cap { return ERR_TOKEN_CAP }
    if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }

    // Name (most common token in GraphQL -- check first!)
    if is_name_start(c) {
      let st: usize = pos
      pos = pos + 1usize
      while pos < limit {
        if pos >= src.len() { break }
        let nc: u8 = src[pos]
        if !is_name_cont(nc) { break }
        pos = pos + 1usize
      }
      if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
      tok_kind[cnt] = TK_NAME
      tok_off[cnt] = st as u32
      tok_len[cnt] = (pos - st) as u32
      tok_in_pool[cnt] = flag_in_pool
      cnt = cnt + 1usize
      continue
    }

    // Single-char punctuators
    let mut pk: u8 = 0u8
    if c == 123u8 { pk = TK_LBRACE }
    else if c == 125u8 { pk = TK_RBRACE }
    else if c == 40u8 { pk = TK_LPAREN }
    else if c == 41u8 { pk = TK_RPAREN }
    else if c == 58u8 { pk = TK_COLON }
    else if c == 33u8 { pk = TK_BANG }
    else if c == 36u8 { pk = TK_DOLLAR }
    else if c == 61u8 { pk = TK_EQ }
    else if c == 64u8 { pk = TK_AT }
    else if c == 91u8 { pk = TK_LBRACK }
    else if c == 93u8 { pk = TK_RBRACK }
    else if c == 38u8 { pk = TK_AMP }
    else if c == 124u8 { pk = TK_PIPE }
    if pk != 0u8 {
      if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
      tok_kind[cnt] = pk
      tok_off[cnt] = pos as u32
      tok_len[cnt] = 1u32
      tok_in_pool[cnt] = flag_in_pool
      cnt = cnt + 1usize
      pos = pos + 1usize
      continue
    }

    if c == 46u8 {
      if limit >= 3usize && pos < limit - 2usize && src.len() >= 3usize && pos < src.len() - 2usize && src[pos + 1usize] == 46u8 && src[pos + 2usize] == 46u8 {
        if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
        tok_kind[cnt] = TK_SPREAD; tok_off[cnt] = pos as u32; tok_len[cnt] = 3u32; tok_in_pool[cnt] = flag_in_pool
        cnt = cnt + 1usize; pos = pos + 3usize; continue
      }
      return ERR_SYNTAX
    }

    // Int / Float
    if c == 45u8 || is_digit(c) {
      let st: usize = pos
      if pos >= src.len() { return ERR_SYNTAX }
      if src[pos] == 45u8 { pos = pos + 1usize }
      if pos >= limit { return ERR_SYNTAX }
      if pos >= src.len() { return ERR_SYNTAX }
      if !is_digit(src[pos]) { return ERR_SYNTAX }
      if src[pos] == 48u8 {
        pos = pos + 1usize
        if pos < limit {
          if pos >= src.len() { return ERR_SYNTAX }
          if is_digit(src[pos]) { return ERR_SYNTAX }
        }
      } else {
        while pos < limit {
          if pos >= src.len() { break }
          if !is_digit(src[pos]) { break }
          pos = pos + 1usize
        }
      }
      let mut is_float: bool = false
      if pos < limit && pos < src.len() {
        if src[pos] == 46u8 {
          is_float = true
          pos = pos + 1usize
          if pos >= limit || pos >= src.len() { return ERR_SYNTAX }
          if !is_digit(src[pos]) { return ERR_SYNTAX }
          while pos < limit {
            if pos >= src.len() { break }
            if !is_digit(src[pos]) { break }
            pos = pos + 1usize
          }
        }
      }
      if pos < limit && pos < src.len() {
        if src[pos] == 101u8 || src[pos] == 69u8 {
          is_float = true
          pos = pos + 1usize
          if pos < limit {
            if pos >= src.len() { return ERR_SYNTAX }
            if src[pos] == 43u8 || src[pos] == 45u8 { pos = pos + 1usize }
          }
          if pos >= limit || pos >= src.len() { return ERR_SYNTAX }
          if !is_digit(src[pos]) { return ERR_SYNTAX }
          while pos < limit {
            if pos >= src.len() { break }
            if !is_digit(src[pos]) { break }
            pos = pos + 1usize
          }
        }
      }
      if pos < limit {
        if pos >= src.len() { return ERR_SYNTAX }
        if is_name_start(src[pos]) || src[pos] == 46u8 { return ERR_SYNTAX }
        if src[pos] == 0u8 { return ERR_NUL_BYTE }
      }
      if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
      tok_kind[cnt] = if is_float { TK_FLOAT } else { TK_INT }
      tok_off[cnt] = st as u32
      tok_len[cnt] = (pos - st) as u32
      tok_in_pool[cnt] = flag_in_pool
      cnt = cnt + 1usize
      continue
    }

    // String or Block String
    if c == 34u8 {
      if limit >= 3usize && pos < limit - 2usize && src.len() >= 3usize && pos < src.len() - 2usize && src[pos + 1usize] == 34u8 && src[pos + 2usize] == 34u8 {
        // Block string
        pos = pos + 3usize
        let bst: usize = pos
        let mut closed: bool = false
        while pos < limit {
          if pos >= src.len() { break }
          if src[pos] == 0u8 { return ERR_NUL_BYTE }
          if limit >= 4usize && pos < limit - 3usize && src.len() >= 4usize && pos < src.len() - 3usize && src[pos] == 92u8 && src[pos + 1usize] == 34u8 && src[pos + 2usize] == 34u8 && src[pos + 3usize] == 34u8 {
            pos = pos + 4usize
            continue
          }
          if limit >= 3usize && pos < limit - 2usize && src.len() >= 3usize && pos < src.len() - 2usize && src[pos] == 34u8 && src[pos + 1usize] == 34u8 && src[pos + 2usize] == 34u8 {
            closed = true
            break
          }
          pos = pos + 1usize
        }
        if !closed { return ERR_SYNTAX }
        let bend: usize = pos
        pos = pos + 3usize
        region tr {
          let mut bo = alloc<u32>(1usize) in tr
          let mut bl = alloc<u32>(1usize) in tr
          let rc: i32 = decode_block_string(src, bst, bend, pool, pool_len, bo, bl)
          if rc != OK { return rc }
          if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
          tok_kind[cnt] = TK_STRING
          tok_off[cnt] = bo[0usize]
          tok_len[cnt] = bl[0usize]
          tok_in_pool[cnt] = 1u8
          cnt = cnt + 1usize
        }
        continue
      }
      // Single-line string
      pos = pos + 1usize
      let dst_off: usize = pool_len[0usize]
      let mut dp: usize = dst_off
      let pool_cap: usize = pool.len()
      let mut closed: bool = false
      while pos < limit {
        let ch: u8 = src[pos]
        if ch == 0u8 { pool_len[0usize] = dp; return ERR_NUL_BYTE }
        if ch == 34u8 { pos = pos + 1usize; closed = true; break }
        if ch == 10u8 || ch == 13u8 { pool_len[0usize] = dp; return ERR_SYNTAX }
        if ch == 92u8 {
          pool_len[0usize] = dp
          pos = pos + 1usize
          if pos >= limit { return ERR_BAD_ESCAPE }
          let esc: u8 = src[pos]
          pos = pos + 1usize
          let mut out_b: u8 = 0u8
          if esc == 34u8 { out_b = 34u8 }
          else if esc == 92u8 { out_b = 92u8 }
          else if esc == 47u8 { out_b = 47u8 }
          else if esc == 98u8 { out_b = 8u8 }
          else if esc == 102u8 { out_b = 12u8 }
          else if esc == 110u8 { out_b = 10u8 }
          else if esc == 114u8 { out_b = 13u8 }
          else if esc == 116u8 { out_b = 9u8 }
          else if esc == 117u8 {
            if limit < 4usize || pos > limit - 4usize { return ERR_BAD_ESCAPE }
            let h0: i32 = hex_val(src[pos])
            let h1: i32 = hex_val(src[pos + 1usize])
            let h2: i32 = hex_val(src[pos + 2usize])
            let h3: i32 = hex_val(src[pos + 3usize])
            if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return ERR_BAD_ESCAPE }
            let cp: u32 = ((h0 as u32) << 12u32) | ((h1 as u32) << 8u32) | ((h2 as u32) << 4u32) | (h3 as u32)
            pos = pos + 4usize
            if cp < 128u32 {
              let rc: i32 = str_pool_push(pool, pool_len, cp as u8)
              if rc != OK { return rc }
            } else if cp < 2048u32 {
              let r1: i32 = str_pool_push(pool, pool_len, (192u32 | (cp >> 6u32)) as u8)
              let r2: i32 = str_pool_push(pool, pool_len, (128u32 | (cp & 63u32)) as u8)
              if r1 != OK || r2 != OK { return ERR_AST_CAP }
            } else {
              let r1: i32 = str_pool_push(pool, pool_len, (224u32 | (cp >> 12u32)) as u8)
              let r2: i32 = str_pool_push(pool, pool_len, (128u32 | ((cp >> 6u32) & 63u32)) as u8)
              let r3: i32 = str_pool_push(pool, pool_len, (128u32 | (cp & 63u32)) as u8)
              if r1 != OK || r2 != OK || r3 != OK { return ERR_AST_CAP }
            }
            dp = pool_len[0usize]
            continue
          } else {
            return ERR_BAD_ESCAPE
          }
          let rc: i32 = str_pool_push(pool, pool_len, out_b)
          if rc != OK { return rc }
          dp = pool_len[0usize]
        } else {
          if dp >= pool_cap { pool_len[0usize] = dp; return ERR_AST_CAP }
          pool[dp] = ch
          dp = dp + 1usize
          pos = pos + 1usize
        }
      }
      pool_len[0usize] = dp
      if !closed { return ERR_SYNTAX }
      if cnt >= tok_kind.len() { return ERR_TOKEN_CAP }
      tok_kind[cnt] = TK_STRING
      tok_off[cnt] = dst_off as u32
      tok_len[cnt] = (dp - dst_off) as u32
      tok_in_pool[cnt] = 1u8
      cnt = cnt + 1usize
      continue
    }

    return ERR_SYNTAX
  }

  tok_kind[cnt] = TK_EOF
  tok_off[cnt] = limit as u32
  tok_len[cnt] = 0u32
  tok_in_pool[cnt] = flag_in_pool
  cnt = cnt + 1usize
  n_tok[0usize] = cnt
  OK
}

// Helper to intern a token's text into a string pool (so all AST/Schema strings live in one pool)
fn intern_tok_w(
  src: &[u8], tok_off: u32, tok_len: u32, in_pool: u8,
  pool: &mut [u8], pool_len: &mut [usize],
  w_u32: &mut [u32]
) -> i32
  requires pool_len.len >= 1usize
  requires w_u32.len >= 2usize
{
  if in_pool != 0u8 {
    w_u32[0usize] = tok_off
    w_u32[1usize] = tok_len
    return OK
  }
  let dst: usize = pool_len[0usize]
  let n: usize = tok_len as usize
  if dst + n > pool.len() { return ERR_AST_CAP }
  let so: usize = tok_off as usize
  for i in 0usize..n {
    pool[dst + i] = src[so + i]
  }
  pool_len[0usize] = dst + n
  w_u32[0usize] = dst as u32
  w_u32[1usize] = tok_len
  OK
}

fn intern_tok(
  src: &[u8], tok_off: u32, tok_len: u32, in_pool: u8,
  pool: &mut [u8], pool_len: &mut [usize],
  out_off: &mut [u32], out_len: &mut [u32]
) -> i32
  requires pool_len.len >= 1usize
  requires out_off.len >= 1usize
  requires out_len.len >= 1usize
{
  if in_pool != 0u8 {
    out_off[0usize] = tok_off
    out_len[0usize] = tok_len
    return OK
  }
  let dst: usize = pool_len[0usize]
  let n: usize = tok_len as usize
  if dst + n > pool.len() { return ERR_AST_CAP }
  let so: usize = tok_off as usize
  for i in 0usize..n {
    pool[dst + i] = src[so + i]
  }
  pool_len[0usize] = dst + n
  out_off[0usize] = dst as u32
  out_len[0usize] = tok_len
  OK
}

fn intern_str_lit(
  s: str, pool: &mut [u8], pool_len: &mut [usize],
  out_off: &mut [u32], out_len: &mut [u32]
) -> i32
  requires pool_len.len >= 1usize
  requires out_off.len >= 1usize
  requires out_len.len >= 1usize
{
  let dst: usize = pool_len[0usize]
  let n: usize = s.len()
  if dst + n > pool.len() { return ERR_SCHEMA_CAP }
  for i in 0usize..n { pool[dst + i] = str_byte(s, i) }
  pool_len[0usize] = dst + n
  out_off[0usize] = dst as u32
  out_len[0usize] = n as u32
  OK
}

fn tok_eq_str(src: &[u8], pool: &[u8], tk_off: u32, tk_len: u32, tk_in_pool: u8, s: str) -> bool {
  if tk_in_pool != 0u8 {
    return bytes_eq_str(pool, tk_off as usize, tk_len as usize, s)
  }
  bytes_eq_str(src, tk_off as usize, tk_len as usize, s)
}

// Pure byte-level keyword matchers (zero str_byte -> 100% pure inside `par for`)
fn is_kw_true(b: &[u8], o: usize, l: usize) -> bool {
  if l != 4usize || 4usize > b.len() || o > b.len() - 4usize { return false }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() < 4usize { return false }
  s[0usize] == 116u8 && s[1usize] == 114u8 && s[2usize] == 117u8 && s[3usize] == 101u8
}
fn is_kw_false(b: &[u8], o: usize, l: usize) -> bool {
  if l != 5usize || 5usize > b.len() || o > b.len() - 5usize { return false }
  let s: &[u8] = &b[o..(o + 5usize)]
  if s.len() < 5usize { return false }
  s[0usize] == 102u8 && s[1usize] == 97u8 && s[2usize] == 108u8 && s[3usize] == 115u8 && s[4usize] == 101u8
}
fn is_kw_null(b: &[u8], o: usize, l: usize) -> bool {
  if l != 4usize || 4usize > b.len() || o > b.len() - 4usize { return false }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() < 4usize { return false }
  s[0usize] == 110u8 && s[1usize] == 117u8 && s[2usize] == 108u8 && s[3usize] == 108u8
}
fn is_kw_on(b: &[u8], o: usize, l: usize) -> bool {
  if l != 2usize || 2usize > b.len() || o > b.len() - 2usize { return false }
  let s: &[u8] = &b[o..(o + 2usize)]
  if s.len() < 2usize { return false }
  s[0usize] == 111u8 && s[1usize] == 110u8
}
fn is_kw_query(b: &[u8], o: usize, l: usize) -> bool {
  if l != 5usize || 5usize > b.len() || o > b.len() - 5usize { return false }
  let s: &[u8] = &b[o..(o + 5usize)]
  if s.len() < 5usize { return false }
  s[0usize] == 113u8 && s[1usize] == 117u8 && s[2usize] == 101u8 && s[3usize] == 114u8 && s[4usize] == 121u8
}
fn is_kw_mutation(b: &[u8], o: usize, l: usize) -> bool {
  if l != 8usize || 8usize > b.len() || o > b.len() - 8usize { return false }
  let s: &[u8] = &b[o..(o + 8usize)]
  if s.len() < 8usize { return false }
  s[0usize] == 109u8 && s[1usize] == 117u8 && s[2usize] == 116u8 && s[3usize] == 97u8 && s[4usize] == 116u8 && s[5usize] == 105u8 && s[6usize] == 111u8 && s[7usize] == 110u8
}
fn is_kw_fragment(b: &[u8], o: usize, l: usize) -> bool {
  if l != 8usize || 8usize > b.len() || o > b.len() - 8usize { return false }
  let s: &[u8] = &b[o..(o + 8usize)]
  if s.len() < 8usize { return false }
  s[0usize] == 102u8 && s[1usize] == 114u8 && s[2usize] == 97u8 && s[3usize] == 103u8 && s[4usize] == 109u8 && s[5usize] == 101u8 && s[6usize] == 110u8 && s[7usize] == 116u8
}
fn is_kw_include(b: &[u8], o: usize, l: usize) -> bool {
  if l != 7usize || 7usize > b.len() || o > b.len() - 7usize { return false }
  let s: &[u8] = &b[o..(o + 7usize)]
  if s.len() < 7usize { return false }
  s[0usize] == 105u8 && s[1usize] == 110u8 && s[2usize] == 99u8 && s[3usize] == 108u8 && s[4usize] == 117u8 && s[5usize] == 100u8 && s[6usize] == 101u8
}
fn is_kw_skip(b: &[u8], o: usize, l: usize) -> bool {
  if l != 4usize || 4usize > b.len() || o > b.len() - 4usize { return false }
  let s: &[u8] = &b[o..(o + 4usize)]
  if s.len() < 4usize { return false }
  s[0usize] == 115u8 && s[1usize] == 107u8 && s[2usize] == 105u8 && s[3usize] == 112u8
}
fn is_kw_if(b: &[u8], o: usize, l: usize) -> bool {
  if l != 2usize || 2usize > b.len() || o > b.len() - 2usize { return false }
  let s: &[u8] = &b[o..(o + 2usize)]
  if s.len() < 2usize { return false }
  s[0usize] == 105u8 && s[1usize] == 102u8
}
fn is_kw_typename(b: &[u8], o: usize, l: usize) -> bool {
  if l != 10usize || 10usize > b.len() || o > b.len() - 10usize { return false }
  let s: &[u8] = &b[o..(o + 10usize)]
  if s.len() < 10usize { return false }
  s[0usize] == 95u8 && s[1usize] == 95u8 && s[2usize] == 116u8 && s[3usize] == 121u8 && s[4usize] == 112u8 && s[5usize] == 101u8 && s[6usize] == 110u8 && s[7usize] == 97u8 && s[8usize] == 109u8 && s[9usize] == 101u8
}
fn is_kw_limit(b: &[u8], o: usize, l: usize) -> bool {
  if l != 5usize || 5usize > b.len() || o > b.len() - 5usize { return false }
  let s: &[u8] = &b[o..(o + 5usize)]
  if s.len() < 5usize { return false }
  s[0usize] == 108u8 && s[1usize] == 105u8 && s[2usize] == 109u8 && s[3usize] == 105u8 && s[4usize] == 116u8
}
fn bytes_eq_same(a: &[u8], a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> bool {
  if a_len != b_len { return false }
  if a_len == 0usize { return true }
  if a_off + a_len > a.len() || b_off + b_len > a.len() { return false }
  if a[a_off] != a[b_off] { return false }
  for i in 1usize..a_len {
    if a[a_off + i] != a[b_off + i] { return false }
  }
  true
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> bool
  requires out.len >= 1usize
{
  if len == 0usize || off + len > buf.len() { return false }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[off] == 45u8 { neg = true; i = 1usize }
  if i >= len { return false }
  let mut v: u64 = 0u64
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    if v > 922337203685477580u64 { return false }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  if neg {
    if v > 9223372036854775808u64 { return false }
    if v == 9223372036854775808u64 { out[0usize] = -9223372036854775807i64 - 1i64 }
    else { out[0usize] = 0i64 - (v as i64) }
  } else {
    if v > 9223372036854775807u64 { return false }
    out[0usize] = v as i64
  }
  true
}

// ============================================================================
// 4. Shared Value Parser (for both SDL default values and Query arguments)
// ============================================================================

fn parse_gql_value(
  src: &[u8], allow_var: bool,
  tok_kind: &[u8], tok_off: &[u32], tok_len: &[u32], tok_in_pool: &[u8],
  cur: &mut [usize], depth: u32,
  pool: &mut [u8], pool_len: &mut [usize],
  v_kind: &mut [u8], v_int: &mut [i64], v_str_off: &mut [u32], v_str_len: &mut [u32],
  v_first: &mut [u32], v_count: &mut [u32], v_next: &mut [u32],
  of_name_off: &mut [u32], of_name_len: &mut [u32], of_val: &mut [u32], of_next: &mut [u32],
  counts: &mut [usize], // [0]=n_val, [1]=n_ofield
  w_u32: &mut [u32], w_i64: &mut [i64]
) -> i32
  requires cur.len >= 1usize
  requires pool_len.len >= 1usize
  requires counts.len >= 2usize
  requires w_u32.len >= 3usize
  requires w_i64.len >= 1usize
{
  if depth > 32u32 { return ERR_MAX_DEPTH }
  let ti: usize = cur[0usize]
  if ti >= tok_kind.len() || ti >= tok_off.len() || ti >= tok_len.len() || ti >= tok_in_pool.len() { return ERR_SYNTAX }
  let k: u8 = tok_kind[ti]
  let vid: usize = counts[0usize]
  if vid >= v_kind.len() || vid >= v_int.len() || vid >= v_str_off.len() || vid >= v_str_len.len() || vid >= v_first.len() || vid >= v_count.len() || vid >= v_next.len() { return ERR_AST_CAP }
  counts[0usize] = vid + 1usize
  v_int[vid] = 0i64
  v_str_off[vid] = 0u32
  v_str_len[vid] = 0u32
  v_first[vid] = NONE_U32
  v_count[vid] = 0u32
  v_next[vid] = NONE_U32

  if k == TK_DOLLAR {
    if !allow_var { return ERR_SYNTAX }
    cur[0usize] = ti + 1usize
    let ni: usize = cur[0usize]
    if ni >= tok_kind.len() || ni >= tok_off.len() || ni >= tok_len.len() || ni >= tok_in_pool.len() { return ERR_SYNTAX }
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let rc: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], pool, pool_len, w_u32)
    if rc != OK { return rc }
    v_kind[vid] = VK_VAR
    v_str_off[vid] = w_u32[0usize]
    v_str_len[vid] = w_u32[1usize]
    cur[0usize] = ni + 1usize
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_INT {
    if !parse_i64_slice(src, tok_off[ti] as usize, tok_len[ti] as usize, w_i64) { return ERR_SYNTAX }
    v_kind[vid] = VK_INT
    v_int[vid] = w_i64[0usize]
    cur[0usize] = ti + 1usize
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_FLOAT {
    let rc: i32 = intern_tok_w(src, tok_off[ti], tok_len[ti], tok_in_pool[ti], pool, pool_len, w_u32)
    if rc != OK { return rc }
    v_kind[vid] = VK_FLOAT
    v_str_off[vid] = w_u32[0usize]
    v_str_len[vid] = w_u32[1usize]
    cur[0usize] = ti + 1usize
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_STRING {
    v_kind[vid] = VK_STRING
    v_str_off[vid] = tok_off[ti]
    v_str_len[vid] = tok_len[ti]
    cur[0usize] = ti + 1usize
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_NAME {
    let to: usize = tok_off[ti] as usize
    let tl: usize = tok_len[ti] as usize
    if is_kw_true(src, to, tl) {
      v_kind[vid] = VK_BOOL; v_int[vid] = 1i64
    } else if is_kw_false(src, to, tl) {
      v_kind[vid] = VK_BOOL; v_int[vid] = 0i64
    } else if is_kw_null(src, to, tl) {
      v_kind[vid] = VK_NULL
    } else {
      let rc: i32 = intern_tok_w(src, tok_off[ti], tok_len[ti], tok_in_pool[ti], pool, pool_len, w_u32)
      if rc != OK { return rc }
      v_kind[vid] = VK_ENUM
      v_str_off[vid] = w_u32[0usize]
      v_str_len[vid] = w_u32[1usize]
    }
    cur[0usize] = ti + 1usize
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_LBRACK {
    v_kind[vid] = VK_LIST
    cur[0usize] = ti + 1usize
    let mut head: u32 = NONE_U32
    let mut tail: u32 = NONE_U32
    let mut n_el: u32 = 0u32
    while tok_kind[cur[0usize]] != TK_RBRACK {
      if tok_kind[cur[0usize]] == TK_EOF { return ERR_SYNTAX }
      let rc: i32 = parse_gql_value(
        src, allow_var, tok_kind, tok_off, tok_len, tok_in_pool, cur, depth + 1u32,
        pool, pool_len, v_kind, v_int, v_str_off, v_str_len, v_first, v_count, v_next,
        of_name_off, of_name_len, of_val, of_next, counts, w_u32, w_i64
      )
      if rc != OK { return rc }
      let eid: u32 = w_u32[2usize]
      if head == NONE_U32 { head = eid } else { v_next[tail as usize] = eid }
      tail = eid
      n_el = n_el + 1u32
    }
    cur[0usize] = cur[0usize] + 1usize
    v_first[vid] = head
    v_count[vid] = n_el
    w_u32[2usize] = vid as u32
    return OK
  }

  if k == TK_LBRACE {
    v_kind[vid] = VK_OBJECT
    cur[0usize] = ti + 1usize
    let mut head: u32 = NONE_U32
    let mut tail: u32 = NONE_U32
    let mut n_f: u32 = 0u32
    while tok_kind[cur[0usize]] != TK_RBRACE {
      let fi: usize = cur[0usize]
      if tok_kind[fi] != TK_NAME { return ERR_SYNTAX }
      let ofid: usize = counts[1usize]
      if ofid >= of_val.len() { return ERR_AST_CAP }
      counts[1usize] = ofid + 1usize
      let rc: i32 = intern_tok_w(src, tok_off[fi], tok_len[fi], tok_in_pool[fi], pool, pool_len, w_u32)
      if rc != OK { return rc }
      of_name_off[ofid] = w_u32[0usize]
      of_name_len[ofid] = w_u32[1usize]
      cur[0usize] = fi + 1usize
      if tok_kind[cur[0usize]] != TK_COLON { return ERR_SYNTAX }
      cur[0usize] = cur[0usize] + 1usize
      let rc2: i32 = parse_gql_value(
        src, allow_var, tok_kind, tok_off, tok_len, tok_in_pool, cur, depth + 1u32,
        pool, pool_len, v_kind, v_int, v_str_off, v_str_len, v_first, v_count, v_next,
        of_name_off, of_name_len, of_val, of_next, counts, w_u32, w_i64
      )
      if rc2 != OK { return rc2 }
      of_val[ofid] = w_u32[2usize]
      of_next[ofid] = NONE_U32
      if head == NONE_U32 { head = ofid as u32 } else { of_next[tail as usize] = ofid as u32 }
      tail = ofid as u32
      n_f = n_f + 1u32
    }
    cur[0usize] = cur[0usize] + 1usize
    v_first[vid] = head
    v_count[vid] = n_f
    w_u32[2usize] = vid as u32
    return OK
  }

  ERR_SYNTAX
}

// ============================================================================
// 5. GraphQL SDL Schema Parser
// ============================================================================

fn pack_name_sig(buf: &[u8], off: usize, len: usize) -> u32 {
  if len == 0usize || len >= 256usize || len > buf.len() || off > buf.len() - len { return len as u32 }
  let b1: u32 = if len >= 2usize { buf[off + 1usize] as u32 } else { 0u32 }
  ((buf[off] as u32) << 24u32) | ((buf[off + len - 1usize] as u32) << 16u32) | (b1 << 8u32) | (len as u32)
}

fn schema_find_type_in_pool(
  pool: &[u8], n_types: usize,
  t_name_off: &[u32], t_name_len: &[u32],
  q_off: usize, q_len: usize
) -> u32 {
  let qsig: u32 = pack_name_sig(pool, q_off, q_len)
  for i in 0usize..n_types {
    if t_name_len[i] == qsig && (q_len <= 3usize || bytes_eq_same(pool, t_name_off[i] as usize, q_len, q_off, q_len)) {
      return i as u32
    }
  }
  NONE_U32
}

fn bytes_eq_tail(a: &[u8], a_off: usize, b: &[u8], b_off: usize, len: usize) -> bool {
  if len <= 3usize { return true }
  if len > a.len() || a_off > a.len() - len || len > b.len() || b_off > b.len() - len { return false }
  let end: usize = len - 1usize
  for i in 2usize..end {
    if a[a_off + i] != b[b_off + i] { return false }
  }
  true
}

fn schema_find_type(
  pool: &[u8], n_types: usize,
  t_name_off: &[u32], t_name_len: &[u32],
  q_buf: &[u8], q_off: usize, q_len: usize
) -> u32 {
  if q_len == 0usize || q_len >= 256usize || q_len > q_buf.len() || q_off > q_buf.len() - q_len { return NONE_U32 }
  let qsig: u32 = pack_name_sig(q_buf, q_off, q_len)
  for i in 0usize..n_types {
    if t_name_len[i] == qsig && (q_len <= 3usize || bytes_eq_tail(pool, t_name_off[i] as usize, q_buf, q_off, q_len)) {
      return i as u32
    }
  }
  NONE_U32
}

fn schema_find_field(
  pool: &[u8],
  t_first_field: &[u32], t_num_fields: &[u32], tid: u32,
  f_name_off: &[u32], f_name_len: &[u32],
  q_buf: &[u8], q_off: usize, q_len: usize
) -> u32 {
  if q_len == 0usize || q_len >= 256usize || q_len > q_buf.len() || q_off > q_buf.len() - q_len { return NONE_U32 }
  let st: usize = t_first_field[tid as usize] as usize
  let n: usize = t_num_fields[tid as usize] as usize
  let qsig: u32 = pack_name_sig(q_buf, q_off, q_len)
  for i in 0usize..n {
    let fi: usize = st + i
    if f_name_len[fi] == qsig && (q_len <= 3usize || bytes_eq_tail(pool, f_name_off[fi] as usize, q_buf, q_off, q_len)) {
      return fi as u32
    }
  }
  NONE_U32
}

fn schema_find_arg(
  pool: &[u8],
  f_first_arg: &[u32], f_num_args: &[u32], fid: u32,
  a_name_off: &[u32], a_name_len: &[u32],
  q_buf: &[u8], q_off: usize, q_len: usize
) -> u32 {
  if q_len == 0usize || q_len >= 256usize || q_len > q_buf.len() || q_off > q_buf.len() - q_len { return NONE_U32 }
  let st: usize = f_first_arg[fid as usize] as usize
  let n: usize = f_num_args[fid as usize] as usize
  let qsig: u32 = pack_name_sig(q_buf, q_off, q_len)
  for i in 0usize..n {
    let ai: usize = st + i
    if a_name_len[ai] == qsig && (q_len <= 3usize || bytes_eq_tail(pool, a_name_off[ai] as usize, q_buf, q_off, q_len)) {
      return ai as u32
    }
  }
  NONE_U32
}

fn schema_has_enum_val(
  pool: &[u8],
  t_first_enum: &[u32], t_num_enums: &[u32], tid: u32,
  e_name_off: &[u32], e_name_len: &[u32],
  q_buf: &[u8], q_off: usize, q_len: usize
) -> bool {
  if q_len == 0usize || q_len > q_buf.len() || q_off > q_buf.len() - q_len { return false }
  let ti: usize = tid as usize
  if ti >= t_first_enum.len() || ti >= t_num_enums.len() { return false }
  let st: usize = t_first_enum[ti] as usize
  let n: usize = t_num_enums[ti] as usize
  let b0: u8 = q_buf[q_off]
  let bl: u8 = q_buf[q_off + q_len - 1usize]
  for i in 0usize..n {
    let ei: usize = st + i
    if ei >= e_name_len.len() || ei >= e_name_off.len() { return false }
    if (e_name_len[ei] as usize) == q_len {
      let eo: usize = e_name_off[ei] as usize
      if q_len <= pool.len() && eo <= pool.len() - q_len && pool[eo] == b0 && pool[eo + q_len - 1usize] == bl && bytes_eq_tail(pool, eo, q_buf, q_off, q_len) {
        return true
      }
    }
  }
  false
}

fn schema_type_implements(
  t_first_impl: &[u32], t_num_impls: &[u32], obj_tid: u32,
  impl_tid: &[u32], iface_tid: u32
) -> bool {
  if obj_tid == iface_tid { return true }
  let st: usize = t_first_impl[obj_tid as usize] as usize
  let n: usize = t_num_impls[obj_tid as usize] as usize
  for i in 0usize..n {
    if impl_tid[st + i] == iface_tid { return true }
  }
  false
}

// Parse a GraphQL TypeRef: Name, Name!, [Name], [Name!], [Name]!, [Name!]!
fn parse_type_ref_w(
  src: &[u8], tok_kind: &[u8], tok_off: &[u32], tok_len: &[u32], tok_in_pool: &[u8],
  cur: &mut [usize], pool: &mut [u8], pool_len: &mut [usize],
  w_u32: &mut [u32], w_u8: &mut [u8]
) -> i32
  requires cur.len >= 1usize
  requires pool_len.len >= 1usize
  requires w_u32.len >= 2usize
  requires w_u8.len >= 1usize
{
  let mut flags: u8 = 0u8
  if tok_kind[cur[0usize]] == TK_LBRACK {
    flags = flags | TF_LIST
    cur[0usize] = cur[0usize] + 1usize
    let ni: usize = cur[0usize]
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let rc: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], pool, pool_len, w_u32)
    if rc != OK { return rc }
    cur[0usize] = ni + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_ITEM_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
    if tok_kind[cur[0usize]] != TK_RBRACK { return ERR_SYNTAX }
    cur[0usize] = cur[0usize] + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
  } else {
    let ni: usize = cur[0usize]
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let rc: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], pool, pool_len, w_u32)
    if rc != OK { return rc }
    cur[0usize] = ni + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
  }
  w_u8[0usize] = flags
  OK
}

fn parse_type_ref_names(
  src: &[u8], tok_kind: &[u8], tok_off: &[u32], tok_len: &[u32], tok_in_pool: &[u8],
  cur: &mut [usize], pool: &mut [u8], pool_len: &mut [usize],
  out_name_off: &mut [u32], out_name_len: &mut [u32], out_flags: &mut [u8]
) -> i32
  requires cur.len >= 1usize
  requires pool_len.len >= 1usize
  requires out_name_off.len >= 1usize
  requires out_name_len.len >= 1usize
  requires out_flags.len >= 1usize
{
  let mut flags: u8 = 0u8
  if tok_kind[cur[0usize]] == TK_LBRACK {
    flags = flags | TF_LIST
    cur[0usize] = cur[0usize] + 1usize
    let ni: usize = cur[0usize]
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let rc: i32 = intern_tok(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], pool, pool_len, out_name_off, out_name_len)
    if rc != OK { return rc }
    cur[0usize] = ni + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_ITEM_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
    if tok_kind[cur[0usize]] != TK_RBRACK { return ERR_SYNTAX }
    cur[0usize] = cur[0usize] + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
  } else {
    let ni: usize = cur[0usize]
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let rc: i32 = intern_tok(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], pool, pool_len, out_name_off, out_name_len)
    if rc != OK { return rc }
    cur[0usize] = ni + 1usize
    if tok_kind[cur[0usize]] == TK_BANG {
      flags = flags | TF_NON_NULL
      cur[0usize] = cur[0usize] + 1usize
    }
  }
  out_flags[0usize] = flags
  OK
}

fn parse_sdl_schema(
  sdl: &[u8], sdl_len: usize,
  s_pool: &mut [u8], s_pool_len: &mut [usize],
  t_kind: &mut [u8], t_name_off: &mut [u32], t_name_len: &mut [u32],
  t_first_field: &mut [u32], t_num_fields: &mut [u32],
  t_first_enum: &mut [u32], t_num_enums: &mut [u32],
  t_first_impl: &mut [u32], t_num_impls: &mut [u32],
  f_name_off: &mut [u32], f_name_len: &mut [u32],
  f_type_id: &mut [u32], f_type_flags: &mut [u8],
  f_first_arg: &mut [u32], f_num_args: &mut [u32], f_def_val: &mut [u32],
  a_name_off: &mut [u32], a_name_len: &mut [u32],
  a_type_id: &mut [u32], a_type_flags: &mut [u8], a_def_val: &mut [u32],
  e_name_off: &mut [u32], e_name_len: &mut [u32],
  impl_tid: &mut [u32],
  sv_kind: &mut [u8], sv_int: &mut [i64], sv_str_off: &mut [u32], sv_str_len: &mut [u32],
  sv_first: &mut [u32], sv_count: &mut [u32], sv_next: &mut [u32],
  sof_name_off: &mut [u32], sof_name_len: &mut [u32], sof_val: &mut [u32], sof_next: &mut [u32],
  s_meta: &mut [usize] // [0]=n_types,[1]=n_fields,[2]=n_args,[3]=n_enums,[4]=n_impls,[5]=query_tid,[6]=mut_tid,[7]=n_sv,[8]=n_sof
) -> i32
  requires s_pool_len.len >= 1usize
  requires s_meta.len >= 9usize
  requires t_kind.len >= 64usize
  requires t_name_off.len >= 64usize
  requires t_name_len.len >= 64usize
  requires t_first_field.len >= 64usize
  requires t_num_fields.len >= 64usize
  requires t_first_enum.len >= 64usize
  requires t_num_enums.len >= 64usize
  requires t_first_impl.len >= 64usize
  requires t_num_impls.len >= 64usize
  requires f_name_off.len >= 256usize
  requires f_name_len.len >= 256usize
  requires f_type_id.len >= 256usize
  requires f_type_flags.len >= 256usize
  requires f_first_arg.len >= 256usize
  requires f_num_args.len >= 256usize
  requires f_def_val.len >= 256usize
  requires a_name_off.len >= 256usize
  requires a_name_len.len >= 256usize
  requires a_type_id.len >= 256usize
  requires a_type_flags.len >= 256usize
  requires a_def_val.len >= 256usize
  requires e_name_off.len >= 128usize
  requires e_name_len.len >= 128usize
  requires impl_tid.len >= 128usize
{
  region sr {
    let mut tok_kind = alloc<u8>(S_TOK_CAP) in sr
    let mut tok_off = alloc<u32>(S_TOK_CAP) in sr
    let mut tok_len = alloc<u32>(S_TOK_CAP) in sr
    let mut tok_in_pool = alloc<u8>(S_TOK_CAP) in sr
    let mut n_tok = alloc<usize>(1usize) in sr
    s_pool_len[0usize] = 0usize
    let lrc: i32 = lex_graphql(sdl, sdl_len, S_TOK_CAP, false, tok_kind, tok_off, tok_len, tok_in_pool, n_tok, s_pool, s_pool_len)
    if lrc != OK { return lrc }

    // Pre-register built-in scalars: Int, Float, String, Boolean, ID
    let mut oo = alloc<u32>(1usize) in sr
    let mut ol = alloc<u32>(1usize) in sr
    for bi in 0usize..5usize {
      let bname: str = if bi == 0usize { "Int" } else if bi == 1usize { "Float" } else if bi == 2usize { "String" } else if bi == 3usize { "Boolean" } else { "ID" }
      let rc: i32 = intern_str_lit(bname, s_pool, s_pool_len, oo, ol)
      if rc != OK { return rc }
      t_kind[bi] = TY_SCALAR
      t_name_off[bi] = oo[0usize]
      t_name_len[bi] = pack_name_sig(s_pool, oo[0usize] as usize, ol[0usize] as usize)
      t_first_field[bi] = 0u32; t_num_fields[bi] = 0u32
      t_first_enum[bi] = 0u32; t_num_enums[bi] = 0u32
      t_first_impl[bi] = 0u32; t_num_impls[bi] = 0u32
    }

    let mut n_types: usize = 5usize
    let mut n_fields: usize = 0usize
    let mut n_args: usize = 0usize
    let mut n_enums: usize = 0usize
    let mut n_impls: usize = 0usize
    let mut q_name_off: u32 = NONE_U32
    let mut q_name_len: u32 = 0u32
    let mut m_name_off: u32 = NONE_U32
    let mut m_name_len: u32 = 0u32

    // Deferred type name resolution tables
    let mut f_tname_off = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_tname_len = alloc<u32>(S_FIELD_CAP) in sr
    let mut a_tname_off = alloc<u32>(S_ARG_CAP) in sr
    let mut a_tname_len = alloc<u32>(S_ARG_CAP) in sr
    let mut impl_name_off = alloc<u32>(S_IMPL_CAP) in sr
    let mut impl_name_len = alloc<u32>(S_IMPL_CAP) in sr

    let mut cur = alloc<usize>(1usize) in sr
    let mut v_counts = alloc<usize>(2usize) in sr
    let mut tf = alloc<u8>(1usize) in sr
    let mut w_u32 = alloc<u32>(8usize) in sr
    let mut w_i64 = alloc<i64>(2usize) in sr
    cur[0usize] = 0usize
    v_counts[0usize] = 0usize
    v_counts[1usize] = 0usize

    let mut c_s: usize = cur[0usize]
    while c_s < 4096usize && tok_kind[c_s] != TK_EOF {
      // Optional description string
      if tok_kind[c_s] == TK_STRING { c_s = c_s + 1usize; cur[0usize] = c_s }
      let ti: usize = c_s
      if ti >= 4096usize || tok_kind[ti] != TK_NAME { return ERR_SYNTAX }

      if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "schema") {
        c_s = ti + 1usize
        cur[0usize] = c_s
        if c_s >= 4096usize || tok_kind[c_s] != TK_LBRACE { return ERR_SYNTAX }
        c_s = c_s + 1usize
        cur[0usize] = c_s
        while c_s < 4096usize && tok_kind[c_s] != TK_RBRACE {
          let oi: usize = c_s
          if oi >= 4096usize || tok_kind[oi] != TK_NAME { return ERR_SYNTAX }
          let is_q: bool = tok_eq_str(sdl, s_pool, tok_off[oi], tok_len[oi], tok_in_pool[oi], "query")
          let is_m: bool = tok_eq_str(sdl, s_pool, tok_off[oi], tok_len[oi], tok_in_pool[oi], "mutation")
          c_s = oi + 1usize
          cur[0usize] = c_s
          if c_s >= 4096usize || tok_kind[c_s] != TK_COLON { return ERR_SYNTAX }
          c_s = c_s + 1usize
          cur[0usize] = c_s
          let tni: usize = c_s
          if tni >= 4096usize || tok_kind[tni] != TK_NAME { return ERR_SYNTAX }
          let rc: i32 = intern_tok(sdl, tok_off[tni], tok_len[tni], tok_in_pool[tni], s_pool, s_pool_len, oo, ol)
          if rc != OK { return rc }
          if is_q { q_name_off = oo[0usize]; q_name_len = ol[0usize] }
          else if is_m { m_name_off = oo[0usize]; m_name_len = ol[0usize] }
          c_s = tni + 1usize
          cur[0usize] = c_s
        }
        c_s = c_s + 1usize
        cur[0usize] = c_s
        continue
      }

      let mut kind: u8 = 0u8
      if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "scalar") { kind = TY_SCALAR }
      else if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "enum") { kind = TY_ENUM }
      else if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "type") { kind = TY_OBJECT }
      else if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "interface") { kind = TY_INTERFACE }
      else if tok_eq_str(sdl, s_pool, tok_off[ti], tok_len[ti], tok_in_pool[ti], "input") { kind = TY_INPUT }
      else { return ERR_SYNTAX }

      c_s = ti + 1usize
      cur[0usize] = c_s
      let ni: usize = c_s
      if ni >= 4096usize || tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
      if n_types >= S_TYPE_CAP { return ERR_SCHEMA_CAP }
      let rc_n: i32 = intern_tok(sdl, tok_off[ni], tok_len[ni], tok_in_pool[ni], s_pool, s_pool_len, oo, ol)
      if rc_n != OK { return rc_n }
      if schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, oo[0usize] as usize, ol[0usize] as usize) != NONE_U32 {
        return ERR_DUP_SCHEMA
      }
      let tid: usize = n_types
      if tid >= 64usize { return ERR_SCHEMA_CAP }
      n_types = n_types + 1usize
      t_kind[tid] = kind
      if ol[0usize] >= 256u32 { return ERR_SCHEMA_CAP }
      t_name_off[tid] = oo[0usize]
      t_name_len[tid] = pack_name_sig(s_pool, oo[0usize] as usize, ol[0usize] as usize)
      t_first_field[tid] = n_fields as u32; t_num_fields[tid] = 0u32
      t_first_enum[tid] = n_enums as u32; t_num_enums[tid] = 0u32
      t_first_impl[tid] = n_impls as u32; t_num_impls[tid] = 0u32
      c_s = ni + 1usize
      cur[0usize] = c_s

      if kind == TY_SCALAR { continue }

      if kind == TY_OBJECT && c_s < 4096usize && tok_kind[c_s] == TK_NAME && tok_eq_str(sdl, s_pool, tok_off[c_s], tok_len[c_s], tok_in_pool[c_s], "implements") {
        c_s = c_s + 1usize
        cur[0usize] = c_s
        if c_s < 4096usize && tok_kind[c_s] == TK_AMP { c_s = c_s + 1usize; cur[0usize] = c_s }
        let mut first_i: bool = true
        while first_i || (c_s < 4096usize && tok_kind[c_s] == TK_AMP) {
          if !first_i { c_s = c_s + 1usize; cur[0usize] = c_s }
          first_i = false
          let ii: usize = c_s
          if ii >= 4096usize || tok_kind[ii] != TK_NAME { return ERR_SYNTAX }
          if n_impls >= S_IMPL_CAP { return ERR_SCHEMA_CAP }
          let rc_i: i32 = intern_tok(sdl, tok_off[ii], tok_len[ii], tok_in_pool[ii], s_pool, s_pool_len, oo, ol)
          if rc_i != OK { return rc_i }
          impl_name_off[n_impls] = oo[0usize]
          impl_name_len[n_impls] = ol[0usize]
          n_impls = n_impls + 1usize
          t_num_impls[tid] = t_num_impls[tid] + 1u32
          c_s = ii + 1usize
          cur[0usize] = c_s
        }
      }

      if c_s >= 4096usize || tok_kind[c_s] != TK_LBRACE { return ERR_SYNTAX }
      c_s = c_s + 1usize
      cur[0usize] = c_s

      if kind == TY_ENUM {
        while c_s < 4096usize && tok_kind[c_s] != TK_RBRACE {
          if tok_kind[c_s] == TK_STRING { c_s = c_s + 1usize; cur[0usize] = c_s }
          let ei: usize = c_s
          if ei >= 4096usize || tok_kind[ei] != TK_NAME { return ERR_SYNTAX }
          if n_enums >= S_ENUM_CAP { return ERR_SCHEMA_CAP }
          let rc_e: i32 = intern_tok(sdl, tok_off[ei], tok_len[ei], tok_in_pool[ei], s_pool, s_pool_len, oo, ol)
          if rc_e != OK { return rc_e }
          e_name_off[n_enums] = oo[0usize]
          e_name_len[n_enums] = ol[0usize]
          n_enums = n_enums + 1usize
          t_num_enums[tid] = t_num_enums[tid] + 1u32
          c_s = ei + 1usize
          cur[0usize] = c_s
        }
        c_s = c_s + 1usize
        cur[0usize] = c_s
        continue
      }

      // OBJECT, INTERFACE, or INPUT fields
      while c_s < 4096usize && tok_kind[c_s] != TK_RBRACE {
        if tok_kind[c_s] == TK_STRING { c_s = c_s + 1usize; cur[0usize] = c_s }
        let fi: usize = c_s
        if fi >= 4096usize || tok_kind[fi] != TK_NAME { return ERR_SYNTAX }
        if n_fields >= S_FIELD_CAP { return ERR_SCHEMA_CAP }
        let rc_f: i32 = intern_tok(sdl, tok_off[fi], tok_len[fi], tok_in_pool[fi], s_pool, s_pool_len, oo, ol)
        if rc_f != OK { return rc_f }
        let fid: usize = n_fields
        if fid >= 256usize { return ERR_SCHEMA_CAP }
        n_fields = n_fields + 1usize
        if ol[0usize] >= 256u32 { return ERR_SCHEMA_CAP }
        f_name_off[fid] = oo[0usize]
        f_name_len[fid] = pack_name_sig(s_pool, oo[0usize] as usize, ol[0usize] as usize)
        f_first_arg[fid] = n_args as u32
        f_num_args[fid] = 0u32
        f_def_val[fid] = NONE_U32
        t_num_fields[tid] = t_num_fields[tid] + 1u32
        c_s = fi + 1usize
        cur[0usize] = c_s

        // Optional field arguments (OBJECT / INTERFACE)
        if kind != TY_INPUT && c_s < 4096usize && tok_kind[c_s] == TK_LPAREN {
          c_s = c_s + 1usize
          cur[0usize] = c_s
          while c_s < 4096usize && tok_kind[c_s] != TK_RPAREN {
            if tok_kind[c_s] == TK_STRING { c_s = c_s + 1usize; cur[0usize] = c_s }
            let ai: usize = c_s
            if ai >= 4096usize || tok_kind[ai] != TK_NAME { return ERR_SYNTAX }
            if n_args >= S_ARG_CAP { return ERR_SCHEMA_CAP }
            let rc_a: i32 = intern_tok(sdl, tok_off[ai], tok_len[ai], tok_in_pool[ai], s_pool, s_pool_len, oo, ol)
            if rc_a != OK { return rc_a }
            let aid: usize = n_args
            if aid >= 256usize { return ERR_SCHEMA_CAP }
            n_args = n_args + 1usize
            if ol[0usize] >= 256u32 { return ERR_SCHEMA_CAP }
            a_name_off[aid] = oo[0usize]
            a_name_len[aid] = pack_name_sig(s_pool, oo[0usize] as usize, ol[0usize] as usize)
            a_def_val[aid] = NONE_U32
            f_num_args[fid] = f_num_args[fid] + 1u32
            c_s = ai + 1usize
            cur[0usize] = c_s
            if c_s >= 4096usize || tok_kind[c_s] != TK_COLON { return ERR_SYNTAX }
            c_s = c_s + 1usize
            cur[0usize] = c_s
            let rc_at: i32 = parse_type_ref_names(sdl, tok_kind, tok_off, tok_len, tok_in_pool, cur, s_pool, s_pool_len, oo, ol, tf)
            if rc_at != OK { return rc_at }
            c_s = cur[0usize]
            a_tname_off[aid] = oo[0usize]
            a_tname_len[aid] = ol[0usize]
            a_type_flags[aid] = tf[0usize]
            if c_s < 4096usize && tok_kind[c_s] == TK_EQ {
              c_s = c_s + 1usize
              cur[0usize] = c_s
              let rc_dv: i32 = parse_gql_value(
                sdl, false, tok_kind, tok_off, tok_len, tok_in_pool, cur, 0u32,
                s_pool, s_pool_len, sv_kind, sv_int, sv_str_off, sv_str_len, sv_first, sv_count, sv_next,
                sof_name_off, sof_name_len, sof_val, sof_next, v_counts, w_u32, w_i64
              )
              if rc_dv != OK { return rc_dv }
              c_s = cur[0usize]
              a_def_val[aid] = w_u32[2usize]
            }
          }
          c_s = c_s + 1usize
          cur[0usize] = c_s
        }

        if c_s >= 4096usize || tok_kind[c_s] != TK_COLON { return ERR_SYNTAX }
        c_s = c_s + 1usize
        cur[0usize] = c_s
        let rc_ft: i32 = parse_type_ref_names(sdl, tok_kind, tok_off, tok_len, tok_in_pool, cur, s_pool, s_pool_len, oo, ol, tf)
        if rc_ft != OK { return rc_ft }
        c_s = cur[0usize]
        f_tname_off[fid] = oo[0usize]
        f_tname_len[fid] = ol[0usize]
        f_type_flags[fid] = tf[0usize]

        if kind == TY_INPUT && c_s < 4096usize && tok_kind[c_s] == TK_EQ {
          c_s = c_s + 1usize
          cur[0usize] = c_s
          let rc_dv: i32 = parse_gql_value(
            sdl, false, tok_kind, tok_off, tok_len, tok_in_pool, cur, 0u32,
            s_pool, s_pool_len, sv_kind, sv_int, sv_str_off, sv_str_len, sv_first, sv_count, sv_next,
            sof_name_off, sof_name_len, sof_val, sof_next, v_counts, w_u32, w_i64
          )
          if rc_dv != OK { return rc_dv }
          c_s = cur[0usize]
          f_def_val[fid] = w_u32[2usize]
        }
      }
      c_s = c_s + 1usize
      cur[0usize] = c_s
    }

    // Resolve all field, arg, and implements type names
    for fi in 0usize..n_fields {
      let tid: u32 = schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, f_tname_off[fi] as usize, f_tname_len[fi] as usize)
      if tid == NONE_U32 { return ERR_UNKNOWN_TYPE }
      f_type_id[fi] = tid
    }
    for ai in 0usize..n_args {
      let tid: u32 = schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, a_tname_off[ai] as usize, a_tname_len[ai] as usize)
      if tid == NONE_U32 { return ERR_UNKNOWN_TYPE }
      a_type_id[ai] = tid
    }
    for ii in 0usize..n_impls {
      let tid: u32 = schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, impl_name_off[ii] as usize, impl_name_len[ii] as usize)
      if tid == NONE_U32 || t_kind[tid as usize] != TY_INTERFACE { return ERR_UNKNOWN_TYPE }
      impl_tid[ii] = tid
    }

    // Resolve root Query / Mutation types
    let mut query_tid: u32 = NONE_U32
    if q_name_off != NONE_U32 {
      query_tid = schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, q_name_off as usize, q_name_len as usize)
    } else {
      let mut qb = alloc<u8>(8usize) in sr
      let qn: usize = copy_str_to_buf("Query", qb, 0usize)
      query_tid = schema_find_type(s_pool, n_types, t_name_off, t_name_len, qb, 0usize, qn)
    }
    let mut mut_tid: u32 = NONE_U32
    if m_name_off != NONE_U32 {
      mut_tid = schema_find_type_in_pool(s_pool, n_types, t_name_off, t_name_len, m_name_off as usize, m_name_len as usize)
    } else {
      let mut mb = alloc<u8>(12usize) in sr
      let mn: usize = copy_str_to_buf("Mutation", mb, 0usize)
      mut_tid = schema_find_type(s_pool, n_types, t_name_off, t_name_len, mb, 0usize, mn)
    }

    s_meta[0usize] = n_types
    s_meta[1usize] = n_fields
    s_meta[2usize] = n_args
    s_meta[3usize] = n_enums
    s_meta[4usize] = n_impls
    s_meta[5usize] = query_tid as usize
    s_meta[6usize] = mut_tid as usize
    s_meta[7usize] = v_counts[0usize]
    s_meta[8usize] = v_counts[1usize]
    OK
  }
}

// ============================================================================
// 6. GraphQL Executable Document (Query / Mutation / Fragment) Parser
// ============================================================================

fn parse_directives(
  src: &[u8], tok_kind: &[u8], tok_off: &[u32], tok_len: &[u32], tok_in_pool: &[u8],
  cur: &mut [usize], q_pool: &mut [u8], q_pool_len: &mut [usize],
  d_name_off: &mut [u32], d_name_len: &mut [u32],
  d_first_arg: &mut [u32], d_num_args: &mut [u32], d_next: &mut [u32],
  qa_name_off: &mut [u32], qa_name_len: &mut [u32], qa_val: &mut [u32], qa_next: &mut [u32],
  qv_kind: &mut [u8], qv_int: &mut [i64], qv_str_off: &mut [u32], qv_str_len: &mut [u32],
  qv_first: &mut [u32], qv_count: &mut [u32], qv_next: &mut [u32],
  qof_name_off: &mut [u32], qof_name_len: &mut [u32], qof_val: &mut [u32], qof_next: &mut [u32],
  q_counts: &mut [usize], // [0]=n_op,[1]=n_frag,[2]=n_var,[3]=n_sel,[4]=n_arg,[5]=n_dir,[6]=n_val,[7]=n_of
  w_u32: &mut [u32], w_i64: &mut [i64]
) -> i32
  requires cur.len >= 1usize
  requires q_pool_len.len >= 1usize
  requires q_counts.len >= 8usize
  requires w_u32.len >= 5usize
  requires w_i64.len >= 1usize
{
  let mut head: u32 = NONE_U32
  let mut tail: u32 = NONE_U32
  let mut c_d: usize = cur[0usize]
  while c_d < tok_kind.len() && tok_kind[c_d] == TK_AT {
    c_d = c_d + 1usize
    cur[0usize] = c_d
    let ni: usize = c_d
    if ni >= tok_kind.len() || ni >= tok_off.len() || ni >= tok_len.len() || ni >= tok_in_pool.len() { return ERR_SYNTAX }
    if tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
    let did: usize = q_counts[5usize]
    if did >= d_name_off.len() || did >= d_name_len.len() || did >= d_first_arg.len() || did >= d_num_args.len() || did >= d_next.len() { return ERR_AST_CAP }
    q_counts[5usize] = did + 1usize
    let rc: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], q_pool, q_pool_len, w_u32)
    if rc != OK { return rc }
    d_name_off[did] = w_u32[0usize]
    d_name_len[did] = w_u32[1usize]
    d_first_arg[did] = NONE_U32
    d_num_args[did] = 0u32
    d_next[did] = NONE_U32
    c_d = ni + 1usize
    cur[0usize] = c_d

    if c_d < tok_kind.len() && tok_kind[c_d] == TK_LPAREN {
      c_d = c_d + 1usize
      cur[0usize] = c_d
      if c_d >= tok_kind.len() || tok_kind[c_d] == TK_RPAREN { return ERR_SYNTAX }
      let mut ahead: u32 = NONE_U32
      let mut atail: u32 = NONE_U32
      while c_d < tok_kind.len() && tok_kind[c_d] != TK_RPAREN {
        let ai: usize = c_d
        if ai >= tok_kind.len() || ai >= tok_off.len() || ai >= tok_len.len() || ai >= tok_in_pool.len() { return ERR_SYNTAX }
        if tok_kind[ai] != TK_NAME { return ERR_SYNTAX }
        let qaid: usize = q_counts[4usize]
        if qaid >= qa_name_off.len() || qaid >= qa_name_len.len() || qaid >= qa_val.len() || qaid >= qa_next.len() { return ERR_AST_CAP }
        q_counts[4usize] = qaid + 1usize
        let rca: i32 = intern_tok_w(src, tok_off[ai], tok_len[ai], tok_in_pool[ai], q_pool, q_pool_len, w_u32)
        if rca != OK { return rca }
        qa_name_off[qaid] = w_u32[0usize]
        qa_name_len[qaid] = w_u32[1usize]
        qa_next[qaid] = NONE_U32
        c_d = ai + 1usize
        cur[0usize] = c_d
        if c_d >= tok_kind.len() || tok_kind[c_d] != TK_COLON { return ERR_SYNTAX }
        c_d = c_d + 1usize
        cur[0usize] = c_d
        let mut rcv: i32 = OK
        region rqc {
          let mut b_qc = alloc<usize>(2usize) in rqc
          b_qc[0usize] = q_counts[6usize]; b_qc[1usize] = q_counts[7usize]
          rcv = parse_gql_value(
            src, true, tok_kind, tok_off, tok_len, tok_in_pool, cur, 0u32,
            q_pool, q_pool_len, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
            qof_name_off, qof_name_len, qof_val, qof_next, b_qc, w_u32, w_i64
          )
          q_counts[6usize] = b_qc[0usize]; q_counts[7usize] = b_qc[1usize]
        }
        if rcv != OK { return rcv }
        c_d = cur[0usize]
        qa_val[qaid] = w_u32[2usize]
        if ahead == NONE_U32 { ahead = qaid as u32 } else { let ati: usize = atail as usize; if ati < qa_next.len() { qa_next[ati] = qaid as u32 } }
        atail = qaid as u32
        d_num_args[did] = d_num_args[did] + 1u32
      }
      c_d = c_d + 1usize
      cur[0usize] = c_d
      d_first_arg[did] = ahead
    }

    if head == NONE_U32 { head = did as u32 } else { let tli: usize = tail as usize; if tli < d_next.len() { d_next[tli] = did as u32 } }
    tail = did as u32
  }
  w_u32[4usize] = head
  OK
}

fn parse_selection_set(
  src: &[u8], tok_kind: &[u8], tok_off: &[u32], tok_len: &[u32], tok_in_pool: &[u8],
  cur: &mut [usize], parse_depth: u32,
  q_pool: &mut [u8], q_pool_len: &mut [usize],
  sel_kind: &mut [u8], sel_alias_off: &mut [u32], sel_alias_len: &mut [u32],
  sel_name_off: &mut [u32], sel_name_len: &mut [u32],
  sel_first_arg: &mut [u32], sel_num_args: &mut [u32],
  sel_first_dir: &mut [u32], sel_first_child: &mut [u32], sel_next: &mut [u32],
  qa_name_off: &mut [u32], qa_name_len: &mut [u32], qa_val: &mut [u32], qa_next: &mut [u32],
  d_name_off: &mut [u32], d_name_len: &mut [u32], d_first_arg: &mut [u32], d_num_args: &mut [u32], d_next: &mut [u32],
  qv_kind: &mut [u8], qv_int: &mut [i64], qv_str_off: &mut [u32], qv_str_len: &mut [u32],
  qv_first: &mut [u32], qv_count: &mut [u32], qv_next: &mut [u32],
  qof_name_off: &mut [u32], qof_name_len: &mut [u32], qof_val: &mut [u32], qof_next: &mut [u32],
  q_counts: &mut [usize],
  w_u32: &mut [u32], w_i64: &mut [i64]
) -> i32
  requires cur.len >= 1usize
  requires q_pool_len.len >= 1usize
  requires q_counts.len >= 8usize
  requires w_u32.len >= 5usize
  requires w_i64.len >= 1usize
  requires tok_off.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_in_pool.len >= tok_kind.len
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_num_args.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
{
  if parse_depth > 64u32 { return ERR_MAX_DEPTH }
  let mut ci: usize = cur[0usize]
  if ci >= tok_kind.len() || tok_kind[ci] != TK_LBRACE { return ERR_SYNTAX }
  ci = ci + 1usize
  if ci >= tok_kind.len() || tok_kind[ci] == TK_RBRACE { cur[0usize] = ci; return ERR_SYNTAX }

  let mut head: u32 = NONE_U32
  let mut tail: u32 = NONE_U32

  while ci < tok_kind.len() && tok_kind[ci] != TK_RBRACE {
    let ti: usize = ci
    if ti >= tok_kind.len() { cur[0usize] = ci; return ERR_SYNTAX }
    if tok_kind[ti] == TK_EOF { cur[0usize] = ci; return ERR_SYNTAX }
    let sid: usize = q_counts[3usize]
    if sid >= sel_kind.len() { cur[0usize] = ci; return ERR_AST_CAP }
    q_counts[3usize] = sid + 1usize
    sel_alias_off[sid] = NONE_U32; sel_alias_len[sid] = 0u32
    sel_first_arg[sid] = NONE_U32; sel_num_args[sid] = 0u32
    sel_first_child[sid] = NONE_U32; sel_next[sid] = NONE_U32

    if tok_kind[ti] == TK_SPREAD {
      ci = ti + 1usize
      let ni: usize = ci
      if ni >= tok_kind.len() { cur[0usize] = ci; return ERR_SYNTAX }
      if tok_kind[ni] == TK_NAME && !is_kw_on(src, tok_off[ni] as usize, tok_len[ni] as usize) {
        sel_kind[sid] = SEL_FRAG_SPREAD
        if tok_in_pool[ni] != 0u8 {
          sel_name_off[sid] = tok_off[ni]
          sel_name_len[sid] = tok_len[ni]
        } else {
          let rc: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], 0u8, q_pool, q_pool_len, w_u32)
          if rc != OK { cur[0usize] = ci; return rc }
          sel_name_off[sid] = w_u32[0usize]
          sel_name_len[sid] = w_u32[1usize]
        }
        ci = ni + 1usize
        w_u32[4usize] = NONE_U32
        if ci < tok_kind.len() && tok_kind[ci] == TK_AT {
          cur[0usize] = ci
          let rcd: i32 = parse_directives(
            src, tok_kind, tok_off, tok_len, tok_in_pool, cur, q_pool, q_pool_len,
            d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
            qa_name_off, qa_name_len, qa_val, qa_next,
            qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
            qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
          )
          if rcd != OK { return rcd }
          ci = cur[0usize]
        }
        sel_first_dir[sid] = w_u32[4usize]
      } else {
        sel_kind[sid] = SEL_INLINE_FRAG
        if tok_kind[ni] == TK_NAME && is_kw_on(src, tok_off[ni] as usize, tok_len[ni] as usize) {
          ci = ni + 1usize
          let tci: usize = ci
          if tci >= tok_kind.len() || tok_kind[tci] != TK_NAME { cur[0usize] = ci; return ERR_SYNTAX }
          if tok_in_pool[tci] != 0u8 {
            sel_name_off[sid] = tok_off[tci]
            sel_name_len[sid] = tok_len[tci]
          } else {
            let rc: i32 = intern_tok_w(src, tok_off[tci], tok_len[tci], 0u8, q_pool, q_pool_len, w_u32)
            if rc != OK { cur[0usize] = ci; return rc }
            sel_name_off[sid] = w_u32[0usize]
            sel_name_len[sid] = w_u32[1usize]
          }
          ci = tci + 1usize
        } else {
          sel_name_off[sid] = NONE_U32
          sel_name_len[sid] = 0u32
        }
        w_u32[4usize] = NONE_U32
        if ci < tok_kind.len() && tok_kind[ci] == TK_AT {
          cur[0usize] = ci
          let rcd: i32 = parse_directives(
            src, tok_kind, tok_off, tok_len, tok_in_pool, cur, q_pool, q_pool_len,
            d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
            qa_name_off, qa_name_len, qa_val, qa_next,
            qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
            qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
          )
          if rcd != OK { return rcd }
          ci = cur[0usize]
        }
        sel_first_dir[sid] = w_u32[4usize]
        cur[0usize] = ci
        let rcs: i32 = parse_selection_set(
          src, tok_kind, tok_off, tok_len, tok_in_pool, cur, parse_depth + 1u32,
          q_pool, q_pool_len, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
          sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        if rcs != OK { return rcs }
        ci = cur[0usize]
        sel_first_child[sid] = w_u32[3usize]
      }
    } else if tok_kind[ti] == TK_NAME {
      sel_kind[sid] = SEL_FIELD
      let mut n1_off: u32 = tok_off[ti]
      let mut n1_len: u32 = tok_len[ti]
      if tok_in_pool[ti] == 0u8 {
        let rc1: i32 = intern_tok_w(src, n1_off, n1_len, 0u8, q_pool, q_pool_len, w_u32)
        if rc1 != OK { cur[0usize] = ci; return rc1 }
        n1_off = w_u32[0usize]; n1_len = w_u32[1usize]
      }
      ci = ti + 1usize
      if ci >= tok_kind.len() { cur[0usize] = ci; return ERR_SYNTAX }
      if tok_kind[ci] == TK_COLON {
        sel_alias_off[sid] = n1_off
        sel_alias_len[sid] = n1_len
        ci = ci + 1usize
        let fni: usize = ci
        if fni >= tok_kind.len() || tok_kind[fni] != TK_NAME { cur[0usize] = ci; return ERR_SYNTAX }
        if tok_in_pool[fni] != 0u8 {
          sel_name_off[sid] = tok_off[fni]
          sel_name_len[sid] = tok_len[fni]
        } else {
          let rc2: i32 = intern_tok_w(src, tok_off[fni], tok_len[fni], 0u8, q_pool, q_pool_len, w_u32)
          if rc2 != OK { cur[0usize] = ci; return rc2 }
          sel_name_off[sid] = w_u32[0usize]
          sel_name_len[sid] = w_u32[1usize]
        }
        ci = fni + 1usize
      } else {
        sel_name_off[sid] = n1_off
        sel_name_len[sid] = n1_len
      }

      if ci < tok_kind.len() && tok_kind[ci] == TK_LPAREN {
        ci = ci + 1usize
        if ci >= tok_kind.len() || tok_kind[ci] == TK_RPAREN { cur[0usize] = ci; return ERR_SYNTAX }
        let mut ahead: u32 = NONE_U32
        let mut atail: u32 = NONE_U32
        while ci < tok_kind.len() && tok_kind[ci] != TK_RPAREN {
          let ai: usize = ci
          if ai >= tok_kind.len() || tok_kind[ai] != TK_NAME { cur[0usize] = ci; return ERR_SYNTAX }
          let qaid: usize = q_counts[4usize]
          if qaid >= qa_name_off.len() { cur[0usize] = ci; return ERR_AST_CAP }
          q_counts[4usize] = qaid + 1usize
          if tok_in_pool[ai] != 0u8 {
            qa_name_off[qaid] = tok_off[ai]
            qa_name_len[qaid] = tok_len[ai]
          } else {
            let rca: i32 = intern_tok_w(src, tok_off[ai], tok_len[ai], 0u8, q_pool, q_pool_len, w_u32)
            if rca != OK { cur[0usize] = ci; return rca }
            qa_name_off[qaid] = w_u32[0usize]
            qa_name_len[qaid] = w_u32[1usize]
          }
          qa_next[qaid] = NONE_U32
          ci = ai + 1usize
          if ci >= tok_kind.len() || tok_kind[ci] != TK_COLON { cur[0usize] = ci; return ERR_SYNTAX }
          ci = ci + 1usize
          cur[0usize] = ci
          let mut rcv: i32 = OK
          region rqc {
            let mut b_qc = alloc<usize>(2usize) in rqc
            b_qc[0usize] = q_counts[6usize]; b_qc[1usize] = q_counts[7usize]
            rcv = parse_gql_value(
              src, true, tok_kind, tok_off, tok_len, tok_in_pool, cur, 0u32,
              q_pool, q_pool_len, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
              qof_name_off, qof_name_len, qof_val, qof_next, b_qc, w_u32, w_i64
            )
            q_counts[6usize] = b_qc[0usize]; q_counts[7usize] = b_qc[1usize]
          }
          if rcv != OK { return rcv }
          ci = cur[0usize]
          qa_val[qaid] = w_u32[2usize]
          if ahead == NONE_U32 { ahead = qaid as u32 } else { let ati: usize = atail as usize; if ati < qa_next.len() { qa_next[ati] = qaid as u32 } }
          atail = qaid as u32
          sel_num_args[sid] = sel_num_args[sid] + 1u32
        }
        ci = ci + 1usize
        sel_first_arg[sid] = ahead
      }

      w_u32[4usize] = NONE_U32
      if ci < tok_kind.len() && tok_kind[ci] == TK_AT {
        cur[0usize] = ci
        let rcd: i32 = parse_directives(
          src, tok_kind, tok_off, tok_len, tok_in_pool, cur, q_pool, q_pool_len,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        if rcd != OK { return rcd }
        ci = cur[0usize]
      }
      sel_first_dir[sid] = w_u32[4usize]

      if ci < tok_kind.len() && tok_kind[ci] == TK_LBRACE {
        cur[0usize] = ci
        let rcs: i32 = parse_selection_set(
          src, tok_kind, tok_off, tok_len, tok_in_pool, cur, parse_depth + 1u32,
          q_pool, q_pool_len, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
          sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        if rcs != OK { return rcs }
        ci = cur[0usize]
        sel_first_child[sid] = w_u32[3usize]
      }
    } else {
      cur[0usize] = ci
      return ERR_SYNTAX
    }

    if head == NONE_U32 { head = sid as u32 } else { let tli: usize = tail as usize; if tli < sel_next.len() { sel_next[tli] = sid as u32 } }
    tail = sid as u32
  }
  cur[0usize] = ci + 1usize
  w_u32[3usize] = head
  OK
}

fn parse_query_doc(
  src: &[u8], src_len: usize, max_tokens: usize,
  tok_kind: &mut [u8], tok_off: &mut [u32], tok_len: &mut [u32], tok_in_pool: &mut [u8],
  q_pool: &mut [u8], q_pool_len: &mut [usize],
  op_kind: &mut [u8], op_name_off: &mut [u32], op_name_len: &mut [u32],
  op_first_var: &mut [u32], op_num_vars: &mut [u32], op_first_sel: &mut [u32],
  frag_name_off: &mut [u32], frag_name_len: &mut [u32],
  frag_type_off: &mut [u32], frag_type_len: &mut [u32], frag_first_sel: &mut [u32],
  var_name_off: &mut [u32], var_name_len: &mut [u32],
  var_type_off: &mut [u32], var_type_len: &mut [u32], var_type_flags: &mut [u8], var_def_val: &mut [u32],
  sel_kind: &mut [u8], sel_alias_off: &mut [u32], sel_alias_len: &mut [u32],
  sel_name_off: &mut [u32], sel_name_len: &mut [u32],
  sel_first_arg: &mut [u32], sel_num_args: &mut [u32],
  sel_first_dir: &mut [u32], sel_first_child: &mut [u32], sel_next: &mut [u32],
  qa_name_off: &mut [u32], qa_name_len: &mut [u32], qa_val: &mut [u32], qa_next: &mut [u32],
  d_name_off: &mut [u32], d_name_len: &mut [u32], d_first_arg: &mut [u32], d_num_args: &mut [u32], d_next: &mut [u32],
  qv_kind: &mut [u8], qv_int: &mut [i64], qv_str_off: &mut [u32], qv_str_len: &mut [u32],
  qv_first: &mut [u32], qv_count: &mut [u32], qv_next: &mut [u32],
  qof_name_off: &mut [u32], qof_name_len: &mut [u32], qof_val: &mut [u32], qof_next: &mut [u32],
  q_counts: &mut [usize],
  w_u32: &mut [u32], w_usize: &mut [usize], w_i64: &mut [i64], w_u8: &mut [u8]
) -> i32
  requires q_pool_len.len >= 1usize
  requires q_counts.len >= 8usize
  requires w_u32.len >= 5usize
  requires w_usize.len >= 2usize
  requires w_i64.len >= 1usize
  requires w_u8.len >= 1usize
  requires tok_off.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_in_pool.len >= tok_kind.len
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_num_args.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
{
  q_pool_len[0usize] = 0usize
  for i in 0usize..8usize { q_counts[i] = 0usize }
  let pre_seeded: bool = src_len <= q_pool.len() && src_len <= src.len()
  if pre_seeded {
    let qs: &[u8] = &src[0usize..src_len]
    let qd: &mut [u8] = &mut q_pool[0usize..src_len]
    for i in 0usize..src_len { qd[i] = qs[i] }
    q_pool_len[0usize] = src_len
  }
  let mut lrc: i32 = OK
  region rlw {
    let mut b_nt = alloc<usize>(1usize) in rlw
    b_nt[0usize] = w_usize[0usize]
    lrc = lex_graphql(src, src_len, max_tokens, pre_seeded, tok_kind, tok_off, tok_len, tok_in_pool, b_nt, q_pool, q_pool_len)
    w_usize[0usize] = b_nt[0usize]
  }
  if lrc != OK { return lrc }
  if w_usize[0usize] <= 1usize { return ERR_SYNTAX }

  w_usize[1usize] = 0usize

  while tok_kind[w_usize[1usize]] != TK_EOF {
    let ti: usize = w_usize[1usize]
    if tok_kind[ti] == TK_LBRACE {
      let oid: usize = q_counts[0usize]
      if oid >= op_kind.len() || oid >= op_name_off.len() || oid >= op_name_len.len() || oid >= op_first_var.len() || oid >= op_num_vars.len() || oid >= op_first_sel.len() { return ERR_AST_CAP }
      q_counts[0usize] = oid + 1usize
      op_kind[oid] = OP_QUERY
      op_name_off[oid] = NONE_U32; op_name_len[oid] = 0u32
      op_first_var[oid] = 0u32; op_num_vars[oid] = 0u32
      let mut rcs: i32 = OK
      region rcs1 {
        let mut b_cur = alloc<usize>(1usize) in rcs1
        b_cur[0usize] = w_usize[1usize]
        rcs = parse_selection_set(
          src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, 0u32,
          q_pool, q_pool_len, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
          sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        w_usize[1usize] = b_cur[0usize]
      }
      if rcs != OK { return rcs }
      op_first_sel[oid] = w_u32[3usize]
      continue
    }

    if ti >= tok_kind.len() || tok_kind[ti] != TK_NAME { return ERR_SYNTAX }

    if is_kw_fragment(src, tok_off[ti] as usize, tok_len[ti] as usize) {
      w_usize[1usize] = ti + 1usize
      let ni: usize = w_usize[1usize]
      if ni >= tok_kind.len() || tok_kind[ni] != TK_NAME { return ERR_SYNTAX }
      if is_kw_on(src, tok_off[ni] as usize, tok_len[ni] as usize) { return ERR_SYNTAX }
      let fid: usize = q_counts[1usize]
      if fid >= frag_name_off.len() || fid >= frag_name_len.len() || fid >= frag_type_off.len() || fid >= frag_type_len.len() || fid >= frag_first_sel.len() { return ERR_AST_CAP }
      q_counts[1usize] = fid + 1usize
      let rc1: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], q_pool, q_pool_len, w_u32)
      if rc1 != OK { return rc1 }
      frag_name_off[fid] = w_u32[0usize]; frag_name_len[fid] = w_u32[1usize]
      w_usize[1usize] = ni + 1usize
      let oni: usize = w_usize[1usize]
      if oni >= tok_kind.len() || tok_kind[oni] != TK_NAME || !is_kw_on(src, tok_off[oni] as usize, tok_len[oni] as usize) {
        return ERR_SYNTAX
      }
      w_usize[1usize] = oni + 1usize
      let tci: usize = w_usize[1usize]
      if tci >= tok_kind.len() || tok_kind[tci] != TK_NAME { return ERR_SYNTAX }
      let rc2: i32 = intern_tok_w(src, tok_off[tci], tok_len[tci], tok_in_pool[tci], q_pool, q_pool_len, w_u32)
      if rc2 != OK { return rc2 }
      frag_type_off[fid] = w_u32[0usize]; frag_type_len[fid] = w_u32[1usize]
      w_usize[1usize] = tci + 1usize
      let c_at: usize = w_usize[1usize]
      if c_at < tok_kind.len() && tok_kind[c_at] == TK_AT {
        let mut rcd: i32 = OK
        region rcd1 {
          let mut b_cur = alloc<usize>(1usize) in rcd1
          b_cur[0usize] = c_at
          rcd = parse_directives(
            src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, q_pool, q_pool_len,
            d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
            qa_name_off, qa_name_len, qa_val, qa_next,
            qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
            qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
          )
          w_usize[1usize] = b_cur[0usize]
        }
        if rcd != OK { return rcd }
      }
      let mut rcs: i32 = OK
      region rcs2 {
        let mut b_cur = alloc<usize>(1usize) in rcs2
        b_cur[0usize] = w_usize[1usize]
        rcs = parse_selection_set(
          src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, 0u32,
          q_pool, q_pool_len, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
          sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        w_usize[1usize] = b_cur[0usize]
      }
      if rcs != OK { return rcs }
      frag_first_sel[fid] = w_u32[3usize]
      continue
    }

    let mut okind: u8 = 0u8
    if is_kw_query(src, tok_off[ti] as usize, tok_len[ti] as usize) { okind = OP_QUERY }
    else if is_kw_mutation(src, tok_off[ti] as usize, tok_len[ti] as usize) { okind = OP_MUTATION }
    else { return ERR_SYNTAX }

    let oid: usize = q_counts[0usize]
    if oid >= op_kind.len() || oid >= op_name_off.len() || oid >= op_name_len.len() || oid >= op_first_var.len() || oid >= op_num_vars.len() || oid >= op_first_sel.len() { return ERR_AST_CAP }
    q_counts[0usize] = oid + 1usize
    op_kind[oid] = okind
    op_name_off[oid] = NONE_U32; op_name_len[oid] = 0u32
    op_first_var[oid] = q_counts[2usize] as u32; op_num_vars[oid] = 0u32
    let mut c_op: usize = ti + 1usize
    w_usize[1usize] = c_op

    if c_op < tok_kind.len() && tok_kind[c_op] == TK_NAME {
      let ni: usize = c_op
      let rc1: i32 = intern_tok_w(src, tok_off[ni], tok_len[ni], tok_in_pool[ni], q_pool, q_pool_len, w_u32)
      if rc1 != OK { return rc1 }
      op_name_off[oid] = w_u32[0usize]; op_name_len[oid] = w_u32[1usize]
      c_op = ni + 1usize
      w_usize[1usize] = c_op
    }

    if c_op < tok_kind.len() && tok_kind[c_op] == TK_LPAREN {
      c_op = c_op + 1usize
      w_usize[1usize] = c_op
      if c_op >= tok_kind.len() || tok_kind[c_op] == TK_RPAREN { return ERR_SYNTAX }
      while c_op < tok_kind.len() && tok_kind[c_op] != TK_RPAREN {
        if tok_kind[c_op] != TK_DOLLAR { return ERR_SYNTAX }
        c_op = c_op + 1usize
        w_usize[1usize] = c_op
        let vni: usize = c_op
        if vni >= tok_kind.len() || tok_kind[vni] != TK_NAME { return ERR_SYNTAX }
        let vid_idx: usize = q_counts[2usize]
        if vid_idx >= var_name_off.len() || vid_idx >= var_name_len.len() || vid_idx >= var_type_off.len() || vid_idx >= var_type_len.len() || vid_idx >= var_type_flags.len() || vid_idx >= var_def_val.len() { return ERR_AST_CAP }
        q_counts[2usize] = vid_idx + 1usize
        let rcvn: i32 = intern_tok_w(src, tok_off[vni], tok_len[vni], tok_in_pool[vni], q_pool, q_pool_len, w_u32)
        if rcvn != OK { return rcvn }
        var_name_off[vid_idx] = w_u32[0usize]; var_name_len[vid_idx] = w_u32[1usize]
        var_def_val[vid_idx] = NONE_U32
        c_op = vni + 1usize
        w_usize[1usize] = c_op
        if c_op >= tok_kind.len() || tok_kind[c_op] != TK_COLON { return ERR_SYNTAX }
        c_op = c_op + 1usize
        w_usize[1usize] = c_op
        let mut rcvt: i32 = OK
        region rvt {
          let mut b_cur = alloc<usize>(1usize) in rvt
          b_cur[0usize] = c_op
          rcvt = parse_type_ref_w(src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, q_pool, q_pool_len, w_u32, w_u8)
          c_op = b_cur[0usize]
          w_usize[1usize] = c_op
        }
        if rcvt != OK { return rcvt }
        var_type_off[vid_idx] = w_u32[0usize]; var_type_len[vid_idx] = w_u32[1usize]
        var_type_flags[vid_idx] = w_u8[0usize]
        if c_op < tok_kind.len() && tok_kind[c_op] == TK_EQ {
          c_op = c_op + 1usize
          w_usize[1usize] = c_op
          let mut rcdv: i32 = OK
          region rdv {
            let mut b_cur = alloc<usize>(1usize) in rdv
            let mut b_qc = alloc<usize>(2usize) in rdv
            b_cur[0usize] = w_usize[1usize]
            b_qc[0usize] = q_counts[6usize]; b_qc[1usize] = q_counts[7usize]
            rcdv = parse_gql_value(
              src, false, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, 0u32,
              q_pool, q_pool_len, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
              qof_name_off, qof_name_len, qof_val, qof_next, b_qc, w_u32, w_i64
            )
            c_op = b_cur[0usize]
            w_usize[1usize] = c_op
            q_counts[6usize] = b_qc[0usize]; q_counts[7usize] = b_qc[1usize]
          }
          if rcdv != OK { return rcdv }
          var_def_val[vid_idx] = w_u32[2usize]
        }
        op_num_vars[oid] = op_num_vars[oid] + 1u32
      }
      c_op = c_op + 1usize
      w_usize[1usize] = c_op
    }

    if tok_kind[w_usize[1usize]] == TK_AT {
      let mut rcd: i32 = OK
      region rcd2 {
        let mut b_cur = alloc<usize>(1usize) in rcd2
        b_cur[0usize] = w_usize[1usize]
        rcd = parse_directives(
          src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, q_pool, q_pool_len,
          d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
          qa_name_off, qa_name_len, qa_val, qa_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
        )
        w_usize[1usize] = b_cur[0usize]
      }
      if rcd != OK { return rcd }
    }

    let mut rcs: i32 = OK
    region rcs3 {
      let mut b_cur = alloc<usize>(1usize) in rcs3
      b_cur[0usize] = w_usize[1usize]
      rcs = parse_selection_set(
        src, tok_kind, tok_off, tok_len, tok_in_pool, b_cur, 0u32,
        q_pool, q_pool_len, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
        sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
        qa_name_off, qa_name_len, qa_val, qa_next,
        d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
        qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_i64
      )
      w_usize[1usize] = b_cur[0usize]
    }
    if rcs != OK { return rcs }
    op_first_sel[oid] = w_u32[3usize]
  }
  OK
}

// ============================================================================
// 7. Static Validator (Cycles, Types, Args, Vars, Conflicts, DoS Defenses)
// ============================================================================

fn find_frag_by_name(
  q_pool: &[u8], n_frags: usize,
  frag_name_off: &[u32], frag_name_len: &[u32],
  q_off: usize, q_len: usize
) -> u32 {
  for i in 0usize..n_frags {
    if bytes_eq(q_pool, frag_name_off[i] as usize, frag_name_len[i] as usize, q_pool, q_off, q_len) {
      return i as u32
    }
  }
  NONE_U32
}

fn find_var_in_op(
  q_pool: &[u8], first_var: u32, num_vars: u32,
  var_name_off: &[u32], var_name_len: &[u32],
  q_off: usize, q_len: usize
) -> u32 {
  let st: usize = first_var as usize
  let n: usize = num_vars as usize
  for i in 0usize..n {
    let vi: usize = st + i
    if bytes_eq(q_pool, var_name_off[vi] as usize, var_name_len[vi] as usize, q_pool, q_off, q_len) {
      return vi as u32
    }
  }
  NONE_U32
}

fn check_frag_cycles_sel(
  first_sel: u32,
  q_pool: &[u8], n_frags: usize,
  frag_name_off: &[u32], frag_name_len: &[u32], frag_first_sel: &[u32],
  sel_kind: &[u8], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_child: &[u32], sel_next: &[u32],
  color: &mut [u8]
) -> i32 {
  let mut s: u32 = first_sel
  while s != NONE_U32 {
    let si: usize = s as usize
    let sk: u8 = sel_kind[si]
    if sk == SEL_FRAG_SPREAD {
      let fid: u32 = find_frag_by_name(q_pool, n_frags, frag_name_off, frag_name_len, sel_name_off[si] as usize, sel_name_len[si] as usize)
      if fid == NONE_U32 { return ERR_UNKNOWN_FRAGMENT }
      let fi: usize = fid as usize
      if color[fi] == 1u8 { return ERR_FRAGMENT_CYCLE }
      if color[fi] == 0u8 {
        color[fi] = 1u8
        let rc: i32 = check_frag_cycles_sel(
          frag_first_sel[fi], q_pool, n_frags, frag_name_off, frag_name_len, frag_first_sel,
          sel_kind, sel_name_off, sel_name_len, sel_first_child, sel_next, color
        )
        if rc != OK { return rc }
        color[fi] = 2u8
      }
    } else if sel_first_child[si] != NONE_U32 {
      let rc: i32 = check_frag_cycles_sel(
        sel_first_child[si], q_pool, n_frags, frag_name_off, frag_name_len, frag_first_sel,
        sel_kind, sel_name_off, sel_name_len, sel_first_child, sel_next, color
      )
      if rc != OK { return rc }
    }
    s = sel_next[si]
  }
  OK
}

fn is_input_type(t_kind: &[u8], tid: u32) -> bool {
  let k: u8 = t_kind[tid as usize]
  k == TY_SCALAR || k == TY_ENUM || k == TY_INPUT
}

fn validate_value_type(
  val_id: u32, expected_tid: u32, expected_flags: u8,
  allow_var: bool, op_first_var: u32, op_num_vars: u32,
  s_pool: &[u8], t_kind: &[u8],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8], f_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  q_pool: &[u8],
  var_name_off: &[u32], var_name_len: &[u32], var_tid: &[u32], var_type_flags: &[u8], var_def_val: &[u32],
  var_used: &mut [u8],
  qv_kind: &[u8], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32], qv_next: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32]
) -> i32 {
  let vi: usize = val_id as usize
  let vk: u8 = qv_kind[vi]
  let is_nn: bool = (expected_flags & TF_NON_NULL) != 0u8
  let is_list: bool = (expected_flags & TF_LIST) != 0u8

  if vk == VK_VAR {
    if !allow_var { return ERR_TYPE_MISMATCH }
    let var_idx: u32 = find_var_in_op(q_pool, op_first_var, op_num_vars, var_name_off, var_name_len, qv_str_off[vi] as usize, qv_str_len[vi] as usize)
    if var_idx == NONE_U32 { return ERR_UNKNOWN_VAR }
    let v_i: usize = var_idx as usize
    var_used[v_i] = 1u8
    if var_tid[v_i] != expected_tid { return ERR_TYPE_MISMATCH }
    let vf: u8 = var_type_flags[v_i]
    let v_is_list: bool = (vf & TF_LIST) != 0u8
    if v_is_list != is_list { return ERR_TYPE_MISMATCH }
    if is_list && (expected_flags & TF_ITEM_NON_NULL) != 0u8 && (vf & TF_ITEM_NON_NULL) == 0u8 {
      return ERR_TYPE_MISMATCH
    }
    if is_nn && (vf & TF_NON_NULL) == 0u8 && var_def_val[v_i] == NONE_U32 {
      return ERR_TYPE_MISMATCH
    }
    return OK
  }

  if vk == VK_NULL {
    if is_nn { return ERR_TYPE_MISMATCH }
    return OK
  }

  if is_list {
    let item_flags: u8 = if (expected_flags & TF_ITEM_NON_NULL) != 0u8 { TF_NON_NULL } else { 0u8 }
    if vk == VK_LIST {
      if vi >= qv_first.len() { return ERR_AST_CAP }
      let mut el: u32 = qv_first[vi]
      while el != NONE_U32 {
        let rc: i32 = validate_value_type(
          el, expected_tid, item_flags, allow_var, op_first_var, op_num_vars,
          s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
          f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val,
          e_name_off, e_name_len, q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
          var_used, qv_kind, qv_str_off, qv_str_len, qv_first, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next
        )
        if rc != OK { return rc }
        let eli: usize = el as usize
        if eli >= qv_next.len() { return ERR_AST_CAP }
        el = qv_next[eli]
      }
      return OK
    }
    // GraphQL spec: single item coercion to list
    return validate_value_type(
      val_id, expected_tid, item_flags, allow_var, op_first_var, op_num_vars,
      s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val,
      e_name_off, e_name_len, q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
      var_used, qv_kind, qv_str_off, qv_str_len, qv_first, qv_next,
      qof_name_off, qof_name_len, qof_val, qof_next
    )
  }

  let etid_i: usize = expected_tid as usize
  if etid_i >= t_kind.len() { return ERR_SCHEMA_CAP }
  let tk: u8 = t_kind[etid_i]
  if tk == TY_SCALAR {
    if expected_tid == TID_INT { if vk == VK_INT { return OK } else { return ERR_TYPE_MISMATCH } }
    if expected_tid == TID_FLOAT { if vk == VK_FLOAT || vk == VK_INT { return OK } else { return ERR_TYPE_MISMATCH } }
    if expected_tid == TID_STRING { if vk == VK_STRING { return OK } else { return ERR_TYPE_MISMATCH } }
    if expected_tid == TID_BOOLEAN { if vk == VK_BOOL { return OK } else { return ERR_TYPE_MISMATCH } }
    if expected_tid == TID_ID { if vk == VK_STRING || vk == VK_INT { return OK } else { return ERR_TYPE_MISMATCH } }
    // Custom scalar: accept string/int/float/bool
    if vk == VK_STRING || vk == VK_INT || vk == VK_FLOAT || vk == VK_BOOL { return OK }
    return ERR_TYPE_MISMATCH
  }

  if tk == TY_ENUM {
    if vk != VK_ENUM { return ERR_TYPE_MISMATCH }
    if vi >= qv_str_off.len() || vi >= qv_str_len.len() { return ERR_AST_CAP }
    if !schema_has_enum_val(s_pool, t_first_enum, t_num_enums, expected_tid, e_name_off, e_name_len, q_pool, qv_str_off[vi] as usize, qv_str_len[vi] as usize) {
      return ERR_TYPE_MISMATCH
    }
    return OK
  }

  if tk == TY_INPUT {
    if vk != VK_OBJECT { return ERR_TYPE_MISMATCH }
    // Check each provided field exists, has no duplicates, and matches type
    if vi >= qv_first.len() { return ERR_AST_CAP }
    let mut of_cur: u32 = qv_first[vi]
    while of_cur != NONE_U32 {
      let ofi: usize = of_cur as usize
      if ofi >= qof_name_off.len() || ofi >= qof_name_len.len() || ofi >= qof_val.len() { return ERR_AST_CAP }
      // Check duplicate field name
      let mut prev: u32 = qv_first[vi]
      while prev != of_cur {
        let pi: usize = prev as usize
        if pi >= qof_name_off.len() || pi >= qof_name_len.len() || pi >= qof_next.len() { return ERR_AST_CAP }
        if bytes_eq(q_pool, qof_name_off[pi] as usize, qof_name_len[pi] as usize, q_pool, qof_name_off[ofi] as usize, qof_name_len[ofi] as usize) {
          return ERR_DUP_ARG
        }
        prev = qof_next[pi]
      }
      let sfid: u32 = schema_find_field(s_pool, t_first_field, t_num_fields, expected_tid, f_name_off, f_name_len, q_pool, qof_name_off[ofi] as usize, qof_name_len[ofi] as usize)
      if sfid == NONE_U32 { return ERR_UNKNOWN_FIELD }
      let sfi_v: usize = sfid as usize
      if sfi_v >= f_type_id.len() || sfi_v >= f_type_flags.len() { return ERR_SCHEMA_CAP }
      let rc: i32 = validate_value_type(
        qof_val[ofi], f_type_id[sfi_v], f_type_flags[sfi_v], allow_var, op_first_var, op_num_vars,
        s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
        f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val,
        e_name_off, e_name_len, q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
        var_used, qv_kind, qv_str_off, qv_str_len, qv_first, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next
      )
      if rc != OK { return rc }
      of_cur = qof_next[ofi]
    }
    // Check all required non-null input fields without default are present
    let fst: usize = t_first_field[expected_tid as usize] as usize
    let fnm: usize = t_num_fields[expected_tid as usize] as usize
    for j in 0usize..fnm {
      let fi: usize = fst + j
      if (f_type_flags[fi] & TF_NON_NULL) != 0u8 && f_def_val[fi] == NONE_U32 {
        let mut found: bool = false
        let mut oc: u32 = qv_first[vi]
        while oc != NONE_U32 {
          let oci: usize = oc as usize
          if bytes_eq(s_pool, f_name_off[fi] as usize, (f_name_len[fi] & 255u32) as usize, q_pool, qof_name_off[oci] as usize, qof_name_len[oci] as usize) {
            found = true
          }
          oc = qof_next[oci]
        }
        if !found { return ERR_MISSING_ARG }
      }
    }
    return OK
  }

  ERR_TYPE_MISMATCH
}

fn validate_directives(
  first_dir: u32, op_first_var: u32, op_num_vars: u32,
  s_pool: &[u8], t_kind: &[u8],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8], f_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  q_pool: &[u8],
  var_name_off: &[u32], var_name_len: &[u32], var_tid: &[u32], var_type_flags: &[u8], var_def_val: &[u32],
  var_used: &mut [u8],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32], qv_next: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32]
) -> i32 {
  let mut seen_inc: bool = false
  let mut seen_skip: bool = false
  let mut d: u32 = first_dir
  while d != NONE_U32 {
    let di: usize = d as usize
    if di >= d_name_off.len() || di >= d_name_len.len() || di >= d_first_arg.len() || di >= d_next.len() { return ERR_AST_CAP }
    let is_inc: bool = is_kw_include(q_pool, d_name_off[di] as usize, d_name_len[di] as usize)
    let is_skip: bool = is_kw_skip(q_pool, d_name_off[di] as usize, d_name_len[di] as usize)
    if !is_inc && !is_skip { return ERR_UNKNOWN_DIRECTIVE }
    if is_inc { if seen_inc { return ERR_DUP_DIRECTIVE }; seen_inc = true }
    if is_skip { if seen_skip { return ERR_DUP_DIRECTIVE }; seen_skip = true }
    let mut has_if: bool = false
    let mut a: u32 = d_first_arg[di]
    while a != NONE_U32 {
      let ai: usize = a as usize
      if !is_kw_if(q_pool, qa_name_off[ai] as usize, qa_name_len[ai] as usize) {
        return ERR_UNKNOWN_ARG
      }
      if has_if { return ERR_DUP_ARG }
      has_if = true
      let rc: i32 = validate_value_type(
        qa_val[ai], TID_BOOLEAN, TF_NON_NULL, true, op_first_var, op_num_vars,
        s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
        f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val,
        e_name_off, e_name_len, q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
        var_used, qv_kind, qv_str_off, qv_str_len, qv_first, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next
      )
      if rc != OK { return rc }
      a = qa_next[ai]
    }
    if !has_if { return ERR_MISSING_ARG }
    d = d_next[di]
  }
  OK
}

fn validate_selection_set(
  first_sel: u32, parent_tid: u32, depth: u32,
  max_depth: u32, max_aliases: u32, max_cost: u32,
  op_first_var: u32, op_num_vars: u32,
  s_pool: &[u8], n_types: usize, t_kind: &[u8], t_name_off: &[u32], t_name_len: &[u32],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  t_first_impl: &[u32], t_num_impls: &[u32], impl_tid: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8],
  f_first_arg: &[u32], f_num_args: &[u32], f_def_val: &[u32],
  a_name_off: &[u32], a_name_len: &[u32], a_type_id: &[u32], a_type_flags: &[u8], a_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  q_pool: &[u8], n_frags: usize,
  frag_name_off: &[u32], frag_name_len: &[u32], frag_type_off: &[u32], frag_type_len: &[u32], frag_first_sel: &[u32],
  var_name_off: &[u32], var_name_len: &[u32], var_tid: &[u32], var_type_flags: &[u8], var_def_val: &[u32],
  sel_kind: &[u8], sel_alias_off: &[u32], sel_alias_len: &[u32], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_arg: &[u32], sel_first_dir: &[u32], sel_first_child: &[u32], sel_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32], qv_next: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32],
  var_used: &mut [u8], frag_used: &mut [u8],
  rk_off: &mut [u32], rk_len: &mut [u32], fn_off: &mut [u32], fn_len: &mut [u32], rk_tid: &mut [u32], rk_base: usize,
  metrics: &mut [u32] // [0]=max_seen_depth, [1]=alias_count, [2]=cost
) -> i32
  requires metrics.len >= 3usize
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
  requires rk_len.len >= rk_off.len
  requires fn_off.len >= rk_off.len
  requires fn_len.len >= rk_off.len
  requires rk_tid.len >= rk_off.len
  requires frag_name_len.len >= frag_name_off.len
  requires frag_type_off.len >= frag_name_off.len
  requires frag_type_len.len >= frag_name_off.len
  requires frag_first_sel.len >= frag_name_off.len
  requires f_type_flags.len >= f_type_id.len
  requires f_first_arg.len >= f_type_id.len
  requires f_num_args.len >= f_type_id.len
  requires a_type_flags.len >= a_type_id.len
  requires a_def_val.len >= a_type_id.len
  requires a_name_off.len >= a_type_id.len
  requires a_name_len.len >= a_type_id.len
  requires qv_int.len >= qv_kind.len
{
  if depth > max_depth { return ERR_MAX_DEPTH }
  if depth > metrics[0usize] { metrics[0usize] = depth }

  let mut n_rk: usize = 0usize
  let mut rk_seen: u64 = 0u64
  let mut s: u32 = first_sel
  while s != NONE_U32 {
      let si: usize = s as usize
      if si >= sel_kind.len() { return ERR_AST_CAP }
      if sel_first_dir[si] != NONE_U32 {
        let rcd: i32 = validate_directives(
          sel_first_dir[si], op_first_var, op_num_vars,
          s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
          f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val, e_name_off, e_name_len,
          q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val, var_used,
          d_name_off, d_name_len, d_first_arg, d_next, qa_name_off, qa_name_len, qa_val, qa_next,
          qv_kind, qv_str_off, qv_str_len, qv_first, qv_next, qof_name_off, qof_name_len, qof_val, qof_next
        )
        if rcd != OK { return rcd }
      }

      let mut do_sub: bool = false
      let mut sub_sel: u32 = NONE_U32
      let mut sub_tid: u32 = 0u32
      let mut sub_depth: u32 = depth
      let sk: u8 = sel_kind[si]
      if sk == SEL_FIELD {
        let is_alias: bool = sel_alias_off[si] != NONE_U32
        if is_alias {
          metrics[1usize] = metrics[1usize] + 1u32
          if metrics[1usize] > max_aliases { return ERR_MAX_ALIASES }
        }
        let rko: u32 = if is_alias { sel_alias_off[si] } else { sel_name_off[si] }
        let rkl: u32 = if is_alias { sel_alias_len[si] } else { sel_name_len[si] }
        let rkb0: u8 = if rkl > 0u32 && (rko as usize) < q_pool.len() { q_pool[rko as usize] } else { 0u8 }
        // Check response-key conflict among siblings on same parent_tid (exact 64-bit bloom prefilter)
        let rk_bit: u64 = 1u64 << (((rkl as u64) * 7u64 + (rkb0 as u64)) & 63u64)
        if (rk_seen & rk_bit) != 0u64 {
          for k in 0usize..n_rk {
            let idx: usize = rk_base + k
            if idx >= rk_off.len() { return ERR_AST_CAP }
            if rk_tid[idx] == parent_tid && rk_len[idx] == rkl {
              let ro: usize = rk_off[idx] as usize
              if (rkl == 0u32 || (ro < q_pool.len() && q_pool[ro] == rkb0)) && bytes_eq_same(q_pool, ro, rkl as usize, rko as usize, rkl as usize) {
                if fn_len[idx] != sel_name_len[si] || !bytes_eq_same(q_pool, fn_off[idx] as usize, fn_len[idx] as usize, sel_name_off[si] as usize, sel_name_len[si] as usize) {
                  return ERR_FIELD_CONFLICT
                }
              }
            }
          }
        }
        rk_seen = rk_seen | rk_bit
        if rk_base + n_rk < rk_off.len() {
          let idx: usize = rk_base + n_rk
          rk_off[idx] = rko; rk_len[idx] = rkl
          fn_off[idx] = sel_name_off[si]; fn_len[idx] = sel_name_len[si]
          rk_tid[idx] = parent_tid
          n_rk = n_rk + 1usize
        }

        // Special meta-field __typename
        let sfn_o: usize = sel_name_off[si] as usize
        let sfn_l: usize = sel_name_len[si] as usize
        if sfn_l == 10usize && sfn_o < q_pool.len() && q_pool[sfn_o] == 95u8 && is_kw_typename(q_pool, sfn_o, sfn_l) {
          if sel_first_arg[si] != NONE_U32 { return ERR_UNKNOWN_ARG }
          if sel_first_child[si] != NONE_U32 { return ERR_LEAF_SELECTION }
          metrics[2usize] = metrics[2usize] + 1u32
          if metrics[2usize] > max_cost { return ERR_MAX_COST }
          s = sel_next[si]
          continue
        }

        let sfid: u32 = schema_find_field(s_pool, t_first_field, t_num_fields, parent_tid, f_name_off, f_name_len, q_pool, sfn_o, sfn_l)
        if sfid == NONE_U32 { return ERR_UNKNOWN_FIELD }
        let sfi: usize = sfid as usize
        if sfi >= f_type_id.len() { return ERR_SCHEMA_CAP }

        // Validate field arguments (O(1) bitmask for dup-arg & missing-required-arg checks)
        let mut list_mult: u32 = 1u32
        let ast: usize = f_first_arg[sfi] as usize
        let anm: usize = f_num_args[sfi] as usize
        let mut req_seen: u64 = 0u64
        let mut a: u32 = sel_first_arg[si]
        while a != NONE_U32 {
          let ai: usize = a as usize
          if ai >= qa_name_off.len() { return ERR_AST_CAP }
          let qan_o: usize = qa_name_off[ai] as usize
          let qan_l: usize = qa_name_len[ai] as usize
          let said: u32 = schema_find_arg(s_pool, f_first_arg, f_num_args, sfid, a_name_off, a_name_len, q_pool, qan_o, qan_l)
          if said == NONE_U32 {
            // Preserve ERR_DUP_ARG if unknown arg check wasn't reached before dup
            return ERR_UNKNOWN_ARG
          }
          let a_rel: usize = (said as usize) - ast
          if a_rel < 64usize {
            let abit: u64 = 1u64 << (a_rel as u64)
            if (req_seen & abit) != 0u64 { return ERR_DUP_ARG }
            req_seen = req_seen | abit
          } else {
            let mut pa: u32 = sel_first_arg[si]
            while pa != a {
              let pai: usize = pa as usize
              if pai >= qa_name_off.len() { return ERR_AST_CAP }
              if qa_name_len[pai] == qa_name_len[ai] && bytes_eq_same(q_pool, qa_name_off[pai] as usize, qa_name_len[pai] as usize, qan_o, qan_l) {
                return ERR_DUP_ARG
              }
              pa = qa_next[pai]
            }
          }
          let said_i: usize = said as usize
          let exp_tid: u32 = a_type_id[said_i]
          let exp_fl: u8 = a_type_flags[said_i]
          let val_id: u32 = qa_val[ai]
          let vk: u8 = qv_kind[val_id as usize]
          let mut fast_ok: bool = false
          if (exp_fl & TF_LIST) == 0u8 && exp_tid <= TID_ID && vk != VK_VAR && vk != VK_NULL {
            if exp_tid == TID_ID { fast_ok = (vk == VK_STRING || vk == VK_INT) }
            else if exp_tid == TID_STRING { fast_ok = (vk == VK_STRING) }
            else if exp_tid == TID_INT { fast_ok = (vk == VK_INT) }
            else if exp_tid == TID_FLOAT { fast_ok = (vk == VK_FLOAT || vk == VK_INT) }
            else if exp_tid == TID_BOOLEAN { fast_ok = (vk == VK_BOOL) }
          }
          if !fast_ok {
            let rc_v: i32 = validate_value_type(
              val_id, exp_tid, exp_fl, true, op_first_var, op_num_vars,
              s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
              f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val, e_name_off, e_name_len,
              q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val, var_used,
              qv_kind, qv_str_off, qv_str_len, qv_first, qv_next, qof_name_off, qof_name_len, qof_val, qof_next
            )
            if rc_v != OK { return rc_v }
          }
          if qan_l == 5usize && qan_o < q_pool.len() && q_pool[qan_o] == 108u8 && is_kw_limit(q_pool, qan_o, qan_l) {
            if vk == VK_INT && qv_int[val_id as usize] > 1i64 {
              let lv: u32 = if qv_int[val_id as usize] > 100i64 { 100u32 } else { qv_int[val_id as usize] as u32 }
              list_mult = lv
            }
          }
          a = qa_next[ai]
        }
        // Check missing required non-null args
        if anm > 0usize {
          for j in 0usize..anm {
            let aj: usize = ast + j
            if (a_type_flags[aj] & TF_NON_NULL) != 0u8 && a_def_val[aj] == NONE_U32 {
              if j < 64usize {
                if (req_seen & (1u64 << (j as u64))) == 0u64 { return ERR_MISSING_ARG }
              } else {
                let mut found: bool = false
                let mut ac: u32 = sel_first_arg[si]
                let alen: u32 = a_name_len[aj] & 255u32
                while ac != NONE_U32 {
                  let aci: usize = ac as usize
                  if qa_name_len[aci] == alen && bytes_eq(s_pool, a_name_off[aj] as usize, alen as usize, q_pool, qa_name_off[aci] as usize, alen as usize) {
                    found = true
                    break
                  }
                  ac = qa_next[aci]
                }
                if !found { return ERR_MISSING_ARG }
              }
            }
          }
        }

        let ret_tid: u32 = f_type_id[sfi]
        let ret_kind: u8 = t_kind[ret_tid as usize]
        let ret_is_list: bool = (f_type_flags[sfi] & TF_LIST) != 0u8
        let field_cost: u32 = if ret_is_list {
          let m: u32 = if list_mult > 1u32 { list_mult } else { 5u32 }
          2u32 + m
        } else if ret_kind == TY_OBJECT || ret_kind == TY_INTERFACE {
          2u32
        } else {
          1u32
        }
        metrics[2usize] = metrics[2usize] + field_cost
        if metrics[2usize] > max_cost { return ERR_MAX_COST }

        if ret_kind == TY_OBJECT || ret_kind == TY_INTERFACE {
          if sel_first_child[si] == NONE_U32 { return ERR_MISSING_SUBSELECTION }
          do_sub = true
          sub_sel = sel_first_child[si]
          sub_tid = ret_tid
          sub_depth = depth + 1u32
        } else {
          if sel_first_child[si] != NONE_U32 { return ERR_LEAF_SELECTION }
        }
      } else if sk == SEL_INLINE_FRAG {
        let mut target_tid: u32 = parent_tid
        if sel_name_off[si] != NONE_U32 {
          target_tid = schema_find_type(s_pool, n_types, t_name_off, t_name_len, q_pool, sel_name_off[si] as usize, sel_name_len[si] as usize)
          if target_tid == NONE_U32 { return ERR_UNKNOWN_TYPE }
          let tk: u8 = t_kind[target_tid as usize]
          if tk != TY_OBJECT && tk != TY_INTERFACE { return ERR_TYPE_MISMATCH }
          // Compatibility check: same type, or target implements parent, or parent implements target
          if target_tid != parent_tid &&
             !schema_type_implements(t_first_impl, t_num_impls, target_tid, impl_tid, parent_tid) &&
             !schema_type_implements(t_first_impl, t_num_impls, parent_tid, impl_tid, target_tid) {
            return ERR_TYPE_MISMATCH
          }
        }
        do_sub = true
        sub_sel = sel_first_child[si]
        sub_tid = target_tid
        sub_depth = depth
      } else if sk == SEL_FRAG_SPREAD {
        let fid: u32 = find_frag_by_name(q_pool, n_frags, frag_name_off, frag_name_len, sel_name_off[si] as usize, sel_name_len[si] as usize)
        if fid == NONE_U32 { return ERR_UNKNOWN_FRAGMENT }
        let fi: usize = fid as usize
        frag_used[fi] = 1u8
        let target_tid: u32 = schema_find_type(s_pool, n_types, t_name_off, t_name_len, q_pool, frag_type_off[fi] as usize, frag_type_len[fi] as usize)
        if target_tid == NONE_U32 { return ERR_UNKNOWN_TYPE }
        if target_tid != parent_tid &&
           !schema_type_implements(t_first_impl, t_num_impls, target_tid, impl_tid, parent_tid) &&
           !schema_type_implements(t_first_impl, t_num_impls, parent_tid, impl_tid, target_tid) {
          return ERR_TYPE_MISMATCH
        }
        do_sub = true
        sub_sel = frag_first_sel[fi]
        sub_tid = target_tid
        sub_depth = depth
      }
      if do_sub {
        let rcc: i32 = validate_selection_set(
          sub_sel, sub_tid, sub_depth, max_depth, max_aliases, max_cost,
          op_first_var, op_num_vars,
          s_pool, n_types, t_kind, t_name_off, t_name_len,
          t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
          f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
          a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
          q_pool, n_frags, frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
          var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
          sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
          sel_first_arg, sel_first_dir, sel_first_child, sel_next,
          qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_next,
          qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_next,
          qof_name_off, qof_name_len, qof_val, qof_next, var_used, frag_used,
          rk_off, rk_len, fn_off, fn_len, rk_tid, rk_base + n_rk, metrics
        )
        if rcc != OK { return rcc }
      }
      s = sel_next[si]
    }
    OK
}

fn validate_document(
  req_op_buf: &[u8], req_op_len: usize,
  max_depth: u32, max_aliases: u32, max_cost: u32,
  s_pool: &[u8], s_meta: &[usize],
  t_kind: &[u8], t_name_off: &[u32], t_name_len: &[u32],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  t_first_impl: &[u32], t_num_impls: &[u32], impl_tid: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8],
  f_first_arg: &[u32], f_num_args: &[u32], f_def_val: &[u32],
  a_name_off: &[u32], a_name_len: &[u32], a_type_id: &[u32], a_type_flags: &[u8], a_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  q_pool: &[u8], q_counts: &[usize],
  op_kind: &[u8], op_name_off: &[u32], op_name_len: &[u32],
  op_first_var: &[u32], op_num_vars: &[u32], op_first_sel: &[u32],
  frag_name_off: &[u32], frag_name_len: &[u32], frag_type_off: &[u32], frag_type_len: &[u32], frag_first_sel: &[u32],
  var_name_off: &[u32], var_name_len: &[u32], var_type_off: &[u32], var_type_len: &[u32], var_type_flags: &[u8], var_def_val: &[u32],
  sel_kind: &[u8], sel_alias_off: &[u32], sel_alias_len: &[u32], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_arg: &[u32], sel_first_dir: &[u32], sel_first_child: &[u32], sel_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32], qv_next: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32],
  f_color: &mut [u8], var_tid: &mut [u32], var_used: &mut [u8], frag_used: &mut [u8],
  rk_off: &mut [u32], rk_len: &mut [u32], fn_off: &mut [u32], fn_len: &mut [u32], rk_tid: &mut [u32],
  out_op_idx: &mut [usize],
  metrics: &mut [u32] // [0]=depth, [1]=aliases, [2]=cost
) -> i32
  requires s_meta.len >= 7usize
  requires q_counts.len >= 3usize
  requires out_op_idx.len >= 1usize
  requires metrics.len >= 3usize
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
  requires rk_len.len >= rk_off.len
  requires fn_off.len >= rk_off.len
  requires fn_len.len >= rk_off.len
  requires rk_tid.len >= rk_off.len
  requires frag_name_len.len >= frag_name_off.len
  requires frag_type_off.len >= frag_name_off.len
  requires frag_type_len.len >= frag_name_off.len
  requires frag_first_sel.len >= frag_name_off.len
  requires f_type_flags.len >= f_type_id.len
  requires f_first_arg.len >= f_type_id.len
  requires f_num_args.len >= f_type_id.len
  requires a_type_flags.len >= a_type_id.len
  requires a_def_val.len >= a_type_id.len
  requires a_name_off.len >= a_type_id.len
  requires a_name_len.len >= a_type_id.len
  requires qv_int.len >= qv_kind.len
{
  let n_ops: usize = q_counts[0usize]
  let n_frags: usize = q_counts[1usize]
  let n_vars: usize = q_counts[2usize]
  let n_types: usize = s_meta[0usize]
  let query_tid: u32 = s_meta[5usize] as u32
  let mut_tid: u32 = s_meta[6usize] as u32

  if n_ops == 0usize { return ERR_NO_OPERATION }

  // 1. Duplicate operation names & lone anonymous operation rule
  if n_ops > op_name_off.len() || n_ops > op_name_len.len() { return ERR_AST_CAP }
  if n_ops > 1usize {
    let mut has_anon: bool = false
    for i in 0usize..n_ops {
      if op_name_off[i] == NONE_U32 {
        has_anon = true
      } else {
        for j in 0usize..i {
          if op_name_off[j] != NONE_U32 && bytes_eq(q_pool, op_name_off[i] as usize, op_name_len[i] as usize, q_pool, op_name_off[j] as usize, op_name_len[j] as usize) {
            return ERR_DUP_OPERATION
          }
        }
      }
    }
    if has_anon { return ERR_LONE_ANON_OP }
  }

  // Resolve selected operation
  let mut chosen_op: usize = 0usize
  if req_op_len > 0usize {
    let mut found: bool = false
    for i in 0usize..n_ops {
      if op_name_off[i] != NONE_U32 && bytes_eq(q_pool, op_name_off[i] as usize, op_name_len[i] as usize, req_op_buf, 0usize, req_op_len) {
        chosen_op = i; found = true
      }
    }
    if !found { return ERR_UNKNOWN_OP }
  } else if n_ops > 1usize {
    return ERR_UNKNOWN_OP
  }
  out_op_idx[0usize] = chosen_op

  // 2. Duplicate fragment names, type conditions, and 3-color cycle DFS
  if n_frags > frag_name_off.len() || n_frags > frag_name_len.len() || n_frags > frag_type_off.len() || n_frags > frag_type_len.len() { return ERR_AST_CAP }
  if n_frags > 0usize {
    for i in 0usize..n_frags {
      for j in 0usize..i {
        if bytes_eq(q_pool, frag_name_off[i] as usize, frag_name_len[i] as usize, q_pool, frag_name_off[j] as usize, frag_name_len[j] as usize) {
          return ERR_DUP_FRAGMENT
        }
      }
      let ftid: u32 = schema_find_type(s_pool, n_types, t_name_off, t_name_len, q_pool, frag_type_off[i] as usize, frag_type_len[i] as usize)
      if ftid == NONE_U32 { return ERR_UNKNOWN_TYPE }
      let ftk: u8 = t_kind[ftid as usize]
      if ftk != TY_OBJECT && ftk != TY_INTERFACE { return ERR_TYPE_MISMATCH }
    }
    for i in 0usize..n_frags { f_color[i] = 0u8 }
    for i in 0usize..n_frags {
      if f_color[i] == 0u8 {
        f_color[i] = 1u8
        let rc: i32 = check_frag_cycles_sel(
          frag_first_sel[i], q_pool, n_frags, frag_name_off, frag_name_len, frag_first_sel,
          sel_kind, sel_name_off, sel_name_len, sel_first_child, sel_next, f_color
        )
        if rc != OK { return rc }
        f_color[i] = 2u8
      }
    }
    for i in 0usize..n_frags { frag_used[i] = 0u8 }
  }
  for i in 0usize..n_vars { var_tid[i] = NONE_U32; var_used[i] = 0u8 }

    // 4. Validate every operation's variables and selection sets
    metrics[0usize] = 0u32; metrics[1usize] = 0u32; metrics[2usize] = 0u32
    for oi in 0usize..n_ops {
      let mut root_tid: u32 = mut_tid
      if op_kind[oi] == OP_QUERY { root_tid = query_tid }
      if root_tid == NONE_U32 { return ERR_UNKNOWN_TYPE }

      let vst: usize = op_first_var[oi] as usize
      let vnm: usize = op_num_vars[oi] as usize
      for j in 0usize..vnm {
        let vi: usize = vst + j
        // Duplicate variable name
        for k in 0usize..j {
          let vk: usize = vst + k
          if bytes_eq(q_pool, var_name_off[vi] as usize, var_name_len[vi] as usize, q_pool, var_name_off[vk] as usize, var_name_len[vk] as usize) {
            return ERR_DUP_VAR
          }
        }
        let vtid: u32 = schema_find_type(s_pool, n_types, t_name_off, t_name_len, q_pool, var_type_off[vi] as usize, var_type_len[vi] as usize)
        if vtid == NONE_U32 { return ERR_UNKNOWN_TYPE }
        if !is_input_type(t_kind, vtid) { return ERR_TYPE_MISMATCH }
        var_tid[vi] = vtid
        if var_def_val[vi] != NONE_U32 {
          let rcd: i32 = validate_value_type(
            var_def_val[vi], vtid, var_type_flags[vi], false, op_first_var[oi], op_num_vars[oi],
            s_pool, t_kind, t_first_field, t_num_fields, t_first_enum, t_num_enums,
            f_name_off, f_name_len, f_type_id, f_type_flags, f_def_val, e_name_off, e_name_len,
            q_pool, var_name_off, var_name_len, var_tid, var_type_flags, var_def_val, var_used,
            qv_kind, qv_str_off, qv_str_len, qv_first, qv_next, qof_name_off, qof_name_len, qof_val, qof_next
          )
          if rcd != OK { return rcd }
        }
      }

      let rcs: i32 = validate_selection_set(
        op_first_sel[oi], root_tid, 1u32, max_depth, max_aliases, max_cost,
        op_first_var[oi], op_num_vars[oi],
        s_pool, n_types, t_kind, t_name_off, t_name_len,
        t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
        f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
        a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
        q_pool, n_frags, frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
        var_name_off, var_name_len, var_tid, var_type_flags, var_def_val,
        sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
        sel_first_arg, sel_first_dir, sel_first_child, sel_next,
        qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_next,
        qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next, var_used, frag_used,
        rk_off, rk_len, fn_off, fn_len, rk_tid, 0usize, metrics
      )
      if rcs != OK { return rcs }

      for j in 0usize..vnm {
        if var_used[vst + j] == 0u8 { return ERR_UNUSED_VAR }
      }
    }

    // 5. All fragments must be used
    for i in 0usize..n_frags {
      if frag_used[i] == 0u8 { return ERR_UNUSED_FRAGMENT }
    }
    OK
}

// ============================================================================
// 8. Strict JSON Variables Parser (--vars '{"id":"u1","show":true}')
// ============================================================================

fn json_skip_ws(src: &[u8], len: usize, pos: &mut [usize]) -> ()
  requires pos.len >= 1usize
{
  let mut p: usize = pos[0usize]
  let lim: usize = if len < src.len() { len } else { src.len() }
  while p < lim {
    if p >= src.len() { break }
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  pos[0usize] = p
}

fn json_parse_string(
  src: &[u8], len: usize, pos: &mut [usize],
  pool: &mut [u8], pool_len: &mut [usize],
  out_off: &mut [u32], out_len: &mut [u32]
) -> i32
  requires pos.len >= 1usize
  requires pool_len.len >= 1usize
  requires out_off.len >= 1usize
  requires out_len.len >= 1usize
{
  let mut p: usize = pos[0usize]
  if p >= len || p >= src.len() || src[p] != 34u8 { return ERR_BAD_JSON }
  p = p + 1usize
  let dst: usize = pool_len[0usize]
  while p < len {
    if p >= src.len() { return ERR_BAD_JSON }
    let c: u8 = src[p]
    if c == 34u8 {
      pos[0usize] = p + 1usize
      out_off[0usize] = dst as u32
      out_len[0usize] = (pool_len[0usize] - dst) as u32
      return OK
    }
    if c < 32u8 { return ERR_BAD_JSON }
    if c == 92u8 {
      p = p + 1usize
      if p >= len { return ERR_BAD_JSON }
      let e: u8 = src[p]; p = p + 1usize
      let mut b: u8 = 0u8
      if e == 34u8 { b = 34u8 }
      else if e == 92u8 { b = 92u8 }
      else if e == 47u8 { b = 47u8 }
      else if e == 98u8 { b = 8u8 }
      else if e == 102u8 { b = 12u8 }
      else if e == 110u8 { b = 10u8 }
      else if e == 114u8 { b = 13u8 }
      else if e == 116u8 { b = 9u8 }
      else { return ERR_BAD_JSON }
      let rc: i32 = str_pool_push(pool, pool_len, b)
      if rc != OK { return rc }
    } else {
      let rc: i32 = str_pool_push(pool, pool_len, c)
      if rc != OK { return rc }
      p = p + 1usize
    }
  }
  ERR_BAD_JSON
}

fn json_parse_value(
  src: &[u8], len: usize, pos: &mut [usize], depth: u32,
  pool: &mut [u8], pool_len: &mut [usize],
  v_kind: &mut [u8], v_int: &mut [i64], v_str_off: &mut [u32], v_str_len: &mut [u32],
  v_first: &mut [u32], v_count: &mut [u32], v_next: &mut [u32],
  of_name_off: &mut [u32], of_name_len: &mut [u32], of_val: &mut [u32], of_next: &mut [u32],
  counts: &mut [usize], out_vid: &mut [u32]
) -> i32
  requires pos.len >= 1usize
  requires pool_len.len >= 1usize
  requires counts.len >= 2usize
  requires out_vid.len >= 1usize
{
  if depth > 16u32 { return ERR_BAD_JSON }
  json_skip_ws(src, len, pos)
  let p: usize = pos[0usize]
  if p >= len || p >= src.len() { return ERR_BAD_JSON }
  let vid: usize = counts[0usize]
  if vid >= v_kind.len() || vid >= v_int.len() || vid >= v_str_off.len() || vid >= v_str_len.len() || vid >= v_first.len() || vid >= v_count.len() || vid >= v_next.len() { return ERR_AST_CAP }
  counts[0usize] = vid + 1usize
  v_int[vid] = 0i64; v_str_off[vid] = 0u32; v_str_len[vid] = 0u32
  v_first[vid] = NONE_U32; v_count[vid] = 0u32; v_next[vid] = NONE_U32

  let c: u8 = src[p]
  if c == 34u8 {
    region r {
      let mut oo = alloc<u32>(1usize) in r
      let mut ol = alloc<u32>(1usize) in r
      let rc: i32 = json_parse_string(src, len, pos, pool, pool_len, oo, ol)
      if rc != OK { return rc }
      v_kind[vid] = VK_STRING; v_str_off[vid] = oo[0usize]; v_str_len[vid] = ol[0usize]
    }
    out_vid[0usize] = vid as u32
    return OK
  }
  if c == 116u8 && p + 4usize <= len && is_kw_true(src, p, 4usize) {
    v_kind[vid] = VK_BOOL; v_int[vid] = 1i64; pos[0usize] = p + 4usize
    out_vid[0usize] = vid as u32; return OK
  }
  if c == 102u8 && p + 5usize <= len && is_kw_false(src, p, 5usize) {
    v_kind[vid] = VK_BOOL; v_int[vid] = 0i64; pos[0usize] = p + 5usize
    out_vid[0usize] = vid as u32; return OK
  }
  if c == 110u8 && p + 4usize <= len && is_kw_null(src, p, 4usize) {
    v_kind[vid] = VK_NULL; pos[0usize] = p + 4usize
    out_vid[0usize] = vid as u32; return OK
  }
  if c == 45u8 || is_digit(c) {
    let st: usize = p
    let mut q: usize = p
    if src[q] == 45u8 { q = q + 1usize }
    if q >= len || !is_digit(src[q]) { return ERR_BAD_JSON }
    while q < len && is_digit(src[q]) { q = q + 1usize }
    let mut is_fl: bool = false
    if q < len && src[q] == 46u8 {
      is_fl = true; q = q + 1usize
      if q >= len || !is_digit(src[q]) { return ERR_BAD_JSON }
      while q < len && is_digit(src[q]) { q = q + 1usize }
    }
    if is_fl {
      let dst: usize = pool_len[0usize]
      for i in st..q {
        let rc: i32 = str_pool_push(pool, pool_len, src[i])
        if rc != OK { return rc }
      }
      v_kind[vid] = VK_FLOAT; v_str_off[vid] = dst as u32; v_str_len[vid] = (q - st) as u32
    } else {
      region r {
        let mut iv = alloc<i64>(1usize) in r
        if !parse_i64_slice(src, st, q - st, iv) { return ERR_BAD_JSON }
        v_kind[vid] = VK_INT; v_int[vid] = iv[0usize]
      }
    }
    pos[0usize] = q
    out_vid[0usize] = vid as u32
    return OK
  }
  if c == 91u8 {
    v_kind[vid] = VK_LIST; pos[0usize] = p + 1usize
    json_skip_ws(src, len, pos)
    let mut head: u32 = NONE_U32
    let mut tail: u32 = NONE_U32
    let mut n_el: u32 = 0u32
    if pos[0usize] < len && src[pos[0usize]] != 93u8 {
      while true {
        region r {
          let mut el = alloc<u32>(1usize) in r
          let rc: i32 = json_parse_value(src, len, pos, depth + 1u32, pool, pool_len, v_kind, v_int, v_str_off, v_str_len, v_first, v_count, v_next, of_name_off, of_name_len, of_val, of_next, counts, el)
          if rc != OK { return rc }
          if head == NONE_U32 { head = el[0usize] } else { v_next[tail as usize] = el[0usize] }
          tail = el[0usize]; n_el = n_el + 1u32
        }
        json_skip_ws(src, len, pos)
        if pos[0usize] < len && src[pos[0usize]] == 44u8 { pos[0usize] = pos[0usize] + 1usize }
        else { break }
      }
    }
    if pos[0usize] >= len || src[pos[0usize]] != 93u8 { return ERR_BAD_JSON }
    pos[0usize] = pos[0usize] + 1usize
    v_first[vid] = head; v_count[vid] = n_el
    out_vid[0usize] = vid as u32
    return OK
  }
  if c == 123u8 {
    v_kind[vid] = VK_OBJECT; pos[0usize] = p + 1usize
    json_skip_ws(src, len, pos)
    let mut head: u32 = NONE_U32
    let mut tail: u32 = NONE_U32
    let mut n_f: u32 = 0u32
    if pos[0usize] < len && src[pos[0usize]] != 125u8 {
      while true {
        json_skip_ws(src, len, pos)
        let ofid: usize = counts[1usize]
        if ofid >= of_val.len() { return ERR_AST_CAP }
        counts[1usize] = ofid + 1usize
        region r {
          let mut oo = alloc<u32>(1usize) in r
          let mut ol = alloc<u32>(1usize) in r
          let rc: i32 = json_parse_string(src, len, pos, pool, pool_len, oo, ol)
          if rc != OK { return rc }
          of_name_off[ofid] = oo[0usize]; of_name_len[ofid] = ol[0usize]
        }
        json_skip_ws(src, len, pos)
        if pos[0usize] >= len || src[pos[0usize]] != 58u8 { return ERR_BAD_JSON }
        pos[0usize] = pos[0usize] + 1usize
        region r2 {
          let mut fv = alloc<u32>(1usize) in r2
          let rc2: i32 = json_parse_value(src, len, pos, depth + 1u32, pool, pool_len, v_kind, v_int, v_str_off, v_str_len, v_first, v_count, v_next, of_name_off, of_name_len, of_val, of_next, counts, fv)
          if rc2 != OK { return rc2 }
          of_val[ofid] = fv[0usize]; of_next[ofid] = NONE_U32
        }
        if head == NONE_U32 { head = ofid as u32 } else { of_next[tail as usize] = ofid as u32 }
        tail = ofid as u32; n_f = n_f + 1u32
        json_skip_ws(src, len, pos)
        if pos[0usize] < len && src[pos[0usize]] == 44u8 { pos[0usize] = pos[0usize] + 1usize }
        else { break }
      }
    }
    if pos[0usize] >= len || src[pos[0usize]] != 125u8 { return ERR_BAD_JSON }
    pos[0usize] = pos[0usize] + 1usize
    v_first[vid] = head; v_count[vid] = n_f
    out_vid[0usize] = vid as u32
    return OK
  }
  ERR_BAD_JSON
}

fn parse_vars_json(
  src: &[u8], len: usize,
  pool: &mut [u8], pool_len: &mut [usize],
  v_kind: &mut [u8], v_int: &mut [i64], v_str_off: &mut [u32], v_str_len: &mut [u32],
  v_first: &mut [u32], v_count: &mut [u32], v_next: &mut [u32],
  of_name_off: &mut [u32], of_name_len: &mut [u32], of_val: &mut [u32], of_next: &mut [u32],
  counts: &mut [usize], out_root: &mut [u32]
) -> i32
  requires pool_len.len >= 1usize
{
  if counts.len() < 2usize { return ERR_AST_CAP }
  if out_root.len() < 1usize { return ERR_AST_CAP }
  if len == 0usize {
    out_root[0usize] = NONE_U32
    return OK
  }
  for i in 0usize..len { if src[i] == 0u8 { return ERR_NUL_BYTE } }
  region r {
    let mut pos = alloc<usize>(1usize) in r
    pos[0usize] = 0usize
    let rc: i32 = json_parse_value(src, len, pos, 0u32, pool, pool_len, v_kind, v_int, v_str_off, v_str_len, v_first, v_count, v_next, of_name_off, of_name_len, of_val, of_next, counts, out_root)
    if rc != OK { return rc }
    json_skip_ws(src, len, pos)
    if pos[0usize] != len { return ERR_BAD_JSON }
    if v_kind[out_root[0usize] as usize] != VK_OBJECT { return ERR_BAD_JSON }
    OK
  }
}

// ============================================================================

// ============================================================================
// 9. Built-in Developer Forge SDL, Pure-Byte Store Table, Executor & JSON
// ============================================================================

const EXEC_OK: i32 = 0i32
const EXEC_BUBBLE_NULL: i32 = 1i32

// Runtime entity type tags
const ENT_QUERY: u32 = 1u32
const ENT_MUTATION: u32 = 2u32
const ENT_USER: u32 = 3u32
const ENT_REPO: u32 = 4u32
const ENT_ISSUE: u32 = 5u32
const ENT_COMMIT: u32 = 6u32
const ENT_LABEL: u32 = 7u32

// Store string table indices (populated once before `par for` -> 100% pure!)
const K_CAP: usize = 200usize
const K_BUF_CAP: usize = 4096usize

// Keywords, JSON fragments, type names, field & arg names (0..69)
const K_J_DATA: usize = 0usize
const K_J_NULL: usize = 1usize
const K_J_TRUE: usize = 2usize
const K_J_FALSE: usize = 3usize
const K_J_ERR_PFX: usize = 4usize
const K_J_ERR_SFX: usize = 5usize
const K_ERR_BANNER: usize = 6usize
const K_T_QUERY: usize = 7usize
const K_T_MUTATION: usize = 8usize
const K_T_USER: usize = 9usize
const K_T_REPO: usize = 10usize
const K_T_ISSUE: usize = 11usize
const K_T_COMMIT: usize = 12usize
const K_T_LABEL: usize = 13usize
const K_T_NODE: usize = 14usize
const K_F_ID: usize = 15usize
const K_F_USER: usize = 16usize
const K_F_USERS: usize = 17usize
const K_F_REPO: usize = 18usize
const K_F_REPOS: usize = 19usize
const K_F_ISSUE: usize = 20usize
const K_F_ISSUES: usize = 21usize
const K_F_NODE: usize = 22usize
const K_F_STATS: usize = 23usize
const K_F_STAR_REPO: usize = 24usize
const K_F_ROLE: usize = 25usize
const K_F_LIMIT: usize = 26usize
const K_F_ARCHIVED: usize = 27usize
const K_F_MIN_STARS: usize = 28usize
const K_F_FILTER: usize = 29usize
const K_F_STATE: usize = 30usize
const K_F_MIN_PRIO: usize = 31usize
const K_F_TAG: usize = 32usize
const K_F_DELTA: usize = 33usize
const K_F_LOGIN: usize = 34usize
const K_F_NAME: usize = 35usize
const K_F_BIO: usize = 36usize
const K_F_STARS_GIVEN: usize = 37usize
const K_F_FULLNAME: usize = 38usize
const K_F_STARS: usize = 39usize
const K_F_SCORE: usize = 40usize
const K_F_STRICT_BANNER: usize = 41usize
const K_F_OWNER: usize = 42usize
const K_F_COMMITS: usize = 43usize
const K_F_NUMBER: usize = 44usize
const K_F_TITLE: usize = 45usize
const K_F_PRIORITY: usize = 46usize
const K_F_AUTHOR: usize = 47usize
const K_F_ASSIGNEE: usize = 48usize
const K_F_LABELS: usize = 49usize
const K_F_SHA: usize = 50usize
const K_F_MESSAGE: usize = 51usize
const K_F_ADDITIONS: usize = 52usize
const K_F_DELETIONS: usize = 53usize
const K_F_COLOR: usize = 54usize
const K_F_IF: usize = 55usize
const K_F_ALL: usize = 56usize
const K_E_ADMIN: usize = 57usize
const K_E_MAINTAINER: usize = 58usize
const K_E_CONTRIBUTOR: usize = 59usize
const K_E_OPEN: usize = 60usize
const K_E_CLOSED: usize = 61usize

// Entity string bases:
// Labels (5): id 70..74, name 75..79, color 80..84
const K_LBL_ID: usize = 70usize
const K_LBL_NAME: usize = 75usize
const K_LBL_COLOR: usize = 80usize
// Users (6): id 85..90, login 91..96, name 97..102, bio 103..108
const K_USR_ID: usize = 85usize
const K_USR_LOGIN: usize = 91usize
const K_USR_NAME: usize = 97usize
const K_USR_BIO: usize = 103usize
// Repos (4): id 109..112, name 113..116, fullname 117..120, banner 121..124
const K_REP_ID: usize = 109usize
const K_REP_NAME: usize = 113usize
const K_REP_FULL: usize = 117usize
const K_REP_BANNER: usize = 121usize
// Issues (6): id 125..130, title 131..136
const K_ISS_ID: usize = 125usize
const K_ISS_TITLE: usize = 131usize
// Commits (5): id 137..141, sha 142..146, message 147..151
const K_CMT_ID: usize = 137usize
const K_CMT_SHA: usize = 142usize
const K_CMT_MSG: usize = 147usize

fn load_k_table(base: usize, raw: str, kbuf: &mut [u8], pos: &mut [usize], koff: &mut [u32], klen: &mut [u32]) -> ()
  requires pos.len >= 1usize
{
  let rlen: usize = raw.len()
  let mut p: usize = pos[0usize]
  let mut idx: usize = base
  let mut s: usize = 0usize
  let mut i: usize = 0usize
  while i <= rlen {
    if i == rlen || str_byte(raw, i) == 10u8 {
      let n: usize = i - s
      koff[idx] = p as u32
      klen[idx] = n as u32
      let mut j: usize = 0usize
      while j < n {
        kbuf[p + j] = str_byte(raw, s + j)
        j = j + 1usize
      }
      p = p + n
      idx = idx + 1usize
      s = i + 1usize
    }
    i = i + 1usize
  }
  pos[0usize] = p
}

fn init_store_table(kbuf: &mut [u8], koff: &mut [u32], klen: &mut [u32]) -> () {
  region ir {
    let mut pos = alloc<usize>(1usize) in ir
    pos[0usize] = 0usize
    load_k_table(0usize, "{\"data\":\nnull\ntrue\nfalse\n,\"errors\":[{\"message\":\n}]\nCannot return null for non-nullable field Repo.strictBanner\nQuery\nMutation\nUser\nRepo\nIssue\nCommit\nLabel\nNode\nid\nuser\nusers\nrepo\nrepos\nissue\nissues\nnode\nstats\nstarRepo\nrole\nlimit\narchived\nminStars\nfilter\nstate\nminPriority\ntag\ndelta\nlogin\nname\nbio\nstarsGiven\nfullName\nstars\nscore\nstrictBanner\nowner\ncommits\nnumber\ntitle\npriority\nauthor\nassignee\nlabels\nsha\nmessage\nadditions\ndeletions\ncolor\nif\nall\nADMIN\nMAINTAINER\nCONTRIBUTOR\nOPEN\nCLOSED", kbuf, pos, koff, klen)
    load_k_table(70usize, "l1\nl2\nl3\nl4\nl5\nbug\nperf\nsecurity\nspec\ndocs\nd73a4a\n0075ca\nb60205\n0e8a16\n5319e7\nu1\nu2\nu3\nu4\nu5\nu6\nada\ngrace\nlinus\nbarbara\nken\nmargaret\nAda Lovelace\nGrace Hopper\nLinus Torvalds\nBarbara Liskov\nKen Thompson\nMargaret Hamilton\nAnalytical engines\nCompiler pioneer\n\nAbstraction and types\n\nFlight software\nr1\nr2\nr3\nr4\nphase-lang\ncobol-core\nkernel-sim\nlegacy-vm\nada/phase-lang\ngrace/cobol-core\nlinus/kernel-sim\nbarbara/legacy-vm\nPhase Compiler\nFlow-Matic\nMonolith\n\ni1\ni2\ni3\ni4\ni5\ni6\nVerify bounds elision\nAlias bomb DoS guard\nDocument SDL parser\nFast decimal format\nZero-copy scheduler\nArchive old runtime\nc1\nc2\nc3\nc4\nc5\na1b2c3d\ne4f5a6b\n7c8d9e0\n1f2e3d4\n9a8b7c6\nAdd GraphQL lexer\nAdd cycle detector\nOptimize arena\nTune GCD chunks\nFreeze branch", kbuf, pos, koff, klen)
  }
}

fn builtin_sdl_str() -> str {
  "\"\"\"Developer Forge GraphQL Schema (October 2021 Spec)\"\"\"\nenum IssueState { OPEN CLOSED }\nenum Role { ADMIN MAINTAINER CONTRIBUTOR }\ninterface Node { id: ID! }\ntype Label implements Node { id: ID! name: String! color: String! }\ntype User implements Node { id: ID! login: String! name: String! role: Role! bio: String starsGiven: Int! repos(limit: Int = 5): [Repo!]! }\ntype Commit implements Node { id: ID! sha: String! message: String! additions: Int! deletions: Int! author: User! }\ntype Issue implements Node { id: ID! number: Int! title: String! state: IssueState! priority: Int! author: User! assignee: User labels: [Label!]! }\ntype Repo implements Node { id: ID! name: String! fullName: String! stars: Int! archived: Boolean! score: Float! owner: User! issues(state: IssueState, limit: Int = 10): [Issue!]! commits(limit: Int = 5): [Commit!]! strictBanner: String! }\ninput IssueFilter { state: IssueState minPriority: Int = 0 }\ntype Query { user(id: ID!): User users(role: Role, limit: Int = 10): [User!]! repo(id: ID!): Repo repos(archived: Boolean, minStars: Int = 0, limit: Int = 10): [Repo!]! issue(id: ID!): Issue issues(filter: IssueFilter, limit: Int = 10): [Issue!]! node(id: ID!): Node stats(tag: String = \"all\"): String! }\ntype Mutation { starRepo(id: ID!, delta: Int = 1): Repo }\n"
}

fn eq_k(buf: &[u8], off: usize, len: usize, kbuf: &[u8], koff: &[u32], klen: &[u32], kid: usize) -> bool {
  if (klen[kid] as usize) != len { return false }
  if len == 0usize { return true }
  let ko: usize = koff[kid] as usize
  if off + len > buf.len() || ko + len > kbuf.len() { return false }
  if buf[off] != kbuf[ko] { return false }
  for i in 1usize..len {
    if buf[off + i] != kbuf[ko + i] { return false }
  }
  true
}

fn j_push(out: &mut [u8], pos: &mut [usize], b: u8) -> i32
  requires pos.len >= 1usize
{
  let p: usize = pos[0usize]
  if p >= out.len() { return ERR_OUT_CAP }
  out[p] = b
  pos[0usize] = p + 1usize
  OK
}

fn j_bytes_raw(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> i32
  requires pos.len >= 1usize
{
  let p: usize = pos[0usize]
  if p + len > out.len() { return ERR_OUT_CAP }
  for i in 0usize..len { out[p + i] = src[off + i] }
  pos[0usize] = p + len
  OK
}

fn j_k_raw(out: &mut [u8], pos: &mut [usize], kbuf: &[u8], koff: &[u32], klen: &[u32], kid: usize) -> i32
  requires pos.len >= 1usize
{
  j_bytes_raw(out, pos, kbuf, koff[kid] as usize, klen[kid] as usize)
}

fn j_bytes_escaped(out: &mut [u8], pos: &mut [usize], buf: &[u8], off: usize, len: usize) -> i32
  requires pos.len >= 1usize
{
  let p0: usize = pos[0usize]
  let out_len: usize = out.len()
  if p0 + len + 2usize <= out_len && off + len <= buf.len() {
    out[p0] = 34u8
    let mut p: usize = p0 + 1usize
    let mut clean: bool = true
    for i in 0usize..len {
      let c: u8 = buf[off + i]
      if c < 32u8 || c == 34u8 || c == 92u8 {
        clean = false
        break
      }
      out[p] = c
      p = p + 1usize
    }
    if clean {
      out[p] = 34u8
      pos[0usize] = p + 1usize
      return OK
    }
  }
  let rc0: i32 = j_push(out, pos, 34u8)
  if rc0 != OK { return rc0 }
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c == 34u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 34u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 92u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 92u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 8u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 98u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 12u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 102u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 10u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 110u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 13u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 114u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c == 9u8 { let r1: i32 = j_push(out, pos, 92u8); let r2: i32 = j_push(out, pos, 116u8); if r1 != OK || r2 != OK { return ERR_OUT_CAP } }
    else if c < 32u8 {
      let r1: i32 = j_push(out, pos, 92u8)
      let r2: i32 = j_push(out, pos, 117u8)
      let r3: i32 = j_push(out, pos, 48u8)
      let r4: i32 = j_push(out, pos, 48u8)
      let hi: u8 = (c >> 4u8) & 15u8
      let lo: u8 = c & 15u8
      let hc: u8 = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
      let lc: u8 = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
      let r5: i32 = j_push(out, pos, hc)
      let r6: i32 = j_push(out, pos, lc)
      if r1 != OK || r2 != OK || r3 != OK || r4 != OK || r5 != OK || r6 != OK { return ERR_OUT_CAP }
    } else {
      let rc: i32 = j_push(out, pos, c)
      if rc != OK { return rc }
    }
  }
  j_push(out, pos, 34u8)
}

fn j_k_escaped(out: &mut [u8], pos: &mut [usize], kbuf: &[u8], koff: &[u32], klen: &[u32], kid: usize) -> i32
  requires pos.len >= 1usize
{
  let off: usize = koff[kid] as usize
  let len: usize = klen[kid] as usize
  let p0: usize = pos[0usize]
  if len + 2usize > out.len() || p0 > out.len() - (len + 2usize) || len > kbuf.len() || off > kbuf.len() - len { return ERR_OUT_CAP }
  let dst: &mut [u8] = &mut out[p0..(p0 + len + 2usize)]
  let src: &[u8] = &kbuf[off..(off + len)]
  dst[0usize] = 34u8
  for i in 0usize..len {
    dst[i + 1usize] = src[i]
  }
  dst[len + 1usize] = 34u8
  pos[0usize] = p0 + len + 2usize
  OK
}

fn j_key_colon(out: &mut [u8], pos: &mut [usize], buf: &[u8], off: usize, len: usize) -> i32
  requires pos.len >= 1usize
{
  let p0: usize = pos[0usize]
  if len + 3usize > out.len() || p0 > out.len() - (len + 3usize) || len > buf.len() || off > buf.len() - len { return ERR_OUT_CAP }
  let dst: &mut [u8] = &mut out[p0..(p0 + len + 3usize)]
  let src: &[u8] = &buf[off..(off + len)]
  dst[0usize] = 34u8
  for i in 0usize..len {
    dst[i + 1usize] = src[i]
  }
  dst[len + 1usize] = 34u8
  dst[len + 2usize] = 58u8
  pos[0usize] = p0 + len + 3usize
  OK
}

fn j_i64(out: &mut [u8], pos: &mut [usize], val: i64) -> i32
  requires pos.len >= 1usize
{
  let mut v: u64 = 0u64
  if val < 0i64 {
    let rc: i32 = j_push(out, pos, 45u8)
    if rc != OK { return rc }
    v = (0i64 - val) as u64
  } else {
    v = val as u64
  }
  if pos[0usize] + 24usize > out.len() { return ERR_OUT_CAP }
  let w: usize = write_u64_dec(out, pos[0usize], v)
  pos[0usize] = pos[0usize] + w
  OK
}

fn j_score_x100(out: &mut [u8], pos: &mut [usize], sx: i64) -> i32
  requires pos.len >= 1usize
{
  let whole: i64 = sx / 100i64
  let frac: i64 = sx % 100i64
  let rc1: i32 = j_i64(out, pos, whole)
  if rc1 != OK { return rc1 }
  let rc2: i32 = j_push(out, pos, 46u8)
  if rc2 != OK { return rc2 }
  let d1: u8 = (48i64 + (frac / 10i64)) as u8
  let d2: u8 = (48i64 + (frac % 10i64)) as u8
  let rc3: i32 = j_push(out, pos, d1)
  if rc3 != OK { return rc3 }
  if d2 != 48u8 {
    let rc4: i32 = j_push(out, pos, d2)
    if rc4 != OK { return rc4 }
  }
  OK
}

// Pure numeric entity accessors
fn ent_type_kid(ent_type: u32) -> usize {
  if ent_type == ENT_QUERY { return K_T_QUERY }
  if ent_type == ENT_MUTATION { return K_T_MUTATION }
  if ent_type == ENT_USER { return K_T_USER }
  if ent_type == ENT_REPO { return K_T_REPO }
  if ent_type == ENT_ISSUE { return K_T_ISSUE }
  if ent_type == ENT_COMMIT { return K_T_COMMIT }
  K_T_LABEL
}
fn user_role_kid(idx: u32) -> usize {
  if idx == 0u32 || idx == 3u32 { return K_E_ADMIN }
  if idx == 4u32 { return K_E_CONTRIBUTOR }
  K_E_MAINTAINER
}
fn user_has_bio(idx: u32) -> bool { idx != 2u32 && idx != 4u32 }
fn user_stars_given(idx: u32) -> i64 {
  if idx == 0u32 { return 42i64 }
  if idx == 1u32 { return 31i64 }
  if idx == 2u32 { return 12i64 }
  if idx == 3u32 { return 27i64 }
  if idx == 4u32 { return 19i64 }
  55i64
}
fn repo_stars(idx: u32) -> i64 {
  if idx == 0u32 { return 1280i64 }
  if idx == 1u32 { return 640i64 }
  if idx == 2u32 { return 2048i64 }
  120i64
}
fn repo_archived(idx: u32) -> bool { idx == 3u32 }
fn repo_score_x100(idx: u32) -> i64 {
  if idx == 0u32 { return 9850i64 }
  if idx == 1u32 { return 9425i64 }
  if idx == 2u32 { return 9675i64 }
  8150i64
}
fn repo_owner(idx: u32) -> u32 { idx }
fn repo_has_banner(idx: u32) -> bool { idx != 3u32 }
fn issue_repo(idx: u32) -> u32 {
  if idx <= 2u32 { return 0u32 }
  if idx == 3u32 { return 1u32 }
  if idx == 4u32 { return 2u32 }
  3u32
}
fn issue_number(idx: u32) -> i64 {
  if idx == 0u32 { return 101i64 }
  if idx == 1u32 { return 102i64 }
  if idx == 2u32 { return 103i64 }
  if idx == 3u32 { return 201i64 }
  if idx == 4u32 { return 301i64 }
  401i64
}
fn issue_state_kid(idx: u32) -> usize {
  if idx == 0u32 || idx == 1u32 || idx == 3u32 { return K_E_OPEN }
  K_E_CLOSED
}
fn issue_priority(idx: u32) -> i64 {
  if idx == 0u32 { return 3i64 }
  if idx == 1u32 { return 5i64 }
  if idx == 2u32 { return 1i64 }
  if idx == 3u32 { return 2i64 }
  if idx == 4u32 { return 4i64 }
  1i64
}
fn issue_author(idx: u32) -> u32 {
  if idx == 0u32 { return 1u32 }
  if idx == 1u32 { return 3u32 }
  if idx == 2u32 { return 4u32 }
  if idx == 3u32 { return 0u32 }
  if idx == 4u32 { return 5u32 }
  2u32
}
fn issue_assignee(idx: u32) -> u32 {
  if idx == 0u32 { return 0u32 }
  if idx == 1u32 { return 5u32 }
  if idx == 3u32 { return 1u32 }
  if idx == 4u32 { return 2u32 }
  NONE_U32
}
fn issue_label_count(idx: u32) -> u32 {
  if idx == 0u32 || idx == 1u32 || idx == 4u32 { return 2u32 }
  1u32
}
fn issue_label_at(idx: u32, k: u32) -> u32 {
  if idx == 0u32 { return if k == 0u32 { 1u32 } else { 3u32 } }
  if idx == 1u32 { return if k == 0u32 { 2u32 } else { 0u32 } }
  if idx == 2u32 { return 4u32 }
  if idx == 3u32 { return 1u32 }
  if idx == 4u32 { return if k == 0u32 { 1u32 } else { 0u32 } }
  4u32
}
fn commit_repo(idx: u32) -> u32 {
  if idx <= 1u32 { return 0u32 }
  if idx == 2u32 { return 1u32 }
  if idx == 3u32 { return 2u32 }
  3u32
}
fn commit_additions(idx: u32) -> i64 {
  if idx == 0u32 { return 420i64 }
  if idx == 1u32 { return 185i64 }
  if idx == 2u32 { return 92i64 }
  if idx == 3u32 { return 64i64 }
  10i64
}
fn commit_deletions(idx: u32) -> i64 {
  if idx == 0u32 { return 12i64 }
  if idx == 1u32 { return 4i64 }
  if idx == 2u32 { return 31i64 }
  if idx == 3u32 { return 18i64 }
  50i64
}
fn commit_author(idx: u32) -> u32 {
  if idx == 0u32 { return 0u32 }
  if idx == 1u32 { return 3u32 }
  if idx == 2u32 { return 1u32 }
  if idx == 3u32 { return 2u32 }
  5u32
}

fn lookup_ent_id(buf: &[u8], off: usize, len: usize, kbuf: &[u8], koff: &[u32], klen: &[u32], base: usize, count: usize) -> u32 {
  if len == 0usize || len > buf.len() || off > buf.len() - len { return NONE_U32 }
  let b0: u8 = buf[off]
  if len == 2usize {
    let b1: u8 = buf[off + 1usize]
    for i in 0usize..count {
      let kid: usize = base + i
      if klen[kid] == 2u32 {
        let ko: usize = koff[kid] as usize
        if ko + 2usize <= kbuf.len() && kbuf[ko] == b0 && kbuf[ko + 1usize] == b1 { return i as u32 }
      }
    }
    return NONE_U32
  }
  for i in 0usize..count {
    let kid: usize = base + i
    if (klen[kid] as usize) == len {
      let ko: usize = koff[kid] as usize
      if ko < kbuf.len() && kbuf[ko] == b0 && bytes_eq(buf, off, len, kbuf, ko, len) { return i as u32 }
    }
  }
  NONE_U32
}

fn resolve_val_id(
  val_id: u32, op_first_var: u32, op_num_vars: u32, vars_root: u32,
  q_pool: &[u8], var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  qv_kind: &[u8], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32]
) -> u32 {
  if val_id == NONE_U32 { return NONE_U32 }
  let vi: usize = val_id as usize
  if qv_kind[vi] != VK_VAR { return val_id }
  let vno: usize = qv_str_off[vi] as usize
  let vnl: usize = qv_str_len[vi] as usize
  if vars_root != NONE_U32 {
    let mut of_c: u32 = qv_first[vars_root as usize]
    while of_c != NONE_U32 {
      let ofi: usize = of_c as usize
      if ofi >= qof_name_off.len() || ofi >= qof_name_len.len() || ofi >= qof_val.len() || ofi >= qof_next.len() { break }
      if bytes_eq_same(q_pool, qof_name_off[ofi] as usize, qof_name_len[ofi] as usize, vno, vnl) {
        return qof_val[ofi]
      }
      of_c = qof_next[ofi]
    }
  }
  let var_idx: u32 = find_var_in_op(q_pool, op_first_var, op_num_vars, var_name_off, var_name_len, vno, vnl)
  if var_idx != NONE_U32 { return var_def_val[var_idx as usize] }
  NONE_U32
}

fn find_field_arg_val(
  first_arg: u32, name_kid: usize, op_first_var: u32, op_num_vars: u32, vars_root: u32,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  q_pool: &[u8], var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32]
) -> u32 {
  if first_arg == NONE_U32 { return NONE_U32 }
  let want_len: u32 = klen[name_kid]
  let wl: usize = want_len as usize
  let want_off: usize = koff[name_kid] as usize
  if wl == 0usize || wl > kbuf.len() || want_off > kbuf.len() - wl { return NONE_U32 }
  let wb0: u8 = kbuf[want_off]
  let wbl: u8 = kbuf[want_off + wl - 1usize]
  let mut a: u32 = first_arg
  while a != NONE_U32 {
    let ai: usize = a as usize
    if ai >= qa_name_len.len() || ai >= qa_name_off.len() || ai >= qa_val.len() || ai >= qa_next.len() { break }
    if qa_name_len[ai] == want_len {
      let qo: usize = qa_name_off[ai] as usize
      if wl <= q_pool.len() && qo <= q_pool.len() - wl && q_pool[qo] == wb0 && q_pool[qo + wl - 1usize] == wbl && bytes_eq_tail(q_pool, qo, kbuf, want_off, wl) {
        let vid: u32 = qa_val[ai]
        if vid != NONE_U32 && qv_kind[vid as usize] != VK_VAR { return vid }
        return resolve_val_id(
          vid, op_first_var, op_num_vars, vars_root, q_pool,
          var_name_off, var_name_len, var_def_val, qv_kind, qv_str_off, qv_str_len, qv_first,
          qof_name_off, qof_name_len, qof_val, qof_next
        )
      }
    }
    a = qa_next[ai]
  }
  NONE_U32
}

fn eval_should_include(
  first_dir: u32, op_first_var: u32, op_num_vars: u32, vars_root: u32,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  q_pool: &[u8], var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32]
) -> bool {
  let mut d: u32 = first_dir
  while d != NONE_U32 {
    let di: usize = d as usize
    if di >= d_name_off.len() || di >= d_name_len.len() || di >= d_first_arg.len() || di >= d_next.len() { break }
    let is_inc: bool = is_kw_include(q_pool, d_name_off[di] as usize, d_name_len[di] as usize)
    let is_skip: bool = is_kw_skip(q_pool, d_name_off[di] as usize, d_name_len[di] as usize)
    if is_inc || is_skip {
      let vid: u32 = find_field_arg_val(
        d_first_arg[di], K_F_IF, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool,
        var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next,
        qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next
      )
      let vi_e: usize = vid as usize
      let cond: bool = if vid != NONE_U32 && vi_e < qv_kind.len() && vi_e < qv_int.len() && qv_kind[vi_e] == VK_BOOL { qv_int[vi_e] != 0i64 } else { false }
      if is_inc && !cond { return false }
      if is_skip && cond { return false }
    }
    d = d_next[di]
  }
  true
}

fn type_matches_cond(ent_type: u32, q_pool: &[u8], t_off: u32, t_len: u32, kbuf: &[u8], koff: &[u32], klen: &[u32]) -> bool {
  if t_off == NONE_U32 { return true }
  if eq_k(q_pool, t_off as usize, t_len as usize, kbuf, koff, klen, ent_type_kid(ent_type)) { return true }
  if ent_type >= ENT_USER && ent_type <= ENT_LABEL && eq_k(q_pool, t_off as usize, t_len as usize, kbuf, koff, klen, K_T_NODE) {
    return true
  }
  false
}

fn collect_fields(
  first_sel: u32, ent_type: u32, op_first_var: u32, op_num_vars: u32, vars_root: u32,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  q_pool: &[u8], n_frags: usize,
  frag_name_off: &[u32], frag_name_len: &[u32], frag_type_off: &[u32], frag_type_len: &[u32], frag_first_sel: &[u32],
  var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  sel_kind: &[u8], sel_alias_off: &[u32], sel_alias_len: &[u32], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_dir: &[u32], sel_first_child: &[u32], sel_next: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32],
  out_sels: &mut [u32], out_cnt: &mut [usize]
) -> ()
  requires out_cnt.len >= 1usize
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
{
  let mut s: u32 = first_sel
  while s != NONE_U32 {
    let si: usize = s as usize
    if si >= sel_kind.len() { break }
    let inc: bool = if sel_first_dir[si] == NONE_U32 {
      true
    } else {
      eval_should_include(
        sel_first_dir[si], op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool,
        var_name_off, var_name_len, var_def_val, d_name_off, d_name_len, d_first_arg, d_next,
        qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
        qof_name_off, qof_name_len, qof_val, qof_next
      )
    }
    if inc {
      if si >= sel_kind.len() || si >= sel_alias_off.len() || si >= sel_alias_len.len() || si >= sel_name_off.len() || si >= sel_name_len.len() { break }
      let sk: u8 = sel_kind[si]
      if sk == SEL_FIELD {
        let rko: u32 = if sel_alias_off[si] != NONE_U32 { sel_alias_off[si] } else { sel_name_off[si] }
        let rkl: u32 = if sel_alias_off[si] != NONE_U32 { sel_alias_len[si] } else { sel_name_len[si] }
        let mut dup: bool = false
        if out_cnt.len() < 1usize { break }
        let cnt: usize = out_cnt[0usize]
        let rkb0: u8 = if rkl > 0u32 && (rko as usize) < q_pool.len() { q_pool[rko as usize] } else { 0u8 }
        for k in 0usize..cnt {
          if k >= out_sels.len() { break }
          let prev_i: usize = out_sels[k] as usize
          if prev_i >= sel_alias_off.len() || prev_i >= sel_alias_len.len() || prev_i >= sel_name_off.len() || prev_i >= sel_name_len.len() { break }
          let pl: u32 = if sel_alias_off[prev_i] != NONE_U32 { sel_alias_len[prev_i] } else { sel_name_len[prev_i] }
          if pl == rkl {
            let po: u32 = if sel_alias_off[prev_i] != NONE_U32 { sel_alias_off[prev_i] } else { sel_name_off[prev_i] }
            if (rkl == 0u32 || ((po as usize) < q_pool.len() && q_pool[po as usize] == rkb0)) && bytes_eq_same(q_pool, po as usize, pl as usize, rko as usize, rkl as usize) { dup = true; break }
          }
        }
        if !dup && cnt < out_sels.len() && out_cnt.len() >= 1usize {
          out_sels[cnt] = s
          out_cnt[0usize] = cnt + 1usize
        }
      } else if sk == SEL_INLINE_FRAG {
        if si < sel_name_off.len() && si < sel_name_len.len() && si < sel_first_child.len() && type_matches_cond(ent_type, q_pool, sel_name_off[si], sel_name_len[si], kbuf, koff, klen) {
          collect_fields(
            sel_first_child[si], ent_type, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, n_frags,
            frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
            var_name_off, var_name_len, var_def_val, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
            sel_first_dir, sel_first_child, sel_next, d_name_off, d_name_len, d_first_arg, d_next,
            qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
            qof_name_off, qof_name_len, qof_val, qof_next, out_sels, out_cnt
          )
        }
      } else if sk == SEL_FRAG_SPREAD {
        let fid: u32 = if si < sel_name_off.len() && si < sel_name_len.len() { find_frag_by_name(q_pool, n_frags, frag_name_off, frag_name_len, sel_name_off[si] as usize, sel_name_len[si] as usize) } else { NONE_U32 }
        if fid != NONE_U32 {
          let fi: usize = fid as usize
          if fi < frag_type_off.len() && fi < frag_type_len.len() && fi < frag_first_sel.len() && type_matches_cond(ent_type, q_pool, frag_type_off[fi], frag_type_len[fi], kbuf, koff, klen) {
            collect_fields(
              frag_first_sel[fi], ent_type, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, n_frags,
              frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
              var_name_off, var_name_len, var_def_val, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
              sel_first_dir, sel_first_child, sel_next, d_name_off, d_name_len, d_first_arg, d_next,
              qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
              qof_name_off, qof_name_len, qof_val, qof_next, out_sels, out_cnt
            )
          }
        }
      }
    }
    s = sel_next[si]
  }
}

fn record_exec_error_k(err_buf: &mut [u8], err_len: &mut [usize], kbuf: &[u8], koff: &[u32], klen: &[u32], kid: usize) -> ()
  requires err_len.len >= 1usize
{
  if err_len[0usize] > 0usize { return }
  let n: usize = klen[kid] as usize
  let off: usize = koff[kid] as usize
  if n <= err_buf.len() {
    for i in 0usize..n { err_buf[i] = kbuf[off + i] }
    err_len[0usize] = n
  }
}

fn exec_object(
  ent_type: u32, ent_idx: u32, star_delta: i64, first_sel: u32,
  op_first_var: u32, op_num_vars: u32, vars_root: u32,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  q_pool: &[u8], n_frags: usize,
  frag_name_off: &[u32], frag_name_len: &[u32], frag_type_off: &[u32], frag_type_len: &[u32], frag_first_sel: &[u32],
  var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  sel_kind: &[u8], sel_alias_off: &[u32], sel_alias_len: &[u32], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_arg: &[u32], sel_first_dir: &[u32], sel_first_child: &[u32], sel_next: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32],
  sels_stk: &mut [u32], sels_base: usize, w_cnt: &mut [usize],
  out: &mut [u8], out_pos: &mut [usize],
  err_buf: &mut [u8], err_len: &mut [usize]
) -> i32
  requires w_cnt.len >= 1usize
  requires out_pos.len >= 1usize
  requires err_len.len >= 1usize
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
  requires qv_int.len >= qv_kind.len
  requires qv_str_off.len >= qv_kind.len
  requires qv_str_len.len >= qv_kind.len
  requires qv_first.len >= qv_kind.len
  requires qof_name_len.len >= qof_name_off.len
  requires qof_val.len >= qof_name_off.len
  requires qof_next.len >= qof_name_off.len
{
  let mut fast_cnt: usize = 0usize
  let max_sels: usize = if sels_base + 128usize <= sels_stk.len() { sels_base + 128usize } else { sels_stk.len() }
  let mut need_collect: bool = false
  let mut seen_mask: u64 = 0u64
  let mut fs: u32 = first_sel
  while fs != NONE_U32 {
    let fsi: usize = fs as usize
    if fsi >= sel_kind.len() { return ERR_AST_CAP }
    if sel_kind[fsi] != SEL_FIELD || sel_first_dir[fsi] != NONE_U32 {
      need_collect = true
      break
    }
    let rko: u32 = if sel_alias_off[fsi] != NONE_U32 { sel_alias_off[fsi] } else { sel_name_off[fsi] }
    let rkl: u32 = if sel_alias_off[fsi] != NONE_U32 { sel_alias_len[fsi] } else { sel_name_len[fsi] }
    let rkb0: u8 = if rkl > 0u32 && (rko as usize) < q_pool.len() { q_pool[rko as usize] } else { 0u8 }
    let rk_bit: u64 = 1u64 << (((rkl as u64) * 7u64 + (rkb0 as u64)) & 63u64)
    let mut dup: bool = false
    if (seen_mask & rk_bit) != 0u64 {
      for k in 0usize..fast_cnt {
        let sk_i: usize = sels_base + k
        if sk_i >= sels_stk.len() { break }
        let prev_i: usize = sels_stk[sk_i] as usize
        if prev_i >= sel_kind.len() { break }
        let pl: u32 = if sel_alias_off[prev_i] != NONE_U32 { sel_alias_len[prev_i] } else { sel_name_len[prev_i] }
        if pl == rkl {
          let po: u32 = if sel_alias_off[prev_i] != NONE_U32 { sel_alias_off[prev_i] } else { sel_name_off[prev_i] }
          if (rkl == 0u32 || ((po as usize) < q_pool.len() && q_pool[po as usize] == rkb0)) && bytes_eq_same(q_pool, po as usize, pl as usize, rko as usize, rkl as usize) { dup = true; break }
        }
      }
    }
    seen_mask = seen_mask | rk_bit
    if !dup && sels_base + fast_cnt < max_sels {
      let sw_i: usize = sels_base + fast_cnt
      if sw_i < sels_stk.len() { sels_stk[sw_i] = fs }
      fast_cnt = fast_cnt + 1usize
    }
    fs = sel_next[fsi]
  }
  if need_collect {
    w_cnt[0usize] = 0usize
    if max_sels <= sels_stk.len() && sels_base <= max_sels {
      collect_fields(
        first_sel, ent_type, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, n_frags,
        frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
        var_name_off, var_name_len, var_def_val, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
        sel_first_dir, sel_first_child, sel_next, d_name_off, d_name_len, d_first_arg, d_next,
        qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
        qof_name_off, qof_name_len, qof_val, qof_next, &mut sels_stk[sels_base..max_sels], w_cnt
      )
    }
    fast_cnt = w_cnt[0usize]
  }
  let p_open: usize = out_pos[0usize]
  if p_open >= out.len() { return ERR_OUT_CAP }
  out[p_open] = 123u8
  out_pos[0usize] = p_open + 1usize
  let cnt: usize = fast_cnt
  let next_base: usize = sels_base + cnt
  for i in 0usize..cnt {
    if i > 0usize {
      let p_cm: usize = out_pos[0usize]
      if p_cm >= out.len() { return ERR_OUT_CAP }
      out[p_cm] = 44u8
      out_pos[0usize] = p_cm + 1usize
    }
    let si_stk: usize = sels_base + i
    if si_stk >= sels_stk.len() { return ERR_AST_CAP }
    let si: usize = sels_stk[si_stk] as usize
    if si >= sel_kind.len() { return ERR_AST_CAP }
    let rko: usize = if sel_alias_off[si] != NONE_U32 { sel_alias_off[si] as usize } else { sel_name_off[si] as usize }
    let rkl: usize = if sel_alias_off[si] != NONE_U32 { sel_alias_len[si] as usize } else { sel_name_len[si] as usize }
      let rck: i32 = j_key_colon(out, out_pos, q_pool, rko, rkl)
      if rck != OK { return rck }

      // Check if we can skip copy when already clean in exec_object
      let fno: usize = sel_name_off[si] as usize
      let fnl: usize = sel_name_len[si] as usize
      let val_start: usize = out_pos[0usize]
      let fb0: u8 = if fnl > 0usize && fno < q_pool.len() { q_pool[fno] } else { 0u8 }
      let fbl: u8 = if fnl > 0usize && fnl <= q_pool.len() && fno <= q_pool.len() - fnl { q_pool[fno + fnl - 1usize] } else { 0u8 }
      let ftag: u64 = ((fnl as u64) << 16u64) | ((fb0 as u64) << 8u64) | (fbl as u64)

      if ftag == 679781u64 && is_kw_typename(q_pool, fno, fnl) {
        let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, ent_type_kid(ent_type))
        if rc != OK { return rc }
        continue
      }

      let mut call_sub: u32 = 0u32
      let mut sub_type: u32 = 0u32
      let mut sub_idx: u32 = NONE_U32
      let mut sub_delta: i64 = 0i64
      let mut call_list: bool = false
      let mut list_cnt: u32 = 0u32
      let mut list_pack: u32 = 0u32
      let farg: u32 = sel_first_arg[si]
      let mut id_vid: u32 = NONE_U32
      let mut lim_vid: u32 = NONE_U32
      let mut has_id_vid: bool = false
      let mut has_lim_vid: bool = false
      if farg != NONE_U32 {
        let mut fa_c: u32 = farg
        while fa_c != NONE_U32 {
          let fai: usize = fa_c as usize
          if fai >= qa_name_off.len() { break }
          let qal: u32 = qa_name_len[fai]
          let qao: usize = qa_name_off[fai] as usize
          if qal == 2u32 && qao + 2usize <= q_pool.len() && q_pool[qao] == 105u8 && q_pool[qao + 1usize] == 100u8 {
            let v0: u32 = qa_val[fai]
            if v0 != NONE_U32 && (v0 as usize) < qv_kind.len() && qv_kind[v0 as usize] != VK_VAR { id_vid = v0 }
            else { id_vid = resolve_val_id(v0, op_first_var, op_num_vars, vars_root, q_pool, var_name_off, var_name_len, var_def_val, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next) }
            has_id_vid = true
          } else if qal == 5u32 && qao + 5usize <= q_pool.len() && q_pool[qao] == 108u8 && is_kw_limit(q_pool, qao, 5usize) {
            let v0: u32 = qa_val[fai]
            if v0 != NONE_U32 && (v0 as usize) < qv_kind.len() && qv_kind[v0 as usize] != VK_VAR { lim_vid = v0 }
            else { lim_vid = resolve_val_id(v0, op_first_var, op_num_vars, vars_root, q_pool, var_name_off, var_name_len, var_def_val, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next) }
            has_lim_vid = true
          }
          fa_c = qa_next[fai]
        }
      }

      if ent_type == ENT_QUERY {
        if ftag == 292210u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_USER) {
          let vid: u32 = if has_id_vid { id_vid } else { NONE_U32 }
          let vi_u: usize = vid as usize
          sub_type = ENT_USER
          sub_idx = if vid != NONE_U32 && vi_u < qv_kind.len() && qv_kind[vi_u] == VK_STRING { lookup_ent_id(q_pool, qv_str_off[vi_u] as usize, qv_str_len[vi_u] as usize, kbuf, koff, klen, K_USR_ID, 6usize) } else { NONE_U32 }
          call_sub = 1u32
        } else if ftag == 357747u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_USERS) {
          let r_vid: u32 = find_field_arg_val(farg, K_F_ROLE, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let lvi: usize = l_vid as usize
          let lim: i64 = if l_vid != NONE_U32 && lvi < qv_kind.len() && qv_kind[lvi] == VK_INT { qv_int[lvi] } else { 10i64 }
          call_list = true
          sub_type = ENT_USER
          for uid in 0u32..6u32 {
            if (list_cnt as i64) >= lim { break }
            let mut ok_r: bool = true
            let rvi: usize = r_vid as usize
            if r_vid != NONE_U32 && rvi < qv_kind.len() && (qv_kind[rvi] == VK_ENUM || qv_kind[rvi] == VK_STRING) {
              ok_r = eq_k(q_pool, qv_str_off[rvi] as usize, qv_str_len[rvi] as usize, kbuf, koff, klen, user_role_kid(uid))
            }
            if ok_r {
              list_pack = list_pack | (uid << (list_cnt * 4u32))
              list_cnt = list_cnt + 1u32
            }
          }
        } else if ftag == 291439u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_REPO) {
          let vid: u32 = if has_id_vid { id_vid } else { NONE_U32 }
          let vi_r: usize = vid as usize
          sub_type = ENT_REPO
          sub_idx = if vid != NONE_U32 && vi_r < qv_kind.len() && qv_kind[vi_r] == VK_STRING { lookup_ent_id(q_pool, qv_str_off[vi_r] as usize, qv_str_len[vi_r] as usize, kbuf, koff, klen, K_REP_ID, 4usize) } else { NONE_U32 }
          call_sub = 1u32
        } else if ftag == 356979u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_REPOS) {
          let a_vid: u32 = find_field_arg_val(farg, K_F_ARCHIVED, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let ms_vid: u32 = find_field_arg_val(farg, K_F_MIN_STARS, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let msvi: usize = ms_vid as usize
          let lvi2: usize = l_vid as usize
          let avi: usize = a_vid as usize
          let min_s: i64 = if ms_vid != NONE_U32 && msvi < qv_kind.len() && qv_kind[msvi] == VK_INT { qv_int[msvi] } else { 0i64 }
          let lim: i64 = if l_vid != NONE_U32 && lvi2 < qv_kind.len() && qv_kind[lvi2] == VK_INT { qv_int[lvi2] } else { 10i64 }
          call_list = true
          sub_type = ENT_REPO
          for rid in 0u32..4u32 {
            if (list_cnt as i64) >= lim { break }
            let mut ok_r: bool = repo_stars(rid) >= min_s
            if ok_r && a_vid != NONE_U32 && avi < qv_kind.len() && qv_kind[avi] == VK_BOOL {
              ok_r = repo_archived(rid) == (qv_int[avi] != 0i64)
            }
            if ok_r {
              list_pack = list_pack | (rid << (list_cnt * 4u32))
              list_cnt = list_cnt + 1u32
            }
          }
        } else if ftag == 354661u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_ISSUE) {
          let vid: u32 = if has_id_vid { id_vid } else { NONE_U32 }
          let vi_i: usize = vid as usize
          sub_type = ENT_ISSUE
          sub_idx = if vid != NONE_U32 && vi_i < qv_kind.len() && qv_kind[vi_i] == VK_STRING { lookup_ent_id(q_pool, qv_str_off[vi_i] as usize, qv_str_len[vi_i] as usize, kbuf, koff, klen, K_ISS_ID, 6usize) } else { NONE_U32 }
          call_sub = 1u32
        } else if ftag == 420211u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_ISSUES) {
          let f_vid: u32 = find_field_arg_val(farg, K_F_FILTER, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let lvi3: usize = l_vid as usize
          let fvi: usize = f_vid as usize
          let lim: i64 = if l_vid != NONE_U32 && lvi3 < qv_kind.len() && qv_kind[lvi3] == VK_INT { qv_int[lvi3] } else { 10i64 }
          let mut f_state_vid: u32 = NONE_U32
          let mut f_min_p: i64 = 0i64
          if f_vid != NONE_U32 && fvi < qv_kind.len() && qv_kind[fvi] == VK_OBJECT {
            let mut oc: u32 = qv_first[fvi]
            while oc != NONE_U32 {
              let oci: usize = oc as usize
              if oci >= qof_name_off.len() { break }
              let rv: u32 = resolve_val_id(qof_val[oci], op_first_var, op_num_vars, vars_root, q_pool, var_name_off, var_name_len, var_def_val, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
              if eq_k(q_pool, qof_name_off[oci] as usize, qof_name_len[oci] as usize, kbuf, koff, klen, K_F_STATE) { f_state_vid = rv }
              else if eq_k(q_pool, qof_name_off[oci] as usize, qof_name_len[oci] as usize, kbuf, koff, klen, K_F_MIN_PRIO) {
                let rvi2: usize = rv as usize
                if rv != NONE_U32 && rvi2 < qv_kind.len() && qv_kind[rvi2] == VK_INT { f_min_p = qv_int[rvi2] }
              }
              oc = qof_next[oci]
            }
          }
          call_list = true
          sub_type = ENT_ISSUE
          let fsvi: usize = f_state_vid as usize
          for iid in 0u32..6u32 {
            if (list_cnt as i64) >= lim { break }
            let mut ok_i: bool = issue_priority(iid) >= f_min_p
            if ok_i && f_state_vid != NONE_U32 && fsvi < qv_kind.len() && (qv_kind[fsvi] == VK_ENUM || qv_kind[fsvi] == VK_STRING) {
              ok_i = eq_k(q_pool, qv_str_off[fsvi] as usize, qv_str_len[fsvi] as usize, kbuf, koff, klen, issue_state_kid(iid))
            }
            if ok_i {
              list_pack = list_pack | (iid << (list_cnt * 4u32))
              list_cnt = list_cnt + 1u32
            }
          }
        } else if ftag == 290405u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_NODE) {
          let vid: u32 = if has_id_vid { id_vid } else { NONE_U32 }
          let vi_n: usize = vid as usize
          if vid != NONE_U32 && vi_n < qv_kind.len() && qv_kind[vi_n] == VK_STRING {
            let so: usize = qv_str_off[vi_n] as usize
            let sl: usize = qv_str_len[vi_n] as usize
            let u: u32 = lookup_ent_id(q_pool, so, sl, kbuf, koff, klen, K_USR_ID, 6usize)
            if u != NONE_U32 { sub_type = ENT_USER; sub_idx = u }
            else {
              let r: u32 = lookup_ent_id(q_pool, so, sl, kbuf, koff, klen, K_REP_ID, 4usize)
              if r != NONE_U32 { sub_type = ENT_REPO; sub_idx = r }
              else {
                let is_i: u32 = lookup_ent_id(q_pool, so, sl, kbuf, koff, klen, K_ISS_ID, 6usize)
                if is_i != NONE_U32 { sub_type = ENT_ISSUE; sub_idx = is_i }
                else {
                  let cm: u32 = lookup_ent_id(q_pool, so, sl, kbuf, koff, klen, K_CMT_ID, 5usize)
                  if cm != NONE_U32 { sub_type = ENT_COMMIT; sub_idx = cm }
                  else {
                    let lb: u32 = lookup_ent_id(q_pool, so, sl, kbuf, koff, klen, K_LBL_ID, 5usize)
                    if lb != NONE_U32 { sub_type = ENT_LABEL; sub_idx = lb }
                  }
                }
              }
            }
          }
          call_sub = 1u32
        } else if ftag == 357235u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_STATS) {
          let t_vid: u32 = find_field_arg_val(farg, K_F_TAG, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let tvi: usize = t_vid as usize
          if t_vid != NONE_U32 && tvi < qv_kind.len() && qv_kind[tvi] == VK_STRING {
            let rc: i32 = j_bytes_escaped(out, out_pos, q_pool, qv_str_off[tvi] as usize, qv_str_len[tvi] as usize)
            if rc != OK { return rc }
          } else {
            let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_F_ALL); if rc != OK { return rc }
          }
        }
      } else if ent_type == ENT_MUTATION {
        if ftag == 553839u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_STAR_REPO) {
          let vid: u32 = if has_id_vid { id_vid } else { NONE_U32 }
          let d_vid: u32 = find_field_arg_val(farg, K_F_DELTA, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let dvi: usize = d_vid as usize
          let vi_m: usize = vid as usize
          sub_delta = if d_vid != NONE_U32 && dvi < qv_kind.len() && qv_kind[dvi] == VK_INT { qv_int[dvi] } else { 1i64 }
          sub_type = ENT_REPO
          sub_idx = if vid != NONE_U32 && vi_m < qv_kind.len() && qv_kind[vi_m] == VK_STRING { lookup_ent_id(q_pool, qv_str_off[vi_m] as usize, qv_str_len[vi_m] as usize, kbuf, koff, klen, K_REP_ID, 4usize) } else { NONE_U32 }
          call_sub = 1u32
        }
      } else if ent_type == ENT_USER {
        let ui: usize = ent_idx as usize
        if ftag == 158052u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_USR_ID + ui); if rc != OK { return rc } }
        else if ftag == 355438u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_USR_LOGIN + ui); if rc != OK { return rc } }
        else if ftag == 290405u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_USR_NAME + ui); if rc != OK { return rc } }
        else if ftag == 291429u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, user_role_kid(ent_idx)); if rc != OK { return rc } }
        else if ftag == 221807u64 {
          if user_has_bio(ent_idx) { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_USR_BIO + ui); if rc != OK { return rc } }
          else { let rc: i32 = j_k_raw(out, out_pos, kbuf, koff, klen, K_J_NULL); if rc != OK { return rc } }
        }
        else if ftag == 684910u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_STARS_GIVEN) { let rc: i32 = j_i64(out, out_pos, user_stars_given(ent_idx)); if rc != OK { return rc } }
        else if ftag == 356979u64 {
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let lvi_u: usize = l_vid as usize
          let lim: i64 = if l_vid != NONE_U32 && lvi_u < qv_kind.len() && qv_kind[lvi_u] == VK_INT { qv_int[lvi_u] } else { 5i64 }
          call_list = true
          sub_type = ENT_REPO
          for rid in 0u32..4u32 {
            if (list_cnt as i64) >= lim { break }
            if repo_owner(rid) == ent_idx {
              list_pack = list_pack | (rid << (list_cnt * 4u32))
              list_cnt = list_cnt + 1u32
            }
          }
        }
      } else if ent_type == ENT_REPO {
        let ri: usize = ent_idx as usize
        if ftag == 158052u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_REP_ID + ri); if rc != OK { return rc } }
        else if ftag == 290405u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_REP_NAME + ri); if rc != OK { return rc } }
        else if ftag == 550501u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_REP_FULL + ri); if rc != OK { return rc } }
        else if ftag == 357235u64 && eq_k(q_pool, fno, fnl, kbuf, koff, klen, K_F_STARS) { let rc: i32 = j_i64(out, out_pos, repo_stars(ent_idx) + star_delta); if rc != OK { return rc } }
        else if ftag == 549220u64 { let rc: i32 = j_k_raw(out, out_pos, kbuf, koff, klen, if repo_archived(ent_idx) { K_J_TRUE } else { K_J_FALSE }); if rc != OK { return rc } }
        else if ftag == 357221u64 { let rc: i32 = j_score_x100(out, out_pos, repo_score_x100(ent_idx)); if rc != OK { return rc } }
        else if ftag == 815986u64 {
          if repo_has_banner(ent_idx) {
            let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_REP_BANNER + ri); if rc != OK { return rc }
          } else {
            record_exec_error_k(err_buf, err_len, kbuf, koff, klen, K_ERR_BANNER)
            return EXEC_BUBBLE_NULL
          }
        }
        else if ftag == 356210u64 {
          sub_type = ENT_USER; sub_idx = repo_owner(ent_idx); call_sub = 2u32
        }
        else if ftag == 420211u64 {
          let s_vid: u32 = find_field_arg_val(farg, K_F_STATE, op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, var_name_off, var_name_len, var_def_val, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next)
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let lvi_r: usize = l_vid as usize
          let svi_r: usize = s_vid as usize
          let lim: i64 = if l_vid != NONE_U32 && lvi_r < qv_kind.len() && qv_kind[lvi_r] == VK_INT { qv_int[lvi_r] } else { 10i64 }
          call_list = true
          sub_type = ENT_ISSUE
          for iid in 0u32..6u32 {
            if (list_cnt as i64) >= lim { break }
            if issue_repo(iid) == ent_idx {
              let mut ok_s: bool = true
              if s_vid != NONE_U32 && svi_r < qv_kind.len() && (qv_kind[svi_r] == VK_ENUM || qv_kind[svi_r] == VK_STRING) {
                ok_s = eq_k(q_pool, qv_str_off[svi_r] as usize, qv_str_len[svi_r] as usize, kbuf, koff, klen, issue_state_kid(iid))
              }
              if ok_s {
                list_pack = list_pack | (iid << (list_cnt * 4u32))
                list_cnt = list_cnt + 1u32
              }
            }
          }
        }
        else if ftag == 484211u64 {
          let l_vid: u32 = if has_lim_vid { lim_vid } else { NONE_U32 }
          let lim: i64 = if l_vid != NONE_U32 && qv_kind[l_vid as usize] == VK_INT { qv_int[l_vid as usize] } else { 5i64 }
          call_list = true
          sub_type = ENT_COMMIT
          for cid in 0u32..5u32 {
            if (list_cnt as i64) >= lim { break }
            if commit_repo(cid) == ent_idx {
              list_pack = list_pack | (cid << (list_cnt * 4u32))
              list_cnt = list_cnt + 1u32
            }
          }
        }
      } else if ent_type == ENT_ISSUE {
        let ii: usize = ent_idx as usize
        if ftag == 158052u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_ISS_ID + ii); if rc != OK { return rc } }
        else if ftag == 421490u64 { let rc: i32 = j_i64(out, out_pos, issue_number(ent_idx)); if rc != OK { return rc } }
        else if ftag == 357477u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_ISS_TITLE + ii); if rc != OK { return rc } }
        else if ftag == 357221u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, issue_state_kid(ent_idx)); if rc != OK { return rc } }
        else if ftag == 553081u64 { let rc: i32 = j_i64(out, out_pos, issue_priority(ent_idx)); if rc != OK { return rc } }
        else if ftag == 418162u64 {
          sub_type = ENT_USER; sub_idx = issue_author(ent_idx); call_sub = 2u32
        }
        else if ftag == 549221u64 {
          sub_type = ENT_USER; sub_idx = issue_assignee(ent_idx); call_sub = 1u32
        }
        else if ftag == 420979u64 {
          call_list = true
          sub_type = ENT_LABEL
          let lc: u32 = issue_label_count(ent_idx)
          for k in 0u32..lc {
            let lid: u32 = issue_label_at(ent_idx, k)
            list_pack = list_pack | (lid << (list_cnt * 4u32))
            list_cnt = list_cnt + 1u32
          }
        }
      } else if ent_type == ENT_COMMIT {
        let ci: usize = ent_idx as usize
        if ftag == 158052u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_CMT_ID + ci); if rc != OK { return rc } }
        else if ftag == 226145u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_CMT_SHA + ci); if rc != OK { return rc } }
        else if ftag == 486757u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_CMT_MSG + ci); if rc != OK { return rc } }
        else if ftag == 614771u64 { let rc: i32 = j_i64(out, out_pos, commit_additions(ent_idx)); if rc != OK { return rc } }
        else if ftag == 615539u64 { let rc: i32 = j_i64(out, out_pos, commit_deletions(ent_idx)); if rc != OK { return rc } }
        else if ftag == 418162u64 {
          sub_type = ENT_USER; sub_idx = commit_author(ent_idx); call_sub = 2u32
        }
      } else if ent_type == ENT_LABEL {
        let li: usize = ent_idx as usize
        if ftag == 158052u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_LBL_ID + li); if rc != OK { return rc } }
        else if ftag == 290405u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_LBL_NAME + li); if rc != OK { return rc } }
        else if ftag == 353138u64 { let rc: i32 = j_k_escaped(out, out_pos, kbuf, koff, klen, K_LBL_COLOR + li); if rc != OK { return rc } }
      }
      if call_list {
        let p_lb: usize = out_pos[0usize]
        if p_lb >= out.len() { return ERR_OUT_CAP }
        out[p_lb] = 91u8
        out_pos[0usize] = p_lb + 1usize
        for li in 0u32..list_cnt {
          if li > 0u32 {
            let p_lc: usize = out_pos[0usize]
            if p_lc >= out.len() { return ERR_OUT_CAP }
            out[p_lc] = 44u8
            out_pos[0usize] = p_lc + 1usize
          }
          let elem_idx: u32 = (list_pack >> (li * 4u32)) & 15u32
          let rc: i32 = exec_object(sub_type, elem_idx, 0i64, sel_first_child[si], op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, n_frags, frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel, var_name_off, var_name_len, var_def_val, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len, sel_first_arg, sel_first_dir, sel_first_child, sel_next, d_name_off, d_name_len, d_first_arg, d_next, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next, sels_stk, next_base, w_cnt, out, out_pos, err_buf, err_len)
          if rc != OK { return rc }
        }
        let p_rb: usize = out_pos[0usize]
        if p_rb >= out.len() { return ERR_OUT_CAP }
        out[p_rb] = 93u8
        out_pos[0usize] = p_rb + 1usize
      } else if call_sub != 0u32 {
        if sub_idx == NONE_U32 {
          let rc: i32 = j_k_raw(out, out_pos, kbuf, koff, klen, K_J_NULL); if rc != OK { return rc }
        } else {
          let rc: i32 = exec_object(sub_type, sub_idx, sub_delta, sel_first_child[si], op_first_var, op_num_vars, vars_root, kbuf, koff, klen, q_pool, n_frags, frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel, var_name_off, var_name_len, var_def_val, sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len, sel_first_arg, sel_first_dir, sel_first_child, sel_next, d_name_off, d_name_len, d_first_arg, d_next, qa_name_off, qa_name_len, qa_val, qa_next, qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qof_name_off, qof_name_len, qof_val, qof_next, sels_stk, next_base, w_cnt, out, out_pos, err_buf, err_len)
          if call_sub == 1u32 && rc == EXEC_BUBBLE_NULL {
            out_pos[0usize] = val_start
            let r2: i32 = j_k_raw(out, out_pos, kbuf, koff, klen, K_J_NULL); if r2 != OK { return r2 }
          } else if rc != OK {
            return rc
          }
        }
      }
    }
    let p_cl: usize = out_pos[0usize]
    if p_cl >= out.len() { return ERR_OUT_CAP }
    out[p_cl] = 125u8
    out_pos[0usize] = p_cl + 1usize
    EXEC_OK
}

fn execute_operation_json(
  op_idx: usize, vars_root: u32,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  q_pool: &[u8], q_counts: &[usize],
  op_kind: &[u8], op_first_var: &[u32], op_num_vars: &[u32], op_first_sel: &[u32],
  frag_name_off: &[u32], frag_name_len: &[u32], frag_type_off: &[u32], frag_type_len: &[u32], frag_first_sel: &[u32],
  var_name_off: &[u32], var_name_len: &[u32], var_def_val: &[u32],
  sel_kind: &[u8], sel_alias_off: &[u32], sel_alias_len: &[u32], sel_name_off: &[u32], sel_name_len: &[u32],
  sel_first_arg: &[u32], sel_first_dir: &[u32], sel_first_child: &[u32], sel_next: &[u32],
  d_name_off: &[u32], d_name_len: &[u32], d_first_arg: &[u32], d_next: &[u32],
  qa_name_off: &[u32], qa_name_len: &[u32], qa_val: &[u32], qa_next: &[u32],
  qv_kind: &[u8], qv_int: &[i64], qv_str_off: &[u32], qv_str_len: &[u32], qv_first: &[u32],
  qof_name_off: &[u32], qof_name_len: &[u32], qof_val: &[u32], qof_next: &[u32],
  sels_stk: &mut [u32], err_buf: &mut [u8], w_usize: &mut [usize],
  out: &mut [u8], out_len: &mut [usize]
) -> i32
  requires q_counts.len >= 2usize
  requires w_usize.len >= 8usize
  requires out_len.len >= 1usize
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
  requires qv_int.len >= qv_kind.len
  requires qv_str_off.len >= qv_kind.len
  requires qv_str_len.len >= qv_kind.len
  requires qv_first.len >= qv_kind.len
  requires qof_name_len.len >= qof_name_off.len
  requires qof_val.len >= qof_name_off.len
  requires qof_next.len >= qof_name_off.len
{
  region reo {
    let mut b_p3 = alloc<usize>(1usize) in reo
    let mut b_p4 = alloc<usize>(1usize) in reo
    let mut b_p7 = alloc<usize>(1usize) in reo
    b_p3[0usize] = 0usize; b_p4[0usize] = 0usize; b_p7[0usize] = w_usize[7usize]

    let rc0: i32 = j_k_raw(out, b_p3, kbuf, koff, klen, K_J_DATA)
    if rc0 != OK { return rc0 }
    let data_start: usize = b_p3[0usize]
    let mut root_ent: u32 = ENT_MUTATION
    if op_kind[op_idx] == OP_QUERY { root_ent = ENT_QUERY }
    let rc: i32 = exec_object(
      root_ent, 0u32, 0i64, op_first_sel[op_idx],
      op_first_var[op_idx], op_num_vars[op_idx], vars_root,
      kbuf, koff, klen, q_pool, q_counts[1usize],
      frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
      var_name_off, var_name_len, var_def_val,
      sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
      sel_first_arg, sel_first_dir, sel_first_child, sel_next,
      d_name_off, d_name_len, d_first_arg, d_next,
      qa_name_off, qa_name_len, qa_val, qa_next,
      qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
      qof_name_off, qof_name_len, qof_val, qof_next,
      sels_stk, 0usize, b_p7,
      out, b_p3, err_buf, b_p4
    )
    w_usize[7usize] = b_p7[0usize]
    if rc == EXEC_BUBBLE_NULL {
      b_p3[0usize] = data_start
      let rcn: i32 = j_k_raw(out, b_p3, kbuf, koff, klen, K_J_NULL)
      if rcn != OK { return rcn }
    } else if rc != OK {
      return rc
    }
    if b_p4[0usize] > 0usize {
      let rce1: i32 = j_k_raw(out, b_p3, kbuf, koff, klen, K_J_ERR_PFX)
      if rce1 != OK { return rce1 }
      let rce2: i32 = j_bytes_escaped(out, b_p3, err_buf, 0usize, b_p4[0usize])
      if rce2 != OK { return rce2 }
      let rce3: i32 = j_k_raw(out, b_p3, kbuf, koff, klen, K_J_ERR_SFX)
      if rce3 != OK { return rce3 }
    }
    let rc_end: i32 = j_push(out, b_p3, 125u8)
    if rc_end != OK { return rc_end }
    w_usize[3usize] = b_p3[0usize]
    w_usize[4usize] = b_p4[0usize]
    out_len[0usize] = b_p3[0usize]
  }
  OK
}

// ============================================================================
// 10. Unified Query Pipeline (Lex + Parse + Validate + Optional Execute)
// ============================================================================

fn run_query_pipeline(
  q_src: &[u8], q_len: usize,
  vars_src: &[u8], vars_len: usize,
  req_op: &[u8], req_op_len: usize,
  do_exec: bool,
  max_depth: u32, max_aliases: u32, max_cost: u32, max_tokens: usize,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  s_pool: &[u8], s_meta: &[usize],
  t_kind: &[u8], t_name_off: &[u32], t_name_len: &[u32],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  t_first_impl: &[u32], t_num_impls: &[u32], impl_tid: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8],
  f_first_arg: &[u32], f_num_args: &[u32], f_def_val: &[u32],
  a_name_off: &[u32], a_name_len: &[u32], a_type_id: &[u32], a_type_flags: &[u8], a_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  tok_kind: &mut [u8], tok_off: &mut [u32], tok_len: &mut [u32], tok_in_pool: &mut [u8],
  q_pool: &mut [u8], q_pool_len: &mut [usize],
  op_kind: &mut [u8], op_name_off: &mut [u32], op_name_len: &mut [u32],
  op_first_var: &mut [u32], op_num_vars: &mut [u32], op_first_sel: &mut [u32],
  frag_name_off: &mut [u32], frag_name_len: &mut [u32], frag_type_off: &mut [u32], frag_type_len: &mut [u32], frag_first_sel: &mut [u32],
  var_name_off: &mut [u32], var_name_len: &mut [u32], var_type_off: &mut [u32], var_type_len: &mut [u32], var_type_flags: &mut [u8], var_def_val: &mut [u32],
  sel_kind: &mut [u8], sel_alias_off: &mut [u32], sel_alias_len: &mut [u32], sel_name_off: &mut [u32], sel_name_len: &mut [u32],
  sel_first_arg: &mut [u32], sel_num_args: &mut [u32], sel_first_dir: &mut [u32], sel_first_child: &mut [u32], sel_next: &mut [u32],
  qa_name_off: &mut [u32], qa_name_len: &mut [u32], qa_val: &mut [u32], qa_next: &mut [u32],
  d_name_off: &mut [u32], d_name_len: &mut [u32], d_first_arg: &mut [u32], d_num_args: &mut [u32], d_next: &mut [u32],
  qv_kind: &mut [u8], qv_int: &mut [i64], qv_str_off: &mut [u32], qv_str_len: &mut [u32],
  qv_first: &mut [u32], qv_count: &mut [u32], qv_next: &mut [u32],
  qof_name_off: &mut [u32], qof_name_len: &mut [u32], qof_val: &mut [u32], qof_next: &mut [u32],
  q_counts: &mut [usize],
  w_u32: &mut [u32], w_usize: &mut [usize], w_i64: &mut [i64], w_u8: &mut [u8],
  f_color: &mut [u8], var_tid: &mut [u32], var_used: &mut [u8], frag_used: &mut [u8],
  rk_off: &mut [u32], rk_len: &mut [u32], fn_off: &mut [u32], fn_len: &mut [u32], rk_tid: &mut [u32],
  sels_stk: &mut [u32], err_buf: &mut [u8],
  metrics: &mut [u32],
  out_json: &mut [u8], out_json_len: &mut [usize]
) -> i32
  requires out_json_len.len >= 1usize
  requires q_pool_len.len >= 1usize
  requires s_meta.len >= 7usize
  requires w_usize.len >= 8usize
  requires w_u32.len >= 6usize
  requires w_i64.len >= 1usize
  requires w_u8.len >= 1usize
  requires q_counts.len >= 8usize
  requires metrics.len >= 3usize
  requires tok_off.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_in_pool.len >= tok_kind.len
  requires sel_alias_off.len >= sel_kind.len
  requires sel_alias_len.len >= sel_kind.len
  requires sel_name_off.len >= sel_kind.len
  requires sel_name_len.len >= sel_kind.len
  requires sel_first_arg.len >= sel_kind.len
  requires sel_num_args.len >= sel_kind.len
  requires sel_first_dir.len >= sel_kind.len
  requires sel_first_child.len >= sel_kind.len
  requires sel_next.len >= sel_kind.len
  requires qa_name_len.len >= qa_name_off.len
  requires qa_val.len >= qa_name_off.len
  requires qa_next.len >= qa_name_off.len
  requires rk_len.len >= rk_off.len
  requires fn_off.len >= rk_off.len
  requires fn_len.len >= rk_off.len
  requires rk_tid.len >= rk_off.len
  requires frag_name_len.len >= frag_name_off.len
  requires frag_type_off.len >= frag_name_off.len
  requires frag_type_len.len >= frag_name_off.len
  requires frag_first_sel.len >= frag_name_off.len
  requires f_type_flags.len >= f_type_id.len
  requires f_first_arg.len >= f_type_id.len
  requires f_num_args.len >= f_type_id.len
  requires a_type_flags.len >= a_type_id.len
  requires a_def_val.len >= a_type_id.len
  requires a_name_off.len >= a_type_id.len
  requires a_name_len.len >= a_type_id.len
  requires qv_int.len >= qv_kind.len
  requires qv_str_off.len >= qv_kind.len
  requires qv_str_len.len >= qv_kind.len
  requires qv_first.len >= qv_kind.len
  requires qof_name_len.len >= qof_name_off.len
  requires qof_val.len >= qof_name_off.len
  requires qof_next.len >= qof_name_off.len
{
  out_json_len[0usize] = 0usize
  let prc: i32 = parse_query_doc(
    q_src, q_len, max_tokens, tok_kind, tok_off, tok_len, tok_in_pool,
    q_pool, q_pool_len, op_kind, op_name_off, op_name_len, op_first_var, op_num_vars, op_first_sel,
    frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
    var_name_off, var_name_len, var_type_off, var_type_len, var_type_flags, var_def_val,
    sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
    sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
    qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
    qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
    qof_name_off, qof_name_len, qof_val, qof_next, q_counts, w_u32, w_usize, w_i64, w_u8
  )
  if prc != OK { return prc }

  w_usize[2usize] = 0usize
  let mut vrc: i32 = OK
  region rvd {
    let mut b_op = alloc<usize>(1usize) in rvd
    b_op[0usize] = 0usize
    vrc = validate_document(
      req_op, req_op_len, max_depth, max_aliases, max_cost,
      s_pool, s_meta, t_kind, t_name_off, t_name_len,
      t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
      a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
      q_pool, q_counts, op_kind, op_name_off, op_name_len, op_first_var, op_num_vars, op_first_sel,
      frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
      var_name_off, var_name_len, var_type_off, var_type_len, var_type_flags, var_def_val,
      sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
      sel_first_arg, sel_first_dir, sel_first_child, sel_next,
      qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_next,
      qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_next,
      qof_name_off, qof_name_len, qof_val, qof_next,
      f_color, var_tid, var_used, frag_used, rk_off, rk_len, fn_off, fn_len, rk_tid,
      b_op, metrics
    )
    w_usize[2usize] = b_op[0usize]
  }
  if vrc != OK { return vrc }
  if !do_exec { return OK }

  w_u32[5usize] = NONE_U32
  if vars_len > 0usize {
    let jrc: i32 = parse_vars_json(
      vars_src, vars_len, q_pool, q_pool_len,
      qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
      qof_name_off, qof_name_len, qof_val, qof_next, &mut q_counts[6usize..8usize], &mut w_u32[5usize..6usize]
    )
    if jrc != OK { return jrc }
  }
  execute_operation_json(
    w_usize[2usize], w_u32[5usize], kbuf, koff, klen, q_pool, q_counts,
    op_kind, op_first_var, op_num_vars, op_first_sel,
    frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
    var_name_off, var_name_len, var_def_val,
    sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
    sel_first_arg, sel_first_dir, sel_first_child, sel_next,
    d_name_off, d_name_len, d_first_arg, d_next,
    qa_name_off, qa_name_len, qa_val, qa_next,
    qv_kind, qv_int, qv_str_off, qv_str_len, qv_first,
    qof_name_off, qof_name_len, qof_val, qof_next,
    sels_stk, err_buf, w_usize,
    out_json, out_json_len
  )
}

// ============================================================================
// 11. 28-Case Selftest (Spec Conformance + Non-Null Bubbling + DoS Defenses)
// ============================================================================

fn bench_query_str(idx: usize) -> str {
  let k: usize = idx & 7usize
  if k == 0usize { return "{ user(id: \"u1\") { id login name role starsGiven } }" }
  if k == 1usize { return "{ a: user(id: \"u2\") { handle: login full: name } b: repo(id: \"r1\") { title: name count: stars } }" }
  if k == 2usize { return "{ repo(id: \"r1\") { id name stars score owner { login } issues(state: OPEN, limit: 5) { number title priority labels { name color } } } }" }
  if k == 3usize { return "query Q($id: ID! = \"u1\", $showBio: Boolean! = true) { user(id: $id) { ...UF } } fragment UF on User { id login bio @include(if: $showBio) role @skip(if: false) }" }
  if k == 4usize { return "{ n1: node(id: \"r2\") { id __typename ... on Repo { name stars archived } ... on User { login } } n2: node(id: \"u3\") { id __typename ... on User { login bio } } }" }
  if k == 5usize { return "{ issues(filter: { state: OPEN, minPriority: 2 }, limit: 5) { id number title state author { login } assignee { login } } }" }
  if k == 6usize { return "mutation Star($rid: ID! = \"r3\", $d: Int = 7) { starRepo(id: $rid, delta: $d) { id name stars owner { login } } }" }
  "{ user(id: \"u1\") { login repos(limit: 3) { name commits(limit: 2) { sha message additions deletions author { login } } } } }"
}

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let mut kbuf = alloc<u8>(K_BUF_CAP) in sr
    let mut koff = alloc<u32>(K_CAP) in sr
    let mut klen = alloc<u32>(K_CAP) in sr
    init_store_table(kbuf, koff, klen)

    let sdl_s: str = builtin_sdl_str()
    let sdl_len: usize = sdl_s.len()
    let mut sdl_buf = alloc<u8>(sdl_len + 4usize) in sr
    let _c0: usize = copy_str_to_buf(sdl_s, sdl_buf, 0usize)

    let mut s_pool = alloc<u8>(S_STR_CAP) in sr
    let mut s_pool_len = alloc<usize>(1usize) in sr
    let mut t_kind = alloc<u8>(S_TYPE_CAP) in sr
    let mut t_name_off = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_name_len = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_first_field = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_num_fields = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_first_enum = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_num_enums = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_first_impl = alloc<u32>(S_TYPE_CAP) in sr
    let mut t_num_impls = alloc<u32>(S_TYPE_CAP) in sr
    let mut f_name_off = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_name_len = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_type_id = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_type_flags = alloc<u8>(S_FIELD_CAP) in sr
    let mut f_first_arg = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_num_args = alloc<u32>(S_FIELD_CAP) in sr
    let mut f_def_val = alloc<u32>(S_FIELD_CAP) in sr
    let mut a_name_off = alloc<u32>(S_ARG_CAP) in sr
    let mut a_name_len = alloc<u32>(S_ARG_CAP) in sr
    let mut a_type_id = alloc<u32>(S_ARG_CAP) in sr
    let mut a_type_flags = alloc<u8>(S_ARG_CAP) in sr
    let mut a_def_val = alloc<u32>(S_ARG_CAP) in sr
    let mut e_name_off = alloc<u32>(S_ENUM_CAP) in sr
    let mut e_name_len = alloc<u32>(S_ENUM_CAP) in sr
    let mut impl_tid = alloc<u32>(S_IMPL_CAP) in sr
    let mut sv_kind = alloc<u8>(S_VAL_CAP) in sr
    let mut sv_int = alloc<i64>(S_VAL_CAP) in sr
    let mut sv_str_off = alloc<u32>(S_VAL_CAP) in sr
    let mut sv_str_len = alloc<u32>(S_VAL_CAP) in sr
    let mut sv_first = alloc<u32>(S_VAL_CAP) in sr
    let mut sv_count = alloc<u32>(S_VAL_CAP) in sr
    let mut sv_next = alloc<u32>(S_VAL_CAP) in sr
    let mut sof_name_off = alloc<u32>(S_OFIELD_CAP) in sr
    let mut sof_name_len = alloc<u32>(S_OFIELD_CAP) in sr
    let mut sof_val = alloc<u32>(S_OFIELD_CAP) in sr
    let mut sof_next = alloc<u32>(S_OFIELD_CAP) in sr
    let mut s_meta = alloc<usize>(9usize) in sr

    let s_rc: i32 = parse_sdl_schema(
      sdl_buf, sdl_len, s_pool, s_pool_len,
      t_kind, t_name_off, t_name_len, t_first_field, t_num_fields,
      t_first_enum, t_num_enums, t_first_impl, t_num_impls,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
      a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len, impl_tid,
      sv_kind, sv_int, sv_str_off, sv_str_len, sv_first, sv_count, sv_next,
      sof_name_off, sof_name_len, sof_val, sof_next, s_meta
    )

    let mut tok_kind = alloc<u8>(Q_TOK_CAP) in sr
    let mut tok_off = alloc<u32>(Q_TOK_CAP) in sr
    let mut tok_len = alloc<u32>(Q_TOK_CAP) in sr
    let mut tok_in_pool = alloc<u8>(Q_TOK_CAP) in sr
    let mut q_pool = alloc<u8>(Q_STR_CAP) in sr
    let mut q_pool_len = alloc<usize>(1usize) in sr
    let mut op_kind = alloc<u8>(Q_OP_CAP) in sr
    let mut op_name_off = alloc<u32>(Q_OP_CAP) in sr
    let mut op_name_len = alloc<u32>(Q_OP_CAP) in sr
    let mut op_first_var = alloc<u32>(Q_OP_CAP) in sr
    let mut op_num_vars = alloc<u32>(Q_OP_CAP) in sr
    let mut op_first_sel = alloc<u32>(Q_OP_CAP) in sr
    let mut frag_name_off = alloc<u32>(Q_FRAG_CAP) in sr
    let mut frag_name_len = alloc<u32>(Q_FRAG_CAP) in sr
    let mut frag_type_off = alloc<u32>(Q_FRAG_CAP) in sr
    let mut frag_type_len = alloc<u32>(Q_FRAG_CAP) in sr
    let mut frag_first_sel = alloc<u32>(Q_FRAG_CAP) in sr
    let mut var_name_off = alloc<u32>(Q_VAR_CAP) in sr
    let mut var_name_len = alloc<u32>(Q_VAR_CAP) in sr
    let mut var_type_off = alloc<u32>(Q_VAR_CAP) in sr
    let mut var_type_len = alloc<u32>(Q_VAR_CAP) in sr
    let mut var_type_flags = alloc<u8>(Q_VAR_CAP) in sr
    let mut var_def_val = alloc<u32>(Q_VAR_CAP) in sr
    let mut sel_kind = alloc<u8>(Q_SEL_CAP) in sr
    let mut sel_alias_off = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_alias_len = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_name_off = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_name_len = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_first_arg = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_num_args = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_first_dir = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_first_child = alloc<u32>(Q_SEL_CAP) in sr
    let mut sel_next = alloc<u32>(Q_SEL_CAP) in sr
    let mut qa_name_off = alloc<u32>(Q_ARG_CAP) in sr
    let mut qa_name_len = alloc<u32>(Q_ARG_CAP) in sr
    let mut qa_val = alloc<u32>(Q_ARG_CAP) in sr
    let mut qa_next = alloc<u32>(Q_ARG_CAP) in sr
    let mut d_name_off = alloc<u32>(Q_DIR_CAP) in sr
    let mut d_name_len = alloc<u32>(Q_DIR_CAP) in sr
    let mut d_first_arg = alloc<u32>(Q_DIR_CAP) in sr
    let mut d_num_args = alloc<u32>(Q_DIR_CAP) in sr
    let mut d_next = alloc<u32>(Q_DIR_CAP) in sr
    let mut qv_kind = alloc<u8>(Q_VAL_CAP) in sr
    let mut qv_int = alloc<i64>(Q_VAL_CAP) in sr
    let mut qv_str_off = alloc<u32>(Q_VAL_CAP) in sr
    let mut qv_str_len = alloc<u32>(Q_VAL_CAP) in sr
    let mut qv_first = alloc<u32>(Q_VAL_CAP) in sr
    let mut qv_count = alloc<u32>(Q_VAL_CAP) in sr
    let mut qv_next = alloc<u32>(Q_VAL_CAP) in sr
    let mut qof_name_off = alloc<u32>(Q_OFIELD_CAP) in sr
    let mut qof_name_len = alloc<u32>(Q_OFIELD_CAP) in sr
    let mut qof_val = alloc<u32>(Q_OFIELD_CAP) in sr
    let mut qof_next = alloc<u32>(Q_OFIELD_CAP) in sr
    let mut q_counts = alloc<usize>(8usize) in sr
    let mut w_u32 = alloc<u32>(8usize) in sr
    let mut w_usize = alloc<usize>(10usize) in sr
    let mut w_i64 = alloc<i64>(2usize) in sr
    let mut w_u8 = alloc<u8>(4usize) in sr
    let mut f_color = alloc<u8>(Q_FRAG_CAP) in sr
    let mut var_tid = alloc<u32>(Q_VAR_CAP) in sr
    let mut var_used = alloc<u8>(Q_VAR_CAP) in sr
    let mut frag_used = alloc<u8>(Q_FRAG_CAP) in sr
    let mut rk_off = alloc<u32>(1024usize) in sr
    let mut rk_len = alloc<u32>(1024usize) in sr
    let mut fn_off = alloc<u32>(1024usize) in sr
    let mut fn_len = alloc<u32>(1024usize) in sr
    let mut rk_tid = alloc<u32>(1024usize) in sr
    let mut sels_stk = alloc<u32>(2048usize) in sr
    let mut err_buf = alloc<u8>(256usize) in sr
    let mut metrics = alloc<u32>(3usize) in sr
    let mut out_json = alloc<u8>(JSON_OUT_CAP) in sr
    let mut out_len = alloc<usize>(1usize) in sr
    let mut qbuf = alloc<u8>(8192usize) in sr
    let mut vbuf = alloc<u8>(512usize) in sr
    let mut empty_op = alloc<u8>(4usize) in sr

    let mut pass: u64 = 0u64
    let total: u64 = 28u64
    let mut digest: u64 = FNV_OFFSET

    if s_rc == OK && s_meta[0usize] == 16usize {
      pass = pass + 1u64
      digest = fnv1a_u64(digest, s_meta[0usize] as u64)
    }

    for tc in 2u32..29u32 {
      let mut ql: usize = 0usize
      let mut vl: usize = 0usize
      let mut exp_rc: i32 = OK
      let mut exp_json: str = ""

      if tc == 2u32 {
        ql = copy_str_to_buf("{ user(id: \"u1\") { id login starsGiven } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"id\":\"u1\",\"login\":\"ada\",\"starsGiven\":42}}}"
      } else if tc == 3u32 {
        ql = copy_str_to_buf("{ a: user(id: \"u2\") { h: login n: name } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"a\":{\"h\":\"grace\",\"n\":\"Grace Hopper\"}}}"
      } else if tc == 4u32 {
        ql = copy_str_to_buf("query GetU($uid: ID!) { user(id: $uid) { login role } }", qbuf, 0usize)
        vl = copy_str_to_buf("{\"uid\":\"u4\"}", vbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"login\":\"barbara\",\"role\":\"ADMIN\"}}}"
      } else if tc == 5u32 {
        ql = copy_str_to_buf("query Def($uid: ID! = \"u6\") { user(id: $uid) { login starsGiven } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"login\":\"margaret\",\"starsGiven\":55}}}"
      } else if tc == 6u32 {
        ql = copy_str_to_buf("query F { user(id: \"u1\") { ...UF } } fragment UF on User { id login }", qbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"id\":\"u1\",\"login\":\"ada\"}}}"
      } else if tc == 7u32 {
        ql = copy_str_to_buf("{ node(id: \"r1\") { id __typename ... on Repo { name score } ... on User { login } } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"node\":{\"id\":\"r1\",\"__typename\":\"Repo\",\"name\":\"phase-lang\",\"score\":98.5}}}"
      } else if tc == 8u32 {
        ql = copy_str_to_buf("query D($inc: Boolean!, $sk: Boolean!) { user(id: \"u1\") { id login @include(if: $inc) name @skip(if: $sk) } }", qbuf, 0usize)
        vl = copy_str_to_buf("{\"inc\":false,\"sk\":true}", vbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"id\":\"u1\"}}}"
      } else if tc == 9u32 {
        ql = copy_str_to_buf("{ repo(id: \"r2\") { name owner { login } issues(limit: 2) { number labels { name } } } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"repo\":{\"name\":\"cobol-core\",\"owner\":{\"login\":\"grace\"},\"issues\":[{\"number\":201,\"labels\":[{\"name\":\"perf\"}]}]}}}"
      } else if tc == 10u32 {
        ql = copy_str_to_buf("{ users(role: ADMIN, limit: 5) { login } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"users\":[{\"login\":\"ada\"},{\"login\":\"barbara\"}]}}"
      } else if tc == 11u32 {
        ql = copy_str_to_buf("{ issues(filter: { state: OPEN, minPriority: 3 }, limit: 5) { id priority } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"issues\":[{\"id\":\"i1\",\"priority\":3},{\"id\":\"i2\",\"priority\":5}]}}"
      } else if tc == 12u32 {
        ql = copy_str_to_buf("# comment\n{ stats(tag: \"\"\"\n  hello\n    world\n\"\"\"), }", qbuf, 0usize)
        exp_json = "{\"data\":{\"stats\":\"hello\\n  world\"}}"
      } else if tc == 13u32 {
        ql = copy_str_to_buf("mutation { starRepo(id: \"r1\", delta: 20) { id stars } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"starRepo\":{\"id\":\"r1\",\"stars\":1300}}}"
      } else if tc == 14u32 {
        ql = copy_str_to_buf("{ user(id: \"u3\") { login bio } issue(id: \"i3\") { number assignee { login } } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"user\":{\"login\":\"linus\",\"bio\":null},\"issue\":{\"number\":103,\"assignee\":null}}}"
      } else if tc == 15u32 {
        ql = copy_str_to_buf("{ repo(id: \"r4\") { name strictBanner } }", qbuf, 0usize)
        exp_json = "{\"data\":{\"repo\":null},\"errors\":[{\"message\":\"Cannot return null for non-nullable field Repo.strictBanner\"}]}"
      } else if tc == 16u32 {
        ql = copy_str_to_buf("{ repos(archived: true) { name strictBanner } }", qbuf, 0usize)
        exp_json = "{\"data\":null,\"errors\":[{\"message\":\"Cannot return null for non-nullable field Repo.strictBanner\"}]}"
      } else if tc == 17u32 {
        ql = copy_str_to_buf("{ user(id: \"u1\") { .. on User { id } } }", qbuf, 0usize)
        exp_rc = ERR_SYNTAX
      } else if tc == 18u32 {
        ql = copy_str_to_buf("{ stats(tag: \"bad\\qescape\") }", qbuf, 0usize)
        exp_rc = ERR_BAD_ESCAPE
      } else if tc == 19u32 {
        ql = copy_str_to_buf("{ user(id: \"u1\") { noSuchField } }", qbuf, 0usize)
        exp_rc = ERR_UNKNOWN_FIELD
      } else if tc == 20u32 {
        ql = copy_str_to_buf("{ user { id } }", qbuf, 0usize)
        exp_rc = ERR_MISSING_ARG
      } else if tc == 21u32 {
        ql = copy_str_to_buf("{ repos(minStars: \"not_an_int\") { id } }", qbuf, 0usize)
        exp_rc = ERR_TYPE_MISMATCH
      } else if tc == 22u32 {
        ql = copy_str_to_buf("query U($unused: Int) { user(id: \"u1\") { id } }", qbuf, 0usize)
        exp_rc = ERR_UNUSED_VAR
      } else if tc == 23u32 {
        ql = copy_str_to_buf("{ user(id: \"u1\") { x: id x: login } }", qbuf, 0usize)
        exp_rc = ERR_FIELD_CONFLICT
      } else if tc == 24u32 {
        ql = copy_str_to_buf("query C { user(id: \"u1\") { ...A } } fragment A on User { ...B } fragment B on User { ...A }", qbuf, 0usize)
        exp_rc = ERR_FRAGMENT_CYCLE
      } else if tc == 25u32 {
        ql = copy_str_to_buf("{ user(id:\"u1\"){ repos{ owner{ repos{ owner{ repos{ owner{ repos{ owner{ repos{ owner{ repos{ owner{ repos{ owner{ repos{ id } } } } } } } } } } } } } } } } }", qbuf, 0usize)
        exp_rc = ERR_MAX_DEPTH
      } else if tc == 26u32 {
        let mut p: usize = copy_str_to_buf("{ user(id:\"u1\"){ ", qbuf, 0usize)
        for ai in 0u64..65u64 {
          qbuf[p] = 97u8; p = p + 1usize
          p = p + write_u64_dec(qbuf, p, ai)
          p = p + copy_str_to_buf(":id ", qbuf, p)
        }
        p = p + copy_str_to_buf("} }", qbuf, p)
        ql = p
        exp_rc = ERR_MAX_ALIASES
      } else if tc == 27u32 {
        // Complexity / cost bomb: 6 aliased repos(limit: 100) -> cost > 500
        let mut p: usize = copy_str_to_buf("{ ", qbuf, 0usize)
        for ai in 0u64..6u64 {
          qbuf[p] = 114u8; p = p + 1usize
          p = p + write_u64_dec(qbuf, p, ai)
          p = p + copy_str_to_buf(":repos(limit:100){id} ", qbuf, p)
        }
        p = p + copy_str_to_buf("}", qbuf, p)
        ql = p
        exp_rc = ERR_MAX_COST
      } else if tc == 28u32 {
        // NUL byte fail-closed
        ql = copy_str_to_buf("{ user(id: \"u1\") { id } }", qbuf, 0usize)
        qbuf[5usize] = 0u8
        exp_rc = ERR_NUL_BYTE
      }

      let rc: i32 = run_query_pipeline(
        qbuf, ql, vbuf, vl, empty_op, 0usize, true,
        DEFAULT_MAX_DEPTH, DEFAULT_MAX_ALIASES, DEFAULT_MAX_COST, DEFAULT_MAX_TOKENS,
        kbuf, koff, klen,
        s_pool, s_meta, t_kind, t_name_off, t_name_len,
        t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
        f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
        a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
        tok_kind, tok_off, tok_len, tok_in_pool, q_pool, q_pool_len,
        op_kind, op_name_off, op_name_len, op_first_var, op_num_vars, op_first_sel,
        frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
        var_name_off, var_name_len, var_type_off, var_type_len, var_type_flags, var_def_val,
        sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
        sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
        qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
        qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next, q_counts,
        w_u32, w_usize, w_i64, w_u8, f_color, var_tid, var_used, frag_used,
        rk_off, rk_len, fn_off, fn_len, rk_tid, sels_stk, err_buf,
        metrics, out_json, out_len
      )
      if exp_rc == OK {
        if rc == OK && bytes_eq_str(out_json, 0usize, out_len[0usize], exp_json) {
          pass = pass + 1u64
          digest = fnv1a_bytes(digest, out_json, 0usize, out_len[0usize])
        } else {
          stderr_str("selftest fail case "); stderr_str(err_name(rc)); stderr_str("\n")
        }
      } else {
        if rc == exp_rc {
          pass = pass + 1u64
          digest = fnv1a_u64(digest, (0i32 - rc) as u64)
        } else {
          stderr_str("selftest fail expected reject got "); stderr_str(err_name(rc)); stderr_str("\n")
        }
      }
    }

    if pass == total {
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("phase_graphql selftest PASS")
      stdout_esc(color, "[0m")
    } else {
      stdout_esc(color, "[38;2;255;90;90m")
      stdout_str("phase_graphql selftest FAIL")
      stdout_esc(color, "[0m")
    }
    stdout_str(" pass="); stdout_u64(pass)
    stdout_str("/"); stdout_u64(total)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    if pass == total { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 12. 500,000-Query Benchmark (1c Serial & 15c `par for` Chunked Execution)
// ============================================================================

fn bench_run_chunk(
  ci: usize, n_queries: usize,
  kbuf: &[u8], koff: &[u32], klen: &[u32],
  s_pool: &[u8], s_meta: &[usize],
  t_kind: &[u8], t_name_off: &[u32], t_name_len: &[u32],
  t_first_field: &[u32], t_num_fields: &[u32], t_first_enum: &[u32], t_num_enums: &[u32],
  t_first_impl: &[u32], t_num_impls: &[u32], impl_tid: &[u32],
  f_name_off: &[u32], f_name_len: &[u32], f_type_id: &[u32], f_type_flags: &[u8],
  f_first_arg: &[u32], f_num_args: &[u32], f_def_val: &[u32],
  a_name_off: &[u32], a_name_len: &[u32], a_type_id: &[u32], a_type_flags: &[u8], a_def_val: &[u32],
  e_name_off: &[u32], e_name_len: &[u32],
  q_bytes: &[u8], q_offs: &[usize], q_lens: &[usize],
  c_ok: &mut [u64], c_bytes: &mut [u64], c_hash: &mut [u64], out_slot: usize
) -> ()
  requires s_meta.len >= 7usize
  requires q_offs.len >= 8usize
  requires q_lens.len >= 8usize
  requires out_slot < c_ok.len
  requires out_slot < c_bytes.len
  requires out_slot < c_hash.len
  requires f_type_flags.len >= f_type_id.len
  requires f_first_arg.len >= f_type_id.len
  requires f_num_args.len >= f_type_id.len
  requires a_type_flags.len >= a_type_id.len
  requires a_def_val.len >= a_type_id.len
  requires a_name_off.len >= a_type_id.len
  requires a_name_len.len >= a_type_id.len
{
  region lr {
    let mut tok_kind = alloc<u8>(128usize) in lr
    let mut tok_off = alloc<u32>(128usize) in lr
    let mut tok_len = alloc<u32>(128usize) in lr
    let mut tok_in_pool = alloc<u8>(128usize) in lr
    let mut q_pool = alloc<u8>(512usize) in lr
    let mut q_pool_len = alloc<usize>(1usize) in lr
    let mut op_kind = alloc<u8>(4usize) in lr
    let mut op_name_off = alloc<u32>(4usize) in lr
    let mut op_name_len = alloc<u32>(4usize) in lr
    let mut op_first_var = alloc<u32>(4usize) in lr
    let mut op_num_vars = alloc<u32>(4usize) in lr
    let mut op_first_sel = alloc<u32>(4usize) in lr
    let mut frag_name_off = alloc<u32>(4usize) in lr
    let mut frag_name_len = alloc<u32>(4usize) in lr
    let mut frag_type_off = alloc<u32>(4usize) in lr
    let mut frag_type_len = alloc<u32>(4usize) in lr
    let mut frag_first_sel = alloc<u32>(4usize) in lr
    let mut var_name_off = alloc<u32>(8usize) in lr
    let mut var_name_len = alloc<u32>(8usize) in lr
    let mut var_type_off = alloc<u32>(8usize) in lr
    let mut var_type_len = alloc<u32>(8usize) in lr
    let mut var_type_flags = alloc<u8>(8usize) in lr
    let mut var_def_val = alloc<u32>(8usize) in lr
    let mut sel_kind = alloc<u8>(32usize) in lr
    let mut sel_alias_off = alloc<u32>(32usize) in lr
    let mut sel_alias_len = alloc<u32>(32usize) in lr
    let mut sel_name_off = alloc<u32>(32usize) in lr
    let mut sel_name_len = alloc<u32>(32usize) in lr
    let mut sel_first_arg = alloc<u32>(32usize) in lr
    let mut sel_num_args = alloc<u32>(32usize) in lr
    let mut sel_first_dir = alloc<u32>(32usize) in lr
    let mut sel_first_child = alloc<u32>(32usize) in lr
    let mut sel_next = alloc<u32>(32usize) in lr
    let mut qa_name_off = alloc<u32>(16usize) in lr
    let mut qa_name_len = alloc<u32>(16usize) in lr
    let mut qa_val = alloc<u32>(16usize) in lr
    let mut qa_next = alloc<u32>(16usize) in lr
    let mut d_name_off = alloc<u32>(8usize) in lr
    let mut d_name_len = alloc<u32>(8usize) in lr
    let mut d_first_arg = alloc<u32>(8usize) in lr
    let mut d_num_args = alloc<u32>(8usize) in lr
    let mut d_next = alloc<u32>(8usize) in lr
    let mut qv_kind = alloc<u8>(32usize) in lr
    let mut qv_int = alloc<i64>(32usize) in lr
    let mut qv_str_off = alloc<u32>(32usize) in lr
    let mut qv_str_len = alloc<u32>(32usize) in lr
    let mut qv_first = alloc<u32>(32usize) in lr
    let mut qv_count = alloc<u32>(32usize) in lr
    let mut qv_next = alloc<u32>(32usize) in lr
    let mut qof_name_off = alloc<u32>(16usize) in lr
    let mut qof_name_len = alloc<u32>(16usize) in lr
    let mut qof_val = alloc<u32>(16usize) in lr
    let mut qof_next = alloc<u32>(16usize) in lr
    let mut q_counts = alloc<usize>(8usize) in lr
    let mut w_u32 = alloc<u32>(8usize) in lr
    let mut w_usize = alloc<usize>(10usize) in lr
    let mut w_i64 = alloc<i64>(2usize) in lr
    let mut w_u8 = alloc<u8>(4usize) in lr
    let mut f_color = alloc<u8>(8usize) in lr
    let mut var_tid = alloc<u32>(8usize) in lr
    let mut var_used = alloc<u8>(8usize) in lr
    let mut frag_used = alloc<u8>(8usize) in lr
    let mut rk_off = alloc<u32>(64usize) in lr
    let mut rk_len = alloc<u32>(64usize) in lr
    let mut fn_off = alloc<u32>(64usize) in lr
    let mut fn_len = alloc<u32>(64usize) in lr
    let mut rk_tid = alloc<u32>(64usize) in lr
    let mut sels_stk = alloc<u32>(64usize) in lr
    let mut err_buf = alloc<u8>(64usize) in lr
    let mut metrics = alloc<u32>(3usize) in lr
    let mut out_json = alloc<u8>(1024usize) in lr
    let mut out_len = alloc<usize>(1usize) in lr
    let mut empty_v = alloc<u8>(4usize) in lr
    let mut empty_o = alloc<u8>(4usize) in lr

    let start_i: usize = (ci * n_queries) / BENCH_N_CHUNKS
    let end_i: usize = ((ci + 1usize) * n_queries) / BENCH_N_CHUNKS
    let mut ok_cnt: u64 = 0u64
    let mut tot_b: u64 = 0u64
    let mut h: u64 = FNV_OFFSET

    for qi in start_i..end_i {
      let k: usize = qi & 7usize
      let off: usize = q_offs[k]
      let len: usize = q_lens[k]
      let rc: i32 = run_query_pipeline(
        &q_bytes[off..(off + len)], len, empty_v, 0usize, empty_o, 0usize, true,
        DEFAULT_MAX_DEPTH, DEFAULT_MAX_ALIASES, DEFAULT_MAX_COST, 128usize,
        kbuf, koff, klen,
        s_pool, s_meta, t_kind, t_name_off, t_name_len,
        t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
        f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
        a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
        tok_kind, tok_off, tok_len, tok_in_pool, q_pool, q_pool_len,
        op_kind, op_name_off, op_name_len, op_first_var, op_num_vars, op_first_sel,
        frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
        var_name_off, var_name_len, var_type_off, var_type_len, var_type_flags, var_def_val,
        sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
        sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
        qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
        qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
        qof_name_off, qof_name_len, qof_val, qof_next, q_counts,
        w_u32, w_usize, w_i64, w_u8, f_color, var_tid, var_used, frag_used,
        rk_off, rk_len, fn_off, fn_len, rk_tid, sels_stk, err_buf,
        metrics, out_json, out_len
      )
      if rc == OK {
        ok_cnt = ok_cnt + 1u64
        let ol: usize = out_len[0usize]
        tot_b = tot_b + (ol as u64)
        h = fnv1a_bytes(h, out_json, 0usize, ol)
      }
    }
    c_ok[out_slot] = ok_cnt
    c_bytes[out_slot] = tot_b
    c_hash[out_slot] = h
  }
}

#tile(120, 120)
fn cmd_bench(n_queries: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut kbuf = alloc<u8>(K_BUF_CAP) in br
    let mut koff = alloc<u32>(K_CAP) in br
    let mut klen = alloc<u32>(K_CAP) in br
    init_store_table(kbuf, koff, klen)

    let sdl_s: str = builtin_sdl_str()
    let sdl_len: usize = sdl_s.len()
    let mut sdl_buf = alloc<u8>(sdl_len + 4usize) in br
    let _c0: usize = copy_str_to_buf(sdl_s, sdl_buf, 0usize)

    let mut s_pool = alloc<u8>(S_STR_CAP) in br
    let mut s_pool_len = alloc<usize>(1usize) in br
    let mut t_kind = alloc<u8>(S_TYPE_CAP) in br
    let mut t_name_off = alloc<u32>(S_TYPE_CAP) in br
    let mut t_name_len = alloc<u32>(S_TYPE_CAP) in br
    let mut t_first_field = alloc<u32>(S_TYPE_CAP) in br
    let mut t_num_fields = alloc<u32>(S_TYPE_CAP) in br
    let mut t_first_enum = alloc<u32>(S_TYPE_CAP) in br
    let mut t_num_enums = alloc<u32>(S_TYPE_CAP) in br
    let mut t_first_impl = alloc<u32>(S_TYPE_CAP) in br
    let mut t_num_impls = alloc<u32>(S_TYPE_CAP) in br
    let mut f_name_off = alloc<u32>(S_FIELD_CAP) in br
    let mut f_name_len = alloc<u32>(S_FIELD_CAP) in br
    let mut f_type_id = alloc<u32>(S_FIELD_CAP) in br
    let mut f_type_flags = alloc<u8>(S_FIELD_CAP) in br
    let mut f_first_arg = alloc<u32>(S_FIELD_CAP) in br
    let mut f_num_args = alloc<u32>(S_FIELD_CAP) in br
    let mut f_def_val = alloc<u32>(S_FIELD_CAP) in br
    let mut a_name_off = alloc<u32>(S_ARG_CAP) in br
    let mut a_name_len = alloc<u32>(S_ARG_CAP) in br
    let mut a_type_id = alloc<u32>(S_ARG_CAP) in br
    let mut a_type_flags = alloc<u8>(S_ARG_CAP) in br
    let mut a_def_val = alloc<u32>(S_ARG_CAP) in br
    let mut e_name_off = alloc<u32>(S_ENUM_CAP) in br
    let mut e_name_len = alloc<u32>(S_ENUM_CAP) in br
    let mut impl_tid = alloc<u32>(S_IMPL_CAP) in br
    let mut sv_kind = alloc<u8>(S_VAL_CAP) in br
    let mut sv_int = alloc<i64>(S_VAL_CAP) in br
    let mut sv_str_off = alloc<u32>(S_VAL_CAP) in br
    let mut sv_str_len = alloc<u32>(S_VAL_CAP) in br
    let mut sv_first = alloc<u32>(S_VAL_CAP) in br
    let mut sv_count = alloc<u32>(S_VAL_CAP) in br
    let mut sv_next = alloc<u32>(S_VAL_CAP) in br
    let mut sof_name_off = alloc<u32>(S_OFIELD_CAP) in br
    let mut sof_name_len = alloc<u32>(S_OFIELD_CAP) in br
    let mut sof_val = alloc<u32>(S_OFIELD_CAP) in br
    let mut sof_next = alloc<u32>(S_OFIELD_CAP) in br
    let mut s_meta = alloc<usize>(9usize) in br

    let s_rc: i32 = parse_sdl_schema(
      sdl_buf, sdl_len, s_pool, s_pool_len,
      t_kind, t_name_off, t_name_len, t_first_field, t_num_fields,
      t_first_enum, t_num_enums, t_first_impl, t_num_impls,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
      a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len, impl_tid,
      sv_kind, sv_int, sv_str_off, sv_str_len, sv_first, sv_count, sv_next,
      sof_name_off, sof_name_len, sof_val, sof_next, s_meta
    )
    if s_rc != OK { stderr_str("phase_graphql: schema error\n"); return 1i32 }

    let mut q_bytes = alloc<u8>(4096usize) in br
    let mut q_offs = alloc<usize>(8usize) in br
    let mut q_lens = alloc<usize>(8usize) in br
    let mut qpos: usize = 0usize
    for k in 0usize..8usize {
      let qs: str = bench_query_str(k)
      q_offs[k] = qpos
      let ql: usize = copy_str_to_buf(qs, q_bytes, qpos)
      q_lens[k] = ql
      qpos = qpos + ql
    }

    let mut c_ok = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_bytes = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_hash = alloc<u64>(BENCH_N_CHUNKS) in br
    for i in 0usize..BENCH_N_CHUNKS { c_ok[i] = 0u64; c_bytes[i] = 0u64; c_hash[i] = FNV_OFFSET }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for ci in 0usize..BENCH_N_CHUNKS {
        if ci < c_ok.len() && ci < c_bytes.len() && ci < c_hash.len() {
          bench_run_chunk(
            ci, n_queries, kbuf, koff, klen, s_pool, s_meta, t_kind, t_name_off, t_name_len,
            t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
            f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
            a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
            q_bytes, q_offs, q_lens, c_ok, c_bytes, c_hash, ci
          )
        }
      }
    } else {
      par for ci in 0usize..BENCH_N_CHUNKS {
        region loc {
          let mut lok = alloc<u64>(1usize) in loc
          let mut lby = alloc<u64>(1usize) in loc
          let mut lhh = alloc<u64>(1usize) in loc
          bench_run_chunk(
            ci, n_queries, kbuf, koff, klen, s_pool, s_meta, t_kind, t_name_off, t_name_len,
            t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
            f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
            a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
            q_bytes, q_offs, q_lens, lok, lby, lhh, 0usize
          )
          c_ok[ci] = lok[0usize]
          c_bytes[ci] = lby[0usize]
          c_hash[ci] = lhh[0usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_ok: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for ci in 0usize..BENCH_N_CHUNKS {
      tot_ok = tot_ok + c_ok[ci]
      tot_bytes = tot_bytes + c_bytes[ci]
      digest = fnv1a_u64(digest, c_hash[ci])
    }
    let elapsed_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let qps: f64 = if elapsed_ms > 0.0f64 { ((tot_ok as f64) * 1000.0f64) / elapsed_ms } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_graphql bench")
    stdout_esc(color, "[0m")
    stdout_str(" queries="); stdout_u64(tot_ok)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" json_bytes="); stdout_u64(tot_bytes)
    stdout_str(" elapsed_ms="); stdout_f64_2(elapsed_ms)
    stdout_str(" qps="); stdout_f64_2(qps)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    if tot_ok == (n_queries as u64) { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 13. File CLI Commands (validate, exec) & Main Entrypoint
// ============================================================================

fn cmd_file_query(
  do_exec: bool,
  q_path: &[u8], q_plen: usize,
  schema_path: &[u8], schema_plen: usize,
  vars_buf: &[u8], vars_len: usize,
  op_buf: &[u8], op_len: usize,
  max_depth: u32, max_aliases: u32, max_cost: u32,
  color: bool
) -> i32 {
  region fr {
    let mut kbuf = alloc<u8>(K_BUF_CAP) in fr
    let mut koff = alloc<u32>(K_CAP) in fr
    let mut klen = alloc<u32>(K_CAP) in fr
    init_store_table(kbuf, koff, klen)

    let mut sdl_buf = alloc<u8>(4194304usize) in fr
    let mut sdl_len = alloc<usize>(1usize) in fr
    if schema_plen > 0usize {
      let rrc: i32 = read_file_bytes(schema_path, schema_plen, sdl_buf, sdl_len)
      if rrc != OK {
        stderr_str("phase_graphql error: "); stderr_str(err_name(rrc)); stderr_str("\n")
        return 1i32
      }
    } else {
      let s: str = builtin_sdl_str()
      sdl_len[0usize] = copy_str_to_buf(s, sdl_buf, 0usize)
    }

    let mut q_buf = alloc<u8>(4194304usize) in fr
    let mut q_len = alloc<usize>(1usize) in fr
    let qrrc: i32 = read_file_bytes(q_path, q_plen, q_buf, q_len)
    if qrrc != OK {
      stderr_str("phase_graphql error: "); stderr_str(err_name(qrrc)); stderr_str("\n")
      return 1i32
    }

    let mut s_pool = alloc<u8>(S_STR_CAP) in fr
    let mut s_pool_len = alloc<usize>(1usize) in fr
    let mut t_kind = alloc<u8>(S_TYPE_CAP) in fr
    let mut t_name_off = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_name_len = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_first_field = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_num_fields = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_first_enum = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_num_enums = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_first_impl = alloc<u32>(S_TYPE_CAP) in fr
    let mut t_num_impls = alloc<u32>(S_TYPE_CAP) in fr
    let mut f_name_off = alloc<u32>(S_FIELD_CAP) in fr
    let mut f_name_len = alloc<u32>(S_FIELD_CAP) in fr
    let mut f_type_id = alloc<u32>(S_FIELD_CAP) in fr
    let mut f_type_flags = alloc<u8>(S_FIELD_CAP) in fr
    let mut f_first_arg = alloc<u32>(S_FIELD_CAP) in fr
    let mut f_num_args = alloc<u32>(S_FIELD_CAP) in fr
    let mut f_def_val = alloc<u32>(S_FIELD_CAP) in fr
    let mut a_name_off = alloc<u32>(S_ARG_CAP) in fr
    let mut a_name_len = alloc<u32>(S_ARG_CAP) in fr
    let mut a_type_id = alloc<u32>(S_ARG_CAP) in fr
    let mut a_type_flags = alloc<u8>(S_ARG_CAP) in fr
    let mut a_def_val = alloc<u32>(S_ARG_CAP) in fr
    let mut e_name_off = alloc<u32>(S_ENUM_CAP) in fr
    let mut e_name_len = alloc<u32>(S_ENUM_CAP) in fr
    let mut impl_tid = alloc<u32>(S_IMPL_CAP) in fr
    let mut sv_kind = alloc<u8>(S_VAL_CAP) in fr
    let mut sv_int = alloc<i64>(S_VAL_CAP) in fr
    let mut sv_str_off = alloc<u32>(S_VAL_CAP) in fr
    let mut sv_str_len = alloc<u32>(S_VAL_CAP) in fr
    let mut sv_first = alloc<u32>(S_VAL_CAP) in fr
    let mut sv_count = alloc<u32>(S_VAL_CAP) in fr
    let mut sv_next = alloc<u32>(S_VAL_CAP) in fr
    let mut sof_name_off = alloc<u32>(S_OFIELD_CAP) in fr
    let mut sof_name_len = alloc<u32>(S_OFIELD_CAP) in fr
    let mut sof_val = alloc<u32>(S_OFIELD_CAP) in fr
    let mut sof_next = alloc<u32>(S_OFIELD_CAP) in fr
    let mut s_meta = alloc<usize>(9usize) in fr

    let s_rc: i32 = parse_sdl_schema(
      sdl_buf, sdl_len[0usize], s_pool, s_pool_len,
      t_kind, t_name_off, t_name_len, t_first_field, t_num_fields,
      t_first_enum, t_num_enums, t_first_impl, t_num_impls,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
      a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len, impl_tid,
      sv_kind, sv_int, sv_str_off, sv_str_len, sv_first, sv_count, sv_next,
      sof_name_off, sof_name_len, sof_val, sof_next, s_meta
    )
    if s_rc != OK {
      stderr_str("phase_graphql schema error: "); stderr_str(err_name(s_rc)); stderr_str("\n")
      return 1i32
    }

    let mut tok_kind = alloc<u8>(Q_TOK_CAP) in fr
    let mut tok_off = alloc<u32>(Q_TOK_CAP) in fr
    let mut tok_len = alloc<u32>(Q_TOK_CAP) in fr
    let mut tok_in_pool = alloc<u8>(Q_TOK_CAP) in fr
    let mut q_pool = alloc<u8>(Q_STR_CAP) in fr
    let mut q_pool_len = alloc<usize>(1usize) in fr
    let mut op_kind = alloc<u8>(Q_OP_CAP) in fr
    let mut op_name_off = alloc<u32>(Q_OP_CAP) in fr
    let mut op_name_len = alloc<u32>(Q_OP_CAP) in fr
    let mut op_first_var = alloc<u32>(Q_OP_CAP) in fr
    let mut op_num_vars = alloc<u32>(Q_OP_CAP) in fr
    let mut op_first_sel = alloc<u32>(Q_OP_CAP) in fr
    let mut frag_name_off = alloc<u32>(Q_FRAG_CAP) in fr
    let mut frag_name_len = alloc<u32>(Q_FRAG_CAP) in fr
    let mut frag_type_off = alloc<u32>(Q_FRAG_CAP) in fr
    let mut frag_type_len = alloc<u32>(Q_FRAG_CAP) in fr
    let mut frag_first_sel = alloc<u32>(Q_FRAG_CAP) in fr
    let mut var_name_off = alloc<u32>(Q_VAR_CAP) in fr
    let mut var_name_len = alloc<u32>(Q_VAR_CAP) in fr
    let mut var_type_off = alloc<u32>(Q_VAR_CAP) in fr
    let mut var_type_len = alloc<u32>(Q_VAR_CAP) in fr
    let mut var_type_flags = alloc<u8>(Q_VAR_CAP) in fr
    let mut var_def_val = alloc<u32>(Q_VAR_CAP) in fr
    let mut sel_kind = alloc<u8>(Q_SEL_CAP) in fr
    let mut sel_alias_off = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_alias_len = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_name_off = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_name_len = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_first_arg = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_num_args = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_first_dir = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_first_child = alloc<u32>(Q_SEL_CAP) in fr
    let mut sel_next = alloc<u32>(Q_SEL_CAP) in fr
    let mut qa_name_off = alloc<u32>(Q_ARG_CAP) in fr
    let mut qa_name_len = alloc<u32>(Q_ARG_CAP) in fr
    let mut qa_val = alloc<u32>(Q_ARG_CAP) in fr
    let mut qa_next = alloc<u32>(Q_ARG_CAP) in fr
    let mut d_name_off = alloc<u32>(Q_DIR_CAP) in fr
    let mut d_name_len = alloc<u32>(Q_DIR_CAP) in fr
    let mut d_first_arg = alloc<u32>(Q_DIR_CAP) in fr
    let mut d_num_args = alloc<u32>(Q_DIR_CAP) in fr
    let mut d_next = alloc<u32>(Q_DIR_CAP) in fr
    let mut qv_kind = alloc<u8>(Q_VAL_CAP) in fr
    let mut qv_int = alloc<i64>(Q_VAL_CAP) in fr
    let mut qv_str_off = alloc<u32>(Q_VAL_CAP) in fr
    let mut qv_str_len = alloc<u32>(Q_VAL_CAP) in fr
    let mut qv_first = alloc<u32>(Q_VAL_CAP) in fr
    let mut qv_count = alloc<u32>(Q_VAL_CAP) in fr
    let mut qv_next = alloc<u32>(Q_VAL_CAP) in fr
    let mut qof_name_off = alloc<u32>(Q_OFIELD_CAP) in fr
    let mut qof_name_len = alloc<u32>(Q_OFIELD_CAP) in fr
    let mut qof_val = alloc<u32>(Q_OFIELD_CAP) in fr
    let mut qof_next = alloc<u32>(Q_OFIELD_CAP) in fr
    let mut q_counts = alloc<usize>(8usize) in fr
    let mut w_u32 = alloc<u32>(8usize) in fr
    let mut w_usize = alloc<usize>(10usize) in fr
    let mut w_i64 = alloc<i64>(2usize) in fr
    let mut w_u8 = alloc<u8>(4usize) in fr
    let mut f_color = alloc<u8>(Q_FRAG_CAP) in fr
    let mut var_tid = alloc<u32>(Q_VAR_CAP) in fr
    let mut var_used = alloc<u8>(Q_VAR_CAP) in fr
    let mut frag_used = alloc<u8>(Q_FRAG_CAP) in fr
    let mut rk_off = alloc<u32>(1024usize) in fr
    let mut rk_len = alloc<u32>(1024usize) in fr
    let mut fn_off = alloc<u32>(1024usize) in fr
    let mut fn_len = alloc<u32>(1024usize) in fr
    let mut rk_tid = alloc<u32>(1024usize) in fr
    let mut sels_stk = alloc<u32>(2048usize) in fr
    let mut err_buf = alloc<u8>(256usize) in fr
    let mut metrics = alloc<u32>(3usize) in fr
    let mut out_json = alloc<u8>(JSON_OUT_CAP) in fr
    let mut out_len = alloc<usize>(1usize) in fr

    let rc: i32 = run_query_pipeline(
      q_buf, q_len[0usize], vars_buf, vars_len, op_buf, op_len, do_exec,
      max_depth, max_aliases, max_cost, DEFAULT_MAX_TOKENS,
      kbuf, koff, klen,
      s_pool, s_meta, t_kind, t_name_off, t_name_len,
      t_first_field, t_num_fields, t_first_enum, t_num_enums, t_first_impl, t_num_impls, impl_tid,
      f_name_off, f_name_len, f_type_id, f_type_flags, f_first_arg, f_num_args, f_def_val,
      a_name_off, a_name_len, a_type_id, a_type_flags, a_def_val, e_name_off, e_name_len,
      tok_kind, tok_off, tok_len, tok_in_pool, q_pool, q_pool_len,
      op_kind, op_name_off, op_name_len, op_first_var, op_num_vars, op_first_sel,
      frag_name_off, frag_name_len, frag_type_off, frag_type_len, frag_first_sel,
      var_name_off, var_name_len, var_type_off, var_type_len, var_type_flags, var_def_val,
      sel_kind, sel_alias_off, sel_alias_len, sel_name_off, sel_name_len,
      sel_first_arg, sel_num_args, sel_first_dir, sel_first_child, sel_next,
      qa_name_off, qa_name_len, qa_val, qa_next, d_name_off, d_name_len, d_first_arg, d_num_args, d_next,
      qv_kind, qv_int, qv_str_off, qv_str_len, qv_first, qv_count, qv_next,
      qof_name_off, qof_name_len, qof_val, qof_next, q_counts,
      w_u32, w_usize, w_i64, w_u8, f_color, var_tid, var_used, frag_used,
      rk_off, rk_len, fn_off, fn_len, rk_tid, sels_stk, err_buf,
      metrics, out_json, out_len
    )
    if rc != OK {
      stderr_str("phase_graphql error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }

    if !do_exec {
      stdout_esc(color, "[38;2;80;220;140m")
      stdout_str("VALID")
      stdout_esc(color, "[0m")
      stdout_str(" depth="); stdout_u64(metrics[0usize] as u64)
      stdout_str(" aliases="); stdout_u64(metrics[1usize] as u64)
      stdout_str(" cost="); stdout_u64(metrics[2usize] as u64)
      stdout_str("\n")
      return 0i32
    }

    let ol: usize = out_len[0usize]
    if ol > 0usize {
      let _w: i64 = write_stdout_bytes(&out_json[0usize..ol])
    }
    stdout_str("\n")
    0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_graphql - Pure-Phase GraphQL (Oct 2021 Spec) Validator & Executor\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_graphql validate <query.gql> [--schema <s.sdl>] [--op <name>] [--max-depth 16] [--max-aliases 64] [--max-cost 500] [--no-color]\n")
  stdout_str("  phase_graphql exec <query.gql> [--schema <s.sdl>] [--vars <json>] [--op <name>] [--max-depth 16] [--max-aliases 64] [--max-cost 500] [--no-color]\n")
  stdout_str("  phase_graphql selftest [--no-color]\n")
  stdout_str("  phase_graphql bench [--queries 500000] [--jobs 1|15] [--no-color]\n")
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  bytes_eq_str(buf, 0usize, len, s)
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut a1 = alloc<u8>(4096usize) in mr
    let mut a1_len: usize = 0usize
    let mut schema_p = alloc<u8>(4096usize) in mr
    let mut schema_len: usize = 0usize
    let mut vars_b = alloc<u8>(4096usize) in mr
    let mut vars_len: usize = 0usize
    let mut op_b = alloc<u8>(256usize) in mr
    let mut op_len: usize = 0usize

    let mut n_pos: usize = 0usize
    let mut n_queries: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut max_depth: u32 = DEFAULT_MAX_DEPTH
    let mut max_aliases: u32 = DEFAULT_MAX_ALIASES
    let mut max_cost: u32 = DEFAULT_MAX_COST
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--queries") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --queries requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 { stderr_str("phase_graphql: invalid --queries\n"); return 2i32 }
        n_queries = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 { stderr_str("phase_graphql: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--max-depth") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --max-depth requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_graphql: invalid --max-depth\n"); return 2i32 }
        max_depth = pv as u32
      } else if arg_eq(tmp, n, "--max-aliases") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --max-aliases requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 || pv > 1024i64 { stderr_str("phase_graphql: invalid --max-aliases\n"); return 2i32 }
        max_aliases = pv as u32
      } else if arg_eq(tmp, n, "--max-cost") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --max-cost requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, 0usize, vn)
        if pv <= 0i64 || pv > 1000000i64 { stderr_str("phase_graphql: invalid --max-cost\n"); return 2i32 }
        max_cost = pv as u32
      } else if arg_eq(tmp, n, "--schema") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --schema requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        for i in 0usize..vn { schema_p[i] = tmp[i] }
        schema_len = vn
      } else if arg_eq(tmp, n, "--vars") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --vars requires json\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        for i in 0usize..vn { vars_b[i] = tmp[i] }
        vars_len = vn
      } else if arg_eq(tmp, n, "--op") {
        if ai + 1usize >= argc { stderr_str("phase_graphql: --op requires a name\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn > 256usize { stderr_str("phase_graphql: --op too long\n"); return 2i32 }
        for i in 0usize..vn { op_b[i] = tmp[i] }
        op_len = vn
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_graphql: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_graphql: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if n_pos == 0usize {
        for i in 0usize..n { a1[i] = tmp[i] }
        a1_len = n; n_pos = 1usize
      } else {
        stderr_str("phase_graphql: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") { return cmd_selftest(color) }
    if arg_eq(cmd, cmd_len, "bench") { return cmd_bench(n_queries, jobs, color) }
    if arg_eq(cmd, cmd_len, "validate") {
      if n_pos != 1usize { stderr_str("phase_graphql: validate requires <query.gql>\n"); return 2i32 }
      return cmd_file_query(false, a1, a1_len, schema_p, schema_len, vars_b, vars_len, op_b, op_len, max_depth, max_aliases, max_cost, color)
    }
    if arg_eq(cmd, cmd_len, "exec") {
      if n_pos != 1usize { stderr_str("phase_graphql: exec requires <query.gql>\n"); return 2i32 }
      return cmd_file_query(true, a1, a1_len, schema_p, schema_len, vars_b, vars_len, op_b, op_len, max_depth, max_aliases, max_cost, color)
    }
    stderr_str("phase_graphql: unknown command\n")
    return 2i32
  }
}
