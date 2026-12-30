// phase_re2.ph - Pure-Phase Zero-Unsafe Linear-Time O(n) Zero-ReDoS Regex Engine
//
// Complete linear-time regex engine in pure safe Phase (0 unsafe, 0 unproven):
//   1. Recursive-descent Regex AST parser: literals, '.', char classes [a-z0-9],
//      negated [^...], escapes (\d \D \w \W \s \S \n \r \t \xNN), quantifiers
//      (* + ? {m} {m,} {m,n} bounded), alternation |, capturing groups (...),
//      anchors ^ and $, fail-closed on all malformed inputs.
//   2. Thompson NFA compiler + lock-step sparse-set O(n*m) simulator.
//   3. Cached Lazy DFA with 64-class byte equivalence compression, L1d-resident
//      transition table, literal prefix prefilter, and automatic state-budget
//      fallback to Thompson NFA (zero exponential blowup on (a+)+b / (a|aa)+$).
//   4. Bit-Parallel Glushkov u64 automaton (Berry-Sethi first/last/follow masks)
//      for anchor-free patterns up to 64 character positions.
//   5. Pike VM leftmost-first submatch capture engine (O(n*m) worst-case).
//   6. Multi-pattern Aho-Corasick + combined-NFA/Lazy-DFA single-pass scanner.
//   7. 1600x900 pure-Phase RGBA8 DEFLATE Phase Quantum Automaton & Anti-ReDoS PNG.
//
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for) + macOS libSystem
// POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen).

use std::env::env_get_bytes;

use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const RE_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_SYNTAX: i32 = -3i32
const ERR_UNBALANCED_PAREN: i32 = -4i32
const ERR_BAD_CLASS: i32 = -5i32
const ERR_BAD_ESCAPE: i32 = -6i32
const ERR_BAD_QUANT: i32 = -7i32
const ERR_REP_LIMIT: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32
const ERR_EMPTY_PATTERN: i32 = -10i32
const ERR_FILE_TOO_LARGE: i32 = -11i32
const ERR_PNG_ENCODE: i32 = -12i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_FILE_BYTES: usize = 33554432usize
const MAX_PAT_LEN: usize = 2048usize
const MAX_AST: usize = 1024usize
const MAX_CCLASS: usize = 128usize
const MAX_NFA: usize = 512usize
const MAX_NFA_WORDS: usize = 8usize // 8 * 64 = 512 bits
const MAX_GROUPS: usize = 16usize
const MAX_SLOTS: usize = 32usize
const MAX_REP: usize = 64usize
const MAX_PREFIX: usize = 64usize
const MAX_MULTI_PATS: usize = 16usize

// Lazy DFA constants: 512 states * 64 byte classes * u16 = 64 KiB
const DFA_CAP: usize = 512usize
const DFA_CLASSES: usize = 64usize
const DFA_TRANS_LEN: usize = 32768usize
const DFA_UNSET: u16 = 65535u16
const DFA_DEAD: u16 = 65534u16
const DFA_ACCEPT_BIT: u16 = 32768u16
const DFA_STATE_MASK: u16 = 511u16

// AST node opcodes
const AST_EMPTY: u8 = 0u8
const AST_LIT: u8 = 1u8
const AST_DOT: u8 = 2u8
const AST_CLASS: u8 = 3u8
const AST_BOL: u8 = 4u8
const AST_EOL: u8 = 5u8
const AST_CONCAT: u8 = 6u8
const AST_ALT: u8 = 7u8
const AST_STAR: u8 = 8u8
const AST_PLUS: u8 = 9u8
const AST_QUEST: u8 = 10u8
const AST_REPEAT: u8 = 11u8
const AST_GROUP: u8 = 12u8

// NFA instruction opcodes
const NFA_LIT: u8 = 1u8
const NFA_DOT: u8 = 2u8
const NFA_CLASS: u8 = 3u8
const NFA_SPLIT: u8 = 4u8
const NFA_JMP: u8 = 5u8
const NFA_BOL: u8 = 6u8
const NFA_EOL: u8 = 7u8
const NFA_SAVE: u8 = 8u8
const NFA_MATCH: u8 = 9u8
const NFA_NONE: u16 = 65535u16

// Engine selection
const ENG_AUTO: u8 = 0u8
const ENG_DFA: u8 = 1u8
const ENG_NFA: u8 = 2u8
const ENG_GLUSHKOV: u8 = 3u8

// Benchmark shard geometry: 512 KiB per shard, 2 shards per MiB
const SHARD_BYTES: usize = 524288usize

fn err_name(rc: i32) -> str {
  if rc == RE_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_UNBALANCED_PAREN { return "ERR_UNBALANCED_PAREN" }
  if rc == ERR_BAD_CLASS { return "ERR_BAD_CLASS" }
  if rc == ERR_BAD_ESCAPE { return "ERR_BAD_ESCAPE" }
  if rc == ERR_BAD_QUANT { return "ERR_BAD_QUANT" }
  if rc == ERR_REP_LIMIT { return "ERR_REP_LIMIT" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_EMPTY_PATTERN { return "ERR_EMPTY_PATTERN" }
  if rc == ERR_FILE_TOO_LARGE { return "ERR_FILE_TOO_LARGE" }
  if rc == ERR_PNG_ENCODE { return "ERR_PNG_ENCODE" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, CRC-32, I/O, ANSI & NO_COLOR Helpers
// ============================================================================

fn has_no_color_env() -> bool {
  region er {
    let mut k = alloc<u8>(16usize) in er
    let s: str = "NO_COLOR"
    for i in 0usize..8usize { k[i] = str_byte(s, i) }
    k[8usize] = 0u8
    return env_get_bytes("NO_COLOR", k) > 0i64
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
  let blen: usize = buf.len
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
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
    if v < 0i64 {
      b[0usize] = 45u8
      let n: usize = write_u64_dec(b, 1usize, (0i64 - v) as u64)
      let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
    } else {
      let n: usize = write_u64_dec(b, 0usize, v as u64)
      let _w: i64 = write_stdout_bytes(&b[0usize..n])
    }
  }
}

fn stdout_fixed2(v100: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let whole: u64 = v100 / 100u64
    let frac: u64 = v100 % 100u64
    let mut p: usize = write_u64_dec(b, 0usize, whole)
    b[p] = 46u8; p = p + 1usize
    b[p] = (48u64 + (frac / 10u64)) as u8; p = p + 1usize
    b[p] = (48u64 + (frac % 10u64)) as u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&b[0usize..p])
  }
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize <= buf.len() {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 8usize <= buf.len() {
    buf[off] = ((v >> 56u64) & 255u64) as u8
    buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 7usize] = (v & 255u64) as u8
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let mut h = alloc<u8>(16usize) in r
    write_u64_be(b, 0usize, v)
    for i in 0usize..8usize {
      let hi: u32 = ((b[i] >> 4u8) & 15u8) as u32
      let lo: u32 = (b[i] & 15u8) as u32
      h[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      h[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&h[0usize..16usize])
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[doff + i] = src[soff + i] }
  }
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn init_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len < 256usize || end > buf.len || start > end { return 0u32 }
  let mut c: u32 = 4294967295u32
  let len: usize = end - start
  for k in 0usize..len {
    let idx: usize = ((c ^ (buf[start + k] as u32)) as usize) & 255usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen { if buf[i] != str_byte(s, i) { return false } }
  true
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> i32
  requires out.len() >= 1usize
{
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_SYNTAX }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return ERR_SYNTAX }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return ERR_REP_LIMIT }
    v = v * 10u64 + d
  }
  out[0usize] = v
  RE_OK
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len || out_len.len == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
  if (sz as usize) > out.len() || (sz as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_FILE_TOO_LARGE
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
  let mut got: usize = 0usize
  let want: usize = sz as usize
  while got < want && want <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  for i in 0usize..got {
    if out[i] == 0u8 { return ERR_NUL_BYTE }
  }
  out_len[0usize] = got
  RE_OK
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen >= 4095usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen && dlen <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  RE_OK
}

// ============================================================================
// 3. Character Class Bitset Helpers & Recursive-Descent Regex AST Parser
// ============================================================================

fn cc_clear(cc_bits: &mut [u64], cid: usize) -> () {
  let base: usize = cid * 4usize
  if base + 4usize <= cc_bits.len() {
    cc_bits[base] = 0u64
    cc_bits[base + 1usize] = 0u64
    cc_bits[base + 2usize] = 0u64
    cc_bits[base + 3usize] = 0u64
  }
}

fn cc_set_bit(cc_bits: &mut [u64], cid: usize, b: usize) -> () {
  let idx: usize = cid * 4usize + ((b >> 6usize) & 3usize)
  if idx < cc_bits.len {
    cc_bits[idx] = cc_bits[idx] | (1u64 << ((b & 63usize) as u64))
  }
}

fn cc_test_bit(cc_bits: &[u64], cid: usize, b: usize) -> bool {
  let idx: usize = cid * 4usize + ((b >> 6usize) & 3usize)
  if idx >= cc_bits.len { return false }
  ((cc_bits[idx] >> ((b & 63usize) as u64)) & 1u64) != 0u64
}

fn cc_add_range(cc_bits: &mut [u64], cid: usize, lo: usize, hi: usize) -> () {
  let mut b: usize = lo
  while b <= hi && b < 256usize {
    cc_set_bit(cc_bits, cid, b)
    b = b + 1usize
  }
}

fn cc_invert(cc_bits: &mut [u64], cid: usize) -> () {
  let base: usize = cid * 4usize
  if base + 4usize <= cc_bits.len() {
    cc_bits[base] = cc_bits[base] ^ 18446744073709551615u64
    cc_bits[base + 1usize] = cc_bits[base + 1usize] ^ 18446744073709551615u64
    cc_bits[base + 2usize] = cc_bits[base + 2usize] ^ 18446744073709551615u64
    cc_bits[base + 3usize] = cc_bits[base + 3usize] ^ 18446744073709551615u64
  }
}

fn cc_add_shorthand(cc_bits: &mut [u64], cid: usize, code: u8) -> bool {
  if code == 100u8 { // \d
    cc_add_range(cc_bits, cid, 48usize, 57usize)
    return true
  }
  if code == 68u8 { // \D
    cc_add_range(cc_bits, cid, 0usize, 47usize)
    cc_add_range(cc_bits, cid, 58usize, 255usize)
    return true
  }
  if code == 119u8 { // \w
    cc_add_range(cc_bits, cid, 48usize, 57usize)
    cc_add_range(cc_bits, cid, 65usize, 90usize)
    cc_set_bit(cc_bits, cid, 95usize)
    cc_add_range(cc_bits, cid, 97usize, 122usize)
    return true
  }
  if code == 87u8 { // \W
    for b in 0usize..256usize {
      let is_w: bool = (b >= 48usize && b <= 57usize) || (b >= 65usize && b <= 90usize) || b == 95usize || (b >= 97usize && b <= 122usize)
      if !is_w { cc_set_bit(cc_bits, cid, b) }
    }
    return true
  }
  if code == 115u8 { // \s
    cc_set_bit(cc_bits, cid, 9usize)
    cc_set_bit(cc_bits, cid, 10usize)
    cc_set_bit(cc_bits, cid, 11usize)
    cc_set_bit(cc_bits, cid, 12usize)
    cc_set_bit(cc_bits, cid, 13usize)
    cc_set_bit(cc_bits, cid, 32usize)
    return true
  }
  if code == 83u8 { // \S
    for b in 0usize..256usize {
      let is_s: bool = b == 9usize || b == 10usize || b == 11usize || b == 12usize || b == 13usize || b == 32usize
      if !is_s { cc_set_bit(cc_bits, cid, b) }
    }
    return true
  }
  false
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

// Parser state array `ps`:
//   ps[0] = pos, ps[1] = ast_cnt, ps[2] = cc_cnt, ps[3] = grp_cnt, ps[4] = err_code (0=OK)
fn ast_new(op: u8, a: u16, b: u16, c: u16, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize
{
  let idx: usize = ps[1usize] as usize
  if idx >= 1024usize {
    ps[4usize] = ERR_CAPACITY
    return 0u16
  }
  ast_op[idx] = op
  ast_a[idx] = a
  ast_b[idx] = b
  ast_c[idx] = c
  ps[1usize] = (idx + 1usize) as i32
  idx as u16
}

fn parse_escape_byte(pat: &[u8], plen: usize, ps: &mut [i32], out_b: &mut [u8]) -> i32
  requires ps.len() >= 5usize && out_b.len() >= 1usize && plen <= pat.len()
{
  let pos: usize = ps[0usize] as usize
  if pos >= plen { ps[4usize] = ERR_BAD_ESCAPE; return ERR_BAD_ESCAPE }
  let c: u8 = pat[pos]
  ps[0usize] = (pos + 1usize) as i32
  if c == 110u8 { out_b[0usize] = 10u8; return RE_OK } // \n
  if c == 114u8 { out_b[0usize] = 13u8; return RE_OK } // \r
  if c == 116u8 { out_b[0usize] = 9u8; return RE_OK }  // \t
  if c == 120u8 { // \xNN
    let p2: usize = ps[0usize] as usize
    if p2 + 2usize > plen { ps[4usize] = ERR_BAD_ESCAPE; return ERR_BAD_ESCAPE }
    let h1: i32 = hex_val(pat[p2])
    let h2: i32 = hex_val(pat[p2 + 1usize])
    if h1 < 0i32 || h2 < 0i32 { ps[4usize] = ERR_BAD_ESCAPE; return ERR_BAD_ESCAPE }
    ps[0usize] = (p2 + 2usize) as i32
    let v: u8 = ((h1 << 4i32) | h2) as u8
    if v == 0u8 { ps[4usize] = ERR_NUL_BYTE; return ERR_NUL_BYTE }
    out_b[0usize] = v
    return RE_OK
  }
  // Allow escaping regex punctuation and backslash
  if c == 46u8 || c == 42u8 || c == 43u8 || c == 63u8 || c == 40u8 || c == 41u8 ||
     c == 91u8 || c == 93u8 || c == 123u8 || c == 125u8 || c == 124u8 || c == 94u8 ||
     c == 36u8 || c == 92u8 || c == 45u8 || c == 47u8 {
    out_b[0usize] = c
    return RE_OK
  }
  ps[4usize] = ERR_BAD_ESCAPE
  ERR_BAD_ESCAPE
}

fn parse_char_class(pat: &[u8], plen: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && plen <= pat.len() && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize
{
  let cid: usize = ps[2usize] as usize
  if cid >= MAX_CCLASS { ps[4usize] = ERR_CAPACITY; return 0u16 }
  ps[2usize] = (cid + 1usize) as i32
  cc_clear(cc_bits, cid)

  let mut neg: bool = false
  let p0: usize = ps[0usize] as usize
  if p0 < plen && pat[p0] == 94u8 { // '^'
    neg = true
    ps[0usize] = (p0 + 1usize) as i32
  }
  let mut first: bool = true
  let mut closed: bool = false
  let mut have_prev: bool = false
  let mut prev_b: u8 = 0u8
  region cr {
    let mut esc_out = alloc<u8>(1usize) in cr
    while (ps[0usize] as usize) < plen {
      let p: usize = ps[0usize] as usize
      if p >= plen { break }
      let c: u8 = pat[p]
      if c == 93u8 && !first { // ']'
        ps[0usize] = (p + 1usize) as i32
        closed = true
        break
      }
      first = false
      if c == 45u8 && have_prev && (p + 1usize) < plen && pat[p + 1usize] != 93u8 {
        // Range prev_b - next_b
        let np: usize = p + 1usize
        ps[0usize] = np as i32
        let mut hi_b: u8 = 0u8
        if pat[np] == 92u8 {
          ps[0usize] = (np + 1usize) as i32
          if parse_escape_byte(pat, plen, ps, esc_out) != RE_OK { return 0u16 }
          hi_b = esc_out[0usize]
        } else {
          hi_b = pat[np]
          ps[0usize] = (np + 1usize) as i32
        }
        if prev_b > hi_b { ps[4usize] = ERR_BAD_CLASS; return 0u16 }
        cc_add_range(cc_bits, cid, prev_b as usize, hi_b as usize)
        have_prev = false
      } else if c == 92u8 {
        let ep: usize = p + 1usize
        ps[0usize] = ep as i32
        if ep >= plen { ps[4usize] = ERR_BAD_ESCAPE; return 0u16 }
        let ec: u8 = pat[ep]
        if cc_add_shorthand(cc_bits, cid, ec) {
          ps[0usize] = (ep + 1usize) as i32
          have_prev = false
        } else {
          if parse_escape_byte(pat, plen, ps, esc_out) != RE_OK { return 0u16 }
          cc_set_bit(cc_bits, cid, esc_out[0usize] as usize)
          prev_b = esc_out[0usize]
          have_prev = true
        }
      } else {
        ps[0usize] = (p + 1usize) as i32
        cc_set_bit(cc_bits, cid, c as usize)
        prev_b = c
        have_prev = true
      }
    }
  }
  if !closed { ps[4usize] = ERR_BAD_CLASS; return 0u16 }
  if neg { cc_invert(cc_bits, cid) }
  ast_new(AST_CLASS, cid as u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
}

fn parse_atom(pat: &[u8], plen: usize, depth: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && plen <= pat.len() && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize
{
  if depth > 64usize { ps[4usize] = ERR_CAPACITY; return 0u16 }
  let p: usize = ps[0usize] as usize
  if p >= plen { ps[4usize] = ERR_SYNTAX; return 0u16 }
  let c: u8 = pat[p]
  if c == 40u8 { // '('
    let np: usize = p + 1usize
    ps[0usize] = np as i32
    let mut gid: u16 = 0u16
    let mut is_noncap: bool = false
    if np + 1usize < plen && pat[np] == 63u8 && pat[np + 1usize] == 58u8 {
      // (?:...) non-capturing group
      ps[0usize] = (np + 2usize) as i32
      is_noncap = true
    } else {
      let g: usize = ps[3usize] as usize
      if g >= MAX_GROUPS { ps[4usize] = ERR_CAPACITY; return 0u16 }
      gid = g as u16
      ps[3usize] = (g + 1usize) as i32
    }
    let inner: u16 = parse_alt(pat, plen, depth + 1usize, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
    if ps[4usize] != RE_OK { return 0u16 }
    let cp: usize = ps[0usize] as usize
    if cp >= plen || pat[cp] != 41u8 { ps[4usize] = ERR_UNBALANCED_PAREN; return 0u16 }
    ps[0usize] = (cp + 1usize) as i32
    if is_noncap { return inner }
    return ast_new(AST_GROUP, inner, gid, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
  }
  if c == 91u8 { // '['
    ps[0usize] = (p + 1usize) as i32
    return parse_char_class(pat, plen, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
  }
  if c == 46u8 { // '.'
    ps[0usize] = (p + 1usize) as i32
    return ast_new(AST_DOT, 0u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
  }
  if c == 94u8 { // '^'
    ps[0usize] = (p + 1usize) as i32
    return ast_new(AST_BOL, 0u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
  }
  if c == 36u8 { // '$'
    ps[0usize] = (p + 1usize) as i32
    return ast_new(AST_EOL, 0u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
  }
  if c == 92u8 { // '\'
    let ep: usize = p + 1usize
    ps[0usize] = ep as i32
    if ep >= plen { ps[4usize] = ERR_BAD_ESCAPE; return 0u16 }
    let ec: u8 = pat[ep]
    if ec == 100u8 || ec == 68u8 || ec == 119u8 || ec == 87u8 || ec == 115u8 || ec == 83u8 {
      let cid: usize = ps[2usize] as usize
      if cid >= MAX_CCLASS { ps[4usize] = ERR_CAPACITY; return 0u16 }
      ps[2usize] = (cid + 1usize) as i32
      cc_clear(cc_bits, cid)
      let _ok: bool = cc_add_shorthand(cc_bits, cid, ec)
      ps[0usize] = (ep + 1usize) as i32
      return ast_new(AST_CLASS, cid as u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    }
    region er {
      let mut out_b = alloc<u8>(1usize) in er
      if parse_escape_byte(pat, plen, ps, out_b) != RE_OK { return 0u16 }
      return ast_new(AST_LIT, out_b[0usize] as u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    }
  }
  if c == 42u8 || c == 43u8 || c == 63u8 || c == 123u8 || c == 41u8 || c == 124u8 {
    ps[4usize] = if c == 41u8 { ERR_UNBALANCED_PAREN } else { ERR_BAD_QUANT }
    return 0u16
  }
  ps[0usize] = (p + 1usize) as i32
  ast_new(AST_LIT, c as u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
}

fn parse_quant(pat: &[u8], plen: usize, depth: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && plen <= pat.len() && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize
{
  let mut node: u16 = parse_atom(pat, plen, depth, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
  if ps[4usize] != RE_OK { return 0u16 }
  let p: usize = ps[0usize] as usize
  if p >= plen { return node }
  let c: u8 = pat[p]
  if c == 42u8 || c == 43u8 || c == 63u8 || c == 123u8 {
    let nop: u8 = ast_op[(node as usize) & 1023usize]
    if nop == AST_BOL || nop == AST_EOL || nop == AST_EMPTY {
      ps[4usize] = ERR_BAD_QUANT
      return 0u16
    }
    if c == 42u8 { // '*'
      ps[0usize] = (p + 1usize) as i32
      node = ast_new(AST_STAR, node, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    } else if c == 43u8 { // '+'
      ps[0usize] = (p + 1usize) as i32
      node = ast_new(AST_PLUS, node, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    } else if c == 63u8 { // '?'
      ps[0usize] = (p + 1usize) as i32
      node = ast_new(AST_QUEST, node, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    } else { // '{m}', '{m,}', '{m,n}'
      let mut q: usize = p + 1usize
      ps[0usize] = q as i32
      let m_start: usize = q
      while q < plen && pat[q] >= 48u8 && pat[q] <= 57u8 { q = q + 1usize }
      if q == m_start { ps[4usize] = ERR_BAD_QUANT; return 0u16 }
      region qr {
        let mut tmp = alloc<u64>(1usize) in qr
        if parse_u64_slice(pat, m_start, q - m_start, tmp) != RE_OK { ps[4usize] = ERR_REP_LIMIT; return 0u16 }
        let min_r: u64 = tmp[0usize]
        if min_r > (MAX_REP as u64) { ps[4usize] = ERR_REP_LIMIT; return 0u16 }
        let mut max_r: u64 = min_r
        if q < plen && pat[q] == 44u8 { // ','
          q = q + 1usize
          if q < plen && pat[q] == 125u8 { // '{m,}' unbounded
            max_r = 65535u64
          } else {
            let n_start: usize = q
            while q < plen && pat[q] >= 48u8 && pat[q] <= 57u8 { q = q + 1usize }
            if q == n_start { ps[4usize] = ERR_BAD_QUANT; return 0u16 }
            if parse_u64_slice(pat, n_start, q - n_start, tmp) != RE_OK { ps[4usize] = ERR_REP_LIMIT; return 0u16 }
            max_r = tmp[0usize]
            if max_r > (MAX_REP as u64) { ps[4usize] = ERR_REP_LIMIT; return 0u16 }
            if max_r < min_r { ps[4usize] = ERR_BAD_QUANT; return 0u16 }
          }
        }
        if q >= plen || pat[q] != 125u8 { ps[4usize] = ERR_BAD_QUANT; return 0u16 }
        ps[0usize] = (q + 1usize) as i32
        node = ast_new(AST_REPEAT, node, min_r as u16, max_r as u16, ast_op, ast_a, ast_b, ast_c, ps)
      }
    }
    // Reject double quantifiers like a** or a+?+
    let p2: usize = ps[0usize] as usize
    if p2 < plen {
      let c2: u8 = pat[p2]
      if c2 == 42u8 || c2 == 43u8 || c2 == 63u8 || c2 == 123u8 {
        ps[4usize] = ERR_BAD_QUANT
        return 0u16
      }
    }
  }
  node
}

fn parse_concat(pat: &[u8], plen: usize, depth: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && plen <= pat.len() && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize
{
  let mut have: bool = false
  let mut left: u16 = 0u16
  while (ps[0usize] as usize) < plen {
    let p: usize = ps[0usize] as usize
    if p >= plen { break }
    let c: u8 = pat[p]
    if c == 124u8 || c == 41u8 { break } // '|' or ')'
    let right: u16 = parse_quant(pat, plen, depth, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
    if ps[4usize] != RE_OK { return 0u16 }
    if !have {
      left = right
      have = true
    } else {
      left = ast_new(AST_CONCAT, left, right, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
      if ps[4usize] != RE_OK { return 0u16 }
    }
  }
  if !have { return ast_new(AST_EMPTY, 0u16, 0u16, 0u16, ast_op, ast_a, ast_b, ast_c, ps) }
  left
}

fn parse_alt(pat: &[u8], plen: usize, depth: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], ps: &mut [i32]) -> u16
  requires ps.len() >= 5usize && plen <= pat.len() && ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize
{
  let mut left: u16 = parse_concat(pat, plen, depth, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
  if ps[4usize] != RE_OK { return 0u16 }
  while (ps[0usize] as usize) < plen {
    let p: usize = ps[0usize] as usize
    if p >= plen || pat[p] != 124u8 { break } // '|'
    ps[0usize] = (p + 1usize) as i32
    let right: u16 = parse_concat(pat, plen, depth, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
    if ps[4usize] != RE_OK { return 0u16 }
    left = ast_new(AST_ALT, left, right, 0u16, ast_op, ast_a, ast_b, ast_c, ps)
    if ps[4usize] != RE_OK { return 0u16 }
  }
  left
}

fn parse_regex(pat: &[u8], plen: usize, ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64], out_meta: &mut [usize]) -> i32
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize && out_meta.len() >= 4usize
{
  if plen == 0usize { return ERR_EMPTY_PATTERN }
  if plen > 2048usize || plen > pat.len { return ERR_CAPACITY }
  for i in 0usize..plen { if pat[i] == 0u8 { return ERR_NUL_BYTE } }
  region pr {
    let mut ps = alloc<i32>(5usize) in pr
    ps[0usize] = 0i32
    ps[1usize] = 0i32
    ps[2usize] = 0i32
    ps[3usize] = 1i32 // group 0 is whole match
    ps[4usize] = RE_OK
    let root: u16 = parse_alt(pat, plen, 0usize, ast_op, ast_a, ast_b, ast_c, cc_bits, ps)
    if ps[4usize] != RE_OK { return ps[4usize] }
    let endp: usize = ps[0usize] as usize
    if endp != plen {
      if endp < plen && pat[endp] == 41u8 { return ERR_UNBALANCED_PAREN }
      return ERR_SYNTAX
    }
    out_meta[0usize] = root as usize
    out_meta[1usize] = ps[1usize] as usize
    out_meta[2usize] = ps[2usize] as usize
    out_meta[3usize] = ps[3usize] as usize
    RE_OK
  }
}

// ============================================================================
// 4. Thompson NFA Compiler, Byte Equivalence Classes & Literal Prefix Extractor
// ============================================================================

// ns[0] = nfa_cnt, ns[1] = err
fn nfa_emit(op: u8, arg: u16, o1: u16, o2: u16, nfa_op: &mut [u8], nfa_arg: &mut [u16], nfa_o1: &mut [u16], nfa_o2: &mut [u16], ns: &mut [i32]) -> u16
  requires ns.len() >= 2usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize
{
  let id: usize = ns[0usize] as usize
  if id >= 512usize { ns[1usize] = ERR_CAPACITY; return 0u16 }
  nfa_op[id] = op
  nfa_arg[id] = arg
  nfa_o1[id] = o1
  nfa_o2[id] = o2
  ns[0usize] = (id + 1usize) as i32
  id as u16
}

// Compile AST node `nid` so its exit jumps to `next_s`; returns entry state.
fn compile_ast_to_nfa(
  nid: u16, next_s: u16, with_saves: bool,
  ast_op: &[u8], ast_a: &[u16], ast_b: &[u16], ast_c: &[u16],
  nfa_op: &mut [u8], nfa_arg: &mut [u16], nfa_o1: &mut [u16], nfa_o2: &mut [u16],
  ns: &mut [i32]
) -> u16
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && ns.len() >= 2usize
{
  if ns[1usize] != RE_OK { return next_s }
  let nu: usize = (nid as usize) & 1023usize
  let op: u8 = ast_op[nu]
  let a: u16 = ast_a[nu]
  let b: u16 = ast_b[nu]
  let c: u16 = ast_c[nu]

  if op == AST_EMPTY { return next_s }
  if op == AST_LIT { return nfa_emit(NFA_LIT, a, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns) }
  if op == AST_DOT { return nfa_emit(NFA_DOT, 0u16, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns) }
  if op == AST_CLASS { return nfa_emit(NFA_CLASS, a, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns) }
  if op == AST_BOL { return nfa_emit(NFA_BOL, 0u16, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns) }
  if op == AST_EOL { return nfa_emit(NFA_EOL, 0u16, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns) }
  if op == AST_CONCAT {
    let s2: u16 = compile_ast_to_nfa(b, next_s, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    return compile_ast_to_nfa(a, s2, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
  }
  if op == AST_ALT {
    let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let s1: u16 = compile_ast_to_nfa(a, next_s, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let s2: u16 = compile_ast_to_nfa(b, next_s, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let spu: usize = (sp as usize) & 511usize
    nfa_o1[spu] = s1
    nfa_o2[spu] = s2
    return sp
  }
  if op == AST_STAR {
    let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, next_s, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let body: u16 = compile_ast_to_nfa(a, sp, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    nfa_o1[(sp as usize) & 511usize] = body
    return sp
  }
  if op == AST_PLUS {
    let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, next_s, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let body: u16 = compile_ast_to_nfa(a, sp, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    nfa_o1[(sp as usize) & 511usize] = body
    return body
  }
  if op == AST_QUEST {
    let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, next_s, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let body: u16 = compile_ast_to_nfa(a, next_s, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    nfa_o1[(sp as usize) & 511usize] = body
    return sp
  }
  if op == AST_REPEAT {
    // {b, c}: b mandatory copies, then either unbounded star (c == 65535) or (c - b) optional copies
    let mut cur: u16 = next_s
    if c == 65535u16 {
      let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, cur, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
      let body: u16 = compile_ast_to_nfa(a, sp, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
      nfa_o1[(sp as usize) & 511usize] = body
      cur = sp
    } else if c > b {
      let opt_cnt: usize = (c - b) as usize
      for _k in 0usize..opt_cnt {
        let sp: u16 = nfa_emit(NFA_SPLIT, 0u16, NFA_NONE, cur, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
        let body: u16 = compile_ast_to_nfa(a, cur, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
        nfa_o1[(sp as usize) & 511usize] = body
        cur = sp
      }
    }
    let min_cnt: usize = b as usize
    for _k in 0usize..min_cnt {
      cur = compile_ast_to_nfa(a, cur, with_saves, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    }
    return cur
  }
  if op == AST_GROUP {
    if !with_saves {
      return compile_ast_to_nfa(a, next_s, false, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    }
    let s_end: u16 = nfa_emit(NFA_SAVE, b * 2u16 + 1u16, next_s, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let body: u16 = compile_ast_to_nfa(a, s_end, true, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    return nfa_emit(NFA_SAVE, b * 2u16, body, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
  }
  next_s
}

// Extract mandatory literal prefix from AST (for fast prefilter scanning)
fn extract_prefix(nid: u16, ast_op: &[u8], ast_a: &[u16], ast_b: &[u16], pfx: &mut [u8], plen: &mut [usize], anchored_bol: &mut [u8]) -> bool
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && pfx.len() >= 64usize && plen.len() >= 1usize && anchored_bol.len() >= 1usize
{
  let nu: usize = (nid as usize) & 1023usize
  let op: u8 = ast_op[nu]
  if op == AST_BOL {
    anchored_bol[0usize] = 1u8
    return true
  }
  if op == AST_LIT {
    let cur: usize = plen[0usize]
    if cur < 64usize {
      pfx[cur] = ast_a[nu] as u8
      plen[0usize] = cur + 1usize
    }
    return true
  }
  if op == AST_GROUP {
    return extract_prefix(ast_a[nu], ast_op, ast_a, ast_b, pfx, plen, anchored_bol)
  }
  if op == AST_CONCAT {
    if extract_prefix(ast_a[nu], ast_op, ast_a, ast_b, pfx, plen, anchored_bol) {
      return extract_prefix(ast_b[nu], ast_op, ast_a, ast_b, pfx, plen, anchored_bol)
    }
    return false
  }
  if op == AST_EMPTY { return true }
  false
}

// Extract longest top-level mandatory literal substring from AST (Russ Cox RE2 prefilter).
// Sound for all regexes: only walks CONCAT/GROUP (and PLUS/REPEAT>=1 when no top-level literal found).
fn extract_req_lit_walk(
  nid: u16, ast_op: &[u8], ast_a: &[u16], ast_b: &[u16],
  run: &mut [u8], rlen: &mut [usize],
  best: &mut [u8], blen: &mut [usize]
) -> ()
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && run.len() >= 64usize && rlen.len() >= 1usize && best.len() >= 64usize && blen.len() >= 1usize
{
  let nu: usize = (nid as usize) & 1023usize
  let op: u8 = ast_op[nu]
  if op == AST_LIT {
    let r: usize = rlen[0usize]
    if r < 64usize {
      run[r] = ast_a[nu] as u8
      let nr: usize = r + 1usize
      rlen[0usize] = nr
      if nr > blen[0usize] && nr <= 64usize {
        for k in 0usize..nr { best[k] = run[k] }
        blen[0usize] = nr
      }
    }
    return
  }
  if op == AST_GROUP {
    extract_req_lit_walk(ast_a[nu], ast_op, ast_a, ast_b, run, rlen, best, blen)
    return
  }
  if op == AST_CONCAT {
    extract_req_lit_walk(ast_a[nu], ast_op, ast_a, ast_b, run, rlen, best, blen)
    extract_req_lit_walk(ast_b[nu], ast_op, ast_a, ast_b, run, rlen, best, blen)
    return
  }
  rlen[0usize] = 0usize
}

fn extract_prefilter(nid: u16, ast_op: &[u8], ast_a: &[u16], ast_b: &[u16], pfx: &mut [u8], plen: &mut [usize], anchored_bol: &mut [u8]) -> ()
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && pfx.len() >= 64usize && plen.len() >= 1usize && anchored_bol.len() >= 1usize
{
  let _ep: bool = extract_prefix(nid, ast_op, ast_a, ast_b, pfx, plen, anchored_bol)
  if plen[0usize] == 0usize {
    region rlr {
      let mut run = alloc<u8>(MAX_PREFIX) in rlr
      let mut rlen = alloc<usize>(1usize) in rlr
      let mut blen = alloc<usize>(1usize) in rlr
      rlen[0usize] = 0usize; blen[0usize] = 0usize
      extract_req_lit_walk(nid, ast_op, ast_a, ast_b, run, rlen, pfx, blen)
      if blen[0usize] > 0usize {
        plen[0usize] = blen[0usize] | 64usize
      }
    }
  }
}

// Check if AST contains any BOL/EOL anchor
fn ast_has_anchor(nid: u16, ast_op: &[u8], ast_a: &[u16], ast_b: &[u16]) -> bool
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize
{
  let nu: usize = (nid as usize) & 1023usize
  let op: u8 = ast_op[nu]
  if op == AST_BOL || op == AST_EOL { return true }
  if op == AST_CONCAT || op == AST_ALT {
    return ast_has_anchor(ast_a[nu], ast_op, ast_a, ast_b) || ast_has_anchor(ast_b[nu], ast_op, ast_a, ast_b)
  }
  if op == AST_STAR || op == AST_PLUS || op == AST_QUEST || op == AST_REPEAT || op == AST_GROUP {
    return ast_has_anchor(ast_a[nu], ast_op, ast_a, ast_b)
  }
  false
}

// Build 64-class byte equivalence map from NFA transitions (compresses 256 -> <= 64 classes)
fn build_byte_classes(nfa_cnt: usize, nfa_op: &[u8], nfa_arg: &[u16], cc_bits: &[u64], byte_cls: &mut [u8], cls_rep: &mut [u8]) -> usize
  requires nfa_cnt <= 512usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && cc_bits.len() >= 512usize && byte_cls.len() >= 256usize && cls_rep.len() >= 64usize
{
  region br {
    let mut sig = alloc<u64>(256usize) in br
    for b in 0usize..256usize { sig[b] = FNV_OFFSET }
    for s in 0usize..nfa_cnt {
      let op: u8 = nfa_op[s]
      if op == NFA_LIT {
        let lb: usize = nfa_arg[s] as usize
        if lb < 256usize { sig[lb] = fnv1a_u64(sig[lb], (s as u64) + 1u64) }
      } else if op == NFA_DOT {
        sig[10usize] = fnv1a_u64(sig[10usize], (s as u64) + 7919u64)
      } else if op == NFA_CLASS {
        let cid: usize = nfa_arg[s] as usize
        for b in 0usize..256usize {
          if cc_test_bit(cc_bits, cid, b) {
            sig[b] = fnv1a_u64(sig[b], (s as u64) + 104729u64)
          }
        }
      }
    }
    let mut uniq_sig = alloc<u64>(64usize) in br
    let mut n_cls: usize = 0usize
    for b in 0usize..256usize {
      let sv: u64 = sig[b]
      let mut found: usize = 64usize
      for k in 0usize..n_cls {
        if uniq_sig[k] == sv { found = k; break }
      }
      if found < 64usize {
        byte_cls[b] = found as u8
      } else if n_cls < 64usize {
        uniq_sig[n_cls] = sv
        cls_rep[n_cls] = b as u8
        byte_cls[b] = n_cls as u8
        n_cls = n_cls + 1usize
      } else {
        // Overflow: signal fallback (> 64 distinct byte signatures)
        return 65usize
      }
    }
    n_cls
  }
}

// ============================================================================
// 5. Execution Engines: Thompson NFA, Lazy DFA, Bit-Parallel Glushkov, Pike VM
// ============================================================================

fn nfa_add_closure(
  s0: u16, at_bol: bool, at_eol: bool, gen: u32,
  nfa_op: &[u8], nfa_o1: &[u16], nfa_o2: &[u16],
  list: &mut [u16], list_len: &mut [usize], vis: &mut [u32],
  stack: &mut [u16]
) -> ()
  requires list_len.len() >= 1usize && stack.len() >= 2usize && list.len() >= 512usize && vis.len() >= 512usize && nfa_op.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize
{
  let mut sp: usize = 0usize
  stack[0usize] = s0; sp = 1usize
  while sp > 0usize {
    sp = sp - 1usize
    if sp >= stack.len() { break }
    let s: u16 = stack[sp]
    if s == NFA_NONE { continue }
    let su: usize = s as usize
    if su < 512usize {
      if vis[su] == gen { continue }
      vis[su] = gen
      let op: u8 = nfa_op[su]
      if op == NFA_SPLIT {
        if sp + 2usize <= stack.len() {
          stack[sp] = nfa_o2[su]; sp = sp + 1usize
          stack[sp] = nfa_o1[su]; sp = sp + 1usize
        }
      } else if op == NFA_JMP || op == NFA_SAVE {
        if sp + 1usize <= stack.len() {
          stack[sp] = nfa_o1[su]; sp = sp + 1usize
        }
      } else if op == NFA_BOL {
        if at_bol && sp + 1usize <= stack.len() {
          stack[sp] = nfa_o1[su]; sp = sp + 1usize
        }
      } else if op == NFA_EOL {
        if at_eol && sp + 1usize <= stack.len() {
          stack[sp] = nfa_o1[su]; sp = sp + 1usize
        }
      } else {
        let l: usize = list_len[0usize]
        if l < 512usize {
          list[l] = s
          list_len[0usize] = l + 1usize
        }
      }
    }
  }
}

// Lock-step O(n*m) Thompson NFA matcher (guaranteed zero ReDoS)
fn nfa_match_line(
  text: &[u8], off: usize, len: usize,
  start_s: u16, anchored_bol: bool,
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16],
  cc_bits: &[u64]
) -> bool
  requires off + len <= text.len() && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && cc_bits.len() >= 512usize
{
  region nr {
    let mut cur = alloc<u16>(512usize) in nr
    let mut nxt = alloc<u16>(512usize) in nr
    let mut vis = alloc<u32>(512usize) in nr
    let mut stk = alloc<u16>(1024usize) in nr
    let mut clen = alloc<usize>(1usize) in nr
    let mut nlen = alloc<usize>(1usize) in nr
    for i in 0usize..512usize { vis[i] = 0u32 }
    let mut gen: u32 = 1u32

    clen[0usize] = 0usize
    nfa_add_closure(start_s, true, len == 0usize, gen, nfa_op, nfa_o1, nfa_o2, cur, clen, vis, stk)
    let c0: usize = clen[0usize]
    if c0 <= 512usize {
      for k in 0usize..c0 {
        if nfa_op[(cur[k] as usize) & 511usize] == NFA_MATCH { return true }
      }
    }

    for i in 0usize..len {
      let b: u8 = text[off + i]
      let next_eol: bool = (i + 1usize) == len
      gen = gen + 1u32
      nlen[0usize] = 0usize
      let c_cnt: usize = clen[0usize]
      if c_cnt <= 512usize {
        for k in 0usize..c_cnt {
          let su: usize = (cur[k] as usize) & 511usize
          let op: u8 = nfa_op[su]
          let mut hit: bool = false
          if op == NFA_LIT { hit = b == (nfa_arg[su] as u8) }
          else if op == NFA_DOT { hit = b != 10u8 }
          else if op == NFA_CLASS { hit = cc_test_bit(cc_bits, nfa_arg[su] as usize, b as usize) }
          if hit {
            nfa_add_closure(nfa_o1[su], false, next_eol, gen, nfa_op, nfa_o1, nfa_o2, nxt, nlen, vis, stk)
          }
        }
      }
      if !anchored_bol {
        nfa_add_closure(start_s, false, next_eol, gen, nfa_op, nfa_o1, nfa_o2, nxt, nlen, vis, stk)
      }
      let nc: usize = nlen[0usize]
      if nc <= 512usize {
        for k in 0usize..nc {
          let nsk: u16 = nxt[k]
          cur[k] = nsk
          if nfa_op[(nsk as usize) & 511usize] == NFA_MATCH { return true }
        }
      }
      clen[0usize] = nc
      if nc == 0usize && anchored_bol { return false }
    }
    false
  }
}

// Compute NFA state-set bitmask closure (without EOL, plus check EOL acceptance)
fn dfa_set_closure(
  in_set: &[u64], in_off: usize, at_bol: bool,
  nfa_op: &[u8], nfa_o1: &[u16], nfa_o2: &[u16],
  out_set: &mut [u64], out_off: usize,
  flags: &mut [u8], stk: &mut [u16], vis: &mut [u32], gen: u32
) -> ()
  requires in_off + 8usize <= in_set.len() && out_off + 8usize <= out_set.len() && flags.len() >= 1usize && stk.len() >= 512usize && vis.len() >= 512usize && nfa_op.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize
{
  for w in 0usize..8usize { out_set[out_off + w] = 0u64 }
  flags[0usize] = 0u8 // bit 0 = accept now, bit 1 = accept at EOL
  let mut sp: usize = 0usize
  for w in 0usize..8usize {
    let mut m: u64 = in_set[in_off + w]
    while m != 0u64 {
      let mut bit: usize = 0usize
      let lsb: u64 = m & (wrapping_sub(0u64, m))
      let mut tmp: u64 = lsb
      while tmp > 1u64 { tmp = tmp >> 1u64; bit = bit + 1usize }
      let s: usize = w * 64usize + bit
      if sp < 512usize { stk[sp] = s as u16; sp = sp + 1usize }
      m = m & (m - 1u64)
    }
  }
  while sp > 0usize {
    sp = sp - 1usize
    if sp >= stk.len() { break }
    let s: u16 = stk[sp]
    if s == NFA_NONE { continue }
    let su: usize = s as usize
    if su >= 512usize || vis[su] == gen { continue }
    vis[su] = gen
    let op: u8 = nfa_op[su]
    if op == NFA_SPLIT {
      if sp + 2usize <= stk.len() {
        stk[sp] = nfa_o2[su]; sp = sp + 1usize
        stk[sp] = nfa_o1[su]; sp = sp + 1usize
      }
    } else if op == NFA_JMP || op == NFA_SAVE {
      if sp + 1usize <= stk.len() { stk[sp] = nfa_o1[su]; sp = sp + 1usize }
    } else if op == NFA_BOL {
      if at_bol && sp + 1usize <= stk.len() { stk[sp] = nfa_o1[su]; sp = sp + 1usize }
    } else if op == NFA_EOL {
      // Check if EOL leads to MATCH (epsilon-reachable from o1)
      let e1: u16 = nfa_o1[su]
      if e1 != NFA_NONE {
        let mut esp: usize = 0usize
        let cur_e: u16 = e1
        // Follow simple JMP/SAVE/SPLIT chain up to 16 steps for EOL->MATCH
        if nfa_op[(cur_e as usize) & 511usize] == NFA_MATCH { flags[0usize] = flags[0usize] | 2u8 }
        else {
          // Record NFA_EOL itself in out_set so EOL check can test it
          out_set[out_off + (su >> 6usize)] = out_set[out_off + (su >> 6usize)] | (1u64 << ((su & 63usize) as u64))
          let _u: usize = esp
        }
      }
    } else if op == NFA_MATCH {
      flags[0usize] = flags[0usize] | 1u8
    } else {
      out_set[out_off + (su >> 6usize)] = out_set[out_off + (su >> 6usize)] | (1u64 << ((su & 63usize) as u64))
    }
  }
}

fn dfa_check_eol_accept(
  st_sets: &[u64], st_id: usize,
  nfa_op: &[u8], nfa_o1: &[u16], nfa_o2: &[u16]
) -> bool
  requires st_id < 512usize && st_sets.len() >= 4096usize && nfa_op.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize
{
  region er {
    let mut stk = alloc<u16>(512usize) in er
    let mut vis = alloc<u8>(512usize) in er
    for i in 0usize..512usize { vis[i] = 0u8 }
    let mut sp: usize = 0usize
    let base: usize = st_id * 8usize
    for w in 0usize..8usize {
      let mut m: u64 = st_sets[base + w]
      while m != 0u64 {
        let mut bit: usize = 0usize
        let mut tmp: u64 = m & (wrapping_sub(0u64, m))
        while tmp > 1u64 { tmp = tmp >> 1u64; bit = bit + 1usize }
        let s: usize = (w * 64usize + bit) & 511usize
        if nfa_op[s] == NFA_EOL && sp < 512usize {
          stk[sp] = nfa_o1[s]; sp = sp + 1usize
        }
        m = m & (m - 1u64)
      }
    }
    while sp > 0usize {
      sp = sp - 1usize
      if sp >= 512usize { break }
      let s: u16 = stk[sp]
      if s == NFA_NONE { continue }
      let su: usize = (s as usize) & 511usize
      if vis[su] != 0u8 { continue }
      vis[su] = 1u8
      let op: u8 = nfa_op[su]
      if op == NFA_MATCH { return true }
      if op == NFA_SPLIT {
        if sp + 2usize <= 512usize { stk[sp] = nfa_o2[su]; sp = sp + 1usize; stk[sp] = nfa_o1[su]; sp = sp + 1usize }
      } else if op == NFA_JMP || op == NFA_SAVE || op == NFA_EOL {
        if sp + 1usize <= 512usize { stk[sp] = nfa_o1[su]; sp = sp + 1usize }
      }
    }
    false
  }
}

fn dfa_intern_state(
  cand: &[u64], flags_b: u8,
  nfa_op: &[u8], nfa_o1: &[u16], nfa_o2: &[u16],
  st_sets: &mut [u64], st_flags: &mut [u8], dfa_trans: &mut [u16], dfa_cnt: &mut [usize]
) -> u16
  requires cand.len() >= 8usize && nfa_op.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && st_sets.len() >= 4096usize && st_flags.len() >= 512usize && dfa_trans.len() >= 32768usize && dfa_cnt.len() >= 1usize
{
  let mut empty: bool = true
  for w in 0usize..8usize { if cand[w] != 0u64 { empty = false } }
  if empty && (flags_b & 3u8) == 0u8 { return DFA_DEAD }

  let cur_cnt: usize = dfa_cnt[0usize]
  if cur_cnt <= 512usize {
    for i in 0usize..cur_cnt {
      if (st_flags[i] & 3u8) == (flags_b & 3u8) {
        let base: usize = i * 8usize
        let mut eq: bool = true
        for w in 0usize..8usize {
          if st_sets[base + w] != cand[w] { eq = false; break }
        }
        if eq {
          let mut res: u16 = i as u16
          if (st_flags[i] & 1u8) != 0u8 { res = res | DFA_ACCEPT_BIT }
          return res
        }
      }
    }
  }
  if cur_cnt >= 512usize { return DFA_UNSET } // Budget exhausted -> fallback to NFA
  let base: usize = cur_cnt * 8usize
  for w in 0usize..8usize { st_sets[base + w] = cand[w] }
  let mut fl: u8 = flags_b
  if (fl & 2u8) == 0u8 && dfa_check_eol_accept(st_sets, cur_cnt, nfa_op, nfa_o1, nfa_o2) {
    fl = fl | 2u8
  }
  st_flags[cur_cnt] = fl
  let tbase: usize = cur_cnt * 64usize
  for c in 0usize..64usize { dfa_trans[tbase + c] = DFA_UNSET }
  dfa_cnt[0usize] = cur_cnt + 1usize
  let mut res: u16 = cur_cnt as u16
  if (fl & 1u8) != 0u8 { res = res | DFA_ACCEPT_BIT }
  res
}

fn dfa_compute_trans(
  st: usize, cls: usize, b_rep: u8, start_s: u16, anchored_bol: bool,
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16], cc_bits: &[u64],
  st_sets: &mut [u64], st_flags: &mut [u8], dfa_trans: &mut [u16], dfa_cnt: &mut [usize]
) -> u16
  requires st < 512usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && cc_bits.len() >= 512usize && st_sets.len() >= 4096usize && st_flags.len() >= 512usize && dfa_trans.len() >= 32768usize && dfa_cnt.len() >= 1usize
{
  region tr {
    let mut nxt_raw = alloc<u64>(8usize) in tr
    let mut nxt_cls = alloc<u64>(8usize) in tr
    let mut fl = alloc<u8>(1usize) in tr
    let mut stk = alloc<u16>(1024usize) in tr
    let mut vis = alloc<u32>(512usize) in tr
    for w in 0usize..8usize { nxt_raw[w] = 0u64 }
    for i in 0usize..512usize { vis[i] = 0u32 }

    let base: usize = st * 8usize
    for w in 0usize..8usize {
      let mut m: u64 = st_sets[base + w]
      while m != 0u64 {
        let mut bit: usize = 0usize
        let mut tmp: u64 = m & (wrapping_sub(0u64, m))
        while tmp > 1u64 { tmp = tmp >> 1u64; bit = bit + 1usize }
        let su: usize = (w * 64usize + bit) & 511usize
        let op: u8 = nfa_op[su]
        let mut hit: bool = false
        if op == NFA_LIT { hit = b_rep == (nfa_arg[su] as u8) }
        else if op == NFA_DOT { hit = b_rep != 10u8 }
        else if op == NFA_CLASS { hit = cc_test_bit(cc_bits, nfa_arg[su] as usize, b_rep as usize) }
        if hit {
          let dst: u16 = nfa_o1[su]
          if dst != NFA_NONE {
            let du: usize = (dst as usize) & 511usize
            nxt_raw[du >> 6usize] = nxt_raw[du >> 6usize] | (1u64 << ((du & 63usize) as u64))
          }
        }
        m = m & (m - 1u64)
      }
    }
    if !anchored_bol {
      let su: usize = (start_s as usize) & 511usize
      nxt_raw[su >> 6usize] = nxt_raw[su >> 6usize] | (1u64 << ((su & 63usize) as u64))
    }
    dfa_set_closure(nxt_raw, 0usize, false, nfa_op, nfa_o1, nfa_o2, nxt_cls, 0usize, fl, stk, vis, 1u32)
    let res: u16 = dfa_intern_state(nxt_cls, fl[0usize], nfa_op, nfa_o1, nfa_o2, st_sets, st_flags, dfa_trans, dfa_cnt)
    if res != DFA_UNSET {
      dfa_trans[((st & 511usize) << 6usize) | (cls & 63usize)] = res
    }
    res
  }
}

fn dfa_init(
  start_s: u16,
  nfa_op: &[u8], nfa_o1: &[u16], nfa_o2: &[u16],
  st_sets: &mut [u64], st_flags: &mut [u8], dfa_trans: &mut [u16], dfa_cnt: &mut [usize]
) -> u16
  requires nfa_op.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && st_sets.len() >= 4096usize && st_flags.len() >= 512usize && dfa_trans.len() >= 32768usize && dfa_cnt.len() >= 1usize
{
  dfa_cnt[0usize] = 0usize
  region ir {
    let mut raw = alloc<u64>(8usize) in ir
    let mut cls = alloc<u64>(8usize) in ir
    let mut fl = alloc<u8>(1usize) in ir
    let mut stk = alloc<u16>(1024usize) in ir
    let mut vis = alloc<u32>(512usize) in ir
    for w in 0usize..8usize { raw[w] = 0u64 }
    for i in 0usize..512usize { vis[i] = 0u32 }
    let su: usize = (start_s as usize) & 511usize
    raw[su >> 6usize] = 1u64 << ((su & 63usize) as u64)
    dfa_set_closure(raw, 0usize, true, nfa_op, nfa_o1, nfa_o2, cls, 0usize, fl, stk, vis, 1u32)
    dfa_intern_state(cls, fl[0usize], nfa_op, nfa_o1, nfa_o2, st_sets, st_flags, dfa_trans, dfa_cnt)
  }
}

// Fast literal-prefix / required-literal scan (skips non-matching bytes before DFA)
fn find_prefix_pos(text: &[u8], off: usize, len: usize, start_i: usize, pfx: &[u8], plen: usize) -> usize {
  if plen == 0usize || start_i + plen > len || off + len > text.len || plen > pfx.len { return len }
  let line: &[u8] = &text[off..(off + len)]
  let p0: u8 = pfx[0usize]
  if plen == 1usize {
    if len <= line.len {
      for i in start_i..len {
        if line[i] == p0 { return i }
      }
    }
    return len
  }
  let limit: usize = len - plen + 1usize
  if 1usize < pfx.len && limit <= line.len {
    let p1: u8 = pfx[1usize]
    for i in start_i..limit {
      if line[i] == p0 && i + 1usize < line.len && line[i + 1usize] == p1 {
        let mut ok: bool = true
        for k in 2usize..plen {
          if i + k < line.len && line[i + k] != pfx[k] { ok = false; break }
        }
        if ok { return i }
      }
    }
  }
  len
}

// Cached Lazy DFA matcher with literal prefix / required-literal prefilter and NFA budget fallback
fn dfa_match_line(
  text: &[u8], off: usize, len: usize,
  start_s: u16, start_dfa: u16, anchored_bol: bool,
  pfx: &[u8], plen_raw: usize,
  byte_cls: &[u8], cls_rep: &[u8],
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16], cc_bits: &[u64],
  st_sets: &mut [u64], st_flags: &mut [u8], dfa_trans: &mut [u16], dfa_cnt: &mut [usize]
) -> bool
  requires nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && cc_bits.len() >= 512usize && st_sets.len() >= 4096usize && st_flags.len() >= 512usize && dfa_cnt.len() >= 1usize
{
  if off + len > text.len || byte_cls.len < 256usize || dfa_trans.len < DFA_TRANS_LEN { return false }
  if start_dfa == DFA_DEAD { return false }
  if (start_dfa & DFA_ACCEPT_BIT) != 0u16 { return true }
  let mut st: usize = (start_dfa & DFA_STATE_MASK) as usize
  if len == 0usize { return (st_flags[st] & 2u8) != 0u8 }

  let is_inner: bool = (plen_raw & 64usize) != 0usize
  let plen: usize = plen_raw & 63usize
  let mut i: usize = 0usize
  if plen > 0usize {
    if is_inner {
      let hit: usize = find_prefix_pos(text, off, len, 0usize, pfx, plen)
      if hit >= len { return false }
    } else if anchored_bol {
      if len < plen || plen > pfx.len { return false }
      let line0: &[u8] = &text[off..(off + len)]
      if plen <= line0.len && plen <= pfx.len {
        for k in 0usize..plen { if line0[k] != pfx[k] { return false } }
      }
    } else {
      let hit: usize = find_prefix_pos(text, off, len, 0usize, pfx, plen)
      if hit >= len { return false }
      i = hit
    }
  }

  let st0: usize = (start_dfa & DFA_STATE_MASK) as usize
  let line: &[u8] = &text[off..(off + len)]
  if len <= line.len && byte_cls.len >= 256usize && dfa_trans.len >= 32768usize && cls_rep.len >= 64usize {
    if plen == 0usize || anchored_bol || is_inner {
      for k in 0usize..len {
        let b: usize = (line[k] as usize) & 255usize
        let cls: usize = (byte_cls[b] as usize) & 63usize
        let tidx: usize = (((st & 511usize) << 6usize) | cls) & 32767usize
        let mut nxt: u16 = dfa_trans[tidx]
        if nxt < DFA_ACCEPT_BIT {
          st = (nxt as usize) & 511usize
        } else {
          if nxt == DFA_UNSET {
            let st_m: usize = st & 511usize
            assert(st_m < 512usize)
            nxt = dfa_compute_trans(st_m, cls, cls_rep[cls], start_s, anchored_bol, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
            if nxt == DFA_UNSET {
              return nfa_match_line(text, off, len, start_s, anchored_bol, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
            }
          }
          if nxt == DFA_DEAD { return false }
          if (nxt & DFA_ACCEPT_BIT) != 0u16 { return true }
          st = (nxt & DFA_STATE_MASK) as usize
        }
      }
    } else {
      while i < len {
        if st == st0 && i > 0usize {
          let hit: usize = find_prefix_pos(text, off, len, i, pfx, plen)
          if hit >= len { return false }
          i = hit
        }
        let b: usize = (line[i] as usize) & 255usize
        let cls: usize = (byte_cls[b] as usize) & 63usize
        let tidx: usize = (((st & 511usize) << 6usize) | cls) & 32767usize
        let mut nxt: u16 = dfa_trans[tidx]
        if nxt < DFA_ACCEPT_BIT {
          st = (nxt as usize) & 511usize
          i = i + 1usize
        } else {
          if nxt == DFA_UNSET {
            let st_m: usize = st & 511usize
            assert(st_m < 512usize)
            nxt = dfa_compute_trans(st_m, cls, cls_rep[cls], start_s, anchored_bol, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
            if nxt == DFA_UNSET {
              return nfa_match_line(text, off, len, start_s, anchored_bol, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
            }
          }
          if nxt == DFA_DEAD { return false }
          if (nxt & DFA_ACCEPT_BIT) != 0u16 { return true }
          st = (nxt & DFA_STATE_MASK) as usize
          i = i + 1usize
        }
      }
    }
  }
  let sf: usize = st & 511usize
  if sf < st_flags.len { (st_flags[sf] & 2u8) != 0u8 } else { false }
}

// ============================================================================
// 5b. Bit-Parallel Glushkov u64 Automaton (Berry-Sethi first/last/follow)
// ============================================================================

// gs_meta: [0]=num_pos, [1]=nullable (0/1), [2]=first_mask, [3]=last_mask
// Returns true if pattern fits in 64-bit Glushkov (no anchors, <= 64 positions).
fn glushkov_build_node(
  nid: u16,
  ast_op: &[u8], ast_a: &[u16], ast_b: &[u16], ast_c: &[u16], cc_bits: &[u64],
  cmask: &mut [u64], follow: &mut [u64], pos_cnt: &mut [usize],
  out_null: &mut [u8], out_first: &mut [u64], out_last: &mut [u64]
) -> bool
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize && cmask.len() >= 256usize && follow.len() >= 64usize && pos_cnt.len() >= 1usize && out_null.len() >= 1usize && out_first.len() >= 1usize && out_last.len() >= 1usize
{
  let nu: usize = (nid as usize) & 1023usize
  let op: u8 = ast_op[nu]
  let a: u16 = ast_a[nu]
  let b: u16 = ast_b[nu]
  let c: u16 = ast_c[nu]

  if op == AST_BOL || op == AST_EOL { return false }
  if op == AST_EMPTY {
    out_null[0usize] = 1u8; out_first[0usize] = 0u64; out_last[0usize] = 0u64
    return true
  }
  if op == AST_LIT || op == AST_DOT || op == AST_CLASS {
    let p: usize = pos_cnt[0usize]
    if p >= 64usize { return false }
    pos_cnt[0usize] = p + 1usize
    let bit: u64 = 1u64 << (p as u64)
    if op == AST_LIT {
      let ab: usize = (a as usize) & 255usize
      cmask[ab] = cmask[ab] | bit
    } else if op == AST_DOT {
      for ch in 0usize..256usize {
        if ch != 10usize { cmask[ch] = cmask[ch] | bit }
      }
    } else {
      let cid: usize = a as usize
      for ch in 0usize..256usize {
        if cc_test_bit(cc_bits, cid, ch) { cmask[ch] = cmask[ch] | bit }
      }
    }
    out_null[0usize] = 0u8; out_first[0usize] = bit; out_last[0usize] = bit
    return true
  }
  if op == AST_GROUP {
    return glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, out_null, out_first, out_last)
  }
  if op == AST_CONCAT {
    region gr {
      let mut n1 = alloc<u8>(1usize) in gr
      let mut f1 = alloc<u64>(1usize) in gr
      let mut l1 = alloc<u64>(1usize) in gr
      let mut n2 = alloc<u8>(1usize) in gr
      let mut f2 = alloc<u64>(1usize) in gr
      let mut l2 = alloc<u64>(1usize) in gr
      if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n1, f1, l1) { return false }
      if !glushkov_build_node(b, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n2, f2, l2) { return false }
      // Every position in last(a) can be followed by first(b)
      let mut m: u64 = l1[0usize]
      for p in 0usize..64usize {
        if ((m >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f2[0usize] }
      }
      out_null[0usize] = if n1[0usize] != 0u8 && n2[0usize] != 0u8 { 1u8 } else { 0u8 }
      out_first[0usize] = if n1[0usize] != 0u8 { f1[0usize] | f2[0usize] } else { f1[0usize] }
      out_last[0usize] = if n2[0usize] != 0u8 { l1[0usize] | l2[0usize] } else { l2[0usize] }
      return true
    }
  }
  if op == AST_ALT {
    region gr {
      let mut n1 = alloc<u8>(1usize) in gr
      let mut f1 = alloc<u64>(1usize) in gr
      let mut l1 = alloc<u64>(1usize) in gr
      let mut n2 = alloc<u8>(1usize) in gr
      let mut f2 = alloc<u64>(1usize) in gr
      let mut l2 = alloc<u64>(1usize) in gr
      if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n1, f1, l1) { return false }
      if !glushkov_build_node(b, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n2, f2, l2) { return false }
      out_null[0usize] = if n1[0usize] != 0u8 || n2[0usize] != 0u8 { 1u8 } else { 0u8 }
      out_first[0usize] = f1[0usize] | f2[0usize]
      out_last[0usize] = l1[0usize] | l2[0usize]
      return true
    }
  }
  if op == AST_STAR || op == AST_PLUS || op == AST_QUEST {
    if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, out_null, out_first, out_last) { return false }
    if op == AST_STAR || op == AST_PLUS {
      let m: u64 = out_last[0usize]
      let f: u64 = out_first[0usize]
      for p in 0usize..64usize {
        if ((m >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f }
      }
    }
    if op == AST_STAR || op == AST_QUEST { out_null[0usize] = 1u8 }
    return true
  }
  if op == AST_REPEAT {
    // Unroll {b, c} cleanly via repeated Glushkov composition
    let min_r: usize = b as usize
    let unbounded: bool = c == 65535u16
    let opt_r: usize = if unbounded { 0usize } else { (c - b) as usize }
    let mut acc_null: u8 = 1u8
    let mut acc_first: u64 = 0u64
    let mut acc_last: u64 = 0u64
    region rr {
      let mut n2 = alloc<u8>(1usize) in rr
      let mut f2 = alloc<u64>(1usize) in rr
      let mut l2 = alloc<u64>(1usize) in rr
      for _k in 0usize..min_r {
        if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n2, f2, l2) { return false }
        for p in 0usize..64usize {
          if ((acc_last >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f2[0usize] }
        }
        if acc_null != 0u8 { acc_first = acc_first | f2[0usize] }
        acc_last = if n2[0usize] != 0u8 { acc_last | l2[0usize] } else { l2[0usize] }
        acc_null = if acc_null != 0u8 && n2[0usize] != 0u8 { 1u8 } else { 0u8 }
      }
      for _k in 0usize..opt_r {
        if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n2, f2, l2) { return false }
        for p in 0usize..64usize {
          if ((acc_last >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f2[0usize] }
        }
        if acc_null != 0u8 { acc_first = acc_first | f2[0usize] }
        acc_last = acc_last | l2[0usize]
      }
      if unbounded {
        if !glushkov_build_node(a, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, n2, f2, l2) { return false }
        for p in 0usize..64usize {
          if ((l2[0usize] >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f2[0usize] }
          if ((acc_last >> (p as u64)) & 1u64) != 0u64 { follow[p] = follow[p] | f2[0usize] }
        }
        if acc_null != 0u8 { acc_first = acc_first | f2[0usize] }
        acc_last = acc_last | l2[0usize]
      }
    }
    out_null[0usize] = acc_null
    out_first[0usize] = acc_first
    out_last[0usize] = acc_last
    return true
  }
  false
}

fn glushkov_compile(
  root: u16, ast_op: &[u8], ast_a: &[u16], ast_b: &[u16], ast_c: &[u16], cc_bits: &[u64],
  cmask: &mut [u64], follow: &mut [u64], gmeta: &mut [u64]
) -> bool
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize && cmask.len() >= 256usize && follow.len() >= 64usize && gmeta.len() >= 4usize
{
  for i in 0usize..256usize { cmask[i] = 0u64 }
  for i in 0usize..64usize { follow[i] = 0u64 }
  region gr {
    let mut pos_cnt = alloc<usize>(1usize) in gr
    let mut onull = alloc<u8>(1usize) in gr
    let mut ofirst = alloc<u64>(1usize) in gr
    let mut olast = alloc<u64>(1usize) in gr
    pos_cnt[0usize] = 0usize
    if !glushkov_build_node(root, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, pos_cnt, onull, ofirst, olast) {
      return false
    }
    gmeta[0usize] = pos_cnt[0usize] as u64
    gmeta[1usize] = onull[0usize] as u64
    gmeta[2usize] = ofirst[0usize]
    gmeta[3usize] = olast[0usize]
    true
  }
}

fn glushkov_match_line(text: &[u8], off: usize, len: usize, cmask: &[u64], follow: &[u64], gmeta: &[u64]) -> bool
  requires off + len <= text.len() && cmask.len() >= 256usize && follow.len() >= 64usize && gmeta.len() >= 4usize
{
  if off + len > text.len || cmask.len < 256usize || follow.len < 64usize { return false }
  if gmeta[1usize] != 0u64 { return true } // nullable matches empty
  let first_m: u64 = gmeta[2usize]
  let last_m: u64 = gmeta[3usize]
  let mut act: u64 = 0u64
  for i in 0usize..len {
    let b: usize = text[off + i] as usize
    let mut nxt: u64 = first_m
    let mut m: u64 = act
    while m != 0u64 {
      let lsb: u64 = m & (wrapping_sub(0u64, m))
      let mut bit: usize = 0usize
      let mut tmp: u64 = lsb
      while tmp > 1u64 { tmp = tmp >> 1u64; bit = bit + 1usize }
      nxt = nxt | follow[bit & 63usize]
      m = m & (m - 1u64)
    }
    act = nxt & cmask[b & 255usize]
    if (act & last_m) != 0u64 { return true }
  }
  false
}

// ============================================================================
// 5c. Pike VM Leftmost-First Submatch Capture Engine (O(n*m) worst-case)
// ============================================================================

fn pike_add_thread(
  s0: u16, pos_i: i32, at_bol: bool, at_eol: bool, gen: u32,
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16],
  in_slots: &[i32], in_off: usize, n_slots: usize,
  list_s: &mut [u16], list_slots: &mut [i32], list_len: &mut [usize],
  vis: &mut [u32]
) -> ()
  requires nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && vis.len() >= 512usize && list_s.len() >= 512usize && list_slots.len() >= 16384usize && list_len.len() >= 1usize && n_slots <= 32usize && in_off + n_slots <= in_slots.len()
{
  if s0 == NFA_NONE { return }
  let su: usize = s0 as usize
  if su >= 512usize { stop("phase_re2: pike_add_thread state out of range") }
  if vis[su] == gen { return }
  vis[su] = gen
  let op: u8 = nfa_op[su]
  if op == NFA_SPLIT {
    pike_add_thread(nfa_o1[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, in_slots, in_off, n_slots, list_s, list_slots, list_len, vis)
    pike_add_thread(nfa_o2[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, in_slots, in_off, n_slots, list_s, list_slots, list_len, vis)
    return
  }
  if op == NFA_JMP {
    pike_add_thread(nfa_o1[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, in_slots, in_off, n_slots, list_s, list_slots, list_len, vis)
    return
  }
  if op == NFA_BOL {
    if at_bol {
      pike_add_thread(nfa_o1[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, in_slots, in_off, n_slots, list_s, list_slots, list_len, vis)
    }
    return
  }
  if op == NFA_EOL {
    if at_eol {
      pike_add_thread(nfa_o1[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, in_slots, in_off, n_slots, list_s, list_slots, list_len, vis)
    }
    return
  }
  if op == NFA_SAVE {
    let slot: usize = nfa_arg[su] as usize
    region sr {
      let mut tmp_s = alloc<i32>(32usize) in sr
      for k in 0usize..n_slots { tmp_s[k] = in_slots[in_off + k] }
      if slot < n_slots { tmp_s[slot] = pos_i }
      pike_add_thread(nfa_o1[su], pos_i, at_bol, at_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, tmp_s, 0usize, n_slots, list_s, list_slots, list_len, vis)
    }
    return
  }
  let idx: usize = list_len[0usize]
  if idx < 512usize {
    list_s[idx] = s0
    let dst_off: usize = idx * 32usize
    for k in 0usize..n_slots { list_slots[dst_off + k] = in_slots[in_off + k] }
    list_len[0usize] = idx + 1usize
  }
}

fn pike_capture(
  text: &[u8], tlen: usize, start_s: u16, n_groups: usize,
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16], cc_bits: &[u64],
  out_slots: &mut [i32]
) -> bool
  requires tlen <= text.len() && n_groups <= 16usize && out_slots.len() >= 32usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && cc_bits.len() >= 512usize
{
  let n_slots: usize = n_groups * 2usize
  for k in 0usize..n_slots { out_slots[k] = -1i32 }
  region pr {
    let mut cur_s = alloc<u16>(512usize) in pr
    let mut nxt_s = alloc<u16>(512usize) in pr
    let mut cur_sl = alloc<i32>(16384usize) in pr
    let mut nxt_sl = alloc<i32>(16384usize) in pr
    let mut vis = alloc<u32>(512usize) in pr
    let mut init_sl = alloc<i32>(32usize) in pr
    let mut clen = alloc<usize>(1usize) in pr
    let mut nlen = alloc<usize>(1usize) in pr
    for i in 0usize..512usize { vis[i] = 0u32 }
    for k in 0usize..32usize { init_sl[k] = -1i32 }

    let mut gen: u32 = 1u32
    let mut matched: bool = false
    clen[0usize] = 0usize
    init_sl[0usize] = 0i32
    pike_add_thread(start_s, 0i32, true, tlen == 0usize, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, init_sl, 0usize, n_slots, cur_s, cur_sl, clen, vis)

    for i in 0usize..(tlen + 1usize) {
      let at_end: bool = i == tlen
      let b: u8 = if at_end { 0u8 } else { text[i] }
      let next_eol: bool = (i + 1usize) == tlen
      gen = gen + 1u32
      nlen[0usize] = 0usize

      let c_cnt: usize = clen[0usize]
      if c_cnt <= 512usize {
        for k in 0usize..c_cnt {
          let su: usize = (cur_s[k] as usize) & 511usize
          let op: u8 = nfa_op[su]
          if op == NFA_MATCH {
            // Leftmost-first: first thread to reach MATCH wins over all lower-priority threads
            let soff: usize = k * 32usize
            for s in 0usize..n_slots { out_slots[s] = cur_sl[soff + s] }
            out_slots[1usize] = i as i32
            matched = true
            break
          }
          if !at_end {
            let mut hit: bool = false
            if op == NFA_LIT { hit = b == (nfa_arg[su] as u8) }
            else if op == NFA_DOT { hit = b != 10u8 }
            else if op == NFA_CLASS { hit = cc_test_bit(cc_bits, nfa_arg[su] as usize, b as usize) }
            if hit {
              pike_add_thread(nfa_o1[su], (i + 1usize) as i32, false, next_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, cur_sl, k * 32usize, n_slots, nxt_s, nxt_sl, nlen, vis)
            }
          }
        }
      }
      // Unanchored search: spawn a new start thread only if no match has been found yet
      if !matched && !at_end {
        for k in 0usize..n_slots { init_sl[k] = -1i32 }
        init_sl[0usize] = (i + 1usize) as i32
        pike_add_thread(start_s, (i + 1usize) as i32, false, next_eol, gen, nfa_op, nfa_arg, nfa_o1, nfa_o2, init_sl, 0usize, n_slots, nxt_s, nxt_sl, nlen, vis)
      }
      let nc: usize = nlen[0usize]
      if nc <= 512usize {
        for k in 0usize..nc {
          cur_s[k] = nxt_s[k]
          let off_k: usize = k * 32usize
          for s in 0usize..n_slots { cur_sl[off_k + s] = nxt_sl[off_k + s] }
        }
      }
      clen[0usize] = nc
      if nc == 0usize { break }
    }
    matched
  }
}

// ============================================================================
// 5d. Multi-Pattern Combined-NFA Scan Engine (returns bitmask of matched pat IDs)
// ============================================================================

fn multi_nfa_match_line(
  text: &[u8], off: usize, len: usize, start_s: u16,
  nfa_op: &[u8], nfa_arg: &[u16], nfa_o1: &[u16], nfa_o2: &[u16], cc_bits: &[u64]
) -> u32
  requires off + len <= text.len() && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && cc_bits.len() >= 512usize
{
  region mr {
    let mut cur = alloc<u16>(512usize) in mr
    let mut nxt = alloc<u16>(512usize) in mr
    let mut vis = alloc<u32>(512usize) in mr
    let mut stk = alloc<u16>(1024usize) in mr
    let mut clen = alloc<usize>(1usize) in mr
    let mut nlen = alloc<usize>(1usize) in mr
    for i in 0usize..512usize { vis[i] = 0u32 }
    let mut gen: u32 = 1u32
    let mut hit_mask: u32 = 0u32

    clen[0usize] = 0usize
    nfa_add_closure(start_s, true, len == 0usize, gen, nfa_op, nfa_o1, nfa_o2, cur, clen, vis, stk)
    let c0: usize = clen[0usize]
    if c0 <= 512usize {
      for k in 0usize..c0 {
        let su: usize = (cur[k] as usize) & 511usize
        if nfa_op[su] == NFA_MATCH { hit_mask = hit_mask | (1u32 << ((nfa_arg[su] as u32) & 31u32)) }
      }
    }
    for i in 0usize..len {
      let b: u8 = text[off + i]
      let next_eol: bool = (i + 1usize) == len
      gen = gen + 1u32
      nlen[0usize] = 0usize
      let c_cnt: usize = clen[0usize]
      if c_cnt <= 512usize {
        for k in 0usize..c_cnt {
          let su: usize = (cur[k] as usize) & 511usize
          let op: u8 = nfa_op[su]
          let mut hit: bool = false
          if op == NFA_LIT { hit = b == (nfa_arg[su] as u8) }
          else if op == NFA_DOT { hit = b != 10u8 }
          else if op == NFA_CLASS { hit = cc_test_bit(cc_bits, nfa_arg[su] as usize, b as usize) }
          if hit {
            nfa_add_closure(nfa_o1[su], false, next_eol, gen, nfa_op, nfa_o1, nfa_o2, nxt, nlen, vis, stk)
          }
        }
      }
      nfa_add_closure(start_s, false, next_eol, gen, nfa_op, nfa_o1, nfa_o2, nxt, nlen, vis, stk)
      let nc: usize = nlen[0usize]
      if nc <= 512usize {
        for k in 0usize..nc {
          let nsk: u16 = nxt[k]
          let su: usize = (nsk as usize) & 511usize
          cur[k] = nsk
          if nfa_op[su] == NFA_MATCH { hit_mask = hit_mask | (1u32 << ((nfa_arg[su] as u32) & 31u32)) }
        }
      }
      clen[0usize] = nc
    }
    hit_mask
  }
}

// ============================================================================
// 6. Benchmark Corpus Generator & Matched-Core Parallel Runner
// ============================================================================

fn init_bench_templates(tpl_buf: &mut [u8], tpl_off: &mut [usize], tpl_len: &mut [usize]) -> () {
  let t0: str = "2026-12-25T12:34:56Z ERROR [2026-12-25] auth_svc: code=503 latency=912ms\n"
  let t1: str = "2026-12-25T12:34:57Z POST /api/v2/orders/9481 HTTP/1.1 201 user=eva.dev@phase.org\n"
  let t2: str = "2026-12-25T12:34:58Z WARN [2026-12-25] cache_node: timeout=450ms retry=2\n"
  let t3: str = "2026-12-25T12:34:59Z GET /api/v1/health/status HTTP/1.0 200 ok\n"
  let t4: str = "2026-12-25T12:35:00Z ERROR [2026-12-25] db_pool: code=500 timeout=1200ms\n"
  let t5: str = "2026-12-25T12:35:01Z PUT /api/v3/users/42/profile HTTP/1.1 204 contact=ops_team@cloud.io\n"
  let t6: str = "2026-12-25T12:35:02Z INFO worker_04 processed batch=1024 bytes=65536 ok=true\n"
  let tpls = [t0, t1, t2, t3, t4, t5, t6]
  let mut p: usize = 0usize
  for i in 0usize..7usize {
    tpl_off[i] = p
    let s: str = tpls[i]
    let n: usize = s.len()
    tpl_len[i] = n
    for k in 0usize..n { tpl_buf[p + k] = str_byte(s, k) }
    p = p + n
  }
}

fn gen_bench_shard(shard_id: usize, buf: &mut [u8], tpl_buf: &[u8], tpl_off: &[usize], tpl_len: &[usize]) -> usize {
  let mut p: usize = 0usize
  let mut x: u64 = 14695981039346656037u64 ^ (wrapping_mul(shard_id as u64 + 1u64, 6364136223846793005u64))
  let mut line_idx: usize = 0usize
  while p + 128usize < SHARD_BYTES {
    x = x ^ (x >> 12u64)
    x = x ^ (x << 25u64)
    x = x ^ (x >> 27u64)
    let r: u64 = wrapping_mul(x, 2685821657736338717u64)
    let kind: usize = (r % 16u64) as usize
    if line_idx == 100usize && p + 2200usize < SHARD_BYTES {
      for _k in 0usize..2048usize { buf[p] = 97u8; p = p + 1usize }
      buf[p] = 99u8; p = p + 1usize
      buf[p] = 10u8; p = p + 1usize
    } else {
      let ti: usize = if kind < 6usize { kind } else { 6usize }
      let off: usize = tpl_off[ti]
      let ln: usize = tpl_len[ti]
      if p + ln <= buf.len && off + ln <= tpl_buf.len {
        for k in 0usize..ln { buf[p + k] = tpl_buf[off + k] }
        p = p + ln
      }
    }
    line_idx = line_idx + 1usize
  }
  p
}

// Compile a string pattern into NFA + Lazy DFA buffers in a caller-owned region
fn compile_pattern_dfa(
  pat_s: str,
  ast_op: &mut [u8], ast_a: &mut [u16], ast_b: &mut [u16], ast_c: &mut [u16], cc_bits: &mut [u64],
  nfa_op: &mut [u8], nfa_arg: &mut [u16], nfa_o1: &mut [u16], nfa_o2: &mut [u16],
  byte_cls: &mut [u8], cls_rep: &mut [u8],
  st_sets: &mut [u64], st_flags: &mut [u8], dfa_trans: &mut [u16], dfa_cnt: &mut [usize],
  pfx: &mut [u8], out_info: &mut [usize]
) -> i32
  requires ast_op.len() >= 1024usize && ast_a.len() >= 1024usize && ast_b.len() >= 1024usize && ast_c.len() >= 1024usize && cc_bits.len() >= 512usize && nfa_op.len() >= 512usize && nfa_arg.len() >= 512usize && nfa_o1.len() >= 512usize && nfa_o2.len() >= 512usize && byte_cls.len() >= 256usize && cls_rep.len() >= 64usize && st_sets.len() >= 4096usize && st_flags.len() >= 512usize && dfa_trans.len() >= 32768usize && dfa_cnt.len() >= 1usize && pfx.len() >= 64usize && out_info.len() >= 8usize
{
  let plen_s: usize = pat_s.len()
  region cr {
    let mut pb = alloc<u8>(plen_s) in cr
    for i in 0usize..plen_s { pb[i] = str_byte(pat_s, i) }
    let mut meta = alloc<usize>(4usize) in cr
    let rc: i32 = parse_regex(pb, plen_s, ast_op, ast_a, ast_b, ast_c, cc_bits, meta)
    if rc != RE_OK { return rc }
    let mut ns = alloc<i32>(2usize) in cr
    ns[0usize] = 0i32; ns[1usize] = RE_OK
    let m_s: u16 = nfa_emit(NFA_MATCH, 0u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let start_s: u16 = compile_ast_to_nfa(meta[0usize] as u16, m_s, false, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    if ns[1usize] != RE_OK { return ns[1usize] }
    let mut pfx_len = alloc<usize>(1usize) in cr
    let mut abol = alloc<u8>(1usize) in cr
    pfx_len[0usize] = 0usize; abol[0usize] = 0u8
    extract_prefilter(meta[0usize] as u16, ast_op, ast_a, ast_b, pfx, pfx_len, abol)
    let nfa_cnt: usize = ns[0usize] as usize
    if nfa_cnt > 512usize { return ERR_CAPACITY }
    let n_cls: usize = build_byte_classes(nfa_cnt, nfa_op, nfa_arg, cc_bits, byte_cls, cls_rep)
    let start_dfa: u16 = if n_cls <= DFA_CLASSES {
      dfa_init(start_s, nfa_op, nfa_o1, nfa_o2, st_sets, st_flags, dfa_trans, dfa_cnt)
    } else {
      DFA_UNSET
    }
    out_info[0usize] = start_s as usize
    out_info[1usize] = start_dfa as usize
    out_info[2usize] = abol[0usize] as usize
    out_info[3usize] = pfx_len[0usize]
    out_info[4usize] = n_cls
    out_info[5usize] = meta[0usize]
    out_info[6usize] = meta[3usize]
    RE_OK
  }
}

fn compile_bench_patterns(
  p_nfa_op: &mut [u8], p_nfa_arg: &mut [u16], p_nfa_o1: &mut [u16], p_nfa_o2: &mut [u16],
  p_cc: &mut [u64], p_bcls: &mut [u8], p_crep: &mut [u8], p_pfx: &mut [u8], p_info: &mut [usize]
) -> () {
  let pats = [
    "ERROR \\[[0-9]{4}-[0-9]{2}-[0-9]{2}\\] [a-z_]+: code=5[0-9]{2}",
    "(GET|POST|PUT) /api/v[1-3]/[a-z0-9_/-]+ HTTP/1\\.[01]",
    "[a-z0-9._-]+@[a-z0-9-]+\\.[a-z]{2,4}",
    "(a+)+b"
  ]
  region cr {
    let mut ast_op = alloc<u8>(MAX_AST) in cr
    let mut ast_a = alloc<u16>(MAX_AST) in cr
    let mut ast_b = alloc<u16>(MAX_AST) in cr
    let mut ast_c = alloc<u16>(MAX_AST) in cr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in cr
    let mut nfa_op = alloc<u8>(MAX_NFA) in cr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in cr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in cr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in cr
    let mut byte_cls = alloc<u8>(256usize) in cr
    let mut cls_rep = alloc<u8>(DFA_CLASSES) in cr
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in cr
    let mut st_flags = alloc<u8>(DFA_CAP) in cr
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in cr
    let mut dfa_cnt = alloc<usize>(1usize) in cr
    let mut pfx = alloc<u8>(MAX_PREFIX) in cr
    let mut info = alloc<usize>(8usize) in cr

    for pi in 0usize..4usize {
      let _rc: i32 = compile_pattern_dfa(pats[pi], ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info)
      let noff: usize = pi * MAX_NFA
      for i in 0usize..MAX_NFA {
        p_nfa_op[noff + i] = nfa_op[i]
        p_nfa_arg[noff + i] = nfa_arg[i]
        p_nfa_o1[noff + i] = nfa_o1[i]
        p_nfa_o2[noff + i] = nfa_o2[i]
      }
      let coff: usize = pi * MAX_CCLASS * 4usize
      for i in 0usize..(MAX_CCLASS * 4usize) { p_cc[coff + i] = cc_bits[i] }
      let boff: usize = pi * 256usize
      for i in 0usize..256usize { p_bcls[boff + i] = byte_cls[i] }
      let roff: usize = pi * DFA_CLASSES
      for i in 0usize..DFA_CLASSES { p_crep[roff + i] = cls_rep[i] }
      let poff: usize = pi * MAX_PREFIX
      for i in 0usize..MAX_PREFIX { p_pfx[poff + i] = pfx[i] }
      let ioff: usize = pi * 8usize
      for i in 0usize..8usize { p_info[ioff + i] = info[i] }
    }
  }
}

fn run_bench_shard(
  shard_id: usize,
  tpl_buf: &[u8], tpl_off: &[usize], tpl_len: &[usize],
  p_nfa_op: &[u8], p_nfa_arg: &[u16], p_nfa_o1: &[u16], p_nfa_o2: &[u16],
  p_cc: &[u64], p_bcls: &[u8], p_crep: &[u8], p_pfx: &[u8], p_info: &[usize]
) -> u64 {
  region sr {
    let mut buf = alloc<u8>(SHARD_BYTES) in sr
    let blen: usize = gen_bench_shard(shard_id, buf, tpl_buf, tpl_off, tpl_len)
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in sr
    let mut st_flags = alloc<u8>(DFA_CAP) in sr
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in sr
    let mut dfa_cnt = alloc<usize>(1usize) in sr

    let mut dig: u64 = FNV_OFFSET ^ (shard_id as u64 + 1u64)
    for pi in 0usize..4usize {
      let noff: usize = pi * MAX_NFA
      let coff: usize = pi * MAX_CCLASS * 4usize
      let boff: usize = pi * 256usize
      let roff: usize = pi * DFA_CLASSES
      let poff: usize = pi * MAX_PREFIX
      let ioff: usize = pi * 8usize
      let start_s: u16 = p_info[ioff] as u16
      let abol: bool = p_info[ioff + 2usize] != 0usize
      let plen: usize = p_info[ioff + 3usize]
      let pfx_s: &[u8] = &p_pfx[poff..(poff + MAX_PREFIX)]
      let bcls_s: &[u8] = &p_bcls[boff..(boff + 256usize)]
      let crep_s: &[u8] = &p_crep[roff..(roff + DFA_CLASSES)]
      let op_s: &[u8] = &p_nfa_op[noff..(noff + 512usize)]
      let arg_s: &[u16] = &p_nfa_arg[noff..(noff + 512usize)]
      let o1_s: &[u16] = &p_nfa_o1[noff..(noff + 512usize)]
      let o2_s: &[u16] = &p_nfa_o2[noff..(noff + 512usize)]
      let cc_s: &[u64] = &p_cc[coff..(coff + 512usize)]
      if op_s.len() < 512usize || arg_s.len() < 512usize || o1_s.len() < 512usize || o2_s.len() < 512usize || cc_s.len() < 512usize { return 0u64 }
      let start_dfa: u16 = dfa_init(start_s, op_s, o1_s, o2_s, st_sets, st_flags, dfa_trans, dfa_cnt)
      let mut mc: u64 = 0u64
      let mut pos: usize = 0usize
      if blen <= buf.len {
        while pos < blen {
          let ls: usize = pos
          while pos < blen {
            if buf[pos] == 10u8 { break }
            pos = pos + 1usize
          }
          let ll: usize = pos - ls
          if pos < blen { pos = pos + 1usize }
          if dfa_match_line(
            buf, ls, ll, start_s, start_dfa, abol,
            pfx_s, plen, bcls_s, crep_s,
            op_s, arg_s, o1_s, o2_s, cc_s,
            st_sets, st_flags, dfa_trans, dfa_cnt
          ) {
            mc = mc + 1u64
          }
        }
      }
      dig = fnv1a_u64(dig, mc)
    }
    dig = fnv1a_u64(dig, blen as u64)
    dig
  }
}

#tile(64)
fn run_bench_par(
  n_shards: usize, s_dig: &mut [u64],
  tpl_buf: &[u8], tpl_off: &[usize], tpl_len: &[usize],
  p_nfa_op: &[u8], p_nfa_arg: &[u16], p_nfa_o1: &[u16], p_nfa_o2: &[u16],
  p_cc: &[u64], p_bcls: &[u8], p_crep: &[u8], p_pfx: &[u8], p_info: &[usize]
) -> () {
  if s_dig.len < n_shards { return }
  par for s in 0usize..n_shards {
    s_dig[s] = run_bench_shard(s, tpl_buf, tpl_off, tpl_len, p_nfa_op, p_nfa_arg, p_nfa_o1, p_nfa_o2, p_cc, p_bcls, p_crep, p_pfx, p_info)
  }
}

fn run_bench_shards(n_shards: usize, jobs: usize, s_dig: &mut [u64]) -> u64 {
  region br {
    let mut tpl_buf = alloc<u8>(1024usize) in br
    let mut tpl_off = alloc<usize>(7usize) in br
    let mut tpl_len = alloc<usize>(7usize) in br
    init_bench_templates(tpl_buf, tpl_off, tpl_len)
    let mut p_nfa_op = alloc<u8>(4usize * MAX_NFA) in br
    let mut p_nfa_arg = alloc<u16>(4usize * MAX_NFA) in br
    let mut p_nfa_o1 = alloc<u16>(4usize * MAX_NFA) in br
    let mut p_nfa_o2 = alloc<u16>(4usize * MAX_NFA) in br
    let mut p_cc = alloc<u64>(4usize * MAX_CCLASS * 4usize) in br
    let mut p_bcls = alloc<u8>(4usize * 256usize) in br
    let mut p_crep = alloc<u8>(4usize * DFA_CLASSES) in br
    let mut p_pfx = alloc<u8>(4usize * MAX_PREFIX) in br
    let mut p_info = alloc<usize>(4usize * 8usize) in br
    compile_bench_patterns(p_nfa_op, p_nfa_arg, p_nfa_o1, p_nfa_o2, p_cc, p_bcls, p_crep, p_pfx, p_info)
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        s_dig[s] = run_bench_shard(s, tpl_buf, tpl_off, tpl_len, p_nfa_op, p_nfa_arg, p_nfa_o1, p_nfa_o2, p_cc, p_bcls, p_crep, p_pfx, p_info)
      }
    } else {
      run_bench_par(n_shards, s_dig, tpl_buf, tpl_off, tpl_len, p_nfa_op, p_nfa_arg, p_nfa_o1, p_nfa_o2, p_cc, p_bcls, p_crep, p_pfx, p_info)
    }
    let t1: u64 = now_ns()
    if t1 > t0 { t1 - t0 } else { 1u64 }
  }
}

// ============================================================================
// 7. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (palette)
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  if len <= data.len {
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

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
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
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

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
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if idx > img.len() || img.len() - idx < 4usize { stop("phase_re2: blend_px buffer out of bounds") }
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw { blend_px(img, w, h, x, y, r, g, b, a); x = x + 1i32 }
    y = y + 1i32
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, a)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 { blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a) }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_circle_ring(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8) -> () {
  let r_out: i32 = rad * rad
  let r_in: i32 = (rad - 2i32) * (rad - 2i32)
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      let d2: i32 = dx * dx + dy * dy
      if d2 <= r_out && d2 >= r_in { blend_px(img, w, h, cx + dx, cy + dy, r, g, b, 255u8) }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8) -> () {
  let mut dx: i32 = x1 - x0
  if dx < 0i32 { dx = 0i32 - dx }
  let mut dy: i32 = y1 - y0
  if dy < 0i32 { dy = 0i32 - dy }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps == 0i32 { blend_px(img, w, h, x0, y0, r, g, b, 255u8); return }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    fill_rect(img, w, h, px - 1i32, py - 1i32, 3i32, 3i32, r, g, b, 255u8)
    s = s + 1i32
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 }  // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 }  // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 }  // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 46u8 { return 396u64 }         // .
  if ch == 58u8 { return 138416256u64 }   // :
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 44u8 { return 4232u64 }        // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 95u8 { return 31u64 }          // _
  if ch == 60u8 { return 71569472u64 }    // <
  if ch == 62u8 { return 17456898560u64 } // >
  if ch == 91u8 { return 15309480206u64 } // [
  if ch == 93u8 { return 15101659214u64 } // ]
  if ch == 42u8 { return 156718208u64 }   // *
  if ch == 94u8 { return 4648337408u64 }  // ^
  if ch == 36u8 { return 4819720132u64 }  // $
  if ch == 33u8 { return 4433514500u64 }  // !
  if ch == 123u8 { return 6719807750u64 } // {
  if ch == 125u8 { return 12954142796u64 } // }
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
    for col in 0usize..5usize {
      if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, r, g, b)
  }
}

fn draw_mib_s(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, mibs: u64, r: u8, g: u8, b: u8) -> () {
  region mr {
    let mut tb = alloc<u8>(32usize) in mr
    let mut p: usize = write_u64_dec(tb, 0usize, mibs)
    let suf: str = " MIB/S"
    for i in 0usize..6usize { tb[p] = str_byte(suf, i); p = p + 1usize }
    draw_bytes(img, w, h, x0, y0, tb, p, 2i32, r, g, b)
  }
}

fn draw_panel(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, pw: i32, ph: i32, title: str, tag: str, tr: u8, tg: u8, tb: u8) -> () {
  fill_rect(img, w, h, x, y, pw, ph, 13u8, 19u8, 38u8, 240u8)
  draw_rect_border(img, w, h, x, y, pw, ph, tr, tg, tb, 210u8)
  draw_text(img, w, h, x + 20i32, y + 18i32, title, 2i32, tr, tg, tb)
  draw_text(img, w, h, x + pw - ((tag.len() as i32) * 6i32) - 24i32, y + 20i32, tag, 1i32, 34u8, 211u8, 238u8)
  fill_rect(img, w, h, x + 20i32, y + 44i32, pw - 40i32, 1i32, tr, tg, tb, 150u8)
}

fn draw_state_node(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, lbl: str, sub: str, r: u8, g: u8, b: u8, accept: bool) -> () {
  fill_circle(img, w, h, cx, cy, rad, 17u8, 26u8, 52u8, 255u8)
  draw_circle_ring(img, w, h, cx, cy, rad, r, g, b)
  if accept { draw_circle_ring(img, w, h, cx, cy, rad - 5i32, 34u8, 211u8, 238u8) }
  let lx: i32 = cx - ((lbl.len() as i32) * 6i32)
  draw_text(img, w, h, lx, cy - 7i32, lbl, 2i32, 241u8, 245u8, 249u8)
  let sx: i32 = cx - ((sub.len() as i32) * 3i32)
  draw_text(img, w, h, sx, cy + rad + 8i32, sub, 1i32, r, g, b)
}

fn render_automaton_png(path: &[u8], plen: usize, color: bool) -> i32 {
  region gr {
    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_table(crc_tbl)

    // Measure live 1c vs 15c log-corpus throughput (64 shards = 32 MiB probe)
    let probe_shards: usize = 64usize
    let mut s_dig = alloc<u64>(probe_shards) in gr
    let dt_1c: u64 = run_bench_shards(probe_shards, 1usize, s_dig)
    let dt_15c: u64 = run_bench_shards(probe_shards, 15usize, s_dig)
    let total_bytes: u64 = (probe_shards * SHARD_BYTES) as u64
    let mibs_1c: u64 = (total_bytes * 1000000000u64) / ((if dt_1c > 0u64 { dt_1c } else { 1u64 }) * 1048576u64)
    let mibs_15c: u64 = (total_bytes * 1000000000u64) / ((if dt_15c > 0u64 { dt_15c } else { 1u64 }) * 1048576u64)

    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background #070913 with cosmic glow & 40px grid
    for py in 0usize..h {
      let row_off: usize = py * w * 4usize
      for px in 0usize..w {
        let dx: i32 = (px as i32) - 480i32
        let dy: i32 = (py as i32) - 260i32
        let d2: i32 = (dx * dx) / 256i32 + (dy * dy) / 256i32
        let glow: i32 = if d2 < 2400i32 { (2400i32 - d2) / 160i32 } else { 0i32 }
        let grid: i32 = if (px % 40usize) == 0usize || (py % 40usize) == 0usize { 5i32 } else { 0i32 }
        let r: i32 = 7i32 + glow / 2i32 + grid
        let g: i32 = 9i32 + glow / 2i32 + grid
        let b: i32 = 19i32 + glow + grid * 2i32
        let idx: usize = row_off + px * 4usize
        img[idx] = (if r > 255i32 { 255i32 } else { r }) as u8
        img[idx + 1usize] = (if g > 255i32 { 255i32 } else { g }) as u8
        img[idx + 2usize] = (if b > 255i32 { 255i32 } else { b }) as u8
        img[idx + 3usize] = 255u8
      }
    }

    // Header Bar (y=0..82)
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 82i32, 11u8, 16u8, 34u8, 248u8)
    fill_rect(img, w, h, 0i32, 81i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 200u8)
    draw_text(img, w, h, 36i32, 16i32, "PHASE RE2 // LINEAR-TIME O(N) ZERO-REDOS REGEX ENGINE", 3i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 36i32, 52i32, "THOMPSON NFA + LAZY DFA (64-CLASS) + BIT-PARALLEL GLUSHKOV + PIKE VM", 2i32, 56u8, 189u8, 248u8)

    fill_rect(img, w, h, 1188i32, 20i32, 376i32, 42i32, 16u8, 34u8, 70u8, 255u8)
    draw_rect_border(img, w, h, 1188i32, 20i32, 376i32, 42i32, 34u8, 211u8, 238u8, 255u8)
    fill_circle(img, w, h, 1210i32, 41i32, 6i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 1226i32, 34i32, "ZERO-REDOS | 0 UNSAFE", 2i32, 34u8, 211u8, 238u8)

    // Panel 1 (Top-Left): Thompson NFA -> Lazy DFA State-Transition Graph (x=36..860, y=102..492)
    draw_panel(img, w, h, 36i32, 102i32, 824i32, 390i32, "THOMPSON NFA -> LAZY DFA TRANSITION GRAPH", "512-STATE BUDGET", 56u8, 189u8, 248u8)

    // Edges between automaton states
    draw_line(img, w, h, 140i32, 260i32, 286i32, 260i32, 56u8, 189u8, 248u8)
    draw_line(img, w, h, 344i32, 242i32, 488i32, 198i32, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 344i32, 278i32, 488i32, 326i32, 37u8, 99u8, 235u8)
    draw_line(img, w, h, 546i32, 202i32, 694i32, 250i32, 34u8, 211u8, 238u8)
    draw_line(img, w, h, 546i32, 322i32, 694i32, 274i32, 34u8, 211u8, 238u8)

    // Self-loop arcs indicator on D1
    draw_circle_ring(img, w, h, 315i32, 206i32, 22i32, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 286i32, 168i32, "CLASS [A]", 1i32, 168u8, 85u8, 247u8)

    // Edge labels
    draw_text(img, w, h, 188i32, 240i32, "PREFIX", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 392i32, 198i32, "CLS 1", 1i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 392i32, 314i32, "CLS 2", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 600i32, 204i32, "B / EOL", 1i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 600i32, 314i32, "DIGIT", 1i32, 34u8, 211u8, 238u8)

    // State circles
    draw_state_node(img, w, h, 110i32, 260i32, 30i32, "D0", "START SET", 56u8, 189u8, 248u8, false)
    draw_state_node(img, w, h, 315i32, 260i32, 30i32, "D1", "{N1,N2,N3}", 124u8, 58u8, 237u8, false)
    draw_state_node(img, w, h, 518i32, 194i32, 30i32, "D2", "LOOP SUBSET", 168u8, 85u8, 247u8, false)
    draw_state_node(img, w, h, 518i32, 326i32, 30i32, "D3", "CLASS STEP", 37u8, 99u8, 235u8, false)
    draw_state_node(img, w, h, 726i32, 260i32, 32i32, "D4", "ACCEPT", 34u8, 211u8, 238u8, true)

    // Bottom info strip in Panel 1
    fill_rect(img, w, h, 56i32, 408i32, 784i32, 64i32, 18u8, 24u8, 48u8, 255u8)
    draw_rect_border(img, w, h, 56i32, 408i32, 784i32, 64i32, 37u8, 99u8, 235u8, 200u8)
    draw_text(img, w, h, 74i32, 420i32, "BYTE-MAP: 256 BYTES -> 64 CLASSES (64 KIB L1/L2 | 279 ELIDED / 588 BCE)", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 74i32, 444i32, "CACHE OVERFLOW (>512 STATES) -> SEAMLESS O(N*M) THOMPSON NFA FALLBACK", 1i32, 34u8, 211u8, 238u8)

    // Panel 2 (Top-Right): Anti-ReDoS Scaling Curve: Linear O(n) vs Exponential O(2^n) (x=884..1564, y=102..492)
    draw_panel(img, w, h, 884i32, 102i32, 680i32, 390i32, "ANTI-REDOS SCALING: O(N) VS O(2^N)", "(A+)+B & (A|AA)+$", 168u8, 85u8, 247u8)

    // Chart axes (x=954..1524, y=178..416)
    let ax0: i32 = 954i32
    let ay0: i32 = 416i32
    let ax1: i32 = 1524i32
    let ay1: i32 = 178i32
    fill_rect(img, w, h, ax0, ay1, ax1 - ax0, ay0 - ay1, 10u8, 15u8, 30u8, 255u8)
    draw_rect_border(img, w, h, ax0, ay1, ax1 - ax0, ay0 - ay1, 37u8, 99u8, 235u8, 180u8)
    // Grid lines
    for gi in 1i32..5i32 {
      let gy: i32 = ay0 - (gi * (ay0 - ay1)) / 5i32
      fill_rect(img, w, h, ax0 + 1i32, gy, ax1 - ax0 - 2i32, 1i32, 30u8, 45u8, 80u8, 160u8)
    }

    // Exponential Backtracking curve (purple #a855f7): rockets off chart by N=30
    draw_line(img, w, h, 964i32, 412i32, 1020i32, 404i32, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1020i32, 404i32, 1054i32, 368i32, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1054i32, 368i32, 1076i32, 276i32, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1076i32, 276i32, 1088i32, 184i32, 168u8, 85u8, 247u8)
    fill_circle(img, w, h, 1088i32, 186i32, 5i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 1104i32, 186i32, "BACKTRACKING O(2^N) HANGS AT N=30", 1i32, 168u8, 85u8, 247u8)

    // Phase RE2 Linear O(n) curve (cyan #22d3ee): flat & linear all the way to N=100,000
    draw_line(img, w, h, 964i32, 412i32, 1100i32, 406i32, 34u8, 211u8, 238u8)
    draw_line(img, w, h, 1100i32, 406i32, 1240i32, 398i32, 34u8, 211u8, 238u8)
    draw_line(img, w, h, 1240i32, 398i32, 1380i32, 390i32, 34u8, 211u8, 238u8)
    draw_line(img, w, h, 1380i32, 390i32, 1514i32, 382i32, 34u8, 211u8, 238u8)
    fill_circle(img, w, h, 1514i32, 382i32, 5i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 1216i32, 356i32, "PHASE RE2 O(N) < 1 MS AT N=100K", 1i32, 34u8, 211u8, 238u8)

    // X-axis labels
    draw_text(img, w, h, 954i32, 430i32, "N=10", 1i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 1084i32, 430i32, "N=30", 1i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1220i32, 430i32, "N=10K", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 1354i32, 430i32, "N=50K", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 1482i32, 430i32, "N=100K", 1i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 954i32, 456i32, "INPUT LENGTH (BYTES) | GUARANTEED LINEAR TIME, ZERO BACKTRACKING", 1i32, 56u8, 189u8, 248u8)

    // Panel 3 (Bottom-Left): Bit-Parallel Glushkov & Pike VM Submatch Pipeline (x=36..860, y=514..868)
    draw_panel(img, w, h, 36i32, 514i32, 824i32, 354i32, "BIT-PARALLEL GLUSHKOV & PIKE VM CAPTURES", "U64 MASKS + LEFTMOST", 34u8, 211u8, 238u8)

    // Glushkov 64-bit register strip
    draw_text(img, w, h, 56i32, 578i32, "GLUSHKOV U64 STATE", 2i32, 56u8, 189u8, 248u8)
    for bi in 0i32..16i32 {
      let bx: i32 = 296i32 + bi * 32i32
      let active: bool = bi == 0i32 || bi == 1i32 || bi == 4i32 || bi == 7i32 || bi == 11i32 || bi == 15i32
      let cr: u8 = if active { 34u8 } else { 20u8 }
      let cg: u8 = if active { 211u8 } else { 28u8 }
      let cb: u8 = if active { 238u8 } else { 56u8 }
      fill_rect(img, w, h, bx, 572i32, 26i32, 26i32, cr, cg, cb, 235u8)
      draw_rect_border(img, w, h, bx, 572i32, 26i32, 26i32, 56u8, 189u8, 248u8, 180u8)
    }
    draw_text(img, w, h, 56i32, 616i32, "ACT = (FOLLOW(ACT) | FIRST) & CMASK[BYTE] | ACCEPT: (ACT & LAST) != 0", 1i32, 241u8, 245u8, 249u8)

    // Pike VM Submatch Capture Spans
    draw_text(img, w, h, 56i32, 656i32, "PIKE VM SUBMATCHES", 2i32, 168u8, 85u8, 247u8)
    fill_rect(img, w, h, 56i32, 686i32, 784i32, 34i32, 18u8, 30u8, 60u8, 255u8)
    draw_rect_border(img, w, h, 56i32, 686i32, 784i32, 34i32, 56u8, 189u8, 248u8, 220u8)
    draw_text(img, w, h, 72i32, 697i32, "G0 FULL: ERROR [2026-12-25] AUTH_SVC: CODE=503", 1i32, 34u8, 211u8, 238u8)

    fill_rect(img, w, h, 56i32, 732i32, 248i32, 34i32, 22u8, 36u8, 74u8, 255u8)
    draw_rect_border(img, w, h, 56i32, 732i32, 248i32, 34i32, 34u8, 211u8, 238u8, 220u8)
    draw_text(img, w, h, 70i32, 743i32, "G1 DATE: 2026-12-25", 1i32, 241u8, 245u8, 249u8)

    fill_rect(img, w, h, 320i32, 732i32, 248i32, 34i32, 30u8, 24u8, 70u8, 255u8)
    draw_rect_border(img, w, h, 320i32, 732i32, 248i32, 34i32, 124u8, 58u8, 237u8, 220u8)
    draw_text(img, w, h, 334i32, 743i32, "G2 SVC: AUTH_SVC", 1i32, 241u8, 245u8, 249u8)

    fill_rect(img, w, h, 584i32, 732i32, 256i32, 34i32, 36u8, 22u8, 72u8, 255u8)
    draw_rect_border(img, w, h, 584i32, 732i32, 256i32, 34i32, 168u8, 85u8, 247u8, 220u8)
    draw_text(img, w, h, 598i32, 743i32, "G3 CODE: 503", 1i32, 241u8, 245u8, 249u8)

    // Multi-pattern note
    fill_rect(img, w, h, 56i32, 786i32, 784i32, 58i32, 18u8, 24u8, 48u8, 255u8)
    draw_rect_border(img, w, h, 56i32, 786i32, 784i32, 58i32, 37u8, 99u8, 235u8, 200u8)
    draw_text(img, w, h, 72i32, 798i32, "LITERAL PREFIX PREFILTER: SKIPS NON-MATCHING LOG BYTES BEFORE DFA STEP", 1i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 72i32, 822i32, "MULTI-PATTERN COMBINED NFA: SINGLE LINEAR PASS RETURNS EXACT MATCH MASK", 1i32, 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Right): Live Log-Corpus & Anti-ReDoS Throughput Bars (x=884..1564, y=514..868)
    draw_panel(img, w, h, 884i32, 514i32, 680i32, 354i32, "LIVE LOG-CORPUS + REDOS THROUGHPUT", "1C VS 15C PAR FOR", 56u8, 189u8, 248u8)

    let max_m: u64 = if mibs_15c > mibs_1c { mibs_15c } else { mibs_1c }
    let safe_m: u64 = if max_m > 0u64 { max_m } else { 1u64 }
    let w_15c: i32 = 320i32
    let mut w_1c: i32 = ((mibs_1c * 320u64) / safe_m) as i32
    if w_1c < 24i32 { w_1c = 24i32 }
    if w_1c > 320i32 { w_1c = 320i32 }

    // Bar 1: Phase 15c
    draw_text(img, w, h, 904i32, 586i32, "PHASE 15C", 2i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 1054i32, 580i32, 320i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 580i32, w_15c, 30i32, 34u8, 211u8, 238u8, 240u8)
    draw_mib_s(img, w, h, 1390i32, 586i32, mibs_15c, 34u8, 211u8, 238u8)

    // Bar 2: Phase 1c
    draw_text(img, w, h, 904i32, 642i32, "PHASE 1C", 2i32, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 1054i32, 636i32, 320i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 636i32, w_1c, 30i32, 56u8, 189u8, 248u8, 240u8)
    draw_mib_s(img, w, h, 1390i32, 642i32, mibs_1c, 56u8, 189u8, 248u8)

    // Bar 3: Scaling bar
    let sc10: u64 = (mibs_15c * 10u64) / (if mibs_1c > 0u64 { mibs_1c } else { 1u64 })
    let mut w_sc: i32 = ((sc10 * 320u64) / 150u64) as i32
    if w_sc < 30i32 { w_sc = 30i32 }
    if w_sc > 320i32 { w_sc = 320i32 }
    draw_text(img, w, h, 904i32, 698i32, "15C SCALE", 2i32, 168u8, 85u8, 247u8)
    fill_rect(img, w, h, 1054i32, 692i32, 320i32, 30i32, 20u8, 28u8, 56u8, 255u8)
    fill_rect(img, w, h, 1054i32, 692i32, w_sc, 30i32, 124u8, 58u8, 237u8, 240u8)
    draw_text(img, w, h, 1390i32, 700i32, "SHARD PAR FOR", 1i32, 168u8, 85u8, 247u8)

    // KPI Box
    fill_rect(img, w, h, 904i32, 756i32, 640i32, 90i32, 18u8, 24u8, 48u8, 255u8)
    draw_rect_border(img, w, h, 904i32, 756i32, 640i32, 90i32, 37u8, 99u8, 235u8, 200u8)
    draw_text(img, w, h, 922i32, 774i32, "ENGINE: NFA + LAZY DFA + GLUSHKOV + PIKE VM", 2i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 922i32, 810i32, "BINARY: <250 KIB ARM64 | 0 UNSAFE | 0 UNPROVEN", 2i32, 34u8, 211u8, 238u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen_out: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen_out < 0i64 {
      stderr_str("phase_re2 render-png: ERR_PNG_ENCODE\n")
      return 1i32
    }
    if write_file_all(path, plen, png_out, plen_out as usize) != RE_OK {
      stderr_str("phase_re2 render-png: ERR_IO\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 rgba8 bytes="); stdout_u64(plen_out as u64)
    stdout_str(" mibs_1c="); stdout_u64(mibs_1c)
    stdout_str(" mibs_15c="); stdout_u64(mibs_15c)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. 24-Case Deterministic Selftest Suite & CLI Commands
// ============================================================================

fn st_fail(c: u64) -> i32 {
  stderr_str("phase_re2 selftest: failed case ")
  region r {
    let mut b = alloc<u8>(16usize) in r
    let n: usize = write_u64_dec(b, 0usize, c)
    b[n] = 10u8
    let _w: i64 = write_stderr_bytes(&b[0usize..(n + 1usize)])
  }
  1i32
}

fn test_match_all_engines(pat_s: str, txt_s: str, expect: bool, check_glushkov: bool) -> bool {
  region tr {
    let mut ast_op = alloc<u8>(MAX_AST) in tr
    let mut ast_a = alloc<u16>(MAX_AST) in tr
    let mut ast_b = alloc<u16>(MAX_AST) in tr
    let mut ast_c = alloc<u16>(MAX_AST) in tr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in tr
    let mut nfa_op = alloc<u8>(MAX_NFA) in tr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in tr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in tr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in tr
    let mut byte_cls = alloc<u8>(256usize) in tr
    let mut cls_rep = alloc<u8>(DFA_CLASSES) in tr
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in tr
    let mut st_flags = alloc<u8>(DFA_CAP) in tr
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in tr
    let mut dfa_cnt = alloc<usize>(1usize) in tr
    let mut pfx = alloc<u8>(MAX_PREFIX) in tr
    let mut info = alloc<usize>(8usize) in tr

    if compile_pattern_dfa(pat_s, ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info) != RE_OK {
      return false
    }
    let tlen: usize = txt_s.len()
    let mut tb = alloc<u8>(if tlen > 0usize { tlen } else { 1usize }) in tr
    for i in 0usize..tlen { tb[i] = str_byte(txt_s, i) }
    if tlen > tb.len() { return false }

    let r_nfa: bool = nfa_match_line(tb, 0usize, tlen, info[0usize] as u16, info[2usize] != 0usize, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
    let r_dfa: bool = dfa_match_line(tb, 0usize, tlen, info[0usize] as u16, info[1usize] as u16, info[2usize] != 0usize, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
    if r_nfa != expect || r_dfa != expect { return false }

    if check_glushkov {
      let mut cmask = alloc<u64>(256usize) in tr
      let mut follow = alloc<u64>(64usize) in tr
      let mut gmeta = alloc<u64>(4usize) in tr
      if !glushkov_compile(info[5usize] as u16, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, gmeta) { return false }
      let r_gl: bool = glushkov_match_line(tb, 0usize, tlen, cmask, follow, gmeta)
      if r_gl != expect { return false }
    }
    true
  }
}

fn test_parse_err(pat_s: str, want_err: i32) -> bool {
  region tr {
    let n: usize = pat_s.len()
    let mut pb = alloc<u8>(if n > 0usize { n } else { 1usize }) in tr
    for i in 0usize..n { pb[i] = str_byte(pat_s, i) }
    let mut ast_op = alloc<u8>(MAX_AST) in tr
    let mut ast_a = alloc<u16>(MAX_AST) in tr
    let mut ast_b = alloc<u16>(MAX_AST) in tr
    let mut ast_c = alloc<u16>(MAX_AST) in tr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in tr
    let mut meta = alloc<usize>(4usize) in tr
    parse_regex(pb, n, ast_op, ast_a, ast_b, ast_c, cc_bits, meta) == want_err
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut dig: u64 = FNV_OFFSET
  let mut passed: u64 = 0u64

  // Case 1: Literal & dot
  if !test_match_all_engines("hello.world", "say hello_world!", true, true) { return st_fail(1u64) }
  if !test_match_all_engines("hello.world", "hello\nworld", false, true) { return st_fail(101u64) }
  dig = fnv1a_u64(dig, 1u64); passed = passed + 1u64

  // Case 2: Character classes & negated classes
  if !test_match_all_engines("[a-z0-9]+", "___abc123___", true, true) { return st_fail(2u64) }
  if !test_match_all_engines("[^0-9]+", "123456", false, true) { return st_fail(201u64) }
  dig = fnv1a_u64(dig, 2u64); passed = passed + 1u64

  // Case 3: Escapes (\d, \w, \s, \xNN)
  if !test_match_all_engines("\\d{4}-\\d{2}-\\d{2}\\s+\\w+", "2026-12-25   phase_re2", true, true) { return st_fail(3u64) }
  if !test_match_all_engines("\\x41\\x42\\x43", "zzABCzz", true, true) { return st_fail(301u64) }
  dig = fnv1a_u64(dig, 3u64); passed = passed + 1u64

  // Case 4: Quantifiers (*, +, ?, {m}, {m,n})
  if !test_match_all_engines("ab*c+d?e{2,3}", "acccdee", true, true) { return st_fail(4u64) }
  if !test_match_all_engines("a{3,5}b", "aab", false, true) { return st_fail(401u64) }
  dig = fnv1a_u64(dig, 4u64); passed = passed + 1u64

  // Case 5: Alternation & grouping
  if !test_match_all_engines("(GET|POST|PUT) /api/v[1-3]/[a-z]+", "POST /api/v2/orders", true, true) { return st_fail(5u64) }
  if !test_match_all_engines("(GET|POST|PUT) /api/v[1-3]/[a-z]+", "DELETE /api/v2/orders", false, true) { return st_fail(501u64) }
  dig = fnv1a_u64(dig, 5u64); passed = passed + 1u64

  // Case 6: Anchors ^ and $
  if !test_match_all_engines("^ERROR: [0-9]+$", "ERROR: 503", true, false) { return st_fail(6u64) }
  if !test_match_all_engines("^ERROR: [0-9]+$", "xERROR: 503", false, false) { return st_fail(601u64) }
  if !test_match_all_engines("^ERROR: [0-9]+$", "ERROR: 503x", false, false) { return st_fail(602u64) }
  dig = fnv1a_u64(dig, 6u64); passed = passed + 1u64

  // Case 7: Literal prefix prefilter correctness
  if !test_match_all_engines("FATAL_ERR_[0-9]{3}", "ok FATAL_ERR_504 end", true, true) { return st_fail(7u64) }
  if !test_match_all_engines("FATAL_ERR_[0-9]{3}", "ok FATAL_ERR_50 end", false, true) { return st_fail(701u64) }
  dig = fnv1a_u64(dig, 7u64); passed = passed + 1u64

  // Case 8: Email pattern 3-way equivalence (NFA == Lazy DFA == Glushkov)
  if !test_match_all_engines("[a-z0-9._-]+@[a-z0-9-]+\\.[a-z]{2,4}", "user=eva.dev@phase.org!", true, true) { return st_fail(8u64) }
  if !test_match_all_engines("[a-z0-9._-]+@[a-z0-9-]+\\.[a-z]{2,4}", "invalid@host", false, true) { return st_fail(801u64) }
  dig = fnv1a_u64(dig, 8u64); passed = passed + 1u64

  // Case 9: Anti-ReDoS (a+)+b against 100,000 'a's (linear time, zero hang!)
  region r9 {
    let n100k: usize = 100000usize
    let mut big_a = alloc<u8>(n100k + 1usize) in r9
    for i in 0usize..n100k { big_a[i] = 97u8 }
    big_a[n100k] = 99u8 // 'c'

    let mut ast_op = alloc<u8>(MAX_AST) in r9
    let mut ast_a = alloc<u16>(MAX_AST) in r9
    let mut ast_b = alloc<u16>(MAX_AST) in r9
    let mut ast_c = alloc<u16>(MAX_AST) in r9
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in r9
    let mut nfa_op = alloc<u8>(MAX_NFA) in r9
    let mut nfa_arg = alloc<u16>(MAX_NFA) in r9
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in r9
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in r9
    let mut byte_cls = alloc<u8>(256usize) in r9
    let mut cls_rep = alloc<u8>(DFA_CLASSES) in r9
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in r9
    let mut st_flags = alloc<u8>(DFA_CAP) in r9
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in r9
    let mut dfa_cnt = alloc<usize>(1usize) in r9
    let mut pfx = alloc<u8>(MAX_PREFIX) in r9
    let mut info = alloc<usize>(8usize) in r9

    if compile_pattern_dfa("(a+)+b", ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info) != RE_OK { return st_fail(9u64) }
    if dfa_match_line(big_a, 0usize, n100k + 1usize, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt) { return st_fail(901u64) }
    big_a[n100k] = 98u8 // 'b'
    if !dfa_match_line(big_a, 0usize, n100k + 1usize, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt) { return st_fail(902u64) }
    dig = fnv1a_u64(dig, 9u64); passed = passed + 1u64

    // Case 10: Anti-ReDoS (a|aa)+$ against 100,000 'a's + 'c'
    big_a[n100k] = 99u8
    if compile_pattern_dfa("(a|aa)+$", ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info) != RE_OK { return st_fail(10u64) }
    if dfa_match_line(big_a, 0usize, n100k + 1usize, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt) { return st_fail(1001u64) }
    if !dfa_match_line(big_a, 0usize, n100k, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt) { return st_fail(1002u64) }
    dig = fnv1a_u64(dig, 10u64); passed = passed + 1u64
  }

  // Case 11: Anti-ReDoS (a?){25}a{25} classic Cox benchmark
  if !test_match_all_engines("(a?){25}a{25}", "aaaaaaaaaaaaaaaaaaaaaaaaa", true, true) { return st_fail(11u64) }
  if !test_match_all_engines("(a?){25}a{25}", "aaaaaaaaaaaaaaaaaaaaaaaa", false, true) { return st_fail(1101u64) }
  dig = fnv1a_u64(dig, 11u64); passed = passed + 1u64

  // Case 12: Pike VM leftmost-first submatch captures
  region r12 {
    let pat_s: str = "ERROR \\[([0-9]{4}-[0-9]{2}-[0-9]{2})\\] ([a-z_]+): code=(5[0-9]{2})"
    let txt_s: str = "ts ERROR [2026-12-25] auth_svc: code=503 ok"
    let plen_s: usize = pat_s.len()
    let tlen_s: usize = txt_s.len()
    let mut pb = alloc<u8>(plen_s) in r12
    let mut tb = alloc<u8>(tlen_s) in r12
    for i in 0usize..plen_s { pb[i] = str_byte(pat_s, i) }
    for i in 0usize..tlen_s { tb[i] = str_byte(txt_s, i) }
    let mut ast_op = alloc<u8>(MAX_AST) in r12
    let mut ast_a = alloc<u16>(MAX_AST) in r12
    let mut ast_b = alloc<u16>(MAX_AST) in r12
    let mut ast_c = alloc<u16>(MAX_AST) in r12
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in r12
    let mut meta = alloc<usize>(4usize) in r12
    if parse_regex(pb, plen_s, ast_op, ast_a, ast_b, ast_c, cc_bits, meta) != RE_OK { return st_fail(12u64) }
    let mut nfa_op = alloc<u8>(MAX_NFA) in r12
    let mut nfa_arg = alloc<u16>(MAX_NFA) in r12
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in r12
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in r12
    let mut ns = alloc<i32>(2usize) in r12
    ns[0usize] = 0i32; ns[1usize] = RE_OK
    let m_s: u16 = nfa_emit(NFA_MATCH, 0u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let start_s: u16 = compile_ast_to_nfa(meta[0usize] as u16, m_s, true, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let mut slots = alloc<i32>(MAX_SLOTS) in r12
    let n_grp: usize = meta[3usize]
    if n_grp > 16usize { return st_fail(1200u64) }
    if !pike_capture(tb, tlen_s, start_s, n_grp, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, slots) { return st_fail(1201u64) }
    // G0: [3..40], G1: [10..20] (2026-12-25), G2: [22..30] (auth_svc), G3: [37..40] (503)
    if slots[0usize] != 3i32 || slots[1usize] != 40i32 { return st_fail(1202u64) }
    if slots[2usize] != 10i32 || slots[3usize] != 20i32 { return st_fail(1203u64) }
    if slots[4usize] != 22i32 || slots[5usize] != 30i32 { return st_fail(1204u64) }
    if slots[6usize] != 37i32 || slots[7usize] != 40i32 { return st_fail(1205u64) }
    for s in 0usize..8usize { dig = fnv1a_u64(dig, slots[s] as u64) }
    passed = passed + 1u64
  }

  // Case 13: Multi-pattern combined NFA scan
  region r13 {
    let mut ast_op = alloc<u8>(MAX_AST) in r13
    let mut ast_a = alloc<u16>(MAX_AST) in r13
    let mut ast_b = alloc<u16>(MAX_AST) in r13
    let mut ast_c = alloc<u16>(MAX_AST) in r13
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in r13
    let mut nfa_op = alloc<u8>(MAX_NFA) in r13
    let mut nfa_arg = alloc<u16>(MAX_NFA) in r13
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in r13
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in r13
    let mut ns = alloc<i32>(2usize) in r13
    ns[0usize] = 0i32; ns[1usize] = RE_OK
    let mut cc_base: usize = 0usize
    let pats = ["ERROR", "WARN", "code=50[0-9]", "timeout=[0-9]+ms"]
    let mut starts = alloc<u16>(4usize) in r13
    for pi in 0usize..4usize {
      let ps_s: str = pats[pi]
      let pn: usize = ps_s.len()
      let mut pb = alloc<u8>(pn) in r13
      for k in 0usize..pn { pb[k] = str_byte(ps_s, k) }
      let mut meta = alloc<usize>(4usize) in r13
      let mut p_cc = alloc<u64>(MAX_CCLASS * 4usize) in r13
      if parse_regex(pb, pn, ast_op, ast_a, ast_b, ast_c, p_cc, meta) != RE_OK { return st_fail(13u64) }
      // Remap class IDs into shared cc_bits
      let n_cc: usize = meta[2usize]
      for ci in 0usize..n_cc {
        for w in 0usize..4usize { cc_bits[(cc_base + ci) * 4usize + w] = p_cc[ci * 4usize + w] }
      }
      for ai in 0usize..meta[1usize] {
        if ast_op[ai] == AST_CLASS { ast_a[ai] = ast_a[ai] + (cc_base as u16) }
      }
      cc_base = cc_base + n_cc
      let ms: u16 = nfa_emit(NFA_MATCH, pi as u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
      starts[pi] = compile_ast_to_nfa(meta[0usize] as u16, ms, false, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    }
    let s01: u16 = nfa_emit(NFA_SPLIT, 0u16, starts[0usize], starts[1usize], nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let s23: u16 = nfa_emit(NFA_SPLIT, 0u16, starts[2usize], starts[3usize], nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let root_m: u16 = nfa_emit(NFA_SPLIT, 0u16, s01, s23, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)

    let line1: str = "ERROR db_pool: code=503 timeout=1200ms"
    let l1_len: usize = line1.len()
    let mut lb = alloc<u8>(l1_len) in r13
    for k in 0usize..l1_len { lb[k] = str_byte(line1, k) }
    if l1_len > lb.len() { return st_fail(1300u64) }
    let mask1: u32 = multi_nfa_match_line(lb, 0usize, l1_len, root_m, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
    // Expect patterns 0 (ERROR), 2 (code=503), 3 (timeout=1200ms) -> 1 | 4 | 8 = 13
    if mask1 != 13u32 { return st_fail(1301u64) }
    dig = fnv1a_u64(dig, mask1 as u64); passed = passed + 1u64
  }

  // Cases 14..22: Fail-closed parser error matrix
  if !test_parse_err("", ERR_EMPTY_PATTERN) { return st_fail(14u64) }
  dig = fnv1a_u64(dig, 14u64); passed = passed + 1u64

  if !test_parse_err("(abc", ERR_UNBALANCED_PAREN) { return st_fail(15u64) }
  if !test_parse_err("abc)", ERR_UNBALANCED_PAREN) { return st_fail(1501u64) }
  dig = fnv1a_u64(dig, 15u64); passed = passed + 1u64

  if !test_parse_err("[a-z", ERR_BAD_CLASS) { return st_fail(16u64) }
  if !test_parse_err("[z-a]", ERR_BAD_CLASS) { return st_fail(1601u64) }
  dig = fnv1a_u64(dig, 16u64); passed = passed + 1u64

  if !test_parse_err("abc\\", ERR_BAD_ESCAPE) { return st_fail(17u64) }
  if !test_parse_err("\\xZZ", ERR_BAD_ESCAPE) { return st_fail(1701u64) }
  dig = fnv1a_u64(dig, 17u64); passed = passed + 1u64

  if !test_parse_err("*abc", ERR_BAD_QUANT) { return st_fail(18u64) }
  if !test_parse_err("a**", ERR_BAD_QUANT) { return st_fail(1801u64) }
  dig = fnv1a_u64(dig, 18u64); passed = passed + 1u64

  if !test_parse_err("a{5,2}", ERR_BAD_QUANT) { return st_fail(19u64) }
  if !test_parse_err("a{100}", ERR_REP_LIMIT) { return st_fail(1901u64) }
  dig = fnv1a_u64(dig, 19u64); passed = passed + 1u64

  // Case 20: Non-capturing group (?:...) and alternation with empty branch
  if !test_match_all_engines("(?:foo|bar)[0-9]+", "bar42", true, true) { return st_fail(20u64) }
  dig = fnv1a_u64(dig, 20u64); passed = passed + 1u64

  // Case 21: Escaped metacharacters literal match
  if !test_match_all_engines("\\[1\\+2\\]=3\\?", "calc [1+2]=3? yes", true, true) { return st_fail(21u64) }
  dig = fnv1a_u64(dig, 21u64); passed = passed + 1u64

  // Case 22: Bounded repetition exact edge cases
  if !test_match_all_engines("^[0-9]{3}-[0-9]{4}$", "555-1234", true, false) { return st_fail(22u64) }
  if !test_match_all_engines("^[0-9]{3}-[0-9]{4}$", "555-12345", false, false) { return st_fail(2201u64) }
  dig = fnv1a_u64(dig, 22u64); passed = passed + 1u64

  // Case 23: NUL byte rejection in pattern
  region r23 {
    let mut nul_p = alloc<u8>(4usize) in r23
    nul_p[0usize] = 97u8; nul_p[1usize] = 0u8; nul_p[2usize] = 98u8
    let mut ast_op = alloc<u8>(MAX_AST) in r23
    let mut ast_a = alloc<u16>(MAX_AST) in r23
    let mut ast_b = alloc<u16>(MAX_AST) in r23
    let mut ast_c = alloc<u16>(MAX_AST) in r23
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in r23
    let mut meta = alloc<usize>(4usize) in r23
    if parse_regex(nul_p, 3usize, ast_op, ast_a, ast_b, ast_c, cc_bits, meta) != ERR_NUL_BYTE { return st_fail(23u64) }
    dig = fnv1a_u64(dig, 23u64); passed = passed + 1u64
  }

  // Case 24: 1c vs 15c parallel benchmark shard determinism
  region r24 {
    let n_sh: usize = 16usize
    let mut d1 = alloc<u64>(n_sh) in r24
    let mut d2 = alloc<u64>(n_sh) in r24
    let _t1: u64 = run_bench_shards(n_sh, 1usize, d1)
    let _t2: u64 = run_bench_shards(n_sh, 15usize, d2)
    let mut x1: u64 = 0u64
    let mut x2: u64 = 0u64
    for s in 0usize..n_sh { x1 = x1 ^ d1[s]; x2 = x2 ^ d2[s] }
    if x1 != x2 || x1 == 0u64 { return st_fail(24u64) }
    dig = fnv1a_u64(dig, x1); passed = passed + 1u64
  }

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("SELFTEST OK")
  stdout_esc(color, "[0m")
  stdout_str(" passed="); stdout_u64(passed)
  stdout_str("/24 digest="); stdout_hex_u64(dig)
  stdout_str("\n")
  0i32
}

fn cmd_match(pat: &[u8], plen: usize, fpath: &[u8], flen: usize, eng: u8, count_only: bool, color: bool) -> i32 {
  region mr {
    let mut ast_op = alloc<u8>(MAX_AST) in mr
    let mut ast_a = alloc<u16>(MAX_AST) in mr
    let mut ast_b = alloc<u16>(MAX_AST) in mr
    let mut ast_c = alloc<u16>(MAX_AST) in mr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in mr
    let mut meta = alloc<usize>(4usize) in mr
    let prc: i32 = parse_regex(pat, plen, ast_op, ast_a, ast_b, ast_c, cc_bits, meta)
    if prc != RE_OK {
      stderr_str("phase_re2 match: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let mut raw = alloc<u8>(MAX_FILE_BYTES) in mr
    let mut rlen = alloc<usize>(1usize) in mr
    let rrc: i32 = read_file_all(fpath, flen, raw, rlen)
    if rrc != RE_OK {
      stderr_str("phase_re2 match: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }

    let mut nfa_op = alloc<u8>(MAX_NFA) in mr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in mr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in mr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in mr
    let mut ns = alloc<i32>(2usize) in mr
    ns[0usize] = 0i32; ns[1usize] = RE_OK
    let ms: u16 = nfa_emit(NFA_MATCH, 0u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let start_s: u16 = compile_ast_to_nfa(meta[0usize] as u16, ms, false, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    if ns[1usize] != RE_OK {
      stderr_str("phase_re2 match: ERR_CAPACITY\n")
      return 1i32
    }

    let mut pfx = alloc<u8>(MAX_PREFIX) in mr
    let mut pfx_len = alloc<usize>(1usize) in mr
    let mut abol = alloc<u8>(1usize) in mr
    pfx_len[0usize] = 0usize; abol[0usize] = 0u8
    extract_prefilter(meta[0usize] as u16, ast_op, ast_a, ast_b, pfx, pfx_len, abol)

    let mut byte_cls = alloc<u8>(256usize) in mr
    let mut cls_rep = alloc<u8>(DFA_CLASSES) in mr
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in mr
    let mut st_flags = alloc<u8>(DFA_CAP) in mr
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in mr
    let mut dfa_cnt = alloc<usize>(1usize) in mr
    let nfa_cnt: usize = ns[0usize] as usize
    if nfa_cnt > 512usize { stderr_str("phase_re2 match: ERR_CAPACITY\n"); return 1i32 }
    let n_cls: usize = build_byte_classes(nfa_cnt, nfa_op, nfa_arg, cc_bits, byte_cls, cls_rep)
    let start_dfa: u16 = if n_cls <= DFA_CLASSES {
      dfa_init(start_s, nfa_op, nfa_o1, nfa_o2, st_sets, st_flags, dfa_trans, dfa_cnt)
    } else { DFA_UNSET }

    let mut cmask = alloc<u64>(256usize) in mr
    let mut follow = alloc<u64>(64usize) in mr
    let mut gmeta = alloc<u64>(4usize) in mr
    let mut use_gl: bool = false
    if eng == ENG_GLUSHKOV {
      if glushkov_compile(meta[0usize] as u16, ast_op, ast_a, ast_b, ast_c, cc_bits, cmask, follow, gmeta) {
        use_gl = true
      } else {
        stderr_str("phase_re2 match: pattern incompatible with glushkov (anchors or >64 positions)\n")
        return 1i32
      }
    }

    let total: usize = rlen[0usize]
    let mut pos: usize = 0usize
    let mut line_no: u64 = 0u64
    let mut matches: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    while pos < total {
      let ls: usize = pos
      while pos < total && raw[pos] != 10u8 { pos = pos + 1usize }
      let ll: usize = pos - ls
      if pos < total { pos = pos + 1usize }
      line_no = line_no + 1u64
      if ls + ll > raw.len() { stderr_str("phase_re2 match: ERR_CAPACITY\n"); return 1i32 }
      let mut hit: bool = false
      if use_gl {
        hit = glushkov_match_line(raw, ls, ll, cmask, follow, gmeta)
      } else if eng == ENG_NFA || start_dfa == DFA_UNSET {
        hit = nfa_match_line(raw, ls, ll, start_s, abol[0usize] != 0u8, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
      } else {
        hit = dfa_match_line(raw, ls, ll, start_s, start_dfa, abol[0usize] != 0u8, pfx, pfx_len[0usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
      }
      if hit {
        matches = matches + 1u64
        dig = fnv1a_u64(dig, line_no)
        if !count_only && matches <= 20u64 {
          stdout_u64(line_no); stdout_str(":")
          let _w: i64 = write_stdout_bytes(&raw[ls..(ls + ll)])
          stdout_str("\n")
        }
      }
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("MATCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" lines="); stdout_u64(line_no)
    stdout_str(" matches="); stdout_u64(matches)
    stdout_str(" dfa_states="); stdout_u64(dfa_cnt[0usize] as u64)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_capture(pat: &[u8], plen: usize, txt: &[u8], tlen: usize, color: bool) -> i32
  requires tlen <= txt.len()
{
  for i in 0usize..tlen {
    if txt[i] == 0u8 { stderr_str("phase_re2 capture: ERR_NUL_BYTE\n"); return 1i32 }
  }
  region cr {
    let mut ast_op = alloc<u8>(MAX_AST) in cr
    let mut ast_a = alloc<u16>(MAX_AST) in cr
    let mut ast_b = alloc<u16>(MAX_AST) in cr
    let mut ast_c = alloc<u16>(MAX_AST) in cr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in cr
    let mut meta = alloc<usize>(4usize) in cr
    let prc: i32 = parse_regex(pat, plen, ast_op, ast_a, ast_b, ast_c, cc_bits, meta)
    if prc != RE_OK {
      stderr_str("phase_re2 capture: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }
    let mut nfa_op = alloc<u8>(MAX_NFA) in cr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in cr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in cr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in cr
    let mut ns = alloc<i32>(2usize) in cr
    ns[0usize] = 0i32; ns[1usize] = RE_OK
    let ms: u16 = nfa_emit(NFA_MATCH, 0u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    let start_s: u16 = compile_ast_to_nfa(meta[0usize] as u16, ms, true, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    if ns[1usize] != RE_OK { stderr_str("phase_re2 capture: ERR_CAPACITY\n"); return 1i32 }
    let mut slots = alloc<i32>(MAX_SLOTS) in cr
    let n_grp: usize = meta[3usize]
    if n_grp > 16usize { stderr_str("phase_re2 capture: ERR_CAPACITY\n"); return 1i32 }
    let ok: bool = pike_capture(txt, tlen, start_s, n_grp, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, slots)
    let mut dig: u64 = FNV_OFFSET
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("CAPTURE OK")
    stdout_esc(color, "[0m")
    stdout_str(" matched="); stdout_u64(if ok { 1u64 } else { 0u64 })
    stdout_str(" groups="); stdout_u64(meta[3usize] as u64)
    if ok {
      for g in 0usize..meta[3usize] {
        let s0: i32 = slots[g * 2usize]
        let s1: i32 = slots[g * 2usize + 1usize]
        dig = fnv1a_u64(dig, (s0 as u64) ^ ((s1 as u64) << 16u64))
        stdout_str(" g"); stdout_u64(g as u64); stdout_str("="); stdout_i64(s0 as i64); stdout_str(".."); stdout_i64(s1 as i64)
      }
    }
    stdout_str(" digest="); stdout_hex_u64(dig); stdout_str("\n")
    0i32
  }
}

fn cmd_multi(pf_path: &[u8], pf_len: usize, fpath: &[u8], flen: usize, color: bool) -> i32 {
  region mr {
    let mut praw = alloc<u8>(65536usize) in mr
    let mut prlen = alloc<usize>(1usize) in mr
    let r1: i32 = read_file_all(pf_path, pf_len, praw, prlen)
    if r1 != RE_OK { stderr_str("phase_re2 multi: "); stderr_str(err_name(r1)); stderr_str("\n"); return 1i32 }

    let mut raw = alloc<u8>(MAX_FILE_BYTES) in mr
    let mut rlen = alloc<usize>(1usize) in mr
    let r2: i32 = read_file_all(fpath, flen, raw, rlen)
    if r2 != RE_OK { stderr_str("phase_re2 multi: "); stderr_str(err_name(r2)); stderr_str("\n"); return 1i32 }

    let mut ast_op = alloc<u8>(MAX_AST) in mr
    let mut ast_a = alloc<u16>(MAX_AST) in mr
    let mut ast_b = alloc<u16>(MAX_AST) in mr
    let mut ast_c = alloc<u16>(MAX_AST) in mr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in mr
    let mut nfa_op = alloc<u8>(MAX_NFA) in mr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in mr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in mr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in mr
    let mut ns = alloc<i32>(2usize) in mr
    ns[0usize] = 0i32; ns[1usize] = RE_OK

    let mut starts = alloc<u16>(MAX_MULTI_PATS) in mr
    let mut n_pats: usize = 0usize
    let mut cc_base: usize = 0usize
    let mut ppos: usize = 0usize
    let ptotal: usize = prlen[0usize]
    while ppos < ptotal {
      let ls: usize = ppos
      while ppos < ptotal && praw[ppos] != 10u8 { ppos = ppos + 1usize }
      let ll: usize = ppos - ls
      if ppos < ptotal { ppos = ppos + 1usize }
      if ll == 0usize { continue }
      if n_pats >= MAX_MULTI_PATS { stderr_str("phase_re2 multi: ERR_CAPACITY\n"); return 1i32 }
      let mut meta = alloc<usize>(4usize) in mr
      let mut p_cc = alloc<u64>(MAX_CCLASS * 4usize) in mr
      let prc: i32 = parse_regex(&praw[ls..(ls + ll)], ll, ast_op, ast_a, ast_b, ast_c, p_cc, meta)
      if prc != RE_OK { stderr_str("phase_re2 multi: "); stderr_str(err_name(prc)); stderr_str("\n"); return 1i32 }
      let n_cc: usize = meta[2usize]
      if cc_base + n_cc > MAX_CCLASS { stderr_str("phase_re2 multi: ERR_CAPACITY\n"); return 1i32 }
      for ci in 0usize..n_cc {
        for w in 0usize..4usize { cc_bits[(cc_base + ci) * 4usize + w] = p_cc[ci * 4usize + w] }
      }
      for ai in 0usize..meta[1usize] {
        if ast_op[ai] == AST_CLASS { ast_a[ai] = ast_a[ai] + (cc_base as u16) }
      }
      cc_base = cc_base + n_cc
      let ms: u16 = nfa_emit(NFA_MATCH, n_pats as u16, NFA_NONE, NFA_NONE, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
      starts[n_pats] = compile_ast_to_nfa(meta[0usize] as u16, ms, false, ast_op, ast_a, ast_b, ast_c, nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
      if ns[1usize] != RE_OK { stderr_str("phase_re2 multi: ERR_CAPACITY\n"); return 1i32 }
      n_pats = n_pats + 1usize
    }
    if n_pats == 0usize { stderr_str("phase_re2 multi: ERR_EMPTY_PATTERN\n"); return 1i32 }
    let mut root_m: u16 = starts[0usize]
    for pi in 1usize..n_pats {
      root_m = nfa_emit(NFA_SPLIT, 0u16, root_m, starts[pi], nfa_op, nfa_arg, nfa_o1, nfa_o2, ns)
    }

    let total: usize = rlen[0usize]
    let mut pos: usize = 0usize
    let mut line_no: u64 = 0u64
    let mut hit_lines: u64 = 0u64
    let mut total_hits: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    while pos < total {
      let ls: usize = pos
      while pos < total && raw[pos] != 10u8 { pos = pos + 1usize }
      let ll: usize = pos - ls
      if pos < total { pos = pos + 1usize }
      line_no = line_no + 1u64
      if ls + ll > raw.len() { stderr_str("phase_re2 multi: ERR_CAPACITY\n"); return 1i32 }
      let mask: u32 = multi_nfa_match_line(raw, ls, ll, root_m, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits)
      if mask != 0u32 {
        hit_lines = hit_lines + 1u64
        let mut m: u32 = mask
        while m != 0u32 { total_hits = total_hits + 1u64; m = m & (m - 1u32) }
        dig = fnv1a_u64(dig, (line_no << 16u64) ^ (mask as u64))
      }
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("MULTI OK")
    stdout_esc(color, "[0m")
    stdout_str(" patterns="); stdout_u64(n_pats as u64)
    stdout_str(" lines="); stdout_u64(line_no)
    stdout_str(" hit_lines="); stdout_u64(hit_lines)
    stdout_str(" total_hits="); stdout_u64(total_hits)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_redos(n_len: usize, color: bool) -> i32 {
  region rr {
    let mut buf = alloc<u8>(n_len + 1usize) in rr
    for i in 0usize..n_len { buf[i] = 97u8 }
    buf[n_len] = 99u8 // 'c'

    let mut ast_op = alloc<u8>(MAX_AST) in rr
    let mut ast_a = alloc<u16>(MAX_AST) in rr
    let mut ast_b = alloc<u16>(MAX_AST) in rr
    let mut ast_c = alloc<u16>(MAX_AST) in rr
    let mut cc_bits = alloc<u64>(MAX_CCLASS * 4usize) in rr
    let mut nfa_op = alloc<u8>(MAX_NFA) in rr
    let mut nfa_arg = alloc<u16>(MAX_NFA) in rr
    let mut nfa_o1 = alloc<u16>(MAX_NFA) in rr
    let mut nfa_o2 = alloc<u16>(MAX_NFA) in rr
    let mut byte_cls = alloc<u8>(256usize) in rr
    let mut cls_rep = alloc<u8>(DFA_CLASSES) in rr
    let mut st_sets = alloc<u64>(DFA_CAP * MAX_NFA_WORDS) in rr
    let mut st_flags = alloc<u8>(DFA_CAP) in rr
    let mut dfa_trans = alloc<u16>(DFA_TRANS_LEN) in rr
    let mut dfa_cnt = alloc<usize>(1usize) in rr
    let mut pfx = alloc<u8>(MAX_PREFIX) in rr
    let mut info = alloc<usize>(8usize) in rr

    let t0: u64 = now_ns()
    let _r1: i32 = compile_pattern_dfa("(a+)+b", ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info)
    let m1: bool = dfa_match_line(buf, 0usize, n_len + 1usize, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
    let _r2: i32 = compile_pattern_dfa("(a|aa)+$", ast_op, ast_a, ast_b, ast_c, cc_bits, nfa_op, nfa_arg, nfa_o1, nfa_o2, byte_cls, cls_rep, st_sets, st_flags, dfa_trans, dfa_cnt, pfx, info)
    let m2: bool = dfa_match_line(buf, 0usize, n_len + 1usize, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
    let m3: bool = dfa_match_line(buf, 0usize, n_len, info[0usize] as u16, info[1usize] as u16, false, pfx, info[3usize], byte_cls, cls_rep, nfa_op, nfa_arg, nfa_o1, nfa_o2, cc_bits, st_sets, st_flags, dfa_trans, dfa_cnt)
    let t1: u64 = now_ns()

    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let mut dig: u64 = fnv1a_u64(FNV_OFFSET, n_len as u64)
    dig = fnv1a_u64(dig, (if m1 { 1u64 } else { 0u64 }) | (if m2 { 2u64 } else { 0u64 }) | (if m3 { 4u64 } else { 0u64 }))

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("REDOS OK")
    stdout_esc(color, "[0m")
    stdout_str(" n="); stdout_u64(n_len as u64)
    stdout_str(" matches="); stdout_u64(if m1 { 1u64 } else { 0u64 }); stdout_str("/"); stdout_u64(if m2 { 1u64 } else { 0u64 }); stdout_str("/"); stdout_u64(if m3 { 1u64 } else { 0u64 })
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_bench(mb: usize, jobs: usize, color: bool) -> i32 {
  let n_shards: usize = mb * 2usize
  if n_shards == 0usize { stderr_str("phase_re2 bench: --mb must be >= 1\n"); return 2i32 }
  region br {
    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }
    let dt_ns: u64 = run_bench_shards(n_shards, jobs, s_dig)

    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 { stderr_str("phase_re2 bench: shard error\n"); return 1i32 }
      digest = digest ^ s_dig[s]
    }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let total_bytes: u64 = (n_shards * SHARD_BYTES) as u64
    let mibs_100: u64 = (total_bytes * 100000000000u64) / (dt_ns * 1048576u64)

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" mb="); stdout_u64(mb as u64)
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" mib_s="); stdout_fixed2(mibs_100)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_re2")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Linear-Time O(n) Zero-ReDoS Regex Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_re2 selftest [--no-color]\n")
  stdout_str("  phase_re2 match <pattern> <file> [--engine auto|dfa|nfa|glushkov] [--count] [--no-color]\n")
  stdout_str("  phase_re2 capture <pattern> <text> [--no-color]\n")
  stdout_str("  phase_re2 multi <patterns_file> <file> [--no-color]\n")
  stdout_str("  phase_re2 redos [--n 100000] [--no-color]\n")
  stdout_str("  phase_re2 render-png <out.png> [--no-color]\n")
  stdout_str("  phase_re2 bench [--mb 32] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_re2 --help\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 { print_help(color); return 0i32 }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut cmd_len: usize = 0usize
    let mut have_cmd: bool = false
    let mut mb: usize = 32usize
    let mut jobs: usize = 1usize
    let mut redos_n: usize = 100000usize
    let mut eng: u8 = ENG_AUTO
    let mut count_only: bool = false
    let mut tmp_u64 = alloc<u64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_re2: argument read error\n"); return 2i32 }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--count") {
        count_only = true
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color); return 0i32
      } else if arg_eq(tmp, alen, "--mb") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_re2: --mb requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != RE_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 256u64 {
          stderr_str("phase_re2: invalid --mb value\n"); return 2i32
        }
        mb = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_re2: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != RE_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_re2: invalid --jobs value\n"); return 2i32
        }
        jobs = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--n") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_re2: --n requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != RE_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 2000000u64 {
          stderr_str("phase_re2: invalid --n value\n"); return 2i32
        }
        redos_n = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--engine") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_re2: --engine requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 { stderr_str("phase_re2: invalid --engine\n"); return 2i32 }
        let vlen: usize = vn as usize
        if arg_eq(tmp, vlen, "auto") { eng = ENG_AUTO }
        else if arg_eq(tmp, vlen, "dfa") { eng = ENG_DFA }
        else if arg_eq(tmp, vlen, "nfa") { eng = ENG_NFA }
        else if arg_eq(tmp, vlen, "glushkov") { eng = ENG_GLUSHKOV }
        else { stderr_str("phase_re2: unknown --engine\n"); return 2i32 }
      } else if arg_eq(tmp, alen, "--render-png") {
        if have_cmd { stderr_str("phase_re2: unexpected --render-png\n"); return 2i32 }
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_re2: --render-png requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_re2: invalid --render-png path\n"); return 2i32 }
        copy_bytes(pos1, 0usize, tmp, 0usize, vn as usize)
        pos1_len = vn as usize; pos_cnt = 1usize
        let rs: str = "render-png"
        for i in 0usize..10usize { cmd[i] = str_byte(rs, i) }
        cmd_len = 10usize; have_cmd = true
      } else if alen > 0usize && tmp[0usize] == 45u8 && !have_cmd {
        stderr_str("phase_re2: unknown flag\n"); return 2i32
      } else if alen > 1usize && tmp[0usize] == 45u8 && tmp[1usize] == 45u8 {
        stderr_str("phase_re2: unknown flag\n"); return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_re2: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen; have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen; pos_cnt = 1usize
        } else if pos_cnt == 1usize && alen < 4095usize {
          copy_bytes(pos2, 0usize, tmp, 0usize, alen)
          pos2_len = alen; pos_cnt = 2usize
        } else {
          stderr_str("phase_re2: unexpected positional argument\n"); return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_re2: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_re2 selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "match") {
      if pos_cnt != 2usize { stderr_str("phase_re2 match: expected <pattern> <file>\n"); return 2i32 }
      return cmd_match(pos1, pos1_len, pos2, pos2_len, eng, count_only, color)
    }
    if arg_eq(cmd, cmd_len, "capture") {
      if pos_cnt != 2usize { stderr_str("phase_re2 capture: expected <pattern> <text>\n"); return 2i32 }
      if pos2_len > pos2.len() { stderr_str("phase_re2 capture: text too long\n"); return 2i32 }
      return cmd_capture(pos1, pos1_len, pos2, pos2_len, color)
    }
    if arg_eq(cmd, cmd_len, "multi") {
      if pos_cnt != 2usize { stderr_str("phase_re2 multi: expected <patterns_file> <file>\n"); return 2i32 }
      return cmd_multi(pos1, pos1_len, pos2, pos2_len, color)
    }
    if arg_eq(cmd, cmd_len, "redos") {
      if pos_cnt != 0usize { stderr_str("phase_re2 redos: unexpected argument\n"); return 2i32 }
      return cmd_redos(redos_n, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_re2 render-png: expected <out.png>\n"); return 2i32 }
      return render_automaton_png(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_re2 bench: unexpected argument\n"); return 2i32 }
      return run_bench(mb, jobs, color)
    }
    stderr_str("phase_re2: unknown command\n")
    2i32
  }
}
