// phase_tsfmt.ph - Pure-Phase Zero-Unsafe JS/TS/JSON/CSS Formatter, Minifier & Validator
//
// Features:
//   - Single-pass flat-SoA lexer with 256-byte LUT (BCE-elided), strict UTF-8 validation,
//     strings (single/double/template backtick literals w/ nested ${...} & escapes),
//     regex vs division disambiguation (including if/while/for condition parens),
//     line/block comments, TS types/generics/decorators, numeric separators, Unicode idents.
//   - Deterministic Wadler-Lindig width-aware pretty-printer (`fmt`, --width 40..200,
//     --indent, --single-quote/--double-quote, --semi/--no-semi, --trailing-comma),
//     comment preservation, and strict idempotence (`fmt(fmt(x)) == fmt(x)`).
//   - Real Minifier (`minify`): comment/whitespace stripping, safe constant folding
//     (int arithmetic, boolean ops, string concat, safe grouping parens), CSS hex
//     shortening, and ASI-aware dead-code-safe semicolon elision (verified via node --check).
//   - Strict syntax validator (`check`): balanced delimiters, depth cap (128), strict
//     RFC 8259 JSON grammar, CSS block/rule validation, exact line:col diagnostics.
//   - Stops with an error on: malformed input, unclosed strings/templates/comments/regex,
//     bad escapes/numbers, NUL bytes, invalid UTF-8, depth bombs, or exceeded caps exit
//     rc=1 on stderr (stdout=0 B); unknown CLI flags/commands exit rc=2 (stdout=0 B).
//   - Matched 1c & 15c (`par for` 120-chunk) 50+ MiB mixed JS/TS/JSON/CSS corpus benchmark.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen).

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Modes, Error Codes, Token Kinds, Doc IR & LUT Bits
// ============================================================================

const MODE_AUTO: u8 = 0u8
const MODE_JS: u8 = 1u8
const MODE_TS: u8 = 2u8
const MODE_JSON: u8 = 3u8
const MODE_CSS: u8 = 4u8

const TC_NONE: u8 = 0u8
const TC_ES5: u8 = 1u8
const TC_ALL: u8 = 2u8

const OK: i32 = 0i32
const ERR_NUL: i32 = -1i32
const ERR_UTF8: i32 = -2i32
const ERR_UNCLOSED_STR: i32 = -3i32
const ERR_UNCLOSED_TMPL: i32 = -4i32
const ERR_UNCLOSED_COMMENT: i32 = -5i32
const ERR_UNCLOSED_REGEX: i32 = -6i32
const ERR_BAD_ESCAPE: i32 = -7i32
const ERR_BAD_NUMBER: i32 = -8i32
const ERR_BAD_REGEX: i32 = -9i32
const ERR_BAD_CHAR: i32 = -10i32
const ERR_UNMATCHED_DELIM: i32 = -11i32
const ERR_DEPTH: i32 = -12i32
const ERR_SYNTAX: i32 = -13i32
const ERR_JSON_STRICT: i32 = -14i32
const ERR_CAP: i32 = -15i32
const ERR_IO: i32 = -16i32

// Token kinds
const TK_EOF: u8 = 0u8
const TK_IDENT: u8 = 1u8
const TK_NUM: u8 = 2u8
const TK_STR: u8 = 3u8
const TK_TMPL_NO_SUB: u8 = 4u8
const TK_TMPL_HEAD: u8 = 5u8
const TK_TMPL_MIDDLE: u8 = 6u8
const TK_TMPL_TAIL: u8 = 7u8
const TK_REGEX: u8 = 8u8
const TK_LINE_COMMENT: u8 = 9u8
const TK_BLOCK_COMMENT: u8 = 10u8
const TK_LBRACE: u8 = 11u8
const TK_RBRACE: u8 = 12u8
const TK_LPAREN: u8 = 13u8
const TK_RPAREN: u8 = 14u8
const TK_LBRACK: u8 = 15u8
const TK_RBRACK: u8 = 16u8
const TK_SEMI: u8 = 17u8
const TK_COMMA: u8 = 18u8
const TK_DOT: u8 = 19u8
const TK_COLON: u8 = 20u8
const TK_QUESTION: u8 = 21u8
const TK_ARROW: u8 = 22u8
const TK_SPREAD: u8 = 23u8
const TK_OP: u8 = 24u8
const TK_UNARY_OP: u8 = 25u8
const TK_OPT_CHAIN: u8 = 26u8
const TK_AT: u8 = 27u8
const TK_HASH: u8 = 28u8
const TK_CSS_DIM: u8 = 29u8
const TK_CSS_HEX: u8 = 30u8
const TK_CSS_IDENT: u8 = 31u8
const TK_CSS_AT: u8 = 32u8
const TK_CSS_BANG: u8 = 33u8

// Token flags
const TF_NL_BEFORE: u8 = 1u8
const TF_BLANK_BEFORE: u8 = 2u8
const TF_SPACE_BEFORE: u8 = 4u8
const TF_KW: u8 = 8u8
const TF_EXPR_KW: u8 = 16u8
const TF_COND_KW: u8 = 32u8
const TF_GENERIC_OPEN: u8 = 64u8
const TF_GENERIC_CLOSE: u8 = 128u8

// Extra per-token metadata bits (stored in tok_meta)
const TM_BRACE_OBJ: u8 = 1u8
const TM_BRACE_BLOCK: u8 = 2u8
const TM_UNARY_SIGN: u8 = 4u8
const TM_FOR_PAREN: u8 = 8u8
const TM_TERNARY_Q: u8 = 16u8
const TM_TERNARY_COLON: u8 = 32u8
const TM_TS_OPT_Q: u8 = 64u8
const TM_GROUP_PAREN: u8 = 128u8

// Character class LUT bits
const CC_WS: u8 = 1u8
const CC_NL: u8 = 2u8
const CC_DIGIT: u8 = 4u8
const CC_HEX: u8 = 8u8
const CC_ID_START: u8 = 16u8
const CC_ID_CONT: u8 = 32u8
const CC_CSS_CONT: u8 = 64u8
const CC_HIGH: u8 = 128u8

// Wadler-Lindig Doc IR opcodes
const DOC_TEXT: u8 = 1u8         // slice from src: a=off, b=len
const DOC_LIT: u8 = 2u8          // static literal ID in a
const DOC_STR_NORM: u8 = 3u8     // quote-normalized string: a=off, b=len
const DOC_LINE: u8 = 4u8         // " " when flat, "\n"+indent when break
const DOC_SOFTLINE: u8 = 5u8     // "" when flat, "\n"+indent when break
const DOC_HARDLINE: u8 = 6u8     // always "\n"+indent, forces enclosing group break
const DOC_BLANKLINE: u8 = 7u8    // always "\n\n"+indent, forces break
const DOC_GROUP_BEGIN: u8 = 8u8  // a=flat_width (computed in O(N) pass)
const DOC_GROUP_END: u8 = 9u8
const DOC_INDENT: u8 = 10u8      // indent += indent_w
const DOC_DEDENT: u8 = 11u8      // indent -= indent_w
const DOC_TRAIL_COMMA: u8 = 12u8 // "" when flat, "," when break

// Static literal IDs for DOC_LIT (zero copy, zero allocation)
const LIT_SPACE: u32 = 0u32
const LIT_LBRACE: u32 = 1u32
const LIT_RBRACE: u32 = 2u32
const LIT_LBRACK: u32 = 3u32
const LIT_RBRACK: u32 = 4u32
const LIT_LPAREN: u32 = 5u32
const LIT_RPAREN: u32 = 6u32
const LIT_COMMA: u32 = 7u32
const LIT_COLON: u32 = 8u32
const LIT_COLON_SP: u32 = 9u32
const LIT_SEMI: u32 = 10u32
const LIT_SP_LBRACE: u32 = 11u32
const LIT_EMPTY_OBJ: u32 = 12u32
const LIT_EMPTY_ARR: u32 = 13u32
const LIT_SP_COLON_SP: u32 = 14u32
const LIT_SP_Q_SP: u32 = 15u32
const LIT_BANG_IMP: u32 = 16u32
const LIT_COMMA_SP: u32 = 17u32

const INF_WIDTH: u32 = 1000000000u32
const MAX_DEPTH: usize = 128usize
const MAX_CLI_FILE: usize = 16777216usize // 16 MiB
const BENCH_N_CHUNKS: usize = 64usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Status array indices: [0]=err_code, [1]=err_line, [2]=err_col, [3]=n_toks, [4]=out_len
const ST_ERR: usize = 0usize
const ST_LINE: usize = 1usize
const ST_COL: usize = 2usize
const ST_TOKS: usize = 3usize
const ST_OUT: usize = 4usize

// Config array indices: [0]=mode, [1]=width, [2]=indent, [3]=single_quote, [4]=semi, [5]=trailing_comma
const CFG_MODE: usize = 0usize
const CFG_WIDTH: usize = 1usize
const CFG_INDENT: usize = 2usize
const CFG_SQUOTE: usize = 3usize
const CFG_SEMI: usize = 4usize
const CFG_TCOMMA: usize = 5usize

// ============================================================================
// 2. Lookup Tables, Low-Level I/O, ANSI NO_COLOR, Fast Copy & Hashing
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_NUL { return "ERR_NUL_BYTE" }
  if rc == ERR_UTF8 { return "ERR_INVALID_UTF8" }
  if rc == ERR_UNCLOSED_STR { return "ERR_UNCLOSED_STRING" }
  if rc == ERR_UNCLOSED_TMPL { return "ERR_UNCLOSED_TEMPLATE" }
  if rc == ERR_UNCLOSED_COMMENT { return "ERR_UNCLOSED_COMMENT" }
  if rc == ERR_UNCLOSED_REGEX { return "ERR_UNCLOSED_REGEX" }
  if rc == ERR_BAD_ESCAPE { return "ERR_INVALID_ESCAPE" }
  if rc == ERR_BAD_NUMBER { return "ERR_INVALID_NUMBER" }
  if rc == ERR_BAD_REGEX { return "ERR_INVALID_REGEX_FLAGS" }
  if rc == ERR_BAD_CHAR { return "ERR_UNEXPECTED_CHAR" }
  if rc == ERR_UNMATCHED_DELIM { return "ERR_UNMATCHED_DELIMITER" }
  if rc == ERR_DEPTH { return "ERR_MAX_DEPTH_EXCEEDED" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX_ERROR" }
  if rc == ERR_JSON_STRICT { return "ERR_JSON_RFC8259" }
  if rc == ERR_CAP { return "ERR_CAPACITY_EXCEEDED" }
  if rc == ERR_IO { return "ERR_IO_ERROR" }
  "ERR_UNKNOWN"
}

fn mode_name(m: u8) -> str {
  if m == MODE_JS { return "js" }
  if m == MODE_TS { return "ts" }
  if m == MODE_JSON { return "json" }
  if m == MODE_CSS { return "css" }
  "auto"
}

fn init_char_cls(cls: &mut [u8]) -> ()
  requires cls.len >= 256
{
  for i in 0usize..256usize {
    let mut v: u8 = 0u8
    if i == 32usize || i == 9usize || i == 11usize || i == 12usize { v = v | CC_WS }
    if i == 10usize || i == 13usize { v = v | CC_NL }
    if i >= 48usize && i <= 57usize {
      v = v | CC_DIGIT | CC_HEX | CC_ID_CONT | CC_CSS_CONT
    }
    if (i >= 65usize && i <= 70usize) || (i >= 97usize && i <= 102usize) {
      v = v | CC_HEX
    }
    if (i >= 65usize && i <= 90usize) || (i >= 97usize && i <= 122usize) || i == 95usize || i == 36usize {
      v = v | CC_ID_START | CC_ID_CONT | CC_CSS_CONT
    }
    if i == 45usize {
      v = v | CC_CSS_CONT
    }
    if i >= 128usize {
      v = v | CC_HIGH | CC_ID_START | CC_ID_CONT | CC_CSS_CONT
    }
    cls[i] = v
  }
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
  let cap: usize = buf.len()
  if val == 0u64 {
    if off < cap { buf[off] = 48u8 }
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
    while w < n && off + w < cap {
      buf[off + w] = tmp[n - 1usize - w]
      w = w + 1usize
    }
    return w
  }
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    stdout_slice(b, 0usize, n)
  }
}

fn stderr_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
    if n > 0usize {
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
      stderr_flush()
    }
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

fn stdout_fixed3(v_milli: u64) -> () {
  let whole: u64 = v_milli / 1000u64
  let frac: u64 = v_milli % 1000u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 100u64 { stdout_str("0") }
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> ()
  requires doff + len <= dst.len
  requires soff + len <= src.len
{
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn copy_str_to(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  if doff + n > dst.len() { return 0usize }
  for i in 0usize..n {
    dst[doff + i] = str_byte(s, i)
  }
  return n
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len != slen { return false }
  if off + len > buf.len() { return false }
  for i in 0usize..slen {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  return true
}

fn bytes_eq_at(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool
  requires aoff + len <= a.len
  requires boff + len <= b.len
{
  let mut i: usize = 0usize
  while i + 4usize <= len {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    i = i + 4usize
  }
  while i < len {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  return true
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
  return h
}

fn fnv1a_slice(buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len
{
  let mut h: u64 = FNV_OFFSET
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
  }
  return h
}

fn parse_u64_strict(buf: &[u8], len: usize, ok: &mut [bool]) -> u64
  requires len <= buf.len
  requires ok.len >= 1
{
  if len == 0usize || len > 19usize {
    ok[0usize] = false
    return 0u64
  }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 {
      ok[0usize] = false
      return 0u64
    }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  ok[0usize] = true
  return v
}

fn read_file_bounded(path: &[u8], plen: usize, dst: &mut [u8], max_bytes: usize) -> i64 {
  if plen == 0usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_bytes || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    if sz > (max_bytes as i64) { return -2i64 }
    return -1i64
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> i32 {
  if plen == 0usize || plen > path.len() || len > src.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32) // 0644
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return OK
}

fn detect_mode_from_path(path: &[u8], plen: usize) -> u8 {
  if plen >= 5usize && slice_eq_str(path, plen - 5usize, 5usize, ".json") { return MODE_JSON }
  if plen >= 4usize && slice_eq_str(path, plen - 4usize, 4usize, ".css") { return MODE_CSS }
  if plen >= 3usize && slice_eq_str(path, plen - 3usize, 3usize, ".ts") { return MODE_TS }
  if plen >= 4usize && (slice_eq_str(path, plen - 4usize, 4usize, ".tsx") || slice_eq_str(path, plen - 4usize, 4usize, ".mts") || slice_eq_str(path, plen - 4usize, 4usize, ".cts")) {
    return MODE_TS
  }
  return MODE_JS
}

// ============================================================================
// 3. Monotonic Zero-BCE Fast Scanners, UTF-8/Escape Helpers & Unified Lexer
// ============================================================================

// Monotonic ASCII fast-scanners: `phasec verify` statically elides 100% of bounds checks!
fn fast_scan_ws_ascii(src: &[u8], pos: usize, end: usize) -> usize
  requires end <= src.len
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c != 32u8 && c != 9u8 { break }
    p = p + 1usize
  }
  return p
}

fn fast_scan_ident_ascii(src: &[u8], pos: usize, end: usize, cls: &[u8]) -> usize
  requires end <= src.len
  requires cls.len >= 256
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c >= 128u8 || (cls[c as usize] & CC_ID_CONT) == 0u8 { break }
    p = p + 1usize
  }
  return p
}

fn fast_scan_css_ascii(src: &[u8], pos: usize, end: usize, cls: &[u8]) -> usize
  requires end <= src.len
  requires cls.len >= 256
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c >= 128u8 || (cls[c as usize] & CC_CSS_CONT) == 0u8 { break }
    p = p + 1usize
  }
  return p
}

fn fast_scan_digits(src: &[u8], pos: usize, end: usize) -> usize
  requires end <= src.len
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c < 48u8 || c > 57u8 { break }
    p = p + 1usize
  }
  return p
}

fn fast_scan_str_ascii(src: &[u8], pos: usize, end: usize, quote: u8) -> usize
  requires end <= src.len
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c < 32u8 || c >= 128u8 || c == quote || c == 92u8 { break }
    p = p + 1usize
  }
  return p
}

fn fast_scan_line_ascii(src: &[u8], pos: usize, end: usize) -> usize
  requires end <= src.len
{
  let mut p: usize = pos
  while p < end {
    let c: u8 = src[p]
    if c == 0u8 || c == 10u8 || c == 13u8 || c >= 128u8 { break }
    p = p + 1usize
  }
  return p
}

fn set_err(st: &mut [i64], code: i32, line: u32, col: u32) -> i32
  requires st.len >= 5
{
  st[0usize] = code as i64
  st[1usize] = line as i64
  st[2usize] = col as i64
  return code
}

// Returns byte length (2..4) of valid UTF-8 sequence at src[pos], or 0 on invalid UTF-8
fn utf8_seq_len(src: &[u8], pos: usize, end: usize) -> usize
  requires end <= src.len
{
  if pos >= end { return 0usize }
  let b0: u8 = src[pos]
  if b0 < 128u8 { return 1usize }
  if b0 >= 194u8 && b0 <= 223u8 {
    if pos + 1usize >= end { return 0usize }
    let b1: u8 = src[pos + 1usize]
    if b1 < 128u8 || b1 > 191u8 { return 0usize }
    return 2usize
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if pos + 2usize >= end { return 0usize }
    let b1: u8 = src[pos + 1usize]
    let b2: u8 = src[pos + 2usize]
    if b2 < 128u8 || b2 > 191u8 { return 0usize }
    if b0 == 224u8 {
      if b1 < 160u8 || b1 > 191u8 { return 0usize }
    } else if b0 == 237u8 {
      // Reject UTF-16 surrogates U+D800..U+DFFF
      if b1 < 128u8 || b1 > 159u8 { return 0usize }
    } else {
      if b1 < 128u8 || b1 > 191u8 { return 0usize }
    }
    return 3usize
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if pos + 3usize >= end { return 0usize }
    let b1: u8 = src[pos + 1usize]
    let b2: u8 = src[pos + 2usize]
    let b3: u8 = src[pos + 3usize]
    if b2 < 128u8 || b2 > 191u8 || b3 < 128u8 || b3 > 191u8 { return 0usize }
    if b0 == 240u8 {
      if b1 < 144u8 || b1 > 191u8 { return 0usize }
    } else if b0 == 244u8 {
      if b1 < 128u8 || b1 > 143u8 { return 0usize }
    } else {
      if b1 < 128u8 || b1 > 191u8 { return 0usize }
    }
    return 4usize
  }
  return 0usize
}

// Pure byte-sequence matchers (zero str_byte calls, 100% par-for pure, load_le32 fast!)
fn eq2(b: &[u8], o: usize, c0: u8, c1: u8) -> bool {
  if o + 2usize > b.len() { return false }
  return b[o] == c0 && b[o + 1usize] == c1
}

fn eq3(b: &[u8], o: usize, c0: u8, c1: u8, c2: u8) -> bool {
  if o + 3usize > b.len() { return false }
  return b[o] == c0 && b[o + 1usize] == c1 && b[o + 2usize] == c2
}

fn eq4(b: &[u8], o: usize, w: u32) -> bool {
  if o + 4usize > b.len() { return false }
  return load_le32(b, o) == w
}

fn eq5(b: &[u8], o: usize, w0: u32, c4: u8) -> bool {
  if o + 5usize > b.len() { return false }
  return load_le32(b, o) == w0 && b[o + 4usize] == c4
}

fn eq6(b: &[u8], o: usize, w0: u32, c4: u8, c5: u8) -> bool {
  if o + 6usize > b.len() { return false }
  return load_le32(b, o) == w0 && b[o + 4usize] == c4 && b[o + 5usize] == c5
}

fn eq7(b: &[u8], o: usize, w0: u32, c4: u8, c5: u8, c6: u8) -> bool {
  if o + 7usize > b.len() { return false }
  return load_le32(b, o) == w0 && b[o + 4usize] == c4 && b[o + 5usize] == c5 && b[o + 6usize] == c6
}

fn eq8(b: &[u8], o: usize, w0: u32, w1: u32) -> bool {
  if o + 8usize > b.len() { return false }
  return load_le32(b, o) == w0 && load_le32(b, o + 4usize) == w1
}

fn eq9(b: &[u8], o: usize, w0: u32, w1: u32, c8: u8) -> bool {
  if o + 9usize > b.len() { return false }
  return load_le32(b, o) == w0 && load_le32(b, o + 4usize) == w1 && b[o + 8usize] == c8
}

fn eq10(b: &[u8], o: usize, w0: u32, w1: u32, c8: u8, c9: u8) -> bool {
  if o + 10usize > b.len() { return false }
  return load_le32(b, o) == w0 && load_le32(b, o + 4usize) == w1 && b[o + 8usize] == c8 && b[o + 9usize] == c9
}

// Little-endian 4-byte ASCII packing helper: c0 | (c1<<8) | (c2<<16) | (c3<<24)
const W_ELSE: u32 = 1702063205u32 // "else"
const W_ENUM: u32 = 1836412517u32 // "enum"
const W_CASE: u32 = 1702060387u32 // "case"
const W_VOID: u32 = 1684631414u32 // "void"
const W_WITH: u32 = 1752459639u32 // "with"
const W_TYPE: u32 = 1701869940u32 // "type"
const W_TRUE: u32 = 1702195828u32 // "true"
const W_THIS: u32 = 1936287860u32 // "this"
const W_NULL: u32 = 1819047278u32 // "null"
const W_FROM: u32 = 1836020326u32 // "from"
const W_CONS: u32 = 1936617315u32 // "cons"
const W_CLAS: u32 = 1935764579u32 // "clas"
const W_CATC: u32 = 1668571491u32 // "catc"
const W_WHIL: u32 = 1818847351u32 // "whil"
const W_THRO: u32 = 1869768820u32 // "thro"
const W_AWAI: u32 = 1767995233u32 // "awai"
const W_ASYN: u32 = 1853453153u32 // "asyn"
const W_YIEL: u32 = 1818585465u32 // "yiel"
const W_BREA: u32 = 1634038370u32 // "brea"
const W_FALS: u32 = 1936482662u32 // "fals"
const W_SUPE: u32 = 1701868915u32 // "supe"
const W_KEYO: u32 = 1869964651u32 // "keyo"
const W_RETU: u32 = 1970562418u32 // "retu"
const W_DELE: u32 = 1701602660u32 // "dele"
const W_EXPO: u32 = 1869641829u32 // "expo"
const W_IMPO: u32 = 1869639017u32 // "impo"
const W_SWIT: u32 = 1953068915u32 // "swit"
const W_STAT: u32 = 1952543859u32 // "stat"
const W_PUBL: u32 = 1818391920u32 // "publ"
const W_DEFA: u32 = 1634100580u32 // "defa"
const W_DECL: u32 = 1818453348u32 // "decl"
const W_EXTE: u32 = 1702131813u32 // "exte"
const W_FINA: u32 = 1634625894u32 // "fina"
const W_PRIV: u32 = 1986622064u32 // "priv"
const W_FUNC: u32 = 1668183398u32 // "func"
const W_TION: u32 = 1852795252u32 // "tion"
const W_CONT: u32 = 1953394531u32 // "cont"
const W_INUE: u32 = 1702194793u32 // "inue"
const W_READ: u32 = 1684104562u32 // "read"
const W_ONLY: u32 = 2037149295u32 // "only"
const W_ABST: u32 = 1953718881u32 // "abst"
const W_RACT: u32 = 1952670066u32 // "ract"
const W_DEBU: u32 = 1969382756u32 // "debu"
const W_GGER: u32 = 1919248231u32 // "gger"
const W_INTE: u32 = 1702129257u32 // "inte"
const W_RFAC: u32 = 1667327602u32 // "rfac"
const W_PROT: u32 = 1953460848u32 // "prot"
const W_ECTE: u32 = 1702126437u32 // "ecte"
const W_NAME: u32 = 1701667182u32 // "name"
const W_SPAC: u32 = 1667330163u32 // "spac"
const W_SATI: u32 = 1769234803u32 // "sati"
const W_SFIE: u32 = 1701406323u32 // "sfie"
const W_INST: u32 = 1953721961u32 // "inst"
const W_ANCE: u32 = 1701015137u32 // "ance"
const W_IMPL: u32 = 1819307369u32 // "impl"
const W_EMEN: u32 = 1852140901u32 // "emen"
const W_CALC: u32 = 1668047203u32 // "calc"
const W_CLAM: u32 = 1835101283u32 // "clam"
const W_ATME: u32 = 1701670208u32 // "@med" -> wait: 64 + 109*256 + 101*65536 + 100*16777216 = 1684368704
const W_ATMD: u32 = 1684368704u32 // "@med"
const W_ATSU: u32 = 1969976128u32 // "@sup" -> 64 + 115*256 + 117*65536 + 112*16777216 = 1886745408
const W_ATSP: u32 = 1886745408u32 // "@sup"
const W_PORT: u32 = 1953656688u32 // "port"
const W_ATKE: u32 = 1701539904u32 // "@key" -> 64 + 107*256 + 101*65536 + 121*16777216 = 2036690240
const W_ATKY: u32 = 2036690240u32 // "@key"
const W_FRAM: u32 = 1835102822u32 // "fram"
const W_ATLA: u32 = 1634492480u32 // "@lay" -> 64 + 108*256 + 97*65536 + 121*16777216 = 2036427840
const W_ATLY: u32 = 2036427840u32 // "@lay"
const W_ATCO: u32 = 1868783424u32 // "@con" -> 64 + 99*256 + 111*65536 + 110*16777216 = 1852793664
const W_ATCN: u32 = 1852793664u32 // "@con"
const W_TAIN: u32 = 1852400004u32 // "tain" -> 116 + 97*256 + 105*65536 + 110*16777216 = 1852400244
const W_TAIN4: u32 = 1852400244u32 // "tain"

fn is_true_bytes(b: &[u8], o: usize, l: usize) -> bool { return l == 4usize && eq4(b, o, W_TRUE) }
fn is_false_bytes(b: &[u8], o: usize, l: usize) -> bool { return l == 5usize && eq5(b, o, W_FALS, 101u8) }
fn is_null_bytes(b: &[u8], o: usize, l: usize) -> bool { return l == 4usize && eq4(b, o, W_NULL) }

fn write_true_bytes(dst: &mut [u8], pos: usize) -> usize {
  if pos + 4usize > dst.len() { return 0usize }
  store_le32(dst, pos, W_TRUE)
  return 4usize
}

fn write_false_bytes(dst: &mut [u8], pos: usize) -> usize {
  if pos + 5usize > dst.len() { return 0usize }
  store_le32(dst, pos, W_FALS)
  dst[pos + 4usize] = 101u8
  return 5usize
}

fn write_bang_imp_bytes(dst: &mut [u8], pos: usize, cap: usize, with_sp: bool) -> usize
  requires cap <= dst.len
{
  let need: usize = if with_sp { 11usize } else { 10usize }
  if pos + 11usize <= cap {
    let mut p: usize = pos
    if with_sp { dst[p] = 32u8; p = p + 1usize }
    store_le32(dst, p, 1886218529u32)        // "!imp"
    store_le32(dst, p + 4usize, 1635021423u32) // "orta"
    dst[p + 8usize] = 110u8
    dst[p + 9usize] = 116u8
    return need
  }
  return 0usize
}

// Classify JS/TS keywords by length + load_le32 (100% pure, zero str_byte, BCE-elided!)
fn classify_jsts_kw(src: &[u8], off: usize, len: usize) -> u8
  requires off + len <= src.len
{
  if len < 2usize || len > 10usize { return 0u8 }
  let c0: u8 = src[off]
  if len == 2usize {
    let c1: u8 = src[off + 1usize]
    if c0 == 105u8 {
      if c1 == 102u8 { return TF_KW | TF_COND_KW }
      if c1 == 110u8 { return TF_KW | TF_EXPR_KW }
    }
    if c0 == 100u8 && c1 == 111u8 { return TF_KW | TF_EXPR_KW }
    if c0 == 111u8 && c1 == 102u8 { return TF_KW | TF_EXPR_KW }
    if c0 == 97u8 && c1 == 115u8 { return TF_KW }
    return 0u8
  }
  if len == 3usize {
    let c1: u8 = src[off + 1usize]
    let c2: u8 = src[off + 2usize]
    if c0 == 108u8 && c1 == 101u8 && c2 == 116u8 { return TF_KW }
    if c0 == 118u8 && c1 == 97u8 && c2 == 114u8 { return TF_KW }
    if c0 == 102u8 && c1 == 111u8 && c2 == 114u8 { return TF_KW | TF_COND_KW }
    if c0 == 110u8 && c1 == 101u8 && c2 == 119u8 { return TF_KW | TF_EXPR_KW }
    if c0 == 116u8 && c1 == 114u8 && c2 == 121u8 { return TF_KW }
    if c0 == 103u8 && c1 == 101u8 && c2 == 116u8 { return TF_KW }
    if c0 == 115u8 && c1 == 101u8 && c2 == 116u8 { return TF_KW }
    return 0u8
  }
  if len == 4usize {
    let w: u32 = load_le32(src, off)
    if w == W_ELSE || w == W_CASE || w == W_VOID { return TF_KW | TF_EXPR_KW }
    if w == W_WITH { return TF_KW | TF_COND_KW }
    if w == W_ENUM || w == W_TYPE || w == W_TRUE || w == W_THIS || w == W_NULL || w == W_FROM { return TF_KW }
    return 0u8
  }
  if len == 5usize {
    let w: u32 = load_le32(src, off)
    let c4: u8 = src[off + 4usize]
    if w == W_CONS && c4 == 116u8 { return TF_KW }
    if w == W_CLAS && c4 == 115u8 { return TF_KW }
    if w == W_CATC && c4 == 104u8 { return TF_KW | TF_COND_KW }
    if w == W_WHIL && c4 == 101u8 { return TF_KW | TF_COND_KW }
    if w == W_THRO && c4 == 119u8 { return TF_KW | TF_EXPR_KW }
    if w == W_AWAI && c4 == 116u8 { return TF_KW | TF_EXPR_KW }
    if w == W_ASYN && c4 == 99u8 { return TF_KW }
    if w == W_YIEL && c4 == 100u8 { return TF_KW | TF_EXPR_KW }
    if w == W_BREA && c4 == 107u8 { return TF_KW }
    if w == W_FALS && c4 == 101u8 { return TF_KW }
    if w == W_SUPE && c4 == 114u8 { return TF_KW }
    if w == W_KEYO && c4 == 102u8 { return TF_KW }
    return 0u8
  }
  if len == 6usize {
    let w: u32 = load_le32(src, off)
    let c4: u8 = src[off + 4usize]
    let c5: u8 = src[off + 5usize]
    if w == W_RETU && c4 == 114u8 && c5 == 110u8 { return TF_KW | TF_EXPR_KW }
    if w == W_TYPE && c4 == 111u8 && c5 == 102u8 { return TF_KW | TF_EXPR_KW }
    if w == W_DELE && c4 == 116u8 && c5 == 101u8 { return TF_KW | TF_EXPR_KW }
    if w == W_EXPO && c4 == 114u8 && c5 == 116u8 { return TF_KW | TF_EXPR_KW }
    if w == W_IMPO && c4 == 114u8 && c5 == 116u8 { return TF_KW }
    if w == W_SWIT && c4 == 99u8 && c5 == 104u8 { return TF_KW | TF_COND_KW }
    if w == W_STAT && c4 == 105u8 && c5 == 99u8 { return TF_KW }
    if w == W_PUBL && c4 == 105u8 && c5 == 99u8 { return TF_KW }
    return 0u8
  }
  if len == 7usize {
    let w: u32 = load_le32(src, off)
    let c4: u8 = src[off + 4usize]
    let c5: u8 = src[off + 5usize]
    let c6: u8 = src[off + 6usize]
    if w == W_DEFA && c4 == 117u8 && c5 == 108u8 && c6 == 116u8 { return TF_KW | TF_EXPR_KW }
    if w == W_DECL && c4 == 97u8 && c5 == 114u8 && c6 == 101u8 { return TF_KW }
    if w == W_EXTE && c4 == 110u8 && c5 == 100u8 && c6 == 115u8 { return TF_KW }
    if w == W_FINA && c4 == 108u8 && c5 == 108u8 && c6 == 121u8 { return TF_KW }
    if w == W_PRIV && c4 == 97u8 && c5 == 116u8 && c6 == 101u8 { return TF_KW }
    return 0u8
  }
  if len == 8usize {
    let w0: u32 = load_le32(src, off)
    let w1: u32 = load_le32(src, off + 4usize)
    if w0 == W_FUNC && w1 == W_TION { return TF_KW }
    if w0 == W_CONT && w1 == W_INUE { return TF_KW }
    if w0 == W_READ && w1 == W_ONLY { return TF_KW }
    if w0 == W_ABST && w1 == W_RACT { return TF_KW }
    if w0 == W_DEBU && w1 == W_GGER { return TF_KW }
    return 0u8
  }
  if len == 9usize {
    let w0: u32 = load_le32(src, off)
    let w1: u32 = load_le32(src, off + 4usize)
    let c8: u8 = src[off + 8usize]
    if w0 == W_INTE && w1 == W_RFAC && c8 == 101u8 { return TF_KW }
    if w0 == W_PROT && w1 == W_ECTE && c8 == 100u8 { return TF_KW }
    if w0 == W_NAME && w1 == W_SPAC && c8 == 101u8 { return TF_KW }
    if w0 == W_SATI && w1 == W_SFIE && c8 == 115u8 { return TF_KW }
    return 0u8
  }
  if len == 10usize {
    let w0: u32 = load_le32(src, off)
    let w1: u32 = load_le32(src, off + 4usize)
    let c8: u8 = src[off + 8usize]
    let c9: u8 = src[off + 9usize]
    if w0 == W_INST && w1 == W_ANCE && c8 == 111u8 && c9 == 102u8 { return TF_KW | TF_EXPR_KW }
    if w0 == W_IMPL && w1 == W_EMEN && c8 == 116u8 && c9 == 115u8 { return TF_KW }
    return 0u8
  }
  return 0u8
}

fn hex_val(b: u8) -> u32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as u32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as u32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as u32 }
  return 255u32
}

// Validate a JS/TS/JSON string escape starting at the byte AFTER '\'
// Returns new pos after escape, or 0 on invalid escape
fn scan_escape(src: &[u8], pos: usize, end: usize, is_json: bool, cls: &[u8]) -> usize
  requires end <= src.len
  requires cls.len >= 256
{
  if pos >= end { return 0usize }
  let c: u8 = src[pos]
  if c == 0u8 { return 0usize }
  if is_json {
    if c == 34u8 || c == 92u8 || c == 47u8 || c == 98u8 || c == 102u8 || c == 110u8 || c == 114u8 || c == 116u8 {
      return pos + 1usize
    }
    if c == 117u8 && pos + 5usize <= end {
      let p1: usize = pos + 1usize; let p2: usize = pos + 2usize; let p3: usize = pos + 3usize; let p4: usize = pos + 4usize
      if p4 >= src.len() || p3 >= src.len() || p2 >= src.len() || p1 >= src.len() { return 0usize }
      let h1: u8 = src[p1]
      let h2: u8 = src[p2]
      let h3: u8 = src[p3]
      let h4: u8 = src[p4]
      if (cls[h1 as usize] & CC_HEX) == 0u8 || (cls[h2 as usize] & CC_HEX) == 0u8 || (cls[h3 as usize] & CC_HEX) == 0u8 || (cls[h4 as usize] & CC_HEX) == 0u8 { return 0usize }
      return pos + 5usize
    }
    return 0usize
  }
  if c == 120u8 {
    if pos + 3usize <= end {
      let p1: usize = pos + 1usize; let p2: usize = pos + 2usize
      if p2 >= src.len() || p1 >= src.len() { return 0usize }
      let h1: u8 = src[p1]
      let h2: u8 = src[p2]
      if (cls[h1 as usize] & CC_HEX) != 0u8 && (cls[h2 as usize] & CC_HEX) != 0u8 { return pos + 3usize }
    }
    return 0usize
  }
  if c == 117u8 {
    let pb1: usize = pos + 1usize
    if pos + 2usize <= end && pb1 < src.len() && src[pb1] == 123u8 {
      let mut j: usize = pos + 2usize
      let mut cp: u32 = 0u32
      let mut nd: usize = 0usize
      while j < end {
        let ch: u8 = src[j]
        if ch == 125u8 { break }
        let hv: u32 = hex_val(ch)
        if hv > 15u32 || cp > 1114111u32 { return 0usize }
        cp = (cp << 4u32) | hv
        nd = nd + 1usize
        j = j + 1usize
      }
      if nd == 0usize || j >= end || cp > 1114111u32 { return 0usize }
      return j + 1usize
    }
    if pos + 5usize <= end {
      let p1: usize = pos + 1usize; let p2: usize = pos + 2usize; let p3: usize = pos + 3usize; let p4: usize = pos + 4usize
      if p4 >= src.len() || p3 >= src.len() || p2 >= src.len() || p1 >= src.len() { return 0usize }
      let h1: u8 = src[p1]
      let h2: u8 = src[p2]
      let h3: u8 = src[p3]
      let h4: u8 = src[p4]
      if (cls[h1 as usize] & CC_HEX) != 0u8 && (cls[h2 as usize] & CC_HEX) != 0u8 && (cls[h3 as usize] & CC_HEX) != 0u8 && (cls[h4 as usize] & CC_HEX) != 0u8 { return pos + 5usize }
    }
    return 0usize
  }
  let pn: usize = pos + 1usize
  if c == 13u8 && pn < end && pn < src.len() && src[pn] == 10u8 {
    return pos + 2usize
  }
  if c >= 128u8 {
    let ul: usize = utf8_seq_len(src, pos, end)
    if ul == 0usize { return 0usize }
    return pos + ul
  }
  return pos + 1usize
}

fn emit_tok(
  tok_kind: &mut [u8],
  tok_start: &mut [u32],
  tok_len: &mut [u32],
  tok_line: &mut [u32],
  tok_col: &mut [u32],
  tok_flags: &mut [u8],
  idx: usize,
  k: u8,
  st_off: u32,
  len: u32,
  ln: u32,
  cl: u32,
  fl: u8,
) -> usize
  requires idx < tok_kind.len
  requires tok_start.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_line.len >= tok_kind.len
  requires tok_col.len >= tok_kind.len
  requires tok_flags.len >= tok_kind.len
{
  tok_kind[idx] = k
  tok_start[idx] = st_off
  tok_len[idx] = len
  tok_line[idx] = ln
  tok_col[idx] = cl
  tok_flags[idx] = fl
  return idx + 1usize
}

fn prev_allows_regex(prev_k: u8, prev_f: u8, prev_was_cond_rparen: bool) -> bool {
  if prev_k == TK_EOF { return true }
  if prev_k == TK_LPAREN || prev_k == TK_LBRACK || prev_k == TK_LBRACE { return true }
  if prev_k == TK_COMMA || prev_k == TK_SEMI || prev_k == TK_COLON || prev_k == TK_QUESTION { return true }
  if prev_k == TK_OP || prev_k == TK_UNARY_OP || prev_k == TK_ARROW || prev_k == TK_SPREAD { return true }
  if prev_k == TK_TMPL_HEAD || prev_k == TK_TMPL_MIDDLE { return true }
  if prev_k == TK_IDENT && (prev_f & TF_EXPR_KW) != 0u8 { return true }
  if prev_k == TK_RPAREN && prev_was_cond_rparen { return true }
  return false
}

// Unified high-speed lexer for JS, TS, JSON, and CSS (zero per-file allocs via scratch stacks!).
// Scratch requirements: stk_u32.len >= 132, stk_u8.len >= 132.
fn lex_json_fast(
  src: &[u8],
  src_off: usize,
  end: usize,
  cls: &[u8],
  tok_kind: &mut [u8],
  tok_start: &mut [u32],
  tok_len: &mut [u32],
  tok_line: &mut [u32],
  tok_col: &mut [u32],
  tok_flags: &mut [u8],
  st: &mut [i64],
) -> i32
  requires end <= src.len
  requires src_off <= end
  requires cls.len >= 256
  requires tok_start.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_line.len >= tok_kind.len
  requires tok_col.len >= tok_kind.len
  requires tok_flags.len >= tok_kind.len
  requires st.len >= 5
{
  let max_toks: usize = tok_kind.len()
  let mut pos: usize = src_off
  let mut line: u32 = 1u32
  let mut col: u32 = 1u32
  let mut n_toks: usize = 0usize

  while pos < end {
    let mut b0: u8 = src[pos]
    while b0 == 32u8 || b0 == 9u8 || b0 == 10u8 || b0 == 13u8 {
      if b0 == 10u8 {
        line = line + 1u32; col = 1u32; pos = pos + 1usize
      } else if b0 == 13u8 {
        if pos + 1usize < end && src[pos + 1usize] == 10u8 { pos = pos + 2usize } else { pos = pos + 1usize }
        line = line + 1u32; col = 1u32
      } else {
        pos = pos + 1usize; col = col + 1u32
      }
      if pos >= end { break }
      b0 = src[pos]
    }
    if pos >= end { break }
    if b0 == 0u8 { return set_err(st, ERR_NUL, line, col) }
    if n_toks >= max_toks { return set_err(st, ERR_CAP, line, col) }

    let t_start: usize = pos
    let t_line: u32 = line
    let t_col: u32 = col

    // Fast path: 1-byte JSON structural punctuators (most frequent after strings!)
    let mut pk: u8 = TK_EOF
    if b0 == 123u8 { pk = TK_LBRACE }
    else if b0 == 125u8 { pk = TK_RBRACE }
    else if b0 == 91u8 { pk = TK_LBRACK }
    else if b0 == 93u8 { pk = TK_RBRACK }
    else if b0 == 58u8 { pk = TK_COLON }
    else if b0 == 44u8 { pk = TK_COMMA }
    if pk != TK_EOF {
      if n_toks < tok_kind.len() { tok_kind[n_toks] = pk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = 1u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; pos = pos + 1usize; col = col + 1u32; continue
    }

    // String literal "..."
    if b0 == 34u8 {
      pos = pos + 1usize; col = col + 1u32
      let mut closed_s: bool = false
      while pos < end {
        let pa: usize = fast_scan_str_ascii(src, pos, end, 34u8)
        col = col + ((pa - pos) as u32); pos = pa
        if pos >= end { break }
        let c: u8 = src[pos]
        if c == 34u8 { pos = pos + 1usize; col = col + 1u32; closed_s = true; break }
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c == 92u8 {
          let np: usize = scan_escape(src, pos + 1usize, end, true, cls)
          if np == 0usize { return set_err(st, ERR_JSON_STRICT, line, col) }
          col = col + ((np - pos) as u32); pos = np
        } else if c == 10u8 || c == 13u8 {
          return set_err(st, ERR_UNCLOSED_STR, t_line, t_col)
        } else if c < 32u8 {
          return set_err(st, ERR_JSON_STRICT, line, col)
        } else {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        }
      }
      if !closed_s { return set_err(st, ERR_UNCLOSED_STR, t_line, t_col) }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_STR; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; continue
    }

    // Strict RFC 8259 number
    if (b0 >= 48u8 && b0 <= 57u8) || b0 == 45u8 {
      if b0 == 45u8 {
        pos = pos + 1usize; col = col + 1u32
        if pos >= end { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
        let d0: u8 = src[pos]
        if d0 < 48u8 || d0 > 57u8 { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
      }
      if pos < end && pos < src.len() && src[pos] == 48u8 {
        pos = pos + 1usize; col = col + 1u32
        if pos < end {
          let d1: u8 = src[pos]
          if d1 >= 48u8 && d1 <= 57u8 { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
        }
      } else {
        let pd: usize = fast_scan_digits(src, pos, end)
        col = col + ((pd - pos) as u32); pos = pd
      }
      if pos < end && pos < src.len() && src[pos] == 46u8 {
        pos = pos + 1usize; col = col + 1u32
        let pd: usize = fast_scan_digits(src, pos, end)
        if pd == pos { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
        col = col + ((pd - pos) as u32); pos = pd
      }
      if pos < end && pos < src.len() && (src[pos] == 101u8 || src[pos] == 69u8) {
        pos = pos + 1usize; col = col + 1u32
        if pos < end && pos < src.len() && (src[pos] == 43u8 || src[pos] == 45u8) { pos = pos + 1usize; col = col + 1u32 }
        let pd: usize = fast_scan_digits(src, pos, end)
        if pd == pos { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
        col = col + ((pd - pos) as u32); pos = pd
      }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_NUM; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; continue
    }

    // Literals: true, false, null
    if b0 == 116u8 && pos + 4usize <= end && eq4(src, pos, W_TRUE) {
      let p4: usize = pos + 4usize
      if p4 < end && p4 < src.len() && (cls[src[p4] as usize] & CC_ID_CONT) != 0u8 { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
      pos = pos + 4usize; col = col + 4u32
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = 4u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; continue
    }
    if b0 == 102u8 && pos + 5usize <= end && eq5(src, pos, W_FALS, 101u8) {
      let p5: usize = pos + 5usize
      if p5 < end && p5 < src.len() && (cls[src[p5] as usize] & CC_ID_CONT) != 0u8 { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
      pos = pos + 5usize; col = col + 5u32
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = 5u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; continue
    }
    if b0 == 110u8 && pos + 4usize <= end && eq4(src, pos, W_NULL) {
      let p4: usize = pos + 4usize
      if p4 < end && p4 < src.len() && (cls[src[p4] as usize] & CC_ID_CONT) != 0u8 { return set_err(st, ERR_JSON_STRICT, t_line, t_col) }
      pos = pos + 4usize; col = col + 4u32
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = 4u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = 0u8; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }; continue
    }

    return set_err(st, ERR_JSON_STRICT, t_line, t_col)
  }

  st[0usize] = OK as i64
  st[1usize] = line as i64
  st[2usize] = col as i64
  st[3usize] = n_toks as i64
  return OK
}

fn lex_source(
  src: &[u8],
  src_off: usize,
  end: usize,
  mode: u8,
  cls: &[u8],
  tok_kind: &mut [u8],
  tok_start: &mut [u32],
  tok_len: &mut [u32],
  tok_line: &mut [u32],
  tok_col: &mut [u32],
  tok_flags: &mut [u8],
  tmpl_depth_stk: &mut [u32],
  paren_cond_stk: &mut [u8],
  st: &mut [i64],
) -> i32
  requires end <= src.len
  requires src_off <= end
  requires cls.len >= 256
  requires tok_start.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_line.len >= tok_kind.len
  requires tok_col.len >= tok_kind.len
  requires tok_flags.len >= tok_kind.len
  requires tmpl_depth_stk.len >= 130
  requires paren_cond_stk.len >= 130
  requires st.len >= 5
{
  if mode == MODE_JSON {
    return lex_json_fast(src, src_off, end, cls, tok_kind, tok_start, tok_len, tok_line, tok_col, tok_flags, st)
  }
  let max_toks: usize = tok_kind.len()
  let is_css: bool = mode == MODE_CSS
  let mut pos: usize = src_off
  let mut line: u32 = 1u32
  let mut col: u32 = 1u32
  let mut n_toks: usize = 0usize

  let mut prev_sig_k: u8 = TK_EOF
  let mut prev_sig_f: u8 = 0u8
  let mut prev_cond_rparen: bool = false

  let mut tmpl_sp: usize = 0usize
  let mut brace_depth: u32 = 0u32
  let mut paren_sp: usize = 0usize

  while pos < end {
    let mut nl_cnt: u32 = 0u32
    let mut had_sp: bool = false
    let mut b0: u8 = src[pos]
    let mut cc0: u8 = cls[b0 as usize]
    if b0 == 0u8 { return set_err(st, ERR_NUL, line, col) }
    if (cc0 & (CC_WS | CC_NL)) != 0u8 {
      while pos < end {
        let b: u8 = src[pos]
        if b == 0u8 { return set_err(st, ERR_NUL, line, col) }
        let cc: u8 = cls[b as usize]
        if (cc & CC_WS) != 0u8 {
          had_sp = true
          pos = pos + 1usize
          col = col + 1u32
          let pw2: usize = fast_scan_ws_ascii(src, pos, end)
          if pw2 > pos { col = col + ((pw2 - pos) as u32); pos = pw2 }
        } else if (cc & CC_NL) != 0u8 {
          had_sp = true
          nl_cnt = nl_cnt + 1u32
          if b == 13u8 && pos + 1usize < end && src[pos + 1usize] == 10u8 {
            pos = pos + 2usize
          } else {
            pos = pos + 1usize
          }
          line = line + 1u32
          col = 1u32
        } else {
          b0 = b
          cc0 = cc
          break
        }
      }
      if pos >= end { break }
    }

    let mut flags: u8 = 0u8
    if nl_cnt >= 1u32 { flags = flags | TF_NL_BEFORE }
    if nl_cnt >= 2u32 { flags = flags | TF_BLANK_BEFORE }
    if had_sp { flags = flags | TF_SPACE_BEFORE }

    let t_start: usize = pos
    let t_line: u32 = line
    let t_col: u32 = col

    if n_toks >= tok_kind.len() {
      return set_err(st, ERR_CAP, t_line, t_col)
    }

    // Fast path #1: ASCII/Unicode identifiers & keywords (most common token in JS/TS/CSS!)
    if !is_css && (cc0 & CC_ID_START) != 0u8 {
      let pa: usize = fast_scan_ident_ascii(src, pos, end, cls)
      col = col + ((pa - pos) as u32); pos = pa
      while pos < end {
        let c: u8 = src[pos]
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c < 128u8 {
          if (cls[c as usize] & CC_ID_CONT) != 0u8 {
            let pa2: usize = fast_scan_ident_ascii(src, pos, end, cls)
            col = col + ((pa2 - pos) as u32); pos = pa2
          } else if c == 92u8 && pos + 1usize < end && src[pos + 1usize] == 117u8 {
            let np: usize = scan_escape(src, pos + 1usize, end, false, cls)
            if np == 0usize { return set_err(st, ERR_BAD_ESCAPE, line, col) }
            col = col + ((np - pos) as u32); pos = np
          } else { break }
        } else {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        }
      }
      let id_len: usize = pos - t_start
      if t_start + id_len <= src.len {
        flags = flags | classify_jsts_kw(src, t_start, id_len)
      }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = id_len as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = TK_IDENT
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 1. Template continuation after closing `}` of `${...}`
    if !is_css && b0 == 125u8 && tmpl_sp > 0usize && brace_depth == tmpl_depth_stk[tmpl_sp - 1usize] {
      pos = pos + 1usize
      col = col + 1u32
      let mut is_mid: bool = false
      let mut closed: bool = false
      while pos < end {
        let c: u8 = src[pos]
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c == 96u8 {
          pos = pos + 1usize
          col = col + 1u32
          closed = true
          break
        }
        if c == 36u8 && pos + 1usize < end && src[pos + 1usize] == 123u8 {
          pos = pos + 2usize
          col = col + 2u32
          is_mid = true
          closed = true
          break
        }
        if c == 92u8 {
          let np: usize = scan_escape(src, pos + 1usize, end, false, cls)
          if np == 0usize { return set_err(st, ERR_BAD_ESCAPE, line, col) }
          if src[pos + 1usize] == 10u8 || src[pos + 1usize] == 13u8 {
            line = line + 1u32
            col = 1u32
          } else {
            col = col + ((np - pos) as u32)
          }
          pos = np
        } else if c == 10u8 || c == 13u8 {
          if c == 13u8 && pos + 1usize < end && src[pos + 1usize] == 10u8 { pos = pos + 2usize } else { pos = pos + 1usize }
          line = line + 1u32
          col = 1u32
        } else if c >= 128u8 {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul
          col = col + 1u32
        } else {
          pos = pos + 1usize
          col = col + 1u32
        }
      }
      if !closed { return set_err(st, ERR_UNCLOSED_TMPL, t_line, t_col) }
      let tk: u8 = if is_mid { TK_TMPL_MIDDLE } else { TK_TMPL_TAIL }
      if !is_mid { tmpl_sp = tmpl_sp - 1usize }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = tk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = tk
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 2. Comments (`//` and `/* ... */`)
    if b0 == 47u8 && pos + 1usize < end {
      let b1: u8 = src[pos + 1usize]
      if b1 == 47u8 {
        if is_css { return set_err(st, ERR_BAD_CHAR, t_line, t_col) }
        pos = pos + 2usize
        col = col + 2u32
        let pa: usize = fast_scan_line_ascii(src, pos, end)
        col = col + ((pa - pos) as u32)
        pos = pa
        while pos < end {
          let c: u8 = src[pos]
          if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
          if c == 10u8 || c == 13u8 { break }
          if c >= 128u8 {
            let ul: usize = utf8_seq_len(src, pos, end)
            if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
            pos = pos + ul
            col = col + 1u32
          } else {
            pos = pos + 1usize
            col = col + 1u32
          }
        }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_LINE_COMMENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        continue
      }
      if b1 == 42u8 {
        pos = pos + 2usize
        col = col + 2u32
        let mut closed_c: bool = false
        while pos < end {
          let c: u8 = src[pos]
          if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
          if c == 42u8 && pos + 1usize < end && src[pos + 1usize] == 47u8 {
            pos = pos + 2usize
            col = col + 2u32
            closed_c = true
            break
          }
          if c == 10u8 || c == 13u8 {
            if c == 13u8 && pos + 1usize < end && src[pos + 1usize] == 10u8 { pos = pos + 2usize } else { pos = pos + 1usize }
            line = line + 1u32
            col = 1u32
          } else if c >= 128u8 {
            let ul: usize = utf8_seq_len(src, pos, end)
            if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
            pos = pos + ul
            col = col + 1u32
          } else {
            pos = pos + 1usize
            col = col + 1u32
          }
        }
        if !closed_c { return set_err(st, ERR_UNCLOSED_COMMENT, t_line, t_col) }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_BLOCK_COMMENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        continue
      }
    }

    // 3. String literals ('...' and "...") -- zero-BCE fast ASCII inner scan!
    if b0 == 34u8 || b0 == 39u8 {
      let quote: u8 = b0
      pos = pos + 1usize
      col = col + 1u32
      let mut closed_s: bool = false
      while pos < end {
        let pa: usize = fast_scan_str_ascii(src, pos, end, quote)
        col = col + ((pa - pos) as u32)
        pos = pa
        if pos >= end { break }
        let c: u8 = src[pos]
        if c == quote {
          pos = pos + 1usize
          col = col + 1u32
          closed_s = true
          break
        }
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c == 92u8 {
          let np: usize = scan_escape(src, pos + 1usize, end, false, cls)
          if np == 0usize {
            return set_err(st, ERR_BAD_ESCAPE, line, col)
          }
          if src[pos + 1usize] == 10u8 || src[pos + 1usize] == 13u8 {
            line = line + 1u32
            col = 1u32
          } else {
            col = col + ((np - pos) as u32)
          }
          pos = np
        } else if c == 10u8 || c == 13u8 {
          return set_err(st, ERR_UNCLOSED_STR, t_line, t_col)
        } else if c >= 128u8 {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul
          col = col + 1u32
        } else {
          pos = pos + 1usize
          col = col + 1u32
        }
      }
      if !closed_s { return set_err(st, ERR_UNCLOSED_STR, t_line, t_col) }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_STR; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = TK_STR
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 4. Template literals (`...` with nested ${...})
    if b0 == 96u8 {
      if is_css { return set_err(st, ERR_BAD_CHAR, t_line, t_col) }
      pos = pos + 1usize
      col = col + 1u32
      let mut is_head: bool = false
      let mut closed_t: bool = false
      while pos < end {
        let c: u8 = src[pos]
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c == 96u8 { pos = pos + 1usize; col = col + 1u32; closed_t = true; break }
        if c == 36u8 && pos + 1usize < end && src[pos + 1usize] == 123u8 {
          pos = pos + 2usize; col = col + 2u32; is_head = true; closed_t = true; break
        }
        if c == 92u8 {
          let np: usize = scan_escape(src, pos + 1usize, end, false, cls)
          if np == 0usize { return set_err(st, ERR_BAD_ESCAPE, line, col) }
          if src[pos + 1usize] == 10u8 || src[pos + 1usize] == 13u8 { line = line + 1u32; col = 1u32 }
          else { col = col + ((np - pos) as u32) }
          pos = np
        } else if c == 10u8 || c == 13u8 {
          if c == 13u8 && pos + 1usize < end && src[pos + 1usize] == 10u8 { pos = pos + 2usize } else { pos = pos + 1usize }
          line = line + 1u32; col = 1u32
        } else if c >= 128u8 {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        } else {
          pos = pos + 1usize; col = col + 1u32
        }
      }
      if !closed_t { return set_err(st, ERR_UNCLOSED_TMPL, t_line, t_col) }
      let tk: u8 = if is_head { TK_TMPL_HEAD } else { TK_TMPL_NO_SUB }
      if is_head {
        if tmpl_sp >= MAX_DEPTH { return set_err(st, ERR_DEPTH, t_line, t_col) }
        tmpl_depth_stk[tmpl_sp] = brace_depth
        tmpl_sp = tmpl_sp + 1usize
      }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = tk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = tk
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 5. CSS mode special tokens (zero-BCE fast ASCII CSS scans!)
    if is_css {
      if (cc0 & CC_ID_START) != 0u8 {
        let pa: usize = fast_scan_css_ascii(src, pos, end, cls)
        col = col + ((pa - pos) as u32); pos = pa
        while pos < end {
          let c: u8 = src[pos]
          if (cls[c as usize] & CC_CSS_CONT) == 0u8 { break }
          if c >= 128u8 {
            let ul: usize = utf8_seq_len(src, pos, end)
            if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
            pos = pos + ul; col = col + 1u32
          } else {
            pos = pos + 1usize; col = col + 1u32
          }
        }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_CSS_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = TK_CSS_IDENT
        continue
      }
      let next_b: u8 = if pos + 1usize < end { src[pos + 1usize] } else { 0u8 }
      let next_cc: u8 = cls[next_b as usize]
      if b0 == 64u8 {
        let pa: usize = fast_scan_css_ascii(src, pos + 1usize, end, cls)
        col = col + ((pa - pos) as u32)
        pos = pa
        while pos < end {
          let c: u8 = src[pos]
          if (cls[c as usize] & CC_CSS_CONT) == 0u8 { break }
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_CSS_AT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = TK_CSS_AT
        continue
      }
      if b0 == 35u8 {
        pos = pos + 1usize; col = col + 1u32
        let mut all_hex: bool = true
        while pos < end {
          let c: u8 = src[pos]
          let cc: u8 = cls[c as usize]
          if (cc & CC_CSS_CONT) == 0u8 { break }
          if (cc & CC_HEX) == 0u8 { all_hex = false }
          if c >= 128u8 {
            let ul: usize = utf8_seq_len(src, pos, end)
            if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
            pos = pos + ul; col = col + 1u32
          } else {
            pos = pos + 1usize; col = col + 1u32
          }
        }
        let hlen: usize = pos - t_start - 1usize
        let tk: u8 = if all_hex && (hlen == 3usize || hlen == 4usize || hlen == 6usize || hlen == 8usize) { TK_CSS_HEX } else { TK_HASH }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = tk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = tk
        continue
      }
      if b0 == 33u8 {
        pos = pos + 1usize; col = col + 1u32
        let pw: usize = fast_scan_ws_ascii(src, pos, end)
        col = col + ((pw - pos) as u32); pos = pw
        let pa: usize = fast_scan_css_ascii(src, pos, end, cls)
        col = col + ((pa - pos) as u32); pos = pa
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_CSS_BANG; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = TK_CSS_BANG
        continue
      }
      if (cc0 & CC_DIGIT) != 0u8 || (b0 == 46u8 && (next_cc & CC_DIGIT) != 0u8) {
        let pd1: usize = fast_scan_digits(src, pos, end)
        col = col + ((pd1 - pos) as u32); pos = pd1
        if pos < end && src[pos] == 46u8 && pos + 1usize < end {
          let d1: u8 = src[pos + 1usize]
          if (cls[d1 as usize] & CC_DIGIT) != 0u8 {
            let pd2: usize = fast_scan_digits(src, pos + 1usize, end)
            col = col + ((pd2 - pos) as u32); pos = pd2
          }
        }
        if pos < end {
          let u0: u8 = src[pos]
          if u0 == 37u8 {
            pos = pos + 1usize; col = col + 1u32
          } else if (cls[u0 as usize] & CC_ID_START) != 0u8 {
            let pu: usize = fast_scan_css_ascii(src, pos, end, cls)
            col = col + ((pu - pos) as u32); pos = pu
          }
        }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_CSS_DIM; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = TK_CSS_DIM
        continue
      }
      if (cc0 & CC_ID_START) != 0u8 || (b0 == 45u8 && ((next_cc & CC_ID_START) != 0u8 || next_b == 45u8)) {
        let pa: usize = fast_scan_css_ascii(src, pos, end, cls)
        col = col + ((pa - pos) as u32); pos = pa
        while pos < end {
          let c: u8 = src[pos]
          if (cls[c as usize] & CC_CSS_CONT) == 0u8 { break }
          if c >= 128u8 {
            let ul: usize = utf8_seq_len(src, pos, end)
            if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
            pos = pos + ul; col = col + 1u32
          } else {
            pos = pos + 1usize; col = col + 1u32
          }
        }
        if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_CSS_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
        prev_sig_k = TK_CSS_IDENT
        continue
      }
      let mut tk: u8 = TK_OP
      let mut adv: usize = 1usize
      if b0 == 123u8 { tk = TK_LBRACE }
      else if b0 == 125u8 { tk = TK_RBRACE }
      else if b0 == 40u8 { tk = TK_LPAREN }
      else if b0 == 41u8 { tk = TK_RPAREN }
      else if b0 == 91u8 { tk = TK_LBRACK }
      else if b0 == 93u8 { tk = TK_RBRACK }
      else if b0 == 59u8 { tk = TK_SEMI }
      else if b0 == 44u8 { tk = TK_COMMA }
      else if b0 == 46u8 { tk = TK_DOT }
      else if b0 == 58u8 { if next_b == 58u8 { adv = 2usize }; tk = TK_COLON }
      else if (b0 == 94u8 || b0 == 36u8 || b0 == 42u8 || b0 == 126u8 || b0 == 124u8) && next_b == 61u8 { adv = 2usize; tk = TK_OP }
      else if b0 == 62u8 || b0 == 43u8 || b0 == 126u8 || b0 == 45u8 || b0 == 42u8 || b0 == 47u8 || b0 == 61u8 || b0 == 38u8 { tk = TK_OP }
      else { return set_err(st, ERR_BAD_CHAR, t_line, t_col) }
      pos = pos + adv; col = col + (adv as u32)
      if n_toks < tok_kind.len() { tok_kind[n_toks] = tk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = adv as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = tk
      continue
    }

    // 6. Numbers (JS/TS full numeric literals; JSON handled by lex_json_fast)
    let nb1: u8 = if pos + 1usize < end { src[pos + 1usize] } else { 0u8 }
    let is_num_start: bool = (cc0 & CC_DIGIT) != 0u8 || (b0 == 46u8 && (cls[nb1 as usize] & CC_DIGIT) != 0u8)
    if is_num_start {
      let mut prev_us: bool = false
      if b0 == 48u8 && (nb1 == 120u8 || nb1 == 88u8 || nb1 == 98u8 || nb1 == 66u8 || nb1 == 111u8 || nb1 == 79u8) {
          let rad: u8 = nb1
          pos = pos + 2usize; col = col + 2u32
          let mut nd: usize = 0usize
          if pos < end && src[pos] == 95u8 { return set_err(st, ERR_BAD_NUMBER, t_line, t_col) }
          while pos < end {
            let c: u8 = src[pos]
            if c == 95u8 {
              if prev_us { return set_err(st, ERR_BAD_NUMBER, line, col) }
              prev_us = true; pos = pos + 1usize; col = col + 1u32
            } else {
              let mut okd: bool = false
              if rad == 120u8 || rad == 88u8 { okd = (cls[c as usize] & CC_HEX) != 0u8 }
              else if rad == 98u8 || rad == 66u8 { okd = c == 48u8 || c == 49u8 }
              else { okd = c >= 48u8 && c <= 55u8 }
              if !okd { break }
              prev_us = false; nd = nd + 1usize; pos = pos + 1usize; col = col + 1u32
            }
          }
          if nd == 0usize || prev_us { return set_err(st, ERR_BAD_NUMBER, t_line, t_col) }
          if pos < end && src[pos] == 110u8 { pos = pos + 1usize; col = col + 1u32 }
        } else {
          let mut has_dot: bool = false
          if b0 != 46u8 {
            let pd: usize = fast_scan_digits(src, pos, end)
            col = col + ((pd - pos) as u32); pos = pd
            if pos < end && src[pos] == 95u8 {
              while pos < end {
                let c: u8 = src[pos]
                if c == 95u8 {
                  if prev_us { return set_err(st, ERR_BAD_NUMBER, line, col) }
                  prev_us = true; pos = pos + 1usize; col = col + 1u32
                } else if (cls[c as usize] & CC_DIGIT) != 0u8 {
                  prev_us = false; pos = pos + 1usize; col = col + 1u32
                } else { break }
              }
              if prev_us { return set_err(st, ERR_BAD_NUMBER, t_line, t_col) }
            }
          }
          if pos < end && src[pos] == 46u8 {
            let ndot: u8 = if pos + 1usize < end { src[pos + 1usize] } else { 0u8 }
            if b0 == 46u8 || (cls[ndot as usize] & CC_DIGIT) != 0u8 {
              has_dot = true; pos = pos + 1usize; col = col + 1u32
              if pos < end && src[pos] == 95u8 { return set_err(st, ERR_BAD_NUMBER, line, col) }
              let pd: usize = fast_scan_digits(src, pos, end)
              col = col + ((pd - pos) as u32); pos = pd
              if pos < end && src[pos] == 95u8 {
                while pos < end {
                  let c: u8 = src[pos]
                  if c == 95u8 {
                    if prev_us { return set_err(st, ERR_BAD_NUMBER, line, col) }
                    prev_us = true; pos = pos + 1usize; col = col + 1u32
                  } else if (cls[c as usize] & CC_DIGIT) != 0u8 {
                    prev_us = false; pos = pos + 1usize; col = col + 1u32
                  } else { break }
                }
                if prev_us { return set_err(st, ERR_BAD_NUMBER, t_line, t_col) }
              }
            }
          }
          if pos < end && (src[pos] == 101u8 || src[pos] == 69u8) {
            pos = pos + 1usize; col = col + 1u32
            if pos < end && (src[pos] == 43u8 || src[pos] == 45u8) { pos = pos + 1usize; col = col + 1u32 }
            let mut ed: usize = 0usize
            if pos < end && src[pos] == 95u8 { return set_err(st, ERR_BAD_NUMBER, line, col) }
            while pos < end {
              let c: u8 = src[pos]
              if c == 95u8 {
                if prev_us { return set_err(st, ERR_BAD_NUMBER, line, col) }
                prev_us = true; pos = pos + 1usize; col = col + 1u32
              } else if (cls[c as usize] & CC_DIGIT) != 0u8 {
                prev_us = false; ed = ed + 1usize; pos = pos + 1usize; col = col + 1u32
              } else { break }
            }
            if ed == 0usize || prev_us { return set_err(st, ERR_BAD_NUMBER, t_line, t_col) }
          } else if !has_dot && pos < end && src[pos] == 110u8 {
            pos = pos + 1usize; col = col + 1u32
          }
        }
        if pos < end {
          let tc: u8 = src[pos]
          if (cls[tc as usize] & CC_ID_START) != 0u8 { return set_err(st, ERR_BAD_NUMBER, line, col) }
        }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_NUM; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = TK_NUM
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 7. Identifiers with leading \uXXXX escape (standard ASCII/Unicode handled in fast path #1)
    if b0 == 92u8 && nb1 == 117u8 {
      let pa: usize = fast_scan_ident_ascii(src, pos, end, cls)
      col = col + ((pa - pos) as u32); pos = pa
      while pos < end {
        let c: u8 = src[pos]
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c < 128u8 {
          if (cls[c as usize] & CC_ID_CONT) != 0u8 {
            let pa2: usize = fast_scan_ident_ascii(src, pos, end, cls)
            col = col + ((pa2 - pos) as u32); pos = pa2
          } else if c == 92u8 && pos + 1usize < end && src[pos + 1usize] == 117u8 {
            let np: usize = scan_escape(src, pos + 1usize, end, false, cls)
            if np == 0usize { return set_err(st, ERR_BAD_ESCAPE, line, col) }
            col = col + ((np - pos) as u32); pos = np
          } else { break }
        } else {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        }
      }
      let id_len: usize = pos - t_start
      if t_start + id_len <= src.len {
        flags = flags | classify_jsts_kw(src, t_start, id_len)
      }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_IDENT; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = id_len as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = TK_IDENT
      prev_sig_f = flags
      prev_cond_rparen = false
      continue
    }

    // 8. Regex literal vs Division (`/`)
    if b0 == 47u8 && prev_allows_regex(prev_sig_k, prev_sig_f, prev_cond_rparen) {
      pos = pos + 1usize; col = col + 1u32
      let mut in_class: bool = false
      let mut closed_r: bool = false
      while pos < end {
        let c: u8 = src[pos]
        if c == 0u8 { return set_err(st, ERR_NUL, line, col) }
        if c == 10u8 || c == 13u8 { return set_err(st, ERR_UNCLOSED_REGEX, t_line, t_col) }
        if c == 92u8 {
          if pos + 1usize >= end || src[pos + 1usize] == 10u8 || src[pos + 1usize] == 13u8 || src[pos + 1usize] == 0u8 {
            return set_err(st, ERR_UNCLOSED_REGEX, line, col)
          }
          pos = pos + 2usize; col = col + 2u32; continue
        }
        if c == 91u8 { in_class = true }
        else if c == 93u8 { in_class = false }
        else if c == 47u8 && !in_class { pos = pos + 1usize; col = col + 1u32; closed_r = true; break }
        if c >= 128u8 {
          let ul: usize = utf8_seq_len(src, pos, end)
          if ul == 0usize { return set_err(st, ERR_UTF8, line, col) }
          pos = pos + ul; col = col + 1u32
        } else { pos = pos + 1usize; col = col + 1u32 }
      }
      if !closed_r { return set_err(st, ERR_UNCLOSED_REGEX, t_line, t_col) }
      let mut flag_mask: u32 = 0u32
      while pos < end {
        let fc: u8 = src[pos]
        if (cls[fc as usize] & CC_ID_CONT) == 0u8 { break }
        let mut bit: u32 = 0u32
        if fc == 100u8 { bit = 1u32 } else if fc == 103u8 { bit = 2u32 }
        else if fc == 105u8 { bit = 4u32 } else if fc == 109u8 { bit = 8u32 }
        else if fc == 115u8 { bit = 16u32 } else if fc == 117u8 { bit = 32u32 }
        else if fc == 118u8 { bit = 64u32 } else if fc == 121u8 { bit = 128u32 }
        else { return set_err(st, ERR_BAD_REGEX, line, col) }
        if (flag_mask & bit) != 0u32 { return set_err(st, ERR_BAD_REGEX, line, col) }
        flag_mask = flag_mask | bit
        pos = pos + 1usize; col = col + 1u32
      }
      if n_toks < tok_kind.len() { tok_kind[n_toks] = TK_REGEX; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = (pos - t_start) as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
      prev_sig_k = TK_REGEX; prev_sig_f = flags; prev_cond_rparen = false
      continue
    }

    // 9. Punctuators & Multi-Char Operators (JS/TS)
    let b1: u8 = nb1
    let b2: u8 = if pos + 2usize < end { src[pos + 2usize] } else { 0u8 }
    let b3: u8 = if pos + 3usize < end { src[pos + 3usize] } else { 0u8 }
    let mut tk: u8 = TK_OP
    let mut adv: usize = 1usize
    let mut cur_cond_rparen: bool = false

    if b0 == 123u8 { tk = TK_LBRACE; brace_depth = brace_depth + 1u32 }
    else if b0 == 125u8 { tk = TK_RBRACE; if brace_depth > 0u32 { brace_depth = brace_depth - 1u32 } }
    else if b0 == 40u8 {
      tk = TK_LPAREN
      if paren_sp < MAX_DEPTH {
        paren_cond_stk[paren_sp] = if prev_sig_k == TK_IDENT && (prev_sig_f & TF_COND_KW) != 0u8 { 1u8 } else { 0u8 }
        paren_sp = paren_sp + 1usize
      }
    } else if b0 == 41u8 {
      tk = TK_RPAREN
      if paren_sp > 0usize {
        paren_sp = paren_sp - 1usize
        cur_cond_rparen = paren_cond_stk[paren_sp] != 0u8
      }
    } else if b0 == 91u8 { tk = TK_LBRACK }
    else if b0 == 93u8 { tk = TK_RBRACK }
    else if b0 == 59u8 { tk = TK_SEMI }
    else if b0 == 44u8 { tk = TK_COMMA }
    else if b0 == 58u8 { tk = TK_COLON }
    else if b0 == 64u8 { tk = TK_AT }
    else if b0 == 35u8 { tk = TK_HASH }
    else if b0 == 126u8 { tk = TK_UNARY_OP }
    else if b0 == 46u8 { if b1 == 46u8 && b2 == 46u8 { tk = TK_SPREAD; adv = 3usize } else { tk = TK_DOT } }
    else if b0 == 63u8 {
      if b1 == 46u8 && (cls[b2 as usize] & CC_DIGIT) == 0u8 { tk = TK_OPT_CHAIN; adv = 2usize }
      else if b1 == 63u8 && b2 == 61u8 { adv = 3usize }
      else if b1 == 63u8 { adv = 2usize }
      else { tk = TK_QUESTION }
    } else if b0 == 61u8 {
      if b1 == 62u8 { tk = TK_ARROW; adv = 2usize }
      else if b1 == 61u8 && b2 == 61u8 { adv = 3usize }
      else if b1 == 61u8 { adv = 2usize }
    } else if b0 == 33u8 {
      if b1 == 61u8 && b2 == 61u8 { adv = 3usize } else if b1 == 61u8 { adv = 2usize } else { tk = TK_UNARY_OP }
    } else if b0 == 43u8 {
      if b1 == 43u8 { tk = TK_UNARY_OP; adv = 2usize } else if b1 == 61u8 { adv = 2usize }
    } else if b0 == 45u8 {
      if b1 == 45u8 { tk = TK_UNARY_OP; adv = 2usize } else if b1 == 61u8 { adv = 2usize }
    } else if b0 == 42u8 {
      if b1 == 42u8 && b2 == 61u8 { adv = 3usize } else if b1 == 42u8 || b1 == 61u8 { adv = 2usize }
    } else if b0 == 47u8 || b0 == 37u8 || b0 == 94u8 {
      if b1 == 61u8 { adv = 2usize }
    } else if b0 == 38u8 {
      if b1 == 38u8 && b2 == 61u8 { adv = 3usize } else if b1 == 38u8 || b1 == 61u8 { adv = 2usize }
    } else if b0 == 124u8 {
      if b1 == 124u8 && b2 == 61u8 { adv = 3usize } else if b1 == 124u8 || b1 == 61u8 { adv = 2usize }
    } else if b0 == 60u8 {
      if b1 == 60u8 && b2 == 61u8 { adv = 3usize } else if b1 == 60u8 || b1 == 61u8 { adv = 2usize }
    } else if b0 == 62u8 {
      if b1 == 62u8 && b2 == 62u8 && b3 == 61u8 { adv = 4usize }
      else if b1 == 62u8 && (b2 == 62u8 || b2 == 61u8) { adv = 3usize }
      else if b1 == 62u8 || b1 == 61u8 { adv = 2usize }
    } else {
      return set_err(st, ERR_BAD_CHAR, t_line, t_col)
    }

    pos = pos + adv; col = col + (adv as u32)
    if n_toks < tok_kind.len() { tok_kind[n_toks] = tk; tok_start[n_toks] = (t_start - src_off) as u32; tok_len[n_toks] = adv as u32; tok_line[n_toks] = t_line; tok_col[n_toks] = t_col; tok_flags[n_toks] = flags; n_toks = n_toks + 1usize } else { return set_err(st, ERR_CAP, t_line, t_col) }
    prev_sig_k = tk; prev_sig_f = flags; prev_cond_rparen = cur_cond_rparen
  }

  if tmpl_sp > 0usize {
    return set_err(st, ERR_UNCLOSED_TMPL, line, col)
  }
  st[0usize] = OK as i64
  st[1usize] = line as i64
  st[2usize] = col as i64
  st[3usize] = n_toks as i64
  return OK
}

// ============================================================================
// 4. Syntax Validators (Strict RFC 8259 JSON, CSS3, JS/TS Balanced & Rules)
// ============================================================================

// Explicit-stack RFC 8259 JSON validator (zero allocs via caller stack!)
fn validate_json_tokens(
  n_toks: usize,
  tok_kind: &[u8],
  tok_line: &[u32],
  tok_col: &[u32],
  cstk: &mut [u8],
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_line.len
  requires n_toks <= tok_col.len
  requires cstk.len >= 130
  requires st.len >= 5
{
  if n_toks == 0usize {
    return set_err(st, ERR_JSON_STRICT, 1u32, 1u32)
  }
  let mut sp: usize = 0usize
  let mut state: u8 = 0u8
  let mut last_ln: u32 = 1u32
  let mut last_cl: u32 = 1u32
  for i in 0usize..n_toks {
    let k: u8 = tok_kind[i]
    let ln: u32 = tok_line[i]
    let cl: u32 = tok_col[i]
    last_ln = ln; last_cl = cl
    if state == 0u8 || state == 5u8 {
      if state == 5u8 && k == TK_RBRACK {
        if sp == 0usize || cstk[(sp - 1usize) & 127usize] != 2u8 { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
        sp = sp - 1usize
        state = 3u8
        continue
      }
      if k == TK_LBRACE {
        if sp >= MAX_DEPTH { return set_err(st, ERR_DEPTH, ln, cl) }
        cstk[sp & 127usize] = 1u8
        sp = sp + 1usize
        state = 1u8
      } else if k == TK_LBRACK {
        if sp >= MAX_DEPTH { return set_err(st, ERR_DEPTH, ln, cl) }
        cstk[sp & 127usize] = 2u8
        sp = sp + 1usize
        state = 5u8
      } else if k == TK_STR || k == TK_NUM || k == TK_IDENT {
        state = 3u8
      } else {
        return set_err(st, ERR_JSON_STRICT, ln, cl)
      }
    } else if state == 1u8 {
      if k == TK_RBRACE {
        if sp == 0usize || cstk[(sp - 1usize) & 127usize] != 1u8 { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
        sp = sp - 1usize
        state = 3u8
      } else if k == TK_STR {
        state = 2u8
      } else {
        return set_err(st, ERR_JSON_STRICT, ln, cl)
      }
    } else if state == 4u8 {
      if k == TK_STR { state = 2u8 } else { return set_err(st, ERR_JSON_STRICT, ln, cl) }
    } else if state == 2u8 {
      if k == TK_COLON { state = 0u8 } else { return set_err(st, ERR_JSON_STRICT, ln, cl) }
    } else {
      if sp == 0usize { return set_err(st, ERR_JSON_STRICT, ln, cl) }
      let top: u8 = cstk[(sp - 1usize) & 127usize]
      if k == TK_COMMA {
        if top == 1u8 { state = 4u8 } else { state = 0u8 }
      } else if k == TK_RBRACE && top == 1u8 {
        sp = sp - 1usize; state = 3u8
      } else if k == TK_RBRACK && top == 2u8 {
        sp = sp - 1usize; state = 3u8
      } else if k == TK_RBRACE || k == TK_RBRACK {
        return set_err(st, ERR_UNMATCHED_DELIM, ln, cl)
      } else {
        return set_err(st, ERR_JSON_STRICT, ln, cl)
      }
    }
  }
  if sp > 0usize || state != 3u8 {
    return set_err(st, ERR_JSON_STRICT, last_ln, last_cl)
  }
  return OK
}

// Balanced delimiter & rule validation for CSS (zero allocs)
fn validate_css_tokens(
  n_toks: usize,
  tok_kind: &[u8],
  tok_line: &[u32],
  tok_col: &[u32],
  dstk: &mut [u8],
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_line.len
  requires n_toks <= tok_col.len
  requires dstk.len >= 130
  requires st.len >= 5
{
  let mut sp: usize = 0usize
  let mut last_ln: u32 = 1u32
  let mut last_cl: u32 = 1u32
  for i in 0usize..n_toks {
    let k: u8 = tok_kind[i]
    let ln: u32 = tok_line[i]
    let cl: u32 = tok_col[i]
    last_ln = ln; last_cl = cl
    if k == TK_BLOCK_COMMENT { continue }
    if k == TK_LBRACE || k == TK_LPAREN || k == TK_LBRACK {
      if sp >= MAX_DEPTH { return set_err(st, ERR_DEPTH, ln, cl) }
      dstk[sp & 127usize] = k; sp = sp + 1usize
    } else if k == TK_RBRACE {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LBRACE { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    } else if k == TK_RPAREN {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LPAREN { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    } else if k == TK_RBRACK {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LBRACK { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    }
  }
  if sp > 0usize {
    return set_err(st, ERR_UNMATCHED_DELIM, last_ln, last_cl)
  }
  return OK
}

// Balanced delimiter & syntax validation for JS/TS (zero allocs)
fn validate_jsts_tokens(
  n_toks: usize,
  tok_kind: &[u8],
  tok_line: &[u32],
  tok_col: &[u32],
  tok_flags: &[u8],
  dstk: &mut [u8],
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_line.len
  requires n_toks <= tok_col.len
  requires n_toks <= tok_flags.len
  requires dstk.len >= 130
  requires st.len >= 5
{
  let mut sp: usize = 0usize
  let mut prev_k: u8 = TK_EOF
  let mut prev_f: u8 = 0u8
  let mut last_ln: u32 = 1u32
  let mut last_cl: u32 = 1u32
  for i in 0usize..n_toks {
    let k: u8 = tok_kind[i]
    let ln: u32 = tok_line[i]
    let cl: u32 = tok_col[i]
    last_ln = ln; last_cl = cl
    if k == TK_LINE_COMMENT || k == TK_BLOCK_COMMENT { continue }
    let fl: u8 = tok_flags[i]
    if k == TK_LBRACE || k == TK_LPAREN || k == TK_LBRACK || k == TK_TMPL_HEAD {
      if sp >= MAX_DEPTH { return set_err(st, ERR_DEPTH, ln, cl) }
      dstk[sp & 127usize] = k; sp = sp + 1usize
    } else if k == TK_TMPL_MIDDLE {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_TMPL_HEAD { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
    } else if k == TK_TMPL_TAIL {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_TMPL_HEAD { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    } else if k == TK_RBRACE {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LBRACE { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    } else if k == TK_RPAREN {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LPAREN { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      if prev_k == TK_LPAREN && (prev_f & TF_COND_KW) != 0u8 { return set_err(st, ERR_SYNTAX, ln, cl) }
      sp = sp - 1usize
    } else if k == TK_RBRACK {
      if sp == 0usize || dstk[(sp - 1usize) & 127usize] != TK_LBRACK { return set_err(st, ERR_UNMATCHED_DELIM, ln, cl) }
      sp = sp - 1usize
    }
    if (fl & TF_NL_BEFORE) == 0u8 {
      if (prev_k == TK_NUM || prev_k == TK_STR || prev_k == TK_REGEX) &&
         (k == TK_NUM || k == TK_STR || k == TK_REGEX) {
        return set_err(st, ERR_SYNTAX, ln, cl)
      }
    }
    if k == TK_LPAREN && prev_k == TK_IDENT && (prev_f & TF_COND_KW) != 0u8 { prev_f = TF_COND_KW }
    else { prev_f = fl }
    prev_k = k
  }
  if sp > 0usize {
    return set_err(st, ERR_UNMATCHED_DELIM, last_ln, last_cl)
  }
  return OK
}

fn validate_tokens(
  mode: u8,
  n_toks: usize,
  tok_kind: &[u8],
  tok_line: &[u32],
  tok_col: &[u32],
  tok_flags: &[u8],
  dstk: &mut [u8],
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_line.len
  requires n_toks <= tok_col.len
  requires n_toks <= tok_flags.len
  requires dstk.len >= 130
  requires st.len >= 5
{
  if mode == MODE_JSON { return validate_json_tokens(n_toks, tok_kind, tok_line, tok_col, dstk, st) }
  if mode == MODE_CSS { return validate_css_tokens(n_toks, tok_kind, tok_line, tok_col, dstk, st) }
  return validate_jsts_tokens(n_toks, tok_kind, tok_line, tok_col, tok_flags, dstk, st)
}

// ============================================================================
// 5. JS/TS Structural Pre-Pass (Braces, Generics, Unary/Ternary, For-Parens)
// ============================================================================

fn next_sig_tok(n_toks: usize, tok_kind: &[u8], start: usize) -> usize
  requires n_toks <= tok_kind.len
{
  let mut i: usize = start
  while i < n_toks {
    let k: u8 = tok_kind[i]
    if k != TK_LINE_COMMENT && k != TK_BLOCK_COMMENT { return i }
    i = i + 1usize
  }
  return n_toks
}

fn is_stmt_start_kw(src: &[u8], src_off: usize, tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let o: usize = src_off + (tok_start[idx] as usize)
  let l: usize = tok_len[idx] as usize
  if l < 2usize || l > 8usize || o + l > src.len() { return false }
  if l == 2usize {
    let c0: u8 = src[o]; let c1: u8 = src[o + 1usize]
    return (c0 == 105u8 && c1 == 102u8) || (c0 == 100u8 && c1 == 111u8)
  }
  if l == 3usize {
    let c0: u8 = src[o]; let c1: u8 = src[o + 1usize]; let c2: u8 = src[o + 2usize]
    return (c0 == 108u8 && c1 == 101u8 && c2 == 116u8) || (c0 == 118u8 && c1 == 97u8 && c2 == 114u8) || (c0 == 102u8 && c1 == 111u8 && c2 == 114u8) || (c0 == 116u8 && c1 == 114u8 && c2 == 121u8)
  }
  if l == 5usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]
    return (w == W_CONS && c4 == 116u8) || (w == W_WHIL && c4 == 101u8) || (w == W_THRO && c4 == 119u8) || (w == W_BREA && c4 == 107u8) || (w == W_CLAS && c4 == 115u8)
  }
  if l == 6usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]; let c5: u8 = src[o + 5usize]
    return (w == W_RETU && c4 == 114u8 && c5 == 110u8) || (w == W_SWIT && c4 == 99u8 && c5 == 104u8)
  }
  if l == 8usize {
    let w0: u32 = load_le32(src, o); let w1: u32 = load_le32(src, o + 4usize)
    return (w0 == W_FUNC && w1 == W_TION) || (w0 == W_CONT && w1 == W_INUE)
  }
  return false
}

// Linear structural pre-pass for JS/TS tokens:
// - Marks `{` as TM_BRACE_OBJ vs TM_BRACE_BLOCK (and matching `}` with same bit)
// - Marks unary `+`/`-` as TM_UNARY_SIGN
// - Marks `for (...)` parens with TM_FOR_PAREN and grouping parens with TM_GROUP_PAREN
// - Marks TS optional `?` (TM_TS_OPT_Q) vs ternary `?` / `:` (TM_TERNARY_Q / TM_TERNARY_COLON)
// - Marks TS generic `<` / `>` pairs with TF_GENERIC_OPEN / TF_GENERIC_CLOSE
fn analyze_jsts_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  mode: u8,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &mut [u8],
  tok_meta: &mut [u8],
  brace_stk: &mut [u8],
  paren_stk: &mut [u8],
  brace_idx: &mut [u32],
) -> ()
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires n_toks <= tok_meta.len
  requires brace_stk.len >= 130
  requires paren_stk.len >= 130
  requires brace_idx.len >= 130
{
  for i in 0usize..n_toks { tok_meta[i] = 0u8 }

  let mut bsp: usize = 0usize
  let mut psp: usize = 0usize
  let mut tern_depth: usize = 0usize

  let mut prev_k: u8 = TK_EOF
  let mut prev_f: u8 = 0u8
  let mut prev_start: u32 = 0u32
  let mut prev_len: u32 = 0u32

  for i in 0usize..n_toks {
    let k: u8 = tok_kind[i]
    if k == TK_LINE_COMMENT || k == TK_BLOCK_COMMENT { continue }
    let f: u8 = tok_flags[i]
    let cur_start: u32 = tok_start[i]
    let cur_len: u32 = tok_len[i]

    if k == TK_LPAREN {
      let mut pm: u8 = 0u8
      if prev_k == TK_IDENT && prev_len == 3u32 && eq3(src, src_off + (prev_start as usize), 102u8, 111u8, 114u8) {
        pm = TM_FOR_PAREN
      } else if prev_k == TK_EOF || prev_k == TK_OP || prev_k == TK_UNARY_OP || prev_k == TK_LPAREN || prev_k == TK_LBRACK || prev_k == TK_COMMA || prev_k == TK_COLON || prev_k == TK_QUESTION || prev_k == TK_ARROW || (prev_k == TK_IDENT && (prev_f & TF_EXPR_KW) != 0u8) {
        pm = TM_GROUP_PAREN
      }
      tok_meta[i] = pm
      if psp < MAX_DEPTH { paren_stk[psp & 127usize] = pm; psp = psp + 1usize }
    } else if k == TK_RPAREN {
      if psp > 0usize { psp = psp - 1usize; tok_meta[i] = paren_stk[psp & 127usize] }
    } else if k == TK_LBRACE {
      let mut is_obj: bool = false
      if prev_k == TK_OP || prev_k == TK_LPAREN || prev_k == TK_LBRACK || prev_k == TK_COMMA || prev_k == TK_COLON || prev_k == TK_QUESTION || prev_k == TK_TMPL_HEAD || prev_k == TK_TMPL_MIDDLE {
        is_obj = true
      } else if prev_k == TK_IDENT {
        let po: usize = src_off + (prev_start as usize)
        let pl: usize = prev_len as usize
        let is_else_or_do: bool = (pl == 4usize && eq4(src, po, W_ELSE)) || (pl == 2usize && eq2(src, po, 100u8, 111u8))
        if (prev_f & TF_EXPR_KW) != 0u8 && !is_else_or_do { is_obj = true }
        else if pl == 6usize && (eq6(src, po, W_IMPO, 114u8, 116u8) || eq6(src, po, W_EXPO, 114u8, 116u8)) { is_obj = true }
      }
      let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
      if ni < tok_kind.len() && tok_kind[ni] == TK_IDENT && is_stmt_start_kw(src, src_off, tok_start, tok_len, ni) { is_obj = false }
      if prev_k == TK_ARROW { is_obj = false }
      let bm: u8 = if is_obj { TM_BRACE_OBJ } else { TM_BRACE_BLOCK }
      tok_meta[i] = bm
      if bsp < MAX_DEPTH { brace_stk[bsp & 127usize] = bm; brace_idx[bsp & 127usize] = i as u32; bsp = bsp + 1usize }
    } else if k == TK_RBRACE {
      if bsp > 0usize { bsp = bsp - 1usize; tok_meta[i] = brace_stk[bsp & 127usize] }
    } else if k == TK_SEMI {
      if bsp > 0usize && brace_stk[(bsp - 1usize) & 127usize] == TM_BRACE_OBJ && mode != MODE_TS {
        brace_stk[(bsp - 1usize) & 127usize] = TM_BRACE_BLOCK
        let bi: usize = brace_idx[(bsp - 1usize) & 127usize] as usize
        if bi < n_toks { tok_meta[bi] = TM_BRACE_BLOCK }
      }
    } else if k == TK_OP {
      let off: usize = src_off + (cur_start as usize)
      let tl: usize = cur_len as usize
      if off < src.len() {
        let ob: u8 = src[off]
        if tl == 1usize && (ob == 43u8 || ob == 45u8) {
          if prev_allows_regex(prev_k, prev_f, false) { tok_meta[i] = TM_UNARY_SIGN }
        } else if mode == MODE_TS && tl == 1usize && ob == 60u8 {
        let can_gen: bool = prev_k == TK_IDENT || prev_k == TK_OP || prev_k == TK_COLON || prev_k == TK_LPAREN || prev_k == TK_COMMA || prev_k == TK_ARROW
        if can_gen {
          let mut j: usize = i + 1usize
          let mut gd: usize = 1usize
          let mut pd: usize = 0usize
          let mut bd: usize = 0usize
          let mut ok_gen: bool = true
          let mut steps: usize = 0usize
          for jj in (i + 1usize)..n_toks {
            if gd == 0usize || steps >= 96usize { break }
            let jk: u8 = tok_kind[jj]
            if jk == TK_LINE_COMMENT || jk == TK_BLOCK_COMMENT { continue }
            steps = steps + 1usize
            if jk == TK_SEMI && bd == 0usize { ok_gen = false; break }
            if jk == TK_LPAREN { pd = pd + 1usize }
            else if jk == TK_RPAREN { if pd == 0usize { ok_gen = false; break }; pd = pd - 1usize }
            else if jk == TK_LBRACE { bd = bd + 1usize }
            else if jk == TK_RBRACE { if bd == 0usize { ok_gen = false; break }; bd = bd - 1usize }
            else if jk == TK_OP && pd == 0usize && bd == 0usize {
              let jo: usize = src_off + (tok_start[jj] as usize)
              let jl: usize = tok_len[jj] as usize
              if jo < src.len() {
                let jb: u8 = src[jo]
                if jl == 1usize && jb == 60u8 { gd = gd + 1usize }
                else if jl == 1usize && jb == 62u8 { gd = gd - 1usize }
                else if jl == 1usize && (jb == 43u8 || jb == 45u8 || jb == 42u8 || jb == 47u8 || jb == 37u8) { ok_gen = false; break }
                else if jl >= 2usize && (jb == 61u8 || jb == 33u8 || jb == 38u8 || jb == 124u8) { ok_gen = false; break }
              }
            }
            if gd == 0usize { j = jj; break }
          }
          if ok_gen && gd == 0usize && j < n_toks {
            let after: usize = next_sig_tok(n_toks, tok_kind, j + 1usize)
            let mut valid_after: bool = after >= n_toks
            if !valid_after {
              let ak: u8 = tok_kind[after]
              let ao: usize = src_off + (tok_start[after] as usize)
              let al: usize = tok_len[after] as usize
              let is_ext_imp: bool = (al == 7usize && eq7(src, ao, W_EXTE, 110u8, 100u8, 115u8)) || (al == 10usize && eq10(src, ao, W_IMPL, W_EMEN, 116u8, 115u8))
              if ak == TK_LPAREN || ak == TK_LBRACE || ak == TK_RPAREN || ak == TK_COMMA || ak == TK_SEMI || ak == TK_COLON || ak == TK_LBRACK || ak == TK_RBRACK || ak == TK_OP || ak == TK_ARROW || ak == TK_DOT || (tok_flags[after] & TF_NL_BEFORE) != 0u8 || (ak == TK_IDENT && is_ext_imp) {
                valid_after = true
              }
            }
            if valid_after {
              tok_flags[i] = tok_flags[i] | TF_GENERIC_OPEN
              tok_flags[j] = tok_flags[j] | TF_GENERIC_CLOSE
            }
          }
        }
      }
      }
    } else if k == TK_QUESTION {
      let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
      if mode == MODE_TS && ni < n_toks && (tok_kind[ni] == TK_COLON || tok_kind[ni] == TK_COMMA || tok_kind[ni] == TK_RPAREN || tok_kind[ni] == TK_SEMI) {
        tok_meta[i] = TM_TS_OPT_Q
      } else {
        tok_meta[i] = TM_TERNARY_Q; tern_depth = tern_depth + 1usize
      }
    } else if k == TK_COLON {
      if tern_depth > 0usize { tok_meta[i] = TM_TERNARY_COLON; tern_depth = tern_depth - 1usize }
    }
    prev_k = k; prev_f = f; prev_start = cur_start; prev_len = cur_len
  }
}

// ============================================================================
// 6. Wadler-Lindig Flat-Arena Doc IR, O(N) Group Widths & Linear Renderer
// ============================================================================

fn doc_push(
  dk: &mut [u8],
  da: &mut [u32],
  db: &mut [u32],
  n_docs: &mut [usize],
  kind: u8,
  a: u32,
  b: u32,
) -> bool
  requires dk.len <= da.len
  requires dk.len <= db.len
  requires n_docs.len >= 1
{
  let idx: usize = n_docs[0usize]
  if idx < dk.len() {
    dk[idx] = kind
    da[idx] = a
    db[idx] = b
    n_docs[0usize] = idx + 1usize
    return true
  }
  return false
}

fn lit_len(id: u32) -> u32 {
  if id <= 8u32 || id == 10u32 { return 1u32 }
  if id == 9u32 || id == 11u32 || id == 12u32 || id == 13u32 || id == 17u32 { return 2u32 }
  if id == 14u32 || id == 15u32 { return 3u32 }
  if id == 16u32 { return 11u32 }
  return 0u32
}

fn write_lit(out: &mut [u8], pos: usize, cap: usize, id: u32) -> usize
  requires cap <= out.len
{
  if id <= 10u32 && id != 9u32 {
    if pos < cap {
      let mut ch: u8 = 32u8
      if id == LIT_LBRACE { ch = 123u8 }
      else if id == LIT_RBRACE { ch = 125u8 }
      else if id == LIT_LBRACK { ch = 91u8 }
      else if id == LIT_RBRACK { ch = 93u8 }
      else if id == LIT_LPAREN { ch = 40u8 }
      else if id == LIT_RPAREN { ch = 41u8 }
      else if id == LIT_COMMA { ch = 44u8 }
      else if id == LIT_COLON { ch = 58u8 }
      else if id == LIT_SEMI { ch = 59u8 }
      out[pos] = ch
      return pos + 1usize
    }
    return cap + 1usize
  }
  if id == LIT_COLON_SP || id == LIT_SP_LBRACE || id == LIT_EMPTY_OBJ || id == LIT_EMPTY_ARR || id == LIT_COMMA_SP {
    if pos + 2usize <= cap {
      let mut b0: u8 = 58u8
      let mut b1: u8 = 32u8
      if id == LIT_SP_LBRACE { b0 = 32u8; b1 = 123u8 }
      else if id == LIT_EMPTY_OBJ { b0 = 123u8; b1 = 125u8 }
      else if id == LIT_EMPTY_ARR { b0 = 91u8; b1 = 93u8 }
      else if id == LIT_COMMA_SP { b0 = 44u8; b1 = 32u8 }
      out[pos] = b0
      out[pos + 1usize] = b1
      return pos + 2usize
    }
    return cap + 1usize
  }
  if id == LIT_SP_COLON_SP || id == LIT_SP_Q_SP {
    if pos + 3usize <= cap {
      out[pos] = 32u8
      out[pos + 1usize] = if id == LIT_SP_COLON_SP { 58u8 } else { 63u8 }
      out[pos + 2usize] = 32u8
      return pos + 3usize
    }
    return cap + 1usize
  }
  if id == LIT_BANG_IMP {
    if pos + 11usize <= cap {
      let n: usize = write_bang_imp_bytes(out, pos, cap, true)
      return pos + n
    }
    return cap + 1usize
  }
  return pos
}

// Compute exact flat_width for every DOC_GROUP_BEGIN in O(N) using caller scratch (zero allocs!)
fn resolve_group_widths(n_docs: usize, dk: &[u8], da: &mut [u32], db: &[u32], g_idx: &mut [u32], g_w: &mut [u32]) -> i32
  requires n_docs <= dk.len
  requires n_docs <= da.len
  requires n_docs <= db.len
  requires g_idx.len >= 132
  requires g_w.len >= 132
{
  let mut gsp: usize = 0usize
  for i in 0usize..n_docs {
    let k: u8 = dk[i]
    if k == DOC_GROUP_BEGIN {
      if gsp < 128usize {
        let s: usize = gsp & 127usize
        g_idx[s] = i as u32
        g_w[s] = 0u32
        gsp = gsp + 1usize
      } else {
        return ERR_DEPTH
      }
    } else if k == DOC_GROUP_END {
      if gsp > 0usize {
        gsp = gsp - 1usize
        let s: usize = gsp & 127usize
        let gi: usize = g_idx[s] as usize
        let w: u32 = g_w[s]
        if gi < n_docs { da[gi] = w }
        if gsp > 0usize {
          let ps: usize = (gsp - 1usize) & 127usize
          let pw: u32 = g_w[ps]
          if w >= INF_WIDTH || pw >= INF_WIDTH { g_w[ps] = INF_WIDTH }
          else { g_w[ps] = pw + w }
        }
      }
    } else if gsp > 0usize {
      let ps: usize = (gsp - 1usize) & 127usize
      let cur: u32 = g_w[ps]
      if cur < INF_WIDTH {
        if k == DOC_HARDLINE || k == DOC_BLANKLINE { g_w[ps] = INF_WIDTH }
        else if k == DOC_TEXT || k == DOC_STR_NORM { g_w[ps] = cur + db[i] }
        else if k == DOC_LIT { g_w[ps] = cur + lit_len(da[i]) }
        else if k == DOC_LINE { g_w[ps] = cur + 1u32 }
      }
    }
  }
  return OK
}

// Write a quote-normalized string literal (swaps ' <-> " only when no unescaped target quote exists inside)
fn write_str_norm(src: &[u8], off: usize, len: usize, want_single: bool, out: &mut [u8], pos: usize, cap: usize) -> usize
  requires off + len <= src.len
  requires cap <= out.len
{
  if pos + len > cap { return cap + 1usize }
  if len < 2usize {
    copy_bytes_fast(out, pos, src, off, len)
    return pos + len
  }
  let target: u8 = if want_single { 39u8 } else { 34u8 }
  let cur_q: u8 = src[off]
  if cur_q == target {
    copy_bytes_fast(out, pos, src, off, len)
    return pos + len
  }
  // Check whether target quote or escaped cur_q appears inside
  let mut can_swap: bool = true
  let mut j: usize = 1usize
  let inner_end: usize = len - 1usize
  while j < inner_end {
    let c: u8 = src[off + j]
    if c == 92u8 {
      // If string contains escaped quote, keep original quotes so escape count never changes
      if j + 1usize < inner_end && (src[off + j + 1usize] == cur_q || src[off + j + 1usize] == target) {
        can_swap = false
        break
      }
      j = j + 2usize
      continue
    }
    if c == target {
      can_swap = false
      break
    }
    j = j + 1usize
  }
  if !can_swap {
    copy_bytes_fast(out, pos, src, off, len)
    return pos + len
  }
  out[pos] = target
  if len > 2usize {
    if pos + 1usize + (len - 2usize) <= out.len && off + 1usize + (len - 2usize) <= src.len {
      copy_bytes_fast(out, pos + 1usize, src, off + 1usize, len - 2usize)
    }
  }
  out[pos + len - 1usize] = target
  return pos + len
}

fn fill_spaces_req(out: &mut [u8], pos: usize, n: usize) -> ()
  requires pos + n <= out.len
{
  if n == 0usize { return }
  if n == 2usize { out[pos] = 32u8; out[pos + 1usize] = 32u8; return }
  if n == 4usize { out[pos] = 32u8; out[pos + 1usize] = 32u8; out[pos + 2usize] = 32u8; out[pos + 3usize] = 32u8; return }
  for s in 0usize..n { out[pos + s] = 32u8 }
}

// Linear Wadler-Lindig Doc Renderer (O(N), zero allocs via caller g_flat stack!)
fn render_docs(
  src: &[u8],
  src_off: usize,
  n_docs: usize,
  dk: &[u8],
  da: &[u32],
  db: &[u32],
  max_width: u32,
  indent_w: u32,
  single_quote: bool,
  g_flat: &mut [u8],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_docs <= dk.len
  requires n_docs <= da.len
  requires n_docs <= db.len
  requires g_flat.len >= 132
  requires out_cap <= out.len
  requires st.len >= 5
{
  let mut gsp: usize = 0usize
  let mut pos: usize = 0usize
  let mut col: u32 = 0u32
  let mut ind: u32 = 0u32

  for i in 0usize..n_docs {
    let k: u8 = dk[i]
    if k == DOC_TEXT {
      let off: usize = src_off + (da[i] as usize)
      let len: usize = db[i] as usize
      if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if len == 1usize {
        if pos < out.len() && off < src.len() { out[pos] = src[off] } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      } else if len > 0usize {
        copy_bytes_fast(out, pos, src, off, len)
      }
      pos = pos + len
      col = col + (len as u32)
    } else if k == DOC_STR_NORM {
      let off: usize = src_off + (da[i] as usize)
      let len: usize = db[i] as usize
      if off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
      pos = write_str_norm(src, off, len, single_quote, out, pos, out_cap)
      if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      col = col + (len as u32)
    } else if k == DOC_LIT {
      let id: u32 = da[i]
      pos = write_lit(out, pos, out_cap, id)
      if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      col = col + lit_len(id)
    } else if k == DOC_GROUP_BEGIN {
      let flat_w: u32 = da[i]
      let parent_flat: bool = gsp > 0usize && g_flat[(gsp - 1usize) & 127usize] != 0u8
      let fits: bool = flat_w < INF_WIDTH && (parent_flat || (col + flat_w <= max_width))
      if gsp < 128usize {
        g_flat[gsp & 127usize] = if fits { 1u8 } else { 0u8 }
        gsp = gsp + 1usize
      } else {
        return set_err(st, ERR_DEPTH, 1u32, 1u32)
      }
    } else if k == DOC_GROUP_END {
      if gsp > 0usize { gsp = gsp - 1usize }
    } else if k == DOC_INDENT {
      ind = ind + indent_w
    } else if k == DOC_DEDENT {
      if ind >= indent_w { ind = ind - indent_w }
    } else if k == DOC_TRAIL_COMMA {
      let is_flat: bool = gsp > 0usize && g_flat[(gsp - 1usize) & 127usize] != 0u8
      if !is_flat {
        if pos < out_cap && pos < out.len() { out[pos] = 44u8; pos = pos + 1usize; col = col + 1u32 }
        else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
    } else if k == DOC_LINE || k == DOC_SOFTLINE {
      let is_flat: bool = gsp > 0usize && g_flat[(gsp - 1usize) & 127usize] != 0u8
      if is_flat {
        if k == DOC_LINE {
          if pos < out_cap && pos < out.len() { out[pos] = 32u8; pos = pos + 1usize; col = col + 1u32 }
          else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
      } else {
        while pos > 0usize && pos <= out_cap && out[pos - 1usize] == 32u8 { pos = pos - 1usize }
        let ind_u: usize = ind as usize
        if pos + 1usize + ind_u <= out_cap && pos + ind_u < out.len() {
          out[pos] = 10u8
          pos = pos + 1usize
          for sp_i in 0usize..ind_u {
            let sidx: usize = pos + sp_i
            if sidx < out.len() { out[sidx] = 32u8 } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
          }
          pos = pos + ind_u
          col = ind
        } else {
          return set_err(st, ERR_CAP, 1u32, 1u32)
        }
      }
    } else if k == DOC_HARDLINE || k == DOC_BLANKLINE {
      while pos > 0usize && pos <= out_cap && out[pos - 1usize] == 32u8 { pos = pos - 1usize }
      let extra_nl: usize = if k == DOC_BLANKLINE { 2usize } else { 1usize }
      let ind_u: usize = ind as usize
      if pos + extra_nl + ind_u <= out_cap && pos < out.len() {
        out[pos] = 10u8
        pos = pos + 1usize
        if k == DOC_BLANKLINE {
          if pos < 2usize || (pos <= out.len() && out[pos - 2usize] != 10u8) {
            if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
          }
        }
        for sp_i in 0usize..ind_u {
          let sidx: usize = pos + sp_i
          if sidx < out.len() { out[sidx] = 32u8 } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
        pos = pos + ind_u
        col = ind
      } else {
        return set_err(st, ERR_CAP, 1u32, 1u32)
      }
    }
  }

  while pos > 0usize && (out[pos - 1usize] == 32u8 || out[pos - 1usize] == 10u8) {
    pos = pos - 1usize
  }
  if pos > 0usize {
    if pos < out_cap { out[pos] = 10u8; pos = pos + 1usize }
    else { return set_err(st, ERR_CAP, 1u32, 1u32) }
  }
  st[4usize] = pos as i64
  return OK
}

// ============================================================================
// 7. Mode-Specific Wadler-Lindig Doc Builders (CSS, JS/TS) & Direct JSON
// ============================================================================

fn is_css_nested_at(src: &[u8], src_off: usize, tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let o: usize = src_off + (tok_start[idx] as usize)
  let l: usize = tok_len[idx] as usize
  if l < 6usize || l > 10usize || o + l > src.len() { return false }
  if l == 6usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]; let c5: u8 = src[o + 5usize]
    return (w == W_ATMD && c4 == 105u8 && c5 == 97u8) || (w == W_ATLY && c4 == 101u8 && c5 == 114u8)
  }
  if l == 9usize { return load_le32(src, o) == W_ATSP && load_le32(src, o + 4usize) == W_PORT && src[o + 8usize] == 115u8 }
  if l == 10usize {
    let w0: u32 = load_le32(src, o); let w1: u32 = load_le32(src, o + 4usize); let c8: u8 = src[o + 8usize]; let c9: u8 = src[o + 9usize]
    return (w0 == W_ATKY && w1 == W_FRAM && c8 == 101u8 && c9 == 115u8) || (w0 == W_ATCN && w1 == W_TAIN4 && c8 == 101u8 && c9 == 114u8)
  }
  return false
}

fn css_emit_nl(out: &mut [u8], pos: usize, out_cap: usize, ind: usize, is_blank: bool) -> usize
  requires out_cap <= out.len
{
  let mut p: usize = pos
  while p > 0usize && p <= out_cap && out[p - 1usize] == 32u8 { p = p - 1usize }
  let extra_nl: usize = if is_blank { 2usize } else { 1usize }
  if p + extra_nl + ind > out_cap { return out_cap + 1usize }
  out[p] = 10u8
  p = p + 1usize
  if is_blank {
    if p < 2usize || out[p - 2usize] != 10u8 { out[p] = 10u8; p = p + 1usize }
  }
  if p + ind <= out.len { fill_spaces_req(out, p, ind) }
  return p + ind
}

fn format_css_direct(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &[u8],
  indent_w: u32,
  bstk: &mut [u8],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires bstk.len >= 132
  requires out_cap <= out.len
  requires st.len >= 5
{
  // Block kind stack: 1=rule_decl_block, 2=at_nested_block
  let mut bsp: usize = 0usize
  let mut pending_at_nested: bool = false
  let mut paren_d: usize = 0usize
  let mut brack_d: usize = 0usize
  let mut in_decl_val: bool = false
  let mut line_start: bool = true
  let mut prev_k: u8 = TK_EOF
  let mut pos: usize = 0usize
  let mut ind: usize = 0usize
  let ind_step: usize = indent_w as usize
  let mut i: usize = 0usize

  while i < n_toks {
    let k: u8 = tok_kind[i]
    let fl: u8 = tok_flags[i]
    let cur_ts: u32 = if i < tok_start.len() { tok_start[i] } else { 0u32 }
    let cur_tl: u32 = if i < tok_len.len() { tok_len[i] } else { 0u32 }
    let mut in_rule: bool = false
    if bsp > 0usize { let bm1: usize = bsp - 1usize; if bm1 < bstk.len() { in_rule = bstk[bm1] == 1u8 } }

    if k == TK_BLOCK_COMMENT {
      if !line_start {
        if (fl & TF_NL_BEFORE) != 0u8 {
          pos = css_emit_nl(out, pos, out_cap, ind, (fl & TF_BLANK_BEFORE) != 0u8)
          if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        } else {
          if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
      }
      let off: usize = src_off + (cur_ts as usize)
      let len: usize = cur_tl as usize
      if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
      copy_bytes_fast(out, pos, src, off, len)
      pos = pos + len
      let i1: usize = i + 1usize
      if i1 < n_toks && i1 < tok_flags.len() && (tok_flags[i1] & TF_NL_BEFORE) != 0u8 {
        pos = css_emit_nl(out, pos, out_cap, ind, false)
        if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        line_start = true
      } else {
        line_start = false
      }
      prev_k = k; i = i + 1usize; continue
    }

    if k == TK_CSS_AT {
      pending_at_nested = is_css_nested_at(src, src_off, tok_start, tok_len, i)
      if !line_start {
        pos = css_emit_nl(out, pos, out_cap, ind, false)
        if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
      let off: usize = src_off + (cur_ts as usize)
      let len: usize = cur_tl as usize
      if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
      copy_bytes_fast(out, pos, src, off, len)
      pos = pos + len
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_LBRACE {
      let bk: u8 = if pending_at_nested { 2u8 } else { 1u8 }
      pending_at_nested = false
      in_decl_val = false
      let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
      if ni < tok_kind.len() && tok_kind[ni] == TK_RBRACE && ni == i + 1usize {
        if pos + 3usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 3usize <= out.len() { out[pos] = 32u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 123u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 125u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if i + 2usize < n_toks {
          pos = css_emit_nl(out, pos, out_cap, ind, bsp == 0usize)
          if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          line_start = true
        }
        prev_k = TK_RBRACE; i = i + 2usize; continue
      }
      if bsp < MAX_DEPTH && bsp < bstk.len() { bstk[bsp] = bk; bsp = bsp + 1usize } else { return set_err(st, ERR_DEPTH, 1u32, 1u32) }
      if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if pos + 2usize <= out.len() { out[pos] = 32u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 123u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      ind = ind + ind_step
      pos = css_emit_nl(out, pos, out_cap, ind, false)
      if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      line_start = true; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_RBRACE {
      if in_rule && in_decl_val && prev_k != TK_SEMI && prev_k != TK_LBRACE {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 59u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
      in_decl_val = false
      if bsp > 0usize { bsp = bsp - 1usize }
      if ind >= ind_step { ind = ind - ind_step }
      pos = css_emit_nl(out, pos, out_cap, ind, false)
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if pos < out.len() { out[pos] = 125u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      let i1r: usize = i + 1usize
      if i1r < n_toks && i1r < tok_kind.len() && tok_kind[i1r] != TK_RBRACE {
        pos = css_emit_nl(out, pos, out_cap, ind, bsp == 0usize)
        if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        line_start = true
      } else {
        line_start = false
      }
      prev_k = k; i = i + 1usize; continue
    }

    if k == TK_SEMI {
      in_decl_val = false
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if pos < out.len() { out[pos] = 59u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      let i1r: usize = i + 1usize
      if i1r < n_toks && i1r < tok_kind.len() && tok_kind[i1r] != TK_RBRACE {
        pos = css_emit_nl(out, pos, out_cap, ind, false)
        if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        line_start = true
      }
      prev_k = k; i = i + 1usize; continue
    }

    if k == TK_COMMA {
      if !in_rule && paren_d == 0usize && brack_d == 0usize {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        out[pos] = 44u8; pos = pos + 1usize
        pos = css_emit_nl(out, pos, out_cap, ind, false)
        if pos > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        line_start = true
      } else {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 44u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        line_start = false
      }
      prev_k = k; i = i + 1usize; continue
    }

    if k == TK_COLON {
      if (in_rule && paren_d == 0usize) || paren_d > 0usize {
        if cur_tl == 1u32 && (in_rule || paren_d > 0usize) {
          if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if pos + 2usize <= out.len() { out[pos] = 58u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if in_rule { in_decl_val = true }
        } else {
          let off: usize = src_off + (cur_ts as usize)
          let len: usize = cur_tl as usize
          if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
          copy_bytes_fast(out, pos, src, off, len)
          pos = pos + len
        }
      } else {
        if !line_start && (fl & TF_SPACE_BEFORE) != 0u8 && prev_k != TK_LPAREN && prev_k != TK_COMMA {
          if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
        let off: usize = src_off + (cur_ts as usize)
        let len: usize = cur_tl as usize
        if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
        copy_bytes_fast(out, pos, src, off, len)
        pos = pos + len
      }
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_CSS_BANG {
      if pos + 11usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      pos = pos + write_bang_imp_bytes(out, pos, out_cap, true)
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_LPAREN {
      if !line_start && prev_k != TK_CSS_IDENT && prev_k != TK_LPAREN && prev_k != TK_COMMA && prev_k != TK_COLON {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      } else if !line_start && prev_k == TK_CSS_IDENT && (fl & TF_SPACE_BEFORE) != 0u8 {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
      paren_d = paren_d + 1usize
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      out[pos] = 40u8; pos = pos + 1usize
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_RPAREN {
      if paren_d > 0usize { paren_d = paren_d - 1usize }
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      out[pos] = 41u8; pos = pos + 1usize
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_LBRACK {
      if !line_start && (fl & TF_SPACE_BEFORE) != 0u8 && prev_k != TK_LPAREN && prev_k != TK_COMMA {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
      brack_d = brack_d + 1usize
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      out[pos] = 91u8; pos = pos + 1usize
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_RBRACK {
      if brack_d > 0usize { brack_d = brack_d - 1usize }
      if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      out[pos] = 93u8; pos = pos + 1usize
      line_start = false; prev_k = k; i = i + 1usize; continue
    }

    if k == TK_OP {
      let off: usize = src_off + (cur_ts as usize)
      let len: usize = cur_tl as usize
      let c0: u8 = src[off]
      let need_sp_around: bool = (len == 1usize && (c0 == 62u8 || c0 == 43u8 || c0 == 126u8 || c0 == 45u8 || c0 == 47u8)) && brack_d == 0usize && !(c0 == 42u8)
      if need_sp_around {
        if !line_start && prev_k != TK_LPAREN && prev_k != TK_COLON && prev_k != TK_COMMA {
          if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
        if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
        copy_bytes_fast(out, pos, src, off, len)
        pos = pos + len
        if i + 1usize < n_toks && tok_kind[i + 1usize] != TK_RPAREN && tok_kind[i + 1usize] != TK_SEMI {
          if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
          if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        }
        line_start = false; prev_k = k; i = i + 1usize; continue
      }
    }

    if !line_start {
      let mut need_sp: bool = false
      if prev_k == TK_CSS_AT || prev_k == TK_RPAREN || prev_k == TK_RBRACK {
        if k != TK_DOT && k != TK_COLON && k != TK_RPAREN && k != TK_RBRACK && k != TK_COMMA && k != TK_SEMI {
          if (fl & TF_SPACE_BEFORE) != 0u8 || prev_k == TK_CSS_AT { need_sp = true }
        }
      } else if in_decl_val {
        if prev_k != TK_COLON && prev_k != TK_LPAREN && prev_k != TK_COMMA && prev_k != TK_OP { need_sp = true }
      } else if brack_d == 0usize && paren_d == 0usize {
        if (fl & TF_SPACE_BEFORE) != 0u8 && prev_k != TK_OP && prev_k != TK_COMMA && prev_k != TK_LPAREN { need_sp = true }
      } else if paren_d > 0usize {
        if (fl & TF_SPACE_BEFORE) != 0u8 && prev_k != TK_LPAREN && prev_k != TK_COLON && prev_k != TK_COMMA && prev_k != TK_OP { need_sp = true }
      }
      if need_sp {
        if pos >= out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }
    }
    let off: usize = src_off + (cur_ts as usize)
    let len: usize = cur_tl as usize
    if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
    copy_bytes_fast(out, pos, src, off, len)
    pos = pos + len
    line_start = false; prev_k = k; i = i + 1usize
  }

  while pos > 0usize && (out[pos - 1usize] == 32u8 || out[pos - 1usize] == 10u8) {
    pos = pos - 1usize
  }
  if pos > 0usize {
    if pos < out_cap { out[pos] = 10u8; pos = pos + 1usize }
    else { return set_err(st, ERR_CAP, 1u32, 1u32) }
  }
  st[4usize] = pos as i64
  return OK
}

fn is_asi_hazard_tok(src: &[u8], src_off: usize, tok_kind: &[u8], tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let k: u8 = tok_kind[idx]
  if k == TK_LPAREN || k == TK_LBRACK || k == TK_TMPL_NO_SUB || k == TK_TMPL_HEAD || k == TK_REGEX { return true }
  if k == TK_OP && tok_len[idx] == 1u32 {
    let b: u8 = src[src_off + (tok_start[idx] as usize)]
    if b == 43u8 || b == 45u8 || b == 47u8 { return true }
  }
  return false
}

fn is_kw_space_before_lparen(src: &[u8], src_off: usize, tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let o: usize = src_off + (tok_start[idx] as usize)
  let l: usize = tok_len[idx] as usize
  if l < 2usize || l > 6usize || o + l > src.len() { return false }
  if l == 2usize {
    let c0: u8 = src[o]; let c1: u8 = src[o + 1usize]
    return (c0 == 105u8 && (c1 == 102u8 || c1 == 110u8)) || (c0 == 111u8 && c1 == 102u8)
  }
  if l == 3usize {
    let c0: u8 = src[o]; let c1: u8 = src[o + 1usize]; let c2: u8 = src[o + 2usize]
    return (c0 == 102u8 && c1 == 111u8 && c2 == 114u8) || (c0 == 110u8 && c1 == 101u8 && c2 == 119u8)
  }
  if l == 4usize {
    let w: u32 = load_le32(src, o)
    return w == W_WITH || w == W_CASE
  }
  if l == 5usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]
    return (w == W_WHIL && c4 == 101u8) || (w == W_CATC && c4 == 104u8) || (w == W_THRO && c4 == 119u8) || (w == W_AWAI && c4 == 116u8) || (w == W_YIEL && c4 == 100u8)
  }
  let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]; let c5: u8 = src[o + 5usize]
  return (w == W_SWIT && c4 == 99u8 && c5 == 104u8) || (w == W_RETU && c4 == 114u8 && c5 == 110u8) || (w == W_TYPE && c4 == 111u8 && c5 == 102u8) || (w == W_DELE && c4 == 116u8 && c5 == 101u8)
}

fn is_close_cont_kw(src: &[u8], src_off: usize, tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let o: usize = src_off + (tok_start[idx] as usize)
  let l: usize = tok_len[idx] as usize
  if l < 4usize || l > 7usize || o + l > src.len() { return false }
  if l == 4usize {
    let w: u32 = load_le32(src, o)
    return w == W_ELSE || w == W_FROM
  }
  if l == 5usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]
    return (w == W_CATC && c4 == 104u8) || (w == W_WHIL && c4 == 101u8)
  }
  if l == 7usize {
    return load_le32(src, o) == W_FINA && src[o + 4usize] == 108u8 && src[o + 5usize] == 108u8 && src[o + 6usize] == 121u8
  }
  return false
}

fn is_asi_end_kw(src: &[u8], src_off: usize, tok_start: &[u32], tok_len: &[u32], idx: usize) -> bool {
  let o: usize = src_off + (tok_start[idx] as usize)
  let l: usize = tok_len[idx] as usize
  if l < 4usize || l > 8usize || o + l > src.len() { return false }
  if l == 4usize {
    let w: u32 = load_le32(src, o)
    return w == W_TRUE || w == W_NULL || w == W_THIS
  }
  if l == 5usize {
    let w: u32 = load_le32(src, o); let c4: u8 = src[o + 4usize]
    return (w == W_FALS && c4 == 101u8) || (w == W_BREA && c4 == 107u8)
  }
  if l == 6usize {
    return load_le32(src, o) == W_RETU && src[o + 4usize] == 114u8 && src[o + 5usize] == 110u8
  }
  if l == 8usize {
    return load_le32(src, o) == W_CONT && load_le32(src, o + 4usize) == W_INUE
  }
  return false
}

// Check if bracket/paren starting at `open_i` contains a top-level comma (warrants Wadler-Lindig group!)
fn list_has_comma(n_toks: usize, tok_kind: &[u8], open_i: usize, open_k: u8, close_k: u8) -> bool
  requires n_toks <= tok_kind.len
{
  let mut d: usize = 1usize
  let mut j: usize = open_i + 1usize
  while j < n_toks && d > 0usize {
    let k: u8 = tok_kind[j]
    if k == open_k { d = d + 1usize }
    else if k == close_k { d = d - 1usize }
    else if k == TK_COMMA && d == 1usize { return true }
    j = j + 1usize
  }
  return false
}

fn build_docs_jsts(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &[u8],
  tok_meta: &[u8],
  want_semi: bool,
  trail_comma: u8,
  cstk: &mut [u8],
  dk: &mut [u8],
  da: &mut [u32],
  db: &mut [u32],
  n_docs: &mut [usize],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires n_toks <= tok_meta.len
  requires cstk.len >= 132
  requires dk.len <= da.len
  requires dk.len <= db.len
  requires n_docs.len >= 1
{
  let mut csp: usize = 0usize
  let mut line_start: bool = true
  let mut prev_k: u8 = TK_EOF
  let mut prev_f: u8 = 0u8
  let mut prev_m: u8 = 0u8
  let mut prev_i: usize = n_toks
  let mut in_decorator: bool = false
  let mut nd: usize = n_docs[0usize]
  let mut i: usize = 0usize

    while i < n_toks {
      let k: u8 = tok_kind[i]
      let fl: u8 = tok_flags[i]
      let mt: u8 = tok_meta[i]
      let ts_i: u32 = tok_start[i]
      let tl_i: u32 = tok_len[i]
      let has_nxt: bool = i + 1usize < n_toks
      let nxt_k: u8 = if has_nxt { tok_kind[i + 1usize] } else { TK_EOF }
      let nxt_f: u8 = if has_nxt { tok_flags[i + 1usize] } else { 0u8 }
      let top_c: u8 = if csp > 0usize { cstk[csp - 1usize] } else { 0u8 }

      // 1. Line comments `//...`
      if k == TK_LINE_COMMENT {
        if !line_start {
          if (fl & TF_NL_BEFORE) != 0u8 {
            let hl: u8 = if (fl & TF_BLANK_BEFORE) != 0u8 { DOC_BLANKLINE } else { DOC_HARDLINE }
            if nd < dk.len() { dk[nd] = hl; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          } else {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
        }
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        if has_nxt {
          if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        }
        i = i + 1usize
        continue
      }

      // 2. Block comments `/*...*/`
      if k == TK_BLOCK_COMMENT {
        if !line_start {
          if (fl & TF_NL_BEFORE) != 0u8 {
            let hl: u8 = if (fl & TF_BLANK_BEFORE) != 0u8 { DOC_BLANKLINE } else { DOC_HARDLINE }
            if nd < dk.len() { dk[nd] = hl; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          } else if prev_k != TK_LPAREN && prev_k != TK_LBRACK {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
        }
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        if has_nxt && (nxt_f & TF_NL_BEFORE) != 0u8 {
          if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        } else {
          if has_nxt && nxt_k != TK_COMMA && nxt_k != TK_SEMI && nxt_k != TK_RPAREN && nxt_k != TK_RBRACK {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          line_start = false
        }
        i = i + 1usize
        continue
      }

      // 3. Preserve blank line or statement newline between top-level / block statements
      if (top_c == 0u8 || top_c == 1u8) && !line_start && (fl & TF_NL_BEFORE) != 0u8 {
        if prev_k == TK_RBRACE || prev_k == TK_SEMI || in_decorator {
          if !(prev_k == TK_RBRACE && k == TK_IDENT && is_close_cont_kw(src, src_off, tok_start, tok_len, i)) &&
             k != TK_RBRACE && k != TK_RPAREN && k != TK_RBRACK && k != TK_COMMA && k != TK_SEMI && k != TK_DOT && k != TK_OPT_CHAIN {
            let hl: u8 = if (fl & TF_BLANK_BEFORE) != 0u8 { DOC_BLANKLINE } else { DOC_HARDLINE }
            if nd < dk.len() { dk[nd] = hl; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            line_start = true
            in_decorator = false
          }
        } else if (fl & TF_BLANK_BEFORE) != 0u8 && k != TK_RBRACE && k != TK_RPAREN && k != TK_RBRACK && k != TK_COMMA && k != TK_SEMI {
          if nd < dk.len() { dk[nd] = DOC_BLANKLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        } else if prev_k != TK_OP && prev_k != TK_COMMA && prev_k != TK_COLON && prev_k != TK_QUESTION && prev_k != TK_ARROW && prev_k != TK_LBRACE && prev_k != TK_LPAREN && prev_k != TK_LBRACK && prev_k != TK_DOT && prev_k != TK_OPT_CHAIN && k != TK_OP && k != TK_DOT && k != TK_OPT_CHAIN && k != TK_QUESTION && k != TK_COLON && k != TK_RBRACE && k != TK_COMMA && k != TK_SEMI {
          if want_semi && prev_k != TK_EOF && !(prev_k == TK_IDENT && (prev_f & TF_KW) != 0u8 && !is_asi_end_kw(src, src_off, tok_start, tok_len, prev_i)) {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SEMI; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        }
      }

      // 4. Open brace `{`
      if k == TK_LBRACE {
        if !line_start && prev_k != TK_LPAREN && prev_k != TK_LBRACK && prev_k != TK_TMPL_HEAD && prev_k != TK_TMPL_MIDDLE && prev_k != TK_COMMA && prev_k != TK_COLON && prev_k != TK_OP && prev_k != TK_ARROW && prev_k != TK_QUESTION {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        if has_nxt && nxt_k == TK_RBRACE {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_EMPTY_OBJ; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = false
          prev_k = TK_RBRACE
          prev_f = nxt_f
          prev_m = tok_meta[i + 1usize]
          prev_i = i + 1usize
          i = i + 2usize
          continue
        }
        if mt == TM_BRACE_OBJ {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 2u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_GROUP_BEGIN; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LBRACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_INDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        } else {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 1u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LBRACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_INDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        }
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 5. Close brace `}`
      if k == TK_RBRACE {
        let mut ck: u8 = 1u8
        if csp > 0usize { csp = csp - 1usize; ck = cstk[csp] }
        if ck == 2u8 {
          if trail_comma != TC_NONE && prev_k != TK_COMMA && prev_k != TK_LBRACE && prev_k != TK_SEMI {
            if nd < dk.len() { dk[nd] = DOC_TRAIL_COMMA; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_DEDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RBRACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_GROUP_END; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if nd < dk.len() { dk[nd] = DOC_DEDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RBRACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 6. Open bracket `[`
      if k == TK_LBRACK {
        let is_index: bool = prev_k == TK_IDENT || prev_k == TK_RPAREN || prev_k == TK_RBRACK || prev_k == TK_OPT_CHAIN || prev_k == TK_STR
        if !line_start && !is_index && prev_k != TK_LPAREN && prev_k != TK_LBRACK && prev_k != TK_TMPL_HEAD && prev_k != TK_TMPL_MIDDLE && prev_k != TK_COMMA && prev_k != TK_COLON && prev_k != TK_OP && prev_k != TK_ARROW && prev_k != TK_QUESTION {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        if has_nxt && nxt_k == TK_RBRACK {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_EMPTY_ARR; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = false
          prev_k = TK_RBRACK; prev_f = nxt_f; prev_m = tok_meta[i + 1usize]; prev_i = i + 1usize
          i = i + 2usize
          continue
        }
        let use_grp: bool = !is_index || list_has_comma(n_toks, tok_kind, i, TK_LBRACK, TK_RBRACK)
        if use_grp {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 3u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_GROUP_BEGIN; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LBRACK; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_INDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_SOFTLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 4u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LBRACK; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 7. Close bracket `]`
      if k == TK_RBRACK {
        let mut ck: u8 = 4u8
        if csp > 0usize { csp = csp - 1usize; ck = cstk[csp] }
        if ck == 3u8 {
          if trail_comma != TC_NONE && prev_k != TK_COMMA && prev_k != TK_LBRACK {
            if nd < dk.len() { dk[nd] = DOC_TRAIL_COMMA; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_DEDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_SOFTLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RBRACK; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_GROUP_END; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RBRACK; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 8. Open paren `(`
      if k == TK_LPAREN {
        let need_sp: bool = !line_start && (
          prev_k == TK_OP || prev_k == TK_ARROW || prev_k == TK_QUESTION ||
          (prev_k == TK_IDENT && prev_i < n_toks && is_kw_space_before_lparen(src, src_off, tok_start, tok_len, prev_i))
        )
        if need_sp {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        if mt == TM_FOR_PAREN {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 7u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LPAREN; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else if list_has_comma(n_toks, tok_kind, i, TK_LPAREN, TK_RPAREN) {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 5u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_GROUP_BEGIN; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LPAREN; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_INDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_SOFTLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 6u8; csp = csp + 1usize } else { return ERR_DEPTH } }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_LPAREN; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 9. Close paren `)`
      if k == TK_RPAREN {
        let mut ck: u8 = 6u8
        if csp > 0usize { csp = csp - 1usize; ck = cstk[csp] }
        if ck == 5u8 {
          if trail_comma == TC_ALL && prev_k != TK_COMMA && prev_k != TK_LPAREN {
            if nd < dk.len() { dk[nd] = DOC_TRAIL_COMMA; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_DEDENT; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_SOFTLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RPAREN; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if nd < dk.len() { dk[nd] = DOC_GROUP_END; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_RPAREN; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 10. Semicolon `;`
      if k == TK_SEMI {
        if top_c == 7u8 {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SEMI; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
          if ni < n_toks {
            let nik: u8 = tok_kind[ni]
            if nik != TK_RPAREN && nik != TK_SEMI {
              if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            }
          }
          line_start = false
        } else {
          if prev_k == TK_SEMI {
            i = i + 1usize
            continue
          }
          let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
          let need_for_asi: bool = !want_semi && ni < n_toks && is_asi_hazard_tok(src, src_off, tok_kind, tok_start, tok_len, ni)
          if want_semi || need_for_asi || top_c == 2u8 {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SEMI; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if top_c == 2u8 && ni < n_toks && tok_kind[ni] != TK_RBRACE {
            if nd < dk.len() { dk[nd] = DOC_LINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            line_start = true
          } else if (top_c == 0u8 || top_c == 1u8) && has_nxt && nxt_k != TK_RBRACE && nxt_k != TK_LINE_COMMENT {
            let hl: u8 = if (nxt_f & TF_BLANK_BEFORE) != 0u8 { DOC_BLANKLINE } else { DOC_HARDLINE }
            if nd < dk.len() { dk[nd] = hl; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            line_start = true
          }
        }
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 11. Comma `,`
      if k == TK_COMMA {
        let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
        if ni < n_toks {
          let nik: u8 = tok_kind[ni]
          if (top_c == 2u8 && nik == TK_RBRACE) || (top_c == 3u8 && nik == TK_RBRACK) || (top_c == 5u8 && nik == TK_RPAREN) {
            i = i + 1usize
            continue
          }
        }
        if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_COMMA; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        if top_c == 2u8 || top_c == 3u8 || top_c == 5u8 {
          if nd < dk.len() { dk[nd] = DOC_LINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          line_start = true
        } else if ni < n_toks {
          let nik: u8 = tok_kind[ni]
          let nif: u8 = tok_flags[ni]
          if nik != TK_RPAREN && nik != TK_RBRACK && nik != TK_RBRACE && (nif & TF_GENERIC_CLOSE) == 0u8 {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            line_start = false
          }
        }
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 12. Colon `:` and Question `?`
      if k == TK_COLON {
        if mt == TM_TERNARY_COLON {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SP_COLON_SP; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_COLON_SP; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          if top_c == 1u8 && has_nxt && (nxt_f & TF_NL_BEFORE) != 0u8 {
            if nd < dk.len() { dk[nd] = DOC_HARDLINE; da[nd] = 0u32; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
            line_start = true
            prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
            i = i + 1usize
            continue
          }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      if k == TK_QUESTION {
        if mt == TM_TS_OPT_Q {
          if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SP_Q_SP; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 13. Arrow `=>` and Binary / Generic Operators
      if k == TK_ARROW {
        if !line_start { if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP } }
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      if k == TK_OP {
        if (fl & TF_GENERIC_OPEN) != 0u8 {
          if !line_start && prev_k == TK_OP {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        } else if (fl & TF_GENERIC_CLOSE) != 0u8 {
          if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        } else if mt == TM_UNARY_SIGN {
          if !line_start && (prev_k == TK_OP || prev_k == TK_IDENT || prev_k == TK_ARROW || prev_k == TK_QUESTION) {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        } else {
          if !line_start && prev_k != TK_LPAREN && prev_k != TK_LBRACK && prev_k != TK_COLON && prev_k != TK_COMMA && prev_k != TK_ARROW && prev_k != TK_QUESTION {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
          if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
          if has_nxt && nxt_k != TK_SEMI && nxt_k != TK_COMMA && nxt_k != TK_RPAREN {
            if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
          }
        }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 14. Dot `.`, `?.`, `@`, `#`, `...`, unary `!`/`~`/`++`/`--`
      if k == TK_DOT || k == TK_OPT_CHAIN {
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      if k == TK_AT {
        in_decorator = true
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      if k == TK_TMPL_HEAD {
        if !line_start && prev_k != TK_LPAREN && prev_k != TK_LBRACK && prev_k != TK_COMMA && prev_k != TK_COLON && prev_k != TK_ARROW && prev_k != TK_OP && prev_k != TK_QUESTION && prev_k != TK_TMPL_HEAD && prev_k != TK_TMPL_MIDDLE && prev_k != TK_IDENT {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        } else if !line_start && prev_k == TK_IDENT && (prev_f & TF_EXPR_KW) != 0u8 {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
        if csp < MAX_DEPTH { if csp < cstk.len() { cstk[csp] = 8u8; csp = csp + 1usize } else { return ERR_DEPTH } }
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }
      if k == TK_TMPL_MIDDLE || k == TK_TMPL_TAIL {
        if k == TK_TMPL_TAIL && csp > 0usize { csp = csp - 1usize }
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
        line_start = false
        prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
        i = i + 1usize
        continue
      }

      // 15. General JS/TS token
      if !line_start {
        let mut need_sp: bool = false
        if prev_k == TK_IDENT || prev_k == TK_NUM || prev_k == TK_STR || prev_k == TK_TMPL_NO_SUB || prev_k == TK_TMPL_TAIL || prev_k == TK_REGEX || prev_k == TK_RBRACE || prev_k == TK_RBRACK {
          if k != TK_UNARY_OP {
            if k == TK_TMPL_NO_SUB && prev_k == TK_IDENT && (prev_f & TF_EXPR_KW) == 0u8 {
              need_sp = false
            } else {
              need_sp = true
            }
          } else if prev_k == TK_IDENT && (prev_f & TF_EXPR_KW) != 0u8 {
            need_sp = true
          }
        } else if prev_k == TK_RPAREN {
          if k == TK_IDENT || k == TK_NUM || k == TK_STR || k == TK_REGEX { need_sp = true }
        } else if prev_k == TK_OP && (prev_f & TF_GENERIC_CLOSE) != 0u8 {
          if k == TK_IDENT || k == TK_NUM || k == TK_STR { need_sp = true }
        }
        if need_sp {
          if nd < dk.len() { dk[nd] = DOC_LIT; da[nd] = LIT_SPACE; db[nd] = 0u32; nd = nd + 1usize } else { return ERR_CAP }
        }
      }

      if k == TK_STR {
        if nd < dk.len() { dk[nd] = DOC_STR_NORM; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
      } else {
        if nd < dk.len() { dk[nd] = DOC_TEXT; da[nd] = ts_i; db[nd] = tl_i; nd = nd + 1usize } else { return ERR_CAP }
      }
      line_start = false
      prev_k = k; prev_f = fl; prev_m = mt; prev_i = i
      i = i + 1usize
    }
    n_docs[0usize] = nd
  return OK
}

// Unified Wadler-Lindig Formatter Entry Point (zero per-file allocs!)
fn json_group_fits(
  start: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_len: &[u32],
  budget: u32,
) -> bool
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_len.len
{
  let mut w: u32 = 0u32
  let mut depth: u32 = 0u32
  let mut j: usize = start
  while j < n_toks {
    let k: u8 = tok_kind[j]
    if k == TK_LBRACE {
      if j + 1usize < n_toks && tok_kind[j + 1usize] == TK_RBRACE {
        w = w + 2u32
        j = j + 2usize
      } else {
        depth = depth + 1u32
        w = w + 2u32
        j = j + 1usize
      }
    } else if k == TK_RBRACE {
      w = w + 2u32
      j = j + 1usize
      if depth > 0u32 { depth = depth - 1u32 }
      if depth == 0u32 { return w <= budget }
    } else if k == TK_LBRACK {
      if j + 1usize < n_toks && tok_kind[j + 1usize] == TK_RBRACK {
        w = w + 2u32
        j = j + 2usize
      } else {
        depth = depth + 1u32
        w = w + 1u32
        j = j + 1usize
      }
    } else if k == TK_RBRACK {
      w = w + 1u32
      j = j + 1usize
      if depth > 0u32 { depth = depth - 1u32 }
      if depth == 0u32 { return w <= budget }
    } else if k == TK_COLON {
      w = w + 2u32
      j = j + 1usize
    } else if k == TK_COMMA {
      w = w + 2u32
      j = j + 1usize
    } else {
      w = w + tok_len[j]
      j = j + 1usize
    }
    if w > budget { return false }
  }
  return w <= budget
}

fn format_json_direct(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  max_width: u32,
  indent_w: u32,
  g_flat: &mut [u8],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires g_flat.len >= 132
  requires out_cap <= out.len
  requires st.len >= 5
{
  let mut gsp: usize = 0usize
  let mut pos: usize = 0usize
  let mut col: u32 = 0u32
  let mut ind: u32 = 0u32
  let mut i: usize = 0usize

  while i < n_toks {
    let k: u8 = tok_kind[i]
    if k == TK_LBRACE {
      let i1: usize = i + 1usize
      if i1 < n_toks && i1 < tok_kind.len() && tok_kind[i1] == TK_RBRACE {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 123u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 125u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 2u32
        i = i + 2usize
        continue
      }
      if gsp >= 128usize { return set_err(st, ERR_DEPTH, 1u32, 1u32) }
      let mut parent_flat: bool = false
      if gsp > 0usize { let gm1: usize = gsp - 1usize; if gm1 < g_flat.len() { parent_flat = g_flat[gm1] != 0u8 } }
      let fits: bool = parent_flat || (col < max_width && json_group_fits(i, n_toks, tok_kind, tok_len, max_width - col))
      g_flat[gsp] = if fits { 1u8 } else { 0u8 }
      gsp = gsp + 1usize
      ind = ind + indent_w
      if fits {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 123u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 2u32
      } else {
        let ind_u: usize = ind as usize
        if pos + 2usize + ind_u > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 123u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + ind_u <= out.len { fill_spaces_req(out, pos, ind_u) }
        pos = pos + ind_u
        col = ind
      }
      i = i + 1usize
      continue
    }
    if k == TK_RBRACE {
      let mut is_flat: bool = false
      if gsp > 0usize { let gm1: usize = gsp - 1usize; if gm1 < g_flat.len() { is_flat = g_flat[gm1] != 0u8 } }
      if ind >= indent_w { ind = ind - indent_w }
      if is_flat {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 32u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 125u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 2u32
      } else {
        while pos > 0usize { let pm1: usize = pos - 1usize; if pm1 < out.len() && out[pm1] == 32u8 { pos = pm1 } else { break } }
        let ind_u: usize = ind as usize
        if pos + 2usize + ind_u > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + ind_u <= out.len { fill_spaces_req(out, pos, ind_u) }
        pos = pos + ind_u
        if pos < out.len() { out[pos] = 125u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = ind + 1u32
      }
      if gsp > 0usize { gsp = gsp - 1usize }
      i = i + 1usize
      continue
    }
    if k == TK_LBRACK {
      let i1: usize = i + 1usize
      if i1 < n_toks && i1 < tok_kind.len() && tok_kind[i1] == TK_RBRACK {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 91u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 93u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 2u32
        i = i + 2usize
        continue
      }
      if gsp >= 128usize { return set_err(st, ERR_DEPTH, 1u32, 1u32) }
      let mut parent_flat: bool = false
      if gsp > 0usize { let gm1: usize = gsp - 1usize; if gm1 < g_flat.len() { parent_flat = g_flat[gm1] != 0u8 } }
      let fits: bool = parent_flat || (col < max_width && json_group_fits(i, n_toks, tok_kind, tok_len, max_width - col))
      g_flat[gsp] = if fits { 1u8 } else { 0u8 }
      gsp = gsp + 1usize
      ind = ind + indent_w
      if fits {
        if pos + 1usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 91u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 1u32
      } else {
        let ind_u: usize = ind as usize
        if pos + 2usize + ind_u > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 91u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + ind_u <= out.len { fill_spaces_req(out, pos, ind_u) }
        pos = pos + ind_u
        col = ind
      }
      i = i + 1usize
      continue
    }
    if k == TK_RBRACK {
      let mut is_flat: bool = false
      if gsp > 0usize { let gm1: usize = gsp - 1usize; if gm1 < g_flat.len() { is_flat = g_flat[gm1] != 0u8 } }
      if ind >= indent_w { ind = ind - indent_w }
      if is_flat {
        if pos + 1usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 93u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 1u32
      } else {
        while pos > 0usize { let pm1: usize = pos - 1usize; if pm1 < out.len() && out[pm1] == 32u8 { pos = pm1 } else { break } }
        let ind_u: usize = ind as usize
        if pos + 2usize + ind_u > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + ind_u <= out.len { fill_spaces_req(out, pos, ind_u) }
        pos = pos + ind_u
        if pos < out.len() { out[pos] = 93u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = ind + 1u32
      }
      if gsp > 0usize { gsp = gsp - 1usize }
      i = i + 1usize
      continue
    }
    if k == TK_COLON {
      if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if pos + 2usize <= out.len() { out[pos] = 58u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      col = col + 2u32
      i = i + 1usize
      continue
    }
    if k == TK_COMMA {
      let mut is_flat: bool = false
      if gsp > 0usize { let gm1: usize = gsp - 1usize; if gm1 < g_flat.len() { is_flat = g_flat[gm1] != 0u8 } }
      if is_flat {
        if pos + 2usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 44u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        col = col + 2u32
      } else {
        let ind_u: usize = ind as usize
        if pos + 2usize + ind_u > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + 2usize <= out.len() { out[pos] = 44u8; pos = pos + 1usize; if pos < out.len() { out[pos] = 10u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) } } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if pos + ind_u <= out.len { fill_spaces_req(out, pos, ind_u) }
        pos = pos + ind_u
        col = ind
      }
      i = i + 1usize
      continue
    }
    let off: usize = src_off + (if i < tok_start.len() { tok_start[i] as usize } else { 0usize })
    let len: usize = if i < tok_len.len() { tok_len[i] as usize } else { 0usize }
    if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
    copy_bytes_fast(out, pos, src, off, len)
    pos = pos + len
    col = col + (len as u32)
    i = i + 1usize
  }

  while pos > 0usize && (out[pos - 1usize] == 32u8 || out[pos - 1usize] == 10u8) {
    pos = pos - 1usize
  }
  if pos > 0usize {
    if pos < out_cap { out[pos] = 10u8; pos = pos + 1usize }
    else { return set_err(st, ERR_CAP, 1u32, 1u32) }
  }
  st[4usize] = pos as i64
  return OK
}

fn format_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &mut [u8],
  tok_meta: &mut [u8],
  cfg: &[u32],
  dk: &mut [u8],
  da: &mut [u32],
  db: &mut [u32],
  s_u8_a: &mut [u8],
  s_u8_b: &mut [u8],
  s_u32_a: &mut [u32],
  s_u32_b: &mut [u32],
  n_docs: &mut [usize],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires n_toks <= tok_meta.len
  requires cfg.len >= 6
  requires dk.len <= da.len
  requires dk.len <= db.len
  requires s_u8_a.len >= 132
  requires s_u8_b.len >= 132
  requires s_u32_a.len >= 132
  requires s_u32_b.len >= 132
  requires n_docs.len >= 1
  requires out_cap <= out.len
  requires st.len >= 5
{
  if n_toks == 0usize {
    st[4usize] = 0i64
    return OK
  }
  let mode: u8 = cfg[0usize] as u8
  if mode == MODE_JSON {
    return format_json_direct(src, src_off, n_toks, tok_kind, tok_start, tok_len, cfg[1usize], cfg[2usize], s_u8_a, out, out_cap, st)
  }
  if mode == MODE_CSS {
    return format_css_direct(src, src_off, n_toks, tok_kind, tok_start, tok_len, tok_flags, cfg[2usize], s_u8_a, out, out_cap, st)
  }
  n_docs[0usize] = 0usize
  let mut rc: i32 = OK
  analyze_jsts_tokens(src, src_off, n_toks, mode, tok_kind, tok_start, tok_len, tok_flags, tok_meta, s_u8_a, s_u8_b, s_u32_a)
  rc = build_docs_jsts(src, src_off, n_toks, tok_kind, tok_start, tok_len, tok_flags, tok_meta, cfg[4usize] != 0u32, cfg[5usize] as u8, s_u8_a, dk, da, db, n_docs)
  if rc != OK { return set_err(st, rc, 1u32, 1u32) }
  let nd: usize = n_docs[0usize]
  if nd > dk.len || nd > da.len || nd > db.len { return set_err(st, ERR_CAP, 1u32, 1u32) }
  rc = resolve_group_widths(nd, dk, da, db, s_u32_a, s_u32_b)
  if rc != OK { return set_err(st, rc, 1u32, 1u32) }
  return render_docs(src, src_off, nd, dk, da, db, cfg[1usize], cfg[2usize], cfg[3usize] != 0u32, s_u8_a, out, out_cap, st)
}

// ============================================================================
// 8. Real Minifier (Constant Folding, CSS Hex Shortening, ASI-Safe Elision)
// ============================================================================

fn minify_json_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_start: &[u32],
  tok_len: &[u32],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires out_cap <= out.len
  requires st.len >= 5
{
  let mut pos: usize = 0usize
  let mut i: usize = 0usize
  while i < n_toks {
    let off: usize = src_off + (tok_start[i] as usize)
    let len: usize = tok_len[i] as usize
    if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
    copy_bytes_fast(out, pos, src, off, len)
    pos = pos + len
    i = i + 1usize
  }
  st[4usize] = pos as i64
  return OK
}

fn to_lower_ascii(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { return b + 32u8 }
  return b
}

fn minify_css_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &[u8],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires out_cap <= out.len
  requires st.len >= 5
{
  let mut pos: usize = 0usize
  let mut prev_k: u8 = TK_EOF
  let mut prev_off: usize = 0usize
  let mut prev_len: usize = 0usize
  let mut in_calc_depth: usize = 0usize
  let mut paren_d: usize = 0usize
  let mut calc_paren_d: usize = 0usize

  for i in 0usize..n_toks {
    let k: u8 = tok_kind[i]
    if k == TK_BLOCK_COMMENT { continue }
    let fl: u8 = tok_flags[i]
    let off: usize = src_off + (tok_start[i] as usize)
    let len: usize = tok_len[i] as usize

    // Drop redundant semicolon right before `}`
    if k == TK_SEMI {
      let ni: usize = next_sig_tok(n_toks, tok_kind, i + 1usize)
      if ni < n_toks && tok_kind[ni] == TK_RBRACE {
        continue
      }
    }

    // Track calc()/min()/max()/clamp() so + and - keep required spaces
    if k == TK_LPAREN {
      paren_d = paren_d + 1usize
      if prev_k == TK_CSS_IDENT && in_calc_depth == 0usize {
        let po: usize = prev_off
        let pl: usize = prev_len
        let is_cf: bool = (pl == 4usize && eq4(src, po, W_CALC)) || (pl == 3usize && (eq3(src, po, 109u8, 105u8, 110u8) || eq3(src, po, 109u8, 97u8, 120u8))) || (pl == 5usize && eq5(src, po, W_CLAM, 112u8))
        if is_cf {
          in_calc_depth = 1usize
          calc_paren_d = paren_d
        }
      }
    } else if k == TK_RPAREN {
      if in_calc_depth > 0usize && paren_d == calc_paren_d { in_calc_depth = 0usize }
      if paren_d > 0usize { paren_d = paren_d - 1usize }
    }

    // Determine minimal required space
    let mut need_sp: bool = false
    if prev_k != TK_EOF && prev_k != TK_LBRACE && prev_k != TK_RBRACE && prev_k != TK_SEMI && prev_k != TK_COMMA && prev_k != TK_COLON && prev_k != TK_LPAREN && prev_k != TK_LBRACK {
      if k != TK_LBRACE && k != TK_RBRACE && k != TK_SEMI && k != TK_COMMA && k != TK_RPAREN && k != TK_RBRACK && k != TK_CSS_BANG {
        if in_calc_depth > 0usize && (k == TK_OP || prev_k == TK_OP) {
          need_sp = true
        } else if prev_k == TK_OP || k == TK_OP {
          need_sp = false
        } else if prev_k == TK_CSS_AT {
          need_sp = true
        } else if (fl & TF_SPACE_BEFORE) != 0u8 {
          need_sp = true
        }
      }
    }
    if need_sp {
      if pos + 1usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      out[pos] = 32u8
      pos = pos + 1usize
    }

    // Shorten 6-digit hex colors #rrggbb -> #rgb when pairs match
    if k == TK_CSS_HEX && len == 7usize && off + 7usize <= src.len() {
      let r1: u8 = to_lower_ascii(src[off + 1usize])
      let r2: u8 = to_lower_ascii(src[off + 2usize])
      let g1: u8 = to_lower_ascii(src[off + 3usize])
      let g2: u8 = to_lower_ascii(src[off + 4usize])
      let b1: u8 = to_lower_ascii(src[off + 5usize])
      let b2: u8 = to_lower_ascii(src[off + 6usize])
      if r1 == r2 && g1 == g2 && b1 == b2 {
        if pos + 4usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
        out[pos] = 35u8
        out[pos + 1usize] = r1
        out[pos + 2usize] = g1
        out[pos + 3usize] = b1
        pos = pos + 4usize
        prev_k = k; prev_off = off; prev_len = len
        continue
      }
    }

    // Normalize `! important` -> `!important`
    if k == TK_CSS_BANG {
      if pos + 11usize > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      pos = pos + write_bang_imp_bytes(out, pos, out_cap, false)
      prev_k = k; prev_off = off; prev_len = len
      continue
    }

    if pos + len > out_cap || off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
    copy_bytes_fast(out, pos, src, off, len)
    pos = pos + len
    prev_k = k; prev_off = off; prev_len = len
  }
  st[4usize] = pos as i64
  return OK
}

fn is_word_tok(k: u8) -> bool {
  return k == TK_IDENT || k == TK_NUM
}

fn is_restricted_nl_kw(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 5usize { return eq5(buf, off, W_THRO, 119u8) || eq5(buf, off, W_BREA, 107u8) || eq5(buf, off, W_YIEL, 100u8) }
  if len == 6usize { return eq6(buf, off, W_RETU, 114u8, 110u8) }
  if len == 8usize { return eq8(buf, off, W_CONT, W_INUE) }
  return false
}

// Parse pure non-negative base-10 integer (<= 10^15) for safe constant folding
fn parse_fold_int(buf: &[u8], off: usize, len: usize, ok: &mut [bool]) -> i64
  requires ok.len >= 1
{
  if len == 0usize || len > 15usize || off + len > buf.len() {
    ok[0usize] = false
    return 0i64
  }
  if len > 1usize && buf[off] == 48u8 {
    ok[0usize] = false
    return 0i64
  }
  let mut v: i64 = 0i64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 {
      ok[0usize] = false
      return 0i64
    }
    v = v * 10i64 + ((c - 48u8) as i64)
  }
  ok[0usize] = true
  return v
}

fn op_is_high_prec_neighbor(buf: &[u8], off: usize, len: usize, k: u8) -> bool {
  if k == TK_DOT || k == TK_OPT_CHAIN || k == TK_LBRACK || k == TK_LPAREN || k == TK_UNARY_OP { return true }
  if k == TK_OP && len >= 1usize && off + len <= buf.len() {
    let c: u8 = buf[off]
    if c == 42u8 || c == 47u8 || c == 37u8 { return true } // *, /, %, **
  }
  return false
}

fn is_lower_prec_delim(k: u8, buf: &[u8], off: usize, len: usize) -> bool {
  if k == TK_EOF || k == TK_SEMI || k == TK_COMMA || k == TK_RPAREN || k == TK_RBRACK || k == TK_RBRACE || k == TK_COLON || k == TK_QUESTION || k == TK_LPAREN || k == TK_LBRACK || k == TK_LBRACE || k == TK_ARROW || k == TK_TMPL_HEAD || k == TK_TMPL_MIDDLE || k == TK_TMPL_TAIL {
    return true
  }
  if k == TK_IDENT {
    if len == 6usize && eq6(buf, off, W_RETU, 114u8, 110u8) { return true }
    if len == 4usize && eq4(buf, off, W_CASE) { return true }
    if len == 5usize && eq5(buf, off, W_THRO, 119u8) { return true }
  }
  if k == TK_OP && len == 1usize && off + len <= buf.len() {
    if buf[off] == 61u8 { return true } // =
  }
  return false
}

fn stmt_can_end_at(k: u8, buf: &[u8], off: usize, len: usize, meta: u8) -> bool {
  if k == TK_IDENT {
    if len == 2usize && (eq2(buf, off, 100u8, 111u8) || eq2(buf, off, 105u8, 110u8) || eq2(buf, off, 111u8, 102u8) || eq2(buf, off, 97u8, 115u8)) { return false }
    if len == 3usize && (eq3(buf, off, 116u8, 114u8, 121u8) || eq3(buf, off, 108u8, 101u8, 116u8) || eq3(buf, off, 118u8, 97u8, 114u8) || eq3(buf, off, 110u8, 101u8, 119u8)) { return false }
    if len == 4usize && (eq4(buf, off, W_ELSE) || eq4(buf, off, W_TYPE) || eq4(buf, off, W_ENUM) || eq4(buf, off, W_VOID) || eq4(buf, off, W_FROM)) { return false }
    if len == 5usize && (eq5(buf, off, W_CONS, 116u8) || eq5(buf, off, W_CLAS, 115u8) || eq5(buf, off, W_ASYN, 99u8)) { return false }
    if len == 6usize && (eq6(buf, off, W_EXPO, 114u8, 116u8) || eq6(buf, off, W_IMPO, 114u8, 116u8) || eq6(buf, off, W_TYPE, 111u8, 102u8) || eq6(buf, off, W_DELE, 116u8, 101u8) || eq6(buf, off, W_PUBL, 105u8, 99u8) || eq6(buf, off, W_STAT, 105u8, 99u8)) { return false }
    if len == 7usize && (eq7(buf, off, W_FINA, 108u8, 108u8, 121u8) || eq7(buf, off, W_EXTE, 110u8, 100u8, 115u8) || eq7(buf, off, W_PRIV, 97u8, 116u8, 101u8) || eq7(buf, off, W_DECL, 97u8, 114u8, 101u8)) { return false }
    if len == 8usize && (eq8(buf, off, W_FUNC, W_TION) || eq8(buf, off, W_READ, W_ONLY) || eq8(buf, off, W_ABST, W_RACT)) { return false }
    if len == 9usize && (eq9(buf, off, W_INTE, W_RFAC, 101u8) || eq9(buf, off, W_PROT, W_ECTE, 100u8)) { return false }
    if len == 10usize && (eq10(buf, off, W_INST, W_ANCE, 111u8, 102u8) || eq10(buf, off, W_IMPL, W_EMEN, 116u8, 115u8)) { return false }
    return true
  }
  if k == TK_NUM || k == TK_STR || k == TK_TMPL_NO_SUB || k == TK_TMPL_TAIL || k == TK_REGEX || k == TK_RBRACK {
    return true
  }
  if k == TK_RPAREN && meta != TM_FOR_PAREN { return true }
  if k == TK_RBRACE && meta == TM_BRACE_OBJ { return true }
  if k == TK_UNARY_OP && len == 2usize { return true } // postfix ++/--
  return false
}

fn stmt_can_start_at(k: u8, buf: &[u8], off: usize, len: usize) -> bool {
  if k == TK_IDENT {
    if off + len <= buf.len() {
      if len == 2usize {
        let c0: u8 = buf[off]; let c1: u8 = buf[off + 1usize]
        if (c0 == 105u8 && c1 == 110u8) || (c0 == 111u8 && c1 == 102u8) || (c0 == 97u8 && c1 == 115u8) { return false }
      } else if len == 4usize {
        let w: u32 = load_le32(buf, off)
        if w == W_ELSE || w == W_FROM { return false }
      } else if len == 5usize {
        if load_le32(buf, off) == W_CATC && buf[off + 4usize] == 104u8 { return false }
      } else if len == 7usize {
        let w: u32 = load_le32(buf, off); let c4: u8 = buf[off + 4usize]; let c5: u8 = buf[off + 5usize]; let c6: u8 = buf[off + 6usize]
        if (w == W_FINA && c4 == 108u8 && c5 == 108u8 && c6 == 121u8) || (w == W_EXTE && c4 == 110u8 && c5 == 100u8 && c6 == 115u8) { return false }
      } else if len == 9usize {
        if load_le32(buf, off) == W_SATI && load_le32(buf, off + 4usize) == W_SFIE && buf[off + 8usize] == 115u8 { return false }
      } else if len == 10usize {
        let w0: u32 = load_le32(buf, off); let w1: u32 = load_le32(buf, off + 4usize); let c8: u8 = buf[off + 8usize]; let c9: u8 = buf[off + 9usize]
        if (w0 == W_INST && w1 == W_ANCE && c8 == 111u8 && c9 == 102u8) || (w0 == W_IMPL && w1 == W_EMEN && c8 == 116u8 && c9 == 115u8) { return false }
      }
    }
    return true
  }
  if k == TK_NUM || k == TK_STR || k == TK_TMPL_NO_SUB || k == TK_TMPL_HEAD || k == TK_REGEX || k == TK_UNARY_OP || k == TK_AT || k == TK_HASH {
    return true
  }
  return false
}

// JS/TS Minifier with real constant folding + ASI-safe semicolon elision (zero per-file allocs!)
fn minify_jsts_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  mode: u8,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &mut [u8],
  tok_meta: &mut [u8],
  fk: &mut [u8],
  fs: &mut [u32],
  fl: &mut [u32],
  ff: &mut [u8],
  fm: &mut [u8],
  fold_pool: &mut [u8],
  s_u8_a: &mut [u8],
  s_u8_b: &mut [u8],
  s_u32_a: &mut [u32],
  ok_flag: &mut [bool],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
  pre_analyzed: bool,
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires n_toks <= tok_meta.len
  requires n_toks <= fk.len
  requires n_toks <= fs.len
  requires n_toks <= fl.len
  requires n_toks <= ff.len
  requires n_toks <= fm.len
  requires s_u8_a.len >= 132
  requires s_u8_b.len >= 132
  requires s_u32_a.len >= 132
  requires ok_flag.len >= 1
  requires out_cap <= out.len
  requires st.len >= 5
{
  if n_toks == 0usize {
    st[4usize] = 0i64
    return OK
  }
  if !pre_analyzed {
    analyze_jsts_tokens(src, src_off, n_toks, mode, tok_kind, tok_start, tok_len, tok_flags, tok_meta, s_u8_a, s_u8_b, s_u32_a)
  }
  let fpool_cap: usize = fold_pool.len()
  let mut fpool_pos: usize = 0usize

  // 1. Strip comments into compact stream (propagating TF_NL_BEFORE across removed comments!)
  let mut nf: usize = 0usize
    let mut carry_nl: u8 = 0u8
    for i in 0usize..n_toks {
      let k: u8 = tok_kind[i]
      if k == TK_LINE_COMMENT || k == TK_BLOCK_COMMENT {
        if (tok_flags[i] & TF_NL_BEFORE) != 0u8 || k == TK_LINE_COMMENT {
          carry_nl = TF_NL_BEFORE
        }
      } else {
        if nf < n_toks {
          fk[nf] = k
          fs[nf] = tok_start[i]
          fl[nf] = tok_len[i]
          ff[nf] = tok_flags[i] | carry_nl
          fm[nf] = tok_meta[i]
          nf = nf + 1usize
        }
        carry_nl = 0u8
      }
    }

    // 2. Real Constant Folding Passes (BCE-elided helper with nf <= fk.len)
    let mut fpos_box: usize = fpool_pos
    let mut pass: usize = 0usize
    while pass < 3usize {
      if nf <= fk.len() && nf <= fs.len() && nf <= fl.len() && nf <= ff.len() && nf <= fm.len() {
        let new_nf: usize = minify_jsts_fold_pass(src, src_off, nf, fk, fs, fl, ff, fm, fold_pool, fpos_box, ok_flag, s_u32_a)
        fpos_box = s_u32_a[0usize] as usize
        if new_nf == nf && s_u32_a[1usize] == 0u32 { break }
        nf = new_nf
      } else {
        break
      }
      pass = pass + 1usize
    }

    // 3. Delegate ASI-safe emission to BCE-elided helper
    if nf <= fk.len() && nf <= fs.len() && nf <= fl.len() && nf <= ff.len() && nf <= fm.len() {
      return minify_jsts_emit(src, src_off, nf, fk, fs, fl, ff, fm, fold_pool, out, out_cap, st)
    }
    return set_err(st, ERR_CAP, 1u32, 1u32)
}

fn minify_jsts_fold_pass(
  src: &[u8],
  src_off: usize,
  nf: usize,
  fk: &mut [u8],
  fs: &mut [u32],
  fl: &mut [u32],
  ff: &mut [u8],
  fm: &mut [u8],
  fold_pool: &mut [u8],
  fpool_pos_in: usize,
  ok_flag: &mut [bool],
  out_meta: &mut [u32],
) -> usize
  requires nf <= fk.len
  requires nf <= fs.len
  requires nf <= fl.len
  requires nf <= ff.len
  requires nf <= fm.len
  requires ok_flag.len >= 1
  requires out_meta.len >= 2
{
      let fpool_cap: usize = fold_pool.len()
      let mut fpool_pos: usize = fpool_pos_in
      let mut changed: bool = false
      let mut wi: usize = 0usize
      let mut ri: usize = 0usize
      while ri < nf {
        let rk0: u8 = fk[ri]
        let rs0: u32 = fs[ri]
        let rl0: u32 = fl[ri]
        let rf0: u8 = ff[ri]
        let rm0: u8 = fm[ri]

        // Fast skip for tokens that can never start a constant fold
        if rk0 != TK_UNARY_OP && rk0 != TK_LPAREN && rk0 != TK_OP {
          if wi != ri {
            if wi < fk.len() && wi < fs.len() && wi < fl.len() && wi < ff.len() && wi < fm.len() { fk[wi] = rk0; fs[wi] = rs0; fl[wi] = rl0; ff[wi] = rf0; fm[wi] = rm0 } else { out_meta[0usize] = fpool_pos as u32; out_meta[1usize] = 0u32; return wi }
          }
          wi = wi + 1usize
          ri = ri + 1usize
          continue
        }

        // (a) Unary boolean fold: `!true` -> `false`, `!false` -> `true`
        if rk0 == TK_UNARY_OP && rl0 == 1u32 && ri + 1usize < nf {
          let rk1: u8 = fk[ri + 1usize]
          if rk1 == TK_IDENT {
            let rs1: u32 = fs[ri + 1usize]
            let rl1: u32 = fl[ri + 1usize]
            let is_src0: bool = (rs0 & 2147483648u32) == 0u32
            let b_ex: u8 = if is_src0 { src[src_off + (rs0 as usize)] } else { fold_pool[(rs0 & 2147483647u32) as usize] }
            let mut prev_allows_un: bool = wi == 0usize
            if wi > 0usize { let wm1: usize = wi - 1usize; if wm1 < fk.len() { let pk_u: u8 = fk[wm1]; prev_allows_un = pk_u != TK_IDENT && pk_u != TK_RPAREN && pk_u != TK_RBRACK } }
            if b_ex == 33u8 && prev_allows_un {
              let s1_is_src: bool = (rs1 & 2147483648u32) == 0u32
              let s1_off: usize = if s1_is_src { src_off + (rs1 as usize) } else { (rs1 & 2147483647u32) as usize }
              let s1_len: usize = rl1 as usize
              let is_t: bool = if s1_is_src { is_true_bytes(src, s1_off, s1_len) } else { is_true_bytes(fold_pool, s1_off, s1_len) }
              let is_f: bool = if s1_is_src { is_false_bytes(src, s1_off, s1_len) } else { is_false_bytes(fold_pool, s1_off, s1_len) }
              if (is_t || is_f) && fpool_pos + 8usize <= fpool_cap {
                let nrep: usize = if is_t { write_false_bytes(fold_pool, fpool_pos) } else { write_true_bytes(fold_pool, fpool_pos) }
                if wi < fk.len() && wi < fs.len() && wi < fl.len() && wi < ff.len() && wi < fm.len() {
                  fk[wi] = TK_IDENT
                  fs[wi] = (fpool_pos as u32) | 2147483648u32
                  fl[wi] = nrep as u32
                  ff[wi] = rf0 | TF_KW
                  fm[wi] = 0u8
                } else { out_meta[0usize] = fpool_pos as u32; out_meta[1usize] = 0u32; return wi }
                fpool_pos = fpool_pos + nrep
                wi = wi + 1usize
                ri = ri + 2usize
                changed = true
                continue
              }
            }
          }
        }

        // (b) Unwrap parenthesized single literal `(3600)` when grouping paren
        if rk0 == TK_LPAREN && rm0 == TM_GROUP_PAREN && ri + 2usize < nf {
          let rk1: u8 = fk[ri + 1usize]
          if fk[ri + 2usize] == TK_RPAREN && (rk1 == TK_NUM || rk1 == TK_STR || (rk1 == TK_IDENT && (ff[ri + 1usize] & TF_KW) != 0u8)) {
            let r3: usize = ri + 3usize
            let mut after_ok: bool = r3 >= nf
            if r3 < nf && r3 < fk.len() { let rk3: u8 = fk[r3]; after_ok = rk3 != TK_ARROW && rk3 != TK_DOT }
            if after_ok {
              if wi < fk.len() && wi < fs.len() && wi < fl.len() && wi < ff.len() && wi < fm.len() {
                fk[wi] = rk1
                fs[wi] = fs[ri + 1usize]
                fl[wi] = fl[ri + 1usize]
                ff[wi] = rf0
                fm[wi] = fm[ri + 1usize]
              } else { out_meta[0usize] = fpool_pos as u32; out_meta[1usize] = 0u32; return wi }
              wi = wi + 1usize
              ri = ri + 3usize
              changed = true
              continue
            }
          }
        }

        // (c) Binary constant folding (when previous emitted token is LHS)
        if wi > 0usize && rk0 == TK_OP && ri + 1usize < nf {
          let wm1_c: usize = wi - 1usize
          if wm1_c >= fk.len() || wm1_c >= fs.len() || wm1_c >= fl.len() { out_meta[0usize] = fpool_pos as u32; out_meta[1usize] = 0u32; return wi }
          let lk: u8 = fk[wm1_c]
          let rk1: u8 = fk[ri + 1usize]
          let op_is_src: bool = (rs0 & 2147483648u32) == 0u32
          if op_is_src && ((lk == TK_NUM && rk1 == TK_NUM) || (lk == TK_STR && rk1 == TK_STR) || (lk == TK_IDENT && rk1 == TK_IDENT)) {
            let ls0: u32 = fs[wm1_c]
            let ll0: u32 = fl[wm1_c]
            let rs1: u32 = fs[ri + 1usize]
            let rl1: u32 = fl[ri + 1usize]
            let op_off: usize = src_off + (rs0 as usize)
            let op_len: usize = rl0 as usize
            let op0: u8 = src[op_off]

            if lk == TK_NUM && (op_len == 1usize || op_len == 2usize) {
              let is_mul: bool = op_len == 1usize && op0 == 42u8
              let is_add: bool = op_len == 1usize && op0 == 43u8
              let is_sub: bool = op_len == 1usize && op0 == 45u8
              let is_shl: bool = op_len == 2usize && op0 == 60u8 && src[op_off + 1usize] == 60u8
              if is_mul || is_add || is_sub || is_shl {
                let mut safe_l: bool = true
                if wi >= 2usize {
                  let plk: u8 = fk[wi - 2usize]
                  let pls: u32 = fs[wi - 2usize]
                  let plo_is_src: bool = (pls & 2147483648u32) == 0u32
                  if plk == TK_DOT || plk == TK_OPT_CHAIN || plk == TK_UNARY_OP { safe_l = false }
                  if plk == TK_OP && plo_is_src {
                    let pc: u8 = src[src_off + (pls as usize)]
                    if fm[wi - 2usize] == TM_UNARY_SIGN { safe_l = false }
                    if (is_add || is_sub || is_shl) && (pc == 42u8 || pc == 47u8 || pc == 37u8) { safe_l = false }
                    if is_sub && pc == 45u8 { safe_l = false }
                    if is_shl && (pc == 43u8 || pc == 45u8) { safe_l = false }
                  }
                }
                let mut safe_r: bool = true
                if ri + 2usize < nf {
                  let nrk: u8 = fk[ri + 2usize]
                  let nrs: u32 = fs[ri + 2usize]
                  let nrl: u32 = fl[ri + 2usize]
                  let nro_is_src: bool = (nrs & 2147483648u32) == 0u32
                  let nro: usize = if nro_is_src { src_off + (nrs as usize) } else { (nrs & 2147483647u32) as usize }
                  if nro_is_src && op_is_high_prec_neighbor(src, nro, nrl as usize, nrk) {
                    if !is_mul || nrk == TK_DOT || nrk == TK_OPT_CHAIN || nrk == TK_UNARY_OP || (nrk == TK_OP && nrl == 2u32 && src[nro] == 42u8) {
                      safe_r = false
                    }
                  }
                  if is_shl && nrk == TK_OP && nro_is_src && nro < src.len() { let nrb: u8 = src[nro]; if nrb == 43u8 || nrb == 45u8 { safe_r = false } }
                }
                if safe_l && safe_r {
                  let l_src: bool = (ls0 & 2147483648u32) == 0u32
                  let l_off: usize = if l_src { src_off + (ls0 as usize) } else { (ls0 & 2147483647u32) as usize }
                  let lv: i64 = if l_src { parse_fold_int(src, l_off, ll0 as usize, ok_flag) } else { parse_fold_int(fold_pool, l_off, ll0 as usize, ok_flag) }
                  let lok: bool = ok_flag[0usize]
                  let r_src: bool = (rs1 & 2147483648u32) == 0u32
                  let r_off: usize = if r_src { src_off + (rs1 as usize) } else { (rs1 & 2147483647u32) as usize }
                  let rv: i64 = if r_src { parse_fold_int(src, r_off, rl1 as usize, ok_flag) } else { parse_fold_int(fold_pool, r_off, rl1 as usize, ok_flag) }
                  let rok: bool = ok_flag[0usize]
                  if lok && rok && fpool_pos + 24usize <= fpool_cap {
                    let mut res: i64 = 0i64
                    let mut ok_res: bool = false
                    if is_add && lv + rv <= 1000000000000000i64 { res = lv + rv; ok_res = true }
                    else if is_sub && lv >= rv { res = lv - rv; ok_res = true }
                    else if is_mul && lv <= 100000000i64 && rv <= 10000000i64 { res = lv * rv; ok_res = true }
                    else if is_shl && rv >= 0i64 && rv <= 30i64 && lv <= 1048576i64 { res = lv << (rv as i64); ok_res = true }
                    if ok_res {
                      let nw: usize = write_u64_dec(fold_pool, fpool_pos, res as u64)
                      let wm1: usize = wi - 1usize
                      if wm1 < fs.len() && wm1 < fl.len() { fs[wm1] = (fpool_pos as u32) | 2147483648u32; fl[wm1] = nw as u32 }
                      fpool_pos = fpool_pos + nw
                      ri = ri + 2usize
                      changed = true
                      continue
                    }
                  }
                }
              }
            } else if lk == TK_STR && op_len == 1usize && op0 == 43u8 {
              let mut safe_s: bool = true
              if wi >= 2usize {
                let pls: u32 = fs[wi - 2usize]
                let pl_src: bool = (pls & 2147483648u32) == 0u32
                if pl_src && !is_lower_prec_delim(fk[wi - 2usize], src, src_off + (pls as usize), fl[wi - 2usize] as usize) { safe_s = false }
              }
              if ri + 2usize < nf {
                let nrk: u8 = fk[ri + 2usize]
                let nrf: u8 = ff[ri + 2usize]
                let nrs: u32 = fs[ri + 2usize]
                let nrl: u32 = fl[ri + 2usize]
                let nr_src: bool = (nrs & 2147483648u32) == 0u32
                let nr_off: usize = src_off + (nrs as usize)
                let nr_is_plus: bool = nr_src && nrk == TK_OP && nrl == 1u32 && nr_off < src.len() && src[nr_off] == 43u8
                let nr_nl_sep: bool = (nrf & TF_NL_BEFORE) != 0u8 && nrk != TK_DOT && nrk != TK_OPT_CHAIN && nrk != TK_LBRACK && nrk != TK_OP
                if !nr_is_plus && !nr_nl_sep && !(nr_src && is_lower_prec_delim(nrk, src, nr_off, nrl as usize)) { safe_s = false }
              }
              if safe_s {
                let l_src: bool = (ls0 & 2147483648u32) == 0u32
                let r_src: bool = (rs1 & 2147483648u32) == 0u32
                let l_off: usize = if l_src { src_off + (ls0 as usize) } else { (ls0 & 2147483647u32) as usize }
                let r_off: usize = if r_src { src_off + (rs1 as usize) } else { (rs1 & 2147483647u32) as usize }
                let ll: usize = ll0 as usize
                let rl: usize = rl1 as usize
                if ll >= 2usize && rl >= 2usize && fpool_pos + ll + rl <= fpool_cap {
                  let lq: u8 = if l_src { if l_off < src.len() { src[l_off] } else { 0u8 } } else { if l_off < fold_pool.len() { fold_pool[l_off] } else { 0u8 } }
                  let rq: u8 = if r_src { if r_off < src.len() { src[r_off] } else { 0u8 } } else { if r_off < fold_pool.len() { fold_pool[r_off] } else { 0u8 } }
                  if lq == rq {
                    let new_len: usize = ll + rl - 2usize
                    let dst_p: usize = fpool_pos
                    if dst_p < fold_pool.len() { fold_pool[dst_p] = lq }
                    if ll > 2usize {
                      if l_src {
                        if dst_p + 1usize + (ll - 2usize) <= fold_pool.len && l_off + 1usize + (ll - 2usize) <= src.len {
                          copy_bytes_fast(fold_pool, dst_p + 1usize, src, l_off + 1usize, ll - 2usize)
                        }
                      }
                      else { for z in 0usize..(ll - 2usize) { let di: usize = dst_p + 1usize + z; let si2: usize = l_off + 1usize + z; if di < fold_pool.len() && si2 < fold_pool.len() { fold_pool[di] = fold_pool[si2] } } }
                    }
                    if rl > 2usize {
                      if r_src {
                        if dst_p + ll - 1usize + (rl - 2usize) <= fold_pool.len && r_off + 1usize + (rl - 2usize) <= src.len {
                          copy_bytes_fast(fold_pool, dst_p + ll - 1usize, src, r_off + 1usize, rl - 2usize)
                        }
                      }
                      else { for z in 0usize..(rl - 2usize) { let di: usize = dst_p + ll - 1usize + z; let si2: usize = r_off + 1usize + z; if di < fold_pool.len() && si2 < fold_pool.len() { fold_pool[di] = fold_pool[si2] } } }
                    }
                    let dst_end: usize = dst_p + new_len - 1usize
                    if dst_end < fold_pool.len() { fold_pool[dst_end] = lq }
                    let wm1: usize = wi - 1usize
                    if wm1 < fs.len() && wm1 < fl.len() { fs[wm1] = (dst_p as u32) | 2147483648u32; fl[wm1] = new_len as u32 }
                    fpool_pos = fpool_pos + new_len
                    ri = ri + 2usize
                    changed = true
                    continue
                  }
                }
              }
            } else if lk == TK_IDENT && op_len == 2usize && op_off + 1usize < src.len() && ((op0 == 38u8 && src[op_off + 1usize] == 38u8) || (op0 == 124u8 && src[op_off + 1usize] == 124u8)) {
              let l_src: bool = (ls0 & 2147483648u32) == 0u32
              let r_src: bool = (rs1 & 2147483648u32) == 0u32
              let l_off: usize = if l_src { src_off + (ls0 as usize) } else { (ls0 & 2147483647u32) as usize }
              let r_off: usize = if r_src { src_off + (rs1 as usize) } else { (rs1 & 2147483647u32) as usize }
              let ll: usize = ll0 as usize
              let rl: usize = rl1 as usize
              let lt: bool = if l_src { is_true_bytes(src, l_off, ll) } else { is_true_bytes(fold_pool, l_off, ll) }
              let lf: bool = if l_src { is_false_bytes(src, l_off, ll) } else { is_false_bytes(fold_pool, l_off, ll) }
              let rt: bool = if r_src { is_true_bytes(src, r_off, rl) } else { is_true_bytes(fold_pool, r_off, rl) }
              let rf: bool = if r_src { is_false_bytes(src, r_off, rl) } else { is_false_bytes(fold_pool, r_off, rl) }
              if (lt || lf) && (rt || rf) && fpool_pos + 8usize <= fpool_cap {
                let val: bool = if op0 == 38u8 { lt && rt } else { lt || rt }
                let nrep: usize = if val { write_true_bytes(fold_pool, fpool_pos) } else { write_false_bytes(fold_pool, fpool_pos) }
                fs[wi - 1usize] = (fpool_pos as u32) | 2147483648u32
                fl[wi - 1usize] = nrep as u32
                fpool_pos = fpool_pos + nrep
                ri = ri + 2usize
                changed = true
                continue
              }
            }
          }
        }

        if wi < nf {
          if wi != ri {
            if wi < fk.len() && wi < fs.len() && wi < fl.len() && wi < ff.len() && wi < fm.len() { fk[wi] = rk0; fs[wi] = rs0; fl[wi] = rl0; ff[wi] = rf0; fm[wi] = rm0 } else { out_meta[0usize] = fpool_pos as u32; out_meta[1usize] = 0u32; return wi }
          }
          wi = wi + 1usize
        }
        ri = ri + 1usize
      }
      out_meta[0usize] = fpool_pos as u32
      out_meta[1usize] = if changed { 1u32 } else { 0u32 }
      return wi
}

fn minify_jsts_emit(
  src: &[u8],
  src_off: usize,
  nf: usize,
  fk: &[u8],
  fs: &[u32],
  fl: &[u32],
  ff: &[u8],
  fm: &[u8],
  fold_pool: &[u8],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires nf <= fk.len
  requires nf <= fs.len
  requires nf <= fl.len
  requires nf <= ff.len
  requires nf <= fm.len
  requires out_cap <= out.len
  requires st.len >= 5
{
    let mut pos: usize = 0usize
    let mut for_depth: usize = 0usize
    let mut brace_d: usize = 0usize
    let mut paren_d: usize = 0usize
    let mut brack_d: usize = 0usize
    let mut dec_active: bool = false
    let mut dec_paren_base: usize = 0usize
    let mut prev_k: u8 = TK_EOF
    let mut prev_is_src: bool = true
    let mut prev_off: usize = 0usize
    let mut prev_len: usize = 0usize
    let mut prev_m: u8 = 0u8

    for i in 0usize..nf {
      let k: u8 = fk[i]
      let si: u32 = fs[i]
      let is_src: bool = (si & 2147483648u32) == 0u32
      let off: usize = if is_src { src_off + (si as usize) } else { (si & 2147483647u32) as usize }
      let len: usize = fl[i] as usize
      let flg: u8 = ff[i]
      let mt: u8 = fm[i]

      if k == TK_SEMI {
        if for_depth == 0usize {
          if prev_k == TK_EOF || prev_k == TK_SEMI || prev_k == TK_LBRACE || i + 1usize >= nf || (i + 1usize < fk.len() && fk[i + 1usize] == TK_RBRACE) {
            continue
          }
          if prev_k == TK_RBRACE && prev_m == TM_BRACE_BLOCK {
            continue
          }
        }
      }

      // Detect ASI boundary when original newline separated two statements (skip after TS decorator!)
      if prev_k != TK_EOF && (flg & TF_NL_BEFORE) != 0u8 && for_depth == 0usize {
        if dec_active && paren_d == dec_paren_base {
          dec_active = false
        } else {
          let mut need_asi_semi: bool = false
          if prev_k == TK_IDENT && k != TK_SEMI && k != TK_RBRACE && k != TK_RPAREN && k != TK_RBRACK && k != TK_COMMA {
            let is_rest: bool = if prev_is_src { is_restricted_nl_kw(src, prev_off, prev_len) } else { is_restricted_nl_kw(fold_pool, prev_off, prev_len) }
            if is_rest { need_asi_semi = true }
          }
          if !need_asi_semi && paren_d == 0usize && brack_d == 0usize && k != TK_SEMI && k != TK_RBRACE && k != TK_COMMA && k != TK_COLON && k != TK_DOT && k != TK_OPT_CHAIN && k != TK_OP && k != TK_QUESTION && k != TK_ARROW {
            let prev_ends: bool = if prev_is_src { stmt_can_end_at(prev_k, src, prev_off, prev_len, prev_m) } else { stmt_can_end_at(prev_k, fold_pool, prev_off, prev_len, prev_m) }
            let cur_starts: bool = if is_src { stmt_can_start_at(k, src, off, len) } else { stmt_can_start_at(k, fold_pool, off, len) }
            if prev_ends && cur_starts {
              need_asi_semi = true
            }
          }
          if !need_asi_semi && k == TK_UNARY_OP && len == 2usize && prev_k != TK_SEMI && prev_k != TK_LBRACE {
            need_asi_semi = true
          }
          if need_asi_semi {
            if pos < out_cap && pos < out.len() { out[pos] = 59u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
            prev_k = TK_SEMI
          }
        }
      }

      if k == TK_AT {
        dec_active = true
        dec_paren_base = paren_d
      } else if k == TK_LPAREN {
        paren_d = paren_d + 1usize
        if mt == TM_FOR_PAREN { for_depth = for_depth + 1usize }
      } else if k == TK_RPAREN {
        if paren_d > 0usize { paren_d = paren_d - 1usize }
        if mt == TM_FOR_PAREN && for_depth > 0usize { for_depth = for_depth - 1usize }
      } else if k == TK_LBRACE {
        brace_d = brace_d + 1usize
      } else if k == TK_RBRACE {
        if brace_d > 0usize { brace_d = brace_d - 1usize }
      } else if k == TK_LBRACK {
        brack_d = brack_d + 1usize
      } else if k == TK_RBRACK {
        if brack_d > 0usize { brack_d = brack_d - 1usize }
      }

      // Emit minimal disambiguating space ONLY when two tokens would otherwise lex-merge!
      let mut need_sp: bool = false
      if prev_k != TK_EOF {
        if (is_word_tok(prev_k) || prev_k == TK_REGEX) && is_word_tok(k) {
          need_sp = true
        } else if prev_k == TK_NUM && k == TK_DOT {
          need_sp = true
        } else if prev_k == TK_OP && (k == TK_OP || k == TK_UNARY_OP || k == TK_REGEX) {
          let pp1: usize = prev_off + prev_len - 1usize
          let pb: u8 = if prev_is_src { if pp1 < src.len() { src[pp1] } else { 0u8 } } else { if pp1 < fold_pool.len() { fold_pool[pp1] } else { 0u8 } }
          let cb: u8 = if is_src { if off < src.len() { src[off] } else { 0u8 } } else { if off < fold_pool.len() { fold_pool[off] } else { 0u8 } }
          if (pb == 43u8 && cb == 43u8) || (pb == 45u8 && cb == 45u8) || (pb == 47u8 && (cb == 47u8 || cb == 42u8)) || (pb == 60u8 && cb == 33u8) {
            need_sp = true
          }
        } else if prev_k == TK_UNARY_OP && k == TK_OP {
          let pp1: usize = prev_off + prev_len - 1usize
          let pb: u8 = if prev_is_src { if pp1 < src.len() { src[pp1] } else { 0u8 } } else { if pp1 < fold_pool.len() { fold_pool[pp1] } else { 0u8 } }
          let cb: u8 = if is_src { if off < src.len() { src[off] } else { 0u8 } } else { if off < fold_pool.len() { fold_pool[off] } else { 0u8 } }
          if (pb == 43u8 && cb == 43u8) || (pb == 45u8 && cb == 45u8) { need_sp = true }
        }
      }
      if need_sp {
        if pos < out_cap && pos < out.len() { out[pos] = 32u8; pos = pos + 1usize } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
      }

      if pos + len > out_cap { return set_err(st, ERR_CAP, 1u32, 1u32) }
      if is_src {
        if off + len > src.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if len == 1usize {
          if pos < out.len() && off < src.len() { out[pos] = src[off] } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        } else if len > 0usize {
          copy_bytes_fast(out, pos, src, off, len)
        }
      } else {
        if off + len > fold_pool.len() { return set_err(st, ERR_CAP, 1u32, 1u32) }
        if len == 1usize {
          if pos < out.len() && off < fold_pool.len() { out[pos] = fold_pool[off] } else { return set_err(st, ERR_CAP, 1u32, 1u32) }
        } else if len > 0usize {
          copy_bytes_fast(out, pos, fold_pool, off, len)
        }
      }
      pos = pos + len
      prev_k = k
      prev_is_src = is_src
      prev_off = off
      prev_len = len
      prev_m = mt
    }

    st[4usize] = pos as i64
    return OK
}

fn minify_tokens(
  src: &[u8],
  src_off: usize,
  n_toks: usize,
  mode: u8,
  tok_kind: &[u8],
  tok_start: &[u32],
  tok_len: &[u32],
  tok_flags: &mut [u8],
  tok_meta: &mut [u8],
  fk: &mut [u8],
  fs: &mut [u32],
  fl: &mut [u32],
  ff: &mut [u8],
  fm: &mut [u8],
  fold_pool: &mut [u8],
  s_u8_a: &mut [u8],
  s_u8_b: &mut [u8],
  s_u32_a: &mut [u32],
  ok_flag: &mut [bool],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
  pre_analyzed: bool,
) -> i32
  requires n_toks <= tok_kind.len
  requires n_toks <= tok_start.len
  requires n_toks <= tok_len.len
  requires n_toks <= tok_flags.len
  requires n_toks <= tok_meta.len
  requires n_toks <= fk.len
  requires n_toks <= fs.len
  requires n_toks <= fl.len
  requires n_toks <= ff.len
  requires n_toks <= fm.len
  requires s_u8_a.len >= 132
  requires s_u8_b.len >= 132
  requires s_u32_a.len >= 132
  requires ok_flag.len >= 1
  requires out_cap <= out.len
  requires st.len >= 5
{
  if mode == MODE_JSON {
    return minify_json_tokens(src, src_off, n_toks, tok_start, tok_len, out, out_cap, st)
  }
  if mode == MODE_CSS {
    return minify_css_tokens(src, src_off, n_toks, tok_kind, tok_start, tok_len, tok_flags, out, out_cap, st)
  }
  return minify_jsts_tokens(src, src_off, n_toks, mode, tok_kind, tok_start, tok_len, tok_flags, tok_meta, fk, fs, fl, ff, fm, fold_pool, s_u8_a, s_u8_b, s_u32_a, ok_flag, out, out_cap, st, pre_analyzed)
}

// ============================================================================
// 9. Deterministic Mixed JS/TS/JSON/CSS 50+ MiB Corpus Generator
// ============================================================================

fn app_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n > dst.len() { return pos }
  for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
  return pos + n
}

fn app_u64(dst: &mut [u8], pos: usize, v: u64) -> usize {
  return pos + write_u64_dec(dst, pos, v)
}

// Generates a realistic ~10.6 KiB file of mode (idx % 4): 0=JS, 1=TS, 2=JSON, 3=CSS (5000 files = 52.94 MiB)
fn gen_corpus_file(idx: usize, dst: &mut [u8], off: usize) -> usize {
  let kind: usize = idx & 3usize
  let mut p: usize = off
  let id64: u64 = idx as u64
  if kind == 0usize {
    p = app_str(dst, p, "// Module "); p = app_u64(dst, p, id64)
    p = app_str(dst, p, " -- ES2024 analytics router\nimport { createPool, formatMetric, clampValue } from './runtime/pool.js';\nconst DAY_SECONDS = 60 * 60 * 24;\nconst API_BASE = \"https://api.phase.local/\" + \"v2/metrics\";\nconst ENABLED = !false && true;\nconst ROUTE_RE = /^\\/v([0-9]+)\\/([a-z0-9_\\-]+)\\/events$/gi;\n")
    for k in 0usize..18usize {
      let ku: u64 = (idx * 31usize + k) as u64
      p = app_str(dst, p, "/* Handler block "); p = app_u64(dst, p, ku)
      p = app_str(dst, p, " */\nexport function processBatch_"); p = app_u64(dst, p, k as u64)
      p = app_str(dst, p, "(items, limit, scaleFactor) {\n  const cfg = { id: "); p = app_u64(dst, p, ku)
      p = app_str(dst, p, ", endpoint: API_BASE, timeoutMs: (10 + 20) * 100, retries: 3, active: ENABLED, tag: 'batch_' + 'ok' };\n  const weights = [1_000, 2_500, 5_000, 7_500, 10_000, 12_500, 15_000, 20_000, 25_000];\n  let total = 0;\n  for (let i = 0; i < items.length; i++) {\n    const ratio = (items[i] + 1) / (scaleFactor + 1);\n    if (ROUTE_RE.test(cfg.endpoint)) /ok\\/[0-9]+/i.test(`row_${i}:${items[i]}`);\n    total += ratio > limit ? limit : ratio;\n  }\n  const label = `batch#${cfg.id}: ${items.length} rows (${`avg=${total / (weights.length + 1)}`})`;\n  return { label, total, window: DAY_SECONDS, count: weights.length };\n}\n")
    }
    return p - off
  }
  if kind == 1usize {
    p = app_str(dst, p, "// TypeScript service #"); p = app_u64(dst, p, id64)
    p = app_str(dst, p, "\nexport enum Priority { Low = 1, Medium = 2, High = 3 }\nexport type Result<T, E = Error> = { ok: true; value: T } | { ok: false; error: E };\nexport interface StoreConfig<K extends string, V> {\n  readonly namespace: K;\n  readonly maxEntries: number;\n  readonly fallback?: V;\n}\n")
    for k in 0usize..17usize {
      let ku: u64 = (idx * 29usize + k) as u64
      p = app_str(dst, p, "@Injectable({ scope: 'singleton', id: "); p = app_u64(dst, p, ku)
      p = app_str(dst, p, " })\nexport class CacheNode_"); p = app_u64(dst, p, k as u64)
      p = app_str(dst, p, "<K extends string, V = number> {\n  private readonly budget: number = 1_024 * 64;\n  private items: Map<K, V[]> = new Map<K, V[]>();\n  public lookup(key: K, fallback?: V): V | undefined {\n    const bucket = this.items.get(key);\n    const first = bucket?.[0] ?? fallback;\n    const meta = { key, found: first !== undefined, budget: this.budget, mode: 'strict' as const };\n    return meta.found ? first : fallback;\n  }\n  public summary(prefix: string): string {\n    return `${prefix}:${this.budget}:${this.items.size}`;\n  }\n}\n")
    }
    return p - off
  }
  if kind == 2usize {
    p = app_str(dst, p, "{\"service\":\"phase-tsfmt\",\"shard\":"); p = app_u64(dst, p, id64)
    p = app_str(dst, p, ",\"version\":\"2.4.0\",\"healthy\":true,\"deprecated\":false,\"owner\":null,\"limits\":{\"maxBytes\":16777216,\"width\":80,\"ratio\":0.995e+0},\"nodes\":[")
    for k in 0usize..48usize {
      if k > 0usize { p = app_str(dst, p, ",") }
      let ku: u64 = (idx * 53usize + k) as u64
      p = app_str(dst, p, "{\"id\":"); p = app_u64(dst, p, ku)
      p = app_str(dst, p, ",\"name\":\"worker-"); p = app_u64(dst, p, k as u64)
      p = app_str(dst, p, "\",\"path\":\"/var/log/node_"); p = app_u64(dst, p, ku)
      p = app_str(dst, p, ".json\",\"tags\":[\"arm64\",\"m5pro\",\"fast\",\"zero-unsafe\"],\"metrics\":{\"p50\":1.25,\"p99\":4.875,\"errors\":0,\"note\":\"ok\\t\\u0041\"}}")
    }
    p = app_str(dst, p, "]}\n")
    return p - off
  }
  p = app_str(dst, p, "/* Stylesheet bundle #"); p = app_u64(dst, p, id64)
  p = app_str(dst, p, " */\n:root {\n  --color-bg: #ffffff;\n  --color-fg: #112233;\n  --color-accent: #3366ff;\n  --gap-base: 16px;\n}\n")
  for k in 0usize..28usize {
    let ku: u64 = (idx * 17usize + k) as u64
    p = app_str(dst, p, "main > section.panel-"); p = app_u64(dst, p, k as u64)
    p = app_str(dst, p, " .card:not(.disabled)[data-tier~=\"pro\"] {\n  background-color: #ffffff;\n  color: #224466;\n  width: calc(100% - 2rem);\n  padding: var(--gap-base, 16px) 24px;\n  border: 1px solid #aabbcc !important;\n  z-index: "); p = app_u64(dst, p, (ku % 99u64) + 1u64)
    p = app_str(dst, p, ";\n}\n@media (min-width: 768px) {\n  .panel-"); p = app_u64(dst, p, k as u64)
    p = app_str(dst, p, " > ul li:nth-child(2n+1) {\n    margin: 0px 12px;\n    opacity: 0.95;\n  }\n}\n")
  }
  p = app_str(dst, p, "@keyframes pulse {\n  0% { opacity: 0.25; }\n  100% { opacity: 1; }\n}\n")
  return p - off
}

// ============================================================================
// 10. High-Level Pipeline Helpers (Check / Fmt / Minify / Idempotence)
// ============================================================================

fn run_pipeline_on_buf(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  action: u8, // 0=check, 1=fmt, 2=minify
  cfg: &[u32],
  cls: &[u8],
  tok_kind: &mut [u8],
  tok_start: &mut [u32],
  tok_len: &mut [u32],
  tok_line: &mut [u32],
  tok_col: &mut [u32],
  tok_flags: &mut [u8],
  tok_meta: &mut [u8],
  dk: &mut [u8],
  da: &mut [u32],
  db: &mut [u32],
  out: &mut [u8],
  out_cap: usize,
  st: &mut [i64],
) -> i32
  requires src_off + src_len <= src.len
  requires cfg.len >= 6
  requires cls.len >= 256
  requires tok_start.len >= tok_kind.len
  requires tok_len.len >= tok_kind.len
  requires tok_line.len >= tok_kind.len
  requires tok_col.len >= tok_kind.len
  requires tok_flags.len >= tok_kind.len
  requires tok_meta.len >= tok_kind.len
  requires dk.len <= da.len
  requires dk.len <= db.len
  requires out_cap <= out.len
  requires st.len >= 5
{
  let mode: u8 = cfg[0usize] as u8
  region sr {
    let mut s_u8_a = alloc<u8>(136usize) in sr
    let mut s_u8_b = alloc<u8>(136usize) in sr
    let mut s_u32_a = alloc<u32>(136usize) in sr
    let mut s_u32_b = alloc<u32>(136usize) in sr
    let mut n_docs = alloc<usize>(1usize) in sr
    let mut ok_flag = alloc<bool>(1usize) in sr
    if src_off > src_off + src_len { return set_err(st, ERR_CAP, 1u32, 1u32) }
    let mut rc: i32 = lex_source(src, src_off, src_off + src_len, mode, cls, tok_kind, tok_start, tok_len, tok_line, tok_col, tok_flags, s_u32_a, s_u8_a, st)
    if rc != OK { return rc }
    let n_toks: usize = st[3usize] as usize
    if n_toks > tok_kind.len || n_toks > tok_start.len || n_toks > tok_len.len || n_toks > tok_line.len || n_toks > tok_col.len || n_toks > tok_flags.len || n_toks > tok_meta.len { return set_err(st, ERR_CAP, 1u32, 1u32) }
    rc = validate_tokens(mode, n_toks, tok_kind, tok_line, tok_col, tok_flags, s_u8_a, st)
    if rc != OK { return rc }
    if action == 0u8 {
      st[4usize] = 0i64
      return OK
    }
    if action == 1u8 {
      return format_tokens(src, src_off, n_toks, tok_kind, tok_start, tok_len, tok_flags, tok_meta, cfg, dk, da, db, s_u8_a, s_u8_b, s_u32_a, s_u32_b, n_docs, out, out_cap, st)
    }
    let mut fk = alloc<u8>(n_toks + 1usize) in sr
    let mut fs = alloc<u32>(n_toks + 1usize) in sr
    let mut fl = alloc<u32>(n_toks + 1usize) in sr
    let mut ff = alloc<u8>(n_toks + 1usize) in sr
    let mut fm = alloc<u8>(n_toks + 1usize) in sr
    let mut fpool = alloc<u8>(8192usize) in sr
    if n_toks > fk.len || n_toks > fs.len || n_toks > fl.len || n_toks > ff.len || n_toks > fm.len { return set_err(st, ERR_CAP, 1u32, 1u32) }
    return minify_tokens(src, src_off, n_toks, mode, tok_kind, tok_start, tok_len, tok_flags, tok_meta, fk, fs, fl, ff, fm, fpool, s_u8_a, s_u8_b, s_u32_a, ok_flag, out, out_cap, st, false)
  }
}

// ============================================================================
// 11. Built-In 32-Case Selftest (Idempotence, Folding, ASI, Fail-Closed)
// ============================================================================

fn selftest_check_pos(
  case_id: usize,
  mode: u8,
  width: u32,
  single_q: u32,
  semi: u32,
  tcomma: u32,
  inp: &[u8],
  inp_len: usize,
  want_sub_fmt: str,
  want_sub_min: str,
  cls: &[u8],
  hash_acc: &mut [u64],
  passed: &mut [usize],
  failed: &mut [usize],
) -> ()
  requires inp_len <= inp.len
  requires cls.len >= 256
  requires hash_acc.len >= 1
  requires passed.len >= 1
  requires failed.len >= 1
{
  region r {
    let mut cfg = alloc<u32>(6usize) in r
    cfg[0usize] = mode as u32
    cfg[1usize] = width
    cfg[2usize] = 2u32
    cfg[3usize] = single_q
    cfg[4usize] = semi
    cfg[5usize] = tcomma

    let cap_t: usize = 4096usize
    let cap_d: usize = 16384usize
    let cap_o: usize = 16384usize
    let mut tk = alloc<u8>(cap_t) in r
    let mut ts = alloc<u32>(cap_t) in r
    let mut tl = alloc<u32>(cap_t) in r
    let mut tln = alloc<u32>(cap_t) in r
    let mut tcl = alloc<u32>(cap_t) in r
    let mut tf = alloc<u8>(cap_t) in r
    let mut tm = alloc<u8>(cap_t) in r
    let mut dk = alloc<u8>(cap_d) in r
    let mut da = alloc<u32>(cap_d) in r
    let mut db = alloc<u32>(cap_d) in r
    let mut out1 = alloc<u8>(cap_o) in r
    let mut out2 = alloc<u8>(cap_o) in r
    let mut outm = alloc<u8>(cap_o) in r
    let mut st = alloc<i64>(5usize) in r

    let rc1: i32 = run_pipeline_on_buf(inp, 0usize, inp_len, 1u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out1, cap_o, st)
    let len1: usize = if rc1 == OK { st[4usize] as usize } else { 0usize }
    let mut ok: bool = rc1 == OK

    // Verify strict idempotence: fmt(fmt(x)) == fmt(x)
    if ok && 0usize + len1 <= out1.len && 0usize + len1 <= out2.len {
      let rc2: i32 = run_pipeline_on_buf(out1, 0usize, len1, 1u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out2, cap_o, st)
      let len2: usize = if rc2 == OK { st[4usize] as usize } else { 0usize }
      if rc2 != OK || len2 != len1 || !bytes_eq_at(out1, 0usize, out2, 0usize, len1) {
        ok = false
        stderr_str("selftest idempotence FAIL case "); stderr_u64(case_id as u64); stderr_str("\n")
      }
    } else if ok {
      ok = false
    }

    // Verify minify succeeds & re-check passes on minified output
    let mut lenm: usize = 0usize
    if ok {
      let rcm: i32 = run_pipeline_on_buf(inp, 0usize, inp_len, 2u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, outm, cap_o, st)
      if rcm != OK {
        ok = false
        stderr_str("selftest minify FAIL case "); stderr_u64(case_id as u64); stderr_str("\n")
      } else {
        lenm = st[4usize] as usize
        if 0usize + lenm <= outm.len {
          let rcc: i32 = run_pipeline_on_buf(outm, 0usize, lenm, 0u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out2, cap_o, st)
          if rcc != OK {
            ok = false
            stderr_str("selftest minify-recheck FAIL case "); stderr_u64(case_id as u64); stderr_str("\n")
          }
        } else {
          ok = false
        }
      }
    }

    // Optional substring checks on fmt and minify outputs
    if ok && want_sub_fmt.len() > 0usize {
      let wlen: usize = want_sub_fmt.len()
      let mut found: bool = false
      if len1 >= wlen {
        for p in 0usize..(len1 - wlen + 1usize) {
          if slice_eq_str(out1, p, wlen, want_sub_fmt) { found = true; break }
        }
      }
      if !found {
        ok = false
        stderr_str("selftest fmt-expect FAIL case "); stderr_u64(case_id as u64); stderr_str("\n")
      }
    }
    if ok && want_sub_min.len() > 0usize {
      let wlen: usize = want_sub_min.len()
      let mut found: bool = false
      if lenm >= wlen {
        for p in 0usize..(lenm - wlen + 1usize) {
          if slice_eq_str(outm, p, wlen, want_sub_min) { found = true; break }
        }
      }
      if !found {
        ok = false
        stderr_str("selftest min-expect FAIL case "); stderr_u64(case_id as u64); stderr_str("\n")
      }
    }

    if ok && 0usize + len1 <= out1.len && 0usize + lenm <= outm.len {
      let h1: u64 = fnv1a_slice(out1, 0usize, len1)
      let hm: u64 = fnv1a_slice(outm, 0usize, lenm)
      hash_acc[0usize] = fnv1a_u64(fnv1a_u64(hash_acc[0usize], h1), hm)
      passed[0usize] = passed[0usize] + 1usize
    } else {
      failed[0usize] = failed[0usize] + 1usize
    }
  }
}

fn selftest_check_neg(
  case_id: usize,
  mode: u8,
  inp: &[u8],
  inp_len: usize,
  want_err: i32,
  cls: &[u8],
  hash_acc: &mut [u64],
  passed: &mut [usize],
  failed: &mut [usize],
) -> ()
  requires inp_len <= inp.len
  requires cls.len >= 256
  requires hash_acc.len >= 1
  requires passed.len >= 1
  requires failed.len >= 1
{
  region r {
    let mut cfg = alloc<u32>(6usize) in r
    cfg[0usize] = mode as u32
    cfg[1usize] = 80u32
    cfg[2usize] = 2u32
    cfg[3usize] = 0u32
    cfg[4usize] = 1u32
    cfg[5usize] = TC_ES5 as u32

    let cap_t: usize = 2048usize
    let cap_d: usize = 4096usize
    let cap_o: usize = 4096usize
    let mut tk = alloc<u8>(cap_t) in r
    let mut ts = alloc<u32>(cap_t) in r
    let mut tl = alloc<u32>(cap_t) in r
    let mut tln = alloc<u32>(cap_t) in r
    let mut tcl = alloc<u32>(cap_t) in r
    let mut tf = alloc<u8>(cap_t) in r
    let mut tm = alloc<u8>(cap_t) in r
    let mut dk = alloc<u8>(cap_d) in r
    let mut da = alloc<u32>(cap_d) in r
    let mut db = alloc<u32>(cap_d) in r
    let mut out = alloc<u8>(cap_o) in r
    let mut st = alloc<i64>(5usize) in r

    let rc: i32 = run_pipeline_on_buf(inp, 0usize, inp_len, 0u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out, cap_o, st)
    if rc == want_err {
      hash_acc[0usize] = fnv1a_u64(hash_acc[0usize], (case_id as u64) * 131u64 + ((-rc) as u64))
      passed[0usize] = passed[0usize] + 1usize
    } else {
      stderr_str("selftest neg FAIL case "); stderr_u64(case_id as u64)
      stderr_str(" got "); stderr_str(err_name(rc)); stderr_str(" want "); stderr_str(err_name(want_err)); stderr_str("\n")
      failed[0usize] = failed[0usize] + 1usize
    }
  }
}

fn run_pos_str(
  id: usize, mode: u8, w: u32, sq: u32, semi: u32, tc: u32,
  s: str, wf: str, wm: str, cls: &[u8],
  h: &mut [u64], p: &mut [usize], f: &mut [usize],
) -> ()
  requires cls.len >= 256
  requires h.len >= 1
  requires p.len >= 1
  requires f.len >= 1
{
  let n: usize = s.len()
  region r {
    let mut buf = alloc<u8>(n + 1usize) in r
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    if n <= buf.len {
      selftest_check_pos(id, mode, w, sq, semi, tc, buf, n, wf, wm, cls, h, p, f)
    }
  }
}

fn run_neg_str(
  id: usize, mode: u8, s: str, want_err: i32, cls: &[u8],
  h: &mut [u64], p: &mut [usize], f: &mut [usize],
) -> ()
  requires cls.len >= 256
  requires h.len >= 1
  requires p.len >= 1
  requires f.len >= 1
{
  let n: usize = s.len()
  region r {
    let mut buf = alloc<u8>(n + 1usize) in r
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    if n <= buf.len {
      selftest_check_neg(id, mode, buf, n, want_err, cls, h, p, f)
    }
  }
}

fn cmd_selftest(cls: &[u8], color: bool) -> i32
  requires cls.len >= 256
{
  region r {
    let mut h = alloc<u64>(1usize) in r
    let mut p = alloc<usize>(1usize) in r
    let mut f = alloc<usize>(1usize) in r
    h[0usize] = FNV_OFFSET
    p[0usize] = 0usize
    f[0usize] = 0usize

    // 1..16: Positive cases (JS, TS, JSON, CSS, idempotence, folding, ASI, width-wrapping, Unicode)
    run_pos_str(1usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const a='hello\\x21\\u0021\\u{1F600}';const b=\"say 'hi'\";",
      "\"hello\\x21\\u0021\\u{1F600}\"", "const a='hello\\x21\\u0021\\u{1F600}';const b=\"say 'hi'\"", cls, h, p, f)

    run_pos_str(2usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const msg=`hi ${name + ` (${items.length})`} ${{k:1}.k}`;",
      "`hi ${name + ` (${items.length})`} ${{ k: 1 }.k}`", "`hi ${name+` (${items.length})`} ${{k:1}.k}`", cls, h, p, f)

    run_pos_str(3usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const r=/a\\/b[\\/]c/gi;const q=a/b/c;if(ok)/foo/.test(s);function f(){return /bar/u;}",
      "/a\\/b[\\/]c/gi", "const r=/a\\/b[\\/]c/gi;const q=a/b/c;if(ok)/foo/.test(s);function f(){return/bar/u}", cls, h, p, f)

    run_pos_str(4usize, MODE_JS, 40u32, 0u32, 1u32, TC_ES5 as u32,
      "const obj={alpha:1,beta:2,gamma:3,delta:4,epsilon:5};const arr=[10,20,30,40,50,60,70,80];",
      "epsilon: 5,\n};", "const obj={alpha:1,beta:2,gamma:3,delta:4,epsilon:5};const arr=[10,20,30,40,50,60,70,80]", cls, h, p, f)

    run_pos_str(5usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "// top comment\nconst x = 1; /* inline */\nconst y = 2;\n",
      "// top comment", "const x=1;const y=2", cls, h, p, f)

    run_pos_str(6usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const t=60*60*24;const s=\"hello \"+\"world\";const b=!false&&true;const p=(10+20)*3;const sh=1<<10;",
      "60 * 60 * 24", "const t=86400;const s=\"hello world\";const b=true;const p=90;const sh=1024", cls, h, p, f)

    run_pos_str(7usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const a = 1\nconst b = 2\nfunction g(x) {\n  for (let i = 0; i < 3; i++) { x += i; }\n  return\n  a + b\n}\n",
      "for (let i = 0; i < 3; i++)", "const a=1;const b=2;function g(x){for(let i=0;i<3;i++){x+=i}return;a+b}", cls, h, p, f)

    run_pos_str(8usize, MODE_JS, 80u32, 1u32, 0u32, TC_ES5 as u32,
      "const s = \"abc\";\nfoo();\n[1, 2].forEach(bar);\n",
      "'abc'\nfoo();\n[1, 2]", "const s=\"abc\";foo();[1,2].forEach(bar)", cls, h, p, f)

    // Case 9: Unicode identifier (UTF-8 "caf\xc3\xa9") + \u0061lpha + numeric separators + BigInt
    let mut ubuf = alloc<u8>(128usize) in r
    let mut up: usize = 0usize
    up = app_str(ubuf, up, "const caf")
    ubuf[up] = 195u8; ubuf[up + 1usize] = 169u8; up = up + 2usize
    up = app_str(ubuf, up, " = 1_000_000; const \\u0061lpha = 0xFF_00 + 42n;")
    if up <= ubuf.len {
      selftest_check_pos(9usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32, ubuf, up, "1_000_000", "0xFF_00+42n", cls, h, p, f)
    }

    run_pos_str(10usize, MODE_TS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "export interface Repo<T extends Item,K=string>{readonly items:Map<K,T[]>;count():number;}",
      "Repo<T extends Item, K = string>", "export interface Repo<T extends Item,K=string>{readonly items:Map<K,T[]>;count():number}", cls, h, p, f)

    run_pos_str(11usize, MODE_TS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "@Injectable()\nexport class Svc{private readonly cfg?:Cfg;run(x?:number):number{return (x??1)+2;}}",
      "@Injectable()\nexport class Svc", "@Injectable()export class Svc{private readonly cfg?:Cfg;run(x?:number):number{return(x??1)+2}}", cls, h, p, f)

    run_pos_str(12usize, MODE_TS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "const id=<T>(x:T):T=>x;type Fn=(a:number,b:string)=>boolean;const ok=a<b&&c>d;",
      "a < b && c > d", "const id=<T>(x:T):T=>x;type Fn=(a:number,b:string)=>boolean;const ok=a<b&&c>d", cls, h, p, f)

    run_pos_str(13usize, MODE_JSON, 40u32, 0u32, 1u32, TC_NONE as u32,
      "{\"name\":\"phase\",\"nums\":[1,2,3,4,5,6,7,8,9,10],\"ok\":true,\"nil\":null,\"empty\":{},\"exp\":1.5e-3}",
      "\"name\": \"phase\",", "{\"name\":\"phase\",\"nums\":[1,2,3,4,5,6,7,8,9,10],\"ok\":true,\"nil\":null,\"empty\":{},\"exp\":1.5e-3}", cls, h, p, f)

    run_pos_str(14usize, MODE_CSS, 80u32, 0u32, 1u32, TC_NONE as u32,
      "/* theme */\n:root{--gap:16px;}main>article+p,div .card:not(.off){color:#aabbcc!important;width:calc(100% - 2rem);margin:10px 20px;}",
      "color: #aabbcc !important;", ":root{--gap:16px}main>article+p,div .card:not(.off){color:#abc!important;width:calc(100% - 2rem);margin:10px 20px}", cls, h, p, f)

    run_pos_str(15usize, MODE_CSS, 80u32, 0u32, 1u32, TC_NONE as u32,
      "@media (min-width:768px){div.card[data-tier~=\"pro\"]:nth-child(2n+1){background:#ffffff;}}@keyframes spin{0%{opacity:0;}100%{opacity:1;}}",
      "@media (min-width: 768px) {", "@media (min-width:768px){div.card[data-tier~=\"pro\"]:nth-child(2n+1){background:#fff}}@keyframes spin{0%{opacity:0}100%{opacity:1}}", cls, h, p, f)

    run_pos_str(16usize, MODE_JS, 80u32, 0u32, 1u32, TC_ES5 as u32,
      "   \n\t  ", "", "", cls, h, p, f)

    // 17..32: Fail-closed negative controls
    let mut nul_buf = alloc<u8>(16usize) in r
    let nl: usize = copy_str_to(nul_buf, 0usize, "const x = 1;")
    nul_buf[6usize] = 0u8
    if nl <= nul_buf.len {
      selftest_check_neg(17usize, MODE_JS, nul_buf, nl, ERR_NUL, cls, h, p, f)
    }

    let mut bad_u8 = alloc<u8>(16usize) in r
    let bu: usize = copy_str_to(bad_u8, 0usize, "const x = \"a\";")
    bad_u8[11usize] = 255u8
    if bu <= bad_u8.len {
      selftest_check_neg(18usize, MODE_JS, bad_u8, bu, ERR_UTF8, cls, h, p, f)
    }

    run_neg_str(19usize, MODE_JS, "const s = \"unclosed\n", ERR_UNCLOSED_STR, cls, h, p, f)
    run_neg_str(20usize, MODE_JS, "const t = `hello ${x", ERR_UNCLOSED_TMPL, cls, h, p, f)
    run_neg_str(21usize, MODE_JS, "/* unclosed comment", ERR_UNCLOSED_COMMENT, cls, h, p, f)
    run_neg_str(22usize, MODE_JS, "const r = /abc\n", ERR_UNCLOSED_REGEX, cls, h, p, f)
    run_neg_str(23usize, MODE_JS, "const r = /abc/gg;", ERR_BAD_REGEX, cls, h, p, f)
    run_neg_str(24usize, MODE_JS, "const s = \"\\xZZ\";", ERR_BAD_ESCAPE, cls, h, p, f)
    run_neg_str(25usize, MODE_JS, "const n = 1__0;", ERR_BAD_NUMBER, cls, h, p, f)
    run_neg_str(26usize, MODE_JS, "function f() { return [1, 2); }", ERR_UNMATCHED_DELIM, cls, h, p, f)

    // Case 27: Depth bomb (130 nested `[` > MAX_DEPTH=128)
    let mut dbomb = alloc<u8>(300usize) in r
    for k in 0usize..130usize { dbomb[k] = 91u8 }
    for k in 0usize..130usize { dbomb[130usize + k] = 93u8 }
    selftest_check_neg(27usize, MODE_JSON, dbomb, 260usize, ERR_DEPTH, cls, h, p, f)

    run_neg_str(28usize, MODE_JSON, "{\"a\": 1,}", ERR_JSON_STRICT, cls, h, p, f)
    run_neg_str(29usize, MODE_JSON, "{\"a\": 01}", ERR_JSON_STRICT, cls, h, p, f)
    run_neg_str(30usize, MODE_JSON, "{\"a\": 1} 2", ERR_JSON_STRICT, cls, h, p, f)
    run_neg_str(31usize, MODE_CSS, "a { color: red; }}", ERR_UNMATCHED_DELIM, cls, h, p, f)
    run_neg_str(32usize, MODE_CSS, "a { content: \"hi; }", ERR_UNCLOSED_STR, cls, h, p, f)

    stdout_esc(color, "[1;36m")
    stdout_str("phase_tsfmt selftest: ")
    stdout_esc(color, "[0m")
    if f[0usize] == 0usize { stdout_esc(color, "[1;32m") } else { stdout_esc(color, "[1;31m") }
    stdout_u64(p[0usize] as u64)
    stdout_str("/")
    stdout_u64((p[0usize] + f[0usize]) as u64)
    stdout_str(" PASS")
    stdout_esc(color, "[0m")
    stdout_str(" digest=")
    stdout_hex64(h[0usize])
    stdout_str("\n")
    if f[0usize] > 0usize { return 1i32 }
    return 0i32
  }
}

// ============================================================================
// 12. Matched 1c & 15c (par for 120-chunk) 50+ MiB Mixed-Corpus Benchmark
// ============================================================================

// Process a contiguous batch of chunks [c_lo, c_hi) reusing ONE workspace allocation!
// Stores per-chunk hashes in out_fh[0..(c_hi-c_lo)] and out_mh[0..(c_hi-c_lo)] and totals in res[0..4].
fn bench_run_chunks_reuse(
  c_lo: usize,
  c_hi: usize,
  n_files: usize,
  corpus: &[u8],
  f_off: &[usize],
  f_len: &[usize],
  cls: &[u8],
  res: &mut [u64],
  out_fh: &mut [u64],
  out_mh: &mut [u64],
) -> ()
  requires n_files <= f_off.len
  requires n_files <= f_len.len
  requires cls.len >= 256
  requires res.len >= 4
  requires c_lo <= c_hi
  requires c_hi <= BENCH_N_CHUNKS
  requires (c_hi - c_lo) <= out_fh.len
  requires (c_hi - c_lo) <= out_mh.len
{
  region loc {
    let cap_t: usize = 4096usize
    let cap_d: usize = 16384usize
    let cap_o: usize = 24576usize
    let mut tk = alloc<u8>(cap_t) in loc
    let mut ts = alloc<u32>(cap_t) in loc
    let mut tl = alloc<u32>(cap_t) in loc
    let mut tln = alloc<u32>(cap_t) in loc
    let mut tcl = alloc<u32>(cap_t) in loc
    let mut tf = alloc<u8>(cap_t) in loc
    let mut tm = alloc<u8>(cap_t) in loc
    let mut dk = alloc<u8>(cap_d) in loc
    let mut da = alloc<u32>(cap_d) in loc
    let mut db = alloc<u32>(cap_d) in loc
    let mut fk = alloc<u8>(cap_t) in loc
    let mut fs = alloc<u32>(cap_t) in loc
    let mut fl_m = alloc<u32>(cap_t) in loc
    let mut ff = alloc<u8>(cap_t) in loc
    let mut fm = alloc<u8>(cap_t) in loc
    let mut fpool = alloc<u8>(1024usize) in loc
    let mut out_fmt = alloc<u8>(cap_o) in loc
    let mut out_min = alloc<u8>(cap_o) in loc
    let mut s_u8_a = alloc<u8>(136usize) in loc
    let mut s_u8_b = alloc<u8>(136usize) in loc
    let mut s_u32_a = alloc<u32>(136usize) in loc
    let mut s_u32_b = alloc<u32>(136usize) in loc
    let mut n_docs = alloc<usize>(1usize) in loc
    let mut ok_flag = alloc<bool>(1usize) in loc
    let mut st = alloc<i64>(5usize) in loc
    let mut cfg = alloc<u32>(6usize) in loc
    cfg[1usize] = 80u32
    cfg[2usize] = 2u32
    cfg[3usize] = 0u32
    cfg[4usize] = 1u32
    cfg[5usize] = TC_ES5 as u32

    let mut sum_fb: u64 = 0u64
    let mut sum_mb: u64 = 0u64
    let mut sum_tk: u64 = 0u64
    let mut sum_er: u64 = 0u64

    let mut ci: usize = c_lo
    while ci < c_hi {
      let lo: usize = (ci * n_files) / BENCH_N_CHUNKS
      let hi: usize = ((ci + 1usize) * n_files) / BENCH_N_CHUNKS
      let mut h_fmt: u64 = FNV_OFFSET
      let mut h_min: u64 = FNV_OFFSET

      let mut fi: usize = lo
      while fi < hi && fi < n_files {
        let kind: usize = fi & 3usize
        let mode: u8 = if kind == 0usize { MODE_JS } else if kind == 1usize { MODE_TS } else if kind == 2usize { MODE_JSON } else { MODE_CSS }
        cfg[0usize] = mode as u32
        let off: usize = f_off[fi]
        let flen: usize = f_len[fi]
        let fend: usize = off + flen

        let mut rc: i32 = if fend <= corpus.len() && off <= fend { lex_source(corpus, off, fend, mode, cls, tk, ts, tl, tln, tcl, tf, s_u32_a, s_u8_a, st) } else { ERR_CAP }
        if rc == OK {
          let nt: usize = st[3usize] as usize
          sum_tk = sum_tk + (nt as u64)
          if nt <= tk.len && nt <= ts.len && nt <= tl.len && nt <= tln.len && nt <= tcl.len && nt <= tf.len && nt <= tm.len && nt <= fk.len && nt <= fs.len && nt <= fl_m.len && nt <= ff.len && nt <= fm.len {
            rc = validate_tokens(mode, nt, tk, tln, tcl, tf, s_u8_a, st)
            if rc == OK {
              rc = format_tokens(corpus, off, nt, tk, ts, tl, tf, tm, cfg, dk, da, db, s_u8_a, s_u8_b, s_u32_a, s_u32_b, n_docs, out_fmt, cap_o, st)
              if rc == OK {
                let f_out_len: usize = st[4usize] as usize
                sum_fb = sum_fb + (f_out_len as u64)
                if 0usize + f_out_len <= out_fmt.len {
                  h_fmt = fnv1a_u64(h_fmt, fnv1a_slice(out_fmt, 0usize, f_out_len))
                }

                if fi < 4usize {
                  if 0usize + f_out_len <= out_fmt.len && 0usize + f_out_len <= out_min.len {
                    let rc_id: i32 = run_pipeline_on_buf(out_fmt, 0usize, f_out_len, 1u8, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out_min, cap_o, st)
                    if rc_id != OK || (st[4usize] as usize) != f_out_len || !bytes_eq_at(out_fmt, 0usize, out_min, 0usize, f_out_len) {
                      sum_er = sum_er + 1u64
                    }
                  } else {
                    sum_er = sum_er + 1u64
                  }
                  if fend <= corpus.len() && off <= fend {
                    let _rl: i32 = lex_source(corpus, off, fend, mode, cls, tk, ts, tl, tln, tcl, tf, s_u32_a, s_u8_a, st)
                  }
                }

                rc = minify_tokens(corpus, off, nt, mode, tk, ts, tl, tf, tm, fk, fs, fl_m, ff, fm, fpool, s_u8_a, s_u8_b, s_u32_a, ok_flag, out_min, cap_o, st, fi >= 4usize)
                if rc == OK {
                  let m_out_len: usize = st[4usize] as usize
                  sum_mb = sum_mb + (m_out_len as u64)
                  if 0usize + m_out_len <= out_min.len {
                    h_min = fnv1a_u64(h_min, fnv1a_slice(out_min, 0usize, m_out_len))
                  }
                } else {
                  sum_er = sum_er + 1u64
                }
              } else {
                sum_er = sum_er + 1u64
              }
            } else {
              sum_er = sum_er + 1u64
            }
          } else {
            sum_er = sum_er + 1u64
          }
        } else {
          sum_er = sum_er + 1u64
        }
        fi = fi + 1usize
      }

      let slot: usize = ci - c_lo
      out_fh[slot] = h_fmt
      out_mh[slot] = h_min
      ci = ci + 1usize
    }

    res[0usize] = sum_fb
    res[1usize] = sum_mb
    res[2usize] = sum_tk
    res[3usize] = sum_er
  }
}

fn cmd_bench(n_files: usize, use_par: bool, cls: &[u8], color: bool) -> i32
  requires cls.len >= 256
{
  let max_file_est: usize = 16384usize
  let corp_cap: usize = n_files * max_file_est
  region r {
    let mut corpus = alloc<u8>(corp_cap) in r
    let mut f_off = alloc<usize>(n_files) in r
    let mut f_len = alloc<usize>(n_files) in r

    let mut cpos: usize = 0usize
    for i in 0usize..n_files {
      f_off[i] = cpos
      let fl: usize = gen_corpus_file(i, corpus, cpos)
      f_len[i] = fl
      cpos = cpos + fl
    }
    let total_in_bytes: u64 = cpos as u64

    // 64 deterministic chunks dispatched with #tile(64) for balanced GCD scheduling (zero 1.5 MiB padding arrays!).
    let cap_w: usize = if use_par { BENCH_N_CHUNKS } else { 1usize }
    let mut w_fmt_bytes = alloc<u64>(cap_w) in r
    let mut w_min_bytes = alloc<u64>(cap_w) in r
    let mut w_toks = alloc<u64>(cap_w) in r
    let mut w_errs = alloc<u64>(cap_w) in r
    let mut c_fmt_hash = alloc<u64>(BENCH_N_CHUNKS) in r
    let mut c_min_hash = alloc<u64>(BENCH_N_CHUNKS) in r
    let mut tot_1c = alloc<u64>(4usize) in r

    let t0: u64 = now_ns()
    if use_par {
      #tile(64)
      par for ci in 0usize..BENCH_N_CHUNKS {
        region loc {
          let mut res = alloc<u64>(4usize) in loc
          let mut lfh = alloc<u64>(1usize) in loc
          let mut lmh = alloc<u64>(1usize) in loc
          if ci + 1usize <= BENCH_N_CHUNKS && ((ci + 1usize) - ci) <= lfh.len && ((ci + 1usize) - ci) <= lmh.len {
            bench_run_chunks_reuse(ci, ci + 1usize, n_files, corpus, f_off, f_len, cls, res, lfh, lmh)
          }
          w_fmt_bytes[ci] = res[0usize]
          w_min_bytes[ci] = res[1usize]
          w_toks[ci] = res[2usize]
          w_errs[ci] = res[3usize]
          c_fmt_hash[ci] = lfh[0usize]
          c_min_hash[ci] = lmh[0usize]
        }
      }
    } else {
      bench_run_chunks_reuse(0usize, BENCH_N_CHUNKS, n_files, corpus, f_off, f_len, cls, tot_1c, c_fmt_hash, c_min_hash)
    }
    let t1: u64 = now_ns()
    let elapsed_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }

    let mut tot_fb: u64 = 0u64
    let mut tot_mb: u64 = 0u64
    let mut tot_tk: u64 = 0u64
    let mut tot_er: u64 = 0u64
    let mut h_fmt: u64 = FNV_OFFSET
    let mut h_min: u64 = FNV_OFFSET
    if use_par {
      for ci in 0usize..BENCH_N_CHUNKS {
        tot_fb = tot_fb + w_fmt_bytes[ci]
        tot_mb = tot_mb + w_min_bytes[ci]
        tot_tk = tot_tk + w_toks[ci]
        tot_er = tot_er + w_errs[ci]
        h_fmt = fnv1a_u64(h_fmt, c_fmt_hash[ci])
        h_min = fnv1a_u64(h_min, c_min_hash[ci])
      }
    } else {
      tot_fb = tot_1c[0usize]
      tot_mb = tot_1c[1usize]
      tot_tk = tot_1c[2usize]
      tot_er = tot_1c[3usize]
      for ci in 0usize..BENCH_N_CHUNKS {
        h_fmt = fnv1a_u64(h_fmt, c_fmt_hash[ci])
        h_min = fnv1a_u64(h_min, c_min_hash[ci])
      }
    }
    if tot_er > 0u64 {
      stderr_str("phase_tsfmt bench error: "); stderr_u64(tot_er); stderr_str(" file failures\n")
      return 1i32
    }

    let inner_ms_milli: u64 = (elapsed_ns + 500u64) / 1000u64 // microseconds = milli-ms
    // MiB/s * 1000 = (total_in_bytes * 1e9 * 1000) / (elapsed_ns * 1048576)
    let mibs_milli: u64 = (total_in_bytes * 953674u64) / elapsed_ns

    stdout_esc(color, "[1;36m")
    stdout_str("phase_tsfmt bench")
    stdout_esc(color, "[0m")
    stdout_str(" files="); stdout_u64(n_files as u64)
    stdout_str(" jobs="); stdout_u64(if use_par { 15u64 } else { 1u64 })
    stdout_str(" in="); stdout_u64(total_in_bytes)
    stdout_str(" fmt="); stdout_u64(tot_fb)
    stdout_str(" min="); stdout_u64(tot_mb)
    stdout_str(" toks="); stdout_u64(tot_tk)
    stdout_str(" inner_ms="); stdout_fixed3(inner_ms_milli)
    stdout_str(" mib_s="); stdout_fixed3(mibs_milli)
    stdout_str(" fmt_digest="); stdout_hex64(h_fmt)
    stdout_str(" min_digest="); stdout_hex64(h_min)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 13. File CLI Commands (fmt / minify / check) & main()
// ============================================================================

fn cmd_file_op(
  action: u8, // 0=check, 1=fmt, 2=minify
  in_path: &[u8],
  in_plen: usize,
  out_path: &[u8],
  out_plen: usize,
  cfg: &mut [u32],
  cls: &[u8],
  color: bool,
) -> i32
  requires cfg.len >= 6
  requires cls.len >= 256
{
  if cfg[0usize] == (MODE_AUTO as u32) {
    cfg[0usize] = detect_mode_from_path(in_path, in_plen) as u32
  }
  region r {
    let mut src = alloc<u8>(MAX_CLI_FILE) in r
    let sz_i: i64 = read_file_bounded(in_path, in_plen, src, MAX_CLI_FILE)
    if sz_i < 0i64 {
      if sz_i == -2i64 {
        stderr_str("phase_tsfmt error: file exceeds 16 MiB cap (ERR_CAPACITY_EXCEEDED)\n")
      } else {
        stderr_str("phase_tsfmt error: cannot open or read input file (ERR_IO_ERROR)\n")
      }
      return 1i32
    }
    let src_len: usize = sz_i as usize
    let cap_t: usize = if src_len > 2048usize { src_len + 1024usize } else { 4096usize }
    let cap_d: usize = cap_t * 3usize + 1024usize
    let cap_o: usize = src_len * 3usize + 8192usize
    let mut tk = alloc<u8>(cap_t) in r
    let mut ts = alloc<u32>(cap_t) in r
    let mut tl = alloc<u32>(cap_t) in r
    let mut tln = alloc<u32>(cap_t) in r
    let mut tcl = alloc<u32>(cap_t) in r
    let mut tf = alloc<u8>(cap_t) in r
    let mut tm = alloc<u8>(cap_t) in r
    let mut dk = alloc<u8>(cap_d) in r
    let mut da = alloc<u32>(cap_d) in r
    let mut db = alloc<u32>(cap_d) in r
    let mut out = alloc<u8>(cap_o) in r
    let mut st = alloc<i64>(5usize) in r
    if 0usize + src_len > src.len {
      stderr_str("phase_tsfmt error: file exceeds buffer cap (ERR_CAPACITY_EXCEEDED)\n")
      return 1i32
    }
    let rc: i32 = run_pipeline_on_buf(src, 0usize, src_len, action, cfg, cls, tk, ts, tl, tln, tcl, tf, tm, dk, da, db, out, cap_o, st)
    if rc != OK {
      stderr_str("phase_tsfmt error: ")
      stderr_str(err_name(rc))
      stderr_str(" at ")
      stderr_u64(st[1usize] as u64)
      stderr_str(":")
      stderr_u64(st[2usize] as u64)
      stderr_str("\n")
      return 1i32
    }

    if action == 0u8 {
      stdout_esc(color, "[1;32m")
      stdout_str("OK")
      stdout_esc(color, "[0m")
      stdout_str(" mode="); stdout_str(mode_name(cfg[0usize] as u8))
      stdout_str(" bytes="); stdout_u64(src_len as u64)
      stdout_str(" tokens="); stdout_u64(st[3usize] as u64)
      stdout_str(" lines="); stdout_u64(st[1usize] as u64)
      stdout_str("\n")
      return 0i32
    }

    let out_len: usize = st[4usize] as usize
    if out_plen > 0usize {
      let wrc: i32 = write_file_all(out_path, out_plen, out, out_len)
      if wrc != OK {
        stderr_str("phase_tsfmt error: failed to write output file (ERR_IO_ERROR)\n")
        return 1i32
      }
    } else {
      stdout_slice(out, 0usize, out_len)
    }
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1;36m")
  stdout_str("phase_tsfmt")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe JS/TS/JSON/CSS Formatter, Minifier & Validator\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_tsfmt selftest [--no-color]\n")
  stdout_str("  phase_tsfmt fmt <in> [--mode auto|js|ts|json|css] [--width 80] [--indent 2] [--single-quote|--double-quote] [--semi|--no-semi] [--trailing-comma none|es5|all] [-o <out>]\n")
  stdout_str("  phase_tsfmt minify <in> [--mode auto|js|ts|json|css] [-o <out>]\n")
  stdout_str("  phase_tsfmt check <in> [--mode auto|js|ts|json|css] [--no-color]\n")
  stdout_str("  phase_tsfmt bench [--files 5000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region r {
    let mut cls = alloc<u8>(256usize) in r
    init_char_cls(cls)

    let argc: i64 = cli_arg_count()
    let mut arg_buf = alloc<u8>(4096usize) in r
    let mut in_path = alloc<u8>(4096usize) in r
    let mut out_path = alloc<u8>(4096usize) in r
    let mut ok_flag = alloc<bool>(1usize) in r
    let mut cfg = alloc<u32>(6usize) in r
    cfg[0usize] = MODE_AUTO as u32
    cfg[1usize] = 80u32
    cfg[2usize] = 2u32
    cfg[3usize] = 0u32
    cfg[4usize] = 1u32
    cfg[5usize] = TC_ES5 as u32

    let mut cmd: i32 = 0i32 // 1=selftest, 2=fmt, 3=minify, 4=check, 5=bench, 6=help
    let mut in_plen: usize = 0usize
    let mut out_plen: usize = 0usize
    let mut n_files: usize = 5000usize
    let mut use_par: bool = true
    let mut no_color: bool = has_no_color_env()

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let al_i: i64 = cli_arg_bytes(ai, arg_buf)
      let alen: usize = if al_i > 0i64 { al_i as usize } else { 0usize }
      if slice_eq_str(arg_buf, 0usize, alen, "-h") || slice_eq_str(arg_buf, 0usize, alen, "--help") {
        cmd = 6i32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, 0usize, alen, "--single-quote") {
        cfg[3usize] = 1u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--double-quote") {
        cfg[3usize] = 0u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--semi") {
        cfg[4usize] = 1u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--no-semi") {
        cfg[4usize] = 0u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--mode") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --mode requires auto|js|ts|json|css\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, 0usize, vl, "auto") { cfg[0usize] = MODE_AUTO as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "js") { cfg[0usize] = MODE_JS as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "ts") { cfg[0usize] = MODE_TS as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "json") { cfg[0usize] = MODE_JSON as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "css") { cfg[0usize] = MODE_CSS as u32 }
        else { stderr_str("phase_tsfmt error: invalid --mode value\n"); return 2i32 }
      } else if slice_eq_str(arg_buf, 0usize, alen, "--width") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --width requires 40..200\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 && (vl_i as usize) <= arg_buf.len { vl_i as usize } else { 0usize }
        let wv: u64 = if vl <= arg_buf.len { parse_u64_strict(arg_buf, vl, ok_flag) } else { 0u64 }
        if !ok_flag[0usize] || wv < 40u64 || wv > 200u64 { stderr_str("phase_tsfmt error: --width must be 40..200\n"); return 2i32 }
        cfg[1usize] = wv as u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--indent") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --indent requires 1..8\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 && (vl_i as usize) <= arg_buf.len { vl_i as usize } else { 0usize }
        let iv: u64 = if vl <= arg_buf.len { parse_u64_strict(arg_buf, vl, ok_flag) } else { 0u64 }
        if !ok_flag[0usize] || iv < 1u64 || iv > 8u64 { stderr_str("phase_tsfmt error: --indent must be 1..8\n"); return 2i32 }
        cfg[2usize] = iv as u32
      } else if slice_eq_str(arg_buf, 0usize, alen, "--trailing-comma") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --trailing-comma requires none|es5|all\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, 0usize, vl, "none") { cfg[5usize] = TC_NONE as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "es5") { cfg[5usize] = TC_ES5 as u32 }
        else if slice_eq_str(arg_buf, 0usize, vl, "all") { cfg[5usize] = TC_ALL as u32 }
        else { stderr_str("phase_tsfmt error: invalid --trailing-comma value\n"); return 2i32 }
      } else if slice_eq_str(arg_buf, 0usize, alen, "-o") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: -o requires an output path\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        if vl_i <= 0i64 || (vl_i as usize) >= 4095usize { stderr_str("phase_tsfmt error: invalid -o path\n"); return 2i32 }
        out_plen = vl_i as usize
        if 0usize + out_plen <= out_path.len && 0usize + out_plen <= arg_buf.len {
          copy_bytes_fast(out_path, 0usize, arg_buf, 0usize, out_plen)
        }
      } else if slice_eq_str(arg_buf, 0usize, alen, "--files") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --files requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 && (vl_i as usize) <= arg_buf.len { vl_i as usize } else { 0usize }
        let fv: u64 = if vl <= arg_buf.len { parse_u64_strict(arg_buf, vl, ok_flag) } else { 0u64 }
        if !ok_flag[0usize] || fv < 4u64 || fv > 20000u64 { stderr_str("phase_tsfmt error: --files must be 4..20000\n"); return 2i32 }
        n_files = fv as usize
      } else if slice_eq_str(arg_buf, 0usize, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc { stderr_str("phase_tsfmt error: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 && (vl_i as usize) <= arg_buf.len { vl_i as usize } else { 0usize }
        let jv: u64 = if vl <= arg_buf.len { parse_u64_strict(arg_buf, vl, ok_flag) } else { 0u64 }
        if !ok_flag[0usize] || jv == 0u64 || jv > 64u64 { stderr_str("phase_tsfmt error: invalid --jobs value\n"); return 2i32 }
        use_par = jv > 1u64
      } else if alen > 0usize && arg_buf[0usize] == 45u8 {
        stderr_str("phase_tsfmt error: unknown CLI flag\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, 0usize, alen, "selftest") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, 0usize, alen, "fmt") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, 0usize, alen, "minify") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, 0usize, alen, "check") { cmd = 4i32 }
        else if slice_eq_str(arg_buf, 0usize, alen, "bench") { cmd = 5i32 }
        else {
          stderr_str("phase_tsfmt error: unknown command\n")
          return 2i32
        }
      } else {
        if in_plen > 0usize || alen == 0usize || alen >= 4095usize {
          stderr_str("phase_tsfmt error: unexpected extra positional argument\n")
          return 2i32
        }
        in_plen = alen
        copy_bytes_fast(in_path, 0usize, arg_buf, 0usize, alen)
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 6i32 {
      print_usage(color)
      return 0i32
    }
    if cmd == 1i32 {
      if in_plen > 0usize { stderr_str("phase_tsfmt error: selftest takes no positional arguments\n"); return 2i32 }
      return cmd_selftest(cls, color)
    }
    if cmd == 5i32 {
      if in_plen > 0usize { stderr_str("phase_tsfmt error: bench takes no positional arguments\n"); return 2i32 }
      return cmd_bench(n_files, use_par, cls, color)
    }
    if in_plen == 0usize {
      stderr_str("phase_tsfmt error: missing input file path\n")
      return 2i32
    }
    if cmd == 2i32 { return cmd_file_op(1u8, in_path, in_plen, out_path, out_plen, cfg, cls, color) }
    if cmd == 3i32 { return cmd_file_op(2u8, in_path, in_plen, out_path, out_plen, cfg, cls, color) }
    if cmd == 4i32 { return cmd_file_op(0u8, in_path, in_plen, out_path, out_plen, cfg, cls, color) }
    return 0i32
  }
}
