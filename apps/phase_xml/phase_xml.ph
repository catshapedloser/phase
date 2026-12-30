// phase_xml.ph
// Pure-Phase zero-unsafe strict XML 1.0 + Namespaces parser with XXE &
// Billion-Laughs entity-expansion defenses, canonical serializer, and
// XPath 1.0 evaluator, plus 15-core `par for` batch benchmark.
//
// Zero unsafe, zero extern "C", zero external libraries, pure ASCII source.
// Uses pure-safe std::env and std::fs wrappers.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes, Node Kinds, Limits
// ============================================================================

const OK: i32 = 0i32
const ERR_SYNTAX: i32 = -1i32
const ERR_BAD_UTF8: i32 = -2i32
const ERR_ILLEGAL_CHAR: i32 = -3i32
const ERR_XXE: i32 = -4i32
const ERR_ENTITY_BOMB: i32 = -5i32
const ERR_ENTITY: i32 = -6i32
const ERR_DEPTH: i32 = -7i32
const ERR_TAG_MISMATCH: i32 = -8i32
const ERR_MULTI_ROOT: i32 = -9i32
const ERR_TRAILING: i32 = -10i32
const ERR_COMMENT: i32 = -11i32
const ERR_DUP_ATTR: i32 = -12i32
const ERR_UNBOUND_NS: i32 = -13i32
const ERR_BAD_QNAME: i32 = -14i32
const ERR_CAPACITY: i32 = -15i32
const ERR_XPATH_SYNTAX: i32 = -16i32
const ERR_XPATH_FUNC: i32 = -17i32
const ERR_XPATH_ARITY: i32 = -18i32
const ERR_XPATH_AXIS: i32 = -19i32
const ERR_XPATH_DEPTH: i32 = -20i32
const ERR_IO: i32 = -21i32

// DOM Node Kinds
const NK_DOC: u8 = 0u8
const NK_ELEM: u8 = 1u8
const NK_TEXT: u8 = 2u8

const NONE_U32: u32 = 4294967295u32
const ATTR_NODE_BIT: u32 = 2147483648u32

// Security & Parser Limits
const MAX_XML_DEPTH: usize = 128usize
const MAX_ENTITIES: usize = 64usize
const MAX_ENT_DEPTH: usize = 8usize
const MAX_ENT_EXPAND: usize = 8192usize
const MAX_NS_BINDINGS: usize = 256usize
const MAX_XPATH_DEPTH: usize = 128usize
const MAX_XPATH_TOKS: usize = 512usize
const MAX_XPATH_AST: usize = 512usize

// FNV-1a 64-bit
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// XPath Value Kinds
const XV_NODESET: u8 = 1u8
const XV_BOOL: u8 = 2u8
const XV_NUM: u8 = 3u8
const XV_STR: u8 = 4u8

// XPath Token Kinds
const XT_EOF: u8 = 0u8
const XT_SLASH: u8 = 1u8
const XT_DSLASH: u8 = 2u8
const XT_PIPE: u8 = 3u8
const XT_AT: u8 = 4u8
const XT_STAR: u8 = 5u8
const XT_DOT: u8 = 6u8
const XT_DDOT: u8 = 7u8
const XT_LBRACK: u8 = 8u8
const XT_RBRACK: u8 = 9u8
const XT_LPAREN: u8 = 10u8
const XT_RPAREN: u8 = 11u8
const XT_COMMA: u8 = 12u8
const XT_DCOLON: u8 = 13u8
const XT_EQ: u8 = 14u8
const XT_NE: u8 = 15u8
const XT_LT: u8 = 16u8
const XT_LE: u8 = 17u8
const XT_GT: u8 = 18u8
const XT_GE: u8 = 19u8
const XT_PLUS: u8 = 20u8
const XT_MINUS: u8 = 21u8
const XT_NUM: u8 = 22u8
const XT_STR: u8 = 23u8
const XT_IDENT: u8 = 24u8

// XPath Axes
const AX_CHILD: u32 = 1u32
const AX_ATTRIBUTE: u32 = 2u32
const AX_DESCENDANT: u32 = 3u32
const AX_DESC_OR_SELF: u32 = 4u32
const AX_PARENT: u32 = 5u32
const AX_SELF: u32 = 6u32
const AX_FOLLOWING_SIB: u32 = 7u32
const AX_PRECEDING_SIB: u32 = 8u32
const AX_ANCESTOR: u32 = 9u32

// XPath Node Tests
const NT_NAME: u32 = 1u32
const NT_WILD: u32 = 2u32
const NT_TEXT: u32 = 3u32
const NT_NODE: u32 = 4u32

// XPath AST Kinds
const XA_UNION: u8 = 1u8
const XA_PATH: u8 = 2u8
const XA_STEP: u8 = 3u8
const XA_OR: u8 = 4u8
const XA_AND: u8 = 5u8
const XA_CMP: u8 = 6u8
const XA_ADD: u8 = 7u8
const XA_SUB: u8 = 8u8
const XA_MUL: u8 = 9u8
const XA_DIV: u8 = 10u8
const XA_MOD: u8 = 11u8
const XA_NEG: u8 = 12u8
const XA_NUM: u8 = 13u8
const XA_STR: u8 = 14u8
const XA_CALL: u8 = 15u8

// XPath Comparison Ops
const XC_EQ: u32 = 1u32
const XC_NE: u32 = 2u32
const XC_LT: u32 = 3u32
const XC_LE: u32 = 4u32
const XC_GT: u32 = 5u32
const XC_GE: u32 = 6u32

// XPath Function IDs
const XF_CONTAINS: u32 = 1u32
const XF_STARTS_WITH: u32 = 2u32
const XF_COUNT: u32 = 3u32
const XF_SUM: u32 = 4u32
const XF_STRING_LEN: u32 = 5u32
const XF_NOT: u32 = 6u32
const XF_POSITION: u32 = 7u32
const XF_LAST: u32 = 8u32
const XF_STRING: u32 = 9u32
const XF_NUMBER: u32 = 10u32
const XF_BOOLEAN: u32 = 11u32
const XF_LOCAL_NAME: u32 = 12u32
const XF_NAME: u32 = 13u32

// ============================================================================
// 2. I/O, ANSI, Hashing, and Pure Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_ILLEGAL_CHAR { return "ERR_ILLEGAL_CHAR" }
  if rc == ERR_XXE { return "ERR_XXE" }
  if rc == ERR_ENTITY_BOMB { return "ERR_ENTITY_BOMB" }
  if rc == ERR_ENTITY { return "ERR_ENTITY" }
  if rc == ERR_DEPTH { return "ERR_DEPTH" }
  if rc == ERR_TAG_MISMATCH { return "ERR_TAG_MISMATCH" }
  if rc == ERR_MULTI_ROOT { return "ERR_MULTI_ROOT" }
  if rc == ERR_TRAILING { return "ERR_TRAILING" }
  if rc == ERR_COMMENT { return "ERR_COMMENT" }
  if rc == ERR_DUP_ATTR { return "ERR_DUP_ATTR" }
  if rc == ERR_UNBOUND_NS { return "ERR_UNBOUND_NS" }
  if rc == ERR_BAD_QNAME { return "ERR_BAD_QNAME" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_XPATH_SYNTAX { return "ERR_XPATH_SYNTAX" }
  if rc == ERR_XPATH_FUNC { return "ERR_XPATH_FUNC" }
  if rc == ERR_XPATH_ARITY { return "ERR_XPATH_ARITY" }
  if rc == ERR_XPATH_AXIS { return "ERR_XPATH_AXIS" }
  if rc == ERR_XPATH_DEPTH { return "ERR_XPATH_DEPTH" }
  if rc == ERR_IO { return "ERR_IO" }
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

fn stdout_bytes(buf: &[u8], off: usize, len: usize) -> () {
  if len > 0usize && off + len <= buf.len() {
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
  if val < 10u64 {
    if off < buf.len() { buf[off] = (48u64 + val) as u8 }
    return 1usize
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
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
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

fn fnv1a_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut x: u64 = h
  let end: usize = off + len
  if end <= buf.len() {
    for i in off..end { x = wrapping_mul(x ^ (buf[i] as u64), FNV_PRIME) }
  }
  x
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() || off + len > buf.len() { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  true
}

fn bytes_eq(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool {
  if al != bl { return false }
  if al == 0usize { return true }
  if ao + al > a.len() || bo + bl > b.len() { return false }
  if a[ao] != b[bo] { return false }
  let mut i: usize = 0usize
  while i + 4usize <= al {
    if load_le32(a, ao + i) != load_le32(b, bo + i) { return false }
    i = i + 4usize
  }
  while i < al {
    if a[ao + i] != b[bo + i] { return false }
    i = i + 1usize
  }
  true
}

fn same_buf_eq(a: &[u8], ao: usize, al: usize, bo: usize, bl: usize) -> bool {
  bytes_eq(a, ao, al, a, bo, bl)
}

fn buf_contains(hay: &[u8], ho: usize, hl: usize, ndl: &[u8], no: usize, nl: usize) -> bool {
  if nl == 0usize { return true }
  if nl > hl || ho + hl > hay.len() || no + nl > ndl.len() { return false }
  let b0: u8 = ndl[no]
  let lim: usize = hl - nl + 1usize
  for i in 0usize..lim {
    if hay[ho + i] != b0 { continue }
    let mut ok: bool = true
    for j in 1usize..nl {
      if hay[ho + i + j] != ndl[no + j] { ok = false; break }
    }
    if ok { return true }
  }
  false
}

fn same_buf_contains(buf: &[u8], ho: usize, hl: usize, no: usize, nl: usize) -> bool {
  buf_contains(buf, ho, hl, buf, no, nl)
}

fn same_buf_starts_with(buf: &[u8], ho: usize, hl: usize, po: usize, pl: usize) -> bool {
  if pl > hl || ho + hl > buf.len() || po + pl > buf.len() { return false }
  bytes_eq(buf, ho, pl, buf, po, pl)
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i + 4usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn swar_has_zero(x: u32) -> bool {
  (((wrapping_sub(x, 16843009u32)) & (!x)) & 2155905152u32) != 0u32
}

fn swar_is_print_ascii(w: u32) -> bool {
  ((w & 2155905152u32) == 0u32) && (((w + 1616928864u32) & 2155905152u32) == 2155905152u32)
}

fn bytes_cmp(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> i32 {
  let m: usize = if al < bl { al } else { bl }
  if ao + al > a.len() || bo + bl > b.len() { return 0i32 }
  for i in 0usize..m {
    let ca: u8 = a[ao + i]
    let cb: u8 = b[bo + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if al < bl { return -1i32 }
  if al > bl { return 1i32 }
  0i32
}

fn pool_append_bytes(pool: &mut [u8], plen: &mut [usize], src: &[u8], off: usize, len: usize) -> i64
  requires plen.len() >= 1usize
{
  let cur: usize = plen[0usize]
  if cur + len > pool.len() || off + len > src.len() { return -1i64 }
  copy_bytes_fast(pool, cur, src, off, len)
  plen[0usize] = cur + len
  cur as i64
}

fn pool_push_byte(pool: &mut [u8], plen: &mut [usize], b: u8) -> bool
  requires plen.len() >= 1usize
{
  let cur: usize = plen[0usize]
  if cur >= pool.len() { return false }
  pool[cur] = b
  plen[0usize] = cur + 1usize
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
    if acc > 1000000000u64 { return -1i64 }
  }
  acc as i64
}

// ============================================================================
// 3. Strict UTF-8 & XML 1.0 Character Validation
// ============================================================================

fn is_xml_ws(c: u8) -> bool {
  c <= 32u8 && ((1u64 << (c as u64)) & 4294977024u64) != 0u64
}

fn is_xml_char_cp(cp: u32) -> bool {
  if cp == 9u32 || cp == 10u32 || cp == 13u32 { return true }
  if cp >= 32u32 && cp <= 55295u32 { return true }
  if cp >= 57344u32 && cp <= 65533u32 { return true }
  if cp >= 65536u32 && cp <= 1114111u32 { return true }
  false
}

fn is_name_start_ascii(c: u8) -> bool {
  let lc: u8 = c | 32u8
  (lc >= 97u8 && lc <= 122u8) || c == 95u8 || c == 58u8
}

fn is_name_char_ascii(c: u8) -> bool {
  if c < 64u8 {
    return ((1u64 << (c as u64)) & 576284830442979328u64) != 0u64
  }
  if c < 128u8 {
    return ((1u64 << ((c - 64u8) as u64)) & 576460745995190270u64) != 0u64
  }
  false
}

fn validate_xml_utf8(data: &[u8], len: usize) -> i32 {
  if len > data.len() { return ERR_CAPACITY }
  let mut i: usize = 0usize
  while i < len {
    // 8-byte SWAR fast path for printable ASCII runs (0x20..=0x7F)
    while i + 8usize <= len {
      let w0: u32 = load_le32(data, i)
      let w1: u32 = load_le32(data, i + 4usize)
      if ((w0 | w1) & 2155905152u32) == 0u32 && (((w0 + 1616928864u32) & (w1 + 1616928864u32) & 2155905152u32) == 2155905152u32) {
        i = i + 8usize
      } else {
        break
      }
    }
    // Scalar ASCII tail for printable bytes
    while i < len {
      let c: u8 = data[i]
      if c >= 32u8 && c < 128u8 {
        i = i + 1usize
      } else {
        break
      }
    }
    if i >= len { return OK }
    let b0: u8 = data[i]
    if b0 < 128u8 {
      if b0 != 9u8 && b0 != 10u8 && b0 != 13u8 {
        return ERR_ILLEGAL_CHAR
      }
      i = i + 1usize
    } else if (b0 & 224u8) == 192u8 {
      if i + 1usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = data[i + 1usize]
      if (b1 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
      if cp < 128u32 { return ERR_BAD_UTF8 }
      if !is_xml_char_cp(cp) { return ERR_ILLEGAL_CHAR }
      i = i + 2usize
    } else if (b0 & 240u8) == 224u8 {
      if i + 2usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = data[i + 1usize]
      let b2: u8 = data[i + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
      if cp < 2048u32 { return ERR_BAD_UTF8 }
      if cp >= 55296u32 && cp <= 57343u32 { return ERR_BAD_UTF8 }
      if !is_xml_char_cp(cp) { return ERR_ILLEGAL_CHAR }
      i = i + 3usize
    } else if (b0 & 248u8) == 240u8 {
      if i + 3usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = data[i + 1usize]
      let b2: u8 = data[i + 2usize]
      let b3: u8 = data[i + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
      if cp < 65536u32 || cp > 1114111u32 { return ERR_BAD_UTF8 }
      if !is_xml_char_cp(cp) { return ERR_ILLEGAL_CHAR }
      i = i + 4usize
    } else {
      return ERR_BAD_UTF8
    }
  }
  OK
}

fn encode_utf8_pool(pool: &mut [u8], plen: &mut [usize], cp: u32) -> bool
  requires(plen.len() >= 1usize) {
  if cp < 128u32 {
    return pool_push_byte(pool, plen, cp as u8)
  } else if cp < 2048u32 {
    if !pool_push_byte(pool, plen, (192u32 | (cp >> 6u32)) as u8) { return false }
    return pool_push_byte(pool, plen, (128u32 | (cp & 63u32)) as u8)
  } else if cp < 65536u32 {
    if !pool_push_byte(pool, plen, (224u32 | (cp >> 12u32)) as u8) { return false }
    if !pool_push_byte(pool, plen, (128u32 | ((cp >> 6u32) & 63u32)) as u8) { return false }
    return pool_push_byte(pool, plen, (128u32 | (cp & 63u32)) as u8)
  } else {
    if !pool_push_byte(pool, plen, (240u32 | (cp >> 18u32)) as u8) { return false }
    if !pool_push_byte(pool, plen, (128u32 | ((cp >> 12u32) & 63u32)) as u8) { return false }
    if !pool_push_byte(pool, plen, (128u32 | ((cp >> 6u32) & 63u32)) as u8) { return false }
    return pool_push_byte(pool, plen, (128u32 | (cp & 63u32)) as u8)
  }
}

// ============================================================================
// 4. Strict XML 1.0 + Namespaces Parser (with XXE & Billion-Laughs Defenses)
// ============================================================================

// Pure byte-level ASCII matchers (zero str_byte so 100% pure inside `par for`)
fn eq2(s: &[u8], o: usize, a: u8, b: u8) -> bool {
  o + 2usize <= s.len() && s[o] == a && s[o + 1usize] == b
}
fn eq3(s: &[u8], o: usize, a: u8, b: u8, c: u8) -> bool {
  o + 3usize <= s.len() && s[o] == a && s[o + 1usize] == b && s[o + 2usize] == c
}
fn eq4(s: &[u8], o: usize, a: u8, b: u8, c: u8, d: u8) -> bool {
  o + 4usize <= s.len() && s[o] == a && s[o + 1usize] == b && s[o + 2usize] == c && s[o + 3usize] == d
}
fn eq5(s: &[u8], o: usize, a: u8, b: u8, c: u8, d: u8, e: u8) -> bool {
  o + 5usize <= s.len() && s[o] == a && s[o + 1usize] == b && s[o + 2usize] == c && s[o + 3usize] == d && s[o + 4usize] == e
}
fn eq6(s: &[u8], o: usize, a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> bool {
  if o + 6usize > s.len() { return false }
  s[o] == a && s[o + 1usize] == b && s[o + 2usize] == c && s[o + 3usize] == d && s[o + 4usize] == e && s[o + 5usize] == f
}
fn is_sys_or_pub(s: &[u8], o: usize) -> bool {
  // "SYSTEM" or "PUBLIC"
  eq6(s, o, 83u8, 89u8, 83u8, 84u8, 69u8, 77u8) || eq6(s, o, 80u8, 85u8, 66u8, 76u8, 73u8, 67u8)
}
fn is_xml_entity_kw(s: &[u8], o: usize) -> bool {
  // "<!ENTITY"
  o + 8usize <= s.len() && eq4(s, o, 60u8, 33u8, 69u8, 78u8) && eq4(s, o + 4usize, 84u8, 73u8, 84u8, 89u8)
}
fn is_xml_cdata_kw(s: &[u8], o: usize) -> bool {
  // "<![CDATA["
  o + 9usize <= s.len() && eq4(s, o, 60u8, 33u8, 91u8, 67u8) && eq5(s, o + 4usize, 68u8, 65u8, 84u8, 65u8, 91u8)
}
fn is_xml_doctype_kw(s: &[u8], o: usize) -> bool {
  // "<!DOCTYPE"
  o + 9usize <= s.len() && eq4(s, o, 60u8, 33u8, 68u8, 79u8) && eq5(s, o + 4usize, 67u8, 84u8, 89u8, 80u8, 69u8)
}
fn is_ver_10(s: &[u8], o: usize) -> bool {
  // version="1.0" or version='1.0'
  if o + 13usize > s.len() { return false }
  if !eq4(s, o, 118u8, 101u8, 114u8, 115u8) { return false }
  if !eq4(s, o + 4usize, 105u8, 111u8, 110u8, 61u8) { return false }
  let q: u8 = s[o + 8usize]
  if q != 34u8 && q != 39u8 { return false }
  s[o + 9usize] == 49u8 && s[o + 10usize] == 46u8 && s[o + 11usize] == 48u8 && s[o + 12usize] == q
}
fn push4(pool: &mut [u8], off: usize, a: u8, b: u8, c: u8, d: u8) -> () {
  if off + 4usize > pool.len() { return }
  pool[off] = a; pool[off + 1usize] = b; pool[off + 2usize] = c; pool[off + 3usize] = d
}

fn pool_push_xml_ns(pool: &mut [u8], plen: &mut [usize]) -> i64
  requires plen.len() >= 1usize
{
  // "http://www.w3.org/XML/1998/namespace" (36 bytes)
  let cur: usize = plen[0usize]
  if cur + 36usize > pool.len() { return -1i64 }
  push4(pool, cur + 0usize, 104u8, 116u8, 116u8, 112u8)
  push4(pool, cur + 4usize, 58u8, 47u8, 47u8, 119u8)
  push4(pool, cur + 8usize, 119u8, 119u8, 46u8, 119u8)
  push4(pool, cur + 12usize, 51u8, 46u8, 111u8, 114u8)
  push4(pool, cur + 16usize, 103u8, 47u8, 88u8, 77u8)
  push4(pool, cur + 20usize, 76u8, 47u8, 49u8, 57u8)
  push4(pool, cur + 24usize, 57u8, 56u8, 47u8, 110u8)
  push4(pool, cur + 28usize, 97u8, 109u8, 101u8, 115u8)
  push4(pool, cur + 32usize, 112u8, 97u8, 99u8, 101u8)
  plen[0usize] = cur + 36usize
  cur as i64
}

fn xml_skip_ws(src: &[u8], len: usize, pos: usize) -> usize {
  let lim: usize = if len < src.len() { len } else { src.len() }
  let mut p: usize = pos
  while p < lim {
    let c: u8 = src[p]
    if c > 32u8 || !is_xml_ws(c) { break }
    p = p + 1usize
  }
  p
}

fn xml_scan_name(src: &[u8], len: usize, pos: usize) -> usize {
  let lim: usize = if len < src.len() { len } else { src.len() }
  if pos >= lim { return pos }
  let c0: u8 = src[pos]
  let l0: u8 = c0 | 32u8
  if !((l0 >= 97u8 && l0 <= 122u8) || c0 == 95u8 || c0 == 58u8 || c0 >= 128u8) { return pos }
  let mut p: usize = pos + 1usize
  while p < lim {
    let c: u8 = src[p]
    let lc: u8 = c | 32u8
    if (lc >= 97u8 && lc <= 122u8) || (c >= 48u8 && c <= 57u8) || c == 95u8 || c == 45u8 || c == 46u8 || c == 58u8 || c >= 128u8 {
      p = p + 1usize
    } else {
      break
    }
  }
  p
}

fn xml_expand_text(
  src: &[u8], off: usize, len: usize, is_attr: bool, depth: usize,
  ent_no: &[u32], ent_nl: &[u32], ent_vo: &[u32], ent_vl: &[u32], n_ent: usize,
  ent_budget: &mut [usize],
  pool: &mut [u8], plen: &mut [usize]
) -> i32
  requires ent_budget.len() >= 1usize && plen.len() >= 1usize
{
  if depth > MAX_ENT_DEPTH { return ERR_ENTITY_BOMB }
  let end: usize = off + len
  if end > src.len() { return ERR_CAPACITY }
  let pcap: usize = pool.len()
  let mut cur: usize = plen[0usize]
  let mut p: usize = off
  while p < end {
    let c: u8 = src[p]
    if c == 38u8 {
      plen[0usize] = cur
      // Entity or character reference
      let semi_start: usize = p + 1usize
      let mut q: usize = semi_start
      while q < end && q < src.len() {
        let qc: u8 = src[q]
        if qc == 59u8 { break }
        if qc == 38u8 || qc == 60u8 || is_xml_ws(qc) { return ERR_ENTITY }
        q = q + 1usize
      }
      if q >= end || q == semi_start || semi_start >= src.len() { return ERR_ENTITY }
      let rlen: usize = q - semi_start
      if src[semi_start] == 35u8 {
        // Numeric character reference
        let mut cp: u32 = 0u32
        let ss1: usize = semi_start + 1usize
        if rlen >= 2usize && ss1 < src.len() && (src[ss1] == 120u8 || src[ss1] == 88u8) {
          if rlen == 2usize { return ERR_ENTITY }
          for k in (semi_start + 2usize)..q {
            if k >= src.len() { return ERR_ENTITY }
            let d: u8 = src[k]
            let mut v: u32 = 0u32
            if d >= 48u8 && d <= 57u8 { v = (d - 48u8) as u32 }
            else if d >= 97u8 && d <= 102u8 { v = (d - 87u8) as u32 }
            else if d >= 65u8 && d <= 70u8 { v = (d - 55u8) as u32 }
            else { return ERR_ENTITY }
            if cp > 1114111u32 { return ERR_ILLEGAL_CHAR }
            cp = cp * 16u32 + v
          }
        } else {
          if rlen == 1usize { return ERR_ENTITY }
          for k in ss1..q {
            if k >= src.len() { return ERR_ENTITY }
            let d: u8 = src[k]
            if d < 48u8 || d > 57u8 { return ERR_ENTITY }
            if cp > 1114111u32 { return ERR_ILLEGAL_CHAR }
            cp = cp * 10u32 + ((d - 48u8) as u32)
          }
        }
        if !is_xml_char_cp(cp) { return ERR_ILLEGAL_CHAR }
        if !encode_utf8_pool(pool, plen, cp) { return ERR_CAPACITY }
      } else if rlen == 2usize && eq2(src, semi_start, 108u8, 116u8) {
        if !pool_push_byte(pool, plen, 60u8) { return ERR_CAPACITY }
      } else if rlen == 2usize && eq2(src, semi_start, 103u8, 116u8) {
        if !pool_push_byte(pool, plen, 62u8) { return ERR_CAPACITY }
      } else if rlen == 3usize && eq3(src, semi_start, 97u8, 109u8, 112u8) {
        if !pool_push_byte(pool, plen, 38u8) { return ERR_CAPACITY }
      } else if rlen == 4usize && eq4(src, semi_start, 113u8, 117u8, 111u8, 116u8) {
        if !pool_push_byte(pool, plen, 34u8) { return ERR_CAPACITY }
      } else if rlen == 4usize && eq4(src, semi_start, 97u8, 112u8, 111u8, 115u8) {
        if !pool_push_byte(pool, plen, 39u8) { return ERR_CAPACITY }
      } else {
        // Lookup custom internal entity
        let mut found: usize = NONE_U32 as usize
        for ei in 0usize..n_ent {
          if ei < ent_no.len() && ei < ent_nl.len() {
            if bytes_eq(src, semi_start, rlen, src, ent_no[ei] as usize, ent_nl[ei] as usize) {
              found = ei
              break
            }
          }
        }
        if found == (NONE_U32 as usize) || found >= ent_vo.len() || found >= ent_vl.len() { return ERR_ENTITY }
        let evo: usize = ent_vo[found] as usize
        let evl: usize = ent_vl[found] as usize
        if ent_budget[0usize] + evl > MAX_ENT_EXPAND { return ERR_ENTITY_BOMB }
        ent_budget[0usize] = ent_budget[0usize] + evl
        let rc: i32 = xml_expand_text(
          src, evo, evl, is_attr, depth + 1usize,
          ent_no, ent_nl, ent_vo, ent_vl, n_ent, ent_budget, pool, plen
        )
        if rc != OK { return rc }
      }
      cur = plen[0usize]
      p = q + 1usize
    } else if c == 13u8 {
      // Normalize \r\n or \r -> \n (or space in attr)
      if p + 1usize < end && src[p + 1usize] == 10u8 { p = p + 2usize } else { p = p + 1usize }
      if cur >= pcap { plen[0usize] = cur; return ERR_CAPACITY }
      pool[cur] = if is_attr { 32u8 } else { 10u8 }
      cur = cur + 1usize
    } else if is_attr && (c == 9u8 || c == 10u8) {
      if cur >= pcap { plen[0usize] = cur; return ERR_CAPACITY }
      pool[cur] = 32u8
      cur = cur + 1usize
      p = p + 1usize
    } else {
      // Fast bulk copy of plain bytes (4-byte SWAR scan)
      let rstart: usize = p
      p = p + 1usize
      if !is_attr {
        while p + 4usize <= end {
          let w: u32 = load_le32(src, p)
          if swar_has_zero(w ^ 640034342u32) || swar_has_zero(w ^ 218959117u32) { break }
          p = p + 4usize
        }
      } else {
        while p + 4usize <= end {
          let w: u32 = load_le32(src, p)
          if !swar_is_print_ascii(w) || swar_has_zero(w ^ 640034342u32) { break }
          p = p + 4usize
        }
      }
      while p < end {
        let ch: u8 = src[p]
        if ch == 38u8 || ch == 13u8 || (is_attr && (ch == 9u8 || ch == 10u8)) { break }
        p = p + 1usize
      }
      plen[0usize] = cur
      if pool_append_bytes(pool, plen, src, rstart, p - rstart) < 0i64 { return ERR_CAPACITY }
      cur = plen[0usize]
    }
  }
  plen[0usize] = cur
  OK
}

fn xml_parse_doctype(
  src: &[u8], len: usize, start_pos: usize,
  ent_no: &mut [u32], ent_nl: &mut [u32], ent_vo: &mut [u32], ent_vl: &mut [u32],
  n_ent: &mut [usize], out_pos: &mut [usize]
) -> i32
  requires n_ent.len() >= 1usize && out_pos.len() >= 1usize
{
  // start_pos is right after "<!DOCTYPE"
  let mut p: usize = xml_skip_ws(src, len, start_pos)
  if p == start_pos { return ERR_SYNTAX }
  let ne: usize = xml_scan_name(src, len, p)
  if ne == p { return ERR_SYNTAX }
  p = xml_skip_ws(src, len, ne)
  // Reject external DTD SYSTEM/PUBLIC outright (XXE defense)
  if p + 6usize <= len && is_sys_or_pub(src, p) {
    return ERR_XXE
  }
  if p < len && p < src.len() && src[p] == 91u8 {
    // Internal subset [ ... ]
    p = p + 1usize
    while p < len && p < src.len() {
      p = xml_skip_ws(src, len, p)
      if p >= len || p >= src.len() { return ERR_SYNTAX }
      if src[p] == 93u8 {
        p = p + 1usize
        break
      }
      if p + 4usize <= len && eq4(src, p, 60u8, 33u8, 45u8, 45u8) {
        p = p + 4usize
        let mut closed: bool = false
        while p + 2usize < len && p + 2usize < src.len() {
          if src[p] == 45u8 && src[p + 1usize] == 45u8 {
            if src[p + 2usize] == 62u8 { p = p + 3usize; closed = true; break }
            return ERR_COMMENT
          }
          p = p + 1usize
        }
        if !closed { return ERR_COMMENT }
      } else if p + 8usize <= len && is_xml_entity_kw(src, p) {
        p = p + 8usize
        let p2: usize = xml_skip_ws(src, len, p)
        if p2 == p || p2 >= len || p2 >= src.len() { return ERR_SYNTAX }
        p = p2
        // Reject parameter entities (%)
        if src[p] == 37u8 { return ERR_XXE }
        let ene: usize = xml_scan_name(src, len, p)
        if ene == p { return ERR_SYNTAX }
        let ename_off: usize = p
        let ename_len: usize = ene - p
        p = xml_skip_ws(src, len, ene)
        if p == ene || p >= len || p >= src.len() { return ERR_SYNTAX }
        // Reject SYSTEM / PUBLIC external entities (XXE defense!)
        if p + 6usize <= len && is_sys_or_pub(src, p) {
          return ERR_XXE
        }
        let qch: u8 = src[p]
        if qch != 34u8 && qch != 39u8 { return ERR_SYNTAX }
        p = p + 1usize
        let vstart: usize = p
        while p < len && p < src.len() {
          let vc: u8 = src[p]
          if vc == qch { break }
          if vc == 37u8 { return ERR_XXE }
          p = p + 1usize
        }
        if p >= len { return ERR_SYNTAX }
        let vlen: usize = p - vstart
        p = xml_skip_ws(src, len, p + 1usize)
        if p >= len || p >= src.len() { return ERR_SYNTAX }
        if src[p] != 62u8 { return ERR_SYNTAX }
        p = p + 1usize
        // Keep first definition per XML 1.0 sec 4.2
        let cur_n: usize = n_ent[0usize]
        let mut dup: bool = false
        for ei in 0usize..cur_n {
          if ei < ent_no.len() && ei < ent_nl.len() {
            if bytes_eq(src, ename_off, ename_len, src, ent_no[ei] as usize, ent_nl[ei] as usize) {
              dup = true; break
            }
          }
        }
        if !dup {
          if cur_n >= MAX_ENTITIES || cur_n >= ent_no.len() || cur_n >= ent_nl.len() || cur_n >= ent_vo.len() || cur_n >= ent_vl.len() { return ERR_CAPACITY }
          ent_no[cur_n] = ename_off as u32
          ent_nl[cur_n] = ename_len as u32
          ent_vo[cur_n] = vstart as u32
          ent_vl[cur_n] = vlen as u32
          n_ent[0usize] = cur_n + 1usize
        }
      } else if p + 2usize <= len && p + 1usize < src.len() && src[p] == 60u8 && src[p + 1usize] == 33u8 {
        // Other declarations (ELEMENT, ATTLIST, NOTATION)
        p = p + 2usize
        while p < len && p < src.len() {
          let dc: u8 = src[p]
          if dc == 62u8 { break }
          if dc == 34u8 || dc == 39u8 {
            p = p + 1usize
            while p < len && p < src.len() {
              if src[p] == dc { break }
              p = p + 1usize
            }
            if p >= len { return ERR_SYNTAX }
          }
          p = p + 1usize
        }
        if p >= len { return ERR_SYNTAX }
        p = p + 1usize
      } else {
        return ERR_SYNTAX
      }
    }
  }
  p = xml_skip_ws(src, len, p)
  if p >= len || p >= src.len() { return ERR_SYNTAX }
  if src[p] != 62u8 { return ERR_SYNTAX }
  out_pos[0usize] = p + 1usize
  OK
}

fn ns_lookup(
  pfx_buf: &[u8], pfx_off: usize, pfx_len: usize,
  ns_po: &[u32], ns_pl: &[u32], ns_uo: &[u32], ns_ul: &[u32], n_ns: usize,
  pool: &[u8], out_uo: &mut [u32], out_ul: &mut [u32]
) -> bool
  requires out_uo.len() >= 1usize && out_ul.len() >= 1usize
{
  // Built-in "xml" prefix
  if pfx_len == 3usize && eq3(pfx_buf, pfx_off, 120u8, 109u8, 108u8) {
    out_uo[0usize] = 0u32
    out_ul[0usize] = 0u32
    return true
  }
  let mut i: usize = n_ns
  while i > 0usize {
    i = i - 1usize
    if bytes_eq(pfx_buf, pfx_off, pfx_len, pool, ns_po[i] as usize, ns_pl[i] as usize) {
      out_uo[0usize] = ns_uo[i]
      out_ul[0usize] = ns_ul[i]
      return true
    }
  }
  false
}

fn ns_lookup_or_xml(
  src: &[u8], off: usize, px_len: usize, xml_ns_off: u32, xml_ns_len: u32,
  ns_po: &[u32], ns_pl: &[u32], ns_uo: &[u32], ns_ul: &[u32], n_ns: usize,
  pool: &[u8], out_uo: &mut [u32], out_ul: &mut [u32]
) -> bool
  requires out_uo.len() >= 1usize && out_ul.len() >= 1usize
{
  if px_len == 3usize && eq3(src, off, 120u8, 109u8, 108u8) {
    out_uo[0usize] = xml_ns_off; out_ul[0usize] = xml_ns_len
    return true
  }
  ns_lookup(src, off, px_len, ns_po, ns_pl, ns_uo, ns_ul, n_ns, pool, out_uo, out_ul)
}

fn split_qname(src: &[u8], off: usize, len: usize, out_colon: &mut [usize]) -> i32
  requires out_colon.len() >= 1usize
{
  let mut col: usize = NONE_U32 as usize
  for i in 0usize..len {
    if src[off + i] == 58u8 {
      if col != (NONE_U32 as usize) { return ERR_BAD_QNAME }
      col = i
    }
  }
  if col == 0usize || (col != (NONE_U32 as usize) && col + 1usize == len) {
    return ERR_BAD_QNAME
  }
  out_colon[0usize] = col
  OK
}

fn dom_append_child(
  parent: u32, child: u32,
  n_par: &mut [u32], n_fc: &mut [u32], n_lc: &mut [u32], n_ns: &mut [u32], n_ps: &mut [u32]
) -> () {
  let pi: usize = parent as usize
  let ci: usize = child as usize
  if ci >= n_par.len() || ci >= n_ns.len() || ci >= n_ps.len() ||
     pi >= n_fc.len() || pi >= n_lc.len() { return }
  n_par[ci] = parent
  n_ns[ci] = NONE_U32
  let lc: u32 = n_lc[pi]
  if lc == NONE_U32 {
    n_fc[pi] = child
    n_lc[pi] = child
    n_ps[ci] = NONE_U32
  } else {
    let lci: usize = lc as usize
    if lci >= n_ns.len() { return }
    n_ns[lci] = child
    n_ps[ci] = lc
    n_lc[pi] = child
  }
}

fn dom_init_node(
  nid: usize, kind: u8,
  n_kind: &mut [u8], n_fc: &mut [u32], n_lc: &mut [u32],
  n_no: &mut [u32], n_nl: &mut [u32], n_nso: &mut [u32], n_nsl: &mut [u32],
  n_pxo: &mut [u32], n_pxl: &mut [u32], n_as: &mut [u32], n_ac: &mut [u32],
  no: u32, nl: u32, nso: u32, nsl: u32, pxo: u32, pxl: u32, ab: u32, ac: u32
) -> () {
  if nid >= n_kind.len() || nid >= n_fc.len() || nid >= n_lc.len() ||
     nid >= n_no.len() || nid >= n_nl.len() || nid >= n_nso.len() || nid >= n_nsl.len() ||
     nid >= n_pxo.len() || nid >= n_pxl.len() || nid >= n_as.len() || nid >= n_ac.len() { return }
  n_kind[nid] = kind
  n_fc[nid] = NONE_U32; n_lc[nid] = NONE_U32
  n_no[nid] = no; n_nl[nid] = nl
  n_nso[nid] = nso; n_nsl[nid] = nsl
  n_pxo[nid] = pxo; n_pxl[nid] = pxl
  n_as[nid] = ab; n_ac[nid] = ac
}

fn dom_add_text_node(
  cur_parent: u32, toff: usize, tlen: usize,
  n_kind: &mut [u8], n_par: &mut [u32], n_fc: &mut [u32], n_lc: &mut [u32],
  n_next: &mut [u32], n_prev: &mut [u32],
  n_no: &mut [u32], n_nl: &mut [u32], n_nso: &mut [u32], n_nsl: &mut [u32],
  n_pxo: &mut [u32], n_pxl: &mut [u32], n_as: &mut [u32], n_ac: &mut [u32],
  n_nodes: &mut [usize]
) -> i32
  requires n_nodes.len() >= 1usize
{
  if tlen == 0usize { return OK }
  let cpi: usize = cur_parent as usize
  if cpi >= n_lc.len() { return ERR_CAPACITY }
  let lc: u32 = n_lc[cpi]
  if lc != NONE_U32 {
    let lci: usize = lc as usize
    if lci >= n_kind.len() || lci >= n_no.len() || lci >= n_nl.len() { return ERR_CAPACITY }
    if n_kind[lci] == NK_TEXT && ((n_no[lci] as usize) + (n_nl[lci] as usize)) == toff {
      n_nl[lci] = n_nl[lci] + (tlen as u32)
      return OK
    }
  }
  let nid: usize = n_nodes[0usize]
  if nid >= n_kind.len() { return ERR_CAPACITY }
  dom_init_node(nid, NK_TEXT, n_kind, n_fc, n_lc, n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, toff as u32, tlen as u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32)
  dom_append_child(cur_parent, nid as u32, n_par, n_fc, n_lc, n_next, n_prev)
  n_nodes[0usize] = nid + 1usize
  OK
}

fn xml_parse_scratch(
  src: &[u8], len: usize,
  pool: &mut [u8], plen: &mut [usize],
  n_kind: &mut [u8], n_par: &mut [u32], n_fc: &mut [u32], n_lc: &mut [u32],
  n_next: &mut [u32], n_prev: &mut [u32],
  n_no: &mut [u32], n_nl: &mut [u32],
  n_nso: &mut [u32], n_nsl: &mut [u32],
  n_pxo: &mut [u32], n_pxl: &mut [u32],
  n_as: &mut [u32], n_ac: &mut [u32], n_nodes: &mut [usize],
  a_own: &mut [u32], a_no: &mut [u32], a_nl: &mut [u32],
  a_nso: &mut [u32], a_nsl: &mut [u32],
  a_vo: &mut [u32], a_vl: &mut [u32], n_attrs: &mut [usize],
  ent_no: &mut [u32], ent_nl: &mut [u32], ent_vo: &mut [u32], ent_vl: &mut [u32],
  n_ent: &mut [usize], ent_budget: &mut [usize],
  ns_po: &mut [u32], ns_pl: &mut [u32], ns_uo: &mut [u32], ns_ul: &mut [u32],
  stk_node: &mut [u32], stk_ns_mark: &mut [usize], stk_raw_off: &mut [u32], stk_raw_len: &mut [u32],
  ra_no: &mut [u32], ra_nl: &mut [u32], ra_vo: &mut [u32], ra_vl: &mut [u32],
  col_box: &mut [usize], uo_box: &mut [u32], ul_box: &mut [u32], dt_pos: &mut [usize]
) -> i32
  requires plen.len() >= 1usize && n_nodes.len() >= 1usize && n_attrs.len() >= 1usize && n_ent.len() >= 1usize && ent_budget.len() >= 1usize && col_box.len() >= 1usize && uo_box.len() >= 1usize && ul_box.len() >= 1usize && dt_pos.len() >= 1usize
{
  let vrc: i32 = validate_xml_utf8(src, len)
  if vrc != OK { return vrc }

  plen[0usize] = 0usize
  n_nodes[0usize] = 1usize
  n_attrs[0usize] = 0usize

  // Reserve built-in XML namespace URI at pool start
  let xml_ns_off_i: i64 = pool_push_xml_ns(pool, plen)
  if xml_ns_off_i < 0i64 { return ERR_CAPACITY }
  let xml_ns_off: u32 = xml_ns_off_i as u32
  let xml_ns_len: u32 = 36u32

  // Node 0 = Document root
  if len > src.len() || n_par.len() < 1usize || n_next.len() < 1usize || n_prev.len() < 1usize { return ERR_CAPACITY }
  dom_init_node(0usize, NK_DOC, n_kind, n_fc, n_lc, n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32)
  n_par[0usize] = NONE_U32
  n_next[0usize] = NONE_U32
  n_prev[0usize] = NONE_U32

  n_ent[0usize] = 0usize
  ent_budget[0usize] = 0usize
  let mut n_ns: usize = 0usize
  let mut depth: usize = 0usize

  let mut p: usize = 0usize
  let mut has_root: bool = false
  let mut seen_doctype: bool = false
  let mut cur_parent: u32 = 0u32

    // Optional UTF-8 BOM
    if len >= 3usize && src.len() >= 3usize {
      if src[0usize] == 239u8 && src[1usize] == 187u8 && src[2usize] == 191u8 { p = 3usize }
    }

    // Optional XML declaration at very start
    if p + 5usize <= len && eq5(src, p, 60u8, 63u8, 120u8, 109u8, 108u8) {
      let p5: usize = p + 5usize
      if p5 < len && p5 < src.len() {
        let c5: u8 = src[p5]
        if is_xml_ws(c5) || c5 == 63u8 {
        let mut q: usize = p5
        let mut found_end: bool = false
        while q + 1usize < len && q + 1usize < src.len() {
          if src[q] == 63u8 && src[q + 1usize] == 62u8 { found_end = true; break }
          q = q + 1usize
        }
        if !found_end { return ERR_SYNTAX }
        // Must contain version="1.0" or version='1.0'
        let decl_len: usize = q - (p + 5usize)
        let mut has_v10: bool = false
        for di in 0usize..decl_len {
          let dp: usize = p + 5usize + di
          if dp + 13usize <= q && is_ver_10(src, dp) {
            has_v10 = true; break
          }
        }
        if !has_v10 { return ERR_SYNTAX }
        p = q + 2usize
        }
      }
    }

    while p < len && p < src.len() {
      if depth == 0usize {
        p = xml_skip_ws(src, len, p)
        if p >= len || p >= src.len() { break }
        if src[p] != 60u8 {
          if has_root { return ERR_TRAILING }
          return ERR_SYNTAX
        }
      }

      if src[p] == 60u8 {
        // Markup
        let p1: usize = p + 1usize
        if p1 >= len || p1 >= src.len() { return ERR_SYNTAX }
        let c1: u8 = src[p1]
        if c1 == 33u8 {
          // Comment, CDATA, or DOCTYPE
          if p + 4usize <= len && eq4(src, p, 60u8, 33u8, 45u8, 45u8) {
            p = p + 4usize
            let mut closed: bool = false
            while p + 2usize < len && p + 2usize < src.len() {
              if src[p] == 45u8 && src[p + 1usize] == 45u8 {
                if src[p + 2usize] == 62u8 { p = p + 3usize; closed = true; break }
                return ERR_COMMENT
              }
              p = p + 1usize
            }
            if !closed { return ERR_COMMENT }
          } else if p + 9usize <= len && is_xml_cdata_kw(src, p) {
            if depth == 0usize { return ERR_SYNTAX }
            p = p + 9usize
            let cstart: usize = p
            let mut closed: bool = false
            while p + 2usize < len && p + 2usize < src.len() {
              if src[p] == 93u8 && src[p + 1usize] == 93u8 && src[p + 2usize] == 62u8 {
                closed = true; break
              }
              p = p + 1usize
            }
            if !closed { return ERR_SYNTAX }
            let clen: usize = p - cstart
            let toff: usize = plen[0usize]
            // Normalize \r\n / \r in CDATA without entity expansion
            let mut k: usize = cstart
            while k < p && k < src.len() {
              let kc: u8 = src[k]
              if kc == 13u8 {
                if k + 1usize < p && k + 1usize < src.len() && src[k + 1usize] == 10u8 { k = k + 2usize } else { k = k + 1usize }
                if !pool_push_byte(pool, plen, 10u8) { return ERR_CAPACITY }
              } else {
                if !pool_push_byte(pool, plen, kc) { return ERR_CAPACITY }
                k = k + 1usize
              }
            }
            let trc: i32 = dom_add_text_node(
              cur_parent, toff, plen[0usize] - toff,
              n_kind, n_par, n_fc, n_lc, n_next, n_prev,
              n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, n_nodes
            )
            if trc != OK { return trc }
            p = p + 3usize
          } else if p + 9usize <= len && is_xml_doctype_kw(src, p) {
            if depth > 0usize || has_root || seen_doctype { return ERR_SYNTAX }
            seen_doctype = true
            let drc: i32 = xml_parse_doctype(src, len, p + 9usize, ent_no, ent_nl, ent_vo, ent_vl, n_ent, dt_pos)
            if drc != OK { return drc }
            p = dt_pos[0usize]
          } else {
            return ERR_SYNTAX
          }
        } else if c1 == 63u8 {
          // Processing Instruction <?target ...?>
          p = p + 2usize
          let te: usize = xml_scan_name(src, len, p)
          if te == p { return ERR_SYNTAX }
          // Reject <?xml ...?> anywhere after prolog
          let tlen: usize = te - p
          if tlen == 3usize {
            let b0: u8 = src[p] | 32u8
            let b1: u8 = src[p + 1usize] | 32u8
            let b2: u8 = src[p + 2usize] | 32u8
            if b0 == 120u8 && b1 == 109u8 && b2 == 108u8 { return ERR_SYNTAX }
          }
          p = te
          let mut closed: bool = false
          while p + 1usize < len {
            if src[p] == 63u8 && src[p + 1usize] == 62u8 { p = p + 2usize; closed = true; break }
            p = p + 1usize
          }
          if !closed { return ERR_SYNTAX }
        } else if c1 == 47u8 {
          // End tag </name>
          if depth == 0usize { return ERR_TAG_MISMATCH }
          p = p + 2usize
          let ne: usize = xml_scan_name(src, len, p)
          if ne == p { return ERR_SYNTAX }
          let top: usize = depth - 1usize
          if !bytes_eq(src, p, ne - p, src, stk_raw_off[top] as usize, stk_raw_len[top] as usize) {
            return ERR_TAG_MISMATCH
          }
          p = xml_skip_ws(src, len, ne)
          if p >= len || src[p] != 62u8 { return ERR_SYNTAX }
          p = p + 1usize
          n_ns = stk_ns_mark[top]
          depth = top
          cur_parent = if depth == 0usize { 0u32 } else { stk_node[depth - 1usize] }
        } else {
          // Start tag <name attr="val" ...> or <name .../>
          if depth == 0usize && has_root { return ERR_MULTI_ROOT }
          if depth >= MAX_XML_DEPTH { return ERR_DEPTH }
          p = p + 1usize
          let ne: usize = xml_scan_name(src, len, p)
          if ne == p { return ERR_SYNTAX }
          let tag_off: usize = p
          let tag_len: usize = ne - p
          let qrc: i32 = split_qname(src, tag_off, tag_len, col_box)
          if qrc != OK { return qrc }
          let tag_col: usize = col_box[0usize]
          p = ne

          let ns_mark: usize = n_ns
          let mut n_ra: usize = 0usize
          let mut self_close: bool = false

          // Parse attributes
          while p < len {
            let p_ws: usize = xml_skip_ws(src, len, p)
            if p_ws >= len { return ERR_SYNTAX }
            if src[p_ws] == 62u8 {
              p = p_ws + 1usize
              break
            }
            if src[p_ws] == 47u8 {
              if p_ws + 1usize >= len || src[p_ws + 1usize] != 62u8 { return ERR_SYNTAX }
              self_close = true
              p = p_ws + 2usize
              break
            }
            if p_ws == p { return ERR_SYNTAX }
            p = p_ws
            let ane: usize = xml_scan_name(src, len, p)
            if ane == p { return ERR_SYNTAX }
            let an_off: usize = p
            let an_len: usize = ane - p
            p = xml_skip_ws(src, len, ane)
            if p >= len || src[p] != 61u8 { return ERR_SYNTAX }
            p = xml_skip_ws(src, len, p + 1usize)
            if p >= len { return ERR_SYNTAX }
            let qch: u8 = src[p]
            if qch != 34u8 && qch != 39u8 { return ERR_SYNTAX }
            p = p + 1usize
            let av_start: usize = p
            // Attribute value scan (4-byte SWAR fast path)
            let qmask: u32 = wrapping_mul(qch as u32, 16843009u32)
            let mut av_spec: bool = false
            while p + 4usize <= len {
              let w: u32 = load_le32(src, p)
              if !swar_is_print_ascii(w) || swar_has_zero(w ^ qmask) || swar_has_zero(w ^ 1010580540u32) || swar_has_zero(w ^ 640034342u32) {
                break
              }
              p = p + 4usize
            }
            while p < len {
              let ach: u8 = src[p]
              if ach == qch { break }
              if ach == 60u8 { return ERR_SYNTAX }
              if ach == 38u8 || ach == 13u8 || ach == 9u8 || ach == 10u8 { av_spec = true }
              p = p + 1usize
            }
            if p >= len { return ERR_SYNTAX }
            let av_len: usize = p - av_start
            p = p + 1usize

            // Expand attribute value into pool (fast direct copy if clean)
            let exp_vo: usize = plen[0usize]
            if !av_spec {
              if pool_append_bytes(pool, plen, src, av_start, av_len) < 0i64 { return ERR_CAPACITY }
            } else {
              let erc: i32 = xml_expand_text(
                src, av_start, av_len, true, 0usize,
                ent_no, ent_nl, ent_vo, ent_vl, n_ent[0usize], ent_budget, pool, plen
              )
              if erc != OK { return erc }
            }
            let exp_vl: usize = plen[0usize] - exp_vo

            // Check if namespace declaration (xmlns or xmlns:pfx)
            if an_len == 5usize && eq5(src, an_off, 120u8, 109u8, 108u8, 110u8, 115u8) {
              // Reject duplicate xmlns on same element
              for ni in ns_mark..n_ns {
                if ns_pl[ni] == 0u32 { return ERR_DUP_ATTR }
              }
              if n_ns >= MAX_NS_BINDINGS { return ERR_CAPACITY }
              ns_po[n_ns] = 0u32; ns_pl[n_ns] = 0u32
              ns_uo[n_ns] = exp_vo as u32; ns_ul[n_ns] = exp_vl as u32
              n_ns = n_ns + 1usize
            } else if an_len > 6usize && eq6(src, an_off, 120u8, 109u8, 108u8, 110u8, 115u8, 58u8) {
              let np_off: usize = an_off + 6usize
              let np_len: usize = an_len - 6usize
              for ki in 0usize..np_len {
                if src[np_off + ki] == 58u8 { return ERR_BAD_QNAME }
              }
              if exp_vl == 0usize { return ERR_UNBOUND_NS }
              for ni in ns_mark..n_ns {
                if bytes_eq(src, np_off, np_len, pool, ns_po[ni] as usize, ns_pl[ni] as usize) {
                  return ERR_DUP_ATTR
                }
              }
              if n_ns >= MAX_NS_BINDINGS { return ERR_CAPACITY }
              let ppo_i: i64 = pool_append_bytes(pool, plen, src, np_off, np_len)
              if ppo_i < 0i64 { return ERR_CAPACITY }
              ns_po[n_ns] = ppo_i as u32; ns_pl[n_ns] = np_len as u32
              ns_uo[n_ns] = exp_vo as u32; ns_ul[n_ns] = exp_vl as u32
              n_ns = n_ns + 1usize
            } else {
              if n_ra >= 64usize { return ERR_CAPACITY }
              ra_no[n_ra] = an_off as u32
              ra_nl[n_ra] = an_len as u32
              ra_vo[n_ra] = exp_vo as u32
              ra_vl[n_ra] = exp_vl as u32
              n_ra = n_ra + 1usize
            }
          }

          // Resolve element namespace
          let mut e_nso: u32 = 0u32
          let mut e_nsl: u32 = 0u32
          let mut e_pxo: u32 = 0u32
          let mut e_pxl: u32 = 0u32
          let mut e_loc_off: usize = tag_off
          let mut e_loc_len: usize = tag_len
          if tag_col != (NONE_U32 as usize) {
            let px_len: usize = tag_col
            e_loc_off = tag_off + tag_col + 1usize
            e_loc_len = tag_len - tag_col - 1usize
            if !ns_lookup_or_xml(src, tag_off, px_len, xml_ns_off, xml_ns_len, ns_po, ns_pl, ns_uo, ns_ul, n_ns, pool, uo_box, ul_box) {
              return ERR_UNBOUND_NS
            }
            e_nso = uo_box[0usize]; e_nsl = ul_box[0usize]
            let px_i: i64 = pool_append_bytes(pool, plen, src, tag_off, px_len)
            if px_i < 0i64 { return ERR_CAPACITY }
            e_pxo = px_i as u32; e_pxl = px_len as u32
          } else {
            // Default namespace lookup (empty prefix)
            let mut di: usize = n_ns
            while di > 0usize {
              di = di - 1usize
              if ns_pl[di] == 0u32 {
                e_nso = ns_uo[di]; e_nsl = ns_ul[di]
                break
              }
            }
          }

          let loc_i: i64 = pool_append_bytes(pool, plen, src, e_loc_off, e_loc_len)
          if loc_i < 0i64 { return ERR_CAPACITY }

          let nid: usize = n_nodes[0usize]
          if nid >= n_kind.len() { return ERR_CAPACITY }
          let attr_base: usize = n_attrs[0usize]
          if attr_base + n_ra > a_own.len() { return ERR_CAPACITY }

          // Resolve attributes and reject duplicate expanded (ns_uri, local_name)
          for ai in 0usize..n_ra {
            let ano: usize = ra_no[ai] as usize
            let anl: usize = ra_nl[ai] as usize
            let qrc2: i32 = split_qname(src, ano, anl, col_box)
            if qrc2 != OK { return qrc2 }
            let acol: usize = col_box[0usize]
            let mut a_uo: u32 = 0u32
            let mut a_ul: u32 = 0u32
            let mut al_off: usize = ano
            let mut al_len: usize = anl
            if acol != (NONE_U32 as usize) {
              al_off = ano + acol + 1usize
              al_len = anl - acol - 1usize
              if !ns_lookup_or_xml(src, ano, acol, xml_ns_off, xml_ns_len, ns_po, ns_pl, ns_uo, ns_ul, n_ns, pool, uo_box, ul_box) {
                return ERR_UNBOUND_NS
              }
              a_uo = uo_box[0usize]; a_ul = ul_box[0usize]
            }
            let al_i: i64 = pool_append_bytes(pool, plen, src, al_off, al_len)
            if al_i < 0i64 { return ERR_CAPACITY }
            let slot: usize = attr_base + ai
            // Check duplicate expanded attr name against earlier attrs on this element
            for prev in attr_base..slot {
              if same_buf_eq(pool, a_uo as usize, a_ul as usize, a_nso[prev] as usize, a_nsl[prev] as usize) && same_buf_eq(pool, al_i as usize, al_len, a_no[prev] as usize, a_nl[prev] as usize) {
                return ERR_DUP_ATTR
              }
            }
            a_own[slot] = nid as u32
            a_no[slot] = al_i as u32; a_nl[slot] = al_len as u32
            a_nso[slot] = a_uo; a_nsl[slot] = a_ul
            a_vo[slot] = ra_vo[ai]; a_vl[slot] = ra_vl[ai]
          }
          n_attrs[0usize] = attr_base + n_ra

          dom_init_node(nid, NK_ELEM, n_kind, n_fc, n_lc, n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, loc_i as u32, e_loc_len as u32, e_nso, e_nsl, e_pxo, e_pxl, attr_base as u32, n_ra as u32)
          dom_append_child(cur_parent, nid as u32, n_par, n_fc, n_lc, n_next, n_prev)
          n_nodes[0usize] = nid + 1usize
          if depth == 0usize { has_root = true }

          if self_close {
            n_ns = ns_mark
          } else {
            stk_node[depth] = nid as u32
            stk_ns_mark[depth] = ns_mark
            stk_raw_off[depth] = tag_off as u32
            stk_raw_len[depth] = tag_len as u32
            depth = depth + 1usize
            cur_parent = nid as u32
          }
        }
      } else {
        // Character data inside element (4-byte SWAR fast path)
        let tstart: usize = p
        let mut t_spec: bool = false
        while p + 4usize <= len {
          let w: u32 = load_le32(src, p)
          if swar_has_zero(w ^ 1010580540u32) || swar_has_zero(w ^ 640034342u32) || swar_has_zero(w ^ 218959117u32) || swar_has_zero(w ^ 1566399837u32) {
            break
          }
          p = p + 4usize
        }
        while p < len {
          let tch: u8 = src[p]
          if tch == 60u8 { break }
          // XML 1.0 sec 2.4: ']]>' is forbidden in character data
          if tch == 93u8 && p + 2usize < len && src[p + 1usize] == 93u8 && src[p + 2usize] == 62u8 {
            return ERR_SYNTAX
          }
          if tch == 38u8 || tch == 13u8 { t_spec = true }
          p = p + 1usize
        }
        let raw_len: usize = p - tstart
        if raw_len > 0usize {
          let toff: usize = plen[0usize]
          if !t_spec {
            if pool_append_bytes(pool, plen, src, tstart, raw_len) < 0i64 { return ERR_CAPACITY }
          } else {
            let erc: i32 = xml_expand_text(
              src, tstart, raw_len, false, 0usize,
              ent_no, ent_nl, ent_vo, ent_vl, n_ent[0usize], ent_budget, pool, plen
            )
            if erc != OK { return erc }
          }
          let trc: i32 = dom_add_text_node(
            cur_parent, toff, plen[0usize] - toff,
            n_kind, n_par, n_fc, n_lc, n_next, n_prev,
            n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, n_nodes
          )
          if trc != OK { return trc }
        }
      }
    }

  if depth != 0usize { return ERR_TAG_MISMATCH }
  if !has_root { return ERR_SYNTAX }
  OK
}

fn xml_parse(
  src: &[u8], len: usize,
  pool: &mut [u8], plen: &mut [usize],
  n_kind: &mut [u8], n_par: &mut [u32], n_fc: &mut [u32], n_lc: &mut [u32],
  n_next: &mut [u32], n_prev: &mut [u32],
  n_no: &mut [u32], n_nl: &mut [u32],
  n_nso: &mut [u32], n_nsl: &mut [u32],
  n_pxo: &mut [u32], n_pxl: &mut [u32],
  n_as: &mut [u32], n_ac: &mut [u32], n_nodes: &mut [usize],
  a_own: &mut [u32], a_no: &mut [u32], a_nl: &mut [u32],
  a_nso: &mut [u32], a_nsl: &mut [u32],
  a_vo: &mut [u32], a_vl: &mut [u32], n_attrs: &mut [usize]
) -> i32
  requires(plen.len() >= 1usize)
  requires(n_nodes.len() >= 1usize)
  requires(n_attrs.len() >= 1usize) {
  region pr {
    let mut ent_no = alloc<u32>(MAX_ENTITIES) in pr
    let mut ent_nl = alloc<u32>(MAX_ENTITIES) in pr
    let mut ent_vo = alloc<u32>(MAX_ENTITIES) in pr
    let mut ent_vl = alloc<u32>(MAX_ENTITIES) in pr
    let mut n_ent = alloc<usize>(1usize) in pr
    let mut ent_budget = alloc<usize>(1usize) in pr
    let mut ns_po = alloc<u32>(MAX_NS_BINDINGS) in pr
    let mut ns_pl = alloc<u32>(MAX_NS_BINDINGS) in pr
    let mut ns_uo = alloc<u32>(MAX_NS_BINDINGS) in pr
    let mut ns_ul = alloc<u32>(MAX_NS_BINDINGS) in pr
    let mut stk_node = alloc<u32>(MAX_XML_DEPTH + 2usize) in pr
    let mut stk_ns_mark = alloc<usize>(MAX_XML_DEPTH + 2usize) in pr
    let mut stk_raw_off = alloc<u32>(MAX_XML_DEPTH + 2usize) in pr
    let mut stk_raw_len = alloc<u32>(MAX_XML_DEPTH + 2usize) in pr
    let mut ra_no = alloc<u32>(64usize) in pr
    let mut ra_nl = alloc<u32>(64usize) in pr
    let mut ra_vo = alloc<u32>(64usize) in pr
    let mut ra_vl = alloc<u32>(64usize) in pr
    let mut col_box = alloc<usize>(1usize) in pr
    let mut uo_box = alloc<u32>(1usize) in pr
    let mut ul_box = alloc<u32>(1usize) in pr
    let mut dt_pos = alloc<usize>(1usize) in pr
    xml_parse_scratch(
      src, len, pool, plen,
      n_kind, n_par, n_fc, n_lc, n_next, n_prev,
      n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, n_nodes,
      a_own, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, n_attrs,
      ent_no, ent_nl, ent_vo, ent_vl, n_ent, ent_budget,
      ns_po, ns_pl, ns_uo, ns_ul,
      stk_node, stk_ns_mark, stk_raw_off, stk_raw_len,
      ra_no, ra_nl, ra_vo, ra_vl, col_box, uo_box, ul_box, dt_pos
    )
  }
}

// ============================================================================
// 5. Canonical Serializer (Clark Notation + Sorted Attrs for ElementTree Parity)
// ============================================================================

fn out_push_byte(out: &mut [u8], olen: &mut [usize], b: u8) -> bool
  requires olen.len() >= 1usize
{
  let c: usize = olen[0usize]
  if c >= out.len() { return false }
  out[c] = b
  olen[0usize] = c + 1usize
  true
}

fn out_push_bytes(out: &mut [u8], olen: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires olen.len() >= 1usize
{
  let c: usize = olen[0usize]
  if c + len > out.len() || off + len > src.len() { return false }
  for i in 0usize..len { out[c + i] = src[off + i] }
  olen[0usize] = c + len
  true
}

fn out_push_str(out: &mut [u8], olen: &mut [usize], s: str) -> bool
  requires olen.len() >= 1usize
{
  let c: usize = olen[0usize]
  let n: usize = s.len()
  if c + n > out.len() { return false }
  for i in 0usize..n { out[c + i] = str_byte(s, i) }
  olen[0usize] = c + n
  true
}

fn out_push_escaped(out: &mut [u8], olen: &mut [usize], src: &[u8], off: usize, len: usize, is_attr: bool) -> bool
  requires olen.len() >= 1usize
{
  if off + len > src.len() { return false }
  for i in 0usize..len {
    let c: u8 = src[off + i]
    if c == 38u8 {
      if !out_push_str(out, olen, "&amp;") { return false }
    } else if c == 60u8 {
      if !out_push_str(out, olen, "&lt;") { return false }
    } else if c == 62u8 {
      if !out_push_str(out, olen, "&gt;") { return false }
    } else if is_attr && c == 34u8 {
      if !out_push_str(out, olen, "&quot;") { return false }
    } else if is_attr && c == 10u8 {
      if !out_push_str(out, olen, "&#10;") { return false }
    } else if is_attr && c == 9u8 {
      if !out_push_str(out, olen, "&#9;") { return false }
    } else {
      if !out_push_byte(out, olen, c) { return false }
    }
  }
  true
}

fn out_push_clark(out: &mut [u8], olen: &mut [usize], pool: &[u8], nso: u32, nsl: u32, no: u32, nl: u32) -> bool
  requires olen.len() >= 1usize
{
  if nsl > 0u32 {
    if !out_push_byte(out, olen, 123u8) { return false }
    if !out_push_bytes(out, olen, pool, nso as usize, nsl as usize) { return false }
    if !out_push_byte(out, olen, 125u8) { return false }
  }
  out_push_bytes(out, olen, pool, no as usize, nl as usize)
}

fn xml_serialize_node(
  nid: u32, depth: usize,
  pool: &[u8],
  n_kind: &[u8], n_fc: &[u32], n_next: &[u32],
  n_no: &[u32], n_nl: &[u32], n_nso: &[u32], n_nsl: &[u32],
  n_as: &[u32], n_ac: &[u32],
  a_no: &[u32], a_nl: &[u32], a_nso: &[u32], a_nsl: &[u32], a_vo: &[u32], a_vl: &[u32],
  out: &mut [u8], olen: &mut [usize]
) -> i32
  requires olen.len() >= 1usize
{
  if depth > MAX_XML_DEPTH + 2usize { return ERR_DEPTH }
  let i: usize = nid as usize
  if i >= n_kind.len() || i >= n_fc.len() || i >= n_no.len() || i >= n_nl.len() ||
     i >= n_nso.len() || i >= n_nsl.len() || i >= n_as.len() || i >= n_ac.len() { return ERR_CAPACITY }
  let k: u8 = n_kind[i]
  let no_i: u32 = n_no[i]
  let nl_i: u32 = n_nl[i]
  let nso_i: u32 = n_nso[i]
  let nsl_i: u32 = n_nsl[i]
  let fc_i: u32 = n_fc[i]
  if k == NK_DOC {
    let mut ch: u32 = fc_i
    while ch != NONE_U32 {
      let chi: usize = ch as usize
      if chi >= n_next.len() { return ERR_CAPACITY }
      let rc: i32 = xml_serialize_node(
        ch, depth + 1usize, pool, n_kind, n_fc, n_next, n_no, n_nl, n_nso, n_nsl,
        n_as, n_ac, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, out, olen
      )
      if rc != OK { return rc }
      ch = n_next[chi]
    }
    return OK
  }
  if k == NK_TEXT {
    if !out_push_escaped(out, olen, pool, no_i as usize, nl_i as usize, false) { return ERR_CAPACITY }
    return OK
  }
  // Element in canonical Clark notation: <{uri}local attr="val">...</{uri}local>
  if !out_push_byte(out, olen, 60u8) { return ERR_CAPACITY }
  if !out_push_clark(out, olen, pool, nso_i, nsl_i, no_i, nl_i) { return ERR_CAPACITY }

  // Sort attributes by (ns_uri, local_name)
  let ac: usize = n_ac[i] as usize
  let abase: usize = n_as[i] as usize
  if ac > 0usize {
    region sr {
      let mut ord = alloc<usize>(ac) in sr
      for j in 0usize..ac { ord[j] = abase + j }
      // Insertion sort
      for j in 1usize..ac {
        let key: usize = ord[j]
        let mut m: usize = j
        while m > 0usize {
          let mm1: usize = m - 1usize
          if mm1 >= ac || m >= ac { break }
          let prev: usize = ord[mm1]
          if prev >= a_nso.len() || prev >= a_nsl.len() || prev >= a_no.len() || prev >= a_nl.len() ||
             key >= a_nso.len() || key >= a_nsl.len() || key >= a_no.len() || key >= a_nl.len() { break }
          let c1: i32 = bytes_cmp(pool, a_nso[prev] as usize, a_nsl[prev] as usize, pool, a_nso[key] as usize, a_nsl[key] as usize)
          let c2: i32 = if c1 != 0i32 { c1 } else { bytes_cmp(pool, a_no[prev] as usize, a_nl[prev] as usize, pool, a_no[key] as usize, a_nl[key] as usize) }
          if c2 > 0i32 {
            ord[m] = prev
            m = mm1
          } else {
            break
          }
        }
        if m < ac { ord[m] = key }
      }
      for j in 0usize..ac {
        let ai: usize = ord[j]
        if ai >= a_nso.len() || ai >= a_nsl.len() || ai >= a_no.len() || ai >= a_nl.len() || ai >= a_vo.len() || ai >= a_vl.len() { return ERR_CAPACITY }
        if !out_push_byte(out, olen, 32u8) { return ERR_CAPACITY }
        if !out_push_clark(out, olen, pool, a_nso[ai], a_nsl[ai], a_no[ai], a_nl[ai]) { return ERR_CAPACITY }
        if !out_push_str(out, olen, "=\"") { return ERR_CAPACITY }
        if !out_push_escaped(out, olen, pool, a_vo[ai] as usize, a_vl[ai] as usize, true) { return ERR_CAPACITY }
        if !out_push_byte(out, olen, 34u8) { return ERR_CAPACITY }
      }
    }
  }
  if !out_push_byte(out, olen, 62u8) { return ERR_CAPACITY }
  let mut ch: u32 = fc_i
  while ch != NONE_U32 {
    let chi: usize = ch as usize
    if chi >= n_next.len() { return ERR_CAPACITY }
    let rc: i32 = xml_serialize_node(
      ch, depth + 1usize, pool, n_kind, n_fc, n_next, n_no, n_nl, n_nso, n_nsl,
      n_as, n_ac, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, out, olen
    )
    if rc != OK { return rc }
    ch = n_next[chi]
  }
  if !out_push_str(out, olen, "</") { return ERR_CAPACITY }
  if !out_push_clark(out, olen, pool, nso_i, nsl_i, no_i, nl_i) { return ERR_CAPACITY }
  if !out_push_byte(out, olen, 62u8) { return ERR_CAPACITY }
  OK
}

// ============================================================================
// 6. XPath 1.0 Lexer & Recursive-Descent Parser
// ============================================================================

fn xp_is_ws(c: u8) -> bool {
  is_xml_ws(c)
}

fn xp_is_digit(c: u8) -> bool {
  c >= 48u8 && c <= 57u8
}

fn xp_is_name_start(c: u8) -> bool {
  c != 58u8 && is_name_start_ascii(c)
}

fn xp_is_name_char(c: u8) -> bool {
  is_name_char_ascii(c)
}

fn xp_parse_f64(buf: &[u8], off: usize, len: usize, out_ok: &mut [bool]) -> f64
  requires out_ok.len() >= 1usize
{
  out_ok[0usize] = false
  if len == 0usize || off + len > buf.len() { return 0.0f64 }
  let mut p: usize = off
  let end: usize = off + len
  while p < end && p < buf.len() {
    if !xp_is_ws(buf[p]) { break }
    p = p + 1usize
  }
  if p >= end || p >= buf.len() { return 0.0f64 }
  let mut neg: bool = false
  let sc: u8 = buf[p]
  if sc == 45u8 { neg = true; p = p + 1usize }
  else if sc == 43u8 { p = p + 1usize }
  if p >= end || p >= buf.len() { return 0.0f64 }
  let mut iv: u64 = 0u64
  let mut digits: usize = 0usize
  let mut use_f: bool = false
  let mut val: f64 = 0.0f64
  while p < end && p < buf.len() {
    let ch: u8 = buf[p]
    if !xp_is_digit(ch) { break }
    let d: u64 = (ch - 48u8) as u64
    if !use_f && digits < 15usize {
      iv = iv * 10u64 + d
    } else {
      if !use_f { val = iv as f64; use_f = true }
      val = val * 10.0f64 + (d as f64)
    }
    digits = digits + 1usize
    p = p + 1usize
  }
  if p < end && p < buf.len() {
    if buf[p] == 46u8 {
      if !use_f { val = iv as f64; use_f = true }
      p = p + 1usize
      let mut scale: f64 = 0.1f64
      while p < end && p < buf.len() {
        let ch: u8 = buf[p]
        if !xp_is_digit(ch) { break }
        val = val + ((ch - 48u8) as f64) * scale
        scale = scale * 0.1f64
        digits = digits + 1usize
        p = p + 1usize
      }
    }
  }
  while p < end && p < buf.len() {
    if !xp_is_ws(buf[p]) { break }
    p = p + 1usize
  }
  if digits == 0usize || p != end { return 0.0f64 }
  out_ok[0usize] = true
  let out_v: f64 = if use_f { val } else { iv as f64 }
  if neg { 0.0f64 - out_v } else { out_v }
}

fn xp_lex(
  src: &[u8], len: usize,
  tk_kind: &mut [u8], tk_off: &mut [u32], tk_len: &mut [u32], n_toks: &mut [usize]
) -> i32
  requires n_toks.len() >= 1usize
{
  if len > src.len() { return ERR_CAPACITY }
  let mut p: usize = 0usize
  let mut nt: usize = 0usize
  while p < len && p < src.len() {
    while p < len && p < src.len() {
      if !xp_is_ws(src[p]) { break }
      p = p + 1usize
    }
    if p >= len || p >= src.len() { break }
    if nt + 1usize >= tk_kind.len() || nt + 1usize >= tk_off.len() || nt + 1usize >= tk_len.len() { return ERR_CAPACITY }
    let c: u8 = src[p]
    let p1: usize = p + 1usize
    let has_next: bool = p1 < len && p1 < src.len()
    let next_c: u8 = if has_next { src[p1] } else { 0u8 }
    let mut ek: u8 = 0u8
    let mut es: usize = p
    let mut el: usize = 1usize
    let mut ep: usize = p1
    if c == 47u8 {
      if has_next && next_c == 47u8 { ek = XT_DSLASH; el = 2usize; ep = p + 2usize }
      else { ek = XT_SLASH }
    } else if c == 124u8 { ek = XT_PIPE
    } else if c == 64u8 { ek = XT_AT
    } else if c == 42u8 { ek = XT_STAR
    } else if c == 46u8 {
      if has_next && next_c == 46u8 { ek = XT_DDOT; el = 2usize; ep = p + 2usize }
      else if has_next && xp_is_digit(next_c) {
        let s: usize = p; p = p1
        while p < len && p < src.len() {
          if !xp_is_digit(src[p]) { break }
          p = p + 1usize
        }
        ek = XT_NUM; es = s; el = p - s; ep = p
      } else { ek = XT_DOT }
    } else if c == 91u8 { ek = XT_LBRACK
    } else if c == 93u8 { ek = XT_RBRACK
    } else if c == 40u8 { ek = XT_LPAREN
    } else if c == 41u8 { ek = XT_RPAREN
    } else if c == 44u8 { ek = XT_COMMA
    } else if c == 58u8 {
      if has_next && next_c == 58u8 { ek = XT_DCOLON; el = 2usize; ep = p + 2usize }
      else { return ERR_XPATH_SYNTAX }
    } else if c == 61u8 { ek = XT_EQ
    } else if c == 33u8 {
      if has_next && next_c == 61u8 { ek = XT_NE; el = 2usize; ep = p + 2usize }
      else { return ERR_XPATH_SYNTAX }
    } else if c == 60u8 {
      if has_next && next_c == 61u8 { ek = XT_LE; el = 2usize; ep = p + 2usize }
      else { ek = XT_LT }
    } else if c == 62u8 {
      if has_next && next_c == 61u8 { ek = XT_GE; el = 2usize; ep = p + 2usize }
      else { ek = XT_GT }
    } else if c == 43u8 { ek = XT_PLUS
    } else if c == 45u8 { ek = XT_MINUS
    } else if c == 34u8 || c == 39u8 {
      let q: u8 = c; p = p1
      let s: usize = p
      while p < len && p < src.len() {
        if src[p] == q { break }
        p = p + 1usize
      }
      if p >= len { return ERR_XPATH_SYNTAX }
      ek = XT_STR; es = s; el = p - s; ep = p + 1usize
    } else if xp_is_digit(c) {
      let s: usize = p
      while p < len && p < src.len() {
        if !xp_is_digit(src[p]) { break }
        p = p + 1usize
      }
      if p < len && p < src.len() {
        if src[p] == 46u8 {
          p = p + 1usize
          while p < len && p < src.len() {
            if !xp_is_digit(src[p]) { break }
            p = p + 1usize
          }
        }
      }
      ek = XT_NUM; es = s; el = p - s; ep = p
    } else if xp_is_name_start(c) {
      let s: usize = p
      p = p1
      while p < len && p < src.len() {
        let nc: u8 = src[p]
        if !xp_is_name_char(nc) { break }
        // Stop before "::" axis separator!
        if nc == 58u8 {
          let np1: usize = p + 1usize
          if np1 < len && np1 < src.len() {
            if src[np1] == 58u8 { break }
          }
        }
        p = p + 1usize
      }
      ek = XT_IDENT; es = s; el = p - s; ep = p
    } else {
      return ERR_XPATH_SYNTAX
    }
    tk_kind[nt] = ek; tk_off[nt] = es as u32; tk_len[nt] = el as u32; nt = nt + 1usize; p = ep
  }
  if nt >= tk_kind.len() || nt >= tk_off.len() || nt >= tk_len.len() { return ERR_CAPACITY }
  tk_kind[nt] = XT_EOF; tk_off[nt] = len as u32; tk_len[nt] = 0u32
  n_toks[0usize] = nt
  OK
}

// XPath AST representation (flat arrays):
// xa_kind[i]: u8 (XA_*)
// xa_a[i], xa_b[i], xa_c[i], xa_d[i]: u32
//   XA_UNION/OR/AND/ADD/SUB/MUL/DIV/MOD: a=lhs, b=rhs
//   XA_CMP: a=lhs, b=rhs, c=op (XC_*)
//   XA_NEG: a=expr
//   XA_NUM: a=tk_off, b=tk_len (parsed f64 in xa_f[i])
//   XA_STR: a=tk_off, b=tk_len
//   XA_CALL: a=func_id (XF_*), b=arg_start (in xa_list), c=arg_count
//   XA_PATH: a=is_abs (0/1), b=step_start (in xa_list), c=step_count
//   XA_STEP: a=axis (AX_*), b=nt_kind (NT_*), c=name_off, d=name_len;
//            xa_e[i]=pred_start (in xa_list), xa_f_cnt[i]=pred_count

fn xp_alloc_node(
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  k: u8, a: u32, b: u32, c: u32, d: u32
) -> i64
  requires n_ast.len() >= 1usize
{
  let id: usize = n_ast[0usize]
  if id >= xa_kind.len() || id >= xa_a.len() || id >= xa_b.len() || id >= xa_c.len() || id >= xa_d.len() ||
     id >= xa_e.len() || id >= xa_fc.len() || id >= xa_f64.len() { return -1i64 }
  xa_kind[id] = k; xa_a[id] = a; xa_b[id] = b; xa_c[id] = c; xa_d[id] = d
  xa_e[id] = 0u32; xa_fc[id] = 0u32; xa_f64[id] = 0.0f64
  n_ast[0usize] = id + 1usize
  id as i64
}

fn xp_tk_is_word(src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], ti: usize, w: str) -> bool {
  if tk_kind[ti] != XT_IDENT { return false }
  slice_eq_str(src, tk_off[ti] as usize, tk_len[ti] as usize, w)
}

fn xp_axis_id(src: &[u8], off: usize, len: usize) -> u32 {
  if slice_eq_str(src, off, len, "child") { return AX_CHILD }
  if slice_eq_str(src, off, len, "attribute") { return AX_ATTRIBUTE }
  if slice_eq_str(src, off, len, "descendant") { return AX_DESCENDANT }
  if slice_eq_str(src, off, len, "descendant-or-self") { return AX_DESC_OR_SELF }
  if slice_eq_str(src, off, len, "parent") { return AX_PARENT }
  if slice_eq_str(src, off, len, "self") { return AX_SELF }
  if slice_eq_str(src, off, len, "following-sibling") { return AX_FOLLOWING_SIB }
  if slice_eq_str(src, off, len, "preceding-sibling") { return AX_PRECEDING_SIB }
  if slice_eq_str(src, off, len, "ancestor") { return AX_ANCESTOR }
  0u32
}

fn xp_func_id(src: &[u8], off: usize, len: usize) -> u32 {
  if slice_eq_str(src, off, len, "contains") { return XF_CONTAINS }
  if slice_eq_str(src, off, len, "starts-with") { return XF_STARTS_WITH }
  if slice_eq_str(src, off, len, "count") { return XF_COUNT }
  if slice_eq_str(src, off, len, "sum") { return XF_SUM }
  if slice_eq_str(src, off, len, "string-length") { return XF_STRING_LEN }
  if slice_eq_str(src, off, len, "not") { return XF_NOT }
  if slice_eq_str(src, off, len, "position") { return XF_POSITION }
  if slice_eq_str(src, off, len, "last") { return XF_LAST }
  if slice_eq_str(src, off, len, "string") { return XF_STRING }
  if slice_eq_str(src, off, len, "number") { return XF_NUMBER }
  if slice_eq_str(src, off, len, "boolean") { return XF_BOOLEAN }
  if slice_eq_str(src, off, len, "local-name") { return XF_LOCAL_NAME }
  if slice_eq_str(src, off, len, "name") { return XF_NAME }
  0u32
}

fn xp_parse_step(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  let mut ti: usize = pos[0usize]
  if ti >= tk_kind.len() { return ERR_XPATH_SYNTAX }
  let mut axis: u32 = AX_CHILD
  let mut nt: u32 = NT_NAME
  let mut noff: u32 = 0u32
  let mut nlen: u32 = 0u32

  let tk0: u8 = tk_kind[ti]
  if tk0 == XT_DOT {
    axis = AX_SELF; nt = NT_NODE; ti = ti + 1usize
  } else if tk0 == XT_DDOT {
    axis = AX_PARENT; nt = NT_NODE; ti = ti + 1usize
  } else {
    if tk0 == XT_AT {
      axis = AX_ATTRIBUTE
      ti = ti + 1usize
    } else if tk0 == XT_IDENT && ti + 1usize < tk_kind.len() && tk_kind[ti + 1usize] == XT_DCOLON {
      if ti >= tk_off.len() || ti >= tk_len.len() { return ERR_XPATH_SYNTAX }
      axis = xp_axis_id(src, tk_off[ti] as usize, tk_len[ti] as usize)
      if axis == 0u32 { return ERR_XPATH_AXIS }
      ti = ti + 2usize
    }
    if ti >= tk_kind.len() { return ERR_XPATH_SYNTAX }
    let tkn: u8 = tk_kind[ti]
    if tkn == XT_STAR {
      nt = NT_WILD; ti = ti + 1usize
    } else if tkn == XT_IDENT && ti + 1usize < tk_kind.len() && tk_kind[ti + 1usize] == XT_LPAREN {
      if ti >= tk_off.len() || ti >= tk_len.len() { return ERR_XPATH_SYNTAX }
      let to: usize = tk_off[ti] as usize
      let tl: usize = tk_len[ti] as usize
      if slice_eq_str(src, to, tl, "text") {
        nt = NT_TEXT
      } else if slice_eq_str(src, to, tl, "node") {
        nt = NT_NODE
      } else {
        return ERR_XPATH_SYNTAX
      }
      if ti + 2usize >= tk_kind.len() || tk_kind[ti + 2usize] != XT_RPAREN { return ERR_XPATH_SYNTAX }
      ti = ti + 3usize
    } else if tkn == XT_IDENT {
      if ti >= tk_off.len() || ti >= tk_len.len() { return ERR_XPATH_SYNTAX }
      nt = NT_NAME; noff = tk_off[ti]; nlen = tk_len[ti]; ti = ti + 1usize
    } else {
      return ERR_XPATH_SYNTAX
    }
  }
  pos[0usize] = ti

  let sid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_STEP, axis, nt, noff, nlen)
  if sid_i < 0i64 { return ERR_CAPACITY }
  let sid: usize = sid_i as usize

  // Parse zero or more predicates [expr]
  region pr {
    let mut preds = alloc<u32>(32usize) in pr
    let mut np: usize = 0usize
    let mut pid_box = alloc<u32>(1usize) in pr
    while pos[0usize] < tk_kind.len() {
      let pi: usize = pos[0usize]
      if tk_kind[pi] != XT_LBRACK { break }
      pos[0usize] = pi + 1usize
      let rc: i32 = xp_parse_bin(
        1i32,
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, pid_box
      )
      if rc != OK { return rc }
      let pe: usize = pos[0usize]
      if pe >= tk_kind.len() || tk_kind[pe] != XT_RBRACK { return ERR_XPATH_SYNTAX }
      pos[0usize] = pe + 1usize
      if np >= 32usize { return ERR_CAPACITY }
      preds[np] = pid_box[0usize]
      np = np + 1usize
    }
    if np > 0usize {
      let lstart: usize = n_list[0usize]
      if lstart + np > xa_list.len() { return ERR_CAPACITY }
      for k in 0usize..np {
        if k < 32usize { xa_list[lstart + k] = preds[k] }
      }
      n_list[0usize] = lstart + np
      if sid >= xa_e.len() || sid >= xa_fc.len() { return ERR_CAPACITY }
      xa_e[sid] = lstart as u32
      xa_fc[sid] = np as u32
    }
  }
  out_id[0usize] = sid as u32
  OK
}

fn xp_parse_path(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  region sr {
    let mut steps = alloc<u32>(64usize) in sr
    let mut ns: usize = 0usize
    let mut sid_box = alloc<u32>(1usize) in sr
    let mut is_abs: u32 = 0u32

    if tk_kind[pos[0usize]] == XT_SLASH {
      is_abs = 1u32
      pos[0usize] = pos[0usize] + 1usize
      // Standalone "/" is valid (root doc)
      let nk: u8 = tk_kind[pos[0usize]]
      if nk == XT_IDENT || nk == XT_STAR || nk == XT_AT || nk == XT_DOT || nk == XT_DDOT {
        let rc: i32 = xp_parse_step(
          src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
          xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
          xa_list, n_list, sid_box
        )
        if rc != OK { return rc }
        steps[ns] = sid_box[0usize]; ns = ns + 1usize
      }
    } else if tk_kind[pos[0usize]] == XT_DSLASH {
      is_abs = 1u32
      pos[0usize] = pos[0usize] + 1usize
      let dsi: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_STEP, AX_DESC_OR_SELF, NT_NODE, 0u32, 0u32)
      if dsi < 0i64 { return ERR_CAPACITY }
      steps[ns] = dsi as u32; ns = ns + 1usize
      let rc: i32 = xp_parse_step(
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, sid_box
      )
      if rc != OK { return rc }
      steps[ns] = sid_box[0usize]; ns = ns + 1usize
    } else {
      let rc: i32 = xp_parse_step(
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, sid_box
      )
      if rc != OK { return rc }
      steps[ns] = sid_box[0usize]; ns = ns + 1usize
    }

    while tk_kind[pos[0usize]] == XT_SLASH || tk_kind[pos[0usize]] == XT_DSLASH {
      let is_ds: bool = tk_kind[pos[0usize]] == XT_DSLASH
      pos[0usize] = pos[0usize] + 1usize
      if is_ds {
        if ns >= 64usize { return ERR_CAPACITY }
        let dsi: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_STEP, AX_DESC_OR_SELF, NT_NODE, 0u32, 0u32)
        if dsi < 0i64 { return ERR_CAPACITY }
        steps[ns] = dsi as u32; ns = ns + 1usize
      }
      if ns >= 64usize { return ERR_CAPACITY }
      let rc: i32 = xp_parse_step(
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, sid_box
      )
      if rc != OK { return rc }
      steps[ns] = sid_box[0usize]; ns = ns + 1usize
    }

    let lstart: usize = n_list[0usize]
    if lstart + ns > xa_list.len() { return ERR_CAPACITY }
    for k in 0usize..ns { xa_list[lstart + k] = steps[k] }
    n_list[0usize] = lstart + ns
    let pid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_PATH, is_abs, lstart as u32, ns as u32, 0u32)
    if pid_i < 0i64 { return ERR_CAPACITY }
    out_id[0usize] = pid_i as u32
    OK
  }
}

fn xp_parse_primary(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  let ti: usize = pos[0usize]
  if ti >= tk_kind.len() || ti >= tk_off.len() || ti >= tk_len.len() { return ERR_XPATH_SYNTAX }
  let k: u8 = tk_kind[ti]
  let to: u32 = tk_off[ti]
  let tl: u32 = tk_len[ti]
  if k == XT_LPAREN {
    pos[0usize] = ti + 1usize
    let rc: i32 = xp_parse_bin(
        1i32,
      src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
      xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
      xa_list, n_list, out_id
    )
    if rc != OK { return rc }
    let pe: usize = pos[0usize]
    if pe >= tk_kind.len() || tk_kind[pe] != XT_RPAREN { return ERR_XPATH_SYNTAX }
    pos[0usize] = pe + 1usize
    return OK
  }
  if k == XT_STR {
    let id_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_STR, to, tl, 0u32, 0u32)
    if id_i < 0i64 { return ERR_CAPACITY }
    pos[0usize] = ti + 1usize
    out_id[0usize] = id_i as u32
    return OK
  }
  if k == XT_NUM {
    region nr {
      let mut okb = alloc<bool>(1usize) in nr
      let fv: f64 = xp_parse_f64(src, to as usize, tl as usize, okb)
      if !okb[0usize] { return ERR_XPATH_SYNTAX }
      let id_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_NUM, to, tl, 0u32, 0u32)
      if id_i < 0i64 { return ERR_CAPACITY }
      let id_u: usize = id_i as usize
      if id_u >= xa_f64.len() { return ERR_CAPACITY }
      xa_f64[id_u] = fv
      pos[0usize] = ti + 1usize
      out_id[0usize] = id_i as u32
      return OK
    }
  }
  // Function call: ident '(' args ')' (except node-type tests text()/node() which are path steps)
  if k == XT_IDENT && ti + 1usize < tk_kind.len() && tk_kind[ti + 1usize] == XT_LPAREN {
    let is_nt: bool = slice_eq_str(src, to as usize, tl as usize, "text") || slice_eq_str(src, to as usize, tl as usize, "node")
    if !is_nt {
      let fid: u32 = xp_func_id(src, to as usize, tl as usize)
      if fid == 0u32 { return ERR_XPATH_FUNC }
      pos[0usize] = ti + 2usize
      region ar {
        let mut args = alloc<u32>(8usize) in ar
        let mut na: usize = 0usize
        let mut abox = alloc<u32>(1usize) in ar
        if tk_kind[pos[0usize]] != XT_RPAREN {
          while true {
            let rc: i32 = xp_parse_bin(
        1i32,
              src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
              xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
              xa_list, n_list, abox
            )
            if rc != OK { return rc }
            if na >= 8usize { return ERR_XPATH_ARITY }
            args[na] = abox[0usize]; na = na + 1usize
            if tk_kind[pos[0usize]] == XT_COMMA {
              pos[0usize] = pos[0usize] + 1usize
            } else {
              break
            }
          }
        }
        if tk_kind[pos[0usize]] != XT_RPAREN { return ERR_XPATH_SYNTAX }
        pos[0usize] = pos[0usize] + 1usize
        // Validate function arity
        if (fid == XF_CONTAINS || fid == XF_STARTS_WITH) && na != 2usize { return ERR_XPATH_ARITY }
        if (fid == XF_COUNT || fid == XF_SUM || fid == XF_NOT || fid == XF_BOOLEAN) && na != 1usize { return ERR_XPATH_ARITY }
        if (fid == XF_POSITION || fid == XF_LAST) && na != 0usize { return ERR_XPATH_ARITY }
        if (fid == XF_STRING_LEN || fid == XF_STRING || fid == XF_NUMBER || fid == XF_LOCAL_NAME || fid == XF_NAME) && na > 1usize { return ERR_XPATH_ARITY }
        let lstart: usize = n_list[0usize]
        if lstart + na > xa_list.len() { return ERR_CAPACITY }
        for j in 0usize..na { xa_list[lstart + j] = args[j] }
        n_list[0usize] = lstart + na
        let cid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_CALL, fid, lstart as u32, na as u32, 0u32)
        if cid_i < 0i64 { return ERR_CAPACITY }
        out_id[0usize] = cid_i as u32
        return OK
      }
    }
  }
  xp_parse_path(
    src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
    xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
    xa_list, n_list, out_id
  )
}

fn xp_parse_union(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  let rc1: i32 = xp_parse_primary(
    src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
    xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
    xa_list, n_list, out_id
  )
  if rc1 != OK { return rc1 }
  region ur {
    let mut rbox = alloc<u32>(1usize) in ur
    while tk_kind[pos[0usize]] == XT_PIPE {
      pos[0usize] = pos[0usize] + 1usize
      let rc2: i32 = xp_parse_primary(
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, rbox
      )
      if rc2 != OK { return rc2 }
      let uid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_UNION, out_id[0usize], rbox[0usize], 0u32, 0u32)
      if uid_i < 0i64 { return ERR_CAPACITY }
      out_id[0usize] = uid_i as u32
    }
    OK
  }
}

fn xp_parse_unary(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  if tk_kind[pos[0usize]] == XT_MINUS {
    pos[0usize] = pos[0usize] + 1usize
    let rc: i32 = xp_parse_unary(
      src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
      xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
      xa_list, n_list, out_id
    )
    if rc != OK { return rc }
    let nid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, XA_NEG, out_id[0usize], 0u32, 0u32, 0u32)
    if nid_i < 0i64 { return ERR_CAPACITY }
    out_id[0usize] = nid_i as u32
    return OK
  }
  xp_parse_union(
    src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
    xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
    xa_list, n_list, out_id
  )
}

fn xp_bin_info(
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], ti: usize,
  out_prec: &mut [i32], out_kind: &mut [u8], out_cop: &mut [u32]
) -> bool
  requires out_prec.len() >= 1usize && out_kind.len() >= 1usize && out_cop.len() >= 1usize
{
  let k: u8 = tk_kind[ti]
  out_cop[0usize] = 0u32
  if k == XT_STAR { out_prec[0usize] = 6i32; out_kind[0usize] = XA_MUL; return true }
  if xp_tk_is_word(src, tk_kind, tk_off, tk_len, ti, "div") { out_prec[0usize] = 6i32; out_kind[0usize] = XA_DIV; return true }
  if xp_tk_is_word(src, tk_kind, tk_off, tk_len, ti, "mod") { out_prec[0usize] = 6i32; out_kind[0usize] = XA_MOD; return true }
  if k == XT_PLUS { out_prec[0usize] = 5i32; out_kind[0usize] = XA_ADD; return true }
  if k == XT_MINUS { out_prec[0usize] = 5i32; out_kind[0usize] = XA_SUB; return true }
  if k == XT_LT { out_prec[0usize] = 4i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_LT; return true }
  if k == XT_LE { out_prec[0usize] = 4i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_LE; return true }
  if k == XT_GT { out_prec[0usize] = 4i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_GT; return true }
  if k == XT_GE { out_prec[0usize] = 4i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_GE; return true }
  if k == XT_EQ { out_prec[0usize] = 3i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_EQ; return true }
  if k == XT_NE { out_prec[0usize] = 3i32; out_kind[0usize] = XA_CMP; out_cop[0usize] = XC_NE; return true }
  if xp_tk_is_word(src, tk_kind, tk_off, tk_len, ti, "and") { out_prec[0usize] = 2i32; out_kind[0usize] = XA_AND; return true }
  if xp_tk_is_word(src, tk_kind, tk_off, tk_len, ti, "or") { out_prec[0usize] = 1i32; out_kind[0usize] = XA_OR; return true }
  false
}

fn xp_parse_bin(
  min_prec: i32,
  src: &[u8], tk_kind: &[u8], tk_off: &[u32], tk_len: &[u32], pos: &mut [usize], depth: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_id: &mut [u32]
) -> i32
  requires pos.len() >= 1usize && n_ast.len() >= 1usize && n_list.len() >= 1usize && out_id.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  let rc1: i32 = xp_parse_unary(
    src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
    xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
    xa_list, n_list, out_id
  )
  if rc1 != OK { return rc1 }
  region br {
    let mut rbox = alloc<u32>(1usize) in br
    let mut pbox = alloc<i32>(1usize) in br
    let mut kbox = alloc<u8>(1usize) in br
    let mut cbox = alloc<u32>(1usize) in br
    while true {
      let ti: usize = pos[0usize]
      if !xp_bin_info(src, tk_kind, tk_off, tk_len, ti, pbox, kbox, cbox) { break }
      let prec: i32 = pbox[0usize]
      if prec < min_prec { break }
      let opk: u8 = kbox[0usize]
      let cop: u32 = cbox[0usize]
      pos[0usize] = ti + 1usize
      let rc2: i32 = xp_parse_bin(
        prec + 1i32,
        src, tk_kind, tk_off, tk_len, pos, depth + 1usize,
        xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
        xa_list, n_list, rbox
      )
      if rc2 != OK { return rc2 }
      let bid_i: i64 = xp_alloc_node(xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, opk, out_id[0usize], rbox[0usize], cop, 0u32)
      if bid_i < 0i64 { return ERR_CAPACITY }
      out_id[0usize] = bid_i as u32
    }
    OK
  }
}

fn xp_compile(
  src: &[u8], len: usize,
  xa_kind: &mut [u8], xa_a: &mut [u32], xa_b: &mut [u32], xa_c: &mut [u32], xa_d: &mut [u32],
  xa_e: &mut [u32], xa_fc: &mut [u32], xa_f64: &mut [f64], n_ast: &mut [usize],
  xa_list: &mut [u32], n_list: &mut [usize], out_root: &mut [u32]
) -> i32
  requires n_ast.len() >= 1usize && n_list.len() >= 1usize && out_root.len() >= 1usize
{
  region cr {
    let mut tk_kind = alloc<u8>(MAX_XPATH_TOKS) in cr
    let mut tk_off = alloc<u32>(MAX_XPATH_TOKS) in cr
    let mut tk_len = alloc<u32>(MAX_XPATH_TOKS) in cr
    let mut n_toks = alloc<usize>(1usize) in cr
    let lrc: i32 = xp_lex(src, len, tk_kind, tk_off, tk_len, n_toks)
    if lrc != OK { return lrc }
    if n_toks[0usize] == 0usize { return ERR_XPATH_SYNTAX }
    let mut pos = alloc<usize>(1usize) in cr
    pos[0usize] = 0usize
    n_ast[0usize] = 0usize
    n_list[0usize] = 0usize
    let prc: i32 = xp_parse_bin(
        1i32,
      src, tk_kind, tk_off, tk_len, pos, 0usize,
      xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast,
      xa_list, n_list, out_root
    )
    if prc != OK { return prc }
    if tk_kind[pos[0usize]] != XT_EOF { return ERR_XPATH_SYNTAX }
    OK
  }
}

// ============================================================================
// 7. XPath 1.0 Evaluator
// ============================================================================

fn xp_node_order_key(item: u32, a_own: &[u32]) -> u64 {
  if (item & ATTR_NODE_BIT) != 0u32 {
    let ai: usize = (item & 2147483647u32) as usize
    let own: u64 = a_own[ai] as u64
    return (own << 33u64) | 4294967296u64 | (ai as u64)
  }
  (item as u64) << 33u64
}

fn xp_sort_dedup(buf: &mut [u32], start: usize, len: usize, a_own: &[u32]) -> usize {
  if len <= 1usize || start + len > buf.len() { return len }
  // Insertion sort (fast on nearly-sorted document-order node sets)
  for i in 1usize..len {
    let si: usize = start + i
    if si >= buf.len() { break }
    let v: u32 = buf[si]
    let kv: u64 = xp_node_order_key(v, a_own)
    let mut j: usize = i
    while j > 0usize {
      let sp: usize = start + j - 1usize
      let sj: usize = start + j
      if sp >= buf.len() || sj >= buf.len() { break }
      let pv: u32 = buf[sp]
      if xp_node_order_key(pv, a_own) > kv {
        buf[sj] = pv
        j = j - 1usize
      } else {
        break
      }
    }
    let sjf: usize = start + j
    if sjf < buf.len() { buf[sjf] = v }
  }
  // Deduplicate in-place
  let mut w: usize = 1usize
  for i in 1usize..len {
    let si: usize = start + i
    let swm1: usize = start + w - 1usize
    let sw: usize = start + w
    if si >= buf.len() || swm1 >= buf.len() || sw >= buf.len() { break }
    let vi: u32 = buf[si]
    if vi != buf[swm1] {
      buf[sw] = vi
      w = w + 1usize
    }
  }
  w
}

fn xp_collect_text(
  nid: u32, depth: usize,
  pool: &[u8], n_kind: &[u8], n_fc: &[u32], n_next: &[u32], n_no: &[u32], n_nl: &[u32],
  xpool: &mut [u8], xplen: &mut [usize]
) -> bool
  requires xplen.len() >= 1usize
{
  if depth > MAX_XML_DEPTH + 2usize { return false }
  let i: usize = nid as usize
  if n_kind[i] == NK_TEXT {
    return pool_append_bytes(xpool, xplen, pool, n_no[i] as usize, n_nl[i] as usize) >= 0i64
  }
  let mut ch: u32 = n_fc[i]
  while ch != NONE_U32 {
    if !xp_collect_text(ch, depth + 1usize, pool, n_kind, n_fc, n_next, n_no, n_nl, xpool, xplen) { return false }
    ch = n_next[ch as usize]
  }
  true
}

fn xp_node_text_direct(
  item: u32,
  n_kind: &[u8], n_fc: &[u32], n_next: &[u32], n_no: &[u32], n_nl: &[u32],
  a_vo: &[u32], a_vl: &[u32],
  out_off: &mut [usize], out_len: &mut [usize]
) -> bool
  requires out_off.len() >= 1usize && out_len.len() >= 1usize
{
  if (item & ATTR_NODE_BIT) != 0u32 {
    let ai: usize = (item & 2147483647u32) as usize
    if ai >= a_vo.len() || ai >= a_vl.len() { return false }
    out_off[0usize] = a_vo[ai] as usize
    out_len[0usize] = a_vl[ai] as usize
    return true
  }
  let ni: usize = item as usize
  if ni >= n_kind.len() || ni >= n_no.len() || ni >= n_nl.len() || ni >= n_fc.len() { return false }
  let k: u8 = n_kind[ni]
  if k == NK_TEXT {
    out_off[0usize] = n_no[ni] as usize
    out_len[0usize] = n_nl[ni] as usize
    return true
  }
  let fc: u32 = n_fc[ni]
  if fc != NONE_U32 {
    let fi: usize = fc as usize
    if fi >= n_kind.len() || fi >= n_next.len() || fi >= n_no.len() || fi >= n_nl.len() { return false }
    if n_kind[fi] == NK_TEXT && n_next[fi] == NONE_U32 {
      out_off[0usize] = n_no[fi] as usize
      out_len[0usize] = n_nl[fi] as usize
      return true
    }
  } else {
    out_off[0usize] = 0usize
    out_len[0usize] = 0usize
    return true
  }
  false
}

fn xp_node_string(
  item: u32,
  pool: &[u8], n_kind: &[u8], n_fc: &[u32], n_next: &[u32], n_no: &[u32], n_nl: &[u32],
  a_vo: &[u32], a_vl: &[u32],
  xpool: &mut [u8], xplen: &mut [usize], out_off: &mut [usize], out_len: &mut [usize]
) -> bool
  requires xplen.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize
{
  let start: usize = xplen[0usize]
  if xp_node_text_direct(item, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, out_off, out_len) {
    if out_len[0usize] == 0usize { return true }
    if pool_append_bytes(xpool, xplen, pool, out_off[0usize], out_len[0usize]) < 0i64 { return false }
    out_off[0usize] = start
    return true
  }
  if !xp_collect_text(item, 0usize, pool, n_kind, n_fc, n_next, n_no, n_nl, xpool, xplen) { return false }
  out_off[0usize] = start
  out_len[0usize] = xplen[0usize] - start
  true
}

fn xp_format_num_pool(v: f64, xpool: &mut [u8], xplen: &mut [usize], out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires xplen.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize
{
  let start: usize = xplen[0usize]
  if v != v {
    if !pool_push_byte(xpool, xplen, 78u8) || !pool_push_byte(xpool, xplen, 97u8) || !pool_push_byte(xpool, xplen, 78u8) { return false }
    out_off[0usize] = start; out_len[0usize] = 3usize; return true
  }
  let mut x: f64 = v
  if x == 0.0f64 {
    if !pool_push_byte(xpool, xplen, 48u8) { return false }
    out_off[0usize] = start; out_len[0usize] = 1usize; return true
  }
  if x < 0.0f64 {
    if !pool_push_byte(xpool, xplen, 45u8) { return false }
    x = 0.0f64 - x
  }
  let iv: i64 = x as i64
  if (iv as f64) == x && x < 9007199254740992.0f64 {
    let cur: usize = xplen[0usize]
    if cur + 24usize > xpool.len() { return false }
    let n: usize = write_u64_dec(xpool, cur, iv as u64)
    xplen[0usize] = cur + n
  } else {
    // 4 decimal digits, strip trailing zeros
    let scaled: u64 = ((x * 10000.0f64) + 0.5f64) as u64
    let whole: u64 = scaled / 10000u64
    let mut frac: u64 = scaled % 10000u64
    let cur: usize = xplen[0usize]
    if cur + 32usize > xpool.len() { return false }
    let n: usize = write_u64_dec(xpool, cur, whole)
    xplen[0usize] = cur + n
    if frac > 0u64 {
      if !pool_push_byte(xpool, xplen, 46u8) { return false }
      let d0: u8 = (48u64 + (frac / 1000u64)) as u8; frac = frac % 1000u64
      let d1: u8 = (48u64 + (frac / 100u64)) as u8; frac = frac % 100u64
      let d2: u8 = (48u64 + (frac / 10u64)) as u8
      let d3: u8 = (48u64 + (frac % 10u64)) as u8
      let mut last_nz: usize = 4usize
      if d3 == 48u8 { last_nz = 3usize }
      if last_nz == 3usize && d2 == 48u8 { last_nz = 2usize }
      if last_nz == 2usize && d1 == 48u8 { last_nz = 1usize }
      if !pool_push_byte(xpool, xplen, d0) { return false }
      if last_nz >= 2usize { if !pool_push_byte(xpool, xplen, d1) { return false } }
      if last_nz >= 3usize { if !pool_push_byte(xpool, xplen, d2) { return false } }
      if last_nz >= 4usize { if !pool_push_byte(xpool, xplen, d3) { return false } }
    }
  }
  out_off[0usize] = start
  out_len[0usize] = xplen[0usize] - start
  true
}

fn xp_val_to_bool(vt: u8, vb: bool, vf: f64, vsl: usize, vnsl: usize) -> bool {
  if vt == XV_BOOL { return vb }
  if vt == XV_NUM { return vf != 0.0f64 && vf == vf }
  if vt == XV_STR { return vsl > 0usize }
  if vt == XV_NODESET { return vnsl > 0usize }
  false
}

fn xp_val_to_str(
  vt: u8, vb: bool, vf: f64, vso: usize, vsl: usize, vnss: usize, vnsl: usize,
  ns_buf: &[u32],
  pool: &[u8], n_kind: &[u8], n_fc: &[u32], n_next: &[u32], n_no: &[u32], n_nl: &[u32],
  a_vo: &[u32], a_vl: &[u32],
  xpool: &mut [u8], xplen: &mut [usize], out_off: &mut [usize], out_len: &mut [usize]
) -> bool
  requires xplen.len() >= 1usize && out_off.len() >= 1usize && out_len.len() >= 1usize
{
  if vt == XV_STR {
    out_off[0usize] = vso; out_len[0usize] = vsl; return true
  }
  if vt == XV_BOOL {
    let o: usize = xplen[0usize]
    if vb {
      if !pool_push_byte(xpool, xplen, 116u8) || !pool_push_byte(xpool, xplen, 114u8) || !pool_push_byte(xpool, xplen, 117u8) || !pool_push_byte(xpool, xplen, 101u8) { return false }
      out_off[0usize] = o; out_len[0usize] = 4usize; return true
    } else {
      if !pool_push_byte(xpool, xplen, 102u8) || !pool_push_byte(xpool, xplen, 97u8) || !pool_push_byte(xpool, xplen, 108u8) || !pool_push_byte(xpool, xplen, 115u8) || !pool_push_byte(xpool, xplen, 101u8) { return false }
      out_off[0usize] = o; out_len[0usize] = 5usize; return true
    }
  }
  if vt == XV_NUM {
    return xp_format_num_pool(vf, xpool, xplen, out_off, out_len)
  }
  if vt == XV_NODESET {
    if vnsl == 0usize {
      out_off[0usize] = 0usize; out_len[0usize] = 0usize; return true
    }
    return xp_node_string(
      ns_buf[vnss], pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl,
      xpool, xplen, out_off, out_len
    )
  }
  out_off[0usize] = 0usize; out_len[0usize] = 0usize
  true
}

fn xp_val_to_num(
  vt: u8, vb: bool, vf: f64, vso: usize, vsl: usize, vnss: usize, vnsl: usize,
  ns_buf: &[u32],
  pool: &[u8], n_kind: &[u8], n_fc: &[u32], n_next: &[u32], n_no: &[u32], n_nl: &[u32],
  a_vo: &[u32], a_vl: &[u32],
  xpool: &mut [u8], xplen: &mut [usize],
  sc_so: &mut [usize], sc_sl: &mut [usize], sc_ok: &mut [bool]
) -> f64
  requires xplen.len() >= 1usize && sc_so.len() >= 1usize && sc_sl.len() >= 1usize && sc_ok.len() >= 1usize
{
  if vt == XV_NUM { return vf }
  if vt == XV_BOOL { return if vb { 1.0f64 } else { 0.0f64 } }
  if !xp_val_to_str(
    vt, vb, vf, vso, vsl, vnss, vnsl, ns_buf,
    pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl,
    xpool, xplen, sc_so, sc_sl
  ) { return 0.0f64 / 0.0f64 }
  let r: f64 = xp_parse_f64(xpool, sc_so[0usize], sc_sl[0usize], sc_ok)
  if sc_ok[0usize] { return r }
  0.0f64 / 0.0f64
}

fn xp_cmp_f64(a: f64, b: f64, op: u32) -> bool {
  if op == XC_EQ { return a == b }
  if op == XC_NE { return a != b }
  if op == XC_LT { return a < b }
  if op == XC_LE { return a <= b }
  if op == XC_GT { return a > b }
  if op == XC_GE { return a >= b }
  false
}

fn xp_flip_cmp_op(op: u32) -> u32 {
  if op == XC_LT { return XC_GT }
  if op == XC_LE { return XC_GE }
  if op == XC_GT { return XC_LT }
  if op == XC_GE { return XC_LE }
  op
}

fn xp_cmp_ns_scalar(
  op: u32, nss: usize, nsl: usize,
  st: u8, sb: bool, sf: f64, sso: usize, ssl: usize,
  ns_buf: &[u32], pool: &[u8], n_kind: &[u8], n_fc: &[u32], n_next: &[u32],
  n_no: &[u32], n_nl: &[u32], a_vo: &[u32], a_vl: &[u32],
  xpool: &mut [u8], xplen: &mut [usize],
  so1: &mut [usize], sl1: &mut [usize], okb: &mut [bool],
  out_ok: &mut [bool]
) -> bool
  requires xplen.len() >= 1usize && so1.len() >= 1usize && sl1.len() >= 1usize && okb.len() >= 1usize && out_ok.len() >= 1usize
{
  out_ok[0usize] = true
  if st == XV_BOOL {
    let bl: bool = nsl > 0usize
    if op == XC_EQ { return bl == sb }
    if op == XC_NE { return bl != sb }
    return xp_cmp_f64(if bl { 1.0f64 } else { 0.0f64 }, if sb { 1.0f64 } else { 0.0f64 }, op)
  }
  let b_pre: f64 = if st == XV_NUM { sf } else { xp_parse_f64(xpool, sso, ssl, okb) }
  let bok_pre: bool = if st == XV_NUM { true } else { okb[0usize] }
  for i in 0usize..nsl {
    let item: u32 = ns_buf[nss + i]
    if xp_node_text_direct(item, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, so1, sl1) {
      if st == XV_STR && (op == XC_EQ || op == XC_NE) {
        let eq: bool = bytes_eq(pool, so1[0usize], sl1[0usize], xpool, sso, ssl)
        if (op == XC_EQ && eq) || (op == XC_NE && !eq) { return true }
      } else {
        let a: f64 = xp_parse_f64(pool, so1[0usize], sl1[0usize], okb)
        if okb[0usize] && bok_pre && xp_cmp_f64(a, b_pre, op) { return true }
      }
      continue
    }
    if !xp_node_string(item, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1) {
      out_ok[0usize] = false
      return false
    }
    if st == XV_STR && (op == XC_EQ || op == XC_NE) {
      let eq: bool = same_buf_eq(xpool, so1[0usize], sl1[0usize], sso, ssl)
      if (op == XC_EQ && eq) || (op == XC_NE && !eq) { return true }
    } else {
      let a: f64 = xp_parse_f64(xpool, so1[0usize], sl1[0usize], okb)
      if okb[0usize] && bok_pre && xp_cmp_f64(a, b_pre, op) { return true }
    }
  }
  false
}

fn xp_find_colon(qsrc: &[u8], noff: usize, nlen: usize) -> usize {
  for j in 0usize..nlen {
    if qsrc[noff + j] == 58u8 { return j }
  }
  NONE_U32 as usize
}

fn xp_node_matches_pre(
  item: u32, nt: u32, qsrc: &[u8], noff: usize, nlen: usize, col: usize,
  pool: &[u8], n_kind: &[u8], n_no: &[u32], n_nl: &[u32], n_pxo: &[u32], n_pxl: &[u32],
  a_no: &[u32], a_nl: &[u32]
) -> bool {
  if (item & ATTR_NODE_BIT) != 0u32 {
    if nt == NT_WILD || nt == NT_NODE { return true }
    if nt == NT_TEXT { return false }
    let ai: usize = (item & 2147483647u32) as usize
    if ai >= a_no.len() || ai >= a_nl.len() { return false }
    let ano: usize = a_no[ai] as usize
    let anl: usize = a_nl[ai] as usize
    if col != (NONE_U32 as usize) {
      return bytes_eq(qsrc, noff + col + 1usize, nlen - col - 1usize, pool, ano, anl)
    }
    return bytes_eq(qsrc, noff, nlen, pool, ano, anl)
  }
  let ni: usize = item as usize
  if ni >= n_kind.len() || ni >= n_pxl.len() || ni >= n_nl.len() || ni >= n_pxo.len() || ni >= n_no.len() { return false }
  let k: u8 = n_kind[ni]
  if nt == NT_NAME {
    if k != NK_ELEM { return false }
    let nno: usize = n_no[ni] as usize
    let nnl: usize = n_nl[ni] as usize
    if col != (NONE_U32 as usize) {
      let lc_len: usize = nlen - col - 1usize
      if (n_pxl[ni] as usize) != col || nnl != lc_len { return false }
      return bytes_eq(qsrc, noff, col, pool, n_pxo[ni] as usize, col) && bytes_eq(qsrc, noff + col + 1usize, lc_len, pool, nno, lc_len)
    }
    if nnl != nlen { return false }
    return bytes_eq(qsrc, noff, nlen, pool, nno, nlen)
  }
  if nt == NT_NODE { return true }
  if nt == NT_TEXT { return k == NK_TEXT }
  k == NK_ELEM
}

fn ns_push(ns_buf: &mut [u32], ns_top: &mut [usize], item: u32) -> bool
  requires ns_top.len() >= 1usize
{
  let t: usize = ns_top[0usize]
  if t >= ns_buf.len() { return false }
  ns_buf[t] = item
  ns_top[0usize] = t + 1usize
  true
}

fn xp_cmp_direct_val(
  pool: &[u8], vo: usize, vl: usize,
  qsrc: &[u8], rk: u8, r_a: usize, r_b: usize, r_f64: f64, op: u32,
  okb: &mut [bool]
) -> bool
  requires okb.len() >= 1usize
{
  if rk == XA_STR && (op == XC_EQ || op == XC_NE) {
    let eq: bool = bytes_eq(pool, vo, vl, qsrc, r_a, r_b)
    return (op == XC_EQ && eq) || (op == XC_NE && !eq)
  }
  let av: f64 = xp_parse_f64(pool, vo, vl, okb)
  let aok: bool = okb[0usize]
  let bv: f64 = if rk == XA_NUM { r_f64 } else { xp_parse_f64(qsrc, r_a, r_b, okb) }
  aok && (rk == XA_NUM || okb[0usize]) && xp_cmp_f64(av, bv, op)
}

fn xp_collect_desc(
  nid: u32, include_self: bool, nt: u32, qsrc: &[u8], noff: usize, nlen: usize, col: usize,
  pool: &[u8], n_kind: &[u8], n_par: &[u32], n_fc: &[u32], n_next: &[u32],
  n_no: &[u32], n_nl: &[u32], n_pxo: &[u32], n_pxl: &[u32],
  a_no: &[u32], a_nl: &[u32],
  ns_buf: &mut [u32], ns_top: &mut [usize]
) -> i32
  requires ns_top.len() >= 1usize
{
  if include_self {
    if xp_node_matches_pre(nid, nt, qsrc, noff, nlen, col, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
      if !ns_push(ns_buf, ns_top, nid) { return ERR_CAPACITY }
    }
  }
  let root_i: usize = nid as usize
  if root_i >= n_fc.len() { return ERR_CAPACITY }
  let mut cur: u32 = n_fc[root_i]
  if cur == NONE_U32 { return OK }
  let is_simple_name: bool = nt == NT_NAME && col == (NONE_U32 as usize)
  let is_len4: bool = is_simple_name && nlen == 4usize
  let w4: u32 = if is_len4 { load_le32(qsrc, noff) } else { 0u32 }
  let b0: u8 = if is_simple_name && nlen > 0usize && noff < qsrc.len() { qsrc[noff] } else { 0u8 }
  while true {
    let ni: usize = cur as usize
    if ni >= n_kind.len() || ni >= n_nl.len() || ni >= n_no.len() || ni >= n_fc.len() { return ERR_CAPACITY }
    if is_simple_name {
      if n_kind[ni] == NK_ELEM && (n_nl[ni] as usize) == nlen && nlen > 0usize {
        let po: usize = n_no[ni] as usize
        let hit: bool = if is_len4 {
          load_le32(pool, po) == w4
        } else {
          po < pool.len() && pool[po] == b0 && bytes_eq(qsrc, noff, nlen, pool, po, nlen)
        }
        if hit {
          if !ns_push(ns_buf, ns_top, cur) { return ERR_CAPACITY }
        }
      }
    } else if xp_node_matches_pre(cur, nt, qsrc, noff, nlen, col, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
      if !ns_push(ns_buf, ns_top, cur) { return ERR_CAPACITY }
    }
    let ch: u32 = n_fc[ni]
    if ch != NONE_U32 {
      cur = ch
    } else {
      let mut up: u32 = cur
      while up != nid {
        let nxt: u32 = n_next[up as usize]
        if nxt != NONE_U32 {
          cur = nxt
          break
        }
        up = n_par[up as usize]
      }
      if up == nid { break }
    }
  }
  OK
}

fn xp_eval_node(
  ast_id: u32, ctx_node: u32, ctx_pos: usize, ctx_size: usize, depth: usize,
  qsrc: &[u8],
  xa_kind: &[u8], xa_a: &[u32], xa_b: &[u32], xa_c: &[u32], xa_d: &[u32],
  xa_e: &[u32], xa_fc: &[u32], xa_f64: &[f64], xa_list: &[u32],
  pool: &[u8], n_kind: &[u8], n_par: &[u32], n_fc: &[u32], n_next: &[u32], n_prev: &[u32],
  n_no: &[u32], n_nl: &[u32], n_pxo: &[u32], n_pxl: &[u32], n_as: &[u32], n_ac: &[u32],
  a_own: &[u32], a_no: &[u32], a_nl: &[u32], a_vo: &[u32], a_vl: &[u32],
  ns_buf: &mut [u32], ns_top: &mut [usize],
  xpool: &mut [u8], xplen: &mut [usize],
  out_t: &mut [u8], out_b: &mut [bool], out_f: &mut [f64],
  out_so: &mut [usize], out_sl: &mut [usize], out_nss: &mut [usize], out_nsl: &mut [usize],
  so1: &mut [usize], sl1: &mut [usize], so2: &mut [usize], sl2: &mut [usize], okb: &mut [bool]
) -> i32
  requires ns_top.len() >= 1usize && xplen.len() >= 1usize && out_t.len() >= 1usize && out_b.len() >= 1usize && out_f.len() >= 1usize && out_so.len() >= 1usize && out_sl.len() >= 1usize && out_nss.len() >= 1usize && out_nsl.len() >= 1usize && so1.len() >= 1usize && sl1.len() >= 1usize && so2.len() >= 1usize && sl2.len() >= 1usize && okb.len() >= 1usize
{
  if depth > MAX_XPATH_DEPTH { return ERR_XPATH_DEPTH }
  let ai: usize = ast_id as usize
  if ai >= xa_kind.len() || ai >= xa_a.len() || ai >= xa_b.len() || ai >= xa_c.len() ||
     ai >= xa_d.len() || ai >= xa_e.len() || ai >= xa_fc.len() || ai >= xa_f64.len() { return ERR_CAPACITY }
  let k: u8 = xa_kind[ai]
  let ai_a: u32 = xa_a[ai]
  let ai_b: u32 = xa_b[ai]
  let ai_c: u32 = xa_c[ai]
  let ai_f64: f64 = xa_f64[ai]

  if k == XA_NUM {
    out_t[0usize] = XV_NUM; out_f[0usize] = ai_f64; return OK
  }
  if k == XA_STR {
    let o: i64 = pool_append_bytes(xpool, xplen, qsrc, ai_a as usize, ai_b as usize)
    if o < 0i64 { return ERR_CAPACITY }
    out_t[0usize] = XV_STR; out_so[0usize] = o as usize; out_sl[0usize] = ai_b as usize
    return OK
  }
  if k == XA_NEG {
    let rc: i32 = xp_eval_node(
      ai_a, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc != OK { return rc }
    let v: f64 = xp_val_to_num(
      out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
      ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb
    )
    out_t[0usize] = XV_NUM; out_f[0usize] = 0.0f64 - v
    return OK
  }
  if k == XA_OR || k == XA_AND {
    let rc1: i32 = xp_eval_node(
      ai_a, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc1 != OK { return rc1 }
    let lb: bool = xp_val_to_bool(out_t[0usize], out_b[0usize], out_f[0usize], out_sl[0usize], out_nsl[0usize])
    if k == XA_OR && lb { out_t[0usize] = XV_BOOL; out_b[0usize] = true; return OK }
    if k == XA_AND && !lb { out_t[0usize] = XV_BOOL; out_b[0usize] = false; return OK }
    let rc2: i32 = xp_eval_node(
      ai_b, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc2 != OK { return rc2 }
    let rb: bool = xp_val_to_bool(out_t[0usize], out_b[0usize], out_f[0usize], out_sl[0usize], out_nsl[0usize])
    out_t[0usize] = XV_BOOL; out_b[0usize] = rb
    return OK
  }
  if k == XA_ADD || k == XA_SUB || k == XA_MUL || k == XA_DIV || k == XA_MOD {
    let rc1: i32 = xp_eval_node(
      ai_a, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc1 != OK { return rc1 }
    let lv: f64 = xp_val_to_num(
      out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
      ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb
    )
    let rc2: i32 = xp_eval_node(
      ai_b, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc2 != OK { return rc2 }
    let rv: f64 = xp_val_to_num(
      out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
      ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb
    )
    out_t[0usize] = XV_NUM
    if k == XA_ADD { out_f[0usize] = lv + rv }
    else if k == XA_SUB { out_f[0usize] = lv - rv }
    else if k == XA_MUL { out_f[0usize] = lv * rv }
    else if k == XA_DIV { out_f[0usize] = lv / rv }
    else {
      // IEEE 754 truncating remainder
      if rv == 0.0f64 { out_f[0usize] = 0.0f64 / 0.0f64 }
      else {
        let q: i64 = (lv / rv) as i64
        out_f[0usize] = lv - ((q as f64) * rv)
      }
    }
    return OK
  }
  if k == XA_CMP {
    let op: u32 = ai_c
    let la: usize = ai_a as usize
    let rb_id: usize = ai_b as usize
    if la >= xa_kind.len() || la >= xa_a.len() || la >= xa_b.len() || la >= xa_c.len() ||
       rb_id >= xa_kind.len() || rb_id >= xa_a.len() || rb_id >= xa_b.len() || rb_id >= xa_f64.len() { return ERR_CAPACITY }
    let rk: u8 = xa_kind[rb_id]
    // Zero-recursion fast path: simple 1-step relative attr/child op scalar literal
    if xa_kind[la] == XA_PATH && xa_a[la] == 0u32 && xa_c[la] == 1u32 && (rk == XA_STR || rk == XA_NUM) && (ctx_node & ATTR_NODE_BIT) == 0u32 {
      let li: usize = xa_b[la] as usize
      if li >= xa_list.len() { return ERR_CAPACITY }
      let sid: usize = xa_list[li] as usize
      if sid >= xa_a.len() || sid >= xa_b.len() || sid >= xa_c.len() || sid >= xa_d.len() || sid >= xa_fc.len() { return ERR_CAPACITY }
      let ax: u32 = xa_a[sid]
      if (ax == AX_ATTRIBUTE || ax == AX_CHILD) && xa_b[sid] == NT_NAME && xa_fc[sid] == 0u32 {
        let noff: usize = xa_c[sid] as usize
        let nlen: usize = xa_d[sid] as usize
        if xp_find_colon(qsrc, noff, nlen) == (NONE_U32 as usize) {
          let mut handled: bool = true
          let mut hit: bool = false
          let r_a: usize = xa_a[rb_id] as usize
          let r_b: usize = xa_b[rb_id] as usize
          let r_f64: f64 = xa_f64[rb_id]
          let ctx_i: usize = ctx_node as usize
          if ctx_i >= n_kind.len() || ctx_i >= n_as.len() || ctx_i >= n_ac.len() || ctx_i >= n_fc.len() { return ERR_CAPACITY }
          if ax == AX_ATTRIBUTE {
            if n_kind[ctx_i] == NK_ELEM {
              let ab: usize = n_as[ctx_i] as usize
              let ac: usize = n_ac[ctx_i] as usize
              for j in 0usize..ac {
                let ati: usize = ab + j
                if ati >= a_nl.len() || ati >= a_no.len() || ati >= a_vo.len() || ati >= a_vl.len() { return ERR_CAPACITY }
                if (a_nl[ati] as usize) == nlen && bytes_eq(qsrc, noff, nlen, pool, a_no[ati] as usize, nlen) {
                  if xp_cmp_direct_val(pool, a_vo[ati] as usize, a_vl[ati] as usize, qsrc, rk, r_a, r_b, r_f64, op, okb) { hit = true; break }
                }
              }
            }
          } else {
            let mut ch: u32 = n_fc[ctx_i]
            while ch != NONE_U32 {
              let ci: usize = ch as usize
              if ci >= n_kind.len() || ci >= n_nl.len() || ci >= n_no.len() || ci >= n_next.len() { return ERR_CAPACITY }
              if n_kind[ci] == NK_ELEM && (n_nl[ci] as usize) == nlen && bytes_eq(qsrc, noff, nlen, pool, n_no[ci] as usize, nlen) {
                if !xp_node_text_direct(ch, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, so1, sl1) {
                  handled = false; break
                }
                if xp_cmp_direct_val(pool, so1[0usize], sl1[0usize], qsrc, rk, r_a, r_b, r_f64, op, okb) { hit = true; break }
              }
              ch = n_next[ci]
            }
          }
          if handled { out_t[0usize] = XV_BOOL; out_b[0usize] = hit; return OK }
        }
      }
    }
    let rc1: i32 = xp_eval_node(
      ai_a, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc1 != OK { return rc1 }
    let lt: u8 = out_t[0usize]; let lb: bool = out_b[0usize]; let lf: f64 = out_f[0usize]
    let lso: usize = out_so[0usize]; let lsl: usize = out_sl[0usize]
    let lnss: usize = out_nss[0usize]; let lnsl: usize = out_nsl[0usize]
    let rc2: i32 = xp_eval_node(
      ai_b, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc2 != OK { return rc2 }
    let rt: u8 = out_t[0usize]; let rb: bool = out_b[0usize]; let rf: f64 = out_f[0usize]
    let rso: usize = out_so[0usize]; let rsl: usize = out_sl[0usize]
    let rnss: usize = out_nss[0usize]; let rnsl: usize = out_nsl[0usize]

    let mut res: bool = false

      if lt == XV_NODESET && rt == XV_NODESET {
        for i in 0usize..lnsl {
          if !xp_node_string(ns_buf[lnss + i], pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1) { return ERR_CAPACITY }
          for j in 0usize..rnsl {
            if !xp_node_string(ns_buf[rnss + j], pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so2, sl2) { return ERR_CAPACITY }
            if op == XC_EQ {
              if same_buf_eq(xpool, so1[0usize], sl1[0usize], so2[0usize], sl2[0usize]) { res = true; break }
            } else if op == XC_NE {
              if !same_buf_eq(xpool, so1[0usize], sl1[0usize], so2[0usize], sl2[0usize]) { res = true; break }
            } else {
              let a: f64 = xp_parse_f64(xpool, so1[0usize], sl1[0usize], okb)
              let aok: bool = okb[0usize]
              let b: f64 = xp_parse_f64(xpool, so2[0usize], sl2[0usize], okb)
              if aok && okb[0usize] && xp_cmp_f64(a, b, op) { res = true; break }
            }
          }
          if res { break }
        }
      } else if lt == XV_NODESET {
        res = xp_cmp_ns_scalar(op, lnss, lnsl, rt, rb, rf, rso, rsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb, out_b)
        if !out_b[0usize] { return ERR_CAPACITY }
      } else if rt == XV_NODESET {
        res = xp_cmp_ns_scalar(xp_flip_cmp_op(op), rnss, rnsl, lt, lb, lf, lso, lsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb, out_b)
        if !out_b[0usize] { return ERR_CAPACITY }
      } else if op == XC_EQ || op == XC_NE {
        if lt == XV_BOOL || rt == XV_BOOL {
          let bl: bool = xp_val_to_bool(lt, lb, lf, lsl, lnsl)
          let br: bool = xp_val_to_bool(rt, rb, rf, rsl, rnsl)
          res = if op == XC_EQ { bl == br } else { bl != br }
        } else if lt == XV_NUM || rt == XV_NUM {
          let a: f64 = xp_val_to_num(lt, lb, lf, lso, lsl, lnss, lnsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb)
          let b: f64 = xp_val_to_num(rt, rb, rf, rso, rsl, rnss, rnsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb)
          res = xp_cmp_f64(a, b, op)
        } else {
          let eq: bool = same_buf_eq(xpool, lso, lsl, rso, rsl)
          res = if op == XC_EQ { eq } else { !eq }
        }
      } else {
        let a: f64 = xp_val_to_num(lt, lb, lf, lso, lsl, lnss, lnsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb)
        let b: f64 = xp_val_to_num(rt, rb, rf, rso, rsl, rnss, rnsl, ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb)
        res = xp_cmp_f64(a, b, op)
      }
    out_t[0usize] = XV_BOOL; out_b[0usize] = res
    return OK
  }
  if k == XA_UNION {
    let rc1: i32 = xp_eval_node(
      ai_a, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc1 != OK { return rc1 }
    if out_t[0usize] != XV_NODESET { return ERR_XPATH_SYNTAX }
    let s1: usize = out_nss[0usize]; let l1: usize = out_nsl[0usize]
    let rc2: i32 = xp_eval_node(
      ai_b, ctx_node, ctx_pos, ctx_size, depth + 1usize,
      qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
    )
    if rc2 != OK { return rc2 }
    if out_t[0usize] != XV_NODESET { return ERR_XPATH_SYNTAX }
    let s2: usize = out_nss[0usize]; let l2: usize = out_nsl[0usize]
    let dst: usize = ns_top[0usize]
    if dst + l1 + l2 > ns_buf.len() { return ERR_CAPACITY }
    for i in 0usize..l1 { ns_buf[dst + i] = ns_buf[s1 + i] }
    for i in 0usize..l2 { ns_buf[dst + l1 + i] = ns_buf[s2 + i] }
    let ul: usize = xp_sort_dedup(ns_buf, dst, l1 + l2, a_own)
    ns_top[0usize] = dst + ul
    out_t[0usize] = XV_NODESET; out_nss[0usize] = dst; out_nsl[0usize] = ul
    return OK
  }
  if k == XA_CALL {
    let fid: u32 = ai_a
    let astart: usize = ai_b as usize
    let acnt: usize = ai_c as usize
    if acnt > 0usize && astart + acnt > xa_list.len() { return ERR_CAPACITY }
    if fid == XF_POSITION {
      out_t[0usize] = XV_NUM; out_f[0usize] = ctx_pos as f64; return OK
    }
    if fid == XF_LAST {
      out_t[0usize] = XV_NUM; out_f[0usize] = ctx_size as f64; return OK
    }
    if fid == XF_NOT || fid == XF_BOOLEAN {
      if astart >= xa_list.len() { return ERR_CAPACITY }
      let rc: i32 = xp_eval_node(
        xa_list[astart], ctx_node, ctx_pos, ctx_size, depth + 1usize,
        qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
        pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
        a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
        out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
      )
      if rc != OK { return rc }
      let bv: bool = xp_val_to_bool(out_t[0usize], out_b[0usize], out_f[0usize], out_sl[0usize], out_nsl[0usize])
      out_t[0usize] = XV_BOOL; out_b[0usize] = if fid == XF_NOT { !bv } else { bv }
      return OK
    }
    if fid == XF_COUNT {
      if astart >= xa_list.len() { return ERR_CAPACITY }
      let rc: i32 = xp_eval_node(
        xa_list[astart], ctx_node, ctx_pos, ctx_size, depth + 1usize,
        qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
        pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
        a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
        out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
      )
      if rc != OK { return rc }
      if out_t[0usize] != XV_NODESET { return ERR_XPATH_SYNTAX }
      out_t[0usize] = XV_NUM; out_f[0usize] = out_nsl[0usize] as f64
      return OK
    }
    if fid == XF_SUM {
      if astart >= xa_list.len() { return ERR_CAPACITY }
      let rc: i32 = xp_eval_node(
        xa_list[astart], ctx_node, ctx_pos, ctx_size, depth + 1usize,
        qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
        pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
        a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
        out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
      )
      if rc != OK { return rc }
      if out_t[0usize] != XV_NODESET { return ERR_XPATH_SYNTAX }
      let ss: usize = out_nss[0usize]; let sl: usize = out_nsl[0usize]
      let mut acc: f64 = 0.0f64
      for i in 0usize..sl {
        let item: u32 = ns_buf[ss + i]
        let mut v: f64 = 0.0f64
        if xp_node_text_direct(item, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, so1, sl1) {
          v = xp_parse_f64(pool, so1[0usize], sl1[0usize], okb)
        } else {
          if !xp_node_string(item, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1) { return ERR_CAPACITY }
          v = xp_parse_f64(xpool, so1[0usize], sl1[0usize], okb)
        }
        if !okb[0usize] { acc = 0.0f64 / 0.0f64; break }
        acc = acc + v
      }
      out_t[0usize] = XV_NUM; out_f[0usize] = acc
      return OK
    }
    if fid == XF_CONTAINS || fid == XF_STARTS_WITH {
      if true {
        // Zero-recursion fast path: contains/starts-with(1-step rel attr/child, 'lit')
        let astart1: usize = astart + 1usize
        if astart1 >= xa_list.len() { return ERR_CAPACITY }
        let a0_id: u32 = xa_list[astart]
        let a1_id: u32 = xa_list[astart1]
        let a0: usize = a0_id as usize
        let a1: usize = a1_id as usize
        if a0 >= xa_kind.len() || a0 >= xa_a.len() || a0 >= xa_b.len() || a0 >= xa_c.len() ||
           a1 >= xa_kind.len() || a1 >= xa_a.len() || a1 >= xa_b.len() { return ERR_CAPACITY }
        if xa_kind[a0] == XA_PATH && xa_a[a0] == 0u32 && xa_c[a0] == 1u32 && xa_kind[a1] == XA_STR && (ctx_node & ATTR_NODE_BIT) == 0u32 {
          let li0: usize = xa_b[a0] as usize
          if li0 >= xa_list.len() { return ERR_CAPACITY }
          let sid: usize = xa_list[li0] as usize
          if sid >= xa_a.len() || sid >= xa_b.len() || sid >= xa_c.len() || sid >= xa_d.len() || sid >= xa_fc.len() { return ERR_CAPACITY }
          let ax: u32 = xa_a[sid]
          if (ax == AX_ATTRIBUTE || ax == AX_CHILD) && xa_b[sid] == NT_NAME && xa_fc[sid] == 0u32 {
            let noff: usize = xa_c[sid] as usize
            let nlen: usize = xa_d[sid] as usize
            if xp_find_colon(qsrc, noff, nlen) == (NONE_U32 as usize) {
              let mut found: bool = false
              let mut direct_ok: bool = true
              let mut vo: usize = 0usize
              let mut vl: usize = 0usize
              let ctx_i: usize = ctx_node as usize
              if ctx_i >= n_kind.len() || ctx_i >= n_as.len() || ctx_i >= n_ac.len() || ctx_i >= n_fc.len() { return ERR_CAPACITY }
              if ax == AX_ATTRIBUTE {
                if n_kind[ctx_i] == NK_ELEM {
                  let ab: usize = n_as[ctx_i] as usize
                  let ac: usize = n_ac[ctx_i] as usize
                  for j in 0usize..ac {
                    let ati: usize = ab + j
                    if ati >= a_nl.len() || ati >= a_no.len() || ati >= a_vo.len() || ati >= a_vl.len() { return ERR_CAPACITY }
                    if (a_nl[ati] as usize) == nlen && bytes_eq(qsrc, noff, nlen, pool, a_no[ati] as usize, nlen) {
                      vo = a_vo[ati] as usize; vl = a_vl[ati] as usize; found = true; break
                    }
                  }
                }
              } else {
                let mut ch: u32 = n_fc[ctx_i]
                while ch != NONE_U32 {
                  let ci: usize = ch as usize
                  if ci >= n_kind.len() || ci >= n_nl.len() || ci >= n_no.len() || ci >= n_next.len() { return ERR_CAPACITY }
                  if n_kind[ci] == NK_ELEM && (n_nl[ci] as usize) == nlen && bytes_eq(qsrc, noff, nlen, pool, n_no[ci] as usize, nlen) {
                    if !xp_node_text_direct(ch, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, so1, sl1) {
                      direct_ok = false; break
                    }
                    vo = so1[0usize]; vl = sl1[0usize]; found = true; break
                  }
                  ch = n_next[ci]
                }
              }
              if direct_ok {
                let lo: usize = xa_a[a1] as usize
                let ll: usize = xa_b[a1] as usize
                let res: bool = if !found {
                  ll == 0usize
                } else if fid == XF_CONTAINS {
                  buf_contains(pool, vo, vl, qsrc, lo, ll)
                } else {
                  ll <= vl && bytes_eq(pool, vo, ll, qsrc, lo, ll)
                }
                out_t[0usize] = XV_BOOL; out_b[0usize] = res
                return OK
              }
            }
          }
        }
        let rc1: i32 = xp_eval_node(
          a0_id, ctx_node, ctx_pos, ctx_size, depth + 1usize,
          qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
          pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
          a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
          out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
        )
        if rc1 != OK { return rc1 }
        if !xp_val_to_str(
          out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
          ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1
        ) { return ERR_CAPACITY }
        let rc2: i32 = xp_eval_node(
          a1_id, ctx_node, ctx_pos, ctx_size, depth + 1usize,
          qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
          pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
          a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
          out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
        )
        if rc2 != OK { return rc2 }
        if !xp_val_to_str(
          out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
          ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so2, sl2
        ) { return ERR_CAPACITY }
        let res: bool = if fid == XF_CONTAINS {
          same_buf_contains(xpool, so1[0usize], sl1[0usize], so2[0usize], sl2[0usize])
        } else {
          same_buf_starts_with(xpool, so1[0usize], sl1[0usize], so2[0usize], sl2[0usize])
        }
        out_t[0usize] = XV_BOOL; out_b[0usize] = res
        return OK
      }
    }
    if fid == XF_STRING_LEN || fid == XF_STRING || fid == XF_NUMBER {
      if acnt == 0usize {
        if !xp_node_string(ctx_node, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1) { return ERR_CAPACITY }
      } else {
        let rc: i32 = xp_eval_node(
          xa_list[astart], ctx_node, ctx_pos, ctx_size, depth + 1usize,
          qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
          pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
          a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
          out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
        )
        if rc != OK { return rc }
        if fid == XF_NUMBER {
          let nv: f64 = xp_val_to_num(
            out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
            ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1, okb
          )
          out_t[0usize] = XV_NUM; out_f[0usize] = nv; return OK
        }
        if !xp_val_to_str(
          out_t[0usize], out_b[0usize], out_f[0usize], out_so[0usize], out_sl[0usize], out_nss[0usize], out_nsl[0usize],
          ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so1, sl1
        ) { return ERR_CAPACITY }
      }
      if fid == XF_STRING_LEN {
        // Count UTF-8 codepoints
        let mut cp_cnt: usize = 0usize
        let s0: usize = so1[0usize]; let s1: usize = s0 + sl1[0usize]
        for i in s0..s1 {
          if (xpool[i] & 192u8) != 128u8 { cp_cnt = cp_cnt + 1usize }
        }
        out_t[0usize] = XV_NUM; out_f[0usize] = cp_cnt as f64
      } else if fid == XF_STRING {
        out_t[0usize] = XV_STR; out_so[0usize] = so1[0usize]; out_sl[0usize] = sl1[0usize]
      } else {
        let r: f64 = xp_parse_f64(xpool, so1[0usize], sl1[0usize], okb)
        out_t[0usize] = XV_NUM; out_f[0usize] = if okb[0usize] { r } else { 0.0f64 / 0.0f64 }
      }
      return OK
    }
    if fid == XF_LOCAL_NAME || fid == XF_NAME {
      let mut target: u32 = ctx_node
      if acnt == 1usize {
        let rc: i32 = xp_eval_node(
          xa_list[astart], ctx_node, ctx_pos, ctx_size, depth + 1usize,
          qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
          pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
          a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
          out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
        )
        if rc != OK { return rc }
        if out_t[0usize] != XV_NODESET { return ERR_XPATH_SYNTAX }
        if out_nsl[0usize] == 0usize {
          out_t[0usize] = XV_STR; out_so[0usize] = 0usize; out_sl[0usize] = 0usize; return OK
        }
        target = ns_buf[out_nss[0usize]]
      }
      let start: usize = xplen[0usize]
      if (target & ATTR_NODE_BIT) != 0u32 {
        let ati: usize = (target & 2147483647u32) as usize
        if pool_append_bytes(xpool, xplen, pool, a_no[ati] as usize, a_nl[ati] as usize) < 0i64 { return ERR_CAPACITY }
      } else {
        let ni: usize = target as usize
        if n_kind[ni] == NK_ELEM {
          if fid == XF_NAME && n_pxl[ni] > 0u32 {
            if pool_append_bytes(xpool, xplen, pool, n_pxo[ni] as usize, n_pxl[ni] as usize) < 0i64 { return ERR_CAPACITY }
            if !pool_push_byte(xpool, xplen, 58u8) { return ERR_CAPACITY }
          }
          if pool_append_bytes(xpool, xplen, pool, n_no[ni] as usize, n_nl[ni] as usize) < 0i64 { return ERR_CAPACITY }
        }
      }
      out_t[0usize] = XV_STR; out_so[0usize] = start; out_sl[0usize] = xplen[0usize] - start
      return OK
    }
    return ERR_XPATH_FUNC
  }

  // XA_PATH
  if k == XA_PATH {
    let is_abs: u32 = ai_a
    let step_start: usize = ai_b as usize
    let step_cnt: usize = ai_c as usize
    let mut cur_s: usize = ns_top[0usize]
    if cur_s >= ns_buf.len() { return ERR_CAPACITY }
    ns_buf[cur_s] = if is_abs != 0u32 { 0u32 } else { ctx_node }
    let mut cur_l: usize = 1usize
    ns_top[0usize] = cur_s + 1usize

    for si in 0usize..step_cnt {
      let sid: usize = xa_list[step_start + si] as usize
      let axis: u32 = xa_a[sid]
      let nt: u32 = xa_b[sid]
      let noff: usize = xa_c[sid] as usize
      let nlen: usize = xa_d[sid] as usize
      let scol: usize = if nt == NT_NAME { xp_find_colon(qsrc, noff, nlen) } else { NONE_U32 as usize }
      let pstart: usize = xa_e[sid] as usize
      let pcnt: usize = xa_fc[sid] as usize

      let nxt_s: usize = ns_top[0usize]
      for ci in 0usize..cur_l {
        let citem: u32 = ns_buf[cur_s + ci]
        let step_base: usize = ns_top[0usize]
        if axis == AX_CHILD {
          if (citem & ATTR_NODE_BIT) == 0u32 {
            let mut ch: u32 = n_fc[citem as usize]
            while ch != NONE_U32 {
              if xp_node_matches_pre(ch, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
                if !ns_push(ns_buf, ns_top, ch) { return ERR_CAPACITY }
              }
              ch = n_next[ch as usize]
            }
          }
        } else if axis == AX_ATTRIBUTE {
          if (citem & ATTR_NODE_BIT) == 0u32 && n_kind[citem as usize] == NK_ELEM {
            let ab: usize = n_as[citem as usize] as usize
            let ac: usize = n_ac[citem as usize] as usize
            for j in 0usize..ac {
              let aitem: u32 = ((ab + j) as u32) | ATTR_NODE_BIT
              if xp_node_matches_pre(aitem, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
                if !ns_push(ns_buf, ns_top, aitem) { return ERR_CAPACITY }
              }
            }
          }
        } else if axis == AX_DESCENDANT || axis == AX_DESC_OR_SELF {
          if (citem & ATTR_NODE_BIT) == 0u32 {
            let rc: i32 = xp_collect_desc(
              citem, axis == AX_DESC_OR_SELF, nt, qsrc, noff, nlen, scol,
              pool, n_kind, n_par, n_fc, n_next, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl,
              ns_buf, ns_top
            )
            if rc != OK { return rc }
          } else if axis == AX_DESC_OR_SELF {
            if xp_node_matches_pre(citem, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
              if !ns_push(ns_buf, ns_top, citem) { return ERR_CAPACITY }
            }
          }
        } else if axis == AX_PARENT {
          let pnode: u32 = if (citem & ATTR_NODE_BIT) != 0u32 { a_own[(citem & 2147483647u32) as usize] } else { n_par[citem as usize] }
          if pnode != NONE_U32 {
            if xp_node_matches_pre(pnode, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
              if !ns_push(ns_buf, ns_top, pnode) { return ERR_CAPACITY }
            }
          }
        } else if axis == AX_SELF {
          if xp_node_matches_pre(citem, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
            if !ns_push(ns_buf, ns_top, citem) { return ERR_CAPACITY }
          }
        } else if axis == AX_FOLLOWING_SIB {
          if (citem & ATTR_NODE_BIT) == 0u32 {
            let mut sb: u32 = n_next[citem as usize]
            while sb != NONE_U32 {
              if xp_node_matches_pre(sb, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
                if !ns_push(ns_buf, ns_top, sb) { return ERR_CAPACITY }
              }
              sb = n_next[sb as usize]
            }
          }
        } else if axis == AX_PRECEDING_SIB {
          if (citem & ATTR_NODE_BIT) == 0u32 {
            let mut sb: u32 = n_prev[citem as usize]
            while sb != NONE_U32 {
              if xp_node_matches_pre(sb, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
                if !ns_push(ns_buf, ns_top, sb) { return ERR_CAPACITY }
              }
              sb = n_prev[sb as usize]
            }
          }
        } else if axis == AX_ANCESTOR {
          let mut cur_a: u32 = if (citem & ATTR_NODE_BIT) != 0u32 {
            a_own[(citem & 2147483647u32) as usize]
          } else {
            n_par[citem as usize]
          }
          while cur_a != NONE_U32 {
            if xp_node_matches_pre(cur_a, nt, qsrc, noff, nlen, scol, pool, n_kind, n_no, n_nl, n_pxo, n_pxl, a_no, a_nl) {
              if !ns_push(ns_buf, ns_top, cur_a) { return ERR_CAPACITY }
            }
            cur_a = n_par[cur_a as usize]
          }
        }

        // Apply predicates per step-node-set (XPath 1.0 sec 2.4)
        let mut slen: usize = ns_top[0usize] - step_base
        for pi in 0usize..pcnt {
          if slen == 0usize { break }
          let pred_ast: u32 = xa_list[pstart + pi]
          let mut w: usize = 0usize
          for ki in 0usize..slen {
            let cand: u32 = ns_buf[step_base + ki]
            let saved_top: usize = ns_top[0usize]
            let prc: i32 = xp_eval_node(
              pred_ast, cand, ki + 1usize, slen, depth + 1usize,
              qsrc, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
              pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
              a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
              out_t, out_b, out_f, out_so, out_sl, out_nss, out_nsl, so1, sl1, so2, sl2, okb
            )
            ns_top[0usize] = saved_top
            if prc != OK { return prc }
            let keep: bool = if out_t[0usize] == XV_NUM {
              out_f[0usize] == ((ki + 1usize) as f64)
            } else {
              xp_val_to_bool(out_t[0usize], out_b[0usize], out_f[0usize], out_sl[0usize], out_nsl[0usize])
            }
            if keep {
              ns_buf[step_base + w] = cand
              w = w + 1usize
            }
          }
          slen = w
          ns_top[0usize] = step_base + slen
        }
      }

      let raw_l: usize = ns_top[0usize] - nxt_s
      let already_sorted: bool = raw_l <= 1usize || (cur_l == 1usize && axis != AX_PRECEDING_SIB && axis != AX_ANCESTOR)
      let dedup_l: usize = if already_sorted { raw_l } else { xp_sort_dedup(ns_buf, nxt_s, raw_l, a_own) }
      ns_top[0usize] = nxt_s + dedup_l
      cur_s = nxt_s
      cur_l = dedup_l
      if cur_l == 0usize { break }
    }

    out_t[0usize] = XV_NODESET
    out_nss[0usize] = cur_s
    out_nsl[0usize] = cur_l
    return OK
  }
  ERR_XPATH_SYNTAX
}

// ============================================================================
// 8. Built-In 28-Case Spec & Security Selftest
// ============================================================================

fn parse_exec_to_buf(
  src: &[u8], n: usize, dom_cap: usize, pool_cap: usize,
  do_canon: bool, out: &mut [u8], olen: &mut [usize],
  out_nodes: &mut [usize], out_attrs: &mut [usize]
) -> i32
  requires olen.len() >= 1usize && out_nodes.len() >= 1usize && out_attrs.len() >= 1usize
{
  olen[0usize] = 0usize
  region sr {
    let mut pool = alloc<u8>(pool_cap) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut n_kind = alloc<u8>(dom_cap) in sr
    let mut n_par = alloc<u32>(dom_cap) in sr
    let mut n_fc = alloc<u32>(dom_cap) in sr
    let mut n_lc = alloc<u32>(dom_cap) in sr
    let mut n_next = alloc<u32>(dom_cap) in sr
    let mut n_prev = alloc<u32>(dom_cap) in sr
    let mut n_no = alloc<u32>(dom_cap) in sr
    let mut n_nl = alloc<u32>(dom_cap) in sr
    let mut n_nso = alloc<u32>(dom_cap) in sr
    let mut n_nsl = alloc<u32>(dom_cap) in sr
    let mut n_pxo = alloc<u32>(dom_cap) in sr
    let mut n_pxl = alloc<u32>(dom_cap) in sr
    let mut n_as = alloc<u32>(dom_cap) in sr
    let mut n_ac = alloc<u32>(dom_cap) in sr
    let mut a_own = alloc<u32>(dom_cap) in sr
    let mut a_no = alloc<u32>(dom_cap) in sr
    let mut a_nl = alloc<u32>(dom_cap) in sr
    let mut a_nso = alloc<u32>(dom_cap) in sr
    let mut a_nsl = alloc<u32>(dom_cap) in sr
    let mut a_vo = alloc<u32>(dom_cap) in sr
    let mut a_vl = alloc<u32>(dom_cap) in sr

    let rc: i32 = xml_parse(
      src, n, pool, plen,
      n_kind, n_par, n_fc, n_lc, n_next, n_prev,
      n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, out_nodes,
      a_own, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, out_attrs
    )
    if rc != OK { return rc }
    if do_canon {
      return xml_serialize_node(
        0u32, 0usize, pool, n_kind, n_fc, n_next, n_no, n_nl, n_nso, n_nsl,
        n_as, n_ac, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, out, olen
      )
    }
    OK
  }
}

fn st_record(ok: bool, rc: i32, expected_rc: i32, name: str, pass_cnt: &mut [usize], fail_cnt: &mut [usize]) -> ()
  requires pass_cnt.len() >= 1usize && fail_cnt.len() >= 1usize
{
  if ok {
    pass_cnt[0usize] = pass_cnt[0usize] + 1usize
  } else {
    fail_cnt[0usize] = fail_cnt[0usize] + 1usize
    stderr_str("FAIL "); stderr_str(name); stderr_str(" got="); stderr_str(err_name(rc))
    stderr_str(" want="); stderr_str(err_name(expected_rc)); stderr_str("\n")
  }
}

fn st_run_parse_bytes_canon(src: &[u8], n: usize, expected_rc: i32, want_canon: str, h: &mut [u64], pass_cnt: &mut [usize], fail_cnt: &mut [usize], name: str) -> ()
  requires(pass_cnt.len() >= 1usize)
  requires(fail_cnt.len() >= 1usize) {
  region sr {
    let mut out = alloc<u8>(16384usize) in sr
    let mut olen = alloc<usize>(1usize) in sr
    let mut nn = alloc<usize>(1usize) in sr
    let mut na = alloc<usize>(1usize) in sr
    let do_c: bool = want_canon.len() > 0usize
    let rc: i32 = parse_exec_to_buf(src, n, 2048usize, 32768usize, do_c, out, olen, nn, na)
    let mut ok: bool = rc == expected_rc
    h[0usize] = fnv1a_u64(h[0usize], rc as u64)
    if rc == OK && do_c {
      if ok && !slice_eq_str(out, 0usize, olen[0usize], want_canon) { ok = false }
      if olen[0usize] > 0usize { h[0usize] = fnv1a_slice(h[0usize], out, 0usize, olen[0usize]) }
    }
    st_record(ok, rc, expected_rc, name, pass_cnt, fail_cnt)
  }
}

fn st_run_parse(xml_s: str, expected_rc: i32, want_canon: str, h: &mut [u64], pass_cnt: &mut [usize], fail_cnt: &mut [usize], name: str) -> ()
  requires(pass_cnt.len() >= 1usize)
  requires(fail_cnt.len() >= 1usize) {
  region srb {
    let n: usize = xml_s.len()
    let mut src = alloc<u8>(n + 4usize) in srb
    for i in 0usize..n { src[i] = str_byte(xml_s, i) }
    st_run_parse_bytes_canon(src, n, expected_rc, want_canon, h, pass_cnt, fail_cnt, name)
  }
}

fn st_run_parse_bytes(src: &[u8], n: usize, expected_rc: i32, h: &mut [u64], pass_cnt: &mut [usize], fail_cnt: &mut [usize], name: str) -> ()
  requires(pass_cnt.len() >= 1usize)
  requires(fail_cnt.len() >= 1usize) {
  st_run_parse_bytes_canon(src, n, expected_rc, "", h, pass_cnt, fail_cnt, name)
}

fn xpath_exec_to_buf(
  xml: &[u8], xml_len: usize, q: &[u8], q_len: usize,
  dom_cap: usize, pool_cap: usize, ns_cap: usize, xp_cap: usize,
  sep: u8, res_buf: &mut [u8], res_len: &mut [usize]
) -> i32
  requires res_len.len() >= 1usize
{
  res_len[0usize] = 0usize
  region xr {
    let mut pool = alloc<u8>(pool_cap) in xr
    let mut plen = alloc<usize>(1usize) in xr
    let mut n_kind = alloc<u8>(dom_cap) in xr
    let mut n_par = alloc<u32>(dom_cap) in xr
    let mut n_fc = alloc<u32>(dom_cap) in xr
    let mut n_lc = alloc<u32>(dom_cap) in xr
    let mut n_next = alloc<u32>(dom_cap) in xr
    let mut n_prev = alloc<u32>(dom_cap) in xr
    let mut n_no = alloc<u32>(dom_cap) in xr
    let mut n_nl = alloc<u32>(dom_cap) in xr
    let mut n_nso = alloc<u32>(dom_cap) in xr
    let mut n_nsl = alloc<u32>(dom_cap) in xr
    let mut n_pxo = alloc<u32>(dom_cap) in xr
    let mut n_pxl = alloc<u32>(dom_cap) in xr
    let mut n_as = alloc<u32>(dom_cap) in xr
    let mut n_ac = alloc<u32>(dom_cap) in xr
    let mut n_nodes = alloc<usize>(1usize) in xr
    let mut a_own = alloc<u32>(dom_cap) in xr
    let mut a_no = alloc<u32>(dom_cap) in xr
    let mut a_nl = alloc<u32>(dom_cap) in xr
    let mut a_nso = alloc<u32>(dom_cap) in xr
    let mut a_nsl = alloc<u32>(dom_cap) in xr
    let mut a_vo = alloc<u32>(dom_cap) in xr
    let mut a_vl = alloc<u32>(dom_cap) in xr
    let mut n_attrs = alloc<usize>(1usize) in xr

    let prc: i32 = xml_parse(
      xml, xml_len, pool, plen,
      n_kind, n_par, n_fc, n_lc, n_next, n_prev,
      n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, n_nodes,
      a_own, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, n_attrs
    )
    if prc != OK { return prc }

    let mut xa_kind = alloc<u8>(MAX_XPATH_AST) in xr
    let mut xa_a = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_b = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_c = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_d = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_e = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_fc = alloc<u32>(MAX_XPATH_AST) in xr
    let mut xa_f64 = alloc<f64>(MAX_XPATH_AST) in xr
    let mut n_ast = alloc<usize>(1usize) in xr
    let mut xa_list = alloc<u32>(MAX_XPATH_AST) in xr
    let mut n_list = alloc<usize>(1usize) in xr
    let mut root_ast = alloc<u32>(1usize) in xr

    let crc: i32 = xp_compile(
      q, q_len, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, n_ast, xa_list, n_list, root_ast
    )
    if crc != OK { return crc }

    let mut ns_buf = alloc<u32>(ns_cap) in xr
    let mut ns_top = alloc<usize>(1usize) in xr
    let mut xpool = alloc<u8>(xp_cap) in xr
    let mut xplen = alloc<usize>(1usize) in xr
    let mut ot = alloc<u8>(1usize) in xr
    let mut ob = alloc<bool>(1usize) in xr
    let mut of = alloc<f64>(1usize) in xr
    let mut oso = alloc<usize>(1usize) in xr
    let mut osl = alloc<usize>(1usize) in xr
    let mut onss = alloc<usize>(1usize) in xr
    let mut onsl = alloc<usize>(1usize) in xr
    let mut sc_so1 = alloc<usize>(1usize) in xr
    let mut sc_sl1 = alloc<usize>(1usize) in xr
    let mut sc_so2 = alloc<usize>(1usize) in xr
    let mut sc_sl2 = alloc<usize>(1usize) in xr
    let mut sc_okb = alloc<bool>(1usize) in xr
    ns_top[0usize] = 0usize; xplen[0usize] = 0usize

    let erc: i32 = xp_eval_node(
      root_ast[0usize], 0u32, 1usize, 1usize, 0usize,
      q, xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
      pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
      a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
      ot, ob, of, oso, osl, onss, onsl, sc_so1, sc_sl1, sc_so2, sc_sl2, sc_okb
    )
    if erc != OK { return erc }
    let vt: u8 = ot[0usize]
    if vt == XV_NODESET {
      let ss: usize = onss[0usize]; let sl: usize = onsl[0usize]
      for i in 0usize..sl {
        if i > 0usize { let _ok: bool = out_push_byte(res_buf, res_len, sep) }
        let _ok2: bool = xp_node_string(ns_buf[ss + i], pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, sc_so1, sc_sl1)
        let _ok3: bool = out_push_bytes(res_buf, res_len, xpool, sc_so1[0usize], sc_sl1[0usize])
      }
    } else {
      let _ok4: bool = xp_val_to_str(
        vt, ob[0usize], of[0usize], oso[0usize], osl[0usize], onss[0usize], onsl[0usize],
        ns_buf, pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, sc_so1, sc_sl1
      )
      let _ok5: bool = out_push_bytes(res_buf, res_len, xpool, sc_so1[0usize], sc_sl1[0usize])
    }
    OK
  }
}

fn st_run_xpath(xml_s: str, q_s: str, expected_rc: i32, want_out: str, h: &mut [u64], pass_cnt: &mut [usize], fail_cnt: &mut [usize], name: str) -> ()
  requires(pass_cnt.len() >= 1usize)
  requires(fail_cnt.len() >= 1usize) {
  region xr {
    let xn: usize = xml_s.len()
    let qn: usize = q_s.len()
    let mut xsrc = alloc<u8>(xn + 4usize) in xr
    let mut qsrc = alloc<u8>(qn + 4usize) in xr
    for i in 0usize..xn { xsrc[i] = str_byte(xml_s, i) }
    for i in 0usize..qn { qsrc[i] = str_byte(q_s, i) }
    let mut res_buf = alloc<u8>(4096usize) in xr
    let mut res_len = alloc<usize>(1usize) in xr
    let rc: i32 = xpath_exec_to_buf(xsrc, xn, qsrc, qn, 1024usize, 32768usize, 2048usize, 16384usize, 44u8, res_buf, res_len)
    h[0usize] = fnv1a_u64(h[0usize], rc as u64)
    if rc == OK { h[0usize] = fnv1a_slice(h[0usize], res_buf, 0usize, res_len[0usize]) }
    let mut ok: bool = rc == expected_rc
    if ok && rc == OK {
      if !slice_eq_str(res_buf, 0usize, res_len[0usize], want_out) { ok = false }
    }
    st_record(ok, rc, expected_rc, name, pass_cnt, fail_cnt)
  }
}

fn cmd_selftest(color: bool) -> i32 {
  region tr {
    let mut h = alloc<u64>(1usize) in tr
    let mut pass_cnt = alloc<usize>(1usize) in tr
    let mut fail_cnt = alloc<usize>(1usize) in tr
    h[0usize] = FNV_OFFSET; pass_cnt[0usize] = 0usize; fail_cnt[0usize] = 0usize

    // 1. Namespaces + XML decl + sorted canonical attributes
    st_run_parse(
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root xmlns=\"urn:def\" xmlns:p=\"urn:p\" p:z=\"2\" a=\"1\"><p:child xml:lang=\"en\">hi</p:child></root>",
      OK,
      "<{urn:def}root a=\"1\" {urn:p}z=\"2\"><{urn:p}child {http://www.w3.org/XML/1998/namespace}lang=\"en\">hi</{urn:p}child></{urn:def}root>",
      h, pass_cnt, fail_cnt, "01_ns_canon"
    )
    // 2. CDATA + predefined entities + numeric decimal & hex char refs
    st_run_parse(
      "<doc><![CDATA[<raw>&amp;]]>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;</doc>",
      OK,
      "<doc>&lt;raw&gt;&amp;amp;&lt;&gt;&amp;\"'AB</doc>",
      h, pass_cnt, fail_cnt, "02_cdata_entities"
    )
    // 3. Safe internal entity expansion
    st_run_parse(
      "<!DOCTYPE d [<!ENTITY prod \"PhaseXML\">]><d>&prod;!</d>",
      OK,
      "<d>PhaseXML!</d>",
      h, pass_cnt, fail_cnt, "03_safe_entity"
    )
    // 4. Comments, PIs, self-closing tags
    st_run_parse(
      "<?pi data?><!-- ok --><r><empty k=\"v\"/><!-- c2 --></r>",
      OK,
      "<r><empty k=\"v\"></empty></r>",
      h, pass_cnt, fail_cnt, "04_pi_comment_empty"
    )
    // 5. Reject duplicate expanded attribute names across prefixes
    st_run_parse(
      "<a xmlns:p=\"urn:same\" xmlns:q=\"urn:same\" p:k=\"1\" q:k=\"2\"/>",
      ERR_DUP_ATTR, "", h, pass_cnt, fail_cnt, "05_dup_expanded_attr"
    )
    // 6. Reject raw duplicate attribute
    st_run_parse(
      "<a x=\"1\" x=\"2\"/>",
      ERR_DUP_ATTR, "", h, pass_cnt, fail_cnt, "06_dup_raw_attr"
    )
    // 7. Reject unbound element prefix
    st_run_parse(
      "<u:elem/>",
      ERR_UNBOUND_NS, "", h, pass_cnt, fail_cnt, "07_unbound_elem_ns"
    )
    // 8. Reject unbound attribute prefix
    st_run_parse(
      "<elem u:attr=\"1\"/>",
      ERR_UNBOUND_NS, "", h, pass_cnt, fail_cnt, "08_unbound_attr_ns"
    )
    // 9. Reject '--' inside XML comment
    st_run_parse(
      "<a/><!-- bad -- comment -->",
      ERR_COMMENT, "", h, pass_cnt, fail_cnt, "09_comment_double_dash"
    )
    // 10. Reject tag mismatch
    st_run_parse(
      "<a><b></a></b>",
      ERR_TAG_MISMATCH, "", h, pass_cnt, fail_cnt, "10_tag_mismatch"
    )
    // 11. Reject multiple roots
    st_run_parse(
      "<a/><b/>",
      ERR_MULTI_ROOT, "", h, pass_cnt, fail_cnt, "11_multi_root"
    )
    // 12. Reject trailing garbage
    st_run_parse(
      "<a/>garbage",
      ERR_TRAILING, "", h, pass_cnt, fail_cnt, "12_trailing_garbage"
    )
    // 13. Reject illegal control char via numeric ref &#x0B;
    st_run_parse(
      "<a>&#x0B;</a>",
      ERR_ILLEGAL_CHAR, "", h, pass_cnt, fail_cnt, "13_illegal_ctrl_ref"
    )
    // 14. Reject bare surrogate via numeric ref &#xD800;
    st_run_parse(
      "<a>&#xD800;</a>",
      ERR_ILLEGAL_CHAR, "", h, pass_cnt, fail_cnt, "14_surrogate_ref"
    )
    // 15. Reject raw illegal control byte 0x01 and UTF-8 surrogate 0xED 0xA0 0x80
    let mut bad_utf8 = alloc<u8>(16usize) in tr
    bad_utf8[0usize] = 60u8; bad_utf8[1usize] = 97u8; bad_utf8[2usize] = 62u8
    bad_utf8[3usize] = 237u8; bad_utf8[4usize] = 160u8; bad_utf8[5usize] = 128u8
    bad_utf8[6usize] = 60u8; bad_utf8[7usize] = 47u8; bad_utf8[8usize] = 97u8; bad_utf8[9usize] = 62u8
    st_run_parse_bytes(bad_utf8, 10usize, ERR_BAD_UTF8, h, pass_cnt, fail_cnt, "15_raw_utf8_surrogate")

    // 16. SECURITY: XXE External Entity SYSTEM reject
    st_run_parse(
      "<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
      ERR_XXE, "", h, pass_cnt, fail_cnt, "16_xxe_system_reject"
    )
    // 17. SECURITY: XXE External DTD SYSTEM reject
    st_run_parse(
      "<!DOCTYPE r SYSTEM \"http://evil.invalid/ext.dtd\"><r/>",
      ERR_XXE, "", h, pass_cnt, fail_cnt, "17_xxe_dtd_reject"
    )
    // 18. SECURITY: Billion Laughs / XML Bomb reject
    st_run_parse(
      "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\"><!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\"><!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\"><!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">]><lolz>&lol5;</lolz>",
      ERR_ENTITY_BOMB, "", h, pass_cnt, fail_cnt, "18_billion_laughs_reject"
    )
    // 19. SECURITY: Nesting depth bomb (> 128) reject
    let mut bomb = alloc<u8>(1200usize) in tr
    let mut bp: usize = 0usize
    for _d in 0usize..135usize {
      bomb[bp] = 60u8; bomb[bp + 1usize] = 97u8; bomb[bp + 2usize] = 62u8; bp = bp + 3usize
    }
    for _d in 0usize..135usize {
      bomb[bp] = 60u8; bomb[bp + 1usize] = 47u8; bomb[bp + 2usize] = 97u8; bomb[bp + 3usize] = 62u8; bp = bp + 4usize
    }
    st_run_parse_bytes(bomb, bp, ERR_DEPTH, h, pass_cnt, fail_cnt, "19_depth_bomb_reject")

    // XPath 1.0 test fixture
    let cat_xml: str = "<catalog ver=\"2\"><item id=\"i1\" sku=\"PX-100\" stock=\"yes\"><title>Phase Core</title><price>30</price></item><item id=\"i2\" sku=\"AB-200\" stock=\"no\"><title>Legacy Tool</title><price>15</price></item><item id=\"i3\" sku=\"PX-300\" stock=\"yes\"><title>Phase XML</title><price>45</price></item></catalog>"

    // 20. Absolute path + positional [1] and [last()]
    st_run_xpath(cat_xml, "/catalog/item[1]/title/text()", OK, "Phase Core", h, pass_cnt, fail_cnt, "20_xp_pos1")
    st_run_xpath(cat_xml, "/catalog/item[last()]/@id", OK, "i3", h, pass_cnt, fail_cnt, "21_xp_last_attr")
    // 22. Descendant // + attribute predicate + text()
    st_run_xpath(cat_xml, "//item[@id='i2']/title/text()", OK, "Legacy Tool", h, pass_cnt, fail_cnt, "22_xp_desc_attr")
    // 23. Numeric predicate + count()
    st_run_xpath(cat_xml, "count(//item[price > 25])", OK, "2", h, pass_cnt, fail_cnt, "23_xp_count_gt")
    // 24. sum()
    st_run_xpath(cat_xml, "sum(//item/price)", OK, "90", h, pass_cnt, fail_cnt, "24_xp_sum")
    // 25. contains() + starts-with() + and
    st_run_xpath(cat_xml, "count(//item[contains(title, 'Phase') and starts-with(@sku, 'PX-')])", OK, "2", h, pass_cnt, fail_cnt, "25_xp_contains_sw")
    // 26. Axes: child::, attribute::, parent::, following-sibling::, descendant::
    st_run_xpath(cat_xml, "/catalog/child::item[1]/following-sibling::item[@stock='yes']/attribute::sku", OK, "PX-300", h, pass_cnt, fail_cnt, "26_xp_axes_fsib")
    st_run_xpath(cat_xml, "//price[text()='45']/parent::item/@id", OK, "i3", h, pass_cnt, fail_cnt, "27_xp_parent_axis")
    // 28. string-length(), not(), union |, wildcard *
    st_run_xpath(cat_xml, "string-length(//item[not(@stock='no')][2]/title)", OK, "9", h, pass_cnt, fail_cnt, "28_xp_strlen_not")
    st_run_xpath(cat_xml, "count(//item[1] | //item[1] | //catalog/@ver)", OK, "2", h, pass_cnt, fail_cnt, "29_xp_union_dedup")
    st_run_xpath(cat_xml, "count(/catalog/*[descendant::price >= 30])", OK, "2", h, pass_cnt, fail_cnt, "30_xp_wild_desc")
    // 31. Fail-closed invalid XPath function
    st_run_xpath(cat_xml, "bogus(//item)", ERR_XPATH_FUNC, "", h, pass_cnt, fail_cnt, "31_xp_bad_func")

    let tot: usize = pass_cnt[0usize] + fail_cnt[0usize]
    if fail_cnt[0usize] > 0usize {
      stderr_str("phase_xml selftest FAILED\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("phase_xml selftest PASS")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass_cnt[0usize] as u64)
    stdout_str("/"); stdout_u64(tot as u64)
    stdout_str(" digest="); stdout_hex64(h[0usize])
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 9. Deterministic Heavy XML Corpus Generator & Matched-Core Benchmark
// ============================================================================

const BENCH_N_CHUNKS: usize = 120usize
const BENCH_N_QUERIES: usize = 5usize

fn bench_query_str(qi: usize) -> str {
  if qi == 0usize { return "count(//item[@stock='yes' and price > 25])" }
  if qi == 1usize { return "sum(//item[contains(title, 'Phase')]/price)" }
  if qi == 2usize { return "//item[starts-with(@sku, 'PX-')][1]/title/text()" }
  if qi == 3usize { return "count(//item[1]/following-sibling::item[@featured='1'])" }
  "count(//item[not(price < 20)] | //meta/@version)"
}

fn gdict_put(gbuf: &mut [u8], glen_box: &mut [usize], goff: &mut [usize], glen: &mut [usize], idx: usize, s: str) -> ()
  requires glen_box.len() >= 1usize
{
  let c: usize = glen_box[0usize]
  let n: usize = s.len()
  for i in 0usize..n { gbuf[c + i] = str_byte(s, i) }
  goff[idx] = c
  glen[idx] = n
  glen_box[0usize] = c + n
}

fn gen_append_dict(buf: &mut [u8], pos: &mut [usize], gbuf: &[u8], goff: &[usize], glen: &[usize], idx: usize) -> ()
  requires pos.len() >= 1usize && goff.len() >= 24usize && glen.len() >= 24usize && idx < 24usize
{
  let c: usize = pos[0usize]
  let o: usize = goff[idx]
  let n: usize = glen[idx]
  if c + n <= buf.len() && o + n <= gbuf.len() {
    copy_bytes_fast(buf, c, gbuf, o, n)
    pos[0usize] = c + n
  }
}

fn gen_append_u64(buf: &mut [u8], pos: &mut [usize], v: u64) -> ()
  requires pos.len() >= 1usize
{
  let c: usize = pos[0usize]
  if c + 24usize <= buf.len() {
    let n: usize = write_u64_dec(buf, c, v)
    pos[0usize] = c + n
  }
}

// Generates a realistic ~2.7 KiB namespaced XML catalog document (~16 items,
// 80+ elements/text nodes, CDATA, comments, entities, namespaces) deterministically
// from doc_id. 20,000 docs = ~54 MiB XML, ~1.9M DOM nodes!
fn generate_bench_doc(doc_id: usize, gbuf: &[u8], goff: &[usize], glen: &[usize], buf: &mut [u8], pos: &mut [usize]) -> usize
  requires pos.len() >= 1usize && goff.len() >= 24usize && glen.len() >= 24usize
{
  pos[0usize] = 0usize
  let ver: u64 = ((doc_id % 5usize) + 1usize) as u64
  gen_append_dict(buf, pos, gbuf, goff, glen, 0usize)
  gen_append_dict(buf, pos, gbuf, goff, glen, 1usize)
  gen_append_dict(buf, pos, gbuf, goff, glen, 2usize)
  gen_append_u64(buf, pos, doc_id as u64)
  gen_append_dict(buf, pos, gbuf, goff, glen, 3usize)
  gen_append_dict(buf, pos, gbuf, goff, glen, 4usize)
  gen_append_u64(buf, pos, ver)
  gen_append_dict(buf, pos, gbuf, goff, glen, 5usize)
  gen_append_u64(buf, pos, ver)
  gen_append_dict(buf, pos, gbuf, goff, glen, 6usize)

  for k in 0usize..16usize {
    let seed: usize = doc_id * 31usize + k * 17usize
    let is_phase: bool = (seed % 3usize) == 0usize
    let is_stock: bool = (seed % 4usize) != 0usize
    let is_feat: bool = (seed % 5usize) == 0usize
    let price: u64 = (10usize + (seed % 45usize)) as u64
    let is_px: bool = ((seed + k) % 3usize) == 0usize

    gen_append_dict(buf, pos, gbuf, goff, glen, 7usize)
    gen_append_u64(buf, pos, (doc_id * 16usize + k) as u64)
    gen_append_dict(buf, pos, gbuf, goff, glen, 8usize)
    if is_px { gen_append_dict(buf, pos, gbuf, goff, glen, 9usize) } else { gen_append_dict(buf, pos, gbuf, goff, glen, 10usize) }
    gen_append_u64(buf, pos, (1000usize + (seed % 9000usize)) as u64)
    gen_append_dict(buf, pos, gbuf, goff, glen, 11usize)
    if is_stock { gen_append_dict(buf, pos, gbuf, goff, glen, 12usize) } else { gen_append_dict(buf, pos, gbuf, goff, glen, 13usize) }
    gen_append_dict(buf, pos, gbuf, goff, glen, 14usize)
    if is_feat { gen_append_dict(buf, pos, gbuf, goff, glen, 15usize) } else { gen_append_dict(buf, pos, gbuf, goff, glen, 16usize) }
    gen_append_dict(buf, pos, gbuf, goff, glen, 17usize)
    if is_phase {
      gen_append_dict(buf, pos, gbuf, goff, glen, 18usize)
    } else {
      gen_append_dict(buf, pos, gbuf, goff, glen, 19usize)
    }
    gen_append_u64(buf, pos, k as u64)
    gen_append_dict(buf, pos, gbuf, goff, glen, 20usize)
    gen_append_u64(buf, pos, price)
    gen_append_dict(buf, pos, gbuf, goff, glen, 21usize)
    gen_append_u64(buf, pos, (seed % 99usize) as u64)
    gen_append_dict(buf, pos, gbuf, goff, glen, 22usize)
  }
  gen_append_dict(buf, pos, gbuf, goff, glen, 23usize)
  pos[0usize]
}

fn bench_chunk_worker(
  slot: usize, s_doc: usize, e_doc: usize,
  gbuf: &[u8], goff: &[usize], glen: &[usize],
  qbuf: &[u8], q_off: &[usize], q_len: &[usize],
  xa_kind: &[u8], xa_a: &[u32], xa_b: &[u32], xa_c: &[u32], xa_d: &[u32],
  xa_e: &[u32], xa_fc: &[u32], xa_f64: &[f64], xa_list: &[u32], q_root: &[u32],
  c_bytes: &mut [u64], c_nodes: &mut [u64], c_matches: &mut [u64], c_hash: &mut [u64]
) -> ()
  requires(goff.len() >= 24usize)
  requires(glen.len() >= 24usize) {
  region wr {
    let mut doc = alloc<u8>(8192usize) in wr
    let mut doc_pos = alloc<usize>(1usize) in wr
    let mut pool = alloc<u8>(16384usize) in wr
    let mut plen = alloc<usize>(1usize) in wr
    let mut n_kind = alloc<u8>(256usize) in wr
    let mut n_par = alloc<u32>(256usize) in wr
    let mut n_fc = alloc<u32>(256usize) in wr
    let mut n_lc = alloc<u32>(256usize) in wr
    let mut n_next = alloc<u32>(256usize) in wr
    let mut n_prev = alloc<u32>(256usize) in wr
    let mut n_no = alloc<u32>(256usize) in wr
    let mut n_nl = alloc<u32>(256usize) in wr
    let mut n_nso = alloc<u32>(256usize) in wr
    let mut n_nsl = alloc<u32>(256usize) in wr
    let mut n_pxo = alloc<u32>(256usize) in wr
    let mut n_pxl = alloc<u32>(256usize) in wr
    let mut n_as = alloc<u32>(256usize) in wr
    let mut n_ac = alloc<u32>(256usize) in wr
    let mut n_nodes = alloc<usize>(1usize) in wr
    let mut a_own = alloc<u32>(256usize) in wr
    let mut a_no = alloc<u32>(256usize) in wr
    let mut a_nl = alloc<u32>(256usize) in wr
    let mut a_nso = alloc<u32>(256usize) in wr
    let mut a_nsl = alloc<u32>(256usize) in wr
    let mut a_vo = alloc<u32>(256usize) in wr
    let mut a_vl = alloc<u32>(256usize) in wr
    let mut n_attrs = alloc<usize>(1usize) in wr

    let mut ns_buf = alloc<u32>(1024usize) in wr
    let mut ns_top = alloc<usize>(1usize) in wr
    let mut xpool = alloc<u8>(8192usize) in wr
    let mut xplen = alloc<usize>(1usize) in wr
    let mut ot = alloc<u8>(1usize) in wr
    let mut ob = alloc<bool>(1usize) in wr
    let mut of = alloc<f64>(1usize) in wr
    let mut oso = alloc<usize>(1usize) in wr
    let mut osl = alloc<usize>(1usize) in wr
    let mut onss = alloc<usize>(1usize) in wr
    let mut onsl = alloc<usize>(1usize) in wr
    let mut so = alloc<usize>(1usize) in wr
    let mut sln = alloc<usize>(1usize) in wr
    let mut sc_so2 = alloc<usize>(1usize) in wr
    let mut sc_sl2 = alloc<usize>(1usize) in wr
    let mut sc_okb = alloc<bool>(1usize) in wr

    let mut ent_no = alloc<u32>(MAX_ENTITIES) in wr
    let mut ent_nl = alloc<u32>(MAX_ENTITIES) in wr
    let mut ent_vo = alloc<u32>(MAX_ENTITIES) in wr
    let mut ent_vl = alloc<u32>(MAX_ENTITIES) in wr
    let mut n_ent = alloc<usize>(1usize) in wr
    let mut ent_budget = alloc<usize>(1usize) in wr
    let mut ns_po = alloc<u32>(MAX_NS_BINDINGS) in wr
    let mut ns_pl = alloc<u32>(MAX_NS_BINDINGS) in wr
    let mut ns_uo = alloc<u32>(MAX_NS_BINDINGS) in wr
    let mut ns_ul = alloc<u32>(MAX_NS_BINDINGS) in wr
    let mut stk_node = alloc<u32>(MAX_XML_DEPTH + 2usize) in wr
    let mut stk_ns_mark = alloc<usize>(MAX_XML_DEPTH + 2usize) in wr
    let mut stk_raw_off = alloc<u32>(MAX_XML_DEPTH + 2usize) in wr
    let mut stk_raw_len = alloc<u32>(MAX_XML_DEPTH + 2usize) in wr
    let mut ra_no = alloc<u32>(64usize) in wr
    let mut ra_nl = alloc<u32>(64usize) in wr
    let mut ra_vo = alloc<u32>(64usize) in wr
    let mut ra_vl = alloc<u32>(64usize) in wr
    let mut col_box = alloc<usize>(1usize) in wr
    let mut uo_box = alloc<u32>(1usize) in wr
    let mut ul_box = alloc<u32>(1usize) in wr
    let mut dt_pos = alloc<usize>(1usize) in wr

    let mut l_bytes: u64 = 0u64
    let mut l_nodes: u64 = 0u64
    let mut l_matches: u64 = 0u64
    let mut lh: u64 = FNV_OFFSET

    for d in s_doc..e_doc {
      let dlen: usize = generate_bench_doc(d, gbuf, goff, glen, doc, doc_pos)
      l_bytes = l_bytes + (dlen as u64)
      let prc: i32 = xml_parse_scratch(
        doc, dlen, pool, plen,
        n_kind, n_par, n_fc, n_lc, n_next, n_prev,
        n_no, n_nl, n_nso, n_nsl, n_pxo, n_pxl, n_as, n_ac, n_nodes,
        a_own, a_no, a_nl, a_nso, a_nsl, a_vo, a_vl, n_attrs,
        ent_no, ent_nl, ent_vo, ent_vl, n_ent, ent_budget,
        ns_po, ns_pl, ns_uo, ns_ul,
        stk_node, stk_ns_mark, stk_raw_off, stk_raw_len,
        ra_no, ra_nl, ra_vo, ra_vl, col_box, uo_box, ul_box, dt_pos
      )
      if prc != OK {
        lh = fnv1a_u64(lh, 999999u64)
      } else {
        l_nodes = l_nodes + (n_nodes[0usize] as u64)
        for qi in 0usize..BENCH_N_QUERIES {
          ns_top[0usize] = 0usize
          xplen[0usize] = 0usize
          let qs: usize = q_off[qi]
          let ql: usize = q_len[qi]
          let erc: i32 = xp_eval_node(
            q_root[qi], 0u32, 1usize, 1usize, 0usize,
            &qbuf[qs..(qs + ql)],
            xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list,
            pool, n_kind, n_par, n_fc, n_next, n_prev, n_no, n_nl, n_pxo, n_pxl, n_as, n_ac,
            a_own, a_no, a_nl, a_vo, a_vl, ns_buf, ns_top, xpool, xplen,
            ot, ob, of, oso, osl, onss, onsl, so, sln, sc_so2, sc_sl2, sc_okb
          )
          if erc == OK {
            if ot[0usize] == XV_NUM {
              let iv: u64 = of[0usize] as u64
              l_matches = l_matches + iv
              lh = fnv1a_u64(lh, iv)
            } else if ot[0usize] == XV_NODESET {
              l_matches = l_matches + (onsl[0usize] as u64)
              if onsl[0usize] > 0usize {
                let _ok: bool = xp_node_string(ns_buf[onss[0usize]], pool, n_kind, n_fc, n_next, n_no, n_nl, a_vo, a_vl, xpool, xplen, so, sln)
                lh = fnv1a_slice(lh, xpool, so[0usize], sln[0usize])
              }
            }
          }
        }
      }
    }
    c_bytes[slot] = l_bytes
    c_nodes[slot] = l_nodes
    c_matches[slot] = l_matches
    c_hash[slot] = lh
  }
}

fn cmd_bench(n_docs: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let t0: u64 = now_ns()
    // Pre-compile the 5 XPath queries into shared flat AST
    let mut qbuf = alloc<u8>(1024usize) in br
    let mut q_off = alloc<usize>(BENCH_N_QUERIES) in br
    let mut q_len = alloc<usize>(BENCH_N_QUERIES) in br
    let mut q_root = alloc<u32>(BENCH_N_QUERIES) in br
    let mut xa_kind = alloc<u8>(MAX_XPATH_AST) in br
    let mut xa_a = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_b = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_c = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_d = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_e = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_fc = alloc<u32>(MAX_XPATH_AST) in br
    let mut xa_f64 = alloc<f64>(MAX_XPATH_AST) in br
    let mut n_ast = alloc<usize>(1usize) in br
    let mut xa_list = alloc<u32>(MAX_XPATH_AST) in br
    let mut n_list = alloc<usize>(1usize) in br
    n_ast[0usize] = 0usize; n_list[0usize] = 0usize

    let mut qpos: usize = 0usize
    let mut loc_kind = alloc<u8>(256usize) in br
    let mut loc_a = alloc<u32>(256usize) in br
    let mut loc_b = alloc<u32>(256usize) in br
    let mut loc_c = alloc<u32>(256usize) in br
    let mut loc_d = alloc<u32>(256usize) in br
    let mut loc_e = alloc<u32>(256usize) in br
    let mut loc_fc = alloc<u32>(256usize) in br
    let mut loc_f64 = alloc<f64>(256usize) in br
    let mut loc_nast = alloc<usize>(1usize) in br
    let mut loc_list = alloc<u32>(256usize) in br
    let mut loc_nlist = alloc<usize>(1usize) in br
    let mut loc_root = alloc<u32>(1usize) in br

    for qi in 0usize..BENCH_N_QUERIES {
      let qs: str = bench_query_str(qi)
      let ql: usize = qs.len()
      if qi >= q_off.len() || qi >= q_len.len() || qpos + ql > qbuf.len() { return 1i32 }
      q_off[qi] = qpos; q_len[qi] = ql
      let qbase: usize = qpos
      for i in 0usize..ql {
        let qi_pos: usize = qbase + i
        if qi_pos < qbuf.len() { qbuf[qi_pos] = str_byte(qs, i) }
      }
      qpos = qpos + ql

      let crc: i32 = xp_compile(
        &qbuf[qbase..(qbase + ql)], ql,
        loc_kind, loc_a, loc_b, loc_c, loc_d, loc_e, loc_fc, loc_f64, loc_nast,
        loc_list, loc_nlist, loc_root
      )
      if crc != OK {
        stderr_str("phase_xml bench: query compile failed\n")
        return 1i32
      }
      // Relocate AST nodes & list entries into combined flat AST
      let abase: usize = n_ast[0usize]
      let lbase: usize = n_list[0usize]
      let na: usize = loc_nast[0usize]
      let nl: usize = loc_nlist[0usize]
      for i in 0usize..na {
        let dst_i: usize = abase + i
        if i >= loc_kind.len() || i >= loc_a.len() || i >= loc_b.len() || i >= loc_c.len() ||
           i >= loc_d.len() || i >= loc_e.len() || i >= loc_fc.len() || i >= loc_f64.len() ||
           dst_i >= xa_kind.len() || dst_i >= xa_a.len() || dst_i >= xa_b.len() || dst_i >= xa_c.len() ||
           dst_i >= xa_d.len() || dst_i >= xa_e.len() || dst_i >= xa_fc.len() || dst_i >= xa_f64.len() { return 1i32 }
        let k: u8 = loc_kind[i]
        let la_i: u32 = loc_a[i]
        let lb_i: u32 = loc_b[i]
        let le_i: u32 = loc_e[i]
        let lfc_i: u32 = loc_fc[i]
        xa_kind[dst_i] = k
        xa_a[dst_i] = la_i
        xa_b[dst_i] = lb_i
        xa_c[dst_i] = loc_c[i]
        xa_d[dst_i] = loc_d[i]
        xa_e[dst_i] = le_i
        xa_fc[dst_i] = lfc_i
        xa_f64[dst_i] = loc_f64[i]
        if k == XA_UNION || k == XA_OR || k == XA_AND || k == XA_CMP || k == XA_ADD || k == XA_SUB || k == XA_MUL || k == XA_DIV || k == XA_MOD {
          xa_a[dst_i] = la_i + (abase as u32)
          xa_b[dst_i] = lb_i + (abase as u32)
        } else if k == XA_NEG {
          xa_a[dst_i] = la_i + (abase as u32)
        } else if k == XA_PATH || k == XA_CALL {
          xa_b[dst_i] = lb_i + (lbase as u32)
        } else if k == XA_STEP {
          if lfc_i > 0u32 { xa_e[dst_i] = le_i + (lbase as u32) }
        }
      }
      for i in 0usize..nl {
        let li: usize = lbase + i
        if li >= xa_list.len() || i >= loc_list.len() { return 1i32 }
        xa_list[li] = loc_list[i] + (abase as u32)
      }
      q_root[qi] = loc_root[0usize] + (abase as u32)
      n_ast[0usize] = abase + na
      n_list[0usize] = lbase + nl
    }
    let t1: u64 = now_ns()

    let mut gbuf = alloc<u8>(1024usize) in br
    let mut gbuf_len = alloc<usize>(1usize) in br
    let mut goff = alloc<usize>(24usize) in br
    let mut glen = alloc<usize>(24usize) in br
    gbuf_len[0usize] = 0usize
    gdict_put(gbuf, gbuf_len, goff, glen, 0usize, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
    gdict_put(gbuf, gbuf_len, goff, glen, 1usize, "<feed xmlns=\"urn:phase:catalog\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">")
    gdict_put(gbuf, gbuf_len, goff, glen, 2usize, "<!-- batch doc ")
    gdict_put(gbuf, gbuf_len, goff, glen, 3usize, " -->")
    gdict_put(gbuf, gbuf_len, goff, glen, 4usize, "<meta version=\"")
    gdict_put(gbuf, gbuf_len, goff, glen, 5usize, "\" dc:creator=\"builder\"><dc:source>catalog&amp;v")
    gdict_put(gbuf, gbuf_len, goff, glen, 6usize, "</dc:source></meta><items>")
    gdict_put(gbuf, gbuf_len, goff, glen, 7usize, "<item id=\"")
    gdict_put(gbuf, gbuf_len, goff, glen, 8usize, "\" sku=\"")
    gdict_put(gbuf, gbuf_len, goff, glen, 9usize, "PX-")
    gdict_put(gbuf, gbuf_len, goff, glen, 10usize, "AB-")
    gdict_put(gbuf, gbuf_len, goff, glen, 11usize, "\" stock=\"")
    gdict_put(gbuf, gbuf_len, goff, glen, 12usize, "yes")
    gdict_put(gbuf, gbuf_len, goff, glen, 13usize, "no")
    gdict_put(gbuf, gbuf_len, goff, glen, 14usize, "\" featured=\"")
    gdict_put(gbuf, gbuf_len, goff, glen, 15usize, "1")
    gdict_put(gbuf, gbuf_len, goff, glen, 16usize, "0")
    gdict_put(gbuf, gbuf_len, goff, glen, 17usize, "\"><title>")
    gdict_put(gbuf, gbuf_len, goff, glen, 18usize, "Phase Engine &#x26; Kit ")
    gdict_put(gbuf, gbuf_len, goff, glen, 19usize, "Standard Module &amp; Part ")
    gdict_put(gbuf, gbuf_len, goff, glen, 20usize, "</title><price>")
    gdict_put(gbuf, gbuf_len, goff, glen, 21usize, "</price><note><![CDATA[rev=")
    gdict_put(gbuf, gbuf_len, goff, glen, 22usize, "]]></note></item>")
    gdict_put(gbuf, gbuf_len, goff, glen, 23usize, "</items></feed>")

    let mut c_bytes = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_nodes = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_matches = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_hash = alloc<u64>(BENCH_N_CHUNKS) in br
    for i in 0usize..BENCH_N_CHUNKS {
      c_bytes[i] = 0u64; c_nodes[i] = 0u64; c_matches[i] = 0u64; c_hash[i] = FNV_OFFSET
    }

    if jobs <= 1usize {
      for ci in 0usize..BENCH_N_CHUNKS {
        let s: usize = (ci * n_docs) / BENCH_N_CHUNKS
        let e: usize = ((ci + 1usize) * n_docs) / BENCH_N_CHUNKS
        bench_chunk_worker(
          ci, s, e, gbuf, goff, glen, qbuf, q_off, q_len,
          xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list, q_root,
          c_bytes, c_nodes, c_matches, c_hash
        )
      }
    } else {
      #tile(120)
      par for ci in 0usize..BENCH_N_CHUNKS {
        region loc {
          let s: usize = (ci * n_docs) / BENCH_N_CHUNKS
          let e: usize = ((ci + 1usize) * n_docs) / BENCH_N_CHUNKS
          let mut lb = alloc<u64>(1usize) in loc
          let mut ln = alloc<u64>(1usize) in loc
          let mut lm = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          bench_chunk_worker(
            0usize, s, e, gbuf, goff, glen, qbuf, q_off, q_len,
            xa_kind, xa_a, xa_b, xa_c, xa_d, xa_e, xa_fc, xa_f64, xa_list, q_root,
            lb, ln, lm, lh
          )
          c_bytes[ci] = lb[0usize]
          c_nodes[ci] = ln[0usize]
          c_matches[ci] = lm[0usize]
          c_hash[ci] = lh[0usize]
        }
      }
    }
    let t2: u64 = now_ns()

    let mut tot_bytes: u64 = 0u64
    let mut tot_nodes: u64 = 0u64
    let mut tot_matches: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for ci in 0usize..BENCH_N_CHUNKS {
      tot_bytes = tot_bytes + c_bytes[ci]
      tot_nodes = tot_nodes + c_nodes[ci]
      tot_matches = tot_matches + c_matches[ci]
      digest = fnv1a_u64(digest, c_hash[ci])
    }
    let compile_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let eval_ms: f64 = ((t2 - t1) as f64) / 1000000.0f64
    let mib_s: f64 = if eval_ms > 0.0f64 { ((tot_bytes as f64) / (1048576.0f64)) / (eval_ms / 1000.0f64) } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_xml bench")
    stdout_esc(color, "[0m")
    stdout_str(" docs="); stdout_u64(n_docs as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" bytes="); stdout_u64(tot_bytes)
    stdout_str(" nodes="); stdout_u64(tot_nodes)
    stdout_str(" matches="); stdout_u64(tot_matches)
    stdout_str(" compile_ms="); stdout_f64_2(compile_ms)
    stdout_str(" eval_ms="); stdout_f64_2(eval_ms)
    stdout_str(" mib_s="); stdout_f64_2(mib_s)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 10. CLI Commands & Entrypoint
// ============================================================================

const MAX_XML_FILE_BYTES: usize = 67108864usize

fn read_file_size(path_buf: &[u8], path_len: usize, out_sz: &mut [usize]) -> i32
  requires out_sz.len() >= 1usize
{
  if path_len > path_buf.len() { return ERR_IO }
  let fd: i32 = open_ro(&path_buf[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  if sz < 0i64 { return ERR_IO }
  if (sz as usize) > MAX_XML_FILE_BYTES { return ERR_CAPACITY }
  out_sz[0usize] = sz as usize
  OK
}

fn read_file_bytes(path_buf: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if path_len > path_buf.len() { return ERR_IO }
  let fd: i32 = open_ro(&path_buf[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let want: usize = sz as usize
  while got < want && want <= out.len() {
    let r: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn cmd_parse_or_canon(xml: &[u8], xml_len: usize, do_canon: bool, color: bool) -> i32 {
  region cr {
    let dom_cap: usize = xml_len / 2usize + 1024usize
    let pool_cap: usize = xml_len * 2usize + 65536usize
    let out_cap: usize = if do_canon { pool_cap } else { 4096usize }
    let mut out = alloc<u8>(out_cap) in cr
    let mut olen = alloc<usize>(1usize) in cr
    let mut n_nodes = alloc<usize>(1usize) in cr
    let mut n_attrs = alloc<usize>(1usize) in cr
    let rc: i32 = parse_exec_to_buf(xml, xml_len, dom_cap, pool_cap, do_canon, out, olen, n_nodes, n_attrs)
    if rc != OK {
      stderr_str("phase_xml error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    if do_canon {
      stdout_bytes(out, 0usize, olen[0usize])
      stdout_str("\n")
      return 0i32
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("OK")
    stdout_esc(color, "[0m")
    stdout_str(" nodes="); stdout_u64(n_nodes[0usize] as u64)
    stdout_str(" attrs="); stdout_u64(n_attrs[0usize] as u64)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_xpath(xml: &[u8], xml_len: usize, q: &[u8], q_len: usize, color: bool) -> i32 {
  region xr {
    let dom_cap: usize = xml_len / 2usize + 1024usize
    let pool_cap: usize = xml_len * 2usize + 65536usize
    let xp_cap: usize = xml_len * 4usize + 65536usize
    let mut res_buf = alloc<u8>(xp_cap) in xr
    let mut res_len = alloc<usize>(1usize) in xr
    let rc: i32 = xpath_exec_to_buf(xml, xml_len, q, q_len, dom_cap, pool_cap, dom_cap, xp_cap, 10u8, res_buf, res_len)
    if rc != OK {
      stderr_str("phase_xml error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[38;2;240;240;255m")
    stdout_bytes(res_buf, 0usize, res_len[0usize])
    stdout_esc(color, "[0m")
    stdout_str("\n")
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_xml - Pure-Phase Strict XML 1.0 + Namespaces Parser & XPath 1.0 Engine\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_xml parse <xml | --file path> [--no-color]\n")
  stdout_str("  phase_xml canon <xml | --file path> [--no-color]\n")
  stdout_str("  phase_xml xpath <expr> <xml | --file path> [--no-color]\n")
  stdout_str("  phase_xml selftest [--no-color]\n")
  stdout_str("  phase_xml bench [--docs 20000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut arg1 = alloc<u8>(65536usize) in mr
    let mut arg1_len: usize = 0usize
    let mut arg2 = alloc<u8>(65536usize) in mr
    let mut arg2_len: usize = 0usize
    let mut fpath = alloc<u8>(4096usize) in mr
    let mut fpath_len: usize = 0usize
    let mut n_docs: usize = 20000usize
    let mut jobs: usize = 1usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_xml: --file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let fni: i64 = cli_arg_bytes(ai, fpath)
        fpath_len = if fni < 0i64 { 0usize } else { fni as usize }
      } else if arg_eq(tmp, n, "--docs") {
        if ai + 1usize >= argc { stderr_str("phase_xml: --docs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_xml: invalid --docs\n"); return 2i32 }
        n_docs = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_xml: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_xml: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_xml: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_xml: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if arg1_len == 0usize {
        for i in 0usize..n { arg1[i] = tmp[i] }
        arg1_len = n
      } else if arg2_len == 0usize {
        for i in 0usize..n { arg2[i] = tmp[i] }
        arg2_len = n
      } else {
        stderr_str("phase_xml: unexpected argument\n")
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
      return cmd_bench(n_docs, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "parse") || arg_eq(cmd, cmd_len, "canon") {
      let do_canon: bool = arg_eq(cmd, cmd_len, "canon")
      if fpath_len > 0usize {
        let mut fsz = alloc<usize>(1usize) in mr
        let src: i32 = read_file_size(fpath, fpath_len, fsz)
        if src != OK { stderr_str("phase_xml error: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
        let fcap: usize = if fsz[0usize] > 0usize { fsz[0usize] } else { 1usize }
        let mut fbuf = alloc<u8>(fcap) in mr
        let mut flen = alloc<usize>(1usize) in mr
        let rrc: i32 = read_file_bytes(fpath, fpath_len, fbuf, flen)
        if rrc != OK { stderr_str("phase_xml error: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
        return cmd_parse_or_canon(fbuf, flen[0usize], do_canon, color)
      }
      if arg1_len == 0usize { stderr_str("phase_xml: missing XML input\n"); return 2i32 }
      return cmd_parse_or_canon(arg1, arg1_len, do_canon, color)
    }
    if arg_eq(cmd, cmd_len, "xpath") {
      if arg1_len == 0usize { stderr_str("phase_xml: xpath requires expression\n"); return 2i32 }
      if fpath_len > 0usize {
        let mut fsz = alloc<usize>(1usize) in mr
        let src: i32 = read_file_size(fpath, fpath_len, fsz)
        if src != OK { stderr_str("phase_xml error: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
        let fcap: usize = if fsz[0usize] > 0usize { fsz[0usize] } else { 1usize }
        let mut fbuf = alloc<u8>(fcap) in mr
        let mut flen = alloc<usize>(1usize) in mr
        let rrc: i32 = read_file_bytes(fpath, fpath_len, fbuf, flen)
        if rrc != OK { stderr_str("phase_xml error: "); stderr_str(err_name(rrc)); stderr_str("\n"); return 1i32 }
        return cmd_xpath(fbuf, flen[0usize], arg1, arg1_len, color)
      }
      if arg2_len == 0usize { stderr_str("phase_xml: xpath requires XML input\n"); return 2i32 }
      return cmd_xpath(arg2, arg2_len, arg1, arg1_len, color)
    }
    stderr_str("phase_xml: unknown command\n")
    return 2i32
  }
}
