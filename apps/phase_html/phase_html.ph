// phase_html.ph
// Pure-Phase zero-unsafe WHATWG HTML5 tokenizer & tree builder, XSS sanitizer,
// and CSS Selector Level 4 parser & matcher with 15-core `par for` batching.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang native ARM64 linker + phase_rt
// runtime + macOS libSystem POSIX syscalls (open, lseek, read, close, getenv,
// strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// 1. Constants, Error Codes, Node Kinds, CSS Selector Opcodes
// ============================================================================

const OK: i32 = 0i32
const ERR_NUL: i32 = -1i32
const ERR_DEPTH: i32 = -2i32
const ERR_CAPACITY: i32 = -3i32
const ERR_BAD_SELECTOR: i32 = -4i32
const ERR_IO: i32 = -5i32

// DOM node kinds
const NODE_DOC: u8 = 0u8
const NODE_ELEM: u8 = 1u8
const NODE_TEXT: u8 = 2u8
const NODE_COMMENT: u8 = 3u8
const NODE_DOCTYPE: u8 = 4u8

const NO_NODE: u32 = 4294967295u32

// CSS combinators
const COMB_NONE: u8 = 0u8
const COMB_DESC: u8 = 1u8
const COMB_CHILD: u8 = 2u8
const COMB_ADJ: u8 = 3u8
const COMB_SIB: u8 = 4u8

// CSS simple selector kinds
const SIMP_ANY: u8 = 0u8
const SIMP_TAG: u8 = 1u8
const SIMP_ID: u8 = 2u8
const SIMP_CLASS: u8 = 3u8
const SIMP_ATTR_EXISTS: u8 = 4u8
const SIMP_ATTR_EQ: u8 = 5u8
const SIMP_ATTR_PREFIX: u8 = 6u8
const SIMP_ATTR_SUFFIX: u8 = 7u8
const SIMP_ATTR_SUBSTR: u8 = 8u8
const SIMP_ATTR_WORD: u8 = 9u8
const SIMP_ATTR_DASH: u8 = 10u8
const SIMP_FIRST_CHILD: u8 = 11u8
const SIMP_LAST_CHILD: u8 = 12u8
const SIMP_NTH_CHILD: u8 = 13u8
const SIMP_EMPTY: u8 = 14u8
const SIMP_NOT: u8 = 15u8

// Limits
const MAX_DEPTH: usize = 128usize
const CSS_MAX_COMPLEX: usize = 32usize
const CSS_MAX_COMP: usize = 128usize
const CSS_MAX_SIMP: usize = 256usize
const CSS_MAX_STR: usize = 4096usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const BENCH_N_CHUNKS: usize = 120usize

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Hashing, Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_NUL { return "ERR_NUL" }
  if rc == ERR_DEPTH { return "ERR_DEPTH" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_SELECTOR { return "ERR_BAD_SELECTOR" }
  if rc == ERR_IO { return "ERR_IO" }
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

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, v)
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

fn fnv1a_bytes_zero(h_in: u64, buf: &[u8], len: usize) -> u64 {
  let blen: usize = buf.len()
  if len > blen { return h_in }
  let mut h: u64 = h_in
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let i1: usize = i + 1usize
    let i2: usize = i + 2usize
    let i3: usize = i + 3usize
    let i4: usize = i + 4usize
    let i5: usize = i + 5usize
    let i6: usize = i + 6usize
    let i7: usize = i + 7usize
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i1] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i2] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i3] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i4] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i5] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i6] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i7] as u64), FNV_PRIME)
    i = i + 8usize
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_bytes_seed(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let blen: usize = buf.len()
  if off >= blen || len == 0usize { return h_in }
  let avail: usize = blen - off
  let n: usize = if len < avail { len } else { avail }
  let end: usize = off + n
  if end > blen { return h_in }
  let mut h: u64 = h_in
  let mut i: usize = off
  while i + 4usize <= end {
    let i1: usize = i + 1usize
    let i2: usize = i + 2usize
    let i3: usize = i + 3usize
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i1] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i2] as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (buf[i3] as u64), FNV_PRIME)
    i = i + 4usize
  }
  while i < end {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  return fnv1a_bytes_seed(FNV_OFFSET, buf, off, len)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    let b: u64 = (v >> ((i * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, FNV_PRIME)
  }
  return h
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  return c
}

fn is_ws(c: u8) -> bool {
  return c <= 32u8 && ((0x100003600u64 >> (c as u64)) & 1u64) != 0u64
}

fn is_alpha(c: u8) -> bool {
  return (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8)
}

fn is_digit(c: u8) -> bool {
  return c >= 48u8 && c <= 57u8
}

fn is_alnum(c: u8) -> bool {
  return is_alpha(c) || is_digit(c)
}

fn is_css_ident_char(c: u8) -> bool {
  return is_alnum(c) || c == 45u8 || c == 95u8
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 65u8 + 10u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 97u8 + 10u8) as i32 }
  return -1i32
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
  if a_off >= a.len() || a_len > a.len() - a_off { return false }
  if b_off >= b.len() || b_len > b.len() - b_off { return false }
  if a[a_off] != b[b_off] { return false }
  if a_len == 1usize { return true }
  for i in 1usize..a_len {
    if a[a_off + i] != b[b_off + i] { return false }
  }
  return true
}

fn bytes_eq_same(buf: &[u8], a_off: usize, b_off: usize, len: usize) -> bool {
  if a_off > buf.len() || len > buf.len() - a_off { return false }
  if b_off > buf.len() || len > buf.len() - b_off { return false }
  for i in 0usize..len {
    if buf[a_off + i] != buf[b_off + i] { return false }
  }
  return true
}

fn bytes_eq_ci_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if ascii_lower(buf[off + i]) != str_byte(lit, i) { return false }
  }
  return true
}

fn pack_bytes_u64(buf: &[u8], off: usize, len: usize) -> u64 {
  let n: usize = if len < 8usize { len } else { 8usize }
  let mut v: u64 = 0u64
  for i in 0usize..n {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
  }
  return v
}

fn pack_ci_u64(buf: &[u8], off: usize, len: usize) -> u64 {
  let n: usize = if len < 8usize { len } else { 8usize }
  let mut v: u64 = 0u64
  for i in 0usize..n {
    v = v | ((ascii_lower(buf[off + i]) as u64) << ((i * 8usize) as u64))
  }
  return v
}

fn p2(a: u64, b: u64) -> u64 { return a | (b << 8u64) }
fn p3(a: u64, b: u64, c: u64) -> u64 { return a | (b << 8u64) | (c << 16u64) }
fn p4(a: u64, b: u64, c: u64, d: u64) -> u64 { return a | (b << 8u64) | (c << 16u64) | (d << 24u64) }
fn p5(a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 { return p4(a, b, c, d) | (e << 32u64) }
fn p6(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 { return p5(a, b, c, d, e) | (f << 40u64) }
fn p7(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 { return p6(a, b, c, d, e, f) | (g << 48u64) }
fn p8(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 { return p7(a, b, c, d, e, f, g) | (h << 56u64) }

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  return bytes_eq_str(buf, 0usize, len, lit)
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 || (v == 922337203685477580u64 && d > 7u64) { return -1i64 }
    v = v * 10u64 + d
  }
  return v as i64
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 {
    plen = plen + 1usize
  }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let rem: usize = need - got
    let n: i64 = read_fd_range(fd, &mut out[got..need], rem)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  got as i64
}

// ============================================================================
// 3. HTML5 Entity Decoder & Pool Append Helpers
// ============================================================================

fn pool_push_byte(pool: &mut [u8], plen: &mut [usize], b: u8) -> i32 {
  if plen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = plen[0usize]
  if p >= pool.len() { return ERR_CAPACITY }
  pool[p] = b
  plen[0usize] = p + 1usize
  return OK
}

fn pool_push_str(pool: &mut [u8], plen: &mut [usize], s: str) -> i32 {
  if plen.len() < 1usize { return ERR_CAPACITY }
  let n: usize = s.len()
  let p: usize = plen[0usize]
  if p > pool.len() || n > pool.len() - p { return ERR_CAPACITY }
  for i in 0usize..n {
    let dst_i: usize = p + i
    if dst_i >= pool.len() { return ERR_CAPACITY }
    pool[dst_i] = str_byte(s, i)
  }
  plen[0usize] = p + n
  return OK
}

fn pool_push_bytes(pool: &mut [u8], plen: &mut [usize], src: &[u8], off: usize, len: usize) -> i32 {
  if plen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = plen[0usize]
  if p > pool.len() || len > pool.len() - p { return ERR_CAPACITY }
  if off > src.len() || len > src.len() - off { return ERR_CAPACITY }
  for i in 0usize..len {
    let dst_i: usize = p + i
    let src_i: usize = off + i
    if dst_i >= pool.len() || src_i >= src.len() { return ERR_CAPACITY }
    pool[dst_i] = src[src_i]
  }
  plen[0usize] = p + len
  return OK
}

fn pool_push_utf8(pool: &mut [u8], plen: &mut [usize], cp_in: u32) -> i32 {
  if plen.len() < 1usize { return ERR_CAPACITY }
  let mut cp: u32 = cp_in
  if cp == 0u32 || (cp >= 55296u32 && cp <= 57343u32) || cp > 1114111u32 {
    cp = 65533u32 // U+FFFD replacement character
  }
  let p: usize = plen[0usize]
  if cp < 128u32 {
    if p >= pool.len() { return ERR_CAPACITY }
    pool[p] = cp as u8
    plen[0usize] = p + 1usize
    return OK
  }
  if cp < 2048u32 {
    let p1: usize = p + 1usize
    if p >= pool.len() || p1 >= pool.len() { return ERR_CAPACITY }
    pool[p] = (192u32 | (cp >> 6u32)) as u8
    pool[p1] = (128u32 | (cp & 63u32)) as u8
    plen[0usize] = p + 2usize
    return OK
  }
  if cp < 65536u32 {
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    if p >= pool.len() || p1 >= pool.len() || p2 >= pool.len() { return ERR_CAPACITY }
    pool[p] = (224u32 | (cp >> 12u32)) as u8
    pool[p1] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    pool[p2] = (128u32 | (cp & 63u32)) as u8
    plen[0usize] = p + 3usize
    return OK
  }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  if p >= pool.len() || p1 >= pool.len() || p2 >= pool.len() || p3 >= pool.len() { return ERR_CAPACITY }
  pool[p] = (240u32 | (cp >> 18u32)) as u8
  pool[p1] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
  pool[p2] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
  pool[p3] = (128u32 | (cp & 63u32)) as u8
  plen[0usize] = p + 4usize
  return OK
}

fn decode_entities(
  src: &[u8], off: usize, len: usize,
  pool: &mut [u8], plen: &mut [usize]
) -> i32 {
  if plen.len() < 1usize { return ERR_CAPACITY }
  let end: usize = off + len
  if end < off || end > src.len() { return ERR_CAPACITY }
  let cap: usize = pool.len()
  let mut p: usize = plen[0usize]
  let mut i: usize = off
  while i < end {
    let rem_src: usize = end - i
    let rem_cap: usize = if p <= cap { cap - p } else { 0usize }
    let fast_n: usize = if rem_src < rem_cap { rem_src } else { rem_cap }
    let mut k: usize = 0usize
    while k < fast_n {
      let si: usize = i + k
      let di: usize = p + k
      if si >= src.len() || di >= pool.len() { plen[0usize] = p + k; return ERR_CAPACITY }
      let c: u8 = src[si]
      if c == 38u8 { break }
      pool[di] = c
      k = k + 1usize
    }
    p = p + k
    i = i + k
    if i >= end { break }
    if src[i] != 38u8 {
      plen[0usize] = p
      return ERR_CAPACITY
    }
    plen[0usize] = p
    // Entity starting at i
    let i1: usize = i + 1usize
    if i1 < end && src[i1] == 35u8 { // '&#'
      let mut j: usize = i + 2usize
      if j < end {
        let cj: u8 = src[j]
        if cj == 120u8 || cj == 88u8 { // hex &#x / &#X
          j = j + 1usize
          let start_h: usize = j
          let mut cp: u32 = 0u32
          let mut overflow: bool = false
          while j < end {
            let hv: i32 = hex_val(src[j])
            if hv < 0i32 { break }
            if cp > 1114111u32 { overflow = true } else { cp = cp * 16u32 + (hv as u32) }
            j = j + 1usize
          }
          if j > start_h {
            if j < end {
              if src[j] == 59u8 { j = j + 1usize } // optional ';'
            }
            let final_cp: u32 = if overflow { 65533u32 } else { cp }
            let rc: i32 = pool_push_utf8(pool, plen, final_cp)
            if rc != OK { return rc }
            p = plen[0usize]
            i = j
          } else {
            if p >= pool.len() { return ERR_CAPACITY }
            pool[p] = 38u8; p = p + 1usize
            i = i + 1usize
          }
        } else { // decimal &#...
          let start_d: usize = j
          let mut cp: u32 = 0u32
          let mut overflow: bool = false
          while j < end {
            let dc: u8 = src[j]
            if !is_digit(dc) { break }
            let dv: u32 = (dc - 48u8) as u32
            if cp > 1114111u32 { overflow = true } else { cp = cp * 10u32 + dv }
            j = j + 1usize
          }
          if j > start_d {
            if j < end {
              if src[j] == 59u8 { j = j + 1usize } // optional ';'
            }
            let final_cp: u32 = if overflow { 65533u32 } else { cp }
            let rc: i32 = pool_push_utf8(pool, plen, final_cp)
            if rc != OK { return rc }
            p = plen[0usize]
            i = j
          } else {
            if p >= pool.len() { return ERR_CAPACITY }
            pool[p] = 38u8; p = p + 1usize
            i = i + 1usize
          }
        }
      } else {
        if p >= pool.len() { return ERR_CAPACITY }
        pool[p] = 38u8; p = p + 1usize
        i = i + 1usize
      }
    } else {
      // Named entity up to ';' (max 10 chars)
      let mut j: usize = i + 1usize
      let limit: usize = if i + 12usize < end { i + 12usize } else { end }
      while j < limit && j < end {
        if !is_alpha(src[j]) { break }
        j = j + 1usize
      }
      let mut matched: bool = false
      if j < end {
        if src[j] == 59u8 && j > i + 1usize {
          let nlen: usize = j - (i + 1usize)
          let noff: usize = i + 1usize
          let mut cp: u32 = 0u32
          if nlen >= 2usize && nlen <= 6usize {
            let pk: u64 = pack_bytes_u64(src, noff, nlen)
            if nlen == 2usize {
              if pk == p2(108u64, 116u64) { cp = 60u32; matched = true } // lt
              else if pk == p2(103u64, 116u64) { cp = 62u32; matched = true } // gt
            } else if nlen == 3usize {
              if pk == p3(97u64, 109u64, 112u64) { cp = 38u32; matched = true } // amp
            } else if nlen == 4usize {
              if pk == p4(113u64, 117u64, 111u64, 116u64) { cp = 34u32; matched = true } // quot
              else if pk == p4(97u64, 112u64, 111u64, 115u64) { cp = 39u32; matched = true } // apos
              else if pk == p4(110u64, 98u64, 115u64, 112u64) { cp = 160u32; matched = true } // nbsp
              else if pk == p4(99u64, 111u64, 112u64, 121u64) { cp = 169u32; matched = true } // copy
            } else if nlen == 5usize {
              if pk == p5(109u64, 100u64, 97u64, 115u64, 104u64) { cp = 8212u32; matched = true } // mdash
              else if pk == p5(110u64, 100u64, 97u64, 115u64, 104u64) { cp = 8211u32; matched = true } // ndash
            } else if nlen == 6usize {
              if pk == p6(104u64, 101u64, 108u64, 108u64, 105u64, 112u64) { cp = 8230u32; matched = true } // hellip
            }
          }
          if matched {
            let rc: i32 = pool_push_utf8(pool, plen, cp)
            if rc != OK { return rc }
            p = plen[0usize]
            i = j + 1usize
          }
        }
      }
      if !matched {
        if p >= pool.len() { return ERR_CAPACITY }
        pool[p] = 38u8; p = p + 1usize
        i = i + 1usize
      }
    }
  }
  plen[0usize] = p
  return OK
}

// ============================================================================
// 4. HTML5 Tag Classification & Flat-Arena Tree Builder
// ============================================================================

fn is_void_tag_pk(pk: u64, len: usize) -> bool {
  if len < 2usize || len > 6usize { return false }
  if len == 2usize {
    return pk == p2(98u64, 114u64) || pk == p2(104u64, 114u64) // br, hr
  }
  if len == 3usize {
    return pk == p3(105u64, 109u64, 103u64) || pk == p3(99u64, 111u64, 108u64) || pk == p3(119u64, 98u64, 114u64) // img, col, wbr
  }
  if len == 4usize {
    return pk == p4(109u64, 101u64, 116u64, 97u64) || pk == p4(108u64, 105u64, 110u64, 107u64) ||
           pk == p4(97u64, 114u64, 101u64, 97u64) || pk == p4(98u64, 97u64, 115u64, 101u64) // meta, link, area, base
  }
  if len == 5usize {
    return pk == p5(105u64, 110u64, 112u64, 117u64, 116u64) || pk == p5(101u64, 109u64, 98u64, 101u64, 100u64) ||
           pk == p5(112u64, 97u64, 114u64, 97u64, 109u64) || pk == p5(116u64, 114u64, 97u64, 99u64, 107u64) // input, embed, param, track
  }
  return pk == p6(115u64, 111u64, 117u64, 114u64, 99u64, 101u64) // source
}

fn is_void_tag(pool: &[u8], off: usize, len: usize) -> bool {
  if len < 2usize || len > 6usize { return false }
  return is_void_tag_pk(pack_bytes_u64(pool, off, len), len)
}

fn is_rawtext_tag_pk(pk: u64, len: usize) -> i32 {
  if len == 5usize && pk == p5(115u64, 116u64, 121u64, 108u64, 101u64) { return 1i32 } // style
  if len == 6usize && pk == p6(115u64, 99u64, 114u64, 105u64, 112u64, 116u64) { return 1i32 } // script
  if len == 8usize && pk == p8(116u64, 101u64, 120u64, 116u64, 97u64, 114u64, 101u64, 97u64) { return 2i32 } // textarea
  return 0i32
}

fn is_rawtext_tag(pool: &[u8], off: usize, len: usize) -> i32 {
  if len != 5usize && len != 6usize && len != 8usize { return 0i32 }
  return is_rawtext_tag_pk(pack_bytes_u64(pool, off, len), len)
}

fn closes_p_tag_pk(pool: &[u8], off: usize, len: usize, pk: u64) -> bool {
  if len == 1usize { return pool[off] == 112u8 } // p
  if len == 2usize {
    return pk == p2(104u64, 49u64) || pk == p2(104u64, 50u64) || pk == p2(104u64, 51u64) ||
           pk == p2(104u64, 52u64) || pk == p2(104u64, 53u64) || pk == p2(104u64, 54u64) ||
           pk == p2(117u64, 108u64) || pk == p2(111u64, 108u64) || pk == p2(108u64, 105u64) ||
           pk == p2(104u64, 114u64)
  }
  if len == 3usize {
    return pk == p3(100u64, 105u64, 118u64) || pk == p3(110u64, 97u64, 118u64) || pk == p3(112u64, 114u64, 101u64) // div, nav, pre
  }
  if len == 4usize {
    return pk == p4(109u64, 97u64, 105u64, 110u64) || pk == p4(102u64, 111u64, 114u64, 109u64) // main, form
  }
  if len == 5usize {
    return pk == p5(116u64, 97u64, 98u64, 108u64, 101u64) || pk == p5(97u64, 115u64, 105u64, 100u64, 101u64) // table, aside
  }
  if len == 6usize {
    return pk == p6(104u64, 101u64, 97u64, 100u64, 101u64, 114u64) || pk == p6(102u64, 111u64, 111u64, 116u64, 101u64, 114u64) // header, footer
  }
  if len == 7usize {
    return pk == p7(115u64, 101u64, 99u64, 116u64, 105u64, 111u64, 110u64) || pk == p7(97u64, 114u64, 116u64, 105u64, 99u64, 108u64, 101u64) // section, article
  }
  if len == 10usize {
    return pack_bytes_u64(pool, off, 8usize) == p8(98u64, 108u64, 111u64, 99u64, 107u64, 113u64, 117u64, 111u64) &&
           pool[off + 8usize] == 116u8 && pool[off + 9usize] == 101u8 // blockquote
  }
  return false
}

fn dom_append_child(
  parent: u32, child: u32,
  n_parent: &mut [u32], n_first: &mut [u32], n_last: &mut [u32],
  n_next: &mut [u32], n_prev: &mut [u32]
) -> () {
  let pi: usize = parent as usize
  let ci: usize = child as usize
  if pi >= n_first.len() || pi >= n_last.len() || ci >= n_parent.len() || ci >= n_next.len() || ci >= n_prev.len() {
    return
  }
  n_parent[ci] = parent
  n_next[ci] = NO_NODE
  let last: u32 = n_last[pi]
  n_prev[ci] = last
  if last == NO_NODE {
    n_first[pi] = child
  } else {
    let li: usize = last as usize
    if li < n_next.len() {
      n_next[li] = child
    }
  }
  n_last[pi] = child
}

fn html_parse(
  src: &[u8], src_off: usize, src_len: usize,
  pool: &mut [u8], plen: &mut [usize],
  n_kind: &mut [u8], n_off: &mut [u32], n_len: &mut [u32], n_hash: &mut [u64],
  n_attr_start: &mut [u32], n_attr_cnt: &mut [u32],
  n_parent: &mut [u32], n_first: &mut [u32], n_last: &mut [u32],
  n_next: &mut [u32], n_prev: &mut [u32],
  n_count: &mut [usize],
  a_noff: &mut [u32], a_nlen: &mut [u32], a_voff: &mut [u32], a_vlen: &mut [u32],
  a_count: &mut [usize],
  stk: &mut [u32], max_depth_out: &mut [usize]
) -> i32 {
  let end: usize = src_off + src_len
  if end < src_off || end > src.len() { return ERR_CAPACITY }
  if plen.len() < 1usize || n_count.len() < 1usize || a_count.len() < 1usize || max_depth_out.len() < 1usize {
    return ERR_CAPACITY
  }
  // 1. Fail-closed NUL byte check (8-byte SWAR zero-byte scan)
  let mut nk: usize = src_off
  while nk + 8usize <= end {
    let nk1: usize = nk + 1usize
    let nk2: usize = nk + 2usize
    let nk3: usize = nk + 3usize
    let nk4: usize = nk + 4usize
    let nk5: usize = nk + 5usize
    let nk6: usize = nk + 6usize
    let nk7: usize = nk + 7usize
    if nk7 >= src.len() { return ERR_CAPACITY }
    let w: u64 = (src[nk] as u64) |
      ((src[nk1] as u64) << 8u64) |
      ((src[nk2] as u64) << 16u64) |
      ((src[nk3] as u64) << 24u64) |
      ((src[nk4] as u64) << 32u64) |
      ((src[nk5] as u64) << 40u64) |
      ((src[nk6] as u64) << 48u64) |
      ((src[nk7] as u64) << 56u64)
    if (wrapping_sub(w, 0x0101010101010101u64) & (!w) & 0x8080808080808080u64) != 0u64 {
      return ERR_NUL
    }
    nk = nk + 8usize
  }
  while nk < end {
    if src[nk] == 0u8 { return ERR_NUL }
    nk = nk + 1usize
  }

  let max_nodes: usize = n_kind.len()
  let max_attrs: usize = a_noff.len()
  if max_nodes < 1usize || n_off.len() < max_nodes || n_len.len() < max_nodes || n_hash.len() < max_nodes ||
     n_attr_start.len() < max_nodes || n_attr_cnt.len() < max_nodes ||
     n_parent.len() < max_nodes || n_first.len() < max_nodes || n_last.len() < max_nodes ||
     n_next.len() < max_nodes || n_prev.len() < max_nodes {
    return ERR_CAPACITY
  }
  if a_nlen.len() < max_attrs || a_voff.len() < max_attrs || a_vlen.len() < max_attrs {
    return ERR_CAPACITY
  }
  if stk.len() < MAX_DEPTH + 2usize { return ERR_CAPACITY }

  plen[0usize] = 0usize
  let mut nc: usize = 1usize
  let mut ac: usize = 0usize
  n_count[0usize] = 1usize
  a_count[0usize] = 0usize
  max_depth_out[0usize] = 0usize

  // Root document node 0
  n_kind[0usize] = NODE_DOC
  n_off[0usize] = 0u32
  n_len[0usize] = 0u32
  n_hash[0usize] = 0u64
  n_attr_start[0usize] = 0u32
  n_attr_cnt[0usize] = 0u32
  n_parent[0usize] = NO_NODE
  n_first[0usize] = NO_NODE
  n_last[0usize] = NO_NODE
  n_next[0usize] = NO_NODE
  n_prev[0usize] = NO_NODE

  stk[0usize] = 0u32
  let mut sp: usize = 1usize // stack[sp-1] is current parent

  let mut i: usize = src_off
  while i < end {
    let c_cur: u8 = src[i]
    if c_cur != 60u8 { // '<'
        // Text run until next '<' -- single-pass fast copy when no '&'
        let p_start: usize = plen[0usize]
        let p_cap: usize = pool.len()
        let mut tp: usize = p_start
        if p_cap >= tp && (end - i) <= p_cap - tp {
          while i < end {
            let c: u8 = src[i]
            if c == 60u8 { break }
            if c == 38u8 {
              let t_rem_start: usize = i
              while i < end {
                if src[i] == 60u8 { break }
                i = i + 1usize
              }
              plen[0usize] = tp
              let drc: i32 = decode_entities(src, t_rem_start, i - t_rem_start, pool, plen)
              if drc != OK { return drc }
              tp = plen[0usize]
              break
            }
            if tp >= pool.len() { plen[0usize] = tp; return ERR_CAPACITY }
            pool[tp] = c
            tp = tp + 1usize
            i = i + 1usize
          }
        } else {
          while i < end {
            let c: u8 = src[i]
            if c == 60u8 { break }
            if c == 38u8 {
              // Hit entity: finish run to next '<' with decode_entities
              let t_rem_start: usize = i
              while i < end {
                if src[i] == 60u8 { break }
                i = i + 1usize
              }
              plen[0usize] = tp
              let drc: i32 = decode_entities(src, t_rem_start, i - t_rem_start, pool, plen)
              if drc != OK { return drc }
              tp = plen[0usize]
              break
            }
            if tp >= pool.len() { plen[0usize] = tp; return ERR_CAPACITY }
            pool[tp] = c
            tp = tp + 1usize
            i = i + 1usize
          }
        }
        plen[0usize] = tp
        let t_len: usize = tp - p_start
      if t_len > 0usize {
        if nc >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
        let sp1: usize = sp - 1usize
        if sp1 >= stk.len() { return ERR_DEPTH }
        n_kind[nc] = NODE_TEXT
        n_off[nc] = p_start as u32
        n_len[nc] = t_len as u32
        n_hash[nc] = 0u64
        dom_append_child(stk[sp1], nc as u32, n_parent, n_first, n_last, n_next, n_prev)
        nc = nc + 1usize
      }
    } else {
      // Starts with '<'
      let i1: usize = i + 1usize
      if i1 >= end {
        // Trailing literal '<'
        let p_start: usize = plen[0usize]
        let rc: i32 = pool_push_byte(pool, plen, 60u8)
        if rc != OK { return rc }
        let nid: usize = nc
        if nid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
        let sp1: usize = sp - 1usize
        if sp1 >= stk.len() { return ERR_DEPTH }
        n_kind[nid] = NODE_TEXT
        n_off[nid] = p_start as u32
        n_len[nid] = 1u32
        n_hash[nid] = 0u64
        dom_append_child(stk[sp1], nid as u32, n_parent, n_first, n_last, n_next, n_prev)
        nc = nid + 1usize
        i = end
      } else if src[i1] == 33u8 { // '<!'
        if i + 3usize < end && src[i + 2usize] == 45u8 && src[i + 3usize] == 45u8 {
          // Comment <!-- ... -->
          let c_start: usize = i + 4usize
          let mut j: usize = c_start
          let mut c_end: usize = end
          while j + 2usize < end {
            let j1: usize = j + 1usize
            let j2: usize = j + 2usize
            if src[j] == 45u8 && src[j1] == 45u8 && src[j2] == 62u8 {
              c_end = j
              j = j + 3usize
              break
            }
            j = j + 1usize
          }
          if c_end == end { j = end }
          let p_start: usize = plen[0usize]
          let rc: i32 = pool_push_bytes(pool, plen, src, c_start, c_end - c_start)
          if rc != OK { return rc }
          let nid: usize = nc
          if nid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          n_kind[nid] = NODE_COMMENT
          n_off[nid] = p_start as u32
          n_len[nid] = (c_end - c_start) as u32
          n_hash[nid] = 0u64
          dom_append_child(stk[sp1], nid as u32, n_parent, n_first, n_last, n_next, n_prev)
          nc = nid + 1usize
          i = j
        } else {
          // DOCTYPE or bogus declaration <! ... >
          let d_start: usize = i + 2usize
          let mut j: usize = d_start
          while j < end {
            if src[j] == 62u8 { break }
            j = j + 1usize
          }
          let d_end: usize = j
          if j < end { j = j + 1usize }
          let is_dt: bool = (d_end - d_start >= 7usize) && pack_ci_u64(src, d_start, 7usize) == p7(100u64, 111u64, 99u64, 116u64, 121u64, 112u64, 101u64)
          if is_dt {
            let p_start: usize = plen[0usize]
            let rc: i32 = pool_push_bytes(pool, plen, src, d_start, d_end - d_start)
            if rc != OK { return rc }
            let nid: usize = nc
            if nid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
            let sp1: usize = sp - 1usize
            if sp1 >= stk.len() { return ERR_DEPTH }
            n_kind[nid] = NODE_DOCTYPE
            n_off[nid] = p_start as u32
            n_len[nid] = (d_end - d_start) as u32
            n_hash[nid] = 0u64
            dom_append_child(stk[sp1], nid as u32, n_parent, n_first, n_last, n_next, n_prev)
            nc = nid + 1usize
          }
          i = j
        }
      } else if src[i1] == 47u8 { // '</' end tag
        let mut j: usize = i + 2usize
        let name_start: usize = j
        while j < end {
          let ch: u8 = src[j]
          if is_ws(ch) || ch == 62u8 || ch == 47u8 { break }
          j = j + 1usize
        }
        let name_len: usize = j - name_start
        while j < end {
          if src[j] == 62u8 { break }
          j = j + 1usize
        }
        if j < end { j = j + 1usize }
        if name_len > 0usize {
          if name_len <= 8usize {
            let end_pk: u64 = pack_ci_u64(src, name_start, name_len)
            let mut k: usize = sp - 1usize
            while k > 0usize {
              if k >= stk.len() { return ERR_DEPTH }
              let sn: usize = stk[k] as usize
              if sn >= max_nodes { return ERR_CAPACITY }
              if (n_len[sn] as usize) == name_len && n_hash[sn] == end_pk {
                sp = k
                break
              }
              k = k - 1usize
            }
          } else {
            if name_start >= src.len() { return ERR_CAPACITY }
            let first_lc: u8 = ascii_lower(src[name_start])
            let mut k: usize = sp - 1usize
            while k > 0usize {
              if k >= stk.len() { return ERR_DEPTH }
              let sn: usize = stk[k] as usize
              if sn >= max_nodes { return ERR_CAPACITY }
              if (n_len[sn] as usize) == name_len {
                let soff: usize = n_off[sn] as usize
                if soff < pool.len() && pool[soff] == first_lc {
                  let mut eq: bool = true
                  for m in 1usize..name_len {
                    let pm: usize = soff + m
                    let sm: usize = name_start + m
                    if pm >= pool.len() || sm >= src.len() { return ERR_CAPACITY }
                    if pool[pm] != ascii_lower(src[sm]) { eq = false; break }
                  }
                  if eq {
                    sp = k
                    break
                  }
                }
              }
              k = k - 1usize
            }
          }
        }
        i = j
      } else if is_alpha(src[i1]) {
        // Start tag <tag ...>
        let mut j: usize = i1
        let tag_start: usize = plen[0usize]
        let p_cap: usize = pool.len()
        let mut tp: usize = tag_start
        let mut tag_pk: u64 = 0u64
        let mut tpos: usize = 0usize
        while j < end {
          let ch: u8 = src[j]
          let lc: u8 = if ch >= 97u8 && ch <= 122u8 {
            ch
          } else if ch == 62u8 || ch == 47u8 || is_ws(ch) {
            break
          } else {
            ascii_lower(ch)
          }
          if tp >= pool.len() { plen[0usize] = tp; return ERR_CAPACITY }
          pool[tp] = lc
          tp = tp + 1usize
          if tpos < 8usize {
            tag_pk = tag_pk | ((lc as u64) << ((tpos * 8usize) as u64))
          }
          tpos = tpos + 1usize
          j = j + 1usize
        }
        plen[0usize] = tp
        let tag_len: usize = tpos

        // Parse attributes
        let attr_start: usize = ac
        let mut attr_cnt: usize = 0usize
        let mut self_close: bool = false

        while j < end {
          while j < end {
            if !is_ws(src[j]) { break }
            j = j + 1usize
          }
          if j >= end { break }
          let cj: u8 = src[j]
          if cj == 62u8 { j = j + 1usize; break }
          if cj == 47u8 {
            let j1: usize = j + 1usize
            if j1 < end && src[j1] == 62u8 {
              self_close = true
              j = j + 2usize
              break
            }
            j = j + 1usize
          } else {
            // Attribute name
            let an_start: usize = plen[0usize]
            let mut ap: usize = an_start
            while j < end {
              let ch: u8 = src[j]
              let lc: u8 = if ch >= 97u8 && ch <= 122u8 {
                ch
              } else if ch == 61u8 || ch == 62u8 || ch == 47u8 || is_ws(ch) {
                break
              } else {
                ascii_lower(ch)
              }
              if ap >= pool.len() { plen[0usize] = ap; return ERR_CAPACITY }
              pool[ap] = lc
              ap = ap + 1usize
              j = j + 1usize
            }
            plen[0usize] = ap
            let an_len: usize = ap - an_start
            while j < end {
              if !is_ws(src[j]) { break }
              j = j + 1usize
            }
            let av_start: usize = plen[0usize]
            if j < end {
              if src[j] == 61u8 {
                j = j + 1usize
                while j < end {
                  if !is_ws(src[j]) { break }
                  j = j + 1usize
                }
                if j < end {
                  let qc: u8 = src[j]
                  if qc == 34u8 || qc == 39u8 {
                    let q: u8 = qc
                    j = j + 1usize
                    let vs: usize = j
                    while j < end {
                      if src[j] == q { break }
                      j = j + 1usize
                    }
                    let drc: i32 = decode_entities(src, vs, j - vs, pool, plen)
                    if drc != OK { return drc }
                    if j < end { j = j + 1usize }
                  } else {
                    let vs: usize = j
                    while j < end {
                      let ch: u8 = src[j]
                      if is_ws(ch) || ch == 62u8 { break }
                      j = j + 1usize
                    }
                    let drc: i32 = decode_entities(src, vs, j - vs, pool, plen)
                    if drc != OK { return drc }
                  }
                }
              }
            }
            let av_len: usize = plen[0usize] - av_start
            if an_len > 0usize {
              // WHATWG HTML5 duplicate attribute rule: keep FIRST
              let mut dup: bool = false
              for da in 0usize..attr_cnt {
                let ai: usize = attr_start + da
                if ai >= max_attrs { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
                if (a_nlen[ai] as usize) == an_len && bytes_eq_same(pool, a_noff[ai] as usize, an_start, an_len) {
                  dup = true
                  break
                }
              }
              if !dup {
                let ai: usize = attr_start + attr_cnt
                if ai >= max_attrs { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
                a_noff[ai] = an_start as u32
                a_nlen[ai] = an_len as u32
                a_voff[ai] = av_start as u32
                a_vlen[ai] = av_len as u32
                attr_cnt = attr_cnt + 1usize
                ac = ai + 1usize
              }
            }
          }
        }

        // Implicit closing rules (WHATWG HTML5) using pre-packed n_hash[top]
        let pk_p: u64 = 112u64
        let pk_li: u64 = p2(108u64, 105u64)
        let pk_td: u64 = p2(116u64, 100u64)
        let pk_th: u64 = p2(116u64, 104u64)
        let pk_tr: u64 = p2(116u64, 114u64)
        let pk_opt: u64 = p6(111u64, 112u64, 116u64, 105u64, 111u64, 110u64)
        if sp > 1usize && closes_p_tag_pk(pool, tag_start, tag_len, tag_pk) {
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          let top: usize = stk[sp1] as usize
          if top >= max_nodes { return ERR_CAPACITY }
          if n_len[top] == 1u32 && n_hash[top] == pk_p {
            sp = sp - 1usize
          }
        }
        if sp > 1usize && tag_len == 2usize && tag_pk == pk_li {
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          let top: usize = stk[sp1] as usize
          if top >= max_nodes { return ERR_CAPACITY }
          if n_len[top] == 2u32 && n_hash[top] == pk_li {
            sp = sp - 1usize
          }
        }
        if sp > 1usize && tag_len == 2usize && (tag_pk == pk_td || tag_pk == pk_th) {
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          let top: usize = stk[sp1] as usize
          if top >= max_nodes { return ERR_CAPACITY }
          if n_len[top] == 2u32 {
            let tpk: u64 = n_hash[top]
            if tpk == pk_td || tpk == pk_th { sp = sp - 1usize }
          }
        }
        if sp > 1usize && tag_len == 2usize && tag_pk == pk_tr {
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          let top1: usize = stk[sp1] as usize
          if top1 >= max_nodes { return ERR_CAPACITY }
          if n_len[top1] == 2u32 {
            let tpk1: u64 = n_hash[top1]
            if tpk1 == pk_td || tpk1 == pk_th { sp = sp - 1usize }
          }
          if sp > 1usize {
            let sp2: usize = sp - 1usize
            if sp2 >= stk.len() { return ERR_DEPTH }
            let top2: usize = stk[sp2] as usize
            if top2 >= max_nodes { return ERR_CAPACITY }
            if n_len[top2] == 2u32 && n_hash[top2] == pk_tr {
              sp = sp - 1usize
            }
          }
        }
        if sp > 1usize && tag_len == 6usize && tag_pk == pk_opt {
          let sp1: usize = sp - 1usize
          if sp1 >= stk.len() { return ERR_DEPTH }
          let top: usize = stk[sp1] as usize
          if top >= max_nodes { return ERR_CAPACITY }
          if n_len[top] == 6u32 && n_hash[top] == pk_opt {
            sp = sp - 1usize
          }
        }

        let nid: usize = nc
        if nid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
        let sp_cur: usize = sp - 1usize
        if sp_cur >= stk.len() { return ERR_DEPTH }
        n_kind[nid] = NODE_ELEM
        n_off[nid] = tag_start as u32
        n_len[nid] = tag_len as u32
        n_hash[nid] = tag_pk
        n_attr_start[nid] = attr_start as u32
        n_attr_cnt[nid] = attr_cnt as u32
        n_first[nid] = NO_NODE
        n_last[nid] = NO_NODE
        dom_append_child(stk[sp_cur], nid as u32, n_parent, n_first, n_last, n_next, n_prev)
        nc = nid + 1usize

        let cur_depth: usize = sp
        if cur_depth > max_depth_out[0usize] { max_depth_out[0usize] = cur_depth }

        let void_el: bool = is_void_tag_pk(tag_pk, tag_len)
        let raw_kind: i32 = is_rawtext_tag_pk(tag_pk, tag_len)
        let foreign_sc: bool = self_close && ((tag_len == 3usize && tag_pk == p3(115u64, 118u64, 103u64)) || (tag_len == 4usize && tag_pk == p4(109u64, 97u64, 116u64, 104u64)))

        if raw_kind != 0i32 {
          // Raw-text / RCDATA until matching </tag>
          let r_start: usize = j
          let mut r_end: usize = end
          let mut k: usize = j
          while k + 2usize + tag_len <= end {
            let k1: usize = k + 1usize
            if k < end && k1 < end && src[k] == 60u8 && src[k1] == 47u8 {
              let mut eq: bool = true
              for m in 0usize..tag_len {
                let sm: usize = k + 2usize + m
                let pm: usize = tag_start + m
                if sm >= src.len() || pm >= pool.len() { eq = false; break }
                if ascii_lower(src[sm]) != pool[pm] { eq = false; break }
              }
              if eq {
                let after: usize = k + 2usize + tag_len
                let ok_end: bool = if after == end {
                  true
                } else if after < end {
                  let ac_ch: u8 = src[after]
                  ac_ch == 62u8 || is_ws(ac_ch) || ac_ch == 47u8
                } else {
                  false
                }
                if ok_end {
                  r_end = k
                  let mut q: usize = after
                  while q < end {
                    if src[q] == 62u8 { break }
                    q = q + 1usize
                  }
                  if q < end { q = q + 1usize }
                  j = q
                  break
                }
              }
            }
            k = k + 1usize
          }
          if r_end == end { j = end }
          let p_start: usize = plen[0usize]
          let rc: i32 = if raw_kind == 2i32 {
            decode_entities(src, r_start, r_end - r_start, pool, plen)
          } else {
            pool_push_bytes(pool, plen, src, r_start, r_end - r_start)
          }
          if rc != OK { return rc }
          let t_len: usize = plen[0usize] - p_start
          if t_len > 0usize {
            let tid: usize = nc
            if tid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
            n_kind[tid] = NODE_TEXT
            n_off[tid] = p_start as u32
            n_len[tid] = t_len as u32
            n_hash[tid] = 0u64
            dom_append_child(nid as u32, tid as u32, n_parent, n_first, n_last, n_next, n_prev)
            nc = tid + 1usize
          }
        } else if !void_el && !foreign_sc {
          // Depth bomb guard (> MAX_DEPTH = 128)
          if sp > MAX_DEPTH { return ERR_DEPTH }
          if sp >= stk.len() { return ERR_DEPTH }
          stk[sp] = nid as u32
          sp = sp + 1usize
        }
        i = j
      } else {
        // Lone '<' not followed by tag/comment/end-tag: emit as literal text
        let p_start: usize = plen[0usize]
        let rc: i32 = pool_push_byte(pool, plen, 60u8)
        if rc != OK { return rc }
        let nid: usize = nc
        if nid >= max_nodes { n_count[0usize] = nc; a_count[0usize] = ac; return ERR_CAPACITY }
        let sp1: usize = sp - 1usize
        if sp1 >= stk.len() { return ERR_DEPTH }
        n_kind[nid] = NODE_TEXT
        n_off[nid] = p_start as u32
        n_len[nid] = 1u32
        n_hash[nid] = 0u64
        dom_append_child(stk[sp1], nid as u32, n_parent, n_first, n_last, n_next, n_prev)
        nc = nid + 1usize
        i = i + 1usize
      }
    }
  }
  n_count[0usize] = nc
  a_count[0usize] = ac
  return OK
}

// ============================================================================
// 5. XSS Sanitizer (Strips Dangerous Elements, on* Handlers, Bad URL Schemes)
// ============================================================================

fn is_blocked_xss_tag_pk(pk: u64, len: usize) -> bool {
  if len < 3usize || len > 8usize { return false }
  if len == 3usize { return pk == p3(115u64, 118u64, 103u64) } // svg
  if len == 4usize {
    return pk == p4(109u64, 97u64, 116u64, 104u64) || pk == p4(102u64, 111u64, 114u64, 109u64) ||
           pk == p4(98u64, 97u64, 115u64, 101u64) || pk == p4(109u64, 101u64, 116u64, 97u64) ||
           pk == p4(108u64, 105u64, 110u64, 107u64) // math, form, base, meta, link
  }
  if len == 5usize {
    return pk == p5(115u64, 116u64, 121u64, 108u64, 101u64) || pk == p5(101u64, 109u64, 98u64, 101u64, 100u64) ||
           pk == p5(102u64, 114u64, 97u64, 109u64, 101u64) // style, embed, frame
  }
  if len == 6usize {
    return pk == p6(115u64, 99u64, 114u64, 105u64, 112u64, 116u64) || pk == p6(105u64, 102u64, 114u64, 97u64, 109u64, 101u64) ||
           pk == p6(111u64, 98u64, 106u64, 101u64, 99u64, 116u64) || pk == p6(97u64, 112u64, 112u64, 108u64, 101u64, 116u64) // script, iframe, object, applet
  }
  if len == 8usize {
    return pk == p8(116u64, 101u64, 109u64, 112u64, 108u64, 97u64, 116u64, 101u64) ||
           pk == p8(110u64, 111u64, 115u64, 99u64, 114u64, 105u64, 112u64, 116u64) ||
           pk == p8(102u64, 114u64, 97u64, 109u64, 101u64, 115u64, 101u64, 116u64) // template, noscript, frameset
  }
  return false
}

fn is_url_attr_pk(pool: &[u8], off: usize, len: usize, pk: u64) -> bool
  requires off + len >= off && off + len <= pool.len()
{
  if len == 3usize { return pk == p3(115u64, 114u64, 99u64) } // src
  if len == 4usize {
    return pk == p4(104u64, 114u64, 101u64, 102u64) || pk == p4(99u64, 105u64, 116u64, 101u64) ||
           pk == p4(100u64, 97u64, 116u64, 97u64) // href, cite, data
  }
  if len == 6usize {
    return pk == p6(97u64, 99u64, 116u64, 105u64, 111u64, 110u64) || pk == p6(112u64, 111u64, 115u64, 116u64, 101u64, 114u64) // action, poster
  }
  if len == 10usize {
    let o8: usize = off + 8usize
    let o9: usize = off + 9usize
    return pk == p8(98u64, 97u64, 99u64, 107u64, 103u64, 114u64, 111u64, 117u64) &&
           pool[o8] == 110u8 && pool[o9] == 100u8 // background
  }
  return false
}

fn is_blocked_attr_name_pk(pool: &[u8], off: usize, len: usize, pk: u64) -> bool
  requires off + len >= off && off + len <= pool.len()
{
  if len >= 3usize {
    let o1: usize = off + 1usize
    if off < pool.len() && o1 < pool.len() && pool[off] == 111u8 && pool[o1] == 110u8 { return true }
  }
  if len == 5usize {
    return pk == p5(115u64, 116u64, 121u64, 108u64, 101u64) || pk == p5(120u64, 109u64, 108u64, 110u64, 115u64) // style, xmlns
  }
  if len == 6usize { return pk == p6(115u64, 114u64, 99u64, 100u64, 111u64, 99u64) } // srcdoc
  if len == 10usize {
    let o8: usize = off + 8usize
    let o9: usize = off + 9usize
    if pk == p8(102u64, 111u64, 114u64, 109u64, 97u64, 99u64, 116u64, 105u64) && pool[o8] == 111u8 && pool[o9] == 110u8 { return true } // formaction
    if pk == p8(120u64, 108u64, 105u64, 110u64, 107u64, 58u64, 104u64, 114u64) && pool[o8] == 101u8 && pool[o9] == 102u8 { return true } // xlink:href
  }
  return false
}

fn is_safe_url(pool: &[u8], off: usize, len: usize) -> bool
  requires off + len >= off && off + len <= pool.len()
{
  // Strip ASCII whitespace & control chars (<= 0x20 or 0x7F) when inspecting scheme
  // Allow relative URLs (no ':' before '/', '?', '#') and http/https/mailto/tel.
  // Reject javascript:, vbscript:, data:text/html, etc. (incl. tab/newline/entity obfuscation).
  let end: usize = off + len
  let mut scheme_len: usize = 0usize
  let mut has_colon: bool = false
  let mut packed: u64 = 0u64
  let mut i: usize = off
  while i < end {
    let c: u8 = pool[i]
    if c <= 32u8 || c == 127u8 {
      // Ignore whitespace/control chars inside scheme check
    } else if c == 58u8 { // ':'
      has_colon = true
      break
    } else if c == 47u8 || c == 63u8 || c == 35u8 { // '/', '?', '#' -> relative URL
      return true
    } else {
      if scheme_len < 8usize {
        let lc: u64 = ascii_lower(c) as u64
        packed = packed | (lc << ((scheme_len * 8usize) as u64))
        scheme_len = scheme_len + 1usize
      } else {
        return false
      }
    }
    i = i + 1usize
  }
  if !has_colon { return true }
  let p_http: u64 = 104u64 | (116u64 << 8u64) | (116u64 << 16u64) | (112u64 << 24u64)
  let p_https: u64 = p_http | (115u64 << 32u64)
  let p_mailto: u64 = 109u64 | (97u64 << 8u64) | (105u64 << 16u64) | (108u64 << 24u64) | (116u64 << 32u64) | (111u64 << 40u64)
  let p_tel: u64 = 116u64 | (101u64 << 8u64) | (108u64 << 16u64)
  if scheme_len == 4usize && packed == p_http { return true }
  if scheme_len == 5usize && packed == p_https { return true }
  if scheme_len == 6usize && packed == p_mailto { return true }
  if scheme_len == 3usize && packed == p_tel { return true }
  return false
}

fn pool_push_amp(out: &mut [u8], olen: &mut [usize]) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = olen[0usize]
  if p >= out.len() { return ERR_CAPACITY }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  let p4: usize = p + 4usize
  if p1 >= out.len() || p2 >= out.len() || p3 >= out.len() || p4 >= out.len() { return ERR_CAPACITY }
  out[p] = 38u8; out[p1] = 97u8; out[p2] = 109u8; out[p3] = 112u8; out[p4] = 59u8
  olen[0usize] = p + 5usize
  return OK
}

fn pool_push_lt(out: &mut [u8], olen: &mut [usize]) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = olen[0usize]
  if p >= out.len() { return ERR_CAPACITY }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  if p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return ERR_CAPACITY }
  out[p] = 38u8; out[p1] = 108u8; out[p2] = 116u8; out[p3] = 59u8
  olen[0usize] = p + 4usize
  return OK
}

fn pool_push_gt(out: &mut [u8], olen: &mut [usize]) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = olen[0usize]
  if p >= out.len() { return ERR_CAPACITY }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  if p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return ERR_CAPACITY }
  out[p] = 38u8; out[p1] = 103u8; out[p2] = 116u8; out[p3] = 59u8
  olen[0usize] = p + 4usize
  return OK
}

fn pool_push_quot(out: &mut [u8], olen: &mut [usize]) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = olen[0usize]
  if p >= out.len() { return ERR_CAPACITY }
  let p1: usize = p + 1usize
  let p2: usize = p + 2usize
  let p3: usize = p + 3usize
  let p4: usize = p + 4usize
  let p5: usize = p + 5usize
  if p1 >= out.len() || p2 >= out.len() || p3 >= out.len() || p4 >= out.len() || p5 >= out.len() { return ERR_CAPACITY }
  out[p] = 38u8; out[p1] = 113u8; out[p2] = 117u8; out[p3] = 111u8; out[p4] = 116u8; out[p5] = 59u8
  olen[0usize] = p + 6usize
  return OK
}

fn pool_push_doctype(out: &mut [u8], olen: &mut [usize]) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let p: usize = olen[0usize]
  if p >= out.len() { return ERR_CAPACITY }
  let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize; let p4: usize = p + 4usize
  let p5: usize = p + 5usize; let p6: usize = p + 6usize; let p7: usize = p + 7usize; let p8: usize = p + 8usize
  let p9: usize = p + 9usize; let p10: usize = p + 10usize; let p11: usize = p + 11usize; let p12: usize = p + 12usize
  let p13: usize = p + 13usize; let p14: usize = p + 14usize
  if p1 >= out.len() || p2 >= out.len() || p3 >= out.len() || p4 >= out.len() ||
     p5 >= out.len() || p6 >= out.len() || p7 >= out.len() || p8 >= out.len() ||
     p9 >= out.len() || p10 >= out.len() || p11 >= out.len() || p12 >= out.len() ||
     p13 >= out.len() || p14 >= out.len() { return ERR_CAPACITY }
  out[p] = 60u8; out[p1] = 33u8; out[p2] = 68u8; out[p3] = 79u8; out[p4] = 67u8
  out[p5] = 84u8; out[p6] = 89u8; out[p7] = 80u8; out[p8] = 69u8; out[p9] = 32u8
  out[p10] = 104u8; out[p11] = 116u8; out[p12] = 109u8; out[p13] = 108u8; out[p14] = 62u8
  olen[0usize] = p + 15usize
  return OK
}

fn emit_escaped_text(out: &mut [u8], olen: &mut [usize], pool: &[u8], off: usize, len: usize) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let end: usize = off + len
  if end < off || end > pool.len() { return ERR_CAPACITY }
  let mut p: usize = olen[0usize]
  let mut i: usize = off
  while i < end {
    let c: u8 = pool[i]
    if c > 62u8 || (c != 38u8 && c != 60u8 && c != 62u8) {
      if p >= out.len() { olen[0usize] = p; return ERR_CAPACITY }
      out[p] = c
      p = p + 1usize
    } else if c == 38u8 {
      olen[0usize] = p
      let rc: i32 = pool_push_amp(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    } else if c == 60u8 {
      olen[0usize] = p
      let rc: i32 = pool_push_lt(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    } else {
      olen[0usize] = p
      let rc: i32 = pool_push_gt(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    }
    i = i + 1usize
  }
  olen[0usize] = p
  return OK
}

fn emit_escaped_attr(out: &mut [u8], olen: &mut [usize], pool: &[u8], off: usize, len: usize) -> i32 {
  if olen.len() < 1usize { return ERR_CAPACITY }
  let end: usize = off + len
  if end < off || end > pool.len() { return ERR_CAPACITY }
  let mut p: usize = olen[0usize]
  let mut i: usize = off
  while i < end {
    let c: u8 = pool[i]
    if c > 62u8 || (c != 38u8 && c != 34u8 && c != 60u8 && c != 62u8) {
      if p >= out.len() { olen[0usize] = p; return ERR_CAPACITY }
      out[p] = c
      p = p + 1usize
    } else if c == 38u8 {
      olen[0usize] = p
      let rc: i32 = pool_push_amp(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    } else if c == 34u8 {
      olen[0usize] = p
      let rc: i32 = pool_push_quot(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    } else if c == 60u8 {
      olen[0usize] = p
      let rc: i32 = pool_push_lt(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    } else {
      olen[0usize] = p
      let rc: i32 = pool_push_gt(out, olen)
      if rc != OK { return rc }
      p = olen[0usize]
    }
    i = i + 1usize
  }
  olen[0usize] = p
  return OK
}

fn sanitize_dom(
  pool: &[u8],
  n_kind: &[u8], n_off: &[u32], n_len: &[u32], n_hash: &[u64],
  n_attr_start: &[u32], n_attr_cnt: &[u32],
  n_first: &[u32], n_next: &[u32],
  a_noff: &[u32], a_nlen: &[u32], a_voff: &[u32], a_vlen: &[u32],
  out: &mut [u8], olen: &mut [usize],
  w_node: &mut [u32], w_state: &mut [u8]
) -> i32 {
  if olen.len() < 1usize || n_first.len() < 1usize || w_node.len() < 1usize || w_state.len() < 1usize {
    return ERR_CAPACITY
  }
  let mut op: usize = 0usize
  olen[0usize] = 0usize
  let mut sp: usize = 0usize
  let first0: u32 = n_first[0usize]
  if first0 == NO_NODE { return OK }
  w_node[0usize] = first0
  w_state[0usize] = 0u8
  sp = 1usize

  while sp > 0usize {
    let sp1: usize = sp - 1usize
    if sp1 >= w_node.len() || sp1 >= w_state.len() { olen[0usize] = op; return ERR_DEPTH }
    let cur: u32 = w_node[sp1]
    let st: u8 = w_state[sp1]
    let ci: usize = cur as usize
    if ci >= n_kind.len() || ci >= n_off.len() || ci >= n_len.len() || ci >= n_hash.len() ||
       ci >= n_attr_start.len() || ci >= n_attr_cnt.len() || ci >= n_first.len() || ci >= n_next.len() {
      olen[0usize] = op
      return ERR_CAPACITY
    }
    let kind: u8 = n_kind[ci]

    if st == 0u8 {
      if kind == NODE_TEXT {
        let t_off: usize = n_off[ci] as usize
        let t_len: usize = n_len[ci] as usize
        olen[0usize] = op
        let rc: i32 = emit_escaped_text(out, olen, pool, t_off, t_len)
        if rc != OK { return rc }
        op = olen[0usize]
        let nxt: u32 = n_next[ci]
        if nxt != NO_NODE { w_node[sp1] = nxt } else { sp = sp1 }
      } else if kind == NODE_DOCTYPE {
        olen[0usize] = op
        let rc: i32 = pool_push_doctype(out, olen)
        if rc != OK { return rc }
        op = olen[0usize]
        let nxt: u32 = n_next[ci]
        if nxt != NO_NODE { w_node[sp1] = nxt } else { sp = sp1 }
      } else if kind == NODE_COMMENT {
        // Strip comments
        let nxt: u32 = n_next[ci]
        if nxt != NO_NODE { w_node[sp1] = nxt } else { sp = sp1 }
      } else if kind == NODE_ELEM {
        let toff: usize = n_off[ci] as usize
        let tlen: usize = n_len[ci] as usize
        let tag_pk: u64 = n_hash[ci]
        if is_blocked_xss_tag_pk(tag_pk, tlen) {
          // Strip element and entire subtree
          let nxt: u32 = n_next[ci]
          if nxt != NO_NODE { w_node[sp1] = nxt } else { sp = sp1 }
        } else {
          if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
          out[op] = 60u8
          op = op + 1usize
          for ti in 0usize..tlen {
            let si: usize = toff + ti
            if op >= out.len() || si >= pool.len() { olen[0usize] = op; return ERR_CAPACITY }
            out[op] = pool[si]
            op = op + 1usize
          }
          let astart: usize = n_attr_start[ci] as usize
          let acnt: usize = n_attr_cnt[ci] as usize
          for ai in 0usize..acnt {
            let idx: usize = astart + ai
            if idx >= a_noff.len() || idx >= a_nlen.len() || idx >= a_voff.len() || idx >= a_vlen.len() {
              olen[0usize] = op
              return ERR_CAPACITY
            }
            let noff: usize = a_noff[idx] as usize
            let nlen: usize = a_nlen[idx] as usize
            let voff: usize = a_voff[idx] as usize
            let vlen: usize = a_vlen[idx] as usize
            if noff + nlen < noff || noff + nlen > pool.len() {
              olen[0usize] = op
              return ERR_CAPACITY
            }
            if voff + vlen < voff || voff + vlen > pool.len() {
              olen[0usize] = op
              return ERR_CAPACITY
            }
            let attr_pk: u64 = if nlen >= 2usize && (nlen <= 6usize || nlen == 10usize) { pack_bytes_u64(pool, noff, nlen) } else { 0u64 }
            if !is_blocked_attr_name_pk(pool, noff, nlen, attr_pk) {
              let mut keep: bool = true
              if is_url_attr_pk(pool, noff, nlen, attr_pk) {
                if !is_safe_url(pool, voff, vlen) { keep = false }
              }
              if keep {
                if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
                out[op] = 32u8
                op = op + 1usize
                for ni2 in 0usize..nlen {
                  let si: usize = noff + ni2
                  if op >= out.len() || si >= pool.len() { olen[0usize] = op; return ERR_CAPACITY }
                  out[op] = pool[si]
                  op = op + 1usize
                }
                if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
                out[op] = 61u8
                op = op + 1usize
                if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
                out[op] = 34u8
                op = op + 1usize
                olen[0usize] = op
                let arc: i32 = emit_escaped_attr(out, olen, pool, voff, vlen)
                if arc != OK { return arc }
                op = olen[0usize]
                if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
                out[op] = 34u8
                op = op + 1usize
              }
            }
          }
          if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
          out[op] = 62u8
          op = op + 1usize
          if is_void_tag_pk(tag_pk, tlen) {
            let nxt: u32 = n_next[ci]
            if nxt != NO_NODE { w_node[sp1] = nxt } else { sp = sp1 }
          } else {
            w_state[sp1] = 1u8
            let fc: u32 = n_first[ci]
            if fc != NO_NODE {
              if sp >= w_node.len() || sp >= w_state.len() { olen[0usize] = op; return ERR_DEPTH }
              w_node[sp] = fc
              w_state[sp] = 0u8
              sp = sp + 1usize
            }
          }
        }
      } else {
        sp = sp1
      }
    } else {
      // Closing tag for element
      let toff: usize = n_off[ci] as usize
      let tlen: usize = n_len[ci] as usize
      if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
      out[op] = 60u8
      op = op + 1usize
      if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
      out[op] = 47u8
      op = op + 1usize
      for ti in 0usize..tlen {
        let si: usize = toff + ti
        if op >= out.len() || si >= pool.len() { olen[0usize] = op; return ERR_CAPACITY }
        out[op] = pool[si]
        op = op + 1usize
      }
      if op >= out.len() { olen[0usize] = op; return ERR_CAPACITY }
      out[op] = 62u8
      op = op + 1usize
      let nxt: u32 = n_next[ci]
      if nxt != NO_NODE {
        w_node[sp1] = nxt
        w_state[sp1] = 0u8
      } else {
        sp = sp1
      }
    }
  }
  olen[0usize] = op
  return OK
}

// ============================================================================
// 6. CSS Selector Level 4 Parser & Right-to-Left Matcher
// ============================================================================

fn parse_nth_expr(
  src: &[u8], off: usize, len: usize,
  out_a: &mut [i32], out_b: &mut [i32]
) -> i32 {
  if out_a.len() < 1usize || out_b.len() < 1usize { return ERR_CAPACITY }
  // Trim whitespace
  let mut s: usize = off
  let mut e: usize = off + len
  if e < off || e > src.len() { return ERR_BAD_SELECTOR }
  while s < e {
    if !is_ws(src[s]) { break }
    s = s + 1usize
  }
  while e > s {
    let e1: usize = e - 1usize
    if e1 >= src.len() || !is_ws(src[e1]) { break }
    e = e1
  }
  if s >= e { return ERR_BAD_SELECTOR }
  let nlen: usize = e - s
  if bytes_eq_ci_str(src, s, nlen, "odd") { out_a[0usize] = 2i32; out_b[0usize] = 1i32; return OK }
  if bytes_eq_ci_str(src, s, nlen, "even") { out_a[0usize] = 2i32; out_b[0usize] = 0i32; return OK }

  // Find 'n' or 'N'
  let mut npos: usize = e
  let mut k: usize = s
  while k < e {
    let ck: u8 = src[k]
    if ck == 110u8 || ck == 78u8 { npos = k; break }
    k = k + 1usize
  }
  if npos == e {
    // Pure integer B
    let mut p: usize = s
    let mut sign: i32 = 1i32
    if p < e {
      let cp: u8 = src[p]
      if cp == 43u8 { p = p + 1usize }
      else if cp == 45u8 { sign = -1i32; p = p + 1usize }
    }
    if p >= e { return ERR_BAD_SELECTOR }
    let mut v: i32 = 0i32
    while p < e {
      let cp: u8 = src[p]
      if !is_digit(cp) { return ERR_BAD_SELECTOR }
      if v > 100000i32 { return ERR_BAD_SELECTOR }
      v = v * 10i32 + ((cp - 48u8) as i32)
      p = p + 1usize
    }
    out_a[0usize] = 0i32
    out_b[0usize] = sign * v
    return OK
  }

  // Parse A before 'n'
  let mut a: i32 = 1i32
  if npos == s {
    a = 1i32
  } else {
    let mut p: usize = s
    let mut sign: i32 = 1i32
    if p < e {
      let cp: u8 = src[p]
      if cp == 43u8 { p = p + 1usize }
      else if cp == 45u8 { sign = -1i32; p = p + 1usize }
    }
    if p == npos {
      a = sign
    } else {
      let mut v: i32 = 0i32
      while p < npos && p < e {
        let cp: u8 = src[p]
        if !is_digit(cp) { return ERR_BAD_SELECTOR }
        if v > 100000i32 { return ERR_BAD_SELECTOR }
        v = v * 10i32 + ((cp - 48u8) as i32)
        p = p + 1usize
      }
      a = sign * v
    }
  }

  // Parse optional +B or -B after 'n'
  let mut p: usize = npos + 1usize
  while p < e {
    if !is_ws(src[p]) { break }
    p = p + 1usize
  }
  let mut b: i32 = 0i32
  if p < e {
    let mut sign: i32 = 1i32
    let cp0: u8 = src[p]
    if cp0 == 43u8 { sign = 1i32; p = p + 1usize }
    else if cp0 == 45u8 { sign = -1i32; p = p + 1usize }
    else { return ERR_BAD_SELECTOR }
    while p < e {
      if !is_ws(src[p]) { break }
      p = p + 1usize
    }
    if p >= e { return ERR_BAD_SELECTOR }
    let mut v: i32 = 0i32
    while p < e {
      let cp: u8 = src[p]
      if !is_digit(cp) { return ERR_BAD_SELECTOR }
      if v > 100000i32 { return ERR_BAD_SELECTOR }
      v = v * 10i32 + ((cp - 48u8) as i32)
      p = p + 1usize
    }
    b = sign * v
  }
  out_a[0usize] = a
  out_b[0usize] = b
  return OK
}

fn css_push_simp(
  s_kind: &mut [u8], s_koff: &mut [u32], s_klen: &mut [u32],
  s_voff: &mut [u32], s_vlen: &mut [u32],
  s_na: &mut [i32], s_nb: &mut [i32],
  s_cnt: &mut [usize],
  kind: u8, koff: u32, klen: u32, voff: u32, vlen: u32, na: i32, nb: i32
) -> i32 {
  if s_cnt.len() < 1usize { return ERR_CAPACITY }
  let si: usize = s_cnt[0usize]
  if si >= s_kind.len() || si >= s_koff.len() || si >= s_klen.len() ||
     si >= s_voff.len() || si >= s_vlen.len() || si >= s_na.len() || si >= s_nb.len() {
    return ERR_CAPACITY
  }
  s_kind[si] = kind
  s_koff[si] = koff; s_klen[si] = klen
  s_voff[si] = voff; s_vlen[si] = vlen
  s_na[si] = na; s_nb[si] = nb
  s_cnt[0usize] = si + 1usize
  return OK
}

fn css_parse_compound(
  src: &[u8], pos: &mut [usize], end: usize, allow_not: bool,
  cpool: &mut [u8], cplen: &mut [usize],
  s_kind: &mut [u8], s_koff: &mut [u32], s_klen: &mut [u32],
  s_voff: &mut [u32], s_vlen: &mut [u32],
  s_na: &mut [i32], s_nb: &mut [i32],
  s_cnt: &mut [usize],
  out_start: &mut [u32], out_len: &mut [u32]
) -> i32 {
  if end > src.len() || pos.len() < 1usize || cplen.len() < 1usize || s_cnt.len() < 1usize ||
     out_start.len() < 1usize || out_len.len() < 1usize {
    return ERR_CAPACITY
  }
  let start_s: usize = s_cnt[0usize]
  let mut p: usize = pos[0usize]
  let mut added: usize = 0usize

  // Optional type selector or '*'
  if p < end {
    let cp0: u8 = src[p]
    if cp0 == 42u8 {
      let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_ANY, 0u32, 0u32, 0u32, 0u32, 0i32, 0i32)
      if rc != OK { return rc }
      added = added + 1usize
      p = p + 1usize
    } else if is_alpha(cp0) || cp0 == 95u8 {
      let koff: usize = cplen[0usize]
      while p < end {
        let ch: u8 = src[p]
        if !is_css_ident_char(ch) { break }
        let rc: i32 = pool_push_byte(cpool, cplen, ascii_lower(ch))
        if rc != OK { return rc }
        p = p + 1usize
      }
      let klen: usize = cplen[0usize] - koff
      let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_TAG, koff as u32, klen as u32, 0u32, 0u32, 0i32, 0i32)
      if rc != OK { return rc }
      added = added + 1usize
    }
  }

  // Zero or more simple selectors (#id, .cls, [...], :pseudo)
  while p < end {
    let c: u8 = src[p]
    if c == 35u8 { // '#id'
      p = p + 1usize
      let koff: usize = cplen[0usize]
      while p < end {
        let ch: u8 = src[p]
        if !is_css_ident_char(ch) { break }
        let rc: i32 = pool_push_byte(cpool, cplen, ch)
        if rc != OK { return rc }
        p = p + 1usize
      }
      let klen: usize = cplen[0usize] - koff
      if klen == 0usize { return ERR_BAD_SELECTOR }
      let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_ID, koff as u32, klen as u32, 0u32, 0u32, 0i32, 0i32)
      if rc != OK { return rc }
      added = added + 1usize
    } else if c == 46u8 { // '.cls'
      p = p + 1usize
      let koff: usize = cplen[0usize]
      while p < end {
        let ch: u8 = src[p]
        if !is_css_ident_char(ch) { break }
        let rc: i32 = pool_push_byte(cpool, cplen, ch)
        if rc != OK { return rc }
        p = p + 1usize
      }
      let klen: usize = cplen[0usize] - koff
      if klen == 0usize { return ERR_BAD_SELECTOR }
      let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_CLASS, koff as u32, klen as u32, 0u32, 0u32, 0i32, 0i32)
      if rc != OK { return rc }
      added = added + 1usize
    } else if c == 91u8 { // '[attr...]'
      p = p + 1usize
      while p < end {
        if !is_ws(src[p]) { break }
        p = p + 1usize
      }
      let koff: usize = cplen[0usize]
      while p < end {
        let ch: u8 = src[p]
        if !is_css_ident_char(ch) && ch != 58u8 { break }
        let rc: i32 = pool_push_byte(cpool, cplen, ascii_lower(ch))
        if rc != OK { return rc }
        p = p + 1usize
      }
      let klen: usize = cplen[0usize] - koff
      if klen == 0usize { return ERR_BAD_SELECTOR }
      while p < end {
        if !is_ws(src[p]) { break }
        p = p + 1usize
      }
      let mut akind: u8 = SIMP_ATTR_EXISTS
      let mut voff: usize = 0usize
      let mut vlen: usize = 0usize
      if p < end && src[p] == 93u8 {
        p = p + 1usize
      } else {
        if p >= end { return ERR_BAD_SELECTOR }
        let op0: u8 = src[p]
        let p1: usize = p + 1usize
        if op0 == 61u8 { akind = SIMP_ATTR_EQ; p = p + 1usize }
        else if p1 < end && src[p1] == 61u8 {
          if op0 == 94u8 { akind = SIMP_ATTR_PREFIX }
          else if op0 == 36u8 { akind = SIMP_ATTR_SUFFIX }
          else if op0 == 42u8 { akind = SIMP_ATTR_SUBSTR }
          else if op0 == 126u8 { akind = SIMP_ATTR_WORD }
          else if op0 == 124u8 { akind = SIMP_ATTR_DASH }
          else { return ERR_BAD_SELECTOR }
          p = p + 2usize
        } else {
          return ERR_BAD_SELECTOR
        }
        while p < end {
          if !is_ws(src[p]) { break }
          p = p + 1usize
        }
        if p >= end { return ERR_BAD_SELECTOR }
        voff = cplen[0usize]
        let vc0: u8 = src[p]
        if vc0 == 34u8 || vc0 == 39u8 {
          let q: u8 = vc0
          p = p + 1usize
          while p < end {
            let ch: u8 = src[p]
            if ch == q { break }
            let rc: i32 = pool_push_byte(cpool, cplen, ch)
            if rc != OK { return rc }
            p = p + 1usize
          }
          if p >= end { return ERR_BAD_SELECTOR }
          p = p + 1usize
        } else {
          while p < end {
            let ch: u8 = src[p]
            if is_ws(ch) || ch == 93u8 { break }
            let rc: i32 = pool_push_byte(cpool, cplen, ch)
            if rc != OK { return rc }
            p = p + 1usize
          }
          if cplen[0usize] == voff { return ERR_BAD_SELECTOR }
        }
        vlen = cplen[0usize] - voff
        while p < end {
          if !is_ws(src[p]) { break }
          p = p + 1usize
        }
        if p >= end { return ERR_BAD_SELECTOR }
        if src[p] != 93u8 { return ERR_BAD_SELECTOR }
        p = p + 1usize
      }
      let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, akind, koff as u32, klen as u32, voff as u32, vlen as u32, 0i32, 0i32)
      if rc != OK { return rc }
      added = added + 1usize
    } else if c == 58u8 { // ':pseudo'
      p = p + 1usize
      let ps: usize = p
      while p < end {
        if !is_css_ident_char(src[p]) { break }
        p = p + 1usize
      }
      let plen_p: usize = p - ps
      if plen_p == 0usize { return ERR_BAD_SELECTOR }
      if bytes_eq_ci_str(src, ps, plen_p, "first-child") {
        let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_FIRST_CHILD, 0u32, 0u32, 0u32, 0u32, 0i32, 0i32)
        if rc != OK { return rc }
        added = added + 1usize
      } else if bytes_eq_ci_str(src, ps, plen_p, "last-child") {
        let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_LAST_CHILD, 0u32, 0u32, 0u32, 0u32, 0i32, 0i32)
        if rc != OK { return rc }
        added = added + 1usize
      } else if bytes_eq_ci_str(src, ps, plen_p, "empty") {
        let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_EMPTY, 0u32, 0u32, 0u32, 0u32, 0i32, 0i32)
        if rc != OK { return rc }
        added = added + 1usize
      } else if bytes_eq_ci_str(src, ps, plen_p, "nth-child") {
        if p >= end { return ERR_BAD_SELECTOR }
        if src[p] != 40u8 { return ERR_BAD_SELECTOR }
        p = p + 1usize
        let arg_s: usize = p
        while p < end {
          if src[p] == 41u8 { break }
          p = p + 1usize
        }
        if p >= end { return ERR_BAD_SELECTOR }
        let arg_e: usize = p
        p = p + 1usize
        region nr {
          let mut oa = alloc<i32>(1usize) in nr
          let mut ob = alloc<i32>(1usize) in nr
          let nrc: i32 = parse_nth_expr(src, arg_s, arg_e - arg_s, oa, ob)
          if nrc != OK { return nrc }
          let rc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_NTH_CHILD, 0u32, 0u32, 0u32, 0u32, oa[0usize], ob[0usize])
          if rc != OK { return rc }
          added = added + 1usize
        }
      } else if bytes_eq_ci_str(src, ps, plen_p, "not") {
        if !allow_not { return ERR_BAD_SELECTOR }
        if p >= end { return ERR_BAD_SELECTOR }
        if src[p] != 40u8 { return ERR_BAD_SELECTOR }
        p = p + 1usize
        while p < end {
          if !is_ws(src[p]) { break }
          p = p + 1usize
        }
        let si: usize = s_cnt[0usize]
        let prc: i32 = css_push_simp(s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt, SIMP_NOT, 0u32, 0u32, 0u32, 0u32, 0i32, 0i32)
        if prc != OK { return prc }
        added = added + 1usize
        region nr {
          let mut sub_pos = alloc<usize>(1usize) in nr
          let mut sub_s = alloc<u32>(1usize) in nr
          let mut sub_l = alloc<u32>(1usize) in nr
          sub_pos[0usize] = p
          let src_rc: i32 = css_parse_compound(
            src, sub_pos, end, false,
            cpool, cplen, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt,
            sub_s, sub_l
          )
          if src_rc != OK { return src_rc }
          p = sub_pos[0usize]
          while p < end {
            if !is_ws(src[p]) { break }
            p = p + 1usize
          }
          if p >= end { return ERR_BAD_SELECTOR }
          if src[p] != 41u8 { return ERR_BAD_SELECTOR }
          p = p + 1usize
          if si >= s_koff.len() || si >= s_klen.len() { return ERR_CAPACITY }
          s_koff[si] = sub_s[0usize]
          s_klen[si] = sub_l[0usize]
        }
      } else {
        return ERR_BAD_SELECTOR
      }
    } else {
      break
    }
  }

  if added == 0usize { return ERR_BAD_SELECTOR }
  pos[0usize] = p
  out_start[0usize] = start_s as u32
  out_len[0usize] = (s_cnt[0usize] - start_s) as u32
  return OK
}

fn css_parse(
  src: &[u8], len: usize,
  cpool: &mut [u8], cplen: &mut [usize],
  cx_start: &mut [u32], cx_len: &mut [u32], cx_cnt: &mut [usize],
  co_sstart: &mut [u32], co_slen: &mut [u32], co_comb: &mut [u8], co_cnt: &mut [usize],
  s_kind: &mut [u8], s_koff: &mut [u32], s_klen: &mut [u32],
  s_voff: &mut [u32], s_vlen: &mut [u32], s_na: &mut [i32], s_nb: &mut [i32], s_cnt: &mut [usize]
) -> i32 {
  if len > src.len() || cplen.len() < 1usize || cx_cnt.len() < 1usize || co_cnt.len() < 1usize || s_cnt.len() < 1usize {
    return ERR_CAPACITY
  }
  cplen[0usize] = 0usize
  cx_cnt[0usize] = 0usize
  co_cnt[0usize] = 0usize
  s_cnt[0usize] = 0usize

  let mut p: usize = 0usize
  while p < len {
    if !is_ws(src[p]) { break }
    p = p + 1usize
  }
  if p >= len { return ERR_BAD_SELECTOR }

  region pr {
    let mut pos_box = alloc<usize>(1usize) in pr
    let mut os_box = alloc<u32>(1usize) in pr
    let mut ol_box = alloc<u32>(1usize) in pr

    let mut need_complex: bool = true
    while need_complex {
      while p < len {
        if !is_ws(src[p]) { break }
        p = p + 1usize
      }
      if p >= len { return ERR_BAD_SELECTOR }
      let cxi: usize = cx_cnt[0usize]
      if cxi >= cx_start.len() || cxi >= cx_len.len() { return ERR_CAPACITY }
      let comp_begin: usize = co_cnt[0usize]

      // Parse first compound in complex selector
      pos_box[0usize] = p
      let rc0: i32 = css_parse_compound(
        src, pos_box, len, true,
        cpool, cplen, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt,
        os_box, ol_box
      )
      if rc0 != OK { return rc0 }
      p = pos_box[0usize]
      let coi0: usize = co_cnt[0usize]
      if coi0 >= co_sstart.len() || coi0 >= co_slen.len() || coi0 >= co_comb.len() { return ERR_CAPACITY }
      co_sstart[coi0] = os_box[0usize]
      co_slen[coi0] = ol_box[0usize]
      co_comb[coi0] = COMB_NONE
      co_cnt[0usize] = coi0 + 1usize

      // Parse combinator + compound pairs
      while p < len {
        let mut saw_ws: bool = false
        while p < len {
          if !is_ws(src[p]) { break }
          saw_ws = true
          p = p + 1usize
        }
        if p >= len { break }
        let cp: u8 = src[p]
        if cp == 44u8 { break } // ','
        let mut comb: u8 = COMB_NONE
        if cp == 62u8 { comb = COMB_CHILD; p = p + 1usize }
        else if cp == 43u8 { comb = COMB_ADJ; p = p + 1usize }
        else if cp == 126u8 { comb = COMB_SIB; p = p + 1usize }
        else if saw_ws { comb = COMB_DESC }
        else { return ERR_BAD_SELECTOR }

        while p < len {
          if !is_ws(src[p]) { break }
          p = p + 1usize
        }
        if p >= len { return ERR_BAD_SELECTOR }
        pos_box[0usize] = p
        let rcn: i32 = css_parse_compound(
          src, pos_box, len, true,
          cpool, cplen, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb, s_cnt,
          os_box, ol_box
        )
        if rcn != OK { return rcn }
        p = pos_box[0usize]
        let coi: usize = co_cnt[0usize]
        if coi >= co_sstart.len() || coi >= co_slen.len() || coi >= co_comb.len() { return ERR_CAPACITY }
        co_sstart[coi] = os_box[0usize]
        co_slen[coi] = ol_box[0usize]
        co_comb[coi] = comb
        co_cnt[0usize] = coi + 1usize
      }

      cx_start[cxi] = comp_begin as u32
      cx_len[cxi] = (co_cnt[0usize] - comp_begin) as u32
      cx_cnt[0usize] = cxi + 1usize

      if p < len && src[p] == 44u8 {
        p = p + 1usize
        need_complex = true
      } else {
        need_complex = false
      }
    }
    while p < len {
      if !is_ws(src[p]) { break }
      p = p + 1usize
    }
    if p != len { return ERR_BAD_SELECTOR }
  }
  return OK
}

fn find_attr_idx(
  nid: usize, name_buf: &[u8], noff: usize, nlen: usize,
  pool: &[u8], n_attr_start: &[u32], n_attr_cnt: &[u32],
  a_noff: &[u32], a_nlen: &[u32]
) -> i32 {
  let astart: usize = n_attr_start[nid] as usize
  let acnt: usize = n_attr_cnt[nid] as usize
  for i in 0usize..acnt {
    let ai: usize = astart + i
    if (a_nlen[ai] as usize) == nlen && bytes_eq(pool, a_noff[ai] as usize, nlen, name_buf, noff, nlen) {
      return ai as i32
    }
  }
  return -1i32
}

fn find_attr_id(
  nid: usize, pool: &[u8], n_attr_start: &[u32], n_attr_cnt: &[u32],
  a_noff: &[u32], a_nlen: &[u32]
) -> i32 {
  let astart: usize = n_attr_start[nid] as usize
  let acnt: usize = n_attr_cnt[nid] as usize
  let pk_id: u64 = p2(105u64, 100u64)
  for i in 0usize..acnt {
    let ai: usize = astart + i
    if a_nlen[ai] == 2u32 && pack_bytes_u64(pool, a_noff[ai] as usize, 2usize) == pk_id {
      return ai as i32
    }
  }
  return -1i32
}

fn find_attr_class(
  nid: usize, pool: &[u8], n_attr_start: &[u32], n_attr_cnt: &[u32],
  a_noff: &[u32], a_nlen: &[u32]
) -> i32 {
  let astart: usize = n_attr_start[nid] as usize
  let acnt: usize = n_attr_cnt[nid] as usize
  let pk_cls: u64 = p5(99u64, 108u64, 97u64, 115u64, 115u64)
  for i in 0usize..acnt {
    let ai: usize = astart + i
    if a_nlen[ai] == 5u32 && pack_bytes_u64(pool, a_noff[ai] as usize, 5usize) == pk_cls {
      return ai as i32
    }
  }
  return -1i32
}

fn attr_has_word(pool: &[u8], voff: usize, vlen: usize, cpool: &[u8], woff: usize, wlen: usize) -> bool {
  if wlen == 0usize { return false }
  let end: usize = voff + vlen
  let mut i: usize = voff
  while i < end {
    while i < end && is_ws(pool[i]) { i = i + 1usize }
    let s: usize = i
    while i < end && !is_ws(pool[i]) { i = i + 1usize }
    if i - s == wlen && bytes_eq(pool, s, wlen, cpool, woff, wlen) { return true }
  }
  return false
}

fn attr_has_substr(pool: &[u8], voff: usize, vlen: usize, cpool: &[u8], woff: usize, wlen: usize) -> bool {
  if wlen == 0usize { return false }
  if wlen > vlen { return false }
  let limit: usize = vlen - wlen + 1usize
  for i in 0usize..limit {
    if bytes_eq(pool, voff + i, wlen, cpool, woff, wlen) { return true }
  }
  return false
}

fn elem_child_index_1based(nid: u32, n_kind: &[u8], n_prev: &[u32]) -> i32 {
  let mut idx: i32 = 1i32
  let mut cur: u32 = n_prev[nid as usize]
  while cur != NO_NODE {
    if n_kind[cur as usize] == NODE_ELEM { idx = idx + 1i32 }
    cur = n_prev[cur as usize]
  }
  return idx
}

fn is_first_elem_child(nid: u32, n_kind: &[u8], n_prev: &[u32]) -> bool {
  let mut cur: u32 = n_prev[nid as usize]
  while cur != NO_NODE {
    if n_kind[cur as usize] == NODE_ELEM { return false }
    cur = n_prev[cur as usize]
  }
  return true
}

fn is_last_elem_child(nid: u32, n_kind: &[u8], n_next: &[u32]) -> bool {
  let mut cur: u32 = n_next[nid as usize]
  while cur != NO_NODE {
    if n_kind[cur as usize] == NODE_ELEM { return false }
    cur = n_next[cur as usize]
  }
  return true
}

fn is_empty_elem(nid: u32, n_kind: &[u8], n_len: &[u32], n_first: &[u32], n_next: &[u32]) -> bool {
  let mut ch: u32 = n_first[nid as usize]
  while ch != NO_NODE {
    let ci: usize = ch as usize
    let k: u8 = n_kind[ci]
    if k == NODE_ELEM { return false }
    if k == NODE_TEXT && n_len[ci] > 0u32 { return false }
    ch = n_next[ci]
  }
  return true
}

fn match_simple_atom(
  nid: u32, si: usize,
  pool: &[u8], n_kind: &[u8], n_off: &[u32], n_len: &[u32],
  n_attr_start: &[u32], n_attr_cnt: &[u32],
  n_first: &[u32], n_next: &[u32], n_prev: &[u32],
  a_noff: &[u32], a_nlen: &[u32], a_voff: &[u32], a_vlen: &[u32],
  cpool: &[u8], s_kind: &[u8], s_koff: &[u32], s_klen: &[u32],
  s_voff: &[u32], s_vlen: &[u32], s_na: &[i32], s_nb: &[i32]
) -> bool {
  let ni: usize = nid as usize
  if si >= s_kind.len() || si >= s_koff.len() || si >= s_klen.len() ||
     si >= s_voff.len() || si >= s_vlen.len() || si >= s_na.len() || si >= s_nb.len() {
    return false
  }
  let sk: u8 = s_kind[si]
  if sk == SIMP_ANY { return true }
  if sk == SIMP_TAG {
    return bytes_eq(pool, n_off[ni] as usize, n_len[ni] as usize, cpool, s_koff[si] as usize, s_klen[si] as usize)
  }
  if sk == SIMP_ID {
    let ai: i32 = find_attr_id(ni, pool, n_attr_start, n_attr_cnt, a_noff, a_nlen)
    if ai < 0i32 { return false }
    let a: usize = ai as usize
    return bytes_eq(pool, a_voff[a] as usize, a_vlen[a] as usize, cpool, s_koff[si] as usize, s_klen[si] as usize)
  }
  if sk == SIMP_CLASS {
    let ai: i32 = find_attr_class(ni, pool, n_attr_start, n_attr_cnt, a_noff, a_nlen)
    if ai < 0i32 { return false }
    let a: usize = ai as usize
    return attr_has_word(pool, a_voff[a] as usize, a_vlen[a] as usize, cpool, s_koff[si] as usize, s_klen[si] as usize)
  }
  if sk >= SIMP_ATTR_EXISTS && sk <= SIMP_ATTR_DASH {
    let ai: i32 = find_attr_idx(ni, cpool, s_koff[si] as usize, s_klen[si] as usize, pool, n_attr_start, n_attr_cnt, a_noff, a_nlen)
    if ai < 0i32 { return false }
    let a: usize = ai as usize
    let voff: usize = a_voff[a] as usize
    let vlen: usize = a_vlen[a] as usize
    let woff: usize = s_voff[si] as usize
    let wlen: usize = s_vlen[si] as usize
    if sk == SIMP_ATTR_EXISTS { return true }
    if sk == SIMP_ATTR_EQ { return bytes_eq(pool, voff, vlen, cpool, woff, wlen) }
    if sk == SIMP_ATTR_PREFIX { return wlen > 0usize && vlen >= wlen && bytes_eq(pool, voff, wlen, cpool, woff, wlen) }
    if sk == SIMP_ATTR_SUFFIX { return wlen > 0usize && vlen >= wlen && bytes_eq(pool, voff + (vlen - wlen), wlen, cpool, woff, wlen) }
    if sk == SIMP_ATTR_SUBSTR { return attr_has_substr(pool, voff, vlen, cpool, woff, wlen) }
    if sk == SIMP_ATTR_WORD { return attr_has_word(pool, voff, vlen, cpool, woff, wlen) }
    if sk == SIMP_ATTR_DASH {
      let exact: bool = bytes_eq(pool, voff, vlen, cpool, woff, wlen)
      let di: usize = voff + wlen
      let dash: bool = vlen > wlen && di < pool.len() && bytes_eq(pool, voff, wlen, cpool, woff, wlen) && pool[di] == 45u8
      return exact || dash
    }
    return false
  }
  if sk == SIMP_FIRST_CHILD { return is_first_elem_child(nid, n_kind, n_prev) }
  if sk == SIMP_LAST_CHILD { return is_last_elem_child(nid, n_kind, n_next) }
  if sk == SIMP_EMPTY { return is_empty_elem(nid, n_kind, n_len, n_first, n_next) }
  if sk == SIMP_NTH_CHILD {
    let idx: i32 = elem_child_index_1based(nid, n_kind, n_prev)
    let a: i32 = s_na[si]
    let b: i32 = s_nb[si]
    if a == 0i32 { return idx == b }
    let diff: i32 = idx - b
    if a > 0i32 { return diff >= 0i32 && (diff % a) == 0i32 }
    return diff <= 0i32 && ((-diff) % (-a)) == 0i32
  }
  return false
}

fn match_simple_range(
  nid: u32, s_start: usize, s_len: usize,
  pool: &[u8], n_kind: &[u8], n_off: &[u32], n_len: &[u32],
  n_attr_start: &[u32], n_attr_cnt: &[u32],
  n_first: &[u32], n_next: &[u32], n_prev: &[u32],
  a_noff: &[u32], a_nlen: &[u32], a_voff: &[u32], a_vlen: &[u32],
  cpool: &[u8], s_kind: &[u8], s_koff: &[u32], s_klen: &[u32],
  s_voff: &[u32], s_vlen: &[u32], s_na: &[i32], s_nb: &[i32]
) -> bool {
  let mut si: usize = s_start
  let s_end: usize = s_start + s_len
  if s_end < s_start || s_end > s_kind.len() || s_end > s_koff.len() || s_end > s_klen.len() {
    return false
  }
  while si < s_end {
    if s_kind[si] == SIMP_NOT {
      let sub_s: usize = s_koff[si] as usize
      let sub_l: usize = s_klen[si] as usize
      let mut all_sub: bool = true
      for sj in sub_s..(sub_s + sub_l) {
        if !match_simple_atom(
          nid, sj, pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
          n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
          cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
        ) {
          all_sub = false
          break
        }
      }
      if all_sub { return false }
      si = sub_s + sub_l
    } else {
      if !match_simple_atom(
        nid, si, pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
        n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
        cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
      ) {
        return false
      }
      si = si + 1usize
    }
  }
  return true
}

fn match_complex_at(
  nid: u32, comp_base: usize, comp_idx: usize,
  pool: &[u8], n_kind: &[u8], n_off: &[u32], n_len: &[u32],
  n_attr_start: &[u32], n_attr_cnt: &[u32],
  n_parent: &[u32], n_first: &[u32], n_next: &[u32], n_prev: &[u32],
  a_noff: &[u32], a_nlen: &[u32], a_voff: &[u32], a_vlen: &[u32],
  cpool: &[u8], co_sstart: &[u32], co_slen: &[u32], co_comb: &[u8],
  s_kind: &[u8], s_koff: &[u32], s_klen: &[u32],
  s_voff: &[u32], s_vlen: &[u32], s_na: &[i32], s_nb: &[i32],
  st_node: &mut [u32], st_idx: &mut [usize]
) -> bool
  requires st_node.len() >= 1usize && st_idx.len() >= 1usize
{
  // Fast check on rightmost compound
  let ci0: usize = comp_base + comp_idx
  if !match_simple_range(
    nid, co_sstart[ci0] as usize, co_slen[ci0] as usize,
    pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
    n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
    cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
  ) {
    return false
  }
  if comp_idx == 0usize { return true }
  // Iterative backtracking stack (zero recursion, zero per-call alloc)
  let cap: usize = if st_node.len() < st_idx.len() { st_node.len() } else { st_idx.len() }
  st_node[0usize] = nid
  st_idx[0usize] = comp_idx
  let mut sp: usize = 1usize
  while sp > 0usize {
    sp = sp - 1usize
    let cur_n: u32 = st_node[sp]
    let cur_i: usize = st_idx[sp]
    let cur_ni: usize = cur_n as usize
    let ci: usize = comp_base + cur_i
    if ci >= co_comb.len() || cur_i == 0usize { return false }
    let comb: u8 = co_comb[ci]
    let prev_i: usize = cur_i - 1usize
    let pci: usize = comp_base + prev_i
    if pci >= co_sstart.len() || pci >= co_slen.len() { return false }
    let p_sstart: usize = co_sstart[pci] as usize
    let p_slen: usize = co_slen[pci] as usize
    if comb == COMB_CHILD {
      if cur_ni >= n_parent.len() { return false }
      let pnode: u32 = n_parent[cur_ni]
      let pni: usize = pnode as usize
      if pnode != NO_NODE && pni < n_kind.len() && n_kind[pni] == NODE_ELEM {
        if match_simple_range(
          pnode, p_sstart, p_slen,
          pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
          n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
          cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
        ) {
          if prev_i == 0usize { return true }
          if sp < st_node.len() && sp < st_idx.len() { st_node[sp] = pnode; st_idx[sp] = prev_i; sp = sp + 1usize }
        }
      }
    } else if comb == COMB_DESC {
      if cur_ni >= n_parent.len() { return false }
      let mut pnode: u32 = n_parent[cur_ni]
      while pnode != NO_NODE {
        let pni: usize = pnode as usize
        if pni >= n_kind.len() || pni >= n_parent.len() { break }
        if n_kind[pni] != NODE_ELEM { break }
        if match_simple_range(
          pnode, p_sstart, p_slen,
          pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
          n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
          cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
        ) {
          if prev_i == 0usize { return true }
          if sp < st_node.len() && sp < st_idx.len() { st_node[sp] = pnode; st_idx[sp] = prev_i; sp = sp + 1usize }
        }
        pnode = n_parent[pni]
      }
    } else if comb == COMB_ADJ {
      if cur_ni >= n_prev.len() { return false }
      let mut sib: u32 = n_prev[cur_ni]
      while sib != NO_NODE {
        let sni: usize = sib as usize
        if sni >= n_kind.len() || sni >= n_prev.len() { sib = NO_NODE; break }
        if n_kind[sni] == NODE_ELEM { break }
        sib = n_prev[sni]
      }
      if sib != NO_NODE {
        if match_simple_range(
          sib, p_sstart, p_slen,
          pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
          n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
          cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
        ) {
          if prev_i == 0usize { return true }
          if sp < st_node.len() && sp < st_idx.len() { st_node[sp] = sib; st_idx[sp] = prev_i; sp = sp + 1usize }
        }
      }
    } else if comb == COMB_SIB {
      if cur_ni >= n_prev.len() { return false }
      let mut sib: u32 = n_prev[cur_ni]
      while sib != NO_NODE {
        let sni: usize = sib as usize
        if sni >= n_kind.len() || sni >= n_prev.len() { break }
        if n_kind[sni] == NODE_ELEM {
          if match_simple_range(
            sib, p_sstart, p_slen,
            pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
            n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
            cpool, s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb
          ) {
            if prev_i == 0usize { return true }
            if sp < st_node.len() && sp < st_idx.len() { st_node[sp] = sib; st_idx[sp] = prev_i; sp = sp + 1usize }
          }
        }
        sib = n_prev[sni]
      }
    }
  }
  return false
}

fn css_select_all(
  n_nodes: usize,
  pool: &[u8], n_kind: &[u8], n_off: &[u32], n_len: &[u32],
  n_attr_start: &[u32], n_attr_cnt: &[u32],
  n_parent: &[u32], n_first: &[u32], n_next: &[u32], n_prev: &[u32],
  a_noff: &[u32], a_nlen: &[u32], a_voff: &[u32], a_vlen: &[u32],
  cpool: &[u8], cx_start: &[u32], cx_len: &[u32], n_cx: usize,
  co_sstart: &[u32], co_slen: &[u32], co_comb: &[u8],
  s_kind: &[u8], s_koff: &[u32], s_klen: &[u32],
  s_voff: &[u32], s_vlen: &[u32], s_na: &[i32], s_nb: &[i32],
  matches: &mut [u32], max_matches: usize
) -> usize {
  let mut mcnt: usize = 0usize
  region sr {
    let mut st_node = alloc<u32>(128usize) in sr
    let mut st_idx = alloc<usize>(128usize) in sr
    for ni in 1usize..n_nodes {
      if n_kind[ni] == NODE_ELEM {
        let mut hit: bool = false
        for cxi in 0usize..n_cx {
          let base: usize = cx_start[cxi] as usize
          let clen: usize = cx_len[cxi] as usize
          if clen > 0usize {
            if match_complex_at(
              ni as u32, base, clen - 1usize,
              pool, n_kind, n_off, n_len, n_attr_start, n_attr_cnt,
              n_parent, n_first, n_next, n_prev, a_noff, a_nlen, a_voff, a_vlen,
              cpool, co_sstart, co_slen, co_comb,
              s_kind, s_koff, s_klen, s_voff, s_vlen, s_na, s_nb,
              st_node, st_idx
            ) {
              hit = true
              break
            }
          }
        }
        if hit {
          if mcnt < max_matches {
            matches[mcnt] = ni as u32
          }
          mcnt = mcnt + 1usize
        }
      }
    }
  }
  return mcnt
}

// ============================================================================
// 7. Built-In 32-Case Spec & 15/15 OWASP XSS Selftest
// ============================================================================

fn copy_str_to_buf(s: str, buf: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { buf[i] = str_byte(s, i) }
  return n
}

fn run_sanitize_str(html: str, out: &mut [u8], olen: &mut [usize]) -> i32 {
  region sr {
    let n: usize = html.len()
    let mut src = alloc<u8>(if n > 0usize { n } else { 1usize }) in sr
    for i in 0usize..n { src[i] = str_byte(html, i) }
    let mut pool = alloc<u8>(16384usize) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut n_kind = alloc<u8>(512usize) in sr
    let mut n_off = alloc<u32>(512usize) in sr
    let mut n_len = alloc<u32>(512usize) in sr
    let mut n_hash = alloc<u64>(512usize) in sr
    let mut n_as = alloc<u32>(512usize) in sr
    let mut n_ac = alloc<u32>(512usize) in sr
    let mut n_par = alloc<u32>(512usize) in sr
    let mut n_fir = alloc<u32>(512usize) in sr
    let mut n_las = alloc<u32>(512usize) in sr
    let mut n_nxt = alloc<u32>(512usize) in sr
    let mut n_prv = alloc<u32>(512usize) in sr
    let mut n_cnt = alloc<usize>(1usize) in sr
    let mut a_no = alloc<u32>(512usize) in sr
    let mut a_nl = alloc<u32>(512usize) in sr
    let mut a_vo = alloc<u32>(512usize) in sr
    let mut a_vl = alloc<u32>(512usize) in sr
    let mut a_cnt = alloc<usize>(1usize) in sr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in sr
    let mut md = alloc<usize>(1usize) in sr
    let prc: i32 = html_parse(
      src, 0usize, n, pool, plen,
      n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
      a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
    )
    if prc != OK { return prc }
    let mut wn = alloc<u32>(MAX_DEPTH + 8usize) in sr
    let mut ws = alloc<u8>(MAX_DEPTH + 8usize) in sr
    return sanitize_dom(
      pool, n_kind, n_off, n_len, n_hash, n_as, n_ac, n_fir, n_nxt,
      a_no, a_nl, a_vo, a_vl, out, olen, wn, ws
    )
  }
}

fn run_select_count(html: str, sel: str, out_cnt: &mut [usize]) -> i32 {
  region sr {
    let hn: usize = html.len()
    let sn: usize = sel.len()
    let mut hbuf = alloc<u8>(if hn > 0usize { hn } else { 1usize }) in sr
    let mut sbuf = alloc<u8>(if sn > 0usize { sn } else { 1usize }) in sr
    for i in 0usize..hn { hbuf[i] = str_byte(html, i) }
    for i in 0usize..sn { sbuf[i] = str_byte(sel, i) }

    let mut cpool = alloc<u8>(CSS_MAX_STR) in sr
    let mut cplen = alloc<usize>(1usize) in sr
    let mut cx_s = alloc<u32>(CSS_MAX_COMPLEX) in sr
    let mut cx_l = alloc<u32>(CSS_MAX_COMPLEX) in sr
    let mut cx_c = alloc<usize>(1usize) in sr
    let mut co_ss = alloc<u32>(CSS_MAX_COMP) in sr
    let mut co_sl = alloc<u32>(CSS_MAX_COMP) in sr
    let mut co_cb = alloc<u8>(CSS_MAX_COMP) in sr
    let mut co_c = alloc<usize>(1usize) in sr
    let mut s_k = alloc<u8>(CSS_MAX_SIMP) in sr
    let mut s_ko = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_kl = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_vo = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_vl = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_na = alloc<i32>(CSS_MAX_SIMP) in sr
    let mut s_nb = alloc<i32>(CSS_MAX_SIMP) in sr
    let mut s_c = alloc<usize>(1usize) in sr

    let crc: i32 = css_parse(
      sbuf, sn, cpool, cplen,
      cx_s, cx_l, cx_c, co_ss, co_sl, co_cb, co_c,
      s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, s_c
    )
    if crc != OK { return crc }

    let mut pool = alloc<u8>(16384usize) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut n_kind = alloc<u8>(512usize) in sr
    let mut n_off = alloc<u32>(512usize) in sr
    let mut n_len = alloc<u32>(512usize) in sr
    let mut n_hash = alloc<u64>(512usize) in sr
    let mut n_as = alloc<u32>(512usize) in sr
    let mut n_ac = alloc<u32>(512usize) in sr
    let mut n_par = alloc<u32>(512usize) in sr
    let mut n_fir = alloc<u32>(512usize) in sr
    let mut n_las = alloc<u32>(512usize) in sr
    let mut n_nxt = alloc<u32>(512usize) in sr
    let mut n_prv = alloc<u32>(512usize) in sr
    let mut n_cnt = alloc<usize>(1usize) in sr
    let mut a_no = alloc<u32>(512usize) in sr
    let mut a_nl = alloc<u32>(512usize) in sr
    let mut a_vo = alloc<u32>(512usize) in sr
    let mut a_vl = alloc<u32>(512usize) in sr
    let mut a_cnt = alloc<usize>(1usize) in sr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in sr
    let mut md = alloc<usize>(1usize) in sr
    let prc: i32 = html_parse(
      hbuf, 0usize, hn, pool, plen,
      n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
      a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
    )
    if prc != OK { return prc }

    let mut matches = alloc<u32>(512usize) in sr
    let m: usize = css_select_all(
      n_cnt[0usize], pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
      a_no, a_nl, a_vo, a_vl, cpool, cx_s, cx_l, cx_c[0usize], co_ss, co_sl, co_cb,
      s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, matches, 512usize
    )
    out_cnt[0usize] = m
    return OK
  }
}

fn owasp_payload(idx: usize) -> str {
  if idx == 0usize { return "<script>alert(1)</script><p>ok0</p>" }
  if idx == 1usize { return "<SCRIPT SRC=\"http://evil.example/xss.js\"></SCRIPT><p>ok1</p>" }
  if idx == 2usize { return "<img src=/a.png onerror=alert(1) alt=ok2>" }
  if idx == 3usize { return "<svg onload=\"alert(1)\"><script>alert(2)</script></svg><p>ok3</p>" }
  if idx == 4usize { return "<iframe src=\"javascript:alert(1)\"></iframe><p>ok4</p>" }
  if idx == 5usize { return "<a href=\"javascript:alert(1)\">ok5</a>" }
  if idx == 6usize { return "<a href=\"&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;:alert(1)\">ok6</a>" }
  if idx == 7usize { return "<a href=\"&#x6A;&#x61;vascript:alert(1)\">ok7</a>" }
  if idx == 8usize { return "<a href=\"  \t\n jAvAsCrIpT:alert(1)\">ok8</a>" }
  if idx == 9usize { return "<a href=\"java&#x09;script:alert(1)\">ok9</a>" }
  if idx == 10usize { return "<a href=\"vbscript:msgbox(1)\">ok10</a>" }
  if idx == 11usize { return "<a href=\"data:text/html,<script>alert(1)</script>\">ok11</a>" }
  if idx == 12usize { return "<object data=\"javascript:alert(1)\"></object><embed src=\"evil.swf\"><p>ok12</p>" }
  if idx == 13usize { return "<div style=\"background:url(javascript:alert(1))\" onmouseover=\"alert(1)\" onclick=alert(2)>ok13</div>" }
  return "<math><mtext><img src=x onerror=alert(1)></mtext></math><p>ok14</p>"
}

fn owasp_expected(idx: usize) -> str {
  if idx == 0usize { return "<p>ok0</p>" }
  if idx == 1usize { return "<p>ok1</p>" }
  if idx == 2usize { return "<img src=\"/a.png\" alt=\"ok2\">" }
  if idx == 3usize { return "<p>ok3</p>" }
  if idx == 4usize { return "<p>ok4</p>" }
  if idx == 5usize { return "<a>ok5</a>" }
  if idx == 6usize { return "<a>ok6</a>" }
  if idx == 7usize { return "<a>ok7</a>" }
  if idx == 8usize { return "<a>ok8</a>" }
  if idx == 9usize { return "<a>ok9</a>" }
  if idx == 10usize { return "<a>ok10</a>" }
  if idx == 11usize { return "<a>ok11</a>" }
  if idx == 12usize { return "<p>ok12</p>" }
  if idx == 13usize { return "<div>ok13</div>" }
  return "<p>ok14</p>"
}

fn cmd_selftest(color: bool) -> i32 {
  region tr {
    let mut pass: usize = 0usize
    let mut total: usize = 0usize
    let mut digest: u64 = FNV_OFFSET
    let mut obuf = alloc<u8>(16384usize) in tr
    let mut olen = alloc<usize>(1usize) in tr
    let mut mcnt = alloc<usize>(1usize) in tr

    // Test 1: Void elements never push onto stack
    total = total + 1usize
    let r1: i32 = run_sanitize_str("<div><br><hr><img src=\"/x.png\"><input type=text><wbr><span>end</span></div>", obuf, olen)
    let ok1: bool = (r1 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<div><br><hr><img src=\"/x.png\"><input type=\"text\"><wbr><span>end</span></div>")
    if ok1 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 2: Implicit closing <p><p>, <li><li>, <td><td>, <tr><tr>
    total = total + 1usize
    let r2: i32 = run_sanitize_str("<p>one<p>two<ul><li>a<li>b</ul><table><tr><td>1<td>2<tr><td>3</table>", obuf, olen)
    let ok2: bool = (r2 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<p>one</p><p>two</p><ul><li>a</li><li>b</li></ul><table><tr><td>1</td><td>2</td></tr><tr><td>3</td></tr></table>")
    if ok2 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 3: Raw-text <script>/<style>/<textarea> (textarea preserves escaped text, script/style stripped)
    total = total + 1usize
    let r3: i32 = run_sanitize_str("<script>if (a < b && c > d) { var x = \"<div>\"; }</script><style>a > b { color: red; }</style><textarea><b>a &amp; b</b></textarea>", obuf, olen)
    let ok3: bool = (r3 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<textarea>&lt;b&gt;a &amp; b&lt;/b&gt;</textarea>")
    if ok3 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 4: Comments stripped, DOCTYPE preserved
    total = total + 1usize
    let r4: i32 = run_sanitize_str("<!DOCTYPE html><!-- secret -- comment --><p>hi</p>", obuf, olen)
    let ok4: bool = (r4 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<!DOCTYPE html><p>hi</p>")
    if ok4 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 5: Entities (named, decimal, hex, &nbsp;, null/surrogate -> U+FFFD, unknown kept)
    total = total + 1usize
    let r5: i32 = run_sanitize_str("<p>&amp;&lt;&gt;&quot;&apos;&#65;&#x42;&bogus;</p>", obuf, olen)
    let ok5: bool = (r5 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<p>&amp;&lt;&gt;\"'AB&amp;bogus;</p>")
    if ok5 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 6: Numeric null & surrogate entity safe replacement (U+FFFD = 0xEF 0xBF 0xBD)
    total = total + 1usize
    let r6: i32 = run_sanitize_str("<p>&#0;&#xD800;&nbsp;</p>", obuf, olen)
    let ok6: bool = (r6 == OK) && olen[0usize] == 15usize &&
      obuf[3usize] == 239u8 && obuf[4usize] == 191u8 && obuf[5usize] == 189u8 &&
      obuf[6usize] == 239u8 && obuf[7usize] == 191u8 && obuf[8usize] == 189u8 &&
      obuf[9usize] == 194u8 && obuf[10usize] == 160u8
    if ok6 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Test 7: Case-insensitive tag/attr, duplicate attr first-wins, unquoted/single/double/boolean
    total = total + 1usize
    let r7: i32 = run_sanitize_str("<A HREF='https://good.example' href=\"https://evil.example\" DATA-X=42 disabled>go</A>", obuf, olen)
    let ok7: bool = (r7 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<a href=\"https://good.example\" data-x=\"42\" disabled=\"\">go</a>")
    if ok7 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    // Tests 8..22: 15/15 real OWASP XSS payloads neutralized
    let mut xss_pass: usize = 0usize
    for xi in 0usize..15usize {
      total = total + 1usize
      let rx: i32 = run_sanitize_str(owasp_payload(xi), obuf, olen)
      if rx == OK && bytes_eq_str(obuf, 0usize, olen[0usize], owasp_expected(xi)) {
        pass = pass + 1usize
        xss_pass = xss_pass + 1usize
        digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize])
      }
    }

    // CSS Selector Level 4 tests (Tests 23..29)
    let doc_css: str = "<main id=\"app\"><article class=\"post featured\" lang=\"en-US\"><h2>T</h2><p class=\"lead\">A</p><p class=\"body\">B</p><p></p></article><ul class=\"nav\"><li class=\"item\"><a href=\"https://a.example/doc.pdf\" title=\"user guide\">1</a></li><li class=\"item active\"><a href=\"https://b.example/x\" title=\"ref\">2</a></li><li class=\"item hidden\"><a href=\"/local\">3</a></li></ul></main>"

    // Test 23: *, tag, #id, .cls, compound
    total = total + 1usize
    let rc23a: i32 = run_select_count(doc_css, "main#app article.post.featured", mcnt)
    let c23a: usize = mcnt[0usize]
    let rc23b: i32 = run_select_count(doc_css, "*", mcnt)
    let c23b: usize = mcnt[0usize]
    if rc23a == OK && c23a == 1usize && rc23b == OK && c23b == 13usize {
      pass = pass + 1usize; digest = fnv1a_u64(digest, (c23a * 100usize + c23b) as u64)
    }

    // Test 24: Attribute operators ([attr], =, ^=, $=, *=, ~=, |=)
    total = total + 1usize
    let r24a: i32 = run_select_count(doc_css, "a[href]", mcnt); let c24a: usize = mcnt[0usize]
    let r24b: i32 = run_select_count(doc_css, "a[href^=\"https://\"]", mcnt); let c24b: usize = mcnt[0usize]
    let r24c: i32 = run_select_count(doc_css, "a[href$=\".pdf\"]", mcnt); let c24c: usize = mcnt[0usize]
    let r24d: i32 = run_select_count(doc_css, "a[title*=\"uid\"]", mcnt); let c24d: usize = mcnt[0usize]
    let r24e: i32 = run_select_count(doc_css, "li[class~=\"active\"]", mcnt); let c24e: usize = mcnt[0usize]
    let r24f: i32 = run_select_count(doc_css, "article[lang|=\"en\"]", mcnt); let c24f: usize = mcnt[0usize]
    let r24g: i32 = run_select_count(doc_css, "a[href=\"/local\"]", mcnt); let c24g: usize = mcnt[0usize]
    if r24a == OK && c24a == 3usize && r24b == OK && c24b == 2usize && r24c == OK && c24c == 1usize &&
       r24d == OK && c24d == 1usize && r24e == OK && c24e == 1usize && r24f == OK && c24f == 1usize &&
       r24g == OK && c24g == 1usize {
      pass = pass + 1usize; digest = fnv1a_u64(digest, 24001u64)
    }

    // Test 25: Combinators (descendant ' ', child '>', adjacent '+', general '~')
    total = total + 1usize
    let r25a: i32 = run_select_count(doc_css, "main a", mcnt); let c25a: usize = mcnt[0usize]
    let r25b: i32 = run_select_count(doc_css, "ul.nav > li", mcnt); let c25b: usize = mcnt[0usize]
    let r25c: i32 = run_select_count(doc_css, "h2 + p", mcnt); let c25c: usize = mcnt[0usize]
    let r25d: i32 = run_select_count(doc_css, "h2 ~ p", mcnt); let c25d: usize = mcnt[0usize]
    if r25a == OK && c25a == 3usize && r25b == OK && c25b == 3usize && r25c == OK && c25c == 1usize && r25d == OK && c25d == 3usize {
      pass = pass + 1usize; digest = fnv1a_u64(digest, 25001u64)
    }

    // Test 26: Pseudo-classes (:first-child, :last-child, :nth-child(An+B), :empty, :not())
    total = total + 1usize
    let r26a: i32 = run_select_count(doc_css, "ul > li:first-child", mcnt); let c26a: usize = mcnt[0usize]
    let r26b: i32 = run_select_count(doc_css, "ul > li:last-child", mcnt); let c26b: usize = mcnt[0usize]
    let r26c: i32 = run_select_count(doc_css, "ul > li:nth-child(2n+1)", mcnt); let c26c: usize = mcnt[0usize]
    let r26d: i32 = run_select_count(doc_css, "ul > li:nth-child(-n+2)", mcnt); let c26d: usize = mcnt[0usize]
    let r26e: i32 = run_select_count(doc_css, "p:empty", mcnt); let c26e: usize = mcnt[0usize]
    let r26f: i32 = run_select_count(doc_css, "ul > li:not(.hidden)", mcnt); let c26f: usize = mcnt[0usize]
    if r26a == OK && c26a == 1usize && r26b == OK && c26b == 1usize && r26c == OK && c26c == 2usize &&
       r26d == OK && c26d == 2usize && r26e == OK && c26e == 1usize && r26f == OK && c26f == 2usize {
      pass = pass + 1usize; digest = fnv1a_u64(digest, 26001u64)
    }

    // Test 27: Comma selector list with deduplication
    total = total + 1usize
    let r27: i32 = run_select_count(doc_css, "h2, p.lead, article > p.lead, li.active", mcnt)
    if r27 == OK && mcnt[0usize] == 3usize {
      pass = pass + 1usize; digest = fnv1a_u64(digest, 27003u64)
    }

    // Test 28: Fail-closed malformed CSS selectors
    total = total + 1usize
    let b1: i32 = run_select_count(doc_css, "div >", mcnt)
    let b2: i32 = run_select_count(doc_css, "[unclosed", mcnt)
    let b3: i32 = run_select_count(doc_css, ":unknown", mcnt)
    let b4: i32 = run_select_count(doc_css, ":nth-child(bad)", mcnt)
    let b5: i32 = run_select_count(doc_css, "div,,p", mcnt)
    let b6: i32 = run_select_count(doc_css, "", mcnt)
    if b1 == ERR_BAD_SELECTOR && b2 == ERR_BAD_SELECTOR && b3 == ERR_BAD_SELECTOR &&
       b4 == ERR_BAD_SELECTOR && b5 == ERR_BAD_SELECTOR && b6 == ERR_BAD_SELECTOR {
      pass = pass + 1usize; digest = fnv1a_u64(digest, 28006u64)
    }

    // Test 29: Fail-closed depth bomb (> 128 nested <div>)
    total = total + 1usize
    region dr {
      let mut bomb = alloc<u8>(1024usize) in dr
      let mut blen: usize = 0usize
      for _k in 0usize..130usize {
        bomb[blen] = 60u8; bomb[blen + 1usize] = 100u8; bomb[blen + 2usize] = 105u8; bomb[blen + 3usize] = 118u8; bomb[blen + 4usize] = 62u8
        blen = blen + 5usize
      }
      let mut pool = alloc<u8>(4096usize) in dr
      let mut plen = alloc<usize>(1usize) in dr
      let mut n_kind = alloc<u8>(256usize) in dr
      let mut n_off = alloc<u32>(256usize) in dr
      let mut n_len = alloc<u32>(256usize) in dr
      let mut n_hash = alloc<u64>(256usize) in dr
      let mut n_as = alloc<u32>(256usize) in dr
      let mut n_ac = alloc<u32>(256usize) in dr
      let mut n_par = alloc<u32>(256usize) in dr
      let mut n_fir = alloc<u32>(256usize) in dr
      let mut n_las = alloc<u32>(256usize) in dr
      let mut n_nxt = alloc<u32>(256usize) in dr
      let mut n_prv = alloc<u32>(256usize) in dr
      let mut n_cnt = alloc<usize>(1usize) in dr
      let mut a_no = alloc<u32>(64usize) in dr
      let mut a_nl = alloc<u32>(64usize) in dr
      let mut a_vo = alloc<u32>(64usize) in dr
      let mut a_vl = alloc<u32>(64usize) in dr
      let mut a_cnt = alloc<usize>(1usize) in dr
      let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in dr
      let mut md = alloc<usize>(1usize) in dr
      let drc: i32 = html_parse(
        bomb, 0usize, blen, pool, plen,
        n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
        a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
      )
      if drc == ERR_DEPTH { pass = pass + 1usize; digest = fnv1a_u64(digest, 29001u64) }
    }

    // Test 30: Fail-closed NUL byte in HTML
    total = total + 1usize
    region nr {
      let mut nbuf = alloc<u8>(16usize) in nr
      nbuf[0usize] = 60u8; nbuf[1usize] = 112u8; nbuf[2usize] = 62u8; nbuf[3usize] = 0u8
      nbuf[4usize] = 60u8; nbuf[5usize] = 47u8; nbuf[6usize] = 112u8; nbuf[7usize] = 62u8
      let mut pool = alloc<u8>(256usize) in nr
      let mut plen = alloc<usize>(1usize) in nr
      let mut n_kind = alloc<u8>(16usize) in nr
      let mut n_off = alloc<u32>(16usize) in nr
      let mut n_len = alloc<u32>(16usize) in nr
      let mut n_hash = alloc<u64>(16usize) in nr
      let mut n_as = alloc<u32>(16usize) in nr
      let mut n_ac = alloc<u32>(16usize) in nr
      let mut n_par = alloc<u32>(16usize) in nr
      let mut n_fir = alloc<u32>(16usize) in nr
      let mut n_las = alloc<u32>(16usize) in nr
      let mut n_nxt = alloc<u32>(16usize) in nr
      let mut n_prv = alloc<u32>(16usize) in nr
      let mut n_cnt = alloc<usize>(1usize) in nr
      let mut a_no = alloc<u32>(16usize) in nr
      let mut a_nl = alloc<u32>(16usize) in nr
      let mut a_vo = alloc<u32>(16usize) in nr
      let mut a_vl = alloc<u32>(16usize) in nr
      let mut a_cnt = alloc<usize>(1usize) in nr
      let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in nr
      let mut md = alloc<usize>(1usize) in nr
      let nrc: i32 = html_parse(
        nbuf, 0usize, 8usize, pool, plen,
        n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
        a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
      )
      if nrc == ERR_NUL { pass = pass + 1usize; digest = fnv1a_u64(digest, 30001u64) }
    }

    // Test 31: Fail-closed arena capacity exceeded
    total = total + 1usize
    region cr {
      let mut hbuf = alloc<u8>(64usize) in cr
      let hlen: usize = copy_str_to_buf("<div><p>a</p><p>b</p><p>c</p></div>", hbuf)
      let mut pool = alloc<u8>(256usize) in cr
      let mut plen = alloc<usize>(1usize) in cr
      let mut n_kind = alloc<u8>(3usize) in cr
      let mut n_off = alloc<u32>(3usize) in cr
      let mut n_len = alloc<u32>(3usize) in cr
      let mut n_hash = alloc<u64>(3usize) in cr
      let mut n_as = alloc<u32>(3usize) in cr
      let mut n_ac = alloc<u32>(3usize) in cr
      let mut n_par = alloc<u32>(3usize) in cr
      let mut n_fir = alloc<u32>(3usize) in cr
      let mut n_las = alloc<u32>(3usize) in cr
      let mut n_nxt = alloc<u32>(3usize) in cr
      let mut n_prv = alloc<u32>(3usize) in cr
      let mut n_cnt = alloc<usize>(1usize) in cr
      let mut a_no = alloc<u32>(8usize) in cr
      let mut a_nl = alloc<u32>(8usize) in cr
      let mut a_vo = alloc<u32>(8usize) in cr
      let mut a_vl = alloc<u32>(8usize) in cr
      let mut a_cnt = alloc<usize>(1usize) in cr
      let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in cr
      let mut md = alloc<usize>(1usize) in cr
      let crc: i32 = html_parse(
        hbuf, 0usize, hlen, pool, plen,
        n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
        a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
      )
      if crc == ERR_CAPACITY { pass = pass + 1usize; digest = fnv1a_u64(digest, 31001u64) }
    }

    // Test 32: Safe rich HTML preserved cleanly
    total = total + 1usize
    let r32: i32 = run_sanitize_str("<p class=\"lead\">Hello <a href=\"https://example.com/a?b=1&amp;c=2\" title=\"ok\">World</a> <img src=\"/img/a.png\" alt=\"pic\"></p>", obuf, olen)
    let ok32: bool = (r32 == OK) && bytes_eq_str(obuf, 0usize, olen[0usize], "<p class=\"lead\">Hello <a href=\"https://example.com/a?b=1&amp;c=2\" title=\"ok\">World</a> <img src=\"/img/a.png\" alt=\"pic\"></p>")
    if ok32 { pass = pass + 1usize; digest = fnv1a_bytes_seed(digest, obuf, 0usize, olen[0usize]) }

    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("phase_html selftest")
    stdout_esc(color, "[0m")
    stdout_str(" pass="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64(total as u64)
    stdout_str(" xss="); stdout_u64(xss_pass as u64); stdout_str("/15")
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    if pass != total { return 1i32 }
    return 0i32
  }
}

// ============================================================================
// 8. Deterministic 20,000-Doc (>= 40 MiB) HTML5 + Sanitize + CSS4 Benchmark
// ============================================================================

fn bench_append_str(buf: &mut [u8], pos: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  let p: usize = pos[0usize]
  if p + n <= buf.len() {
    for i in 0usize..n { buf[p + i] = str_byte(s, i) }
    pos[0usize] = p + n
  }
}

fn bench_append_u64(buf: &mut [u8], pos: &mut [usize], v: u64) -> () {
  let p: usize = pos[0usize]
  let w: usize = write_u64_dec(buf, p, v)
  pos[0usize] = p + w
}

fn gen_bench_doc(doc_id: usize, buf: &mut [u8], pos: &mut [usize]) -> () {
  let m3: usize = doc_id % 3usize
  let m4: usize = doc_id % 4usize
  let m5: usize = doc_id % 5usize
  bench_append_str(buf, pos, "<!DOCTYPE html><html lang=\"en-US\"><head><meta charset=\"utf-8\"><link rel=\"stylesheet\" href=\"/app.css\"><title>Doc #")
  bench_append_u64(buf, pos, doc_id as u64)
  bench_append_str(buf, pos, " &amp; Guide &#65;&#x42;</title><style>body > main { margin: 0; }</style><script>if (a < b && c > d) { alert(1); }</script></head><body><!-- banner comment --><header id=\"top\"><nav><ul><li><a href=\"https://docs.example/p/")
  bench_append_u64(buf, pos, doc_id as u64)
  bench_append_str(buf, pos, ".pdf\" title=\"user guide\">Home</a><li><a href=\"/about\" onclick=\"alert(1)\">About</a><li><a href=\"https://api.example/v2/")
  bench_append_u64(buf, pos, (doc_id % 97usize) as u64)
  bench_append_str(buf, pos, "\" title=\"api ref\">API</a><li><a href=\"&#106;avascript:alert(1)\">BadLink</a></ul></nav></header><main id=\"main\">")
  // 4 articles with implicit-close <p>, XSS probes, void elements, and cards (~2.35 KiB/doc -> ~47 MiB for 20k docs)
  for a in 0usize..4usize {
    bench_append_str(buf, pos, "<article class=\"post")
    if (doc_id + a) % 2usize == 0usize { bench_append_str(buf, pos, " featured") }
    bench_append_str(buf, pos, "\" data-id=\"")
    bench_append_u64(buf, pos, (doc_id * 4usize + a) as u64)
    bench_append_str(buf, pos, "\"><h2>Section ")
    bench_append_u64(buf, pos, a as u64)
    bench_append_str(buf, pos, "</h2><p class=\"lead\">Intro &amp; notes &lt;v2&gt; for item ")
    bench_append_u64(buf, pos, doc_id as u64)
    bench_append_str(buf, pos, "<p class=\"body\">Details with <img src=\"/img/p.png\" onerror=\"alert(2)\" alt=\"img\"><br><hr><input type=text value=\"ok\">")
    if a == 0usize && m3 == 0usize {
      bench_append_str(buf, pos, "<p></p>")
    }
    bench_append_str(buf, pos, "<div class=\"card")
    if m4 == 0usize && a == 1usize { bench_append_str(buf, pos, " archived") }
    bench_append_str(buf, pos, "\"><span data-tier=\"core")
    if (doc_id + a) % 3usize != 0usize { bench_append_str(buf, pos, " pro") }
    bench_append_str(buf, pos, "\">Badge</span><a href=\"https://cdn.example/f/")
    bench_append_u64(buf, pos, doc_id as u64)
    bench_append_str(buf, pos, "\" href=\"https://dup.example/ignored\">CDN</a></div>")
    if a == 1usize {
      if m5 == 0usize {
        bench_append_str(buf, pos, "<iframe src=\"javascript:alert(3)\"></iframe>")
      } else if m5 == 1usize {
        bench_append_str(buf, pos, "<svg onload=\"alert(4)\"><script>alert(5)</script></svg>")
      } else {
        bench_append_str(buf, pos, "<a href=\"data:text/html,<script>alert(6)</script>\">trap</a>")
      }
    }
    bench_append_str(buf, pos, "</article>")
  }
  // Table with implicit-close <td>/<tr>
  bench_append_str(buf, pos, "<table><tr><td>R1C1<td>R1C2<td>R1C3<tr><td>R2C1<td>R2C2<td>R2C3<tr><td>R3C1<td>R3C2<td>R3C3</table><footer><p class=\"foot\">End &copy; 2026</p></footer></main></body></html>")
}

fn bench_sel_str(idx: usize) -> str {
  if idx == 0usize { return "main > article.post h2 + p" }
  if idx == 1usize { return "nav ul > li:nth-child(2n+1) a[href^=\"https://\"]" }
  if idx == 2usize { return "table td:first-child, table td:last-child" }
  return "div.card:not(.archived) > span[data-tier~=\"pro\"], p:empty"
}

fn bench_chunk_worker(
  c_start: usize, c_end: usize, out_base: usize, n_docs: usize,
  corpus: &[u8], doc_off: &[usize], doc_len: &[usize],
  cpool: &[u8],
  sel_cx_s: &[u32], sel_cx_l: &[u32],
  cx_s: &[u32], cx_l: &[u32],
  cx_rhash: &[u64], cx_rlen: &[u32],
  co_ss: &[u32], co_sl: &[u32], co_cb: &[u8],
  s_k: &[u8], s_ko: &[u32], s_kl: &[u32],
  s_vo: &[u32], s_vl: &[u32], s_na: &[i32], s_nb: &[i32],
  out_nodes: &mut [u64], out_san: &mut [u64], out_matches: &mut [u64], out_hash: &mut [u64]
) -> () {
  region wr {
    let mut pool = alloc<u8>(8192usize) in wr
    let mut plen = alloc<usize>(1usize) in wr
    let mut n_kind = alloc<u8>(512usize) in wr
    let mut n_off = alloc<u32>(512usize) in wr
    let mut n_len = alloc<u32>(512usize) in wr
    let mut n_hash = alloc<u64>(512usize) in wr
    let mut n_as = alloc<u32>(512usize) in wr
    let mut n_ac = alloc<u32>(512usize) in wr
    let mut n_par = alloc<u32>(512usize) in wr
    let mut n_fir = alloc<u32>(512usize) in wr
    let mut n_las = alloc<u32>(512usize) in wr
    let mut n_nxt = alloc<u32>(512usize) in wr
    let mut n_prv = alloc<u32>(512usize) in wr
    let mut n_cnt = alloc<usize>(1usize) in wr
    let mut a_no = alloc<u32>(512usize) in wr
    let mut a_nl = alloc<u32>(512usize) in wr
    let mut a_vo = alloc<u32>(512usize) in wr
    let mut a_vl = alloc<u32>(512usize) in wr
    let mut a_cnt = alloc<usize>(1usize) in wr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in wr
    let mut md = alloc<usize>(1usize) in wr
    let mut san_out = alloc<u8>(8192usize) in wr
    let mut san_len = alloc<usize>(1usize) in wr
    let mut wn = alloc<u32>(MAX_DEPTH + 8usize) in wr
    let mut ws = alloc<u8>(MAX_DEPTH + 8usize) in wr
    let mut st_node = alloc<u32>(128usize) in wr
    let mut st_idx = alloc<usize>(128usize) in wr

    if sel_cx_s.len() < 4usize || sel_cx_l.len() < 4usize { return }
    let cx_cap: usize = cx_s.len()
    if cx_l.len() < cx_cap || cx_rhash.len() < cx_cap || cx_rlen.len() < cx_cap { return }
    let qb0: usize = sel_cx_s[0usize] as usize
    let ql0: usize = sel_cx_l[0usize] as usize
    let qb1: usize = sel_cx_s[1usize] as usize
    let ql1: usize = sel_cx_l[1usize] as usize
    let qb2: usize = sel_cx_s[2usize] as usize
    let ql2: usize = sel_cx_l[2usize] as usize
    let qb3: usize = sel_cx_s[3usize] as usize
    let ql3: usize = sel_cx_l[3usize] as usize

    // Hoist generalized rightmost-tag prefilter + 64-bit Bloom bitmask into scalar locals
    let mut use_fast: bool = true
    let mut rh0: u64 = 0u64; let mut rl0: u32 = 0u32; let mut cs0: usize = 0usize; let mut ci0: usize = 0usize
    if ql0 == 1usize && qb0 < cx_cap {
      let r0: u32 = cx_rlen[qb0]
      let l0: u32 = cx_l[qb0]
      if r0 > 0u32 && l0 > 0u32 {
        rh0 = cx_rhash[qb0]; rl0 = r0; cs0 = cx_s[qb0] as usize; ci0 = (l0 as usize) - 1usize
      } else { use_fast = false }
    } else { use_fast = false }
    let mut rh1: u64 = 0u64; let mut rl1: u32 = 0u32; let mut cs1: usize = 0usize; let mut ci1: usize = 0usize
    if ql1 == 1usize && qb1 < cx_cap {
      let r1: u32 = cx_rlen[qb1]
      let l1: u32 = cx_l[qb1]
      if r1 > 0u32 && l1 > 0u32 {
        rh1 = cx_rhash[qb1]; rl1 = r1; cs1 = cx_s[qb1] as usize; ci1 = (l1 as usize) - 1usize
      } else { use_fast = false }
    } else { use_fast = false }
    let mut rh2a: u64 = 0u64; let mut rl2a: u32 = 0u32; let mut cs2a: usize = 0usize; let mut ci2a: usize = 0usize
    let mut rh2b: u64 = 0u64; let mut rl2b: u32 = 0u32; let mut cs2b: usize = 0usize; let mut ci2b: usize = 0usize
    let qb2b: usize = qb2 + 1usize
    if ql2 == 2usize && qb2 < cx_cap && qb2b < cx_cap {
      let r2a: u32 = cx_rlen[qb2]; let l2a: u32 = cx_l[qb2]
      let r2b: u32 = cx_rlen[qb2b]; let l2b: u32 = cx_l[qb2b]
      if r2a > 0u32 && l2a > 0u32 && r2b > 0u32 && l2b > 0u32 {
        rh2a = cx_rhash[qb2]; rl2a = r2a; cs2a = cx_s[qb2] as usize; ci2a = (l2a as usize) - 1usize
        rh2b = cx_rhash[qb2b]; rl2b = r2b; cs2b = cx_s[qb2b] as usize; ci2b = (l2b as usize) - 1usize
      } else { use_fast = false }
    } else { use_fast = false }
    let mut rh3a: u64 = 0u64; let mut rl3a: u32 = 0u32; let mut cs3a: usize = 0usize; let mut ci3a: usize = 0usize
    let mut rh3b: u64 = 0u64; let mut rl3b: u32 = 0u32; let mut cs3b: usize = 0usize; let mut ci3b: usize = 0usize
    let qb3b: usize = qb3 + 1usize
    if ql3 == 2usize && qb3 < cx_cap && qb3b < cx_cap {
      let r3a: u32 = cx_rlen[qb3]; let l3a: u32 = cx_l[qb3]
      let r3b: u32 = cx_rlen[qb3b]; let l3b: u32 = cx_l[qb3b]
      if r3a > 0u32 && l3a > 0u32 && r3b > 0u32 && l3b > 0u32 {
        rh3a = cx_rhash[qb3]; rl3a = r3a; cs3a = cx_s[qb3] as usize; ci3a = (l3a as usize) - 1usize
        rh3b = cx_rhash[qb3b]; rl3b = r3b; cs3b = cx_s[qb3b] as usize; ci3b = (l3b as usize) - 1usize
      } else { use_fast = false }
    } else { use_fast = false }
    let tag_bloom: u64 = (1u64 << (rh0 & 63u64)) | (1u64 << (rh1 & 63u64)) |
      (1u64 << (rh2a & 63u64)) | (1u64 << (rh2b & 63u64)) |
      (1u64 << (rh3a & 63u64)) | (1u64 << (rh3b & 63u64))

    for ci in c_start..c_end {
      let start_doc: usize = (ci * n_docs) / BENCH_N_CHUNKS
      let end_doc: usize = ((ci + 1usize) * n_docs) / BENCH_N_CHUNKS
      let mut tot_nodes: u64 = 0u64
      let mut tot_san: u64 = 0u64
      let mut tot_matches: u64 = 0u64
      let mut h: u64 = FNV_OFFSET

      for di in start_doc..end_doc {
        if di >= doc_off.len() || di >= doc_len.len() { return }
        let prc: i32 = html_parse(
          corpus, doc_off[di], doc_len[di], pool, plen,
          n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
          a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
        )
        if prc != OK {
          h = fnv1a_u64(h, 999999u64)
        } else {
          let nc: usize = n_cnt[0usize]
          if nc > n_kind.len() || nc > n_len.len() || nc > n_hash.len() { return }
          tot_nodes = tot_nodes + (nc as u64)
          let src_san: i32 = sanitize_dom(
            pool, n_kind, n_off, n_len, n_hash, n_as, n_ac, n_fir, n_nxt,
            a_no, a_nl, a_vo, a_vl, san_out, san_len, wn, ws
          )
          if src_san == OK {
            let sl: usize = san_len[0usize]
            tot_san = tot_san + (sl as u64)
            h = fnv1a_bytes_zero(h, san_out, sl)
          }
          let mut qm0: usize = 0usize
          let mut qm1: usize = 0usize
          let mut qm2: usize = 0usize
          let mut qm3: usize = 0usize
          if use_fast && (tag_bloom & 1u64) == 0u64 {
            let mut ni: usize = 1usize
            while ni < nc {
              let nh: u64 = n_hash[ni]
              if ((tag_bloom >> (nh & 63u64)) & 1u64) != 0u64 {
                let nlen: u32 = n_len[ni]
                if nh == rh0 && nlen == rl0 {
                  if match_complex_at(
                    ni as u32, cs0, ci0,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm0 = qm0 + 1usize }
                }
                if nh == rh1 && nlen == rl1 {
                  if match_complex_at(
                    ni as u32, cs1, ci1,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm1 = qm1 + 1usize }
                }
                if nh == rh2a && nlen == rl2a {
                  if match_complex_at(
                    ni as u32, cs2a, ci2a,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm2 = qm2 + 1usize }
                  else if nh == rh2b && nlen == rl2b && match_complex_at(
                    ni as u32, cs2b, ci2b,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm2 = qm2 + 1usize }
                } else if nh == rh2b && nlen == rl2b {
                  if match_complex_at(
                    ni as u32, cs2b, ci2b,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm2 = qm2 + 1usize }
                }
                if nh == rh3a && nlen == rl3a {
                  if match_complex_at(
                    ni as u32, cs3a, ci3a,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm3 = qm3 + 1usize }
                  else if nh == rh3b && nlen == rl3b && match_complex_at(
                    ni as u32, cs3b, ci3b,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm3 = qm3 + 1usize }
                } else if nh == rh3b && nlen == rl3b {
                  if match_complex_at(
                    ni as u32, cs3b, ci3b,
                    pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                    a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                    s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                  ) { qm3 = qm3 + 1usize }
                }
              }
              ni = ni + 1usize
            }
          } else {
            let mut ni: usize = 1usize
            while ni < nc {
              if n_kind[ni] == NODE_ELEM {
                let nlen: u32 = n_len[ni]
                let nh: u64 = n_hash[ni]
                let qe0: usize = qb0 + ql0
                if qe0 <= cx_cap {
                  let mut cxi: usize = qb0
                  while cxi < qe0 {
                    let rl: u32 = cx_rlen[cxi]
                    if rl == 0u32 || (nlen == rl && nh == cx_rhash[cxi]) {
                      let clen: usize = cx_l[cxi] as usize
                      if clen > 0usize && match_complex_at(
                        ni as u32, cx_s[cxi] as usize, clen - 1usize,
                        pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                        a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                        s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                      ) { qm0 = qm0 + 1usize; break }
                    }
                    cxi = cxi + 1usize
                  }
                }
                let qe1: usize = qb1 + ql1
                if qe1 <= cx_cap {
                  let mut cxi: usize = qb1
                  while cxi < qe1 {
                    let rl: u32 = cx_rlen[cxi]
                    if rl == 0u32 || (nlen == rl && nh == cx_rhash[cxi]) {
                      let clen: usize = cx_l[cxi] as usize
                      if clen > 0usize && match_complex_at(
                        ni as u32, cx_s[cxi] as usize, clen - 1usize,
                        pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                        a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                        s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                      ) { qm1 = qm1 + 1usize; break }
                    }
                    cxi = cxi + 1usize
                  }
                }
                let qe2: usize = qb2 + ql2
                if qe2 <= cx_cap {
                  let mut cxi: usize = qb2
                  while cxi < qe2 {
                    let rl: u32 = cx_rlen[cxi]
                    if rl == 0u32 || (nlen == rl && nh == cx_rhash[cxi]) {
                      let clen: usize = cx_l[cxi] as usize
                      if clen > 0usize && match_complex_at(
                        ni as u32, cx_s[cxi] as usize, clen - 1usize,
                        pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                        a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                        s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                      ) { qm2 = qm2 + 1usize; break }
                    }
                    cxi = cxi + 1usize
                  }
                }
                let qe3: usize = qb3 + ql3
                if qe3 <= cx_cap {
                  let mut cxi: usize = qb3
                  while cxi < qe3 {
                    let rl: u32 = cx_rlen[cxi]
                    if rl == 0u32 || (nlen == rl && nh == cx_rhash[cxi]) {
                      let clen: usize = cx_l[cxi] as usize
                      if clen > 0usize && match_complex_at(
                        ni as u32, cx_s[cxi] as usize, clen - 1usize,
                        pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
                        a_no, a_nl, a_vo, a_vl, cpool, co_ss, co_sl, co_cb,
                        s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, st_node, st_idx
                      ) { qm3 = qm3 + 1usize; break }
                    }
                    cxi = cxi + 1usize
                  }
                }
              }
              ni = ni + 1usize
            }
          }
          tot_matches = tot_matches + ((qm0 + qm1 + qm2 + qm3) as u64)
          h = fnv1a_u64(h, qm0 as u64)
          h = fnv1a_u64(h, qm1 as u64)
          h = fnv1a_u64(h, qm2 as u64)
          h = fnv1a_u64(h, qm3 as u64)
        }
      }
      if ci < out_base { return }
      let oi: usize = ci - out_base
      if oi >= out_nodes.len() || oi >= out_san.len() || oi >= out_matches.len() || oi >= out_hash.len() { return }
      out_nodes[oi] = tot_nodes
      out_san[oi] = tot_san
      out_matches[oi] = tot_matches
      out_hash[oi] = h
    }
  }
}

fn cmd_bench(n_docs: usize, jobs: usize, color: bool) -> i32 {
  region br {
    // 1. Pre-compile 4 CSS Level 4 selectors into shared flat tables
    let mut cpool = alloc<u8>(CSS_MAX_STR) in br
    let mut cplen = alloc<usize>(1usize) in br
    let mut cx_s = alloc<u32>(CSS_MAX_COMPLEX) in br
    let mut cx_l = alloc<u32>(CSS_MAX_COMPLEX) in br
    let mut cx_rhash = alloc<u64>(CSS_MAX_COMPLEX) in br
    let mut cx_rlen = alloc<u32>(CSS_MAX_COMPLEX) in br
    let mut co_ss = alloc<u32>(CSS_MAX_COMP) in br
    let mut co_sl = alloc<u32>(CSS_MAX_COMP) in br
    let mut co_cb = alloc<u8>(CSS_MAX_COMP) in br
    let mut s_k = alloc<u8>(CSS_MAX_SIMP) in br
    let mut s_ko = alloc<u32>(CSS_MAX_SIMP) in br
    let mut s_kl = alloc<u32>(CSS_MAX_SIMP) in br
    let mut s_vo = alloc<u32>(CSS_MAX_SIMP) in br
    let mut s_vl = alloc<u32>(CSS_MAX_SIMP) in br
    let mut s_na = alloc<i32>(CSS_MAX_SIMP) in br
    let mut s_nb = alloc<i32>(CSS_MAX_SIMP) in br
    let mut sel_cx_s = alloc<u32>(4usize) in br
    let mut sel_cx_l = alloc<u32>(4usize) in br

    let mut tot_cx: usize = 0usize
    let mut tot_co: usize = 0usize
    let mut tot_s: usize = 0usize
    cplen[0usize] = 0usize

    let mut qbuf = alloc<u8>(256usize) in br
    let mut l_cpool = alloc<u8>(1024usize) in br
    let mut l_cplen = alloc<usize>(1usize) in br
    let mut l_cxs = alloc<u32>(16usize) in br
    let mut l_cxl = alloc<u32>(16usize) in br
    let mut l_cxc = alloc<usize>(1usize) in br
    let mut l_coss = alloc<u32>(32usize) in br
    let mut l_cosl = alloc<u32>(32usize) in br
    let mut l_cocb = alloc<u8>(32usize) in br
    let mut l_coc = alloc<usize>(1usize) in br
    let mut l_sk = alloc<u8>(64usize) in br
    let mut l_sko = alloc<u32>(64usize) in br
    let mut l_skl = alloc<u32>(64usize) in br
    let mut l_svo = alloc<u32>(64usize) in br
    let mut l_svl = alloc<u32>(64usize) in br
    let mut l_sna = alloc<i32>(64usize) in br
    let mut l_snb = alloc<i32>(64usize) in br
    let mut l_sc = alloc<usize>(1usize) in br

    for q in 0usize..4usize {
      let qlen: usize = copy_str_to_buf(bench_sel_str(q), qbuf)
      let crc: i32 = css_parse(
        qbuf, qlen, l_cpool, l_cplen,
        l_cxs, l_cxl, l_cxc, l_coss, l_cosl, l_cocb, l_coc,
        l_sk, l_sko, l_skl, l_svo, l_svl, l_sna, l_snb, l_sc
      )
      if crc != OK { stderr_str("phase_html bench: css_parse failed\n"); return 1i32 }
      let str_base: usize = cplen[0usize]
      for i in 0usize..l_cplen[0usize] { cpool[str_base + i] = l_cpool[i] }
      cplen[0usize] = str_base + l_cplen[0usize]

      for i in 0usize..l_sc[0usize] {
        let di: usize = tot_s + i
        s_k[di] = l_sk[i]
        if l_sk[i] == SIMP_NOT {
          s_ko[di] = (tot_s + (l_sko[i] as usize)) as u32
          s_kl[di] = l_skl[i]
          s_vo[di] = 0u32; s_vl[di] = 0u32
        } else {
          s_ko[di] = (str_base + (l_sko[i] as usize)) as u32
          s_kl[di] = l_skl[i]
          s_vo[di] = (str_base + (l_svo[i] as usize)) as u32
          s_vl[di] = l_svl[i]
        }
        s_na[di] = l_sna[i]
        s_nb[di] = l_snb[i]
      }
      for i in 0usize..l_coc[0usize] {
        let di: usize = tot_co + i
        co_ss[di] = (tot_s + (l_coss[i] as usize)) as u32
        co_sl[di] = l_cosl[i]
        co_cb[di] = l_cocb[i]
      }
      sel_cx_s[q] = tot_cx as u32
      sel_cx_l[q] = l_cxc[0usize] as u32
      for i in 0usize..l_cxc[0usize] {
        let di: usize = tot_cx + i
        let cbase: usize = tot_co + (l_cxs[i] as usize)
        let clen_i: u32 = l_cxl[i]
        cx_s[di] = cbase as u32
        cx_l[di] = clen_i
        // Extract generalized rightmost-compound positive SIMP_TAG prefilter
        let mut rhash: u64 = 0u64
        let mut rlen: u32 = 0u32
        if clen_i > 0u32 {
          let rci: usize = cbase + (clen_i as usize) - 1usize
          let mut rsi: usize = co_ss[rci] as usize
          let rend: usize = rsi + (co_sl[rci] as usize)
          while rsi < rend {
            if s_k[rsi] == SIMP_NOT {
              rsi = (s_ko[rsi] as usize) + (s_kl[rsi] as usize)
            } else if s_k[rsi] == SIMP_TAG {
              let tl: usize = s_kl[rsi] as usize
              if tl <= 8usize {
                rhash = pack_bytes_u64(cpool, s_ko[rsi] as usize, tl)
                rlen = tl as u32
              }
              break
            } else {
              rsi = rsi + 1usize
            }
          }
        }
        cx_rhash[di] = rhash
        cx_rlen[di] = rlen
      }
      tot_cx = tot_cx + l_cxc[0usize]
      tot_co = tot_co + l_coc[0usize]
      tot_s = tot_s + l_sc[0usize]
    }

    // 2. Generate deterministic HTML5 corpus (~2.35 KiB/doc -> ~47 MiB for 20,000 docs)
    let t_gen0: u64 = now_ns()
    let cap_bytes: usize = n_docs * 3072usize
    let mut corpus = alloc<u8>(cap_bytes) in br
    let mut doc_off = alloc<usize>(n_docs) in br
    let mut doc_len = alloc<usize>(n_docs) in br
    let mut cpos = alloc<usize>(1usize) in br
    cpos[0usize] = 0usize
    for di in 0usize..n_docs {
      let s: usize = cpos[0usize]
      gen_bench_doc(di, corpus, cpos)
      doc_off[di] = s
      doc_len[di] = cpos[0usize] - s
    }
    let total_bytes: usize = cpos[0usize]
    let t_gen1: u64 = now_ns()

    // 3. Timed parse + sanitize + 4 CSS4 selectors across all n_docs
    let mut c_nodes = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_san = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_matches = alloc<u64>(BENCH_N_CHUNKS) in br
    let mut c_hash = alloc<u64>(BENCH_N_CHUNKS) in br
    for ci in 0usize..BENCH_N_CHUNKS {
      c_nodes[ci] = 0u64; c_san[ci] = 0u64; c_matches[ci] = 0u64; c_hash[ci] = FNV_OFFSET
    }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      bench_chunk_worker(
        0usize, BENCH_N_CHUNKS, 0usize, n_docs, corpus, doc_off, doc_len,
        cpool, sel_cx_s, sel_cx_l, cx_s, cx_l, cx_rhash, cx_rlen, co_ss, co_sl, co_cb,
        s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb,
        c_nodes, c_san, c_matches, c_hash
      )
    } else {
      #tile(90)
      par for ci in 0usize..BENCH_N_CHUNKS {
        region loc {
          let mut ln = alloc<u64>(1usize) in loc
          let mut ls = alloc<u64>(1usize) in loc
          let mut lm = alloc<u64>(1usize) in loc
          let mut lh = alloc<u64>(1usize) in loc
          bench_chunk_worker(
            ci, ci + 1usize, ci, n_docs, corpus, doc_off, doc_len,
            cpool, sel_cx_s, sel_cx_l, cx_s, cx_l, cx_rhash, cx_rlen, co_ss, co_sl, co_cb,
            s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb,
            ln, ls, lm, lh
          )
          c_nodes[ci] = ln[0usize]
          c_san[ci] = ls[0usize]
          c_matches[ci] = lm[0usize]
          c_hash[ci] = lh[0usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_nodes: u64 = 0u64
    let mut tot_san: u64 = 0u64
    let mut tot_matches: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for ci in 0usize..BENCH_N_CHUNKS {
      tot_nodes = tot_nodes + c_nodes[ci]
      tot_san = tot_san + c_san[ci]
      tot_matches = tot_matches + c_matches[ci]
      digest = fnv1a_u64(digest, c_hash[ci])
    }

    let gen_ms: f64 = ((t_gen1 - t_gen0) as f64) / 1000000.0f64
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let mib_s: f64 = if inner_ms > 0.0f64 { (((total_bytes as f64) / 1048576.0f64) / inner_ms) * 1000.0f64 } else { 0.0f64 }
    let docs_s: f64 = if inner_ms > 0.0f64 { ((n_docs as f64) / inner_ms) * 1000.0f64 } else { 0.0f64 }

    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("phase_html bench")
    stdout_esc(color, "[0m")
    stdout_str(" docs="); stdout_u64(n_docs as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" bytes="); stdout_u64(total_bytes as u64)
    stdout_str(" nodes="); stdout_u64(tot_nodes)
    stdout_str(" san_bytes="); stdout_u64(tot_san)
    stdout_str(" matches="); stdout_u64(tot_matches)
    stdout_str(" gen_ms="); stdout_f64_2(gen_ms)
    stdout_str(" inner_ms="); stdout_f64_2(inner_ms)
    stdout_str(" mib_s="); stdout_f64_2(mib_s)
    stdout_str(" docs_s="); stdout_u64(docs_s as u64)
    stdout_str(" digest="); stdout_hex64(digest)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 9. CLI Commands (parse, sanitize, select, selftest, bench) & main()
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1m")
  stdout_str("phase_html - Pure-Phase HTML5 Parser, XSS Sanitizer & CSS4 Selector Engine\n")
  stdout_esc(color, "[0m")
  stdout_str("Usage:\n")
  stdout_str("  phase_html parse (--file <path> | --html <str>) [--no-color]\n")
  stdout_str("  phase_html sanitize (--file <path> | --html <str>) [--no-color]\n")
  stdout_str("  phase_html select <css> (--file <path> | --html <str>) [--no-color]\n")
  stdout_str("  phase_html selftest [--no-color]\n")
  stdout_str("  phase_html bench [--docs 20000] [--jobs 1|15] [--no-color]\n")
}

fn cmd_parse_buf(src: &[u8], src_len: usize, color: bool) -> i32 {
  region pr {
    let mut pool = alloc<u8>(4194304usize) in pr
    let mut plen = alloc<usize>(1usize) in pr
    let mut n_kind = alloc<u8>(65536usize) in pr
    let mut n_off = alloc<u32>(65536usize) in pr
    let mut n_len = alloc<u32>(65536usize) in pr
    let mut n_hash = alloc<u64>(65536usize) in pr
    let mut n_as = alloc<u32>(65536usize) in pr
    let mut n_ac = alloc<u32>(65536usize) in pr
    let mut n_par = alloc<u32>(65536usize) in pr
    let mut n_fir = alloc<u32>(65536usize) in pr
    let mut n_las = alloc<u32>(65536usize) in pr
    let mut n_nxt = alloc<u32>(65536usize) in pr
    let mut n_prv = alloc<u32>(65536usize) in pr
    let mut n_cnt = alloc<usize>(1usize) in pr
    let mut a_no = alloc<u32>(65536usize) in pr
    let mut a_nl = alloc<u32>(65536usize) in pr
    let mut a_vo = alloc<u32>(65536usize) in pr
    let mut a_vl = alloc<u32>(65536usize) in pr
    let mut a_cnt = alloc<usize>(1usize) in pr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in pr
    let mut md = alloc<usize>(1usize) in pr

    let rc: i32 = html_parse(
      src, 0usize, src_len, pool, plen,
      n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
      a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
    )
    if rc != OK {
      stderr_str("phase_html error: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    let nc: usize = n_cnt[0usize]
    let mut elems: u64 = 0u64
    let mut texts: u64 = 0u64
    let mut comms: u64 = 0u64
    for i in 1usize..nc {
      if n_kind[i] == NODE_ELEM { elems = elems + 1u64 }
      else if n_kind[i] == NODE_TEXT { texts = texts + 1u64 }
      else if n_kind[i] == NODE_COMMENT { comms = comms + 1u64 }
    }
    stdout_esc(color, "[38;2;80;220;140m")
    stdout_str("OK")
    stdout_esc(color, "[0m")
    stdout_str(" nodes="); stdout_u64(nc as u64)
    stdout_str(" elems="); stdout_u64(elems)
    stdout_str(" texts="); stdout_u64(texts)
    stdout_str(" comments="); stdout_u64(comms)
    stdout_str(" attrs="); stdout_u64(a_cnt[0usize] as u64)
    stdout_str(" max_depth="); stdout_u64(md[0usize] as u64)
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_sanitize_buf(src: &[u8], src_len: usize) -> i32 {
  region sr {
    let mut pool = alloc<u8>(4194304usize) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut n_kind = alloc<u8>(65536usize) in sr
    let mut n_off = alloc<u32>(65536usize) in sr
    let mut n_len = alloc<u32>(65536usize) in sr
    let mut n_hash = alloc<u64>(65536usize) in sr
    let mut n_as = alloc<u32>(65536usize) in sr
    let mut n_ac = alloc<u32>(65536usize) in sr
    let mut n_par = alloc<u32>(65536usize) in sr
    let mut n_fir = alloc<u32>(65536usize) in sr
    let mut n_las = alloc<u32>(65536usize) in sr
    let mut n_nxt = alloc<u32>(65536usize) in sr
    let mut n_prv = alloc<u32>(65536usize) in sr
    let mut n_cnt = alloc<usize>(1usize) in sr
    let mut a_no = alloc<u32>(65536usize) in sr
    let mut a_nl = alloc<u32>(65536usize) in sr
    let mut a_vo = alloc<u32>(65536usize) in sr
    let mut a_vl = alloc<u32>(65536usize) in sr
    let mut a_cnt = alloc<usize>(1usize) in sr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in sr
    let mut md = alloc<usize>(1usize) in sr

    let prc: i32 = html_parse(
      src, 0usize, src_len, pool, plen,
      n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
      a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
    )
    if prc != OK {
      stderr_str("phase_html error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }
    let mut out = alloc<u8>(4194304usize) in sr
    let mut olen = alloc<usize>(1usize) in sr
    let mut wn = alloc<u32>(MAX_DEPTH + 8usize) in sr
    let mut ws = alloc<u8>(MAX_DEPTH + 8usize) in sr
    let src_rc: i32 = sanitize_dom(
      pool, n_kind, n_off, n_len, n_hash, n_as, n_ac, n_fir, n_nxt,
      a_no, a_nl, a_vo, a_vl, out, olen, wn, ws
    )
    if src_rc != OK {
      stderr_str("phase_html error: "); stderr_str(err_name(src_rc)); stderr_str("\n")
      return 1i32
    }
    stdout_slice(out, 0usize, olen[0usize])
    stdout_str("\n")
    return 0i32
  }
}

fn cmd_select_buf(sel: &[u8], sel_len: usize, src: &[u8], src_len: usize, color: bool) -> i32 {
  region sr {
    let mut cpool = alloc<u8>(CSS_MAX_STR) in sr
    let mut cplen = alloc<usize>(1usize) in sr
    let mut cx_s = alloc<u32>(CSS_MAX_COMPLEX) in sr
    let mut cx_l = alloc<u32>(CSS_MAX_COMPLEX) in sr
    let mut cx_c = alloc<usize>(1usize) in sr
    let mut co_ss = alloc<u32>(CSS_MAX_COMP) in sr
    let mut co_sl = alloc<u32>(CSS_MAX_COMP) in sr
    let mut co_cb = alloc<u8>(CSS_MAX_COMP) in sr
    let mut co_c = alloc<usize>(1usize) in sr
    let mut s_k = alloc<u8>(CSS_MAX_SIMP) in sr
    let mut s_ko = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_kl = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_vo = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_vl = alloc<u32>(CSS_MAX_SIMP) in sr
    let mut s_na = alloc<i32>(CSS_MAX_SIMP) in sr
    let mut s_nb = alloc<i32>(CSS_MAX_SIMP) in sr
    let mut s_c = alloc<usize>(1usize) in sr

    let crc: i32 = css_parse(
      sel, sel_len, cpool, cplen,
      cx_s, cx_l, cx_c, co_ss, co_sl, co_cb, co_c,
      s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, s_c
    )
    if crc != OK {
      stderr_str("phase_html error: "); stderr_str(err_name(crc)); stderr_str("\n")
      return 1i32
    }

    let mut pool = alloc<u8>(4194304usize) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut n_kind = alloc<u8>(65536usize) in sr
    let mut n_off = alloc<u32>(65536usize) in sr
    let mut n_len = alloc<u32>(65536usize) in sr
    let mut n_hash = alloc<u64>(65536usize) in sr
    let mut n_as = alloc<u32>(65536usize) in sr
    let mut n_ac = alloc<u32>(65536usize) in sr
    let mut n_par = alloc<u32>(65536usize) in sr
    let mut n_fir = alloc<u32>(65536usize) in sr
    let mut n_las = alloc<u32>(65536usize) in sr
    let mut n_nxt = alloc<u32>(65536usize) in sr
    let mut n_prv = alloc<u32>(65536usize) in sr
    let mut n_cnt = alloc<usize>(1usize) in sr
    let mut a_no = alloc<u32>(65536usize) in sr
    let mut a_nl = alloc<u32>(65536usize) in sr
    let mut a_vo = alloc<u32>(65536usize) in sr
    let mut a_vl = alloc<u32>(65536usize) in sr
    let mut a_cnt = alloc<usize>(1usize) in sr
    let mut stk = alloc<u32>(MAX_DEPTH + 4usize) in sr
    let mut md = alloc<usize>(1usize) in sr

    let prc: i32 = html_parse(
      src, 0usize, src_len, pool, plen,
      n_kind, n_off, n_len, n_hash, n_as, n_ac, n_par, n_fir, n_las, n_nxt, n_prv, n_cnt,
      a_no, a_nl, a_vo, a_vl, a_cnt, stk, md
    )
    if prc != OK {
      stderr_str("phase_html error: "); stderr_str(err_name(prc)); stderr_str("\n")
      return 1i32
    }

    let mut matches = alloc<u32>(65536usize) in sr
    let m: usize = css_select_all(
      n_cnt[0usize], pool, n_kind, n_off, n_len, n_as, n_ac, n_par, n_fir, n_nxt, n_prv,
      a_no, a_nl, a_vo, a_vl, cpool, cx_s, cx_l, cx_c[0usize], co_ss, co_sl, co_cb,
      s_k, s_ko, s_kl, s_vo, s_vl, s_na, s_nb, matches, 65536usize
    )
    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str("matches="); stdout_u64(m as u64)
    stdout_esc(color, "[0m")
    stdout_str("\n")
    let show: usize = if m < 65536usize { m } else { 65536usize }
    for i in 0usize..show {
      let ni: usize = matches[i] as usize
      stdout_str("<")
      stdout_slice(pool, n_off[ni] as usize, n_len[ni] as usize)
      let id_a: i32 = find_attr_id(ni, pool, n_as, n_ac, a_no, a_nl)
      if id_a >= 0i32 {
        stdout_str("#")
        stdout_slice(pool, a_vo[id_a as usize] as usize, a_vl[id_a as usize] as usize)
      }
      let cl_a: i32 = find_attr_class(ni, pool, n_as, n_ac, a_no, a_nl)
      if cl_a >= 0i32 {
        stdout_str(".")
        stdout_slice(pool, a_vo[cl_a as usize] as usize, a_vl[cl_a as usize] as usize)
      }
      stdout_str(">\n")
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
    let mut sel_buf = alloc<u8>(4096usize) in mr
    let mut sel_len: usize = 0usize
    let mut html_buf = alloc<u8>(4194304usize) in mr
    let mut html_len: usize = 0usize
    let mut has_html: bool = false
    let mut file_path = alloc<u8>(4096usize) in mr
    let mut has_file: bool = false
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
      } else if arg_eq(tmp, n, "--html") {
        if ai + 1usize >= argc { stderr_str("phase_html: --html requires input\n"); return 2i32 }
        ai = ai + 1usize
        let hni: i64 = cli_arg_bytes(ai, html_buf)
        html_len = if hni < 0i64 { 0usize } else { hni as usize }
        has_html = true
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_html: --file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let fni: i64 = cli_arg_bytes(ai, file_path)
        if fni <= 0i64 || (fni as usize) >= 4095usize { stderr_str("phase_html: invalid --file\n"); return 2i32 }
        file_path[fni as usize] = 0u8
        has_file = true
      } else if arg_eq(tmp, n, "--docs") {
        if ai + 1usize >= argc { stderr_str("phase_html: --docs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 || pv > 200000i64 { stderr_str("phase_html: invalid --docs\n"); return 2i32 }
        n_docs = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_html: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv <= 0i64 { stderr_str("phase_html: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_html: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 64usize { stderr_str("phase_html: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else if sel_len == 0usize && arg_eq(cmd, cmd_len, "select") {
        if n > 4096usize { stderr_str("phase_html: selector too long\n"); return 1i32 }
        for i in 0usize..n { sel_buf[i] = tmp[i] }
        sel_len = n
      } else {
        stderr_str("phase_html: unexpected argument\n")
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
    if arg_eq(cmd, cmd_len, "parse") || arg_eq(cmd, cmd_len, "sanitize") || arg_eq(cmd, cmd_len, "select") {
      if has_file {
        let got: i64 = read_file_all(file_path, html_buf, 4194304usize)
        if got < 0i64 {
          stderr_str("phase_html error: ERR_IO\n")
          return 1i32
        }
        html_len = got as usize
        has_html = true
      }
      if !has_html {
        stderr_str("phase_html: requires --html or --file\n")
        return 2i32
      }
      if arg_eq(cmd, cmd_len, "parse") {
        return cmd_parse_buf(html_buf, html_len, color)
      }
      if arg_eq(cmd, cmd_len, "sanitize") {
        return cmd_sanitize_buf(html_buf, html_len)
      }
      if sel_len == 0usize {
        stderr_str("phase_html: select requires a CSS selector\n")
        return 2i32
      }
      return cmd_select_buf(sel_buf, sel_len, html_buf, html_len, color)
    }
    stderr_str("phase_html: unknown command\n")
    return 2i32
  }
}
