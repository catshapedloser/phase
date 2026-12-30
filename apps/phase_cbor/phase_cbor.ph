// phase_cbor.ph
// Pure-Phase zero-unsafe RFC 8949 CBOR (Deterministic Canonical Encoding,
// IEEE 754 f16/f32/f64 shortest float, tags, indefinite-length streaming) +
// MessagePack wire codec + CBOR/MessagePack <-> Canonical JSON transcoder.
//
// Zero unsafe, zero extern "C", zero external libraries, pure ASCII source.
// Uses pure-safe std::env and std::fs wrappers.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// DOM node kinds
const K_UINT: u8 = 0u8
const K_NINT: u8 = 1u8
const K_BSTR: u8 = 2u8
const K_TSTR: u8 = 3u8
const K_ARRAY: u8 = 4u8
const K_MAP: u8 = 5u8
const K_TAG: u8 = 6u8
const K_SIMPLE: u8 = 7u8
const K_FLOAT: u8 = 8u8
const K_EXT: u8 = 9u8

const NONE_IDX: usize = 4294967295usize
const MAX_DEPTH: usize = 64usize

// Error codes (negative = failure, 0 = ok)
const CBOR_OK: i32 = 0i32
const ERR_EOF: i32 = -1i32
const ERR_TRAILING: i32 = -2i32
const ERR_RESERVED_AI: i32 = -3i32
const ERR_BAD_INDEF: i32 = -4i32
const ERR_UNEXPECTED_BREAK: i32 = -5i32
const ERR_BAD_UTF8: i32 = -6i32
const ERR_BAD_SIMPLE: i32 = -7i32
const ERR_DEPTH: i32 = -8i32
const ERR_NON_CANONICAL_INT: i32 = -9i32
const ERR_NON_CANONICAL_FLOAT: i32 = -10i32
const ERR_INDEF_FORBIDDEN: i32 = -11i32
const ERR_DUP_KEY: i32 = -12i32
const ERR_UNSORTED_KEY: i32 = -13i32
const ERR_BAD_MSGPACK: i32 = -14i32
const ERR_BAD_JSON: i32 = -15i32
const ERR_CAPACITY: i32 = -16i32

// ============================================================================
// 1. Low-Level I/O, ANSI Color (NO_COLOR), Big-Endian, Hex, and Hashing
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == CBOR_OK { return "OK" }
  if rc == ERR_EOF { return "ERR_EOF" }
  if rc == ERR_TRAILING { return "ERR_TRAILING" }
  if rc == ERR_RESERVED_AI { return "ERR_RESERVED_AI" }
  if rc == ERR_BAD_INDEF { return "ERR_BAD_INDEF" }
  if rc == ERR_UNEXPECTED_BREAK { return "ERR_UNEXPECTED_BREAK" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_BAD_SIMPLE { return "ERR_BAD_SIMPLE" }
  if rc == ERR_DEPTH { return "ERR_DEPTH" }
  if rc == ERR_NON_CANONICAL_INT { return "ERR_NON_CANONICAL_INT" }
  if rc == ERR_NON_CANONICAL_FLOAT { return "ERR_NON_CANONICAL_FLOAT" }
  if rc == ERR_INDEF_FORBIDDEN { return "ERR_INDEF_FORBIDDEN" }
  if rc == ERR_DUP_KEY { return "ERR_DUP_KEY" }
  if rc == ERR_UNSORTED_KEY { return "ERR_UNSORTED_KEY" }
  if rc == ERR_BAD_MSGPACK { return "ERR_BAD_MSGPACK" }
  if rc == ERR_BAD_JSON { return "ERR_BAD_JSON" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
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

fn stdout_hex_bytes(src: &[u8], len: usize) -> () {
  if len == 0usize { return }
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u32 = src[i] as u32
      let hi: u32 = (v >> 4u32) & 15u32
      let lo: u32 = v & 15u32
      b[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      b[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(len * 2usize)])
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if acc > 922337203685477580u64 { return -1i64 }
    acc = acc * 10u64 + d
  }
  acc as i64
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_bytes(src: &[u8], slen: usize, dst: &mut [u8], dcap: usize) -> i64 {
  let mut out: usize = 0usize
  let mut have_hi: bool = false
  let mut hi: i32 = 0i32
  for i in 0usize..slen {
    let c: u8 = src[i]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { continue }
    let v: i32 = hex_nibble(c)
    if v < 0i32 { return -1i64 }
    if !have_hi {
      hi = v
      have_hi = true
    } else {
      if out >= dcap { return -1i64 }
      dst[out] = ((hi << 4i32) | v) as u8
      out = out + 1usize
      have_hi = false
    }
  }
  if have_hi { return -1i64 }
  out as i64
}

fn decode_hex_str(s: str, dst: &mut [u8], dcap: usize) -> i64 {
  let n: usize = s.len()
  region hr {
    let mut b = alloc<u8>(if n == 0usize { 1usize } else { n }) in hr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    return decode_hex_bytes(b, n, dst, dcap)
  }
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 {
    i = i + 1usize
  }
  i
}

fn read_file_all(path_z: &[u8], dst: &mut [u8], dcap: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dcap || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want && want <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn write_file_all(path_z: &[u8], src: &[u8], slen: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || slen > src.len() { return -1i64 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i64 }
  let mut sent: usize = 0usize
  while sent < slen && slen <= src.len() {
    let w: i64 = write_fd_range(fd, &src[sent..slen], slen - sent)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  sent as i64
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_slice(seed: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = seed
  let end: usize = off + len
  if end > buf.len() { return h }
  let mut i: usize = off
  while i + 4usize <= end {
    let w: u32 = load_le32(buf, i)
    h = wrapping_mul(h ^ ((w & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((w >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ ((w >> 24u32) as u64), 1099511628211u64)
    i = i + 4usize
  }
  while i < end {
    h = wrapping_mul(h ^ (buf[i] as u64), 1099511628211u64)
    i = i + 1usize
  }
  h
}

fn copy_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let w0: u32 = load_le32(src, soff + i)
    let w1: u32 = load_le32(src, soff + i + 4usize)
    store_le32(dst, doff + i, w0)
    store_le32(dst, doff + i + 4usize, w1)
    i = i + 8usize
  }
  if i + 4usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = x0 + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn rd_u16_be(b: &[u8], off: usize) -> u16 {
  ((b[off] as u16) << 8u16) | (b[off + 1usize] as u16)
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  load_be32(b, off)
}

fn rd_u64_be(b: &[u8], off: usize) -> u64 {
  let hi: u64 = load_be32(b, off) as u64
  let lo: u64 = load_be32(b, off + 4usize) as u64
  (hi << 32u64) | lo
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  store_be32(b, off, v)
}

fn wr_u64_be(b: &mut [u8], off: usize, v: u64) -> () {
  store_be32(b, off, (v >> 32u64) as u32)
  store_be32(b, off + 4usize, (v & 4294967295u64) as u32)
}

// ============================================================================
// 2. Strict RFC 3629 UTF-8 Validation & Base64url Encoding
// ============================================================================

fn is_valid_utf8(buf: &[u8], off: usize, len: usize) -> bool {
  if off + len > buf.len() { return false }
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    if i + 4usize <= end && (load_le32(buf, i) & 2155905152u32) == 0u32 {
      i = i + 4usize
    } else if i < buf.len() {
      let b0: u8 = buf[i]
      if b0 < 128u8 {
        i = i + 1usize
      } else if b0 >= 194u8 && b0 <= 223u8 {
        let i1: usize = i + 1usize
        if i1 < end && i1 < buf.len() {
          let b1: u8 = buf[i1]
          if (b1 & 192u8) != 128u8 { return false }
          i = i + 2usize
        } else {
          return false
        }
      } else if b0 >= 224u8 && b0 <= 239u8 {
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        if i2 < end && i1 < buf.len() && i2 < buf.len() {
          let b1: u8 = buf[i1]
          let b2: u8 = buf[i2]
          if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return false }
          // Overlong 3-byte (< U+0800)
          if b0 == 224u8 && b1 < 160u8 { return false }
          // UTF-16 surrogate (U+D800..U+DFFF)
          if b0 == 237u8 && b1 >= 160u8 { return false }
          i = i + 3usize
        } else {
          return false
        }
      } else if b0 >= 240u8 && b0 <= 244u8 {
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        let i3: usize = i + 3usize
        if i3 < end && i1 < buf.len() && i2 < buf.len() && i3 < buf.len() {
          let b1: u8 = buf[i1]
          let b2: u8 = buf[i2]
          let b3: u8 = buf[i3]
          if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 {
            return false
          }
          // Overlong 4-byte (< U+10000)
          if b0 == 240u8 && b1 < 144u8 { return false }
          // Above U+10FFFF
          if b0 == 244u8 && b1 > 143u8 { return false }
          i = i + 4usize
        } else {
          return false
        }
      } else {
        return false
      }
    } else {
      return false
    }
  }
  true
}

fn b64url_char(v: u8) -> u8 {
  if v < 26u8 { return 65u8 + v }
  if v < 52u8 { return 97u8 + (v - 26u8) }
  if v < 62u8 { return 48u8 + (v - 52u8) }
  if v == 62u8 { return 45u8 }
  95u8
}

// ============================================================================
// 3. IEEE 754 Binary16 / Binary32 / Binary64 Exact Bit Conversion
// ============================================================================

fn f16_to_f64_bits(h: u16) -> u64 {
  let sign: u64 = ((h >> 15u16) & 1u16) as u64
  let exp: u64 = ((h >> 10u16) & 31u16) as u64
  let mant: u64 = (h & 1023u16) as u64
  if exp == 0u64 {
    if mant == 0u64 {
      return sign << 63u64
    }
    let mut m: u64 = mant
    let mut e: u64 = 1009u64
    while (m & 1024u64) == 0u64 {
      m = m << 1u64
      e = e - 1u64
    }
    m = m & 1023u64
    return (sign << 63u64) | (e << 52u64) | (m << 42u64)
  }
  if exp == 31u64 {
    if mant == 0u64 {
      return (sign << 63u64) | (2047u64 << 52u64)
    }
    // Quiet NaN
    return (sign << 63u64) | (2047u64 << 52u64) | (1u64 << 51u64) | (mant << 42u64)
  }
  let f64_exp: u64 = exp + 1008u64
  (sign << 63u64) | (f64_exp << 52u64) | (mant << 42u64)
}

fn f32_to_f64_bits(bits32: u32) -> u64 {
  let exp: u32 = (bits32 >> 23u32) & 255u32
  let mant: u32 = bits32 & 8388607u32
  if exp == 255u32 && mant != 0u32 {
    let sign: u64 = ((bits32 >> 31u32) & 1u32) as u64
    return (sign << 63u64) | (2047u64 << 52u64) | (1u64 << 51u64)
  }
  let f: f32 = bitcast_u32_f32(bits32)
  bitcast_f64_u64(f as f64)
}

fn f64_is_nan(bits: u64) -> bool {
  let exp: u64 = (bits >> 52u64) & 2047u64
  let mant: u64 = bits & 4503599627370495u64
  exp == 2047u64 && mant != 0u64
}

fn f64_is_inf(bits: u64) -> bool {
  let exp: u64 = (bits >> 52u64) & 2047u64
  let mant: u64 = bits & 4503599627370495u64
  exp == 2047u64 && mant == 0u64
}

// Returns 0..65535 if bits is representable exactly as IEEE 754 f16
// (or 0x7e00 for any NaN per RFC 8949 Section 4.2.1), else -1.
fn f64_bits_to_f16_exact(bits: u64) -> i32 {
  let sign: u32 = ((bits >> 63u64) & 1u64) as u32
  let exp: u32 = ((bits >> 52u64) & 2047u64) as u32
  let mant: u64 = bits & 4503599627370495u64
  if exp == 2047u32 {
    if mant == 0u64 {
      return ((sign << 15u32) | 31744u32) as i32
    }
    return 32256i32 // 0x7e00 canonical quiet NaN
  }
  if exp == 0u32 {
    if mant == 0u64 {
      return (sign << 15u32) as i32
    }
    return -1i32
  }
  let e: i32 = (exp as i32) - 1023i32
  if e >= -14i32 && e <= 15i32 {
    if (mant & 4398046511103u64) != 0u64 { return -1i32 }
    let h_exp: u32 = (e + 15i32) as u32
    let h_mant: u32 = (mant >> 42u64) as u32
    return ((sign << 15u32) | (h_exp << 10u32) | h_mant) as i32
  }
  if e >= -24i32 && e <= -15i32 {
    let shift: u64 = (-14i32 - e) as u64
    let low_bits: u64 = 42u64 + shift
    let full: u64 = (1u64 << 52u64) | mant
    let mask: u64 = (1u64 << low_bits) - 1u64
    if (full & mask) != 0u64 { return -1i32 }
    let h_mant: u32 = (full >> low_bits) as u32
    return ((sign << 15u32) | h_mant) as i32
  }
  -1i32
}

// Returns true if bits is losslessly representable as IEEE 754 f32.
fn f64_bits_fits_f32(bits: u64) -> bool {
  if f64_is_nan(bits) { return false }
  let f: f64 = bitcast_u64_f64(bits)
  let f32v: f32 = f as f32
  let back: f64 = f32v as f64
  bitcast_f64_u64(back) == bits
}

// ============================================================================
// 4. Flat SoA DOM Arena Helpers
// ============================================================================
// state[0] = n_nodes, state[1] = pool_used, state[2] = cursor_pos

fn dom_alloc_node(
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  state: &mut [usize],
  k: u8,
  uv: u64,
  a: usize,
  b: usize
) -> i32
  requires state.len() >= 3usize
{
  let idx: usize = state[0usize]
  if idx >= kind.len() || idx >= uval.len() || idx >= na.len() || idx >= nb.len() || idx >= nsib.len() {
    return ERR_CAPACITY
  }
  kind[idx] = k
  uval[idx] = uv
  na[idx] = a
  nb[idx] = b
  nsib[idx] = NONE_IDX
  state[0usize] = idx + 1usize
  idx as i32
}

fn dom_pool_append(pool: &mut [u8], state: &mut [usize], src: &[u8], off: usize, len: usize) -> i32
  requires state.len() >= 3usize
{
  let p0: usize = state[1usize]
  if p0 + len > pool.len() || off + len > src.len() { return ERR_CAPACITY }
  if len <= 16usize {
    for i in 0usize..len {
      pool[p0 + i] = src[off + i]
    }
  } else {
    copy_fast(pool, p0, src, off, len)
  }
  state[1usize] = p0 + len
  p0 as i32
}

fn cbor_copy_tstr_checked(pool: &mut [u8], state: &mut [usize], src: &[u8], off: usize, len: usize) -> i32
  requires state.len() >= 3usize
{
  let p0: usize = state[1usize]
  if p0 + len > pool.len() || off + len > src.len() { return ERR_CAPACITY }
  if len <= 16usize {
    let mut hi: u8 = 0u8
    for i in 0usize..len {
      let ch: u8 = src[off + i]
      hi = hi | ch
      pool[p0 + i] = ch
    }
    if (hi & 128u8) != 0u8 && !is_valid_utf8(pool, p0, len) {
      return ERR_BAD_UTF8
    }
  } else {
    if !is_valid_utf8(src, off, len) { return ERR_BAD_UTF8 }
    copy_fast(pool, p0, src, off, len)
  }
  state[1usize] = p0 + len
  p0 as i32
}

// ============================================================================
// 5. Full RFC 8949 CBOR Decoder (Definite + Indefinite + Strict Deterministic)
// ============================================================================

fn cmp_bytes_lex_same(buf: &[u8], a_off: usize, a_len: usize, b_off: usize, b_len: usize) -> i32 {
  let m: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i + 4usize <= m {
    let wa: u32 = load_be32(buf, a_off + i)
    let wb: u32 = load_be32(buf, b_off + i)
    if wa != wb {
      return if wa < wb { -1i32 } else { 1i32 }
    }
    i = i + 4usize
  }
  while i < m {
    let ba: u8 = buf[a_off + i]
    let bb: u8 = buf[b_off + i]
    if ba < bb { return -1i32 }
    if ba > bb { return 1i32 }
    i = i + 1usize
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  0i32
}

fn cbor_read_arg(
  src: &[u8],
  slen: usize,
  ai: u8,
  strict: bool,
  state: &mut [usize],
  val_out: &mut [u64]
) -> i32
  requires state.len() >= 3usize && val_out.len() >= 1usize
{
  let pos: usize = state[2usize]
  if ai < 24u8 {
    val_out[0usize] = ai as u64
    return CBOR_OK
  }
  if ai == 24u8 {
    if pos + 1usize > slen || pos >= src.len() { return ERR_EOF }
    let v: u64 = src[pos] as u64
    if strict && v < 24u64 { return ERR_NON_CANONICAL_INT }
    state[2usize] = pos + 1usize
    val_out[0usize] = v
    return CBOR_OK
  }
  if ai == 25u8 {
    if pos + 2usize > slen { return ERR_EOF }
    let v: u64 = rd_u16_be(src, pos) as u64
    if strict && v < 256u64 { return ERR_NON_CANONICAL_INT }
    state[2usize] = pos + 2usize
    val_out[0usize] = v
    return CBOR_OK
  }
  if ai == 26u8 {
    if pos + 4usize > slen { return ERR_EOF }
    let v: u64 = rd_u32_be(src, pos) as u64
    if strict && v < 65536u64 { return ERR_NON_CANONICAL_INT }
    state[2usize] = pos + 4usize
    val_out[0usize] = v
    return CBOR_OK
  }
  if ai == 27u8 {
    if pos + 8usize > slen { return ERR_EOF }
    let v: u64 = rd_u64_be(src, pos)
    if strict && v < 4294967296u64 { return ERR_NON_CANONICAL_INT }
    state[2usize] = pos + 8usize
    val_out[0usize] = v
    return CBOR_OK
  }
  ERR_RESERVED_AI
}

fn cbor_decode_item(
  src: &[u8],
  slen: usize,
  strict: bool,
  depth: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize],
  arg_tmp: &mut [u64]
) -> i32
  requires state.len() >= 3usize && arg_tmp.len() >= 1usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let pos0: usize = state[2usize]
  if pos0 >= slen { return ERR_EOF }
  let ib: u8 = src[pos0]
  if ib == 255u8 { return ERR_UNEXPECTED_BREAK }
  let major: u8 = ib >> 5u8
  let ai: u8 = ib & 31u8
  state[2usize] = pos0 + 1usize

  if ai >= 28u8 && ai <= 30u8 { return ERR_RESERVED_AI }

  // Major 0 (uint) & Major 1 (nint)
  if major == 0u8 || major == 1u8 {
    if ai == 31u8 { return ERR_BAD_INDEF }
    let rc: i32 = cbor_read_arg(src, slen, ai, strict, state, arg_tmp)
    if rc != CBOR_OK { return rc }
    let k: u8 = if major == 0u8 { K_UINT } else { K_NINT }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, k, arg_tmp[0usize], 0usize, 0usize)
  }

  // Major 2 (bstr) & Major 3 (tstr)
  if major == 2u8 || major == 3u8 {
    let k: u8 = if major == 2u8 { K_BSTR } else { K_TSTR }
    if ai == 31u8 {
      if strict { return ERR_INDEF_FORBIDDEN }
      let p_start: usize = state[1usize]
      let mut total_len: usize = 0usize
      while true {
        let cur: usize = state[2usize]
        if cur >= slen { return ERR_EOF }
        let cb: u8 = src[cur]
        if cb == 255u8 {
          state[2usize] = cur + 1usize
          break
        }
        let cmaj: u8 = cb >> 5u8
        let cai: u8 = cb & 31u8
        if cmaj != major || cai >= 28u8 { return ERR_BAD_INDEF }
        state[2usize] = cur + 1usize
        let rc: i32 = cbor_read_arg(src, slen, cai, false, state, arg_tmp)
        if rc != CBOR_OK { return rc }
        let cpos: usize = state[2usize]
        let clen_u64: u64 = arg_tmp[0usize]
        let rem: u64 = (slen - cpos) as u64
        if clen_u64 > rem { return ERR_EOF }
        let clen: usize = clen_u64 as usize
        if major == 3u8 && !is_valid_utf8(src, cpos, clen) { return ERR_BAD_UTF8 }
        let app: i32 = dom_pool_append(pool, state, src, cpos, clen)
        if app < 0i32 { return app }
        total_len = total_len + clen
        state[2usize] = cpos + clen
      }
      return dom_alloc_node(kind, uval, na, nb, nsib, state, k, 0u64, p_start, total_len)
    }
    let rc: i32 = cbor_read_arg(src, slen, ai, strict, state, arg_tmp)
    if rc != CBOR_OK { return rc }
    let spos: usize = state[2usize]
    let sl_u64: u64 = arg_tmp[0usize]
    let rem: u64 = (slen - spos) as u64
    if sl_u64 > rem { return ERR_EOF }
    let sl: usize = sl_u64 as usize
    let app: i32 = if major == 3u8 {
      cbor_copy_tstr_checked(pool, state, src, spos, sl)
    } else {
      dom_pool_append(pool, state, src, spos, sl)
    }
    if app < 0i32 { return app }
    state[2usize] = spos + sl
    return dom_alloc_node(kind, uval, na, nb, nsib, state, k, 0u64, app as usize, sl)
  }

  // Major 4 (array)
  if major == 4u8 {
    let arr_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_ARRAY, 0u64, NONE_IDX, 0usize)
    if arr_i < 0i32 { return arr_i }
    let arr_idx: usize = arr_i as usize
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    let mut cnt: usize = 0usize
    if ai == 31u8 {
      if strict { return ERR_INDEF_FORBIDDEN }
      while true {
        let cur: usize = state[2usize]
        if cur >= slen { return ERR_EOF }
        if src[cur] == 255u8 {
          state[2usize] = cur + 1usize
          break
        }
        let cid: i32 = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        if cid < 0i32 { return cid }
        let cu: usize = cid as usize
        if first == NONE_IDX { first = cu } else { nsib[last] = cu }
        last = cu
        cnt = cnt + 1usize
      }
      na[arr_idx] = first
      nb[arr_idx] = cnt
      return arr_i
    }
    let rc: i32 = cbor_read_arg(src, slen, ai, strict, state, arg_tmp)
    if rc != CBOR_OK { return rc }
    let rem: u64 = (slen - state[2usize]) as u64
    if arg_tmp[0usize] > rem { return ERR_EOF }
    let n_items: usize = arg_tmp[0usize] as usize
    for _i in 0usize..n_items {
      let mut cid: i32 = 0i32
      let cp0: usize = state[2usize]
      if !strict && depth < MAX_DEPTH && cp0 < slen {
        let cib: u8 = src[cp0]
        if cib < 24u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, cib as u64, 0usize, 0usize)
        } else if cib == 26u8 && cp0 + 5usize <= slen {
          let uv: u64 = rd_u32_be(src, cp0 + 1usize) as u64
          state[2usize] = cp0 + 5usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, uv, 0usize, 0usize)
        } else if cib >= 32u8 && cib < 56u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (cib - 32u8) as u64, 0usize, 0usize)
        } else if cib == 56u8 && cp0 + 2usize <= slen {
          let nv: u64 = src[cp0 + 1usize] as u64
          state[2usize] = cp0 + 2usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, nv, 0usize, 0usize)
        } else if cib == 249u8 && cp0 + 3usize <= slen {
          let h: u16 = rd_u16_be(src, cp0 + 1usize)
          state[2usize] = cp0 + 3usize
          let bits: u64 = f16_to_f64_bits(h)
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 2usize, 0usize)
        } else if cib == 250u8 && cp0 + 5usize <= slen {
          let b32: u32 = rd_u32_be(src, cp0 + 1usize)
          state[2usize] = cp0 + 5usize
          let bits: u64 = f32_to_f64_bits(b32)
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 4usize, 0usize)
        } else if cib == 251u8 && cp0 + 9usize <= slen {
          let bits: u64 = rd_u64_be(src, cp0 + 1usize)
          state[2usize] = cp0 + 9usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 8usize, 0usize)
        } else if cib >= 224u8 && cib <= 247u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, (cib - 224u8) as u64, 0usize, 0usize)
        } else {
          cid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        }
      } else {
        cid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
      }
      if cid < 0i32 { return cid }
      let cu: usize = cid as usize
      if first == NONE_IDX { first = cu } else { nsib[last] = cu }
      last = cu
      cnt = cnt + 1usize
    }
    na[arr_idx] = first
    nb[arr_idx] = cnt
    return arr_i
  }

  // Major 5 (map)
  if major == 5u8 {
    let map_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_MAP, 0u64, NONE_IDX, 0usize)
    if map_i < 0i32 { return map_i }
    let map_idx: usize = map_i as usize
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    let mut cnt: usize = 0usize
    if ai == 31u8 {
      if strict { return ERR_INDEF_FORBIDDEN }
      while true {
        let cur: usize = state[2usize]
        if cur >= slen { return ERR_EOF }
        if src[cur] == 255u8 {
          state[2usize] = cur + 1usize
          break
        }
        let kid: i32 = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        if kid < 0i32 { return kid }
        let cur2: usize = state[2usize]
        if cur2 >= slen { return ERR_EOF }
        if src[cur2] == 255u8 { return ERR_UNEXPECTED_BREAK }
        let vid: i32 = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        if vid < 0i32 { return vid }
        let ku: usize = kid as usize
        let vu: usize = vid as usize
        if first == NONE_IDX { first = ku } else { nsib[last] = ku }
        nsib[ku] = vu
        last = vu
        cnt = cnt + 1usize
      }
      na[map_idx] = first
      nb[map_idx] = cnt
      return map_i
    }
    let rc: i32 = cbor_read_arg(src, slen, ai, strict, state, arg_tmp)
    if rc != CBOR_OK { return rc }
    let rem: u64 = ((slen - state[2usize]) / 2usize) as u64
    if arg_tmp[0usize] > rem { return ERR_EOF }
    let n_pairs: usize = arg_tmp[0usize] as usize
    let mut prev_k_off: usize = 0usize
    let mut prev_k_len: usize = 0usize
    let mut has_prev_k: bool = false
    for _i in 0usize..n_pairs {
      let k_start: usize = state[2usize]
      let mut kid: i32 = 0i32
      if !strict && depth < MAX_DEPTH && k_start < slen {
        let kib: u8 = src[k_start]
        if kib < 24u8 {
          state[2usize] = k_start + 1usize
          kid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, kib as u64, 0usize, 0usize)
        } else if kib >= 32u8 && kib < 56u8 {
          state[2usize] = k_start + 1usize
          kid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (kib - 32u8) as u64, 0usize, 0usize)
        } else if kib >= 96u8 && kib < 120u8 {
          let kl: usize = (kib - 96u8) as usize
          let kspos: usize = k_start + 1usize
          if kspos + kl > slen { return ERR_EOF }
          let p0: usize = state[1usize]
          if p0 + kl > pool.len() { return ERR_CAPACITY }
          let mut hi: u8 = 0u8
          for bi in 0usize..kl {
            let ch: u8 = src[kspos + bi]
            hi = hi | ch
            pool[p0 + bi] = ch
          }
          if (hi & 128u8) != 0u8 && !is_valid_utf8(pool, p0, kl) { return ERR_BAD_UTF8 }
          state[1usize] = p0 + kl
          state[2usize] = kspos + kl
          kid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, p0, kl)
        } else {
          kid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        }
      } else {
        kid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
      }
      if kid < 0i32 { return kid }
      let k_end: usize = state[2usize]
      let k_len: usize = k_end - k_start
      if strict {
        if has_prev_k {
          let cmp: i32 = cmp_bytes_lex_same(src, prev_k_off, prev_k_len, k_start, k_len)
          if cmp == 0i32 { return ERR_DUP_KEY }
          if cmp > 0i32 { return ERR_UNSORTED_KEY }
        }
        prev_k_off = k_start
        prev_k_len = k_len
        has_prev_k = true
      }
      let vp0: usize = state[2usize]
      let mut vid: i32 = 0i32
      if !strict && depth < MAX_DEPTH && vp0 < slen {
        let vib: u8 = src[vp0]
        if vib < 24u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, vib as u64, 0usize, 0usize)
        } else if vib == 26u8 && vp0 + 5usize <= slen {
          let uv: u64 = rd_u32_be(src, vp0 + 1usize) as u64
          state[2usize] = vp0 + 5usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, uv, 0usize, 0usize)
        } else if vib >= 32u8 && vib < 56u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (vib - 32u8) as u64, 0usize, 0usize)
        } else if vib >= 64u8 && vib < 88u8 {
          let bl: usize = (vib - 64u8) as usize
          let bspos: usize = vp0 + 1usize
          if bspos + bl > slen { return ERR_EOF }
          let app: i32 = dom_pool_append(pool, state, src, bspos, bl)
          if app < 0i32 { return app }
          state[2usize] = bspos + bl
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_BSTR, 0u64, app as usize, bl)
        } else if vib >= 96u8 && vib < 120u8 {
          let tl: usize = (vib - 96u8) as usize
          let tspos: usize = vp0 + 1usize
          if tspos + tl > slen { return ERR_EOF }
          let p0: usize = state[1usize]
          if p0 + tl > pool.len() { return ERR_CAPACITY }
          let mut hi: u8 = 0u8
          for bi in 0usize..tl {
            let ch: u8 = src[tspos + bi]
            hi = hi | ch
            pool[p0 + bi] = ch
          }
          if (hi & 128u8) != 0u8 && !is_valid_utf8(pool, p0, tl) { return ERR_BAD_UTF8 }
          state[1usize] = p0 + tl
          state[2usize] = tspos + tl
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, p0, tl)
        } else if vib == 249u8 && vp0 + 3usize <= slen {
          let h: u16 = rd_u16_be(src, vp0 + 1usize)
          state[2usize] = vp0 + 3usize
          let bits: u64 = f16_to_f64_bits(h)
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 2usize, 0usize)
        } else if vib == 250u8 && vp0 + 5usize <= slen {
          let b32: u32 = rd_u32_be(src, vp0 + 1usize)
          state[2usize] = vp0 + 5usize
          let bits: u64 = f32_to_f64_bits(b32)
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 4usize, 0usize)
        } else if vib == 251u8 && vp0 + 9usize <= slen {
          let bits: u64 = rd_u64_be(src, vp0 + 1usize)
          state[2usize] = vp0 + 9usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 8usize, 0usize)
        } else if vib >= 224u8 && vib <= 247u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, (vib - 224u8) as u64, 0usize, 0usize)
        } else {
          vid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
        }
      } else {
        vid = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
      }
      if vid < 0i32 { return vid }
      let ku: usize = kid as usize
      let vu: usize = vid as usize
      if first == NONE_IDX { first = ku } else { nsib[last] = ku }
      nsib[ku] = vu
      last = vu
      cnt = cnt + 1usize
    }
    na[map_idx] = first
    nb[map_idx] = cnt
    return map_i
  }

  // Major 6 (tag)
  if major == 6u8 {
    if ai == 31u8 { return ERR_BAD_INDEF }
    let rc: i32 = cbor_read_arg(src, slen, ai, strict, state, arg_tmp)
    if rc != CBOR_OK { return rc }
    let tag_num: u64 = arg_tmp[0usize]
    let tag_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TAG, tag_num, NONE_IDX, 0usize)
    if tag_i < 0i32 { return tag_i }
    let cid: i32 = cbor_decode_item(src, slen, strict, depth + 1usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
    if cid < 0i32 { return cid }
    na[tag_i as usize] = cid as usize
    return tag_i
  }

  // Major 7 (simple values & IEEE 754 floats)
  if ai <= 23u8 {
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, ai as u64, 0usize, 0usize)
  }
  if ai == 24u8 {
    let pos: usize = state[2usize]
    if pos >= slen { return ERR_EOF }
    let sv: u8 = src[pos]
    if sv < 32u8 { return ERR_BAD_SIMPLE }
    state[2usize] = pos + 1usize
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, sv as u64, 0usize, 0usize)
  }
  if ai == 25u8 {
    let pos: usize = state[2usize]
    if pos + 2usize > slen { return ERR_EOF }
    let h: u16 = rd_u16_be(src, pos)
    state[2usize] = pos + 2usize
    let bits: u64 = f16_to_f64_bits(h)
    if strict && f64_is_nan(bits) && h != 32256u16 {
      return ERR_NON_CANONICAL_FLOAT
    }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 2usize, 0usize)
  }
  if ai == 26u8 {
    let pos: usize = state[2usize]
    if pos + 4usize > slen { return ERR_EOF }
    let b32: u32 = rd_u32_be(src, pos)
    state[2usize] = pos + 4usize
    let bits: u64 = f32_to_f64_bits(b32)
    if strict && f64_bits_to_f16_exact(bits) >= 0i32 {
      return ERR_NON_CANONICAL_FLOAT
    }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 4usize, 0usize)
  }
  if ai == 27u8 {
    let pos: usize = state[2usize]
    if pos + 8usize > slen { return ERR_EOF }
    let bits: u64 = rd_u64_be(src, pos)
    state[2usize] = pos + 8usize
    if strict {
      if f64_bits_to_f16_exact(bits) >= 0i32 || f64_bits_fits_f32(bits) {
        return ERR_NON_CANONICAL_FLOAT
      }
    }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 8usize, 0usize)
  }
  ERR_RESERVED_AI
}

fn cbor_decode_with_tmp(
  src: &[u8],
  slen: usize,
  strict: bool,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize],
  arg_tmp: &mut [u64]
) -> i32
  requires state.len() >= 3usize && arg_tmp.len() >= 1usize
{
  state[0usize] = 0usize
  state[1usize] = 0usize
  state[2usize] = 0usize
  if slen == 0usize { return ERR_EOF }
  let root: i32 = cbor_decode_item(src, slen, strict, 0usize, kind, uval, na, nb, nsib, pool, state, arg_tmp)
  if root < 0i32 { return root }
  if state[2usize] != slen { return ERR_TRAILING }
  root
}

fn cbor_decode(
  src: &[u8],
  slen: usize,
  strict: bool,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  region dr {
    let mut arg_tmp = alloc<u64>(1usize) in dr
    return cbor_decode_with_tmp(src, slen, strict, kind, uval, na, nb, nsib, pool, state, arg_tmp)
  }
}

// ============================================================================
// 6. Deterministic Canonical RFC 8949 CBOR Encoder (Section 4.2)
// ============================================================================

fn cbor_emit_head(dst: &mut [u8], dcap: usize, pos: usize, major: u8, val: u64) -> i64 {
  let hi: u8 = major << 5u8
  if val < 24u64 {
    if pos + 1usize <= dcap && pos < dst.len() {
      dst[pos] = hi | (val as u8)
      return (pos + 1usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if val <= 255u64 {
    let p1: usize = pos + 1usize
    if pos + 2usize <= dcap && pos < dst.len() && p1 < dst.len() {
      dst[pos] = hi | 24u8
      dst[p1] = val as u8
      return (pos + 2usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if val <= 65535u64 {
    let p1: usize = pos + 1usize
    let p2: usize = pos + 2usize
    if pos + 3usize <= dcap && pos < dst.len() && p1 < dst.len() && p2 < dst.len() {
      dst[pos] = hi | 25u8
      dst[p1] = ((val >> 8u64) & 255u64) as u8
      dst[p2] = (val & 255u64) as u8
      return (pos + 3usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if val <= 4294967295u64 {
    if pos + 5usize <= dcap && pos < dst.len() {
      dst[pos] = hi | 26u8
      wr_u32_be(dst, pos + 1usize, val as u32)
      return (pos + 5usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if pos + 9usize <= dcap && pos < dst.len() {
    dst[pos] = hi | 27u8
    wr_u64_be(dst, pos + 1usize, val)
    return (pos + 9usize) as i64
  }
  ERR_CAPACITY as i64
}

fn cbor_encode_node_scratch(
  idx: usize,
  depth: usize,
  kind: &[u8],
  uval: &[u64],
  na: &[usize],
  nb: &[usize],
  nsib: &[usize],
  pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize,
  kbuf: &mut [u8],
  kbase: usize,
  k_off: &mut [usize],
  k_len: &mut [usize],
  v_node: &mut [usize],
  order: &mut [usize],
  pbase: usize
) -> i64 {
  if depth > MAX_DEPTH { return ERR_DEPTH as i64 }
  let k: u8 = kind[idx]
  if k == K_UINT {
    return cbor_emit_head(dst, dcap, pos, 0u8, uval[idx])
  }
  if k == K_NINT {
    return cbor_emit_head(dst, dcap, pos, 1u8, uval[idx])
  }
  if k == K_BSTR || k == K_TSTR {
    let maj: u8 = if k == K_BSTR { 2u8 } else { 3u8 }
    let off: usize = na[idx]
    let len: usize = nb[idx]
    let p1: i64 = cbor_emit_head(dst, dcap, pos, maj, len as u64)
    if p1 < 0i64 { return p1 }
    let pu: usize = p1 as usize
    if pu + len > dcap || off + len > pool.len() { return ERR_CAPACITY as i64 }
    if len <= 16usize {
      for i in 0usize..len { dst[pu + i] = pool[off + i] }
    } else {
      copy_fast(dst, pu, pool, off, len)
    }
    return (pu + len) as i64
  }
  if k == K_ARRAY {
    let cnt: usize = nb[idx]
    let p1: i64 = cbor_emit_head(dst, dcap, pos, 4u8, cnt as u64)
    if p1 < 0i64 { return p1 }
    let mut cur_pos: usize = p1 as usize
    let mut c: usize = na[idx]
    while c != NONE_IDX {
      let ck: u8 = kind[c]
      let mut pn: i64 = 0i64
      if ck == K_UINT {
        let uv: u64 = uval[c]
        if uv < 24u64 && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = uv as u8
          pn = (cur_pos + 1usize) as i64
        } else {
          pn = cbor_emit_head(dst, dcap, cur_pos, 0u8, uv)
        }
      } else if ck == K_NINT {
        let nv: u64 = uval[c]
        if nv < 24u64 && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = 32u8 | (nv as u8)
          pn = (cur_pos + 1usize) as i64
        } else {
          pn = cbor_emit_head(dst, dcap, cur_pos, 1u8, nv)
        }
      } else if ck == K_SIMPLE {
        let sv: u64 = uval[c]
        let cp1: usize = cur_pos + 1usize
        if sv < 24u64 && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = 224u8 | (sv as u8)
          pn = cp1 as i64
        } else if cur_pos + 2usize <= dcap && cur_pos < dst.len() && cp1 < dst.len() {
          dst[cur_pos] = 248u8
          dst[cp1] = sv as u8
          pn = (cur_pos + 2usize) as i64
        } else {
          return ERR_CAPACITY as i64
        }
      } else if ck == K_TSTR || ck == K_BSTR {
        let cmaj: u8 = if ck == K_BSTR { 2u8 } else { 3u8 }
        let coff: usize = na[c]
        let clen: usize = nb[c]
        let cpu: usize = if clen < 24usize && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = (cmaj << 5u8) | (clen as u8)
          cur_pos + 1usize
        } else {
          let cp1: i64 = cbor_emit_head(dst, dcap, cur_pos, cmaj, clen as u64)
          if cp1 < 0i64 { return cp1 }
          cp1 as usize
        }
        if cpu + clen > dcap || coff + clen > pool.len() { return ERR_CAPACITY as i64 }
        for b in 0usize..clen { dst[cpu + b] = pool[coff + b] }
        pn = (cpu + clen) as i64
      } else if ck == K_FLOAT {
        let bits: u64 = uval[c]
        let h: i32 = f64_bits_to_f16_exact(bits)
        if h >= 0i32 {
          let cp1: usize = cur_pos + 1usize
          let cp2: usize = cur_pos + 2usize
          if cur_pos + 3usize <= dcap && cur_pos < dst.len() && cp1 < dst.len() && cp2 < dst.len() {
            let hu: u32 = h as u32
            dst[cur_pos] = 249u8
            dst[cp1] = ((hu >> 8u32) & 255u32) as u8
            dst[cp2] = (hu & 255u32) as u8
            pn = (cur_pos + 3usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else if f64_bits_fits_f32(bits) {
          if cur_pos + 5usize <= dcap && cur_pos < dst.len() {
            let f32v: f32 = (bitcast_u64_f64(bits)) as f32
            let b32: u32 = bitcast_f32_u32(f32v)
            dst[cur_pos] = 250u8
            wr_u32_be(dst, cur_pos + 1usize, b32)
            pn = (cur_pos + 5usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          if cur_pos + 9usize <= dcap && cur_pos < dst.len() {
            dst[cur_pos] = 251u8
            wr_u64_be(dst, cur_pos + 1usize, bits)
            pn = (cur_pos + 9usize) as i64
          } else { return ERR_CAPACITY as i64 }
        }
      } else {
        pn = cbor_encode_node_scratch(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, cur_pos, kbuf, kbase, k_off, k_len, v_node, order, pbase)
      }
      if pn < 0i64 { return pn }
      cur_pos = pn as usize
      c = nsib[c]
    }
    return cur_pos as i64
  }
  if k == K_MAP {
    let cnt: usize = nb[idx]
    let p1: i64 = cbor_emit_head(dst, dcap, pos, 5u8, cnt as u64)
    if p1 < 0i64 { return p1 }
    let mut cur_pos: usize = p1 as usize
    if cnt == 0usize { return cur_pos as i64 }
    if pbase + cnt > k_off.len() { return ERR_CAPACITY as i64 }
    let kcap: usize = kbuf.len()
    let mut kpos: usize = kbase
    let mut c: usize = na[idx]
    let mut is_sorted: bool = true
    for i in 0usize..cnt {
      if c == NONE_IDX { return ERR_CAPACITY as i64 }
      let kn: usize = c
      let vn: usize = nsib[kn]
      if vn == NONE_IDX { return ERR_CAPACITY as i64 }
      c = nsib[vn]
      let kkind: u8 = kind[kn]
      let mut ke: i64 = 0i64
      if kkind == K_UINT {
        let uv: u64 = uval[kn]
        if uv < 24u64 && kpos < kcap && kpos < kbuf.len() {
          kbuf[kpos] = uv as u8
          ke = (kpos + 1usize) as i64
        } else {
          ke = cbor_emit_head(kbuf, kcap, kpos, 0u8, uv)
        }
      } else if kkind == K_NINT {
        let nv: u64 = uval[kn]
        if nv < 24u64 && kpos < kcap && kpos < kbuf.len() {
          kbuf[kpos] = 32u8 | (nv as u8)
          ke = (kpos + 1usize) as i64
        } else {
          ke = cbor_emit_head(kbuf, kcap, kpos, 1u8, nv)
        }
      } else if kkind == K_TSTR || kkind == K_BSTR {
        let kmaj: u8 = if kkind == K_BSTR { 2u8 } else { 3u8 }
        let koff_p: usize = na[kn]
        let klen_p: usize = nb[kn]
        let kpu: usize = if klen_p < 24usize && kpos < kcap && kpos < kbuf.len() {
          kbuf[kpos] = (kmaj << 5u8) | (klen_p as u8)
          kpos + 1usize
        } else {
          let kp1: i64 = cbor_emit_head(kbuf, kcap, kpos, kmaj, klen_p as u64)
          if kp1 < 0i64 { return kp1 }
          kp1 as usize
        }
        if kpu + klen_p > kcap || koff_p + klen_p > pool.len() { return ERR_CAPACITY as i64 }
        if klen_p <= 8usize {
          for b in 0usize..klen_p { kbuf[kpu + b] = pool[koff_p + b] }
        } else {
          copy_fast(kbuf, kpu, pool, koff_p, klen_p)
        }
        ke = (kpu + klen_p) as i64
      } else {
        ke = cbor_encode_node(kn, depth + 1usize, kind, uval, na, nb, nsib, pool, kbuf, kcap, kpos)
      }
      if ke < 0i64 { return ke }
      let klen_cur: usize = (ke as usize) - kpos
      if i > 0usize && is_sorted {
        let p_off: usize = k_off[pbase + i - 1usize]
        let p_len: usize = k_len[pbase + i - 1usize]
        let pb0: u8 = kbuf[p_off]
        let cb0: u8 = kbuf[kpos]
        if pb0 > cb0 {
          is_sorted = false
        } else if pb0 == cb0 {
          let cmp: i32 = cmp_bytes_lex_same(kbuf, p_off, p_len, kpos, klen_cur)
          if cmp == 0i32 { return ERR_DUP_KEY as i64 }
          if cmp > 0i32 { is_sorted = false }
        }
      }
      k_off[pbase + i] = kpos
      k_len[pbase + i] = klen_cur
      v_node[pbase + i] = vn
      order[pbase + i] = pbase + i
      kpos = ke as usize
    }
    if !is_sorted && cnt == 2usize {
      let a: usize = order[pbase]
      let b: usize = order[pbase + 1usize]
      order[pbase] = b
      order[pbase + 1usize] = a
      let ao: usize = k_off[b]
      let bo: usize = k_off[a]
      if k_len[b] == k_len[a] && kbuf[ao] == kbuf[bo] {
        if cmp_bytes_lex_same(kbuf, ao, k_len[b], bo, k_len[a]) == 0i32 {
          return ERR_DUP_KEY as i64
        }
      }
    } else if !is_sorted {
      for i in 1usize..cnt {
        let tmp: usize = order[pbase + i]
        let t_off: usize = k_off[tmp]
        let t_len: usize = k_len[tmp]
        let t_b0: u8 = kbuf[t_off]
        let mut j: usize = i
        while j > 0usize {
          let prev: usize = order[pbase + j - 1usize]
          let p_off: usize = k_off[prev]
          let p_len: usize = k_len[prev]
          let p_b0: u8 = kbuf[p_off]
          let gt: bool = if p_b0 != t_b0 {
            p_b0 > t_b0
          } else {
            cmp_bytes_lex_same(kbuf, p_off, p_len, t_off, t_len) > 0i32
          }
          if gt {
            order[pbase + j] = prev
            j = j - 1usize
          } else {
            break
          }
        }
        order[pbase + j] = tmp
      }
      for i in 1usize..cnt {
        let a: usize = order[pbase + i - 1usize]
        let b: usize = order[pbase + i]
        let ao: usize = k_off[a]
        let bo: usize = k_off[b]
        if k_len[a] == k_len[b] && kbuf[ao] == kbuf[bo] {
          if cmp_bytes_lex_same(kbuf, ao, k_len[a], bo, k_len[b]) == 0i32 {
            return ERR_DUP_KEY as i64
          }
        }
      }
    }
    for i in 0usize..cnt {
      let oi: usize = order[pbase + i]
      let ko: usize = k_off[oi]
      let kl: usize = k_len[oi]
      if cur_pos + kl > dcap { return ERR_CAPACITY as i64 }
      if kl <= 8usize {
        for b in 0usize..kl { dst[cur_pos + b] = kbuf[ko + b] }
      } else {
        copy_fast(dst, cur_pos, kbuf, ko, kl)
      }
      cur_pos = cur_pos + kl
      let vi: usize = v_node[oi]
      let vk: u8 = kind[vi]
      let mut pv: i64 = 0i64
      if vk == K_UINT {
        let uv: u64 = uval[vi]
        if uv < 24u64 && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = uv as u8
          pv = (cur_pos + 1usize) as i64
        } else {
          pv = cbor_emit_head(dst, dcap, cur_pos, 0u8, uv)
        }
      } else if vk == K_NINT {
        let nv: u64 = uval[vi]
        if nv < 24u64 && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = 32u8 | (nv as u8)
          pv = (cur_pos + 1usize) as i64
        } else {
          pv = cbor_emit_head(dst, dcap, cur_pos, 1u8, nv)
        }
      } else if vk == K_SIMPLE {
        let sv: u64 = uval[vi]
        if sv < 24u64 {
          if cur_pos + 1usize <= dcap && cur_pos < dst.len() {
            dst[cur_pos] = 224u8 | (sv as u8)
            pv = (cur_pos + 1usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          let cp1: usize = cur_pos + 1usize
          if cur_pos + 2usize <= dcap && cur_pos < dst.len() && cp1 < dst.len() {
            dst[cur_pos] = 248u8
            dst[cp1] = sv as u8
            pv = (cur_pos + 2usize) as i64
          } else { return ERR_CAPACITY as i64 }
        }
      } else if vk == K_TSTR || vk == K_BSTR {
        let vmaj: u8 = if vk == K_BSTR { 2u8 } else { 3u8 }
        let voff: usize = na[vi]
        let vlen: usize = nb[vi]
        let vpu: usize = if vlen < 24usize && cur_pos < dcap && cur_pos < dst.len() {
          dst[cur_pos] = (vmaj << 5u8) | (vlen as u8)
          cur_pos + 1usize
        } else {
          let vp1: i64 = cbor_emit_head(dst, dcap, cur_pos, vmaj, vlen as u64)
          if vp1 < 0i64 { return vp1 }
          vp1 as usize
        }
        if vpu + vlen > dcap || voff + vlen > pool.len() { return ERR_CAPACITY as i64 }
        if vlen <= 16usize {
          for b in 0usize..vlen { dst[vpu + b] = pool[voff + b] }
        } else {
          copy_fast(dst, vpu, pool, voff, vlen)
        }
        pv = (vpu + vlen) as i64
      } else if vk == K_FLOAT {
        let bits: u64 = uval[vi]
        let h: i32 = f64_bits_to_f16_exact(bits)
        if h >= 0i32 {
          let cp1: usize = cur_pos + 1usize
          let cp2: usize = cur_pos + 2usize
          if cur_pos + 3usize <= dcap && cur_pos < dst.len() && cp1 < dst.len() && cp2 < dst.len() {
            let hu: u32 = h as u32
            dst[cur_pos] = 249u8
            dst[cp1] = ((hu >> 8u32) & 255u32) as u8
            dst[cp2] = (hu & 255u32) as u8
            pv = (cur_pos + 3usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else if f64_bits_fits_f32(bits) {
          if cur_pos + 5usize <= dcap && cur_pos < dst.len() {
            let f32v: f32 = (bitcast_u64_f64(bits)) as f32
            let b32: u32 = bitcast_f32_u32(f32v)
            dst[cur_pos] = 250u8
            wr_u32_be(dst, cur_pos + 1usize, b32)
            pv = (cur_pos + 5usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          if cur_pos + 9usize <= dcap && cur_pos < dst.len() {
            dst[cur_pos] = 251u8
            wr_u64_be(dst, cur_pos + 1usize, bits)
            pv = (cur_pos + 9usize) as i64
          } else { return ERR_CAPACITY as i64 }
        }
      } else {
        pv = cbor_encode_node_scratch(vi, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, cur_pos, kbuf, kpos, k_off, k_len, v_node, order, pbase + cnt)
      }
      if pv < 0i64 { return pv }
      cur_pos = pv as usize
    }
    return cur_pos as i64
  }
  if k == K_TAG {
    let p1: i64 = cbor_emit_head(dst, dcap, pos, 6u8, uval[idx])
    if p1 < 0i64 { return p1 }
    return cbor_encode_node_scratch(na[idx], depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p1 as usize, kbuf, kbase, k_off, k_len, v_node, order, pbase)
  }
  if k == K_SIMPLE {
    let sv: u64 = uval[idx]
    if sv < 24u64 {
      if pos + 1usize <= dcap && pos < dst.len() {
        dst[pos] = 224u8 | (sv as u8)
        return (pos + 1usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    let p1: usize = pos + 1usize
    if pos + 2usize <= dcap && pos < dst.len() && p1 < dst.len() {
      dst[pos] = 248u8
      dst[p1] = sv as u8
      return (pos + 2usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if k == K_FLOAT {
    let bits: u64 = uval[idx]
    let h: i32 = f64_bits_to_f16_exact(bits)
    if h >= 0i32 {
      let p1: usize = pos + 1usize
      let p2: usize = pos + 2usize
      if pos + 3usize <= dcap && pos < dst.len() && p1 < dst.len() && p2 < dst.len() {
        let hu: u32 = h as u32
        dst[pos] = 249u8
        dst[p1] = ((hu >> 8u32) & 255u32) as u8
        dst[p2] = (hu & 255u32) as u8
        return (pos + 3usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if f64_bits_fits_f32(bits) {
      if pos + 5usize <= dcap && pos < dst.len() {
        let f32v: f32 = (bitcast_u64_f64(bits)) as f32
        let b32: u32 = bitcast_f32_u32(f32v)
        dst[pos] = 250u8
        wr_u32_be(dst, pos + 1usize, b32)
        return (pos + 5usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if pos + 9usize <= dcap && pos < dst.len() {
      dst[pos] = 251u8
      wr_u64_be(dst, pos + 1usize, bits)
      return (pos + 9usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if k == K_EXT {
    let tag_v: u64 = 4096u64 + (uval[idx] & 255u64)
    let p1: i64 = cbor_emit_head(dst, dcap, pos, 6u8, tag_v)
    if p1 < 0i64 { return p1 }
    let off: usize = na[idx]
    let len: usize = nb[idx]
    let p2: i64 = cbor_emit_head(dst, dcap, p1 as usize, 2u8, len as u64)
    if p2 < 0i64 { return p2 }
    let pu: usize = p2 as usize
    if pu + len > dcap || off + len > pool.len() { return ERR_CAPACITY as i64 }
    copy_fast(dst, pu, pool, off, len)
    return (pu + len) as i64
  }
  ERR_CAPACITY as i64
}

fn cbor_encode_node(
  idx: usize,
  depth: usize,
  kind: &[u8],
  uval: &[u64],
  na: &[usize],
  nb: &[usize],
  nsib: &[usize],
  pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize
) -> i64 {
  region er {
    let kcap: usize = if dcap < 65536usize { dcap } else { 65536usize }
    let pcap: usize = 4096usize
    let mut kbuf = alloc<u8>(kcap) in er
    let mut k_off = alloc<usize>(pcap) in er
    let mut k_len = alloc<usize>(pcap) in er
    let mut v_node = alloc<usize>(pcap) in er
    let mut order = alloc<usize>(pcap) in er
    return cbor_encode_node_scratch(idx, depth, kind, uval, na, nb, nsib, pool, dst, dcap, pos, kbuf, 0usize, k_off, k_len, v_node, order, 0usize)
  }
}

// ============================================================================
// 7. Full MessagePack Wire Codec (Decoder & Encoder)
// ============================================================================

fn msgpack_decode_item(
  src: &[u8],
  slen: usize,
  depth: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  let pos0: usize = state[2usize]
  if pos0 >= slen { return ERR_EOF }
  let b: u8 = src[pos0]
  state[2usize] = pos0 + 1usize

  // Positive fixint (0x00..0x7f)
  if b <= 127u8 {
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, b as u64, 0usize, 0usize)
  }
  // Negative fixint (0xe0..0xff)
  if b >= 224u8 {
    let arg: u64 = (255u8 - b) as u64
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, arg, 0usize, 0usize)
  }
  // Fixmap (0x80..0x8f)
  if b >= 128u8 && b <= 143u8 {
    let cnt: usize = (b & 15u8) as usize
    if cnt * 2usize > slen - state[2usize] { return ERR_EOF }
    let map_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_MAP, 0u64, NONE_IDX, 0usize)
    if map_i < 0i32 { return map_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    for _i in 0usize..cnt {
      let kp0: usize = state[2usize]
      let mut kid: i32 = 0i32
      if depth < MAX_DEPTH && kp0 < slen {
        let kb: u8 = src[kp0]
        if kb >= 160u8 && kb <= 191u8 {
          let kl: usize = (kb & 31u8) as usize
          let kspos: usize = kp0 + 1usize
          if kl > slen - kspos { return ERR_EOF }
          let p0: usize = state[1usize]
          if p0 + kl > pool.len() { return ERR_CAPACITY }
          let mut hi: u8 = 0u8
          for bi in 0usize..kl {
            let ch: u8 = src[kspos + bi]
            hi = hi | ch
            pool[p0 + bi] = ch
          }
          if (hi & 128u8) != 0u8 && !is_valid_utf8(pool, p0, kl) { return ERR_BAD_UTF8 }
          state[1usize] = p0 + kl
          state[2usize] = kspos + kl
          kid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, p0, kl)
        } else {
          kid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        kid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if kid < 0i32 { return kid }
      let vp0: usize = state[2usize]
      let mut vid: i32 = 0i32
      if depth < MAX_DEPTH && vp0 < slen {
        let vb: u8 = src[vp0]
        if vb <= 127u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, vb as u64, 0usize, 0usize)
        } else if vb >= 224u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (255u8 - vb) as u64, 0usize, 0usize)
        } else if vb >= 160u8 && vb <= 191u8 {
          let vl: usize = (vb & 31u8) as usize
          let vspos: usize = vp0 + 1usize
          if vl > slen - vspos { return ERR_EOF }
          let app: i32 = cbor_copy_tstr_checked(pool, state, src, vspos, vl)
          if app < 0i32 { return app }
          state[2usize] = vspos + vl
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, app as usize, vl)
        } else if vb == 192u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
        } else if vb == 194u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
        } else if vb == 195u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
        } else if vb == 206u8 && vp0 + 5usize <= slen {
          let uv: u64 = rd_u32_be(src, vp0 + 1usize) as u64
          state[2usize] = vp0 + 5usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, uv, 0usize, 0usize)
        } else {
          vid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        vid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if vid < 0i32 { return vid }
      let ku: usize = kid as usize
      let vu: usize = vid as usize
      if first == NONE_IDX { first = ku } else { nsib[last] = ku }
      nsib[ku] = vu
      last = vu
    }
    na[map_i as usize] = first
    nb[map_i as usize] = cnt
    return map_i
  }
  // Fixarray (0x90..0x9f)
  if b >= 144u8 && b <= 159u8 {
    let cnt: usize = (b & 15u8) as usize
    if cnt > slen - state[2usize] { return ERR_EOF }
    let arr_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_ARRAY, 0u64, NONE_IDX, 0usize)
    if arr_i < 0i32 { return arr_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    for _i in 0usize..cnt {
      let cp0: usize = state[2usize]
      let mut cid: i32 = 0i32
      if depth < MAX_DEPTH && cp0 < slen {
        let cb: u8 = src[cp0]
        if cb <= 127u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, cb as u64, 0usize, 0usize)
        } else if cb >= 224u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (255u8 - cb) as u64, 0usize, 0usize)
        } else if cb == 192u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
        } else if cb == 194u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
        } else if cb == 195u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
        } else {
          cid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        cid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if cid < 0i32 { return cid }
      let cu: usize = cid as usize
      if first == NONE_IDX { first = cu } else { nsib[last] = cu }
      last = cu
    }
    na[arr_i as usize] = first
    nb[arr_i as usize] = cnt
    return arr_i
  }
  // Fixstr (0xa0..0xbf)
  if b >= 160u8 && b <= 191u8 {
    let sl: usize = (b & 31u8) as usize
    let spos: usize = state[2usize]
    if sl > slen - spos { return ERR_EOF }
    let app: i32 = cbor_copy_tstr_checked(pool, state, src, spos, sl)
    if app < 0i32 { return app }
    state[2usize] = spos + sl
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, app as usize, sl)
  }
  // nil / unused / bool
  if b == 192u8 {
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
  }
  if b == 193u8 {
    return ERR_BAD_MSGPACK
  }
  if b == 194u8 {
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
  }
  if b == 195u8 {
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
  }
  // bin8 / bin16 / bin32 (0xc4..0xc6)
  if b >= 196u8 && b <= 198u8 {
    let p: usize = state[2usize]
    let mut blen: usize = 0usize
    if b == 196u8 {
      if p + 1usize > slen { return ERR_EOF }
      blen = src[p] as usize
      state[2usize] = p + 1usize
    } else if b == 197u8 {
      if p + 2usize > slen { return ERR_EOF }
      blen = rd_u16_be(src, p) as usize
      state[2usize] = p + 2usize
    } else {
      if p + 4usize > slen { return ERR_EOF }
      blen = rd_u32_be(src, p) as usize
      state[2usize] = p + 4usize
    }
    let bp: usize = state[2usize]
    if blen > slen - bp { return ERR_EOF }
    let app: i32 = dom_pool_append(pool, state, src, bp, blen)
    if app < 0i32 { return app }
    state[2usize] = bp + blen
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_BSTR, 0u64, app as usize, blen)
  }
  // ext8 / ext16 / ext32 (0xc7..0xc9) and fixext1/2/4/8/16 (0xd4..0xd8)
  if (b >= 199u8 && b <= 201u8) || (b >= 212u8 && b <= 216u8) {
    let p: usize = state[2usize]
    let mut elen: usize = 0usize
    if b == 199u8 {
      if p + 1usize > slen { return ERR_EOF }
      elen = src[p] as usize
      state[2usize] = p + 1usize
    } else if b == 200u8 {
      if p + 2usize > slen { return ERR_EOF }
      elen = rd_u16_be(src, p) as usize
      state[2usize] = p + 2usize
    } else if b == 201u8 {
      if p + 4usize > slen { return ERR_EOF }
      elen = rd_u32_be(src, p) as usize
      state[2usize] = p + 4usize
    } else if b == 212u8 { elen = 1usize
    } else if b == 213u8 { elen = 2usize
    } else if b == 214u8 { elen = 4usize
    } else if b == 215u8 { elen = 8usize
    } else { elen = 16usize }
    let tp: usize = state[2usize]
    if tp + 1usize > slen { return ERR_EOF }
    let etype: u8 = src[tp]
    let dp: usize = tp + 1usize
    if elen > slen - dp { return ERR_EOF }
    let app: i32 = dom_pool_append(pool, state, src, dp, elen)
    if app < 0i32 { return app }
    state[2usize] = dp + elen
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_EXT, etype as u64, app as usize, elen)
  }
  // float32 / float64 (0xca, 0xcb)
  if b == 202u8 {
    let p: usize = state[2usize]
    if p + 4usize > slen { return ERR_EOF }
    let bits: u64 = f32_to_f64_bits(rd_u32_be(src, p))
    state[2usize] = p + 4usize
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 4usize, 0usize)
  }
  if b == 203u8 {
    let p: usize = state[2usize]
    if p + 8usize > slen { return ERR_EOF }
    let bits: u64 = rd_u64_be(src, p)
    state[2usize] = p + 8usize
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 8usize, 0usize)
  }
  // uint8/16/32/64 (0xcc..0xcf)
  if b >= 204u8 && b <= 207u8 {
    let p: usize = state[2usize]
    let mut uv: u64 = 0u64
    if b == 204u8 {
      if p + 1usize > slen { return ERR_EOF }
      uv = src[p] as u64
      state[2usize] = p + 1usize
    } else if b == 205u8 {
      if p + 2usize > slen { return ERR_EOF }
      uv = rd_u16_be(src, p) as u64
      state[2usize] = p + 2usize
    } else if b == 206u8 {
      if p + 4usize > slen { return ERR_EOF }
      uv = rd_u32_be(src, p) as u64
      state[2usize] = p + 4usize
    } else {
      if p + 8usize > slen { return ERR_EOF }
      uv = rd_u64_be(src, p)
      state[2usize] = p + 8usize
    }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, uv, 0usize, 0usize)
  }
  // int8/16/32/64 (0xd0..0xd3)
  if b >= 208u8 && b <= 211u8 {
    let p: usize = state[2usize]
    if b == 208u8 {
      if p + 1usize > slen { return ERR_EOF }
      let v: u8 = src[p]
      state[2usize] = p + 1usize
      if v < 128u8 {
        return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, v as u64, 0usize, 0usize)
      }
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (255u8 - v) as u64, 0usize, 0usize)
    }
    if b == 209u8 {
      if p + 2usize > slen { return ERR_EOF }
      let v: u16 = rd_u16_be(src, p)
      state[2usize] = p + 2usize
      if v < 32768u16 {
        return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, v as u64, 0usize, 0usize)
      }
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (65535u16 - v) as u64, 0usize, 0usize)
    }
    if b == 210u8 {
      if p + 4usize > slen { return ERR_EOF }
      let v: u32 = rd_u32_be(src, p)
      state[2usize] = p + 4usize
      if v < 2147483648u32 {
        return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, v as u64, 0usize, 0usize)
      }
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (4294967295u32 - v) as u64, 0usize, 0usize)
    }
    if p + 8usize > slen { return ERR_EOF }
    let v: u64 = rd_u64_be(src, p)
    state[2usize] = p + 8usize
    if v < 9223372036854775808u64 {
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, v, 0usize, 0usize)
    }
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, 18446744073709551615u64 - v, 0usize, 0usize)
  }
  // str8/16/32 (0xd9..0xdb)
  if b >= 217u8 && b <= 219u8 {
    let p: usize = state[2usize]
    let mut sl: usize = 0usize
    if b == 217u8 {
      if p + 1usize > slen { return ERR_EOF }
      sl = src[p] as usize
      state[2usize] = p + 1usize
    } else if b == 218u8 {
      if p + 2usize > slen { return ERR_EOF }
      sl = rd_u16_be(src, p) as usize
      state[2usize] = p + 2usize
    } else {
      if p + 4usize > slen { return ERR_EOF }
      sl = rd_u32_be(src, p) as usize
      state[2usize] = p + 4usize
    }
    let sp: usize = state[2usize]
    if sl > slen - sp { return ERR_EOF }
    if !is_valid_utf8(src, sp, sl) { return ERR_BAD_UTF8 }
    let app: i32 = dom_pool_append(pool, state, src, sp, sl)
    if app < 0i32 { return app }
    state[2usize] = sp + sl
    return dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, app as usize, sl)
  }
  // array16/32 (0xdc..0xdd)
  if b == 220u8 || b == 221u8 {
    let p: usize = state[2usize]
    let mut cnt: usize = 0usize
    if b == 220u8 {
      if p + 2usize > slen { return ERR_EOF }
      cnt = rd_u16_be(src, p) as usize
      state[2usize] = p + 2usize
    } else {
      if p + 4usize > slen { return ERR_EOF }
      cnt = rd_u32_be(src, p) as usize
      state[2usize] = p + 4usize
    }
    if cnt > slen - state[2usize] { return ERR_EOF }
    let arr_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_ARRAY, 0u64, NONE_IDX, 0usize)
    if arr_i < 0i32 { return arr_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    for _i in 0usize..cnt {
      let cp0: usize = state[2usize]
      let mut cid: i32 = 0i32
      if depth < MAX_DEPTH && cp0 < slen {
        let cb: u8 = src[cp0]
        if cb <= 127u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, cb as u64, 0usize, 0usize)
        } else if cb >= 224u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (255u8 - cb) as u64, 0usize, 0usize)
        } else if cb == 192u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
        } else if cb == 194u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
        } else if cb == 195u8 {
          state[2usize] = cp0 + 1usize
          cid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
        } else {
          cid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        cid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if cid < 0i32 { return cid }
      let cu: usize = cid as usize
      if first == NONE_IDX { first = cu } else { nsib[last] = cu }
      last = cu
    }
    na[arr_i as usize] = first
    nb[arr_i as usize] = cnt
    return arr_i
  }
  // map16/32 (0xde..0xdf)
  if b == 222u8 || b == 223u8 {
    let p: usize = state[2usize]
    let mut cnt: usize = 0usize
    if b == 222u8 {
      if p + 2usize > slen { return ERR_EOF }
      cnt = rd_u16_be(src, p) as usize
      state[2usize] = p + 2usize
    } else {
      if p + 4usize > slen { return ERR_EOF }
      cnt = rd_u32_be(src, p) as usize
      state[2usize] = p + 4usize
    }
    if cnt * 2usize > slen - state[2usize] { return ERR_EOF }
    let map_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_MAP, 0u64, NONE_IDX, 0usize)
    if map_i < 0i32 { return map_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    for _i in 0usize..cnt {
      let kp0: usize = state[2usize]
      let mut kid: i32 = 0i32
      if depth < MAX_DEPTH && kp0 < slen {
        let kb: u8 = src[kp0]
        if kb >= 160u8 && kb <= 191u8 {
          let kl: usize = (kb & 31u8) as usize
          let kspos: usize = kp0 + 1usize
          if kl > slen - kspos { return ERR_EOF }
          let p0: usize = state[1usize]
          if p0 + kl > pool.len() { return ERR_CAPACITY }
          let mut hi: u8 = 0u8
          for bi in 0usize..kl {
            let ch: u8 = src[kspos + bi]
            hi = hi | ch
            pool[p0 + bi] = ch
          }
          if (hi & 128u8) != 0u8 && !is_valid_utf8(pool, p0, kl) { return ERR_BAD_UTF8 }
          state[1usize] = p0 + kl
          state[2usize] = kspos + kl
          kid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, p0, kl)
        } else {
          kid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        kid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if kid < 0i32 { return kid }
      let vp0: usize = state[2usize]
      let mut vid: i32 = 0i32
      if depth < MAX_DEPTH && vp0 < slen {
        let vb: u8 = src[vp0]
        if vb <= 127u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, vb as u64, 0usize, 0usize)
        } else if vb >= 224u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, (255u8 - vb) as u64, 0usize, 0usize)
        } else if vb >= 160u8 && vb <= 191u8 {
          let vl: usize = (vb & 31u8) as usize
          let vspos: usize = vp0 + 1usize
          if vl > slen - vspos { return ERR_EOF }
          let app: i32 = cbor_copy_tstr_checked(pool, state, src, vspos, vl)
          if app < 0i32 { return app }
          state[2usize] = vspos + vl
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, app as usize, vl)
        } else if vb == 192u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
        } else if vb == 194u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
        } else if vb == 195u8 {
          state[2usize] = vp0 + 1usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
        } else if vb == 206u8 && vp0 + 5usize <= slen {
          let uv: u64 = rd_u32_be(src, vp0 + 1usize) as u64
          state[2usize] = vp0 + 5usize
          vid = dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, uv, 0usize, 0usize)
        } else {
          vid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
        }
      } else {
        vid = msgpack_decode_item(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      }
      if vid < 0i32 { return vid }
      let ku: usize = kid as usize
      let vu: usize = vid as usize
      if first == NONE_IDX { first = ku } else { nsib[last] = ku }
      nsib[ku] = vu
      last = vu
    }
    na[map_i as usize] = first
    nb[map_i as usize] = cnt
    return map_i
  }
  ERR_BAD_MSGPACK
}

fn msgpack_decode(
  src: &[u8],
  slen: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  state[0usize] = 0usize
  state[1usize] = 0usize
  state[2usize] = 0usize
  if slen == 0usize { return ERR_EOF }
  let root: i32 = msgpack_decode_item(src, slen, 0usize, kind, uval, na, nb, nsib, pool, state)
  if root < 0i32 { return root }
  if state[2usize] != slen { return ERR_TRAILING }
  root
}

fn msgpack_encode_node(
  idx: usize,
  depth: usize,
  kind: &[u8],
  uval: &[u64],
  na: &[usize],
  nb: &[usize],
  nsib: &[usize],
  pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize
) -> i64 {
  if depth > MAX_DEPTH { return ERR_DEPTH as i64 }
  let k: u8 = kind[idx]
  if k == K_UINT {
    let v: u64 = uval[idx]
    if v <= 127u64 {
      if pos + 1usize <= dcap && pos < dst.len() {
        dst[pos] = v as u8
        return (pos + 1usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if v <= 255u64 {
      let p1: usize = pos + 1usize
      if pos + 2usize <= dcap && pos < dst.len() && p1 < dst.len() {
        dst[pos] = 204u8
        dst[p1] = v as u8
        return (pos + 2usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if v <= 65535u64 {
      let p1: usize = pos + 1usize
      let p2: usize = pos + 2usize
      if pos + 3usize <= dcap && pos < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[pos] = 205u8
        dst[p1] = ((v >> 8u64) & 255u64) as u8
        dst[p2] = (v & 255u64) as u8
        return (pos + 3usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if v <= 4294967295u64 {
      if pos + 5usize <= dcap && pos < dst.len() {
        dst[pos] = 206u8
        wr_u32_be(dst, pos + 1usize, v as u32)
        return (pos + 5usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if pos + 9usize <= dcap && pos < dst.len() {
      dst[pos] = 207u8
      wr_u64_be(dst, pos + 1usize, v)
      return (pos + 9usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if k == K_NINT {
    let arg: u64 = uval[idx]
    if arg <= 31u64 {
      if pos + 1usize <= dcap && pos < dst.len() {
        dst[pos] = (255u64 - arg) as u8
        return (pos + 1usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if arg <= 127u64 {
      let p1: usize = pos + 1usize
      if pos + 2usize <= dcap && pos < dst.len() && p1 < dst.len() {
        dst[pos] = 208u8
        dst[p1] = (255u64 - arg) as u8
        return (pos + 2usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if arg <= 32767u64 {
      let p1: usize = pos + 1usize
      let p2: usize = pos + 2usize
      if pos + 3usize <= dcap && pos < dst.len() && p1 < dst.len() && p2 < dst.len() {
        let v: u64 = 65535u64 - arg
        dst[pos] = 209u8
        dst[p1] = ((v >> 8u64) & 255u64) as u8
        dst[p2] = (v & 255u64) as u8
        return (pos + 3usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if arg <= 2147483647u64 {
      if pos + 5usize <= dcap && pos < dst.len() {
        let v: u64 = 4294967295u64 - arg
        dst[pos] = 210u8
        wr_u32_be(dst, pos + 1usize, v as u32)
        return (pos + 5usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if arg <= 9223372036854775807u64 {
      if pos + 9usize <= dcap && pos < dst.len() {
        let v: u64 = 18446744073709551615u64 - arg
        dst[pos] = 211u8
        wr_u64_be(dst, pos + 1usize, v)
        return (pos + 9usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    // Outside signed int64 range (-2^64..-2^63-1): fail closed
    return ERR_BAD_MSGPACK as i64
  }
  if k == K_SIMPLE {
    if pos + 1usize <= dcap && pos < dst.len() {
      let sv: u64 = uval[idx]
      if sv == 20u64 { dst[pos] = 194u8; return (pos + 1usize) as i64 }
      if sv == 21u64 { dst[pos] = 195u8; return (pos + 1usize) as i64 }
      dst[pos] = 192u8
      return (pos + 1usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if k == K_FLOAT {
    let bits: u64 = uval[idx]
    if f64_bits_fits_f32(bits) {
      if pos + 5usize <= dcap && pos < dst.len() {
        let f32v: f32 = (bitcast_u64_f64(bits)) as f32
        let b32: u32 = bitcast_f32_u32(f32v)
        dst[pos] = 202u8
        wr_u32_be(dst, pos + 1usize, b32)
        return (pos + 5usize) as i64
      }
      return ERR_CAPACITY as i64
    }
    if pos + 9usize <= dcap && pos < dst.len() {
      dst[pos] = 203u8
      wr_u64_be(dst, pos + 1usize, bits)
      return (pos + 9usize) as i64
    }
    return ERR_CAPACITY as i64
  }
  if k == K_TSTR {
    let off: usize = na[idx]
    let len: usize = nb[idx]
    let mut p: usize = pos
    if len <= 31usize {
      if p + 1usize + len <= dcap && p < dst.len() {
        dst[p] = 160u8 | (len as u8)
        p = p + 1usize
      } else { return ERR_CAPACITY as i64 }
    } else if len <= 255usize {
      let p1: usize = p + 1usize
      if p + 2usize + len <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 217u8
        dst[p1] = len as u8
        p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len <= 65535usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      if p + 3usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[p] = 218u8
        dst[p1] = ((len >> 8usize) & 255usize) as u8
        dst[p2] = (len & 255usize) as u8
        p = p + 3usize
      } else { return ERR_CAPACITY as i64 }
    } else {
      if p + 5usize + len <= dcap && p < dst.len() {
        dst[p] = 219u8
        wr_u32_be(dst, p + 1usize, len as u32)
        p = p + 5usize
      } else { return ERR_CAPACITY as i64 }
    }
    if off + len > pool.len() { return ERR_CAPACITY as i64 }
    copy_fast(dst, p, pool, off, len)
    return (p + len) as i64
  }
  if k == K_BSTR {
    let off: usize = na[idx]
    let len: usize = nb[idx]
    let mut p: usize = pos
    if len <= 255usize {
      let p1: usize = p + 1usize
      if p + 2usize + len <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 196u8
        dst[p1] = len as u8
        p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len <= 65535usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      if p + 3usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[p] = 197u8
        dst[p1] = ((len >> 8usize) & 255usize) as u8
        dst[p2] = (len & 255usize) as u8
        p = p + 3usize
      } else { return ERR_CAPACITY as i64 }
    } else {
      if p + 5usize + len <= dcap && p < dst.len() {
        dst[p] = 198u8
        wr_u32_be(dst, p + 1usize, len as u32)
        p = p + 5usize
      } else { return ERR_CAPACITY as i64 }
    }
    if off + len > pool.len() { return ERR_CAPACITY as i64 }
    copy_fast(dst, p, pool, off, len)
    return (p + len) as i64
  }
  if k == K_EXT {
    let etype: u8 = (uval[idx] & 255u64) as u8
    let off: usize = na[idx]
    let len: usize = nb[idx]
    let mut p: usize = pos
    if len == 1usize {
      let p1: usize = p + 1usize
      if p + 3usize <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 212u8; dst[p1] = etype; p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len == 2usize {
      let p1: usize = p + 1usize
      if p + 4usize <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 213u8; dst[p1] = etype; p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len == 4usize {
      let p1: usize = p + 1usize
      if p + 6usize <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 214u8; dst[p1] = etype; p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len == 8usize {
      let p1: usize = p + 1usize
      if p + 10usize <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 215u8; dst[p1] = etype; p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len == 16usize {
      let p1: usize = p + 1usize
      if p + 18usize <= dcap && p < dst.len() && p1 < dst.len() {
        dst[p] = 216u8; dst[p1] = etype; p = p + 2usize
      } else { return ERR_CAPACITY as i64 }
    } else if len <= 255usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      if p + 3usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[p] = 199u8; dst[p1] = len as u8; dst[p2] = etype; p = p + 3usize
      } else { return ERR_CAPACITY as i64 }
    } else if len <= 65535usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      if p + 4usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() && p3 < dst.len() {
        dst[p] = 200u8
        dst[p1] = ((len >> 8usize) & 255usize) as u8
        dst[p2] = (len & 255usize) as u8
        dst[p3] = etype
        p = p + 4usize
      } else { return ERR_CAPACITY as i64 }
    } else {
      let p5: usize = p + 5usize
      if p + 6usize + len <= dcap && p < dst.len() && p5 < dst.len() {
        dst[p] = 201u8
        wr_u32_be(dst, p + 1usize, len as u32)
        dst[p5] = etype
        p = p + 6usize
      } else { return ERR_CAPACITY as i64 }
    }
    if off + len > pool.len() { return ERR_CAPACITY as i64 }
    copy_fast(dst, p, pool, off, len)
    return (p + len) as i64
  }
  if k == K_TAG {
    let tv: u64 = uval[idx]
    let cid: usize = na[idx]
    if tv >= 4096u64 && tv <= 4351u64 && kind[cid] == K_BSTR {
      // Unwrap MessagePack ext tag back to native MessagePack ext
      let etype: u8 = (tv - 4096u64) as u8
      let off: usize = na[cid]
      let len: usize = nb[cid]
      let mut p: usize = pos
      if len == 1usize {
        let p1: usize = p + 1usize
        if p + 3usize <= dcap && p < dst.len() && p1 < dst.len() {
          dst[p] = 212u8; dst[p1] = etype; p = p + 2usize
        } else { return ERR_CAPACITY as i64 }
      } else if len == 2usize {
        let p1: usize = p + 1usize
        if p + 4usize <= dcap && p < dst.len() && p1 < dst.len() {
          dst[p] = 213u8; dst[p1] = etype; p = p + 2usize
        } else { return ERR_CAPACITY as i64 }
      } else if len == 4usize {
        let p1: usize = p + 1usize
        if p + 6usize <= dcap && p < dst.len() && p1 < dst.len() {
          dst[p] = 214u8; dst[p1] = etype; p = p + 2usize
        } else { return ERR_CAPACITY as i64 }
      } else if len == 8usize {
        let p1: usize = p + 1usize
        if p + 10usize <= dcap && p < dst.len() && p1 < dst.len() {
          dst[p] = 215u8; dst[p1] = etype; p = p + 2usize
        } else { return ERR_CAPACITY as i64 }
      } else if len == 16usize {
        let p1: usize = p + 1usize
        if p + 18usize <= dcap && p < dst.len() && p1 < dst.len() {
          dst[p] = 216u8; dst[p1] = etype; p = p + 2usize
        } else { return ERR_CAPACITY as i64 }
      } else if len <= 255usize {
        let p1: usize = p + 1usize
        let p2: usize = p + 2usize
        if p + 3usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
          dst[p] = 199u8; dst[p1] = len as u8; dst[p2] = etype; p = p + 3usize
        } else { return ERR_CAPACITY as i64 }
      } else {
        let p1: usize = p + 1usize
        let p2: usize = p + 2usize
        let p3: usize = p + 3usize
        if p + 4usize + len <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() && p3 < dst.len() {
          dst[p] = 200u8
          dst[p1] = ((len >> 8usize) & 255usize) as u8
          dst[p2] = (len & 255usize) as u8
          dst[p3] = etype
          p = p + 4usize
        } else { return ERR_CAPACITY as i64 }
      }
      if off + len > pool.len() { return ERR_CAPACITY as i64 }
      copy_fast(dst, p, pool, off, len)
      return (p + len) as i64
    }
    return msgpack_encode_node(cid, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, pos)
  }
  if k == K_ARRAY {
    let cnt: usize = nb[idx]
    let mut p: usize = pos
    if cnt <= 15usize {
      if p + 1usize <= dcap && p < dst.len() {
        dst[p] = 144u8 | (cnt as u8)
        p = p + 1usize
      } else { return ERR_CAPACITY as i64 }
    } else if cnt <= 65535usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      if p + 3usize <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[p] = 220u8
        dst[p1] = ((cnt >> 8usize) & 255usize) as u8
        dst[p2] = (cnt & 255usize) as u8
        p = p + 3usize
      } else { return ERR_CAPACITY as i64 }
    } else {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      let p4: usize = p + 4usize
      if p + 5usize <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() && p3 < dst.len() && p4 < dst.len() {
        dst[p] = 221u8
        dst[p1] = ((cnt >> 24usize) & 255usize) as u8
        dst[p2] = ((cnt >> 16usize) & 255usize) as u8
        dst[p3] = ((cnt >> 8usize) & 255usize) as u8
        dst[p4] = (cnt & 255usize) as u8
        p = p + 5usize
      } else { return ERR_CAPACITY as i64 }
    }
    let mut c: usize = na[idx]
    while c != NONE_IDX {
      let ck: u8 = kind[c]
      let mut pn: i64 = 0i64
      if ck == K_UINT {
        let v: u64 = uval[c]
        if v <= 127u64 {
          if p + 1usize <= dcap && p < dst.len() {
            dst[p] = v as u8
            pn = (p + 1usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else if v <= 4294967295u64 && v > 65535u64 {
          if p + 5usize <= dcap && p < dst.len() {
            dst[p] = 206u8
            wr_u32_be(dst, p + 1usize, v as u32)
            pn = (p + 5usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else if ck == K_NINT {
        let arg: u64 = uval[c]
        if arg <= 31u64 {
          if p + 1usize <= dcap && p < dst.len() {
            dst[p] = (255u64 - arg) as u8
            pn = (p + 1usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else if ck == K_SIMPLE {
        if p + 1usize <= dcap && p < dst.len() {
          let sv: u64 = uval[c]
          dst[p] = if sv == 20u64 { 194u8 } else if sv == 21u64 { 195u8 } else { 192u8 }
          pn = (p + 1usize) as i64
        } else { return ERR_CAPACITY as i64 }
      } else if ck == K_TSTR {
        let off: usize = na[c]
        let len: usize = nb[c]
        if len <= 31usize && p + 1usize + len <= dcap && p < dst.len() && off + len <= pool.len() {
          dst[p] = 160u8 | (len as u8)
          let q: usize = p + 1usize
          for i in 0usize..len { dst[q + i] = pool[off + i] }
          pn = (q + len) as i64
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else {
        pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
      }
      if pn < 0i64 { return pn }
      p = pn as usize
      c = nsib[c]
    }
    return p as i64
  }
  if k == K_MAP {
    let cnt: usize = nb[idx]
    let mut p: usize = pos
    if cnt <= 15usize {
      if p + 1usize <= dcap && p < dst.len() {
        dst[p] = 128u8 | (cnt as u8)
        p = p + 1usize
      } else { return ERR_CAPACITY as i64 }
    } else if cnt <= 65535usize {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      if p + 3usize <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() {
        dst[p] = 222u8
        dst[p1] = ((cnt >> 8usize) & 255usize) as u8
        dst[p2] = (cnt & 255usize) as u8
        p = p + 3usize
      } else { return ERR_CAPACITY as i64 }
    } else {
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      let p4: usize = p + 4usize
      if p + 5usize <= dcap && p < dst.len() && p1 < dst.len() && p2 < dst.len() && p3 < dst.len() && p4 < dst.len() {
        dst[p] = 223u8
        dst[p1] = ((cnt >> 24usize) & 255usize) as u8
        dst[p2] = ((cnt >> 16usize) & 255usize) as u8
        dst[p3] = ((cnt >> 8usize) & 255usize) as u8
        dst[p4] = (cnt & 255usize) as u8
        p = p + 5usize
      } else { return ERR_CAPACITY as i64 }
    }
    let mut c: usize = na[idx]
    while c != NONE_IDX {
      let ck: u8 = kind[c]
      let mut pn: i64 = 0i64
      if ck == K_UINT {
        let v: u64 = uval[c]
        if v <= 127u64 {
          if p + 1usize <= dcap && p < dst.len() {
            dst[p] = v as u8
            pn = (p + 1usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else if v <= 4294967295u64 && v > 65535u64 {
          if p + 5usize <= dcap && p < dst.len() {
            dst[p] = 206u8
            wr_u32_be(dst, p + 1usize, v as u32)
            pn = (p + 5usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else if ck == K_NINT {
        let arg: u64 = uval[c]
        if arg <= 31u64 {
          if p + 1usize <= dcap && p < dst.len() {
            dst[p] = (255u64 - arg) as u8
            pn = (p + 1usize) as i64
          } else { return ERR_CAPACITY as i64 }
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else if ck == K_SIMPLE {
        if p + 1usize <= dcap && p < dst.len() {
          let sv: u64 = uval[c]
          dst[p] = if sv == 20u64 { 194u8 } else if sv == 21u64 { 195u8 } else { 192u8 }
          pn = (p + 1usize) as i64
        } else { return ERR_CAPACITY as i64 }
      } else if ck == K_TSTR {
        let off: usize = na[c]
        let len: usize = nb[c]
        if len <= 31usize && p + 1usize + len <= dcap && p < dst.len() && off + len <= pool.len() {
          dst[p] = 160u8 | (len as u8)
          let q: usize = p + 1usize
          for i in 0usize..len { dst[q + i] = pool[off + i] }
          pn = (q + len) as i64
        } else {
          pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
        }
      } else {
        pn = msgpack_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p)
      }
      if pn < 0i64 { return pn }
      p = pn as usize
      c = nsib[c]
    }
    return p as i64
  }
  ERR_CAPACITY as i64
}

// ============================================================================
// 8. Strict RFC 8259 JSON Parser & Canonical JSON Emitter
// ============================================================================

fn emit_byte(dst: &mut [u8], dcap: usize, pos: usize, b: u8) -> i64 {
  if pos >= dcap { return ERR_CAPACITY as i64 }
  dst[pos] = b
  (pos + 1usize) as i64
}

fn emit_lit(dst: &mut [u8], dcap: usize, pos: usize, s: str) -> i64 {
  let n: usize = s.len()
  if pos + n > dcap { return ERR_CAPACITY as i64 }
  for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
  (pos + n) as i64
}

fn emit_u64_json(dst: &mut [u8], dcap: usize, pos: usize, v: u64) -> i64 {
  if pos + 24usize > dcap { return ERR_CAPACITY as i64 }
  let n: usize = write_u64_dec(dst, pos, v)
  (pos + n) as i64
}

fn emit_nint_json(dst: &mut [u8], dcap: usize, pos: usize, arg: u64) -> i64 {
  if arg == 18446744073709551615u64 {
    return emit_lit(dst, dcap, pos, "-18446744073709551616")
  }
  let p1: i64 = emit_byte(dst, dcap, pos, 45u8)
  if p1 < 0i64 { return p1 }
  emit_u64_json(dst, dcap, p1 as usize, arg + 1u64)
}

fn emit_json_escaped_str(dst: &mut [u8], dcap: usize, pos: usize, src: &[u8], off: usize, len: usize) -> i64 {
  let mut p: i64 = emit_byte(dst, dcap, pos, 34u8)
  if p < 0i64 { return p }
  if off + len > src.len() { return ERR_CAPACITY as i64 }
  for i in 0usize..len {
    let c: u8 = src[off + i]
    if c == 34u8 {
      p = emit_lit(dst, dcap, p as usize, "\\\"")
    } else if c == 92u8 {
      p = emit_lit(dst, dcap, p as usize, "\\\\")
    } else if c == 8u8 {
      p = emit_lit(dst, dcap, p as usize, "\\b")
    } else if c == 12u8 {
      p = emit_lit(dst, dcap, p as usize, "\\f")
    } else if c == 10u8 {
      p = emit_lit(dst, dcap, p as usize, "\\n")
    } else if c == 13u8 {
      p = emit_lit(dst, dcap, p as usize, "\\r")
    } else if c == 9u8 {
      p = emit_lit(dst, dcap, p as usize, "\\t")
    } else if c < 32u8 {
      let pu: usize = p as usize
      let pu1: usize = pu + 1usize
      let pu2: usize = pu + 2usize
      let pu3: usize = pu + 3usize
      let pu4: usize = pu + 4usize
      let pu5: usize = pu + 5usize
      if pu + 6usize <= dcap && pu < dst.len() && pu1 < dst.len() && pu2 < dst.len() && pu3 < dst.len() && pu4 < dst.len() && pu5 < dst.len() {
        dst[pu] = 92u8; dst[pu1] = 117u8; dst[pu2] = 48u8; dst[pu3] = 48u8
        let hi: u32 = ((c as u32) >> 4u32) & 15u32
        let lo: u32 = (c as u32) & 15u32
        dst[pu4] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
        dst[pu5] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
        p = (pu + 6usize) as i64
      } else {
        return ERR_CAPACITY as i64
      }
    } else {
      p = emit_byte(dst, dcap, p as usize, c)
    }
    if p < 0i64 { return p }
  }
  emit_byte(dst, dcap, p as usize, 34u8)
}

fn emit_b64url_json(dst: &mut [u8], dcap: usize, pos: usize, src: &[u8], off: usize, len: usize) -> i64 {
  let mut p: i64 = emit_byte(dst, dcap, pos, 34u8)
  if p < 0i64 { return p }
  if off + len > src.len() { return ERR_CAPACITY as i64 }
  let mut i: usize = 0usize
  while i < len {
    let si0: usize = off + i
    let b0: u32 = src[si0] as u32
    let rem: usize = len - i
    let pu: usize = p as usize
    if rem >= 3usize {
      let si1: usize = si0 + 1usize
      let si2: usize = si0 + 2usize
      let pu1: usize = pu + 1usize
      let pu2: usize = pu + 2usize
      let pu3: usize = pu + 3usize
      if pu + 4usize <= dcap && si1 < src.len() && si2 < src.len() && pu < dst.len() && pu1 < dst.len() && pu2 < dst.len() && pu3 < dst.len() {
        let b1: u32 = src[si1] as u32
        let b2: u32 = src[si2] as u32
        let triple: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
        dst[pu] = b64url_char(((triple >> 18u32) & 63u32) as u8)
        dst[pu1] = b64url_char(((triple >> 12u32) & 63u32) as u8)
        dst[pu2] = b64url_char(((triple >> 6u32) & 63u32) as u8)
        dst[pu3] = b64url_char((triple & 63u32) as u8)
        p = (pu + 4usize) as i64
        i = i + 3usize
      } else {
        return ERR_CAPACITY as i64
      }
    } else if rem == 2usize {
      let si1: usize = si0 + 1usize
      let pu1: usize = pu + 1usize
      let pu2: usize = pu + 2usize
      if pu + 3usize <= dcap && si1 < src.len() && pu < dst.len() && pu1 < dst.len() && pu2 < dst.len() {
        let b1: u32 = src[si1] as u32
        let triple: u32 = (b0 << 16u32) | (b1 << 8u32)
        dst[pu] = b64url_char(((triple >> 18u32) & 63u32) as u8)
        dst[pu1] = b64url_char(((triple >> 12u32) & 63u32) as u8)
        dst[pu2] = b64url_char(((triple >> 6u32) & 63u32) as u8)
        p = (pu + 3usize) as i64
        i = i + 2usize
      } else {
        return ERR_CAPACITY as i64
      }
    } else {
      let pu1: usize = pu + 1usize
      if pu + 2usize <= dcap && pu < dst.len() && pu1 < dst.len() {
        let triple: u32 = b0 << 16u32
        dst[pu] = b64url_char(((triple >> 18u32) & 63u32) as u8)
        dst[pu1] = b64url_char(((triple >> 12u32) & 63u32) as u8)
        p = (pu + 2usize) as i64
        i = i + 1usize
      } else {
        return ERR_CAPACITY as i64
      }
    }
  }
  emit_byte(dst, dcap, p as usize, 34u8)
}

fn emit_f64_json(dst: &mut [u8], dcap: usize, pos: usize, bits: u64) -> i64 {
  if f64_is_nan(bits) || f64_is_inf(bits) {
    return emit_lit(dst, dcap, pos, "null")
  }
  let neg: bool = ((bits >> 63u64) & 1u64) != 0u64
  let abs_bits: u64 = bits & 9223372036854775807u64
  if abs_bits == 0u64 {
    if neg { return emit_lit(dst, dcap, pos, "-0.0") }
    return emit_lit(dst, dcap, pos, "0.0")
  }
  let mut p: i64 = pos as i64
  if neg {
    p = emit_byte(dst, dcap, p as usize, 45u8)
    if p < 0i64 { return p }
  }
  let x: f64 = bitcast_u64_f64(abs_bits)
  // Integer-valued float in [1, 1e15)
  if x >= 1.0 && x < 1000000000000000.0 {
    let fl: f64 = floor(x)
    if x == fl {
      p = emit_u64_json(dst, dcap, p as usize, fl as u64)
      if p < 0i64 { return p }
      return emit_lit(dst, dcap, p as usize, ".0")
    }
  }
  // Fixed decimal for [1e-4, 1e12) with 9 fractional digits, trimming trailing zeros
  if x >= 0.0001 && x < 1000000000000.0 {
    let whole_f: f64 = floor(x)
    let mut whole: u64 = whole_f as u64
    let frac_f: f64 = (x - whole_f) * 1000000000.0 + 0.5
    let mut frac: u64 = floor(frac_f) as u64
    if frac >= 1000000000u64 {
      whole = whole + 1u64
      frac = frac - 1000000000u64
    }
    p = emit_u64_json(dst, dcap, p as usize, whole)
    if p < 0i64 { return p }
    p = emit_byte(dst, dcap, p as usize, 46u8)
    if p < 0i64 { return p }
    if frac == 0u64 {
      return emit_byte(dst, dcap, p as usize, 48u8)
    }
    region fr {
      let mut dig = alloc<u8>(9usize) in fr
      let mut tmp: u64 = frac
      for i in 0usize..9usize {
        dig[8usize - i] = (48u64 + (tmp % 10u64)) as u8
        tmp = tmp / 10u64
      }
      let mut last: usize = 9usize
      while last > 1usize && dig[last - 1usize] == 48u8 {
        last = last - 1usize
      }
      let pu: usize = p as usize
      if pu + last > dcap { return ERR_CAPACITY as i64 }
      for i in 0usize..last { dst[pu + i] = dig[i] }
      return (pu + last) as i64
    }
  }
  // Scientific notation: normalize to [1.0, 10.0)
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
  let mut scaled: u64 = floor(m * 1000000000.0 + 0.5) as u64
  if scaled >= 10000000000u64 {
    scaled = scaled / 10u64
    exp10 = exp10 + 1i32
  }
  let lead: u64 = scaled / 1000000000u64
  let rem: u64 = scaled % 1000000000u64
  p = emit_byte(dst, dcap, p as usize, (48u64 + lead) as u8)
  if p < 0i64 { return p }
  p = emit_byte(dst, dcap, p as usize, 46u8)
  if p < 0i64 { return p }
  if rem == 0u64 {
    p = emit_byte(dst, dcap, p as usize, 48u8)
  } else {
    region sr {
      let mut dig = alloc<u8>(9usize) in sr
      let mut tmp: u64 = rem
      for i in 0usize..9usize {
        dig[8usize - i] = (48u64 + (tmp % 10u64)) as u8
        tmp = tmp / 10u64
      }
      let mut last: usize = 9usize
      while last > 1usize && dig[last - 1usize] == 48u8 {
        last = last - 1usize
      }
      let pu: usize = p as usize
      if pu + last > dcap { return ERR_CAPACITY as i64 }
      for i in 0usize..last { dst[pu + i] = dig[i] }
      p = (pu + last) as i64
    }
  }
  if p < 0i64 { return p }
  p = emit_byte(dst, dcap, p as usize, 101u8) // 'e'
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

fn json_encode_key(
  idx: usize,
  kind: &[u8],
  uval: &[u64],
  na: &[usize],
  nb: &[usize],
  pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize
) -> i64 {
  let k: u8 = kind[idx]
  if k == K_TSTR {
    return emit_json_escaped_str(dst, dcap, pos, pool, na[idx], nb[idx])
  }
  if k == K_UINT {
    let p1: i64 = emit_byte(dst, dcap, pos, 34u8)
    if p1 < 0i64 { return p1 }
    let p2: i64 = emit_u64_json(dst, dcap, p1 as usize, uval[idx])
    if p2 < 0i64 { return p2 }
    return emit_byte(dst, dcap, p2 as usize, 34u8)
  }
  if k == K_NINT {
    let p1: i64 = emit_byte(dst, dcap, pos, 34u8)
    if p1 < 0i64 { return p1 }
    let p2: i64 = emit_nint_json(dst, dcap, p1 as usize, uval[idx])
    if p2 < 0i64 { return p2 }
    return emit_byte(dst, dcap, p2 as usize, 34u8)
  }
  if k == K_BSTR {
    return emit_b64url_json(dst, dcap, pos, pool, na[idx], nb[idx])
  }
  if k == K_SIMPLE {
    if uval[idx] == 21u64 { return emit_lit(dst, dcap, pos, "\"true\"") }
    if uval[idx] == 20u64 { return emit_lit(dst, dcap, pos, "\"false\"") }
    return emit_lit(dst, dcap, pos, "\"null\"")
  }
  emit_lit(dst, dcap, pos, "\"?\"")
}

fn json_encode_node(
  idx: usize,
  depth: usize,
  kind: &[u8],
  uval: &[u64],
  na: &[usize],
  nb: &[usize],
  nsib: &[usize],
  pool: &[u8],
  dst: &mut [u8],
  dcap: usize,
  pos: usize
) -> i64 {
  if depth > MAX_DEPTH { return ERR_DEPTH as i64 }
  let k: u8 = kind[idx]
  if k == K_UINT { return emit_u64_json(dst, dcap, pos, uval[idx]) }
  if k == K_NINT { return emit_nint_json(dst, dcap, pos, uval[idx]) }
  if k == K_TSTR { return emit_json_escaped_str(dst, dcap, pos, pool, na[idx], nb[idx]) }
  if k == K_BSTR || k == K_EXT { return emit_b64url_json(dst, dcap, pos, pool, na[idx], nb[idx]) }
  if k == K_FLOAT { return emit_f64_json(dst, dcap, pos, uval[idx]) }
  if k == K_SIMPLE {
    let sv: u64 = uval[idx]
    if sv == 20u64 { return emit_lit(dst, dcap, pos, "false") }
    if sv == 21u64 { return emit_lit(dst, dcap, pos, "true") }
    return emit_lit(dst, dcap, pos, "null")
  }
  if k == K_TAG {
    return json_encode_node(na[idx], depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, pos)
  }
  if k == K_ARRAY {
    let mut p: i64 = emit_byte(dst, dcap, pos, 91u8) // '['
    if p < 0i64 { return p }
    let mut c: usize = na[idx]
    let mut first: bool = true
    while c != NONE_IDX {
      if !first {
        p = emit_byte(dst, dcap, p as usize, 44u8)
        if p < 0i64 { return p }
      }
      first = false
      p = json_encode_node(c, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p as usize)
      if p < 0i64 { return p }
      c = nsib[c]
    }
    return emit_byte(dst, dcap, p as usize, 93u8) // ']'
  }
  if k == K_MAP {
    let mut p: i64 = emit_byte(dst, dcap, pos, 123u8) // '{'
    if p < 0i64 { return p }
    let mut c: usize = na[idx]
    let mut first: bool = true
    while c != NONE_IDX {
      let kn: usize = c
      let vn: usize = nsib[kn]
      if vn == NONE_IDX { return ERR_CAPACITY as i64 }
      c = nsib[vn]
      if !first {
        p = emit_byte(dst, dcap, p as usize, 44u8)
        if p < 0i64 { return p }
      }
      first = false
      p = json_encode_key(kn, kind, uval, na, nb, pool, dst, dcap, p as usize)
      if p < 0i64 { return p }
      p = emit_byte(dst, dcap, p as usize, 58u8) // ':'
      if p < 0i64 { return p }
      p = json_encode_node(vn, depth + 1usize, kind, uval, na, nb, nsib, pool, dst, dcap, p as usize)
      if p < 0i64 { return p }
    }
    return emit_byte(dst, dcap, p as usize, 125u8) // '}'
  }
  ERR_CAPACITY as i64
}

// Strict RFC 8259 JSON Parser
fn json_skip_ws(src: &[u8], slen: usize, state: &mut [usize]) -> ()
  requires state.len() >= 3usize
{
  let sl: usize = if slen < src.len() { slen } else { src.len() }
  let mut p: usize = state[2usize]
  while p < sl {
    let c: u8 = src[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p = p + 1usize
    } else {
      break
    }
  }
  state[2usize] = p
}

fn json_append_utf8_cp(pool: &mut [u8], state: &mut [usize], cp: u32) -> i32
  requires state.len() >= 3usize
{
  let p0: usize = state[1usize]
  if cp <= 127u32 {
    if p0 < pool.len() {
      pool[p0] = cp as u8
      state[1usize] = p0 + 1usize
      return CBOR_OK
    }
    return ERR_CAPACITY
  }
  if cp <= 2047u32 {
    let p1: usize = p0 + 1usize
    if p0 < pool.len() && p1 < pool.len() {
      pool[p0] = (192u32 | (cp >> 6u32)) as u8
      pool[p1] = (128u32 | (cp & 63u32)) as u8
      state[1usize] = p0 + 2usize
      return CBOR_OK
    }
    return ERR_CAPACITY
  }
  if cp <= 65535u32 {
    let p1: usize = p0 + 1usize
    let p2: usize = p0 + 2usize
    if p0 < pool.len() && p1 < pool.len() && p2 < pool.len() {
      pool[p0] = (224u32 | (cp >> 12u32)) as u8
      pool[p1] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
      pool[p2] = (128u32 | (cp & 63u32)) as u8
      state[1usize] = p0 + 3usize
      return CBOR_OK
    }
    return ERR_CAPACITY
  }
  if cp <= 1114111u32 {
    let p1: usize = p0 + 1usize
    let p2: usize = p0 + 2usize
    let p3: usize = p0 + 3usize
    if p0 < pool.len() && p1 < pool.len() && p2 < pool.len() && p3 < pool.len() {
      pool[p0] = (240u32 | (cp >> 18u32)) as u8
      pool[p1] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
      pool[p2] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
      pool[p3] = (128u32 | (cp & 63u32)) as u8
      state[1usize] = p0 + 4usize
      return CBOR_OK
    }
    return ERR_CAPACITY
  }
  ERR_BAD_UTF8
}

fn json_parse_hex4(src: &[u8], slen: usize, pos: usize) -> i32 {
  if pos + 4usize > slen { return -1i32 }
  let mut v: i32 = 0i32
  for i in 0usize..4usize {
    let h: i32 = hex_nibble(src[pos + i])
    if h < 0i32 { return -1i32 }
    v = (v << 4i32) | h
  }
  v
}

fn json_parse_string(
  src: &[u8],
  slen: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  let mut p: usize = state[2usize]
  if p >= slen || src[p] != 34u8 { return ERR_BAD_JSON }
  p = p + 1usize
  let p_start: usize = state[1usize]
  while p < slen {
    let c: u8 = src[p]
    if c == 34u8 {
      let plen: usize = state[1usize] - p_start
      if !is_valid_utf8(pool, p_start, plen) { return ERR_BAD_UTF8 }
      state[2usize] = p + 1usize
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_TSTR, 0u64, p_start, plen)
    }
    if c < 32u8 { return ERR_BAD_JSON }
    if c == 92u8 {
      p = p + 1usize
      if p >= slen { return ERR_BAD_JSON }
      let e: u8 = src[p]
      p = p + 1usize
      let mut out_b: u8 = 0u8
      let mut is_single: bool = true
      if e == 34u8 { out_b = 34u8 }
      else if e == 92u8 { out_b = 92u8 }
      else if e == 47u8 { out_b = 47u8 }
      else if e == 98u8 { out_b = 8u8 }
      else if e == 102u8 { out_b = 12u8 }
      else if e == 110u8 { out_b = 10u8 }
      else if e == 114u8 { out_b = 13u8 }
      else if e == 116u8 { out_b = 9u8 }
      else if e == 117u8 {
        is_single = false
        let h1: i32 = json_parse_hex4(src, slen, p)
        if h1 < 0i32 { return ERR_BAD_JSON }
        p = p + 4usize
        let mut cp: u32 = h1 as u32
        if cp >= 55296u32 && cp <= 56319u32 {
          // High surrogate: must be followed by \uDC00..\uDFFF
          if p + 6usize > slen || src[p] != 92u8 || src[p + 1usize] != 117u8 {
            return ERR_BAD_UTF8
          }
          let h2: i32 = json_parse_hex4(src, slen, p + 2usize)
          if h2 < 56320i32 || h2 > 57343i32 { return ERR_BAD_UTF8 }
          p = p + 6usize
          cp = 65536u32 + (((cp - 55296u32) << 10u32) | ((h2 as u32) - 56320u32))
        } else if cp >= 56320u32 && cp <= 57343u32 {
          return ERR_BAD_UTF8
        }
        let rc: i32 = json_append_utf8_cp(pool, state, cp)
        if rc != CBOR_OK { return rc }
      } else {
        return ERR_BAD_JSON
      }
      if is_single {
        let cur_p: usize = state[1usize]
        if cur_p >= pool.len() { return ERR_CAPACITY }
        pool[cur_p] = out_b
        state[1usize] = cur_p + 1usize
      }
    } else {
      let cur_p: usize = state[1usize]
      if cur_p >= pool.len() { return ERR_CAPACITY }
      pool[cur_p] = c
      state[1usize] = cur_p + 1usize
      p = p + 1usize
    }
  }
  ERR_EOF
}

fn json_parse_number(
  src: &[u8],
  slen: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  let mut p: usize = state[2usize]
  let mut neg: bool = false
  if p < slen && p < src.len() && src[p] == 45u8 {
    neg = true
    p = p + 1usize
  }
  if p >= slen || p >= src.len() { return ERR_BAD_JSON }
  let d_start: usize = p
  if src[p] == 48u8 {
    p = p + 1usize
    if p < slen && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 { return ERR_BAD_JSON } // leading zero forbidden
  } else if src[p] >= 49u8 && src[p] <= 57u8 {
    while p < slen && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
  } else {
    return ERR_BAD_JSON
  }
  let int_end: usize = p
  let mut is_float: bool = false
  if p < slen && p < src.len() && src[p] == 46u8 {
    is_float = true
    p = p + 1usize
    if p >= slen || p >= src.len() || src[p] < 48u8 || src[p] > 57u8 { return ERR_BAD_JSON }
    while p < slen && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
  }
  if p < slen && p < src.len() && (src[p] == 101u8 || src[p] == 69u8) {
    is_float = true
    p = p + 1usize
    if p < slen && p < src.len() && (src[p] == 43u8 || src[p] == 45u8) { p = p + 1usize }
    if p >= slen || p >= src.len() || src[p] < 48u8 || src[p] > 57u8 { return ERR_BAD_JSON }
    while p < slen && p < src.len() && src[p] >= 48u8 && src[p] <= 57u8 { p = p + 1usize }
  }
  state[2usize] = p

  if !is_float {
    // Parse exact integer up to 2^64-1 (positive) or -2^64 (negative)
    let mut acc: u64 = 0u64
    let mut overflow: bool = false
    let mut is_min_nint: bool = false
    if int_end > src.len() { return ERR_BAD_JSON }
    for i in d_start..int_end {
      let d: u64 = (src[i] - 48u8) as u64
      if acc > 1844674407370955161u64 {
        overflow = true
      } else if acc == 1844674407370955161u64 {
        if d <= 5u64 {
          acc = acc * 10u64 + d
        } else if neg && d == 6u64 && i + 1usize == int_end {
          is_min_nint = true
        } else {
          overflow = true
        }
      } else {
        acc = acc * 10u64 + d
      }
    }
    if is_min_nint && !overflow {
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, 18446744073709551615u64, 0usize, 0usize)
    }
    if !overflow {
      if !neg {
        return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, acc, 0usize, 0usize)
      }
      if acc == 0u64 {
        return dom_alloc_node(kind, uval, na, nb, nsib, state, K_UINT, 0u64, 0usize, 0usize)
      }
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_NINT, acc - 1u64, 0usize, 0usize)
    }
  }

  // Parse as IEEE 754 f64
  let mut val: f64 = 0.0
  let mut q: usize = d_start
  while q < int_end && q < src.len() {
    val = val * 10.0 + ((src[q] - 48u8) as f64)
    q = q + 1usize
  }
  if q < p && q < src.len() && src[q] == 46u8 {
    q = q + 1usize
    let mut scale: f64 = 0.1
    while q < p && q < src.len() && src[q] >= 48u8 && src[q] <= 57u8 {
      val = val + ((src[q] - 48u8) as f64) * scale
      scale = scale * 0.1
      q = q + 1usize
    }
  }
  if q < p && q < src.len() && (src[q] == 101u8 || src[q] == 69u8) {
    q = q + 1usize
    let mut eneg: bool = false
    if q < p && q < src.len() && src[q] == 45u8 { eneg = true; q = q + 1usize }
    else if q < p && q < src.len() && src[q] == 43u8 { q = q + 1usize }
    let mut ev: i32 = 0i32
    while q < p && q < src.len() && src[q] >= 48u8 && src[q] <= 57u8 {
      if ev < 1000i32 { ev = ev * 10i32 + ((src[q] - 48u8) as i32) }
      q = q + 1usize
    }
    let mut rem_e: i32 = ev
    while rem_e >= 16i32 {
      val = if eneg { val / 1.0e16 } else { val * 1.0e16 }
      rem_e = rem_e - 16i32
    }
    while rem_e > 0i32 {
      val = if eneg { val / 10.0 } else { val * 10.0 }
      rem_e = rem_e - 1i32
    }
  }
  let mut bits: u64 = bitcast_f64_u64(val)
  if neg { bits = bits | (1u64 << 63u64) }
  dom_alloc_node(kind, uval, na, nb, nsib, state, K_FLOAT, bits, 8usize, 0usize)
}

fn json_parse_value(
  src: &[u8],
  slen: usize,
  depth: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  if depth > MAX_DEPTH { return ERR_DEPTH }
  json_skip_ws(src, slen, state)
  let p: usize = state[2usize]
  if p >= slen { return ERR_EOF }
  let c: u8 = src[p]
  if c == 34u8 {
    return json_parse_string(src, slen, kind, uval, na, nb, nsib, pool, state)
  }
  if c == 91u8 {
    state[2usize] = p + 1usize
    let arr_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_ARRAY, 0u64, NONE_IDX, 0usize)
    if arr_i < 0i32 { return arr_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    let mut cnt: usize = 0usize
    json_skip_ws(src, slen, state)
    if state[2usize] < slen && src[state[2usize]] == 93u8 {
      state[2usize] = state[2usize] + 1usize
      return arr_i
    }
    while true {
      let cid: i32 = json_parse_value(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      if cid < 0i32 { return cid }
      let cu: usize = cid as usize
      if first == NONE_IDX { first = cu } else { nsib[last] = cu }
      last = cu
      cnt = cnt + 1usize
      json_skip_ws(src, slen, state)
      let cp: usize = state[2usize]
      if cp >= slen { return ERR_EOF }
      if src[cp] == 93u8 {
        state[2usize] = cp + 1usize
        break
      }
      if src[cp] != 44u8 { return ERR_BAD_JSON }
      state[2usize] = cp + 1usize
    }
    na[arr_i as usize] = first
    nb[arr_i as usize] = cnt
    return arr_i
  }
  if c == 123u8 {
    state[2usize] = p + 1usize
    let map_i: i32 = dom_alloc_node(kind, uval, na, nb, nsib, state, K_MAP, 0u64, NONE_IDX, 0usize)
    if map_i < 0i32 { return map_i }
    let mut first: usize = NONE_IDX
    let mut last: usize = NONE_IDX
    let mut cnt: usize = 0usize
    json_skip_ws(src, slen, state)
    if state[2usize] < slen && src[state[2usize]] == 125u8 {
      state[2usize] = state[2usize] + 1usize
      return map_i
    }
    while true {
      json_skip_ws(src, slen, state)
      let kid: i32 = json_parse_string(src, slen, kind, uval, na, nb, nsib, pool, state)
      if kid < 0i32 { return kid }
      json_skip_ws(src, slen, state)
      let cp: usize = state[2usize]
      if cp >= slen || src[cp] != 58u8 { return ERR_BAD_JSON }
      state[2usize] = cp + 1usize
      let vid: i32 = json_parse_value(src, slen, depth + 1usize, kind, uval, na, nb, nsib, pool, state)
      if vid < 0i32 { return vid }
      let ku: usize = kid as usize
      let vu: usize = vid as usize
      if first == NONE_IDX { first = ku } else { nsib[last] = ku }
      nsib[ku] = vu
      last = vu
      cnt = cnt + 1usize
      json_skip_ws(src, slen, state)
      let cp2: usize = state[2usize]
      if cp2 >= slen { return ERR_EOF }
      if src[cp2] == 125u8 {
        state[2usize] = cp2 + 1usize
        break
      }
      if src[cp2] != 44u8 { return ERR_BAD_JSON }
      state[2usize] = cp2 + 1usize
    }
    na[map_i as usize] = first
    nb[map_i as usize] = cnt
    return map_i
  }
  if c == 116u8 { // true
    if p + 4usize <= slen && src[p + 1usize] == 114u8 && src[p + 2usize] == 117u8 && src[p + 3usize] == 101u8 {
      state[2usize] = p + 4usize
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 21u64, 0usize, 0usize)
    }
    return ERR_BAD_JSON
  }
  if c == 102u8 { // false
    if p + 5usize <= slen && src[p + 1usize] == 97u8 && src[p + 2usize] == 108u8 && src[p + 3usize] == 115u8 && src[p + 4usize] == 101u8 {
      state[2usize] = p + 5usize
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 20u64, 0usize, 0usize)
    }
    return ERR_BAD_JSON
  }
  if c == 110u8 { // null
    if p + 4usize <= slen && src[p + 1usize] == 117u8 && src[p + 2usize] == 108u8 && src[p + 3usize] == 108u8 {
      state[2usize] = p + 4usize
      return dom_alloc_node(kind, uval, na, nb, nsib, state, K_SIMPLE, 22u64, 0usize, 0usize)
    }
    return ERR_BAD_JSON
  }
  if c == 45u8 || (c >= 48u8 && c <= 57u8) {
    return json_parse_number(src, slen, kind, uval, na, nb, nsib, state)
  }
  ERR_BAD_JSON
}

fn json_decode(
  src: &[u8],
  slen: usize,
  kind: &mut [u8],
  uval: &mut [u64],
  na: &mut [usize],
  nb: &mut [usize],
  nsib: &mut [usize],
  pool: &mut [u8],
  state: &mut [usize]
) -> i32
  requires state.len() >= 3usize
{
  state[0usize] = 0usize
  state[1usize] = 0usize
  state[2usize] = 0usize
  let root: i32 = json_parse_value(src, slen, 0usize, kind, uval, na, nb, nsib, pool, state)
  if root < 0i32 { return root }
  json_skip_ws(src, slen, state)
  if state[2usize] != slen { return ERR_TRAILING }
  root
}

// ============================================================================
// 9. Realistic 8-Template RPC/Telemetry Benchmark Corpus & Matched-Core Runner
// ============================================================================

fn load_tpl(hex: str, corpus: &mut [u8], pos: usize, off_arr: &mut [usize], len_arr: &mut [usize], idx: usize) -> usize {
  let n: usize = hex.len()
  region lr {
    let mut b = alloc<u8>(n) in lr
    for i in 0usize..n { b[i] = str_byte(hex, i) }
    let mut tmp = alloc<u8>(256usize) in lr
    let dlen: i64 = decode_hex_bytes(b, n, tmp, 256usize)
    let dl: usize = if dlen < 0i64 { 0usize } else { dlen as usize }
    off_arr[idx] = pos
    len_arr[idx] = dl
    for i in 0usize..dl { corpus[pos + i] = tmp[i] }
    return pos + dl
  }
}

fn build_bench_corpus(corpus: &mut [u8], tpl_off: &mut [usize], tpl_len: &mut [usize], patch_off: &mut [usize]) -> ()
  requires tpl_off.len() >= 8usize && tpl_len.len() >= 8usize && patch_off.len() >= 8usize
{
  let mut p: usize = 0usize
  // T0: CBOR telemetry w/ f16/f32/f64 + tag 1
  p = load_tpl("a46269641a10000000627473c11a6553f100626f6bf5617684f93e00fa47c35000fb3ff199999999999af9c400", corpus, p, tpl_off, tpl_len, 0usize)
  patch_off[0usize] = 5usize
  // T1: CBOR WebAuthn/COSE negative-integer map keys (unsorted on wire -> canonical sort)
  p = load_tpl("a6010203262001214801020304050607082248090a0b0c0d0e0f10041a10000000", corpus, p, tpl_off, tpl_len, 1usize)
  patch_off[1usize] = 29usize
  // T2: CBOR RPC with UTF-8 multibyte + nested map + bstr
  p = load_tpl("a4637270636a6d657465722e70757368637365711a10000000646e6f64656b7ac3bc726963682de6b0b4646d657461a2617201616244deadbeef", corpus, p, tpl_off, tpl_len, 2usize)
  patch_off[2usize] = 21usize
  // T3: CBOR sensor array with negative ints + f16 subnormal + -0.0 + bool/null
  p = load_tpl("8a1a100000002038633903e7f90001f90000f98000f4f6626f6b", corpus, p, tpl_off, tpl_len, 3usize)
  patch_off[3usize] = 2usize
  // T4: CBOR self-described tag 55799 + non-shortest f64/f32 -> canonical f16
  p = load_tpl("d9d9f7a4637365711a100000006474656d70fb40368000000000006368756dfa4280000063657272f6", corpus, p, tpl_off, tpl_len, 4usize)
  patch_off[4usize] = 9usize
  // T5: CBOR indefinite-length streaming map + tstr + array + bstr
  p = load_tpl("bf637365711a10000000636d73677f6673747265616d63696e67ff637074739f010203ff637261775f42010243030405ffff", corpus, p, tpl_off, tpl_len, 5usize)
  patch_off[5usize] = 6usize
  // T6: MessagePack RPC request
  p = load_tpl("86a26964ce10000000a26f70a3707574a164fba178cb3ff4000000000000a162c404aabbccdda161930102c3", corpus, p, tpl_off, tpl_len, 6usize)
  patch_off[6usize] = 5usize
  // T7: MessagePack telemetry with fixext4 timestamp + int16 + UTF-8 + nested map
  let _p8: usize = load_tpl("85a3736571ce10000000a174d6ff6553f100a26474d1fe0ca175a56f6b2dc3bca16d82a16bc2a16ec0", corpus, p, tpl_off, tpl_len, 7usize)
  patch_off[7usize] = 6usize
}

fn bench_worker_range(
  start_i: usize,
  end_i: usize,
  corpus: &[u8],
  tpl_off: &[usize],
  tpl_len: &[usize],
  patch_off: &[usize],
  res: &mut [u64]
) -> i32
  requires tpl_off.len() >= 8usize && tpl_len.len() >= 8usize && patch_off.len() >= 8usize && res.len() >= 4usize
{
  region wr {
    let mut doc = alloc<u8>(256usize) in wr
    let mut cbor_out = alloc<u8>(512usize) in wr
    let mut mp_out = alloc<u8>(512usize) in wr
    let mut kind = alloc<u8>(128usize) in wr
    let mut uval = alloc<u64>(128usize) in wr
    let mut na = alloc<usize>(128usize) in wr
    let mut nb = alloc<usize>(128usize) in wr
    let mut nsib = alloc<usize>(128usize) in wr
    let mut pool = alloc<u8>(512usize) in wr
    let mut state = alloc<usize>(3usize) in wr
    let mut arg_tmp = alloc<u64>(1usize) in wr
    let mut kbuf = alloc<u8>(512usize) in wr
    let mut k_off = alloc<usize>(64usize) in wr
    let mut k_len = alloc<usize>(64usize) in wr
    let mut v_node = alloc<usize>(64usize) in wr
    let mut order = alloc<usize>(64usize) in wr

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut acc_cbor: u64 = 0u64
    let mut acc_mp: u64 = 0u64

    for i in start_i..end_i {
      let t: usize = i & 7usize
      let toff: usize = tpl_off[t]
      let tlen: usize = tpl_len[t]
      let poff: usize = patch_off[t]
      let mut ci: usize = 0usize
      while ci + 8usize <= tlen {
        let w0: u32 = load_le32(corpus, toff + ci)
        let w1: u32 = load_le32(corpus, toff + ci + 4usize)
        store_le32(doc, ci, w0)
        store_le32(doc, ci + 4usize, w1)
        ci = ci + 8usize
      }
      if ci + 4usize <= tlen {
        store_le32(doc, ci, load_le32(corpus, toff + ci))
        ci = ci + 4usize
      }
      while ci < tlen {
        doc[ci] = corpus[toff + ci]
        ci = ci + 1usize
      }
      let seq_v: u32 = 268435456u32 + (i as u32)
      wr_u32_be(doc, poff, seq_v)

      let root: i32 = if t < 6usize {
        cbor_decode_with_tmp(doc, tlen, false, kind, uval, na, nb, nsib, pool, state, arg_tmp)
      } else {
        msgpack_decode(doc, tlen, kind, uval, na, nb, nsib, pool, state)
      }
      if root < 0i32 { return root }

      let clen: i64 = cbor_encode_node_scratch(root as usize, 0usize, kind, uval, na, nb, nsib, pool, cbor_out, 512usize, 0usize, kbuf, 0usize, k_off, k_len, v_node, order, 0usize)
      if clen < 0i64 { return clen as i32 }

      let mlen: i64 = msgpack_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, mp_out, 512usize, 0usize)
      if mlen < 0i64 { return mlen as i32 }

      let hc: u64 = fnv1a_slice(fnv1a_init(), cbor_out, 0usize, clen as usize)
      let hm: u64 = fnv1a_slice(hc, mp_out, 0usize, mlen as usize)
      acc_sum = acc_sum + hm
      acc_xor = acc_xor ^ hm
      acc_cbor = acc_cbor + (clen as u64)
      acc_mp = acc_mp + (mlen as u64)
    }

    res[0usize] = acc_sum
    res[1usize] = acc_xor
    res[2usize] = acc_cbor
    res[3usize] = acc_mp
    0i32
  }
}

#tile(1024)
fn run_bench(count: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut corpus = alloc<u8>(1024usize) in br
    let mut tpl_off = alloc<usize>(8usize) in br
    let mut tpl_len = alloc<usize>(8usize) in br
    let mut patch_off = alloc<usize>(8usize) in br
    build_bench_corpus(corpus, tpl_off, tpl_len, patch_off)

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 1024usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_cbor = alloc<u64>(n_chunks) in br
    let mut c_mp = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(4usize) in br
      let er: i32 = bench_worker_range(0usize, count, corpus, tpl_off, tpl_len, patch_off, res)
      c_sum[0usize] = res[0usize]
      c_xor[0usize] = res[1usize]
      c_cbor[0usize] = res[2usize]
      c_mp[0usize] = res[3usize]
      c_err[0usize] = er
    } else {
      par for c in 0usize..n_chunks {
        let s: usize = (c * count) / n_chunks
        let e: usize = ((c + 1usize) * count) / n_chunks
        region cr {
          let mut res = alloc<u64>(4usize) in cr
          let er: i32 = bench_worker_range(s, e, corpus, tpl_off, tpl_len, patch_off, res)
          c_sum[c] = res[0usize]
          c_xor[c] = res[1usize]
          c_cbor[c] = res[2usize]
          c_mp[c] = res[3usize]
          c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_cbor: u64 = 0u64
    let mut tot_mp: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != 0i32 {
        stderr_str("phase_cbor bench: internal error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      tot_sum = tot_sum + c_sum[c]
      tot_xor = tot_xor ^ c_xor[c]
      tot_cbor = tot_cbor + c_cbor[c]
      tot_mp = tot_mp + c_mp[c]
    }

    let final_digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let dps: u64 = ((count as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_CBOR BENCH"); stdout_esc(color, "[0m")
    stdout_str(" docs="); stdout_u64(count as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" docs_per_sec="); stdout_u64(dps)
    stdout_str(" cbor_bytes="); stdout_u64(tot_cbor)
    stdout_str(" mp_bytes="); stdout_u64(tot_mp)
    stdout_str(" digest="); stdout_hex_u64(final_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. Official RFC 8949 Appendix A + COSE + MsgPack + Adversarial Selftest
// ============================================================================

fn check_cbor_canon(in_hex: str, expect_hex: str, strict_in: bool) -> bool {
  region tr {
    let mut ibuf = alloc<u8>(512usize) in tr
    let mut ebuf = alloc<u8>(512usize) in tr
    let mut obuf = alloc<u8>(512usize) in tr
    let ilen: i64 = decode_hex_str(in_hex, ibuf, 512usize)
    let elen: i64 = decode_hex_str(expect_hex, ebuf, 512usize)
    if ilen < 0i64 || elen < 0i64 { return false }

    let mut kind = alloc<u8>(256usize) in tr
    let mut uval = alloc<u64>(256usize) in tr
    let mut na = alloc<usize>(256usize) in tr
    let mut nb = alloc<usize>(256usize) in tr
    let mut nsib = alloc<usize>(256usize) in tr
    let mut pool = alloc<u8>(1024usize) in tr
    let mut state = alloc<usize>(3usize) in tr

    let root: i32 = cbor_decode(ibuf, ilen as usize, strict_in, kind, uval, na, nb, nsib, pool, state)
    if root < 0i32 { return false }
    let olen: i64 = cbor_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, obuf, 512usize, 0usize)
    if olen != elen { return false }
    for i in 0usize..(olen as usize) {
      if obuf[i] != ebuf[i] { return false }
    }
    // Re-decode canonical output in strict deterministic mode
    let root2: i32 = cbor_decode(obuf, olen as usize, true, kind, uval, na, nb, nsib, pool, state)
    root2 >= 0i32
  }
}

fn check_cbor_reject(in_hex: str, strict: bool, check_canon_dup: bool) -> bool {
  region tr {
    let mut ibuf = alloc<u8>(512usize) in tr
    let ilen: i64 = decode_hex_str(in_hex, ibuf, 512usize)
    if ilen < 0i64 { return false }
    let mut kind = alloc<u8>(256usize) in tr
    let mut uval = alloc<u64>(256usize) in tr
    let mut na = alloc<usize>(256usize) in tr
    let mut nb = alloc<usize>(256usize) in tr
    let mut nsib = alloc<usize>(256usize) in tr
    let mut pool = alloc<u8>(1024usize) in tr
    let mut state = alloc<usize>(3usize) in tr

    let root: i32 = cbor_decode(ibuf, ilen as usize, strict, kind, uval, na, nb, nsib, pool, state)
    if root < 0i32 { return true }
    if check_canon_dup {
      let mut obuf = alloc<u8>(512usize) in tr
      let olen: i64 = cbor_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, obuf, 512usize, 0usize)
      return olen < 0i64
    }
    false
  }
}

fn check_cbor_json(in_hex: str, expect_json: str) -> bool {
  region tr {
    let mut ibuf = alloc<u8>(512usize) in tr
    let mut jbuf = alloc<u8>(1024usize) in tr
    let ilen: i64 = decode_hex_str(in_hex, ibuf, 512usize)
    if ilen < 0i64 { return false }
    let mut kind = alloc<u8>(256usize) in tr
    let mut uval = alloc<u64>(256usize) in tr
    let mut na = alloc<usize>(256usize) in tr
    let mut nb = alloc<usize>(256usize) in tr
    let mut nsib = alloc<usize>(256usize) in tr
    let mut pool = alloc<u8>(1024usize) in tr
    let mut state = alloc<usize>(3usize) in tr

    let root: i32 = cbor_decode(ibuf, ilen as usize, false, kind, uval, na, nb, nsib, pool, state)
    if root < 0i32 { return false }
    let jlen: i64 = json_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, jbuf, 1024usize, 0usize)
    if jlen < 0i64 || (jlen as usize) != expect_json.len() { return false }
    for i in 0usize..(jlen as usize) {
      if jbuf[i] != str_byte(expect_json, i) { return false }
    }
    true
  }
}

fn check_json_cbor(in_json: str, expect_hex: str) -> bool {
  region tr {
    let n: usize = in_json.len()
    let mut jbuf = alloc<u8>(if n == 0usize { 1usize } else { n }) in tr
    for i in 0usize..n { jbuf[i] = str_byte(in_json, i) }
    let mut ebuf = alloc<u8>(512usize) in tr
    let mut obuf = alloc<u8>(512usize) in tr
    let elen: i64 = decode_hex_str(expect_hex, ebuf, 512usize)
    if elen < 0i64 { return false }

    let mut kind = alloc<u8>(256usize) in tr
    let mut uval = alloc<u64>(256usize) in tr
    let mut na = alloc<usize>(256usize) in tr
    let mut nb = alloc<usize>(256usize) in tr
    let mut nsib = alloc<usize>(256usize) in tr
    let mut pool = alloc<u8>(1024usize) in tr
    let mut state = alloc<usize>(3usize) in tr

    let root: i32 = json_decode(jbuf, n, kind, uval, na, nb, nsib, pool, state)
    if root < 0i32 { return false }
    let olen: i64 = cbor_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, obuf, 512usize, 0usize)
    if olen != elen { return false }
    for i in 0usize..(olen as usize) {
      if obuf[i] != ebuf[i] { return false }
    }
    true
  }
}

fn check_mp_roundtrip(mp_hex: str, expect_cbor_hex: str) -> bool {
  region tr {
    let mut mbuf = alloc<u8>(512usize) in tr
    let mut ebuf = alloc<u8>(512usize) in tr
    let mut cbuf = alloc<u8>(512usize) in tr
    let mut mbuf2 = alloc<u8>(512usize) in tr
    let mlen: i64 = decode_hex_str(mp_hex, mbuf, 512usize)
    let elen: i64 = decode_hex_str(expect_cbor_hex, ebuf, 512usize)
    if mlen < 0i64 || elen < 0i64 { return false }

    let mut kind = alloc<u8>(256usize) in tr
    let mut uval = alloc<u64>(256usize) in tr
    let mut na = alloc<usize>(256usize) in tr
    let mut nb = alloc<usize>(256usize) in tr
    let mut nsib = alloc<usize>(256usize) in tr
    let mut pool = alloc<u8>(1024usize) in tr
    let mut state = alloc<usize>(3usize) in tr

    let root: i32 = msgpack_decode(mbuf, mlen as usize, kind, uval, na, nb, nsib, pool, state)
    if root < 0i32 { return false }
    let clen: i64 = cbor_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, cbuf, 512usize, 0usize)
    if clen != elen { return false }
    for i in 0usize..(clen as usize) {
      if cbuf[i] != ebuf[i] { return false }
    }
    // Decode canonical CBOR back and re-encode to MessagePack
    let root2: i32 = cbor_decode(cbuf, clen as usize, true, kind, uval, na, nb, nsib, pool, state)
    if root2 < 0i32 { return false }
    let mlen2: i64 = msgpack_encode_node(root2 as usize, 0usize, kind, uval, na, nb, nsib, pool, mbuf2, 512usize, 0usize)
    mlen2 > 0i64
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut pass: usize = 0usize
  let mut fail: usize = 0usize

  // A. Official RFC 8949 Appendix A byte-for-byte vectors (integers, floats, simple, tags, strings, containers)
  if check_cbor_canon("00", "00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("01", "01", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("17", "17", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1818", "1818", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1864", "1864", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1903e8", "1903e8", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1a000f4240", "1a000f4240", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1b000000e8d4a51000", "1b000000e8d4a51000", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("1bffffffffffffffff", "1bffffffffffffffff", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("20", "20", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("29", "29", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("3863", "3863", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("3903e7", "3903e7", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("3bffffffffffffffff", "3bffffffffffffffff", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  // IEEE 754 f16/f32/f64 + shortest float canonicalization
  if check_cbor_canon("f90000", "f90000", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f98000", "f98000", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f93c00", "f93c00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fb3ff199999999999a", "fb3ff199999999999a", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f93e00", "f93e00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f97bff", "f97bff", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fa47c35000", "fa47c35000", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fa7f7fffff", "fa7f7fffff", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fb7e37e43c8800759c", "fb7e37e43c8800759c", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f90001", "f90001", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f90400", "f90400", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f9c400", "f9c400", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fbc010666666666666", "fbc010666666666666", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f97c00", "f97c00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f97e00", "f97e00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f9fc00", "f9fc00", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  // Non-shortest float -> shortest f16 canonicalization
  if check_cbor_canon("fb3ff8000000000000", "f93e00", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fa7f800000", "f97c00", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("fb7ff8000000000000", "f97e00", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  // Simple values & tags
  if check_cbor_canon("f4", "f4", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f5", "f5", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f6", "f6", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f7", "f7", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f0", "f0", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("f8ff", "f8ff", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("c074323031332d30332d32315432303a30343a30305a", "c074323031332d30332d32315432303a30343a30305a", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("c11a514b67b0", "c11a514b67b0", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("d818456449455446", "d818456449455446", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  // Strings (UTF-8 2/3/4 byte) + indefinite-length streaming canonicalization
  if check_cbor_canon("4401020304", "4401020304", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("62c3bc", "62c3bc", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("63e6b0b4", "63e6b0b4", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("64f0908591", "64f0908591", true) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("5f42010243030405ff", "450102030405", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("7f657374726561646d696e67ff", "6973747265616d696e67", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("9fff", "80", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("9f018202039f0405ffff", "8301820203820405", false) { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_canon("bf6346756ef563416d7421ff", "a263416d74216346756ef5", false) { pass = pass + 1usize } else { fail = fail + 1usize }

  // B. WebAuthn/COSE negative-integer map keys + deterministic bytewise sorting
  if check_cbor_canon("a5200122440506070803260102214401020304", "a5010203262001214401020304224405060708", false) { pass = pass + 1usize } else { fail = fail + 1usize }

  // C. JSON transcoding (incl. -2^64, 2^64-1, COSE negative keys, escapes, floats)
  if check_cbor_json("3bffffffffffffffff", "-18446744073709551616") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_json("1bffffffffffffffff", "18446744073709551615") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_cbor_json("a5010203262001214401020304224405060708", "{\"1\":2,\"3\":-7,\"-1\":1,\"-2\":\"AQIDBA\",\"-3\":\"BQYHCA\"}") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_json_cbor("-18446744073709551616", "3bffffffffffffffff") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_json_cbor("18446744073709551615", "1bffffffffffffffff") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_json_cbor("{\"b\":[1.5,true,null],\"a\":-100}", "a261613863616283f93e00f5f6") { pass = pass + 1usize } else { fail = fail + 1usize }

  // D. MessagePack <-> CBOR roundtrip (incl. fixext4, negative ints, bin8, float64)
  if check_mp_roundtrip("83a16101a162fba163c402abcd", "a3616101616224616342abcd") { pass = pass + 1usize } else { fail = fail + 1usize }
  if check_mp_roundtrip("d6ff6553f100", "d910ff446553f100") { pass = pass + 1usize } else { fail = fail + 1usize }

  // E. Adversarial attacks failing closed
  if check_cbor_reject("18", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // truncated uint8
  if check_cbor_reject("440102", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // truncated bstr
  if check_cbor_reject("0001", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // trailing byte
  if check_cbor_reject("1c", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // reserved AI=28
  if check_cbor_reject("1f", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // indef uint
  if check_cbor_reject("ff", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // stray break
  if check_cbor_reject("81ff", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // break in def array
  if check_cbor_reject("bf6161ff", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // odd indef map
  if check_cbor_reject("9f0102", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // unterminated indef array
  if check_cbor_reject("5f5fffff", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // nested indef bstr
  if check_cbor_reject("7f61c361bcff", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // split UTF-8 across chunks
  if check_cbor_reject("62c0af", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // overlong UTF-8
  if check_cbor_reject("63eda080", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // UTF-16 surrogate
  if check_cbor_reject("64f4908080", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // > U+10FFFF
  if check_cbor_reject("f81f", false, false) { pass = pass + 1usize } else { fail = fail + 1usize } // invalid simple(31)
  if check_cbor_reject("1800", true, false) { pass = pass + 1usize } else { fail = fail + 1usize } // non-preferred int in strict
  if check_cbor_reject("fb3ff8000000000000", true, false) { pass = pass + 1usize } else { fail = fail + 1usize } // non-shortest float in strict
  if check_cbor_reject("9fff", true, false) { pass = pass + 1usize } else { fail = fail + 1usize } // indef in strict
  if check_cbor_reject("a2616101616102", true, false) { pass = pass + 1usize } else { fail = fail + 1usize } // dup map key strict
  if check_cbor_reject("a2616101616102", false, true) { pass = pass + 1usize } else { fail = fail + 1usize } // dup map key canonicalize
  if check_cbor_reject("a2616201616102", true, false) { pass = pass + 1usize } else { fail = fail + 1usize } // unsorted keys strict
  // Over-nested >64 depth bomb (65 nested 0x81 arrays)
  region dr {
    let mut bomb = alloc<u8>(66usize) in dr
    for i in 0usize..65usize { bomb[i] = 129u8 }
    bomb[65usize] = 0u8
    let mut kind = alloc<u8>(128usize) in dr
    let mut uval = alloc<u64>(128usize) in dr
    let mut na = alloc<usize>(128usize) in dr
    let mut nb = alloc<usize>(128usize) in dr
    let mut nsib = alloc<usize>(128usize) in dr
    let mut pool = alloc<u8>(128usize) in dr
    let mut state = alloc<usize>(3usize) in dr
    let rc: i32 = cbor_decode(bomb, 66usize, false, kind, uval, na, nb, nsib, pool, state)
    if rc == ERR_DEPTH { pass = pass + 1usize } else { fail = fail + 1usize }
    // MessagePack unused 0xc1 rejection
    let mut bad_mp = alloc<u8>(1usize) in dr
    bad_mp[0usize] = 193u8
    let mrc: i32 = msgpack_decode(bad_mp, 1usize, kind, uval, na, nb, nsib, pool, state)
    if mrc == ERR_BAD_MSGPACK { pass = pass + 1usize } else { fail = fail + 1usize }
  }

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("PHASE_CBOR SELFTEST"); stdout_esc(color, "[0m")
  stdout_str(" pass="); stdout_u64(pass as u64)
  stdout_str(" fail="); stdout_u64(fail as u64)
  stdout_str("\n")
  if fail == 0usize { 0i32 } else { 1i32 }
}

// ============================================================================
// 11. CLI Entrypoint (0=ok, 1=bad input/rejected, 2=usage/unknown flag)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_cbor"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 8949 CBOR + MessagePack Wire Codec & JSON Transcoder\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_cbor decode (<file> | --hex <hex>) [--format cbor|msgpack] [--strict] [--no-color]\n")
  stdout_str("  phase_cbor canonicalize (<file> | --hex <hex>) [-o <out.cbor>] [--no-color]\n")
  stdout_str("  phase_cbor cbor2json (<file> | --hex <hex>) [--strict] [--no-color]\n")
  stdout_str("  phase_cbor json2cbor (<file> | --json <str>) [-o <out.cbor>] [--no-color]\n")
  stdout_str("  phase_cbor cbor2msgpack (<file> | --hex <hex>) [-o <out.mp>] [--no-color]\n")
  stdout_str("  phase_cbor msgpack2cbor (<file> | --hex <hex>) [-o <out.cbor>] [--no-color]\n")
  stdout_str("  phase_cbor msgpack2json (<file> | --hex <hex>) [--no-color]\n")
  stdout_str("  phase_cbor json2msgpack (<file> | --json <str>) [-o <out.mp>] [--no-color]\n")
  stdout_str("  phase_cbor selftest [--no-color]\n")
  stdout_str("  phase_cbor bench [--count 1000000] [--jobs 1|15|par] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_len: usize = 0usize
    let mut hex_buf = alloc<u8>(65536usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut json_in = alloc<u8>(65536usize) in mr
    let mut json_in_len: usize = 0usize
    let mut has_json: bool = false
    let mut is_mp_fmt: bool = false
    let mut strict: bool = false
    let mut count: usize = 1000000usize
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
      } else if arg_eq(tmp, n, "--strict") || arg_eq(tmp, n, "--deterministic") {
        strict = true
      } else if arg_eq(tmp, n, "--format") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: --format requires cbor or msgpack\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "cbor") { is_mp_fmt = false }
        else if arg_eq(tmp, vnu, "msgpack") { is_mp_fmt = true }
        else { stderr_str("phase_cbor: --format must be cbor or msgpack\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: --hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_cbor: invalid --hex value\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--json") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: --json requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, json_in)
        if vn < 0i64 { stderr_str("phase_cbor: invalid --json value\n"); return 2i32 }
        json_in_len = vn as usize
        has_json = true
      } else if arg_eq(tmp, n, "-o") || arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, out_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_cbor: invalid -o path\n"); return 2i32 }
        out_len = vn as usize
        out_path[out_len] = 0u8
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_cbor: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_cbor: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_cbor: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_cbor: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_cbor: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_cbor: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n
        in_path[in_len] = 0u8
      } else {
        stderr_str("phase_cbor: unexpected positional argument\n")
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

    let is_json_in: bool = arg_eq(cmd, cmd_len, "json2cbor") || arg_eq(cmd, cmd_len, "json2msgpack")
    let is_bin_cmd: bool =
      arg_eq(cmd, cmd_len, "decode") ||
      arg_eq(cmd, cmd_len, "canonicalize") ||
      arg_eq(cmd, cmd_len, "cbor2json") ||
      arg_eq(cmd, cmd_len, "cbor2msgpack") ||
      arg_eq(cmd, cmd_len, "msgpack2cbor") ||
      arg_eq(cmd, cmd_len, "msgpack2json")

    if !is_json_in && !is_bin_cmd {
      stderr_str("phase_cbor: unknown command (try --help)\n")
      return 2i32
    }

    let max_buf: usize = 262144usize
    let mut raw = alloc<u8>(max_buf) in mr
    let mut raw_len: usize = 0usize

    if is_json_in {
      if has_json {
        for k in 0usize..json_in_len { raw[k] = json_in[k] }
        raw_len = json_in_len
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, raw, max_buf)
        if rl < 0i64 { stderr_str("phase_cbor: failed to read input file\n"); return 1i32 }
        raw_len = rl as usize
      } else {
        stderr_str("phase_cbor: requires <file> or --json <str>\n")
        return 2i32
      }
    } else {
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, raw, max_buf)
        if dl < 0i64 { stderr_str("phase_cbor: invalid --hex payload\n"); return 1i32 }
        raw_len = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, raw, max_buf)
        if rl < 0i64 { stderr_str("phase_cbor: failed to read input file\n"); return 1i32 }
        raw_len = rl as usize
      } else {
        stderr_str("phase_cbor: requires <file> or --hex <hex>\n")
        return 2i32
      }
    }

    let max_nodes: usize = 32768usize
    let mut kind = alloc<u8>(max_nodes) in mr
    let mut uval = alloc<u64>(max_nodes) in mr
    let mut na = alloc<usize>(max_nodes) in mr
    let mut nb = alloc<usize>(max_nodes) in mr
    let mut nsib = alloc<usize>(max_nodes) in mr
    let mut pool = alloc<u8>(max_buf) in mr
    let mut state = alloc<usize>(3usize) in mr

    let use_mp_decode: bool =
      arg_eq(cmd, cmd_len, "msgpack2cbor") ||
      arg_eq(cmd, cmd_len, "msgpack2json") ||
      (arg_eq(cmd, cmd_len, "decode") && is_mp_fmt)

    let root: i32 = if is_json_in {
      json_decode(raw, raw_len, kind, uval, na, nb, nsib, pool, state)
    } else if use_mp_decode {
      msgpack_decode(raw, raw_len, kind, uval, na, nb, nsib, pool, state)
    } else {
      cbor_decode(raw, raw_len, strict, kind, uval, na, nb, nsib, pool, state)
    }

    if root < 0i32 {
      stderr_str("phase_cbor: REJECTED ")
      stderr_str(err_name(root))
      stderr_str("\n")
      return 1i32
    }

    let mut out_buf = alloc<u8>(max_buf) in mr

    if arg_eq(cmd, cmd_len, "cbor2json") || arg_eq(cmd, cmd_len, "msgpack2json") || arg_eq(cmd, cmd_len, "decode") {
      let jlen: i64 = json_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, out_buf, max_buf, 0usize)
      if jlen < 0i64 {
        stderr_str("phase_cbor: JSON encode failed ")
        stderr_str(err_name(jlen as i32))
        stderr_str("\n")
        return 1i32
      }
      if arg_eq(cmd, cmd_len, "decode") {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("OK"); stdout_esc(color, "[0m")
        stdout_str(" nodes="); stdout_u64(state[0usize] as u64)
        stdout_str(" json=")
      }
      stdout_bytes(out_buf, jlen as usize)
      stdout_str("\n")
      return 0i32
    }

    let emit_mp: bool = arg_eq(cmd, cmd_len, "cbor2msgpack") || arg_eq(cmd, cmd_len, "json2msgpack")
    let elen: i64 = if emit_mp {
      msgpack_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, out_buf, max_buf, 0usize)
    } else {
      cbor_encode_node(root as usize, 0usize, kind, uval, na, nb, nsib, pool, out_buf, max_buf, 0usize)
    }

    if elen < 0i64 {
      stderr_str("phase_cbor: REJECTED ")
      stderr_str(err_name(elen as i32))
      stderr_str("\n")
      return 1i32
    }

    if out_len > 0usize {
      let wr: i64 = write_file_all(out_path, out_buf, elen as usize)
      if wr < 0i64 { stderr_str("phase_cbor: failed to write output file\n"); return 1i32 }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("WROTE"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(elen as u64)
      stdout_str("\n")
      return 0i32
    }

    stdout_hex_bytes(out_buf, elen as usize)
    stdout_str("\n")
    0i32
  }
}
