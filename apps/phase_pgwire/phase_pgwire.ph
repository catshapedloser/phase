// phase_pgwire.ph - Pure-Phase Zero-Unsafe PostgreSQL v3 Wire Protocol,
// RFC 5802 / RFC 7677 SCRAM-SHA-256 Authentication (PBKDF2-HMAC-SHA256 4096),
// Extended Query Protocol (Parse/Bind/Describe/Execute/Flush/Sync + Text &
// Binary OID Codecs), Binary COPY (PGCOPY\n\377\r\n\0), Parallel Multi-Session
// Batch Engine (par for 15c) & 1600x900 Phase Quantum Dashboard PNG.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const PG_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_PROTOCOL: i32 = -2i32
const ERR_BAD_MSG_TYPE: i32 = -3i32
const ERR_OVERSIZED_LEN: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_SCRAM_PROOF: i32 = -6i32
const ERR_SCRAM_SERVER_SIG: i32 = -7i32
const ERR_BAD_PGCOPY_HDR: i32 = -8i32
const ERR_BAD_PGCOPY_FIELD: i32 = -9i32
const ERR_UNKNOWN_OID: i32 = -10i32
const ERR_BAD_VALUE: i32 = -11i32
const ERR_BAD_STATE: i32 = -12i32

const PG_PROTO_V30: u32 = 196608u32
const PG_SSL_REQUEST: u32 = 80877103u32

const AUTH_OK: u32 = 0u32
const AUTH_SASL: u32 = 10u32
const AUTH_SASL_CONTINUE: u32 = 11u32
const AUTH_SASL_FINAL: u32 = 12u32

const OID_BOOL: u32 = 16u32
const OID_BYTEA: u32 = 17u32
const OID_INT8: u32 = 20u32
const OID_INT4: u32 = 23u32
const OID_TEXT: u32 = 25u32
const OID_FLOAT8: u32 = 701u32

const MAX_FRAME: usize = 65536usize
const MAX_WIRE: usize = 65536usize
const SCRAM_ITERS: u32 = 4096u32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_PROTOCOL", "ERR_BAD_MSG_TYPE", "ERR_OVERSIZED_LEN",
    "ERR_TRUNCATED", "ERR_SCRAM_PROOF", "ERR_SCRAM_SERVER_SIG", "ERR_BAD_PGCOPY_HDR",
    "ERR_BAD_PGCOPY_FIELD", "ERR_UNKNOWN_OID", "ERR_BAD_VALUE", "ERR_BAD_STATE"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 12i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

fn is_known_oid(oid: u32) -> bool {
  oid == OID_BOOL || oid == OID_BYTEA || oid == OID_INT8 ||
  oid == OID_INT4 || oid == OID_TEXT || oid == OID_FLOAT8
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a & File I/O Helpers
// ============================================================================

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h0
  if off <= buf.len() && len <= buf.len() - off {
    let mut i: usize = 0usize
    while i < len {
      let idx: usize = off + i
      if idx < buf.len() {
        h = wrapping_mul(h ^ (buf[idx] as u64), FNV_PRIME)
      }
      i = i + 1usize
    }
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn ct_bytes_eq(a: &[u8], ao: usize, b: &[u8], bo: usize, len: usize) -> bool {
  if ao > a.len() || len > a.len() - ao || bo > b.len() || len > b.len() - bo { return false }
  let mut diff: u8 = 0u8
  let mut i: usize = 0usize
  while i < len {
    let ia: usize = ao + i
    let ib: usize = bo + i
    if ia < a.len() && ib < b.len() {
      diff = diff | (a[ia] ^ b[ib])
    }
    i = i + 1usize
  }
  diff == 0u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if doff > dst.len() || len > dst.len() - doff || soff > src.len() || len > src.len() - soff { return }
  let mut i: usize = 0usize
  while i < len {
    let id: usize = doff + i
    let is: usize = soff + i
    if id < dst.len() && is < src.len() {
      dst[id] = src[is]
    }
    i = i + 1usize
  }
}

fn read_u16_be(b: &[u8], o: usize) -> u16 {
  if o + 1usize < b.len() && o < b.len() {
    return (((b[o] as u16) << 8u16) | (b[o + 1usize] as u16))
  }
  0u16
}

fn write_u16_be(b: &mut [u8], o: usize, v: u16) -> () {
  if o + 1usize < b.len() && o < b.len() {
    b[o] = ((v >> 8u16) & 255u16) as u8
    b[o + 1usize] = (v & 255u16) as u8
  }
}

fn read_u32_be(b: &[u8], o: usize) -> u32 {
  if o + 3usize < b.len() && o + 2usize < b.len() && o + 1usize < b.len() && o < b.len() {
    return (((b[o] as u32) << 24u32) | ((b[o + 1usize] as u32) << 16u32) |
     ((b[o + 2usize] as u32) << 8u32) | (b[o + 3usize] as u32))
  }
  0u32
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  if o + 3usize < b.len() && o + 2usize < b.len() && o + 1usize < b.len() && o < b.len() {
    b[o] = ((v >> 24u32) & 255u32) as u8
    b[o + 1usize] = ((v >> 16u32) & 255u32) as u8
    b[o + 2usize] = ((v >> 8u32) & 255u32) as u8
    b[o + 3usize] = (v & 255u32) as u8
  }
}

fn read_u64_be(b: &[u8], o: usize) -> u64 {
  ((read_u32_be(b, o) as u64) << 32u64) | (read_u32_be(b, o + 4usize) as u64)
}

fn write_u64_be(b: &mut [u8], o: usize, v: u64) -> () {
  write_u32_be(b, o, ((v >> 32u64) & 4294967295u64) as u32)
  write_u32_be(b, o + 4usize, (v & 4294967295u64) as u32)
}

fn append_byte(buf: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < buf.len {
    buf[pos] = b
    return pos + 1usize
  }
  pos
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_cstr(buf: &mut [u8], pos: usize, s: str) -> usize {
  let p: usize = append_str(buf, pos, s)
  append_byte(buf, p, 0u8)
}

fn append_bytes(buf: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  if pos + len > buf.len || off + len > src.len { return pos }
  copy_bytes(buf, pos, src, off, len)
  pos + len
}

fn append_u16_be(buf: &mut [u8], pos: usize, v: u16) -> usize {
  if pos + 2usize > buf.len { return pos }
  write_u16_be(buf, pos, v)
  pos + 2usize
}

fn append_u32_be(buf: &mut [u8], pos: usize, v: u32) -> usize {
  if pos + 4usize > buf.len { return pos }
  write_u32_be(buf, pos, v)
  pos + 4usize
}

fn append_u64_be(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos + 8usize > buf.len { return pos }
  write_u64_be(buf, pos, v)
  pos + 8usize
}

fn fill_str_buf(buf: &mut [u8], s: str) -> usize {
  append_str(buf, 0usize, s)
}

#pure
fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > buf.len { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos >= buf.len { return pos }
  if v == 0u64 {
    buf[pos] = 48u8
    return pos + 1usize
  }
  let mut tmp = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut x: u64 = v
  let mut n: usize = 0usize
  while x > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (x % 10u64)) as u8
    x = x / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize && p < buf.len {
    n = n - 1usize
    buf[p] = tmp[n]
    p = p + 1usize
  }
  p
}

fn append_i64_dec(buf: &mut [u8], pos: usize, v: i64) -> usize {
  if v < 0i64 {
    let p: usize = append_byte(buf, pos, 45u8)
    let mag: u64 = (0u64 - (v as u64))
    return append_u64_dec(buf, p, mag)
  }
  append_u64_dec(buf, pos, v as u64)
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
}

fn parse_hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn hex_to_bytes(hx: str, dst: &mut [u8]) -> usize {
  let n: usize = hx.len() / 2usize
  let mut i: usize = 0usize
  while i < n && i < dst.len {
    let hi: i32 = parse_hex_val(str_byte(hx, i * 2usize))
    let lo: i32 = parse_hex_val(str_byte(hx, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    dst[i] = ((hi << 4i32) | lo) as u8
    i = i + 1usize
  }
  i
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize && p < buf.len {
    let sh: u64 = (60usize - i * 4usize) as u64
    buf[p] = hex_nibble(((v >> sh) & 15u64) as u8)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_hex_bytes(buf: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len && p + 1usize < buf.len && off + i < src.len {
    let b: u8 = src[off + i]
    buf[p] = hex_nibble(b >> 4u8)
    buf[p + 1usize] = hex_nibble(b & 15u8)
    p = p + 2usize
    i = i + 1usize
  }
  p
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > 1844674407370955161u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> bool {
  if len == 0usize || off + len > buf.len || out.len < 1usize { return false }
  let mut neg: bool = false
  let mut idx: usize = 0usize
  if buf[off] == 45u8 {
    neg = true
    idx = 1usize
    if len == 1usize { return false }
  }
  let mut acc: u64 = 0u64
  while idx < len {
    let c: u8 = buf[off + idx]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > 922337203685477580u64 { return false }
    acc = acc * 10u64 + d
    idx = idx + 1usize
  }
  if neg {
    if acc > 9223372036854775808u64 { return false }
    out[0usize] = wrapping_sub(0u64, acc) as i64
  } else {
    if acc > 9223372036854775807u64 { return false }
    out[0usize] = acc as i64
  }
  true
}

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < s.len() {
      if b[i] != str_byte(s, i) { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, dst: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, dst)
  if n <= 0i64 { return 0usize }
  n as usize
}

fn env_no_color_set() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn emit_ansi_line(no_color: bool, esc_body: str, line: &[u8], len: usize) -> () {
  region _r {
    let mut ob = alloc<u8>(len + 64usize) in _r
    let mut p: usize = 0usize
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, esc_body)
    }
    copy_bytes(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    ob[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "phase_pgwire error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _w: i64 = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > path.len() {
    emit_err_msg(ERR_IO, "invalid input path")
    return -1i64
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > dst.len() {
    let _ = close_fd(fd)
    return -1i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _ = close_fd(fd)
    emit_err_msg(ERR_IO, "seek failed")
    return -1i64
  }
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need && need <= dst.len() {
    let r: i64 = read_fd_range(fd, &mut dst[got..need], need - got)
    if r <= 0i64 { let _ = close_fd(fd); return -1i64 }
    got = got + (r as usize)
  }
  let _ = close_fd(fd)
  got as i64
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > path.len() || len > src.len() {
    emit_err_msg(ERR_IO, "invalid output path or length")
    return false
  }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len && len <= src.len() {
    let w: i64 = write_fd_range(fd, &src[sent..len], len - sent)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    sent = sent + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. RFC 4648 Strict Base64 Codec
// ============================================================================

fn b64_enc_char(v: u8) -> u8 {
  let x: u8 = v & 63u8
  if x < 26u8 { return 65u8 + x }
  if x < 52u8 { return 97u8 + (x - 26u8) }
  if x < 62u8 { return 48u8 + (x - 52u8) }
  if x == 62u8 { return 43u8 }
  47u8
}

fn b64_dec_val(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8 + 26u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c - 48u8 + 52u8) as i32 }
  if c == 43u8 { return 62i32 }
  if c == 47u8 { return 63i32 }
  -1i32
}

fn b64_encode(src: &[u8], off: usize, len: usize, dst: &mut [u8], doff: usize) -> usize {
  if off + len > src.len { return 0usize }
  let mut p: usize = doff
  let mut i: usize = 0usize
  while i + 3usize <= len {
    let b0: u32 = src[off + i] as u32
    let b1: u32 = src[off + i + 1usize] as u32
    let b2: u32 = src[off + i + 2usize] as u32
    let tri: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    if p + 4usize > dst.len { return 0usize }
    dst[p] = b64_enc_char(((tri >> 18u32) & 63u32) as u8)
    dst[p + 1usize] = b64_enc_char(((tri >> 12u32) & 63u32) as u8)
    dst[p + 2usize] = b64_enc_char(((tri >> 6u32) & 63u32) as u8)
    dst[p + 3usize] = b64_enc_char((tri & 63u32) as u8)
    p = p + 4usize
    i = i + 3usize
  }
  let rem: usize = len - i
  if rem == 1usize {
    if p + 4usize > dst.len { return 0usize }
    let b0: u32 = src[off + i] as u32
    dst[p] = b64_enc_char(((b0 >> 2u32) & 63u32) as u8)
    dst[p + 1usize] = b64_enc_char(((b0 << 4u32) & 63u32) as u8)
    dst[p + 2usize] = 61u8
    dst[p + 3usize] = 61u8
    p = p + 4usize
  } else if rem == 2usize {
    if p + 4usize > dst.len { return 0usize }
    let b0: u32 = src[off + i] as u32
    let b1: u32 = src[off + i + 1usize] as u32
    let tri: u32 = (b0 << 16u32) | (b1 << 8u32)
    dst[p] = b64_enc_char(((tri >> 18u32) & 63u32) as u8)
    dst[p + 1usize] = b64_enc_char(((tri >> 12u32) & 63u32) as u8)
    dst[p + 2usize] = b64_enc_char(((tri >> 6u32) & 63u32) as u8)
    dst[p + 3usize] = 61u8
    p = p + 4usize
  }
  p - doff
}

fn b64_decode(src: &[u8], off: usize, len: usize, dst: &mut [u8], doff: usize) -> i64 {
  if len == 0usize || (len & 3usize) != 0usize || off + len > src.len { return -1i64 }
  let mut p: usize = doff
  let mut i: usize = 0usize
  while i < len {
    let c0: u8 = src[off + i]
    let c1: u8 = src[off + i + 1usize]
    let c2: u8 = src[off + i + 2usize]
    let c3: u8 = src[off + i + 3usize]
    let v0: i32 = b64_dec_val(c0)
    let v1: i32 = b64_dec_val(c1)
    if v0 < 0i32 || v1 < 0i32 { return -1i64 }
    let is_last: bool = (i + 4usize == len)
    if c2 == 61u8 {
      if !is_last || c3 != 61u8 { return -1i64 }
      if p + 1usize > dst.len { return -1i64 }
      dst[p] = (((v0 << 2i32) | (v1 >> 4i32)) & 255i32) as u8
      p = p + 1usize
    } else if c3 == 61u8 {
      if !is_last { return -1i64 }
      let v2: i32 = b64_dec_val(c2)
      if v2 < 0i32 || p + 2usize > dst.len { return -1i64 }
      dst[p] = (((v0 << 2i32) | (v1 >> 4i32)) & 255i32) as u8
      dst[p + 1usize] = ((((v1 & 15i32) << 4i32) | (v2 >> 2i32)) & 255i32) as u8
      p = p + 2usize
    } else {
      let v2: i32 = b64_dec_val(c2)
      let v3: i32 = b64_dec_val(c3)
      if v2 < 0i32 || v3 < 0i32 || p + 3usize > dst.len { return -1i64 }
      dst[p] = (((v0 << 2i32) | (v1 >> 4i32)) & 255i32) as u8
      dst[p + 1usize] = ((((v1 & 15i32) << 4i32) | (v2 >> 2i32)) & 255i32) as u8
      dst[p + 2usize] = ((((v2 & 3i32) << 6i32) | v3) & 255i32) as u8
      p = p + 3usize
    }
    i = i + 4usize
  }
  (p - doff) as i64
}

// ============================================================================
// 4. FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256 & Fast Midstate PBKDF2-SHA256
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn sha_s0(x: u32) -> u32 {
  rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
}

fn sha_s1(x: u32) -> u32 {
  rotr32(x, 17u32) ^ rotr32(x, 19u32) ^ (x >> 10u32)
}

fn sha_b0(x: u32) -> u32 {
  rotr32(x, 2u32) ^ rotr32(x, 13u32) ^ rotr32(x, 22u32)
}

fn sha_b1(x: u32) -> u32 {
  rotr32(x, 6u32) ^ rotr32(x, 11u32) ^ rotr32(x, 25u32)
}

fn sha256_compress64(
  st: &mut [u32],
  iw0: u32, iw1: u32, iw2: u32, iw3: u32,
  iw4: u32, iw5: u32, iw6: u32, iw7: u32,
  iw8: u32, iw9: u32, iw10: u32, iw11: u32,
  iw12: u32, iw13: u32, iw14: u32, iw15: u32
) -> ()
  requires st.len() >= 8usize
{
  let mut w0: u32 = iw0; let mut w1: u32 = iw1; let mut w2: u32 = iw2; let mut w3: u32 = iw3
  let mut w4: u32 = iw4; let mut w5: u32 = iw5; let mut w6: u32 = iw6; let mut w7: u32 = iw7
  let mut w8: u32 = iw8; let mut w9: u32 = iw9; let mut w10: u32 = iw10; let mut w11: u32 = iw11
  let mut w12: u32 = iw12; let mut w13: u32 = iw13; let mut w14: u32 = iw14; let mut w15: u32 = iw15

  let mut a: u32 = st[0usize]; let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]; let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]; let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]; let mut h: u32 = st[7usize]
  let mut t1: u32 = 0u32

  // Rounds 0..7
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0x428a2f98u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0x71374491u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0xb5c0fbcfu32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0xe9b5dba5u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x3956c25bu32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0x59f111f1u32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x923f82a4u32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0xab1c5ed5u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 8..15
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0xd807aa98u32), w8);  d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0x12835b01u32), w9);  c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0x243185beu32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0x550c7dc3u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x72be5d74u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0x80deb1feu32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x9bdc06a7u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0xc19bf174u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 16..23
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha_s0(w1)), w9), sha_s1(w14))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0xe49b69c1u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha_s0(w2)), w10), sha_s1(w15))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0xefbe4786u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha_s0(w3)), w11), sha_s1(w0))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0x0fc19dc6u32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha_s0(w4)), w12), sha_s1(w1))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0x240ca1ccu32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha_s0(w5)), w13), sha_s1(w2))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x2de92c6fu32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha_s0(w6)), w14), sha_s1(w3))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0x4a7484aau32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha_s0(w7)), w15), sha_s1(w4))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x5cb0a9dcu32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha_s0(w8)), w0), sha_s1(w5))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0x76f988dau32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 24..31
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha_s0(w9)), w1), sha_s1(w6))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0x983e5152u32), w8);  d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha_s0(w10)), w2), sha_s1(w7))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0xa831c66du32), w9);  c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha_s0(w11)), w3), sha_s1(w8))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0xb00327c8u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha_s0(w12)), w4), sha_s1(w9))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0xbf597fc7u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha_s0(w13)), w5), sha_s1(w10))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0xc6e00bf3u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha_s0(w14)), w6), sha_s1(w11))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0xd5a79147u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha_s0(w15)), w7), sha_s1(w12))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x06ca6351u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha_s0(w0)), w8), sha_s1(w13))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0x14292967u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 32..39
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha_s0(w1)), w9), sha_s1(w14))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0x27b70a85u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha_s0(w2)), w10), sha_s1(w15))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0x2e1b2138u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha_s0(w3)), w11), sha_s1(w0))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0x4d2c6dfcu32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha_s0(w4)), w12), sha_s1(w1))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0x53380d13u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha_s0(w5)), w13), sha_s1(w2))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x650a7354u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha_s0(w6)), w14), sha_s1(w3))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0x766a0abbu32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha_s0(w7)), w15), sha_s1(w4))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x81c2c92eu32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha_s0(w8)), w0), sha_s1(w5))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0x92722c85u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 40..47
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha_s0(w9)), w1), sha_s1(w6))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0xa2bfe8a1u32), w8);  d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha_s0(w10)), w2), sha_s1(w7))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0xa81a664bu32), w9);  c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha_s0(w11)), w3), sha_s1(w8))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0xc24b8b70u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha_s0(w12)), w4), sha_s1(w9))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0xc76c51a3u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha_s0(w13)), w5), sha_s1(w10))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0xd192e819u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha_s0(w14)), w6), sha_s1(w11))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0xd6990624u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha_s0(w15)), w7), sha_s1(w12))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0xf40e3585u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha_s0(w0)), w8), sha_s1(w13))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0x106aa070u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 48..55
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, sha_s0(w1)), w9), sha_s1(w14))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0x19a4c116u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, sha_s0(w2)), w10), sha_s1(w15))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0x1e376c08u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, sha_s0(w3)), w11), sha_s1(w0))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0x2748774cu32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, sha_s0(w4)), w12), sha_s1(w1))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0x34b0bcb5u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, sha_s0(w5)), w13), sha_s1(w2))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x391c0cb3u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, sha_s0(w6)), w14), sha_s1(w3))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0x4ed8aa4au32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, sha_s0(w7)), w15), sha_s1(w4))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0x5b9cca4fu32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, sha_s0(w8)), w0), sha_s1(w5))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0x682e6ff3u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  // Rounds 56..63
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, sha_s0(w9)), w1), sha_s1(w6))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, sha_b1(e)), g ^ (e & (f ^ g))), 0x748f82eeu32), w8);  d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, sha_b0(a)), (a & b) | (c & (a | b)))
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, sha_s0(w10)), w2), sha_s1(w7))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, sha_b1(d)), f ^ (d & (e ^ f))), 0x78a5636fu32), w9);  c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, sha_b0(h)), (h & a) | (b & (h | a)))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, sha_s0(w11)), w3), sha_s1(w8))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, sha_b1(c)), e ^ (c & (d ^ e))), 0x84c87814u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, sha_b0(g)), (g & h) | (a & (g | h)))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, sha_s0(w12)), w4), sha_s1(w9))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, sha_b1(b)), d ^ (b & (c ^ d))), 0x8cc70208u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, sha_b0(f)), (f & g) | (h & (f | g)))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, sha_s0(w13)), w5), sha_s1(w10))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, sha_b1(a)), c ^ (a & (b ^ c))), 0x90befffau32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, sha_b0(e)), (e & f) | (g & (e | f)))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, sha_s0(w14)), w6), sha_s1(w11))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, sha_b1(h)), b ^ (h & (a ^ b))), 0xa4506cebu32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, sha_b0(d)), (d & e) | (f & (d | e)))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, sha_s0(w15)), w7), sha_s1(w12))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, sha_b1(g)), a ^ (g & (h ^ a))), 0xbef9a3f7u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, sha_b0(c)), (c & d) | (e & (c | d)))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, sha_s0(w0)), w8), sha_s1(w13))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, sha_b1(f)), h ^ (f & (g ^ h))), 0xc67178f2u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, sha_b0(b)), (b & c) | (d & (b | c)))

  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_compress(st: &mut [u32], blk: &[u8], boff: usize) -> ()
  requires st.len() >= 8usize
{
  if boff + 64usize > blk.len { return }
  sha256_compress64(
    st,
    read_u32_be(blk, boff + 0usize),  read_u32_be(blk, boff + 4usize),
    read_u32_be(blk, boff + 8usize),  read_u32_be(blk, boff + 12usize),
    read_u32_be(blk, boff + 16usize), read_u32_be(blk, boff + 20usize),
    read_u32_be(blk, boff + 24usize), read_u32_be(blk, boff + 28usize),
    read_u32_be(blk, boff + 32usize), read_u32_be(blk, boff + 36usize),
    read_u32_be(blk, boff + 40usize), read_u32_be(blk, boff + 44usize),
    read_u32_be(blk, boff + 48usize), read_u32_be(blk, boff + 52usize),
    read_u32_be(blk, boff + 56usize), read_u32_be(blk, boff + 60usize)
  )
}

fn sha256_finish_stream(st: &mut [u32], data: &[u8], off: usize, len: usize, prefix_bytes: usize) -> ()
  requires st.len() >= 8usize
{
  let mut blk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let total_blocks: usize = ((len + 9usize) + 63usize) / 64usize
  let bit_len: u64 = ((prefix_bytes + len) as u64) * 8u64
  for bi in 0usize..total_blocks {
    let start: usize = bi * 64usize
    if start + 64usize <= len {
      sha256_compress(st, data, off + start)
    } else {
      for j in 0usize..64usize {
        let idx: usize = start + j
        if idx < len { blk[j] = data[off + idx] }
        else if idx == len { blk[j] = 128u8 }
        else { blk[j] = 0u8 }
      }
      if bi + 1usize == total_blocks {
        write_u64_be(&mut blk[0usize..64usize], 56usize, bit_len)
      }
      sha256_compress(st, &blk[0usize..64usize], 0usize)
    }
  }
}

fn sha256(data: &[u8], off: usize, len: usize, out32: &mut [u8], ooff: usize) -> () {
  if off + len > data.len || ooff + 32usize > out32.len { return }
  region _sr {
    let mut st = alloc<u32>(8usize) in _sr
    if st.len() < 8usize { return }
    st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
    st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
    st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
    st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
    sha256_finish_stream(st, data, off, len, 0usize)
    for i in 0usize..8usize {
      write_u32_be(out32, ooff + i * 4usize, st[i])
    }
  }
}

fn hmac_sha256(
  key: &[u8], koff: usize, klen: usize,
  msg: &[u8], moff: usize, mlen: usize,
  out32: &mut [u8], ooff: usize
) -> () {
  if moff + mlen > msg.len || ooff + 32usize > out32.len { return }
  let mut kblk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if klen > 64usize {
    sha256(key, koff, klen, &mut kblk[0usize..64usize], 0usize)
  } else {
    copy_bytes(&mut kblk[0usize..64usize], 0usize, key, koff, klen)
  }
  let mut pad = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  for i in 0usize..64usize { pad[i] = kblk[i] ^ 0x36u8 }
  region _hr {
    let mut ist = alloc<u32>(8usize) in _hr
    let mut ost = alloc<u32>(8usize) in _hr
    if ist.len() < 8usize || ost.len() < 8usize { return }
    ist[0usize] = 0x6a09e667u32; ist[1usize] = 0xbb67ae85u32
    ist[2usize] = 0x3c6ef372u32; ist[3usize] = 0xa54ff53au32
    ist[4usize] = 0x510e527fu32; ist[5usize] = 0x9b05688cu32
    ist[6usize] = 0x1f83d9abu32; ist[7usize] = 0x5be0cd19u32
    sha256_compress(ist, &pad[0usize..64usize], 0usize)
    sha256_finish_stream(ist, msg, moff, mlen, 64usize)

    for i in 0usize..64usize { pad[i] = kblk[i] ^ 0x5cu8 }
    ost[0usize] = 0x6a09e667u32; ost[1usize] = 0xbb67ae85u32
    ost[2usize] = 0x3c6ef372u32; ost[3usize] = 0xa54ff53au32
    ost[4usize] = 0x510e527fu32; ost[5usize] = 0x9b05688cu32
    ost[6usize] = 0x1f83d9abu32; ost[7usize] = 0x5be0cd19u32
    sha256_compress(ost, &pad[0usize..64usize], 0usize)
    sha256_compress64(
      ost,
      ist[0usize], ist[1usize], ist[2usize], ist[3usize],
      ist[4usize], ist[5usize], ist[6usize], ist[7usize],
      0x80000000u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 768u32
    )
    for i in 0usize..8usize {
      write_u32_be(out32, ooff + i * 4usize, ost[i])
    }
  }
}

fn pbkdf2_hmac_sha256(
  pw: &[u8], pwoff: usize, pwlen: usize,
  salt: &[u8], soff: usize, slen: usize,
  iters: u32,
  out32: &mut [u8], ooff: usize
) -> () {
  if ooff + 32usize > out32.len || soff + slen > salt.len || iters == 0u32 { return }
  let mut kblk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if pwlen > 64usize {
    sha256(pw, pwoff, pwlen, &mut kblk[0usize..64usize], 0usize)
  } else {
    copy_bytes(&mut kblk[0usize..64usize], 0usize, pw, pwoff, pwlen)
  }
  let mut ipad_blk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut opad_blk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  for i in 0usize..64usize {
    ipad_blk[i] = kblk[i] ^ 0x36u8
    opad_blk[i] = kblk[i] ^ 0x5cu8
  }
  region _pr {
    let mut ipad_st = alloc<u32>(8usize) in _pr
    let mut opad_st = alloc<u32>(8usize) in _pr
    let mut st = alloc<u32>(8usize) in _pr
    if ipad_st.len() < 8usize || opad_st.len() < 8usize || st.len() < 8usize { return }
    ipad_st[0usize] = 0x6a09e667u32; ipad_st[1usize] = 0xbb67ae85u32
    ipad_st[2usize] = 0x3c6ef372u32; ipad_st[3usize] = 0xa54ff53au32
    ipad_st[4usize] = 0x510e527fu32; ipad_st[5usize] = 0x9b05688cu32
    ipad_st[6usize] = 0x1f83d9abu32; ipad_st[7usize] = 0x5be0cd19u32
    opad_st[0usize] = 0x6a09e667u32; opad_st[1usize] = 0xbb67ae85u32
    opad_st[2usize] = 0x3c6ef372u32; opad_st[3usize] = 0xa54ff53au32
    opad_st[4usize] = 0x510e527fu32; opad_st[5usize] = 0x9b05688cu32
    opad_st[6usize] = 0x1f83d9abu32; opad_st[7usize] = 0x5be0cd19u32
    sha256_compress(ipad_st, &ipad_blk[0usize..64usize], 0usize)
    sha256_compress(opad_st, &opad_blk[0usize..64usize], 0usize)

    let is0: u32 = ipad_st[0usize]; let is1: u32 = ipad_st[1usize]
    let is2: u32 = ipad_st[2usize]; let is3: u32 = ipad_st[3usize]
    let is4: u32 = ipad_st[4usize]; let is5: u32 = ipad_st[5usize]
    let is6: u32 = ipad_st[6usize]; let is7: u32 = ipad_st[7usize]
    let os0: u32 = opad_st[0usize]; let os1: u32 = opad_st[1usize]
    let os2: u32 = opad_st[2usize]; let os3: u32 = opad_st[3usize]
    let os4: u32 = opad_st[4usize]; let os5: u32 = opad_st[5usize]
    let os6: u32 = opad_st[6usize]; let os7: u32 = opad_st[7usize]

    // U1 = HMAC(pw, salt || INT(1)) reusing ipad_st & opad_st directly (zero region alloc for slen <= 60)
    st[0usize] = is0; st[1usize] = is1; st[2usize] = is2; st[3usize] = is3
    st[4usize] = is4; st[5usize] = is5; st[6usize] = is6; st[7usize] = is7
    if slen <= 60usize {
      let mut sb = [
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
        0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
      ]
      copy_bytes(&mut sb[0usize..64usize], 0usize, salt, soff, slen)
      write_u32_be(&mut sb[0usize..64usize], slen, 1u32)
      sha256_finish_stream(st, &sb[0usize..64usize], 0usize, slen + 4usize, 64usize)
    } else {
      region _r {
        let mut sb = alloc<u8>(slen + 4usize) in _r
        copy_bytes(sb, 0usize, salt, soff, slen)
        write_u32_be(sb, slen, 1u32)
        sha256_finish_stream(st, sb, 0usize, slen + 4usize, 64usize)
      }
    }
    let mut h0: u32 = st[0usize]; let mut h1: u32 = st[1usize]
    let mut h2: u32 = st[2usize]; let mut h3: u32 = st[3usize]
    let mut h4: u32 = st[4usize]; let mut h5: u32 = st[5usize]
    let mut h6: u32 = st[6usize]; let mut h7: u32 = st[7usize]
    st[0usize] = os0; st[1usize] = os1; st[2usize] = os2; st[3usize] = os3
    st[4usize] = os4; st[5usize] = os5; st[6usize] = os6; st[7usize] = os7
    sha256_compress64(st, h0, h1, h2, h3, h4, h5, h6, h7, 0x80000000u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 768u32)

    let mut u0: u32 = st[0usize]; let mut u1: u32 = st[1usize]
    let mut u2: u32 = st[2usize]; let mut u3: u32 = st[3usize]
    let mut u4: u32 = st[4usize]; let mut u5: u32 = st[5usize]
    let mut u6: u32 = st[6usize]; let mut u7: u32 = st[7usize]

    let mut a0: u32 = u0; let mut a1: u32 = u1; let mut a2: u32 = u2; let mut a3: u32 = u3
    let mut a4: u32 = u4; let mut a5: u32 = u5; let mut a6: u32 = u6; let mut a7: u32 = u7

    let mut it: u32 = 1u32
    while it < iters {
      st[0usize] = is0; st[1usize] = is1; st[2usize] = is2; st[3usize] = is3
      st[4usize] = is4; st[5usize] = is5; st[6usize] = is6; st[7usize] = is7
      sha256_compress64(st, u0, u1, u2, u3, u4, u5, u6, u7, 0x80000000u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 768u32)
      h0 = st[0usize]; h1 = st[1usize]; h2 = st[2usize]; h3 = st[3usize]
      h4 = st[4usize]; h5 = st[5usize]; h6 = st[6usize]; h7 = st[7usize]

      st[0usize] = os0; st[1usize] = os1; st[2usize] = os2; st[3usize] = os3
      st[4usize] = os4; st[5usize] = os5; st[6usize] = os6; st[7usize] = os7
      sha256_compress64(st, h0, h1, h2, h3, h4, h5, h6, h7, 0x80000000u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 768u32)
      u0 = st[0usize]; u1 = st[1usize]; u2 = st[2usize]; u3 = st[3usize]
      u4 = st[4usize]; u5 = st[5usize]; u6 = st[6usize]; u7 = st[7usize]

      a0 = a0 ^ u0; a1 = a1 ^ u1; a2 = a2 ^ u2; a3 = a3 ^ u3
      a4 = a4 ^ u4; a5 = a5 ^ u5; a6 = a6 ^ u6; a7 = a7 ^ u7
      it = it + 1u32
    }
    write_u32_be(out32, ooff + 0usize, a0)
    write_u32_be(out32, ooff + 4usize, a1)
    write_u32_be(out32, ooff + 8usize, a2)
    write_u32_be(out32, ooff + 12usize, a3)
    write_u32_be(out32, ooff + 16usize, a4)
    write_u32_be(out32, ooff + 20usize, a5)
    write_u32_be(out32, ooff + 24usize, a6)
    write_u32_be(out32, ooff + 28usize, a7)
  }
}

// ============================================================================
// 5. RFC 5802 / RFC 7677 SCRAM-SHA-256 Computation & Verification
// ============================================================================

fn scram_compute_proofs(
  pw: &[u8], pwlen: usize,
  salt: &[u8], slen: usize,
  iters: u32,
  c_first_bare: &[u8], cfb_len: usize,
  s_first: &[u8], sf_len: usize,
  c_final_wo: &[u8], cfw_len: usize,
  out_client_proof: &mut [u8],
  out_server_sig: &mut [u8],
  out_stored_key: &mut [u8]
) -> () {
  region _r {
    let mut salted = alloc<u8>(32usize) in _r
    pbkdf2_hmac_sha256(pw, 0usize, pwlen, salt, 0usize, slen, iters, salted, 0usize)

    let mut lbl_c = alloc<u8>(16usize) in _r
    let lc: usize = fill_str_buf(lbl_c, "Client Key")
    let mut client_key = alloc<u8>(32usize) in _r
    hmac_sha256(salted, 0usize, 32usize, lbl_c, 0usize, lc, client_key, 0usize)

    sha256(client_key, 0usize, 32usize, out_stored_key, 0usize)

    let mut lbl_s = alloc<u8>(16usize) in _r
    let ls: usize = fill_str_buf(lbl_s, "Server Key")
    let mut server_key = alloc<u8>(32usize) in _r
    hmac_sha256(salted, 0usize, 32usize, lbl_s, 0usize, ls, server_key, 0usize)

    let am_len: usize = cfb_len + 1usize + sf_len + 1usize + cfw_len
    let mut auth_msg = alloc<u8>(am_len + 4usize) in _r
    let mut p: usize = 0usize
    p = append_bytes(auth_msg, p, c_first_bare, 0usize, cfb_len)
    p = append_byte(auth_msg, p, 44u8)
    p = append_bytes(auth_msg, p, s_first, 0usize, sf_len)
    p = append_byte(auth_msg, p, 44u8)
    p = append_bytes(auth_msg, p, c_final_wo, 0usize, cfw_len)

    let mut client_sig = alloc<u8>(32usize) in _r
    hmac_sha256(out_stored_key, 0usize, 32usize, auth_msg, 0usize, p, client_sig, 0usize)
    for i in 0usize..32usize {
      out_client_proof[i] = client_key[i] ^ client_sig[i]
    }
    hmac_sha256(server_key, 0usize, 32usize, auth_msg, 0usize, p, out_server_sig, 0usize)
  }
}

fn scram_verify_client_proof(
  stored_key: &[u8],
  auth_msg: &[u8], am_len: usize,
  client_proof: &[u8]
) -> bool {
  let mut client_sig = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut rec_ck = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut rec_sk = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  hmac_sha256(stored_key, 0usize, 32usize, auth_msg, 0usize, am_len, &mut client_sig[0usize..32usize], 0usize)
  if client_proof.len() >= 32usize {
    for i in 0usize..32usize {
      rec_ck[i] = client_proof[i] ^ client_sig[i]
    }
  }
  sha256(&rec_ck[0usize..32usize], 0usize, 32usize, &mut rec_sk[0usize..32usize], 0usize)
  ct_bytes_eq(&rec_sk[0usize..32usize], 0usize, stored_key, 0usize, 32usize)
}

// ============================================================================
// 6. PostgreSQL Text & Binary OID Codecs (bool, bytea, int8, int4, text, float8)
// ============================================================================

fn encode_f64_text(v: f64, dst: &mut [u8], off: usize) -> usize {
  // Deterministic 3-decimal fixed-point representation matching C++20 and Python 3
  let mut p: usize = off
  let mut x: f64 = v
  if x < 0.0f64 {
    p = append_byte(dst, p, 45u8)
    x = 0.0f64 - x
  }
  let scaled: u64 = (x * 1000.0f64 + 0.5f64) as u64
  let whole: u64 = scaled / 1000u64
  let frac: u64 = scaled % 1000u64
  p = append_u64_dec(dst, p, whole)
  p = append_byte(dst, p, 46u8)
  p = append_byte(dst, p, (48u64 + (frac / 100u64)) as u8)
  p = append_byte(dst, p, (48u64 + ((frac / 10u64) % 10u64)) as u8)
  p = append_byte(dst, p, (48u64 + (frac % 10u64)) as u8)
  p - off
}

fn validate_oid_value(oid: u32, fmt: u16, buf: &[u8], off: usize, len: usize, h_in: u64) -> i64 {
  // Returns >= 0 (mixed digest bits) on success, or negative error code on failure.
  if !is_known_oid(oid) { return ERR_UNKNOWN_OID as i64 }
  if off + len > buf.len { return ERR_TRUNCATED as i64 }
  if fmt != 0u16 && fmt != 1u16 { return ERR_BAD_VALUE as i64 }

  if fmt == 1u16 {
    // Binary format
    if oid == OID_BOOL {
      if len != 1usize { return ERR_BAD_PGCOPY_FIELD as i64 }
      let b: u8 = buf[off]
      if b != 0u8 && b != 1u8 { return ERR_BAD_VALUE as i64 }
      return (fnv1a_u64(h_in, b as u64) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_INT4 {
      if len != 4usize { return ERR_BAD_PGCOPY_FIELD as i64 }
      let v: u32 = read_u32_be(buf, off)
      return (fnv1a_u64(h_in, v as u64) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_INT8 {
      if len != 8usize { return ERR_BAD_PGCOPY_FIELD as i64 }
      let v: u64 = read_u64_be(buf, off)
      return (fnv1a_u64(h_in, v) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_FLOAT8 {
      if len != 8usize { return ERR_BAD_PGCOPY_FIELD as i64 }
      let bits: u64 = read_u64_be(buf, off)
      let f: f64 = bitcast_u64_f64(bits)
      let bits2: u64 = bitcast_f64_u64(f)
      return (fnv1a_u64(h_in, bits2) & 0x7fffffffffffffffu64) as i64
    }
    // TEXT / BYTEA binary
    return (fnv1a_bytes(h_in, buf, off, len) & 0x7fffffffffffffffu64) as i64
  } else {
    // Text format
    if oid == OID_BOOL {
      if len != 1usize || (buf[off] != 116u8 && buf[off] != 102u8) { return ERR_BAD_VALUE as i64 }
      return (fnv1a_u64(h_in, buf[off] as u64) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_INT4 {
      let mut iv = [0i64]
      if !parse_i64_slice(buf, off, len, &mut iv[0usize..1usize]) { return ERR_BAD_VALUE as i64 }
      if iv[0usize] < -2147483648i64 || iv[0usize] > 2147483647i64 { return ERR_BAD_VALUE as i64 }
      return (fnv1a_u64(h_in, iv[0usize] as u64) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_INT8 {
      let mut iv = [0i64]
      if !parse_i64_slice(buf, off, len, &mut iv[0usize..1usize]) { return ERR_BAD_VALUE as i64 }
      return (fnv1a_u64(h_in, iv[0usize] as u64) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_BYTEA {
      if len < 2usize || buf[off] != 92u8 || buf[off + 1usize] != 120u8 || ((len - 2usize) & 1usize) != 0usize {
        return ERR_BAD_VALUE as i64
      }
      let mut k: usize = 2usize
      while k < len {
        if parse_hex_val(buf[off + k]) < 0i32 { return ERR_BAD_VALUE as i64 }
        k = k + 1usize
      }
      return (fnv1a_bytes(h_in, buf, off, len) & 0x7fffffffffffffffu64) as i64
    }
    if oid == OID_FLOAT8 {
      if len == 0usize { return ERR_BAD_VALUE as i64 }
      let mut k: usize = 0usize
      if buf[off] == 45u8 { k = 1usize }
      let mut digits: usize = 0usize
      let mut dots: usize = 0usize
      while k < len {
        let c: u8 = buf[off + k]
        if c >= 48u8 && c <= 57u8 { digits = digits + 1usize }
        else if c == 46u8 { dots = dots + 1usize }
        else { return ERR_BAD_VALUE as i64 }
        k = k + 1usize
      }
      if digits == 0usize || dots > 1usize { return ERR_BAD_VALUE as i64 }
      return (fnv1a_bytes(h_in, buf, off, len) & 0x7fffffffffffffffu64) as i64
    }
    // TEXT
    return (fnv1a_bytes(h_in, buf, off, len) & 0x7fffffffffffffffu64) as i64
  }
}

// ============================================================================
// 7. Binary COPY (PGCOPY\n\377\r\n\0) Encoder & Strict Decoder
// ============================================================================

fn write_pgcopy_signature(buf: &mut [u8], pos: usize) -> usize {
  if pos + 11usize > buf.len { return pos }
  buf[pos + 0usize] = 80u8   // 'P'
  buf[pos + 1usize] = 71u8   // 'G'
  buf[pos + 2usize] = 67u8   // 'C'
  buf[pos + 3usize] = 79u8   // 'O'
  buf[pos + 4usize] = 80u8   // 'P'
  buf[pos + 5usize] = 89u8   // 'Y'
  buf[pos + 6usize] = 10u8   // '\n'
  buf[pos + 7usize] = 255u8  // '\377'
  buf[pos + 8usize] = 13u8   // '\r'
  buf[pos + 9usize] = 10u8   // '\n'
  buf[pos + 10usize] = 0u8   // '\0'
  pos + 11usize
}

fn check_pgcopy_signature(buf: &[u8], off: usize) -> bool {
  if off + 11usize > buf.len { return false }
  buf[off + 0usize] == 80u8 && buf[off + 1usize] == 71u8 &&
  buf[off + 2usize] == 67u8 && buf[off + 3usize] == 79u8 &&
  buf[off + 4usize] == 80u8 && buf[off + 5usize] == 89u8 &&
  buf[off + 6usize] == 10u8 && buf[off + 7usize] == 255u8 &&
  buf[off + 8usize] == 13u8 && buf[off + 9usize] == 10u8 &&
  buf[off + 10usize] == 0u8
}

fn encode_pgcopy_batch(seed: u64, n_rows: usize, out: &mut [u8], off: usize) -> usize {
  let mut p: usize = off
  p = write_pgcopy_signature(out, p)
  p = append_u32_be(out, p, 0u32)  // flags
  p = append_u32_be(out, p, 0u32)  // ext_len

  let mut r: usize = 0usize
  while r < n_rows {
    p = append_u16_be(out, p, 6u16) // 6 columns: int4, int8, float8, bool, text, bytea
    // col 0: int4
    let v_i4: i32 = ((seed as i32) * 17i32 + (r as i32) * 101i32 - 500i32)
    p = append_u32_be(out, p, 4u32)
    p = append_u32_be(out, p, v_i4 as u32)
    // col 1: int8
    let v_i8: i64 = ((seed as i64) * 1000003i64 + (r as i64) * 99991i64)
    p = append_u32_be(out, p, 8u32)
    p = append_u64_be(out, p, v_i8 as u64)
    // col 2: float8 (exact binary IEEE-754)
    let v_f8: f64 = ((r as f64) * 12.25f64) - 6.125f64 + ((seed % 16u64) as f64) * 0.5f64
    p = append_u32_be(out, p, 8u32)
    p = append_u64_be(out, p, bitcast_f64_u64(v_f8))
    // col 3: bool
    let v_bool: u8 = if ((r + (seed as usize)) & 1usize) == 0usize { 1u8 } else { 0u8 }
    p = append_u32_be(out, p, 1u32)
    p = append_byte(out, p, v_bool)
    // col 4: text (NULL on row % 4 == 3)
    if (r & 3usize) == 3usize {
      p = append_u32_be(out, p, 0xffffffffu32) // SQL NULL (-1)
    } else {
      let mut ttmp = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
      let mut tl: usize = append_str(&mut ttmp[0usize..24usize], 0usize, "row_")
      tl = append_u64_dec(&mut ttmp[0usize..24usize], tl, r as u64)
      tl = append_str(&mut ttmp[0usize..24usize], tl, "_s")
      tl = append_u64_dec(&mut ttmp[0usize..24usize], tl, seed % 997u64)
      p = append_u32_be(out, p, tl as u32)
      p = append_bytes(out, p, &ttmp[0usize..24usize], 0usize, tl)
    }
    // col 5: bytea (4 raw bytes)
    p = append_u32_be(out, p, 4u32)
    p = append_byte(out, p, ((seed + (r as u64) * 3u64) & 255u64) as u8)
    p = append_byte(out, p, ((seed * 5u64 + (r as u64) * 7u64) & 255u64) as u8)
    p = append_byte(out, p, 0xa5u8)
    p = append_byte(out, p, ((r as u64) & 255u64) as u8)
    r = r + 1usize
  }
  // Trailer: i16 -1 (0xffff)
  p = append_u16_be(out, p, 0xffffu16)
  p - off
}

fn decode_verify_pgcopy(
  buf: &[u8], off: usize, len: usize,
  col_oids: &[u32], n_cols: usize,
  out_rows: &mut [u64], out_dig: &mut [u64]
) -> i32 {
  if len < 21usize || off + len > buf.len { return ERR_BAD_PGCOPY_HDR }
  if !check_pgcopy_signature(buf, off) { return ERR_BAD_PGCOPY_HDR }
  let flags: u32 = read_u32_be(buf, off + 11usize)
  // Bits 16..31 are critical flags; bits 17..31 must be 0, and bit 16 (OIDs) is unsupported here
  if (flags & 0xffff0000u32) != 0u32 { return ERR_BAD_PGCOPY_HDR }
  let ext_len: u32 = read_u32_be(buf, off + 15usize)
  let mut p: usize = off + 19usize
  let end: usize = off + len
  if (ext_len as usize) > end - p { return ERR_TRUNCATED }
  p = p + (ext_len as usize)

  let mut rows: u64 = 0u64
  let mut h: u64 = FNV_OFFSET
  let mut saw_trailer: bool = false
  while p < end {
    if end - p < 2usize { return ERR_TRUNCATED }
    let fc: u16 = read_u16_be(buf, p)
    p = p + 2usize
    if fc == 0xffffu16 {
      saw_trailer = true
      break
    }
    if (fc as usize) != n_cols { return ERR_BAD_PGCOPY_FIELD }
    let mut ci: usize = 0usize
    while ci < n_cols {
      if end - p < 4usize { return ERR_TRUNCATED }
      let flen_u: u32 = read_u32_be(buf, p)
      p = p + 4usize
      if flen_u == 0xffffffffu32 {
        // SQL NULL
        h = fnv1a_u64(h, 0xffffffffffffffffu64)
      } else {
        let flen_i: i32 = flen_u as i32
        if flen_i < 0i32 { return ERR_BAD_PGCOPY_FIELD }
        let flen: usize = flen_i as usize
        if flen > end - p { return ERR_BAD_PGCOPY_FIELD }
        let vh: i64 = validate_oid_value(col_oids[ci], 1u16, buf, p, flen, h)
        if vh < 0i64 { return vh as i32 }
        h = fnv1a_u64(h, vh as u64)
        p = p + flen
      }
      ci = ci + 1usize
    }
    rows = rows + 1u64
  }
  if !saw_trailer || p != end { return ERR_BAD_PGCOPY_HDR }
  out_rows[0usize] = rows
  out_dig[0usize] = h
  PG_OK
}

// ============================================================================
// 8. PostgreSQL v3 Wire Transcript Builder & Strict Verifier
// ============================================================================

fn append_pg_msg_header(wire: &mut [u8], pos: usize, dir: u8, tag: u8) -> usize {
  let mut p: usize = append_byte(wire, pos, dir)
  p = append_byte(wire, p, tag)
  p = append_u32_be(wire, p, 0u32) // placeholder for length
  p
}

fn finish_pg_msg(wire: &mut [u8], hdr_pos: usize, end_pos: usize) -> usize {
  // hdr_pos points to 'dir'; tag is hdr_pos+1; len is hdr_pos+2..hdr_pos+6
  let msg_len: u32 = (end_pos - (hdr_pos + 2usize)) as u32
  write_u32_be(wire, hdr_pos + 2usize, msg_len)
  end_pos
}

fn derive_session_password(seed: u64, dst: &mut [u8]) -> usize {
  let mut p: usize = append_str(dst, 0usize, "pg_phase_pw_")
  p = append_hex_u64(dst, p, seed ^ 0x51a7c3912b4d6e8fu64)
  p
}

fn build_session_transcript(seed: u64, wire: &mut [u8]) -> usize {
  region sr {
    let mut p: usize = 0usize
    // 8-byte transcript header: "PGW3" + u32 seed
    p = append_str(wire, p, "PGW3")
    p = append_u32_be(wire, p, (seed & 0xffffffffu64) as u32)

    // 1. Client SSLRequest (dir='C', len=8, code=80877103)
    p = append_byte(wire, p, 67u8) // 'C'
    p = append_u32_be(wire, p, 8u32)
    p = append_u32_be(wire, p, PG_SSL_REQUEST)
    // Server SSL response: 'N' (dir='S', byte='N')
    p = append_byte(wire, p, 83u8) // 'S'
    p = append_byte(wire, p, 78u8) // 'N'

    // 2. Client StartupMessage (dir='C', len, proto=196608, k/v pairs, \0)
    let st_pos: usize = p
    p = append_byte(wire, p, 67u8) // 'C'
    p = append_u32_be(wire, p, 0u32) // placeholder len
    p = append_u32_be(wire, p, PG_PROTO_V30)
    p = append_cstr(wire, p, "user")
    p = append_cstr(wire, p, "phase_admin")
    p = append_cstr(wire, p, "database")
    p = append_cstr(wire, p, "quantum_db")
    p = append_cstr(wire, p, "application_name")
    p = append_cstr(wire, p, "phase_pgwire")
    p = append_cstr(wire, p, "client_encoding")
    p = append_cstr(wire, p, "UTF8")
    p = append_byte(wire, p, 0u8)
    write_u32_be(wire, st_pos + 1usize, (p - (st_pos + 1usize)) as u32)

    // 3. Server AuthenticationSASL ('R', 10, "SCRAM-SHA-256\0\0")
    let mut mh: usize = p
    p = append_pg_msg_header(wire, p, 83u8, 82u8)
    p = append_u32_be(wire, p, AUTH_SASL)
    p = append_cstr(wire, p, "SCRAM-SHA-256")
    p = append_byte(wire, p, 0u8)
    p = finish_pg_msg(wire, mh, p)

    // 4. SCRAM-SHA-256 Handshake (RFC 5802 / RFC 7677, 4096 PBKDF2 iters)
    let mut pw = alloc<u8>(64usize) in sr
    let pwlen: usize = derive_session_password(seed, pw)

    let mut c_nonce = alloc<u8>(32usize) in sr
    let mut cnl: usize = append_str(c_nonce, 0usize, "cn")
    cnl = append_hex_u64(c_nonce, cnl, seed ^ 0x1122334455667788u64)

    let mut s_nonce = alloc<u8>(32usize) in sr
    let mut snl: usize = append_str(s_nonce, 0usize, "sn")
    snl = append_hex_u64(s_nonce, snl, (seed * 1315423911u64) ^ 0x99aabbccddeeff00u64)

    let mut salt = alloc<u8>(16usize) in sr
    write_u64_be(salt, 0usize, seed ^ 0xa5a5a5a55a5a5a5au64)
    write_u64_be(salt, 8usize, (wrapping_mul(seed, 6364136223846793005u64)) + 1442695040888963407u64)
    let mut salt_b64 = alloc<u8>(32usize) in sr
    let salt_b64_len: usize = b64_encode(salt, 0usize, 16usize, salt_b64, 0usize)

    // client-first-bare: "n=phase_admin,r=<c_nonce>"
    let mut c_first_bare = alloc<u8>(64usize) in sr
    let mut cfbl: usize = append_str(c_first_bare, 0usize, "n=phase_admin,r=")
    cfbl = append_bytes(c_first_bare, cfbl, c_nonce, 0usize, cnl)

    // client-first: "n,," + c_first_bare
    let mut c_first = alloc<u8>(80usize) in sr
    let mut cfl: usize = append_str(c_first, 0usize, "n,,")
    cfl = append_bytes(c_first, cfl, c_first_bare, 0usize, cfbl)

    // Client SASLInitialResponse ('p')
    mh = p
    p = append_pg_msg_header(wire, p, 67u8, 112u8)
    p = append_cstr(wire, p, "SCRAM-SHA-256")
    p = append_u32_be(wire, p, cfl as u32)
    p = append_bytes(wire, p, c_first, 0usize, cfl)
    p = finish_pg_msg(wire, mh, p)

    // server-first: "r=<c_nonce><s_nonce>,s=<salt_b64>,i=4096"
    let mut s_first = alloc<u8>(128usize) in sr
    let mut sfl: usize = append_str(s_first, 0usize, "r=")
    sfl = append_bytes(s_first, sfl, c_nonce, 0usize, cnl)
    sfl = append_bytes(s_first, sfl, s_nonce, 0usize, snl)
    sfl = append_str(s_first, sfl, ",s=")
    sfl = append_bytes(s_first, sfl, salt_b64, 0usize, salt_b64_len)
    sfl = append_str(s_first, sfl, ",i=4096")

    // Server AuthenticationSASLContinue ('R', 11)
    mh = p
    p = append_pg_msg_header(wire, p, 83u8, 82u8)
    p = append_u32_be(wire, p, AUTH_SASL_CONTINUE)
    p = append_bytes(wire, p, s_first, 0usize, sfl)
    p = finish_pg_msg(wire, mh, p)

    // client-final-without-proof: "c=biws,r=<c_nonce><s_nonce>"
    let mut c_final_wo = alloc<u8>(96usize) in sr
    let mut cfwl: usize = append_str(c_final_wo, 0usize, "c=biws,r=")
    cfwl = append_bytes(c_final_wo, cfwl, c_nonce, 0usize, cnl)
    cfwl = append_bytes(c_final_wo, cfwl, s_nonce, 0usize, snl)

    let mut c_proof = alloc<u8>(32usize) in sr
    let mut s_sig = alloc<u8>(32usize) in sr
    let mut stored_k = alloc<u8>(32usize) in sr
    scram_compute_proofs(
      pw, pwlen, salt, 16usize, SCRAM_ITERS,
      c_first_bare, cfbl, s_first, sfl, c_final_wo, cfwl,
      c_proof, s_sig, stored_k
    )

    let mut proof_b64 = alloc<u8>(64usize) in sr
    let pb64l: usize = b64_encode(c_proof, 0usize, 32usize, proof_b64, 0usize)
    let mut sig_b64 = alloc<u8>(64usize) in sr
    let sb64l: usize = b64_encode(s_sig, 0usize, 32usize, sig_b64, 0usize)

    // Client SASLResponse ('p', client-final)
    mh = p
    p = append_pg_msg_header(wire, p, 67u8, 112u8)
    p = append_bytes(wire, p, c_final_wo, 0usize, cfwl)
    p = append_str(wire, p, ",p=")
    p = append_bytes(wire, p, proof_b64, 0usize, pb64l)
    p = finish_pg_msg(wire, mh, p)

    // Server AuthenticationSASLFinal ('R', 12, "v=<sig_b64>")
    mh = p
    p = append_pg_msg_header(wire, p, 83u8, 82u8)
    p = append_u32_be(wire, p, AUTH_SASL_FINAL)
    p = append_str(wire, p, "v=")
    p = append_bytes(wire, p, sig_b64, 0usize, sb64l)
    p = finish_pg_msg(wire, mh, p)

    // Server AuthenticationOk ('R', 0)
    mh = p
    p = append_pg_msg_header(wire, p, 83u8, 82u8)
    p = append_u32_be(wire, p, AUTH_OK)
    p = finish_pg_msg(wire, mh, p)

    // 5. Server ParameterStatus ('S') x4 + BackendKeyData ('K') + ReadyForQuery ('Z', 'I')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 83u8)
    p = append_cstr(wire, p, "server_version"); p = append_cstr(wire, p, "16.4")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 83u8)
    p = append_cstr(wire, p, "server_encoding"); p = append_cstr(wire, p, "UTF8")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 83u8)
    p = append_cstr(wire, p, "integer_datetimes"); p = append_cstr(wire, p, "on")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 83u8)
    p = append_cstr(wire, p, "TimeZone"); p = append_cstr(wire, p, "UTC")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 75u8) // 'K' BackendKeyData
    p = append_u32_be(wire, p, 4200u32 + ((seed & 1023u64) as u32))
    p = append_u32_be(wire, p, ((wrapping_mul(seed, 2654435761u64)) & 0xffffffffu64) as u32)
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 90u8) // 'Z' ReadyForQuery 'I'
    p = append_byte(wire, p, 73u8)
    p = finish_pg_msg(wire, mh, p)

    // 6. Extended Query Protocol: Parse + Bind + Describe + Execute + Flush + Sync
    // Client Parse ('P')
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 80u8)
    p = append_cstr(wire, p, "stmt_metrics")
    p = append_cstr(wire, p, "SELECT id, ts, score, ok, label, raw FROM metrics WHERE id >= $1 AND ok = $2")
    p = append_u16_be(wire, p, 2u16)
    p = append_u32_be(wire, p, OID_INT4)
    p = append_u32_be(wire, p, OID_BOOL)
    p = finish_pg_msg(wire, mh, p)

    // Client Bind ('B') - param 0 binary int4, param 1 text bool; result formats mixed text & binary
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 66u8)
    p = append_cstr(wire, p, "portal_m1")
    p = append_cstr(wire, p, "stmt_metrics")
    p = append_u16_be(wire, p, 2u16) // 2 param format codes
    p = append_u16_be(wire, p, 1u16) // binary int4
    p = append_u16_be(wire, p, 0u16) // text bool
    p = append_u16_be(wire, p, 2u16) // 2 param values
    p = append_u32_be(wire, p, 4u32)
    p = append_u32_be(wire, p, (seed & 0xffffu64) as u32)
    p = append_u32_be(wire, p, 1u32)
    p = append_byte(wire, p, 116u8) // 't'
    p = append_u16_be(wire, p, 6u16) // 6 result format codes (alternating text/binary)
    p = append_u16_be(wire, p, 0u16) // col 0 int4 text
    p = append_u16_be(wire, p, 1u16) // col 1 int8 binary
    p = append_u16_be(wire, p, 0u16) // col 2 float8 text
    p = append_u16_be(wire, p, 1u16) // col 3 bool binary
    p = append_u16_be(wire, p, 0u16) // col 4 text text
    p = append_u16_be(wire, p, 0u16) // col 5 bytea text (\x...)
    p = finish_pg_msg(wire, mh, p)

    // Client Describe ('D', 'P', "portal_m1")
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 68u8)
    p = append_byte(wire, p, 80u8)
    p = append_cstr(wire, p, "portal_m1")
    p = finish_pg_msg(wire, mh, p)

    // Client Execute ('E', "portal_m1", max_rows=0)
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 69u8)
    p = append_cstr(wire, p, "portal_m1")
    p = append_u32_be(wire, p, 0u32)
    p = finish_pg_msg(wire, mh, p)

    // Client Flush ('H') & Sync ('S')
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 72u8); p = finish_pg_msg(wire, mh, p)
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 83u8); p = finish_pg_msg(wire, mh, p)

    // Server ParseComplete ('1'), BindComplete ('2'), ParameterDescription ('t')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 49u8); p = finish_pg_msg(wire, mh, p)
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 50u8); p = finish_pg_msg(wire, mh, p)
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 116u8)
    p = append_u16_be(wire, p, 2u16)
    p = append_u32_be(wire, p, OID_INT4)
    p = append_u32_be(wire, p, OID_BOOL)
    p = finish_pg_msg(wire, mh, p)

    // Server RowDescription ('T') - 6 columns with text & binary format codes
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 84u8)
    p = append_u16_be(wire, p, 6u16)
    let cnames = ["id", "ts", "score", "ok", "label", "raw"]
    let coids = [OID_INT4, OID_INT8, OID_FLOAT8, OID_BOOL, OID_TEXT, OID_BYTEA]
    let csizes = [4u16, 8u16, 8u16, 1u16, 65535u16, 65535u16]
    let cfmts = [0u16, 1u16, 0u16, 1u16, 0u16, 0u16]
    for ci in 0usize..6usize {
      p = append_cstr(wire, p, cnames[ci])
      p = append_u32_be(wire, p, 16384u32) // table_oid
      p = append_u16_be(wire, p, (ci + 1usize) as u16) // attnum
      p = append_u32_be(wire, p, coids[ci])
      p = append_u16_be(wire, p, csizes[ci])
      p = append_u32_be(wire, p, 0xffffffffu32) // typmod -1
      p = append_u16_be(wire, p, cfmts[ci])
    }
    p = finish_pg_msg(wire, mh, p)

    // Server DataRow ('D') x4 rows
    let mut ftmp = alloc<u8>(64usize) in sr
    for ri in 0usize..4usize {
      mh = p; p = append_pg_msg_header(wire, p, 83u8, 68u8)
      p = append_u16_be(wire, p, 6u16)
      // col 0: int4 text
      let iv4: i64 = ((seed % 1000u64) as i64) * 10i64 + (ri as i64) - 50i64
      let l0: usize = append_i64_dec(ftmp, 0usize, iv4)
      p = append_u32_be(wire, p, l0 as u32)
      p = append_bytes(wire, p, ftmp, 0usize, l0)
      // col 1: int8 binary
      let iv8: u64 = 1700000000000u64 + seed * 1000u64 + (ri as u64) * 37u64
      p = append_u32_be(wire, p, 8u32)
      p = append_u64_be(wire, p, iv8)
      // col 2: float8 text
      let fv: f64 = ((ri as f64) * 3.125f64) - 1.5f64 + ((seed % 7u64) as f64) * 0.25f64
      let l2: usize = encode_f64_text(fv, ftmp, 0usize)
      p = append_u32_be(wire, p, l2 as u32)
      p = append_bytes(wire, p, ftmp, 0usize, l2)
      // col 3: bool binary
      p = append_u32_be(wire, p, 1u32)
      p = append_byte(wire, p, if (ri & 1usize) == 0usize { 1u8 } else { 0u8 })
      // col 4: text (NULL on ri == 2)
      if ri == 2usize {
        p = append_u32_be(wire, p, 0xffffffffu32)
      } else {
        let mut l4: usize = append_str(ftmp, 0usize, "pg_row_")
        l4 = append_u64_dec(ftmp, l4, ri as u64)
        p = append_u32_be(wire, p, l4 as u32)
        p = append_bytes(wire, p, ftmp, 0usize, l4)
      }
      // col 5: bytea text (\x<hex>)
      let mut raw4 = [((seed + (ri as u64)) & 255u64) as u8, 0xdeu8, 0xadu8, ((ri as u64) * 17u64) as u8]
      let mut l5: usize = append_str(ftmp, 0usize, "\\x")
      l5 = append_hex_bytes(ftmp, l5, &raw4[0usize..4usize], 0usize, 4usize)
      p = append_u32_be(wire, p, l5 as u32)
      p = append_bytes(wire, p, ftmp, 0usize, l5)
      p = finish_pg_msg(wire, mh, p)
    }

    // Server CommandComplete ('C', "SELECT 4\0") + ReadyForQuery ('Z', 'T')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 67u8)
    p = append_cstr(wire, p, "SELECT 4")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 90u8)
    p = append_byte(wire, p, 84u8) // 'T' in transaction
    p = finish_pg_msg(wire, mh, p)

    // 7. ErrorResponse ('E') SQLSTATE + ReadyForQuery('E') -> Client Sync('S') -> ReadyForQuery('I')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 69u8)
    p = append_byte(wire, p, 83u8); p = append_cstr(wire, p, "ERROR")
    p = append_byte(wire, p, 86u8); p = append_cstr(wire, p, "ERROR")
    p = append_byte(wire, p, 67u8); p = append_cstr(wire, p, "22P02")
    p = append_byte(wire, p, 77u8); p = append_cstr(wire, p, "invalid input syntax for type integer")
    p = append_byte(wire, p, 0u8)
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 90u8)
    p = append_byte(wire, p, 69u8) // 'E' failed transaction
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 67u8, 83u8); p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 90u8)
    p = append_byte(wire, p, 73u8) // 'I' idle
    p = finish_pg_msg(wire, mh, p)

    // 8. Binary COPY Protocol: CopyInResponse ('G') + CopyData ('d') + CopyDone ('c') + CommandComplete ('C')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 71u8) // 'G' CopyInResponse
    p = append_byte(wire, p, 1u8) // overall format = 1 (binary)
    p = append_u16_be(wire, p, 6u16)
    for _ci in 0usize..6usize { p = append_u16_be(wire, p, 1u16) }
    p = finish_pg_msg(wire, mh, p)

    // Client CopyData ('d') containing full PGCOPY binary stream (8 rows)
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 100u8)
    let copy_len: usize = encode_pgcopy_batch(seed, 8usize, wire, p)
    p = p + copy_len
    p = finish_pg_msg(wire, mh, p)

    // Client CopyDone ('c')
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 99u8); p = finish_pg_msg(wire, mh, p)

    // Server CommandComplete ('C', "COPY 8\0") + ReadyForQuery ('Z', 'I')
    mh = p; p = append_pg_msg_header(wire, p, 83u8, 67u8)
    p = append_cstr(wire, p, "COPY 8")
    p = finish_pg_msg(wire, mh, p)

    mh = p; p = append_pg_msg_header(wire, p, 83u8, 90u8)
    p = append_byte(wire, p, 73u8)
    p = finish_pg_msg(wire, mh, p)

    // Client Terminate ('X')
    mh = p; p = append_pg_msg_header(wire, p, 67u8, 88u8); p = finish_pg_msg(wire, mh, p)
    p
  }
}

fn find_cstr_end(buf: &[u8], off: usize, end: usize) -> i64 {
  let mut p: usize = off
  while p < end {
    if buf[p] == 0u8 { return p as i64 }
    p = p + 1usize
  }
  -1i64
}

fn verify_wire_transcript(wire: &[u8], wlen: usize, out_stats: &mut [u64]) -> i32 {
  // out_stats: [0]=digest, [1]=frames, [2]=data_rows, [3]=copy_rows
  if wlen < 8usize || wlen > wire.len { return ERR_TRUNCATED }
  if !bytes_eq_str(wire, 0usize, 4usize, "PGW3") { return ERR_BAD_PROTOCOL }
  let seed: u64 = read_u32_be(wire, 4usize) as u64

  region vr {
    let mut pw = alloc<u8>(64usize) in vr
    let pwlen: usize = derive_session_password(seed, pw)

    let mut c_first_bare = alloc<u8>(128usize) in vr
    let mut cfbl: usize = 0usize
    let mut s_first = alloc<u8>(256usize) in vr
    let mut sfl: usize = 0usize
    let mut c_final_wo = alloc<u8>(128usize) in vr
    let mut cfwl: usize = 0usize
    let mut stored_key = alloc<u8>(32usize) in vr
    let mut exp_server_sig = alloc<u8>(32usize) in vr
    let mut scram_stage: u32 = 0u32
    let mut saw_startup: bool = false
    let mut saw_auth_ok: bool = false
    let mut saw_copy: bool = false

    let mut col_oids = alloc<u32>(16usize) in vr
    let mut col_fmts = alloc<u16>(16usize) in vr
    let mut n_cols: usize = 0usize

    let mut p: usize = 8usize
    let mut frames: u64 = 0u64
    let mut data_rows: u64 = 0u64
    let mut copy_rows: u64 = 0u64
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, seed)

    // Phase 1: Optional SSLRequest + StartupMessage
    if p >= wlen { return ERR_TRUNCATED }
    // Check if first client frame is SSLRequest
    if wire[p] == 67u8 && p + 9usize <= wlen {
      let l0: u32 = read_u32_be(wire, p + 1usize)
      let code0: u32 = read_u32_be(wire, p + 5usize)
      if l0 == 8u32 && code0 == PG_SSL_REQUEST {
        p = p + 9usize
        frames = frames + 1u64
        h = fnv1a_u64(h, PG_SSL_REQUEST as u64)
        // Must be followed by server 'S' + ('N' or 'S')
        if p + 2usize > wlen || wire[p] != 83u8 { return ERR_TRUNCATED }
        let sr_b: u8 = wire[p + 1usize]
        if sr_b != 78u8 && sr_b != 83u8 { return ERR_BAD_PROTOCOL }
        p = p + 2usize
        frames = frames + 1u64
        h = fnv1a_u64(h, sr_b as u64)
      }
    }

    // StartupMessage (dir='C', len, proto=196608, params, \0)
    if p + 9usize > wlen || wire[p] != 67u8 { return ERR_TRUNCATED }
    let st_len: u32 = read_u32_be(wire, p + 1usize)
    if st_len < 8u32 || (st_len as usize) > MAX_FRAME { return ERR_OVERSIZED_LEN }
    if p + 1usize + (st_len as usize) > wlen { return ERR_TRUNCATED }
    let proto: u32 = read_u32_be(wire, p + 5usize)
    if proto != PG_PROTO_V30 { return ERR_BAD_PROTOCOL }
    let st_end: usize = p + 1usize + (st_len as usize)
    if wire[st_end - 1usize] != 0u8 { return ERR_TRUNCATED }
    let mut sp: usize = p + 9usize
    while sp + 1usize < st_end {
      let ke: i64 = find_cstr_end(wire, sp, st_end)
      if ke < 0i64 { return ERR_TRUNCATED }
      sp = (ke as usize) + 1usize
      let ve: i64 = find_cstr_end(wire, sp, st_end)
      if ve < 0i64 { return ERR_TRUNCATED }
      sp = (ve as usize) + 1usize
    }
    h = fnv1a_bytes(h, wire, p + 1usize, st_len as usize)
    p = st_end
    frames = frames + 1u64
    saw_startup = true

    // Phase 2: Standard tagged PG v3 messages
    while p < wlen {
      if p + 6usize > wlen { return ERR_TRUNCATED }
      let dir: u8 = wire[p]
      if dir != 67u8 && dir != 83u8 { return ERR_BAD_MSG_TYPE }
      let tag: u8 = wire[p + 1usize]
      let mlen: u32 = read_u32_be(wire, p + 2usize)
      if mlen < 4u32 || (mlen as usize) > MAX_FRAME { return ERR_OVERSIZED_LEN }
      let body_off: usize = p + 6usize
      let body_len: usize = (mlen as usize) - 4usize
      if body_off + body_len > wlen { return ERR_TRUNCATED }
      let body_end: usize = body_off + body_len

      frames = frames + 1u64
      h = fnv1a_u64(h, ((dir as u64) << 8u64) | (tag as u64))

      if dir == 83u8 {
        // Server -> Client
        if tag == 82u8 {
          // Authentication ('R')
          if body_len < 4usize { return ERR_TRUNCATED }
          let atype: u32 = read_u32_be(wire, body_off)
          if atype == AUTH_SASL {
            if scram_stage != 0u32 { return ERR_BAD_STATE }
            let me: i64 = find_cstr_end(wire, body_off + 4usize, body_end)
            if me < 0i64 || !bytes_eq_str(wire, body_off + 4usize, (me as usize) - (body_off + 4usize), "SCRAM-SHA-256") {
              return ERR_SCRAM_PROOF
            }
            scram_stage = 1u32
          } else if atype == AUTH_SASL_CONTINUE {
            if scram_stage != 2u32 { return ERR_BAD_STATE }
            sfl = body_len - 4usize
            if sfl == 0usize || sfl > 250usize { return ERR_SCRAM_PROOF }
            copy_bytes(s_first, 0usize, wire, body_off + 4usize, sfl)
            scram_stage = 3u32
          } else if atype == AUTH_SASL_FINAL {
            if scram_stage != 4u32 { return ERR_BAD_STATE }
            let sf_len: usize = body_len - 4usize
            if sf_len < 3usize || wire[body_off + 4usize] != 118u8 || wire[body_off + 5usize] != 61u8 {
              return ERR_SCRAM_SERVER_SIG
            }
            let mut got_sig = alloc<u8>(64usize) in vr
            let dl: i64 = b64_decode(wire, body_off + 6usize, sf_len - 2usize, got_sig, 0usize)
            if dl != 32i64 || !ct_bytes_eq(got_sig, 0usize, exp_server_sig, 0usize, 32usize) {
              return ERR_SCRAM_SERVER_SIG
            }
            scram_stage = 5u32
          } else if atype == AUTH_OK {
            if scram_stage != 5u32 { return ERR_BAD_STATE }
            saw_auth_ok = true
          } else {
            return ERR_BAD_MSG_TYPE
          }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 83u8 {
          // ParameterStatus ('S')
          let ke: i64 = find_cstr_end(wire, body_off, body_end)
          if ke < 0i64 { return ERR_TRUNCATED }
          let ve: i64 = find_cstr_end(wire, (ke as usize) + 1usize, body_end)
          if ve < 0i64 || (ve as usize) + 1usize != body_end { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 75u8 {
          // BackendKeyData ('K')
          if body_len != 8usize { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, 8usize)
        } else if tag == 90u8 {
          // ReadyForQuery ('Z')
          if body_len != 1usize { return ERR_TRUNCATED }
          let st_b: u8 = wire[body_off]
          if st_b != 73u8 && st_b != 84u8 && st_b != 69u8 { return ERR_BAD_STATE }
          h = fnv1a_u64(h, st_b as u64)
        } else if tag == 49u8 || tag == 50u8 {
          // ParseComplete ('1'), BindComplete ('2')
          if body_len != 0usize { return ERR_BAD_MSG_TYPE }
        } else if tag == 116u8 {
          // ParameterDescription ('t')
          if body_len < 2usize { return ERR_TRUNCATED }
          let np: usize = read_u16_be(wire, body_off) as usize
          if body_len != 2usize + np * 4usize { return ERR_TRUNCATED }
          for pi in 0usize..np {
            let oid: u32 = read_u32_be(wire, body_off + 2usize + pi * 4usize)
            if !is_known_oid(oid) { return ERR_UNKNOWN_OID }
            h = fnv1a_u64(h, oid as u64)
          }
        } else if tag == 84u8 {
          // RowDescription ('T')
          if body_len < 2usize { return ERR_TRUNCATED }
          let nc: usize = read_u16_be(wire, body_off) as usize
          if nc == 0usize || nc > 16usize { return ERR_OVERSIZED_LEN }
          let mut rp: usize = body_off + 2usize
          for ci in 0usize..nc {
            let ne: i64 = find_cstr_end(wire, rp, body_end)
            if ne < 0i64 { return ERR_TRUNCATED }
            rp = (ne as usize) + 1usize
            if rp + 18usize > body_end { return ERR_TRUNCATED }
            let oid: u32 = read_u32_be(wire, rp + 6usize)
            if !is_known_oid(oid) { return ERR_UNKNOWN_OID }
            let fmt: u16 = read_u16_be(wire, rp + 16usize)
            if fmt != 0u16 && fmt != 1u16 { return ERR_BAD_VALUE }
            col_oids[ci] = oid
            col_fmts[ci] = fmt
            rp = rp + 18usize
          }
          if rp != body_end { return ERR_TRUNCATED }
          n_cols = nc
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 68u8 {
          // DataRow ('D')
          if body_len < 2usize { return ERR_TRUNCATED }
          let nc: usize = read_u16_be(wire, body_off) as usize
          if nc != n_cols { return ERR_BAD_PGCOPY_FIELD }
          let mut dp: usize = body_off + 2usize
          for ci in 0usize..nc {
            if dp + 4usize > body_end { return ERR_TRUNCATED }
            let flen_u: u32 = read_u32_be(wire, dp)
            dp = dp + 4usize
            if flen_u == 0xffffffffu32 {
              h = fnv1a_u64(h, 0xffffffffffffffffu64)
            } else {
              let flen_i: i32 = flen_u as i32
              if flen_i < 0i32 || (flen_i as usize) > body_end - dp { return ERR_BAD_PGCOPY_FIELD }
              let flen: usize = flen_i as usize
              let vh: i64 = validate_oid_value(col_oids[ci], col_fmts[ci], wire, dp, flen, h)
              if vh < 0i64 { return vh as i32 }
              h = fnv1a_u64(h, vh as u64)
              dp = dp + flen
            }
          }
          if dp != body_end { return ERR_TRUNCATED }
          data_rows = data_rows + 1u64
        } else if tag == 67u8 {
          // CommandComplete ('C')
          let ce: i64 = find_cstr_end(wire, body_off, body_end)
          if ce < 0i64 || (ce as usize) + 1usize != body_end { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 69u8 {
          // ErrorResponse ('E') - require SQLSTATE ('C' 5 chars)
          let mut ep: usize = body_off
          let mut has_sqlstate: bool = false
          while ep < body_end {
            let ftype: u8 = wire[ep]
            ep = ep + 1usize
            if ftype == 0u8 { break }
            let fe: i64 = find_cstr_end(wire, ep, body_end)
            if fe < 0i64 { return ERR_TRUNCATED }
            if ftype == 67u8 && (fe as usize) - ep == 5usize { has_sqlstate = true }
            ep = (fe as usize) + 1usize
          }
          if !has_sqlstate || ep != body_end { return ERR_BAD_VALUE }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 71u8 || tag == 72u8 {
          // CopyInResponse ('G') / CopyOutResponse ('H')
          if body_len < 3usize { return ERR_TRUNCATED }
          let nc: usize = read_u16_be(wire, body_off + 1usize) as usize
          if body_len != 3usize + nc * 2usize { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else {
          return ERR_BAD_MSG_TYPE
        }
      } else {
        // Client -> Server
        if tag == 112u8 {
          // SASLInitialResponse or SASLResponse ('p')
          if scram_stage == 1u32 {
            // SASLInitialResponse
            let me: i64 = find_cstr_end(wire, body_off, body_end)
            if me < 0i64 { return ERR_TRUNCATED }
            let mp: usize = (me as usize) + 1usize
            if mp + 4usize > body_end { return ERR_TRUNCATED }
            let ilen: u32 = read_u32_be(wire, mp)
            if mp + 4usize + (ilen as usize) != body_end { return ERR_TRUNCATED }
            let cfo: usize = mp + 4usize
            if (ilen as usize) < 4usize || wire[cfo] != 110u8 || wire[cfo + 1usize] != 44u8 || wire[cfo + 2usize] != 44u8 {
              return ERR_SCRAM_PROOF
            }
            cfbl = (ilen as usize) - 3usize
            if cfbl > 120usize { return ERR_SCRAM_PROOF }
            copy_bytes(c_first_bare, 0usize, wire, cfo + 3usize, cfbl)
            scram_stage = 2u32
          } else if scram_stage == 3u32 {
            // SASLResponse: "c=biws,r=...,p=<b64>"
            // Find ",p="
            let mut p_idx: i64 = -1i64
            let mut k: usize = body_off
            while k + 3usize <= body_end {
              if wire[k] == 44u8 && wire[k + 1usize] == 112u8 && wire[k + 2usize] == 61u8 {
                p_idx = k as i64
                break
              }
              k = k + 1usize
            }
            if p_idx < 0i64 { return ERR_SCRAM_PROOF }
            cfwl = (p_idx as usize) - body_off
            if cfwl == 0usize || cfwl > 120usize { return ERR_SCRAM_PROOF }
            copy_bytes(c_final_wo, 0usize, wire, body_off, cfwl)
            let p_b64_off: usize = (p_idx as usize) + 3usize
            let p_b64_len: usize = body_end - p_b64_off
            let mut got_proof = alloc<u8>(64usize) in vr
            let pl: i64 = b64_decode(wire, p_b64_off, p_b64_len, got_proof, 0usize)
            if pl != 32i64 { return ERR_SCRAM_PROOF }

            // Parse salt (",s=") and iters (",i=") from s_first
            let mut s_pos: i64 = -1i64
            let mut i_pos: i64 = -1i64
            let mut j: usize = 0usize
            while j + 3usize <= sfl {
              if s_first[j] == 44u8 && s_first[j + 1usize] == 115u8 && s_first[j + 2usize] == 61u8 { s_pos = (j + 3usize) as i64 }
              if s_first[j] == 44u8 && s_first[j + 1usize] == 105u8 && s_first[j + 2usize] == 61u8 { i_pos = (j + 3usize) as i64 }
              j = j + 1usize
            }
            if s_pos < 0i64 || i_pos < 0i64 || i_pos <= s_pos + 3i64 { return ERR_SCRAM_PROOF }
            let sb_len: usize = (i_pos as usize) - 3usize - (s_pos as usize)
            let mut salt = alloc<u8>(64usize) in vr
            let salt_len: i64 = b64_decode(s_first, s_pos as usize, sb_len, salt, 0usize)
            if salt_len <= 0i64 { return ERR_SCRAM_PROOF }
            let mut iv = [0u64]
            if !parse_u64_slice(s_first, i_pos as usize, sfl - (i_pos as usize), &mut iv[0usize..1usize]) || iv[0usize] < 4096u64 || iv[0usize] > 65536u64 {
              return ERR_SCRAM_PROOF
            }

            // Compute expected keys & verify ClientProof using StoredKey recovery
            let mut exp_proof = alloc<u8>(32usize) in vr
            scram_compute_proofs(
              pw, pwlen, salt, salt_len as usize, iv[0usize] as u32,
              c_first_bare, cfbl, s_first, sfl, c_final_wo, cfwl,
              exp_proof, exp_server_sig, stored_key
            )
            let am_len: usize = cfbl + 1usize + sfl + 1usize + cfwl
            let mut auth_msg = alloc<u8>(am_len + 4usize) in vr
            let mut ap: usize = 0usize
            ap = append_bytes(auth_msg, ap, c_first_bare, 0usize, cfbl)
            ap = append_byte(auth_msg, ap, 44u8)
            ap = append_bytes(auth_msg, ap, s_first, 0usize, sfl)
            ap = append_byte(auth_msg, ap, 44u8)
            ap = append_bytes(auth_msg, ap, c_final_wo, 0usize, cfwl)
            if !scram_verify_client_proof(stored_key, auth_msg, ap, got_proof) {
              return ERR_SCRAM_PROOF
            }
            scram_stage = 4u32
          } else {
            return ERR_BAD_STATE
          }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 80u8 {
          // Parse ('P')
          let se: i64 = find_cstr_end(wire, body_off, body_end)
          if se < 0i64 { return ERR_TRUNCATED }
          let qe: i64 = find_cstr_end(wire, (se as usize) + 1usize, body_end)
          if qe < 0i64 { return ERR_TRUNCATED }
          let pp: usize = (qe as usize) + 1usize
          if pp + 2usize > body_end { return ERR_TRUNCATED }
          let np: usize = read_u16_be(wire, pp) as usize
          if pp + 2usize + np * 4usize != body_end { return ERR_TRUNCATED }
          for pi in 0usize..np {
            let oid: u32 = read_u32_be(wire, pp + 2usize + pi * 4usize)
            if !is_known_oid(oid) { return ERR_UNKNOWN_OID }
          }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 66u8 {
          // Bind ('B')
          let pe: i64 = find_cstr_end(wire, body_off, body_end)
          if pe < 0i64 { return ERR_TRUNCATED }
          let se: i64 = find_cstr_end(wire, (pe as usize) + 1usize, body_end)
          if se < 0i64 { return ERR_TRUNCATED }
          let mut bp: usize = (se as usize) + 1usize
          if bp + 2usize > body_end { return ERR_TRUNCATED }
          let n_pf: usize = read_u16_be(wire, bp) as usize
          bp = bp + 2usize + n_pf * 2usize
          if bp + 2usize > body_end { return ERR_TRUNCATED }
          let n_pv: usize = read_u16_be(wire, bp) as usize
          bp = bp + 2usize
          for _vi in 0usize..n_pv {
            if bp + 4usize > body_end { return ERR_TRUNCATED }
            let vl: u32 = read_u32_be(wire, bp)
            bp = bp + 4usize
            if vl != 0xffffffffu32 {
              let vli: i32 = vl as i32
              if vli < 0i32 || (vli as usize) > body_end - bp { return ERR_TRUNCATED }
              bp = bp + (vli as usize)
            }
          }
          if bp + 2usize > body_end { return ERR_TRUNCATED }
          let n_rf: usize = read_u16_be(wire, bp) as usize
          bp = bp + 2usize + n_rf * 2usize
          if bp != body_end { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 68u8 {
          // Describe ('D')
          if body_len < 2usize { return ERR_TRUNCATED }
          let dt: u8 = wire[body_off]
          if dt != 83u8 && dt != 80u8 { return ERR_BAD_MSG_TYPE }
          let de: i64 = find_cstr_end(wire, body_off + 1usize, body_end)
          if de < 0i64 || (de as usize) + 1usize != body_end { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 69u8 {
          // Execute ('E')
          let pe: i64 = find_cstr_end(wire, body_off, body_end)
          if pe < 0i64 || (pe as usize) + 5usize != body_end { return ERR_TRUNCATED }
          h = fnv1a_bytes(h, wire, body_off, body_len)
        } else if tag == 72u8 || tag == 83u8 || tag == 99u8 || tag == 88u8 {
          // Flush ('H'), Sync ('S'), CopyDone ('c'), Terminate ('X')
          if body_len != 0usize { return ERR_BAD_MSG_TYPE }
        } else if tag == 100u8 {
          // CopyData ('d') containing PGCOPY binary stream
          let copy_oids = [OID_INT4, OID_INT8, OID_FLOAT8, OID_BOOL, OID_TEXT, OID_BYTEA]
          let mut cr = [0u64]
          let mut cd = [0u64]
          let rc: i32 = decode_verify_pgcopy(wire, body_off, body_len, &copy_oids[0usize..6usize], 6usize, &mut cr[0usize..1usize], &mut cd[0usize..1usize])
          if rc != PG_OK { return rc }
          copy_rows = copy_rows + cr[0usize]
          h = fnv1a_u64(h, cd[0usize])
          saw_copy = true
        } else {
          return ERR_BAD_MSG_TYPE
        }
      }
      p = body_end
    }

    if !saw_startup || !saw_auth_ok || !saw_copy { return ERR_BAD_STATE }
    out_stats[0usize] = h
    out_stats[1usize] = frames
    out_stats[2usize] = data_rows
    out_stats[3usize] = copy_rows
    PG_OK
  }
}

// ============================================================================
// 9. 20-Case Comprehensive Selftest (RFC 7677 + PG v3 + Rejections)
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET
    let mut tmp = alloc<u8>(512usize) in sr
    let mut out32 = alloc<u8>(32usize) in sr
    let mut exp32 = alloc<u8>(32usize) in sr

    // 1. FIPS 180-4 SHA-256("abc")
    let l1: usize = fill_str_buf(tmp, "abc")
    sha256(tmp, 0usize, l1, out32, 0usize)
    let _ = hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp32)
    if ct_bytes_eq(out32, 0usize, exp32, 0usize, 32usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, out32, 0usize, 32usize)

    // 2. RFC 4231 HMAC-SHA256 TC2 ("Jefe")
    let mut k2 = alloc<u8>(16usize) in sr
    let kl2: usize = fill_str_buf(k2, "Jefe")
    let ml2: usize = fill_str_buf(tmp, "what do ya want for nothing?")
    hmac_sha256(k2, 0usize, kl2, tmp, 0usize, ml2, out32, 0usize)
    let _ = hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp32)
    if ct_bytes_eq(out32, 0usize, exp32, 0usize, 32usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, out32, 0usize, 32usize)

    // 3. RFC 4648 Base64 encode/decode + invalid char rejection
    let mut b64_o = alloc<u8>(64usize) in sr
    let mut b64_d = alloc<u8>(64usize) in sr
    let bl3: usize = fill_str_buf(tmp, "PostgreSQL-v3!")
    let el3: usize = b64_encode(tmp, 0usize, bl3, b64_o, 0usize)
    let dl3: i64 = b64_decode(b64_o, 0usize, el3, b64_d, 0usize)
    let mut bad_b64 = alloc<u8>(8usize) in sr
    let _ = fill_str_buf(bad_b64, "ab!=")
    if dl3 == (bl3 as i64) && ct_bytes_eq(b64_d, 0usize, tmp, 0usize, bl3) &&
       b64_decode(bad_b64, 0usize, 4usize, b64_d, 0usize) < 0i64 {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, b64_o, 0usize, el3)

    // 4. Official RFC 7677 Section 3 SCRAM-SHA-256 test vector ("pencil", 4096 iters)
    let mut pw4 = alloc<u8>(16usize) in sr
    let pwl4: usize = fill_str_buf(pw4, "pencil")
    let mut sb4 = alloc<u8>(32usize) in sr
    let sbl4: usize = fill_str_buf(sb4, "W22ZaJ0SNY7soEsUEjb6gQ==")
    let mut salt4 = alloc<u8>(32usize) in sr
    let sl4: i64 = b64_decode(sb4, 0usize, sbl4, salt4, 0usize)
    let mut cfb4 = alloc<u8>(64usize) in sr
    let cfbl4: usize = fill_str_buf(cfb4, "n=user,r=rOprNGfwEbeRWgbNEkqO")
    let mut sf4 = alloc<u8>(128usize) in sr
    let sfl4: usize = fill_str_buf(sf4, "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
    let mut cfw4 = alloc<u8>(96usize) in sr
    let cfwl4: usize = fill_str_buf(cfw4, "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0")
    let mut cp4 = alloc<u8>(32usize) in sr
    let mut ss4 = alloc<u8>(32usize) in sr
    let mut sk4 = alloc<u8>(32usize) in sr
    scram_compute_proofs(pw4, pwl4, salt4, sl4 as usize, 4096u32, cfb4, cfbl4, sf4, sfl4, cfw4, cfwl4, cp4, ss4, sk4)
    let cp4_b64l: usize = b64_encode(cp4, 0usize, 32usize, b64_o, 0usize)
    let ss4_b64l: usize = b64_encode(ss4, 0usize, 32usize, b64_d, 0usize)
    if bytes_eq_str(b64_o, 0usize, cp4_b64l, "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=") &&
       bytes_eq_str(b64_d, 0usize, ss4_b64l, "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=") {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, cp4, 0usize, 32usize)
    h = fnv1a_bytes(h, ss4, 0usize, 32usize)

    // Build canonical demo wire transcript for cases 5..20
    let mut wire = alloc<u8>(MAX_WIRE) in sr
    let mut mutw = alloc<u8>(MAX_WIRE) in sr
    let mut stats = alloc<u64>(4usize) in sr
    let wlen: usize = build_session_transcript(42u64, wire)

    // 5. StartupMessage v3.0 + SSLRequest + ParameterStatus + BackendKeyData + ReadyForQuery
    if wlen > 100usize && read_u32_be(wire, 9usize) == 8u32 && read_u32_be(wire, 13usize) == PG_SSL_REQUEST &&
       wire[18usize] == 78u8 && read_u32_be(wire, 24usize) == PG_PROTO_V30 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, wlen as u64)

    // 6. Full end-to-end session wire verification (SCRAM + Extended Query + ErrorResponse + COPY)
    let rc6: i32 = verify_wire_transcript(wire, wlen, stats)
    if rc6 == PG_OK && stats[1usize] >= 25u64 && stats[2usize] == 4u64 && stats[3usize] == 8u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats[0usize])

    // 7. All 6 OID codecs (bool, bytea, int8, int4, text, float8) in text & binary
    let mut ok7: bool = true
    let mut vbuf = alloc<u8>(32usize) in sr
    vbuf[0usize] = 1u8
    if validate_oid_value(OID_BOOL, 1u16, vbuf, 0usize, 1usize, h) < 0i64 { ok7 = false }
    vbuf[0usize] = 116u8
    if validate_oid_value(OID_BOOL, 0u16, vbuf, 0usize, 1usize, h) < 0i64 { ok7 = false }
    write_u32_be(vbuf, 0usize, 0xffffff9cu32)
    if validate_oid_value(OID_INT4, 1u16, vbuf, 0usize, 4usize, h) < 0i64 { ok7 = false }
    let li4: usize = fill_str_buf(vbuf, "-100")
    if validate_oid_value(OID_INT4, 0u16, vbuf, 0usize, li4, h) < 0i64 { ok7 = false }
    write_u64_be(vbuf, 0usize, 123456789012345u64)
    if validate_oid_value(OID_INT8, 1u16, vbuf, 0usize, 8usize, h) < 0i64 { ok7 = false }
    write_u64_be(vbuf, 0usize, bitcast_f64_u64(-42.125f64))
    if validate_oid_value(OID_FLOAT8, 1u16, vbuf, 0usize, 8usize, h) < 0i64 { ok7 = false }
    let lf8: usize = encode_f64_text(-42.125f64, vbuf, 0usize)
    if !bytes_eq_str(vbuf, 0usize, lf8, "-42.125") || validate_oid_value(OID_FLOAT8, 0u16, vbuf, 0usize, lf8, h) < 0i64 { ok7 = false }
    let lba: usize = fill_str_buf(vbuf, "\\xdeadbeef")
    if validate_oid_value(OID_BYTEA, 0u16, vbuf, 0usize, lba, h) < 0i64 { ok7 = false }
    if ok7 { passed = passed + 1i32 }
    h = fnv1a_u64(h, 7u64)

    // 8. Standalone Binary COPY encode + decode (4 rows)
    let mut cbuf = alloc<u8>(2048usize) in sr
    let clen: usize = encode_pgcopy_batch(77u64, 4usize, cbuf, 0usize)
    let copy_oids = [OID_INT4, OID_INT8, OID_FLOAT8, OID_BOOL, OID_TEXT, OID_BYTEA]
    let mut cr8 = [0u64]
    let mut cd8 = [0u64]
    if decode_verify_pgcopy(cbuf, 0usize, clen, &copy_oids[0usize..6usize], 6usize, &mut cr8[0usize..1usize], &mut cd8[0usize..1usize]) == PG_OK && cr8[0usize] == 4u64 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, cd8[0usize])

    // 9. Invalid text bool & bytea rejection
    vbuf[0usize] = 120u8 // 'x'
    let lbadba: usize = fill_str_buf(tmp, "\\xzz")
    if validate_oid_value(OID_BOOL, 0u16, vbuf, 0usize, 1usize, h) == (ERR_BAD_VALUE as i64) &&
       validate_oid_value(OID_BYTEA, 0u16, tmp, 0usize, lbadba, h) == (ERR_BAD_VALUE as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 9u64)

    // 10. Different session seed produces distinct verified transcript digest
    let mut wire2 = alloc<u8>(MAX_WIRE) in sr
    let mut stats2 = alloc<u64>(4usize) in sr
    let wlen2: usize = build_session_transcript(99u64, wire2)
    if verify_wire_transcript(wire2, wlen2, stats2) == PG_OK && stats2[0usize] != stats[0usize] {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, stats2[0usize])

    // 11. Bad protocol version (v2.0 = 131072) -> ERR_BAD_PROTOCOL
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    write_u32_be(mutw, 24usize, 131072u32)
    if verify_wire_transcript(mutw, wlen, stats) == ERR_BAD_PROTOCOL { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // 12. Invalid message type (0xff) -> ERR_BAD_MSG_TYPE
    let st_len: usize = read_u32_be(wire, 20usize) as usize
    let first_msg: usize = 20usize + st_len
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    mutw[first_msg + 1usize] = 0xffu8
    if verify_wire_transcript(mutw, wlen, stats) == ERR_BAD_MSG_TYPE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 12u64)

    // 13. Oversized length & <4 length -> ERR_OVERSIZED_LEN
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    write_u32_be(mutw, first_msg + 2usize, 999999u32)
    let r13a: i32 = verify_wire_transcript(mutw, wlen, stats)
    write_u32_be(mutw, first_msg + 2usize, 2u32)
    let r13b: i32 = verify_wire_transcript(mutw, wlen, stats)
    if r13a == ERR_OVERSIZED_LEN && r13b == ERR_OVERSIZED_LEN { passed = passed + 1i32 }
    h = fnv1a_u64(h, 13u64)

    // 14. Truncated frame -> ERR_TRUNCATED
    if verify_wire_transcript(wire, wlen - 3usize, stats) == ERR_TRUNCATED &&
       verify_wire_transcript(wire, 12usize, stats) == ERR_TRUNCATED {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 14u64)

    // Locate Client SASLResponse (",p="), Server SASLFinal ("v="), RowDescription ('T'), CopyData ('d'), ReadyForQuery ('Z')
    let mut pos_p: usize = 0usize
    let mut pos_v: usize = 0usize
    let mut pos_t: usize = 0usize
    let mut pos_z: usize = 0usize
    let mut k: usize = first_msg
    while k + 6usize <= wlen {
      let d: u8 = wire[k]
      let tg: u8 = wire[k + 1usize]
      let ml: usize = read_u32_be(wire, k + 2usize) as usize
      if d == 67u8 && tg == 112u8 && pos_p == 0usize {
        // check if body contains ",p="
        let mut q: usize = k + 6usize
        while q + 3usize <= k + 2usize + ml {
          if wire[q] == 44u8 && wire[q + 1usize] == 112u8 && wire[q + 2usize] == 61u8 { pos_p = q + 3usize; break }
          q = q + 1usize
        }
      }
      if d == 83u8 && tg == 82u8 && read_u32_be(wire, k + 6usize) == AUTH_SASL_FINAL { pos_v = k + 12usize }
      if d == 83u8 && tg == 84u8 && pos_t == 0usize { pos_t = k }
      if d == 83u8 && tg == 90u8 && pos_z == 0usize { pos_z = k }
      k = k + 2usize + ml
    }

    // 15. Failed SCRAM ClientProof (flip 1 base64 char) -> ERR_SCRAM_PROOF
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    if pos_p > 0usize {
      mutw[pos_p] = if mutw[pos_p] == 65u8 { 66u8 } else { 65u8 }
    }
    if verify_wire_transcript(mutw, wlen, stats) == ERR_SCRAM_PROOF { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    // 16. Failed SCRAM ServerSignature (flip 1 base64 char) -> ERR_SCRAM_SERVER_SIG
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    if pos_v > 0usize {
      mutw[pos_v] = if mutw[pos_v] == 65u8 { 66u8 } else { 65u8 }
    }
    if verify_wire_transcript(mutw, wlen, stats) == ERR_SCRAM_SERVER_SIG { passed = passed + 1i32 }
    h = fnv1a_u64(h, 16u64)

    // 17. Invalid PGCOPY header signature & critical flags -> ERR_BAD_PGCOPY_HDR
    let mut badc = alloc<u8>(2048usize) in sr
    copy_bytes(badc, 0usize, cbuf, 0usize, clen)
    badc[0usize] = 88u8
    let r17a: i32 = decode_verify_pgcopy(badc, 0usize, clen, &copy_oids[0usize..6usize], 6usize, &mut cr8[0usize..1usize], &mut cd8[0usize..1usize])
    copy_bytes(badc, 0usize, cbuf, 0usize, clen)
    write_u32_be(badc, 11usize, 0x00020000u32) // non-zero critical flag
    let r17b: i32 = decode_verify_pgcopy(badc, 0usize, clen, &copy_oids[0usize..6usize], 6usize, &mut cr8[0usize..1usize], &mut cd8[0usize..1usize])
    if r17a == ERR_BAD_PGCOPY_HDR && r17b == ERR_BAD_PGCOPY_HDR { passed = passed + 1i32 }
    h = fnv1a_u64(h, 17u64)

    // 18. Invalid PGCOPY field length (-2 and wrong int4 len 3) -> ERR_BAD_PGCOPY_FIELD
    copy_bytes(badc, 0usize, cbuf, 0usize, clen)
    write_u32_be(badc, 21usize, 0xfffffffeu32) // -2
    let r18a: i32 = decode_verify_pgcopy(badc, 0usize, clen, &copy_oids[0usize..6usize], 6usize, &mut cr8[0usize..1usize], &mut cd8[0usize..1usize])
    copy_bytes(badc, 0usize, cbuf, 0usize, clen)
    write_u32_be(badc, 21usize, 3u32) // wrong int4 len
    let r18b: i32 = decode_verify_pgcopy(badc, 0usize, clen, &copy_oids[0usize..6usize], 6usize, &mut cr8[0usize..1usize], &mut cd8[0usize..1usize])
    if r18a == ERR_BAD_PGCOPY_FIELD && r18b == ERR_BAD_PGCOPY_FIELD { passed = passed + 1i32 }
    h = fnv1a_u64(h, 18u64)

    // 19. Unknown OID (999999) in RowDescription -> ERR_UNKNOWN_OID
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    if pos_t > 0usize {
      // First col name is "id\0" (3 bytes) at pos_t + 8, table_oid(4) + attnum(2) = 6 -> oid at pos_t + 17
      write_u32_be(mutw, pos_t + 17usize, 999999u32)
    }
    if verify_wire_transcript(mutw, wlen, stats) == ERR_UNKNOWN_OID { passed = passed + 1i32 }
    h = fnv1a_u64(h, 19u64)

    // 20. Invalid ReadyForQuery transaction state ('X') -> ERR_BAD_STATE
    copy_bytes(mutw, 0usize, wire, 0usize, wlen)
    if pos_z > 0usize { mutw[pos_z + 6usize] = 88u8 }
    if verify_wire_transcript(mutw, wlen, stats) == ERR_BAD_STATE { passed = passed + 1i32 }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 10. Parallel Multi-Session Wire + SCRAM-SHA-256 + COPY Batching (par for 15c)
// ============================================================================

fn run_bench_shard(shard_idx: usize, s0: usize, s1: usize) -> u64 {
  region sr {
    let mut wire = alloc<u8>(4096usize) in sr
    let mut stats = alloc<u64>(4usize) in sr
    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, shard_idx as u64)
    let mut s: usize = s0
    while s < s1 {
      let wlen: usize = build_session_transcript(s as u64, wire)
      let rc: i32 = verify_wire_transcript(wire, wlen, stats)
      h = fnv1a_u64(h, s as u64)
      h = fnv1a_u64(h, rc as u64)
      h = fnv1a_u64(h, stats[0usize])
      s = s + 1usize
    }
    if h == 0u64 { 1u64 } else { h }
  }
}

#tile(60)
fn run_bench_par(n_sessions: usize, n_shards: usize, s_dig: &mut [u64]) -> ()
  requires s_dig.len() >= n_shards
{
  par for s in 0usize..n_shards {
    let s0: usize = (s * n_sessions) / n_shards
    let s1: usize = ((s + 1usize) * n_sessions) / n_shards
    region sr {
      let mut wire = alloc<u8>(4096usize) in sr
      let mut stats = alloc<u64>(4usize) in sr
      let mut h: u64 = FNV_OFFSET
      h = fnv1a_u64(h, s as u64)
      let mut cur: usize = s0
      while cur < s1 {
        let wlen: usize = build_session_transcript(cur as u64, wire)
        let rc: i32 = verify_wire_transcript(wire, wlen, stats)
        h = fnv1a_u64(h, cur as u64)
        h = fnv1a_u64(h, rc as u64)
        h = fnv1a_u64(h, stats[0usize])
        cur = cur + 1usize
      }
      s_dig[s] = if h == 0u64 { 1u64 } else { h }
    }
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PGWire Dashboard PNG
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    a = (a + (buf[i] as u32)) % 65521u32
    b = (b + a) % 65521u32
    i = i + 1usize
  }
  (b << 16u32) | a
}

fn crc32_range(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut crc: u32 = 0xffffffffu32
  let mut i: usize = start
  while i < end {
    crc = crc ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (crc & 1u32) != 0u32 { crc = (crc >> 1u32) ^ 0xedb88320u32 } else { crc = crc >> 1u32 }
    }
    i = i + 1usize
  }
  crc ^ 0xffffffffu32
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  let mut rev: u32 = 0u32
  let mut k: u32 = 0u32
  while k < count {
    rev = (rev << 1u32) | ((val >> k) & 1u32)
    k = k + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, count)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let lb = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let le = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  let mut li: usize = 28usize
  if mlen < 258usize {
    li = 0usize
    while li < 28usize && lb[li + 1usize] <= mlen { li = li + 1usize }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

  let db = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let de = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  let mut di: usize = 0usize
  while di < 29usize && db[di + 1usize] <= dist { di = di + 1usize }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn encode_png_rgba_deflate(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = row_bytes + 1usize
  let raw_len: usize = h * row_raw
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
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
    write_u32_be(out, p, crc32_range(out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let dists = [1usize, 4usize, row_raw]
        for di in 0usize..3usize {
          let d: usize = dists[di]
          if i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m && fbuf[i + m] == fbuf[i - d + m] { m = m + 1usize }
            if m >= 3usize && m > best_len { best_len = m; best_dist = d }
          }
        }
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
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(out, idat_crc_s, p)); p = p + 4usize

    let _ = hex_to_bytes("0000000049454e44ae426082", fbuf)
    copy_bytes(out, p, fbuf, 0usize, 12usize); p = p + 12usize
    p as i64
  }
}

fn fill_rect(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, rgb: u32) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let off: usize = (row_off + x) * 4usize
      buf[off] = r; buf[off + 1usize] = g; buf[off + 2usize] = b; buf[off + 3usize] = 255u8
    }
  }
}

fn draw_box(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, fill: u32, brd: u32) -> () {
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let on_y: bool = dy < t || dy + t >= rh
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let rgb: u32 = if on_y || dx < t || dx + t >= rw { brd } else { fill }
      let off: usize = (row_off + x) * 4usize
      buf[off] = ((rgb >> 16u32) & 255u32) as u8
      buf[off + 1usize] = ((rgb >> 8u32) & 255u32) as u8
      buf[off + 2usize] = (rgb & 255u32) as u8
      buf[off + 3usize] = 255u8
    }
  }
}

fn draw_arrow_right(buf: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, cy: usize, rgb: u32) -> () {
  if x1 <= x0 + 10usize { return }
  fill_rect(buf, w, h, x0, cy - 2usize, x1 - x0 - 8usize, 4usize, rgb)
  for k in 0usize..8usize {
    let hh: usize = (8usize - k) * 2usize
    fill_rect(buf, w, h, x1 - 8usize + k, cy - (8usize - k), 1usize, hh, rgb)
  }
}

fn draw_arrow_left(buf: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, cy: usize, rgb: u32) -> () {
  if x1 <= x0 + 10usize { return }
  fill_rect(buf, w, h, x0 + 8usize, cy - 2usize, x1 - x0 - 8usize, 4usize, rgb)
  for k in 0usize..8usize {
    let hh: usize = (k + 1usize) * 2usize
    fill_rect(buf, w, h, x0 + k, cy - (k + 1usize), 1usize, hh, rgb)
  }
}

fn font_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:/*=+>_ |()%,"
  let mut idx: usize = 45usize
  let mut i: usize = 0usize
  while i < 51usize {
    if str_byte(keys, i) == c { idx = i; break }
    i = i + 1usize
  }
  let tbl: str = "NQQ_QQQ^QQ^QQ^NQPPPQN^QQQQQ^_PP^PP__PP^PPPNQPWQQOQQQ_QQQNDDDDDNGBBBRRLQRTXTRQPPPPPP_Q[UUQQQQYUSQQQNQQQQQN^QQ^PPPNQQQURM^QQ^TRQOPPNAA^_DDDDDDQQQQQQNQQQQQJDQQQUU[QQQJDJQQQQJDDDD_ABDHP_NQSUYQNDLDDDDNNQAFHP_^AANAA^BFJR_BB_P^AAQNNP^QQQN_ABDHHHNQQNQQNNQQOAAN@@@_@@@@@@@@LL@LL@LL@ABBDHHP@UN_NU@@@_@_@@@DD_DD@PHDBDHP@@@@@@_@@@@@@@DDDDDDDBDHHHDBHDBBBDHYYBDHSS@@@@@DH"
  str_byte(tbl, idx * 7usize + row) - 64u8
}

fn draw_text(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, rgb: u32) -> () {
  let slen: usize = s.len()
  let mut i: usize = 0usize
  while i < slen {
    let gx: usize = x0 + i * 6usize * scale
    let ch: u8 = str_byte(s, i)
    let mut row: usize = 0usize
    while row < 7usize {
      let mask: u8 = font_row(ch, row)
      if mask != 0u8 {
        let mut col: usize = 0usize
        while col < 5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
          col = col + 1usize
        }
      }
      row = row + 1usize
    }
    i = i + 1usize
  }
}

fn draw_text_buf(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, txt: &[u8], tlen: usize, rgb: u32) -> () {
  let mut i: usize = 0usize
  while i < tlen {
    let gx: usize = x0 + i * 6usize * scale
    let ch: u8 = txt[i]
    let mut row: usize = 0usize
    while row < 7usize {
      let mask: u8 = font_row(ch, row)
      if mask != 0u8 {
        let mut col: usize = 0usize
        while col < 5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
          col = col + 1usize
        }
      }
      row = row + 1usize
    }
    i = i + 1usize
  }
}

fn render_pgwire_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Phase Quantum Deep Space Background (#070913)
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 0x070913u32)

    // Subtle cosmic grid lines
    for gx in 0usize..20usize { fill_rect(rgba, w, h, gx * 80usize, 0usize, 1usize, h, 0x0d1326u32) }
    for gy in 0usize..12usize { fill_rect(rgba, w, h, 0usize, gy * 80usize, w, 1usize, 0x0d1326u32) }

    // Top Quantum Header Banner
    draw_box(rgba, w, h, 24usize, 18usize, 1552usize, 78usize, 2usize, 0x0e1428u32, 0x2563ebu32)
    fill_rect(rgba, w, h, 26usize, 20usize, 8usize, 74usize, 0x22d3eeu32)
    draw_text(rgba, w, h, 48usize, 32usize, 3usize, "PHASE PGWIRE // POSTGRESQL V3 + SCRAM-SHA-256", 0x38bdf8u32)
    draw_text(rgba, w, h, 48usize, 66usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | RFC 7677 PBKDF2-4096 | EXTENDED QUERY | PGCOPY | 15C", 0xa855f7u32)

    // Live selftest badge
    let mut st_dig = alloc<u64>(1usize) in pr
    let st_pass: i32 = run_selftest(st_dig)
    let mut dline = alloc<u8>(64usize) in pr
    let mut dp: usize = append_str(dline, 0usize, "SELFTEST ")
    dp = append_u64_dec(dline, dp, st_pass as u64)
    dp = append_str(dline, dp, "/20 DIGEST:")
    dp = append_hex_u64(dline, dp, st_dig[0usize])
    draw_box(rgba, w, h, 1072usize, 32usize, 488usize, 50usize, 2usize, 0x0a1c2au32, 0x22d3eeu32)
    draw_text_buf(rgba, w, h, 1088usize, 50usize, 2usize, dline, dp, 0x22d3eeu32)

    // =========================================================================
    // Panel 1 (Top-Left, 24..800, 112..588): PG v3 Startup & SCRAM-SHA-256
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 112usize, 776usize, 476usize, 2usize, 0x0c1122u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 44usize, 128usize, 2usize, "PG V3 STARTUP + RFC 7677 SCRAM-SHA-256 HANDSHAKE", 0x22d3eeu32)

    // Client / Server vertical rails
    draw_box(rgba, w, h, 50usize, 162usize, 180usize, 36usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 86usize, 173usize, 2usize, "CLIENT", 0x38bdf8u32)
    draw_box(rgba, w, h, 594usize, 162usize, 180usize, 36usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 630usize, 173usize, 2usize, "SERVER", 0xa855f7u32)
    fill_rect(rgba, w, h, 138usize, 198usize, 4usize, 368usize, 0x2563ebu32)
    fill_rect(rgba, w, h, 682usize, 198usize, 4usize, 368usize, 0x7c3aedu32)

    let steps = [
      "SSLREQUEST (80877103) -> N",
      "STARTUPMESSAGE (V3.0 196608)",
      "AUTHSASL (10) SCRAM-SHA-256",
      "CLIENT-FIRST (N,,N=USER,R=CN)",
      "SASLCONTINUE (11) PBKDF2-4096",
      "CLIENT-FINAL (P=CLIENTPROOF)",
      "SASLFINAL (12) V=SERVERSIG + OK",
      "PARAMSTATUS + BACKENDKEY + RFQ(I)"
    ]
    let dirs = [1u8, 1u8, 0u8, 1u8, 0u8, 1u8, 0u8, 0u8]
    for si in 0usize..8usize {
      let sy: usize = 224usize + si * 44usize
      if dirs[si] == 1u8 {
        draw_arrow_right(rgba, w, h, 146usize, 676usize, sy + 18usize, 0x22d3eeu32)
        draw_text(rgba, w, h, 176usize, sy - 2usize, 2usize, steps[si], 0xe2e8f0u32)
      } else {
        draw_arrow_left(rgba, w, h, 146usize, 676usize, sy + 18usize, 0xa855f7u32)
        draw_text(rgba, w, h, 176usize, sy - 2usize, 2usize, steps[si], 0x38bdf8u32)
      }
    }

    // =========================================================================
    // Panel 2 (Top-Right, 820..1576, 112..588): Extended Query & 6-OID Codecs
    // =========================================================================
    draw_box(rgba, w, h, 820usize, 112usize, 756usize, 476usize, 2usize, 0x0c1122u32, 0x2563ebu32)
    draw_text(rgba, w, h, 840usize, 128usize, 2usize, "EXTENDED QUERY PROTOCOL + 6-OID TEXT/BINARY CODECS", 0x38bdf8u32)

    // 6-stage pipeline row
    let qstages = ["PARSE P", "BIND B", "DESC D", "EXEC E", "FLUSH H", "SYNC S"]
    for qi in 0usize..6usize {
      let qx: usize = 840usize + qi * 120usize
      let qbrd: u32 = if (qi & 1usize) == 0usize { 0x22d3eeu32 } else { 0xa855f7u32 }
      draw_box(rgba, w, h, qx, 166usize, 108usize, 46usize, 2usize, 0x101e3au32, qbrd)
      draw_text(rgba, w, h, qx + 12usize, 182usize, 2usize, qstages[qi], 0xe2e8f0u32)
      if qi < 5usize {
        draw_arrow_right(rgba, w, h, qx + 108usize, qx + 120usize, 189usize, 0x38bdf8u32)
      }
    }

    // Backend response bar
    draw_box(rgba, w, h, 840usize, 226usize, 716usize, 50usize, 2usize, 0x131b36u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 856usize, 244usize, 2usize, "BACKEND: 1 PARSE | 2 BIND | T ROW | D DATA | C CMD | E ERR", 0x22d3eeu32)

    // OID Codec Table (6 rows)
    draw_text(rgba, w, h, 840usize, 294usize, 2usize, "POSTGRESQL TYPE OID CODEC MATRIX (TEXT FMT=0 | BINARY FMT=1)", 0xa855f7u32)
    let oids_txt = [
      "OID  16  BOOL   | TEXT: T / F       | BIN: 1B (00 / 01)",
      "OID  17  BYTEA  | TEXT: HEX PREFIX  | BIN: RAW OCTETS",
      "OID  20  INT8   | TEXT: DECIMAL I64 | BIN: 8B BE I64",
      "OID  23  INT4   | TEXT: DECIMAL I32 | BIN: 4B BE I32",
      "OID  25  TEXT   | TEXT: UTF8/ASCII  | BIN: RAW UTF8",
      "OID 701  FLOAT8 | TEXT: FIXED DEC   | BIN: 8B IEEE-754"
    ]
    for oi in 0usize..6usize {
      let oy: usize = 326usize + oi * 40usize
      let obg: u32 = if (oi & 1usize) == 0usize { 0x0f172au32 } else { 0x121d38u32 }
      draw_box(rgba, w, h, 840usize, oy, 716usize, 34usize, 1usize, obg, 0x2563ebu32)
      draw_text(rgba, w, h, 854usize, oy + 10usize, 2usize, oids_txt[oi], 0xe2e8f0u32)
    }

    // =========================================================================
    // Panel 3 (Bottom-Left, 24..800, 608..880): Binary COPY (PGCOPY) Layout
    // =========================================================================
    draw_box(rgba, w, h, 24usize, 608usize, 776usize, 272usize, 2usize, 0x0c1122u32, 0x22d3eeu32)
    draw_text(rgba, w, h, 44usize, 624usize, 2usize, "BINARY COPY FORMAT (PGCOPY 0A FF 0D 0A 00) + TUPLES", 0x22d3eeu32)

    // Wire packet boxes
    draw_box(rgba, w, h, 44usize, 662usize, 210usize, 72usize, 2usize, 0x0e2a3eu32, 0x22d3eeu32)
    draw_text(rgba, w, h, 58usize, 678usize, 2usize, "SIGNATURE 11B", 0x22d3eeu32)
    draw_text(rgba, w, h, 58usize, 704usize, 2usize, "PGCOPY FF 0D 0A", 0xe2e8f0u32)

    draw_box(rgba, w, h, 266usize, 662usize, 140usize, 72usize, 2usize, 0x181538u32, 0x7c3aedu32)
    draw_text(rgba, w, h, 280usize, 678usize, 2usize, "FLAGS 4B", 0xa855f7u32)
    draw_text(rgba, w, h, 280usize, 704usize, 2usize, "EXTLEN 4B", 0xe2e8f0u32)

    draw_box(rgba, w, h, 418usize, 662usize, 216usize, 72usize, 2usize, 0x101e3au32, 0x38bdf8u32)
    draw_text(rgba, w, h, 432usize, 678usize, 2usize, "TUPLE: I16 COLS", 0x38bdf8u32)
    draw_text(rgba, w, h, 432usize, 704usize, 2usize, "I32 LEN / -1 NULL", 0xe2e8f0u32)

    draw_box(rgba, w, h, 646usize, 662usize, 134usize, 72usize, 2usize, 0x24133du32, 0xa855f7u32)
    draw_text(rgba, w, h, 660usize, 678usize, 2usize, "TRAILER", 0xa855f7u32)
    draw_text(rgba, w, h, 660usize, 704usize, 2usize, "I16 -1 FF", 0xe2e8f0u32)

    draw_box(rgba, w, h, 44usize, 752usize, 736usize, 108usize, 2usize, 0x091020u32, 0x2563ebu32)
    draw_text(rgba, w, h, 60usize, 768usize, 2usize, "COPYINRESPONSE (G) -> COPYDATA (D) -> COPYDONE (C)", 0x38bdf8u32)
    draw_text(rgba, w, h, 60usize, 796usize, 2usize, "6-COL BINARY TUPLES + SQL NULL (-1) + ZERO-COPY VERIFY", 0xa855f7u32)
    draw_text(rgba, w, h, 60usize, 824usize, 2usize, "15C PAR FOR MULTI-SESSION BATCHING | DETERMINISTIC FNV-1A", 0x22d3eeu32)

    // =========================================================================
    // Panel 4 (Bottom-Right, 820..1576, 608..880): Fail-Closed Matrix
    // =========================================================================
    draw_box(rgba, w, h, 820usize, 608usize, 756usize, 272usize, 2usize, 0x0c1122u32, 0xa855f7u32)
    draw_text(rgba, w, h, 840usize, 624usize, 2usize, "FAIL-CLOSED MATRIX (RC=1, STDOUT=0 B)", 0xa855f7u32)

    let gates = [
      "1. BAD PROTOCOL VER (V2.0)    -> ERR_BAD_PROTOCOL",
      "2. INVALID MSG TAG (0XFF)     -> ERR_BAD_MSG_TYPE",
      "3. OVERSIZED / TRUNC FRAME    -> ERR_OVERSIZED / TRUNCATED",
      "4. BAD SCRAM CLIENTPROOF      -> ERR_SCRAM_PROOF",
      "5. BAD SCRAM SERVERSIG        -> ERR_SCRAM_SERVER_SIG",
      "6. BAD PGCOPY HDR / FIELD     -> ERR_BAD_PGCOPY_HDR/FIELD",
      "7. UNKNOWN OID / BAD STATE    -> ERR_UNKNOWN_OID / STATE"
    ]
    for gi in 0usize..7usize {
      let gy: usize = 658usize + gi * 30usize
      fill_rect(rgba, w, h, 840usize, gy + 2usize, 10usize, 12usize, 0x22d3eeu32)
      draw_text(rgba, w, h, 860usize, gy, 2usize, gates[gi], 0xe2e8f0u32)
    }

    // Encode RGBA8 DEFLATE PNG and write to path
    let mut png = alloc<u8>(2097152usize) in pr
    let psz: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if psz <= 0i64 { return false }
    write_file_all(path, plen, png, psz as usize)
  }
}

// ============================================================================
// 12. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_pgwire - Pure-Phase PostgreSQL v3 Wire Protocol, SCRAM-SHA-256 & Binary COPY Engine")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_pgwire selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_pgwire demo [--dump <path>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_pgwire verify-wire <path> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_pgwire bench [--sessions <N>] [--jobs <1|15>] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_pgwire render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    if n_args < 2usize || arg_is(1usize, "--help") || arg_is(1usize, "-h") {
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut v = alloc<u64>(1usize) in mr

    if arg_is(1usize, "selftest") {
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_PROTOCOL, "unknown flag"); return 2i32 }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_BAD_PROTOCOL, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "demo") {
      let mut dump_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump") && i + 1usize < n_args { dump_i = i + 1usize; i = i + 2usize }
        else { emit_err_msg(ERR_BAD_PROTOCOL, "unknown flag"); return 2i32 }
      }
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let mut stats = alloc<u64>(4usize) in mr
      let wlen: usize = build_session_transcript(42u64, wire)
      let rc: i32 = verify_wire_transcript(wire, wlen, stats)
      if rc != PG_OK { emit_err_msg(rc, "demo verification failed"); return 1i32 }
      if dump_i > 0usize {
        let pl: usize = arg_get(dump_i, pbuf)
        if !write_file_all(pbuf, pl, wire, wlen) { emit_err_msg(ERR_IO, "cannot write wire file"); return 1i32 }
      }
      let mut p: usize = append_str(ob, 0usize, "demo PASS frames=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " data_rows=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " copy_rows=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " wire_bytes=")
      p = append_u64_dec(ob, p, wlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify-wire") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_PROTOCOL, "missing wire path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_PROTOCOL, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      let mut wire = alloc<u8>(MAX_WIRE) in mr
      let fsz: i64 = read_file_all(pbuf, pl, wire, MAX_WIRE)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read wire file"); return 1i32 }
      let mut stats = alloc<u64>(4usize) in mr
      let rc: i32 = verify_wire_transcript(wire, fsz as usize, stats)
      if rc != PG_OK { emit_err_msg(rc, "wire transcript rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-wire OK frames=")
      p = append_u64_dec(ob, p, stats[1usize])
      p = append_str(ob, p, " data_rows=")
      p = append_u64_dec(ob, p, stats[2usize])
      p = append_str(ob, p, " copy_rows=")
      p = append_u64_dec(ob, p, stats[3usize])
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, stats[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_PROTOCOL, "missing PNG path"); return 2i32 }
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { emit_err_msg(ERR_BAD_PROTOCOL, "unknown flag"); return 2i32 }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_pgwire_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_sessions: usize = 240usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--sessions") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_PROTOCOL, "bad --sessions"); return 2i32 }
          n_sessions = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_PROTOCOL, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { emit_err_msg(ERR_BAD_PROTOCOL, "unknown flag"); return 2i32 }
      }
      let n_shards: usize = 60usize
      let mut s_dig = alloc<u64>(n_shards) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        for s in 0usize..n_shards {
          let s0: usize = (s * n_sessions) / n_shards
          let s1: usize = ((s + 1usize) * n_sessions) / n_shards
          s_dig[s] = run_bench_shard(s, s0, s1)
        }
      } else {
        run_bench_par(n_sessions, n_shards, s_dig)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      for s in 0usize..n_shards { d = fnv1a_u64(d, s_dig[s]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench sessions=")
      p = append_u64_dec(ob, p, n_sessions as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_PROTOCOL, "unknown command")
    2i32
  }
}
