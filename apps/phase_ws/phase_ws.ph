// phase_ws.ph - Pure-Phase Zero-Unsafe RFC 6455 WebSocket Frame Codec,
// HTTP/1.1 Upgrade Handshake (FIPS 180-4 SHA-1 + RFC 4648 Base64),
// 64-Bit Word XOR Masking, Fragmentation/Control-Frame State Machine,
// Strict Streaming RFC 3629 UTF-8 Validator, and Autobahn-Style Conformance Suite.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen)

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// Constants: RFC 6455 Opcodes, Roles, UTF-8 DFA, and Fail-Closed Error Codes
// ============================================================================

const OP_CONT: u8 = 0u8
const OP_TEXT: u8 = 1u8
const OP_BINARY: u8 = 2u8
const OP_CLOSE: u8 = 8u8
const OP_PING: u8 = 9u8
const OP_PONG: u8 = 10u8

// Endpoint role when decoding incoming frames:
// ROLE_SERVER expects client-to-server frames (MUST be masked)
// ROLE_CLIENT expects server-to-client frames (MUST be unmasked)
const ROLE_SERVER: u8 = 0u8
const ROLE_CLIENT: u8 = 1u8

const UTF8_ACCEPT: u32 = 0u32
const UTF8_REJECT: u32 = 12u32

// Strict Fail-Closed Error Codes
const WS_OK: i32 = 0i32
const ERR_TRUNC_HDR: i32 = -1i32
const ERR_TRUNC_PAYLOAD: i32 = -2i32
const ERR_RSV_NONZERO: i32 = -3i32
const ERR_BAD_OPCODE: i32 = -4i32
const ERR_UNMASKED_C2S: i32 = -5i32
const ERR_MASKED_S2C: i32 = -6i32
const ERR_NONMIN_LEN16: i32 = -7i32
const ERR_NONMIN_LEN64: i32 = -8i32
const ERR_LEN64_MSB: i32 = -9i32
const ERR_CTRL_TOO_BIG: i32 = -10i32
const ERR_CTRL_FRAG: i32 = -11i32
const ERR_UNEXPECTED_CONT: i32 = -12i32
const ERR_EXPECTED_CONT: i32 = -13i32
const ERR_BAD_UTF8: i32 = -14i32
const ERR_CLOSE_LEN1: i32 = -15i32
const ERR_BAD_CLOSE_CODE: i32 = -16i32
const ERR_INCOMPLETE_MSG: i32 = -17i32
const ERR_BAD_HANDSHAKE: i32 = -18i32
const ERR_CAPACITY: i32 = -19i32

// ============================================================================
// 1. Low-Level I/O, NO_COLOR, Hex, Endian, and Canonical Hashing
// ============================================================================

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp_v: u64 = val
  let mut n: usize = 0usize
  while tmp_v > 0u64 {
    n = n + 1usize
    tmp_v = tmp_v / 10u64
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

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i64 }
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
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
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
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_bytes(src: &[u8], len: usize, out: &mut [u8], cap: usize) -> i64 {
  let mut n: usize = 0usize
  let mut have_hi: bool = false
  let mut hi: i32 = 0i32
  for i in 0usize..len {
    let c: u8 = src[i]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { continue }
    let v: i32 = hex_val(c)
    if v < 0i32 { return -1i64 }
    if !have_hi {
      hi = v
      have_hi = true
    } else {
      if n >= cap { return -2i64 }
      out[n] = ((hi * 16i32) + v) as u8
      n = n + 1usize
      have_hi = false
    }
  }
  if have_hi { return -1i64 }
  n as i64
}

fn splitmix64(mut x: u64) -> u64 {
  x = wrapping_add(x, 11400714819323198485u64)
  x = wrapping_mul(x ^ (x >> 30u64), 13787848793156543929u64)
  x = wrapping_mul(x ^ (x >> 27u64), 10723151780598845931u64)
  x ^ (x >> 31u64)
}

// Fast 64-bit word-folded digest (identical across Phase, C++20, and Python)
fn hash_bytes_fast(seed: u64, buf: &[u8]) -> u64 {
  let len: usize = buf.len()
  let mut h: u64 = seed ^ (wrapping_mul(len as u64, 11400714819323198485u64))
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let s8: &[u8] = &buf[i..(i + 8usize)]
    let w: u64 = (s8[0usize] as u64) |
      ((s8[1usize] as u64) << 8u64) |
      ((s8[2usize] as u64) << 16u64) |
      ((s8[3usize] as u64) << 24u64) |
      ((s8[4usize] as u64) << 32u64) |
      ((s8[5usize] as u64) << 40u64) |
      ((s8[6usize] as u64) << 48u64) |
      ((s8[7usize] as u64) << 56u64)
    h = wrapping_mul(h ^ w, 1099511628211u64)
    i = i + 8usize
  }
  let mut tail: u64 = 0u64
  let mut sh: u64 = 0u64
  while i < len {
    tail = tail | ((buf[i] as u64) << sh)
    sh = sh + 8u64
    i = i + 1usize
  }
  if sh > 0u64 {
    h = wrapping_mul(h ^ tail, 1099511628211u64)
  }
  h
}

fn err_name(rc: i32) -> str {
  if rc == WS_OK { return "OK" }
  if rc == ERR_TRUNC_HDR { return "ERR_TRUNC_HDR" }
  if rc == ERR_TRUNC_PAYLOAD { return "ERR_TRUNC_PAYLOAD" }
  if rc == ERR_RSV_NONZERO { return "ERR_RSV_NONZERO" }
  if rc == ERR_BAD_OPCODE { return "ERR_BAD_OPCODE" }
  if rc == ERR_UNMASKED_C2S { return "ERR_UNMASKED_C2S" }
  if rc == ERR_MASKED_S2C { return "ERR_MASKED_S2C" }
  if rc == ERR_NONMIN_LEN16 { return "ERR_NONMIN_LEN16" }
  if rc == ERR_NONMIN_LEN64 { return "ERR_NONMIN_LEN64" }
  if rc == ERR_LEN64_MSB { return "ERR_LEN64_MSB" }
  if rc == ERR_CTRL_TOO_BIG { return "ERR_CTRL_TOO_BIG" }
  if rc == ERR_CTRL_FRAG { return "ERR_CTRL_FRAG" }
  if rc == ERR_UNEXPECTED_CONT { return "ERR_UNEXPECTED_CONT" }
  if rc == ERR_EXPECTED_CONT { return "ERR_EXPECTED_CONT" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_CLOSE_LEN1 { return "ERR_CLOSE_LEN1" }
  if rc == ERR_BAD_CLOSE_CODE { return "ERR_BAD_CLOSE_CODE" }
  if rc == ERR_INCOMPLETE_MSG { return "ERR_INCOMPLETE_MSG" }
  if rc == ERR_BAD_HANDSHAKE { return "ERR_BAD_HANDSHAKE" }
  "ERR_CAPACITY"
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

// ============================================================================
// 2. FIPS 180-4 SHA-1 + RFC 4648 Base64 + RFC 6455 Sec 1.3 / 4.2 Handshake
// ============================================================================

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn sha1_block(h: &mut [u32], blk: &[u8], off: usize, w: &mut [u32]) -> () {
  for i in 0usize..16usize {
    let p: usize = off + i * 4usize
    w[i] = ((blk[p] as u32) << 24u32) |
      ((blk[p + 1usize] as u32) << 16u32) |
      ((blk[p + 2usize] as u32) << 8u32) |
      (blk[p + 3usize] as u32)
  }
  for i in 16usize..80usize {
    let x: u32 = w[i - 3usize] ^ w[i - 8usize] ^ w[i - 14usize] ^ w[i - 16usize]
    w[i] = rotl32(x, 1u32)
  }
  let mut a: u32 = h[0usize]
  let mut b: u32 = h[1usize]
  let mut c: u32 = h[2usize]
  let mut d: u32 = h[3usize]
  let mut e: u32 = h[4usize]

  for i in 0usize..80usize {
    let mut f: u32 = 0u32
    let mut k: u32 = 0u32
    if i < 20usize {
      f = (b & c) | ((!b) & d)
      k = 1518500249u32
    } else if i < 40usize {
      f = b ^ c ^ d
      k = 1859775393u32
    } else if i < 60usize {
      f = (b & c) | (b & d) | (c & d)
      k = 2400959708u32
    } else {
      f = b ^ c ^ d
      k = 3395469782u32
    }
    let temp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), k), w[i])
    e = d
    d = c
    c = rotl32(b, 30u32)
    b = a
    a = temp
  }

  h[0usize] = wrapping_add(h[0usize], a)
  h[1usize] = wrapping_add(h[1usize], b)
  h[2usize] = wrapping_add(h[2usize], c)
  h[3usize] = h[3usize] + d
  h[4usize] = wrapping_add(h[4usize], e)
}

fn sha1_digest(msg: &[u8], len: usize, out20: &mut [u8]) -> () {
  region sr {
    let mut h = alloc<u32>(5usize) in sr
    let mut w = alloc<u32>(80usize) in sr
    let mut tail = alloc<u8>(128usize) in sr
    h[0usize] = 1732584193u32
    h[1usize] = 4023233417u32
    h[2usize] = 2562383102u32
    h[3usize] = 271733878u32
    h[4usize] = 3285377520u32

    let mut pos: usize = 0usize
    while pos + 64usize <= len {
      sha1_block(h, msg, pos, w)
      pos = pos + 64usize
    }

    let rem: usize = len - pos
    for i in 0usize..128usize { tail[i] = 0u8 }
    for i in 0usize..rem { tail[i] = msg[pos + i] }
    tail[rem] = 128u8
    let pad_blocks: usize = if rem + 1usize + 8usize <= 64usize { 1usize } else { 2usize }
    let bit_len: u64 = (len as u64) * 8u64
    let end_off: usize = pad_blocks * 64usize
    for i in 0usize..8usize {
      let sh: u64 = ((7usize - i) * 8usize) as u64
      tail[end_off - 8usize + i] = ((bit_len >> sh) & 255u64) as u8
    }
    sha1_block(h, tail, 0usize, w)
    if pad_blocks == 2usize {
      sha1_block(h, tail, 64usize, w)
    }

    for i in 0usize..5usize {
      let v: u32 = h[i]
      out20[i * 4usize] = ((v >> 24u32) & 255u32) as u8
      out20[i * 4usize + 1usize] = ((v >> 16u32) & 255u32) as u8
      out20[i * 4usize + 2usize] = ((v >> 8u32) & 255u32) as u8
      out20[i * 4usize + 3usize] = (v & 255u32) as u8
    }
  }
}

fn b64_char(idx: u32) -> u8 {
  if idx < 26u32 { return (65u32 + idx) as u8 }
  if idx < 52u32 { return (97u32 + (idx - 26u32)) as u8 }
  if idx < 62u32 { return (48u32 + (idx - 52u32)) as u8 }
  if idx == 62u32 { return 43u8 }
  47u8
}

fn b64_encode(src: &[u8], len: usize, out: &mut [u8]) -> usize {
  let mut i: usize = 0usize
  let mut o: usize = 0usize
  while i + 3usize <= len {
    let n: u32 = ((src[i] as u32) << 16u32) |
      ((src[i + 1usize] as u32) << 8u32) |
      (src[i + 2usize] as u32)
    out[o] = b64_char((n >> 18u32) & 63u32)
    out[o + 1usize] = b64_char((n >> 12u32) & 63u32)
    out[o + 2usize] = b64_char((n >> 6u32) & 63u32)
    out[o + 3usize] = b64_char(n & 63u32)
    i = i + 3usize
    o = o + 4usize
  }
  let rem: usize = len - i
  if rem == 1usize {
    let n: u32 = (src[i] as u32) << 16u32
    out[o] = b64_char((n >> 18u32) & 63u32)
    out[o + 1usize] = b64_char((n >> 12u32) & 63u32)
    out[o + 2usize] = 61u8
    out[o + 3usize] = 61u8
    o = o + 4usize
  } else if rem == 2usize {
    let n: u32 = ((src[i] as u32) << 16u32) | ((src[i + 1usize] as u32) << 8u32)
    out[o] = b64_char((n >> 18u32) & 63u32)
    out[o + 1usize] = b64_char((n >> 12u32) & 63u32)
    out[o + 2usize] = b64_char((n >> 6u32) & 63u32)
    out[o + 3usize] = 61u8
    o = o + 4usize
  }
  o
}

fn is_b64_digit(c: u8) -> bool {
  if c >= 65u8 && c <= 90u8 { return true }
  if c >= 97u8 && c <= 122u8 { return true }
  if c >= 48u8 && c <= 57u8 { return true }
  c == 43u8 || c == 47u8
}

// Validate Sec-WebSocket-Key is canonical 24-char Base64 encoding of 16 bytes
fn is_valid_ws_key(key: &[u8], off: usize, len: usize) -> bool {
  if len != 24usize || off + len > key.len() { return false }
  if key[off + 22usize] != 61u8 || key[off + 23usize] != 61u8 { return false }
  for i in 0usize..22usize {
    if !is_b64_digit(key[off + i]) { return false }
  }
  // Last non-pad char (index 21) encodes 2 data bits + 4 zero pad bits -> must be A/Q/g/w (low 4 bits == 0)
  let c21: u8 = key[off + 21usize]
  let v21: u32 = if c21 >= 65u8 && c21 <= 90u8 { (c21 - 65u8) as u32 }
    else if c21 >= 97u8 && c21 <= 122u8 { (c21 - 71u8) as u32 }
    else if c21 >= 48u8 && c21 <= 57u8 { (c21 + 4u8) as u32 }
    else if c21 == 43u8 { 62u32 } else { 63u32 }
  (v21 & 15u32) == 0u32
}

// RFC 6455 Sec 1.3: Base64(SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) -> 28 bytes
fn ws_compute_accept(key: &[u8], off: usize, len: usize, out28: &mut [u8]) -> i32 {
  if !is_valid_ws_key(key, off, len) { return ERR_BAD_HANDSHAKE }
  region hr {
    let guid: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    let mut cat = alloc<u8>(64usize) in hr
    let mut dig = alloc<u8>(20usize) in hr
    for i in 0usize..24usize { cat[i] = key[off + i] }
    for i in 0usize..36usize { cat[24usize + i] = str_byte(guid, i) }
    sha1_digest(cat, 60usize, dig)
    let _n: usize = b64_encode(dig, 20usize, out28)
    WS_OK
  }
}

fn slice_eq_ci(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() || off + len > buf.len() { return false }
  for i in 0usize..len {
    if ascii_lower(buf[off + i]) != ascii_lower(str_byte(lit, i)) { return false }
  }
  true
}

// Check if comma-separated HTTP header value contains token (case-insensitive)
fn header_has_token_ci(buf: &[u8], off: usize, len: usize, tok: str) -> bool {
  let mut p: usize = off
  let end: usize = off + len
  while p < end {
    while p < end && (buf[p] == 32u8 || buf[p] == 9u8 || buf[p] == 44u8) { p = p + 1usize }
    let s: usize = p
    while p < end && buf[p] != 44u8 { p = p + 1usize }
    let mut e: usize = p
    while e > s && (buf[e - 1usize] == 32u8 || buf[e - 1usize] == 9u8) { e = e - 1usize }
    if slice_eq_ci(buf, s, e - s, tok) { return true }
  }
  false
}

// Validate RFC 6455 Sec 4.2.1 HTTP/1.1 Upgrade request and write 28-byte Sec-WebSocket-Accept
fn ws_parse_http_upgrade(req: &[u8], len: usize, accept28: &mut [u8]) -> i32 {
  // Find first CRLF
  let mut line_end: usize = 0usize
  let mut found_rl: bool = false
  let mut i: usize = 0usize
  while i + 1usize < len {
    if req[i] == 13u8 && req[i + 1usize] == 10u8 {
      line_end = i
      found_rl = true
      break
    }
    i = i + 1usize
  }
  if !found_rl || line_end < 14usize { return ERR_BAD_HANDSHAKE }
  // Request-Line must start with "GET " and end with " HTTP/1.1"
  if req[0usize] != 71u8 || req[1usize] != 69u8 || req[2usize] != 84u8 || req[3usize] != 32u8 {
    return ERR_BAD_HANDSHAKE
  }
  if !slice_eq_ci(req, line_end - 9usize, 9usize, " HTTP/1.1") {
    return ERR_BAD_HANDSHAKE
  }

  let mut has_host: bool = false
  let mut has_upgrade: bool = false
  let mut has_conn: bool = false
  let mut has_ver: bool = false
  let mut has_key: bool = false
  let mut key_off: usize = 0usize
  let mut key_len: usize = 0usize

  let mut pos: usize = line_end + 2usize
  let mut saw_end: bool = false
  while pos + 1usize < len {
    if req[pos] == 13u8 && req[pos + 1usize] == 10u8 {
      saw_end = true
      break
    }
    let mut le: usize = pos
    let mut ok_le: bool = false
    while le + 1usize < len {
      if req[le] == 13u8 && req[le + 1usize] == 10u8 { ok_le = true; break }
      le = le + 1usize
    }
    if !ok_le { return ERR_BAD_HANDSHAKE }
    // Find ':'
    let mut colon: usize = pos
    while colon < le && req[colon] != 58u8 { colon = colon + 1usize }
    if colon == pos || colon >= le { return ERR_BAD_HANDSHAKE }
    let n_off: usize = pos
    let n_len: usize = colon - pos
    let mut v_off: usize = colon + 1usize
    while v_off < le && (req[v_off] == 32u8 || req[v_off] == 9u8) { v_off = v_off + 1usize }
    let mut v_end: usize = le
    while v_end > v_off && (req[v_end - 1usize] == 32u8 || req[v_end - 1usize] == 9u8) { v_end = v_end - 1usize }
    let v_len: usize = v_end - v_off

    if slice_eq_ci(req, n_off, n_len, "host") {
      if v_len > 0usize { has_host = true }
    } else if slice_eq_ci(req, n_off, n_len, "upgrade") {
      if header_has_token_ci(req, v_off, v_len, "websocket") { has_upgrade = true }
    } else if slice_eq_ci(req, n_off, n_len, "connection") {
      if header_has_token_ci(req, v_off, v_len, "upgrade") { has_conn = true }
    } else if slice_eq_ci(req, n_off, n_len, "sec-websocket-version") {
      if v_len == 2usize && req[v_off] == 49u8 && req[v_off + 1usize] == 51u8 { has_ver = true }
      else { return ERR_BAD_HANDSHAKE }
    } else if slice_eq_ci(req, n_off, n_len, "sec-websocket-key") {
      if has_key { return ERR_BAD_HANDSHAKE }
      has_key = true
      key_off = v_off
      key_len = v_len
    }
    pos = le + 2usize
  }
  if !saw_end || !has_host || !has_upgrade || !has_conn || !has_ver || !has_key {
    return ERR_BAD_HANDSHAKE
  }
  ws_compute_accept(req, key_off, key_len, accept28)
}

// ============================================================================
// 3. Strict Streaming RFC 3629 UTF-8 Validator (Bjoern Hoehrmann DFA + 8B ASCII)
// ============================================================================

fn init_utf8_dfa(dfa: &mut [u8]) -> () {
  // Byte classes [0..255]:
  // 00..7f -> 0 (ASCII)
  // 80..8f -> 1, 90..9f -> 9, a0..bf -> 7
  // c0..c1 -> 8 (overlong), c2..df -> 2
  // e0 -> 10, e1..ec -> 3, ed -> 4 (surrogate check), ee..ef -> 3
  // f0 -> 11, f1..f3 -> 6, f4 -> 5, f5..ff -> 8
  for b in 0usize..256usize {
    let mut cls: u8 = 8u8
    if b <= 127usize { cls = 0u8 }
    else if b <= 143usize { cls = 1u8 }
    else if b <= 159usize { cls = 9u8 }
    else if b <= 191usize { cls = 7u8 }
    else if b <= 193usize { cls = 8u8 }
    else if b <= 223usize { cls = 2u8 }
    else if b == 224usize { cls = 10u8 }
    else if b <= 236usize { cls = 3u8 }
    else if b == 237usize { cls = 4u8 }
    else if b <= 239usize { cls = 3u8 }
    else if b == 240usize { cls = 11u8 }
    else if b <= 243usize { cls = 6u8 }
    else if b == 244usize { cls = 5u8 }
    else { cls = 8u8 }
    dfa[b] = cls
  }
  // State transition table [256..364] (9 states * 12 classes = 108 entries)
  // States: 0=ACCEPT, 12=REJECT, 24=expect 1 cont, 36=expect 2 cont,
  // 48=after ED (reject A0..BF), 60=after F4 (reject 90..BF),
  // 72=expect 3 cont, 84=after E0 (reject 80..9F), 96=after F0 (reject 80..8F)
  for k in 256usize..364usize { dfa[k] = 12u8 }
  // State 0 (ACCEPT)
  dfa[256usize + 0usize] = 0u8
  dfa[256usize + 2usize] = 24u8
  dfa[256usize + 3usize] = 36u8
  dfa[256usize + 4usize] = 48u8
  dfa[256usize + 5usize] = 60u8
  dfa[256usize + 6usize] = 72u8
  dfa[256usize + 10usize] = 84u8
  dfa[256usize + 11usize] = 96u8
  // State 24 (need 1 continuation: class 1, 7, 9 -> 0)
  dfa[256usize + 24usize + 1usize] = 0u8
  dfa[256usize + 24usize + 7usize] = 0u8
  dfa[256usize + 24usize + 9usize] = 0u8
  // State 36 (need 2 continuations: class 1, 7, 9 -> 24)
  dfa[256usize + 36usize + 1usize] = 24u8
  dfa[256usize + 36usize + 7usize] = 24u8
  dfa[256usize + 36usize + 9usize] = 24u8
  // State 48 (after 0xED: only 80..9F -> class 1, 9 -> 24)
  dfa[256usize + 48usize + 1usize] = 24u8
  dfa[256usize + 48usize + 9usize] = 24u8
  // State 60 (after 0xF4: only 80..8F -> class 1 -> 36)
  dfa[256usize + 60usize + 1usize] = 36u8
  // State 72 (need 3 continuations: class 1, 7, 9 -> 36)
  dfa[256usize + 72usize + 1usize] = 36u8
  dfa[256usize + 72usize + 7usize] = 36u8
  dfa[256usize + 72usize + 9usize] = 36u8
  // State 84 (after 0xE0: only A0..BF -> class 7 -> 24)
  dfa[256usize + 84usize + 7usize] = 24u8
  // State 96 (after 0xF0: only 90..BF -> class 7, 9 -> 36)
  dfa[256usize + 96usize + 7usize] = 36u8
  dfa[256usize + 96usize + 9usize] = 36u8
}

// Feed slice into streaming UTF-8 DFA with 8-byte ASCII fast path.
fn utf8_dfa_feed(dfa: &[u8], mut state: u32, buf: &[u8]) -> u32 {
  if dfa.len() < 364usize { return UTF8_REJECT }
  let len: usize = buf.len()
  let mut i: usize = 0usize
  while i < len {
    if state == UTF8_ACCEPT && i + 8usize <= len {
      let s8: &[u8] = &buf[i..(i + 8usize)]
      let w: u64 = (s8[0usize] as u64) |
        ((s8[1usize] as u64) << 8u64) |
        ((s8[2usize] as u64) << 16u64) |
        ((s8[3usize] as u64) << 24u64) |
        ((s8[4usize] as u64) << 32u64) |
        ((s8[5usize] as u64) << 40u64) |
        ((s8[6usize] as u64) << 48u64) |
        ((s8[7usize] as u64) << 56u64)
      if (w & 9259542123273814144u64) == 0u64 {
        i = i + 8usize
        continue
      }
    }
    let byte: usize = buf[i] as usize
    let cls: usize = dfa[byte] as usize
    let next_idx: usize = 256usize + (state as usize) + cls
    if next_idx >= dfa.len() { return UTF8_REJECT }
    state = dfa[next_idx] as u32
    if state == UTF8_REJECT { return UTF8_REJECT }
    i = i + 1usize
  }
  state
}

// ============================================================================
// 4. 64-Bit Word XOR Masking (Handles Unaligned Tails & Arbitrary Phase)
// ============================================================================

fn mask_u64_from_key(m0: u8, m1: u8, m2: u8, m3: u8) -> u64 {
  let lo: u64 = (m0 as u64) |
    ((m1 as u64) << 8u64) |
    ((m2 as u64) << 16u64) |
    ((m3 as u64) << 24u64)
  lo | (lo << 32u64)
}

// XOR-mask/unmask `src` into `dst` (same length) using 64-bit words plus unaligned tail loop.
// Uses fixed 8-byte sub-slices so LLVM collapses all 8 byte checks into one ldr/eor/stur.
fn ws_xor_mask_copy(
  src: &[u8],
  dst: &mut [u8],
  m0: u8,
  m1: u8,
  m2: u8,
  m3: u8
) -> () {
  let len: usize = src.len()
  if dst.len() < len { return }
  let mask64: u64 = mask_u64_from_key(m0, m1, m2, m3)
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let s8: &[u8] = &src[i..(i + 8usize)]
    let d8: &mut [u8] = &mut dst[i..(i + 8usize)]
    let w: u64 = (s8[0usize] as u64) |
      ((s8[1usize] as u64) << 8u64) |
      ((s8[2usize] as u64) << 16u64) |
      ((s8[3usize] as u64) << 24u64) |
      ((s8[4usize] as u64) << 32u64) |
      ((s8[5usize] as u64) << 40u64) |
      ((s8[6usize] as u64) << 48u64) |
      ((s8[7usize] as u64) << 56u64)
    let x: u64 = w ^ mask64
    d8[0usize] = (x & 255u64) as u8
    d8[1usize] = ((x >> 8u64) & 255u64) as u8
    d8[2usize] = ((x >> 16u64) & 255u64) as u8
    d8[3usize] = ((x >> 24u64) & 255u64) as u8
    d8[4usize] = ((x >> 32u64) & 255u64) as u8
    d8[5usize] = ((x >> 40u64) & 255u64) as u8
    d8[6usize] = ((x >> 48u64) & 255u64) as u8
    d8[7usize] = ((x >> 56u64) & 255u64) as u8
    i = i + 8usize
  }
  while i < len {
    let rem: usize = i & 3usize
    let mb: u8 = if rem == 0usize { m0 } else if rem == 1usize { m1 } else if rem == 2usize { m2 } else { m3 }
    dst[i] = src[i] ^ mb
    i = i + 1usize
  }
}

// Fused single-pass 64-bit XOR unmask + FNV digest fold (bit-exact with ws_xor_mask_copy + hash_bytes_fast).
// Used when a frame payload needs neither UTF-8 nor Close-code inspection (e.g. binary, ping, pong).
// Reassociates (h ^ (w ^ mask64)) so w ^ mask64 executes in parallel with the previous multiply,
// and unrolls 32 bytes per iteration via fixed sub-slice to collapse bounds checks into ldp.
fn ws_unmask_and_hash(
  seed: u64,
  src: &[u8],
  m0: u8,
  m1: u8,
  m2: u8,
  m3: u8
) -> u64 {
  let len: usize = src.len()
  let mut h: u64 = seed ^ (wrapping_mul(len as u64, 11400714819323198485u64))
  let mask64: u64 = mask_u64_from_key(m0, m1, m2, m3)
  let mut i: usize = 0usize
  while i + 32usize <= len {
    let s32: &[u8] = &src[i..(i + 32usize)]
    let w0: u64 = (s32[0usize] as u64) |
      ((s32[1usize] as u64) << 8u64) |
      ((s32[2usize] as u64) << 16u64) |
      ((s32[3usize] as u64) << 24u64) |
      ((s32[4usize] as u64) << 32u64) |
      ((s32[5usize] as u64) << 40u64) |
      ((s32[6usize] as u64) << 48u64) |
      ((s32[7usize] as u64) << 56u64)
    let w1: u64 = (s32[8usize] as u64) |
      ((s32[9usize] as u64) << 8u64) |
      ((s32[10usize] as u64) << 16u64) |
      ((s32[11usize] as u64) << 24u64) |
      ((s32[12usize] as u64) << 32u64) |
      ((s32[13usize] as u64) << 40u64) |
      ((s32[14usize] as u64) << 48u64) |
      ((s32[15usize] as u64) << 56u64)
    let w2: u64 = (s32[16usize] as u64) |
      ((s32[17usize] as u64) << 8u64) |
      ((s32[18usize] as u64) << 16u64) |
      ((s32[19usize] as u64) << 24u64) |
      ((s32[20usize] as u64) << 32u64) |
      ((s32[21usize] as u64) << 40u64) |
      ((s32[22usize] as u64) << 48u64) |
      ((s32[23usize] as u64) << 56u64)
    let w3: u64 = (s32[24usize] as u64) |
      ((s32[25usize] as u64) << 8u64) |
      ((s32[26usize] as u64) << 16u64) |
      ((s32[27usize] as u64) << 24u64) |
      ((s32[28usize] as u64) << 32u64) |
      ((s32[29usize] as u64) << 40u64) |
      ((s32[30usize] as u64) << 48u64) |
      ((s32[31usize] as u64) << 56u64)
    let u0: u64 = w0 ^ mask64
    let u1: u64 = w1 ^ mask64
    let u2: u64 = w2 ^ mask64
    let u3: u64 = w3 ^ mask64
    h = wrapping_mul(h ^ u0, 1099511628211u64)
    h = wrapping_mul(h ^ u1, 1099511628211u64)
    h = wrapping_mul(h ^ u2, 1099511628211u64)
    h = wrapping_mul(h ^ u3, 1099511628211u64)
    i = i + 32usize
  }
  while i + 8usize <= len {
    let s8: &[u8] = &src[i..(i + 8usize)]
    let w: u64 = (s8[0usize] as u64) |
      ((s8[1usize] as u64) << 8u64) |
      ((s8[2usize] as u64) << 16u64) |
      ((s8[3usize] as u64) << 24u64) |
      ((s8[4usize] as u64) << 32u64) |
      ((s8[5usize] as u64) << 40u64) |
      ((s8[6usize] as u64) << 48u64) |
      ((s8[7usize] as u64) << 56u64)
    let u: u64 = w ^ mask64
    h = wrapping_mul(h ^ u, 1099511628211u64)
    i = i + 8usize
  }
  let mut tail: u64 = 0u64
  let mut sh: u64 = 0u64
  while i < len {
    let rem: usize = i & 3usize
    let mb: u8 = if rem == 0usize { m0 } else if rem == 1usize { m1 } else if rem == 2usize { m2 } else { m3 }
    tail = tail | (((src[i] ^ mb) as u64) << sh)
    sh = sh + 8u64
    i = i + 1usize
  }
  if sh > 0u64 {
    h = wrapping_mul(h ^ tail, 1099511628211u64)
  }
  h
}

// ============================================================================
// 5. RFC 6455 Strict Close-Code Validation & Frame Encoder / Stream Decoder
// ============================================================================

fn is_valid_close_code(code: u16) -> bool {
  if code >= 1000u16 && code <= 1003u16 { return true }
  if code >= 1007u16 && code <= 1011u16 { return true }
  if code >= 3000u16 && code <= 4999u16 { return true }
  false
}

fn is_valid_opcode(op: u8) -> bool {
  op == OP_CONT || op == OP_TEXT || op == OP_BINARY ||
    op == OP_CLOSE || op == OP_PING || op == OP_PONG
}

fn is_control_opcode(op: u8) -> bool {
  (op & 8u8) != 0u8
}

// Encode a single RFC 6455 frame with minimal length encoding and optional 64-bit XOR mask.
// Returns encoded byte count or < 0 on capacity error.
fn ws_encode_frame(
  out: &mut [u8],
  out_off: usize,
  out_cap: usize,
  fin: bool,
  rsv: u8,
  opcode: u8,
  masked: bool,
  m0: u8,
  m1: u8,
  m2: u8,
  m3: u8,
  payload: &[u8],
  pay_off: usize,
  pay_len: usize
) -> i64 {
  let ext_len: usize = if pay_len <= 125usize { 0usize }
    else if pay_len <= 65535usize { 2usize }
    else { 8usize }
  let mask_len: usize = if masked { 4usize } else { 0usize }
  let total: usize = 2usize + ext_len + mask_len + pay_len
  if out_off + total > out_cap { return ERR_CAPACITY as i64 }

  let b0: u8 = (if fin { 128u8 } else { 0u8 }) | ((rsv & 7u8) << 4u8) | (opcode & 15u8)
  let mbit: u8 = if masked { 128u8 } else { 0u8 }
  let mut p: usize = out_off
  out[p] = b0
  if pay_len <= 125usize {
    out[p + 1usize] = mbit | (pay_len as u8)
    p = p + 2usize
  } else if pay_len <= 65535usize {
    out[p + 1usize] = mbit | 126u8
    out[p + 2usize] = ((pay_len >> 8usize) & 255usize) as u8
    out[p + 3usize] = (pay_len & 255usize) as u8
    p = p + 4usize
  } else {
    out[p + 1usize] = mbit | 127u8
    let pl64: u64 = pay_len as u64
    for k in 0usize..8usize {
      let sh: u64 = ((7usize - k) * 8usize) as u64
      out[p + 2usize + k] = ((pl64 >> sh) & 255u64) as u8
    }
    p = p + 10usize
  }

  if masked {
    out[p] = m0
    out[p + 1usize] = m1
    out[p + 2usize] = m2
    out[p + 3usize] = m3
    p = p + 4usize
    if pay_len > 0usize {
      ws_xor_mask_copy(&payload[pay_off..(pay_off + pay_len)], &mut out[p..(p + pay_len)], m0, m1, m2, m3)
    }
  } else {
    for k in 0usize..pay_len {
      out[p + k] = payload[pay_off + k]
    }
  }
  total as i64
}

// Decode and strictly validate a complete RFC 6455 frame stream in `wire[wire_off..wire_off+wire_len]`.
// `scratch` must be large enough for the largest single frame payload.
// `stats_out` (length >= 5):
//   [0] = frame_count
//   [1] = message_count (completed data + control frames)
//   [2] = total_payload_bytes
//   [3] = control_frame_count
//   [4] = canonical_digest
fn ws_decode_stream(
  wire: &[u8],
  wire_off: usize,
  wire_len: usize,
  role: u8,
  dfa: &[u8],
  scratch: &mut [u8],
  scratch_cap: usize,
  stats_out: &mut [u64]
) -> i32 {
  let mut pos: usize = 0usize
  let mut frag_active: bool = false
  let mut frag_opcode: u8 = 0u8
  let mut utf8_state: u32 = UTF8_ACCEPT

  let mut frames: u64 = 0u64
  let mut msgs: u64 = 0u64
  let mut pay_total: u64 = 0u64
  let mut ctrl_frames: u64 = 0u64
  let mut digest: u64 = 14695981039346656037u64

  while pos < wire_len {
    if pos + 2usize > wire_len { return ERR_TRUNC_HDR }
    let b0: u8 = wire[wire_off + pos]
    let b1: u8 = wire[wire_off + pos + 1usize]
    pos = pos + 2usize

    let fin: bool = (b0 & 128u8) != 0u8
    let rsv: u8 = (b0 >> 4u8) & 7u8
    let opcode: u8 = b0 & 15u8
    let masked: bool = (b1 & 128u8) != 0u8
    let len7: u8 = b1 & 127u8

    // 1. RSV1/2/3 MUST be 0
    if rsv != 0u8 { return ERR_RSV_NONZERO }
    // 2. Valid opcode check
    if !is_valid_opcode(opcode) { return ERR_BAD_OPCODE }
    // 3. Mask direction enforcement
    if role == ROLE_SERVER && !masked { return ERR_UNMASKED_C2S }
    if role == ROLE_CLIENT && masked { return ERR_MASKED_S2C }

    // 4. Payload length with strict minimal-length & MSB=0 enforcement
    let mut pay_len: usize = 0usize
    if len7 <= 125u8 {
      pay_len = len7 as usize
    } else if len7 == 126u8 {
      if pos + 2usize > wire_len { return ERR_TRUNC_HDR }
      let l16: usize = ((wire[wire_off + pos] as usize) << 8usize) |
        (wire[wire_off + pos + 1usize] as usize)
      pos = pos + 2usize
      if l16 < 126usize { return ERR_NONMIN_LEN16 }
      pay_len = l16
    } else {
      if pos + 8usize > wire_len { return ERR_TRUNC_HDR }
      if (wire[wire_off + pos] & 128u8) != 0u8 { return ERR_LEN64_MSB }
      let mut l64: u64 = 0u64
      for k in 0usize..8usize {
        l64 = (l64 << 8u64) | (wire[wire_off + pos + k] as u64)
      }
      pos = pos + 8usize
      if l64 < 65536u64 { return ERR_NONMIN_LEN64 }
      if l64 > (wire_len - pos) as u64 { return ERR_TRUNC_PAYLOAD }
      pay_len = l64 as usize
    }

    // 5. Control frame constraints (FIN=1, payload <= 125B)
    let is_ctrl: bool = is_control_opcode(opcode)
    if is_ctrl {
      if !fin { return ERR_CTRL_FRAG }
      if pay_len > 125usize { return ERR_CTRL_TOO_BIG }
    }

    // 6. Masking key
    let mut m0: u8 = 0u8
    let mut m1: u8 = 0u8
    let mut m2: u8 = 0u8
    let mut m3: u8 = 0u8
    if masked {
      if pos + 4usize > wire_len { return ERR_TRUNC_HDR }
      m0 = wire[wire_off + pos]
      m1 = wire[wire_off + pos + 1usize]
      m2 = wire[wire_off + pos + 2usize]
      m3 = wire[wire_off + pos + 3usize]
      pos = pos + 4usize
    }

    // 7. Payload bounds check
    if pos + pay_len > wire_len { return ERR_TRUNC_PAYLOAD }
    if pay_len > scratch_cap { return ERR_CAPACITY }

    // 8. Unmask (if masked) via 64-bit word XOR into scratch when needed for UTF-8/Close inspection.
    // For binary/ping/pong frames, fuse unmask + FNV digest folding in a single pass over `wire`.
    let pay_in_off: usize = wire_off + pos
    pos = pos + pay_len
    let need_scratch: bool = (opcode == OP_CLOSE) || (opcode == OP_TEXT) || (opcode == OP_CONT && frag_opcode == OP_TEXT)
    if masked && pay_len > 0usize && need_scratch {
      ws_xor_mask_copy(&wire[pay_in_off..(pay_in_off + pay_len)], &mut scratch[0usize..pay_len], m0, m1, m2, m3)
    }

    // 9. Fragmentation & Control-Frame State Machine + Streaming UTF-8 / Close Validation
    if is_ctrl {
      ctrl_frames = ctrl_frames + 1u64
      msgs = msgs + 1u64
      if opcode == OP_CLOSE {
        if pay_len == 1usize { return ERR_CLOSE_LEN1 }
        if pay_len >= 2usize {
          let c_hi: u16 = if masked { scratch[0usize] as u16 } else { wire[pay_in_off] as u16 }
          let c_lo: u16 = if masked { scratch[1usize] as u16 } else { wire[pay_in_off + 1usize] as u16 }
          let code: u16 = (c_hi << 8u16) | c_lo
          if !is_valid_close_code(code) { return ERR_BAD_CLOSE_CODE }
          if pay_len > 2usize {
            let cs: u32 = if masked {
              utf8_dfa_feed(dfa, UTF8_ACCEPT, &scratch[2usize..pay_len])
            } else {
              utf8_dfa_feed(dfa, UTF8_ACCEPT, &wire[(pay_in_off + 2usize)..(pay_in_off + pay_len)])
            }
            if cs != UTF8_ACCEPT { return ERR_BAD_UTF8 }
          }
        }
      }
    } else if opcode == OP_CONT {
      if !frag_active { return ERR_UNEXPECTED_CONT }
      if frag_opcode == OP_TEXT && pay_len > 0usize {
        utf8_state = if masked {
          utf8_dfa_feed(dfa, utf8_state, &scratch[0usize..pay_len])
        } else {
          utf8_dfa_feed(dfa, utf8_state, &wire[pay_in_off..(pay_in_off + pay_len)])
        }
        if utf8_state == UTF8_REJECT { return ERR_BAD_UTF8 }
      }
      if fin {
        if frag_opcode == OP_TEXT && utf8_state != UTF8_ACCEPT { return ERR_BAD_UTF8 }
        frag_active = false
        frag_opcode = 0u8
        utf8_state = UTF8_ACCEPT
        msgs = msgs + 1u64
      }
    } else {
      // OP_TEXT or OP_BINARY
      if frag_active { return ERR_EXPECTED_CONT }
      if opcode == OP_TEXT {
        utf8_state = UTF8_ACCEPT
        if pay_len > 0usize {
          utf8_state = if masked {
            utf8_dfa_feed(dfa, utf8_state, &scratch[0usize..pay_len])
          } else {
            utf8_dfa_feed(dfa, utf8_state, &wire[pay_in_off..(pay_in_off + pay_len)])
          }
          if utf8_state == UTF8_REJECT { return ERR_BAD_UTF8 }
        }
        if fin {
          if utf8_state != UTF8_ACCEPT { return ERR_BAD_UTF8 }
          msgs = msgs + 1u64
        } else {
          frag_active = true
          frag_opcode = OP_TEXT
        }
      } else {
        if fin {
          msgs = msgs + 1u64
        } else {
          frag_active = true
          frag_opcode = OP_BINARY
        }
      }
    }

    // Fold frame metadata + unmasked payload into canonical digest
    let meta: u64 = ((if fin { 1u64 } else { 0u64 }) << 56u64) |
      ((opcode as u64) << 48u64) |
      (pay_len as u64)
    digest = wrapping_mul(digest ^ meta, 1099511628211u64)
    if pay_len > 0usize {
      digest = if masked {
        if need_scratch {
          hash_bytes_fast(digest, &scratch[0usize..pay_len])
        } else {
          ws_unmask_and_hash(digest, &wire[pay_in_off..(pay_in_off + pay_len)], m0, m1, m2, m3)
        }
      } else {
        hash_bytes_fast(digest, &wire[pay_in_off..(pay_in_off + pay_len)])
      }
    }

    frames = frames + 1u64
    pay_total = pay_total + (pay_len as u64)
  }

  if frag_active { return ERR_INCOMPLETE_MSG }
  stats_out[0usize] = frames
  stats_out[1usize] = msgs
  stats_out[2usize] = pay_total
  stats_out[3usize] = ctrl_frames
  stats_out[4usize] = splitmix64(digest)
  WS_OK
}

// ============================================================================
// 6. Autobahn-Style Strict Conformance Suite (44 Cases, Exact 3-Way Parity)
// ============================================================================

fn copy_str_to(s: str, dst: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[off + i] = str_byte(s, i) }
  n
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut dfa = alloc<u8>(364usize) in tr
    init_utf8_dfa(dfa)

    let mut wire = alloc<u8>(131072usize) in tr
    let mut pay = alloc<u8>(70000usize) in tr
    let mut scratch = alloc<u8>(70000usize) in tr
    let mut stats = alloc<u64>(5usize) in tr
    let mut acc = alloc<u8>(32usize) in tr

    let mut pass: usize = 0usize
    let mut fail: usize = 0usize
    let mut suite_digest: u64 = 14695981039346656037u64

    // --- Group A: RFC 6455 Sec 1.3 & 4.2 Handshake (Cases 1..4) ---

    // Case 1: Official RFC 6455 Sec 1.3 handshake vector
    let k1: str = "dGhlIHNhbXBsZSBub25jZQ=="
    let mut kb = alloc<u8>(32usize) in tr
    let _k1n: usize = copy_str_to(k1, kb, 0usize)
    let r1: i32 = ws_compute_accept(kb, 0usize, 24usize, acc)
    let ok1: bool = r1 == WS_OK && arg_eq(acc, 28usize, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    if ok1 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ (if ok1 { 101u64 } else { 901u64 }))

    // Case 2: Full HTTP/1.1 Upgrade request with mixed-case headers & multi-token Connection
    let req2: str = "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nupgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    let r2n: usize = copy_str_to(req2, wire, 0usize)
    let r2: i32 = ws_parse_http_upgrade(wire, r2n, acc)
    let ok2: bool = r2 == WS_OK && arg_eq(acc, 28usize, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    if ok2 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ (if ok2 { 102u64 } else { 902u64 }))

    // Case 3: Bad HTTP Upgrade - wrong Sec-WebSocket-Version: 8
    let req3: str = "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n"
    let r3n: usize = copy_str_to(req3, wire, 0usize)
    let ok3: bool = ws_parse_http_upgrade(wire, r3n, acc) == ERR_BAD_HANDSHAKE
    if ok3 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ (if ok3 { 103u64 } else { 903u64 }))

    // Case 4: Bad HTTP Upgrade - invalid Sec-WebSocket-Key
    let req4: str = "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: not_a_valid_key==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    let r4n: usize = copy_str_to(req4, wire, 0usize)
    let ok4: bool = ws_parse_http_upgrade(wire, r4n, acc) == ERR_BAD_HANDSHAKE
    if ok4 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ (if ok4 { 104u64 } else { 904u64 }))

    // --- Group B: Valid Framing, Boundaries & Unaligned Masking (Cases 5..11) ---

    // Case 5: Empty text message (0B, masked C->S)
    let w5: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 55u8, 250u8, 33u8, 61u8, pay, 0usize, 0usize)
    let rc5: i32 = ws_decode_stream(wire, 0usize, w5 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok5: bool = rc5 == WS_OK && stats[0usize] == 1u64 && stats[2usize] == 0u64
    if ok5 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 6: 125B text message (7-bit max boundary, masked C->S)
    for k in 0usize..125usize { pay[k] = (65usize + (k % 26usize)) as u8 }
    let w6: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 171u8, 205u8, 239u8, 18u8, pay, 0usize, 125usize)
    let rc6: i32 = ws_decode_stream(wire, 0usize, w6 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok6: bool = rc6 == WS_OK && w6 == 131i64 && stats[2usize] == 125u64
    if ok6 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 7: 126B binary message (16-bit min boundary, masked C->S)
    for k in 0usize..126usize { pay[k] = (k & 255usize) as u8 }
    let w7: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_BINARY, true, 19u8, 55u8, 192u8, 222u8, pay, 0usize, 126usize)
    let rc7: i32 = ws_decode_stream(wire, 0usize, w7 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok7: bool = rc7 == WS_OK && w7 == 134i64 && stats[2usize] == 126u64
    if ok7 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 8: 65535B binary message (16-bit max boundary, unmasked S->C)
    for k in 0usize..65535usize { pay[k] = ((k * 31usize + 7usize) & 255usize) as u8 }
    let w8: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_BINARY, false, 0u8, 0u8, 0u8, 0u8, pay, 0usize, 65535usize)
    let rc8: i32 = ws_decode_stream(wire, 0usize, w8 as usize, ROLE_CLIENT, dfa, scratch, 70000usize, stats)
    let ok8: bool = rc8 == WS_OK && w8 == 65539i64 && stats[2usize] == 65535u64
    if ok8 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 9: 65536B binary message (64-bit min boundary, masked C->S)
    for k in 0usize..65536usize { pay[k] = ((k * 17usize + 3usize) & 255usize) as u8 }
    let w9: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_BINARY, true, 1u8, 35u8, 69u8, 103u8, pay, 0usize, 65536usize)
    let rc9: i32 = ws_decode_stream(wire, 0usize, w9 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok9: bool = rc9 == WS_OK && w9 == 65550i64 && stats[2usize] == 65536u64
    if ok9 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 10: Unaligned tail XOR mask sweep (lengths 1, 3, 5, 7, 9, 15, 17B)
    let mut off10: usize = 0usize
    let mut lens10 = alloc<usize>(7usize) in tr
    lens10[0usize] = 1usize; lens10[1usize] = 3usize; lens10[2usize] = 5usize
    lens10[3usize] = 7usize; lens10[4usize] = 9usize; lens10[5usize] = 15usize; lens10[6usize] = 17usize
    for idx in 0usize..7usize {
      let ln: usize = lens10[idx]
      for k in 0usize..ln { pay[k] = (97usize + ((k + idx) % 26usize)) as u8 }
      let ew: i64 = ws_encode_frame(wire, off10, 131072usize, true, 0u8, OP_TEXT, true, 17u8, 34u8, 51u8, 68u8, pay, 0usize, ln)
      off10 = off10 + (ew as usize)
    }
    let rc10: i32 = ws_decode_stream(wire, 0usize, off10, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok10: bool = rc10 == WS_OK && stats[0usize] == 7u64 && stats[2usize] == 57u64
    if ok10 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 11: Control frames: Ping 125B + Pong 0B + Close(1000 + valid UTF-8 reason)
    let mut off11: usize = 0usize
    for k in 0usize..125usize { pay[k] = (48usize + (k % 10usize)) as u8 }
    let e11a: i64 = ws_encode_frame(wire, off11, 131072usize, true, 0u8, OP_PING, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 125usize)
    off11 = off11 + (e11a as usize)
    let e11b: i64 = ws_encode_frame(wire, off11, 131072usize, true, 0u8, OP_PONG, true, 5u8, 6u8, 7u8, 8u8, pay, 0usize, 0usize)
    off11 = off11 + (e11b as usize)
    pay[0usize] = 3u8; pay[1usize] = 232u8 // 1000 BE
    let rn11: usize = copy_str_to("normal closure", pay, 2usize)
    let e11c: i64 = ws_encode_frame(wire, off11, 131072usize, true, 0u8, OP_CLOSE, true, 9u8, 10u8, 11u8, 12u8, pay, 0usize, 2usize + rn11)
    off11 = off11 + (e11c as usize)
    let rc11: i32 = ws_decode_stream(wire, 0usize, off11, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok11: bool = rc11 == WS_OK && stats[0usize] == 3u64 && stats[3usize] == 3u64
    if ok11 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // --- Group C: Fragmentation & Interleaved Control Frames (Cases 12..15) ---

    // Case 12: 3-fragment text message with interleaved Ping & Pong
    let mut off12: usize = 0usize
    let s12a: usize = copy_str_to("Hello ", pay, 0usize)
    off12 = off12 + (ws_encode_frame(wire, off12, 131072usize, false, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, s12a) as usize)
    let s12p: usize = copy_str_to("ping!", pay, 0usize)
    off12 = off12 + (ws_encode_frame(wire, off12, 131072usize, true, 0u8, OP_PING, true, 5u8, 6u8, 7u8, 8u8, pay, 0usize, s12p) as usize)
    let s12b: usize = copy_str_to("WebSocket ", pay, 0usize)
    off12 = off12 + (ws_encode_frame(wire, off12, 131072usize, false, 0u8, OP_CONT, true, 9u8, 10u8, 11u8, 12u8, pay, 0usize, s12b) as usize)
    off12 = off12 + (ws_encode_frame(wire, off12, 131072usize, true, 0u8, OP_PONG, true, 13u8, 14u8, 15u8, 16u8, pay, 0usize, 0usize) as usize)
    let s12c: usize = copy_str_to("World!", pay, 0usize)
    off12 = off12 + (ws_encode_frame(wire, off12, 131072usize, true, 0u8, OP_CONT, true, 17u8, 18u8, 19u8, 20u8, pay, 0usize, s12c) as usize)
    let rc12: i32 = ws_decode_stream(wire, 0usize, off12, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok12: bool = rc12 == WS_OK && stats[0usize] == 5u64 && stats[1usize] == 3u64 && stats[3usize] == 2u64
    if ok12 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 13: Valid 4-byte UTF-8 (F0 9F 9A 80, U+1F680) split 1 byte per fragment across 4 frames
    let mut off13: usize = 0usize
    pay[0usize] = 240u8
    off13 = off13 + (ws_encode_frame(wire, off13, 131072usize, false, 0u8, OP_TEXT, true, 11u8, 22u8, 33u8, 44u8, pay, 0usize, 1usize) as usize)
    pay[0usize] = 159u8
    off13 = off13 + (ws_encode_frame(wire, off13, 131072usize, false, 0u8, OP_CONT, true, 11u8, 22u8, 33u8, 44u8, pay, 0usize, 1usize) as usize)
    pay[0usize] = 154u8
    off13 = off13 + (ws_encode_frame(wire, off13, 131072usize, false, 0u8, OP_CONT, true, 11u8, 22u8, 33u8, 44u8, pay, 0usize, 1usize) as usize)
    pay[0usize] = 128u8
    off13 = off13 + (ws_encode_frame(wire, off13, 131072usize, true, 0u8, OP_CONT, true, 11u8, 22u8, 33u8, 44u8, pay, 0usize, 1usize) as usize)
    let rc13: i32 = ws_decode_stream(wire, 0usize, off13, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok13: bool = rc13 == WS_OK && stats[0usize] == 4u64 && stats[1usize] == 1u64
    if ok13 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 14: Valid 3-byte UTF-8 (E2 82 AC, Euro) split 2+1 with interleaved Ping
    let mut off14: usize = 0usize
    pay[0usize] = 226u8; pay[1usize] = 130u8
    off14 = off14 + (ws_encode_frame(wire, off14, 131072usize, false, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize) as usize)
    pay[0usize] = 80u8
    off14 = off14 + (ws_encode_frame(wire, off14, 131072usize, true, 0u8, OP_PING, true, 5u8, 6u8, 7u8, 8u8, pay, 0usize, 1usize) as usize)
    pay[0usize] = 172u8
    off14 = off14 + (ws_encode_frame(wire, off14, 131072usize, true, 0u8, OP_CONT, true, 9u8, 10u8, 11u8, 12u8, pay, 0usize, 1usize) as usize)
    let rc14: i32 = ws_decode_stream(wire, 0usize, off14, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok14: bool = rc14 == WS_OK && stats[0usize] == 3u64 && stats[1usize] == 2u64
    if ok14 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // Case 15: Empty middle continuation fragment in binary message (arbitrary non-UTF8 bytes ok)
    let mut off15: usize = 0usize
    pay[0usize] = 255u8; pay[1usize] = 254u8
    off15 = off15 + (ws_encode_frame(wire, off15, 131072usize, false, 0u8, OP_BINARY, true, 1u8, 1u8, 1u8, 1u8, pay, 0usize, 2usize) as usize)
    off15 = off15 + (ws_encode_frame(wire, off15, 131072usize, false, 0u8, OP_CONT, true, 2u8, 2u8, 2u8, 2u8, pay, 0usize, 0usize) as usize)
    pay[0usize] = 128u8
    off15 = off15 + (ws_encode_frame(wire, off15, 131072usize, true, 0u8, OP_CONT, true, 3u8, 3u8, 3u8, 3u8, pay, 0usize, 1usize) as usize)
    let rc15: i32 = ws_decode_stream(wire, 0usize, off15, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok15: bool = rc15 == WS_OK && stats[0usize] == 3u64 && stats[2usize] == 3u64
    if ok15 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    // --- Group D: RSV Bits & Reserved Opcodes (Cases 16..20) ---

    // Case 16: RSV1 set
    let w16: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 4u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok16: bool = ws_decode_stream(wire, 0usize, w16 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_RSV_NONZERO
    if ok16 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 17: RSV2 set
    let w17: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 2u8, OP_BINARY, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok17: bool = ws_decode_stream(wire, 0usize, w17 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_RSV_NONZERO
    if ok17 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 18: RSV3 set
    let w18: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 1u8, OP_PING, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok18: bool = ws_decode_stream(wire, 0usize, w18 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_RSV_NONZERO
    if ok18 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 19: Reserved non-control opcode 0x3
    let w19: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, 3u8, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok19: bool = ws_decode_stream(wire, 0usize, w19 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_OPCODE
    if ok19 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 20: Reserved control opcode 0xB
    let w20: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, 11u8, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok20: bool = ws_decode_stream(wire, 0usize, w20 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_OPCODE
    if ok20 { pass = pass + 1usize } else { fail = fail + 1usize }

    // --- Group E: Masking Direction & Non-Minimal Lengths (Cases 21..25) ---

    // Case 21: Client-to-server unmasked frame rejected
    let w21: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, false, 0u8, 0u8, 0u8, 0u8, pay, 0usize, 0usize)
    let ok21: bool = ws_decode_stream(wire, 0usize, w21 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_UNMASKED_C2S
    if ok21 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 22: Server-to-client masked frame rejected
    let w22: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 0usize)
    let ok22: bool = ws_decode_stream(wire, 0usize, w22 as usize, ROLE_CLIENT, dfa, scratch, 70000usize, stats) == ERR_MASKED_S2C
    if ok22 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 23: Non-minimal 16-bit length (encoding len=125 with 126 marker)
    wire[0usize] = 130u8; wire[1usize] = 254u8 // FIN=1, BIN, MASK=1, len7=126
    wire[2usize] = 0u8; wire[3usize] = 125u8   // 16-bit len = 125 (<126)
    for k in 4usize..133usize { wire[k] = 0u8 }
    let ok23: bool = ws_decode_stream(wire, 0usize, 133usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_NONMIN_LEN16
    if ok23 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 24: Non-minimal 64-bit length (encoding len=65535 with 127 marker)
    wire[0usize] = 130u8; wire[1usize] = 255u8 // FIN=1, BIN, MASK=1, len7=127
    wire[2usize] = 0u8; wire[3usize] = 0u8; wire[4usize] = 0u8; wire[5usize] = 0u8
    wire[6usize] = 0u8; wire[7usize] = 0u8; wire[8usize] = 255u8; wire[9usize] = 255u8
    let ok24: bool = ws_decode_stream(wire, 0usize, 14usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_NONMIN_LEN64
    if ok24 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 25: 64-bit length with MSB=1 rejected
    wire[0usize] = 130u8; wire[1usize] = 255u8
    wire[2usize] = 128u8; wire[3usize] = 0u8; wire[4usize] = 0u8; wire[5usize] = 0u8
    wire[6usize] = 0u8; wire[7usize] = 1u8; wire[8usize] = 0u8; wire[9usize] = 0u8
    let ok25: bool = ws_decode_stream(wire, 0usize, 14usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_LEN64_MSB
    if ok25 { pass = pass + 1usize } else { fail = fail + 1usize }

    // --- Group F: Control Frame & Fragmentation Violations (Cases 26..30) ---

    // Case 26: Control frame > 125B (126B Ping) rejected
    let w26: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_PING, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 126usize)
    let ok26: bool = ws_decode_stream(wire, 0usize, w26 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_CTRL_TOO_BIG
    if ok26 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 27: Fragmented Ping (FIN=0) rejected
    let w27: i64 = ws_encode_frame(wire, 0usize, 131072usize, false, 0u8, OP_PING, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
    let ok27: bool = ws_decode_stream(wire, 0usize, w27 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_CTRL_FRAG
    if ok27 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 28: Unexpected continuation frame rejected
    let w28: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_CONT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
    let ok28: bool = ws_decode_stream(wire, 0usize, w28 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_UNEXPECTED_CONT
    if ok28 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 29: New data frame while fragmented message is active rejected
    let mut off29: usize = 0usize
    pay[0usize] = 65u8
    off29 = off29 + (ws_encode_frame(wire, off29, 131072usize, false, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 1usize) as usize)
    off29 = off29 + (ws_encode_frame(wire, off29, 131072usize, true, 0u8, OP_TEXT, true, 5u8, 6u8, 7u8, 8u8, pay, 0usize, 1usize) as usize)
    let ok29: bool = ws_decode_stream(wire, 0usize, off29, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_EXPECTED_CONT
    if ok29 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 30: Unclosed fragmented message at EOF rejected
    let w30: i64 = ws_encode_frame(wire, 0usize, 131072usize, false, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 1usize)
    let ok30: bool = ws_decode_stream(wire, 0usize, w30 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_INCOMPLETE_MSG
    if ok30 { pass = pass + 1usize } else { fail = fail + 1usize }

    // --- Group G: Strict RFC 3629 UTF-8 Violations (Cases 31..35) ---

    // Case 31: Overlong 2-byte UTF-8 (C0 AF) rejected
    pay[0usize] = 192u8; pay[1usize] = 175u8
    let w31: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
    let ok31: bool = ws_decode_stream(wire, 0usize, w31 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok31 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 32: UTF-16 surrogate (ED A0 80) split across 2 fragments (ED A0 | 80) rejected
    let mut off32: usize = 0usize
    pay[0usize] = 237u8; pay[1usize] = 160u8
    off32 = off32 + (ws_encode_frame(wire, off32, 131072usize, false, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize) as usize)
    pay[0usize] = 128u8
    off32 = off32 + (ws_encode_frame(wire, off32, 131072usize, true, 0u8, OP_CONT, true, 5u8, 6u8, 7u8, 8u8, pay, 0usize, 1usize) as usize)
    let ok32: bool = ws_decode_stream(wire, 0usize, off32, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok32 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 33: Codepoint > U+10FFFF (F4 90 80 80) rejected
    pay[0usize] = 244u8; pay[1usize] = 144u8; pay[2usize] = 128u8; pay[3usize] = 128u8
    let w33: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 4usize)
    let ok33: bool = ws_decode_stream(wire, 0usize, w33 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok33 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 34: Truncated multi-byte UTF-8 (E2 82) at FIN=1 rejected
    pay[0usize] = 226u8; pay[1usize] = 130u8
    let w34: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
    let ok34: bool = ws_decode_stream(wire, 0usize, w34 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok34 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 35: Lone continuation byte (80) rejected
    pay[0usize] = 128u8
    let w35: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_TEXT, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 1usize)
    let ok35: bool = ws_decode_stream(wire, 0usize, w35 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok35 { pass = pass + 1usize } else { fail = fail + 1usize }

    // --- Group H: Strict Close Code & Close Reason Validation (Cases 36..44) ---

    // Case 36: 1-byte close payload rejected
    pay[0usize] = 3u8
    let w36: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_CLOSE, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 1usize)
    let ok36: bool = ws_decode_stream(wire, 0usize, w36 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_CLOSE_LEN1
    if ok36 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Case 37: Close code 1000 + invalid UTF-8 reason (FF FE) rejected
    pay[0usize] = 3u8; pay[1usize] = 232u8; pay[2usize] = 255u8; pay[3usize] = 254u8
    let w37: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_CLOSE, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 4usize)
    let ok37: bool = ws_decode_stream(wire, 0usize, w37 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_UTF8
    if ok37 { pass = pass + 1usize } else { fail = fail + 1usize }

    // Cases 38..43: Rejected close codes (999, 1004, 1005, 1006, 1015, 2999+5000)
    let mut bad_codes = alloc<u16>(7usize) in tr
    bad_codes[0usize] = 999u16
    bad_codes[1usize] = 1004u16
    bad_codes[2usize] = 1005u16
    bad_codes[3usize] = 1006u16
    bad_codes[4usize] = 1015u16
    bad_codes[5usize] = 2999u16
    bad_codes[6usize] = 5000u16
    for ci in 0usize..6usize {
      let bc: u16 = bad_codes[ci]
      pay[0usize] = ((bc >> 8u16) & 255u16) as u8
      pay[1usize] = (bc & 255u16) as u8
      let wc: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_CLOSE, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
      let mut okc: bool = ws_decode_stream(wire, 0usize, wc as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_CLOSE_CODE
      if ci == 5usize {
        // Also verify 5000 rejected in Case 43
        pay[0usize] = ((bad_codes[6usize] >> 8u16) & 255u16) as u8
        pay[1usize] = (bad_codes[6usize] & 255u16) as u8
        let wc2: i64 = ws_encode_frame(wire, 0usize, 131072usize, true, 0u8, OP_CLOSE, true, 1u8, 2u8, 3u8, 4u8, pay, 0usize, 2usize)
        okc = okc && (ws_decode_stream(wire, 0usize, wc2 as usize, ROLE_SERVER, dfa, scratch, 70000usize, stats) == ERR_BAD_CLOSE_CODE)
      }
      if okc { pass = pass + 1usize } else { fail = fail + 1usize }
    }

    // Case 44: Sweep all allowed close code ranges (1000-1003, 1007-1011, 3000, 3999, 4000, 4999)
    let mut good_codes = alloc<u16>(13usize) in tr
    good_codes[0usize] = 1000u16; good_codes[1usize] = 1001u16; good_codes[2usize] = 1002u16
    good_codes[3usize] = 1003u16; good_codes[4usize] = 1007u16; good_codes[5usize] = 1008u16
    good_codes[6usize] = 1009u16; good_codes[7usize] = 1010u16; good_codes[8usize] = 1011u16
    good_codes[9usize] = 3000u16; good_codes[10usize] = 3999u16; good_codes[11usize] = 4000u16; good_codes[12usize] = 4999u16
    let mut off44: usize = 0usize
    for ci in 0usize..13usize {
      let gc: u16 = good_codes[ci]
      pay[0usize] = ((gc >> 8u16) & 255u16) as u8
      pay[1usize] = (gc & 255u16) as u8
      off44 = off44 + (ws_encode_frame(wire, off44, 131072usize, true, 0u8, OP_CLOSE, true, 3u8, 5u8, 7u8, 9u8, pay, 0usize, 2usize) as usize)
    }
    let rc44: i32 = ws_decode_stream(wire, 0usize, off44, ROLE_SERVER, dfa, scratch, 70000usize, stats)
    let ok44: bool = rc44 == WS_OK && stats[0usize] == 13u64 && stats[3usize] == 13u64
    if ok44 { pass = pass + 1usize } else { fail = fail + 1usize }
    suite_digest = splitmix64(suite_digest ^ stats[4usize])

    stdout_esc(color, "[1m")
    if fail == 0usize { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64((pass + fail) as u64)
    stdout_str(" digest="); stdout_hex_u64(suite_digest)
    stdout_str("\n")
    if fail == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 7. Realistic Mixed Frame Stream Benchmark (128-256 MiB, 1c & 15c)
// ============================================================================

// Build one deterministic ~1 MiB realistic mixed client-to-server WebSocket session:
// - Short masked UTF-8 text (64..125B, 7-bit len, ASCII + multi-byte UTF-8)
// - Medium masked UTF-8 text (512..4096B, 16-bit len)
// - Fragmented UTF-8 text (3 frags splitting 4-byte emoji + interleaved Ping)
// - Medium & large masked binary (1 KiB, 8 KiB, 65536B 64-bit len)
// - Masked Ping, Pong, and Close(1000 + UTF-8 reason)
// Returns exact wire byte length written into `wire[off..]`.
fn build_bench_session(
  wire: &mut [u8],
  wire_off: usize,
  wire_cap: usize,
  sess_id: usize,
  target_bytes: usize,
  pay: &mut [u8]
) -> usize {
  let mut p: usize = wire_off
  let mut st: u64 = splitmix64((sess_id as u64) + 123456789u64)
  let mut step: usize = 0usize

  while (p - wire_off) + 70000usize < target_bytes && (p - wire_off) + 70000usize < wire_cap {
    st = splitmix64(st)
    let m0: u8 = (st & 255u64) as u8
    let m1: u8 = ((st >> 8u64) & 255u64) as u8
    let m2: u8 = ((st >> 16u64) & 255u64) as u8
    let m3: u8 = ((st >> 24u64) & 255u64) as u8
    let kind: usize = step % 8usize

    if kind == 0usize || kind == 1usize {
      // Short masked UTF-8 JSON-like text (93..125B, 7-bit len, includes UTF-8 Euro)
      let ln: usize = 93usize + (step % 32usize)
      for k in 0usize..ln { pay[k] = (32usize + ((k * 7usize + step) % 90usize)) as u8 }
      // Insert valid 3-byte UTF-8 Euro (E2 82 AC) at offset 16
      pay[16usize] = 226u8; pay[17usize] = 130u8; pay[18usize] = 172u8
      let w: i64 = ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_TEXT, true, m0, m1, m2, m3, pay, 0usize, ln)
      if w <= 0i64 { break }
      p = p + (w as usize)
    } else if kind == 2usize {
      // Medium masked UTF-8 text (2048B, 16-bit len)
      let ln: usize = 2048usize + ((step * 17usize) % 1024usize)
      for k in 0usize..ln { pay[k] = (65usize + ((k + step) % 58usize)) as u8 }
      let w: i64 = ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_TEXT, true, m0, m1, m2, m3, pay, 0usize, ln)
      if w <= 0i64 { break }
      p = p + (w as usize)
    } else if kind == 3usize {
      // Fragmented UTF-8 text splitting 4-byte emoji (F0 9F 9A 80) + interleaved Ping
      for k in 0usize..120usize { pay[k] = (97usize + (k % 26usize)) as u8 }
      pay[118usize] = 240u8; pay[119usize] = 159u8
      p = p + (ws_encode_frame(wire, p, wire_cap, false, 0u8, OP_TEXT, true, m0, m1, m2, m3, pay, 0usize, 120usize) as usize)
      pay[0usize] = 112u8; pay[1usize] = 105u8; pay[2usize] = 110u8; pay[3usize] = 103u8
      p = p + (ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_PING, true, m1, m2, m3, m0, pay, 0usize, 4usize) as usize)
      pay[0usize] = 154u8; pay[1usize] = 128u8
      for k in 2usize..130usize { pay[k] = (65usize + (k % 26usize)) as u8 }
      p = p + (ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_CONT, true, m2, m3, m0, m1, pay, 0usize, 130usize) as usize)
    } else if kind == 4usize || kind == 5usize {
      // Medium masked binary (8192B + unaligned tail, 16-bit len)
      let ln: usize = 8192usize + (step % 7usize)
      for k in 0usize..ln { pay[k] = ((k * 13usize + sess_id + step) & 255usize) as u8 }
      let w: i64 = ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_BINARY, true, m0, m1, m2, m3, pay, 0usize, ln)
      if w <= 0i64 { break }
      p = p + (w as usize)
    } else if kind == 6usize {
      // Large masked binary (65536B + unaligned tail, 64-bit len!)
      let ln: usize = 65536usize + (step % 7usize)
      for k in 0usize..ln { pay[k] = ((k * 29usize + sess_id) & 255usize) as u8 }
      let w: i64 = ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_BINARY, true, m0, m1, m2, m3, pay, 0usize, ln)
      if w <= 0i64 { break }
      p = p + (w as usize)
    } else {
      // Pong + Close(1000 + UTF-8 reason)
      pay[0usize] = 112u8; pay[1usize] = 111u8; pay[2usize] = 110u8; pay[3usize] = 103u8
      p = p + (ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_PONG, true, m0, m1, m2, m3, pay, 0usize, 4usize) as usize)
      pay[0usize] = 3u8; pay[1usize] = 232u8
      let rn: usize = copy_str_to("ok-session", pay, 2usize)
      p = p + (ws_encode_frame(wire, p, wire_cap, true, 0u8, OP_CLOSE, true, m3, m2, m1, m0, pay, 0usize, 2usize + rn) as usize)
    }
    step = step + 1usize
  }
  p - wire_off
}

fn run_bench(mb: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let n_sess: usize = mb
    let sess_cap: usize = 1048576usize
    let total_cap: usize = n_sess * sess_cap
    let mut wire = alloc<u8>(total_cap) in br
    let mut sess_len = alloc<usize>(n_sess) in br
    let mut dfa = alloc<u8>(364usize) in br
    init_utf8_dfa(dfa)

    // Pre-generate deterministic 1 MiB sessions (outside timed codec loop)
    let mut gen_pay = alloc<u8>(70000usize) in br
    for s in 0usize..n_sess {
      let wlen: usize = build_bench_session(wire, s * sess_cap, (s + 1usize) * sess_cap, s, sess_cap, gen_pay)
      sess_len[s] = wlen
    }

    let mut total_wire: u64 = 0u64
    for s in 0usize..n_sess { total_wire = total_wire + (sess_len[s] as u64) }

    let mut s_frames = alloc<u64>(n_sess) in br
    let mut s_msgs = alloc<u64>(n_sess) in br
    let mut s_pay = alloc<u64>(n_sess) in br
    let mut s_ctrl = alloc<u64>(n_sess) in br
    let mut s_dig = alloc<u64>(n_sess) in br
    let mut s_rc = alloc<i32>(n_sess) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut scratch = alloc<u8>(70000usize) in br
      let mut st = alloc<u64>(5usize) in br
      for s in 0usize..n_sess {
        let rc: i32 = ws_decode_stream(wire, s * sess_cap, sess_len[s], ROLE_SERVER, dfa, scratch, 70000usize, st)
        s_rc[s] = rc
        s_frames[s] = st[0usize]
        s_msgs[s] = st[1usize]
        s_pay[s] = st[2usize]
        s_ctrl[s] = st[3usize]
        s_dig[s] = st[4usize]
      }
    } else {
      #tile(192)
      par for s in 0usize..n_sess {
        region wr {
          let mut scratch = alloc<u8>(70000usize) in wr
          let mut st = alloc<u64>(5usize) in wr
          let rc: i32 = ws_decode_stream(wire, s * sess_cap, sess_len[s], ROLE_SERVER, dfa, scratch, 70000usize, st)
          s_rc[s] = rc
          s_frames[s] = st[0usize]
          s_msgs[s] = st[1usize]
          s_pay[s] = st[2usize]
          s_ctrl[s] = st[3usize]
          s_dig[s] = st[4usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_frames: u64 = 0u64
    let mut tot_msgs: u64 = 0u64
    let mut tot_pay: u64 = 0u64
    let mut tot_ctrl: u64 = 0u64
    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    for s in 0usize..n_sess {
      if s_rc[s] != WS_OK {
        stderr_str("phase_ws bench: decode error ")
        stderr_str(err_name(s_rc[s]))
        stderr_str("\n")
        return 1i32
      }
      tot_frames = tot_frames + s_frames[s]
      tot_msgs = tot_msgs + s_msgs[s]
      tot_pay = tot_pay + s_pay[s]
      tot_ctrl = tot_ctrl + s_ctrl[s]
      tot_sum = tot_sum + s_dig[s]
      tot_xor = tot_xor ^ s_dig[s]
    }

    let final_digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    // Throughput in MiB/s * 100 (fixed2): total_wire * 1e9 * 100 / (1048576 * dt_ns)
    let mibs_100: u64 = ((total_wire / 1024u64) * 97656250u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_WS BENCH"); stdout_esc(color, "[0m")
    stdout_str(" sessions="); stdout_u64(n_sess as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" wire_bytes="); stdout_u64(total_wire)
    stdout_str(" payload_bytes="); stdout_u64(tot_pay)
    stdout_str(" frames="); stdout_u64(tot_frames)
    stdout_str(" msgs="); stdout_u64(tot_msgs)
    stdout_str(" ctrl="); stdout_u64(tot_ctrl)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" mib_per_sec="); stdout_fixed2(mibs_100)
    stdout_str(" digest="); stdout_hex_u64(final_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. CLI Entrypoint (0=ok, 1=protocol/data error, 2=CLI usage error)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_ws"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe RFC 6455 WebSocket Frame Codec & Handshake Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ws handshake --key <24-char-b64> [--no-color]\n")
  stdout_str("  phase_ws upgrade <request.http> [--no-color]\n")
  stdout_str("  phase_ws inspect (<stream.ws> | --hex <hex>) [--role server|client] [--no-color]\n")
  stdout_str("  phase_ws selftest [--no-color]\n")
  stdout_str("  phase_ws bench [--mb 192] [--jobs 1|15|par] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(8192usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut hex_buf = alloc<u8>(65536usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut key_buf = alloc<u8>(128usize) in mr
    let mut key_len: usize = 0usize
    let mut has_key: bool = false
    let mut role: u8 = ROLE_SERVER
    let mut mb: usize = 192usize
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
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_ws: --hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_ws: invalid --hex value\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--key") {
        if ai + 1usize >= argc { stderr_str("phase_ws: --key requires a 24-char Base64 key\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, key_buf)
        if vn <= 0i64 || (vn as usize) >= 128usize { stderr_str("phase_ws: invalid --key\n"); return 2i32 }
        key_len = vn as usize
        has_key = true
      } else if arg_eq(tmp, n, "--role") {
        if ai + 1usize >= argc { stderr_str("phase_ws: --role requires server or client\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "server") { role = ROLE_SERVER }
        else if arg_eq(tmp, vnu, "client") { role = ROLE_CLIENT }
        else { stderr_str("phase_ws: --role must be server or client\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--mb") {
        if ai + 1usize >= argc { stderr_str("phase_ws: --mb requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 512i64 { stderr_str("phase_ws: --mb must be 1..512\n"); return 2i32 }
        mb = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_ws: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") { jobs = 15usize }
        else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_ws: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ws: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_ws: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_ws: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n
        in_path[in_len] = 0u8
      } else {
        stderr_str("phase_ws: unexpected positional argument\n")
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
      return run_bench(mb, jobs, color)
    }

    if arg_eq(cmd, cmd_len, "handshake") {
      if !has_key {
        stderr_str("phase_ws handshake: requires --key <24-char-b64>\n")
        return 2i32
      }
      let mut acc = alloc<u8>(32usize) in mr
      let rc: i32 = ws_compute_accept(key_buf, 0usize, key_len, acc)
      if rc != WS_OK {
        stderr_str("phase_ws handshake: REJECTED invalid Sec-WebSocket-Key\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("HANDSHAKE OK"); stdout_esc(color, "[0m")
      stdout_str(" Sec-WebSocket-Accept="); stdout_slice(acc, 0usize, 28usize)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "upgrade") {
      if in_len == 0usize {
        stderr_str("phase_ws upgrade: requires <request.http>\n")
        return 2i32
      }
      let mut req = alloc<u8>(16384usize) in mr
      let rlen: i64 = read_file_all(in_path, req, 16384usize)
      if rlen <= 0i64 {
        stderr_str("phase_ws upgrade: failed to read request file\n")
        return 1i32
      }
      let mut acc = alloc<u8>(32usize) in mr
      let rc: i32 = ws_parse_http_upgrade(req, rlen as usize, acc)
      if rc != WS_OK {
        stderr_str("phase_ws upgrade: REJECTED invalid HTTP/1.1 WebSocket Upgrade request\n")
        return 1i32
      }
      stdout_str("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")
      stdout_slice(acc, 0usize, 28usize)
      stdout_str("\r\n\r\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") {
      let mut wire = alloc<u8>(1048576usize) in mr
      let mut wlen: usize = 0usize
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, wire, 1048576usize)
        if dl < 0i64 {
          stderr_str("phase_ws inspect: invalid --hex payload\n")
          return 1i32
        }
        wlen = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, wire, 1048576usize)
        if rl < 0i64 {
          stderr_str("phase_ws inspect: failed to read wire file\n")
          return 1i32
        }
        wlen = rl as usize
      } else {
        stderr_str("phase_ws inspect: requires <stream.ws> or --hex <hex>\n")
        return 2i32
      }
      let mut dfa = alloc<u8>(364usize) in mr
      init_utf8_dfa(dfa)
      let mut scratch = alloc<u8>(1048576usize) in mr
      let mut stats = alloc<u64>(5usize) in mr
      let rc: i32 = ws_decode_stream(wire, 0usize, wlen, role, dfa, scratch, 1048576usize, stats)
      if rc != WS_OK {
        stderr_str("phase_ws inspect: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("WS STREAM OK"); stdout_esc(color, "[0m")
      stdout_str(" wire_bytes="); stdout_u64(wlen as u64)
      stdout_str(" frames="); stdout_u64(stats[0usize])
      stdout_str(" msgs="); stdout_u64(stats[1usize])
      stdout_str(" payload_bytes="); stdout_u64(stats[2usize])
      stdout_str(" ctrl="); stdout_u64(stats[3usize])
      stdout_str(" digest="); stdout_hex_u64(stats[4usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_ws: unknown command (try --help)\n")
    2i32
  }
}
